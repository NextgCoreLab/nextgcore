//! The apply of the PFCP server's session events to the data plane (moved out of
//! `main.rs` unchanged by #2208, so the library exposes it).

use crate::data_plane::{self, DataPlane};
use crate::pfcp_path::PfcpSessionEvent;
use std::net::SocketAddr;

/// #2208: record the Source Interface Type of each `(PDR ID, PDI)`: the PDI's
/// IE 160 when it has one, else none; `None` for a removed PDR.
fn note_source_types<'a>(
    session: &data_plane::DataPlaneSession,
    pdrs: impl Iterator<Item = (u16, Option<&'a crate::n4_build::ParsedPdi>)>,
) {
    let mut m = session.pdr_source_types.write().unwrap();
    for (id, pdi) in pdrs {
        match pdi.and_then(|p| p.source_interface_type) {
            Some(t) => {
                m.insert(id, t);
            }
            None => {
                m.remove(&id);
            }
        }
    }
}

/// The compiled SDF filters of a PDR, as [`sdf_rules_of`] gives them.
pub(crate) type CompiledSdfFilters = Option<Vec<nextgcore_ipfw::IpfwRule>>;

/// The new filters of a PDR that a message does not carry.
#[derive(Debug, Clone)]
pub enum NewFilters {
    Sdf(Option<Vec<nextgcore_ipfw::IpfwRule>>),
    Ethernet(Option<Vec<crate::ethernet::EthernetFilter>>),
}

/// The bidirectional SDF filters of a PFCP session (TS 29.244 §5.2.1A.3), for
/// the PFCP server's per-session state.
///
/// The CP function provisions one the first time with its Flow Description and
/// an SDF Filter ID (BID, §8.2.5); a PDR of the session "but the opposite
/// direction" may then name it by that ID alone. "The UP function shall apply
/// any modification of a bidirectional SDF Filter to all PDRs of the PFCP/N4
/// session making use of this SDF Filter", and "upon deletion of a PDR making use
/// of a bidirectional SDF Filter, the UP function shall still apply the SDF Filter
/// for any other PDR making use of the SDF Filter". A definition is kept while a
/// PDR of the session names its ID.
///
/// The Flow Description is kept as received: it is written for the downlink
/// (TS 29.212 §5.4.2) whichever PDR carried it, and each PDR naming it has it
/// swapped or not by its own Source Interface (§5.2.1A.3: "The requirements
/// specified for provisioning SDF filters in clause 5.2.1A.2A shall also apply").
#[derive(Debug, Clone, Default)]
pub struct BidSdfFilters {
    /// SDF Filter ID to its Flow Description.
    defs: std::collections::HashMap<u32, String>,
    /// Each PDR with a bidirectional SDF filter: its Source Interface and its SDF
    /// filters as the CP function sent them.
    users: std::collections::HashMap<u16, (u8, Vec<crate::n4_build::ParsedSdfFilter>)>,
}

impl BidSdfFilters {
    /// Apply one message to the session's bidirectional SDF filters: the PDRs it
    /// removes, then the PDIs of the PDRs it creates and of the Update PDRs that
    /// carry one, in that order (`held_after`'s).
    ///
    /// Each SDF filter that names an SDF Filter ID with no Flow Description is
    /// given the Flow Description of that ID, so the PDI then compiles as any
    /// other ([`sdf_rules_of`]). Definitions are read from every PDI of the
    /// message first, so one PDR may name a filter another PDR of the same
    /// message defines. Every bidirectional SDF filter with an ID is applied as
    /// that ID's definition, the one a PDR carried itself included: a later
    /// redefinition by another PDR moves it too ("shall apply any modification of
    /// a bidirectional SDF Filter to all PDRs ... making use of this SDF Filter").
    /// Returns the compiled SDF filters of every other PDR of the session that
    /// names a filter the message redefined, to be applied with the message; or
    /// the first PDR the request is refused for, and why: it names an ID the
    /// session has no definition for, or it defines an ID another PDR of the same
    /// message defines differently (one filter with two definitions at once).
    /// Call it on a copy and keep the copy only if the request is accepted.
    pub(crate) fn apply<'a>(
        &mut self,
        removed: &[u16],
        pdis: impl IntoIterator<Item = (u16, &'a mut crate::n4_build::ParsedPdi)>,
    ) -> Result<Vec<(u16, CompiledSdfFilters)>, (u16, &'static str)> {
        use crate::n4_build::ParsedSdfFilter;
        let mut pdis: Vec<(u16, &mut crate::n4_build::ParsedPdi)> = pdis.into_iter().collect();
        for id in removed {
            self.users.remove(id);
        }
        let mut redefined = std::collections::HashSet::new();
        let mut defined_here: std::collections::HashMap<u32, &String> =
            std::collections::HashMap::new();
        for (pdr_id, pdi) in &pdis {
            for f in &pdi.sdf_filters {
                let (true, Some(id), Some(fd)) = (
                    f.flags & ParsedSdfFilter::BID != 0,
                    f.sdf_filter_id,
                    f.flow_description.as_ref(),
                ) else {
                    continue;
                };
                if defined_here.insert(id, fd).is_some_and(|other| other != fd) {
                    return Err((
                        *pdr_id,
                        "defines an SDF Filter ID another PDR of the message defines \
                         differently",
                    ));
                }
                if self
                    .defs
                    .insert(id, fd.clone())
                    .is_some_and(|old| old != *fd)
                {
                    redefined.insert(id);
                }
            }
        }
        for (pdr_id, pdi) in pdis.iter_mut() {
            let sent = std::mem::take(&mut pdi.sdf_filters);
            if sent.iter().any(|f| f.flags & ParsedSdfFilter::BID != 0) {
                pdi.sdf_filters = self.resolved(&sent).ok_or((
                    *pdr_id,
                    "names an SDF Filter ID the session does not define",
                ))?;
                self.users.insert(*pdr_id, (pdi.source_interface, sent));
            } else {
                pdi.sdf_filters = sent;
                self.users.remove(pdr_id);
            }
        }
        let in_message: std::collections::HashSet<u16> = pdis.iter().map(|(id, _)| *id).collect();
        let mut refiltered: Vec<(u16, CompiledSdfFilters)> = self
            .users
            .iter()
            .filter(|(pdr_id, (_, sent))| {
                !in_message.contains(pdr_id)
                    && sent
                        .iter()
                        .any(|f| f.sdf_filter_id.is_some_and(|id| redefined.contains(&id)))
            })
            .map(|(pdr_id, (source_interface, sent))| {
                let pdi = crate::n4_build::ParsedPdi {
                    source_interface: *source_interface,
                    sdf_filters: self.resolved(sent).unwrap_or_default(),
                    ..Default::default()
                };
                // The new definition compiled in the PDR that carried it, and
                // compiles the same here; were it not to, the PDR matches nothing.
                (
                    *pdr_id,
                    sdf_rules_of(&pdi).unwrap_or_else(|_| Some(Vec::new())),
                )
            })
            .collect();
        refiltered.sort_by_key(|(pdr_id, _)| *pdr_id);
        let named: std::collections::HashSet<u32> = self
            .users
            .values()
            .flat_map(|(_, sent)| sent.iter().filter_map(|f| f.sdf_filter_id))
            .collect();
        self.defs.retain(|id, _| named.contains(id));
        Ok(refiltered)
    }

    /// `sent` with each bidirectional SDF filter that has an ID given that ID's
    /// current Flow Description, whether it carried one or named the ID alone;
    /// `None` when an ID is unknown, or BID is set with neither a Flow
    /// Description nor an ID.
    fn resolved(
        &self,
        sent: &[crate::n4_build::ParsedSdfFilter],
    ) -> Option<Vec<crate::n4_build::ParsedSdfFilter>> {
        use crate::n4_build::ParsedSdfFilter;
        sent.iter()
            .map(|f| {
                if f.flags & ParsedSdfFilter::BID == 0
                    || (f.sdf_filter_id.is_none() && f.flow_description.is_some())
                {
                    return Some(f.clone());
                }
                let fd = self.defs.get(&f.sdf_filter_id?)?;
                Some(ParsedSdfFilter {
                    flags: f.flags | ParsedSdfFilter::FD,
                    flow_description: Some(fd.clone()),
                    sdf_filter_id: f.sdf_filter_id,
                })
            })
            .collect()
    }
}

/// The compiled SDF filters of `pdi`: `None` when it has none, else one rule per
/// SDF Filter IE (#2392), or why one of them cannot be applied (#2394).
///
/// A packet matches the PDI when it matches any of them (TS 29.244 Table
/// 7.5.2.2-2 NOTE 4). #2393: a flow description is written for the downlink,
/// "from" the remote end "to" the UE (TS 29.212 §5.4.2); for an uplink PDR
/// (Source Interface ACCESS) the UP function swaps its source and destination
/// address and port, and CORE, SGi-LAN and CP-function use it as is (TS 29.244
/// §5.2.1A.2A).
///
/// #2394: a filter this UP function cannot apply as the CP function meant it is
/// an error, not a filter left out: left out, the PDR would match more traffic
/// than its rule, and with no filter left, every packet on its interface. That
/// is a Flow Description that does not compile, an SDF Filter with none (FD
/// clear, or its length past the IE's end, §8.2.5), and one that also asks to
/// match a ToS Traffic Class, Security Parameter Index, Flow Label or (S)RTP
/// multiplexed media, which this UP function does not look at. The PFCP server
/// refuses such a PDR with "Rule creation/modification Failure" (§6.3.2.3,
/// §6.3.3.3) before it is applied.
pub(crate) fn sdf_rules_of(
    pdi: &crate::n4_build::ParsedPdi,
) -> Result<Option<Vec<nextgcore_ipfw::IpfwRule>>, String> {
    if pdi.sdf_filters.is_empty() {
        return Ok(None);
    }
    let uplink = pdi.source_interface == data_plane::SRC_INTF_ACCESS;
    compiled_sdf(&pdi.sdf_filters, uplink).map(Some)
}

/// The rules of `filters`, one each; swapped for an `uplink` PDR.
pub(crate) fn compiled_sdf(
    filters: &[crate::n4_build::ParsedSdfFilter],
    uplink: bool,
) -> Result<Vec<nextgcore_ipfw::IpfwRule>, String> {
    use crate::n4_build::ParsedSdfFilter;
    let mut rules = Vec::with_capacity(filters.len());
    for f in filters {
        let unmatched = f.flags & ParsedSdfFilter::UNMATCHED_FIELDS;
        if unmatched != 0 {
            return Err(format!(
                "an SDF Filter asks to match fields this UP function does not (flags \
                 {:#04x}: TTC, SPI, FL or SMMII)",
                f.flags
            ));
        }
        let Some(desc) = f.flow_description.as_deref() else {
            return Err(format!(
                "an SDF Filter carries no Flow Description (flags {:#04x})",
                f.flags
            ));
        };
        let rule = nextgcore_ipfw::compile_rule(desc)
            .map_err(|e| format!("SDF filter '{desc}' does not compile: {e}"))?;
        rules.push(if uplink { rule.copy_and_swap() } else { rule });
    }
    Ok(rules)
}

/// The Exempted SDF Filters for Quota Action of `urr` (#3626), if it carries any, or why one
/// of them cannot be applied (as for a PDR, #2394).
pub(crate) fn exempted_of(
    urr: &crate::n4_build::ParsedCreateUrr,
) -> Result<Option<data_plane::Exempted>, String> {
    let Some(filters) = &urr.exempted_filters else {
        return Ok(None);
    };
    Ok(Some(data_plane::Exempted {
        uplink: compiled_sdf(filters, true)?,
        downlink: compiled_sdf(filters, false)?,
    }))
}

/// Give `urr` what `parsed` has for the traffic without a quota (#3626).
fn apply_quota_action(urr: &data_plane::DataPlaneUrr, parsed: &crate::n4_build::ParsedCreateUrr) {
    // The PFCP server refused filters that fail here: were it to happen, none is exempted.
    let exempted = exempted_of(parsed).unwrap_or_else(|e| {
        log::error!("URR {}: {e}; it exempts no packet", parsed.urr_id);
        Some(data_plane::Exempted::default())
    });
    urr.set_quota_action(parsed.quota_far_id, exempted);
}

/// Build a data-plane PDR from a wire-parsed Create/Update PDR.
///
/// Extracted by #306 so the establishment path and the modification path install
/// PDRs through ONE builder. They were about to be two, and two builders for one
/// rule is how the SDF-filter compilation (or the QFI, or the precedence) ends up
/// present on one path and missing on the other.
fn data_plane_pdr_from_parsed(p: &crate::n4_build::ParsedCreatePdr) -> data_plane::DataPlanePdr {
    // #2394: the PFCP server refused a PDR whose filters fail here before
    // answering, so this does not happen; were it to, the PDR matches no packet
    // rather than every one.
    let sdf_rules = sdf_rules_of(&p.pdi).unwrap_or_else(|e| {
        log::error!("PDR {}: {e}; it matches no packet", p.pdr_id);
        Some(Vec::new())
    });
    let ethernet_filters = crate::ethernet::filters_of(&p.pdi).unwrap_or_else(|e| {
        log::error!("PDR {}: {e}; it matches no frame", p.pdr_id);
        Some(Vec::new())
    });
    data_plane::DataPlanePdr {
        pdr_id: p.pdr_id,
        precedence: p.precedence,
        source_interface: p.pdi.source_interface,
        far_id: p.far_id,
        qer_ids: p.qer_ids.clone().into(),
        urr_ids: p.urr_ids.clone(),
        outer_header_removal: p.outer_header_removal,
        sdf_rules,
        ethernet_filters,
        qfis: p.pdi.qfis.clone(),
        framed: crate::framed_routes::PdrRoutes::of(&p.pdi),
    }
}

/// Log each PDR of `session` whose QERs carry more than one QFI (#1685 review): only the
/// first QER's QFI marks its packets. The SMF makes such ones for a Non-GBR QoS flow, whose
/// QER comes before the Session-AMBR's, which has the default flow's QFI (#2665).
fn log_several_qfis(session: &data_plane::DataPlaneSession) {
    for (pdr_id, qfis) in session.pdrs_with_several_qfis() {
        log::debug!(
            "SEID={:#x} PDR {pdr_id}: its QERs carry several QFIs {qfis:?}; packets are \
             marked with the first (TS 29.244 Table 7.5.2.2-1 lists QERs, one QoS flow \
             per PDR)",
            session.upf_seid
        );
    }
}

/// Log each URR of `session` whose FAR for Quota Action is not there (#3626): without a quota
/// its traffic stops, as without that IE (TS 29.244 Table 7.5.2.4-1 NOTE 3).
fn log_missing_quota_fars(session: &data_plane::DataPlaneSession) {
    for (urr_id, far_id) in session.missing_quota_fars() {
        log::warn!(
            "SEID={:#x} URR {urr_id}: the session has no FAR {far_id}, its FAR for Quota \
             Action; without a quota its traffic stops",
            session.upf_seid
        );
    }
}

/// Merge an Update PDR into the PDR the data plane holds (#1673, TS 29.244
/// §5.6.3 and Table 7.5.4.2-1): an IE the update does not carry keeps its value,
/// a present one replaces it (a PDI whole, with its SDF filter and QFI), and a
/// null-length URR ID, QER ID or Outer Header Removal removes it (a null FAR ID
/// is refused at parse, #1672).
fn apply_update_pdr(pdr: &mut data_plane::DataPlanePdr, u: &crate::n4_build::ParsedUpdatePdr) {
    if let Some(precedence) = u.precedence {
        pdr.precedence = precedence;
    }
    if let Some(pdi) = &u.pdi {
        let parsed = crate::n4_build::ParsedCreatePdr {
            pdi: pdi.clone(),
            ..Default::default()
        };
        let fresh = data_plane_pdr_from_parsed(&parsed);
        pdr.source_interface = fresh.source_interface;
        pdr.sdf_rules = fresh.sdf_rules;
        pdr.ethernet_filters = fresh.ethernet_filters;
        pdr.qfis = fresh.qfis;
        pdr.framed = fresh.framed;
    }
    if let Some(ohr) = u.outer_header_removal {
        pdr.outer_header_removal = ohr;
    }
    if let Some(far_id) = u.far_id {
        pdr.far_id = Some(far_id);
    }
    if let Some(urr_ids) = &u.urr_ids {
        pdr.urr_ids = urr_ids.clone();
    }
    if let Some(qer_ids) = &u.qer_ids {
        pdr.qer_ids = qer_ids.clone().into();
    }
}

/// #1450: provision PDR `pdr_id` of `upf_seid` with the Transport Delay
/// Reporting IE value `tdr` (TS 29.244 Table 7.5.2.2-6), or remove it (`None`).
/// A malformed IE is logged and not acted on, as a malformed establishment SRR is
/// (#1389): the PDR itself is installed.
fn apply_transport_delay(data_plane: &DataPlane, upf_seid: u64, pdr_id: u16, tdr: Option<&[u8]>) {
    use nextgcore_pfcp::qos_monitoring::{TransportDelayReporting, TypedIe};
    let cfg = match tdr.map(TransportDelayReporting::decode_value) {
        None => None,
        Some(Ok(ie)) => crate::transport_delay::TransportDelayPdr::from_ie(&ie),
        Some(Err(e)) => {
            log::warn!(
                "SEID={upf_seid:#x} PDR {pdr_id}: malformed Transport Delay Reporting ({e}): \
                 not acted on"
            );
            None
        }
    };
    if tdr.is_none() && !data_plane.transport_delay_active() {
        return;
    }
    if let Some(c) = cfg {
        log::info!(
            "SEID={upf_seid:#x} PDR {pdr_id}: Transport Delay Reporting, preceding UL GTP-U \
             peer {} (DSCP {:?})",
            c.peer,
            c.dscp
        );
    }
    data_plane.with_transport_delay(|m| m.set_pdr(upf_seid, pdr_id, cfg));
}

/// A FAR as the data plane holds it, from a PFCP Create FAR (#918).
///
/// The Outer Header Creation endpoint is the IPv4 address when the OHC carries one,
/// else the IPv6 address. TS 29.244 §8.2.56 lets an OHC carry both and leaves the
/// choice to the UP function; IPv4 wins because the IPv4 N3 socket always exists,
/// while the IPv6 one exists only with `--gtpu-addr6`.
fn data_plane_far_from_parsed(f: &crate::n4_build::ParsedCreateFar) -> data_plane::DataPlaneFar {
    let ohc = f
        .forwarding_parameters
        .as_ref()
        .and_then(|fp| fp.outer_header_creation.as_ref());
    data_plane::DataPlaneFar {
        far_id: f.far_id,
        apply_action: f.apply_action,
        destination_interface: f
            .forwarding_parameters
            .as_ref()
            .map(|fp| fp.destination_interface)
            .unwrap_or(data_plane::SRC_INTF_CORE),
        ohc_teid: ohc.map(|ohc| ohc.teid),
        ohc_addr: ohc.and_then(ohc_address),
        bar_id: f.bar_id,
        dscp: f.forwarding_parameters.as_ref().and_then(|fp| fp.dscp),
        proxying: (f.forwarding_parameters.as_ref())
            .and_then(|fp| fp.proxying)
            .unwrap_or(0),
        redirect: (f.forwarding_parameters.as_ref()).and_then(|fp| fp.redirect.clone()),
    }
}

/// The endpoint of an Outer Header Creation (see [`data_plane_far_from_parsed`]).
fn ohc_address(ohc: &crate::n4_build::ParsedOuterHeaderCreation) -> Option<std::net::IpAddr> {
    ohc.ipv4
        .map(std::net::IpAddr::V4)
        .or(ohc.ipv6.map(std::net::IpAddr::V6))
}

/// Merge an Update FAR into the FAR the data plane holds (#2743, TS 29.244 §5.6.3
/// and Table 7.5.4.3-1): what the update does not carry keeps its value.
fn apply_update_far(far: &mut data_plane::DataPlaneFar, u: &crate::n4_build::ParsedUpdateFar) {
    if let Some(action) = u.apply_action {
        far.apply_action = action;
    }
    if let Some(interface) = u.destination_interface {
        far.destination_interface = interface;
    }
    if let Some(ohc) = &u.outer_header_creation {
        far.ohc_teid = ohc.as_ref().map(|ohc| ohc.teid);
        far.ohc_addr = ohc.as_ref().and_then(ohc_address);
    }
    if let Some(bar_id) = u.bar_id {
        far.bar_id = bar_id;
    }
    if let Some(dscp) = u.dscp {
        far.dscp = dscp;
    }
    if let Some(proxying) = u.proxying {
        far.proxying = proxying;
    }
    if let Some(redirect) = &u.redirect {
        far.redirect.clone_from(redirect);
    }
}

/// Handle PFCP session events (connect PFCP to data plane)
pub async fn handle_pfcp_session_event(data_plane: &DataPlane, event: PfcpSessionEvent) {
    use data_plane::{DataPlaneBar, DataPlanePdr, DataPlaneQer, DataPlaneUrr, GTPU_PORT};
    use std::net::IpAddr;
    use std::sync::Arc;

    match event {
        PfcpSessionEvent::SessionEstablished {
            upf_seid,
            smf_seid,
            ue_ipv4,
            ue_ipv6,
            ul_teid,
            dl_teid,
            gnb_addr,
            pdrs,
            fars,
            qers,
            urrs,
            bars,
        } => {
            log::info!(
                "PFCP Session Established: UPF_SEID={upf_seid:#x}, SMF_SEID={smf_seid:#x}, UE={ue_ipv4:?}, UL_TEID={ul_teid:#x}, DL_TEID={dl_teid:#x}"
            );

            // #2759: every session is installed, whatever its rules detect on. The UE IP
            // Address is optional in the PDI (TS 29.244 Table 7.5.2.2-2): an I-UPF's
            // session (#1450), a data forwarding tunnel and an MB-SMF's N4mb session
            // are found by their F-TEIDs alone. The PFCP server refused a PDR that has
            // neither.
            let gnb_socket = if let Some(addr) = gnb_addr {
                SocketAddr::new(IpAddr::V4(addr), GTPU_PORT)
            } else {
                // #1345: no N3 endpoint until the Session Modification brings
                // one; DL traffic before then is buffered or counted as
                // `no_dl_endpoint`, not sent to the loopback.
                log::info!(
                    "No gNB address at establishment: DL endpoint pending the \
                     Session Modification"
                );
                data_plane::NO_DL_ENDPOINT
            };

            // Extract QFI from QERs
            let qfi = qers.iter().find_map(|q| q.qfi);

            // #1348: every rule the Establishment Request created is built first and
            // the session is published once, with them (TS 29.244 §5.2.1, §7.5.2).
            // It used to be published with invented match-all FORW rules that the
            // SMF's were then written over one lock at a time, so a packet in
            // between was forwarded, unpoliced and uncharged, even when the SMF's
            // FAR said BUFF or DROP. No PDR in the request matches nothing.
            let mut dp_pdrs: Vec<DataPlanePdr> =
                pdrs.iter().map(data_plane_pdr_from_parsed).collect();
            dp_pdrs.sort_by_key(|p| p.precedence);
            let dp_fars: std::collections::HashMap<u32, data_plane::DataPlaneFar> = fars
                .iter()
                .map(|f| (f.far_id, data_plane_far_from_parsed(f)))
                .collect();
            // #619 review: the FARs with a tunnel of their own, by the PFCP layer's
            // rule for an establishment.
            let own_tunnel_fars =
                crate::pfcp_path::own_tunnel_fars_established(&pdrs, &fars, (dl_teid, gnb_addr));
            let mut dp_bars = std::collections::HashMap::new();
            for b in &bars {
                dp_bars.insert(
                    b.bar_id,
                    DataPlaneBar {
                        bar_id: b.bar_id,
                        suggested_buffering_packets_count: b.suggested_buffering_packets_count,
                        ddn_delay: b.ddn_delay,
                    },
                );
            }
            let mut dp_qers = std::collections::HashMap::new();
            for q in &qers {
                let mut qer = DataPlaneQer::new(q.qer_id);
                // Reflective QoS / paging policy the SMF asked for.
                // Parsed since #81; previously decoded nowhere, so a
                // QER requesting them had no effect on the wire.
                qer.rqi = q.rqi;
                qer.ppi = q.ppi;
                qer.ul_gate_open = q.ul_gate == 0;
                qer.dl_gate_open = q.dl_gate == 0;
                qer.set_averaging_window(q.averaging_window);
                qer.set_mbr(q.ul_mbr, q.dl_mbr);
                qer.set_gbr(q.ul_gbr, q.dl_gbr);
                if let Some(qfi_val) = q.qfi {
                    qer.set_qfi(qfi_val);
                }
                if qer.is_gbr() {
                    log::info!(
                        "Installed GBR QER {} (QFI={:?}, GBR UL/DL={}/{} kbps) for SEID={upf_seid:#x}",
                        qer.qer_id, qer.qfi, qer.ul_gbr, qer.dl_gbr
                    );
                }
                dp_qers.insert(q.qer_id, qer);
            }
            let mut dp_urrs = std::collections::HashMap::new();
            for u in &urrs {
                let urr = DataPlaneUrr::new(u.urr_id);
                urr.set_reporting(
                    u.volume_threshold_total,
                    u.volume_threshold_ul,
                    u.volume_threshold_dl,
                    u.time_threshold_secs,
                    // #306: parsed from the wire since the Measurement
                    // Period IE is; before that the PERIO trigger flag
                    // arrived with no cadence behind it.
                    u.measurement_period_secs,
                );
                // #80: the quota half. Propagated since Volume Quota (IE
                // 73) and Time Quota (IE 74) are now parsed; before that a
                // conformant SMF's quota decoded into nothing and the
                // subscriber was never gated.
                apply_quota_action(&urr, u);
                urr.set_quotas(
                    u.volume_quota_total,
                    u.volume_quota_ul,
                    u.volume_quota_dl,
                    u.time_quota_secs,
                );
                // #820: how TIME is measured (§5.2.2.2).
                // #818: a URR measuring time reports a Duration Measurement.
                urr.set_measure_duration(u.measure_duration);
                urr.set_time_metering(u.inactivity_detection_secs, u.immediate_start_time_metering);
                urr.provision_mac_reports(u);
                dp_urrs.insert(u.urr_id, Arc::new(urr));
            }
            let session = data_plane.add_established_session(
                upf_seid,
                smf_seid,
                ue_ipv4,
                ue_ipv6,
                ul_teid,
                dl_teid,
                gnb_socket,
                qfi,
                data_plane::EstablishedRules {
                    pdrs: dp_pdrs,
                    fars: dp_fars,
                    own_tunnel_fars,
                    qers: dp_qers,
                    urrs: dp_urrs,
                    bars: dp_bars,
                    // The PFCP server refused a session for a network instance without one.
                    ethernet: crate::ethernet::network_of(&pdrs, &fars)
                        .and_then(|network| data_plane.switch(&network)),
                },
            );
            // #2208: each PDR's Source Interface Type (IE 160), when its PDI has one.
            note_source_types(&session, pdrs.iter().map(|p| (p.pdr_id, Some(&p.pdi))));
            // #1450: an I-UPF's downlink PDR detects on its N9 F-TEID (the PFCP
            // layer wrote the chosen TEID into its PDI).
            //
            // #2234 (R47 M1): an uplink PDR on an F-TEID of its own, other than
            // the session's `ul_teid` (the last uplink PDR's), detects on it the
            // same way, and the TEID routes to this session. Before, only
            // `ul_teid` was indexed, and the UE-address fallback found the
            // session for the other uplink PDRs' G-PDUs (TS 29.281 §7.3.1 has
            // no such fallback). The modification path binds every Create PDR's
            // F-TEID already (#583); removal and deletion unbind them.
            {
                let mut tunnels = session.pdr_teids.write().unwrap();
                let tunnels = Arc::make_mut(&mut tunnels);
                for p in pdrs.iter() {
                    if let Some(f) = p
                        .pdi
                        .local_f_teid
                        .as_ref()
                        .filter(|f| !f.ch && f.teid != 0)
                        .filter(|f| {
                            p.pdi.source_interface != data_plane::SRC_INTF_ACCESS
                                || f.teid != ul_teid
                        })
                    {
                        tunnels.insert(p.pdr_id, f.teid);
                        data_plane.sessions.bind_ul_teid(f.teid, upf_seid);
                    }
                }
            }
            for p in &pdrs {
                apply_transport_delay(
                    data_plane,
                    upf_seid,
                    p.pdr_id,
                    p.transport_delay_reporting.as_deref(),
                );
            }
            if pdrs.is_empty() {
                log::warn!(
                    "PFCP Session Establishment SEID={upf_seid:#x} created no PDR: the \
                     session matches no packet"
                );
            }
            if let Some(session) = data_plane.sessions.find_by_seid(upf_seid) {
                log_several_qfis(&session);
                log_missing_quota_fars(&session);
            }
        }

        PfcpSessionEvent::SessionModified {
            upf_seid,
            dl_teid,
            gnb_addr,
            removed_pdr_ids,
            removed_far_ids,
            removed_qer_ids,
            removed_urr_ids,
            created_pdrs,
            created_fars,
            created_qers,
            created_urrs,
            updated_pdrs,
            updated_fars,
            updated_qers,
            updated_urrs,
            removed_bar_ids,
            updated_bars,
            drop_buffered,
            refiltered_pdrs,
        } => {
            log::info!("PFCP Session Modified: UPF_SEID={upf_seid:#x}");

            let gnb_socket = gnb_addr.map(|addr| SocketAddr::new(IpAddr::V4(addr), GTPU_PORT));

            // Whether it changes where packets go or what counts them.
            let moves_packets = dl_teid.is_some()
                || gnb_addr.is_some()
                || !(removed_pdr_ids.is_empty()
                    && created_pdrs.is_empty()
                    && updated_pdrs.is_empty()
                    && refiltered_pdrs.is_empty()
                    && removed_far_ids.is_empty()
                    && created_fars.is_empty()
                    && updated_fars.is_empty()
                    && removed_urr_ids.is_empty()
                    && created_urrs.is_empty()
                    && updated_urrs.is_empty());

            // SNDEM (#2761): the tunnel each such FAR sends to now and its marking, read
            // before anything below moves it.
            let end_marker_fars: Vec<(u32, (u32, SocketAddr), Option<u8>)> = data_plane
                .sessions
                .find_by_seid(upf_seid)
                .map(|session| {
                    updated_fars
                        .iter()
                        .filter(|u| u.send_end_marker)
                        .filter_map(|u| {
                            let dscp = session.far_dscp(Some(u.far_id));
                            Some((u.far_id, session.far_tunnel(u.far_id)?, dscp))
                        })
                        .collect()
                })
                .unwrap_or_default();

            // Update basic session info
            if dl_teid.is_some() || gnb_socket.is_some() {
                data_plane.update_session_from_pfcp(upf_seid, dl_teid, gnb_socket);
            }

            // Update FAR rules in the data plane session
            if let Some(session) = data_plane.sessions.find_by_seid(upf_seid) {
                // Removals first (`pfcp_path::held_after`'s order), so a modification that
                // removes and re-creates one rule id ends holding the NEW rule
                // (#306). Every one of these was parsed nowhere before, so the UPF
                // answered `RequestAccepted` and kept detecting, policing and
                // measuring on rules the SMF believed were gone.
                if !removed_pdr_ids.is_empty() {
                    let mut dp_pdrs = session.pdrs.write().unwrap();
                    let before = dp_pdrs.len();
                    dp_pdrs.retain(|p| !removed_pdr_ids.contains(&p.pdr_id));
                    log::info!(
                        "Removed {} PDRs for SEID={upf_seid:#x}",
                        before - dp_pdrs.len()
                    );
                }
                if !removed_far_ids.is_empty() {
                    let mut dp_fars = session.fars.write().unwrap();
                    for id in &removed_far_ids {
                        dp_fars.remove(id);
                    }
                }
                if !removed_qer_ids.is_empty() {
                    let mut dp_qers = session.qers.write().unwrap();
                    for id in &removed_qer_ids {
                        dp_qers.remove(id);
                    }
                    log::info!(
                        "Removed {} QERs for SEID={upf_seid:#x}: policing no longer applied",
                        removed_qer_ids.len()
                    );
                }
                if !removed_urr_ids.is_empty() {
                    // The residual volume has already been reported in the Session
                    // Modification Response (TERMR), so dropping the rule here loses
                    // no measurement. Dropping the `Arc` is what stops the counters:
                    // `urr_record`'s only route to them is this map.
                    let mut dp_urrs = session.urrs.write().unwrap();
                    for id in &removed_urr_ids {
                        dp_urrs.remove(id);
                    }
                    log::info!(
                        "Removed {} URRs for SEID={upf_seid:#x}: measurement stopped",
                        removed_urr_ids.len()
                    );
                }

                // Creates: rules added to a session that is already running.
                // Provisioning charging mid-session is the normal way it is added.
                // #2208: the Source Interface Types follow the PDRs and their PDIs.
                note_source_types(
                    &session,
                    removed_pdr_ids
                        .iter()
                        .map(|id| (*id, None))
                        .chain(created_pdrs.iter().map(|p| (p.pdr_id, Some(&p.pdi))))
                        .chain(
                            updated_pdrs
                                .iter()
                                .filter_map(|u| u.pdi.as_ref().map(|pdi| (u.pdr_id, Some(pdi)))),
                        ),
                );
                // The TEIDs this message can leave without a PDR, looked at below, once
                // its PDRs are as it wants them.
                let mut teids_before: Vec<u32> = Vec::new();
                if !removed_pdr_ids.is_empty() || !created_pdrs.is_empty() {
                    teids_before.push(session.ul_teid);
                    teids_before.extend(session.pdr_teids.read().unwrap().values());
                }
                if !removed_pdr_ids.is_empty() {
                    let mut tunnels = session.pdr_teids.write().unwrap();
                    let tunnels = Arc::make_mut(&mut tunnels);
                    for id in &removed_pdr_ids {
                        tunnels.remove(id);
                        apply_transport_delay(data_plane, upf_seid, *id, None);
                    }
                }
                // #1450: a Create PDR's Transport Delay Reporting, or an Update PDR's
                // (activated, or deactivated by a null IE). The PFCP layer passes it
                // on only with GPQM.
                for p in &created_pdrs {
                    apply_transport_delay(
                        data_plane,
                        upf_seid,
                        p.pdr_id,
                        p.transport_delay_reporting.as_deref(),
                    );
                }
                for u in &updated_pdrs {
                    if let Some(tdr) = &u.transport_delay_reporting {
                        apply_transport_delay(data_plane, upf_seid, u.pdr_id, tdr.as_deref());
                    }
                }
                if !created_pdrs.is_empty() {
                    // #583: a PDR created on its own F-TEID (chosen by the PFCP handler, or
                    // named by the SMF) detects on that tunnel, and the tunnel routes to
                    // this session.
                    {
                        let mut tunnels = session.pdr_teids.write().unwrap();
                        let tunnels = Arc::make_mut(&mut tunnels);
                        for p in &created_pdrs {
                            match p.pdi.local_f_teid.as_ref().filter(|f| !f.ch && f.teid != 0) {
                                Some(f) => {
                                    tunnels.insert(p.pdr_id, f.teid);
                                    data_plane.sessions.bind_ul_teid(f.teid, upf_seid);
                                }
                                None => {
                                    tunnels.remove(&p.pdr_id);
                                }
                            }
                        }
                    }
                    let mut dp_pdrs = session.pdrs.write().unwrap();
                    for p in &created_pdrs {
                        dp_pdrs.retain(|e| e.pdr_id != p.pdr_id);
                        dp_pdrs.push(data_plane_pdr_from_parsed(p));
                    }
                    // The fast path takes the first match, so precedence order is
                    // load-bearing rather than cosmetic (lower value wins).
                    dp_pdrs.sort_by_key(|p| p.precedence);
                }
                if !created_urrs.is_empty() {
                    let mut dp_urrs = session.urrs.write().unwrap();
                    for u in &created_urrs {
                        let urr = DataPlaneUrr::new(u.urr_id);
                        urr.set_reporting(
                            u.volume_threshold_total,
                            u.volume_threshold_ul,
                            u.volume_threshold_dl,
                            u.time_threshold_secs,
                            u.measurement_period_secs,
                        );
                        apply_quota_action(&urr, u);
                        urr.set_quotas(
                            u.volume_quota_total,
                            u.volume_quota_ul,
                            u.volume_quota_dl,
                            u.time_quota_secs,
                        );
                        // #820: how TIME is measured (§5.2.2.2).
                        // #818: a URR measuring time reports a Duration Measurement.
                        urr.set_measure_duration(u.measure_duration);
                        urr.set_time_metering(
                            u.inactivity_detection_secs,
                            u.immediate_start_time_metering,
                        );
                        urr.provision_mac_reports(u);
                        dp_urrs.insert(u.urr_id, Arc::new(urr));
                    }
                    log::info!(
                        "Created {} URRs for SEID={upf_seid:#x}: measurement provisioned",
                        created_urrs.len()
                    );
                }
                if !updated_urrs.is_empty() {
                    // Re-threshold IN PLACE. Rebuilding the rule would zero the
                    // volume measured so far, which the CP function is accounting on
                    // — a wrong bill rather than a lost setting.
                    let dp_urrs = session.urrs.read().unwrap();
                    for u in &updated_urrs {
                        match dp_urrs.get(&u.urr_id) {
                            Some(urr) => {
                                // #842 review (TS 29.244 §7.5.4): only the IEs the Update
                                // URR CARRIES change; an absent one is unchanged. Applying
                                // it through the Create setters turned every absent IE
                                // into "unprovisioned".
                                urr.update_reporting(
                                    u.volume_threshold_total,
                                    u.volume_threshold_ul,
                                    u.volume_threshold_dl,
                                    u.time_threshold_secs,
                                    u.measurement_period_secs,
                                );
                                // #80: an Update URR carrying a quota is how a CP
                                // function TOPS A SUBSCRIBER UP -- `set_quotas` clears
                                // the exhaustion latch, so a gated session resumes
                                // forwarding. That is what makes a quota a quota rather
                                // than a teardown, and it is the reason the latch lives
                                // where a re-provision can reach it.
                                // #953 review: a Measurement Method in the Update URR changes DURAT.
                                if u.measurement_method_present {
                                    urr.set_measure_duration(u.measure_duration);
                                }
                                urr.update_time_metering(
                                    u.inactivity_detection_secs,
                                    u.immediate_start_time_metering,
                                );
                                urr.provision_mac_reports(u);
                                apply_quota_action(urr, u);
                                urr.update_quotas(
                                    u.volume_quota_total,
                                    u.volume_quota_ul,
                                    u.volume_quota_dl,
                                    u.time_quota_secs,
                                );
                            }
                            // Unreachable in practice: the handler refuses an Update
                            // for a rule the session does not hold, so this arm means
                            // the two stores have diverged. Logged rather than
                            // silently created, because inventing the rule here would
                            // hide that divergence.
                            None => log::warn!(
                                "Update URR {} applied to no rule on SEID {upf_seid:#x}: \
                                 PFCP and data-plane rule sets have diverged",
                                u.urr_id
                            ),
                        }
                    }
                }
                // #1673: an Update PDR changes only what it carries (TS 29.244
                // §5.6.3). It used to replace the stored PDR with one built from
                // the update alone, so a precedence-only update dropped the PDR's
                // FAR, URRs, QER and PDI.
                if !updated_pdrs.is_empty() {
                    let mut dp_pdrs = session.pdrs.write().unwrap();
                    for u in &updated_pdrs {
                        match dp_pdrs.iter_mut().find(|e| e.pdr_id == u.pdr_id) {
                            Some(stored) => apply_update_pdr(stored, u),
                            // The PFCP layer already answered this one as a rule
                            // failure (TS 29.244 §7.5.5); nothing to merge into.
                            None => log::warn!(
                                "Update PDR {}: the data plane holds no such PDR",
                                u.pdr_id
                            ),
                        }
                    }
                    dp_pdrs.sort_by_key(|p| p.precedence);
                    // #1682: a replaced PDI moves the PDR's tunnel and the session's
                    // UE IP address with it (Table 7.5.4.2-1), still under the PDR
                    // lock, so no packet matches the new PDI on the old keys. The
                    // PFCP layer has already chosen any CHOOSE F-TEID and refused a
                    // key another session holds.
                    for u in &updated_pdrs {
                        let Some(pdi) = u.pdi.as_ref() else {
                            continue;
                        };
                        if !dp_pdrs.iter().any(|e| e.pdr_id == u.pdr_id) {
                            continue;
                        }
                        let teid = pdi
                            .local_f_teid
                            .as_ref()
                            .filter(|f| !f.ch && f.teid != 0)
                            .map(|f| f.teid);
                        data_plane
                            .sessions
                            .move_pdr_teid(&session, &dp_pdrs, u.pdr_id, teid);
                        if let Some(ip) = crate::pfcp_path::update_pdr_ue_ipv4(pdi) {
                            data_plane.sessions.rebind_ue_ip(&session, ip);
                        }
                        if let Some(p) = crate::pfcp_path::pdi_ue_ipv6(pdi) {
                            data_plane.sessions.rebind_ue_ipv6(&session, p);
                        }
                    }
                }

                data_plane
                    .sessions
                    .release_unused_teids(&session, &teids_before);

                // TS 29.244 §5.2.1A.3: a bidirectional SDF filter this message
                // redefined, in each other PDR of the session that names it.
                if !refiltered_pdrs.is_empty() {
                    let mut dp_pdrs = session.pdrs.write().unwrap();
                    for (pdr_id, filters) in refiltered_pdrs {
                        if let Some(stored) = dp_pdrs.iter_mut().find(|e| e.pdr_id == pdr_id) {
                            match filters {
                                NewFilters::Sdf(rules) => stored.sdf_rules = rules,
                                NewFilters::Ethernet(f) => stored.ethernet_filters = f,
                            }
                        }
                    }
                }

                if !created_fars.is_empty() || !updated_fars.is_empty() {
                    let mut dp_fars = session.fars.write().unwrap();
                    // Each FAR written, with the Apply Action the message gives it.
                    let mut written = Vec::new();
                    for f in &created_fars {
                        dp_fars.insert(f.far_id, data_plane_far_from_parsed(f));
                        written.push((f.far_id, Some(f.apply_action)));
                    }
                    // #2743: an Update FAR changes only what it carries. It used to
                    // replace the stored FAR, so an update of the Apply Action alone
                    // lost the tunnel, and one of the tunnel alone dropped everything.
                    for u in &updated_fars {
                        match dp_fars.get_mut(&u.far_id) {
                            Some(stored) => apply_update_far(stored, u),
                            // The PFCP layer already answered this one as a rule
                            // failure; nothing to merge into.
                            None => log::warn!(
                                "Update FAR {}: the data plane holds no such FAR",
                                u.far_id
                            ),
                        }
                        written.push((u.far_id, u.apply_action));
                    }
                    for (far_id, action) in &written {
                        // #1629 review: BUFF with NOCP instructs the UP function to
                        // notify the first downlink packet (TS 29.244 §5.2.3.1),
                        // which starts a new buffering episode.
                        let buff_nocp = data_plane::FAR_ACTION_BUFF | data_plane::FAR_ACTION_NOCP;
                        if action.is_some_and(|a| a & buff_nocp == buff_nocp) {
                            data_plane.dl_buffers.rearm(upf_seid, *far_id);
                        }
                    }
                    log::info!("Installed {} FARs for SEID={upf_seid:#x}", written.len());
                }
                session.allow_sources();
                // #619: which FARs have a tunnel of their own, by the PFCP layer's rule,
                // so a later move of the session's tunnel leaves them where they point.
                if !removed_far_ids.is_empty() || !created_fars.is_empty() {
                    let own = crate::pfcp_path::own_tunnel_fars_created(
                        &created_pdrs,
                        &updated_pdrs,
                        &created_fars,
                    );
                    let mut set = session.own_tunnel_fars.write().unwrap();
                    for id in removed_far_ids
                        .iter()
                        .chain(created_fars.iter().map(|f| &f.far_id))
                    {
                        set.remove(id);
                    }
                    set.extend(own);
                }

                if !created_qers.is_empty() || !updated_qers.is_empty() {
                    let mut dp_qers = session.qers.write().unwrap();
                    for q in &created_qers {
                        let mut qer = DataPlaneQer::new(q.qer_id);
                        // Reflective QoS / paging policy the SMF asked for.
                        // Parsed since #81; previously decoded nowhere, so a
                        // QER requesting them had no effect on the wire.
                        qer.rqi = q.rqi;
                        qer.ppi = q.ppi;
                        qer.ul_gate_open = q.ul_gate == 0;
                        qer.dl_gate_open = q.dl_gate == 0;
                        qer.set_averaging_window(q.averaging_window);
                        qer.set_mbr(q.ul_mbr, q.dl_mbr);
                        qer.set_gbr(q.ul_gbr, q.dl_gbr);
                        if let Some(qfi_val) = q.qfi {
                            qer.set_qfi(qfi_val);
                        }
                        dp_qers.insert(q.qer_id, qer);
                    }
                    // #1478, TS 29.244 Table 7.5.4.5-1: an Update QER changes only the
                    // IEs it carries. It used to rebuild the QER from them, so one
                    // without MBR lifted the rate cap and one without Gate Status
                    // opened closed gates.
                    for u in &updated_qers {
                        dp_qers
                            .entry(u.qer_id)
                            .or_insert_with(|| DataPlaneQer::new(u.qer_id))
                            .apply_update(u);
                    }
                    for qer in created_qers
                        .iter()
                        .map(|q| q.qer_id)
                        .chain(updated_qers.iter().map(|u| u.qer_id))
                        .filter_map(|id| dp_qers.get(&id))
                        .filter(|q| q.is_gbr())
                    {
                        log::info!(
                            "Updated GBR QER {} (QFI={:?}, GBR UL/DL={}/{} kbps) for SEID={upf_seid:#x}",
                            qer.qer_id, qer.qfi, qer.ul_gbr, qer.dl_gbr
                        );
                    }
                    log::info!(
                        "Installed {} QERs for SEID={upf_seid:#x}",
                        created_qers.len() + updated_qers.len()
                    );
                }

                // DROBU: discard buffered DL packets without forwarding
                if drop_buffered {
                    let dropped = data_plane.dl_buffers.clear(upf_seid);
                    // The CP function minds the time itself (Table 7.5.4.1-1 NOTE 1).
                    data_plane
                        .dl_buffers
                        .end_extension(upf_seid, std::time::Instant::now());
                    if dropped > 0 {
                        log::info!(
                            "DROBU: discarded {dropped} buffered DL packets for SEID={upf_seid:#x}"
                        );
                    }
                }
                for id in removed_bar_ids {
                    data_plane.remove_bar(&session, id);
                }
                data_plane.update_extension(&session);
                for b in &updated_bars {
                    data_plane.update_bar(&session, b);
                }
            }

            // No packet goes by the old tunnel, or is counted by the old URRs, after this
            // (#2766).
            if moves_packets {
                data_plane.settled().await;
            }

            if let Some(session) = data_plane.sessions.find_by_seid(upf_seid) {
                // #2744: an Error Indication is matched against the tunnels as they are now.
                data_plane.sessions.index_remote_tunnels(&session);
                data_plane.follow_framed_routes(&session);
                log_several_qfis(&session);
                log_missing_quota_fars(&session);
            }

            // After the switch: an End Marker is the last packet of the old tunnel
            // (TS 23.501 §5.8.2.9.1). A FAR that kept its tunnel gets none.
            if !end_marker_fars.is_empty() {
                let mut left: Vec<((u32, SocketAddr), Option<u8>)> = Vec::new();
                if let Some(session) = data_plane.sessions.find_by_seid(upf_seid) {
                    for (far_id, old, dscp) in end_marker_fars {
                        if session.far_tunnel(far_id) != Some(old)
                            && !left.iter().any(|(tunnel, _)| *tunnel == old)
                        {
                            left.push((old, dscp));
                        }
                    }
                }
                for ((teid, peer), dscp) in left {
                    data_plane.send_end_marker(teid, peer, dscp).await;
                }
            }

            // The buffered packets go by the rules as they are now: a FAR switched to
            // FORW, a PDR moved to another FAR, a tunnel given (#2748). After DROBU, so
            // that a discarded packet is not reported (#1631, #1635 review m3).
            data_plane.flush_buffered_dl(upf_seid).await;
            // #3626: and the uplink ones, that waited for a quota.
            data_plane.flush_buffered_ul(upf_seid).await;
        }

        PfcpSessionEvent::SessionDeleted {
            upf_seid,
            ue_ipv4: _,
        } => {
            log::info!("PFCP Session Deleted: UPF_SEID={upf_seid:#x}");
            data_plane.remove_session_from_pfcp(upf_seid);
            // Its final usage report has every packet that was forwarded (#2766).
            data_plane.settled().await;
        }

        PfcpSessionEvent::PeerFailure { peer, upf_seids } => {
            // The CP function restarted or released its association: its sessions
            // are stale (TS 23.527 4.2). Those of the other CP functions stay (#2760).
            log::warn!(
                "PFCP peer {peer} failed: removing its {} session(s)",
                upf_seids.len()
            );
            for seid in upf_seids {
                data_plane.remove_session_from_pfcp(seid);
            }
            data_plane.settled().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pfcp_path::PfcpSessionEvent;
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    /// Buffer a packet of session `seid` under FAR 2: whether it is an episode's first.
    fn push_first(dp: &DataPlane, seid: u64, n: u8) -> bool {
        let flow = (2, None);
        dp.dl_buffers
            .push(seid, flow, &[n], 512, std::time::Instant::now());
        dp.dl_buffers.claim_report(seid, flow, 9)
    }

    fn far_with_ohc(
        far_id: u32,
        v4: Option<Ipv4Addr>,
        v6: Option<std::net::Ipv6Addr>,
    ) -> crate::n4_build::ParsedCreateFar {
        crate::n4_build::ParsedCreateFar {
            far_id,
            apply_action: data_plane::FAR_ACTION_FORW,
            forwarding_parameters: Some(crate::n4_build::ParsedForwardingParameters {
                destination_interface: 0, // Access
                network_instance: None,
                outer_header_creation: Some(crate::n4_build::ParsedOuterHeaderCreation {
                    description: if v6.is_some() { 0x0200 } else { 0x0100 },
                    teid: 0x4000 + far_id,
                    ipv4: v4,
                    ipv6: v6,
                    port: None,
                }),
                dscp: None,
                proxying: None,
                redirect: None,
            }),
            bar_id: None,
        }
    }

    /// The Update FAR that carries what the Create FAR `f` does.
    fn update_of(f: crate::n4_build::ParsedCreateFar) -> crate::n4_build::ParsedUpdateFar {
        let fp = f.forwarding_parameters;
        crate::n4_build::ParsedUpdateFar {
            far_id: f.far_id,
            apply_action: Some(f.apply_action),
            destination_interface: fp.as_ref().map(|fp| fp.destination_interface),
            network_instance: None,
            outer_header_creation: fp.and_then(|fp| fp.outer_header_creation).map(Some),
            bar_id: f.bar_id.map(Some),
            send_end_marker: false,
            dscp: None,
            proxying: None,
            redirect: None,
        }
    }

    /// A Create PDR on `source` (0 Access, 1 Core) through `far_id`.
    fn pdr_through(pdr_id: u16, source: u8, far_id: u32) -> crate::n4_build::ParsedCreatePdr {
        crate::n4_build::ParsedCreatePdr {
            pdr_id,
            precedence: 255,
            pdi: crate::n4_build::ParsedPdi {
                source_interface: source,
                ..Default::default()
            },
            outer_header_removal: (source == 0).then_some(0),
            far_id: Some(far_id),
            urr_ids: Vec::new(),
            qer_ids: Default::default(),
            transport_delay_reporting: None,
        }
    }

    /// The establishment of smfd's 5G session: UL PDR 1 -> FAR 1 FORW to Core, DL PDR
    /// 2 -> FAR 2 BUFF (no N3 endpoint yet; smfd's `dl_far apply_action: 0x04`).
    fn established_with_buffering_dl(seid: u64, ue: Ipv4Addr) -> PfcpSessionEvent {
        let mut dl = far_with_ohc(2, None, None);
        dl.apply_action = data_plane::FAR_ACTION_BUFF;
        dl.forwarding_parameters = None;
        let mut ul = far_with_ohc(1, None, None);
        ul.forwarding_parameters = Some(crate::n4_build::ParsedForwardingParameters {
            destination_interface: 1, // Core
            network_instance: None,
            outer_header_creation: None,
            dscp: None,
            proxying: None,
            redirect: None,
        });
        PfcpSessionEvent::SessionEstablished {
            upf_seid: seid,
            smf_seid: seid | 0x1_0000,
            ue_ipv4: Some(ue),
            ue_ipv6: None,
            ul_teid: 0x100 + seid as u32,
            dl_teid: 0,
            gnb_addr: None,
            pdrs: vec![pdr_through(1, 0, 1), pdr_through(2, 1, 2)],
            fars: vec![ul, dl],
            qers: Vec::new(),
            urrs: Vec::new(),
            bars: Vec::new(),
        }
    }

    /// **#1450.** An I-UPF's establishment, as the PFCP layer hands it over: UL PDR 1
    /// (Access, Transport Delay Reporting toward 10.45.0.7) -> FAR 1 FORW to the Core
    /// over N9; DL PDR 2 (Core, on its N9 F-TEID 0x1450b) -> FAR 2 FORW to the gNB.
    /// No UE address (TS 29.244 Table 7.5.2.2-2: conditional at an I-UPF).
    fn i_upf_established(seid: u64) -> PfcpSessionEvent {
        let mut ul = far_with_ohc(1, Some(Ipv4Addr::new(10, 9, 0, 1)), None);
        ul.forwarding_parameters
            .as_mut()
            .unwrap()
            .destination_interface = data_plane::SRC_INTF_CORE;
        let mut ul_pdr = pdr_through(1, 0, 1);
        // Remote GTP-U Peer (IE 103, §8.2.70): flags V4 (0x02), 10.45.0.7.
        ul_pdr.transport_delay_reporting = Some(vec![0x00, 0x67, 0x00, 0x05, 0x02, 10, 45, 0, 7]);
        let mut dl_pdr = pdr_through(2, 1, 2);
        dl_pdr.pdi.local_f_teid = Some(crate::n4_build::ParsedFTeid {
            teid: 0x1450b,
            ipv4: Some(Ipv4Addr::new(127, 0, 0, 4)),
            ipv6: None,
            v4: true,
            v6: false,
            ch: false,
            chid: false,
            choose_id: None,
        });
        PfcpSessionEvent::SessionEstablished {
            upf_seid: seid,
            smf_seid: seid | 0x1_0000,
            ue_ipv4: None,
            ue_ipv6: None,
            ul_teid: 0x1450a,
            dl_teid: 0x4002,
            gnb_addr: Some(Ipv4Addr::new(10, 9, 0, 2)),
            pdrs: vec![ul_pdr, dl_pdr],
            fars: vec![ul, far_with_ohc(2, Some(Ipv4Addr::new(10, 9, 0, 2)), None)],
            qers: Vec::new(),
            urrs: Vec::new(),
            bars: Vec::new(),
        }
    }

    /// **#2665.** PDRs that a modification creates on the session's own uplink F-TEID and
    /// the establishment's PDR 1 are one list by precedence (TS 29.244 §5.2.1): one behind
    /// PDR 1 (255) does not take its packets, one ahead of it does, and the tunnel still
    /// routes to the session when they are removed.
    #[tokio::test]
    async fn pdrs_created_on_the_session_s_uplink_f_teid_match_by_precedence_2665() {
        let dp = DataPlane::new(Arc::new(AtomicBool::new(false)));
        let seid = 0x65;
        let ul_teid = 0x100 + seid as u32;
        let ue = Ipv4Addr::new(10, 45, 0, 65);
        handle_pfcp_session_event(&dp, established_with_buffering_dl(seid, ue)).await;
        let session = dp.sessions.find_by_seid(seid).expect("installed");
        let on_n3 = |pdr_id: u16, precedence: u32| {
            let mut pdr = pdr_through(pdr_id, 0, 1);
            pdr.precedence = precedence;
            pdr.pdi.local_f_teid = Some(crate::n4_build::ParsedFTeid {
                teid: ul_teid,
                ipv4: Some(Ipv4Addr::new(127, 0, 0, 4)),
                ipv6: None,
                v4: true,
                v6: false,
                ch: false,
                chid: false,
                choose_id: None,
            });
            pdr
        };
        for (created, removed, matched) in [
            (vec![on_n3(0x401, 300)], vec![], 1),
            (vec![on_n3(0x400, 101)], vec![], 0x400),
            (vec![], vec![0x400, 0x401], 1),
        ] {
            let modified = PfcpSessionEvent::SessionModified {
                upf_seid: seid,
                dl_teid: None,
                gnb_addr: None,
                removed_pdr_ids: removed,
                removed_far_ids: Vec::new(),
                removed_qer_ids: Vec::new(),
                removed_urr_ids: Vec::new(),
                created_pdrs: created,
                created_fars: Vec::new(),
                created_qers: Vec::new(),
                created_urrs: Vec::new(),
                updated_pdrs: Vec::new(),
                updated_fars: Vec::new(),
                updated_qers: Vec::new(),
                updated_urrs: Vec::new(),
                removed_bar_ids: Vec::new(),
                updated_bars: Vec::new(),
                drop_buffered: false,
                refiltered_pdrs: Vec::new(),
            };
            handle_pfcp_session_event(&dp, modified).await;
            let m = session
                .match_tunnel_pdr(ul_teid, None, None)
                .expect("a PDR");
            assert_eq!(m.pdr_id, matched);
            assert!(dp.sessions.find_by_ul_teid(ul_teid).is_some());
        }
    }

    /// **#3267.** Of the PDRs on one TEID the one with the lowest precedence value takes a
    /// packet (TS 29.244 §5.2.1), whether the establishment or a modification created it.
    /// The TEID routes to the session until its last PDR on it is removed.
    #[tokio::test]
    async fn precedence_decides_between_old_and_new_uplink_pdrs_3267() {
        let dp = DataPlane::new(Arc::new(AtomicBool::new(false)));
        let seid = 0x2877;
        let mut established = i_upf_established(seid);
        let PfcpSessionEvent::SessionEstablished { pdrs, .. } = &mut established else {
            unreachable!()
        };
        pdrs[0].precedence = 100;
        let mut f_teid = pdrs[1].pdi.local_f_teid.clone().unwrap();
        f_teid.teid = 0x1450a;
        pdrs[0].pdi.local_f_teid = Some(f_teid);
        let first = pdrs[0].clone();
        handle_pfcp_session_event(&dp, established).await;
        let modify = |removed: &[u16], created: &[(u16, u32)]| PfcpSessionEvent::SessionModified {
            upf_seid: seid,
            dl_teid: None,
            gnb_addr: None,
            removed_pdr_ids: removed.to_vec(),
            removed_far_ids: Vec::new(),
            removed_qer_ids: Vec::new(),
            removed_urr_ids: Vec::new(),
            created_pdrs: created
                .iter()
                .map(|&(pdr_id, precedence)| {
                    let mut pdr = first.clone();
                    (pdr.pdr_id, pdr.precedence) = (pdr_id, precedence);
                    pdr
                })
                .collect(),
            created_fars: Vec::new(),
            created_qers: Vec::new(),
            created_urrs: Vec::new(),
            updated_pdrs: Vec::new(),
            updated_fars: Vec::new(),
            updated_qers: Vec::new(),
            updated_urrs: Vec::new(),
            removed_bar_ids: Vec::new(),
            updated_bars: Vec::new(),
            drop_buffered: false,
            refiltered_pdrs: Vec::new(),
        };
        let taker = || {
            let session = dp.sessions.find_by_ul_teid(0x1450a)?;
            let m = session.match_tunnel_pdr(0x1450a, None, None)?;
            Some(m.pdr_id)
        };
        assert_eq!(taker(), Some(1));
        let (before, after) = (99, 101);
        for (removed, created, expected) in [
            (vec![], vec![(3, after)], Some(1)),
            (vec![], vec![(4, before)], Some(4)),
            (vec![4], vec![], Some(1)),
            // The establishment's own PDR goes, the later one stays.
            (vec![1], vec![], Some(3)),
            (vec![3], vec![], None),
        ] {
            handle_pfcp_session_event(&dp, modify(&removed, &created)).await;
            assert_eq!(taker(), expected, "after -{removed:?} +{created:?}");
        }
        assert!(
            dp.sessions.find_by_ul_teid(0x1450a).is_none(),
            "no PDR detects on it"
        );
        let session = dp.sessions.find_by_seid(seid).unwrap();
        let n9 = session.match_tunnel_pdr(0x1450b, None, None).unwrap();
        assert_eq!(n9.pdr_id, 2, "the N9 tunnel has its own PDR");
        // The TEID can be another PDR's again.
        handle_pfcp_session_event(&dp, modify(&[], &[(5, before)])).await;
        assert_eq!(taker(), Some(5));
    }

    /// **#1450.** The data plane installs an I-UPF session with no UE address,
    /// routes its N9 F-TEID to the Core PDR, and provisions the UL PDR's Transport
    /// Delay Reporting; a null Transport Delay Reporting in an Update PDR
    /// deactivates it, and the session's deletion drops it.
    ///
    /// REVERT-VERIFIED: with the establishment requiring a UE address (the `iupf`
    /// arm removed), no session is installed; with the Core PDRs' F-TEIDs not bound,
    /// the N9 TEID finds no session.
    #[tokio::test]
    async fn an_i_upf_session_is_installed_with_its_n9_tunnel_and_transport_delay() {
        let dp = DataPlane::new(Arc::new(AtomicBool::new(false)));
        let seid = 0x1450;
        handle_pfcp_session_event(&dp, i_upf_established(seid)).await;
        let session = dp.sessions.find_by_seid(seid).expect("installed");
        assert_eq!(session.ue_ipv4(), None);
        let by_n9 = dp
            .sessions
            .find_by_ul_teid(0x1450b)
            .expect("N9 TEID routed");
        assert_eq!(by_n9.upf_seid, seid);
        let m = session
            .match_tunnel_pdr(0x1450b, None, None)
            .expect("a PDR");
        assert_eq!(
            (m.pdr_id, m.source_interface),
            (2, data_plane::SRC_INTF_CORE)
        );
        let m = session
            .match_tunnel_pdr(0x1450a, None, None)
            .expect("a PDR");
        assert_eq!(m.pdr_id, 1, "the N3 uplink");
        assert_eq!(
            dp.with_transport_delay(|m| m.pdr(seid, 1)).map(|c| c.peer),
            Some("10.45.0.7".parse().unwrap())
        );
        assert_eq!(dp.with_transport_delay(|m| m.pdr(seid, 2)), None);
        // Deactivated by an Update PDR with a null IE (§5.6.3).
        let modified = PfcpSessionEvent::SessionModified {
            upf_seid: seid,
            dl_teid: None,
            gnb_addr: None,
            removed_pdr_ids: Vec::new(),
            removed_far_ids: Vec::new(),
            removed_qer_ids: Vec::new(),
            removed_urr_ids: Vec::new(),
            created_pdrs: Vec::new(),
            created_fars: Vec::new(),
            created_qers: Vec::new(),
            created_urrs: Vec::new(),
            updated_pdrs: vec![crate::n4_build::ParsedUpdatePdr {
                pdr_id: 1,
                transport_delay_reporting: Some(None),
                ..Default::default()
            }],
            updated_fars: Vec::new(),
            updated_qers: Vec::new(),
            updated_urrs: Vec::new(),
            removed_bar_ids: Vec::new(),
            updated_bars: Vec::new(),
            drop_buffered: false,
            refiltered_pdrs: Vec::new(),
        };
        handle_pfcp_session_event(&dp, modified).await;
        assert_eq!(dp.with_transport_delay(|m| m.pdr(seid, 1)), None);
        assert!(!dp.transport_delay_active());
        // Provisioned again, then gone with the PDR (Remove PDR).
        handle_pfcp_session_event(&dp, i_upf_established(seid + 2)).await;
        assert!(dp.transport_delay_active());
        let removal = PfcpSessionEvent::SessionModified {
            upf_seid: seid + 2,
            dl_teid: None,
            gnb_addr: None,
            removed_pdr_ids: vec![1],
            removed_far_ids: Vec::new(),
            removed_qer_ids: Vec::new(),
            removed_urr_ids: Vec::new(),
            created_pdrs: Vec::new(),
            created_fars: Vec::new(),
            created_qers: Vec::new(),
            created_urrs: Vec::new(),
            updated_pdrs: Vec::new(),
            updated_fars: Vec::new(),
            updated_qers: Vec::new(),
            updated_urrs: Vec::new(),
            removed_bar_ids: Vec::new(),
            updated_bars: Vec::new(),
            drop_buffered: false,
            refiltered_pdrs: Vec::new(),
        };
        handle_pfcp_session_event(&dp, removal).await;
        assert!(!dp.transport_delay_active(), "gone with its PDR");
        // #2197 review M1: Remove PDR 2 (the Core PDR on the N9 F-TEID): the N9
        // TEID no longer routes to the session, the N3 one still does.
        handle_pfcp_session_event(&dp, i_upf_established(seid + 3)).await;
        assert_eq!(
            dp.sessions.find_by_ul_teid(0x1450b).map(|s| s.upf_seid),
            Some(seid + 3)
        );
        let remove_dl = PfcpSessionEvent::SessionModified {
            upf_seid: seid + 3,
            dl_teid: None,
            gnb_addr: None,
            removed_pdr_ids: vec![2],
            removed_far_ids: Vec::new(),
            removed_qer_ids: Vec::new(),
            removed_urr_ids: Vec::new(),
            created_pdrs: Vec::new(),
            created_fars: Vec::new(),
            created_qers: Vec::new(),
            created_urrs: Vec::new(),
            updated_pdrs: Vec::new(),
            updated_fars: Vec::new(),
            updated_qers: Vec::new(),
            updated_urrs: Vec::new(),
            removed_bar_ids: Vec::new(),
            updated_bars: Vec::new(),
            drop_buffered: false,
            refiltered_pdrs: Vec::new(),
        };
        handle_pfcp_session_event(&dp, remove_dl).await;
        assert!(
            dp.sessions.find_by_ul_teid(0x1450b).is_none(),
            "a stale N9 TEID routes nowhere"
        );
        assert!(dp.sessions.find_by_ul_teid(0x1450a).is_some());
        handle_pfcp_session_event(
            &dp,
            PfcpSessionEvent::SessionDeleted {
                upf_seid: seid + 3,
                ue_ipv4: None,
            },
        )
        .await;
        // Provisioned again, then gone with the session.
        handle_pfcp_session_event(&dp, i_upf_established(seid + 1)).await;
        assert!(dp.transport_delay_active());
        handle_pfcp_session_event(
            &dp,
            PfcpSessionEvent::SessionDeleted {
                upf_seid: seid + 1,
                ue_ipv4: None,
            },
        )
        .await;
        assert!(!dp.transport_delay_active());
    }

    /// **#1348, TS 29.244 §5.2.1 / §7.5.2.** A session is never visible without the
    /// rules its Establishment Request created. A reader spinning on the UE-IP map (as
    /// the data-plane loop does) while sessions are established must never find one
    /// whose DL FAR forwards when the SMF's says BUFF, nor one holding the invented
    /// match-all PDRs. Before #1348 the session was published with FORW-all defaults
    /// and the SMF's rules were written over them afterwards.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_session_is_never_visible_without_the_rules_its_establishment_created() {
        let dp = Arc::new(DataPlane::new(Arc::new(AtomicBool::new(false))));
        let ue = Ipv4Addr::new(10, 45, 13, 48);
        let stop = Arc::new(AtomicBool::new(false));
        // #1373: how often the reader has found a session, shared so the writer can
        // wait for it. The reader is a plain thread the scheduler may not run while
        // the writer establishes and removes 400 sessions; on a loaded CI runner it
        // once saw none, which proves nothing about the invariant. The writer now
        // waits for the reader to have started and, every `CHECKPOINT` sessions,
        // holds a session published until the reader has found it, so the reader
        // provably runs concurrently with the establishments.
        let seen = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let started = Arc::new(AtomicBool::new(false));
        let (reader_dp, reader_stop, reader_seen, reader_started) = (
            Arc::clone(&dp),
            Arc::clone(&stop),
            Arc::clone(&seen),
            Arc::clone(&started),
        );
        // #1373 review: stopped and joined on every exit, a failed bounded wait
        // included, so a failing test never leaves its reader spinning.
        struct Reader {
            stop: Arc<AtomicBool>,
            handle: Option<std::thread::JoinHandle<Vec<String>>>,
        }
        impl Reader {
            fn finish(mut self) -> Vec<String> {
                self.stop.store(true, Ordering::Relaxed);
                self.handle.take().expect("joined once").join().unwrap()
            }
        }
        impl Drop for Reader {
            fn drop(&mut self) {
                self.stop.store(true, Ordering::Relaxed);
                if let Some(handle) = self.handle.take() {
                    let _ = handle.join();
                }
            }
        }
        let reader_handle = std::thread::spawn(move || {
            let mut bad = Vec::new();
            reader_started.store(true, Ordering::Release);
            while !reader_stop.load(Ordering::Relaxed) {
                if let Some(sess) = reader_dp.sessions.find_by_ue_ip(ue) {
                    let fars = sess.fars.read().unwrap();
                    let dl_buffers = fars
                        .get(&2)
                        .is_some_and(|f| f.apply_action == data_plane::FAR_ACTION_BUFF);
                    let pdrs = sess.pdrs.read().unwrap().len();
                    if !dl_buffers || pdrs != 2 {
                        bad.push(format!(
                            "SEID {:#x}: FAR 2 {:?}, {pdrs} PDRs",
                            sess.upf_seid,
                            fars.get(&2).map(|f| f.apply_action)
                        ));
                    }
                    reader_seen.fetch_add(1, Ordering::AcqRel);
                }
            }
            bad
        });
        let reader = Reader {
            stop: Arc::clone(&stop),
            handle: Some(reader_handle),
        };

        // Wait for the reader to observe `predicate`, bounded so a broken reader fails
        // the test instead of hanging it.
        async fn wait_for(what: &str, predicate: impl Fn() -> bool) {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while !predicate() {
                assert!(
                    std::time::Instant::now() < deadline,
                    "timed out waiting for {what}"
                );
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        }
        wait_for("the reader to start", || started.load(Ordering::Acquire)).await;
        const CHECKPOINT: u64 = 50;
        for i in 0..400u64 {
            let seid = 0x1348_0000 + i;
            handle_pfcp_session_event(&dp, established_with_buffering_dl(seid, ue)).await;
            if i % CHECKPOINT == 0 {
                let before = seen.load(Ordering::Acquire);
                wait_for("the reader to find the published session", || {
                    seen.load(Ordering::Acquire) > before
                })
                .await;
            }
            dp.remove_session_from_pfcp(seid);
        }
        let bad = reader.finish();
        let seen = seen.load(Ordering::Acquire);
        assert!(
            seen >= 400 / CHECKPOINT,
            "the reader observed the sessions: {seen}"
        );
        assert!(
            bad.is_empty(),
            "observed {} of {seen} without their rules: {:?}",
            bad.len(),
            &bad[..bad.len().min(3)]
        );
    }

    /// **#1348.** Nothing forwards on defaults: an Establishment Request that created
    /// no PDR gives a session that matches no packet, and holds only the FARs the
    /// request created (before, invented PDRs 1/2 and FORW FARs 1/2).
    #[tokio::test]
    async fn an_establishment_with_no_pdr_forwards_nothing_on_invented_rules() {
        let dp = DataPlane::new(Arc::new(AtomicBool::new(false)));
        let ue = Ipv4Addr::new(10, 45, 13, 49);
        let PfcpSessionEvent::SessionEstablished {
            upf_seid,
            smf_seid,
            ue_ipv4,
            ul_teid,
            dl_teid,
            gnb_addr,
            fars,
            qers,
            urrs,
            bars,
            ..
        } = established_with_buffering_dl(0x1349, ue)
        else {
            unreachable!()
        };
        let only_dl: Vec<_> = fars.into_iter().filter(|f| f.far_id == 2).collect();
        handle_pfcp_session_event(
            &dp,
            PfcpSessionEvent::SessionEstablished {
                upf_seid,
                smf_seid,
                ue_ipv4,
                ue_ipv6: None,
                ul_teid,
                dl_teid,
                gnb_addr,
                pdrs: Vec::new(),
                fars: only_dl,
                qers,
                urrs,
                bars,
            },
        )
        .await;
        let sess = dp.sessions.find_by_ue_ip(ue).expect("established");
        assert!(sess.pdrs.read().unwrap().is_empty(), "no invented PDR");
        let fars = sess.fars.read().unwrap();
        assert_eq!(
            fars.keys().copied().collect::<Vec<_>>(),
            vec![2],
            "only the request's FAR"
        );
        assert_eq!(fars[&2].apply_action, data_plane::FAR_ACTION_BUFF);
    }

    /// #960 review, MAJOR 1: the PFCP -> data-plane FAR wiring carries an IPv6 gNB
    /// endpoint, on Create FAR at establishment, Create FAR on a modification and
    /// Update FAR. An IPv6-only OHC yields the IPv6 address (before #918 the FAR got no
    /// endpoint at all), and an OHC carrying both yields the IPv4 one (§8.2.56 leaves
    /// the choice to the UP function; the IPv4 N3 socket always exists).
    #[tokio::test]
    async fn create_and_update_far_carry_an_ipv6_ohc_into_the_data_plane() {
        use std::net::{IpAddr, Ipv6Addr};
        let v4 = Ipv4Addr::new(192, 0, 2, 10);
        let v6: Ipv6Addr = "2001:db8::10".parse().unwrap();
        let dp = DataPlane::new(Arc::new(AtomicBool::new(false)));
        let seid = 0x918;
        handle_pfcp_session_event(
            &dp,
            PfcpSessionEvent::SessionEstablished {
                upf_seid: seid,
                smf_seid: 0x1918,
                ue_ipv4: Some(Ipv4Addr::new(10, 45, 9, 18)),
                ue_ipv6: None,
                ul_teid: 0x100,
                dl_teid: 0x200,
                gnb_addr: None,
                pdrs: Vec::new(),
                fars: vec![
                    far_with_ohc(1, None, Some(v6)),
                    far_with_ohc(2, Some(v4), Some(v6)),
                ],
                qers: Vec::new(),
                urrs: Vec::new(),
                bars: Vec::new(),
            },
        )
        .await;
        let session = dp.sessions.find_by_seid(seid).expect("installed");
        let ohc = |id: u32| session.fars.read().unwrap()[&id].ohc_addr;
        assert_eq!(ohc(1), Some(IpAddr::V6(v6)), "Create FAR, IPv6-only OHC");
        assert_eq!(
            ohc(2),
            Some(IpAddr::V4(v4)),
            "Create FAR, dual OHC: IPv4 wins"
        );

        let v6b: Ipv6Addr = "2001:db8::20".parse().unwrap();
        handle_pfcp_session_event(
            &dp,
            PfcpSessionEvent::SessionModified {
                upf_seid: seid,
                dl_teid: None,
                gnb_addr: None,
                removed_pdr_ids: Vec::new(),
                removed_far_ids: Vec::new(),
                removed_qer_ids: Vec::new(),
                removed_urr_ids: Vec::new(),
                created_pdrs: Vec::new(),
                created_fars: vec![far_with_ohc(3, None, Some(v6b))],
                created_qers: Vec::new(),
                created_urrs: Vec::new(),
                updated_pdrs: Vec::new(),
                updated_fars: vec![
                    update_of(far_with_ohc(2, None, Some(v6b))),
                    update_of(far_with_ohc(1, Some(v4), Some(v6b))),
                ],
                updated_qers: Vec::new(),
                updated_urrs: Vec::new(),
                removed_bar_ids: Vec::new(),
                updated_bars: Vec::new(),
                drop_buffered: false,
                refiltered_pdrs: Vec::new(),
            },
        )
        .await;
        assert_eq!(
            ohc(3),
            Some(IpAddr::V6(v6b)),
            "Create FAR on a modification"
        );
        assert_eq!(ohc(2), Some(IpAddr::V6(v6b)), "Update FAR, IPv6-only OHC");
        assert_eq!(
            ohc(1),
            Some(IpAddr::V4(v4)),
            "Update FAR, dual OHC: IPv4 wins"
        );
    }

    /// #1629 review: a Session Modification that sets a FAR to BUFF with NOCP
    /// instructs the UP function to notify the first downlink packet (TS 29.244
    /// §5.2.3.1), so it starts a new buffering episode: the next buffered packet
    /// is a first one again, though a packet was buffered before. A BUFF without
    /// NOCP, or a FORW with no flush yet, does not re-arm.
    ///
    /// REVERT-VERIFIED: without the re-arm in the FAR loop, the packet after the
    /// BUFF|NOCP modification is not a first one.
    #[tokio::test]
    async fn a_buff_nocp_modification_starts_a_new_buffering_episode_1629() {
        let dp = DataPlane::new(Arc::new(AtomicBool::new(false)));
        let seid = 0x1629;
        let far = |apply_action: u16| crate::n4_build::ParsedCreateFar {
            far_id: 2,
            apply_action,
            ..Default::default()
        };
        handle_pfcp_session_event(
            &dp,
            PfcpSessionEvent::SessionEstablished {
                upf_seid: seid,
                smf_seid: 0x1629,
                ue_ipv4: Some(Ipv4Addr::new(10, 45, 16, 29)),
                ue_ipv6: None,
                ul_teid: 0x1629,
                dl_teid: 0,
                gnb_addr: None,
                pdrs: vec![crate::n4_build::ParsedCreatePdr {
                    pdr_id: 9,
                    pdi: crate::n4_build::ParsedPdi {
                        source_interface: data_plane::SRC_INTF_CORE,
                        ..Default::default()
                    },
                    far_id: Some(2),
                    ..Default::default()
                }],
                fars: vec![far(data_plane::FAR_ACTION_BUFF)],
                qers: Vec::new(),
                urrs: Vec::new(),
                bars: Vec::new(),
            },
        )
        .await;
        let modify = |f| PfcpSessionEvent::SessionModified {
            upf_seid: seid,
            dl_teid: None,
            gnb_addr: None,
            removed_pdr_ids: Vec::new(),
            removed_far_ids: Vec::new(),
            removed_qer_ids: Vec::new(),
            removed_urr_ids: Vec::new(),
            created_pdrs: Vec::new(),
            created_fars: Vec::new(),
            created_qers: Vec::new(),
            created_urrs: Vec::new(),
            updated_pdrs: Vec::new(),
            updated_fars: vec![update_of(f)],
            updated_qers: Vec::new(),
            updated_urrs: Vec::new(),
            removed_bar_ids: Vec::new(),
            updated_bars: Vec::new(),
            drop_buffered: false,
            refiltered_pdrs: Vec::new(),
        };
        let first = |n: u8| push_first(&dp, seid, n);

        assert!(first(1), "the create's BUFF FAR: the first packet");
        assert!(!first(2), "the same episode");
        handle_pfcp_session_event(&dp, modify(far(data_plane::FAR_ACTION_BUFF))).await;
        assert!(
            !first(3),
            "BUFF without NOCP asks for no report: no new episode"
        );
        handle_pfcp_session_event(
            &dp,
            modify(far(
                data_plane::FAR_ACTION_BUFF | data_plane::FAR_ACTION_NOCP
            )),
        )
        .await;
        // #1631: a new episode, whose first packets are the three already buffered;
        // they take its one report at the modification
        // (`a_buff_nocp_modification_reports_the_packets_already_buffered_1631`).
        assert!(
            !first(4),
            "BUFF|NOCP: a new episode, already reported for the buffered packets"
        );
        assert_eq!(
            dp.dl_buffers.len(seid),
            4,
            "the packets buffered before stay buffered"
        );
        // With nothing buffered, the next packet is the episode's first.
        dp.dl_buffers.clear(seid);
        handle_pfcp_session_event(
            &dp,
            modify(far(
                data_plane::FAR_ACTION_BUFF | data_plane::FAR_ACTION_NOCP
            )),
        )
        .await;
        assert!(
            first(5),
            "BUFF|NOCP: a new episode, this packet is a first one"
        );
        assert!(!first(6), "and only one");
    }

    /// #1631 (#1635 review m3): a Session Modification that sets a FAR to BUFF|NOCP
    /// while packets are already buffered reports them at once, in one Downlink Data
    /// Report naming the FAR's core PDR. The packets are the episode's first, so the
    /// next packet does not report again. With an empty buffer, or with the buffer
    /// discarded by the same modification (DROBU), nothing is reported until a packet
    /// arrives.
    ///
    /// REVERT-VERIFIED: without the backlog report, no report follows the
    /// modification; with the claim not taking the episode, the next packet reports a
    /// second time; with the report before DROBU, the discarded buffer is reported.
    #[tokio::test]
    async fn a_buff_nocp_modification_reports_the_packets_already_buffered_1631() {
        let dp = DataPlane::new(Arc::new(AtomicBool::new(false)));
        let seid = 0x1631;
        let far = |apply_action: u16| crate::n4_build::ParsedCreateFar {
            far_id: 2,
            apply_action,
            ..Default::default()
        };
        let core_pdr = crate::n4_build::ParsedCreatePdr {
            pdr_id: 9,
            precedence: 100,
            pdi: crate::n4_build::ParsedPdi {
                source_interface: data_plane::SRC_INTF_CORE,
                ..Default::default()
            },
            far_id: Some(2),
            ..Default::default()
        };
        handle_pfcp_session_event(
            &dp,
            PfcpSessionEvent::SessionEstablished {
                upf_seid: seid,
                smf_seid: 0x1631_0000,
                ue_ipv4: Some(Ipv4Addr::new(10, 45, 16, 31)),
                ue_ipv6: None,
                ul_teid: 0x1631,
                dl_teid: 0,
                gnb_addr: None,
                pdrs: vec![core_pdr],
                fars: vec![far(data_plane::FAR_ACTION_BUFF)],
                qers: Vec::new(),
                urrs: Vec::new(),
                bars: Vec::new(),
            },
        )
        .await;
        let (tx, mut reports) = tokio::sync::mpsc::channel(16);
        dp.set_report_channel(tx);
        let modify = |drop_buffered: bool| PfcpSessionEvent::SessionModified {
            upf_seid: seid,
            dl_teid: None,
            gnb_addr: None,
            removed_pdr_ids: Vec::new(),
            removed_far_ids: Vec::new(),
            removed_qer_ids: Vec::new(),
            removed_urr_ids: Vec::new(),
            created_pdrs: Vec::new(),
            created_fars: Vec::new(),
            created_qers: Vec::new(),
            created_urrs: Vec::new(),
            updated_pdrs: Vec::new(),
            updated_fars: vec![update_of(far(
                data_plane::FAR_ACTION_BUFF | data_plane::FAR_ACTION_NOCP
            ))],
            updated_qers: Vec::new(),
            updated_urrs: Vec::new(),
            removed_bar_ids: Vec::new(),
            updated_bars: Vec::new(),
            drop_buffered,
            refiltered_pdrs: Vec::new(),
        };
        let mut drain = || {
            let mut out = Vec::new();
            while let Ok(event) = reports.try_recv() {
                out.push(event);
            }
            out
        };

        // Buffered under the create's BUFF (no NOCP): nothing was reported.
        for n in [1, 2] {
            dp.dl_buffers
                .push(seid, (2, None), &[n], 512, std::time::Instant::now());
        }
        handle_pfcp_session_event(&dp, modify(false)).await;
        let got = drain();
        assert_eq!(got.len(), 1, "one report for the backlog: {got:?}");
        assert!(
            matches!(
                got[0],
                data_plane::UpfReportEvent::DownlinkDataReport {
                    upf_seid: 0x1631,
                    smf_seid: 0x1631_0000,
                    pdr_id: 9,
                    ..
                }
            ),
            "{got:?}"
        );
        assert!(
            !push_first(&dp, seid, 3),
            "the backlog took the episode's report"
        );

        // The buffer discarded by the same modification: nothing to report.
        handle_pfcp_session_event(&dp, modify(true)).await;
        assert!(drain().is_empty(), "a discarded buffer is not reported");
        assert!(
            push_first(&dp, seid, 4),
            "the episode's report is still owed to the next packet"
        );

        // An empty buffer: the next packet reports, as before.
        dp.dl_buffers.clear(seid);
        handle_pfcp_session_event(&dp, modify(false)).await;
        assert!(drain().is_empty(), "nothing buffered, nothing reported");
        assert!(push_first(&dp, seid, 5));
    }

    /// #953 review (minor): an Update URR that CARRIES a Measurement Method changes
    /// whether the URR measures time (DURAT, TS 29.244 Table 7.5.4.4-1); one that does
    /// not leaves it as it was. An absent IE parses as `measure_duration == false`, so
    /// applying it unconditionally would switch Duration reporting off.
    #[tokio::test]
    async fn an_update_urr_changes_durat_only_when_it_carries_a_measurement_method() {
        let dp = DataPlane::new(Arc::new(AtomicBool::new(false)));
        let seid = 0x818;
        let urr = |present: bool, durat: bool| crate::n4_build::ParsedCreateUrr {
            urr_id: 1,
            measurement_method_present: present,
            measure_duration: durat,
            measure_volume: true,
            ..Default::default()
        };
        handle_pfcp_session_event(
            &dp,
            PfcpSessionEvent::SessionEstablished {
                upf_seid: seid,
                smf_seid: 0x1818,
                ue_ipv4: Some(Ipv4Addr::new(10, 45, 8, 18)),
                ue_ipv6: None,
                ul_teid: 0x100,
                dl_teid: 0x200,
                gnb_addr: None,
                pdrs: Vec::new(),
                fars: Vec::new(),
                qers: Vec::new(),
                urrs: vec![urr(true, true)],
                bars: Vec::new(),
            },
        )
        .await;
        let session = dp.sessions.find_by_seid(seid).expect("installed");
        let durat = || session.urrs.read().unwrap()[&1].measures_duration();
        assert!(durat(), "created with DURAT");

        let modify = |u| PfcpSessionEvent::SessionModified {
            upf_seid: seid,
            dl_teid: None,
            gnb_addr: None,
            removed_pdr_ids: Vec::new(),
            removed_far_ids: Vec::new(),
            removed_qer_ids: Vec::new(),
            removed_urr_ids: Vec::new(),
            created_pdrs: Vec::new(),
            created_fars: Vec::new(),
            created_qers: Vec::new(),
            created_urrs: Vec::new(),
            updated_pdrs: Vec::new(),
            updated_fars: Vec::new(),
            updated_qers: Vec::new(),
            updated_urrs: vec![u],
            removed_bar_ids: Vec::new(),
            updated_bars: Vec::new(),
            drop_buffered: false,
            refiltered_pdrs: Vec::new(),
        };
        handle_pfcp_session_event(&dp, modify(urr(false, false))).await;
        assert!(
            durat(),
            "no Measurement Method in the Update URR: DURAT unchanged"
        );
        handle_pfcp_session_event(&dp, modify(urr(true, false))).await;
        assert!(!durat(), "a volume-only Measurement Method turns DURAT off");
        handle_pfcp_session_event(&dp, modify(urr(true, true))).await;
        assert!(durat(), "and DURAT back on");
    }
}
