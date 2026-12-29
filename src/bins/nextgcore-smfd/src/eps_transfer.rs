//! The EPS PDN connection of a PDU session that moves to EPS over N26 (#2736): the answer to
//! Nsmf_PDUSession_ContextRequest (TS 29.502 §5.2.2.6, TS 23.502 §4.11.1.2.1 and §4.11.1.3.2).
//!
//! The container is the PDN Connection IE of TS 29.274 Table 7.3.6-2, with its header. The AMF
//! passes it on to the MME unchanged (Table 7.3.6-3 NOTE 5).

use std::net::{IpAddr, Ipv4Addr};

use nextgcore_gtp::v2::{
    Gtp2AmbrIe, Gtp2ApnIe, Gtp2BearerContextIe, Gtp2BearerQosIe, Gtp2EbiIe, Gtp2FTeidIe, Gtp2Ie,
    Gtp2IeType, Gtp2PdnConnectionIe,
};
use serde_json::Value;

use crate::context::{PduSessionType, PolicyBinding, Qos, SmfBearer, SmfSess};
use crate::eps_flow_changes::{self, Wanted};
use crate::gtp_build::gtp2_f_teid_interface::{S5_S8_PGW_GTP_C, S5_S8_PGW_GTP_U};
use crate::gtp_build::with_ue_interface_id;
use crate::{eps_bearer, eps_flows, eps_tft, eps_to_5gs, gsm_build, n2_transfer, up_security};

/// PDN types without an IP address (TS 29.274 Table 8.34-1).
const PDN_TYPE_NON_IP: u8 = 4;
const PDN_TYPE_ETHERNET: u8 = 5;

/// What an SmContextRetrieveData (TS 29.502 §6.1.6.2.7) asks for.
#[derive(Debug, Default)]
pub(crate) struct Asked {
    /// Not the EPS PDN connection but the SM context or the AF coordination information.
    pub other_type: bool,
    /// `targetMmeCap`: the MME takes non-IP, or Ethernet, PDN connections.
    non_ip: bool,
    ethernet: bool,
    /// `notToTransferEbiList`.
    kept_back: Vec<u64>,
}

impl Asked {
    pub(crate) fn of(body: Option<&str>) -> Self {
        let body: Value = body
            .and_then(|b| serde_json::from_str(b).ok())
            .unwrap_or_default();
        let mme = &body["targetMmeCap"];
        Self {
            other_type: matches!(
                body["smContextType"].as_str(),
                Some("SM_CONTEXT" | "AF_COORDINATION_INFO")
            ),
            non_ip: mme["nonIpSupported"] == true,
            ethernet: mme["ethernetSupported"] == true,
            kept_back: (body["notToTransferEbiList"]
                .as_array()
                .into_iter()
                .flatten())
            .filter_map(Value::as_u64)
            .collect(),
        }
    }

    fn keeps_back(&self, ebi: u8) -> bool {
        self.kept_back.contains(&ebi.into())
    }

    /// The PDN type to state for a session without an IP address (TS 29.502 §5.2.2.6.1 step
    /// 2a). `Err` when the MME takes neither type.
    fn pdn_type(&self, session: PduSessionType) -> Result<Option<u8>, Refused> {
        match session {
            PduSessionType::Ethernet if self.ethernet => Ok(Some(PDN_TYPE_ETHERNET)),
            PduSessionType::Ethernet | PduSessionType::Unstructured if self.non_ip => {
                Ok(Some(PDN_TYPE_NON_IP))
            }
            PduSessionType::Ethernet | PduSessionType::Unstructured => Err(Refused::Mme(
                "the target MME does not support the type of the PDU session",
            )),
            PduSessionType::Ipv4 | PduSessionType::Ipv6 | PduSessionType::Ipv4v6 => Ok(None),
        }
    }
}

/// Why a session with an EPS bearer ID does not move (TS 29.502 Table 6.1.3.3.4.4.2-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refused {
    /// The AMF keeps the default bearer back, and with it the whole session.
    DefaultBearer,
    /// The session has no equivalent that the MME could take.
    Mme(&'static str),
}

impl Refused {
    /// The application error and its detail; the status is 403.
    pub(crate) fn cause(self) -> (&'static str, &'static str) {
        match self {
            Self::DefaultBearer => (
                "DEFAULT_EBI_NOT_TRANSFERRED",
                "the EBI of the default QoS flow is in notToTransferEbiList",
            ),
            Self::Mme(why) => ("TARGET_MME_CAPABILITY", why),
        }
    }
}

/// The address of this PGW-C on S5/S8. `None` when it has none to give to an MME.
pub(crate) fn pgw_c_address() -> Option<IpAddr> {
    let address = crate::gtp_path::s5s8_server()?.local_addr().ip();
    (!address.is_unspecified()).then_some(address)
}

/// The PDN Connection IE of a session. `uplink` is the UPF's tunnel for it. `None` when the
/// session has no EPS bearer ID, so there is no PDN connection to describe.
pub(crate) fn pdn_connection(
    sess: &SmfSess,
    binding: &PolicyBinding,
    uplink: Option<(u32, [u8; 4])>,
    pgw_c: Option<IpAddr>,
    asked: &Asked,
) -> Result<Option<Gtp2Ie>, Refused> {
    let Some(default_ebi) = binding.mapped_eps_bearer_id else {
        return Ok(None);
    };
    if asked.keeps_back(default_ebi) {
        return Err(Refused::DefaultBearer);
    }
    // #2666. Whether the UE has User Plane Integrity Protection with EPS is not known here, so
    // `upipSupported` alone does not help.
    if up_security::integrity_required(binding.up_security) {
        return Err(Refused::Mme(
            "the session requires integrity protection of the user plane",
        ));
    }
    let default_qos = default_bearer_qos(binding.five_qi, binding.arp_priority_level).ok_or(
        Refused::Mme("the default QoS flow has no equivalent EPS bearer"),
    )?;
    let pdn_type = asked.pdn_type(sess.session_type)?;
    let Some(pgw_c) = pgw_c else {
        log::warn!("A session cannot move to EPS: smf.gtpc.server has no address for an MME");
        return Err(Refused::Mme("this SMF has no S5/S8 interface"));
    };
    let Some(uplink) = uplink else {
        return Err(Refused::Mme("the session has no user plane"));
    };

    let mut pdn = Gtp2PdnConnectionIe::new();
    pdn.add_ie(Gtp2ApnIe::from_string(&full_apn(binding)).to_ie(0));
    if pdn_type.is_none() {
        let mut address = |instance, octets: &[u8]| {
            let ie = Gtp2Ie::from_slice(Gtp2IeType::IpAddress as u8, instance, octets);
            pdn.add_ie(ie);
        };
        let ue = sess.address();
        if let Some(v4) = ue.v4 {
            address(0, &v4.octets());
        }
        // #3542
        if let Some(prefix) = ue.v6 {
            address(1, &with_ue_interface_id(prefix).octets());
        }
    }
    pdn.add_ie(Gtp2EbiIe::new(default_ebi).to_ie(0));
    // The TEID by which the SGW's Modify Bearer Request finds the session.
    pdn.add_ie(f_teid(S5_S8_PGW_GTP_C, sess.smf_n4_teid, pgw_c).to_ie(0));

    let uplink = (uplink.0, Ipv4Addr::from(uplink.1));
    pdn.add_ie(bearer(default_ebi, uplink, &default_qos, None).to_ie(0));
    // #3801: the QoS flows that the AMF gave an EPS bearer.
    for b in eps_flows::bearers(&binding.pcc_sdf, &binding.qos_flows) {
        let Some(ebi) = b.flow.ebi.filter(|e| !asked.keeps_back(*e)) else {
            continue;
        };
        if let Some((qos, tft)) = gtp_qos(&b.qos()).zip(b.tft()) {
            pdn.add_ie(bearer(ebi, uplink, &qos, Some(&tft)).to_ie(0));
        }
    }
    // A session that came from EPS has its dedicated bearers.
    let mut bearers = eps_to_5gs::session_bearers(sess);
    bearers.retain(|b| !b.is_of_qos_flow);
    for b in bearers {
        let Some(ebi) = b.assigned_ebi().filter(|e| *e != default_ebi) else {
            continue;
        };
        if asked.keeps_back(ebi) {
            continue;
        }
        match dedicated(&b, ebi, uplink) {
            Some(ie) => pdn.add_ie(ie.to_ie(0)),
            None => log::warn!("EPS bearer {ebi} stays in 5GS: it has no valid QCI or TFT"),
        }
    }
    let ambr = Gtp2AmbrIe::new(
        ambr_kbps(binding.ambr_ul_bps),
        ambr_kbps(binding.ambr_dl_bps),
    );
    pdn.add_ie(ambr.to_ie(0));
    if let Some(pdn_type) = pdn_type {
        let ie = Gtp2Ie::from_slice(Gtp2IeType::PdnType as u8, 0, &[pdn_type]);
        pdn.add_ie(ie);
    }
    Ok(Some(pdn.to_ie(0)))
}

/// The QoS flows as the MME gets them with [`pdn_connection`].
pub(crate) fn given_flows(binding: &PolicyBinding, asked: &Asked) -> Vec<Wanted> {
    let mut flows = eps_flow_changes::wanted_bearers(binding, &[]);
    for flow in &mut flows {
        flow.ebi.take_if(|ebi| asked.keeps_back(*ebi));
    }
    flows
}

/// The QoS of the EPS bearer that the default QoS flow is. `None` for a flow that cannot be one.
pub(crate) fn default_bearer_qos(five_qi: u8, arp_priority_level: u8) -> Option<Gtp2BearerQosIe> {
    let qci = gsm_build::qci_for_5qi(five_qi)
        .filter(|_| crate::qos_flow::is_gbr(five_qi) != Some(true))?;
    let arp = n2_transfer::Arp::default_flow(arp_priority_level);
    Some(Gtp2BearerQosIe {
        // They are disable flags (TS 29.274 §8.15).
        pci: !arp.may_trigger_pre_emption,
        pl: arp.priority_level,
        pvi: !arp.pre_emptable,
        qci,
        mbr_ul: 0,
        mbr_dl: 0,
        gbr_ul: 0,
        gbr_dl: 0,
    })
}

/// The Bearer Context of Table 7.3.6-3.
fn bearer(
    ebi: u8,
    pgw_u: (u32, Ipv4Addr),
    qos: &Gtp2BearerQosIe,
    tft: Option<&[u8]>,
) -> Gtp2BearerContextIe {
    let mut context = Gtp2BearerContextIe::new();
    context.set_ebi(ebi);
    if let Some(tft) = tft {
        context.add_ie(Gtp2Ie::from_slice(Gtp2IeType::BearerTft as u8, 0, tft));
    }
    // There is no SGW in 5GS: the reserved value.
    context.set_fteid(0, &Gtp2PdnConnectionIe::n26_reserved_sgw_fteid());
    context.set_fteid(1, &f_teid(S5_S8_PGW_GTP_U, pgw_u.0, pgw_u.1.into()));
    context.set_bearer_qos(qos);
    context
}

/// The Bearer QoS of a dedicated bearer. `None` for a 5QI without a QCI.
fn gtp_qos(qos: &Qos) -> Option<Gtp2BearerQosIe> {
    Some(Gtp2BearerQosIe {
        pci: qos.arp_preempt_cap,
        pl: qos.arp_priority_level.clamp(1, 15),
        pvi: qos.arp_preempt_vuln,
        qci: gsm_build::qci_for_5qi(qos.index)?,
        mbr_ul: kbps(qos.mbr_uplink),
        mbr_dl: kbps(qos.mbr_downlink),
        gbr_ul: kbps(qos.gbr_uplink),
        gbr_dl: kbps(qos.gbr_downlink),
    })
}

fn dedicated(b: &SmfBearer, ebi: u8, session: (u32, Ipv4Addr)) -> Option<Gtp2BearerContextIe> {
    let filters = eps_bearer::stored_filters(b);
    let tft = (!filters.is_empty())
        .then(|| eps_tft::encode(eps_tft::op::CREATE_NEW_TFT, &filters))?
        .ok()?;
    let qos = gtp_qos(&b.qos)?;
    let own = b.pgw_s5u_addr.map(|address| (b.pgw_s5u_teid, address));
    Some(bearer(ebi, own.unwrap_or(session), &qos, Some(&tft)))
}

fn f_teid(interface: u8, teid: u32, address: IpAddr) -> Gtp2FTeidIe {
    match address {
        IpAddr::V4(a) => Gtp2FTeidIe::new_ipv4(interface, teid, a.octets()),
        IpAddr::V6(a) => Gtp2FTeidIe::new_ipv6(interface, teid, a.octets()),
    }
}

/// The APN with its Operator Identifier (TS 29.274 §8.6, TS 23.003 §9.1.2): the DNN's own, else
/// that of the PLMN that serves the session.
fn full_apn(binding: &PolicyBinding) -> String {
    let dnn = &binding.dnn;
    match (crate::event_exposure::split_dnn(dnn).1, &binding.nsac_plmn) {
        (None, Some((mcc, mnc))) => format!("{dnn}.mnc{mnc:0>3}.mcc{mcc}.gprs"),
        _ => dnn.clone(),
    }
}

/// Bit/s as the kbit/s of TS 29.274, rounded up: a bearer must not get less than it had.
fn kbps(bps: u64) -> u64 {
    bps.div_ceil(1000)
}

fn ambr_kbps(bps: u64) -> u32 {
    u32::try_from(kbps(bps)).unwrap_or(u32::MAX)
}
