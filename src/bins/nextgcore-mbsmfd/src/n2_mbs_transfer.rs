//! The N2 MBS SM transfers the MB-SMF builds and parses (TS 38.413 §9.3.5),
//! on the NGAP codec generated from the TS 38.413 ASN.1 (`nextgcore-ngap-gen`,
//! #417).
//!
//! The MB-SMF answers an AMF's ContextUpdate with an MBS Distribution Setup
//! Response Transfer (§9.3.5.8) or Setup Unsuccessful Transfer (§9.3.5.9), and
//! reads the TMGI out of the Setup Request (§9.3.5.7) and Release Request
//! (§9.3.5.10) Transfers it is sent. It also reads the tunnels NG-RAN nodes give in
//! these and in the answers to a broadcast session (#3118). No generated type leaks
//! past this module.
//!
//! Before #417 these went through `nextgcore-ngap`'s hand-written
//! `mbs_transfer` codec. The tests below pin every builder byte for byte, and
//! every parser, against octets derived by hand from TS 38.413 and X.691
//! (`golden`), not against either encoder.

use crate::n4mb_rules::Tunnel;
use crate::service_info::MbsQosFlow;
use nextgcore_core::plmn::PlmnDigits;
use nextgcore_ngap_gen::generated as g;
use std::net::IpAddr;

/// A TMGI as its two halves: the PLMN identity (TS 24.008 BCD) and the MBS
/// Service ID.
pub(crate) type NgapTmgi = ([u8; 3], [u8; 3]);

/// A transfer that could not be built or parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TransferError(String);

impl std::fmt::Display for TransferError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TransferError {}

fn encode<T: asn1_codecs::aper::AperCodec>(
    what: &str,
    transfer: &T,
) -> Result<Vec<u8>, TransferError> {
    nextgcore_ngap_gen::encode_contained(transfer)
        .map_err(|e| TransferError(format!("{what}: {e:?}")))
}

/// `Criticality` index of `reject`.
const CRITICALITY_REJECT: u8 = 0;

/// Decode a transfer, skipping protocol extensions the schema does not know.
/// An unknown extension marked `reject` refuses the transfer (TS 38.413
/// §10.3.4.1); `ignore` and `notify` are skipped. That is what the hand-written
/// decoder did with an extension it did not model.
fn decode<T: asn1_codecs::aper::AperCodec>(
    what: &str,
    bytes: &[u8],
) -> Result<T::Output, TransferError> {
    let (value, unknown) = nextgcore_ngap_gen::decode_contained_with_unknown_ies::<T>(bytes)
        .map_err(|e| TransferError(format!("{what}: {e:?}")))?;
    if let Some(u) = unknown
        .iter()
        .find(|u| u.criticality == Some(CRITICALITY_REJECT))
    {
        return Err(TransferError(format!(
            "{what}: protocol extension {} is not comprehended and its criticality is reject",
            u.id
        )));
    }
    if !unknown.is_empty() {
        log::debug!(
            "{what}: skipped {} protocol extension(s) this schema does not define (ids {:?})",
            unknown.len(),
            unknown.iter().map(|u| u.id).collect::<Vec<_>>()
        );
    }
    Ok(value)
}

/// The TMGI has the MBS Service ID first and the PLMN after it (TS 38.413 §9.3.1.206, TS
/// 24.008 §10.5.6.13).
fn session_id((plmn, service): NgapTmgi) -> g::MBS_SessionID {
    let mut tmgi = service.to_vec();
    tmgi.extend_from_slice(&plmn);
    g::MBS_SessionID {
        tmgi: g::TMGI(tmgi),
        nid: None,
        ie_extensions: None,
    }
}

fn tmgi_of(what: &str, id: &g::MBS_SessionID) -> Result<NgapTmgi, TransferError> {
    // TMGI ::= OCTET STRING (SIZE(6)), which the codec enforces on decode.
    let t = &id.tmgi.0;
    let (service, plmn) = (t.get(..3), t.get(3..6));
    match (plmn, service) {
        (Some(p), Some(s)) if t.len() == 6 => Ok((
            p.try_into().expect("3 octets"),
            s.try_into().expect("3 octets"),
        )),
        _ => Err(TransferError(format!("{what}: TMGI is not 6 octets"))),
    }
}

fn transport_layer_address(address: IpAddr) -> g::TransportLayerAddress {
    let octets = match address {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    };
    g::TransportLayerAddress(
        (0..octets.len() * 8)
            .map(|i| octets[i / 8] & (0x80 >> (i % 8)) != 0)
            .collect(),
    )
}

/// Shared NG-U Multicast TNL Information (TS 38.413 §9.3.2.16): the LL SSM
/// (destination and source) and the common GTP-TEID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SharedMulticastTunnel {
    pub multicast_address: IpAddr,
    pub source_address: IpAddr,
    pub teid: u32,
}

/// QFI is `INTEGER (0..63, ...)`; the codec would encode a larger value as an
/// extension, which no 5GS node can hold. The hand-written encoder refused it.
const MAX_QFI: u8 = 63;

/// `MBS-DistributionSetupResponseTransfer` (TS 38.413 §9.3.5.8): no MBS Area
/// Session ID, the shared multicast tunnel if there is one, the session's QoS flows, and
/// whether the session is active.
pub(crate) fn setup_response_transfer(
    tmgi: NgapTmgi,
    tunnel: Option<SharedMulticastTunnel>,
    flows: &[MbsQosFlow],
    active: bool,
) -> Result<Vec<u8>, TransferError> {
    const WHAT: &str = "MBS-DistributionSetupResponseTransfer";
    let flows = qos_flow_list(WHAT, flows)?;
    encode(
        WHAT,
        &g::MBS_DistributionSetupResponseTransfer {
            mbs_session_id: session_id(tmgi),
            mbs_area_session_id: None,
            shared_ngu_multicast_tnl_information: tunnel.map(|tunnel| {
                g::SharedNGU_MulticastTNLInformation {
                    ip_multicast_address: transport_layer_address(tunnel.multicast_address),
                    ip_source_address: transport_layer_address(tunnel.source_address),
                    gtp_teid: g::GTP_TEID(tunnel.teid.to_be_bytes().to_vec()),
                    ie_extensions: None,
                }
            }),
            mbs_qo_s_flows_to_be_setup_list: flows,
            mbs_session_status: g::MBSSessionStatus(if active {
                g::MBSSessionStatus::ACTIVATED
            } else {
                g::MBSSessionStatus::DEACTIVATED
            }),
            mbs_service_area: None,
            ie_extensions: None,
        },
    )
}

/// The MBS QoS Flows To Be Setup List (TS 38.413 §9.3.1.236) for `flows`.
fn qos_flow_list(
    what: &str,
    flows: &[MbsQosFlow],
) -> Result<g::MBS_QoSFlowsToBeSetupList, TransferError> {
    if flows.is_empty() {
        return Err(TransferError(format!("{what}: no QoS flow")));
    }
    if let Some(f) = flows.iter().find(|f| f.qfi > MAX_QFI) {
        return Err(TransferError(format!("{what}: QFI {} > {MAX_QFI}", f.qfi)));
    }
    Ok(g::MBS_QoSFlowsToBeSetupList(
        flows.iter().map(mbs_qos_flow).collect(),
    ))
}

/// One MBS QoS flow with a standardized or pre-configured 5QI.
fn mbs_qos_flow(flow: &MbsQosFlow) -> g::MBS_QoSFlowsToBeSetupItem {
    // An MBS session has no uplink user plane; the uplink rates are mandatory in
    // the IE (TS 38.413 §9.3.1.10).
    let gbr_qos_information = flow.gbr.map(|gbr| g::GBR_QosInformation {
        maximum_flow_bit_rate_dl: nextgcore_ngap_gen::bit_rate(gbr.maximum),
        maximum_flow_bit_rate_ul: nextgcore_ngap_gen::bit_rate(0),
        guaranteed_flow_bit_rate_dl: nextgcore_ngap_gen::bit_rate(gbr.guaranteed),
        guaranteed_flow_bit_rate_ul: nextgcore_ngap_gen::bit_rate(0),
        notification_control: None,
        maximum_packet_loss_rate_dl: None,
        maximum_packet_loss_rate_ul: None,
        ie_extensions: None,
    });
    g::MBS_QoSFlowsToBeSetupItem {
        mb_sqos_flow_identifier: g::QosFlowIdentifier(flow.qfi),
        mb_sqos_flow_level_qos_parameters: g::QosFlowLevelQosParameters {
            qos_characteristics: g::QosCharacteristics::NonDynamic5QI(g::NonDynamic5QIDescriptor {
                five_qi: g::FiveQI(flow.five_qi),
                priority_level_qos: None,
                averaging_window: flow
                    .gbr
                    .and_then(|gbr| gbr.averaging_window)
                    .map(g::AveragingWindow),
                maximum_data_burst_volume: None,
                ie_extensions: None,
            }),
            allocation_and_retention_priority: g::AllocationAndRetentionPriority {
                priority_level_arp: g::PriorityLevelARP(flow.arp.priority_level),
                pre_emption_capability: g::Pre_emptionCapability(if flow.arp.may_preempt {
                    g::Pre_emptionCapability::MAY_TRIGGER_PRE_EMPTION
                } else {
                    g::Pre_emptionCapability::SHALL_NOT_TRIGGER_PRE_EMPTION
                }),
                pre_emption_vulnerability: g::Pre_emptionVulnerability(if flow.arp.preemptable {
                    g::Pre_emptionVulnerability::PRE_EMPTABLE
                } else {
                    g::Pre_emptionVulnerability::NOT_PRE_EMPTABLE
                }),
                ie_extensions: None,
            },
            gbr_qos_information,
            reflective_qos_attribute: None,
            additional_qos_flow_information: None,
            ie_extensions: None,
        },
        ie_extensions: None,
    }
}

/// `MBSSessionSetupOrModRequestTransfer` (TS 38.413 §9.3.5.x,
/// `ngap-17.9.asn:7425`): the N2 MBS SM container of a broadcast
/// Namf_MBSBroadcast_ContextCreate (TS 23.247 §7.3.1 step 2: "N2 SM information
/// ([LL SSM], 5G QoS Profile)"), #1796. Carries the session's MBS QoS flows.
/// The LL SSM (`MBS-SessionTNLInfo5GC`) is optional and not included: without
/// it the NG-RAN uses N3mb unicast transport (step 5b).
pub(crate) fn setup_or_mod_request_transfer(
    flows: &[MbsQosFlow],
) -> Result<Vec<u8>, TransferError> {
    const WHAT: &str = "MBSSessionSetupOrModRequestTransfer";
    let flows = qos_flow_list(WHAT, flows)?;
    encode(
        WHAT,
        &g::MBSSessionSetupOrModRequestTransfer {
            protocol_i_es: g::MBSSessionSetupOrModRequestTransferProtocolIEs(vec![
                g::MBSSessionSetupOrModRequestTransferProtocolIEs_Entry {
                    id: g::ProtocolIE_ID(g::ID_MBS_QO_S_FLOWS_TO_BE_SETUP_MOD_LIST),
                    criticality: g::Criticality(g::Criticality::REJECT),
                    value: g::MBSSessionSetupOrModRequestTransferProtocolIEs_EntryValue::Id_MBS_QoSFlowsToBeSetupModList(
                        flows,
                    ),
                },
            ]),
        },
    )
}

/// `MulticastSessionActivationRequestTransfer` (TS 38.413 §9.3.5.11).
pub(crate) fn activation_request_transfer(tmgi: NgapTmgi) -> Result<Vec<u8>, TransferError> {
    encode(
        "MulticastSessionActivationRequestTransfer",
        &g::MulticastSessionActivationRequestTransfer {
            mbs_session_id: session_id(tmgi),
            ie_extensions: None,
        },
    )
}

/// `MulticastSessionDeactivationRequestTransfer` (TS 38.413 §9.3.5.12).
pub(crate) fn deactivation_request_transfer(tmgi: NgapTmgi) -> Result<Vec<u8>, TransferError> {
    encode(
        "MulticastSessionDeactivationRequestTransfer",
        &g::MulticastSessionDeactivationRequestTransfer {
            mbs_session_id: session_id(tmgi),
            ie_extensions: None,
        },
    )
}

/// `MulticastSessionUpdateRequestTransfer` (TS 38.413 §9.3.5.13): the `area` when it has
/// changed, the present QoS flows and the QFIs of those `released`.
pub(crate) fn update_request_transfer(
    tmgi: NgapTmgi,
    area: Option<&serde_json::Value>,
    flows: &[MbsQosFlow],
    released: &[u8],
) -> Result<Vec<u8>, TransferError> {
    use g::MulticastSessionUpdateRequestTransferProtocolIEs_EntryValue as Ie;
    const WHAT: &str = "MulticastSessionUpdateRequestTransfer";
    let mut ies = vec![(g::ID_MBS_SESSION_ID, Ie::Id_MBS_SessionID(session_id(tmgi)))];
    if let Some(area) = area {
        let area = Ie::Id_MBS_ServiceArea(service_area(WHAT, area)?);
        ies.push((g::ID_MBS_SERVICE_AREA, area));
    }
    ies.push((
        g::ID_MBS_QO_S_FLOWS_TO_BE_SETUP_MOD_LIST,
        Ie::Id_MBS_QoSFlowsToBeSetupModList(qos_flow_list(WHAT, flows)?),
    ));
    if !released.is_empty() {
        let item = |qfi: &u8| g::QosFlowWithCauseItem {
            qos_flow_identifier: g::QosFlowIdentifier(*qfi),
            cause: g::Cause::Nas(g::CauseNas(g::CauseNas::NORMAL_RELEASE)),
            ie_extensions: None,
        };
        let list = g::QosFlowListWithCause(released.iter().map(item).collect());
        ies.push((
            g::ID_MBS_QO_S_FLOW_TO_RELEASE_LIST,
            Ie::Id_MBS_QoSFlowToReleaseList(list),
        ));
    }
    let entries = ies.into_iter().map(|(id, value)| {
        g::MulticastSessionUpdateRequestTransferProtocolIEs_Entry {
            id: g::ProtocolIE_ID(id),
            criticality: g::Criticality(g::Criticality::REJECT),
            value,
        }
    });
    encode(
        WHAT,
        &g::MulticastSessionUpdateRequestTransfer {
            protocol_i_es: g::MulticastSessionUpdateRequestTransferProtocolIEs(entries.collect()),
        },
    )
}

/// The `MBS-ServiceArea` for a TS 29.571 `MbsServiceArea` that
/// [`crate::service_info::check_service_area`] has accepted.
pub(crate) fn service_area(
    what: &str,
    area: &serde_json::Value,
) -> Result<g::MBS_ServiceArea, TransferError> {
    let all = |list: &serde_json::Value| list.as_array().cloned().unwrap_or_default();
    let bad = || {
        TransferError(format!(
            "{what}: the service area has an entry that is not valid"
        ))
    };
    let plmn = |of: &serde_json::Value| {
        let digits = |name: &str| of["plmnId"][name].as_str();
        let plmn = PlmnDigits::new(digits("mcc")?, digits("mnc")?)?;
        Some(g::PLMNIdentity(plmn.to_ran_octets().to_vec()))
    };
    let number = |of: &serde_json::Value| u64::from_str_radix(of.as_str()?, 16).ok();
    let tai = |of: &serde_json::Value| {
        let tac = u32::try_from(number(&of["tac"])?).ok()?;
        Some(g::TAI {
            plmn_identity: plmn(of)?,
            tac: g::TAC(tac.to_be_bytes()[1..].to_vec()),
            ie_extensions: None,
        })
    };
    let cell = |of: &serde_json::Value| {
        let id = number(&of["nrCellId"])?;
        Some(g::NR_CGI {
            plmn_identity: plmn(of)?,
            nr_cell_identity: g::NRCellIdentity((0..36).rev().map(|i| id >> i & 1 == 1).collect()),
            ie_extensions: None,
        })
    };
    let tais: Option<Vec<_>> = all(&area["taiList"]).iter().map(tai).collect();
    let cells: Option<Vec<_>> = all(&area["ncgiList"])
        .iter()
        .flat_map(|of_tai| all(&of_tai["cellList"]))
        .map(|c| cell(&c))
        .collect();
    let (tais, cells) = (tais.ok_or_else(bad)?, cells.ok_or_else(bad)?);
    Ok(g::MBS_ServiceArea::Locationindependent(
        g::MBS_ServiceAreaInformation {
            mbs_service_area_cell_list: (!cells.is_empty())
                .then_some(g::MBS_ServiceAreaCellList(cells)),
            mbs_service_area_tai_list: (!tais.is_empty())
                .then_some(g::MBS_ServiceAreaTAIList(tais)),
            ie_extensions: None,
        },
    ))
}

/// `MBS-DistributionSetupUnsuccessfulTransfer` (TS 38.413 §9.3.5.9) with Cause
/// transport / transport-resource-unavailable and no Criticality Diagnostics.
pub(crate) fn setup_unsuccessful_transfer(tmgi: NgapTmgi) -> Result<Vec<u8>, TransferError> {
    encode(
        "MBS-DistributionSetupUnsuccessfulTransfer",
        &g::MBS_DistributionSetupUnsuccessfulTransfer {
            mbs_session_id: session_id(tmgi),
            mbs_area_session_id: None,
            cause: g::Cause::Transport(g::CauseTransport(
                g::CauseTransport::TRANSPORT_RESOURCE_UNAVAILABLE,
            )),
            criticality_diagnostics: None,
            ie_extensions: None,
        },
    )
}

/// The end of the GTP-U tunnel in `info`.
fn tunnel_of(what: &str, info: &g::UPTransportLayerInformation) -> Result<Tunnel, TransferError> {
    let bad = |why: &str| TransferError(format!("{what}: {why}"));
    let g::UPTransportLayerInformation::GTPTunnel(tunnel) = info else {
        return Err(bad("the transport layer information is not a GTP tunnel"));
    };
    let mut octets = vec![0u8; tunnel.transport_layer_address.0.len().div_ceil(8)];
    for (i, bit) in tunnel.transport_layer_address.0.iter().enumerate() {
        octets[i / 8] |= u8::from(*bit) << (7 - i % 8);
    }
    // TS 38.414 §5.1: 160 bits are an IPv4 address and then an IPv6 one.
    let addr = match octets.len() {
        4 | 20 => <[u8; 4]>::try_from(&octets[..4]).ok().map(IpAddr::from),
        16 => <[u8; 16]>::try_from(&octets[..]).ok().map(IpAddr::from),
        _ => None,
    };
    let teid = <[u8; 4]>::try_from(&tunnel.gtp_teid.0[..]).ok();
    match (addr, teid) {
        (Some(addr), Some(teid)) => Ok(Tunnel {
            addr,
            teid: u32::from_be_bytes(teid),
        }),
        _ => Err(bad("the GTP tunnel has no usable address and TEID")),
    }
}

/// The tunnel of an `MBS-SessionTNLInfoNGRAN` (TS 38.413 §9.3.2.17). This MB-SMF asks for
/// no location dependent session, so one tunnel for each area is not what it expects.
fn ran_tunnel(what: &str, info: &g::MBS_SessionTNLInfoNGRAN) -> Result<Tunnel, TransferError> {
    match info {
        g::MBS_SessionTNLInfoNGRAN::Locationindependent(info) => tunnel_of(what, info),
        _ => Err(TransferError(format!(
            "{what}: the tunnels are for a location dependent session"
        ))),
    }
}

/// The NG-RAN node's tunnel in an `MBSSessionSetupOrModResponseTransfer` (TS 38.413
/// `ngap-17.9.asn:7451`), when it takes the session by unicast.
pub(crate) fn setup_or_mod_response_tunnel(bytes: &[u8]) -> Result<Option<Tunnel>, TransferError> {
    const WHAT: &str = "MBSSessionSetupOrModResponseTransfer";
    let t = decode::<g::MBSSessionSetupOrModResponseTransfer>(WHAT, bytes)?;
    t.mbs_session_tnl_info_ngran
        .map(|info| ran_tunnel(WHAT, &info))
        .transpose()
}

/// The TMGI and the NG-RAN node's tunnel of a `BroadcastTransportRequestTransfer`.
pub(crate) fn parse_broadcast_transport_request(
    bytes: &[u8],
) -> Result<(NgapTmgi, Tunnel), TransferError> {
    const WHAT: &str = "BroadcastTransportRequestTransfer";
    let t = decode::<g::BroadcastTransportRequestTransfer>(WHAT, bytes)?;
    Ok((
        tmgi_of(WHAT, &t.mbs_session_id)?,
        ran_tunnel(WHAT, &t.mbs_session_tnl_info_ngran)?,
    ))
}

/// The `BroadcastTransportResponseTransfer` for the session `tmgi`: the MB-UPF sends to
/// the tunnel the NG-RAN node named (TS 38.413 §8.17.5.2).
pub(crate) fn broadcast_transport_response(tmgi: NgapTmgi) -> Result<Vec<u8>, TransferError> {
    encode(
        "BroadcastTransportResponseTransfer",
        &g::BroadcastTransportResponseTransfer {
            mbs_session_id: session_id(tmgi),
            ie_extensions: None,
        },
    )
}

/// The `BroadcastTransportFailureTransfer` for the session `tmgi`: the tunnel is not
/// set up (TS 38.413 §8.17.5.3).
pub(crate) fn broadcast_transport_failure(tmgi: NgapTmgi) -> Result<Vec<u8>, TransferError> {
    encode(
        "BroadcastTransportFailureTransfer",
        &g::BroadcastTransportFailureTransfer {
            mbs_session_id: session_id(tmgi),
            cause: g::Cause::Transport(g::CauseTransport(
                g::CauseTransport::TRANSPORT_RESOURCE_UNAVAILABLE,
            )),
            criticality_diagnostics: None,
            ie_extensions: None,
        },
    )
}

/// The TMGI of an `MBS-DistributionSetupRequestTransfer` (TS 38.413 §9.3.5.7), and the
/// tunnel of an NG-RAN node that takes the session by unicast.
pub(crate) fn parse_setup_request(
    bytes: &[u8],
) -> Result<(NgapTmgi, Option<Tunnel>), TransferError> {
    const WHAT: &str = "MBS-DistributionSetupRequestTransfer";
    let t = decode::<g::MBS_DistributionSetupRequestTransfer>(WHAT, bytes)?;
    let tunnel = t.shared_ngu_unicast_tnl_information.as_ref();
    Ok((
        tmgi_of(WHAT, &t.mbs_session_id)?,
        tunnel.map(|info| tunnel_of(WHAT, info)).transpose()?,
    ))
}

/// The TMGI of an `MBS-DistributionReleaseRequestTransfer` (TS 38.413
/// §9.3.5.10).
pub(crate) fn parse_release_request_tmgi(bytes: &[u8]) -> Result<NgapTmgi, TransferError> {
    const WHAT: &str = "MBS-DistributionReleaseRequestTransfer";
    let t = decode::<g::MBS_DistributionReleaseRequestTransfer>(WHAT, bytes)?;
    tmgi_of(WHAT, &t.mbs_session_id)
}

#[cfg(test)]
pub(crate) mod golden;

#[cfg(test)]
mod golden_tests;
