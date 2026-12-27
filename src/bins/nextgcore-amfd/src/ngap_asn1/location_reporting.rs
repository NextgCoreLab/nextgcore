//! LOCATION REPORTING CONTROL, LOCATION REPORT and LOCATION REPORTING FAILURE INDICATION
//! (TS 38.413 §8.12, §9.2.11).

use super::*;
use crate::location_reporting::{Area, AreaCell};

/// What a LOCATION REPORTING CONTROL asks the gNB for (TS 38.413 §9.3.1.65).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LocationRequest {
    /// One report now.
    Direct,
    /// A report now and upon each change of the serving cell.
    ServingCell,
    StopServingCell,
    /// The presence of the UE in these areas, each under its reference ID.
    Presence(Vec<(u8, Area)>),
    StopPresence(u8),
    /// End every request for the UE.
    Cancel,
}

fn tai(plmn: &[u8; 3], tac: u32) -> ngap_gen::TAI {
    ngap_gen::TAI {
        plmn_identity: ngap_gen::PLMNIdentity(plmn.to_vec()),
        tac: ngap_gen::TAC(tac.to_be_bytes()[1..].to_vec()),
        ie_extensions: None,
    }
}

fn ngran_cgi(AreaCell { plmn, eutra, cell }: &AreaCell) -> ngap_gen::NGRAN_CGI {
    let identity = |bits: u32| (0..bits).rev().map(|bit| cell >> bit & 1 == 1).collect();
    if *eutra {
        return ngap_gen::NGRAN_CGI::EUTRA_CGI(ngap_gen::EUTRA_CGI {
            plmn_identity: ngap_gen::PLMNIdentity(plmn.to_vec()),
            eutra_cell_identity: ngap_gen::EUTRACellIdentity(identity(28)),
            ie_extensions: None,
        });
    }
    ngap_gen::NGRAN_CGI::NR_CGI(ngap_gen::NR_CGI {
        plmn_identity: ngap_gen::PLMNIdentity(plmn.to_vec()),
        nr_cell_identity: ngap_gen::NRCellIdentity(identity(36)),
        ie_extensions: None,
    })
}

fn area_item(reference: u8, area: &Area) -> ngap_gen::AreaOfInterestItem {
    let mut area_of_interest = ngap_gen::AreaOfInterest {
        area_of_interest_tai_list: None,
        area_of_interest_cell_list: None,
        area_of_interest_ran_node_list: None,
        ie_extensions: None,
    };
    match area {
        Area::Tais(tais) => {
            area_of_interest.area_of_interest_tai_list = Some(ngap_gen::AreaOfInterestTAIList(
                tais.iter()
                    .map(|(plmn, tac)| ngap_gen::AreaOfInterestTAIItem {
                        tai: tai(plmn, *tac),
                        ie_extensions: None,
                    })
                    .collect(),
            ));
        }
        Area::Cells(cells) => {
            area_of_interest.area_of_interest_cell_list = Some(ngap_gen::AreaOfInterestCellList(
                cells
                    .iter()
                    .map(|cell| ngap_gen::AreaOfInterestCellItem {
                        ngran_cgi: ngran_cgi(cell),
                        ie_extensions: None,
                    })
                    .collect(),
            ));
        }
    }
    ngap_gen::AreaOfInterestItem {
        area_of_interest,
        location_reporting_reference_id: ngap_gen::LocationReportingReferenceID(reference),
        ie_extensions: None,
    }
}

/// A LOCATION REPORTING CONTROL (TS 38.413 §9.2.11.1).
pub(crate) fn build_location_reporting_control_asn1(
    amf_ue_ngap_id: u64,
    ran_ue_ngap_id: u32,
    request: &LocationRequest,
) -> Option<Vec<u8>> {
    use ngap_gen::{
        EventType, LocationReportingControlProtocolIEs_Entry as Entry,
        LocationReportingControlProtocolIEs_EntryValue as Ie,
    };
    let (event, areas, cancelled) = match request {
        LocationRequest::Direct => (EventType::DIRECT, None, None),
        LocationRequest::ServingCell => (EventType::CHANGE_OF_SERVE_CELL, None, None),
        LocationRequest::StopServingCell => (EventType::STOP_CHANGE_OF_SERVE_CELL, None, None),
        LocationRequest::Presence(areas) => (
            EventType::UE_PRESENCE_IN_AREA_OF_INTEREST,
            Some(ngap_gen::AreaOfInterestList(
                areas.iter().map(|(id, a)| area_item(*id, a)).collect(),
            )),
            None,
        ),
        LocationRequest::StopPresence(id) => (
            EventType::STOP_UE_PRESENCE_IN_AREA_OF_INTEREST,
            None,
            Some(ngap_gen::LocationReportingReferenceID(*id)),
        ),
        LocationRequest::Cancel => (EventType::CANCEL_LOCATION_REPORTING_FOR_THE_UE, None, None),
    };
    let entry = |id, criticality, value| Entry {
        id: ngap_gen::ProtocolIE_ID(id),
        criticality: ngap_gen::Criticality(criticality),
        value,
    };
    let pdu = ngap_gen::NGAP_PDU::InitiatingMessage(ngap_gen::InitiatingMessage {
        procedure_code: ngap_gen::ProcedureCode(ngap_gen::ID_LOCATION_REPORTING_CONTROL),
        criticality: ngap_gen::Criticality(ngap_gen::Criticality::IGNORE),
        value: ngap_gen::InitiatingMessageValue::Id_LocationReportingControl(
            ngap_gen::LocationReportingControl {
                protocol_i_es: ngap_gen::LocationReportingControlProtocolIEs(vec![
                    entry(
                        ngap_gen::ID_AMF_UE_NGAP_ID,
                        ngap_gen::Criticality::REJECT,
                        Ie::Id_AMF_UE_NGAP_ID(ngap_gen::AMF_UE_NGAP_ID(amf_ue_ngap_id)),
                    ),
                    entry(
                        ngap_gen::ID_RAN_UE_NGAP_ID,
                        ngap_gen::Criticality::REJECT,
                        Ie::Id_RAN_UE_NGAP_ID(ngap_gen::RAN_UE_NGAP_ID(ran_ue_ngap_id)),
                    ),
                    entry(
                        ngap_gen::ID_LOCATION_REPORTING_REQUEST_TYPE,
                        ngap_gen::Criticality::IGNORE,
                        Ie::Id_LocationReportingRequestType(
                            ngap_gen::LocationReportingRequestType {
                                event_type: EventType(event),
                                report_area: ngap_gen::ReportArea(ngap_gen::ReportArea::CELL),
                                area_of_interest_list: areas,
                                location_reporting_reference_id_to_be_cancelled: cancelled,
                                ie_extensions: None,
                            },
                        ),
                    ),
                ]),
            },
        ),
    });
    match nextgcore_ngap_gen::encode(&pdu) {
        Ok(bytes) => Some(bytes),
        Err(e) => {
            log::error!("Failed to encode LocationReportingControl: {e:?}");
            None
        }
    }
}

/// Where the gNB says the UE is with respect to an area.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Presence {
    In,
    Out,
    Unknown,
}

/// A LOCATION REPORT (TS 38.413 §9.2.11.3).
#[derive(Debug, Clone)]
pub(crate) struct LocationReport {
    pub(crate) amf_ue_ngap_id: u64,
    pub(crate) ran_ue_ngap_id: u32,
    /// `None` when it is absent or not an NR location.
    pub(crate) location: Option<UserLocationInformation>,
    /// When the UE was there, in seconds of the UNIX epoch. Present for a last known
    /// location, absent for the current one.
    pub(crate) time_stamp: Option<u64>,
    /// Per reference ID.
    pub(crate) presence: Vec<(u8, Presence)>,
    /// Whether it answers a request for one report.
    pub(crate) direct: bool,
}

/// A LOCATION REPORTING FAILURE INDICATION (TS 38.413 §9.2.11.2).
#[derive(Debug, Clone)]
pub(crate) struct LocationReportingFailure {
    pub(crate) amf_ue_ngap_id: u64,
    pub(crate) ran_ue_ngap_id: u32,
    /// The Cause as `(group, value)`.
    pub(crate) cause: Option<(u8, i64)>,
}

/// Seconds of the UNIX epoch in a Time Stamp IE, "the first four octets of the 64-bit
/// timestamp format" of RFC 5905 (TS 38.413 §9.3.1.75): seconds since 1900.
fn unix_seconds(stamp: &ngap_gen::TimeStamp) -> Option<u64> {
    const UNIX_EPOCH_IN_NTP: u32 = 2_208_988_800;
    let octets: [u8; 4] = stamp.0.as_slice().try_into().ok()?;
    let since_1900 = u32::from_be_bytes(octets);
    since_1900.checked_sub(UNIX_EPOCH_IN_NTP).map(u64::from)
}

/// The UE NGAP IDs of a class 2 message, and what its other IEs need: the procedure is
/// terminated for a missing ID or a not-comprehended "reject" IE, and "notify" IEs are
/// reported (TS 38.413 §10.3.4.2, §10.3.5).
fn accept<T>(
    ids: (Option<u64>, Option<u32>),
    unknown: &[nextgcore_ngap_gen::UnknownIe],
    procedure: ReportedProcedure,
    name: &str,
    message: impl FnOnce(u64, u32) -> T,
) -> NasTransportDecode<T> {
    let Some((mut reject, notify)) = classify_unknown_ies(unknown, name) else {
        return NasTransportDecode::Undecodable;
    };
    let (amf_ue_ngap_id, ran_ue_ngap_id) = ids;
    if amf_ue_ngap_id.is_none() {
        reject.push(missing_ie(ngap_gen::ID_AMF_UE_NGAP_ID));
    }
    if ran_ue_ngap_id.is_none() {
        reject.push(missing_ie(ngap_gen::ID_RAN_UE_NGAP_ID));
    }
    let report = |cause_protocol, diagnostics| CriticalityErrorIndication {
        amf_ue_ngap_id,
        ran_ue_ngap_id,
        cause_protocol,
        procedure,
        diagnostics,
    };
    match (amf_ue_ngap_id, ran_ue_ngap_id) {
        (Some(amf), Some(ran)) if reject.is_empty() => NasTransportDecode::Proceed {
            message: message(amf, ran),
            error_indication: (!notify.is_empty()).then(|| {
                report(
                    ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_IGNORE_AND_NOTIFY,
                    notify,
                )
            }),
        },
        _ => NasTransportDecode::Reject(report(
            ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_REJECT,
            reject,
        )),
    }
}

fn reported(procedure_code: u8, criticality: &ngap_gen::Criticality) -> ReportedProcedure {
    ReportedProcedure {
        procedure_code,
        triggering_message: ngap_gen::TriggeringMessage::INITIATING_MESSAGE,
        procedure_criticality: criticality.0,
    }
}

pub(crate) fn decode_location_report_asn1(data: &[u8]) -> NasTransportDecode<LocationReport> {
    use ngap_gen::LocationReportProtocolIEs_EntryValue as Ie;
    let (pdu, unknown) = match nextgcore_ngap_gen::decode_with_unknown_ies(data) {
        Ok(decoded) => decoded,
        Err(e) => {
            log::warn!("Failed to decode a Location Report: {e:?}");
            return NasTransportDecode::Undecodable;
        }
    };
    let ngap_gen::NGAP_PDU::InitiatingMessage(ngap_gen::InitiatingMessage {
        criticality,
        value: ngap_gen::InitiatingMessageValue::Id_LocationReport(msg),
        ..
    }) = pdu
    else {
        return NasTransportDecode::Undecodable;
    };
    let mut ids = (None, None);
    let (mut location, mut time_stamp, mut presence, mut direct) = (None, None, Vec::new(), false);
    for entry in msg.protocol_i_es.0 {
        match entry.value {
            Ie::Id_AMF_UE_NGAP_ID(v) => ids.0 = Some(v.0),
            Ie::Id_RAN_UE_NGAP_ID(v) => ids.1 = Some(v.0),
            Ie::Id_UserLocationInformation(uli) => {
                location = domain_user_location(&uli);
                use ngap_gen::UserLocationInformation as Uli;
                let stamp = match &uli {
                    Uli::UserLocationInformationNR(nr) => nr.time_stamp.as_ref(),
                    Uli::UserLocationInformationEUTRA(eutra) => eutra.time_stamp.as_ref(),
                    _ => None,
                };
                time_stamp = stamp.and_then(unix_seconds);
            }
            Ie::Id_UEPresenceInAreaOfInterestList(list) => {
                presence = list
                    .0
                    .iter()
                    .map(|item| {
                        let presence = match item.ue_presence.0 {
                            ngap_gen::UEPresence::IN => Presence::In,
                            ngap_gen::UEPresence::OUT => Presence::Out,
                            _ => Presence::Unknown,
                        };
                        (item.location_reporting_reference_id.0, presence)
                    })
                    .collect();
            }
            Ie::Id_LocationReportingRequestType(request) => {
                direct = request.event_type.0 == ngap_gen::EventType::DIRECT;
            }
        }
    }
    accept(
        ids,
        &unknown,
        reported(ngap_gen::ID_LOCATION_REPORT, &criticality),
        "Location Report",
        |amf_ue_ngap_id, ran_ue_ngap_id| LocationReport {
            amf_ue_ngap_id,
            ran_ue_ngap_id,
            location,
            time_stamp,
            presence,
            direct,
        },
    )
}

pub(crate) fn decode_location_reporting_failure_asn1(
    data: &[u8],
) -> NasTransportDecode<LocationReportingFailure> {
    use ngap_gen::LocationReportingFailureIndicationProtocolIEs_EntryValue as Ie;
    let (pdu, unknown) = match nextgcore_ngap_gen::decode_with_unknown_ies(data) {
        Ok(decoded) => decoded,
        Err(e) => {
            log::warn!("Failed to decode a Location Reporting Failure Indication: {e:?}");
            return NasTransportDecode::Undecodable;
        }
    };
    let ngap_gen::NGAP_PDU::InitiatingMessage(ngap_gen::InitiatingMessage {
        criticality,
        value: ngap_gen::InitiatingMessageValue::Id_LocationReportingFailureIndication(msg),
        ..
    }) = pdu
    else {
        return NasTransportDecode::Undecodable;
    };
    let (mut ids, mut cause) = ((None, None), None);
    for entry in msg.protocol_i_es.0 {
        match entry.value {
            Ie::Id_AMF_UE_NGAP_ID(v) => ids.0 = Some(v.0),
            Ie::Id_RAN_UE_NGAP_ID(v) => ids.1 = Some(v.0),
            Ie::Id_Cause(c) => cause = cause_pair(&c),
        }
    }
    accept(
        ids,
        &unknown,
        reported(
            ngap_gen::ID_LOCATION_REPORTING_FAILURE_INDICATION,
            &criticality,
        ),
        "Location Reporting Failure Indication",
        |amf_ue_ngap_id, ran_ue_ngap_id| LocationReportingFailure {
            amf_ue_ngap_id,
            ran_ue_ngap_id,
            cause,
        },
    )
}
