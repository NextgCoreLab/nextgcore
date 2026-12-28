//! SGWC S11 Message Parsers (TS 29.274)
//!
//! Strict receive-side validation: every IE marked Mandatory in the TS 29.274
//! message tables is required and produces `MANDATORY_IE_MISSING` (cause 70)
//! with the offending IE type when absent; conditional IEs needed by the SGW
//! procedures produce `CONDITIONAL_IE_MISSING` (cause 71).

use nextgcore_gtp::v2::ie::{
    Gtp2AmbrIe, Gtp2ApnIe, Gtp2BearerContextIe, Gtp2BearerQosIe, Gtp2CauseIe, Gtp2EbiIe,
    Gtp2FTeidIe, Gtp2Ie, Gtp2IeType, Gtp2IndicationIe, Gtp2PaaIe,
};
use nextgcore_gtp::v2::message::Gtp2Message;
use nextgcore_gtp::v2::ProtocolOptions;

use crate::s11_handler::gtp_cause;

/// Validation failure: cause value plus the offending IE for the Cause IE
/// "offending IE" fields (TS 29.274 Section 8.4)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IeError {
    pub cause: u8,
    pub offending_ie_type: u8,
}

impl IeError {
    pub fn missing_mandatory(ie_type: Gtp2IeType) -> Self {
        Self {
            cause: gtp_cause::MANDATORY_IE_MISSING,
            offending_ie_type: ie_type as u8,
        }
    }

    pub fn missing_conditional(ie_type: Gtp2IeType) -> Self {
        Self {
            cause: gtp_cause::CONDITIONAL_IE_MISSING,
            offending_ie_type: ie_type as u8,
        }
    }

    pub fn incorrect_mandatory(ie_type: Gtp2IeType) -> Self {
        Self {
            cause: gtp_cause::MANDATORY_IE_INCORRECT,
            offending_ie_type: ie_type as u8,
        }
    }
}

fn require(
    msg: &Gtp2Message,
    ie_type: Gtp2IeType,
    instance: u8,
) -> Result<&nextgcore_gtp::v2::ie::Gtp2Ie, IeError> {
    msg.get_ie(ie_type as u8, instance)
        .ok_or_else(|| IeError::missing_mandatory(ie_type))
}

// ============================================================================
// Create Session Request (TS 29.274 Table 7.2.1-1)
// ============================================================================

#[derive(Debug, Clone)]
pub struct ParsedBearerToCreate {
    pub ebi: u8,
    pub qos: Gtp2BearerQosIe,
    /// The S5/S8-U PGW F-TEID (instance 3), for a connection that has one already.
    pub pgw_u: Option<Gtp2FTeidIe>,
}

/// What a Create Session Request says of a PDN connection that exists (#3703): it moves to
/// this SGW, with a TAU for example.
#[derive(Debug, Clone)]
pub struct MovedConnection {
    /// The PGW S5/S8 Address for Control Plane (instance 1).
    pub pgw_c: Gtp2FTeidIe,
    /// The bearers besides the default one.
    pub dedicated: Vec<ParsedBearerToCreate>,
    /// Without the Operation Indication: the UE comes with a handover, which is prepared only
    /// (#3706, TS 29.274 §8.12). The PGW is told when the UE is here.
    pub handover_prepared: bool,
}

#[derive(Debug, Clone)]
pub struct ParsedCreateSessionRequest {
    pub imsi: Vec<u8>,
    pub rat_type: u8,
    pub sender_fteid: Gtp2FTeidIe,
    pub apn: String,
    /// The default bearer.
    pub bearer: ParsedBearerToCreate,
    /// The PGW has the connection: the SGW asks it to modify, not to create.
    pub moved: Option<MovedConnection>,
    pub pdn_type: Option<u8>,
    pub paa: Option<Gtp2PaaIe>,
    pub ambr: Option<Gtp2AmbrIe>,
    pub indication: Option<Gtp2IndicationIe>,
    /// Serving Network (TS 29.274 §8.18) and User Location Information (§8.21),
    /// retained so they can be RELAYED on the S5/S8 leg (#52).
    ///
    /// Neither was parsed before #52, because nothing relayed anything: the SGW-C
    /// answered the MME locally. A conformant PGW requires both for an E-UTRAN session —
    /// this tree's own smfd rejects a Create Session Request without them with
    /// `ConditionalIeMissing` — so a relay that dropped them would be refused by the very
    /// anchor it was built to reach. Found by building the anchor, not by inspection.
    pub serving_network: Option<Vec<u8>>,
    /// The UE's protocol configuration options, relayed as they are (#3775).
    pub options: Option<ProtocolOptions>,
    pub uli: Option<Vec<u8>>,
}

pub fn parse_create_session_request(
    msg: &Gtp2Message,
) -> Result<ParsedCreateSessionRequest, IeError> {
    // IMSI: conditional in the spec, but mandatory for non-emergency attach;
    // this SGW does not support emergency sessions, so require it.
    let imsi = require(msg, Gtp2IeType::Imsi, 0)?.value.to_vec();
    if imsi.is_empty() {
        return Err(IeError::incorrect_mandatory(Gtp2IeType::Imsi));
    }

    // RAT Type (M)
    let rat_ie = require(msg, Gtp2IeType::RatType, 0)?;
    let rat_type = *rat_ie
        .value
        .first()
        .ok_or_else(|| IeError::incorrect_mandatory(Gtp2IeType::RatType))?;

    // Serving Network and ULI: relayed verbatim on the S5/S8 leg (#52).
    let serving_network = msg
        .get_ie(Gtp2IeType::ServingNetwork as u8, 0)
        .map(|ie| ie.value.to_vec());
    let uli = msg
        .get_ie(Gtp2IeType::Uli as u8, 0)
        .map(|ie| ie.value.to_vec());

    // Sender F-TEID for control plane (M)
    let fteid_ie = require(msg, Gtp2IeType::FTeid, 0)?;
    let sender_fteid = Gtp2FTeidIe::decode(&fteid_ie.value)
        .map_err(|_| IeError::incorrect_mandatory(Gtp2IeType::FTeid))?;

    // APN (M)
    let apn_ie = require(msg, Gtp2IeType::Apn, 0)?;
    let apn = Gtp2ApnIe::decode(&apn_ie.value)
        .map_err(|_| IeError::incorrect_mandatory(Gtp2IeType::Apn))?
        .to_string();
    if apn.is_empty() {
        return Err(IeError::incorrect_mandatory(Gtp2IeType::Apn));
    }

    // Bearer Contexts to be created (M) with EBI (M) and Bearer QoS (M)
    let mut bearer = bearer_to_create(require(msg, Gtp2IeType::BearerContext, 0)?)?;

    // Conditional IEs
    let pdn_type = msg
        .get_ie(Gtp2IeType::PdnType as u8, 0)
        .and_then(|ie| ie.value.first().copied())
        .map(|v| v & 0x07);
    let paa = msg
        .get_ie(Gtp2IeType::Paa as u8, 0)
        .and_then(|ie| Gtp2PaaIe::decode(&ie.value).ok());
    let ambr = msg
        .get_ie(Gtp2IeType::Ambr as u8, 0)
        .and_then(|ie| Gtp2AmbrIe::decode(&ie.value).ok());
    let indication = msg
        .get_ie(Gtp2IeType::Indication as u8, 0)
        .and_then(|ie| Gtp2IndicationIe::decode(&ie.value).ok());
    let mut moved = None;
    // Table 7.2.1-1: for a new connection the TEID of the PGW is 0.
    let has_pgw = pgw_control_fteid(msg).is_some_and(|f| f.teid != 0);
    let at_once = indication.as_ref().is_some_and(|i| i.oi);
    if at_once || has_pgw {
        let (default, connection) = moved_connection(msg, !at_once)?;
        bearer = default;
        moved = Some(connection);
    }

    Ok(ParsedCreateSessionRequest {
        imsi,
        rat_type,
        sender_fteid,
        apn,
        bearer,
        moved,
        pdn_type,
        paa,
        ambr,
        indication,
        serving_network,
        options: ProtocolOptions::of(msg),
        uli,
    })
}

/// A Bearer Context to be created (Table 7.2.1-2): EBI (M) and Bearer QoS (M).
fn bearer_to_create(ie: &Gtp2Ie) -> Result<ParsedBearerToCreate, IeError> {
    let bc = Gtp2BearerContextIe::decode(&ie.value)
        .map_err(|_| IeError::incorrect_mandatory(Gtp2IeType::BearerContext))?;
    let ebi = bc
        .ebi()
        .map_err(|_| IeError::missing_mandatory(Gtp2IeType::Ebi))?;
    let qos = bc
        .bearer_qos()
        .map_err(|_| IeError::incorrect_mandatory(Gtp2IeType::BearerQos))?
        .ok_or_else(|| IeError::missing_mandatory(Gtp2IeType::BearerQos))?;
    let pgw_u = bc.fteid(3).ok().flatten();
    Ok(ParsedBearerToCreate { ebi, qos, pgw_u })
}

/// The PGW S5/S8 Address for Control Plane.
fn pgw_control_fteid(msg: &Gtp2Message) -> Option<Gtp2FTeidIe> {
    let ie = msg.get_ie(Gtp2IeType::FTeid as u8, 1)?;
    Gtp2FTeidIe::decode(&ie.value).ok()
}

/// The default bearer of a connection that exists, and the rest of it. Nothing is guessed: the
/// PGW is known only from its F-TEIDs, and the default bearer from the Linked EPS Bearer ID.
/// Without the latter the connection has one bearer.
fn moved_connection(
    msg: &Gtp2Message,
    handover_prepared: bool,
) -> Result<(ParsedBearerToCreate, MovedConnection), IeError> {
    let names_a_tunnel =
        |f: &Gtp2FTeidIe| f.teid != 0 && (f.ipv4_addr.is_some() || f.ipv6_addr.is_some());
    let pgw_c = pgw_control_fteid(msg)
        .filter(names_a_tunnel)
        .ok_or_else(|| IeError::missing_conditional(Gtp2IeType::FTeid))?;
    let mut bearers = Vec::new();
    for ie in msg.get_ies(Gtp2IeType::BearerContext as u8) {
        if ie.instance != 0 {
            continue;
        }
        let bearer = bearer_to_create(ie)?;
        if !bearer.pgw_u.as_ref().is_some_and(names_a_tunnel) {
            return Err(IeError::missing_conditional(Gtp2IeType::FTeid));
        }
        if bearers
            .iter()
            .any(|b: &ParsedBearerToCreate| b.ebi == bearer.ebi)
        {
            return Err(IeError::incorrect_mandatory(Gtp2IeType::BearerContext));
        }
        bearers.push(bearer);
    }
    let linked = msg
        .get_ie(Gtp2IeType::Ebi as u8, 0)
        .and_then(|ie| Gtp2EbiIe::decode(&ie.value).ok())
        .map(|e| e.ebi);
    let default = match (linked, bearers.len()) {
        (None, 1) => Some(0),
        (linked, _) => bearers.iter().position(|b| Some(b.ebi) == linked),
    };
    let default = default.ok_or_else(|| IeError::missing_conditional(Gtp2IeType::Ebi))?;
    let default = bearers.remove(default);
    let connection = MovedConnection {
        pgw_c,
        dedicated: bearers,
        handover_prepared,
    };
    Ok((default, connection))
}

// ============================================================================
// Modify Bearer Request (TS 29.274 Table 7.2.7-1)
// ============================================================================

#[derive(Debug, Clone)]
pub struct ParsedModifyBearerRequest {
    /// Every "Bearer Context to be modified" (instance 0, TS 29.274 Table
    /// 7.2.7-1, which allows several): (EBI, S1 eNodeB F-TEID). Empty when the
    /// request modifies no bearer (e.g. a TAU without bearer change).
    pub bearers: Vec<(u8, Option<Gtp2FTeidIe>)>,
    /// EBIs of the "Bearer Contexts to be removed" (instance 1): bearers the MME
    /// removes by a separate procedure (Table 7.2.7-1 NOTE 3). Not modified.
    pub to_remove: Vec<u8>,
    pub indication: Option<Gtp2IndicationIe>,
    /// User Location Information, for the PGW of a UE that came with a handover (#3706).
    pub uli: Option<Vec<u8>>,
}

pub fn parse_modify_bearer_request(
    msg: &Gtp2Message,
) -> Result<ParsedModifyBearerRequest, IeError> {
    let mut bearers = Vec::new();
    let mut to_remove = Vec::new();
    for bc_ie in msg.get_ies(Gtp2IeType::BearerContext as u8) {
        let bc = Gtp2BearerContextIe::decode(&bc_ie.value)
            .map_err(|_| IeError::incorrect_mandatory(Gtp2IeType::BearerContext))?;
        // EBI is mandatory inside a Bearer Context grouped IE
        let ebi = bc
            .ebi()
            .map_err(|_| IeError::missing_mandatory(Gtp2IeType::Ebi))?;
        match bc_ie.instance {
            0 => {
                let enb_fteid = bc
                    .fteid(0)
                    .map_err(|_| IeError::incorrect_mandatory(Gtp2IeType::FTeid))?;
                if bearers.iter().any(|(e, _)| *e == ebi) {
                    // One EBI twice: which F-TEID applies is undefined.
                    return Err(IeError::incorrect_mandatory(Gtp2IeType::BearerContext));
                }
                bearers.push((ebi, enb_fteid));
            }
            1 => to_remove.push(ebi),
            _ => {}
        }
    }

    let indication = msg
        .get_ie(Gtp2IeType::Indication as u8, 0)
        .and_then(|ie| Gtp2IndicationIe::decode(&ie.value).ok());

    Ok(ParsedModifyBearerRequest {
        bearers,
        to_remove,
        indication,
        uli: (msg.get_ie(Gtp2IeType::Uli as u8, 0)).map(|ie| ie.value.to_vec()),
    })
}

// ============================================================================
// Delete Session Request (TS 29.274 Table 7.2.9.1-1)
// ============================================================================

#[derive(Debug, Clone)]
pub struct ParsedDeleteSessionRequest {
    pub linked_ebi: u8,
    /// Scope Indication flag (SI) from the Indication IE
    pub scope_indication: bool,
    /// Operation Indication flag (OI): the SGW forwards the request to the PGW
    /// (TS 29.274 Table 7.2.9.1-1, #1025).
    pub operation_indication: bool,
}

pub fn parse_delete_session_request(
    msg: &Gtp2Message,
) -> Result<ParsedDeleteSessionRequest, IeError> {
    // Linked EPS Bearer ID: conditional in the spec but required on S11
    // (the MME shall include it)
    let ebi_ie = msg
        .get_ie(Gtp2IeType::Ebi as u8, 0)
        .ok_or_else(|| IeError::missing_conditional(Gtp2IeType::Ebi))?;
    let linked_ebi = Gtp2EbiIe::decode(&ebi_ie.value)
        .map_err(|_| IeError::incorrect_mandatory(Gtp2IeType::Ebi))?
        .ebi;

    let indication = msg
        .get_ie(Gtp2IeType::Indication as u8, 0)
        .and_then(|ie| Gtp2IndicationIe::decode(&ie.value).ok());
    let scope_indication = indication.as_ref().is_some_and(|ind| ind.si);
    let operation_indication = indication.as_ref().is_some_and(|ind| ind.oi);

    Ok(ParsedDeleteSessionRequest {
        linked_ebi,
        scope_indication,
        operation_indication,
    })
}

// ============================================================================
// Downlink Data Notification Acknowledge (TS 29.274 Table 7.2.11.2-1)
// ============================================================================

#[derive(Debug, Clone)]
pub struct ParsedDdnAck {
    pub cause: u8,
    pub data_notification_delay: Option<u8>,
}

pub fn parse_downlink_data_notification_ack(msg: &Gtp2Message) -> Result<ParsedDdnAck, IeError> {
    // Cause (M)
    let cause_ie = require(msg, Gtp2IeType::Cause, 0)?;
    let cause = Gtp2CauseIe::decode(&cause_ie.value)
        .map_err(|_| IeError::incorrect_mandatory(Gtp2IeType::Cause))?
        .cause;

    let data_notification_delay = msg
        .get_ie(Gtp2IeType::DelayValue as u8, 0)
        .and_then(|ie| ie.value.first().copied());

    Ok(ParsedDdnAck {
        cause,
        data_notification_delay,
    })
}

/// Downlink Data Notification Failure Indication (TS 29.274 Section 7.2.12):
/// Cause is mandatory.
pub fn parse_downlink_data_notification_failure_indication(
    msg: &Gtp2Message,
) -> Result<u8, IeError> {
    let cause_ie = require(msg, Gtp2IeType::Cause, 0)?;
    Ok(Gtp2CauseIe::decode(&cause_ie.value)
        .map_err(|_| IeError::incorrect_mandatory(Gtp2IeType::Cause))?
        .cause)
}

// ============================================================================
// Generic triggered messages carrying Cause + Bearer Contexts
// (Create/Update/Delete Bearer Response from the MME)
// ============================================================================

#[derive(Debug, Clone)]
pub struct ParsedBearerResponse {
    pub cause: u8,
    pub bearer_ebi: Option<u8>,
    pub bearer_cause: Option<u8>,
}

pub fn parse_bearer_response(msg: &Gtp2Message) -> Result<ParsedBearerResponse, IeError> {
    // Cause (M)
    let cause_ie = require(msg, Gtp2IeType::Cause, 0)?;
    let cause = Gtp2CauseIe::decode(&cause_ie.value)
        .map_err(|_| IeError::incorrect_mandatory(Gtp2IeType::Cause))?
        .cause;

    let (bearer_ebi, bearer_cause) = match msg.get_ie(Gtp2IeType::BearerContext as u8, 0) {
        Some(bc_ie) => {
            let bc = Gtp2BearerContextIe::decode(&bc_ie.value)
                .map_err(|_| IeError::incorrect_mandatory(Gtp2IeType::BearerContext))?;
            let ebi = bc.ebi().ok();
            let bearer_cause = bc.cause().ok().flatten().map(|c| c.cause);
            (ebi, bearer_cause)
        }
        None => (None, None),
    };

    Ok(ParsedBearerResponse {
        cause,
        bearer_ebi,
        bearer_cause,
    })
}

// ============================================================================
// Tests (strict-peer: missing mandatory IEs are rejected)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use nextgcore_gtp::v2::header::{Gtp2Header, Gtp2MessageType};
    use nextgcore_gtp::v2::ie::Gtp2Ie;

    fn csr_message() -> Gtp2Message {
        let mut msg = Gtp2Message::new(Gtp2Header::new(
            Gtp2MessageType::CreateSessionRequest as u8,
            0,
            1,
        ));
        msg.add_ie(Gtp2Ie::from_slice(
            Gtp2IeType::Imsi as u8,
            0,
            &[0x21, 0x43, 0x65],
        ));
        msg.add_ie(Gtp2Ie::from_slice(Gtp2IeType::RatType as u8, 0, &[6]));
        msg.add_ie(Gtp2FTeidIe::new_ipv4(10, 0x1111, [10, 0, 0, 1]).to_ie(0));
        msg.add_ie(Gtp2Ie::from_slice(
            Gtp2IeType::Apn as u8,
            0,
            &[8, b'i', b'n', b't', b'e', b'r', b'n', b'e', b't'],
        ));
        let mut bc = Gtp2BearerContextIe::new();
        bc.set_ebi(5);
        bc.set_bearer_qos(&Gtp2BearerQosIe::new(9, 0, 0, 0, 0));
        msg.add_bearer_context(0, &bc);
        msg
    }

    #[test]
    fn test_parse_create_session_request_complete() {
        let msg = csr_message();
        let parsed = parse_create_session_request(&msg).unwrap();
        assert_eq!(parsed.rat_type, 6);
        assert_eq!(parsed.apn, "internet");
        assert_eq!(parsed.bearer.ebi, 5);
        assert_eq!(parsed.bearer.qos.qci, 9);
        assert_eq!(parsed.sender_fteid.teid, 0x1111);
    }

    #[test]
    fn test_parse_create_session_request_rejects_each_missing_mandatory_ie() {
        // (IE type to remove, expected offending IE in the reject)
        let cases = [
            (Gtp2IeType::Imsi as u8, Gtp2IeType::Imsi as u8),
            (Gtp2IeType::RatType as u8, Gtp2IeType::RatType as u8),
            (Gtp2IeType::FTeid as u8, Gtp2IeType::FTeid as u8),
            (Gtp2IeType::Apn as u8, Gtp2IeType::Apn as u8),
            (
                Gtp2IeType::BearerContext as u8,
                Gtp2IeType::BearerContext as u8,
            ),
        ];
        for (remove, offending) in cases {
            let mut msg = csr_message();
            msg.ies.retain(|ie| ie.ie_type != remove);
            let err = parse_create_session_request(&msg).unwrap_err();
            assert_eq!(err.cause, gtp_cause::MANDATORY_IE_MISSING);
            assert_eq!(err.offending_ie_type, offending);
        }
    }

    #[test]
    fn test_parse_create_session_request_rejects_bearer_without_ebi() {
        let mut msg = csr_message();
        msg.ies
            .retain(|ie| ie.ie_type != Gtp2IeType::BearerContext as u8);
        let mut bc = Gtp2BearerContextIe::new();
        bc.set_bearer_qos(&Gtp2BearerQosIe::new(9, 0, 0, 0, 0));
        msg.add_bearer_context(0, &bc);

        let err = parse_create_session_request(&msg).unwrap_err();
        assert_eq!(err.cause, gtp_cause::MANDATORY_IE_MISSING);
        assert_eq!(err.offending_ie_type, Gtp2IeType::Ebi as u8);
    }

    #[test]
    fn test_parse_create_session_request_rejects_bearer_without_qos() {
        let mut msg = csr_message();
        msg.ies
            .retain(|ie| ie.ie_type != Gtp2IeType::BearerContext as u8);
        let mut bc = Gtp2BearerContextIe::new();
        bc.set_ebi(5);
        msg.add_bearer_context(0, &bc);

        let err = parse_create_session_request(&msg).unwrap_err();
        assert_eq!(err.cause, gtp_cause::MANDATORY_IE_MISSING);
        assert_eq!(err.offending_ie_type, Gtp2IeType::BearerQos as u8);
    }

    #[test]
    fn test_parse_modify_bearer_request() {
        let mut msg = Gtp2Message::new(Gtp2Header::new(
            Gtp2MessageType::ModifyBearerRequest as u8,
            1,
            2,
        ));
        let mut bc = Gtp2BearerContextIe::new();
        bc.set_ebi(5);
        bc.set_fteid(0, &Gtp2FTeidIe::new_ipv4(0, 0x2222, [10, 0, 0, 2]));
        msg.add_bearer_context(0, &bc);

        let parsed = parse_modify_bearer_request(&msg).unwrap();
        let (ebi, fteid) = parsed.bearers[0].clone();
        assert_eq!(parsed.bearers.len(), 1);
        assert_eq!(ebi, 5);
        assert_eq!(fteid.unwrap().teid, 0x2222);

        // No bearer context at all is allowed (e.g. TAU without bearer change)
        let msg = Gtp2Message::new(Gtp2Header::new(
            Gtp2MessageType::ModifyBearerRequest as u8,
            1,
            3,
        ));
        assert!(parse_modify_bearer_request(&msg)
            .unwrap()
            .bearers
            .is_empty());
    }

    /// #766, TS 29.274 Table 7.2.7-1: every Bearer Context to be modified is
    /// read, and the Bearer Contexts to be removed (instance 1) apart.
    #[test]
    fn every_bearer_context_to_be_modified_is_parsed() {
        let mut msg = Gtp2Message::new(Gtp2Header::new(
            Gtp2MessageType::ModifyBearerRequest as u8,
            1,
            5,
        ));
        for (ebi, teid) in [(5u8, 0x5555u32), (6, 0x6666)] {
            let mut bc = Gtp2BearerContextIe::new();
            bc.set_ebi(ebi);
            bc.set_fteid(0, &Gtp2FTeidIe::new_ipv4(0, teid, [10, 0, 0, ebi]));
            msg.add_bearer_context(0, &bc);
        }
        let mut removed = Gtp2BearerContextIe::new();
        removed.set_ebi(7);
        msg.add_bearer_context(1, &removed);

        let parsed = parse_modify_bearer_request(&msg).unwrap();
        let got: Vec<(u8, u32)> = parsed
            .bearers
            .iter()
            .map(|(e, f)| (*e, f.as_ref().unwrap().teid))
            .collect();
        assert_eq!(got, vec![(5, 0x5555), (6, 0x6666)]);
        assert_eq!(parsed.to_remove, vec![7]);

        // The same EBI twice is refused.
        let mut bc = Gtp2BearerContextIe::new();
        bc.set_ebi(5);
        msg.add_bearer_context(0, &bc);
        assert!(parse_modify_bearer_request(&msg).is_err());
    }

    #[test]
    fn test_parse_modify_bearer_request_rejects_bearer_without_ebi() {
        let mut msg = Gtp2Message::new(Gtp2Header::new(
            Gtp2MessageType::ModifyBearerRequest as u8,
            1,
            4,
        ));
        let mut bc = Gtp2BearerContextIe::new();
        bc.set_fteid(0, &Gtp2FTeidIe::new_ipv4(0, 0x2222, [10, 0, 0, 2]));
        msg.add_bearer_context(0, &bc);

        let err = parse_modify_bearer_request(&msg).unwrap_err();
        assert_eq!(err.cause, gtp_cause::MANDATORY_IE_MISSING);
        assert_eq!(err.offending_ie_type, Gtp2IeType::Ebi as u8);
    }

    #[test]
    fn test_parse_delete_session_request() {
        let mut msg = Gtp2Message::new(Gtp2Header::new(
            Gtp2MessageType::DeleteSessionRequest as u8,
            1,
            5,
        ));
        msg.add_ie(Gtp2EbiIe::new(5).to_ie(0));
        msg.add_ie(
            Gtp2IndicationIe {
                si: true,
                ..Default::default()
            }
            .to_ie(0),
        );

        let parsed = parse_delete_session_request(&msg).unwrap();
        assert_eq!(parsed.linked_ebi, 5);
        assert!(parsed.scope_indication);

        // Missing linked EBI is rejected
        let msg = Gtp2Message::new(Gtp2Header::new(
            Gtp2MessageType::DeleteSessionRequest as u8,
            1,
            6,
        ));
        let err = parse_delete_session_request(&msg).unwrap_err();
        assert_eq!(err.cause, gtp_cause::CONDITIONAL_IE_MISSING);
        assert_eq!(err.offending_ie_type, Gtp2IeType::Ebi as u8);
    }

    #[test]
    fn test_parse_ddn_ack_requires_cause() {
        let mut msg = Gtp2Message::new(Gtp2Header::new(
            Gtp2MessageType::DownlinkDataNotificationAcknowledge as u8,
            1,
            7,
        ));
        let err = parse_downlink_data_notification_ack(&msg).unwrap_err();
        assert_eq!(err.cause, gtp_cause::MANDATORY_IE_MISSING);
        assert_eq!(err.offending_ie_type, Gtp2IeType::Cause as u8);

        msg.add_ie(Gtp2CauseIe::new(gtp_cause::REQUEST_ACCEPTED).to_ie(0));
        let parsed = parse_downlink_data_notification_ack(&msg).unwrap();
        assert_eq!(parsed.cause, gtp_cause::REQUEST_ACCEPTED);
    }

    #[test]
    fn test_parse_ddn_failure_indication_requires_cause() {
        let msg = Gtp2Message::new(Gtp2Header::new(
            Gtp2MessageType::DownlinkDataNotificationFailureIndication as u8,
            1,
            8,
        ));
        assert!(parse_downlink_data_notification_failure_indication(&msg).is_err());
    }

    #[test]
    fn test_parse_bearer_response() {
        let mut msg = Gtp2Message::new(Gtp2Header::new(
            Gtp2MessageType::CreateBearerResponse as u8,
            1,
            9,
        ));
        // Missing Cause is rejected
        assert_eq!(
            parse_bearer_response(&msg).unwrap_err().cause,
            gtp_cause::MANDATORY_IE_MISSING
        );

        msg.add_ie(Gtp2CauseIe::new(gtp_cause::REQUEST_ACCEPTED).to_ie(0));
        let mut bc = Gtp2BearerContextIe::new();
        bc.set_ebi(6);
        bc.set_cause(&Gtp2CauseIe::new(gtp_cause::REQUEST_ACCEPTED));
        msg.add_bearer_context(0, &bc);

        let parsed = parse_bearer_response(&msg).unwrap();
        assert_eq!(parsed.cause, gtp_cause::REQUEST_ACCEPTED);
        assert_eq!(parsed.bearer_ebi, Some(6));
        assert_eq!(parsed.bearer_cause, Some(gtp_cause::REQUEST_ACCEPTED));
    }
}
