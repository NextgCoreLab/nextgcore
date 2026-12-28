//! N26 (and S10) GTPv2-C message building and parsing for the MME (#347).
//!
//! The MME is the **new** node in the 5GS→EPS idle-mode mobility procedure
//! (TS 23.502 §4.11.1.3.2 over TS 23.401 §5.3.3.1): it receives a TRACKING AREA UPDATE
//! REQUEST from a UE that has just left NG-RAN, asks the old AMF for the UE's context
//! with a **Context Request**, and acknowledges the **Context Response** it gets back.
//!
//! Split from [`crate::n26_path`] the same way `s11_build` is split from `gtp_path`:
//! this module is pure — it turns context into messages and messages into data, with no
//! socket and no globals — so every wire assertion in its tests is a value comparison
//! rather than a transport test.
//!
//! # Interface types
//!
//! `S10_N26_MME_GTP_C = 12` is the F-TEID interface type the MME puts in its own
//! `S3/S16/S10/N26 Address and TEID for Control Plane` IE, and `N26_AMF_GTP_C = 40` is
//! what it expects from the AMF. Both constants were defined in
//! `bins/nextgcore-smfd/src/gtp_build.rs:489,517` and, until this issue, **nothing in
//! the workspace referenced either** — they were the whole of the tree's N26 support.
//! They are re-declared here rather than imported because smfd is a separate binary
//! crate with no library target, so there is nothing to import from; the values are
//! pinned against TS 29.274 Table 8.22-1 by
//! `n26_fteid_interface_types_match_ts29274_table_8_22_1`.

use crate::context::PlmnId;
use crate::context::{EpsGuti, MmeUe};
use bytes::{BufMut, Bytes, BytesMut};
use nextgcore_core::plmn::PlmnDigits;
use nextgcore_gtp::v2::{
    Gtp2BearerContextIe, Gtp2CauseIe, Gtp2FTeidIe, Gtp2Header, Gtp2Ie, Gtp2IeType,
    Gtp2IndicationIe, Gtp2Message, Gtp2MessageType, Gtp2MmContextIe, Gtp2PdnConnectionIe,
    Gtp2RatTypeIe,
};

/// F-TEID interface type `S10/N26 MME GTP-C`.
///
/// TS 29.274 Table 8.22-1. Mirrors `smfd/src/gtp_build.rs:489`'s `S10_N26_MME_GTP_C`.
pub const S10_N26_MME_GTP_C: u8 = 12;

/// F-TEID interface type `N26 AMF GTP-C`.
///
/// TS 29.274 Table 8.22-1. Mirrors `smfd/src/gtp_build.rs:517`'s `N26_AMF_GTP_C`.
pub const N26_AMF_GTP_C: u8 = 40;

/// RAT Type `EUTRAN` (TS 29.274 §8.17, Table 8.17-1).
///
/// The Context Request's RAT Type IE *"indicates the Radio Access Technology which is
/// used in the **new** system"* (`29274-j60.txt:19794-19796`) — so it is E-UTRAN, the
/// system the UE has moved **to**, not NR.
pub const RAT_TYPE_EUTRAN: u8 = 6;

/// `Complete Request Message Type` = "Complete TAU Request Message".
///
/// TS 29.274 Table 8.46-1 (`29274-j60.txt:29078`): Complete Attach Request is 0,
/// Complete **TAU** Request is **1**. Sending 0 here would tell the old AMF to
/// integrity-check the octets as an ATTACH REQUEST.
pub const COMPLETE_REQUEST_TAU: u8 = 1;

/// GTPv2-C cause `Request accepted` (TS 29.274 Table 8.4-1).
pub use nextgcore_gtp::v2::cause::REQUEST_ACCEPTED as CAUSE_REQUEST_ACCEPTED;

/// GTPv2-C cause `IMSI/IMEI not known` (TS 29.274 Table 8.4-1: 96,
/// `29274-j60.txt:25511`; 92 is "User authentication failed", which this was
/// until #592).
///
/// One of the four message-specific causes §7.3.6 names for a Context Response
/// (`29274-j60.txt:19878`), and the one §7.3.17 names for a Relocation Cancel
/// Response.
pub use nextgcore_gtp::v2::cause::IMSI_IMEI_NOT_KNOWN as CAUSE_IMSI_IMEI_NOT_KNOWN;

/// GTPv2-C cause `Context Not Found` (TS 29.274 Table 8.4-1: 64, `29274-j60.txt:25444`).
///
/// §5.5.2 (`29274-j60.txt:2189-2192`): a node receiving a message whose header TEID-C is not
/// known "shall respond with "Context not found" Cause in the corresponding response message
/// to the sender, the TEID used in the GTPv2-C header in the response message shall be then
/// set to zero."
pub use nextgcore_gtp::v2::cause::CONTEXT_NOT_FOUND as CAUSE_CONTEXT_NOT_FOUND;

/// GTPv2-C cause `Request rejected` (TS 29.274 Table 8.4-1).
pub use nextgcore_gtp::v2::cause::REQUEST_REJECTED_REASON_NOT_SPECIFIED as CAUSE_REQUEST_REJECTED;

/// GTPv2-C cause `Relocation failure` (TS 29.274 Table 8.4-1), #408.
///
/// §7.3.2 (`29274-j60.txt:19133-19136`) names it as the Forward Relocation Response's
/// message-specific cause: *"The relocation has not been accepted by the target MME/SGSN/AMF if
/// the Cause IE value differs from 'Request accepted'. Possible Cause values are specified in
/// Table 8.4-1. Message specific cause values are: - 'Relocation failure'."* Specific rather
/// than the generic `Request rejected`, because it tells the source AMF the relocation itself
/// failed rather than that the request was malformed — and those lead an operator to different
/// places.
///
/// **81**, read off its own Table 8.4-1 row (`29274-j60.txt:25480`), not counted to from a
/// neighbour — row 75 is *"Syntactic error in the TFT operation"* and an early draft of this
/// constant had it (#401's lesson).
pub use nextgcore_gtp::v2::cause::RELOCATION_FAILURE as CAUSE_RELOCATION_FAILURE;

/// GTPv2-C cause `Mandatory IE incorrect` (TS 29.274 Table 8.4-1: 69, `29274-j60.txt:25456`).
///
/// §7.7.8 (`29274-j60.txt:23425-23432`): a request with a mandatory or verifiable
/// conditional IE carrying a semantically invalid value is answered with this cause and the
/// type and instance of the offending IE.
pub use nextgcore_gtp::v2::cause::MANDATORY_IE_INCORRECT as CAUSE_MANDATORY_IE_INCORRECT;

/// GTPv2-C cause `Conditional IE missing` (TS 29.274 Table 8.4-1: 103, `29274-j60.txt:25525`).
pub use nextgcore_gtp::v2::cause::CONDITIONAL_IE_MISSING as CAUSE_CONDITIONAL_IE_MISSING;

/// `Target Type` = `Macro eNodeB ID` (TS 29.274 Table 8.51-1).
pub const TARGET_TYPE_MACRO_ENODEB: u8 = 1;

/// `Target Type` = `Extended Macro eNodeB ID` (TS 29.274 Table 8.51-1).
pub const TARGET_TYPE_EXTENDED_MACRO_ENODEB: u8 = 4;

/// The target eNB a 5GS to EPS Forward Relocation Request names (#741).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnbTarget {
    /// The eNB's PLMN, from octets 6-8.
    pub plmn_id: PlmnId,
    /// The eNB id, right-aligned.
    pub enb_id: u32,
    /// The id's length in bits: 20 (macro), 18 (short macro) or 21 (long macro).
    pub enb_id_bits: u8,
    /// The selected EPS TAC, from octets 12-13.
    pub tac: u16,
}

/// Parse a Target Identification body (TS 29.274 §8.51, from octet 5) naming an eNB (#741).
///
/// | Target Type | octet 9 | figure |
/// |---|---|---|
/// | 1 Macro eNodeB ID | spare(4), id bits 20..17 | 8.51-2 |
/// | 4 Extended Macro eNodeB ID, SMeNB clear | SMeNB, spare(2), id bits 21..17 | 8.51-4 |
/// | 4 Extended Macro eNodeB ID, SMeNB set | SMeNB, spare(2), 000, id bits 18..17 | 8.51-4 |
///
/// Spare bits, and bits 5-3 of octet 9 for a short macro id, are ignored as the figures
/// require of a receiver. Any other Target Type is refused: it names no eNB, so there is
/// nothing in EPS to relocate the UE to.
pub fn parse_enb_target_identification(body: &[u8]) -> Result<EnbTarget, String> {
    if body.len() < 9 {
        return Err(format!(
            "Target Identification is {} octets; Target Types 1 and 4 need 9 (octets 5-13)",
            body.len()
        ));
    }
    let plmn_id = PlmnId::from_nas_octets([body[1], body[2], body[3]]);
    let low = u32::from(u16::from_be_bytes([body[5], body[6]]));
    let (enb_id, enb_id_bits) = match body[0] {
        TARGET_TYPE_MACRO_ENODEB => ((u32::from(body[4] & 0x0F) << 16) | low, 20),
        TARGET_TYPE_EXTENDED_MACRO_ENODEB if body[4] & 0x80 != 0 => {
            ((u32::from(body[4] & 0x03) << 16) | low, 18)
        }
        TARGET_TYPE_EXTENDED_MACRO_ENODEB => ((u32::from(body[4] & 0x1F) << 16) | low, 21),
        other => {
            return Err(format!(
                "Target Type {other} names no eNB (Table 8.51-1); a 5GS to EPS handover \
                 targets a Macro (1) or Extended Macro (4) eNodeB"
            ))
        }
    };
    Ok(EnbTarget {
        plmn_id,
        enb_id,
        enb_id_bits,
        tac: u16::from_be_bytes([body[7], body[8]]),
    })
}

/// A **Forward Relocation Response** refusing a request over one of its IEs (TS 29.274
/// §7.3.2, §7.7.8): the Cause carries the offending IE's type and instance (§8.4, Figure
/// 8.4-1 octets 7-10, with its Length set to 0).
pub fn build_forward_relocation_rejection(
    sequence_number: u32,
    amf_teid: u32,
    cause: u8,
    offending_ie_type: u8,
    offending_ie_instance: u8,
) -> Gtp2Message {
    let header = Gtp2Header::new(
        Gtp2MessageType::ForwardRelocationResponse as u8,
        amf_teid,
        sequence_number,
    );
    let mut msg = Gtp2Message::new(header);
    let mut cause_body = BytesMut::with_capacity(6);
    cause_body.put_u8(cause);
    cause_body.put_u8(0); // spare | PCE | BCE | CS
    cause_body.put_u8(offending_ie_type);
    cause_body.put_u16(0); // the offending IE's Length is set to 0
    cause_body.put_u8(offending_ie_instance & 0x0F);
    msg.add_ie(Gtp2Ie::new(Gtp2IeType::Cause as u8, 0, cause_body.freeze()));
    msg
}

/// Build a **Context Request** (TS 29.274 §7.3.5, message type 130).
///
/// Sent by the new MME to the old AMF over N26 *"as a part of an 5GS to EPS Idle mode
/// Mobility using N26 interface procedure, to get the MM and EPS bearer Contexts for the
/// UE"* (`29274-j60.txt:19615-19617`).
///
/// # IEs, each against its Table 7.3.5-1 row
///
/// | IE | P | why this one | line |
/// |---|---|---|---|
/// | GUTI (117/0) | C | *"The new MME/AMF shall include this IE over S10/N26 interface if the IMSI is not present"* | `:19685` |
/// | Complete TAU request message (116/0) | C | *"shall include this IE if available, and the old MME/AMF may use this IE for integrity check"* | `:19759` |
/// | S3/S16/S10/N26 F-TEID (87/0) | C | *"the address and the TEID for control plane message which is chosen by the new MME/SGSN/AMF"* | `:19765` |
/// | RAT Type (82/0) | C | *"the Radio Access Technology which is used in the new system"* | `:19794` |
/// | Indication (77/0) | CO | MSV, *"when set to 1, indicates that the new system has [...] validated the integrity protection of the TAU request message"* | `:19804` |
///
/// # Why the GUTI and not the IMSI
///
/// Table 7.3.5-1 makes IMSI conditional on the UE *"having been successfully
/// authenticated"* (`:19681`) and the GUTI conditional on *"the IMSI [not being]
/// present"*. At this point in the procedure the MME has done neither — TS 23.401
/// §5.3.3.1 step 4 has the Context Request *precede* authentication, and step 6 says
/// authentication is only mandatory *"if the integrity check of TAU Request message
/// failed"*. So the GUTI is the identity the MME actually has, and it is the one the old
/// AMF is required to reverse-map (TS 23.003 §2.10.2.1.3).
///
/// # `msv`
///
/// Set only when the caller actually verified the TAU REQUEST's integrity. TS 23.401
/// §5.3.3.1 step 4 defines it as *"UE Validated indicates that the new MME has validated
/// the integrity protection of the TAU message"*, and §7.3.6 lets the old node reject
/// with "User authentication failed" when it cannot validate. Asserting MSV on an
/// unverified message would ask the AMF to skip a check the MME also did not make.
pub fn build_context_request(
    sequence_number: u32,
    guti: &EpsGuti,
    complete_tau_request: &[u8],
    local_fteid: &Gtp2FTeidIe,
    ue_validated: bool,
) -> Gtp2Message {
    // TEID 0: the MME does not yet know the AMF's N26 TEID -- learning it is what the
    // Context Response's F-TEID is for. TS 29.274 §5.5.1 makes a request to an unknown
    // peer context carry TEID 0, which is also how every Create Session Request starts.
    let header = Gtp2Header::new(Gtp2MessageType::ContextRequest as u8, 0, sequence_number);
    let mut msg = Gtp2Message::new(header);

    msg.add_ie(encode_guti_ie(guti, 0));

    if !complete_tau_request.is_empty() {
        msg.add_ie(encode_complete_request_message(
            COMPLETE_REQUEST_TAU,
            complete_tau_request,
            0,
        ));
    }

    msg.add_ie(local_fteid.to_ie(0));
    msg.add_ie(rat_type_ie(RAT_TYPE_EUTRAN, 0));

    // Table 7.3.5-1: the Indication IE *"shall be included if any one of the applicable
    // flags is set to 1"* (`:19801`) -- so an unvalidated UE means the IE is OMITTED,
    // not sent with MSV clear. A present-but-zero Indication says "I evaluated every
    // applicable flag and none applies", which is a different claim.
    if ue_validated {
        let indication = Gtp2IndicationIe {
            msv: true,
            ..Default::default()
        };
        let mut value = BytesMut::new();
        indication.encode(&mut value, 0);
        let mut bytes = value.freeze();
        if let Ok(ie) = Gtp2Ie::decode(&mut bytes) {
            msg.add_ie(ie);
        }
    }

    msg
}

/// Build a **Context Acknowledge** (TS 29.274 §7.3.7, message type 132).
///
/// TS 23.401 §5.3.3.1 step 5 ends with *"The buffered data in the old MME is discarded
/// after receipt of Context Acknowledgement"*, and §4.11.1.3.2 step 6 has the old AMF
/// start a guard timer over its UE context. So this is not a formality: an old AMF that
/// never receives it holds state it should have released, and the UE has two cores
/// believing they serve it.
///
/// Addressed to the TEID the AMF supplied in its Context Response, which is what makes
/// it land on the right UE context at the peer rather than on none.
pub fn build_context_acknowledge(sequence_number: u32, amf_teid: u32, cause: u8) -> Gtp2Message {
    let header = Gtp2Header::new(
        Gtp2MessageType::ContextAcknowledge as u8,
        amf_teid,
        sequence_number,
    );
    let mut msg = Gtp2Message::new(header);
    msg.add_ie(Gtp2CauseIe::new(cause).to_ie(0));
    msg
}

/// The GUTI IE (TS 29.274 §8.47, Figure 8.47-1, `29274-j60.txt:29092`).
///
/// | octet | field |
/// |---|---|
/// | 5 | MCC digit 2 \| MCC digit 1 |
/// | 6 | MNC digit 3 \| MCC digit 3 |
/// | 7 | MNC digit 2 \| MNC digit 1 |
/// | 8-9 | MME Group ID |
/// | 10 | MME Code |
/// | 11.. | M-TMSI |
pub fn encode_guti_ie(guti: &EpsGuti, instance: u8) -> Gtp2Ie {
    let mut value = BytesMut::new();
    value.put_slice(&guti.plmn_id.to_nas_octets());
    value.put_u16(guti.mme_gid);
    value.put_u8(guti.mme_code);
    value.put_u32(guti.m_tmsi);
    Gtp2Ie::new(Gtp2IeType::Guti as u8, instance, value.freeze())
}

/// Parse a GUTI IE back into an [`EpsGuti`].
///
/// Returns `None` for anything shorter than the fixed 10 octets Figure 8.47-1 requires
/// (3 PLMN + 2 MME Group ID + 1 MME Code + 4 M-TMSI), because a short GUTI would
/// otherwise resolve to a UE context by accident.
pub fn parse_guti_ie(value: &Bytes) -> Option<EpsGuti> {
    if value.len() < 10 {
        return None;
    }
    let plmn_id = PlmnId::from_nas_octets([value[0], value[1], value[2]]);
    Some(EpsGuti {
        plmn_id,
        mme_gid: u16::from_be_bytes([value[3], value[4]]),
        mme_code: value[5],
        m_tmsi: u32::from_be_bytes([value[6], value[7], value[8], value[9]]),
    })
}

/// The Complete Request Message IE (TS 29.274 §8.46, Figure 8.46-1,
/// `29274-j60.txt:29053`): a one-octet type followed by the verbatim NAS message.
pub fn encode_complete_request_message(
    message_type: u8,
    nas_message: &[u8],
    instance: u8,
) -> Gtp2Ie {
    let mut value = BytesMut::with_capacity(1 + nas_message.len());
    value.put_u8(message_type);
    value.put_slice(nas_message);
    Gtp2Ie::new(
        Gtp2IeType::CompleteRequestMessage as u8,
        instance,
        value.freeze(),
    )
}

/// Split a Complete Request Message IE into its type octet and the NAS message.
pub fn parse_complete_request_message(value: &Bytes) -> Option<(u8, Bytes)> {
    if value.is_empty() {
        return None;
    }
    Some((value[0], value.slice(1..)))
}

/// A RAT Type IE at the given instance.
fn rat_type_ie(rat_type: u8, instance: u8) -> Gtp2Ie {
    let mut value = BytesMut::new();
    Gtp2RatTypeIe::new(rat_type).encode(&mut value, instance);
    let mut bytes = value.freeze();
    Gtp2Ie::decode(&mut bytes).expect("a just-encoded RAT Type IE decodes")
}

/// What a MME learns from a Context Response (TS 29.274 §7.3.6).
#[derive(Debug, Clone, Default)]
pub struct ContextResponseData {
    /// Cause (mandatory, `29274-j60.txt:19957`).
    pub cause: u8,
    /// IMSI, BCD-decoded (conditional, `:19959`).
    pub imsi_bcd: Option<String>,
    /// The UE's MM context, i.e. its mapped EPS security context (`:19975`).
    pub mm_context: Option<Gtp2MmContextIe>,
    /// The UE's EPS PDN connections, one per transferable PDU session (`:19980`).
    ///
    /// Repeated IEs all at instance 0 per §8.39, so this is a `Vec` rather than an
    /// instance-keyed map.
    pub pdn_connections: Vec<Gtp2PdnConnectionIe>,
    /// The AMF's N26 control-plane F-TEID, which the Context Acknowledge is addressed to.
    pub amf_fteid: Option<Gtp2FTeidIe>,
}

impl ContextResponseData {
    /// Did the old AMF accept?
    pub fn accepted(&self) -> bool {
        self.cause == CAUSE_REQUEST_ACCEPTED
    }
}

/// Parse a Context Response.
///
/// Tolerant of absent conditional IEs and strict about the one mandatory one: a response
/// with no Cause is not a rejection, it is unparseable, and treating a missing Cause as
/// acceptance would transfer a context on the strength of a malformed datagram.
pub fn parse_context_response(msg: &Gtp2Message) -> Result<ContextResponseData, String> {
    let cause_ie = msg
        .get_ie(Gtp2IeType::Cause as u8, 0)
        .ok_or_else(|| "Context Response has no Cause IE, which is mandatory".to_string())?;
    let cause = Gtp2CauseIe::decode(&cause_ie.value)
        .map_err(|e| format!("Context Response Cause unparsable: {e}"))?
        .cause;

    let imsi_bcd = authenticated_imsi(msg);

    let mm_context = match msg.get_ie(Gtp2IeType::MmContext as u8, 0) {
        Some(ie) => match Gtp2MmContextIe::decode(&ie.value) {
            Ok(ctx) => Some(ctx),
            Err(e) => {
                // Named rather than swallowed: a Context Response whose MM Context this
                // MME cannot read is a UE it cannot serve securely, and the reason
                // (typically a Security Mode this build does not implement) is the
                // operator-actionable part.
                log::warn!(
                    "N26 Context Response carries an MM Context this MME cannot decode \
                     ({e}); the UE has no transferable security context"
                );
                None
            }
        },
        None => None,
    };

    let mut pdn_connections = Vec::new();
    for ie in msg.get_ies(Gtp2IeType::PdnConnection as u8) {
        match Gtp2PdnConnectionIe::decode(&ie.value) {
            Ok(pdn) => pdn_connections.push(pdn),
            Err(e) => log::warn!("N26 Context Response PDN Connection unparsable: {e}"),
        }
    }

    // Instance 0 is the AMF's own S3/S16/S10/N26 control-plane F-TEID, the same
    // instance the MME used for its own in the request (Table 7.3.6-1).
    let amf_fteid = msg
        .get_ie(Gtp2IeType::FTeid as u8, 0)
        .and_then(|ie| Gtp2FTeidIe::decode(&ie.value).ok());

    Ok(ContextResponseData {
        cause,
        imsi_bcd,
        mm_context,
        pdn_connections,
        amf_fteid,
    })
}

/// The IMSI of `msg`, when the UE is authenticated for it. With the UIMSI flag (TS 29.274 §8.12)
/// it is not used as an identifier (Tables 7.3.1-1 and 7.3.6-1).
fn authenticated_imsi(msg: &Gtp2Message) -> Option<String> {
    let indication = msg
        .get_ie(Gtp2IeType::Indication as u8, 0)
        .and_then(|ie| Gtp2IndicationIe::decode(&ie.value).ok());
    msg.get_ie(Gtp2IeType::Imsi as u8, 0)
        .filter(|_| !indication.is_some_and(|i| i.uimsi))
        .map(|ie| bcd_to_string(&ie.value))
}

/// Decode a TBCD-encoded identity (TS 29.274 §8.3) to digits.
///
/// Low nibble first, and `0xF` terminates — the same convention
/// `nextgcore_dbi::types::nextgcore_bcd_to_buffer` encodes with, read in the opposite
/// direction. Written here rather than reused because that function is an encoder with
/// no inverse in the tree, and its crate is not in mmed's dependency graph for this
/// purpose.
fn bcd_to_string(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        for nibble in [byte & 0x0F, byte >> 4] {
            if nibble == 0x0F {
                return out;
            }
            out.push(char::from_digit(nibble as u32, 16).unwrap_or('0'));
        }
    }
    out
}

/// Encode a BCD digit string for an IMSI/MEI IE (TS 29.274 §8.3).
pub fn string_to_bcd(digits: &str) -> Vec<u8> {
    let chars: Vec<char> = digits.chars().collect();
    let mut out = Vec::with_capacity(chars.len().div_ceil(2));
    for pair in chars.chunks(2) {
        let low = pair[0].to_digit(16).unwrap_or(0) as u8;
        let high = pair.get(1).and_then(|c| c.to_digit(16)).unwrap_or(0x0F) as u8;
        out.push((high << 4) | low);
    }
    out
}

/// The bearers and PDN connections a Context Response asks this MME to install.
///
/// Returned rather than applied, so the caller owns the write-back. That matters here
/// specifically: `MmeContext::sess_find_by_id` and `bearer_find_by_id` return **clones**,
/// and #223 found the same shape in smfd's `sess_add_by_apn` — `create_session` mutated a
/// detached copy, so the wire response was right while the SMF kept no record. A pure
/// function that hands back values cannot make that mistake, and its caller has to be
/// explicit about the write.
#[derive(Debug, Clone)]
pub struct TransferredPdnConnection {
    /// The APN, from the mandatory APN IE.
    pub apn: String,
    /// The default bearer's EBI, from the mandatory Linked EPS Bearer ID.
    pub linked_ebi: u8,
    /// The PGW-C's S5/S8 control-plane TEID.
    pub pgw_s5c_teid: u32,
    /// The PGW-C's S5/S8 control-plane address.
    pub pgw_s5c_ipv4: Option<[u8; 4]>,
    /// The UE's IPv4 address, when the PDN connection has one.
    pub ue_ipv4: Option<[u8; 4]>,
    /// The UE's IPv6 address, when the PDN connection has one (#3542).
    pub ue_ipv6: Option<[u8; 16]>,
    /// APN-AMBR uplink, bits per second.
    pub ambr_uplink: u64,
    /// APN-AMBR downlink, bits per second.
    pub ambr_downlink: u64,
    /// Every bearer of this PDN connection, with its QoS.
    pub bearers: Vec<TransferredBearer>,
}

impl TransferredPdnConnection {
    /// The PDN type, which the addresses tell (Table 7.3.6-2: one that is not assigned is not
    /// included). `None` without an address.
    pub fn pdn_type(&self) -> Option<crate::esm_build::PdnType> {
        use crate::esm_build::PdnType;
        match (self.ue_ipv4, self.ue_ipv6) {
            (Some(_), None) => Some(PdnType::Ipv4),
            (None, Some(_)) => Some(PdnType::Ipv6),
            (Some(_), Some(_)) => Some(PdnType::Ipv4v6),
            (None, None) => None,
        }
    }
}

/// One transferred EPS bearer context (TS 29.274 Table 7.3.6-3).
#[derive(Debug, Clone)]
pub struct TransferredBearer {
    /// EPS Bearer ID (mandatory).
    pub ebi: u8,
    /// The mandatory Bearer Level QoS.
    pub qos: nextgcore_gtp::v2::Gtp2BearerQosIe,
    /// The PGW's S5/S8 user-plane TEID (instance 1), when present.
    pub pgw_s5u_teid: Option<u32>,
    /// The PGW's S5/S8 user-plane address (instance 1), when present.
    pub pgw_s5u_ipv4: Option<[u8; 4]>,
}

/// Turn a decoded PDN Connection IE into the values a session and its bearers need.
///
/// Errors name the missing mandatory member rather than defaulting it: a PDN connection
/// with no Linked EPS Bearer ID has no default bearer, and installing it with EBI 0
/// (which TS 24.301 §9.3.2 reserves) would create a session the UE can never address.
pub fn transferred_pdn_connection(
    pdn: &Gtp2PdnConnectionIe,
) -> Result<TransferredPdnConnection, String> {
    let apn = pdn
        .apn()
        .map_err(|e| format!("PDN Connection APN: {e}"))?
        .to_string();
    let linked_ebi = pdn
        .linked_ebi()
        .map_err(|e| format!("PDN Connection Linked EPS Bearer ID: {e}"))?;
    let pgw = pdn
        .pgw_s5s8_control_fteid()
        .map_err(|e| format!("PDN Connection PGW S5/S8 control F-TEID: {e}"))?;
    let ambr = pdn
        .apn_ambr()
        .map_err(|e| format!("PDN Connection APN-AMBR: {e}"))?;

    let mut bearers = Vec::new();
    for bearer in pdn
        .bearer_contexts()
        .map_err(|e| format!("PDN Connection Bearer Contexts: {e}"))?
    {
        let ebi = bearer
            .ebi()
            .map_err(|e| format!("Bearer Context EPS Bearer ID: {e}"))?;
        let qos = bearer
            .bearer_qos()
            .map_err(|e| format!("Bearer Context Bearer QoS: {e}"))?
            .ok_or_else(|| format!("Bearer Context for EBI {ebi} has no Bearer Level QoS"))?;
        // Instance 1 is the PGW S5/S8 user-plane F-TEID (Table 7.3.6-3, `:20920`).
        // Instance 0 is the SGW one, which over N26 is the reserved all-zero value, so
        // it is deliberately NOT read: a zero TEID is what the spec requires there and
        // recording it as a real endpoint would be worse than ignoring it.
        let pgw_u = bearer.fteid(1).ok().flatten();
        bearers.push(TransferredBearer {
            ebi,
            qos,
            pgw_s5u_teid: pgw_u.as_ref().map(|f| f.teid),
            pgw_s5u_ipv4: pgw_u.as_ref().and_then(|f| f.ipv4_addr),
        });
    }

    if bearers.is_empty() {
        return Err(format!(
            "PDN Connection for APN '{apn}' carries no Bearer Context, which Table \
             7.3.6-2 makes mandatory"
        ));
    }

    // TS 29.274 §8.7: the AMBR IE is in kbps; MmeSess::ambr is bits per second, the
    // unit `s11_build` already uses when it puts the session's AMBR back on the wire.
    // Converting here rather than at the two call sites keeps one place that knows.
    Ok(TransferredPdnConnection {
        apn,
        linked_ebi,
        pgw_s5c_teid: pgw.teid,
        pgw_s5c_ipv4: pgw.ipv4_addr,
        ue_ipv4: pdn.ipv4_address(),
        ue_ipv6: pdn.ipv6_address(),
        ambr_uplink: u64::from(ambr.uplink) * 1000,
        ambr_downlink: u64::from(ambr.downlink) * 1000,
        bearers,
    })
}

// ============================================================================
// Forward Relocation (#408) — the MME as the TARGET of a 5GS→EPS handover
// ============================================================================

/// Instance of the `SGW/UPF F-TEID for DL data forwarding` in a Forward Relocation Response's
/// Bearer Context (Table 7.3.2-2, `29274-j60.txt:19461`).
///
/// **2**, and that is the only one of the table's six F-TEID instances applicable to an
/// inter-system move: instance 0 is the eNB/gNB DL endpoint (*"included during a 4G to 5G
/// handover"*, i.e. the other direction), 1 and 5 are *"during the intra-EUTRAN HO"*, 3 and 4 are
/// an SGSN's. Writing the endpoint at the wrong instance would produce a well-formed message the
/// AMF reads as a different procedure's endpoint.
pub const FR_INSTANCE_FORWARDING_FTEID: u8 = 2;

/// What an MME learns from a **Forward Relocation Request** (TS 29.274 §7.3.1), #408.
///
/// The connected-mode counterpart of [`ContextResponseData`]: the same MM Context and PDN
/// Connections, plus the handover-only members. The two are separate types rather than one with
/// optional fields, because Table 7.3.1-1 and Table 7.3.6-1 differ in **presence** as well as
/// content — the MM Context is **M** here and **C** there — and one type would make that
/// distinction unrepresentable.
#[derive(Debug, Clone, Default)]
pub struct ForwardRelocationRequestData {
    /// IMSI, BCD-decoded (conditional, `29274-j60.txt:17786`).
    pub imsi_bcd: Option<String>,
    /// The source AMF's own control-plane F-TEID (**mandatory**, `:17797`).
    ///
    /// Every later message of the procedure is addressed to this TEID, so a request without one
    /// describes a relocation the MME cannot answer.
    pub sender_fteid: Option<Gtp2FTeidIe>,
    /// The UE's MM context, i.e. its mapped EPS security context (**mandatory**, `:17871`).
    ///
    /// Mandatory here, unlike §7.3.6's conditional one — so `None` makes the request malformed
    /// rather than merely unhelpful.
    pub mm_context: Option<Gtp2MmContextIe>,
    /// The UE's EPS PDN connections, one per transferable PDU session (`:17801`).
    pub pdn_connections: Vec<Gtp2PdnConnectionIe>,
    /// The **Source-to-Target** transparent container (`:17995`), F-Container instance 0.
    ///
    /// Relayed into the S1AP HANDOVER REQUEST byte for byte.
    pub source_to_target_container: Option<Vec<u8>>,
    /// The Target Identification (`:18029`), naming the target eNB.
    pub target_identification: Option<Vec<u8>>,
    /// Whether the source set the **Direct Forwarding Indication** (`:17874`, §8.12 bit 5).
    ///
    /// `false` when the Indication IE is absent, which is the normal case from this tree's AMF:
    /// `amfd::n26_build::forward_relocation_indication` returns `None` and explains why. So
    /// this MME establishes **no** indirect forwarding tunnel for such a request, and its
    /// Forward Relocation Response carries no instance-2 F-TEID — which is consistent rather
    /// than a second ceiling, because Table 7.3.2-2 conditions that IE on forwarding applying.
    pub direct_forwarding: bool,
}

/// Parse a **Forward Relocation Request** (TS 29.274 §7.3.1, message type 133), #408.
///
/// Strict about both mandatory IEs and tolerant of the conditional ones. A request with no MM
/// Context is an **error**, not a context with no security: Table 7.3.1-1 marks it **M**
/// (`29274-j60.txt:17871`), and installing the bearers without it would give the UE bearers it
/// cannot integrity-protect any NAS message to use.
pub fn parse_forward_relocation_request(
    msg: &Gtp2Message,
) -> Result<ForwardRelocationRequestData, String> {
    let sender_fteid = msg
        .get_ie(Gtp2IeType::FTeid as u8, 0)
        .and_then(|ie| Gtp2FTeidIe::decode(&ie.value).ok());
    if sender_fteid.is_none() {
        return Err(
            "Forward Relocation Request has no Sender's F-TEID for Control Plane, which Table \
             7.3.1-1 makes MANDATORY (29274-j60.txt:17797); without it no message of this \
             procedure can be addressed back to the source AMF"
                .to_string(),
        );
    }

    let mm_context = match msg.get_ie(Gtp2IeType::MmContext as u8, 0) {
        Some(ie) => Some(Gtp2MmContextIe::decode(&ie.value).map_err(|e| {
            format!(
                "Forward Relocation Request carries an MM Context this MME cannot decode ({e}); \
                 it is MANDATORY (29274-j60.txt:17871) so this is an error rather than a \
                 transfer without security -- typically a Security Mode this build does not \
                 implement"
            )
        })?),
        None => {
            return Err(
                "Forward Relocation Request has no MM Context, which Table 7.3.1-1 makes \
                 MANDATORY (29274-j60.txt:17871) -- unlike the CONDITIONAL one of a Context \
                 Response. Installing the bearers without it would give the UE bearers it \
                 cannot integrity-protect any NAS message to use."
                    .to_string(),
            )
        }
    };

    let mut pdn_connections = Vec::new();
    for ie in msg.get_ies(Gtp2IeType::PdnConnection as u8) {
        match Gtp2PdnConnectionIe::decode(&ie.value) {
            Ok(pdn) => pdn_connections.push(pdn),
            Err(e) => log::warn!("N26 Forward Relocation Request PDN Connection unparsable: {e}"),
        }
    }

    // §8.12 bit 5 is DFI (`29274-j60.txt:25930-25933`): *"If this bit is set to 1, it shall
    // indicate that direct data forwarding applies between the source RAN and the target RAN
    // [...] during an inter-system handover between 5GS and EPS."* An ABSENT Indication IE means
    // the flag is clear, which is a statement -- Table 7.3.1-1 includes the IE only *"if any one
    // of the applicable flags [is] set to 1"*.
    let direct_forwarding = msg
        .get_ie(Gtp2IeType::Indication as u8, 0)
        .and_then(|ie| Gtp2IndicationIe::decode(&ie.value).ok())
        .is_some_and(|ind| ind.dfi);

    Ok(ForwardRelocationRequestData {
        imsi_bcd: authenticated_imsi(msg),
        sender_fteid,
        mm_context,
        pdn_connections,
        // F-Container instance 0 is the E-UTRAN Transparent Container, i.e. the Source-to-Target
        // one in this direction. Instance 1 would be UTRAN's and 2 a BSS container.
        //
        // #476: an F-Container (TS 29.274 §8.48, Figure 8.48-1) is `Spare | Container Type`
        // in octet 5 and the container from octet 6; Table 7.3.1-1 requires Container Type 3
        // here. The type octet is stripped and checked, not relayed to the target eNB as the
        // first octet of its transparent container.
        source_to_target_container: msg
            .get_ie(Gtp2IeType::FContainer as u8, 0)
            .and_then(|ie| strip_eutran_container_type(&ie.value)),
        target_identification: msg
            .get_ie(Gtp2IeType::TargetIdentification as u8, 0)
            .map(|ie| ie.value.to_vec()),
        direct_forwarding,
    })
}

/// Build a **Forward Relocation Response** (TS 29.274 §7.3.2, message type 134), #408.
///
/// # IEs, each against its Table 7.3.2-1 row
///
/// | IE | P | line |
/// |---|---|---|
/// | Cause (2/0) | **M** | `29274-j60.txt:19145` |
/// | Sender's F-TEID for Control Plane (87/0) | C — *"If the Cause IE contains the value 'Request accepted'"* | `:19147` |
/// | List of Set-up Bearers (93/**0**) | C — *"shall contain the EPS bearer \[identifiers\]"* | `:19167` |
/// | E-UTRAN Transparent Container (118/0) | C — the **Target-to-Source** container | `:19258` |
///
/// # The Bearer Contexts follow Table 7.3.2-2, not Table 7.3.1-3
///
/// §7.3.2 (`29274-j60.txt:19396-19397`) says so and says why: *"Bearer Context IE in this
/// message is specified in Table 7.3.2-2, **the source system shall use this IE for data
/// forwarding in handover**"*. That is a different member list from the request's — an EBI plus
/// up to six instance-keyed forwarding F-TEIDs, with no QoS and no PGW endpoint — so reusing
/// Table 7.3.1-3's shape here would send the AMF a bearer description for the wrong table.
///
/// `forwarding_fteid` is `Some` only when this MME actually established an indirect forwarding
/// tunnel, which it does only when the source asked (DFI set). Table 7.3.2-2 conditions the
/// instance-2 IE on *"using indirect data forwarding during [...] a 5GS to EPS handover"*
/// (`:19461-19468`), so offering one unasked would have the source AMF relay an endpoint to a
/// gNB that was never told to forward.
pub fn build_forward_relocation_response(
    sequence_number: u32,
    amf_teid: u32,
    cause: u8,
    local_fteid: Option<&Gtp2FTeidIe>,
    set_up_bearers: &[(u8, Option<Gtp2FTeidIe>)],
    target_to_source_container: &[u8],
) -> Gtp2Message {
    let header = Gtp2Header::new(
        Gtp2MessageType::ForwardRelocationResponse as u8,
        amf_teid,
        sequence_number,
    );
    let mut msg = Gtp2Message::new(header);

    // Cause (M).
    msg.add_ie(Gtp2CauseIe::new(cause).to_ie(0));

    // Sender's F-TEID (C): only on acceptance, which is what the row conditions it on. Sending
    // one with a refusal would offer the AMF an endpoint for a procedure just declined.
    if cause == CAUSE_REQUEST_ACCEPTED {
        if let Some(fteid) = local_fteid {
            msg.add_ie(fteid.to_ie(0));
        }
    }

    // List of Set-up Bearers (C) at instance 0, one Bearer Context each per Table 7.3.2-2.
    for (ebi, forwarding_fteid) in set_up_bearers {
        let mut bearer = Gtp2BearerContextIe::new();
        bearer.set_ebi(*ebi);
        if let Some(fteid) = forwarding_fteid {
            bearer.set_fteid(FR_INSTANCE_FORWARDING_FTEID, fteid);
        }
        msg.add_ie(bearer.to_ie(0));
    }

    // E-UTRAN Transparent Container (C) at instance 0: the Target-to-Source container the target
    // eNB produced, relayed VERBATIM. TS 38.413 §9.3.1.21 has the AMF pass it straight to the
    // source gNB, so any re-encoding here would corrupt what the gNB decodes.
    //
    // #476: written as an F-Container (§8.48) of Container Type 3 (Table 7.3.2-1), not as the
    // bare container.
    if !target_to_source_container.is_empty() {
        let mut value = Vec::with_capacity(1 + target_to_source_container.len());
        value.push(F_CONTAINER_TYPE_EUTRAN);
        value.extend_from_slice(target_to_source_container);
        msg.add_ie(Gtp2Ie::new(
            Gtp2IeType::FContainer as u8,
            0,
            Bytes::from(value),
        ));
    }

    msg
}

/// TS 29.274 Table 7.3.1-1 / 7.3.2-1: Container Type 3, the E-UTRAN Transparent Container.
pub const F_CONTAINER_TYPE_EUTRAN: u8 = 3;

/// The container of an F-Container (§8.48) whose Container Type is the E-UTRAN Transparent
/// Container (#476); `None` for another type or an empty container field.
pub fn strip_eutran_container_type(value: &[u8]) -> Option<Vec<u8>> {
    let (&type_octet, container) = value.split_first()?;
    (type_octet & 0x0F == F_CONTAINER_TYPE_EUTRAN && !container.is_empty())
        .then(|| container.to_vec())
}

/// Build a **Forward Relocation Complete Notification** (TS 29.274 §7.3.3, type 135), #408.
///
/// # Production caller
///
/// [`crate::n26_path::notify_forward_relocation_complete`], reached from
/// `s1ap_handler::handle_handover_notify` — the live S1AP path that fires when the target eNB
/// reports the UE has arrived. Stated here because a builder with only a test caller is the
/// "correct but unreachable" defect this tree keeps growing, and the first draft of this
/// function had exactly that.
///
/// Sent by this MME as the **target** once the UE has arrived: §7.3.3 (`29274-j60.txt:19493-19495`)
/// — *"shall be sent to the source MME/SGSN/AMF to indicate the handover has been successfully
/// finished"*. TS 23.502 §4.11.1.2.1 step 12d then has the source AMF answer and start the timer
/// that releases its NG-RAN resources, so an MME that never sends this leaves the source gNB
/// holding radio resources for a UE that has left.
///
/// Table 7.3.3-1 (`:19500`) has **no mandatory IE**: only a conditional `Indication Flags` and a
/// `Private Extension`. None of the Indication's three flags applies here — ISRAI needs ISR
/// (an EPS/GPRS idle-mode feature this core does not implement), `Notify Source eNB Indication`
/// is set only when *"the target MME receives this indication in the Handover Notify from the
/// target eNodeB"* and S1AP's HandoverNotify carries no such IE, and the IWK-SCEF flag names a
/// node this core has no interface to. So this is a header and nothing else, which is conformant
/// rather than incomplete.
pub fn build_forward_relocation_complete_notification(
    sequence_number: u32,
    amf_teid: u32,
) -> Gtp2Message {
    Gtp2Message::new(Gtp2Header::new(
        Gtp2MessageType::ForwardRelocationCompleteNotification as u8,
        amf_teid,
        sequence_number,
    ))
}

// ============================================================================
// EPS→5GS handover, the MME as SOURCE (#584, TS 23.502 §4.11.1.2.2)
// ============================================================================

/// `Target Type` = `gNodeB ID` (TS 29.274 Table 8.51-1): the target of an EPS
/// to 5GS handover (§8.51.7).
pub const TARGET_TYPE_GNODEB: u8 = 5;

/// F-TEID interface type `S5/S8 PGW GTP-C` (TS 29.274 Table 8.22-1).
pub const S5S8_PGW_GTP_C: u8 = 7;
/// F-TEID interface type `S5/S8 PGW GTP-U` (TS 29.274 Table 8.22-1).
pub const S5S8_PGW_GTP_U: u8 = 5;

/// The NG-RAN node a HANDOVER REQUIRED names (TS 36.413 §9.2.1.6,
/// TargetNgRanNode-ID), restricted to a gNB: the only NG-RAN target Table
/// 8.51-1 gives an EPS to 5GS handover besides an ng-eNB, which this core's
/// AMF does not resolve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GnbTarget {
    /// PLMN of the Global gNB ID. S1AP and GTPv2-C have its digits in different orders.
    pub plmn: PlmnDigits,
    /// gNB ID, right-aligned.
    pub gnb_id: u32,
    /// gNB ID length in bits, 22..=32.
    pub gnb_id_len: u8,
    /// Selected 5GS TAC.
    pub tac: [u8; 3],
}

/// Encode a Target Identification for a gNodeB (TS 29.274 §8.51.7, Figure
/// 8.51.7-1): Target Type 5, MCC/MNC, spare | gNodeB ID Length, the gNodeB ID
/// in four octets ("Bit 1 of Octet 13 is the least significant bit"), 5GS TAC.
pub fn encode_gnb_target_identification(target: &GnbTarget) -> Gtp2Ie {
    let mut v = BytesMut::with_capacity(12);
    v.put_u8(TARGET_TYPE_GNODEB);
    v.put_slice(&target.plmn.to_nas_octets());
    v.put_u8(target.gnb_id_len & 0x3F);
    v.put_u32(target.gnb_id);
    v.put_slice(&target.tac);
    Gtp2Ie::new(Gtp2IeType::TargetIdentification as u8, 0, v.freeze())
}

/// The UE's EPS security context as the MM Context of an EPS→5GS Forward
/// Relocation Request (TS 29.274 §8.38 Figure 8.38-5, Security Mode 4).
///
/// TS 33.501 §8.4.2 step 2: the source MME sends "K_ASME, eKSI, UE EPS
/// security capabilities, selected EPS NAS algorithm identifiers, uplink and
/// downlink EPS NAS COUNTs, {NH, NCC} pair"; the target AMF derives K_AMF'
/// from K_ASME and the NH (§8.6.2), so `nh`/`ncc` are required and NHI is set.
pub fn handover_mm_context(mme_ue: &MmeUe, nh: [u8; 32], ncc: u8) -> Gtp2MmContextIe {
    let cap = &mme_ue.ue_network_capability;
    let mut ue_network_capability = vec![cap.eea, cap.eia, cap.uea, cap.uia];
    ue_network_capability.truncate(usize::from(cap.length).clamp(2, 4));
    let mut kasme = [0u8; 32];
    kasme.copy_from_slice(&mme_ue.kasme[..32]);
    Gtp2MmContextIe {
        ksi_asme: mme_ue.nas_eps.mme_ksi.ksi,
        nhi: true,
        nh: Some(nh),
        ncc,
        used_nas_integrity_algorithm: mme_ue.selected_int_algorithm,
        used_nas_cipher: mme_ue.selected_enc_algorithm,
        nas_downlink_count: mme_ue.dl_count & 0x00FF_FFFF,
        nas_uplink_count: mme_ue.ul_count & 0x00FF_FFFF,
        kasme,
        ue_network_capability,
        ms_network_capability: Vec::new(),
        mei: mme_ue.imeisv[..mme_ue.imeisv_len.min(mme_ue.imeisv.len())].to_vec(),
        access_restriction: 0,
    }
}

/// One PDN connection as `MME/SGSN/AMF UE EPS PDN Connections` (TS 29.274
/// Table 7.3.1-2): APN, the UE's IPv4 and IPv6 addresses that it has, the Linked EBI,
/// the SMF+PGW-C's S5/S8 control F-TEID, the APN-AMBR (kbps) and one Bearer
/// Context per bearer (EBI, the UPF+PGW-U's S5/S8 user-plane F-TEID at
/// instance 1, Bearer QoS) -- the parts TS 23.502 §4.11.1.2.2.2 step 3 names.
pub fn handover_pdn_connection(
    sess: &crate::context::MmeSess,
    bearers: &[crate::context::MmeBearer],
) -> Option<Gtp2PdnConnectionIe> {
    let named = sess
        .linked_ebi
        .filter(|ebi| bearers.iter().any(|b| b.ebi == *ebi));
    let linked_ebi = named.or_else(|| bearers.iter().map(|b| b.ebi).min())?;
    let mut pdn = Gtp2PdnConnectionIe::new();
    pdn.add_ie(nextgcore_gtp::v2::Gtp2ApnIe::from_string(&sess.apn).to_ie(0));
    if sess.paa.addr != [0; 4] {
        pdn.add_ie(Gtp2Ie::new(
            Gtp2IeType::IpAddress as u8,
            0,
            Bytes::copy_from_slice(&sess.paa.addr),
        ));
    }
    if sess.paa.addr6 != [0; 16] {
        pdn.add_ie(Gtp2Ie::new(
            Gtp2IeType::IpAddress as u8,
            1,
            Bytes::copy_from_slice(&sess.paa.addr6),
        ));
    }
    pdn.add_ie(nextgcore_gtp::v2::Gtp2EbiIe::new(linked_ebi).to_ie(0));
    if let Some(v4) = sess.pgw_s5c_ip.ipv4 {
        pdn.add_ie(Gtp2FTeidIe::new_ipv4(S5S8_PGW_GTP_C, sess.pgw_s5c_teid, v4).to_ie(0));
    }
    pdn.add_ie(
        nextgcore_gtp::v2::Gtp2AmbrIe::new(
            u32::try_from(sess.ambr.uplink / 1000).unwrap_or(u32::MAX),
            u32::try_from(sess.ambr.downlink / 1000).unwrap_or(u32::MAX),
        )
        .to_ie(0),
    );
    for bearer in bearers {
        let mut bc = Gtp2BearerContextIe::new();
        bc.set_ebi(bearer.ebi);
        if let Some(v4) = bearer.pgw_s5u_ip.ipv4 {
            bc.set_fteid(
                1,
                &Gtp2FTeidIe::new_ipv4(S5S8_PGW_GTP_U, bearer.pgw_s5u_teid, v4),
            );
        }
        bc.set_bearer_qos(&crate::s11_build::bearer_qos(bearer));
        pdn.add_ie(bc.to_ie(0));
    }
    Some(pdn)
}

/// Build the **Forward Relocation Request** of an EPS→5GS handover (TS 29.274
/// §7.3.1, Table 7.3.1-1's EPS to 5GS rows; TS 23.502 §4.11.1.2.2.2 step 3).
///
/// The header TEID is 0: the MME does not know the AMF's N26 TEID yet.
#[allow(clippy::too_many_arguments)]
pub fn build_eps_to_5gs_forward_relocation_request(
    sequence_number: u32,
    imsi_bcd: &str,
    sender_fteid: &Gtp2FTeidIe,
    mm_context: &Gtp2MmContextIe,
    pdn_connections: &[Gtp2PdnConnectionIe],
    source_to_target_container: &[u8],
    target: &GnbTarget,
    direct_forwarding: bool,
) -> Gtp2Message {
    let mut msg = Gtp2Message::new(Gtp2Header::new(
        Gtp2MessageType::ForwardRelocationRequest as u8,
        0,
        sequence_number,
    ));
    if !imsi_bcd.is_empty() {
        msg.add_ie(Gtp2Ie::new(
            Gtp2IeType::Imsi as u8,
            0,
            Bytes::from(string_to_bcd(imsi_bcd)),
        ));
    }
    msg.add_ie(sender_fteid.to_ie(0));
    for pdn in pdn_connections {
        msg.add_ie(pdn.to_ie(0));
    }
    msg.add_ie(mm_context.to_ie(0));
    // Indication (C): included only "if any one of the applicable flags is set
    // to 1"; DFI is the one this procedure has.
    if direct_forwarding {
        let indication = Gtp2IndicationIe {
            dfi: true,
            ..Gtp2IndicationIe::new()
        };
        msg.add_ie(indication.to_ie(0));
    }
    let mut container = Vec::with_capacity(1 + source_to_target_container.len());
    container.push(F_CONTAINER_TYPE_EUTRAN);
    container.extend_from_slice(source_to_target_container);
    msg.add_ie(Gtp2Ie::new(
        Gtp2IeType::FContainer as u8,
        0,
        Bytes::from(container),
    ));
    msg.add_ie(encode_gnb_target_identification(target));
    msg
}

/// What the target AMF answered in a Forward Relocation Response (TS 29.274
/// §7.3.2) to an EPS→5GS Forward Relocation Request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpsTo5gsRelocationResponse {
    /// Cause (M).
    pub cause: u8,
    /// The AMF's N26 TEID (Sender's F-TEID, C on acceptance).
    pub amf_teid: Option<u32>,
    /// EBIs of the List of Set-up Bearers, `None` when the list is absent.
    pub set_up_ebis: Option<Vec<u8>>,
    /// The NG-RAN Target-to-Source container, Container Type octet removed.
    pub target_to_source_container: Option<Vec<u8>>,
}

/// Parse a Forward Relocation Response to an EPS→5GS Forward Relocation Request.
pub fn parse_eps_to_5gs_forward_relocation_response(
    msg: &Gtp2Message,
) -> Result<EpsTo5gsRelocationResponse, String> {
    let cause = msg
        .get_ie(Gtp2IeType::Cause as u8, 0)
        .and_then(|ie| ie.value.first().copied())
        .ok_or("Forward Relocation Response has no Cause (Table 7.3.2-1, M)")?;
    let amf_teid = msg
        .get_ie(Gtp2IeType::FTeid as u8, 0)
        .and_then(|ie| Gtp2FTeidIe::decode(&ie.value).ok())
        .map(|f| f.teid);
    let bearers: Vec<u8> = msg
        .get_ies(Gtp2IeType::BearerContext as u8)
        .into_iter()
        .filter(|ie| ie.instance == 0)
        .filter_map(|ie| Gtp2BearerContextIe::decode(&ie.value).ok())
        .filter_map(|b| b.ebi().ok())
        .collect();
    let set_up_ebis = (!bearers.is_empty()).then_some(bearers);
    let target_to_source_container = msg
        .get_ie(Gtp2IeType::FContainer as u8, 0)
        .and_then(|ie| strip_eutran_container_type(&ie.value));
    Ok(EpsTo5gsRelocationResponse {
        cause,
        amf_teid,
        set_up_ebis,
        target_to_source_container,
    })
}

/// Build a **Forward Relocation Complete Acknowledge** (TS 29.274 §7.3.4,
/// type 136): the source MME's answer to the target AMF's Forward Relocation
/// Complete Notification (TS 23.502 §4.11.1.2.2.3 step 6). Cause (M).
pub fn build_forward_relocation_complete_acknowledge(
    sequence_number: u32,
    amf_teid: u32,
    cause: u8,
) -> Gtp2Message {
    let mut msg = Gtp2Message::new(Gtp2Header::new(
        Gtp2MessageType::ForwardRelocationCompleteAcknowledge as u8,
        amf_teid,
        sequence_number,
    ));
    msg.add_ie(Gtp2CauseIe::new(cause).to_ie(0));
    msg
}

/// Build a **Relocation Cancel Request** (TS 29.274 §7.3.16, type 139) for an
/// EPS→5GS handover the source eNB cancelled (TS 23.502 §4.11.1.2.3 step 2,
/// #592).
///
/// - Header TEID: the target AMF's N26 TEID once its Forward Relocation
///   Response gave it, else 0 (§5.5.2: zero "except for the case where the old
///   ... MME ... has already been assigned the Tunnel Endpoint Identifier
///   Control Plane of the new ... AMF").
/// - IMSI (C): present for every UE that has one (Table 7.3.16-1).
pub fn build_relocation_cancel_request(
    sequence_number: u32,
    amf_teid: Option<u32>,
    imsi_bcd: &str,
) -> Gtp2Message {
    let mut msg = Gtp2Message::new(Gtp2Header::new(
        Gtp2MessageType::RelocationCancelRequest as u8,
        amf_teid.unwrap_or(0),
        sequence_number,
    ));
    if !imsi_bcd.is_empty() {
        msg.add_ie(Gtp2Ie::new(
            Gtp2IeType::Imsi as u8,
            0,
            Bytes::from(string_to_bcd(imsi_bcd)),
        ));
    }
    msg
}

/// The IMSI digits of a Relocation Cancel Request (TS 29.274 Table 7.3.16-1), #963: this
/// MME is the target of a 5GS to EPS handover the source AMF cancels.
pub fn relocation_cancel_request_imsi(msg: &Gtp2Message) -> Option<String> {
    let ie = msg.get_ie(Gtp2IeType::Imsi as u8, 0)?;
    Some(bcd_to_string(&ie.value)).filter(|d| !d.is_empty())
}

/// Build a **Relocation Cancel Response** (TS 29.274 §7.3.17, type 140), #963: the Cause
/// alone (Table 7.3.17-1), addressed to the source AMF's TEID when known, else 0 (§5.5.2).
pub fn build_relocation_cancel_response(
    sequence_number: u32,
    amf_teid: u32,
    cause: u8,
) -> Gtp2Message {
    let mut msg = Gtp2Message::new(Gtp2Header::new(
        Gtp2MessageType::RelocationCancelResponse as u8,
        amf_teid,
        sequence_number,
    ));
    msg.add_ie(Gtp2CauseIe::new(cause).to_ie(0));
    msg
}

/// The Cause of a Relocation Cancel Response (TS 29.274 §7.3.17, Table 7.3.17-1).
pub fn relocation_cancel_response_cause(msg: &Gtp2Message) -> Option<u8> {
    let ie = msg.get_ie(Gtp2IeType::Cause as u8, 0)?;
    Gtp2CauseIe::decode(&ie.value).ok().map(|c| c.cause)
}

/// Apply a decoded MM Context to a UE's EPS security context (TS 33.501 §8.6.1).
///
/// Takes `&mut MmeUe` so the caller must already hold the pool write lock — the write-back
/// hazard again. Every field comes from the MM Context; nothing is invented, and nothing
/// the AMF did not send is left at a previous value that a later NAS message would use.
pub fn apply_mm_context(mme_ue: &mut MmeUe, ctx: &Gtp2MmContextIe) {
    mme_ue.kasme.copy_from_slice(&ctx.kasme);
    // TS 33.501 §8.6.1 (`33501-k20.txt:11748-11751`): *"The eKSI for the newly derived
    // K_ASME key shall be defined such as the value field is taken from the ngKSI and
    // the type field is set to indicate a mapped security context."*
    //
    // TSC = 1 is "mapped security context" (TS 24.301 §9.9.3.21). Setting it to 0 would
    // claim the UE holds a NATIVE EPS context derived from an EPS AKA run that never
    // happened, and the UE — which knows it is mapped — would then disagree with the MME
    // about which context to use, failing every subsequent integrity check.
    mme_ue.nas_eps.mme_ksi.ksi = ctx.ksi_asme;
    mme_ue.nas_eps.mme_ksi.tsc = 1;
    mme_ue.nas_eps.ue_ksi.ksi = ctx.ksi_asme;
    mme_ue.nas_eps.ue_ksi.tsc = 1;
    // §8.6.1: *"The EPS uplink and downlink NAS COUNT values in the mapped context shall
    // be set to the uplink and downlink NAS COUNT values of the current 5G security
    // context respectively."* -- i.e. carried across, not reset to zero.
    mme_ue.dl_count = ctx.nas_downlink_count;
    mme_ue.ul_count = ctx.nas_uplink_count;
    // The AMF's is the one of the last message that it verified (TS 24.501 §4.4.3.1).
    mme_ue.ul_count_established = true;
    // TS 33.501 §8.3.2 step 4: at a handover, the pair for the target eNB.
    if let Some(nh) = ctx.nh.filter(|_| ctx.nhi) {
        mme_ue.nh = nh;
        mme_ue.nhcc = ctx.ncc & 0x07;
    }
    // §8.6.1: *"The selected EPS NAS algorithms shall be set to the EPS algorithms
    // signalled to the UE by the AMF"*, which is what the MM Context's Used NAS
    // Cipher / Used NAS integrity protection algorithm carry.
    // The NAS keys come from K_ASME' with those algorithms: the UE has them too, and the TAU
    // ACCEPT is protected with them (TS 33.501 §8.5.2 step 6).
    crate::nas_security::derive_nas_keys(
        mme_ue,
        crate::nas_security::SelectedNasAlgorithms {
            integrity: ctx.used_nas_integrity_algorithm,
            ciphering: ctx.used_nas_cipher,
        },
    );
    // The UE network capability the AMF forwarded (Figure 8.38-5's length-prefixed
    // `UE Network Capability`, TS 24.301 §9.9.3.34 contents).
    //
    // Parsed by `emm_handler::parse_ue_network_capability` rather than re-masked here, so
    // there is ONE reading of §9.9.3.34's octets in this crate — the #335/#340 lesson.
    // The field-by-field copy is because `emm_handler` and `context` declare two distinct
    // `UeNetworkCapability` types (the former is the parser's output, the latter is what
    // `MmeUe` stores), and adding a third conversion impl for one call site would be more
    // surface than the four assignments it saves. `length` is the *contents* length, which
    // is what the IE's own length octet carries.
    if !ctx.ue_network_capability.is_empty() {
        let parsed = crate::emm_handler::parse_ue_network_capability(&ctx.ue_network_capability);
        mme_ue.ue_network_capability.eea = parsed.eea;
        mme_ue.ue_network_capability.eia = parsed.eia;
        mme_ue.ue_network_capability.uea = parsed.uea;
        mme_ue.ue_network_capability.uia = parsed.uia;
        mme_ue.ue_network_capability.epco = parsed.epco;
        mme_ue.ue_network_capability.length =
            ctx.ue_network_capability.len().min(u8::MAX as usize) as u8;
    }
    // The transferred context IS established security: the UE is already
    // integrity-protecting with these keys (TS 24.301 §5.5.3.2.2 case z has it protect
    // the TAU REQUEST with the 5G context, and case zd with the mapped EPS one), so a
    // MME that left this false would re-authenticate a UE that needs no
    // re-authentication and reject the TAU as implicitly detached.
    mme_ue.security_context_available = true;
}

#[cfg(test)]
mod tests {
    /// Table 7.3.1-2: each address that the UE has, IPv4 at instance 0 and IPv6 at instance 1.
    #[test]
    fn a_pdn_connection_names_both_addresses_of_the_ue_3542() {
        let four = [10, 45, 0, 7];
        let mut six = [0u8; 16];
        six[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        six[15] = 2;
        let bearer = crate::context::MmeBearer {
            ebi: 5,
            ..Default::default()
        };
        for (v4, v6) in [
            (Some(four), None),
            (None, Some(six)),
            (Some(four), Some(six)),
        ] {
            let mut sess = crate::context::MmeSess {
                apn: "internet".into(),
                ..Default::default()
            };
            sess.paa.addr = v4.unwrap_or_default();
            sess.paa.addr6 = v6.unwrap_or_default();
            let pdn = handover_pdn_connection(&sess, std::slice::from_ref(&bearer)).unwrap();
            assert_eq!((pdn.ipv4_address(), pdn.ipv6_address()), (v4, v6));
        }
    }

    /// #476, strict peer: the Forward Relocation Response this MME builds is read by amfd's
    /// REAL parser with the F-Container's Container Type octet stripped — so the source gNB gets
    /// the target eNB's container byte for byte, without a spurious leading `0x03`.
    #[test]
    fn amfd_reads_the_target_to_source_container_without_its_type_octet() {
        let response =
            build_forward_relocation_response(7, 0x0476, 16, None, &[(5, None)], &[0xF4, 0x08]);
        // TS 29.274 Figure 8.48-1: octet 5 is Spare | Container Type (3), the container from 6.
        assert_eq!(
            response
                .get_ie(Gtp2IeType::FContainer as u8, 0)
                .unwrap()
                .value
                .as_ref(),
            &[0x03, 0xF4, 0x08]
        );
        let mut wire = bytes::Bytes::from(response.encode().to_vec());
        let decoded = Gtp2Message::decode(&mut wire).unwrap();
        let parsed =
            nextgcore_amfd::n26_build::parse_forward_relocation_response(&decoded).unwrap();
        assert_eq!(
            parsed.target_to_source_container.as_deref(),
            Some(&[0xF4, 0x08][..])
        );
    }

    #[test]
    fn only_a_type_3_f_container_with_contents_is_an_eutran_container() {
        assert_eq!(
            strip_eutran_container_type(&[0x03, 0xAA, 0xBB]),
            Some(vec![0xAA, 0xBB])
        );
        // The spare high nibble does not change the type.
        assert_eq!(strip_eutran_container_type(&[0xF3, 0xAA]), Some(vec![0xAA]));
        assert_eq!(
            strip_eutran_container_type(&[0x01, 0xAA]),
            None,
            "UTRAN, not E-UTRAN"
        );
        assert_eq!(
            strip_eutran_container_type(&[0x03]),
            None,
            "no container field"
        );
        assert_eq!(strip_eutran_container_type(&[]), None);
    }

    use super::*;

    fn plmn() -> PlmnId {
        PlmnId::new("001", "01")
    }

    fn test_guti() -> EpsGuti {
        EpsGuti {
            plmn_id: plmn(),
            mme_gid: 0xAB9B,
            mme_code: 0x6A,
            m_tmsi: 0x1234_5678,
        }
    }

    /// The two F-TEID interface types, against Table 8.22-1 and against smfd's
    /// constants, which are the values #62 left in the tree with no reader.
    #[test]
    fn n26_fteid_interface_types_match_ts29274_table_8_22_1() {
        assert_eq!(
            S10_N26_MME_GTP_C, 12,
            "the MME's own N26 control-plane interface type is 12, matching \
             smfd/src/gtp_build.rs:489's S10_N26_MME_GTP_C"
        );
        assert_eq!(
            N26_AMF_GTP_C, 40,
            "the AMF's is 40, matching smfd/src/gtp_build.rs:517's N26_AMF_GTP_C"
        );
        assert_ne!(
            S10_N26_MME_GTP_C, N26_AMF_GTP_C,
            "the two ends of N26 must not share an interface type, or a peer cannot tell \
             an MME F-TEID from an AMF one"
        );
    }

    /// The Complete Request Message type must be TAU (1), not Attach (0).
    #[test]
    fn complete_request_message_type_is_tau_not_attach() {
        assert_eq!(
            COMPLETE_REQUEST_TAU, 1,
            "TS 29.274 Table 8.46-1 (29274-j60.txt:29078): Complete Attach Request is 0, \
             Complete TAU Request is 1 -- sending 0 would have the old AMF \
             integrity-check the octets as an ATTACH REQUEST"
        );
    }

    /// The GUTI IE, at its Figure 8.47-1 byte positions.
    #[test]
    fn guti_ie_encodes_ts29274_figure_8_47_1_field_positions() {
        let ie = encode_guti_ie(&test_guti(), 0);
        assert_eq!(ie.ie_type, 117, "GUTI is IE type 117");
        assert_eq!(
            ie.value.len(),
            10,
            "3 PLMN + 2 MME Group ID + 1 MME Code + 4 M-TMSI (Figure 8.47-1)"
        );
        // Octets 8-9 of the figure = contents[3..5]: MME Group ID, big-endian.
        assert_eq!(
            &ie.value[3..5],
            &[0xAB, 0x9B],
            "MME Group ID occupies figure octets 8-9 = contents offset 3"
        );
        // Octet 10 = contents[5]: MME Code.
        assert_eq!(
            ie.value[5], 0x6A,
            "MME Code is figure octet 10 = contents offset 5"
        );
        // Octets 11.. = contents[6..10]: M-TMSI, big-endian.
        assert_eq!(
            &ie.value[6..10],
            &[0x12, 0x34, 0x56, 0x78],
            "M-TMSI occupies figure octets 11 onward = contents offset 6"
        );

        // And the inverse recovers the GUTI exactly, because the old AMF has to resolve
        // its UE context from these bytes (TS 23.003 §2.10.2.1.3).
        assert_eq!(parse_guti_ie(&ie.value), Some(test_guti()));
    }

    /// A short GUTI is refused rather than resolved.
    #[test]
    fn a_truncated_guti_ie_does_not_parse() {
        for len in 0..10usize {
            let short = Bytes::from(vec![0xAAu8; len]);
            assert!(
                parse_guti_ie(&short).is_none(),
                "a {len}-octet GUTI must not resolve: it would match a UE context by \
                 accident on the bytes that happen to be there"
            );
        }
    }

    /// The Context Request carries exactly the Table 7.3.5-1 IEs the MME can supply,
    /// with the right message type and interface type.
    #[test]
    fn context_request_carries_its_table_7_3_5_1_ies() {
        let tau = [0x07u8, 0x48, 0x0B, 0xF6];
        let local = Gtp2FTeidIe::new_ipv4(S10_N26_MME_GTP_C, 0xDEAD_BEEF, [10, 0, 0, 5]);
        let msg = build_context_request(0x42, &test_guti(), &tau, &local, true);

        assert_eq!(
            msg.header.message_type, 130,
            "Context Request is message type 130 (29274-j60.txt:2416)"
        );
        assert_eq!(msg.header.sequence_number, 0x42);
        assert_eq!(
            msg.header.teid,
            Some(0),
            "the new MME does not yet know the AMF's TEID, so the request carries 0"
        );

        // GUTI, and it must be the one an AMF can reverse-map.
        let guti_ie = msg.get_ie(Gtp2IeType::Guti as u8, 0).expect("GUTI IE");
        assert_eq!(parse_guti_ie(&guti_ie.value), Some(test_guti()));

        // Complete TAU Request: the type octet then the VERBATIM NAS message. Verbatim
        // matters -- the old AMF integrity-checks these octets, so a single byte of
        // re-encoding fails the check and the UE is rejected.
        let crm = msg
            .get_ie(Gtp2IeType::CompleteRequestMessage as u8, 0)
            .expect("Complete Request Message IE");
        let (kind, nas) = parse_complete_request_message(&crm.value).expect("parses");
        assert_eq!(kind, COMPLETE_REQUEST_TAU);
        assert_eq!(
            nas.as_ref(),
            &tau,
            "the TAU REQUEST must travel byte-for-byte: the old AMF integrity-checks it"
        );

        // The MME's own F-TEID, with interface type 12.
        let fteid = Gtp2FTeidIe::decode(
            &msg.get_ie(Gtp2IeType::FTeid as u8, 0)
                .expect("F-TEID IE")
                .value,
        )
        .expect("decodes");
        assert_eq!(fteid.interface_type, S10_N26_MME_GTP_C);
        assert_eq!(fteid.teid, 0xDEAD_BEEF);
        assert_eq!(fteid.ipv4_addr, Some([10, 0, 0, 5]));

        // RAT Type is the NEW system's, i.e. E-UTRAN.
        let rat = msg
            .get_ie(Gtp2IeType::RatType as u8, 0)
            .expect("RAT Type IE");
        assert_eq!(
            rat.value[0], RAT_TYPE_EUTRAN,
            "Table 7.3.5-1: RAT Type is 'the Radio Access Technology which is used in \
             the NEW system' (29274-j60.txt:19794), so E-UTRAN and not NR"
        );

        // Indication with MSV, because this call said the TAU was validated.
        let ind = Gtp2IndicationIe::decode(
            &msg.get_ie(Gtp2IeType::Indication as u8, 0)
                .expect("Indication IE")
                .value,
        )
        .expect("decodes");
        assert!(
            ind.msv,
            "MSV set means 'the new system has validated the integrity protection of \
             the TAU request message' (29274-j60.txt:19806)"
        );
    }

    /// An unvalidated UE means the Indication IE is OMITTED, not sent with MSV clear.
    #[test]
    fn an_unvalidated_tau_omits_the_indication_ie_entirely() {
        let msg = build_context_request(
            1,
            &test_guti(),
            &[0x07],
            &Gtp2FTeidIe::new_ipv4(S10_N26_MME_GTP_C, 1, [10, 0, 0, 5]),
            false,
        );
        assert!(
            msg.get_ie(Gtp2IeType::Indication as u8, 0).is_none(),
            "Table 7.3.5-1 includes the Indication IE only 'if any one of the applicable \
             flags is set to 1' (29274-j60.txt:19801). A present-but-zero Indication \
             claims every applicable flag was evaluated and none applied, which is a \
             different statement from not having validated the UE."
        );
        // And the validated form DOES carry it, so the assertion above is about the
        // flag rather than about the IE never being built.
        assert!(build_context_request(
            1,
            &test_guti(),
            &[0x07],
            &Gtp2FTeidIe::new_ipv4(S10_N26_MME_GTP_C, 1, [10, 0, 0, 5]),
            true,
        )
        .get_ie(Gtp2IeType::Indication as u8, 0)
        .is_some());
    }

    /// Context Acknowledge is addressed to the AMF's TEID, not to zero.
    #[test]
    fn context_acknowledge_is_addressed_to_the_amf_teid() {
        let msg = build_context_acknowledge(7, 0x00AF_0001, CAUSE_REQUEST_ACCEPTED);
        assert_eq!(msg.header.message_type, 132);
        assert_eq!(
            msg.header.teid,
            Some(0x00AF_0001),
            "the acknowledge must carry the TEID the AMF supplied in its Context \
             Response, or it lands on no UE context at the peer and the AMF never \
             releases its buffered state (TS 23.401 §5.3.3.1 step 5)"
        );
        assert_eq!(msg.header.sequence_number, 7);
        let cause = Gtp2CauseIe::decode(&msg.get_ie(Gtp2IeType::Cause as u8, 0).unwrap().value)
            .expect("decodes");
        assert_eq!(cause.cause, CAUSE_REQUEST_ACCEPTED);
    }

    /// BCD round-trips, including the odd-length case the `0xF` filler covers.
    #[test]
    fn bcd_round_trips_including_the_odd_length_filler() {
        for imsi in ["001010000000001", "00101000000000", "1"] {
            let encoded = string_to_bcd(imsi);
            assert_eq!(
                bcd_to_string(&encoded),
                imsi,
                "TS 29.274 §8.3 TBCD: low nibble first, 0xF terminates"
            );
        }
        // An odd-length identity's last high nibble is the 0xF filler.
        assert_eq!(string_to_bcd("123").last().copied(), Some(0xF3));
    }

    /// A Context Response with no Cause is unparseable, NOT an acceptance.
    #[test]
    fn a_context_response_without_a_cause_is_rejected() {
        let msg = Gtp2Message::new(Gtp2Header::new(
            Gtp2MessageType::ContextResponse as u8,
            1,
            1,
        ));
        let err = parse_context_response(&msg).expect_err("no Cause must not parse");
        assert!(
            err.contains("Cause"),
            "the error must name the missing mandatory IE, got {err:?}"
        );
    }

    /// **#408**: a Forward Relocation Request with no MM Context is an ERROR, not a transfer
    /// without security — and neither is one with no Sender's F-TEID.
    ///
    /// Both are **M** in Table 7.3.1-1 where §7.3.6's equivalents are merely conditional, and
    /// that difference is the whole reason `ForwardRelocationRequestData` is a separate type
    /// from `ContextResponseData` rather than the same one with different optional fields.
    #[test]
    fn a_forward_relocation_request_missing_a_mandatory_ie_is_refused() {
        // No Sender's F-TEID: the request cannot be answered at all.
        let mut no_fteid = Gtp2Message::new(Gtp2Header::new(
            Gtp2MessageType::ForwardRelocationRequest as u8,
            0,
            1,
        ));
        no_fteid.add_ie(
            Gtp2MmContextIe {
                kasme: [0x74; 32],
                ..Default::default()
            }
            .to_ie(0),
        );
        let err = parse_forward_relocation_request(&no_fteid)
            .expect_err("no Sender's F-TEID must not parse");
        assert!(
            err.contains("Sender's F-TEID"),
            "the error must name the missing MANDATORY IE (Table 7.3.1-1, \
             29274-j60.txt:17797), got {err:?}"
        );

        // No MM Context: mandatory here, unlike in a Context Response.
        let mut no_mm = Gtp2Message::new(Gtp2Header::new(
            Gtp2MessageType::ForwardRelocationRequest as u8,
            0,
            2,
        ));
        no_mm.add_ie(Gtp2FTeidIe::new_ipv4(N26_AMF_GTP_C, 0x408, [10, 4, 8, 1]).to_ie(0));
        let err =
            parse_forward_relocation_request(&no_mm).expect_err("no MM Context must not parse");
        assert!(
            err.contains("MM Context"),
            "the error must name the missing MM Context, which Table 7.3.1-1 makes MANDATORY \
             (29274-j60.txt:17871) -- unlike §7.3.6's CONDITIONAL one. Installing the bearers \
             without it would give the UE bearers it cannot integrity-protect any NAS message \
             to use. Got {err:?}"
        );

        // With both present it parses, so the assertions above are about the IEs rather than
        // about the parser never succeeding.
        let mut good = Gtp2Message::new(Gtp2Header::new(
            Gtp2MessageType::ForwardRelocationRequest as u8,
            0,
            3,
        ));
        good.add_ie(Gtp2FTeidIe::new_ipv4(N26_AMF_GTP_C, 0x408, [10, 4, 8, 1]).to_ie(0));
        good.add_ie(
            Gtp2MmContextIe {
                kasme: [0x74; 32],
                ..Default::default()
            }
            .to_ie(0),
        );
        let data = parse_forward_relocation_request(&good).expect("both mandatory IEs present");
        assert_eq!(data.sender_fteid.as_ref().map(|f| f.teid), Some(0x408));
        assert!(data.mm_context.is_some());
        assert!(
            !data.direct_forwarding,
            "an ABSENT Indication IE must read as DFI clear: Table 7.3.1-1 includes the IE only \
             'if any one of the applicable flags [is] set to 1' (29274-j60.txt:17874), so \
             absence is the source saying it wants no forwarding"
        );
    }

    /// **#408**: the Direct Forwarding Indication is read from §8.12 **bit 5**, and no
    /// neighbouring flag reads as it.
    ///
    /// The Indication IE packs 24 flags into three octets, so an off-by-one bit here reads a
    /// different flag entirely — `HI` (bit 6), `OI` (bit 4) or `DTF` (bit 7) — each of which
    /// means something unrelated and each of which a node acts on. A round trip cannot see it.
    #[test]
    fn direct_forwarding_indication_is_read_from_ts29274_8_12_bit_5() {
        fn request_with(indication: Gtp2IndicationIe) -> Gtp2Message {
            let mut msg = Gtp2Message::new(Gtp2Header::new(
                Gtp2MessageType::ForwardRelocationRequest as u8,
                0,
                1,
            ));
            msg.add_ie(Gtp2FTeidIe::new_ipv4(N26_AMF_GTP_C, 0x408, [10, 4, 8, 1]).to_ie(0));
            msg.add_ie(
                Gtp2MmContextIe {
                    kasme: [0x74; 32],
                    ..Default::default()
                }
                .to_ie(0),
            );
            let mut value = BytesMut::new();
            indication.encode(&mut value, 0);
            let mut bytes = value.freeze();
            if let Ok(ie) = Gtp2Ie::decode(&mut bytes) {
                msg.add_ie(ie);
            }
            msg
        }

        // DFI set: direct forwarding applies.
        let with_dfi = request_with(Gtp2IndicationIe {
            dfi: true,
            ..Default::default()
        });
        assert!(
            parse_forward_relocation_request(&with_dfi)
                .expect("parses")
                .direct_forwarding,
            "DFI set must read as direct forwarding applying: §8.12 bit 5 \
             (29274-j60.txt:25930-25933) says 'If this bit is set to 1, it shall indicate that \
             direct data forwarding applies between the source RAN and the target RAN [...] \
             during an inter-system handover between 5GS and EPS'"
        );

        // The NEIGHBOURING flags must NOT read as DFI. This is the assertion an off-by-one bit
        // fails, and each neighbour means something a node would act on.
        for (label, indication) in [
            (
                "HI (bit 6, Handover Indication)",
                Gtp2IndicationIe {
                    hi: true,
                    ..Default::default()
                },
            ),
            (
                "OI (bit 4, Operation Indication)",
                Gtp2IndicationIe {
                    oi: true,
                    ..Default::default()
                },
            ),
            (
                "DTF (bit 7, Direct Tunnel Flag)",
                Gtp2IndicationIe {
                    dtf: true,
                    ..Default::default()
                },
            ),
            (
                "MSV (octet 6 bit 1, the flag #347's Context Request uses)",
                Gtp2IndicationIe {
                    msv: true,
                    ..Default::default()
                },
            ),
        ] {
            assert!(
                !parse_forward_relocation_request(&request_with(indication))
                    .expect("parses")
                    .direct_forwarding,
                "{label} must NOT read as DFI: the Indication IE packs 24 flags into three \
                 octets, so an off-by-one bit reads a different flag that means something else \
                 entirely -- and no round trip can tell them apart"
            );
        }
    }

    /// **#408**: a Forward Relocation Response carries its Table 7.3.2-1 IEs, with the Bearer
    /// Contexts following **Table 7.3.2-2**, and offers a Sender's F-TEID only on acceptance.
    #[test]
    fn forward_relocation_response_carries_its_table_7_3_2_1_ies() {
        let local = Gtp2FTeidIe::new_ipv4(S10_N26_MME_GTP_C, 0x0408_2001, [10, 4, 8, 2]);
        let forwarding = Gtp2FTeidIe::new_ipv4(1, 0x0408_2002, [10, 4, 8, 3]);

        let accepted = build_forward_relocation_response(
            0x408,
            0x0408_AAAA,
            CAUSE_REQUEST_ACCEPTED,
            Some(&local),
            &[(5, Some(forwarding.clone())), (6, None)],
            &[0xF4, 0x08],
        );

        assert_eq!(
            accepted.header.message_type, 134,
            "Forward Relocation Response is message type 134 (29274-j60.txt:2425)"
        );
        assert_eq!(
            accepted.header.teid,
            Some(0x0408_AAAA),
            "the response must be addressed to the AMF's Sender's F-TEID from the request, or \
             it lands on no UE context at the source"
        );

        // Cause (M).
        let cause = Gtp2CauseIe::decode(
            &accepted
                .get_ie(Gtp2IeType::Cause as u8, 0)
                .expect("Cause is MANDATORY (29274-j60.txt:19145)")
                .value,
        )
        .expect("decodes");
        assert_eq!(cause.cause, CAUSE_REQUEST_ACCEPTED);

        // Sender's F-TEID (C) at instance 0, present because the Cause is acceptance.
        let sender = Gtp2FTeidIe::decode(
            &accepted
                .get_ie(Gtp2IeType::FTeid as u8, 0)
                .expect("the Sender's F-TEID is required when accepting (:19147)")
                .value,
        )
        .expect("decodes");
        assert_eq!(sender.interface_type, S10_N26_MME_GTP_C);
        assert_eq!(sender.teid, 0x0408_2001);

        // List of Set-up Bearers: Bearer Context at instance 0, Table 7.3.2-2 shape.
        let bearers = accepted.get_ies(Gtp2IeType::BearerContext as u8);
        assert_eq!(bearers.len(), 2);
        assert!(
            bearers.iter().all(|ie| ie.instance == 0),
            "the List of Set-up Bearers is Bearer Context at instance 0 \
             (29274-j60.txt:19167); instance 1 is the UTRAN RAB list and 2 the PFC list, so \
             numbering them 0,1 would report a bearer as a RAB"
        );
        let first = Gtp2BearerContextIe::decode(&bearers[0].value).expect("decodes");
        assert_eq!(first.ebi().unwrap(), 5);
        assert_eq!(
            first
                .fteid(FR_INSTANCE_FORWARDING_FTEID)
                .expect("decodes")
                .expect("the forwarding endpoint must be at instance 2")
                .teid,
            0x0408_2002,
            "the SGW/UPF F-TEID for DL data forwarding is instance 2 (Table 7.3.2-2, \
             29274-j60.txt:19461). Instance 0 is the eNB/gNB DL endpoint, conditioned on 'a 4G \
             to 5G handover' -- the OTHER direction."
        );
        assert!(
            first.fteid(0).expect("decodes").is_none(),
            "and instance 0 must be EMPTY: writing the forwarding endpoint there would have the \
             source AMF read it as the other direction's eNB endpoint"
        );
        let second = Gtp2BearerContextIe::decode(&bearers[1].value).expect("decodes");
        assert_eq!(second.ebi().unwrap(), 6);
        assert!(
            second
                .fteid(FR_INSTANCE_FORWARDING_FTEID)
                .expect("decodes")
                .is_none(),
            "a bearer set up without forwarding must carry NO instance-2 F-TEID rather than a \
             zero-valued one the AMF might relay"
        );

        // Target-to-Source container, F-Container instance 0.
        assert_eq!(
            accepted
                .get_ie(Gtp2IeType::FContainer as u8, 0)
                .expect("F-Container IE")
                .value
                .as_ref(),
            &[0x03, 0xF4, 0x08],
            "the target eNB's Target-to-Source container must travel verbatim: TS 38.413 \
             §9.3.1.21 has the source AMF relay it straight to the source gNB"
        );

        // A REFUSAL carries the Cause and NOT a Sender's F-TEID: Table 7.3.2-1 conditions that
        // IE on 'Request accepted', so offering one with a refusal would hand the AMF an
        // endpoint for a procedure just declined.
        let refused = build_forward_relocation_response(
            0x409,
            0x0408_AAAA,
            CAUSE_RELOCATION_FAILURE,
            Some(&local),
            &[],
            &[],
        );
        assert!(
            refused.get_ie(Gtp2IeType::FTeid as u8, 0).is_none(),
            "a refusal must carry NO Sender's F-TEID: Table 7.3.2-1 conditions it on the Cause \
             being 'Request accepted' (29274-j60.txt:19147)"
        );
        assert!(
            refused.get_ie(Gtp2IeType::BearerContext as u8, 0).is_none(),
            "and no set-up bearers either -- nothing was set up"
        );
        assert_eq!(
            Gtp2CauseIe::decode(&refused.get_ie(Gtp2IeType::Cause as u8, 0).unwrap().value)
                .unwrap()
                .cause,
            CAUSE_RELOCATION_FAILURE
        );
        assert_eq!(
            CAUSE_RELOCATION_FAILURE, 81,
            "'Relocation failure' is cause 81, read off its OWN Table 8.4-1 row \
             (29274-j60.txt:25480). Row 75 is 'Syntactic error in the TFT operation' -- an \
             early draft of this constant had 75, and reading the row rather than counting to \
             it is #401's lesson."
        );

        // The Complete Notification: a header and nothing else, which Table 7.3.3-1 permits.
        let notify = build_forward_relocation_complete_notification(0x40A, 0x0408_BBBB);
        assert_eq!(
            notify.header.message_type, 135,
            "Forward Relocation Complete Notification is type 135 (29274-j60.txt:2428)"
        );
        assert_eq!(notify.header.teid, Some(0x0408_BBBB));
        assert!(
            notify.get_ie(Gtp2IeType::Indication as u8, 0).is_none(),
            "Table 7.3.3-1 has NO mandatory IE and includes the Indication only 'if any of the \
             flags are set to 1' (29274-j60.txt:19505). None of its three applies to this core."
        );
    }

    /// `apply_mm_context` marks the context MAPPED, not native.
    ///
    /// TSC = 0 would claim the UE holds a native EPS context from an EPS AKA run that
    /// never happened. The UE knows it is mapped (TS 24.301 §5.5.3.2.2 case z), so the
    /// two would disagree about which context to use and every subsequent integrity
    /// check would fail — with a symptom (MAC failure) that points nowhere near here.
    #[test]
    fn apply_mm_context_installs_a_mapped_security_context() {
        let mut ue = MmeUe::default();
        let mut kasme = [0u8; 32];
        for (i, b) in kasme.iter_mut().enumerate() {
            *b = 0x10 + i as u8;
        }
        let ctx = Gtp2MmContextIe {
            ksi_asme: 3,
            used_nas_cipher: 2,
            used_nas_integrity_algorithm: 1,
            nas_downlink_count: 0x0001_0203 & 0x00FF_FFFF,
            nas_uplink_count: 0x0004_0506 & 0x00FF_FFFF,
            kasme,
            ..Default::default()
        };
        apply_mm_context(&mut ue, &ctx);

        assert_eq!(ue.kasme, kasme, "K_ASME comes from the MM Context verbatim");
        assert_eq!(ue.nas_eps.mme_ksi.ksi, 3, "the eKSI value is the ngKSI's");
        assert_eq!(
            ue.nas_eps.mme_ksi.tsc, 1,
            "TSC = 1 marks a MAPPED security context (TS 33.501 §8.6.1); 0 would claim a \
             native EPS context from an AKA run that never happened"
        );
        assert_eq!(ue.nas_eps.ue_ksi.tsc, 1, "and the UE side agrees");
        assert_eq!(
            ue.dl_count,
            0x0001_0203 & 0x00FF_FFFF,
            "the 5G downlink NAS COUNT is CARRIED ACROSS, not reset (TS 33.501 §8.6.1)"
        );
        assert_eq!(ue.ul_count, 0x0004_0506 & 0x00FF_FFFF);
        assert!(
            ue.ul_count_established,
            "the AMF accepted a message with it"
        );
        assert_eq!(ue.selected_enc_algorithm, 2);
        assert_eq!(ue.selected_int_algorithm, 1);
        // TS 33.401 Annex A.7: algorithm type 1 is NAS ciphering, 2 is NAS integrity.
        let key = |kind, id| nextgcore_crypt::kdf::nextgcore_kdf_nas_eps(kind, id, &kasme);
        assert_eq!((ue.knas_enc, ue.knas_int), (key(1, 2), key(2, 1)));
        assert!(
            ue.security_context_available,
            "a transferred context IS established security: leaving this false makes the \
             TAU path reject the UE as implicitly detached (nas_dispatch.rs)"
        );
    }

    /// #741 (review of #858, MINOR 1): Figures 8.51-2 and 8.51-4 have the receiver IGNORE
    /// the spare bits, and for a short macro id bits 5-3 of octet 9. Every one of them set
    /// to 1 still yields the same id.
    #[test]
    fn the_target_identification_parse_ignores_the_spare_bits() {
        let parse = |body: &[u8]| {
            let t = parse_enb_target_identification(body).expect("parses");
            (t.enb_id, t.enb_id_bits, t.tac)
        };
        // Type 1: spare nibble 1111 above id bits 20-17 = 0x1.
        assert_eq!(
            parse(&[0x01, 0x00, 0xF1, 0x10, 0xF1, 0x23, 0x45, 0x12, 0x34]),
            (0x1_2345, 20, 0x1234)
        );
        // Type 4, SMeNB clear: spare bits 7-6 set above id bits 21-17 = 0x1A.
        assert_eq!(
            parse(&[0x04, 0x00, 0xF1, 0x10, 0x7A, 0xBC, 0xDE, 0x12, 0x34]),
            (0x1A_BCDE, 21, 0x1234)
        );
        // Type 4, SMeNB set: spare bits 7-6 and bits 5-3 set above id bits 18-17 = 0x2.
        assert_eq!(
            parse(&[0x04, 0x00, 0xF1, 0x10, 0xFE, 0xAB, 0xCD, 0x12, 0x34]),
            (0x2_ABCD, 18, 0x1234)
        );
        // Another Target Type, and a body too short for Types 1 and 4, are refused.
        assert!(parse_enb_target_identification(&[0x05, 0, 0xF1, 0x10, 0, 0, 0, 0, 0]).is_err());
        assert!(parse_enb_target_identification(&[0x01, 0, 0xF1, 0x10, 0, 0, 0, 0]).is_err());
    }
}
