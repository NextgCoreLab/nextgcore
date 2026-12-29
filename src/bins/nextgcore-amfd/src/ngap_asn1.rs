//! NGAP ASN.1 Encoding for AMF
//!
//! This module provides ASN.1 APER encoding and decoding for NGAP messages
//! through the codec generated from the TS 38.413 ASN.1
//! (`nextgcore-ngap-gen`), mapping its PDUs to and from amfd's domain values
//! ([`crate::ngap_types`]).
//!
//! #417 moved these builders, one procedure family at a time, onto the
//! codec generated from the TS 38.413 ASN.1 (`nextgcore-ngap-gen`). Migrated, in
//! order: the whole NG Setup family -- the Response and Failure encoders (stage 2)
//! and the Request decoder (stage 3), which applies TS 38.413 §10.3.4/§10.3.5 to
//! not-comprehended and missing IEs ([`decode_ng_setup_request_asn1`]) -- and
//! the UE Context Release family (stage 4): the Command encoder and the Request
//! and Complete decoders ([`decode_ue_context_release_request_asn1`],
//! [`decode_ue_context_release_complete_asn1`]), which report through an Error
//! Indication where §10.3.4.2 says to -- and the PDU Session Resource Release
//! pair (stage 5): the Command encoder, whose per-session transfer goes through
//! [`nextgcore_ngap_gen::encode_contained`], and the Response decoder
//! ([`decode_pdu_session_resource_release_response_asn1`]) -- and the PDU
//! Session Resource Setup pair (stage 6): the Request encoder, the Response
//! decoder ([`decode_pdu_session_resource_setup_response_asn1`]), and the
//! Setup Request / Response transfers
//! ([`build_n2_sm_setup_request_transfer`],
//! [`parse_n2_sm_setup_response_transfer`]).

use crate::ngap_types::*;
use crate::ngap_types::{
    Cause, CauseMisc, CauseNas, CauseProtocol, CauseRadioNetwork, CauseTransport,
};

use nextgcore_ngap_gen::generated as ngap_gen;

pub(crate) mod location_reporting;
pub(crate) mod ng_removal;

use crate::context::AmfContext;

/// Build an NG Setup Response PDU with proper ASN.1 APER encoding
///
/// This is sent by AMF to gNB in response to a successful NG Setup Request.
/// The message follows 3GPP TS 38.413 Section 9.2.6.2.
///
/// #417 stage 2: encoded by the codec GENERATED from the TS 38.413 ASN.1
/// (`nextgcore-ngap-gen`), not the hand-written `nextgcore-ngap` builder. The
/// bytes are hand-derived -- `ng_setup_response_matches_the_derivation` below
/// pins them over a matrix of contexts.
pub fn build_ng_setup_response_asn1(ctx: &AmfContext) -> Option<Vec<u8>> {
    build_ng_setup_response_with_diagnostics_asn1(ctx, &[])
}

/// [`build_ng_setup_response_asn1`], additionally reporting `diagnostics` --
/// not-comprehended IEs of the request marked "ignore IE and notify sender" --
/// in a Criticality Diagnostics IE, as TS 38.413 §10.3.4.2 requires of the
/// response message. With no diagnostics the IE is absent and the bytes are
/// exactly [`build_ng_setup_response_asn1`]'s.
pub fn build_ng_setup_response_with_diagnostics_asn1(
    ctx: &AmfContext,
    diagnostics: &[IeDiagnostic],
) -> Option<Vec<u8>> {
    use ngap_gen::{
        AMFName, NGSetupResponse, NGSetupResponseProtocolIEs,
        NGSetupResponseProtocolIEs_Entry as Entry, NGSetupResponseProtocolIEs_EntryValue as Ie,
        PLMNSupportItem, PLMNSupportList, ProtocolIE_ID, RelativeAMFCapacity, ServedGUAMIItem,
        ServedGUAMIList, SliceSupportItem, SliceSupportList, NGAP_PDU,
    };

    let amf_name = ctx.amf_name.as_deref().unwrap_or("AMF").to_string();

    let served_guami_list = ctx
        .served_guami
        .iter()
        .take(ctx.num_of_served_guami)
        .map(|guami| ServedGUAMIItem {
            guami: generated_guami(guami),
            backup_amf_name: None,
            ie_extensions: None,
        })
        .collect::<Vec<_>>();

    let plmn_support_list = ctx
        .plmn_support
        .iter()
        .take(ctx.num_of_plmn_support)
        .map(|plmn_support| PLMNSupportItem {
            plmn_identity: plmn_identity(&plmn_support.plmn_id),
            slice_support_list: SliceSupportList(
                plmn_support
                    .s_nssai
                    .iter()
                    .take(plmn_support.num_of_s_nssai)
                    .map(|s_nssai| SliceSupportItem {
                        s_nssai: generated_s_nssai(s_nssai),
                        ie_extensions: None,
                    })
                    .collect(),
            ),
            ie_extensions: None,
        })
        .collect::<Vec<_>>();

    // amfd-09 (TS 38.413 §9.2.6.2): a strict-peer gNB needs a non-empty
    // PLMNSupportList with slice support for load-balancing / slice selection.
    // An empty list is an AMF misconfiguration; surface it loudly at build time
    // rather than letting the gNB reject the response on the wire.
    if ctx.num_of_plmn_support == 0 {
        log::error!(
            "NG Setup Response built with an EMPTY PLMNSupportList \
             (num_of_plmn_support=0); check AMF slice configuration"
        );
        debug_assert!(
            ctx.num_of_plmn_support > 0,
            "NGSetupResponse PLMNSupportList must not be empty (TS 38.413 §9.2.6.2)"
        );
    }

    // No SIZE checks here: an empty or over-long ServedGUAMIList,
    // PLMNSupportList or SliceSupportList is refused by the generated encoder
    // itself (nextgsim #212), which is the `Err` arm below.

    // IE order and criticalities as TS 38.413 §9.2.6.2 lists them, and as the
    // hand-written builder emitted them.
    let entry = |id: u16, criticality: u8, value: Ie| Entry {
        id: ProtocolIE_ID(id),
        criticality: ngap_gen::Criticality(criticality),
        value,
    };
    let reject = ngap_gen::Criticality::REJECT;
    let ignore = ngap_gen::Criticality::IGNORE;
    let mut ies = vec![
        entry(
            ngap_gen::ID_AMF_NAME,
            reject,
            Ie::Id_AMFName(AMFName(amf_name)),
        ),
        entry(
            ngap_gen::ID_SERVED_GUAMI_LIST,
            reject,
            Ie::Id_ServedGUAMIList(ServedGUAMIList(served_guami_list)),
        ),
        entry(
            ngap_gen::ID_RELATIVE_AMF_CAPACITY,
            ignore,
            Ie::Id_RelativeAMFCapacity(RelativeAMFCapacity(ctx.relative_capacity)),
        ),
        entry(
            ngap_gen::ID_PLMN_SUPPORT_LIST,
            reject,
            Ie::Id_PLMNSupportList(PLMNSupportList(plmn_support_list)),
        ),
    ];
    if !diagnostics.is_empty() {
        ies.push(entry(
            ngap_gen::ID_CRITICALITY_DIAGNOSTICS,
            ignore,
            Ie::Id_CriticalityDiagnostics(generated_criticality_diagnostics(diagnostics)),
        ));
    }
    let pdu = NGAP_PDU::SuccessfulOutcome(ngap_gen::SuccessfulOutcome {
        procedure_code: ngap_gen::ProcedureCode(ngap_gen::ID_NG_SETUP),
        criticality: ngap_gen::Criticality(reject),
        value: ngap_gen::SuccessfulOutcomeValue::Id_NGSetup(NGSetupResponse {
            protocol_i_es: NGSetupResponseProtocolIEs(ies),
        }),
    });

    match nextgcore_ngap_gen::encode(&pdu) {
        Ok(bytes) => {
            log::debug!(
                "Built NG Setup Response: {} bytes, hex: {:02x?}",
                bytes.len(),
                &bytes[..bytes.len().min(32)]
            );
            Some(bytes)
        }
        Err(e) => {
            log::error!("Failed to encode NG Setup Response: {e:?}");
            None
        }
    }
}

/// Build an NG Setup Failure PDU with proper ASN.1 APER encoding
///
/// This is sent by AMF to gNB when NG Setup fails.
/// The message follows 3GPP TS 38.413 Section 9.2.6.3.
///
/// #417 stage 2: encoded by the generated codec, like the Response above. The
/// (group, value) -> Cause mapping is still `build_cause`, shared with the
/// UE Context Release Command, so both messages clamp an out-of-range value the
/// same way; only the encoding moved. Every cause, extension values such as
/// radioNetwork 45/46 included, goes through the generated codec (nextgsim #213).
pub fn build_ng_setup_failure_asn1(
    cause_group: u8,
    cause_value: i64,
    time_to_wait: Option<u8>,
) -> Vec<u8> {
    build_ng_setup_failure_with_diagnostics_asn1(cause_group, cause_value, time_to_wait, &[])
}

/// [`build_ng_setup_failure_asn1`], additionally reporting `diagnostics` in a
/// Criticality Diagnostics IE -- the not-comprehended or missing IEs that made
/// the AMF reject the request (TS 38.413 §10.3.4.2, §10.3.5), or the
/// "ignore IE and notify sender" ones it is answering. With no diagnostics the
/// IE is absent and the bytes are exactly [`build_ng_setup_failure_asn1`]'s.
pub fn build_ng_setup_failure_with_diagnostics_asn1(
    cause_group: u8,
    cause_value: i64,
    time_to_wait: Option<u8>,
    diagnostics: &[IeDiagnostic],
) -> Vec<u8> {
    use ngap_gen::{
        NGSetupFailure, NGSetupFailureProtocolIEs, NGSetupFailureProtocolIEs_Entry as Entry,
        NGSetupFailureProtocolIEs_EntryValue as Ie, ProtocolIE_ID, NGAP_PDU,
    };

    let cause = generated_cause(build_cause(cause_group, cause_value));

    let ignore = ngap_gen::Criticality::IGNORE;
    let mut ies = vec![Entry {
        id: ProtocolIE_ID(ngap_gen::ID_CAUSE),
        criticality: ngap_gen::Criticality(ignore),
        value: Ie::Id_Cause(cause),
    }];
    // TimeToWait ENUMERATED { v1s, v2s, v5s, v10s, v20s, v60s, ... }: a wire
    // value above v20s (4) means v60s, as before.
    if let Some(ttw) = time_to_wait {
        ies.push(Entry {
            id: ProtocolIE_ID(ngap_gen::ID_TIME_TO_WAIT),
            criticality: ngap_gen::Criticality(ignore),
            value: Ie::Id_TimeToWait(ngap_gen::TimeToWait(ttw.min(ngap_gen::TimeToWait::V60S))),
        });
    }
    // IE order as TS 38.413 §9.2.6.3 lists it: Cause, Time to Wait, Criticality
    // Diagnostics.
    if !diagnostics.is_empty() {
        ies.push(Entry {
            id: ProtocolIE_ID(ngap_gen::ID_CRITICALITY_DIAGNOSTICS),
            criticality: ngap_gen::Criticality(ignore),
            value: Ie::Id_CriticalityDiagnostics(generated_criticality_diagnostics(diagnostics)),
        });
    }

    let pdu = NGAP_PDU::UnsuccessfulOutcome(ngap_gen::UnsuccessfulOutcome {
        procedure_code: ngap_gen::ProcedureCode(ngap_gen::ID_NG_SETUP),
        criticality: ngap_gen::Criticality(ngap_gen::Criticality::REJECT),
        value: ngap_gen::UnsuccessfulOutcomeValue::Id_NGSetup(NGSetupFailure {
            protocol_i_es: NGSetupFailureProtocolIEs(ies),
        }),
    });

    match nextgcore_ngap_gen::encode(&pdu) {
        Ok(bytes) => {
            log::debug!("Built NG Setup Failure: {} bytes", bytes.len());
            bytes
        }
        Err(e) => {
            log::error!("Failed to encode NG Setup Failure: {e:?}");
            Vec::new()
        }
    }
}

/// The low `n` bits of `value`, most significant first -- the generated
/// codec's fixed-size BIT STRING. Truncates exactly as the hand-written
/// encoder's `write_bits` did, so an out-of-range AMF Set ID keeps its wire form.
pub(crate) fn low_bits(value: u64, n: usize) -> bitvec::vec::BitVec<u8, bitvec::order::Msb0> {
    (0..n).rev().map(|i| (value >> i) & 1 == 1).collect()
}

/// An AMF-context S-NSSAI as the generated `S-NSSAI` (TS 38.413 §9.3.1.24).
fn generated_s_nssai(s_nssai: &crate::context::SNssai) -> ngap_gen::S_NSSAI {
    ngap_gen::S_NSSAI {
        sst: ngap_gen::SST(vec![s_nssai.sst]),
        sd: s_nssai.sd.map(|sd| {
            ngap_gen::SD(vec![
                ((sd >> 16) & 0xFF) as u8,
                ((sd >> 8) & 0xFF) as u8,
                (sd & 0xFF) as u8,
            ])
        }),
        ie_extensions: None,
    }
}

/// The domain [`Cause`] as the generated one, carrying each value over as
/// its wire number. Extension values (radioNetwork 45/46) encode past the root
/// like any other (nextgsim #213), so the mapping is total.
fn generated_cause(cause: Cause) -> ngap_gen::Cause {
    match cause {
        Cause::RadioNetwork(v) => {
            ngap_gen::Cause::RadioNetwork(ngap_gen::CauseRadioNetwork(v as u8))
        }
        Cause::Transport(v) => ngap_gen::Cause::Transport(ngap_gen::CauseTransport(v as u8)),
        Cause::Nas(v) => ngap_gen::Cause::Nas(ngap_gen::CauseNas(v as u8)),
        Cause::Protocol(v) => ngap_gen::Cause::Protocol(ngap_gen::CauseProtocol(v as u8)),
        Cause::Misc(v) => ngap_gen::Cause::Misc(ngap_gen::CauseMisc(v as u8)),
    }
}

/// One entry of a Criticality Diagnostics IE (TS 38.413 §9.3.1.3): an IE of a
/// received message that was not comprehended or was missing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IeDiagnostic {
    /// The ProtocolIE-ID of the offending IE.
    pub ie_id: u16,
    /// Its criticality as a `Criticality` index ([`ngap_gen::Criticality`]):
    /// 0 = reject, 2 = notify. "ignore" is never reported (§9.3.1.3).
    pub criticality: u8,
    /// [`ngap_gen::TypeOfError`]: 0 = not-understood, 1 = missing.
    pub type_of_error: u8,
}

/// maxnoofErrors (TS 38.413 §9.4): at most this many IEs per Criticality
/// Diagnostics IE.
const MAX_NOOF_ERRORS: usize = 256;

/// `diagnostics` as the generated Criticality Diagnostics IE. Only the
/// Information Element Criticality Diagnostics list is filled: Procedure Code
/// and Triggering Message are for an Error Indication, "not within the response
/// message of the same procedure that caused the error" (§9.3.1.3). Truncated
/// to maxnoofErrors, which the SIZE of the list would otherwise refuse.
fn generated_criticality_diagnostics(
    diagnostics: &[IeDiagnostic],
) -> ngap_gen::CriticalityDiagnostics {
    generated_criticality_diagnostics_for(None, diagnostics)
}

/// [`generated_criticality_diagnostics`], with Procedure Code, Triggering
/// Message and Procedure Criticality filled from `procedure` when the report
/// travels in an Error Indication (§10.3.4.2: "the Procedure Code IE, the
/// Triggering Message IE, Procedure Criticality IE, and the Information Element
/// Criticality Diagnostics IE shall be included").
fn generated_criticality_diagnostics_for(
    procedure: Option<&ReportedProcedure>,
    diagnostics: &[IeDiagnostic],
) -> ngap_gen::CriticalityDiagnostics {
    ngap_gen::CriticalityDiagnostics {
        procedure_code: procedure.map(|p| ngap_gen::ProcedureCode(p.procedure_code)),
        triggering_message: procedure.map(|p| ngap_gen::TriggeringMessage(p.triggering_message)),
        procedure_criticality: procedure.map(|p| ngap_gen::Criticality(p.procedure_criticality)),
        i_es_criticality_diagnostics: Some(ngap_gen::CriticalityDiagnostics_IE_List(
            diagnostics
                .iter()
                .take(MAX_NOOF_ERRORS)
                .map(|d| ngap_gen::CriticalityDiagnostics_IE_Item {
                    ie_criticality: ngap_gen::Criticality(d.criticality),
                    ie_id: ngap_gen::ProtocolIE_ID(d.ie_id),
                    type_of_error: ngap_gen::TypeOfError(d.type_of_error),
                    ie_extensions: None,
                })
                .collect(),
        )),
        ie_extensions: None,
    }
}

/// Sort the not-comprehended IEs [`nextgcore_ngap_gen::decode_with_unknown_ies`]
/// skipped by their criticality (TS 38.413 §10.3.4.2): "ignore" ones are
/// dropped, and the "reject" and "ignore IE and notify sender" ones come back as
/// `(reject, notify)` diagnostics. `None` when an IE id is outside ProtocolIE-ID,
/// which no well-formed container can carry. `message` names the PDU in logs.
fn classify_unknown_ies(
    unknown: &[nextgcore_ngap_gen::UnknownIe],
    message: &str,
) -> Option<(Vec<IeDiagnostic>, Vec<IeDiagnostic>)> {
    let mut reject = Vec::new();
    let mut notify = Vec::new();
    for ie in unknown {
        let Ok(ie_id) = u16::try_from(ie.id) else {
            log::error!("{message} IE id {} is outside ProtocolIE-ID", ie.id);
            return None;
        };
        // A container that carried no criticality cannot have marked the IE
        // ignorable, so it is not.
        let criticality = ie.criticality.unwrap_or(ngap_gen::Criticality::REJECT);
        let diagnostic = IeDiagnostic {
            ie_id,
            criticality,
            type_of_error: ngap_gen::TypeOfError::NOT_UNDERSTOOD,
        };
        match criticality {
            ngap_gen::Criticality::IGNORE => {
                log::debug!("{message}: ignoring not-comprehended IE {ie_id}");
            }
            ngap_gen::Criticality::NOTIFY => {
                log::warn!("{message}: ignoring not-comprehended IE {ie_id}, and reporting it");
                notify.push(diagnostic);
            }
            _ => {
                log::warn!("{message}: not-comprehended IE {ie_id} is marked reject");
                reject.push(diagnostic);
            }
        }
    }
    Some((reject, notify))
}

/// Build Cause from group and value
fn build_cause(group: u8, value: i64) -> Cause {
    match group {
        0 => Cause::RadioNetwork(radio_network_cause(value as u8)),
        1 => Cause::Transport(transport_cause(value as u8)),
        2 => Cause::Nas(nas_cause(value as u8)),
        3 => Cause::Protocol(protocol_cause(value as u8)),
        4 => Cause::Misc(misc_cause(value as u8)),
        _ => Cause::Misc(CauseMisc::Unspecified),
    }
}

fn radio_network_cause(v: u8) -> CauseRadioNetwork {
    // Safe conversion via the library's TryFrom; unknown values map to the
    // 3GPP "unspecified" fallback rather than invoking undefined behaviour.
    CauseRadioNetwork::try_from(v as i64).unwrap_or(CauseRadioNetwork::Unspecified)
}

fn transport_cause(v: u8) -> CauseTransport {
    match v {
        0 => CauseTransport::TransportResourceUnavailable,
        _ => CauseTransport::Unspecified,
    }
}

fn nas_cause(v: u8) -> CauseNas {
    match v {
        0 => CauseNas::NormalRelease,
        1 => CauseNas::AuthenticationFailure,
        2 => CauseNas::Deregister,
        _ => CauseNas::Unspecified,
    }
}

fn protocol_cause(v: u8) -> CauseProtocol {
    // Safe conversion via the library's TryFrom; unknown values map to the
    // 3GPP "unspecified" fallback rather than invoking undefined behaviour.
    CauseProtocol::try_from(v as i64).unwrap_or(CauseProtocol::Unspecified)
}

fn misc_cause(v: u8) -> CauseMisc {
    // Safe conversion via the library's TryFrom; unknown values map to the
    // 3GPP "unspecified" fallback rather than invoking undefined behaviour.
    CauseMisc::try_from(v as i64).unwrap_or(CauseMisc::Unspecified)
}

/// The PLMN Identity (TS 38.413 §9.3.3.5) of `plmn`.
pub(crate) fn plmn_identity(plmn: &crate::context::PlmnId) -> ngap_gen::PLMNIdentity {
    ngap_gen::PLMNIdentity(plmn.to_ran_octets().to_vec())
}

/// The PLMN of a PLMN Identity.
fn plmn_of(identity: &ngap_gen::PLMNIdentity) -> crate::context::PlmnId {
    let octets = <[u8; 3]>::try_from(identity.0.as_slice()).unwrap_or([0xFF; 3]);
    crate::context::PlmnId::from_ran_octets(octets)
}

/// How a received NG Setup Request is to be answered.
#[derive(Debug)]
pub enum NgSetupRequestDecode {
    /// Decoded; run the procedure. `notify` lists the not-comprehended IEs
    /// marked "ignore IE and notify sender", which the answer -- Response or
    /// Failure -- must report in its Criticality Diagnostics (§10.3.4.2).
    Proceed {
        /// The request, as the NG Setup handler consumes it.
        request: crate::ngap_handler::NgSetupRequest,
        /// IEs to report as ignored.
        notify: Vec<IeDiagnostic>,
    },
    /// A not-comprehended IE marked "reject" (§10.3.4.2), or a missing IE
    /// whose criticality is "reject" (§10.3.5): none of the request may be
    /// executed, and NG Setup Failure reports these IEs.
    Reject(Vec<IeDiagnostic>),
    /// Not decodable, or naming something amfd cannot represent (a RAN node
    /// other than a gNB or ng-eNB, a PagingDRX extension value).
    Undecodable,
}

/// Decode an NG Setup Request (TS 38.413 §9.2.6.1) with the GENERATED codec
/// (#417 stage 3), applying the criticality rules of §10.3.4.2 and §10.3.5.
///
/// The hand-written parser this replaced ignored a not-comprehended IE marked
/// "ignore" or "notify" alike, and turned one marked "reject" -- or a missing
/// mandatory IE -- into an undecodable request answered with
/// protocol/semantic-error. Now: "ignore" is ignored; "notify" proceeds and is
/// reported; "reject" and a missing GlobalRANNodeID or SupportedTAList (both
/// criticality reject, §9.2.6.1) reject the request with those IEs listed.
/// A hand-derived request reads back to the values sent --
/// `ng_setup_request_decodes_to_the_values_sent`.
pub fn decode_ng_setup_request_asn1(data: &[u8]) -> NgSetupRequestDecode {
    use ngap_gen::{
        GlobalRANNodeID, InitiatingMessageValue, NGSetupRequestProtocolIEs_EntryValue as Ie,
        GNB_ID, NGAP_PDU,
    };
    use NgSetupRequestDecode::{Proceed, Reject, Undecodable};

    let (pdu, unknown) = match nextgcore_ngap_gen::decode_with_unknown_ies(data) {
        Ok(decoded) => decoded,
        Err(e) => {
            log::error!("Failed to decode NGAP PDU: {e:?}");
            return Undecodable;
        }
    };
    let NGAP_PDU::InitiatingMessage(ngap_gen::InitiatingMessage {
        value: InitiatingMessageValue::Id_NGSetup(req),
        ..
    }) = pdu
    else {
        log::error!("Expected NgSetupRequest");
        return Undecodable;
    };

    let Some((mut reject, notify)) = classify_unknown_ies(&unknown, "NG Setup Request") else {
        return Undecodable;
    };

    let mut global_ran_node_id = None;
    let mut ran_node_name = None;
    let mut supported_ta_list = None;
    // DefaultPagingDRX is mandatory but criticality ignore (§9.2.6.1); absent,
    // it defaults as the hand-written parser defaulted it.
    let mut default_paging_drx = ngap_gen::PagingDRX::V128;
    for entry in req.protocol_i_es.0 {
        match entry.value {
            Ie::Id_GlobalRANNodeID(v) => global_ran_node_id = Some(v),
            Ie::Id_RANNodeName(v) => ran_node_name = Some(v.0),
            Ie::Id_SupportedTAList(v) => supported_ta_list = Some(v),
            Ie::Id_DefaultPagingDRX(v) => default_paging_drx = v.0,
            // Comprehended, and not used by the AMF.
            Ie::Id_UERetentionInformation(_)
            | Ie::Id_NB_IoT_DefaultPagingDRX(_)
            | Ie::Id_Extended_RANNodeName(_) => {}
        }
    }
    let missing = |ie_id: u16| IeDiagnostic {
        ie_id,
        criticality: ngap_gen::Criticality::REJECT,
        type_of_error: ngap_gen::TypeOfError::MISSING,
    };
    if global_ran_node_id.is_none() {
        reject.push(missing(ngap_gen::ID_GLOBAL_RAN_NODE_ID));
    }
    if supported_ta_list.is_none() {
        reject.push(missing(ngap_gen::ID_SUPPORTED_TA_LIST));
    }
    let (Some(global_ran_node_id), Some(supported_ta_list)) =
        (global_ran_node_id, supported_ta_list)
    else {
        return Reject(reject);
    };
    if !reject.is_empty() {
        return Reject(reject);
    }

    let mut request = crate::ngap_handler::NgSetupRequest {
        global_ran_node_id_present: true,
        ran_node_name,
        ..Default::default()
    };
    match global_ran_node_id {
        GlobalRANNodeID::GlobalGNB_ID(gnb) => {
            request.plmn_id = plmn_of(&gnb.plmn_identity);
            // GNB-ID's choice-Extensions alternative is uninhabited: its
            // object set is empty, so since nextgsim #218 its value type has no
            // variants and a choice extension on the wire fails the decode
            // above (Undecodable) instead of reaching here. A schema that
            // defines one makes this pattern refutable, and this line stops
            // compiling, which is where it should be handled.
            let GNB_ID::GNB_ID(bits) = gnb.gnb_id;
            // SIZE(22..32), so it fits: the decoder enforces the bound.
            request.gnb_id_len = bits.0.len() as u8;
            request.gnb_id = bits
                .0
                .iter()
                .fold(0u32, |id, bit| (id << 1) | u32::from(*bit));
        }
        GlobalRANNodeID::GlobalNgENB_ID(ng_enb) => {
            request.plmn_id = plmn_of(&ng_enb.plmn_identity);
            // #876: kept with its length, so a handover naming this ng-eNB as its
            // target finds it (TS 38.413 §9.3.1.8).
            request.ng_enb_id = ng_enb_id_variant(&ng_enb.ng_enb_id);
        }
        other => {
            log::error!("NG Setup Request from an unsupported RAN node type: {other:?}");
            return Undecodable;
        }
    }

    request.supported_ta_list = context_supported_ta_list(&supported_ta_list);

    // PagingDRX is extensible; an extension value is one the hand-written
    // parser refused, and the AMF has no representation for it.
    if default_paging_drx > ngap_gen::PagingDRX::V256 {
        log::error!("NG Setup Request: PagingDRX extension value {default_paging_drx}");
        return Undecodable;
    }
    request.default_paging_drx = default_paging_drx;

    Proceed { request, notify }
}

/// Parsed Initial UE Message data
#[derive(Debug, Clone)]
pub struct InitialUeMessageData {
    /// RAN UE NGAP ID
    pub ran_ue_ngap_id: u32,
    /// NAS PDU
    pub nas_pdu: Vec<u8>,
    /// User Location Information
    pub user_location_info: UserLocationInformation,
    /// RRC Establishment Cause
    pub rrc_establishment_cause: u8,
    /// UE Context Request flag
    pub ue_context_request: bool,
    /// The RedCap Indication IE is there (TS 23.501 §5.41)
    pub redcap_indication: bool,
}

/// Build a Downlink NAS Transport PDU with proper ASN.1 APER encoding
///
/// This is sent by AMF to gNB to deliver NAS messages to the UE.
/// The message follows 3GPP TS 38.413 Section 8.6.2.
pub fn build_downlink_nas_transport_asn1(
    amf_ue_ngap_id: u64,
    ran_ue_ngap_id: u32,
    nas_pdu: &[u8],
) -> Option<Vec<u8>> {
    build_downlink_nas_transport_with_ue_data_asn1(
        amf_ue_ngap_id,
        ran_ue_ngap_id,
        nas_pdu,
        None,
        &[],
    )
}

/// [`build_downlink_nas_transport_asn1`] with the UE's Mobility Restriction List and Allowed
/// NSSAI, which replace the ones the gNB holds for it (TS 38.413 §8.6.2.2). An empty Allowed
/// NSSAI is not sent.
pub fn build_downlink_nas_transport_with_ue_data_asn1(
    amf_ue_ngap_id: u64,
    ran_ue_ngap_id: u32,
    nas_pdu: &[u8],
    restrictions: Option<&crate::mobility_restriction_list::MobilityRestrictionList>,
    allowed_nssai: &[crate::context::SNssai],
) -> Option<Vec<u8>> {
    use ngap_gen::{
        DownlinkNASTransport, DownlinkNASTransportProtocolIEs,
        DownlinkNASTransportProtocolIEs_Entry as Entry,
        DownlinkNASTransportProtocolIEs_EntryValue as Ie, ProtocolIE_ID, NGAP_PDU,
    };

    // IE order and criticalities as TS 38.413 §9.2.5.2 lists them. The
    // generated encoder refuses an AMF UE NGAP ID past 2^40-1, as the
    // hand-written one did, and fragments a NAS-PDU of 16K octets or more
    // (X.691 §11.9.3.8, nextgsim #222).
    let ie = |id: u16, criticality: u8, value: Ie| Entry {
        id: ProtocolIE_ID(id),
        criticality: ngap_gen::Criticality(criticality),
        value,
    };
    let mut ies = vec![
        ie(
            ngap_gen::ID_AMF_UE_NGAP_ID,
            ngap_gen::Criticality::REJECT,
            Ie::Id_AMF_UE_NGAP_ID(ngap_gen::AMF_UE_NGAP_ID(amf_ue_ngap_id)),
        ),
        ie(
            ngap_gen::ID_RAN_UE_NGAP_ID,
            ngap_gen::Criticality::REJECT,
            Ie::Id_RAN_UE_NGAP_ID(ngap_gen::RAN_UE_NGAP_ID(ran_ue_ngap_id)),
        ),
        ie(
            ngap_gen::ID_NAS_PDU,
            ngap_gen::Criticality::REJECT,
            Ie::Id_NAS_PDU(ngap_gen::NAS_PDU(nas_pdu.to_vec())),
        ),
    ];
    if let Some(list) = restrictions {
        ies.push(ie(
            ngap_gen::ID_MOBILITY_RESTRICTION_LIST,
            ngap_gen::Criticality::IGNORE,
            Ie::Id_MobilityRestrictionList(list.to_ngap()),
        ));
    }
    if !allowed_nssai.is_empty() {
        let items = allowed_nssai.iter().map(|s| ngap_gen::AllowedNSSAI_Item {
            s_nssai: generated_s_nssai(s),
            ie_extensions: None,
        });
        ies.push(ie(
            ngap_gen::ID_ALLOWED_NSSAI,
            ngap_gen::Criticality::REJECT,
            Ie::Id_AllowedNSSAI(ngap_gen::AllowedNSSAI(items.collect())),
        ));
    }
    let pdu = NGAP_PDU::InitiatingMessage(ngap_gen::InitiatingMessage {
        procedure_code: ngap_gen::ProcedureCode(ngap_gen::ID_DOWNLINK_NAS_TRANSPORT),
        criticality: ngap_gen::Criticality(ngap_gen::Criticality::IGNORE),
        value: ngap_gen::InitiatingMessageValue::Id_DownlinkNASTransport(DownlinkNASTransport {
            protocol_i_es: DownlinkNASTransportProtocolIEs(ies),
        }),
    });

    match nextgcore_ngap_gen::encode(&pdu) {
        Ok(bytes) => {
            log::debug!(
                "Built Downlink NAS Transport: {} bytes, amf_ue_ngap_id={}, ran_ue_ngap_id={}, nas_pdu_len={}",
                bytes.len(),
                amf_ue_ngap_id,
                ran_ue_ngap_id,
                nas_pdu.len()
            );
            Some(bytes)
        }
        Err(e) => {
            log::error!("Failed to encode Downlink NAS Transport: {e:?}");
            None
        }
    }
}

/// Build a PDU Session Resource Setup Request with proper ASN.1 APER encoding
///
/// This is sent by AMF to gNB to establish PDU session resources.
/// The message follows 3GPP TS 38.413 Section 8.2.1.
///
/// #417 stage 6: encoded by the generated codec. The N2 SM transfer is the
/// SMF's, carried as the item's `OCTET STRING (CONTAINING ...)` without being
/// re-encoded. The bytes are the hand-written encoder's for every request the
/// AMF sends (no message-level NAS-PDU) --
/// `pdu_session_resource_setup_request_is_the_derived_octets` pins it.
/// A message-level NAS-PDU now goes where §9.4.1 puts it, before the session
/// list in object-set order; the hand-written encoder appended it after, which
/// a receiver must treat as an abstract syntax error (§10.3.6).
pub fn build_pdu_session_resource_setup_request_asn1(
    amf_ue_ngap_id: u64,
    ran_ue_ngap_id: u32,
    pdu_session_id: u8,
    s_nssai_sst: u8,
    s_nssai_sd: Option<u32>,
    nas_pdu: Option<&[u8]>,
    n2_sm_transfer: &[u8],
    ue_ambr: Option<(u64, u64)>,
) -> Option<Vec<u8>> {
    build_pdu_session_resource_setup_request_with_nas_asn1(
        amf_ue_ngap_id,
        ran_ue_ngap_id,
        pdu_session_id,
        s_nssai_sst,
        s_nssai_sd,
        nas_pdu,
        None,
        n2_sm_transfer,
        ue_ambr,
    )
}

/// [`build_pdu_session_resource_setup_request_asn1`] with the item's own
/// PDU Session NAS-PDU (TS 38.413 §9.2.1.1): the place for a 5GSM message about
/// that session (TS 23.502 §4.3.2.2.1 step 12), tied to the session's outcome at
/// the gNB. `nas_pdu` is the message-level NAS-PDU, for a 5GMM message. `ue_ambr` is for
/// an NG-RAN node that has none yet (§8.2.1.2).
#[allow(clippy::too_many_arguments)]
pub fn build_pdu_session_resource_setup_request_with_nas_asn1(
    amf_ue_ngap_id: u64,
    ran_ue_ngap_id: u32,
    pdu_session_id: u8,
    s_nssai_sst: u8,
    s_nssai_sd: Option<u32>,
    nas_pdu: Option<&[u8]>,
    pdu_session_nas_pdu: Option<&[u8]>,
    n2_sm_transfer: &[u8],
    ue_ambr: Option<(u64, u64)>,
) -> Option<Vec<u8>> {
    use ngap_gen::{
        PDUSessionResourceSetupItemSUReq,
        PDUSessionResourceSetupItemSUReqPDUSessionResourceSetupRequestTransfer as Transfer,
        PDUSessionResourceSetupRequest, PDUSessionResourceSetupRequestProtocolIEs,
        PDUSessionResourceSetupRequestProtocolIEs_Entry as Entry,
        PDUSessionResourceSetupRequestProtocolIEs_EntryValue as Ie, ProtocolIE_ID, NGAP_PDU,
    };

    let item = PDUSessionResourceSetupItemSUReq {
        pdu_session_id: ngap_gen::PDUSessionID(pdu_session_id),
        pdu_session_nas_pdu: pdu_session_nas_pdu.map(|n| ngap_gen::NAS_PDU(n.to_vec())),
        s_nssai: generated_s_nssai(&crate::context::SNssai {
            sst: s_nssai_sst,
            sd: s_nssai_sd,
        }),
        pdu_session_resource_setup_request_transfer: Transfer(n2_sm_transfer.to_vec()),
        ie_extensions: None,
    };

    let reject = ngap_gen::Criticality(ngap_gen::Criticality::REJECT);
    // IE order and criticalities as TS 38.413 §9.2.1.1 lists them; the AMF does not
    // send the RAN Paging Priority here.
    let mut ies = vec![
        Entry {
            id: ProtocolIE_ID(ngap_gen::ID_AMF_UE_NGAP_ID),
            criticality: reject.clone(),
            value: Ie::Id_AMF_UE_NGAP_ID(ngap_gen::AMF_UE_NGAP_ID(amf_ue_ngap_id)),
        },
        Entry {
            id: ProtocolIE_ID(ngap_gen::ID_RAN_UE_NGAP_ID),
            criticality: reject.clone(),
            value: Ie::Id_RAN_UE_NGAP_ID(ngap_gen::RAN_UE_NGAP_ID(ran_ue_ngap_id)),
        },
    ];
    if let Some(nas_pdu) = nas_pdu {
        ies.push(Entry {
            id: ProtocolIE_ID(ngap_gen::ID_NAS_PDU),
            criticality: reject.clone(),
            value: Ie::Id_NAS_PDU(ngap_gen::NAS_PDU(nas_pdu.to_vec())),
        });
    }
    ies.push(Entry {
        id: ProtocolIE_ID(ngap_gen::ID_PDU_SESSION_RESOURCE_SETUP_LIST_SU_REQ),
        criticality: reject.clone(),
        value: Ie::Id_PDUSessionResourceSetupListSUReq(ngap_gen::PDUSessionResourceSetupListSUReq(
            vec![item],
        )),
    });
    if let Some((dl, ul)) = ue_ambr {
        if dl > MAX_BIT_RATE || ul > MAX_BIT_RATE {
            log::error!(
                "Failed to encode PDUSessionResourceSetupRequest: UE AMBR {dl}/{ul} past \
                 {MAX_BIT_RATE}"
            );
            return None;
        }
        ies.push(Entry {
            id: ProtocolIE_ID(ngap_gen::ID_UE_AGGREGATE_MAXIMUM_BIT_RATE),
            criticality: ngap_gen::Criticality(ngap_gen::Criticality::IGNORE),
            value: Ie::Id_UEAggregateMaximumBitRate(ngap_gen::UEAggregateMaximumBitRate {
                ue_aggregate_maximum_bit_rate_dl: ngap_gen::BitRate(dl),
                ue_aggregate_maximum_bit_rate_ul: ngap_gen::BitRate(ul),
                ie_extensions: None,
            }),
        });
    }
    let pdu = NGAP_PDU::InitiatingMessage(ngap_gen::InitiatingMessage {
        procedure_code: ngap_gen::ProcedureCode(ngap_gen::ID_PDU_SESSION_RESOURCE_SETUP),
        criticality: reject,
        value: ngap_gen::InitiatingMessageValue::Id_PDUSessionResourceSetup(
            PDUSessionResourceSetupRequest {
                protocol_i_es: PDUSessionResourceSetupRequestProtocolIEs(ies),
            },
        ),
    });

    match nextgcore_ngap_gen::encode(&pdu) {
        Ok(bytes) => {
            log::debug!(
                "Built PDU Session Resource Setup Request: {} bytes, amf_ue_ngap_id={}, psi={}",
                bytes.len(),
                amf_ue_ngap_id,
                pdu_session_id
            );
            Some(bytes)
        }
        Err(e) => {
            log::error!("Failed to encode PDU Session Resource Setup Request: {e:?}");
            None
        }
    }
}

/// Map the 8-bit replayed NAS UE security capability octet (TS 24.501
/// §9.11.3.54, bit 8 / 0x80 = the null algorithm xEA0/xIA0) onto the 16-bit
/// NGAP BIT STRING field (TS 38.413 §9.3.1.86). In NGAP the null algorithm is
/// NOT representable ("all bits equal to 0 – UE supports no other algorithm
/// than NEA0") and the first/most-significant bit is 128-xEA1. So we drop the
/// NAS MSB (xEA0) and left-align: NAS bit 7 (0x40, 128-xEA1) lands on the NGAP
/// MSB (0x8000). A left shift of 9 does exactly this — the xEA0 bit shifts out
/// of the u16 and each remaining algorithm bit moves to its NGAP position.
fn nas_caps_octet_to_ngap_bits(octet: u8) -> u16 {
    (octet as u16) << 9
}

/// Build an Initial Context Setup Request (TS 38.413 §8.3.1 / §9.2.2.1) with the
/// GENERATED codec (#417 stage 7).
///
/// The GUAMI is taken from the AMF's first served GUAMI. The replayed UE
/// security capabilities and KgNB (the UE Security Key) come from the live
/// AMF UE security context -- nothing is hardcoded. The protected initial
/// Registration Accept rides inside the request as the NAS-PDU
/// (TS 23.502 §4.2.2.2.2 step 16).
///
/// The IEs go in object-set order with the object set's criticalities (§9.4.1,
/// `InitialContextSetupRequestIEs`). The hand-written encoder this replaced got
/// two of those wrong on every production request: it appended the UE AMBR
/// AFTER the NAS-PDU, where the object set puts it fourth, and it marked the
/// NAS-PDU "reject" where the object set says "ignore". Every other byte is
/// a hand derivation: `initial_context_setup_request_is_the_derivation`.
///
/// amfd-08: the OPTIONAL Mobility Restriction List and Masked IMEISV IEs are
/// not emitted. Both are optional in TS 38.413 §9.2.2.1, so omitting them is
/// conformant for the non-roaming / no-forbidden-area case. No PDU Session
/// Resource Setup List is sent either -- sessions are set up afterwards with
/// their own PDU Session Resource Setup -- and so no UE AMBR, which §9.2.2.1 makes
/// conditional on that list.
#[allow(clippy::too_many_arguments)]
pub fn build_initial_context_setup_request_asn1(
    ctx: &AmfContext,
    amf_ue_ngap_id: u64,
    ran_ue_ngap_id: u32,
    allowed_nssai: &[crate::context::SNssai],
    ue_security_capability: &crate::context::UeSecurityCapability,
    security_key: &[u8; 32],
    nas_pdu: Option<&[u8]>,
) -> Option<Vec<u8>> {
    build_initial_context_setup_request_with_sessions_asn1(
        ctx,
        amf_ue_ngap_id,
        ran_ue_ngap_id,
        allowed_nssai,
        ue_security_capability,
        security_key,
        nas_pdu,
        NO_UE_AMBR,
        None,
        None,
        &[],
    )
}

/// One PDU session to set up inside an Initial Context Setup Request
/// (TS 38.413 §9.2.2.1, PDUSessionResourceSetupItemCxtReq): its ID, S-NSSAI and
/// the PDUSessionResourceSetupRequestTransfer the SMF supplied, relayed as is.
#[derive(Debug, Clone)]
pub struct CxtReqSession {
    pub pdu_session_id: u8,
    pub s_nssai: crate::context::SNssai,
    pub transfer: Vec<u8>,
}

/// [`build_initial_context_setup_request_asn1`] plus a PDU Session Resource
/// Setup Request List, as the Service Request answering a page needs (TS 23.502
/// §4.2.3.2 step 12: the N2 Request carries the N2 SM information). An empty
/// `sessions` omits the IE, so the original builder is exactly this with `&[]`.
/// `ue_ambr` is sent with `sessions` only (§9.2.2.1, C-ifPDUsessionResourceSetup).
#[allow(clippy::too_many_arguments)]
pub fn build_initial_context_setup_request_with_sessions_asn1(
    ctx: &AmfContext,
    amf_ue_ngap_id: u64,
    ran_ue_ngap_id: u32,
    allowed_nssai: &[crate::context::SNssai],
    ue_security_capability: &crate::context::UeSecurityCapability,
    security_key: &[u8; 32],
    nas_pdu: Option<&[u8]>,
    ue_ambr: (u64, u64),
    restrictions: Option<&crate::mobility_restriction_list::MobilityRestrictionList>,
    rfsp: Option<u16>,
    sessions: &[CxtReqSession],
) -> Option<Vec<u8>> {
    use ngap_gen::{
        InitialContextSetupRequest, InitialContextSetupRequestProtocolIEs,
        InitialContextSetupRequestProtocolIEs_Entry as Entry,
        InitialContextSetupRequestProtocolIEs_EntryValue as Ie, ProtocolIE_ID, NGAP_PDU,
    };

    // GUAMI (mandatory): the AMF's first served GUAMI.
    let served = ctx.served_guami.first()?;

    let reject = ngap_gen::Criticality(ngap_gen::Criticality::REJECT);
    let entry = |id: u16, criticality: &ngap_gen::Criticality, value: Ie| Entry {
        id: ProtocolIE_ID(id),
        criticality: criticality.clone(),
        value,
    };
    let mut ies = vec![
        entry(
            ngap_gen::ID_AMF_UE_NGAP_ID,
            &reject,
            Ie::Id_AMF_UE_NGAP_ID(ngap_gen::AMF_UE_NGAP_ID(amf_ue_ngap_id)),
        ),
        entry(
            ngap_gen::ID_RAN_UE_NGAP_ID,
            &reject,
            Ie::Id_RAN_UE_NGAP_ID(ngap_gen::RAN_UE_NGAP_ID(ran_ue_ngap_id)),
        ),
    ];
    // BitRate ::= INTEGER (0..4000000000000, ...) (§9.3.1.4). Since nextgsim
    // #235 the codec encodes a value past the root as an extension value --
    // valid ASN.1, but the extension marker is for later releases and none
    // defines a bit rate past 4 Tbit/s. Refuse it here, as before.
    // "This IE shall be present if the PDU Session Resource Setup List IE is present"
    // (§9.2.2.1), and one that is there without its condition is an error (§10.3.6).
    if !sessions.is_empty() {
        let (dl, ul) = ue_ambr;
        if dl > MAX_BIT_RATE || ul > MAX_BIT_RATE {
            log::error!(
                "Failed to encode InitialContextSetupRequest: UE AMBR {dl}/{ul} past {MAX_BIT_RATE}"
            );
            return None;
        }
        ies.push(entry(
            ngap_gen::ID_UE_AGGREGATE_MAXIMUM_BIT_RATE,
            &reject,
            Ie::Id_UEAggregateMaximumBitRate(ngap_gen::UEAggregateMaximumBitRate {
                ue_aggregate_maximum_bit_rate_dl: ngap_gen::BitRate(dl),
                ue_aggregate_maximum_bit_rate_ul: ngap_gen::BitRate(ul),
                ie_extensions: None,
            }),
        ));
    }
    ies.push(entry(
        ngap_gen::ID_GUAMI,
        &reject,
        Ie::Id_GUAMI(ngap_gen::GUAMI {
            plmn_identity: plmn_identity(&served.plmn_id),
            amf_region_id: ngap_gen::AMFRegionID(low_bits(u64::from(served.amf_id.region), 8)),
            amf_set_id: ngap_gen::AMFSetID(low_bits(u64::from(served.amf_id.set), 10)),
            amf_pointer: ngap_gen::AMFPointer(low_bits(u64::from(served.amf_id.pointer), 6)),
            ie_extensions: None,
        }),
    ));
    // PDUSessionResourceSetupListCxtReq (id 71, reject): object-set position
    // right after the GUAMI (InitialContextSetupRequestIEs, TS 38.413 §9.4.4).
    if !sessions.is_empty() {
        let items = sessions
            .iter()
            .map(|s| ngap_gen::PDUSessionResourceSetupItemCxtReq {
                pdu_session_id: ngap_gen::PDUSessionID(s.pdu_session_id),
                nas_pdu: None,
                s_nssai: generated_s_nssai(&s.s_nssai),
                pdu_session_resource_setup_request_transfer:
                    ngap_gen::PDUSessionResourceSetupItemCxtReqPDUSessionResourceSetupRequestTransfer(
                        s.transfer.clone(),
                    ),
                ie_extensions: None,
            })
            .collect();
        ies.push(entry(
            ngap_gen::ID_PDU_SESSION_RESOURCE_SETUP_LIST_CXT_REQ,
            &reject,
            Ie::Id_PDUSessionResourceSetupListCxtReq(ngap_gen::PDUSessionResourceSetupListCxtReq(
                items,
            )),
        ));
    }
    ies.push(entry(
        ngap_gen::ID_ALLOWED_NSSAI,
        &reject,
        Ie::Id_AllowedNSSAI(ngap_gen::AllowedNSSAI(
            allowed_nssai
                .iter()
                .map(|s| ngap_gen::AllowedNSSAI_Item {
                    s_nssai: generated_s_nssai(s),
                    ie_extensions: None,
                })
                .collect(),
        )),
    ));
    // Replayed UE security capabilities (TS 38.413 §9.3.1.86). 5G fields carry
    // the NAS algorithm octets; E-UTRA fields carry the EEA/EIA octets.
    let algorithms = |octet: u8| low_bits(u64::from(nas_caps_octet_to_ngap_bits(octet)), 16);
    ies.push(entry(
        ngap_gen::ID_UE_SECURITY_CAPABILITIES,
        &reject,
        Ie::Id_UESecurityCapabilities(ngap_gen::UESecurityCapabilities {
            n_rencryption_algorithms: ngap_gen::NRencryptionAlgorithms(algorithms(
                ue_security_capability.ea,
            )),
            n_rintegrity_protection_algorithms: ngap_gen::NRintegrityProtectionAlgorithms(
                algorithms(ue_security_capability.ia),
            ),
            eutr_aencryption_algorithms: ngap_gen::EUTRAencryptionAlgorithms(algorithms(
                ue_security_capability.eea,
            )),
            eutr_aintegrity_protection_algorithms: ngap_gen::EUTRAintegrityProtectionAlgorithms(
                algorithms(ue_security_capability.eia),
            ),
            ie_extensions: None,
        }),
    ));
    ies.push(entry(
        ngap_gen::ID_SECURITY_KEY,
        &reject,
        Ie::Id_SecurityKey(ngap_gen::SecurityKey(bitvec::vec::BitVec::<
            u8,
            bitvec::order::Msb0,
        >::from_slice(security_key))),
    ));
    if let Some(list) = restrictions {
        ies.push(entry(
            ngap_gen::ID_MOBILITY_RESTRICTION_LIST,
            &ngap_gen::Criticality(ngap_gen::Criticality::IGNORE),
            Ie::Id_MobilityRestrictionList(list.to_ngap()),
        ));
    }
    if let Some(index) = rfsp {
        ies.push(entry(
            ngap_gen::ID_INDEX_TO_RFSP,
            &ngap_gen::Criticality(ngap_gen::Criticality::IGNORE),
            Ie::Id_IndexToRFSP(ngap_gen::IndexToRFSP(index)),
        ));
    }
    if let Some(nas_pdu) = nas_pdu {
        ies.push(entry(
            ngap_gen::ID_NAS_PDU,
            &ngap_gen::Criticality(ngap_gen::Criticality::IGNORE),
            Ie::Id_NAS_PDU(ngap_gen::NAS_PDU(nas_pdu.to_vec())),
        ));
    }

    let pdu = NGAP_PDU::InitiatingMessage(ngap_gen::InitiatingMessage {
        procedure_code: ngap_gen::ProcedureCode(ngap_gen::ID_INITIAL_CONTEXT_SETUP),
        criticality: reject,
        value: ngap_gen::InitiatingMessageValue::Id_InitialContextSetup(
            InitialContextSetupRequest {
                protocol_i_es: InitialContextSetupRequestProtocolIEs(ies),
            },
        ),
    });
    // Never log the PDU or the IE values: the Security Key is in it.
    match nextgcore_ngap_gen::encode(&pdu) {
        Ok(bytes) => {
            log::debug!(
                "Built Initial Context Setup Request: {} bytes, amf_ue_ngap_id={amf_ue_ngap_id}, \
                 ran_ue_ngap_id={ran_ue_ngap_id}, allowed_nssai={}, nas_pdu={}",
                bytes.len(),
                allowed_nssai.len(),
                nas_pdu.map(|p| p.len()).unwrap_or(0)
            );
            Some(bytes)
        }
        Err(_) => {
            // The error's Debug form names the failing field and may carry its
            // value; the Security Key must not reach a log.
            log::error!(
                "Failed to encode Initial Context Setup Request for amf_ue_ngap_id={amf_ue_ngap_id}"
            );
            None
        }
    }
}

/// One PDU session a HandoverRequest asks the target gNB to set up.
#[derive(Debug, Clone)]
pub struct HandoverRequestSession {
    /// PDU Session ID.
    pub pdu_session_id: u8,
    /// The S-NSSAI associated with the session's N2 SM information (TS 23.502
    /// §4.11.1.2.2.2 step 9 / NOTE 4).
    pub s_nssai: crate::context::SNssai,
    /// The SMF's `PDUSessionResourceSetupRequestTransfer`, carried opaquely as the
    /// `handoverRequestTransfer` (an OCTET STRING CONTAINING it, §9.3.4.1).
    pub transfer: Vec<u8>,
}

/// What an **EPS→5GS** HandoverRequest carries (TS 38.413 §9.2.3.4, TS 33.501 §8.4.2
/// step 4).
#[derive(Debug, Clone)]
pub struct EpsToFivegsHandoverRequest {
    /// AMF UE NGAP ID the target AMF allocated for the arriving UE.
    pub amf_ue_ngap_id: u64,
    /// UE-AMBR (downlink, uplink) in bps.
    pub ue_ambr_bps: (u64, u64),
    /// UE security capabilities as TS 24.501 §9.11.3.54 octets (5G-EA, 5G-IA, EEA, EIA).
    pub ue_security_capability: crate::context::UeSecurityCapability,
    /// The NH the gNB derives K_gNB from: the **temporary K_gNB**, with NCC = 0
    /// (§8.4.2 step 4: "the {NCC=0, NH=derived temporary K_(gNB)}").
    pub next_hop: [u8; 32],
    /// The S1 mode to N1 mode NAS transparent container value part, carried as `NASC`.
    pub nas_container: Vec<u8>,
    /// The PDU sessions to set up.
    pub sessions: Vec<HandoverRequestSession>,
    /// Allowed NSSAI.
    pub allowed_nssai: Vec<crate::context::SNssai>,
    /// The Source to Target transparent container the MME relayed from the source eNB.
    pub source_to_target_container: Vec<u8>,
    /// Mobility Restriction List.
    pub restrictions: Option<crate::mobility_restriction_list::MobilityRestrictionList>,
}

/// The HANDOVER COMMAND for a 5GS→EPS handover the target MME accepted (TS 38.413 §9.2.3.2,
/// TS 23.502 §4.11.1.2.1 step 11), #476.
///
/// | IE | value | why |
/// |---|---|---|
/// | Handover Type | `fivegs-to-eps` | §9.3.1.22 |
/// | NAS Security Parameters from NG-RAN | the 8 LSB of the DL NAS COUNT used for K_ASME' | `C-iftoEPS`; TS 33.501 §8.3.2 step 7 — the value part of TS 24.501 §9.11.2.7, one Sequence number octet |
/// | Target to Source Transparent Container | the target eNB's, relayed verbatim | §9.3.1.21: a TS 36.413 structure the AMF does not decode |
///
/// No PDU Session Resource Handover List: it carries forwarding tunnels
/// (`HandoverCommandTransfer`), and this AMF requests no data forwarding toward EPS — the
/// IE is `optional`, and leaving it out is what tells the gNB nothing is forwarded.
pub fn build_fivegs_to_eps_handover_command_asn1(
    amf_ue_ngap_id: u64,
    ran_ue_ngap_id: u32,
    nas_count_lsb: u8,
    target_to_source_container: &[u8],
) -> Option<Vec<u8>> {
    use ngap_gen::{
        HandoverCommand, HandoverCommandProtocolIEs, HandoverCommandProtocolIEs_Entry as Entry,
        HandoverCommandProtocolIEs_EntryValue as Ie, ProtocolIE_ID, NGAP_PDU,
    };
    let reject = ngap_gen::Criticality(ngap_gen::Criticality::REJECT);
    let entry = |id: u16, value: Ie| Entry {
        id: ProtocolIE_ID(id),
        criticality: reject.clone(),
        value,
    };
    let ies = vec![
        entry(
            ngap_gen::ID_AMF_UE_NGAP_ID,
            Ie::Id_AMF_UE_NGAP_ID(ngap_gen::AMF_UE_NGAP_ID(amf_ue_ngap_id)),
        ),
        entry(
            ngap_gen::ID_RAN_UE_NGAP_ID,
            Ie::Id_RAN_UE_NGAP_ID(ngap_gen::RAN_UE_NGAP_ID(ran_ue_ngap_id)),
        ),
        entry(
            ngap_gen::ID_HANDOVER_TYPE,
            Ie::Id_HandoverType(ngap_gen::HandoverType(
                ngap_gen::HandoverType::FIVEGS_TO_EPS,
            )),
        ),
        entry(
            ngap_gen::ID_NAS_SECURITY_PARAMETERS_FROM_NGRAN,
            Ie::Id_NASSecurityParametersFromNGRAN(ngap_gen::NASSecurityParametersFromNGRAN(vec![
                nas_count_lsb,
            ])),
        ),
        entry(
            ngap_gen::ID_TARGET_TO_SOURCE_TRANSPARENT_CONTAINER,
            Ie::Id_TargetToSource_TransparentContainer(
                ngap_gen::TargetToSource_TransparentContainer(target_to_source_container.to_vec()),
            ),
        ),
    ];
    let pdu = NGAP_PDU::SuccessfulOutcome(ngap_gen::SuccessfulOutcome {
        procedure_code: ngap_gen::ProcedureCode(ngap_gen::ID_HANDOVER_PREPARATION),
        criticality: reject.clone(),
        value: ngap_gen::SuccessfulOutcomeValue::Id_HandoverPreparation(HandoverCommand {
            protocol_i_es: HandoverCommandProtocolIEs(ies),
        }),
    });
    match nextgcore_ngap_gen::encode(&pdu) {
        Ok(bytes) => Some(bytes),
        Err(e) => {
            log::error!("Failed to encode the 5GS→EPS HandoverCommand: {e:?}");
            None
        }
    }
}

/// Build an **EPS→5GS HandoverRequest** (TS 38.413 §8.4.2 / §9.2.3.4) with the GENERATED
/// codec (#418).
///
/// The IEs go in object-set order with the object set's criticalities
/// (`HandoverRequestIEs`, §9.4.1). Against TS 33.501 §8.4.2 step 4, which fixes what an
/// EPS→5GS one must carry beyond an intra-5GS HandoverRequest:
///
/// | IE | value | why |
/// |---|---|---|
/// | Handover Type | `eps-to-5gs` | §9.3.1.22 |
/// | Security Context | NCC = **0**, NH = the temporary K_gNB | step 4: "{NCC=0, NH=derived temporary K_(gNB)}" |
/// | New Security Context Indicator | `true` | step 4: "the New Security Context Indicator (NSCI)" — the gNB then sets keySetChangeIndicator |
/// | NASC | the S1 mode to N1 mode NAS transparent container | step 4: "The target AMF sends the NAS Container created in step 3" |
///
/// The Cause is `handover-desirable-for-radio-reason`: the source eNB's S1AP cause reaches
/// the MME, not this AMF, and that NGAP value is the generic reason a handover was started.
///
/// Built here rather than by `nextgcore-ngap`'s hand-written `build_handover_request`, which
/// has no NASC or NSCI members: #417's direction is that new NGAP paths use the generated
/// codec, and adding two fields to a hand-written encoder #417 is retiring would be the
/// wrong direction. Never logs the PDU: the Security Context carries key material.
pub fn build_eps_to_5gs_handover_request_asn1(
    ctx: &AmfContext,
    request: &EpsToFivegsHandoverRequest,
) -> Option<Vec<u8>> {
    use ngap_gen::{
        HandoverRequest, HandoverRequestProtocolIEs, HandoverRequestProtocolIEs_Entry as Entry,
        HandoverRequestProtocolIEs_EntryValue as Ie, ProtocolIE_ID, NGAP_PDU,
    };
    let served = ctx.served_guami.first()?;
    let reject = ngap_gen::Criticality(ngap_gen::Criticality::REJECT);
    let ignore = ngap_gen::Criticality(ngap_gen::Criticality::IGNORE);
    let entry = |id: u16, criticality: &ngap_gen::Criticality, value: Ie| Entry {
        id: ProtocolIE_ID(id),
        criticality: criticality.clone(),
        value,
    };
    let algorithms = |octet: u8| low_bits(u64::from(nas_caps_octet_to_ngap_bits(octet)), 16);
    let caps = &request.ue_security_capability;
    let sessions: Vec<ngap_gen::PDUSessionResourceSetupItemHOReq> = request
        .sessions
        .iter()
        .map(|sess| ngap_gen::PDUSessionResourceSetupItemHOReq {
            pdu_session_id: ngap_gen::PDUSessionID(sess.pdu_session_id),
            s_nssai: generated_s_nssai(&sess.s_nssai),
            handover_request_transfer:
                ngap_gen::PDUSessionResourceSetupItemHOReqHandoverRequestTransfer(
                    sess.transfer.clone(),
                ),
            ie_extensions: None,
        })
        .collect();
    let mut ies = vec![
        entry(
            ngap_gen::ID_AMF_UE_NGAP_ID,
            &reject,
            Ie::Id_AMF_UE_NGAP_ID(ngap_gen::AMF_UE_NGAP_ID(request.amf_ue_ngap_id)),
        ),
        entry(
            ngap_gen::ID_HANDOVER_TYPE,
            &reject,
            Ie::Id_HandoverType(ngap_gen::HandoverType(ngap_gen::HandoverType::EPS_TO_5GS)),
        ),
        entry(
            ngap_gen::ID_CAUSE,
            &ignore,
            Ie::Id_Cause(generated_cause(Cause::RadioNetwork(
                CauseRadioNetwork::HandoverDesirableForRadioReason,
            ))),
        ),
        entry(
            ngap_gen::ID_UE_AGGREGATE_MAXIMUM_BIT_RATE,
            &reject,
            // Derived from the EPS APN-AMBRs, whose sum can pass what §9.3.1.4
            // defines; clamp rather than refuse the handover, and never let
            // the codec emit an undefined extension value (nextgsim #235).
            Ie::Id_UEAggregateMaximumBitRate(ngap_gen::UEAggregateMaximumBitRate {
                ue_aggregate_maximum_bit_rate_dl: ngap_gen::BitRate(
                    request.ue_ambr_bps.0.min(MAX_BIT_RATE),
                ),
                ue_aggregate_maximum_bit_rate_ul: ngap_gen::BitRate(
                    request.ue_ambr_bps.1.min(MAX_BIT_RATE),
                ),
                ie_extensions: None,
            }),
        ),
        entry(
            ngap_gen::ID_UE_SECURITY_CAPABILITIES,
            &reject,
            Ie::Id_UESecurityCapabilities(ngap_gen::UESecurityCapabilities {
                n_rencryption_algorithms: ngap_gen::NRencryptionAlgorithms(algorithms(caps.ea)),
                n_rintegrity_protection_algorithms: ngap_gen::NRintegrityProtectionAlgorithms(
                    algorithms(caps.ia),
                ),
                eutr_aencryption_algorithms: ngap_gen::EUTRAencryptionAlgorithms(algorithms(
                    caps.eea,
                )),
                eutr_aintegrity_protection_algorithms: ngap_gen::EUTRAintegrityProtectionAlgorithms(
                    algorithms(caps.eia),
                ),
                ie_extensions: None,
            }),
        ),
        entry(
            ngap_gen::ID_SECURITY_CONTEXT,
            &reject,
            Ie::Id_SecurityContext(ngap_gen::SecurityContext {
                next_hop_chaining_count: ngap_gen::NextHopChainingCount(0),
                next_hop_nh: ngap_gen::SecurityKey(
                    bitvec::vec::BitVec::<u8, bitvec::order::Msb0>::from_slice(&request.next_hop),
                ),
                ie_extensions: None,
            }),
        ),
        entry(
            ngap_gen::ID_NEW_SECURITY_CONTEXT_IND,
            &reject,
            Ie::Id_NewSecurityContextInd(ngap_gen::NewSecurityContextInd(
                ngap_gen::NewSecurityContextInd::TRUE,
            )),
        ),
        entry(
            ngap_gen::ID_NASC,
            &reject,
            Ie::Id_NASC(ngap_gen::NAS_PDU(request.nas_container.clone())),
        ),
        entry(
            ngap_gen::ID_PDU_SESSION_RESOURCE_SETUP_LIST_HO_REQ,
            &reject,
            Ie::Id_PDUSessionResourceSetupListHOReq(ngap_gen::PDUSessionResourceSetupListHOReq(
                sessions,
            )),
        ),
        entry(
            ngap_gen::ID_ALLOWED_NSSAI,
            &reject,
            Ie::Id_AllowedNSSAI(ngap_gen::AllowedNSSAI(
                request
                    .allowed_nssai
                    .iter()
                    .map(|s| ngap_gen::AllowedNSSAI_Item {
                        s_nssai: generated_s_nssai(s),
                        ie_extensions: None,
                    })
                    .collect(),
            )),
        ),
        entry(
            ngap_gen::ID_SOURCE_TO_TARGET_TRANSPARENT_CONTAINER,
            &reject,
            Ie::Id_SourceToTarget_TransparentContainer(
                ngap_gen::SourceToTarget_TransparentContainer(
                    request.source_to_target_container.clone(),
                ),
            ),
        ),
        entry(
            ngap_gen::ID_GUAMI,
            &reject,
            Ie::Id_GUAMI(ngap_gen::GUAMI {
                plmn_identity: plmn_identity(&served.plmn_id),
                amf_region_id: ngap_gen::AMFRegionID(low_bits(u64::from(served.amf_id.region), 8)),
                amf_set_id: ngap_gen::AMFSetID(low_bits(u64::from(served.amf_id.set), 10)),
                amf_pointer: ngap_gen::AMFPointer(low_bits(u64::from(served.amf_id.pointer), 6)),
                ie_extensions: None,
            }),
        ),
    ];
    if let Some(list) = &request.restrictions {
        // Before the GUAMI, the last one above.
        ies.insert(
            ies.len() - 1,
            entry(
                ngap_gen::ID_MOBILITY_RESTRICTION_LIST,
                &ignore,
                Ie::Id_MobilityRestrictionList(list.to_ngap()),
            ),
        );
    }
    let pdu = NGAP_PDU::InitiatingMessage(ngap_gen::InitiatingMessage {
        procedure_code: ngap_gen::ProcedureCode(ngap_gen::ID_HANDOVER_RESOURCE_ALLOCATION),
        criticality: reject,
        value: ngap_gen::InitiatingMessageValue::Id_HandoverResourceAllocation(HandoverRequest {
            protocol_i_es: HandoverRequestProtocolIEs(ies),
        }),
    });
    match nextgcore_ngap_gen::encode(&pdu) {
        Ok(bytes) => Some(bytes),
        Err(_) => {
            // The error's Debug form may name a failing value; the NH must not reach a log.
            log::error!(
                "Failed to encode the EPS→5GS HandoverRequest for amf_ue_ngap_id={}",
                request.amf_ue_ngap_id
            );
            None
        }
    }
}

/// What an Initial Context Setup Response or Failure decodes to (TS 38.413
/// §10.3.4.2 / §10.3.5 for a RESPONSE message; every IE in both carries
/// criticality ignore).
#[derive(Debug, Clone, PartialEq)]
pub enum InitialContextSetupOutcomeDecode {
    /// Decoded. The IDs are `None` when the gNB left them out: they are
    /// criticality ignore, so their absence does not fail the message (§10.3.5),
    /// and the handler decides what it can do without them.
    Decoded {
        /// The AMF UE NGAP ID the gNB names.
        amf_ue_ngap_id: Option<u64>,
        /// The RAN UE NGAP ID the gNB names.
        ran_ue_ngap_id: Option<u32>,
        /// The Failure's Cause as `(group, value)`; `None` for a Response, or a
        /// Failure that left it out.
        cause: Option<(u8, i64)>,
        /// The Error Indication reporting not-comprehended IEs marked "ignore IE
        /// and notify sender", if any (§10.3.4.2).
        error_indication: Option<CriticalityErrorIndication>,
        /// The Response's PDU Session Resource Setup List: each session's ID and
        /// its PDUSessionResourceSetupResponseTransfer, which the SMF needs to
        /// point the downlink at the gNB (#540). Empty for a Failure.
        setup_sessions: Vec<(u8, Vec<u8>)>,
        /// The Response's PDU Session Resource Failed to Setup List: each session's ID
        /// and its PDUSessionResourceSetupUnsuccessfulTransfer (#778 follow-up). Empty for
        /// a Failure.
        failed_sessions: Vec<(u8, Vec<u8>)>,
    },
    /// A not-comprehended IE was marked "reject": the procedure is
    /// "unsuccessfully terminated" and handled locally (§10.3.4.2), with no
    /// message to the gNB. The IEs are for the log.
    Failed(Vec<IeDiagnostic>),
    /// Not decodable, or not the expected message.
    Undecodable,
}

/// Decode an Initial Context Setup Response (gNB -> AMF, TS 38.413 §9.2.2.2)
/// with the GENERATED codec (#417 stage 7), applying §10.3.4.2 for a response.
///
/// The hand-written parser this replaced refused the message on a missing ID
/// and on a not-comprehended IE marked reject, and accepted one marked "ignore
/// IE and notify sender" without reporting it. Every message it accepted
/// decodes to the same IDs:
/// `initial_context_setup_response_decodes_the_derived_octets`.
pub fn decode_initial_context_setup_response_asn1(data: &[u8]) -> InitialContextSetupOutcomeDecode {
    use ngap_gen::{
        InitialContextSetupResponseProtocolIEs_EntryValue as Ie, SuccessfulOutcomeValue,
    };
    use InitialContextSetupOutcomeDecode::{Decoded, Failed, Undecodable};

    let (pdu, unknown) = match nextgcore_ngap_gen::decode_with_unknown_ies(data) {
        Ok(decoded) => decoded,
        Err(e) => {
            log::warn!("Failed to decode Initial Context Setup Response: {e:?}");
            return Undecodable;
        }
    };
    let ngap_gen::NGAP_PDU::SuccessfulOutcome(ngap_gen::SuccessfulOutcome {
        criticality,
        value: SuccessfulOutcomeValue::Id_InitialContextSetup(response),
        ..
    }) = pdu
    else {
        log::warn!("Expected InitialContextSetupResponse");
        return Undecodable;
    };
    let Some((reject, notify)) = classify_unknown_ies(&unknown, "Initial Context Setup Response")
    else {
        return Undecodable;
    };
    if !reject.is_empty() {
        return Failed(reject);
    }

    let mut amf_ue_ngap_id = None;
    let mut ran_ue_ngap_id = None;
    let mut setup_sessions = Vec::new();
    let mut failed_sessions = Vec::new();
    for entry in response.protocol_i_es.0 {
        match entry.value {
            Ie::Id_AMF_UE_NGAP_ID(v) => amf_ue_ngap_id = Some(v.0),
            Ie::Id_RAN_UE_NGAP_ID(v) => ran_ue_ngap_id = Some(v.0),
            // Comprehended, and not used: the AMF's request carries no PDU
            // Session Resource Setup List, so these lists answer nothing.
            Ie::Id_PDUSessionResourceSetupListCxtRes(list) => {
                setup_sessions = list
                    .0
                    .into_iter()
                    .map(|item| {
                        (
                            item.pdu_session_id.0,
                            item.pdu_session_resource_setup_response_transfer.0,
                        )
                    })
                    .collect();
            }
            Ie::Id_PDUSessionResourceFailedToSetupListCxtRes(list) => {
                failed_sessions = list
                    .0
                    .into_iter()
                    .map(|item| {
                        (
                            item.pdu_session_id.0,
                            item.pdu_session_resource_setup_unsuccessful_transfer.0,
                        )
                    })
                    .collect();
            }
            Ie::Id_CriticalityDiagnostics(_) => {}
        }
    }
    Decoded {
        amf_ue_ngap_id,
        ran_ue_ngap_id,
        cause: None,
        setup_sessions,
        failed_sessions,
        error_indication: ics_error_indication(
            amf_ue_ngap_id,
            ran_ue_ngap_id,
            ngap_gen::TriggeringMessage::SUCCESSFUL_OUTCOME,
            criticality.0,
            notify,
        ),
    }
}

/// Decode an Initial Context Setup Failure (gNB -> AMF, TS 38.413 §9.2.2.3)
/// with the GENERATED codec (#417 stage 7), applying §10.3.4.2 for a response
/// (an unsuccessful outcome is a response message too).
///
/// As for the Response: the hand-written parser refused a missing ID or a
/// not-comprehended IE marked reject, accepted a notify one without reporting
/// it, and every message it accepted decodes to the same IDs and Cause:
/// `initial_context_setup_failure_decodes_the_derived_octets`.
pub fn decode_initial_context_setup_failure_asn1(data: &[u8]) -> InitialContextSetupOutcomeDecode {
    use ngap_gen::{
        InitialContextSetupFailureProtocolIEs_EntryValue as Ie, UnsuccessfulOutcomeValue,
    };
    use InitialContextSetupOutcomeDecode::{Decoded, Failed, Undecodable};

    let (pdu, unknown) = match nextgcore_ngap_gen::decode_with_unknown_ies(data) {
        Ok(decoded) => decoded,
        Err(e) => {
            log::warn!("Failed to decode Initial Context Setup Failure: {e:?}");
            return Undecodable;
        }
    };
    let ngap_gen::NGAP_PDU::UnsuccessfulOutcome(ngap_gen::UnsuccessfulOutcome {
        criticality,
        value: UnsuccessfulOutcomeValue::Id_InitialContextSetup(failure),
        ..
    }) = pdu
    else {
        log::warn!("Expected InitialContextSetupFailure");
        return Undecodable;
    };
    let Some((reject, notify)) = classify_unknown_ies(&unknown, "Initial Context Setup Failure")
    else {
        return Undecodable;
    };
    if !reject.is_empty() {
        return Failed(reject);
    }

    let mut amf_ue_ngap_id = None;
    let mut ran_ue_ngap_id = None;
    let mut cause = None;
    for entry in failure.protocol_i_es.0 {
        match entry.value {
            Ie::Id_AMF_UE_NGAP_ID(v) => amf_ue_ngap_id = Some(v.0),
            Ie::Id_RAN_UE_NGAP_ID(v) => ran_ue_ngap_id = Some(v.0),
            Ie::Id_Cause(c) => cause = cause_pair(&c),
            // Comprehended, and not used (no PDU Session Resource Setup List
            // was requested).
            Ie::Id_PDUSessionResourceFailedToSetupListCxtFail(_)
            | Ie::Id_CriticalityDiagnostics(_) => {}
        }
    }
    Decoded {
        amf_ue_ngap_id,
        ran_ue_ngap_id,
        cause,
        setup_sessions: Vec::new(),
        failed_sessions: Vec::new(),
        error_indication: ics_error_indication(
            amf_ue_ngap_id,
            ran_ue_ngap_id,
            ngap_gen::TriggeringMessage::UNSUCCESSFUL_OUTCOME,
            criticality.0,
            notify,
        ),
    }
}

/// The Error Indication reporting an Initial Context Setup response's "ignore
/// IE and notify sender" IEs (§10.3.4.2), or `None` when there are none.
fn ics_error_indication(
    amf_ue_ngap_id: Option<u64>,
    ran_ue_ngap_id: Option<u32>,
    triggering_message: u8,
    procedure_criticality: u8,
    notify: Vec<IeDiagnostic>,
) -> Option<CriticalityErrorIndication> {
    if notify.is_empty() {
        return None;
    }
    Some(CriticalityErrorIndication {
        amf_ue_ngap_id,
        ran_ue_ngap_id,
        cause_protocol: ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_IGNORE_AND_NOTIFY,
        procedure: ReportedProcedure {
            procedure_code: ngap_gen::ID_INITIAL_CONTEXT_SETUP,
            triggering_message,
            procedure_criticality,
        },
        diagnostics: notify,
    })
}

/// The `PDUSessionResourceReleaseCommandTransfer` (TS 38.413 §9.3.4.12) the
/// AMF sends for every session it releases: just the Cause, as the contents of
/// the item's `OCTET STRING (CONTAINING ...)`.
///
/// #417 stage 5: encoded by the generated codec through
/// [`nextgcore_ngap_gen::encode_contained`], the helper the Setup and Modify
/// transfers will go through as well.
fn release_command_transfer(cause: Cause) -> Option<Vec<u8>> {
    let transfer = ngap_gen::PDUSessionResourceReleaseCommandTransfer {
        cause: generated_cause(cause),
        ie_extensions: None,
    };
    match nextgcore_ngap_gen::encode_contained(&transfer) {
        Ok(bytes) => Some(bytes),
        Err(e) => {
            log::error!("Failed to encode PDUSessionResourceReleaseCommandTransfer: {e:?}");
            None
        }
    }
}

/// Build a PDU Session Resource Release Command with proper ASN.1 APER encoding
///
/// Sent by AMF to gNB to release PDU session resources.
///
/// #417 stage 5: encoded by the generated codec, every session's transfer
/// carrying Cause nas/normal-release as before. The bytes are unchanged --
/// `pdu_session_resource_release_command_is_the_derived_octets` pins
/// that -- and an empty or over-long session list (SIZE(1..256)) is refused,
/// as the hand-written encoder refused it.
pub fn build_pdu_session_resource_release_command_asn1(
    amf_ue_ngap_id: u64,
    ran_ue_ngap_id: u32,
    pdu_session_ids: &[u8],
) -> Option<Vec<u8>> {
    use ngap_gen::{
        PDUSessionResourceReleaseCommand, PDUSessionResourceReleaseCommandProtocolIEs,
        PDUSessionResourceReleaseCommandProtocolIEs_Entry as Entry,
        PDUSessionResourceReleaseCommandProtocolIEs_EntryValue as Ie,
        PDUSessionResourceToReleaseItemRelCmd,
        PDUSessionResourceToReleaseItemRelCmdPDUSessionResourceReleaseCommandTransfer as Transfer,
        ProtocolIE_ID, NGAP_PDU,
    };

    let transfer = release_command_transfer(Cause::Nas(CauseNas::NormalRelease))?;
    let items = pdu_session_ids
        .iter()
        .map(|&psi| PDUSessionResourceToReleaseItemRelCmd {
            pdu_session_id: ngap_gen::PDUSessionID(psi),
            pdu_session_resource_release_command_transfer: Transfer(transfer.clone()),
            ie_extensions: None,
        })
        .collect();

    let reject = ngap_gen::Criticality(ngap_gen::Criticality::REJECT);
    // IE order and criticalities as TS 38.413 §9.2.1.3 lists them; the AMF
    // sends neither the RAN Paging Priority nor a NAS-PDU here.
    let ies = vec![
        Entry {
            id: ProtocolIE_ID(ngap_gen::ID_AMF_UE_NGAP_ID),
            criticality: reject.clone(),
            value: Ie::Id_AMF_UE_NGAP_ID(ngap_gen::AMF_UE_NGAP_ID(amf_ue_ngap_id)),
        },
        Entry {
            id: ProtocolIE_ID(ngap_gen::ID_RAN_UE_NGAP_ID),
            criticality: reject.clone(),
            value: Ie::Id_RAN_UE_NGAP_ID(ngap_gen::RAN_UE_NGAP_ID(ran_ue_ngap_id)),
        },
        Entry {
            id: ProtocolIE_ID(ngap_gen::ID_PDU_SESSION_RESOURCE_TO_RELEASE_LIST_REL_CMD),
            criticality: reject.clone(),
            value: Ie::Id_PDUSessionResourceToReleaseListRelCmd(
                ngap_gen::PDUSessionResourceToReleaseListRelCmd(items),
            ),
        },
    ];
    let pdu = NGAP_PDU::InitiatingMessage(ngap_gen::InitiatingMessage {
        procedure_code: ngap_gen::ProcedureCode(ngap_gen::ID_PDU_SESSION_RESOURCE_RELEASE),
        criticality: reject,
        value: ngap_gen::InitiatingMessageValue::Id_PDUSessionResourceRelease(
            PDUSessionResourceReleaseCommand {
                protocol_i_es: PDUSessionResourceReleaseCommandProtocolIEs(ies),
            },
        ),
    });

    match nextgcore_ngap_gen::encode(&pdu) {
        Ok(bytes) => {
            log::debug!(
                "Built PDU Session Resource Release Command: {} bytes, amf_ue_ngap_id={}, psi_count={}",
                bytes.len(), amf_ue_ngap_id, pdu_session_ids.len()
            );
            Some(bytes)
        }
        Err(e) => {
            log::error!("Failed to encode PDU Session Resource Release Command: {e:?}");
            None
        }
    }
}

/// A PDU SESSION RESOURCE RELEASE COMMAND for one session that relays the SMF's
/// N2 SM information and, when given, a NAS-PDU (#1637, TS 38.413 §9.2.1.3): the
/// PDU Session Resource Release Command Transfer is the SMF's `PDU_RES_REL_CMD`
/// octets as received (TS 23.502 §4.3.4.2 step 3a: the AMF is transparent to N2
/// SM information), and the NAS-PDU (criticality ignore) carries the PDU SESSION
/// RELEASE COMMAND to the UE. `None` for an empty transfer or a failed encode.
pub fn build_pdu_session_resource_release_command_relayed(
    amf_ue_ngap_id: u64,
    ran_ue_ngap_id: u32,
    pdu_session_id: u8,
    transfer: &[u8],
    nas_pdu: Option<&[u8]>,
) -> Option<Vec<u8>> {
    use ngap_gen::{
        PDUSessionResourceReleaseCommand, PDUSessionResourceReleaseCommandProtocolIEs,
        PDUSessionResourceReleaseCommandProtocolIEs_Entry as Entry,
        PDUSessionResourceReleaseCommandProtocolIEs_EntryValue as Ie,
        PDUSessionResourceToReleaseItemRelCmd,
        PDUSessionResourceToReleaseItemRelCmdPDUSessionResourceReleaseCommandTransfer as Transfer,
        ProtocolIE_ID, NGAP_PDU,
    };
    if transfer.is_empty() {
        return None;
    }
    let reject = ngap_gen::Criticality(ngap_gen::Criticality::REJECT);
    let ignore = ngap_gen::Criticality(ngap_gen::Criticality::IGNORE);
    // IE order and criticalities as TS 38.413 §9.2.1.3 lists them.
    let mut ies = vec![
        Entry {
            id: ProtocolIE_ID(ngap_gen::ID_AMF_UE_NGAP_ID),
            criticality: reject.clone(),
            value: Ie::Id_AMF_UE_NGAP_ID(ngap_gen::AMF_UE_NGAP_ID(amf_ue_ngap_id)),
        },
        Entry {
            id: ProtocolIE_ID(ngap_gen::ID_RAN_UE_NGAP_ID),
            criticality: reject.clone(),
            value: Ie::Id_RAN_UE_NGAP_ID(ngap_gen::RAN_UE_NGAP_ID(ran_ue_ngap_id)),
        },
    ];
    if let Some(nas_pdu) = nas_pdu {
        ies.push(Entry {
            id: ProtocolIE_ID(ngap_gen::ID_NAS_PDU),
            criticality: ignore,
            value: Ie::Id_NAS_PDU(ngap_gen::NAS_PDU(nas_pdu.to_vec())),
        });
    }
    ies.push(Entry {
        id: ProtocolIE_ID(ngap_gen::ID_PDU_SESSION_RESOURCE_TO_RELEASE_LIST_REL_CMD),
        criticality: reject.clone(),
        value: Ie::Id_PDUSessionResourceToReleaseListRelCmd(
            ngap_gen::PDUSessionResourceToReleaseListRelCmd(vec![
                PDUSessionResourceToReleaseItemRelCmd {
                    pdu_session_id: ngap_gen::PDUSessionID(pdu_session_id),
                    pdu_session_resource_release_command_transfer: Transfer(transfer.to_vec()),
                    ie_extensions: None,
                },
            ]),
        ),
    });
    let pdu = NGAP_PDU::InitiatingMessage(ngap_gen::InitiatingMessage {
        procedure_code: ngap_gen::ProcedureCode(ngap_gen::ID_PDU_SESSION_RESOURCE_RELEASE),
        criticality: reject,
        value: ngap_gen::InitiatingMessageValue::Id_PDUSessionResourceRelease(
            PDUSessionResourceReleaseCommand {
                protocol_i_es: PDUSessionResourceReleaseCommandProtocolIEs(ies),
            },
        ),
    });
    match nextgcore_ngap_gen::encode(&pdu) {
        Ok(bytes) => Some(bytes),
        Err(e) => {
            log::error!("Failed to encode PDU Session Resource Release Command: {e:?}");
            None
        }
    }
}

/// One session a PDU Session Resource Release Response reports released.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleasedPduSession {
    /// The PDU Session ID.
    pub pdu_session_id: u8,
    /// The `PDUSessionResourceReleaseResponseTransfer` octets, exactly as
    /// received: the AMF relays N2 SM information to the SMF opaquely
    /// (TS 23.502) and never re-encodes it.
    pub transfer: Vec<u8>,
}

/// How a received PDU Session Resource Release Response is to be handled.
#[derive(Debug)]
pub enum PduSessionResourceReleaseResponseDecode {
    /// Decoded. Every IE of the response is mandatory or optional with
    /// criticality ignore (§9.2.1.4), so a missing one is ignored (§10.3.5)
    /// and comes back `None` / empty. When `error_indication` is set, the
    /// response carried not-comprehended IEs marked "ignore IE and notify
    /// sender", which §10.3.4.2 reports in an Error Indication.
    Released {
        /// The AMF UE NGAP ID the gNB names.
        amf_ue_ngap_id: Option<u64>,
        /// The RAN UE NGAP ID the gNB names.
        ran_ue_ngap_id: Option<u32>,
        /// The sessions released, in the order received.
        released: Vec<ReleasedPduSession>,
        /// The Error Indication to send, if any.
        error_indication: Option<CriticalityErrorIndication>,
    },
    /// The response carried a not-comprehended IE marked "reject": the
    /// procedure is "unsuccessfully terminated" and handled locally
    /// (§10.3.4.2), with no message to the gNB. The IEs are for the log.
    Failed(Vec<IeDiagnostic>),
    /// Not decodable.
    Undecodable,
}

/// Decode a PDU Session Resource Release Response (gNB -> AMF, TS 38.413
/// §9.2.1.4) with the GENERATED codec (#417 stage 5), applying the §10.3.4.2
/// and §10.3.5 rules for a RESPONSE message.
///
/// The hand-written parser this replaced refused the message on a missing ID
/// and on any not-comprehended IE marked reject, and ignored one marked notify
/// without reporting it. Every response it accepted decodes to the same UE and
/// the same sessions and transfers:
/// `pdu_session_resource_release_response_decodes_the_derived_octets`.
///
/// A released item's `iE-Extensions` entries are not-comprehended IEs like any
/// other: the item's extension object set is empty in Rel-17, so every entry
/// is unknown, and since nextgsim #218 the codec skips it as an open type and
/// reports it with its criticality -- ignore drops it, notify reports it,
/// reject fails the procedure. (Before #218 such an entry decoded as zero bits
/// and the rest of the list was misread; the hand-written parser never read
/// the presence bit and misread it too.)
pub fn decode_pdu_session_resource_release_response_asn1(
    data: &[u8],
) -> PduSessionResourceReleaseResponseDecode {
    use ngap_gen::{
        PDUSessionResourceReleaseResponseProtocolIEs_EntryValue as Ie, SuccessfulOutcomeValue,
    };
    use PduSessionResourceReleaseResponseDecode::{Failed, Released, Undecodable};

    let (pdu, unknown) = match nextgcore_ngap_gen::decode_with_unknown_ies(data) {
        Ok(decoded) => decoded,
        Err(e) => {
            log::warn!("Failed to decode PDU Session Resource Release Response: {e:?}");
            return Undecodable;
        }
    };
    let ngap_gen::NGAP_PDU::SuccessfulOutcome(ngap_gen::SuccessfulOutcome {
        criticality,
        value: SuccessfulOutcomeValue::Id_PDUSessionResourceRelease(response),
        ..
    }) = pdu
    else {
        log::warn!("Expected PduSessionResourceReleaseResponse");
        return Undecodable;
    };
    let Some((reject, notify)) =
        classify_unknown_ies(&unknown, "PDU Session Resource Release Response")
    else {
        return Undecodable;
    };
    if !reject.is_empty() {
        return Failed(reject);
    }

    let mut amf_ue_ngap_id = None;
    let mut ran_ue_ngap_id = None;
    let mut released = Vec::new();
    for entry in response.protocol_i_es.0 {
        match entry.value {
            Ie::Id_AMF_UE_NGAP_ID(v) => amf_ue_ngap_id = Some(v.0),
            Ie::Id_RAN_UE_NGAP_ID(v) => ran_ue_ngap_id = Some(v.0),
            Ie::Id_PDUSessionResourceReleasedListRelRes(list) => {
                for item in list.0 {
                    released.push(ReleasedPduSession {
                        pdu_session_id: item.pdu_session_id.0,
                        transfer: item.pdu_session_resource_release_response_transfer.0,
                    });
                }
            }
            // Comprehended, and not used by the AMF.
            Ie::Id_UserLocationInformation(_) | Ie::Id_CriticalityDiagnostics(_) => {}
        }
    }
    let error_indication = if notify.is_empty() {
        None
    } else {
        Some(CriticalityErrorIndication {
            amf_ue_ngap_id,
            ran_ue_ngap_id,
            cause_protocol: ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_IGNORE_AND_NOTIFY,
            procedure: ReportedProcedure {
                procedure_code: ngap_gen::ID_PDU_SESSION_RESOURCE_RELEASE,
                triggering_message: ngap_gen::TriggeringMessage::SUCCESSFUL_OUTCOME,
                procedure_criticality: criticality.0,
            },
            diagnostics: notify,
        })
    };
    Released {
        amf_ue_ngap_id,
        ran_ue_ngap_id,
        released,
        error_indication,
    }
}

/// One session a PDU Session Resource Setup Response reports set up, or
/// failed to set up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupResponsePduSession {
    /// The PDU Session ID.
    pub pdu_session_id: u8,
    /// The `PDUSessionResourceSetupResponseTransfer` (set up) or
    /// `PDUSessionResourceSetupUnsuccessfulTransfer` (failed) octets, exactly as
    /// received: the AMF relays N2 SM information to the SMF opaquely
    /// (TS 23.502) and never re-encodes it.
    pub transfer: Vec<u8>,
}

/// How a received PDU Session Resource Setup Response is to be handled.
#[derive(Debug)]
pub enum PduSessionResourceSetupResponseDecode {
    /// Decoded. Every IE of the response has criticality ignore (§9.2.1.2), so
    /// a missing one is ignored (§10.3.5) and comes back `None` / empty. When
    /// `error_indication` is set, the response carried not-comprehended IEs
    /// marked "ignore IE and notify sender", which §10.3.4.2 reports in an
    /// Error Indication.
    Decoded {
        /// The AMF UE NGAP ID the gNB names.
        amf_ue_ngap_id: Option<u64>,
        /// The RAN UE NGAP ID the gNB names.
        ran_ue_ngap_id: Option<u32>,
        /// The sessions set up, in the order received.
        setup: Vec<SetupResponsePduSession>,
        /// The sessions that failed to set up, in the order received.
        failed: Vec<SetupResponsePduSession>,
        /// The Error Indication to send, if any.
        error_indication: Option<CriticalityErrorIndication>,
    },
    /// The response carried a not-comprehended IE marked "reject": the
    /// procedure is "unsuccessfully terminated" and handled locally
    /// (§10.3.4.2), with no message to the gNB. The IEs are for the log.
    Failed(Vec<IeDiagnostic>),
    /// Not decodable.
    Undecodable,
}

/// Decode a PDU Session Resource Setup Response (gNB -> AMF, TS 38.413
/// §9.2.1.2) with the GENERATED codec (#417 stage 6), applying the §10.3.4.2
/// and §10.3.5 rules for a RESPONSE message.
///
/// The hand-written parser this replaced refused the message on a missing ID
/// and on any not-comprehended IE marked reject, and ignored one marked notify
/// without reporting it. Every response it accepted decodes to the same UE and
/// the same sessions and transfers, in both lists:
/// `pdu_session_resource_setup_response_decodes_the_derived_octets`.
///
/// An item's `iE-Extensions` entries are handled as a released item's are
/// (stage 5): both extension object sets are empty in Rel-17, so every entry
/// is a not-comprehended IE, skipped and classified by its criticality since
/// nextgsim #218.
pub fn decode_pdu_session_resource_setup_response_asn1(
    data: &[u8],
) -> PduSessionResourceSetupResponseDecode {
    use ngap_gen::{
        PDUSessionResourceSetupResponseProtocolIEs_EntryValue as Ie, SuccessfulOutcomeValue,
    };
    use PduSessionResourceSetupResponseDecode::{Decoded, Failed, Undecodable};

    let (pdu, unknown) = match nextgcore_ngap_gen::decode_with_unknown_ies(data) {
        Ok(decoded) => decoded,
        Err(e) => {
            log::warn!("Failed to decode PDU Session Resource Setup Response: {e:?}");
            return Undecodable;
        }
    };
    let ngap_gen::NGAP_PDU::SuccessfulOutcome(ngap_gen::SuccessfulOutcome {
        criticality,
        value: SuccessfulOutcomeValue::Id_PDUSessionResourceSetup(response),
        ..
    }) = pdu
    else {
        log::warn!("Expected PduSessionResourceSetupResponse");
        return Undecodable;
    };
    let Some((reject, notify)) =
        classify_unknown_ies(&unknown, "PDU Session Resource Setup Response")
    else {
        return Undecodable;
    };
    if !reject.is_empty() {
        return Failed(reject);
    }

    let mut amf_ue_ngap_id = None;
    let mut ran_ue_ngap_id = None;
    let mut setup = Vec::new();
    let mut failed = Vec::new();
    for entry in response.protocol_i_es.0 {
        match entry.value {
            Ie::Id_AMF_UE_NGAP_ID(v) => amf_ue_ngap_id = Some(v.0),
            Ie::Id_RAN_UE_NGAP_ID(v) => ran_ue_ngap_id = Some(v.0),
            Ie::Id_PDUSessionResourceSetupListSURes(list) => {
                for item in list.0 {
                    setup.push(SetupResponsePduSession {
                        pdu_session_id: item.pdu_session_id.0,
                        transfer: item.pdu_session_resource_setup_response_transfer.0,
                    });
                }
            }
            Ie::Id_PDUSessionResourceFailedToSetupListSURes(list) => {
                for item in list.0 {
                    failed.push(SetupResponsePduSession {
                        pdu_session_id: item.pdu_session_id.0,
                        transfer: item.pdu_session_resource_setup_unsuccessful_transfer.0,
                    });
                }
            }
            // Comprehended, and not used by the AMF.
            Ie::Id_UserLocationInformation(_) | Ie::Id_CriticalityDiagnostics(_) => {}
        }
    }
    let error_indication = if notify.is_empty() {
        None
    } else {
        Some(CriticalityErrorIndication {
            amf_ue_ngap_id,
            ran_ue_ngap_id,
            cause_protocol: ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_IGNORE_AND_NOTIFY,
            procedure: ReportedProcedure {
                procedure_code: ngap_gen::ID_PDU_SESSION_RESOURCE_SETUP,
                triggering_message: ngap_gen::TriggeringMessage::SUCCESSFUL_OUTCOME,
                procedure_criticality: criticality.0,
            },
            diagnostics: notify,
        })
    };
    Decoded {
        amf_ue_ngap_id,
        ran_ue_ngap_id,
        setup,
        failed,
        error_indication,
    }
}

/// Build a PDU Session Resource Modify Request (AMF -> gNB, TS 38.413
/// §9.2.1.5) with the GENERATED codec (#417).
///
/// Sent to modify PDU session resources (e.g. a QoS change the SMF decided).
/// IE order and criticalities are the PDUSessionResourceModifyRequestIEs object
/// set's; the AMF sends no RAN Paging Priority. The bytes are the ones derived
/// by hand from X.691: `pdu_session_resource_modify_request_is_the_derived_octets`.
pub fn build_pdu_session_resource_modify_request_asn1(
    amf_ue_ngap_id: u64,
    ran_ue_ngap_id: u32,
    pdu_session_id: u8,
    nas_pdu: Option<&[u8]>,
    n2_sm_transfer: &[u8],
) -> Option<Vec<u8>> {
    use ngap_gen::{
        PDUSessionResourceModifyItemModReq,
        PDUSessionResourceModifyItemModReqPDUSessionResourceModifyRequestTransfer as Transfer,
        PDUSessionResourceModifyRequest, PDUSessionResourceModifyRequestProtocolIEs,
        PDUSessionResourceModifyRequestProtocolIEs_Entry as Entry,
        PDUSessionResourceModifyRequestProtocolIEs_EntryValue as Ie, ProtocolIE_ID, NGAP_PDU,
    };

    let reject = ngap_gen::Criticality(ngap_gen::Criticality::REJECT);
    let item = PDUSessionResourceModifyItemModReq {
        pdu_session_id: ngap_gen::PDUSessionID(pdu_session_id),
        nas_pdu: nas_pdu.map(|p| ngap_gen::NAS_PDU(p.to_vec())),
        pdu_session_resource_modify_request_transfer: Transfer(n2_sm_transfer.to_vec()),
        ie_extensions: None,
    };
    let ies = vec![
        Entry {
            id: ProtocolIE_ID(ngap_gen::ID_AMF_UE_NGAP_ID),
            criticality: reject.clone(),
            value: Ie::Id_AMF_UE_NGAP_ID(ngap_gen::AMF_UE_NGAP_ID(amf_ue_ngap_id)),
        },
        Entry {
            id: ProtocolIE_ID(ngap_gen::ID_RAN_UE_NGAP_ID),
            criticality: reject.clone(),
            value: Ie::Id_RAN_UE_NGAP_ID(ngap_gen::RAN_UE_NGAP_ID(ran_ue_ngap_id)),
        },
        Entry {
            id: ProtocolIE_ID(ngap_gen::ID_PDU_SESSION_RESOURCE_MODIFY_LIST_MOD_REQ),
            criticality: reject.clone(),
            value: Ie::Id_PDUSessionResourceModifyListModReq(
                ngap_gen::PDUSessionResourceModifyListModReq(vec![item]),
            ),
        },
    ];
    let pdu = NGAP_PDU::InitiatingMessage(ngap_gen::InitiatingMessage {
        procedure_code: ngap_gen::ProcedureCode(ngap_gen::ID_PDU_SESSION_RESOURCE_MODIFY),
        criticality: reject,
        value: ngap_gen::InitiatingMessageValue::Id_PDUSessionResourceModify(
            PDUSessionResourceModifyRequest {
                protocol_i_es: PDUSessionResourceModifyRequestProtocolIEs(ies),
            },
        ),
    });
    match nextgcore_ngap_gen::encode(&pdu) {
        Ok(bytes) => {
            log::debug!(
                "Built PDU Session Resource Modify Request: {} bytes, amf_ue_ngap_id={}, psi={}",
                bytes.len(),
                amf_ue_ngap_id,
                pdu_session_id
            );
            Some(bytes)
        }
        Err(e) => {
            log::error!("Failed to encode PDU Session Resource Modify Request: {e:?}");
            None
        }
    }
}

/// One PDU session of a Modify-family message, with its N2 SM transfer octets
/// exactly as received or as the SMF built them: the AMF relays N2 SM
/// information opaquely (TS 23.502) and never re-encodes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModifyPduSession {
    /// The PDU Session ID.
    pub pdu_session_id: u8,
    /// The transfer octets.
    pub transfer: Vec<u8>,
}

/// How a received PDU Session Resource Modify Response is to be handled.
#[derive(Debug)]
pub enum PduSessionResourceModifyResponseDecode {
    /// Decoded. Every IE of the response has criticality ignore (§9.2.1.6), so
    /// a missing one is ignored (§10.3.5). When `error_indication` is set, the
    /// response carried not-comprehended IEs marked "ignore IE and notify
    /// sender", reported in an Error Indication (§10.3.4.2).
    Decoded {
        /// The AMF UE NGAP ID the gNB names.
        amf_ue_ngap_id: Option<u64>,
        /// The RAN UE NGAP ID the gNB names.
        ran_ue_ngap_id: Option<u32>,
        /// Modified sessions with their PDUSessionResourceModifyResponseTransfer.
        modified: Vec<ModifyPduSession>,
        /// Sessions that failed to modify, with their
        /// PDUSessionResourceModifyUnsuccessfulTransfer.
        failed: Vec<ModifyPduSession>,
        /// The Error Indication to send, if any.
        error_indication: Option<CriticalityErrorIndication>,
    },
    /// A not-comprehended IE marked "reject": the procedure is unsuccessfully
    /// terminated and handled locally (§10.3.4.2), with no message to the gNB.
    Failed(Vec<IeDiagnostic>),
    /// Not decodable.
    Undecodable,
}

/// Decode a PDU Session Resource Modify Response (gNB -> AMF, TS 38.413
/// §9.2.1.6) with the GENERATED codec (#417), applying the §10.3.4.2 and
/// §10.3.5 rules for a RESPONSE message.
///
/// Every hand-derived response decodes to the UE and sessions it carries:
/// `pdu_session_resource_modify_response_decode_reads_the_derived_octets`.
pub fn decode_pdu_session_resource_modify_response_asn1(
    data: &[u8],
) -> PduSessionResourceModifyResponseDecode {
    use ngap_gen::{
        PDUSessionResourceModifyResponseProtocolIEs_EntryValue as Ie, SuccessfulOutcomeValue,
    };
    use PduSessionResourceModifyResponseDecode::{Decoded, Failed, Undecodable};

    let (pdu, unknown) = match nextgcore_ngap_gen::decode_with_unknown_ies(data) {
        Ok(decoded) => decoded,
        Err(e) => {
            log::warn!("Failed to decode PDU Session Resource Modify Response: {e:?}");
            return Undecodable;
        }
    };
    let ngap_gen::NGAP_PDU::SuccessfulOutcome(ngap_gen::SuccessfulOutcome {
        criticality,
        value: SuccessfulOutcomeValue::Id_PDUSessionResourceModify(response),
        ..
    }) = pdu
    else {
        log::warn!("Expected PduSessionResourceModifyResponse");
        return Undecodable;
    };
    let Some((reject, notify)) =
        classify_unknown_ies(&unknown, "PDU Session Resource Modify Response")
    else {
        return Undecodable;
    };
    if !reject.is_empty() {
        return Failed(reject);
    }

    let mut amf_ue_ngap_id = None;
    let mut ran_ue_ngap_id = None;
    let mut modified = Vec::new();
    let mut failed = Vec::new();
    for entry in response.protocol_i_es.0 {
        match entry.value {
            Ie::Id_AMF_UE_NGAP_ID(v) => amf_ue_ngap_id = Some(v.0),
            Ie::Id_RAN_UE_NGAP_ID(v) => ran_ue_ngap_id = Some(v.0),
            Ie::Id_PDUSessionResourceModifyListModRes(list) => {
                for item in list.0 {
                    modified.push(ModifyPduSession {
                        pdu_session_id: item.pdu_session_id.0,
                        transfer: item.pdu_session_resource_modify_response_transfer.0,
                    });
                }
            }
            Ie::Id_PDUSessionResourceFailedToModifyListModRes(list) => {
                for item in list.0 {
                    failed.push(ModifyPduSession {
                        pdu_session_id: item.pdu_session_id.0,
                        transfer: item.pdu_session_resource_modify_unsuccessful_transfer.0,
                    });
                }
            }
            // Comprehended, and not used by the AMF.
            Ie::Id_UserLocationInformation(_) | Ie::Id_CriticalityDiagnostics(_) => {}
        }
    }
    let error_indication = if notify.is_empty() {
        None
    } else {
        Some(CriticalityErrorIndication {
            amf_ue_ngap_id,
            ran_ue_ngap_id,
            cause_protocol: ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_IGNORE_AND_NOTIFY,
            procedure: ReportedProcedure {
                procedure_code: ngap_gen::ID_PDU_SESSION_RESOURCE_MODIFY,
                triggering_message: ngap_gen::TriggeringMessage::SUCCESSFUL_OUTCOME,
                procedure_criticality: criticality.0,
            },
            diagnostics: notify,
        })
    };
    Decoded {
        amf_ue_ngap_id,
        ran_ue_ngap_id,
        modified,
        failed,
        error_indication,
    }
}

/// How a received PDU Session Resource Modify Indication is to be handled.
/// The procedure is class 1 (§8.2.4): its response is the PDU Session Resource
/// Modify Confirm, and it has no unsuccessful outcome.
#[derive(Debug)]
pub enum PduSessionResourceModifyIndicationDecode {
    /// Decoded; relay each session to the SMF and answer with a Modify Confirm.
    /// `notify` lists not-comprehended "ignore IE and notify sender" IEs, which
    /// §10.3.4.2 reports in the Criticality Diagnostics of the response.
    Proceed {
        /// The AMF UE NGAP ID.
        amf_ue_ngap_id: u64,
        /// The RAN UE NGAP ID.
        ran_ue_ngap_id: u32,
        /// The sessions with their PDUSessionResourceModifyIndicationTransfer.
        sessions: Vec<ModifyPduSession>,
        /// IEs to report in the Confirm's Criticality Diagnostics.
        notify: Vec<IeDiagnostic>,
    },
    /// A not-comprehended IE marked "reject", or a missing mandatory IE whose
    /// criticality is reject: the procedure is not executed. With no
    /// unsuccessful outcome to carry it, §10.3.4.2 reports it in an Error
    /// Indication.
    Reject(CriticalityErrorIndication),
    /// Not decodable.
    Undecodable,
}

/// Decode a PDU Session Resource Modify Indication (gNB -> AMF, TS 38.413
/// §9.2.1.7) with the GENERATED codec (#417), applying §10.3.4.2 and §10.3.5.
///
/// Every hand-derived indication decodes to the UE and sessions it carries:
/// `pdu_session_resource_modify_indication_decode_reads_the_derived_octets`.
pub fn decode_pdu_session_resource_modify_indication_asn1(
    data: &[u8],
) -> PduSessionResourceModifyIndicationDecode {
    use ngap_gen::{
        InitiatingMessageValue, PDUSessionResourceModifyIndicationProtocolIEs_EntryValue as Ie,
    };
    use PduSessionResourceModifyIndicationDecode::{Proceed, Reject, Undecodable};

    let (pdu, unknown) = match nextgcore_ngap_gen::decode_with_unknown_ies(data) {
        Ok(decoded) => decoded,
        Err(e) => {
            log::warn!("Failed to decode PDU Session Resource Modify Indication: {e:?}");
            return Undecodable;
        }
    };
    let ngap_gen::NGAP_PDU::InitiatingMessage(ngap_gen::InitiatingMessage {
        criticality,
        value: InitiatingMessageValue::Id_PDUSessionResourceModifyIndication(msg),
        ..
    }) = pdu
    else {
        log::warn!("Expected PduSessionResourceModifyIndication");
        return Undecodable;
    };
    let Some((mut reject, notify)) =
        classify_unknown_ies(&unknown, "PDU Session Resource Modify Indication")
    else {
        return Undecodable;
    };

    let mut amf_ue_ngap_id = None;
    let mut ran_ue_ngap_id = None;
    let mut sessions = None;
    for entry in msg.protocol_i_es.0 {
        match entry.value {
            Ie::Id_AMF_UE_NGAP_ID(v) => amf_ue_ngap_id = Some(v.0),
            Ie::Id_RAN_UE_NGAP_ID(v) => ran_ue_ngap_id = Some(v.0),
            Ie::Id_PDUSessionResourceModifyListModInd(list) => {
                sessions = Some(
                    list.0
                        .into_iter()
                        .map(|item| ModifyPduSession {
                            pdu_session_id: item.pdu_session_id.0,
                            transfer: item.pdu_session_resource_modify_indication_transfer.0,
                        })
                        .collect::<Vec<_>>(),
                );
            }
            // Comprehended, and not used by the AMF.
            Ie::Id_UserLocationInformation(_) => {}
        }
    }
    // All three are mandatory with criticality reject (§9.2.1.7, §10.3.5).
    if amf_ue_ngap_id.is_none() {
        reject.push(missing_ie(ngap_gen::ID_AMF_UE_NGAP_ID));
    }
    if ran_ue_ngap_id.is_none() {
        reject.push(missing_ie(ngap_gen::ID_RAN_UE_NGAP_ID));
    }
    if sessions.is_none() {
        reject.push(missing_ie(
            ngap_gen::ID_PDU_SESSION_RESOURCE_MODIFY_LIST_MOD_IND,
        ));
    }
    let (Some(amf_ue_ngap_id), Some(ran_ue_ngap_id), Some(sessions), true) =
        (amf_ue_ngap_id, ran_ue_ngap_id, sessions, reject.is_empty())
    else {
        return Reject(CriticalityErrorIndication {
            amf_ue_ngap_id,
            ran_ue_ngap_id,
            cause_protocol: ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_REJECT,
            procedure: ReportedProcedure {
                procedure_code: ngap_gen::ID_PDU_SESSION_RESOURCE_MODIFY_INDICATION,
                triggering_message: ngap_gen::TriggeringMessage::INITIATING_MESSAGE,
                procedure_criticality: criticality.0,
            },
            diagnostics: reject,
        });
    };
    Proceed {
        amf_ue_ngap_id,
        ran_ue_ngap_id,
        sessions,
        notify,
    }
}

/// Build a PDU Session Resource Modify Confirm (AMF -> gNB, TS 38.413
/// §9.2.1.8) with the GENERATED codec: the response to a Modify Indication
/// (§8.2.4.2). `confirmed` carries the SMF's
/// PDUSessionResourceModifyConfirmTransfer per session, `failed` its
/// PDUSessionResourceModifyIndicationUnsuccessfulTransfer, and `notify` the
/// not-comprehended IEs §10.3.4.2 reports in the Criticality Diagnostics.
/// Every IE has criticality ignore (PDUSessionResourceModifyConfirmIEs); an
/// empty list is left out, as both lists are optional.
pub fn build_pdu_session_resource_modify_confirm_asn1(
    amf_ue_ngap_id: u64,
    ran_ue_ngap_id: u32,
    confirmed: &[ModifyPduSession],
    failed: &[ModifyPduSession],
    notify: &[IeDiagnostic],
) -> Option<Vec<u8>> {
    use ngap_gen::{
        PDUSessionResourceFailedToModifyItemModCfm,
        PDUSessionResourceFailedToModifyItemModCfmPDUSessionResourceModifyIndicationUnsuccessfulTransfer as FailedTransfer,
        PDUSessionResourceModifyConfirm, PDUSessionResourceModifyConfirmProtocolIEs,
        PDUSessionResourceModifyConfirmProtocolIEs_Entry as Entry,
        PDUSessionResourceModifyConfirmProtocolIEs_EntryValue as Ie,
        PDUSessionResourceModifyItemModCfm,
        PDUSessionResourceModifyItemModCfmPDUSessionResourceModifyConfirmTransfer as CfmTransfer,
        ProtocolIE_ID, NGAP_PDU,
    };

    let ignore = ngap_gen::Criticality(ngap_gen::Criticality::IGNORE);
    let mut ies = vec![
        Entry {
            id: ProtocolIE_ID(ngap_gen::ID_AMF_UE_NGAP_ID),
            criticality: ignore.clone(),
            value: Ie::Id_AMF_UE_NGAP_ID(ngap_gen::AMF_UE_NGAP_ID(amf_ue_ngap_id)),
        },
        Entry {
            id: ProtocolIE_ID(ngap_gen::ID_RAN_UE_NGAP_ID),
            criticality: ignore.clone(),
            value: Ie::Id_RAN_UE_NGAP_ID(ngap_gen::RAN_UE_NGAP_ID(ran_ue_ngap_id)),
        },
    ];
    if !confirmed.is_empty() {
        ies.push(Entry {
            id: ProtocolIE_ID(ngap_gen::ID_PDU_SESSION_RESOURCE_MODIFY_LIST_MOD_CFM),
            criticality: ignore.clone(),
            value: Ie::Id_PDUSessionResourceModifyListModCfm(
                ngap_gen::PDUSessionResourceModifyListModCfm(
                    confirmed
                        .iter()
                        .map(|s| PDUSessionResourceModifyItemModCfm {
                            pdu_session_id: ngap_gen::PDUSessionID(s.pdu_session_id),
                            pdu_session_resource_modify_confirm_transfer: CfmTransfer(
                                s.transfer.clone(),
                            ),
                            ie_extensions: None,
                        })
                        .collect(),
                ),
            ),
        });
    }
    if !failed.is_empty() {
        ies.push(Entry {
            id: ProtocolIE_ID(ngap_gen::ID_PDU_SESSION_RESOURCE_FAILED_TO_MODIFY_LIST_MOD_CFM),
            criticality: ignore.clone(),
            value: Ie::Id_PDUSessionResourceFailedToModifyListModCfm(
                ngap_gen::PDUSessionResourceFailedToModifyListModCfm(
                    failed
                        .iter()
                        .map(|s| PDUSessionResourceFailedToModifyItemModCfm {
                            pdu_session_id: ngap_gen::PDUSessionID(s.pdu_session_id),
                            pdu_session_resource_modify_indication_unsuccessful_transfer:
                                FailedTransfer(s.transfer.clone()),
                            ie_extensions: None,
                        })
                        .collect(),
                ),
            ),
        });
    }
    if !notify.is_empty() {
        ies.push(Entry {
            id: ProtocolIE_ID(ngap_gen::ID_CRITICALITY_DIAGNOSTICS),
            criticality: ignore,
            value: Ie::Id_CriticalityDiagnostics(generated_criticality_diagnostics(notify)),
        });
    }
    let pdu = NGAP_PDU::SuccessfulOutcome(ngap_gen::SuccessfulOutcome {
        procedure_code: ngap_gen::ProcedureCode(
            ngap_gen::ID_PDU_SESSION_RESOURCE_MODIFY_INDICATION,
        ),
        criticality: ngap_gen::Criticality(ngap_gen::Criticality::REJECT),
        value: ngap_gen::SuccessfulOutcomeValue::Id_PDUSessionResourceModifyIndication(
            PDUSessionResourceModifyConfirm {
                protocol_i_es: PDUSessionResourceModifyConfirmProtocolIEs(ies),
            },
        ),
    });
    match nextgcore_ngap_gen::encode(&pdu) {
        Ok(bytes) => Some(bytes),
        Err(e) => {
            log::error!("Failed to encode PDU Session Resource Modify Confirm: {e:?}");
            None
        }
    }
}

/// A PDUSessionResourceModifyIndicationUnsuccessfulTransfer (§9.3.4.21) with
/// `cause`, for a session the SMF could not answer: the gNB is told the
/// modification failed rather than left without a Confirm entry.
pub fn modify_indication_unsuccessful_transfer(cause: Cause) -> Option<Vec<u8>> {
    let transfer = ngap_gen::PDUSessionResourceModifyIndicationUnsuccessfulTransfer {
        cause: generated_cause(cause),
        ie_extensions: None,
    };
    match nextgcore_ngap_gen::encode_contained(&transfer) {
        Ok(bytes) => Some(bytes),
        Err(e) => {
            log::error!(
                "Failed to encode PDUSessionResourceModifyIndicationUnsuccessfulTransfer: {e:?}"
            );
            None
        }
    }
}

/// Parsed Uplink NAS Transport data
#[derive(Debug, Clone)]
pub struct UplinkNasTransportData {
    /// AMF UE NGAP ID
    pub amf_ue_ngap_id: u64,
    /// RAN UE NGAP ID
    pub ran_ue_ngap_id: u32,
    /// NAS PDU
    pub nas_pdu: Vec<u8>,
    /// User Location Information, MANDATORY on this message
    /// (TS 38.413 §9.2.5.3, `38413-j30.txt:14672-14673`: presence `M`).
    ///
    /// Kept rather than dropped because this is where the AMF learns that a UE
    /// which moved while in CM-IDLE is now somewhere else — TS 23.502 §4.2.3.2
    /// step 2 says the location *"relates to the cell in which the UE is
    /// camping"* (`23502-k20.txt:6155`), present tense. Before #406 this field
    /// did not exist, so `handle_service_request_nas`'s `LOCATION_REPORT`
    /// reported the TAI stored at registration, and #400's presence events
    /// declined to fire from that site at all for exactly that reason.
    ///
    /// Nothing extra is decoded off the wire for this: the NGAP parser already
    /// decodes the IE.
    ///
    /// `None` when the gNB omitted it -- it is mandatory with criticality
    /// ignore (TS 38.413 §9.2.5.3), so its absence is ignored (§10.3.5) and the
    /// NAS is still delivered -- or when it is a non-3GPP location, which this
    /// AMF has no representation for. The hand-written parser refused the whole
    /// message in both cases, dropping the NAS PDU it carried.
    pub user_location_info: Option<UserLocationInformation>,
}

/// A generated NR or E-UTRA [`ngap_gen::UserLocationInformation`] as the domain
/// one. `None` for an N3IWF or choice-extension location, which this
/// AMF has no representation for, or for a field of the wrong size.
fn domain_user_location(
    uli: &ngap_gen::UserLocationInformation,
) -> Option<UserLocationInformation> {
    let nr = match uli {
        ngap_gen::UserLocationInformation::UserLocationInformationNR(nr) => nr,
        ngap_gen::UserLocationInformation::UserLocationInformationEUTRA(eutra) => {
            let cell = &eutra.eutra_cgi.eutra_cell_identity.0;
            if cell.len() != 28 {
                return None;
            }
            return Some(UserLocationInformation::Eutra {
                cgi: crate::ngap_types::EutraCgi {
                    plmn_identity: eutra.eutra_cgi.plmn_identity.0.as_slice().try_into().ok()?,
                    eutra_cell_identity: cell.iter().fold(0, |id, b| (id << 1) | u32::from(*b)),
                },
                tai_plmn: eutra.tai.plmn_identity.0.as_slice().try_into().ok()?,
                tai_tac: eutra.tai.tac.0.as_slice().try_into().ok()?,
            });
        }
        _ => return None,
    };
    let nr_cgi_plmn: [u8; 3] = nr.nr_cgi.plmn_identity.0.as_slice().try_into().ok()?;
    let tai_plmn: [u8; 3] = nr.tai.plmn_identity.0.as_slice().try_into().ok()?;
    let tai_tac: [u8; 3] = nr.tai.tac.0.as_slice().try_into().ok()?;
    let bits = &nr.nr_cgi.nr_cell_identity.0;
    if bits.len() != 36 {
        return None;
    }
    let nr_cell_identity = bits.iter().fold(0u64, |acc, b| (acc << 1) | u64::from(*b));
    Some(UserLocationInformation::Nr {
        nr_cgi_plmn,
        nr_cell_identity,
        tai_plmn,
        tai_tac,
        nid: nr.ie_extensions.as_ref().and_then(selected_nid),
    })
}

/// The NID of a User Location Information NR as its eleven hexadecimal digits, the first one
/// first (`NID ::= BIT STRING (SIZE(44))`, TS 23.003 §12.7).
fn selected_nid(extensions: &ngap_gen::UserLocationInformationNRIE_Extensions) -> Option<String> {
    use ngap_gen::UserLocationInformationNRIE_Extensions_EntryExtensionValue as Extension;
    extensions
        .0
        .iter()
        .find_map(|entry| match &entry.extension_value {
            Extension::Id_NID(nid) => {
                let nid = nid.0.iter().fold(0u64, |n, bit| (n << 1) | u64::from(*bit));
                Some(format!("{nid:011X}"))
            }
            _ => None,
        })
}

/// How a received NAS transport message (Initial UE Message, Uplink NAS
/// Transport) is to be handled. Both are class 2 procedures with no response
/// message, so TS 38.413 §10.3.4.2 reports through an Error Indication.
#[derive(Debug)]
pub enum NasTransportDecode<T> {
    /// Decoded; deliver the NAS. When `error_indication` is set, the message
    /// carried not-comprehended IEs marked "ignore IE and notify sender",
    /// reported in an Error Indication while the procedure goes on.
    Proceed {
        /// The decoded message.
        message: T,
        /// The Error Indication to send, if any.
        error_indication: Option<CriticalityErrorIndication>,
    },
    /// A not-comprehended IE marked "reject", or a missing mandatory IE whose
    /// criticality is reject: none of the message is executed and the
    /// procedure is terminated with an Error Indication (§10.3.4.2, §10.3.5).
    Reject(CriticalityErrorIndication),
    /// Not decodable, or not something this AMF can act on.
    Undecodable,
}

fn missing_ie(ie_id: u16) -> IeDiagnostic {
    IeDiagnostic {
        ie_id,
        criticality: ngap_gen::Criticality::REJECT,
        type_of_error: ngap_gen::TypeOfError::MISSING,
    }
}

/// Decode an Initial UE Message (TS 38.413 §9.2.5.1) with the GENERATED codec
/// (#417), applying §10.3.4.2 and §10.3.5.
///
/// The hand-written parser this replaced comprehended only RAN UE NGAP ID,
/// NAS-PDU, User Location Information, RRC Establishment Cause, UE Context
/// Request and Allowed NSSAI. Every other IE of the message that is marked
/// "reject" -- 5G-S-TMSI, IAB Node Indication, CE-mode-B Support Indicator,
/// NPN Access Information -- it treated as not comprehended and refused the
/// whole message, dropping the UE's registration or service request without
/// telling the gNB. Those are comprehended here. Hand-derived messages decode to
/// the values they carry: `initial_ue_message_decode_reads_the_derived_octets`.
pub fn decode_initial_ue_message_asn1(data: &[u8]) -> NasTransportDecode<InitialUeMessageData> {
    use ngap_gen::{InitialUEMessageProtocolIEs_EntryValue as Ie, InitiatingMessageValue};
    use NasTransportDecode::{Proceed, Reject, Undecodable};

    let (pdu, unknown) = match nextgcore_ngap_gen::decode_with_unknown_ies(data) {
        Ok(decoded) => decoded,
        Err(e) => {
            log::error!("Failed to decode Initial UE Message: {e:?}");
            return Undecodable;
        }
    };
    let ngap_gen::NGAP_PDU::InitiatingMessage(ngap_gen::InitiatingMessage {
        criticality,
        value: InitiatingMessageValue::Id_InitialUEMessage(msg),
        ..
    }) = pdu
    else {
        log::error!("Expected InitialUEMessage");
        return Undecodable;
    };
    let Some((mut reject, notify)) = classify_unknown_ies(&unknown, "Initial UE Message") else {
        return Undecodable;
    };

    let mut ran_ue_ngap_id = None;
    let mut nas_pdu = None;
    let mut uli = None;
    // Mandatory with criticality ignore: absent is ignored (§10.3.5), and the
    // hand-written parser defaulted it the same way.
    let mut rrc_establishment_cause = RrcEstablishmentCause::default() as u8;
    let mut ue_context_request = false;
    let mut redcap_indication = false;
    for entry in msg.protocol_i_es.0 {
        match entry.value {
            Ie::Id_RAN_UE_NGAP_ID(v) => ran_ue_ngap_id = Some(v.0),
            Ie::Id_NAS_PDU(v) => nas_pdu = Some(v.0),
            Ie::Id_UserLocationInformation(v) => uli = Some(v),
            // Carried as its wire value, extension values included: the
            // hand-written parser read mo-ExceptionData (11) as notAvailable.
            Ie::Id_RRCEstablishmentCause(v) => rrc_establishment_cause = v.0,
            Ie::Id_UEContextRequest(_) => ue_context_request = true,
            Ie::Id_RedCapIndication(_) => redcap_indication = true,
            // Comprehended; the AMF takes the UE's identity and slices from
            // the NAS message it carries.
            _ => {}
        }
    }
    if ran_ue_ngap_id.is_none() {
        reject.push(missing_ie(ngap_gen::ID_RAN_UE_NGAP_ID));
    }
    if nas_pdu.is_none() {
        reject.push(missing_ie(ngap_gen::ID_NAS_PDU));
    }
    if uli.is_none() {
        reject.push(missing_ie(ngap_gen::ID_USER_LOCATION_INFORMATION));
    }
    let report = |cause_protocol: u8, diagnostics: Vec<IeDiagnostic>| CriticalityErrorIndication {
        amf_ue_ngap_id: None,
        ran_ue_ngap_id,
        cause_protocol,
        procedure: ReportedProcedure {
            procedure_code: ngap_gen::ID_INITIAL_UE_MESSAGE,
            triggering_message: ngap_gen::TriggeringMessage::INITIATING_MESSAGE,
            procedure_criticality: criticality.0,
        },
        diagnostics,
    };
    let (Some(ran_ue_ngap_id), Some(nas_pdu), Some(uli), true) =
        (ran_ue_ngap_id, nas_pdu, uli, reject.is_empty())
    else {
        return Reject(report(
            ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_REJECT,
            reject,
        ));
    };
    let Some(user_location_info) = domain_user_location(&uli) else {
        log::error!(
            "Initial UE Message: only an NR or E-UTRA User Location Information is supported"
        );
        return Undecodable;
    };
    log::info!(
        "Decoded Initial UE Message: ran_ue_ngap_id={ran_ue_ngap_id}, nas_pdu_len={}, \
         {user_location_info:x?}, cause={rrc_establishment_cause}",
        nas_pdu.len()
    );
    let error_indication = (!notify.is_empty()).then(|| {
        report(
            ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_IGNORE_AND_NOTIFY,
            notify,
        )
    });
    Proceed {
        message: InitialUeMessageData {
            ran_ue_ngap_id,
            nas_pdu,
            user_location_info,
            rrc_establishment_cause,
            ue_context_request,
            redcap_indication,
        },
        error_indication,
    }
}

/// Decode an Uplink NAS Transport (TS 38.413 §9.2.5.3) with the GENERATED
/// codec (#417), applying §10.3.4.2 and §10.3.5.
///
/// The hand-written parser this replaced refused the message -- dropping the
/// NAS PDU -- when User Location Information was absent (it is mandatory with
/// criticality ignore, so its absence is to be ignored), when it was not an NR
/// location, and on the W-AGF / TNGF / TWIF Identity Information IEs, which it
/// did not comprehend and which carry criticality reject. Hand-derived messages
/// decode to the values they carry:
/// `uplink_nas_transport_decode_reads_the_derived_octets`.
pub fn decode_uplink_nas_transport_asn1(data: &[u8]) -> NasTransportDecode<UplinkNasTransportData> {
    use ngap_gen::{InitiatingMessageValue, UplinkNASTransportProtocolIEs_EntryValue as Ie};
    use NasTransportDecode::{Proceed, Reject, Undecodable};

    let (pdu, unknown) = match nextgcore_ngap_gen::decode_with_unknown_ies(data) {
        Ok(decoded) => decoded,
        Err(e) => {
            log::error!("Failed to decode Uplink NAS Transport: {e:?}");
            return Undecodable;
        }
    };
    let ngap_gen::NGAP_PDU::InitiatingMessage(ngap_gen::InitiatingMessage {
        criticality,
        value: InitiatingMessageValue::Id_UplinkNASTransport(msg),
        ..
    }) = pdu
    else {
        log::error!("Expected UplinkNASTransport");
        return Undecodable;
    };
    let Some((mut reject, notify)) = classify_unknown_ies(&unknown, "Uplink NAS Transport") else {
        return Undecodable;
    };

    let mut amf_ue_ngap_id = None;
    let mut ran_ue_ngap_id = None;
    let mut nas_pdu = None;
    let mut user_location_info = None;
    for entry in msg.protocol_i_es.0 {
        match entry.value {
            Ie::Id_AMF_UE_NGAP_ID(v) => amf_ue_ngap_id = Some(v.0),
            Ie::Id_RAN_UE_NGAP_ID(v) => ran_ue_ngap_id = Some(v.0),
            Ie::Id_NAS_PDU(v) => nas_pdu = Some(v.0),
            Ie::Id_UserLocationInformation(v) => {
                user_location_info = domain_user_location(&v);
                if user_location_info.is_none() {
                    log::warn!(
                        "Uplink NAS Transport: not an NR or E-UTRA User Location Information; \
                         delivering the NAS without a location"
                    );
                }
            }
            // Comprehended: the non-3GPP interworking identities, which this
            // AMF (3GPP access only) has no use for.
            Ie::Id_W_AGFIdentityInformation(_)
            | Ie::Id_TNGFIdentityInformation(_)
            | Ie::Id_TWIFIdentityInformation(_) => {}
        }
    }
    if amf_ue_ngap_id.is_none() {
        reject.push(missing_ie(ngap_gen::ID_AMF_UE_NGAP_ID));
    }
    if ran_ue_ngap_id.is_none() {
        reject.push(missing_ie(ngap_gen::ID_RAN_UE_NGAP_ID));
    }
    if nas_pdu.is_none() {
        reject.push(missing_ie(ngap_gen::ID_NAS_PDU));
    }
    let report = |cause_protocol: u8, diagnostics: Vec<IeDiagnostic>| CriticalityErrorIndication {
        amf_ue_ngap_id,
        ran_ue_ngap_id,
        cause_protocol,
        procedure: ReportedProcedure {
            procedure_code: ngap_gen::ID_UPLINK_NAS_TRANSPORT,
            triggering_message: ngap_gen::TriggeringMessage::INITIATING_MESSAGE,
            procedure_criticality: criticality.0,
        },
        diagnostics,
    };
    let (Some(amf_ue_ngap_id), Some(ran_ue_ngap_id), Some(nas_pdu), true) =
        (amf_ue_ngap_id, ran_ue_ngap_id, nas_pdu, reject.is_empty())
    else {
        return Reject(report(
            ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_REJECT,
            reject,
        ));
    };
    log::info!(
        "Decoded Uplink NAS Transport: amf_ue_ngap_id={amf_ue_ngap_id}, ran_ue_ngap_id={ran_ue_ngap_id}, nas_pdu_len={}",
        nas_pdu.len()
    );
    let error_indication = (!notify.is_empty()).then(|| {
        report(
            ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_IGNORE_AND_NOTIFY,
            notify,
        )
    });
    Proceed {
        message: UplinkNasTransportData {
            amf_ue_ngap_id,
            ran_ue_ngap_id,
            nas_pdu,
            user_location_info,
        },
        error_indication,
    }
}

/// Build a Paging message with proper ASN.1 APER encoding
///
/// Sent by AMF to gNBs to page a UE in CM-IDLE state.
/// The message follows 3GPP TS 38.413 Section 8.7.2.
///
/// #417 Paging stage: encoded by the codec GENERATED from the TS 38.413 ASN.1
/// ([`build_paging_generated`]), not the hand-written `nextgcore-ngap` builder.
/// `paging_matches_the_derivation` pins the bytes against a hand derivation.
pub fn build_paging_asn1(
    amf_set_id: u16,
    amf_pointer: u8,
    tmsi: u32,
    plmn_id: &crate::context::PlmnId,
    tac: u32,
) -> Option<Vec<u8>> {
    build_paging_with_attempt_asn1(amf_set_id, amf_pointer, tmsi, plmn_id, tac, None)
}

/// The Paging Attempt Information of one PAGING attempt (TS 38.413 §9.3.1.72,
/// nextgsim#464). TS 38.300 §9.2.5: the count "shall be increased by one at each
/// new paging attempt", and every node paged in one attempt gets the same value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PagingAttempt {
    /// Paging Attempt Count, 1..16.
    pub count: u8,
    /// Intended Number of Paging Attempts, 1..16.
    pub intended: u8,
    /// Next Paging Area Scope: `Some(true)` = changed, `Some(false)` = same,
    /// `None` = absent (the last attempt, after which there is no next one).
    pub next_scope_changed: Option<bool>,
}

impl PagingAttempt {
    /// Attempt `attempt` (1-based) of `intended`, both clamped into 1..16 with the
    /// count never above the intended number. `next_changes` says whether the
    /// next attempt pages a different area; it is dropped on the last attempt.
    pub fn new(attempt: u32, intended: u32, next_changes: bool) -> Self {
        let intended = intended.clamp(1, 16) as u8;
        let count = (attempt.clamp(1, 16) as u8).min(intended);
        Self {
            count,
            intended,
            next_scope_changed: (count < intended).then_some(next_changes),
        }
    }
}

/// An `AssistanceDataForPaging` (TS 38.413 §9.3.1.69) carrying only `attempt`'s
/// Paging Attempt Information, APER-encoded as [`Paging::assistance_data`] takes it.
pub fn paging_attempt_assistance_aper(attempt: &PagingAttempt) -> Option<Vec<u8>> {
    encode_assistance(paging_attempt_information(attempt), None)
}

fn encode_assistance(
    pai: ngap_gen::PagingAttemptInformation,
    cells: Option<ngap_gen::AssistanceDataForRecommendedCells>,
) -> Option<Vec<u8>> {
    let value = ngap_gen::AssistanceDataForPaging {
        assistance_data_for_recommended_cells: cells,
        paging_attempt_information: Some(pai),
        ie_extensions: None,
    };
    match nextgcore_ngap_gen::encode_contained(&value) {
        Ok(bytes) => Some(bytes),
        Err(e) => {
            log::error!("Paging: failed to encode AssistanceDataForPaging: {e:?}");
            None
        }
    }
}

/// Demo `d440c-nwdaf-paging` (nextgsim#464), **non-normative**: an
/// `AssistanceDataForPaging` with `attempt`'s Paging Attempt Information and an
/// Assistance Data for Recommended Cells listing `cells` (NR CGIs, in order,
/// at most 16, TS 38.413 §9.3.1.71). §9.3.1.71 says the IE is transparent to
/// the 5GC; the demo fills it from the NWDAF prediction. `None` for an empty list.
#[cfg(feature = "demo-d440c-nwdaf-paging")]
pub fn paging_assistance_with_cells_aper(
    attempt: &PagingAttempt,
    cells: &[(crate::context::PlmnId, u64)],
) -> Option<Vec<u8>> {
    if cells.is_empty() {
        return None;
    }
    let items = cells
        .iter()
        .take(16)
        .map(|(plmn, nci)| ngap_gen::RecommendedCellItem {
            ngran_cgi: ngap_gen::NGRAN_CGI::NR_CGI(ngap_gen::NR_CGI {
                plmn_identity: plmn_identity(plmn),
                nr_cell_identity: ngap_gen::NRCellIdentity(low_bits(*nci, 36)),
                ie_extensions: None,
            }),
            time_stayed_in_cell: None,
            ie_extensions: None,
        })
        .collect();
    let cells = ngap_gen::AssistanceDataForRecommendedCells {
        recommended_cells_for_paging: ngap_gen::RecommendedCellsForPaging {
            recommended_cell_list: ngap_gen::RecommendedCellList(items),
            ie_extensions: None,
        },
        ie_extensions: None,
    };
    encode_assistance(paging_attempt_information(attempt), Some(cells))
}

fn paging_attempt_information(attempt: &PagingAttempt) -> ngap_gen::PagingAttemptInformation {
    ngap_gen::PagingAttemptInformation {
        paging_attempt_count: ngap_gen::PagingAttemptCount(attempt.count),
        intended_number_of_paging_attempts: ngap_gen::IntendedNumberOfPagingAttempts(
            attempt.intended,
        ),
        next_paging_area_scope: attempt.next_scope_changed.map(|changed| {
            ngap_gen::NextPagingAreaScope(if changed {
                ngap_gen::NextPagingAreaScope::CHANGED
            } else {
                ngap_gen::NextPagingAreaScope::SAME
            })
        }),
        ie_extensions: None,
    }
}

/// [`build_paging_asn1`] with the Assistance Data for Paging carrying `attempt`'s
/// Paging Attempt Information when it is `Some` (nextgsim#464). `None` builds
/// exactly the PAGING [`build_paging_asn1`] does.
pub fn build_paging_with_attempt_asn1(
    amf_set_id: u16,
    amf_pointer: u8,
    tmsi: u32,
    plmn_id: &crate::context::PlmnId,
    tac: u32,
    attempt: Option<&PagingAttempt>,
) -> Option<Vec<u8>> {
    let assistance_data = match attempt {
        Some(a) => Some(paging_attempt_assistance_aper(a)?),
        None => None,
    };
    build_paging_with_assistance_asn1(amf_set_id, amf_pointer, tmsi, plmn_id, tac, assistance_data)
}

/// [`build_paging_asn1`] with `assistance_data`, an APER-encoded
/// `AssistanceDataForPaging`, when it is `Some`.
pub fn build_paging_with_assistance_asn1(
    amf_set_id: u16,
    amf_pointer: u8,
    tmsi: u32,
    plmn_id: &crate::context::PlmnId,
    tac: u32,
    assistance_data: Option<Vec<u8>>,
) -> Option<Vec<u8>> {
    let msg = Paging {
        ue_paging_identity: UePagingIdentity::FiveGSTmsi {
            amf_set_id,
            amf_pointer,
            tmsi,
        },
        tai_list: vec![TaiListItem {
            tai_plmn: plmn_id.to_ran_octets(),
            tai_tac: [(tac >> 16) as u8, (tac >> 8) as u8, tac as u8],
        }],
        paging_drx: None,
        paging_priority: None,
        ue_radio_capability: None,
        paging_origin: None,
        assistance_data,
    };
    let bytes = build_paging_generated(&msg)?;
    log::debug!(
        "Built Paging: {} bytes, amf_set_id={amf_set_id}, tmsi=0x{tmsi:08x}, tac={tac}",
        bytes.len()
    );
    Some(bytes)
}

/// A Paging PDU (TS 38.413 §9.2.4.1) built with the generated codec, from the
/// same [`Paging`] the hand-written builder takes.
///
/// IE order and criticalities are the `PagingIEs` object set's: every IE is
/// criticality ignore, and the procedure itself is ignore (§9.2.4.1).
///
/// `ue_radio_capability` and `assistance_data` are already APER-encoded
/// `UERadioCapabilityForPaging` / `AssistanceDataForPaging` SEQUENCE values,
/// as the hand-written builder takes them. They are decoded into their
/// generated types and re-encoded, so a value that is not a well-formed
/// encoding of its type is refused (`None`) here, where the hand-written
/// builder copied whatever bytes it was given onto the wire verbatim.
pub fn build_paging_generated(msg: &Paging) -> Option<Vec<u8>> {
    use ngap_gen::{
        PagingProtocolIEs, PagingProtocolIEs_Entry as Entry, PagingProtocolIEs_EntryValue as Ie,
        ProtocolIE_ID, NGAP_PDU,
    };

    let UePagingIdentity::FiveGSTmsi {
        amf_set_id,
        amf_pointer,
        tmsi,
    } = &msg.ue_paging_identity;
    let identity = ngap_gen::UEPagingIdentity::FiveG_S_TMSI(ngap_gen::FiveG_S_TMSI {
        amf_set_id: ngap_gen::AMFSetID(low_bits(u64::from(*amf_set_id), 10)),
        amf_pointer: ngap_gen::AMFPointer(low_bits(u64::from(*amf_pointer), 6)),
        five_g_tmsi: ngap_gen::FiveG_TMSI(tmsi.to_be_bytes().to_vec()),
        ie_extensions: None,
    });

    let tai_list = ngap_gen::TAIListForPaging(
        msg.tai_list
            .iter()
            .map(|tai| ngap_gen::TAIListForPagingItem {
                tai: ngap_gen::TAI {
                    plmn_identity: ngap_gen::PLMNIdentity(tai.tai_plmn.to_vec()),
                    tac: ngap_gen::TAC(tai.tai_tac.to_vec()),
                    ie_extensions: None,
                },
                ie_extensions: None,
            })
            .collect(),
    );

    let entry = |id: u16, value: Ie| Entry {
        id: ProtocolIE_ID(id),
        criticality: ngap_gen::Criticality(ngap_gen::Criticality::IGNORE),
        value,
    };
    let mut ies = vec![entry(
        ngap_gen::ID_UE_PAGING_IDENTITY,
        Ie::Id_UEPagingIdentity(identity),
    )];
    if let Some(drx) = msg.paging_drx {
        ies.push(entry(
            ngap_gen::ID_PAGING_DRX,
            Ie::Id_PagingDRX(ngap_gen::PagingDRX(drx as u8)),
        ));
    }
    ies.push(entry(
        ngap_gen::ID_TAI_LIST_FOR_PAGING,
        Ie::Id_TAIListForPaging(tai_list),
    ));
    if let Some(priority) = msg.paging_priority {
        // `PagingPriority` names priolevel1..8 with discriminants 1..8; the
        // ENUMERATED root numbers them 0..7.
        ies.push(entry(
            ngap_gen::ID_PAGING_PRIORITY,
            Ie::Id_PagingPriority(ngap_gen::PagingPriority(priority as u8 - 1)),
        ));
    }
    if let Some(radio_cap) = &msg.ue_radio_capability {
        let value = match nextgcore_ngap_gen::decode_contained::<ngap_gen::UERadioCapabilityForPaging>(
            radio_cap,
        ) {
            Ok(value) => value,
            Err(e) => {
                log::error!("Paging: UERadioCapabilityForPaging is not a valid encoding: {e:?}");
                return None;
            }
        };
        ies.push(entry(
            ngap_gen::ID_UE_RADIO_CAPABILITY_FOR_PAGING,
            Ie::Id_UERadioCapabilityForPaging(value),
        ));
    }
    if let Some(origin) = msg.paging_origin {
        ies.push(entry(
            ngap_gen::ID_PAGING_ORIGIN,
            Ie::Id_PagingOrigin(ngap_gen::PagingOrigin(origin as u8)),
        ));
    }
    if let Some(assistance) = &msg.assistance_data {
        let value = match nextgcore_ngap_gen::decode_contained::<ngap_gen::AssistanceDataForPaging>(
            assistance,
        ) {
            Ok(value) => value,
            Err(e) => {
                log::error!("Paging: AssistanceDataForPaging is not a valid encoding: {e:?}");
                return None;
            }
        };
        ies.push(entry(
            ngap_gen::ID_ASSISTANCE_DATA_FOR_PAGING,
            Ie::Id_AssistanceDataForPaging(value),
        ));
    }

    let pdu = NGAP_PDU::InitiatingMessage(ngap_gen::InitiatingMessage {
        procedure_code: ngap_gen::ProcedureCode(ngap_gen::ID_PAGING),
        criticality: ngap_gen::Criticality(ngap_gen::Criticality::IGNORE),
        value: ngap_gen::InitiatingMessageValue::Id_Paging(ngap_gen::Paging {
            protocol_i_es: PagingProtocolIEs(ies),
        }),
    });
    match nextgcore_ngap_gen::encode(&pdu) {
        Ok(bytes) => Some(bytes),
        Err(e) => {
            log::error!("Failed to encode Paging: {e:?}");
            None
        }
    }
}

/// An APER length determinant (X.691 §11.9.3.6-§11.9.3.7) at `pos`: one octet
/// below 128, two octets `10xxxxxx` below 16384. A fragmented length
/// (`11xxxxxx`, §11.9.3.8) is `None`: no UE NGAP ID lookup needs one.
fn aper_length(data: &[u8], pos: usize) -> Option<(usize, usize)> {
    let first = *data.get(pos)?;
    match first >> 6 {
        0b00 | 0b01 => Some((usize::from(first), pos + 1)),
        0b10 => Some((
            (usize::from(first & 0x3f) << 8) | usize::from(*data.get(pos + 1)?),
            pos + 2,
        )),
        _ => None,
    }
}

/// The raw value of protocol IE `id` in an NGAP PDU of ANY procedure,
/// including procedures this AMF does not implement and the generated codec
/// therefore cannot decode (#447: those are exactly when the Error Indication
/// path needs the UE IDs).
///
/// A framing-only walk, decoding no IE content (X.691 APER, TS 38.413 §9.4):
/// - NGAP-PDU CHOICE: extension bit + 2-bit index, padded to the octet;
/// - procedureCode INTEGER (0..255): one aligned octet;
/// - criticality ENUMERATED (3 values): 2 bits, padded;
/// - value: an open type, a length determinant then that many octets;
/// - inside, the message SEQUENCE: extension bit, padded, then the
///   ProtocolIE-Container count, SIZE (0..65535), as two aligned octets;
/// - each ProtocolIE-Field: id INTEGER (0..65535) as two octets, criticality
///   2 bits padded, then its value as an open type.
///
/// `None` when the framing does not parse or the IE is absent.
pub(crate) fn find_protocol_ie_value(data: &[u8], id: u16) -> Option<Vec<u8>> {
    // Octet 0: CHOICE; octet 1: procedureCode; octet 2: criticality.
    if data.len() < 3 || data[0] & 0x80 != 0 {
        log::debug!("NGAP PDU framing not recognised while looking for IE {id}");
        return None;
    }
    let (value, count) = message_value(data)?;
    let mut pos = 3;
    for _ in 0..count {
        let (ie_id, _, ie_value, end) = protocol_ie_at(value, pos)?;
        if ie_id == id {
            return Some(ie_value.to_vec());
        }
        pos = end;
    }
    None
}

/// Every protocol IE of `data` as (id, criticality, value), by the walk of
/// [`find_protocol_ie_value`]; `None` when the framing does not parse to its end.
fn protocol_ies(data: &[u8]) -> Option<Vec<(u16, u8, &[u8])>> {
    if data.len() < 3 || data[0] & 0x80 != 0 {
        return None;
    }
    let (value, count) = message_value(data)?;
    let (mut pos, mut ies) = (3, Vec::new());
    for _ in 0..count {
        let (id, criticality, ie_value, end) = protocol_ie_at(value, pos)?;
        ies.push((id, criticality, ie_value));
        pos = end;
    }
    Some(ies)
}

/// The message in the NGAP PDU `data` and the count of its IEs.
fn message_value(data: &[u8]) -> Option<(&[u8], usize)> {
    let (len, start) = aper_length(data, 3)?;
    let value = data.get(start..start.checked_add(len)?)?;
    // value[0]: the message SEQUENCE's extension bit + padding.
    let count = u16::from_be_bytes([*value.get(1)?, *value.get(2)?]);
    Some((value, usize::from(count)))
}

/// The protocol IE at `pos`: its id, criticality and value, and where the next one begins.
fn protocol_ie_at(message: &[u8], pos: usize) -> Option<(u16, u8, &[u8], usize)> {
    let id = u16::from_be_bytes([*message.get(pos)?, *message.get(pos + 1)?]);
    let criticality = *message.get(pos + 2)? >> 6;
    let (len, start) = aper_length(message, pos + 3)?;
    let end = start.checked_add(len)?;
    Some((id, criticality, message.get(start..end)?, end))
}

/// Which UE id a UE-associated NGAP PDU names (#813): the AMF UE NGAP ID when it has
/// one, else only the RAN UE NGAP ID, which is unique only within its association.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UeAssociation {
    /// The PDU carries an AMF UE NGAP ID (IE 10, or inside UE-NGAP-IDs, IE 114).
    Amf(u64),
    /// The PDU carries only a RAN UE NGAP ID (IE 85).
    Ran(u32),
}

/// The UE an NGAP PDU is UE-associated signalling for, as the key its SCTP stream is
/// chosen by (TS 38.412 §7, #813); `None` for a non-UE-associated PDU.
///
/// A PDU is UE-associated exactly when it names a UE-associated logical NG-connection at
/// the top level: an AMF-UE-NGAP-ID (IE 10), a RAN-UE-NGAP-ID (IE 85) or a UE-NGAP-IDs
/// (IE 114, the UE Context Release Command's). Every non-UE-associated procedure of TS
/// 38.413 §8 carries none of them at the top level; NG Reset names UEs only inside its
/// ResetType.
pub fn ue_association_key(data: &[u8]) -> Option<UeAssociation> {
    if let Some(value) = find_protocol_ie_value(data, ngap_gen::ID_AMF_UE_NGAP_ID) {
        if let Ok(id) = nextgcore_ngap_gen::decode_contained::<ngap_gen::AMF_UE_NGAP_ID>(&value) {
            return Some(UeAssociation::Amf(id.0));
        }
    }
    if let Some(value) = find_protocol_ie_value(data, ngap_gen::ID_UE_NGAP_I_DS) {
        match nextgcore_ngap_gen::decode_contained::<ngap_gen::UE_NGAP_IDs>(&value) {
            Ok(ngap_gen::UE_NGAP_IDs::UE_NGAP_ID_pair(pair)) => {
                return Some(UeAssociation::Amf(pair.amf_ue_ngap_id.0))
            }
            Ok(ngap_gen::UE_NGAP_IDs::AMF_UE_NGAP_ID(id)) => return Some(UeAssociation::Amf(id.0)),
            _ => {}
        }
    }
    extract_ran_ue_ngap_id(data).map(UeAssociation::Ran)
}

/// Extract the AMF-UE-NGAP-ID (IE 10) from any UE-associated NGAP PDU,
/// decoding the IE value with the GENERATED codec (#417).
pub fn extract_amf_ue_ngap_id(data: &[u8]) -> Option<u64> {
    let value = find_protocol_ie_value(data, ngap_gen::ID_AMF_UE_NGAP_ID)?;
    nextgcore_ngap_gen::decode_contained::<ngap_gen::AMF_UE_NGAP_ID>(&value)
        .ok()
        .map(|id| id.0)
}

/// Extract the `MBS-SessionID` (IE 299) from an MBS outcome as a
/// [`crate::ngap_mcast::Tmgi`], with the GENERATED codec (#417): the response
/// or failure of Broadcast Session Setup (68) or of Multicast Session
/// Activation (71), Deactivation (72) or Update (73) -- every outcome the RAN
/// can send for a procedure the AMF initiates.
///
/// Every MBS message carries the IE, and it is what identifies the session: one
/// gNB can hold several MBS sessions, so the SCTP association alone does not.
/// Not-comprehended IEs are skipped: these are responses, whose criticality
/// handling is local (TS 38.413 §10.3.4.2).
pub fn extract_mbs_session_id(data: &[u8]) -> Option<crate::ngap_mcast::Tmgi> {
    macro_rules! session_id {
        ($msg:expr, $ie:ident) => {
            $msg.protocol_i_es.0.iter().find_map(|e| match &e.value {
                ngap_gen::$ie::Id_MBS_SessionID(id) => Some(id.clone()),
                _ => None,
            })
        };
    }

    let (pdu, _) = match nextgcore_ngap_gen::decode_with_unknown_ies(data) {
        Ok(decoded) => decoded,
        Err(e) => {
            log::warn!("Failed to decode an MBS outcome: {e:?}");
            return None;
        }
    };
    let id = match pdu {
        ngap_gen::NGAP_PDU::SuccessfulOutcome(m) => match m.value {
            ngap_gen::SuccessfulOutcomeValue::Id_BroadcastSessionSetup(r) => {
                session_id!(r, BroadcastSessionSetupResponseProtocolIEs_EntryValue)
            }
            ngap_gen::SuccessfulOutcomeValue::Id_MulticastSessionActivation(r) => {
                session_id!(r, MulticastSessionActivationResponseProtocolIEs_EntryValue)
            }
            ngap_gen::SuccessfulOutcomeValue::Id_MulticastSessionDeactivation(r) => {
                session_id!(
                    r,
                    MulticastSessionDeactivationResponseProtocolIEs_EntryValue
                )
            }
            ngap_gen::SuccessfulOutcomeValue::Id_MulticastSessionUpdate(r) => {
                session_id!(r, MulticastSessionUpdateResponseProtocolIEs_EntryValue)
            }
            _ => None,
        },
        ngap_gen::NGAP_PDU::UnsuccessfulOutcome(m) => match m.value {
            ngap_gen::UnsuccessfulOutcomeValue::Id_BroadcastSessionSetup(f) => {
                session_id!(f, BroadcastSessionSetupFailureProtocolIEs_EntryValue)
            }
            ngap_gen::UnsuccessfulOutcomeValue::Id_MulticastSessionActivation(f) => {
                session_id!(f, MulticastSessionActivationFailureProtocolIEs_EntryValue)
            }
            ngap_gen::UnsuccessfulOutcomeValue::Id_MulticastSessionUpdate(f) => {
                session_id!(f, MulticastSessionUpdateFailureProtocolIEs_EntryValue)
            }
            _ => None,
        },
        ngap_gen::NGAP_PDU::InitiatingMessage(_) => None,
    }?;
    crate::ngap_mcast::tmgi_from_generated(&id)
}

/// Extract the RAN-UE-NGAP-ID (IE 85) from any UE-associated NGAP PDU,
/// decoding the IE value with the GENERATED codec (#417).
pub fn extract_ran_ue_ngap_id(data: &[u8]) -> Option<u32> {
    let value = find_protocol_ie_value(data, ngap_gen::ID_RAN_UE_NGAP_ID)?;
    nextgcore_ngap_gen::decode_contained::<ngap_gen::RAN_UE_NGAP_ID>(&value)
        .ok()
        .map(|id| id.0)
}

/// Build a UE Context Release Command with proper ASN.1 APER encoding
///
/// `cause_group`/`cause_value` follow the TS 38.413 Section 9.3.1.2 cause groups
/// (0=RadioNetwork, 1=Transport, 2=NAS, 3=Protocol, 4=Misc).
///
/// #417 stage 4: encoded by the generated codec. The (group, value) -> Cause
/// mapping is still `build_cause`, shared with NG Setup Failure, so an
/// out-of-range value clamps exactly as before; the bytes are unchanged --
/// `ue_context_release_command_is_the_derived_octets` pins that.
pub fn build_ue_context_release_command_asn1(
    amf_ue_ngap_id: u64,
    ran_ue_ngap_id: u32,
    cause_group: u8,
    cause_value: i64,
) -> Option<Vec<u8>> {
    build_ue_context_release_command_ids_asn1(
        amf_ue_ngap_id,
        Some(ran_ue_ngap_id),
        cause_group,
        cause_value,
    )
}

/// [`build_ue_context_release_command_asn1`] with the RAN UE NGAP ID optional (#592): a
/// target gNB that has not yet acknowledged a HandoverRequest has given no RAN UE NGAP ID,
/// and TS 38.413 §9.3.3.x `UE NGAP IDs` then carries the AMF UE NGAP ID alone.
pub fn build_ue_context_release_command_ids_asn1(
    amf_ue_ngap_id: u64,
    ran_ue_ngap_id: Option<u32>,
    cause_group: u8,
    cause_value: i64,
) -> Option<Vec<u8>> {
    use ngap_gen::{
        ProtocolIE_ID, UEContextReleaseCommand, UEContextReleaseCommandProtocolIEs,
        UEContextReleaseCommandProtocolIEs_Entry as Entry,
        UEContextReleaseCommandProtocolIEs_EntryValue as Ie, NGAP_PDU,
    };

    // AMF-UE-NGAP-ID is INTEGER (0..2^40-1): the generated encoder refuses a
    // larger value, as the hand-written one did.

    // IE order and criticalities as TS 38.413 §9.2.2.5 lists them.
    let ies = vec![
        Entry {
            id: ProtocolIE_ID(ngap_gen::ID_UE_NGAP_I_DS),
            criticality: ngap_gen::Criticality(ngap_gen::Criticality::REJECT),
            value: Ie::Id_UE_NGAP_IDs(match ran_ue_ngap_id {
                Some(ran_ue_ngap_id) => {
                    ngap_gen::UE_NGAP_IDs::UE_NGAP_ID_pair(ngap_gen::UE_NGAP_ID_pair {
                        amf_ue_ngap_id: ngap_gen::AMF_UE_NGAP_ID(amf_ue_ngap_id),
                        ran_ue_ngap_id: ngap_gen::RAN_UE_NGAP_ID(ran_ue_ngap_id),
                        ie_extensions: None,
                    })
                }
                None => {
                    ngap_gen::UE_NGAP_IDs::AMF_UE_NGAP_ID(ngap_gen::AMF_UE_NGAP_ID(amf_ue_ngap_id))
                }
            }),
        },
        Entry {
            id: ProtocolIE_ID(ngap_gen::ID_CAUSE),
            criticality: ngap_gen::Criticality(ngap_gen::Criticality::IGNORE),
            value: Ie::Id_Cause(generated_cause(build_cause(cause_group, cause_value))),
        },
    ];
    let pdu = NGAP_PDU::InitiatingMessage(ngap_gen::InitiatingMessage {
        procedure_code: ngap_gen::ProcedureCode(ngap_gen::ID_UE_CONTEXT_RELEASE),
        criticality: ngap_gen::Criticality(ngap_gen::Criticality::REJECT),
        value: ngap_gen::InitiatingMessageValue::Id_UEContextRelease(UEContextReleaseCommand {
            protocol_i_es: UEContextReleaseCommandProtocolIEs(ies),
        }),
    });

    match nextgcore_ngap_gen::encode(&pdu) {
        Ok(bytes) => {
            log::debug!(
                "Built UE Context Release Command: {} bytes, AMF UE NGAP ID={}, RAN UE NGAP ID={:?}",
                bytes.len(),
                amf_ue_ngap_id,
                ran_ue_ngap_id
            );
            Some(bytes)
        }
        Err(e) => {
            log::error!("Failed to encode UE Context Release Command: {e:?}");
            None
        }
    }
}

/// What a UE CONTEXT MODIFICATION REQUEST changes.
pub enum UeContextChange<'a> {
    /// The UE-AMBR, downlink and uplink, in bit/s, and the RFSP index in use.
    Subscriber {
        ue_ambr: Option<(u64, u64)>,
        rfsp: Option<u16>,
    },
    /// K_gNB, with the UE security capabilities (TS 33.501 §6.9.4.4).
    AsKey(&'a [u8; 32], &'a UeSecurityCapabilities),
}

/// Build a UE CONTEXT MODIFICATION REQUEST (AMF -> NG-RAN, TS 38.413 §9.2.2.7)
/// carrying a new UE Aggregate Maximum Bit Rate (§9.3.1.58) or Index to RAT/Frequency
/// Selection Priority (§9.3.1.61), with the generated codec (#1776).
///
/// The UE-AMBR is `(downlink, uplink)` in bit/s. The IEs and criticalities are as
/// §9.2.2.7 lists them: AMF UE NGAP ID and RAN UE NGAP ID reject, UE Aggregate
/// Maximum Bit Rate ignore; the procedure is reject. On receipt the NG-RAN node
/// replaces the UE-AMBR it holds and applies it to every non-GBR QoS flow of the
/// UE (§8.3.4.2). `None` for a rate past the BitRate root (§9.3.1.4), which the
/// Initial Context Setup builder refuses too.
pub fn build_ue_context_modification_request_asn1(
    amf_ue_ngap_id: u64,
    ran_ue_ngap_id: u32,
    change: &UeContextChange,
) -> Option<Vec<u8>> {
    use ngap_gen::{
        ProtocolIE_ID, UEContextModificationRequest, UEContextModificationRequestProtocolIEs,
        UEContextModificationRequestProtocolIEs_Entry as Entry,
        UEContextModificationRequestProtocolIEs_EntryValue as Ie, NGAP_PDU,
    };

    let reject = ngap_gen::Criticality(ngap_gen::Criticality::REJECT);
    let ignore = ngap_gen::Criticality(ngap_gen::Criticality::IGNORE);
    let entry = |id: u16, criticality: &ngap_gen::Criticality, value: Ie| Entry {
        id: ProtocolIE_ID(id),
        criticality: criticality.clone(),
        value,
    };
    let mut ies = vec![
        entry(
            ngap_gen::ID_AMF_UE_NGAP_ID,
            &reject,
            Ie::Id_AMF_UE_NGAP_ID(ngap_gen::AMF_UE_NGAP_ID(amf_ue_ngap_id)),
        ),
        entry(
            ngap_gen::ID_RAN_UE_NGAP_ID,
            &reject,
            Ie::Id_RAN_UE_NGAP_ID(ngap_gen::RAN_UE_NGAP_ID(ran_ue_ngap_id)),
        ),
    ];
    match *change {
        UeContextChange::Subscriber { ue_ambr, rfsp } => {
            if let Some(index) = rfsp {
                ies.push(entry(
                    ngap_gen::ID_INDEX_TO_RFSP,
                    &ignore,
                    Ie::Id_IndexToRFSP(ngap_gen::IndexToRFSP(index)),
                ));
            }
            if let Some((dl, ul)) = ue_ambr {
                if dl > MAX_BIT_RATE || ul > MAX_BIT_RATE {
                    log::error!(
                        "Failed to encode UEContextModificationRequest: UE AMBR {dl}/{ul} past \
                         {MAX_BIT_RATE}"
                    );
                    return None;
                }
                ies.push(entry(
                    ngap_gen::ID_UE_AGGREGATE_MAXIMUM_BIT_RATE,
                    &ignore,
                    Ie::Id_UEAggregateMaximumBitRate(ngap_gen::UEAggregateMaximumBitRate {
                        ue_aggregate_maximum_bit_rate_dl: ngap_gen::BitRate(dl),
                        ue_aggregate_maximum_bit_rate_ul: ngap_gen::BitRate(ul),
                        ie_extensions: None,
                    }),
                ));
            }
        }
        UeContextChange::AsKey(key, capabilities) => {
            ies.push(entry(
                ngap_gen::ID_SECURITY_KEY,
                &reject,
                Ie::Id_SecurityKey(ngap_gen::SecurityKey(bitvec::vec::BitVec::<
                    u8,
                    bitvec::order::Msb0,
                >::from_slice(key))),
            ));
            ies.push(entry(
                ngap_gen::ID_UE_SECURITY_CAPABILITIES,
                &reject,
                Ie::Id_UESecurityCapabilities(generated_ue_security_capabilities(capabilities)),
            ));
        }
    }
    let pdu = NGAP_PDU::InitiatingMessage(ngap_gen::InitiatingMessage {
        procedure_code: ngap_gen::ProcedureCode(ngap_gen::ID_UE_CONTEXT_MODIFICATION),
        criticality: reject.clone(),
        value: ngap_gen::InitiatingMessageValue::Id_UEContextModification(
            UEContextModificationRequest {
                protocol_i_es: UEContextModificationRequestProtocolIEs(ies),
            },
        ),
    });
    match nextgcore_ngap_gen::encode(&pdu) {
        Ok(bytes) => Some(bytes),
        Err(e) => {
            log::error!("Failed to encode UEContextModificationRequest: {e:?}");
            None
        }
    }
}

/// The NG-RAN node's answer to a UE CONTEXT MODIFICATION REQUEST (#1776).
#[derive(Debug, Clone, PartialEq)]
pub enum UeContextModificationOutcomeDecode {
    /// A UE CONTEXT MODIFICATION RESPONSE (§9.2.2.8, `cause: None`) or FAILURE
    /// (§9.2.2.9, `cause` its Cause as `(group, value)`).
    Decoded {
        /// The AMF UE NGAP ID it names.
        amf_ue_ngap_id: Option<u64>,
        /// The RAN UE NGAP ID it names.
        ran_ue_ngap_id: Option<u32>,
        /// `None` for the Response; the Failure's Cause.
        cause: Option<(u8, i64)>,
        /// The Error Indication reporting not-comprehended IEs marked "ignore IE
        /// and notify sender", if any (§10.3.4.2).
        error_indication: Option<CriticalityErrorIndication>,
    },
    /// A not-comprehended IE was marked "reject": the procedure is unsuccessfully
    /// terminated and handled locally (§10.3.4.2).
    Failed(Vec<IeDiagnostic>),
    /// Not decodable, or neither a Response nor a Failure of this procedure.
    Undecodable,
}

/// Decode a UE CONTEXT MODIFICATION RESPONSE or FAILURE (NG-RAN -> AMF, TS 38.413
/// §9.2.2.8 / §9.2.2.9) with the generated codec, applying §10.3.4.2 for a
/// response message (#1776).
pub fn decode_ue_context_modification_outcome_asn1(
    data: &[u8],
) -> UeContextModificationOutcomeDecode {
    use ngap_gen::{
        SuccessfulOutcomeValue, UEContextModificationFailureProtocolIEs_EntryValue as FailIe,
        UEContextModificationResponseProtocolIEs_EntryValue as RspIe, UnsuccessfulOutcomeValue,
    };
    use UeContextModificationOutcomeDecode::{Decoded, Failed, Undecodable};

    let (pdu, unknown) = match nextgcore_ngap_gen::decode_with_unknown_ies(data) {
        Ok(decoded) => decoded,
        Err(e) => {
            log::warn!("Failed to decode a UE Context Modification outcome: {e:?}");
            return Undecodable;
        }
    };
    let mut amf_ue_ngap_id = None;
    let mut ran_ue_ngap_id = None;
    let mut cause = None;
    let (criticality, triggering_message) = match pdu {
        ngap_gen::NGAP_PDU::SuccessfulOutcome(ngap_gen::SuccessfulOutcome {
            criticality,
            value: SuccessfulOutcomeValue::Id_UEContextModification(response),
            ..
        }) => {
            for entry in response.protocol_i_es.0 {
                match entry.value {
                    RspIe::Id_AMF_UE_NGAP_ID(v) => amf_ue_ngap_id = Some(v.0),
                    RspIe::Id_RAN_UE_NGAP_ID(v) => ran_ue_ngap_id = Some(v.0),
                    // Comprehended, and not used here.
                    RspIe::Id_RRCState(_)
                    | RspIe::Id_UserLocationInformation(_)
                    | RspIe::Id_CriticalityDiagnostics(_) => {}
                }
            }
            (criticality, ngap_gen::TriggeringMessage::SUCCESSFUL_OUTCOME)
        }
        ngap_gen::NGAP_PDU::UnsuccessfulOutcome(ngap_gen::UnsuccessfulOutcome {
            criticality,
            value: UnsuccessfulOutcomeValue::Id_UEContextModification(failure),
            ..
        }) => {
            for entry in failure.protocol_i_es.0 {
                match entry.value {
                    FailIe::Id_AMF_UE_NGAP_ID(v) => amf_ue_ngap_id = Some(v.0),
                    FailIe::Id_RAN_UE_NGAP_ID(v) => ran_ue_ngap_id = Some(v.0),
                    FailIe::Id_Cause(c) => cause = cause_pair(&c),
                    FailIe::Id_CriticalityDiagnostics(_) => {}
                }
            }
            (
                criticality,
                ngap_gen::TriggeringMessage::UNSUCCESSFUL_OUTCOME,
            )
        }
        _ => {
            log::warn!("Expected a UEContextModificationResponse or Failure");
            return Undecodable;
        }
    };
    let Some((reject, notify)) = classify_unknown_ies(&unknown, "UE Context Modification outcome")
    else {
        return Undecodable;
    };
    if !reject.is_empty() {
        return Failed(reject);
    }
    let error_indication = (!notify.is_empty()).then_some(CriticalityErrorIndication {
        amf_ue_ngap_id,
        ran_ue_ngap_id,
        cause_protocol: ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_IGNORE_AND_NOTIFY,
        procedure: ReportedProcedure {
            procedure_code: ngap_gen::ID_UE_CONTEXT_MODIFICATION,
            triggering_message,
            procedure_criticality: criticality.0,
        },
        diagnostics: notify,
    });
    Decoded {
        amf_ue_ngap_id,
        ran_ue_ngap_id,
        cause,
        error_indication,
    }
}

/// The procedure a criticality report is about, as an Error Indication's
/// Criticality Diagnostics names it (TS 38.413 §9.3.1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReportedProcedure {
    /// The Procedure Code of the message that caused the error.
    pub procedure_code: u8,
    /// [`ngap_gen::TriggeringMessage`]: 0 = initiating, 1 = successful outcome.
    pub triggering_message: u8,
    /// The procedure criticality the message was received with.
    pub procedure_criticality: u8,
}

/// An ERROR INDICATION (TS 38.413 §9.2.6.13) reporting not-comprehended or
/// missing IEs of a received message, for the procedures whose criticality
/// handling has to go through the Error Indication procedure (§10.3.4.2,
/// §10.3.5): a message with no response to carry the report, or a response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CriticalityErrorIndication {
    /// The UE's AMF UE NGAP ID, when the message carried a comprehended one.
    pub amf_ue_ngap_id: Option<u64>,
    /// The UE's RAN UE NGAP ID, when the message carried a comprehended one.
    pub ran_ue_ngap_id: Option<u32>,
    /// [`ngap_gen::CauseProtocol`]: abstract-syntax-error-reject when the
    /// procedure was terminated, abstract-syntax-error-ignore-and-notify when
    /// it went on.
    pub cause_protocol: u8,
    /// The procedure the report is about.
    pub procedure: ReportedProcedure,
    /// The IEs reported.
    pub diagnostics: Vec<IeDiagnostic>,
}

/// Encode a [`CriticalityErrorIndication`] with the generated codec. IE order
/// as TS 38.413 §9.2.6.13 lists it: AMF UE NGAP ID, RAN UE NGAP ID, Cause,
/// Criticality Diagnostics.
pub fn build_criticality_error_indication_asn1(
    report: &CriticalityErrorIndication,
) -> Option<Vec<u8>> {
    encode_error_indication(
        report.amf_ue_ngap_id,
        report.ran_ue_ngap_id,
        Some(ngap_gen::Cause::Protocol(ngap_gen::CauseProtocol(
            report.cause_protocol,
        ))),
        Some(generated_criticality_diagnostics_for(
            Some(&report.procedure),
            &report.diagnostics,
        )),
    )
}

/// Build an ERROR INDICATION (TS 38.413 §9.2.6.13) that carries `cause` and no
/// Criticality Diagnostics, with the GENERATED codec (#417): the report of a
/// message the AMF could not decode, or of one in the wrong direction or state
/// (§10.2, §10.4). The UE NGAP IDs go in when known, so the gNB can correlate
/// the indication with the UE association (§8.7.5.2). The bytes are the hand
/// derivation: `error_indication_is_the_derived_octets`.
pub fn build_error_indication_generated(
    amf_ue_ngap_id: Option<u64>,
    ran_ue_ngap_id: Option<u32>,
    cause: ngap_gen::Cause,
) -> Option<Vec<u8>> {
    encode_error_indication(amf_ue_ngap_id, ran_ue_ngap_id, Some(cause), None)
}

/// Encode an ERROR INDICATION. IE order as TS 38.413 §9.2.6.13 lists it: AMF UE
/// NGAP ID, RAN UE NGAP ID, Cause, Criticality Diagnostics; every IE is
/// criticality ignore.
fn encode_error_indication(
    amf_ue_ngap_id: Option<u64>,
    ran_ue_ngap_id: Option<u32>,
    cause: Option<ngap_gen::Cause>,
    diagnostics: Option<ngap_gen::CriticalityDiagnostics>,
) -> Option<Vec<u8>> {
    use ngap_gen::{
        ErrorIndication, ErrorIndicationProtocolIEs, ErrorIndicationProtocolIEs_Entry as Entry,
        ErrorIndicationProtocolIEs_EntryValue as Ie, ProtocolIE_ID, NGAP_PDU,
    };

    let ignore = ngap_gen::Criticality(ngap_gen::Criticality::IGNORE);
    let mut ies = Vec::new();
    if let Some(id) = amf_ue_ngap_id {
        ies.push(Entry {
            id: ProtocolIE_ID(ngap_gen::ID_AMF_UE_NGAP_ID),
            criticality: ignore.clone(),
            value: Ie::Id_AMF_UE_NGAP_ID(ngap_gen::AMF_UE_NGAP_ID(id)),
        });
    }
    if let Some(id) = ran_ue_ngap_id {
        ies.push(Entry {
            id: ProtocolIE_ID(ngap_gen::ID_RAN_UE_NGAP_ID),
            criticality: ignore.clone(),
            value: Ie::Id_RAN_UE_NGAP_ID(ngap_gen::RAN_UE_NGAP_ID(id)),
        });
    }
    if let Some(cause) = cause {
        ies.push(Entry {
            id: ProtocolIE_ID(ngap_gen::ID_CAUSE),
            criticality: ignore.clone(),
            value: Ie::Id_Cause(cause),
        });
    }
    if let Some(diagnostics) = diagnostics {
        ies.push(Entry {
            id: ProtocolIE_ID(ngap_gen::ID_CRITICALITY_DIAGNOSTICS),
            criticality: ignore,
            value: Ie::Id_CriticalityDiagnostics(diagnostics),
        });
    }
    let pdu = NGAP_PDU::InitiatingMessage(ngap_gen::InitiatingMessage {
        procedure_code: ngap_gen::ProcedureCode(ngap_gen::ID_ERROR_INDICATION),
        criticality: ngap_gen::Criticality(ngap_gen::Criticality::IGNORE),
        value: ngap_gen::InitiatingMessageValue::Id_ErrorIndication(ErrorIndication {
            protocol_i_es: ErrorIndicationProtocolIEs(ies),
        }),
    });
    match nextgcore_ngap_gen::encode(&pdu) {
        Ok(bytes) => Some(bytes),
        Err(e) => {
            log::error!("Failed to encode Error Indication: {e:?}");
            None
        }
    }
}

/// The IEs of a received ERROR INDICATION (TS 38.413 §9.2.6.13), all optional.
#[derive(Debug, Clone, PartialEq)]
pub struct ErrorIndicationReceived {
    /// The AMF UE NGAP ID, when the indication is UE-associated.
    pub amf_ue_ngap_id: Option<u64>,
    /// The RAN UE NGAP ID, when the indication is UE-associated.
    pub ran_ue_ngap_id: Option<u32>,
    /// The Cause.
    pub cause: Option<ngap_gen::Cause>,
    /// The Criticality Diagnostics.
    pub criticality_diagnostics: Option<ngap_gen::CriticalityDiagnostics>,
}

/// Decode an ERROR INDICATION with the GENERATED codec (#417). `None` when it
/// does not decode. Not-comprehended IEs are skipped whatever their criticality
/// and nothing about them is reported: an error in an Error Indication "shall
/// not trigger the Error Indication procedure in the receiving Node but local
/// error handling" (§10.6), so the caller only logs.
pub fn decode_error_indication_asn1(data: &[u8]) -> Option<ErrorIndicationReceived> {
    use ngap_gen::ErrorIndicationProtocolIEs_EntryValue as Ie;

    let (_, ies, _, _) = decode_initiating(data, "Error Indication", |value| match value {
        ngap_gen::InitiatingMessageValue::Id_ErrorIndication(ei) => Some(ei.protocol_i_es.0),
        _ => None,
    })?;
    let mut received = ErrorIndicationReceived {
        amf_ue_ngap_id: None,
        ran_ue_ngap_id: None,
        cause: None,
        criticality_diagnostics: None,
    };
    for ie in ies {
        match ie.value {
            Ie::Id_AMF_UE_NGAP_ID(v) => received.amf_ue_ngap_id = Some(v.0),
            Ie::Id_RAN_UE_NGAP_ID(v) => received.ran_ue_ngap_id = Some(v.0),
            Ie::Id_Cause(v) => received.cause = Some(v),
            Ie::Id_CriticalityDiagnostics(v) => received.criticality_diagnostics = Some(v),
            _ => {}
        }
    }
    Some(received)
}

/// A generated [`ngap_gen::Cause`] as the `(group, value)` pair TS 29.518's
/// `NgApCause` carries, with the group indices of `ngap_handler::cause_group`.
/// `None` for a choice extension, which has no group.
pub(crate) fn cause_pair(cause: &ngap_gen::Cause) -> Option<(u8, i64)> {
    use crate::ngap_handler::cause_group;
    Some(match cause {
        ngap_gen::Cause::RadioNetwork(v) => (cause_group::RADIO_NETWORK, i64::from(v.0)),
        ngap_gen::Cause::Transport(v) => (cause_group::TRANSPORT, i64::from(v.0)),
        ngap_gen::Cause::Nas(v) => (cause_group::NAS, i64::from(v.0)),
        ngap_gen::Cause::Protocol(v) => (cause_group::PROTOCOL, i64::from(v.0)),
        ngap_gen::Cause::Misc(v) => (cause_group::MISC, i64::from(v.0)),
        ngap_gen::Cause::Choice_Extensions(_) => return None,
    })
}

/// How a received UE Context Release Request is to be handled.
#[derive(Debug)]
pub enum UeContextReleaseRequestDecode {
    /// Decoded; run the procedure. When `error_indication` is set, the request
    /// carried not-comprehended IEs marked "ignore IE and notify sender", which
    /// -- the procedure having no response message -- are reported in an
    /// Error Indication (§10.3.4.2).
    Proceed {
        /// The UE's AMF UE NGAP ID.
        amf_ue_ngap_id: u64,
        /// The UE's RAN UE NGAP ID.
        ran_ue_ngap_id: u32,
        /// The Cause as `(group, value)`. `None` when it is absent -- it is
        /// mandatory with criticality ignore (§9.2.2.4), so its absence is
        /// ignored (§10.3.5) -- or a choice extension.
        cause: Option<(u8, i64)>,
        /// The Error Indication to send, if any.
        error_indication: Option<CriticalityErrorIndication>,
    },
    /// A not-comprehended IE marked "reject", or a missing AMF or RAN UE NGAP
    /// ID (both criticality reject): none of the request may be executed, and
    /// -- the procedure having no unsuccessful outcome -- the procedure is
    /// terminated with an Error Indication (§10.3.4.2, §10.3.5).
    Reject(CriticalityErrorIndication),
    /// Not decodable.
    Undecodable,
}

/// Decode a UE Context Release Request (TS 38.413 §9.2.2.4) with the
/// GENERATED codec (#417 stage 4), applying §10.3.4.2 and §10.3.5 for a
/// procedure with no response message.
///
/// The hand-written parser this replaced ignored a not-comprehended IE marked
/// "ignore" or "notify" alike, and refused the request outright -- so nothing
/// was released and nothing told the gNB -- on an IE marked "reject", on a
/// missing IE, and on the optional PDU Session Resource List, which it did not
/// comprehend and which carries criticality reject. Every request it accepted
/// decodes identically: `ue_context_release_request_decodes_the_derived_octets`.
pub fn decode_ue_context_release_request_asn1(data: &[u8]) -> UeContextReleaseRequestDecode {
    use ngap_gen::{InitiatingMessageValue, UEContextReleaseRequestProtocolIEs_EntryValue as Ie};
    use UeContextReleaseRequestDecode::{Proceed, Reject, Undecodable};

    let (pdu, unknown) = match nextgcore_ngap_gen::decode_with_unknown_ies(data) {
        Ok(decoded) => decoded,
        Err(e) => {
            log::warn!("Failed to decode UE Context Release Request: {e:?}");
            return Undecodable;
        }
    };
    let ngap_gen::NGAP_PDU::InitiatingMessage(ngap_gen::InitiatingMessage {
        criticality,
        value: InitiatingMessageValue::Id_UEContextReleaseRequest(req),
        ..
    }) = pdu
    else {
        log::warn!("Expected UeContextReleaseRequest");
        return Undecodable;
    };
    let Some((mut reject, notify)) = classify_unknown_ies(&unknown, "UE Context Release Request")
    else {
        return Undecodable;
    };

    let mut amf_ue_ngap_id = None;
    let mut ran_ue_ngap_id = None;
    let mut cause = None;
    for entry in req.protocol_i_es.0 {
        match entry.value {
            Ie::Id_AMF_UE_NGAP_ID(v) => amf_ue_ngap_id = Some(v.0),
            Ie::Id_RAN_UE_NGAP_ID(v) => ran_ue_ngap_id = Some(v.0),
            Ie::Id_Cause(v) => cause = cause_pair(&v),
            // Comprehended. The AMF releases every PDU session of the UE, so
            // which ones the gNB asked for does not change what it does.
            Ie::Id_PDUSessionResourceListCxtRelReq(_) => {}
        }
    }
    let missing = |ie_id: u16| IeDiagnostic {
        ie_id,
        criticality: ngap_gen::Criticality::REJECT,
        type_of_error: ngap_gen::TypeOfError::MISSING,
    };
    if amf_ue_ngap_id.is_none() {
        reject.push(missing(ngap_gen::ID_AMF_UE_NGAP_ID));
    }
    if ran_ue_ngap_id.is_none() {
        reject.push(missing(ngap_gen::ID_RAN_UE_NGAP_ID));
    }

    let report = |cause_protocol: u8, diagnostics: Vec<IeDiagnostic>| CriticalityErrorIndication {
        amf_ue_ngap_id,
        ran_ue_ngap_id,
        cause_protocol,
        procedure: ReportedProcedure {
            procedure_code: ngap_gen::ID_UE_CONTEXT_RELEASE_REQUEST,
            triggering_message: ngap_gen::TriggeringMessage::INITIATING_MESSAGE,
            procedure_criticality: criticality.0,
        },
        diagnostics,
    };
    let (Some(amf_ue_ngap_id), Some(ran_ue_ngap_id), true) =
        (amf_ue_ngap_id, ran_ue_ngap_id, reject.is_empty())
    else {
        return Reject(report(
            ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_REJECT,
            reject,
        ));
    };
    if cause.is_none() {
        log::warn!("UE Context Release Request carries no usable Cause; releasing anyway");
    }
    let error_indication = (!notify.is_empty()).then(|| {
        report(
            ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_IGNORE_AND_NOTIFY,
            notify,
        )
    });
    Proceed {
        amf_ue_ngap_id,
        ran_ue_ngap_id,
        cause,
        error_indication,
    }
}

/// How a received UE Context Release Complete is to be handled.
#[derive(Debug)]
pub enum UeContextReleaseCompleteDecode {
    /// Decoded. Both IDs are mandatory with criticality ignore (§9.2.2.6), so
    /// a missing one is ignored (§10.3.5) and comes back `None`. When
    /// `error_indication` is set, the response carried not-comprehended IEs
    /// marked "ignore IE and notify sender", reported in an Error Indication
    /// (§10.3.4.2).
    Complete {
        /// The AMF UE NGAP ID the gNB names.
        amf_ue_ngap_id: Option<u64>,
        /// The RAN UE NGAP ID the gNB names.
        ran_ue_ngap_id: Option<u32>,
        /// The Recommended RAN Nodes for Paging of the Information on Recommended
        /// Cells and RAN Nodes for Paging IE (§9.3.1.100/.101), in the RAN's order
        /// (#1442); `None` when the IE is absent. An entry this AMF cannot page
        /// (an N3IWF, or a choice extension) is left out. The Recommended Cells
        /// are "transparent to the 5GC" (§9.3.1.71) and are not kept.
        recommended_paging: Option<Vec<crate::context::RecommendedPagingTarget>>,
        /// The Error Indication to send, if any.
        error_indication: Option<CriticalityErrorIndication>,
    },
    /// The response carried a not-comprehended IE marked "reject": the
    /// procedure is "unsuccessfully terminated" and handled locally
    /// (§10.3.4.2), with no message to the gNB. The IEs are for the log.
    Failed(Vec<IeDiagnostic>),
    /// Not decodable.
    Undecodable,
}

/// The Recommended RAN Nodes for Paging (TS 38.413 §9.3.1.101) as paging targets,
/// in the list's order: visited nodes most recent first, each followed by the
/// non-visited nodes associated with it (#1442).
///
/// An N3IWF or a choice extension cannot be paged over NG and is left out; a TAI
/// target keeps its TAI, whose serving nodes the paging pump resolves.
pub(crate) fn recommended_paging_targets(
    info: &ngap_gen::InfoOnRecommendedCellsAndRANNodesForPaging,
) -> Vec<crate::context::RecommendedPagingTarget> {
    use crate::context::RecommendedPagingTarget;
    info.recommend_ran_nodes_for_paging
        .recommended_ran_node_list
        .0
        .iter()
        .filter_map(|item| match &item.amf_paging_target {
            ngap_gen::AMFPagingTarget::GlobalRANNodeID(id) => {
                domain_global_ran_node_id(id).map(RecommendedPagingTarget::RanNode)
            }
            ngap_gen::AMFPagingTarget::TAI(tai) => Some(RecommendedPagingTarget::Tai(
                plmn_of(&tai.plmn_identity),
                tai.tac
                    .0
                    .iter()
                    .fold(0u32, |tac, b| (tac << 8) | u32::from(*b)),
            )),
            #[allow(unreachable_patterns)]
            _ => None,
        })
        .collect()
}

/// #1442: a UE CONTEXT RELEASE COMPLETE carrying Information on Recommended
/// Cells and RAN Nodes for Paging (TS 38.413 §9.3.1.100), ENCODED BY NEXTGSIM:
/// its own `build_ue_context_release_complete` (nextgsim
/// `nextgsim-ngap/src/procedures/ue_context_release.rs`, at 486ee47) with the
/// IE appended through nextgsim's generated types and its `encode_ngap_pdu`.
/// The bytes are checked in as captured, so this pins the decode against the
/// other codebase's encoder rather than against this one's.
///
/// Content, in the §9.3.1.71/.101 order (F3 of the #462 plan): AMF UE NGAP ID
/// 7, RAN UE NGAP ID 3; cells NR CGI 001/01 NCI 0x10 (visited, 30 s) then NCI
/// 0x20 (non-visited); RAN nodes gNB 1 (visited) then gNB 2 (non-visited),
/// both PLMN 001/01 with a 32-bit gNB ID.
#[cfg(test)]
pub(crate) const NEXTGSIM_RELEASE_COMPLETE_WITH_RECOMMENDATION: [u8; 63] = [
    0x20, 0x29, 0x00, 0x3b, 0x00, 0x00, 0x03, 0x00, 0x0a, 0x40, 0x02, 0x00, 0x07, 0x00, 0x55, 0x40,
    0x02, 0x00, 0x03, 0x00, 0x20, 0x40, 0x28, 0x01, 0x40, 0x00, 0xf1, 0x10, 0x00, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x1e, 0x00, 0x00, 0xf1, 0x10, 0x00, 0x00, 0x00, 0x02, 0x00, 0x40, 0x00, 0x00, 0xf1,
    0x10, 0x50, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0xf1, 0x10, 0x50, 0x00, 0x00, 0x00, 0x02,
];

/// Decode a UE Context Release Complete (gNB -> AMF, TS 38.413 §9.2.2.6) with
/// the GENERATED codec (#417 stage 4), applying the §10.3.4.2 rules for a
/// RESPONSE message.
///
/// The hand-written parser this replaced refused the message on a missing ID,
/// on an IE marked "reject" it did not comprehend, and on the optional PDU
/// Session Resource List, which it did not comprehend and which carries
/// criticality reject -- each of which made the AMF fall back to supervising
/// every UE of the association. Every message it accepted decodes identically:
/// `ue_context_release_complete_decodes_the_derived_octets`.
pub fn decode_ue_context_release_complete_asn1(data: &[u8]) -> UeContextReleaseCompleteDecode {
    use ngap_gen::{SuccessfulOutcomeValue, UEContextReleaseCompleteProtocolIEs_EntryValue as Ie};
    use UeContextReleaseCompleteDecode::{Complete, Failed, Undecodable};

    let (pdu, unknown) = match nextgcore_ngap_gen::decode_with_unknown_ies(data) {
        Ok(decoded) => decoded,
        Err(e) => {
            log::warn!("Failed to decode UE Context Release Complete: {e:?}");
            return Undecodable;
        }
    };
    let ngap_gen::NGAP_PDU::SuccessfulOutcome(ngap_gen::SuccessfulOutcome {
        criticality,
        value: SuccessfulOutcomeValue::Id_UEContextRelease(complete),
        ..
    }) = pdu
    else {
        log::warn!("Expected UeContextReleaseComplete");
        return Undecodable;
    };
    let Some((reject, notify)) = classify_unknown_ies(&unknown, "UE Context Release Complete")
    else {
        return Undecodable;
    };
    if !reject.is_empty() {
        return Failed(reject);
    }

    let mut amf_ue_ngap_id = None;
    let mut ran_ue_ngap_id = None;
    let mut recommended_paging = None;
    for entry in complete.protocol_i_es.0 {
        match entry.value {
            Ie::Id_AMF_UE_NGAP_ID(v) => amf_ue_ngap_id = Some(v.0),
            Ie::Id_RAN_UE_NGAP_ID(v) => ran_ue_ngap_id = Some(v.0),
            // TS 38.413 §8.3.3.2: the AMF "shall, if supported, store it" (#1442).
            // Whether it is stored is the paging strategy's call, at the caller.
            Ie::Id_InfoOnRecommendedCellsAndRANNodesForPaging(info) => {
                recommended_paging = Some(recommended_paging_targets(&info));
            }
            // Comprehended, and not used by the AMF.
            Ie::Id_UserLocationInformation(_)
            | Ie::Id_PDUSessionResourceListCxtRelCpl(_)
            | Ie::Id_CriticalityDiagnostics(_)
            | Ie::Id_PagingAssisDataforCEcapabUE(_) => {}
        }
    }
    let error_indication = if notify.is_empty() {
        None
    } else {
        Some(CriticalityErrorIndication {
            amf_ue_ngap_id,
            ran_ue_ngap_id,
            cause_protocol: ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_IGNORE_AND_NOTIFY,
            procedure: ReportedProcedure {
                procedure_code: ngap_gen::ID_UE_CONTEXT_RELEASE,
                triggering_message: ngap_gen::TriggeringMessage::SUCCESSFUL_OUTCOME,
                procedure_criticality: criticality.0,
            },
            diagnostics: notify,
        })
    };
    Complete {
        amf_ue_ngap_id,
        ran_ue_ngap_id,
        recommended_paging,
        error_indication,
    }
}

/// How a received NG Reset is to be handled.
#[derive(Debug)]
pub enum NgResetDecode {
    /// Decoded; run the procedure and answer with an NG Reset Acknowledge.
    /// `notify` lists the not-comprehended IEs marked "ignore IE and notify
    /// sender", which -- NG Reset having a response message -- go in the
    /// Acknowledge's Criticality Diagnostics (§10.3.4.2).
    Proceed {
        /// The reset, as the handler consumes it. A missing or choice-extension
        /// Cause (mandatory, criticality ignore, §9.2.6.11) is ignored per
        /// §10.3.5 and comes back as misc/unspecified.
        reset: NgReset,
        /// Diagnostics for the Acknowledge.
        notify: Vec<IeDiagnostic>,
    },
    /// A not-comprehended IE marked "reject", or a missing Reset Type
    /// (criticality reject): none of the reset may be executed, and -- the
    /// procedure having no unsuccessful outcome -- it is terminated with an
    /// Error Indication (§10.3.4.2, §10.3.5).
    Reject(CriticalityErrorIndication),
    /// Not decodable.
    Undecodable,
}

/// Decode an NG Reset (TS 38.413 §9.2.6.11) with the GENERATED codec (#417),
/// applying §10.3.4.2 and §10.3.5.
///
/// The hand-written parser this replaced refused the whole message on any
/// not-comprehended IE, whatever its criticality, so the gNB's reset was never
/// executed and never acknowledged. A hand-derived reset reads back to the
/// reset sent: `ng_reset_decodes_to_the_reset_sent`.
pub fn decode_ng_reset_asn1(data: &[u8]) -> NgResetDecode {
    use ngap_gen::{InitiatingMessageValue, NGResetProtocolIEs_EntryValue as Ie};
    use NgResetDecode::{Proceed, Reject, Undecodable};

    let (pdu, unknown) = match nextgcore_ngap_gen::decode_with_unknown_ies(data) {
        Ok(decoded) => decoded,
        Err(e) => {
            log::warn!("Failed to decode NG Reset: {e:?}");
            return Undecodable;
        }
    };
    let ngap_gen::NGAP_PDU::InitiatingMessage(ngap_gen::InitiatingMessage {
        criticality,
        value: InitiatingMessageValue::Id_NGReset(reset),
        ..
    }) = pdu
    else {
        log::warn!("Expected NGReset");
        return Undecodable;
    };
    let Some((mut reject, notify)) = classify_unknown_ies(&unknown, "NG Reset") else {
        return Undecodable;
    };

    let mut cause = None;
    let mut reset_type = None;
    for entry in reset.protocol_i_es.0 {
        match entry.value {
            Ie::Id_Cause(v) => cause = cause_pair(&v),
            Ie::Id_ResetType(v) => {
                reset_type = Some(match v {
                    ngap_gen::ResetType::NG_Interface(_) => ResetType::NgInterface,
                    ngap_gen::ResetType::PartOfNG_Interface(list) => ResetType::PartOfNgInterface(
                        list.0
                            .into_iter()
                            .map(|item| UeAssociatedLogicalNgConnectionItem {
                                amf_ue_ngap_id: item.amf_ue_ngap_id.map(|id| id.0),
                                ran_ue_ngap_id: item.ran_ue_ngap_id.map(|id| id.0),
                            })
                            .collect(),
                    ),
                    // The choice extension's object set is empty, so its open
                    // type cannot be decoded and never gets here.
                    ngap_gen::ResetType::Choice_Extensions(_) => {
                        log::warn!("NG Reset Type is a choice extension");
                        return Undecodable;
                    }
                })
            }
        }
    }
    if reset_type.is_none() {
        reject.push(IeDiagnostic {
            ie_id: ngap_gen::ID_RESET_TYPE,
            criticality: ngap_gen::Criticality::REJECT,
            type_of_error: ngap_gen::TypeOfError::MISSING,
        });
    }
    let (Some(reset_type), true) = (reset_type, reject.is_empty()) else {
        return Reject(CriticalityErrorIndication {
            amf_ue_ngap_id: None,
            ran_ue_ngap_id: None,
            cause_protocol: ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_REJECT,
            procedure: ReportedProcedure {
                procedure_code: ngap_gen::ID_NG_RESET,
                triggering_message: ngap_gen::TriggeringMessage::INITIATING_MESSAGE,
                procedure_criticality: criticality.0,
            },
            diagnostics: reject,
        });
    };
    let cause = match cause {
        Some((group, value)) => build_cause(group, value),
        None => {
            log::warn!("NG Reset carries no usable Cause; resetting anyway");
            Cause::Misc(CauseMisc::Unspecified)
        }
    };
    Proceed {
        reset: NgReset { cause, reset_type },
        notify,
    }
}

/// Build an NG Reset Acknowledge (TS 38.413 §9.2.6.12) with the GENERATED
/// codec (#417).
///
/// `connections` echoes the UE-associated logical NG-connection list of a
/// partial NG Reset (§8.7.4.2.2); `None` for a full reset. `notify` is the
/// reset's "ignore IE and notify sender" IEs, reported in the Criticality
/// Diagnostics (§10.3.4.2); empty for none. Pinned against a hand derivation:
/// `ng_reset_acknowledge_matches_the_derivation`.
pub fn build_ng_reset_acknowledge_asn1(
    connections: Option<Vec<UeAssociatedLogicalNgConnectionItem>>,
    notify: &[IeDiagnostic],
) -> Option<Vec<u8>> {
    use ngap_gen::{
        NGResetAcknowledge, NGResetAcknowledgeProtocolIEs,
        NGResetAcknowledgeProtocolIEs_Entry as Entry,
        NGResetAcknowledgeProtocolIEs_EntryValue as Ie, ProtocolIE_ID, NGAP_PDU,
    };

    let ignore = ngap_gen::Criticality(ngap_gen::Criticality::IGNORE);
    let mut ies = Vec::new();
    if let Some(connections) = connections {
        ies.push(Entry {
            id: ProtocolIE_ID(ngap_gen::ID_UE_ASSOCIATED_LOGICAL_NG_CONNECTION_LIST),
            criticality: ignore.clone(),
            value: Ie::Id_UE_associatedLogicalNG_connectionList(
                ngap_gen::UE_associatedLogicalNG_connectionList(
                    connections
                        .into_iter()
                        .map(|item| ngap_gen::UE_associatedLogicalNG_connectionItem {
                            amf_ue_ngap_id: item.amf_ue_ngap_id.map(ngap_gen::AMF_UE_NGAP_ID),
                            ran_ue_ngap_id: item.ran_ue_ngap_id.map(ngap_gen::RAN_UE_NGAP_ID),
                            ie_extensions: None,
                        })
                        .collect(),
                ),
            ),
        });
    }
    if !notify.is_empty() {
        ies.push(Entry {
            id: ProtocolIE_ID(ngap_gen::ID_CRITICALITY_DIAGNOSTICS),
            criticality: ignore,
            value: Ie::Id_CriticalityDiagnostics(generated_criticality_diagnostics(notify)),
        });
    }
    let pdu = NGAP_PDU::SuccessfulOutcome(ngap_gen::SuccessfulOutcome {
        procedure_code: ngap_gen::ProcedureCode(ngap_gen::ID_NG_RESET),
        criticality: ngap_gen::Criticality(ngap_gen::Criticality::REJECT),
        value: ngap_gen::SuccessfulOutcomeValue::Id_NGReset(NGResetAcknowledge {
            protocol_i_es: NGResetAcknowledgeProtocolIEs(ies),
        }),
    });
    match nextgcore_ngap_gen::encode(&pdu) {
        Ok(bytes) => {
            log::debug!("Built NG Reset Acknowledge: {} bytes", bytes.len());
            Some(bytes)
        }
        Err(e) => {
            log::error!("Failed to encode NG Reset Acknowledge: {e:?}");
            None
        }
    }
}

/// Build an AMF-initiated OVERLOAD START (TS 38.413 §9.2.6.10) carrying a
/// percentage traffic-load reduction request, with the GENERATED codec (#417).
///
/// AMF Traffic Load Reduction Indication is INTEGER (1..99), criticality
/// ignore; `reduce_percent` is clamped into that range, as the hand-written
/// builder did. Pinned against a hand derivation over 0..=255:
/// `overload_matches_the_derivation`.
pub fn build_overload_start_asn1(reduce_percent: u8) -> Option<Vec<u8>> {
    use ngap_gen::{
        OverloadStart, OverloadStartProtocolIEs, OverloadStartProtocolIEs_Entry as Entry,
        OverloadStartProtocolIEs_EntryValue as Ie, ProtocolIE_ID, NGAP_PDU,
    };
    let pdu = NGAP_PDU::InitiatingMessage(ngap_gen::InitiatingMessage {
        procedure_code: ngap_gen::ProcedureCode(ngap_gen::ID_OVERLOAD_START),
        criticality: ngap_gen::Criticality(ngap_gen::Criticality::IGNORE),
        value: ngap_gen::InitiatingMessageValue::Id_OverloadStart(OverloadStart {
            protocol_i_es: OverloadStartProtocolIEs(vec![Entry {
                id: ProtocolIE_ID(ngap_gen::ID_AMF_TRAFFIC_LOAD_REDUCTION_INDICATION),
                criticality: ngap_gen::Criticality(ngap_gen::Criticality::IGNORE),
                value: Ie::Id_AMFTrafficLoadReductionIndication(
                    ngap_gen::TrafficLoadReductionIndication(reduce_percent.clamp(1, 99)),
                ),
            }]),
        }),
    });
    match nextgcore_ngap_gen::encode(&pdu) {
        Ok(bytes) => Some(bytes),
        Err(e) => {
            log::error!("Failed to encode OverloadStart: {e:?}");
            None
        }
    }
}

/// Build an AMF-initiated OVERLOAD STOP (TS 38.413 §9.2.6.11), with the
/// GENERATED codec (#417). OverloadStopIEs is an empty, extensible object set,
/// so the message is an empty IE container under procedure criticality reject.
pub fn build_overload_stop_asn1() -> Option<Vec<u8>> {
    let pdu = ngap_gen::NGAP_PDU::InitiatingMessage(ngap_gen::InitiatingMessage {
        procedure_code: ngap_gen::ProcedureCode(ngap_gen::ID_OVERLOAD_STOP),
        criticality: ngap_gen::Criticality(ngap_gen::Criticality::REJECT),
        value: ngap_gen::InitiatingMessageValue::Id_OverloadStop(ngap_gen::OverloadStop {
            protocol_i_es: ngap_gen::OverloadStopProtocolIEs(Vec::new()),
        }),
    });
    match nextgcore_ngap_gen::encode(&pdu) {
        Ok(bytes) => Some(bytes),
        Err(e) => {
            log::error!("Failed to encode OverloadStop: {e:?}");
            None
        }
    }
}

/// Whether `name` can be an `AMFName` (TS 38.413 §9.3.3.21): a PrintableString of 1 to 150
/// characters.
pub fn is_amf_name(name: &str) -> bool {
    (1..=150).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" '()+,-./:=?".contains(&b))
}

/// Build an AMF STATUS INDICATION (TS 38.413 §9.2.6.10) that names `guamis` as unavailable, each
/// with the AMF that takes it over when there is one.
pub fn build_amf_status_indication(
    guamis: &[crate::context::Guami],
    backup_amf_name: Option<&str>,
) -> Option<Vec<u8>> {
    use ngap_gen::{
        AMFStatusIndication, AMFStatusIndicationProtocolIEs,
        AMFStatusIndicationProtocolIEs_Entry as Entry,
        AMFStatusIndicationProtocolIEs_EntryValue as Ie, UnavailableGUAMIItem,
        UnavailableGUAMIList,
    };
    let items = guamis
        .iter()
        .map(|guami| UnavailableGUAMIItem {
            guami: generated_guami(guami),
            timer_approach_for_guami_removal: None,
            backup_amf_name: backup_amf_name.map(|name| ngap_gen::AMFName(name.to_string())),
            ie_extensions: None,
        })
        .collect();
    let pdu = ngap_gen::NGAP_PDU::InitiatingMessage(ngap_gen::InitiatingMessage {
        procedure_code: ngap_gen::ProcedureCode(ngap_gen::ID_AMF_STATUS_INDICATION),
        criticality: ngap_gen::Criticality(ngap_gen::Criticality::IGNORE),
        value: ngap_gen::InitiatingMessageValue::Id_AMFStatusIndication(AMFStatusIndication {
            protocol_i_es: AMFStatusIndicationProtocolIEs(vec![Entry {
                id: ngap_gen::ProtocolIE_ID(ngap_gen::ID_UNAVAILABLE_GUAMI_LIST),
                criticality: ngap_gen::Criticality(ngap_gen::Criticality::REJECT),
                value: Ie::Id_UnavailableGUAMIList(UnavailableGUAMIList(items)),
            }]),
        }),
    });
    match nextgcore_ngap_gen::encode(&pdu) {
        Ok(bytes) => Some(bytes),
        Err(e) => {
            log::error!("Failed to encode AMF Status Indication: {e:?}");
            None
        }
    }
}

/// An AMF-context GUAMI as the generated one.
fn generated_guami(guami: &crate::context::Guami) -> ngap_gen::GUAMI {
    ngap_gen::GUAMI {
        plmn_identity: plmn_identity(&guami.plmn_id),
        amf_region_id: ngap_gen::AMFRegionID(low_bits(u64::from(guami.amf_id.region), 8)),
        amf_set_id: ngap_gen::AMFSetID(low_bits(u64::from(guami.amf_id.set), 10)),
        amf_pointer: ngap_gen::AMFPointer(low_bits(u64::from(guami.amf_id.pointer), 6)),
        ie_extensions: None,
    }
}

/// What an UPLINK RAN CONFIGURATION TRANSFER (TS 38.413 §9.2.7.1) is to the AMF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UplinkRanConfigurationTransferDecode {
    /// Relay `son_transfer`.
    Proceed {
        /// The value of the SON Configuration Transfer IE, as it came.
        son_transfer: Option<Vec<u8>>,
        /// It carries a transfer towards EPS.
        other: bool,
        /// The report of "ignore IE and notify sender" IEs.
        error_indication: Option<CriticalityErrorIndication>,
    },
    /// An IE marked "reject" is not comprehended (§10.3.4.2).
    Reject(CriticalityErrorIndication),
    /// The framing of the message does not parse.
    Undecodable,
}

/// Read an UPLINK RAN CONFIGURATION TRANSFER. "The AMF does not interpret the transferred RAN
/// configuration information" (§8.8.1.1): only the framing of its IEs is read, so contents of a
/// later release pass.
pub fn decode_uplink_ran_configuration_transfer(
    data: &[u8],
) -> UplinkRanConfigurationTransferDecode {
    use UplinkRanConfigurationTransferDecode::{Proceed, Reject, Undecodable};
    let Some(ies) = protocol_ies(data) else {
        return Undecodable;
    };
    let (mut son_transfer, mut other) = (None, false);
    let (mut reject, mut notify) = (Vec::new(), Vec::new());
    for (id, criticality, value) in ies {
        match id {
            ngap_gen::ID_SON_CONFIGURATION_TRANSFER_UL => {
                son_transfer.get_or_insert(value.to_vec());
            }
            ngap_gen::ID_ENDC_SON_CONFIGURATION_TRANSFER_UL
            | ngap_gen::ID_INTERSYSTEM_SON_CONFIGURATION_TRANSFER_UL => other = true,
            _ => {
                let not_understood = IeDiagnostic {
                    ie_id: id,
                    criticality,
                    type_of_error: ngap_gen::TypeOfError::NOT_UNDERSTOOD,
                };
                match criticality {
                    ngap_gen::Criticality::REJECT => reject.push(not_understood),
                    ngap_gen::Criticality::NOTIFY => notify.push(not_understood),
                    _ => {}
                }
            }
        }
    }
    let report = |cause_protocol, diagnostics| {
        handover_report(
            ngap_gen::ID_UPLINK_RAN_CONFIGURATION_TRANSFER,
            ngap_gen::TriggeringMessage::INITIATING_MESSAGE,
            data[2] >> 6,
            (None, None),
            cause_protocol,
            diagnostics,
        )
    };
    if !reject.is_empty() {
        return Reject(report(
            ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_REJECT,
            reject,
        ));
    }
    Proceed {
        son_transfer,
        other,
        error_indication: (!notify.is_empty()).then(|| {
            report(
                ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_IGNORE_AND_NOTIFY,
                notify,
            )
        }),
    }
}

/// The RAN node a SON Configuration Transfer is for (TS 38.413 §9.3.3.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SonTransferTarget {
    /// The Global RAN Node ID.
    Node(GlobalRanNodeId),
    /// The gNB of this NR cell. §8.8.1.2: with an NR CGI "the AMF shall, if supported, ignore
    /// the Global RAN Node ID IE".
    NrCell {
        /// The PLMN of the cell, as on the wire.
        plmn: [u8; 3],
        /// The NR Cell Identity, 36 bits.
        nci: u64,
    },
}

/// Whom the SON Configuration Transfer IE value `son_transfer` is for; `None` when that does
/// not decode or is no gNB or ng-eNB.
pub fn son_transfer_target(son_transfer: &[u8]) -> Option<SonTransferTarget> {
    use ngap_gen::TargetRANNodeID_SONIE_Extensions_EntryExtensionValue::Id_NR_CGI;
    let (transfer, _) = nextgcore_ngap_gen::decode_contained_with_unknown_ies::<
        ngap_gen::SONConfigurationTransfer,
    >(son_transfer)
    .map_err(|e| log::debug!("SON Configuration Transfer: {e:?}"))
    .ok()?;
    let target = transfer.target_ran_node_id_son;
    let extensions = target.ie_extensions.map(|e| e.0).unwrap_or_default();
    if let Some(entry) = extensions.into_iter().next() {
        let Id_NR_CGI(cgi) = entry.extension_value;
        return Some(SonTransferTarget::NrCell {
            plmn: cgi.plmn_identity.0.as_slice().try_into().ok()?,
            nci: cgi
                .nr_cell_identity
                .0
                .iter()
                .fold(0, |v, bit| (v << 1) | u64::from(*bit)),
        });
    }
    domain_global_ran_node_id(&target.global_ran_node_id).map(SonTransferTarget::Node)
}

/// Build a DOWNLINK RAN CONFIGURATION TRANSFER (TS 38.413 §9.2.7.2) around the SON Configuration
/// Transfer IE value `son_transfer`, whose octets are not touched. `None` for one of 16 KiB or
/// more, whose length would need fragments (X.691 §11.9.3.8).
pub fn build_downlink_ran_configuration_transfer(son_transfer: &[u8]) -> Option<Vec<u8>> {
    let ignore = ngap_gen::Criticality::IGNORE << 6;
    // The message SEQUENCE without extensions, with one IE.
    let mut message = vec![0x00, 0x00, 0x01];
    message.extend_from_slice(&ngap_gen::ID_SON_CONFIGURATION_TRANSFER_DL.to_be_bytes());
    message.push(ignore);
    push_aper_open_type(&mut message, son_transfer)?;
    let mut pdu = vec![
        0x00,
        ngap_gen::ID_DOWNLINK_RAN_CONFIGURATION_TRANSFER,
        ignore,
    ];
    push_aper_open_type(&mut pdu, &message)?;
    Some(pdu)
}

/// `pdu`, a DOWNLINK NAS TRANSPORT or INITIAL CONTEXT SETUP REQUEST, with the Old AMF IE `name`
/// at its place in the object set, after the two UE IDs (TS 38.413 §9.2.5.2, §9.2.2.1).
pub(crate) fn with_old_amf(pdu: Vec<u8>, name: &str) -> Vec<u8> {
    insert_old_amf(&pdu, name).unwrap_or_else(|| {
        log::error!("The Old AMF IE cannot be added to a message for the gNB");
        pdu
    })
}

fn insert_old_amf(pdu: &[u8], name: &str) -> Option<Vec<u8>> {
    use ngap_gen::InitiatingMessageValue as Value;
    const AT: usize = 2;
    let id = ngap_gen::ProtocolIE_ID(ngap_gen::ID_OLD_AMF);
    let criticality = ngap_gen::Criticality(ngap_gen::Criticality::REJECT);
    let name = ngap_gen::AMFName(name.to_string());
    let mut decoded = nextgcore_ngap_gen::decode(pdu).ok()?;
    let ngap_gen::NGAP_PDU::InitiatingMessage(message) = &mut decoded else {
        return None;
    };
    match &mut message.value {
        Value::Id_DownlinkNASTransport(message) => message.protocol_i_es.0.insert(
            AT,
            ngap_gen::DownlinkNASTransportProtocolIEs_Entry {
                id,
                criticality,
                value: ngap_gen::DownlinkNASTransportProtocolIEs_EntryValue::Id_OldAMF(name),
            },
        ),
        Value::Id_InitialContextSetup(message) => message.protocol_i_es.0.insert(
            AT,
            ngap_gen::InitialContextSetupRequestProtocolIEs_Entry {
                id,
                criticality,
                value: ngap_gen::InitialContextSetupRequestProtocolIEs_EntryValue::Id_OldAMF(name),
            },
        ),
        _ => return None,
    }
    nextgcore_ngap_gen::encode(&decoded).ok()
}

/// `pdu`, a PAGING or INITIAL CONTEXT SETUP REQUEST, with the UE Radio Capability for Paging
/// `capability` (the IE value octet for octet, #2687) at its place in the object set. `pdu` as
/// it is when there is none, or when the two do not go into one message.
pub fn with_paging_capability(pdu: Vec<u8>, capability: &[u8]) -> Vec<u8> {
    if capability.is_empty() {
        return pdu;
    }
    insert_paging_capability(&pdu, capability).unwrap_or_else(|| {
        log::warn!(
            "UE Radio Capability for Paging not added to a message of {} octets",
            pdu.len()
        );
        pdu
    })
}

/// `pdu`, a PAGING, with NR Paging eDRX Information (TS 38.413 §9.3.1.227, #3632). It is
/// behind all the IEs that this AMF sends.
pub fn with_extended_drx(pdu: Vec<u8>, drx: crate::extended_drx::ExtendedDrx) -> Vec<u8> {
    let (cycle, window) = drx.for_ngap();
    let information = ngap_gen::NR_PagingeDRXInformation {
        nr_paging_e_drx_cycle: ngap_gen::NR_Paging_eDRX_Cycle(cycle),
        nr_paging_time_window: window.map(ngap_gen::NR_Paging_Time_Window),
        ie_extensions: None,
    };
    let with = nextgcore_ngap_gen::encode_contained(&information)
        .ok()
        .and_then(|value| {
            let id = ngap_gen::ID_NR_PAGINGE_DRX_INFORMATION;
            insert_ie(&pdu, (id, &value), |ies| Some(ies.len()))
        });
    with.unwrap_or_else(|| {
        log::warn!("NR Paging eDRX Information not added to a PAGING");
        pdu
    })
}

type RawIe<'a> = (u16, u8, &'a [u8]);

fn insert_paging_capability(pdu: &[u8], capability: &[u8]) -> Option<Vec<u8>> {
    // The IEs that the AMF can send before it: TS 38.413 §9.4.4, InitialContextSetupRequestIEs
    // and PagingIEs. The first of each is mandatory.
    const BEFORE: [u16; 8] = [
        ngap_gen::ID_SECURITY_KEY,
        ngap_gen::ID_MOBILITY_RESTRICTION_LIST,
        ngap_gen::ID_UE_RADIO_CAPABILITY,
        ngap_gen::ID_INDEX_TO_RFSP,
        ngap_gen::ID_MASKED_IMEISV,
        ngap_gen::ID_NAS_PDU,
        ngap_gen::ID_TAI_LIST_FOR_PAGING,
        ngap_gen::ID_PAGING_PRIORITY,
    ];
    let id = ngap_gen::ID_UE_RADIO_CAPABILITY_FOR_PAGING;
    insert_ie(pdu, (id, capability), |ies| {
        Some(ies.iter().rposition(|(id, ..)| BEFORE.contains(id))? + 1)
    })
}

/// `pdu` with the IE `id`, of criticality ignore, at the position that `at` gives.
fn insert_ie(
    pdu: &[u8],
    (id, value): (u16, &[u8]),
    at: impl Fn(&[RawIe]) -> Option<usize>,
) -> Option<Vec<u8>> {
    let mut ies = protocol_ies(pdu)?;
    ies.insert(at(&ies)?, (id, ngap_gen::Criticality::IGNORE, value));
    let mut message = vec![0x00];
    message.extend_from_slice(&u16::try_from(ies.len()).ok()?.to_be_bytes());
    for (id, criticality, value) in ies {
        message.extend_from_slice(&id.to_be_bytes());
        message.push(criticality << 6);
        push_aper_open_type(&mut message, value)?;
    }
    let mut out = pdu.get(..3)?.to_vec();
    push_aper_open_type(&mut out, &message)?;
    Some(out)
}

/// Append `value` as an open type: its length ([`aper_length`]), then its octets.
fn push_aper_open_type(out: &mut Vec<u8>, value: &[u8]) -> Option<()> {
    match value.len() {
        len @ 0..=0x7f => out.push(len as u8),
        len @ 0x80..=0x3fff => out.extend_from_slice(&(0x8000 | len as u16).to_be_bytes()),
        _ => return None,
    }
    out.extend_from_slice(value);
    Some(())
}

/// The hand-written Cause a generated one maps to; misc/unspecified for a
/// choice extension, which has no group.
fn domain_cause(cause: &ngap_gen::Cause) -> Cause {
    match cause_pair(cause) {
        Some((group, value)) => build_cause(group, value),
        None => Cause::Misc(CauseMisc::Unspecified),
    }
}

/// The [`CriticalityErrorIndication`] reporting `diagnostics` of a received
/// handover-family message.
fn handover_report(
    procedure_code: u8,
    triggering_message: u8,
    procedure_criticality: u8,
    ids: (Option<u64>, Option<u32>),
    cause_protocol: u8,
    diagnostics: Vec<IeDiagnostic>,
) -> CriticalityErrorIndication {
    CriticalityErrorIndication {
        amf_ue_ngap_id: ids.0,
        ran_ue_ngap_id: ids.1,
        cause_protocol,
        procedure: ReportedProcedure {
            procedure_code,
            triggering_message,
            procedure_criticality,
        },
        diagnostics,
    }
}

/// Decode a HANDOVER CANCEL (TS 38.413 §9.2.3.8) with the GENERATED codec
/// (#417), applying §10.3.4.2/§10.3.5. Both UE NGAP IDs are mandatory with
/// criticality reject; Cause is criticality ignore. The procedure has a
/// response (HANDOVER CANCEL ACKNOWLEDGE) and no unsuccessful outcome: a
/// "notify" IE comes back in `error_indication` for the caller to report in
/// the Acknowledge's Criticality Diagnostics, and a "reject" one terminates
/// the procedure with an Error Indication.
pub fn decode_handover_cancel_asn1(data: &[u8]) -> NasTransportDecode<HandoverCancel> {
    use ngap_gen::HandoverCancelProtocolIEs_EntryValue as Ie;
    let Some((criticality, ies, mut reject, notify)) =
        decode_initiating(data, "Handover Cancel", |v| match v {
            ngap_gen::InitiatingMessageValue::Id_HandoverCancel(m) => Some(m.protocol_i_es.0),
            _ => None,
        })
    else {
        return NasTransportDecode::Undecodable;
    };
    let (mut amf, mut ran, mut cause) = (None, None, None);
    for entry in ies {
        match entry.value {
            Ie::Id_AMF_UE_NGAP_ID(v) => amf = Some(v.0),
            Ie::Id_RAN_UE_NGAP_ID(v) => ran = Some(v.0),
            Ie::Id_Cause(v) => cause = Some(domain_cause(&v)),
        }
    }
    if amf.is_none() {
        reject.push(missing_ie(ngap_gen::ID_AMF_UE_NGAP_ID));
    }
    if ran.is_none() {
        reject.push(missing_ie(ngap_gen::ID_RAN_UE_NGAP_ID));
    }
    let report = |cause_protocol, diagnostics| {
        handover_report(
            ngap_gen::ID_HANDOVER_CANCEL,
            ngap_gen::TriggeringMessage::INITIATING_MESSAGE,
            criticality,
            (amf, ran),
            cause_protocol,
            diagnostics,
        )
    };
    let (Some(amf_ue_ngap_id), Some(ran_ue_ngap_id), true) = (amf, ran, reject.is_empty()) else {
        return NasTransportDecode::Reject(report(
            ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_REJECT,
            reject,
        ));
    };
    NasTransportDecode::Proceed {
        message: HandoverCancel {
            amf_ue_ngap_id,
            ran_ue_ngap_id,
            cause: cause.unwrap_or(Cause::Misc(CauseMisc::Unspecified)),
        },
        error_indication: (!notify.is_empty()).then(|| {
            report(
                ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_IGNORE_AND_NOTIFY,
                notify,
            )
        }),
    }
}

/// Decode a HANDOVER NOTIFY (TS 38.413 §9.2.3.7) with the GENERATED codec
/// (#417), applying §10.3.4.2/§10.3.5 for a procedure with no response: both
/// UE NGAP IDs are criticality reject, so their absence -- like a
/// not-comprehended "reject" IE -- terminates it with an Error Indication;
/// User Location Information is criticality ignore, so an absent or
/// non-3GPP one is ignored and comes back as `None`.
pub fn decode_handover_notify_asn1(
    data: &[u8],
) -> NasTransportDecode<(u64, u32, Option<UserLocationInformation>)> {
    use ngap_gen::HandoverNotifyProtocolIEs_EntryValue as Ie;
    let Some((criticality, ies, mut reject, notify)) =
        decode_initiating(data, "Handover Notify", |v| match v {
            ngap_gen::InitiatingMessageValue::Id_HandoverNotification(m) => Some(m.protocol_i_es.0),
            _ => None,
        })
    else {
        return NasTransportDecode::Undecodable;
    };
    let (mut amf, mut ran, mut uli) = (None, None, None);
    for entry in ies {
        match entry.value {
            Ie::Id_AMF_UE_NGAP_ID(v) => amf = Some(v.0),
            Ie::Id_RAN_UE_NGAP_ID(v) => ran = Some(v.0),
            Ie::Id_UserLocationInformation(v) => uli = domain_user_location(&v),
            // Comprehended; the AMF does not act on it.
            Ie::Id_NotifySourceNGRANNode(_) => {}
        }
    }
    if amf.is_none() {
        reject.push(missing_ie(ngap_gen::ID_AMF_UE_NGAP_ID));
    }
    if ran.is_none() {
        reject.push(missing_ie(ngap_gen::ID_RAN_UE_NGAP_ID));
    }
    let report = |cause_protocol, diagnostics| {
        handover_report(
            ngap_gen::ID_HANDOVER_NOTIFICATION,
            ngap_gen::TriggeringMessage::INITIATING_MESSAGE,
            criticality,
            (amf, ran),
            cause_protocol,
            diagnostics,
        )
    };
    let (Some(amf_ue_ngap_id), Some(ran_ue_ngap_id), true) = (amf, ran, reject.is_empty()) else {
        return NasTransportDecode::Reject(report(
            ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_REJECT,
            reject,
        ));
    };
    NasTransportDecode::Proceed {
        message: (amf_ue_ngap_id, ran_ue_ngap_id, uli),
        error_indication: (!notify.is_empty()).then(|| {
            report(
                ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_IGNORE_AND_NOTIFY,
                notify,
            )
        }),
    }
}

/// The value of a BIT STRING as an unsigned integer, most significant bit first.
fn bits_value(bits: &bitvec::prelude::BitSlice<u8, bitvec::prelude::Msb0>) -> u32 {
    bits.iter().fold(0u32, |v, bit| (v << 1) | u32::from(*bit))
}

/// A generated NgENB-ID as the hand-written CHOICE, keeping which length the
/// gNB named (TS 38.413 §9.3.1.8); `None` for a choice extension.
fn ng_enb_id_variant(id: &ngap_gen::NgENB_ID) -> Option<crate::ngap_types::NgEnbId> {
    use crate::ngap_types::NgEnbId;
    Some(match id {
        ngap_gen::NgENB_ID::MacroNgENB_ID(b) => NgEnbId::Macro(bits_value(&b.0)),
        ngap_gen::NgENB_ID::ShortMacroNgENB_ID(b) => NgEnbId::ShortMacro(bits_value(&b.0)),
        ngap_gen::NgENB_ID::LongMacroNgENB_ID(b) => NgEnbId::LongMacro(bits_value(&b.0)),
        #[allow(unreachable_patterns)]
        _ => return None,
    })
}

/// The hand-written GlobalRanNodeId a generated GlobalRANNodeID maps to: a gNB or
/// an ng-eNB; `None` for an N3IWF or a choice extension, which a handover target
/// cannot be.
fn domain_global_ran_node_id(id: &ngap_gen::GlobalRANNodeID) -> Option<GlobalRanNodeId> {
    match id {
        ngap_gen::GlobalRANNodeID::GlobalGNB_ID(gnb) => {
            let bits = match &gnb.gnb_id {
                ngap_gen::GNB_ID::GNB_ID(bits) => bits,
                #[allow(unreachable_patterns)]
                _ => return None,
            };
            Some(GlobalRanNodeId::GlobalGnbId {
                plmn_identity: gnb.plmn_identity.0.as_slice().try_into().ok()?,
                gnb_id: bits_value(&bits.0),
                gnb_id_len: bits.0.len() as u8,
            })
        }
        ngap_gen::GlobalRANNodeID::GlobalNgENB_ID(enb) => Some(GlobalRanNodeId::GlobalNgEnbId {
            plmn_identity: enb.plmn_identity.0.as_slice().try_into().ok()?,
            ng_enb_id: ng_enb_id_variant(&enb.ng_enb_id)?,
        }),
        _ => None,
    }
}

/// The hand-written TargetId a generated TargetID maps to (TS 38.413 §9.3.1.25).
///
/// The hand-written decoder this replaces read `targeteNB-ID` wrongly: it took
/// three PLMN octets straight after the SEQUENCE preamble, skipping the
/// GlobalNgENB-ID's own extension and optional bits and its ngENB-ID CHOICE,
/// then 32 raw bits as the eNB id, then a 5GS TAI with a 3-octet TAC where
/// EPS-TAI has a 2-octet one. So a 5GS-to-EPS HANDOVER REQUIRED naming its
/// target as an eNB decoded to a garbage PLMN and eNB id, which the AMF then
/// relayed to the MME in the Forward Relocation's Target Identification. The
/// ngENB-ID keeps which of the three lengths the gNB named (#741), because TS
/// 29.274 §8.51 encodes a macro id under Target Type 1 and a short or long macro
/// id under Target Type 4.
fn domain_target_id(target: &ngap_gen::TargetID) -> Option<TargetId> {
    match target {
        ngap_gen::TargetID::TargetRANNodeID(t) => Some(TargetId::TargetRanNodeId {
            global_ran_node_id: domain_global_ran_node_id(&t.global_ran_node_id)?,
            selected_tai: TaiListItem {
                tai_plmn: t.selected_tai.plmn_identity.0.as_slice().try_into().ok()?,
                tai_tac: t.selected_tai.tac.0.as_slice().try_into().ok()?,
            },
        }),
        ngap_gen::TargetID::TargeteNB_ID(t) => Some(TargetId::TargetGlobalNgEnbId {
            plmn_identity: t.global_enb_id.plmn_identity.0.as_slice().try_into().ok()?,
            ng_enb_id: ng_enb_id_variant(&t.global_enb_id.ng_enb_id)?,
            selected_eps_tai: crate::ngap_types::EpsTai {
                plmn_identity: t
                    .selected_eps_tai
                    .plmn_identity
                    .0
                    .as_slice()
                    .try_into()
                    .ok()?,
                tac: t.selected_eps_tai.eps_tac.0.as_slice().try_into().ok()?,
            },
        }),
        #[allow(unreachable_patterns)]
        _ => None,
    }
}

/// A [`CriticalityErrorIndication`]'s report as the domain Criticality
/// Diagnostics a HANDOVER PREPARATION FAILURE carries.
pub fn domain_diagnostics(report: &CriticalityErrorIndication) -> CriticalityDiagnostics {
    CriticalityDiagnostics {
        procedure_code: Some(report.procedure.procedure_code),
        triggering_message: Some(report.procedure.triggering_message),
        procedure_criticality: Some(report.procedure.procedure_criticality),
        ies: report
            .diagnostics
            .iter()
            .map(|ie| IeCriticalityDiagnostics {
                ie_criticality: match ie.criticality {
                    ngap_gen::Criticality::REJECT => crate::ngap_types::Criticality::Reject,
                    ngap_gen::Criticality::IGNORE => crate::ngap_types::Criticality::Ignore,
                    _ => crate::ngap_types::Criticality::Notify,
                },
                ie_id: ie.ie_id,
                type_of_error: if ie.type_of_error == ngap_gen::TypeOfError::MISSING {
                    TypeOfError::Missing
                } else {
                    TypeOfError::NotUnderstood
                },
            })
            .collect(),
    }
}

/// The UE ids of a HANDOVER REQUIRED that is well formed but asks for a handover this
/// AMF cannot represent (#744): a HandoverType past the extension marker
/// (fivegs-to-utran) or a TargetID it has no value for (the choice extensions
/// targetRNC-ID / targetHomeENB-ID). `None` for anything else, including a PDU that
/// does not decode or does not name both UE ids.
///
/// [`decode_handover_required_asn1`] answers such a PDU `Undecodable`, which used to
/// produce an Error Indication with transfer-syntax-error: the wrong cause for a message
/// that decoded, and no HANDOVER PREPARATION FAILURE, so the source waited for
/// TNGRELOCprep (TS 38.413 §8.4.1.3). The handler uses this to answer the Failure.
pub fn handover_required_unsupported_target(data: &[u8]) -> Option<(u64, u32)> {
    use ngap_gen::HandoverRequiredProtocolIEs_EntryValue as Ie;
    let (pdu, _unknown) = nextgcore_ngap_gen::decode_with_unknown_ies(data).ok()?;
    let ngap_gen::NGAP_PDU::InitiatingMessage(m) = pdu else {
        return None;
    };
    let ngap_gen::InitiatingMessageValue::Id_HandoverPreparation(required) = m.value else {
        return None;
    };
    let (mut amf, mut ran, mut unsupported) = (None, None, false);
    for entry in required.protocol_i_es.0 {
        match entry.value {
            Ie::Id_AMF_UE_NGAP_ID(v) => amf = Some(v.0),
            Ie::Id_RAN_UE_NGAP_ID(v) => ran = Some(v.0),
            Ie::Id_HandoverType(v) => {
                unsupported |= !matches!(
                    v.0,
                    ngap_gen::HandoverType::INTRA5GS
                        | ngap_gen::HandoverType::FIVEGS_TO_EPS
                        | ngap_gen::HandoverType::EPS_TO_5GS
                )
            }
            Ie::Id_TargetID(v) => unsupported |= domain_target_id(&v).is_none(),
            _ => {}
        }
    }
    unsupported.then_some((amf?, ran?))
}

/// Decode a HANDOVER REQUIRED (TS 38.413 §9.2.3.1) with the GENERATED codec
/// (#417), applying §10.3.4.2 and §10.3.5. Handover Preparation is a Class 1
/// procedure whose unsuccessful outcome is HANDOVER PREPARATION FAILURE, so a
/// not-comprehended "reject" IE, or a missing one of the six mandatory
/// criticality-reject IEs, comes back as `Reject` for the caller to answer
/// with that failure (or an Error Indication when the UE cannot be named); a
/// "notify" IE comes back in `error_indication`. Cause and Direct Forwarding
/// Path Availability are criticality ignore: a missing Cause is
/// misc/unspecified. A HandoverType or TargetID this AMF cannot represent (an N3IWF, a
/// choice extension) is `Undecodable` -- but only once the PDU has passed the
/// §10.3.4.2 / §10.3.5 checks, so a missing mandatory IE or a not-comprehended reject
/// IE is answered with abstract-syntax-error whatever the type or target (#844 review).
pub fn decode_handover_required_asn1(data: &[u8]) -> NasTransportDecode<HandoverRequired> {
    use ngap_gen::HandoverRequiredProtocolIEs_EntryValue as Ie;
    let Some((criticality, ies, mut reject, notify)) =
        decode_initiating(data, "Handover Required", |v| match v {
            ngap_gen::InitiatingMessageValue::Id_HandoverPreparation(m) => Some(m.protocol_i_es.0),
            _ => None,
        })
    else {
        return NasTransportDecode::Undecodable;
    };
    let (mut amf, mut ran, mut ho_type, mut cause, mut target) = (None, None, None, None, None);
    let (mut sessions, mut container, mut direct) = (None, None, None);
    // Present but not representable here (#744): decided after the abstract-syntax checks.
    let (mut ho_type_present, mut target_present, mut unsupported) = (false, false, false);
    for entry in ies {
        match entry.value {
            Ie::Id_AMF_UE_NGAP_ID(v) => amf = Some(v.0),
            Ie::Id_RAN_UE_NGAP_ID(v) => ran = Some(v.0),
            Ie::Id_HandoverType(v) => {
                ho_type_present = true;
                ho_type = match v.0 {
                    ngap_gen::HandoverType::INTRA5GS => Some(HandoverType::Intra5gs),
                    ngap_gen::HandoverType::FIVEGS_TO_EPS => Some(HandoverType::FivegsToEps),
                    ngap_gen::HandoverType::EPS_TO_5GS => Some(HandoverType::EpsTo5gs),
                    other => {
                        // 5GS-to-UTRAN and later: no hand-written value, as before.
                        log::warn!("Handover Required with an unsupported HandoverType {other}");
                        unsupported = true;
                        None
                    }
                }
            }
            Ie::Id_Cause(v) => cause = Some(domain_cause(&v)),
            Ie::Id_TargetID(v) => {
                target_present = true;
                match domain_target_id(&v) {
                    Some(t) => target = Some(t),
                    None => {
                        log::warn!("Handover Required names a target this AMF cannot represent");
                        unsupported = true;
                    }
                }
            }
            Ie::Id_DirectForwardingPathAvailability(_) => {
                direct =
                    Some(crate::ngap_types::DirectForwardingPathAvailability::DirectPathAvailable)
            }
            Ie::Id_PDUSessionResourceListHORqd(v) => {
                sessions = Some(
                    v.0.iter()
                        .map(|item| PduSessionResourceItemHoRqd {
                            pdu_session_id: item.pdu_session_id.0,
                            transfer: item.handover_required_transfer.0.clone(),
                        })
                        .collect::<Vec<_>>(),
                )
            }
            Ie::Id_SourceToTarget_TransparentContainer(v) => container = Some(v.0),
        }
    }
    for (present, id) in [
        (amf.is_some(), ngap_gen::ID_AMF_UE_NGAP_ID),
        (ran.is_some(), ngap_gen::ID_RAN_UE_NGAP_ID),
        (ho_type_present, ngap_gen::ID_HANDOVER_TYPE),
        (target_present, ngap_gen::ID_TARGET_ID),
        (
            sessions.is_some(),
            ngap_gen::ID_PDU_SESSION_RESOURCE_LIST_HO_RQD,
        ),
        (
            container.is_some(),
            ngap_gen::ID_SOURCE_TO_TARGET_TRANSPARENT_CONTAINER,
        ),
    ] {
        if !present {
            reject.push(missing_ie(id));
        }
    }
    let report = |cause_protocol, diagnostics| {
        handover_report(
            ngap_gen::ID_HANDOVER_PREPARATION,
            ngap_gen::TriggeringMessage::INITIATING_MESSAGE,
            criticality,
            (amf, ran),
            cause_protocol,
            diagnostics,
        )
    };
    if unsupported && reject.is_empty() {
        return NasTransportDecode::Undecodable;
    }
    let (
        Some(amf_ue_ngap_id),
        Some(ran_ue_ngap_id),
        Some(handover_type),
        Some(target_id),
        Some(pdu_session_list),
        Some(source_to_target_container),
        true,
    ) = (
        amf,
        ran,
        ho_type,
        target,
        sessions,
        container,
        reject.is_empty(),
    )
    else {
        return NasTransportDecode::Reject(report(
            ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_REJECT,
            reject,
        ));
    };
    NasTransportDecode::Proceed {
        message: HandoverRequired {
            amf_ue_ngap_id,
            ran_ue_ngap_id,
            handover_type,
            cause: cause.unwrap_or(Cause::Misc(CauseMisc::Unspecified)),
            target_id,
            pdu_session_list,
            source_to_target_container,
            direct_forwarding_path_availability: direct,
        },
        error_indication: (!notify.is_empty()).then(|| {
            report(
                ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_IGNORE_AND_NOTIFY,
                notify,
            )
        }),
    }
}

/// Decode a HANDOVER FAILURE (TS 38.413 §9.2.3.4) with the GENERATED codec
/// (#417). It is the unsuccessful outcome of Handover Resource Allocation, a
/// response: a not-comprehended "reject" IE means local error handling only
/// (§10.3.4.2), returned as `Reject` for the caller to drop; a "notify" one is
/// reported in an Error Indication. Every IE is criticality ignore, so a
/// missing AMF UE NGAP ID makes the failure unattributable (`Undecodable`)
/// and a missing Cause is misc/unspecified.
pub fn decode_handover_failure_asn1(data: &[u8]) -> NasTransportDecode<HandoverFailure> {
    use ngap_gen::HandoverFailureProtocolIEs_EntryValue as Ie;
    let (pdu, unknown) = match nextgcore_ngap_gen::decode_with_unknown_ies(data) {
        Ok(decoded) => decoded,
        Err(e) => {
            log::warn!("Failed to decode Handover Failure: {e:?}");
            return NasTransportDecode::Undecodable;
        }
    };
    let ngap_gen::NGAP_PDU::UnsuccessfulOutcome(ngap_gen::UnsuccessfulOutcome {
        criticality,
        value: ngap_gen::UnsuccessfulOutcomeValue::Id_HandoverResourceAllocation(failure),
        ..
    }) = pdu
    else {
        log::warn!("Expected HandoverFailure");
        return NasTransportDecode::Undecodable;
    };
    let Some((reject, notify)) = classify_unknown_ies(&unknown, "Handover Failure") else {
        return NasTransportDecode::Undecodable;
    };
    let (mut amf, mut cause, mut failure_container) = (None, None, None);
    for entry in failure.protocol_i_es.0 {
        match entry.value {
            Ie::Id_AMF_UE_NGAP_ID(v) => amf = Some(v.0),
            Ie::Id_Cause(v) => cause = Some(domain_cause(&v)),
            Ie::Id_TargettoSource_Failure_TransparentContainer(v) => failure_container = Some(v.0),
            Ie::Id_CriticalityDiagnostics(_) => {}
        }
    }
    let report = |cause_protocol, diagnostics| {
        handover_report(
            ngap_gen::ID_HANDOVER_RESOURCE_ALLOCATION,
            ngap_gen::TriggeringMessage::UNSUCCESSFUL_OUTCOME,
            criticality.0,
            (amf, None),
            cause_protocol,
            diagnostics,
        )
    };
    if !reject.is_empty() {
        return NasTransportDecode::Reject(report(
            ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_REJECT,
            reject,
        ));
    }
    let Some(amf_ue_ngap_id) = amf else {
        log::warn!("Handover Failure carries no AMF UE NGAP ID");
        return NasTransportDecode::Undecodable;
    };
    NasTransportDecode::Proceed {
        message: HandoverFailure {
            amf_ue_ngap_id,
            cause: cause.unwrap_or(Cause::Misc(CauseMisc::Unspecified)),
            failure_container,
            criticality_diagnostics: None,
        },
        error_indication: (!notify.is_empty()).then(|| {
            report(
                ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_IGNORE_AND_NOTIFY,
                notify,
            )
        }),
    }
}

/// A hand-written S-NSSAI (TS 38.413 §9.3.1.24) as the generated one.
fn generated_s_nssai_from(s_nssai: &SNssai) -> ngap_gen::S_NSSAI {
    ngap_gen::S_NSSAI {
        sst: ngap_gen::SST(vec![s_nssai.sst]),
        sd: s_nssai.sd.map(|sd| ngap_gen::SD(sd.to_vec())),
        ie_extensions: None,
    }
}

/// A domain [`HandoverType`] as the generated ENUMERATED (§9.3.1.22).
fn generated_handover_type(handover_type: HandoverType) -> ngap_gen::HandoverType {
    ngap_gen::HandoverType(match handover_type {
        HandoverType::Intra5gs => ngap_gen::HandoverType::INTRA5GS,
        HandoverType::FivegsToEps => ngap_gen::HandoverType::FIVEGS_TO_EPS,
        HandoverType::EpsTo5gs => ngap_gen::HandoverType::EPS_TO_5GS,
    })
}

/// Build an N2 **HANDOVER REQUEST** (TS 38.413 §9.2.3.4) with the GENERATED
/// codec (#417) from the same [`HandoverRequest`] the hand-written builder
/// takes. The IEs go in `HandoverRequestIEs` object-set order with its
/// criticalities (Cause ignore, every other IE this AMF sends reject).
///
/// A UE AMBR past §9.3.1.4's 4,000,000,000,000 bit/s is refused rather than
/// sent as an undefined extension value -- the hand-written encoder refused
/// it too. Never logs the PDU: the Security Context carries the NH.
pub fn build_handover_request_generated(msg: &HandoverRequest) -> Option<Vec<u8>> {
    use ngap_gen::{
        HandoverRequestProtocolIEs_Entry as Entry, HandoverRequestProtocolIEs_EntryValue as Ie,
        ProtocolIE_ID,
    };
    if msg.ue_ambr.dl > MAX_BIT_RATE || msg.ue_ambr.ul > MAX_BIT_RATE {
        log::error!(
            "HandoverRequest for amf_ue_ngap_id={}: UE AMBR past TS 38.413 §9.3.1.4's bound",
            msg.amf_ue_ngap_id
        );
        return None;
    }
    let reject = || ngap_gen::Criticality(ngap_gen::Criticality::REJECT);
    let entry = |id: u16, criticality: ngap_gen::Criticality, value: Ie| Entry {
        id: ProtocolIE_ID(id),
        criticality,
        value,
    };
    let caps = &msg.ue_security_capabilities;
    let mut ies = vec![
        entry(
            ngap_gen::ID_AMF_UE_NGAP_ID,
            reject(),
            Ie::Id_AMF_UE_NGAP_ID(ngap_gen::AMF_UE_NGAP_ID(msg.amf_ue_ngap_id)),
        ),
        entry(
            ngap_gen::ID_HANDOVER_TYPE,
            reject(),
            Ie::Id_HandoverType(generated_handover_type(msg.handover_type)),
        ),
        entry(
            ngap_gen::ID_CAUSE,
            ngap_gen::Criticality(ngap_gen::Criticality::IGNORE),
            Ie::Id_Cause(generated_cause(msg.cause)),
        ),
        entry(
            ngap_gen::ID_UE_AGGREGATE_MAXIMUM_BIT_RATE,
            reject(),
            Ie::Id_UEAggregateMaximumBitRate(ngap_gen::UEAggregateMaximumBitRate {
                ue_aggregate_maximum_bit_rate_dl: ngap_gen::BitRate(msg.ue_ambr.dl),
                ue_aggregate_maximum_bit_rate_ul: ngap_gen::BitRate(msg.ue_ambr.ul),
                ie_extensions: None,
            }),
        ),
        entry(
            ngap_gen::ID_UE_SECURITY_CAPABILITIES,
            reject(),
            Ie::Id_UESecurityCapabilities(ngap_gen::UESecurityCapabilities {
                n_rencryption_algorithms: ngap_gen::NRencryptionAlgorithms(low_bits(
                    u64::from(caps.nr_encryption_algorithms),
                    16,
                )),
                n_rintegrity_protection_algorithms: ngap_gen::NRintegrityProtectionAlgorithms(
                    low_bits(u64::from(caps.nr_integrity_algorithms), 16),
                ),
                eutr_aencryption_algorithms: ngap_gen::EUTRAencryptionAlgorithms(low_bits(
                    u64::from(caps.eutra_encryption_algorithms),
                    16,
                )),
                eutr_aintegrity_protection_algorithms: ngap_gen::EUTRAintegrityProtectionAlgorithms(
                    low_bits(u64::from(caps.eutra_integrity_algorithms), 16),
                ),
                ie_extensions: None,
            }),
        ),
        entry(
            ngap_gen::ID_SECURITY_CONTEXT,
            reject(),
            Ie::Id_SecurityContext(ngap_gen::SecurityContext {
                next_hop_chaining_count: ngap_gen::NextHopChainingCount(
                    msg.security_context.next_hop_chaining_count,
                ),
                next_hop_nh: ngap_gen::SecurityKey(
                    bitvec::vec::BitVec::<u8, bitvec::order::Msb0>::from_slice(
                        &msg.security_context.next_hop,
                    ),
                ),
                ie_extensions: None,
            }),
        ),
    ];
    if msg.new_security_context {
        ies.push(entry(
            ngap_gen::ID_NEW_SECURITY_CONTEXT_IND,
            reject(),
            Ie::Id_NewSecurityContextInd(ngap_gen::NewSecurityContextInd(
                ngap_gen::NewSecurityContextInd::TRUE,
            )),
        ));
    }
    if let Some(container) = &msg.nas_container {
        ies.push(entry(
            ngap_gen::ID_NASC,
            reject(),
            Ie::Id_NASC(ngap_gen::NAS_PDU(container.clone())),
        ));
    }
    ies.extend([
        entry(
            ngap_gen::ID_PDU_SESSION_RESOURCE_SETUP_LIST_HO_REQ,
            reject(),
            Ie::Id_PDUSessionResourceSetupListHOReq(ngap_gen::PDUSessionResourceSetupListHOReq(
                msg.pdu_session_list
                    .iter()
                    .map(|sess| ngap_gen::PDUSessionResourceSetupItemHOReq {
                        pdu_session_id: ngap_gen::PDUSessionID(sess.pdu_session_id),
                        s_nssai: generated_s_nssai_from(&sess.s_nssai),
                        handover_request_transfer:
                            ngap_gen::PDUSessionResourceSetupItemHOReqHandoverRequestTransfer(
                                sess.transfer.clone(),
                            ),
                        ie_extensions: None,
                    })
                    .collect(),
            )),
        ),
        entry(
            ngap_gen::ID_ALLOWED_NSSAI,
            reject(),
            Ie::Id_AllowedNSSAI(ngap_gen::AllowedNSSAI(
                msg.allowed_nssai
                    .iter()
                    .map(|s| ngap_gen::AllowedNSSAI_Item {
                        s_nssai: generated_s_nssai_from(s),
                        ie_extensions: None,
                    })
                    .collect(),
            )),
        ),
        entry(
            ngap_gen::ID_SOURCE_TO_TARGET_TRANSPARENT_CONTAINER,
            reject(),
            Ie::Id_SourceToTarget_TransparentContainer(
                ngap_gen::SourceToTarget_TransparentContainer(
                    msg.source_to_target_container.clone(),
                ),
            ),
        ),
        entry(
            ngap_gen::ID_GUAMI,
            reject(),
            Ie::Id_GUAMI(ngap_gen::GUAMI {
                plmn_identity: ngap_gen::PLMNIdentity(msg.guami.plmn_identity.to_vec()),
                amf_region_id: ngap_gen::AMFRegionID(low_bits(
                    u64::from(msg.guami.amf_region_id),
                    8,
                )),
                amf_set_id: ngap_gen::AMFSetID(low_bits(u64::from(msg.guami.amf_set_id), 10)),
                amf_pointer: ngap_gen::AMFPointer(low_bits(u64::from(msg.guami.amf_pointer), 6)),
                ie_extensions: None,
            }),
        ),
    ]);
    if let Some(list) = &msg.restrictions {
        // Before the GUAMI, the last one above.
        ies.insert(
            ies.len() - 1,
            entry(
                ngap_gen::ID_MOBILITY_RESTRICTION_LIST,
                ngap_gen::Criticality(ngap_gen::Criticality::IGNORE),
                Ie::Id_MobilityRestrictionList(list.to_ngap()),
            ),
        );
    }
    let pdu = ngap_gen::NGAP_PDU::InitiatingMessage(ngap_gen::InitiatingMessage {
        procedure_code: ngap_gen::ProcedureCode(ngap_gen::ID_HANDOVER_RESOURCE_ALLOCATION),
        criticality: reject(),
        value: ngap_gen::InitiatingMessageValue::Id_HandoverResourceAllocation(
            ngap_gen::HandoverRequest {
                protocol_i_es: ngap_gen::HandoverRequestProtocolIEs(ies),
            },
        ),
    });
    match nextgcore_ngap_gen::encode(&pdu) {
        Ok(bytes) => Some(bytes),
        Err(_) => {
            // The error's Debug form may name a failing value; the NH must not reach a log.
            log::error!(
                "Failed to encode the HandoverRequest for amf_ue_ngap_id={}",
                msg.amf_ue_ngap_id
            );
            None
        }
    }
}

/// Decode a HANDOVER REQUEST ACKNOWLEDGE (TS 38.413 §9.2.3.5) with the
/// GENERATED codec (#417). It is the successful outcome of Handover Resource
/// Allocation, a response (§10.3.4.2): a not-comprehended "reject" IE, or the
/// missing Target to Source Transparent Container (the one mandatory IE with
/// criticality reject, §10.3.5), means local error handling only, returned as
/// `Reject` for the caller to drop; a "notify" IE is reported in an Error
/// Indication. The other IEs are criticality ignore: a missing AMF UE NGAP ID
/// makes the acknowledge unattributable (`Undecodable`), a missing RAN UE
/// NGAP ID or admitted list is tolerated (0 / empty).
pub fn decode_handover_request_acknowledge_asn1(
    data: &[u8],
) -> NasTransportDecode<HandoverRequestAcknowledge> {
    use ngap_gen::HandoverRequestAcknowledgeProtocolIEs_EntryValue as Ie;
    let (pdu, unknown) = match nextgcore_ngap_gen::decode_with_unknown_ies(data) {
        Ok(decoded) => decoded,
        Err(e) => {
            log::warn!("Failed to decode Handover Request Acknowledge: {e:?}");
            return NasTransportDecode::Undecodable;
        }
    };
    let ngap_gen::NGAP_PDU::SuccessfulOutcome(ngap_gen::SuccessfulOutcome {
        criticality,
        value: ngap_gen::SuccessfulOutcomeValue::Id_HandoverResourceAllocation(ack),
        ..
    }) = pdu
    else {
        log::warn!("Expected HandoverRequestAcknowledge");
        return NasTransportDecode::Undecodable;
    };
    let Some((mut reject, notify)) = classify_unknown_ies(&unknown, "Handover Request Acknowledge")
    else {
        return NasTransportDecode::Undecodable;
    };
    let (mut amf, mut ran, mut admitted, mut failed, mut container) =
        (None, None, None, None, None);
    for entry in ack.protocol_i_es.0 {
        match entry.value {
            Ie::Id_AMF_UE_NGAP_ID(v) => amf = Some(v.0),
            Ie::Id_RAN_UE_NGAP_ID(v) => ran = Some(v.0),
            Ie::Id_PDUSessionResourceAdmittedList(v) => {
                admitted = Some(
                    v.0.into_iter()
                        .map(|item| PduSessionResourceAdmittedItemHoAck {
                            pdu_session_id: item.pdu_session_id.0,
                            transfer: item.handover_request_acknowledge_transfer.0,
                        })
                        .collect::<Vec<_>>(),
                )
            }
            Ie::Id_PDUSessionResourceFailedToSetupListHOAck(v) => {
                failed = Some(
                    v.0.into_iter()
                        .map(|item| PduSessionResourceFailedItem {
                            pdu_session_id: item.pdu_session_id.0,
                            transfer: item.handover_resource_allocation_unsuccessful_transfer.0,
                        })
                        .collect::<Vec<_>>(),
                )
            }
            Ie::Id_TargetToSource_TransparentContainer(v) => container = Some(v.0),
            // Comprehended; the AMF does not act on them.
            Ie::Id_CriticalityDiagnostics(_)
            | Ie::Id_NPN_AccessInformation(_)
            | Ie::Id_RedCapIndication(_) => {}
        }
    }
    if container.is_none() {
        reject.push(missing_ie(
            ngap_gen::ID_TARGET_TO_SOURCE_TRANSPARENT_CONTAINER,
        ));
    }
    let report = |cause_protocol, diagnostics| {
        handover_report(
            ngap_gen::ID_HANDOVER_RESOURCE_ALLOCATION,
            ngap_gen::TriggeringMessage::SUCCESSFUL_OUTCOME,
            criticality.0,
            (amf, ran),
            cause_protocol,
            diagnostics,
        )
    };
    if !reject.is_empty() {
        return NasTransportDecode::Reject(report(
            ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_REJECT,
            reject,
        ));
    }
    let (Some(amf_ue_ngap_id), Some(target_to_source_container)) = (amf, container) else {
        log::warn!("Handover Request Acknowledge carries no AMF UE NGAP ID");
        return NasTransportDecode::Undecodable;
    };
    NasTransportDecode::Proceed {
        message: HandoverRequestAcknowledge {
            amf_ue_ngap_id,
            ran_ue_ngap_id: ran.unwrap_or(0),
            admitted_list: admitted.unwrap_or_default(),
            failed_list: failed,
            target_to_source_container,
        },
        error_indication: (!notify.is_empty()).then(|| {
            report(
                ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_IGNORE_AND_NOTIFY,
                notify,
            )
        }),
    }
}

/// Build an N2 **HANDOVER COMMAND** (TS 38.413 §9.2.3.2) with the GENERATED
/// codec (#417) from the same [`HandoverCommand`] the hand-written builder
/// takes, in `HandoverCommandIEs` object-set order with its criticalities.
///
/// The PDU Session Resource Handover List and the To Release List are
/// `optional` with SIZE(1..maxnoofPDUSessions): an empty one is left out
/// rather than encoded as a zero-length list no peer can decode (the
/// hand-written encoder wrote it).
pub fn build_handover_command_generated(msg: &HandoverCommand) -> Option<Vec<u8>> {
    use ngap_gen::{
        HandoverCommandProtocolIEs_Entry as Entry, HandoverCommandProtocolIEs_EntryValue as Ie,
        ProtocolIE_ID,
    };
    let reject = || ngap_gen::Criticality(ngap_gen::Criticality::REJECT);
    let ignore = || ngap_gen::Criticality(ngap_gen::Criticality::IGNORE);
    let entry = |id: u16, criticality: ngap_gen::Criticality, value: Ie| Entry {
        id: ProtocolIE_ID(id),
        criticality,
        value,
    };
    let mut ies = vec![
        entry(
            ngap_gen::ID_AMF_UE_NGAP_ID,
            reject(),
            Ie::Id_AMF_UE_NGAP_ID(ngap_gen::AMF_UE_NGAP_ID(msg.amf_ue_ngap_id)),
        ),
        entry(
            ngap_gen::ID_RAN_UE_NGAP_ID,
            reject(),
            Ie::Id_RAN_UE_NGAP_ID(ngap_gen::RAN_UE_NGAP_ID(msg.ran_ue_ngap_id)),
        ),
        entry(
            ngap_gen::ID_HANDOVER_TYPE,
            reject(),
            Ie::Id_HandoverType(generated_handover_type(msg.handover_type)),
        ),
    ];
    if let Some(params) = &msg.nas_security_parameters_from_ngran {
        ies.push(entry(
            ngap_gen::ID_NAS_SECURITY_PARAMETERS_FROM_NGRAN,
            reject(),
            Ie::Id_NASSecurityParametersFromNGRAN(ngap_gen::NASSecurityParametersFromNGRAN(
                params.clone(),
            )),
        ));
    }
    if !msg.pdu_session_list.is_empty() {
        ies.push(entry(
            ngap_gen::ID_PDU_SESSION_RESOURCE_HANDOVER_LIST,
            ignore(),
            Ie::Id_PDUSessionResourceHandoverList(ngap_gen::PDUSessionResourceHandoverList(
                msg.pdu_session_list
                    .iter()
                    .map(|item| ngap_gen::PDUSessionResourceHandoverItem {
                        pdu_session_id: ngap_gen::PDUSessionID(item.pdu_session_id),
                        handover_command_transfer:
                            ngap_gen::PDUSessionResourceHandoverItemHandoverCommandTransfer(
                                item.transfer.clone(),
                            ),
                        ie_extensions: None,
                    })
                    .collect(),
            )),
        ));
    }
    if let Some(release) = msg.release_list.as_ref().filter(|r| !r.is_empty()) {
        ies.push(entry(
            ngap_gen::ID_PDU_SESSION_RESOURCE_TO_RELEASE_LIST_HO_CMD,
            ignore(),
            Ie::Id_PDUSessionResourceToReleaseListHOCmd(
                ngap_gen::PDUSessionResourceToReleaseListHOCmd(
                    release
                        .iter()
                        .map(|item| ngap_gen::PDUSessionResourceToReleaseItemHOCmd {
                            pdu_session_id: ngap_gen::PDUSessionID(item.pdu_session_id),
                            handover_preparation_unsuccessful_transfer:
                                ngap_gen::PDUSessionResourceToReleaseItemHOCmdHandoverPreparationUnsuccessfulTransfer(
                                    item.transfer.clone(),
                                ),
                            ie_extensions: None,
                        })
                        .collect(),
                ),
            ),
        ));
    }
    ies.push(entry(
        ngap_gen::ID_TARGET_TO_SOURCE_TRANSPARENT_CONTAINER,
        reject(),
        Ie::Id_TargetToSource_TransparentContainer(ngap_gen::TargetToSource_TransparentContainer(
            msg.target_to_source_container.clone(),
        )),
    ));
    let pdu = ngap_gen::NGAP_PDU::SuccessfulOutcome(ngap_gen::SuccessfulOutcome {
        procedure_code: ngap_gen::ProcedureCode(ngap_gen::ID_HANDOVER_PREPARATION),
        criticality: reject(),
        value: ngap_gen::SuccessfulOutcomeValue::Id_HandoverPreparation(
            ngap_gen::HandoverCommand {
                protocol_i_es: ngap_gen::HandoverCommandProtocolIEs(ies),
            },
        ),
    });
    match nextgcore_ngap_gen::encode(&pdu) {
        Ok(bytes) => Some(bytes),
        Err(e) => {
            log::error!("Failed to encode the HandoverCommand: {e:?}");
            None
        }
    }
}

/// An UPLINK RAN STATUS TRANSFER as the AMF relays it (TS 38.413 §8.4.6 /
/// §8.4.7): the UE ids and the decoded RANStatusTransfer-TransparentContainer
/// (§9.3.1.31), carried as the generated value so the DOWNLINK RAN STATUS
/// TRANSFER re-encodes exactly what arrived.
#[derive(Debug, Clone, PartialEq)]
pub struct RanStatusRelay {
    /// AMF UE NGAP ID.
    pub amf_ue_ngap_id: u64,
    /// The RAN UE NGAP ID of the gNB this message is for: the SOURCE's as decoded
    /// from the uplink transfer, the TARGET's once the AMF relays it (#740).
    pub ran_ue_ngap_id: u32,
    /// The PDCP SN/HFN status container.
    pub container: ngap_gen::RANStatusTransfer_TransparentContainer,
}

/// Decode an UPLINK RAN STATUS TRANSFER (TS 38.413 §9.2.3.13) with the
/// GENERATED codec (#417). A Class 2 initiating message with no response
/// (§10.3.4.2): a not-comprehended "reject" IE, or a missing one of its three
/// mandatory criticality-reject IEs (§10.3.5), terminates the procedure with
/// an Error Indication (`Reject`); a "notify" IE is reported in one while the
/// relay goes on.
pub fn decode_uplink_ran_status_transfer_asn1(data: &[u8]) -> NasTransportDecode<RanStatusRelay> {
    use ngap_gen::UplinkRANStatusTransferProtocolIEs_EntryValue as Ie;
    let Some((criticality, ies, mut reject, notify)) =
        decode_initiating(data, "Uplink RAN Status Transfer", |v| match v {
            ngap_gen::InitiatingMessageValue::Id_UplinkRANStatusTransfer(m) => {
                Some(m.protocol_i_es.0)
            }
            _ => None,
        })
    else {
        return NasTransportDecode::Undecodable;
    };
    let (mut amf, mut ran, mut container) = (None, None, None);
    for entry in ies {
        match entry.value {
            Ie::Id_AMF_UE_NGAP_ID(v) => amf = Some(v.0),
            Ie::Id_RAN_UE_NGAP_ID(v) => ran = Some(v.0),
            Ie::Id_RANStatusTransfer_TransparentContainer(v) => container = Some(v),
        }
    }
    for (present, id) in [
        (amf.is_some(), ngap_gen::ID_AMF_UE_NGAP_ID),
        (ran.is_some(), ngap_gen::ID_RAN_UE_NGAP_ID),
        (
            container.is_some(),
            ngap_gen::ID_RAN_STATUS_TRANSFER_TRANSPARENT_CONTAINER,
        ),
    ] {
        if !present {
            reject.push(missing_ie(id));
        }
    }
    let report = |cause_protocol, diagnostics| {
        handover_report(
            ngap_gen::ID_UPLINK_RAN_STATUS_TRANSFER,
            ngap_gen::TriggeringMessage::INITIATING_MESSAGE,
            criticality,
            (amf, ran),
            cause_protocol,
            diagnostics,
        )
    };
    let (Some(amf_ue_ngap_id), Some(ran_ue_ngap_id), Some(container), true) =
        (amf, ran, container, reject.is_empty())
    else {
        return NasTransportDecode::Reject(report(
            ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_REJECT,
            reject,
        ));
    };
    NasTransportDecode::Proceed {
        message: RanStatusRelay {
            amf_ue_ngap_id,
            ran_ue_ngap_id,
            container,
        },
        error_indication: (!notify.is_empty()).then(|| {
            report(
                ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_IGNORE_AND_NOTIFY,
                notify,
            )
        }),
    }
}

/// Build a DOWNLINK RAN STATUS TRANSFER (TS 38.413 §9.2.3.14) with the
/// GENERATED codec (#417): the three mandatory IEs, all criticality reject,
/// with the relayed container.
pub fn build_downlink_ran_status_transfer_generated(relay: &RanStatusRelay) -> Option<Vec<u8>> {
    use ngap_gen::{
        DownlinkRANStatusTransferProtocolIEs_Entry as Entry,
        DownlinkRANStatusTransferProtocolIEs_EntryValue as Ie, ProtocolIE_ID,
    };
    let reject = || ngap_gen::Criticality(ngap_gen::Criticality::REJECT);
    let ies = vec![
        Entry {
            id: ProtocolIE_ID(ngap_gen::ID_AMF_UE_NGAP_ID),
            criticality: reject(),
            value: Ie::Id_AMF_UE_NGAP_ID(ngap_gen::AMF_UE_NGAP_ID(relay.amf_ue_ngap_id)),
        },
        Entry {
            id: ProtocolIE_ID(ngap_gen::ID_RAN_UE_NGAP_ID),
            criticality: reject(),
            value: Ie::Id_RAN_UE_NGAP_ID(ngap_gen::RAN_UE_NGAP_ID(relay.ran_ue_ngap_id)),
        },
        Entry {
            id: ProtocolIE_ID(ngap_gen::ID_RAN_STATUS_TRANSFER_TRANSPARENT_CONTAINER),
            criticality: reject(),
            value: Ie::Id_RANStatusTransfer_TransparentContainer(relay.container.clone()),
        },
    ];
    let pdu = ngap_gen::NGAP_PDU::InitiatingMessage(ngap_gen::InitiatingMessage {
        procedure_code: ngap_gen::ProcedureCode(ngap_gen::ID_DOWNLINK_RAN_STATUS_TRANSFER),
        criticality: ngap_gen::Criticality(ngap_gen::Criticality::IGNORE),
        value: ngap_gen::InitiatingMessageValue::Id_DownlinkRANStatusTransfer(
            ngap_gen::DownlinkRANStatusTransfer {
                protocol_i_es: ngap_gen::DownlinkRANStatusTransferProtocolIEs(ies),
            },
        ),
    });
    match nextgcore_ngap_gen::encode(&pdu) {
        Ok(bytes) => Some(bytes),
        Err(e) => {
            log::error!("Failed to encode the DownlinkRANStatusTransfer: {e:?}");
            None
        }
    }
}

/// A hand-written UE Security Capabilities (TS 38.413 §9.3.1.86) as the
/// generated IE: each 16-bit algorithm bitmap MSB first.
fn generated_ue_security_capabilities(
    caps: &UeSecurityCapabilities,
) -> ngap_gen::UESecurityCapabilities {
    ngap_gen::UESecurityCapabilities {
        n_rencryption_algorithms: ngap_gen::NRencryptionAlgorithms(low_bits(
            u64::from(caps.nr_encryption_algorithms),
            16,
        )),
        n_rintegrity_protection_algorithms: ngap_gen::NRintegrityProtectionAlgorithms(low_bits(
            u64::from(caps.nr_integrity_algorithms),
            16,
        )),
        eutr_aencryption_algorithms: ngap_gen::EUTRAencryptionAlgorithms(low_bits(
            u64::from(caps.eutra_encryption_algorithms),
            16,
        )),
        eutr_aintegrity_protection_algorithms: ngap_gen::EUTRAintegrityProtectionAlgorithms(
            low_bits(u64::from(caps.eutra_integrity_algorithms), 16),
        ),
        ie_extensions: None,
    }
}

/// The generated UE Security Capabilities as the domain type. A bitmap
/// wider than 16 bits (the SIZE is extensible) keeps its first 16 bits.
fn domain_ue_security_capabilities(
    caps: &ngap_gen::UESecurityCapabilities,
) -> UeSecurityCapabilities {
    let first16 = |bits: &bitvec::vec::BitVec<u8, bitvec::order::Msb0>| {
        bits.iter()
            .take(16)
            .enumerate()
            .fold(0u16, |v, (i, bit)| v | (u16::from(*bit) << (15 - i)))
    };
    UeSecurityCapabilities {
        nr_encryption_algorithms: first16(&caps.n_rencryption_algorithms.0),
        nr_integrity_algorithms: first16(&caps.n_rintegrity_protection_algorithms.0),
        eutra_encryption_algorithms: first16(&caps.eutr_aencryption_algorithms.0),
        eutra_integrity_algorithms: first16(&caps.eutr_aintegrity_protection_algorithms.0),
    }
}

/// A PATH SWITCH REQUEST as amfd acts on it (TS 38.413 §9.2.3.8). User
/// Location Information and UE Security Capabilities are mandatory with
/// criticality ignore, so their absence does not fail the message (§10.3.5):
/// they are `None` and the handler keeps what it holds.
#[derive(Debug, Clone)]
pub struct PathSwitchRequestDecoded {
    /// The target gNB's RAN UE NGAP ID.
    pub ran_ue_ngap_id: u32,
    /// The AMF UE NGAP ID the source gNB used.
    pub source_amf_ue_ngap_id: u64,
    /// Where the UE now is.
    pub user_location_info: Option<UserLocationInformation>,
    /// The UE security capabilities the target gNB received from the source.
    pub ue_security_capabilities: Option<UeSecurityCapabilities>,
    /// The PDU sessions to switch in the downlink.
    pub pdu_session_list: Vec<PduSessionResourceSwitchItem>,
    /// The PDU sessions the target gNB could not set up, each with its Path Switch Request
    /// Setup Failed Transfer (#2681).
    pub failed_list: Vec<PduSessionResourceSwitchItem>,
}

/// What a PATH SWITCH REQUEST decodes to (TS 38.413 §10.3.4.2 / §10.3.5 for a
/// Class 1 initiating message).
#[derive(Debug, Clone)]
pub enum PathSwitchRequestDecode {
    /// Execute; `notify` lists the "ignore IE and notify sender" IEs, reported
    /// in the Acknowledge's Criticality Diagnostics.
    Proceed {
        /// The decoded request.
        request: PathSwitchRequestDecoded,
        /// IEs to report.
        notify: Vec<IeDiagnostic>,
    },
    /// A not-comprehended "reject" IE or a missing criticality-reject mandatory
    /// IE: answer PATH SWITCH REQUEST FAILURE listing `sessions` as released
    /// and `report.diagnostics`; an Error Indication when the UE ids or the
    /// sessions are missing (the Failure cannot be built without them).
    Reject {
        /// The PDU sessions the request named.
        sessions: Vec<u8>,
        /// The ids, procedure and diagnostics.
        report: CriticalityErrorIndication,
    },
    /// Not a PATH SWITCH REQUEST this AMF can decode.
    Undecodable,
}

/// Decode a PATH SWITCH REQUEST (TS 38.413 §9.2.3.8) with the GENERATED codec
/// (#417). RAN UE NGAP ID, Source AMF UE NGAP ID and the PDU Session Resource
/// To Be Switched DL List are mandatory with criticality reject; the rest is
/// criticality ignore.
pub fn decode_path_switch_request_asn1(data: &[u8]) -> PathSwitchRequestDecode {
    use ngap_gen::PathSwitchRequestProtocolIEs_EntryValue as Ie;
    let Some((criticality, ies, mut reject, notify)) =
        decode_initiating(data, "Path Switch Request", |v| match v {
            ngap_gen::InitiatingMessageValue::Id_PathSwitchRequest(m) => Some(m.protocol_i_es.0),
            _ => None,
        })
    else {
        return PathSwitchRequestDecode::Undecodable;
    };
    let (mut ran, mut amf, mut uli, mut caps, mut sessions) = (None, None, None, None, None);
    let mut failed_list = Vec::new();
    for entry in ies {
        match entry.value {
            Ie::Id_RAN_UE_NGAP_ID(v) => ran = Some(v.0),
            Ie::Id_SourceAMF_UE_NGAP_ID(v) => amf = Some(v.0),
            Ie::Id_UserLocationInformation(v) => uli = domain_user_location(&v),
            Ie::Id_UESecurityCapabilities(v) => caps = Some(domain_ue_security_capabilities(&v)),
            Ie::Id_PDUSessionResourceToBeSwitchedDLList(v) => {
                sessions = Some(
                    v.0.into_iter()
                        .map(|item| PduSessionResourceSwitchItem {
                            pdu_session_id: item.pdu_session_id.0,
                            transfer: item.path_switch_request_transfer.0,
                        })
                        .collect::<Vec<_>>(),
                )
            }
            Ie::Id_PDUSessionResourceFailedToSetupListPSReq(v) => {
                failed_list =
                    v.0.into_iter()
                        .map(|item| PduSessionResourceSwitchItem {
                            pdu_session_id: item.pdu_session_id.0,
                            transfer: item.path_switch_request_setup_failed_transfer.0,
                        })
                        .collect();
            }
            // Comprehended; the AMF does not act on them.
            Ie::Id_RRC_Resume_Cause(_) | Ie::Id_RedCapIndication(_) => {}
        }
    }
    for (present, id) in [
        (ran.is_some(), ngap_gen::ID_RAN_UE_NGAP_ID),
        (amf.is_some(), ngap_gen::ID_SOURCE_AMF_UE_NGAP_ID),
        (
            sessions.is_some(),
            ngap_gen::ID_PDU_SESSION_RESOURCE_TO_BE_SWITCHED_DL_LIST,
        ),
    ] {
        if !present {
            reject.push(missing_ie(id));
        }
    }
    let (Some(ran_ue_ngap_id), Some(source_amf_ue_ngap_id), Some(pdu_session_list), true) =
        (ran, amf, sessions.clone(), reject.is_empty())
    else {
        return PathSwitchRequestDecode::Reject {
            sessions: sessions
                .unwrap_or_default()
                .iter()
                .map(|s| s.pdu_session_id)
                .collect(),
            report: handover_report(
                ngap_gen::ID_PATH_SWITCH_REQUEST,
                ngap_gen::TriggeringMessage::INITIATING_MESSAGE,
                criticality,
                (amf, ran),
                ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_REJECT,
                reject,
            ),
        };
    };
    PathSwitchRequestDecode::Proceed {
        request: PathSwitchRequestDecoded {
            ran_ue_ngap_id,
            source_amf_ue_ngap_id,
            user_location_info: uli,
            ue_security_capabilities: caps,
            pdu_session_list,
            failed_list,
        },
        notify,
    }
}

/// A PathSwitchRequestUnsuccessfulTransfer (TS 38.413 §9.3.4.11) carrying
/// `cause`, the per-session content of the Acknowledge's and the Failure's
/// released lists.
pub fn path_switch_unsuccessful_transfer(cause: Cause) -> Option<Vec<u8>> {
    nextgcore_ngap_gen::encode_contained(&ngap_gen::PathSwitchRequestUnsuccessfulTransfer {
        cause: generated_cause(cause),
        ie_extensions: None,
    })
    .ok()
}

/// A HandoverPreparationUnsuccessfulTransfer (TS 38.413 §9.3.4.18) carrying `cause`:
/// the per-session content of a HANDOVER COMMAND's PDU Session Resource to Release List
/// (§9.2.3.2), for a session the source offered that is not handed over (#964).
pub fn handover_preparation_unsuccessful_transfer(cause: Cause) -> Option<Vec<u8>> {
    nextgcore_ngap_gen::encode_contained(&ngap_gen::HandoverPreparationUnsuccessfulTransfer {
        cause: generated_cause(cause),
        ie_extensions: None,
    })
    .ok()
}

/// The Cause of a HandoverPreparationUnsuccessfulTransfer (TS 38.413 §9.3.4.18), the
/// N2 SM information an SMF refuses a handover step with (#1171). `None` when it does not
/// decode, or for a Cause choice extension, which has no hand-written group.
pub fn handover_preparation_unsuccessful_cause(transfer: &[u8]) -> Option<Cause> {
    let t =
        nextgcore_ngap_gen::decode_contained::<ngap_gen::HandoverPreparationUnsuccessfulTransfer>(
            transfer,
        )
        .ok()?;
    cause_pair(&t.cause).map(|(group, value)| build_cause(group, value))
}

/// Build a PATH SWITCH REQUEST ACKNOWLEDGE (TS 38.413 §9.2.3.9) with the
/// GENERATED codec (#417), in `PathSwitchRequestAcknowledgeIEs` object-set
/// order, reporting `notify` -- the request's "ignore IE and notify sender"
/// IEs -- in Criticality Diagnostics (§10.3.4.2). `None` when the switched
/// list is empty: the IE is SIZE(1..), and with nothing switched §8.4.4.3
/// answers PATH SWITCH REQUEST FAILURE instead. Never logs the PDU: the
/// Security Context carries the NH.
pub fn build_path_switch_request_acknowledge_generated(
    msg: &PathSwitchRequestAcknowledge,
    notify: &[IeDiagnostic],
) -> Option<Vec<u8>> {
    use ngap_gen::{
        PathSwitchRequestAcknowledgeProtocolIEs_Entry as Entry,
        PathSwitchRequestAcknowledgeProtocolIEs_EntryValue as Ie, ProtocolIE_ID,
    };
    if msg.switched_list.is_empty() {
        return None;
    }
    let reject = || ngap_gen::Criticality(ngap_gen::Criticality::REJECT);
    let ignore = || ngap_gen::Criticality(ngap_gen::Criticality::IGNORE);
    let entry = |id: u16, criticality: ngap_gen::Criticality, value: Ie| Entry {
        id: ProtocolIE_ID(id),
        criticality,
        value,
    };
    let mut ies = vec![
        entry(
            ngap_gen::ID_AMF_UE_NGAP_ID,
            ignore(),
            Ie::Id_AMF_UE_NGAP_ID(ngap_gen::AMF_UE_NGAP_ID(msg.amf_ue_ngap_id)),
        ),
        entry(
            ngap_gen::ID_RAN_UE_NGAP_ID,
            ignore(),
            Ie::Id_RAN_UE_NGAP_ID(ngap_gen::RAN_UE_NGAP_ID(msg.ran_ue_ngap_id)),
        ),
    ];
    if let Some(caps) = &msg.ue_security_capabilities {
        ies.push(entry(
            ngap_gen::ID_UE_SECURITY_CAPABILITIES,
            reject(),
            Ie::Id_UESecurityCapabilities(generated_ue_security_capabilities(caps)),
        ));
    }
    ies.push(entry(
        ngap_gen::ID_SECURITY_CONTEXT,
        reject(),
        Ie::Id_SecurityContext(ngap_gen::SecurityContext {
            next_hop_chaining_count: ngap_gen::NextHopChainingCount(
                msg.security_context.next_hop_chaining_count,
            ),
            next_hop_nh: ngap_gen::SecurityKey(
                bitvec::vec::BitVec::<u8, bitvec::order::Msb0>::from_slice(
                    &msg.security_context.next_hop,
                ),
            ),
            ie_extensions: None,
        }),
    ));
    if msg.new_security_context {
        ies.push(entry(
            ngap_gen::ID_NEW_SECURITY_CONTEXT_IND,
            reject(),
            Ie::Id_NewSecurityContextInd(ngap_gen::NewSecurityContextInd(
                ngap_gen::NewSecurityContextInd::TRUE,
            )),
        ));
    }
    ies.push(entry(
        ngap_gen::ID_PDU_SESSION_RESOURCE_SWITCHED_LIST,
        ignore(),
        Ie::Id_PDUSessionResourceSwitchedList(ngap_gen::PDUSessionResourceSwitchedList(
            msg.switched_list
                .iter()
                .map(|item| ngap_gen::PDUSessionResourceSwitchedItem {
                    pdu_session_id: ngap_gen::PDUSessionID(item.pdu_session_id),
                    path_switch_request_acknowledge_transfer:
                        ngap_gen::PDUSessionResourceSwitchedItemPathSwitchRequestAcknowledgeTransfer(
                            item.transfer.clone(),
                        ),
                    ie_extensions: None,
                })
                .collect(),
        )),
    ));
    if let Some(released) = msg.released_list.as_ref().filter(|r| !r.is_empty()) {
        ies.push(entry(
            ngap_gen::ID_PDU_SESSION_RESOURCE_RELEASED_LIST_PS_ACK,
            ignore(),
            Ie::Id_PDUSessionResourceReleasedListPSAck(
                ngap_gen::PDUSessionResourceReleasedListPSAck(
                    released
                        .iter()
                        .map(|item| ngap_gen::PDUSessionResourceReleasedItemPSAck {
                            pdu_session_id: ngap_gen::PDUSessionID(item.pdu_session_id),
                            path_switch_request_unsuccessful_transfer:
                                ngap_gen::PDUSessionResourceReleasedItemPSAckPathSwitchRequestUnsuccessfulTransfer(
                                    item.transfer.clone(),
                                ),
                            ie_extensions: None,
                        })
                        .collect(),
                ),
            ),
        ));
    }
    ies.push(entry(
        ngap_gen::ID_ALLOWED_NSSAI,
        reject(),
        Ie::Id_AllowedNSSAI(ngap_gen::AllowedNSSAI(
            msg.allowed_nssai
                .iter()
                .map(|s| ngap_gen::AllowedNSSAI_Item {
                    s_nssai: generated_s_nssai_from(s),
                    ie_extensions: None,
                })
                .collect(),
        )),
    ));
    if !notify.is_empty() {
        ies.push(entry(
            ngap_gen::ID_CRITICALITY_DIAGNOSTICS,
            ignore(),
            Ie::Id_CriticalityDiagnostics(generated_criticality_diagnostics(notify)),
        ));
    }
    let pdu = ngap_gen::NGAP_PDU::SuccessfulOutcome(ngap_gen::SuccessfulOutcome {
        procedure_code: ngap_gen::ProcedureCode(ngap_gen::ID_PATH_SWITCH_REQUEST),
        criticality: reject(),
        value: ngap_gen::SuccessfulOutcomeValue::Id_PathSwitchRequest(
            ngap_gen::PathSwitchRequestAcknowledge {
                protocol_i_es: ngap_gen::PathSwitchRequestAcknowledgeProtocolIEs(ies),
            },
        ),
    });
    match nextgcore_ngap_gen::encode(&pdu) {
        Ok(bytes) => Some(bytes),
        Err(_) => {
            // The error's Debug form may name a failing value; the NH must not reach a log.
            log::error!(
                "Failed to encode the PathSwitchRequestAcknowledge for amf_ue_ngap_id={}",
                msg.amf_ue_ngap_id
            );
            None
        }
    }
}

/// Build a PATH SWITCH REQUEST FAILURE (TS 38.413 §9.2.3.10) with the
/// GENERATED codec (#417). Every IE is criticality ignore; the PDU Session
/// Resource Released List PS Fail is MANDATORY with SIZE(1..), so `released`
/// must name at least one session (`None` otherwise). `diagnostics`, when
/// non-empty, are the request's offending IEs (§10.3.4.2).
pub fn build_path_switch_request_failure_generated(
    amf_ue_ngap_id: u64,
    ran_ue_ngap_id: u32,
    released: &[PduSessionResourceReleasedItem],
    diagnostics: &[IeDiagnostic],
) -> Option<Vec<u8>> {
    use ngap_gen::{
        PathSwitchRequestFailureProtocolIEs_Entry as Entry,
        PathSwitchRequestFailureProtocolIEs_EntryValue as Ie, ProtocolIE_ID,
    };
    if released.is_empty() {
        return None;
    }
    let ignore = || ngap_gen::Criticality(ngap_gen::Criticality::IGNORE);
    let mut ies = vec![
        Entry {
            id: ProtocolIE_ID(ngap_gen::ID_AMF_UE_NGAP_ID),
            criticality: ignore(),
            value: Ie::Id_AMF_UE_NGAP_ID(ngap_gen::AMF_UE_NGAP_ID(amf_ue_ngap_id)),
        },
        Entry {
            id: ProtocolIE_ID(ngap_gen::ID_RAN_UE_NGAP_ID),
            criticality: ignore(),
            value: Ie::Id_RAN_UE_NGAP_ID(ngap_gen::RAN_UE_NGAP_ID(ran_ue_ngap_id)),
        },
        Entry {
            id: ProtocolIE_ID(ngap_gen::ID_PDU_SESSION_RESOURCE_RELEASED_LIST_PS_FAIL),
            criticality: ignore(),
            value: Ie::Id_PDUSessionResourceReleasedListPSFail(
                ngap_gen::PDUSessionResourceReleasedListPSFail(
                    released
                        .iter()
                        .map(|item| ngap_gen::PDUSessionResourceReleasedItemPSFail {
                            pdu_session_id: ngap_gen::PDUSessionID(item.pdu_session_id),
                            path_switch_request_unsuccessful_transfer:
                                ngap_gen::PDUSessionResourceReleasedItemPSFailPathSwitchRequestUnsuccessfulTransfer(
                                    item.transfer.clone(),
                                ),
                            ie_extensions: None,
                        })
                        .collect(),
                ),
            ),
        },
    ];
    if !diagnostics.is_empty() {
        ies.push(Entry {
            id: ProtocolIE_ID(ngap_gen::ID_CRITICALITY_DIAGNOSTICS),
            criticality: ignore(),
            value: Ie::Id_CriticalityDiagnostics(generated_criticality_diagnostics(diagnostics)),
        });
    }
    let pdu = ngap_gen::NGAP_PDU::UnsuccessfulOutcome(ngap_gen::UnsuccessfulOutcome {
        procedure_code: ngap_gen::ProcedureCode(ngap_gen::ID_PATH_SWITCH_REQUEST),
        criticality: ngap_gen::Criticality(ngap_gen::Criticality::REJECT),
        value: ngap_gen::UnsuccessfulOutcomeValue::Id_PathSwitchRequest(
            ngap_gen::PathSwitchRequestFailure {
                protocol_i_es: ngap_gen::PathSwitchRequestFailureProtocolIEs(ies),
            },
        ),
    });
    match nextgcore_ngap_gen::encode(&pdu) {
        Ok(bytes) => Some(bytes),
        Err(e) => {
            log::error!("Failed to encode the PathSwitchRequestFailure: {e:?}");
            None
        }
    }
}

/// A generated Supported TA List (TS 38.413 §9.3.3.9) as the stored
/// [`crate::context::SupportedTa`] entries. TAC SIZE(3), SST SIZE(1), SD
/// SIZE(3): the decoder enforces each bound. An SD of 0xFFFFFF is "no SD"
/// (TS 23.003 §28.4.2) and is stored as absent, so it compares equal to a
/// profile that simply omits it.
fn context_supported_ta_list(list: &ngap_gen::SupportedTAList) -> Vec<crate::context::SupportedTa> {
    use ngap_gen::BroadcastPLMNItemIE_Extensions_EntryExtensionValue as Extension;
    let octets = |bytes: &[u8]| bytes.iter().fold(0u32, |v, b| (v << 8) | u32::from(*b));
    let slices = |items: &[ngap_gen::SliceSupportItem]| -> Vec<crate::context::SNssai> {
        let one = |item: &ngap_gen::SliceSupportItem| crate::context::SNssai {
            sst: octets(&item.s_nssai.sst.0) as u8,
            sd: item
                .s_nssai
                .sd
                .as_ref()
                .map(|sd| octets(&sd.0))
                .filter(|sd| *sd != 0x00FF_FFFF),
        };
        items.iter().map(one).collect()
    };
    list.0
        .iter()
        .map(|ta| {
            let bplmn_list: Vec<crate::context::BplmnEntry> = ta
                .broadcast_plmn_list
                .0
                .iter()
                .map(|bp| {
                    let s_nssai = slices(&bp.tai_slice_support_list.0);
                    let extensions = bp.ie_extensions.iter().flat_map(|e| &e.0);
                    let slice_groups = extensions
                        .filter_map(|e| match &e.extension_value {
                            Extension::Id_TAINSAGSupportList(groups) => Some(&groups.0),
                            _ => None,
                        })
                        .flatten()
                        .map(|group| (group.nsag_id.0, slices(&group.nsag_slice_support_list.0)))
                        .collect();
                    crate::context::BplmnEntry {
                        plmn_id: plmn_of(&bp.plmn_identity),
                        num_of_s_nssai: s_nssai.len(),
                        s_nssai,
                        slice_groups,
                    }
                })
                .collect();
            crate::context::SupportedTa {
                tac: octets(&ta.tac.0),
                num_of_bplmn_list: bplmn_list.len(),
                bplmn_list,
            }
        })
        .collect()
}

/// A RAN CONFIGURATION UPDATE as amfd acts on it (TS 38.413 §9.2.6.7).
#[derive(Debug, Clone, Default)]
pub struct RanConfigurationUpdateDecoded {
    /// The RAN node's new name, if it sent one.
    pub ran_node_name: Option<String>,
    /// The new Supported TA List, if it sent one (already converted).
    pub supported_ta_list: Option<Vec<crate::context::SupportedTa>>,
    /// The Global RAN Node ID: a gNB names itself with it on an additional association
    /// (§8.7.2.2).
    pub global_ran_node_id: Option<GlobalRanNodeId>,
}

/// What a RAN CONFIGURATION UPDATE decodes to (TS 38.413 §10.3.4.2 / §10.3.5
/// for a Class 1 initiating message).
#[derive(Debug, Clone)]
pub enum RanConfigurationUpdateDecode {
    /// Execute and acknowledge; `notify` goes in the Acknowledge's Criticality
    /// Diagnostics.
    Proceed {
        /// The update.
        update: RanConfigurationUpdateDecoded,
        /// IEs to report.
        notify: Vec<IeDiagnostic>,
    },
    /// A not-comprehended "reject" IE: execute nothing, answer RAN
    /// CONFIGURATION UPDATE FAILURE naming the IEs.
    Reject(Vec<IeDiagnostic>),
    /// Not a RAN CONFIGURATION UPDATE this AMF can decode.
    Undecodable,
}

/// Decode a RAN CONFIGURATION UPDATE (TS 38.413 §9.2.6.7) with the GENERATED
/// codec (#417). Every IE is optional, so nothing can be missing (§10.3.5).
pub fn decode_ran_configuration_update_asn1(data: &[u8]) -> RanConfigurationUpdateDecode {
    use ngap_gen::RANConfigurationUpdateProtocolIEs_EntryValue as Ie;
    let Some((_criticality, ies, reject, notify)) =
        decode_initiating(data, "RAN Configuration Update", |v| match v {
            ngap_gen::InitiatingMessageValue::Id_RANConfigurationUpdate(m) => {
                Some(m.protocol_i_es.0)
            }
            _ => None,
        })
    else {
        return RanConfigurationUpdateDecode::Undecodable;
    };
    if !reject.is_empty() {
        return RanConfigurationUpdateDecode::Reject(reject);
    }
    let mut update = RanConfigurationUpdateDecoded::default();
    for entry in ies {
        match entry.value {
            Ie::Id_RANNodeName(v) => update.ran_node_name = Some(v.0),
            Ie::Id_SupportedTAList(v) => {
                update.supported_ta_list = Some(context_supported_ta_list(&v))
            }
            Ie::Id_GlobalRANNodeID(v) => update.global_ran_node_id = domain_global_ran_node_id(&v),
            // Comprehended; the AMF does not act on them. (Removing the TNL
            // associations an NGRAN-TNLAssociationToRemoveList names, §8.7.2,
            // is not implemented: this AMF runs one association per gNB.)
            Ie::Id_DefaultPagingDRX(_)
            | Ie::Id_NGRAN_TNLAssociationToRemoveList(_)
            | Ie::Id_NB_IoT_DefaultPagingDRX(_)
            | Ie::Id_Extended_RANNodeName(_) => {}
        }
    }
    RanConfigurationUpdateDecode::Proceed { update, notify }
}

/// Build a RAN CONFIGURATION UPDATE ACKNOWLEDGE (TS 38.413 §9.2.6.8) with the
/// GENERATED codec (#417), reporting `notify` in Criticality Diagnostics.
pub fn build_ran_configuration_update_acknowledge_generated(
    notify: &[IeDiagnostic],
) -> Option<Vec<u8>> {
    use ngap_gen::{
        RANConfigurationUpdateAcknowledgeProtocolIEs_Entry as Entry,
        RANConfigurationUpdateAcknowledgeProtocolIEs_EntryValue as Ie,
    };
    let ies = if notify.is_empty() {
        vec![]
    } else {
        vec![Entry {
            id: ngap_gen::ProtocolIE_ID(ngap_gen::ID_CRITICALITY_DIAGNOSTICS),
            criticality: ngap_gen::Criticality(ngap_gen::Criticality::IGNORE),
            value: Ie::Id_CriticalityDiagnostics(generated_criticality_diagnostics(notify)),
        }]
    };
    let pdu = ngap_gen::NGAP_PDU::SuccessfulOutcome(ngap_gen::SuccessfulOutcome {
        procedure_code: ngap_gen::ProcedureCode(ngap_gen::ID_RAN_CONFIGURATION_UPDATE),
        criticality: ngap_gen::Criticality(ngap_gen::Criticality::REJECT),
        value: ngap_gen::SuccessfulOutcomeValue::Id_RANConfigurationUpdate(
            ngap_gen::RANConfigurationUpdateAcknowledge {
                protocol_i_es: ngap_gen::RANConfigurationUpdateAcknowledgeProtocolIEs(ies),
            },
        ),
    });
    match nextgcore_ngap_gen::encode(&pdu) {
        Ok(bytes) => Some(bytes),
        Err(e) => {
            log::error!("Failed to encode the RAN Configuration Update Acknowledge: {e:?}");
            None
        }
    }
}

/// Build a RAN CONFIGURATION UPDATE FAILURE (TS 38.413 §9.2.6.9) with the
/// GENERATED codec (#417): Cause, an optional Time to Wait, and `diagnostics`
/// (the update's offending IEs) in Criticality Diagnostics. Every IE is
/// criticality ignore.
pub fn build_ran_configuration_update_failure_generated(
    cause: Cause,
    time_to_wait: Option<u8>,
    diagnostics: &[IeDiagnostic],
) -> Option<Vec<u8>> {
    use ngap_gen::{
        RANConfigurationUpdateFailureProtocolIEs_Entry as Entry,
        RANConfigurationUpdateFailureProtocolIEs_EntryValue as Ie,
    };
    let ignore = || ngap_gen::Criticality(ngap_gen::Criticality::IGNORE);
    let mut ies = vec![Entry {
        id: ngap_gen::ProtocolIE_ID(ngap_gen::ID_CAUSE),
        criticality: ignore(),
        value: Ie::Id_Cause(generated_cause(cause)),
    }];
    if let Some(ttw) = time_to_wait {
        ies.push(Entry {
            id: ngap_gen::ProtocolIE_ID(ngap_gen::ID_TIME_TO_WAIT),
            criticality: ignore(),
            value: Ie::Id_TimeToWait(ngap_gen::TimeToWait(ttw)),
        });
    }
    if !diagnostics.is_empty() {
        ies.push(Entry {
            id: ngap_gen::ProtocolIE_ID(ngap_gen::ID_CRITICALITY_DIAGNOSTICS),
            criticality: ignore(),
            value: Ie::Id_CriticalityDiagnostics(generated_criticality_diagnostics(diagnostics)),
        });
    }
    let pdu = ngap_gen::NGAP_PDU::UnsuccessfulOutcome(ngap_gen::UnsuccessfulOutcome {
        procedure_code: ngap_gen::ProcedureCode(ngap_gen::ID_RAN_CONFIGURATION_UPDATE),
        criticality: ngap_gen::Criticality(ngap_gen::Criticality::REJECT),
        value: ngap_gen::UnsuccessfulOutcomeValue::Id_RANConfigurationUpdate(
            ngap_gen::RANConfigurationUpdateFailure {
                protocol_i_es: ngap_gen::RANConfigurationUpdateFailureProtocolIEs(ies),
            },
        ),
    });
    match nextgcore_ngap_gen::encode(&pdu) {
        Ok(bytes) => Some(bytes),
        Err(e) => {
            log::error!("Failed to encode the RAN Configuration Update Failure: {e:?}");
            None
        }
    }
}
/// Decode a successful outcome with unknown-IE skipping; the counterpart of
/// [`decode_initiating`] for response messages.
fn decode_successful<E>(
    data: &[u8],
    message: &str,
    pick: impl FnOnce(ngap_gen::SuccessfulOutcomeValue) -> Option<Vec<E>>,
) -> Option<(u8, Vec<E>, Vec<IeDiagnostic>, Vec<IeDiagnostic>)> {
    let (pdu, unknown) = match nextgcore_ngap_gen::decode_with_unknown_ies(data) {
        Ok(decoded) => decoded,
        Err(e) => {
            log::warn!("Failed to decode {message}: {e:?}");
            return None;
        }
    };
    let ngap_gen::NGAP_PDU::SuccessfulOutcome(msg) = pdu else {
        log::warn!("Expected {message}");
        return None;
    };
    let criticality = msg.criticality.0;
    let Some(ies) = pick(msg.value) else {
        log::warn!("Expected {message}");
        return None;
    };
    let (reject, notify) = classify_unknown_ies(&unknown, message)?;
    Some((criticality, ies, reject, notify))
}

/// A 16-bit MessageIdentifier / SerialNumber BIT STRING (TS 38.413 §9.3.1.35,
/// §9.3.1.36) as its value; `None` when it is not exactly 16 bits.
fn bit_string_u16(bits: &bitvec::prelude::BitSlice<u8, bitvec::prelude::Msb0>) -> Option<u16> {
    (bits.len() == 16).then(|| bits_value(bits) as u16)
}

/// The AMF-initiated PWS request a CBCF hands the AMF to relay (TS 29.518
/// §5.2.2.4.1.3): its procedure code and the (messageIdentifier,
/// serialNumber) pair inside it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PwsRequestIds {
    /// WRITE-REPLACE WARNING (51) or PWS CANCEL (32).
    pub procedure_code: u8,
    /// Message Identifier (TS 38.413 §9.3.1.35).
    pub message_identifier: u16,
    /// Serial Number (TS 38.413 §9.3.1.36).
    pub serial_number: u16,
}

/// Validate a CBCF-supplied PWS container with the GENERATED codec (#417) and
/// lift its identifiers. `Err` names why it is not a WRITE-REPLACE WARNING
/// REQUEST or PWS CANCEL REQUEST: undecodable, another message, or a
/// mandatory identifier missing (both are criticality reject, §9.2.8.1/§9.2.8.3).
pub fn pws_request_ids_asn1(data: &[u8]) -> Result<PwsRequestIds, String> {
    let pdu =
        nextgcore_ngap_gen::decode(data).map_err(|e| format!("not a decodable NGAP PDU: {e:?}"))?;
    let ngap_gen::NGAP_PDU::InitiatingMessage(msg) = pdu else {
        return Err("not an initiating message".to_string());
    };
    let (procedure_code, mid, sn) = match msg.value {
        ngap_gen::InitiatingMessageValue::Id_WriteReplaceWarning(req) => {
            use ngap_gen::WriteReplaceWarningRequestProtocolIEs_EntryValue as Ie;
            let (mut mid, mut sn) = (None, None);
            for e in req.protocol_i_es.0 {
                match e.value {
                    Ie::Id_MessageIdentifier(v) => mid = bit_string_u16(&v.0),
                    Ie::Id_SerialNumber(v) => sn = bit_string_u16(&v.0),
                    _ => {}
                }
            }
            (ngap_gen::ID_WRITE_REPLACE_WARNING, mid, sn)
        }
        ngap_gen::InitiatingMessageValue::Id_PWSCancel(req) => {
            use ngap_gen::PWSCancelRequestProtocolIEs_EntryValue as Ie;
            let (mut mid, mut sn) = (None, None);
            for e in req.protocol_i_es.0 {
                match e.value {
                    Ie::Id_MessageIdentifier(v) => mid = bit_string_u16(&v.0),
                    Ie::Id_SerialNumber(v) => sn = bit_string_u16(&v.0),
                    _ => {}
                }
            }
            (ngap_gen::ID_PWS_CANCEL, mid, sn)
        }
        _ => {
            return Err(format!(
                "expected a WRITE-REPLACE WARNING REQUEST (procedure 51) or PWS CANCEL REQUEST \
                 (procedure 32); got procedure {}",
                msg.procedure_code.0
            ))
        }
    };
    match (mid, sn) {
        (Some(message_identifier), Some(serial_number)) => Ok(PwsRequestIds {
            procedure_code,
            message_identifier,
            serial_number,
        }),
        _ => Err("Message Identifier or Serial Number missing".to_string()),
    }
}

/// A WRITE-REPLACE WARNING RESPONSE or PWS CANCEL RESPONSE (TS 38.413
/// §9.2.8.2, §9.2.8.4) as the AMF relays it: the identifiers it is matched by
/// and whether the gNB reported an area list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PwsResponse {
    /// Message Identifier.
    pub message_identifier: u16,
    /// Serial Number.
    pub serial_number: u16,
    /// Broadcast Completed / Cancelled Area List present.
    pub has_area_list: bool,
}

/// Decode a PWS response with the GENERATED codec (#417), applying
/// §10.3.4.2/§10.3.5 for a response: a "reject" IE or a missing identifier
/// (both criticality reject) is local error handling, a "notify" IE comes back
/// for the caller to report.
pub fn decode_pws_response_asn1(data: &[u8]) -> NasTransportDecode<PwsResponse> {
    enum Ies {
        Wrw(Vec<ngap_gen::WriteReplaceWarningResponseProtocolIEs_Entry>),
        Cancel(Vec<ngap_gen::PWSCancelResponseProtocolIEs_Entry>),
    }
    let Some((criticality, ies, mut reject, notify)) =
        decode_successful(data, "PWS response", |v| match v {
            ngap_gen::SuccessfulOutcomeValue::Id_WriteReplaceWarning(m) => {
                Some(vec![Ies::Wrw(m.protocol_i_es.0)])
            }
            ngap_gen::SuccessfulOutcomeValue::Id_PWSCancel(m) => {
                Some(vec![Ies::Cancel(m.protocol_i_es.0)])
            }
            _ => None,
        })
    else {
        return NasTransportDecode::Undecodable;
    };
    let (mut mid, mut sn, mut area, mut procedure_code) = (None, None, false, 0);
    for group in ies {
        match group {
            Ies::Wrw(entries) => {
                use ngap_gen::WriteReplaceWarningResponseProtocolIEs_EntryValue as Ie;
                procedure_code = ngap_gen::ID_WRITE_REPLACE_WARNING;
                for e in entries {
                    match e.value {
                        Ie::Id_MessageIdentifier(v) => mid = bit_string_u16(&v.0),
                        Ie::Id_SerialNumber(v) => sn = bit_string_u16(&v.0),
                        Ie::Id_BroadcastCompletedAreaList(_) => area = true,
                        Ie::Id_CriticalityDiagnostics(_) => {}
                    }
                }
            }
            Ies::Cancel(entries) => {
                use ngap_gen::PWSCancelResponseProtocolIEs_EntryValue as Ie;
                procedure_code = ngap_gen::ID_PWS_CANCEL;
                for e in entries {
                    match e.value {
                        Ie::Id_MessageIdentifier(v) => mid = bit_string_u16(&v.0),
                        Ie::Id_SerialNumber(v) => sn = bit_string_u16(&v.0),
                        Ie::Id_BroadcastCancelledAreaList(_) => area = true,
                        Ie::Id_CriticalityDiagnostics(_) => {}
                    }
                }
            }
        }
    }
    if mid.is_none() {
        reject.push(missing_ie(ngap_gen::ID_MESSAGE_IDENTIFIER));
    }
    if sn.is_none() {
        reject.push(missing_ie(ngap_gen::ID_SERIAL_NUMBER));
    }
    let report = |cause_protocol, diagnostics| {
        handover_report(
            procedure_code,
            ngap_gen::TriggeringMessage::SUCCESSFUL_OUTCOME,
            criticality,
            (None, None),
            cause_protocol,
            diagnostics,
        )
    };
    let (Some(message_identifier), Some(serial_number), true) = (mid, sn, reject.is_empty()) else {
        return NasTransportDecode::Reject(report(
            ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_REJECT,
            reject,
        ));
    };
    NasTransportDecode::Proceed {
        message: PwsResponse {
            message_identifier,
            serial_number,
            has_area_list: area,
        },
        error_indication: (!notify.is_empty()).then(|| {
            report(
                ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_IGNORE_AND_NOTIFY,
                notify,
            )
        }),
    }
}

/// A PWS RESTART INDICATION or PWS FAILURE INDICATION (TS 38.413 §9.2.8.5,
/// §9.2.8.6) as the AMF relays it.
#[derive(Debug, Clone)]
pub struct PwsIndication {
    /// True for a restart indication, false for a failure indication.
    pub restart: bool,
    /// The reporting node (mandatory, criticality reject, in both).
    pub global_ran_node_id: GlobalRanNodeId,
    /// TAIs available for reload (restart only).
    pub tai_count: usize,
    /// Emergency area IDs available for reload (restart only).
    pub emergency_area_count: usize,
}

/// Decode a PWS indication with the GENERATED codec (#417), applying
/// §10.3.4.2/§10.3.5 for a procedure with no response.
pub fn decode_pws_indication_asn1(data: &[u8]) -> NasTransportDecode<PwsIndication> {
    enum Ies {
        Restart(Vec<ngap_gen::PWSRestartIndicationProtocolIEs_Entry>),
        Failure(Vec<ngap_gen::PWSFailureIndicationProtocolIEs_Entry>),
    }
    let Some((criticality, ies, mut reject, notify)) =
        decode_initiating(data, "PWS indication", |v| match v {
            ngap_gen::InitiatingMessageValue::Id_PWSRestartIndication(m) => {
                Some(vec![Ies::Restart(m.protocol_i_es.0)])
            }
            ngap_gen::InitiatingMessageValue::Id_PWSFailureIndication(m) => {
                Some(vec![Ies::Failure(m.protocol_i_es.0)])
            }
            _ => None,
        })
    else {
        return NasTransportDecode::Undecodable;
    };
    let (mut node, mut restart, mut tais, mut areas, mut procedure_code) = (None, false, 0, 0, 0);
    // Restart: Cell ID List for Restart and TAI List for Restart are mandatory
    // (§9.2.8.5); Failure: PWS Failed Cell ID List is (§9.2.8.6). All reject.
    let (mut cells, mut tai_list, mut failed_cells) = (false, false, false);
    for group in ies {
        match group {
            Ies::Restart(entries) => {
                use ngap_gen::PWSRestartIndicationProtocolIEs_EntryValue as Ie;
                restart = true;
                procedure_code = ngap_gen::ID_PWS_RESTART_INDICATION;
                for e in entries {
                    match e.value {
                        Ie::Id_GlobalRANNodeID(v) => node = domain_global_ran_node_id(&v),
                        Ie::Id_TAIListForRestart(v) => {
                            tais = v.0.len();
                            tai_list = true;
                        }
                        Ie::Id_EmergencyAreaIDListForRestart(v) => areas = v.0.len(),
                        Ie::Id_CellIDListForRestart(_) => cells = true,
                    }
                }
            }
            Ies::Failure(entries) => {
                use ngap_gen::PWSFailureIndicationProtocolIEs_EntryValue as Ie;
                procedure_code = ngap_gen::ID_PWS_FAILURE_INDICATION;
                for e in entries {
                    match e.value {
                        Ie::Id_GlobalRANNodeID(v) => node = domain_global_ran_node_id(&v),
                        Ie::Id_PWSFailedCellIDList(_) => failed_cells = true,
                    }
                }
            }
        }
    }
    if node.is_none() {
        reject.push(missing_ie(ngap_gen::ID_GLOBAL_RAN_NODE_ID));
    }
    if restart && !cells {
        reject.push(missing_ie(ngap_gen::ID_CELL_ID_LIST_FOR_RESTART));
    }
    if restart && !tai_list {
        reject.push(missing_ie(ngap_gen::ID_TAI_LIST_FOR_RESTART));
    }
    if !restart && !failed_cells {
        reject.push(missing_ie(ngap_gen::ID_PWS_FAILED_CELL_ID_LIST));
    }
    let report = |cause_protocol, diagnostics| {
        handover_report(
            procedure_code,
            ngap_gen::TriggeringMessage::INITIATING_MESSAGE,
            criticality,
            (None, None),
            cause_protocol,
            diagnostics,
        )
    };
    let (Some(global_ran_node_id), true) = (node, reject.is_empty()) else {
        return NasTransportDecode::Reject(report(
            ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_REJECT,
            reject,
        ));
    };
    NasTransportDecode::Proceed {
        message: PwsIndication {
            restart,
            global_ran_node_id,
            tai_count: tais,
            emergency_area_count: areas,
        },
        error_indication: (!notify.is_empty()).then(|| {
            report(
                ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_IGNORE_AND_NOTIFY,
                notify,
            )
        }),
    }
}

/// An uplink NRPPa transport (TS 38.413 §9.2.9.2 UE-associated, §9.2.9.4
/// non-UE-associated) as the AMF relays it to the LMF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UplinkNrppa {
    /// AMF UE NGAP ID (UE-associated only).
    pub amf_ue_ngap_id: Option<u64>,
    /// RAN UE NGAP ID (UE-associated only).
    pub ran_ue_ngap_id: Option<u32>,
    /// The LMF's opaque Routing ID.
    pub routing_id: Vec<u8>,
    /// The opaque NRPPa PDU.
    pub nrppa_pdu: Vec<u8>,
}

/// Decode an uplink NRPPa transport with the GENERATED codec (#417). Every IE
/// is criticality reject (§9.2.9.2, §9.2.9.4) and the procedures have no
/// response, so a missing one, or a not-comprehended "reject" IE, terminates
/// the procedure with an Error Indication (§10.3.4.2, §10.3.5).
pub fn decode_uplink_nrppa_transport_asn1(
    data: &[u8],
    ue_associated: bool,
) -> NasTransportDecode<UplinkNrppa> {
    let mut out = UplinkNrppa {
        amf_ue_ngap_id: None,
        ran_ue_ngap_id: None,
        routing_id: Vec::new(),
        nrppa_pdu: Vec::new(),
    };
    let (mut routing, mut nrppa) = (false, false);
    let (criticality, mut reject, notify, procedure_code) = if ue_associated {
        use ngap_gen::UplinkUEAssociatedNRPPaTransportProtocolIEs_EntryValue as Ie;
        let Some((c, ies, r, n)) =
            decode_initiating(data, "Uplink UE-associated NRPPa Transport", |v| match v {
                ngap_gen::InitiatingMessageValue::Id_UplinkUEAssociatedNRPPaTransport(m) => {
                    Some(m.protocol_i_es.0)
                }
                _ => None,
            })
        else {
            return NasTransportDecode::Undecodable;
        };
        for e in ies {
            match e.value {
                Ie::Id_AMF_UE_NGAP_ID(v) => out.amf_ue_ngap_id = Some(v.0),
                Ie::Id_RAN_UE_NGAP_ID(v) => out.ran_ue_ngap_id = Some(v.0),
                Ie::Id_RoutingID(v) => {
                    out.routing_id = v.0;
                    routing = true;
                }
                Ie::Id_NRPPa_PDU(v) => {
                    out.nrppa_pdu = v.0;
                    nrppa = true;
                }
            }
        }
        (c, r, n, ngap_gen::ID_UPLINK_UE_ASSOCIATED_NRP_PA_TRANSPORT)
    } else {
        use ngap_gen::UplinkNonUEAssociatedNRPPaTransportProtocolIEs_EntryValue as Ie;
        let Some((c, ies, r, n)) = decode_initiating(
            data,
            "Uplink non-UE-associated NRPPa Transport",
            |v| match v {
                ngap_gen::InitiatingMessageValue::Id_UplinkNonUEAssociatedNRPPaTransport(m) => {
                    Some(m.protocol_i_es.0)
                }
                _ => None,
            },
        ) else {
            return NasTransportDecode::Undecodable;
        };
        for e in ies {
            match e.value {
                Ie::Id_RoutingID(v) => {
                    out.routing_id = v.0;
                    routing = true;
                }
                Ie::Id_NRPPa_PDU(v) => {
                    out.nrppa_pdu = v.0;
                    nrppa = true;
                }
            }
        }
        (
            c,
            r,
            n,
            ngap_gen::ID_UPLINK_NON_UE_ASSOCIATED_NRP_PA_TRANSPORT,
        )
    };
    if ue_associated && out.amf_ue_ngap_id.is_none() {
        reject.push(missing_ie(ngap_gen::ID_AMF_UE_NGAP_ID));
    }
    if ue_associated && out.ran_ue_ngap_id.is_none() {
        reject.push(missing_ie(ngap_gen::ID_RAN_UE_NGAP_ID));
    }
    if !routing {
        reject.push(missing_ie(ngap_gen::ID_ROUTING_ID));
    }
    if !nrppa {
        reject.push(missing_ie(ngap_gen::ID_NRP_PA_PDU));
    }
    let ids = (out.amf_ue_ngap_id, out.ran_ue_ngap_id);
    let report = |cause_protocol, diagnostics| {
        handover_report(
            procedure_code,
            ngap_gen::TriggeringMessage::INITIATING_MESSAGE,
            criticality,
            ids,
            cause_protocol,
            diagnostics,
        )
    };
    if !reject.is_empty() {
        return NasTransportDecode::Reject(report(
            ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_REJECT,
            reject,
        ));
    }
    NasTransportDecode::Proceed {
        error_indication: (!notify.is_empty()).then(|| {
            report(
                ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_IGNORE_AND_NOTIFY,
                notify,
            )
        }),
        message: out,
    }
}

/// Build a DOWNLINK UE-ASSOCIATED NRPPA TRANSPORT (TS 38.413 §9.2.9.1,
/// procedure 8) with the GENERATED codec (#417). Every IE is criticality reject.
pub fn build_downlink_ue_nrppa_transport_asn1(
    amf_ue_ngap_id: u64,
    ran_ue_ngap_id: u32,
    routing_id: &[u8],
    nrppa_pdu: &[u8],
) -> Option<Vec<u8>> {
    use ngap_gen::{
        DownlinkUEAssociatedNRPPaTransportProtocolIEs_Entry as Entry,
        DownlinkUEAssociatedNRPPaTransportProtocolIEs_EntryValue as Ie, ProtocolIE_ID,
    };
    let reject = || ngap_gen::Criticality(ngap_gen::Criticality::REJECT);
    let entry = |id, value| Entry {
        id: ProtocolIE_ID(id),
        criticality: reject(),
        value,
    };
    let ies = vec![
        entry(
            ngap_gen::ID_AMF_UE_NGAP_ID,
            Ie::Id_AMF_UE_NGAP_ID(ngap_gen::AMF_UE_NGAP_ID(amf_ue_ngap_id)),
        ),
        entry(
            ngap_gen::ID_RAN_UE_NGAP_ID,
            Ie::Id_RAN_UE_NGAP_ID(ngap_gen::RAN_UE_NGAP_ID(ran_ue_ngap_id)),
        ),
        entry(
            ngap_gen::ID_ROUTING_ID,
            Ie::Id_RoutingID(ngap_gen::RoutingID(routing_id.to_vec())),
        ),
        entry(
            ngap_gen::ID_NRP_PA_PDU,
            Ie::Id_NRPPa_PDU(ngap_gen::NRPPa_PDU(nrppa_pdu.to_vec())),
        ),
    ];
    let pdu = ngap_gen::NGAP_PDU::InitiatingMessage(ngap_gen::InitiatingMessage {
        procedure_code: ngap_gen::ProcedureCode(
            ngap_gen::ID_DOWNLINK_UE_ASSOCIATED_NRP_PA_TRANSPORT,
        ),
        criticality: ngap_gen::Criticality(ngap_gen::Criticality::IGNORE),
        value: ngap_gen::InitiatingMessageValue::Id_DownlinkUEAssociatedNRPPaTransport(
            ngap_gen::DownlinkUEAssociatedNRPPaTransport {
                protocol_i_es: ngap_gen::DownlinkUEAssociatedNRPPaTransportProtocolIEs(ies),
            },
        ),
    });
    nextgcore_ngap_gen::encode(&pdu)
        .map_err(|e| {
            log::error!("Failed to encode a Downlink UE-associated NRPPa Transport: {e:?}")
        })
        .ok()
}

/// Build a DOWNLINK NON UE-ASSOCIATED NRPPA TRANSPORT (TS 38.413 §9.2.9.3,
/// procedure 5) with the GENERATED codec (#417). Both IEs are criticality reject.
pub fn build_downlink_non_ue_nrppa_transport_asn1(
    routing_id: &[u8],
    nrppa_pdu: &[u8],
) -> Option<Vec<u8>> {
    use ngap_gen::{
        DownlinkNonUEAssociatedNRPPaTransportProtocolIEs_Entry as Entry,
        DownlinkNonUEAssociatedNRPPaTransportProtocolIEs_EntryValue as Ie, ProtocolIE_ID,
    };
    let reject = || ngap_gen::Criticality(ngap_gen::Criticality::REJECT);
    let ies = vec![
        Entry {
            id: ProtocolIE_ID(ngap_gen::ID_ROUTING_ID),
            criticality: reject(),
            value: Ie::Id_RoutingID(ngap_gen::RoutingID(routing_id.to_vec())),
        },
        Entry {
            id: ProtocolIE_ID(ngap_gen::ID_NRP_PA_PDU),
            criticality: reject(),
            value: Ie::Id_NRPPa_PDU(ngap_gen::NRPPa_PDU(nrppa_pdu.to_vec())),
        },
    ];
    let pdu = ngap_gen::NGAP_PDU::InitiatingMessage(ngap_gen::InitiatingMessage {
        procedure_code: ngap_gen::ProcedureCode(
            ngap_gen::ID_DOWNLINK_NON_UE_ASSOCIATED_NRP_PA_TRANSPORT,
        ),
        criticality: ngap_gen::Criticality(ngap_gen::Criticality::IGNORE),
        value: ngap_gen::InitiatingMessageValue::Id_DownlinkNonUEAssociatedNRPPaTransport(
            ngap_gen::DownlinkNonUEAssociatedNRPPaTransport {
                protocol_i_es: ngap_gen::DownlinkNonUEAssociatedNRPPaTransportProtocolIEs(ies),
            },
        ),
    });
    nextgcore_ngap_gen::encode(&pdu)
        .map_err(|e| {
            log::error!("Failed to encode a Downlink non-UE-associated NRPPa Transport: {e:?}")
        })
        .ok()
}

/// Decode a PDU SESSION RESOURCE NOTIFY (TS 38.413 §9.2.1.16) with the
/// GENERATED codec (#417), applying §10.3.4.2/§10.3.5 for a procedure with no
/// response: both UE NGAP IDs are criticality reject; the two lists and User
/// Location Information are criticality reject / ignore per the IE table, and
/// an absent list is simply empty.
pub fn decode_pdu_session_resource_notify_asn1(
    data: &[u8],
) -> NasTransportDecode<PduSessionResourceNotify> {
    use ngap_gen::PDUSessionResourceNotifyProtocolIEs_EntryValue as Ie;
    let Some((criticality, ies, mut reject, notify)) =
        decode_initiating(data, "PDU Session Resource Notify", |v| match v {
            ngap_gen::InitiatingMessageValue::Id_PDUSessionResourceNotify(m) => {
                Some(m.protocol_i_es.0)
            }
            _ => None,
        })
    else {
        return NasTransportDecode::Undecodable;
    };
    let (mut amf, mut ran, mut notify_list, mut released_list) =
        (None, None, Vec::new(), Vec::new());
    for e in ies {
        match e.value {
            Ie::Id_AMF_UE_NGAP_ID(v) => amf = Some(v.0),
            Ie::Id_RAN_UE_NGAP_ID(v) => ran = Some(v.0),
            Ie::Id_PDUSessionResourceNotifyList(v) => {
                notify_list =
                    v.0.into_iter()
                        .map(|i| PduSessionResourceNotifyItem {
                            pdu_session_id: i.pdu_session_id.0,
                            transfer: i.pdu_session_resource_notify_transfer.0,
                        })
                        .collect();
            }
            Ie::Id_PDUSessionResourceReleasedListNot(v) => {
                released_list =
                    v.0.into_iter()
                        .map(|i| PduSessionResourceReleasedItem {
                            pdu_session_id: i.pdu_session_id.0,
                            transfer: i.pdu_session_resource_notify_released_transfer.0,
                        })
                        .collect();
            }
            Ie::Id_UserLocationInformation(_) => {}
        }
    }
    if amf.is_none() {
        reject.push(missing_ie(ngap_gen::ID_AMF_UE_NGAP_ID));
    }
    if ran.is_none() {
        reject.push(missing_ie(ngap_gen::ID_RAN_UE_NGAP_ID));
    }
    let report = |cause_protocol, diagnostics| {
        handover_report(
            ngap_gen::ID_PDU_SESSION_RESOURCE_NOTIFY,
            ngap_gen::TriggeringMessage::INITIATING_MESSAGE,
            criticality,
            (amf, ran),
            cause_protocol,
            diagnostics,
        )
    };
    let (Some(amf_ue_ngap_id), Some(ran_ue_ngap_id), true) = (amf, ran, reject.is_empty()) else {
        return NasTransportDecode::Reject(report(
            ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_REJECT,
            reject,
        ));
    };
    NasTransportDecode::Proceed {
        message: PduSessionResourceNotify {
            amf_ue_ngap_id,
            ran_ue_ngap_id,
            notify_list,
            released_list,
        },
        error_indication: (!notify.is_empty()).then(|| {
            report(
                ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_IGNORE_AND_NOTIFY,
                notify,
            )
        }),
    }
}

/// Decode an initiating message with unknown-IE skipping: its procedure
/// criticality, its IE entries (extracted by `pick`), and its not-comprehended
/// IEs sorted into `(reject, notify)`. `None` when it does not decode or is not
/// the message `pick` selects.
pub(crate) fn decode_initiating<E>(
    data: &[u8],
    message: &str,
    pick: impl FnOnce(ngap_gen::InitiatingMessageValue) -> Option<Vec<E>>,
) -> Option<(u8, Vec<E>, Vec<IeDiagnostic>, Vec<IeDiagnostic>)> {
    let (pdu, unknown) = match nextgcore_ngap_gen::decode_with_unknown_ies(data) {
        Ok(decoded) => decoded,
        Err(e) => {
            log::warn!("Failed to decode {message}: {e:?}");
            return None;
        }
    };
    let ngap_gen::NGAP_PDU::InitiatingMessage(msg) = pdu else {
        log::warn!("Expected {message}");
        return None;
    };
    let criticality = msg.criticality.0;
    let Some(ies) = pick(msg.value) else {
        log::warn!("Expected {message}");
        return None;
    };
    let (reject, notify) = classify_unknown_ies(&unknown, message)?;
    Some((criticality, ies, reject, notify))
}

/// A hand-written Criticality Diagnostics as the generated IE, field for field.
fn generated_diagnostics_from(diag: &CriticalityDiagnostics) -> ngap_gen::CriticalityDiagnostics {
    ngap_gen::CriticalityDiagnostics {
        procedure_code: diag.procedure_code.map(ngap_gen::ProcedureCode),
        triggering_message: diag.triggering_message.map(ngap_gen::TriggeringMessage),
        procedure_criticality: diag.procedure_criticality.map(ngap_gen::Criticality),
        i_es_criticality_diagnostics: (!diag.ies.is_empty()).then(|| {
            ngap_gen::CriticalityDiagnostics_IE_List(
                diag.ies
                    .iter()
                    .map(|ie| ngap_gen::CriticalityDiagnostics_IE_Item {
                        ie_criticality: ngap_gen::Criticality(ie.ie_criticality as u8),
                        ie_id: ngap_gen::ProtocolIE_ID(ie.ie_id),
                        type_of_error: ngap_gen::TypeOfError(match ie.type_of_error {
                            TypeOfError::NotUnderstood => ngap_gen::TypeOfError::NOT_UNDERSTOOD,
                            TypeOfError::Missing => ngap_gen::TypeOfError::MISSING,
                        }),
                        ie_extensions: None,
                    })
                    .collect(),
            )
        }),
        ie_extensions: None,
    }
}

/// Build a HANDOVER PREPARATION FAILURE (TS 38.413 §9.2.3.6) with the
/// GENERATED codec (#417). Every IE is criticality ignore. Pinned against a
/// hand derivation: `handover_preparation_failure_matches_the_derivation`.
pub fn build_handover_preparation_failure_asn1(
    msg: &HandoverPreparationFailure,
) -> Option<Vec<u8>> {
    use ngap_gen::{
        HandoverPreparationFailureProtocolIEs_Entry as Entry,
        HandoverPreparationFailureProtocolIEs_EntryValue as Ie, ProtocolIE_ID,
    };
    let ignore = || ngap_gen::Criticality(ngap_gen::Criticality::IGNORE);
    let mut ies = vec![
        Entry {
            id: ProtocolIE_ID(ngap_gen::ID_AMF_UE_NGAP_ID),
            criticality: ignore(),
            value: Ie::Id_AMF_UE_NGAP_ID(ngap_gen::AMF_UE_NGAP_ID(msg.amf_ue_ngap_id)),
        },
        Entry {
            id: ProtocolIE_ID(ngap_gen::ID_RAN_UE_NGAP_ID),
            criticality: ignore(),
            value: Ie::Id_RAN_UE_NGAP_ID(ngap_gen::RAN_UE_NGAP_ID(msg.ran_ue_ngap_id)),
        },
        Entry {
            id: ProtocolIE_ID(ngap_gen::ID_CAUSE),
            criticality: ignore(),
            value: Ie::Id_Cause(generated_cause(msg.cause)),
        },
    ];
    if let Some(diag) = &msg.criticality_diagnostics {
        ies.push(Entry {
            id: ProtocolIE_ID(ngap_gen::ID_CRITICALITY_DIAGNOSTICS),
            criticality: ignore(),
            value: Ie::Id_CriticalityDiagnostics(generated_diagnostics_from(diag)),
        });
    }
    if let Some(container) = &msg.failure_container {
        ies.push(Entry {
            id: ProtocolIE_ID(ngap_gen::ID_TARGETTO_SOURCE_FAILURE_TRANSPARENT_CONTAINER),
            criticality: ignore(),
            value: Ie::Id_TargettoSource_Failure_TransparentContainer(
                ngap_gen::TargettoSource_Failure_TransparentContainer(container.clone()),
            ),
        });
    }
    let pdu = ngap_gen::NGAP_PDU::UnsuccessfulOutcome(ngap_gen::UnsuccessfulOutcome {
        procedure_code: ngap_gen::ProcedureCode(ngap_gen::ID_HANDOVER_PREPARATION),
        criticality: ngap_gen::Criticality(ngap_gen::Criticality::REJECT),
        value: ngap_gen::UnsuccessfulOutcomeValue::Id_HandoverPreparation(
            ngap_gen::HandoverPreparationFailure {
                protocol_i_es: ngap_gen::HandoverPreparationFailureProtocolIEs(ies),
            },
        ),
    });
    match nextgcore_ngap_gen::encode(&pdu) {
        Ok(bytes) => Some(bytes),
        Err(e) => {
            log::error!("Failed to encode Handover Preparation Failure: {e:?}");
            None
        }
    }
}

/// Build a HANDOVER CANCEL ACKNOWLEDGE (TS 38.413 §9.2.3.9) with the GENERATED
/// codec (#417), reporting `notify` -- the Cancel's "ignore IE and notify
/// sender" IEs -- in Criticality Diagnostics (§10.3.4.2). Every IE is
/// criticality ignore.
pub fn build_handover_cancel_acknowledge_asn1(
    amf_ue_ngap_id: u64,
    ran_ue_ngap_id: u32,
    notify: &[IeDiagnostic],
) -> Option<Vec<u8>> {
    use ngap_gen::{
        HandoverCancelAcknowledgeProtocolIEs_Entry as Entry,
        HandoverCancelAcknowledgeProtocolIEs_EntryValue as Ie, ProtocolIE_ID,
    };
    let ignore = || ngap_gen::Criticality(ngap_gen::Criticality::IGNORE);
    let mut ies = vec![
        Entry {
            id: ProtocolIE_ID(ngap_gen::ID_AMF_UE_NGAP_ID),
            criticality: ignore(),
            value: Ie::Id_AMF_UE_NGAP_ID(ngap_gen::AMF_UE_NGAP_ID(amf_ue_ngap_id)),
        },
        Entry {
            id: ProtocolIE_ID(ngap_gen::ID_RAN_UE_NGAP_ID),
            criticality: ignore(),
            value: Ie::Id_RAN_UE_NGAP_ID(ngap_gen::RAN_UE_NGAP_ID(ran_ue_ngap_id)),
        },
    ];
    if !notify.is_empty() {
        ies.push(Entry {
            id: ProtocolIE_ID(ngap_gen::ID_CRITICALITY_DIAGNOSTICS),
            criticality: ignore(),
            value: Ie::Id_CriticalityDiagnostics(generated_criticality_diagnostics(notify)),
        });
    }
    let pdu = ngap_gen::NGAP_PDU::SuccessfulOutcome(ngap_gen::SuccessfulOutcome {
        procedure_code: ngap_gen::ProcedureCode(ngap_gen::ID_HANDOVER_CANCEL),
        criticality: ngap_gen::Criticality(ngap_gen::Criticality::REJECT),
        value: ngap_gen::SuccessfulOutcomeValue::Id_HandoverCancel(
            ngap_gen::HandoverCancelAcknowledge {
                protocol_i_es: ngap_gen::HandoverCancelAcknowledgeProtocolIEs(ies),
            },
        ),
    });
    match nextgcore_ngap_gen::encode(&pdu) {
        Ok(bytes) => Some(bytes),
        Err(e) => {
            log::error!("Failed to encode Handover Cancel Acknowledge: {e:?}");
            None
        }
    }
}

/// The largest QoS Flow Identifier: a QFI is six bits (TS 23.501 §5.7.1.1).
pub const MAX_QFI: u8 = 63;

/// The largest Bit Rate TS 38.413 §9.3.1.4 defines (bit/s): BitRate is
/// INTEGER (0..4000000000000, ...), and no release defines an extension value.
pub const MAX_BIT_RATE: u64 = 4_000_000_000_000;

/// The UE-AMBR (downlink, uplink) for a UE that has none, subscribed or authorised, where the
/// message needs one: the highest value, which limits nothing.
pub const NO_UE_AMBR: (u64, u64) = (MAX_BIT_RATE, MAX_BIT_RATE);

/// Build an APER-encoded PDUSessionResourceSetupRequestTransfer
/// (TS 38.413 Section 9.3.4.1) carrying the UPF N3 tunnel endpoint.
///
/// Nothing in the AMF calls this: the N2 SM information the AMF sends is the
/// SMF's transfer, relayed opaquely, and there is no SMF-unreachable fallback
/// that synthesizes one (an unreachable SMF ends in a PDU Session
/// Establishment Reject). It is kept, encoded by the generated codec (#417
/// stage 6) through [`nextgcore_ngap_gen::encode_contained`], as the AMF-side
/// reference for the transfer the SMF builds the same way.
///
/// The bytes are the hand-written transfer encoder's for every input --
/// `n2_sm_setup_request_transfer_is_the_derived_octets` pins them -- and
/// it refuses what that encoder refused: a QFI past 63, a 5QI past 255, a
/// Priority Level ARP outside 1..15.
pub fn build_n2_sm_setup_request_transfer(
    upf_teid: u32,
    upf_addr: [u8; 4],
    qfi: u8,
    five_qi: u16,
    arp_priority_level: u8,
) -> Option<Vec<u8>> {
    use ngap_gen::{
        PDUSessionResourceSetupRequestTransferProtocolIEs_Entry as Entry,
        PDUSessionResourceSetupRequestTransferProtocolIEs_EntryValue as Ie, ProtocolIE_ID,
    };

    // A QFI is six bits (TS 23.501 §5.7.1.1). QosFlowIdentifier is
    // INTEGER (0..63, ...), so since nextgsim #235 the codec encodes 64..255 as
    // an extension value instead of refusing it -- conformant ASN.1, but not a
    // QFI any 5GS node can hold. Refuse it here, as the hand-written encoder did.
    if qfi > MAX_QFI {
        log::error!(
            "Failed to encode PDUSessionResourceSetupRequestTransfer: QFI {qfi} > {MAX_QFI}"
        );
        return None;
    }
    // FiveQI is INTEGER (0..255, ...) and the generated type a u8, so a 5QI
    // past 255 cannot be carried; the codec itself refuses a Priority Level ARP
    // outside 1..15.
    let Ok(five_qi) = u8::try_from(five_qi) else {
        log::error!("Failed to encode PDUSessionResourceSetupRequestTransfer: 5QI {five_qi} > 255");
        return None;
    };
    let flow = ngap_gen::QosFlowSetupRequestItem {
        qos_flow_identifier: ngap_gen::QosFlowIdentifier(qfi),
        qos_flow_level_qos_parameters: ngap_gen::QosFlowLevelQosParameters {
            qos_characteristics: ngap_gen::QosCharacteristics::NonDynamic5QI(
                ngap_gen::NonDynamic5QIDescriptor {
                    five_qi: ngap_gen::FiveQI(five_qi),
                    priority_level_qos: None,
                    averaging_window: None,
                    maximum_data_burst_volume: None,
                    ie_extensions: None,
                },
            ),
            allocation_and_retention_priority: ngap_gen::AllocationAndRetentionPriority {
                priority_level_arp: ngap_gen::PriorityLevelARP(arp_priority_level),
                pre_emption_capability: ngap_gen::Pre_emptionCapability(
                    ngap_gen::Pre_emptionCapability::SHALL_NOT_TRIGGER_PRE_EMPTION,
                ),
                pre_emption_vulnerability: ngap_gen::Pre_emptionVulnerability(
                    ngap_gen::Pre_emptionVulnerability::NOT_PRE_EMPTABLE,
                ),
                ie_extensions: None,
            },
            gbr_qos_information: None,
            reflective_qos_attribute: None,
            additional_qos_flow_information: None,
            ie_extensions: None,
        },
        e_rab_id: None,
        ie_extensions: None,
    };

    let reject = ngap_gen::Criticality(ngap_gen::Criticality::REJECT);
    // Object-set order (§9.3.4.1): UL NG-U UP TNL Information, PDU Session
    // Type, QoS Flow Setup Request List -- the three mandatory IEs, all reject.
    let ies = vec![
        Entry {
            id: ProtocolIE_ID(ngap_gen::ID_UL_NGU_UP_TNL_INFORMATION),
            criticality: reject.clone(),
            value: Ie::Id_UL_NGU_UP_TNLInformation(generated_gtp_tunnel(&upf_addr, 32, upf_teid)),
        },
        Entry {
            id: ProtocolIE_ID(ngap_gen::ID_PDU_SESSION_TYPE),
            criticality: reject.clone(),
            value: Ie::Id_PDUSessionType(ngap_gen::PDUSessionType(ngap_gen::PDUSessionType::IPV4)),
        },
        Entry {
            id: ProtocolIE_ID(ngap_gen::ID_QOS_FLOW_SETUP_REQUEST_LIST),
            criticality: reject,
            value: Ie::Id_QosFlowSetupRequestList(ngap_gen::QosFlowSetupRequestList(vec![flow])),
        },
    ];
    let transfer = ngap_gen::PDUSessionResourceSetupRequestTransfer {
        protocol_i_es: ngap_gen::PDUSessionResourceSetupRequestTransferProtocolIEs(ies),
    };

    match nextgcore_ngap_gen::encode_contained(&transfer) {
        Ok(bytes) => Some(bytes),
        Err(e) => {
            log::error!("Failed to encode PDUSessionResourceSetupRequestTransfer: {e:?}");
            None
        }
    }
}

/// A GTP tunnel endpoint as the generated `UPTransportLayerInformation`
/// (TS 38.413 §9.3.2.2): the first `bit_len` bits of `address` (32 for IPv4,
/// 128 for IPv6, 160 for both, TS 38.414 §5.1) and the TEID.
fn generated_gtp_tunnel(
    address: &[u8],
    bit_len: usize,
    teid: u32,
) -> ngap_gen::UPTransportLayerInformation {
    let bits = (0..bit_len)
        .map(|i| address[i / 8] & (0x80 >> (i % 8)) != 0)
        .collect();
    ngap_gen::UPTransportLayerInformation::GTPTunnel(ngap_gen::GTPTunnel {
        transport_layer_address: ngap_gen::TransportLayerAddress(bits),
        gtp_teid: ngap_gen::GTP_TEID(teid.to_be_bytes().to_vec()),
        ie_extensions: None,
    })
}

/// A Transport Layer Address's bits as octets, MSB first, the last octet
/// zero-padded -- the form the hand-written codec returned.
fn transport_layer_address_octets(address: &ngap_gen::TransportLayerAddress) -> Vec<u8> {
    address
        .0
        .chunks(8)
        .map(|chunk| {
            chunk
                .iter()
                .enumerate()
                .fold(0u8, |octet, (i, bit)| octet | (u8::from(*bit) << (7 - i)))
        })
        .collect()
}

/// gNB DL tunnel endpoint extracted from a setup-response transfer
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GnbN3Endpoint {
    /// gNB GTP-U TEID
    pub teid: u32,
    /// gNB transport address (IPv4 when 4 octets)
    pub address: Vec<u8>,
    /// Associated QoS flow identifiers
    pub qfis: Vec<u8>,
}

/// Decode an APER PDUSessionResourceSetupResponseTransfer
/// (TS 38.413 Section 9.3.4.2) and extract the gNB DL N3 endpoint.
///
/// The AMF only logs the result: the transfer is the SMF's, relayed whatever
/// this says. #417 stage 6 decodes it with the generated codec, skipping
/// protocol extensions the schema does not know; the hand-written decoder
/// consumes them too since #469 (it used to read past the extension
/// container). Every transfer that decoder accepted gives the same endpoint
/// (`n2_sm_setup_response_transfer_reads_the_derived_octets`).
///
/// It also reads the optional Additional DL QoS Flow per TNL Information as the
/// list it is (`QosFlowPerTNLInformationList`, §9.3.4.2), as the hand-written
/// codec now does too (#462; it used to read a single element and misread a
/// dual-connectivity gNB's additional tunnel).
///
/// Since nextgsim #226 the fork octet-aligns a variable-size BIT STRING
/// whatever its length (X.691 §16.11), as the hand-written codec does, so the
/// two read a Transport Layer Address of any length the same way, 16 bits or
/// fewer included (`transport_layer_addresses_of_16_bits_or_fewer_are_read`).
///
/// A DL tunnel's `iE-Extensions` entries are skipped like the transfer's own
/// unknown extensions: GTPTunnel's extension object set is empty, so every
/// entry is unknown, and since nextgsim #218 the codec skips it as an open type
/// instead of reading it as zero bits. Their criticality is not acted on here:
/// the transfer is the SMF's to interpret, and the AMF relays it opaquely
/// (TS 23.502), so this parse only feeds the AMF's log.
pub fn parse_n2_sm_setup_response_transfer(data: &[u8]) -> Option<GnbN3Endpoint> {
    let transfer = match nextgcore_ngap_gen::decode_contained_with_unknown_ies::<
        ngap_gen::PDUSessionResourceSetupResponseTransfer,
    >(data)
    {
        Ok((t, _unknown)) => t,
        Err(e) => {
            log::warn!("Failed to decode PDUSessionResourceSetupResponseTransfer: {e:?}");
            return None;
        }
    };

    let dl = transfer.dl_qos_flow_per_tnl_information;
    // UPTransportLayerInformation's choice-Extensions alternative is
    // uninhabited (empty object set, nextgsim #218), so a choice extension on
    // the wire fails the decode above instead of reaching here; a schema that
    // defines one makes this pattern refutable and stops it compiling.
    let ngap_gen::UPTransportLayerInformation::GTPTunnel(tunnel) =
        dl.up_transport_layer_information;
    let teid: [u8; 4] = tunnel.gtp_teid.0.as_slice().try_into().ok()?;

    Some(GnbN3Endpoint {
        teid: u32::from_be_bytes(teid),
        address: transport_layer_address_octets(&tunnel.transport_layer_address),
        qfis: dl
            .associated_qos_flow_list
            .0
            .iter()
            .map(|f| f.qos_flow_identifier.0)
            .collect(),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::context::{AmfId, Guami, PlmnId, PlmnSupport, SNssai};

    pub(crate) fn create_test_context() -> AmfContext {
        let mut ctx = AmfContext::new();
        ctx.amf_name = Some("AMF-Test".to_string());
        ctx.relative_capacity = 255;
        ctx.num_of_served_guami = 1;
        ctx.served_guami.push(Guami {
            plmn_id: PlmnId::new("999", "70"),
            amf_id: AmfId {
                region: 2,
                set: 1,
                pointer: 0,
            },
        });
        ctx.num_of_plmn_support = 1;
        ctx.plmn_support.push(PlmnSupport {
            plmn_id: PlmnId::new("999", "70"),
            num_of_s_nssai: 1,
            s_nssai: vec![SNssai { sst: 1, sd: None }],
        });
        ctx
    }

    /// A context exercising every field the Response encodes: several GUAMIs
    /// at the bit-width edges, 2- and 3-digit MNCs, slices with and without SD.
    fn rich_context() -> AmfContext {
        let mut ctx = AmfContext::new();
        ctx.amf_name = Some("nextgcore_amf-0 west".to_string());
        ctx.relative_capacity = 0;
        for (plmn, region, set, pointer) in [
            (PlmnId::new("001", "01"), 0u8, 0u16, 0u8),
            (PlmnId::new("310", "260"), 255, 1023, 63),
            (PlmnId::new("999", "70"), 0x5a, 0x2a5, 0x15),
        ] {
            ctx.served_guami.push(Guami {
                plmn_id: plmn,
                amf_id: AmfId {
                    region,
                    set,
                    pointer,
                },
            });
        }
        ctx.num_of_served_guami = 3;
        ctx.plmn_support.push(PlmnSupport {
            plmn_id: PlmnId::new("001", "01"),
            num_of_s_nssai: 3,
            s_nssai: vec![
                SNssai { sst: 1, sd: None },
                SNssai {
                    sst: 2,
                    sd: Some(0x000001),
                },
                SNssai {
                    sst: 255,
                    sd: Some(0xffffff),
                },
            ],
        });
        ctx.plmn_support.push(PlmnSupport {
            plmn_id: PlmnId::new("310", "260"),
            num_of_s_nssai: 1,
            s_nssai: vec![SNssai {
                sst: 3,
                sd: Some(0x123456),
            }],
        });
        ctx.num_of_plmn_support = 2;
        ctx
    }

    /// What the NG Setup Response carries for `ctx`, as the derivation's wire
    /// values. The policy is the AMF's: the name falls back to "AMF", the
    /// lists stop at `num_of_*` (not their Vec lengths), and the BIT STRINGs
    /// keep the low bits of an over-wide value.
    pub(crate) fn derived_ng_setup_response(
        ctx: &AmfContext,
        diagnostics: &[IeDiagnostic],
    ) -> Vec<u8> {
        let guamis: Vec<crate::amf_pdus::ng_setup::GuamiWire> = ctx
            .served_guami
            .iter()
            .take(ctx.num_of_served_guami)
            .map(|g| {
                (
                    g.plmn_id.to_ran_octets(),
                    g.amf_id.region,
                    g.amf_id.set,
                    g.amf_id.pointer,
                )
            })
            .collect();
        let plmns: Vec<crate::amf_pdus::ng_setup::PlmnSupportWire> = ctx
            .plmn_support
            .iter()
            .take(ctx.num_of_plmn_support)
            .map(|p| {
                (
                    p.plmn_id.to_ran_octets(),
                    p.s_nssai
                        .iter()
                        .take(p.num_of_s_nssai)
                        .map(|s| {
                            (
                                s.sst,
                                s.sd.map(|sd| [(sd >> 16) as u8, (sd >> 8) as u8, sd as u8]),
                            )
                        })
                        .collect(),
                )
            })
            .collect();
        crate::amf_pdus::ng_setup::ng_setup_response(
            ctx.amf_name.as_deref().unwrap_or("AMF"),
            &guamis,
            ctx.relative_capacity,
            &plmns,
            &diagnostics[..diagnostics.len().min(256)],
        )
    }

    /// #417 B3.2: the NG Setup Response is the hand-derived octets
    /// ([`crate::amf_pdus::ng_setup::ng_setup_response`]) across every shape
    /// the AMF context can take, and the encoder refuses what the schema's
    /// SIZE constraints refuse.
    #[test]
    fn ng_setup_response_matches_the_derivation() {
        let mut cases = vec![create_test_context(), rich_context()];

        let mut no_name = create_test_context();
        no_name.amf_name = None; // falls back to "AMF"
        cases.push(no_name);

        // Values wider than their BIT STRING: the low bits go on the wire.
        let mut overwide = create_test_context();
        overwide.served_guami[0].amf_id.set = 1024 + 5;
        overwide.served_guami[0].amf_id.pointer = 64 + 3;
        cases.push(overwide);

        // `take(num_of_*)` bounds the lists, not their Vec length.
        let mut truncated = rich_context();
        truncated.num_of_served_guami = 2;
        truncated.plmn_support[0].num_of_s_nssai = 1;
        cases.push(truncated);

        // An empty ServedGUAMIList violates SIZE(1..256): refused.
        let mut no_guami = create_test_context();
        no_guami.num_of_served_guami = 0;
        cases.push(no_guami);

        // Over-long AMF name (SIZE(1..150, ...)): refused.
        let mut long_name = create_test_context();
        long_name.amf_name = Some("a".repeat(151));
        cases.push(long_name);

        // An empty SliceSupportList: refused. (Built with a non-zero
        // num_of_plmn_support so the amfd-09 debug_assert is not hit.)
        let mut no_slices = create_test_context();
        no_slices.plmn_support[0].num_of_s_nssai = 0;
        cases.push(no_slices);

        // Upper bounds: 13 PLMNs (SIZE(1..12)) and 257 GUAMIs (SIZE(1..256)).
        let mut many_plmns = create_test_context();
        let first = many_plmns.plmn_support[0].clone();
        many_plmns.plmn_support = vec![first; 13];
        many_plmns.num_of_plmn_support = 13;
        cases.push(many_plmns);
        let mut many_guamis = create_test_context();
        let first = many_guamis.served_guami[0].clone();
        many_guamis.served_guami = vec![first; 257];
        many_guamis.num_of_served_guami = 257;
        cases.push(many_guamis);

        // At the upper bounds exactly: encoded.
        let mut at_bounds = create_test_context();
        let first = at_bounds.plmn_support[0].clone();
        at_bounds.plmn_support = vec![first; 12];
        at_bounds.num_of_plmn_support = 12;
        let first = at_bounds.served_guami[0].clone();
        at_bounds.served_guami = vec![first; 256];
        at_bounds.num_of_served_guami = 256;
        at_bounds.amf_name = Some("a".repeat(150));
        cases.push(at_bounds);

        for refused in [5, 6, 7, 8, 9] {
            assert!(
                build_ng_setup_response_asn1(&cases[refused]).is_none(),
                "case {refused}"
            );
        }
        for i in [0, 1, 2, 3, 4, 10] {
            assert_eq!(
                build_ng_setup_response_asn1(&cases[i]),
                Some(derived_ng_setup_response(&cases[i], &[])),
                "case {i}: NG Setup Response differs from the derivation"
            );
        }
    }

    /// AMFName is `PrintableString (SIZE(1..150, ...))`. X.691 §30.5.7 aligns
    /// its content by the type's upper bound, not by the value's length, so a
    /// one-character name is `00 00 41`, not `00 20 80`. The fork aligned by
    /// value length until nextgsim #246 (PR #247); every length 1..=150 must
    /// now be the derivation's octets.
    #[test]
    fn ng_setup_response_amf_name_of_every_length_matches_the_derivation() {
        for len in 1..=150usize {
            let mut ctx = create_test_context();
            // Printable characters across the PrintableString alphabet.
            let alphabet = b"AZaz09 '()+,-./:=?";
            let name: String = (0..len)
                .map(|i| alphabet[i % alphabet.len()] as char)
                .collect();
            ctx.amf_name = Some(name);
            assert_eq!(
                build_ng_setup_response_asn1(&ctx),
                Some(derived_ng_setup_response(&ctx, &[])),
                "AMF name of length {len}"
            );
        }
    }

    /// What the AMF must read out of an NG Setup Request built from `ies`: the
    /// node, the name, the TAs with their PLMNs and slices -- an SD of
    /// 0xFFFFFF is "no SD" (TS 23.003 §28.4.2) and is stored as absent -- and
    /// the default paging DRX as its ENUMERATED index.
    fn expected_ng_setup_request(ies: &NgSetupRequest) -> crate::ngap_handler::NgSetupRequest {
        let mut r = crate::ngap_handler::NgSetupRequest {
            global_ran_node_id_present: true,
            ..Default::default()
        };
        match &ies.global_ran_node_id {
            GlobalRanNodeId::GlobalGnbId {
                plmn_identity,
                gnb_id,
                gnb_id_len,
            } => {
                r.plmn_id = crate::context::PlmnId::from_ran_octets(*plmn_identity);
                r.gnb_id = *gnb_id;
                r.gnb_id_len = *gnb_id_len;
            }
            GlobalRanNodeId::GlobalNgEnbId {
                plmn_identity,
                ng_enb_id,
            } => {
                r.plmn_id = crate::context::PlmnId::from_ran_octets(*plmn_identity);
                r.ng_enb_id = Some(*ng_enb_id);
            }
        }
        r.ran_node_name = ies.ran_node_name.clone();
        r.supported_ta_list = ies
            .supported_ta_list
            .iter()
            .map(|ta| {
                let bplmn_list: Vec<crate::context::BplmnEntry> = ta
                    .broadcast_plmn_list
                    .iter()
                    .map(|bp| {
                        let s_nssai: Vec<crate::context::SNssai> = bp
                            .tai_slice_support_list
                            .iter()
                            .map(|s| crate::context::SNssai {
                                sst: s.sst,
                                sd: s
                                    .sd
                                    .map(|sd| u32::from_be_bytes([0, sd[0], sd[1], sd[2]]))
                                    .filter(|sd| *sd != 0x00FF_FFFF),
                            })
                            .collect();
                        crate::context::BplmnEntry {
                            plmn_id: PlmnId::from_ran_octets(bp.plmn_identity),
                            num_of_s_nssai: s_nssai.len(),
                            s_nssai,
                            slice_groups: vec![],
                        }
                    })
                    .collect();
                crate::context::SupportedTa {
                    tac: u32::from_be_bytes([0, ta.tac[0], ta.tac[1], ta.tac[2]]),
                    num_of_bplmn_list: bplmn_list.len(),
                    bplmn_list,
                }
            })
            .collect();
        r.default_paging_drx = match ies.default_paging_drx {
            PagingDrx::V32 => 0,
            PagingDrx::V64 => 1,
            PagingDrx::V128 => 2,
            PagingDrx::V256 => 3,
        };
        r
    }

    /// RANNodeName is `PrintableString (SIZE(1..150, ...))`: the generated
    /// decode reads every length of the derived request (#246) to the name sent.
    #[test]
    fn ng_setup_request_ran_node_name_of_every_length_decodes_to_the_name_sent() {
        for len in 1..=150usize {
            let mut ies = baseline_request_ies();
            ies.ran_node_name = Some("g".repeat(len));
            let data = crate::gnb_pdus::ng_setup_request(&ies);
            let decoded = proceed_or_none(&data);
            assert!(decoded.is_some(), "RAN node name of length {len} decodes");
            assert_eq!(
                format!("{decoded:?}"),
                format!("{:?}", Some(expected_ng_setup_request(&ies))),
                "RAN node name of length {len}"
            );
        }
    }

    /// The Paging matrix: every field the hand-written `Paging` carries, one
    /// varied at a time against a 5G-S-TMSI baseline.
    pub(crate) fn paging_cases() -> Vec<Paging> {
        let tai = |n: u8| TaiListItem {
            tai_plmn: [0x00, 0xf1, 0x10],
            tai_tac: [0x00, n, 0x01],
        };
        let base = || Paging {
            ue_paging_identity: UePagingIdentity::FiveGSTmsi {
                amf_set_id: 0x001,
                amf_pointer: 0x01,
                tmsi: 0x1234_5678,
            },
            paging_drx: None,
            tai_list: vec![tai(0)],
            paging_priority: None,
            ue_radio_capability: None,
            paging_origin: None,
            assistance_data: None,
        };
        let mut cases = vec![base()];
        // 5G-S-TMSI at its bit-width edges, and wider than its BIT STRINGs
        // (both encoders keep the low bits).
        for (set, pointer, tmsi) in [
            (0u16, 0u8, 0u32),
            (1023, 63, u32::MAX),
            (0x2a5, 0x15, 0x8000_0001),
            (1024 + 5, 64 + 3, 0x0102_0304),
        ] {
            let mut c = base();
            c.ue_paging_identity = UePagingIdentity::FiveGSTmsi {
                amf_set_id: set,
                amf_pointer: pointer,
                tmsi,
            };
            cases.push(c);
        }
        // TAIListForPaging SIZE(1..16): every length, plus 0 and 17 (refused).
        for n in 0..=17u8 {
            let mut c = base();
            c.tai_list = (0..n).map(tai).collect();
            cases.push(c);
        }
        for drx in [
            PagingDrx::V32,
            PagingDrx::V64,
            PagingDrx::V128,
            PagingDrx::V256,
        ] {
            let mut c = base();
            c.paging_drx = Some(drx);
            cases.push(c);
        }
        for priority in [
            PagingPriority::Priolevel1,
            PagingPriority::Priolevel2,
            PagingPriority::Priolevel3,
            PagingPriority::Priolevel4,
            PagingPriority::Priolevel5,
            PagingPriority::Priolevel6,
            PagingPriority::Priolevel7,
            PagingPriority::Priolevel8,
        ] {
            let mut c = base();
            c.paging_priority = Some(priority);
            cases.push(c);
        }
        // UERadioCapabilityForPaging SEQUENCE values: none, NR only, E-UTRA
        // only, both (ext bit 0, presence bits, then each OCTET STRING).
        for radio_cap in [
            vec![0x00],
            vec![0x40, 0x02, 0x01, 0x02],
            vec![0x20, 0x01, 0xaa],
            vec![0x60, 0x02, 0x01, 0x02, 0x03, 0x0a, 0x0b, 0x0c],
        ] {
            let mut c = base();
            c.ue_radio_capability = Some(radio_cap);
            cases.push(c);
        }
        let mut origin = base();
        origin.paging_origin = Some(PagingOrigin::Non3gpp);
        cases.push(origin);
        // AssistanceDataForPaging {}: ext bit 0, three absent optionals.
        let mut assistance = base();
        assistance.assistance_data = Some(vec![0x00]);
        cases.push(assistance);
        // Everything at once, at the 16-TAI bound.
        let mut all = base();
        all.paging_drx = Some(PagingDrx::V256);
        all.tai_list = (0..16).map(tai).collect();
        all.paging_priority = Some(PagingPriority::Priolevel8);
        all.ue_radio_capability = Some(vec![0x40, 0x02, 0x01, 0x02]);
        all.paging_origin = Some(PagingOrigin::Non3gpp);
        all.assistance_data = Some(vec![0x00]);
        cases.push(all);
        cases
    }

    /// The Paging Attempt Information in a PAGING, as (count, intended, scope).
    fn paging_attempt_of(pdu: &[u8]) -> Option<(u8, u8, Option<u8>)> {
        use nextgcore_ngap_gen::generated as g;
        let g::NGAP_PDU::InitiatingMessage(m) = nextgcore_ngap_gen::decode(pdu).ok()? else {
            return None;
        };
        let g::InitiatingMessageValue::Id_Paging(paging) = m.value else {
            return None;
        };
        paging.protocol_i_es.0.iter().find_map(|e| match &e.value {
            g::PagingProtocolIEs_EntryValue::Id_AssistanceDataForPaging(a) => {
                assert!(a.assistance_data_for_recommended_cells.is_none());
                let pai = a.paging_attempt_information.as_ref()?;
                Some((
                    pai.paging_attempt_count.0,
                    pai.intended_number_of_paging_attempts.0,
                    pai.next_paging_area_scope.as_ref().map(|s| s.0),
                ))
            }
            _ => None,
        })
    }

    /// nextgsim#464, TS 38.413 §9.3.1.72: the PAGING's Assistance Data for Paging
    /// carries Paging Attempt Information alone, and decodes to what was built.
    /// Without an attempt the PAGING is byte-identical to `build_paging_asn1`'s.
    #[test]
    fn paging_attempt_information_round_trips_in_the_paging() {
        use nextgcore_ngap_gen::generated::NextPagingAreaScope as Scope;
        let plmn = PlmnId::new("001", "01");
        let with = |a: PagingAttempt| {
            build_paging_with_attempt_asn1(1, 2, 0x0464_0001, &plmn, 0x464, Some(&a))
                .expect("paging")
        };
        assert_eq!(
            paging_attempt_of(&with(PagingAttempt::new(1, 5, true))),
            Some((1, 5, Some(Scope::CHANGED)))
        );
        assert_eq!(
            paging_attempt_of(&with(PagingAttempt::new(2, 5, false))),
            Some((2, 5, Some(Scope::SAME)))
        );
        assert_eq!(
            paging_attempt_of(&with(PagingAttempt::new(5, 5, false))),
            Some((5, 5, None)),
            "no next attempt, so no Next Paging Area Scope"
        );
        let plain =
            build_paging_with_attempt_asn1(1, 2, 0x0464_0001, &plmn, 0x464, None).expect("paging");
        assert_eq!(
            plain,
            build_paging_asn1(1, 2, 0x0464_0001, &plmn, 0x464).expect("paging")
        );
        assert_eq!(paging_attempt_of(&plain), None);
    }

    /// `PagingAttempt::new` keeps both values in INTEGER (1..16) and the count at or
    /// below the intended number, and drops the scope on the last attempt.
    #[test]
    fn paging_attempt_values_are_clamped_to_their_ranges() {
        let a = PagingAttempt::new(20, 30, true);
        assert_eq!((a.count, a.intended, a.next_scope_changed), (16, 16, None));
        let a = PagingAttempt::new(0, 0, true);
        assert_eq!((a.count, a.intended, a.next_scope_changed), (1, 1, None));
        let a = PagingAttempt::new(6, 5, true);
        assert_eq!((a.count, a.intended, a.next_scope_changed), (5, 5, None));
        let a = PagingAttempt::new(1, 5, true);
        assert_eq!(
            (a.count, a.intended, a.next_scope_changed),
            (1, 5, Some(true))
        );
    }

    /// #417 B3.2: the Paging is the hand-derived octets
    /// ([`crate::amf_pdus::ng_setup::paging`]) across the whole matrix, and the
    /// encoder refuses what TAIListForPaging SIZE(1..16) refuses (an empty or
    /// 17-entry TAI list).
    #[test]
    fn paging_matches_the_derivation() {
        let cases = paging_cases();
        let mut refused = 0;
        for (i, msg) in cases.iter().enumerate() {
            let generated = build_paging_generated(msg);
            if (1..=16).contains(&msg.tai_list.len()) {
                assert_eq!(
                    generated,
                    Some(crate::amf_pdus::ng_setup::paging(msg)),
                    "case {i}: {msg:?}"
                );
            } else {
                assert_eq!(generated, None, "case {i}: {msg:?}");
                refused += 1;
            }
        }
        assert_eq!(refused, 2, "exactly the 0- and 17-TAI lists are refused");
    }

    /// The production Paging, worked out by hand from X.691 (APER):
    /// `00` initiatingMessage, `18` procedure 24, `40` ignore, `19` length 25;
    /// `00` extension bit, `00 02` two IEs. UEPagingIdentity (115, ignore,
    /// 7 octets): CHOICE index 0, FiveG-S-TMSI extension and presence bits,
    /// AMF Set ID 0000000001, AMF Pointer 000001, pad -- `00 08 20` -- then the
    /// octet-aligned 5G-TMSI `12 34 56 78`. TAIListForPaging (103, ignore,
    /// 7 octets): count-1 = 0 in 4 bits, item and TAI extension and presence
    /// bits -- `00` -- PLMN 001/01 `00 f1 10`, TAC 1 `00 00 01`.
    #[test]
    fn paging_production_shape_is_the_hand_derived_golden() {
        let bytes =
            build_paging_asn1(1, 1, 0x1234_5678, &PlmnId::new("001", "01"), 1).expect("paging");
        assert_eq!(
            bytes,
            [
                0x00, 0x18, 0x40, 0x19, 0x00, 0x00, 0x02, // PDU, Paging, 2 IEs
                0x00, 0x73, 0x40, 0x07, 0x00, 0x08, 0x20, 0x12, 0x34, 0x56, 0x78, 0x00, 0x67, 0x40,
                0x07, 0x00, 0x00, 0xf1, 0x10, 0x00, 0x00, 0x01,
            ]
        );
    }

    /// PagingPriority: priolevel N is ENUMERATED index N-1 (TS 38.413
    /// §9.3.1.78). The production encoder and the derivation both put
    /// priolevel1 on the wire as index 0 and priolevel8 as index 7, which the
    /// generated decoder reads back by name.
    #[test]
    fn paging_priority_levels_are_root_indices_0_to_7() {
        for (priority, index) in [
            (
                PagingPriority::Priolevel1,
                ngap_gen::PagingPriority::PRIOLEVEL1,
            ),
            (
                PagingPriority::Priolevel2,
                ngap_gen::PagingPriority::PRIOLEVEL2,
            ),
            (
                PagingPriority::Priolevel8,
                ngap_gen::PagingPriority::PRIOLEVEL8,
            ),
        ] {
            let mut msg = paging_cases().remove(0);
            msg.paging_priority = Some(priority);
            for (who, bytes) in [
                (
                    "generated",
                    build_paging_generated(&msg).expect("generated"),
                ),
                ("derived", crate::amf_pdus::ng_setup::paging(&msg)),
            ] {
                let ngap_gen::NGAP_PDU::InitiatingMessage(init) =
                    nextgcore_ngap_gen::decode(&bytes).expect("decode")
                else {
                    panic!("{who}: not an initiating message");
                };
                let ngap_gen::InitiatingMessageValue::Id_Paging(paging) = init.value else {
                    panic!("{who}: not a Paging");
                };
                let got = paging.protocol_i_es.0.iter().find_map(|e| match &e.value {
                    ngap_gen::PagingProtocolIEs_EntryValue::Id_PagingPriority(p) => Some(p.0),
                    _ => None,
                });
                assert_eq!(got, Some(index), "{who}: {priority:?}");
            }
        }
    }

    /// A UERadioCapabilityForPaging that is not a valid encoding of its type
    /// is refused by the generated builder, where the hand-written one copied
    /// the bytes onto the wire verbatim.
    #[test]
    fn paging_refuses_a_malformed_radio_capability() {
        let mut msg = paging_cases().remove(0);
        // Presence bit for the NR member set, then nothing: truncated.
        msg.ue_radio_capability = Some(vec![0x40]);
        assert!(build_paging_generated(&msg).is_none());
    }

    /// The (group, ASN.1 position) the AMF puts on the wire for a (group,
    /// value) request: the value is taken as a `u8`; a value the group's list
    /// does not define falls back to the group's `unspecified`; a group past
    /// misc is misc/unspecified. Defined: radioNetwork 0..=46 (the root and
    /// the two additions n26-interface-not-available, release-due-to-pre-
    /// emption), transport 0..=1, nas 0..=3, protocol 0..=6, misc 0..=5.
    fn expected_cause(group: u8, value: i64) -> (u64, u64) {
        let v = u64::from(value as u8);
        let (group, last, unspecified) = match group {
            0 => (0, 46, 0),
            1 => (1, 1, 1),
            2 => (2, 3, 3),
            3 => (3, 6, 6),
            4 => (4, 5, 5),
            _ => return (4, 5),
        };
        (group, if v <= last { v } else { unspecified })
    }

    /// #417 B3.2: the NG Setup Failure is the hand-derived octets
    /// ([`crate::amf_pdus::ng_setup::ng_setup_failure`]) for every cause
    /// group, in- and out-of-range values (including radioNetwork extension
    /// values 45/46), and every TimeToWait -- a wire value above v60s (5)
    /// means v60s.
    #[test]
    fn ng_setup_failure_matches_the_derivation() {
        let values: [i64; 18] = [
            -1, 0, 1, 2, 3, 4, 5, 6, 7, 20, 44, 45, 46, 47, 200, 255, 256, 1000,
        ];
        let waits = [
            None,
            Some(0),
            Some(1),
            Some(2),
            Some(3),
            Some(4),
            Some(5),
            Some(6),
            Some(255),
        ];
        for group in 0u8..=6 {
            for &value in &values {
                for &ttw in &waits {
                    assert_eq!(
                        build_ng_setup_failure_asn1(group, value, ttw),
                        crate::amf_pdus::ng_setup::ng_setup_failure(
                            expected_cause(group, value),
                            ttw.map(|t| t.min(5)),
                            &[],
                        ),
                        "group {group} value {value} ttw {ttw:?}"
                    );
                }
            }
        }
    }

    /// Every cause the AMF can produce -- radioNetwork extension values 45/46
    /// included -- is encoded by the generated codec and decodes back to the
    /// same (group, wire value). Stage 2 sent 45/46 to a hand-written fallback,
    /// which emitted the same bytes and so was invisible to the equivalence
    /// test; with the fallback deleted there is one path, and this pins that it
    /// carries every value.
    #[test]
    fn ng_setup_failure_every_cause_takes_the_generated_codec() {
        use ngap_gen::{NGSetupFailureProtocolIEs_EntryValue as Ie, UnsuccessfulOutcomeValue};
        for (group, last) in [(0u8, 46i64), (1, 1), (2, 3), (3, 6), (4, 5)] {
            for value in 0..=last {
                let bytes = build_ng_setup_failure_asn1(group, value, None);
                let pdu = nextgcore_ngap_gen::decode(&bytes)
                    .unwrap_or_else(|e| panic!("group {group} value {value}: {e:?}"));
                let ngap_gen::NGAP_PDU::UnsuccessfulOutcome(outcome) = pdu else {
                    panic!("group {group} value {value}: not an unsuccessfulOutcome");
                };
                let UnsuccessfulOutcomeValue::Id_NGSetup(failure) = outcome.value else {
                    panic!("group {group} value {value}: not NG Setup Failure");
                };
                let cause = failure
                    .protocol_i_es
                    .0
                    .iter()
                    .find_map(|e| match &e.value {
                        Ie::Id_Cause(c) => Some(c.clone()),
                        _ => None,
                    })
                    .expect("Cause IE");
                let decoded = match cause {
                    ngap_gen::Cause::RadioNetwork(c) => (0, c.0),
                    ngap_gen::Cause::Transport(c) => (1, c.0),
                    ngap_gen::Cause::Nas(c) => (2, c.0),
                    ngap_gen::Cause::Protocol(c) => (3, c.0),
                    ngap_gen::Cause::Misc(c) => (4, c.0),
                    other => panic!("group {group} value {value}: {other:?}"),
                };
                assert_eq!(decoded, (group, value as u8), "group {group} value {value}");
            }
        }
    }

    /// Golden bytes, so the equivalence above cannot pass by both encoders
    /// drifting together. Byte 0 is the CHOICE index (1 = successfulOutcome,
    /// 2 = unsuccessfulOutcome) and byte 1 the procedure code, id-NGSetup = 21.
    #[test]
    fn ng_setup_generated_golden_bytes() {
        let response = build_ng_setup_response_asn1(&create_test_context()).expect("build");
        assert_eq!(hex(&response), GOLDEN_RESPONSE);
        assert_eq!(
            response[0], 0x20,
            "successfulOutcome CHOICE index in byte 0"
        );
        assert_eq!(response[1], 21, "id-NGSetup");

        let failure = build_ng_setup_failure_asn1(4, 4, Some(2));
        assert_eq!(hex(&failure), GOLDEN_FAILURE);
        assert_eq!(
            failure[0], 0x40,
            "unsuccessfulOutcome CHOICE index in byte 0"
        );
        assert_eq!(failure[1], 21, "id-NGSetup");
    }

    const GOLDEN_RESPONSE: &str =
        "2015002e0000040001000a0380414d462d5465737400600008000099f90702004000564001ff005000080099f90700000008";
    const GOLDEN_FAILURE: &str = "4015000d000002000f400188006b400120";

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// A well-formed NG Setup Request from a gNB serving TAC 1 in 999/70.
    pub(crate) fn baseline_request_ies() -> NgSetupRequest {
        NgSetupRequest {
            global_ran_node_id: GlobalRanNodeId::GlobalGnbId {
                plmn_identity: [0x99, 0xf9, 0x07],
                gnb_id: 1,
                gnb_id_len: 32,
            },
            ran_node_name: None,
            supported_ta_list: vec![SupportedTaItem {
                tac: [0, 0, 1],
                broadcast_plmn_list: vec![BroadcastPlmnItem {
                    plmn_identity: [0x99, 0xf9, 0x07],
                    tai_slice_support_list: vec![crate::ngap_types::SNssai { sst: 1, sd: None }],
                }],
            }],
            default_paging_drx: PagingDrx::V128,
        }
    }

    pub(crate) fn baseline_request() -> Vec<u8> {
        crate::gnb_pdus::ng_setup_request(&baseline_request_ies())
    }

    /// TAI NSAG Support List (TS 38.413 §9.3.1.238), an extension of the Broadcast PLMN Item.
    /// SD 0xFFFFFF is no SD there too.
    #[test]
    fn the_slice_groups_of_an_area_are_read_3716() {
        use super::ngap_gen as g;
        use g::BroadcastPLMNItemIE_Extensions_EntryExtensionValue as Extension;
        let slice = |sst: u8, sd: Option<[u8; 3]>| g::SliceSupportItem {
            s_nssai: g::S_NSSAI {
                sst: g::SST(vec![sst]),
                sd: sd.map(|sd| g::SD(sd.to_vec())),
                ie_extensions: None,
            },
            ie_extensions: None,
        };
        let group = |id: u8, slices| g::TAINSAGSupportItem {
            nsag_id: g::NSAG_ID(id),
            nsag_slice_support_list: g::ExtendedSliceSupportList(slices),
            ie_extensions: None,
        };
        let groups = vec![
            group(0, vec![slice(1, None)]),
            group(
                255,
                vec![slice(1, Some([0xFF; 3])), slice(2, Some([0, 0, 0xA]))],
            ),
        ];
        let mut pdu: g::NGAP_PDU =
            nextgcore_ngap_gen::decode(&baseline_request()).expect("the request");
        let g::NGAP_PDU::InitiatingMessage(message) = &mut pdu else {
            panic!("an initiating message");
        };
        let g::InitiatingMessageValue::Id_NGSetup(request) = &mut message.value else {
            panic!("an NG SETUP REQUEST");
        };
        for ie in &mut request.protocol_i_es.0 {
            if let g::NGSetupRequestProtocolIEs_EntryValue::Id_SupportedTAList(list) = &mut ie.value
            {
                let entry = g::BroadcastPLMNItemIE_Extensions_Entry {
                    id: g::ProtocolExtensionID(g::ID_TAINSAG_SUPPORT_LIST),
                    criticality: g::Criticality(g::Criticality::IGNORE),
                    extension_value: Extension::Id_TAINSAGSupportList(g::TAINSAGSupportList(
                        groups.clone(),
                    )),
                };
                list.0[0].broadcast_plmn_list.0[0].ie_extensions =
                    Some(g::BroadcastPLMNItemIE_Extensions(vec![entry]));
            }
        }
        let bytes = nextgcore_ngap_gen::encode(&pdu).expect("encoded");
        let read = |bytes: &[u8]| match decode_ng_setup_request_asn1(bytes) {
            NgSetupRequestDecode::Proceed { request, .. } => request.supported_ta_list[0]
                .bplmn_list[0]
                .slice_groups
                .clone(),
            other => panic!("{other:?}"),
        };
        let s = |sst, sd| crate::context::SNssai { sst, sd };
        let wanted = [
            (0, vec![s(1, None)]),
            (255, vec![s(1, None), s(2, Some(0xA))]),
        ];
        assert_eq!(read(&bytes), wanted);
        assert_eq!(read(&baseline_request()), []);
    }

    /// `request` with one more protocol IE appended: `id`, criticality octet
    /// (0x00 reject, 0x40 ignore, 0x80 notify), a one-octet value. Layout:
    /// [0]=CHOICE, [1]=procedure code, [2]=criticality, [3]=open-type length
    /// (short form), [4]=SEQUENCE extension bit + padding, [5..7]=IE count,
    /// then the IEs.
    pub(crate) fn with_unknown_ie(request: &[u8], id: u16, criticality: u8) -> Vec<u8> {
        let mut spliced = request.to_vec();
        assert!(
            spliced[3] < 0x7b,
            "short-form length leaves room for 5 octets"
        );
        let count = u16::from_be_bytes([spliced[5], spliced[6]]) + 1;
        spliced[5..7].copy_from_slice(&count.to_be_bytes());
        let [hi, lo] = id.to_be_bytes();
        spliced.extend_from_slice(&[hi, lo, criticality, 0x01, 0x00]);
        spliced[3] += 5;
        spliced
    }

    /// `request` with the protocol IE `id` removed, re-encoded by the
    /// generated codec.
    fn without_ie(request: &[u8], id: u16) -> Vec<u8> {
        let mut pdu = nextgcore_ngap_gen::decode(request).expect("decode");
        let ngap_gen::NGAP_PDU::InitiatingMessage(ref mut msg) = pdu else {
            panic!("initiatingMessage");
        };
        let ngap_gen::InitiatingMessageValue::Id_NGSetup(ref mut req) = msg.value else {
            panic!("NG Setup Request");
        };
        req.protocol_i_es.0.retain(|e| e.id.0 != id);
        nextgcore_ngap_gen::encode(&pdu).expect("encode")
    }

    /// The decode outcome flattened to what the hand-written parser could say:
    /// a request, or nothing. A `Reject` never comes out of a request the old
    /// parser accepted, so it is a test failure here.
    fn proceed_or_none(data: &[u8]) -> Option<crate::ngap_handler::NgSetupRequest> {
        match decode_ng_setup_request_asn1(data) {
            NgSetupRequestDecode::Proceed { request, notify } => {
                assert!(notify.is_empty(), "no IE to report in {data:02x?}");
                Some(request)
            }
            NgSetupRequestDecode::Undecodable => None,
            NgSetupRequestDecode::Reject(d) => panic!("unexpected Reject({d:?}) for {data:02x?}"),
        }
    }

    /// #417 B3.2: the generated decode reads every derived NG Setup Request
    /// ([`crate::gnb_pdus::ng_setup_request`]) to the values the gNB sent, and
    /// refuses garbage, a truncation and a PDU that is not a request.
    #[test]
    fn ng_setup_request_decodes_to_the_values_sent() {
        let mut requests = Vec::new();
        for (gnb_id, gnb_id_len) in [
            (0u32, 22u8),
            (0x3f_ffff, 22),
            (0x1_2345, 25),
            (u32::MAX, 32),
        ] {
            let mut ies = baseline_request_ies();
            ies.global_ran_node_id = GlobalRanNodeId::GlobalGnbId {
                plmn_identity: [0x13, 0x20, 0x06],
                gnb_id,
                gnb_id_len,
            };
            requests.push(ies);
        }
        // #876: all three ngENB-ID lengths.
        for id in [
            crate::ngap_types::NgEnbId::Macro(0xabcde),
            crate::ngap_types::NgEnbId::ShortMacro(0x34b89),
            crate::ngap_types::NgEnbId::LongMacro(0x1abcde),
        ] {
            let mut ng_enb = baseline_request_ies();
            ng_enb.global_ran_node_id = GlobalRanNodeId::GlobalNgEnbId {
                plmn_identity: [0x00, 0xf1, 0x10],
                ng_enb_id: id,
            };
            requests.push(ng_enb);
        }
        for drx in [
            PagingDrx::V32,
            PagingDrx::V64,
            PagingDrx::V128,
            PagingDrx::V256,
        ] {
            let mut ies = baseline_request_ies();
            ies.default_paging_drx = drx;
            ies.ran_node_name = Some("gnb-west 1".to_string());
            requests.push(ies);
        }
        let mut rich = baseline_request_ies();
        rich.ran_node_name = Some("x".repeat(150));
        rich.supported_ta_list = (0..3u8)
            .map(|t| SupportedTaItem {
                tac: [t, 0xff, 0x10],
                broadcast_plmn_list: vec![
                    BroadcastPlmnItem {
                        plmn_identity: [0x99, 0xf9, 0x07],
                        tai_slice_support_list: vec![
                            crate::ngap_types::SNssai { sst: 1, sd: None },
                            crate::ngap_types::SNssai {
                                sst: 255,
                                sd: Some([0x00, 0x00, 0x01]),
                            },
                        ],
                    },
                    BroadcastPlmnItem {
                        plmn_identity: [0x13, 0x20, 0x06],
                        // 0xFFFFFF is "no SD": read back as absent.
                        tai_slice_support_list: vec![crate::ngap_types::SNssai {
                            sst: 2,
                            sd: Some([0xff, 0xff, 0xff]),
                        }],
                    },
                ],
            })
            .collect();
        requests.push(rich);

        for (i, r) in requests.iter().enumerate() {
            let data = crate::gnb_pdus::ng_setup_request(r);
            assert_eq!(
                format!("{:?}", proceed_or_none(&data)),
                format!("{:?}", Some(expected_ng_setup_request(r))),
                "request {i}: {data:02x?}"
            );
        }
        // Refused: garbage, a truncation, a PDU that is not a request, nothing.
        let baseline = baseline_request();
        for (i, data) in [
            vec![0x00, 0x15, 0x00, 0x01, 0xff],
            baseline[..baseline.len() - 1].to_vec(),
            build_ng_setup_response_asn1(&create_test_context()).expect("response"),
            Vec::new(),
        ]
        .iter()
        .enumerate()
        {
            assert!(proceed_or_none(data).is_none(), "input {i}: {data:02x?}");
        }
    }

    /// #876, TS 38.413 §9.3.1.8: an ng-eNB's NG SETUP REQUEST is decoded with its
    /// ngENB-ID alternative and value, so the AMF can tell two ng-eNBs of equal value
    /// and different lengths apart; a gNB's has none.
    #[test]
    fn an_ng_enb_setup_keeps_its_ng_enb_id_length() {
        use crate::ngap_types::NgEnbId;
        for id in [
            NgEnbId::Macro(0x1234),
            NgEnbId::ShortMacro(0x1234),
            NgEnbId::LongMacro(0x1234),
        ] {
            let mut ies = baseline_request_ies();
            ies.global_ran_node_id = GlobalRanNodeId::GlobalNgEnbId {
                plmn_identity: [0x00, 0xf1, 0x10],
                ng_enb_id: id,
            };
            let data = crate::gnb_pdus::ng_setup_request(&ies);
            let request = proceed_or_none(&data).expect("decodes");
            assert_eq!(request.ng_enb_id, Some(id), "{id:?}");
        }
        let request = proceed_or_none(&baseline_request()).expect("decodes");
        assert_eq!(request.ng_enb_id, None, "a gNB");
    }

    /// §10.3.4.2 "Ignore IE": a not-comprehended IE marked ignore is dropped,
    /// and the procedure runs on the rest as if it had not been sent.
    #[test]
    fn ng_setup_request_unknown_ignore_ie_proceeds_silently() {
        let baseline = baseline_request();
        let spliced = with_unknown_ie(&baseline, 9999, 0x40);
        let NgSetupRequestDecode::Proceed { request, notify } =
            decode_ng_setup_request_asn1(&spliced)
        else {
            panic!("an ignorable unknown IE must not stop the procedure");
        };
        assert!(notify.is_empty(), "ignore is not reported: {notify:?}");
        assert_eq!(
            format!("{request:?}"),
            format!("{:?}", proceed_or_none(&baseline).expect("baseline")),
        );
    }

    /// §10.3.4.2 "Ignore IE and Notify Sender": the procedure runs, and the IE
    /// is handed back to be reported as not understood.
    #[test]
    fn ng_setup_request_unknown_notify_ie_proceeds_and_is_reported() {
        let baseline = baseline_request();
        let spliced = with_unknown_ie(&baseline, 9999, 0x80);
        let NgSetupRequestDecode::Proceed { request, notify } =
            decode_ng_setup_request_asn1(&spliced)
        else {
            panic!("a notify unknown IE must not stop the procedure");
        };
        assert_eq!(
            notify,
            vec![IeDiagnostic {
                ie_id: 9999,
                criticality: ngap_gen::Criticality::NOTIFY,
                type_of_error: ngap_gen::TypeOfError::NOT_UNDERSTOOD,
            }]
        );
        assert_eq!(
            format!("{request:?}"),
            format!("{:?}", proceed_or_none(&baseline).expect("baseline")),
        );
    }

    /// §10.3.4.2 "Reject IE": none of the request is executed, and the IE is
    /// reported -- alongside a notify IE, which does not soften it.
    #[test]
    fn ng_setup_request_unknown_reject_ie_rejects_the_request() {
        let baseline = baseline_request();
        let spliced = with_unknown_ie(&baseline, 9999, 0x00);
        let reject_9999 = IeDiagnostic {
            ie_id: 9999,
            criticality: ngap_gen::Criticality::REJECT,
            type_of_error: ngap_gen::TypeOfError::NOT_UNDERSTOOD,
        };
        assert!(
            matches!(decode_ng_setup_request_asn1(&spliced), NgSetupRequestDecode::Reject(ref d) if *d == [reject_9999]),
            "{:?}",
            decode_ng_setup_request_asn1(&spliced)
        );
        let both = with_unknown_ie(&with_unknown_ie(&baseline, 9998, 0x80), 9999, 0x00);
        assert!(
            matches!(decode_ng_setup_request_asn1(&both), NgSetupRequestDecode::Reject(ref d) if *d == [reject_9999]),
            "{:?}",
            decode_ng_setup_request_asn1(&both)
        );
    }

    /// §10.3.5: GlobalRANNodeID and SupportedTAList are criticality reject
    /// (§9.2.6.1), so either one missing rejects the request, reported as
    /// missing. DefaultPagingDRX is criticality ignore: absent, it defaults.
    #[test]
    fn ng_setup_request_missing_mandatory_ie_is_rejected_as_missing() {
        let baseline = baseline_request();
        for id in [
            ngap_gen::ID_GLOBAL_RAN_NODE_ID,
            ngap_gen::ID_SUPPORTED_TA_LIST,
        ] {
            let data = without_ie(&baseline, id);
            let expected = vec![IeDiagnostic {
                ie_id: id,
                criticality: ngap_gen::Criticality::REJECT,
                type_of_error: ngap_gen::TypeOfError::MISSING,
            }];
            assert!(
                matches!(decode_ng_setup_request_asn1(&data), NgSetupRequestDecode::Reject(ref d) if *d == expected),
                "IE {id}: {:?}",
                decode_ng_setup_request_asn1(&data)
            );
        }
        let no_drx = without_ie(&baseline, ngap_gen::ID_DEFAULT_PAGING_DRX);
        let request = proceed_or_none(&no_drx).expect("DefaultPagingDRX absent still proceeds");
        assert_eq!(request.default_paging_drx, ngap_gen::PagingDRX::V128);
    }

    fn reject_and_missing() -> Vec<IeDiagnostic> {
        vec![
            IeDiagnostic {
                ie_id: 9999,
                criticality: ngap_gen::Criticality::REJECT,
                type_of_error: ngap_gen::TypeOfError::NOT_UNDERSTOOD,
            },
            IeDiagnostic {
                ie_id: ngap_gen::ID_SUPPORTED_TA_LIST,
                criticality: ngap_gen::Criticality::REJECT,
                type_of_error: ngap_gen::TypeOfError::MISSING,
            },
            IeDiagnostic {
                ie_id: 9998,
                criticality: ngap_gen::Criticality::NOTIFY,
                type_of_error: ngap_gen::TypeOfError::NOT_UNDERSTOOD,
            },
        ]
    }

    /// The Failure's Criticality Diagnostics IE is the hand-derived one
    /// (IE list only, no procedure fields, in a response), and without
    /// diagnostics the Failure is unchanged. Cause protocol/abstract-syntax-
    /// error-reject is position 1 of CauseProtocol.
    #[test]
    fn ng_setup_failure_diagnostics_match_the_derivation() {
        assert_eq!(
            crate::ngap_handler::protocol_cause::ABSTRACT_SYNTAX_ERROR_REJECT,
            1
        );
        let all = reject_and_missing();
        for diagnostics in [&all[..1], &all[..]] {
            assert_eq!(
                build_ng_setup_failure_with_diagnostics_asn1(
                    3,
                    crate::ngap_handler::protocol_cause::ABSTRACT_SYNTAX_ERROR_REJECT,
                    Some(0),
                    diagnostics,
                ),
                crate::amf_pdus::ng_setup::ng_setup_failure((3, 1), Some(0), diagnostics),
                "{diagnostics:?}"
            );
        }
        assert_eq!(
            build_ng_setup_failure_with_diagnostics_asn1(4, 4, Some(2), &[]),
            build_ng_setup_failure_asn1(4, 4, Some(2)),
        );
    }

    /// The Response reports notify IEs in Criticality Diagnostics (id 19,
    /// criticality ignore): the hand-derived octets, which the generated codec
    /// reads back; without them the bytes are the stage 2 Response's; and the
    /// list is cut at maxnoofErrors rather than refused.
    #[test]
    fn ng_setup_response_reports_notify_ies_in_criticality_diagnostics() {
        use ngap_gen::{NGSetupResponseProtocolIEs_EntryValue as Ie, SuccessfulOutcomeValue};
        let ctx = create_test_context();
        assert_eq!(
            build_ng_setup_response_with_diagnostics_asn1(&ctx, &[]),
            build_ng_setup_response_asn1(&ctx)
        );
        let notify = vec![reject_and_missing()[2]];
        let many = vec![notify[0]; 300];
        for (diagnostics, reported) in [(&notify, 1usize), (&many, 256)] {
            let bytes =
                build_ng_setup_response_with_diagnostics_asn1(&ctx, diagnostics).expect("build");
            assert_eq!(bytes, derived_ng_setup_response(&ctx, diagnostics));
            let ngap_gen::NGAP_PDU::SuccessfulOutcome(outcome) =
                nextgcore_ngap_gen::decode(&bytes).expect("decode")
            else {
                panic!("successfulOutcome");
            };
            let SuccessfulOutcomeValue::Id_NGSetup(response) = outcome.value else {
                panic!("NG Setup Response");
            };
            let last = response.protocol_i_es.0.last().expect("IEs");
            assert_eq!(last.id.0, ngap_gen::ID_CRITICALITY_DIAGNOSTICS, "last IE");
            assert_eq!(last.criticality.0, ngap_gen::Criticality::IGNORE);
            let Ie::Id_CriticalityDiagnostics(cd) = &last.value else {
                panic!("Criticality Diagnostics");
            };
            assert_eq!(cd.procedure_code, None);
            assert_eq!(cd.triggering_message, None);
            let list = &cd.i_es_criticality_diagnostics.as_ref().expect("IE list").0;
            assert_eq!(list.len(), reported);
            assert_eq!(list[0].ie_id.0, 9998);
            assert_eq!(list[0].ie_criticality.0, ngap_gen::Criticality::NOTIFY);
            assert_eq!(
                list[0].type_of_error.0,
                ngap_gen::TypeOfError::NOT_UNDERSTOOD
            );
        }
    }

    /// The NG Setup Response's IEs, read back through the generated decoder.
    fn ng_setup_response_ies(bytes: &[u8]) -> Vec<ngap_gen::NGSetupResponseProtocolIEs_Entry> {
        let ngap_gen::NGAP_PDU::SuccessfulOutcome(outcome) =
            nextgcore_ngap_gen::decode(bytes).expect("decode")
        else {
            panic!("successfulOutcome");
        };
        let ngap_gen::SuccessfulOutcomeValue::Id_NGSetup(response) = outcome.value else {
            panic!("NG Setup Response");
        };
        response.protocol_i_es.0
    }

    /// The NG Setup Failure's (cause group, value) and TimeToWait, read back
    /// through the generated decoder.
    fn ng_setup_failure_values(bytes: &[u8]) -> ((u8, u8), Option<u8>) {
        use ngap_gen::NGSetupFailureProtocolIEs_EntryValue as Ie;
        let ngap_gen::NGAP_PDU::UnsuccessfulOutcome(outcome) =
            nextgcore_ngap_gen::decode(bytes).expect("decode")
        else {
            panic!("unsuccessfulOutcome");
        };
        let ngap_gen::UnsuccessfulOutcomeValue::Id_NGSetup(failure) = outcome.value else {
            panic!("NG Setup Failure");
        };
        let mut cause = None;
        let mut ttw = None;
        for e in failure.protocol_i_es.0 {
            match e.value {
                Ie::Id_Cause(c) => cause = cause_pair(&c).map(|(g, v)| (g, v as u8)),
                Ie::Id_TimeToWait(t) => ttw = Some(t.0),
                _ => {}
            }
        }
        (cause.expect("Cause"), ttw)
    }

    #[test]
    fn test_build_ng_setup_response_asn1() {
        use ngap_gen::NGSetupResponseProtocolIEs_EntryValue as Ie;
        let ctx = create_test_context();
        let bytes = build_ng_setup_response_asn1(&ctx).expect("build");
        let ies = ng_setup_response_ies(&bytes);
        assert!(matches!(&ies[0].value, Ie::Id_AMFName(n) if n.0 == "AMF-Test"));
        assert!(matches!(&ies[2].value, Ie::Id_RelativeAMFCapacity(c) if c.0 == 255));
    }

    /// amfd-09 — NG Setup Response field-completeness regression guard
    /// (TS 38.413 §9.2.6.2). Every NGSetupResponse must carry amfName, a
    /// non-empty servedGUAMIList, a non-empty PLMNSupportList with slice
    /// support, and a relativeAMFCapacity in range, so a strict-peer gNB can
    /// load-balance and select slices. Read back through the generated decoder.
    #[test]
    fn amfd09_ng_setup_response_field_completeness() {
        use ngap_gen::NGSetupResponseProtocolIEs_EntryValue as Ie;
        let ctx = create_test_context();
        let bytes = build_ng_setup_response_asn1(&ctx).expect("build NG Setup Response");
        let ies = ng_setup_response_ies(&bytes);

        let mut name = None;
        let mut guamis = None;
        let mut capacity = None;
        let mut plmns = None;
        for e in &ies {
            match &e.value {
                Ie::Id_AMFName(n) => name = Some(n.0.clone()),
                Ie::Id_ServedGUAMIList(l) => guamis = Some(l.0.clone()),
                Ie::Id_RelativeAMFCapacity(c) => capacity = Some(c.0),
                Ie::Id_PLMNSupportList(l) => plmns = Some(l.0.clone()),
                _ => {}
            }
        }
        // amfName present and as configured.
        assert_eq!(
            name.as_deref(),
            Some("AMF-Test"),
            "amfName missing/incorrect"
        );
        // servedGUAMIList non-empty.
        assert!(
            !guamis.expect("servedGUAMIList").is_empty(),
            "servedGUAMIList must be present and non-empty"
        );
        // relativeAMFCapacity in range 0..=255 (u8) — assert the configured value.
        assert_eq!(capacity, Some(255), "relativeAMFCapacity");
        // PLMNSupportList non-empty, with at least one slice in slice support.
        let plmns = plmns.expect("PLMNSupportList");
        assert!(
            !plmns.is_empty(),
            "PLMNSupportList must be present and non-empty"
        );
        assert!(
            plmns.iter().all(|p| !p.slice_support_list.0.is_empty()),
            "every PLMNSupportItem must carry at least one S-NSSAI"
        );
        assert_eq!(plmns[0].slice_support_list.0[0].s_nssai.sst.0, [1]);
    }

    #[test]
    fn test_build_ng_setup_failure_asn1() {
        let bytes = build_ng_setup_failure_asn1(4, 0, Some(2)); // Misc, overload, 5s wait
        assert_eq!(
            ng_setup_failure_values(&bytes),
            ((4, 0), Some(ngap_gen::TimeToWait::V5S))
        );
    }

    #[test]
    fn test_encode_plmn_id() {
        let plmn = PlmnId::new("999", "70");
        let bytes = plmn.to_ran_octets();

        // PLMN 999-70 should encode as:
        // Byte 0: MCC2 (9) << 4 | MCC1 (9) = 0x99
        // Byte 1: MNC3 (F) << 4 | MCC3 (9) = 0xF9
        // Byte 2: MNC2 (0) << 4 | MNC1 (7) = 0x07
        assert_eq!(bytes[0], 0x99);
        assert_eq!(bytes[1], 0xF9);
        assert_eq!(bytes[2], 0x07);
    }

    #[test]
    fn test_decode_plmn_id() {
        let bytes = [0x99, 0xF9, 0x70]; // PLMN 999-70
        let plmn = PlmnId::from_ran_octets(bytes);

        assert_eq!(plmn.mcc1, 9);
        assert_eq!(plmn.mcc2, 9);
        assert_eq!(plmn.mcc3, 9);
        assert_eq!(plmn.mnc1, 0);
        assert_eq!(plmn.mnc2, 7);
        assert_eq!(plmn.mnc3, 0xF); // 2-digit MNC indicator
    }

    #[test]
    fn test_ng_setup_failure_real_causes_roundtrip() {
        // Protocol / semantic-error (missing mandatory IE), v1s.
        let bytes = build_ng_setup_failure_asn1(3, 4, Some(0));
        assert_eq!(
            ng_setup_failure_values(&bytes),
            (
                (3, ngap_gen::CauseProtocol::SEMANTIC_ERROR),
                Some(ngap_gen::TimeToWait::V1S)
            )
        );

        // Misc / unknown-PLMN-or-SNPN (no served TAI overlap)
        let bytes = build_ng_setup_failure_asn1(4, 4, Some(0));
        assert_eq!(
            ng_setup_failure_values(&bytes).0,
            (4, ngap_gen::CauseMisc::UNKNOWN_PLMN_OR_SNPN)
        );
    }

    #[test]
    fn test_build_ue_context_release_command_cause_roundtrip() {
        use ngap_gen::UEContextReleaseCommandProtocolIEs_EntryValue as Ie;
        // group 0 = RadioNetwork, value 20 = user-inactivity
        let bytes = build_ue_context_release_command_asn1(42, 1001, 0, 20).expect("build");
        let ngap_gen::NGAP_PDU::InitiatingMessage(msg) =
            nextgcore_ngap_gen::decode(&bytes).expect("decode")
        else {
            panic!("initiatingMessage");
        };
        let ngap_gen::InitiatingMessageValue::Id_UEContextRelease(cmd) = msg.value else {
            panic!("UE Context Release Command");
        };
        let mut ids = None;
        let mut cause = None;
        for e in cmd.protocol_i_es.0 {
            match e.value {
                Ie::Id_UE_NGAP_IDs(ngap_gen::UE_NGAP_IDs::UE_NGAP_ID_pair(p)) => {
                    ids = Some((p.amf_ue_ngap_id.0, p.ran_ue_ngap_id.0))
                }
                Ie::Id_Cause(c) => cause = cause_pair(&c),
                _ => {}
            }
        }
        assert_eq!(ids, Some((42, 1001)));
        assert_eq!(
            cause,
            Some((0, i64::from(ngap_gen::CauseRadioNetwork::USER_INACTIVITY)))
        );
    }

    #[test]
    fn test_build_ng_reset_acknowledge_full_roundtrip() {
        let bytes = build_ng_reset_acknowledge_asn1(None, &[]).expect("build");
        assert_eq!(
            bytes,
            crate::amf_pdus::ng_setup::ng_reset_acknowledge(None, &[])
        );
    }

    #[test]
    fn test_build_ng_reset_acknowledge_partial_roundtrip() {
        let connections = vec![
            UeAssociatedLogicalNgConnectionItem {
                amf_ue_ngap_id: Some(7),
                ran_ue_ngap_id: Some(70),
            },
            UeAssociatedLogicalNgConnectionItem {
                amf_ue_ngap_id: Some(8),
                ran_ue_ngap_id: None,
            },
        ];
        let bytes = build_ng_reset_acknowledge_asn1(Some(connections.clone()), &[]).expect("build");
        assert_eq!(
            bytes,
            crate::amf_pdus::ng_setup::ng_reset_acknowledge(Some(&connections), &[])
        );
        // ... and the list reads back item for item.
        let ngap_gen::NGAP_PDU::SuccessfulOutcome(out) =
            nextgcore_ngap_gen::decode(&bytes).expect("decode")
        else {
            panic!("successfulOutcome");
        };
        let ngap_gen::SuccessfulOutcomeValue::Id_NGReset(ack) = out.value else {
            panic!("NG Reset Acknowledge");
        };
        let ngap_gen::NGResetAcknowledgeProtocolIEs_EntryValue::Id_UE_associatedLogicalNG_connectionList(list) =
            &ack.protocol_i_es.0[0].value
        else {
            panic!("the connection list");
        };
        let read: Vec<_> = list
            .0
            .iter()
            .map(|i| {
                (
                    i.amf_ue_ngap_id.as_ref().map(|a| a.0),
                    i.ran_ue_ngap_id.as_ref().map(|r| r.0),
                )
            })
            .collect();
        assert_eq!(read, vec![(Some(7), Some(70)), (Some(8), None)]);
    }

    /// The NG Resets the equivalence tests sweep: both reset types, connection
    /// lists of 1, 2 and 16 items, every presence combination of the two
    /// optional IDs, and IDs at the edges of their ranges, under a Cause from
    /// every group.
    fn ng_reset_matrix() -> Vec<NgReset> {
        let causes = [
            Cause::RadioNetwork(CauseRadioNetwork::Unspecified),
            Cause::Transport(CauseTransport::TransportResourceUnavailable),
            Cause::Nas(CauseNas::NormalRelease),
            Cause::Protocol(CauseProtocol::SemanticError),
            Cause::Misc(CauseMisc::OmIntervention),
        ];
        let ids: [(Option<u64>, Option<u32>); 5] = [
            (Some(0), Some(0)),
            (Some((1u64 << 40) - 1), Some(u32::MAX)),
            (Some(7), None),
            (None, Some(70)),
            (Some(256), Some(65_536)),
        ];
        let mut out = Vec::new();
        for cause in causes {
            out.push(NgReset {
                cause,
                reset_type: ResetType::NgInterface,
            });
            for (amf, ran) in ids {
                out.push(NgReset {
                    cause,
                    reset_type: ResetType::PartOfNgInterface(vec![
                        UeAssociatedLogicalNgConnectionItem {
                            amf_ue_ngap_id: amf,
                            ran_ue_ngap_id: ran,
                        },
                    ]),
                });
            }
            out.push(NgReset {
                cause,
                reset_type: ResetType::PartOfNgInterface(
                    ids.iter()
                        .take(2)
                        .map(|&(amf, ran)| UeAssociatedLogicalNgConnectionItem {
                            amf_ue_ngap_id: amf,
                            ran_ue_ngap_id: ran,
                        })
                        .collect(),
                ),
            });
            out.push(NgReset {
                cause,
                reset_type: ResetType::PartOfNgInterface(
                    (0..16)
                        .map(|i| UeAssociatedLogicalNgConnectionItem {
                            amf_ue_ngap_id: Some(1000 + i),
                            ran_ue_ngap_id: (i % 2 == 0).then_some(i as u32),
                        })
                        .collect(),
                ),
            });
        }
        out
    }

    /// #417 B3.2: every derived NG Reset ([`crate::gnb_pdus::ng_reset`])
    /// decodes, through the generated codec, to the reset the gNB sent -- with
    /// nothing to report.
    #[test]
    fn ng_reset_decodes_to_the_reset_sent() {
        let matrix = ng_reset_matrix();
        assert_eq!(matrix.len(), 40);
        for reset in matrix {
            let bytes = crate::gnb_pdus::ng_reset(&reset);
            let NgResetDecode::Proceed { reset: new, notify } = decode_ng_reset_asn1(&bytes) else {
                panic!("generated decode did not proceed for {reset:?}");
            };
            assert!(notify.is_empty());
            assert_eq!(new.reset_type, reset.reset_type, "{bytes:02x?}");
            assert_eq!(format!("{:?}", new.cause), format!("{:?}", reset.cause));
        }
    }

    /// #417 B3.2: the NG Reset Acknowledge is the hand-derived octets
    /// ([`crate::amf_pdus::ng_setup::ng_reset_acknowledge`]) for every
    /// connection list the matrix holds, and for a full reset.
    #[test]
    fn ng_reset_acknowledge_matches_the_derivation() {
        for reset in ng_reset_matrix() {
            let connections = match reset.reset_type {
                ResetType::NgInterface => None,
                ResetType::PartOfNgInterface(items) => Some(items),
            };
            let derived =
                crate::amf_pdus::ng_setup::ng_reset_acknowledge(connections.as_deref(), &[]);
            let new = build_ng_reset_acknowledge_asn1(connections, &[]).expect("generated build");
            assert_eq!(new, derived);
        }
    }

    /// The full-reset Acknowledge, derived from X.691 by hand: successfulOutcome
    /// (CHOICE index 1 of 3, extensible: `0 01` + pad = 0x20), procedure code
    /// 20, criticality reject (0x00), a 3-octet open type holding the SEQUENCE
    /// extension bit (0, padded) and an empty IE container (count 0x0000).
    #[test]
    fn ng_reset_acknowledge_golden_bytes() {
        assert_eq!(
            build_ng_reset_acknowledge_asn1(None, &[]).expect("build"),
            [0x20, 0x14, 0x00, 0x03, 0x00, 0x00, 0x00]
        );
    }

    /// The partial forms, derived from X.691 by hand. The connection list is
    /// SIZE (1..maxnoofNGConnectionsToReset = 65536); its upper bound is 64K,
    /// so §11.9.4.2 encodes the count as a general length determinant (`01`
    /// for one item), not the two-octet constrained count (`00 00`) the
    /// hand-written codec wrote before #417 -- which made the AMF misread a
    /// conformant gNB's partial NG Reset and send a non-conformant Acknowledge.
    /// The item: `60` = extension bit 0, AMF and RAN UE NGAP ID present, no
    /// iE-Extensions, then each ID as a 1-octet length-in-bits field (all zero)
    /// and its aligned value octet `00`.
    #[test]
    fn ng_reset_partial_golden_bytes() {
        let item = UeAssociatedLogicalNgConnectionItem {
            amf_ue_ngap_id: Some(0),
            ran_ue_ngap_id: Some(0),
        };
        // ResetType = partOfNG-Interface (CHOICE 1 of 3, no extension marker:
        // `01` + pad = 0x40), count 1, the item.
        let reset = crate::gnb_pdus::ng_reset(&NgReset {
            cause: Cause::RadioNetwork(CauseRadioNetwork::Unspecified),
            reset_type: ResetType::PartOfNgInterface(vec![item.clone()]),
        });
        assert_eq!(
            reset,
            [
                0x00, 0x14, 0x00, 0x13, 0x00, 0x00, 0x02, // header, 2 IEs
                0x00, 0x0f, 0x40, 0x02, 0x00, 0x00, // Cause radioNetwork/unspecified
                0x00, 0x58, 0x00, 0x06, 0x40, 0x01, 0x60, 0x00, 0x00, 0x00, // ResetType
            ]
        );
        assert!(matches!(
            decode_ng_reset_asn1(&reset),
            NgResetDecode::Proceed { reset: NgReset { reset_type: ResetType::PartOfNgInterface(ref l), .. }, .. }
                if *l == vec![item.clone()]
        ));
        assert_eq!(
            build_ng_reset_acknowledge_asn1(Some(vec![item]), &[]).expect("ack"),
            [
                0x20, 0x14, 0x00, 0x0c, 0x00, 0x00, 0x01, // header, 1 IE
                0x00, 0x6f, 0x40, 0x05, 0x01, 0x60, 0x00, 0x00, 0x00, // the list
            ]
        );
    }

    /// §10.3.4.2 for NG Reset: an unknown "ignore" IE is dropped, a "notify"
    /// one is reported in the Acknowledge, a "reject" one -- or a missing
    /// Reset Type -- terminates the procedure with an Error Indication.
    #[test]
    fn ng_reset_unknown_and_missing_ies_follow_their_criticality() {
        let base = crate::gnb_pdus::ng_reset(&NgReset {
            cause: Cause::Misc(CauseMisc::Unspecified),
            reset_type: ResetType::NgInterface,
        });

        let ignored = with_unknown_ie(&base, 9999, 0x40);
        assert!(matches!(
            decode_ng_reset_asn1(&ignored),
            NgResetDecode::Proceed { ref notify, .. } if notify.is_empty()
        ));

        let notified = with_unknown_ie(&base, 9999, 0x80);
        let NgResetDecode::Proceed { notify, .. } = decode_ng_reset_asn1(&notified) else {
            panic!("notify must proceed");
        };
        assert_eq!(notify.len(), 1);
        assert_eq!(notify[0].ie_id, 9999);
        // ... and the Acknowledge carries it.
        let ack = build_ng_reset_acknowledge_asn1(None, &notify).expect("ack");
        let ngap_gen::NGAP_PDU::SuccessfulOutcome(out) = nextgcore_ngap_gen::decode(&ack).unwrap()
        else {
            panic!("successfulOutcome");
        };
        let ngap_gen::SuccessfulOutcomeValue::Id_NGReset(ack) = out.value else {
            panic!("NG Reset Acknowledge");
        };
        let diag = ack
            .protocol_i_es
            .0
            .iter()
            .find_map(|e| match &e.value {
                ngap_gen::NGResetAcknowledgeProtocolIEs_EntryValue::Id_CriticalityDiagnostics(
                    d,
                ) => Some(d.clone()),
                _ => None,
            })
            .expect("Criticality Diagnostics");
        let item = &diag.i_es_criticality_diagnostics.unwrap().0[0];
        assert_eq!(item.ie_id.0, 9999);
        assert_eq!(item.ie_criticality.0, ngap_gen::Criticality::NOTIFY);

        let rejected = with_unknown_ie(&base, 9999, 0x00);
        let NgResetDecode::Reject(report) = decode_ng_reset_asn1(&rejected) else {
            panic!("reject must terminate the procedure");
        };
        assert_eq!(report.procedure.procedure_code, ngap_gen::ID_NG_RESET);
        assert_eq!(report.diagnostics[0].ie_id, 9999);

        // Reset Type removed: mandatory with criticality reject.
        let mut pdu = nextgcore_ngap_gen::decode(&base).expect("decode");
        let ngap_gen::NGAP_PDU::InitiatingMessage(ref mut msg) = pdu else {
            panic!("initiatingMessage");
        };
        let ngap_gen::InitiatingMessageValue::Id_NGReset(ref mut req) = msg.value else {
            panic!("NG Reset");
        };
        req.protocol_i_es
            .0
            .retain(|e| e.id.0 != ngap_gen::ID_RESET_TYPE);
        let no_type = nextgcore_ngap_gen::encode(&pdu).expect("encode");
        let NgResetDecode::Reject(report) = decode_ng_reset_asn1(&no_type) else {
            panic!("a missing Reset Type must reject");
        };
        assert_eq!(report.diagnostics[0].ie_id, ngap_gen::ID_RESET_TYPE);
        assert_eq!(
            report.diagnostics[0].type_of_error,
            ngap_gen::TypeOfError::MISSING
        );
    }

    /// #417 B3.2: OVERLOAD START is the hand-derived octets for every input
    /// percentage -- the AMF clamps it into TrafficLoadReductionIndication's
    /// 1..99 -- and OVERLOAD STOP is too.
    #[test]
    fn overload_matches_the_derivation() {
        for percent in 0..=u8::MAX {
            assert_eq!(
                build_overload_start_asn1(percent).expect("generated"),
                crate::amf_pdus::ng_setup::overload_start(percent.clamp(1, 99)),
                "{percent}"
            );
        }
        assert_eq!(
            build_overload_stop_asn1().expect("generated"),
            crate::amf_pdus::ng_setup::overload_stop()
        );
    }

    /// Both messages, derived from X.691 by hand.
    ///
    /// OVERLOAD START, 40%: initiatingMessage (0x00), procedure code 22 (0x16),
    /// criticality ignore (0x40), an 8-octet open type: SEQUENCE extension bit
    /// (0, padded), IE count 1 (00 01), then IE id 9 (00 09), criticality
    /// ignore (0x40), a 1-octet value: TrafficLoadReductionIndication
    /// INTEGER (1..99) holds 40 - 1 = 39 in 7 bits, `0100111` + pad = 0x4e.
    ///
    /// OVERLOAD STOP: procedure code 23 (0x17), criticality reject (0x00), a
    /// 3-octet open type holding the extension bit and an empty container.
    #[test]
    fn overload_golden_bytes() {
        assert_eq!(
            build_overload_start_asn1(40).expect("start"),
            [0x00, 0x16, 0x40, 0x08, 0x00, 0x00, 0x01, 0x00, 0x09, 0x40, 0x01, 0x4e]
        );
        assert_eq!(
            build_overload_stop_asn1().expect("stop"),
            [0x00, 0x17, 0x00, 0x03, 0x00, 0x00, 0x00]
        );
    }

    fn ho_causes() -> Vec<Cause> {
        vec![
            Cause::RadioNetwork(CauseRadioNetwork::Unspecified),
            Cause::RadioNetwork(CauseRadioNetwork::HoTargetNotAllowed),
            Cause::Transport(CauseTransport::TransportResourceUnavailable),
            Cause::Nas(CauseNas::NormalRelease),
            Cause::Protocol(CauseProtocol::SemanticError),
            Cause::Misc(CauseMisc::Unspecified),
        ]
    }

    const HO_IDS: [(u64, u32); 4] = [(0, 0), ((1 << 40) - 1, u32::MAX), (256, 65_536), (7, 70)];

    /// #417 B3.2: HANDOVER PREPARATION FAILURE and HANDOVER CANCEL ACKNOWLEDGE
    /// are the hand-derived octets over every ID edge and Cause group.
    #[test]
    fn handover_preparation_failure_matches_the_derivation() {
        use crate::amf_pdus::ng_setup as d;
        for (amf, ran) in HO_IDS {
            for cause in ho_causes() {
                let msg = HandoverPreparationFailure {
                    amf_ue_ngap_id: amf,
                    ran_ue_ngap_id: ran,
                    cause,
                    failure_container: None,
                    criticality_diagnostics: None,
                };
                assert_eq!(
                    build_handover_preparation_failure_asn1(&msg).expect("generated"),
                    d::handover_preparation_failure(amf, ran, d::cause_position(&cause)),
                    "{amf}/{ran} {cause:?}"
                );
            }
            assert_eq!(
                build_handover_cancel_acknowledge_asn1(amf, ran, &[]).expect("generated"),
                d::handover_cancel_acknowledge(amf, ran, &[])
            );
        }
    }

    /// #417 B3.2: the derived HANDOVER CANCEL, HANDOVER NOTIFY and HANDOVER
    /// FAILURE ([`crate::gnb_pdus`]) decode, through the generated codec, to
    /// the values the gNB sent.
    #[test]
    fn handover_messages_decode_to_the_values_sent() {
        let uli = UserLocationInformation::Nr {
            nr_cgi_plmn: [0x99, 0xf9, 0x07],
            nr_cell_identity: 0x0_0000_0010,
            tai_plmn: [0x99, 0xf9, 0x07],
            tai_tac: [0x00, 0x00, 0x01],
            nid: None,
        };
        for (amf, ran) in HO_IDS {
            for cause in ho_causes() {
                let bytes = crate::gnb_pdus::handover_cancel(&HandoverCancel {
                    amf_ue_ngap_id: amf,
                    ran_ue_ngap_id: ran,
                    cause,
                });
                let NasTransportDecode::Proceed {
                    message,
                    error_indication: None,
                } = decode_handover_cancel_asn1(&bytes)
                else {
                    panic!("cancel did not proceed");
                };
                assert_eq!((message.amf_ue_ngap_id, message.ran_ue_ngap_id), (amf, ran));
                assert_eq!(format!("{:?}", message.cause), format!("{cause:?}"));

                let bytes = crate::gnb_pdus::handover_failure(&HandoverFailure {
                    amf_ue_ngap_id: amf,
                    cause,
                    failure_container: None,
                    criticality_diagnostics: None,
                });
                let NasTransportDecode::Proceed {
                    message,
                    error_indication: None,
                } = decode_handover_failure_asn1(&bytes)
                else {
                    panic!("failure did not proceed");
                };
                assert_eq!(message.amf_ue_ngap_id, amf);
                assert_eq!(format!("{:?}", message.cause), format!("{cause:?}"));
            }
            let bytes = crate::gnb_pdus::handover_notify(&HandoverNotify {
                amf_ue_ngap_id: amf,
                ran_ue_ngap_id: ran,
                user_location_info: uli.clone(),
            });
            let NasTransportDecode::Proceed {
                message: (a, r, l),
                error_indication: None,
            } = decode_handover_notify_asn1(&bytes)
            else {
                panic!("notify did not proceed");
            };
            assert_eq!((a, r), (amf, ran));
            assert_eq!(format!("{l:?}"), format!("{:?}", Some(uli.clone())));
        }
    }

    /// HANDOVER PREPARATION FAILURE and HANDOVER CANCEL ACKNOWLEDGE, derived
    /// from X.691 by hand for AMF UE NGAP ID 1, RAN UE NGAP ID 2, Cause
    /// radioNetwork/unspecified.
    ///
    /// Failure: unsuccessfulOutcome (CHOICE 2 of 3, extensible: `0 10` + pad =
    /// 0x40), procedure code 12, criticality reject, then 3 IEs, each
    /// criticality ignore (0x40): AMF UE NGAP ID 10 = `00 0a 40 02 00 01`
    /// (INTEGER 0..2^40-1: 3-bit octet count 0 + pad, value 01), RAN UE NGAP ID
    /// 85 = `00 55 40 02 00 02`, Cause 15 = `00 0f 40 02 00 00`.
    /// Cancel Ack: successfulOutcome (0x20), procedure code 10, reject, two IEs.
    #[test]
    fn handover_failure_and_cancel_ack_golden_bytes() {
        let failure = build_handover_preparation_failure_asn1(&HandoverPreparationFailure {
            amf_ue_ngap_id: 1,
            ran_ue_ngap_id: 2,
            cause: Cause::RadioNetwork(CauseRadioNetwork::Unspecified),
            failure_container: None,
            criticality_diagnostics: None,
        })
        .expect("build");
        assert_eq!(
            failure,
            [
                0x40, 0x0c, 0x00, 0x15, 0x00, 0x00, 0x03, //
                0x00, 0x0a, 0x40, 0x02, 0x00, 0x01, //
                0x00, 0x55, 0x40, 0x02, 0x00, 0x02, //
                0x00, 0x0f, 0x40, 0x02, 0x00, 0x00,
            ]
        );
        assert_eq!(
            build_handover_cancel_acknowledge_asn1(1, 2, &[]).expect("build"),
            [
                0x20, 0x0a, 0x00, 0x0f, 0x00, 0x00, 0x02, //
                0x00, 0x0a, 0x40, 0x02, 0x00, 0x01, //
                0x00, 0x55, 0x40, 0x02, 0x00, 0x02,
            ]
        );
    }

    /// §10.3.4.2 for the three received messages: Cancel (response, no
    /// unsuccessful outcome) and Notify (no response) are terminated by a
    /// "reject" IE and report "notify" ones; Failure (a response) only reports
    /// "notify" ones and leaves a "reject" one to local handling.
    #[test]
    fn handover_messages_follow_unknown_ie_criticality() {
        let cancel = crate::gnb_pdus::handover_cancel(&HandoverCancel {
            amf_ue_ngap_id: 1,
            ran_ue_ngap_id: 2,
            cause: Cause::Misc(CauseMisc::Unspecified),
        });
        assert!(matches!(
            decode_handover_cancel_asn1(&with_unknown_ie(&cancel, 9999, 0x00)),
            NasTransportDecode::Reject(ref r) if r.procedure.procedure_code == ngap_gen::ID_HANDOVER_CANCEL
        ));
        let NasTransportDecode::Proceed {
            error_indication: Some(report),
            ..
        } = decode_handover_cancel_asn1(&with_unknown_ie(&cancel, 9999, 0x80))
        else {
            panic!("notify must proceed and be reported");
        };
        // ... in the Acknowledge.
        let ack = build_handover_cancel_acknowledge_asn1(1, 2, &report.diagnostics).unwrap();
        assert_eq!(
            ack,
            crate::amf_pdus::ng_setup::handover_cancel_acknowledge(1, 2, &report.diagnostics),
            "Criticality Diagnostics IE 19, as derived"
        );

        let notify = crate::gnb_pdus::handover_notify(&HandoverNotify {
            amf_ue_ngap_id: 1,
            ran_ue_ngap_id: 2,
            user_location_info: UserLocationInformation::Nr {
                nr_cgi_plmn: [0x99, 0xf9, 0x07],
                nr_cell_identity: 1,
                tai_plmn: [0x99, 0xf9, 0x07],
                tai_tac: [0, 0, 1],
                nid: None,
            },
        });
        assert!(matches!(
            decode_handover_notify_asn1(&with_unknown_ie(&notify, 9999, 0x00)),
            NasTransportDecode::Reject(_)
        ));
        assert!(matches!(
            decode_handover_notify_asn1(&with_unknown_ie(&notify, 9999, 0x80)),
            NasTransportDecode::Proceed {
                error_indication: Some(_),
                ..
            }
        ));

        let failure = crate::gnb_pdus::handover_failure(&HandoverFailure {
            amf_ue_ngap_id: 1,
            cause: Cause::Misc(CauseMisc::Unspecified),
            failure_container: None,
            criticality_diagnostics: None,
        });
        assert!(matches!(
            decode_handover_failure_asn1(&with_unknown_ie(&failure, 9999, 0x00)),
            NasTransportDecode::Reject(_)
        ));
        assert!(matches!(
            decode_handover_failure_asn1(&with_unknown_ie(&failure, 9999, 0x40)),
            NasTransportDecode::Proceed {
                error_indication: None,
                ..
            }
        ));
    }

    /// The transfer the AMF builds for an EPS->5GS handover, read back VALUE
    /// by value through the generated strict decode (#417 stage B3.2; it was
    /// read by the hand-written transfer parser).
    #[test]
    fn test_n2_sm_setup_request_transfer_roundtrip() {
        use ngap_gen::PDUSessionResourceSetupRequestTransferProtocolIEs_EntryValue as Ie;
        let bytes = build_n2_sm_setup_request_transfer(0x0000_0001, [127, 0, 0, 1], 9, 9, 8)
            .expect("build");
        let decoded = nextgcore_ngap_gen::decode_contained::<
            ngap_gen::PDUSessionResourceSetupRequestTransfer,
        >(&bytes)
        .expect("transfer decode");

        let (mut tunnel, mut session_type, mut flows) = (None, None, None);
        for entry in decoded.protocol_i_es.0 {
            match entry.value {
                Ie::Id_UL_NGU_UP_TNLInformation(
                    ngap_gen::UPTransportLayerInformation::GTPTunnel(t),
                ) => tunnel = Some(t),
                Ie::Id_PDUSessionType(t) => session_type = Some(t.0),
                Ie::Id_QosFlowSetupRequestList(l) => flows = Some(l.0),
                _ => {}
            }
        }
        let tunnel = tunnel.expect("UL NG-U tunnel");
        assert_eq!(tunnel.gtp_teid.0, vec![0, 0, 0, 1]);
        assert_eq!(tunnel.transport_layer_address.0.len(), 32);
        assert_eq!(
            tunnel.transport_layer_address.0.as_raw_slice(),
            [127, 0, 0, 1]
        );
        assert_eq!(session_type, Some(ngap_gen::PDUSessionType::IPV4));
        let flows = flows.expect("QoS flow list");
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].qos_flow_identifier.0, 9);
        match &flows[0].qos_flow_level_qos_parameters.qos_characteristics {
            ngap_gen::QosCharacteristics::NonDynamic5QI(desc) => assert_eq!(desc.five_qi.0, 9),
            other => panic!("Expected NonDynamic5QI, got {other:?}"),
        }
        assert_eq!(
            flows[0]
                .qos_flow_level_qos_parameters
                .allocation_and_retention_priority
                .priority_level_arp
                .0,
            8
        );
    }

    /// The Setup Response Transfer a gNB sends, as the hand-derived octets of
    /// [`crate::amf_pdus::session::setup_response_transfer`], read by the
    /// production parser to its TEID, address and QFIs.
    #[test]
    fn test_parse_n2_sm_setup_response_transfer() {
        let bytes =
            crate::amf_pdus::session::setup_response_transfer(0xdead_beef, [10, 45, 0, 3], &[9]);
        let endpoint = parse_n2_sm_setup_response_transfer(&bytes).expect("parse");
        assert_eq!(endpoint.teid, 0xdeadbeef);
        assert_eq!(endpoint.address, vec![10, 45, 0, 3]);
        assert_eq!(endpoint.qfis, vec![9]);

        let several =
            crate::amf_pdus::session::setup_response_transfer(1, [192, 168, 1, 2], &[0, 1, 63]);
        let endpoint = parse_n2_sm_setup_response_transfer(&several).expect("parse");
        assert_eq!(
            (endpoint.teid, endpoint.address, endpoint.qfis),
            (1, vec![192, 168, 1, 2], vec![0, 1, 63])
        );

        // Strict: garbage bytes are rejected, not best-effort parsed
        assert!(parse_n2_sm_setup_response_transfer(&[0x09, 0x00, 0x00]).is_none());
    }

    /// The Release Command is the derived octets, and the generated decode
    /// reads its one session and that session's transfer back to Cause
    /// nas/normal-release.
    #[test]
    fn test_release_command_carries_release_transfer() {
        use ngap_gen::PDUSessionResourceReleaseCommandProtocolIEs_EntryValue as Ie;
        let bytes = build_pdu_session_resource_release_command_asn1(42, 1001, &[5]).expect("build");
        assert_eq!(
            Some(bytes.clone()),
            crate::amf_pdus::session::pdu_session_resource_release_command(42, 1001, &[5])
        );

        let ngap_gen::NGAP_PDU::InitiatingMessage(msg) =
            nextgcore_ngap_gen::decode(&bytes).expect("decode")
        else {
            panic!("initiatingMessage");
        };
        assert_eq!(
            msg.procedure_code.0,
            ngap_gen::ID_PDU_SESSION_RESOURCE_RELEASE
        );
        let ngap_gen::InitiatingMessageValue::Id_PDUSessionResourceRelease(cmd) = msg.value else {
            panic!("PDU Session Resource Release Command");
        };
        let mut ids = (None, None);
        let mut items = None;
        for entry in cmd.protocol_i_es.0 {
            match entry.value {
                Ie::Id_AMF_UE_NGAP_ID(v) => ids.0 = Some(v.0),
                Ie::Id_RAN_UE_NGAP_ID(v) => ids.1 = Some(v.0),
                Ie::Id_PDUSessionResourceToReleaseListRelCmd(l) => items = Some(l.0),
                other => panic!("unexpected {other:?}"),
            }
        }
        assert_eq!(ids, (Some(42), Some(1001)));
        let items = items.expect("To Release list");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].pdu_session_id.0, 5);
        let transfer = nextgcore_ngap_gen::decode_contained::<
            ngap_gen::PDUSessionResourceReleaseCommandTransfer,
        >(&items[0].pdu_session_resource_release_command_transfer.0)
        .expect("transfer decode");
        assert_eq!(
            transfer.cause,
            ngap_gen::Cause::Nas(ngap_gen::CauseNas(ngap_gen::CauseNas::NORMAL_RELEASE))
        );
    }

    // ========================================================================
    // T0.1: Initial Context Setup Request (TS 38.413 §8.3.1)
    // ========================================================================

    #[test]
    fn test_build_initial_context_setup_request_mandatory_ies_and_kgnb() {
        let ctx = create_test_context();

        // A non-zero KgNB (would be the KDF output in production).
        let kgnb = [0xABu8; 32];
        // Replayed UE security capabilities (EA0-3 / IA0-3 on the wire octet).
        let sec_cap = crate::context::UeSecurityCapability {
            ea: 0xF0,
            ia: 0xF0,
            eea: 0x00,
            eia: 0x00,
        };
        let allowed = vec![crate::context::SNssai {
            sst: 1,
            sd: Some(0x010203),
        }];
        // Piggybacked (already-protected) Registration Accept stand-in.
        let nas_pdu = vec![0x7E, 0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x00, 0x42];

        let bytes = build_initial_context_setup_request_asn1(
            &ctx,
            0x0000_0001,
            0x0000_0002,
            &allowed,
            &sec_cap,
            &kgnb,
            Some(&nas_pdu),
        )
        .expect("build ICS request");
        assert!(!bytes.is_empty());

        // Strict peer: the generated decode must accept it and give back every
        // IE's VALUE (#417 stage B3.2: this was the hand-written parser).
        use ngap_gen::InitialContextSetupRequestProtocolIEs_EntryValue as Ie;
        fn bits(b: &bitvec::prelude::BitSlice<u8, bitvec::prelude::Msb0>) -> u64 {
            b.iter().fold(0, |v, bit| v << 1 | u64::from(*bit))
        }
        let ngap_gen::NGAP_PDU::InitiatingMessage(msg) =
            nextgcore_ngap_gen::decode(&bytes).expect("decode ICS request")
        else {
            panic!("initiatingMessage");
        };
        let ngap_gen::InitiatingMessageValue::Id_InitialContextSetup(req) = msg.value else {
            panic!("Expected InitialContextSetupRequest");
        };
        let (mut amf, mut ran, mut guami, mut allowed_nssai) = (None, None, None, None);
        let (mut caps, mut key, mut nas) = (None, None, None);
        for entry in req.protocol_i_es.0 {
            match entry.value {
                Ie::Id_AMF_UE_NGAP_ID(v) => amf = Some(v.0),
                Ie::Id_RAN_UE_NGAP_ID(v) => ran = Some(v.0),
                Ie::Id_GUAMI(v) => guami = Some(v),
                Ie::Id_AllowedNSSAI(v) => allowed_nssai = Some(v.0),
                Ie::Id_UESecurityCapabilities(v) => caps = Some(v),
                Ie::Id_SecurityKey(v) => key = Some(v.0),
                Ie::Id_NAS_PDU(v) => nas = Some(v.0),
                _ => {}
            }
        }

        // Mandatory IEs
        assert_eq!((amf, ran), (Some(1), Some(2)));
        // GUAMI from the AMF's served GUAMI (region 2, set 1, pointer 0)
        let guami = guami.expect("GUAMI");
        assert_eq!(bits(&guami.amf_region_id.0), 2);
        assert_eq!(bits(&guami.amf_set_id.0), 1);
        assert_eq!(bits(&guami.amf_pointer.0), 0);
        assert_eq!(
            guami.plmn_identity.0,
            PlmnId::new("999", "70").to_ran_octets()
        );
        // Allowed NSSAI round-trips with the SD packed as 3 bytes
        let allowed_nssai = allowed_nssai.expect("Allowed NSSAI");
        assert_eq!(allowed_nssai.len(), 1);
        assert_eq!(allowed_nssai[0].s_nssai.sst.0, vec![1]);
        assert_eq!(
            allowed_nssai[0].s_nssai.sd.as_ref().map(|sd| sd.0.clone()),
            Some(vec![0x01, 0x02, 0x03])
        );
        // Replayed UE security capabilities: NGAP §9.3.1.86 drops the null
        // algorithm (NAS 0xF0 = EA0|EA1|EA2|EA3 -> NEA1|NEA2|NEA3 = 0xE000).
        let caps = caps.expect("UE Security Capabilities");
        assert_eq!(bits(&caps.n_rencryption_algorithms.0), 0xE000);
        assert_eq!(bits(&caps.n_rintegrity_protection_algorithms.0), 0xE000);
        assert_eq!(bits(&caps.eutr_aencryption_algorithms.0), 0);
        assert_eq!(bits(&caps.eutr_aintegrity_protection_algorithms.0), 0);
        // UE Security Key = KgNB, non-zero and exactly the derived value
        let key = key.expect("Security Key");
        assert_eq!(key.len(), 256);
        assert_eq!(key.as_raw_slice(), kgnb);
        // Piggybacked Registration Accept survives the round-trip
        assert_eq!(nas.as_deref(), Some(nas_pdu.as_slice()));
    }

    #[test]
    fn test_build_initial_context_setup_request_requires_served_guami() {
        // No served GUAMI -> cannot build a valid ICS request (mandatory IE).
        let mut ctx = AmfContext::new();
        ctx.num_of_served_guami = 0;
        let sec_cap = crate::context::UeSecurityCapability::default();
        let result =
            build_initial_context_setup_request_asn1(&ctx, 1, 2, &[], &sec_cap, &[0u8; 32], None);
        assert!(result.is_none());
    }

    // ========================================================================
    // T1.7: Cause conversion safety (no unsafe transmute on wire-decoded data)
    // ========================================================================

    #[test]
    fn test_cause_value_conversions_in_range() {
        // Every group maps a known wire value to the expected typed cause.
        // group 0 = RadioNetwork, value 20 = user-inactivity
        assert_eq!(
            build_cause(0, 20),
            Cause::RadioNetwork(CauseRadioNetwork::UserInactivity)
        );
        // RadioNetwork extension boundary (value 46)
        assert_eq!(
            build_cause(0, 46),
            Cause::RadioNetwork(CauseRadioNetwork::ReleaseDueToPreEmption)
        );
        // group 1 = Transport
        assert_eq!(
            build_cause(1, 0),
            Cause::Transport(CauseTransport::TransportResourceUnavailable)
        );
        // group 2 = NAS
        assert_eq!(
            build_cause(2, 1),
            Cause::Nas(CauseNas::AuthenticationFailure)
        );
        // group 3 = Protocol, value 4 = semantic-error
        assert_eq!(
            build_cause(3, 4),
            Cause::Protocol(CauseProtocol::SemanticError)
        );
        // group 4 = Misc, value 4 = unknown-PLMN-or-SNPN
        assert_eq!(build_cause(4, 4), Cause::Misc(CauseMisc::UnknownPlmnOrSnpn));
    }

    #[test]
    fn test_out_of_range_cause_values_fall_back_safely() {
        // Out-of-range values (would have been UB under the old transmute) must
        // map to the per-group "unspecified" fallback, not undefined behaviour.

        // RadioNetwork: valid 0..=46; 47 and the max u8 fall back.
        assert_eq!(radio_network_cause(47), CauseRadioNetwork::Unspecified);
        assert_eq!(radio_network_cause(u8::MAX), CauseRadioNetwork::Unspecified);
        assert_eq!(
            build_cause(0, 200),
            Cause::RadioNetwork(CauseRadioNetwork::Unspecified)
        );

        // Protocol: valid 0..=6; 7 and beyond fall back.
        assert_eq!(protocol_cause(7), CauseProtocol::Unspecified);
        assert_eq!(protocol_cause(u8::MAX), CauseProtocol::Unspecified);
        assert_eq!(
            build_cause(3, 7),
            Cause::Protocol(CauseProtocol::Unspecified)
        );

        // Misc: valid 0..=5; 6 and beyond fall back.
        assert_eq!(misc_cause(6), CauseMisc::Unspecified);
        assert_eq!(misc_cause(u8::MAX), CauseMisc::Unspecified);
        assert_eq!(build_cause(4, 99), Cause::Misc(CauseMisc::Unspecified));

        // Unknown cause group falls back to Misc/Unspecified.
        assert_eq!(build_cause(9, 0), Cause::Misc(CauseMisc::Unspecified));
    }

    #[test]
    fn test_out_of_range_cause_value_encodes_and_decodes_safely() {
        // End-to-end: an out-of-range RadioNetwork value must not UB; it
        // degrades to Unspecified and still round-trips through the encoder,
        // read back by the generated decode (#417 stage B3.2).
        let bytes = build_ng_setup_failure_asn1(0, 250, Some(0));
        let ngap_gen::NGAP_PDU::UnsuccessfulOutcome(msg) =
            nextgcore_ngap_gen::decode(&bytes).expect("decode")
        else {
            panic!("unsuccessfulOutcome");
        };
        let ngap_gen::UnsuccessfulOutcomeValue::Id_NGSetup(f) = msg.value else {
            panic!("Expected NgSetupFailure");
        };
        let cause = f.protocol_i_es.0.into_iter().find_map(|e| match e.value {
            ngap_gen::NGSetupFailureProtocolIEs_EntryValue::Id_Cause(c) => Some(c),
            _ => None,
        });
        assert_eq!(
            cause,
            Some(ngap_gen::Cause::RadioNetwork(ngap_gen::CauseRadioNetwork(
                ngap_gen::CauseRadioNetwork::UNSPECIFIED
            )))
        );
    }

    #[test]
    fn test_initial_context_setup_response_failure_roundtrip() {
        // A Response/Failure as the hand-derived gNB stand-ins (#417 stage
        // B3.2: they were the hand-written builders), then the AMF-side
        // decoders must recover the UE NGAP IDs (used to gate the registration
        // on the ICS Response).
        let resp = crate::gnb_pdus::initial_context_setup_response(
            &crate::ngap_types::InitialContextSetupResponse {
                amf_ue_ngap_id: 7,
                ran_ue_ngap_id: 9,
            },
        );
        assert!(matches!(
            decode_initial_context_setup_response_asn1(&resp),
            InitialContextSetupOutcomeDecode::Decoded {
                amf_ue_ngap_id: Some(7),
                ran_ue_ngap_id: Some(9),
                cause: None,
                error_indication: None,
                ..
            }
        ));

        let fail = crate::gnb_pdus::initial_context_setup_failure(
            &crate::ngap_types::InitialContextSetupFailure {
                amf_ue_ngap_id: 11,
                ran_ue_ngap_id: 13,
                cause: Cause::RadioNetwork(CauseRadioNetwork::Unspecified),
            },
        );
        assert!(matches!(
            decode_initial_context_setup_failure_asn1(&fail),
            InitialContextSetupOutcomeDecode::Decoded {
                amf_ue_ngap_id: Some(11),
                ran_ue_ngap_id: Some(13),
                cause: Some((crate::ngap_handler::cause_group::RADIO_NETWORK, 0)),
                error_indication: None,
                ..
            }
        ));
    }

    // ====================================================================
    // #417 stage 4: the UE Context Release family on the generated codec
    // ====================================================================

    /// The upper bound of AMF-UE-NGAP-ID, INTEGER (0..1099511627775) (TS 38.413
    /// §9.3.3.1).
    const MAX_AMF_UE_NGAP_ID: u64 = (1 << 40) - 1;

    /// AMF UE NGAP IDs at every APER length boundary of INTEGER (0..2^40-1),
    /// and past the upper bound.
    const AMF_IDS: [u64; 12] = [
        0,
        1,
        255,
        256,
        65_535,
        65_536,
        16_777_215,
        16_777_216,
        u32::MAX as u64,
        1 << 32,
        MAX_AMF_UE_NGAP_ID,
        MAX_AMF_UE_NGAP_ID + 1,
    ];

    /// RAN UE NGAP IDs at every APER length boundary of INTEGER (0..2^32-1).
    const RAN_IDS: [u32; 8] = [0, 1, 255, 256, 65_535, 65_536, 16_777_216, u32::MAX];

    /// The `(group, value)` the AMF's [`build_cause`] turns a requested
    /// `(group, value)` into, as wire numbers: the value cut to a `u8`; a
    /// value the AMF's Cause type has no member for becomes the group's
    /// "unspecified" (radioNetwork 0, transport 1, nas 3, protocol 6, misc 5);
    /// an unknown group becomes misc/unspecified. This is the AMF's own
    /// policy (T1.7), restated so the encoding of its result can be checked
    /// against [`crate::amf_pdus::session`]; the radioNetwork member set ends
    /// at release-due-to-pre-emption (46), the second V17.9 addition.
    fn clamped_cause(group: u8, value: i64) -> (u8, u8) {
        let v = value as u8;
        match group {
            0 if v <= 46 => (0, v),
            0 => (0, 0),
            1 => (1, u8::from(v != 0)),
            2 => (2, v.min(3)),
            3 => (3, v.min(6)),
            4 => (4, v.min(5)),
            _ => (4, 5),
        }
    }

    /// #417 stage B3.2: the UE Context Release Command is the hand-derived
    /// octets of [`crate::amf_pdus::session::ue_context_release_command`] --
    /// every cause group and value the AMF can be handed (out-of-range ones
    /// included, which clamp through `build_cause`), and every ID length --
    /// and an out-of-range AMF UE NGAP ID is refused.
    #[test]
    fn ue_context_release_command_is_the_derived_octets() {
        use crate::amf_pdus::session::ue_context_release_command as derived;
        let mut compared = 0;
        for group in 0..=5u8 {
            for value in -1..=1000i64 {
                let (g, v) = clamped_cause(group, value);
                assert_eq!(
                    build_ue_context_release_command_asn1(42, 1001, group, value),
                    derived(42, Some(1001), g, v),
                    "group {group} value {value}"
                );
                compared += 1;
            }
        }
        for amf in AMF_IDS {
            for ran in RAN_IDS {
                for (group, value) in [(2u8, 0i64), (0, 20), (0, 46), (3, 1), (4, 0)] {
                    let (g, v) = clamped_cause(group, value);
                    assert_eq!(
                        build_ue_context_release_command_asn1(amf, ran, group, value),
                        derived(amf, Some(ran), g, v),
                        "AMF {amf} RAN {ran} group {group} value {value}"
                    );
                    compared += 1;
                }
            }
            // The AMF-UE-NGAP-ID-only arm (#592).
            assert_eq!(
                build_ue_context_release_command_ids_asn1(amf, None, 0, 20),
                derived(amf, None, 0, 20),
                "AMF {amf} alone"
            );
        }
        assert_eq!(compared, 6 * 1002 + 12 * 8 * 5);
        assert_eq!(
            build_ue_context_release_command_asn1(MAX_AMF_UE_NGAP_ID + 1, 1, 2, 0),
            None,
            "an AMF UE NGAP ID past 2^40-1 is refused, as before"
        );
    }

    /// The bytes themselves, so the generated and hand-written encoders cannot
    /// drift together: NAS normal-release, and radioNetwork 46
    /// (release-due-to-pre-emption), an extension value (nextgsim #213).
    #[test]
    fn ue_context_release_command_golden_bytes() {
        assert_eq!(
            build_ue_context_release_command_asn1(42, 1001, 2, 0).expect("encode"),
            GOLDEN_RELEASE_COMMAND_NAS_NORMAL
        );
        assert_eq!(
            build_ue_context_release_command_asn1(42, 1001, 0, 46).expect("encode"),
            GOLDEN_RELEASE_COMMAND_PRE_EMPTION
        );
    }

    // Derived as in `crate::amf_pdus::session`'s worked vector: `00 29 00`,
    // length 17, `00 00 02`; IE 114 reject, length 5, `00 2a 40 03 e9` (the
    // ID pair, AMF 42, RAN 1001); IE 15 ignore, length 1: nas `010`, `0`,
    // normal-release `00` -> `40`. Pre-emption: the Cause is radioNetwork
    // `000`, extension `1`, addition 1 as `0 000001` -> `10 20`, so the IE is
    // two octets and the PDU one longer.
    const GOLDEN_RELEASE_COMMAND_NAS_NORMAL: &[u8] = &[
        0x00, 0x29, 0x00, 0x11, 0x00, 0x00, 0x02, 0x00, 0x72, 0x00, 0x05, 0x00, 0x2a, 0x40, 0x03,
        0xe9, 0x00, 0x0f, 0x40, 0x01, 0x40,
    ];
    const GOLDEN_RELEASE_COMMAND_PRE_EMPTION: &[u8] = &[
        0x00, 0x29, 0x00, 0x12, 0x00, 0x00, 0x02, 0x00, 0x72, 0x00, 0x05, 0x00, 0x2a, 0x40, 0x03,
        0xe9, 0x00, 0x0f, 0x40, 0x02, 0x10, 0x20,
    ];

    /// A UE Context Release Request from a gNB, hand-derived with the Cause
    /// at its wire numbers ([`crate::amf_pdus::session::ue_context_release_request`]).
    fn release_request(amf: u64, ran: u32, group: u8, value: u8) -> Vec<u8> {
        crate::amf_pdus::session::ue_context_release_request(amf, ran, group, value)
    }

    /// A UE Context Release Complete from a gNB, hand-derived
    /// ([`crate::gnb_pdus::ue_context_release_complete`]).
    fn release_complete(amf: u64, ran: u32) -> Vec<u8> {
        crate::gnb_pdus::ue_context_release_complete(&UeContextReleaseComplete {
            amf_ue_ngap_id: amf,
            ran_ue_ngap_id: ran,
        })
    }

    /// A UE Context Release Request built by the generated encoder from `ies`.
    fn generated_release_request(
        ies: Vec<ngap_gen::UEContextReleaseRequestProtocolIEs_EntryValue>,
    ) -> Vec<u8> {
        use ngap_gen::UEContextReleaseRequestProtocolIEs_EntryValue as Ie;
        let entries = ies
            .into_iter()
            .map(|value| {
                let (id, criticality) = match &value {
                    Ie::Id_AMF_UE_NGAP_ID(_) => (ngap_gen::ID_AMF_UE_NGAP_ID, 0),
                    Ie::Id_RAN_UE_NGAP_ID(_) => (ngap_gen::ID_RAN_UE_NGAP_ID, 0),
                    Ie::Id_PDUSessionResourceListCxtRelReq(_) => {
                        (ngap_gen::ID_PDU_SESSION_RESOURCE_LIST_CXT_REL_REQ, 0)
                    }
                    Ie::Id_Cause(_) => (ngap_gen::ID_CAUSE, 1),
                };
                ngap_gen::UEContextReleaseRequestProtocolIEs_Entry {
                    id: ngap_gen::ProtocolIE_ID(id),
                    criticality: ngap_gen::Criticality(criticality),
                    value,
                }
            })
            .collect();
        nextgcore_ngap_gen::encode(&ngap_gen::NGAP_PDU::InitiatingMessage(
            ngap_gen::InitiatingMessage {
                procedure_code: ngap_gen::ProcedureCode(ngap_gen::ID_UE_CONTEXT_RELEASE_REQUEST),
                criticality: ngap_gen::Criticality(ngap_gen::Criticality::IGNORE),
                value: ngap_gen::InitiatingMessageValue::Id_UEContextReleaseRequest(
                    ngap_gen::UEContextReleaseRequest {
                        protocol_i_es: ngap_gen::UEContextReleaseRequestProtocolIEs(entries),
                    },
                ),
            },
        ))
        .expect("encode")
    }

    /// A UE Context Release Complete built by the generated encoder from `ies`.
    fn generated_release_complete(
        ies: Vec<ngap_gen::UEContextReleaseCompleteProtocolIEs_EntryValue>,
    ) -> Vec<u8> {
        use ngap_gen::UEContextReleaseCompleteProtocolIEs_EntryValue as Ie;
        let entries = ies
            .into_iter()
            .map(|value| {
                let (id, criticality) = match &value {
                    Ie::Id_AMF_UE_NGAP_ID(_) => (ngap_gen::ID_AMF_UE_NGAP_ID, 1),
                    Ie::Id_RAN_UE_NGAP_ID(_) => (ngap_gen::ID_RAN_UE_NGAP_ID, 1),
                    Ie::Id_PDUSessionResourceListCxtRelCpl(_) => {
                        (ngap_gen::ID_PDU_SESSION_RESOURCE_LIST_CXT_REL_CPL, 0)
                    }
                    Ie::Id_InfoOnRecommendedCellsAndRANNodesForPaging(_) => (
                        ngap_gen::ID_INFO_ON_RECOMMENDED_CELLS_AND_RAN_NODES_FOR_PAGING,
                        1,
                    ),
                    other => panic!("not used by these tests: {other:?}"),
                };
                ngap_gen::UEContextReleaseCompleteProtocolIEs_Entry {
                    id: ngap_gen::ProtocolIE_ID(id),
                    criticality: ngap_gen::Criticality(criticality),
                    value,
                }
            })
            .collect();
        nextgcore_ngap_gen::encode(&ngap_gen::NGAP_PDU::SuccessfulOutcome(
            ngap_gen::SuccessfulOutcome {
                procedure_code: ngap_gen::ProcedureCode(ngap_gen::ID_UE_CONTEXT_RELEASE),
                criticality: ngap_gen::Criticality(ngap_gen::Criticality::REJECT),
                value: ngap_gen::SuccessfulOutcomeValue::Id_UEContextRelease(
                    ngap_gen::UEContextReleaseComplete {
                        protocol_i_es: ngap_gen::UEContextReleaseCompleteProtocolIEs(entries),
                    },
                ),
            },
        ))
        .expect("encode")
    }

    /// The decode flattened to the three things the handler reads, `None`
    /// when undecodable. A `Reject` is a failure here.
    fn generated_request_view(data: &[u8]) -> Option<(u64, u32, Option<(u8, i64)>)> {
        match decode_ue_context_release_request_asn1(data) {
            UeContextReleaseRequestDecode::Proceed {
                amf_ue_ngap_id,
                ran_ue_ngap_id,
                cause,
                ..
            } => Some((amf_ue_ngap_id, ran_ue_ngap_id, cause)),
            UeContextReleaseRequestDecode::Undecodable => None,
            UeContextReleaseRequestDecode::Reject(r) => {
                panic!("unexpected Reject({r:?}) for {data:02x?}")
            }
        }
    }

    /// The request corpus, each with the values the decode must read from it:
    /// every ID length, every Cause value V17.9 defines in every group (root
    /// and extension additions, [`crate::amf_pdus::session::cause_values`]),
    /// and requests carrying a not-comprehended IE marked ignore or notify.
    #[allow(clippy::type_complexity)]
    fn release_request_corpus() -> Vec<(Vec<u8>, (u64, u32, Option<(u8, i64)>))> {
        let mut corpus = Vec::new();
        for amf in &AMF_IDS[..AMF_IDS.len() - 1] {
            for ran in RAN_IDS {
                corpus.push((
                    release_request(*amf, ran, 0, 21),
                    (*amf, ran, Some((0, 21))),
                ));
            }
        }
        for group in 0..=4u8 {
            for value in crate::amf_pdus::session::cause_values(group) {
                corpus.push((
                    release_request(7, 9, group, value),
                    (7, 9, Some((group, i64::from(value)))),
                ));
            }
        }
        let base = release_request(7, 9, 0, 21);
        for criticality in [0x40, 0x80] {
            corpus.push((
                with_unknown_ie(&base, 9999, criticality),
                (7, 9, Some((0, 21))),
            ));
        }
        corpus
    }

    /// #417 stage B3.2: every request in the corpus decodes to the AMF UE
    /// NGAP ID, RAN UE NGAP ID and Cause it was derived with; a malformed one
    /// is undecodable.
    #[test]
    fn ue_context_release_request_decodes_the_derived_octets() {
        let corpus = release_request_corpus();
        for (data, expected) in &corpus {
            assert_eq!(generated_request_view(data), Some(*expected), "{data:02x?}");
        }
        // radioNetwork 57, nas 5, transport 2, protocol 7, misc 6.
        assert_eq!(corpus.len(), 11 * 8 + 57 + 5 + 2 + 7 + 6 + 2);

        // Malformed: truncated, and an empty buffer.
        let base = release_request(7, 9, 0, 21);
        for data in [&base[..base.len() - 1], &base[..4], &[][..]] {
            assert_eq!(generated_request_view(data), None, "{data:02x?}");
        }
    }

    /// Release Request has no response message, so a not-comprehended IE
    /// marked "ignore IE and notify sender" is reported in an Error Indication
    /// carrying the Procedure Code, Triggering Message, Procedure Criticality
    /// and the IE (§10.3.4.2) -- and the release goes on.
    #[test]
    fn a_release_request_notify_ie_is_reported_in_an_error_indication() {
        let data = with_unknown_ie(&release_request(7, 9, 0, 21), 9999, 0x80);
        let UeContextReleaseRequestDecode::Proceed {
            amf_ue_ngap_id: 7,
            ran_ue_ngap_id: 9,
            cause: Some((0, 21)),
            error_indication: Some(report),
        } = decode_ue_context_release_request_asn1(&data)
        else {
            panic!("expected Proceed with an Error Indication");
        };
        assert_eq!(
            report,
            CriticalityErrorIndication {
                amf_ue_ngap_id: Some(7),
                ran_ue_ngap_id: Some(9),
                cause_protocol: ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_IGNORE_AND_NOTIFY,
                procedure: ReportedProcedure {
                    procedure_code: 42,
                    triggering_message: ngap_gen::TriggeringMessage::INITIATING_MESSAGE,
                    procedure_criticality: ngap_gen::Criticality::IGNORE,
                },
                diagnostics: vec![IeDiagnostic {
                    ie_id: 9999,
                    criticality: ngap_gen::Criticality::NOTIFY,
                    type_of_error: ngap_gen::TypeOfError::NOT_UNDERSTOOD,
                }],
            }
        );
        // And "ignore" is ignored, with nothing to report.
        let ignored = with_unknown_ie(&release_request(7, 9, 0, 21), 9999, 0x40);
        assert!(matches!(
            decode_ue_context_release_request_asn1(&ignored),
            UeContextReleaseRequestDecode::Proceed {
                error_indication: None,
                ..
            }
        ));
    }

    /// A not-comprehended IE marked "reject", and a missing AMF or RAN UE NGAP
    /// ID, terminate the procedure with an Error Indication (§10.3.4.2,
    /// §10.3.5): the hand-written path refused all three silently, releasing
    /// nothing and telling the gNB nothing.
    #[test]
    fn a_release_request_the_amf_must_reject_ends_in_an_error_indication() {
        use ngap_gen::UEContextReleaseRequestProtocolIEs_EntryValue as Ie;
        let reject_procedure = ReportedProcedure {
            procedure_code: 42,
            triggering_message: ngap_gen::TriggeringMessage::INITIATING_MESSAGE,
            procedure_criticality: ngap_gen::Criticality::IGNORE,
        };

        let unknown_reject = with_unknown_ie(&release_request(7, 9, 0, 21), 9999, 0x00);
        let UeContextReleaseRequestDecode::Reject(report) =
            decode_ue_context_release_request_asn1(&unknown_reject)
        else {
            panic!("expected Reject");
        };
        assert_eq!(
            report,
            CriticalityErrorIndication {
                amf_ue_ngap_id: Some(7),
                ran_ue_ngap_id: Some(9),
                cause_protocol: ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_REJECT,
                procedure: reject_procedure,
                diagnostics: vec![IeDiagnostic {
                    ie_id: 9999,
                    criticality: ngap_gen::Criticality::REJECT,
                    type_of_error: ngap_gen::TypeOfError::NOT_UNDERSTOOD,
                }],
            }
        );

        let no_amf_id = generated_release_request(vec![
            Ie::Id_RAN_UE_NGAP_ID(ngap_gen::RAN_UE_NGAP_ID(9)),
            Ie::Id_Cause(ngap_gen::Cause::Nas(ngap_gen::CauseNas(0))),
        ]);
        let UeContextReleaseRequestDecode::Reject(report) =
            decode_ue_context_release_request_asn1(&no_amf_id)
        else {
            panic!("expected Reject");
        };
        assert_eq!(
            report,
            CriticalityErrorIndication {
                amf_ue_ngap_id: None,
                ran_ue_ngap_id: Some(9),
                cause_protocol: ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_REJECT,
                procedure: reject_procedure,
                diagnostics: vec![IeDiagnostic {
                    ie_id: ngap_gen::ID_AMF_UE_NGAP_ID,
                    criticality: ngap_gen::Criticality::REJECT,
                    type_of_error: ngap_gen::TypeOfError::MISSING,
                }],
            }
        );

        let no_ran_id = generated_release_request(vec![
            Ie::Id_AMF_UE_NGAP_ID(ngap_gen::AMF_UE_NGAP_ID(7)),
            Ie::Id_Cause(ngap_gen::Cause::Nas(ngap_gen::CauseNas(0))),
        ]);
        let UeContextReleaseRequestDecode::Reject(report) =
            decode_ue_context_release_request_asn1(&no_ran_id)
        else {
            panic!("expected Reject");
        };
        assert_eq!(report.amf_ue_ngap_id, Some(7));
        assert_eq!(report.ran_ue_ngap_id, None);
        assert_eq!(report.diagnostics[0].ie_id, ngap_gen::ID_RAN_UE_NGAP_ID);
        assert_eq!(
            report.diagnostics[0].type_of_error,
            ngap_gen::TypeOfError::MISSING
        );
    }

    /// Two requests the old hand-written parser refused that the AMF must act on:
    /// one without a Cause (mandatory, criticality ignore -- its absence is
    /// ignored, §10.3.5), and one carrying the optional PDU Session Resource
    /// List, which the old parser did not comprehend and, its criticality
    /// being reject, refused the whole request over.
    #[test]
    fn release_requests_the_old_parser_refused_are_now_released() {
        use ngap_gen::UEContextReleaseRequestProtocolIEs_EntryValue as Ie;
        let no_cause = generated_release_request(vec![
            Ie::Id_AMF_UE_NGAP_ID(ngap_gen::AMF_UE_NGAP_ID(7)),
            Ie::Id_RAN_UE_NGAP_ID(ngap_gen::RAN_UE_NGAP_ID(9)),
        ]);
        assert_eq!(generated_request_view(&no_cause), Some((7, 9, None)));

        let with_sessions = generated_release_request(vec![
            Ie::Id_AMF_UE_NGAP_ID(ngap_gen::AMF_UE_NGAP_ID(7)),
            Ie::Id_RAN_UE_NGAP_ID(ngap_gen::RAN_UE_NGAP_ID(9)),
            Ie::Id_PDUSessionResourceListCxtRelReq(ngap_gen::PDUSessionResourceListCxtRelReq(
                vec![ngap_gen::PDUSessionResourceItemCxtRelReq {
                    pdu_session_id: ngap_gen::PDUSessionID(5),
                    ie_extensions: None,
                }],
            )),
            Ie::Id_Cause(ngap_gen::Cause::RadioNetwork(ngap_gen::CauseRadioNetwork(
                21,
            ))),
        ]);
        assert_eq!(
            generated_request_view(&with_sessions),
            Some((7, 9, Some((0, 21))))
        );
    }

    /// The Release Complete decode flattened to the UE it names, or nothing.
    fn generated_complete_view(data: &[u8]) -> Option<u64> {
        match decode_ue_context_release_complete_asn1(data) {
            UeContextReleaseCompleteDecode::Complete { amf_ue_ngap_id, .. } => amf_ue_ngap_id,
            UeContextReleaseCompleteDecode::Failed(_)
            | UeContextReleaseCompleteDecode::Undecodable => None,
        }
    }

    /// #417 stage B3.2: every derived Release Complete names the UE it was
    /// derived for, ID lengths and ignore/notify IEs included; a truncated
    /// one, or one with a not-comprehended IE marked reject, names none.
    #[test]
    fn ue_context_release_complete_decodes_the_derived_octets() {
        let mut corpus = Vec::new();
        for amf in &AMF_IDS[..AMF_IDS.len() - 1] {
            for ran in RAN_IDS {
                corpus.push((release_complete(*amf, ran), *amf));
            }
        }
        let base = release_complete(7, 9);
        for criticality in [0x40, 0x80] {
            corpus.push((with_unknown_ie(&base, 9999, criticality), 7));
        }
        for (data, amf) in &corpus {
            assert_eq!(generated_complete_view(data), Some(*amf), "{data:02x?}");
            assert!(matches!(
                decode_ue_context_release_complete_asn1(data),
                UeContextReleaseCompleteDecode::Complete {
                    ran_ue_ngap_id: Some(_),
                    ..
                }
            ));
        }
        let refused = [
            base[..base.len() - 1].to_vec(),
            with_unknown_ie(&base, 9999, 0x00),
        ];
        for data in &refused {
            assert_eq!(generated_complete_view(data), None, "{data:02x?}");
        }
        assert!(matches!(
            decode_ue_context_release_complete_asn1(&refused[1]),
            UeContextReleaseCompleteDecode::Failed(ref d) if d[0].ie_id == 9999
        ));
    }

    fn gnb_node(gnb_id: u32) -> crate::context::RecommendedPagingTarget {
        crate::context::RecommendedPagingTarget::RanNode(GlobalRanNodeId::GlobalGnbId {
            plmn_identity: [0x00, 0xF1, 0x10],
            gnb_id,
            gnb_id_len: 32,
        })
    }

    #[test]
    fn a_nextgsim_encoded_recommendation_decodes_in_the_rans_order() {
        let UeContextReleaseCompleteDecode::Complete {
            amf_ue_ngap_id,
            ran_ue_ngap_id,
            recommended_paging,
            error_indication,
        } = decode_ue_context_release_complete_asn1(&NEXTGSIM_RELEASE_COMPLETE_WITH_RECOMMENDATION)
        else {
            panic!("the nextgsim-encoded Release Complete must decode");
        };
        assert_eq!((amf_ue_ngap_id, ran_ue_ngap_id), (Some(7), Some(3)));
        assert_eq!(
            recommended_paging,
            Some(vec![gnb_node(1), gnb_node(2)]),
            "visited gNB 1 first, then non-visited gNB 2 (TS 38.413 §9.3.1.101)"
        );
        assert!(
            error_indication.is_none(),
            "the IE is comprehended: nothing to report"
        );
    }

    /// #1442: the CHOICE AMF Paging Target's TAI alternative keeps its TAI, a
    /// node this AMF cannot page over NG (an N3IWF) is left out, and a gNB ID is
    /// kept at its own bit length; the order of what remains is the RAN's.
    #[test]
    fn recommended_tai_targets_decode_and_an_n3iwf_is_left_out() {
        use crate::context::RecommendedPagingTarget;
        use ngap_gen::UEContextReleaseCompleteProtocolIEs_EntryValue as Ie;
        fn bits(value: u32, len: usize) -> bitvec::vec::BitVec<u8, bitvec::order::Msb0> {
            (0..len).rev().map(|i| (value >> i) & 1 == 1).collect()
        }
        let plmn = || ngap_gen::PLMNIdentity(vec![0x00, 0xF1, 0x10]);
        let item = |amf_paging_target| ngap_gen::RecommendedRANNodeItem {
            amf_paging_target,
            ie_extensions: None,
        };
        let info = ngap_gen::InfoOnRecommendedCellsAndRANNodesForPaging {
            recommended_cells_for_paging: ngap_gen::RecommendedCellsForPaging {
                recommended_cell_list: ngap_gen::RecommendedCellList(vec![
                    ngap_gen::RecommendedCellItem {
                        ngran_cgi: ngap_gen::NGRAN_CGI::NR_CGI(ngap_gen::NR_CGI {
                            plmn_identity: plmn(),
                            nr_cell_identity: ngap_gen::NRCellIdentity(
                                (0..36).map(|i| i == 35).collect(),
                            ),
                            ie_extensions: None,
                        }),
                        time_stayed_in_cell: None,
                        ie_extensions: None,
                    },
                ]),
                ie_extensions: None,
            },
            recommend_ran_nodes_for_paging: ngap_gen::RecommendedRANNodesForPaging {
                recommended_ran_node_list: ngap_gen::RecommendedRANNodeList(vec![
                    item(ngap_gen::AMFPagingTarget::TAI(ngap_gen::TAI {
                        plmn_identity: plmn(),
                        tac: ngap_gen::TAC(vec![0x00, 0x00, 0x07]),
                        ie_extensions: None,
                    })),
                    item(ngap_gen::AMFPagingTarget::GlobalRANNodeID(
                        ngap_gen::GlobalRANNodeID::GlobalN3IWF_ID(ngap_gen::GlobalN3IWF_ID {
                            plmn_identity: plmn(),
                            n3iwf_id: ngap_gen::N3IWF_ID::N3IWF_ID(ngap_gen::N3IWF_ID_n3IWF_ID(
                                bits(5, 16),
                            )),
                            ie_extensions: None,
                        }),
                    )),
                    item(ngap_gen::AMFPagingTarget::GlobalRANNodeID(
                        ngap_gen::GlobalRANNodeID::GlobalGNB_ID(ngap_gen::GlobalGNB_ID {
                            plmn_identity: plmn(),
                            gnb_id: ngap_gen::GNB_ID::GNB_ID(ngap_gen::GNB_ID_gNB_ID(bits(
                                0x3FFFFF, 22,
                            ))),
                            ie_extensions: None,
                        }),
                    )),
                ]),
                ie_extensions: None,
            },
            ie_extensions: None,
        };
        let data = generated_release_complete(vec![
            Ie::Id_AMF_UE_NGAP_ID(ngap_gen::AMF_UE_NGAP_ID(7)),
            Ie::Id_RAN_UE_NGAP_ID(ngap_gen::RAN_UE_NGAP_ID(9)),
            Ie::Id_InfoOnRecommendedCellsAndRANNodesForPaging(info),
        ]);
        let UeContextReleaseCompleteDecode::Complete {
            recommended_paging, ..
        } = decode_ue_context_release_complete_asn1(&data)
        else {
            panic!("expected Complete");
        };
        assert_eq!(
            recommended_paging,
            Some(vec![
                RecommendedPagingTarget::Tai(PlmnId::from_ran_octets([0x00, 0xF1, 0x10]), 7),
                RecommendedPagingTarget::RanNode(GlobalRanNodeId::GlobalGnbId {
                    plmn_identity: [0x00, 0xF1, 0x10],
                    gnb_id: 0x3FFFFF,
                    gnb_id_len: 22,
                }),
            ])
        );
    }

    /// A Release Complete is a response, so §10.3.4.2 reports a "notify" IE in
    /// an Error Indication -- Triggering Message successful-outcome, Procedure
    /// Criticality reject -- and names the UE all the same.
    #[test]
    fn a_release_complete_notify_ie_is_reported_in_an_error_indication() {
        let data = with_unknown_ie(&release_complete(7, 9), 9999, 0x80);
        let UeContextReleaseCompleteDecode::Complete {
            amf_ue_ngap_id: Some(7),
            ran_ue_ngap_id: Some(9),
            recommended_paging: None,
            error_indication: Some(report),
        } = decode_ue_context_release_complete_asn1(&data)
        else {
            panic!("expected Complete with an Error Indication");
        };
        assert_eq!(
            report.procedure,
            ReportedProcedure {
                procedure_code: 41,
                triggering_message: ngap_gen::TriggeringMessage::SUCCESSFUL_OUTCOME,
                procedure_criticality: ngap_gen::Criticality::REJECT,
            }
        );
        assert_eq!(
            report.cause_protocol,
            ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_IGNORE_AND_NOTIFY
        );
        assert_eq!(report.diagnostics.len(), 1);
        assert_eq!(report.diagnostics[0].ie_id, 9999);
    }

    /// Two Release Completes the old hand-written parser refused -- one missing the
    /// RAN UE NGAP ID (criticality ignore, so its absence is ignored), one
    /// carrying the optional PDU Session Resource List (criticality reject, not
    /// comprehended by the old parser) -- now name their UE.
    #[test]
    fn release_completes_the_old_parser_refused_now_name_their_ue() {
        use ngap_gen::UEContextReleaseCompleteProtocolIEs_EntryValue as Ie;
        let no_ran_id =
            generated_release_complete(vec![Ie::Id_AMF_UE_NGAP_ID(ngap_gen::AMF_UE_NGAP_ID(7))]);
        assert!(matches!(
            decode_ue_context_release_complete_asn1(&no_ran_id),
            UeContextReleaseCompleteDecode::Complete {
                amf_ue_ngap_id: Some(7),
                ran_ue_ngap_id: None,
                recommended_paging: None,
                error_indication: None,
            }
        ));

        let with_sessions = generated_release_complete(vec![
            Ie::Id_AMF_UE_NGAP_ID(ngap_gen::AMF_UE_NGAP_ID(7)),
            Ie::Id_RAN_UE_NGAP_ID(ngap_gen::RAN_UE_NGAP_ID(9)),
            Ie::Id_PDUSessionResourceListCxtRelCpl(ngap_gen::PDUSessionResourceListCxtRelCpl(
                vec![ngap_gen::PDUSessionResourceItemCxtRelCpl {
                    pdu_session_id: ngap_gen::PDUSessionID(5),
                    ie_extensions: None,
                }],
            )),
        ]);
        assert_eq!(generated_complete_view(&with_sessions), Some(7));
    }

    /// The criticality Error Indication is the derived octets below, and the
    /// generated decode reads back exactly what was reported: both IDs, the
    /// protocol Cause, and Criticality Diagnostics with all four members
    /// §10.3.4.2 requires for an Error Indication.
    #[test]
    fn the_criticality_error_indication_carries_the_whole_report() {
        let report = CriticalityErrorIndication {
            amf_ue_ngap_id: Some(7),
            ran_ue_ngap_id: Some(9),
            cause_protocol: ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_REJECT,
            procedure: ReportedProcedure {
                procedure_code: 42,
                triggering_message: ngap_gen::TriggeringMessage::INITIATING_MESSAGE,
                procedure_criticality: ngap_gen::Criticality::IGNORE,
            },
            diagnostics: vec![IeDiagnostic {
                ie_id: 9999,
                criticality: ngap_gen::Criticality::REJECT,
                type_of_error: ngap_gen::TypeOfError::NOT_UNDERSTOOD,
            }],
        };
        let bytes = build_criticality_error_indication_asn1(&report).expect("encode");
        assert_eq!(bytes, GOLDEN_CRITICALITY_ERROR_INDICATION);

        let ngap_gen::NGAP_PDU::InitiatingMessage(msg) =
            nextgcore_ngap_gen::decode(&bytes).expect("generated decode")
        else {
            panic!("initiatingMessage");
        };
        assert_eq!(msg.procedure_code.0, ngap_gen::ID_ERROR_INDICATION);
        let ngap_gen::InitiatingMessageValue::Id_ErrorIndication(ei) = msg.value else {
            panic!("ErrorIndication");
        };
        let mut diagnostics = None;
        for entry in ei.protocol_i_es.0 {
            if let ngap_gen::ErrorIndicationProtocolIEs_EntryValue::Id_CriticalityDiagnostics(d) =
                entry.value
            {
                diagnostics = Some(d);
            }
        }
        let d = diagnostics.expect("Criticality Diagnostics");
        assert_eq!(d.procedure_code.map(|p| p.0), Some(42));
        assert_eq!(
            d.triggering_message.map(|t| t.0),
            Some(ngap_gen::TriggeringMessage::INITIATING_MESSAGE)
        );
        assert_eq!(
            d.procedure_criticality.map(|c| c.0),
            Some(ngap_gen::Criticality::IGNORE)
        );
        let items = d.i_es_criticality_diagnostics.expect("IE list").0;
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].ie_id.0, 9999);
    }

    // ERROR INDICATION (§9.2.7.1), derived from X.691: initiatingMessage `00`,
    // id-ErrorIndication 9 `09`, ignore `40`, length 32; extension, four IEs
    // `00 00 04`. Every IE is ignore (`40`):
    // - id 10 AMF-UE-NGAP-ID 7, length 2: n-1 `000`, pad, `07` -> `00 07`;
    // - id 85 RAN-UE-NGAP-ID 9, length 2: n-1 `00`, pad, `09` -> `00 09`;
    // - id 15 Cause, length 1: protocol `011`, extension `0`,
    //   abstract-syntax-error-reject index 1 of seven `001`, pad -> `62`;
    // - id 19 CriticalityDiagnostics, length 8: extension `0`, presence
    //   procedureCode, triggeringMessage, procedureCriticality,
    //   iEsCriticalityDiagnostics `1111`, iE-Extensions `0`, pad -> `78`;
    //   ProcedureCode 42 `2a`; TriggeringMessage initiating-message `00` of
    //   three (not extensible), Criticality ignore `01`, pad -> `10`;
    //   CriticalityDiagnostics-IE-List SIZE(1..256) count-1 `00` (one aligned
    //   octet, range 256); the item's extension `0`, iE-Extensions `0`,
    //   iECriticality reject `00`, pad -> `00`; iE-ID 9999 `27 0f`;
    //   TypeOfError not-understood: extension `0` + one bit `0`, pad -> `00`.
    const GOLDEN_CRITICALITY_ERROR_INDICATION: &[u8] = &[
        0x00, 0x09, 0x40, 0x20, 0x00, 0x00, 0x04, 0x00, 0x0a, 0x40, 0x02, 0x00, 0x07, 0x00, 0x55,
        0x40, 0x02, 0x00, 0x09, 0x00, 0x0f, 0x40, 0x01, 0x62, 0x00, 0x13, 0x40, 0x08, 0x78, 0x2a,
        0x10, 0x00, 0x00, 0x27, 0x0f, 0x00,
    ];

    // ====================================================================
    // #417 stage 5: the PDU Session Resource Release pair on the generated
    // codec
    // ====================================================================

    /// PDU Session ID lists at every length boundary of
    /// PDUSessionResourceToReleaseListRelCmd, SIZE(1..maxnoofPDUSessions = 256),
    /// and one past each end.
    fn psi_lists() -> Vec<Vec<u8>> {
        [0usize, 1, 2, 15, 16, 127, 128, 129, 255, 256, 257]
            .into_iter()
            .map(|n| (0..n).map(|i| (i % 256) as u8).collect())
            .collect()
    }

    /// #417 stage B3.2: the PDU Session Resource Release Command is the
    /// hand-derived octets of
    /// [`crate::amf_pdus::session::pdu_session_resource_release_command`] --
    /// every PDU Session ID, every list length SIZE(1..256) allows, every UE
    /// NGAP ID length -- and the builder refuses what no encoding carries: an
    /// empty or 257-entry list, and an AMF UE NGAP ID past 2^40-1.
    #[test]
    fn pdu_session_resource_release_command_is_the_derived_octets() {
        let mut compared = 0;
        let mut refused = 0;
        let mut check = |amf: u64, ran: u32, psis: &[u8]| {
            let new = build_pdu_session_resource_release_command_asn1(amf, ran, psis);
            let derived =
                crate::amf_pdus::session::pdu_session_resource_release_command(amf, ran, psis);
            assert_eq!(new, derived, "AMF {amf} RAN {ran} PSIs {psis:?}");
            if new.is_none() {
                refused += 1;
            }
            compared += 1;
        };
        for psi in 0..=255u8 {
            check(42, 1001, &[psi]);
        }
        for psis in psi_lists() {
            check(42, 1001, &psis);
        }
        for amf in AMF_IDS {
            for ran in RAN_IDS {
                check(amf, ran, &[5]);
                check(amf, ran, &[1, 2, 3]);
            }
        }
        assert_eq!(compared, 256 + 11 + 12 * 8 * 2);
        // The empty and the 257-entry list, and the 16 out-of-range AMF IDs.
        assert_eq!(refused, 2 + 8 * 2);
        assert_eq!(
            build_pdu_session_resource_release_command_asn1(42, 1001, &[]),
            None
        );
        assert_eq!(
            build_pdu_session_resource_release_command_asn1(42, 1001, &[0; 257]),
            None
        );
    }

    /// The bytes themselves, worked out below without the derivation: one
    /// session, and two.
    #[test]
    fn pdu_session_resource_release_command_golden_bytes() {
        assert_eq!(
            build_pdu_session_resource_release_command_asn1(42, 1001, &[5]).expect("encode"),
            GOLDEN_PDU_SESSION_RELEASE_COMMAND_ONE
        );
        assert_eq!(
            build_pdu_session_resource_release_command_asn1(42, 1001, &[1, 2]).expect("encode"),
            GOLDEN_PDU_SESSION_RELEASE_COMMAND_TWO
        );
    }

    // initiatingMessage, procedure 28, criticality reject, length; 3 IEs:
    // AMF UE NGAP ID 42, RAN UE NGAP ID 1001, then the To Release list --
    // count-1, per item the two preamble bits, the PSI, and the transfer
    // [0x10]: extension and iE-Extensions bits, Cause choice 2 (nas), value 0
    // (normal-release).
    const GOLDEN_PDU_SESSION_RELEASE_COMMAND_ONE: &[u8] = &[
        0x00, 0x1c, 0x00, 0x19, 0x00, 0x00, 0x03, 0x00, 0x0a, 0x00, 0x02, 0x00, 0x2a, 0x00, 0x55,
        0x00, 0x03, 0x40, 0x03, 0xe9, 0x00, 0x4f, 0x00, 0x05, 0x00, 0x00, 0x05, 0x01, 0x10,
    ];
    const GOLDEN_PDU_SESSION_RELEASE_COMMAND_TWO: &[u8] = &[
        0x00, 0x1c, 0x00, 0x1d, 0x00, 0x00, 0x03, 0x00, 0x0a, 0x00, 0x02, 0x00, 0x2a, 0x00, 0x55,
        0x00, 0x03, 0x40, 0x03, 0xe9, 0x00, 0x4f, 0x00, 0x09, 0x01, 0x00, 0x01, 0x01, 0x10, 0x00,
        0x02, 0x01, 0x10,
    ];

    /// The transfer helper on its own: for every cause the AMF's `build_cause`
    /// can produce, the PDUSessionResourceReleaseCommandTransfer is the
    /// hand-derived octets of
    /// [`crate::amf_pdus::session::release_command_transfer`], and it decodes
    /// back through [`nextgcore_ngap_gen::decode_contained`] to the same Cause
    /// -- the round trip the Setup and Modify transfers rely on.
    #[test]
    fn release_command_transfer_is_the_derived_octets() {
        let mut compared = 0;
        for group in 0..=4u8 {
            for value in 0..=46i64 {
                let cause = build_cause(group, value);
                let new = release_command_transfer(cause).expect("encode");
                let (g, v) = clamped_cause(group, value);
                assert_eq!(
                    new,
                    crate::amf_pdus::session::release_command_transfer(g, v),
                    "group {group} value {value}"
                );
                let back = nextgcore_ngap_gen::decode_contained::<
                    ngap_gen::PDUSessionResourceReleaseCommandTransfer,
                >(&new)
                .expect("decode");
                assert_eq!(
                    back.cause,
                    generated_cause(cause),
                    "group {group} value {value}"
                );
                compared += 1;
            }
        }
        assert_eq!(compared, 5 * 47);
    }

    /// A PDU Session Resource Release Response from a gNB, hand-derived
    /// ([`crate::gnb_pdus::pdu_session_resource_release_response`]).
    pub(crate) fn release_response(amf: u64, ran: u32, released: &[(u8, Vec<u8>)]) -> Vec<u8> {
        crate::gnb_pdus::pdu_session_resource_release_response(&PduSessionResourceReleaseResponse {
            amf_ue_ngap_id: amf,
            ran_ue_ngap_id: ran,
            released_list: released
                .iter()
                .map(|(psi, transfer)| PduSessionResourceReleasedItem {
                    pdu_session_id: *psi,
                    transfer: transfer.clone(),
                })
                .collect(),
        })
    }

    /// A PDU Session Resource Release Response built by the generated encoder
    /// from `ies`. Every IE of the response has criticality ignore (§9.2.1.4).
    pub(crate) fn generated_release_response(
        ies: Vec<ngap_gen::PDUSessionResourceReleaseResponseProtocolIEs_EntryValue>,
    ) -> Vec<u8> {
        use ngap_gen::PDUSessionResourceReleaseResponseProtocolIEs_EntryValue as Ie;
        let entries = ies
            .into_iter()
            .map(|value| {
                let id = match &value {
                    Ie::Id_AMF_UE_NGAP_ID(_) => ngap_gen::ID_AMF_UE_NGAP_ID,
                    Ie::Id_RAN_UE_NGAP_ID(_) => ngap_gen::ID_RAN_UE_NGAP_ID,
                    Ie::Id_PDUSessionResourceReleasedListRelRes(_) => {
                        ngap_gen::ID_PDU_SESSION_RESOURCE_RELEASED_LIST_REL_RES
                    }
                    Ie::Id_UserLocationInformation(_) => ngap_gen::ID_USER_LOCATION_INFORMATION,
                    Ie::Id_CriticalityDiagnostics(_) => ngap_gen::ID_CRITICALITY_DIAGNOSTICS,
                };
                ngap_gen::PDUSessionResourceReleaseResponseProtocolIEs_Entry {
                    id: ngap_gen::ProtocolIE_ID(id),
                    criticality: ngap_gen::Criticality(ngap_gen::Criticality::IGNORE),
                    value,
                }
            })
            .collect();
        nextgcore_ngap_gen::encode(&ngap_gen::NGAP_PDU::SuccessfulOutcome(
            ngap_gen::SuccessfulOutcome {
                procedure_code: ngap_gen::ProcedureCode(ngap_gen::ID_PDU_SESSION_RESOURCE_RELEASE),
                criticality: ngap_gen::Criticality(ngap_gen::Criticality::REJECT),
                value: ngap_gen::SuccessfulOutcomeValue::Id_PDUSessionResourceRelease(
                    ngap_gen::PDUSessionResourceReleaseResponse {
                        protocol_i_es: ngap_gen::PDUSessionResourceReleaseResponseProtocolIEs(
                            entries,
                        ),
                    },
                ),
            },
        ))
        .expect("encode")
    }

    /// The generated released list for `released`.
    pub(crate) fn generated_released_list(
        released: &[(u8, Vec<u8>)],
    ) -> ngap_gen::PDUSessionResourceReleaseResponseProtocolIEs_EntryValue {
        ngap_gen::PDUSessionResourceReleaseResponseProtocolIEs_EntryValue::Id_PDUSessionResourceReleasedListRelRes(
            ngap_gen::PDUSessionResourceReleasedListRelRes(
                released
                    .iter()
                    .map(|(psi, transfer)| ngap_gen::PDUSessionResourceReleasedItemRelRes {
                        pdu_session_id: ngap_gen::PDUSessionID(*psi),
                        pdu_session_resource_release_response_transfer:
                            ngap_gen::PDUSessionResourceReleasedItemRelResPDUSessionResourceReleaseResponseTransfer(
                                transfer.clone(),
                            ),
                        ie_extensions: None,
                    })
                    .collect(),
            ),
        )
    }

    /// The decode flattened to the UE and the released sessions; a response
    /// missing either ID is `None` here.
    fn generated_response_view(data: &[u8]) -> Option<(u64, u32, Vec<(u8, Vec<u8>)>)> {
        match decode_pdu_session_resource_release_response_asn1(data) {
            PduSessionResourceReleaseResponseDecode::Released {
                amf_ue_ngap_id: Some(amf),
                ran_ue_ngap_id: Some(ran),
                released,
                ..
            } => Some((
                amf,
                ran,
                released
                    .into_iter()
                    .map(|r| (r.pdu_session_id, r.transfer))
                    .collect(),
            )),
            _ => None,
        }
    }

    /// Release Response Transfers at every length determinant boundary of an
    /// unconstrained OCTET STRING -- empty, short form, 127/128, and past the
    /// one-octet form -- with the genuine one-zero-octet encoding of a bare
    /// PDUSessionResourceReleaseResponseTransfer among them.
    fn response_transfers() -> Vec<Vec<u8>> {
        vec![
            vec![],
            vec![0x00],
            vec![0x31],
            vec![0xab; 127],
            vec![0xcd; 128],
            vec![0xef; 300],
        ]
    }

    /// #417 stage B3.2: every derived Release Response -- every ID length,
    /// lists of 1, 2 and 256 sessions, every transfer length form, a
    /// not-comprehended IE marked ignore or notify, and one from the generated
    /// encoder with the optional User Location Information and Criticality
    /// Diagnostics -- decodes to the UE and the sessions, with their transfer
    /// octets, it was derived with; a truncated one, or one with a
    /// not-comprehended IE marked reject, yields nothing to relay.
    #[test]
    fn pdu_session_resource_release_response_decodes_the_derived_octets() {
        use ngap_gen::PDUSessionResourceReleaseResponseProtocolIEs_EntryValue as Ie;
        let mut corpus = Vec::new();
        let mut push = |amf: u64, ran: u32, released: Vec<(u8, Vec<u8>)>| {
            corpus.push((release_response(amf, ran, &released), (amf, ran, released)));
        };
        for amf in &AMF_IDS[..AMF_IDS.len() - 1] {
            for ran in RAN_IDS {
                push(*amf, ran, vec![(5, vec![0x00])]);
            }
        }
        for transfer in response_transfers() {
            push(7, 9, vec![(3, transfer.clone())]);
            push(7, 9, vec![(3, transfer), (4, vec![0x00])]);
        }
        push(7, 9, (0..=255u8).map(|psi| (psi, vec![psi])).collect());
        let base = release_response(7, 9, &[(5, vec![0x00])]);
        for criticality in [0x40, 0x80] {
            corpus.push((
                with_unknown_ie(&base, 9999, criticality),
                (7, 9, vec![(5, vec![0x00])]),
            ));
        }
        let uli = ngap_gen::UserLocationInformation::UserLocationInformationNR(
            ngap_gen::UserLocationInformationNR {
                nr_cgi: ngap_gen::NR_CGI {
                    plmn_identity: ngap_gen::PLMNIdentity(vec![0x99, 0xf9, 0x07]),
                    nr_cell_identity: ngap_gen::NRCellIdentity(low_bits(0x12345, 36)),
                    ie_extensions: None,
                },
                tai: ngap_gen::TAI {
                    plmn_identity: ngap_gen::PLMNIdentity(vec![0x99, 0xf9, 0x07]),
                    tac: ngap_gen::TAC(vec![0x00, 0x00, 0x01]),
                    ie_extensions: None,
                },
                time_stamp: None,
                ie_extensions: None,
            },
        );
        corpus.push((
            generated_release_response(vec![
                Ie::Id_AMF_UE_NGAP_ID(ngap_gen::AMF_UE_NGAP_ID(7)),
                Ie::Id_RAN_UE_NGAP_ID(ngap_gen::RAN_UE_NGAP_ID(9)),
                generated_released_list(&[(5, vec![0x00])]),
                Ie::Id_UserLocationInformation(uli),
                Ie::Id_CriticalityDiagnostics(generated_criticality_diagnostics(&[IeDiagnostic {
                    ie_id: 9999,
                    criticality: ngap_gen::Criticality::IGNORE,
                    type_of_error: ngap_gen::TypeOfError::NOT_UNDERSTOOD,
                }])),
            ]),
            (7, 9, vec![(5, vec![0x00])]),
        ));
        for (data, expected) in &corpus {
            assert_eq!(
                generated_response_view(data).as_ref(),
                Some(expected),
                "{data:02x?}"
            );
        }
        assert_eq!(corpus.len(), 11 * 8 + 6 * 2 + 1 + 2 + 1);

        let refused = [
            base[..base.len() - 1].to_vec(),
            with_unknown_ie(&base, 9999, 0x00),
        ];
        for data in &refused {
            assert_eq!(generated_response_view(data), None, "{data:02x?}");
        }
        assert!(matches!(
            decode_pdu_session_resource_release_response_asn1(&refused[1]),
            PduSessionResourceReleaseResponseDecode::Failed(ref d) if d[0].ie_id == 9999
        ));
    }

    /// A Release Response is a response, so §10.3.4.2 reports a "notify" IE in
    /// an Error Indication -- Procedure Code 28, Triggering Message
    /// successful-outcome, Procedure Criticality as received -- and the
    /// sessions are released all the same.
    #[test]
    fn a_release_response_notify_ie_is_reported_in_an_error_indication() {
        let data = with_unknown_ie(&release_response(7, 9, &[(5, vec![0x00])]), 9999, 0x80);
        let PduSessionResourceReleaseResponseDecode::Released {
            amf_ue_ngap_id: Some(7),
            ran_ue_ngap_id: Some(9),
            released,
            error_indication: Some(report),
        } = decode_pdu_session_resource_release_response_asn1(&data)
        else {
            panic!("expected Released with an Error Indication");
        };
        assert_eq!(
            released,
            vec![ReleasedPduSession {
                pdu_session_id: 5,
                transfer: vec![0x00]
            }]
        );
        assert_eq!(
            report.procedure,
            ReportedProcedure {
                procedure_code: 28,
                triggering_message: ngap_gen::TriggeringMessage::SUCCESSFUL_OUTCOME,
                procedure_criticality: ngap_gen::Criticality::REJECT,
            }
        );
        assert_eq!(
            report.cause_protocol,
            ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_IGNORE_AND_NOTIFY
        );
        assert_eq!(
            (report.amf_ue_ngap_id, report.ran_ue_ngap_id),
            (Some(7), Some(9))
        );
        assert_eq!(report.diagnostics.len(), 1);
        assert_eq!(report.diagnostics[0].ie_id, 9999);
        assert_eq!(
            report.diagnostics[0].criticality,
            ngap_gen::Criticality::NOTIFY
        );
        // An "ignore" IE is dropped without a report.
        let ignored = with_unknown_ie(&release_response(7, 9, &[(5, vec![0x00])]), 9999, 0x40);
        assert!(matches!(
            decode_pdu_session_resource_release_response_asn1(&ignored),
            PduSessionResourceReleaseResponseDecode::Released {
                error_indication: None,
                ..
            }
        ));
    }

    /// Responses the old hand-written parser refused although every IE of a
    /// Release Response has criticality ignore (§9.2.1.4), so a missing one is
    /// ignored (§10.3.5): one with no RAN UE NGAP ID still releases its
    /// sessions, and one with no AMF UE NGAP ID decodes with `None` -- which
    /// the handler then cannot relay, since that ID is what names the UE.
    #[test]
    fn release_responses_missing_an_id_are_no_longer_refused() {
        use ngap_gen::PDUSessionResourceReleaseResponseProtocolIEs_EntryValue as Ie;
        let no_ran_id = generated_release_response(vec![
            Ie::Id_AMF_UE_NGAP_ID(ngap_gen::AMF_UE_NGAP_ID(7)),
            generated_released_list(&[(5, vec![0x00])]),
        ]);
        let PduSessionResourceReleaseResponseDecode::Released {
            amf_ue_ngap_id: Some(7),
            ran_ue_ngap_id: None,
            released,
            error_indication: None,
        } = decode_pdu_session_resource_release_response_asn1(&no_ran_id)
        else {
            panic!("expected Released without a RAN UE NGAP ID");
        };
        assert_eq!(released.len(), 1);

        let no_amf_id = generated_release_response(vec![
            Ie::Id_RAN_UE_NGAP_ID(ngap_gen::RAN_UE_NGAP_ID(9)),
            generated_released_list(&[(5, vec![0x00])]),
        ]);
        assert!(matches!(
            decode_pdu_session_resource_release_response_asn1(&no_amf_id),
            PduSessionResourceReleaseResponseDecode::Released {
                amf_ue_ngap_id: None,
                ran_ue_ngap_id: Some(9),
                ..
            }
        ));
    }

    /// `base` with the value of its protocol IE `id` replaced by `value`, the
    /// framing re-derived by hand ([`crate::amf_pdus::session::with_ie_value`])
    /// -- for wire forms no encoder produces.
    fn with_ie_value(base: &[u8], id: u16, value: Vec<u8>) -> Vec<u8> {
        crate::amf_pdus::session::with_ie_value(base, id, value)
    }

    /// A PSI item list whose first item (PSI 5) carries an iE-Extensions
    /// container -- one entry, id 9, of `criticality` -- in its real wire form,
    /// followed by a plain second item (PSI 6). Shared by the Release (stage 5)
    /// and Setup (stage 6) Response tests: both items' extension object sets are
    /// empty in Rel-17, and the two lists share this layout.
    ///
    /// SIZE(1..256) count-1 = 1. Item 1: extension bit 0, iE-Extensions present
    /// 1, padding; PSI 5; transfer length 1, 0x00; container count-1 = 0 on 16
    /// bits; ProtocolExtensionID 9; criticality in the top two bits, padding;
    /// open type length 1, 0x00. Item 2: both bits 0, padding; PSI 6; transfer
    /// length 1, 0x00.
    fn psi_list_with_item_extension(criticality: u8) -> Vec<u8> {
        vec![
            0x01,
            0x40,
            0x05,
            0x01,
            0x00,
            0x00,
            0x00,
            0x00,
            0x09,
            criticality << 6,
            0x01,
            0x00,
            0x00,
            0x06,
            0x01,
            0x00,
        ]
    }

    /// The same two items with no extension.
    const PLAIN_PSI_LIST: [u8; 9] = [0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x06, 0x01, 0x00];

    /// Since nextgsim #218 a released item's iE-Extensions entry is a
    /// not-comprehended IE like any other, classified by its criticality per
    /// TS 38.413 §10.3.4.2 for a response message: ignore relays both sessions,
    /// notify relays them and reports the IE in an Error Indication, reject
    /// fails the procedure. Before #218 the codec decoded the entry as zero bits
    /// and returned a session 9 the gNB never named, so stage 5 refused the
    /// message; the old hand-written parser, which never read the presence
    /// bit, misread the list as sessions 5 and 0 whatever the criticality.
    #[test]
    fn a_released_item_extension_is_classified_by_its_criticality() {
        use PduSessionResourceReleaseResponseDecode::{Failed, Released};
        let base = release_response(7, 9, &[(5, vec![0x00])]);
        let splice = |list: Vec<u8>| {
            with_ie_value(
                &base,
                ngap_gen::ID_PDU_SESSION_RESOURCE_RELEASED_LIST_REL_RES,
                list,
            )
        };
        let both = vec![
            ReleasedPduSession {
                pdu_session_id: 5,
                transfer: vec![0x00],
            },
            ReleasedPduSession {
                pdu_session_id: 6,
                transfer: vec![0x00],
            },
        ];
        let item_ie = |criticality| IeDiagnostic {
            ie_id: 9,
            criticality,
            type_of_error: ngap_gen::TypeOfError::NOT_UNDERSTOOD,
        };

        match decode_pdu_session_resource_release_response_asn1(&splice(
            psi_list_with_item_extension(ngap_gen::Criticality::IGNORE),
        )) {
            Released {
                amf_ue_ngap_id: Some(7),
                ran_ue_ngap_id: Some(9),
                released,
                error_indication: None,
            } => assert_eq!(released, both),
            other => panic!("ignore: {other:?}"),
        }
        match decode_pdu_session_resource_release_response_asn1(&splice(
            psi_list_with_item_extension(ngap_gen::Criticality::NOTIFY),
        )) {
            Released {
                released,
                error_indication: Some(report),
                ..
            } => {
                assert_eq!(released, both);
                assert_eq!(
                    report.diagnostics,
                    vec![item_ie(ngap_gen::Criticality::NOTIFY)]
                );
                assert_eq!(
                    report.cause_protocol,
                    ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_IGNORE_AND_NOTIFY
                );
            }
            other => panic!("notify: {other:?}"),
        }
        match decode_pdu_session_resource_release_response_asn1(&splice(
            psi_list_with_item_extension(ngap_gen::Criticality::REJECT),
        )) {
            Failed(ies) => assert_eq!(ies, vec![item_ie(ngap_gen::Criticality::REJECT)]),
            other => panic!("reject: {other:?}"),
        }

        // The same splice without the extension decodes to both sessions, so
        // the splicing itself is sound.
        let plain = splice(PLAIN_PSI_LIST.to_vec());
        assert_eq!(
            generated_response_view(&plain),
            Some((7, 9, vec![(5, vec![0x00]), (6, vec![0x00])]))
        );
    }

    // ====================================================================
    // #417 stage 6: the PDU Session Resource Setup pair, and its transfers,
    // on the generated codec
    // ====================================================================

    /// N2 SM transfers at every length determinant boundary of an unconstrained
    /// OCTET STRING -- empty, one octet, the short form's 127 and the long
    /// form's 128, the longest whose Setup Request still needs no fragmented
    /// outer length with an SD, and the first that does (X.691 §11.9.3.8,
    /// encodable since nextgsim #223; see
    /// `a_setup_request_past_16k_octets_is_the_derived_fragmented_octets`)
    /// -- and the transfer the SMF actually builds.
    fn setup_transfers() -> Vec<Vec<u8>> {
        vec![
            vec![],
            vec![0x00],
            vec![0x5a; 127],
            vec![0x5b; 128],
            vec![0x5c; 16_352],
            vec![0x5d; 16_353],
            build_n2_sm_setup_request_transfer(0x0001_0001, [10, 45, 0, 7], 9, 9, 8)
                .expect("transfer"),
        ]
    }

    /// #417 stage B3.2: the PDU Session Resource Setup Request is the
    /// hand-derived octets of
    /// [`crate::amf_pdus::session::pdu_session_resource_setup_request`] for
    /// every request the AMF sends -- no message-level NAS-PDU, as the only
    /// caller passes `None` -- across every PDU Session ID, every SST with and
    /// without an SD (24-bit SD extremes, and a u32 past 24 bits the AMF
    /// masks), every transfer length form (fragmented ones included), and
    /// every UE NGAP ID length; and an out-of-range AMF UE NGAP ID is refused.
    #[test]
    fn pdu_session_resource_setup_request_is_the_derived_octets() {
        let mut compared = 0;
        let mut refused = 0;
        let mut check = |amf: u64, ran: u32, psi: u8, sst: u8, sd: Option<u32>, t: &[u8]| {
            let new = build_pdu_session_resource_setup_request_asn1(
                amf, ran, psi, sst, sd, None, t, None,
            );
            let derived = crate::amf_pdus::session::pdu_session_resource_setup_request(
                amf, ran, psi, sst, sd, None, t, None,
            );
            assert_eq!(
                new,
                derived,
                "AMF {amf} RAN {ran} PSI {psi} SST {sst} SD {sd:?} T {}",
                t.len()
            );
            if new.is_none() {
                refused += 1;
            }
            compared += 1;
        };
        let transfer = vec![0x00];
        for psi in 0..=255u8 {
            check(42, 1001, psi, 1, None, &transfer);
        }
        for sst in 0..=255u8 {
            for sd in [
                None,
                Some(0),
                Some(0x00_0102),
                Some(0xff_ffff),
                Some(u32::MAX),
            ] {
                check(42, 1001, 5, sst, sd, &transfer);
            }
        }
        for t in setup_transfers() {
            check(42, 1001, 5, 1, Some(1), &t);
        }
        for amf in AMF_IDS {
            for ran in RAN_IDS {
                check(amf, ran, 5, 1, None, &transfer);
            }
        }
        assert_eq!(compared, 256 + 256 * 5 + 7 + 12 * 8);
        // The out-of-range AMF UE NGAP IDs, with every RAN UE NGAP ID.
        assert_eq!(refused, 8);
    }

    /// A message-level NAS-PDU goes where §9.4.1 puts it -- the IEs "in the
    /// order they appear in object set definitions": AMF UE NGAP ID, RAN UE
    /// NGAP ID, NAS-PDU, then the session list. (The hand-written encoder
    /// appended it after the list, which a receiver must treat as an abstract
    /// syntax error, §10.3.6.) No caller sends one today. The bytes are the
    /// derivation's, which puts IE 38 ahead of IE 74, and the generated decode
    /// reads the NAS-PDU back.
    #[test]
    fn pdu_session_resource_setup_request_nas_pdu_is_in_object_set_order() {
        let nas = [0x7e, 0x00, 0x68, 0x01];
        let transfer = [0x00];
        let new = build_pdu_session_resource_setup_request_asn1(
            42,
            1001,
            5,
            1,
            None,
            Some(&nas),
            &transfer,
            None,
        )
        .expect("encode");
        assert_eq!(
            Some(new.clone()),
            crate::amf_pdus::session::pdu_session_resource_setup_request(
                42,
                1001,
                5,
                1,
                None,
                Some(&nas),
                &transfer,
                None,
            )
        );
        let ngap_gen::NGAP_PDU::InitiatingMessage(msg) =
            nextgcore_ngap_gen::decode(&new).expect("decode")
        else {
            panic!("initiatingMessage");
        };
        let ngap_gen::InitiatingMessageValue::Id_PDUSessionResourceSetup(req) = msg.value else {
            panic!("PDU Session Resource Setup Request");
        };
        let ies = req.protocol_i_es.0;
        assert_eq!(
            ies.iter().map(|e| e.id.0).collect::<Vec<_>>(),
            vec![10, 85, 38, 74]
        );
        assert!(ies.iter().any(|e| matches!(
            &e.value,
            ngap_gen::PDUSessionResourceSetupRequestProtocolIEs_EntryValue::Id_NAS_PDU(n)
                if n.0 == nas
        )));
    }

    /// The bytes themselves, worked out below without the derivation.
    #[test]
    fn pdu_session_resource_setup_request_golden_bytes() {
        assert_eq!(
            build_pdu_session_resource_setup_request_asn1(
                42,
                1001,
                5,
                1,
                Some(0x00_0102),
                None,
                &[0xab, 0xcd],
                None
            )
            .expect("encode"),
            GOLDEN_PDU_SESSION_SETUP_REQUEST
        );
    }

    /// The first setup on an NG connection has the UE AMBR (§8.2.1.2), last and with
    /// criticality ignore: the derived octets for the bit rates at their length edges and
    /// their bound. One past the bound is refused.
    #[test]
    fn a_session_setup_request_with_a_ue_ambr_is_the_derived_octets_3501() {
        // BitRate ::= INTEGER (0..4000000000000, ...) at its length edges, its
        // bound and past it.
        for (dl, ul) in [
            (0u64, 0u64),
            (1, 255),
            (256, 65_535),
            (65_536, 16_777_215),
            (u32::MAX as u64, 1 << 32),
            (BIT_RATE_MAX, BIT_RATE_MAX),
            (BIT_RATE_MAX + 1, 0),
            (0, BIT_RATE_MAX + 1),
            (i64::MAX as u64 + 1, 0),
            (u64::MAX, u64::MAX),
        ] {
            let new = build_pdu_session_resource_setup_request_asn1(
                42,
                1001,
                5,
                1,
                None,
                None,
                &[0],
                Some((dl, ul)),
            );
            let derived = crate::amf_pdus::session::pdu_session_resource_setup_request(
                42,
                1001,
                5,
                1,
                None,
                None,
                &[0],
                Some((dl, ul)),
            );
            assert_eq!(new, derived, "{dl}/{ul}");
            assert_eq!(new.is_none(), dl.max(ul) > BIT_RATE_MAX, "{dl}/{ul}");
        }
        // Worked out by hand: extension and iE-Extensions `00`, DL 1e9 = `3b 9a ca 00` as
        // extension `0` + n-1 = 3 `011` -> `0c`, then UL 5e8 `1d cd 65 00` with its
        // preamble `0 011` + pad -> `30`.
        let rates = Some((1_000_000_000, 500_000_000));
        let new =
            build_pdu_session_resource_setup_request_asn1(42, 9, 5, 1, None, None, &[0], rates);
        let ie = [
            0x00, 0x6e, 0x40, 0x0a, 0x0c, 0x3b, 0x9a, 0xca, 0x00, 0x30, 0x1d, 0xcd, 0x65, 0x00,
        ];
        assert!(new.expect("encodes").ends_with(&ie));
    }

    // initiatingMessage, procedure 29, criticality reject, length 31; 3 IEs:
    // AMF UE NGAP ID 42, RAN UE NGAP ID 1001, then the Setup List SUReq (IE 74,
    // reject, length 11): count-1 = 0; item preamble (extension, NAS-PDU
    // absent, iE-Extensions absent) and padding; PSI 5; S-NSSAI preamble
    // (extension, SD present, iE-Extensions absent) followed unaligned by SST 1
    // -- 010 0000 0001, padded: 0x40 0x20; SD 00 01 02; the transfer, length 2,
    // ab cd.
    const GOLDEN_PDU_SESSION_SETUP_REQUEST: &[u8] = &[
        0x00, 0x1d, 0x00, 0x1f, 0x00, 0x00, 0x03, 0x00, 0x0a, 0x00, 0x02, 0x00, 0x2a, 0x00, 0x55,
        0x00, 0x03, 0x40, 0x03, 0xe9, 0x00, 0x4a, 0x00, 0x0b, 0x00, 0x00, 0x05, 0x40, 0x20, 0x00,
        0x01, 0x02, 0x02, 0xab, 0xcd,
    ];

    /// A PDU Session Resource Setup Response from a gNB, hand-derived for any
    /// transfer length
    /// ([`crate::amf_pdus::session::pdu_session_resource_setup_response`]);
    /// an empty list is left out.
    pub(crate) fn setup_response(
        amf: u64,
        ran: u32,
        setup: &[(u8, Vec<u8>)],
        failed: &[(u8, Vec<u8>)],
    ) -> Vec<u8> {
        crate::amf_pdus::session::pdu_session_resource_setup_response(amf, ran, setup, failed)
    }

    /// A PDU Session Resource Setup Response built by the generated encoder
    /// from `ies`. Every IE of the response has criticality ignore (§9.2.1.2).
    pub(crate) fn generated_setup_response(
        ies: Vec<ngap_gen::PDUSessionResourceSetupResponseProtocolIEs_EntryValue>,
    ) -> Vec<u8> {
        use ngap_gen::PDUSessionResourceSetupResponseProtocolIEs_EntryValue as Ie;
        let entries = ies
            .into_iter()
            .map(|value| {
                let id = match &value {
                    Ie::Id_AMF_UE_NGAP_ID(_) => ngap_gen::ID_AMF_UE_NGAP_ID,
                    Ie::Id_RAN_UE_NGAP_ID(_) => ngap_gen::ID_RAN_UE_NGAP_ID,
                    Ie::Id_PDUSessionResourceSetupListSURes(_) => {
                        ngap_gen::ID_PDU_SESSION_RESOURCE_SETUP_LIST_SU_RES
                    }
                    Ie::Id_PDUSessionResourceFailedToSetupListSURes(_) => {
                        ngap_gen::ID_PDU_SESSION_RESOURCE_FAILED_TO_SETUP_LIST_SU_RES
                    }
                    Ie::Id_UserLocationInformation(_) => ngap_gen::ID_USER_LOCATION_INFORMATION,
                    Ie::Id_CriticalityDiagnostics(_) => ngap_gen::ID_CRITICALITY_DIAGNOSTICS,
                };
                ngap_gen::PDUSessionResourceSetupResponseProtocolIEs_Entry {
                    id: ngap_gen::ProtocolIE_ID(id),
                    criticality: ngap_gen::Criticality(ngap_gen::Criticality::IGNORE),
                    value,
                }
            })
            .collect();
        nextgcore_ngap_gen::encode(&ngap_gen::NGAP_PDU::SuccessfulOutcome(
            ngap_gen::SuccessfulOutcome {
                procedure_code: ngap_gen::ProcedureCode(ngap_gen::ID_PDU_SESSION_RESOURCE_SETUP),
                criticality: ngap_gen::Criticality(ngap_gen::Criticality::REJECT),
                value: ngap_gen::SuccessfulOutcomeValue::Id_PDUSessionResourceSetup(
                    ngap_gen::PDUSessionResourceSetupResponse {
                        protocol_i_es: ngap_gen::PDUSessionResourceSetupResponseProtocolIEs(
                            entries,
                        ),
                    },
                ),
            },
        ))
        .expect("encode")
    }

    /// The generated failed-to-set-up list for `failed`.
    pub(crate) fn generated_failed_list(
        failed: &[(u8, Vec<u8>)],
    ) -> ngap_gen::PDUSessionResourceSetupResponseProtocolIEs_EntryValue {
        ngap_gen::PDUSessionResourceSetupResponseProtocolIEs_EntryValue::Id_PDUSessionResourceFailedToSetupListSURes(
            ngap_gen::PDUSessionResourceFailedToSetupListSURes(
                failed
                    .iter()
                    .map(|(psi, transfer)| ngap_gen::PDUSessionResourceFailedToSetupItemSURes {
                        pdu_session_id: ngap_gen::PDUSessionID(*psi),
                        pdu_session_resource_setup_unsuccessful_transfer:
                            ngap_gen::PDUSessionResourceFailedToSetupItemSUResPDUSessionResourceSetupUnsuccessfulTransfer(
                                transfer.clone(),
                            ),
                        ie_extensions: None,
                    })
                    .collect(),
            ),
        )
    }

    /// The generated set-up list for `setup`.
    pub(crate) fn generated_setup_list(
        setup: &[(u8, Vec<u8>)],
    ) -> ngap_gen::PDUSessionResourceSetupResponseProtocolIEs_EntryValue {
        ngap_gen::PDUSessionResourceSetupResponseProtocolIEs_EntryValue::Id_PDUSessionResourceSetupListSURes(
            ngap_gen::PDUSessionResourceSetupListSURes(
                setup
                    .iter()
                    .map(|(psi, transfer)| ngap_gen::PDUSessionResourceSetupItemSURes {
                        pdu_session_id: ngap_gen::PDUSessionID(*psi),
                        pdu_session_resource_setup_response_transfer:
                            ngap_gen::PDUSessionResourceSetupItemSUResPDUSessionResourceSetupResponseTransfer(
                                transfer.clone(),
                            ),
                        ie_extensions: None,
                    })
                    .collect(),
            ),
        )
    }

    /// The decode flattened to the UE and both session lists; a response
    /// missing either ID is `None` here.
    #[allow(clippy::type_complexity)]
    fn generated_setup_response_view(
        data: &[u8],
    ) -> Option<(u64, u32, Vec<(u8, Vec<u8>)>, Vec<(u8, Vec<u8>)>)> {
        match decode_pdu_session_resource_setup_response_asn1(data) {
            PduSessionResourceSetupResponseDecode::Decoded {
                amf_ue_ngap_id: Some(amf),
                ran_ue_ngap_id: Some(ran),
                setup,
                failed,
                ..
            } => Some((
                amf,
                ran,
                setup
                    .into_iter()
                    .map(|r| (r.pdu_session_id, r.transfer))
                    .collect(),
                failed
                    .into_iter()
                    .map(|r| (r.pdu_session_id, r.transfer))
                    .collect(),
            )),
            _ => None,
        }
    }

    /// #417 stage B3.2: every derived Setup Response -- every ID length,
    /// set-up and failed lists of 1, 2 and 256 sessions alone and together,
    /// neither list, every transfer length form, a not-comprehended IE marked
    /// ignore or notify, and one from the generated encoder with Criticality
    /// Diagnostics -- decodes to the UE and the sessions, with their transfer
    /// octets, it was derived with; a truncated one, or one with a
    /// not-comprehended IE marked reject, yields nothing to relay.
    #[test]
    fn pdu_session_resource_setup_response_decodes_the_derived_octets() {
        use ngap_gen::PDUSessionResourceSetupResponseProtocolIEs_EntryValue as Ie;
        type Sessions = Vec<(u8, Vec<u8>)>;
        let mut corpus = Vec::new();
        let mut push = |amf: u64, ran: u32, setup: Sessions, failed: Sessions| {
            corpus.push((
                setup_response(amf, ran, &setup, &failed),
                (amf, ran, setup, failed),
            ));
        };
        for amf in &AMF_IDS[..AMF_IDS.len() - 1] {
            for ran in RAN_IDS {
                push(*amf, ran, vec![(5, vec![0x00])], vec![]);
            }
        }
        for t in response_transfers() {
            push(7, 9, vec![(3, t.clone())], vec![]);
            push(7, 9, vec![], vec![(3, t.clone())]);
            push(7, 9, vec![(3, t.clone()), (4, vec![0x00])], vec![(6, t)]);
        }
        let all: Sessions = (0..=255u8).map(|psi| (psi, vec![psi])).collect();
        push(7, 9, all.clone(), vec![]);
        push(7, 9, vec![], all);
        push(7, 9, vec![], vec![]);
        let base = setup_response(7, 9, &[(5, vec![0x00])], &[(6, vec![0x01])]);
        for criticality in [0x40, 0x80] {
            corpus.push((
                with_unknown_ie(&base, 9999, criticality),
                (7, 9, vec![(5, vec![0x00])], vec![(6, vec![0x01])]),
            ));
        }
        corpus.push((
            generated_setup_response(vec![
                Ie::Id_AMF_UE_NGAP_ID(ngap_gen::AMF_UE_NGAP_ID(7)),
                Ie::Id_RAN_UE_NGAP_ID(ngap_gen::RAN_UE_NGAP_ID(9)),
                generated_setup_list(&[(5, vec![0x00])]),
                Ie::Id_CriticalityDiagnostics(generated_criticality_diagnostics(&[IeDiagnostic {
                    ie_id: 9999,
                    criticality: ngap_gen::Criticality::IGNORE,
                    type_of_error: ngap_gen::TypeOfError::NOT_UNDERSTOOD,
                }])),
            ]),
            (7, 9, vec![(5, vec![0x00])], vec![]),
        ));
        for (data, expected) in &corpus {
            assert_eq!(
                generated_setup_response_view(data).as_ref(),
                Some(expected),
                "{data:02x?}"
            );
        }
        assert_eq!(corpus.len(), 11 * 8 + 6 * 3 + 3 + 2 + 1);

        let refused = [
            base[..base.len() - 1].to_vec(),
            with_unknown_ie(&base, 9999, 0x00),
        ];
        for data in &refused {
            assert_eq!(generated_setup_response_view(data), None, "{data:02x?}");
        }
        assert!(matches!(
            decode_pdu_session_resource_setup_response_asn1(&refused[1]),
            PduSessionResourceSetupResponseDecode::Failed(ref d) if d[0].ie_id == 9999
        ));
    }

    /// A Setup Response is a response, so §10.3.4.2 reports a "notify" IE in an
    /// Error Indication -- Procedure Code 29, Triggering Message
    /// successful-outcome, Procedure Criticality as received -- and both lists
    /// come through all the same. An "ignore" IE is dropped without a report.
    #[test]
    fn a_setup_response_notify_ie_is_reported_in_an_error_indication() {
        let base = setup_response(7, 9, &[(5, vec![0x00])], &[(6, vec![0x01])]);
        let PduSessionResourceSetupResponseDecode::Decoded {
            amf_ue_ngap_id: Some(7),
            ran_ue_ngap_id: Some(9),
            setup,
            failed,
            error_indication: Some(report),
        } = decode_pdu_session_resource_setup_response_asn1(&with_unknown_ie(&base, 9999, 0x80))
        else {
            panic!("expected Decoded with an Error Indication");
        };
        assert_eq!(
            setup,
            vec![SetupResponsePduSession {
                pdu_session_id: 5,
                transfer: vec![0x00]
            }]
        );
        assert_eq!(
            failed,
            vec![SetupResponsePduSession {
                pdu_session_id: 6,
                transfer: vec![0x01]
            }]
        );
        assert_eq!(
            report.procedure,
            ReportedProcedure {
                procedure_code: 29,
                triggering_message: ngap_gen::TriggeringMessage::SUCCESSFUL_OUTCOME,
                procedure_criticality: ngap_gen::Criticality::REJECT,
            }
        );
        assert_eq!(
            report.cause_protocol,
            ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_IGNORE_AND_NOTIFY
        );
        assert_eq!(
            (report.amf_ue_ngap_id, report.ran_ue_ngap_id),
            (Some(7), Some(9))
        );
        assert_eq!(report.diagnostics.len(), 1);
        assert_eq!(report.diagnostics[0].ie_id, 9999);
        assert_eq!(
            report.diagnostics[0].criticality,
            ngap_gen::Criticality::NOTIFY
        );
        assert!(matches!(
            decode_pdu_session_resource_setup_response_asn1(&with_unknown_ie(&base, 9999, 0x40)),
            PduSessionResourceSetupResponseDecode::Decoded {
                error_indication: None,
                ..
            }
        ));
    }

    /// Responses the old hand-written parser refused although every IE of a Setup
    /// Response has criticality ignore (§9.2.1.2), so a missing one is ignored
    /// (§10.3.5): one with no RAN UE NGAP ID still yields its sessions, and one
    /// with no AMF UE NGAP ID decodes with `None` -- which the handler then
    /// cannot relay, since that ID is what names the UE.
    #[test]
    fn setup_responses_missing_an_id_are_no_longer_refused() {
        use ngap_gen::PDUSessionResourceSetupResponseProtocolIEs_EntryValue as Ie;
        let no_ran_id = generated_setup_response(vec![
            Ie::Id_AMF_UE_NGAP_ID(ngap_gen::AMF_UE_NGAP_ID(7)),
            generated_setup_list(&[(5, vec![0x00])]),
        ]);
        let PduSessionResourceSetupResponseDecode::Decoded {
            amf_ue_ngap_id: Some(7),
            ran_ue_ngap_id: None,
            setup,
            error_indication: None,
            ..
        } = decode_pdu_session_resource_setup_response_asn1(&no_ran_id)
        else {
            panic!("expected Decoded without a RAN UE NGAP ID");
        };
        assert_eq!(setup.len(), 1);

        let no_amf_id = generated_setup_response(vec![
            Ie::Id_RAN_UE_NGAP_ID(ngap_gen::RAN_UE_NGAP_ID(9)),
            generated_setup_list(&[(5, vec![0x00])]),
        ]);
        assert!(matches!(
            decode_pdu_session_resource_setup_response_asn1(&no_amf_id),
            PduSessionResourceSetupResponseDecode::Decoded {
                amf_ue_ngap_id: None,
                ran_ue_ngap_id: Some(9),
                ..
            }
        ));
    }

    /// An item of either list carrying an iE-Extensions entry (id 9) is
    /// classified by its criticality, as a released item's is (stage 5): ignore
    /// relays both sessions, notify relays them and reports the IE in an Error
    /// Indication, reject fails the procedure. Before nextgsim #218 the codec
    /// decoded the entry as zero bits, and the misparse could surface as a
    /// phantom "IE 256 marked reject" read from the next item, so stage 6
    /// refused the message ahead of classifying unknown IEs. The old
    /// hand-written parser never read the presence bit and misread the list as
    /// sessions 5 and 0.
    #[test]
    fn a_setup_response_item_extension_is_classified_by_its_criticality() {
        use PduSessionResourceSetupResponseDecode::{Decoded, Failed};
        let base = setup_response(7, 9, &[(5, vec![0x00])], &[(5, vec![0x00])]);
        let both = vec![
            SetupResponsePduSession {
                pdu_session_id: 5,
                transfer: vec![0x00],
            },
            SetupResponsePduSession {
                pdu_session_id: 6,
                transfer: vec![0x00],
            },
        ];
        let item_ie = |criticality| IeDiagnostic {
            ie_id: 9,
            criticality,
            type_of_error: ngap_gen::TypeOfError::NOT_UNDERSTOOD,
        };
        for id in [
            ngap_gen::ID_PDU_SESSION_RESOURCE_SETUP_LIST_SU_RES,
            ngap_gen::ID_PDU_SESSION_RESOURCE_FAILED_TO_SETUP_LIST_SU_RES,
        ] {
            let in_list =
                |decoded_setup: &Vec<SetupResponsePduSession>,
                 decoded_failed: &Vec<SetupResponsePduSession>| {
                    if id == ngap_gen::ID_PDU_SESSION_RESOURCE_SETUP_LIST_SU_RES {
                        decoded_setup.clone()
                    } else {
                        decoded_failed.clone()
                    }
                };
            let splice =
                |criticality| with_ie_value(&base, id, psi_list_with_item_extension(criticality));

            match decode_pdu_session_resource_setup_response_asn1(&splice(
                ngap_gen::Criticality::IGNORE,
            )) {
                Decoded {
                    amf_ue_ngap_id: Some(7),
                    ran_ue_ngap_id: Some(9),
                    setup,
                    failed,
                    error_indication: None,
                } => assert_eq!(in_list(&setup, &failed), both, "IE {id}"),
                other => panic!("ignore, IE {id}: {other:?}"),
            }
            match decode_pdu_session_resource_setup_response_asn1(&splice(
                ngap_gen::Criticality::NOTIFY,
            )) {
                Decoded {
                    setup,
                    failed,
                    error_indication: Some(report),
                    ..
                } => {
                    assert_eq!(in_list(&setup, &failed), both, "IE {id}");
                    assert_eq!(
                        report.diagnostics,
                        vec![item_ie(ngap_gen::Criticality::NOTIFY)],
                        "IE {id}"
                    );
                }
                other => panic!("notify, IE {id}: {other:?}"),
            }
            match decode_pdu_session_resource_setup_response_asn1(&splice(
                ngap_gen::Criticality::REJECT,
            )) {
                Failed(ies) => {
                    assert_eq!(ies, vec![item_ie(ngap_gen::Criticality::REJECT)], "IE {id}")
                }
                other => panic!("reject, IE {id}: {other:?}"),
            }

            // The same splice without the extension decodes to both sessions
            // in the spliced list and the base's one in the other, so the
            // splicing itself is sound.
            let ok = with_ie_value(&base, id, PLAIN_PSI_LIST.to_vec());
            let pair = vec![(5, vec![0x00]), (6, vec![0x00])];
            let one = vec![(5, vec![0x00])];
            let expected = if id == ngap_gen::ID_PDU_SESSION_RESOURCE_SETUP_LIST_SU_RES {
                (7, 9, pair, one)
            } else {
                (7, 9, one, pair)
            };
            assert_eq!(
                generated_setup_response_view(&ok),
                Some(expected),
                "IE {id}"
            );
        }
    }

    /// #417 stage 6: the generated Setup Request Transfer the AMF's builder
    /// produces is byte for byte the hand-written one across every QFI, every
    /// 5QI the u16 can carry up to 300, every Priority Level ARP, TEIDs and
    /// addresses at their extremes; and both refuse the same inputs: a QFI
    /// past 63, a 5QI past 255, an ARP of 0 or past 15.
    /// A QFI is six bits (TS 23.501 §5.7.1.1). QosFlowIdentifier is
    /// INTEGER (0..63, ...), so the generated codec would encode 64 as an
    /// extension value; the builder must refuse it before the codec sees it.
    #[test]
    fn a_qfi_past_63_is_refused_although_the_codec_could_extend_it() {
        assert!(build_n2_sm_setup_request_transfer(1, [10, 0, 0, 1], MAX_QFI, 9, 8).is_some());
        assert!(build_n2_sm_setup_request_transfer(1, [10, 0, 0, 1], MAX_QFI + 1, 9, 8).is_none());
    }

    /// The production single-flow transfer is the derived one for every QFI,
    /// 5QI and ARP level, and refused exactly where the derivation has no
    /// encoding: a QFI past 63 (a six-bit QFI, TS 23.501 §5.7.1.1; the
    /// extension range of `QosFlowIdentifier` is not a QFI), a 5QI past 255
    /// (`FiveQI (0..255, ...)`, the root), an ARP level outside
    /// `PriorityLevelARP (1..15)`, which is not extensible.
    #[test]
    fn n2_sm_setup_request_transfer_is_the_derived_octets() {
        use crate::amf_pdus::transfer::{
            setup_request_transfer, single_flow_setup_request_transfer,
        };
        let mut compared = 0;
        let mut refused = 0;
        let mut check = |teid: u32, addr: [u8; 4], qfi: u8, five_qi: u16, arp: u8| {
            let new = build_n2_sm_setup_request_transfer(teid, addr, qfi, five_qi, arp);
            let derived = (qfi <= 63 && five_qi <= 255 && (1..=15).contains(&arp)).then(|| {
                setup_request_transfer(&single_flow_setup_request_transfer(
                    teid,
                    addr,
                    qfi,
                    five_qi as u8,
                    arp,
                ))
            });
            assert_eq!(
                new, derived,
                "TEID {teid} addr {addr:?} QFI {qfi} 5QI {five_qi} ARP {arp}"
            );
            if new.is_none() {
                refused += 1;
            }
            compared += 1;
        };
        for qfi in 0..=255u8 {
            check(1, [10, 0, 0, 1], qfi, 9, 8);
        }
        for five_qi in 0..=300u16 {
            check(1, [10, 0, 0, 1], 1, five_qi, 8);
        }
        for arp in 0..=255u8 {
            check(1, [10, 0, 0, 1], 1, 9, arp);
        }
        for teid in [0, 1, 0xffff, 0x1_0000, u32::MAX] {
            for addr in [[0; 4], [255; 4], [127, 0, 0, 1]] {
                check(teid, addr, 63, 255, 15);
            }
        }
        assert_eq!(compared, 256 + 301 + 256 + 15);
        // QFI 64..=255, 5QI 256..=300, ARP 0 and 16..=255.
        assert_eq!(refused, 192 + 45 + 1 + 240);
    }

    /// The derivation's transfer `t` as the generated
    /// PDUSessionResourceSetupRequestTransfer, member for member, so the
    /// generated codec can be run on the same value.
    fn generated_request_transfer(
        t: &crate::amf_pdus::transfer::SetupRequestTransfer,
    ) -> ngap_gen::PDUSessionResourceSetupRequestTransfer {
        use crate::amf_pdus::transfer::{Gbr, Qos, Security, Tunnel};
        use ngap_gen::{
            PDUSessionResourceSetupRequestTransferProtocolIEs_Entry as Entry,
            PDUSessionResourceSetupRequestTransferProtocolIEs_EntryValue as Ie,
        };
        let reject = ngap_gen::Criticality(ngap_gen::Criticality::REJECT);
        let entry = |id: u16, value: Ie| Entry {
            id: ngap_gen::ProtocolIE_ID(id),
            criticality: reject.clone(),
            value,
        };
        let tunnel = |g: &Tunnel| generated_gtp_tunnel(&g.address, g.bits, g.teid);
        let gbr = |g: &Gbr| ngap_gen::GBR_QosInformation {
            maximum_flow_bit_rate_dl: ngap_gen::BitRate(g.mfbr_dl),
            maximum_flow_bit_rate_ul: ngap_gen::BitRate(g.mfbr_ul),
            guaranteed_flow_bit_rate_dl: ngap_gen::BitRate(g.gfbr_dl),
            guaranteed_flow_bit_rate_ul: ngap_gen::BitRate(g.gfbr_ul),
            notification_control: g.notification.then_some(ngap_gen::NotificationControl(
                ngap_gen::NotificationControl::NOTIFICATION_REQUESTED,
            )),
            maximum_packet_loss_rate_dl: g.loss_dl.map(ngap_gen::PacketLossRate),
            maximum_packet_loss_rate_ul: g.loss_ul.map(ngap_gen::PacketLossRate),
            ie_extensions: None,
        };
        let security = |s: &Security| ngap_gen::SecurityIndication {
            integrity_protection_indication: ngap_gen::IntegrityProtectionIndication(s.integrity),
            confidentiality_protection_indication: ngap_gen::ConfidentialityProtectionIndication(
                s.confidentiality,
            ),
            maximum_integrity_protected_data_rate_ul: s
                .max_rate_ul
                .map(ngap_gen::MaximumIntegrityProtectedDataRate),
            ie_extensions: None,
        };
        let flows = t
            .flows
            .iter()
            .map(|f| ngap_gen::QosFlowSetupRequestItem {
                qos_flow_identifier: ngap_gen::QosFlowIdentifier(f.qfi),
                qos_flow_level_qos_parameters: ngap_gen::QosFlowLevelQosParameters {
                    qos_characteristics: match &f.qos {
                        Qos::NonDynamic {
                            five_qi,
                            priority,
                            window,
                            burst,
                        } => ngap_gen::QosCharacteristics::NonDynamic5QI(
                            ngap_gen::NonDynamic5QIDescriptor {
                                five_qi: ngap_gen::FiveQI(*five_qi),
                                priority_level_qos: priority.map(ngap_gen::PriorityLevelQos),
                                averaging_window: window.map(ngap_gen::AveragingWindow),
                                maximum_data_burst_volume: burst
                                    .map(|b| ngap_gen::MaximumDataBurstVolume(u32::from(b))),
                                ie_extensions: None,
                            },
                        ),
                        Qos::Dynamic {
                            priority,
                            delay_budget,
                            per_scalar,
                            per_exponent,
                            five_qi,
                            delay_critical,
                            window,
                            burst,
                        } => ngap_gen::QosCharacteristics::Dynamic5QI(
                            ngap_gen::Dynamic5QIDescriptor {
                                priority_level_qos: ngap_gen::PriorityLevelQos(*priority),
                                packet_delay_budget: ngap_gen::PacketDelayBudget(*delay_budget),
                                packet_error_rate: ngap_gen::PacketErrorRate {
                                    per_scalar: ngap_gen::PacketErrorRatePERScalar(*per_scalar),
                                    per_exponent: ngap_gen::PacketErrorRatePERExponent(
                                        *per_exponent,
                                    ),
                                    ie_extensions: None,
                                },
                                five_qi: five_qi.map(ngap_gen::FiveQI),
                                delay_critical: delay_critical.map(ngap_gen::DelayCritical),
                                averaging_window: window.map(ngap_gen::AveragingWindow),
                                maximum_data_burst_volume: burst
                                    .map(|b| ngap_gen::MaximumDataBurstVolume(u32::from(b))),
                                ie_extensions: None,
                            },
                        ),
                    },
                    allocation_and_retention_priority: ngap_gen::AllocationAndRetentionPriority {
                        priority_level_arp: ngap_gen::PriorityLevelARP(f.arp),
                        pre_emption_capability: ngap_gen::Pre_emptionCapability(u8::from(
                            f.may_trigger_pre_emption,
                        )),
                        pre_emption_vulnerability: ngap_gen::Pre_emptionVulnerability(u8::from(
                            f.pre_emptable,
                        )),
                        ie_extensions: None,
                    },
                    gbr_qos_information: f.gbr.as_ref().map(gbr),
                    reflective_qos_attribute: f.reflective.then_some(
                        ngap_gen::ReflectiveQosAttribute(
                            ngap_gen::ReflectiveQosAttribute::SUBJECT_TO,
                        ),
                    ),
                    additional_qos_flow_information: f.additional.then_some(
                        ngap_gen::AdditionalQosFlowInformation(
                            ngap_gen::AdditionalQosFlowInformation::MORE_LIKELY,
                        ),
                    ),
                    ie_extensions: None,
                },
                e_rab_id: f.e_rab_id.map(ngap_gen::E_RAB_ID),
                ie_extensions: None,
            })
            .collect();

        let mut ies = Vec::new();
        if let Some((dl, ul)) = t.ambr {
            ies.push(entry(
                ngap_gen::ID_PDU_SESSION_AGGREGATE_MAXIMUM_BIT_RATE,
                Ie::Id_PDUSessionAggregateMaximumBitRate(
                    ngap_gen::PDUSessionAggregateMaximumBitRate {
                        pdu_session_aggregate_maximum_bit_rate_dl: ngap_gen::BitRate(dl),
                        pdu_session_aggregate_maximum_bit_rate_ul: ngap_gen::BitRate(ul),
                        ie_extensions: None,
                    },
                ),
            ));
        }
        ies.push(entry(
            ngap_gen::ID_UL_NGU_UP_TNL_INFORMATION,
            Ie::Id_UL_NGU_UP_TNLInformation(tunnel(&t.ul)),
        ));
        if t.data_forwarding_not_possible {
            ies.push(entry(
                ngap_gen::ID_DATA_FORWARDING_NOT_POSSIBLE,
                Ie::Id_DataForwardingNotPossible(ngap_gen::DataForwardingNotPossible(
                    ngap_gen::DataForwardingNotPossible::DATA_FORWARDING_NOT_POSSIBLE,
                )),
            ));
        }
        ies.push(entry(
            ngap_gen::ID_PDU_SESSION_TYPE,
            Ie::Id_PDUSessionType(ngap_gen::PDUSessionType(t.pdu_session_type)),
        ));
        if let Some(s) = &t.security {
            ies.push(entry(
                ngap_gen::ID_SECURITY_INDICATION,
                Ie::Id_SecurityIndication(security(s)),
            ));
        }
        if let Some(n) = t.network_instance {
            ies.push(entry(
                ngap_gen::ID_NETWORK_INSTANCE,
                Ie::Id_NetworkInstance(ngap_gen::NetworkInstance(n)),
            ));
        }
        ies.push(entry(
            ngap_gen::ID_QOS_FLOW_SETUP_REQUEST_LIST,
            Ie::Id_QosFlowSetupRequestList(ngap_gen::QosFlowSetupRequestList(flows)),
        ));
        ngap_gen::PDUSessionResourceSetupRequestTransfer {
            protocol_i_es: ngap_gen::PDUSessionResourceSetupRequestTransferProtocolIEs(ies),
        }
    }

    /// A non-GBR flow: `qfi`, non-dynamic `five_qi` (no optional member), ARP
    /// `arp` shall-not-trigger / not-pre-emptable.
    fn non_gbr_flow(qfi: u8, five_qi: u8, arp: u8) -> crate::amf_pdus::transfer::Flow {
        crate::amf_pdus::transfer::Flow {
            qfi,
            qos: crate::amf_pdus::transfer::Qos::NonDynamic {
                five_qi,
                priority: None,
                window: None,
                burst: None,
            },
            arp,
            may_trigger_pre_emption: false,
            pre_emptable: false,
            gbr: None,
            reflective: false,
            additional: false,
            e_rab_id: None,
        }
    }

    /// A tunnel of `bits` address bits taken from `octets`, the octets past
    /// them dropped and the unused low bits of the last one cleared -- the
    /// form the AMF reports an address in.
    fn ul_tunnel(octets: &[u8], bits: usize, teid: u32) -> crate::amf_pdus::transfer::Tunnel {
        let mut address = octets[..bits.div_ceil(8)].to_vec();
        if !bits.is_multiple_of(8) {
            let last = address.len() - 1;
            address[last] &= 0xff << (8 - bits % 8);
        }
        crate::amf_pdus::transfer::Tunnel {
            address,
            bits,
            teid,
        }
    }

    /// The Setup Request Transfer variant matrix: UL tunnels with IPv4, IPv6
    /// and IPv4v6 (160-bit) addresses and the 17/33/159-bit boundaries, every
    /// PDU Session Type, the optional AMBR / Data Forwarding Not Possible /
    /// Security Indication / Network Instance at their extremes, and QoS flow
    /// lists of 1, 2 and 64 flows -- non-GBR over every non-dynamic 5QI, GBR
    /// with and without its optional members, dynamic 5QI descriptors at their
    /// bounds, every ARP level and pre-emption combination, reflective QoS,
    /// additional-flow and E-RAB ID.
    fn request_transfer_variants() -> Vec<crate::amf_pdus::transfer::SetupRequestTransfer> {
        use crate::amf_pdus::transfer::{Flow, Gbr, Qos, Security, SetupRequestTransfer};
        let base = |flows: Vec<Flow>| SetupRequestTransfer {
            ambr: None,
            ul: ul_tunnel(&[10, 45, 0, 7], 32, 0x0001_0001),
            data_forwarding_not_possible: false,
            pdu_session_type: 0,
            security: None,
            network_instance: None,
            flows,
        };
        let mut v = Vec::new();
        let v6: Vec<u8> = (0..16).map(|i| 0x20 + i).collect();
        let dual: Vec<u8> = [10, 45, 0, 7]
            .into_iter()
            .chain(v6.iter().copied())
            .collect();
        let ones = [0xffu8; 20];
        for (octets, bits) in [
            (&[10, 45, 0, 7][..], 32),
            (&v6[..], 128),
            (&dual[..], 160),
            (&ones[..], 17),
            (&ones[..], 33),
            (&ones[..], 159),
        ] {
            for teid in [0, u32::MAX] {
                let mut t = base(vec![non_gbr_flow(1, 9, 8)]);
                t.ul = ul_tunnel(octets, bits, teid);
                v.push(t);
            }
        }
        // ipv4, ipv6, ipv4v6, ethernet, unstructured.
        for ty in 0..5u8 {
            let mut t = base(vec![non_gbr_flow(1, 9, 8)]);
            t.pdu_session_type = ty;
            v.push(t);
        }
        for ambr in [
            (0, 0),
            (1, 1),
            (1 << 32, 1_000_000_000),
            (4_000_000_000_000, 4_000_000_000_000),
        ] {
            let mut t = base(vec![non_gbr_flow(1, 9, 8)]);
            t.ambr = Some(ambr);
            v.push(t);
        }
        let mut t = base(vec![non_gbr_flow(1, 9, 8)]);
        t.data_forwarding_not_possible = true;
        v.push(t);
        // required, preferred, not-needed; no rate, bitrate64kbs,
        // maximum-UE-rate.
        for integrity in 0..3u8 {
            for confidentiality in 0..3u8 {
                for max_rate_ul in [None, Some(0), Some(1)] {
                    let mut t = base(vec![non_gbr_flow(1, 9, 8)]);
                    t.security = Some(Security {
                        integrity,
                        confidentiality,
                        max_rate_ul,
                    });
                    v.push(t);
                }
            }
        }
        for n in [1, 2, 255, 256] {
            let mut t = base(vec![non_gbr_flow(1, 9, 8)]);
            t.network_instance = Some(n);
            v.push(t);
        }
        // Every non-dynamic 5QI, and the optional members at their bounds.
        for five_qi in 0..=255u8 {
            v.push(base(vec![non_gbr_flow(five_qi % 64, five_qi, 1)]));
        }
        for (p, w, b) in [(1, 0, 0), (127, 4095, 4095), (64, 2000, 255)] {
            let mut f = non_gbr_flow(5, 9, 8);
            f.qos = Qos::NonDynamic {
                five_qi: 9,
                priority: Some(p),
                window: Some(w),
                burst: Some(b),
            };
            v.push(base(vec![f]));
        }
        // Every ARP level and pre-emption combination.
        for arp in 1..=15u8 {
            for may_trigger in [false, true] {
                for pre_emptable in [false, true] {
                    let mut f = non_gbr_flow(5, 9, arp);
                    f.may_trigger_pre_emption = may_trigger;
                    f.pre_emptable = pre_emptable;
                    v.push(base(vec![f]));
                }
            }
        }
        // GBR flows (5QI 1 conversational voice), optional members off and on,
        // loss rates at the root's bounds (#462).
        for (notification, loss_dl, loss_ul) in [
            (false, None, None),
            (true, Some(0), None),
            (true, None, Some(1000)),
            (true, Some(0), Some(1000)),
            (false, Some(1000), Some(0)),
            (true, Some(255), Some(256)),
        ] {
            for rate in [0u64, 64_000, 4_000_000_000_000] {
                let mut f = non_gbr_flow(1, 1, 2);
                f.gbr = Some(Gbr {
                    mfbr_dl: rate,
                    mfbr_ul: rate,
                    gfbr_dl: rate / 2,
                    gfbr_ul: rate / 2,
                    notification,
                    loss_dl,
                    loss_ul,
                });
                v.push(base(vec![f]));
            }
        }
        // Dynamic 5QI descriptors at their bounds; delay-critical is index 0,
        // non-delay-critical 1.
        for (
            priority,
            delay_budget,
            per_scalar,
            per_exponent,
            five_qi,
            delay_critical,
            window,
            burst,
        ) in [
            (1, 0, 0, 0, None, None, None, None),
            (127, 1023, 9, 9, Some(255), Some(0), Some(4095), Some(4095)),
            (20, 100, 1, 6, Some(0), Some(1), Some(0), Some(0)),
        ] {
            let mut f = non_gbr_flow(7, 9, 8);
            f.qos = Qos::Dynamic {
                priority,
                delay_budget,
                per_scalar,
                per_exponent,
                five_qi,
                delay_critical,
                window,
                burst,
            };
            v.push(base(vec![f]));
        }
        // Reflective QoS, additional flow information, E-RAB IDs.
        for (reflective, additional, erab) in [
            (true, false, None),
            (false, true, Some(0)),
            (true, true, Some(15)),
        ] {
            let mut f = non_gbr_flow(3, 9, 8);
            f.reflective = reflective;
            f.additional = additional;
            f.e_rab_id = erab;
            v.push(base(vec![f]));
        }
        // Lists of 2 and of maxnoofQosFlows = 64 flows.
        v.push(base(vec![non_gbr_flow(1, 9, 8), non_gbr_flow(2, 5, 1)]));
        v.push(base((0..64u8).map(|q| non_gbr_flow(q, 9, 8)).collect()));
        // Everything at once.
        let mut t = base(vec![non_gbr_flow(1, 9, 8), non_gbr_flow(2, 1, 2)]);
        t.ambr = Some((1_000_000_000, 500_000_000));
        t.ul = ul_tunnel(&dual, 160, 0xdead_beef);
        t.data_forwarding_not_possible = true;
        t.pdu_session_type = 2;
        t.security = Some(Security {
            integrity: 0,
            confidentiality: 1,
            max_rate_ul: Some(1),
        });
        t.network_instance = Some(17);
        v.push(t);
        v
    }

    /// The generated codec encodes every Setup Request Transfer of the
    /// variant matrix as the derivation does, and decodes the derived octets
    /// back to the same value. A list of 65 flows, one past maxnoofQosFlows,
    /// is refused.
    #[test]
    fn setup_request_transfer_generated_codec_is_the_derivation_over_the_variant_matrix() {
        use crate::amf_pdus::transfer::setup_request_transfer;
        let variants = request_transfer_variants();
        for t in &variants {
            let derived = setup_request_transfer(t);
            let generated = generated_request_transfer(t);
            let new = nextgcore_ngap_gen::encode_contained(&generated).expect("generated encode");
            assert_eq!(new, derived, "{t:?}");
            let back = nextgcore_ngap_gen::decode_contained::<
                ngap_gen::PDUSessionResourceSetupRequestTransfer,
            >(&derived)
            .expect("generated decode");
            assert_eq!(back, generated, "{t:?}");
        }
        assert_eq!(
            variants.len(),
            12 + 5 + 4 + 1 + 27 + 4 + 256 + 3 + 60 + 18 + 3 + 3 + 2 + 1
        );

        let mut too_many = variants[0].clone();
        too_many.flows = (0..65u8).map(|q| non_gbr_flow(q % 64, 9, 8)).collect();
        assert!(
            nextgcore_ngap_gen::encode_contained(&generated_request_transfer(&too_many)).is_err()
        );
    }

    /// A Setup Response Transfer of DL tunnel `bits` bits of `address`, TEID,
    /// and the associated `qfis`, nothing else.
    fn response_transfer(
        address: &[u8],
        bits: usize,
        teid: u32,
        qfis: &[u8],
    ) -> crate::amf_pdus::transfer::SetupResponseTransfer {
        crate::amf_pdus::transfer::plain_setup_response_transfer(
            ul_tunnel(address, bits, teid),
            qfis,
        )
    }

    /// The endpoint the AMF reports for a Setup Response Transfer: the DL
    /// tunnel's TEID, its address octets, its QFIs.
    fn endpoint_of(t: &crate::amf_pdus::transfer::SetupResponseTransfer) -> GnbN3Endpoint {
        GnbN3Endpoint {
            teid: t.dl.tunnel.teid,
            address: t.dl.tunnel.address.clone(),
            qfis: t.dl.flows.iter().map(|f| f.qfi).collect(),
        }
    }

    /// The (group, number) of a generated Cause.
    fn generated_cause_numbers(c: &ngap_gen::Cause) -> (u8, i64) {
        match c {
            ngap_gen::Cause::RadioNetwork(v) => (0, i64::from(v.0)),
            ngap_gen::Cause::Transport(v) => (1, i64::from(v.0)),
            ngap_gen::Cause::Nas(v) => (2, i64::from(v.0)),
            ngap_gen::Cause::Protocol(v) => (3, i64::from(v.0)),
            ngap_gen::Cause::Misc(v) => (4, i64::from(v.0)),
            other => panic!("not derived: {other:?}"),
        }
    }

    /// Every value of a Setup Response Transfer as the generated strict
    /// decode reads it, in the derivation's own terms, so the derived octets
    /// can be checked member for member: the transfer without its failed
    /// list, and the failed list as (QFI, cause group and number).
    #[allow(clippy::type_complexity)]
    fn generated_response_transfer(
        bytes: &[u8],
    ) -> (
        crate::amf_pdus::transfer::SetupResponseTransfer,
        Vec<(u8, (u8, i64))>,
    ) {
        use crate::amf_pdus::transfer::{AssociatedFlow, PerTnl, SetupResponseTransfer, Tunnel};
        let t = nextgcore_ngap_gen::decode_contained::<
            ngap_gen::PDUSessionResourceSetupResponseTransfer,
        >(bytes)
        .expect("strict decode");
        let per_tnl = |p: &ngap_gen::QosFlowPerTNLInformation| {
            let ngap_gen::UPTransportLayerInformation::GTPTunnel(g) =
                p.up_transport_layer_information.clone();
            PerTnl {
                tunnel: Tunnel {
                    address: transport_layer_address_octets(&g.transport_layer_address),
                    bits: g.transport_layer_address.0.len(),
                    teid: u32::from_be_bytes(g.gtp_teid.0.as_slice().try_into().expect("4")),
                },
                flows: p
                    .associated_qos_flow_list
                    .0
                    .iter()
                    .map(|f| AssociatedFlow {
                        qfi: f.qos_flow_identifier.0,
                        mapping: f.qos_flow_mapping_indication.as_ref().map(|m| m.0),
                    })
                    .collect(),
            }
        };
        let failed = t
            .qos_flow_failed_to_setup_list
            .iter()
            .flat_map(|l| l.0.iter())
            .map(|f| (f.qos_flow_identifier.0, generated_cause_numbers(&f.cause)))
            .collect();
        let read = SetupResponseTransfer {
            dl: per_tnl(&t.dl_qos_flow_per_tnl_information),
            additional: t
                .additional_dl_qos_flow_per_tnl_information
                .iter()
                .flat_map(|l| l.0.iter())
                .map(|i| per_tnl(&i.qos_flow_per_tnl_information))
                .collect(),
            security_result: t.security_result.as_ref().map(|s| {
                (
                    s.integrity_protection_result.0,
                    s.confidentiality_protection_result.0,
                )
            }),
            failed: Vec::new(),
        };
        (read, failed)
    }

    /// `t` read back: [`generated_response_transfer`] of its derived octets
    /// equals it, failed-list causes compared as numbers.
    fn assert_reads_back(t: &crate::amf_pdus::transfer::SetupResponseTransfer, bytes: &[u8]) {
        let (read, failed) = generated_response_transfer(bytes);
        let mut expected = t.clone();
        expected.failed.clear();
        assert_eq!(read, expected);
        assert_eq!(
            failed,
            t.failed
                .iter()
                .map(|(qfi, c)| (*qfi, crate::amf_pdus::transfer::cause_numbers(c)))
                .collect::<Vec<_>>(),
            "{t:?}"
        );
    }

    /// For every Setup Response Transfer shape -- IPv4/IPv6/IPv4v6 and
    /// odd-length addresses of more than 16 bits (shorter ones:
    /// `transport_layer_addresses_of_16_bits_or_fewer_are_read`), TEID
    /// extremes, 1, 2 and 64 associated flows with and without a mapping
    /// indication, a Security Result, a failed-flow list with causes -- the
    /// derived octets decode, strictly, to every value they were derived
    /// from, and the AMF reads the DL endpoint off them; garbage stays
    /// refused.
    #[test]
    fn n2_sm_setup_response_transfer_reads_the_derived_octets() {
        use crate::amf_pdus::transfer::{setup_response_transfer, AssociatedFlow};
        let v6: Vec<u8> = (0..16).map(|i| 0x20 + i).collect();
        let dual: Vec<u8> = [10, 45, 0, 3]
            .into_iter()
            .chain(v6.iter().copied())
            .collect();
        let ones = [0xffu8; 20];
        let mut corpus = Vec::new();
        for (octets, bits) in [
            (&[10, 45, 0, 3][..], 32),
            (&v6[..], 128),
            (&dual[..], 160),
            (&ones[..], 17),
            (&ones[..], 33),
            (&ones[..], 159),
        ] {
            for teid in [0, 0xdead_beef, u32::MAX] {
                corpus.push(response_transfer(octets, bits, teid, &[9]));
            }
        }
        corpus.push(response_transfer(&[10, 0, 0, 1], 32, 1, &[1, 2]));
        corpus.push(response_transfer(
            &[10, 0, 0, 1],
            32,
            1,
            &(0..64).collect::<Vec<u8>>(),
        ));
        // Mapping indication ul (0) and dl (1).
        for mapping in [0, 1] {
            let mut t = response_transfer(&[10, 0, 0, 1], 32, 1, &[]);
            t.dl.flows = vec![AssociatedFlow {
                qfi: 5,
                mapping: Some(mapping),
            }];
            corpus.push(t);
        }
        // Security Result (performed 0 / not-performed 1), and a failed list.
        for result in [(0, 1), (1, 0)] {
            let mut t = response_transfer(&[10, 0, 0, 1], 32, 1, &[9]);
            t.security_result = Some(result);
            t.failed = vec![(2, build_cause(0, 46)), (63, build_cause(1, 0))];
            corpus.push(t);
        }
        for t in &corpus {
            let bytes = setup_response_transfer(t);
            assert_reads_back(t, &bytes);
            assert_eq!(
                parse_n2_sm_setup_response_transfer(&bytes),
                Some(endpoint_of(t)),
                "{t:?}"
            );
        }
        assert_eq!(corpus.len(), 18 + 2 + 2 + 2);
        for garbage in [&[][..], &[0x09, 0x00, 0x00][..], &[0xff; 3][..]] {
            assert_eq!(parse_n2_sm_setup_response_transfer(garbage), None);
        }
    }

    /// A conformant Setup Response Transfer from a dual-connectivity gNB: the
    /// DL tunnel plus one Additional DL QoS Flow per TNL Information, which is a
    /// `QosFlowPerTNLInformationList` (§9.3.4.2), encoded by the generated codec
    /// -- as nextgsim's gNB encodes it.
    fn dual_connectivity_response_transfer() -> Vec<u8> {
        let per_tnl = |address: [u8; 4], teid: u32, qfi: u8| ngap_gen::QosFlowPerTNLInformation {
            up_transport_layer_information: generated_gtp_tunnel(&address, 32, teid),
            associated_qos_flow_list: ngap_gen::AssociatedQosFlowList(vec![
                ngap_gen::AssociatedQosFlowItem {
                    qos_flow_identifier: ngap_gen::QosFlowIdentifier(qfi),
                    qos_flow_mapping_indication: None,
                    ie_extensions: None,
                },
            ]),
            ie_extensions: None,
        };
        nextgcore_ngap_gen::encode_contained(&ngap_gen::PDUSessionResourceSetupResponseTransfer {
            dl_qos_flow_per_tnl_information: per_tnl([10, 45, 0, 3], 0xdead_beef, 9),
            additional_dl_qos_flow_per_tnl_information: Some(
                ngap_gen::QosFlowPerTNLInformationList(vec![
                    ngap_gen::QosFlowPerTNLInformationItem {
                        qos_flow_per_tnl_information: per_tnl([10, 45, 0, 4], 0x0000_0002, 9),
                        ie_extensions: None,
                    },
                ]),
            ),
            security_result: Some(ngap_gen::SecurityResult {
                integrity_protection_result: ngap_gen::IntegrityProtectionResult(
                    ngap_gen::IntegrityProtectionResult::PERFORMED,
                ),
                confidentiality_protection_result: ngap_gen::ConfidentialityProtectionResult(
                    ngap_gen::ConfidentialityProtectionResult::PERFORMED,
                ),
                ie_extensions: None,
            }),
            qos_flow_failed_to_setup_list: None,
            ie_extensions: None,
        })
        .expect("encode")
    }

    /// The Additional DL QoS Flow per TNL Information is a list
    /// (`QosFlowPerTNLInformationList`, count-1 in two bits, then per item
    /// its preamble): the generated encoder writes the derived octets, which
    /// decode to the additional tunnel and its flow, and the DL endpoint the
    /// AMF logs is the first tunnel's. Until #462 the hand-written decoder read
    /// a single element without the count or the preamble and misread the
    /// additional tunnel.
    #[test]
    fn a_dual_connectivity_setup_response_transfer_reads_its_additional_list() {
        use crate::amf_pdus::transfer::{
            setup_response_transfer, AssociatedFlow, PerTnl, SetupResponseTransfer, Tunnel,
        };
        let per_tnl = |address: [u8; 4], teid: u32| PerTnl {
            tunnel: Tunnel {
                address: address.to_vec(),
                bits: 32,
                teid,
            },
            flows: vec![AssociatedFlow {
                qfi: 9,
                mapping: None,
            }],
        };
        let derived = SetupResponseTransfer {
            dl: per_tnl([10, 45, 0, 3], 0xdead_beef),
            additional: vec![per_tnl([10, 45, 0, 4], 2)],
            security_result: Some((0, 0)),
            failed: Vec::new(),
        };
        let bytes = dual_connectivity_response_transfer();
        assert_eq!(
            bytes,
            setup_response_transfer(&derived),
            "the derived octets"
        );
        assert_reads_back(&derived, &bytes);
        let endpoint = Some(GnbN3Endpoint {
            teid: 0xdead_beef,
            address: vec![10, 45, 0, 3],
            qfis: vec![9],
        });
        assert_eq!(parse_n2_sm_setup_response_transfer(&bytes), endpoint);

        let generated = nextgcore_ngap_gen::decode_contained::<
            ngap_gen::PDUSessionResourceSetupResponseTransfer,
        >(&bytes)
        .expect("decode");
        let additional = generated
            .additional_dl_qos_flow_per_tnl_information
            .expect("additional")
            .0;
        assert_eq!(additional.len(), 1);
        let ngap_gen::UPTransportLayerInformation::GTPTunnel(ref tunnel) = additional[0]
            .qos_flow_per_tnl_information
            .up_transport_layer_information
        else {
            panic!("GTP tunnel");
        };
        assert_eq!(
            transport_layer_address_octets(&tunnel.transport_layer_address),
            vec![10, 45, 0, 4]
        );
        assert_eq!(tunnel.gtp_teid.0, vec![0, 0, 0, 2]);
    }

    /// X.691 §16.11 octet-aligns a variable-size BIT STRING whatever its
    /// length. The fork used to align only strings longer than 16 bits, so a
    /// Transport Layer Address of 16 bits or fewer encoded differently and was
    /// misread; since nextgsim #226 (PR #227) the generated codec writes the
    /// derived octets and the AMF reads the endpoint off them. From 17 bits up
    /// the variant matrix above covers it.
    #[test]
    fn transport_layer_addresses_of_16_bits_or_fewer_are_read() {
        use crate::amf_pdus::transfer::{setup_request_transfer, setup_response_transfer};
        for bits in [1usize, 8, 15, 16] {
            let mut t = request_transfer_variants()[0].clone();
            t.ul = ul_tunnel(&[0xff; 20], bits, 0);
            let new = nextgcore_ngap_gen::encode_contained(&generated_request_transfer(&t))
                .expect("generated encode");
            assert_eq!(new, setup_request_transfer(&t), "{bits} bits");
            let response = response_transfer(&[0xff; 20], bits, 0, &[9]);
            let bytes = setup_response_transfer(&response);
            assert_reads_back(&response, &bytes);
            assert_eq!(
                parse_n2_sm_setup_response_transfer(&bytes),
                Some(endpoint_of(&response)),
                "{bits} bits"
            );
        }
    }

    /// PacketLossRate is INTEGER (0..1000, ...) -- extensible, so its encoding
    /// starts with an extension bit. Until #462 the hand-written transfer codec
    /// encoded and decoded it as the non-extensible (0..1000); the bit shows
    /// when it lands on an octet boundary, as it does for the UL rate right
    /// after an aligned DL rate, where the conformant encoding is one octet
    /// longer. The generated codec writes the derived form and reads it back.
    #[test]
    fn packet_loss_rate_carries_its_extension_bit() {
        use crate::amf_pdus::transfer::{setup_request_transfer, Gbr};
        let mut f = non_gbr_flow(1, 1, 2);
        f.gbr = Some(Gbr {
            mfbr_dl: 64_000,
            mfbr_ul: 64_000,
            gfbr_dl: 32_000,
            gfbr_ul: 32_000,
            notification: true,
            loss_dl: Some(0),
            loss_ul: Some(1000),
        });
        let mut t = request_transfer_variants()[0].clone();
        t.flows = vec![f];
        let derived = setup_request_transfer(&t);
        let generated = generated_request_transfer(&t);
        let new = nextgcore_ngap_gen::encode_contained(&generated).expect("generated encode");
        assert_eq!(new, derived);
        // DL rate 0 then UL rate 1000 = 0x03e8: the UL rate's extension bit (0)
        // takes an octet of its own, then the value is aligned.
        assert_eq!(
            &new[new.len() - 6..],
            &[0x00, 0x00, 0x00, 0x00, 0x03, 0xe8][..]
        );
        let back = nextgcore_ngap_gen::decode_contained::<
            ngap_gen::PDUSessionResourceSetupRequestTransfer,
        >(&derived)
        .expect("generated decode");
        assert_eq!(back, generated);
    }

    /// Past 16,383 octets an APER length determinant is fragmented (X.691
    /// §11.9.3.8): 16K/32K/48K/64K pieces, then the remainder with its own
    /// determinant. The fork fragments since nextgsim #223 (#222), so the
    /// generated Setup Request is byte for byte the derived one on both sides
    /// of the boundary -- the transfer alone fragmenting (16,384+) and the
    /// outer initiating-message value fragmenting (16,353+, the transfer plus
    /// 31 octets with an SD) -- across one, two, three and four 16K fragments
    /// and a non-zero remainder past 64K. Each also decodes back, through the
    /// generated decoder, to the transfer it carried.
    #[test]
    fn a_setup_request_past_16k_octets_is_the_derived_fragmented_octets() {
        for n in [
            16_352, 16_353, 16_383, 16_384, 16_385, 20_000, 32_767, 32_768, 49_152, 65_535, 65_536,
            70_000,
        ] {
            let transfer: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
            let generated = build_pdu_session_resource_setup_request_asn1(
                42,
                1001,
                5,
                1,
                Some(1),
                None,
                &transfer,
                None,
            )
            .unwrap_or_else(|| panic!("generated refused a {n}-octet transfer"));
            let derived = crate::amf_pdus::transfer::pdu_session_resource_setup_request(
                42,
                1001,
                5,
                &crate::context::SNssai {
                    sst: 1,
                    sd: Some(1),
                },
                &transfer,
            );
            assert!(generated == derived, "{n}-octet transfer: bytes differ");
            if n > 16_352 {
                // The outer initiating-message length is itself fragmented:
                // byte 3 is its first octet, 0b11 + multiplier.
                assert!(generated[3] >= 0xC0, "{n}: outer length not fragmented");
            }
            let ngap_gen::NGAP_PDU::InitiatingMessage(ngap_gen::InitiatingMessage {
                value: ngap_gen::InitiatingMessageValue::Id_PDUSessionResourceSetup(request),
                ..
            }) = nextgcore_ngap_gen::decode(&generated).expect("generated decode")
            else {
                panic!("{n}: not a Setup Request");
            };
            let carried = request
                .protocol_i_es
                .0
                .into_iter()
                .find_map(|ie| match ie.value {
                    ngap_gen::PDUSessionResourceSetupRequestProtocolIEs_EntryValue::Id_PDUSessionResourceSetupListSUReq(
                        list,
                    ) => Some(list.0[0].pdu_session_resource_setup_request_transfer.0.clone()),
                    _ => None,
                })
                .expect("setup list");
            assert!(carried == transfer, "{n}: transfer not decoded back intact");
        }
    }

    /// The decode side of the same boundary: a Setup Response whose transfers
    /// pass 16,383 octets -- set-up and failed lists, a fragmented transfer
    /// and a fragmented outer length -- decodes through the generated decoder
    /// to the IDs and transfers it carries, and the generated encoder frames
    /// the same message as the derived octets. Before nextgsim #223 the fork
    /// read the next fragment header as content (#222), so a fragmented open
    /// type decoded without error to corrupted octets.
    #[test]
    fn a_setup_response_past_16k_octets_decodes_to_its_transfers() {
        for n in [
            16_383, 16_384, 16_385, 20_000, 32_768, 49_152, 65_536, 70_000,
        ] {
            let t: Vec<u8> = (0..n).map(|i| (i % 241) as u8).collect();
            let expected = Some((7, 9, vec![(3, t.clone())], vec![(6, t.clone())]));
            let derived = crate::amf_pdus::transfer::pdu_session_resource_setup_response(
                7,
                9,
                &[(3, t.clone())],
                &[(6, t.clone())],
            );
            assert!(
                generated_setup_response_view(&derived) == expected,
                "{n}: generated decode of the derived octets differs"
            );
            let generated_built = generated_setup_response(vec![
                ngap_gen::PDUSessionResourceSetupResponseProtocolIEs_EntryValue::Id_AMF_UE_NGAP_ID(
                    ngap_gen::AMF_UE_NGAP_ID(7),
                ),
                ngap_gen::PDUSessionResourceSetupResponseProtocolIEs_EntryValue::Id_RAN_UE_NGAP_ID(
                    ngap_gen::RAN_UE_NGAP_ID(9),
                ),
                generated_setup_list(&[(3, t.clone())]),
                generated_failed_list(&[(6, t.clone())]),
            ]);
            assert!(
                generated_built == derived,
                "{n}: the generated framing is not the derived one"
            );
        }
    }

    /// A transfer whose iE-Extensions carries an extension the schema does not
    /// know -- here the MBS Support Indicator (id 309) relabelled 9999 on the
    /// wire -- decodes to the same endpoint: the generated decode skips the
    /// unknown entry. So does one whose DL GTP tunnel carries an iE-Extensions entry:
    /// GTPTunnel's extension object set is empty, and since nextgsim #218 the
    /// codec skips the entry as an open type instead of reading it as zero bits
    /// and the associated QoS flow list after it from the wrong offset.
    #[test]
    fn setup_response_transfer_extensions_are_skipped() {
        let mut transfer = nextgcore_ngap_gen::decode_contained::<
            ngap_gen::PDUSessionResourceSetupResponseTransfer,
        >(&crate::amf_pdus::transfer::setup_response_transfer(
            &response_transfer(&[10, 45, 0, 3], 32, 7, &[9]),
        ))
        .expect("decode");
        transfer.ie_extensions = Some(ngap_gen::PDUSessionResourceSetupResponseTransferIE_Extensions(vec![
            ngap_gen::PDUSessionResourceSetupResponseTransferIE_Extensions_Entry {
                id: ngap_gen::ProtocolExtensionID(ngap_gen::ID_MBS_SUPPORT_INDICATOR),
                criticality: ngap_gen::Criticality(ngap_gen::Criticality::IGNORE),
                extension_value:
                    ngap_gen::PDUSessionResourceSetupResponseTransferIE_Extensions_EntryExtensionValue::Id_MBS_SupportIndicator(
                        ngap_gen::MBS_SupportIndicator(ngap_gen::MBS_SupportIndicator::TRUE),
                    ),
            },
        ]));
        let known = nextgcore_ngap_gen::encode_contained(&transfer).expect("encode");
        // The extension id is the only 309 (0x0135) on the wire: relabel it.
        let at = known
            .windows(2)
            .rposition(|w| w == [0x01, 0x35])
            .expect("id 309");
        let mut unknown = known.clone();
        unknown[at..at + 2].copy_from_slice(&9999u16.to_be_bytes());
        let endpoint = Some(GnbN3Endpoint {
            teid: 7,
            address: vec![10, 45, 0, 3],
            qfis: vec![9],
        });
        assert_eq!(parse_n2_sm_setup_response_transfer(&known), endpoint);
        assert_eq!(parse_n2_sm_setup_response_transfer(&unknown), endpoint);
        assert!(
            nextgcore_ngap_gen::decode_contained::<ngap_gen::PDUSessionResourceSetupResponseTransfer>(
                &unknown
            )
            .is_err(),
            "the default decode fails on the unknown id, so the skip is what decodes it"
        );

        // A DL GTP tunnel carrying an iE-Extensions entry, in its real wire
        // form. GTPTunnel's extension value type has no variants, so no typed
        // value can carry one: the transfer is written bit by bit, and the
        // writer is proven against the codec on the same transfer without the
        // extension, where the two must agree byte for byte.
        let tunnel_transfer = |extension: Option<&[u8]>| {
            let mut w = BitWriter::default();
            w.bits(0, 1); // PDUSessionResourceSetupResponseTransfer: extension bit
            w.bits(0, 4); // ...its four OPTIONALs absent
            w.bits(0, 2); // QosFlowPerTNLInformation: extension bit, iE-Extensions absent
            w.bits(0, 1); // UPTransportLayerInformation: gTPTunnel
            w.bits(0, 1); // GTPTunnel: extension bit
            w.bits(u64::from(extension.is_some()), 1); // ...iE-Extensions present
            w.bits(0, 1); // TransportLayerAddress: SIZE extension bit
            w.bits(31, 8); // ...length 32, as 32 - 1 over SIZE(1..160)
            w.align();
            w.octets(&[10, 45, 0, 3]);
            w.octets(&7u32.to_be_bytes()); // GTP-TEID, SIZE(4), already aligned
            if let Some(container) = extension {
                w.octets(container); // starts and ends octet-aligned
            }
            w.bits(0, 6); // AssociatedQosFlowList: count - 1 over SIZE(1..64)
            w.bits(0, 3); // AssociatedQosFlowItem: extension bit, two OPTIONALs absent
            w.bits(0, 1); // QosFlowIdentifier: extension bit
            w.bits(9, 6); // ...QFI 9
            w.align();
            w.into_bytes()
        };
        let mut no_extension = transfer.clone();
        no_extension.ie_extensions = None;
        assert_eq!(
            tunnel_transfer(None),
            nextgcore_ngap_gen::encode_contained(&no_extension).expect("encode"),
            "the bit writer agrees with the codec"
        );
        // A one-entry ProtocolExtensionContainer, as the codec encodes it for a
        // set it does know -- the wire form does not depend on the set -- with
        // the id relabelled to 9 and the given criticality.
        let container = |criticality: u8| {
            let mut bytes = nextgcore_ngap_gen::encode_contained(
                transfer.ie_extensions.as_ref().expect("the MBS extension"),
            )
            .expect("encode");
            assert_eq!(&bytes[..4], &[0x00, 0x00, 0x01, 0x35], "count - 1, id 309");
            bytes[2..4].copy_from_slice(&9u16.to_be_bytes());
            bytes[4] = criticality << 6;
            bytes
        };
        for criticality in [
            ngap_gen::Criticality::IGNORE,
            ngap_gen::Criticality::NOTIFY,
            ngap_gen::Criticality::REJECT,
        ] {
            let extended = tunnel_transfer(Some(&container(criticality)));
            assert_eq!(
                parse_n2_sm_setup_response_transfer(&extended),
                endpoint,
                "criticality {criticality}"
            );
            assert!(
                nextgcore_ngap_gen::decode_contained::<
                    ngap_gen::PDUSessionResourceSetupResponseTransfer,
                >(&extended)
                .is_err(),
                "the default decode refuses the unknown entry, so the skip is what decodes it"
            );
        }
        let plain = crate::amf_pdus::transfer::setup_response_transfer(&response_transfer(
            &[10, 45, 0, 3],
            32,
            7,
            &[9],
        ));
        assert_eq!(parse_n2_sm_setup_response_transfer(&plain), endpoint);
    }

    /// A choice extension where the schema defines none -- GNB-ID's and
    /// UPTransportLayerInformation's choice-Extensions, both with empty object
    /// sets -- is refused as it was before nextgsim #218, now by the decode
    /// itself: the alternative's value type has no variants, so the AMF's
    /// pattern on the other alternative is irrefutable and the refusal cannot
    /// come from it. Each wire form is written bit by bit, and the writer is
    /// proven on the same value with the ordinary alternative.
    #[test]
    fn an_undefined_choice_extension_is_refused_by_the_decode() {
        // ProtocolIE-SingleContainer: id 9 on 16 aligned bits, criticality
        // ignore and padding, open type length 1, 0x00.
        let single_container = [0x00, 0x09, 0x40, 0x01, 0x00];

        // GlobalRANNodeID of the baseline NG Setup Request.
        let global_ran_node_id = |choice_extension: bool| {
            let mut w = BitWriter::default();
            w.bits(0, 2); // GlobalRANNodeID: globalGNB-ID
            w.bits(0, 2); // GlobalGNB-ID: extension bit, iE-Extensions absent
            w.align();
            w.octets(&[0x99, 0xf9, 0x07]); // PLMNIdentity, SIZE(3)
            if choice_extension {
                w.bits(1, 1); // GNB-ID: choice-Extensions
                w.align();
                w.octets(&single_container);
            } else {
                w.bits(0, 1); // GNB-ID: gNB-ID
                w.bits(32 - 22, 4); // BIT STRING SIZE(22..32): length 32
                w.align();
                w.octets(&1u32.to_be_bytes()); // gNB ID 1
            }
            w.into_bytes()
        };
        let baseline = baseline_request();
        let plain = with_ie_value(
            &baseline,
            ngap_gen::ID_GLOBAL_RAN_NODE_ID,
            global_ran_node_id(false),
        );
        assert_eq!(plain, baseline, "the bit writer agrees with the encoder");
        let extended = with_ie_value(
            &baseline,
            ngap_gen::ID_GLOBAL_RAN_NODE_ID,
            global_ran_node_id(true),
        );
        assert!(
            matches!(
                decode_ng_setup_request_asn1(&extended),
                NgSetupRequestDecode::Undecodable
            ),
            "{:?}",
            decode_ng_setup_request_asn1(&extended)
        );

        // A Setup Response Transfer whose DL UPTransportLayerInformation is
        // a choice extension.
        let transfer = |choice_extension: bool| {
            let mut w = BitWriter::default();
            w.bits(0, 5); // transfer: extension bit, four OPTIONALs absent
            w.bits(0, 2); // QosFlowPerTNLInformation: extension bit, no iE-Extensions
            if choice_extension {
                w.bits(1, 1); // UPTransportLayerInformation: choice-Extensions
                w.align();
                w.octets(&single_container);
            } else {
                w.bits(0, 1); // UPTransportLayerInformation: gTPTunnel
                w.bits(0, 2); // GTPTunnel: extension bit, no iE-Extensions
                w.bits(0, 1); // TransportLayerAddress: SIZE extension bit
                w.bits(31, 8); // ...length 32
                w.align();
                w.octets(&[10, 45, 0, 3]);
                w.octets(&7u32.to_be_bytes());
            }
            w.bits(0, 6); // AssociatedQosFlowList: one item
            w.bits(0, 4); // item: extension bit, two OPTIONALs absent; QFI extension bit
            w.bits(9, 6); // QFI 9
            w.align();
            w.into_bytes()
        };
        assert_eq!(
            parse_n2_sm_setup_response_transfer(&transfer(false)),
            Some(GnbN3Endpoint {
                teid: 7,
                address: vec![10, 45, 0, 3],
                qfis: vec![9],
            })
        );
        assert_eq!(parse_n2_sm_setup_response_transfer(&transfer(true)), None);
    }

    /// An MSB-first bit writer for wire forms no typed value can produce.
    #[derive(Default)]
    struct BitWriter {
        bytes: Vec<u8>,
        used: u32,
    }

    impl BitWriter {
        fn bits(&mut self, value: u64, n: u32) {
            for i in (0..n).rev() {
                if self.used.is_multiple_of(8) {
                    self.bytes.push(0);
                }
                if (value >> i) & 1 == 1 {
                    *self.bytes.last_mut().expect("pushed") |= 0x80 >> (self.used % 8);
                }
                self.used += 1;
            }
        }

        fn align(&mut self) {
            self.used = self.used.div_ceil(8) * 8;
        }

        fn octets(&mut self, octets: &[u8]) {
            assert_eq!(self.used % 8, 0, "octets() needs an aligned writer");
            self.bytes.extend_from_slice(octets);
            self.used += 8 * octets.len() as u32;
        }

        fn into_bytes(self) -> Vec<u8> {
            self.bytes
        }
    }

    // ====================================================================
    // #417 stage 7: Initial Context Setup on the generated codec
    // ====================================================================

    /// `InitialContextSetupRequestIEs` object-set order (`ngap-17.9.asn`) of the
    /// IEs the AMF sends without a session: AMF/RAN UE NGAP ID, GUAMI, Allowed NSSAI, UE
    /// Security Capabilities, Security Key, NAS-PDU.
    const ICS_REQUEST_ORDER: [u16; 7] = [10, 85, 28, 0, 119, 94, 38];

    /// `BitRate`'s upper bound, INTEGER (0..4000000000000, ...) (§9.3.1.4).
    const BIT_RATE_MAX: u64 = 4_000_000_000_000;

    /// The IE ids and criticalities (0 reject, 1 ignore, 2 notify) of an
    /// Initial Context Setup Request, read by the generated strict decode.
    fn raw_ies(bytes: &[u8]) -> Vec<(u16, u8)> {
        let ngap_gen::NGAP_PDU::InitiatingMessage(ngap_gen::InitiatingMessage {
            value: ngap_gen::InitiatingMessageValue::Id_InitialContextSetup(req),
            ..
        }) = nextgcore_ngap_gen::decode(bytes).expect("decode")
        else {
            panic!("Initial Context Setup Request");
        };
        req.protocol_i_es
            .0
            .iter()
            .map(|field| (field.id.0, field.criticality.0))
            .collect()
    }

    /// One Initial Context Setup Request the AMF can be asked to build.
    struct IcsCase {
        ctx: AmfContext,
        amf_ue_ngap_id: u64,
        ran_ue_ngap_id: u32,
        allowed: Vec<crate::context::SNssai>,
        caps: crate::context::UeSecurityCapability,
        key: [u8; 32],
        nas: Option<Vec<u8>>,
    }

    impl IcsCase {
        fn build(
            &self,
            f: fn(
                &AmfContext,
                u64,
                u32,
                &[crate::context::SNssai],
                &crate::context::UeSecurityCapability,
                &[u8; 32],
                Option<&[u8]>,
            ) -> Option<Vec<u8>>,
        ) -> Option<Vec<u8>> {
            f(
                &self.ctx,
                self.amf_ue_ngap_id,
                self.ran_ue_ngap_id,
                &self.allowed,
                &self.caps,
                &self.key,
                self.nas.as_deref(),
            )
        }

        /// The case without its key, for a failure message: the Security Key
        /// never goes into test output.
        fn describe(&self) -> String {
            format!(
                "amf={} ran={} guami={:?} nssai={:?} caps=({:02x},{:02x},{:02x},{:02x}) nas_len={:?}",
                self.amf_ue_ngap_id,
                self.ran_ue_ngap_id,
                self.ctx.served_guami.first().map(|g| (g.amf_id.region, g.amf_id.set, g.amf_id.pointer)),
                self.allowed,
                self.caps.ea,
                self.caps.ia,
                self.caps.eea,
                self.caps.eia,
                self.nas.as_ref().map(Vec::len)
            )
        }
    }

    fn ics_baseline() -> IcsCase {
        IcsCase {
            ctx: create_test_context(),
            amf_ue_ngap_id: 1,
            ran_ue_ngap_id: 2,
            allowed: vec![crate::context::SNssai {
                sst: 1,
                sd: Some(0x010203),
            }],
            caps: crate::context::UeSecurityCapability {
                ea: 0xF0,
                ia: 0xF0,
                eea: 0xF0,
                eia: 0x70,
            },
            key: core::array::from_fn(|i| i as u8),
            nas: Some(vec![
                0x7E, 0x02, 0x11, 0x22, 0x33, 0x44, 0x01, 0x7E, 0x00, 0x42,
            ]),
        }
    }

    /// Every field variant the AMF can produce, one dimension at a time from
    /// the baseline, each with and without the NAS-PDU.
    fn ics_cases() -> Vec<IcsCase> {
        let mut cases = Vec::new();
        let mut push = |mutate: &dyn Fn(&mut IcsCase)| {
            for nas in [true, false] {
                let mut case = ics_baseline();
                mutate(&mut case);
                if !nas {
                    case.nas = None;
                }
                cases.push(case);
            }
        };
        push(&|_| {});
        // Every served-GUAMI bit-width edge, 2- and 3-digit MNCs.
        for guami in rich_context().served_guami {
            push(&|c| {
                c.ctx.served_guami = vec![guami.clone()];
            });
        }
        for &amf in &AMF_IDS {
            for &ran in &RAN_IDS {
                push(&|c| {
                    c.amf_ue_ngap_id = amf;
                    c.ran_ue_ngap_id = ran;
                });
            }
        }
        // Allowed NSSAI of every length SIZE(1..8) allows, and either side of it.
        for len in 0..=9usize {
            push(&|c| {
                c.allowed = (0..len)
                    .map(|i| crate::context::SNssai {
                        sst: i as u8,
                        sd: (i % 2 == 1).then_some(0xFFFFFF - i as u32),
                    })
                    .collect();
            });
        }
        // Every value of each algorithm octet, the others fixed; and the
        // emergency null-only set (#361).
        for octet in 0..=255u8 {
            push(&|c| c.caps.ea = octet);
            push(&|c| c.caps.ia = octet);
            push(&|c| c.caps.eea = octet);
            push(&|c| c.caps.eia = octet);
        }
        push(&|c| {
            c.caps = crate::context::UeSecurityCapability {
                ea: 0x80,
                ia: 0x80,
                eea: 0x80,
                eia: 0x80,
            };
        });
        for key in [[0u8; 32], [0xFF; 32], [0x80; 32], [0x01; 32]] {
            push(&|c| c.key = key);
        }
        // NAS-PDU lengths at every APER length-determinant form.
        for len in [0usize, 1, 127, 128, 255, 256, 16_383, 16_384] {
            push(&|c| c.nas = Some((0..len).map(|i| i as u8).collect()));
        }
        cases
    }

    /// The production Initial Context Setup Request is the derived one
    /// (`amf_pdus::transfer::initial_context_setup_request`: object-set IE
    /// order, NAS-PDU criticality ignore, §9.2.2.1) across every field variant
    /// the AMF can produce -- NAS-PDUs past 16K fragmenting the message value
    /// included -- and is refused exactly where the derivation has no
    /// encoding.
    #[test]
    fn initial_context_setup_request_is_the_derivation() {
        let (mut compared, mut refused, mut fragmented) = (0, 0, 0);
        for case in ics_cases() {
            let generated = case.build(build_initial_context_setup_request_asn1);
            let derived = case.build(crate::amf_pdus::transfer::initial_context_setup_request);
            match (generated, derived) {
                (Some(generated), Some(derived)) => {
                    assert!(
                        generated == derived,
                        "differs from the derivation: {}",
                        case.describe()
                    );
                    // A NAS-PDU of ~16 KB fragments the outer initiatingMessage
                    // length (X.691 §11.9.3.8; byte 3 is its first octet).
                    if generated[3] >= 0xC0 {
                        fragmented += 1;
                    }
                    compared += 1;
                }
                (None, None) => refused += 1,
                (generated, derived) => panic!(
                    "generated {} but the derivation {}: {}",
                    if generated.is_some() {
                        "encoded"
                    } else {
                        "refused"
                    },
                    if derived.is_some() {
                        "encoded"
                    } else {
                        "refused"
                    },
                    case.describe()
                ),
            }
        }
        assert!(
            compared > 2000 && refused > 0 && fragmented > 0,
            "{compared}/{refused}/{fragmented}"
        );
    }

    /// The production shape with a NAS-PDU, read back by the generated decode: the IE
    /// order and criticalities are the object set's.
    #[test]
    fn initial_context_setup_request_ie_order_and_criticality_are_the_object_sets() {
        let (reject, ignore) = (ngap_gen::Criticality::REJECT, ngap_gen::Criticality::IGNORE);
        let generated = ics_baseline()
            .build(build_initial_context_setup_request_asn1)
            .expect("build");
        assert_eq!(
            raw_ies(&generated),
            vec![
                (10, reject),
                (85, reject),
                (28, reject),
                (0, reject),
                (119, reject),
                (94, reject),
                (38, ignore),
            ]
        );
        assert_eq!(
            raw_ies(&generated)
                .iter()
                .map(|(id, _)| *id)
                .collect::<Vec<_>>(),
            ICS_REQUEST_ORDER
        );
    }

    /// The production shape worked out octet by octet, so the derivation is
    /// pinned apart from the code that writes it. The key is the synthetic
    /// 0x00..0x1f, not a derived one.
    /// - `00` initiatingMessage, `0e` procedure 14, `00` reject, `63` length
    ///   99; `00` extension, `00 07` seven IEs;
    /// - `00 0a 00 02 00 01`: AMF-UE-NGAP-ID 1 (n-1 = 0 in three bits, pad,
    ///   one octet); `00 55 00 02 00 02`: RAN-UE-NGAP-ID 2;
    /// - `00 1c 00 07 00 99 f9 07 02 00 40`: GUAMI, extension and
    ///   iE-Extensions `00` + pad, PLMN 999/70, then region 2 `00000010`, set 1
    ///   `0000000001`, pointer 0 `000000` -> `02 00 40`;
    /// - `00 00 00 05 02 01 01 02 03`: Allowed NSSAI, count-1 `000`, item
    ///   `00`, S-NSSAI extension `0`, SD present `1`, `0` -> `0000 0010`; SST
    ///   1 unaligned `01`; SD `01 02 03` aligned;
    /// - `00 77 00 09 1c 00 0e 00 07 00 03 80 00`: UE Security Capabilities,
    ///   `00` then four times size extension `0` + `1110 0000 0000 0000`
    ///   (0xF0 and 0x70 alike: the null-algorithm bit dropped);
    /// - `00 5e 00 20` + the 32 key octets, aligned, no length;
    /// - `00 26 40 0b 0a` + the ten NAS octets: NAS-PDU ignore, the open type
    ///   (11) holding the OCTET STRING length (10) and the octets.
    #[test]
    fn initial_context_setup_request_golden_bytes() {
        let generated = ics_baseline()
            .build(build_initial_context_setup_request_asn1)
            .expect("build");
        let hex: String = generated.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, GOLDEN_ICS_REQUEST);
        let derived = ics_baseline()
            .build(crate::amf_pdus::transfer::initial_context_setup_request)
            .expect("derive");
        assert_eq!(derived, generated);
        // InitiatingMessage (CHOICE 0), procedure 14, criticality reject.
        assert_eq!(&generated[..3], &[0x00, 0x0e, 0x00]);
    }

    const GOLDEN_ICS_REQUEST: &str = "000e0063000007000a00020001005500020002001c00070099f907020040000000050201010203007700091c000e000700038000005e0020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f0026400b0a7e0211223344017e0042";

    /// The Security Key IE carries the KgNB as its 256 bits, verbatim, and the
    /// UE Security Capabilities drop the NAS null-algorithm bit (§9.3.1.86).
    #[test]
    fn initial_context_setup_request_carries_the_key_and_capabilities() {
        let case = ics_baseline();
        let bytes = case
            .build(build_initial_context_setup_request_asn1)
            .expect("build");
        let pdu = nextgcore_ngap_gen::decode(&bytes).expect("decode");
        let ngap_gen::NGAP_PDU::InitiatingMessage(ngap_gen::InitiatingMessage {
            value: ngap_gen::InitiatingMessageValue::Id_InitialContextSetup(req),
            ..
        }) = pdu
        else {
            panic!("Initial Context Setup Request");
        };
        use ngap_gen::InitialContextSetupRequestProtocolIEs_EntryValue as Ie;
        let mut seen_key = false;
        for entry in req.protocol_i_es.0 {
            match entry.value {
                Ie::Id_SecurityKey(key) => {
                    assert!(key.0.len() == 256 && key.0.as_raw_slice() == case.key);
                    seen_key = true;
                }
                Ie::Id_UESecurityCapabilities(caps) => {
                    // NAS 0xF0 = xEA0..xEA3 -> NGAP 128-NEA1..3 = 0xE000.
                    assert_eq!(caps.n_rencryption_algorithms.0.as_raw_slice(), [0xE0, 0x00]);
                    assert_eq!(
                        caps.eutr_aintegrity_protection_algorithms.0.as_raw_slice(),
                        [0xE0, 0x00]
                    );
                }
                _ => {}
            }
        }
        assert!(seen_key);
    }

    /// An ICS Response or Failure with one more IE: `id`, `criticality` (0
    /// reject, 1 ignore, 2 notify), a one-octet value `00` -- spliced along
    /// the PDU's framing (`amf_pdus::transfer::split`/`join`), so any id
    /// works, one the schema does not know included.
    pub(crate) fn ics_outcome_with_raw_ie(bytes: &[u8], id: u16, criticality: u8) -> Vec<u8> {
        use crate::amf_pdus::transfer::{join, split};
        let mut pdu = split(bytes);
        assert_eq!(pdu.1, 14, "an Initial Context Setup outcome");
        pdu.3.push((id, criticality, vec![0x00]));
        join(&pdu)
    }

    /// `bytes` with every IE `id` removed, along the PDU's framing.
    pub(crate) fn ics_outcome_without_ie(bytes: &[u8], id: u16) -> Vec<u8> {
        use crate::amf_pdus::transfer::{join, split};
        let mut pdu = split(bytes);
        assert_eq!(pdu.1, 14, "an Initial Context Setup outcome");
        pdu.3.retain(|(i, _, _)| *i != id);
        join(&pdu)
    }

    /// INITIAL CONTEXT SETUP RESPONSE, derived: [`crate::gnb_pdus`].
    pub(crate) fn ics_response_pdu(amf_ue_ngap_id: u64, ran_ue_ngap_id: u32) -> Vec<u8> {
        crate::gnb_pdus::initial_context_setup_response(
            &crate::ngap_types::InitialContextSetupResponse {
                amf_ue_ngap_id,
                ran_ue_ngap_id,
            },
        )
    }

    /// INITIAL CONTEXT SETUP FAILURE (§9.2.2.3) with no session list, any
    /// Cause: unsuccessfulOutcome, id-InitialContextSetup 14, reject; ids 10,
    /// 85 and id 15 Cause, all ignore -- as `gnb_pdus` derives it, with the
    /// Cause through `amf_pdus::transfer::cause`, which covers every value.
    pub(crate) fn ics_failure_pdu(
        amf_ue_ngap_id: u64,
        ran_ue_ngap_id: u32,
        cause: Cause,
    ) -> Vec<u8> {
        crate::aper_golden::pdu(
            2,
            14,
            0,
            &[
                (10, 1, crate::aper_golden::amf_ue_ngap_id(amf_ue_ngap_id)),
                (85, 1, crate::aper_golden::ran_ue_ngap_id(ran_ue_ngap_id)),
                (15, 1, crate::amf_pdus::transfer::cause_value(&cause)),
            ],
        )
    }

    /// Every derived ICS Response decodes to its IDs, at every ID length.
    #[test]
    fn initial_context_setup_response_decodes_the_derived_octets() {
        let mut compared = 0;
        for &amf in &AMF_IDS[..AMF_IDS.len() - 1] {
            for &ran in &RAN_IDS {
                let pdu = ics_response_pdu(amf, ran);
                assert_eq!(
                    decode_initial_context_setup_response_asn1(&pdu),
                    InitialContextSetupOutcomeDecode::Decoded {
                        amf_ue_ngap_id: Some(amf),
                        ran_ue_ngap_id: Some(ran),
                        cause: None,
                        error_indication: None,
                        setup_sessions: Vec::new(),
                        failed_sessions: Vec::new(),
                    }
                );
                compared += 1;
            }
        }
        assert_eq!(compared, 88);
    }

    /// Every derived ICS Failure decodes to its IDs, and to the Cause it
    /// carries as (group, the value's position in the schema's list), for
    /// every cause group and value the AMF's `build_cause` can produce.
    #[test]
    fn initial_context_setup_failure_decodes_the_derived_octets() {
        let mut compared = 0;
        for group in 0..=4u8 {
            for value in 0..=50i64 {
                let cause = build_cause(group, value);
                for (amf, ran) in [
                    (0, 0),
                    (1, 1),
                    (MAX_AMF_UE_NGAP_ID, u32::MAX),
                    (65_536, 256),
                ] {
                    let pdu = ics_failure_pdu(amf, ran, cause);
                    let expected_cause = crate::amf_pdus::transfer::cause_numbers(&cause);
                    assert_eq!(
                        decode_initial_context_setup_failure_asn1(&pdu),
                        InitialContextSetupOutcomeDecode::Decoded {
                            amf_ue_ngap_id: Some(amf),
                            ran_ue_ngap_id: Some(ran),
                            cause: Some(expected_cause),
                            error_indication: None,
                            setup_sessions: Vec::new(),
                            failed_sessions: Vec::new(),
                        },
                        "group {group} value {value}"
                    );
                    compared += 1;
                }
            }
        }
        assert_eq!(compared, 5 * 51 * 4);
    }

    /// TS 38.413 §10.3.4.2 for the two RESPONSE messages: a not-comprehended IE
    /// marked ignore is dropped; notify is reported in an Error Indication
    /// naming procedure 14 and the triggering message; reject terminates the
    /// procedure, handled locally.
    #[test]
    fn initial_context_setup_outcomes_apply_criticality_to_unknown_ies() {
        let diag = |criticality| IeDiagnostic {
            ie_id: 9999,
            criticality,
            type_of_error: ngap_gen::TypeOfError::NOT_UNDERSTOOD,
        };
        let cases: [(
            Vec<u8>,
            fn(&[u8]) -> InitialContextSetupOutcomeDecode,
            u8,
            Option<(u8, i64)>,
        ); 2] = [
            (
                ics_response_pdu(7, 9),
                decode_initial_context_setup_response_asn1,
                ngap_gen::TriggeringMessage::SUCCESSFUL_OUTCOME,
                None,
            ),
            (
                ics_failure_pdu(7, 9, Cause::RadioNetwork(CauseRadioNetwork::Unspecified)),
                decode_initial_context_setup_failure_asn1,
                ngap_gen::TriggeringMessage::UNSUCCESSFUL_OUTCOME,
                Some((crate::ngap_handler::cause_group::RADIO_NETWORK, 0)),
            ),
        ];
        for (pdu, decode, triggering_message, cause) in cases {
            let decoded = |criticality| decode(&ics_outcome_with_raw_ie(&pdu, 9999, criticality));
            assert_eq!(
                decoded(ngap_gen::Criticality::IGNORE),
                InitialContextSetupOutcomeDecode::Decoded {
                    amf_ue_ngap_id: Some(7),
                    ran_ue_ngap_id: Some(9),
                    cause,
                    error_indication: None,
                    setup_sessions: Vec::new(),
                    failed_sessions: Vec::new(),
                }
            );
            assert_eq!(
                decoded(ngap_gen::Criticality::NOTIFY),
                InitialContextSetupOutcomeDecode::Decoded {
                    amf_ue_ngap_id: Some(7),
                    ran_ue_ngap_id: Some(9),
                    cause,
                    error_indication: Some(CriticalityErrorIndication {
                        amf_ue_ngap_id: Some(7),
                        ran_ue_ngap_id: Some(9),
                        cause_protocol:
                            ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_IGNORE_AND_NOTIFY,
                        procedure: ReportedProcedure {
                            procedure_code: ngap_gen::ID_INITIAL_CONTEXT_SETUP,
                            triggering_message,
                            procedure_criticality: ngap_gen::Criticality::REJECT,
                        },
                        diagnostics: vec![diag(ngap_gen::Criticality::NOTIFY)],
                    }),
                    setup_sessions: Vec::new(),
                    failed_sessions: Vec::new(),
                }
            );
            assert_eq!(
                decoded(ngap_gen::Criticality::REJECT),
                InitialContextSetupOutcomeDecode::Failed(vec![diag(ngap_gen::Criticality::REJECT)])
            );
        }
    }

    /// Both IDs are criticality ignore (§10.3.5): a Response or Failure missing
    /// one still decodes, with that ID `None` (the hand-written parser refused
    /// the message).
    #[test]
    fn initial_context_setup_outcomes_missing_ids_still_decode() {
        let response = ics_response_pdu(7, 9);
        let failure = ics_failure_pdu(7, 9, Cause::Nas(CauseNas::NormalRelease));
        for (id, amf, ran) in [
            (ngap_gen::ID_RAN_UE_NGAP_ID, Some(7), None),
            (ngap_gen::ID_AMF_UE_NGAP_ID, None, Some(9)),
        ] {
            let r = ics_outcome_without_ie(&response, id);
            assert!(matches!(
                decode_initial_context_setup_response_asn1(&r),
                InitialContextSetupOutcomeDecode::Decoded { amf_ue_ngap_id, ran_ue_ngap_id, .. }
                    if amf_ue_ngap_id == amf && ran_ue_ngap_id == ran
            ));
            let f = ics_outcome_without_ie(&failure, id);
            assert!(matches!(
                decode_initial_context_setup_failure_asn1(&f),
                InitialContextSetupOutcomeDecode::Decoded { amf_ue_ngap_id, ran_ue_ngap_id, .. }
                    if amf_ue_ngap_id == amf && ran_ue_ngap_id == ran
            ));
        }
        // Not the expected message at all.
        assert_eq!(
            decode_initial_context_setup_response_asn1(&failure),
            InitialContextSetupOutcomeDecode::Undecodable
        );
        assert_eq!(
            decode_initial_context_setup_failure_asn1(&response),
            InitialContextSetupOutcomeDecode::Undecodable
        );
        assert_eq!(
            decode_initial_context_setup_response_asn1(&[0x20, 0x0e]),
            InitialContextSetupOutcomeDecode::Undecodable
        );
    }

    /// A UE AMBR past what §9.3.1.4 defines is clamped in the EPS→5GS
    /// HandoverRequest (the sum of EPS APN-AMBRs can pass it), never emitted as
    /// a BitRate extension value: the bytes equal those for exactly the bound.
    #[test]
    fn the_eps_to_5gs_handover_request_clamps_the_ue_ambr_to_the_bit_rate_bound() {
        let ctx = create_test_context();
        let request = |ambr| EpsToFivegsHandoverRequest {
            amf_ue_ngap_id: 7,
            ue_ambr_bps: ambr,
            ue_security_capability: crate::context::UeSecurityCapability {
                ea: 0xE0,
                ia: 0x60,
                eea: 0xF0,
                eia: 0x70,
            },
            next_hop: [0; 32],
            nas_container: vec![0; 8],
            sessions: vec![HandoverRequestSession {
                pdu_session_id: 5,
                s_nssai: SNssai { sst: 1, sd: None },
                transfer: vec![0x00, 0x00, 0x04, 0x00, 0x82, 0x00, 0x0A],
            }],
            allowed_nssai: vec![SNssai { sst: 1, sd: None }],
            source_to_target_container: vec![0x40],
            restrictions: None,
        };
        let at_bound =
            build_eps_to_5gs_handover_request_asn1(&ctx, &request((MAX_BIT_RATE, MAX_BIT_RATE)))
                .expect("encodes at the bound");
        let past =
            build_eps_to_5gs_handover_request_asn1(&ctx, &request((MAX_BIT_RATE + 1, u64::MAX)))
                .expect("clamped, so it still encodes");
        assert_eq!(past, at_bound);
    }

    /// #418: the EPS→5GS HandoverRequest, against TS 38.413 §9.2.3.4 and TS 33.501 §8.4.2
    /// step 4, checked against an INDEPENDENT half — octets derived by hand from the
    /// ASN.1 (#417 B3.3; this was the hand-written parser until that crate was
    /// deleted) — and by the generated decoder. An encoder checked only against its own decoder proves nothing
    /// about the wire (the S1AP lesson of #455).
    #[test]
    fn the_eps_to_5gs_handover_request_carries_ts33501_8_4_2_step_4() {
        let ctx = create_test_context();
        let request = EpsToFivegsHandoverRequest {
            amf_ue_ngap_id: 0x418,
            ue_ambr_bps: (100_000_000, 50_000_000),
            ue_security_capability: crate::context::UeSecurityCapability {
                ea: 0xE0,
                ia: 0x60,
                eea: 0xF0,
                eia: 0x70,
            },
            next_hop: [0x7A; 32],
            nas_container: vec![0x01, 0x02, 0x03, 0x04, 0x22, 0x2B, 0x00, 0x00],
            sessions: vec![HandoverRequestSession {
                pdu_session_id: 5,
                s_nssai: SNssai {
                    sst: 1,
                    sd: Some(1),
                },
                transfer: vec![0x00, 0x00, 0x04, 0x00, 0x82, 0x00, 0x0A],
            }],
            allowed_nssai: vec![SNssai {
                sst: 1,
                sd: Some(1),
            }],
            source_to_target_container: vec![0x40, 0x41, 0x42],
            restrictions: None,
        };
        let bytes = build_eps_to_5gs_handover_request_asn1(&ctx, &request).expect("encodes");
        // NGAP-PDU CHOICE initiatingMessage (index 0, extension bit 0), procedure code 13
        // (id-HandoverResourceAllocation), criticality reject (0).
        assert_eq!(&bytes[..3], &[0x00, 0x0D, 0x00]);

        // The independent half: the octets derived by hand from the ASN.1 and
        // X.691 (`amf_pdus::ue::eps_to_5gs_handover_request`), every IE in
        // object-set order including NSCI (id 41) and NASC (id 37), GUAMI
        // 999/70 region 2 set 1 pointer 0 from the context.
        assert_eq!(
            bytes,
            crate::amf_pdus::ue::eps_to_5gs_handover_request(
                &request,
                (100_000_000, 50_000_000),
                ([0x99, 0xf9, 0x07], 2, 1, 0),
            ),
            "type, cause, UE-AMBR, capabilities, NCC 0 and the NH, NSCI, NASC, the session \
             and its transfer, NSSAI, container, GUAMI"
        );
        // Read back through the generated decoder, value by value.
        let ngap_gen::NGAP_PDU::InitiatingMessage(init) =
            nextgcore_ngap_gen::decode(&bytes).expect("generated decode")
        else {
            panic!("initiating message expected");
        };
        let ngap_gen::InitiatingMessageValue::Id_HandoverResourceAllocation(req) = init.value
        else {
            panic!("HandoverRequest expected");
        };
        let ids: Vec<u16> = req.protocol_i_es.0.iter().map(|ie| ie.id.0).collect();
        assert_eq!(ids, [10, 29, 15, 110, 119, 93, 41, 37, 73, 0, 101, 28]);
        for ie in &req.protocol_i_es.0 {
            use ngap_gen::HandoverRequestProtocolIEs_EntryValue as Ie;
            match &ie.value {
                Ie::Id_AMF_UE_NGAP_ID(v) => assert_eq!(v.0, 0x418),
                Ie::Id_HandoverType(v) => assert_eq!(
                    v.0,
                    ngap_gen::HandoverType::EPS_TO_5GS,
                    "eps-to-5gs (§9.3.1.22)"
                ),
                Ie::Id_UEAggregateMaximumBitRate(v) => assert_eq!(
                    (
                        v.ue_aggregate_maximum_bit_rate_dl.0,
                        v.ue_aggregate_maximum_bit_rate_ul.0
                    ),
                    (100_000_000, 50_000_000)
                ),
                Ie::Id_SecurityContext(v) => {
                    assert_eq!(v.next_hop_chaining_count.0, 0, "§8.4.2 step 4: NCC = 0");
                    assert_eq!(v.next_hop_nh.0.as_raw_slice(), [0x7A; 32]);
                }
                Ie::Id_PDUSessionResourceSetupListHOReq(l) => {
                    assert_eq!(l.0.len(), 1);
                    assert_eq!(l.0[0].pdu_session_id.0, 5);
                    assert_eq!(l.0[0].s_nssai.sst.0, [1]);
                    assert_eq!(
                        l.0[0].s_nssai.sd.as_ref().map(|d| d.0.clone()),
                        Some(vec![0, 0, 1])
                    );
                    assert_eq!(
                        l.0[0].handover_request_transfer.0,
                        [0x00, 0x00, 0x04, 0x00, 0x82, 0x00, 0x0A]
                    );
                }
                Ie::Id_SourceToTarget_TransparentContainer(v) => {
                    assert_eq!(v.0, [0x40, 0x41, 0x42])
                }
                Ie::Id_GUAMI(v) => assert_eq!(v.plmn_identity.0, [0x99, 0xf9, 0x07]),
                _ => {}
            }
        }

        // The two IEs the hand-written types lack, through the generated decoder.
        let pdu = nextgcore_ngap_gen::decode(&bytes).expect("generated decode");
        let ngap_gen::NGAP_PDU::InitiatingMessage(init) = pdu else {
            panic!("initiating message expected");
        };
        let ngap_gen::InitiatingMessageValue::Id_HandoverResourceAllocation(req) = init.value
        else {
            panic!("HandoverRequest expected");
        };
        let mut nsci = false;
        let mut nasc = None;
        for ie in req.protocol_i_es.0 {
            match ie.value {
                ngap_gen::HandoverRequestProtocolIEs_EntryValue::Id_NewSecurityContextInd(v) => {
                    nsci = v.0 == ngap_gen::NewSecurityContextInd::TRUE;
                    assert_eq!(ie.criticality.0, ngap_gen::Criticality::REJECT);
                }
                ngap_gen::HandoverRequestProtocolIEs_EntryValue::Id_NASC(v) => {
                    assert_eq!(ie.criticality.0, ngap_gen::Criticality::REJECT);
                    nasc = Some(v.0);
                }
                _ => {}
            }
        }
        assert!(
            nsci,
            "§8.4.2 step 4: the New Security Context Indicator is sent"
        );
        assert_eq!(
            nasc,
            Some(vec![0x01, 0x02, 0x03, 0x04, 0x22, 0x2B, 0x00, 0x00]),
            "§8.4.2 step 4: the NAS Container goes to the gNB as NASC"
        );
    }

    // ------------------------------------------------------------------
    // #417: the NAS transport family on the generated codec.
    // ------------------------------------------------------------------

    use crate::ngap_types::{
        InitialUeMessage as HwInitialUe, RrcEstablishmentCause as HwCause, SNssai as HwSNssai,
        UplinkNasTransport as HwUplinkNas, UserLocationInformation as HwUli,
    };

    fn nas_uli(plmn: [u8; 3], nci: u64, tac: u32) -> HwUli {
        HwUli::Nr {
            nr_cgi_plmn: plmn,
            nr_cell_identity: nci,
            tai_plmn: plmn,
            tai_tac: [(tac >> 16) as u8, (tac >> 8) as u8, tac as u8],
            nid: None,
        }
    }

    fn rrc_cause(v: u8) -> HwCause {
        use HwCause::*;
        [
            Emergency,
            HighPriorityAccess,
            MtAccess,
            MoSignalling,
            MoData,
            MoVoiceCall,
            MoVideoCall,
            MoSms,
            MpsPriorityAccess,
            McsPriorityAccess,
            NotAvailable,
        ][usize::from(v)]
    }

    /// Initial UE Messages varied one field at a time around a baseline:
    /// every RAN UE NGAP ID length, NAS-PDU length forms, both MNC lengths,
    /// NR cell identity and TAC edges, every RRC Establishment Cause, UE
    /// Context Request on and off, Allowed NSSAI of 0, 1 and 3 slices with and
    /// without an SD.
    fn initial_ue_cases() -> Vec<HwInitialUe> {
        let base = HwInitialUe {
            ran_ue_ngap_id: 77,
            nas_pdu: vec![0x7e, 0x00, 0x41, 0x09, 0x00],
            user_location_info: nas_uli([0x00, 0xf1, 0x10], 0x0006_6666, 0x00040f),
            rrc_establishment_cause: HwCause::MoSignalling,
            ue_context_request: None,
            allowed_nssai: Vec::new(),
        };
        // The baseline first: the criticality tests edit `corpus[0]`.
        let mut variants = vec![base.clone()];
        for ran in [0u32, 1, 255, 256, 65_535, 65_536, 16_777_216, u32::MAX] {
            variants.push(HwInitialUe {
                ran_ue_ngap_id: ran,
                ..base.clone()
            });
        }
        for len in [1usize, 2, 127, 128, 255, 256, 1_000, 16_383] {
            variants.push(HwInitialUe {
                nas_pdu: vec![0x7e; len],
                ..base.clone()
            });
        }
        for plmn in [
            [0x00, 0xf1, 0x10],
            [0x13, 0x40, 0x01],
            [0x99, 0xf9, 0x07],
            [0xff, 0xff, 0xff],
        ] {
            variants.push(HwInitialUe {
                user_location_info: nas_uli(plmn, 1, 1),
                ..base.clone()
            });
        }
        for (nci, tac) in [
            (0u64, 0u32),
            (1, 1),
            ((1 << 36) - 1, 0xff_ffff),
            (0x8_0000_0001, 0x80_0001),
        ] {
            variants.push(HwInitialUe {
                user_location_info: nas_uli([0x00, 0xf1, 0x10], nci, tac),
                ..base.clone()
            });
        }
        for v in 0..=10 {
            variants.push(HwInitialUe {
                rrc_establishment_cause: rrc_cause(v),
                ..base.clone()
            });
        }
        variants.push(HwInitialUe {
            ue_context_request: Some(true),
            ..base.clone()
        });
        let slice = |sst: u8, sd: Option<[u8; 3]>| HwSNssai { sst, sd };
        for nssai in [
            vec![slice(1, None)],
            vec![
                slice(1, Some([0, 0, 1])),
                slice(2, None),
                slice(255, Some([0xff; 3])),
            ],
        ] {
            variants.push(HwInitialUe {
                allowed_nssai: nssai,
                ..base.clone()
            });
        }
        variants
    }

    /// The Initial UE Message `m` as a gNB sends it: hand-derived octets,
    /// `gnb_pdus::initial_ue_message`, or, with an Allowed NSSAI or a NAS-PDU
    /// whose IE passes 16K, `amf_pdus::ue::initial_ue_message_mo_signalling`.
    fn initial_ue_bytes(m: &HwInitialUe) -> Vec<u8> {
        if m.allowed_nssai.is_empty() && m.nas_pdu.len() < 16_000 {
            return crate::gnb_pdus::initial_ue_message(m);
        }
        assert!(matches!(m.rrc_establishment_cause, HwCause::MoSignalling));
        assert_eq!(m.ue_context_request, None);
        let slices: Vec<SNssai> = m
            .allowed_nssai
            .iter()
            .map(|s| SNssai {
                sst: s.sst,
                sd: s.sd.map(|d| u32::from_be_bytes([0, d[0], d[1], d[2]])),
            })
            .collect();
        crate::amf_pdus::ue::initial_ue_message_mo_signalling(
            m.ran_ue_ngap_id,
            &m.nas_pdu,
            &crate::gnb_pdus::user_location(&m.user_location_info),
            &slices,
        )
    }

    /// The derived Initial UE Messages, the baseline first: the criticality
    /// tests edit `corpus[0]`.
    pub(crate) fn initial_ue_corpus() -> Vec<Vec<u8>> {
        initial_ue_cases().iter().map(initial_ue_bytes).collect()
    }

    /// PLMNIdentity (§9.3.3.5) read by hand: the digits follow each other, low nibble
    /// first. A two-digit MNC has F before its first digit.
    fn bcd_plmn(o: [u8; 3]) -> PlmnId {
        let digits = [o[1] >> 4, o[2] & 0x0f, o[2] >> 4];
        let [mnc1, mnc2, mnc3] = match digits {
            [0x0f, first, second] => [first, second, 0x0f],
            three => three,
        };
        PlmnId {
            mcc1: o[0] & 0x0f,
            mcc2: o[0] >> 4,
            mcc3: o[1] & 0x0f,
            mnc1,
            mnc2,
            mnc3,
        }
    }

    /// RRC Establishment Cause as the decode carries it, its wire value: the
    /// root index (§9.3.1.111 order, emergency 0 .. mcs-PriorityAccess 9),
    /// then the extension additions numbered on, notAvailable 10.
    fn rrc_value(c: HwCause) -> u8 {
        use HwCause::*;
        match c {
            Emergency => 0,
            HighPriorityAccess => 1,
            MtAccess => 2,
            MoSignalling => 3,
            MoData => 4,
            MoVoiceCall => 5,
            MoVideoCall => 6,
            MoSms => 7,
            MpsPriorityAccess => 8,
            McsPriorityAccess => 9,
            NotAvailable => 10,
        }
    }

    /// Every derived Initial UE Message decodes, with no report, to the values
    /// it was derived from, field by field; every truncation is refused.
    #[test]
    fn initial_ue_message_decode_reads_the_derived_octets() {
        let cases = initial_ue_cases();
        assert_eq!(cases.len(), 1 + 8 + 8 + 4 + 4 + 11 + 1 + 2);
        for m in &cases {
            let data = initial_ue_bytes(m);
            let NasTransportDecode::Proceed {
                message,
                error_indication: None,
            } = decode_initial_ue_message_asn1(&data)
            else {
                panic!("a clean decode of {data:02x?}");
            };
            assert_eq!(message.ran_ue_ngap_id, m.ran_ue_ngap_id);
            assert_eq!(message.nas_pdu, m.nas_pdu);
            assert_eq!(message.user_location_info, m.user_location_info);
            assert!(!message.redcap_indication);
            assert_eq!(
                message.rrc_establishment_cause,
                rrc_value(m.rrc_establishment_cause)
            );
            assert_eq!(
                message.ue_context_request,
                m.ue_context_request == Some(true)
            );
        }
        // Every truncation of a valid message is refused.
        let base = &initial_ue_corpus()[0];
        for cut in 0..base.len() {
            let data = &base[..cut];
            assert!(
                matches!(
                    decode_initial_ue_message_asn1(data),
                    NasTransportDecode::Undecodable
                ),
                "{data:02x?}"
            );
        }
    }

    /// Uplink NAS Transports varied around a baseline: AMF and RAN UE NGAP ID
    /// lengths, NAS-PDU length forms, and location edges.
    fn uplink_nas_cases() -> Vec<HwUplinkNas> {
        let base = HwUplinkNas {
            amf_ue_ngap_id: 9,
            ran_ue_ngap_id: 77,
            nas_pdu: vec![0x7e, 0x02, 0x11, 0x22, 0x33, 0x44, 0x01, 0x7e, 0x00, 0x67],
            user_location_info: nas_uli([0x00, 0xf1, 0x10], 0x0006_6666, 0x00040f),
        };
        let mut variants = vec![base.clone()];
        for amf in [0u64, 1, 255, 256, 65_536, (1 << 32) + 7, (1 << 40) - 1] {
            variants.push(HwUplinkNas {
                amf_ue_ngap_id: amf,
                ..base.clone()
            });
        }
        for ran in [0u32, 256, 65_536, u32::MAX] {
            variants.push(HwUplinkNas {
                ran_ue_ngap_id: ran,
                ..base.clone()
            });
        }
        for len in [1usize, 127, 128, 16_383] {
            variants.push(HwUplinkNas {
                nas_pdu: vec![0x7e; len],
                ..base.clone()
            });
        }
        for (nci, tac) in [(0u64, 0u32), ((1 << 36) - 1, 0xff_ffff)] {
            variants.push(HwUplinkNas {
                user_location_info: nas_uli([0x13, 0x40, 0x01], nci, tac),
                ..base.clone()
            });
        }
        variants
    }

    /// The Uplink NAS Transport `m` as a gNB sends it: hand-derived octets,
    /// `gnb_pdus::uplink_nas_transport`, or, for a NAS-PDU whose IE passes
    /// 16K, `amf_pdus::ue::uplink_nas_transport`.
    fn uplink_nas_bytes(m: &HwUplinkNas) -> Vec<u8> {
        if m.nas_pdu.len() < 16_000 {
            return crate::gnb_pdus::uplink_nas_transport(m);
        }
        crate::amf_pdus::ue::uplink_nas_transport(
            m.amf_ue_ngap_id,
            m.ran_ue_ngap_id,
            &m.nas_pdu,
            &crate::gnb_pdus::user_location(&m.user_location_info),
        )
    }

    /// The derived Uplink NAS Transports, the baseline first.
    fn uplink_nas_corpus() -> Vec<Vec<u8>> {
        uplink_nas_cases().iter().map(uplink_nas_bytes).collect()
    }

    /// Every derived Uplink NAS Transport decodes, with no report, to the
    /// values it was derived from, its location field by field; every
    /// truncation is refused.
    #[test]
    fn uplink_nas_transport_decode_reads_the_derived_octets() {
        let cases = uplink_nas_cases();
        assert_eq!(cases.len(), 1 + 7 + 4 + 4 + 2);
        for m in &cases {
            let data = uplink_nas_bytes(m);
            let NasTransportDecode::Proceed {
                message,
                error_indication: None,
            } = decode_uplink_nas_transport_asn1(&data)
            else {
                panic!("a clean decode of {data:02x?}");
            };
            assert_eq!(message.amf_ue_ngap_id, m.amf_ue_ngap_id);
            assert_eq!(message.ran_ue_ngap_id, m.ran_ue_ngap_id);
            assert_eq!(message.nas_pdu, m.nas_pdu);
            assert_eq!(
                message.user_location_info.as_ref(),
                Some(&m.user_location_info)
            );
        }
        let base = &uplink_nas_corpus()[0];
        for cut in 0..base.len() {
            let data = &base[..cut];
            assert!(
                matches!(
                    decode_uplink_nas_transport_asn1(data),
                    NasTransportDecode::Undecodable
                ),
                "{data:02x?}"
            );
        }
    }

    /// The Downlink NAS Transport is the hand-derived octets
    /// (`amf_pdus::ue::downlink_nas_transport`): every AMF and RAN UE NGAP ID
    /// length, and NAS-PDU lengths across every length-determinant form, past
    /// 16K into fragmentation (X.691 §11.9.3.8). An AMF UE NGAP ID past 2^40-1
    /// has no encoding and is refused.
    #[test]
    fn downlink_nas_transport_is_the_derived_octets() {
        let derived = |amf: u64, ran: u32, nas: &[u8]| {
            (amf < 1 << 40).then(|| crate::amf_pdus::ue::downlink_nas_transport(amf, ran, nas))
        };
        let mut compared = 0;
        let nas = [0x7e, 0x00, 0x42];
        for amf in [
            0u64,
            1,
            255,
            256,
            65_535,
            65_536,
            (1 << 24),
            (1 << 32),
            (1 << 40) - 1,
            1 << 40,
        ] {
            for ran in [0u32, 1, 255, 256, 65_536, u32::MAX] {
                assert_eq!(
                    build_downlink_nas_transport_asn1(amf, ran, &nas),
                    derived(amf, ran, &nas),
                    "amf={amf} ran={ran}"
                );
                compared += 1;
            }
        }
        for len in [
            0usize, 1, 127, 128, 255, 256, 16_383, 16_384, 16_385, 32_768, 49_152, 65_536, 70_000,
        ] {
            let nas = vec![0xa5; len];
            let new = build_downlink_nas_transport_asn1(7, 9, &nas);
            assert!(new.is_some(), "len={len}");
            assert_eq!(new, derived(7, 9, &nas), "len={len}");
            compared += 1;
        }
        assert_eq!(compared, 10 * 6 + 13);
        assert_eq!(build_downlink_nas_transport_asn1(1 << 40, 1, &[0x7e]), None);
    }

    /// Pinned from X.691 by hand: initiatingMessage (00), procedure code 4,
    /// criticality ignore (40), value length 22; the SEQUENCE extension bit and
    /// IE count 3; AMF-UE-NGAP-ID 10 (reject) = 1 in a 3-bit length plus one
    /// octet; RAN-UE-NGAP-ID 85 (reject) = 2 in a 2-bit length plus one octet;
    /// NAS-PDU 38 (reject) = length 2, 7e 00.
    #[test]
    fn downlink_nas_transport_golden_bytes() {
        assert_eq!(
            build_downlink_nas_transport_asn1(1, 2, &[0x7e, 0x00]).expect("encode"),
            [
                0x00, 0x04, 0x40, 0x16, 0x00, 0x00, 0x03, 0x00, 0x0a, 0x00, 0x02, 0x00, 0x01, 0x00,
                0x55, 0x00, 0x02, 0x00, 0x02, 0x00, 0x26, 0x00, 0x03, 0x02, 0x7e, 0x00,
            ]
        );
    }

    /// The baseline Initial UE Message re-encoded with `edit` applied to its
    /// generated IE list.
    pub(crate) fn initial_ue_edited(
        edit: impl FnOnce(&mut Vec<ngap_gen::InitialUEMessageProtocolIEs_Entry>),
    ) -> Vec<u8> {
        let mut pdu = nextgcore_ngap_gen::decode(&initial_ue_corpus()[0]).expect("decode");
        let ngap_gen::NGAP_PDU::InitiatingMessage(ref mut msg) = pdu else {
            panic!("initiatingMessage");
        };
        let ngap_gen::InitiatingMessageValue::Id_InitialUEMessage(ref mut m) = msg.value else {
            panic!("InitialUEMessage");
        };
        edit(&mut m.protocol_i_es.0);
        nextgcore_ngap_gen::encode(&pdu).expect("encode")
    }

    /// The hand-written parser refused an Initial UE Message carrying a
    /// 5G-S-TMSI -- the IE a gNB includes for a UE resuming from CM-IDLE with
    /// its 5G-S-TMSI (TS 38.413 §9.2.5.1) -- because it did not comprehend the
    /// IE and its criticality is reject. The generated decode comprehends it.
    #[test]
    fn an_initial_ue_message_with_a_5g_s_tmsi_is_decoded() {
        use bitvec::prelude::*;
        let data = initial_ue_edited(|ies| {
            ies.push(ngap_gen::InitialUEMessageProtocolIEs_Entry {
                id: ngap_gen::ProtocolIE_ID(ngap_gen::ID_FIVE_G_S_TMSI),
                criticality: ngap_gen::Criticality(ngap_gen::Criticality::REJECT),
                value: ngap_gen::InitialUEMessageProtocolIEs_EntryValue::Id_FiveG_S_TMSI(
                    ngap_gen::FiveG_S_TMSI {
                        amf_set_id: ngap_gen::AMFSetID(bitvec![u8, Msb0; 0; 10]),
                        amf_pointer: ngap_gen::AMFPointer(bitvec![u8, Msb0; 0; 6]),
                        five_g_tmsi: ngap_gen::FiveG_TMSI(vec![0x12, 0x34, 0x56, 0x78]),
                        ie_extensions: None,
                    },
                ),
            })
        });
        let NasTransportDecode::Proceed {
            message,
            error_indication: None,
        } = decode_initial_ue_message_asn1(&data)
        else {
            panic!("a 5G-S-TMSI must not stop the Initial UE Message");
        };
        assert_eq!(message.ran_ue_ngap_id, 77);
        assert_eq!(message.nas_pdu, [0x7e, 0x00, 0x41, 0x09, 0x00]);
    }

    /// §10.3.4.2 and §10.3.5 for the Initial UE Message, a procedure with no
    /// response message: "ignore" is dropped; "notify" proceeds and reports
    /// procedure 15 in an Error Indication; "reject", or a missing NAS-PDU or
    /// User Location Information (both criticality reject), terminates it with
    /// one; a missing RRC Establishment Cause (criticality ignore) is ignored.
    #[test]
    fn initial_ue_message_criticality_handling() {
        let base = &initial_ue_corpus()[0];
        let report = |cause_protocol, diagnostics| CriticalityErrorIndication {
            amf_ue_ngap_id: None,
            ran_ue_ngap_id: Some(77),
            cause_protocol,
            procedure: ReportedProcedure {
                procedure_code: 15,
                triggering_message: ngap_gen::TriggeringMessage::INITIATING_MESSAGE,
                procedure_criticality: ngap_gen::Criticality::IGNORE,
            },
            diagnostics,
        };
        let not_understood = |criticality| {
            vec![IeDiagnostic {
                ie_id: 9999,
                criticality,
                type_of_error: ngap_gen::TypeOfError::NOT_UNDERSTOOD,
            }]
        };

        assert!(matches!(
            decode_initial_ue_message_asn1(&with_unknown_ie(base, 9999, 0x40)),
            NasTransportDecode::Proceed {
                error_indication: None,
                ..
            }
        ));
        let NasTransportDecode::Proceed {
            message,
            error_indication: Some(r),
        } = decode_initial_ue_message_asn1(&with_unknown_ie(base, 9999, 0x80))
        else {
            panic!("notify proceeds with a report");
        };
        assert_eq!(message.ran_ue_ngap_id, 77);
        assert_eq!(
            r,
            report(
                ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_IGNORE_AND_NOTIFY,
                not_understood(ngap_gen::Criticality::NOTIFY)
            )
        );
        let NasTransportDecode::Reject(r) =
            decode_initial_ue_message_asn1(&with_unknown_ie(base, 9999, 0x00))
        else {
            panic!("reject terminates the procedure");
        };
        assert_eq!(
            r,
            report(
                ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_REJECT,
                not_understood(ngap_gen::Criticality::REJECT)
            )
        );

        for missing in [ngap_gen::ID_NAS_PDU, ngap_gen::ID_USER_LOCATION_INFORMATION] {
            let data = initial_ue_edited(|ies| ies.retain(|e| e.id.0 != missing));
            let NasTransportDecode::Reject(r) = decode_initial_ue_message_asn1(&data) else {
                panic!("missing IE {missing} is rejected");
            };
            assert_eq!(
                r.diagnostics,
                [IeDiagnostic {
                    ie_id: missing,
                    criticality: ngap_gen::Criticality::REJECT,
                    type_of_error: ngap_gen::TypeOfError::MISSING,
                }]
            );
        }
        let data =
            initial_ue_edited(|ies| ies.retain(|e| e.id.0 != ngap_gen::ID_RRC_ESTABLISHMENT_CAUSE));
        let NasTransportDecode::Proceed {
            message,
            error_indication: None,
        } = decode_initial_ue_message_asn1(&data)
        else {
            panic!("a missing RRC Establishment Cause is ignored");
        };
        assert_eq!(
            message.rrc_establishment_cause,
            ngap_gen::RRCEstablishmentCause::MO_SIGNALLING
        );
    }

    /// RRC Establishment Cause is carried as its wire value, extension values
    /// included: mo-ExceptionData (11, Rel-15) is not folded into notAvailable
    /// as the hand-written parser folded it.
    #[test]
    fn an_extension_rrc_establishment_cause_is_kept() {
        let data = initial_ue_edited(|ies| {
            for e in ies.iter_mut() {
                if let ngap_gen::InitialUEMessageProtocolIEs_EntryValue::Id_RRCEstablishmentCause(
                    c,
                ) = &mut e.value
                {
                    c.0 = ngap_gen::RRCEstablishmentCause::MO_EXCEPTION_DATA;
                }
            }
        });
        let NasTransportDecode::Proceed { message, .. } = decode_initial_ue_message_asn1(&data)
        else {
            panic!("decodes");
        };
        assert_eq!(message.rrc_establishment_cause, 11);
    }

    /// nextgsim's gNB InitialUEMessage on the wire, without and with AllowedNSSAI
    /// (IE 0, criticality reject), produced by `nextgsim-ngap`'s own encoder with
    /// the deployed gNB's parameters (PLMN 999-70, TAC 1, NR cell identity 0x10,
    /// RAN UE NGAP ID 1, a 23-octet Registration Request stand-in). The 76-octet
    /// one is the live regression the hand-written parser had: no arm for IE 0,
    /// so its reject criticality failed the PDU and no UE could attach. The same
    /// captures are in `nextgcore-ngap-gen`'s tests (round trip only).
    const SIM_INITIAL_UE: &str = "000f404200000500550002000100260018177e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e0079000f4099f907000000010099f907000001005a4001180070400100";
    const SIM_INITIAL_UE_WITH_ALLOWED_NSSAI: &str = "000f404800000600550002000100260018177e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e0079000f4099f907000000010099f907000001005a4001180070400100000000020001";

    /// #417 R47 minor 4: the production decoder reads a real gNB's captures to
    /// their values, not only derived vectors: RAN UE NGAP ID 1, the 23-octet
    /// NAS PDU, the NR ULI (PLMN 999-70, NCI 0x10, TAC 1), mo-Signalling and
    /// UEContextRequest. AllowedNSSAI (SST 1) is comprehended, so it neither
    /// stops the message nor is reported, and the mandatory IEs decode the
    /// same with and without it. Ported from the deleted
    /// `decode_sim_initial_ue.rs`, which read them with the hand-written parser.
    ///
    /// REVERT-VERIFIED: see the PR.
    #[test]
    fn the_nextgsim_initial_ue_captures_decode_to_their_values() {
        let unhex = |hex: &str| -> Vec<u8> {
            (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect()
        };
        let mut decoded = Vec::new();
        for (capture, len) in [
            (SIM_INITIAL_UE, 70),
            (SIM_INITIAL_UE_WITH_ALLOWED_NSSAI, 76),
        ] {
            let bytes = unhex(capture);
            assert_eq!(bytes.len(), len, "the observed wire length");
            let NasTransportDecode::Proceed {
                message,
                error_indication: None,
            } = decode_initial_ue_message_asn1(&bytes)
            else {
                panic!("the gNB's {len}-octet InitialUEMessage is delivered, unreported");
            };
            assert_eq!(message.ran_ue_ngap_id, 1);
            assert_eq!(message.nas_pdu, [0x7e; 23], "the 23-octet NAS PDU survives");
            // PLMN 999-70, TAC 1; nrCellIdentity is the 36 bits `00 00 00 01 0` on the wire.
            assert_eq!(
                message.user_location_info,
                nas_uli([0x99, 0xF9, 0x07], 0x10, 1)
            );
            assert_eq!(
                message.rrc_establishment_cause,
                ngap_gen::RRCEstablishmentCause::MO_SIGNALLING
            );
            assert!(message.ue_context_request, "UEContextRequest");
            decoded.push(message);
        }
        let (without, with) = (&decoded[0], &decoded[1]);
        assert_eq!(
            (with.ran_ue_ngap_id, &with.nas_pdu, &with.user_location_info),
            (
                without.ran_ue_ngap_id,
                &without.nas_pdu,
                &without.user_location_info
            ),
            "AllowedNSSAI does not shift the mandatory IEs"
        );

        // amfd takes the slices from the NAS, so the decoder does not surface
        // AllowedNSSAI; the generated decode it runs on reads it as SST 1.
        let pdu =
            nextgcore_ngap_gen::decode(&unhex(SIM_INITIAL_UE_WITH_ALLOWED_NSSAI)).expect("decodes");
        let ngap_gen::NGAP_PDU::InitiatingMessage(ngap_gen::InitiatingMessage {
            value: ngap_gen::InitiatingMessageValue::Id_InitialUEMessage(msg),
            ..
        }) = pdu
        else {
            panic!("an InitialUEMessage");
        };
        let sst: Vec<Vec<u8>> = msg
            .protocol_i_es
            .0
            .into_iter()
            .filter_map(|e| match e.value {
                ngap_gen::InitialUEMessageProtocolIEs_EntryValue::Id_AllowedNSSAI(a) => Some(a),
                _ => None,
            })
            .flat_map(|a| a.0.into_iter().map(|i| i.s_nssai.sst.0))
            .collect();
        assert_eq!(sst, [vec![1u8]], "AllowedNSSAI is one slice, SST 1");
    }

    /// §10.3.4.2 and §10.3.5 for the Uplink NAS Transport. Its User Location
    /// Information is mandatory with criticality IGNORE, so a message without
    /// one delivers its NAS -- the hand-written parser refused it.
    #[test]
    fn uplink_nas_transport_criticality_handling() {
        let base = &uplink_nas_corpus()[0];
        let edited = |edit: &dyn Fn(&mut Vec<ngap_gen::UplinkNASTransportProtocolIEs_Entry>)| {
            let mut pdu = nextgcore_ngap_gen::decode(base).expect("decode");
            let ngap_gen::NGAP_PDU::InitiatingMessage(ref mut msg) = pdu else {
                panic!("initiatingMessage");
            };
            let ngap_gen::InitiatingMessageValue::Id_UplinkNASTransport(ref mut m) = msg.value
            else {
                panic!("UplinkNASTransport");
            };
            edit(&mut m.protocol_i_es.0);
            nextgcore_ngap_gen::encode(&pdu).expect("encode")
        };

        let no_uli =
            edited(&|ies| ies.retain(|e| e.id.0 != ngap_gen::ID_USER_LOCATION_INFORMATION));
        let NasTransportDecode::Proceed {
            message,
            error_indication: None,
        } = decode_uplink_nas_transport_asn1(&no_uli)
        else {
            panic!("a missing User Location Information is ignored");
        };
        assert!(message.user_location_info.is_none());
        assert_eq!(message.nas_pdu.len(), 10);

        let NasTransportDecode::Reject(r) = decode_uplink_nas_transport_asn1(&edited(&|ies| {
            ies.retain(|e| e.id.0 != ngap_gen::ID_NAS_PDU)
        })) else {
            panic!("a missing NAS-PDU is rejected");
        };
        assert_eq!((r.amf_ue_ngap_id, r.ran_ue_ngap_id), (Some(9), Some(77)));
        assert_eq!(r.procedure.procedure_code, 46);
        assert_eq!(r.diagnostics[0].ie_id, ngap_gen::ID_NAS_PDU);

        let NasTransportDecode::Proceed {
            error_indication: Some(r),
            ..
        } = decode_uplink_nas_transport_asn1(&with_unknown_ie(base, 9999, 0x80))
        else {
            panic!("notify proceeds with a report");
        };
        assert_eq!(
            r.cause_protocol,
            ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_IGNORE_AND_NOTIFY
        );
        assert!(matches!(
            decode_uplink_nas_transport_asn1(&with_unknown_ie(base, 9999, 0x00)),
            NasTransportDecode::Reject(_)
        ));
    }

    // ------------------------------------------------------------------
    // #417 / #525: the PDU Session Resource Modify family
    // ------------------------------------------------------------------

    fn modify_response_bytes(
        amf: u64,
        ran: u32,
        modified: &[(u8, Vec<u8>)],
        failed: &[(u8, Vec<u8>)],
    ) -> Vec<u8> {
        crate::gnb_pdus::pdu_session_resource_modify_response(&PduSessionResourceModifyResponse {
            amf_ue_ngap_id: amf,
            ran_ue_ngap_id: ran,
            modify_list: modified
                .iter()
                .map(|(psi, t)| PduSessionResourceModifyResponseItem {
                    pdu_session_id: *psi,
                    transfer: t.clone(),
                })
                .collect(),
            failed_list: failed
                .iter()
                .map(|(psi, t)| PduSessionResourceFailedItem {
                    pdu_session_id: *psi,
                    transfer: t.clone(),
                })
                .collect(),
        })
    }

    /// A Modify Indication as a gNB sends it: hand-derived octets,
    /// `gnb_pdus::pdu_session_resource_modify_indication`.
    pub(crate) fn modify_indication_bytes(
        amf: u64,
        ran: u32,
        sessions: &[(u8, Vec<u8>)],
    ) -> Vec<u8> {
        crate::gnb_pdus::pdu_session_resource_modify_indication(
            &PduSessionResourceModifyIndication {
                amf_ue_ngap_id: amf,
                ran_ue_ngap_id: ran,
                modify_list: sessions
                    .iter()
                    .map(|(psi, t)| PduSessionResourceModifyIndicationItem {
                        pdu_session_id: *psi,
                        transfer: t.clone(),
                    })
                    .collect(),
            },
        )
    }

    /// The Modify Request is the hand-derived octets
    /// (`amf_pdus::ue::pdu_session_resource_modify_request`): every PSI, every
    /// ID length, NAS-PDU absent or at each length form (16K fragments), and
    /// each transfer length form; the out-of-range AMF UE NGAP ID, which has
    /// no encoding, is refused.
    #[test]
    fn pdu_session_resource_modify_request_is_the_derived_octets() {
        let nas_forms: [Option<Vec<u8>>; 5] = [
            None,
            Some(vec![0x7e]),
            Some(vec![0x7e; 127]),
            Some(vec![0x7e; 128]),
            Some(vec![0x7e; 16_384]),
        ];
        let mut compared = 0;
        let mut refused = 0;
        let mut check = |amf: u64, ran: u32, psi: u8, nas: Option<&[u8]>, t: &[u8]| {
            let new = build_pdu_session_resource_modify_request_asn1(amf, ran, psi, nas, t);
            let old = (amf <= MAX_AMF_UE_NGAP_ID).then(|| {
                crate::amf_pdus::ue::pdu_session_resource_modify_request(amf, ran, psi, nas, t)
            });
            assert_eq!(
                new,
                old,
                "amf={amf} ran={ran} psi={psi} nas={:?}",
                nas.map(<[u8]>::len)
            );
            if new.is_some() {
                compared += 1;
            } else {
                refused += 1;
            }
        };
        for amf in AMF_IDS {
            for ran in RAN_IDS {
                check(amf, ran, 5, None, &[0x00]);
            }
        }
        for psi in 0..=255u8 {
            check(1, 1, psi, Some(&[0x7e, 0x00]), &[psi]);
        }
        for nas in &nas_forms {
            for t in response_transfers() {
                check(7, 9, 5, nas.as_deref(), &t);
            }
        }
        assert_eq!(
            refused,
            RAN_IDS.len(),
            "only the out-of-range AMF UE NGAP ID is refused"
        );
        assert!(compared > 300, "{compared}");
    }

    /// A Modify Request derived by hand from X.691 (APER) and TS 38.413:
    /// `00` initiatingMessage, `1a` procedure 26, `00` reject, `18` open-type
    /// length 24; `00 00 03` SEQUENCE preamble + 3 IEs; AMF-UE-NGAP-ID (10,
    /// reject) `00 01`; RAN-UE-NGAP-ID (85, reject) `00 01`;
    /// PDUSessionResourceModifyListModReq (64, reject): count-1 `00`, item
    /// preamble (no NAS-PDU, no extensions) `00`, PSI `05`, transfer `01 aa`.
    #[test]
    fn a_modify_request_matches_hand_derived_octets() {
        assert_eq!(
            build_pdu_session_resource_modify_request_asn1(1, 1, 5, None, &[0xaa]).unwrap(),
            [
                0x00, 0x1a, 0x00, 0x18, 0x00, 0x00, 0x03, //
                0x00, 0x0a, 0x00, 0x02, 0x00, 0x01, //
                0x00, 0x55, 0x00, 0x02, 0x00, 0x01, //
                0x00, 0x40, 0x00, 0x05, 0x00, 0x00, 0x05, 0x01, 0xaa,
            ]
        );
    }

    #[allow(clippy::type_complexity)]
    fn generated_modify_response_view(
        data: &[u8],
    ) -> Option<(u64, u32, Vec<(u8, Vec<u8>)>, Vec<(u8, Vec<u8>)>)> {
        match decode_pdu_session_resource_modify_response_asn1(data) {
            PduSessionResourceModifyResponseDecode::Decoded {
                amf_ue_ngap_id: Some(amf),
                ran_ue_ngap_id: Some(ran),
                modified,
                failed,
                error_indication: None,
            } => Some((
                amf,
                ran,
                modified
                    .into_iter()
                    .map(|s| (s.pdu_session_id, s.transfer))
                    .collect(),
                failed
                    .into_iter()
                    .map(|s| (s.pdu_session_id, s.transfer))
                    .collect(),
            )),
            _ => None,
        }
    }

    /// Every derived Modify Response (`gnb_pdus`) decodes to the UE and the
    /// sessions it was derived from, in both lists: every ID length, every
    /// transfer length form, lists of 256 sessions.
    #[test]
    fn pdu_session_resource_modify_response_decode_reads_the_derived_octets() {
        type Sessions = Vec<(u8, Vec<u8>)>;
        let mut corpus: Vec<(u64, u32, Sessions, Sessions)> = Vec::new();
        for amf in &AMF_IDS[..AMF_IDS.len() - 1] {
            for ran in RAN_IDS {
                corpus.push((*amf, ran, vec![(5, vec![0x00])], vec![]));
            }
        }
        for t in response_transfers() {
            corpus.push((7, 9, vec![(3, t.clone())], vec![]));
            corpus.push((7, 9, vec![], vec![(4, t.clone())]));
            corpus.push((7, 9, vec![(3, t.clone())], vec![(4, t)]));
        }
        let all: Sessions = (0..=255u8).map(|psi| (psi, vec![psi])).collect();
        corpus.push((7, 9, all.clone(), vec![]));
        corpus.push((7, 9, vec![], all));
        for (amf, ran, modified, failed) in corpus {
            let data = modify_response_bytes(amf, ran, &modified, &failed);
            assert_eq!(
                generated_modify_response_view(&data),
                Some((amf, ran, modified, failed)),
                "{data:02x?}"
            );
        }
    }

    /// §10.3.4.2 for the Modify Response (a response message): "notify" is
    /// reported in an Error Indication (procedure 26, successful-outcome) and
    /// the sessions are still decoded; "reject" is handled locally.
    #[test]
    fn modify_response_unknown_ies_follow_the_response_rules() {
        let base = modify_response_bytes(7, 9, &[(5, vec![0x00])], &[]);
        let PduSessionResourceModifyResponseDecode::Decoded {
            modified,
            error_indication: Some(report),
            ..
        } = decode_pdu_session_resource_modify_response_asn1(&with_unknown_ie(&base, 9999, 0x80))
        else {
            panic!("expected Decoded with an Error Indication");
        };
        assert_eq!(modified.len(), 1);
        assert_eq!(
            report.procedure,
            ReportedProcedure {
                procedure_code: ngap_gen::ID_PDU_SESSION_RESOURCE_MODIFY,
                triggering_message: ngap_gen::TriggeringMessage::SUCCESSFUL_OUTCOME,
                procedure_criticality: ngap_gen::Criticality::REJECT,
            }
        );
        assert_eq!(report.diagnostics[0].ie_id, 9999);
        assert!(matches!(
            decode_pdu_session_resource_modify_response_asn1(&with_unknown_ie(&base, 9999, 0x40)),
            PduSessionResourceModifyResponseDecode::Decoded {
                error_indication: None,
                ..
            }
        ));
        assert!(matches!(
            decode_pdu_session_resource_modify_response_asn1(&with_unknown_ie(&base, 9999, 0x00)),
            PduSessionResourceModifyResponseDecode::Failed(ref d) if d[0].ie_id == 9999
        ));
    }

    /// Every derived Modify Indication (`gnb_pdus`) decodes to the UE and the
    /// sessions it was derived from.
    #[test]
    fn pdu_session_resource_modify_indication_decode_reads_the_derived_octets() {
        let mut corpus: Vec<(u64, u32, Vec<(u8, Vec<u8>)>)> = Vec::new();
        for amf in &AMF_IDS[..AMF_IDS.len() - 1] {
            for ran in RAN_IDS {
                corpus.push((*amf, ran, vec![(5, vec![0x00])]));
            }
        }
        for t in response_transfers() {
            corpus.push((7, 9, vec![(3, t)]));
        }
        corpus.push((7, 9, (0..=255u8).map(|psi| (psi, vec![psi])).collect()));
        for (amf, ran, expected) in &corpus {
            let data = &modify_indication_bytes(*amf, *ran, expected);
            let PduSessionResourceModifyIndicationDecode::Proceed {
                amf_ue_ngap_id,
                ran_ue_ngap_id,
                sessions,
                notify,
            } = decode_pdu_session_resource_modify_indication_asn1(data)
            else {
                panic!("generated decode refused {data:02x?}");
            };
            assert!(notify.is_empty());
            assert_eq!((amf_ue_ngap_id, ran_ue_ngap_id), (*amf, *ran));
            let new: Vec<(u8, Vec<u8>)> = sessions
                .into_iter()
                .map(|s| (s.pdu_session_id, s.transfer))
                .collect();
            assert_eq!(&new, expected);
        }
    }

    /// §10.3.4.2 / §10.3.5 for the Modify Indication (class 1, no unsuccessful
    /// outcome): "notify" proceeds and is carried to the Confirm; "reject" or a
    /// missing mandatory IE is reported in an Error Indication (procedure 27,
    /// initiating-message) and the procedure is not run.
    #[test]
    fn modify_indication_unknown_and_missing_ies_follow_the_class_1_rules() {
        use PduSessionResourceModifyIndicationDecode::{Proceed, Reject};
        let base = modify_indication_bytes(7, 9, &[(5, vec![0x00])]);
        let Proceed {
            notify, sessions, ..
        } = decode_pdu_session_resource_modify_indication_asn1(&with_unknown_ie(&base, 9999, 0x80))
        else {
            panic!("a notify IE must not stop the procedure");
        };
        assert_eq!(sessions.len(), 1);
        assert_eq!(notify.len(), 1);
        assert_eq!(notify[0].ie_id, 9999);
        assert_eq!(notify[0].criticality, ngap_gen::Criticality::NOTIFY);

        let Reject(report) =
            decode_pdu_session_resource_modify_indication_asn1(&with_unknown_ie(&base, 9999, 0x00))
        else {
            panic!("a reject IE stops the procedure");
        };
        assert_eq!(
            report.procedure,
            ReportedProcedure {
                procedure_code: ngap_gen::ID_PDU_SESSION_RESOURCE_MODIFY_INDICATION,
                triggering_message: ngap_gen::TriggeringMessage::INITIATING_MESSAGE,
                procedure_criticality: ngap_gen::Criticality::REJECT,
            }
        );
        assert_eq!(
            report.cause_protocol,
            ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_REJECT
        );

        // The same indication with its AMF UE NGAP ID removed, re-encoded.
        let mut pdu = nextgcore_ngap_gen::decode(&base).expect("decode");
        let ngap_gen::NGAP_PDU::InitiatingMessage(ref mut msg) = pdu else {
            panic!("initiatingMessage");
        };
        let ngap_gen::InitiatingMessageValue::Id_PDUSessionResourceModifyIndication(ref mut ind) =
            msg.value
        else {
            panic!("Modify Indication");
        };
        ind.protocol_i_es
            .0
            .retain(|e| e.id.0 != ngap_gen::ID_AMF_UE_NGAP_ID);
        let no_amf_id = nextgcore_ngap_gen::encode(&pdu).expect("encode");
        let Reject(missing) = decode_pdu_session_resource_modify_indication_asn1(&no_amf_id) else {
            panic!("a missing AMF UE NGAP ID (criticality reject) stops the procedure");
        };
        assert_eq!(
            missing.diagnostics,
            vec![IeDiagnostic {
                ie_id: ngap_gen::ID_AMF_UE_NGAP_ID,
                criticality: ngap_gen::Criticality::REJECT,
                type_of_error: ngap_gen::TypeOfError::MISSING,
            }]
        );
        assert_eq!(
            (missing.amf_ue_ngap_id, missing.ran_ue_ngap_id),
            (None, Some(9))
        );
    }

    /// A Modify Confirm derived by hand: `20` successfulOutcome, `1b`
    /// procedure 27, `00` reject, `18` length 24; `00 00 03`; AMF-UE-NGAP-ID
    /// (10, ignore `40`) `00 01`; RAN-UE-NGAP-ID (85, ignore) `00 01`;
    /// PDUSessionResourceModifyListModCfm (62, ignore): count-1 `00`, item
    /// preamble `00`, PSI `05`, transfer `01 bb`.
    #[test]
    fn a_modify_confirm_matches_hand_derived_octets() {
        let confirmed = [ModifyPduSession {
            pdu_session_id: 5,
            transfer: vec![0xbb],
        }];
        assert_eq!(
            build_pdu_session_resource_modify_confirm_asn1(1, 1, &confirmed, &[], &[]).unwrap(),
            [
                0x20, 0x1b, 0x00, 0x18, 0x00, 0x00, 0x03, //
                0x00, 0x0a, 0x40, 0x02, 0x00, 0x01, //
                0x00, 0x55, 0x40, 0x02, 0x00, 0x01, //
                0x00, 0x3e, 0x40, 0x05, 0x00, 0x00, 0x05, 0x01, 0xbb,
            ]
        );
    }

    /// The Confirm carries both lists and, for a "notify" IE of the indication,
    /// the Criticality Diagnostics (§10.3.4.2: in the response, not an Error
    /// Indication); it decodes back to what was put in.
    #[test]
    fn a_modify_confirm_carries_both_lists_and_the_notify_diagnostics() {
        use ngap_gen::PDUSessionResourceModifyConfirmProtocolIEs_EntryValue as Ie;
        let notify = [IeDiagnostic {
            ie_id: 9999,
            criticality: ngap_gen::Criticality::NOTIFY,
            type_of_error: ngap_gen::TypeOfError::NOT_UNDERSTOOD,
        }];
        let bytes = build_pdu_session_resource_modify_confirm_asn1(
            7,
            9,
            &[ModifyPduSession {
                pdu_session_id: 2,
                transfer: vec![0x21],
            }],
            &[ModifyPduSession {
                pdu_session_id: 3,
                transfer: vec![0x31, 0x32],
            }],
            &notify,
        )
        .unwrap();
        let ngap_gen::NGAP_PDU::SuccessfulOutcome(out) =
            nextgcore_ngap_gen::decode(&bytes).unwrap()
        else {
            panic!("successfulOutcome");
        };
        let ngap_gen::SuccessfulOutcomeValue::Id_PDUSessionResourceModifyIndication(cfm) =
            out.value
        else {
            panic!("Modify Confirm");
        };
        let ids: Vec<u16> = cfm.protocol_i_es.0.iter().map(|e| e.id.0).collect();
        assert_eq!(ids, vec![10, 85, 62, 131, 19], "object-set order");
        let mut saw_diag = false;
        for e in cfm.protocol_i_es.0 {
            assert_eq!(e.criticality.0, ngap_gen::Criticality::IGNORE);
            match e.value {
                Ie::Id_PDUSessionResourceModifyListModCfm(l) => {
                    assert_eq!(l.0[0].pdu_session_id.0, 2);
                    assert_eq!(
                        l.0[0].pdu_session_resource_modify_confirm_transfer.0,
                        vec![0x21]
                    );
                }
                Ie::Id_PDUSessionResourceFailedToModifyListModCfm(l) => {
                    assert_eq!(l.0[0].pdu_session_id.0, 3);
                    assert_eq!(
                        l.0[0]
                            .pdu_session_resource_modify_indication_unsuccessful_transfer
                            .0,
                        vec![0x31, 0x32]
                    );
                }
                Ie::Id_CriticalityDiagnostics(d) => {
                    saw_diag = true;
                    assert!(d.procedure_code.is_none(), "§9.3.1.3: not in a response");
                    assert_eq!(d.i_es_criticality_diagnostics.unwrap().0[0].ie_id.0, 9999);
                }
                _ => {}
            }
        }
        assert!(saw_diag);
        // Neither list present when there is nothing to put in it.
        let empty = build_pdu_session_resource_modify_confirm_asn1(7, 9, &[], &[], &[]).unwrap();
        let ngap_gen::NGAP_PDU::SuccessfulOutcome(out) =
            nextgcore_ngap_gen::decode(&empty).unwrap()
        else {
            panic!("successfulOutcome");
        };
        let ngap_gen::SuccessfulOutcomeValue::Id_PDUSessionResourceModifyIndication(cfm) =
            out.value
        else {
            panic!("Modify Confirm");
        };
        assert_eq!(cfm.protocol_i_es.0.len(), 2);
    }

    /// The Unsuccessful Transfer the AMF builds for a session the SMF did not
    /// answer, derived by hand: SEQUENCE preamble `00` (extension, no
    /// iE-Extensions), Cause CHOICE index 4 (misc, 3 bits `100`), misc
    /// ENUMERATED extension bit `0` + index 5 unspecified (`101`): `0010 0010 1`
    /// -> `22 80`.
    #[test]
    fn the_amf_built_modify_indication_unsuccessful_transfer_matches_hand_derived_octets() {
        assert_eq!(
            modify_indication_unsuccessful_transfer(Cause::Misc(CauseMisc::Unspecified)).unwrap(),
            [0x22, 0x80]
        );
    }
}

#[cfg(test)]
mod handover_required_tests {
    //! #417 handover part 3b: HANDOVER REQUIRED decode via the generated codec.
    use super::tests::with_unknown_ie;
    use super::*;

    fn required(target_id: TargetId, sessions: u8, direct: bool) -> HandoverRequired {
        HandoverRequired {
            amf_ue_ngap_id: 0x1_0000_0001,
            ran_ue_ngap_id: 7,
            handover_type: HandoverType::Intra5gs,
            cause: Cause::RadioNetwork(CauseRadioNetwork::HandoverDesirableForRadioReason),
            target_id,
            pdu_session_list: (1..=sessions)
                .map(|psi| PduSessionResourceItemHoRqd {
                    pdu_session_id: psi,
                    transfer: vec![0x00, psi],
                })
                .collect(),
            source_to_target_container: vec![0xAB; 5],
            direct_forwarding_path_availability: direct.then_some(
                crate::ngap_types::DirectForwardingPathAvailability::DirectPathAvailable,
            ),
        }
    }

    fn gnb_target(gnb_id: u32, gnb_id_len: u8) -> TargetId {
        TargetId::TargetRanNodeId {
            global_ran_node_id: GlobalRanNodeId::GlobalGnbId {
                plmn_identity: [0x99, 0xF9, 0x07],
                gnb_id,
                gnb_id_len,
            },
            selected_tai: TaiListItem {
                tai_plmn: [0x99, 0xF9, 0x07],
                tai_tac: [0x00, 0x00, 0x07],
            },
        }
    }

    /// A Handover Required flattened to comparable values: what the gNB sent
    /// and what the generated decoder read back.
    fn view(r: &HandoverRequired) -> String {
        format!(
            "{} {} {:?} {:?} {:?} {:?} {:?} {:?}",
            r.amf_ue_ngap_id,
            r.ran_ue_ngap_id,
            r.handover_type,
            r.cause,
            r.target_id,
            r.pdu_session_list
                .iter()
                .map(|s| (s.pdu_session_id, s.transfer.clone()))
                .collect::<Vec<_>>(),
            r.source_to_target_container,
            r.direct_forwarding_path_availability.is_some(),
        )
    }

    fn generated(data: &[u8]) -> HandoverRequired {
        match decode_handover_required_asn1(data) {
            NasTransportDecode::Proceed {
                message,
                error_indication: None,
            } => message,
            other => panic!("expected a clean decode, got {other:?}"),
        }
    }

    /// Every Handover Required naming a gNB target, octets derived by hand
    /// ([`crate::gnb_pdus::handover_required`]), decodes back to the values it
    /// was derived from: gNB id lengths 22..32 at their extremes, 1..4
    /// sessions, both handover types the gNB path takes, with and without
    /// Direct Forwarding Path Availability.
    #[test]
    fn handover_required_decodes_the_derived_octets_to_their_values() {
        let mut cases = 0;
        for len in [22u8, 25, 32] {
            for gnb_id in [0u32, 1, ((1u64 << len) - 1) as u32] {
                // SIZE(1..256): the sweep starts at one session.
                for sessions in 1..=4 {
                    for direct in [false, true] {
                        for ho_type in [HandoverType::Intra5gs, HandoverType::FivegsToEps] {
                            let mut msg = required(gnb_target(gnb_id, len), sessions, direct);
                            msg.handover_type = ho_type;
                            let bytes = crate::gnb_pdus::handover_required(&msg);
                            assert_eq!(view(&generated(&bytes)), view(&msg));
                            cases += 1;
                        }
                    }
                }
            }
        }
        assert_eq!(cases, 3 * 3 * 4 * 2 * 2);
    }

    /// The targeteNB-ID form (TS 38.413 §9.3.1.25), octets derived by hand from
    /// X.691: CHOICE index 1 of 3 (`01`); TargeteNB-ID and GlobalNgENB-ID each
    /// open with an extension bit and an optional bitmap (`0000`), padding ->
    /// `40`; PLMN (fixed 3, aligned) `99 F9 07`; ngENB-ID CHOICE macro (`00`),
    /// padding, BIT STRING(20) 0x12345 (fixed > 16 bits, aligned) `00 12 34 5`;
    /// EPS-TAI's extension and optional bits `00`, padding -> `50`; PLMN
    /// `99 F9 07`; ePS-TAC (fixed 2, unaligned) `00 07`.
    #[test]
    fn an_enb_target_decodes_to_its_plmn_enb_id_and_eps_tac() {
        const GOLDEN: [u8; 13] = [
            0x40, 0x99, 0xF9, 0x07, 0x00, 0x12, 0x34, 0x50, 0x99, 0xF9, 0x07, 0x00, 0x07,
        ];
        let target = ngap_gen::TargetID::TargeteNB_ID(ngap_gen::TargeteNB_ID {
            global_enb_id: ngap_gen::GlobalNgENB_ID {
                plmn_identity: ngap_gen::PLMNIdentity(vec![0x99, 0xF9, 0x07]),
                ng_enb_id: ngap_gen::NgENB_ID::MacroNgENB_ID(ngap_gen::NgENB_ID_macroNgENB_ID(
                    bitvec::bitvec![u8, bitvec::prelude::Msb0;
                        0,0,0,1, 0,0,1,0, 0,0,1,1, 0,1,0,0, 0,1,0,1],
                )),
                ie_extensions: None,
            },
            selected_eps_tai: ngap_gen::EPS_TAI {
                plmn_identity: ngap_gen::PLMNIdentity(vec![0x99, 0xF9, 0x07]),
                eps_tac: ngap_gen::EPS_TAC(vec![0x00, 0x07]),
                ie_extensions: None,
            },
            ie_extensions: None,
        });
        assert_eq!(
            nextgcore_ngap_gen::encode_contained(&target).expect("encode"),
            GOLDEN
        );

        // The same TargetID inside a whole Handover Required: start from the
        // derived one and replace its TargetID IE.
        let base = crate::gnb_pdus::handover_required(&required(gnb_target(1, 22), 1, false));
        let mut pdu = nextgcore_ngap_gen::decode(&base).expect("decode");
        let ngap_gen::NGAP_PDU::InitiatingMessage(ref mut msg) = pdu else {
            panic!("initiatingMessage");
        };
        let ngap_gen::InitiatingMessageValue::Id_HandoverPreparation(ref mut req) = msg.value
        else {
            panic!("Handover Required");
        };
        for e in req.protocol_i_es.0.iter_mut() {
            if let ngap_gen::HandoverRequiredProtocolIEs_EntryValue::Id_TargetID(ref mut t) =
                e.value
            {
                *t = target.clone();
            }
        }
        let bytes = nextgcore_ngap_gen::encode(&pdu).expect("encode");
        let TargetId::TargetGlobalNgEnbId {
            plmn_identity,
            ng_enb_id,
            selected_eps_tai,
        } = generated(&bytes).target_id
        else {
            panic!("an eNB target");
        };
        assert_eq!(plmn_identity, [0x99, 0xF9, 0x07]);
        assert_eq!(ng_enb_id, crate::ngap_types::NgEnbId::Macro(0x12345));
        assert_eq!(
            selected_eps_tai,
            crate::ngap_types::EpsTai {
                plmn_identity: [0x99, 0xF9, 0x07],
                tac: [0x00, 0x07],
            }
        );
        // The derived stand-in writes the same octets for that target.
        let msg = required(
            TargetId::TargetGlobalNgEnbId {
                plmn_identity: [0x99, 0xF9, 0x07],
                ng_enb_id: crate::ngap_types::NgEnbId::Macro(0x12345),
                selected_eps_tai: crate::ngap_types::EpsTai {
                    plmn_identity: [0x99, 0xF9, 0x07],
                    tac: [0x00, 0x07],
                },
            },
            1,
            false,
        );
        assert_eq!(crate::gnb_pdus::handover_required(&msg), bytes);
    }

    /// #741: every ngENB-ID length survives the generated decode with its kind,
    /// and the derived targeteNB-ID is the worked GOLDEN above for the macro
    /// case.
    #[test]
    fn every_ng_enb_id_length_round_trips_through_the_generated_decode() {
        use crate::ngap_types::{EpsTai, NgEnbId};
        let golden_target = |id: NgEnbId| TargetId::TargetGlobalNgEnbId {
            plmn_identity: [0x99, 0xF9, 0x07],
            ng_enb_id: id,
            selected_eps_tai: EpsTai {
                plmn_identity: [0x99, 0xF9, 0x07],
                tac: [0x00, 0x07],
            },
        };
        for id in [
            NgEnbId::Macro(0x12345),
            NgEnbId::Macro(0xF_FFFF),
            NgEnbId::ShortMacro(0x2_ABCD),
            NgEnbId::ShortMacro(0x3_FFFF),
            NgEnbId::LongMacro(0x1A_BCDE),
            NgEnbId::LongMacro(0x1F_FFFF),
            NgEnbId::LongMacro(0),
        ] {
            let mut msg = required(golden_target(id), 1, false);
            msg.handover_type = HandoverType::FivegsToEps;
            let bytes = crate::gnb_pdus::handover_required(&msg);
            let TargetId::TargetGlobalNgEnbId { ng_enb_id, .. } = generated(&bytes).target_id
            else {
                panic!("an eNB target for {id:?}");
            };
            assert_eq!(ng_enb_id, id, "the generated decode keeps the kind");
            if id == NgEnbId::Macro(0x12345) {
                // The hand-derived octets of `an_enb_target_decodes_to_its_plmn_enb_id_and_eps_tac`.
                const GOLDEN: [u8; 13] = [
                    0x40, 0x99, 0xF9, 0x07, 0x00, 0x12, 0x34, 0x50, 0x99, 0xF9, 0x07, 0x00, 0x07,
                ];
                assert!(
                    bytes.windows(GOLDEN.len()).any(|w| w == GOLDEN),
                    "the derivation writes the worked X.691 octets"
                );
            }
        }
    }

    fn without(bytes: &[u8], id: u16) -> Vec<u8> {
        let mut pdu = nextgcore_ngap_gen::decode(bytes).expect("decode");
        let ngap_gen::NGAP_PDU::InitiatingMessage(ref mut msg) = pdu else {
            panic!("initiatingMessage");
        };
        let ngap_gen::InitiatingMessageValue::Id_HandoverPreparation(ref mut req) = msg.value
        else {
            panic!("Handover Required");
        };
        req.protocol_i_es.0.retain(|e| e.id.0 != id);
        nextgcore_ngap_gen::encode(&pdu).expect("encode")
    }

    /// TS 38.413 §10.3.4.2 / §10.3.5 for a Class 1 initiating message.
    #[test]
    fn handover_required_follows_ie_criticality() {
        let base = crate::gnb_pdus::handover_required(&required(gnb_target(1, 22), 1, false));

        // ignore: dropped, no report.
        assert!(matches!(
            decode_handover_required_asn1(&with_unknown_ie(&base, 9999, 0x40)),
            NasTransportDecode::Proceed {
                error_indication: None,
                ..
            }
        ));
        // notify: proceeds, reported.
        let NasTransportDecode::Proceed {
            error_indication: Some(report),
            ..
        } = decode_handover_required_asn1(&with_unknown_ie(&base, 9999, 0x80))
        else {
            panic!("notify must proceed and be reported");
        };
        assert_eq!(report.diagnostics[0].ie_id, 9999);
        assert_eq!(
            report.procedure.procedure_code,
            ngap_gen::ID_HANDOVER_PREPARATION
        );
        assert_eq!(
            domain_diagnostics(&report).ies[0].ie_criticality,
            crate::ngap_types::Criticality::Notify
        );
        // reject: rejected, naming the IE and both UE ids.
        let NasTransportDecode::Reject(report) =
            decode_handover_required_asn1(&with_unknown_ie(&base, 9999, 0x00))
        else {
            panic!("reject must reject");
        };
        assert_eq!(report.amf_ue_ngap_id, Some(0x1_0000_0001));
        assert_eq!(report.ran_ue_ngap_id, Some(7));
        let diag = domain_diagnostics(&report);
        assert_eq!(diag.ies[0].ie_id, 9999);
        assert_eq!(
            diag.ies[0].ie_criticality,
            crate::ngap_types::Criticality::Reject
        );
        assert_eq!(diag.ies[0].type_of_error, TypeOfError::NotUnderstood);
        assert_eq!(diag.procedure_code, Some(ngap_gen::ID_HANDOVER_PREPARATION));
        // A missing mandatory reject IE is rejected as Missing; a missing Cause
        // (criticality ignore) is misc/unspecified.
        for id in [
            ngap_gen::ID_HANDOVER_TYPE,
            ngap_gen::ID_TARGET_ID,
            ngap_gen::ID_PDU_SESSION_RESOURCE_LIST_HO_RQD,
            ngap_gen::ID_SOURCE_TO_TARGET_TRANSPARENT_CONTAINER,
        ] {
            let NasTransportDecode::Reject(r) = decode_handover_required_asn1(&without(&base, id))
            else {
                panic!("missing {id} must reject");
            };
            assert_eq!(r.diagnostics[0].ie_id, id);
            assert_eq!(
                r.diagnostics[0].type_of_error,
                ngap_gen::TypeOfError::MISSING
            );
        }
        assert_eq!(
            generated(&without(&base, ngap_gen::ID_CAUSE)).cause,
            Cause::Misc(CauseMisc::Unspecified)
        );
    }
}

#[cfg(test)]
mod handover_3b_ii_tests {
    //! #417 handover part 3b (ii): Handover Request / Command encode, Handover
    //! Request Acknowledge decode, UL/DL RAN Status Transfer, via the generated codec.
    use super::tests::with_unknown_ie;
    use super::*;

    pub(super) fn request(
        handover_type: HandoverType,
        sessions: u8,
        nssai: &[SNssai],
        ncc: u8,
        ambr: u64,
    ) -> HandoverRequest {
        HandoverRequest {
            amf_ue_ngap_id: 0x1_0000_0001,
            handover_type,
            cause: Cause::RadioNetwork(CauseRadioNetwork::HandoverDesirableForRadioReason),
            ue_ambr: UeAmbrInfo {
                dl: ambr,
                ul: ambr / 2 + 1,
            },
            ue_security_capabilities: UeSecurityCapabilities {
                nr_encryption_algorithms: 0xE000,
                nr_integrity_algorithms: 0x6000,
                eutra_encryption_algorithms: 0xF000,
                eutra_integrity_algorithms: 0x7000,
            },
            security_context: SecurityContext {
                next_hop_chaining_count: ncc,
                next_hop: [ncc ^ 0x5A; 32],
            },
            new_security_context: ncc == 0,
            nas_container: (ncc == 0).then(|| vec![0x5A; 7]),
            pdu_session_list: (1..=sessions)
                .map(|psi| PduSessionResourceSetupItemHoReq {
                    pdu_session_id: psi,
                    s_nssai: nssai[usize::from(psi) % nssai.len()].clone(),
                    transfer: vec![0x00, psi, 0x10],
                })
                .collect(),
            allowed_nssai: nssai.to_vec(),
            source_to_target_container: vec![0x40, 0x41, sessions],
            restrictions: None,
            guami: Guami {
                plmn_identity: [0x99, 0xF9, 0x07],
                amf_region_id: 0xCA,
                amf_set_id: 0x3FF,
                amf_pointer: 0x3F,
            },
        }
    }

    /// The Handover Request is the hand derivation
    /// ([`crate::amf_pdus::handover::handover_request`]) over handover types,
    /// 1..4 sessions, S-NSSAI with and without SD, every NCC and the UE AMBR
    /// bounds (1, 10^9 and the 4*10^12 upper bound, one to six octets).
    #[test]
    fn handover_request_is_the_derived_octets() {
        let nssais = [
            vec![SNssai { sst: 1, sd: None }],
            vec![
                SNssai {
                    sst: 1,
                    sd: Some([0, 0, 1]),
                },
                SNssai {
                    sst: 2,
                    sd: Some([0xFF, 0xFF, 0xFE]),
                },
                SNssai { sst: 255, sd: None },
            ],
        ];
        let mut cases = 0;
        for handover_type in [HandoverType::Intra5gs, HandoverType::EpsTo5gs] {
            for sessions in 1..=4 {
                for nssai in &nssais {
                    for ncc in 0..=7 {
                        for ambr in [1, 1_000_000_000, MAX_BIT_RATE] {
                            let msg = request(handover_type, sessions, nssai, ncc, ambr);
                            let derived = crate::amf_pdus::handover::handover_request(&msg);
                            assert_eq!(
                                build_handover_request_generated(&msg).as_deref(),
                                Some(derived.as_slice()),
                                "{handover_type:?} sessions={sessions} ncc={ncc} ambr={ambr}"
                            );
                            cases += 1;
                        }
                    }
                }
            }
        }
        assert_eq!(cases, 2 * 4 * 2 * 8 * 3);
        // Past §9.3.1.4's bound: refused, not sent as an undefined extension value.
        let over = request(HandoverType::Intra5gs, 1, &nssais[0], 0, MAX_BIT_RATE + 1);
        assert_eq!(build_handover_request_generated(&over), None);
    }

    pub(super) fn command(sessions: u8, release: u8, nas: bool) -> HandoverCommand {
        HandoverCommand {
            amf_ue_ngap_id: 0x1_0000_0001,
            ran_ue_ngap_id: 0x7,
            handover_type: HandoverType::Intra5gs,
            nas_security_parameters_from_ngran: nas.then(|| vec![0x2A]),
            pdu_session_list: (1..=sessions)
                .map(|psi| PduSessionResourceHandoverItem {
                    pdu_session_id: psi,
                    transfer: vec![0x00, psi],
                })
                .collect(),
            release_list: (release > 0).then(|| {
                (10..10 + release)
                    .map(|psi| PduSessionResourceReleaseItem {
                        pdu_session_id: psi,
                        transfer: vec![0x00, psi, 0x01],
                    })
                    .collect()
            }),
            target_to_source_container: vec![0xAB; 6],
        }
    }

    /// The Handover Command is the hand derivation
    /// ([`crate::amf_pdus::handover::handover_command`]) over 0..4 handed-over
    /// sessions, 0..2 released ones and with or without the NAS security
    /// parameters; an empty handover list is left out (the IE is optional with
    /// SIZE(1..)).
    #[test]
    fn handover_command_is_the_derived_octets() {
        for sessions in 0..=4 {
            for release in 0..=2 {
                for nas in [false, true] {
                    let msg = command(sessions, release, nas);
                    assert_eq!(
                        build_handover_command_generated(&msg),
                        Some(crate::amf_pdus::handover::handover_command(&msg)),
                        "sessions={sessions} release={release} nas={nas}"
                    );
                }
            }
        }
        let empty = build_handover_command_generated(&command(0, 0, false)).expect("encodes");
        let ngap_gen::NGAP_PDU::SuccessfulOutcome(ngap_gen::SuccessfulOutcome {
            value: ngap_gen::SuccessfulOutcomeValue::Id_HandoverPreparation(cmd),
            ..
        }) = nextgcore_ngap_gen::decode(&empty).expect("decodes")
        else {
            panic!("HandoverCommand");
        };
        assert!(cmd
            .protocol_i_es
            .0
            .iter()
            .all(|e| e.id.0 != ngap_gen::ID_PDU_SESSION_RESOURCE_HANDOVER_LIST));
    }

    fn ack(admitted: u8, failed: u8) -> HandoverRequestAcknowledge {
        HandoverRequestAcknowledge {
            amf_ue_ngap_id: 0x1_0000_0001,
            ran_ue_ngap_id: 9,
            admitted_list: (1..=admitted)
                .map(|psi| PduSessionResourceAdmittedItemHoAck {
                    pdu_session_id: psi,
                    transfer: vec![0x00, psi],
                })
                .collect(),
            failed_list: (failed > 0).then(|| {
                (20..20 + failed)
                    .map(|psi| PduSessionResourceFailedItem {
                        pdu_session_id: psi,
                        transfer: vec![0x00, psi, 0x02],
                    })
                    .collect()
            }),
            target_to_source_container: vec![0xCD; 3],
        }
    }

    fn ack_view(a: &HandoverRequestAcknowledge) -> String {
        format!(
            "{} {} {:?} {:?} {:?}",
            a.amf_ue_ngap_id,
            a.ran_ue_ngap_id,
            a.admitted_list
                .iter()
                .map(|s| (s.pdu_session_id, s.transfer.clone()))
                .collect::<Vec<_>>(),
            a.failed_list.as_ref().map(|l| l
                .iter()
                .map(|s| (s.pdu_session_id, s.transfer.clone()))
                .collect::<Vec<_>>()),
            a.target_to_source_container,
        )
    }

    fn decoded_ack(data: &[u8]) -> HandoverRequestAcknowledge {
        match decode_handover_request_acknowledge_asn1(data) {
            NasTransportDecode::Proceed {
                message,
                error_indication: None,
            } => message,
            other => panic!("expected a clean decode, got {other:?}"),
        }
    }

    /// Every Handover Request Acknowledge, octets derived by hand
    /// ([`crate::gnb_pdus::handover_request_acknowledge`]), decodes back to
    /// the values it was derived from: 1..4 admitted, 0..3 failed sessions.
    #[test]
    fn handover_request_acknowledge_decodes_the_derived_octets_to_their_values() {
        for admitted in 1..=4 {
            for failed in 0..=3 {
                let msg = ack(admitted, failed);
                let bytes = crate::gnb_pdus::handover_request_acknowledge(&msg);
                assert_eq!(ack_view(&decoded_ack(&bytes)), ack_view(&msg));
            }
        }
    }

    fn ack_without(bytes: &[u8], id: u16) -> Vec<u8> {
        let mut pdu = nextgcore_ngap_gen::decode(bytes).expect("decode");
        let ngap_gen::NGAP_PDU::SuccessfulOutcome(ref mut msg) = pdu else {
            panic!("successfulOutcome");
        };
        let ngap_gen::SuccessfulOutcomeValue::Id_HandoverResourceAllocation(ref mut a) = msg.value
        else {
            panic!("Handover Request Acknowledge");
        };
        a.protocol_i_es.0.retain(|e| e.id.0 != id);
        nextgcore_ngap_gen::encode(&pdu).expect("encode")
    }

    /// TS 38.413 §10.3.4.2 / §10.3.5 for a response message.
    #[test]
    fn handover_request_acknowledge_follows_ie_criticality() {
        let base = crate::gnb_pdus::handover_request_acknowledge(&ack(1, 0));
        assert!(matches!(
            decode_handover_request_acknowledge_asn1(&with_unknown_ie(&base, 9999, 0x40)),
            NasTransportDecode::Proceed {
                error_indication: None,
                ..
            }
        ));
        let NasTransportDecode::Proceed {
            error_indication: Some(report),
            ..
        } = decode_handover_request_acknowledge_asn1(&with_unknown_ie(&base, 9999, 0x80))
        else {
            panic!("notify must proceed and be reported");
        };
        assert_eq!(report.diagnostics[0].ie_id, 9999);
        assert_eq!(
            report.procedure.triggering_message,
            ngap_gen::TriggeringMessage::SUCCESSFUL_OUTCOME
        );
        assert_eq!(
            report.procedure.procedure_code,
            ngap_gen::ID_HANDOVER_RESOURCE_ALLOCATION
        );
        let NasTransportDecode::Reject(report) =
            decode_handover_request_acknowledge_asn1(&with_unknown_ie(&base, 9999, 0x00))
        else {
            panic!("reject must be handled locally");
        };
        assert_eq!(report.amf_ue_ngap_id, Some(0x1_0000_0001));
        // The one mandatory criticality-reject IE missing: local handling, as Missing.
        let NasTransportDecode::Reject(r) = decode_handover_request_acknowledge_asn1(&ack_without(
            &base,
            ngap_gen::ID_TARGET_TO_SOURCE_TRANSPARENT_CONTAINER,
        )) else {
            panic!("missing Target to Source container must reject");
        };
        assert_eq!(
            r.diagnostics[0].ie_id,
            ngap_gen::ID_TARGET_TO_SOURCE_TRANSPARENT_CONTAINER
        );
        assert_eq!(
            r.diagnostics[0].type_of_error,
            ngap_gen::TypeOfError::MISSING
        );
        // Criticality ignore: a missing AMF id is unattributable; a missing RAN
        // id or admitted list is tolerated.
        assert!(matches!(
            decode_handover_request_acknowledge_asn1(&ack_without(
                &base,
                ngap_gen::ID_AMF_UE_NGAP_ID
            )),
            NasTransportDecode::Undecodable
        ));
        assert_eq!(
            decoded_ack(&ack_without(&base, ngap_gen::ID_RAN_UE_NGAP_ID)).ran_ue_ngap_id,
            0
        );
        assert!(decoded_ack(&ack_without(
            &base,
            ngap_gen::ID_PDU_SESSION_RESOURCE_ADMITTED_LIST
        ))
        .admitted_list
        .is_empty());
    }

    /// One DRB (id 1), UL COUNT SN 0x123 / HFN 0x45, DL COUNT SN 0x456 / HFN 0x78,
    /// derived by hand from X.691 (APER):
    ///
    /// | bits | field |
    /// |---|---|
    /// | `0` `0` | container ext bit, iE-Extensions absent |
    /// | `00000` | list count 1 in SIZE(1..32): 5-bit constrained whole number |
    /// | `0` `0` | item ext bit, iE-Extension absent |
    /// | `0` `00000` | DRB-ID (1..32, ...): ext bit, 5-bit value 1-1 |
    /// | `00` | DRBStatusUL CHOICE (3 alternatives): dRBStatusUL12 |
    /// | `0` `00` | DRBStatusUL12 ext bit, both optionals absent |
    /// | `0` `0` | COUNTValueForPDCP-SN12 ext bit, iE-Extensions absent |
    /// | pad, `01 23` | pDCP-SN12 (0..4095): two-octet aligned |
    /// | `00` pad, `45` | hFN (0..1048575): 2-bit octet count 1, aligned octet |
    /// | `00` `0` `0` `0` `0` pad | DRBStatusDL CHOICE, DL12 ext + optional, COUNT ext + optional |
    /// | `04 56`, `00`, `78` | DL SN, octet count, HFN |
    const RAN_STATUS_CONTAINER: [u8; 12] = [
        0x00, 0x00, 0x00, 0x01, 0x23, 0x00, 0x45, 0x00, 0x04, 0x56, 0x00, 0x78,
    ];

    /// The whole DOWNLINK RAN STATUS TRANSFER for AMF UE NGAP ID 1, RAN UE NGAP
    /// ID 2 and that container, derived by hand: CHOICE initiatingMessage `000`
    /// plus pad; procedure code 7; criticality ignore `01` plus pad; open type
    /// length 31; SEQUENCE ext bit plus pad; IE count 3 (two-octet aligned); then each
    /// ProtocolIE-Field: id (two octets), criticality reject `00` + pad, open
    /// type length, value -- AMF-UE-NGAP-ID 1 (3-bit octet count 0, pad, `01`),
    /// RAN-UE-NGAP-ID 2 (2-bit octet count 0, pad, `02`), the container.
    const DOWNLINK_RAN_STATUS: [u8; 35] = [
        0x00, 0x07, 0x40, 0x1F, 0x00, 0x00, 0x03, 0x00, 0x0A, 0x00, 0x02, 0x00, 0x01, 0x00, 0x55,
        0x00, 0x02, 0x00, 0x02, 0x00, 0x54, 0x00, 0x0C, 0x00, 0x00, 0x00, 0x01, 0x23, 0x00, 0x45,
        0x00, 0x04, 0x56, 0x00, 0x78,
    ];

    fn uplink(container: &[u8]) -> Vec<u8> {
        crate::gnb_pdus::uplink_ran_status_transfer(&RanStatusTransfer {
            amf_ue_ngap_id: 1,
            ran_ue_ngap_id: 2,
            container: container.to_vec(),
        })
    }

    fn relay(data: &[u8]) -> RanStatusRelay {
        match decode_uplink_ran_status_transfer_asn1(data) {
            NasTransportDecode::Proceed {
                message,
                error_indication: None,
            } => message,
            other => panic!("expected a clean decode, got {other:?}"),
        }
    }

    /// The relayed DOWNLINK RAN STATUS TRANSFER equals the octets worked out
    /// above and the derivation
    /// ([`crate::amf_pdus::handover::downlink_ran_status_transfer`]) of the
    /// same container.
    #[test]
    fn ran_status_relay_matches_the_worked_and_derived_octets() {
        let relayed = relay(&uplink(&RAN_STATUS_CONTAINER));
        assert_eq!(relayed.amf_ue_ngap_id, 1);
        assert_eq!(relayed.ran_ue_ngap_id, 2);
        let item = &relayed.container.dr_bs_subject_to_status_transfer_list.0[0];
        assert_eq!(item.drb_id.0, 1);
        let downlink = build_downlink_ran_status_transfer_generated(&relayed).expect("encodes");
        assert_eq!(downlink, DOWNLINK_RAN_STATUS);
        assert_eq!(
            crate::amf_pdus::handover::downlink_ran_status_transfer(1, 2, &RAN_STATUS_CONTAINER),
            DOWNLINK_RAN_STATUS
        );
    }

    /// The relay is the derivation across 1..32 DRBs, 12- and 18-bit COUNTs,
    /// with and without a receive-status bitmap: each container (its octets
    /// from the generated codec; the relay carries them verbatim, and past 127
    /// octets in the two-octet length form) read back to its value and
    /// relayed as the derived DOWNLINK RAN STATUS TRANSFER.
    #[test]
    fn ran_status_relay_is_the_derived_octets_across_containers() {
        let mut cases = 0;
        let mut long = false;
        for drbs in [1u8, 2, 7, 32] {
            for sn18 in [false, true] {
                for bitmap in [false, true] {
                    let items =
                        (1..=drbs)
                            .map(|drb| ngap_gen::DRBsSubjectToStatusTransferItem {
                                drb_id: ngap_gen::DRB_ID(drb),
                                drb_status_ul: if sn18 {
                                    ngap_gen::DRBStatusUL::DRBStatusUL18(ngap_gen::DRBStatusUL18 {
                                        ul_count_value: ngap_gen::COUNTValueForPDCP_SN18 {
                                            pdcp_sn18: ngap_gen::COUNTValueForPDCP_SN18PDCP_SN18(
                                                262_143,
                                            ),
                                            hfn_pdcp_sn18:
                                                ngap_gen::COUNTValueForPDCP_SN18HFN_PDCP_SN18(
                                                    u16::from(drb) * 500,
                                                ),
                                            ie_extensions: None,
                                        },
                                        receive_status_of_ul_pdcp_sd_us: bitmap.then(|| {
                                            ngap_gen::DRBStatusUL18ReceiveStatusOfUL_PDCP_SDUs(
                                                low_bits(0x15, 5),
                                            )
                                        }),
                                        ie_extension: None,
                                    })
                                } else {
                                    ngap_gen::DRBStatusUL::DRBStatusUL12(ngap_gen::DRBStatusUL12 {
                                        ul_count_value: ngap_gen::COUNTValueForPDCP_SN12 {
                                            pdcp_sn12: ngap_gen::COUNTValueForPDCP_SN12PDCP_SN12(
                                                u16::from(drb),
                                            ),
                                            hfn_pdcp_sn12:
                                                ngap_gen::COUNTValueForPDCP_SN12HFN_PDCP_SN12(
                                                    1_048_575,
                                                ),
                                            ie_extensions: None,
                                        },
                                        receive_status_of_ul_pdcp_sd_us: bitmap.then(|| {
                                            ngap_gen::DRBStatusUL12ReceiveStatusOfUL_PDCP_SDUs(
                                                low_bits(0x1, 1),
                                            )
                                        }),
                                        ie_extension: None,
                                    })
                                },
                                drb_status_dl: ngap_gen::DRBStatusDL::DRBStatusDL12(
                                    ngap_gen::DRBStatusDL12 {
                                        dl_count_value: ngap_gen::COUNTValueForPDCP_SN12 {
                                            pdcp_sn12: ngap_gen::COUNTValueForPDCP_SN12PDCP_SN12(0),
                                            hfn_pdcp_sn12:
                                                ngap_gen::COUNTValueForPDCP_SN12HFN_PDCP_SN12(0),
                                            ie_extensions: None,
                                        },
                                        ie_extension: None,
                                    },
                                ),
                                ie_extension: None,
                            })
                            .collect();
                    let container = ngap_gen::RANStatusTransfer_TransparentContainer {
                        dr_bs_subject_to_status_transfer_list:
                            ngap_gen::DRBsSubjectToStatusTransferList(items),
                        ie_extensions: None,
                    };
                    let bytes = nextgcore_ngap_gen::encode_contained(&container).expect("encode");
                    let relayed = relay(&uplink(&bytes));
                    assert_eq!(relayed.container, container);
                    long |= bytes.len() >= 128;
                    assert_eq!(
                        build_downlink_ran_status_transfer_generated(&relayed).expect("encodes"),
                        crate::amf_pdus::handover::downlink_ran_status_transfer(1, 2, &bytes),
                        "drbs={drbs} sn18={sn18} bitmap={bitmap}"
                    );
                    cases += 1;
                }
            }
        }
        assert_eq!(cases, 16);
        assert!(long, "a container past 127 octets is in the matrix");
    }

    fn uplink_without(bytes: &[u8], id: u16) -> Vec<u8> {
        let mut pdu = nextgcore_ngap_gen::decode(bytes).expect("decode");
        let ngap_gen::NGAP_PDU::InitiatingMessage(ref mut msg) = pdu else {
            panic!("initiatingMessage");
        };
        let ngap_gen::InitiatingMessageValue::Id_UplinkRANStatusTransfer(ref mut t) = msg.value
        else {
            panic!("Uplink RAN Status Transfer");
        };
        t.protocol_i_es.0.retain(|e| e.id.0 != id);
        nextgcore_ngap_gen::encode(&pdu).expect("encode")
    }

    /// TS 38.413 §10.3.4.2 / §10.3.5 for a Class 2 message with no response.
    #[test]
    fn uplink_ran_status_transfer_follows_ie_criticality() {
        let base = uplink(&RAN_STATUS_CONTAINER);
        assert!(matches!(
            decode_uplink_ran_status_transfer_asn1(&with_unknown_ie(&base, 9999, 0x40)),
            NasTransportDecode::Proceed {
                error_indication: None,
                ..
            }
        ));
        let NasTransportDecode::Proceed {
            error_indication: Some(report),
            ..
        } = decode_uplink_ran_status_transfer_asn1(&with_unknown_ie(&base, 9999, 0x80))
        else {
            panic!("notify must proceed and be reported");
        };
        assert_eq!(
            report.procedure.procedure_code,
            ngap_gen::ID_UPLINK_RAN_STATUS_TRANSFER
        );
        assert!(matches!(
            decode_uplink_ran_status_transfer_asn1(&with_unknown_ie(&base, 9999, 0x00)),
            NasTransportDecode::Reject(_)
        ));
        for id in [
            ngap_gen::ID_AMF_UE_NGAP_ID,
            ngap_gen::ID_RAN_UE_NGAP_ID,
            ngap_gen::ID_RAN_STATUS_TRANSFER_TRANSPARENT_CONTAINER,
        ] {
            let NasTransportDecode::Reject(r) =
                decode_uplink_ran_status_transfer_asn1(&uplink_without(&base, id))
            else {
                panic!("missing {id} must reject");
            };
            assert_eq!(r.diagnostics[0].ie_id, id);
            assert_eq!(
                r.diagnostics[0].type_of_error,
                ngap_gen::TypeOfError::MISSING
            );
        }
        assert!(matches!(
            decode_uplink_ran_status_transfer_asn1(&[0x00, 0x31]),
            NasTransportDecode::Undecodable
        ));
    }
}

#[cfg(test)]
mod path_switch_tests {
    //! #417: PATH SWITCH REQUEST / ACKNOWLEDGE / FAILURE via the generated codec.
    use super::tests::with_unknown_ie;
    use super::*;

    fn caps() -> UeSecurityCapabilities {
        UeSecurityCapabilities {
            nr_encryption_algorithms: 0xE000,
            nr_integrity_algorithms: 0x6000,
            eutra_encryption_algorithms: 0xF000,
            eutra_integrity_algorithms: 0x7001,
        }
    }

    fn request(sessions: u8, failed: u8, cell: u64) -> PathSwitchRequest {
        PathSwitchRequest {
            ran_ue_ngap_id: 0x42,
            source_amf_ue_ngap_id: 0x1_0000_0001,
            user_location_info: UserLocationInformation::Nr {
                nr_cgi_plmn: [0x99, 0xF9, 0x07],
                nr_cell_identity: cell,
                tai_plmn: [0x99, 0xF9, 0x07],
                tai_tac: [0x00, 0x00, 0x07],
                nid: None,
            },
            ue_security_capabilities: caps(),
            pdu_session_list: (1..=sessions)
                .map(|psi| PduSessionResourceSwitchItem {
                    pdu_session_id: psi,
                    transfer: vec![0x00, psi, 0x33],
                })
                .collect(),
            failed_list: (failed > 0).then(|| {
                (20..20 + failed)
                    .map(|psi| PduSessionResourceFailedItem {
                        pdu_session_id: psi,
                        transfer: vec![0x00, psi],
                    })
                    .collect()
            }),
        }
    }

    fn proceed(data: &[u8]) -> (PathSwitchRequestDecoded, Vec<IeDiagnostic>) {
        match decode_path_switch_request_asn1(data) {
            PathSwitchRequestDecode::Proceed { request, notify } => (request, notify),
            other => panic!("expected Proceed, got {other:?}"),
        }
    }

    /// Every Path Switch Request, octets derived by hand
    /// ([`crate::amf_pdus::handover::path_switch_request`]), decodes back to
    /// the values it was derived from: 1..4 sessions × 0..2 failed × NR cell
    /// ids at their 36-bit bounds.
    #[test]
    fn path_switch_request_decodes_the_derived_octets_to_their_values() {
        for sessions in 1..=4 {
            for failed in 0..=2 {
                for cell in [0u64, 1, 0xF_FFFF_FFFF] {
                    let sent = request(sessions, failed, cell);
                    let bytes = crate::amf_pdus::handover::path_switch_request(&sent);
                    let (gen, notify) = proceed(&bytes);
                    assert!(notify.is_empty());
                    assert_eq!(gen.ran_ue_ngap_id, sent.ran_ue_ngap_id);
                    assert_eq!(gen.source_amf_ue_ngap_id, sent.source_amf_ue_ngap_id);
                    assert_eq!(
                        format!("{:?}", gen.user_location_info),
                        format!("{:?}", Some(sent.user_location_info))
                    );
                    assert_eq!(
                        format!("{:?}", gen.ue_security_capabilities),
                        format!("{:?}", Some(sent.ue_security_capabilities))
                    );
                    assert_eq!(
                        gen.pdu_session_list
                            .iter()
                            .map(|s| (s.pdu_session_id, s.transfer.clone()))
                            .collect::<Vec<_>>(),
                        sent.pdu_session_list
                            .iter()
                            .map(|s| (s.pdu_session_id, s.transfer.clone()))
                            .collect::<Vec<_>>()
                    );
                }
            }
        }
    }

    fn without(bytes: &[u8], id: u16) -> Vec<u8> {
        let mut pdu = nextgcore_ngap_gen::decode(bytes).expect("decode");
        let ngap_gen::NGAP_PDU::InitiatingMessage(ref mut msg) = pdu else {
            panic!("initiatingMessage");
        };
        let ngap_gen::InitiatingMessageValue::Id_PathSwitchRequest(ref mut req) = msg.value else {
            panic!("Path Switch Request");
        };
        req.protocol_i_es.0.retain(|e| e.id.0 != id);
        nextgcore_ngap_gen::encode(&pdu).expect("encode")
    }

    /// TS 38.413 §10.3.4.2 / §10.3.5 for a Class 1 initiating message.
    #[test]
    fn path_switch_request_follows_ie_criticality() {
        let base = crate::amf_pdus::handover::path_switch_request(&request(1, 0, 7));
        assert!(proceed(&with_unknown_ie(&base, 9999, 0x40)).1.is_empty());
        let notify = proceed(&with_unknown_ie(&base, 9999, 0x80)).1;
        assert_eq!(notify[0].ie_id, 9999);
        assert_eq!(notify[0].criticality, ngap_gen::Criticality::NOTIFY);
        let PathSwitchRequestDecode::Reject { sessions, report } =
            decode_path_switch_request_asn1(&with_unknown_ie(&base, 9999, 0x00))
        else {
            panic!("reject must reject");
        };
        assert_eq!(sessions, vec![1]);
        assert_eq!(report.amf_ue_ngap_id, Some(0x1_0000_0001));
        assert_eq!(report.ran_ue_ngap_id, Some(0x42));
        assert_eq!(report.diagnostics[0].ie_id, 9999);
        for id in [
            ngap_gen::ID_RAN_UE_NGAP_ID,
            ngap_gen::ID_SOURCE_AMF_UE_NGAP_ID,
            ngap_gen::ID_PDU_SESSION_RESOURCE_TO_BE_SWITCHED_DL_LIST,
        ] {
            let PathSwitchRequestDecode::Reject { report, .. } =
                decode_path_switch_request_asn1(&without(&base, id))
            else {
                panic!("missing {id} must reject");
            };
            assert_eq!(report.diagnostics[0].ie_id, id);
            assert_eq!(
                report.diagnostics[0].type_of_error,
                ngap_gen::TypeOfError::MISSING
            );
        }
        // Mandatory with criticality ignore: absent, the request still proceeds.
        assert!(
            proceed(&without(&base, ngap_gen::ID_USER_LOCATION_INFORMATION))
                .0
                .user_location_info
                .is_none()
        );
        assert!(
            proceed(&without(&base, ngap_gen::ID_UE_SECURITY_CAPABILITIES))
                .0
                .ue_security_capabilities
                .is_none()
        );
        assert!(matches!(
            decode_path_switch_request_asn1(&[0x00, 0x19]),
            PathSwitchRequestDecode::Undecodable
        ));
    }

    pub(super) fn ack(switched: u8, released: u8, caps_on: bool) -> PathSwitchRequestAcknowledge {
        PathSwitchRequestAcknowledge {
            amf_ue_ngap_id: 0x1_0000_0001,
            ran_ue_ngap_id: 0x42,
            ue_security_capabilities: caps_on.then(caps),
            security_context: SecurityContext {
                next_hop_chaining_count: 3,
                next_hop: [0xA5; 32],
            },
            new_security_context: released == 1,
            switched_list: (1..=switched)
                .map(|psi| PduSessionResourceSwitchedItem {
                    pdu_session_id: psi,
                    transfer: vec![0x00, psi, 0x01],
                })
                .collect(),
            released_list: (released > 0).then(|| {
                (10..10 + released)
                    .map(|psi| PduSessionResourceReleasedItem {
                        pdu_session_id: psi,
                        transfer: vec![0x00, 0xE0],
                    })
                    .collect()
            }),
            allowed_nssai: vec![
                SNssai { sst: 1, sd: None },
                SNssai {
                    sst: 2,
                    sd: Some([0, 0, 9]),
                },
            ],
        }
    }

    /// The Acknowledge is the hand derivation
    /// ([`crate::amf_pdus::handover::path_switch_request_acknowledge`])
    /// whenever its switched list is non-empty, with and without notify
    /// Criticality Diagnostics; an empty switched list is not encoded
    /// (SIZE(1..), §8.4.4.3 fails it).
    #[test]
    fn path_switch_request_acknowledge_is_the_derived_octets() {
        let notify = [
            IeDiagnostic {
                ie_id: 9999,
                criticality: ngap_gen::Criticality::NOTIFY,
                type_of_error: ngap_gen::TypeOfError::NOT_UNDERSTOOD,
            },
            IeDiagnostic {
                ie_id: ngap_gen::ID_USER_LOCATION_INFORMATION,
                criticality: ngap_gen::Criticality::NOTIFY,
                type_of_error: ngap_gen::TypeOfError::MISSING,
            },
        ];
        for switched in 1..=4 {
            for released in 0..=2 {
                for caps_on in [false, true] {
                    for reported in [&notify[..0], &notify[..1], &notify[..]] {
                        let msg = ack(switched, released, caps_on);
                        assert_eq!(
                            build_path_switch_request_acknowledge_generated(&msg, reported),
                            Some(crate::amf_pdus::handover::path_switch_request_acknowledge(
                                &msg, reported
                            )),
                            "switched={switched} released={released} caps={caps_on} {reported:?}"
                        );
                    }
                }
            }
        }
        assert_eq!(
            build_path_switch_request_acknowledge_generated(&ack(0, 1, true), &[]),
            None
        );
        let notified = build_path_switch_request_acknowledge_generated(
            &ack(1, 0, true),
            &[IeDiagnostic {
                ie_id: 9999,
                criticality: ngap_gen::Criticality::NOTIFY,
                type_of_error: ngap_gen::TypeOfError::NOT_UNDERSTOOD,
            }],
        )
        .expect("encodes");
        let ngap_gen::NGAP_PDU::SuccessfulOutcome(ngap_gen::SuccessfulOutcome {
            value: ngap_gen::SuccessfulOutcomeValue::Id_PathSwitchRequest(a),
            ..
        }) = nextgcore_ngap_gen::decode(&notified).expect("decodes")
        else {
            panic!("PathSwitchRequestAcknowledge");
        };
        assert!(a.protocol_i_es.0.iter().any(|e| matches!(
            &e.value,
            ngap_gen::PathSwitchRequestAcknowledgeProtocolIEs_EntryValue::Id_CriticalityDiagnostics(d)
                if d.i_es_criticality_diagnostics.as_ref().is_some_and(|l| l.0[0].ie_id.0 == 9999)
        )));
    }

    /// The Failure is the hand derivation
    /// ([`crate::amf_pdus::handover::path_switch_request_failure`]) for a
    /// non-empty released list, with and without diagnostics; with no session
    /// to release it is not encoded (the list is mandatory, SIZE(1..)).
    #[test]
    fn path_switch_request_failure_is_the_derived_octets() {
        let diag = [IeDiagnostic {
            ie_id: 9999,
            criticality: ngap_gen::Criticality::REJECT,
            type_of_error: ngap_gen::TypeOfError::NOT_UNDERSTOOD,
        }];
        for released in 1..=3u8 {
            for with_diag in [false, true] {
                let items: Vec<_> = (1..=released)
                    .map(|psi| PduSessionResourceReleasedItem {
                        pdu_session_id: psi,
                        transfer: path_switch_unsuccessful_transfer(Cause::RadioNetwork(
                            CauseRadioNetwork::UnknownLocalUeNgapId,
                        ))
                        .expect("transfer"),
                    })
                    .collect();
                let diagnostics: &[IeDiagnostic] = if with_diag { &diag } else { &[] };
                let derived = crate::amf_pdus::handover::path_switch_request_failure(
                    0x1_0000_0001,
                    0x42,
                    &items,
                    diagnostics,
                );
                assert_eq!(
                    build_path_switch_request_failure_generated(
                        0x1_0000_0001,
                        0x42,
                        &items,
                        diagnostics
                    )
                    .as_deref(),
                    Some(derived.as_slice()),
                    "released={released} diag={with_diag}"
                );
            }
        }
        assert_eq!(
            build_path_switch_request_failure_generated(1, 2, &[], &[]),
            None
        );
    }

    /// PathSwitchRequestUnsuccessfulTransfer { radioNetwork:
    /// unknown-local-UE-NGAP-ID (14) }, derived by hand from X.691: SEQUENCE
    /// extension bit `0`, iE-Extensions absent `0`; Cause CHOICE of six
    /// alternatives, radioNetwork `000`; CauseRadioNetwork extension bit `0`,
    /// value 14 of the 45-value root in 6 bits `001110`; padded:
    /// `0000 0000 1110 0000`.
    #[test]
    fn unsuccessful_transfer_matches_hand_derived() {
        assert_eq!(
            path_switch_unsuccessful_transfer(Cause::RadioNetwork(
                CauseRadioNetwork::UnknownLocalUeNgapId
            )),
            Some(vec![0x00, 0xE0])
        );
    }
}

#[cfg(test)]
mod ran_configuration_update_tests {
    //! #417: RAN CONFIGURATION UPDATE / ACKNOWLEDGE / FAILURE via the generated codec.
    use super::tests::with_unknown_ie;
    use super::*;

    fn ta(tac: [u8; 3], slices: Vec<SNssai>) -> SupportedTaItem {
        SupportedTaItem {
            tac,
            broadcast_plmn_list: vec![BroadcastPlmnItem {
                plmn_identity: [0x99, 0xF9, 0x07],
                tai_slice_support_list: slices,
            }],
        }
    }

    fn update(name: Option<&str>, tas: Option<Vec<SupportedTaItem>>) -> RanConfigurationUpdate {
        RanConfigurationUpdate {
            ran_node_name: name.map(str::to_string),
            supported_ta_list: tas,
            default_paging_drx: Some(PagingDrx::V64),
            global_ran_node_id: None,
        }
    }

    fn proceed(data: &[u8]) -> (RanConfigurationUpdateDecoded, Vec<IeDiagnostic>) {
        match decode_ran_configuration_update_asn1(data) {
            RanConfigurationUpdateDecode::Proceed { update, notify } => (update, notify),
            other => panic!("expected Proceed, got {other:?}"),
        }
    }

    /// Every update, octets derived by hand
    /// ([`crate::gnb_pdus::ran_configuration_update`]), decodes back to the
    /// name and the Supported TA List it was derived from: TAC as 3 octets
    /// big-endian, PLMN, SST, and an SD of 0xFFFFFF stored as absent ("no SD",
    /// TS 23.003 §28.4.2).
    #[test]
    fn ran_configuration_update_decodes_the_derived_octets_to_their_values() {
        let lists = [
            None,
            Some(vec![ta([0, 0, 1], vec![SNssai { sst: 1, sd: None }])]),
            Some(vec![
                ta(
                    [0x01, 0x02, 0x03],
                    vec![
                        SNssai {
                            sst: 1,
                            sd: Some([0, 0, 0xAB]),
                        },
                        SNssai {
                            sst: 2,
                            sd: Some([0xFF, 0xFF, 0xFF]),
                        },
                        SNssai { sst: 3, sd: None },
                    ],
                ),
                ta(
                    [0xFF, 0xFF, 0xFF],
                    vec![SNssai {
                        sst: 255,
                        sd: Some([0xFF, 0xFF, 0xFE]),
                    }],
                ),
            ]),
        ];
        for name in [None, Some("gnb-renamed")] {
            for list in &lists {
                let sent = update(name, list.clone());
                let bytes = crate::gnb_pdus::ran_configuration_update(&sent);
                let (gen, notify) = proceed(&bytes);
                assert!(notify.is_empty());
                assert_eq!(gen.ran_node_name, sent.ran_node_name);
                let expected = sent.supported_ta_list.as_ref().map(|items| {
                    items
                        .iter()
                        .map(|item| {
                            (
                                u32::from(item.tac[0]) << 16
                                    | u32::from(item.tac[1]) << 8
                                    | u32::from(item.tac[2]),
                                item.broadcast_plmn_list
                                    .iter()
                                    .map(|bp| {
                                        bp.tai_slice_support_list
                                            .iter()
                                            .map(|s| {
                                                (
                                                    s.sst,
                                                    s.sd.map(|sd| {
                                                        u32::from(sd[0]) << 16
                                                            | u32::from(sd[1]) << 8
                                                            | u32::from(sd[2])
                                                    })
                                                    .filter(|sd| *sd != 0x00FF_FFFF),
                                                )
                                            })
                                            .collect::<Vec<_>>()
                                    })
                                    .collect::<Vec<_>>(),
                            )
                        })
                        .collect::<Vec<_>>()
                });
                let got = gen.supported_ta_list.as_ref().map(|tas| {
                    tas.iter()
                        .map(|t| {
                            (
                                t.tac,
                                t.bplmn_list
                                    .iter()
                                    .map(|bp| {
                                        assert_eq!(
                                            bp.plmn_id,
                                            crate::context::PlmnId::from_ran_octets([
                                                0x99, 0xF9, 0x07
                                            ])
                                        );
                                        bp.s_nssai.iter().map(|s| (s.sst, s.sd)).collect::<Vec<_>>()
                                    })
                                    .collect::<Vec<_>>(),
                            )
                        })
                        .collect::<Vec<_>>()
                });
                assert_eq!(got, expected, "name={name:?}");
            }
        }
    }

    /// TS 38.413 §10.3.4.2 for a Class 1 initiating message whose IEs are all optional.
    #[test]
    fn ran_configuration_update_follows_ie_criticality() {
        let base = crate::gnb_pdus::ran_configuration_update(&update(Some("g"), None));
        assert!(proceed(&with_unknown_ie(&base, 9999, 0x40)).1.is_empty());
        assert_eq!(
            proceed(&with_unknown_ie(&base, 9999, 0x80)).1[0].ie_id,
            9999
        );
        let RanConfigurationUpdateDecode::Reject(diag) =
            decode_ran_configuration_update_asn1(&with_unknown_ie(&base, 9999, 0x00))
        else {
            panic!("reject must reject");
        };
        assert_eq!(diag[0].ie_id, 9999);
        assert_eq!(diag[0].criticality, ngap_gen::Criticality::REJECT);
        assert!(matches!(
            decode_ran_configuration_update_asn1(&[0x00, 0x23, 0x00]),
            RanConfigurationUpdateDecode::Undecodable
        ));
    }

    /// The empty acknowledge, derived by hand from X.691: successfulOutcome
    /// (CHOICE extension bit `0`, index 1 `01`) + pad `20`; procedure code 35
    /// `23`; criticality reject `00` + pad; open type length 3; SEQUENCE
    /// extension bit + pad `00`; IE count 0 `00 00`. With notify diagnostics,
    /// the derivation
    /// ([`crate::amf_pdus::handover::ran_configuration_update_acknowledge`])
    /// for one and for two reported IEs.
    #[test]
    fn ran_configuration_update_acknowledge_is_the_derived_octets() {
        let generated = build_ran_configuration_update_acknowledge_generated(&[]).expect("encodes");
        assert_eq!(generated, [0x20, 0x23, 0x00, 0x03, 0x00, 0x00, 0x00]);
        let notify = [
            IeDiagnostic {
                ie_id: 9999,
                criticality: ngap_gen::Criticality::NOTIFY,
                type_of_error: ngap_gen::TypeOfError::NOT_UNDERSTOOD,
            },
            IeDiagnostic {
                ie_id: 0,
                criticality: ngap_gen::Criticality::NOTIFY,
                type_of_error: ngap_gen::TypeOfError::NOT_UNDERSTOOD,
            },
        ];
        for reported in [&notify[..1], &notify[..]] {
            assert_eq!(
                build_ran_configuration_update_acknowledge_generated(reported),
                Some(crate::amf_pdus::handover::ran_configuration_update_acknowledge(reported))
            );
        }
    }

    /// The Failure is the hand derivation
    /// ([`crate::amf_pdus::handover::ran_configuration_update_failure`])
    /// across cause groups, Time to Wait and diagnostics.
    #[test]
    fn ran_configuration_update_failure_is_the_derived_octets() {
        let diag = [IeDiagnostic {
            ie_id: 9999,
            criticality: ngap_gen::Criticality::REJECT,
            type_of_error: ngap_gen::TypeOfError::NOT_UNDERSTOOD,
        }];
        for cause in [
            Cause::Protocol(CauseProtocol::AbstractSyntaxErrorReject),
            Cause::Protocol(CauseProtocol::TransferSyntaxError),
            Cause::Misc(CauseMisc::Unspecified),
            Cause::RadioNetwork(CauseRadioNetwork::Unspecified),
        ] {
            for ttw in [None, Some(TimeToWait::V1s), Some(TimeToWait::V60s)] {
                for with_diag in [false, true] {
                    let diagnostics: &[IeDiagnostic] = if with_diag { &diag } else { &[] };
                    let derived = crate::amf_pdus::handover::ran_configuration_update_failure(
                        &cause,
                        ttw,
                        diagnostics,
                    );
                    assert_eq!(
                        build_ran_configuration_update_failure_generated(
                            cause,
                            ttw.map(|t| t as u8),
                            diagnostics
                        )
                        .as_deref(),
                        Some(derived.as_slice()),
                        "{cause:?} {ttw:?} {with_diag}"
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod error_indication_tests {
    //! #417: ERROR INDICATION, built and decoded by the generated codec.
    use super::tests::with_unknown_ie;
    use super::*;

    /// Every value of the domain Cause, in every group.
    fn every_domain_cause() -> Vec<Cause> {
        let mut causes = Vec::new();
        for v in 0..=255i64 {
            if let Ok(c) = CauseRadioNetwork::try_from(v) {
                causes.push(Cause::RadioNetwork(c));
            }
            if let Ok(c) = CauseProtocol::try_from(v) {
                causes.push(Cause::Protocol(c));
            }
            if let Ok(c) = CauseMisc::try_from(v) {
                causes.push(Cause::Misc(c));
            }
        }
        causes.extend([
            Cause::Transport(CauseTransport::TransportResourceUnavailable),
            Cause::Transport(CauseTransport::Unspecified),
            Cause::Nas(CauseNas::NormalRelease),
            Cause::Nas(CauseNas::AuthenticationFailure),
            Cause::Nas(CauseNas::Deregister),
            Cause::Nas(CauseNas::Unspecified),
            Cause::Nas(CauseNas::UeNotInPlmnServingArea),
        ]);
        causes
    }

    const AMF_IDS: [Option<u64>; 5] = [None, Some(0), Some(255), Some(65_536), Some((1 << 40) - 1)];
    const RAN_IDS: [Option<u32>; 4] = [None, Some(0), Some(256), Some(u32::MAX)];

    /// The generated builder is the hand derivation
    /// ([`crate::amf_pdus::handover::error_indication`]) for every Cause and
    /// both UE NGAP IDs at each APER length, present or not. The derivation
    /// numbers each Cause by its NAME in the vendored ASN.1, so this also pins
    /// the domain-to-wire Cause mapping, extension values included.
    #[test]
    fn error_indication_is_the_derived_octets() {
        use crate::amf_pdus::handover as d;
        let causes = every_domain_cause();
        assert!(causes.len() > 60, "{} causes", causes.len());
        for cause in causes {
            for amf in AMF_IDS {
                for ran in RAN_IDS {
                    let generated =
                        build_error_indication_generated(amf, ran, generated_cause(cause))
                            .expect("generated");
                    assert_eq!(
                        generated,
                        d::error_indication(amf, ran, Some(d::cause(&cause)), None),
                        "{cause:?} {amf:?} {ran:?}"
                    );
                }
            }
        }
    }

    /// The generated decode reads every derived Error Indication back to the
    /// values it was derived from: each Cause (as the vendored ASN.1 numbers
    /// it) with both UE NGAP IDs at each APER length; the diagnostics-only
    /// report `build_criticality_error_indication_asn1` sends (whose bytes are
    /// also checked against the derivation); and the empty indication.
    #[test]
    fn error_indication_decodes_the_derived_octets_to_their_values() {
        use crate::amf_pdus::handover as d;
        let mut cases: Vec<(Vec<u8>, ErrorIndicationReceived)> = Vec::new();
        for cause in every_domain_cause() {
            for amf in AMF_IDS {
                for ran in RAN_IDS {
                    cases.push((
                        d::error_indication(amf, ran, Some(d::cause(&cause)), None),
                        ErrorIndicationReceived {
                            amf_ue_ngap_id: amf,
                            ran_ue_ngap_id: ran,
                            cause: Some(d::asn1_generated_cause(&cause)),
                            criticality_diagnostics: None,
                        },
                    ));
                }
            }
        }
        let diagnostics = vec![
            IeDiagnostic {
                ie_id: 4_000,
                criticality: ngap_gen::Criticality::REJECT,
                type_of_error: ngap_gen::TypeOfError::NOT_UNDERSTOOD,
            },
            IeDiagnostic {
                ie_id: ngap_gen::ID_CAUSE,
                criticality: ngap_gen::Criticality::IGNORE,
                type_of_error: ngap_gen::TypeOfError::MISSING,
            },
        ];
        for (amf, ran) in [(None, None), (Some(7), Some(8))] {
            for cause_protocol in [
                ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_REJECT,
                ngap_gen::CauseProtocol::ABSTRACT_SYNTAX_ERROR_IGNORE_AND_NOTIFY,
            ] {
                let cause = ngap_gen::Cause::Protocol(ngap_gen::CauseProtocol(cause_protocol));
                let derived = d::error_indication(
                    amf,
                    ran,
                    Some(d::generated_cause(&cause)),
                    Some(d::criticality_diagnostics(
                        Some((
                            ngap_gen::ID_UE_CONTEXT_RELEASE_REQUEST,
                            0,
                            ngap_gen::Criticality::IGNORE,
                        )),
                        &diagnostics,
                    )),
                );
                assert_eq!(
                    build_criticality_error_indication_asn1(&CriticalityErrorIndication {
                        amf_ue_ngap_id: amf,
                        ran_ue_ngap_id: ran,
                        cause_protocol,
                        procedure: ReportedProcedure {
                            procedure_code: ngap_gen::ID_UE_CONTEXT_RELEASE_REQUEST,
                            triggering_message: 0,
                            procedure_criticality: ngap_gen::Criticality::IGNORE,
                        },
                        diagnostics: diagnostics.clone(),
                    }),
                    Some(derived.clone())
                );
                cases.push((
                    derived,
                    ErrorIndicationReceived {
                        amf_ue_ngap_id: amf,
                        ran_ue_ngap_id: ran,
                        cause: Some(cause),
                        criticality_diagnostics: Some(ngap_gen::CriticalityDiagnostics {
                            procedure_code: Some(ngap_gen::ProcedureCode(
                                ngap_gen::ID_UE_CONTEXT_RELEASE_REQUEST,
                            )),
                            triggering_message: Some(ngap_gen::TriggeringMessage(0)),
                            procedure_criticality: Some(ngap_gen::Criticality(
                                ngap_gen::Criticality::IGNORE,
                            )),
                            i_es_criticality_diagnostics: Some(
                                ngap_gen::CriticalityDiagnostics_IE_List(
                                    diagnostics
                                        .iter()
                                        .map(|x| ngap_gen::CriticalityDiagnostics_IE_Item {
                                            ie_criticality: ngap_gen::Criticality(x.criticality),
                                            ie_id: ngap_gen::ProtocolIE_ID(x.ie_id),
                                            type_of_error: ngap_gen::TypeOfError(x.type_of_error),
                                            ie_extensions: None,
                                        })
                                        .collect(),
                                ),
                            ),
                            ie_extensions: None,
                        }),
                    },
                ));
            }
        }
        cases.push((
            d::error_indication(None, None, None, None),
            ErrorIndicationReceived {
                amf_ue_ngap_id: None,
                ran_ue_ngap_id: None,
                cause: None,
                criticality_diagnostics: None,
            },
        ));
        for (pdu, expected) in cases {
            assert_eq!(
                decode_error_indication_asn1(&pdu),
                Some(expected),
                "{pdu:02x?}"
            );
        }
    }

    /// TS 38.413 §9.2.6.13, derived by hand (X.691 ALIGNED): initiatingMessage
    /// `00`, procedureCode 9 `09`, criticality ignore `40`, open-type length 20;
    /// extension bit + 3 IEs `00 00 03`; AMF-UE-NGAP-ID 10 ignore, length 2,
    /// one-octet length determinant 0 then `01`; RAN-UE-NGAP-ID 85 ignore,
    /// length 2, `00 02`; Cause 15 ignore, length 1: the Cause CHOICE has six
    /// alternatives and no extension marker (its extension is the
    /// choice-Extensions alternative), so protocol is index 3 in three bits
    /// (`011`), then CauseProtocol's extension bit 0 and transfer-syntax-error 0
    /// of 7 in three bits (`000`), padded: `0110 0000` = `60`.
    const UE_ERROR_INDICATION: [u8; 24] = [
        0x00, 0x09, 0x40, 0x14, 0x00, 0x00, 0x03, 0x00, 0x0A, 0x40, 0x02, 0x00, 0x01, 0x00, 0x55,
        0x40, 0x02, 0x00, 0x02, 0x00, 0x0F, 0x40, 0x01, 0x60,
    ];

    /// Non-UE-associated, message-not-compatible-with-receiver-state (3):
    /// `011 0 011 0` = `66`; 1 IE, open-type length 8.
    const NON_UE_ERROR_INDICATION: [u8; 12] = [
        0x00, 0x09, 0x40, 0x08, 0x00, 0x00, 0x01, 0x00, 0x0F, 0x40, 0x01, 0x66,
    ];

    fn protocol(v: u8) -> ngap_gen::Cause {
        ngap_gen::Cause::Protocol(ngap_gen::CauseProtocol(v))
    }

    #[test]
    fn error_indication_golden_bytes() {
        use crate::amf_pdus::handover as d;
        assert_eq!(
            d::error_indication(
                Some(1),
                Some(2),
                Some(d::cause(&Cause::Protocol(
                    CauseProtocol::TransferSyntaxError
                ))),
                None
            ),
            UE_ERROR_INDICATION
        );
        assert_eq!(
            d::error_indication(
                None,
                None,
                Some(d::cause(&Cause::Protocol(
                    CauseProtocol::MessageNotCompatibleWithReceiverState
                ))),
                None
            ),
            NON_UE_ERROR_INDICATION
        );

        assert_eq!(
            build_error_indication_generated(
                Some(1),
                Some(2),
                protocol(ngap_gen::CauseProtocol::TRANSFER_SYNTAX_ERROR)
            )
            .expect("build"),
            UE_ERROR_INDICATION
        );
        assert_eq!(
            build_error_indication_generated(
                None,
                None,
                protocol(ngap_gen::CauseProtocol::MESSAGE_NOT_COMPATIBLE_WITH_RECEIVER_STATE)
            )
            .expect("build"),
            NON_UE_ERROR_INDICATION
        );
        assert_eq!(
            decode_error_indication_asn1(&UE_ERROR_INDICATION),
            Some(ErrorIndicationReceived {
                amf_ue_ngap_id: Some(1),
                ran_ue_ngap_id: Some(2),
                cause: Some(protocol(ngap_gen::CauseProtocol::TRANSFER_SYNTAX_ERROR)),
                criticality_diagnostics: None,
            })
        );
    }

    /// §10.6: a not-comprehended IE in an Error Indication -- even one marked
    /// reject -- gets local handling, so the rest of the indication still
    /// decodes and nothing is reported back.
    #[test]
    fn a_not_comprehended_ie_in_an_error_indication_is_skipped() {
        for criticality in [
            ngap_gen::Criticality::REJECT,
            ngap_gen::Criticality::IGNORE,
            ngap_gen::Criticality::NOTIFY,
        ] {
            let spliced = with_unknown_ie(&UE_ERROR_INDICATION, 4_000, criticality << 6);
            assert_eq!(
                decode_error_indication_asn1(&spliced),
                decode_error_indication_asn1(&UE_ERROR_INDICATION),
                "criticality {criticality}"
            );
        }
    }

    /// An indication with neither Cause nor Criticality Diagnostics breaks
    /// §8.7.5.2 but still decodes, so the handler can log it; truncations and a
    /// different message do not decode.
    #[test]
    fn error_indication_decode_edges() {
        let empty = encode_error_indication(None, None, None, None).expect("empty");
        assert_eq!(empty, [0x00, 0x09, 0x40, 0x03, 0x00, 0x00, 0x00]);
        assert_eq!(
            decode_error_indication_asn1(&empty),
            Some(ErrorIndicationReceived {
                amf_ue_ngap_id: None,
                ran_ue_ngap_id: None,
                cause: None,
                criticality_diagnostics: None,
            })
        );
        for len in 0..UE_ERROR_INDICATION.len() {
            assert_eq!(
                decode_error_indication_asn1(&UE_ERROR_INDICATION[..len]),
                None,
                "prefix of {len}"
            );
        }
        let ack = build_ran_configuration_update_acknowledge_generated(&[]).expect("ack");
        assert_eq!(decode_error_indication_asn1(&ack), None);
    }
}

/// #417: the last production NGAP paths moved off the hand-written codec --
/// PWS, uplink NRPPa, PDU Session Resource Notify and the any-procedure UE ID
/// lookup. Byte vectors are derived by hand from X.691 APER and TS 38.413 §9.
#[cfg(test)]
pub(crate) mod generated_remnant_tests {
    use super::*;
    use bitvec::prelude::*;

    /// UPLINK UE-ASSOCIATED NRPPA TRANSPORT (procedure 50 = `0x32`, §9.2.9.2):
    /// `00` initiatingMessage, `32`, `40` ignore, `1F` length; `00` extension
    /// bit, `00 04` four IEs; AMF-UE-NGAP-ID 42, RAN-UE-NGAP-ID 7, RoutingID
    /// `00 01`, NRPPa-PDU `AA BB CC DD`, each `id 00 len value`.
    const UL_UE: [u8; 35] = [
        0x00, 0x32, 0x40, 0x1F, 0x00, 0x00, 0x04, 0x00, 0x0A, 0x00, 0x02, 0x00, 0x2A, 0x00, 0x55,
        0x00, 0x02, 0x00, 0x07, 0x00, 0x59, 0x00, 0x03, 0x02, 0x00, 0x01, 0x00, 0x2E, 0x00, 0x05,
        0x04, 0xAA, 0xBB, 0xCC, 0xDD,
    ];

    /// The same PDU without its RoutingID IE (three IEs, value length 24).
    const UL_UE_NO_ROUTING: [u8; 28] = [
        0x00, 0x32, 0x40, 0x18, 0x00, 0x00, 0x03, 0x00, 0x0A, 0x00, 0x02, 0x00, 0x2A, 0x00, 0x55,
        0x00, 0x02, 0x00, 0x07, 0x00, 0x2E, 0x00, 0x05, 0x04, 0xAA, 0xBB, 0xCC, 0xDD,
    ];

    /// PDU SESSION RESOURCE NOTIFY (procedure 30 = `0x1E`, §9.2.1.16): UE IDs
    /// 42/7 and a one-item Notify List (IE 66): count `00`, item bits `00`
    /// (extension, iE-Extensions absent), PDU Session ID `05`, transfer
    /// `02 AB CD`.
    const NOTIFY: [u8; 29] = [
        0x00, 0x1E, 0x40, 0x19, 0x00, 0x00, 0x03, 0x00, 0x0A, 0x00, 0x02, 0x00, 0x2A, 0x00, 0x55,
        0x00, 0x02, 0x00, 0x07, 0x00, 0x42, 0x00, 0x06, 0x00, 0x00, 0x05, 0x02, 0xAB, 0xCD,
    ];

    /// WRITE-REPLACE WARNING RESPONSE (successfulOutcome `20`, procedure 51 =
    /// `0x33`, criticality reject `00`, §9.2.8.2): Message Identifier `12 34`
    /// (IE 35) and Serial Number `56 78` (IE 95), each a fixed 16-bit BIT
    /// STRING (two octets, no length).
    const WRW_RESPONSE: [u8; 19] = [
        0x20, 0x33, 0x00, 0x0F, 0x00, 0x00, 0x02, 0x00, 0x23, 0x00, 0x02, 0x12, 0x34, 0x00, 0x5F,
        0x00, 0x02, 0x56, 0x78,
    ];

    /// A WRITE-REPLACE WARNING RESPONSE carrying a one-cell NR Broadcast
    /// Completed Area List, derived by hand: IE 13 (criticality ignore `40`,
    /// length 12) = CHOICE index 3 (cellIDBroadcastNR) in 3 bits, padded
    /// (`60`; NGAP CHOICEs carry no extension bit), count-1 `00 00` (SIZE
    /// 1..65535), item and NR-CGI extension/optional bits `00`, PLMN, then the
    /// 36-bit NR Cell Identity left-aligned in 5 octets.
    ///
    /// The hand-written builder wrote the CHOICE with an extension bit (`30`),
    /// and its parser read it the same way, so a conformant gNB's response
    /// with an area list was undecodable on main.
    pub(crate) fn wrw_response_with_nr_cell(
        mid: u16,
        sn: u16,
        plmn: [u8; 3],
        cell: u64,
    ) -> Vec<u8> {
        let c = (cell & 0xF_FFFF_FFFF) << 4;
        let mut v = vec![
            0x20, 0x33, 0x00, 0x1F, 0x00, 0x00, 0x03, 0x00, 0x23, 0x00, 0x02,
        ];
        v.extend_from_slice(&mid.to_be_bytes());
        v.extend_from_slice(&[0x00, 0x5F, 0x00, 0x02]);
        v.extend_from_slice(&sn.to_be_bytes());
        v.extend_from_slice(&[0x00, 0x0D, 0x40, 0x0C, 0x60, 0x00, 0x00, 0x00]);
        v.extend_from_slice(&plmn);
        v.extend_from_slice(&c.to_be_bytes()[3..8]);
        v
    }

    #[test]
    fn a_conformant_nr_completed_area_list_decodes() {
        let pdu = wrw_response_with_nr_cell(0x1112, 0x3031, [0x00, 0xF1, 0x10], 0x399);
        let NasTransportDecode::Proceed { message, .. } = decode_pws_response_asn1(&pdu) else {
            panic!("a conformant response must decode");
        };
        assert!(message.has_area_list);
        assert_eq!(
            (message.message_identifier, message.serial_number),
            (0x1112, 0x3031)
        );
    }

    #[test]
    fn the_ue_ids_are_found_in_any_procedure() {
        assert_eq!(extract_amf_ue_ngap_id(&UL_UE), Some(42));
        assert_eq!(extract_ran_ue_ngap_id(&UL_UE), Some(7));
        // A procedure code the schema does not define: the framing walk still
        // finds the IDs, which is the #447 case.
        let mut unknown = UL_UE;
        unknown[1] = 0xF0;
        assert!(nextgcore_ngap_gen::decode(&unknown).is_err());
        assert_eq!(extract_amf_ue_ngap_id(&unknown), Some(42));
        assert_eq!(extract_ran_ue_ngap_id(&unknown), Some(7));
        // Truncation and a non-UE-associated message yield nothing.
        for n in 0..UL_UE.len() - 4 {
            assert_eq!(extract_ran_ue_ngap_id(&UL_UE[..n]), None, "prefix {n}");
        }
        assert_eq!(extract_amf_ue_ngap_id(&WRW_RESPONSE), None);
    }

    #[test]
    fn an_uplink_ue_nrppa_transport_decodes_its_routing_id_and_pdu() {
        let NasTransportDecode::Proceed {
            message,
            error_indication: None,
        } = decode_uplink_nrppa_transport_asn1(&UL_UE, true)
        else {
            panic!("expected Proceed");
        };
        assert_eq!(message.amf_ue_ngap_id, Some(42));
        assert_eq!(message.ran_ue_ngap_id, Some(7));
        assert_eq!(message.routing_id, vec![0x00, 0x01]);
        assert_eq!(message.nrppa_pdu, vec![0xAA, 0xBB, 0xCC, 0xDD]);
    }

    #[test]
    fn an_uplink_nrppa_transport_without_its_routing_id_is_rejected() {
        let NasTransportDecode::Reject(report) =
            decode_uplink_nrppa_transport_asn1(&UL_UE_NO_ROUTING, true)
        else {
            panic!("expected Reject");
        };
        assert_eq!(report.amf_ue_ngap_id, Some(42));
        assert_eq!(
            report.procedure.procedure_code,
            ngap_gen::ID_UPLINK_UE_ASSOCIATED_NRP_PA_TRANSPORT
        );
        assert_eq!(
            report
                .diagnostics
                .iter()
                .map(|d| d.ie_id)
                .collect::<Vec<_>>(),
            vec![ngap_gen::ID_ROUTING_ID]
        );
    }

    #[test]
    fn a_pdu_session_resource_notify_decodes_its_lists() {
        let NasTransportDecode::Proceed {
            message,
            error_indication: None,
        } = decode_pdu_session_resource_notify_asn1(&NOTIFY)
        else {
            panic!("expected Proceed");
        };
        assert_eq!((message.amf_ue_ngap_id, message.ran_ue_ngap_id), (42, 7));
        assert_eq!(message.notify_list.len(), 1);
        assert_eq!(message.notify_list[0].pdu_session_id, 5);
        assert_eq!(message.notify_list[0].transfer, vec![0xAB, 0xCD]);
        assert!(message.released_list.is_empty());
        // Without the AMF UE NGAP ID (criticality reject) it is rejected:
        // two IEs, value length 19.
        let missing = [
            0x00, 0x1E, 0x40, 0x13, 0x00, 0x00, 0x02, 0x00, 0x55, 0x00, 0x02, 0x00, 0x07, 0x00,
            0x42, 0x00, 0x06, 0x00, 0x00, 0x05, 0x02, 0xAB, 0xCD,
        ];
        let NasTransportDecode::Reject(report) = decode_pdu_session_resource_notify_asn1(&missing)
        else {
            panic!("expected Reject");
        };
        assert_eq!(
            report
                .diagnostics
                .iter()
                .map(|d| d.ie_id)
                .collect::<Vec<_>>(),
            vec![ngap_gen::ID_AMF_UE_NGAP_ID]
        );
        assert!(matches!(
            decode_pdu_session_resource_notify_asn1(&UL_UE),
            NasTransportDecode::Undecodable
        ));
    }

    #[test]
    fn a_write_replace_warning_response_yields_its_identifiers() {
        let NasTransportDecode::Proceed {
            message,
            error_indication: None,
        } = decode_pws_response_asn1(&WRW_RESPONSE)
        else {
            panic!("expected Proceed");
        };
        assert_eq!(
            message,
            PwsResponse {
                message_identifier: 0x1234,
                serial_number: 0x5678,
                has_area_list: false
            }
        );
        // The Serial Number dropped: count 1, value length 9.
        let missing = [
            0x20, 0x33, 0x00, 0x09, 0x00, 0x00, 0x01, 0x00, 0x23, 0x00, 0x02, 0x12, 0x34,
        ];
        let NasTransportDecode::Reject(report) = decode_pws_response_asn1(&missing) else {
            panic!("expected Reject");
        };
        assert_eq!(
            report
                .diagnostics
                .iter()
                .map(|d| d.ie_id)
                .collect::<Vec<_>>(),
            vec![ngap_gen::ID_SERIAL_NUMBER]
        );
    }

    fn bits16(v: u16) -> BitVec<u8, Msb0> {
        BitVec::from_vec(v.to_be_bytes().to_vec())
    }

    #[test]
    fn a_cbcf_pws_container_is_validated_and_its_identifiers_lifted() {
        use ngap_gen::WriteReplaceWarningRequestProtocolIEs_EntryValue as Ie;
        let entry = |id, value| ngap_gen::WriteReplaceWarningRequestProtocolIEs_Entry {
            id: ngap_gen::ProtocolIE_ID(id),
            criticality: ngap_gen::Criticality(ngap_gen::Criticality::REJECT),
            value,
        };
        let pdu = ngap_gen::NGAP_PDU::InitiatingMessage(ngap_gen::InitiatingMessage {
            procedure_code: ngap_gen::ProcedureCode(ngap_gen::ID_WRITE_REPLACE_WARNING),
            criticality: ngap_gen::Criticality(ngap_gen::Criticality::REJECT),
            value: ngap_gen::InitiatingMessageValue::Id_WriteReplaceWarning(
                ngap_gen::WriteReplaceWarningRequest {
                    protocol_i_es: ngap_gen::WriteReplaceWarningRequestProtocolIEs(vec![
                        entry(
                            ngap_gen::ID_MESSAGE_IDENTIFIER,
                            Ie::Id_MessageIdentifier(ngap_gen::MessageIdentifier(bits16(0x1112))),
                        ),
                        entry(
                            ngap_gen::ID_SERIAL_NUMBER,
                            Ie::Id_SerialNumber(ngap_gen::SerialNumber(bits16(0x3031))),
                        ),
                    ]),
                },
            ),
        });
        let bytes = nextgcore_ngap_gen::encode(&pdu).expect("encode");
        assert_eq!(
            pws_request_ids_asn1(&bytes),
            Ok(PwsRequestIds {
                procedure_code: ngap_gen::ID_WRITE_REPLACE_WARNING,
                message_identifier: 0x1112,
                serial_number: 0x3031,
            })
        );
        assert!(
            pws_request_ids_asn1(&UL_UE).is_err(),
            "an NRPPa transport is not a PWS request"
        );
        assert!(
            pws_request_ids_asn1(&bytes[..bytes.len() - 1]).is_err(),
            "truncated"
        );
    }

    fn pws_failure_indication(with_cells: bool) -> Vec<u8> {
        use ngap_gen::PWSFailureIndicationProtocolIEs_EntryValue as Ie;
        let entry = |id, value| ngap_gen::PWSFailureIndicationProtocolIEs_Entry {
            id: ngap_gen::ProtocolIE_ID(id),
            criticality: ngap_gen::Criticality(ngap_gen::Criticality::REJECT),
            value,
        };
        let mut gnb = BitVec::<u8, Msb0>::new();
        for i in 0..22 {
            gnb.push(i == 21);
        }
        let mut ies = vec![entry(
            ngap_gen::ID_GLOBAL_RAN_NODE_ID,
            Ie::Id_GlobalRANNodeID(ngap_gen::GlobalRANNodeID::GlobalGNB_ID(
                ngap_gen::GlobalGNB_ID {
                    plmn_identity: ngap_gen::PLMNIdentity(vec![0x99, 0xF9, 0x07]),
                    gnb_id: ngap_gen::GNB_ID::GNB_ID(ngap_gen::GNB_ID_gNB_ID(gnb)),
                    ie_extensions: None,
                },
            )),
        )];
        if with_cells {
            let mut cell = BitVec::<u8, Msb0>::new();
            for _ in 0..36 {
                cell.push(false);
            }
            ies.push(entry(
                ngap_gen::ID_PWS_FAILED_CELL_ID_LIST,
                Ie::Id_PWSFailedCellIDList(ngap_gen::PWSFailedCellIDList::NR_CGI_PWSFailedList(
                    ngap_gen::NR_CGIList(vec![ngap_gen::NR_CGI {
                        plmn_identity: ngap_gen::PLMNIdentity(vec![0x99, 0xF9, 0x07]),
                        nr_cell_identity: ngap_gen::NRCellIdentity(cell),
                        ie_extensions: None,
                    }]),
                )),
            ));
        }
        nextgcore_ngap_gen::encode(&ngap_gen::NGAP_PDU::InitiatingMessage(
            ngap_gen::InitiatingMessage {
                procedure_code: ngap_gen::ProcedureCode(ngap_gen::ID_PWS_FAILURE_INDICATION),
                criticality: ngap_gen::Criticality(ngap_gen::Criticality::IGNORE),
                value: ngap_gen::InitiatingMessageValue::Id_PWSFailureIndication(
                    ngap_gen::PWSFailureIndication {
                        protocol_i_es: ngap_gen::PWSFailureIndicationProtocolIEs(ies),
                    },
                ),
            },
        ))
        .expect("encode")
    }

    #[test]
    fn a_pws_failure_indication_names_its_node_and_needs_its_cell_list() {
        let NasTransportDecode::Proceed {
            message,
            error_indication: None,
        } = decode_pws_indication_asn1(&pws_failure_indication(true))
        else {
            panic!("expected Proceed");
        };
        assert!(!message.restart);
        assert_eq!(
            message.global_ran_node_id,
            GlobalRanNodeId::GlobalGnbId {
                plmn_identity: [0x99, 0xF9, 0x07],
                gnb_id: 1,
                gnb_id_len: 22
            }
        );
        let NasTransportDecode::Reject(report) =
            decode_pws_indication_asn1(&pws_failure_indication(false))
        else {
            panic!("expected Reject");
        };
        assert_eq!(
            report
                .diagnostics
                .iter()
                .map(|d| d.ie_id)
                .collect::<Vec<_>>(),
            vec![ngap_gen::ID_PWS_FAILED_CELL_ID_LIST]
        );
    }
}

#[cfg(test)]
mod ue_association_key_tests {
    use super::*;

    /// **#813.** UE-associated NGAP is told from non-UE-associated NGAP by the UE NGAP
    /// ids at the top level (TS 38.412 §7): the key is the AMF UE NGAP ID, also out of a
    /// UE-NGAP-IDs pair or AMF-only choice, else the RAN UE NGAP ID; NG Reset's
    /// acknowledgement (UEs named only inside the list), Overload, Paging and an Error
    /// Indication without ids have none.
    #[test]
    fn ue_associated_pdus_are_keyed_by_their_ue_and_the_rest_are_not() {
        let nas = build_downlink_nas_transport_asn1(0x1_0000_0813, 81, &[0x7E, 0x00]).unwrap();
        assert_eq!(
            ue_association_key(&nas),
            Some(UeAssociation::Amf(0x1_0000_0813))
        );
        let pair = build_ue_context_release_command_ids_asn1(813, Some(9), 0, 0).unwrap();
        assert_eq!(ue_association_key(&pair), Some(UeAssociation::Amf(813)));
        let amf_only = build_ue_context_release_command_ids_asn1(814, None, 0, 0).unwrap();
        assert_eq!(ue_association_key(&amf_only), Some(UeAssociation::Amf(814)));
        let ran_only = encode_error_indication(None, Some(815), None, None).unwrap();
        assert_eq!(ue_association_key(&ran_only), Some(UeAssociation::Ran(815)));
        let with_ids = encode_error_indication(Some(816), Some(1), None, None).unwrap();
        assert_eq!(ue_association_key(&with_ids), Some(UeAssociation::Amf(816)));

        let no_ids = encode_error_indication(None, None, None, None).unwrap();
        assert_eq!(
            ue_association_key(&no_ids),
            None,
            "Error Indication without ids"
        );
        let reset_ack = build_ng_reset_acknowledge_asn1(
            Some(vec![UeAssociatedLogicalNgConnectionItem {
                amf_ue_ngap_id: Some(817),
                ran_ue_ngap_id: Some(2),
            }]),
            &[],
        )
        .unwrap();
        assert_eq!(ue_association_key(&reset_ack), None, "NG Reset Acknowledge");
        assert_eq!(
            ue_association_key(&build_overload_start_asn1(10).unwrap()),
            None,
            "Overload Start"
        );
        let plmn = crate::context::PlmnId::new("001", "01");
        assert_eq!(
            ue_association_key(&build_paging_asn1(1, 1, 0x0813, &plmn, 1).unwrap()),
            None,
            "Paging"
        );
    }
}

#[cfg(test)]
mod object_set_conformance_tests {
    //! #417 stage B3.2: the schema id/criticality check that
    //! `nextgcore-ngap`'s `builder_conformance` test ran against the
    //! hand-written builders, re-targeted at amfd's production builders before
    //! that crate was deleted (#417 B4). For each AMF->gNB message, built with its
    //! optional IEs present:
    //!
    //! 1. every IE's (id, criticality) is the pair the message's object set in
    //!    `ngap-17.9.asn` declares (TS 38.413 V17.9.0 §9.4, prose §9.2 of
    //!    V19.3.0). The table is parsed from the schema text at test time, so it
    //!    shares nothing with the generated codec;
    //! 2. the IEs the test asks for are all there, so the optional ones under
    //!    test were really emitted;
    //! 3. the generated codec decodes the PDU and re-encodes it byte for byte.
    //!
    //! The IEs are read off the PDU framing alone
    //! ([`crate::amf_pdus::session::fields`]), not through a codec.
    use super::handover_3b_ii_tests::{command, request};
    use super::path_switch_tests::ack as path_switch_ack;
    use super::tests::{create_test_context, paging_cases};
    use super::*;
    use std::collections::HashMap;

    const SCHEMA: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../libs/nextgcore-ngap-gen/asn/ngap-17.9.asn"
    ));

    /// `id-Foo ProtocolIE-ID ::= n` for every IE id in the schema.
    fn schema_ids() -> HashMap<String, u16> {
        SCHEMA
            .lines()
            .filter_map(|line| {
                let (name, rest) = line.trim().split_once(char::is_whitespace)?;
                let n = rest.trim().strip_prefix("ProtocolIE-ID ::=")?.trim();
                Some((name.to_string(), n.parse().ok()?))
            })
            .collect()
    }

    /// The `{ ID id-x CRITICALITY c ... }` entries of `set_name
    /// NGAP-PROTOCOL-IES`, criticality as its index (0 reject, 1 ignore,
    /// 2 notify).
    fn object_set(set_name: &str) -> HashMap<u16, u8> {
        let ids = schema_ids();
        let header = format!("{set_name} NGAP-PROTOCOL-IES ::= {{");
        let start = SCHEMA
            .find(&header)
            .unwrap_or_else(|| panic!("object set {set_name} not in the schema"));
        let body = &SCHEMA[start + header.len()..];
        let body = &body[..body.find("\n}").expect("object set closes")];
        body.split("{ ID")
            .skip(1)
            .map(|entry| {
                let mut words = entry.split_whitespace();
                let id_name = words.next().expect("IE id name");
                assert_eq!(words.next(), Some("CRITICALITY"), "{set_name}: {id_name}");
                let crit = match words.next() {
                    Some("reject") => 0,
                    Some("ignore") => 1,
                    Some("notify") => 2,
                    other => panic!("{set_name}: {id_name}: criticality {other:?}"),
                };
                (ids[id_name], crit)
            })
            .collect()
    }

    fn check(name: &str, set_name: &str, bytes: Option<Vec<u8>>, expect_ids: &[u16]) {
        let bytes = bytes.unwrap_or_else(|| panic!("{name}: the builder refused"));
        let set = object_set(set_name);
        let (_, _, _, ies) = crate::amf_pdus::session::fields(&bytes);
        for (id, criticality, _) in &ies {
            let want = set
                .get(id)
                .unwrap_or_else(|| panic!("{name}: IE id {id} is not in {set_name}"));
            assert_eq!(
                criticality, want,
                "{name}: IE id {id} criticality (TS 38.413 {set_name})"
            );
        }
        for id in expect_ids {
            assert!(
                ies.iter().any(|(i, _, _)| i == id),
                "{name}: IE id {id} was not emitted"
            );
        }
        let generated = nextgcore_ngap_gen::decode(&bytes)
            .unwrap_or_else(|e| panic!("{name}: generated codec rejected it: {e:?}"));
        assert_eq!(
            nextgcore_ngap_gen::encode(&generated).expect("re-encode"),
            bytes,
            "{name}: generated re-encoding must be byte-identical"
        );
    }

    fn notify() -> Vec<IeDiagnostic> {
        vec![IeDiagnostic {
            ie_id: 999,
            criticality: 2,
            type_of_error: 0,
        }]
    }

    /// The schema's id table itself: a few ids pinned by value, so a parse
    /// slip cannot make every check below vacuous.
    #[test]
    fn the_schema_ids_are_read() {
        let ids = schema_ids();
        assert_eq!(ids["id-AMF-UE-NGAP-ID"], 10);
        assert_eq!(ids["id-RAN-UE-NGAP-ID"], 85);
        assert_eq!(ids["id-NAS-PDU"], 38);
        assert_eq!(ids["id-Cause"], 15);
        assert_eq!(ids["id-CriticalityDiagnostics"], 19);
        assert_eq!(object_set("DownlinkNASTransport-IEs")[&38], 0);
        assert_eq!(object_set("PagingIEs")[&115], 1);
    }

    #[test]
    fn ng_setup_and_non_ue_messages_are_the_object_sets() {
        let ctx = create_test_context();
        check(
            "NG Setup Response",
            "NGSetupResponseIEs",
            build_ng_setup_response_with_diagnostics_asn1(&ctx, &notify()),
            &[1, 96, 86, 80, 19],
        );
        check(
            "NG Setup Failure",
            "NGSetupFailureIEs",
            Some(build_ng_setup_failure_with_diagnostics_asn1(
                0,
                0,
                Some(2),
                &notify(),
            )),
            &[15, 107, 19],
        );
        check(
            "NG Reset Acknowledge",
            "NGResetAcknowledgeIEs",
            build_ng_reset_acknowledge_asn1(
                Some(vec![UeAssociatedLogicalNgConnectionItem {
                    amf_ue_ngap_id: Some(1),
                    ran_ue_ngap_id: Some(2),
                }]),
                &notify(),
            ),
            &[111, 19],
        );
        check(
            "Overload Start",
            "OverloadStartIEs",
            build_overload_start_asn1(50),
            &[9],
        );
        check(
            "Overload Stop",
            "OverloadStopIEs",
            build_overload_stop_asn1(),
            &[],
        );
        check(
            "RAN Configuration Update Acknowledge",
            "RANConfigurationUpdateAcknowledgeIEs",
            build_ran_configuration_update_acknowledge_generated(&notify()),
            &[19],
        );
        check(
            "RAN Configuration Update Failure",
            "RANConfigurationUpdateFailureIEs",
            build_ran_configuration_update_failure_generated(
                Cause::Misc(CauseMisc::Unspecified),
                Some(1),
                &notify(),
            ),
            &[15, 107, 19],
        );
        check(
            "Downlink Non-UE NRPPa Transport",
            "DownlinkNonUEAssociatedNRPPaTransportIEs",
            build_downlink_non_ue_nrppa_transport_asn1(&[0x01, 0x02], &[0xAA]),
            &[89, 46],
        );
        check(
            "Error Indication",
            "ErrorIndicationIEs",
            build_error_indication_generated(
                Some(1),
                Some(2),
                ngap_gen::Cause::Misc(ngap_gen::CauseMisc(ngap_gen::CauseMisc::UNSPECIFIED)),
            ),
            &[10, 85, 15],
        );
    }

    #[test]
    fn paging_is_the_object_set() {
        for (i, msg) in paging_cases().iter().enumerate() {
            if let Some(bytes) = build_paging_generated(msg) {
                check(
                    &format!("Paging case {i}"),
                    "PagingIEs",
                    Some(bytes),
                    &[115, 103],
                );
            }
        }
    }

    /// "This IE shall be present if the PDU Session Resource Setup List IE is present"
    /// (TS 38.413 §9.2.2.1), and only then (#3501). A bit rate past the bound is refused.
    #[test]
    fn a_context_setup_has_a_ue_ambr_with_a_session_only_2832() {
        use ngap_gen::InitialContextSetupRequestProtocolIEs_EntryValue as Ie;
        let ctx = create_test_context();
        let session = CxtReqSession {
            pdu_session_id: 5,
            s_nssai: crate::context::SNssai { sst: 1, sd: None },
            transfer: vec![0x00],
        };
        let given = (1_000_000, 500_000);
        for (ue_ambr, sessions, wanted) in [
            (given, vec![session.clone()], Some(given)),
            (given, vec![], None),
            ((0, MAX_BIT_RATE + 1), vec![session.clone()], None),
            ((MAX_BIT_RATE + 1, 0), vec![session], None),
        ] {
            let refused = ue_ambr != given;
            let pdu = build_initial_context_setup_request_with_sessions_asn1(
                &ctx,
                1,
                2,
                &[crate::context::SNssai { sst: 1, sd: None }],
                &crate::context::UeSecurityCapability::default(),
                &[0x11; 32],
                None,
                ue_ambr,
                None,
                None,
                &sessions,
            );
            assert_eq!(pdu.is_none(), refused, "{ue_ambr:?}");
            let Some(pdu) = pdu else {
                continue;
            };
            let Ok(ngap_gen::NGAP_PDU::InitiatingMessage(m)) = nextgcore_ngap_gen::decode(&pdu)
            else {
                panic!("not an initiating message");
            };
            let ngap_gen::InitiatingMessageValue::Id_InitialContextSetup(request) = m.value else {
                panic!("not an INITIAL CONTEXT SETUP REQUEST");
            };
            let sent = request
                .protocol_i_es
                .0
                .into_iter()
                .find_map(|ie| match ie.value {
                    Ie::Id_UEAggregateMaximumBitRate(v) => Some((
                        v.ue_aggregate_maximum_bit_rate_dl.0,
                        v.ue_aggregate_maximum_bit_rate_ul.0,
                    )),
                    _ => None,
                });
            assert_eq!(sent, wanted);
        }
    }

    #[test]
    fn ue_associated_messages_are_the_object_sets() {
        let ctx = create_test_context();
        check(
            "Downlink NAS Transport",
            "DownlinkNASTransport-IEs",
            build_downlink_nas_transport_asn1(1, 2, &[0x7E, 0x00]),
            &[10, 85, 38],
        );
        check(
            "PDU Session Resource Setup Request",
            "PDUSessionResourceSetupRequestIEs",
            build_pdu_session_resource_setup_request_with_nas_asn1(
                1,
                2,
                5,
                1,
                Some(0x010203),
                Some(&[0x7E]),
                Some(&[0x7E, 0x01]),
                &[0x00],
                Some((1_000_000, 500_000)),
            ),
            &[10, 85, 38, 74, 110],
        );
        check(
            "Initial Context Setup Request",
            "InitialContextSetupRequestIEs",
            build_initial_context_setup_request_with_sessions_asn1(
                &ctx,
                1,
                2,
                &[crate::context::SNssai { sst: 1, sd: None }],
                &crate::context::UeSecurityCapability::default(),
                &[0x11; 32],
                Some(&[0x7E]),
                (1_000_000, 500_000),
                None,
                Some(7),
                &[CxtReqSession {
                    pdu_session_id: 5,
                    s_nssai: crate::context::SNssai { sst: 1, sd: None },
                    transfer: vec![0x00],
                }],
            ),
            &[10, 85, 110, 28, 71, 0, 119, 94, 31, 38],
        );
        check(
            "PDU Session Resource Release Command",
            "PDUSessionResourceReleaseCommandIEs",
            build_pdu_session_resource_release_command_relayed(1, 2, 5, &[0x00], Some(&[0x7E])),
            &[10, 85, 38, 79],
        );
        check(
            "PDU Session Resource Modify Request",
            "PDUSessionResourceModifyRequestIEs",
            build_pdu_session_resource_modify_request_asn1(1, 2, 5, Some(&[0x7E]), &[0x00]),
            &[10, 85, 64],
        );
        check(
            "PDU Session Resource Modify Confirm",
            "PDUSessionResourceModifyConfirmIEs",
            build_pdu_session_resource_modify_confirm_asn1(
                1,
                2,
                &[ModifyPduSession {
                    pdu_session_id: 5,
                    transfer: vec![0x00],
                }],
                &[ModifyPduSession {
                    pdu_session_id: 6,
                    transfer: vec![0x00],
                }],
                &notify(),
            ),
            &[10, 85, 62, 131, 19],
        );
        check(
            "UE Context Release Command",
            "UEContextReleaseCommand-IEs",
            build_ue_context_release_command_asn1(1, 2, 0, 0),
            &[114, 15],
        );
        check(
            "UE Context Modification Request",
            "UEContextModificationRequestIEs",
            build_ue_context_modification_request_asn1(
                1,
                2,
                &UeContextChange::Subscriber {
                    ue_ambr: Some((1_000_000, 500_000)),
                    rfsp: Some(256),
                },
            ),
            &[10, 85, 31, 110],
        );
        check(
            "Downlink UE NRPPa Transport",
            "DownlinkUEAssociatedNRPPaTransportIEs",
            build_downlink_ue_nrppa_transport_asn1(1, 2, &[0x01, 0x02], &[0xAA]),
            &[10, 85, 89, 46],
        );
        check(
            "5GS->EPS Handover Command",
            "HandoverCommandIEs",
            build_fivegs_to_eps_handover_command_asn1(1, 2, 3, &[0xAB; 4]),
            &[10, 85, 29, 106],
        );
    }

    #[test]
    fn handover_and_path_switch_messages_are_the_object_sets() {
        let nssai = [SNssai {
            sst: 1,
            sd: Some([0, 0, 1]),
        }];
        check(
            "Handover Request",
            "HandoverRequestIEs",
            build_handover_request_generated(&request(HandoverType::Intra5gs, 2, &nssai, 3, 1000)),
            &[10, 29, 15, 110, 119, 93, 73, 101, 0, 28],
        );
        check(
            "Handover Command",
            "HandoverCommandIEs",
            build_handover_command_generated(&command(2, 1, true)),
            &[10, 85, 29, 39, 59, 106],
        );
        check(
            "Handover Preparation Failure",
            "HandoverPreparationFailureIEs",
            build_handover_preparation_failure_asn1(&HandoverPreparationFailure {
                amf_ue_ngap_id: 1,
                ran_ue_ngap_id: 2,
                cause: Cause::RadioNetwork(CauseRadioNetwork::Unspecified),
                failure_container: None,
                criticality_diagnostics: Some(CriticalityDiagnostics {
                    procedure_code: Some(12),
                    triggering_message: Some(0),
                    procedure_criticality: Some(0),
                    ies: vec![],
                }),
            }),
            &[10, 85, 15, 19],
        );
        check(
            "Handover Cancel Acknowledge",
            "HandoverCancelAcknowledgeIEs",
            build_handover_cancel_acknowledge_asn1(1, 2, &notify()),
            &[10, 85, 19],
        );
        check(
            "Path Switch Request Acknowledge",
            "PathSwitchRequestAcknowledgeIEs",
            build_path_switch_request_acknowledge_generated(
                &path_switch_ack(2, 1, true),
                &notify(),
            ),
            &[10, 85, 119, 77, 19],
        );
        check(
            "Path Switch Request Failure",
            "PathSwitchRequestFailureIEs",
            build_path_switch_request_failure_generated(
                1,
                2,
                &[PduSessionResourceReleasedItem {
                    pdu_session_id: 5,
                    transfer: vec![0x00],
                }],
                &notify(),
            ),
            &[10, 85, 69, 19],
        );
    }
}
