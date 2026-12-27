//! NG REMOVAL REQUEST, RESPONSE and FAILURE (TS 38.413 §8.7.9, §9.2.6.16 to §9.2.6.18).

use super::*;
use nextgcore_ngap_gen::ng_removal::{decode, encode, Message};

/// A received NG REMOVAL REQUEST, with §10.3.4.2 and §10.3.5 applied.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum NgRemovalDecode {
    Proceed {
        /// The node that asks. `None` when it is no gNB and no ng-eNB.
        node: Option<GlobalRanNodeId>,
        /// For the Criticality Diagnostics of the answer.
        notify: Vec<IeDiagnostic>,
    },
    /// Nothing may be executed; the NG REMOVAL FAILURE reports these IEs.
    Reject(Vec<IeDiagnostic>),
    Undecodable,
}

pub(crate) fn decode_ng_removal_request(data: &[u8]) -> NgRemovalDecode {
    use ngap_gen::NGRemovalRequestProtocolIEs_EntryValue as Ie;
    let (request, unknown) = match decode(data) {
        Ok(Some((Message::Request(request), unknown))) => (request, unknown),
        other => {
            log::error!("Expected an NG Removal Request: {other:?}");
            return NgRemovalDecode::Undecodable;
        }
    };
    let Some((mut reject, notify)) = classify_unknown_ies(&unknown, "NG Removal Request") else {
        return NgRemovalDecode::Undecodable;
    };
    let mut nodes = request
        .protocol_i_es
        .0
        .iter()
        .map(|entry| match &entry.value {
            Ie::Id_GlobalRANNodeID(node) => domain_global_ran_node_id(node),
        });
    let node = nodes.next();
    if node.is_none() {
        reject.push(missing_ie(ngap_gen::ID_GLOBAL_RAN_NODE_ID));
    }
    match node {
        Some(node) if reject.is_empty() => NgRemovalDecode::Proceed { node, notify },
        _ => NgRemovalDecode::Reject(reject),
    }
}

pub(crate) fn build_ng_removal_response(
    amf_name: &str,
    diagnostics: &[IeDiagnostic],
) -> Option<Vec<u8>> {
    use ngap_gen::{
        NGRemovalResponseProtocolIEs_Entry as Entry, NGRemovalResponseProtocolIEs_EntryValue as Ie,
    };
    let entry = |id, criticality, value| Entry {
        id: ngap_gen::ProtocolIE_ID(id),
        criticality: ngap_gen::Criticality(criticality),
        value,
    };
    let mut ies = vec![entry(
        ngap_gen::ID_AMF_NAME,
        ngap_gen::Criticality::REJECT,
        Ie::Id_AMFName(ngap_gen::AMFName(amf_name.to_string())),
    )];
    if !diagnostics.is_empty() {
        ies.push(entry(
            ngap_gen::ID_CRITICALITY_DIAGNOSTICS,
            ngap_gen::Criticality::IGNORE,
            Ie::Id_CriticalityDiagnostics(generated_criticality_diagnostics(diagnostics)),
        ));
    }
    encoded(Message::Response(ngap_gen::NGRemovalResponse {
        protocol_i_es: ngap_gen::NGRemovalResponseProtocolIEs(ies),
    }))
}

pub(crate) fn build_ng_removal_failure(
    cause: CauseProtocol,
    diagnostics: &[IeDiagnostic],
) -> Option<Vec<u8>> {
    use ngap_gen::{
        NGRemovalFailureProtocolIEs_Entry as Entry, NGRemovalFailureProtocolIEs_EntryValue as Ie,
    };
    let entry = |id, value| Entry {
        id: ngap_gen::ProtocolIE_ID(id),
        criticality: ngap_gen::Criticality(ngap_gen::Criticality::IGNORE),
        value,
    };
    let cause = generated_cause(Cause::Protocol(cause));
    let mut ies = vec![entry(ngap_gen::ID_CAUSE, Ie::Id_Cause(cause))];
    if !diagnostics.is_empty() {
        ies.push(entry(
            ngap_gen::ID_CRITICALITY_DIAGNOSTICS,
            Ie::Id_CriticalityDiagnostics(generated_criticality_diagnostics(diagnostics)),
        ));
    }
    encoded(Message::Failure(ngap_gen::NGRemovalFailure {
        protocol_i_es: ngap_gen::NGRemovalFailureProtocolIEs(ies),
    }))
}

fn encoded(message: Message) -> Option<Vec<u8>> {
    encode(&message)
        .map_err(|e| log::error!("NG Removal answer not encoded: {e:?}"))
        .ok()
}
