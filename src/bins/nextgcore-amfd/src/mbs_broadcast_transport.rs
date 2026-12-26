//! A gNB's request for the NG-U transport of a broadcast MBS session (#3254, TS 23.247
//! §7.3.7, TS 38.413 §8.17.5). A gNB that several operators share takes the content of a
//! broadcast session from one of their cores, and asks another one for it when that one
//! ends. The AMF gives the gNB's container to the MB-SMF of the session in a
//! Namf_MBSBroadcast_ContextStatusNotify (TS 29.518 §5.6.2.5), and the container of its
//! answer to the gNB.
//!
//! The NGAP task hands a request over with
//! [`NgapMcastContext::broadcast_transport_request`] and sends what
//! [`TransportState::take_answers`] returns.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use nextgcore_ngap_gen::broadcast_transport::{self as codec, Message};
use nextgcore_ngap_gen::generated as ngap_gen;
use nextgcore_sbi::message::SbiResponse;
use serde_json::Value;

use crate::mbs_broadcast::{
    send_callback, status_notify, BroadcastNotify, N2MbsSmContainer, RanNode,
};
use crate::ngap_mcast::{generated_mbs_session_id, tmgi_from_generated, NgapMcastContext, Tmgi};

/// The most requests of one gNB that wait for an MB-SMF.
pub const MAX_WAITING_PER_GNB: usize = 32;

/// How long an MB-SMF has for its answer.
#[cfg(not(test))]
const ANSWER_WAIT: Duration = Duration::from_secs(5);
#[cfg(test)]
const ANSWER_WAIT: Duration = Duration::from_millis(500);

const REQUEST: &str = "BC_TRA_REQ";
const RESPONSE: &str = "BC_TRA_RSP";
const FAILURE: &str = "BC_TRA_FAIL";

/// A decoded BROADCAST SESSION TRANSPORT REQUEST.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportRequest {
    pub tmgi: Tmgi,
    /// For the MB-SMF.
    pub transfer: Vec<u8>,
}

/// Decode the request of a gNB. `None` when it is another message, cannot be read, or lacks
/// a mandatory IE.
pub fn decode_request(data: &[u8]) -> Option<TransportRequest> {
    use ngap_gen::BroadcastSessionTransportRequestProtocolIEs_EntryValue as Ie;
    let message = codec::decode(data)
        .map_err(|e| log::warn!("Failed to decode a Broadcast Session Transport message: {e:?}"))
        .ok()??;
    let Message::Request(request) = message else {
        return None;
    };
    let (mut tmgi, mut transfer) = (None, None);
    for e in request.protocol_i_es.0 {
        match e.value {
            Ie::Id_MBS_SessionID(id) => tmgi = tmgi_from_generated(&id),
            Ie::Id_BroadcastTransportRequestTransfer(t) => transfer = Some(t.0),
        }
    }
    Some(TransportRequest {
        tmgi: tmgi?,
        transfer: transfer?,
    })
}

#[derive(Debug, Default)]
struct Inner {
    /// How many requests of each association wait for an MB-SMF.
    waiting: HashMap<u64, usize>,
    /// The messages for the gNBs, by association.
    answers: Vec<(u64, Vec<u8>)>,
}

#[derive(Debug, Default)]
pub struct TransportState(Mutex<Inner>);

impl TransportState {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The messages to send to the gNBs now.
    pub fn take_answers(&self) -> Vec<(u64, Vec<u8>)> {
        std::mem::take(&mut self.lock().answers)
    }

    /// Whether `association_id` may have one more request wait, which it has then.
    fn start(&self, association_id: u64) -> bool {
        let mut inner = self.lock();
        let waiting = inner.waiting.entry(association_id).or_default();
        let may = *waiting < MAX_WAITING_PER_GNB;
        *waiting += usize::from(may);
        may
    }

    fn end(&self, association_id: u64, answer: Option<Vec<u8>>) {
        let mut inner = self.lock();
        if let Some(waiting) = inner.waiting.get_mut(&association_id) {
            *waiting -= 1;
            if *waiting == 0 {
                inner.waiting.remove(&association_id);
            }
        }
        inner
            .answers
            .extend(answer.map(|pdu| (association_id, pdu)));
    }
}

impl NgapMcastContext {
    /// Serve the request of the gNB `node`. The answer is one of
    /// [`TransportState::take_answers`].
    pub fn broadcast_transport_request(
        self: &Arc<Self>,
        association_id: u64,
        node: RanNode,
        request: TransportRequest,
    ) {
        let state = &self.broadcast_transport;
        let TransportRequest { tmgi, transfer } = request;
        let refuse = |cause| {
            let answer = failure(&tmgi, None, cause).map(|pdu| (association_id, pdu));
            state.lock().answers.extend(answer);
        };
        let mbsmfs = self.broadcast_contexts_at(&tmgi, association_id);
        if mbsmfs.is_empty() {
            log::warn!(
                "Broadcast Session Transport Request of gNB {:#x} for tmgi_svc={:#x}, which it \
                 does not have here: refused",
                node.gnb_id,
                tmgi.service_id_u32()
            );
            // Release 17 has no cause for an unknown MBS session.
            return refuse(radio_network(ngap_gen::CauseRadioNetwork::UNSPECIFIED));
        }
        if !state.start(association_id) {
            log::warn!(
                "Broadcast Session Transport Request of gNB {:#x} refused: {MAX_WAITING_PER_GNB} \
                 of it wait for an MB-SMF",
                node.gnb_id
            );
            let overload = ngap_gen::CauseMisc::CONTROL_PROCESSING_OVERLOAD;
            return refuse(ngap_gen::Cause::Misc(ngap_gen::CauseMisc(overload)));
        }
        let mcast = Arc::clone(self);
        tokio::spawn(async move {
            let answer = ask(&tmgi, &node, &transfer, mbsmfs).await;
            mcast.broadcast_transport.end(association_id, answer);
        });
    }
}

/// An MB-SMF's context for the session: its id, where to notify, and the session's name.
pub(crate) type MbSmfContext = (u64, String, Value);

/// Ask each of `mbsmfs`, until one sets the transport up. The message for the gNB.
async fn ask(
    tmgi: &Tmgi,
    node: &RanNode,
    transfer: &[u8],
    mbsmfs: Vec<MbSmfContext>,
) -> Option<Vec<u8>> {
    let svc = tmgi.service_id_u32();
    let mut refused = None;
    for (context_ref, notify_uri, session) in mbsmfs {
        let container = N2MbsSmContainer {
            ngap_ie_type: REQUEST,
            data: transfer.to_vec(),
            ran_node: node.clone(),
        };
        let request = status_notify(context_ref, &notify_uri, &session, vec![container]);
        match container_of(notify(&request).await) {
            Some((RESPONSE, transfer)) => {
                log::info!(
                    "Broadcast MBS session tmgi_svc={svc:#x}: gNB {:#x} has its NG-U transport",
                    node.gnb_id
                );
                return response(tmgi, transfer);
            }
            Some((_, transfer)) => refused = Some(transfer),
            None => {}
        }
    }
    log::warn!(
        "Broadcast MBS session tmgi_svc={svc:#x}: no NG-U transport for gNB {:#x}",
        node.gnb_id
    );
    let cause = refused.as_deref().and_then(|t| {
        nextgcore_ngap_gen::decode_contained::<ngap_gen::BroadcastTransportFailureTransfer>(t).ok()
    });
    // One that cannot be read is not given to the gNB.
    match cause {
        Some(t) => failure(tmgi, refused, t.cause),
        None => failure(tmgi, None, no_transport()),
    }
}

async fn notify(n: &BroadcastNotify) -> Option<SbiResponse> {
    let what = format!(
        "Broadcast Session Transport Request for broadcast MBS context {}",
        n.context_ref
    );
    let sent = send_callback(
        nextgcore_sbi::callback::Callback::NAMF_MBS_BROADCAST_CONTEXT_STATUS,
        &n.callback_uri,
        &n.body,
        &n.parts,
        &what,
    );
    match tokio::time::timeout(ANSWER_WAIT, sent).await {
        Ok(answer) => answer,
        Err(_) => {
            log::warn!("{what}: no answer");
            None
        }
    }
}

/// The transfer for the gNB in the answer of an MB-SMF, and its type.
fn container_of(response: Option<SbiResponse>) -> Option<(&'static str, Vec<u8>)> {
    let response = response.filter(|r| r.status == 200)?;
    let body: Value = serde_json::from_str(response.http.content.as_deref()?).ok()?;
    let is_one = |info: &Value| {
        let mut kinds = [RESPONSE, FAILURE].into_iter();
        Some((
            kinds.find(|kind| info["ngapIeType"] == *kind)?,
            info.clone(),
        ))
    };
    let (kind, info) = body["n2MbsSmInfoList"]
        .as_array()?
        .iter()
        .find_map(is_one)?;
    let id = info["ngapData"]["contentId"].as_str()?;
    let mut parts = response.http.parts.iter();
    let part = parts.find(|p| p.content_id.as_deref() == Some(id))?;
    (!part.data.is_empty()).then(|| (kind, part.data.to_vec()))
}

fn radio_network(cause: u8) -> ngap_gen::Cause {
    ngap_gen::Cause::RadioNetwork(ngap_gen::CauseRadioNetwork(cause))
}

fn no_transport() -> ngap_gen::Cause {
    let unavailable = ngap_gen::CauseTransport::TRANSPORT_RESOURCE_UNAVAILABLE;
    ngap_gen::Cause::Transport(ngap_gen::CauseTransport(unavailable))
}

const REJECT: ngap_gen::Criticality = ngap_gen::Criticality(ngap_gen::Criticality::REJECT);
const IGNORE: ngap_gen::Criticality = ngap_gen::Criticality(ngap_gen::Criticality::IGNORE);

fn encode(message: &Message) -> Option<Vec<u8>> {
    codec::encode(message)
        .map_err(|e| log::error!("failed to encode a Broadcast Session Transport answer: {e:?}"))
        .ok()
}

/// BROADCAST SESSION TRANSPORT RESPONSE (TS 38.413 §9.2.16.11).
fn response(tmgi: &Tmgi, transfer: Vec<u8>) -> Option<Vec<u8>> {
    use ngap_gen::BroadcastSessionTransportResponseProtocolIEs_EntryValue as Ie;
    let entry = |id, value| ngap_gen::BroadcastSessionTransportResponseProtocolIEs_Entry {
        id: ngap_gen::ProtocolIE_ID(id),
        criticality: REJECT,
        value,
    };
    let session = Ie::Id_MBS_SessionID(generated_mbs_session_id(tmgi));
    let transfer = Ie::Id_BroadcastTransportResponseTransfer(
        ngap_gen::Id_BroadcastTransportResponseTransfer(transfer),
    );
    encode(&Message::Response(
        ngap_gen::BroadcastSessionTransportResponse {
            protocol_i_es: ngap_gen::BroadcastSessionTransportResponseProtocolIEs(vec![
                entry(ngap_gen::ID_MBS_SESSION_ID, session),
                entry(ngap_gen::ID_BROADCAST_TRANSPORT_RESPONSE_TRANSFER, transfer),
            ]),
        },
    ))
}

/// BROADCAST SESSION TRANSPORT FAILURE (TS 38.413 §9.2.16.12), with the `transfer` of the
/// MB-SMF or one of the AMF: the message must have one.
fn failure(tmgi: &Tmgi, transfer: Option<Vec<u8>>, cause: ngap_gen::Cause) -> Option<Vec<u8>> {
    use ngap_gen::BroadcastSessionTransportFailureProtocolIEs_EntryValue as Ie;
    let own = || {
        nextgcore_ngap_gen::encode_contained(&ngap_gen::BroadcastTransportFailureTransfer {
            mbs_session_id: generated_mbs_session_id(tmgi),
            cause: cause.clone(),
            criticality_diagnostics: None,
            ie_extensions: None,
        })
        .map_err(|e| log::error!("failed to encode a Broadcast Transport Failure Transfer: {e:?}"))
        .ok()
    };
    let transfer = ngap_gen::Id_BroadcastTransportFailureTransfer(transfer.or_else(own)?);
    let entry =
        |id, criticality, value| ngap_gen::BroadcastSessionTransportFailureProtocolIEs_Entry {
            id: ngap_gen::ProtocolIE_ID(id),
            criticality,
            value,
        };
    let session = Ie::Id_MBS_SessionID(generated_mbs_session_id(tmgi));
    encode(&Message::Failure(
        ngap_gen::BroadcastSessionTransportFailure {
            protocol_i_es: ngap_gen::BroadcastSessionTransportFailureProtocolIEs(vec![
                entry(ngap_gen::ID_MBS_SESSION_ID, REJECT, session),
                entry(
                    ngap_gen::ID_BROADCAST_TRANSPORT_FAILURE_TRANSFER,
                    IGNORE,
                    Ie::Id_BroadcastTransportFailureTransfer(transfer),
                ),
                entry(ngap_gen::ID_CAUSE, IGNORE, Ie::Id_Cause(cause)),
            ]),
        },
    ))
}
