//! Namf_MBSCommunication N2MessageTransfer (TS 29.518 §5.7.2.2, #2838): the MB-SMF has a
//! multicast MBS session activated, deactivated or updated at the NG-RAN nodes that take
//! part in its shared delivery (TS 23.247 §7.2.5, §7.2.6).
//!
//! The SBI handler queues a [`McastTransfer`] and waits. The NGAP task sends the request
//! (TS 38.413 §8.18), says which nodes got it, and gives the nodes' outcomes to
//! [`McastTransfers::outcome`]. A node that fails is reported to the MB-SMF.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use nextgcore_ngap_gen::generated as ngap_gen;
use serde_json::{json, Value};
use tokio::sync::oneshot;

use crate::mbs_broadcast::{RanNode, NG_RAN_NOT_REACHABLE};
use crate::ngap_mcast::{generated_mbs_session_id, tmgi_from_generated, Tmgi};

/// How long the SBI handler waits for the NGAP task (the MB-SMF waits 3 s).
pub const SEND_WAIT: Duration = Duration::from_secs(2);

/// How long a node has to answer a request.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(10);

/// The most transfers waiting for the NGAP task.
const MAX_QUEUED: usize = 256;

/// The most requests whose answers are awaited. Past it the oldest is forgotten.
const MAX_AWAITED: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McastProcedure {
    Activation,
    Deactivation,
    Update,
}

impl McastProcedure {
    /// The procedure of an `MbsNgapIeType` (TS 29.518 §6.6.6.3.3).
    pub fn of_ie_type(ie_type: &str) -> Option<Self> {
        match ie_type {
            "MBS_SES_ACT_REQ" => Some(Self::Activation),
            "MBS_SES_DEACT_REQ" => Some(Self::Deactivation),
            "MBS_SES_UPD_REQ" => Some(Self::Update),
            _ => None,
        }
    }

    /// Whether `transfer` is the request transfer of this procedure. A node rejects a
    /// request with one that it cannot read.
    pub fn accepts(self, transfer: &[u8]) -> Result<(), String> {
        use nextgcore_ngap_gen::decode_contained as decode;
        match self {
            Self::Activation => {
                decode::<ngap_gen::MulticastSessionActivationRequestTransfer>(transfer).map(drop)
            }
            Self::Deactivation => {
                decode::<ngap_gen::MulticastSessionDeactivationRequestTransfer>(transfer).map(drop)
            }
            Self::Update => {
                decode::<ngap_gen::MulticastSessionUpdateRequestTransfer>(transfer).map(drop)
            }
        }
        .map_err(|e| format!("{e:?}"))
    }
}

/// Where the failure of a node is reported (`notifyUri`).
#[derive(Debug, Clone)]
pub struct FailureReport {
    pub notify_uri: String,
    pub correlation_id: Option<Value>,
    /// The `mbsSessionId` and `areaSessionId` of the request.
    pub mbs_session_id: Value,
}

/// A validated N2MessageTransfer.
#[derive(Debug, Clone)]
pub struct McastTransfer {
    pub tmgi: Tmgi,
    pub area_session_id: Option<u16>,
    pub procedure: McastProcedure,
    pub transfer: Vec<u8>,
    pub nodes: Vec<RanNode>,
    pub report: Option<FailureReport>,
}

/// What the NGAP task did with a transfer.
#[derive(Debug, Default)]
pub struct McastSent {
    pub sent: usize,
    /// The nodes that are not connected, or could not be sent to.
    pub unreachable: Vec<RanNode>,
}

pub type Queued = (McastTransfer, oneshot::Sender<McastSent>);

/// A request that a node has not answered.
#[derive(Debug)]
struct Awaited {
    association_id: u64,
    node: RanNode,
    tmgi: Tmgi,
    area_session_id: Option<u16>,
    procedure: McastProcedure,
    report: Option<FailureReport>,
    sent: Instant,
}

/// A failure notification for the MB-SMF: the URI and the `Notification`.
pub type FailureNotify = (String, Value);

#[derive(Debug, Default)]
pub struct McastTransfers {
    queued: Mutex<Vec<Queued>>,
    awaited: Mutex<Vec<Awaited>>,
}

impl McastTransfers {
    /// Have the NGAP task send `transfer`. `None` when too many wait for that.
    pub fn queue(&self, transfer: McastTransfer) -> Option<oneshot::Receiver<McastSent>> {
        let mut queued = self.queued.lock().unwrap_or_else(|e| e.into_inner());
        queued.retain(|(_, tx)| !tx.is_closed());
        if queued.len() >= MAX_QUEUED {
            return None;
        }
        let (tx, rx) = oneshot::channel();
        queued.push((transfer, tx));
        Some(rx)
    }

    /// The transfers to send now. One whose caller was told that it was not sent is not.
    pub fn take_queued(&self) -> Vec<Queued> {
        let mut queued = self.queued.lock().unwrap_or_else(|e| e.into_inner());
        let mut taken = std::mem::take(&mut *queued);
        taken.retain(|(_, tx)| !tx.is_closed());
        taken
    }

    pub fn await_answer(
        &self,
        of: &McastTransfer,
        association_id: u64,
        node: RanNode,
        now: Instant,
    ) {
        let mut awaited = self.awaited.lock().unwrap_or_else(|e| e.into_inner());
        if awaited.len() >= MAX_AWAITED {
            awaited.remove(0);
        }
        awaited.push(Awaited {
            association_id,
            node,
            tmgi: of.tmgi.clone(),
            area_session_id: of.area_session_id,
            procedure: of.procedure,
            report: of.report.clone(),
            sent: now,
        });
    }

    /// The answer of `association_id` to the oldest such request that it was sent.
    /// `None` when there is none; else whether there is a failure to report.
    pub fn outcome(
        &self,
        association_id: u64,
        outcome: &McastOutcome,
    ) -> Option<Option<FailureNotify>> {
        let mut awaited = self.awaited.lock().unwrap_or_else(|e| e.into_inner());
        let at = awaited.iter().position(|a| {
            a.association_id == association_id
                && a.tmgi == outcome.tmgi
                && a.procedure == outcome.procedure
                // Only an update's answer names the area session.
                && (outcome.area_session_id.is_none()
                    || a.area_session_id == outcome.area_session_id)
        })?;
        let answered = awaited.remove(at);
        let node = answered.node.gnb_id;
        let Some(cause) = outcome.failure else {
            log::info!(
                "Multicast MBS session {:?}: done at NG-RAN node {node:#x}",
                outcome.procedure
            );
            return Some(None);
        };
        log::warn!(
            "Multicast MBS session {:?}: NG-RAN node {node:#x} failed it, cause {cause:?}",
            outcome.procedure
        );
        let failure = match cause {
            Some((group, value)) => {
                json!({ "ranFailureCause": { "group": group, "value": value } })
            }
            None => json!({ "ranFailureIndication": NG_RAN_NOT_REACHABLE }),
        };
        Some(answered.failed(failure))
    }

    /// The requests that were not answered in time, as failures to report.
    pub fn expired(&self, now: Instant) -> Vec<FailureNotify> {
        let mut awaited = self.awaited.lock().unwrap_or_else(|e| e.into_inner());
        // In the order in which they were sent.
        let in_time = awaited
            .iter()
            .position(|a| now.saturating_duration_since(a.sent) < RESPONSE_TIMEOUT)
            .unwrap_or(awaited.len());
        awaited
            .drain(..in_time)
            .filter_map(|a| {
                log::warn!(
                    "Multicast MBS session {:?}: no answer of NG-RAN node {:#x} within \
                     {RESPONSE_TIMEOUT:?}",
                    a.procedure,
                    a.node.gnb_id
                );
                a.failed(json!({ "ranFailureIndication": NG_RAN_NOT_REACHABLE }))
            })
            .collect()
    }
}

impl Awaited {
    fn failed(self, mut failure: Value) -> Option<FailureNotify> {
        let report = self.report?;
        failure["ranId"] = self.node.json();
        let mut body = json!({
            "mbsSessionId": report.mbs_session_id,
            "failureList": [failure],
        });
        if let Some(area) = self.area_session_id {
            body["areaSessionId"] = json!(area);
        }
        if let Some(id) = report.correlation_id {
            body["notifyCorrelationId"] = id;
        }
        Some((report.notify_uri, body))
    }
}

/// The `failureList` of nodes that could not be reached.
pub fn unreachable_list(nodes: &[RanNode]) -> Vec<Value> {
    nodes
        .iter()
        .map(|n| json!({ "ranId": n.json(), "ranFailureIndication": NG_RAN_NOT_REACHABLE }))
        .collect()
}

/// Report `failures` to the MB-SMF, off the calling task.
pub fn dispatch(failures: Vec<FailureNotify>) {
    for (uri, body) in failures {
        tokio::spawn(async move {
            let what = "Namf_MBSCommunication Notify";
            crate::mbs_broadcast::post_callback(
                nextgcore_sbi::callback::Callback::NAMF_MBS_COMMUNICATION,
                &uri,
                &body,
                &[],
                what,
            )
            .await;
        });
    }
}

/// MULTICAST SESSION ACTIVATION, DEACTIVATION or UPDATE REQUEST with the MB-SMF's
/// transfer (TS 38.413 §9.2.17). Only the Update Request names the area session.
pub fn build_request(transfer: &McastTransfer) -> Option<Vec<u8>> {
    use crate::ngap_mcast::{
        build_mcast_session_activation_request, build_mcast_session_deactivation_request,
    };
    let (tmgi, container) = (&transfer.tmgi, transfer.transfer.clone());
    match transfer.procedure {
        McastProcedure::Activation => build_mcast_session_activation_request(tmgi, container),
        McastProcedure::Deactivation => build_mcast_session_deactivation_request(tmgi, container),
        McastProcedure::Update => build_update_request(tmgi, transfer.area_session_id, container),
    }
}

fn build_update_request(tmgi: &Tmgi, area: Option<u16>, transfer: Vec<u8>) -> Option<Vec<u8>> {
    use ngap_gen::{
        MulticastSessionUpdateRequestProtocolIEs_Entry as Entry,
        MulticastSessionUpdateRequestProtocolIEs_EntryValue as Ie,
    };
    let entry = |id, value| Entry {
        id: ngap_gen::ProtocolIE_ID(id),
        criticality: ngap_gen::Criticality(ngap_gen::Criticality::REJECT),
        value,
    };
    let session = Ie::Id_MBS_SessionID(generated_mbs_session_id(tmgi));
    let mut ies = vec![entry(ngap_gen::ID_MBS_SESSION_ID, session)];
    if let Some(area) = area {
        let area = Ie::Id_MBS_AreaSessionID(ngap_gen::MBS_AreaSessionID(area));
        ies.push(entry(ngap_gen::ID_MBS_AREA_SESSION_ID, area));
    }
    ies.push(entry(
        ngap_gen::ID_MULTICAST_SESSION_UPDATE_REQUEST_TRANSFER,
        Ie::Id_MulticastSessionUpdateRequestTransfer(
            ngap_gen::Id_MulticastSessionUpdateRequestTransfer(transfer),
        ),
    ));
    crate::ngap_mcast::encode_initiating(
        ngap_gen::ID_MULTICAST_SESSION_UPDATE,
        ngap_gen::Criticality::REJECT,
        ngap_gen::InitiatingMessageValue::Id_MulticastSessionUpdate(
            ngap_gen::MulticastSessionUpdateRequest {
                protocol_i_es: ngap_gen::MulticastSessionUpdateRequestProtocolIEs(ies),
            },
        ),
        "MulticastSessionUpdateRequest",
    )
}

/// A node's answer to one of the three requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McastOutcome {
    pub tmgi: Tmgi,
    pub area_session_id: Option<u16>,
    pub procedure: McastProcedure,
    /// Of an unsuccessful outcome: its cause, `NgApCause` group and value.
    pub failure: Option<Option<(u8, i64)>>,
}

/// Decode a node's answer. `None` for any other message.
pub fn decode_outcome(data: &[u8]) -> Option<McastOutcome> {
    use ngap_gen::{SuccessfulOutcomeValue as Done, UnsuccessfulOutcomeValue as Failed, NGAP_PDU};
    use McastProcedure::{Activation, Deactivation, Update};
    macro_rules! find {
        ($msg:expr, $ie:ident, $variant:ident) => {
            $msg.protocol_i_es.0.iter().find_map(|e| match &e.value {
                ngap_gen::$ie::$variant(v) => Some(v),
                _ => None,
            })
        };
    }
    macro_rules! outcome {
        ($msg:expr, $procedure:expr, $ie:ident, $area:expr, $failure:expr) => {
            Some(McastOutcome {
                tmgi: tmgi_from_generated(find!($msg, $ie, Id_MBS_SessionID)?)?,
                area_session_id: $area,
                procedure: $procedure,
                failure: $failure,
            })
        };
    }
    macro_rules! cause {
        ($msg:expr, $ie:ident) => {
            Some(find!($msg, $ie, Id_Cause).and_then(crate::ngap_asn1::cause_pair))
        };
    }
    let (pdu, _) = nextgcore_ngap_gen::decode_with_unknown_ies(data).ok()?;
    match pdu {
        NGAP_PDU::SuccessfulOutcome(m) => match m.value {
            Done::Id_MulticastSessionActivation(r) => outcome!(
                r,
                Activation,
                MulticastSessionActivationResponseProtocolIEs_EntryValue,
                None,
                None
            ),
            Done::Id_MulticastSessionDeactivation(r) => outcome!(
                r,
                Deactivation,
                MulticastSessionDeactivationResponseProtocolIEs_EntryValue,
                None,
                None
            ),
            Done::Id_MulticastSessionUpdate(r) => outcome!(
                r,
                Update,
                MulticastSessionUpdateResponseProtocolIEs_EntryValue,
                find!(
                    r,
                    MulticastSessionUpdateResponseProtocolIEs_EntryValue,
                    Id_MBS_AreaSessionID
                )
                .map(|a| a.0),
                None
            ),
            _ => None,
        },
        NGAP_PDU::UnsuccessfulOutcome(m) => match m.value {
            Failed::Id_MulticastSessionActivation(f) => outcome!(
                f,
                Activation,
                MulticastSessionActivationFailureProtocolIEs_EntryValue,
                None,
                cause!(f, MulticastSessionActivationFailureProtocolIEs_EntryValue)
            ),
            Failed::Id_MulticastSessionUpdate(f) => outcome!(
                f,
                Update,
                MulticastSessionUpdateFailureProtocolIEs_EntryValue,
                find!(
                    f,
                    MulticastSessionUpdateFailureProtocolIEs_EntryValue,
                    Id_MBS_AreaSessionID
                )
                .map(|a| a.0),
                cause!(f, MulticastSessionUpdateFailureProtocolIEs_EntryValue)
            ),
            _ => None,
        },
        NGAP_PDU::InitiatingMessage(_) => None,
    }
}
