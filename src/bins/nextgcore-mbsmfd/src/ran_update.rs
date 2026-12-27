//! Tells the NG-RAN, through its AMFs, that an MBS session has changed (#3109): a
//! broadcast session by Namf_MBSBroadcast ContextUpdate (TS 23.247 §7.3.3 step 2), a
//! multicast session by Namf_MBSCommunication N2MessageTransfer to the nodes with shared
//! delivery (§7.2.5.2 step 11, §7.2.5.3 step 5, §7.2.6 step 3).

use crate::amf_events::{update_context, UpdateScope};
use crate::context::{MbsSession, MbsSessionType};
use crate::n2_mbs_transfer::{self, TransferError};
use crate::{lane, mbsmf_self, namf_client, service_info, spawn_detached};
use serde_json::Value;
use std::collections::BTreeMap;

/// Tell the NG-RAN what the change from `before` to `after` means for it. Each message is
/// sent on a task of its own.
pub fn tell(before: &MbsSession, after: &MbsSession) {
    let service_area = before.service_area != after.service_area && after.service_area.is_some();
    let qos_flows = before.qos_flows != after.qos_flows;
    match after.session_type {
        MbsSessionType::Broadcast => {
            if service_area || qos_flows {
                tell_broadcast(after, service_area, qos_flows);
            }
        }
        MbsSessionType::Multicast => {
            let status = |s: &MbsSession| service_info::activity_status(s.state);
            if status(before) != status(after) {
                tell_multicast(after, Change::Activity);
            }
            if service_area || qos_flows {
                let had = before.qos_flows.iter().map(|f| f.qfi).collect();
                tell_multicast(after, Change::Service { service_area, had });
            }
        }
    }
}

fn tell_broadcast(session: &MbsSession, service_area: bool, qos_flows: bool) {
    // In this order: a ContextCreate that has ended has left its context.
    let ctx = mbsmf_self();
    if ctx
        .read()
        .is_ok_and(|c| c.is_amf_create_running(session.id))
    {
        // It sees to it: see `create_on_amf`.
        return;
    }
    let found = update_contexts(session.id, service_area, qos_flows);
    if service_area || !found {
        // The new area can be that of more AMFs (#3117). Or it had no service area so far, or
        // no AMF was there.
        spawn_detached(crate::create_on_amf(session.id));
    }
}

/// Tell the AMF that got the broadcast session as `sent` what it is `now`. `false` when no
/// AMF has it.
pub fn catch_up(sent: &MbsSession, now: &MbsSession) -> bool {
    let service_area = sent.service_area != now.service_area && now.service_area.is_some();
    update_contexts(now.id, service_area, sent.qos_flows != now.qos_flows)
}

/// A ContextUpdate to each AMF that has the session `id`. `false` when none has.
fn update_contexts(id: u64, service_area: bool, qos_flows: bool) -> bool {
    let contexts = mbsmf_self()
        .read()
        .map(|c| c.amf_contexts_of(id))
        .unwrap_or_default();
    let found = !contexts.is_empty();
    for context in contexts {
        let scope = UpdateScope::Session {
            service_area,
            qos_flows,
        };
        spawn_detached(update_context(context.notify_token, scope));
    }
    found
}

/// What the NG-RAN nodes of a multicast session are told.
#[derive(Debug, Clone)]
enum Change {
    /// Whether the session is active.
    Activity,
    /// Its QoS flows, `had` being the QFIs it had before, and its service area.
    Service { service_area: bool, had: Vec<u8> },
}

impl Change {
    /// The `ngapIeType` and the N2 MBS SM container for `session` as it is now.
    fn container(&self, session: &MbsSession) -> Result<(&'static str, Vec<u8>), TransferError> {
        let tmgi = crate::ngap_session_id_from(&session.tmgi);
        match self {
            Self::Activity if service_info::activity_status(session.state) == "ACTIVE" => Ok((
                "MBS_SES_ACT_REQ",
                n2_mbs_transfer::activation_request_transfer(tmgi)?,
            )),
            Self::Activity => Ok((
                "MBS_SES_DEACT_REQ",
                n2_mbs_transfer::deactivation_request_transfer(tmgi)?,
            )),
            Self::Service { service_area, had } => {
                let area = session.service_area.as_ref().filter(|_| *service_area);
                let has = |qfi: &u8| session.qos_flows.iter().any(|f| f.qfi == *qfi);
                let released: Vec<u8> = had.iter().copied().filter(|q| !has(q)).collect();
                let flows = &session.qos_flows;
                Ok((
                    "MBS_SES_UPD_REQ",
                    n2_mbs_transfer::update_request_transfer(tmgi, area, flows, &released)?,
                ))
            }
        }
    }
}

fn tell_multicast(session: &MbsSession, change: Change) {
    let mut amfs: Vec<&String> = session.ran_nodes.values().map(|n| &n.amf).collect();
    amfs.sort_unstable();
    amfs.dedup();
    for amf in amfs {
        spawn_detached(transfer(session.id, amf.clone(), change.clone()));
    }
}

/// Send `change` to the nodes that the AMF `amf` serves, again on
/// [`crate::AMF_RELEASE_RETRY_DELAYS`] while it does not answer.
async fn transfer(id: u64, amf: String, change: Change) {
    let mut delays = crate::AMF_RELEASE_RETRY_DELAYS.into_iter();
    loop {
        let sent = match namf_client::discover_amf_by_id(&amf).await {
            Some(peer) => {
                let find = || mbsmf_self().read().ok()?.session_find_by_id(id);
                let Some(tmgi) = find().map(|s| s.tmgi) else {
                    return;
                };
                // In turn, so that the last message says what the session is now.
                let _lane = lane::enter(&peer.host, peer.port, Some(&tmgi)).await;
                let Some(session) = find() else {
                    return;
                };
                let nodes: BTreeMap<&String, &Value> = session
                    .ran_nodes
                    .iter()
                    .filter(|(_, node)| node.amf == amf)
                    .map(|(key, node)| (key, &node.id))
                    .collect();
                if nodes.is_empty() {
                    return;
                }
                let (kind, container) = match change.container(&session) {
                    Ok(c) => c,
                    Err(e) => {
                        log::error!("MBS session {id}: the NG-RAN is not told of a change: {e}");
                        return;
                    }
                };
                let nodes = nodes.into_values().cloned().collect();
                namf_client::n2_message_transfer(&peer, &tmgi, nodes, kind, container).await
            }
            None => false,
        };
        if sent {
            return;
        }
        let Some(delay) = delays.next() else {
            log::error!("MBS session {id}: AMF {amf} did not take {change:?} for its NG-RAN nodes");
            return;
        };
        tokio::time::sleep(delay).await;
    }
}
