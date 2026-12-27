//! Keeps the MB-UPF in line with an MBS session that changes: its activity, its QoS
//! flows and the tunnels of its NG-RAN nodes and UPFs (TS 29.244 §5.34.2.2, §5.34.2.4).

use crate::amf_events::AtNode;
use crate::context::{MbsSession, MbsSessionState, N4mbSessionState};
use crate::n4mb::N4mbError;
use crate::n4mb_rules::{Fixed, Forwarding, Media, Rules, Tunnel};
use crate::service_info::{self, Refusal};
use crate::{lane, mbsmf_self};
use std::collections::BTreeSet;

/// Why a session was not changed.
#[derive(Debug)]
pub enum NotChanged {
    /// It has been released.
    NoSession,
    Refused(Refusal),
    MbUpf(N4mbError),
}

/// A session before and after a change.
#[derive(Debug)]
pub struct Changed {
    pub before: MbsSession,
    pub after: MbsSession,
    /// Whether the MB-UPF does what the session says now. Without an MB-UPF it never
    /// does; one that lost the session does after its restoration.
    pub on_mb_upf: bool,
}

/// What the MB-UPF is to do for `session`.
pub fn forwarding(session: &MbsSession) -> Forwarding {
    let info = session.serv_info.as_ref();
    Forwarding {
        media: match session.state {
            MbsSessionState::Created | MbsSessionState::Active => Media::Forward,
            MbsSessionState::Suspended => Media::AwaitData,
            MbsSessionState::Deactivated | MbsSessionState::Released => Media::Drop,
        },
        flows: session
            .qos_flows
            .iter()
            .map(|f| (*f, service_info::flow_descriptions(info, f)))
            .collect(),
        tunnels: session.tunnels(),
    }
}

/// The tunnels of `session` that the MB-UPF has not been given yet.
fn waiting_tunnels(session: &MbsSession) -> BTreeSet<Tunnel> {
    let rules = session.n4mb_session.as_ref().and_then(|n| n.rules.as_ref());
    let all = session.tunnels().into_iter();
    all.filter(|t| rules.is_some_and(|r| !r.has_tunnel(t)))
        .collect()
}

/// Change the MBS session `id`: the MB-UPF first, and only when that has accepted it the
/// stored session. The changes of one session wait for each other.
///
/// A tunnel that waits for [`apply`] is not part of it: the MB-UPF may refuse that one, and
/// the change is not to fail for it.
pub async fn change(
    id: u64,
    change: impl Fn(&mut MbsSession) -> Result<(), Refusal>,
) -> Result<Changed, NotChanged> {
    let ctx = mbsmf_self();
    let find = || ctx.read().ok()?.session_find_by_id(id);
    let tmgi = find().ok_or(NotChanged::NoSession)?.tmgi;
    let _turn = lane::enter_n4mb(&tmgi).await;

    let mut wanted = find().ok_or(NotChanged::NoSession)?;
    let waiting = waiting_tunnels(&wanted);
    wanted.leave_out(&waiting);
    change(&mut wanted).map_err(NotChanged::Refused)?;
    let rules = match modify(&wanted).await {
        Ok(rules) => rules,
        // It is established again, then with what is stored here.
        Err(N4mbError::SessionLost) => None,
        Err(e) => return Err(NotChanged::MbUpf(e)),
    };
    let on_mb_upf = rules.is_some();
    let stored = ctx.read().ok().and_then(|c| {
        c.session_modify(id, |s| {
            let before = s.clone();
            change(s)?;
            if let (Some(n4mb), Some(rules)) = (s.n4mb_session.as_mut(), rules) {
                n4mb.rules = Some(rules);
            }
            Ok(before)
        })
    });
    match stored {
        Some((Ok(before), after)) => Ok(Changed {
            before,
            after,
            on_mb_upf,
        }),
        Some((Err(refused), _)) => Err(NotChanged::Refused(refused)),
        None => Err(NotChanged::NoSession),
    }
}

/// Have the MB-UPF do what is stored for the session `id`. When it does not, the next
/// pass of [`crate::n4mb_restore::supervise`] tries again.
///
/// A tunnel that the MB-UPF refuses is dropped, or it would keep the other nodes from
/// getting the session. Its node or UPF gets no data until the tunnel is named again.
pub async fn apply(id: u64) {
    let find = || mbsmf_self().read().ok()?.session_find_by_id(id);
    let Some(tmgi) = find().map(|s| s.tmgi) else {
        return;
    };
    let _turn = lane::enter_n4mb(&tmgi).await;
    let Some(session) = find() else {
        return;
    };
    let waiting = waiting_tunnels(&session);
    let applied = match apply_without(id, &BTreeSet::new()).await {
        Err(N4mbError::ModificationRejected { .. }) if !waiting.is_empty() => {
            apply_one_by_one(id, waiting).await
        }
        applied => applied,
    };
    match applied {
        // The supervisor establishes it again, with what is stored here.
        Ok(()) | Err(N4mbError::SessionLost) => {}
        Err(e) => log::error!("[N4mb] MBS session {id}: its change is not in effect: {e}"),
    }
}

/// Give the MB-UPF each of the `waiting` tunnels alone, and drop those it refuses.
async fn apply_one_by_one(id: u64, mut waiting: BTreeSet<Tunnel>) -> Result<(), N4mbError> {
    // What else has changed first: a refusal of that is not the fault of a tunnel.
    apply_without(id, &waiting).await?;
    while let Some(tunnel) = waiting.pop_first() {
        match apply_without(id, &waiting).await {
            Err(e @ N4mbError::ModificationRejected { .. }) => {
                let nodes = drop_tunnel(id, &tunnel);
                log::error!(
                    "[N4mb] MBS session {id}: no data for {nodes:?}, the MB-UPF does not take \
                     their tunnel {tunnel:?}: {e}"
                );
            }
            applied => applied?,
        }
    }
    Ok(())
}

/// Have the MB-UPF do what is stored for the session `id`, but for the tunnels `left_out`.
async fn apply_without(id: u64, left_out: &BTreeSet<Tunnel>) -> Result<(), N4mbError> {
    let ctx = mbsmf_self();
    let find = || ctx.read().ok()?.session_find_by_id(id);
    let Some(mut session) = find() else {
        return Ok(());
    };
    session.leave_out(left_out);
    let rules = modify(&session).await?;
    if let (Some(rules), Ok(ctx)) = (rules, ctx.read()) {
        ctx.session_modify(id, |s| {
            if let Some(n4mb) = s.n4mb_session.as_mut() {
                n4mb.rules = Some(rules);
            }
        });
    }
    Ok(())
}

/// Forget `tunnel`, and return the NG-RAN nodes, and the SMF of the UPF, that had it.
fn drop_tunnel(id: u64, tunnel: &Tunnel) -> Vec<String> {
    let ctx = mbsmf_self();
    let dropped = ctx.read().ok().and_then(|c| {
        c.session_modify(id, |s| {
            let of = s.ran_tunnels.iter().filter(|(_, t)| *t == tunnel);
            let mut nodes: Vec<String> = of.map(|(node, _)| node.clone()).collect();
            let smf = s.upf_tunnels.get(tunnel);
            nodes.extend(smf.map(|smf| format!("a UPF of SMF {smf}")));
            s.leave_out(&BTreeSet::from([*tunnel]));
            nodes
        })
    });
    dropped.map(|(nodes, _)| nodes).unwrap_or_default()
}

/// Send the Session Modification that `session` needs, and return the rules the MB-UPF
/// has then. `None` when no MB-UPF has the session at the moment.
async fn modify(session: &MbsSession) -> Result<Option<Rules>, N4mbError> {
    let Some((n4mb, had)) = session
        .n4mb_session
        .as_ref()
        .filter(|n| n.state == N4mbSessionState::Established)
        .and_then(|n| Some((n, n.rules.as_ref()?)))
    else {
        return Ok(None);
    };
    let Some(node) = crate::n4mb_node().await? else {
        return Ok(None);
    };
    let fixed = Fixed {
        source: n4mb.source,
        multicast_transport: crate::uses_multicast_transport(session),
        ingress: n4mb.ingress,
    };
    let (request, rules) = had.change(&forwarding(session), &fixed);
    let Some(request) = request else {
        return Ok(Some(rules));
    };
    let result = node.modify_session(n4mb.remote_seid, request).await;
    let lost = match &result {
        Ok(()) => {
            log::info!("[N4mb] MBS session {} is changed on the MB-UPF", session.id);
            return Ok(Some(rules));
        }
        Err(N4mbError::SessionLost) => true,
        // Whether the MB-UPF has changed it is not known. The session is set up anew, or
        // the two would differ from now on.
        Err(N4mbError::Timeout | N4mbError::UnexpectedResponse) => {
            node.delete_later(n4mb.remote_seid, n4mb.association);
            true
        }
        Err(_) => false,
    };
    if lost {
        if let Ok(ctx) = mbsmf_self().read() {
            ctx.session_loses_n4mb(session.id, n4mb.local_seid);
        }
        node.wake_supervisor();
    }
    result.map(|()| None)
}

/// Store what the AMF whose notifications have the token `token` says of the session `id` at
/// the NG-RAN nodes. Returns whether [`apply`] is to tell the MB-UPF: what the nodes say is
/// stored in the order it comes in, before anything is waited for.
pub fn store_tunnels(id: u64, token: &str, nodes: &[(String, AtNode)]) -> bool {
    if nodes.is_empty() {
        return false;
    }
    let stored = mbsmf_self().read().ok().and_then(|c| {
        let own = c.amf_notify_tokens_beside(token);
        c.session_modify(id, |s| {
            for (node, at) in nodes {
                log::info!("MBS session {id}: an AMF says of NG-RAN node {node}: {at:?}");
                match at {
                    AtNode::By(tunnel) => {
                        s.ran_tunnels.insert(node.clone(), *tunnel);
                        s.add_node_amf(token, node);
                    }
                    AtNode::There => s.add_node_amf(token, node),
                    AtNode::Gone => s.drop_node_amf(&own, node),
                }
            }
        })
    });
    stored.is_some()
}
