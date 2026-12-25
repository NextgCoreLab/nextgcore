//! Keeps the MB-UPF in line with an MBS session that changes: its activity, its QoS
//! flows and the tunnels of its NG-RAN nodes (TS 29.244 §5.34.2.2, §5.34.2.4).

use crate::context::{MbsSession, MbsSessionState, N4mbSessionState};
use crate::n4mb::N4mbError;
use crate::n4mb_rules::{Fixed, Forwarding, Media, Rules, Tunnel};
use crate::service_info::{self, Refusal};
use crate::{lane, mbsmf_self};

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
        tunnels: session.ran_tunnels.values().copied().collect(),
    }
}

/// Change the MBS session `id`: the MB-UPF first, and only when that has accepted it the
/// stored session. The changes of one session wait for each other.
pub async fn change(
    id: u64,
    change: impl Fn(&mut MbsSession) -> Result<(), Refusal>,
) -> Result<Changed, NotChanged> {
    let ctx = mbsmf_self();
    let find = || ctx.read().ok()?.session_find_by_id(id);
    let tmgi = find().ok_or(NotChanged::NoSession)?.tmgi;
    let _turn = lane::enter_n4mb(&tmgi).await;

    let mut wanted = find().ok_or(NotChanged::NoSession)?;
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
pub async fn apply(id: u64) -> bool {
    match change(id, |_| Ok(())).await {
        Ok(changed) => changed.on_mb_upf,
        Err(NotChanged::MbUpf(e)) => {
            log::error!("[N4mb] MBS session {id}: its change is not in effect: {e}");
            false
        }
        Err(_) => false,
    }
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

/// Store what the NG-RAN nodes said about their tunnels for the session `id`. A node
/// without a tunnel is one that does not receive the session. Returns whether
/// [`apply`] is to tell the MB-UPF: what the nodes say is stored in the order it comes
/// in, before anything is waited for.
pub fn store_tunnels(id: u64, nodes: &[(String, Option<Tunnel>)]) -> bool {
    if nodes.is_empty() {
        return false;
    }
    let stored = mbsmf_self().read().ok().and_then(|c| {
        c.session_modify(id, |s| {
            for (node, tunnel) in nodes {
                log::info!("MBS session {id}: NG-RAN node {node} takes it by {tunnel:?}");
                match tunnel {
                    Some(tunnel) => s.ran_tunnels.insert(node.clone(), *tunnel),
                    None => s.ran_tunnels.remove(node),
                };
            }
        })
    });
    stored.is_some()
}
