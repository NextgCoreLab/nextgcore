//! The N4mb sessions after the MB-UPF failed or restarted (TS 23.527 §8.1A, §8.2):
//! the MB-SMF asks it for heartbeats, sets the PFCP association up again and
//! establishes the sessions that ended with the old one. The Session Deletions that
//! failed are sent again here too, and so are the changes that did not reach the MB-UPF.

use crate::context::{MbsSession, N4mbSessionState};
use crate::n4mb::{Allocated, EstablishOutcome, N4mbError, N4mbEstablishParams, N4mbPfcpNode};
use crate::subscription::{ContextStatusEventReport, MbsSessionEventReport};
use crate::{context, lane, mbsmf_self, n4mb_apply, n4mb_params};
use nextgcore_pfcp::types::PfcpCause;
use std::sync::Arc;
use std::time::Duration;

/// The time between two heartbeats to the MB-UPF.
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(10);

/// Look after the MB-UPF of `node`: [`pass`] at every `interval`, and soon after the
/// association was lost or set up.
///
/// Boxed, because the node that starts it is also what it asks for.
pub fn supervise(node: Arc<N4mbPfcpNode>, interval: Duration) -> BoxFuture {
    Box::pin(async move {
        loop {
            pass(&node).await;
            tokio::select! {
                () = tokio::time::sleep(interval) => {}
                // Not at once: an MB-UPF that takes the association and then refuses each
                // session for want of one would be asked without a pause.
                () = node.association_changed() => tokio::time::sleep(interval / 10).await,
            }
        }
    })
}

type BoxFuture = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

/// One heartbeat, then the deletions and the sessions that are due.
pub async fn pass(node: &N4mbPfcpNode) {
    node.check_peer().await;
    node.retry_deletions().await;
    restore_lost(node).await;
    let ctx = mbsmf_self();
    let on_mb_upf = ctx.read().map(|c| c.sessions_on_mb_upf());
    for id in on_mb_upf.unwrap_or_default() {
        // Without a change that is due, nothing is sent.
        if node.is_associated() {
            n4mb_apply::apply(id).await;
        }
    }
}

/// Establish the sessions again that the MB-UPF has lost.
async fn restore_lost(node: &N4mbPfcpNode) {
    let ctx = mbsmf_self();
    let lost = ctx
        .read()
        .map(|c| c.sessions_lose_n4mb(node.first_live_association()))
        .unwrap_or_default();
    if lost.is_empty() {
        return;
    }
    if let Err(e) = node.ensure_association().await {
        log::error!(
            "[N4mb] {} MBS session(s) carry no data: the MB-UPF lost them, and there is no \
             PFCP association to restore them: {e}",
            lost.len()
        );
        return;
    }
    for id in lost {
        match restore(node, id).await {
            Ok(()) => {}
            Err(e @ N4mbError::Timeout) => {
                log::error!("[N4mb] session {id} is not restored: {e}");
                return;
            }
            Err(e) => log::error!("[N4mb] session {id} is not restored: {e}"),
        }
    }
}

/// Establish the lost N4mb session of the MBS session `id` again, with the addresses
/// it had. When the MB-UPF does not have these any more it allocates new ones, and the
/// subscribers are told (TS 23.527 §8.2.3).
async fn restore(node: &N4mbPfcpNode, id: u64) -> Result<(), N4mbError> {
    let ctx = mbsmf_self();
    let find = || ctx.read().ok()?.session_find_by_id(id);
    let Some(tmgi) = find().map(|s| s.tmgi) else {
        return Ok(());
    };
    let _turn = lane::enter_n4mb(&tmgi).await;
    let Some((session, lost)) = find().and_then(|s| {
        let n4mb = s.n4mb_session.clone()?;
        (n4mb.state == N4mbSessionState::Lost).then_some((s, n4mb))
    }) else {
        return Ok(());
    };
    let mut params = n4mb_params(&session, lost.local_seid, lost.source);
    params.restores = Some(Allocated {
        ingress: lost.ingress,
        transport: lost.transport,
    });
    let outcome = match establish(node, &mut params).await {
        Err(N4mbError::EstablishmentRejected {
            cause: PfcpCause::PfcpSessionRestorationFailure,
            ..
        }) => {
            log::warn!(
                "[N4mb] session {id}: the MB-UPF does not have the addresses of the session \
                 any more; asking for new ones"
            );
            params.restores = None;
            establish(node, &mut params).await?
        }
        result => result?,
    };
    let stored = ctx
        .read()
        .ok()
        .and_then(|c| c.session_n4mb_established(id, lost.local_seid, &outcome));
    match stored {
        Some(session) => {
            log::warn!("[N4mb] session {id} is restored on the MB-UPF");
            let had = Allocated {
                ingress: lost.ingress,
                transport: lost.transport,
            };
            report_new_addresses(&session, &had, &outcome);
        }
        // Released in the meantime.
        None => {
            node.discard_session(outcome.remote_seid, outcome.association)
                .await;
        }
    }
    Ok(())
}

/// Establish the session of `params`. When the MB-UPF refuses it with the tunnels of the
/// NG-RAN nodes, it is established without: [`n4mb_apply::apply`] then finds the tunnel at
/// fault.
async fn establish(
    node: &N4mbPfcpNode,
    params: &mut N4mbEstablishParams,
) -> Result<EstablishOutcome, N4mbError> {
    let refused = match node.establish_session(params).await {
        Err(e @ N4mbError::EstablishmentRejected { cause, .. })
            if cause != PfcpCause::PfcpSessionRestorationFailure
                && !params.forwarding.tunnels.is_empty() =>
        {
            e
        }
        result => return result,
    };
    log::warn!("[N4mb] a session is refused with its NG-RAN tunnels, now without: {refused}");
    params.forwarding.tunnels.clear();
    node.establish_session(params).await
}

/// Tell the content provider where the media goes now, and the SMFs the low layer SSM
/// it comes from (TS 29.532 §5.3.2.8, §5.3.2.11).
fn report_new_addresses(session: &MbsSession, had: &Allocated, has: &EstablishOutcome) {
    let now = context::now_unix();
    if let Some(ingress) = has.ingress.filter(|i| Some(*i) != had.ingress) {
        crate::send_status_report(
            &session.identity(),
            MbsSessionEventReport::new_ingress(ingress, now),
        );
    }
    if let Some(transport) = has.transport.filter(|t| Some(*t) != had.transport) {
        crate::send_ctx_report(
            &session.identity(),
            ContextStatusEventReport::new_transport(&transport, now),
        );
    }
}
