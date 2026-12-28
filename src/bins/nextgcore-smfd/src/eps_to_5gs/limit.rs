//! The end of a preparation for 5GS that nobody completes or cancels.
//!
//! The target AMF completes or cancels what it prepared (TS 29.502 §5.2.2.3.4). When it does not,
//! because it restarted or its message is lost, the preparation ends like a cancelled one after
//! [`PREPARATION_LIMIT`]. When the UE comes to 5GS in idle mode instead, it ends at once.

use super::{handover_lock, pfcp_undo_preparation};
use crate::context::{smf_self, SmfSess};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::Duration;

/// Longer than the MME, the AMF and the UE need for a handover: a UE that is just coming keeps its
/// session.
const PREPARATION_LIMIT: Duration = Duration::from_secs(120);

/// By SM context: the preparation whose limit counts. A repeated one starts it again.
fn newest() -> MutexGuard<'static, HashMap<String, u64>> {
    static NEWEST: OnceLock<Mutex<HashMap<String, u64>>> = OnceLock::new();
    NEWEST
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// The AMF gets the answer to its preparation of `reference`.
pub(super) fn start(reference: &str) {
    start_with(reference, PREPARATION_LIMIT);
}

pub(super) fn start_with(reference: &str, limit: Duration) {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    let this = COUNT.fetch_add(1, Ordering::Relaxed);
    newest().insert(reference.to_string(), this);
    let reference = reference.to_string();
    tokio::spawn(async move {
        tokio::time::sleep(limit).await;
        let _procedure = handover_lock(&reference).await;
        {
            let mut newest = newest();
            if newest.get(&reference) != Some(&this) {
                return;
            }
            newest.remove(&reference);
        }
        if session(&reference).is_some_and(|s| s.handover.eps_to_5gs) {
            log::warn!(
                "ref={reference}: the AMF neither completed nor cancelled the move to 5GS in {} \
                 s; it ends",
                limit.as_secs()
            );
            super::end_preparation(&reference).await;
        }
    });
}

/// The session of the SM context `reference` itself.
fn session(reference: &str) -> Option<SmfSess> {
    let ctx = smf_self();
    let ctx = ctx.read().ok()?;
    ctx.sess_find_by_sm_context_ref(reference)
        .filter(|s| s.sm_context_ref.as_deref() == Some(reference))
}

/// The UE is in 5GS without a handover, and its session is about to be active there. A preparation
/// that is left from before ends, with its rules at the UPF, so that the next move from EPS is a new
/// one. The SM context is the one of the AMF where the UE is now.
pub(crate) async fn end_leftover(reference: &str) {
    let is_left = |s: &SmfSess| s.moved_to_eps && s.handover.eps_to_5gs;
    if !session(reference).as_ref().is_some_and(is_left) {
        return;
    }
    let _procedure = handover_lock(reference).await;
    let left = session(reference).filter(is_left).and_then(|sess| {
        let ctx = smf_self();
        let ctx = ctx.read().ok()?;
        ctx.sess_modify(sess.id, |s| std::mem::take(&mut s.handover))
    });
    let Some(left) = left else {
        return;
    };
    newest().remove(reference);
    log::info!("ref={reference}: the UE is in 5GS without the handover that was prepared");
    if left.dedicated_ebis.is_empty() && left.forwarding_ids.is_empty() {
        return;
    }
    let Some(upf_seid) = crate::lookup_upf_seid(reference) else {
        return;
    };
    let undone = pfcp_undo_preparation(
        crate::smf_n4_seid_for(reference),
        upf_seid,
        &[],
        &left.dedicated_ebis,
        &left.forwarding_ids,
    );
    if let Err(e) = undone.await {
        log::warn!("ref={reference}: the UPF keeps rules of a move that did not happen: {e}");
    }
}
