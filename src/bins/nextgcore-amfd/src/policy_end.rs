//! The end of a policy association that the AMF no longer uses (TS 23.502 §4.16.3.2,
//! §4.16.13): Npcf_AMPolicyControl_Delete (TS 29.507 §4.2.5) and
//! Npcf_UEPolicyControl_Delete (TS 29.525 §4.2.5).
//!
//! The PCF keeps an association, and its policy decisions, until it is deleted, and the
//! AMF forgets it at once. So a delete that fails is tried again: at the same PCF, off the
//! task that ended the association, a limited number of times and for a limited time.

use std::future::Future;
use std::time::Duration;

use nextgcore_sbi::message_priority::with_priority;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;

pub(crate) use crate::ngap_path::ue_context_takeover::PolicyKind;
use crate::sbi_path::{retry_peer_update, SbiError, SbiResult};

/// How many deletes wait for an answer at once.
const MAX_DELETES: usize = 64;
static DELETES: Semaphore = Semaphore::const_new(MAX_DELETES);

/// The time limit of one try.
const TRY_LIMIT: Duration = Duration::from_secs(10);
/// The time limit of all the tries for one association, with the wait for a free place.
const END_LIMIT: Duration = Duration::from_secs(300);

/// Delete the policy association `id` on a task of its own, at `pcf`, the PCF recorded
/// with it. Without a recorded one (an association from before the PCF was recorded) the
/// PCF is selected.
pub(crate) fn spawn_policy_end(
    kind: PolicyKind,
    id: String,
    pcf: Option<(String, u16)>,
    priority: Option<u8>,
) -> Option<JoinHandle<()>> {
    let handle = tokio::runtime::Handle::try_current().ok()?;
    // A selection runs on the task; that the caller holds the lock is checked here (#1933).
    #[cfg(test)]
    if pcf.is_none() {
        crate::test_support::assert_pcf_env_lock_held();
    }
    Some(handle.spawn(with_priority(priority, end_policy(kind, id, pcf))))
}

async fn end_policy(kind: PolicyKind, id: String, pcf: Option<(String, u16)>) {
    let what = format!("the delete of {kind:?} policy association {id}");
    // A place is held for a try and not for the wait before the next one.
    let tries = retry_peer_update(&what, || async {
        let _place = DELETES.acquire().await;
        in_time(TRY_LIMIT, delete(kind, &id, pcf.clone())).await
    });
    if tokio::time::timeout(END_LIMIT, tries).await.is_err() {
        log::warn!("{what} did not succeed within {END_LIMIT:?}; giving up");
    }
}

async fn in_time(limit: Duration, call: impl Future<Output = SbiResult<()>>) -> SbiResult<()> {
    tokio::time::timeout(limit, call)
        .await
        .unwrap_or(Err(SbiError::Timeout))
}

/// One try. An association that the PCF does not have (404) is ended: an earlier try whose
/// answer was lost, or the PCF, ended it.
pub(crate) async fn delete(
    kind: PolicyKind,
    id: &str,
    pcf: Option<(String, u16)>,
) -> SbiResult<()> {
    let (host, port) = crate::sbi_path::policy_pcf(pcf).await?;
    let answer = match kind {
        PolicyKind::Am => crate::sbi_path::call_pcf_am_policy_delete(&host, port, id).await,
        PolicyKind::Ue => crate::sbi_path::call_pcf_ue_policy_delete(&host, port, id).await,
    };
    match answer {
        Err(SbiError::PeerStatus { status: 404, .. }) => {
            log::info!("{kind:?} policy association {id} is not at the PCF any more");
            Ok(())
        }
        answer => answer,
    }
}
