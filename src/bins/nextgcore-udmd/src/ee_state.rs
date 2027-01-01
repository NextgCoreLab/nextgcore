//! The Nudm_EE subscriptions in the state file of this UDM (#4044).
//!
//! A consumer, such as the NEF, subscribes once and then waits for the events. A UDM that comes
//! back without its subscription reports nothing, and the consumer cannot tell that from a UE
//! that does nothing. So a subscription is written before its consumer is answered, as an SDM
//! subscription is ([`crate::sdm_udr`]), and it goes from the file when it ends.
//!
//! With it goes what this UDM holds for it at the serving AMF ([`AmfEeLeg`]): with that the
//! restarted UDM prolongs and ends the AMF's subscription, and takes its change notifications.
//!
//! Each change is made in memory and written under [`state_lock`]. One that cannot be written is
//! undone, and the consumer is told. The leg is the exception: this UDM can make it again.

use crate::context::{udm_self, AmfEeLeg, UdmEeSubscription};
use crate::sdm_udr::{persist_locked, state_lock, Rec};
use serde::{Deserialize, Serialize};

/// How many restored subscriptions are compared with their serving AMF at once.
const RESUMED_AT_ONCE: usize = 8;

/// The state file could not be written, so the change was undone.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct NotWritten;

/// A subscription in the state file. What it monitors and its expiry are in `raw`.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Saved {
    id: String,
    ue_identity: String,
    supi: Option<String>,
    callback_reference: String,
    raw: String,
    amf_leg: Option<AmfEeLeg>,
    owner: Option<String>,
    #[serde(default)]
    restored: bool,
}

/// Without the callback and the token of the leg.
impl std::fmt::Debug for Saved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Saved")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl From<UdmEeSubscription> for Saved {
    fn from(sub: UdmEeSubscription) -> Self {
        Self {
            id: sub.id,
            ue_identity: sub.ue_identity,
            supi: sub.supi,
            callback_reference: sub.callback_reference,
            raw: sub.raw,
            amf_leg: sub.amf_leg,
            owner: sub.owner,
            restored: sub.restored,
        }
    }
}

impl From<Saved> for UdmEeSubscription {
    fn from(saved: Saved) -> Self {
        Self {
            id: saved.id,
            supi: saved.supi,
            amf_leg: saved.amf_leg,
            owner: saved.owner,
            restored: saved.restored,
            ..Self::for_ue(saved.ue_identity, saved.callback_reference, saved.raw)
        }
    }
}

/// Run `f` on the context.
fn on_context<T>(f: impl FnOnce(&crate::context::UdmContext) -> T) -> Option<T> {
    let udm = udm_self();
    let udm = udm.read().ok()?;
    Some(f(&udm))
}

fn find(id: &str) -> Option<UdmEeSubscription> {
    on_context(|udm| udm.ee_subscription_find_by_id(id)).flatten()
}

/// The subscription `id` as it is written. `None` when it is not there any more.
pub(crate) fn saved(id: &str) -> Option<Saved> {
    find(id).map(Saved::from)
}

/// The IDs of all subscriptions.
pub(crate) fn ids() -> Vec<String> {
    on_context(|udm| udm.ee_subscription_ids()).unwrap_or_default()
}

/// Put back what the state file has. One that lapsed meanwhile is reported nothing, and the
/// next sweep ends it at the AMF too.
pub(crate) fn restore(all: Vec<Saved>) {
    on_context(|udm| {
        all.into_iter()
            .for_each(|saved| udm.ee_subscription_put(saved.into()))
    });
}

type Held = tokio::sync::MutexGuard<'static, ()>;

async fn write(held: &Held, ids: &[&str]) -> Result<(), NotWritten> {
    let recs: Vec<Rec<'_>> = ids.iter().map(|id| Rec::Ee(id)).collect();
    persist_locked(held, &recs).await.map_err(|e| {
        log::error!("EE subscriptions not written to the state file: {e}");
        NotWritten
    })
}

/// Store a new subscription. Returns its ID and the lapsed ones that made room, or `None` when
/// there is no room.
///
/// #4108: it gets `old_id`, if that is an ID of a UDM and free here. By its ID, which is the
/// `notifyCorrelationId` there, the AMF finds the one that a UDM made before it lost its state,
/// and replaces it.
pub(crate) async fn store(
    mut sub: UdmEeSubscription,
    old_id: Option<&str>,
) -> Result<Option<(String, Vec<UdmEeSubscription>)>, NotWritten> {
    let held = state_lock().await;
    let of_a_udm = |id: &&str| uuid::Uuid::parse_str(id).is_ok_and(|uuid| uuid.to_string() == **id);
    if let Some(old_id) = old_id.filter(of_a_udm).filter(|id| find(id).is_none()) {
        sub.id = old_id.to_string();
    }
    let id = sub.id.clone();
    let Some(lapsed) = on_context(|udm| udm.ee_subscription_store(sub)).flatten() else {
        return Ok(None);
    };
    let mut changed: Vec<&str> = lapsed.iter().map(|sub| sub.id.as_str()).collect();
    changed.push(&id);
    if let Err(e) = write(&held, &changed).await {
        on_context(|udm| {
            udm.ee_subscription_remove(&id);
            lapsed
                .into_iter()
                .for_each(|sub| udm.ee_subscription_put(sub));
        });
        return Err(e);
    }
    Ok(Some((id, lapsed)))
}

/// Replace a subscription, but not its leg. `false` when it is not there any more.
pub(crate) async fn update(sub: UdmEeSubscription) -> Result<bool, NotWritten> {
    let held = state_lock().await;
    let id = sub.id.clone();
    let Some(before) = find(&id) else {
        return Ok(false);
    };
    if on_context(|udm| udm.ee_subscription_update(sub)) != Some(true) {
        return Ok(false);
    }
    if let Err(e) = write(&held, &[&id]).await {
        on_context(|udm| udm.ee_subscription_update(before));
        return Err(e);
    }
    Ok(true)
}

/// Remove a subscription, and return it if it was there.
pub(crate) async fn remove(id: &str) -> Result<Option<UdmEeSubscription>, NotWritten> {
    let held = state_lock().await;
    let removed = on_context(|udm| udm.ee_subscription_remove(id)).flatten();
    if let Err(e) = write(&held, &[id]).await {
        if let Some(sub) = removed {
            on_context(|udm| udm.ee_subscription_put(sub));
        }
        return Err(e);
    }
    Ok(removed)
}

/// Remove and return the subscriptions that lapsed. When that cannot be written, a restarted
/// UDM finds them lapsed and does the same.
pub(crate) async fn take_expired(now: u64) -> Vec<UdmEeSubscription> {
    let held = state_lock().await;
    let expired = on_context(|udm| udm.ee_subscriptions_take_expired(now)).unwrap_or_default();
    if !expired.is_empty() {
        let ids: Vec<&str> = expired.iter().map(|sub| sub.id.as_str()).collect();
        let _ = write(&held, &ids).await;
    }
    expired
}

/// Set the leg of a subscription. `false` when the subscription is not there any more. A leg
/// that cannot be written is kept: this UDM works with it, and one that restarts makes another.
pub(crate) async fn set_leg(id: &str, leg: Option<AmfEeLeg>) -> bool {
    let held = state_lock().await;
    let set = on_context(|udm| udm.ee_subscription_set_amf_leg(id, leg)) == Some(true);
    if set {
        let _ = write(&held, &[id]).await;
    }
    set
}

/// Compare the legs of the restored subscriptions with what is needed: this UDM may have ended
/// between a change and its request to the AMF. Some at a time, on a task of its own.
pub(crate) fn resume() {
    let mut left = ids().into_iter();
    tokio::spawn(async move {
        let compare = |id: String| async move { crate::ee_amf::reconcile(&id).await };
        let mut running = tokio::task::JoinSet::new();
        for id in left.by_ref().take(RESUMED_AT_ONCE) {
            running.spawn(compare(id));
        }
        while running.join_next().await.is_some() {
            if let Some(id) = left.next() {
                running.spawn(compare(id));
            }
        }
    });
}

#[cfg(test)]
#[path = "ee_state_tests.rs"]
mod tests;
