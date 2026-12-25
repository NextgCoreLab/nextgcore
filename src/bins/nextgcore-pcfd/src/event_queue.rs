//! The reports to the consumers of policy control events on their way out (#2868).
//!
//! One task for each subscription that has reports to send, which sends them in the order of
//! the events. So a consumer that does not answer delays its own reports only, neither those
//! of others nor the answer to the SMF or AMF whose request made the event.

use crate::context::PcEventSubscription;
use serde_json::Value;
use std::collections::{HashMap, VecDeque};
use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError};

/// The notifications that may wait for one consumer. Further ones are dropped.
const MAX_WAITING: usize = 256;

/// The current values of many sessions are sent in more than one message.
const MAX_EVENTS_IN_A_NOTIFICATION: usize = 500;

/// What waits, by subscription: `notifUri` and body. An entry is there while its task runs.
type Queues = HashMap<String, VecDeque<(String, Value)>>;

fn queues() -> MutexGuard<'static, Queues> {
    static QUEUES: LazyLock<Mutex<Queues>> = LazyLock::new(Mutex::default);
    QUEUES.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Queue one report for `sub` with these `PcEventNotification`s, if it may have one more.
///
/// Counted here and not when it arrives, so a consumer whose endpoint is down cannot make
/// this PCF exceed `maxReportNbr`, nor can two events at once.
pub fn report(sub: &PcEventSubscription, notifs: Vec<Value>) -> bool {
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        log::warn!("PcEvent report skipped: no async runtime");
        return false;
    };
    let claimed = crate::context::pcf_self()
        .read()
        .is_ok_and(|context| context.event_sub_claim_report(sub.id));
    if !claimed {
        return false;
    }
    let id = &sub.subscription_id;
    let mut queues = queues();
    let idle = !queues.contains_key(id);
    let queue = queues.entry(id.clone()).or_default();
    for some in notifs.chunks(MAX_EVENTS_IN_A_NOTIFICATION) {
        if queue.len() >= MAX_WAITING {
            log::warn!("PcEvent subscription {id}: {MAX_WAITING} notifications wait; one dropped");
            continue;
        }
        let body = serde_json::json!({ "notifId": sub.notif_id, "eventNotifs": some });
        queue.push_back((sub.notif_uri.clone(), body));
    }
    if idle {
        runtime.spawn(send(id.clone()));
    }
    true
}

/// Whether a report for the subscription is still being sent or waits.
pub fn is_sending(subscription_id: &str) -> bool {
    queues().contains_key(subscription_id)
}

/// Drop what waits for a subscription that its consumer deleted.
pub fn forget(subscription_id: &str) {
    if let Some(queue) = queues().get_mut(subscription_id) {
        queue.clear();
    }
}

/// How many notifications wait for a subscription.
#[cfg(test)]
pub fn waiting(subscription_id: &str) -> usize {
    queues().get(subscription_id).map_or(0, VecDeque::len)
}

/// Send what waits for a subscription until nothing does.
async fn send(subscription_id: String) {
    loop {
        let next = {
            let mut queues = queues();
            let next = queues
                .get_mut(&subscription_id)
                .and_then(VecDeque::pop_front);
            if next.is_none() {
                queues.remove(&subscription_id);
            }
            next
        };
        let Some((uri, body)) = next else {
            return;
        };
        // The notifUri is the full callback target, so no suffix is appended.
        crate::sbi_path::deliver_notification(
            nextgcore_sbi::callback::Callback::NPCF_EVENT_EXPOSURE,
            &uri,
            &[],
            "",
            &body,
            "PcEvent",
        )
        .await;
    }
}
