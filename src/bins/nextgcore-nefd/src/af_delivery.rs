//! #2638: notifications to an AF, in order and tried again
//! ([`nextgcore_sbi::ordered_delivery`]).

use crate::NorthboundApi;
use nextgcore_sbi::ordered_delivery::{Limits, OrderedDelivery};
use serde_json::Value;
use std::time::Duration;

pub(crate) use nextgcore_sbi::ordered_delivery::Attempt;

const LIMITS: Limits = Limits {
    attempts: 5,
    first_wait: Duration::from_millis(if cfg!(test) { 10 } else { 1000 }),
    longest_wait: Duration::from_secs(60),
    waiting: 32,
    oldest: Duration::MAX,
};

/// Notifications that no AF got, by reason.
pub(crate) static GIVEN_UP: nextgcore_metrics::nf::CounterFamily =
    nextgcore_metrics::nf::CounterFamily::new(
        "nef_af_notifications_given_up_total",
        "Notifications to an AF given up on, by reason",
        &["reason"],
    );

static DELIVERY: OrderedDelivery = OrderedDelivery::new("AF", LIMITS, &GIVEN_UP);

/// Send `body` to the AF after what already waits for `sub_id`. Needs a runtime.
pub(crate) fn send(sub_id: &str, api: NorthboundApi, destination: String, body: Value) {
    let id = sub_id.to_string();
    let task = DELIVERY.queue(sub_id, move || {
        let (id, destination, body) = (id.clone(), destination.clone(), body.clone());
        async move {
            // One that its last report has ended is not stored any more, and is owed that.
            let stored = crate::context::nef_self()
                .read()
                .ok()
                .and_then(|c| c.subscription_find(&id));
            if stored.is_some_and(|sub| sub.has_expired(crate::now_unix_secs())) {
                return Attempt::Expired;
            }
            crate::forward_notification_to_af(&id, api, destination, body).await
        }
    });
    if let Some(task) = task {
        drop(crate::spawn_detached(task));
    }
}

/// `sub_id` is deleted, or has expired: what waits for it is not sent any more.
pub(crate) fn forget(sub_id: &str) {
    DELIVERY.forget(sub_id);
}

#[cfg(test)]
#[path = "af_delivery_tests.rs"]
mod tests;
