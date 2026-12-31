//! The notifications of Namf_EventExposure (TS 29.518 §5.3.2.4), in order and tried again
//! (#2638, [`nextgcore_sbi::ordered_delivery`]).

use nextgcore_sbi::callback::{Callback, CallbackUri};
use nextgcore_sbi::log_redact::{redact_callback_uri, SendFailure};
use nextgcore_sbi::moved_consumer::{notify_consumer, Consumer};
use nextgcore_sbi::ordered_delivery::{Attempt, Limits, OrderedDelivery};
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;

use crate::context::EventSubscription;

const LIMITS: Limits = Limits {
    attempts: 5,
    first_wait: Duration::from_millis(if cfg!(test) { 10 } else { 1000 }),
    longest_wait: Duration::from_secs(60),
    // A subscription for any UE gets one for each UE when a gNB is lost.
    waiting: 4096,
    // The reports of a consumer that is away for longer are of no use to it.
    oldest: Duration::from_secs(300),
};

/// Notifications that no consumer got, by reason.
pub(crate) static GIVEN_UP: nextgcore_metrics::nf::CounterFamily =
    nextgcore_metrics::nf::CounterFamily::new(
        "amf_event_notifications_given_up_total",
        "Namf_EventExposure notifications given up on, by reason",
        &["reason"],
    );

static DELIVERY: OrderedDelivery = OrderedDelivery::new("event consumer", LIMITS, &GIVEN_UP);

/// Send `body` to the consumer of `sub` after what already waits for it. Needs a runtime.
pub(crate) fn send(sub: &EventSubscription, body: Value) {
    let id = sub.subscription_id.clone();
    let notification = Arc::new((id, sub.notify_uri.clone(), sub.consumer(), body));
    let task = DELIVERY.queue(&sub.subscription_id, move || {
        let notification = Arc::clone(&notification);
        async move {
            let (id, uri, consumer, body) = &*notification;
            post(id, uri, consumer.as_ref(), body).await
        }
    });
    if let Some(task) = task {
        spawn(task);
    }
}

#[cfg(not(test))]
fn spawn(task: impl std::future::Future<Output = ()> + Send + 'static) {
    drop(tokio::spawn(task));
}

/// Each test has a runtime of its own, and a subscription for any UE gets the reports of all
/// of them. The task must not end with the test that happened to start it.
#[cfg(test)]
fn spawn(task: impl std::future::Future<Output = ()> + Send + 'static) {
    static RUNTIME: std::sync::LazyLock<tokio::runtime::Runtime> = std::sync::LazyLock::new(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("a runtime")
    });
    drop(RUNTIME.spawn(task));
}

/// The subscription is deleted, or has expired: what waits for it is not sent any more.
pub(crate) fn forget(subscription_id: &str) {
    DELIVERY.forget(subscription_id);
}

/// One POST, with bounded timeouts, to the URI that the subscription has now, or had (`uri`)
/// when its last report has ended it since. That one ended before its expiry, and is owed
/// what it has not got yet.
async fn post(id: &str, uri: &str, consumer: Option<&Consumer>, body: &Value) -> Attempt {
    let stored = crate::context::amf_self()
        .read()
        .ok()
        .and_then(|ctx| ctx.event_subscription_find(id));
    let expiry = stored.as_ref().and_then(|sub| sub.expiry);
    if expiry.is_some_and(|at| at <= std::time::SystemTime::now()) {
        return Attempt::Expired;
    }
    let uri = stored.as_ref().map_or(uri, |sub| &sub.notify_uri);
    // #2575: the URI carries the consumer's callback token, so it is named redacted, and the
    // client's error by its kind only: an invalid-URI error quotes the whole URI.
    let logged_uri = redact_callback_uri(uri);
    let callback = match CallbackUri::new(uri) {
        Ok(callback) => callback,
        Err(why) => {
            log::warn!(
                "Event notification delivery failed (sub={id}): bad URI {logged_uri}: {why}"
            );
            return Attempt::Refused;
        }
    };
    let answer = notify_consumer(
        &callback,
        consumer,
        Callback::NAMF_EVENT_EXPOSURE,
        body,
        crate::namf_server::notify_client,
    )
    .await;
    match answer {
        Ok(response) if response.is_success() => {
            // INFO, like N1MessageNotify's delivery line: the operator's record
            // that a Namf_EventExposure notify reached its consumer (#1433).
            log::info!(
                "Event notification delivered: sub={id}, status={}",
                response.status
            );
            Attempt::Delivered
        }
        Ok(response) => {
            log::warn!(
                "Event notification delivery failed (sub={id}): notify POST to {logged_uri} \
                 failed: {}",
                SendFailure::Status(response.status)
            );
            let retry_after = response.http.get_header("Retry-After");
            Attempt::of(response.status, retry_after.map(String::as_str))
        }
        Err(e) => {
            log::warn!(
                "Event notification delivery failed (sub={id}): notify POST to {logged_uri} \
                 failed: {}",
                SendFailure::of(&e)
            );
            Attempt::Failed(None)
        }
    }
}

#[cfg(test)]
#[path = "event_delivery_tests.rs"]
mod tests;
