//! The validity of a status subscription (TS 29.510 §5.2.2.5.2, §5.2.2.5.6): one
//! timer, which follows a renewal and goes with the subscription.

use super::*;
use nextgcore_nrfd::NrfTimerId::SubscriptionValidity;
use serde_json::json;

const HOUR: u64 = 3600;

fn epoch() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

const CONSUMER: &str = "26940000-0000-4000-8000-000000000001";

/// `request` from the consumer, by its client certificate.
fn from_consumer(mut request: SbiRequest) -> SbiRequest {
    request.peer_cert_nf_instance_id = Some(CONSUMER.to_string());
    request
}

/// Subscribe with a validity of `secs`; returns the subscription ID.
async fn subscribe_for(secs: u64) -> String {
    let body = json!({
        "nfStatusNotificationUri": "https://consumer.invalid/cb",
        "reqNfInstanceId": CONSUMER,
        "validityTime": epoch_to_rfc3339(epoch() + secs),
    });
    let request = SbiRequest::post("/nnrf-nfm/v1/subscriptions")
        .with_body(body.to_string(), "application/json");
    let response = handle_subscription_create(&from_consumer(request)).await;
    assert_eq!(response.status, 201);
    let body: serde_json::Value = response.json_body().expect("json");
    body["subscriptionId"].as_str().expect("id").to_string()
}

/// Renew to a validity of `secs` from now; returns the status code.
async fn renew_for(id: &str, secs: u64) -> u16 {
    let patch = json!([{
        "op": "replace", "path": "/validityTime", "value": epoch_to_rfc3339(epoch() + secs),
    }]);
    let request = SbiRequest::patch(format!("/nnrf-nfm/v1/subscriptions/{id}"))
        .with_body(patch.to_string(), "application/json-patch+json");
    handle_subscription_update(id, &from_consumer(request))
        .await
        .status
}

/// Whether the subscription is taken by a timer that fires `secs` from now.
fn ends_within(id: &str, secs: u64) -> bool {
    nf_manager().remove_subscription_if_expired(id, Instant::now() + Duration::from_secs(secs))
}

#[tokio::test]
async fn a_renewal_moves_the_end_of_a_subscription() {
    let id = subscribe_for(HOUR).await;
    assert_eq!(renew_for(&id, 3 * HOUR).await, 200);

    // The timer armed at creation would fire here.
    on_subscription_timer(&id);
    assert!(!ends_within(&id, HOUR + 60), "ended at the original expiry");
    assert!(nf_manager().find_subscription(&id).is_some());
    assert!(ends_within(&id, 3 * HOUR + 60), "ends at the renewed one");
    assert!(nf_manager().find_subscription(&id).is_none());
    assert_eq!(renew_for(&id, HOUR).await, 404, "it is gone");
    timer_manager().cancel_timers(SubscriptionValidity, &id);

    // A renewal can also shorten it.
    let id = subscribe_for(3 * HOUR).await;
    assert_eq!(renew_for(&id, HOUR).await, 200);
    assert!(ends_within(&id, HOUR + 60));
    timer_manager().cancel_timers(SubscriptionValidity, &id);
}

#[tokio::test]
async fn a_subscription_has_one_timer_and_none_after_it_is_removed() {
    let id = subscribe_for(HOUR).await;
    for _ in 0..3 {
        assert_eq!(renew_for(&id, 2 * HOUR).await, 200);
    }
    assert_eq!(timer_manager().cancel_timers(SubscriptionValidity, &id), 1);

    assert_eq!(renew_for(&id, HOUR).await, 200);
    let request = from_consumer(SbiRequest::delete(format!(
        "/nnrf-nfm/v1/subscriptions/{id}"
    )));
    assert_eq!(handle_subscription_delete(&id, &request).await.status, 204);
    assert_eq!(timer_manager().cancel_timers(SubscriptionValidity, &id), 0);
}

/// The renewed timer itself fires at the new end, not before.
#[tokio::test]
async fn the_replaced_timer_fires_once_at_the_new_end() {
    let timers = nextgcore_nrfd::NrfTimerManager::new();
    let after = |ms| Duration::from_millis(ms);
    timers.replace_timer(SubscriptionValidity, after(10), "a".into());
    timers.replace_timer(SubscriptionValidity, after(10), "b".into());
    timers.replace_timer(SubscriptionValidity, Duration::from_secs(HOUR), "a".into());
    tokio::time::sleep(after(30)).await;
    let fired = timers.get_expired_events();
    assert_eq!(fired.len(), 1, "{fired:?}");
    assert_eq!(fired[0].subscription_id.as_deref(), Some("b"));
    assert_eq!(timers.active_count(), 1);
}
