//! The validity of a status subscription (TS 29.510 §5.2.2.5.2, §5.2.2.5.6): one
//! timer, which follows a renewal and goes with the subscription.

use super::*;
use nextgcore_nrfd::NfInstanceManager;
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

/// A timer that fires before the end of its subscription leaves it another one.
#[tokio::test]
async fn a_subscription_that_stays_keeps_a_timer() {
    let id = subscribe_for(HOUR).await;
    assert_eq!(timer_manager().cancel_timers(SubscriptionValidity, &id), 1);
    on_subscription_timer(&id);
    assert!(nf_manager().find_subscription(&id).is_some());
    assert_eq!(timer_manager().cancel_timers(SubscriptionValidity, &id), 1);

    assert!(ends_within(&id, HOUR + 60));
    on_subscription_timer(&id);
    assert_eq!(timer_manager().cancel_timers(SubscriptionValidity, &id), 0);

    let ms = Duration::from_millis;
    assert_eq!(rearm_delay(ms(0)), ms(1000), "never a tight loop");
    assert_eq!(rearm_delay(ms(1500)), ms(1500));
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

/// A state file of its own, removed at the end.
struct StateFile(std::path::PathBuf);

impl StateFile {
    fn new(tag: &str) -> Self {
        let name = format!("nrfd-validity-{tag}-{}.json", std::process::id());
        let file = Self(std::env::temp_dir().join(name));
        let _ = std::fs::remove_file(&file.0);
        file
    }

    fn open(&self) -> NfInstanceManager {
        NfInstanceManager::with_state_path(&self.0)
    }

    /// Change the one stored subscription.
    fn edit(&self, change: impl FnOnce(&mut serde_json::Value)) {
        let text = std::fs::read_to_string(&self.0).expect("state file");
        let mut doc: serde_json::Value = serde_json::from_str(&text).expect("json");
        change(&mut doc["subscriptions"][0]);
        std::fs::write(&self.0, doc.to_string()).expect("write");
    }

    /// Let `secs` pass while the NRF is down.
    fn pass(&self, secs: u64) {
        self.edit(|sub| {
            let until = sub["validUntil"].as_u64().expect("the end is stored");
            sub["validUntil"] = (until - secs).into();
        });
    }
}

impl Drop for StateFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn granted(id: &str, secs: u64, owner: Option<&str>) -> nextgcore_nrfd::SubscriptionData {
    nextgcore_nrfd::SubscriptionData {
        id: id.to_string(),
        req_nf_type: None,
        req_nf_instance_id: None,
        notification_uri: "http://consumer.example.com/cb".to_string(),
        subscr_cond: None,
        validity_duration: secs,
        req_notif_events: None,
        service_map: false,
        consumer: Default::default(),
        notif_condition: None,
        owner: owner.map(str::to_string),
    }
}

/// `left` is `secs`, give or take the time the test needs.
fn assert_left(left: Option<Duration>, secs: u64) {
    let left = left.expect("restored").as_secs();
    assert!(
        (secs - 10..=secs).contains(&left),
        "{left} s left, not {secs}"
    );
}

#[test]
fn a_restart_keeps_the_original_end() {
    let file = StateFile::new("end");
    file.open()
        .add_subscription(granted("s", 24 * HOUR, Some("af")));
    file.pass(20 * HOUR);
    assert_left(restored_validity(&file.open(), "s"), 4 * HOUR);

    // Another change writes the file again, and does not move the end either.
    file.open().add_subscription(granted("t", HOUR, Some("af")));
    assert_left(restored_validity(&file.open(), "s"), 4 * HOUR);
}

#[test]
fn a_restart_between_renewal_and_old_end_keeps_the_renewed_one() {
    let file = StateFile::new("renewed");
    let nrf = file.open();
    nrf.add_subscription(granted("s", HOUR, Some("af")));
    assert!(nrf.set_subscription_validity("s", 3 * HOUR));
    drop(nrf);
    file.pass(HOUR / 2);
    let nrf = file.open();
    assert_left(restored_validity(&nrf, "s"), 5 * HOUR / 2);
    let old_end = Instant::now() + Duration::from_secs(HOUR);
    assert!(!nrf.remove_subscription_if_expired("s", old_end));
}

#[test]
fn a_subscription_that_ended_is_not_restored() {
    let file = StateFile::new("ended");
    file.open().add_subscription(granted("s", HOUR, Some("af")));
    file.pass(HOUR + 1);
    assert!(file.open().find_subscription("s").is_none());
}

/// A clock set back while the NRF was down does not make it longer than granted.
#[test]
fn a_restart_never_leaves_more_than_was_granted() {
    let file = StateFile::new("clock");
    file.open().add_subscription(granted("s", HOUR, Some("af")));
    file.edit(|sub| sub["validUntil"] = (epoch() + 100 * HOUR).into());
    assert_left(restored_validity(&file.open(), "s"), HOUR);
}

/// A file from before the end was stored: the stored duration counts from now.
#[test]
fn a_file_without_the_end_grants_the_duration() {
    let file = StateFile::new("old");
    file.open()
        .add_subscription(granted("s", 2 * HOUR, Some("af")));
    file.edit(|sub| {
        sub.as_object_mut().expect("object").remove("validUntil");
    });
    assert_left(restored_validity(&file.open(), "s"), 2 * HOUR);
}

/// The cap for a subscription without an owner applies to the time left.
#[test]
fn an_ownerless_subscription_keeps_an_end_below_the_cap() {
    let file = StateFile::new("ownerless");
    file.open().add_subscription(granted("s", 240 * HOUR, None));
    assert_left(restored_validity(&file.open(), "s"), 24 * HOUR);
    file.edit(|sub| sub["validUntil"] = (epoch() + 5 * HOUR).into());
    assert_left(restored_validity(&file.open(), "s"), 5 * HOUR);
}
