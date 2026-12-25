use crate::context::{nef_self, NefContext, NefMonitoringSubscription, SouthboundProducer};
use crate::tests::{
    block_on, lock_globals, monitoring_request, producer_2102, requests_2102, reset_context,
    set_producers, Seen2102,
};
use crate::{
    created_subscription_id, handle_monitoring_subscription_create, handle_producer_notification,
    now_unix_secs, refresh_live_subscriptions_at, southbound_reconcile, NorthboundApi,
};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const ANSWER_NO_PATCH: u16 = 500;

/// An AF that takes every notification, and what it got.
async fn af() -> (
    nextgcore_sbi::server::SbiServer,
    String,
    Arc<Mutex<Vec<Value>>>,
) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = seen.clone();
    let (server, addr) =
        nextgcore_sbi::test_support::sbi_server_on_free_port(move |req: SbiRequest| {
            let sink = sink.clone();
            async move {
                let body = serde_json::from_str(&req.http.content.unwrap_or_default()).unwrap();
                sink.lock().unwrap().push(body);
                SbiResponse::with_status(204)
            }
        })
        .await;
    (server, format!("http://127.0.0.1:{}/af", addr.port()), seen)
}

async fn wait_for(what: &str, done: impl Fn() -> bool) {
    for _ in 0..500 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("never: {what}");
}

async fn create(af_uri: &str, monitoring_type: &str, limits: Value) -> SbiResponse {
    let mut body = json!({"monitoringType": monitoring_type, "notificationDestination": af_uri,
        "supi": "imsi-001010000003018"});
    body.as_object_mut()
        .unwrap()
        .extend(limits.as_object().unwrap().clone());
    handle_monitoring_subscription_create(
        "af1",
        &monitoring_request(body),
        NorthboundApi::T8MonitoringEvent,
    )
    .await
}

fn stored(id: &str) -> Option<NefMonitoringSubscription> {
    nef_self().read().unwrap().subscription_find(id)
}

/// The AMF's notification with `n` location reports, on the callback URI of `sub`.
async fn reports(sub: &NefMonitoringSubscription, n: usize) -> u16 {
    let body = json!({"reportList": vec![json!({"type": "LOCATION_REPORT"}); n]});
    let token = sub.notify_token.as_ref().unwrap().as_str().to_string();
    let request = SbiRequest::post("/notify")
        .with_json_body(&body)
        .expect("json");
    handle_producer_notification(&sub.id, Some(&token), &request)
        .await
        .status
}

fn asked(seen: &Seen2102, method: &str) -> Vec<Value> {
    let requests = requests_2102(seen, method);
    requests.into_iter().map(|(_, body)| body).collect()
}

fn no_patch() -> Arc<std::sync::atomic::AtomicU16> {
    Arc::new(std::sync::atomic::AtomicU16::new(ANSWER_NO_PATCH))
}

#[test]
fn a_t8_create_without_a_usable_limit_gets_400_3018() {
    let _guard = lock_globals();
    reset_context();
    block_on(async {
        for (limits, cause) in [
            (json!({}), "MANDATORY_IE_MISSING"),
            (
                json!({"monitorExpireTime": "2020-01-01T00:00:00Z"}),
                "OPTIONAL_IE_INCORRECT",
            ),
            (
                json!({"maximumNumberOfReports": 0}),
                "OPTIONAL_IE_INCORRECT",
            ),
        ] {
            let answer = create(
                "http://127.0.0.1:9/af",
                "LOCATION_REPORTING",
                limits.clone(),
            )
            .await;
            assert_eq!(answer.status, 400, "{limits}");
            let problem: Value = serde_json::from_str(&answer.http.content.unwrap()).unwrap();
            assert_eq!(problem["cause"], cause, "{limits}");
        }
        assert_eq!(nef_self().read().unwrap().subscription_count(), 0);
    });
}

/// One report for a maximum of 1, then the cancellation, then nothing; the subscription
/// is gone here and at the AMF.
///
/// REVERT-VERIFIED: without the count the AF gets every report and no cancellation.
#[test]
fn a_one_time_request_gets_one_report_and_the_cancellation_3018() {
    let _guard = lock_globals();
    southbound_reconcile::clear_for_test();
    reset_context();
    block_on(async {
        let (af, af_uri, got) = af().await;
        let (amf, amf_uri, seen) =
            producer_2102(SouthboundProducer::Amf, Duration::ZERO, no_patch()).await;
        set_producers(Some(&amf_uri), None);
        let created = create(
            &af_uri,
            "LOCATION_REPORTING",
            json!({"maximumNumberOfReports": 1}),
        )
        .await;
        assert_eq!(created.status, 201);
        let sub = stored(&created_subscription_id(&created).unwrap()).unwrap();
        let options = asked(&seen, "POST")[0]["subscription"]["options"].clone();
        assert_eq!(
            (&options["maxReports"], &options["trigger"]),
            (&json!(1), &json!("CONTINUOUS"))
        );
        assert!(options["expiry"].is_string(), "{options}");

        assert_eq!(reports(&sub, 3).await, 204);
        assert!(stored(&sub.id).is_none(), "deleted with its last report");
        assert_eq!(reports(&sub, 1).await, 404);
        wait_for("the DELETE", || asked(&seen, "DELETE").len() == 1).await;
        wait_for("two notifications", || got.lock().unwrap().len() >= 2).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let got = got.lock().unwrap().clone();
        assert_eq!(got.len(), 2, "{got:?}");
        assert_eq!(
            got[0]["monitoringEventReports"].as_array().unwrap().len(),
            1
        );
        let link = format!("/3gpp-monitoring-event/v1/af1/subscriptions/{}", sub.id);
        assert_eq!(got[1], json!({"subscription": link, "cancelInd": true}));
        let _ = (af.stop().await, amf.stop().await);
    });
    southbound_reconcile::clear_for_test();
    reset_context();
}

/// The AMF reports before it answers the subscribe: the only report still gets to the AF,
/// and the AMF's subscription, whose id is known only then, is removed.
///
/// REVERT-VERIFIED: stored after the answer, the report gets 404.
#[test]
fn a_report_before_the_producers_answer_is_not_lost_3018() {
    let _guard = lock_globals();
    southbound_reconcile::clear_for_test();
    reset_context();
    block_on(async {
        let (af, af_uri, got) = af().await;
        let (amf, amf_uri, seen) = producer_2102(
            SouthboundProducer::Amf,
            Duration::from_millis(400),
            no_patch(),
        )
        .await;
        set_producers(Some(&amf_uri), None);
        let limits = json!({"maximumNumberOfReports": 1});
        let creating =
            tokio::spawn(async move { create(&af_uri, "LOCATION_REPORTING", limits).await });
        wait_for("the subscribe", || !asked(&seen, "POST").is_empty()).await;
        let subscribe = asked(&seen, "POST")[0]["subscription"].clone();
        let sub = stored(subscribe["notifyCorrelationId"].as_str().unwrap()).expect("stored");
        assert_eq!(reports(&sub, 1).await, 204);
        assert_eq!(creating.await.unwrap().status, 201);
        wait_for("the DELETE", || asked(&seen, "DELETE").len() == 1).await;
        wait_for("report and cancellation", || got.lock().unwrap().len() == 2).await;
        assert_eq!(nef_self().read().unwrap().subscription_count(), 0);
        let _ = (af.stop().await, amf.stop().await);
    });
    southbound_reconcile::clear_for_test();
    reset_context();
}

/// At `monitorExpireTime` the subscription ends: not refreshed beyond it, no report after
/// it, removed here and at the producer, without a word to the AF.
///
/// REVERT-VERIFIED: without the end in the refresh pass the leg is refreshed instead.
#[test]
fn a_subscription_ends_at_its_expire_time_3018() {
    let _guard = lock_globals();
    southbound_reconcile::clear_for_test();
    reset_context();
    block_on(async {
        let (af, af_uri, got) = af().await;
        let (udm, udm_uri, seen) =
            producer_2102(SouthboundProducer::Udm, Duration::ZERO, no_patch()).await;
        set_producers(None, Some(&udm_uri));
        let end = now_unix_secs() + 90;
        let time = nextgcore_sbi::datetime::epoch_to_rfc3339(end);
        let limits = json!({"monitorExpireTime": time, "maximumNumberOfReports": 7});
        let created = create(&af_uri, "LOSS_OF_CONNECTIVITY", limits).await;
        assert_eq!(created.status, 201);
        let id = created_subscription_id(&created).unwrap();
        assert_eq!(
            asked(&seen, "POST")[0]["reportingOptions"],
            json!({"maxNumOfReports": 7, "expiry": time}),
            "the producer is not asked for longer"
        );

        refresh_live_subscriptions_at(end - 1).await;
        assert!(stored(&id).is_some());
        assert!(asked(&seen, "PATCH").is_empty(), "nothing to refresh");
        refresh_live_subscriptions_at(end).await;
        assert!(stored(&id).is_none());
        assert_eq!(asked(&seen, "DELETE").len(), 1);

        // Expired, and the sweep has not come yet: no report any more.
        let mut late = NefMonitoringSubscription::new("af1", "LOCATION_REPORTING", af_uri, "{}");
        late.expires_at = Some(now_unix_secs());
        nef_self()
            .read()
            .unwrap()
            .subscription_insert(late.clone())
            .unwrap();
        assert_eq!(reports(&late, 1).await, 404);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(got.lock().unwrap().is_empty(), "the AF set the time itself");
        let _ = (af.stop().await, udm.stop().await);
    });
    southbound_reconcile::clear_for_test();
    reset_context();
}

/// The count and the end survive a restart, and a record that is still on its way to the
/// producer is not written.
#[test]
fn the_limits_survive_a_restart_3018() {
    let _guard = lock_globals();
    let path = std::env::temp_dir().join(format!("nefd-3018-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let mut first = NefContext::new();
    first.init(16, 16);
    first.set_state_file(path.clone()).unwrap();
    let mut sub = NefMonitoringSubscription::new("af1", "LOCATION_REPORTING", "http://a/b", "{}");
    (sub.expires_at, sub.reports_left) = (Some(2_000), Some(3));
    let mut unfinished = sub.clone();
    (unfinished.id, unfinished.establishing) = ("on-its-way".into(), true);
    first.subscription_insert(sub.clone()).unwrap();
    first.subscription_insert(unfinished).unwrap();
    assert_eq!(first.subscription_claim_reports(&sub.id, 2), (2, false));

    let mut second = NefContext::new();
    second.init(16, 16);
    second.set_state_file(path.clone()).unwrap();
    assert!(second.subscription_find("on-its-way").is_none());
    let restored = second.subscription_find(&sub.id).unwrap();
    assert_eq!(
        (restored.expires_at, restored.reports_left),
        (Some(2_000), Some(1))
    );
    assert!(second.subscriptions_over(1_999).is_empty());
    assert_eq!(second.subscriptions_over(2_000).len(), 1);
    assert_eq!(second.subscription_claim_reports(&sub.id, 5), (1, true));
    assert_eq!(second.subscription_claim_reports(&sub.id, 5), (0, false));
    assert_eq!(
        second.subscriptions_over(0).len(),
        1,
        "stopped before the removal"
    );
    let _ = std::fs::remove_file(&path);
}
