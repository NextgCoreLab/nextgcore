//! #2879 to #2882, #2890, #2891, #2896, through the subscription handlers and a consumer
//! that answers over HTTP.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use serde_json::{json, Value};

use crate::analytics::NfLoadSample;
use crate::context::{unix_now, AnalyticsId, AnalyticsSubscription, NwdafContext};
use crate::notification_dispatcher::{dispatch_notifications, run_dispatcher, Reporter};
use crate::reporting::{Backoff, GIVE_UP_SECS};
use crate::sbi_handler::parse_events_subscription;

type Shared = Arc<RwLock<NwdafContext>>;

fn parsed(id: &str, body: Value) -> Result<AnalyticsSubscription, &'static str> {
    let request = SbiRequest::post("/").with_json_body(&body).unwrap();
    parse_events_subscription(&request, id.to_string()).map_err(|(_, cause)| cause)
}

/// One NF_LOAD event with `event` more members, and `evt_req`.
fn body(event: Value, evt_req: Value) -> Value {
    let mut event = event;
    event["event"] = json!("NF_LOAD");
    let mut body = json!({"notificationURI": "http://c/n", "eventSubscriptions": [event]});
    if !evt_req.is_null() {
        body["evtReq"] = evt_req;
    }
    body
}

fn at_80() -> Value {
    json!([{ "nfLoadLevel": 80 }])
}

fn context() -> Shared {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let mut ctx = NwdafContext::new("nwdaf".to_string());
    ctx.init(256);
    Arc::new(RwLock::new(ctx))
}

/// `nf` has the load `percent` from now on, and had it for the statistics period.
fn load(ctx: &Shared, nf: &str, percent: u8) {
    let guard = ctx.read().unwrap();
    let mut engine = guard.lock_engine();
    engine.remove_nf_instance(nf);
    let mut sample = NfLoadSample::now("AMF", nf, f64::from(percent) / 100.0, 0.0, 0);
    sample.timestamp -= 60;
    engine.ingest_nf_load(sample);
    drop(engine);
    guard.note_load_sample();
}

/// A consumer that gives `answers` in turn, then 204, and keeps what it was sent.
struct Consumer {
    port: u16,
    got: Arc<Mutex<Vec<Value>>>,
    server: nextgcore_sbi::SbiServer,
}

impl Consumer {
    async fn start(answers: &[u16]) -> Self {
        let answers = Arc::new(Mutex::new(answers.iter().copied().collect::<VecDeque<_>>()));
        let got = Arc::new(Mutex::new(Vec::new()));
        let seen = got.clone();
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let config = nextgcore_sbi::SbiServerConfig::new(addr);
        let server = nextgcore_sbi::SbiServer::on_listener(config, listener);
        let handler = move |request: SbiRequest| {
            nextgcore_sbi::test_support::assert_callback(
                &request,
                Some("Nnwdaf_EventsSubscription_myNotification"),
            );
            let body: Value =
                serde_json::from_str(request.http.content.as_deref().unwrap()).unwrap();
            seen.lock().unwrap().push(body[0].clone());
            let status = answers.lock().unwrap().pop_front().unwrap_or(204);
            async move { SbiResponse::with_status(status) }
        };
        server.start(handler).await.expect("consumer starts");
        let port = addr.port();
        Self { port, got, server }
    }

    fn subscribe(&self, ctx: &Shared, id: &str, event: Value, evt_req: Value) {
        let mut body = body(event, evt_req);
        body["notificationURI"] = json!(format!("http://127.0.0.1:{}/n", self.port));
        let sub = parsed(id, body).expect("a correct request");
        ctx.read().unwrap().add_subscription(sub).expect("room");
    }

    fn count(&self) -> usize {
        self.got.lock().unwrap().len()
    }

    /// The average load of the last report.
    fn last_load(&self) -> Option<u64> {
        let got = self.got.lock().unwrap();
        got.last()?["eventNotifications"][0]["nfLoadLevelInfos"][0]["nfLoadLevelAverage"].as_u64()
    }
}

fn change(ctx: &Shared, id: &str, change: impl FnOnce(&mut AnalyticsSubscription)) {
    let guard = ctx.read().unwrap();
    let sub = guard.get_subscription(id).unwrap();
    guard.with_revision(&sub, change);
}

fn held(ctx: &Shared, id: &str) -> Option<AnalyticsSubscription> {
    ctx.read().unwrap().get_subscription(id)
}

/// The refusals: a method without what it needs, and values that cannot be used.
#[test]
fn a_request_that_could_not_be_served_is_refused_2881_2882() {
    nextgcore_sbi::test_support::use_dev_profile();
    let none = Value::Null;
    let missing = "MANDATORY_IE_MISSING";
    let incorrect = "OPTIONAL_IE_INCORRECT";
    let periodic = json!({"notificationMethod": "PERIODIC"});
    for (event, evt_req, cause) in [
        // Nothing: the default method is THRESHOLD.
        (json!({}), none.clone(), missing),
        (json!({"repetitionPeriod": 10}), none.clone(), missing),
        (
            json!({"notificationMethod": "THRESHOLD"}),
            none.clone(),
            missing,
        ),
        (
            json!({}),
            json!({"notifMethod": "ON_EVENT_DETECTION"}),
            missing,
        ),
        (periodic.clone(), none.clone(), missing),
        (
            json!({"nfLoadLvlThds": at_80()}),
            json!({"notifMethod": "PERIODIC"}),
            missing,
        ),
        // The attribute that `extraReportReq` does not have.
        (
            json!({"notificationMethod": "PERIODIC", "extraReportReq": {"repPeriod": 10}}),
            none.clone(),
            missing,
        ),
        (periodic.clone(), json!({"repPeriod": 0}), incorrect),
        (periodic.clone(), json!({"repPeriod": "10"}), incorrect),
        (
            json!({"notificationMethod": "SOMETIMES"}),
            none.clone(),
            incorrect,
        ),
        (
            json!({"nfLoadLvlThds": at_80()}),
            json!({"notifMethod": "SOMETIMES"}),
            incorrect,
        ),
        (
            json!({"nfLoadLvlThds": at_80()}),
            json!({"monDur": 120}),
            incorrect,
        ),
        (
            json!({"nfLoadLvlThds": at_80()}),
            json!({"monDur": "tomorrow"}),
            incorrect,
        ),
    ] {
        let request = body(event, evt_req);
        assert_eq!(parsed("s", request.clone()).err(), Some(cause), "{request}");
    }
}

/// `evtReq` goes before the event, in the method and in the period; an event that is
/// not served needs neither.
#[test]
fn the_method_and_the_period_in_force_2881_2882() {
    nextgcore_sbi::test_support::use_dev_profile();
    use crate::reporting::Method::{OneTime, Periodic, Threshold};
    let own = json!({"notificationMethod": "PERIODIC", "repetitionPeriod": 30});
    let threshold = json!({"notificationMethod": "THRESHOLD", "nfLoadLvlThds": at_80()});
    for (event, evt_req, method) in [
        (own.clone(), Value::Null, Periodic(Some(30))),
        (
            own.clone(),
            json!({"repPeriod": 3600}),
            Periodic(Some(3600)),
        ),
        (own.clone(), json!({"notifMethod": "ONE_TIME"}), OneTime),
        (json!({"nfLoadLvlThds": at_80()}), Value::Null, Threshold),
        (threshold.clone(), Value::Null, Threshold),
        (
            threshold.clone(),
            json!({"notifMethod": "PERIODIC", "repPeriod": 5}),
            Periodic(Some(5)),
        ),
    ] {
        let sub = parsed("s", body(event, evt_req)).unwrap();
        assert_eq!(sub.method_of(&sub.events[0]), method);
    }
    let other = json!({"notificationURI": "http://c/n",
        "eventSubscriptions": [{"event": "UE_MOBILITY"}]});
    assert!(parsed("s", other).is_ok());
}

/// A record of an older state file, with neither method nor threshold, stays periodic.
#[test]
fn an_older_record_stays_periodic_2882() {
    nextgcore_sbi::test_support::use_dev_profile();
    let request = body(json!({"nfLoadLvlThds": at_80()}), Value::Null);
    let sub = parsed("s", request).unwrap();
    let mut record = serde_json::to_value(&sub).unwrap();
    for name in ["evt_req", "event_reports"] {
        assert!(record.as_object_mut().unwrap().remove(name).is_some());
    }
    record["events"][0]["load_level_threshold"] = Value::Null;
    record["repetition_period_secs"] = json!(60);
    record["last_notification_time"] = json!(1000);
    let old: AnalyticsSubscription = serde_json::from_value(record).unwrap();
    assert!(!old.event_is_due(0, 1059));
    assert!(old.event_is_due(0, 1060));
}

/// No `monDur` is no time limit; a `monDur` is kept, and in the response with the rest
/// of `evtReq`.
#[test]
fn a_subscription_without_mon_dur_has_no_end_2880() {
    nextgcore_sbi::test_support::use_dev_profile();
    let event = json!({"nfLoadLvlThds": at_80(), "matchingDir": "ASCENDING"});
    let sub = parsed("s", body(event.clone(), Value::Null)).unwrap();
    assert_eq!((sub.expiry, sub.is_expired()), (u64::MAX, false));
    let echo = crate::sbi_handler::events_subscription_echo(&sub);
    assert_eq!(echo.get("evtReq"), None);
    assert_eq!(echo["eventSubscriptions"][0]["nfLoadLvlThds"], at_80());
    assert_eq!(echo["eventSubscriptions"][0]["matchingDir"], "ASCENDING");

    let evt_req = json!({"monDur": "2050-01-01T00:00:00+01:00", "maxReportNbr": 7,
        "notifMethod": "PERIODIC", "repPeriod": 15});
    let sub = parsed("s", body(event.clone(), evt_req.clone())).unwrap();
    assert_eq!(sub.expiry, 2_524_604_400);
    assert_eq!(
        crate::sbi_handler::events_subscription_echo(&sub)["evtReq"],
        evt_req
    );

    let past = json!({"monDur": "2020-01-01T00:00:00Z"});
    assert!(parsed("s", body(event, past)).unwrap().is_expired());
}

/// Two events with their own periods in one subscription.
#[tokio::test]
async fn each_event_has_its_own_period_2881() {
    let ctx = context();
    load(&ctx, "amf-1", 30);
    let consumer = Consumer::start(&[]).await;
    let of = |secs: u64, nf: &str| {
        json!({"event": "NF_LOAD", "notificationMethod": "PERIODIC", "repetitionPeriod": secs,
            "nfInstanceIds": [nf]})
    };
    load(&ctx, "amf-2", 40);
    let request = json!({
        "notificationURI": format!("http://127.0.0.1:{}/n", consumer.port),
        "eventSubscriptions": [of(10, "amf-1"), of(3600, "amf-2")]
    });
    ctx.read()
        .unwrap()
        .add_subscription(parsed("s", request).unwrap())
        .unwrap();
    let events = || {
        let got = consumer.got.lock().unwrap();
        got.last().unwrap()["eventNotifications"]
            .as_array()
            .unwrap()
            .len()
    };
    dispatch_notifications(ctx.clone()).await;
    assert_eq!((consumer.count(), events()), (1, 2));
    dispatch_notifications(ctx.clone()).await;
    assert_eq!(consumer.count(), 1, "neither period is over");
    change(&ctx, "s", |sub| {
        for last in sub.event_reports.values_mut() {
            *last -= 10;
        }
    });
    dispatch_notifications(ctx.clone()).await;
    assert_eq!((consumer.count(), events()), (2, 1));
    assert_eq!(consumer.last_load(), Some(30));
    consumer.server.stop().await.unwrap();
}

/// ONE_TIME: one report whatever the load is, then the notice of the end.
#[tokio::test]
async fn a_one_time_request_gets_one_report_2882() {
    let ctx = context();
    load(&ctx, "amf-1", 10);
    let consumer = Consumer::start(&[]).await;
    consumer.subscribe(&ctx, "s", json!({}), json!({"notifMethod": "ONE_TIME"}));
    for _ in 0..3 {
        dispatch_notifications(ctx.clone()).await;
    }
    assert_eq!(consumer.count(), 2);
    let got = consumer.got.lock().unwrap().clone();
    assert!(got[0]["eventNotifications"].is_array());
    assert_eq!(got[1]["termCause"], "MAX_NUMBER_OF_REPORTS_REACHED");
    assert!(held(&ctx, "s").is_none());
    consumer.server.stop().await.unwrap();
}

/// A threshold without a method: nothing below it, each crossing at once although a
/// report has just been sent, and both directions by default.
#[tokio::test]
async fn a_crossing_does_not_wait_for_a_period_2882_2896() {
    let ctx = context();
    let consumer = Consumer::start(&[]).await;
    consumer.subscribe(&ctx, "s", json!({"nfLoadLvlThds": at_80()}), Value::Null);
    for (percent, reports) in [(30, 0), (90, 1), (95, 1), (20, 2), (85, 3)] {
        load(&ctx, "amf-1", percent);
        dispatch_notifications(ctx.clone()).await;
        assert_eq!(consumer.count(), reports, "at {percent}");
    }
    consumer.server.stop().await.unwrap();
}

/// Between two ticks: a new sample is looked at, so a rise and a fall are both told; a
/// period of a second is served; without a sample no threshold is looked at.
#[tokio::test]
async fn samples_and_short_periods_do_not_wait_for_the_tick_2881_2896() {
    let ctx = context();
    load(&ctx, "amf-1", 30);
    let watcher = Consumer::start(&[]).await;
    watcher.subscribe(
        &ctx,
        "watch",
        json!({"nfLoadLvlThds": at_80()}),
        Value::Null,
    );
    let periodic = Consumer::start(&[]).await;
    let each_second = json!({"notificationMethod": "PERIODIC", "repetitionPeriod": 1});
    periodic.subscribe(&ctx, "each-second", each_second, Value::Null);
    let hour = Duration::from_secs(3600);
    let running = tokio::spawn(run_dispatcher(ctx.clone(), hour, Duration::from_millis(20)));
    let reaches = |consumer: &Consumer, wanted: usize| {
        let got = consumer.got.clone();
        async move {
            for _ in 0..500 {
                if got.lock().unwrap().len() >= wanted {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            false
        }
    };
    assert!(reaches(&periodic, 1).await);
    load(&ctx, "amf-1", 90);
    assert!(reaches(&watcher, 1).await, "the rise");
    load(&ctx, "amf-1", 30);
    assert!(reaches(&watcher, 2).await, "the fall");
    assert!(reaches(&periodic, 3).await, "each second");
    assert_eq!(watcher.count(), 2);
    running.abort();
    watcher.server.stop().await.unwrap();
    periodic.server.stop().await.unwrap();
}

/// The consumer answers 503 to the crossing: it gets it later, with the load of then.
#[tokio::test]
async fn a_crossing_that_was_not_delivered_is_sent_again_2890() {
    let ctx = context();
    let consumer = Consumer::start(&[503]).await;
    consumer.subscribe(&ctx, "s", json!({"nfLoadLvlThds": at_80()}), Value::Null);
    load(&ctx, "amf-1", 90);
    dispatch_notifications(ctx.clone()).await;
    load(&ctx, "amf-1", 95);
    dispatch_notifications(ctx.clone()).await;
    assert_eq!(consumer.count(), 1, "it waits");
    assert_eq!(held(&ctx, "s").unwrap().reports_sent, 0);
    change(&ctx, "s", |sub| sub.backoff.end_wait());
    dispatch_notifications(ctx.clone()).await;
    assert_eq!((consumer.count(), consumer.last_load()), (2, Some(95)));
    dispatch_notifications(ctx.clone()).await;
    assert_eq!(consumer.count(), 2, "told once");
    assert_eq!(held(&ctx, "s").unwrap().backoff.failures(), 0);
    consumer.server.stop().await.unwrap();
}

/// The wait doubles up to its limit, and after a day without success it is over.
#[test]
fn the_wait_grows_and_ends_2891() {
    let mut backoff = Backoff::default();
    assert!(!backoff.waits(0));
    let mut now = 1000;
    for secs in [10, 20, 40, 80, 160, 320, 600, 600] {
        assert!(!backoff.failed(now));
        assert!(
            backoff.waits(now + secs - 1) && !backoff.waits(now + secs),
            "{secs}"
        );
        now += secs;
    }
    assert!(!backoff.failed(1000 + GIVE_UP_SECS - 1));
    assert!(backoff.failed(1000 + GIVE_UP_SECS));
}

/// The subscription of a consumer that took nothing for a day is removed.
#[tokio::test]
async fn a_consumer_that_is_gone_for_a_day_loses_its_subscription_2891() {
    let ctx = context();
    load(&ctx, "amf-1", 90);
    let consumer = Consumer::start(&[500, 500]).await;
    consumer.subscribe(&ctx, "s", json!({"nfLoadLvlThds": at_80()}), Value::Null);
    dispatch_notifications(ctx.clone()).await;
    change(&ctx, "s", |sub| {
        sub.backoff = Backoff::default();
        sub.backoff.failed(unix_now() - GIVE_UP_SECS);
    });
    dispatch_notifications(ctx.clone()).await;
    assert_eq!(consumer.count(), 2);
    assert!(held(&ctx, "s").is_none());
    consumer.server.stop().await.unwrap();
}

/// A consumer that accepts connections and never answers, with more subscriptions than
/// its share: another consumer gets its report in the same round, the silent one has at
/// most its share under way, and no subscription has two.
#[tokio::test]
async fn a_silent_consumer_holds_up_nobody_else_2891() {
    let ctx = context();
    load(&ctx, "amf-1", 30);
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = silent.local_addr().unwrap().port();
    let event = json!({"notificationMethod": "PERIODIC", "repetitionPeriod": 1});
    for i in 0..20 {
        let mut request = body(event.clone(), Value::Null);
        request["notificationURI"] = json!(format!("http://127.0.0.1:{port}/n"));
        let sub = parsed(&format!("silent-{i}"), request).unwrap();
        ctx.read().unwrap().add_subscription(sub).unwrap();
    }
    let consumer = Consumer::start(&[]).await;
    consumer.subscribe(&ctx, "s", event, Value::Null);
    let reporter = Reporter::new(ctx.clone());
    let started = reporter.start_due(true);
    assert_eq!(started.len(), 8 + 1);
    for _ in 0..250 {
        if consumer.count() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(consumer.count(), 1);
    assert!(
        reporter.start_due(true).len() <= 1,
        "the share is still in use"
    );
    for task in started {
        task.abort();
        let _ = task.await;
    }
    assert!(
        reporter.start_due(true).len() >= 8,
        "an ended task leaves its place"
    );
    consumer.server.stop().await.unwrap();
}

/// Levels go with the NF instance, with the threshold they were compared with, and with
/// their subscription.
#[tokio::test]
async fn levels_go_with_what_they_belong_to_2879() {
    let ctx = context();
    let consumer = Consumer::start(&[]).await;
    let event = json!({"nfLoadLvlThds": at_80()});
    consumer.subscribe(&ctx, "s", event.clone(), Value::Null);
    let look = || async {
        load(&ctx, "amf-1", 30);
        load(&ctx, "amf-10", 40);
        dispatch_notifications(ctx.clone()).await;
    };
    let level = |nf: &str| {
        let guard = ctx.read().unwrap();
        guard.get_event_level("s", AnalyticsId::NfLoad, nf)
    };
    look().await;
    assert_eq!((level("amf-1"), level("amf-10")), (Some(30.0), Some(40.0)));
    ctx.read().unwrap().forget_instance_levels("amf-1");
    assert_eq!((level("amf-1"), level("amf-10")), (None, Some(40.0)));

    let put = |event: Value| {
        let sub = parsed("s", body(event, Value::Null)).unwrap();
        assert!(ctx.read().unwrap().update_subscription(sub));
    };
    put(event);
    assert_eq!(level("amf-10"), Some(40.0), "the same threshold");
    put(json!({"nfLoadLvlThds": [{"nfLoadLevel": 35}]}));
    assert_eq!(level("amf-10"), None);

    put(json!({"nfLoadLvlThds": at_80()}));
    look().await;
    assert_eq!((level("amf-1"), level("amf-10")), (Some(30.0), Some(40.0)));
    ctx.read().unwrap().remove_subscription("s");
    assert_eq!((level("amf-1"), level("amf-10")), (None, None));
    consumer.server.stop().await.unwrap();
}

/// The outcome of a notification is not noted on what a PUT put in its place.
#[test]
fn an_outcome_is_not_noted_on_a_replacement_2890() {
    let ctx = context();
    let guard = ctx.read().unwrap();
    let request = body(json!({"nfLoadLvlThds": at_80()}), Value::Null);
    guard
        .add_subscription(parsed("s", request.clone()).unwrap())
        .unwrap();
    let before = guard.get_subscription("s").unwrap();
    assert!(guard.update_subscription(parsed("s", request).unwrap()));
    guard.note_delivery(&before, &[0], unix_now());
    guard.note_levels(&before, &[(AnalyticsId::NfLoad, "amf-1".into(), 90.0)]);
    assert!(!guard.note_failure(&before, unix_now()));
    let now = guard.get_subscription("s").unwrap();
    assert_eq!((now.reports_sent, now.backoff.failures()), (0, 0));
    assert_eq!(
        guard.get_event_level("s", AnalyticsId::NfLoad, "amf-1"),
        None
    );
}

/// An older state file with levels that belong to no subscription.
#[test]
fn orphan_levels_are_not_restored_2879() {
    nextgcore_sbi::test_support::use_dev_profile();
    let name = format!("nextgcore-nwdaf-2879-{}.json", std::process::id());
    let path = std::env::temp_dir().join(name);
    let sub = parsed("s", body(json!({"nfLoadLvlThds": at_80()}), Value::Null)).unwrap();
    let file = json!({"version": 1, "analyticsSubscriptions": [sub],
        "eventLevels": {"s\u{1f}NF_LOAD\u{1f}amf-1": 42.0, "gone\u{1f}NF_LOAD\u{1f}amf-1": 7.0}});
    std::fs::write(&path, file.to_string()).unwrap();
    let mut ctx = NwdafContext::new("nwdaf".to_string());
    ctx.init(4);
    assert_eq!(ctx.set_state_file(path.clone()).unwrap(), 1);
    let level = |id: &str| ctx.get_event_level(id, AnalyticsId::NfLoad, "amf-1");
    assert_eq!((level("s"), level("gone")), (Some(42.0), None));
    ctx.flush_state_if_dirty();
    let written = std::fs::read_to_string(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    assert!(!written.contains("gone"), "{written}");
}
