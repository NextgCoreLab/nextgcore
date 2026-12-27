use super::*;
use crate::context::nef_self;
use crate::tests::{block_on, lock_globals, reset_context};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use serde_json::json;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

/// An AF that gives `answers` one by one, then 204, and keeps the bodies it got.
struct Af {
    _server: SbiServer,
    uri: String,
    got: Arc<Mutex<Vec<Value>>>,
}

async fn af(answers: Vec<SbiResponse>) -> Af {
    let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
    let got: Arc<Mutex<Vec<Value>>> = Arc::default();
    let answers = Arc::new(Mutex::new(VecDeque::from(answers)));
    let sink = got.clone();
    server
        .start(move |req: SbiRequest| {
            let (sink, answers) = (sink.clone(), answers.clone());
            async move {
                // Over T8, no SBI header.
                nextgcore_sbi::test_support::assert_callback(&req, None);
                let body = req.http.content.as_deref().unwrap_or("null");
                sink.lock()
                    .unwrap()
                    .push(serde_json::from_str(body).unwrap());
                let answer = answers.lock().unwrap().pop_front();
                answer.unwrap_or_else(SbiResponse::no_content)
            }
        })
        .await
        .expect("AF starts");
    Af {
        _server: server,
        uri: format!("http://{addr}/n"),
        got,
    }
}

impl Af {
    fn got(&self) -> Vec<Value> {
        self.got.lock().unwrap().clone()
    }

    fn notify(&self, sub_id: &str, body: Value) {
        let api = NorthboundApi::T8MonitoringEvent;
        send(sub_id, api, self.uri.clone(), body);
    }
}

fn status(status: u16) -> SbiResponse {
    SbiResponse::with_status(status)
}

/// Until nothing waits for `sub_id`.
async fn sent(sub_id: &str) {
    for _ in 0..1000 {
        if !DELIVERY.is_busy(sub_id) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{sub_id} still waits");
}

fn given_up(reason: &str) -> u64 {
    let mut out = String::new();
    GIVEN_UP.render(&mut out);
    let line = format!("nef_af_notifications_given_up_total{{reason=\"{reason}\"}} ");
    let value = out.lines().find_map(|l| l.strip_prefix(line.as_str()));
    value.map_or(0, |v| v.trim().parse().unwrap())
}

fn with_context<F: std::future::Future<Output = ()>>(test: F) {
    let _guard = lock_globals();
    reset_context();
    nef_self()
        .write()
        .unwrap()
        .set_af_notify(Default::default());
    block_on(test);
}

#[test]
fn a_failed_attempt_is_repeated_and_the_order_kept_2638() {
    with_context(async {
        let later = status(429).with_header("Retry-After", "1");
        let af = af(vec![status(503), later]).await;
        let start = std::time::Instant::now();
        for n in 1..=3 {
            af.notify("order", json!(n));
        }
        sent("order").await;
        assert_eq!(af.got(), [1, 1, 1, 2, 3].map(|n| json!(n)));
        assert!(start.elapsed() >= Duration::from_secs(1), "Retry-After");
    });
}

#[test]
fn an_answer_that_stays_the_same_is_not_repeated_2638() {
    with_context(async {
        let long = status(503).with_header("Retry-After", "3600");
        let af = af(vec![status(400), long]).await;
        let before = (given_up("refused"), given_up("retry_after"));
        for n in 1..=2 {
            af.notify("refusing", json!(n));
        }
        sent("refusing").await;
        assert_eq!(af.got(), [json!(1), json!(2)]);
        let after = (given_up("refused"), given_up("retry_after"));
        assert_eq!(after, (before.0 + 1, before.1 + 1));
    });
}

/// An AF that is away costs a bounded number of attempts and delays no other one.
#[test]
fn a_silent_af_is_given_up_and_holds_up_nobody_2638() {
    with_context(async {
        let away = af(vec![status(500); 5]).await;
        let other = af(vec![]).await;
        let before = given_up("no_success");
        let slow = af(vec![status(503).with_header("Retry-After", "2")]).await;
        slow.notify("slow", json!(0));
        away.notify("away", json!(1));
        away.notify("away", json!(2));
        other.notify("other", json!(3));
        sent("other").await;
        sent("away").await;
        assert_eq!(other.got(), [json!(3)]);
        assert_eq!(away.got(), [1, 1, 1, 1, 1, 2].map(|n| json!(n)));
        assert_eq!(given_up("no_success"), before + 1);
        assert!(DELIVERY.is_busy("slow"), "still waiting");
        // The AF deletes its subscription meanwhile.
        slow.notify("slow", json!(4));
        forget("slow");
        sent("slow").await;
        assert_eq!(slow.got(), [json!(0)]);
    });
}

#[test]
fn a_full_queue_loses_the_oldest_2638() {
    with_context(async {
        let af = af(vec![status(503).with_header("Retry-After", "1")]).await;
        let before = given_up("queue_full");
        af.notify("full", json!(0));
        // The first one is on its way, and does not wait any more.
        while af.got().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        for n in 1..=LIMITS.waiting + 2 {
            af.notify("full", json!(n));
        }
        sent("full").await;
        assert_eq!(given_up("queue_full"), before + 2);
        let mut wanted = vec![json!(0), json!(0)];
        wanted.extend((3..=LIMITS.waiting + 2).map(|n| json!(n)));
        assert_eq!(af.got(), wanted);
    });
}

/// The subscription expires while its notifications wait: they are not sent, whether the
/// sweep has removed it meanwhile or not.
#[test]
fn nothing_is_sent_after_the_expiry_2638() {
    with_context(async {
        for swept in [false, true] {
            let af = af(vec![status(503).with_header("Retry-After", "2")]).await;
            let end = crate::now_unix_secs() + if swept { 100 } else { 2 };
            let mut sub = crate::context::NefMonitoringSubscription::new(
                "af1",
                "LOCATION_REPORTING",
                &af.uri,
                "{}",
            );
            sub.expires_at = Some(end);
            let stored = nef_self().read().unwrap().subscription_insert(sub.clone());
            stored.expect("stored");
            af.notify(&sub.id, json!(1));
            af.notify(&sub.id, json!(2));
            while af.got().is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            if swept {
                crate::remove_ended_subscriptions(end);
                assert!(nef_self()
                    .read()
                    .unwrap()
                    .subscription_find(&sub.id)
                    .is_none());
            }
            sent(&sub.id).await;
            assert_eq!(af.got(), [json!(1)], "swept: {swept}");
        }
    });
}

/// #3445: a notification of `Nnef_EventExposure` names its type.
#[test]
fn a_notification_to_an_nf_names_its_type_3445() {
    let _guard = lock_globals();
    reset_context();
    block_on(async {
        let mut nf = nextgcore_sbi::test_support::CallbackSink::start().await;
        let api = NorthboundApi::NnefEventExposure;
        send("sub-3445", api, nf.uri(), json!({"notifId": "n"}));
        assert_eq!(nf.next().await, "Nnef_EventExposure_myNotification");
    });
}
