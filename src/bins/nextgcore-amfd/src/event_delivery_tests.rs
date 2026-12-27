use super::*;
use crate::namf_server::{fire_amf_event, test_namf_request_handler};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::SbiServer;
use serde_json::json;
use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::Instant;

/// A consumer that gives `answers` one by one, then 204, and keeps which reports it got.
struct Consumer {
    _server: SbiServer,
    uri: String,
    got: Arc<Mutex<Vec<String>>>,
}

impl Consumer {
    async fn that_answers(answers: Vec<SbiResponse>) -> Self {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        // The SBI client would hold back what goes to a consumer that asked for a pause
        // (#2922), and the waits of the AMF are shorter in tests.
        nextgcore_sbi::set_shed_policy_override(nextgcore_sbi::overload::ShedPolicy::Never);
        crate::context::amf_context_init(64, 1024, 4096);
        let got: Arc<Mutex<Vec<String>>> = Arc::default();
        let (sink, answers) = (Arc::clone(&got), Mutex::new(VecDeque::from(answers)));
        let (server, addr) =
            nextgcore_sbi::test_support::sbi_server_on_free_port(move |req: SbiRequest| {
                let body = req.http.content.as_deref().unwrap_or("null");
                let body: Value = serde_json::from_str(body).expect("json");
                assert_eq!(body["notifyCorrelationId"], "c-2638");
                let state = body["reportList"][0]["reachability"].as_str();
                let mut got = sink.lock().expect("got");
                got.push(state.expect("a report").to_string());
                let answer = answers.lock().expect("answers").pop_front();
                async move { answer.unwrap_or_else(SbiResponse::no_content) }
            })
            .await;
        Self {
            _server: server,
            uri: format!("http://{addr}/n"),
            got,
        }
    }

    fn got(&self) -> Vec<String> {
        self.got.lock().expect("got").clone()
    }

    async fn gets(&self, n: usize) {
        for _ in 0..1000 {
            if self.got().len() >= n {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("{n} wanted: {:?}", self.got());
    }

    /// Subscribe to the reachability of `supi`.
    async fn subscribe(&self, supi: &str, options: Value) -> String {
        let body = json!({
            "subscription": {
                "eventList": [{ "type": "REACHABILITY_REPORT" }],
                "eventNotifyUri": self.uri,
                "notifyCorrelationId": "c-2638",
                "nfId": "00000000-0000-4000-8000-000000002638",
                "supi": supi,
                "options": options,
            }
        });
        let answer = request(SbiRequest::post("/namf-evts/v1/subscriptions"), &body).await;
        assert_eq!(answer.status, 201, "{:?}", answer.http.content);
        let answer: Value = serde_json::from_str(answer.http.content.as_deref().unwrap()).unwrap();
        answer["subscriptionId"]
            .as_str()
            .expect("an ID")
            .to_string()
    }
}

async fn request(request: SbiRequest, body: &Value) -> SbiResponse {
    test_namf_request_handler(request.with_json_body(body).expect("json")).await
}

/// Report `n` about the UE. The state only tells the reports apart.
fn report(supi: &str, n: usize) {
    let state = json!({ "reachability": n.to_string() });
    fire_amf_event("REACHABILITY_REPORT", Some(supi), state);
}

fn status(status: u16) -> SbiResponse {
    SbiResponse::with_status(status)
}

/// Until nothing waits for the subscription.
async fn sent(id: &str) {
    for _ in 0..2000 {
        if !DELIVERY.is_busy(id) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{id} still waits");
}

fn given_up(reason: &str) -> u64 {
    let mut out = String::new();
    GIVEN_UP.render(&mut out);
    let line = format!("amf_event_notifications_given_up_total{{reason=\"{reason}\"}} ");
    let value = out.lines().find_map(|l| l.strip_prefix(line.as_str()));
    value.map_or(0, |v| v.trim().parse().expect("a number"))
}

/// The consumer is away for a moment, and asks for a pause: it still gets every report, in
/// their order.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_notification_is_repeated_and_the_order_kept_2638() {
    let busy = status(429).with_header("Retry-After", "1");
    let consumer = Consumer::that_answers(vec![status(503), busy]).await;
    let supi = "imsi-001010000263801";
    let id = consumer
        .subscribe(supi, json!({ "trigger": "CONTINUOUS" }))
        .await;
    let start = Instant::now();
    for n in 1..=3 {
        report(supi, n);
    }
    sent(&id).await;
    assert_eq!(consumer.got(), ["1", "1", "1", "2", "3"]);
    assert!(start.elapsed() >= Duration::from_secs(1), "Retry-After");
    forget(&id);
}

/// A report counts against `maxReports` once, however often it is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_repeated_report_counts_once_2638() {
    let consumer = Consumer::that_answers(vec![status(500), status(502)]).await;
    let supi = "imsi-001010000263802";
    let options = json!({ "trigger": "CONTINUOUS", "maxReports": 2 });
    let id = consumer.subscribe(supi, options).await;
    for n in 1..=3 {
        report(supi, n);
    }
    sent(&id).await;
    assert_eq!(consumer.got(), ["1", "1", "1", "2"]);
}

/// A consumer that stays away is given up after five attempts, and holds up no other one.
/// Another answer than a failure of the moment is final.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_consumer_that_is_away_is_given_up_and_holds_up_nobody_2638() {
    let supi = "imsi-001010000263803";
    let options = json!({ "trigger": "CONTINUOUS" });
    let pause = status(503).with_header("Retry-After", "2");
    let slow = Consumer::that_answers(vec![pause]).await;
    let away = Consumer::that_answers((0..5).map(|_| status(500)).collect()).await;
    let refusing = Consumer::that_answers(vec![status(404)]).await;
    let before = (given_up("no_success"), given_up("refused"));
    let slow_id = slow.subscribe(supi, options.clone()).await;
    let away_id = away.subscribe(supi, options.clone()).await;
    let refusing_id = refusing.subscribe(supi, options).await;
    report(supi, 1);
    report(supi, 2);
    sent(&away_id).await;
    sent(&refusing_id).await;
    assert_eq!(away.got(), ["1", "1", "1", "1", "1", "2"]);
    assert_eq!(refusing.got(), ["1", "2"]);
    assert!(given_up("no_success") > before.0);
    assert!(given_up("refused") > before.1);
    assert!(DELIVERY.is_busy(&slow_id), "it still waits");
    sent(&slow_id).await;
    assert_eq!(slow.got(), ["1", "1", "2"]);
}

/// The consumer unsubscribes while its reports wait: it gets nothing more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_is_sent_after_the_unsubscription_2638() {
    let busy = status(503).with_header("Retry-After", "1");
    let consumer = Consumer::that_answers(vec![busy]).await;
    let supi = "imsi-001010000263804";
    let id = consumer
        .subscribe(supi, json!({ "trigger": "CONTINUOUS" }))
        .await;
    report(supi, 1);
    report(supi, 2);
    consumer.gets(1).await;
    let delete = SbiRequest::delete(format!("/namf-evts/v1/subscriptions/{id}"));
    assert_eq!(test_namf_request_handler(delete).await.status, 204);
    sent(&id).await;
    assert_eq!(consumer.got(), ["1"]);
}

/// The consumer names another URI while its reports wait: they go there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn waiting_reports_go_to_the_new_uri_2638() {
    let busy = status(503).with_header("Retry-After", "1");
    let old = Consumer::that_answers(vec![busy]).await;
    let new = Consumer::that_answers(vec![]).await;
    let supi = "imsi-001010000263805";
    let id = old
        .subscribe(supi, json!({ "trigger": "CONTINUOUS" }))
        .await;
    report(supi, 1);
    report(supi, 2);
    old.gets(1).await;
    let patch = SbiRequest::patch(format!("/namf-evts/v1/subscriptions/{id}"));
    let change =
        json!([{ "op": "replace", "path": "/subscription/eventNotifyUri", "value": new.uri }]);
    let answer = test_namf_request_handler(
        patch.with_body(change.to_string(), "application/json-patch+json"),
    )
    .await;
    assert!(answer.is_success(), "{:?}", answer.http.content);
    sent(&id).await;
    assert_eq!(
        (old.got().len(), new.got()),
        (1, vec!["1".into(), "2".into()])
    );
}

/// The subscription expires while its reports wait: they are not sent, whether it has been
/// removed meanwhile or not, and do not count as given up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_is_sent_after_the_expiry_2638() {
    for swept in [false, true] {
        let busy = status(503).with_header("Retry-After", "1");
        let consumer = Consumer::that_answers(vec![busy]).await;
        let supi = "imsi-001010000263806";
        let id = consumer
            .subscribe(supi, json!({ "trigger": "CONTINUOUS" }))
            .await;
        report(supi, 1);
        report(supi, 2);
        consumer.gets(1).await;
        let ctx = crate::context::amf_self();
        {
            let guard = ctx.read().expect("context");
            let mut sub = guard.event_subscription_find(&id).expect("stored");
            let events = sub.events.clone();
            sub.expiry = Some(std::time::SystemTime::now());
            assert!(guard.event_subscription_update(sub, &events));
            if swept {
                guard.event_subscriptions_remove_expired();
                assert!(guard.event_subscription_find(&id).is_none());
            }
        }
        sent(&id).await;
        assert_eq!(consumer.got(), ["1"], "swept: {swept}");
    }
}

/// Its last report ended the subscription before the expiry: the consumer still gets what
/// it had not got by then.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_last_report_is_sent_after_the_expiry_2638() {
    let busy = status(503).with_header("Retry-After", "3");
    let consumer = Consumer::that_answers(vec![busy]).await;
    let supi = "imsi-001010000263807";
    let expiry = std::time::SystemTime::now() + Duration::from_secs(2);
    let options = json!({
        "trigger": "CONTINUOUS",
        "maxReports": 2,
        "expiry": crate::namf_server::system_time_to_rfc3339(expiry),
    });
    let id = consumer.subscribe(supi, options).await;
    for n in 1..=3 {
        report(supi, n);
    }
    consumer.gets(1).await;
    sent(&id).await;
    assert!(std::time::SystemTime::now() > expiry);
    assert_eq!(consumer.got(), ["1", "1", "2"]);
}
