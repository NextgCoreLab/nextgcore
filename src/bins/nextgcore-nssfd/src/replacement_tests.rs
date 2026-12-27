//! Network Slice Replacement (#2994): the file, the subscription and the notifications, with a
//! consumer that listens.

use super::*;
use context::NssfContext;
use nextgcore_sbi::test_support::sbi_server_on_free_port;
use replacement::{load, parse, run, Notifier, EVENT};
use serde_json::{json, Value};
use std::sync::atomic::AtomicU16;
use tokio::sync::mpsc::UnboundedReceiver;

const SUBSCRIPTIONS: &str = "/nnssf-nssaiavailability/v1/nssai-availability/subscriptions";
const AMF: &str = "aaaaaaaa-2994-4000-8000-000000000001";
const ONE_BY_TWO: &str = "- { snssai: { sst: 1, sd: '000001' }, alternative: { sst: 2 } }";

fn replace(text: &str) {
    replacement::apply(parse(text).expect("a good file"));
}

fn body(resp: &SbiResponse) -> Value {
    serde_json::from_str(resp.http.content.as_deref().unwrap_or("null")).expect("JSON")
}

/// An AMF that keeps the notifications and gives each the status in `answers`.
struct Consumer {
    server: SbiServer,
    uri: String,
    got: UnboundedReceiver<Value>,
    answers: Arc<AtomicU16>,
}

impl Consumer {
    async fn start() -> Self {
        nextgcore_sbi::test_support::use_dev_profile();
        let answers = Arc::new(AtomicU16::new(204));
        let status = answers.clone();
        let (sink, got) = tokio::sync::mpsc::unbounded_channel();
        let (server, addr) = sbi_server_on_free_port(move |req: SbiRequest| {
            let text = req.http.content.as_deref().unwrap_or("null");
            let _ = sink.send(serde_json::from_str(text).expect("JSON"));
            let status = status.load(Ordering::SeqCst);
            async move { SbiResponse::with_status(status) }
        })
        .await;
        let uri = format!("http://{addr}/notify");
        Self {
            server,
            uri,
            got,
            answers,
        }
    }

    /// The body of a subscription to the replacement of `snssais`, with the members of `more`.
    fn subscription(&self, snssais: Value, more: Value) -> Value {
        let mut data = json!({
            "nfNssaiAvailabilityUri": self.uri,
            "event": EVENT,
            "nsrpSubscribeInfo": { "snssaiToSubscribe": snssais, "nfType": "AMF", "nfId": AMF },
        });
        let more = more.as_object().expect("object").clone();
        data.as_object_mut().expect("object").extend(more);
        data
    }

    /// The next `altNssai`.
    async fn told(&mut self) -> Value {
        let next = tokio::time::timeout(Duration::from_secs(10), self.got.recv()).await;
        let mut body = next.expect("a notification").expect("the consumer runs");
        assert!(body["subscriptionId"].is_string());
        assert!(body.get("authorizedNssaiAvailabilityData").is_none());
        body["altNssai"].take()
    }

    async fn hears_nothing(&mut self) {
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(self.got.try_recv().is_err());
    }
}

async fn send(mut req: SbiRequest) -> SbiResponse {
    req.oauth2_subject = Some(AMF.to_string());
    nssf_sbi_request_handler(req).await
}

async fn subscribe(data: &Value) -> SbiResponse {
    let req = SbiRequest::post(SUBSCRIPTIONS).with_json_body(data);
    send(req.expect("encode")).await
}

async fn subscribed(data: &Value) -> Value {
    let resp = subscribe(data).await;
    assert_eq!(resp.status, 201, "{:?}", resp.http.content);
    body(&resp)
}

async fn patch(id: &Value, ops: Value) -> SbiResponse {
    let uri = format!("{SUBSCRIPTIONS}/{}", id.as_str().expect("an ID"));
    let req = SbiRequest::patch(uri).with_body(ops.to_string(), "application/json-patch+json");
    send(req).await
}

/// Waits until the notifier has taken in the last answer, which it does after the consumer
/// got the notification, and lets it go through the subscriptions again.
async fn next_round(notifier: &Arc<Notifier>) {
    tokio::time::sleep(Duration::from_millis(100)).await;
    notifier.notify_due();
}

fn slice(sst: u8, sd: &str) -> Value {
    json!({ "sst": sst, "sd": sd })
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the guard over the process-global context
async fn a_consumer_hears_of_a_replacement_and_of_its_end_2994() {
    let _guard = context::nssf_test_guard(16);
    replace("[]");
    let mut amf = Consumer::start().await;
    let mut other = Consumer::start().await;
    let created = subscribed(&amf.subscription(json!([slice(1, "000001")]), json!({}))).await;
    assert_eq!(created["acceptedEvents"], json!([EVENT]));
    assert_eq!(created["supportedFeatures"], "40");
    subscribed(&other.subscription(json!([slice(1, "000009")]), json!({}))).await;
    let notifier = Arc::new(Notifier::default());
    notifier.notify_due();
    amf.hears_nothing().await;

    replace(ONE_BY_TWO);
    notifier.notify_due();
    let unavailable = json!([{
        "snssai": slice(1, "000001"), "status": "UNAVAILABLE", "altSnssai": { "sst": 2 },
    }]);
    assert_eq!(amf.told().await, unavailable);
    // Once is enough.
    next_round(&notifier).await;
    amf.hears_nothing().await;

    // Another alternative is told too.
    replace("- { snssai: { sst: 1, sd: '000001' }, alternative: { sst: 3 }, percent_of_ues: 30 }");
    notifier.notify_due();
    let told = amf.told().await;
    assert_eq!(told[0]["altSnssai"], json!({ "sst": 3 }));
    assert_eq!(told[0]["mitigationInfo"], json!({ "percValueNumUes": 30 }));

    replace("[]");
    next_round(&notifier).await;
    let available = json!([{
        "snssai": slice(1, "000001"), "status": "AVAILABLE",
        "nsReplTerminInd": "ALL_UES_TERMINATION",
    }]);
    assert_eq!(amf.told().await, available);
    next_round(&notifier).await;
    amf.hears_nothing().await;
    other.hears_nothing().await;
    amf.server.stop().await.expect("stop");
    other.server.stop().await.expect("stop");
}

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn a_new_subscription_hears_of_what_is_in_force_2994() {
    let _guard = context::nssf_test_guard(16);
    replace(
        "- { snssai: { sst: 1 }, alternative: { sst: 2 }, new_ues_only: true, ends_for_new_ues_only: true }\n\
         - { snssai: { sst: 1 }, alternative: { sst: 4 }, home_plmn: { mcc: '001', mnc: '01' } }",
    );
    let mut amf = Consumer::start().await;
    // An empty array stands for all S-NSSAIs, here of the serving PLMN.
    let created = subscribed(&amf.subscription(json!([]), json!({}))).await;
    let mut home = Consumer::start().await;
    let info = json!({ "snssaiToSubscribe": [], "nfType": "NSSF", "nfId": AMF,
        "plmnId": { "mcc": "001", "mnc": "01" } });
    subscribed(&home.subscription(json!([]), json!({ "nsrpSubscribeInfo": info }))).await;
    let notifier = Arc::new(Notifier::default());
    notifier.notify_due();
    let told = amf.told().await;
    assert_eq!(told.as_array().map(Vec::len), Some(1));
    assert_eq!(told[0]["altSnssai"], json!({ "sst": 2 }));
    assert_eq!(told[0]["mitigationInfo"], json!({ "newUesInd": true }));
    let told = home.told().await;
    assert_eq!(told.as_array().map(Vec::len), Some(1));
    assert_eq!(told[0]["altSnssai"], json!({ "sst": 4 }));
    assert_eq!(told[0]["plmnId"], json!({ "mcc": "001", "mnc": "01" }));

    // A modification keeps what the consumer knows.
    next_round(&notifier).await;
    let ops = json!([{ "op": "add", "path": "/nsrpSubscribeInfo/snssaiToSubscribe/-",
        "value": { "sst": 1 } }]);
    let patched = patch(&created["subscriptionId"], ops).await;
    assert_eq!(patched.status, 200, "{:?}", patched.http.content);
    next_round(&notifier).await;
    amf.hears_nothing().await;
    replace("[]");
    notifier.notify_due();
    let told = amf.told().await;
    assert_eq!(told[0]["nsReplTerminInd"], "NEW_UES_TERMINATION");
    amf.server.stop().await.expect("stop");
    home.server.stop().await.expect("stop");
}

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn a_notification_that_fails_is_sent_again_2994() {
    let _guard = context::nssf_test_guard(16);
    replace(ONE_BY_TWO);
    let mut amf = Consumer::start().await;
    amf.answers.store(503, Ordering::SeqCst);
    subscribed(&amf.subscription(json!([]), json!({}))).await;
    let notifier = Arc::new(Notifier::default());
    notifier.notify_due();
    // Not a second one while the first is under way.
    notifier.notify_due();
    let first = amf.told().await;
    // Not at once: the first pause is two seconds.
    next_round(&notifier).await;
    amf.hears_nothing().await;
    amf.answers.store(204, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(2)).await;
    notifier.notify_due();
    assert_eq!(amf.told().await, first);
    next_round(&notifier).await;
    amf.hears_nothing().await;
    amf.server.stop().await.expect("stop");
}

/// The event is offered with a file only, and each consumer gets the events it asked for.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn the_event_is_offered_with_a_file_2994() {
    const STATUS: &str = "SNSSAI_STATUS_CHANGE_REPORT";
    let _guard = context::nssf_test_guard(16);
    let mut amf = Consumer::start().await;
    let only = amf.subscription(json!([]), json!({}));
    let both = amf.subscription(json!([]), json!({ "additionalEvents": [STATUS] }));
    assert_eq!(subscribe(&only).await.status, 400);
    let created = subscribed(&both).await;
    assert_eq!(created["acceptedEvents"], json!([STATUS]));
    assert!(created.get("supportedFeatures").is_none());

    replace("[]");
    let availability = json!({ "supportedNssaiAvailabilityData": [{
        "tai": { "plmnId": { "mcc": "999", "mnc": "70" }, "tac": "000001" },
        "supportedSnssaiList": [{ "sst": 1 }],
    }]});
    let doc = "/nnssf-nssaiavailability/v1/nssai-availability/aaaaaaaa-2994-4000-8000-000000000002";
    let put = SbiRequest::put(doc).with_json_body(&availability);
    let mut put = put.expect("encode");
    put.oauth2_subject = Some("aaaaaaaa-2994-4000-8000-000000000002".to_string());
    subscribed(&only).await;
    assert_eq!(nssf_sbi_request_handler(put).await.status, 200);
    // The one that asked for the status, and not the one that asked for the replacement.
    let next = tokio::time::timeout(Duration::from_secs(10), amf.got.recv()).await;
    let next = next.expect("a notification").expect("the consumer runs");
    assert_eq!(next["subscriptionId"], created["subscriptionId"]);
    assert!(next["authorizedNssaiAvailabilityData"].is_array());
    amf.hears_nothing().await;
    let created = subscribed(&only).await;
    assert!(created.get("authorizedNssaiAvailabilityData").is_none());

    let created = subscribed(&both).await;
    assert_eq!(created["acceptedEvents"], json!([EVENT, STATUS]));
    assert!(created["authorizedNssaiAvailabilityData"].is_array());
    // Both stay with a modification.
    let ops = json!([{ "op": "add", "path": "/supportedFeatures", "value": "1" }]);
    let patched = body(&patch(&created["subscriptionId"], ops).await);
    assert_eq!(patched["acceptedEvents"], json!([EVENT, STATUS]));
    assert_eq!(patched["supportedFeatures"], "41");
    amf.server.stop().await.expect("stop");
}

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn a_wrong_subscription_is_refused_2994() {
    let _guard = context::nssf_test_guard(16);
    replace("[]");
    let cause = |info: Value| async move {
        let mut data = json!({ "nfNssaiAvailabilityUri": "http://127.0.0.1:9/", "event": EVENT });
        data["nsrpSubscribeInfo"] = info;
        nextgcore_sbi::test_support::use_dev_profile();
        let resp = subscribe(&data).await;
        assert_eq!(resp.status, 400);
        body(&resp)["cause"].take()
    };
    assert_eq!(cause(Value::Null).await, "MANDATORY_IE_MISSING");
    for wrong in [
        json!({ "nfType": "AMF", "nfId": AMF }),
        json!({ "snssaiToSubscribe": [{ "sst": 256 }], "nfType": "AMF", "nfId": AMF }),
        json!({ "snssaiToSubscribe": [], "nfId": AMF }),
        json!({ "snssaiToSubscribe": [], "nfType": "AMF" }),
        json!({ "snssaiToSubscribe": [], "nfType": "AMF", "nfId": AMF, "plmnId": { "mcc": "1" } }),
    ] {
        assert_eq!(
            cause(wrong.clone()).await,
            "OPTIONAL_IE_INCORRECT",
            "{wrong}"
        );
    }
}

/// What a consumer was told is in the state file: when the replacement ends while the NSSF is
/// down, the consumer hears of it after the start, also when there is no file any more.
#[test]
fn a_restart_keeps_what_was_told_2994() {
    nextgcore_sbi::test_support::use_dev_profile();
    let _guard = context::nssf_test_guard(16);
    let dir = std::env::temp_dir().join(format!("nssf-2994-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("a directory");
    let state = dir.join("state.json");
    let told = parse(
        "- { snssai: { sst: 1, sd: 'abcdef' }, alternative: { sst: 2 }, percent_of_ues: 0, \
             ends_for_new_ues_only: true, home_plmn: { mcc: '001', mnc: '001' } }\n\
         - { snssai: { sst: 3 }, alternative: { sst: 2 }, new_ues_only: true }\n\
         - { snssai: { sst: 4 }, alternative: { sst: 2 } }",
    )
    .expect("good");
    replace("[]");
    let data = json!({ "nfNssaiAvailabilityUri": "http://127.0.0.1:9/", "event": EVENT,
        "additionalEvents": ["SNSSAI_STATUS_CHANGE_REPORT"],
        "nsrpSubscribeInfo": { "snssaiToSubscribe": [{ "sst": 1 }], "nfType": "NSSF",
            "nfId": AMF, "plmnId": { "mcc": "001", "mnc": "001" } } });
    let sub = subscription_from_json("sub", &data).expect("good");
    let before = NssfContext::with_state_path(&state);
    before.subscription_add(sub);
    before.replacement_told("sub", told.clone());
    let expected = before.subscription_get("sub").expect("stored");
    let after = NssfContext::with_state_path(&state);
    let restored = after.subscription_get("sub").expect("restored");
    assert_eq!(restored.replacement, expected.replacement);
    assert_eq!(restored.accepted_events, expected.accepted_events);
    assert_eq!(restored.additional_events, expected.additional_events);
    assert_eq!(after.replacement_subscriptions(0).len(), 1);
    assert!(after.replacement_subscriptions(u64::MAX).is_empty());
    let kept = restored.replacement.expect("kept").told_to_persist();
    assert_eq!(kept.len(), told.len());
    std::fs::remove_dir_all(&dir).expect("remove");
}

#[test]
fn a_wrong_file_is_refused_2994() {
    assert!(parse("[]").expect("none").is_empty());
    let good = "{ snssai: { sst: 1 }, alternative: { sst: 2 }";
    for (wrong, why) in [
        (String::new(), "no list"),
        ("replacements: []".to_string(), "no list"),
        ("- { snssai: { sst: 1 } }".to_string(), "alternative"),
        (format!("- {good}, new_ues: true }}"), "new_ues"),
        (format!("- {good}, percent_of_ues: 101 }}"), "over 100"),
        (
            format!("- {good}, percent_of_ues: 5, new_ues_only: true }}"),
            "exclude",
        ),
        (
            format!("- {good}, home_plmn: {{ mcc: 1, mnc: '01' }} }}"),
            "home_plmn",
        ),
        (
            "- { snssai: { sst: 1, sd: 1 }, alternative: { sst: 2 } }".to_string(),
            "snssai.sd",
        ),
        (
            "- { snssai: { sst: 1 }, alternative: { sst: 2, sd: 'abcdeg' } }".to_string(),
            "alternative.sd",
        ),
        (format!("- {good} }}\n- {good} }}"), "entry 2: its S-NSSAI"),
        (
            "- { snssai: { sst: 1 }, alternative: { sst: 1 } }".to_string(),
            "is replaced too",
        ),
        (
            format!("- {{ snssai: {{ sst: 3 }}, alternative: {{ sst: 1 }} }}\n- {good} }}"),
            "entry 1: its alternative",
        ),
    ] {
        let refused = parse(&wrong).expect_err(&wrong);
        assert!(refused.contains(why), "{wrong}: {refused}");
    }
    // The same S-NSSAI of two PLMNs is two S-NSSAIs.
    let two = format!("- {good} }}\n- {good}, home_plmn: {{ mcc: '001', mnc: '01' }} }}");
    assert_eq!(parse(&two).expect("good").len(), 2);
    let missing = load(std::path::Path::new("/nonexistent/2994.yaml")).expect_err("no file");
    assert!(missing.contains("/nonexistent/2994.yaml"), "{missing}");
}

/// The whole of it: the file changes while the NSSF runs.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn the_file_is_read_again_2994() {
    let _guard = context::nssf_test_guard(16);
    let file = std::env::temp_dir().join(format!("nssf-2994-{}.yaml", uuid::Uuid::new_v4()));
    std::fs::write(&file, "[]").expect("write");
    replacement::apply(load(&file).expect("good"));
    let mut amf = Consumer::start().await;
    subscribed(&amf.subscription(json!([]), json!({}))).await;
    let running = tokio::spawn(run(Some(file.clone())));
    std::fs::write(&file, ONE_BY_TWO).expect("write");
    assert_eq!(amf.told().await[0]["status"], "UNAVAILABLE");
    // An empty file, as while it is written, or no file changes nothing.
    std::fs::write(&file, "").expect("write");
    tokio::time::sleep(Duration::from_millis(3200)).await;
    std::fs::remove_file(&file).expect("remove");
    tokio::time::sleep(Duration::from_millis(3200)).await;
    amf.hears_nothing().await;
    std::fs::write(&file, "[]").expect("write");
    assert_eq!(amf.told().await[0]["status"], "AVAILABLE");
    running.abort();
    std::fs::remove_file(&file).expect("remove");
    amf.server.stop().await.expect("stop");
}
