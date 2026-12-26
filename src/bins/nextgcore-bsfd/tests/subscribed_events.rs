//! What a subscriber is told about the PDU sessions of a UE (TS 29.521 §4.2.6.2,
//! §4.2.8.2): those of the S-NSSAI and DNN pairs it named (#3012), and the first and
//! the last one of each pair (#3014). Through the request handler, with a consumer that
//! listens on a socket.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use nextgcore_bsfd::bsf_sbi_request_handler;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::SbiServer;
use nextgcore_sbi::test_support::{poll_until, sbi_server_on_free_port};
use serde_json::{json, Value};

const BSF: &str = "/nbsf-management/v1";
const SESSION: [&str; 2] = [
    "PCF_PDU_SESSION_BINDING_REGISTRATION",
    "PCF_PDU_SESSION_BINDING_DEREGISTRATION",
];
const COMBINATION: [&str; 2] = [
    "SNSSAI_DNN_BINDING_REGISTRATION",
    "SNSSAI_DNN_BINDING_DEREGISTRATION",
];
/// The end of what a test looks at: see [`Consumer::told`].
const FENCE: &str = "PCF_UE_BINDING_REGISTRATION";

/// One for all tests: whoever changes a binding also starts the task that sends what
/// another test's change has left, and that task has to outlive its test.
static RUNTIME: LazyLock<tokio::runtime::Runtime> =
    LazyLock::new(|| tokio::runtime::Runtime::new().expect("a runtime"));

async fn send(request: SbiRequest) -> (u16, Value, String) {
    let resp = bsf_sbi_request_handler(request).await;
    let at = resp.http.get_header("Location").cloned();
    let body = resp.http.content.unwrap_or_default();
    let body = serde_json::from_str(&body).unwrap_or(Value::Null);
    (resp.status, body, at.unwrap_or_default())
}

async fn post(resource: &str, body: &Value) -> (u16, Value, String) {
    let request = SbiRequest::post(format!("{BSF}/{resource}"));
    send(request.with_json_body(body).unwrap()).await
}

/// Register a PDU session of `supi`; where it is.
async fn register(supi: &str, ipv4: &str, dnn: &str, more: Value) -> String {
    let mut binding = json!({
        "supi": supi, "ipv4Addr": ipv4, "dnn": dnn, "snssai": {"sst": 1, "sd": "0000AB"},
        "pcfFqdn": "pcf.example.org",
    });
    for (name, value) in more.as_object().unwrap() {
        binding[name] = value.clone();
    }
    let (status, body, at) = post("pcfBindings", &binding).await;
    assert_eq!(status, 201, "{body}");
    at
}

async fn deregister(at: &str) {
    assert_eq!(send(SbiRequest::delete(at)).await.0, 204, "{at}");
}

fn pair(dnn: &str) -> Value {
    json!({ "snssai": {"sst": 1, "sd": "0000ab"}, "dnn": dnn })
}

/// A consumer that subscribes for one UE.
struct Consumer {
    supi: String,
    uri: String,
    told: Arc<Mutex<Vec<Value>>>,
    /// The most notifications it had to answer at one time.
    at_once: Arc<AtomicUsize>,
    _server: SbiServer,
}

impl Consumer {
    /// One that needs `takes` for each answer.
    async fn new(supi: &str, takes: Duration) -> Self {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        nextgcore_bsfd::test_support::init_context(4096);
        let told = Arc::new(Mutex::new(Vec::new()));
        let at_once = Arc::new(AtomicUsize::new(0));
        let now = Arc::new(AtomicUsize::new(0));
        let (sink, most) = (told.clone(), at_once.clone());
        let (server, addr) = sbi_server_on_free_port(move |req: SbiRequest| {
            let (sink, most, now) = (sink.clone(), most.clone(), now.clone());
            async move {
                most.fetch_max(now.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                let body: Value = serde_json::from_str(&req.http.content.unwrap()).unwrap();
                sink.lock().unwrap().push(body);
                tokio::time::sleep(takes).await;
                now.fetch_sub(1, Ordering::SeqCst);
                SbiResponse::with_status(204)
            }
        })
        .await;
        Self {
            supi: supi.to_string(),
            uri: format!("http://{addr}/notify"),
            told,
            at_once,
            _server: server,
        }
    }

    fn wish(&self, events: &[&str], more: Value) -> Value {
        let mut wish = json!({
            "supi": self.supi, "notifUri": self.uri, "notifCorreId": "c-1", "events": events,
        });
        for (name, value) in more.as_object().unwrap() {
            wish[name] = value.clone();
        }
        wish
    }

    /// Subscribe, also to the event that ends the test; the answer.
    async fn subscribe(&self, events: &[&str], more: Value) -> Value {
        let events = [events, &[FENCE]].concat();
        let (status, answer, _) = post("subscriptions", &self.wish(&events, more)).await;
        assert_eq!(status, 201, "{answer}");
        answer
    }

    /// Every event this consumer was told until now. The events come in order, so when
    /// that of a UE binding made now is there, all others are.
    async fn told(&self) -> Vec<Value> {
        let ue = json!({ "supi": self.supi, "pcfForUeFqdn": "pcf.example.org" });
        assert_eq!(post("pcf-ue-bindings", &ue).await.0, 201);
        let tick = Duration::from_millis(5);
        poll_until(Duration::from_secs(20), tick, || async {
            let mut events = Vec::new();
            for body in self.told.lock().unwrap().iter() {
                assert_eq!(body["notifCorreId"], "c-1");
                events.extend(body["eventNotifs"].as_array().unwrap().clone());
            }
            let end = events.iter().position(|e| e["event"] == FENCE)?;
            events.truncate(end);
            Some(events)
        })
        .await
        .expect("the notifications")
    }
}

/// The name of each event and the DNN it is about.
fn short(events: &[Value]) -> Vec<(String, String)> {
    let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
    let dnn = |e: &Value| match e.get("pcfForPduSessInfos") {
        Some(infos) => text(&infos[0]["dnn"]),
        None => text(&e["matchSnssaiDnns"][0]["dnn"]),
    };
    events.iter().map(|e| (text(&e["event"]), dnn(e))).collect()
}

fn list(events: &[(&str, &str)]) -> Vec<(String, String)> {
    let own = |(a, b): &(&str, &str)| (a.to_string(), b.to_string());
    events.iter().map(own).collect()
}

/// #98: a notification says which PCF has the session, and a binding in an answer has
/// no `expiry`, which `PcfBinding` does not define.
#[test]
fn a_registration_and_a_deregistration_are_told() {
    RUNTIME.block_on(async {
        let supi = "imsi-001010000000099";
        let consumer = Consumer::new(supi, Duration::ZERO).await;
        let wish = json!({ "snssaiDnnPairs": pair("internet") });
        consumer.subscribe(&SESSION, wish).await;
        let binding = json!({
            "supi": supi, "ipv4Addr": "10.98.0.1", "dnn": "internet",
            "snssai": {"sst": 1, "sd": "0000ab"}, "pcfFqdn": "pcf98.example.com",
            "expiry": "2099-01-01T00:00:00Z",
        });
        let (status, answer, at) = post("pcfBindings", &binding).await;
        assert_eq!(status, 201);
        assert_eq!(answer.get("expiry"), None);
        deregister(&at).await;
        let info = json!({
            "dnn": "internet", "snssai": {"sst": 1, "sd": "0000ab"},
            "pcfFqdn": "pcf98.example.com", "ipv4Addr": "10.98.0.1",
        });
        let event = |event| json!({ "event": event, "pcfForPduSessInfos": [info] });
        assert_eq!(consumer.told().await, SESSION.map(event));
    })
}

#[test]
fn only_the_pairs_asked_about_are_told_3012() {
    RUNTIME.block_on(async {
        let supi = "imsi-001010000003012";
        let one = Consumer::new(supi, Duration::ZERO).await;
        let two = Consumer::new(supi, Duration::ZERO).await;
        one.subscribe(&SESSION, json!({ "snssaiDnnPairs": pair("internet") }))
            .await;
        let more = json!({
            "snssaiDnnPairs": pair("internet"),
            "addSnssaiDnnPairs": [pair("IMS"), pair("internet")],
        });
        two.subscribe(&SESSION, more).await;
        let mut at = Vec::new();
        for (n, dnn) in ["internet", "ims", "edge"].iter().enumerate() {
            at.push(register(supi, &format!("10.12.0.{n}"), dnn, json!({})).await);
        }
        // The DNN asked about, in another slice, and in none.
        for (n, slice) in [json!({"sst": 2, "sd": "0000AB"}), json!({"sst": 1})]
            .iter()
            .enumerate()
        {
            let slice = json!({ "snssai": slice });
            at.push(register(supi, &format!("10.12.1.{n}"), "internet", slice).await);
        }
        for at in &at {
            deregister(at).await;
        }
        let (on, off) = (SESSION[0], SESSION[1]);
        assert_eq!(
            short(&one.told().await),
            list(&[(on, "internet"), (off, "internet")])
        );
        let want = [
            (on, "internet"),
            (on, "ims"),
            (off, "internet"),
            (off, "ims"),
        ];
        assert_eq!(short(&two.told().await), list(&want));
    })
}

/// The GPSI is compared when both have one, for a UE binding as well.
#[test]
fn another_gpsi_of_the_ue_is_not_told_3012() {
    RUNTIME.block_on(async {
        let supi = "imsi-001010000003112";
        let consumer = Consumer::new(supi, Duration::ZERO).await;
        let wish = json!({ "gpsi": "msisdn-1", "snssaiDnnPairs": pair("internet") });
        let events = [SESSION[0], COMBINATION[0]];
        consumer.subscribe(&events, wish.clone()).await;
        let with = |gpsi: &str| json!({ "gpsi": gpsi });
        register(supi, "10.12.2.1", "internet", with("msisdn-2")).await;
        // Not one of the UE binding that ends the test either.
        let ue = json!({ "supi": supi, "gpsi": "msisdn-2", "pcfForUeFqdn": "other.example.org" });
        assert_eq!(post("pcf-ue-bindings", &ue).await.0, 201);
        register(supi, "10.12.2.2", "internet", with("msisdn-1")).await;
        register(supi, "10.12.2.3", "internet", json!({})).await;
        let told = consumer.told().await;
        // For this consumer the second session is the first of the combination.
        assert_eq!(
            short(&told),
            list(&[
                (events[0], "internet"),
                (events[1], "internet"),
                (events[0], "internet"),
            ])
        );
        assert_eq!(told[0]["pcfForPduSessInfos"][0]["ipv4Addr"], "10.12.2.2");
        assert_eq!(told[2]["pcfForPduSessInfos"][0]["ipv4Addr"], "10.12.2.3");

        let known = consumer.subscribe(&events, wish).await;
        let known = known["eventNotifs"].as_array().unwrap();
        let addresses: Vec<&str> = known
            .iter()
            .filter_map(|e| e["pcfForPduSessInfos"][0]["ipv4Addr"].as_str())
            .collect();
        assert_eq!(addresses, ["10.12.2.2", "10.12.2.3"]);
        let ues = known.iter().filter(|e| e["event"] == FENCE).count();
        assert_eq!(ues, 1, "the one without a GPSI");
    })
}

#[test]
fn an_event_about_pdu_sessions_needs_a_pair_3012() {
    RUNTIME.block_on(async {
        let consumer = Consumer::new("imsi-001010000003212", Duration::ZERO).await;
        let wish = |event: &str, more| consumer.wish(&[event], more);
        // One about the UE does not.
        let (status, _, at) = post("subscriptions", &wish(FENCE, json!({}))).await;
        assert_eq!(status, 201);

        let replace = async |body: &Value| {
            let request = SbiRequest::put(&at).with_json_body(body).unwrap();
            send(request).await
        };
        for event in [SESSION, COMBINATION].concat() {
            for more in [
                json!({}),
                json!({ "addSnssaiDnnPairs": [pair("internet")] }),
            ] {
                let doc = wish(event, more);
                for (status, body, _) in [post("subscriptions", &doc).await, replace(&doc).await] {
                    assert_eq!(status, 400, "{event}: {body}");
                    assert_eq!(body["cause"], "MANDATORY_IE_MISSING");
                }
            }
        }
        let bad = [
            json!([pair("internet")]),
            json!({ "dnn": "internet" }),
            json!({ "snssai": {"sst": 1} }),
            json!({ "snssai": {"sst": 1}, "dnn": "" }),
            json!({ "snssai": {"sst": 256}, "dnn": "internet" }),
            json!({ "snssai": {"sst": "1"}, "dnn": "internet" }),
            json!({ "snssai": {"sst": 1, "sd": "ab"}, "dnn": "internet" }),
            json!({ "snssai": {"sst": 1, "sd": "00000g"}, "dnn": "internet" }),
        ];
        for bad in bad {
            let first = json!({ "snssaiDnnPairs": bad });
            let (status, body, _) = post("subscriptions", &wish(SESSION[0], first)).await;
            assert_eq!(
                (status, &body["cause"]),
                (400, &json!("MANDATORY_IE_INCORRECT")),
                "{bad}"
            );
            let more = json!({ "snssaiDnnPairs": pair("internet"), "addSnssaiDnnPairs": [bad] });
            let (status, body, _) = post("subscriptions", &wish(SESSION[0], more)).await;
            assert_eq!(
                (status, &body["cause"]),
                (400, &json!("OPTIONAL_IE_INCORRECT")),
                "{bad}"
            );
        }
        let good = json!({ "snssaiDnnPairs": pair("internet") });
        assert_eq!(replace(&wish(SESSION[0], good)).await.0, 200);
    })
}

#[test]
fn the_first_and_the_last_session_of_a_combination_are_told_3014() {
    RUNTIME.block_on(async {
        let supi = "imsi-001010000003014";
        let consumer = Consumer::new(supi, Duration::ZERO).await;
        let wish = json!({
            "snssaiDnnPairs": pair("internet"), "addSnssaiDnnPairs": [pair("ims")],
        });
        let nothing_yet = consumer.subscribe(&COMBINATION, wish.clone()).await;
        assert_eq!(nothing_yet.get("eventNotifs"), None);

        let a = register(supi, "10.14.0.1", "internet", json!({})).await;
        let b = register(supi, "10.14.0.2", "internet", json!({})).await;
        // The same session set up again, before the PCF removes the old binding.
        let again = register(supi, "10.14.0.2", "internet", json!({})).await;
        let c = register(supi, "10.14.0.3", "ims", json!({})).await;
        register("imsi-001010000003015", "10.14.0.4", "internet", json!({})).await;
        let late = Consumer::new(supi, Duration::ZERO).await;
        let known = late.subscribe(&COMBINATION, wish).await;
        assert_eq!(
            known["eventNotifs"],
            json!([{
                "event": COMBINATION[0], "matchSnssaiDnns": [pair("internet"), pair("ims")],
            }])
        );
        for at in [&a, &b, &c, &again] {
            deregister(at).await;
        }
        let event = |event: &str, dnn| json!({ "event": event, "matchSnssaiDnns": [pair(dnn)] });
        let begin = [
            event(COMBINATION[0], "internet"),
            event(COMBINATION[0], "ims"),
        ];
        let end = [
            event(COMBINATION[1], "ims"),
            event(COMBINATION[1], "internet"),
        ];
        assert_eq!(consumer.told().await, [begin, end.clone()].concat());
        assert_eq!(late.told().await, end);
    })
}

/// Of sessions that come and go at the same time, one is the first and one the last.
#[test]
fn sessions_at_the_same_time_have_one_first_and_one_last_3014() {
    RUNTIME.block_on(async {
        let supi = "imsi-001010000003114";
        let consumer = Consumer::new(supi, Duration::ZERO).await;
        let wish = json!({ "snssaiDnnPairs": pair("internet") });
        consumer.subscribe(&COMBINATION, wish).await;
        const ROUNDS: usize = 40;
        for round in 0..ROUNDS {
            let mut tasks = tokio::task::JoinSet::new();
            for n in 0..16 {
                let ipv4 = format!("10.15.{round}.{n}");
                tasks.spawn(async move { register(supi, &ipv4, "internet", json!({})).await });
            }
            let made = tasks.join_all().await;
            let mut tasks = tokio::task::JoinSet::new();
            for at in made {
                tasks.spawn(async move { deregister(&at).await });
            }
            tasks.join_all().await;
        }
        let turn = COMBINATION.map(|e| (e, "internet"));
        assert_eq!(short(&consumer.told().await), list(&turn.repeat(ROUNDS)));
    })
}

/// A consumer that is slow is still told one thing after the other.
#[test]
fn a_slow_consumer_is_told_in_order_3014() {
    RUNTIME.block_on(async {
        let supi = "imsi-001010000003214";
        let consumer = Consumer::new(supi, Duration::from_millis(50)).await;
        let wish = json!({ "snssaiDnnPairs": pair("internet") });
        consumer.subscribe(&COMBINATION, wish).await;
        for _ in 0..5 {
            deregister(&register(supi, "10.16.0.1", "internet", json!({})).await).await;
        }
        let turn = COMBINATION.map(|e| (e, "internet"));
        assert_eq!(short(&consumer.told().await), list(&turn.repeat(5)));
        assert_eq!(consumer.at_once.load(Ordering::SeqCst), 1);
    })
}

/// A patch that moves a binding to another DNN ends one combination and begins one.
#[test]
fn a_binding_that_is_moved_leaves_its_combination_3014() {
    RUNTIME.block_on(async {
        let supi = "imsi-001010000003314";
        let consumer = Consumer::new(supi, Duration::ZERO).await;
        let wish = json!({
            "snssaiDnnPairs": pair("internet"), "addSnssaiDnnPairs": [pair("ims")],
        });
        let events = [SESSION, COMBINATION].concat();
        consumer.subscribe(&events, wish).await;
        let at = register(supi, "10.17.0.1", "internet", json!({})).await;
        for patch in [
            // Neither of these is another combination.
            json!({ "ipv4Addr": "10.17.0.2" }),
            json!({ "gpsi": "msisdn-3" }),
            json!({ "dnn": "ims" }),
        ] {
            let request = SbiRequest::patch(&at).with_json_body(&patch).unwrap();
            assert_eq!(send(request).await.0, 200);
        }
        let want = [
            (SESSION[0], "internet"),
            (COMBINATION[0], "internet"),
            (SESSION[1], "internet"),
            (COMBINATION[1], "internet"),
            (SESSION[0], "ims"),
            (COMBINATION[0], "ims"),
        ];
        assert_eq!(short(&consumer.told().await), list(&want));
    })
}

/// The BSF removes a binding by itself when its `expiry` has passed; this is told too.
#[test]
fn a_binding_that_expires_ends_its_combination_3014() {
    RUNTIME.block_on(async {
        let supi = "imsi-001010000003514";
        let consumer = Consumer::new(supi, Duration::ZERO).await;
        let wish = json!({ "snssaiDnnPairs": pair("internet") });
        consumer.subscribe(&COMBINATION, wish).await;
        let soon = nextgcore_sbi::datetime::now_epoch_secs() + 2;
        let soon = nextgcore_sbi::datetime::epoch_to_rfc3339(soon);
        let at = register(supi, "10.19.0.1", "internet", json!({ "expiry": soon })).await;
        let shutdown = Arc::new(AtomicBool::new(false));
        let stop = shutdown.clone();
        let event_loop = tokio::spawn(nextgcore_bsfd::test_support::run_event_loop(stop));
        let both = || async { (consumer.told.lock().unwrap().len() == 2).then_some(()) };
        let tick = Duration::from_millis(20);
        poll_until(Duration::from_secs(20), tick, both)
            .await
            .expect("both notifications");
        shutdown.store(true, Ordering::SeqCst);
        event_loop.await.unwrap();
        assert_eq!(
            short(&consumer.told().await),
            list(&COMBINATION.map(|e| (e, "internet")))
        );
        assert_eq!(send(SbiRequest::delete(&at)).await.0, 404);
    })
}

/// The answer says what was taken: not an event the BSF does not know, and of the
/// features those it has for subscriptions.
#[test]
fn an_unknown_event_is_not_in_the_answer_3014() {
    RUNTIME.block_on(async {
        let consumer = Consumer::new("imsi-001010000003414", Duration::ZERO).await;
        let more = json!({ "snssaiDnnPairs": pair("internet"), "suppFeat": "3FF" });
        let doc = consumer.wish(&[COMBINATION[0], "A_LATER_EVENT", COMBINATION[0]], more);
        let (status, answer, _) = post("subscriptions", &doc).await;
        assert_eq!(status, 201);
        assert_eq!(answer["events"], json!([COMBINATION[0]]));
        assert_eq!(answer["suppFeat"], "a0");
        assert_eq!(answer["snssaiDnnPairs"], doc["snssaiDnnPairs"]);

        let doc = consumer.wish(&["A_LATER_EVENT"], json!({}));
        let (status, answer, _) = post("subscriptions", &doc).await;
        assert_eq!(
            (status, &answer["cause"]),
            (400, &json!("EVENT_NOT_SUPPORTED"))
        );
    })
}
