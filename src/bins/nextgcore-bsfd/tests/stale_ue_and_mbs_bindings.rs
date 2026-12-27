//! #3210 (TS 29.521 §4.2.2.3, §4.2.2.4, §4.2.8.2): the PCF of a UE and of an MBS session is
//! asked at `cleanUpCallbackUri` whether its bindings are still valid. Through the request
//! handler, with a PCF and a subscriber that listen on a socket.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use nextgcore_bsfd::context::{bsf_self, now_epoch};
use nextgcore_bsfd::stale::{ask_about_due, CleanUp, Kind};
use nextgcore_bsfd::{bsf_sbi_request_handler, metrics};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::test_support::{poll_until, sbi_server_on_free_port};
use serde_json::{json, Value};

const BSF: &str = "/nbsf-management/v1";
const TICK: Duration = Duration::from_millis(10);

/// The resource of `kind`, and the binding number `n` of it.
fn binding(kind: Kind, n: u32) -> (&'static str, Value) {
    match kind {
        Kind::PduSession => unreachable!("not of this file"),
        Kind::Ue => (
            "pcf-ue-bindings",
            json!({ "supi": format!("imsi-99970000032100{n}"), "pcfForUeFqdn": "pcf.example.org" }),
        ),
        Kind::MbsSession => {
            let plmn = json!({ "mcc": "999", "mnc": "70" });
            let tmgi = json!({ "mbsServiceId": format!("00321{n}"), "plmnId": plmn });
            let of = json!({ "mbsSessionId": { "tmgi": tmgi }, "pcfFqdn": "pcf.example.org" });
            ("pcf-mbs-bindings", of)
        }
    }
}

async fn send(request: SbiRequest) -> (u16, String, String) {
    let resp = bsf_sbi_request_handler(request).await;
    let at = resp.http.get_header("Location").cloned();
    let id = at.and_then(|at| at.rsplit('/').next().map(str::to_string));
    let body = resp.http.content.unwrap_or_default();
    (resp.status, body, id.unwrap_or_default())
}

/// Register the binding number `n` with `more`. The status, the body and the binding ID.
async fn register(kind: Kind, n: u32, more: Value) -> (u16, String, String) {
    let (resource, mut body) = binding(kind, n);
    for (name, value) in more.as_object().unwrap() {
        body[name] = value.clone();
    }
    let request = SbiRequest::post(format!("{BSF}/{resource}"));
    send(request.with_json_body(&body).unwrap()).await
}

async fn is_there(kind: Kind, id: &str) -> bool {
    let (resource, _) = binding(kind, 0);
    let (status, body, _) = send(SbiRequest::get(format!("{BSF}/{resource}/{id}"))).await;
    assert!(!body.contains("secret"), "the callback is told to nobody");
    status == 200
}

async fn patch(kind: Kind, id: &str, uri: Value) -> u16 {
    let (resource, _) = binding(kind, 0);
    let mut request = SbiRequest::patch(format!("{BSF}/{resource}/{id}"));
    let body = json!({ "cleanUpCallbackUri": uri }).to_string();
    request.http.set_content(body);
    send(request).await.0
}

/// When its PCF is asked, after `change`.
fn change(kind: Kind, id: &str, change: impl FnOnce(&mut CleanUp)) -> CleanUp {
    let bsf = bsf_self();
    let bsf = bsf.read().unwrap();
    if kind == Kind::Ue {
        let mut held = bsf.ue_binding_find_by_id(id).expect("stored");
        change(&mut held.clean_up);
        assert!(bsf.ue_binding_update(&held));
        return held.clean_up;
    }
    let mut held = bsf.mbs_binding_find_by_id(id).expect("stored");
    change(&mut held.clean_up);
    assert!(bsf.mbs_binding_update(&held));
    held.clean_up
}

fn clean_up(kind: Kind, id: &str) -> CleanUp {
    change(kind, id, |_| {})
}

fn is_due(clean_up: &mut CleanUp) {
    clean_up.check_at = Some(0);
}

/// What a stand-in got, and what it answers.
#[derive(Default)]
struct Peer {
    got: Mutex<Vec<Value>>,
    answer: Mutex<Option<Value>>,
}

impl Peer {
    async fn next(&self) -> Value {
        let budget = Duration::from_secs(10);
        let got = poll_until(budget, TICK, || async { self.got.lock().unwrap().pop() });
        got.await.expect("a request")
    }
}

async fn start(peer: &Arc<Peer>) -> (nextgcore_sbi::server::SbiServer, String) {
    let peer = Arc::clone(peer);
    let (server, addr) = sbi_server_on_free_port(move |request: SbiRequest| {
        let body = serde_json::from_str(request.http.content.as_deref().unwrap_or("null"));
        peer.got.lock().unwrap().push(body.expect("JSON"));
        let answer = peer.answer.lock().unwrap().clone();
        async move {
            match answer {
                Some(answer) => SbiResponse::with_status(200)
                    .with_json_body(&answer)
                    .unwrap(),
                None => SbiResponse::with_status(500),
            }
        }
    })
    .await;
    (server, format!("http://{addr}/stale/secret"))
}

fn sorted(mut ids: Vec<&str>) -> Value {
    ids.sort_unstable();
    json!(ids)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pcf_is_asked_about_its_ue_and_mbs_bindings_3210() {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    nextgcore_bsfd::test_support::init_context(100);
    let (pcf, subscriber) = (Arc::new(Peer::default()), Arc::new(Peer::default()));
    let (pcf_server, uri) = start(&pcf).await;
    let (subscriber_server, notif_uri) = start(&subscriber).await;
    let subscription = json!({
        "notifUri": notif_uri, "notifCorreId": "3210", "supi": "imsi-999700000321002",
        "events": ["PCF_UE_BINDING_DEREGISTRATION"],
    });
    let request = SbiRequest::post(format!("{BSF}/subscriptions"));
    let (status, body, _) = send(request.with_json_body(&subscription).unwrap()).await;
    assert_eq!(status, 201, "{body}");

    let supports = json!({ "suppFeat": "100", "cleanUpCallbackUri": uri });
    for (kind, metric) in [(Kind::Ue, "ue"), (Kind::MbsSession, "mbs")] {
        let mut ids = Vec::new();
        for n in 1..=2 {
            let (status, body, id) = register(kind, n, supports.clone()).await;
            assert_eq!(status, 201, "{body}");
            assert!(body.contains(r#""suppFeat":"100""#), "{body}");
            assert!(!body.contains("secret"), "{body}");
            let first = clean_up(kind, &id).check_at.expect("a question");
            assert!(first > now_epoch() + 1000, "not at once");
            ids.push(id);
        }
        // A PCF that does not support it, and one that wants no question.
        let (_, body, old) = register(kind, 3, json!({ "cleanUpCallbackUri": uri })).await;
        assert!(!body.contains("suppFeat"), "{body}");
        let (_, _, plain) = register(kind, 4, json!({ "suppFeat": "100" })).await;
        for id in [&old, &plain] {
            assert_eq!(change(kind, id, is_due).callback, None, "{kind:?}");
        }
        let not_one = json!({ "suppFeat": "100", "cleanUpCallbackUri": "not a uri" });
        assert_eq!(register(kind, 5, not_one).await.0, 400);

        // No answer that says something: all are kept, and asked about again.
        let (live, gone) = (ids[0].as_str(), ids[1].as_str());
        let both = sorted(vec![live, gone]);
        let ask = |ids: &[&str]| {
            for id in ids {
                change(kind, id, is_due);
            }
            ask_about_due(now_epoch());
        };
        let of_question = |question: Value| {
            let mut ids: Vec<String> =
                serde_json::from_value(question["bindingIds"].clone()).unwrap();
            ids.sort_unstable();
            json!(ids)
        };
        *pcf.answer.lock().unwrap() = None;
        ask(&[live, gone]);
        assert_eq!(of_question(pcf.next().await), both, "{kind:?}");
        tokio::time::sleep(Duration::from_millis(200)).await;
        for id in [live, gone, &old, &plain] {
            assert!(is_there(kind, id).await, "{kind:?}");
        }
        assert!(clean_up(kind, live).unanswered_since.is_some());
        let counted = |n: u32| {
            let line = format!("bsf_pcf_bindings_unanswered{{binding=\"{metric}\"}} {n}\n");
            let shown = metrics::render_prometheus();
            assert!(shown.contains(&line), "{line}: {shown}");
        };
        counted(0);
        change(kind, live, |c| {
            c.unanswered_since = Some(now_epoch() - 3600)
        });
        counted(1);

        // The PCF names one that is not valid, and one that it was not asked about.
        *pcf.answer.lock().unwrap() = Some(json!({ "invalidBindingIds": [gone, plain] }));
        ask(&[live, gone]);
        assert_eq!(of_question(pcf.next().await), both, "{kind:?}");
        let removed = || async { (!is_there(kind, gone).await).then_some(()) };
        let removed = poll_until(Duration::from_secs(10), TICK, removed).await;
        removed.expect("the binding that is not valid goes");
        for id in [live, &old, &plain] {
            assert!(is_there(kind, id).await, "{kind:?}");
        }
        let confirmed = clean_up(kind, live);
        assert_eq!(confirmed.unanswered_since, None, "{kind:?}");
        counted(0);
        assert!(confirmed.check_at.is_some_and(|at| at > now_epoch() + 1000));
        if kind == Kind::Ue {
            let told = subscriber.next().await;
            let event = &told["eventNotifs"][0]["event"];
            assert_eq!(event, "PCF_UE_BINDING_DEREGISTRATION", "{told}");
        }

        // PATCH: another URI, one that is none, and none any more.
        assert_eq!(patch(kind, live, json!("nowhere")).await, 400);
        assert_eq!(clean_up(kind, live), confirmed);
        assert_eq!(patch(kind, live, json!(format!("{uri}-2"))).await, 200);
        let callback = clean_up(kind, live).callback.expect("another");
        assert_eq!(callback.0, format!("{uri}-2"));
        assert_eq!(patch(kind, live, Value::Null).await, 200);
        assert_eq!(clean_up(kind, live), CleanUp::default());
        assert_eq!(patch(kind, &old, json!(uri)).await, 200);
        assert_eq!(clean_up(kind, &old).callback, None, "not supported");
        assert!(pcf.got.lock().unwrap().is_empty(), "{kind:?}");
    }
    pcf_server.stop().await.expect("stop");
    subscriber_server.stop().await.expect("stop");
}
