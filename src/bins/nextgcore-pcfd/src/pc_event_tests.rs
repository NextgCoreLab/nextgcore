//! The filters (#2865) and the reporting options (#2866) of Npcf_EventExposure, through
//! pcfd's real router.

use super::*;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

const SUBSCRIPTIONS: &str = "/npcf-eventexposure/v1/subscriptions";

/// A consumer that keeps the notifications it gets, and the sessions it hears of.
struct Rig {
    seen: Arc<Mutex<Vec<Value>>>,
    uri: String,
    server: nextgcore_sbi::server::SbiServer,
}

impl Rig {
    async fn new() -> Self {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        crate::test_support::init_context();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = seen.clone();
        let (server, at) =
            nextgcore_sbi::test_support::sbi_server_on_free_port(move |req: SbiRequest| {
                let body = req.http.content.as_deref().unwrap_or("null");
                sink.lock()
                    .unwrap()
                    .push(serde_json::from_str(body).unwrap());
                async { SbiResponse::with_status(204) }
            })
            .await;
        let uri = format!("http://127.0.0.1:{}/events", at.port());
        Rig { seen, uri, server }
    }

    /// Subscribe to `events` with the members of `more`: the status, the Location, the body.
    async fn subscribe(&self, id: &str, events: &[&str], more: Value) -> (u16, String, Value) {
        let mut body = json!({ "notifUri": self.uri, "notifId": id, "eventSubs": events });
        crate::rule_status::merge_patch(&mut body, &more);
        call("POST", SUBSCRIPTIONS, body).await
    }

    /// The notifications for `id`, once there are `n` and none follows.
    async fn heard(&self, id: &str, n: usize) -> Vec<Value> {
        let mine = || -> Vec<Value> {
            let seen = self.seen.lock().unwrap();
            seen.iter()
                .filter(|b| b["notifId"] == id)
                .cloned()
                .collect()
        };
        for _ in 0..300 {
            if mine().len() >= n {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        mine()
    }
}

async fn call(method: &str, uri: &str, body: Value) -> (u16, String, Value) {
    let mut request = SbiRequest::post(uri);
    request.header.method = method.to_string();
    let request = match body.is_null() {
        true => request,
        false => request.with_json_body(&body).unwrap(),
    };
    let resp = pcf_sbi_request_handler(request).await;
    let content = resp.http.content.as_deref().unwrap_or("null");
    let json = serde_json::from_str(content).unwrap_or_default();
    let location = resp.http.get_header("location");
    let location = location.map(|l| crate::sbi_path::path_of_location_for_test(l));
    (resp.status, location.unwrap_or_default(), json)
}

/// A PDU session on 3GPP access: its smPolicyId.
async fn session(supi: &str, address: u8, dnn: &str, slice: Value) -> String {
    let body = json!({
        "supi": supi, "pduSessionId": 5, "pduSessionType": "IPV4", "dnn": dnn,
        "notificationUri": "http://127.0.0.1:9/smf", "sliceInfo": slice,
        "ipv4Address": format!("10.65.0.{address}"),
        "accessType": "3GPP_ACCESS", "ratType": "NR",
    });
    let (status, _, body) = call("POST", "/npcf-smpolicycontrol/v1/sm-policies", body).await;
    assert_eq!(status, 201, "{body}");
    body["smPolicyId"].as_str().unwrap().to_string()
}

async fn moves_to(id: &str, access: &str) {
    let uri = format!("/npcf-smpolicycontrol/v1/sm-policies/{id}/update");
    assert_eq!(
        call("POST", &uri, json!({ "accessType": access })).await.0,
        200
    );
}

/// The UEs that `notifications` are about.
fn ues(notifications: &[Value]) -> Vec<String> {
    let notifs = notifications
        .iter()
        .flat_map(|n| n["eventNotifs"].as_array().unwrap());
    let mut ues: Vec<String> = notifs
        .map(|n| n["supi"].as_str().unwrap().to_string())
        .collect();
    ues.sort();
    ues
}

const A: &str = "imsi-001010000286501";
const B: &str = "imsi-001010000286502";

/// #2865: each filter lets its slice, DNN or combination through and nothing else, also an
/// event that has none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn a_filter_lets_only_its_sessions_through_2865() {
    let _guard = crate::test_support::CONTEXT_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let rig = Rig::new().await;
    let (one, two) = (json!({ "sst": 1, "sd": "00000A" }), json!({ "sst": 1 }));
    let a = session(A, 1, "internet", one.clone()).await;
    let b = session(B, 2, "ims", two.clone()).await;
    let combination = |slice: &Value, dnns: Value| {
        let mut one = json!({ "snssai": slice });
        if !dnns.is_null() {
            one["dnns"] = dnns;
        }
        json!({ "snssaiDnns": [one] })
    };
    let cases = [
        ("all", json!({}), vec![A, B]),
        (
            "slice",
            json!({ "filterSnssais": [{ "sst": 1, "sd": "00000a" }] }),
            vec![A],
        ),
        (
            "no-sd",
            json!({ "filterSnssais": [{ "sst": 1, "sd": "FFFFFF" }] }),
            vec![B],
        ),
        ("both", json!({ "filterSnssais": [one, two] }), vec![A, B]),
        ("other", json!({ "filterSnssais": [{ "sst": 2 }] }), vec![]),
        ("dnn", json!({ "filterDnns": ["Internet"] }), vec![A]),
        (
            "oi",
            json!({ "filterDnns": ["ims.mnc001.mcc001.gprs"] }),
            vec![B],
        ),
        (
            "dnn-and-slice",
            json!({ "filterDnns": ["ims"], "filterSnssais": [one] }),
            vec![],
        ),
        ("pair", combination(&one, json!(["internet"])), vec![A]),
        ("cross", combination(&one, json!(["ims"])), vec![]),
        ("pair-any", combination(&two, Value::Null), vec![B]),
    ];
    for (id, filter, _) in &cases {
        let (status, _, body) = rig.subscribe(id, &["AC_TY_CH"], filter.clone()).await;
        assert_eq!(status, 201, "{id}: {body}");
    }
    for id in [&a, &b] {
        moves_to(id, "NON_3GPP_ACCESS").await;
    }
    for (id, _, expected) in &cases {
        let heard = rig.heard(id, expected.len()).await;
        assert_eq!(ues(&heard), *expected, "{id}");
    }
    let of_a = &rig.heard("dnn", 1).await[0]["eventNotifs"][0];
    assert_eq!(of_a["accType"], "NON_3GPP_ACCESS");
    assert!(
        of_a.get("ratType").is_none(),
        "the RAT type of the access before"
    );
    let session = json!({ "dnn": "internet", "snssai": one, "ueIpv4": "10.65.0.1" });
    assert_eq!(of_a["pduSessionInfo"], session);
    // A serving PLMN has no slice and no DNN.
    let ue = crate::context::EventSubject {
        supi: Some(A.into()),
        ..Default::default()
    };
    for (id, filter) in [
        ("plmn", json!({})),
        ("plmn-slice", json!({ "filterSnssais": [one] })),
    ] {
        rig.subscribe(id, &["PLMN_CH"], filter).await;
    }
    sbi_path::pcf_report_pc_event("PLMN_CH", &ue, json!({ "supi": A }));
    assert_eq!(rig.heard("plmn", 1).await.len(), 1);
    assert_eq!(rig.heard("plmn-slice", 0).await.len(), 0);
    rig.server.stop().await.ok();
}

/// #2865, #2866: what is malformed or not served is refused, on a PUT too, and the
/// subscription stays as it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn what_is_not_served_is_refused_2865_2866() {
    let _guard = crate::test_support::CONTEXT_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let rig = Rig::new().await;
    let (status, uri, before) = rig.subscribe("kept", &["AC_TY_CH"], json!({})).await;
    assert_eq!(status, 201);
    let info = |info: Value| json!({ "eventsRepInfo": info });
    for refused in [
        json!({ "groupId": "00000001-001-01-01" }),
        json!({ "filterServices": [{ "afAppId": "x" }] }),
        json!({ "appIds": ["x"] }),
        json!({ "filterDnns": [] }),
        json!({ "filterDnns": "internet" }),
        json!({ "filterDnns": [7] }),
        json!({ "filterSnssais": [{ "sd": "00000A" }] }),
        json!({ "filterSnssais": [{ "sst": 1, "sd": "+0000A" }] }),
        json!({ "filterSnssais": [{ "sst": 256 }] }),
        json!({ "snssaiDnns": [{ "dnns": ["internet"] }] }),
        json!({ "snssaiDnns": [{ "snssai": { "sst": 1 }, "dnns": [] }] }),
        info(json!("always")),
        info(json!({ "monDur": "2020-01-01T00:00:00Z" })),
        info(json!({ "monDur": "tomorrow" })),
        info(json!({ "notifMethod": "SOMETIMES" })),
        info(json!({ "notifMethod": "PERIODIC" })),
        info(json!({ "notifMethod": "PERIODIC", "repPeriod": 0 })),
        info(json!({ "maxReportNbr": 0 })),
        info(json!({ "sampRatio": 101 })),
        info(json!({ "immRep": "yes" })),
        info(json!({ "grpRepTime": 5 })),
        info(json!({ "notifFlag": "DEACTIVATE" })),
    ] {
        let mut body = json!({
            "notifUri": rig.uri, "notifId": "refused", "eventSubs": ["AC_TY_CH"],
        });
        crate::rule_status::merge_patch(&mut body, &refused);
        for (method, at) in [("POST", SUBSCRIPTIONS), ("PUT", &uri)] {
            let (status, _, answer) = call(method, at, body.clone()).await;
            assert_eq!(status, 400, "{method} {refused}");
            assert_eq!(answer["cause"], "OPTIONAL_IE_INCORRECT", "{refused}");
        }
    }
    // An event without a current value cannot be reported each period.
    let periodic = info(json!({ "notifMethod": "PERIODIC", "repPeriod": 1 }));
    let (status, _, _) = rig
        .subscribe("p", &["AC_TY_CH", "SUCCESS_UE_POL_DEL_SP"], periodic)
        .await;
    assert_eq!(status, 400);
    assert_eq!(call("GET", &uri, Value::Null).await.2, before);
    assert_eq!(call("DELETE", &uri, Value::Null).await.0, 204);
    rig.server.stop().await.ok();
}

/// #2866: `immRep` gives the current values: in the answer when ERIR is agreed, else in a
/// notification. Only a feature that is supported is agreed. Without a value nothing is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn the_first_report_is_immediate_2866() {
    let _guard = crate::test_support::CONTEXT_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let rig = Rig::new().await;
    session(A, 3, "first-2866", json!({ "sst": 3 })).await;
    let ask = |more: Value| {
        let mut body = json!({
            "filterDnns": ["first-2866"], "eventsRepInfo": { "immRep": true },
        });
        crate::rule_status::merge_patch(&mut body, &more);
        body
    };
    let (status, uri, body) = rig
        .subscribe("in", &["AC_TY_CH"], ask(json!({ "suppFeat": "1ff" })))
        .await;
    assert_eq!((status, &body["suppFeat"]), (201, &json!("100")));
    let first = &body["eventNotifs"][0];
    assert_eq!(
        (&first["event"], &first["supi"]),
        (&json!("AC_TY_CH"), &json!(A))
    );
    assert_eq!(
        (&first["accType"], &first["ratType"]),
        (&json!("3GPP_ACCESS"), &json!("NR"))
    );
    let stored = call("GET", &uri, Value::Null).await.2;
    assert!(stored.get("eventNotifs").is_none());
    assert_eq!(rig.heard("in", 0).await.len(), 0);

    let (_, uri, body) = rig
        .subscribe("out", &["AC_TY_CH"], ask(json!({ "suppFeat": "1" })))
        .await;
    assert_eq!(body["suppFeat"], "0");
    assert!(body.get("eventNotifs").is_none());
    assert_eq!(ues(&rig.heard("out", 1).await), [A]);
    // The same for a replacement.
    let mut again = ask(json!({}));
    again["notifUri"] = json!(rig.uri);
    again["notifId"] = json!("replaced");
    again["eventSubs"] = json!(["AC_TY_CH"]);
    assert_eq!(call("PUT", &uri, again).await.0, 200);
    assert_eq!(ues(&rig.heard("replaced", 1).await), [A]);

    let nobody = ask(json!({ "filterDnns": ["nobody"], "suppFeat": "100" }));
    let (status, _, body) = rig.subscribe("none", &["AC_TY_CH"], nobody).await;
    assert_eq!(status, 201);
    assert!(body.get("eventNotifs").is_none());
    rig.server.stop().await.ok();
}

/// #2866: a subscription ends with its last report, ONE_TIME after one, and at `monDur`, which
/// is in the answer. Two events at once are not two last reports.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn a_subscription_ends_2866() {
    let _guard = crate::test_support::CONTEXT_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let rig = Rig::new().await;
    let soon =
        crate::npcf_eventexposure::epoch_to_rfc3339(nextgcore_sbi::datetime::now_epoch_secs() + 2);
    let mut uris = Vec::new();
    for (id, info) in [
        ("once", json!({ "notifMethod": "ONE_TIME" })),
        ("twice", json!({ "maxReportNbr": 2 })),
        ("soon", json!({ "monDur": soon })),
    ] {
        let more = json!({ "eventsRepInfo": info });
        let (status, uri, body) = rig.subscribe(id, &["PLMN_CH"], more).await;
        assert_eq!((status, &body["eventsRepInfo"]), (201, &info));
        uris.push(uri);
    }
    let there = || async {
        let mut there = Vec::new();
        for uri in &uris {
            there.push(call("GET", uri, Value::Null).await.0);
        }
        there
    };
    let ue = Default::default();
    let event = || sbi_path::pcf_report_pc_event("PLMN_CH", &ue, json!({ "supi": A }));
    std::thread::scope(|s| {
        let runtime = tokio::runtime::Handle::current();
        for _ in 0..2 {
            let runtime = runtime.clone();
            s.spawn(move || {
                let _entered = runtime.enter();
                event()
            });
        }
    });
    assert_eq!(there().await, [404, 404, 200]);
    event();
    for (id, n) in [("once", 1), ("twice", 2), ("soon", 3)] {
        assert_eq!(rig.heard(id, n).await.len(), n, "{id}");
    }
    tokio::time::sleep(Duration::from_millis(2100)).await;
    assert_eq!(there().await, [404, 404, 404]);
    event();
    assert_eq!(rig.heard("soon", 3).await.len(), 3);
    let held = || pcf_self().read().unwrap().event_sub_count();
    let before = held();
    crate::npcf_eventexposure::run_timer_once();
    assert_eq!(held(), before - 1, "not only hidden");
    rig.server.stop().await.ok();
}

/// #2866: PERIODIC sends the current values each period and nothing in between, until
/// `maxReportNbr`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn a_periodic_subscription_gets_the_current_values_2866() {
    let _guard = crate::test_support::CONTEXT_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let rig = Rig::new().await;
    let id = session(B, 4, "periodic-2866", json!({ "sst": 4 })).await;
    let info = json!({ "notifMethod": "PERIODIC", "repPeriod": 1, "maxReportNbr": 2 });
    let more = json!({ "filterDnns": ["periodic-2866"], "eventsRepInfo": info });
    let (status, uri, _) = rig.subscribe("each", &["AC_TY_CH"], more).await;
    assert_eq!(status, 201);
    let period = || async {
        tokio::time::sleep(Duration::from_millis(1100)).await;
        crate::npcf_eventexposure::run_timer_once();
        crate::npcf_eventexposure::run_timer_once();
    };
    period().await;
    assert_eq!(rig.heard("each", 1).await.len(), 1);
    moves_to(&id, "NON_3GPP_ACCESS").await;
    assert_eq!(rig.heard("each", 1).await.len(), 1, "not on the event");
    period().await;
    let heard = rig.heard("each", 2).await;
    let access: Vec<_> = heard
        .iter()
        .map(|n| &n["eventNotifs"][0]["accType"])
        .collect();
    assert_eq!(access, ["3GPP_ACCESS", "NON_3GPP_ACCESS"]);
    assert_eq!(call("GET", &uri, Value::Null).await.0, 404);
    period().await;
    assert_eq!(rig.heard("each", 2).await.len(), 2);
    rig.server.stop().await.ok();
}

/// #2866: `sampRatio` takes a part of the UEs, the same ones each time; 100 takes all.
#[test]
fn a_sample_is_a_part_of_the_ues_2866() {
    let sample = |id: &str, percent: u8| {
        let sub: crate::context::PcEventSubscription = serde_json::from_value(json!({
            "id": 1, "subscription_id": id, "notif_uri": "", "notif_id": "", "event_subs": [],
            "sampling": percent, "raw": null,
        }))
        .unwrap();
        let ues = (0..1000).map(|n| format!("imsi-{n:015}"));
        let admitted = ues.filter(|supi| {
            sub.admits(&crate::context::EventSubject {
                supi: Some(supi.clone()),
                ..Default::default()
            })
        });
        admitted.collect::<Vec<_>>()
    };
    let some = sample("a", 25);
    assert!((180..320).contains(&some.len()), "{}", some.len());
    assert_eq!(some, sample("a", 25));
    assert_ne!(some, sample("b", 25));
    assert_eq!(sample("a", 100).len(), 1000);
}

/// #2868: two consumers that never answer delay neither the answer to the SMF nor the reports
/// of others, and what waits for one is bounded and sent in the order of the events.
/// #2867: the report has the form of TS 29.523, with and without an SD.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn a_dead_consumer_delays_nobody_2868() {
    let _guard = crate::test_support::CONTEXT_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let rig = Rig::new().await;
    // It accepts connections and says nothing.
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead = format!("http://{}/events", silent.local_addr().unwrap());
    let mut uris = Vec::new();
    for id in ["dead-1", "dead-2"] {
        let more = json!({ "notifUri": dead, "filterDnns": ["dead-2868"] });
        uris.push(rig.subscribe(id, &["AC_TY_CH"], more).await.1);
    }
    let filter = json!({ "filterDnns": ["dead-2868"] });
    rig.subscribe("alive", &["AC_TY_CH"], filter).await;
    let id = session(A, 5, "dead-2868", json!({ "sst": 5 })).await;
    let start = std::time::Instant::now();
    for access in ["NON_3GPP_ACCESS", "3GPP_ACCESS", "NON_3GPP_ACCESS"] {
        moves_to(&id, access).await;
    }
    let heard = rig.heard("alive", 3).await;
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "{:?}",
        start.elapsed()
    );
    let notifs: Vec<_> = heard.iter().map(|n| &n["eventNotifs"][0]).collect();
    let access: Vec<_> = notifs
        .iter()
        .map(|n| n["accType"].as_str().unwrap())
        .collect();
    assert_eq!(
        access,
        ["NON_3GPP_ACCESS", "3GPP_ACCESS", "NON_3GPP_ACCESS"]
    );
    assert_eq!(notifs[0]["supi"], A);
    let info = json!({ "dnn": "dead-2868", "snssai": { "sst": 5 }, "ueIpv4": "10.65.0.5" });
    assert_eq!(notifs[0]["pduSessionInfo"], info);

    let dead = uris[0].rsplit('/').next().unwrap();
    let sub = pcf_self()
        .read()
        .unwrap()
        .event_sub_find_by_subscription_id(dead)
        .unwrap();
    for _ in 0..400 {
        assert!(crate::event_queue::report(&sub, vec![json!({})]));
    }
    assert_eq!(crate::event_queue::waiting(dead), 256);
    // What a consumer gave up is not sent any more.
    assert_eq!(call("DELETE", &uris[0], Value::Null).await.0, 204);
    assert_eq!(crate::event_queue::waiting(dead), 0);
    call("DELETE", &uris[1], Value::Null).await;
    rig.server.stop().await.ok();
}

/// #2872: a notification to an AF names the resource by its complete URI.
#[test]
fn an_af_notification_has_a_complete_uri_2872() {
    let _ = sbi_path::pcf_self_info_set(sbi_path::PcfSelfInfo {
        sbi_addr: "127.0.0.1".into(),
        sbi_port: 7777,
        fqdn: None,
        nf_instance_id: "11111111-1877-4000-8000-0000000000f1".into(),
    });
    let sessions = "/npcf-policyauthorization/v1/app-sessions";
    let uri = crate::qos_mon::af_notification("a-1", &[])["evSubsUri"].clone();
    let root = uri
        .as_str()
        .unwrap()
        .strip_suffix(&format!("{sessions}/a-1/events-subscription"));
    let root = root.unwrap_or_else(|| panic!("{uri}"));
    assert!(root.starts_with("http") && root.contains("://"), "{uri}");
    let session = sbi_path::pcf_resource_uri(&format!("{sessions}/a-1"));
    assert_eq!(session, format!("{root}{sessions}/a-1"));
}

/// #2866: a period of any length is taken, and one report at a time is under way for a
/// consumer that does not answer, however many periods pass.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn periodic_reports_do_not_pile_up_2866() {
    let _guard = crate::test_support::CONTEXT_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let rig = Rig::new().await;
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead = format!("http://{}/events", silent.local_addr().unwrap());
    session(B, 6, "pile-2866", json!({ "sst": 6 })).await;
    let mut ids = Vec::new();
    for (id, uri, period) in [
        ("never", &rig.uri, u64::MAX),
        ("answers", &rig.uri, 1),
        ("silent", &dead, 1),
    ] {
        let more = json!({
            "notifUri": uri,
            "filterDnns": ["pile-2866"],
            "eventsRepInfo": { "notifMethod": "PERIODIC", "repPeriod": period },
        });
        let (status, uri, body) = rig.subscribe(id, &["AC_TY_CH"], more).await;
        assert_eq!(status, 201, "{body}");
        ids.push(uri.rsplit('/').next().unwrap().to_string());
    }
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_millis(1100)).await;
        crate::npcf_eventexposure::run_timer_once();
        assert!(!crate::event_queue::is_sending(&ids[0]));
    }
    assert_eq!(rig.heard("answers", 3).await.len(), 3);
    assert_eq!(rig.heard("never", 0).await.len(), 0);
    let sent = |id: &str| {
        let context = pcf_self();
        let context = context.read().unwrap();
        context
            .event_sub_find_by_subscription_id(id)
            .unwrap()
            .report_count
    };
    assert_eq!([sent(&ids[0]), sent(&ids[1]), sent(&ids[2])], [0, 3, 1]);
    // The one report is taken by its task; nothing waits behind it.
    assert_eq!(crate::event_queue::waiting(&ids[2]), 0);
    for id in ids {
        call("DELETE", &format!("{SUBSCRIPTIONS}/{id}"), Value::Null).await;
    }
    rig.server.stop().await.ok();
}
