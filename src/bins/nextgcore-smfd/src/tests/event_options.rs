//! Nsmf_EventExposure: the reporting options (#2719) and delivery off the request path
//! (#2720).

use super::session_release::{amf, create, sent};
use super::*;
use std::sync::atomic::Ordering;

const DAY: u64 = 86_400;

fn in_seconds(s: u64) -> String {
    nextgcore_sbi::datetime::epoch_to_rfc3339(nextgcore_sbi::datetime::now_epoch_secs() + s)
}

fn document(port: u16, name: &str, more: serde_json::Value) -> serde_json::Value {
    let mut body = serde_json::json!({
        "notifId": name,
        "notifUri": format!("http://127.0.0.1:{port}/{name}"),
        "eventSubs": [{ "event": "PDU_SES_EST" }, { "event": "PDU_SES_REL" }],
        "anyUeInd": true,
    });
    body.as_object_mut()
        .unwrap()
        .extend(more.as_object().unwrap().clone());
    body
}

async fn subscribe(port: u16, name: &str, more: serde_json::Value) -> SbiResponse {
    smf_sbi_request_handler(events_request(
        "POST",
        "/nsmf-event-exposure/v1/subscriptions",
        Some(document(port, name, more)),
    ))
    .await
}

fn id_of(made: &SbiResponse) -> String {
    assert_eq!(made.status, 201, "{:?}", made.http.content);
    let location = made.http.get_header("location").unwrap();
    location.rsplit('/').next().unwrap().to_string()
}

async fn status(method: &str, id: &str) -> u16 {
    let path = event_exposure::resource_path(id);
    smf_sbi_request_handler(events_request(method, &path, None))
        .await
        .status
}

fn session(supi: &str) -> event_exposure::EventSession<'_> {
    event_exposure::EventSession {
        supi,
        gpsi: None,
        groups: &[],
        psi: 5,
        dnn: "internet",
        sst: 1,
        sd: None,
        session_type: policy::pdu_session_type::IPV4,
        ipv4: [10, 45, 0, 5],
        ipv6: None,
    }
}

fn happens(supi: &str) {
    event_exposure::notify(event_exposure::event::PDU_SES_EST, &session(supi));
}

/// `ONE_TIME` ends after one report and `maxReportNbr` after that many; the last report
/// is delivered. After its expiry a subscription is silent and unknown.
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn a_subscription_ends_when_its_options_say_2719() {
    // The sessions of other tests would be reported, too.
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _g = event_exposure::lock_store();
    event_exposure::clear_for_test();
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let (srv, port, posts) = amf((200, "x")).await;

    let once =
        id_of(&subscribe(port, "once", serde_json::json!({"notifMethod": "ONE_TIME"})).await);
    let two = id_of(&subscribe(port, "two", serde_json::json!({"maxReportNbr": 2})).await);
    let expiry = in_seconds(DAY);
    let made = subscribe(port, "day", serde_json::json!({"expiry": expiry})).await;
    let day = id_of(&made);
    let echoed: serde_json::Value =
        serde_json::from_str(made.http.content.as_deref().unwrap()).unwrap();
    assert_eq!(echoed["expiry"], expiry);
    let always = id_of(&subscribe(port, "always", serde_json::json!({})).await);

    let heard = |name: &str| sent(&posts, &format!("/{name}")).len();
    for (n, once_there, two_there) in [(1, 404, 200), (2, 404, 404), (3, 404, 404)] {
        happens("imsi-1");
        event_delivery::settled().await;
        assert_eq!(status("GET", &once).await, once_there, "after {n}");
        assert_eq!(status("GET", &two).await, two_there, "after {n}");
        assert_eq!(heard("once"), 1, "after {n}");
        assert_eq!(heard("two"), n.min(2), "after {n}");
        assert_eq!(heard("day"), n, "after {n}");
    }

    event_exposure::CLOCK_AHEAD.store(DAY, Ordering::SeqCst);
    happens("imsi-1");
    event_delivery::settled().await;
    assert_eq!((heard("day"), heard("always")), (3, 4));
    assert_eq!(event_exposure::count(), 2, "not swept yet");
    for method in ["GET", "DELETE"] {
        assert_eq!(status(method, &day).await, 404, "{method}");
    }
    // One more, removed by the sweep and not by its consumer.
    event_exposure::CLOCK_AHEAD.store(0, Ordering::SeqCst);
    subscribe(port, "day", serde_json::json!({"expiry": in_seconds(DAY)})).await;
    event_exposure::CLOCK_AHEAD.store(2 * DAY, Ordering::SeqCst);
    event_exposure::sweep_expired();
    assert_eq!(event_exposure::count(), 1);
    assert_eq!(status("GET", &always).await, 200);

    event_exposure::clear_for_test();
    srv.stop().await.ok();
}

/// `ImmeRep` reports the sessions there are, in one report; a PUT reports only what it
/// adds. Without `ImmeRep` nothing is sent.
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn the_sessions_that_exist_are_reported_at_once_2719() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _seeded = crate::context::SeededState::track();
    let _g = event_exposure::lock_store();
    event_exposure::clear_for_test();
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let (srv, port, posts) = amf((200, "x")).await;
    let (a, b) = ("imsi-001010000027191", "imsi-001010000027192");
    for (supi, psi, host) in [(a, 5, 191), (a, 6, 192), (b, 7, 193)] {
        seed_established_session(supi, psi, std::net::Ipv4Addr::new(10, 45, 27, host));
    }

    let now = serde_json::json!({"supi": a, "anyUeInd": false, "ImmeRep": true});
    let made = subscribe(port, "now", now).await;
    subscribe(
        port,
        "later",
        serde_json::json!({"supi": a, "anyUeInd": false}),
    )
    .await;
    let id = id_of(&made);
    event_delivery::settled().await;
    let heard = sent(&posts, "/now");
    assert_eq!(heard.len(), 1, "{heard:?}");
    let entries = heard[0]["eventNotifs"].as_array().unwrap();
    let mut psis: Vec<u64> = entries
        .iter()
        .map(|e| {
            assert_eq!(
                (&e["event"], &e["supi"]),
                (&"PDU_SES_EST".into(), &a.into())
            );
            e["pduSeId"].as_u64().unwrap()
        })
        .collect();
    psis.sort_unstable();
    assert_eq!(psis, [5, 6]);
    assert!(sent(&posts, "/later").is_empty());

    let path = event_exposure::resource_path(&id);
    // The same target again, then another UE as the only and last report.
    for (supi, more, reports, there) in [(a, 9, 1, 200), (b, 1, 2, 404)] {
        let change = serde_json::json!(
            {"supi": supi, "anyUeInd": false, "ImmeRep": true, "maxReportNbr": more});
        let put = document(port, "now", change);
        let resp = smf_sbi_request_handler(events_request("PUT", &path, Some(put))).await;
        assert_eq!(resp.status, 200);
        event_delivery::settled().await;
        assert_eq!(sent(&posts, "/now").len(), reports, "{supi}");
        assert_eq!(status("GET", &id).await, there, "{supi}");
    }
    assert_eq!(sent(&posts, "/now")[1]["eventNotifs"][0]["pduSeId"], 7);

    event_exposure::clear_for_test();
    srv.stop().await.ok();
}

/// `sampRatio` picks about that part of the UEs, the same ones for every event. A
/// subscription to one UE is not sampled.
#[test]
fn the_sampling_ratio_picks_a_fixed_part_of_the_ues_2719() {
    nextgcore_sbi::test_support::use_dev_profile();
    let parse = |id: &str, more| {
        event_exposure::parse_subscription(&document(9, "x", more), id.to_string()).unwrap()
    };
    let some = parse("one", serde_json::json!({"sampRatio": 25}));
    let other = parse("two", serde_json::json!({"sampRatio": 25}));
    let supis: Vec<String> = (0..2000).map(|n| format!("imsi-00101{n:010}")).collect();
    let picked = |sub: &event_exposure::EventSubscription, event: &str| -> Vec<&String> {
        supis
            .iter()
            .filter(|supi| sub.matches(event, &session(supi)))
            .collect()
    };
    let est = picked(&some, "PDU_SES_EST");
    assert!((400..600).contains(&est.len()), "{} of 2000", est.len());
    assert_eq!(est, picked(&some, "PDU_SES_REL"));
    assert_ne!(est, picked(&other, "PDU_SES_EST"));

    let one = serde_json::json!({"supi": supis[0], "anyUeInd": false, "sampRatio": 1});
    assert!(parse("three", one).matches("PDU_SES_EST", &session(&supis[0])));
}

/// An option that cannot be used is refused, and nothing is stored.
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn an_unusable_option_is_refused_2719() {
    nextgcore_sbi::test_support::use_dev_profile();
    let _g = event_exposure::lock_store();
    event_exposure::clear_for_test();
    for more in [
        serde_json::json!({"expiry": "tomorrow"}),
        serde_json::json!({"expiry": "2020-01-01T00:00:00Z"}),
        serde_json::json!({"maxReportNbr": 0}),
        serde_json::json!({"ImmeRep": "yes"}),
        serde_json::json!({"sampRatio": 0}),
        serde_json::json!({"sampRatio": 101}),
    ] {
        let resp = subscribe(9, "x", more.clone()).await;
        assert_eq!(resp.status, 400, "{more}");
        let body = resp.http.content.unwrap();
        assert!(body.contains("OPTIONAL_IE_INCORRECT"), "{body}");
        assert_eq!(event_exposure::count(), 0, "{more}");
    }
}

/// One consumer cannot store more than its part, and expired ones do not count.
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn the_number_of_subscriptions_is_limited_2719() {
    nextgcore_sbi::test_support::use_dev_profile();
    let _g = event_exposure::lock_store();
    event_exposure::clear_for_test();
    let made = document(9, "x", serde_json::json!({"expiry": in_seconds(DAY)}));
    let store = |owner: Option<&str>, n: usize| {
        let mut sub = event_exposure::parse_subscription(&made, format!("{owner:?}-{n}")).unwrap();
        sub.owner = owner.map(str::to_string);
        event_exposure::insert(sub).is_some()
    };
    assert!((0..1024).all(|n| store(Some(EVENTS_CONSUMER_1865), n)));
    let resp = subscribe(9, "x", serde_json::json!({})).await;
    assert_eq!(resp.status, 500);
    assert!(resp
        .http
        .content
        .unwrap()
        .contains("INSUFFICIENT_RESOURCES"));
    for owner in ["a", "b", "c"] {
        assert!((0..1024).all(|n| store(Some(owner), n)), "{owner}");
    }
    assert!(!store(Some("d"), 0), "4096 in total");
    event_exposure::CLOCK_AHEAD.store(DAY, Ordering::SeqCst);
    assert_eq!(subscribe(9, "x", serde_json::json!({})).await.status, 201);
    event_exposure::clear_for_test();
}

/// Three consumers accept the connection and never answer: a create and a release take no
/// longer for it, and a healthy consumer hears both events in order.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn silent_consumers_do_not_delay_a_session_2720() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let _g = event_exposure::lock_store();
    event_exposure::clear_for_test();
    let _upf = pfcp_path::stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let (peers, _seen) = create_peers_1874(CreateStage1874::Pfcp).await;
    let (srv, port, posts) = amf((200, "N1_N2_TRANSFER_INITIATED")).await;

    // The kernel accepts the connections; nothing reads them.
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let silent_port = silent.local_addr().unwrap().port();
    for n in 0..3 {
        id_of(&subscribe(silent_port, &format!("silent{n}"), serde_json::json!({})).await);
    }
    id_of(&subscribe(port, "healthy", serde_json::json!({})).await);

    let started = std::time::Instant::now();
    let request = create(
        "imsi-001010000027201",
        5,
        1,
        port,
        "status",
        "INITIAL_REQUEST",
    );
    let resp = handle_sm_context_create(&request).await;
    assert_eq!(resp.status, 201);
    let reference = created_sm_context_ref(&resp).unwrap();
    handle_sm_context_release(&reference, None).await;
    // One silent consumer alone would take 3 s.
    let took = started.elapsed();
    assert!(took < std::time::Duration::from_millis(2500), "{took:?}");

    super::session_release::until("both events", || sent(&posts, "/healthy").len() == 2).await;
    let events: Vec<_> = sent(&posts, "/healthy")
        .iter()
        .map(|n| n["eventNotifs"][0]["event"].clone())
        .collect();
    assert_eq!(events, ["PDU_SES_EST", "PDU_SES_REL"]);

    event_exposure::clear_for_test();
    side_effects_settled().await;
    peers.stop().await.ok();
    srv.stop().await.ok();
}
