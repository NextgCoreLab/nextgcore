//! Nsmf_EventExposure: which sessions a subscription is about (#2718).

use super::session_release::{amf, create, sent};
use super::subscription::{any_dnn, udm_answering, Answer};
use super::*;

async fn subscribe(port: u16, name: &str, target: serde_json::Value) -> SbiResponse {
    let mut body = serde_json::json!({
        "notifId": name,
        "notifUri": format!("http://127.0.0.1:{port}/{name}"),
        "eventSubs": [{ "event": "PDU_SES_EST" }, { "event": "PDU_SES_REL" }],
    });
    body.as_object_mut()
        .unwrap()
        .extend(target.as_object().unwrap().clone());
    smf_sbi_request_handler(events_request(
        "POST",
        "/nsmf-event-exposure/v1/subscriptions",
        Some(body),
    ))
    .await
}

/// Two UEs, two DNNs and two slices: each consumer hears of the sessions it asked for,
/// at establishment and at release.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_consumer_hears_only_of_the_sessions_it_asked_for_2718() {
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

    let (a, b) = ("imsi-001010000027181", "imsi-001010000027182");
    let slice = serde_json::json!({"sst": 1, "sd": "0000a1"});
    for (name, target) in [
        ("all", serde_json::json!({"anyUeInd": true})),
        ("ue", serde_json::json!({"supi": a})),
        ("gpsi", serde_json::json!({"gpsi": "msisdn-27182"})),
        ("dnn", serde_json::json!({"anyUeInd": true, "dnn": "ims"})),
        (
            "slice",
            serde_json::json!({"anyUeInd": true, "snssai": slice}),
        ),
    ] {
        assert_eq!(subscribe(port, name, target).await.status, 201, "{name}");
    }

    // (UE, GPSI, PDU session ID, DNN, slice)
    let sessions = [
        (a, None, 5, "internet", serde_json::json!({"sst": 1})),
        (a, None, 6, "ims", slice.clone()),
        (b, Some("msisdn-27182"), 7, "internet", slice.clone()),
    ];
    let mut references = Vec::new();
    for (supi, gpsi, psi, dnn, snssai) in sessions {
        let mut request = create(supi, psi, 1, port, "status", "INITIAL_REQUEST");
        let mut body: serde_json::Value =
            serde_json::from_str(request.http.content.as_deref().unwrap()).unwrap();
        body["dnn"] = dnn.into();
        body["sNssai"] = snssai;
        if let Some(gpsi) = gpsi {
            body["gpsi"] = gpsi.into();
        }
        request.http.content = Some(body.to_string());
        let resp = handle_sm_context_create(&request).await;
        assert_eq!(resp.status, 201);
        references.push(created_sm_context_ref(&resp).unwrap());
    }
    for reference in &references {
        handle_sm_context_release(reference, None).await;
    }
    side_effects_settled().await;

    for (name, expected) in [
        ("all", vec![5, 6, 7]),
        ("ue", vec![5, 6]),
        ("gpsi", vec![7]),
        ("dnn", vec![6]),
        ("slice", vec![6, 7]),
    ] {
        let heard = sent(&posts, &format!("/{name}"));
        for event in ["PDU_SES_EST", "PDU_SES_REL"] {
            let of: Vec<u64> = heard
                .iter()
                .map(|n| &n["eventNotifs"][0])
                .filter(|n| n["event"] == event)
                .map(|n| n["pduSeId"].as_u64().unwrap())
                .collect();
            assert_eq!(of, expected, "{name}: {event}");
        }
    }
    let by_gpsi = &sent(&posts, "/gpsi")[0]["eventNotifs"][0];
    assert_eq!(by_gpsi["gpsi"], "msisdn-27182");
    assert!(by_gpsi.get("supi").is_none());

    event_exposure::clear_for_test();
    peers.stop().await.ok();
    srv.stop().await.ok();
}

/// A target that cannot be served is refused and nothing is stored; a PUT with one
/// leaves the subscription as it was.
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn an_unusable_target_stores_nothing_2718() {
    nextgcore_sbi::test_support::use_dev_profile();
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    // No UDM, so no groups (#3211).
    udm::set_for_test(false);
    let _g = event_exposure::lock_store();
    event_exposure::clear_for_test();
    for target in [
        serde_json::json!({}),
        serde_json::json!({"groupId": "0a0b0c0d-001-01-01"}),
        serde_json::json!({"supi": "imsi-1", "pduSeId": 300}),
    ] {
        let resp = subscribe(9, "x", target.clone()).await;
        assert_eq!(resp.status, 400, "{target}");
        assert_eq!(event_exposure::count(), 0, "{target}");
    }

    let made = subscribe(9, "x", serde_json::json!({"supi": "imsi-1"})).await;
    let location = made.http.get_header("location").unwrap().clone();
    let id = location.rsplit('/').next().unwrap();
    let path = event_exposure::resource_path(id);
    let wider = serde_json::json!({
        "notifId": "x", "notifUri": "http://127.0.0.1:9/x",
        "eventSubs": [{ "event": "PDU_SES_REL" }], "groupId": "0a0b0c0d-001-01-01",
    });
    let resp = smf_sbi_request_handler(events_request("PUT", &path, Some(wider))).await;
    assert_eq!(resp.status, 400);
    let kept = event_exposure::find(id).unwrap();
    assert_eq!(kept.supi.as_deref(), Some("imsi-1"));
    event_exposure::clear_for_test();
}

const GROUP: &str = "0a0b0c0d-001-01-0A";
const OTHER: &str = "0a0b0c0d-001-01-0B";

/// The sm-data of a UE that is in `groups`.
fn in_groups(answer: &Answer, groups: &[&str]) {
    let mut data = any_dnn();
    for entry in data.as_array_mut().unwrap() {
        entry["internalGroupIds"] = serde_json::json!(groups);
    }
    *answer.lock().unwrap() = (200, data.to_string());
}

/// The UDM says that the sm-data has changed, and it is read again.
async fn sm_data_changed(reference: &str) {
    let body = serde_json::json!({ "notifyItems": [] }).to_string();
    let request = SbiRequest::post("/").with_body(body, "application/json");
    let answer = handle_sdm_notification(reference, &request).await;
    assert_eq!(answer.status, 204);
}

/// #3211: a subscription to a group is about the UEs that have it in their subscription, as it
/// is now. The maximum number of reports is that of each member and event (TS 23.502 §4.15.1).
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_subscriber_of_a_group_hears_of_its_members_3211() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let _g = event_exposure::lock_store();
    event_exposure::clear_for_test();
    let _upf = pfcp_path::stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let (peers, _seen) = create_peers_1874(CreateStage1874::Pfcp).await;
    let (udm, _, answer, _) = udm_answering().await;
    let (srv, port, posts) = amf((200, "N1_N2_TRANSFER_INITIATED")).await;

    let group = serde_json::json!({ "groupId": GROUP.to_ascii_lowercase() });
    let once = serde_json::json!({ "groupId": GROUP, "notifMethod": "ONE_TIME" });
    assert_eq!(subscribe(port, "group", group).await.status, 201);
    assert_eq!(subscribe(port, "once", once.clone()).await.status, 201);

    let (a, b) = ("imsi-001010000032111", "imsi-001010000032112");
    for more in [
        serde_json::json!({ "groupId": "group-1" }),
        serde_json::json!({ "groupId": GROUP, "supi": a }),
        serde_json::json!({ "groupId": GROUP, "anyUeInd": true }),
    ] {
        let refused = subscribe(port, "refused", more.clone()).await;
        assert_eq!(refused.status, 400, "{more}");
    }
    let establish = |supi, psi| {
        let request = create(supi, psi, 1, port, "status", "INITIAL_REQUEST");
        async move {
            let resp = handle_sm_context_create(&request).await;
            assert_eq!(resp.status, 201, "{psi}");
            created_sm_context_ref(&resp).unwrap()
        }
    };
    in_groups(&answer, &[OTHER, GROUP]);
    let a5 = establish(a, 5).await;
    in_groups(&answer, &[OTHER]);
    let b6 = establish(b, 6).await;
    in_groups(&answer, &[OTHER, GROUP]);
    let a7 = establish(a, 7).await;
    // `b` enters the group, and one session of `a` is told that `a` has left it.
    sm_data_changed(&b6).await;
    in_groups(&answer, &[OTHER]);
    sm_data_changed(&a7).await;

    // What there is now, once for each member.
    let mut now = once;
    now["ImmeRep"] = true.into();
    let made = subscribe(port, "now", now.clone()).await;
    assert_eq!(made.status, 201);
    // The same group again has nothing new to report, another one has.
    let location = made.http.get_header("location").unwrap();
    let path = event_exposure::resource_path(location.rsplit('/').next().unwrap());
    now["notifId"] = "now".into();
    now["notifUri"] = format!("http://127.0.0.1:{port}/now").into();
    now["eventSubs"] = serde_json::json!([{ "event": "PDU_SES_EST" }]);
    for group in [GROUP.to_ascii_lowercase().as_str(), OTHER] {
        now["groupId"] = group.into();
        let put = events_request("PUT", &path, Some(now.clone()));
        assert_eq!(smf_sbi_request_handler(put).await.status, 200, "{group}");
    }
    in_groups(&answer, &[OTHER, GROUP]);
    let b8 = establish(b, 8).await;
    for reference in [&a5, &b6, &a7, &b8] {
        handle_sm_context_release(reference, None).await;
    }
    side_effects_settled().await;

    let heard = |name: &str, event: &str| -> Vec<(String, u64)> {
        let sent = sent(&posts, &format!("/{name}"));
        let entries = sent.iter().flat_map(|n| n["eventNotifs"].as_array());
        let mut heard: Vec<_> = entries
            .flatten()
            .filter(|n| n["event"] == event)
            .map(|n| {
                (
                    n["supi"].as_str().unwrap().into(),
                    n["pduSeId"].as_u64().unwrap(),
                )
            })
            .collect();
        heard.sort();
        heard
    };
    let of = |ue: &str, psi: u64| (ue.to_string(), psi);
    let (est, rel) = ("PDU_SES_EST", "PDU_SES_REL");
    assert_eq!(heard("group", est), [of(a, 5), of(a, 7), of(b, 8)]);
    assert_eq!(heard("group", rel), [of(a, 5), of(b, 6), of(b, 8)]);
    assert_eq!(heard("once", est), [of(a, 5), of(b, 8)]);
    assert_eq!(heard("once", rel), [of(a, 5), of(b, 6)]);
    // Of `GROUP` at first, of `OTHER` after the change to it.
    let now = [of(a, 5), of(a, 5), of(a, 7), of(b, 6), of(b, 6)];
    assert_eq!(heard("now", est), now);
    assert_eq!(
        event_exposure::count(),
        3,
        "a later member has its reports, too"
    );

    event_exposure::clear_for_test();
    for server in [peers, udm, srv] {
        server.stop().await.ok();
    }
}

/// #3211: the QoS monitoring for a group begins when a UE with a session enters it, and ends
/// when it leaves it.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_qos_monitoring_of_a_group_follows_its_members_3211() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _q = qos_mon::TEST_LOCK.lock().await;
    let _seeded = crate::context::SeededState::track();
    let _e = event_exposure::lock_store();
    event_exposure::clear_for_test();
    qos_mon::clear_for_test();
    udm::set_for_test(true);
    let (_upf, reference, amf, _posts) =
        qos_mon_session_1390("imsi-001010000032113", 5, true).await;
    let sub = event_exposure::parse_subscription(
        &serde_json::json!({
            "notifId": "group", "notifUri": "http://127.0.0.1:9/cb", "groupId": GROUP,
            "eventSubs": [{ "event": "QOS_MON" }], "notifMethod": "PERIODIC", "repPeriod": 3,
            "supportedFeatures": "80010",
        }),
        "group-3211".to_string(),
    )
    .unwrap();
    event_exposure::insert(sub.clone());
    qos_mon::subscribed(&sub).await;
    let monitored = || !qos_mon::srr_ids(&reference).is_empty();
    assert!(!monitored());

    event_exposure::groups_are(&reference, &[GROUP.to_string()]);
    super::session_release::until("monitored", monitored).await;
    event_exposure::groups_are(&reference, &[OTHER.to_string()]);
    super::session_release::until("not monitored", || !monitored()).await;

    cancel_gsm_timer(&reference, timer::SmfTimerId::T3591);
    qos_mon::quiesce_for_test().await;
    cancel_gsm_timer_for_test(&reference);
    forget_seeded_session(&reference);
    event_exposure::clear_for_test();
    amf.stop().await.ok();
}
