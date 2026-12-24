//! Nsmf_EventExposure: which sessions a subscription is about (#2718).

use super::session_release::{amf, create, sent};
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
