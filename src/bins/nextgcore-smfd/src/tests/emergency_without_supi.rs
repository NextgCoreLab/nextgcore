//! The emergency PDU session of a UE without an authenticated SUPI (#2730).

use super::session_release::{amf, contexts_of, create, sent, until};
use super::*;

const PEI: &str = "imeisv-3540910000027300";

/// `create()` for an emergency session with the members of `changes`; `null` removes one.
fn emergency_create(psi: u8, amf: u16, changes: serde_json::Value) -> SbiRequest {
    let mut request = create(
        "imsi-001010000027300",
        psi,
        1,
        amf,
        "status",
        "INITIAL_EMERGENCY_REQUEST",
    );
    let mut body: serde_json::Value =
        serde_json::from_str(request.http.content.as_deref().unwrap()).unwrap();
    body["dnn"] = "sos".into();
    for (name, value) in changes.as_object().unwrap() {
        match value {
            serde_json::Value::Null => {
                body.as_object_mut().unwrap().remove(name);
            }
            v => body[name] = v.clone(),
        }
    }
    request.http.content = Some(body.to_string());
    request
}

/// Established for the PEI: the PCF is told that there is no valid SUPI, the AMF is
/// addressed by the PEI, and the UDM and the NSACF hear nothing, at the release too.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_emergency_session_is_kept_under_the_pei_2730() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let _g = event_exposure::lock_store();
    event_exposure::clear_for_test();
    let upf = pfcp_path::stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let (peers, seen) = create_peers_1874(CreateStage1874::Pfcp).await;
    let (srv, port, posts) = amf((200, "N1_N2_TRANSFER_INITIATED")).await;
    event_exposure::insert(
        event_exposure::parse_subscription(
            &serde_json::json!({
                "notifId": "n", "notifUri": format!("http://127.0.0.1:{port}/events"),
                "eventSubs": [{ "event": "PDU_SES_EST" }], "anyUeInd": true,
            }),
            "sub-2730".into(),
        )
        .unwrap(),
    );

    let no_supi = serde_json::json!({ "supi": null, "pei": PEI });
    let resp = handle_sm_context_create(&emergency_create(5, port, no_supi.clone())).await;
    assert_eq!(resp.status, 201);
    let policy: serde_json::Value = {
        let log = seen.lock().unwrap();
        let (_, _, body) = log
            .iter()
            .find(|(_, u, _)| u.ends_with("/sm-policies"))
            .unwrap();
        serde_json::from_str(body).unwrap()
    };
    assert_eq!(policy["invalidSupi"], true);
    assert_eq!(policy["pei"], PEI);
    assert!(!policy["supi"].as_str().unwrap().starts_with("imsi-"));
    until("the event", || !sent(&posts, "/events").is_empty()).await;
    let event = &sent(&posts, "/events")[0]["eventNotifs"][0];
    assert_eq!(event["pduSeId"], 5);
    assert!(event.get("supi").is_none());

    // The UE has one emergency session: the next replaces it, and its gNB is reached by
    // the PEI.
    let resp = handle_sm_context_create(&emergency_create(6, port, no_supi)).await;
    assert_eq!(resp.status, 201);
    side_effects_settled().await;
    let held = contexts_of(PEI);
    assert_eq!(held.len(), 1);
    assert_eq!((held[0].1.psi, held[0].1.emergency), (6, true));
    let transfer = format!("/ue-contexts/{PEI}/n1-n2-messages");
    assert_eq!(sent(&posts, &transfer).len(), 1);

    handle_sm_context_release(&held[0].0, None).await;
    side_effects_settled().await;
    until("both sessions released", || {
        let left = Leftovers1874::read(&seen, &upf, PEI);
        (left.n4, left.sm_policy) == ((2, 2), (2, 2))
    })
    .await;
    let subscriber_data = seen
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, u, _)| {
            ["/nudm-", "/nnsacf-", "/dns-contexts"]
                .iter()
                .any(|s| u.contains(s))
        })
        .count();
    assert_eq!(subscriber_data, 0);

    event_exposure::clear_for_test();
    peers.stop().await.ok();
    srv.stop().await.ok();
}

/// A SUPI that was not authenticated is not used: the session of the subscriber with
/// that SUPI stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unauthenticated_supi_does_not_reach_the_subscribers_session_2730() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let _upf = pfcp_path::stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let supi = "imsi-001010000027300";
    let authenticated = emergency_create(5, 1, serde_json::json!({ "pei": "imei-1" }));
    assert_eq!(handle_sm_context_create(&authenticated).await.status, 201);
    let held = contexts_of(supi);
    assert_eq!(held.len(), 1);

    let claimed = serde_json::json!({
        "unauthenticatedSupi": true, "pei": PEI, "gpsi": "msisdn-27300",
    });
    let resp = handle_sm_context_create(&emergency_create(5, 1, claimed)).await;
    assert_eq!(resp.status, 201);
    side_effects_settled().await;
    assert_eq!(contexts_of(supi)[0].0, held[0].0);
    let own = contexts_of(PEI);
    assert_eq!(own.len(), 1);
    assert!(own[0].1.gpsi.is_none());
}

/// Without a usable identity the create is refused, and the UE told.
#[tokio::test]
async fn a_create_without_an_identity_is_refused_with_a_reject_2730() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _seeded = crate::context::SeededState::track();
    smf_context_init(64, 256, 512);
    for changes in [
        serde_json::json!({ "supi": null }),
        serde_json::json!({ "unauthenticatedSupi": true }),
        serde_json::json!({ "supi": null, "pei": "imsi-001010000027301" }),
        serde_json::json!({ "supi": null, "pei": "imei-1/../x" }),
        serde_json::json!({ "supi": null, "pei": PEI, "requestType": "INITIAL_REQUEST" }),
        serde_json::json!({ "supi": PEI, "requestType": "INITIAL_REQUEST" }),
        serde_json::json!({ "supi": null, "pei": PEI, "dnn": null }),
    ] {
        let resp = handle_sm_context_create(&emergency_create(5, 1, changes.clone())).await;
        assert_eq!(resp.status, 400, "{changes}");
        let n1 = resp
            .http
            .parts
            .iter()
            .find(|p| p.content_id.as_deref() == Some("n1SmMsg"))
            .unwrap_or_else(|| panic!("{changes}: no reject"));
        assert_eq!(n1.data[..5], [0x2E, 5, 1, 0xC3, 31], "{changes}");
    }
    assert!(contexts_of(PEI).is_empty());
}

/// A PEI names a device, so no log line has it.
#[test]
fn a_pei_is_not_logged_2730() {
    assert!(!context::log_ue(PEI).contains("354091"));
    assert_eq!(
        context::log_ue("imsi-001010000000001"),
        "imsi-001010000000001"
    );
}
