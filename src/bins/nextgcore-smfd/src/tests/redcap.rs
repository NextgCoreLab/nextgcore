//! The ceiling for the Session-AMBR of a RedCap UE.

use super::session_release::{contexts_of, create};
use super::sm_policy_renewal::{sess_rule, Pcf};
use super::subscription::{configured, udm_answering};
use super::*;
use serde_json::{json, Value};

const MBPS: u64 = 1_000_000;

/// The Session-AMBR of the session `r`, uplink and downlink in Mbps.
fn ambr(r: &str) -> (u64, u64) {
    let b = lookup_policy_binding(r).expect("the session");
    (b.ambr_ul_bps / MBPS, b.ambr_dl_bps / MBPS)
}

/// A session of `supi`, of a RedCap UE or another.
async fn made(supi: &str, redcap: bool) -> String {
    let mut request = create(supi, 5, 1, 1, "status", "INITIAL_REQUEST");
    let body = request.http.content.as_deref().unwrap();
    let mut body: Value = serde_json::from_str(body).unwrap();
    body["redcapIndication"] = redcap.into();
    request.http.content = Some(body.to_string());
    assert_eq!(handle_sm_context_create(&request).await.status, 201);
    side_effects_settled().await;
    contexts_of(supi).pop().expect("the session").0
}

async fn subscription_changes(r: &str) {
    let changed = SbiRequest::post("/").with_body(r#"{"notifyItems":[]}"#, "application/json");
    assert_eq!(handle_sdm_notification(r, &changed).await.status, 204);
    side_effects_settled().await;
}

/// Each decision of the PCF is held to the ceiling, not only the first; also after a restart of
/// the SMF, and that of a new association. A lower one counts as it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_decision_of_the_pcf_is_held_to_the_redcap_ceiling_4045() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let _upf = pfcp_path::stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    crate::sm_policy_renewal::forget_tries_for_test();
    let (udm, _, subscription, _) = udm_answering().await;
    let ambr_of =
        |up: &str, down: &str| json!({ "sessionAmbr": { "uplink": up, "downlink": down } });
    *subscription.lock().unwrap() = configured("internet", ambr_of("900 Mbps", "900 Mbps"));
    let pcf = Pcf::new(sess_rule(("900 Mbps", "900 Mbps"), 9)).await;

    for (supi, redcap) in [
        ("imsi-001010000040301", true),
        ("imsi-001010000040302", false),
    ] {
        let held = |other: (u64, u64)| if redcap { (50, 150) } else { other };
        *subscription.lock().unwrap() = configured("internet", ambr_of("900 Mbps", "900 Mbps"));
        let r = made(supi, redcap).await;
        assert_eq!(ambr(&r), held((900, 900)));

        let decides = |rule: Value| {
            let body = json!({ "smPolicyDecision": rule });
            let request = SbiRequest::post("/").with_body(body.to_string(), "application/json");
            let r = r.clone();
            async move { handle_sm_policy_notify(&r, &request).await.status }
        };
        assert_eq!(decides(sess_rule(("800 Mbps", "700 Mbps"), 9)).await, 204);
        assert_eq!(ambr(&r), held((800, 700)), "a notification");
        assert_eq!(decides(sess_rule(("20 Mbps", "30 Mbps"), 9)).await, 204);
        assert_eq!(ambr(&r), (20, 30), "a lower one");

        crate::session_modification::update_binding(&r, |b| {
            let stored = serde_json::to_string(&*b).unwrap();
            *b = serde_json::from_str(&stored).unwrap();
        });
        pcf.has().answer = sess_rule(("600 Mbps", "500 Mbps"), 9);
        *subscription.lock().unwrap() = configured("internet", ambr_of("600 Mbps", "500 Mbps"));
        subscription_changes(&r).await;
        assert_eq!(ambr(&r), held((600, 500)), "the answer to an update");

        pcf.has().answer = json!({});
        pcf.restarts(sess_rule(("400 Mbps", "300 Mbps"), 9));
        let lost = lookup_policy_binding(&r).unwrap().sm_policy().unwrap();
        let update = json!({ "repPolicyCtrlReqTriggers": ["RE_TIMEOUT"] });
        assert!(policy::post_sm_policy_update(&lost, &update).await.is_ok());
        assert_eq!(ambr(&r), held((400, 300)), "a new association");
        pcf.restarts(sess_rule(("900 Mbps", "900 Mbps"), 9));
    }
    udm.stop().await.ok();
    pcf.server.stop().await.ok();
}

/// Without a PCF, a change of the subscription is held to it too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_changed_subscription_is_held_to_the_redcap_ceiling_4045() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let _upf = pfcp_path::stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    std::env::remove_var("PCF_URI");
    let (udm, _, subscription, _) = udm_answering().await;
    let ambr_of =
        |up: &str, down: &str| json!({ "sessionAmbr": { "uplink": up, "downlink": down } });
    for (supi, redcap) in [
        ("imsi-001010000040303", true),
        ("imsi-001010000040304", false),
    ] {
        *subscription.lock().unwrap() = configured("internet", ambr_of("10 Mbps", "20 Mbps"));
        let r = made(supi, redcap).await;
        assert!(lookup_policy_binding(&r).unwrap().sm_policy().is_none());
        assert_eq!(ambr(&r), (10, 20));
        *subscription.lock().unwrap() = configured("internet", ambr_of("700 Mbps", "800 Mbps"));
        subscription_changes(&r).await;
        assert_eq!(ambr(&r), if redcap { (50, 150) } else { (700, 800) });
    }
    udm.stop().await.ok();
}
