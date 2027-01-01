//! An N2 handover to another AMF (TS 29.502 §5.2.2.3.4): what its target AMF may ask for while the
//! other one serves the SM context.

use super::*;
use nextgcore_ngap_gen::generated as g;
use serde_json::{json, Value};

const SOURCE: &str = AMF_A_1860;
const TARGET: &str = AMF_B_1860;
/// An AMF too, and not the one of the handover.
const OTHER_TARGET: &str = "dddddddd-1860-4000-8000-00000000000d";
const THIRD: &str = "cccccccc-1860-4000-8000-00000000000c";

async fn sends(reference: &str, who: impl Into<Option<&str>>, body: &Value) -> u16 {
    let n2 = match body["n2SmInfoType"].as_str() {
        Some("HANDOVER_REQ_ACK") => Some(
            nextgcore_ngap_gen::encode_contained(&g::HandoverRequestAcknowledgeTransfer {
                dl_ngu_up_tnl_information: n2_transfer::gtp_tunnel((0xB, [10, 9, 6, 4])),
                dl_forwarding_up_tnl_information: None,
                security_result: None,
                qos_flow_setup_response_list: g::QosFlowListWithDataForwarding(vec![
                    g::QosFlowItemWithDataForwarding {
                        qos_flow_identifier: g::QosFlowIdentifier(1),
                        data_forwarding_accepted: None,
                        ie_extensions: None,
                    },
                ]),
                qos_flow_failed_to_setup_list: None,
                data_forwarding_response_drb_list: None,
                ie_extensions: None,
            })
            .expect("encodes"),
        ),
        Some("HANDOVER_REQUIRED") => Some(
            nextgcore_ngap_gen::encode_contained(&g::HandoverRequiredTransfer {
                direct_forwarding_path_availability: None,
                ie_extensions: None,
            })
            .expect("encodes"),
        ),
        _ => None,
    };
    let request = as_nf_1860(ho_update(reference, body.clone(), n2), who.into());
    smf_sbi_request_handler(request).await.status
}

fn step(state: &str, info: &str, more: Value) -> Value {
    let mut body = json!({ "hoState": state });
    if !info.is_empty() {
        body["n2SmInfoType"] = info.into();
        body["n2SmInfo"] = json!({ "contentId": "n2SmInfo" });
    }
    for (name, value) in more.as_object().expect("an object") {
        body[name] = value.clone();
    }
    body
}

fn preparing() -> Value {
    step(
        "PREPARING",
        "HANDOVER_REQUIRED",
        json!({ "targetServingNfId": TARGET }),
    )
}

fn target_of(reference: &str) -> Option<String> {
    let ctx = smf_self();
    let ctx = ctx.read().expect("the context");
    let session = ctx.sess_find_by_sm_context_ref(reference).expect("there");
    session.handover.target_serving_nf.map(|(amf, _)| amf)
}

fn served_by(reference: &str) -> Option<String> {
    lookup_policy_binding(reference).and_then(|b| b.serving_amf)
}

#[tokio::test]
async fn the_target_amf_takes_the_steps_of_its_handover() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _seeded = crate::context::SeededState::track();
    let _upf = pfcp_path::stand_in::associated_upf().await;
    smf_context_init(64, 256, 512);
    owner_binding::seed_nf_type_for_test(TARGET, nextgcore_sbi::types::NfType::Amf);
    owner_binding::seed_nf_type_for_test(OTHER_TARGET, nextgcore_sbi::types::NfType::Amf);
    owner_binding::seed_nf_type_for_test(THIRD, nextgcore_sbi::types::NfType::Smf);
    let r = create_as_1860("imsi-001010000295020", 5, Some(SOURCE)).await;
    let prepared = step("PREPARED", "HANDOVER_REQ_ACK", json!({}));
    let refused = step("PREPARED", "HANDOVER_RES_ALLOC_FAIL", json!({}));
    let cancelled = step("CANCELLED", "", json!({ "cause": "HO_FAILURE" }));

    // Nothing is prepared, or the sender is not the target that it names, or not an AMF.
    let of_third = step(
        "PREPARING",
        "HANDOVER_REQUIRED",
        json!({ "targetServingNfId": THIRD }),
    );
    let without = step("PREPARING", "HANDOVER_REQUIRED", json!({}));
    for (who, body) in [
        (TARGET, &prepared),
        (TARGET, &cancelled),
        (TARGET, &without),
        (TARGET, &of_third),
        (THIRD, &preparing()),
        (THIRD, &of_third),
    ] {
        assert_eq!(sends(&r, who, body).await, 403, "{who} {body}");
    }
    assert_eq!(
        sends(&r, None, &preparing()).await,
        403,
        "without an identity"
    );
    // More than the step.
    for more in [
        json!({ "targetServingNfId": TARGET, "release": true }),
        json!({ "targetServingNfId": TARGET, "upCnxState": "DEACTIVATED" }),
        json!({ "targetServingNfId": TARGET, "n1SmMsg": { "contentId": "n1" } }),
        json!({ "targetServingNfId": TARGET, "revokeEbiList": [5] }),
        json!({ "targetServingNfId": TARGET, "amfResynchedInd": true }),
        json!({ "targetServingNfId": TARGET, "servingNfId": SOURCE }),
        json!({ "targetServingNfId": TARGET, "smContextStatusUri": "http://amf-b.example/s" }),
    ] {
        let body = step("PREPARING", "HANDOVER_REQUIRED", more);
        assert_eq!(sends(&r, TARGET, &body).await, 403, "{body}");
    }
    let other = step(
        "PREPARING",
        "PATH_SWITCH_REQ",
        json!({ "targetServingNfId": TARGET }),
    );
    assert_eq!(sends(&r, TARGET, &other).await, 403);
    assert_eq!(target_of(&r), None);

    // Each end of a preparation is also the end of what the target may ask for.
    for (end, answer) in [(&cancelled, 200), (&refused, 403)] {
        assert_eq!(sends(&r, TARGET, &preparing()).await, 200);
        assert_eq!(target_of(&r).as_deref(), Some(TARGET));
        assert_eq!(served_by(&r).as_deref(), Some(SOURCE), "until COMPLETED");
        for who in [Some(THIRD), Some(OTHER_TARGET), None] {
            let preparing = step(
                "PREPARING",
                "HANDOVER_REQUIRED",
                json!({ "targetServingNfId": who.unwrap_or(TARGET) }),
            );
            for body in [&preparing, &prepared, &cancelled] {
                assert_eq!(sends(&r, who, body).await, 403, "{who:?} {body}");
            }
        }
        // The serving AMF keeps its rights meanwhile.
        let request = sm_op_1860(&r, "retrieve", json!({}), Some(SOURCE));
        assert_eq!(smf_sbi_request_handler(request).await.status, 200);
        assert_eq!(target_of(&r).as_deref(), Some(TARGET));
        assert_eq!(sends(&r, TARGET, &prepared).await, 200);
        for body in [
            step("COMPLETED", "", json!({})),
            step("PREPARED", "HANDOVER_COMPLETE", json!({})),
            json!({ "upCnxState": "DEACTIVATED" }),
        ] {
            assert_eq!(sends(&r, TARGET, &body).await, 403, "{body}");
        }
        for op in ["retrieve", "release"] {
            let request = sm_op_1860(&r, op, json!({}), Some(TARGET));
            assert_eq!(smf_sbi_request_handler(request).await.status, 403, "{op}");
        }
        assert_eq!(sends(&r, TARGET, end).await, answer, "{end}");
        assert_eq!(target_of(&r), None, "{end}");
        assert_eq!(sends(&r, TARGET, &prepared).await, 403);
    }

    // With the end of the handover it is the serving AMF, and the other one is not.
    assert_eq!(sends(&r, TARGET, &preparing()).await, 200);
    assert_eq!(sends(&r, TARGET, &prepared).await, 200);
    let completed = step(
        "COMPLETED",
        "",
        json!({ "servingNfId": TARGET, "smContextStatusUri": "http://amf-b.example/s" }),
    );
    assert_eq!(sends(&r, TARGET, &completed).await, 200);
    assert_eq!(served_by(&r).as_deref(), Some(TARGET));
    assert_eq!(target_of(&r), None);
    assert_eq!(sends(&r, SOURCE, &cancelled).await, 403);

    // A change of the AMF ends it as well, and so does the serving AMF's own handover.
    let r = create_as_1860("imsi-001010000295021", 5, Some(SOURCE)).await;
    assert_eq!(sends(&r, TARGET, &preparing()).await, 200);
    assert_eq!(sends(&r, TARGET, &prepared).await, 200);
    assert_eq!(
        sends(&r, SOURCE, &step("COMPLETED", "", json!({}))).await,
        200
    );
    assert_eq!(target_of(&r), None);
    assert_eq!(sends(&r, TARGET, &preparing()).await, 200);
    let change = json!({ "servingNfId": TARGET, "smContextStatusUri": "http://amf-b.example/s" });
    assert_eq!(sends(&r, TARGET, &change).await, 204);
    assert_eq!(target_of(&r), None);

    // One that stops without a word is over when the serving AMF uses the user plane.
    let r = create_as_1860("imsi-001010000295024", 5, Some(SOURCE)).await;
    assert_eq!(sends(&r, TARGET, &preparing()).await, 200);
    let idle = json!({ "upCnxState": "DEACTIVATED" });
    assert_eq!(sends(&r, TARGET, &idle).await, 403);
    assert_eq!(target_of(&r).as_deref(), Some(TARGET));
    assert_eq!(sends(&r, SOURCE, &idle).await, 200);
    assert_eq!(target_of(&r), None);
    assert_eq!(sends(&r, TARGET, &prepared).await, 403);

    // It is over after a while too, and goes with its SM context.
    let r = create_as_1860("imsi-001010000295022", 5, Some(SOURCE)).await;
    assert_eq!(sends(&r, TARGET, &preparing()).await, 200);
    {
        let ctx = smf_self();
        let ctx = ctx.read().expect("the context");
        ctx.sess_modify_by_sm_context_ref(&r, |s| {
            let (_, since) = s.handover.target_serving_nf.as_mut().expect("stored");
            *since -= std::time::Duration::from_secs(61);
        });
    }
    assert_eq!(sends(&r, TARGET, &prepared).await, 403);
    assert_eq!(sends(&r, TARGET, &cancelled).await, 403);
    let of_other = step(
        "PREPARING",
        "HANDOVER_REQUIRED",
        json!({ "targetServingNfId": OTHER_TARGET }),
    );
    assert_eq!(sends(&r, OTHER_TARGET, &of_other).await, 200);
    let release = json!({ "cause": "REL_DUE_TO_UE_REQ" });
    let release = sm_op_1860(&r, "release", release, Some(SOURCE));
    assert_eq!(smf_sbi_request_handler(release).await.status, 204);
    assert_eq!(sends(&r, OTHER_TARGET, &prepared).await, 404);
}

/// The request as amfd makes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn amfd_prepares_a_handover_from_another_amf() {
    use nextgcore_amfd::sbi_path::{call_smf_n2_handover, handover_target, DialledSmf};
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _seeded = crate::context::SeededState::track();
    let _upf = pfcp_path::stand_in::associated_upf().await;
    smf_context_init(64, 256, 512);
    owner_binding::seed_nf_type_for_test(TARGET, nextgcore_sbi::types::NfType::Amf);
    let r = create_as_1860("imsi-001010000295023", 5, Some(SOURCE)).await;
    let (_smf, addr) = nextgcore_sbi::test_support::sbi_server_on_free_port(|request| async move {
        smf_sbi_request_handler(as_nf_1860(request, Some(TARGET))).await
    })
    .await;
    let smf = DialledSmf::at(("127.0.0.1".to_string(), addr.port()));
    let required = nextgcore_ngap_gen::encode_contained(&g::HandoverRequiredTransfer {
        direct_forwarding_path_availability: None,
        ie_extensions: None,
    })
    .expect("encodes");
    let required = Some(("HANDOVER_REQUIRED", &required[..]));
    for (target_amf, is_taken) in [(None, false), (Some(TARGET), true)] {
        let target = handover_target(None, target_amf);
        let answer =
            call_smf_n2_handover(&smf, &r, "PREPARING", required, Some(&target), None).await;
        let info = answer.map(|n2| n2.map(|(info, _)| info));
        match is_taken {
            true => assert_eq!(info, Ok(Some("PDU_RES_SETUP_REQ".to_string()))),
            false => assert!(info.expect_err("refused").contains(" answered 403 ")),
        }
    }
    let cancelled = call_smf_n2_handover(&smf, &r, "CANCELLED", None, None, Some("HO_FAILURE"));
    assert_eq!(cancelled.await, Ok(None));
    assert_eq!(target_of(&r), None);
}
