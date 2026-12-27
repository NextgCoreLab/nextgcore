//! A create for a session whose anchor is another SMF is refused (#2738).

use super::session_release::{contexts_of, create};
use super::*;

const SUPI: &str = "imsi-001010000027380";
const ANCHOR: &str = "http://192.0.2.38/nsmf-pdusession/v1";

/// The create of session `psi` with the members of `more`.
fn create_with(psi: u8, request_type: &str, more: serde_json::Value) -> SbiRequest {
    let mut request = create(SUPI, psi, 1, 1, "status", request_type);
    let mut body: serde_json::Value =
        serde_json::from_str(request.http.content.as_deref().unwrap()).unwrap();
    for (name, value) in more.as_object().unwrap() {
        body[name] = value.clone();
    }
    request.http.content = Some(body.to_string());
    request
}

fn error_of(response: &SbiResponse) -> serde_json::Value {
    let body: serde_json::Value =
        serde_json::from_str(response.http.content.as_deref().unwrap()).unwrap();
    body["error"].clone()
}

/// Refused with a 5GSM reject for the UE; nothing is asked of a peer or the UPF, and the
/// UE's local session of the same ID stays as it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_create_with_another_anchor_is_refused_2738() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let upf = pfcp_path::stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let (peers, seen) = create_peers_1874(CreateStage1874::Pfcp).await;

    // `null` is an absent attribute, and without the main URI there is no other anchor.
    let local = serde_json::json!({ "hSmfUri": null, "smfUri": null, "hSmfId": null });
    let resp = handle_sm_context_create(&create_with(5, "INITIAL_REQUEST", local)).await;
    assert_eq!(resp.status, 201);
    side_effects_settled().await;
    let held = contexts_of(SUPI);
    assert_eq!(held.len(), 1);
    let before = (seen.lock().unwrap().len(), upf.seen().len());

    for attribute in ["hSmfUri", "smfUri"] {
        for (psi, request_type) in [
            (5, "INITIAL_REQUEST"),
            (6, "INITIAL_REQUEST"),
            (5, "EXISTING_PDU_SESSION"),
        ] {
            let request = create_with(psi, request_type, serde_json::json!({ attribute: ANCHOR }));
            let resp = handle_sm_context_create(&request).await;
            assert_eq!(resp.status, 403, "{attribute} {request_type}");
            assert_eq!(error_of(&resp)["cause"], "NOT_SUPPORTED_WITH_ISMF");
            let n1 = &resp.http.parts[0].data;
            assert_eq!((n1[1], n1[3], n1[4]), (psi, 0xC3, 32));
        }
    }
    side_effects_settled().await;
    assert_eq!((seen.lock().unwrap().len(), upf.seen().len()), before);
    let after = contexts_of(SUPI);
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].0, held[0].0);
    peers.stop().await.ok();
}

/// Without a readable request of the UE there is no 5GSM message, and the answer says which
/// attribute it is.
#[tokio::test]
async fn a_move_from_eps_with_another_anchor_is_refused_2738() {
    for (attribute, role) in [("hSmfUri", "V-SMF"), ("smfUri", "I-SMF")] {
        let mut request = SbiRequest::post("/nsmf-pdusession/v1/sm-contexts");
        request.http.set_content(
            serde_json::json!({
                "supi": SUPI, "hoState": "PREPARING", "ueEpsPdnConnection": "AAAA",
                attribute: ANCHOR,
            })
            .to_string(),
        );
        let resp = handle_sm_context_create(&request).await;
        assert_eq!(resp.status, 403);
        assert!(resp.http.parts.is_empty());
        let error = error_of(&resp);
        assert_eq!(error["cause"], "NOT_SUPPORTED_WITH_ISMF");
        let detail = error["detail"].as_str().unwrap();
        assert!(
            detail.contains(attribute) && detail.contains(role),
            "{detail}"
        );
    }
}
