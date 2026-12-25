//! The AMF's end of the notifications of Npcf_UEPolicyControl (TS 29.525 §4.2.4.2 and
//! §4.2.4.3): amfd's `ue-policy-notify` route, through its real router. When pcfd sends
//! one, and with what body, is `ue_policy_delivery.rs`.

use nextgcore_sbi::message::SbiRequest as Req;

/// #92 criterion 3 (consumer half): amfd's REAL router answers 204 on
/// `POST /namf-callback/v1/{supi}/ue-policy-notify/{update,terminate}`.
///
/// Driven through `namf_request_handler` — the same entry point the live HTTP/2 server
/// dispatches into — rather than by calling the handler directly, because the thing
/// under test IS the route: before #92 this path matched no arm and fell to the 404
/// arm. Calling the handler directly would assert only that a function returns 204 and
/// would have passed on unmodified `main`.
///
/// The 404 control at the end is what makes the 204s meaningful: it proves this router
/// really does reject paths it has no arm for, so the 204s above are the new arm
/// answering and not a catch-all.
#[tokio::test]
async fn amfd_router_answers_204_on_the_ue_policy_notify_route() {
    let supi = "imsi-001010000009212";
    let body = serde_json::json!({
        "resourceUri": "/npcf-ue-policy-control/v1/policies/pol-1",
        "triggers": ["UE_POLICY"],
    });

    for op in ["update", "terminate"] {
        let req = Req::post(format!("/namf-callback/v1/{supi}/ue-policy-notify/{op}"))
            .with_json_body(&body)
            .expect("PolicyUpdate serializes");
        let resp = nextgcore_amfd::namf_request_handler(req).await;
        assert_eq!(
            resp.status, 204,
            "amfd must route POST .../ue-policy-notify/{op} to a 204 handler, got {} ({:?})",
            resp.status, resp.http.content
        );
    }

    // A POST to the bare notification URI is also accepted: TS 29.525 does not forbid
    // a consumer POSTing there, and 404-ing the exact URI the AMF itself registered
    // would be the #92 defect in miniature.
    let bare = Req::post(format!("/namf-callback/v1/{supi}/ue-policy-notify"))
        .with_json_body(&body)
        .expect("PolicyUpdate serializes");
    assert_eq!(
        nextgcore_amfd::namf_request_handler(bare).await.status,
        204,
        "the bare registered notificationUri must be routed too"
    );

    // Control: the router is genuinely selective, so the 204s above are this route
    // answering rather than a permissive default.
    let unknown = Req::post(format!("/namf-callback/v1/{supi}/no-such-callback"));
    assert_eq!(
        nextgcore_amfd::namf_request_handler(unknown).await.status,
        404,
        "an unrouted namf-callback path must still 404 — otherwise the 204s prove nothing"
    );
}
