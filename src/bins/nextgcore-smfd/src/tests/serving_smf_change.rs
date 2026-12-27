//! #2777, TS 29.503 §5.3.2.3.2: the UDM says that another SMF has the PDU session.

use super::session_release::{amf, contexts_of, create, sent, until};
use super::*;

type Seen = std::sync::Arc<std::sync::Mutex<Vec<(String, String, String)>>>;

/// The UDM's notification with `body` at `path`.
fn notification(path: &str, body: &str) -> SbiRequest {
    SbiRequest::post(path).with_body(body.to_string(), "application/json")
}

fn reason(reason: &str) -> String {
    serde_json::json!({ "deregReason": reason, "pduSessionId": 5 }).to_string()
}

/// The path of a callback URI of this SMF.
fn uri_path(uri: &str) -> String {
    use nextgcore_sbi::{callback::CallbackUri, security::SbiProfile};
    let uri = CallbackUri::under(uri, SbiProfile::Dev).expect("a callback URI");
    uri.path().to_string()
}

/// The path of the `deregCallbackUri` in the registration for `supi`.
fn callback_of(seen: &Seen, supi: &str) -> String {
    let seen = seen.lock().unwrap();
    let (_, _, body) = seen
        .iter()
        .rfind(|(m, u, _)| m == "PUT" && u.contains(supi) && u.contains("/smf-registrations/"))
        .expect("registered");
    let body: serde_json::Value = serde_json::from_str(body).unwrap();
    uri_path(body["deregCallbackUri"].as_str().expect("a callback"))
}

fn deleted(seen: &Seen, supi: &str, resource: &str) -> usize {
    let seen = seen.lock().unwrap();
    seen.iter()
        .filter(|(m, u, _)| m == "DELETE" && u.contains(supi) && u.contains(resource))
        .count()
}

/// Each reason releases the session here. Who hears of it depends on the reason.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_session_that_another_smf_has_is_released_2777() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let upf = pfcp_path::stand_in::associated_upf().await;
    let (udm_srv, seen) = spawn_recording_udm(sm_data_with("100 Mbps", "500 Mbps", 7)).await;
    udm::set_for_test(true);
    smf_context_init(64, 256, 512);
    let (srv, port, posts) = amf((200, "N1_N2_TRANSFER_INITIATED")).await;
    let addresses = smf_self().read().unwrap().ipv4_pool.active_count();
    // The reason; the cause told to the AMF; N2 releases; UECM deregistrations.
    for (n, (why, cause, n2, deregistered)) in (0..).zip([
        ("DUPLICATE_PDU_SESSION", None, 0, 0),
        ("SMF_CONTEXT_TRANSFERRED", None, 0, 0),
        (
            "DUPLICATE_PDU_SESSION_EPDG",
            Some(serde_json::json!("REL_DUE_TO_DUPLICATE_SESSION_ID")),
            1,
            0,
        ),
        ("SOME_LATER_REASON", Some(serde_json::Value::Null), 0, 1),
    ]) {
        let supi = format!("imsi-00101000002777{n}");
        let path = format!("status-{n}");
        let made = create(&supi, 5, 1, port, &path, "INITIAL_REQUEST");
        assert_eq!(handle_sm_context_create(&made).await.status, 201, "{why}");
        side_effects_settled().await;
        let (reference, _) = contexts_of(&supi).remove(0);
        mark_up_cnx_state(&reference, context::UpCnxState::Activated);
        {
            let ctx = smf_self();
            let ctx = ctx.read().unwrap();
            let mut bindings = ctx.policy_bindings.write().unwrap();
            bindings.get_mut(&reference).unwrap().mapped_eps_bearer_id = Some(5);
        }
        eps_iwk::set_for_test(true);
        let ebis = sent(&posts, "/assign-ebi").len();
        let transfers = sent(&posts, "/n1-n2-messages").len();
        upf.clear_seen();

        let callback = callback_of(&seen, &supi);
        let told = notification(&callback, &reason(why));
        assert_eq!(smf_sbi_request_handler(told).await.status, 204, "{why}");
        until("the release", || contexts_of(&supi).is_empty()).await;
        until("the SDM unsubscribe", || {
            deleted(&seen, &supi, "/sdm-subscriptions/") == 1
        })
        .await;
        side_effects_settled().await;
        let deletion = pfcp_path::pfcp_message_type::SESSION_DELETION_REQUEST;
        assert_eq!(upf.seen().iter().filter(|t| **t == deletion).count(), 1);
        let active = smf_self().read().unwrap().ipv4_pool.active_count();
        assert_eq!(active, addresses, "{why}");
        let statuses = sent(&posts, &format!("/{path}"));
        let causes: Vec<_> = statuses
            .iter()
            .map(|s| s["statusInfo"]["cause"].clone())
            .collect();
        assert_eq!(causes, cause.into_iter().collect::<Vec<_>>(), "{why}");
        assert_eq!(
            sent(&posts, "/n1-n2-messages").len(),
            transfers + n2,
            "{why}"
        );
        let removed = deleted(&seen, &supi, "/smf-registrations/");
        assert_eq!(
            removed, deregistered,
            "{why}: the registration is the other SMF's"
        );
        // The AMF may have given the EBI to the new session.
        eps_iwk::set_for_test(false);
        let ebis = sent(&posts, "/assign-ebi").len() - ebis;
        assert_eq!(ebis, deregistered, "{why}");
        // Again: there is no such session.
        let told = notification(&callback, &reason(why));
        assert_eq!(smf_sbi_request_handler(told).await.status, 404, "{why}");
    }

    // The UE is to establish it again: it is told so (5GSM cause #39).
    let supi = "imsi-001010000027779";
    let made = create(supi, 5, 1, port, "again", "INITIAL_REQUEST");
    assert_eq!(handle_sm_context_create(&made).await.status, 201);
    side_effects_settled().await;
    let (reference, _) = contexts_of(supi).remove(0);
    let why = reason("PDU_SESSION_REACTIVATION_REQUIRED");
    let told = notification(&callback_of(&seen, supi), &why);
    assert_eq!(smf_sbi_request_handler(told).await.status, 204);
    let command = lookup_policy_binding(&reference).and_then(|b| b.release_command);
    assert_eq!(command, Some(policy::build_release_command(5, 0, 39)));
    handle_sm_context_release(&reference, None).await;
    side_effects_settled().await;
    udm::set_for_test(false);
    std::env::remove_var("UDM_SBI_ADDR");
    std::env::remove_var("UDM_SBI_PORT");
    udm_srv.stop().await.ok();
    srv.stop().await.ok();
}

/// Without the token of its own callback, or without a reason, nothing is released.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_notification_that_is_not_the_udms_changes_nothing_2777() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _seeded = crate::context::SeededState::track();
    let (a, b) = ("27770", "27771");
    for (r, psi) in [(a, 5), (b, 6)] {
        seed_binding(r, psi);
        let ctx = smf_self();
        let ctx = ctx.read().unwrap();
        let mut bindings = ctx.policy_bindings.write().unwrap();
        let token = (r == a).then(|| test_callback_token("dereg-a"));
        bindings.get_mut(r).unwrap().dereg_notify_token = token;
    }
    let path = |r: &str, token: &str| format!("/nsmf-callback/v1/{r}/dereg-notify/{token}");
    let duplicate = reason("DUPLICATE_PDU_SESSION");
    for (path, body, status) in [
        (path(a, "dereg-forged"), duplicate.as_str(), 404),
        (path(a, &format!("sdm-{a}")), &duplicate, 404),
        (path(b, "dereg-a"), &duplicate, 404),
        (path("none", "dereg-a"), &duplicate, 404),
        (
            format!("/nsmf-callback/v1/{a}/dereg-notify"),
            &duplicate,
            404,
        ),
        (
            format!("/nsmf-callback/v1/dereg-notify/{a}"),
            &duplicate,
            404,
        ),
        (path(a, "dereg-a") + "/x", &duplicate, 404),
        (path(a, "dereg-a"), "", 400),
        (path(a, "dereg-a"), "{", 400),
        (path(a, "dereg-a"), "[]", 400),
        (path(a, "dereg-a"), "{}", 400),
        (path(a, "dereg-a"), r#"{"deregReason":null}"#, 400),
        (path(a, "dereg-a"), r#"{"deregReason":5}"#, 400),
    ] {
        let resp = smf_sbi_request_handler(notification(&path, body)).await;
        assert_eq!(resp.status, status, "{path} {body}");
    }
    let mut get = notification(&path(a, "dereg-a"), &duplicate);
    get.header.method = "PUT".to_string();
    assert_eq!(smf_sbi_request_handler(get).await.status, 404);
    side_effects_settled().await;
    assert!(lookup_policy_binding(a).is_some() && lookup_policy_binding(b).is_some());
}

/// While the create runs the UDM is asked to try again: the session cannot go yet.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_notification_during_the_create_is_to_be_sent_again_2777() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let _upf = pfcp_path::stand_in::associated_upf().await;
    let answers = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = answers.clone();
    // Another SMF registers right after this one.
    let (udm_srv, addr) =
        nextgcore_sbi::test_support::sbi_server_on_free_port(move |req: SbiRequest| {
            let sink = sink.clone();
            async move {
                if req.header.uri.contains("/sm-data") {
                    let data = sm_data_with("100 Mbps", "500 Mbps", 7);
                    return SbiResponse::with_status(200).with_json_body(&data).unwrap();
                }
                if req.header.method == "PUT" {
                    let body = req.http.content.as_deref().unwrap();
                    let body: serde_json::Value = serde_json::from_str(body).unwrap();
                    let callback = uri_path(body["deregCallbackUri"].as_str().unwrap());
                    for path in [callback.clone(), format!("{callback}0")] {
                        let told = notification(&path, &reason("DUPLICATE_PDU_SESSION"));
                        let answer = Box::pin(smf_sbi_request_handler(told)).await.status;
                        sink.lock().unwrap().push((path, answer));
                    }
                }
                SbiResponse::with_status(201)
            }
        })
        .await;
    std::env::set_var("UDM_SBI_ADDR", "127.0.0.1");
    std::env::set_var("UDM_SBI_PORT", addr.port().to_string());
    udm::set_for_test(true);
    smf_context_init(64, 256, 512);
    let supi = "imsi-001010000027780";
    let made = create(supi, 5, 1, 1, "a", "INITIAL_REQUEST");
    assert_eq!(handle_sm_context_create(&made).await.status, 201);
    let answers = answers.lock().unwrap().clone();
    let statuses: Vec<_> = answers.iter().map(|a| a.1).collect();
    assert_eq!(statuses, [503, 404], "a wrong token learns nothing");
    // The next try releases it.
    let told = notification(&answers[0].0, &reason("DUPLICATE_PDU_SESSION"));
    assert_eq!(smf_sbi_request_handler(told).await.status, 204);
    until("the release", || contexts_of(supi).is_empty()).await;
    side_effects_settled().await;
    udm::set_for_test(false);
    std::env::remove_var("UDM_SBI_ADDR");
    std::env::remove_var("UDM_SBI_PORT");
    udm_srv.stop().await.ok();
}
