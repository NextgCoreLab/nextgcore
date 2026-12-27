//! The end of a PDU session: the PTI rules of TS 24.501 §7.3.1 (#2659), the release by
//! the PCF (#2735), and one SM context per PDU session (#2729).

use super::*;
use gsm_build::message_type as mt;

pub(super) type Posts = std::sync::Arc<std::sync::Mutex<Vec<(String, serde_json::Value)>>>;

/// An AMF that records every request, with the N1 message as `n1`, and answers an N1N2MessageTransfer with `answer`.
pub(super) async fn amf(
    answer: (u16, &'static str),
) -> (nextgcore_sbi::server::SbiServer, u16, Posts) {
    let posts: Posts = Default::default();
    let sink = posts.clone();
    let (srv, addr) =
        nextgcore_sbi::test_support::sbi_server_on_free_port(move |req: SbiRequest| {
            let sink = sink.clone();
            async move {
                let body = req.http.content.as_deref().unwrap_or("null");
                let mut body: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
                let parts = &req.http.parts;
                let n1 = |p: &&SbiPart| p.content_id.as_deref() == Some("n1SmMsg");
                if let Some(n1) = parts.iter().find(n1) {
                    body["n1"] = serde_json::json!(n1.data.as_ref());
                }
                let uri = req.header.uri.clone();
                let transfer = uri.ends_with("/n1-n2-messages");
                sink.lock().unwrap().push((uri, body));
                if !transfer {
                    return SbiResponse::with_status(204);
                }
                SbiResponse::with_status(answer.0).with_body(
                    serde_json::json!({ "cause": answer.1 }).to_string(),
                    "application/json",
                )
            }
        })
        .await;
    (srv, addr.port(), posts)
}

pub(super) fn sent(posts: &Posts, path_end: &str) -> Vec<serde_json::Value> {
    posts
        .lock()
        .unwrap()
        .iter()
        .filter(|(u, _)| u.ends_with(path_end))
        .map(|(_, b)| b.clone())
        .collect()
}

pub(super) async fn until(what: &str, done: impl Fn() -> bool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !done() {
        assert!(std::time::Instant::now() < deadline, "never: {what}");
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

/// The 5GSM cause of the 5GSM STATUS `resp` carries for `psi` and `pti`.
fn status_cause(resp: &SbiResponse, psi: u8, pti: u8) -> Option<u8> {
    let n1 = resp
        .http
        .parts
        .iter()
        .find(|p| p.content_id.as_deref() == Some("n1SmMsg"))?;
    match n1.data.as_ref() {
        [0x2E, s, t, mt::GSM_STATUS, cause] if (*s, *t) == (psi, pti) => Some(*cause),
        other => panic!("not a 5GSM STATUS for PSI {psi} PTI {pti}: {other:02x?}"),
    }
}

fn terminate(cause: &str) -> SbiRequest {
    SbiRequest::post("/terminate").with_body(
        serde_json::json!({ "resourceUri": "http://pcf/x", "cause": cause }).to_string(),
        "application/json",
    )
}

/// #2659: an answer to no command, or with another PTI, changes nothing.
#[tokio::test]
async fn an_answer_with_a_foreign_pti_changes_nothing_2659() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _seeded = crate::context::SeededState::track();
    smf_context_init(64, 256, 512);
    let upf = pfcp_path::stand_in::associated_upf().await;
    let ip = std::net::Ipv4Addr::new(10, 45, 9, 120);
    let r = seed_established_session("imsi-001010000026590", 5, ip);
    upf.clear_seen();
    let untouched = || {
        lookup_policy_binding(&r).is_some()
            && !smf_self().read().unwrap().ipv4_pool.reserve(ip)
            && upf.seen().is_empty()
    };

    // No command is out.
    for (kind, pti) in [
        (mt::PDU_SESSION_RELEASE_COMPLETE, 0),
        (mt::PDU_SESSION_RELEASE_COMPLETE, 3),
        (mt::PDU_SESSION_MODIFICATION_COMPLETE, 0),
        (mt::PDU_SESSION_MODIFICATION_COMMAND_REJECT, 3),
    ] {
        let resp = handle_n1_sm_message(&r, &n1(5, pti, kind, &[31])).await;
        assert_eq!(status_cause(&resp, 5, pti), Some(47), "{kind:#x}");
        assert!(untouched(), "{kind:#x}");
    }

    // A modification with PTI 7 is out.
    let command = policy::build_modification_command(5, 7, 1_000, 1_000);
    let arm = || {
        arm_gsm_timer(
            &r,
            timer::SmfTimerId::T3591,
            &command,
            "imsi-001010000026590",
            5,
            None,
        )
    };
    arm();
    let running = || gsm_timer_armed(&r, timer::SmfTimerId::T3591);
    for kind in [
        mt::PDU_SESSION_MODIFICATION_COMPLETE,
        mt::PDU_SESSION_MODIFICATION_COMMAND_REJECT,
    ] {
        for pti in [0, 6] {
            let resp = handle_n1_sm_message(&r, &n1(5, pti, kind, &[31])).await;
            assert_eq!(status_cause(&resp, 5, pti), Some(47));
            assert!(running());
        }
        let resp = handle_n1_sm_message(&r, &n1(5, 0xFF, kind, &[31])).await;
        assert_eq!((resp.status, resp.http.parts.len()), (204, 0), "reserved");
        assert!(running());
        let resp = handle_n1_sm_message(&r, &n1(5, 7, kind, &[31])).await;
        assert_eq!(resp.status, 204);
        assert!(!running(), "the PTI in use ends it");
        arm();
    }
    // Its PTI, but nothing is being released.
    let resp = handle_n1_sm_message(&r, &n1(5, 7, mt::PDU_SESSION_RELEASE_COMPLETE, &[])).await;
    assert_eq!((resp.status, resp.http.parts.len()), (204, 0));
    assert!(untouched() && running());
}

/// #2659: a request needs a PTI of its own.
#[tokio::test]
async fn a_request_without_a_pti_is_refused_2659() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _seeded = crate::context::SeededState::track();
    smf_context_init(64, 256, 512);
    let upf = pfcp_path::stand_in::associated_upf().await;
    let ip = std::net::Ipv4Addr::new(10, 45, 9, 121);
    let supi = "imsi-001010000026591";
    let r = seed_established_session(supi, 5, ip);
    upf.clear_seen();
    for kind in [
        mt::PDU_SESSION_RELEASE_REQUEST,
        mt::PDU_SESSION_MODIFICATION_REQUEST,
    ] {
        let resp = handle_n1_sm_message(&r, &n1(5, 0, kind, &[])).await;
        assert_eq!(status_cause(&resp, 5, 0), Some(81));
        let resp = handle_n1_sm_message(&r, &n1(5, 0xFF, kind, &[])).await;
        assert_eq!((resp.status, resp.http.parts.len()), (204, 0));
    }
    // The establishment, and the session it names is not replaced by it.
    for (pti, answer) in [(0, Some(81)), (0xFF, None)] {
        let request = n1(
            5,
            pti,
            mt::PDU_SESSION_ESTABLISHMENT_REQUEST,
            &[0xFF, 0xFF, 0x91],
        );
        let resp = handle_sm_context_create(&create_request(supi, 5, &request)).await;
        assert_eq!(resp.status, 403);
        assert_eq!(status_cause(&resp, 5, pti), answer);
    }
    assert!(lookup_policy_binding(&r).is_some());
    assert!(!gsm_timer_refs_for_test().contains(&r));
    assert!(upf.seen().is_empty(), "nothing went to the UPF");
}

/// #2735: the PCF ends an active session. It is answered first; the UE and the gNB are
/// told, and the context and the address stay until the UE has answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_release_by_the_pcf_tells_the_ue_and_the_gnb_2735() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _seeded = crate::context::SeededState::track();
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let upf = pfcp_path::stand_in::associated_upf().await;
    let (srv, port, posts) = amf((200, "N1_N2_TRANSFER_INITIATED")).await;
    let ip = std::net::Ipv4Addr::new(10, 45, 9, 122);
    let r = seed_established_session("imsi-001010000027350", 5, ip);
    set_amf_1385(&r, port);
    mark_up_cnx_state(&r, context::UpCnxState::Activated);
    upf.delay_deletions(200);

    let answered = handle_sm_policy_terminate(&r, &terminate("UE_SUBSCRIPTION"));
    assert_eq!(answered.status, 204);
    assert!(sent(&posts, "/n1-n2-messages").is_empty(), "answered first");
    let command = lookup_policy_binding(&r).unwrap().release_command;
    assert_eq!(command, Some(policy::build_release_command(5, 0, 29)));
    // Again, while it runs.
    assert_eq!(
        handle_sm_policy_terminate(&r, &terminate("UE_SUBSCRIPTION")).status,
        204
    );

    until("the release command", || {
        !sent(&posts, "/n1-n2-messages").is_empty()
    })
    .await;
    let transfers = sent(&posts, "/n1-n2-messages");
    assert_eq!(transfers[0]["skipInd"], true);
    assert_eq!(
        transfers[0]["n2InfoContainer"]["smInfo"]["n2InfoContent"]["ngapIeType"],
        "PDU_RES_REL_CMD"
    );
    assert!(gsm_timer_armed(&r, timer::SmfTimerId::T3592));
    assert!(!smf_self().read().unwrap().ipv4_pool.reserve(ip), "kept");

    let done = n1(5, 0, mt::PDU_SESSION_RELEASE_COMPLETE, &[]);
    assert_eq!(handle_n1_sm_message(&r, &done).await.status, 204);
    side_effects_settled().await;
    assert!(lookup_policy_binding(&r).is_none());
    assert_eq!(sent(&posts, "/n1-n2-messages").len(), 1, "one release");
    assert_eq!(
        upf.seen()
            .iter()
            .filter(|t| **t == pfcp_path::pfcp_message_type::SESSION_DELETION_REQUEST)
            .count(),
        1
    );
    assert_eq!(sent(&posts, "/sm-status").len(), 1);
    let ctx = smf_self();
    assert!(ctx.read().unwrap().ipv4_pool.reserve(ip), "free again");
    ctx.read().unwrap().ipv4_pool.release(ip);
    srv.stop().await.ok();
}

/// #2973, TS 29.502 §5.2.2.3.20: the AMF asks for the release, and asks again while it runs.
/// The UE gets one command, and the PCF and the UDM hear of one end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_release_for_the_amf_runs_once_2973() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let upf = pfcp_path::stand_in::associated_upf().await;
    let (srv, port, posts) = amf((200, "N1_N2_TRANSFER_INITIATED")).await;
    let (pcf_srv, pcf_seen) = spawn_recording_pcf(Err(204)).await;
    let (udm_srv, udm_seen) = spawn_slow_udm(std::time::Duration::ZERO).await;
    let supi = "imsi-001010000029731";
    let r = seed_established_session(supi, 5, std::net::Ipv4Addr::new(10, 45, 9, 126));
    set_policy_id(&r, "pol-2973");
    set_amf_1385(&r, port);
    mark_up_cnx_state(&r, context::UpCnxState::Activated);
    let ask = || async {
        let body = r#"{ "release": true, "cause": "REL_DUE_TO_SUBSCRIPTION_CHANGE" }"#;
        let request = SbiRequest::post("/modify").with_body(body, "application/json");
        handle_sm_context_update(&r, &request).await.status
    };
    assert_eq!((ask().await, ask().await), (204, 204));
    until("the release command", || {
        !sent(&posts, "/n1-n2-messages").is_empty()
    })
    .await;
    assert_eq!(ask().await, 204);

    let done = n1(5, 0, mt::PDU_SESSION_RELEASE_COMPLETE, &[]);
    assert_eq!(handle_n1_sm_message(&r, &done).await.status, 204);
    assert_eq!(settled_policy_deletes(&pcf_seen, "pol-2973", 1).await, 1);
    side_effects_settled().await;
    assert!(lookup_policy_binding(&r).is_none());
    let transfers = sent(&posts, "/n1-n2-messages");
    assert_eq!(transfers.len(), 1, "one command: {transfers:?}");
    let command = policy::build_release_command(5, 0, 8);
    assert_eq!(transfers[0]["n1"], serde_json::json!(command));
    assert_eq!(
        transfers[0]["n2InfoContainer"]["smInfo"]["n2InfoContent"]["ngapIeType"],
        "PDU_RES_REL_CMD"
    );
    assert_eq!(sent(&posts, "/sm-status").len(), 1);
    let n4_ends = pfcp_path::pfcp_message_type::SESSION_DELETION_REQUEST;
    assert_eq!(upf.seen().iter().filter(|t| **t == n4_ends).count(), 1);
    for end in ["/smf-registrations/5", "/sdm-subscriptions/sub-5"] {
        let udm = udm_seen.lock().unwrap();
        let ends = udm
            .iter()
            .filter(|(m, u)| m == "DELETE" && u.contains(supi) && u.ends_with(end));
        assert_eq!(ends.count(), 1, "{end}: {udm:?}");
    }
    // It is over.
    assert_eq!(ask().await, 404);
    stop_udm_leg();
    std::env::remove_var("PCF_URI");
    udm_srv.stop().await.ok();
    pcf_srv.stop().await.ok();
    srv.stop().await.ok();
}

/// #2735, TS 23.502 §4.3.4.2 steps 3 and 3b: an idle UE is not paged for it, one known
/// to be unreachable is not even tried; both releases end at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_release_by_the_pcf_does_not_page_the_ue_2735() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _seeded = crate::context::SeededState::track();
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let _upf = pfcp_path::stand_in::associated_upf().await;
    let (srv, port, posts) = amf((200, "N1_MSG_NOT_TRANSFERRED")).await;
    for (unreachable, transfers) in [(false, 1), (true, 0)] {
        posts.lock().unwrap().clear();
        let ip = std::net::Ipv4Addr::new(10, 45, 9, 123);
        let r = seed_established_session("imsi-001010000027351", 5, ip);
        set_amf_1385(&r, port);
        mark_up_cnx_state(&r, context::UpCnxState::Deactivated);
        if unreachable {
            let ctx = smf_self();
            let ctx = ctx.read().unwrap();
            let mut bindings = ctx.policy_bindings.write().unwrap();
            bindings.get_mut(&r).unwrap().ue_unreachable = Some(context::UeUnreachable {
                ue_wide: true,
                regulatory_only: false,
                since: std::time::Instant::now(),
                notify_token: nextgcore_sbi::callback_auth::CallbackToken::mint(),
                amf_uri: String::new(),
                subscription_id: None,
                upf_action: None,
                wait: None,
                is_extended: false,
                ended: Default::default(),
            });
        }
        handle_sm_policy_terminate(&r, &terminate("UNSPECIFIED"));
        until("RELEASED", || !sent(&posts, "/sm-status").is_empty()).await;
        side_effects_settled().await;
        let sent = sent(&posts, "/n1-n2-messages");
        assert_eq!(sent.len(), transfers, "unreachable={unreachable}");
        assert!(sent.iter().all(|b| b["n2InfoContainer"].is_null()));
        assert!(lookup_policy_binding(&r).is_none());
        assert!(!gsm_timer_refs_for_test().contains(&r));
    }
    srv.stop().await.ok();
}

/// #2735: a UE that never answers, and an SMF that restarts in the middle.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_release_by_the_pcf_always_ends_2735() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _seeded = crate::context::SeededState::track();
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let _upf = pfcp_path::stand_in::associated_upf().await;
    let (srv, port, posts) = amf((200, "N1_N2_TRANSFER_INITIATED")).await;
    let ip = std::net::Ipv4Addr::new(10, 45, 9, 124);
    let r = seed_established_session("imsi-001010000027352", 5, ip);
    set_amf_1385(&r, port);
    // The restart: only the durable binding knows of the release.
    let command = policy::build_release_command(5, 0, 36);
    assert!(record_release(&r, &command));
    let durable = serde_json::to_value(lookup_policy_binding(&r).unwrap()).unwrap();
    let back: context::PolicyBinding = serde_json::from_value(durable).unwrap();
    assert_eq!(back.release_command, Some(command.clone()));
    resume_interrupted_releases();
    until("the resumed release command", || {
        !sent(&posts, "/n1-n2-messages").is_empty()
    })
    .await;

    for _ in 0..8 {
        if let Some(t) = gsm_procedure_timers().lock().unwrap().get_mut(&r) {
            assert_eq!(t.command, command);
            t.deadline = std::time::Instant::now() - std::time::Duration::from_millis(1);
        }
        run_gsm_timer_tick().await;
    }
    until("RELEASED", || !sent(&posts, "/sm-status").is_empty()).await;
    side_effects_settled().await;
    assert!(lookup_policy_binding(&r).is_none());
    srv.stop().await.ok();
}

#[test]
fn the_ue_is_told_the_pcfs_cause_2735() {
    for (cause, gsm) in [
        (Some("UE_SUBSCRIPTION"), 29),
        (Some("INSUFFICIENT_RES"), 26),
        (Some("REACTIVATION_REQUESTED"), 39),
        (Some("VALIDATION_CONDITION_NOT_MET"), 36),
        (Some("UNSPECIFIED"), 36),
        (None, 36),
    ] {
        assert_eq!(gsm_cause_of_policy_release(cause), gsm, "{cause:?}");
    }
}

pub(super) fn create(supi: &str, psi: u8, pti: u8, amf: u16, path: &str, kind: &str) -> SbiRequest {
    let n1 = n1(
        psi,
        pti,
        mt::PDU_SESSION_ESTABLISHMENT_REQUEST,
        &[0xFF, 0xFF, 0x91],
    );
    let mut request = create_request(supi, psi, &n1);
    let mut body: serde_json::Value =
        serde_json::from_str(request.http.content.as_deref().unwrap()).unwrap();
    body["requestType"] = kind.into();
    body["smContextStatusUri"] = format!("http://127.0.0.1:{amf}/{path}").into();
    request.http.content = Some(body.to_string());
    request
}

pub(super) fn contexts_of(supi: &str) -> Vec<(String, context::PolicyBinding)> {
    let ctx = smf_self();
    let ctx = ctx.read().unwrap();
    let bindings = ctx.policy_bindings.read().unwrap();
    bindings
        .iter()
        .filter(|(_, b)| b.supi == supi)
        .map(|(r, b)| (r.clone(), b.clone()))
        .collect()
}

/// #2729: a second create for a held session replaces it everywhere, and the AMF that
/// had it is told. Another session of the UE is left alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_repeated_create_replaces_the_session_2729() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let upf = pfcp_path::stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let (peers, seen) = create_peers_1874(CreateStage1874::Pfcp).await;
    let (srv, port, posts) = amf((200, "N1_N2_TRANSFER_INITIATED")).await;
    let supi = "imsi-001010000027290";
    let addresses = smf_self().read().unwrap().ipv4_pool.active_count();
    for (psi, path) in [(5, "old"), (6, "other")] {
        let made = create(supi, psi, 1, port, path, "INITIAL_REQUEST");
        assert_eq!(handle_sm_context_create(&made).await.status, 201);
    }
    let first = contexts_of(supi);

    let again = create(supi, 5, 2, port, "new", "INITIAL_REQUEST");
    let resp = handle_sm_context_create(&again).await;
    assert_eq!(resp.status, 201);
    side_effects_settled().await;
    let held = contexts_of(supi);
    assert_eq!(held.len(), 2, "one per PDU session");
    assert_eq!(
        smf_self().read().unwrap().ipv4_pool.active_count(),
        addresses + 2
    );
    let kept = |psi| {
        first
            .iter()
            .any(|(r, b)| b.psi == psi && held.iter().any(|h| h.0 == *r))
    };
    assert!(!kept(5) && kept(6));
    let left = Leftovers1874::read(&seen, &upf, supi);
    assert_eq!((left.n4, left.sm_policy), ((3, 1), (3, 1)));
    assert_eq!(sent(&posts, "/old").len(), 1, "the old AMF is told");
    assert_eq!(
        sent(&posts, "/old")[0]["statusInfo"]["cause"],
        "REL_DUE_TO_DUPLICATE_SESSION_ID"
    );
    assert_eq!(sent(&posts, "/n1-n2-messages").len(), 1, "and its gNB");

    // From the same AMF: a RELEASED would end the new session there.
    let same = create(supi, 5, 3, port, "new", "INITIAL_REQUEST");
    assert_eq!(handle_sm_context_create(&same).await.status, 201);
    assert!(sent(&posts, "/new").is_empty());
    assert_eq!(contexts_of(supi).len(), 2);
    side_effects_settled().await;
    peers.stop().await.ok();
    srv.stop().await.ok();
}

/// #2729: two creates at once leave one context, while another session of the UE does
/// not wait; and the locks do not pile up, also when a waiting caller goes away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn creates_for_one_session_take_turns_2729() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let _upf = pfcp_path::stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let supi = "imsi-001010000027291";
    let a = create(supi, 5, 1, 1, "a", "INITIAL_REQUEST");
    let b = create(supi, 5, 2, 1, "a", "INITIAL_REQUEST");
    let (ra, rb) = tokio::join!(handle_sm_context_create(&a), handle_sm_context_create(&b));
    assert_eq!((ra.status, rb.status), (201, 201));
    side_effects_settled().await;
    assert_eq!(contexts_of(supi).len(), 1);

    let key = format!("{supi}/5");
    let held = SmContextLock::acquire(session_create_locks(), &key).await;
    let waiting = tokio::time::timeout(
        std::time::Duration::from_millis(50),
        handle_sm_context_create(&a),
    );
    assert!(waiting.await.is_err(), "waits for its turn");
    let other = create(supi, 6, 1, 1, "a", "INITIAL_REQUEST");
    assert_eq!(handle_sm_context_create(&other).await.status, 201);
    // The holder leaves with a waiter in line, which leaves too.
    let mut waiter = Box::pin(SmContextLock::acquire(session_create_locks(), &key));
    assert!(futures_poll_once(&mut waiter).await);
    drop(held);
    drop(waiter);
    let locks = session_create_locks().lock().unwrap();
    assert!(!locks.keys().any(|k| k.starts_with(supi)), "none is left");
}

/// Poll `f` once; whether it is still pending.
async fn futures_poll_once<F: std::future::Future + Unpin>(f: &mut F) -> bool {
    std::future::poll_fn(|cx| {
        std::task::Poll::Ready(std::pin::Pin::new(&mut *f).poll(cx).is_pending())
    })
    .await
}

/// #2729: a request for an existing session keeps it: address, N4 session and policy.
/// Without one it is refused with #54.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_existing_session_is_taken_over_2729() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let upf = pfcp_path::stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let (peers, seen) = create_peers_1874(CreateStage1874::Pfcp).await;
    let (srv, port, posts) = amf((200, "N1_N2_TRANSFER_INITIATED")).await;
    let supi = "imsi-001010000027292";
    let existing = create(supi, 5, 9, port, "new", "EXISTING_PDU_SESSION");

    let resp = handle_sm_context_create(&existing).await;
    assert_eq!(resp.status, 404);
    let reject = resp.http.parts[0].data.to_vec();
    assert_eq!(
        reject,
        n1(5, 9, mt::PDU_SESSION_ESTABLISHMENT_REJECT, &[54])
    );

    let made = create(supi, 5, 1, port, "old", "INITIAL_REQUEST");
    assert_eq!(handle_sm_context_create(&made).await.status, 201);
    let before = contexts_of(supi);
    let resp = handle_sm_context_create(&existing).await;
    assert_eq!(resp.status, 201);
    assert_eq!(resp.http.parts.len(), 2, "the accept and the N2 setup");
    let accept = resp.http.parts[0].data.to_vec();
    assert_eq!(
        accept[..4],
        [0x2E, 5, 9, mt::PDU_SESSION_ESTABLISHMENT_ACCEPT]
    );
    assert_eq!(created_sm_context_ref(&resp), Some(before[0].0.clone()));
    let after = contexts_of(supi);
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].0, before[0].0);
    assert_eq!(after[0].1.ue_ip, before[0].1.ue_ip);
    assert_eq!(after[0].1.sm_policy_id, before[0].1.sm_policy_id);
    assert!(after[0]
        .1
        .sm_context_status_uri
        .as_ref()
        .unwrap()
        .ends_with("/new"));
    let left = Leftovers1874::read(&seen, &upf, supi);
    assert_eq!((left.n4, left.sm_policy), ((1, 0), (1, 0)));
    until("the old AMF is told", || !sent(&posts, "/old").is_empty()).await;
    peers.stop().await.ok();
    srv.stop().await.ok();
}

/// #2729: a UE has one emergency session, whatever its PSI.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_emergency_create_replaces_the_emergency_session_2729() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let _upf = pfcp_path::stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let supi = "imsi-001010000027293";
    for (psi, kind) in [
        (5, "INITIAL_REQUEST"),
        (6, "INITIAL_EMERGENCY_REQUEST"),
        (7, "INITIAL_EMERGENCY_REQUEST"),
    ] {
        let made = create(supi, psi, 1, 1, "a", kind);
        assert_eq!(handle_sm_context_create(&made).await.status, 201);
    }
    side_effects_settled().await;
    let mut held: Vec<_> = contexts_of(supi)
        .iter()
        .map(|(_, b)| (b.psi, b.emergency))
        .collect();
    held.sort();
    assert_eq!(held, [(5, false), (7, true)]);
}

/// #2729: a create that hangs does not hold up the UE's next emergency session. Past
/// the limit the emergency create goes ahead, and the hanging one, finishing late,
/// releases what it set up. A normal create past its limit is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_emergency_create_overtakes_a_hanging_one_2729() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let upf = pfcp_path::stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    // The PCF answers each create 300 ms late.
    let (peers, seen) = create_peers_1874(CreateStage1874::Pcf).await;
    struct Limits;
    impl Drop for Limits {
        fn drop(&mut self) {
            *TURN_LIMITS_FOR_TEST.lock().unwrap() = None;
        }
    }
    let _limits = Limits;
    let addresses = smf_self().read().unwrap().ipv4_pool.active_count();
    let policies = |supi: &str| Leftovers1874::read(&seen, &upf, supi).sm_policy.0;

    *TURN_LIMITS_FOR_TEST.lock().unwrap() = Some((50, 10_000));
    let supi = "imsi-001010000027294";
    let hanging = create(supi, 6, 1, 1, "a", "INITIAL_EMERGENCY_REQUEST");
    let hanging = tokio::spawn(async move { handle_sm_context_create(&hanging).await });
    until("the first create is at the PCF", || policies(supi) == 1).await;
    let second = create(supi, 7, 2, 1, "a", "INITIAL_EMERGENCY_REQUEST");
    assert_eq!(handle_sm_context_create(&second).await.status, 201);
    let overtaken = hanging.await.unwrap();
    assert_eq!(overtaken.status, 500);
    assert_eq!(
        overtaken.http.parts[0].data.to_vec(),
        n1(6, 1, mt::PDU_SESSION_ESTABLISHMENT_REJECT, &[38])
    );
    until("the overtaken one has released its own", || {
        let left = Leftovers1874::read(&seen, &upf, supi);
        (left.n4, left.sm_policy) == ((2, 1), (2, 1))
    })
    .await;
    side_effects_settled().await;
    let left = Leftovers1874::read(&seen, &upf, supi);
    assert_eq!((left.n4, left.sm_policy), ((2, 1), (2, 1)), "exactly once");
    let held = contexts_of(supi);
    assert_eq!(held.len(), 1, "one emergency session");
    assert_eq!((held[0].1.psi, held[0].1.emergency), (7, true));
    assert_eq!(
        smf_self().read().unwrap().ipv4_pool.active_count(),
        addresses + 1
    );

    *TURN_LIMITS_FOR_TEST.lock().unwrap() = Some((10_000, 50));
    let supi = "imsi-001010000027295";
    let first = create(supi, 5, 1, 1, "a", "INITIAL_REQUEST");
    let first = tokio::spawn(async move { handle_sm_context_create(&first).await });
    until("the first create is at the PCF", || policies(supi) == 3).await;
    let second = create(supi, 5, 2, 1, "a", "INITIAL_REQUEST");
    let refused = handle_sm_context_create(&second).await;
    assert_eq!(refused.status, 500);
    assert_eq!(
        first.await.unwrap().status,
        201,
        "the first is not disturbed"
    );
    assert_eq!(contexts_of(supi).len(), 1);
    assert!(RUNNING_CREATES.lock().unwrap().is_empty(), "none is left");
    side_effects_settled().await;
    peers.stop().await.ok();
}
