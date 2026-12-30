//! A session that its SMF has made without an accept or a reject (#2670, TS 23.502
//! §4.3.2.2.1 steps 5 and 11).

use super::handler_tests::{
    n1n2_transfer, sent_to, settle_establishments, switch_off_deregistration_request, transfer_for,
    ue_protect, ue_ready_for_sessions, ue_sends_5gsm, uplink_nas_transport, with_supi, Sent,
    SmfCall, ASSOC,
};
use super::*;
use accept_to_come::ACCEPT_LIMIT;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};

const REQUEST: [u8; 6] = [0x2E, 0x05, 0x01, 0xC1, 0xFF, 0xFF];
/// PDU SESSION AUTHENTICATION COMMAND and COMPLETE with an EAP message.
const COMMAND: [u8; 11] = [0x2E, 5, 0, 0xC5, 0, 5, 1, 7, 0, 5, 1];
const COMPLETE: [u8; 11] = [0x2E, 5, 0, 0xC6, 0, 5, 2, 7, 0, 5, 1];
const ACCEPT: [u8; 5] = [0x2E, 5, 1, 0xC2, 0x11];

type Calls = Arc<std::sync::Mutex<Vec<SmfCall>>>;

/// An SMF that makes the SM contexts `later-1`, `later-2` and so on, with neither N1 nor N2
/// but for `more`. With `lost` it knows none of them afterwards.
async fn undecided_smf(more: serde_json::Value) -> (nextgcore_sbi::server::SbiServer, u16, Calls) {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let calls = Calls::default();
    let sink = Arc::clone(&calls);
    let (server, addr) =
        nextgcore_sbi::test_support::sbi_server_on_free_port(move |req: SbiRequest| {
            let (sink, mut body) = (Arc::clone(&sink), more.clone());
            async move {
                let uri = req.header.uri.clone();
                let content = req.http.content.as_deref().unwrap_or("null");
                let seen = serde_json::from_str(content).unwrap_or_default();
                let mut calls = sink.lock().unwrap();
                calls.push((uri.clone(), seen));
                if !uri.ends_with("/sm-contexts") {
                    return match body["lost"] == true {
                        true => SbiResponse::with_status(404),
                        false => SbiResponse::no_content(),
                    };
                }
                let made = calls.iter().filter(|c| c.0.ends_with("/sm-contexts"));
                body["smContextRef"] = format!("later-{}", made.count()).into();
                SbiResponse::with_status(201).with_body(body.to_string(), "application/json")
            }
        })
        .await;
    (server, addr.port(), calls)
}

fn uris(calls: &Calls) -> Vec<String> {
    let calls = calls.lock().unwrap();
    let after = |uri: &String| {
        uri.split("/nsmf-pdusession/v1/")
            .nth(1)
            .unwrap()
            .to_string()
    };
    calls.iter().map(|(uri, _)| after(uri)).collect()
}

async fn uplink(server: &mut NgapServer, ue: u64, ran: u32, sm: &[u8]) {
    let pdu = ue_sends_5gsm(server, ue, ran, sm);
    server
        .handle_uplink_nas_transport(ASSOC, &pdu)
        .await
        .unwrap();
    settle_establishments(server).await;
}

/// A request with `beside` after its container and PDU session ID.
async fn ask_with(server: &mut NgapServer, ue: u64, ran: u32, beside: &[u8]) {
    let mut inner = vec![0x7E, 0, message_type::UL_NAS_TRANSPORT, 1, 0, 6];
    inner.extend_from_slice(&REQUEST);
    inner.extend_from_slice(&[0x12, 5]);
    inner.extend_from_slice(beside);
    let state = server.ue_auth_state.get(ue).unwrap().amf_ue;
    let count = match state.ul_count_established {
        true => state.ul_count as u8 + 1,
        false => 0,
    };
    let pdu = uplink_nas_transport(ue, ran, &ue_protect(&inner, count));
    server
        .handle_uplink_nas_transport(ASSOC, &pdu)
        .await
        .unwrap();
}

fn holds(server: &NgapServer, ue: u64) -> Option<String> {
    let ctx = crate::context::amf_self();
    let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
    let recorded = guard.sess_find_by_psi(ue, 5).and_then(|s| s.sm_context_ref);
    assert_eq!(recorded.as_ref(), server.sm_context_refs.get(&(ue, 5)));
    recorded
}

/// Nothing goes to the UE or the gNB with the answer. The exchange passes both ways, the
/// UE's repeated request is not a second session, and the accept sets the session up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_accept_can_come_after_the_answer_2670() {
    let _q = crate::test_support::CONNECTED_DOWNLINK_LOCK.lock().await;
    let (_smf, port, calls) = undecided_smf(serde_json::json!({})).await;
    let _env = super::SmfEnvGuard::acquire(port).await;
    let _paging_map = crate::context::PAGING_MAP_TEST_LOCK.lock().await;
    let mut server = capturing_ngap_server().await;
    let (ue, ran, supi) = (26_700_001u64, 26_701, "imsi-001010026700001");
    ue_ready_for_sessions(&mut server, ue, ran);
    with_supi(&mut server, ue, supi);

    uplink(&mut server, ue, ran, &REQUEST).await;
    assert_eq!(holds(&server, ue).as_deref(), Some("later-1"));
    assert!(take_sent_ngap(&mut server).is_empty());

    let resp = n1n2_transfer(supi, 5, None, Some(&COMMAND)).await;
    assert_eq!(resp.status, 200);
    server.process_connected_downlinks().await;
    let sent = sent_to(&mut server, ue);
    assert!(matches!(&sent[..], [Sent::DownlinkNas { .. }]), "{sent:?}");

    uplink(&mut server, ue, ran, &REQUEST).await;
    uplink(&mut server, ue, ran, &COMPLETE).await;
    settle_offloaded_sbi(&mut server).await;
    assert_eq!(uris(&calls), ["sm-contexts", "sm-contexts/later-1/modify"]);

    let n2 = transfer_for("later-1");
    let resp = n1n2_transfer(
        supi,
        5,
        Some(("PDU_RES_SETUP_REQ", Some(&n2))),
        Some(&ACCEPT),
    )
    .await;
    assert_eq!(resp.status, 200);
    server.process_connected_downlinks().await;
    let sent = sent_to(&mut server, ue);
    let [Sent::SetupRequest { items, .. }] = &sent[..] else {
        panic!("{sent:?}");
    };
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].psi, 5);

    // It waits no longer: the time limit does not end it.
    assert!(server.accepts_to_come.is_empty());
    server.forget_ue(ue);
}

/// Another request of the UE goes to the SMF, and the wait is for the new SM context.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_request_replaces_the_waiting_session_2670() {
    let (_smf, port, calls) = undecided_smf(serde_json::json!({})).await;
    let _env = super::SmfEnvGuard::acquire(port).await;
    let mut server = capturing_ngap_server().await;
    let (ue, ran) = (26_700_002u64, 26_702);
    ue_ready_for_sessions(&mut server, ue, ran);
    uplink(&mut server, ue, ran, &REQUEST).await;
    let mut other = REQUEST;
    other[2] = 9;
    uplink(&mut server, ue, ran, &other).await;
    let replaced = ["sm-contexts", "sm-contexts/later-1/release", "sm-contexts"];
    assert_eq!(uris(&calls), replaced);
    assert_eq!(holds(&server, ue).as_deref(), Some("later-2"));
    uplink(&mut server, ue, ran, &other).await;
    assert_eq!(uris(&calls), replaced);

    // The SMF rejected it and said RELEASED: the same request is a new one then.
    server.forget_session(ue, 5);
    uplink(&mut server, ue, ran, &other).await;
    assert_eq!(uris(&calls).len(), 4);
    server.forget_ue(ue);
}

/// Only the same request with the same request type, S-NSSAI and DNN beside it is a repeated
/// one. With another one of them the AMF does what it does for any session it has.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_is_beside_the_request_counts_2670() {
    let (_smf, port, calls) = undecided_smf(serde_json::json!({})).await;
    let _env = super::SmfEnvGuard::acquire(port).await;
    let mut server = capturing_ngap_server().await;
    let (ue, ran) = (26_700_009u64, 26_711);
    ue_ready_for_sessions(&mut server, ue, ran);
    server.ue_auth_state.with_mut(ue, |s| {
        s.amf_ue.allowed_nssai = [1, 2].map(|sst| SNssai { sst, sd: None }).to_vec();
    });
    let first: &[u8] = &[0x81, 0x22, 1, 1, 0x25, 4, 3, b'i', b'm', b's'];
    let other_dnn: &[u8] = &[0x81, 0x22, 1, 1, 0x25, 4, 3, b'x', b'm', b's'];
    let other_slice: &[u8] = &[0x81, 0x22, 1, 2, 0x25, 4, 3, b'x', b'm', b's'];
    let no_dnn: &[u8] = &[0x81, 0x22, 1, 2];
    let mut expected = Vec::new();
    for (n, beside) in [first, other_dnn, other_slice, no_dnn].iter().enumerate() {
        if n > 0 {
            expected.push(format!("sm-contexts/later-{n}/release"));
        }
        expected.push("sm-contexts".to_string());
        for _ in 0..2 {
            ask_with(&mut server, ue, ran, beside).await;
            settle_establishments(&mut server).await;
            assert_eq!(uris(&calls), expected, "{beside:02X?}");
        }
    }
    // "Existing PDU session": item 12 is for an initial request, so no release here.
    expected.push("sm-contexts".to_string());
    ask_with(&mut server, ue, ran, &[0x82, 0x22, 1, 2]).await;
    settle_establishments(&mut server).await;
    assert_eq!(uris(&calls), expected);
    server.forget_ue(ue);
}

/// A request that waited for the release of an earlier registration is known as well.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_request_is_known_when_repeated_2670() {
    let (_smf, port, calls) = undecided_smf(serde_json::json!({})).await;
    let _env = super::SmfEnvGuard::acquire(port).await;
    let mut server = capturing_ngap_server().await;
    let (ue, ran) = (26_700_011u64, 26_713);
    ue_ready_for_sessions(&mut server, ue, ran);
    server.supersede_barriers.insert(
        ue,
        SupersedeBarrier {
            id: 0,
            outstanding: 0,
            deadline: Instant::now(),
            parked: Default::default(),
        },
    );
    uplink(&mut server, ue, ran, &REQUEST).await;
    assert!(uris(&calls).is_empty());
    server.process_supersede_barriers().await;
    settle_establishments(&mut server).await;
    uplink(&mut server, ue, ran, &REQUEST).await;
    assert_eq!(uris(&calls), ["sm-contexts"]);
    server.forget_ue(ue);
}

/// A request waits for an SMF, and the UE sends it again, the same or with a DNN. When the
/// SMF has answered, the first one is dropped only if it is certain that the SMF has it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_that_changed_before_the_answer_is_not_dropped_2670() {
    let same: &[u8] = &[0x81];
    let dnn: &[u8] = &[0x81, 0x25, 4, 3, b'i', b'm', b's'];
    let replaced = ["sm-contexts", "sm-contexts/later-1/release", "sm-contexts"];
    for (second, expected) in [(same, &replaced[..1]), (dnn, &replaced[..])] {
        let mut server = capturing_ngap_server().await;
        let (ue, ran) = (26_700_010u64, 26_712);
        ue_ready_for_sessions(&mut server, ue, ran);
        {
            let down = nextgcore_sbi::test_support::down_port();
            let _env = super::SmfEnvGuard::acquire(down.port()).await;
            ask_with(&mut server, ue, ran, same).await;
            settle_establishments(&mut server).await;
            ask_with(&mut server, ue, ran, second).await;
            assert_eq!(server.pending_establishments.len(), 1);
        }
        let (_smf, port, calls) = undecided_smf(serde_json::json!({})).await;
        let _env = super::SmfEnvGuard::acquire(port).await;
        super::handler_tests::make_establishments_due(&mut server);
        settle_establishments(&mut server).await;
        assert_eq!(uris(&calls), ["sm-contexts"]);
        ask_with(&mut server, ue, ran, same).await;
        settle_establishments(&mut server).await;
        assert_eq!(uris(&calls), expected);
        server.forget_ue(ue);
    }
}

/// The wait is for one SM context. When the session has another one, it is over.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_sm_context_ends_the_wait_2670() {
    let (_smf, port, calls) = undecided_smf(serde_json::json!({})).await;
    let _env = super::SmfEnvGuard::acquire(port).await;
    let mut server = capturing_ngap_server().await;
    let (ue, ran) = (26_700_013u64, 26_715);
    ue_ready_for_sessions(&mut server, ue, ran);
    uplink(&mut server, ue, ran, &REQUEST).await;
    assert!(record_amf_session(ue, 5, "other", 1, None, None));
    server.sm_context_refs.insert((ue, 5), "other".to_string());
    let waits = server.accepts_to_come.get_mut(&(ue, 5)).unwrap();
    waits.set_since(Instant::now().checked_sub(ACCEPT_LIMIT).unwrap());
    server.end_late_accepts();
    settle_offloaded_sbi(&mut server).await;
    assert_eq!(holds(&server, ue).as_deref(), Some("other"));
    assert_eq!(uris(&calls), ["sm-contexts"]);
    assert!(server.accepts_to_come.is_empty());
    server.forget_ue(ue);
}

/// The SMF was started again and has lost the session. The repeated requests are dropped and
/// do not make the wait longer. At its end the session goes, although the SMF does not know
/// it, and the same request of the UE sets a session up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_that_the_smf_has_lost_ends_with_the_wait_2670() {
    let _q = crate::test_support::CONNECTED_DOWNLINK_LOCK.lock().await;
    let (_smf, port, calls) = undecided_smf(serde_json::json!({ "lost": true })).await;
    let _env = super::SmfEnvGuard::acquire(port).await;
    let _paging_map = crate::context::PAGING_MAP_TEST_LOCK.lock().await;
    let mut server = capturing_ngap_server().await;
    let (ue, ran, supi) = (26_700_012u64, 26_714, "imsi-001010026700012");
    ue_ready_for_sessions(&mut server, ue, ran);
    with_supi(&mut server, ue, supi);
    uplink(&mut server, ue, ran, &REQUEST).await;

    let nearly = ACCEPT_LIMIT - Duration::from_secs(5);
    let waits = server.accepts_to_come.get_mut(&(ue, 5)).unwrap();
    waits.set_since(Instant::now().checked_sub(nearly).unwrap());
    for _ in 0..2 {
        uplink(&mut server, ue, ran, &REQUEST).await;
    }
    assert_eq!(uris(&calls), ["sm-contexts"]);
    let waits = server.accepts_to_come.get_mut(&(ue, 5)).unwrap();
    assert!(waits.waited() >= nearly);
    waits.set_since(Instant::now().checked_sub(ACCEPT_LIMIT).unwrap());
    server.end_late_accepts();
    settle_offloaded_sbi(&mut server).await;
    assert_eq!(holds(&server, ue), None);

    uplink(&mut server, ue, ran, &REQUEST).await;
    assert_eq!(holds(&server, ue).as_deref(), Some("later-2"));
    take_sent_ngap(&mut server);
    let n2 = transfer_for("later-2");
    let setup = Some(("PDU_RES_SETUP_REQ", Some(&n2[..])));
    let resp = n1n2_transfer(supi, 5, setup, Some(&ACCEPT)).await;
    assert_eq!(resp.status, 200);
    server.process_connected_downlinks().await;
    let sent = sent_to(&mut server, ue);
    assert!(matches!(&sent[..], [Sent::SetupRequest { .. }]), "{sent:?}");
    server.forget_ue(ue);
}

/// An SMF that never decides: the SM context is released after the limit, not before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_without_a_decision_is_released_2670() {
    let (_smf, port, calls) = undecided_smf(serde_json::json!({})).await;
    let _env = super::SmfEnvGuard::acquire(port).await;
    let mut server = capturing_ngap_server().await;
    let (ue, ran) = (26_700_003u64, 26_703);
    ue_ready_for_sessions(&mut server, ue, ran);
    uplink(&mut server, ue, ran, &REQUEST).await;

    let since = |server: &mut NgapServer, ago: Duration| {
        let waits = server.accepts_to_come.get_mut(&(ue, 5)).unwrap();
        waits.set_since(Instant::now().checked_sub(ago).unwrap());
    };
    since(&mut server, ACCEPT_LIMIT - Duration::from_secs(5));
    server.end_late_accepts();
    assert!(holds(&server, ue).is_some());
    since(&mut server, ACCEPT_LIMIT);
    server.end_late_accepts();
    settle_offloaded_sbi(&mut server).await;
    assert_eq!(holds(&server, ue), None);
    assert!(server.accepts_to_come.is_empty());
    assert_eq!(uris(&calls), ["sm-contexts", "sm-contexts/later-1/release"]);
    server.forget_ue(ue);
}

/// The UE can ask for the release, and it can deregister: the SMF hears of both.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_ue_can_leave_a_waiting_session_2670() {
    let (_smf, port, calls) = undecided_smf(serde_json::json!({})).await;
    let _env = super::SmfEnvGuard::acquire(port).await;
    let mut server = capturing_ngap_server().await;
    let (ue, ran) = (26_700_004u64, 26_704);
    ue_ready_for_sessions(&mut server, ue, ran);
    uplink(&mut server, ue, ran, &REQUEST).await;

    uplink(&mut server, ue, ran, &[0x2E, 5, 2, 0xD1]).await;
    settle_offloaded_sbi(&mut server).await;
    assert_eq!(uris(&calls)[1..], ["sm-contexts/later-1/modify"]);

    let count = server.ue_auth_state.get(ue).unwrap().amf_ue.ul_count as u8 + 1;
    let dereg = ue_protect(&switch_off_deregistration_request(), count);
    server
        .handle_uplink_nas_transport(ASSOC, &uplink_nas_transport(ue, ran, &dereg))
        .await
        .unwrap();
    settle_offloaded_sbi(&mut server).await;
    assert_eq!(uris(&calls)[2..], ["sm-contexts/later-1/release"]);
    server.end_late_accepts();
    assert!(server.accepts_to_come.is_empty());
    server.forget_ue(ue);
}

/// For the UE the session is not active yet. Its PDU session status is no reason to release
/// it, on the same connection and on a new one; an established session goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_status_of_the_ue_does_not_release_a_waiting_session_2670() {
    let (_smf, port, calls) = undecided_smf(serde_json::json!({})).await;
    let _env = super::SmfEnvGuard::acquire(port).await;
    let mut server = capturing_ngap_server().await;
    let (old, ue, ran) = (26_700_005u64, 26_700_006u64, 26_705);
    ue_ready_for_sessions(&mut server, old, ran);
    uplink(&mut server, old, ran, &REQUEST).await;
    super::handler_tests::hold_session(&mut server, old, 6, "gone", port);

    let none_active = ServiceRequestSessionIes {
        uplink_data_status: None,
        pdu_session_status: Some(0),
    };
    let state = server.ue_auth_state.remove(old).unwrap();
    server.ue_auth_state.insert(ue, state);
    server.rekey_ue_sessions(old, ue);
    let plan = server.reconcile_update_sessions(
        ue,
        none_active,
        None,
        &[],
        SessionReconcile::RegistrationUpdate,
    );
    assert_eq!(plan.remaining, 1 << 5);
    settle_offloaded_sbi(&mut server).await;
    assert_eq!(uris(&calls), ["sm-contexts", "sm-contexts/gone/release"]);
    assert_eq!(holds(&server, ue).as_deref(), Some("later-1"));

    // A UE that is registered for emergency services keeps its emergency session alone.
    server.emergency.handle_emergency_registration(ue, true);
    assert_eq!(
        server
            .with_waiting_sessions(ue, none_active)
            .pdu_session_status,
        Some(0)
    );
    server.forget_ue(ue);
}

/// The UE is handed over to another gNB meanwhile, which has nothing of the session: the
/// SMF is not asked for it, and the accept goes to the new gNB.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_waiting_session_outlives_a_handover_2670() {
    let _q = crate::test_support::CONNECTED_DOWNLINK_LOCK.lock().await;
    let (_smf, port, calls) = undecided_smf(serde_json::json!({})).await;
    let _env = super::SmfEnvGuard::acquire(port).await;
    let _paging_map = crate::context::PAGING_MAP_TEST_LOCK.lock().await;
    let mut server = capturing_ngap_server().await;
    let (ue, ran, supi) = (26_700_007u64, 26_707, "imsi-001010026700007");
    let (_other_smf, other_port, _steps) = handover_smf().await;
    let (target, gnb, target_ran) = (26_708u64, 0x2_6708, 26_709);
    seed_gnb_session_with_id(&server, ASSOC, 0x2_6707).await;
    seed_gnb_session_with_id(&server, target, gnb).await;
    ue_ready_for_sessions(&mut server, ue, ran);
    with_supi(&mut server, ue, supi);
    server.ue_auth_state.with_mut(ue, |s| {
        s.amf_ue.allowed_nssai = vec![SNssai { sst: 1, sd: None }];
    });
    uplink(&mut server, ue, ran, &REQUEST).await;
    // The session that the UE has moves; PSI 5 is not in the source's list.
    super::handler_tests::hold_session(&mut server, ue, 1, "ho-1", other_port);

    server
        .handle_handover_required(ASSOC, &handover_required_pdu(ue, ran, gnb, &[1]))
        .await
        .unwrap();
    drive_sbi(&mut server).await;
    let ack = crate::gnb_pdus::handover_request_acknowledge(
        &crate::ngap_types::HandoverRequestAcknowledge {
            amf_ue_ngap_id: ue,
            ran_ue_ngap_id: target_ran,
            admitted_list: vec![crate::ngap_types::PduSessionResourceAdmittedItemHoAck {
                pdu_session_id: 1,
                transfer: vec![0xA1],
            }],
            failed_list: None,
            target_to_source_container: vec![0xC0, 0xFE],
        },
    );
    server
        .handle_handover_request_acknowledge(target, &ack)
        .await
        .unwrap();
    drive_sbi(&mut server).await;
    server
        .handle_handover_notify(target, &handover_notify_pdu(ue, target_ran))
        .await
        .unwrap();
    drive_sbi(&mut server).await;
    take_sent_ngap(&mut server);
    assert_eq!(
        server.ue_auth_state.get(ue).unwrap().association_id,
        target,
        "handed over"
    );
    assert_eq!(uris(&calls), ["sm-contexts"]);
    assert_eq!(holds(&server, ue).as_deref(), Some("later-1"));

    let n2 = transfer_for("later-1");
    let setup = Some(("PDU_RES_SETUP_REQ", Some(&n2[..])));
    let resp = n1n2_transfer(supi, 5, setup, Some(&ACCEPT)).await;
    assert_eq!(resp.status, 200);
    server.process_connected_downlinks().await;
    let sent = take_sent_ngap(&mut server);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0, target);
    assert!(matches!(
        super::handler_tests::decode_sent(&sent[0].1),
        Sent::SetupRequest { ran_ue_ngap_id, .. } if ran_ue_ngap_id == target_ran
    ));
    server.forget_ue(ue);
}

/// One of N1 and N2 without the other is an answer that cannot be used, as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn half_an_answer_is_refused_2670() {
    for half in ["n1SmMsg", "n2SmInfo"] {
        let (_smf, port, _calls) = undecided_smf(serde_json::json!({ half: "LgUBwg==" })).await;
        let _env = super::SmfEnvGuard::acquire(port).await;
        let mut server = capturing_ngap_server().await;
        let (ue, ran) = (26_700_008u64, 26_710);
        ue_ready_for_sessions(&mut server, ue, ran);
        uplink(&mut server, ue, ran, &REQUEST).await;
        assert_eq!(holds(&server, ue), None, "{half}");
        assert!(server.accepts_to_come.is_empty());
        server.forget_ue(ue);
    }
}
