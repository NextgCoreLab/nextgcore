//! The AMF takes EPS bearer identities back (#3807).

use super::eps_flows::{
    binding, described, e_rabs, ebis, established, mapped, moved, release, rule, video, voice,
    with, without_bearer, Net,
};
use super::eps_transfer::{container, PGW_C};
use super::ipv6_dedicated_bearers::{rule as media, SgwPort, FROM_ANY};
use super::ipv6_pdn_connections::teid_of;
use super::moves_back_to_5gs::{
    acknowledge, body_of, connection, ends, ids, prepare, CREATE_PDR, GNB, REMOVE_PDR,
};
use super::moves_to_eps::{ends_settled, session_of, with_dedicated_bearer};
use super::session_release::until;
use super::*;
use crate::eps_transfer::Asked;
use crate::n2_transfer::test_view;
use policy::pdu_session_type::IPV4;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::atomic::Ordering;
use std::time::Duration;

const COMPLETE: u8 = gsm_build::message_type::PDU_SESSION_MODIFICATION_COMPLETE;
const DELETE: u8 = 2;
const REMOVE_QER: u16 = 18;

async fn updated(reference: &str, body: Value) -> (u16, Value) {
    let update = ho_update(reference, body, None);
    let resp = handle_sm_context_update(reference, &update).await;
    let body = resp.http.content.as_deref().unwrap_or("null");
    (resp.status, serde_json::from_str(body).unwrap())
}

async fn revoke(reference: &str, ebis: Value) -> (u16, Value) {
    updated(reference, json!({ "revokeEbiList": ebis })).await
}

/// The UPF has downlink rules for the flows of the bearers `ebis`.
fn with_downlink_rules(reference: &str, ebis: &[u8]) {
    let id = session_of(reference).id;
    let ctx = smf_self();
    let ctx = ctx.read().unwrap();
    ctx.sess_modify(id, |s| s.dedicated_dl_ebis = ebis.to_vec());
}

/// The PGW-C has a rule for a new bearer of the session `id`, and the SGW-C does `answer`.
async fn activates_a_bearer(net: &Net, id: u64, answer: impl std::future::Future<Output = ()>) {
    let _port = SgwPort::of(&net.sgw);
    net.sgw.pgw.set_local_pcc_rules(vec![media(&[FROM_ANY])]);
    let activated = crate::eps_bearer::activate_local_rules(&net.sgw.pgw, id, "internet");
    tokio::join!(activated, answer);
}

fn operations(n1: &[u8]) -> BTreeMap<u8, u8> {
    let contexts = mapped(n1).into_iter();
    contexts.map(|(ebi, (op, _))| (ebi, op)).collect()
}

fn qfi_with(reference: &str, five_qi: u8) -> u8 {
    let flows = binding(reference).qos_flows;
    let mut flows = flows.iter().filter(|f| f.binding.five_qi == five_qi);
    flows.next().unwrap().qfi
}

/// No transfer to the UE and no request to the AMF.
async fn is_quiet(net: &Net) {
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(net.amf.asked().is_empty());
    assert!(net.amf.no_transfer());
}

/// The bearer of one flow goes: the UE and the NG-RAN hear it, the flow stays, and the MME does
/// not get it. The AMF may repeat itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flow_loses_its_identity_3807() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let net = Net::new(with(&[voice(20), video(30)])).await;
    let (reference, ..) = established("imsi-001010000038071", &net.amf).await;
    let (voice, video) = (qfi_with(&reference, 1), qfi_with(&reference, 7));
    let of = |qfi: u8| {
        let flows = binding(&reference).qos_flows;
        flows.iter().find(|f| f.qfi == qfi).unwrap().ebi
    };
    let (kept, taken) = (of(voice).unwrap(), of(video).unwrap());
    net.amf.asked();
    let counted = without_bearer("revoked");

    // With one that this session does not have.
    assert_eq!(revoke(&reference, json!([taken, 15])).await.0, 204);
    // The AMF has the messages for the UE before it gives the identity to another session.
    assert!(!net.amf.no_transfer());
    assert_eq!((of(voice), of(video)), (Some(kept), None));
    assert_eq!(without_bearer("revoked"), counted + 1);
    let (n1, n2) = net.amf.transfer().await;
    assert_eq!(operations(&n1), BTreeMap::from([(taken, DELETE)]));
    assert_eq!(described(&n1), BTreeMap::from([(video, None)]));
    let e_rabs = e_rabs(&n2);
    assert_eq!(e_rabs[&video], None);
    assert_eq!(e_rabs[&binding(&reference).qfi], Some(5));
    assert!(!e_rabs.contains_key(&voice));
    // The AMF has it already.
    is_quiet(&net).await;
    let mut moves: Vec<u8> = moved(&reference, &Asked::default()).into_keys().collect();
    moves.sort_unstable();
    assert_eq!(moves, [5, kept]);
    // It is not on its way to EPS after all.
    mark_up_cnx_state(&reference, context::UpCnxState::Activated);

    // Again, before the UE has confirmed the first.
    assert_eq!(revoke(&reference, json!([taken])).await.0, 204);
    is_quiet(&net).await;
    assert_eq!(without_bearer("revoked"), counted + 1);
    assert!(binding(&reference).qos_unsynced.ue_ebis.contains(&taken));
    let answer = super::n1(5, n1[2], COMPLETE, &[]);
    let status = handle_n1_sm_message(&reference, &answer).await.status;
    assert_eq!(status, 204);
    let unsynced = binding(&reference).qos_unsynced;
    assert!(unsynced.ue_ebis.is_empty() && unsynced.ue_flows.is_empty());

    // The next change of the rules asks the AMF for one again.
    let third = rule("third", 40, 5004, (6, 6), json!({}));
    net.notify(&reference, third).await;
    let asked = net.amf.asked();
    assert_eq!(asked[0]["arpList"].as_array().unwrap().len(), 2);
    release(&reference).await;
    net.end().await;
}

/// The answer waits until the AMF has taken the messages for the UE. Meanwhile the session can
/// change.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_ue_is_told_before_the_answer_3807() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let net = Net::new(with(&[voice(20)])).await;
    let (reference, ..) = established("imsi-001010000038075", &net.amf).await;
    net.amf.transfer_takes.store(1500, Ordering::SeqCst);
    let mut revoked = Box::pin(revoke(&reference, json!([6])));
    let taken = async {
        until("a transfer", || !net.amf.no_transfer()).await;
        let lock = SmContextLock::acquire(policy_apply_locks(), &reference);
        let lock = tokio::time::timeout(Duration::from_secs(1), lock).await;
        lock.expect("a change does not wait for the transfer");
    };
    tokio::select! {
        biased;
        answer = &mut revoked => panic!("answered before the AMF: {answer:?}"),
        () = taken => {}
    }
    assert_eq!(revoked.await.0, 204);
    release(&reference).await;
    net.end().await;
}

/// Without that of the default flow the session does not move, so the others go back to the AMF
/// (TS 23.502 §4.11.1.4.1 step 4).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_default_flow_loses_its_identity_3807() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let net = Net::new(with(&[voice(20), video(30)])).await;
    let (reference, ..) = established("imsi-001010000038072", &net.amf).await;
    net.amf.asked();
    // One of the others is in the list too: the AMF has that one already.
    assert_eq!(revoke(&reference, json!([5, 7])).await.0, 204);
    assert!(binding(&reference).eps_bearer_ids().is_empty());
    assert_eq!(ebis(&reference), [None, None]);
    let (n1, n2) = net.amf.transfer().await;
    let gone = BTreeMap::from([(5, DELETE), (6, DELETE), (7, DELETE)]);
    assert_eq!(operations(&n1), gone);
    let described = described(&n1);
    assert_eq!(described.len(), 3, "the default flow too");
    assert!(described.values().all(Option::is_none));
    let e_rabs = e_rabs(&n2);
    assert_eq!(e_rabs.len(), 3);
    assert!(e_rabs.values().all(Option::is_none));
    let released = json!({ "pduSessionId": 5, "releasedEbiList": [6] });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(net.amf.asked(), [released]);

    // Nothing to move, and no E-RAB ID in a later setup of the user plane.
    let answer = retrieve_sm_context(&reference, &Asked::default(), PGW_C);
    assert!(container(&answer).is_empty());
    let flows = session_setup_flows(&reference, &binding(&reference));
    assert_eq!(flows.len(), 3);
    assert!(flows.iter().all(|f| f.e_rab_id.is_none()));
    let answer = super::n1(5, n1[2], COMPLETE, &[]);
    handle_n1_sm_message(&reference, &answer).await;
    let unsynced = binding(&reference).qos_unsynced;
    assert!(unsynced.ue_ebis.is_empty() && !unsynced.ue_default_flow);

    // The rules go on, and no identity is asked for.
    let third = rule("third", 40, 5004, (6, 6), json!({}));
    net.notify(&reference, third).await;
    assert!(net.amf.asked().is_empty());
    release(&reference).await;
    assert!(net.amf.asked().is_empty(), "nothing to give back");
    net.end().await;
}

/// A list that is none changes nothing. Nor does one for a session whose identities are the
/// MME's, or whose policy is being changed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revocation_that_cannot_be_3807() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let net = Net::new(with(&[voice(20)])).await;
    let (reference, ..) = established("imsi-001010000038073", &net.amf).await;
    net.amf.asked();
    let has_all = || assert_eq!(binding(&reference).eps_bearer_ids(), [5, 6]);
    let cause = |answer: &Value| answer["error"]["cause"].as_str().unwrap().to_string();
    for odd in [
        json!([]),
        json!({}),
        json!(6),
        json!("6"),
        json!([6, "7"]),
        json!([6, 16]),
        json!([6, -1]),
        json!([6, 262]),
        json!([6, null]),
        json!([[6]]),
    ] {
        let (status, answer) = revoke(&reference, odd.clone()).await;
        let expected = (400, "OPTIONAL_IE_INCORRECT".into());
        assert_eq!((status, cause(&answer)), expected, "{odd}");
        has_all();
    }
    // Reserved, or of another session.
    assert_eq!(revoke(&reference, json!([0, 4, 9])).await.0, 204);
    has_all();
    let (status, answer) = revoke("none", json!([6])).await;
    assert_eq!((status, cause(&answer)), (404, "CONTEXT_NOT_FOUND".into()));

    let applying = SmContextLock::acquire(policy_apply_locks(), &reference).await;
    let (status, answer) = revoke(&reference, json!([6])).await;
    assert_eq!((status, cause(&answer)), (503, "NF_CONGESTION".into()));
    has_all();
    drop(applying);

    // The AMF has just asked for the contexts, and then the SGW-C has the session.
    let (_, teid) = connection(&reference);
    for is_there in [false, true] {
        if is_there {
            net.sgw.modify(teid, (0x3807, Ipv4Addr::LOCALHOST)).await;
            assert!(session_of(&reference).in_eps());
        }
        let (status, answer) = revoke(&reference, json!([5])).await;
        assert_eq!((status, cause(&answer)), (403, "HO_TAU_IN_PROGRESS".into()));
        assert_eq!(binding(&reference).mapped_eps_bearer_id, Some(5));
    }
    is_quiet(&net).await;
    release_context(&reference, Release::ByAmf).await;
    ends_settled().await;
    net.end().await;
}

/// What else the request has is done too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revocation_comes_with_something_else_3807() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let net = Net::new(with(&[voice(20), video(30)])).await;
    let (reference, ..) = established("imsi-001010000038074", &net.amf).await;
    net.amf.asked();
    let uri = binding(&reference).sm_context_status_uri.unwrap() + "/b";
    let body = json!({
        "revokeEbiList": [7], "servingNfId": "amf-b", "smContextStatusUri": uri,
    });
    assert_eq!(updated(&reference, body).await.0, 204);
    let now = binding(&reference);
    assert!(now.sm_context_status_uri.clone().unwrap().ends_with("/b"));
    assert_eq!(now.eps_bearer_ids(), [5, 6]);
    net.amf.transfer().await;

    // The AMF has registered the UE again. One without a list first.
    let body = json!({ "amfResynchedInd": true });
    assert_eq!(updated(&reference, body).await.0, 204);
    assert_eq!(binding(&reference).eps_bearer_ids(), [5, 6]);
    let body = json!({ "revokeEbiList": [6], "amfResynchedInd": true });
    assert_eq!(updated(&reference, body).await.0, 204);
    assert_eq!(binding(&reference).eps_bearer_ids(), [5]);
    net.amf.transfer().await;

    let body = json!({ "revokeEbiList": [5], "upCnxState": "DEACTIVATED" });
    let (status, answer) = updated(&reference, body).await;
    assert_eq!(
        (status, &answer["upCnxState"]),
        (200, &json!("DEACTIVATED"))
    );
    assert!(binding(&reference).eps_bearer_ids().is_empty());
    let sess = session_of(&reference);
    assert_eq!(sess.up_cnx_state, context::UpCnxState::Deactivated);
    release(&reference).await;
    net.end().await;
}

/// A bearer that the session brought from EPS is a QoS flow with the identity as its QFI. The flow
/// keeps its rules at the UPF.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bearer_from_eps_loses_its_identity_3807() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let net = Net::new(with(&[])).await;
    let supi = "imsi-001010000038075";
    let (reference, ..) = established(supi, &net.amf).await;
    net.amf.asked();
    let qfi = binding(&reference).qfi;
    with_dedicated_bearer(&reference, 8);
    with_dedicated_bearer(&reference, 10);
    let flows = || -> Vec<_> {
        let all = session_setup_flows(&reference, &binding(&reference));
        all.iter().map(|f| (f.qfi, f.e_rab_id)).collect()
    };
    assert_eq!(flows(), [(qfi, Some(5)), (8, Some(8)), (10, Some(10))]);
    let counted = without_bearer("revoked");
    assert_eq!(revoke(&reference, json!([8])).await.0, 204);
    assert_eq!(without_bearer("revoked"), counted + 1);
    assert_eq!(flows(), [(qfi, Some(5)), (8, None), (10, Some(10))]);
    let (n1, n2) = net.amf.transfer().await;
    assert_eq!(operations(&n1), BTreeMap::from([(8, DELETE)]));
    assert_eq!(e_rabs(&n2), BTreeMap::from([(qfi, Some(5)), (8, None)]));
    // Again.
    assert_eq!(revoke(&reference, json!([8])).await.0, 204);
    is_quiet(&net).await;
    assert_eq!(without_bearer("revoked"), counted + 1);
    let bearers = eps_to_5gs::session_bearers(&session_of(&reference));
    let names: Vec<u8> = bearers.iter().map(|b| b.ebi).collect();
    assert_eq!(names, [5, 8, 10], "the UPF's rules have their IDs by it");
    let moves = moved(&reference, &Asked::default());
    assert_eq!(moves.into_keys().collect::<Vec<_>>(), [5, 10]);

    // The session does not get to EPS: the flow stays.
    with_downlink_rules(&reference, &[8, 10]);
    let (octets, teid) = connection(&reference);
    let sgw_u = |teid| (teid, Ipv4Addr::LOCALHOST);
    net.sgw.takes_over.set(Some(0x138));
    net.upf.reject_modification(1);
    assert_ne!(net.sgw.asked_to_modify(teid, sgw_u(0x3807)).await, 16);
    assert_eq!(flows(), [(qfi, Some(5)), (8, None), (10, Some(10))]);
    assert_eq!(session_of(&reference).dedicated_dl_ebis, [8, 10]);

    // Nor with a request that leaves the default bearer out.
    let other = [(10, 0x380A, Ipv4Addr::LOCALHOST)];
    net.sgw.asked_to_modify_bearers(teid, &other).await;
    assert_eq!(flows(), [(qfi, Some(5)), (8, None), (10, Some(10))]);

    // It ends when the UE goes there (TS 24.501 §6.1.4.1), with its rules.
    net.upf.clear_seen();
    let all = [5, 8, 10].map(|ebi| (ebi, 0x3800 + u32::from(ebi), Ipv4Addr::LOCALHOST));
    let (_, outcome) = net.sgw.asked_to_modify_bearers(teid, &all).await;
    assert_eq!(outcome, [(5, 16), (8, 64), (10, 16)]);
    // The rules go after the downlink has moved.
    until("the removal", || net.upf.modification_bodies().len() == 2).await;
    let bodies = net.upf.modification_bodies();
    let removed = |b: &[u8]| (ids(b, REMOVE_PDR), ids(b, REMOVE_QER));
    assert_eq!(removed(&bodies[0]), (vec![], vec![]));
    assert_eq!(removed(&bodies[1]), (vec![0x18, 0x38], vec![0x18]));
    let left = || session_of(&reference).rules_of_ended_flows;
    until("no rules are left", || left().is_empty()).await;
    assert_eq!(flows(), [(qfi, Some(5)), (10, Some(10))]);
    assert_eq!(session_of(&reference).dedicated_dl_ebis, [10]);
    let id = session_of(&reference).id;
    let of = |ebi: u8| {
        let ctx = smf_self();
        let found = ctx.read().unwrap().bearer_find_by_ebi(id, ebi);
        found.is_some()
    };
    assert_eq!((of(8), of(10)), (false, true));

    // The MME gives the identity to a new bearer, which comes back with the session.
    let new = async {
        let asked = net.sgw.is_asked().await;
        net.sgw.accepts(&asked, teid, 8, sgw_u(0x3818)).await;
    };
    activates_a_bearer(&net, id, new).await;
    assert!(of(8));
    net.upf.clear_seen();
    let resp = prepare(supi, &octets, json!({})).await;
    assert_eq!(resp.status, 201);
    let n2 = test_view::setup_request(&resp.http.parts[0].data);
    let e_rabs: Vec<_> = n2.flows.iter().map(|f| (f.0, f.2)).collect();
    assert_eq!(e_rabs, [(qfi, Some(5)), (10, Some(10)), (63, Some(8))]);
    let allocated = body_of(&resp)["allocatedEbiList"].clone();
    let allocated = allocated.as_array().unwrap().iter();
    let allocated: Vec<_> = allocated.map(|e| e["epsBearerId"].as_u64()).collect();
    assert_eq!(allocated, [Some(5), Some(10), Some(8)]);
    let taken = [(qfi, false), (10, false), (63, false)];
    assert_eq!(acknowledge(&reference, GNB, &taken).await, [5, 10, 8]);
    assert_eq!(ends(&reference, "COMPLETED").await, 200);
    let bodies = net.upf.modification_bodies();
    let all = |ie| -> Vec<u16> { bodies.iter().flat_map(|b| ids(b, ie)).collect() };
    assert_eq!(all(CREATE_PDR), [0x18, 0x38]);
    assert_eq!(all(REMOVE_PDR), [0x61, 0x81], "those of the bearer in EPS");
    assert_eq!(flows(), [(qfi, Some(5)), (10, Some(10)), (63, Some(8))]);
    assert_eq!(session_of(&reference).dedicated_dl_ebis, [10, 8]);
    ends_settled().await;
    net.amf.asked();

    // That of the default flow, and the AMF gets the other one back.
    assert_eq!(revoke(&reference, json!([5])).await.0, 204);
    assert_eq!(flows(), [(qfi, None), (10, None), (63, None)]);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(net.amf.asked()[0]["releasedEbiList"], json!([8, 10]));
    release(&reference).await;
    net.end().await;
}

/// Without N26 the MME gives the session a new identity (#3707).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_without_an_identity_moves_without_n26_3807() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let net = Net::new(with(&[voice(20)])).await;
    net.sgw.handover.set((true, false));
    // The SUPI of the UE 0x50 of `Sgw::create`.
    let (reference, ..) = established("imsi-9019700000453205", &net.amf).await;
    assert_eq!(revoke(&reference, json!([5])).await.0, 204);
    let has = || {
        let bearers = eps_to_5gs::session_bearers(&session_of(&reference));
        bearers[0].assigned_ebi()
    };
    assert_eq!(has(), None);
    let pco = [0x80, 0x00, 0x1A, 1, 5];
    let to = (0x3807, Ipv4Addr::LOCALHOST);
    let answer = net.sgw.create(0x50, IPV4, false, to, &pco).await;
    net.sgw.modify(teid_of(&answer), to).await;
    ends_settled().await;
    assert_eq!(has(), Some(5));
    assert_eq!(binding(&reference).eps_bearer_ids(), [5]);
    release(&reference).await;
    net.end().await;
}

/// Without N26 the other bearers get no identity in EPS: their flows end with the move, revoked or
/// not, and the MME can use the numbers again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn flows_from_eps_end_with_a_move_without_n26_3807() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let net = Net::new(with(&[])).await;
    net.sgw.handover.set((true, false));
    let (reference, ..) = established("imsi-9019700000453205", &net.amf).await;
    with_dedicated_bearer(&reference, 8);
    with_dedicated_bearer(&reference, 10);
    with_downlink_rules(&reference, &[10]);
    assert_eq!(revoke(&reference, json!([8])).await.0, 204);
    let listed = || -> Vec<u8> {
        let bearers = eps_to_5gs::session_bearers(&session_of(&reference));
        bearers.iter().map(|b| b.ebi).collect()
    };
    let pco = [0x80, 0x00, 0x1A, 1, 5];
    let to = (0x3807, Ipv4Addr::LOCALHOST);
    let teid = teid_of(&net.sgw.create(0x50, IPV4, false, to, &pco).await);
    net.upf.reject_modification(1);
    assert_ne!(net.sgw.asked_to_modify(teid, to).await, 16);
    assert_eq!(listed(), [5, 8, 10]);
    assert_eq!(session_of(&reference).dedicated_dl_ebis, [10]);

    // The UPF moves the downlink, and refuses to remove the rules.
    net.upf.clear_seen();
    net.upf.reject_modification(2);
    net.sgw.modify(teid, to).await;
    until("the removal", || net.upf.modification_bodies().len() == 2).await;
    let bodies = net.upf.modification_bodies();
    let removed = |b: &[u8]| (ids(b, REMOVE_PDR), ids(b, REMOVE_QER));
    let all = (vec![0x18, 0x1A, 0x3A], vec![0x18, 0x1A]);
    assert_eq!(removed(&bodies[0]), (vec![], vec![]));
    assert_eq!(removed(&bodies[1]), all);
    assert_eq!(listed(), [5]);
    assert!(session_of(&reference).dedicated_dl_ebis.is_empty());
    ends_settled().await;

    // It is not asked again, and does not keep the session in EPS.
    let left = || session_of(&reference).rules_of_ended_flows;
    until("the refusal", || left().is_empty()).await;
    let (octets, _) = connection(&reference);
    net.upf.clear_seen();
    let supi = "imsi-9019700000453205";
    assert_eq!(prepare(supi, &octets, json!({})).await.status, 201);
    assert!(net.upf.modification_bodies().is_empty());
    release(&reference).await;
    net.end().await;
}
