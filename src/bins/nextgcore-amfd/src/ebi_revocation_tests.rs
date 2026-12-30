use super::*;
use crate::namf_server::test_namf_request_handler;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::SbiServer;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

fn arp(priority_level: u8, cap: bool, vuln: bool) -> EbiArp {
    EbiArp {
        priority_level,
        preempt_cap: if cap { "MAY_PREEMPT" } else { "NOT_PREEMPT" }.into(),
        preempt_vuln: if vuln {
            "PREEMPTABLE"
        } else {
            "NOT_PREEMPTABLE"
        }
        .into(),
    }
}

fn held(ebi: u8, pdu_session_id: u8, arp: EbiArp) -> AssignedEbi {
    AssignedEbi {
        revocation: None,
        ebi,
        pdu_session_id,
        arp,
    }
}

/// Eleven EBIs, of the PDU sessions 1 to 5, with these exceptions; the others cannot be taken.
fn all_but(exceptions: &[(u8, EbiArp)]) -> Vec<AssignedEbi> {
    let arp_of = |ebi| {
        let one = exceptions.iter().find(|(e, _)| *e == ebi);
        one.map_or_else(|| arp(15, false, false), |(_, arp)| arp.clone())
    };
    let ebis = EBI_ASSIGNABLE.clone();
    // 5 and 6 are of session 1, 7 and 8 of session 2, and so on; 15 is of session 5 too.
    ebis.map(|ebi| held(ebi, ((ebi - 5) / 2 + 1).min(5), arp_of(ebi)))
        .collect()
}

fn wants(psi: u8, wanted: Vec<EbiArp>) -> EbiRequest {
    EbiRequest {
        pdu_session_id: psi,
        wanted,
        ..Default::default()
    }
}

fn revoked(current: &[AssignedEbi], asked: &EbiRequest) -> Vec<(u8, Vec<u8>)> {
    let plan = plan(current, asked, |e| e.pdu_session_id != 4);
    plan.map_or_else(Vec::new, |p| p.revoked.into_iter().collect())
}

/// TS 23.502 §4.11.1.4.1 step 3: the highest value of the priority level first, and of equal ones
/// that which came last. TS 23.501 §5.7.2.2: a flow that may pre-empt, from one that may be.
#[test]
fn the_least_important_flow_loses_its_ebi_3807() {
    let current = all_but(&[
        (7, arp(12, false, true)),
        (8, arp(12, false, true)),
        (9, arp(9, false, true)),
        (11, arp(14, false, true)),
    ]);
    let asked = |arps: Vec<EbiArp>| wants(6, arps);
    // Not 11: session 4 cannot be asked.
    let one = asked(vec![arp(8, true, false)]);
    assert_eq!(revoked(&current, &one), [(2, vec![8])]);
    let three = asked(vec![arp(8, true, false); 3]);
    assert_eq!(revoked(&current, &three), [(2, vec![8, 7]), (3, vec![9])]);
    // Not from an equal one, nor from a more important one.
    let ninth = asked(vec![arp(9, true, false); 3]);
    assert_eq!(revoked(&current, &ninth), [(2, vec![8, 7])]);
    let twelfth = asked(vec![arp(12, true, false)]);
    assert_eq!(revoked(&current, &twelfth), []);
    let may_not = asked(vec![arp(1, false, false)]);
    assert_eq!(revoked(&current, &may_not), []);
}

/// Nothing is revoked while enough are free, also when the request itself frees them, or for a
/// request that is refused.
#[test]
fn a_free_ebi_comes_first_3807() {
    let mut current = all_but(&[(8, arp(12, false, true)), (10, arp(12, false, true))]);
    let asked = wants(1, vec![arp(8, true, false)]);
    assert_eq!(revoked(&current, &asked), [(3, vec![10])]);

    let frees = |released| EbiRequest {
        released,
        ..wants(1, vec![arp(8, true, false)])
    };
    assert_eq!(revoked(&current, &frees(vec![6])), []);
    // That is another session's.
    assert_eq!(revoked(&current, &frees(vec![7])), [(3, vec![10])]);

    let modifies_another = EbiRequest {
        to_modify: vec![(7, arp(1, true, false))],
        ..wants(1, vec![arp(8, true, false)])
    };
    assert_eq!(revoked(&current, &modifies_another), []);

    current.pop();
    assert_eq!(revoked(&current, &asked), []);
    let two = wants(1, vec![arp(8, true, false); 2]);
    assert_eq!(revoked(&current, &two), [(3, vec![10])]);
}

/// TS 23.502 §4.11.1.4.3: the EBIs of "another PDU Session".
#[test]
fn the_asking_session_loses_no_ebi_3807() {
    let current = all_but(&[(8, arp(10, false, true)), (15, arp(15, false, true))]);
    let asked = wants(5, vec![arp(3, true, false); 2]);
    assert_eq!(revoked(&current, &asked), [(2, vec![8])]);
}

/// The EBI goes to the flow that it was revoked for, not to one that may not pre-empt.
#[test]
fn the_flow_that_may_preempt_gets_the_ebi_3807() {
    let current = all_but(&[(8, arp(12, false, true))]);
    let (may, may_not) = (arp(5, true, false), arp(2, false, false));
    let asked = wants(6, vec![may_not.clone(), may.clone()]);
    let plan = plan(&current, &asked, |_| true).expect("a plan");
    assert_eq!(plan.order, [may, may_not]);
}

/// An SMF that keeps what it was asked, and answers with `answer` after `delay`.
async fn smf(answer: fn() -> SbiResponse, delay: Duration) -> (SbiServer, u16, Asked) {
    let asked = Asked::default();
    let sink = Arc::clone(&asked);
    let (server, addr) =
        nextgcore_sbi::test_support::sbi_server_on_free_port(move |req: SbiRequest| {
            let body = req.http.content.as_deref().unwrap_or("null");
            let body = serde_json::from_str(body).expect("json");
            sink.lock().unwrap().push((req.header.uri, body));
            async move {
                tokio::time::sleep(delay).await;
                answer()
            }
        })
        .await;
    (server, addr.port(), asked)
}

type Asked = Arc<Mutex<Vec<(String, Value)>>>;

const SUPI: &str = "imsi-001010000003807";

/// A UE with all EBIs in use. Session 2 has 7 and 8, and 8 can be taken. Its SMF is at `port`.
fn ue_without_a_free_ebi(port: u16) -> u64 {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    crate::context::amf_context_init(64, 1024, 4096);
    let ctx = amf_self();
    let ctx = ctx.read().unwrap();
    let ran_ue = ctx.ran_ue_add(900_100, 3807).expect("RAN UE");
    let mut ue = ctx.amf_ue_add(ran_ue.id).expect("UE");
    ue.supi = Some(SUPI.into());
    ue.assigned_ebis = all_but(&[(8, arp(12, false, true))]);
    ctx.amf_ue_update(&ue);
    ctx.amf_ue_publish(&ue, 3807, 1);
    let mut sess = ctx.sess_add(ue.id, 2).expect("session");
    sess.sm_context_ref = Some("ref-3807".into());
    sess.sm_context_resource_uri = Some(format!(
        "http://127.0.0.1:{port}/nsmf-pdusession/v1/sm-contexts/ref-3807"
    ));
    sess.smf_instance_id = Some(SMF_ID.into());
    ctx.sess_update(&sess);
    ue.id
}

const SMF_ID: &str = "38073807-0000-4000-8000-000000003807";

fn change_session(ue_id: u64, change: impl Fn(&mut AmfSess)) {
    let ctx = amf_self();
    let ctx = ctx.read().unwrap();
    let mut sess = ctx.sess_find_by_psi(ue_id, 2).expect("session");
    change(&mut sess);
    ctx.sess_update(&sess);
}

/// The PDU session that has the EBI.
fn owner(ue_id: u64, ebi: u8) -> Option<u8> {
    let ctx = amf_self();
    let ctx = ctx.read().unwrap();
    let find = |ue: &mut crate::context::AmfUe| {
        let mut of_it = ue.assigned_ebis.iter().filter(|e| e.ebi == ebi);
        let owner = of_it.next().map(|e| e.pdu_session_id);
        assert!(of_it.next().is_none(), "EBI {ebi} twice");
        owner
    };
    ctx.amf_ue_with_mut(ue_id, find).expect("UE")
}

/// Session 6 asks for the EBI of an important flow that may pre-empt.
async fn session_6_asks() -> (u16, Value) {
    asks(6, 1).await
}

/// Session `psi` asks for the EBIs of `flows` such flows.
async fn asks(psi: u8, flows: usize) -> (u16, Value) {
    let arps = vec![arp_json(&arp(2, true, false)); flows];
    assign_ebi(json!({ "pduSessionId": psi, "arpList": arps })).await
}

async fn assign_ebi(body: Value) -> (u16, Value) {
    let uri = format!("/namf-comm/v1/ue-contexts/{SUPI}/assign-ebi");
    let request = SbiRequest::post(uri).with_body(body.to_string(), "application/json");
    let answer = test_namf_request_handler(request).await;
    let body = answer.http.content.as_deref().expect("a body");
    (answer.status, serde_json::from_str(body).expect("json"))
}

fn forget(ue_id: u64) {
    let ctx = amf_self();
    let ctx = ctx.read().unwrap();
    ctx.amf_ue_remove(ue_id);
    ctx.amf_ue_unpublish(ue_id);
}

/// #3807: the SMF of the less important flow is asked, and then the EBI is assigned anew.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revoked_ebi_goes_to_the_session_that_asks_3807() {
    let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_smf, port, asked) = smf(SbiResponse::no_content, Duration::ZERO).await;
    let ue = ue_without_a_free_ebi(port);

    let (status, answer) = session_6_asks().await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer["assignedEbiList"][0]["epsBearerId"], 8);
    assert!(answer.get("releasedEbiList").is_none(), "{answer}");
    let path = "/nsmf-pdusession/v1/sm-contexts/ref-3807/modify".to_string();
    let wanted = [(path, json!({ "revokeEbiList": [8] }))];
    assert_eq!(*asked.lock().unwrap(), wanted);
    assert_eq!((owner(ue, 7), owner(ue, 8)), (Some(2), Some(6)));

    // The former SMF names it once more: it is not its any more.
    let (status, _) = assign_ebi(json!({ "pduSessionId": 2, "releasedEbiList": [7, 8] })).await;
    assert_eq!(status, 200);
    assert_eq!((owner(ue, 7), owner(ue, 8)), (None, Some(6)));
    let late = json!({ "epsBearerId": 8, "arp": arp_json(&arp(1, true, false)) });
    let (status, _) = assign_ebi(json!({ "pduSessionId": 2, "modifiedEbiList": [late] })).await;
    assert_eq!((status, owner(ue, 8)), (409, Some(6)));
    forget(ue);
}

fn arp_json(arp: &EbiArp) -> Value {
    json!({
        "priorityLevel": arp.priority_level,
        "preemptCap": arp.preempt_cap,
        "preemptVuln": arp.preempt_vuln,
    })
}

/// On, unless it is turned off.
#[test]
fn the_setting_3807() {
    for on in [None, Some(""), Some("1"), Some("true"), Some("yes")] {
        assert!(is_on(on), "{on:?}");
    }
    for off in ["0", "false", "FALSE", "no", " off "] {
        assert!(!is_on(Some(off)), "{off}");
    }
}

/// Off, nothing is asked and nothing is taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_is_revoked_when_off_3807() {
    let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
    let _off = OffForTest::new();
    let (_smf, port, asked) = smf(SbiResponse::no_content, Duration::ZERO).await;
    let ue = ue_without_a_free_ebi(port);
    assert_eq!(session_6_asks().await.0, 403);
    assert!(asked.lock().unwrap().is_empty());
    assert_eq!(owner(ue, 8), Some(2));
    forget(ue);
}

fn context_not_found() -> SbiResponse {
    let body = json!({ "error": { "status": 404, "cause": "CONTEXT_NOT_FOUND" } });
    SbiResponse::with_status(404)
        .with_header("3gpp-Sbi-Producer-Id", format!("nfinst={SMF_ID}"))
        .with_json_body(&body)
        .expect("a body")
}

/// Without a yes the EBI stays where it is; a session that its SMF does not know needs none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_answer_of_the_smf_decides_3807() {
    let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
    let cases: [(fn() -> SbiResponse, _, _); 5] = [
        (|| SbiResponse::with_status(403), 403, Some(2)),
        (|| SbiResponse::with_status(500), 403, Some(2)),
        // An smfd that does not know the list.
        (|| ok(json!({ "upCnxState": "ACTIVATED" })), 403, Some(2)),
        (|| ok(json!({})), 200, Some(6)),
        (context_not_found, 200, Some(6)),
    ];
    for (answer, status, has_it) in cases {
        let (_smf, port, asked) = smf(answer, Duration::ZERO).await;
        let ue = ue_without_a_free_ebi(port);
        assert_eq!(session_6_asks().await.0, status);
        assert_eq!(asked.lock().unwrap().len(), 1);
        assert_eq!(owner(ue, 8), has_it);
        forget(ue);
    }
}

fn ok(body: Value) -> SbiResponse {
    SbiResponse::ok().with_json_body(&body).expect("a body")
}

/// Session `psi`, and not another one, has the EBIs `ebis` for flows that can lose them.
fn can_lose(ue_id: u64, psi: u8, ebis: &[u8]) {
    let ctx = amf_self();
    let ctx = ctx.read().unwrap();
    let change = |ue: &mut crate::context::AmfUe| {
        let mut held = ue.assigned_ebis.iter_mut();
        for e in held.by_ref().filter(|e| ebis.contains(&e.ebi)) {
            (e.pdu_session_id, e.arp) = (psi, arp(12, false, true));
        }
    };
    ctx.amf_ue_with_mut(ue_id, change).expect("UE");
}

fn revoked_of(asked: &Asked) -> Vec<Value> {
    let asked = asked.lock().unwrap();
    asked
        .iter()
        .map(|(_, b)| b["revokeEbiList"].clone())
        .collect()
}

/// The session gives the EBI back and gets it again before the SMF answers. The late yes is about
/// the first assignment and takes nothing from the second one, which can be asked for anew.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_yes_is_about_its_own_assignment_3807() {
    let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_smf, port, asked) = smf(SbiResponse::no_content, WAIT + Duration::from_millis(500)).await;
    let ue = ue_without_a_free_ebi(port);
    let second = async {
        while asked.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let low = arp_json(&arp(12, false, true));
        let body = json!({ "pduSessionId": 2, "releasedEbiList": [8], "arpList": [low] });
        let (status, answer) = assign_ebi(body).await;
        assert_eq!(
            (status, &answer["assignedEbiList"][0]["epsBearerId"]),
            (200, &json!(8))
        );
    };
    assert_eq!(tokio::join!(session_6_asks(), second).0 .0, 403);
    tokio::time::sleep(Duration::from_millis(1000)).await;
    assert_eq!(owner(ue, 8), Some(2));
    assert_eq!(asks(6, 1).await.0, 403);
    assert_eq!(revoked_of(&asked), [json!([8]), json!([8])]);
    forget(ue);
}

/// Two sessions ask while the SMF has not answered yet. No EBI is asked for twice: the second
/// request takes another one, or gets none. After the answer it can be asked for again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_requests_do_not_take_the_same_ebi_3807() {
    let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
    let slow = Duration::from_millis(300);
    let (_smf, port, asked) = smf(SbiResponse::no_content, slow).await;
    let ue = ue_without_a_free_ebi(port);
    can_lose(ue, 2, &[7, 8]);
    let (sixth, seventh) = tokio::join!(asks(6, 1), asks(7, 1));
    assert_eq!((sixth.0, seventh.0), (200, 200));
    let mut lists = revoked_of(&asked);
    lists.sort_by_key(|l| l[0].as_u64());
    assert_eq!(lists, [json!([7]), json!([8])]);
    let mut owners = [owner(ue, 7), owner(ue, 8)];
    owners.sort();
    assert_eq!(owners, [Some(6), Some(7)]);
    forget(ue);

    let (_smf, port, asked) = smf(|| SbiResponse::with_status(503), slow).await;
    let ue = ue_without_a_free_ebi(port);
    let (sixth, seventh) = tokio::join!(asks(6, 1), asks(7, 1));
    assert_eq!((sixth.0, seventh.0), (403, 403));
    assert_eq!(revoked_of(&asked), [json!([8])]);
    assert_eq!(asks(7, 1).await.0, 403);
    assert_eq!(revoked_of(&asked), [json!([8]), json!([8])]);
    forget(ue);
}

/// The UE has sessions at two SMFs. Each is asked for its own, and what one refuses does not hold
/// up the other.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sessions_at_two_smfs_3807() {
    let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_a, a_port, a) = smf(|| SbiResponse::with_status(403), Duration::ZERO).await;
    let (_b, b_port, b) = smf(SbiResponse::no_content, Duration::ZERO).await;
    let ue = ue_without_a_free_ebi(a_port);
    can_lose(ue, 3, &[10]);
    {
        let ctx = amf_self();
        let ctx = ctx.read().unwrap();
        let mut sess = ctx.sess_add(ue, 3).expect("session");
        sess.sm_context_ref = Some("ref-b".into());
        sess.sm_context_resource_uri = Some(format!(
            "http://127.0.0.1:{b_port}/nsmf-pdusession/v1/sm-contexts/ref-b"
        ));
        sess.smf_instance_id = Some("38073807-0000-4000-8000-00000000380b".into());
        ctx.sess_update(&sess);
    }
    let (status, answer) = asks(6, 2).await;
    assert_eq!(status, 200, "{answer}");
    let assigned = answer["assignedEbiList"].as_array().unwrap();
    assert_eq!(assigned.len(), 1);
    assert_eq!(assigned[0]["epsBearerId"], 10);
    assert_eq!(answer["failedArpList"].as_array().unwrap().len(), 1);
    assert_eq!(revoked_of(&a), [json!([8])]);
    assert_eq!(revoked_of(&b), [json!([10])]);
    assert_eq!((owner(ue, 8), owner(ue, 10)), (Some(2), Some(6)));
    forget(ue);
}

/// An answer with the command for the UE and the transfer for the NG-RAN.
fn with_messages() -> SbiResponse {
    let body = json!({
        "n1SmMsg": { "contentId": "a" },
        "n2SmInfo": { "contentId": "b" },
        "n2SmInfoType": "PDU_RES_MOD_REQ",
    });
    ok(body)
        .with_part(SbiPart::with_content(
            "a",
            content_type::APPLICATION_5GNAS,
            Bytes::from_static(&[0x2e, 2, 0, 0xcb]),
        ))
        .with_part(SbiPart::with_content(
            "b",
            content_type::APPLICATION_NGAP,
            Bytes::from_static(&[0x38, 0x07]),
        ))
}

/// An SMF may put the messages for the UE and the NG-RAN into its answer. They are on their way
/// when the other session gets the EBI.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn messages_in_the_answer_go_to_the_ue_3807() {
    let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
    let _queue = crate::test_support::CONNECTED_DOWNLINK_LOCK.lock().await;
    let queued = || {
        let ctx = amf_self();
        let ctx = ctx.read().unwrap();
        ctx.connected_downlink_drain()
    };
    queued();
    for answer in [with_messages, SbiResponse::no_content] {
        let (_smf, port, _) = smf(answer, Duration::ZERO).await;
        let ue = ue_without_a_free_ebi(port);
        assert_eq!(session_6_asks().await.0, 200);
        let sent = queued();
        if answer().status == 204 {
            assert!(sent.is_empty());
        } else {
            assert_eq!(sent.len(), 1);
            assert_eq!((sent[0].amf_ue_ngap_id, sent[0].pdu_session_id), (ue, 2));
            assert_eq!(sent[0].n1.as_deref(), Some(&[0x2e, 2, 0, 0xcb][..]));
            let n2 = crate::context::ConnectedN2::Modify(vec![0x38, 0x07]);
            assert_eq!(sent[0].n2, n2);
        }
        forget(ue);
    }
}

/// The request does not wait longer than [`WAIT`]. The answer that comes then frees the EBI.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_answer_still_frees_the_ebi_3807() {
    let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_smf, port, _) = smf(SbiResponse::no_content, WAIT + Duration::from_millis(500)).await;
    let ue = ue_without_a_free_ebi(port);
    assert_eq!(session_6_asks().await.0, 403);
    assert_eq!(owner(ue, 8), Some(2), "no answer yet");
    for _ in 0..1000 {
        if owner(ue, 8).is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(owner(ue, 8), None);
    assert_eq!(session_6_asks().await.0, 200);
    forget(ue);
}

/// A session for emergency services, one that moves to the EPS and one without a known SMF keep
/// their EBIs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn some_sessions_are_not_asked_3807() {
    let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_smf, port, asked) = smf(SbiResponse::no_content, Duration::ZERO).await;
    let changes: [fn(&mut AmfSess); 4] = [
        |s| s.dnn = Some(crate::emergency::EMERGENCY_DNN.into()),
        |s| s.eps_move = EpsMove::Offered,
        |s| s.eps_move = EpsMove::Moved,
        |s| s.sm_context_resource_uri = None,
    ];
    for change in changes {
        let ue = ue_without_a_free_ebi(port);
        change_session(ue, change);
        assert_eq!(session_6_asks().await.0, 403);
        assert_eq!(owner(ue, 8), Some(2));
        forget(ue);
    }
    assert!(asked.lock().unwrap().is_empty());
}
