//! What a UE is told of its session after the establishment: the mapped EPS bearer context
//! (#3483), all QoS flows when it takes the session over (#3482), and one command when the
//! user plane is set up during a modification (#3245).

use super::qos_flows::{modified, modify_response, own, video_rule, Session};
use super::session_modification::part;
use super::session_release::create;
use super::*;
use crate::session_modification::update_binding;
use gsm_build::message_type as mt;
use n2_transfer::golden;
use serde_json::{json, Value};
use timer::SmfTimerId::T3591;

/// The optional IEs of a command or, from `at`, of an accept.
fn ies(message: &[u8], mut at: usize) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    while at < message.len() {
        let iei = message[at];
        let (head, len) = match iei {
            0x80.. => (0, 1),
            0x59 => (1, 1),
            0x70..=0x7F => {
                let len = u16::from_be_bytes([message[at + 1], message[at + 2]]);
                (3, usize::from(len))
            }
            _ => (2, usize::from(message[at + 1])),
        };
        out.push((iei, message[at + head..at + head + len].to_vec()));
        at += head + len;
    }
    out
}

fn ies_of_accept(accept: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let rules = usize::from(u16::from_be_bytes([accept[5], accept[6]]));
    ies(accept, 7 + rules + 7)
}

fn value(ies: &[(u8, Vec<u8>)], iei: u8) -> Option<Vec<u8>> {
    let mut found = ies.iter().filter(|(at, _)| *at == iei);
    found.next().map(|(_, v)| v.clone())
}

fn default_qos(five_qi: u8, rates: Value) -> Value {
    let mut qos = json!({ "5qi": five_qi, "arp": { "priorityLevel": 8 } });
    policy::merge_patch(&mut qos, &rates);
    json!({ "sessRules": { "s": { "sessRuleId": "s", "authDefQos": qos } } })
}

/// The mapped context of bearer 6 with `qci` ("Create new EPS bearer"), and its deletion.
fn created(qci: u8) -> Option<Vec<u8>> {
    Some(vec![0x60, 0, 4, 0x51, 1, 1, qci])
}
const DELETED: [u8; 4] = [0x60, 0, 1, 0x80];

/// Each change of the default 5QI tells the UE what becomes of its mapped context, and which
/// EPS bearer the flow is on.
#[tokio::test]
async fn a_command_has_the_changed_mapped_context_3483() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let s = Session::new(71).await;
    update_binding(&s.rig.reference, |b| b.mapped_eps_bearer_id = Some(6));
    let qfi = s.rig.binding().qfi;
    let gbr = json!({
        "gbrUl": "1 Mbps", "gbrDl": "1 Mbps", "maxbrUl": "1 Mbps", "maxbrDl": "1 Mbps",
    });
    // The EPS bearer identity is the last parameter.
    let described = |five_qi: u8| [qfi, 0x20, 0x42, 1, 1, five_qi, 7, 1, 0x60];
    for (five_qi, rates, context, on_bearer) in [
        (7, json!({}), created(7), true),
        (1, gbr, Some(DELETED.to_vec()), false),
        (8, json!({}), created(8), true),
        // Without a QCI.
        (69, json!({}), Some(DELETED.to_vec()), true),
        (5, json!({}), created(5), true),
    ] {
        let (_, _, command, _) = s.notify(default_qos(five_qi, rates)).await;
        assert_eq!(s.rig.binding().five_qi, five_qi);
        let ies = ies(&command, 4);
        let order: Vec<u8> = ies.iter().map(|(iei, _)| *iei).collect();
        assert_eq!(order, [0x2A, 0x75, 0x79], "5QI {five_qi}: {command:02x?}");
        assert_eq!(value(&ies, 0x75), context, "5QI {five_qi}");
        // The default flow is the first.
        let description = value(&ies, 0x79).unwrap();
        match on_bearer {
            true => assert!(description.starts_with(&described(five_qi))),
            false => assert!(!description.windows(3).any(|w| w == [7, 1, 0x60])),
        }
        s.confirmed().await;
    }

    // Nothing of it for another change, or for a session that is not mapped.
    let ambr = json!({ "sessRules": { "s": {
        "authSessAmbr": { "uplink": "3 Mbps", "downlink": "4 Mbps" },
    }}});
    let (_, _, command, _) = s.notify(ambr).await;
    assert_eq!(ies(&command, 4).len(), 1, "{command:02x?}");
    s.confirmed().await;
    update_binding(&s.rig.reference, |b| b.mapped_eps_bearer_id = None);
    let (_, _, command, _) = s.notify(default_qos(9, json!({}))).await;
    assert_eq!(value(&ies(&command, 4), 0x75), None);
    assert!(!value(&ies(&command, 4), 0x79).unwrap().contains(&0x60));
    s.end().await;
}

/// The accept has the context before the flow descriptions, as TS 24.501 Table 8.3.2.1.1, and
/// names the bearer in the default flow's, also when its QFI is its 5QI.
#[test]
fn an_accept_maps_the_default_flow_to_its_bearer_3483() {
    let accept = |five_qi, ebi| {
        policy::build_establishment_accept(
            5,
            1,
            1,
            1,
            9,
            five_qi,
            1_000_000,
            1_000_000,
            [10, 45, 0, 2],
            [0; 8],
            1,
            None,
            "internet",
            None,
            &["8.8.8.8".parse().unwrap()],
            None,
            ebi,
        )
    };
    let mapped = ies_of_accept(&accept(9, Some(6)));
    let order: Vec<u8> = mapped.iter().map(|(iei, _)| *iei).collect();
    assert_eq!(order, [0x29, 0x22, 0x75, 0x79, 0x7B, 0x25]);
    assert_eq!(value(&mapped, 0x75), created(9));
    let described = vec![9, 0x20, 0x42, 1, 1, 9, 7, 1, 0x60];
    assert_eq!(value(&mapped, 0x79), Some(described));
    let order: Vec<u8> = ies_of_accept(&accept(9, None))
        .iter()
        .map(|i| i.0)
        .collect();
    assert_eq!(order, [0x29, 0x22, 0x7B, 0x25]);
    // 5QI 69 has no QCI, so no context: an empty one is an error to the UE.
    let without_qci = ies_of_accept(&accept(69, Some(6)));
    let order: Vec<u8> = without_qci.iter().map(|i| i.0).collect();
    assert_eq!(order, [0x29, 0x22, 0x79, 0x7B, 0x25]);
}

/// The accept of a takeover, as the command, has no mapped context for a 5QI without a QCI.
#[tokio::test]
async fn a_takeover_creates_no_empty_mapped_context_3483() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    for (psi, five_qi, context) in [(8, 69, None), (9, 7, created(7))] {
        let s = Session::new(psi).await;
        update_binding(&s.rig.reference, |b| b.mapped_eps_bearer_id = Some(6));
        s.notify(default_qos(five_qi, json!({}))).await;
        s.confirmed().await;
        let supi = s.rig.binding().supi;
        let request = create(&supi, psi, 9, 1, "new", "EXISTING_PDU_SESSION");
        let answer = handle_sm_context_create(&request).await;
        assert_eq!(answer.status, 201);
        let accept = part(&answer, "n1SmMsg").expect("the accept");
        assert_eq!(value(&ies_of_accept(&accept), 0x75), context);
        s.end().await;
    }
}

fn running(s: &Session) -> Option<GsmProcedureTimer> {
    let timers = gsm_procedure_timers().lock().unwrap();
    let entry = timers.get(&s.rig.reference).cloned();
    entry.filter(|t| t.timer_id == T3591)
}

/// Let T3591 of the session expire once.
async fn expire(s: &Session) {
    s.sent.lock().unwrap().clear();
    {
        let mut timers = gsm_procedure_timers().lock().unwrap();
        timers.get_mut(&s.rig.reference).unwrap().deadline = std::time::Instant::now();
    }
    run_gsm_timer_tick().await;
}

async fn activate(s: &Session) -> Vec<u8> {
    let body = json!({ "upCnxState": "ACTIVATING" }).to_string();
    let request = SbiRequest::post("/x/modify").with_body(body, "application/json");
    let answer = handle_sm_context_update(&s.rig.reference, &request).await;
    assert_eq!(answer.status, 200);
    part(&answer, "n2SmInfo").expect("the setup request")
}

async fn set_up(s: &Session) {
    let transfer = golden::setup_response_octets((0x77, [10, 0, 0, 5]), &[1], &[]);
    assert_eq!(s.ran_sends("PDU_RES_SETUP_RSP", &transfer).await, 200);
}

/// The set-up has the new flow for the NG-RAN. A UE that got the command before, or from the
/// AMF after it, answers it, and that is all.
#[tokio::test]
async fn a_set_up_ends_the_modification_for_the_ng_ran_3245() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let s = Session::new(72).await;
    s.notify(own("A", 101, "BIDIRECTIONAL", 7, json!({}))).await;
    let command = running(&s).expect("T3591").command;
    // T3591 has run for a while, at each of the two steps.
    let nearly_over = || {
        let mut timers = gsm_procedure_timers().lock().unwrap();
        let entry = timers.get_mut(&s.rig.reference).unwrap();
        entry.attempts = 4;
        entry.deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
    };
    let started_again = |entry: &GsmProcedureTimer| {
        let left = entry.deadline - std::time::Instant::now();
        assert!(left > std::time::Duration::from_secs(10), "{left:?}");
        assert_eq!(entry.attempts, 0);
    };
    nearly_over();
    s.sent.lock().unwrap().clear();

    let transfer = activate(&s).await;
    let flows = n2_transfer::test_view::setup_request(&transfer).flows;
    assert_eq!(flows.len(), 2, "the new flow is in it");
    let waiting = running(&s).expect("T3591");
    assert!(waiting.in_setup && waiting.n2.is_some());
    started_again(&waiting);

    nearly_over();
    set_up(&s).await;
    let waiting = running(&s).expect("T3591");
    assert_eq!((&waiting.command, waiting.in_setup), (&command, false));
    assert!(waiting.n2.is_none(), "the NG-RAN has it");
    started_again(&waiting);
    assert!(s.rig.binding().qos_unsynced.ran_flows.is_empty());
    // The NG-RAN refuses the request that the AMF had kept. The flow stays.
    let refusal = [0, 0];
    assert_eq!(s.ran_sends("PDU_RES_MOD_FAIL", &refusal).await, 200);
    assert_eq!(s.qfis().len(), 1);
    assert!(s.sent.lock().unwrap().is_empty(), "nothing is sent again");

    let complete = mt::PDU_SESSION_MODIFICATION_COMPLETE;
    assert_eq!(s.ue_answers(complete, &[]).await, 204);
    assert!(running(&s).is_none());
    assert!(s.rig.binding().qos_unsynced.is_empty());
    s.end().await;
}

/// A UE that did not get it is sent the command again, without an N2 part.
#[tokio::test]
async fn a_command_that_was_lost_is_sent_after_the_set_up_3245() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let s = Session::new(73).await;
    s.notify(own("A", 101, "BIDIRECTIONAL", 7, json!({}))).await;
    let command = running(&s).expect("T3591").command;
    activate(&s).await;
    set_up(&s).await;
    expire(&s).await;
    assert_eq!(s.next_transfer().await, (command, Vec::new()));
    assert_eq!(running(&s).unwrap().attempts, 1);
    s.end().await;
}

/// The set-up fails: the modification goes on with both parts.
#[tokio::test]
async fn a_failed_set_up_leaves_the_modification_as_it_was_3245() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let s = Session::new(74).await;
    let (_, _, n1, n2) = s.notify(own("A", 101, "BIDIRECTIONAL", 7, json!({}))).await;
    activate(&s).await;
    s.ran_sends("PDU_RES_SETUP_FAIL", &[0, 0]).await;
    expire(&s).await;
    assert_eq!(s.next_transfer().await, (n1, n2));
    s.end().await;
}

/// A modification that begins during the set-up is not in it: the NG-RAN gets it on its own.
#[tokio::test]
async fn a_change_during_the_set_up_goes_on_3245() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let s = Session::new(75).await;
    s.notify(own("A", 101, "BIDIRECTIONAL", 7, json!({}))).await;
    activate(&s).await;
    let (_, _, _, n2) = s.notify(own("B", 102, "BIDIRECTIONAL", 5, json!({}))).await;
    assert_eq!(modified(&n2).0.len(), 3);
    // Nor in the accept of a takeover, if that is what the set-up is for.
    crate::session_modification::ended_by_takeover(&s.rig.reference);
    set_up(&s).await;
    let kept = running(&s).expect("T3591").n2.expect("the N2 part");
    assert_eq!(kept.transfer, n2);
    assert!(!s.rig.binding().qos_unsynced.ran_flows.is_empty());
    assert_eq!(
        s.ran_sends("PDU_RES_MOD_RSP", &modify_response(&[])).await,
        200
    );
    s.end().await;
}

/// A QoS Monitoring Request is not in a set-up either.
#[tokio::test]
async fn a_monitoring_request_outlasts_the_set_up_3245() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let s = Session::new(76).await;
    let start = n2_transfer::QosMonitoringRequest::Both;
    let sent = signal_qos_monitoring(&s.rig.reference, start).await;
    assert_eq!(sent, QosMonitoringSignal::Sent);
    activate(&s).await;
    set_up(&s).await;
    assert!(running(&s).expect("T3591").n2.is_some());
    s.end().await;
}

/// The accept for a UE that takes the session over has the rule and the flow that a running
/// modification was to tell it, and ends that (TS 24.501 §6.3.2.5 h)).
#[tokio::test]
async fn a_takeover_tells_the_ue_all_flows_3482() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let s = Session::new(7).await;
    s.notify(own("A", 101, "BIDIRECTIONAL", 7, json!({}))).await;
    let held = s.rig.binding();
    assert!(!held.qos_unsynced.ue_rules.is_empty());
    let request = create(&held.supi, 7, 9, 1, "new", "EXISTING_PDU_SESSION");
    let answer = handle_sm_context_create(&request).await;
    assert_eq!(answer.status, 201);
    let accept = part(&answer, "n1SmMsg").expect("the accept");
    let (qri, qfi) = (held.pcc_sdf[0].ue.as_ref().unwrap().qri, s.qfis()[0]);
    let rule = video_rule(qri, qfi);
    let mandatory = &accept[..accept.len() - ies_of_accept(&accept).len()];
    assert!(mandatory.windows(rule.len()).any(|w| w == rule));
    let described = value(&ies_of_accept(&accept), 0x79).expect("the descriptions");
    let own = [qfi, 0x20, 0x41, 1, 1, 7];
    assert!(described.windows(6).any(|w| w == own), "{described:02x?}");

    assert!(running(&s).is_none());
    let now = s.rig.binding();
    assert_eq!((now.pti, &now.qos_flows), (9, &held.qos_flows));
    assert!(now.qos_unsynced.ue_rules.is_empty() && now.qos_unsynced.ue_flows.is_empty());
    set_up(&s).await;
    assert!(s.rig.binding().qos_unsynced.is_empty());
    s.end().await;
}
