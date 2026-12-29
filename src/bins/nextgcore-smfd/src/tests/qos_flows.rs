//! The QoS flows of a session besides the default one, at the UPF, the NG-RAN and the UE
//! (#2665).

use super::pcc_rules::{created_pdr, rule, Rig, VIDEO};
use super::session_modification::part;
use super::session_release::until;
use super::*;
use gsm_build::message_type as mt;
use n4_build::pfcp_ie::{CREATE_QER, QFI, REMOVE_PDR, REMOVE_QER, UPDATE_QER};
use nextgcore_ngap_gen::generated as g;
use serde_json::{json, Value};
use std::sync::Mutex;

/// The N1 and the N2 part of each N1N2MessageTransfer.
pub(super) type Transfers = Arc<Mutex<Vec<(Vec<u8>, Vec<u8>)>>>;

async fn amf() -> (nextgcore_sbi::server::SbiServer, u16, Transfers) {
    let sent = Transfers::default();
    let sink = sent.clone();
    let (srv, addr) =
        nextgcore_sbi::test_support::sbi_server_on_free_port(move |req: SbiRequest| {
            let part = |kind: &str| {
                let mut parts = req.http.parts.iter();
                let found = parts.find(|p| p.content_type.as_deref().unwrap_or("").contains(kind));
                found.map(|p| p.data.to_vec()).unwrap_or_default()
            };
            if req.header.uri.ends_with("/n1-n2-messages") {
                sink.lock().unwrap().push((part("5gnas"), part("ngap")));
            }
            async move {
                SbiResponse::with_status(200).with_body(
                    json!({ "cause": "N1_N2_TRANSFER_INITIATED" }).to_string(),
                    "application/json",
                )
            }
        })
        .await;
    (srv, addr.port(), sent)
}

/// A session of [`Rig`] with an active user plane and an AMF.
pub(super) struct Session {
    pub(super) rig: Rig,
    pub(super) sent: Transfers,
    _amf: nextgcore_sbi::server::SbiServer,
}

impl Session {
    pub(super) async fn new(psi: u8) -> Self {
        Self::with_busy_pcf(psi, 0).await
    }

    /// The PCF answers so many updates with 503 first.
    pub(super) async fn with_busy_pcf(psi: u8, busy: usize) -> Self {
        let rig = Rig::new(psi, busy).await;
        let (_amf, port, sent) = amf().await;
        set_amf_1385(&rig.reference, port);
        mark_up_cnx_state(&rig.reference, context::UpCnxState::Activated);
        {
            let ctx = smf_self();
            let ctx = ctx.read().unwrap();
            let mut endpoints = ctx.upf_ul_endpoints.write().unwrap();
            endpoints.insert(rig.reference.clone(), (0x2665, [10, 0, 0, 1]));
        }
        Session { rig, sent, _amf }
    }

    /// An UpdateNotify: its answer, the rules' N4 modification and the N1 and N2 it led to.
    pub(super) async fn notify(&self, decision: Value) -> (Value, Vec<u8>, Vec<u8>, Vec<u8>) {
        self.sent.lock().unwrap().clear();
        let (_, reports, n4) = self.rig.notify(decision).await;
        let (n1, n2) = self.next_transfer().await;
        (reports, n4, n1, n2)
    }

    pub(super) async fn next_transfer(&self) -> (Vec<u8>, Vec<u8>) {
        until("a transfer", || !self.sent.lock().unwrap().is_empty()).await;
        self.sent.lock().unwrap().remove(0)
    }

    pub(super) async fn ran_sends(&self, kind: &str, transfer: &[u8]) -> u16 {
        use base64::Engine as _;
        let n2 = base64::engine::general_purpose::STANDARD.encode(transfer);
        let body = json!({ "n2SmInfoType": kind, "n2SmInfo": n2 }).to_string();
        let req = SbiRequest::post("/x/modify").with_body(body, "application/json");
        handle_sm_context_update(&self.rig.reference, &req)
            .await
            .status
    }

    pub(super) async fn ue_answers(&self, message_type: u8, tail: &[u8]) -> u16 {
        let psi = self.rig.binding().psi;
        // Of the command that is out.
        let pti = gsm_procedure_timers()
            .lock()
            .unwrap()
            .get(&self.rig.reference)
            .map_or(0, |t| t.command[2]);
        handle_n1_sm_message(&self.rig.reference, &n1(psi, pti, message_type, tail))
            .await
            .status
    }

    /// The modifications the NG-RAN, and the commands the UE, have yet to answer.
    fn unanswered(&self) -> (usize, usize) {
        let timers = gsm_procedure_timers().lock().unwrap();
        timers.get(&self.rig.reference).map_or((0, 0), |t| {
            let n2 = t.n2.as_ref().map_or(0, |n2| n2.before.len());
            (n2, t.earlier.len() + 1)
        })
    }

    /// The NG-RAN and the UE take all commands that are out.
    pub(super) async fn confirmed(&self) {
        let (n2, n1) = self.unanswered();
        let taken = modify_response(&[]);
        for _ in 0..n2.max(1) {
            assert_eq!(self.ran_sends("PDU_RES_MOD_RSP", &taken).await, 200);
        }
        let complete = mt::PDU_SESSION_MODIFICATION_COMPLETE;
        for _ in 0..n1.max(1) {
            assert_eq!(self.ue_answers(complete, &[]).await, 204);
        }
        assert!(self.rig.binding().qos_unsynced.is_empty());
    }

    pub(super) fn rules(&self) -> Vec<String> {
        let rules = self.rig.binding().pcc_sdf;
        rules.into_iter().map(|r| r.rule_id).collect()
    }

    pub(super) fn qfis(&self) -> Vec<u8> {
        self.rig.binding().qos_flows.iter().map(|f| f.qfi).collect()
    }

    pub(super) async fn end(self) {
        cancel_gsm_timer_for_test(&self.rig.reference);
        self.rig.pcf.stop().await.ok();
    }
}

pub(super) fn failed(qfis: &[u8]) -> Option<g::QosFlowListWithCause> {
    let item = |qfi: &u8| g::QosFlowWithCauseItem {
        qos_flow_identifier: g::QosFlowIdentifier(*qfi),
        cause: g::Cause::RadioNetwork(g::CauseRadioNetwork(
            g::CauseRadioNetwork::RADIO_RESOURCES_NOT_AVAILABLE,
        )),
        ie_extensions: None,
    };
    (!qfis.is_empty()).then(|| g::QosFlowListWithCause(qfis.iter().map(item).collect()))
}

/// A PDUSessionResourceModifyResponseTransfer with these flows as failed.
pub(super) fn modify_response(qfis: &[u8]) -> Vec<u8> {
    nextgcore_ngap_gen::encode_contained(&g::PDUSessionResourceModifyResponseTransfer {
        dl_ngu_up_tnl_information: None,
        ul_ngu_up_tnl_information: None,
        qos_flow_add_or_modify_response_list: None,
        additional_dl_qos_flow_per_tnl_information: None,
        qos_flow_failed_to_add_or_modify_list: failed(qfis),
        ie_extensions: None,
    })
    .unwrap()
}

/// The flows a Modify Request Transfer adds or modifies, with their profiles, and the QFIs
/// it releases.
pub(super) fn modified(n2: &[u8]) -> (Vec<(u8, g::QosFlowLevelQosParameters)>, Vec<u8>) {
    use g::PDUSessionResourceModifyRequestTransferProtocolIEs_EntryValue as Ie;
    let t = nextgcore_ngap_gen::decode_contained::<g::PDUSessionResourceModifyRequestTransfer>(n2)
        .expect("the transfer");
    let (mut flows, mut released) = (Vec::new(), Vec::new());
    for ie in t.protocol_i_es.0 {
        match ie.value {
            Ie::Id_QosFlowAddOrModifyRequestList(l) => flows.extend(l.0.into_iter().map(|f| {
                let qos = f.qos_flow_level_qos_parameters.expect("the profile");
                (f.qos_flow_identifier.0, qos)
            })),
            Ie::Id_QosFlowToReleaseList(l) => {
                released.extend(l.0.iter().map(|f| f.qos_flow_identifier.0))
            }
            _ => {}
        }
    }
    (flows, released)
}

fn five_qi(qos: &g::QosFlowLevelQosParameters) -> u8 {
    match &qos.qos_characteristics {
        g::QosCharacteristics::NonDynamic5QI(d) => d.five_qi.0,
        other => panic!("{other:?}"),
    }
}

/// [`rule`] with the 5QI and ARP `priority` of a flow of its own, and bit rates.
pub(super) fn own(id: &str, precedence: u32, direction: &str, five_qi: u8, rates: Value) -> Value {
    let mut decision = rule(id, precedence, VIDEO, direction, "ENABLED");
    decision["qosDecs"][format!("q-{id}")] = json!({
        "qosId": format!("q-{id}"), "5qi": five_qi,
        "arp": { "priorityLevel": 3, "preemptCap": "MAY_PREEMPT", "preemptVuln": "NOT_PREEMPTABLE" },
    });
    let all = json!({ "qosDecs": { format!("q-{id}"): rates } });
    policy::merge_patch(&mut decision, &all);
    decision
}

/// The QoS rule of [`VIDEO`] in both directions (TS 24.501 Figure 9.11.4.13.2): create, one
/// filter with the IPv4 remote address type, precedence 101.
pub(super) fn video_rule(qri: u8, qfi: u8) -> Vec<u8> {
    let filter = [0x31, 9, 0x10, 192, 0, 2, 1, 255, 255, 255, 255];
    [&[qri, 0, 14, 0x21][..], &filter, &[101, qfi]].concat()
}

/// The QoS flow description of a GBR 5QI 1 with guaranteed and maximum rates in Mbps, UL
/// before DL (TS 24.501 Figure 9.11.4.12.2).
fn voice_description(qfi: u8, gfbr: [u8; 2], mfbr: [u8; 2]) -> Vec<u8> {
    let mut out = vec![qfi, 0x20, 0x45, 1, 1, 1];
    for (id, mbps) in (2u8..).zip([gfbr, mfbr].concat()) {
        out.extend([id, 3, 6, 0, mbps]);
    }
    out
}

/// The Authorized QoS rules and QoS flow descriptions IEs of a command, after its
/// Session-AMBR.
fn ies(rules: &[u8], descriptions: &[u8]) -> Vec<u8> {
    let ie = |iei: u8, v: &[u8]| [&[iei, 0, v.len() as u8][..], v].concat();
    [ie(0x7A, rules), ie(0x79, descriptions)].concat()
}

/// No two QoS rules of the UE have the same precedence, also when one is that of a dedicated EPS
/// bearer that the session has had. The filters of the two count together.
#[tokio::test]
async fn a_rule_makes_way_for_that_of_an_eps_bearer_3811() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let s = Session::new(50).await;
    let has = |filters: usize| {
        let ctx = smf_self();
        let ctx = ctx.read().unwrap();
        let sess = ctx.sess_find_by_sm_context_ref(&s.rig.reference).unwrap();
        let id = match sess.bearer_ids.last() {
            Some(id) => *id,
            None => ctx.bearer_add(sess.id).unwrap().id,
        };
        let precedence = 101;
        let rule = crate::eps_rules::RuleOfUe {
            precedence,
            filters,
        };
        ctx.bearer_modify(id, |b| b.rule_of_ue = Some(rule))
            .unwrap();
    };
    has(14);
    let voice = json!({ "gbrUl": "1 Mbps", "gbrDl": "2 Mbps" });
    let rule = own("A", 101, "BIDIRECTIONAL", 1, voice.clone());
    let (reports, n4, n1, _) = s.notify(rule).await;
    assert!(reports.is_null(), "{reports}");
    let held = &s.rig.binding().pcc_sdf[0];
    assert_eq!((held.precedence, held.precedence_at_ue()), (101, Some(102)));
    assert!(created_pdr(&n4, 0x200).is_some());
    let mut expected = video_rule(held.ue.as_ref().unwrap().qri, s.qfis()[0]);
    let at = expected.len() - 2;
    expected[at] = 102;
    assert!(
        n1.windows(expected.len()).any(|w| w == expected),
        "{n1:02x?}"
    );
    s.confirmed().await;

    has(15);
    s.notify(own("A", 102, "BIDIRECTIONAL", 1, voice)).await;
    assert!(s.rig.binding().pcc_sdf[0].ue.is_none(), "no filter is left");
    s.end().await;
}

/// A rule with a GBR 5QI gets a QoS flow: a QER with the flow's rates and PDRs through it at
/// the UPF, a profile at the NG-RAN, a QoS rule and a flow description at the UE. A change of
/// the rates modifies it, and it goes with its last rule.
#[tokio::test]
async fn a_rule_gets_a_qos_flow_of_its_own_2665() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let s = Session::new(50).await;
    let default = s.rig.binding().qfi;
    let voice =
        json!({ "gbrUl": "1 Mbps", "gbrDl": "2 Mbps", "maxbrUl": "3 Mbps", "maxbrDl": "4 Mbps" });
    let (reports, n4, n1, n2) = s.notify(own("A", 101, "BIDIRECTIONAL", 1, voice)).await;
    assert!(reports.is_null(), "{reports}");
    let qfi = s.qfis()[0];
    assert_ne!(qfi, default);

    let qer = 0x300 + u32::from(qfi);
    assert_eq!(
        qers_2315(&n4, CREATE_QER),
        [(qer, Some((3_000, 4_000))), (0x200, Some((3_000, 4_000)))]
    );
    let (_, _, qers) = created_pdr(&n4, 0x200).expect("the DL PDR");
    assert_eq!(qers, [0x200, qer]);
    let (pdi, _, qers) = created_pdr(&n4, 0x400).expect("the UL PDR");
    assert_eq!(qers, [0x200, qer]);
    let marks: Vec<_> = pdi.into_iter().filter(|(t, _)| *t == QFI).collect();
    assert_eq!(marks, [(QFI, vec![qfi]), (QFI, vec![default])]);

    let (flows, released) = modified(&n2);
    assert!(released.is_empty());
    let (_, qos) = flows.iter().find(|(q, _)| *q == qfi).expect("the flow");
    assert_eq!(five_qi(qos), 1);
    assert_eq!(
        qos.allocation_and_retention_priority.priority_level_arp.0,
        3
    );
    let gbr = qos.gbr_qos_information.as_ref().expect("GBR");
    assert_eq!(
        (
            gbr.guaranteed_flow_bit_rate_ul.0,
            gbr.guaranteed_flow_bit_rate_dl.0,
            gbr.maximum_flow_bit_rate_ul.0,
            gbr.maximum_flow_bit_rate_dl.0
        ),
        (1_000_000, 2_000_000, 3_000_000, 4_000_000)
    );
    let qri = s.rig.binding().pcc_sdf[0]
        .ue
        .as_ref()
        .expect("a QoS rule")
        .qri;
    assert_ne!(qri, default);
    let expected = ies(
        &video_rule(qri, qfi),
        &voice_description(qfi, [1, 2], [3, 4]),
    );
    assert_eq!(n1[3], mt::PDU_SESSION_MODIFICATION_COMMAND);
    assert!(n1.ends_with(&expected), "{n1:02x?}\n{expected:02x?}");
    s.confirmed().await;

    let more = json!({ "qosDecs": { "q-A": { "gbrDl": "4 Mbps" } } });
    let (_, n4, n1, n2) = s.notify(more).await;
    assert_eq!(qers_2315(&n4, UPDATE_QER), [(qer, Some((3_000, 4_000)))]);
    assert!(created_pdr(&n4, 0x201).is_none(), "the PDRs stay");
    let description = voice_description(qfi, [1, 4], [3, 4]);
    let expected = [&[0x79, 0, description.len() as u8][..], &description].concat();
    assert!(n1.ends_with(&expected), "{n1:02x?}");
    assert!(modified(&n2).0.iter().any(|(q, _)| *q == qfi));
    s.confirmed().await;

    let (_, n4, n1, n2) = s.notify(json!({ "pccRules": { "A": null } })).await;
    assert_eq!(removed_ids_2315(&n4, REMOVE_QER), [0x200, qer]);
    assert_eq!(removed_ids_2315(&n4, REMOVE_PDR), [0x200, 0x400]);
    assert_eq!(modified(&n2).1, [qfi]);
    let expected = ies(&[qri, 0, 1, 0x40], &[qfi, 0x40, 0]);
    assert!(n1.ends_with(&expected), "{n1:02x?}");
    assert!(s.qfis().is_empty());
    s.confirmed().await;
    s.end().await;
}

/// Rules with the same 5QI and ARP share a flow, whose guaranteed rates are their sum. A
/// Non-GBR flow is under the Session-AMBR: it has no QER of its own.
#[tokio::test]
async fn rules_share_a_flow_and_a_non_gbr_one_the_session_ambr_2665() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let s = Session::new(51).await;
    let rates = json!({ "gbrUl": "1 Mbps", "gbrDl": "1 Mbps" });
    s.notify(own("A", 101, "DOWNLINK", 1, rates.clone())).await;
    let (_, n4, n1, _) = s.notify(own("B", 102, "DOWNLINK", 1, rates)).await;
    let qfi = s.qfis()[0];
    assert_eq!(s.qfis().len(), 1);
    let qer = 0x300 + u32::from(qfi);
    assert_eq!(qers_2315(&n4, UPDATE_QER), [(qer, Some((2_000, 2_000)))]);
    // Downlink only: no QoS rule for the UE, but the flow's description.
    let sum = voice_description(qfi, [2, 2], [2, 2]);
    assert!(n1.ends_with(&sum), "{n1:02x?}");
    assert!(!n1.contains(&0x7A), "{n1:02x?}");

    let (_, n4, _, n2) = s.notify(own("C", 103, "DOWNLINK", 7, json!({}))).await;
    let other = *s.qfis().iter().find(|q| **q != qfi).expect("another flow");
    assert_eq!(qers_2315(&n4, CREATE_QER).len(), 1, "the rule's only");
    let (_, _, qers) = created_pdr(&n4, 0x202).expect("the DL PDR");
    assert_eq!(qers, [0x202, 1]);
    let (flows, _) = modified(&n2);
    let (_, qos) = flows.iter().find(|(q, _)| *q == other).expect("the flow");
    assert_eq!((five_qi(qos), qos.gbr_qos_information.is_none()), (7, true));
    s.end().await;
}

/// The NG-RAN takes a modification but not one of its flows: the PCC rule goes at the UPF,
/// the PCF is told, and the UE and the NG-RAN are told that the flow is gone. A name of a
/// flow the session does not have changes nothing.
#[tokio::test]
async fn a_flow_the_ng_ran_does_not_take_is_gone_2665() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let s = Session::new(52).await;
    s.notify(own("A", 101, "BIDIRECTIONAL", 7, json!({}))).await;
    s.notify(own("B", 102, "DOWNLINK", 5, json!({}))).await;
    let flow_of = |id: &str| {
        let rules = s.rig.binding().pcc_sdf;
        let rule = rules.iter().find(|r| r.rule_id == id).expect("the rule");
        rule.flow.expect("a flow").qfi
    };
    let (a, b) = (flow_of("A"), flow_of("B"));
    // The first of the two modifications.
    let taken = modify_response(&[]);
    assert_eq!(s.ran_sends("PDU_RES_MOD_RSP", &taken).await, 200);
    assert!(
        s.rig.binding().qos_unsynced.ran_flows.contains(&b),
        "the second is not answered yet"
    );
    s.sent.lock().unwrap().clear();
    let answer = modify_response(&[a, 60]);
    assert_eq!(s.ran_sends("PDU_RES_MOD_RSP", &answer).await, 200);
    let (_, n2) = s.next_transfer().await;
    assert_eq!(modified(&n2).1, [a]);
    assert_eq!((s.rules(), s.qfis()), (vec!["B".to_string()], vec![b]));
    assert_eq!(
        s.rig.updates(1).await[0]["ruleReports"],
        json!([{ "pccRuleIds": ["A"], "ruleStatus": "INACTIVE", "failureCode": "RES_ALLO_FAIL" }])
    );
    s.end().await;
}

/// The UE rejects the command: it has none of its QoS rules, so the PCC rule goes and the
/// NG-RAN releases the flow. A flow the UE has confirmed stays.
#[tokio::test]
async fn a_flow_the_ue_refuses_is_gone_2665() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let s = Session::new(53).await;
    s.notify(own("A", 101, "BIDIRECTIONAL", 7, json!({}))).await;
    s.confirmed().await;
    s.notify(own("B", 102, "BIDIRECTIONAL", 5, json!({}))).await;
    let b = *s.qfis().last().unwrap();
    s.sent.lock().unwrap().clear();
    let reject = mt::PDU_SESSION_MODIFICATION_COMMAND_REJECT;
    assert_eq!(s.ue_answers(reject, &[0x53]).await, 204);
    let (_, n2) = s.next_transfer().await;
    assert_eq!(modified(&n2).1, [b]);
    assert_eq!(s.rules(), ["A"]);
    let updates = s.rig.updates(1).await;
    assert_eq!(updates[0]["ruleReports"][0]["pccRuleIds"], json!(["B"]));
    s.end().await;
}

/// Two commands are out: the answer to the first says nothing of what only the second has, nor
/// of what the second changes, and T3591 runs until the second is answered. Both have PTI 0.
#[tokio::test]
async fn an_answer_is_to_the_oldest_command_2665() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let complete = mt::PDU_SESSION_MODIFICATION_COMPLETE;
    let reject = mt::PDU_SESSION_MODIFICATION_COMMAND_REJECT;
    let s = Session::new(56).await;
    let unsynced = || s.rig.binding().qos_unsynced.ue_flows;
    let running = || gsm_timer_armed(&s.rig.reference, timer::SmfTimerId::T3591);

    // The UE takes the first and refuses the second.
    s.notify(own("A", 101, "BIDIRECTIONAL", 7, json!({}))).await;
    s.notify(own("B", 102, "BIDIRECTIONAL", 5, json!({}))).await;
    let (a, b) = (s.qfis()[0], s.qfis()[1]);
    assert_eq!(s.ue_answers(complete, &[]).await, 204);
    assert!(running() && unsynced().contains(&b));
    assert_eq!(s.ue_answers(reject, &[0x53]).await, 204);
    assert!(!running());
    s.next_transfer().await;
    // The second had A again, so the UE has neither.
    assert!(s.rules().is_empty(), "{:?}", s.rules());
    assert!(!s.qfis().contains(&a));
    s.confirmed().await;

    // It refuses the first and takes the second, which has all of the first.
    s.notify(own("A", 101, "BIDIRECTIONAL", 7, json!({}))).await;
    s.notify(own("B", 102, "BIDIRECTIONAL", 5, json!({}))).await;
    assert_eq!(s.ue_answers(reject, &[0x53]).await, 204);
    assert_eq!(s.unanswered(), (2, 1));
    s.confirmed().await;
    assert_eq!(s.rules(), ["A", "B"]);

    // The first is lost: the second goes again, and its answer counts.
    s.notify(own("A", 101, "BIDIRECTIONAL", 6, json!({}))).await;
    s.notify(own("B", 102, "BIDIRECTIONAL", 6, json!({}))).await;
    assert_eq!(s.unanswered().1, 2);
    let later = std::time::Instant::now() + std::time::Duration::from_secs(17);
    let due = expire_gsm_timers(later);
    assert!(due.iter().any(|(r, ..)| *r == s.rig.reference));
    assert_eq!(s.unanswered().1, 1);
    s.confirmed().await;
    assert!(!running());
    s.end().await;
}

/// A command without them does not confirm the QoS rules of the one it replaced.
#[tokio::test]
async fn a_command_confirms_only_what_it_has_2665() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let s = Session::new(57).await;
    s.notify(own("A", 101, "BIDIRECTIONAL", 7, json!({}))).await;
    let before = s.rig.binding().qos_unsynced;
    let b = s.rig.binding();
    // T3591 has run out, and a command with the Session-AMBR alone follows.
    cancel_gsm_timer_for_test(&s.rig.reference);
    let n1 = policy::build_modification_command(b.psi, 0, b.ambr_dl_bps, b.ambr_ul_bps);
    let id = timer::SmfTimerId::T3591;
    arm_gsm_timer(&s.rig.reference, id, &n1, &b.supi, b.psi, None);
    let complete = mt::PDU_SESSION_MODIFICATION_COMPLETE;
    assert_eq!(s.ue_answers(complete, &[]).await, 204);
    assert_eq!(s.rig.binding().qos_unsynced, before);
    s.end().await;
}

/// The target of a handover, Xn or N2, that does not take a flow the NG-RAN had: it is gone.
/// One the source had yet to confirm was not asked of the target, and stays.
#[tokio::test]
async fn a_flow_the_target_does_not_take_is_gone_2665() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let s = Session::new(54).await;
    let default = s.rig.binding().qfi;
    for xn in [true, false] {
        s.notify(own("A", 101, "DOWNLINK", 7, json!({}))).await;
        s.confirmed().await;
        s.notify(own("B", 102, "DOWNLINK", 5, json!({}))).await;
        s.sent.lock().unwrap().clear();
        if xn {
            let transfer = n2_transfer::golden::path_switch_request_octets(
                (7, [10, 46, 0, 9]),
                &[default],
                false,
            );
            assert_eq!(s.ran_sends("PATH_SWITCH_REQ", &transfer).await, 200);
        } else {
            crate::session_modification::handed_over(&s.rig.reference, &[default]);
        }
        s.next_transfer().await;
        assert_eq!(s.rules(), ["B"], "xn={xn}");
        // The answer to B's modification, before that to A's removal.
        let taken = modify_response(&[]);
        assert_eq!(s.ran_sends("PDU_RES_MOD_RSP", &taken).await, 200);
        s.confirmed().await;
        s.notify(json!({ "pccRules": { "B": null } })).await;
        s.confirmed().await;
        // All flows taken: nothing to do.
        crate::session_modification::handed_over(&s.rig.reference, &[default]);
    }
    s.end().await;
}

/// What the UE and the NG-RAN did not confirm is in the next command too, also in the one
/// that answers a request of the UE, and in the set-up after an idle period.
#[tokio::test]
async fn what_is_not_confirmed_is_sent_again_2665() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let s = Session::new(55).await;
    s.notify(own("A", 101, "BIDIRECTIONAL", 7, json!({}))).await;
    let a = s.qfis()[0];
    // T3591 has run out.
    cancel_gsm_timer_for_test(&s.rig.reference);
    let (_, _, n1, n2) = s.notify(own("B", 102, "DOWNLINK", 5, json!({}))).await;
    let of = |n2: &[u8]| -> Vec<u8> { modified(n2).0.iter().map(|(q, _)| *q).collect() };
    assert!(of(&n2).contains(&a));
    let qri = s.rig.binding().pcc_sdf[0].ue.as_ref().unwrap().qri;
    let rule = video_rule(qri, a);
    let has_rule = |n1: &[u8]| n1.windows(rule.len()).any(|w| w == rule);
    assert!(has_rule(&n1), "{n1:02x?}");

    cancel_gsm_timer_for_test(&s.rig.reference);
    let psi = s.rig.binding().psi;
    let request = super::n1(psi, 5, mt::PDU_SESSION_MODIFICATION_REQUEST, &[]);
    let resp = handle_n1_sm_message(&s.rig.reference, &request).await;
    assert_eq!(resp.status, 200);
    let (n1, n2) = (part(&resp, "n1SmMsg"), part(&resp, "n2SmInfo"));
    assert!(has_rule(&n1.expect("the command")));
    assert!(of(&n2.expect("the N2 part")).contains(&a));

    let set_up = session_setup_flows(&s.rig.reference, &s.rig.binding());
    let qfis: Vec<u8> = set_up.iter().map(|f| f.qfi).collect();
    assert_eq!(qfis[1..], s.qfis());
    s.end().await;
}

/// A session created with such a rule has the flow at the UPF, the NG-RAN and the UE from the
/// start.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_is_created_with_its_flows_2665() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let _sdf = pcc_sdf::EnforcementForTest::on();
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let mut answer = pcfd_session_2315(6).0;
    let rates =
        json!({ "gbrUl": "1 Mbps", "gbrDl": "2 Mbps", "maxbrUl": "3 Mbps", "maxbrDl": "4 Mbps" });
    policy::merge_patch(&mut answer, &own("A", 101, "BIDIRECTIONAL", 1, rates));
    let (n4, resp) = create_answer_2315(answer, "imsi-001010000026653", 6).await;
    let reference = reference_of_2315(&resp);
    let binding = lookup_policy_binding(&reference).expect("binding");
    let qfi = binding.qos_flows[0].qfi;
    let qer = 0x300 + u32::from(qfi);
    let qers = qers_2315(&n4, CREATE_QER);
    assert!(qers.contains(&(qer, Some((3_000, 4_000)))), "{qers:?}");
    assert_eq!(created_pdr(&n4, 0x400).expect("the UL PDR").2, [0x200, qer]);

    let n1 = part(&resp, "n1SmMsg").expect("the accept");
    let qri = binding.pcc_sdf[0].ue.as_ref().expect("a QoS rule").qri;
    let holds = |part: &[u8]| n1.windows(part.len()).any(|w| w == part);
    assert!(holds(&video_rule(qri, qfi)), "{n1:02x?}");
    let description = voice_description(qfi, [1, 2], [3, 4]);
    assert!(holds(&description), "{n1:02x?}");

    use g::PDUSessionResourceSetupRequestTransferProtocolIEs_EntryValue as Ie;
    let n2 = part(&resp, "n2SmInfo").expect("the transfer");
    let t = nextgcore_ngap_gen::decode_contained::<g::PDUSessionResourceSetupRequestTransfer>(&n2)
        .expect("decodes");
    let flows = t.protocol_i_es.0.into_iter().find_map(|ie| match ie.value {
        Ie::Id_QosFlowSetupRequestList(l) => Some(l.0),
        _ => None,
    });
    let of = |f: &g::QosFlowSetupRequestItem| {
        (
            f.qos_flow_identifier.0,
            five_qi(&f.qos_flow_level_qos_parameters),
        )
    };
    let flows: Vec<_> = flows.expect("the list").iter().map(of).collect();
    assert_eq!(flows, [(binding.qfi, 9), (qfi, 1)]);
    forget_seeded_session(&reference);
}

/// The octets of a gNB's answers, by hand (TS 38.413 §9.3.4.4, aligned PER).
#[test]
fn an_answer_with_a_failed_flow_is_read_2665() {
    assert_eq!(modify_response(&[]), [0]);
    let answer = modify_response(&[2]);
    assert_eq!(answer, [4, 0, 8, 22]);
    assert_eq!(
        n2_transfer::failed_flows("PDU_RES_MOD_RSP", &answer, &[1, 2]),
        [2]
    );
    assert!(n2_transfer::failed_flows("PDU_RES_MOD_RSP", &answer, &[1]).is_empty());
    assert!(n2_transfer::failed_flows("PDU_RES_MOD_RSP", &[0xFF], &[1]).is_empty());
}
