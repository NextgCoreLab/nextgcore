//! The QoS a UE asks for in a PDU SESSION MODIFICATION REQUEST (#2740), in both forms of the
//! AMF's request.

use super::qos_flows::{own, Session};
use super::session_modification::part;
use super::*;
use serde_json::{json, Value};

const REJECT: u8 = 0xCA;
const COMMAND: u8 = 0xCB;

/// A packet filter for UDP from 192.0.2.1 port 5004, in both directions.
const FILTER: [u8; 16] = [
    0x30, 14, 0x10, 192, 0, 2, 1, 255, 255, 255, 255, 0x30, 17, 0x50, 0x13, 0x8C,
];
/// The same as the PCF gets it.
const AS_FLOW: &str = "permit out 17 from 192.0.2.1 5004 to assigned";
/// "Create new QoS flow description": 5QI 1 with 1 Mbps guaranteed in each direction.
pub(super) const VOICE: [u8; 16] = [0, 0x20, 0x43, 1, 1, 1, 2, 3, 6, 0, 1, 3, 3, 6, 0, 1];

/// The Requested QoS rules IE with one rule, whose octets after its length are `body`.
fn rule_ie(qri: u8, body: &[u8]) -> Vec<u8> {
    let (rule, len) = (body.len() as u8, body.len() as u8 + 3);
    [&[0x7A, 0, len, qri, 0, rule][..], body].concat()
}

pub(super) fn flow_ie(description: &[u8]) -> Vec<u8> {
    [&[0x79, 0, description.len() as u8][..], description].concat()
}

/// "Create new QoS rule" with [`FILTER`], precedence 101, on the flow `qfi`.
pub(super) fn create(qfi: u8) -> Vec<u8> {
    rule_ie(0, &[&[0x21][..], &FILTER, &[101, qfi]].concat())
}

impl Session {
    /// The 5GSM message answering the UE's request with the optional IEs `ies`, and the status.
    pub(super) async fn asks(&self, pti: u8, ies: &[u8]) -> (u16, Vec<u8>) {
        use base64::Engine as _;
        let psi = self.rig.binding().psi;
        let n1 = [&[0x2E, psi, pti, 0xC9][..], ies].concat();
        let n1 = base64::engine::general_purpose::STANDARD.encode(n1);
        // An AMF may or may not say that there is no N2 part.
        let body = match pti % 2 {
            0 => json!({ "n1SmMsg": n1, "n2SmInfoType": "PDU_RES_MOD_REQ" }),
            _ => json!({ "n1SmMsg": n1 }),
        };
        let req = SbiRequest::post("/x/modify").with_body(body.to_string(), "application/json");
        let answer = handle_sm_context_update(&self.rig.reference, &req).await;
        let n1 = part(&answer, "n1SmMsg").unwrap_or_default();
        (answer.status, n1)
    }

    /// The message type of the answer, and the 5GSM cause if it is a reject.
    async fn rejects(&self, pti: u8, ies: &[u8]) -> u8 {
        let (status, n1) = self.asks(pti, ies).await;
        assert_eq!((status, n1[2], n1[3]), (403, pti, REJECT), "{n1:02x?}");
        n1[4]
    }

    /// The `ueInitResReq` the PCF got last, of `n` updates.
    async fn asked(&self, n: usize) -> Value {
        let updates = self.rig.updates(n).await;
        assert_eq!(updates.len(), n, "{updates:?}");
        let last = updates.last().unwrap();
        assert_eq!(last["repPolicyCtrlReqTriggers"], json!(["RES_MO_RE"]));
        last["ueInitResReq"].clone()
    }
}

/// The PCF's rule for [`create`] with [`VOICE`].
pub(super) fn granted() -> Value {
    let rates = json!({ "gbrUl": "1 Mbps", "gbrDl": "1 Mbps" });
    let mut decision = own("ue-1", 101, "BIDIRECTIONAL", 1, rates);
    decision["pccRules"]["ue-1"]["flowInfos"] = json!([
        { "flowDescription": AS_FLOW, "flowDirection": "BIDIRECTIONAL", "packFiltId": "f-7" },
    ]);
    decision
}

/// A rule is created with the UE's filter and rate; its filters and its rate are changed, and
/// it is deleted. Each reaches the PCF, and the command has the UE's PTI.
#[tokio::test]
async fn a_ue_gets_the_qos_rule_it_asks_for_2740() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let s = Session::new(60).await;
    s.rig.answer(200, granted());
    let (status, n1) = s.asks(7, &[create(0), flow_ie(&VOICE)].concat()).await;
    assert_eq!((status, n1[2], n1[3]), (200, 7, COMMAND));
    let expected = json!({
        "ruleOp": "CREATE_PCC_RULE",
        "precedence": 101,
        "packFiltInfo": [{ "packFiltCont": AS_FLOW, "flowDirection": "BIDIRECTIONAL" }],
        "reqQos": { "5qi": 1, "gbrUl": "1 Mbps", "gbrDl": "1 Mbps" },
    });
    assert_eq!(s.asked(1).await, expected);
    let qfi = s.qfis()[0];
    let qri = s.rig.binding().pcc_sdf[0].ue.as_ref().unwrap().qri;
    // The filter comes back with the identifier 1.
    let mut filter = FILTER;
    filter[0] = 0x31;
    let rule = [&[qri, 0, 19, 0x21][..], &filter, &[101, qfi]].concat();
    let has = |n1: &[u8], part: &[u8]| n1.windows(part.len()).any(|w| w == part);
    assert!(has(&n1, &rule), "{n1:02x?}");
    s.confirmed().await;

    // Twice the rate, on the flow alone.
    let faster = [qfi, 0x60, 0x42, 2, 3, 6, 0, 2, 3, 3, 6, 0, 2];
    let rates = json!({ "gbrUl": "2 Mbps", "gbrDl": "2 Mbps" });
    s.rig.answer(200, json!({ "qosDecs": { "q-ue-1": rates } }));
    let (status, n1) = s.asks(8, &flow_ie(&faster)).await;
    assert_eq!((status, n1[2], n1[3]), (200, 8, COMMAND));
    let expected = json!({
        "ruleOp": "MODIFY_PCC_RULE_WITHOUT_MODIFY_PACKET_FILTERS",
        "pccRuleId": "ue-1",
        "packFiltInfo": [{ "packFiltId": "f-7" }],
        "reqQos": { "5qi": 1, "gbrUl": "2 Mbps", "gbrDl": "2 Mbps" },
    });
    assert_eq!(s.asked(2).await, expected);
    s.confirmed().await;

    // Its only filter deleted: the PCF does not agree.
    let delete_filter = rule_ie(qri, &[0xA1, 1]);
    s.rig.answer(
        403,
        json!({ "cause": "ERROR_TRAFFIC_MAPPING_INFO_REJECTED" }),
    );
    assert_eq!(s.rejects(9, &delete_filter).await, 37);
    let asked = s.asked(3).await;
    assert_eq!(asked["ruleOp"], "MODIFY_PCC_RULE_AND_DELETE_PACKET_FILTERS");
    assert_eq!(asked["packFiltInfo"], json!([{ "packFiltId": "f-7" }]));
    assert_eq!(s.rejects(10, &rule_ie(qri, &[0xA1, 2])).await, 45);

    s.rig.answer(200, json!({ "pccRules": { "ue-1": null } }));
    let (status, n1) = s.asks(11, &rule_ie(qri, &[0x40])).await;
    assert_eq!((status, n1[3]), (200, COMMAND));
    assert!(has(&n1, &[qri, 0, 1, 0x40]), "{n1:02x?}");
    let expected = json!({
        "ruleOp": "DELETE_PCC_RULE",
        "pccRuleId": "ue-1",
        "packFiltInfo": [{ "packFiltId": "f-7" }],
    });
    assert_eq!(s.asked(4).await, expected);
    assert!(s.rules().is_empty() && s.rig.binding().ue_created_rules.is_empty());
    s.end().await;
}

/// The UE is not told that it has what it does not have: the PCF refuses or cannot be asked,
/// gives a rule without filters or one on the default flow, or changes nothing.
#[tokio::test]
async fn a_request_that_is_not_served_is_rejected_2740() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let s = Session::new(61).await;
    let voice = [create(0), flow_ie(&VOICE)].concat();
    s.rig
        .answer(403, json!({ "cause": "POLICY_CONTEXT_DENIED" }));
    assert_eq!(s.rejects(20, &voice).await, 29);
    // Twice, as it is asked once more (#2728).
    s.rig.answer(503, json!({}));
    s.rig.answer(503, json!({}));
    let (status, n1) = s.asks(21, &voice).await;
    assert_eq!((status, n1[3], n1[4]), (504, REJECT, 26));
    s.rig
        .answer(403, json!({ "cause": "ERROR_CONFLICTING_REQUEST" }));
    assert_eq!(s.asks(22, &voice).await, (204, Vec::new()));
    s.rig.answer(200, json!({}));
    assert_eq!(s.rejects(23, &voice).await, 37);

    let mut without_filters = granted();
    without_filters["pccRules"]["ue-1"]["flowInfos"] = Value::Null;
    s.rig.answer(200, without_filters);
    assert_eq!(s.rejects(24, &voice).await, 37);
    let updates = s.rig.updates(7).await;
    assert_eq!(updates[6]["ruleReports"][0]["pccRuleIds"], json!(["ue-1"]));
    assert!(s.rules().is_empty());

    let mut on_default = granted();
    on_default["qosDecs"]["q-ue-1"]["defQosFlowIndication"] = json!(true);
    on_default["qosDecs"]["q-ue-1"]["maxbrDl"] = json!("1 Mbps");
    s.rig.answer(200, on_default);
    assert_eq!(s.rejects(25, &voice).await, 37);
    let updates = s.rig.updates(9).await;
    assert_eq!(updates[8]["ruleReports"][0]["ruleStatus"], "INACTIVE");
    assert!(s.rules().is_empty(), "the rule nobody uses is gone");
    s.end().await;
}

/// A guaranteed rate of 0 for the uplink of a filter in both directions: the UPF would not limit
/// it, so the rule is not enforced and the request is rejected.
#[tokio::test]
async fn a_request_without_an_uplink_rate_is_rejected_2740() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let s = Session::new(63).await;
    let mut one_way = VOICE;
    one_way[10] = 0;
    let mut decision = granted();
    decision["qosDecs"]["q-ue-1"]["gbrUl"] = json!("0 bps");
    s.rig.answer(200, decision);
    let asks = [create(0), flow_ie(&one_way)].concat();
    assert_eq!(s.rejects(26, &asks).await, 37);
    let updates = s.rig.updates(2).await;
    assert_eq!(updates[0]["ueInitResReq"]["reqQos"]["gbrDl"], "1 Mbps");
    assert_eq!(
        updates[1]["ruleReports"][0]["failureCode"],
        "UNSUCC_QOS_VAL"
    );
    assert!(s.rules().is_empty() && s.qfis().is_empty());
    s.end().await;
}

/// The PCF is not asked for what is wrong or not possible, nor about a rule that is not the
/// UE's. A UE that found an error in a rule of the network gets rid of it, and a request
/// without QoS works as it did.
#[tokio::test]
async fn a_ue_changes_only_its_own_rules_2740() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let s = Session::new(62).await;
    let rates = json!({ "gbrUl": "1 Mbps", "gbrDl": "1 Mbps" });
    s.notify(own("A", 101, "BIDIRECTIONAL", 1, rates)).await;
    s.confirmed().await;
    let b = s.rig.binding();
    let (qri, qfi) = (b.pcc_sdf[0].ue.as_ref().unwrap().qri, s.qfis()[0]);
    assert_eq!(s.rejects(30, &rule_ie(qri, &[0x40])).await, 44);
    assert_eq!(s.rejects(31, &flow_ie(&[qfi, 0x40, 0])).await, 44);
    assert_eq!(s.rejects(32, &rule_ie(b.qfi, &[0xA1, 1])).await, 44);
    assert_eq!(s.rejects(33, &rule_ie(99, &[0x40])).await, 83);
    assert_eq!(s.rejects(34, &rule_ie(99, &[0x41])).await, 84);
    let two = [&[0x7A, 0, 8][..], &[qri, 0, 1, 0x40, 99, 0, 1, 0x40]].concat();
    assert_eq!(s.rejects(35, &two).await, 32);
    assert!(s.rig.updates(0).await.is_empty(), "the PCF was asked");

    // 5GSM capability, then nothing about QoS.
    let (status, n1) = s.asks(36, &[0x28, 1, 0]).await;
    assert_eq!((status, n1[3]), (200, COMMAND));
    assert!(s.asked(1).await.is_null());
    s.confirmed().await;

    let wrong = [&[0x59, 84][..], &rule_ie(qri, &[0x40])].concat();
    let (status, n1) = s.asks(37, &wrong).await;
    assert_eq!((status, n1[2], n1[3]), (200, 37, COMMAND));
    assert!(n1.windows(4).any(|w| w == [qri, 0, 1, 0x40]), "{n1:02x?}");
    assert!(s.rules().is_empty() && s.qfis().is_empty());
    let updates = s.rig.updates(3).await;
    assert_eq!(updates[2]["ruleReports"][0]["pccRuleIds"], json!(["A"]));

    make_emergency(&s);
    assert_eq!(s.rejects(38, &create(0)).await, 31);
    s.end().await;
}

fn make_emergency(s: &Session) {
    cancel_gsm_timer_for_test(&s.rig.reference);
    crate::session_modification::update_binding(&s.rig.reference, |b| b.emergency = true);
}
