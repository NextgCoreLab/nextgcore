//! QoS notification control (#3156): what the NG-RAN says of a flow reaches the PCF.

use super::qos_flows::{modified, own, Session};
use super::*;
use nextgcore_ngap_gen::generated as g;
use serde_json::{json, Value};

/// A PDUSessionResourceNotifyTransfer: these flows are fulfilled or not, those are released.
fn notify(flows: &[(u8, bool)], released: &[u8]) -> Vec<u8> {
    let item = |(qfi, fulfilled): &(u8, bool)| g::QosFlowNotifyItem {
        qos_flow_identifier: g::QosFlowIdentifier(*qfi),
        notification_cause: g::NotificationCause(match fulfilled {
            true => g::NotificationCause::FULFILLED,
            false => g::NotificationCause::NOT_FULFILLED,
        }),
        ie_extensions: None,
    };
    let list: Vec<_> = flows.iter().map(item).collect();
    nextgcore_ngap_gen::encode_contained(&g::PDUSessionResourceNotifyTransfer {
        qos_flow_notify_list: (!list.is_empty()).then_some(g::QosFlowNotifyList(list)),
        qos_flow_released_list: super::qos_flows::failed(released),
        ie_extensions: None,
    })
    .unwrap()
}

/// [`own`] with a guaranteed rate and `qnc`, from a PCF that asks for QOS_NOTIF.
fn watched(id: &str, precedence: u32, more: Value) -> Value {
    let qos = json!({ "gbrDl": "1 Mbps", "gbrUl": "1 Mbps", "qnc": true });
    let mut decision = own(id, precedence, "DOWNLINK", 1, qos);
    decision["policyCtrlReqTriggers"] = json!(["QOS_NOTIF"]);
    policy::merge_patch(&mut decision, &more);
    decision
}

fn told(kind: &str, rules: &[&str]) -> Value {
    json!({
        "repPolicyCtrlReqTriggers": ["QOS_NOTIF"],
        "qncReports": [{ "refPccRuleIds": rules, "notifType": kind }],
    })
}

/// The NG-RAN is asked to notify, and the PCF hears of each rule on the flow, both ways, also
/// when it is overloaded at first. A flow it has not asked about, or that the session does not
/// have, is not reported.
#[tokio::test]
async fn the_pcf_hears_of_a_flow_without_its_qos_3156() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let s = Session::with_busy_pcf(56, 1).await;
    let (_, _, _, n2) = s.notify(watched("A", 101, json!({}))).await;
    let a = s.qfis()[0];
    let (flows, _) = modified(&n2);
    let (_, profile) = flows.iter().find(|(q, _)| *q == a).expect("the flow");
    let gbr = profile.gbr_qos_information.as_ref().expect("GBR");
    let requested = g::NotificationControl::NOTIFICATION_REQUESTED;
    let control = gbr.notification_control.as_ref().map(|c| c.0);
    assert_eq!(control, Some(requested));
    s.notify(watched("B", 102, json!({}))).await;
    assert_eq!(s.qfis(), [a], "one flow");
    s.notify(own("C", 103, "DOWNLINK", 2, json!({ "gbrDl": "1 Mbps" })))
        .await;
    let c = *s.qfis().last().unwrap();
    assert_ne!(a, c);

    let lost = notify(&[(a, false), (c, false), (60, false)], &[]);
    // By hand (aligned PER): one flow, QFI 1, not fulfilled.
    assert_eq!(notify(&[(1, false)], &[]), [0x40, 0, 0x28]);
    assert_eq!(s.ran_sends("PDU_RES_NTY", &lost).await, 200);
    let not = told("NOT_GUARANTEED", &["A", "B"]);
    assert_eq!(s.rig.updates(2).await, [not.clone(), not]);
    assert_eq!(
        s.ran_sends("PDU_RES_NTY", &notify(&[(a, true)], &[])).await,
        200
    );
    let updates = s.rig.updates(3).await;
    assert_eq!(updates[2..], [told("GUARANTEED", &["A", "B"])]);
    assert!(s.rig.binding().qos_not_guaranteed.is_empty());
    s.end().await;
}

/// A rule with a content version is reported with it, and a PCF that did not ask for QOS_NOTIF
/// is told nothing.
#[tokio::test]
async fn a_report_has_the_version_of_the_rule_3156() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let s = Session::new(57).await;
    let version = json!({ "pccRules": { "A": { "contVer": 7 } } });
    s.notify(watched("A", 101, version)).await;
    s.notify(watched("B", 102, json!({}))).await;
    let a = s.qfis()[0];
    s.ran_sends("PDU_RES_NTY", &notify(&[(a, false)], &[]))
        .await;
    let expected = json!([
        { "refPccRuleIds": ["B"], "notifType": "NOT_GUARANTEED" },
        { "refPccRuleIds": ["A"], "notifType": "NOT_GUARANTEED", "contVer": 7 },
    ]);
    assert_eq!(s.rig.updates(1).await[0]["qncReports"], expected);

    let quiet = json!({ "policyCtrlReqTriggers": ["SE_AMBR_CH"] });
    assert_eq!(s.rig.notify(quiet).await.0, 204);
    s.ran_sends("PDU_RES_NTY", &notify(&[(a, true)], &[])).await;
    assert_eq!(s.rig.updates(1).await.len(), 1);
    s.end().await;
}

/// A transfer that cannot be read is refused, and one that is missing. A flow that the NG-RAN
/// released is gone, with its rule; one the session does not have changes nothing.
#[tokio::test]
async fn a_flow_the_ng_ran_releases_is_gone_3156() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let s = Session::new(58).await;
    s.notify(watched("A", 101, json!({}))).await;
    let a = s.qfis()[0];
    assert_eq!(s.ran_sends("PDU_RES_NTY", &[0xFF]).await, 403);
    let body = json!({ "n2SmInfoType": "PDU_RES_NTY" }).to_string();
    let empty = SbiRequest::post("/x/modify").with_body(body, "application/json");
    let answer = handle_sm_context_update(&s.rig.reference, &empty).await;
    assert_eq!(answer.status, 400);

    let default = s.rig.binding().qfi;
    s.ran_sends("PDU_RES_NTY", &notify(&[], &[default, 60]))
        .await;
    assert_eq!(s.rules(), ["A"]);
    s.sent.lock().unwrap().clear();
    let released = notify(&[(a, false)], &[a]);
    assert_eq!(s.ran_sends("PDU_RES_NTY", &released).await, 200);
    s.next_transfer().await;
    assert!(s.rules().is_empty() && s.qfis().is_empty());
    let updates = s.rig.updates(1).await;
    assert_eq!(updates.len(), 1, "{updates:?}");
    assert_eq!(updates[0]["ruleReports"][0]["ruleStatus"], "INACTIVE");
    s.end().await;
}

/// TS 23.501 §5.7.2.4.1a: a flow that the target of a handover takes is guaranteed again, unless
/// the target says that it is not.
#[tokio::test]
async fn a_handover_ends_the_state_of_before_3156() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let s = Session::new(59).await;
    s.notify(watched("A", 101, json!({}))).await;
    s.confirmed().await;
    let (a, default) = (s.qfis()[0], s.rig.binding().qfi);
    let lost = notify(&[(a, false)], &[]);
    s.ran_sends("PDU_RES_NTY", &lost).await;
    let switch =
        n2_transfer::golden::path_switch_request_octets((7, [10, 46, 0, 9]), &[default, a], false);
    assert_eq!(s.ran_sends("PATH_SWITCH_REQ", &switch).await, 200);
    let updates = s.rig.updates(2).await;
    let (not, again) = (told("NOT_GUARANTEED", &["A"]), told("GUARANTEED", &["A"]));
    assert_eq!(updates, [not.clone(), again]);

    s.ran_sends("PDU_RES_NTY", &lost).await;
    crate::session_modification::handed_over(&s.rig.reference, &[default, a]);
    s.ran_sends("PDU_RES_NTY", &lost).await;
    let updates = s.rig.updates(4).await;
    assert_eq!(updates[2..], [not.clone(), not]);
    assert_eq!(s.rules(), ["A"]);
    s.end().await;
}
