//! #3156: QoS notification control (TS 23.501 §5.7.2.4, TS 29.512 §4.2.4.20).
//!
//! The NG-RAN says that it can no longer keep the QoS of a GBR flow, or can again
//! (`PDU_RES_NTY`), when the flow's profile asks for that ([`crate::qos_flow::Binding::qnc`]).
//! The PCF is told for the PCC rules on the flow, when it provisioned `QOS_NOTIF`.
//!
//! A flow that a target NG-RAN takes in a handover counts as guaranteed again, and the PCF
//! is told so unless the target says otherwise within [`after_handover_wait`] (§5.7.2.4.1a).
//!
//! Alternative QoS profiles are not sent to the NG-RAN, so no `altQosParamId` is reported.

use std::collections::BTreeMap;
use std::time::Duration;

use serde_json::{json, Value};

use crate::context::PolicyBinding;
use crate::{lookup_policy_binding, n2_transfer, session_modification, spawn_pcf_update};

/// How long a target NG-RAN has to say that it cannot keep a flow's QoS either:
/// `SMF_QOS_AFTER_HANDOVER_SECS`, 5 s by default.
fn after_handover_wait() -> Duration {
    if cfg!(test) {
        return Duration::from_millis(100);
    }
    let set = std::env::var("SMF_QOS_AFTER_HANDOVER_SECS").ok();
    Duration::from_secs(set.and_then(|v| v.trim().parse().ok()).unwrap_or(5))
}

/// Take the `PDUSessionResourceNotifyTransfer` of an SM context: tell the PCF, and take out the
/// flows that the NG-RAN released.
pub(crate) fn from_ran(
    sm_context_ref: &str,
    transfer: &[u8],
) -> Result<(), n2_transfer::TransferError> {
    let said = n2_transfer::parse_notify_transfer(transfer)?;
    let Some(binding) = lookup_policy_binding(sm_context_ref) else {
        return Ok(());
    };
    let (gone, unknown): (Vec<u8>, Vec<u8>) =
        (said.released.iter()).partition(|qfi| binding.qos_flows.iter().any(|f| f.qfi == **qfi));
    if !unknown.is_empty() {
        log::warn!(
            "ref={sm_context_ref}: the NG-RAN released the QoS flows {unknown:?}, which are not \
             among those of a PCC rule; the session is unchanged"
        );
    }
    let mut news: BTreeMap<u8, bool> = BTreeMap::new();
    for (qfi, guaranteed) in said.notified {
        let asked = |f: &crate::qos_flow::QosFlow| f.qfi == qfi && f.binding.qnc;
        if gone.contains(&qfi) {
            continue;
        }
        if binding.qos_flows.iter().any(asked) {
            news.insert(qfi, guaranteed);
        } else {
            log::warn!("ref={sm_context_ref}: QoS notification for QFI {qfi}, not asked for");
        }
    }
    session_modification::not_taken_by_ran(sm_context_ref, gone);
    tell_pcf(sm_context_ref, &news);
    Ok(())
}

/// The UE is on another NG-RAN node, which took the session's flows.
pub(crate) fn after_handover(sm_context_ref: &str) {
    let Some(binding) = lookup_policy_binding(sm_context_ref) else {
        return;
    };
    let before = binding.qos_not_guaranteed;
    if before.is_empty() {
        return;
    }
    let r = sm_context_ref.to_string();
    tokio::spawn(async move {
        tokio::time::sleep(after_handover_wait()).await;
        let Some(now) = lookup_policy_binding(&r) else {
            return;
        };
        let again = now.qos_not_guaranteed.iter();
        let again = again.filter(|(qfi, count)| before.get(*qfi) == Some(*count));
        tell_pcf(&r, &again.map(|(qfi, _)| (*qfi, true)).collect());
    });
}

/// Record whether the QoS of these flows is guaranteed, and report it.
fn tell_pcf(sm_context_ref: &str, news: &BTreeMap<u8, bool>) {
    if news.is_empty() {
        return;
    }
    log::info!("ref={sm_context_ref}: QoS flows with their QoS guaranteed or not: {news:?}");
    let changed = session_modification::update_binding(sm_context_ref, |b| {
        for (qfi, guaranteed) in news {
            if *guaranteed {
                b.qos_not_guaranteed.remove(qfi);
            } else {
                *b.qos_not_guaranteed.entry(*qfi).or_default() += 1;
            }
        }
    });
    let Some(binding) = changed else {
        return;
    };
    let provisioned = &binding.pcc_decisions.policy_ctrl_req_triggers;
    let Some(association) = binding.sm_policy() else {
        return;
    };
    if !provisioned.iter().any(|t| t == "QOS_NOTIF") {
        log::info!("ref={sm_context_ref}: the PCF did not ask for QOS_NOTIF");
        return;
    }
    let qfis: Vec<u8> = news.keys().copied().collect();
    // Made again for each attempt: a report sent late says what is true then.
    let body = move |b: &PolicyBinding| report(b, &qfis);
    spawn_pcf_update(sm_context_ref, association, "QoS notification", body);
}

/// The Npcf_SMPolicyControl_Update for the PCC rules on the flows `qfis`; `None` without any.
/// A rule with a content version is in a report of its own version (§4.2.4.20).
fn report(binding: &PolicyBinding, qfis: &[u8]) -> Option<Value> {
    let mut reports: BTreeMap<(bool, Option<u64>), Vec<&str>> = BTreeMap::new();
    for rule in &binding.pcc_sdf {
        let Some(on) = rule.flow.filter(|f| qfis.contains(&f.qfi)) else {
            continue;
        };
        let held = binding.pcc_decisions.pcc_rules.get(&rule.rule_id);
        let version = held.and_then(|r| r["contVer"].as_u64());
        let guaranteed = !binding.qos_not_guaranteed.contains_key(&on.qfi);
        let same = reports.entry((guaranteed, version)).or_default();
        same.push(&rule.rule_id);
    }
    let reports: Vec<Value> = reports
        .into_iter()
        .map(|((guaranteed, version), rules)| {
            let kind = ["NOT_GUARANTEED", "GUARANTEED"][usize::from(guaranteed)];
            let mut report = json!({ "refPccRuleIds": rules, "notifType": kind });
            if let Some(version) = version {
                report["contVer"] = json!(version);
            }
            report
        })
        .collect();
    (!reports.is_empty())
        .then(|| json!({ "repPolicyCtrlReqTriggers": ["QOS_NOTIF"], "qncReports": reports }))
}
