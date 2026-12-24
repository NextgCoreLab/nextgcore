//! #2845: what became of the resources an AF asked for, told to the AF when the SMF
//! says so (TS 29.514 §4.2.5.8).
//!
//! - `SUCCESSFUL_RESOURCES_ALLOCATION` is the SMF's word. The PCF asks for it with the
//!   trigger `SUCC_RES_ALLO` and `lastReqRuleData` (TS 29.512 §4.2.6.5.5), for the
//!   rules of the AFs that subscribed to it, and the SMF reports each rule in an
//!   Update. That a rule was authorised, or sent, or taken by the SMF, says nothing
//!   about its resources.
//! - `FAILED_RESOURCES_ALLOCATION` is a rule the SMF reports it does not enforce, in an
//!   Update or in its answer to an UpdateNotify, or a decision it did not take.
//!
//! An event goes only to the AF that owns the app session the rule was made for.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Value};

use crate::context::{pcf_self, PcfApp, PcfSess};
use crate::sbi_path::RuleReport;

pub const SUCCESS: &str = "SUCCESSFUL_RESOURCES_ALLOCATION";
pub const FAILURE: &str = "FAILED_RESOURCES_ALLOCATION";
/// The policy control request trigger, and the `reqData` value.
const SUCC_RES_ALLO: &str = "SUCC_RES_ALLO";

/// What is still open about the AF's PCC rules of one SM policy.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct AfOutcomes {
    /// Counts the changes of rules, to tell two changes of one rule apart.
    #[serde(default)]
    changes: u64,
    /// The rules whose last change the SMF has not taken yet, with that change.
    #[serde(default)]
    unsent: BTreeMap<String, u64>,
    /// The rules whose allocation has not been confirmed since their last change, and
    /// whether the SMF was asked about them since.
    #[serde(default)]
    awaited: BTreeMap<String, bool>,
    /// The rules of the AFs subscribed to [`SUCCESS`].
    #[serde(default)]
    wanted: BTreeSet<String>,
    /// `SUCC_RES_ALLO` has been among the triggers, so the list is always stated.
    #[serde(default)]
    trigger_provisioned: bool,
}

impl AfOutcomes {
    /// The PCC rule was installed or changed.
    pub fn changed(&mut self, pcc_rule_id: &str) {
        self.changes += 1;
        self.unsent.insert(pcc_rule_id.to_string(), self.changes);
        self.awaited.insert(pcc_rule_id.to_string(), false);
    }

    /// The PCC rule is gone.
    pub fn forget(&mut self, pcc_rule_id: &str) {
        self.unsent.remove(pcc_rule_id);
        self.awaited.remove(pcc_rule_id);
        self.wanted.remove(pcc_rule_id);
    }

    /// Whether the AF of `pcc_rule_ids` wants to know of their allocation. True when
    /// the SMF now has to be asked about one.
    pub fn want(&mut self, pcc_rule_ids: &[String], wanted: bool) -> bool {
        let mut ask = false;
        for id in pcc_rule_ids {
            if !wanted {
                self.wanted.remove(id);
            } else if self.wanted.insert(id.clone()) {
                ask |= self.awaited.contains_key(id);
            }
        }
        self.trigger_provisioned |= !self.wanted.is_empty();
        ask
    }

    /// `triggers`, the SM policy's own, with `SUCC_RES_ALLO` while an AF wants it.
    pub fn add_trigger(&self, triggers: &mut Vec<String>) {
        triggers.retain(|t| t != SUCC_RES_ALLO);
        if !self.wanted.is_empty() {
            triggers.push(SUCC_RES_ALLO.to_string());
        }
    }

    pub fn trigger_provisioned(&self) -> bool {
        self.trigger_provisioned
    }

    /// The changes a notify about to be sent states.
    pub fn unsent(&self) -> BTreeMap<String, u64> {
        self.unsent.clone()
    }

    /// The SMF has answered the notify that stated `sent`: these are settled. Returns
    /// those not changed again since.
    pub fn settle(&mut self, sent: &BTreeMap<String, u64>) -> Vec<String> {
        let settled: Vec<String> = sent
            .iter()
            .filter(|(id, change)| self.unsent.get(*id) == Some(change))
            .map(|(id, _)| id.clone())
            .collect();
        for id in &settled {
            self.unsent.remove(id);
        }
        settled
    }

    /// The rules in `reports` that are allocated and that an AF waits for. One reported
    /// again, or before it was asked about as it now is, is not among them.
    fn allocated(&mut self, reports: &[RuleReport]) -> Vec<String> {
        let mut out = Vec::new();
        for id in reports
            .iter()
            .filter(|r| r.rule_status == "ACTIVE" && r.failure_code.is_none())
            .flat_map(|r| &r.pcc_rule_ids)
        {
            if self.wanted.contains(id) && self.awaited.get(id) == Some(&true) {
                self.awaited.remove(id);
                out.push(id.clone());
            }
        }
        out
    }
}

/// Ask in `decision`, about to be sent for `sess`, whether the resources of the rules
/// an AF waits for are allocated. A rule the SMF does not hold, or refused, is not
/// asked about.
pub(crate) fn ask(sess: &mut PcfSess, decision: &mut Value) {
    let status = &sess.rule_status;
    let outcomes = &mut sess.af_outcomes;
    let mut rules = Vec::new();
    for (id, asked) in outcomes.awaited.iter_mut() {
        if outcomes.wanted.contains(id) && status.was_sent(id) && status.failed(id).is_none() {
            *asked = true;
            rules.push(id.clone());
        }
    }
    if !rules.is_empty() {
        decision["lastReqRuleData"] =
            json!([{ "reqData": [SUCC_RES_ALLO], "refPccRuleIds": rules }]);
    }
}

/// The rules of `reports` that the SMF newly reports it does not enforce, with whether
/// it still enforces them as they were. `status` is the record before `reports`.
pub(crate) fn newly_failed(
    status: &crate::rule_status::RuleStatus,
    reports: &[RuleReport],
) -> Vec<(String, bool)> {
    let mut out: Vec<(String, bool)> = Vec::new();
    for r in reports {
        let active = r.rule_status == "ACTIVE";
        if active && r.failure_code.is_none() {
            continue;
        }
        for id in &r.pcc_rule_ids {
            let known = status
                .failed(id)
                .is_some_and(|f| f.rule_status == r.rule_status);
            if status.was_sent(id) && !known && !out.iter().any(|(o, _)| o == id) {
                out.push((id.clone(), active));
            }
        }
    }
    out
}

/// The SMF's `reports` in an Update with the trigger `SUCC_RES_ALLO`: tell the AFs
/// whose rules are allocated.
pub(crate) fn allocation_reported(sess_id: u64, triggers: &[String], reports: &[RuleReport]) {
    if !triggers.iter().any(|t| t == SUCC_RES_ALLO) {
        return;
    }
    let allocated = pcf_self()
        .read()
        .ok()
        .and_then(|ctx| ctx.sess_modify(sess_id, |sess| sess.af_outcomes.allocated(reports)));
    let rules: Vec<_> = allocated
        .unwrap_or_default()
        .into_iter()
        .map(|id| (id, true))
        .collect();
    tell_afs(sess_id, SUCCESS, &rules);
}

/// The PCC rules `failed` of `sess_id` are not enforced as asked; with each, whether
/// the rule is still in force as it was.
pub(crate) fn allocation_failed(sess_id: u64, failed: &[(String, bool)]) {
    tell_afs(sess_id, FAILURE, failed);
}

/// Send `event` about `rules` to each AF that owns one of them and subscribed to it.
fn tell_afs(sess_id: u64, event: &str, rules: &[(String, bool)]) {
    if rules.is_empty() {
        return;
    }
    let apps: Vec<PcfApp> = pcf_self()
        .read()
        .ok()
        .and_then(|ctx| {
            let sess = ctx.sess_find_by_id(sess_id)?;
            Some(
                sess.app_ids
                    .iter()
                    .filter_map(|id| ctx.app_find_by_id(*id))
                    .collect(),
            )
        })
        .unwrap_or_default();
    for app in apps.iter().filter(|app| app.subscribed_to(event)) {
        let Some(body) = notification(app, event, rules) else {
            continue;
        };
        match app.events_notif_uri() {
            Some(uri) => {
                crate::sbi_path::pcf_sbi_send_af_events_notification(uri, body);
            }
            None => log::warn!(
                "App session {}: {event}, but no notification URI",
                app.app_session_id
            ),
        }
    }
}

/// The `EventsNotification` of `event` for `app`, about those of `rules` that are its
/// own; `None` when none is.
fn notification(app: &PcfApp, event: &str, rules: &[(String, bool)]) -> Option<Value> {
    let own: Vec<&(String, bool)> = rules
        .iter()
        .filter(|(id, _)| app.pcc_rule_ids.contains(id))
        .collect();
    if own.is_empty() {
        return None;
    }
    // "(if not all the flows are affected) the identification of the related media
    // components in the "flows" attribute" (§4.2.5.8).
    let all = app
        .pcc_rule_ids
        .iter()
        .all(|id| own.iter().any(|(o, _)| o == id));
    let flows = |of: &dyn Fn(bool) -> bool| -> Vec<Value> {
        let comps: BTreeSet<u32> = own
            .iter()
            .filter(|(_, active)| of(*active))
            .filter_map(|(id, _)| id.rsplit('-').next()?.parse().ok())
            .collect();
        comps.iter().map(|n| json!({ "medCompN": n })).collect()
    };
    let mut entry = json!({ "event": event });
    let mut body = json!({
        "evSubsUri": format!(
            "/npcf-policyauthorization/v1/app-sessions/{}/events-subscription",
            app.app_session_id
        ),
    });
    if event == FAILURE {
        let statuses: Vec<(bool, &str)> = [(false, "INACTIVE"), (true, "ACTIVE")]
            .into_iter()
            .filter(|(active, _)| own.iter().any(|(_, a)| a == active))
            .collect();
        let reports: Vec<Value> = statuses
            .iter()
            .map(|(active, status)| {
                let mut report = json!({ "mcResourcStatus": status });
                if !all || statuses.len() > 1 {
                    report["flows"] = json!(flows(&|a| a == *active));
                }
                report
            })
            .collect();
        body["failedResourcAllocReports"] = json!(reports);
    } else if !all {
        entry["flows"] = json!(flows(&|_| true));
    }
    body["evNotifs"] = json!([entry]);
    Some(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(id: &str, status: &str, code: Option<&str>) -> RuleReport {
        RuleReport {
            pcc_rule_ids: vec![id.to_string()],
            rule_status: status.to_string(),
            failure_code: code.map(str::to_string),
        }
    }

    /// A change made while a notify is under way is not settled by its answer, and a
    /// report counts once, only for the rule as the SMF was last asked about it.
    #[test]
    fn a_later_change_is_neither_settled_nor_confirmed_by_an_earlier_one_2845() {
        let mut o = AfOutcomes::default();
        o.changed("r-1");
        o.want(&["r-1".to_string()], true);
        let sent = o.unsent();
        o.awaited.insert("r-1".to_string(), true);
        o.changed("r-1");
        assert!(o.settle(&sent).is_empty());
        let ok = [report("r-1", "ACTIVE", None)];
        assert!(o.allocated(&ok).is_empty(), "about the earlier version");
        o.awaited.insert("r-1".to_string(), true);
        let kept = [report("r-1", "ACTIVE", Some("NO_QOS_FLOW_BOUND"))];
        assert!(o.allocated(&kept).is_empty(), "the change failed");
        assert_eq!(o.allocated(&ok), ["r-1"]);
        assert!(o.allocated(&ok).is_empty(), "reported again");
        assert_eq!(o.settle(&o.unsent()), ["r-1"]);
    }

    /// The flows are named when the event is not about all of them, and never those of
    /// another app session.
    #[test]
    fn an_event_names_the_flows_it_is_about_2845() {
        let mut app = PcfApp::new(1, 1);
        app.pcc_rule_ids = vec!["PccRule-af-5-1-1".into(), "PccRule-af-5-1-2".into()];
        let rule = |n: u32, active| (format!("PccRule-af-5-1-{n}"), active);
        let other = ("PccRule-af-5-2-1".to_string(), false);
        assert_eq!(
            notification(&app, SUCCESS, std::slice::from_ref(&other)),
            None
        );
        let n = notification(&app, SUCCESS, &[rule(1, true), rule(2, true)]).unwrap();
        assert_eq!(n["evNotifs"], json!([{ "event": SUCCESS }]));
        let n = notification(&app, SUCCESS, &[rule(2, true), other.clone()]).unwrap();
        assert_eq!(
            n["evNotifs"],
            json!([{ "event": SUCCESS, "flows": [{ "medCompN": 2 }] }])
        );
        let n = notification(&app, FAILURE, &[rule(1, false), rule(2, false)]).unwrap();
        assert_eq!(n["evNotifs"], json!([{ "event": FAILURE }]));
        assert_eq!(
            n["failedResourcAllocReports"],
            json!([{ "mcResourcStatus": "INACTIVE" }])
        );
        let n = notification(&app, FAILURE, &[rule(1, false), rule(2, true)]).unwrap();
        assert_eq!(
            n["failedResourcAllocReports"],
            json!([
                { "mcResourcStatus": "INACTIVE", "flows": [{ "medCompN": 1 }] },
                { "mcResourcStatus": "ACTIVE", "flows": [{ "medCompN": 2 }] },
            ])
        );
    }
}
