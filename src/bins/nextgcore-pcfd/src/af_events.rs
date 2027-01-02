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
//! - `QOS_NOTIF` (#2875, §4.2.5.4) is a rule whose guaranteed rate the NG-RAN does not
//!   keep, or keeps again. The SMF says so for the rules that have `qnc`, with the trigger
//!   of the same name (TS 29.512 §4.2.4.20).
//!
//! These go only to the AF that owns the app session the rule was made for.
//! `ACCESS_TYPE_CHANGE` and `PLMN_CHG` (#2876, §4.2.5.2) go to each AF on the PDU session
//! that subscribed, and what is known already is in the answer to the subscription.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Value};

use crate::context::{pcf_self, AccessType, PcfApp, PcfSess};
use crate::npcf_handler::{is_gbr_5qi, med_comp_n_of, AfPccRule};
use crate::sbi_path::RuleReport;

pub const SUCCESS: &str = "SUCCESSFUL_RESOURCES_ALLOCATION";
pub const FAILURE: &str = "FAILED_RESOURCES_ALLOCATION";
const QOS_NOTIF: &str = "QOS_NOTIF";
const ACCESS_TYPE_CHANGE: &str = "ACCESS_TYPE_CHANGE";
const PLMN_CHG: &str = "PLMN_CHG";
/// The events this PCF reports.
const REPORTED: [&str; 6] = [
    SUCCESS,
    FAILURE,
    "QOS_MONITORING",
    QOS_NOTIF,
    ACCESS_TYPE_CHANGE,
    PLMN_CHG,
];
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
    if !rules.is_empty() {
        tell(sess_id, &[event], |app, sess| {
            notification(app, event, rules).or_else(|| path_lost(app, sess, rules))
        });
    }
}

/// #3866, TS 29.514 §4.2.5.10: the notification that the signalling path is lost, for an `app`
/// that subscribed to its state and has no rule of its own for it. Its path is the rules of
/// `sess` for signalling, whoever they are from; `None` when none of `rules` is one that went.
fn path_lost(app: &PcfApp, sess: &PcfSess, rules: &[(String, bool)]) -> Option<Value> {
    let component = crate::ims::path_component(app)?;
    let mut of_afs = sess.af_pcc_rules.iter().filter(|r| r.signalling);
    if of_afs.any(|r| app.pcc_rule_ids.contains(&r.pcc_rule_id)) {
        return None;
    }
    let carries_signalling = |id: &String| {
        let it = |r: &AfPccRule| r.pcc_rule_id == *id && r.signalling;
        sess.af_pcc_rules.iter().any(it)
            || sess.rule_status.five_qi(id) == Some(crate::ims::SIGNALLING_5QI)
    };
    let lost = |(id, active): &(String, bool)| !active && carries_signalling(id);
    let flows = json!([{ "medCompN": component }]);
    rules.iter().any(lost).then(|| {
        json!({
            "evSubsUri": subscription_uri(app),
            "evNotifs": [{ "event": FAILURE, "flows": flows }],
            "failedResourcAllocReports": [{ "mcResourcStatus": "INACTIVE", "flows": flows }],
        })
    })
}

/// Send what `body` makes to each AF on `sess_id` that subscribed to one of `events`.
fn tell(sess_id: u64, events: &[&str], body: impl Fn(&PcfApp, &PcfSess) -> Option<Value>) {
    let found: Option<(PcfSess, Vec<PcfApp>)> = pcf_self().read().ok().and_then(|ctx| {
        let sess = ctx.sess_find_by_id(sess_id)?;
        let apps = sess.app_ids.iter().filter_map(|id| ctx.app_find_by_id(*id));
        let apps = apps.collect();
        Some((sess, apps))
    });
    let Some((sess, apps)) = found else {
        return;
    };
    let subscribed = |app: &&PcfApp| events.iter().any(|e| app.subscribed_to(e));
    for app in apps.iter().filter(subscribed) {
        let Some(body) = body(app, &sess) else {
            continue;
        };
        match app.events_notif_uri() {
            Some(uri) => {
                crate::sbi_path::pcf_sbi_send_af_events_notification(uri, app, body);
            }
            None => log::warn!(
                "App session {}: {events:?}, but no notification URI",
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
            .filter_map(|(id, _)| med_comp_n_of(id))
            .collect();
        comps.iter().map(|n| json!({ "medCompN": n })).collect()
    };
    let mut entry = json!({ "event": event });
    let mut body = json!({
        "evSubsUri": subscription_uri(app),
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
        // The lost signalling path is named in the event too (§4.2.5.10).
        let gone = flows(&|active| !active);
        let path = crate::ims::path_component(app).map(|n| json!({ "medCompN": n }));
        if let Some(path) = path.filter(|p| gone.contains(p)) {
            entry["flows"] = json!([path]);
        }
    } else if !all {
        entry["flows"] = json!(flows(&|_| true));
    }
    body["evNotifs"] = json!([entry]);
    Some(body)
}

fn subscription_uri(app: &PcfApp) -> String {
    let id = &app.app_session_id;
    crate::sbi_path::pcf_resource_uri(&format!(
        "/npcf-policyauthorization/v1/app-sessions/{id}/events-subscription"
    ))
}

/// A log line for each event of `subsc` that this PCF does not report: the AF is not told
/// (TS 29.514 has no answer for it).
pub(crate) fn log_not_reported(subsc: &Value) {
    let events = subsc["events"].as_array().into_iter().flatten();
    let events = events.filter_map(|e| e["event"].as_str());
    let events: Vec<&str> = events.filter(|e| !REPORTED.contains(e)).collect();
    if !events.is_empty() {
        log::warn!("an AF subscribes to {events:?}, which this PCF does not report");
    }
}

/// #2875: ask for the notification of the GBR rules of `app` as long as it is subscribed to
/// [`QOS_NOTIF`]. True when the SMF has to be told.
pub(crate) fn refresh_qnc(app: &PcfApp, sess: &mut PcfSess) -> bool {
    let wanted = app.subscribed_to(QOS_NOTIF);
    let mut changed = false;
    for rule in &mut sess.af_pcc_rules {
        let qos = &mut rule.qos_data;
        let want = wanted && is_gbr_5qi(qos.five_qi);
        if app.pcc_rule_ids.contains(&rule.pcc_rule_id) && qos.qnc.unwrap_or(false) != want {
            qos.qnc = Some(want);
            changed = true;
        }
    }
    changed
}

/// #2875: the SMF's `qncReports`, each to the AFs whose rules it names.
pub(crate) fn qos_notified(sess_id: u64, reports: Option<&Value>) {
    let reports: Vec<(&str, Vec<&str>)> = (reports.and_then(Value::as_array).into_iter().flatten())
        .filter_map(|r| {
            // The one-way values need ExtQoSR19, which is not agreed with an AF.
            let kind = match r["notifType"].as_str()? {
                "GUARANTEED" => "GUARANTEED",
                "NOT_GUARANTEED" | "NOT_GUARANTEED_UL" | "NOT_GUARANTEED_DL" => "NOT_GUARANTEED",
                _ => return None,
            };
            let rules = r["refPccRuleIds"].as_array()?;
            Some((kind, rules.iter().filter_map(Value::as_str).collect()))
        })
        .collect();
    tell(sess_id, &[QOS_NOTIF], |app, _| {
        let own = |(kind, rules): &(&str, Vec<&str>)| {
            let named = |id: &&String| rules.contains(&id.as_str());
            let own: Vec<&String> = app.pcc_rule_ids.iter().filter(named).collect();
            let mut report = json!({ "notifType": kind });
            if own.len() < app.pcc_rule_ids.len() {
                let comps: BTreeSet<u32> = own.iter().filter_map(|id| med_comp_n_of(id)).collect();
                let flows = comps.iter().map(|n| json!({ "medCompN": n }));
                report["flows"] = flows.collect();
            }
            (!own.is_empty()).then_some(report)
        };
        let reports: Vec<Value> = reports.iter().filter_map(own).collect();
        (!reports.is_empty()).then(|| {
            json!({
                "evSubsUri": subscription_uri(app),
                "evNotifs": [{ "event": QOS_NOTIF }],
                "qncReports": reports,
            })
        })
    });
}

/// The `ratType` of an SM policy request.
pub(crate) fn rat_type(request: &Value) -> Option<String> {
    request["ratType"].as_str().map(str::to_string)
}

/// The `servingNetwork` of an SM policy request, if it is a `PlmnIdNid`.
pub(crate) fn serving_network(request: &Value) -> Option<Value> {
    let plmn = &request["servingNetwork"];
    let whole = plmn["mcc"].is_string() && plmn["mnc"].is_string();
    whole.then(|| plmn.clone())
}

/// #2876: keep the RAT type and the serving network of an SM policy `update`, and tell the
/// AFs when the access type, which is stored already, or the serving network is not the one
/// of `before`, the session before the update. The first value heard of counts as a change:
/// no AF was given one until then.
pub(crate) fn access_reported(before: &PcfSess, update: &Value) {
    let after = pcf_self().read().ok().and_then(|ctx| {
        ctx.sess_modify(before.id, |sess| {
            // The RAT type is that of one access.
            if update["ratType"].is_string() || sess.access_type != before.access_type {
                sess.rat_type = rat_type(update);
            }
            if let Some(plmn) = serving_network(update) {
                sess.serving_network = Some(plmn);
            }
            sess.clone()
        })
    });
    let Some(after) = after else {
        return;
    };
    let mut events = Vec::new();
    if after.access_type != before.access_type {
        events.push(ACCESS_TYPE_CHANGE);
    }
    if after.serving_network != before.serving_network {
        events.push(PLMN_CHG);
    }
    if !events.is_empty() {
        tell(before.id, &events, |app, sess| {
            access_events(app, sess, &events)
        });
    }
}

/// The notification of those of `events` that `app` subscribed to and `sess` knows about.
fn access_events(app: &PcfApp, sess: &PcfSess, events: &[&str]) -> Option<Value> {
    let mut body = json!({});
    let mut met = Vec::new();
    for event in events.iter().filter(|e| app.subscribed_to(e)) {
        match (*event, sess.access_type, &sess.serving_network) {
            (ACCESS_TYPE_CHANGE, Some(access), _) => {
                body["accessType"] = json!(match access {
                    AccessType::ThreeGppAccess => "3GPP_ACCESS",
                    AccessType::NonThreeGppAccess => "NON_3GPP_ACCESS",
                });
                if let Some(rat) = &sess.rat_type {
                    body["ratType"] = json!(rat);
                }
            }
            (PLMN_CHG, _, Some(plmn)) => body["plmnId"] = plmn.clone(),
            _ => continue,
        }
        met.push(json!({ "event": event }));
    }
    body["evSubsUri"] = json!(subscription_uri(app));
    body["evNotifs"] = json!(met);
    (!met.is_empty()).then_some(body)
}

/// #2876: what `app` subscribed to and is known already, for the answer to its request.
pub(crate) fn already_met(app: &PcfApp, sess: &PcfSess) -> Option<Value> {
    access_events(app, sess, &[ACCESS_TYPE_CHANGE, PLMN_CHG])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::npcf_handler::{media_components_to_pcc, AscReqData, MediaComponent};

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

    /// #3866: the path of an AF with rules for its own signalling flows is these rules, and not
    /// those of another AF.
    #[test]
    fn a_signalling_rule_of_its_own_is_the_path_3866() {
        let flows = json!({ "1": { "fNum": 1, "flowUsage": "AF_SIGNALLING" } });
        let mut app = PcfApp::new(1, 1);
        app.pa_features = 0x10;
        app.service_info = Some(json!({ "medComponents": {
            "0": { "medCompN": 0, "medSubComps": flows } } }));
        let mut sess = PcfSess::new(1, 1, 5);
        let asc = AscReqData {
            med_components: vec![MediaComponent::default()],
            ..Default::default()
        };
        for of_app in [1, 2] {
            sess.af_pcc_rules
                .extend(media_components_to_pcc(&asc, &sess, of_app));
        }
        for rule in &mut sess.af_pcc_rules {
            rule.signalling = true;
        }
        let lost = [("PccRule-af-5-2-0".to_string(), false)];
        assert!(path_lost(&app, &sess, &lost).is_some());
        app.pcc_rule_ids = vec!["PccRule-af-5-1-0".into()];
        assert_eq!(path_lost(&app, &sess, &lost), None);
    }
}
