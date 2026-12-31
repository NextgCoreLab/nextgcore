//! #2873: usage monitoring control (TS 29.512 §4.2.6.5.3 and §4.2.4.10, feature UMC).
//!
//! The limits are in the UE's policy data in the UDR (TS 29.519): `umDataLimits` has what is
//! provisioned, `umData` what is left of it.
//!
//! - Each session a limit is for gets a threshold for its part of what is left, so that the
//!   sessions of a UE cannot use more together than there is ([`Allowance::share`]).
//! - What the SMF reports is taken off, and the answer has the next threshold. The rest is
//!   written to the UDR after the answer. Until the UDR has it, it is kept as not saved, and
//!   what is left is what the UDR has, less that. So a change made at the UDR in the
//!   meantime is not lost, and neither is what was used.
//! - When nothing is left, the traffic is stopped: for a limit of the session by one PCC rule
//!   before all others with its gate closed, for a limit of a service by the gates of its
//!   rules. When the limit starts anew, they are opened.
//!
//! A limit of a service is for the provisioned PCC rules with its monitoring key.
//!
//! [`Allowance::share`]: crate::usage_allowance::Allowance::share

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use nextgcore_sbi::constants::custom_header;
use nextgcore_sbi::message::SbiRequest;
use serde_json::{json, Map, Value};

use crate::context::{pcf_self, PcfSess};
use crate::sbi_path::{self, UdrError};
use crate::usage_allowance::{self as allowance, Allowance, Amount, Used};

/// TS 29.512 Table 5.8-1 feature 5, UMC.
pub const SM_FEATURE_UMC: u64 = 1 << 4;
/// How often limits that start, end or start anew are looked for, and what was not
/// delivered is sent again.
const ROUND: Duration = Duration::from_secs(10);
/// How many UEs a round serves at the same time.
const UES_AT_ONCE: usize = 16;

/// What usage monitoring there is for a PDU session.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct SessionUsage {
    /// The limit of the whole session.
    session_limit: Option<String>,
    /// The limit of each PCC rule that has one.
    rule_limits: BTreeMap<String, String>,
    /// The thresholds, by `umId`: the identifier of the limit.
    thresholds: BTreeMap<String, Amount>,
    /// The limits nothing is left of.
    used_up: BTreeSet<String>,
    /// `umId`s the SMF may still have, and is to forget.
    withdrawn: BTreeSet<String>,
    /// The SMF may still have the rule that stops the session, and is to forget it.
    opened: bool,
    /// The SMF is to be told, and has not confirmed.
    due: bool,
}

/// Where the usage monitoring of a session is stated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Statement {
    /// The whole decision, at the creation or for a GET.
    Whole,
    /// An UpdateNotify: what the SMF is to forget is named.
    Notify,
    /// The answer to a report.
    Answer,
}

impl SessionUsage {
    fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    fn is_stopped(&self) -> bool {
        let limit = self.session_limit.as_ref();
        limit.is_some_and(|l| self.used_up.contains(l))
    }

    fn has(&self, id: &str) -> bool {
        self.thresholds.contains_key(id) || self.used_up.contains(id) || self.withdrawn.contains(id)
    }

    /// State it in `decision`, that of the session `sess`.
    pub(crate) fn state_in(&self, decision: &mut Value, sess: &PcfSess, how: Statement) {
        let notify = how == Statement::Notify;
        for (id, threshold) in &self.thresholds {
            let mut entry = threshold.thresholds(notify);
            entry.insert("umId".to_string(), json!(id));
            decision["umDecs"][id] = Value::Object(entry);
        }
        if monitors(sess) && how != Statement::Answer {
            self.refer_in(decision, notify);
        }
        if notify {
            for id in &self.withdrawn {
                decision["umDecs"][id] = Value::Null;
            }
            // Thresholds of null stop the monitoring, and the SMF reports the rest.
            for id in self.used_up.iter().filter(|_| monitors(sess)) {
                let mut entry = Amount::default().thresholds(true);
                entry.insert("umId".to_string(), json!(id));
                decision["umDecs"][id] = Value::Object(entry);
            }
        }
        let closed = |tc: &str| json!({ "tcId": tc, "flowStatus": "DISABLED" });
        for (rule, limit) in &self.rule_limits {
            if self.used_up.contains(limit) {
                let tc = format!("TcDec-{rule}");
                decision["traffContDecs"][&tc] = closed(&tc);
            }
        }
        let rule = format!("PccRule-used-up-{}", sess.sm_policy_id);
        let tc = format!("TcDec-used-up-{}", sess.sm_policy_id);
        if self.is_stopped() {
            decision["traffContDecs"][&tc] = closed(&tc);
            decision["pccRules"][&rule] = json!({
                "pccRuleId": rule,
                // Before those of the subscription, the AFs and the UE.
                "precedence": 0,
                "flowInfos": [{
                    "flowDescription": "permit out ip from any to assigned",
                    "flowDirection": "BIDIRECTIONAL",
                    "packFiltId": format!("pf-used-up-{}", sess.sm_policy_id),
                }],
                "refTcData": [tc],
            });
        } else if self.opened && notify {
            decision["traffContDecs"][&tc] = Value::Null;
            decision["pccRules"][&rule] = Value::Null;
        }
    }

    /// The references of the session rules and of the PCC rules (`refUmData`).
    fn refer_in(&self, decision: &mut Value, notify: bool) {
        let forget = notify && !self.withdrawn.is_empty();
        let refer = |rule: &mut Value, reference: Option<Value>| match reference {
            Some(reference) => rule["refUmData"] = reference,
            None if forget => rule["refUmData"] = Value::Null,
            None => {}
        };
        let of = |v: &mut Value, map: &str| {
            let map = v.get_mut(map).and_then(Value::as_object_mut);
            map.map(std::mem::take).unwrap_or_default()
        };
        let mut session_rules = of(decision, "sessRules");
        for rule in session_rules.values_mut().filter(|r| r.is_object()) {
            refer(rule, self.session_limit.as_ref().map(|id| json!(id)));
        }
        let mut pcc_rules = of(decision, "pccRules");
        for (id, rule) in pcc_rules.iter_mut().filter(|(_, r)| r.is_object()) {
            refer(rule, self.rule_limits.get(id).map(|limit| json!([limit])));
        }
        for (map, rules) in [("sessRules", session_rules), ("pccRules", pcc_rules)] {
            if !rules.is_empty() {
                decision[map] = Value::Object(rules);
            }
        }
    }

    /// The SMF took a notify that stated `sent`.
    pub(crate) fn confirm(&mut self, sent: &Self) {
        self.withdrawn.retain(|id| !sent.withdrawn.contains(id));
        self.opened &= !sent.opened;
        let stated = |u: &Self| {
            let limits = (u.session_limit.clone(), u.rule_limits.clone());
            (limits, u.thresholds.clone(), u.used_up.clone())
        };
        if stated(self) == stated(sent) {
            self.due = false;
        }
    }

    /// The SMF refused a notify: the same again would not help.
    pub(crate) fn give_up(&mut self) {
        self.due = false;
    }

    /// Follow `limits`. `answered` when the SMF gets the result in an answer: then it has
    /// used what it had, and gets the next threshold. Whether a notify is needed.
    fn follow(&mut self, limits: &Limits, now: &Now, answered: bool) -> bool {
        let before = self.clone();
        self.session_limit.clone_from(&limits.session);
        self.rule_limits.clone_from(&limits.rules);
        let ids = limits.ids();
        self.used_up = ids
            .iter()
            .filter(|id| now.is_used_up(id))
            .cloned()
            .collect();
        self.thresholds.clear();
        if limits.monitored {
            for id in ids.iter().filter(|id| !self.used_up.contains(*id)) {
                let Some(share) = now.shares.get(id) else {
                    continue;
                };
                let held = before.thresholds.get(id);
                let held = held.filter(|h| !answered && !h.is_over(*share));
                self.thresholds.insert(id.clone(), *held.unwrap_or(share));
            }
            let of_smf = before.thresholds.keys().chain(&before.used_up);
            self.withdrawn.extend(of_smf.cloned());
            self.withdrawn.retain(|id| !ids.contains(id));
        }
        self.opened = !self.is_stopped() && (before.opened || before.is_stopped());
        let lifted = before.used_up.difference(&self.used_up).next().is_some();
        let unstated = lifted
            || self.opened
            || !self.withdrawn.is_empty()
            || self.session_limit != before.session_limit
            || self.rule_limits != before.rule_limits;
        let changed = self.thresholds != before.thresholds || self.used_up != before.used_up;
        let needed = unstated || (changed && !answered);
        // Not again for what a notify under way states.
        let needed = needed && *self != before;
        self.due |= needed;
        needed
    }
}

/// Whether the SMF of `sess` does usage monitoring.
fn monitors(sess: &PcfSess) -> bool {
    sess.smpolicycontrol_features & SM_FEATURE_UMC != 0
}

/// The SMF is to report usage while it monitors it (US_RE, TS 29.512 §4.2.6.5.3.1). It is told
/// at the creation, whether there is a limit or not, so that one can come later.
pub fn add_trigger(triggers: &mut Vec<String>, sess: &PcfSess) {
    if monitors(sess) && !triggers.iter().any(|t| t == "US_RE") {
        triggers.push("US_RE".to_string());
    }
}

/// The limits of a session.
#[derive(Debug, Default)]
struct Limits {
    session: Option<String>,
    rules: BTreeMap<String, String>,
    monitored: bool,
}

impl Limits {
    fn ids(&self) -> BTreeSet<String> {
        self.rules.values().chain(&self.session).cloned().collect()
    }
}

/// What there is of the limits in force.
#[derive(Default)]
struct Now {
    left: BTreeMap<String, Amount>,
    shares: BTreeMap<String, Amount>,
}

impl Now {
    fn is_used_up(&self, id: &str) -> bool {
        self.left.get(id).is_some_and(|left| left.is_used_up())
    }
}

/// A limit as the UDR has it.
#[derive(Debug, Default, Clone)]
struct Limit {
    /// `UsageMonDataLimit`.
    limit: Option<Value>,
    /// `UsageMonData`.
    data: Option<Value>,
    /// A PUT without an answer: the document, and the usage it takes off.
    unanswered: Option<(Value, Used)>,
}

impl Limit {
    fn read(&self, now: i64) -> allowance::Reading {
        // What cannot be read was logged when it came ([`State::take_in`]).
        allowance::read(self.limit.as_ref(), self.data.as_ref(), now).unwrap_or_default()
    }

    /// A member that the `UsageMonDataLimit` has, or else the `UsageMonData`.
    fn member(&self, name: &str) -> &Value {
        let docs = self.limit.iter().chain(&self.data);
        let mut values = docs.map(|d| &d[name]).filter(|v| !v.is_null());
        values.next().unwrap_or(&Value::Null)
    }

    fn is_for_a_service(&self) -> bool {
        self.member("umLevel") == "SERVICE_LEVEL"
    }

    /// Whether the scopes have the S-NSSAI and DNN of `sess`; without scopes all are in.
    fn is_for(&self, sess: &PcfSess) -> bool {
        let Some(scopes) = self.member("scopes").as_object() else {
            return true;
        };
        let sd = |v: &Value| v.as_str().and_then(|sd| u32::from_str_radix(sd, 16).ok());
        scopes.values().any(|scope| {
            let slice = &scope["snssai"];
            let dnns = scope["dnn"].as_array();
            slice["sst"].as_u64() == Some(u64::from(sess.s_nssai.sst))
                && sd(&slice["sd"]) == sess.s_nssai.sd
                && dnns.is_none_or(|dnns| {
                    let own = sess.dnn.as_deref().unwrap_or("internet");
                    let mut dnns = dnns.iter().filter_map(Value::as_str);
                    dnns.any(|dnn| dnn.eq_ignore_ascii_case(own))
                })
        })
    }
}

#[derive(Debug, Default)]
struct State {
    /// The limits were read.
    known: bool,
    limits: BTreeMap<String, Limit>,
    /// Reported, and not yet taken off in the UDR.
    unsaved: BTreeMap<String, Used>,
    /// When a limit starts, ends or starts anew.
    changes_at: Option<i64>,
}

impl State {
    /// Take in an `SmPolicyData`.
    fn take_in(&mut self, policy: &Value) {
        let entries = |member: &str| {
            let map = policy[member].as_object().cloned();
            map.unwrap_or_default()
        };
        let mut before = std::mem::take(&mut self.limits);
        for (id, limit) in entries("umDataLimits") {
            self.limits.entry(id).or_default().limit = Some(limit);
        }
        for (id, data) in entries("umData") {
            self.limits.entry(id).or_default().data = Some(data);
        }
        for (id, limit) in &mut self.limits {
            limit.unanswered = before.remove(id).and_then(|b| b.unanswered);
            if let Err(why) = allowance::read(limit.limit.as_ref(), limit.data.as_ref(), 0) {
                log::warn!("Usage limit {id:?} of the policy data is not used: {why}");
            }
        }
        let ids: Vec<String> = self.limits.keys().cloned().collect();
        for id in ids {
            self.settle_unanswered(&id);
        }
        self.unsaved.retain(|id, _| self.limits.contains_key(id));
        self.known = true;
    }

    /// The UDR has the document of the PUT without an answer: its usage is taken off.
    fn settle_unanswered(&mut self, id: &str) {
        let Some(limit) = self.limits.get_mut(id) else {
            return;
        };
        if let Some((_, used)) = limit
            .unanswered
            .take_if(|(doc, _)| limit.data.as_ref() == Some(doc))
        {
            self.saved(id, used);
        }
    }

    fn saved(&mut self, id: &str, used: Used) {
        if let Some(unsaved) = self.unsaved.get_mut(id) {
            unsaved.take_off(used);
            if unsaved.is_zero() {
                self.unsaved.remove(id);
            }
        }
    }

    fn left(&self, id: &str, allowance: &Allowance) -> Amount {
        let unsaved = self.unsaved.get(id).copied().unwrap_or_default();
        allowance.left.less(unsaved)
    }

    /// The limits of `sess` among those `in_force`.
    fn limits_of(&self, sess: &PcfSess, in_force: &BTreeMap<String, Allowance>) -> Limits {
        // An emergency session has the operator's policy, not the subscriber's (§4.2.2.2).
        if crate::emergency_dnn::is_emergency(sess.dnn.as_deref().unwrap_or_default()) {
            return Limits::default();
        }
        // "A reference to the UsageMonDataLimit or UsageMonData instances for this DNN and
        // S-NSSAI", with the monitoring keys.
        let referred = sess.policy_dnn_data.as_ref();
        let referred = referred.map_or(&Value::Null, |d| &d["refUmDataLimitIds"]);
        let mut session = Vec::new();
        let mut services = Vec::new();
        for id in in_force.keys() {
            let limit = &self.limits[id];
            if !referred[id].is_object() && !limit.is_for(sess) {
                continue;
            }
            if limit.is_for_a_service() {
                services.push(id);
            } else {
                session.push(id);
            }
        }
        if session.len() > 1 {
            // A session rule refers to one (`refUmData` is a string).
            log::warn!(
                "[sm_policy_id={}] usage limits {session:?} are all for the PDU session; the \
                 first one is used",
                sess.sm_policy_id
            );
        }
        let is_key = |id: &str, key: &str| {
            let keys = referred[id]["monkey"].as_array();
            id == key || keys.is_some_and(|keys| keys.iter().any(|k| k == key))
        };
        let rules = sess
            .authorised_session_data
            .iter()
            .flat_map(|d| &d.pcc_rules);
        let rules = rules.filter_map(|rule| {
            let key = rule.monitoring_key.as_deref()?;
            let limit = services.iter().find(|id| is_key(id, key))?;
            Some((rule.id.clone(), limit.to_string()))
        });
        Limits {
            session: session.first().map(|id| id.to_string()),
            rules: rules.collect(),
            monitored: monitors(sess),
        }
    }

    /// Give the sessions of `supi` what is left. `answered` is the session whose SMF gets an
    /// answer with it. Returns the sessions whose SMF is to be notified.
    fn share_out(&mut self, supi: &str, answered: Option<u64>, now: i64) -> Vec<u64> {
        if !self.known {
            return Vec::new();
        }
        let readings: Vec<_> = (self.limits.iter())
            .map(|(id, limit)| (id.clone(), limit.read(now)))
            .collect();
        self.changes_at = readings.iter().filter_map(|(_, r)| r.changes_at).min();
        let in_force = readings.into_iter();
        let in_force: BTreeMap<String, Allowance> = in_force
            .filter_map(|(id, r)| Some((id, r.allowance?)))
            .collect();
        let pcf = pcf_self();
        let Ok(ctx) = pcf.read() else {
            return Vec::new();
        };
        let limits: Vec<(u64, Limits)> = sessions_of(&ctx, supi)
            .iter()
            .map(|sess| (sess.id, self.limits_of(sess, &in_force)))
            .collect();
        let mut state = Now::default();
        for (id, allowance) in &in_force {
            let left = self.left(id, allowance);
            let of = |l: &&(u64, Limits)| l.1.monitored && l.1.ids().contains(id);
            let share = allowance.share(left, limits.iter().filter(of).count());
            state.left.insert(id.clone(), left);
            state.shares.insert(id.clone(), share);
        }
        let mut told = Vec::new();
        for (sess, limits) in &limits {
            let answered = answered == Some(*sess);
            let needed = ctx.sess_modify(*sess, |s| {
                // Nothing before and nothing now: most sessions.
                let none = s.usage.is_empty() && limits.ids().is_empty();
                !none && s.usage.follow(limits, &state, answered)
            });
            if needed == Some(true) {
                told.push(*sess);
            }
        }
        told
    }
}

fn sessions_of(ctx: &crate::context::PcfContext, supi: &str) -> Vec<PcfSess> {
    let ue = ctx.ue_sm_find_by_supi(supi);
    let ids = ue.map(|ue| ue.sess_ids).unwrap_or_default();
    ids.iter()
        .filter_map(|id| ctx.sess_find_by_id(*id))
        .collect()
}

/// The usage of a UE.
#[derive(Default)]
struct UeUsage {
    state: Mutex<State>,
    /// Held over a read and a write of the UDR, so that what is read is not older than what
    /// was written.
    udr: tokio::sync::Mutex<()>,
}

static UES: Mutex<BTreeMap<String, Arc<UeUsage>>> = Mutex::new(BTreeMap::new());

fn ues() -> MutexGuard<'static, BTreeMap<String, Arc<UeUsage>>> {
    UES.lock().unwrap_or_else(PoisonError::into_inner)
}

fn ue(supi: &str) -> Arc<UeUsage> {
    ues().entry(supi.to_string()).or_default().clone()
}

fn now() -> i64 {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    since.map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

impl UeUsage {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Read the limits, by the policy data of one of the UE's sessions.
    async fn load(&self, supi: &str) -> Result<(), UdrError> {
        let sess = {
            let pcf = pcf_self();
            let ctx = pcf.read().ok();
            ctx.and_then(|ctx| sessions_of(&ctx, supi).into_iter().next())
        };
        let Some(sess) = sess else {
            return Ok(());
        };
        let dnn = sess.dnn.as_deref().unwrap_or("internet");
        let _in_order = self.udr.lock().await;
        let (sst, sd) = (sess.s_nssai.sst, sess.s_nssai.sd);
        let policy = sbi_path::pcf_udr_sm_policy(supi, sst, sd, dnn).await?;
        self.state().take_in(&policy.unwrap_or_default());
        Ok(())
    }

    /// Take what is not saved off in the UDR.
    async fn save(&self, supi: &str) -> Result<(), UdrError> {
        let _in_order = self.udr.lock().await;
        let ids: Vec<String> = self.state().unsaved.keys().cloned().collect();
        if ids.is_empty() {
            return Ok(());
        }
        let udr = sbi_path::pcf_udrs().await?.of(supi)?;
        let udr = udr.ok_or("no UDR is known")?;
        for id in ids {
            let stored = sbi_path::pcf_udr_get_usage_mon(&udr, supi, &id).await?;
            let Some(doc) = self.to_save(&id, stored) else {
                continue;
            };
            sbi_path::pcf_udr_put_usage_mon(&udr, supi, &id, &doc).await?;
            let mut state = self.state();
            if let Some(limit) = state.limits.get_mut(&id) {
                limit.data = Some(doc);
            }
            state.settle_unanswered(&id);
        }
        Ok(())
    }

    /// The document that takes what is not saved off `stored`, what the UDR has now.
    fn to_save(&self, id: &str, stored: Option<Value>) -> Option<Value> {
        let mut state = self.state();
        if let (Some(limit), Some(stored)) = (state.limits.get_mut(id), stored) {
            limit.data = Some(stored);
            state.settle_unanswered(id);
        }
        let used = *state.unsaved.get(id)?;
        let reading = state.limits.get(id).map(|limit| limit.read(now()));
        let Some(allowance) = reading.and_then(|r| r.allowance) else {
            // The limit is not in force any more.
            log::warn!("Usage of the limit {id:?}, which is not in force any more, is dropped");
            state.unsaved.remove(id);
            return None;
        };
        let left = allowance.left.less(used);
        let limit = state.limits.get_mut(id)?;
        let (profile, data) = (limit.limit.as_ref(), limit.data.as_ref());
        let doc = allowance::to_store(id, profile, data, left, allowance.reset);
        limit.unanswered = Some((doc.clone(), used));
        Some(doc)
    }

    fn share_out(&self, supi: &str, answered: Option<u64>) -> Vec<u64> {
        self.state().share_out(supi, answered, now())
    }

    /// [`Self::save`], and tell the SMFs what a change found at the UDR makes different.
    async fn save_and_share(&self, supi: &str) {
        if let Err(e) = self.save(supi).await {
            log::warn!("Usage of a UE is not saved in the UDR yet: {e}");
        }
        notify(self.share_out(supi, None));
    }
}

fn notify(sessions: Vec<u64>) {
    for id in sessions {
        sbi_path::pcf_sbi_send_smpolicycontrol_update_notify(id);
    }
}

/// Read the policy data of a session that is being created, with the usage limits. Returns the
/// `SmPolicyDnnData` of `dnn`.
pub async fn read_policy(
    supi: &str,
    sst: u8,
    sd: Option<u32>,
    dnn: &str,
) -> Result<Option<Value>, UdrError> {
    let ue = ue(supi);
    let _in_order = ue.udr.lock().await;
    let policy = sbi_path::pcf_udr_sm_policy(supi, sst, sd, dnn).await?;
    let Some(policy) = policy else {
        return Ok(None);
    };
    ue.state().take_in(&policy);
    Ok(sbi_path::extract_sm_policy_dnn_data(&policy, dnn))
}

/// Give a created session its part. The SMFs of the others are told theirs.
pub fn created(supi: &str, sess_id: u64) {
    let known = ues().get(supi).cloned();
    if let Some(ue) = known {
        let mut told = ue.share_out(supi, Some(sess_id));
        // It is in the answer.
        told.retain(|id| *id != sess_id);
        if let Ok(ctx) = pcf_self().read() {
            ctx.sess_modify(sess_id, |s| s.usage.due = false);
        }
        notify(told);
    }
}

/// Read the policy data of the UE again with `read`, which gives the documents it got. What
/// changed for a session because of its usage limits is stated in the notify that `read`'s
/// caller sends for the sessions returned.
pub(crate) async fn reread<F, T>(supi: &str, read: F) -> (T, Vec<u64>)
where
    F: std::future::Future<Output = (T, Option<Value>)>,
{
    let ue = ue(supi);
    let result = {
        let _in_order = ue.udr.lock().await;
        let (result, policy) = read.await;
        if let Some(policy) = policy {
            ue.state().take_in(&policy);
        }
        result
    };
    (result, ue.share_out(supi, None))
}

/// How many updates with usage are remembered for each session.
const REQUESTS_KEPT: usize = 8;

/// An update with usage, by its idempotency key.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UsageRequest {
    key: String,
    reports: Vec<(String, Used)>,
}

/// `reports` of `request`, without usage when this request came before: the SMF got no answer
/// and sent it again with its idempotency key (#3157, TS 29.500 §5.2.8). It is answered on the
/// state of now. Refused when the key was that of another report.
pub fn not_counted_yet(
    sess: &PcfSess,
    request: &SbiRequest,
    mut reports: Vec<(String, Used)>,
) -> Result<Vec<(String, Used)>, &'static str> {
    let info = request.http.get_header(custom_header::REQUEST_INFO);
    let key = info.and_then(|info| {
        let mut parameters = info.split(';').filter_map(|p| p.split_once('='));
        let (_, key) = parameters.find(|(name, _)| name.trim() == "idempotency-key")?;
        let key = key.trim().trim_matches('"');
        (1..=128).contains(&key.len()).then(|| key.to_string())
    });
    let Some(key) = key.filter(|_| !reports.is_empty()) else {
        return Ok(reports);
    };
    let new = UsageRequest {
        key,
        reports: reports.clone(),
    };
    let pcf = pcf_self();
    let before = pcf.read().ok().and_then(|ctx| {
        ctx.sess_modify(sess.id, |s| {
            let before = s.usage_updates.iter().find(|r| r.key == new.key).cloned();
            if before.is_none() {
                if s.usage_updates.len() == REQUESTS_KEPT {
                    s.usage_updates.remove(0);
                }
                s.usage_updates.push(new);
            }
            before
        })
    });
    if let Some(before) = before.flatten() {
        if before.reports != reports {
            log::warn!(
                "[sm_policy_id={}] a usage report has the idempotency key of another one: \
                 refused, and its usage does not count",
                sess.sm_policy_id
            );
            return Err("the idempotency key is that of another usage report");
        }
        log::info!(
            "[sm_policy_id={}] the usage report came again: counted once",
            sess.sm_policy_id
        );
        reports
            .iter_mut()
            .for_each(|(_, used)| *used = Used::default());
    }
    Ok(reports)
}

/// The SMF reported usage of `sess`: the members of the decision to answer (§4.2.4.10.1).
pub async fn reported(sess: &PcfSess, reports: Vec<(String, Used)>) -> Value {
    let mut answer = json!({});
    let Some(supi) = sbi_path::session_supi(sess) else {
        return answer;
    };
    let ue = take(&supi, sess, reports).await;
    let told = ue.share_out(&supi, Some(sess.id));
    let pcf = pcf_self();
    let latest = pcf.read().ok();
    let latest = latest.and_then(|ctx| ctx.sess_find_by_id(sess.id));
    if let Some(latest) = latest {
        latest
            .usage
            .state_in(&mut answer, &latest, Statement::Answer);
    }
    notify(told);
    tokio::spawn(async move { ue.save_and_share(&supi).await });
    answer
}

/// Count `reports` of `sess`.
async fn take(supi: &str, sess: &PcfSess, reports: Vec<(String, Used)>) -> Arc<UeUsage> {
    let ue = ue(supi);
    // After a restart the sessions are there and the limits are not.
    if !ue.state().known {
        if let Err(e) = Box::pin(ue.load(supi)).await {
            log::warn!(
                "[sm_policy_id={}] usage reported, and the limits cannot be read: {e}",
                sess.sm_policy_id
            );
        }
    }
    {
        let mut state = ue.state();
        for (id, used) in reports {
            // A limit that is not for this session any more still counts: the SMF reports the
            // rest after it was told.
            let is_limit = match state.known {
                true => state.limits.contains_key(&id),
                false => sess.usage.has(&id),
            };
            if !is_limit {
                log::warn!(
                    "[sm_policy_id={}] usage reported for {id:?}, which is not a limit of this UE",
                    sess.sm_policy_id
                );
                continue;
            }
            state.unsaved.entry(id).or_default().add(used);
        }
        state.unsaved.retain(|_, used| !used.is_zero());
    }
    ue
}

/// The SMF deletes the policy of `sess`, with the rest that was used in `body`
/// (`SmPolicyDeleteData`, §4.2.5.3). Before the session is removed; [`ended`] is for after.
pub async fn last_report(sess: &PcfSess, body: Option<&str>) -> Option<Ended> {
    let supi = sbi_path::session_supi(sess)?;
    last_report_of(&supi, sess, body).await
}

/// [`last_report`] of a session of `supi` that the context may not have any more (#4054).
pub async fn last_report_of(supi: &str, sess: &PcfSess, body: Option<&str>) -> Option<Ended> {
    if sess.usage.is_empty() {
        return None;
    }
    let body: Value = body
        .and_then(|b| serde_json::from_str(b).ok())
        .unwrap_or_default();
    let reports = allowance::reports(&body).unwrap_or_else(|why| {
        // The session is over whatever it says.
        log::warn!(
            "[sm_policy_id={}] the last usage report cannot be read: {why}",
            sess.sm_policy_id
        );
        Vec::new()
    });
    let ue = take(supi, sess, reports).await;
    let supi = supi.to_string();
    Some(Ended { supi, ue })
}

/// A session that ends, and the usage of its UE.
pub struct Ended {
    supi: String,
    ue: Arc<UeUsage>,
}

/// The session was removed: tell the others of its UE what is left, and save that.
pub fn ended(Ended { supi, ue }: Ended) {
    tokio::spawn(async move {
        notify(ue.share_out(&supi, None));
        ue.save_and_share(&supi).await;
    });
}

/// Start the task that follows the limits over time.
pub fn spawn() -> tokio::task::JoinHandle<()> {
    tokio::spawn(async {
        loop {
            tokio::time::sleep(ROUND).await;
            round().await;
            crate::transfer_policy::round();
        }
    })
}

pub(crate) async fn round() {
    let mut supis: BTreeSet<String> = {
        let mut ues = ues();
        // One that is in use is held by its user, too.
        ues.retain(|supi, ue| Arc::strong_count(ue) > 1 || ue.is_needed(supi));
        ues.keys().cloned().collect()
    };
    let with_usage = {
        let pcf = pcf_self();
        let ctx = pcf.read().ok();
        ctx.map(|ctx| ctx.sess_find_all(|s| !s.usage.is_empty()))
    };
    let with_usage = with_usage.unwrap_or_default();
    supis.extend(with_usage.iter().filter_map(sbi_path::session_supi));
    let mut supis = supis.into_iter();
    let mut running = tokio::task::JoinSet::new();
    loop {
        while running.len() < UES_AT_ONCE {
            let Some(supi) = supis.next() else { break };
            running.spawn(async move { ue(&supi).tend(&supi).await });
        }
        if running.join_next().await.is_none() {
            break;
        }
    }
    let mut due = with_usage.into_iter().filter(|s| s.usage.due);
    loop {
        while running.len() < UES_AT_ONCE {
            let Some(sess) = due.next() else { break };
            running.spawn(crate::sm_notify::repeat_decision(sess.id));
        }
        if running.join_next().await.is_none() {
            break;
        }
    }
}

impl UeUsage {
    fn is_needed(&self, supi: &str) -> bool {
        let state = self.state();
        if !state.unsaved.is_empty() {
            return true;
        }
        let pcf = pcf_self();
        let ctx = pcf.read();
        let sessions = ctx.map(|ctx| sessions_of(&ctx, supi).len()).unwrap_or(0);
        sessions > 0 && !state.limits.is_empty()
    }

    async fn tend(&self, supi: &str) {
        if !self.state().known {
            if let Err(e) = self.load(supi).await {
                log::warn!("The usage limits of a UE cannot be read: {e}");
                return;
            }
            notify(self.share_out(supi, None));
        }
        if !self.state().unsaved.is_empty() {
            self.save_and_share(supi).await;
        }
        if self.state().changes_at.is_some_and(|at| at <= now()) {
            notify(self.share_out(supi, None));
        }
    }
}

/// The members of `answer` ([`reported`]) added to the ones of a decision.
pub(crate) fn merge(answer: Value, decision: &mut Map<String, Value>) {
    let Value::Object(members) = answer else {
        return;
    };
    for (member, value) in members {
        match (decision.get_mut(&member), value) {
            (Some(Value::Object(there)), Value::Object(more)) => there.extend(more),
            (_, value) => {
                decision.insert(member, value);
            }
        }
    }
}

#[cfg(test)]
pub(crate) fn forget_all() {
    ues().clear();
}
