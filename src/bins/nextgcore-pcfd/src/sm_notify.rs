//! #2854: the SM policy UpdateNotifies (TS 29.512 §4.2.3.2) of one association,
//! one at a time.
//!
//! A decision is a delta the SMF merges into what it holds (§4.2.6.1), so the order
//! in which it gets them decides what it ends up with. Each notify used to be a task
//! of its own that repeated the body it was started with: a retry could deliver a
//! rule after the notify that removed it, and nothing removed it again.
//!
//! - One notify of an association is in flight at a time
//!   ([`PcfSess::sm_notify_order`]).
//! - Each attempt builds its body when it is its turn, from the session as it is
//!   then. So a retry sends the current state, less the rules the SMF refused
//!   ([`crate::rule_status`]), also when it refused them since the first attempt.
//! - What was removed is kept on the session ([`SmRemovals`]) and named in every
//!   notify until the SMF has answered one 2xx. When a notify stays undelivered, it is
//!   repeated for the removals alone, with growing pauses (`REMOVAL_RETRY`). That
//!   ends when the SMF takes one, when it answers 4xx, with the session, or after the
//!   last round. A 404 says the SMF does not have the association any more, so there
//!   is nothing left to remove. Between attempts nothing is held: a later notify goes
//!   ahead, and carries the removals too.
//!
//! None of this delays an AF: its request is answered when its rules are stored, and
//! what the SMF makes of them reaches it as an event ([`crate::af_events`]).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde_json::Value;

use crate::context::{pcf_self, PcfSess};
use crate::npcf_handler::AfPccRule;
use crate::rule_status::FailedRule;
use crate::sbi_path::{self, RestoreRetry};

/// How long the SMF has to answer. It answers after its N4 exchange, and gives up on
/// a silent UPF after 12 s (T1 3 s, sent 4 times), which it answers 504. A shorter
/// time would repeat a notify the SMF is still working on.
#[cfg(not(test))]
pub(crate) const ANSWER_TIMEOUT: Duration = Duration::from_secs(15);
#[cfg(test)]
pub(crate) const ANSWER_TIMEOUT: Duration = Duration::from_secs(3);

/// How a removal the SMF did not get is repeated: 2 s, doubling to 60 s, 40 rounds
/// (about 35 minutes).
#[cfg(not(test))]
const REMOVAL_RETRY: RestoreRetry = RestoreRetry::DEFAULT;
#[cfg(test)]
const REMOVAL_RETRY: RestoreRetry = RestoreRetry {
    rounds: 5,
    first: Duration::from_millis(100),
    max: Duration::from_secs(60),
};

/// The task that repeats a session's removals (`repeat_removals`), if one runs.
#[derive(Debug, Default)]
pub struct RemovalRetry {
    running: AtomicBool,
    ended: tokio::sync::Notify,
}

impl RemovalRetry {
    /// The session was removed: a task that pauses for it wakes and ends.
    pub fn session_ended(&self) {
        self.ended.notify_one();
    }

    #[cfg(test)]
    pub(crate) fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    /// Claim the task; `None` when one runs already.
    fn start(&self) -> Option<Running<'_>> {
        (!self.running.swap(true, Ordering::SeqCst)).then_some(Running(self))
    }
}

struct Running<'a>(&'a RemovalRetry);

impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.0.running.store(false, Ordering::SeqCst);
    }
}

/// What an UpdateNotify states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SmNotify {
    /// The decision the subscription gives.
    Decision,
    /// What the AF app sessions installed.
    AfRules,
    /// `pcscfRestIndication` (§4.2.3.18).
    PcscfRestoration,
}

/// What came of one attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Attempt {
    /// 2xx.
    Taken,
    /// 4xx: the same again would not help.
    Refused,
    /// 5xx, or no answer.
    Failed,
    /// 404 right after the create: the SMF may not have the answer to it yet (#3921).
    TooEarly,
    /// Nothing to send any more.
    Over,
}

/// The AF's PCC rules and QoS monitoring instances taken off a session that the SMF
/// has not confirmed taking off.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct SmRemovals {
    /// The `qosId` each removed rule referred to, by rule id.
    #[serde(default)]
    rules: BTreeMap<String, String>,
    /// `qmId`s.
    #[serde(default)]
    qos_mon: BTreeSet<String>,
    /// The rules whose charging decision is gone (#2874).
    #[serde(default)]
    charging: BTreeSet<String>,
}

impl SmRemovals {
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty() && self.qos_mon.is_empty() && self.charging.is_empty()
    }

    pub fn add_rule(&mut self, rule: &AfPccRule) {
        self.rules
            .insert(rule.pcc_rule_id.clone(), rule.qos_data.qos_id.clone());
        if rule.rating_group.is_some() {
            self.charging.insert(rule.pcc_rule_id.clone());
        }
    }

    /// `rule` is installed in the place of `old`.
    pub fn charging_changed(&mut self, old: &AfPccRule, rule: &AfPccRule) {
        if rule.rating_group.is_some() {
            self.charging.remove(&rule.pcc_rule_id);
        } else if old.rating_group.is_some() {
            self.charging.insert(rule.pcc_rule_id.clone());
        }
    }

    pub fn add_qos_mon(&mut self, qm_id: String) {
        self.qos_mon.insert(qm_id);
    }

    /// `pcc_rule_id` is installed (again).
    pub fn forget_rule(&mut self, pcc_rule_id: &str) {
        self.rules.remove(pcc_rule_id);
    }

    fn confirm(&mut self, sent: &SmRemovals) {
        self.rules.retain(|id, _| !sent.rules.contains_key(id));
        self.qos_mon.retain(|id| !sent.qos_mon.contains(id));
        self.charging.retain(|id| !sent.charging.contains(id));
    }

    /// Name them in `decision`: a `null` entry removes (§4.2.6.1).
    fn state_in(&self, decision: &mut Value) {
        for (rule, qos) in &self.rules {
            decision["pccRules"][rule] = Value::Null;
            decision["qosDecs"][qos] = Value::Null;
            decision["traffContDecs"][crate::npcf_handler::af_tc_id(rule)] = Value::Null;
        }
        for rule in &self.charging {
            decision["chgDecs"][crate::npcf_handler::af_chg_id(rule)] = Value::Null;
            if !self.rules.contains_key(rule) {
                decision["pccRules"][rule]["pccRuleId"] = rule.as_str().into();
                decision["pccRules"][rule]["refChgData"] = Value::Null;
            }
        }
        for qm in &self.qos_mon {
            decision["qosMonDecs"][qm] = Value::Null;
        }
    }
}

/// One attempt's notification, and what its answer settles.
pub struct Prepared {
    pub body: Value,
    removals: SmRemovals,
    /// The records of refused rules this attempt sends again because they changed.
    retried: BTreeMap<String, FailedRule>,
    /// The changes of AF rules it states (#2845).
    changes: BTreeMap<String, u64>,
    /// The usage monitoring it states (#2873).
    usage: Option<crate::usage_mon::SessionUsage>,
}

/// Complete `body` for `sess` just before it is sent: the removals still due, and not
/// the rules the SMF refused.
pub(crate) fn finish(sess: &mut PcfSess, mut body: Value) -> Prepared {
    let removals = sess.sm_removals.clone();
    if let Some(decision) = body.get_mut("smPolicyDecision") {
        removals.state_in(decision);
    }
    let before = sess.rule_status.clone();
    sbi_path::hold_reported_rules(sess, &mut body);
    let retried = before.taken_back(&sess.rule_status);
    Prepared {
        body,
        removals,
        retried,
        changes: BTreeMap::new(),
        usage: None,
    }
}

/// The next notify of what the AF app sessions have on `sess`: the rules it holds now,
/// and the removals the SMF has not confirmed, in one decision.
pub fn prepare_af_rules(sess: &mut PcfSess) -> Prepared {
    let body = crate::npcf_handler::build_af_sm_policy_notification(sess);
    let mut prepared = finish(sess, body);
    crate::af_events::ask(sess, &mut prepared.body["smPolicyDecision"]);
    prepared.changes = sess.af_outcomes.unsent();
    prepared
}

/// The SMF took `prepared`.
pub fn confirm(sess: &mut PcfSess, prepared: &Prepared) {
    sess.sm_removals.confirm(&prepared.removals);
    sess.af_outcomes.settle(&prepared.changes);
    if let Some(usage) = &prepared.usage {
        sess.usage.confirm(usage);
    }
}

/// `prepared` was not answered 2xx: a refused rule it sent again is still refused as
/// far as the PCF knows, so the next notify sends it again too, whatever it states.
pub(crate) fn not_taken(sess: &mut PcfSess, prepared: Prepared) {
    sess.rule_status.put_back(prepared.retried);
}

fn session(sess_id: u64) -> Option<PcfSess> {
    pcf_self().read().ok()?.sess_find_by_id(sess_id)
}

fn change<T>(sess_id: u64, f: impl FnOnce(&mut PcfSess) -> T) -> Option<T> {
    pcf_self().read().ok()?.sess_modify(sess_id, f)
}

/// The next attempt at `kind` for the session as it is now. `None` when there is
/// nothing to send any more: the session, or what its decision is built from, is gone.
fn prepare(sess_id: u64, kind: SmNotify) -> Option<Prepared> {
    match kind {
        SmNotify::Decision => {
            let sess = session(sess_id)?;
            let (body, sd, arp) = sbi_path::build_sm_policy_notification(&sess)?;
            // What the SMF is about to hold is what a later re-evaluation falls back
            // to. Stored at send, not on the SMF's 2xx: delivery is at-least-once and
            // retried (TS 29.500 §6.10), so a notify whose answer was lost may well
            // have been applied, and a re-send of the same decision is harmless where
            // a stale fallback would not be.
            change(sess_id, |stored| {
                stored.authorised_session_data = Some(sd);
                // #2384 review m8: and the AF rules with the ARP the notify sends them.
                stored.af_pcc_rules =
                    crate::npcf_handler::af_rules_with_default_arp(&stored.af_pcc_rules, arp).0;
                Prepared {
                    usage: Some(sess.usage),
                    ..finish(stored, body)
                }
            })
        }
        SmNotify::AfRules => change(sess_id, prepare_af_rules),
        SmNotify::PcscfRestoration => {
            let body = sbi_path::build_pcscf_restoration_notification(&session(sess_id)?);
            Some(Prepared {
                body,
                removals: SmRemovals::default(),
                retried: BTreeMap::new(),
                changes: BTreeMap::new(),
                usage: None,
            })
        }
    }
}

fn inactive(pcc_rule_ids: Vec<String>) -> Vec<(String, bool)> {
    pcc_rule_ids.into_iter().map(|id| (id, false)).collect()
}

/// Deliver `kind` for `sess_id`: up to three attempts, each in its turn. A 4xx is not
/// repeated (TS 29.500 §6.10). The AFs whose rules it was to install are told when the
/// SMF did not take them (#2845).
pub(crate) async fn deliver(sess_id: u64, kind: SmNotify, what: &str) -> Attempt {
    // The changes this delivery is for. One made later has a delivery of its own, which
    // may still succeed when this one is given up.
    let mut own = None;
    let mut early_wait = crate::policy_create::FIRST_EARLY_WAIT;
    for n in 0..sbi_path::NOTIFY_ATTEMPTS_PER_ENDPOINT {
        let backoff = sbi_path::notify_backoff(n);
        if !backoff.is_zero() {
            tokio::time::sleep(backoff).await;
        }
        let mut outcome = attempt(sess_id, kind, what, &mut own).await;
        // Ends a few seconds after the create: a 404 is a refusal then.
        while outcome == Attempt::TooEarly {
            tokio::time::sleep(early_wait).await;
            early_wait *= 2;
            outcome = attempt(sess_id, kind, what, &mut own).await;
        }
        if outcome != Attempt::Failed {
            return outcome;
        }
    }
    log::warn!("[sess_id={sess_id}] {what} notification undelivered after every retry");
    let own = own.unwrap_or_default();
    let lost = change(sess_id, |stored| stored.af_outcomes.settle(&own));
    crate::af_events::allocation_failed(sess_id, &inactive(lost.unwrap_or_default()));
    Attempt::Failed
}

/// Send `kind` for `sess_id` once, in its turn, as the session is then. `own` is set to
/// the changes of AF rules it states, when it is `None`.
async fn attempt(
    sess_id: u64,
    kind: SmNotify,
    what: &str,
    own: &mut Option<BTreeMap<String, u64>>,
) -> Attempt {
    let Some(sess) = session(sess_id) else {
        log::info!("[sess_id={sess_id}] {what}: the session is gone; nothing to notify");
        return Attempt::Over;
    };
    let _turn = sess.sm_notify_order.lock().await;
    // Read after the wait for the turn.
    let (Some(uri), Some(prepared)) = (
        session(sess_id).and_then(|s| s.notification_uri),
        prepare(sess_id, kind),
    ) else {
        log::info!("[sess_id={sess_id}] {what}: nothing to notify any more");
        return Attempt::Over;
    };
    if own.is_none() {
        *own = Some(prepared.changes.clone());
    }
    let id = &sess.sm_policy_id;
    let to = nextgcore_sbi::log_redact::redact_last_segment(&uri);
    let sent = sbi_path::send_notification_post_answer(
        nextgcore_sbi::callback::Callback::NPCF_SM_POLICY_UPDATE,
        &uri,
        sess.consumer().as_ref(),
        "/update",
        &prepared.body,
        ANSWER_TIMEOUT,
    )
    .await;
    match sent {
        Ok((status, answer)) if (200..300).contains(&status) => {
            log::info!("[sm_policy_id={id}] {what} notification delivered ({status}) to {to}");
            change(sess_id, |stored| confirm(stored, &prepared));
            sess.create.settle();
            sbi_path::record_notify_answer(id, answer.as_deref(), what);
            Attempt::Taken
        }
        Ok((404, _)) if sess.create.answer_on_its_way() => {
            log::info!(
                "[sm_policy_id={id}] {what} notification: {to} does not know the association \
                 yet (404); sent again"
            );
            change(sess_id, |stored| not_taken(stored, prepared));
            Attempt::TooEarly
        }
        Ok((status, answer)) if (400..500).contains(&status) => {
            log::warn!(
                "[sm_policy_id={id}] {what} notification rejected ({status}) by {to}; not \
                 retrying"
            );
            let lost = change(sess_id, |stored| {
                if status == 404 {
                    forget_removals(stored);
                }
                let lost = stored.af_outcomes.settle(&prepared.changes);
                if prepared.usage.is_some() {
                    stored.usage.give_up();
                }
                not_taken(stored, prepared);
                lost
            });
            // An ErrorReport names the rules at fault (TS 29.512 §4.2.3.2).
            let reports = sbi_path::error_report_rule_reports(answer.as_deref());
            let mut lost = lost.unwrap_or_default();
            lost.retain(|id| !reports.iter().any(|r| r.pcc_rule_ids.contains(id)));
            sbi_path::record_rule_reports(id, &reports, what);
            crate::af_events::allocation_failed(sess_id, &inactive(lost));
            Attempt::Refused
        }
        other => {
            let why = match other {
                Ok((status, _)) => format!("got {status}"),
                Err(e) => format!("failed: {e}"),
            };
            log::warn!("[sm_policy_id={id}] {what} notification to {to} {why}");
            change(sess_id, |stored| not_taken(stored, prepared));
            Attempt::Failed
        }
    }
}

/// The SMF does not have the association (404): it holds nothing to remove.
pub(crate) fn forget_removals(sess: &mut PcfSess) {
    sess.sm_removals = SmRemovals::default();
}

/// Send the SMF the removals an undelivered notify left due, with growing pauses. One
/// task per session.
async fn repeat_removals(sess_id: u64) {
    let Some(retry) = session(sess_id).map(|s| s.sm_removal_retry) else {
        return;
    };
    let Some(_running) = retry.start() else {
        return;
    };
    let mut wait = REMOVAL_RETRY.first;
    let mut left = REMOVAL_RETRY.rounds;
    while left > 0 {
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            () = retry.ended.notified() => return,
        }
        wait = (wait * 2).min(REMOVAL_RETRY.max);
        left -= 1;
        // Taken meanwhile by a later notify, or gone with the session.
        if session(sess_id).is_none_or(|s| s.sm_removals.is_empty()) {
            break;
        }
        let outcome = attempt(sess_id, SmNotify::AfRules, "AF rule removal", &mut None).await;
        if !matches!(outcome, Attempt::Failed | Attempt::TooEarly) {
            break;
        }
    }
    if left == 0 && session(sess_id).is_some_and(|s| !s.sm_removals.is_empty()) {
        log::error!(
            "[sess_id={sess_id}] the SMF did not take the removal of AF PCC rules in {} rounds; \
             the next notify names them again",
            REMOVAL_RETRY.rounds
        );
    }
}

/// Send the SMF the decision once more, which an undelivered notify left due (#2873).
pub(crate) async fn repeat_decision(sess_id: u64) {
    attempt(sess_id, SmNotify::Decision, "usage limit", &mut None).await;
}

/// [`deliver`] in a task of its own. False when nothing can be sent: no such session,
/// no notification URI, no decision to build, or no runtime.
pub(crate) fn spawn(sess_id: u64, kind: SmNotify, what: &'static str) -> bool {
    let Some(sess) = session(sess_id) else {
        log::warn!("[sess_id={sess_id}] {what} notify: session not found");
        return false;
    };
    if sess.notification_uri.is_none() {
        log::warn!("[sess_id={sess_id}] {what} notify: no notification URI stored");
        return false;
    }
    if kind == SmNotify::Decision && sbi_path::build_sm_policy_notification(&sess).is_none() {
        return false;
    }
    match tokio::runtime::Handle::try_current() {
        Ok(handle) => {
            handle.spawn(async move {
                let outcome = deliver(sess_id, kind, what).await;
                let due = || session(sess_id).is_some_and(|s| !s.sm_removals.is_empty());
                if outcome == Attempt::Failed && due() {
                    repeat_removals(sess_id).await;
                }
            });
            true
        }
        Err(_) => {
            log::warn!("{what} notification skipped: no async runtime");
            false
        }
    }
}
