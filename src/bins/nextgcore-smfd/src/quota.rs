//! What the CHF says of one rating group (`MultipleUnitInformation`, TS 32.291 §6.1.6.2.1.8): its
//! triggers, and the quota of its online traffic (#2737, TS 32.290 §5.4, TS 32.255 §5.2.1.8).
//!
//! The UPF has one more URR for such a group, named by all its PDRs, that measures volume and
//! time ([`crate::usage_mon`]). Its [`Gate`] stops the traffic when a quota is used up, and says
//! when a threshold is reached. What is reported to the CHF comes from the URRs of the charging
//! keys, which are asked at the same moment.
//!
//! A quota holds for what is used after the request that it answers. What the UPF reported
//! since then is taken off before it gets the quota; what it has not reported it takes off
//! itself (TS 29.244 §5.2.2.3.1).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::charging;
use crate::final_unit::FinalUnit;
use crate::usage_mon::{Usage, UsageReport};

const THRESHOLD: &str = "QUOTA_THRESHOLD";
const EXHAUSTED: &str = "QUOTA_EXHAUSTED";
const VALIDITY: &str = "VALIDITY_TIME";
const HOLDING: &str = "QHT";
pub(crate) const REAUTHORISATION: &str = "FORCED_REAUTHORISATION";
/// Traffic for which there is no quota.
const START: &str = "START_OF_SERVICE_DATA_FLOW";
pub(crate) const VOLUME_LIMIT: &str = "VOLUME_LIMIT";
pub(crate) const TIME_LIMIT: &str = "TIME_LIMIT";
pub(crate) const CHANGES_LIMIT: &str = "MAX_NUMBER_OF_CHANGES_IN_CHARGING_CONDITIONS";

/// Total, uplink, downlink.
type Volumes = (Option<u64>, Option<u64>, Option<u64>);

/// What the URR of a group has at the UPF.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Gate {
    /// Another one at each change: the same quota given again counts from there.
    pub number: u32,
    /// The quota; none is no end.
    pub volume: Volumes,
    pub time: Option<u32>,
    pub volume_threshold: Volumes,
    pub time_threshold: Option<u32>,
}

/// A trigger list of the CHF (TS 32.290 §5.4.5): what is not in it is off.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Triggers {
    pub(crate) time_limit: Option<u32>,
    pub(crate) volume_limit: Option<u64>,
    pub(crate) changes_limit: Option<u32>,
    /// The others, and whether they are immediate.
    pub(crate) wanted: BTreeMap<String, bool>,
}

impl Triggers {
    pub(crate) fn of(list: &[Value]) -> Self {
        let mut of = Self::default();
        for t in list {
            let number = |name: &str| t[name].as_u64().filter(|n| *n > 0);
            let short = |name| number(name).map(|n| u32::try_from(n).unwrap_or(u32::MAX));
            match t["triggerType"].as_str() {
                Some(TIME_LIMIT) => of.time_limit = short("timeLimit"),
                Some(VOLUME_LIMIT) => {
                    of.volume_limit = number("volumeLimit64").or(number("volumeLimit"))
                }
                Some(CHANGES_LIMIT) => of.changes_limit = short("maxNumberOfccc"),
                Some(other) => {
                    let immediate = t["triggerCategory"] != "DEFERRED_REPORT";
                    of.wanted.insert(other.to_string(), immediate);
                }
                None => {}
            }
        }
        of
    }
}

/// Where the quota of a group is.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
enum State {
    /// The CHF has not answered yet.
    #[default]
    Waiting,
    Granted,
    /// Used up, and more is asked for.
    UsedUp,
    /// Given back: there was no traffic for the holding time. The next packet asks.
    Idle,
    /// The CHF wants no quota for it.
    Free,
    /// There is none, and the CHF did not say what follows.
    Denied,
    /// The final units are used up.
    Final,
}

/// What the gate lets through.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
enum Mode {
    #[default]
    All,
    Nothing,
    /// All, and the first packet is told.
    First,
    Units,
}

/// The quota of the online traffic of a group.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Quota {
    state: State,
    volume: Volumes,
    time: Option<u32>,
    /// What is left of it when more is asked for.
    volume_threshold: Option<u64>,
    time_threshold: Option<u32>,
    /// Used of it; reported since the last request that asked; reported since the counts were
    /// closed.
    used: Usage,
    since_request: Usage,
    since_close: Usage,
    /// The next request asks for a quota.
    ask: bool,
    /// More was asked for at the threshold.
    threshold_met: bool,
    /// These are the final units, and what follows them if that is not the end.
    last: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    final_unit: Option<FinalUnit>,
    /// The usage of the final units was closed: any other is of traffic that needs no quota.
    after_final: bool,
    /// In ms since 1970.
    valid_until: Option<i64>,
    /// `quotaHoldingTime`, in seconds, and since when there was no traffic.
    holding: Option<u32>,
    idle_since: i64,
    /// `sdfHandl`: the traffic need not wait for the first answer.
    may_start: bool,
}

/// A rating group of a charging session.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Group {
    /// The triggers of the CHF for this group, which hold in place of those of the session.
    pub(crate) wanted: Option<BTreeMap<String, bool>>,
    time_limit: Option<u32>,
    volume_limit: Option<u64>,
    /// When its usage was last reported, or was to be, in ms since 1970, and the octets since.
    reported: i64,
    counted: u64,
    /// Triggers that were not looked at yet.
    met: Vec<String>,
    /// `None` for offline traffic.
    quota: Option<Quota>,
    mode: Mode,
    pub(crate) gate: Gate,
    /// What the UPF has with this gate for the traffic without a quota.
    #[serde(skip_serializing_if = "Option::is_none")]
    follows: Option<FinalUnit>,
}

/// What an answer meant for a group, for the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Answered {
    /// There is a quota, or none is needed.
    Goes,
    /// There is none, and why.
    Stopped(String),
}

fn each(a: Volumes, f: impl Fn(u64, usize) -> Option<u64>) -> Volumes {
    let of = |v: Option<u64>, n| v.and_then(|v| f(v, n));
    (of(a.0, 0), of(a.1, 1), of(a.2, 2))
}

fn volumes(usage: &Usage) -> [u64; 3] {
    [usage.total, usage.uplink, usage.downlink]
}

fn any(v: Volumes, f: impl Fn(u64) -> bool) -> bool {
    [v.0, v.1, v.2].into_iter().flatten().any(f)
}

impl Quota {
    /// What is left of it.
    fn left(&self) -> (Volumes, Option<u32>) {
        let used = volumes(&self.used);
        let volume = each(self.volume, |v, n| Some(v.saturating_sub(used[n])));
        let time = self.time.map(|t| {
            let used = u32::try_from(self.used.time).unwrap_or(u32::MAX);
            t.saturating_sub(used)
        });
        (volume, time)
    }

    fn is_used_up(&self) -> bool {
        let (volume, time) = self.left();
        any(volume, |v| v == 0) || time == Some(0)
    }

    fn is_below_threshold(&self) -> bool {
        let (volume, time) = self.left();
        self.volume_threshold
            .is_some_and(|t| any(volume, |v| v <= t))
            || self
                .time_threshold
                .zip(time)
                .is_some_and(|(t, left)| left <= t)
    }

    fn holding_ends(&self) -> Option<i64> {
        let holding = self.holding.filter(|_| self.state == State::Granted)?;
        Some(self.idle_since + i64::from(holding) * 1000)
    }
}

impl Group {
    /// The CHF did not turn `trigger` off for this group.
    fn is_on(&self, trigger: &str) -> bool {
        (self.wanted.as_ref()).is_none_or(|w| w.contains_key(trigger))
    }

    pub(crate) fn meet(&mut self, trigger: &str) {
        if !self.met.iter().any(|t| t == trigger) {
            self.met.push(trigger.to_string());
        }
    }

    /// Whether the counts are to be closed for a trigger first.
    pub(crate) fn has_met(&self) -> bool {
        !self.met.is_empty()
    }

    /// Whether it needs a URR of its own at the UPF.
    pub(crate) fn has_gate(&self) -> bool {
        self.quota.is_some() || self.volume_limit.is_some()
    }

    pub(crate) fn has_quota(&self) -> bool {
        self.quota.is_some()
    }

    /// Whether its traffic is under the control of a quota now.
    pub(crate) fn is_managed(&self) -> bool {
        let quota = self.quota.as_ref();
        quota.is_some_and(|q| match q.state {
            State::Free => false,
            State::Denied => charging::settings().without_quota.stops(),
            State::Final => !q.after_final,
            _ => true,
        })
    }

    /// The online traffic of the group begins, or ends (`None`). `may_start` is `sdfHandl`.
    /// Without a charging session (`refused`) it gets no quota.
    pub(crate) fn hold(&mut self, may_start: Option<bool>, refused: bool, now: i64) {
        match (may_start, &mut self.quota) {
            (Some(may_start), Some(quota)) => quota.may_start = may_start,
            (Some(may_start), quota) => {
                *quota = Some(Quota {
                    state: match refused {
                        true => State::Denied,
                        false => State::Waiting,
                    },
                    ask: !refused,
                    may_start,
                    ..Default::default()
                });
                self.reported = now;
            }
            (None, quota) => *quota = None,
        }
    }

    /// The charging session is over, and its traffic has no quota any more.
    pub(crate) fn deny(&mut self) {
        if let Some(quota) = &mut self.quota {
            quota.state = State::Denied;
            quota.ask = false;
        }
        self.renew_if_changed(false);
    }

    /// Whether the next request asks for a quota.
    pub(crate) fn asks(&self) -> bool {
        self.quota.as_ref().is_some_and(|q| q.ask)
    }

    pub(crate) fn ask(&mut self) {
        if let Some(quota) = &mut self.quota {
            quota.ask = true;
        }
    }

    /// A request goes out; `reports` says that it has used units of the group, with which the
    /// CHF takes back what is left (TS 32.290 §5.4.8.1). Whether it asks for a quota.
    pub(crate) fn request(&mut self, reports: bool) -> bool {
        let Some(quota) = &mut self.quota else {
            return false;
        };
        let goes_on = matches!(quota.state, State::Waiting | State::Granted | State::UsedUp);
        let ask = quota.ask || reports && goes_on;
        if ask {
            quota.ask = false;
            quota.since_request = quota.since_close;
        }
        ask
    }

    /// The UPF reported `report` of the URR of this group, which had the gate `at_upf`.
    pub(crate) fn count(&mut self, report: &UsageReport, at_upf: u32, now: i64) {
        let usage = &report.usage;
        self.counted = self.counted.saturating_add(usage.total);
        let limit = self.volume_limit.is_some_and(|l| self.counted >= l);
        if limit {
            self.meet(VOLUME_LIMIT);
        }
        let mut told = limit;
        if let Some(quota) = &mut self.quota {
            for counter in [
                &mut quota.used,
                &mut quota.since_request,
                &mut quota.since_close,
            ] {
                *counter = counter.with(usage, u64::saturating_add);
            }
            // Its time goes on without a packet.
            if usage.total > 0 {
                // The clock of the UPF may be another one.
                let last = report.last.map(|l| l * 1000);
                let last = last.filter(|l| (quota.idle_since..=now).contains(l));
                quota.idle_since = last.unwrap_or(now);
            }
            // The gate is shut, and a packet came.
            let came = usage.total > 0 || report.volume_quota;
            if quota.state == State::Idle && came {
                quota.state = State::Waiting;
                quota.ask = true;
                self.meet(START);
                told = true;
            }
        }
        told |= self.look_at_quota(report.time_quota, report.time_threshold);
        // It was measured against a gate that is replaced, or a threshold that is not the next
        // one: count from here.
        let replaced = at_upf != self.gate.number && self.mode == Mode::Units;
        let too_early = !told && (report.volume_threshold || report.time_threshold);
        if replaced || too_early {
            self.renew();
        }
    }

    /// Whether the quota is used up, or its threshold reached; the UPF may have said that of its
    /// time, which it does not give in fractions of a second.
    fn look_at_quota(&mut self, time_is_up: bool, time_threshold: bool) -> bool {
        let threshold_on = self.is_on(THRESHOLD);
        let exhausted_on = self.is_on(EXHAUSTED);
        let Some(quota) = self.quota.as_mut().filter(|q| q.state == State::Granted) else {
            return false;
        };
        let has_time = quota.time.is_some();
        if quota.is_used_up() || time_is_up && has_time {
            quota.state = match quota.last {
                true => State::Final,
                false => State::UsedUp,
            };
            quota.ask = !quota.last;
            self.meet(if exhausted_on { EXHAUSTED } else { START });
            return true;
        }
        let reached = quota.is_below_threshold()
            || time_threshold && has_time && quota.time_threshold.is_some();
        if reached && threshold_on && !quota.last && !quota.threshold_met {
            quota.threshold_met = true;
            quota.ask = true;
            self.meet(THRESHOLD);
            return true;
        }
        false
    }

    fn has_left(&self) -> bool {
        let quota = self.quota.as_ref();
        quota.is_some_and(|q| q.state == State::Granted)
    }

    /// The triggers of the group that `now` meets.
    pub(crate) fn triggers(&self, now: i64) -> Vec<String> {
        let mut met = self.met.clone();
        let is_due = |at: Option<i64>| at.is_some_and(|at| at <= now);
        if is_due(self.time_limit_at()) {
            met.push(TIME_LIMIT.into());
        }
        if is_due(self.valid_until()) {
            met.push(VALIDITY.into());
        }
        met
    }

    fn time_limit_at(&self) -> Option<i64> {
        Some(self.reported + i64::from(self.time_limit?) * 1000)
    }

    fn valid_until(&self) -> Option<i64> {
        let quota = self.quota.as_ref()?;
        let on = self.is_on(VALIDITY) || quota.state != State::Granted;
        quota.valid_until.filter(|_| on)
    }

    /// When the UPF is to be asked whether there was traffic.
    pub(crate) fn holding_ends(&self) -> Option<i64> {
        let quota = self.quota.as_ref().filter(|_| self.is_on(HOLDING))?;
        quota.holding_ends()
    }

    /// The UPF was asked for it at [`Self::holding_ends`], and `said` what there was.
    pub(crate) fn held(&mut self, said: bool, now: i64) {
        if self.holding_ends().is_none_or(|at| at > now) {
            return;
        }
        if let Some(quota) = &mut self.quota {
            if said {
                quota.state = State::Idle;
                quota.ask = false;
                self.meet(HOLDING);
            } else {
                quota.idle_since = now;
            }
        }
    }

    /// When something of the group is due without a report of the UPF.
    pub(crate) fn next_at(&self) -> Option<i64> {
        let at = [
            self.time_limit_at(),
            self.valid_until(),
            self.holding_ends(),
        ];
        at.into_iter().flatten().min()
    }

    /// Its counts were closed for `triggers`.
    pub(crate) fn closed(&mut self, triggers: &[String], now: i64) {
        self.counted = 0;
        self.reported = now;
        self.met.retain(|t| !triggers.contains(t));
        if let Some(quota) = &mut self.quota {
            quota.since_close = Usage::default();
            quota.after_final = quota.state == State::Final && quota.final_unit.is_some();
            if triggers.iter().any(|t| t == VALIDITY) {
                quota.valid_until = None;
                quota.ask = true;
            }
            quota.ask |= triggers.iter().any(|t| t == REAUTHORISATION);
        }
    }

    /// Take the triggers of the CHF for the group. An empty list turns all of them off.
    pub(crate) fn take_triggers(&mut self, information: &Value, now: i64) {
        let Some(list) = information["triggers"].as_array() else {
            return;
        };
        let of = Triggers::of(list);
        if (self.time_limit, self.volume_limit) == (None, None) {
            self.reported = now;
        }
        let limit_changed = self.volume_limit != of.volume_limit;
        (self.time_limit, self.volume_limit) = (of.time_limit, of.volume_limit);
        self.wanted = Some(of.wanted);
        if limit_changed {
            self.renew();
        }
    }

    /// Take the answer of the CHF for the group; `None` when it says nothing of a group that
    /// was asked for.
    pub(crate) fn take(&mut self, information: Option<&Value>, now: i64) -> Option<Answered> {
        let quota = self.quota.as_mut()?;
        let nothing = Value::Null;
        let is_there = information.is_some();
        let information = information.unwrap_or(&nothing);
        let result = information["resultCode"].as_str().unwrap_or("SUCCESS");
        let granted = &information["grantedUnit"];
        let volume = |name: &str| granted[name].as_u64();
        let seconds = |of: &Value| Some(u32::try_from(of.as_u64()?).unwrap_or(u32::MAX));
        let volumes = (
            volume("totalVolume"),
            volume("uplinkVolume"),
            volume("downlinkVolume"),
        );
        let time = seconds(&granted["time"]);
        let some = volumes != (None, None, None) || time.is_some();
        let indication = &information["finalUnitIndication"];
        let is_last = indication["finalUnitAction"].is_string();
        let final_unit = FinalUnit::of(indication);
        let valid_for = seconds(&information["validityTime"]).filter(|s| *s > 0);
        let valid_until = valid_for.map(|s| now + i64::from(s) * 1000);
        let answered = match result {
            "QUOTA_MANAGEMENT_NOT_APPLICABLE" => {
                quota.state = State::Free;
                Answered::Goes
            }
            "END_USER_SERVICE_DENIED"
            | "QUOTA_LIMIT_REACHED"
            | "END_USER_SERVICE_REJECTED"
            | "USER_UNKNOWN"
            | "RATING_FAILED" => {
                quota.state = State::Denied;
                Answered::Stopped(result.into())
            }
            _ if some => {
                *quota = Quota {
                    state: State::Granted,
                    volume: volumes,
                    time,
                    // One that is reached from the start would ask without an end.
                    volume_threshold: (information["volumeQuotaThreshold"].as_u64())
                        .filter(|t| !any(volumes, |v| v <= *t)),
                    time_threshold: seconds(&information["timeQuotaThreshold"])
                        .filter(|t| time.is_some_and(|time| time > *t)),
                    used: quota.since_request,
                    last: is_last,
                    final_unit,
                    holding: seconds(&information["quotaHoldingTime"])
                        .or(Some(charging::settings().quota_holding_seconds))
                        .filter(|s| *s > 0),
                    idle_since: now,
                    may_start: quota.may_start,
                    since_request: quota.since_request,
                    since_close: quota.since_close,
                    ..Default::default()
                };
                match any(volumes, |v| v == 0) || time == Some(0) {
                    true if is_last => {
                        quota.state = State::Final;
                        Answered::Stopped("no units, and these are the final ones".into())
                    }
                    true => {
                        quota.state = State::Denied;
                        Answered::Stopped("no units".into())
                    }
                    false => Answered::Goes,
                }
            }
            _ if is_last => {
                quota.state = State::Final;
                quota.final_unit = final_unit;
                Answered::Stopped("no units, and these are the final ones".into())
            }
            _ if matches!(quota.state, State::Waiting | State::UsedUp) => {
                quota.state = State::Denied;
                let why = match is_there {
                    true => "the answer has no units",
                    false => "the answer does not have the rating group",
                };
                Answered::Stopped(why.into())
            }
            // The rest of what it has may be used (TS 32.290 §5.4.2).
            _ => return None,
        };
        quota.ask = false;
        quota.valid_until = valid_until;
        if quota.state == State::Granted {
            // What was used meanwhile may be all of it: then the gate is shut.
            self.mode = match self.look_at_quota(false, false) && !self.has_left() {
                true => Mode::All,
                false => Mode::Units,
            };
            self.renew();
        }
        self.renew_if_changed(false);
        Some(answered)
    }

    /// What the gate is to let through. While no CHF answers and the session goes on without
    /// one (`opened`), that is all but what a CHF has stopped.
    fn mode(&self, opened: bool) -> Mode {
        let Some(quota) = &self.quota else {
            return Mode::All;
        };
        let or_nothing = |open: bool| if open { Mode::All } else { Mode::Nothing };
        match quota.state {
            State::Waiting => or_nothing(opened || quota.may_start),
            // The UPF stopped it.
            State::UsedUp if !opened && self.mode == Mode::Units => Mode::Units,
            State::UsedUp => or_nothing(opened),
            State::Idle if quota.may_start => Mode::First,
            State::Idle | State::Final => Mode::Nothing,
            State::Granted => Mode::Units,
            State::Free => Mode::All,
            State::Denied => or_nothing(!charging::settings().without_quota.stops()),
        }
    }

    /// What follows the quota that the group has, or had last.
    pub(crate) fn final_unit(&self) -> Option<&FinalUnit> {
        let quota = self.quota.as_ref()?;
        let is_on = quota.state == State::Final || quota.last && quota.state == State::Granted;
        quota.final_unit.as_ref().filter(|_| is_on)
    }

    /// The UPF refused it: the traffic stops after the last quota.
    pub(crate) fn drop_final_unit(&mut self) {
        if let Some(quota) = &mut self.quota {
            quota.final_unit = None;
        }
    }

    /// Give the UPF another gate if it is to let something else through.
    pub(crate) fn renew_if_changed(&mut self, opened: bool) {
        let mode = self.mode(opened);
        let is_other = mode != self.mode || self.final_unit() != self.follows.as_ref();
        if is_other || self.gate.number == 0 && self.has_gate() {
            self.mode = mode;
            self.renew();
        }
    }

    fn renew(&mut self) {
        let mut gate = Gate {
            number: self.gate.number.wrapping_add(1).max(1),
            ..Default::default()
        };
        match (self.mode, &self.quota) {
            (Mode::Units, Some(quota)) => {
                (gate.volume, gate.time) = quota.left();
                if !quota.threshold_met && !quota.last {
                    let until = |left: u64, threshold: u64| {
                        Some(left.saturating_sub(threshold)).filter(|t| *t > 0)
                    };
                    let threshold = quota.volume_threshold;
                    gate.volume_threshold =
                        each(gate.volume, |v, _| threshold.and_then(|t| until(v, t)));
                    let time = gate.time.zip(quota.time_threshold);
                    let time = time.and_then(|(left, t)| until(left.into(), t.into()));
                    gate.time_threshold = time.and_then(|t| u32::try_from(t).ok());
                }
            }
            (Mode::Nothing, _) => gate.volume.0 = Some(0),
            (Mode::First, _) => gate.volume_threshold.0 = Some(1),
            _ => {}
        }
        if let Some(limit) = self.volume_limit {
            let left = limit.saturating_sub(self.counted);
            let left = if left == 0 { limit } else { left };
            let total = &mut gate.volume_threshold.0;
            *total = Some(total.map_or(left, |t| t.min(left)));
        }
        self.gate = gate;
        self.follows = self.final_unit().cloned();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn used(total: u64) -> UsageReport {
        UsageReport {
            usage: Usage {
                total,
                uplink: total,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    fn asked() -> Group {
        let mut group = Group::default();
        group.hold(Some(false), false, 0);
        group.renew_if_changed(false);
        assert_eq!(group.gate.volume.0, Some(0), "it waits");
        assert!(group.request(false));
        group
    }

    fn at_upf(group: &mut Group, total: u64) {
        let number = group.gate.number;
        group.count(&used(total), number, 0);
        group.renew_if_changed(false);
    }

    /// A quota is for what is used after its request. What the UPF reported since then is taken
    /// off, and what is in the counts that are not closed yet at the next request, too.
    #[test]
    fn what_was_used_meanwhile_is_taken_off_2737() {
        let mut group = asked();
        let quota = json!({ "grantedUnit": { "totalVolume": 1000 }, "volumeQuotaThreshold": 300 });
        assert_eq!(group.take(Some(&quota), 0), Some(Answered::Goes));
        assert_eq!(group.gate.volume.0, Some(1000));
        assert_eq!(group.gate.volume_threshold.0, Some(700));
        at_upf(&mut group, 700);
        assert_eq!(group.triggers(0), [THRESHOLD]);
        group.closed(&[THRESHOLD.into()], 0);
        assert!(group.request(true));
        at_upf(&mut group, 100);
        assert!(group.triggers(0).is_empty(), "it asked for more already");
        let before = group.gate.number;
        assert_eq!(group.take(Some(&quota), 0), Some(Answered::Goes));
        assert_eq!(group.gate.volume.0, Some(900));
        assert_eq!(group.gate.volume_threshold.0, Some(600));
        assert_ne!(group.gate.number, before);
        // The UPF reports before it has that one.
        group.count(&used(50), before, 0);
        assert_eq!(group.gate.volume.0, Some(850));
        // Not closed when the next request goes out.
        assert!(group.request(true));
        assert_eq!(group.take(Some(&quota), 0), Some(Answered::Goes));
        assert_eq!(group.gate.volume.0, Some(850));
        group.closed(&[], 0);
        assert!(group.request(true));
        // All of it was used meanwhile: the gate is shut at once.
        at_upf(&mut group, 849);
        group.renew_if_changed(true);
        at_upf(&mut group, 151);
        assert_eq!(group.take(Some(&quota), 0), Some(Answered::Goes));
        assert_eq!(group.gate.volume.0, Some(0));
        assert!(group.asks());
    }

    /// The same quota given again is another gate, so that the UPF counts from there.
    #[test]
    fn the_same_quota_again_is_a_new_one_2737() {
        let mut group = asked();
        let quota = json!({ "grantedUnit": { "totalVolume": 1000 } });
        group.take(Some(&quota), 0);
        let first = group.gate;
        group.request(true);
        group.take(Some(&quota), 0);
        let second = group.gate;
        assert_ne!(first, second);
        assert_eq!((first.volume, first.time), (second.volume, second.time));
    }

    /// A quota in each direction, and one of time with its threshold. A threshold that is not
    /// below the quota would ask without an end: it is left out.
    #[test]
    fn each_kind_of_quota_2737() {
        let gate = |granted: Value| {
            let mut group = asked();
            group.take(Some(&granted), 0);
            assert!(!group.asks() && group.triggers(0).is_empty(), "{granted}");
            group.gate
        };
        let both = gate(json!({
            "grantedUnit": { "uplinkVolume": 500, "downlinkVolume": 900 },
            "volumeQuotaThreshold": 100,
        }));
        assert_eq!(both.volume, (None, Some(500), Some(900)));
        assert_eq!(both.volume_threshold, (None, Some(400), Some(800)));
        assert_eq!((both.time, both.time_threshold), (None, None));
        let time = gate(json!({ "grantedUnit": { "time": 60 }, "timeQuotaThreshold": 20 }));
        assert_eq!((time.time, time.time_threshold), (Some(60), Some(40)));
        assert_eq!(time.volume, (None, None, None));
        for threshold in [500, 501] {
            let gate = gate(json!({
                "grantedUnit": { "totalVolume": 500, "time": 500 },
                "volumeQuotaThreshold": threshold, "timeQuotaThreshold": threshold,
            }));
            assert_eq!(gate.volume_threshold, (None, None, None));
            assert_eq!(gate.time_threshold, None);
        }
    }

    /// The UPF says that a time is over, whose seconds it gives without fractions.
    #[test]
    fn the_upf_says_that_the_time_is_over_2737() {
        let quota = json!({ "grantedUnit": { "time": 60 }, "timeQuotaThreshold": 20 });
        let after = |time, time_threshold, time_quota| {
            let mut group = asked();
            group.take(Some(&quota), 0);
            let usage = Usage {
                time,
                ..Default::default()
            };
            let report = UsageReport {
                usage,
                time_threshold,
                time_quota,
                ..Default::default()
            };
            group.count(&report, group.gate.number, 0);
            group.triggers(0)
        };
        assert_eq!(after(39, true, false), [THRESHOLD]);
        assert_eq!(after(59, false, true), [EXHAUSTED]);
        assert_eq!(after(60, false, false), [EXHAUSTED]);
        assert!(after(39, false, false).is_empty());
    }

    /// The CHF turned the triggers of the quota off: a threshold and the times are not told.
    /// A quota that is used up still asks for the next one, as traffic without a quota.
    #[test]
    fn triggers_that_the_chf_does_not_want_2737() {
        let mut group = asked();
        let quota = json!({
            "triggers": [], "validityTime": 5, "quotaHoldingTime": 5,
            "grantedUnit": { "totalVolume": 1000 }, "volumeQuotaThreshold": 300,
        });
        group.take_triggers(&quota, 0);
        group.take(Some(&quota), 0);
        assert_eq!((group.next_at(), group.holding_ends()), (None, None));
        at_upf(&mut group, 900);
        assert!(group.triggers(10_000).is_empty() && !group.asks());
        at_upf(&mut group, 100);
        assert_eq!(group.triggers(0), [START]);
        assert!(group.asks());
        // Those of the quota alone are on without a list.
        let mut group = asked();
        group.take(Some(&quota), 0);
        assert_eq!(group.holding_ends(), Some(5000));
        assert_eq!(group.triggers(5000), [VALIDITY]);
    }

    /// After its validity time each answer is asked for again, also one without a quota.
    #[test]
    fn an_answer_is_valid_for_a_time_2737() {
        for result in ["QUOTA_MANAGEMENT_NOT_APPLICABLE", "QUOTA_LIMIT_REACHED"] {
            let mut group = asked();
            group.take(Some(&json!({ "resultCode": result, "validityTime": 5 })), 0);
            assert_eq!(group.next_at(), Some(5000));
            assert!(group.triggers(4999).is_empty());
            assert_eq!(group.triggers(5000), [VALIDITY]);
            group.closed(&[VALIDITY.into()], 5000);
            assert!(group.triggers(9000).is_empty());
            assert!(group.request(true), "{result}");
        }
    }

    /// An answer that says nothing of the group leaves it the rest of its quota.
    #[test]
    fn the_rest_of_a_quota_stays_2737() {
        let mut group = asked();
        let quota = json!({ "grantedUnit": { "totalVolume": 1000 } });
        group.take(Some(&quota), 0);
        let gate = group.gate;
        for says in [None, Some(&json!({ "ratingGroup": 10 }))] {
            assert!(group.request(true));
            assert_eq!(group.take(says, 0), None);
            assert_eq!(group.gate, gate);
        }
        at_upf(&mut group, 1000);
        assert_eq!(group.triggers(0), [EXHAUSTED]);
    }

    #[test]
    fn the_time_limit_of_a_group_2737() {
        let limit = json!({ "triggers": [{ "triggerType": "TIME_LIMIT", "timeLimit": 5 }] });
        let mut group = Group::default();
        group.take_triggers(&limit, 1000);
        assert_eq!(group.next_at(), Some(6000));
        assert!(group.triggers(5999).is_empty());
        assert_eq!(group.triggers(6000), [TIME_LIMIT]);
        group.closed(&[TIME_LIMIT.into()], 6000);
        assert!(group.triggers(6000).is_empty());
        assert_eq!(group.next_at(), Some(11_000));
    }

    /// The volume limit of a group counts from its last report, whenever that was.
    #[test]
    fn the_volume_limit_counts_from_the_last_report_2737() {
        let limit = json!({ "triggers": [{ "triggerType": "VOLUME_LIMIT", "volumeLimit": 1000 }] });
        let mut group = Group::default();
        group.take_triggers(&limit, 0);
        assert_eq!(group.gate.volume_threshold.0, Some(1000));
        at_upf(&mut group, 400);
        group.closed(&["PLMN_CHANGE".into()], 0);
        // The UPF goes on to its threshold, which comes too early.
        let early = UsageReport {
            volume_threshold: true,
            ..used(600)
        };
        group.count(&early, group.gate.number, 0);
        assert!(group.triggers(0).is_empty());
        assert_eq!(group.gate.volume_threshold.0, Some(400));
        at_upf(&mut group, 400);
        assert_eq!(group.triggers(0), [VOLUME_LIMIT]);
    }
}
