//! When an events subscription reports, and what a consumer that does not answer costs
//! (TS 29.520 §4.2.2.2.2, #2879 to #2882, #2890, #2891, #2896).
//!
//! The method and the period in force come from `evtReq` first (TS 29.520 Table
//! 5.1.6.2.2-1 NOTE 1 and 2), then from the event. A threshold is looked at after each
//! load sample and on each dispatcher tick; a period counts from the last report of its
//! own event. No clause says what to do with a consumer that does not answer: the
//! numbers below are this NWDAF's.

use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{json, Map, Value};

use crate::context::{AnalyticsSubscription, EventSubscription, NotificationMethod, NwdafContext};

/// The wait after the first failed notification; it doubles with each further one.
pub const FIRST_RETRY_SECS: u64 = 10;
/// The longest wait.
pub const LAST_RETRY_SECS: u64 = 600;
/// A subscription whose consumer took nothing for this long ends.
pub const GIVE_UP_SECS: u64 = 24 * 3600;

/// `evtReq` (TS 29.523 `ReportingInformation`), as far as it is honoured.
/// `maxReportNbr` is [`AnalyticsSubscription::max_report_nbr`].
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct EvtReq {
    #[serde(default)]
    pub notif_method: Option<EvtNotifMethod>,
    #[serde(default)]
    pub rep_period_secs: Option<u64>,
    /// `monDur` as received: "it shall be present in the subscription response".
    #[serde(default)]
    pub mon_dur: Option<String>,
    /// `immRep`: the answer to the subscription has the reports (#2884).
    #[serde(default)]
    pub imm_rep: Option<bool>,
}

/// TS 29.508 `NotificationMethod`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EvtNotifMethod {
    Periodic,
    OneTime,
    OnEventDetection,
}

/// How an event is reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// Each period of so many seconds; `None` is once.
    Periodic(Option<u64>),
    Threshold,
    OneTime,
}

/// What failed deliveries leave on a subscription. Not stored over a restart.
#[derive(Debug, Clone, Default)]
pub struct Backoff {
    failures: u32,
    /// Seconds of the epoch.
    failing_since: u64,
    not_before: u64,
}

impl Backoff {
    pub fn waits(&self, now: u64) -> bool {
        now < self.not_before
    }

    pub fn failures(&self) -> u32 {
        self.failures
    }

    #[cfg(test)]
    pub fn end_wait(&mut self) {
        self.not_before = 0;
    }

    /// Note a failure; true when the consumer has failed for [`GIVE_UP_SECS`].
    pub(crate) fn failed(&mut self, now: u64) -> bool {
        if self.failures == 0 {
            self.failing_since = now;
        }
        let doubled = FIRST_RETRY_SECS.saturating_mul(1 << self.failures.min(10));
        self.not_before = now.saturating_add(doubled.min(LAST_RETRY_SECS));
        self.failures = self.failures.saturating_add(1);
        now.saturating_sub(self.failing_since) >= GIVE_UP_SECS
    }
}

/// Tells one content of a subscription from the next (PUT), so that the outcome of a
/// notification is not noted on another one.
pub fn next_revision() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

impl AnalyticsSubscription {
    pub fn method_of(&self, event: &EventSubscription) -> Method {
        let period = self.evt_req.rep_period_secs.or(event.rep_period_secs);
        let periodic = Method::Periodic(period.or(self.repetition_period_secs));
        match (self.evt_req.notif_method, event.notification_method) {
            (Some(EvtNotifMethod::Periodic), _) => periodic,
            (Some(EvtNotifMethod::OneTime), _) => Method::OneTime,
            (Some(EvtNotifMethod::OnEventDetection), _) => Method::Threshold,
            (None, Some(NotificationMethod::Periodic)) => periodic,
            (None, Some(NotificationMethod::Threshold)) => Method::Threshold,
            // A request without a method and a threshold is refused. A record of an
            // older state file may be one; it was served as periodic.
            (None, None) if event.load_level_thresholds().is_empty() => periodic,
            (None, None) => Method::Threshold,
        }
    }

    /// Whether the `index`th event may be reported at `now`. A threshold may be at any
    /// time; whether it was crossed is another question.
    pub fn event_is_due(&self, index: usize, now: u64) -> bool {
        let Some(event) = self.events.get(index) else {
            return false;
        };
        let last = match self.event_reports.get(&index) {
            Some(last) => Some(*last),
            // A record of an older state file has one time for all events.
            None if self.event_reports.is_empty() => self.last_notification_time,
            None => None,
        };
        match (self.method_of(event), last) {
            (Method::Threshold, _) | (_, None) => true,
            (Method::OneTime | Method::Periodic(None), Some(_)) => false,
            (Method::Periodic(Some(period)), Some(last)) => now.saturating_sub(last) >= period,
        }
    }

    /// Whether an event other than a threshold is due. `event_is_due` has the threshold.
    pub fn has_due_period(&self, now: u64) -> bool {
        self.active
            && !self.backoff.waits(now)
            && self.termination_cause().is_none()
            && self.events.iter().enumerate().any(|(i, e)| {
                e.event.is_supported()
                    && self.method_of(e) != Method::Threshold
                    && self.event_is_due(i, now)
            })
    }

    /// `evtReq` of the response, `None` when the request had nothing of it.
    pub fn evt_req_json(&self) -> Option<Value> {
        let mut obj = Map::new();
        if let Some(method) = self.evt_req.notif_method {
            obj.insert("notifMethod".into(), json!(method));
        }
        if let Some(max) = self.max_report_nbr {
            obj.insert("maxReportNbr".into(), json!(max));
        }
        if let Some(until) = &self.evt_req.mon_dur {
            obj.insert("monDur".into(), json!(until));
        }
        if let Some(period) = self.evt_req.rep_period_secs {
            obj.insert("repPeriod".into(), json!(period));
        }
        if let Some(immediate) = self.evt_req.imm_rep {
            obj.insert("immRep".into(), json!(immediate));
        }
        (!obj.is_empty()).then_some(Value::Object(obj))
    }
}

type Refusal = (String, &'static str);

fn incorrect(what: &str) -> Refusal {
    (what.to_string(), "OPTIONAL_IE_INCORRECT")
}

/// A `DurationSec` of at least one second.
pub fn parse_period(of: &Value, name: &str) -> Result<Option<u64>, Refusal> {
    match of.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => match v.as_u64() {
            Some(secs) if secs > 0 => Ok(Some(secs)),
            _ => Err(incorrect(&format!("{name} is not a number of seconds"))),
        },
    }
}

/// `evtReq` and the time the subscription ends: [`u64::MAX`] without `monDur`, "there is
/// no time limit" (TS 29.523 §5.6.2.4).
pub fn parse_evt_req(evt_req: &Value) -> Result<(EvtReq, u64), Refusal> {
    let notif_method = match evt_req.get("notifMethod") {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            serde_json::from_value(v.clone())
                .map_err(|_| incorrect("evtReq.notifMethod is not known"))?,
        ),
    };
    let (mon_dur, ends) = match evt_req.get("monDur") {
        None | Some(Value::Null) => (None, u64::MAX),
        Some(v) => {
            let at = v
                .as_str()
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                .ok_or_else(|| incorrect("evtReq.monDur is not a date-time"))?;
            let ends = u64::try_from(at.timestamp()).unwrap_or(0);
            (v.as_str().map(String::from), ends)
        }
    };
    let rep_period_secs = parse_period(evt_req, "repPeriod")?;
    let imm_rep = match evt_req.get("immRep") {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_bool()
                .ok_or_else(|| incorrect("evtReq.immRep is not a boolean"))?,
        ),
    };
    let parsed = EvtReq {
        imm_rep,
        notif_method,
        rep_period_secs,
        mon_dur,
    };
    Ok((parsed, ends))
}

/// Refuse a supported event that lacks what its method needs.
pub fn check_methods(sub: &AnalyticsSubscription) -> Result<(), Refusal> {
    let missing = |what: &str| Err((what.to_string(), "MANDATORY_IE_MISSING"));
    for event in sub.events.iter().filter(|e| e.event.is_supported()) {
        let thresholds = event.load_level_thresholds();
        let named = sub.evt_req.notif_method.is_some() || event.notification_method.is_some();
        match sub.method_of(event) {
            Method::Threshold if thresholds.is_empty() => {
                return missing("a threshold is needed for the notification method THRESHOLD")
            }
            // `method_of` serves a stored record without either as periodic.
            Method::Periodic(_) if !named => {
                return missing(
                    "a threshold is needed: the default notification method is THRESHOLD",
                )
            }
            Method::Periodic(None) => {
                return missing(
                    "a repetition period is needed for the notification method PERIODIC",
                )
            }
            _ => {}
        }
    }
    Ok(())
}

impl NwdafContext {
    /// Note a delivered report of the events `indexes` of `sub`.
    pub fn note_delivery(&self, sub: &AnalyticsSubscription, indexes: &[usize], now: u64) {
        self.with_revision(sub, |held| {
            held.last_notification_time = Some(now);
            held.reports_sent = held.reports_sent.saturating_add(1);
            held.event_reports.extend(indexes.iter().map(|i| (*i, now)));
            held.backoff = Backoff::default();
        });
    }

    /// Note a report of `sub` that its consumer did not take. True when that has gone on
    /// for [`GIVE_UP_SECS`].
    pub fn note_failure(&self, sub: &AnalyticsSubscription, now: u64) -> bool {
        let mut give_up = false;
        self.with_revision(sub, |held| give_up = held.backoff.failed(now));
        give_up
    }
}
