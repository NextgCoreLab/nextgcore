//! #2873: what a usage limit of the policy data allows (TS 29.519 `UsageMonDataLimit` and
//! `UsageMonData`), and what an SMF reports as used (TS 29.512 `AccuUsageReport`).

use nextgcore_sbi::datetime::{epoch_to_rfc3339_signed, rfc3339_to_epoch_signed};
use serde_json::{json, Map, Value};

/// Time, total volume, uplink volume and downlink volume: the order of the arrays below.
const KINDS: usize = 4;
/// The members of a `UsageThreshold` (TS 29.122).
const THRESHOLD: [&str; KINDS] = ["duration", "totalVolume", "uplinkVolume", "downlinkVolume"];
/// The thresholds of a `UsageMonitoringData`.
const DECISION: [&str; KINDS] = [
    "timeThreshold",
    "volumeThreshold",
    "volumeThresholdUplink",
    "volumeThresholdDownlink",
];
/// The members of an `AccuUsageReport`, before and after the monitoring time.
const REPORT: [[&str; KINDS]; 2] = [
    [
        "timeUsage",
        "volUsage",
        "volUsageUplink",
        "volUsageDownlink",
    ],
    [
        "nextTimeUsage",
        "nextVolUsage",
        "nextVolUsageUplink",
        "nextVolUsageDownlink",
    ],
];
/// The least that is worth a report of its own: a minute, or a megabyte.
const LEAST_SHARE: [u64; KINDS] = [60, 1_000_000, 1_000_000, 1_000_000];

/// Seconds and octets, of each kind that is limited.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Amount([Option<u64>; KINDS]);

impl Amount {
    /// `None` when it limits nothing.
    fn read(threshold: Option<&Value>) -> Result<Option<Self>, String> {
        let Some(threshold) = threshold.filter(|t| !t.is_null()) else {
            return Ok(None);
        };
        let mut amount = Self::default();
        for (kind, member) in amount.0.iter_mut().zip(THRESHOLD) {
            *kind = match &threshold[member] {
                Value::Null => None,
                v => Some(v.as_u64().ok_or(format!("{member} is not an amount"))?),
            };
        }
        Ok(Some(amount).filter(|a| a.0.iter().any(Option::is_some)))
    }

    fn to_threshold(self) -> Value {
        let limited = THRESHOLD.into_iter().zip(self.0);
        let members = limited.filter_map(|(member, n)| Some((member.to_string(), json!(n?))));
        Value::Object(members.collect())
    }

    /// The thresholds of a `UsageMonitoringData`; with `nulls` those it does not have are
    /// taken away at the SMF.
    pub fn thresholds(self, nulls: bool) -> Map<String, Value> {
        let kinds = DECISION.into_iter().zip(self.0);
        let stated = kinds.filter(|(_, n)| nulls || n.is_some());
        stated.map(|(m, n)| (m.to_string(), json!(n))).collect()
    }

    /// Whether one of its kinds is at zero.
    pub fn is_used_up(self) -> bool {
        self.0.contains(&Some(0))
    }

    pub fn less(mut self, used: Used) -> Self {
        for (left, used) in self.0.iter_mut().zip(used.0) {
            *left = left.map(|l| l.saturating_sub(used));
        }
        self
    }

    /// Whether a session that holds `self` as its threshold has to get `share` instead: it
    /// is limited otherwise, or may use more than its part.
    pub fn is_over(self, share: Self) -> bool {
        self.0
            .iter()
            .zip(share.0)
            .any(|(held, share)| held.is_some() != share.is_some() || *held > share)
    }
}

/// Seconds and octets used, of each kind.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Used([u64; KINDS]);

impl Used {
    pub fn is_zero(self) -> bool {
        self == Self::default()
    }

    pub fn add(&mut self, more: Self) {
        for (sum, n) in self.0.iter_mut().zip(more.0) {
            *sum = sum.saturating_add(n);
        }
    }

    pub fn take_off(&mut self, part: Self) {
        for (sum, n) in self.0.iter_mut().zip(part.0) {
            *sum = sum.saturating_sub(n);
        }
    }
}

/// The `accuUsageReports` of `body`: the `umId` and the usage of each. `Err` says which
/// member is wrong, and then none of them counts.
pub fn reports(body: &Value) -> Result<Vec<(String, Used)>, String> {
    let list = match &body["accuUsageReports"] {
        Value::Null => return Ok(Vec::new()),
        Value::Array(list) => list,
        _ => return Err("accuUsageReports is not an array".to_string()),
    };
    list.iter().map(one_report).collect()
}

fn one_report(report: &Value) -> Result<(String, Used), String> {
    let id = report["refUmIds"].as_str();
    let id = id.ok_or("accuUsageReports: refUmIds is not a string")?;
    let mut used = Used::default();
    for members in REPORT {
        let mut part = [None; KINDS];
        for (n, member) in part.iter_mut().zip(members) {
            *n = match &report[member] {
                Value::Null => None,
                v => Some(v.as_u64().ok_or(format!("{member} is not an amount"))?),
            };
        }
        let [time, total, up, down] = part;
        let (time, up, down) = (time.unwrap_or(0), up.unwrap_or(0), down.unwrap_or(0));
        let total = total.unwrap_or(up.saturating_add(down));
        used.add(Used([time, total, up, down]));
    }
    Ok((id.to_string(), used))
}

/// What a limit allows at a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Allowance {
    /// What is left, as far as the UDR knows.
    pub left: Amount,
    /// When it starts anew.
    pub reset: Option<i64>,
    /// The least a session gets while there is as much.
    least: [u64; KINDS],
}

impl Allowance {
    /// The threshold of each of `sessions` sessions that use up `left` together.
    ///
    /// They have no more together than there is, so the limit is not passed, except by the
    /// smallest shares: without a least one, the last octets would take a report each.
    pub fn share(&self, left: Amount, sessions: usize) -> Amount {
        let sessions = u64::try_from(sessions).unwrap_or(u64::MAX).max(1);
        let mut share = left;
        for (n, least) in share.0.iter_mut().zip(self.least) {
            *n = n.map(|left| (left / sessions).max(left.min(least)));
        }
        share
    }
}

/// A limit at a time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Reading {
    /// `None` when there is nothing to monitor now.
    pub allowance: Option<Allowance>,
    /// When to read it again: it starts, ends or starts anew.
    pub changes_at: Option<i64>,
}

/// The limit `limit` (`UsageMonDataLimit`) with what the UDR has as left (`UsageMonData`),
/// at `now`. Either may be missing.
pub fn read(limit: Option<&Value>, data: Option<&Value>, now: i64) -> Result<Reading, String> {
    let none = Value::Null;
    let (limit, data) = (limit.unwrap_or(&none), data.unwrap_or(&none));
    let start = date(limit, "startDate")?;
    let mut end = date(limit, "endDate")?;
    let whole = Amount::read(limit.get("usageLimit"))?;
    let remaining = Amount::read(data.get("allowedUsage"))?;
    let reset = date(data, "resetTime")?;
    let period = match &limit["resetPeriod"] {
        Value::Null => None,
        p => Some(Period::read(p)?),
    };
    let mut next = None;
    if let Some(period) = period {
        let start = start.ok_or("a resetPeriod without a startDate")?;
        if let Some(max) = limit["resetPeriod"]["maxNumPeriod"].as_u64() {
            let last = period.after(start, i64::try_from(max).unwrap_or(i64::MAX));
            end = [end, last].into_iter().flatten().min();
        }
        if start <= now {
            next = Some(period.next(start, now).ok_or("no next reset")?);
        }
    }
    if let Some(start) = start.filter(|s| *s > now) {
        return Ok(Reading {
            allowance: None,
            changes_at: Some(start),
        });
    }
    if end.is_some_and(|end| end <= now) {
        return Ok(Reading::default());
    }
    // "The allowedUsage is only applicable if the resetTime is in the future."
    let current = remaining.filter(|_| reset.is_none_or(|r| r > now));
    let reset = current.and(reset).or(next);
    let left = match (current, whole) {
        (Some(mut left), Some(whole)) => {
            for (left, whole) in left.0.iter_mut().zip(whole.0) {
                *left = left.or(whole);
            }
            left
        }
        (Some(left), None) | (None, Some(left)) => left,
        (None, None) => return Ok(Reading::default()),
    };
    let mut least = LEAST_SHARE;
    for (least, whole) in least.iter_mut().zip(whole.unwrap_or_default().0) {
        *least = (*least).max(whole.unwrap_or(0) / 100);
    }
    Ok(Reading {
        allowance: Some(Allowance { left, reset, least }),
        changes_at: [reset, end].into_iter().flatten().min(),
    })
}

/// The UsageMonData to store when `left` is left of `limit`.
pub fn to_store(
    id: &str,
    limit: Option<&Value>,
    data: Option<&Value>,
    left: Amount,
    reset: Option<i64>,
) -> Value {
    let mut doc = data.and_then(Value::as_object).cloned().unwrap_or_default();
    doc.insert("limitId".to_string(), json!(id));
    for member in ["scopes", "umLevel"] {
        if let Some(v) = limit.and_then(|l| l.get(member)) {
            doc.entry(member).or_insert_with(|| v.clone());
        }
    }
    doc.insert("allowedUsage".to_string(), left.to_threshold());
    match reset {
        Some(reset) => doc.insert("resetTime".into(), json!(epoch_to_rfc3339_signed(reset))),
        None => doc.remove("resetTime"),
    };
    Value::Object(doc)
}

fn date(doc: &Value, member: &str) -> Result<Option<i64>, String> {
    match &doc[member] {
        Value::Null => Ok(None),
        v => match v.as_str().and_then(rfc3339_to_epoch_signed) {
            Some(at) => Ok(Some(at)),
            None => Err(format!("{member} is not a date and time")),
        },
    }
}

/// A `TimePeriod`.
#[derive(Debug, Clone, Copy)]
enum Period {
    Seconds(i64),
    Months(i64),
}

impl Period {
    fn read(period: &Value) -> Result<Self, String> {
        Ok(match period["period"].as_str() {
            Some("HOURLY") => Period::Seconds(3600),
            Some("DAILY") => Period::Seconds(86_400),
            Some("WEEKLY") => Period::Seconds(7 * 86_400),
            Some("MONTHLY") => Period::Months(1),
            Some("YEARLY") => Period::Months(12),
            _ => return Err("resetPeriod.period is not known".to_string()),
        })
    }

    /// The end of the `n`th period from `start`. In a month that is too short, its last day.
    fn after(self, start: i64, n: i64) -> Option<i64> {
        let months = match self {
            Period::Seconds(s) => return start.checked_add(s.checked_mul(n)?),
            Period::Months(m) => m.checked_mul(n)?,
        };
        let (year, month, day, time) = calendar(start)?;
        let months = (year * 12 + month - 1).checked_add(months)?;
        let (year, month) = (months.div_euclid(12), months.rem_euclid(12) + 1);
        (28..=day).rev().chain([day]).find_map(|day| {
            rfc3339_to_epoch_signed(&format!("{year:04}-{month:02}-{day:02}{time}"))
        })
    }

    /// The first end of a period after `now`, which is not before `start`.
    fn next(self, start: i64, now: i64) -> Option<i64> {
        let past = match self {
            Period::Seconds(s) => (now - start) / s,
            Period::Months(m) => {
                let ((y0, m0, ..), (y1, m1, ..)) = (calendar(start)?, calendar(now)?);
                ((y1 - y0) * 12 + m1 - m0) / m
            }
        };
        let mut ends = (past..=past + 1).filter_map(|n| self.after(start, n));
        ends.find(|end| *end > now)
    }
}

/// Year, month, day and the rest of the date and time of `epoch`, in UTC.
fn calendar(epoch: i64) -> Option<(i64, i64, i64, String)> {
    let text = epoch_to_rfc3339_signed(epoch);
    let (date, time) = text.split_at_checked(10)?;
    let mut parts = date.split('-').map(|n| n.parse().ok());
    let mut part = || parts.next().flatten();
    Some((part()?, part()?, part()?, time.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(text: &str) -> i64 {
        rfc3339_to_epoch_signed(text).expect(text)
    }

    fn left(reading: &Reading) -> Value {
        reading.allowance.expect("applies").left.to_threshold()
    }

    #[test]
    fn a_limit_applies_from_its_start_to_its_end_2873() {
        let limit = json!({
            "startDate": "2026-01-01T00:00:00Z", "endDate": "2026-02-01T00:00:00Z",
            "usageLimit": { "totalVolume": 10, "duration": 5 },
        });
        let read = |now| read(Some(&limit), None, at(now)).unwrap();
        let early = read("2025-12-31T23:59:59Z");
        let start = Some(at("2026-01-01T00:00:00Z"));
        assert_eq!((early.allowance, early.changes_at), (None, start));
        let within = read("2026-01-01T00:00:00Z");
        assert_eq!(left(&within), json!({ "totalVolume": 10, "duration": 5 }));
        assert_eq!(within.changes_at, Some(at("2026-02-01T00:00:00Z")));
        assert_eq!(read("2026-02-01T00:00:00Z"), Reading::default());
    }

    #[test]
    fn what_is_left_counts_until_its_reset_time_2873() {
        let limit = json!({
            "startDate": "2026-01-31T12:00:00Z",
            "resetPeriod": { "period": "MONTHLY", "maxNumPeriod": 3 },
            "usageLimit": { "totalVolume": 10, "uplinkVolume": 8 },
        });
        let data =
            json!({ "allowedUsage": { "totalVolume": 3 }, "resetTime": "2026-02-28T12:00:00Z" });
        let read = |now| read(Some(&limit), Some(&data), at(now)).unwrap();
        let before = read("2026-02-28T11:59:59Z");
        assert_eq!(
            left(&before),
            json!({ "totalVolume": 3, "uplinkVolume": 8 })
        );
        assert_eq!(before.changes_at, Some(at("2026-02-28T12:00:00Z")));
        let after = read("2026-02-28T12:00:00Z");
        assert_eq!(
            left(&after),
            json!({ "totalVolume": 10, "uplinkVolume": 8 })
        );
        assert_eq!(
            after.changes_at,
            Some(at("2026-03-31T12:00:00Z")),
            "not the 28th"
        );
        // The third period is the last one.
        assert!(read("2026-04-30T11:59:59Z").allowance.is_some());
        assert_eq!(read("2026-04-30T12:00:00Z"), Reading::default());
    }

    #[test]
    fn every_period_starts_anew_2873() {
        for (period, now, next) in [
            ("HOURLY", "2026-03-01T10:20:00Z", "2026-03-01T10:30:00Z"),
            ("DAILY", "2026-03-01T10:20:00Z", "2026-03-02T00:30:00Z"),
            ("WEEKLY", "2026-03-01T10:20:00Z", "2026-03-07T00:30:00Z"),
            ("MONTHLY", "2026-03-29T00:20:00Z", "2026-03-29T00:30:00Z"),
            ("YEARLY", "2027-12-31T10:20:00Z", "2028-02-29T00:30:00Z"),
        ] {
            let start = match period {
                "MONTHLY" => "2025-12-29T00:30:00Z",
                "YEARLY" => "2024-02-29T00:30:00Z",
                _ => "2026-01-31T00:30:00Z",
            };
            let limit = json!({
                "startDate": start, "resetPeriod": { "period": period },
                "usageLimit": { "duration": 1 },
            });
            let reading = read(Some(&limit), None, at(now)).unwrap();
            assert_eq!(reading.changes_at, Some(at(next)), "{period}");
        }
    }

    /// `allowedUsage` alone is a limit, one without a reset. Nothing allowed is said by an
    /// amount of zero and not by no amount.
    #[test]
    fn data_without_a_limit_2873() {
        let data = |d: Value| read(None, Some(&d), 0).unwrap();
        let reading = data(json!({ "allowedUsage": { "totalVolume": 0 } }));
        assert!(reading.allowance.unwrap().left.is_used_up());
        assert_eq!(data(json!({ "allowedUsage": {} })), Reading::default());
        assert_eq!(data(json!({ "limitId": "a" })), Reading::default());
        let past =
            json!({ "allowedUsage": { "duration": 1 }, "resetTime": "1969-01-01T00:00:00Z" });
        assert_eq!(data(past), Reading::default());
    }

    #[test]
    fn a_limit_that_cannot_be_read_is_an_error_2873() {
        for limit in [
            json!({ "usageLimit": { "totalVolume": -1 } }),
            json!({ "usageLimit": { "totalVolume": "9" } }),
            json!({ "startDate": "yesterday", "usageLimit": { "duration": 1 } }),
            json!({ "resetPeriod": { "period": "DAILY" }, "usageLimit": { "duration": 1 } }),
            json!({ "startDate": "2026-01-01T00:00:00Z", "resetPeriod": { "period": "X" } }),
        ] {
            assert!(read(Some(&limit), None, 0).is_err(), "{limit}");
        }
        // Periods past every calendar end with the limit, not with a panic.
        let far = json!({
            "startDate": "2026-01-01T00:00:00Z", "usageLimit": { "duration": 1 },
            "resetPeriod": { "period": "YEARLY", "maxNumPeriod": u64::MAX },
        });
        assert!(read(Some(&far), None, at("2026-06-01T00:00:00Z")).is_ok());
    }

    #[test]
    fn reports_are_read_with_both_sides_of_the_monitoring_time_2873() {
        let body = json!({ "accuUsageReports": [
            { "refUmIds": "a", "volUsageUplink": 2, "volUsageDownlink": 3, "timeUsage": 7 },
            { "refUmIds": "a", "volUsage": 10, "nextVolUsage": 5, "nextTimeUsage": 1 },
        ]});
        let expected = [
            ("a".to_string(), Used([7, 5, 2, 3])),
            ("a".to_string(), Used([1, 15, 0, 0])),
        ];
        assert_eq!(reports(&body).unwrap(), expected);
        assert_eq!(reports(&json!({})).unwrap(), []);
        for wrong in [
            json!({}),
            json!([{}]),
            json!([{ "refUmIds": ["a"] }]),
            json!([{ "refUmIds": "a", "volUsage": -4 }]),
            json!([{ "refUmIds": "a", "nextTimeUsage": 1.5 }]),
        ] {
            let body = json!({ "accuUsageReports": wrong });
            assert!(reports(&body).is_err(), "{body}");
        }
    }

    /// The shares are no more than what is left together, down to the least share.
    #[test]
    fn sessions_share_what_is_left_2873() {
        let limit = json!({ "usageLimit": { "totalVolume": 1_000_000_000_u64 } });
        let allowance = read(Some(&limit), None, 0).unwrap().allowance.unwrap();
        let of = |n: u64| Amount([None, Some(n), None, None]);
        let whole = allowance.left;
        assert_eq!(allowance.share(whole, 1), whole);
        assert_eq!(allowance.share(whole, 3), of(333_333_333));
        assert_eq!(
            allowance.share(of(15_000_000), 3),
            of(10_000_000),
            "1 percent"
        );
        assert_eq!(allowance.share(of(4), 3), of(4));
        assert!(of(5).is_over(of(4)) && !of(4).is_over(of(4)) && !of(3).is_over(of(4)));
        assert!(of(3).is_over(Amount([Some(9), Some(4), None, None])));
    }

    #[test]
    fn what_is_stored_keeps_the_scope_and_the_reset_2873() {
        let limit = json!({ "limitId": "a", "scopes": { "01": {} }, "umLevel": "SESSION_LEVEL" });
        let data =
            json!({ "limitId": "a", "resetIds": ["r"], "allowedUsage": { "totalVolume": 9 } });
        let left = Amount([None, Some(4), None, None]);
        let doc = to_store("a", Some(&limit), Some(&data), left, Some(0));
        let expected = json!({
            "limitId": "a", "scopes": { "01": {} }, "umLevel": "SESSION_LEVEL",
            "resetIds": ["r"], "allowedUsage": { "totalVolume": 4 },
            "resetTime": "1970-01-01T00:00:00Z",
        });
        assert_eq!(doc, expected);
    }
}
