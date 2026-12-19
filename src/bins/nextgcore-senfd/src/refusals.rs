//! Refusal counters and their rate-limited log, shared by Nsenf and SEN2.
//!
//! Each refused request is counted under its cause. One INFO summary per cause
//! per [`LOG_INTERVAL`] carries the count since the last summary and the latest
//! detail; the rest go to DEBUG (nextgsim#469 plan §5: "Rejections at DEBUG,
//! plus one INFO summary per reason per 10 s"). The causes given at
//! construction are always rendered, at 0 if unused, for stable series; a
//! cause that is not among them is still counted.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// One INFO summary per cause per this interval.
pub const LOG_INTERVAL: Duration = Duration::from_secs(10);

#[derive(Default)]
struct Count {
    total: u64,
    since_info: u64,
    last_info: Option<Instant>,
}

pub struct Refusals {
    /// `"Nsenf"` or `"SEN2"`, for the log.
    what: &'static str,
    map: Mutex<BTreeMap<&'static str, Count>>,
}

impl Refusals {
    pub fn new(what: &'static str, causes: &[&'static str]) -> Self {
        Self {
            what,
            map: Mutex::new(causes.iter().map(|c| (*c, Count::default())).collect()),
        }
    }

    /// Count a refusal with `cause`, and log it.
    pub fn count(&self, cause: &'static str, detail: &str) {
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        let n = map.entry(cause).or_default();
        n.total += 1;
        n.since_info += 1;
        if n.last_info.is_none_or(|t| t.elapsed() >= LOG_INTERVAL) {
            log::info!(
                "{} refused {} request(s) with {cause} since the last summary (latest: {detail})",
                self.what,
                n.since_info
            );
            n.since_info = 0;
            n.last_info = Some(Instant::now());
        } else {
            log::debug!("{} refused a request: {cause} ({detail})", self.what);
        }
    }

    /// Render the counter family `name{cause}`.
    pub fn render(&self, out: &mut String, name: &str, help: &str) {
        use std::fmt::Write as _;
        let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} counter");
        let map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        for (cause, n) in map.iter() {
            let _ = writeln!(out, "{name}{{cause=\"{cause}\"}} {}", n.total);
        }
    }

    /// (total, refusals since the last INFO summary, whether one was logged).
    #[cfg(test)]
    pub fn get(&self, cause: &str) -> (u64, u64, bool) {
        let map = self.map.lock().unwrap();
        map.get(cause).map_or((0, 0, false), |n| {
            (n.total, n.since_info, n.last_info.is_some())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_cause_is_counted_and_the_summary_is_rate_limited() {
        let r = Refusals::new("Test", &["A", "B"]);
        for _ in 0..5 {
            r.count("A", "detail");
        }
        r.count("NOT_LISTED", "still counted");
        assert_eq!(r.get("A"), (5, 4, true), "one INFO summary, four at DEBUG");
        assert_eq!(r.get("NOT_LISTED"), (1, 0, true));
        let mut m = String::new();
        r.render(&mut m, "x_total", "help");
        assert!(m.contains("x_total{cause=\"A\"} 5"), "{m}");
        assert!(m.contains("x_total{cause=\"B\"} 0"), "stable series: {m}");
        assert!(m.contains("x_total{cause=\"NOT_LISTED\"} 1"), "{m}");
    }
}
