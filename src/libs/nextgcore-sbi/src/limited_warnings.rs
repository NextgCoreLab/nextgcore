//! Warnings about something that a peer can cause as often as it likes: each at most
//! once a minute, with how many were left out.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// How often the same warning is logged.
pub const INTERVAL: Duration = Duration::from_secs(60);

/// When each warning was last logged, and how many were left out since. The names must come
/// from a limited set, such as routes and configured names, and not from a request: they are
/// kept for as long as the process runs.
#[derive(Debug, Default)]
pub struct LimitedWarnings(Mutex<BTreeMap<String, (Instant, u64)>>);

impl LimitedWarnings {
    pub const fn new() -> Self {
        Self(Mutex::new(BTreeMap::new()))
    }

    /// Whether the warning `name` is to be logged now: `Some` with how many were left out
    /// since it was logged last.
    pub fn note(&self, name: &str) -> Option<u64> {
        self.note_at(name, Instant::now())
    }

    pub(crate) fn note_at(&self, name: &str, now: Instant) -> Option<u64> {
        let mut logged = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        match logged.get_mut(name) {
            Some((last, left_out)) if now.duration_since(*last) < INTERVAL => {
                *left_out += 1;
                None
            }
            Some((last, left_out)) => {
                *last = now;
                Some(std::mem::take(left_out))
            }
            None => {
                logged.insert(name.to_string(), (now, 0));
                Some(0)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One warning per name and interval, with the number of those left out.
    #[test]
    fn a_warning_is_logged_once_per_name_and_interval() {
        let warnings = LimitedWarnings::new();
        let start = Instant::now();
        let inside = start + INTERVAL - Duration::from_millis(1);
        let next = start + INTERVAL;
        assert_eq!(warnings.note_at("a", start), Some(0));
        assert_eq!(warnings.note_at("a", start), None);
        assert_eq!(warnings.note_at("b", inside), Some(0), "another name");
        assert_eq!(warnings.note_at("a", inside), None);
        assert_eq!(warnings.note_at("a", next), Some(2));
        assert_eq!(warnings.note_at("a", next), None, "a new interval");
        assert_eq!(warnings.note_at("a", next + INTERVAL), Some(1));
        assert_eq!(warnings.0.lock().unwrap().len(), 2);
    }
}
