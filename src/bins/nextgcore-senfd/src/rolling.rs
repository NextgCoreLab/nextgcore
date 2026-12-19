//! The rolling per-object verdict a mobility HINT carries (nextgsim#451 N2;
//! plan `451-sense-to-connect.md` §5 data flow 2, §7.4, §7.15).
//!
//! It is #469's verdict ([`crate::validation`]) over a short sliding window:
//! the same three counts (`acc_h`, `acc_v`, `cov95`) and the same
//! [`binomial_floor`](crate::validation::binomial_floor), with its own α,
//! window and n_min ([`POLICY`]). Nothing is re-implemented here; only the
//! window is new.
//!
//! **The window drains by time as well as by count.** It holds an object's last
//! [`WINDOW`] matched epochs, and only those at most [`MAX_AGE_MS`] old count.
//! When the AF's truth stalls, no new epochs arrive and the old ones age out,
//! so the verdict falls to UNKNOWN once fewer than n_min remain: never a stale
//! PASS (§7.15). A recorded deviation: the plan's "last 30 epochs" alone would
//! keep the last PASS through any stall.

// TODO(nextgsim#469 C5b2c): each epoch recorded here is to be built by
// C5b2c's pub `align(decoded S-P object, truth sample) -> MatchedEpoch`
// (truth within ±600 ms, nearest; error at the truth time from the wire
// object; team-lead DECIDED 2026-12-19). Until C5b2c lands, callers pass a
// MatchedEpoch computed their way (record_epoch), with no offset allowance and
// the 1.0 m thresholds unchanged. C5b2 records epochs; nothing in N2b does.

use crate::validation::{Counts, MatchedEpoch, Policy, Verdict, P_KPI};
use std::collections::{HashMap, VecDeque};

/// The HINT's policy: the KPI's 95 %, α 2.5·10⁻⁴ per check, n_min 20. Then
/// k(20) = 14 and k(30) = 23 (plan §6 N2).
pub const POLICY: Policy = Policy {
    p: P_KPI,
    alpha: 2.5e-4,
    n_min: 20,
};
/// The most epochs an object's window holds.
pub const WINDOW: usize = 30;
/// The oldest an epoch may be and still count, ms.
pub const MAX_AGE_MS: u64 = 30_000;
/// The most objects held, matching the tracker's track cap.
pub const MAX_OBJECTS: usize = 256;

/// The rolling windows, by Object Id.
#[derive(Debug, Default)]
pub struct RollingVerdicts {
    windows: HashMap<u64, VecDeque<(u64, MatchedEpoch)>>,
}

impl RollingVerdicts {
    pub fn new() -> Self {
        Self::default()
    }

    /// The objects with a window.
    pub fn len(&self) -> usize {
        self.windows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.windows.is_empty()
    }

    /// Add one matched epoch of `object_id` at `t_ms`. Epochs are kept in
    /// time order, at most [`WINDOW`] of them. A new object past
    /// [`MAX_OBJECTS`] evicts the object whose newest epoch is oldest.
    pub fn record(&mut self, object_id: u64, t_ms: u64, epoch: MatchedEpoch) {
        if !self.windows.contains_key(&object_id) && self.windows.len() >= MAX_OBJECTS {
            let stalest = self
                .windows
                .iter()
                .min_by_key(|(id, w)| (w.back().map_or(0, |(t, _)| *t), **id))
                .map(|(id, _)| *id);
            if let Some(id) = stalest {
                self.windows.remove(&id);
            }
        }
        let w = self.windows.entry(object_id).or_default();
        let at = w.partition_point(|(t, _)| *t <= t_ms);
        w.insert(at, (t_ms, epoch));
        while w.len() > WINDOW {
            w.pop_front();
        }
    }

    /// Drop a lost object's window.
    pub fn forget(&mut self, object_id: u64) {
        self.windows.remove(&object_id);
    }

    /// The counts of `object_id`'s epochs at most [`MAX_AGE_MS`] old at
    /// `now_ms`.
    pub fn counts(&self, object_id: u64, now_ms: u64) -> Counts {
        let mut c = Counts::default();
        let cutoff = now_ms.saturating_sub(MAX_AGE_MS);
        if let Some(w) = self.windows.get(&object_id) {
            for (_, e) in w.iter().filter(|(t, _)| *t >= cutoff) {
                c.record(e);
            }
        }
        c
    }

    /// The verdict of `object_id` at `now_ms`, and the epochs it rests on.
    pub fn verdict(&self, object_id: u64, now_ms: u64) -> (Verdict, u32) {
        let c = self.counts(object_id, now_ms);
        (c.verdict(&POLICY), c.n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_797_595_200_000;

    fn good() -> MatchedEpoch {
        MatchedEpoch {
            horizontal_err_m: 0.3,
            vertical_err_m: 0.2,
            inside_95: true,
        }
    }

    /// The truth offset 15 m east (plan §7.6): every check misses.
    fn offset_15m() -> MatchedEpoch {
        MatchedEpoch {
            horizontal_err_m: 15.0,
            vertical_err_m: 0.2,
            inside_95: false,
        }
    }

    /// `n` epochs of `e` at 1 Hz from `from_ms`.
    fn feed(r: &mut RollingVerdicts, obj: u64, from_ms: u64, n: u64, e: MatchedEpoch) {
        for i in 0..n {
            r.record(obj, from_ms + i * 1000, e);
        }
    }

    #[test]
    fn the_floors_are_the_plans() {
        assert_eq!(POLICY.k(20), 14);
        assert_eq!(POLICY.k(30), 23);
        // Where α 2.5·10⁻⁴ differs from #469's 10⁻⁴ (17, 18, 19) and from
        // 5·10⁻⁴ (15 at n = 20, 21 at n = 27): the window's whole range.
        let ks: Vec<u32> = (20..=30).map(|n| POLICY.k(n)).collect();
        assert_eq!(ks, [14, 15, 16, 17, 18, 19, 20, 20, 21, 22, 23]);
        assert_eq!(POLICY.n_min, 20);
    }

    #[test]
    fn unknown_below_20_then_pass_for_an_honest_track() {
        let mut r = RollingVerdicts::new();
        feed(&mut r, 1, T0, 19, good());
        assert_eq!(r.verdict(1, T0 + 18_000), (Verdict::Unknown, 19));
        r.record(1, T0 + 19_000, good());
        assert_eq!(r.verdict(1, T0 + 19_000), (Verdict::Pass, 20));
        assert_eq!(r.verdict(99, T0), (Verdict::Unknown, 0));
    }

    /// Plan §6 N2: a 15 m truth offset gives FAIL from n = 20.
    #[test]
    fn a_15_m_truth_offset_fails_from_n_20() {
        let mut r = RollingVerdicts::new();
        feed(&mut r, 1, T0, 19, offset_15m());
        assert_eq!(r.verdict(1, T0 + 18_000).0, Verdict::Unknown);
        r.record(1, T0 + 19_000, offset_15m());
        assert_eq!(r.verdict(1, T0 + 19_000), (Verdict::Fail, 20));
    }

    /// PASS needs k(n) hits in every check: 14 of 20 passes, 13 fails.
    #[test]
    fn the_floor_decides_at_14_of_20() {
        for (bad, want) in [(6, Verdict::Pass), (7, Verdict::Fail)] {
            let mut r = RollingVerdicts::new();
            feed(&mut r, 1, T0, 20 - bad, good());
            feed(&mut r, 1, T0 + (20 - bad) * 1000, bad, offset_15m());
            assert_eq!(r.verdict(1, T0 + 19_000), (want, 20), "{bad} misses");
        }
    }

    /// team-lead: a truth stall turns PASS into UNKNOWN, never a stale PASS
    /// (§7.15). 30 epochs at 1 Hz then nothing: PASS while ≥ 20 are within
    /// 30 s, UNKNOWN after.
    #[test]
    fn a_truth_stall_turns_pass_into_unknown() {
        let mut r = RollingVerdicts::new();
        feed(&mut r, 1, T0, 30, good()); // T0 .. T0 + 29 s
        let last = T0 + 29_000;
        assert_eq!(r.verdict(1, last), (Verdict::Pass, 30));
        // Epochs from T0 + 10 s on are ≤ 30 s old at last + 11 s: 20 left.
        assert_eq!(r.verdict(1, last + 11_000), (Verdict::Pass, 20));
        assert_eq!(r.verdict(1, last + 11_001), (Verdict::Unknown, 19));
        // A 30 s gap leaves nothing.
        assert_eq!(r.verdict(1, last + 30_001), (Verdict::Unknown, 0));
        for now in (last..last + 120_000).step_by(500) {
            let (v, n) = r.verdict(1, now);
            assert!(
                v != Verdict::Pass || n >= 20,
                "stale PASS at +{} ms",
                now - last
            );
        }
    }

    /// The window is the last 30: old FAIL epochs leave it.
    #[test]
    fn the_window_keeps_the_last_30() {
        let mut r = RollingVerdicts::new();
        feed(&mut r, 1, T0, 30, offset_15m());
        assert_eq!(r.verdict(1, T0 + 29_000), (Verdict::Fail, 30));
        feed(&mut r, 1, T0 + 30_000, 30, good());
        assert_eq!(r.verdict(1, T0 + 59_000), (Verdict::Pass, 30));
        feed(&mut r, 1, T0 + 60_000, 10, good());
        assert_eq!(r.verdict(1, T0 + 69_000).1, 30);
    }

    /// An epoch that arrives out of order is placed by time, so the window
    /// still drops the oldest.
    #[test]
    fn a_late_epoch_is_placed_by_time() {
        let mut r = RollingVerdicts::new();
        feed(&mut r, 1, T0 + 1_000, 30, good());
        r.record(1, T0, offset_15m()); // the oldest: dropped at once
        assert_eq!(r.counts(1, T0 + 30_000).cov95, 30);
        r.record(1, T0 + 15_500, offset_15m());
        let c = r.counts(1, T0 + 30_000);
        assert_eq!((c.n, c.cov95), (30, 29));
    }

    #[test]
    fn objects_are_separate_forgotten_and_capped() {
        let mut r = RollingVerdicts::new();
        feed(&mut r, 1, T0, 20, good());
        feed(&mut r, 2, T0, 20, offset_15m());
        assert_eq!(r.verdict(1, T0 + 19_000).0, Verdict::Pass);
        assert_eq!(r.verdict(2, T0 + 19_000).0, Verdict::Fail);
        r.forget(1);
        assert_eq!(r.verdict(1, T0 + 19_000), (Verdict::Unknown, 0));
        assert_eq!(r.len(), 1);

        let mut r = RollingVerdicts::new();
        for obj in 0..MAX_OBJECTS as u64 {
            r.record(obj, T0 + 1_000 + obj, good());
        }
        r.record(0, T0 + 5_000, good()); // object 0 is now the freshest
        r.record(9_999, T0 + 6_000, good());
        assert_eq!(r.len(), MAX_OBJECTS);
        assert_eq!(r.counts(1, T0 + 6_000).n, 0, "object 1 was the stalest");
        assert_eq!(r.counts(0, T0 + 6_000).n, 2);
        assert_eq!(r.counts(9_999, T0 + 6_000).n, 1);
    }

    /// A NaN error is a miss (C5a1's rule), never a hit.
    #[test]
    fn a_nan_error_counts_as_a_miss() {
        let mut r = RollingVerdicts::new();
        let nan = MatchedEpoch {
            horizontal_err_m: f64::NAN,
            vertical_err_m: f64::NAN,
            inside_95: false,
        };
        feed(&mut r, 1, T0, 20, nan);
        assert_eq!(r.verdict(1, T0 + 19_000), (Verdict::Fail, 20));
    }
}
