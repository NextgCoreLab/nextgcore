//! Validation of sensing results against ground truth (nextgsim#469 C5;
//! TS 23.137 §4.5.2 and CPR 14.1.3-1-9, "validate the sensing result").
//!
//! Statistics only. The caller matches each reported object estimate with a
//! truth sample and hands this module a [`MatchedEpoch`]; this module never
//! sees a tracker type or a truth sample. That keeps the truth firewall
//! (plan §7.15) structural: the tracker cannot reach the truth through here.
//!
//! **The verdict** (plan §5, "Verdict statistics"). Over the matched epochs of a
//! phase, three separate counts must each reach k(n):
//!
//! | Check | An epoch counts when |
//! |---|---|
//! | `acc_h` | the horizontal error is ≤ [`ACC_H_M`] |
//! | `acc_v` | the vertical error is ≤ [`ACC_V_M`] |
//! | `cov95` | the truth lies inside the joint 3-D 95 % ellipsoid |
//!
//! k(n) is [`binomial_floor`]`(n, `[`P_KPI`]`, α)`: the most epochs a tracker
//! that meets the 95 % KPI exactly fails to reach with probability at most α.
//! A joint "H and V" count would false-FAIL such a tracker, because TR 22.837
//! states the two accuracies separately. With fewer than `n_min` epochs the
//! verdict is UNKNOWN, whatever the counts. The prediction check (within
//! [`PRED_M`] at +[`PRED_AHEAD_MS`]) is a fourth count with its own n.
//!
//! Epochs are autocorrelated, so the binomial bound is optimistic. The replay
//! calibration, not this formula, fixes the final thresholds (plan §7.16).
//! nextgsim#451 reuses [`binomial_floor`] with its own α and n_min.

// The validation hook (demo d442a only) uses most of it; `Counts::failing`
// and a default build use none.
#![cfg_attr(not(test), allow(dead_code))]

/// The KPI's success probability: 95 % of epochs within the accuracy.
pub const P_KPI: f64 = 0.95;
/// The false-FAIL probability allowed per check. With ten checks per run, an
/// honest tracker's false-FAIL rate per run stays at or below 0.1 %.
pub const ALPHA: f64 = 1.0e-4;
/// Below this many matched epochs a phase's verdict is UNKNOWN.
pub const N_MIN: u32 = 30;
/// The horizontal accuracy, metres (TR 22.837 category 3).
pub const ACC_H_M: f64 = 1.0;
/// The vertical accuracy, metres (TR 22.837 category 3).
pub const ACC_V_M: f64 = 1.0;
/// How close the +5 s prediction must land, metres.
pub const PRED_M: f64 = 3.0;
/// How far ahead the checked prediction looks, ms.
pub const PRED_AHEAD_MS: u64 = 5_000;
/// The most an estimate's time and its truth sample's time may differ for the
/// pair to count as a matched epoch, ms: ±600 covers a late heartbeat round
/// (a gap of up to 1.2 s between truth samples). The difference itself is
/// aligned away ([`crate::alignment`]), not allowed for.
pub const TRUTH_MATCH_MS: u64 = 600;

/// The largest k in `0..=n` with P(Bin(n, p) < k) ≤ `alpha`.
///
/// A count below this is evidence, at level `alpha`, that the success
/// probability is below `p`. P(Bin < 0) is 0, so the floor is never negative;
/// with `alpha` ≥ P(Bin < n) it is `n`.
///
/// # Panics
///
/// If `p` or `alpha` is outside `[0, 1]` (or NaN): a programming error, since
/// every caller passes a constant.
pub fn binomial_floor(n: u32, p: f64, alpha: f64) -> u32 {
    assert!(
        (0.0..=1.0).contains(&p) && (0.0..=1.0).contains(&alpha),
        "binomial_floor: p {p} and alpha {alpha} must be in [0, 1]"
    );
    let nf = f64::from(n);
    // ln P(X = i), with 0·ln 0 taken as 0 so that p = 0 and p = 1 are exact.
    let term = |count: f64, prob: f64| if count == 0.0 { 0.0 } else { count * prob.ln() };
    let mut ln_choose = 0.0_f64; // ln C(n, i)
    let mut below = 0.0_f64; // P(X < k)
    let mut k = 0;
    for i in 0..n {
        let fi = f64::from(i);
        if i > 0 {
            ln_choose += (nf - fi + 1.0).ln() - fi.ln();
        }
        below += (ln_choose + term(fi, p) + term(nf - fi, 1.0 - p)).exp();
        if below > alpha {
            break;
        }
        k = i + 1;
    }
    k
}

/// A phase's or a check's verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    Fail,
    /// Too few epochs to say.
    Unknown,
}

impl Verdict {
    /// The word senfd logs and reports.
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Pass => "PASS",
            Verdict::Fail => "FAIL",
            Verdict::Unknown => "UNKNOWN",
        }
    }
}

/// The statistical policy: the KPI probability, the per-check α and n_min.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Policy {
    pub p: f64,
    pub alpha: f64,
    pub n_min: u32,
}

/// The #469 story's policy.
pub const STORY: Policy = Policy {
    p: P_KPI,
    alpha: ALPHA,
    n_min: N_MIN,
};

impl Policy {
    /// k(n) under this policy.
    pub fn k(&self, n: u32) -> u32 {
        binomial_floor(n, self.p, self.alpha)
    }

    /// The verdict over `n` epochs where each check had `hits` successes:
    /// UNKNOWN below n_min, else PASS only if every check reaches k(n).
    pub fn verdict(&self, n: u32, hits: &[u32]) -> Verdict {
        if n < self.n_min {
            return Verdict::Unknown;
        }
        let k = self.k(n);
        if hits.iter().all(|&h| h >= k) {
            Verdict::Pass
        } else {
            Verdict::Fail
        }
    }
}

/// One estimate paired with its truth sample, as the caller measured it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MatchedEpoch {
    /// The horizontal (east-north) distance from truth, metres.
    pub horizontal_err_m: f64,
    /// The vertical (up) distance from truth, metres; the sign is ignored.
    pub vertical_err_m: f64,
    /// Whether the truth lies inside the estimate's joint 3-D 95 % ellipsoid.
    pub inside_95: bool,
}

/// The three accuracy counts of one phase.
///
/// An error that is NaN counts as a miss: a broken estimate never helps a
/// verdict.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub n: u32,
    pub acc_h: u32,
    pub acc_v: u32,
    pub cov95: u32,
}

impl Counts {
    pub fn record(&mut self, e: &MatchedEpoch) {
        self.n += 1;
        self.acc_h += u32::from(e.horizontal_err_m.abs() <= ACC_H_M);
        self.acc_v += u32::from(e.vertical_err_m.abs() <= ACC_V_M);
        self.cov95 += u32::from(e.inside_95);
    }

    pub fn verdict(&self, policy: &Policy) -> Verdict {
        policy.verdict(self.n, &[self.acc_h, self.acc_v, self.cov95])
    }

    /// The checks below k(n), by name, for the log line; empty below n_min,
    /// where no check can fail.
    pub fn failing(&self, policy: &Policy) -> Vec<&'static str> {
        if self.n < policy.n_min {
            return Vec::new();
        }
        let k = policy.k(self.n);
        [
            ("acc_h", self.acc_h),
            ("acc_v", self.acc_v),
            ("cov95", self.cov95),
        ]
        .into_iter()
        .filter(|&(_, h)| h < k)
        .map(|(name, _)| name)
        .collect()
    }
}

/// The prediction count: how many +[`PRED_AHEAD_MS`] predictions landed within
/// [`PRED_M`] of the truth at that time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PredictionCounts {
    pub n: u32,
    pub within: u32,
}

impl PredictionCounts {
    /// Record one resolved prediction by its 3-D distance from truth.
    pub fn record(&mut self, err_m: f64) {
        self.n += 1;
        self.within += u32::from(err_m.abs() <= PRED_M);
    }

    pub fn verdict(&self, policy: &Policy) -> Verdict {
        policy.verdict(self.n, &[self.within])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// k(0..=120) at α 1·10⁻⁴ and 2.5·10⁻⁴, from the exact Bin(n, 0.95) CDF in
    /// rational arithmetic (Python `fractions`). No P(Bin < k) in either table
    /// lies within 0.6 % of its α, so f64 summation cannot flip an entry.
    const K_1E4: [u32; 121] = [
        0, 0, 0, 0, 1, 2, 3, 3, 4, 5, 6, 6, 7, 8, 9, 10, 11, 11, 12, 13, 14, 15, 16, 17, 17, 18,
        19, 20, 21, 22, 23, 23, 24, 25, 26, 27, 28, 29, 30, 30, 31, 32, 33, 34, 35, 36, 37, 38, 38,
        39, 40, 41, 42, 43, 44, 45, 46, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 55, 56, 57, 58, 59,
        60, 61, 62, 63, 64, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 73, 74, 75, 76, 77, 78, 79, 80,
        81, 82, 83, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 93, 94, 95, 96, 97, 98, 99, 100,
        101, 102, 103, 103,
    ];
    const K_25E5: [u32; 121] = [
        0, 0, 0, 1, 1, 2, 3, 4, 4, 5, 6, 7, 8, 8, 9, 10, 11, 12, 13, 14, 14, 15, 16, 17, 18, 19,
        20, 20, 21, 22, 23, 24, 25, 26, 27, 27, 28, 29, 30, 31, 32, 33, 34, 35, 35, 36, 37, 38, 39,
        40, 41, 42, 43, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 52, 53, 54, 55, 56, 57, 58, 59, 60,
        61, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81,
        81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 91, 92, 93, 94, 95, 96, 97, 98, 99, 100, 101,
        102, 102, 103, 104,
    ];

    #[test]
    fn k_matches_the_exact_cdf_for_n_up_to_120_at_both_plans_alphas_469_451() {
        for n in 0..=120u32 {
            assert_eq!(
                binomial_floor(n, 0.95, 1.0e-4),
                K_1E4[n as usize],
                "α 1e-4, n {n}"
            );
            assert_eq!(
                binomial_floor(n, 0.95, 2.5e-4),
                K_25E5[n as usize],
                "α 2.5e-4, n {n}"
            );
        }
    }

    #[test]
    fn the_plans_k_tables_hold_469_451() {
        // #469 §5: k(30/35/40/45/75) = 23/27/31/36/63 at α 1e-4.
        let story: Vec<u32> = [30, 35, 40, 45, 75].iter().map(|&n| STORY.k(n)).collect();
        assert_eq!(story, [23, 27, 31, 36, 63]);
        // #451 §6 N2: k(20) = 14 and k(30) = 23 at α 2.5e-4.
        assert_eq!(binomial_floor(20, P_KPI, 2.5e-4), 14);
        assert_eq!(binomial_floor(30, P_KPI, 2.5e-4), 23);
    }

    #[test]
    fn k_grows_by_zero_or_one_per_epoch_469() {
        // One more trial can only raise the count, so k(n) never falls; and
        // P(Bin(n+1) < k+2) ≥ P(Bin(n) < k+1) keeps the step at most one.
        for alpha in [1.0e-6, 1.0e-4, 2.5e-4, 0.05] {
            let mut prev = binomial_floor(0, P_KPI, alpha);
            for n in 1..=2_000u32 {
                let k = binomial_floor(n, P_KPI, alpha);
                assert!(
                    k == prev || k == prev + 1,
                    "α {alpha}: k({n}) {k} after {prev}"
                );
                prev = k;
            }
        }
    }

    #[test]
    fn the_edges_are_exact_469() {
        assert_eq!(binomial_floor(0, P_KPI, ALPHA), 0, "no epochs, no floor");
        // n = 1: P(X < 1) = 0.05, above both plans' α, so the floor stays 0;
        // only an α above 0.05 lets the one epoch count. (An α of exactly
        // 0.05 is a tie that f64 cannot settle: 1 − 0.95 is 0.05000000000000004.
        // No plan's α is within 0.6 % of any P(Bin < k), so none is a tie.)
        assert_eq!(binomial_floor(1, P_KPI, ALPHA), 0);
        assert_eq!(binomial_floor(1, P_KPI, 2.5e-4), 0);
        assert_eq!(binomial_floor(1, P_KPI, 0.051), 1);
        assert_eq!(binomial_floor(1, P_KPI, 0.049), 0);
        // p = 1: X is always n, so P(X < k) = 0 for every k ≤ n.
        assert_eq!(binomial_floor(50, 1.0, 0.0), 50);
        // p = 0: X is always 0, so P(X < 1) = 1.
        assert_eq!(binomial_floor(50, 0.0, 0.999), 0);
        assert_eq!(binomial_floor(50, 0.0, 1.0), 50);
        // α = 0 allows nothing above certainty: P(X < 1) = 0.05^n > 0.
        assert_eq!(binomial_floor(10, P_KPI, 0.0), 0);
        // α = 1 allows every k: the floor is n.
        assert_eq!(binomial_floor(10, P_KPI, 1.0), 10);
    }

    #[test]
    #[should_panic(expected = "must be in [0, 1]")]
    fn a_probability_out_of_range_panics_469() {
        binomial_floor(10, 1.5, ALPHA);
    }

    #[test]
    #[should_panic(expected = "must be in [0, 1]")]
    fn a_nan_alpha_panics_469() {
        binomial_floor(10, P_KPI, f64::NAN);
    }

    fn epoch(h: f64, v: f64, inside: bool) -> MatchedEpoch {
        MatchedEpoch {
            horizontal_err_m: h,
            vertical_err_m: v,
            inside_95: inside,
        }
    }

    #[test]
    fn each_check_counts_separately_at_its_inclusive_limit_469() {
        let mut c = Counts::default();
        c.record(&epoch(1.0, -1.0, true)); // both limits are inclusive
        c.record(&epoch(1.0001, 0.0, true));
        c.record(&epoch(0.0, 1.0001, false));
        c.record(&epoch(f64::NAN, f64::NAN, false));
        // A signed error is judged by its size: a large negative one misses.
        c.record(&epoch(-1.0001, -1.0001, true));
        assert_eq!(
            c,
            Counts {
                n: 5,
                acc_h: 2,
                acc_v: 2,
                cov95: 3
            }
        );
    }

    /// `n` epochs, of which the first `bad[i]` fail check i.
    fn counts(n: u32, bad: [u32; 3]) -> Counts {
        let mut c = Counts::default();
        for i in 0..n {
            c.record(&epoch(
                if i < bad[0] { 2.0 } else { 0.5 },
                if i < bad[1] { 2.0 } else { 0.5 },
                i >= bad[2],
            ));
        }
        c
    }

    #[test]
    fn below_n_min_the_verdict_is_unknown_whatever_the_counts_469() {
        assert_eq!(counts(0, [0, 0, 0]).verdict(&STORY), Verdict::Unknown);
        assert_eq!(counts(1, [0, 0, 0]).verdict(&STORY), Verdict::Unknown);
        assert_eq!(counts(29, [0, 0, 0]).verdict(&STORY), Verdict::Unknown);
        assert_eq!(counts(29, [29, 29, 29]).verdict(&STORY), Verdict::Unknown);
        assert!(counts(29, [29, 29, 29]).failing(&STORY).is_empty());
        assert_eq!(counts(30, [0, 0, 0]).verdict(&STORY), Verdict::Pass);
    }

    #[test]
    fn every_check_must_reach_k_and_one_short_fails_469() {
        // n 30, k 23: 7 misses leave 23 (PASS); 8 leave 22 (FAIL).
        assert_eq!(counts(30, [7, 7, 7]).verdict(&STORY), Verdict::Pass);
        for (i, name) in ["acc_h", "acc_v", "cov95"].into_iter().enumerate() {
            let mut bad = [7, 7, 7];
            bad[i] = 8;
            let c = counts(30, bad);
            assert_eq!(c.verdict(&STORY), Verdict::Fail, "{name}");
            assert_eq!(c.failing(&STORY), [name]);
        }
        assert_eq!(
            counts(30, [8, 8, 8]).failing(&STORY),
            ["acc_h", "acc_v", "cov95"]
        );
    }

    #[test]
    fn horizontal_and_vertical_misses_on_different_epochs_do_not_add_up_469() {
        // Plan §5: H and V are separate counts. 75 epochs, 12 H misses and 12 V
        // misses on different epochs: each count is 63 = k(75), a PASS. A
        // joint H∧V count would be 51 and FAIL.
        let mut c = Counts::default();
        for i in 0..75 {
            c.record(&epoch(
                if i < 12 { 2.0 } else { 0.1 },
                if (12..24).contains(&i) { 2.0 } else { 0.1 },
                true,
            ));
        }
        assert_eq!((c.acc_h, c.acc_v, STORY.k(75)), (63, 63, 63));
        assert_eq!(c.verdict(&STORY), Verdict::Pass);
    }

    #[test]
    fn the_prediction_count_has_its_own_n_and_limit_469() {
        let mut p = PredictionCounts::default();
        for i in 0..75 {
            // 12 misses leave 63 = k(75): PASS. The limit is inclusive.
            p.record(if i < 12 { 3.01 } else { 3.0 });
        }
        assert_eq!((p.n, p.within), (75, 63));
        assert_eq!(p.verdict(&STORY), Verdict::Pass);
        p.record(f64::NAN);
        assert_eq!((p.n, p.within, STORY.k(76)), (76, 63, 64));
        assert_eq!(p.verdict(&STORY), Verdict::Fail);
        assert_eq!(
            PredictionCounts::default().verdict(&STORY),
            Verdict::Unknown
        );
    }

    #[test]
    fn the_451_policy_passes_its_own_n_min_469_451() {
        let hint = Policy {
            p: P_KPI,
            alpha: 2.5e-4,
            n_min: 20,
        };
        assert_eq!(counts(19, [0, 0, 0]).verdict(&hint), Verdict::Unknown);
        assert_eq!(counts(20, [6, 6, 6]).verdict(&hint), Verdict::Pass);
        assert_eq!(counts(20, [7, 0, 0]).verdict(&hint), Verdict::Fail);
    }

    #[test]
    fn the_verdict_words_469() {
        let words: Vec<&str> = [Verdict::Pass, Verdict::Fail, Verdict::Unknown]
            .into_iter()
            .map(Verdict::as_str)
            .collect();
        assert_eq!(words, ["PASS", "FAIL", "UNKNOWN"]);
    }
}
