//! Sensing assistance: the ground truth an AF posts so senfd can validate its
//! sensing results (nextgsim#469 C5a2; TS 23.137 §4.5.2, CPR 14.1.3-1-9).
//!
//! **Non-normative route**, served only while demo `d442a-senf-tracking` is
//! active (otherwise the path is unknown and answered 404):
//!
//! ```text
//! POST {apiRoot}/nsenf-sensing/v1/subscriptions/{subscriptionId}/assistance
//! {"truth": [{"tMs": 1797631442111, "positionEnuM": {"e": 35, "n": -30, "u": 40}}, ...]}
//! → 204
//! ```
//!
//! - `tMs` is Unix-epoch milliseconds, as in SEN2. `positionEnuM` is the
//!   object form of sen2/v0 §3, in the same shared local ENU frame as the SEN2
//!   setup positions. In the #469 story that frame is the simulator's: e = x,
//!   n = y, u = z, with no offset (the S2a note, "Frame").
//! - 1 to [`MAX_PER_POST`] samples per POST. Every coordinate is finite, since
//!   JSON has no other numbers (serde_json refuses `1e999` as not JSON).
//!   Members other than these are ignored.
//! - Only the subscription's owner may post (403 `NOT_SUBSCRIPTION_OWNER`).
//!
//! **The store** is per subscription and goes with it (Unsubscribe, the end of
//! its window). It is keyed by `tMs`, so the samples need no order; a repeated
//! `tMs` replaces the earlier sample (a UE that restarts). Samples older than
//! [`WINDOW_MS`] behind senfd's clock are pruned and counted. A sample more
//! than [`MAX_AHEAD_MS`] ahead of senfd's clock is refused (400), as SEN2
//! refuses a skewed report, because one far-future sample would otherwise prune
//! the whole store. A POST that would leave more than [`MAX_SAMPLES`] samples
//! is refused whole with 500 `INSUFFICIENT_RESOURCES` (TS 29.500 `29500-j70`
//! l.4837) and changes nothing.
//!
//! **Truth firewall** (plan §7.15). Only validation reads the store, through
//! [`TruthStore::truth_at`]; the tracker has no path to it. A source guard
//! below (no tracker source refers to the store) keeps it that way, alongside
//! C5b's hash test.

use crate::alignment::TruthSample;
use crate::subscription::Invalid;
use crate::validation::TRUTH_MATCH_MS;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// The most samples one POST may carry.
pub const MAX_PER_POST: usize = 1_000;
/// The most samples a subscription's store holds.
pub const MAX_SAMPLES: usize = 10_000;
/// How far back the store keeps truth, ms.
pub const WINDOW_MS: i64 = 120_000;
/// How far ahead of senfd's clock a sample may be, ms (SEN2's skew bound).
pub const MAX_AHEAD_MS: i64 = 5_000;

/// A position in the shared ENU frame, metres.
pub type Enu = [f64; 3];

/// One subscription's truth.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct TruthStore {
    samples: BTreeMap<u64, Enu>,
}

/// What one accepted POST did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Added {
    /// Samples at a new `tMs`.
    pub added: usize,
    /// Samples that replaced one at the same `tMs`.
    pub replaced: usize,
    /// Samples dropped as older than the window: held ones and posted ones.
    pub pruned: usize,
}

/// A refused POST: the store would exceed [`MAX_SAMPLES`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Full {
    pub would_hold: usize,
}

fn incorrect(pointer: impl Into<String>, reason: impl Into<String>) -> Invalid {
    Invalid {
        cause: "MANDATORY_IE_INCORRECT",
        pointer: pointer.into(),
        reason: reason.into(),
    }
}

fn missing(pointer: impl Into<String>) -> Invalid {
    Invalid {
        cause: "MANDATORY_IE_MISSING",
        pointer: pointer.into(),
        reason: "missing".into(),
    }
}

/// Parse an assistance body against senfd's clock `now_ms`.
pub fn parse(body: &Value, now_ms: i64) -> Result<Vec<(u64, Enu)>, Invalid> {
    let obj = body
        .as_object()
        .ok_or_else(|| incorrect("", "not a JSON object"))?;
    let truth = obj.get("truth").ok_or_else(|| missing("/truth"))?;
    let list = truth
        .as_array()
        .ok_or_else(|| incorrect("/truth", "not an array"))?;
    if list.is_empty() || list.len() > MAX_PER_POST {
        return Err(incorrect(
            "/truth",
            format!("must hold 1 to {MAX_PER_POST} samples"),
        ));
    }
    let latest = now_ms.saturating_add(MAX_AHEAD_MS);
    list.iter()
        .enumerate()
        .map(|(i, s)| {
            let p = format!("/truth/{i}");
            let s = s
                .as_object()
                .ok_or_else(|| incorrect(p.clone(), "not a JSON object"))?;
            let t = s.get("tMs").ok_or_else(|| missing(format!("{p}/tMs")))?;
            let t = t
                .as_u64()
                .ok_or_else(|| incorrect(format!("{p}/tMs"), "not an unsigned integer"))?;
            if i64::try_from(t).map_or(true, |t| t > latest) {
                return Err(incorrect(
                    format!("{p}/tMs"),
                    format!("more than {MAX_AHEAD_MS} ms ahead of senfd's clock"),
                ));
            }
            let pos = s
                .get("positionEnuM")
                .ok_or_else(|| missing(format!("{p}/positionEnuM")))?;
            let pos = pos
                .as_object()
                .ok_or_else(|| incorrect(format!("{p}/positionEnuM"), "not a JSON object"))?;
            let mut enu = [0.0; 3];
            for (slot, axis) in enu.iter_mut().zip(["e", "n", "u"]) {
                let q = format!("{p}/positionEnuM/{axis}");
                let v = pos.get(axis).ok_or_else(|| missing(q.clone()))?;
                // serde_json holds no NaN or infinity: an out-of-range literal
                // (`1e999`) fails the JSON parse, a 400 INVALID_MSG_FORMAT.
                *slot = v.as_f64().ok_or_else(|| incorrect(q, "not a number"))?;
            }
            Ok((t, enu))
        })
        .collect()
}

impl TruthStore {
    /// The samples held.
    pub fn len(&self) -> usize {
        self.samples.len()
    }

    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    /// Add a parsed batch at senfd's clock `now_ms`, whole or not at all.
    pub fn insert(&mut self, batch: &[(u64, Enu)], now_ms: i64) -> Result<Added, Full> {
        // The oldest tMs kept; negative clocks only occur in tests.
        let cut = u64::try_from(now_ms.saturating_sub(WINDOW_MS)).unwrap_or(0);
        let kept_new: BTreeSet<u64> = batch
            .iter()
            .map(|(t, _)| *t)
            .filter(|t| *t >= cut)
            .collect();
        let held = self.samples.range(cut..).count();
        let fresh = kept_new
            .iter()
            .filter(|t| !self.samples.contains_key(t))
            .count();
        if held + fresh > MAX_SAMPLES {
            return Err(Full {
                would_hold: held + fresh,
            });
        }
        let old = self.samples.len() - held;
        self.samples = self.samples.split_off(&cut);
        let mut added = Added {
            pruned: old + (batch.len() - batch.iter().filter(|(t, _)| *t >= cut).count()),
            ..Added::default()
        };
        for &(t, enu) in batch.iter().filter(|(t, _)| *t >= cut) {
            match self.samples.insert(t, enu) {
                Some(_) => added.replaced += 1,
                None => added.added += 1,
            }
        }
        Ok(added)
    }

    /// The truth nearest `t_ms` within ±[`TRUTH_MATCH_MS`], without
    /// interpolation: the truth is whole metres at 1 Hz (the simulator rounds
    /// its positions), so a value between samples would claim a precision the
    /// truth does not have (plan §7.14). On a tie the earlier sample wins.
    ///
    /// The sample comes with its own time: the alignment
    /// ([`crate::alignment::align`]) shifts the estimate by the difference.
    #[cfg_attr(not(any(test, feature = "demo-d442a-senf-tracking")), allow(dead_code))] // the validation hook
    pub fn truth_at(&self, t_ms: u64) -> Option<TruthSample> {
        let lo = t_ms.saturating_sub(TRUTH_MATCH_MS);
        let hi = t_ms.saturating_add(TRUTH_MATCH_MS);
        self.samples
            .range(lo..=hi)
            .min_by_key(|(t, _)| t.abs_diff(t_ms))
            .map(|(&t_ms, &enu)| TruthSample { t_ms, enu })
    }

    /// The newest sample's time: the AF posts in time order, so no sample
    /// nearer than [`Self::truth_at`]'s answer for `t` can still arrive once
    /// this is at least `t + TRUTH_MATCH_MS`.
    #[cfg_attr(not(any(test, feature = "demo-d442a-senf-tracking")), allow(dead_code))] // the validation hook
    pub fn newest_ms(&self) -> Option<u64> {
        self.samples.last_key_value().map(|(t, _)| *t)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const NOW: i64 = 1_797_631_442_000;
    const T: u64 = NOW as u64;

    fn sample(t: u64, e: f64) -> Value {
        json!({"tMs": t, "positionEnuM": {"e": e, "n": -30, "u": 40}})
    }

    #[test]
    fn a_batch_parses_to_samples_in_the_enu_frame_469() {
        let got = parse(
            &json!({"truth": [sample(T, 35.0), sample(T - 1000, 34.0)]}),
            NOW,
        )
        .unwrap();
        assert_eq!(
            got,
            [(T, [35.0, -30.0, 40.0]), (T - 1000, [34.0, -30.0, 40.0])]
        );
        // Unknown members are ignored.
        let extra = json!({"truth": [sample(T, 1.0)], "note": "x"});
        assert_eq!(parse(&extra, NOW).unwrap().len(), 1);
    }

    #[test]
    fn each_bad_member_is_refused_with_its_pointer_and_cause_469() {
        let p = |body: Value| {
            let e = parse(&body, NOW).unwrap_err();
            (e.cause, e.pointer)
        };
        let inc = "MANDATORY_IE_INCORRECT";
        let mis = "MANDATORY_IE_MISSING";
        let cases: Vec<(Value, &str, &str)> = vec![
            (json!([]), inc, ""),
            (json!({}), mis, "/truth"),
            (json!({"truth": {}}), inc, "/truth"),
            (json!({"truth": []}), inc, "/truth"),
            (json!({"truth": [1]}), inc, "/truth/0"),
            (
                json!({"truth": [{"positionEnuM": {"e": 1, "n": 2, "u": 3}}]}),
                mis,
                "/truth/0/tMs",
            ),
            (
                json!({"truth": [{"tMs": -1, "positionEnuM": {"e": 1, "n": 2, "u": 3}}]}),
                inc,
                "/truth/0/tMs",
            ),
            (
                json!({"truth": [{"tMs": 1.5, "positionEnuM": {"e": 1, "n": 2, "u": 3}}]}),
                inc,
                "/truth/0/tMs",
            ),
            (
                json!({"truth": [sample(T, 1.0), {"tMs": T}]}),
                mis,
                "/truth/1/positionEnuM",
            ),
            (
                json!({"truth": [{"tMs": T, "positionEnuM": [1, 2, 3]}]}),
                inc,
                "/truth/0/positionEnuM",
            ),
            (
                json!({"truth": [{"tMs": T, "positionEnuM": {"e": 1, "n": 2}}]}),
                mis,
                "/truth/0/positionEnuM/u",
            ),
            (
                json!({"truth": [{"tMs": T, "positionEnuM": {"e": "1", "n": 2, "u": 3}}]}),
                inc,
                "/truth/0/positionEnuM/e",
            ),
        ];
        for (body, cause, pointer) in cases {
            assert_eq!(p(body.clone()), (cause, pointer.to_string()), "{body}");
        }
    }

    #[test]
    fn a_batch_holds_one_to_a_thousand_samples_469() {
        let batch =
            |n: u64| json!({"truth": (0..n).map(|i| sample(T - i, 0.0)).collect::<Vec<_>>()});
        assert_eq!(
            parse(&batch(MAX_PER_POST as u64), NOW).unwrap().len(),
            MAX_PER_POST
        );
        let e = parse(&batch(MAX_PER_POST as u64 + 1), NOW).unwrap_err();
        assert_eq!(
            (e.cause, e.pointer.as_str()),
            ("MANDATORY_IE_INCORRECT", "/truth")
        );
    }

    #[test]
    fn a_sample_more_than_5_s_ahead_is_refused_469() {
        let at = |dt: u64| parse(&json!({"truth": [sample(T + dt, 0.0)]}), NOW);
        assert!(
            at(MAX_AHEAD_MS as u64).is_ok(),
            "5 s ahead is the limit, inclusive"
        );
        let e = at(MAX_AHEAD_MS as u64 + 1).unwrap_err();
        assert_eq!(e.pointer, "/truth/0/tMs");
        // A tMs beyond i64 cannot be a time at all.
        assert!(parse(&json!({"truth": [sample(u64::MAX, 0.0)]}), NOW).is_err());
    }

    #[test]
    fn insert_counts_new_replaced_and_pruned_and_needs_no_order_469() {
        let mut s = TruthStore::default();
        let a = s
            .insert(
                &[(T, [1.0; 3]), (T - 2000, [2.0; 3]), (T - 1000, [3.0; 3])],
                NOW,
            )
            .unwrap();
        assert_eq!(
            a,
            Added {
                added: 3,
                replaced: 0,
                pruned: 0
            }
        );
        // The same tMs again replaces (a UE restart); an old one is pruned.
        let b = s
            .insert(&[(T - 1000, [9.0; 3]), (T - 120_001, [0.0; 3])], NOW)
            .unwrap();
        assert_eq!(
            b,
            Added {
                added: 0,
                replaced: 1,
                pruned: 1
            }
        );
        assert_eq!((s.len(), enu_at(&s, T - 1000)), (3, Some([9.0; 3])));
        // 119.5 s on, the window starts at T - 500: the two older samples go.
        let c = s.insert(&[(T + 120_000, [5.0; 3])], NOW + 119_500).unwrap();
        assert_eq!(
            c,
            Added {
                added: 1,
                replaced: 0,
                pruned: 2
            }
        );
        assert_eq!((s.len(), enu_at(&s, T)), (2, Some([1.0; 3])));
    }

    #[test]
    fn the_window_edge_is_kept_469() {
        let mut s = TruthStore::default();
        let a = s
            .insert(&[(T - 120_000, [1.0; 3]), (T - 120_001, [2.0; 3])], NOW)
            .unwrap();
        assert_eq!((a.added, a.pruned), (1, 1));
    }

    #[test]
    fn a_post_over_10000_is_refused_whole_and_changes_nothing_469() {
        let mut s = TruthStore::default();
        let full: Vec<_> = (0..MAX_SAMPLES as u64).map(|i| (T - i, [0.0; 3])).collect();
        for chunk in full.chunks(MAX_PER_POST) {
            s.insert(chunk, NOW).unwrap();
        }
        assert_eq!(s.len(), MAX_SAMPLES);
        let before = s.clone();
        // One new tMs among replacements: the whole POST is refused.
        let over = [(T - 5, [7.0; 3]), (T + 1, [7.0; 3])];
        assert_eq!(
            s.insert(&over, NOW),
            Err(Full {
                would_hold: MAX_SAMPLES + 1
            })
        );
        assert_eq!(s, before);
        // Replacements alone fit, and so does a new sample once the oldest
        // (T - 9999) ages out: the window then starts at T - 9998.
        assert!(s.insert(&[(T - 5, [7.0; 3])], NOW).is_ok());
        assert!(s.insert(&[(T + 1, [7.0; 3])], NOW + 110_000).is_err());
        let a = s.insert(&[(T + 1, [7.0; 3])], NOW + 110_002).unwrap();
        assert_eq!((a.added, a.pruned, s.len()), (1, 1, MAX_SAMPLES));
    }

    fn enu_at(s: &TruthStore, t: u64) -> Option<Enu> {
        s.truth_at(t).map(|x| x.enu)
    }

    #[test]
    fn truth_at_is_the_nearest_sample_within_600_ms_without_interpolation_469() {
        let mut s = TruthStore::default();
        s.insert(&[(T, [0.0; 3]), (T + 1000, [1.0; 3])], NOW + 2000)
            .unwrap();
        assert_eq!(enu_at(&s, T + 400), Some([0.0; 3]));
        assert_eq!(
            enu_at(&s, T + 600),
            Some([1.0; 3]),
            "nearest, not interpolated"
        );
        assert_eq!(
            s.truth_at(T + 500),
            Some(TruthSample {
                t_ms: T,
                enu: [0.0; 3]
            }),
            "a tie goes to the earlier sample, with its own time"
        );
        assert_eq!(enu_at(&s, T - 600), Some([0.0; 3]), "600 ms is inside");
        assert_eq!(enu_at(&s, T - 601), None, "601 ms is outside");
        assert_eq!(
            s.truth_at(T + 1600).map(|x| x.t_ms),
            Some(T + 1000),
            "600 ms after the last"
        );
        assert_eq!(s.truth_at(T + 1601), None);
        assert_eq!(TruthStore::default().truth_at(T), None);
        assert_eq!(s.newest_ms(), Some(T + 1000));
        assert_eq!(TruthStore::default().newest_ms(), None);
    }

    /// The truth firewall, structurally: no tracker source refers to the
    /// truth store, so the tracker cannot read the posted truth (plan §7.15).
    /// Validation itself holds no truth, so the replay tests may use it. C5b's
    /// hash test checks the behaviour; this keeps the path from appearing.
    #[test]
    fn no_tracker_source_refers_to_the_truth_store_469() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/tracker");
        let mut stack = vec![dir];
        let mut seen = 0;
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    seen += 1;
                    let src = std::fs::read_to_string(&p).unwrap();
                    for word in ["assistance::", "TruthStore", "truth_at"] {
                        assert!(!src.contains(word), "{} names {word}", p.display());
                    }
                }
            }
        }
        assert!(seen >= 5, "found only {seen} tracker sources");
    }
}
