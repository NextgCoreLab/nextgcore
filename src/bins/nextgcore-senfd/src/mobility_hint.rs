//! The mobility HINT of demo `d442s-sense-to-connect` (nextgsim#451 N2; plan
//! `451-sense-to-connect.md` §5 data flow 2, §7.5, §7.13).
//!
//! senfd predicts each confirmed object ahead and finds when its nearest SenE
//! changes. It tells the SenEs that saw the object in a SEN2 `HINT` command
//! (`docs/sen2-v0.md` §5.4), and a gNB may then hand the linked UE over before
//! its own A3 report. **Non-normative:** TS 23.137 gives the gNB sensing
//! parameters only (§4.5.2, §5.5), never results; the HINT is this tree's
//! research extension of its own SEN2 stand-in.
//!
//! **"Nearest SenE" stands in for the radio crossing.** The simulator's channel
//! is RSRP = −distance, so the nearest SenE by 3-D distance is the strongest
//! cell, and the change of the nearest SenE is the A3 crossing without
//! hysteresis. In any other channel it is only a geometric proxy.
//!
//! **The act time** (a recorded deviation from lens B M1, which asked for the
//! HINT to ride the answer to the report that triggered it): a report reaches
//! the tracker only after the 200 ms reorder buffer releases it, by which time
//! senfd has answered it. Holding the answer would break SEN2's "one request in
//! flight" and its 100 ms ACTIVE period. So:
//! - **computed** on the fused update X's report triggers ([`Hint`] keeps that
//!   report's `seq` and the detection ids the tracker assigned);
//! - **delivered** in the answer to X's next report;
//! - **re-based**: `crossingInMs` is the crossing time minus that answer's send
//!   time ([`Hint::crossing_in_ms`]), and the verdict is read at send time;
//! - a HINT older than [`STALE_MS`] at send time is dropped.
//!
//! This module is pure: the crossing search takes a prediction function, so
//! it never holds the tracker.

// N2b wires it into SEN2 and the tracking pipeline.
#![cfg_attr(not(test), allow(dead_code))]

use crate::tracker::ellipsoid::CHI2_3_95;
use crate::tracker::linalg::{M3, V3};
use crate::tracker::ObjectEstimate;
use crate::validation::Verdict;
use serde_json::{json, Value};

/// How far past the send time the crossing search looks, ms (plan §5: "3 s
/// ahead").
pub const HORIZON_MS: u64 = 3_000;
/// The search step, ms (plan §5: "in 100 ms steps"); the crossing is refined
/// between steps.
pub const STEP_MS: u64 = 100;
/// The earliest `crossingInMs` a HINT carries: a crossing that passed more
/// than this before the send time is not sent (the gNB refuses below it, plan
/// §7.5).
pub const MIN_CROSSING_IN_MS: i64 = -1_000;
/// The latest `crossingInMs` a HINT carries.
pub const MAX_CROSSING_IN_MS: i64 = HORIZON_MS as i64;
/// A HINT computed longer ago than this at send time is dropped, ms.
pub const STALE_MS: u64 = 1_000;

/// A SenE as the HINT needs it: where it is, and the cell a gNB hands over to.
#[derive(Debug, Clone, PartialEq)]
pub struct HintSenE {
    pub id: String,
    /// The NR Cell Identity, as its setup gave it (`^[A-Fa-f0-9]{9}$`).
    pub nci: String,
    pub position_enu_m: V3,
}

/// The predicted change of an object's nearest SenE.
#[derive(Debug, Clone, PartialEq)]
pub struct Crossing {
    /// The index of the nearest SenE before the change.
    pub from: usize,
    /// The index of the nearest SenE after it.
    pub to: usize,
    /// When the two are equidistant, Unix-epoch ms (refined between steps).
    pub t_ms: f64,
    /// The predicted position then.
    pub position_enu_m: V3,
    /// The largest semi-axis of the 95 % ellipsoid then, metres.
    pub unc95_m: f64,
}

fn dist(a: &V3, b: &V3) -> f64 {
    ((a[0] - b[0]).powi(2) + (a[1] - b[1]).powi(2) + (a[2] - b[2]).powi(2)).sqrt()
}

/// The nearest SenE to `p` (the first one on a tie).
fn nearest(senes: &[HintSenE], p: &V3) -> usize {
    let mut best = 0;
    for (i, s) in senes.iter().enumerate().skip(1) {
        if dist(p, &s.position_enu_m) < dist(p, &senes[best].position_enu_m) {
            best = i;
        }
    }
    best
}

/// The largest eigenvalue of a symmetric 3×3 matrix (the trigonometric
/// closed form); 0 for a matrix that is not finite.
pub fn max_eig_sym3(m: &M3) -> f64 {
    if m.iter().flatten().any(|x| !x.is_finite()) {
        return 0.0;
    }
    let p1 = m[0][1].powi(2) + m[0][2].powi(2) + m[1][2].powi(2);
    let q = (m[0][0] + m[1][1] + m[2][2]) / 3.0;
    if p1 == 0.0 {
        return m[0][0].max(m[1][1]).max(m[2][2]);
    }
    let p2 = (m[0][0] - q).powi(2) + (m[1][1] - q).powi(2) + (m[2][2] - q).powi(2) + 2.0 * p1;
    let p = (p2 / 6.0).sqrt();
    let b = |i: usize, j: usize| (m[i][j] - if i == j { q } else { 0.0 }) / p;
    let det_b = b(0, 0) * (b(1, 1) * b(2, 2) - b(1, 2) * b(2, 1))
        - b(0, 1) * (b(1, 0) * b(2, 2) - b(1, 2) * b(2, 0))
        + b(0, 2) * (b(1, 0) * b(2, 1) - b(1, 1) * b(2, 0));
    let phi = (det_b / 2.0).clamp(-1.0, 1.0).acos() / 3.0;
    q + 2.0 * p * phi.cos()
}

/// The largest semi-axis of the joint 3-D 95 % ellipsoid of `cov`, metres.
pub fn unc95_m(cov: &M3) -> f64 {
    (max_eig_sym3(cov).max(0.0) * CHI2_3_95).sqrt()
}

/// The first change of the nearest SenE in `[start_ms, until_ms]`.
///
/// `predict(t)` is the object predicted to `t` (the tracker's
/// `Tracker::object`). The nearest SenE at `start_ms` is the "from" SenE; the
/// search steps [`STEP_MS`] and, at the first step whose nearest SenE differs,
/// refines the time where the two are equidistant by linear interpolation of
/// the distance difference. `None` with fewer than two SenEs, without a
/// prediction, or when the nearest SenE does not change.
pub fn find_crossing(
    senes: &[HintSenE],
    start_ms: u64,
    until_ms: u64,
    predict: impl Fn(u64) -> Option<ObjectEstimate>,
) -> Option<Crossing> {
    if senes.len() < 2 || until_ms < start_ms {
        return None;
    }
    let first = predict(start_ms)?;
    let from = nearest(senes, &first.position_enu_m);
    let (mut prev_t, mut prev_p) = (start_ms, first.position_enu_m);
    let mut t = start_ms;
    while t < until_ms {
        t = (t + STEP_MS).min(until_ms);
        let est = predict(t)?;
        let to = nearest(senes, &est.position_enu_m);
        if to != from {
            let (a, b) = (&senes[from].position_enu_m, &senes[to].position_enu_m);
            // d_from − d_to: ≤ 0 at prev_t, > 0 at t.
            let f0 = dist(&prev_p, a) - dist(&prev_p, b);
            let f1 = dist(&est.position_enu_m, a) - dist(&est.position_enu_m, b);
            let frac = if f1 > f0 {
                (-f0 / (f1 - f0)).clamp(0.0, 1.0)
            } else {
                1.0
            };
            let t_ms = prev_t as f64 + frac * (t - prev_t) as f64;
            let at = predict(t_ms.round() as u64).unwrap_or(est);
            return Some(Crossing {
                from,
                to,
                t_ms,
                position_enu_m: at.position_enu_m,
                unc95_m: unc95_m(&at.ellipsoid.cov),
            });
        }
        prev_t = t;
        prev_p = est.position_enu_m;
    }
    None
}

/// A HINT computed on one fused update, waiting for the SenE's next answer.
#[derive(Debug, Clone, PartialEq)]
pub struct Hint {
    pub object_id: u64,
    /// The `seq` of the SenE's report whose detections are `detection_ids`.
    pub report_seq: u64,
    /// The SenE's own detections in that report the tracker assigned to the
    /// object.
    pub detection_ids: Vec<u32>,
    /// The nearest SenE after the crossing.
    pub next_sene: String,
    pub next_nci: String,
    /// When the nearest SenE changes, Unix-epoch ms.
    pub crossing_ms: f64,
    pub predicted_position_enu_m: V3,
    pub unc95_m: f64,
    /// When senfd computed it, Unix-epoch ms.
    pub computed_ms: u64,
}

fn round2(x: f64) -> f64 {
    (x * 100.0).round() / 100.0
}

impl Hint {
    /// The HINT for one SenE's report, from a crossing over `senes`.
    pub fn new(
        object_id: u64,
        report_seq: u64,
        detection_ids: Vec<u32>,
        senes: &[HintSenE],
        crossing: &Crossing,
        computed_ms: u64,
    ) -> Self {
        let next = &senes[crossing.to];
        Self {
            object_id,
            report_seq,
            detection_ids,
            next_sene: next.id.clone(),
            next_nci: next.nci.clone(),
            crossing_ms: crossing.t_ms,
            predicted_position_enu_m: crossing.position_enu_m,
            unc95_m: crossing.unc95_m,
            computed_ms,
        }
    }

    /// `crossingInMs` for an answer sent at `send_ms`: negative once the
    /// crossing has passed.
    pub fn crossing_in_ms(&self, send_ms: u64) -> i64 {
        (self.crossing_ms - send_ms as f64).round() as i64
    }

    /// Whether the HINT may still be sent at `send_ms`: computed at most
    /// [`STALE_MS`] earlier, with a `crossingInMs` in
    /// [[`MIN_CROSSING_IN_MS`], [`MAX_CROSSING_IN_MS`]] and at least one
    /// detection.
    pub fn sendable(&self, send_ms: u64) -> bool {
        let in_ms = self.crossing_in_ms(send_ms);
        send_ms.saturating_sub(self.computed_ms) <= STALE_MS
            && (MIN_CROSSING_IN_MS..=MAX_CROSSING_IN_MS).contains(&in_ms)
            && !self.detection_ids.is_empty()
    }

    /// The SEN2 `HINT` command for an answer sent at `send_ms`, with the
    /// object's rolling verdict over `n` epochs (`docs/sen2-v0.md` §5.4).
    pub fn command(&self, send_ms: u64, verdict: Verdict, n: u32) -> Value {
        let [e, nn, u] = self.predicted_position_enu_m;
        json!({
            "type": "HINT",
            "objectId": self.object_id.to_string(),
            "reportSeq": self.report_seq,
            "detectionIds": self.detection_ids,
            "nextSenE": {"seneId": self.next_sene, "nci": self.next_nci},
            "crossingInMs": self.crossing_in_ms(send_ms),
            "predictedPositionEnuM": {"e": round2(e), "n": round2(nn), "u": round2(u)},
            "unc95M": round2(self.unc95_m),
            "validation": verdict.as_str(),
            "validationN": n,
        })
    }

    /// The INFO line (plan §8), for the HINT to `sene` sent (or, in mode
    /// `no-hints`, not sent) at `send_ms`.
    pub fn log_line(
        &self,
        sene: &str,
        send_ms: u64,
        verdict: Verdict,
        n: u32,
        sent: bool,
    ) -> String {
        format!(
            "SENF mobility-hint obj={} senE={sene} to={} nci={} in_ms={} validation={} n={n}{}",
            self.object_id,
            self.next_sene,
            self.next_nci,
            self.crossing_in_ms(send_ms),
            verdict.as_str(),
            if sent { "" } else { " not sent (no-hints)" },
        )
    }
}

/// The most `detectionIds` a HINT names (`docs/sen2-v0.md` §5.4, the §4.2
/// cap on a report's detections).
pub const MAX_DETECTION_IDS: usize = 64;

/// One report the tracker processed in a tick, and what its detections fed:
/// (index into the report's `detections`, Object Id), confirmed tracks only
/// (nextgsim#469 C4b3's `ReportOutcome.updated`).
#[derive(Debug, Clone, PartialEq)]
pub struct Association {
    pub sene_id: String,
    pub seq: u64,
    pub t_ms: u64,
    pub updated: Vec<(usize, u64)>,
}

/// A HINT for the session of `sene_id` that had `generation` when the HINT
/// was computed: SEN2 keeps it only if the session is still that one.
#[derive(Debug, Clone, PartialEq)]
pub struct Queued {
    pub sene_id: String,
    pub generation: u64,
    pub hint: Hint,
}

/// The HINTs for the reports one tick processed (`reports`), over the live
/// SenEs (`senes`, each with its session generation), at `now_ms`, with
/// `predict(object_id, t_ms)` the tracker's prediction.
///
/// - One HINT per (report, object), naming the report's detections that fed
///   the object (at most [`MAX_DETECTION_IDS`], in index order).
/// - The crossing search starts at the object's estimate for the report's
///   time (the tracker's own time if that is later) and runs to `now_ms` +
///   [`HORIZON_MS`].
/// - No HINT when there is no crossing, when the next SenE is the reporting
///   SenE itself (the HINT would tell it nothing), or when the reporting
///   SenE has no session.
pub fn compute(
    senes: &[(HintSenE, u64)],
    reports: &[Association],
    now_ms: u64,
    predict: impl Fn(u64, u64) -> Option<ObjectEstimate>,
) -> Vec<Queued> {
    let plain: Vec<HintSenE> = senes.iter().map(|(s, _)| s.clone()).collect();
    let mut out = Vec::new();
    for r in reports {
        let Some(x) = plain.iter().position(|s| s.id == r.sene_id) else {
            continue;
        };
        let mut by_object: std::collections::BTreeMap<u64, Vec<u32>> =
            std::collections::BTreeMap::new();
        for &(idx, object_id) in &r.updated {
            if let Ok(idx) = u32::try_from(idx) {
                by_object.entry(object_id).or_default().push(idx);
            }
        }
        for (object_id, mut ids) in by_object {
            ids.sort_unstable();
            ids.dedup();
            ids.truncate(MAX_DETECTION_IDS);
            let Some(start) = predict(object_id, r.t_ms) else {
                continue;
            };
            let until = now_ms.saturating_add(HORIZON_MS);
            let Some(c) = find_crossing(&plain, start.t_ms, until, |t| predict(object_id, t))
            else {
                continue;
            };
            if c.to == x {
                continue;
            }
            out.push(Queued {
                sene_id: r.sene_id.clone(),
                generation: senes[x].1,
                hint: Hint::new(object_id, r.seq, ids, &plain, &c, now_ms),
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tracker::ellipsoid::Ellipsoid95;

    const T0: u64 = 1_797_595_200_000;

    fn sene(id: &str, nci: &str, x: f64) -> HintSenE {
        HintSenE {
            id: id.into(),
            nci: nci.into(),
            position_enu_m: [x, 0.0, 0.0],
        }
    }

    /// #451's two cells: west at x 0, east at x 120.
    fn senes() -> Vec<HintSenE> {
        vec![
            sene("gnb-west", "000000010", 0.0),
            sene("gnb-east", "000000020", 120.0),
        ]
    }

    /// An exact constant-velocity estimate: `p0 + v·(t − T0)`, with a
    /// covariance of `var` on each position axis.
    fn straight(p0: V3, v: V3, var: f64) -> impl Fn(u64) -> Option<ObjectEstimate> {
        move |t| {
            let dt = (t as f64 - T0 as f64) / 1000.0;
            let p = [p0[0] + v[0] * dt, p0[1] + v[1] * dt, p0[2] + v[2] * dt];
            let cov3 = [[var, 0.0, 0.0], [0.0, var, 0.0], [0.0, 0.0, var]];
            let mut cov = [[0.0; 6]; 6];
            for i in 0..3 {
                cov[i][i] = var;
            }
            Some(ObjectEstimate {
                object_id: 7,
                t_ms: t,
                last_detection_ms: t,
                position_enu_m: p,
                velocity_enu_mps: v,
                cov,
                ellipsoid: Ellipsoid95 {
                    center: p,
                    cov: cov3,
                },
            })
        }
    }

    /// The analytic crossing of a straight track between two SenEs on the x
    /// axis: the plane x = 60.
    fn analytic_ms(p0: V3, v: V3) -> f64 {
        T0 as f64 + (60.0 - p0[0]) / v[0] * 1000.0
    }

    /// Plan §6 N2: within 100 ms of the analytic crossing on a straight track,
    /// over speeds, start phases and off-axis offsets (the plane is the same
    /// at any height or lateral offset).
    #[test]
    fn the_crossing_is_within_100_ms_of_analytic_on_a_straight_track() {
        let mut worst: f64 = 0.0;
        for speed in [0.5, 1.5, 2.5, 7.0, 20.0] {
            for phase_ms in [0u64, 13, 50, 99] {
                for (y, z) in [(0.0, 0.0), (-14.0, 40.0), (30.0, 10.0)] {
                    let p0 = [60.0 - speed * 1.7, y, z];
                    let v = [speed, 0.0, 0.0];
                    let c =
                        find_crossing(&senes(), T0 + phase_ms, T0 + 3_000, straight(p0, v, 0.25))
                            .expect("a crossing in the horizon");
                    assert_eq!((c.from, c.to), (0, 1));
                    let err = (c.t_ms - analytic_ms(p0, v)).abs();
                    worst = worst.max(err);
                    assert!((c.position_enu_m[0] - 60.0).abs() < 0.05 * speed.max(1.0));
                }
            }
        }
        // Linear interpolation of d_w − d_e is exact here up to rounding.
        assert!(worst < 100.0, "worst {worst} ms");
        assert!(
            worst < 1.0,
            "the refinement should be far inside the bound: {worst} ms"
        );
    }

    /// A diagonal track: the crossing is where the distances are equal, not
    /// where x = 60 at the track's own height (here they coincide, the plane
    /// x = 60 being the bisector), and east-to-west is found the other way.
    #[test]
    fn a_track_flying_west_crosses_from_east_to_west() {
        let p0 = [61.0, 5.0, 40.0];
        let v = [-2.0, 1.0, 0.0];
        let c = find_crossing(&senes(), T0, T0 + 3_000, straight(p0, v, 0.25)).unwrap();
        assert_eq!((c.from, c.to), (1, 0));
        assert!(
            (c.t_ms - (T0 as f64 + 500.0)).abs() < 1.0,
            "{}",
            c.t_ms - T0 as f64
        );
    }

    #[test]
    fn no_crossing_without_a_change_a_second_sene_or_a_prediction() {
        let hover = straight([35.0, -30.0, 40.0], [0.0, 0.0, 0.0], 0.25);
        assert_eq!(find_crossing(&senes(), T0, T0 + 3_000, &hover), None);
        // Too far: crossing at +4 s, past the window.
        let far = straight([52.0, 0.0, 40.0], [2.0, 0.0, 0.0], 0.25);
        assert_eq!(find_crossing(&senes(), T0, T0 + 3_000, &far), None);
        assert!(find_crossing(&senes(), T0, T0 + 4_100, &far).is_some());
        let near = straight([59.0, 0.0, 40.0], [2.0, 0.0, 0.0], 0.25);
        assert_eq!(find_crossing(&senes()[..1], T0, T0 + 3_000, &near), None);
        assert_eq!(find_crossing(&senes(), T0, T0 + 3_000, |_| None), None);
        assert_eq!(find_crossing(&senes(), T0 + 1, T0, &near), None);
    }

    /// Three SenEs: the first change wins, and names the SenE it changes to.
    #[test]
    fn with_three_senes_the_first_change_names_its_target() {
        let s = vec![
            sene("a", "000000001", 0.0),
            sene("b", "000000002", 40.0),
            sene("c", "000000003", 80.0),
        ];
        let c = find_crossing(
            &s,
            T0,
            T0 + 3_000,
            straight([18.0, 0.0, 0.0], [2.0, 0.0, 0.0], 0.25),
        )
        .unwrap();
        assert_eq!((c.from, c.to), (0, 1));
        assert!((c.t_ms - (T0 as f64 + 1_000.0)).abs() < 1.0);
    }

    #[test]
    fn unc95_is_the_largest_semi_axis_of_the_95_ellipsoid() {
        let k = CHI2_3_95.sqrt();
        let diag = [[4.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 9.0]];
        assert!((unc95_m(&diag) - 3.0 * k).abs() < 1e-9);
        // A rotated covariance: eigenvalues 5 and 1 in the e-n plane, 2 up.
        let rot = [[3.0, 2.0, 0.0], [2.0, 3.0, 0.0], [0.0, 0.0, 2.0]];
        assert!((max_eig_sym3(&rot) - 5.0).abs() < 1e-9);
        // A full 3×3 with eigenvalues 1, 2, 4: Q·diag(1, 2, 4)·Qᵀ for Q a
        // rotation about z by 30° then about x by 45°.
        let (c1, s1) = (30f64.to_radians().cos(), 30f64.to_radians().sin());
        let (c2, s2) = (45f64.to_radians().cos(), 45f64.to_radians().sin());
        let rz = [[c1, -s1, 0.0], [s1, c1, 0.0], [0.0, 0.0, 1.0]];
        let rx = [[1.0, 0.0, 0.0], [0.0, c2, -s2], [0.0, s2, c2]];
        let q = crate::tracker::linalg::mul(&rx, &rz);
        let d = [[1.0, 0.0, 0.0], [0.0, 2.0, 0.0], [0.0, 0.0, 4.0]];
        let full = crate::tracker::linalg::mul(
            &crate::tracker::linalg::mul(&q, &d),
            &crate::tracker::linalg::t(&q),
        );
        assert!(
            full[0][1].abs() > 0.1 && full[1][2].abs() > 0.1,
            "not diagonal"
        );
        let l = max_eig_sym3(&full);
        assert!((l - 4.0).abs() < 1e-9, "{l}");
        assert_eq!(max_eig_sym3(&[[f64::NAN; 3]; 3]), 0.0);
    }

    fn hint() -> Hint {
        let c = find_crossing(
            &senes(),
            T0,
            T0 + 3_000,
            straight([58.0, -5.0, 40.0], [2.0, 0.0, 0.0], 0.25),
        )
        .unwrap();
        Hint::new(42, 311, vec![0], &senes(), &c, T0)
    }

    /// The HINT names exactly the §5.4 members: no identity can ride it
    /// (plan §7.10).
    #[test]
    fn the_hint_has_exactly_the_documented_members() {
        let v = hint().command(T0 + 150, Verdict::Pass, 30);
        let mut keys: Vec<_> = v.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        assert_eq!(
            keys,
            [
                "crossingInMs",
                "detectionIds",
                "nextSenE",
                "objectId",
                "predictedPositionEnuM",
                "reportSeq",
                "type",
                "unc95M",
                "validation",
                "validationN"
            ]
        );
        let mut next: Vec<_> = v["nextSenE"].as_object().unwrap().keys().cloned().collect();
        next.sort();
        assert_eq!(next, ["nci", "seneId"]);
        assert_eq!(v["type"], "HINT");
        assert_eq!(v["objectId"], "42");
        assert_eq!(v["reportSeq"], 311);
        assert_eq!(v["detectionIds"], json!([0]));
        assert_eq!(
            v["nextSenE"],
            json!({"seneId": "gnb-east", "nci": "000000020"})
        );
        assert_eq!(v["validation"], "PASS");
        assert_eq!(v["validationN"], 30);
    }

    /// The HINT senfd builds has the fixture's members with the fixture's JSON
    /// types (`docs/sen2-v0.md` §5.4; the gNB decodes against the fixture).
    #[test]
    fn the_hint_matches_the_fixture_member_for_member() {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/sen2-v0/directive-hint.json");
        let fixture: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
        let want = &fixture["commands"][0];
        let got = hint().command(T0 + 150, Verdict::Pass, 30);
        fn shape(v: &Value) -> Value {
            match v {
                Value::Object(o) => o.iter().map(|(k, v)| (k.clone(), shape(v))).collect(),
                Value::Array(a) => Value::Array(a.iter().map(shape).collect()),
                Value::Number(n) if n.is_f64() => json!("float"),
                Value::Number(_) => json!("integer"),
                Value::String(_) => json!("string"),
                other => other.clone(),
            }
        }
        // unc95M and the position are floats in both; the fixture's -5.0 and
        // 40.0 parse as floats too.
        assert_eq!(shape(&got), shape(want));
    }

    /// `crossingInMs` is re-based to the send time; the verdict is copied.
    #[test]
    fn crossing_in_ms_is_measured_from_the_send_time() {
        let h = hint(); // crossing at T0 + 1000
        assert_eq!(h.crossing_in_ms(T0), 1_000);
        assert_eq!(h.crossing_in_ms(T0 + 150), 850);
        assert_eq!(h.crossing_in_ms(T0 + 1_300), -300);
        assert_eq!(h.command(T0 + 150, Verdict::Fail, 20)["crossingInMs"], 850);
        assert_eq!(h.command(T0 + 150, Verdict::Fail, 20)["validation"], "FAIL");
        assert_eq!(h.command(T0, Verdict::Unknown, 3)["validation"], "UNKNOWN");
    }

    #[test]
    fn a_hint_is_sendable_only_fresh_in_range_and_with_detections() {
        let h = hint();
        assert!(h.sendable(T0));
        assert!(h.sendable(T0 + STALE_MS));
        assert!(!h.sendable(T0 + STALE_MS + 1), "stale");
        let mut late = h.clone();
        late.crossing_ms = T0 as f64 - 1_000.0;
        assert!(late.sendable(T0));
        late.crossing_ms -= 1.0;
        assert!(!late.sendable(T0), "below -1000 ms");
        let mut far = h.clone();
        far.crossing_ms = T0 as f64 + 3_000.0;
        assert!(far.sendable(T0));
        far.crossing_ms += 1.0;
        assert!(!far.sendable(T0), "past the horizon");
        let mut none = h;
        none.detection_ids.clear();
        assert!(!none.sendable(T0));
    }

    #[test]
    fn the_log_line_matches_the_plan() {
        let h = hint();
        assert_eq!(
            h.log_line("gnb-west", T0 + 150, Verdict::Pass, 30, true),
            "SENF mobility-hint obj=42 senE=gnb-west to=gnb-east nci=000000020 in_ms=850 \
             validation=PASS n=30"
        );
        assert!(h
            .log_line("gnb-east", T0 + 150, Verdict::Unknown, 4, false)
            .ends_with("validation=UNKNOWN n=4 not sent (no-hints)"));
    }

    /// Positions and the uncertainty go out at centimetre resolution.
    #[test]
    fn positions_are_rounded_to_centimetres() {
        let mut h = hint();
        h.predicted_position_enu_m = [60.123_4, -5.005_1, 39.999_4];
        h.unc95_m = 1.234_9;
        let v = h.command(T0, Verdict::Pass, 30);
        assert_eq!(
            v["predictedPositionEnuM"],
            json!({"e": 60.12, "n": -5.01, "u": 40.0})
        );
        assert_eq!(v["unc95M"], 1.23);
    }

    fn with_gens() -> Vec<(HintSenE, u64)> {
        senes().into_iter().zip([5, 9]).collect()
    }

    fn assoc(sene: &str, seq: u64, updated: Vec<(usize, u64)>) -> Association {
        Association {
            sene_id: sene.into(),
            seq,
            t_ms: T0,
            updated,
        }
    }

    /// Object 7 flies east through x = 60 one second after T0; object 8
    /// hovers at x = 10.
    fn two_objects(id: u64, t: u64) -> Option<ObjectEstimate> {
        match id {
            7 => straight([58.0, -5.0, 40.0], [2.0, 0.0, 0.0], 0.25)(t),
            8 => straight([10.0, 0.0, 40.0], [0.0, 0.0, 0.0], 0.25)(t),
            _ => None,
        }
    }

    /// One HINT per (report, object) with a crossing, for the reporting
    /// SenE's session generation, naming that report's detections of the
    /// object once each and in order; none for an object with no crossing.
    #[test]
    fn a_hint_per_reported_object_with_a_crossing() {
        let q = compute(
            &with_gens(),
            &[assoc("gnb-west", 311, vec![(2, 7), (1, 8), (0, 7), (2, 7)])],
            T0 + 250,
            two_objects,
        );
        assert_eq!(q.len(), 1, "{q:?}");
        let Queued {
            sene_id,
            generation,
            hint,
        } = &q[0];
        assert_eq!((sene_id.as_str(), *generation), ("gnb-west", 5));
        assert_eq!(hint.object_id, 7);
        assert_eq!(hint.report_seq, 311);
        assert_eq!(hint.detection_ids, vec![0, 2]);
        assert_eq!(
            (hint.next_sene.as_str(), hint.next_nci.as_str()),
            ("gnb-east", "000000020")
        );
        assert_eq!(hint.computed_ms, T0 + 250);
        assert!((hint.crossing_ms - (T0 + 1_000) as f64).abs() < 1.0);
        assert_eq!(hint.crossing_in_ms(T0 + 250), 750);
    }

    /// No HINT tells a SenE that it is itself the next one, none goes to a
    /// SenE without a session, and none is made for an object the tracker no
    /// longer holds.
    #[test]
    fn no_hint_to_the_next_sene_itself_to_an_unknown_sene_or_for_a_lost_object() {
        for r in [
            assoc("gnb-east", 1, vec![(0, 7)]),
            assoc("gnb-north", 2, vec![(0, 7)]),
            assoc("gnb-west", 3, vec![(0, 99)]),
            assoc("gnb-west", 4, vec![]),
        ] {
            assert_eq!(
                compute(&with_gens(), std::slice::from_ref(&r), T0, two_objects),
                vec![],
                "{r:?}"
            );
        }
        // One SenE: nothing to cross to.
        let one = vec![with_gens()[0].clone()];
        assert_eq!(
            compute(&one, &[assoc("gnb-west", 5, vec![(0, 7)])], T0, two_objects),
            vec![]
        );
    }

    /// The search ends at the send horizon: a crossing 30 s out is no HINT.
    #[test]
    fn a_crossing_beyond_the_horizon_is_no_hint() {
        let far = |id: u64, t: u64| {
            (id == 7)
                .then(|| straight([0.0, 0.0, 40.0], [2.0, 0.0, 0.0], 0.25)(t))
                .flatten()
        };
        assert_eq!(
            compute(&with_gens(), &[assoc("gnb-west", 1, vec![(0, 7)])], T0, far),
            vec![]
        );
    }

    /// At most 64 detection ids, the lowest.
    #[test]
    fn at_most_64_detection_ids() {
        let updated = (0..70).rev().map(|i| (i, 7)).collect();
        let q = compute(
            &with_gens(),
            &[assoc("gnb-west", 1, updated)],
            T0,
            two_objects,
        );
        assert_eq!(q[0].hint.detection_ids, (0..64).collect::<Vec<u32>>());
    }

    /// Two reports in one tick each give their own HINT, in report order.
    #[test]
    fn each_report_of_a_tick_gives_its_own_hint() {
        let q = compute(
            &with_gens(),
            &[
                assoc("gnb-west", 10, vec![(0, 7)]),
                assoc("gnb-west", 11, vec![(1, 7)]),
            ],
            T0,
            two_objects,
        );
        let seqs: Vec<_> = q
            .iter()
            .map(|q| (q.hint.report_seq, q.hint.detection_ids.clone()))
            .collect();
        assert_eq!(seqs, vec![(10, vec![0]), (11, vec![1])]);
    }

    /// The horizon runs from the compute time, not the report's: a report
    /// 2.5 s old still finds a crossing 5 s after it.
    #[test]
    fn the_horizon_runs_from_the_compute_time() {
        let slow = |id: u64, t: u64| {
            (id == 7)
                .then(|| straight([50.0, 0.0, 40.0], [2.0, 0.0, 0.0], 0.25)(t))
                .flatten()
        };
        let q = compute(
            &with_gens(),
            &[assoc("gnb-west", 1, vec![(0, 7)])],
            T0 + 2_500,
            slow,
        );
        assert_eq!(q.len(), 1);
        assert!((q[0].hint.crossing_ms - (T0 + 5_000) as f64).abs() < 1.0);
    }
}
