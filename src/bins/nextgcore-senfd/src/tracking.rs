//! The tracker pipeline behind SEN2 (nextgsim#469 C3c2): the 200 ms reorder
//! buffer, then the multi-SenE tracker ([`crate::tracker`]).
//!
//! - SEN2 [`Tracking::push`]es each accepted report of an ACTIVE SenE, with its
//!   arrival time on senfd's clock (`docs/sen2-v0.md` §4.4: "senfd holds it in
//!   a 200 ms reorder buffer keyed on `tMs`; a report that arrives after its
//!   slot has been released to the tracker is still answered `200` but is
//!   dropped and counted in `senf_sen2_late_dropped_total`").
//! - Every tick, [`Tracking::tick`] releases the reports whose slot is due, in
//!   canonical order, and runs the tracker over them. It logs each Object Id
//!   that is confirmed or lost: `track obj=<id> confirmed` / `lost` (plan §8,
//!   Act 1).
//! - Nsenf reads each S-P report's objects, now and predicted, through
//!   [`Tracking::report`] (C4b2); selection (C5b) reads [`Tracking::objects`].
//!
//! **Lock order.** The pipeline's mutex is a leaf: nothing is called while it
//! is held except the reorder buffer and the tracker. The order across senfd is
//! `Sen2.state` → `Nsenf.subs` → `Tracking.inner`; SEN2 pushes only after it
//! released its own lock.

use crate::lock_order;
use crate::nsenf::Clock;
use crate::tracker::reorder::{Push, ReorderBuffer};
use crate::tracker::{ObjectEstimate, Report, ReportOutcome, Tracker, TrackerConfig};
use std::sync::Mutex;

/// How far ahead an S-P report's `predictedLocation` is (plan §5 item 7: +5 s,
/// non-normative).
pub const PREDICTION_MS: u64 = 5_000;

/// One object of an S-P report (C4b2), and what the per-Notify hook sees.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ReportedObject {
    /// The track at the report time: `location`, `velocity`, `detectionTime`.
    pub estimate: ObjectEstimate,
    /// The same track [`PREDICTION_MS`] later, by the constant-velocity model
    /// with its covariance grown: `predictedLocation`.
    pub predicted: ObjectEstimate,
}

pub(crate) struct Pipeline {
    reorder: ReorderBuffer,
    tracker: Tracker,
}

pub struct Tracking {
    /// Lock order: last (a leaf); see the module doc and [`lock_order`].
    inner: Mutex<Pipeline>,
    /// senfd's one clock: a report's arrival and the release time are read
    /// from it, so lateness is measured on one time base (the C3c contract).
    clock: Clock,
}

/// senfd's clock (ms since the epoch, `i64`) as the tracker's `u64`; a clock
/// before the epoch reads as 0.
pub fn clock_ms(now_ms: i64) -> u64 {
    u64::try_from(now_ms).unwrap_or(0)
}

impl Tracking {
    /// The pipeline, with `clock` the one SEN2 and Nsenf read.
    pub fn new(cfg: TrackerConfig, clock: Clock) -> Self {
        Self {
            inner: Mutex::new(Pipeline {
                reorder: ReorderBuffer::new(),
                tracker: Tracker::new(cfg),
            }),
            clock,
        }
    }

    pub(crate) fn inner(&self) -> lock_order::Ordered<'_, Pipeline> {
        lock_order::lock(&self.inner, lock_order::Rank::Tracking)
    }

    fn now(&self) -> u64 {
        clock_ms((self.clock)())
    }

    /// Hold an accepted ACTIVE report, arriving now. A late or overflowing
    /// one is dropped and counted.
    pub fn push(&self, report: Report) -> Push {
        let arrival_ms = self.now();
        let (seq, sene) = (report.seq, report.sene.id.clone());
        let push = self.inner().reorder.push(report, arrival_ms);
        if push != Push::Buffered {
            log::debug!(
                "SEN2 report seq {seq} of seneId {sene} dropped before the tracker: {push:?}"
            );
        }
        push
    }

    /// Release the reports that are due now and track them; returns the
    /// Object Ids confirmed and lost, in order.
    pub fn tick(&self) -> ReportOutcome {
        let now_ms = self.now();
        let mut p = self.inner();
        let mut all = ReportOutcome::default();
        for report in p.reorder.release(now_ms) {
            let outcome = p.tracker.process(&report);
            for id in &outcome.confirmed {
                log::info!("track obj={id} confirmed (seneId {})", report.sene.id);
            }
            for id in &outcome.lost {
                log::info!("track obj={id} lost");
            }
            all.confirmed.extend(outcome.confirmed);
            all.lost.extend(outcome.lost);
        }
        all
    }

    /// The confirmed objects at `t_ms`, for selection (C5b).
    #[cfg_attr(not(test), allow(dead_code))] // nextgsim#469 C5b's selection reads it
    pub fn objects(&self, t_ms: u64) -> Vec<ObjectEstimate> {
        self.inner().tracker.objects(t_ms)
    }

    /// What an S-P report carries (C4b2): every confirmed object at `t_ms`,
    /// with the same track predicted [`PREDICTION_MS`] ahead, in Object Id
    /// order. One lock for both, so the two lists hold the same tracks.
    ///
    /// Taken with no other senfd lock held, Nsenf's subscriptions included
    /// (team-lead, C4b2): a debug build panics otherwise.
    pub fn report(&self, t_ms: u64) -> Vec<ReportedObject> {
        lock_order::assert_none_held("Tracking::report");
        let p = self.inner();
        let now = p.tracker.objects(t_ms);
        let ahead = p.tracker.objects(t_ms.saturating_add(PREDICTION_MS));
        debug_assert!(now
            .iter()
            .zip(&ahead)
            .all(|(a, b)| a.object_id == b.object_id));
        now.into_iter()
            .zip(ahead)
            .map(|(estimate, predicted)| ReportedObject {
                estimate,
                predicted,
            })
            .collect()
    }

    pub fn render_metrics(&self, out: &mut String) {
        use std::fmt::Write as _;
        let (r, t, held) = {
            let p = self.inner();
            (
                p.reorder.stats(),
                p.tracker.stats(),
                p.tracker.track_count(),
            )
        };
        let _ = writeln!(
            out,
            "# HELP senf_tracker_tracks Tracks held (tentative and confirmed).\n\
             # TYPE senf_tracker_tracks gauge\n\
             senf_tracker_tracks {held}"
        );
        let counters: [(&str, &str, u64); 10] = [
            (
                "senf_sen2_late_dropped_total",
                "Accepted SEN2 reports that arrived after their reorder slot was released, dropped.",
                r.late_dropped,
            ),
            (
                "senf_sen2_overflow_dropped_total",
                "Accepted SEN2 reports dropped because the reorder buffer was full.",
                r.overflow_dropped,
            ),
            (
                "senf_tracker_reports_total",
                "Reports the tracker processed.",
                t.reports,
            ),
            (
                "senf_tracker_out_of_order_total",
                "Reports older than the last processed, ignored (defensive).",
                t.out_of_order,
            ),
            (
                "senf_tracker_invalid_reports_total",
                "Reports with an invalid SenE description, ignored (defensive).",
                t.invalid_reports,
            ),
            (
                "senf_tracker_invalid_detections_total",
                "Detections with a non-finite or non-positive value, ignored.",
                t.invalid_detections,
            ),
            (
                "senf_tracker_tracks_refused_total",
                "Detections that would have started a track beyond the track cap.",
                t.tracks_refused,
            ),
            (
                "senf_tracker_tracks_started_total",
                "Tentative tracks started.",
                t.tracks_started,
            ),
            (
                "senf_tracker_tracks_confirmed_total",
                "Tracks confirmed, each given an Object Id.",
                t.tracks_confirmed,
            ),
            (
                "senf_tracker_tracks_deleted_total",
                "Tracks deleted (missed or coasted too long).",
                t.tracks_deleted,
            ),
        ];
        for (name, help, v) in counters {
            let _ = writeln!(
                out,
                "# HELP {name} {help}\n# TYPE {name} counter\n{name} {v}"
            );
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::tracker::{ekf, Detection, SenE, Sigma};
    use std::sync::atomic::{AtomicI64, Ordering};
    use std::sync::Arc;

    const SIG: Sigma = Sigma {
        range_m: 0.5,
        az_deg: 0.3,
        el_deg: 0.3,
        doppler_mps: None,
    };

    /// A SenE at the frame's origin, 10 m up, that sees 5 km.
    pub fn sene() -> SenE {
        SenE {
            id: "gnb-1".into(),
            position_enu_m: [0.0, 0.0, 10.0],
            sensing_range_m: 5_000.0,
        }
    }

    fn detection(s: &SenE, p: [f64; 3]) -> Detection {
        let z = ekf::polar_of(&p, &s.position_enu_m);
        Detection {
            range_m: z[0],
            az_deg: z[1].to_degrees(),
            el_deg: z[2].to_degrees(),
            doppler_mps: None,
            sigma: SIG,
        }
    }

    /// A pipeline on the clock `now` with one confirmed object per path,
    /// each `path(t_s)` sampled by noise-free reports every 300 ms that end
    /// before `until_ms`. Leaves `now` at `until_ms`, every report released.
    pub fn tracked(
        now: &Arc<AtomicI64>,
        until_ms: i64,
        paths: &[&dyn Fn(f64) -> [f64; 3]],
    ) -> Arc<Tracking> {
        let clock: Clock = {
            let now = now.clone();
            Arc::new(move || now.load(Ordering::SeqCst))
        };
        let t = Arc::new(Tracking::new(TrackerConfig::default(), clock));
        let s = sene();
        for seq in 0..4u64 {
            let at = until_ms - 1_500 + 300 * i64::try_from(seq).unwrap();
            now.store(at, Ordering::SeqCst);
            let t_s = at as f64 / 1000.0;
            let report = Report {
                sene: s.clone(),
                seq,
                t_ms: clock_ms(at),
                detections: paths.iter().map(|p| detection(&s, p(t_s))).collect(),
            };
            assert_eq!(t.push(report), Push::Buffered);
            t.tick();
        }
        now.store(until_ms, Ordering::SeqCst);
        t.tick();
        assert_eq!(
            t.objects(clock_ms(until_ms)).len(),
            paths.len(),
            "confirmed"
        );
        t
    }

    #[test]
    fn a_report_pairs_each_object_with_its_prediction_five_seconds_on() {
        let now = Arc::new(AtomicI64::new(0));
        let t0 = 1_797_595_200_000_i64;
        let east = |t: f64| [100.0 + 2.0 * (t - 1_797_595_200.0), 50.0, 30.0];
        let still = |_t: f64| [-300.0, 400.0, 20.0];
        let t = tracked(&now, t0, &[&east, &still]);
        let at = clock_ms(t0);
        let got = t.report(at);
        assert_eq!(got.len(), 2);
        let ids: Vec<u64> = got.iter().map(|o| o.estimate.object_id).collect();
        assert!(
            ids.windows(2).all(|w| w[0] < w[1]),
            "Object Id order: {ids:?}"
        );
        for o in &got {
            assert_eq!(o.predicted.object_id, o.estimate.object_id);
            assert_eq!(o.estimate.t_ms, at);
            assert_eq!(o.predicted.t_ms, at + PREDICTION_MS);
            // The constant-velocity model: position + 5 s of velocity.
            for k in 0..3 {
                let want = o.estimate.position_enu_m[k] + 5.0 * o.estimate.velocity_enu_mps[k];
                assert!(
                    (o.predicted.position_enu_m[k] - want).abs() < 1e-6,
                    "{k}: {} vs {want}",
                    o.predicted.position_enu_m[k]
                );
            }
            // ... with the covariance grown.
            assert!(o.predicted.cov[0][0] > o.estimate.cov[0][0]);
            assert_eq!(o.predicted.last_detection_ms, o.estimate.last_detection_ms);
        }
        assert!(
            t.report(at).iter().zip(&got).all(|(a, b)| a == b),
            "a read changes nothing"
        );
        assert!(Tracking::new(TrackerConfig::default(), Arc::new(|| 0))
            .report(0)
            .is_empty());
    }
}
