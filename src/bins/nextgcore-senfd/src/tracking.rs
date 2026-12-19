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
//! - Nsenf reads the confirmed objects through [`Tracking::objects`] (C4b).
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

    /// The confirmed objects at `t_ms` (Nsenf's `objects`, C4b).
    #[cfg_attr(not(test), allow(dead_code))] // nextgsim#469 C4b reads it from Nsenf
    pub fn objects(&self, t_ms: u64) -> Vec<ObjectEstimate> {
        self.inner().tracker.objects(t_ms)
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
