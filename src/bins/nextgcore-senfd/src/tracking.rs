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
//! - The demo's arms change how it tracks ([`TrackingMode`], C4b3): one
//!   tracker per SenE, no prediction, or confirmation on one detection.
//!
//! - With demo d442s (nextgsim#451) it also holds each object's rolling
//!   validation verdict ([`Tracking::record_epoch`], [`Tracking::verdict`]),
//!   which the SEN2 `HINT` carries.
//!
//! **Lock order.** The pipeline's mutex is a leaf but for the verdicts:
//! nothing is called while it is held except the reorder buffer and the
//! tracker. The order across senfd is `Sen2.state` → `Nsenf.subs` →
//! `Tracking.inner` → `Tracking.verdicts`; SEN2 pushes only after it released
//! its own lock.

use crate::lock_order;
use crate::mobility_hint::{self, Association, HintSenE, Queued};
use crate::nsenf::Clock;
use crate::rolling::RollingVerdicts;
use crate::tracker::reorder::{Push, ReorderBuffer};
use crate::tracker::{
    object_ids_from, ObjectEstimate, ObjectIds, Report, ReportOutcome, Tracker, TrackerConfig,
    TrackerStats,
};
use crate::validation::{MatchedEpoch, Verdict};
use std::collections::BTreeMap;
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

/// How senfd tracks: the story, or one of demo `d442a-senf-tracking`'s arms
/// (plan §5 "Toggle"; C4b3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrackingMode {
    /// One tracker over every SenE: the drone keeps one Object Id across the
    /// handover between SenEs.
    Honest,
    /// One tracker per SenE, sharing one Object Id counter: the drone gets an
    /// Object Id from each SenE that sees it (the arm's signature: two Object
    /// Ids, each truth-associated).
    PerSene,
    /// No prediction: `predictedLocation` is the current estimate, held still
    /// (the arm fails C5's prediction check).
    Hold,
    /// Confirm a track on one detection at once (the arm reports
    /// more ghosts than the honest bound).
    OneOfOne,
}

impl TrackingMode {
    /// The mode for a demo mode name. `static-selection` tracks as the story
    /// does (its change is selection's, C5); an unknown name is `None` (the
    /// demo registry refuses it at start-up first).
    pub fn from_demo_mode(mode: &str) -> Option<Self> {
        match mode {
            "honest" | "static-selection" => Some(Self::Honest),
            "per-sene" => Some(Self::PerSene),
            "hold" => Some(Self::Hold),
            "one-of-one" => Some(Self::OneOfOne),
            _ => None,
        }
    }

    /// `cfg` as this mode runs it.
    pub fn tracker_config(self, cfg: TrackerConfig) -> TrackerConfig {
        match self {
            Self::OneOfOne => TrackerConfig {
                confirm_hits: 1,
                confirm_after_ms: 0,
                ..cfg
            },
            _ => cfg,
        }
    }
}

/// The trackers behind the reorder buffer (the C4 replays run the same).
#[derive(Debug)]
pub(crate) enum Trackers {
    One(Tracker),
    /// One per seneId, made on its first report; all share `ids`.
    PerSene {
        cfg: TrackerConfig,
        ids: ObjectIds,
        by_sene: BTreeMap<String, Tracker>,
    },
}

impl Trackers {
    /// The trackers `mode` runs, `cfg` adjusted by the mode, with Object Ids
    /// from `ids`.
    pub(crate) fn new(cfg: TrackerConfig, mode: TrackingMode, ids: ObjectIds) -> Self {
        let cfg = mode.tracker_config(cfg);
        match mode {
            TrackingMode::PerSene => Self::PerSene {
                cfg,
                ids,
                by_sene: BTreeMap::new(),
            },
            _ => Self::One(Tracker::with_ids(cfg, ids)),
        }
    }

    pub(crate) fn process(&mut self, report: &Report) -> ReportOutcome {
        match self {
            Self::One(t) => t.process(report),
            Self::PerSene { cfg, ids, by_sene } => by_sene
                .entry(report.sene.id.clone())
                .or_insert_with(|| Tracker::with_ids(*cfg, ids.clone()))
                .process(report),
        }
    }

    /// [`Tracker::expire`] on each tracker.
    pub(crate) fn expire(&mut self, horizon_ms: u64) -> Vec<u64> {
        match self {
            Self::One(t) => t.expire(horizon_ms),
            Self::PerSene { by_sene, .. } => by_sene
                .values_mut()
                .flat_map(|t| t.expire(horizon_ms))
                .collect(),
        }
    }

    fn each(&self) -> Box<dyn Iterator<Item = &Tracker> + '_> {
        match self {
            Self::One(t) => Box::new(std::iter::once(t)),
            Self::PerSene { by_sene, .. } => Box::new(by_sene.values()),
        }
    }

    /// The last report's updates of the tracker that processed `sene_id`'s
    /// reports (see [`Tracker::last_updates`]).
    #[cfg(test)]
    pub(crate) fn last_updates(&self, sene_id: &str) -> &[(Option<u64>, usize)] {
        match self {
            Self::One(t) => t.last_updates(),
            Self::PerSene { by_sene, .. } => by_sene.get(sene_id).map_or(&[], |t| t.last_updates()),
        }
    }

    /// Object `object_id` at `t_ms`, from the tracker that holds it
    /// (nextgsim#451's crossing search).
    pub(crate) fn object(&self, object_id: u64, t_ms: u64) -> Option<ObjectEstimate> {
        self.each().find_map(|t| t.object(object_id, t_ms))
    }

    /// Whether any tracker holds `object_id` as a confirmed track now.
    pub(crate) fn has_object(&self, object_id: u64) -> bool {
        self.each().any(|t| t.has_object(object_id))
    }

    /// Every confirmed object at `t_ms`, in Object Id order.
    pub(crate) fn objects(&self, t_ms: u64) -> Vec<ObjectEstimate> {
        let mut out: Vec<ObjectEstimate> = self.each().flat_map(|t| t.objects(t_ms)).collect();
        out.sort_by_key(|o| o.object_id);
        out
    }

    pub(crate) fn stats(&self) -> TrackerStats {
        let mut sum = TrackerStats::default();
        for t in self.each() {
            sum += t.stats();
        }
        sum
    }

    fn track_count(&self) -> usize {
        self.each().map(Tracker::track_count).sum()
    }
}

pub(crate) struct Pipeline {
    reorder: ReorderBuffer,
    trackers: Trackers,
}

/// One report the tracker processed in a [`Tracking::tick`], and what it
/// changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessedReport {
    pub sene_id: String,
    pub seq: u64,
    /// The report's `tMs`: the time its detections, and the estimates of the
    /// tracks they updated, are at.
    pub t_ms: u64,
    pub outcome: ReportOutcome,
}

pub struct Tracking {
    /// Lock order: last (a leaf); see the module doc and [`lock_order`].
    inner: Mutex<Pipeline>,
    /// senfd's one clock: a report's arrival and the release time are read
    /// from it, so lateness is measured on one time base (the C3c contract).
    clock: Clock,
    /// Each object's rolling verdict, only with demo d442s active
    /// ([`Tracking::with_verdicts`]): otherwise nothing is held. Lock order:
    /// after `inner`.
    verdicts: Option<Mutex<RollingVerdicts>>,
    mode: TrackingMode,
}

/// The `hold` arm's prediction: the estimate where it is now, stamped
/// [`PREDICTION_MS`] later, standing still, with its covariance not grown.
fn held(estimate: &ObjectEstimate) -> ObjectEstimate {
    ObjectEstimate {
        t_ms: estimate.t_ms.saturating_add(PREDICTION_MS),
        velocity_enu_mps: [0.0; 3],
        ..*estimate
    }
}

/// What an S-P report carries from `trackers` in `mode` at `t_ms`: every
/// confirmed object, with the same track [`PREDICTION_MS`] later (held still
/// in [`TrackingMode::Hold`]), in Object Id order. [`Tracking::report`] calls
/// it under its lock, and the replay harness on its own trackers
/// (nextgcore#2536), so the two report the same thing.
pub(crate) fn reported(trackers: &Trackers, mode: TrackingMode, t_ms: u64) -> Vec<ReportedObject> {
    let now = trackers.objects(t_ms);
    if mode == TrackingMode::Hold {
        return now
            .into_iter()
            .map(|estimate| ReportedObject {
                estimate,
                predicted: held(&estimate),
            })
            .collect();
    }
    let ahead = trackers.objects(t_ms.saturating_add(PREDICTION_MS));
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

/// senfd's clock (ms since the epoch, `i64`) as the tracker's `u64`; a clock
/// before the epoch reads as 0.
pub fn clock_ms(now_ms: i64) -> u64 {
    u64::try_from(now_ms).unwrap_or(0)
}

impl Tracking {
    /// The pipeline, with `clock` the one SEN2 and Nsenf read.
    pub fn new(cfg: TrackerConfig, clock: Clock) -> Self {
        Self::with_mode(cfg, TrackingMode::Honest, clock)
    }

    /// The pipeline in `mode`; `cfg` is the story's tracker configuration,
    /// which the mode adjusts. Object Ids count from `clock`'s time now
    /// ([`object_ids_from`]).
    pub fn with_mode(cfg: TrackerConfig, mode: TrackingMode, clock: Clock) -> Self {
        let ids = object_ids_from(clock_ms(clock()));
        Self {
            inner: Mutex::new(Pipeline {
                reorder: ReorderBuffer::new(),
                trackers: Trackers::new(cfg, mode, ids),
            }),
            clock,
            mode,
            verdicts: None,
        }
    }

    pub fn mode(&self) -> TrackingMode {
        self.mode
    }

    /// Keep each object's rolling verdict (demo d442s, nextgsim#451).
    pub fn with_verdicts(mut self) -> Self {
        self.verdicts = Some(Mutex::new(RollingVerdicts::default()));
        self
    }

    fn verdicts(&self) -> Option<lock_order::Ordered<'_, RollingVerdicts>> {
        self.verdicts
            .as_ref()
            .map(|m| lock_order::lock(m, lock_order::Rank::Verdicts))
    }

    /// One matched epoch of `object_id` at `t_ms`. C5b2c's hook calls it
    /// when an epoch settles (truth caught up), for every reported object
    /// with truth, each (object, time) once. Without demo d442s it does
    /// nothing.
    ///
    /// An object the tracker does not hold as a confirmed track now (lost,
    /// or never known) records nothing: a late epoch of a dead object would
    /// otherwise re-create its window and, at the [`crate::rolling`] cap,
    /// could evict a live object's. The check and the
    /// record hold the tracker's lock and then the verdicts', in the order,
    /// so a loss in between cannot slip through: [`Tracking::tick`] forgets
    /// a lost object's verdict only after it released the tracker. So the
    /// caller holds no lock ranked at or after `Tracking`.
    ///
    /// `epoch` is [`crate::alignment::align`]'s, on the object as sent.
    #[cfg_attr(not(any(test, feature = "demo-d442a-senf-tracking")), allow(dead_code))] // only the validation hook (demo d442a) calls it
    pub fn record_epoch(&self, object_id: u64, t_ms: u64, epoch: &MatchedEpoch) {
        if self.verdicts.is_none() {
            return;
        }
        let p = self.inner();
        if !p.trackers.has_object(object_id) {
            return;
        }
        if let Some(mut v) = self.verdicts() {
            v.record(object_id, t_ms, *epoch);
        }
        drop(p);
    }

    /// [`Self::record_epoch`] without the live-object check, for tests that
    /// give a verdict to an Object Id no tracker holds.
    #[cfg(test)]
    pub fn record_epoch_untracked(&self, object_id: u64, t_ms: u64, epoch: &MatchedEpoch) {
        if let Some(mut v) = self.verdicts() {
            v.record(object_id, t_ms, *epoch);
        }
    }

    /// `object_id`'s rolling verdict at `now_ms` and the epochs it rests on:
    /// `UNKNOWN` over 0 without demo d442s.
    pub fn verdict(&self, object_id: u64, now_ms: u64) -> (Verdict, u32) {
        self.verdicts()
            .map_or((Verdict::Unknown, 0), |v| v.verdict(object_id, now_ms))
    }

    /// The HINTs (nextgsim#451) for the reports the last tick processed, over
    /// `senes` (with each session's generation), computed at `now_ms` from
    /// the tracker's predictions. Called with no other lock held; it holds the
    /// pipeline once, for every crossing search.
    pub fn hints(
        &self,
        senes: &[(HintSenE, u64)],
        reports: &[Association],
        now_ms: u64,
    ) -> Vec<Queued> {
        if reports.is_empty() || senes.len() < 2 {
            return Vec::new();
        }
        let p = self.inner();
        mobility_hint::compute(senes, reports, now_ms, |id, t| p.trackers.object(id, t))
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

    /// Release the reports that are due now and track them, then delete what
    /// has coasted too long, reports or not; returns each
    /// processed report with what it changed, in processing order. The
    /// caller reads it after the lock is released (nextgsim#451's HINT takes
    /// SEN2's state for it, which ranks before this lock).
    pub fn tick(&self) -> Vec<ProcessedReport> {
        let now_ms = self.now();
        let mut p = self.inner();
        let mut out = Vec::new();
        for report in p.reorder.release(now_ms) {
            let outcome = p.trackers.process(&report);
            for id in &outcome.confirmed {
                log::info!("track obj={id} confirmed (seneId {})", report.sene.id);
            }
            for id in &outcome.lost {
                log::info!("track obj={id} lost");
            }
            out.push(ProcessedReport {
                sene_id: report.sene.id,
                seq: report.seq,
                t_ms: report.t_ms,
                outcome,
            });
        }
        let expired = match p.reorder.horizon() {
            Some(horizon_ms) => p.trackers.expire(horizon_ms),
            None => Vec::new(),
        };
        for id in &expired {
            log::info!("track obj={id} lost");
        }
        drop(p);
        if let Some(mut v) = self.verdicts() {
            for id in out.iter().flat_map(|r| &r.outcome.lost).chain(&expired) {
                v.forget(*id);
            }
        }
        out
    }

    /// The confirmed objects at `t_ms`, for selection (C5b).
    #[cfg_attr(not(test), allow(dead_code))] // nextgsim#469 C5b's selection reads it
    pub fn objects(&self, t_ms: u64) -> Vec<ObjectEstimate> {
        self.inner().trackers.objects(t_ms)
    }

    /// What an S-P report carries (C4b2): every confirmed object at `t_ms`,
    /// with the same track predicted [`PREDICTION_MS`] ahead, in Object Id
    /// order. One lock for both, so the two lists hold the same tracks.
    ///
    /// Taken with no other senfd lock held, Nsenf's subscriptions included
    /// (C4b2), so the locks never nest: a debug build panics otherwise.
    pub fn report(&self, t_ms: u64) -> Vec<ReportedObject> {
        lock_order::assert_none_held("Tracking::report");
        let p = self.inner();
        reported(&p.trackers, self.mode, t_ms)
    }

    pub fn render_metrics(&self, out: &mut String) {
        use std::fmt::Write as _;
        let (r, t, held) = {
            let p = self.inner();
            (
                p.reorder.stats(),
                p.trackers.stats(),
                p.trackers.track_count(),
            )
        };
        let _ = writeln!(
            out,
            "# HELP senf_tracker_tracks Tracks held (tentative and confirmed).\n\
             # TYPE senf_tracker_tracks gauge\n\
             senf_tracker_tracks {held}"
        );
        let counters: [(&str, &str, u64); 11] = [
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
            (
                "senf_tracker_manoeuvres_total",
                "Times a confirmed track was taken to manoeuvre and its velocity made uncertain.",
                t.manoeuvres,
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
        tracked_by(now, until_ms, paths, false)
    }

    /// [`tracked`] keeping rolling verdicts (demo d442s).
    pub fn tracked_with_verdicts(
        now: &Arc<AtomicI64>,
        until_ms: i64,
        paths: &[&dyn Fn(f64) -> [f64; 3]],
    ) -> Arc<Tracking> {
        tracked_by(now, until_ms, paths, true)
    }

    fn tracked_by(
        now: &Arc<AtomicI64>,
        until_ms: i64,
        paths: &[&dyn Fn(f64) -> [f64; 3]],
        verdicts: bool,
    ) -> Arc<Tracking> {
        let clock: Clock = {
            let now = now.clone();
            Arc::new(move || now.load(Ordering::SeqCst))
        };
        let t = Tracking::new(TrackerConfig::default(), clock);
        let t = Arc::new(if verdicts { t.with_verdicts() } else { t });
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

    /// `mode`'s pipeline fed noise-free reports of `paths` from each SenE of
    /// `senes`, every 300 ms for `reports` rounds ending at `until_ms`; every
    /// tick's processed reports, in order.
    fn run(
        mode: TrackingMode,
        now: &Arc<AtomicI64>,
        until_ms: i64,
        senes: &[SenE],
        reports: u64,
        paths: &[&dyn Fn(f64) -> [f64; 3]],
    ) -> (Tracking, Vec<ProcessedReport>) {
        let clock: Clock = {
            let now = now.clone();
            Arc::new(move || now.load(Ordering::SeqCst))
        };
        // A start at 0: Object Ids count from 1.
        now.store(0, Ordering::SeqCst);
        let t = Tracking::with_mode(TrackerConfig::default(), mode, clock);
        let mut processed = Vec::new();
        for seq in 0..reports {
            let at = until_ms - 300 * i64::try_from(reports - seq).unwrap();
            now.store(at, Ordering::SeqCst);
            let t_s = at as f64 / 1000.0;
            for s in senes {
                let report = Report {
                    sene: s.clone(),
                    seq,
                    t_ms: clock_ms(at),
                    detections: paths.iter().map(|p| detection(s, p(t_s))).collect(),
                };
                assert_eq!(t.push(report), Push::Buffered);
            }
            processed.extend(t.tick());
        }
        now.store(until_ms, Ordering::SeqCst);
        processed.extend(t.tick());
        (t, processed)
    }

    const T0: i64 = 1_797_595_200_000;

    fn sene_at(id: &str, p: [f64; 3]) -> SenE {
        SenE {
            id: id.into(),
            position_enu_m: p,
            sensing_range_m: 5_000.0,
        }
    }

    #[test]
    fn every_demo_mode_has_a_tracking_mode() {
        use TrackingMode::*;
        let plan = [
            ("honest", Honest),
            ("per-sene", PerSene),
            ("static-selection", Honest),
            ("hold", Hold),
            ("one-of-one", OneOfOne),
        ];
        for (name, mode) in plan {
            assert_eq!(TrackingMode::from_demo_mode(name), Some(mode), "{name}");
        }
        assert_eq!(TrackingMode::from_demo_mode("bogus"), None);
        assert_eq!(TrackingMode::from_demo_mode("Honest"), None);
        let cfg = TrackerConfig::default();
        for mode in [Honest, PerSene, Hold] {
            assert_eq!(mode.tracker_config(cfg), cfg, "{mode:?}");
        }
        let loose = OneOfOne.tracker_config(cfg);
        assert_eq!((loose.confirm_hits, loose.confirm_after_ms), (1, 0));
        assert_eq!(
            TrackerConfig {
                confirm_hits: cfg.confirm_hits,
                confirm_after_ms: cfg.confirm_after_ms,
                ..loose
            },
            cfg
        );
    }

    /// The metrics count the manoeuvres the tracker saw: none for a hovering
    /// drone, at least one for a drone that takes off to 5 m/s.
    #[test]
    fn the_metrics_count_manoeuvres_2614() {
        let now = Arc::new(AtomicI64::new(0));
        // 50 m from the SenE, as in the demos: at 500 m noise hides the take-off.
        let hover = |_t: f64| [30.0, 40.0, 20.0];
        // Still until 6 s before the last report, then 4 m/s2 up to 5 m/s.
        let take_off = |t: f64| {
            let t = (t - T0 as f64 / 1000.0 + 6.0).max(0.0);
            let x = if t < 1.25 {
                2.0 * t * t
            } else {
                5.0 * (t - 0.625)
            };
            [30.0 + x, 40.0, 20.0]
        };
        let count = |path: &dyn Fn(f64) -> [f64; 3]| -> u64 {
            let (t, _) = run(TrackingMode::Honest, &now, T0, &[sene()], 40, &[path]);
            let mut m = String::new();
            t.render_metrics(&mut m);
            m.lines()
                .find_map(|l| l.strip_prefix("senf_tracker_manoeuvres_total "))
                .expect("the counter")
                .parse()
                .unwrap()
        };
        assert_eq!(count(&hover), 0);
        assert!(count(&take_off) >= 1);
    }

    /// The seam nextgsim#451's HINT reads: each processed report, in order,
    /// with the detections confirmed tracks took.
    #[test]
    fn a_tick_returns_each_processed_report_with_its_updates() {
        let now = Arc::new(AtomicI64::new(0));
        let still = |_t: f64| [300.0, 400.0, 20.0];
        let (_t, got) = run(TrackingMode::Honest, &now, T0, &[sene()], 5, &[&still]);
        let times: Vec<u64> = got.iter().map(|p| p.t_ms).collect();
        let t0 = clock_ms(T0);
        assert_eq!(
            times,
            [t0 - 1_500, t0 - 1_200, t0 - 900, t0 - 600, t0 - 300]
        );
        let seen: Vec<(String, u64, Vec<u64>, Vec<(usize, u64)>)> = got
            .into_iter()
            .map(|p| (p.sene_id, p.seq, p.outcome.confirmed, p.outcome.updated))
            .collect();
        let id = || "gnb-1".to_string();
        assert_eq!(
            seen,
            [
                (id(), 0, vec![], vec![]),
                (id(), 1, vec![], vec![]),
                (id(), 2, vec![], vec![]),
                // The first report at least 0.7 s after the first one.
                (id(), 3, vec![1], vec![(0, 1)]),
                (id(), 4, vec![], vec![(0, 1)]),
            ]
        );
    }

    /// Every SenE stops reporting (withdrawn, or IDLE): the object goes after
    /// `max_coast_ms` all the same, with no report to delete it at, and its
    /// verdict with it. Until then it is listed, moving on.
    #[test]
    fn an_object_nobody_reports_on_any_more_goes_after_max_coast() {
        use TrackingMode::*;
        let fly = |t: f64| [300.0 + (t - T0 as f64 / 1000.0), 400.0, 20.0];
        let coast = i64::try_from(TrackerConfig::default().max_coast_ms).unwrap();
        for mode in [Honest, PerSene, Hold, OneOfOne] {
            let now = Arc::new(AtomicI64::new(0));
            let (t, _) = run(mode, &now, T0, &[sene()], 5, &[&fly]);
            let t = t.with_verdicts();
            let epoch = MatchedEpoch {
                horizontal_err_m: 0.1,
                vertical_err_m: 0.1,
                inside_95: true,
            };
            t.record_epoch(1, clock_ms(T0), &epoch);
            // The last report was measured 300 ms before T0.
            let gone = T0 - 300 + coast + 200;
            for at in (T0..=gone + 1_000).step_by(100) {
                now.store(at, Ordering::SeqCst);
                assert!(t.tick().is_empty(), "no report to process");
                let listed = t.report(clock_ms(at)).len();
                assert_eq!(
                    listed,
                    usize::from(at <= gone),
                    "{mode:?} at T0 + {}",
                    at - T0
                );
                let known = t.verdict(1, clock_ms(at)).1 > 0;
                assert_eq!(
                    known,
                    at <= gone,
                    "{mode:?}: the verdict at T0 + {}",
                    at - T0
                );
            }
            let mut m = String::new();
            t.render_metrics(&mut m);
            for line in [
                "senf_tracker_tracks 0",
                "senf_tracker_tracks_deleted_total 1",
            ] {
                assert!(m.lines().any(|l| l == line), "{mode:?}: {line} in {m}");
            }
        }
    }

    /// `per-sene`: each SenE that sees the object gives it its own Object Id;
    /// the story's one tracker gives one.
    #[test]
    fn per_sene_gives_each_sene_its_own_object_id() {
        let now = Arc::new(AtomicI64::new(0));
        let still = |_t: f64| [60.0, 0.0, 30.0];
        let senes = [
            sene_at("gnb-west", [0.0, 22.0, 10.0]),
            sene_at("gnb-east", [120.0, -22.0, 10.0]),
        ];
        let ids = |mode| {
            let (t, got) = run(mode, &now, T0, &senes, 4, &[&still]);
            assert_eq!(got.len(), 8, "{mode:?}");
            assert_eq!(t.inner().trackers.stats().reports, 8, "{mode:?}");
            let objects: Vec<u64> = t
                .objects(clock_ms(T0))
                .iter()
                .map(|o| o.object_id)
                .collect();
            let reported: Vec<u64> = t
                .report(clock_ms(T0))
                .iter()
                .map(|o| o.estimate.object_id)
                .collect();
            assert_eq!(objects, reported, "{mode:?}");
            objects
        };
        assert_eq!(ids(TrackingMode::Honest), [1]);
        assert_eq!(ids(TrackingMode::PerSene), [1, 2]);
    }

    /// nextgcore#2548: a restarted senfd gives no Object Id its earlier life
    /// gave, in either tracker layout, and every Id keeps the wire form of
    /// `docs/sen2-v0.md` §5.4 and is exact as a double.
    #[test]
    fn a_restarted_senfd_reuses_no_object_id_2548() {
        let still = |_t: f64| [60.0, 0.0, 30.0];
        let senes = [
            sene_at("gnb-west", [0.0, 22.0, 10.0]),
            sene_at("gnb-east", [120.0, -22.0, 10.0]),
        ];
        // One life: senfd starts at `start`, and four rounds of reports
        // follow. Its confirmed Object Ids, in order.
        let life = |mode, start: i64| -> Vec<u64> {
            let now = Arc::new(AtomicI64::new(start));
            let clock: Clock = {
                let now = now.clone();
                Arc::new(move || now.load(Ordering::SeqCst))
            };
            let t = Tracking::with_mode(TrackerConfig::default(), mode, clock);
            for seq in 0..4u64 {
                now.fetch_add(300, Ordering::SeqCst);
                let t_ms = clock_ms(now.load(Ordering::SeqCst));
                for s in &senes {
                    let report = Report {
                        sene: s.clone(),
                        seq,
                        t_ms,
                        detections: vec![detection(s, still(0.0))],
                    };
                    assert_eq!(t.push(report), Push::Buffered);
                }
                t.tick();
            }
            now.fetch_add(300, Ordering::SeqCst);
            t.tick();
            let at = clock_ms(now.load(Ordering::SeqCst));
            t.objects(at).iter().map(|o| o.object_id).collect()
        };
        for (mode, objects) in [(TrackingMode::Honest, 1), (TrackingMode::PerSene, 2)] {
            // A restart 1 ms after the start, one 5 s later, and one with
            // the clock set back 1 ms.
            let lives: Vec<Vec<u64>> = [T0, T0 + 1, T0 + 5_000, T0 - 1]
                .map(|start| life(mode, start))
                .into();
            assert!(lives.iter().all(|l| l.len() == objects), "{lives:?}");
            let all: Vec<u64> = lives.concat();
            let distinct: std::collections::BTreeSet<u64> = all.iter().copied().collect();
            assert_eq!(distinct.len(), all.len(), "{mode:?}: {lives:?}");
            assert!(lives[0] < lives[1] && lives[1] < lives[2], "{lives:?}");
            assert!(all.iter().all(|&id| (1..1 << 53).contains(&id)), "{all:?}");
        }
    }

    /// `one-of-one` confirms on the first detection.
    #[test]
    fn one_of_one_confirms_on_the_first_detection() {
        let now = Arc::new(AtomicI64::new(0));
        let still = |_t: f64| [300.0, 400.0, 20.0];
        let (_t, got) = run(TrackingMode::OneOfOne, &now, T0, &[sene()], 1, &[&still]);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].outcome.confirmed, [1]);
    }

    /// `hold` reports no motion ahead: the prediction is the estimate, still,
    /// stamped five seconds on; the story's moves with the object.
    #[test]
    fn hold_predicts_the_object_standing_still() {
        let now = Arc::new(AtomicI64::new(0));
        let east = |t: f64| [100.0 + 2.0 * (t - 1_797_595_200.0), 50.0, 30.0];
        let at = clock_ms(T0);
        let (held, _) = run(TrackingMode::Hold, &now, T0, &[sene()], 4, &[&east]);
        let (story, _) = run(TrackingMode::Honest, &now, T0, &[sene()], 4, &[&east]);
        let h = held.report(at);
        let o = story.report(at);
        assert_eq!((h.len(), o.len()), (1, 1));
        let (h, o) = (h[0], o[0]);
        assert_eq!(h.estimate, o.estimate, "the estimate itself is the story's");
        assert_eq!(h.predicted.position_enu_m, h.estimate.position_enu_m);
        assert_eq!(h.predicted.velocity_enu_mps, [0.0; 3]);
        assert_eq!(h.predicted.cov, h.estimate.cov);
        assert_eq!(h.predicted.t_ms, at + PREDICTION_MS);
        assert_eq!(o.predicted.t_ms, at + PREDICTION_MS);
        // The story's prediction is about 10 m east.
        assert!((o.predicted.position_enu_m[0] - h.estimate.position_enu_m[0] - 10.0).abs() < 1.0);
        assert_eq!(held.mode(), TrackingMode::Hold);
    }

    /// `hold` is the arm whose prediction check must FAIL (nextgsim#469): a
    /// drone at 1 m/s is 5 m on from a held prediction after 5 s, over the
    /// 3 m bound, so the prediction count of 40 runs fails the story's
    /// policy; the story's prediction lands within it and passes.
    #[test]
    fn hold_fails_the_prediction_bound_at_one_metre_a_second_469() {
        use crate::validation::{PredictionCounts, Verdict, PRED_M, STORY};
        let drone = |t: f64| [100.0 + (t - 1_797_595_200.0), 50.0, 30.0];
        let count = |mode| {
            let now = Arc::new(AtomicI64::new(0));
            let mut c = PredictionCounts::default();
            let mut worst = 0.0_f64;
            for k in 0..40 {
                let until = T0 + 1_000 * k;
                let (t, _) = run(mode, &now, until, &[sene()], 4, &[&drone]);
                let got = t.report(clock_ms(until));
                assert_eq!(got.len(), 1, "{mode:?} run {k}");
                let p = got[0].predicted;
                let truth = drone(p.t_ms as f64 / 1000.0);
                let err = (0..3)
                    .map(|i| (p.position_enu_m[i] - truth[i]).powi(2))
                    .sum::<f64>()
                    .sqrt();
                worst = worst.max(err);
                c.record(err);
            }
            (c, worst)
        };
        let (held, held_worst) = count(TrackingMode::Hold);
        let (story, story_worst) = count(TrackingMode::Honest);
        assert_eq!((held.n, held.within), (40, 0), "worst {held_worst:.2} m");
        assert_eq!(held.verdict(&STORY), Verdict::Fail);
        assert_eq!(
            (story.n, story.within),
            (40, 40),
            "worst {story_worst:.2} m"
        );
        assert!(
            story_worst < PRED_M / 3.0,
            "the story's worst {story_worst:.2} m"
        );
        assert_eq!(story.verdict(&STORY), Verdict::Pass);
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
