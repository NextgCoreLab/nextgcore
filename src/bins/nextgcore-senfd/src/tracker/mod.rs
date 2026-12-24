//! The SenF's multi-SenE object tracker (TS 23.137 §5.4.3; nextgsim#469 plan
//! §5 item 5, §6 row C4, C4a1 of its split).
//!
//! TS 23.137 has the SenF aggregate the sensing data of several SenEs into
//! per-object results with one Object Id (§5.4.3, `23137-k00.txt` l.315). This
//! module is that aggregation, as platform code (#2438): it is not behind the
//! demo feature. It has no HTTP and no clock of its own. Its input is the
//! detections of sen2/v0 reports (`docs/sen2-v0.md`), already validated and
//! converted to the plain types below by the SEN2 routes (C3c); its output is
//! the confirmed objects, with their Object Ids, positions, velocities and 95 %
//! ellipsoids, which Nsenf's notifications carry (C4b).
//!
//! **Design** (the plan's, unchanged; plan §11 q11 keeps it):
//! - a constant-velocity extended Kalman filter per track in the shared ENU
//!   frame, updated with each SenE's polar measurement (range, azimuth,
//!   elevation) through the linearised model ([`ekf`]);
//! - **one track set for every SenE**: a report is one scan, and a track keeps
//!   its Object Id when the object moves from one SenE's coverage to another's;
//! - global nearest neighbour association with a χ² gate of 25 on the 3-dof
//!   innovation ([`assign`]), confirmed tracks first, then tentative ones. A
//!   detection's Doppler, if it has one, helps choose among the pairs inside
//!   the gate, so objects that meet keep their Object Ids (nextgcore#2488);
//!   it neither gates nor updates a track (see
//!   [`TrackerConfig::doppler_d2_max`]);
//! - a confirmed track whose recent residuals all point one way is taken to
//!   manoeuvre, and its velocity becomes uncertain again ([`ResidualSum`],
//!   nextgcore#2614);
//! - confirmation and deletion in time, not in reports, so the tracker decides
//!   alike at any SEN2 period (nextgcore#2504): a track is confirmed once it is
//!   0.7 s old with 3 hits and a hit in 3 of 4 opportunities, and deleted
//!   after 3 s of misses. An opportunity is a report from a SenE whose sensing
//!   range covers the track;
//! - the 200 ms reorder buffer ([`reorder`]) in front of it, so arrival order
//!   never changes the result;
//! - the joint 3-D 95 % ellipsoid ([`ellipsoid`]).
//!
//! SEN2 feeds it through [`crate::tracking`] (C3c2); Nsenf's notifications
//! read its objects (C4b).

pub mod assign;
pub mod ekf;
pub mod ellipsoid;
pub mod linalg;
pub mod reorder;
#[cfg(test)]
pub mod replay;
#[cfg(any(test, feature = "demo-d442a-senf-tracking"))]
pub mod truth;

#[cfg(test)]
mod tests;

use ekf::Estimate;
use ellipsoid::Ellipsoid95;
use linalg::{M3, M6, V3};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// A Sensing Entity as its setup described it (`docs/sen2-v0.md` §3.1).
#[derive(Debug, Clone, PartialEq)]
pub struct SenE {
    /// `seneId`.
    pub id: String,
    /// `positionEnuM` as `[e, n, u]`, metres.
    pub position_enu_m: V3,
    /// `sensingRangeM`.
    pub sensing_range_m: f64,
}

/// A detection's 1-σ values (`docs/sen2-v0.md` §4.2 `sigma`, the same shape as
/// the setup's nominal `sigma`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Sigma {
    pub range_m: f64,
    pub az_deg: f64,
    pub el_deg: f64,
    pub doppler_mps: Option<f64>,
}

/// One detection (`docs/sen2-v0.md` §4.2). `detectionId` is not carried: it
/// is an index within its report and means nothing to the tracker.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Detection {
    pub range_m: f64,
    /// The bearing from north towards east, degrees.
    pub az_deg: f64,
    /// The elevation above the e-n plane, degrees.
    pub el_deg: f64,
    /// dr/dt in m/s, positive receding. The tracker uses it to choose between
    /// detections and tracks, not to update a track.
    pub doppler_mps: Option<f64>,
    pub sigma: Sigma,
}

/// One accepted report of an **active** SenE (`docs/sen2-v0.md` §4.1). An
/// empty `detections` means "sensed nothing" and counts as a miss for every
/// track in the SenE's coverage, so the caller must never pass an IDLE poll.
/// The SenE is the session's description when the report was accepted.
#[derive(Debug, Clone, PartialEq)]
pub struct Report {
    pub sene: SenE,
    pub seq: u64,
    /// `tMs`: the measurement time, Unix-epoch ms.
    pub t_ms: u64,
    pub detections: Vec<Detection>,
}

/// The tracker's parameters. The defaults are the plan's (§5 item 5); C4a2's
/// calibration records the values it ran with.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TrackerConfig {
    /// The association gate on the squared Mahalanobis distance (3 dof).
    /// 64 (8σ) keeps one Object Id when a SenE understates its σ (the
    /// `overconfident` control): at 25 a halved σ pushed its detections out
    /// of the gate and started a second track in 5.7 % of the C4a2 replays.
    /// The assignment minimises the summed d², so the wider gate does not
    /// change which detection a track takes when it has one of its own.
    pub gate_d2: f64,
    /// The most a detection's Doppler adds to the cost of pairing it with a
    /// track: its squared distance from the track's range rate, 9 being 3σ.
    ///
    /// The gNB derives Doppler from the object's last Echoes, so after a
    /// manoeuvre it can be about 2 s old. The bound keeps an old Doppler
    /// from overruling the positions, and keeps a detection without Doppler
    /// comparable with one that has it. For the same reason Doppler neither
    /// gates nor updates: with it in the update, the coverage of demo D442S's
    /// 2.5 m/s flight fell from 0.787 to 0.654 (nextgcore#2488).
    pub doppler_d2_max: f64,
    /// Confirm a track once its first detection is `confirm_after_ms` old, it
    /// has at least `confirm_hits` hits, and at least `confirm_ratio` of its
    /// opportunities were hits. `one-of-one` is 1 hit at once.
    ///
    /// With one report a second from one SenE these defaults are "3 hits in
    /// the first 4 opportunities". `confirm_after_ms` has no effect at that
    /// period: the third hit is 2 s after the first, or 1 s when two SenEs
    /// report. It is there for shorter periods: at 100 ms, 3 hits take only
    /// 0.2 s, and short ghosts would get an Object Id.
    pub confirm_hits: u32,
    pub confirm_ratio: f64,
    pub confirm_after_ms: u64,
    /// A track not confirmed by this age is dropped, ms.
    pub confirm_by_ms: u64,
    /// A track not confirmed yet is dropped at a miss this long after its last
    /// hit, ms. It must exceed one report period, or a single miss drops the
    /// track and "3 of 4" cannot hold.
    pub tentative_miss_ms: u64,
    /// The white-noise acceleration spectral density on each axis, m²/s³.
    /// 0.04 is C4a2's calibration. Honest replays of the story cover the truth
    /// with the 95 % ellipsoid at 0.970, and demo D442S's turning flights at
    /// 0.84 (2.5 m/s) and 0.93 (1.5 m/s) while they move (#2582). Crossing objects swap as at 0.05 (C4a1's table).
    pub q_accel: f64,
    /// A confirmed track is taken to manoeuvre when the sum of its recent
    /// position residuals is further than this from zero (squared Mahalanobis
    /// distance, 3 dof), nextgcore#2614. `q_accel` alone lets a drone that
    /// accelerates after a hover fly out of the gate, and its Object Id is
    /// lost. Infinity turns this off. The three values are a sweep's: a lower
    /// limit or a larger velocity change keeps more of the fastest drones, but
    /// raises the largest error of demo D442S's slow ones.
    pub manoeuvre_d2: f64,
    /// The time constant with which that sum forgets, s.
    pub manoeuvre_memory_s: f64,
    /// The 1-σ velocity change, on each axis, that a manoeuvre adds to the
    /// track's uncertainty, m/s.
    pub manoeuvre_sigma_v: f64,
    /// The 1-σ velocity of a new track on each axis, m/s.
    pub sigma_v_init: f64,
    /// A confirmed track is deleted when a miss comes this long after the
    /// first of its consecutive misses, ms: the fourth miss at one report a
    /// second.
    pub max_miss_ms: u64,
    /// Any track is deleted when it had no detection for this long, ms.
    pub max_coast_ms: u64,
    /// A report is an opportunity for a track only when the track's
    /// predicted position is at least this far inside the SenE's range, m.
    /// A SenE drops a detection whose noisy range lands past its range
    /// (sen2/v0 §4.2), so at the edge a miss says little. With no margin, a
    /// SenE's last reports near its range, plus three missed detections from
    /// the other SenE, deleted the drone's track in about 1 of 1000 C4a2
    /// replays.
    pub coverage_margin_m: f64,
    /// The most tracks held (plan §7 item 10).
    pub max_tracks: usize,
}

impl Default for TrackerConfig {
    fn default() -> Self {
        Self {
            gate_d2: 64.0,
            doppler_d2_max: 9.0,
            confirm_hits: 3,
            confirm_ratio: 0.75,
            confirm_after_ms: 700,
            confirm_by_ms: 3_000,
            tentative_miss_ms: 2_000,
            q_accel: 0.04,
            manoeuvre_d2: 30.0,
            manoeuvre_memory_s: 0.3,
            manoeuvre_sigma_v: 2.0,
            sigma_v_init: 5.0,
            max_miss_ms: 3_000,
            max_coast_ms: 5_000,
            coverage_margin_m: 2.0,
            max_tracks: 256,
        }
    }
}

/// The tracker's counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TrackerStats {
    pub reports: u64,
    /// Reports older than the last one processed (the reorder buffer prevents
    /// them; this is the defensive count).
    pub out_of_order: u64,
    /// Reports whose SenE has a non-finite position or a non-positive or
    /// non-finite sensing range (C3c refuses such a setup; this is the
    /// defensive count).
    pub invalid_reports: u64,
    pub detections: u64,
    /// Detections with a non-finite value or a non-positive range or σ.
    pub invalid_detections: u64,
    /// Detections that would have started a track beyond `max_tracks`.
    pub tracks_refused: u64,
    pub tracks_started: u64,
    pub tracks_confirmed: u64,
    pub tracks_deleted: u64,
    /// Times a confirmed track was taken to manoeuvre
    /// ([`TrackerConfig::manoeuvre_d2`]).
    pub manoeuvres: u64,
}

impl std::ops::AddAssign for TrackerStats {
    /// Sums two trackers' counters (the `per-sene` mode runs one per SenE).
    fn add_assign(&mut self, o: Self) {
        let Self {
            reports,
            out_of_order,
            invalid_reports,
            detections,
            invalid_detections,
            tracks_refused,
            tracks_started,
            tracks_confirmed,
            tracks_deleted,
            manoeuvres,
        } = o;
        self.reports += reports;
        self.out_of_order += out_of_order;
        self.invalid_reports += invalid_reports;
        self.detections += detections;
        self.invalid_detections += invalid_detections;
        self.tracks_refused += tracks_refused;
        self.tracks_started += tracks_started;
        self.tracks_confirmed += tracks_confirmed;
        self.tracks_deleted += tracks_deleted;
        self.manoeuvres += manoeuvres;
    }
}

/// Where Object Ids come from: a counter, never reused. Trackers that share
/// one (the `per-sene` mode) never give two tracks the same Id.
pub type ObjectIds = Arc<AtomicU64>;

/// Object Ids per millisecond of start time (see [`object_ids_from`]).
const IDS_PER_MS: u64 = 1_000;

/// The Object Id source of a senfd that started at `start_ms` (Unix-epoch
/// ms). It counts from the start time in microseconds, plus 1.
///
/// senfd keeps no state over a restart, but its consumers (an Nsenf AF, a gNB
/// with SEN2 HINTs) do, so an Id must not name another object after one
/// (nextgcore#2548). A later start counts from above every Id the earlier one
/// gave, unless that one confirmed over 1 000 tracks per millisecond of its
/// life. If the clock was set back between the two starts, two Ids are equal
/// only when the later start reads the earlier one's time again, to within a
/// millisecond per 1 000 tracks confirmed.
///
/// The Ids stay the decimal u64 ≥ 1 of `docs/sen2-v0.md` §5.4, and below 2^53
/// (until the year 2255), so a consumer that reads one as a double loses
/// nothing.
pub fn object_ids_from(start_ms: u64) -> ObjectIds {
    let first = start_ms.saturating_mul(IDS_PER_MS).saturating_add(1);
    Arc::new(AtomicU64::new(first))
}

/// What one report changed, for the caller's log lines.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReportOutcome {
    /// Object Ids confirmed by this report.
    pub confirmed: Vec<u64>,
    /// Object Ids whose tracks were deleted by this report.
    pub lost: Vec<u64>,
    /// The detections that confirmed tracks took in this report: (the
    /// detection's index in the report's `detections`, as sent, invalid ones
    /// included; the Object Id), in detection order. A track confirmed by
    /// this report is listed with the detection that confirmed it; a
    /// tentative one is not (nextgsim#451's HINT names these detections).
    pub updated: Vec<(usize, u64)>,
}

/// A confirmed object's estimate at a given time.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ObjectEstimate {
    pub object_id: u64,
    /// The time of the estimate, Unix-epoch ms.
    pub t_ms: u64,
    /// The measurement time of the last detection the track used.
    pub last_detection_ms: u64,
    pub position_enu_m: V3,
    pub velocity_enu_mps: V3,
    /// The full state covariance (`[e, n, u, ve, vn, vu]`).
    pub cov: M6,
    pub ellipsoid: Ellipsoid95,
}

/// A usable detection in the filter's units.
#[derive(Debug, Clone, Copy)]
struct Measurement {
    /// Range m, azimuth rad, elevation rad, and their noise.
    z: V3,
    r: M3,
    /// The range rate and its 1-σ, m/s.
    doppler: Option<(f64, f64)>,
}

/// The recent position residuals of a track, summed with exponentially falling
/// weights, and that sum's covariance. The residuals of an object that flies as
/// the filter expects are independent and of zero mean, so the sum stays near
/// zero; one that accelerates leaves the same way every time and the sum grows
/// long before a single residual leaves the gate.
#[derive(Debug, Clone, Copy, Default)]
struct ResidualSum {
    sum: V3,
    cov: M3,
    t_ms: u64,
}

impl ResidualSum {
    /// Adds the residual of `m`, taken at `t_ms`, against the predicted `est`.
    fn add(&mut self, est: &Estimate, m: &Measurement, sene: &V3, t_ms: u64, memory_s: f64) {
        let at = ekf::initiate(&m.z, &m.r, sene, 0.0);
        let w = (-((t_ms - self.t_ms) as f64) / 1000.0 / memory_s).exp();
        for a in 0..3 {
            self.sum[a] = self.sum[a] * w + at.x[a] - est.x[a];
            for b in 0..3 {
                self.cov[a][b] = self.cov[a][b] * w * w + at.p[a][b] + est.p[a][b];
            }
        }
        self.t_ms = t_ms;
    }

    /// The sum's squared Mahalanobis distance from zero.
    fn d2(&self) -> Option<f64> {
        linalg::inv3(&self.cov).map(|inv| linalg::quad3(&inv, &self.sum))
    }
}

#[derive(Debug, Clone)]
struct Track {
    est: Estimate,
    /// The time `est` is at.
    t_ms: u64,
    /// The time of its first detection.
    born_ms: u64,
    last_hit_ms: u64,
    /// Its opportunities so far, and how many were hits. Confirmation reads
    /// them; every track is confirmed or dropped by `confirm_by_ms`.
    opportunities: u32,
    hits: u32,
    /// The first miss since the last hit, and the last miss.
    misses_ms: Option<(u64, u64)>,
    object_id: Option<u64>,
    /// The report index of the detection this track took in the current
    /// report, if any (for [`ReportOutcome::updated`]).
    took: Option<usize>,
    residuals: ResidualSum,
}

impl Track {
    /// Records an opportunity at `t` (ms).
    fn record(&mut self, hit: bool, t: u64) {
        self.opportunities = self.opportunities.saturating_add(1);
        if hit {
            self.hits = self.hits.saturating_add(1);
            self.misses_ms = None;
        } else {
            let first = self.misses_ms.map_or(t, |(first, _)| first);
            self.misses_ms = Some((first, t));
        }
    }

    /// Whether a tentative track is confirmed at `t` (ms).
    fn confirms(&self, cfg: &TrackerConfig, t: u64) -> bool {
        self.hits >= cfg.confirm_hits.max(1)
            && t.saturating_sub(self.born_ms) >= cfg.confirm_after_ms
            && f64::from(self.hits) >= cfg.confirm_ratio * f64::from(self.opportunities)
    }

    /// Whether a tentative track that is not confirmed at `t` (ms) goes: it
    /// is too old, or it had no hit for `tentative_miss_ms`.
    fn expires(&self, cfg: &TrackerConfig, t: u64) -> bool {
        t.saturating_sub(self.born_ms) >= cfg.confirm_by_ms
            || (self.misses_ms.is_some()
                && t.saturating_sub(self.last_hit_ms) >= cfg.tentative_miss_ms)
    }

    /// Whether a confirmed track's misses last `max_miss_ms`.
    fn missed_out(&self, cfg: &TrackerConfig) -> bool {
        self.misses_ms
            .is_some_and(|(first, last)| last - first >= cfg.max_miss_ms)
    }
}

/// The multi-SenE tracker.
#[derive(Debug)]
pub struct Tracker {
    cfg: TrackerConfig,
    tracks: Vec<Track>,
    ids: ObjectIds,
    last_t_ms: Option<u64>,
    stats: TrackerStats,
    /// The last report's updates: the track's Object Id (`None` while
    /// tentative) and the index of the detection in the report. For the
    /// C4a2 replays, which know what made each detection.
    #[cfg(test)]
    last_updates: Vec<(Option<u64>, usize)>,
}

fn valid(d: &Detection) -> bool {
    let finite = [
        d.range_m,
        d.az_deg,
        d.el_deg,
        d.sigma.range_m,
        d.sigma.az_deg,
        d.sigma.el_deg,
    ]
    .iter()
    .all(|x| x.is_finite());
    finite
        && d.range_m > 0.0
        && d.sigma.range_m > 0.0
        && d.sigma.az_deg > 0.0
        && d.sigma.el_deg > 0.0
}

/// A valid detection's Doppler and its 1-σ (m/s), if it has a usable pair.
fn doppler(d: &Detection) -> Option<(f64, f64)> {
    let (rate, sigma) = (d.doppler_mps?, d.sigma.doppler_mps?);
    (rate.is_finite() && sigma.is_finite() && sigma > 0.0).then_some((rate, sigma))
}

fn pos(est: &Estimate) -> V3 {
    [est.x[0], est.x[1], est.x[2]]
}

fn dist(a: &V3, b: &V3) -> f64 {
    ((a[0] - b[0]).powi(2) + (a[1] - b[1]).powi(2) + (a[2] - b[2]).powi(2)).sqrt()
}

impl Tracker {
    /// A tracker whose Object Ids count from 1 (tests; senfd's own count from
    /// its start time).
    #[cfg(test)]
    pub fn new(cfg: TrackerConfig) -> Self {
        Self::with_ids(cfg, object_ids_from(0))
    }

    /// A tracker that takes its Object Ids from `ids`, which other trackers
    /// may share.
    pub fn with_ids(cfg: TrackerConfig, ids: ObjectIds) -> Self {
        Self {
            cfg,
            tracks: Vec::new(),
            ids,
            last_t_ms: None,
            stats: TrackerStats::default(),
            #[cfg(test)]
            last_updates: Vec::new(),
        }
    }

    /// The last report's track updates: (Object Id or `None` while tentative,
    /// the detection's index in the report).
    #[cfg(test)]
    pub fn last_updates(&self) -> &[(Option<u64>, usize)] {
        &self.last_updates
    }

    pub fn config(&self) -> &TrackerConfig {
        &self.cfg
    }

    pub fn stats(&self) -> TrackerStats {
        self.stats
    }

    /// How many tracks are held, tentative and confirmed.
    pub fn track_count(&self) -> usize {
        self.tracks.len()
    }

    /// Processes one report. Reports must come in non-decreasing `t_ms`, as the
    /// reorder buffer releases them; an older one is counted and ignored.
    pub fn process(&mut self, report: &Report) -> ReportOutcome {
        let mut outcome = ReportOutcome::default();
        #[cfg(test)]
        self.last_updates.clear();
        for tr in &mut self.tracks {
            tr.took = None;
        }
        if self.last_t_ms.is_some_and(|t| report.t_ms < t) {
            self.stats.out_of_order += 1;
            return outcome;
        }
        let s = &report.sene;
        if !(s.position_enu_m.iter().all(|x| x.is_finite())
            && s.sensing_range_m.is_finite()
            && s.sensing_range_m > 0.0)
        {
            self.stats.invalid_reports += 1;
            return outcome;
        }
        self.last_t_ms = Some(report.t_ms);
        self.stats.reports += 1;
        let t = report.t_ms;
        let sene = report.sene.position_enu_m;

        // 1. Tracks that coasted too long go.
        self.drop_coasted(&mut outcome, t);

        // 2. Every track to the report's time.
        for tr in &mut self.tracks {
            let dt = (t - tr.t_ms) as f64 / 1000.0;
            tr.est = ekf::predict(&tr.est, dt, self.cfg.q_accel);
            tr.t_ms = t;
        }

        // 3. The report's usable measurements.
        let mut meas: Vec<Measurement> = Vec::with_capacity(report.detections.len());
        // The report index of each measurement, for `updated`.
        let meas_src: Vec<usize> = (0..report.detections.len())
            .filter(|&k| valid(&report.detections[k]))
            .collect();
        for d in &report.detections {
            self.stats.detections += 1;
            if valid(d) {
                let (z, r) = ekf::measurement(d);
                meas.push(Measurement {
                    z,
                    r,
                    doppler: doppler(d),
                });
            } else {
                self.stats.invalid_detections += 1;
            }
        }

        // 4. Association: confirmed tracks first, then tentative ones, each
        //    stage a global nearest neighbour over what is left.
        let mut used = vec![false; meas.len()];
        let mut hit = vec![false; self.tracks.len()];
        for confirmed_stage in [true, false] {
            let rows: Vec<usize> = (0..self.tracks.len())
                .filter(|&i| self.tracks[i].object_id.is_some() == confirmed_stage)
                .collect();
            let cols: Vec<usize> = (0..meas.len()).filter(|&j| !used[j]).collect();
            let mut inns = Vec::with_capacity(rows.len());
            let mut cost = Vec::with_capacity(rows.len());
            for &i in &rows {
                let mut row_inn = Vec::with_capacity(cols.len());
                let mut row_cost = Vec::with_capacity(cols.len());
                for &j in &cols {
                    let inn = ekf::innovation(&self.tracks[i].est, &meas[j].z, &meas[j].r, &sene);
                    let c = inn.as_ref().filter(|n| n.d2 <= self.cfg.gate_d2);
                    row_cost.push(c.map(|n| n.d2 + self.doppler_cost(i, n, &meas[j], &sene)));
                    row_inn.push(inn);
                }
                cost.push(row_cost);
                inns.push(row_inn);
            }
            for (ri, ci) in assign::assign(&cost, cols.len()) {
                let (i, j) = (rows[ri], cols[ci]);
                if let Some(inn) = &inns[ri][ci] {
                    let tr = &mut self.tracks[i];
                    if tr.object_id.is_some() {
                        let sum = &mut tr.residuals;
                        sum.add(&tr.est, &meas[j], &sene, t, self.cfg.manoeuvre_memory_s);
                        if sum.d2().is_some_and(|d2| d2 > self.cfg.manoeuvre_d2) {
                            *sum = ResidualSum::default();
                            // The innovation holds: it depends on the position
                            // part of the covariance only.
                            for k in 3..6 {
                                tr.est.p[k][k] += self.cfg.manoeuvre_sigma_v.powi(2);
                            }
                            self.stats.manoeuvres += 1;
                        }
                    }
                    tr.est = ekf::update(&tr.est, inn, &meas[j].z, &meas[j].r, &sene);
                    tr.last_hit_ms = t;
                    tr.took = Some(meas_src[j]);
                    #[cfg(test)]
                    self.last_updates.push((tr.object_id, meas_src[j]));
                    hit[i] = true;
                    used[j] = true;
                }
            }
        }

        // 5. Opportunities: a track inside this SenE's coverage was either hit
        //    or missed; one outside it, or straight above the SenE, was not
        //    looked for.
        for (i, tr) in self.tracks.iter_mut().enumerate() {
            let p = pos(&tr.est);
            let covered = dist(&p, &sene)
                <= report.sene.sensing_range_m - self.cfg.coverage_margin_m
                && ((p[0] - sene[0]).powi(2) + (p[1] - sene[1]).powi(2)).sqrt()
                    >= ekf::MIN_HORIZONTAL_M;
            if hit[i] || covered {
                tr.record(hit[i], t);
            }
        }
        self.confirm_and_prune(&mut outcome, t);

        // 6. Every detection left starts a tentative track.
        for (j, m) in meas.iter().enumerate() {
            if used[j] {
                continue;
            }
            if self.tracks.len() >= self.cfg.max_tracks {
                self.stats.tracks_refused += 1;
                continue;
            }
            let mut tr = Track {
                est: ekf::initiate(&m.z, &m.r, &sene, self.cfg.sigma_v_init),
                t_ms: t,
                born_ms: t,
                last_hit_ms: t,
                opportunities: 0,
                hits: 0,
                misses_ms: None,
                object_id: None,
                took: Some(meas_src[j]),
                residuals: ResidualSum::default(),
            };
            tr.record(true, t);
            self.tracks.push(tr);
            self.stats.tracks_started += 1;
        }
        self.confirm_and_prune(&mut outcome, t);
        outcome.updated = self
            .tracks
            .iter()
            .filter_map(|tr| Some((tr.took?, tr.object_id?)))
            .collect();
        outcome.updated.sort_unstable();
        outcome
    }

    /// What measurement `m`'s Doppler adds to the cost of pairing it with
    /// track `i`, whose innovation is `inn`. The Doppler and position noises
    /// are independent, so its distance is taken after the position update:
    /// the sum is then the joint distance (4 dof), up to the bound.
    fn doppler_cost(&self, i: usize, inn: &ekf::Innovation, m: &Measurement, sene: &V3) -> f64 {
        let Some((rate, sigma)) = m.doppler else {
            return 0.0;
        };
        let updated = ekf::update(&self.tracks[i].est, inn, &m.z, &m.r, sene);
        let max = self.cfg.doppler_d2_max;
        ekf::range_rate_d2(&updated, rate, sigma, sene).map_or(max, |d2| d2.min(max))
    }

    /// Confirms and drops tracks at the report's time `t` (ms).
    fn confirm_and_prune(&mut self, outcome: &mut ReportOutcome, t: u64) {
        let cfg = self.cfg;
        for tr in &mut self.tracks {
            if tr.object_id.is_none() && tr.confirms(&cfg, t) {
                let id = self.ids.fetch_add(1, Ordering::Relaxed);
                tr.object_id = Some(id);
                outcome.confirmed.push(id);
                self.stats.tracks_confirmed += 1;
            }
        }
        self.drop_tracks(outcome, |tr| match tr.object_id {
            None => tr.expires(&cfg, t),
            Some(_) => tr.missed_out(&cfg),
        });
    }

    /// Deletes the tracks that coasted too long when no report comes to do it
    /// (every SenE withdrawn, or IDLE), and returns the Object Ids lost. Every
    /// report measured up to `horizon_ms` has been processed, so the next one
    /// would delete the same tracks before anything else: this changes when
    /// they go, not which.
    pub fn expire(&mut self, horizon_ms: u64) -> Vec<u64> {
        let mut outcome = ReportOutcome::default();
        self.drop_coasted(&mut outcome, horizon_ms);
        outcome.lost
    }

    /// Drops the tracks without a detection for `max_coast_ms` at `t` (ms).
    fn drop_coasted(&mut self, outcome: &mut ReportOutcome, t: u64) {
        let max_coast = self.cfg.max_coast_ms;
        self.drop_tracks(outcome, |tr| tr.last_hit_ms.saturating_add(max_coast) < t);
    }

    fn drop_tracks(&mut self, outcome: &mut ReportOutcome, gone: impl Fn(&Track) -> bool) {
        let before = self.tracks.len();
        let mut lost = Vec::new();
        self.tracks.retain(|tr| {
            let g = gone(tr);
            if g {
                lost.extend(tr.object_id);
            }
            !g
        });
        self.stats.tracks_deleted += (before - self.tracks.len()) as u64;
        outcome.lost.extend(lost);
    }

    fn estimate(&self, tr: &Track, oid: u64, t_ms: u64) -> ObjectEstimate {
        let est = if t_ms > tr.t_ms {
            ekf::predict(&tr.est, (t_ms - tr.t_ms) as f64 / 1000.0, self.cfg.q_accel)
        } else {
            tr.est
        };
        let mut cov3 = [[0.0; 3]; 3];
        for (i, row) in cov3.iter_mut().enumerate() {
            row.copy_from_slice(&est.p[i][..3]);
        }
        ObjectEstimate {
            object_id: oid,
            t_ms: t_ms.max(tr.t_ms),
            last_detection_ms: tr.last_hit_ms,
            position_enu_m: pos(&est),
            velocity_enu_mps: [est.x[3], est.x[4], est.x[5]],
            cov: est.p,
            ellipsoid: Ellipsoid95 {
                center: pos(&est),
                cov: cov3,
            },
        }
    }

    /// Every confirmed object, predicted to `t_ms` (or at its own time if that
    /// is later), in Object Id order.
    pub fn objects(&self, t_ms: u64) -> Vec<ObjectEstimate> {
        let mut out: Vec<ObjectEstimate> = self
            .tracks
            .iter()
            .filter_map(|tr| tr.object_id.map(|oid| self.estimate(tr, oid, t_ms)))
            .collect();
        out.sort_by_key(|o| o.object_id);
        out
    }

    /// Whether `object_id` is a confirmed track now (not yet lost).
    pub fn has_object(&self, object_id: u64) -> bool {
        self.tracks.iter().any(|tr| tr.object_id == Some(object_id))
    }

    /// One confirmed object predicted to `t_ms` (the plan's +5 s prediction is
    /// `t_ms` = now + 5 000).
    pub fn object(&self, object_id: u64, t_ms: u64) -> Option<ObjectEstimate> {
        self.tracks
            .iter()
            .find(|tr| tr.object_id == Some(object_id))
            .map(|tr| self.estimate(tr, object_id, t_ms))
    }
}
