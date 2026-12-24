//! The seeded replay harness (nextgsim#469 plan §6 row C4, §7 items 5, 6 and
//! 16; C4a2 of the C4 split). It runs the #469 story flight through mirrors of
//! the gNB's scene source and detection stage, then through the reorder
//! buffer and the tracker.
//!
//! **The story** (plan §5 "One flight for both acts"):
//! - the drone hovers at (15, 0, 30) for 20 s, flies to (105, 0, 30) at
//!   1 m/s, and stays there; 130 s in all;
//! - SenE `gnb-west` is active for [0, 89.9) s and `gnb-east` for
//!   [43.5, 130) s, the plan's active sets; C5's selection decides them at
//!   run time;
//! - the SenE positions are west (0, 22, 10) and east (120, −22, 10), in whole
//!   metres as the demo's configs give them (since C4a3), with
//!   R = 90 m.
//!
//! **Each replay:**
//! - the UE's heartbeat reaches both gNBs every second, and once more when the
//!   velocity changes ([`Heartbeats::Motion`]). It carries the velocity and the
//!   position to the millimetre ([`scene`]), which is also what S1's
//!   `sim_truth_log` writes, so it is the truth the epochs are scored
//!   against;
//! - each SenE reports every `report_period_ms` while it is active, with
//!   detections from its own stage ([`stage`]), seeded `seed ^ nci` as the gNB
//!   seeds it. [`ReplayConfig::story`] reports once a second;
//!   [`ReplayConfig::story_live`] at SEN2's ACTIVE period (100 ms), as the
//!   demo runs. Between heartbeats a report detects the scene
//!   extrapolated from the last one;
//! - each report arrives 0-150 ms after its `tMs`, and the buffer is released
//!   every 10 ms;
//! - one epoch per regular heartbeat: the confirmed objects predicted to the
//!   heartbeat's time, with that heartbeat's truth;
//! - the report phases and the network delays come from a
//!   second stream on the same seed, so they differ between replays as they
//!   would between runs.
//!
//! **S-P epochs** (nextgcore#2536). With [`ReplayConfig::sp_period_ms`] set,
//! the replay also records what senfd's S-P reports would carry: every
//! `sp_period_ms` at a phase drawn per replay from a third stream (so the
//! other two, and every replay without S-P epochs, are unchanged), the
//! objects [`crate::tracking::reported`] gives, each encoded by
//! [`crate::report::object_json`] at the demo's origin, the Value the AF
//! decodes. Live validation scores those, not the heartbeat epochs.

pub mod scene;
pub mod stage;

#[cfg(test)]
mod tests;

use rand08::{Rng, SeedableRng};
use rand_chacha03::ChaCha8Rng;

use super::linalg::V3;
use super::reorder::{ReorderBuffer, ReorderStats};
use super::truth::ReportedEpoch;
use super::{object_ids_from, ObjectEstimate, Report, SenE, TrackerConfig, TrackerStats};
use crate::geo::GeoOrigin;
use crate::tracking::{reported, Trackers, TrackingMode};
use scene::{sim_coord, EchoSource};
use stage::{encode, Kind, Mode, Model, Stage};
use std::collections::{HashMap, VecDeque};

/// The replays' time origin, Unix-epoch ms (the sen2/v0 fixtures' clock).
pub const T0: u64 = 1_797_595_200_000;
/// The story's length, ms.
pub const STORY_MS: u64 = 130_000;
/// The step of the replay clock, ms.
const STEP_MS: u64 = 10;
/// The demo's tracking origin (nextgcore
/// `deploy/eks/overlays/demo-d442a-senf-tracking/senf.yaml`), at which S-P
/// epochs are encoded.
pub const ORIGIN: GeoOrigin = GeoOrigin {
    lat_deg: 37.5665,
    lon_deg: 126.978,
    height_m: 0.0,
};

/// The story flight's truth `t_ms` after the UE starts.
pub fn story_truth(t_ms: u64) -> V3 {
    let t = t_ms as f64 / 1000.0;
    let x = if t < 20.0 {
        15.0
    } else {
        (15.0 + (t - 20.0)).min(105.0)
    };
    [x, 0.0, 30.0]
}

/// One SenE of a replay.
#[derive(Debug, Clone)]
pub struct ReplaySene {
    pub sene: SenE,
    pub nci: u64,
    /// Active over `[from_ms, until_ms)` after the UE starts.
    pub active_ms: (u64, u64),
    pub mode: Mode,
}

/// The story's two SenEs, both honest.
pub fn story_senes() -> Vec<ReplaySene> {
    let sene = |id: &str, p: V3| SenE {
        id: id.into(),
        position_enu_m: p,
        sensing_range_m: 90.0,
    };
    vec![
        ReplaySene {
            sene: sene("gnb-west", [0.0, 22.0, 10.0]),
            nci: 0x10,
            active_ms: (0, 89_900),
            mode: Mode::Honest,
        },
        ReplaySene {
            sene: sene("gnb-east", [120.0, -22.0, 10.0]),
            nci: 0x20,
            active_ms: (43_500, STORY_MS),
            mode: Mode::Honest,
        },
    ]
}

/// What the UE's heartbeats tell the gNBs (nextgsim#825).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Heartbeats {
    /// The position, once a second. The gNB takes the velocity from the last
    /// two, so it sees a change of velocity up to a second late, and then in
    /// one step.
    Position,
    /// Also the velocity, and one more heartbeat when the velocity changes, at
    /// least [`MOTION_GAP_MS`] after the last such one. Each reaches the gNBs
    /// `delay_ms` after it was sent, and they stamp it on arrival.
    Motion { delay_ms: u64 },
}

/// The least time between two heartbeats sent for a change of velocity, ms.
pub const MOTION_GAP_MS: u64 = 100;

/// A replay's configuration.
#[derive(Debug, Clone)]
pub struct ReplayConfig {
    pub senes: Vec<ReplaySene>,
    pub tracker: TrackerConfig,
    /// The stage model; its `max_range_m` is replaced by each SenE's range.
    pub model: Model,
    pub duration_ms: u64,
    pub report_period_ms: u64,
    /// How senfd tracks (the demo's arms, C4b3), through the same
    /// [`crate::tracking::Trackers`] senfd runs.
    pub tracking: TrackingMode,
    /// Record S-P epochs every this many ms (nextgcore#2536); `None` records
    /// none and leaves the replay exactly as it was.
    pub sp_period_ms: Option<u64>,
    /// The flight: the drone's position `t_ms` after the UE starts.
    pub truth: fn(u64) -> V3,
    pub heartbeats: Heartbeats,
    /// When in each second the regular heartbeats go out, ms; `None` draws it
    /// per replay. On a live run it is 0: the route starts a whole number of
    /// seconds after the UE, and so does every heartbeat, so a drone always
    /// takes off just as one is sent (2-3 ms before it in the eight D442S runs
    /// of 2026-12-23) and the next one is a second away.
    pub heartbeat_phase_ms: Option<u64>,
}

impl ReplayConfig {
    /// The honest story with the tracker's defaults.
    pub fn story() -> Self {
        Self {
            senes: story_senes(),
            tracker: TrackerConfig::default(),
            model: Model::d442a(90.0),
            duration_ms: STORY_MS,
            report_period_ms: 1_000,
            tracking: TrackingMode::Honest,
            sp_period_ms: None,
            truth: story_truth,
            heartbeats: Heartbeats::Motion { delay_ms: 20 },
            heartbeat_phase_ms: Some(0),
        }
    }

    /// The story at SEN2's ACTIVE report period, the one the demo runs at:
    /// ten reports a second per active SenE.
    pub fn story_live() -> Self {
        Self {
            report_period_ms: crate::sen2::ACTIVE_PERIOD_MS,
            ..Self::story()
        }
    }

    /// [`Self::story_live`] as a live run scores it (nextgcore#2536): `run_ms`
    /// long, gnb-east active to the end, and an S-P epoch every second, the
    /// period the demo's AF subscribes (`af.yaml` `--period-ms 1000`).
    pub fn story_run(run_ms: u64) -> Self {
        let mut cfg = Self {
            duration_ms: run_ms,
            sp_period_ms: Some(1_000),
            ..Self::story_live()
        };
        for s in cfg.senes.iter_mut().filter(|s| s.sene.id == "gnb-east") {
            s.active_ms.1 = run_ms;
        }
        cfg
    }
}

/// One S-P epoch: its time, and each object as the report carries it (the
/// Value the Notify body serialises) with the estimate it came from.
#[derive(Debug, Clone)]
pub struct SpEpoch {
    pub t_ms: u64,
    pub objects: Vec<(serde_json::Value, ObjectEstimate)>,
}

/// A replay's output.
#[derive(Debug, Clone)]
pub struct ReplayResult {
    pub epochs: Vec<ReportedEpoch>,
    pub tracker: TrackerStats,
    pub reorder: ReorderStats,
    /// Every update of a confirmed track: its Object Id and what made the
    /// detection it took (the stage's kind, which never reaches the tracker).
    pub updates: Vec<(u64, Kind)>,
    /// The S-P epochs, if [`ReplayConfig::sp_period_ms`] is set.
    pub sp: Vec<SpEpoch>,
}

/// The flight's velocity at `t_ms`, to the mm/s per axis as a heartbeat
/// carries it.
fn velocity_at(truth: fn(u64) -> V3, t_ms: u64) -> V3 {
    let (a, b) = (truth(t_ms), truth(t_ms + STEP_MS));
    let dt = STEP_MS as f64 / 1000.0;
    sim_coord(&[0, 1, 2].map(|k| (b[k] - a[k]) / dt))
}

/// One replay of `cfg` with `seed`.
pub fn run(cfg: &ReplayConfig, seed: u64) -> ReplayResult {
    let mut timing = ChaCha8Rng::seed_from_u64(seed ^ 0x7469_6d69_6e67); // "timing"
    let mut phase = || timing.gen_range(0..100u64) * STEP_MS; // [0, 1000) ms
    let drawn = phase();
    let hb_phase = cfg.heartbeat_phase_ms.unwrap_or(drawn);
    let report_phase: Vec<u64> = cfg.senes.iter().map(|_| phase()).collect();
    let mut stages: Vec<Stage> = cfg
        .senes
        .iter()
        .map(|s| {
            let model = Model {
                max_range_m: s.sene.sensing_range_m,
                ..cfg.model
            };
            Stage::new(model, seed, s.nci)
        })
        .collect();
    let mut sources: Vec<EchoSource> = vec![EchoSource::default(); cfg.senes.len()];
    let mut seqs = vec![0u64; cfg.senes.len()];
    let mut in_flight: Vec<(u64, Report)> = Vec::new();
    let mut buf = ReorderBuffer::new();
    let mut tracker = Trackers::new(cfg.tracker, cfg.tracking, object_ids_from(0));
    let mut epochs = Vec::new();
    let mut report_kinds: HashMap<(usize, u64), Vec<Kind>> = HashMap::new();
    let mut updates = Vec::new();
    let mut sp = Vec::new();
    // Its own stream: a draw from `timing` would move every later delay.
    let sp_phase = cfg.sp_period_ms.map(|p| {
        let mut r = ChaCha8Rng::seed_from_u64(seed ^ 0x7370_7265_706f_7274); // "spreport"
        r.gen_range(0..p.div_ceil(STEP_MS).max(1)) * STEP_MS
    });

    // Heartbeats on their way: arrival time, position, velocity.
    let mut beats: VecDeque<(u64, V3, V3)> = VecDeque::new();
    // The velocity last sent, and when a change of it was last sent.
    let mut told: (V3, Option<u64>) = ([0.0; 3], None);

    let mut t = 0u64;
    while t <= cfg.duration_ms {
        let now = T0 + t;
        let heartbeat = t % 1000 == hb_phase;
        match cfg.heartbeats {
            Heartbeats::Position if heartbeat => {
                let p = sim_coord(&(cfg.truth)(t));
                for src in &mut sources {
                    src.echo(now, p);
                }
            }
            Heartbeats::Position => {}
            Heartbeats::Motion { delay_ms } => {
                let v = velocity_at(cfg.truth, t);
                let changed = v != told.0 && told.1.is_none_or(|at| t >= at + MOTION_GAP_MS);
                if changed {
                    told.1 = Some(t);
                }
                if changed || heartbeat {
                    told.0 = v;
                    beats.push_back((t + delay_ms, sim_coord(&(cfg.truth)(t)), v));
                }
                while beats.front().is_some_and(|b| b.0 <= t) {
                    if let Some((_, p, v)) = beats.pop_front() {
                        for src in &mut sources {
                            src.echo_moving(now, p, v);
                        }
                    }
                }
            }
        }
        for (i, s) in cfg.senes.iter().enumerate() {
            let active = (s.active_ms.0..s.active_ms.1).contains(&t);
            if !active || t % cfg.report_period_ms != report_phase[i] % cfg.report_period_ms {
                continue;
            }
            let scene = sources[i].scene_at(now);
            let (detections, kinds): (Vec<_>, Vec<_>) = stages[i]
                .detect(s.sene.position_enu_m, &scene)
                .iter()
                .filter_map(|d| {
                    encode(d, cfg.model.carrier_hz, s.sene.sensing_range_m, s.mode)
                        .map(|e| (e, d.kind))
                })
                .unzip();
            report_kinds.insert((i, seqs[i]), kinds);
            let delay = timing.gen_range(0..=15u64) * STEP_MS;
            in_flight.push((
                now + delay,
                Report {
                    sene: s.sene.clone(),
                    seq: seqs[i],
                    t_ms: now,
                    detections,
                },
            ));
            seqs[i] += 1;
        }
        // Arrivals due by now, in arrival order (ties in send order).
        in_flight.sort_by_key(|(at, _)| *at);
        let due = in_flight.iter().take_while(|(at, _)| *at <= now).count();
        for (at, r) in in_flight.drain(..due) {
            buf.push(r, at);
        }
        for r in buf.release(now) {
            tracker.process(&r);
            let i = cfg.senes.iter().position(|s| s.sene.id == r.sene.id);
            let kinds = i.and_then(|i| report_kinds.remove(&(i, r.seq)));
            for &(id, k) in tracker.last_updates(&r.sene.id) {
                if let (Some(id), Some(kinds)) = (id, &kinds) {
                    updates.push((id, kinds[k]));
                }
            }
        }
        if heartbeat {
            epochs.push(ReportedEpoch {
                t_ms: now,
                objects: tracker.objects(now),
                truth: Some(sim_coord(&(cfg.truth)(t))),
            });
        }
        if let (Some(p), Some(ph)) = (cfg.sp_period_ms, sp_phase) {
            if t % p == ph {
                sp.push(SpEpoch {
                    t_ms: now,
                    objects: reported(&tracker, cfg.tracking, now)
                        .iter()
                        .map(|o| (crate::report::object_json(ORIGIN, o), o.estimate))
                        .collect(),
                });
            }
        }
        t += STEP_MS;
    }
    ReplayResult {
        epochs,
        tracker: tracker.stats(),
        reorder: buf.stats(),
        updates,
        sp,
    }
}
