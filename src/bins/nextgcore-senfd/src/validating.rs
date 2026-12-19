//! Runtime validation of S-P reports against the AF's ground truth
//! (nextgsim#469 C5b2c; TS 23.137 §4.5.2, CPR 14.1.3-1-9; demo
//! `d442a-senf-tracking`).
//!
//! [`ValidationHook`] is Nsenf's [`NotifyHook`]. For each S-P report of a
//! subscription that holds truth ([`crate::assistance`]) it records an
//! **epoch**: the report's objects, decoded from the Value the Notify carries
//! ([`crate::alignment::WireObject`]), and the phase, the published active set
//! ([`crate::selection::ActiveSet`]: a `{...}` set or `searching`).
//!
//! **Epochs wait for their truth.** The AF posts truth about once a second,
//! behind the reports. An epoch at `t` is settled once the newest truth sample
//! is at least `t + `[`TRUTH_MATCH_MS`] (the AF posts in time order, so no
//! nearer sample can still come), once it is [`STALE_MS`] old (the truth
//! stalled: it settles unmatched), or when the subscription ends. The check
//! runs at each report and as soon as truth arrives
//! ([`NotifyHook::on_truth`]), so an epoch settles within about 0.6 s plus the
//! AF's truth lag of its time: with truth posted once a second, about 1.6 s
//! after its report. Settling
//! pairs it with [`TruthStore::truth_at`] and adds its truth-matched objects
//! to the subscription's association counts ([`truth_association`], the
//! function C4a2's replay uses, one epoch at a time). Every object of a
//! settled epoch that has a truth sample and a velocity is [`align`]ed and
//! handed to the epoch sink ([`ValidationHook::with_epoch_sink`]; nextgsim#451's
//! rolling verdict), exactly once, keyed by its own `timestampOfLocationEstimate`,
//! when the epoch settles: mid-phase, so the rolling verdict does not lag a
//! phase behind.
//!
//! **The drone, per phase.** When a settled epoch starts a new phase, or the
//! subscription ends, the phase is reported. The drone is the association's
//! over every epoch settled so far ([`association_from`], `M` =
//! [`TRUTH_ASSOCIATION_M`]); each of the phase's epochs gets one line, and the
//! phase one line whose counts are the sums of its epoch lines:
//!
//! ```text
//! SENF validation-epoch sub=<subId> phase=<state> t=<RFC3339 ms> drone=<objectId|-> truth_t=<RFC3339 ms|-> err_h=<m|-> err_v=<m|-> acc_h=<0|1|-> acc_v=<0|1|-> cov95=<0|1|->
//! SENF validation phase=<state> n=<n> acc_h=<a>/<n> acc_v=<b>/<n> cov95=<c>/<n> no_drone=<x> no_truth=<y> no_velocity=<z> floor=<k> verdict=<PASS|FAIL|UNKNOWN>
//! ```
//!
//! `drone=` is the phase's drone when that object is in the epoch, and
//! `truth_t=` its truth sample's time when there is one within
//! ±[`TRUTH_MATCH_MS`]; the values after them are `-` unless the epoch is
//! matched. Errors have three decimals. A matched epoch is the drone's object
//! [`align`]ed to its truth (the wire rule); `n` counts them, and `floor` is
//! k(n) of [`STORY`]. An unmatched epoch counts for one reason, which its line
//! shows: `no_drone` (`drone=-`), `no_truth` (`truth_t=-`), or `no_velocity`
//! (the object was sent without a `velocity`; it is not taken as still, which
//! would hide the time offset). A phase longer than [`MAX_EPOCHS`] is reported
//! in segments of that many epochs, so memory stays bounded.
//!
//! **The prediction.** Each epoch line with the drone moving at
//! ≥ [`PRED_MIN_SPEED_MPS`] holds its `predictedLocation` until the truth at
//! `t + `[`PRED_AHEAD_MS`] settles (the same rule), then scores its 3-D error
//! ([`prediction_err_m`]). A phase's prediction line comes once all of its
//! predictions have settled:
//!
//! ```text
//! SENF validation-prediction phase=<state> n=<n> within=<w>/<n> floor=<k> verdict=<PASS|FAIL|UNKNOWN>
//! ```
//!
//! The lines are INFO while the demo is active, DEBUG otherwise. Truth exists
//! only through the demo-gated assistance route, so off the demo a
//! subscription never holds truth and no line appears.
//!
//! **Locks and cost.** The hook runs under `Nsenf.subs` (see [`NotifyHook`]).
//! It reads the active set and then takes its own state, which shares the
//! leaf rank [`Rank::Selection`]: the two are never held together, and nothing
//! is taken under either. It does not hold the tracker; the objects it gets are
//! copies, and it reads no tracker state (the truth firewall, plan §7.15).
//! Lines are written after its state is released.

use crate::alignment::{align, prediction_err_m, TruthSample, WireObject};
use crate::assistance::TruthStore;
use crate::geo::GeoOrigin;
use crate::lock_order::{self, Rank};
use crate::nsenf::{NotifyHook, ReportedObject, Stored};
use crate::report::{self, rfc3339_ms};
use crate::selection::ActiveSet;
use crate::tracker::truth::{
    association_from, truth_association, ReportedEpoch, TRUTH_ASSOCIATION_M,
};
use crate::tracker::ObjectEstimate;
use crate::validation::{
    Counts, MatchedEpoch, Policy, PredictionCounts, ACC_H_M, ACC_V_M, PRED_AHEAD_MS, STORY,
    TRUTH_MATCH_MS,
};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// The most epochs one phase segment holds before it is reported.
pub const MAX_EPOCHS: usize = 4096;
/// An epoch (or a prediction) whose truth has not come this long after its
/// time settles without it, ms.
pub const STALE_MS: u64 = 10_000;
/// The slowest the drone may move for its prediction to count (the straight
/// leg, not the hover), m/s.
pub const PRED_MIN_SPEED_MPS: f64 = 0.5;

/// Where the lines go: `log` in senfd, a buffer in tests.
pub type Sink = Arc<dyn Fn(log::Level, &str) + Send + Sync>;

/// Where each aligned object goes: `(objectId, t_ms, epoch)`, `t_ms` the
/// object's `timestampOfLocationEstimate`. Called with no lock of this hook
/// held (under `Nsenf.subs` only), once per object and epoch.
pub type EpochSink = Arc<dyn Fn(u64, u64, &MatchedEpoch) + Send + Sync>;

/// Why a phase's epochs went unmatched.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Unmatched {
    no_drone: u32,
    no_truth: u32,
    no_velocity: u32,
}

/// What a settlement produces: lines, and aligned objects for the epoch sink.
#[derive(Default)]
struct Out {
    lines: Vec<String>,
    epochs: Vec<(u64, u64, MatchedEpoch)>,
}

/// An epoch waiting for its truth.
struct Epoch {
    t_ms: u64,
    phase: String,
    objects: Vec<(WireObject, ObjectEstimate)>,
}

/// A settled epoch of the phase being collected.
struct Settled {
    t_ms: u64,
    objects: Vec<WireObject>,
    truth: Option<TruthSample>,
}

/// A drone prediction waiting for the truth at its time.
struct Prediction {
    at_ms: u64,
    obj: WireObject,
    segment: u64,
}

/// A reported phase segment's prediction tally.
struct Segment {
    phase: String,
    counts: PredictionCounts,
    outstanding: usize,
}

/// One subscription's validation.
#[derive(Default)]
struct SubState {
    pending: VecDeque<Epoch>,
    /// The phase being collected, and its settled epochs.
    phase: Option<String>,
    settled: Vec<Settled>,
    /// Each Object Id's truth-matched epochs so far (those with none are
    /// left out; the association counts them as zero).
    matched: BTreeMap<u64, u32>,
    predictions: VecDeque<Prediction>,
    segments: BTreeMap<u64, Segment>,
    next_segment: u64,
}

/// Nsenf's validation hook (module doc).
pub struct ValidationHook {
    origin: GeoOrigin,
    phase: Arc<ActiveSet>,
    level: log::Level,
    sink: Sink,
    policy: Policy,
    epochs: Option<EpochSink>,
    subs: Mutex<HashMap<String, SubState>>,
    reported: AtomicU64,
    matched: AtomicU64,
    no_drone: AtomicU64,
    no_truth: AtomicU64,
    no_velocity: AtomicU64,
    undecodable: AtomicU64,
}

impl ValidationHook {
    /// Validate reports in the frame of `origin`, phased by `phase` (SEN2's
    /// published active set), logging at `level`.
    pub fn new(origin: GeoOrigin, phase: Arc<ActiveSet>, level: log::Level) -> Self {
        Self::with_sink(
            origin,
            phase,
            level,
            Arc::new(|level, line| log::log!(level, "{line}")),
        )
    }

    pub fn with_sink(
        origin: GeoOrigin,
        phase: Arc<ActiveSet>,
        level: log::Level,
        sink: Sink,
    ) -> Self {
        Self {
            origin,
            phase,
            level,
            sink,
            policy: STORY,
            epochs: None,
            subs: Mutex::default(),
            reported: AtomicU64::new(0),
            matched: AtomicU64::new(0),
            no_drone: AtomicU64::new(0),
            no_truth: AtomicU64::new(0),
            no_velocity: AtomicU64::new(0),
            undecodable: AtomicU64::new(0),
        }
    }

    /// Hand every aligned object of a settled epoch to `sink`.
    #[cfg_attr(not(test), allow(dead_code))] // nextgsim#451 N2b's Tracking::record_epoch
    pub fn with_epoch_sink(mut self, sink: EpochSink) -> Self {
        self.epochs = Some(sink);
        self
    }

    fn state(&self) -> lock_order::Ordered<'_, HashMap<String, SubState>> {
        lock_order::lock(&self.subs, Rank::Selection)
    }

    fn emit(&self, out: Out) {
        for line in out.lines {
            (self.sink)(self.level, &line);
        }
        if let Some(sink) = &self.epochs {
            for (id, t_ms, m) in &out.epochs {
                sink(*id, *t_ms, m);
            }
        }
    }

    /// Settle what is ready in `st` (everything when `last`), reporting the
    /// phases and predictions that complete.
    fn settle(
        &self,
        sub: &str,
        st: &mut SubState,
        truth: &TruthStore,
        now_ms: u64,
        last: bool,
    ) -> Out {
        let mut out = Out::default();
        let ready = |t: u64| {
            last || truth
                .newest_ms()
                .is_some_and(|n| n >= t.saturating_add(TRUTH_MATCH_MS))
                || now_ms >= t.saturating_add(STALE_MS)
        };
        while st.pending.front().is_some_and(|e| ready(e.t_ms)) {
            let Some(e) = st.pending.pop_front() else {
                break;
            };
            let sample = truth.truth_at(e.t_ms);
            let one = truth_association(
                &[ReportedEpoch {
                    t_ms: e.t_ms,
                    objects: e.objects.iter().map(|(_, est)| *est).collect(),
                    truth: sample.map(|s| s.enu),
                }],
                1,
            );
            for (id, n) in one.matched.into_iter().filter(|&(_, n)| n > 0) {
                *st.matched.entry(id).or_default() += n;
            }
            if let Some(t) = &sample {
                out.epochs.extend(
                    e.objects
                        .iter()
                        .filter_map(|(w, _)| align(w, t).map(|m| (w.object_id, w.t_ms, m))),
                );
            }
            if st.phase.as_deref().is_some_and(|p| p != e.phase) || st.settled.len() >= MAX_EPOCHS {
                self.flush(sub, st, &mut out);
            }
            st.phase = Some(e.phase);
            st.settled.push(Settled {
                t_ms: e.t_ms,
                objects: e.objects.into_iter().map(|(w, _)| w).collect(),
                truth: sample,
            });
        }
        if last {
            self.flush(sub, st, &mut out);
        }
        while st.predictions.front().is_some_and(|p| ready(p.at_ms)) {
            let Some(p) = st.predictions.pop_front() else {
                break;
            };
            if let Some(seg) = st.segments.get_mut(&p.segment) {
                if let Some(err) = truth
                    .truth_at(p.at_ms)
                    .and_then(|t| prediction_err_m(&p.obj, &t))
                {
                    seg.counts.record(err);
                }
                seg.outstanding -= 1;
            }
        }
        while let Some(entry) = st.segments.first_entry() {
            if entry.get().outstanding > 0 {
                break;
            }
            let seg = entry.remove();
            out.lines
                .push(prediction_line(&seg.phase, &seg.counts, &self.policy));
        }
        out
    }

    /// Report the phase being collected: its epoch lines, then its line.
    fn flush(&self, sub: &str, st: &mut SubState, out: &mut Out) {
        let Some(phase) = st.phase.take() else {
            return;
        };
        let drone = association_from(st.matched.clone(), TRUTH_ASSOCIATION_M).drone;
        let mut counts = Counts::default();
        let mut why = Unmatched::default();
        let segment = st.next_segment;
        st.next_segment += 1;
        let mut predictions = 0;
        for s in st.settled.drain(..) {
            let obj = drone.and_then(|d| s.objects.iter().find(|w| w.object_id == d));
            let truth = obj.and(s.truth);
            let m = obj.zip(truth).and_then(|(w, t)| align(w, &t));
            self.reported.fetch_add(1, Ordering::Relaxed);
            let (count, reason) = match (obj, truth, &m) {
                (_, _, Some(m)) => {
                    counts.record(m);
                    (&self.matched, None)
                }
                (None, _, None) => (&self.no_drone, Some(&mut why.no_drone)),
                (Some(_), None, None) => (&self.no_truth, Some(&mut why.no_truth)),
                (Some(_), Some(_), None) => (&self.no_velocity, Some(&mut why.no_velocity)),
            };
            count.fetch_add(1, Ordering::Relaxed);
            if let Some(r) = reason {
                *r += 1;
            }
            out.lines.push(epoch_line(
                sub,
                &phase,
                s.t_ms,
                obj.map(|w| w.object_id),
                truth.map(|t| t.t_ms),
                m,
            ));
            if let Some(w) = obj.filter(|w| {
                w.speed_h_mps().is_some_and(|v| v >= PRED_MIN_SPEED_MPS)
                    && w.predicted_enu_m.is_some()
            }) {
                st.predictions.push_back(Prediction {
                    at_ms: w.t_ms.saturating_add(PRED_AHEAD_MS),
                    obj: *w,
                    segment,
                });
                predictions += 1;
            }
        }
        out.lines
            .push(phase_line(&phase, &counts, &why, &self.policy));
        st.segments.insert(
            segment,
            Segment {
                phase,
                counts: PredictionCounts::default(),
                outstanding: predictions,
            },
        );
    }

    /// `senf_validation_epochs_total{kind}` (every epoch line, and the matched
    /// ones), `senf_validation_unmatched_total{reason}`, and
    /// `senf_validation_undecodable_total`.
    pub fn render_metrics(&self, out: &mut String) {
        use std::fmt::Write as _;
        let n = |c: &AtomicU64| c.load(Ordering::Relaxed);
        let _ = writeln!(
            out,
            "# HELP senf_validation_epochs_total Validation epoch lines, and those matched \
             (the drone's estimate aligned to a truth sample).\n\
             # TYPE senf_validation_epochs_total counter\n\
             senf_validation_epochs_total{{kind=\"reported\"}} {}\n\
             senf_validation_epochs_total{{kind=\"matched\"}} {}\n\
             # HELP senf_validation_unmatched_total Validation epoch lines not matched, by reason.\n\
             # TYPE senf_validation_unmatched_total counter\n\
             senf_validation_unmatched_total{{reason=\"no_drone\"}} {}\n\
             senf_validation_unmatched_total{{reason=\"no_truth\"}} {}\n\
             senf_validation_unmatched_total{{reason=\"no_velocity\"}} {}\n\
             # HELP senf_validation_undecodable_total Reported objects validation could not \
             decode from their Notify JSON (never expected).\n\
             # TYPE senf_validation_undecodable_total counter\n\
             senf_validation_undecodable_total {}",
            n(&self.reported),
            n(&self.matched),
            n(&self.no_drone),
            n(&self.no_truth),
            n(&self.no_velocity),
            n(&self.undecodable),
        );
    }
}

impl NotifyHook for ValidationHook {
    fn on_report(
        &self,
        sub_id: &str,
        stored: &Stored,
        _report_id: u64,
        t_ms: u64,
        objects: &[ReportedObject],
    ) {
        // Empty only before SEN2's first selection, which searches.
        let phase = Some(self.phase.get())
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| crate::selection::SEARCHING.to_string());
        let objects: Vec<(WireObject, ObjectEstimate)> = objects
            .iter()
            .filter_map(|o| {
                let w = WireObject::decode(self.origin, &report::object_json(self.origin, o));
                if w.is_none() {
                    self.undecodable.fetch_add(1, Ordering::Relaxed);
                    log::debug!(
                        "SENF validation: object {} of subscription {sub_id} not decodable \
                         from its Notify JSON",
                        o.estimate.object_id
                    );
                }
                w.map(|w| (w, o.estimate))
            })
            .collect();
        let lines = {
            let mut subs = self.state();
            if stored.truth.is_empty() && !subs.contains_key(sub_id) {
                return; // no truth yet: nothing to validate
            }
            let st = subs.entry(sub_id.to_string()).or_default();
            st.pending.push_back(Epoch {
                t_ms,
                phase,
                objects,
            });
            self.settle(sub_id, st, &stored.truth, t_ms, false)
        };
        self.emit(lines);
    }

    /// Settles only `sub_id`'s own pending epochs against `stored.truth`. It
    /// never calls `Tracking::report` or `objects` (under `Nsenf.subs`; a
    /// snapshot from before the lock would be the way); the Tracking lock it
    /// reaches is the epoch sink's `record_epoch`, after this hook's own
    /// state is released.
    fn on_truth(&self, sub_id: &str, stored: &Stored, now_ms: u64) {
        let out = {
            let mut subs = self.state();
            let Some(st) = subs.get_mut(sub_id) else {
                return; // no report yet: nothing waits
            };
            self.settle(sub_id, st, &stored.truth, now_ms, false)
        };
        self.emit(out);
    }

    fn on_end(&self, sub_id: &str, stored: &Stored) {
        let lines = {
            let mut subs = self.state();
            let Some(mut st) = subs.remove(sub_id) else {
                return;
            };
            self.settle(sub_id, &mut st, &stored.truth, 0, true)
        };
        self.emit(lines);
    }
}

fn opt<T: std::fmt::Display>(v: Option<T>) -> String {
    v.map_or_else(|| "-".to_string(), |v| v.to_string())
}

/// One epoch's line (module doc).
fn epoch_line(
    sub: &str,
    phase: &str,
    t_ms: u64,
    drone: Option<u64>,
    truth_t: Option<u64>,
    m: Option<MatchedEpoch>,
) -> String {
    format!(
        "SENF validation-epoch sub={sub} phase={phase} t={} drone={} truth_t={} err_h={} \
         err_v={} acc_h={} acc_v={} cov95={}",
        rfc3339_ms(t_ms),
        opt(drone),
        opt(truth_t.map(rfc3339_ms)),
        opt(m.map(|m| format!("{:.3}", m.horizontal_err_m))),
        opt(m.map(|m| format!("{:.3}", m.vertical_err_m))),
        opt(m.map(|m| u8::from(m.horizontal_err_m <= ACC_H_M))),
        opt(m.map(|m| u8::from(m.vertical_err_m <= ACC_V_M))),
        opt(m.map(|m| u8::from(m.inside_95))),
    )
}

/// One phase's line (module doc): the verdict last.
fn phase_line(phase: &str, c: &Counts, why: &Unmatched, policy: &Policy) -> String {
    let n = c.n;
    format!(
        "SENF validation phase={phase} n={n} acc_h={}/{n} acc_v={}/{n} cov95={}/{n} \
         no_drone={} no_truth={} no_velocity={} floor={} verdict={}",
        c.acc_h,
        c.acc_v,
        c.cov95,
        why.no_drone,
        why.no_truth,
        why.no_velocity,
        policy.k(n),
        c.verdict(policy).as_str()
    )
}

/// One phase's prediction line (module doc): the verdict last.
fn prediction_line(phase: &str, c: &PredictionCounts, policy: &Policy) -> String {
    let n = c.n;
    format!(
        "SENF validation-prediction phase={phase} n={n} within={}/{n} floor={} verdict={}",
        c.within,
        policy.k(n),
        c.verdict(policy).as_str()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::subscription::tests::{s_p, NOW_S};
    use crate::tracker::ellipsoid::Ellipsoid95;
    use crate::validation::Verdict;

    const T0: u64 = NOW_S as u64 * 1000;
    const ORIGIN: GeoOrigin = GeoOrigin {
        lat_deg: 50.005,
        lon_deg: 10.005,
        height_m: 0.0,
    };
    const DRONE: u64 = 3;
    const GHOST: u64 = 9;

    type Lines = Arc<Mutex<Vec<(log::Level, String)>>>;

    fn hook(level: log::Level) -> (ValidationHook, Arc<ActiveSet>, Lines) {
        let lines: Lines = Arc::default();
        let phase = Arc::new(ActiveSet::default());
        phase.set("{west}".into());
        let sink: Sink = {
            let lines = lines.clone();
            Arc::new(move |l, s| lines.lock().unwrap().push((l, s.to_string())))
        };
        (
            ValidationHook::with_sink(ORIGIN, phase.clone(), level, sink),
            phase,
            lines,
        )
    }

    fn stored() -> Stored {
        Stored {
            sub: crate::subscription::parse(&s_p(), NOW_S).unwrap(),
            subject: None,
            body: serde_json::Value::Null,
            next_report_ms: None,
            next_report_id: 0,
            reports: 0,
            truth: TruthStore::default(),
            target_enu: None,
            watches: Vec::new(),
        }
    }

    /// An object at `p` moving at `v`, σ 0.5 m on each axis (95 % axes about
    /// 1.4 m) and 0.1 m/s, predicted 5 s ahead at constant velocity.
    fn object(id: u64, t_ms: u64, p: [f64; 3], v: [f64; 3]) -> ReportedObject {
        let mut cov = [[0.0; 6]; 6];
        for (k, s) in [0.5, 0.5, 0.5, 0.1, 0.1, 0.1].iter().enumerate() {
            cov[k][k] = s * s;
        }
        let estimate = ObjectEstimate {
            object_id: id,
            t_ms,
            last_detection_ms: t_ms,
            position_enu_m: p,
            velocity_enu_mps: v,
            cov,
            ellipsoid: Ellipsoid95 {
                center: p,
                cov: [[0.25, 0.0, 0.0], [0.0, 0.25, 0.0], [0.0, 0.0, 0.25]],
            },
        };
        let ahead = PRED_AHEAD_MS as f64 / 1000.0;
        let q = std::array::from_fn(|i| p[i] + v[i] * ahead);
        ReportedObject {
            estimate,
            predicted: ObjectEstimate {
                t_ms: t_ms + PRED_AHEAD_MS,
                position_enu_m: q,
                ellipsoid: Ellipsoid95 {
                    center: q,
                    ..estimate.ellipsoid
                },
                ..estimate
            },
        }
    }

    /// The drone flies east at 1 m/s from (0, 0, 30) at T0.
    fn drone_at(t_ms: u64) -> [f64; 3] {
        [(t_ms - T0) as f64 / 1000.0, 0.0, 30.0]
    }

    /// Report k (at T0 + k s): the drone, and a ghost 500 m away.
    fn report(h: &ValidationHook, s: &Stored, k: u64) {
        let t = T0 + 1000 * k;
        h.on_report(
            "sub-1",
            s,
            k,
            t,
            &[
                object(DRONE, t, drone_at(t), [1.0, 0.0, 0.0]),
                object(GHOST, t, [500.0, 0.0, 30.0], [0.0; 3]),
            ],
        );
    }

    /// Post truth through `upto_ms`: one sample a second, 300 ms after each
    /// report (a fixed phase the alignment removes).
    fn truth_upto(s: &mut Stored, from_k: u64, upto_ms: u64) {
        let batch: Vec<_> = (from_k..)
            .map(|k| T0 + 1000 * k + 300)
            .take_while(|t| *t <= upto_ms)
            .map(|t| (t, drone_at(t)))
            .collect();
        s.truth.insert(&batch, upto_ms as i64).unwrap();
    }

    fn texts(lines: &Lines) -> Vec<String> {
        lines
            .lock()
            .unwrap()
            .iter()
            .map(|(_, s)| s.clone())
            .collect()
    }

    fn token<'a>(line: &'a str, key: &str) -> &'a str {
        line.split(' ')
            .find_map(|w| w.strip_prefix(key).and_then(|w| w.strip_prefix('=')))
            .unwrap_or_else(|| panic!("{key} in {line}"))
    }

    #[test]
    fn the_lines_have_the_pinned_grammar_469() {
        let m = MatchedEpoch {
            horizontal_err_m: 0.4567,
            vertical_err_m: 1.2,
            inside_95: true,
        };
        assert_eq!(
            epoch_line(
                "ab12",
                "{west,east}",
                T0 + 5,
                Some(3),
                Some(T0 + 305),
                Some(m)
            ),
            "SENF validation-epoch sub=ab12 phase={west,east} t=2026-12-18T12:00:00.005Z drone=3 \
             truth_t=2026-12-18T12:00:00.305Z err_h=0.457 err_v=1.200 acc_h=1 acc_v=0 cov95=1"
        );
        assert_eq!(
            epoch_line("ab12", "searching", T0, None, None, None),
            "SENF validation-epoch sub=ab12 phase=searching t=2026-12-18T12:00:00.000Z drone=- \
             truth_t=- err_h=- err_v=- acc_h=- acc_v=- cov95=-"
        );
        let c = Counts {
            n: 40,
            acc_h: 39,
            acc_v: 40,
            cov95: 38,
        };
        assert_eq!(
            phase_line(
                "{west}",
                &c,
                &Unmatched {
                    no_drone: 2,
                    no_truth: 1,
                    no_velocity: 0
                },
                &STORY
            ),
            format!(
                "SENF validation phase={{west}} n=40 acc_h=39/40 acc_v=40/40 cov95=38/40 \
                 no_drone=2 no_truth=1 no_velocity=0 floor={} verdict=PASS",
                STORY.k(40)
            )
        );
        assert_eq!(
            prediction_line("{east}", &PredictionCounts::default(), &STORY),
            "SENF validation-prediction phase={east} n=0 within=0/0 floor=0 verdict=UNKNOWN"
        );
    }

    /// The story in small: 40 epochs in {west}, then 40 in {east}; the truth
    /// trails the reports by 1.3 s.
    #[test]
    fn each_phase_reports_its_epochs_and_their_sums_469() {
        let (h, phase, lines) = hook(log::Level::Info);
        let mut s = stored();
        truth_upto(&mut s, 0, T0 + 300);
        for k in 0..80 {
            if k == 40 {
                phase.set("{east}".into());
            }
            report(&h, &s, k);
            // The AF's next post: truth up to 300 ms before this report.
            truth_upto(&mut s, k, T0 + 1000 * k + 300);
        }
        h.on_end("sub-1", &s);
        let got = texts(&lines);
        assert!(lines
            .lock()
            .unwrap()
            .iter()
            .all(|(l, _)| *l == log::Level::Info));
        let epochs: Vec<&String> = got
            .iter()
            .filter(|l| l.starts_with("SENF validation-epoch "))
            .collect();
        let phases: Vec<&String> = got
            .iter()
            .filter(|l| l.starts_with("SENF validation phase="))
            .collect();
        assert_eq!(epochs.len(), 80, "one line per report");
        assert_eq!(phases.len(), 2, "{got:#?}");
        for p in &phases {
            let ph = token(p, "phase");
            let mine: Vec<_> = epochs.iter().filter(|e| token(e, "phase") == ph).collect();
            assert_eq!(mine.len(), 40);
            let sum = |key: &str| {
                mine.iter()
                    .filter(|e| token(e, key) == "1")
                    .count()
                    .to_string()
            };
            let n = mine
                .iter()
                .filter(|e| token(e, "err_h") != "-")
                .count()
                .to_string();
            assert_eq!(token(p, "n"), n, "{p}");
            assert_eq!(token(p, "acc_h"), format!("{}/{n}", sum("acc_h")));
            assert_eq!(token(p, "acc_v"), format!("{}/{n}", sum("acc_v")));
            assert_eq!(token(p, "cov95"), format!("{}/{n}", sum("cov95")));
            for why in ["no_drone", "no_truth", "no_velocity"] {
                assert_eq!(token(p, why), "0", "{p}");
            }
            assert_eq!(token(p, "verdict"), "PASS", "{p}");
            assert!(p.ends_with("verdict=PASS"));
        }
        // Every epoch is the drone's, aligned to (near) zero error.
        for e in &epochs {
            assert_eq!(token(e, "drone"), DRONE.to_string(), "{e}");
            assert_eq!(token(e, "err_h"), "0.000", "{e}");
        }
        // The {west} line comes before the first {east} epoch line.
        let at = |prefix: &str| got.iter().position(|l| l.starts_with(prefix)).unwrap();
        assert!(
            at("SENF validation phase={west}") < at("SENF validation-epoch sub=sub-1 phase={east}")
        );
        let mut m = String::new();
        h.render_metrics(&mut m);
        assert!(
            m.contains("senf_validation_epochs_total{kind=\"reported\"} 80"),
            "{m}"
        );
        assert!(
            m.contains("senf_validation_epochs_total{kind=\"matched\"} 80"),
            "{m}"
        );
    }

    #[test]
    fn an_epoch_waits_for_its_truth_then_settles_469() {
        let (h, _phase, lines) = hook(log::Level::Info);
        let mut s = stored();
        truth_upto(&mut s, 0, T0 + 300);
        report(&h, &s, 0); // truth newest T0+300 < T0+600: not settled
        h.on_end("sub-0", &s); // another subscription's end changes nothing
        assert!(texts(&lines).is_empty());
        truth_upto(&mut s, 1, T0 + 1300);
        report(&h, &s, 1); // T0 settles (1300 ≥ 600); T0+1000 waits (< 1600)
        assert!(texts(&lines).is_empty(), "a phase is reported when it ends");
        h.on_end("sub-1", &s);
        let got = texts(&lines);
        assert_eq!(
            got.len(),
            4,
            "two epochs, the phase, its predictions: {got:#?}"
        );
        // Below M = 10 matched epochs no object is the drone.
        assert_eq!(token(&got[0], "drone"), "-");
        assert_eq!(token(&got[1], "err_h"), "-");
        assert_eq!(token(&got[2], "n"), "0");
        assert_eq!(token(&got[2], "no_drone"), "2", "why n is 0");
        assert_eq!(token(&got[2], "verdict"), "UNKNOWN");
        assert_eq!(token(&got[3], "n"), "0");
    }

    #[test]
    fn a_stalled_truth_settles_epochs_unmatched_after_10_s_469() {
        let (h, _phase, lines) = hook(log::Level::Info);
        let mut s = stored();
        truth_upto(&mut s, 0, T0 + 300);
        for k in 0..12 {
            report(&h, &s, k);
        }
        // T0 + 11 s: epochs 0 and 1 are 10 s old and settle; 0 had truth.
        let pending = h.state()["sub-1"].pending.len();
        assert_eq!(pending, 10, "epochs 2..12 still wait");
        assert_eq!(h.state()["sub-1"].settled.len(), 2);
        assert!(h.state()["sub-1"].settled[1].truth.is_none());
        assert!(texts(&lines).is_empty());
    }

    #[test]
    fn without_truth_no_line_appears_469() {
        // Off the demo the assistance route is unknown, so a subscription
        // never holds truth (main installs the hook only with an origin).
        let (h, _phase, lines) = hook(log::Level::Debug);
        let s = stored();
        for k in 0..30 {
            report(&h, &s, k);
        }
        h.on_end("sub-1", &s);
        assert!(texts(&lines).is_empty());
        assert!(h.state().is_empty(), "no state is kept");
        let mut m = String::new();
        h.render_metrics(&mut m);
        assert!(m.contains("senf_validation_epochs_total{kind=\"reported\"} 0"));
    }

    #[test]
    fn predictions_settle_on_the_truth_5_s_later_469() {
        let (h, phase, lines) = hook(log::Level::Info);
        let mut s = stored();
        truth_upto(&mut s, 0, T0 + 300);
        for k in 0..20 {
            if k == 15 {
                phase.set("{east}".into());
            }
            report(&h, &s, k);
            truth_upto(&mut s, k, T0 + 1000 * k + 300);
        }
        // {west} (0..15) is reported once epoch 15 settles; its predictions
        // (for 5..20 s) wait for truth through 19.6 s.
        let got = texts(&lines);
        assert!(got
            .iter()
            .any(|l| l.starts_with("SENF validation phase={west}")));
        assert!(
            !got.iter()
                .any(|l| l.starts_with("SENF validation-prediction")),
            "{got:#?}"
        );
        for k in 20..26 {
            report(&h, &s, k);
            truth_upto(&mut s, k, T0 + 1000 * k + 300);
        }
        let got = texts(&lines);
        let pred: Vec<_> = got
            .iter()
            .filter(|l| l.starts_with("SENF validation-prediction phase={west}"))
            .collect();
        assert_eq!(pred.len(), 1, "{got:#?}");
        // The drone is decided when {west} is reported (16 matched epochs
        // by then), so all 15 of its epochs predict, and land.
        assert_eq!(token(pred[0], "n"), "15", "{}", pred[0]);
        assert_eq!(token(pred[0], "within"), "15/15");
        h.on_end("sub-1", &s);
        let got = texts(&lines);
        assert!(got
            .iter()
            .any(|l| l.starts_with("SENF validation-prediction phase={east}")));
    }

    #[test]
    fn a_hovering_drone_makes_no_prediction_469() {
        let (h, _phase, lines) = hook(log::Level::Info);
        let mut s = stored();
        let hover = [10.0, 0.0, 30.0];
        let batch: Vec<_> = (0..40).map(|k| (T0 + 1000 * k, hover)).collect();
        s.truth.insert(&batch, (T0 + 40_000) as i64).unwrap();
        for k in 0..30 {
            let t = T0 + 1000 * k;
            h.on_report("sub-1", &s, k, t, &[object(DRONE, t, hover, [0.0; 3])]);
        }
        h.on_end("sub-1", &s);
        let got = texts(&lines);
        let p = got
            .iter()
            .find(|l| l.starts_with("SENF validation-prediction"))
            .unwrap();
        assert_eq!(token(p, "n"), "0", "{got:#?}");
    }

    #[test]
    fn a_ghost_is_never_the_drone_and_a_wrong_estimate_fails_469() {
        let (h, _phase, lines) = hook(log::Level::Info);
        let mut s = stored();
        let batch: Vec<_> = (0..45)
            .map(|k| (T0 + 1000 * k, drone_at(T0 + 1000 * k)))
            .collect();
        s.truth.insert(&batch, (T0 + 45_000) as i64).unwrap();
        for k in 0..40 {
            let t = T0 + 1000 * k;
            // The drone's estimate 1.2 m north of the truth: still inside its
            // association gate (d² 5.76), outside acc_h.
            let mut p = drone_at(t);
            p[1] += 1.2;
            h.on_report(
                "sub-1",
                &s,
                k,
                t,
                &[
                    object(DRONE, t, p, [1.0, 0.0, 0.0]),
                    object(GHOST, t, [500.0, 0.0, 30.0], [0.0; 3]),
                ],
            );
        }
        h.on_end("sub-1", &s);
        let got = texts(&lines);
        let phase = got
            .iter()
            .find(|l| l.starts_with("SENF validation phase="))
            .unwrap();
        assert_eq!(token(phase, "acc_h"), "0/40", "{phase}");
        assert_eq!(token(phase, "verdict"), Verdict::Fail.as_str());
        assert!(got
            .iter()
            .filter(|l| l.starts_with("SENF validation-epoch"))
            .all(|l| token(l, "drone") == DRONE.to_string()));
    }

    #[test]
    fn a_long_phase_is_reported_in_segments_469() {
        let (h, _phase, lines) = hook(log::Level::Info);
        let mut s = stored();
        // One truth sample keeps the subscription validated; the epochs are
        // 1 ms apart, all inside its 600 ms window or settled at the end.
        s.truth.insert(&[(T0, [0.0; 3])], T0 as i64).unwrap();
        for k in 0..=MAX_EPOCHS as u64 {
            h.on_report("sub-1", &s, k, T0 + k, &[]);
        }
        h.on_end("sub-1", &s);
        let got = texts(&lines);
        let phases: Vec<_> = got
            .iter()
            .filter(|l| l.starts_with("SENF validation phase="))
            .collect();
        assert_eq!(phases.len(), 2, "{} lines", got.len());
    }

    /// The hook under Nsenf's lock, through a real tick: reading the phase
    /// and its own state there keeps the lock order.
    #[test]
    fn the_hook_keeps_the_lock_order_under_the_subscriptions_469() {
        let (h, phase, _lines) = hook(log::Level::Info);
        let subs = Mutex::new(());
        let _held = lock_order::lock(&subs, Rank::NsenfSubs);
        let mut s = stored();
        truth_upto(&mut s, 0, T0 + 300);
        report(&h, &s, 0);
        drop(phase);
    }

    #[test]
    #[should_panic(expected = "lock order: Selection taken while holding")]
    fn the_hook_under_the_active_set_panics_469() {
        let (h, phase, _lines) = hook(log::Level::Info);
        let mut s = stored();
        truth_upto(&mut s, 0, T0 + 300);
        let text = Mutex::new(String::new());
        let _set = lock_order::lock(&text, Rank::Selection);
        report(&h, &s, 0);
        drop(phase);
    }

    /// An object sent without `velocity` is not taken as still: its epochs
    /// are unmatched, for their own reason, with the truth they had.
    #[test]
    fn an_object_without_velocity_is_unmatched_for_its_own_reason_469() {
        let (h, _phase, lines) = hook(log::Level::Info);
        let mut s = stored();
        let batch: Vec<_> = (0..35)
            .map(|k| (T0 + 1000 * k, drone_at(T0 + 1000 * k)))
            .collect();
        s.truth.insert(&batch, (T0 + 35_000) as i64).unwrap();
        for k in 0..30 {
            let t = T0 + 1000 * k;
            // A non-finite velocity: object_json leaves `velocity` out.
            let o = object(DRONE, t, drone_at(t), [f64::NAN, 0.0, 0.0]);
            assert!(report::object_json(ORIGIN, &o).get("velocity").is_none());
            h.on_report("sub-1", &s, k, t, &[o]);
        }
        h.on_end("sub-1", &s);
        let got = texts(&lines);
        let phase = got
            .iter()
            .find(|l| l.starts_with("SENF validation phase="))
            .unwrap();
        assert_eq!(
            (
                token(phase, "n"),
                token(phase, "no_velocity"),
                token(phase, "no_truth"),
                token(phase, "no_drone")
            ),
            ("0", "30", "0", "0"),
            "{phase}"
        );
        let epoch = got
            .iter()
            .find(|l| l.starts_with("SENF validation-epoch"))
            .unwrap();
        assert_eq!(token(epoch, "drone"), DRONE.to_string());
        assert_eq!(token(epoch, "truth_t"), rfc3339_ms(T0));
        assert_eq!(token(epoch, "err_h"), "-");
        let mut m = String::new();
        h.render_metrics(&mut m);
        assert!(
            m.contains("senf_validation_unmatched_total{reason=\"no_velocity\"} 30"),
            "{m}"
        );
        assert!(m.contains("senf_validation_epochs_total{kind=\"matched\"} 0"));
        assert!(m.contains("senf_validation_undecodable_total 0"));
    }

    /// nextgsim#451's rolling verdict gets every aligned object of every
    /// settled epoch with truth, the ghost too, once each, keyed by the
    /// object's own time, with no lock of the hook held; an epoch without
    /// truth gives it nothing.
    #[test]
    fn the_epoch_sink_gets_each_aligned_object_once_469() {
        let got: Arc<Mutex<Vec<(u64, u64)>>> = Arc::default();
        let sink: EpochSink = {
            let got = got.clone();
            Arc::new(move |id, t, _m| {
                // Panics in a debug build if the hook's state is held.
                let probe = Mutex::new(());
                drop(lock_order::lock(&probe, Rank::Selection));
                got.lock().unwrap().push((id, t));
            })
        };
        let (h, _phase, _lines) = hook(log::Level::Info);
        let h = h.with_epoch_sink(sink);
        let mut s = stored();
        truth_upto(&mut s, 0, T0 + 300);
        for k in 0..20 {
            report(&h, &s, k);
            truth_upto(&mut s, k, T0 + 1000 * k + 300);
        }
        h.on_end("sub-1", &s);
        let mut keys = got.lock().unwrap().clone();
        assert_eq!(keys.len(), 40, "drone and ghost, 20 epochs");
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), 40, "each once");
        assert!(keys.contains(&(DRONE, T0)) && keys.contains(&(GHOST, T0 + 19_000)));

        // Truth stalls after the first sample: the stale epochs give nothing.
        got.lock().unwrap().clear();
        let mut s = stored();
        truth_upto(&mut s, 0, T0 + 300);
        for k in 0..12 {
            report(&h, &s, k);
        }
        assert_eq!(
            got.lock().unwrap().clone(),
            [(DRONE, T0), (GHOST, T0)],
            "epoch 0 had truth; epoch 1 settled stale without it"
        );
    }

    /// #451's rolling verdict must not wait for the phase's end:
    /// an epoch reaches the epoch sink as soon as truth covering it arrives,
    /// 1.6 s after its report here, mid-phase, before any line.
    #[test]
    fn an_epoch_reaches_the_sink_when_its_truth_arrives_mid_phase_469() {
        let got: Arc<Mutex<Vec<(u64, u64)>>> = Arc::default();
        let sink: EpochSink = {
            let got = got.clone();
            Arc::new(move |id, t, _m| {
                // Under the subscriptions only: the hook's state is released.
                #[cfg(debug_assertions)]
                assert_eq!(lock_order::held(), 1 << Rank::NsenfSubs as u8);
                got.lock().unwrap().push((id, t));
            })
        };
        let (h, _phase, lines) = hook(log::Level::Info);
        let h = h.with_epoch_sink(sink);
        // As in Nsenf::assist: on_truth runs under the subscriptions.
        let subs = Mutex::new(());
        let mut s = stored();
        truth_upto(&mut s, 0, T0 + 300); // truth through T0 + 0.3 s
        report(&h, &s, 0); // at T0: not covered yet (needs T0 + 0.6 s)
        assert!(got.lock().unwrap().is_empty());
        // At T0 + 1.6 s the AF posts through T0 + 1.3 s.
        truth_upto(&mut s, 1, T0 + 1600);
        let held = lock_order::lock(&subs, Rank::NsenfSubs);
        h.on_truth("sub-1", &s, T0 + 1600);
        drop(held);
        assert_eq!(got.lock().unwrap().clone(), [(DRONE, T0), (GHOST, T0)]);
        assert!(texts(&lines).is_empty(), "the phase goes on");
        // Truth for a subscription with no report yet: nothing to settle.
        h.on_truth("sub-2", &s, T0 + 1600);
        assert!(h.state().get("sub-2").is_none());
    }
}
