//! NWDAF Analytics Engine (TS 23.288 §6)
//!
//! Implements analytics computation for:
//! - NF Load (§6.2.4): CPU/memory/session utilization per NF
//! - UE Mobility (§6.7): predicted mobility patterns
//! - QoS Sustainability (§6.9): predicted QoS degradation
//! - Slice Load (§6.10): per-slice resource utilization
//! - Abnormal Behaviour (§6.5): anomaly detection
//!
//! # NF load
//!
//! A load sample is a change of the load the NRF knows, so a value holds until
//! the next sample. Statistics are the time-weighted average and the peak of
//! these values over a period. A prediction is the output of the active
//! `ml_service::InferenceModel` (default: ordinary least-squares over the last
//! samples) for the requested period. Its confidence is what the model says of
//! itself (for the default model the R² of the fit), not a calibrated
//! probability.

use std::collections::HashMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// NF load sample collected from OAM/metrics
#[derive(Debug, Clone)]
pub struct NfLoadSample {
    /// NF type (e.g., "AMF", "SMF")
    pub nf_type: String,
    /// NF instance ID
    pub nf_instance_id: String,
    /// The NF load 0.0–1.0 as the NRF gave it (`NFProfile.load`). It is not a
    /// CPU measurement: this NWDAF has none (#2888).
    pub cpu_usage: f64,
    /// Memory utilization 0.0–1.0
    pub mem_usage: f64,
    /// Active PDU sessions / registrations
    pub active_sessions: u32,
    /// Timestamp (UNIX seconds)
    pub timestamp: u64,
}

impl NfLoadSample {
    pub fn now(nf_type: &str, nf_instance_id: &str, cpu: f64, mem: f64, sessions: u32) -> Self {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_secs();
        Self {
            nf_type: nf_type.into(),
            nf_instance_id: nf_instance_id.into(),
            cpu_usage: cpu.clamp(0.0, 1.0),
            mem_usage: mem.clamp(0.0, 1.0),
            active_sessions: sessions,
            timestamp: ts,
        }
    }
}

/// A period in Unix seconds, inclusive at both ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObservationWindow {
    pub start: u64,
    pub end: u64,
}

impl ObservationWindow {
    pub fn new(start: u64, end: u64) -> Self {
        Self { start, end }
    }

    /// Whether a timestamp falls inside this period.
    #[cfg(feature = "amf-mobility")]
    pub fn contains(&self, timestamp: u64) -> bool {
        timestamp >= self.start && timestamp <= self.end
    }
}

/// The analytics target period of a request: statistics over the past or a
/// prediction for the future, never both (TS 29.520 §4.3.2.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetPeriod {
    Statistics(ObservationWindow),
    Prediction(ObservationWindow),
}

/// The period of the statistics when the consumer gives none: the last five
/// minutes (#2887). TS 23.288 leaves the default to the NWDAF.
pub const DEFAULT_STATISTICS_PERIOD_SECS: u64 = 300;

/// The most steps the model is run ahead for one prediction (#2886).
const MAX_PREDICTION_STEPS: u64 = 12;

/// Cached per-NF-instance profile metadata sourced from NRF
/// NFStatusSubscribe/Notify (TS 29.510 §5.2.2.5/§5.2.2.6). This is the
/// authoritative record of what the NRF last told us about an instance —
/// `nf_status` feeds the emitted `NfLoadLevelInformation.nfStatus` and
/// `last_load` is the base value `profileChanges` `/load` deltas apply to.
#[derive(Debug, Clone, Default)]
pub struct NfProfileMeta {
    /// NF type from the NRF profile (e.g., "AMF")
    pub nf_type: String,
    /// NF status token from the NRF profile ("REGISTERED" / "SUSPENDED" / ...)
    pub nf_status: String,
    /// Last known NFProfile.load (0..=100), when the profile carried one
    pub last_load: Option<u8>,
    /// `nfSetIdList`.
    pub nf_set_ids: Vec<String>,
    /// The S-NSSAIs of `sNssais` and `perPlmnSnssaiList`; empty: "the NF can serve any
    /// S-NSSAI" (TS 29.510 Table 6.1.6.2.2-1).
    pub snssais: Vec<crate::context::SNssai>,
}

/// The attribute of the TS 29.520 `NfStatus` that counts a TS 29.510 `NFStatus` (#2889).
///
/// TS 23.288 Table 6.5.3-1 has the values registered, suspended and undiscoverable where
/// TS 29.520 Table 5.1.6.2.32-1 has registered, unregistered and undiscoverable. So
/// `SUSPENDED` is `statusUnregistered`: it has no attribute of its own, and an NF that is
/// "not operative" is not one in maintenance. An NF in `CANARY_RELEASE` "is registered in
/// NRF, is operative and can be discovered": `statusRegistered`.
///
/// `None` for a value that this NWDAF does not know.
fn status_attribute(nf_status: &str) -> Option<&'static str> {
    match nf_status {
        "REGISTERED" | "CANARY_RELEASE" => Some("statusRegistered"),
        "SUSPENDED" => Some("statusUnregistered"),
        "UNDISCOVERABLE" => Some("statusUndiscoverable"),
        _ => None,
    }
}

/// The load of an NF instance over a period, 0.0–1.0.
#[derive(Debug, Clone)]
pub struct NfLoadAnalytics {
    pub nf_type: String,
    pub nf_instance_id: String,
    /// The time-weighted average over the period.
    pub average: f64,
    /// The highest value in the period.
    pub peak: f64,
    /// The confidence of a prediction; `None` for statistics (TS 29.520 Table
    /// 5.1.6.2.31-1).
    pub confidence: Option<f64>,
}

/// UE mobility prediction entry
#[derive(Debug, Clone)]
pub struct UeMobilityPrediction {
    pub supi: String,
    /// Current serving cell ID
    pub current_cell: u64,
    /// Predicted next cell and probability
    pub predicted_next_cell: Option<u64>,
    pub prediction_probability: f64,
    /// Predicted time-of-move (seconds from now)
    pub predicted_move_in_secs: u64,
}

/// QoS sustainability prediction
#[derive(Debug, Clone)]
pub struct QosSustainabilityPrediction {
    pub supi: String,
    pub pdu_session_id: u8,
    /// Predicted QFI that may degrade
    pub affected_qfi: u8,
    /// Predicted degradation window start (UNIX seconds)
    pub start_time: u64,
    /// Duration of predicted degradation
    pub duration_secs: u32,
    /// Confidence
    pub confidence: f64,
}

/// Abnormal behaviour record
#[derive(Debug, Clone)]
pub struct AbnormalBehaviourRecord {
    pub supi: String,
    /// Anomaly type description
    pub anomaly_type: String,
    /// Anomaly score (0–100)
    pub score: u8,
    pub detected_at: u64,
}

/// NWDAF analytics engine: stores samples and computes analytics
#[derive(Debug, Default)]
pub struct AnalyticsEngine {
    /// NF load samples, keyed by NF instance ID, bounded circular buffer (last 100)
    nf_samples: HashMap<String, Vec<NfLoadSample>>,
    /// Cached NRF profile metadata per NF instance (G2-1: fed by the
    /// Nnrf_NFManagement NFStatusNotify ingestion path)
    nf_meta: HashMap<String, NfProfileMeta>,
    /// Since when each NF instance had which status, as (unix seconds, attribute of
    /// `NfStatus`); the last [`MAX_SAMPLES`] changes (#2889).
    nf_statuses: HashMap<String, Vec<(u64, Option<&'static str>)>>,
    /// UE mobility history: last observed cell per SUPI
    ue_cells: HashMap<String, Vec<(u64, u64)>>, // (cell_id, timestamp)
    /// The TS 29.571 `UserLocation` last reported for each cell id, so a
    /// UE_MOBILITY answer can name the cell the way the AMF did (nextgsim#466).
    /// Kept only while some tracked UE's history names the cell (#1428).
    cell_locations: HashMap<u64, serde_json::Value>,
    /// How many samples across all tracked histories name each cell, so a
    /// cell's location is dropped with its last sample (#1428).
    cell_refs: HashMap<u64, usize>,
    /// The bound on `ue_cells` and its least-recently-reported eviction
    /// (#1428).
    ue_bound: UeBound,
    /// Anomaly scores per SUPI
    anomaly_scores: HashMap<String, Vec<AbnormalBehaviourRecord>>,
    /// Active prediction model for NF_LOAD (issue #26): defaults to the OLS
    /// baseline, swappable via `set_predictor` / NWDAF_PREDICTION_MODEL.
    predictor: crate::ml_service::Predictor,
}

pub(crate) const MAX_SAMPLES: usize = 100;

/// The default bound on the SUPIs whose mobility history is held (#1428),
/// `nwdaf.amf_mobility.max_ues`. At [`MAX_SAMPLES`] 16-byte samples each,
/// about 16 MB of history at the bound.
pub const DEFAULT_MAX_TRACKED_UES: usize = 10_000;

/// The bound on the per-SUPI mobility history (#1428): at most `max` SUPIs; when
/// a report for a new SUPI would exceed it, the SUPI reported least recently is
/// evicted with its history. Recency is the order of reports, not their
/// timestamps, so a report carrying an old `timestamp` cannot keep a UE alive.
#[derive(Debug)]
struct UeBound {
    max: usize,
    /// The next recency stamp.
    next: u64,
    /// Each tracked SUPI's latest stamp.
    stamp: HashMap<String, u64>,
    /// Stamp → SUPI, oldest first.
    order: std::collections::BTreeMap<u64, String>,
    /// SUPIs evicted since start, for `/metrics`.
    evicted: u64,
}

impl Default for UeBound {
    fn default() -> Self {
        Self {
            max: DEFAULT_MAX_TRACKED_UES,
            next: 0,
            stamp: HashMap::new(),
            order: std::collections::BTreeMap::new(),
            evicted: 0,
        }
    }
}

impl UeBound {
    /// Mark `supi` as reported now.
    fn touch(&mut self, supi: &str) {
        let stamp = self.next;
        self.next += 1;
        if let Some(old) = self.stamp.insert(supi.to_string(), stamp) {
            self.order.remove(&old);
        }
        self.order.insert(stamp, supi.to_string());
    }

    fn forget(&mut self, supi: &str) {
        if let Some(stamp) = self.stamp.remove(supi) {
            self.order.remove(&stamp);
        }
    }

    /// The SUPI reported least recently, removed from the bound's books.
    fn pop_oldest(&mut self) -> Option<String> {
        let (_, supi) = self.order.pop_first()?;
        self.stamp.remove(&supi);
        Some(supi)
    }
}

impl AnalyticsEngine {
    pub fn new() -> Self {
        Self::default()
    }

    /// Ingest a new NF load sample
    pub fn ingest_nf_load(&mut self, sample: NfLoadSample) {
        let key = sample.nf_instance_id.clone();
        let buf = self.nf_samples.entry(key).or_default();
        if buf.len() >= MAX_SAMPLES {
            buf.remove(0);
        }
        buf.push(sample);
    }

    /// Swap the active NF_LOAD prediction model (issue #26).
    pub fn set_predictor(&mut self, model: Box<dyn crate::ml_service::InferenceModel>) {
        self.predictor = crate::ml_service::Predictor(model);
    }

    /// Identifier of the active prediction model.
    pub fn predictor_id(&self) -> &str {
        self.predictor.0.model_id()
    }

    /// The active prediction model, so callers can ask what it *is* rather than
    /// only what it predicts — `Nnwdaf_MLModelProvision` needs its linear form
    /// to export a model artefact (issue #109).
    pub fn predictor(&self) -> &dyn crate::ml_service::InferenceModel {
        self.predictor.0.as_ref()
    }

    /// Upsert the cached NRF profile metadata for an NF instance (G2-1).
    pub fn upsert_nf_meta(&mut self, nf_instance_id: &str, meta: NfProfileMeta) {
        self.upsert_nf_meta_at(nf_instance_id, meta, crate::context::unix_now());
    }

    /// [`upsert_nf_meta`](Self::upsert_nf_meta) of a profile that holds from `now`.
    pub fn upsert_nf_meta_at(&mut self, nf_instance_id: &str, meta: NfProfileMeta, now: u64) {
        let status = status_attribute(&meta.nf_status);
        let changes = self
            .nf_statuses
            .entry(nf_instance_id.to_string())
            .or_default();
        if changes.last().map(|(_, held)| *held) != Some(status) {
            if changes.len() >= MAX_SAMPLES {
                changes.remove(0);
            }
            changes.push((now, status));
        }
        self.nf_meta.insert(nf_instance_id.to_string(), meta);
    }

    /// Cached NRF profile metadata for an NF instance, if any.
    pub fn nf_meta(&self, nf_instance_id: &str) -> Option<&NfProfileMeta> {
        self.nf_meta.get(nf_instance_id)
    }

    /// Drop everything known about an NF instance (samples + cached profile
    /// metadata). Called on NF_DEREGISTERED so analytics never report data
    /// for an instance the NRF says is gone (G2-1 fail-closed).
    pub fn remove_nf_instance(&mut self, nf_instance_id: &str) {
        self.nf_samples.remove(nf_instance_id);
        self.nf_meta.remove(nf_instance_id);
        self.nf_statuses.remove(nf_instance_id);
    }

    /// The TS 29.520 `NfStatus` of an NF instance over `period`: the percentage of time per
    /// status (#2889). Without a period it is that of [`nf_load`](Self::nf_load).
    ///
    /// Time in which the status was not known does not count, as for the load. In a
    /// prediction the NF keeps the status it has. `None` when no status is known.
    pub fn nf_status_shares(
        &self,
        nf_instance_id: &str,
        period: Option<TargetPeriod>,
        now: u64,
    ) -> Option<Vec<(&'static str, u64)>> {
        let changes = self.nf_statuses.get(nf_instance_id)?;
        let w = match period {
            Some(TargetPeriod::Statistics(w)) => w,
            Some(TargetPeriod::Prediction(_)) => ObservationWindow::new(now, now),
            None => ObservationWindow::new(now.saturating_sub(DEFAULT_STATISTICS_PERIOD_SECS), now),
        };
        status_shares(changes, w)
    }

    /// All NF instance IDs that currently have at least one load sample,
    /// sorted for deterministic emission order.
    pub fn nf_instance_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self
            .nf_samples
            .iter()
            .filter(|(_, samples)| !samples.is_empty())
            .map(|(id, _)| id.clone())
            .collect();
        ids.sort();
        ids
    }

    /// One-step-ahead backtest of the active predictor over the newest `last`
    /// points of each NF's CPU-load series (nextgsim#468, the AnLF's accuracy
    /// monitoring): `(sum of |prediction - observed|, points)`. Each point is
    /// predicted from the samples before it, exactly as the analytics path
    /// would have predicted it with this model. `only` restricts the backtest
    /// to one NF instance (PR 4: the demo's seeded series), `None` covers all.
    #[cfg(feature = "demo-d441e-model-retrain")]
    pub fn backtest_nf_load(&self, last: usize, only: Option<&str>) -> (f64, usize) {
        let (mut sum, mut n) = (0.0, 0usize);
        for (id, samples) in &self.nf_samples {
            if only.is_some_and(|o| o != id) {
                continue;
            }
            let series: Vec<f64> = samples.iter().map(|s| s.cpu_usage).collect();
            let from = series.len().saturating_sub(last).max(1);
            for t in from..series.len() {
                if let Some((p, _)) = self.predictor.0.predict_series(&series[..t]) {
                    sum += (p - series[t]).abs().clamp(0.0, 1.0);
                    n += 1;
                }
            }
        }
        (sum, n)
    }

    /// The CPU-load series an MTLF retrains on (nextgsim#468 PR 4): that of
    /// `only`, or with `None` the NF instance with the most samples (the lowest
    /// id on a tie). `(instance, values oldest first)`; `None` with no samples.
    #[cfg(feature = "demo-d441e-model-retrain")]
    pub fn nf_load_series(&self, only: Option<&str>) -> Option<(String, Vec<f64>)> {
        let (id, samples) = match only {
            Some(o) => self.nf_samples.get_key_value(o)?,
            None => self
                .nf_samples
                .iter()
                .max_by(|a, b| a.1.len().cmp(&b.1.len()).then_with(|| b.0.cmp(a.0)))?,
        };
        if samples.is_empty() {
            return None;
        }
        Some((id.clone(), samples.iter().map(|s| s.cpu_usage).collect()))
    }

    /// The load of `nf_instance_id` over `period`, or over the last
    /// [`DEFAULT_STATISTICS_PERIOD_SECS`] without one, at the time `now`.
    /// `None` when there is no value for that period.
    pub fn nf_load(
        &self,
        nf_instance_id: &str,
        period: Option<TargetPeriod>,
        now: u64,
    ) -> Option<NfLoadAnalytics> {
        let samples = self.nf_samples.get(nf_instance_id)?;
        let (average, peak, confidence) = match period {
            Some(TargetPeriod::Prediction(w)) => {
                let (average, peak, confidence) = self.predict_load(samples, w, now)?;
                (average, peak, Some(confidence))
            }
            Some(TargetPeriod::Statistics(w)) => {
                let (average, peak) = load_statistics(samples, w)?;
                (average, peak, None)
            }
            None => {
                let start = now.saturating_sub(DEFAULT_STATISTICS_PERIOD_SECS);
                let (average, peak) = load_statistics(samples, ObservationWindow::new(start, now))?;
                (average, peak, None)
            }
        };
        Some(NfLoadAnalytics {
            nf_type: samples.first()?.nf_type.clone(),
            nf_instance_id: nf_instance_id.into(),
            average,
            peak,
            confidence,
        })
    }

    /// The model's load for the future period `w`: average, peak, confidence
    /// (#2886).
    ///
    /// The model looks one value ahead, so it is given the load at even times up
    /// to `now` and run again on its own output until the end of `w`. The time
    /// between two values is the usual time between two samples, or longer so
    /// that [`MAX_PREDICTION_STEPS`] reach the end. The confidence is that of
    /// the first step, the only one that is made from measured values alone.
    ///
    /// `None` when `w` ends further ahead than the samples go back, or when the
    /// model needs more values than there are.
    fn predict_load(
        &self,
        samples: &[NfLoadSample],
        w: ObservationWindow,
        now: u64,
    ) -> Option<(f64, f64, f64)> {
        let first = samples.first()?.timestamp;
        let ahead = w.end.saturating_sub(now).max(1);
        if ahead > now.saturating_sub(first) {
            return None;
        }
        let step = usual_gap(samples)
            .max(ahead.div_ceil(MAX_PREDICTION_STEPS))
            .max(1);
        let mut series: Vec<f64> = (0..MAX_SAMPLES as u64)
            .map_while(|i| now.checked_sub(i * step).filter(|t| *t >= first))
            .filter_map(|t| held_load(samples, t))
            .collect();
        series.reverse();

        // The load as a line through (seconds from now, value).
        let mut line = vec![(0.0, *series.last()?)];
        let mut confidence = None;
        for i in 1..=ahead.div_ceil(step) {
            let (value, c) = self.predictor.0.predict_series(&series)?;
            confidence.get_or_insert(c);
            series.push(value);
            line.push(((i * step) as f64, value));
        }
        let (average, peak) =
            line_statistics(&line, w.start.saturating_sub(now) as f64, ahead as f64);
        Some((average, peak, confidence?))
    }

    /// Records a UE cell update for mobility analytics.
    ///
    /// #1428: at most [`max_tracked_ues`](Self::max_tracked_ues) SUPIs are held.
    /// A report for a new SUPI beyond that evicts the SUPI reported least
    /// recently, with its history, so an `anyUE` LOCATION_REPORT subscription
    /// cannot grow this map for the life of the process.
    pub fn ingest_ue_cell(&mut self, supi: &str, cell_id: u64, timestamp: u64) {
        if !self.ue_cells.contains_key(supi) {
            while self.ue_cells.len() >= self.ue_bound.max {
                let Some(oldest) = self.ue_bound.pop_oldest() else {
                    break;
                };
                if let Some(history) = self.ue_cells.remove(&oldest) {
                    for (cell, _) in history {
                        self.release_cell(cell);
                    }
                    self.ue_bound.evicted += 1;
                }
            }
        }
        self.ue_bound.touch(supi);
        let buf = self.ue_cells.entry(supi.into()).or_default();
        let dropped = if buf.len() >= MAX_SAMPLES {
            Some(buf.remove(0).0)
        } else {
            None
        };
        buf.push((cell_id, timestamp));
        *self.cell_refs.entry(cell_id).or_default() += 1;
        if let Some(cell) = dropped {
            self.release_cell(cell);
        }
    }

    /// Delete the mobility history of `supi` (#2893).
    pub fn forget_ue(&mut self, supi: &str) {
        self.ue_bound.forget(supi);
        for (cell, _) in self.ue_cells.remove(supi).unwrap_or_default() {
            self.release_cell(cell);
        }
    }

    /// One sample naming `cell` is gone; forget the cell's location with its
    /// last sample (#1428).
    fn release_cell(&mut self, cell: u64) {
        if let Some(n) = self.cell_refs.get_mut(&cell) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.cell_refs.remove(&cell);
                self.cell_locations.remove(&cell);
            }
        }
    }

    /// Bound the SUPIs whose mobility history is held (#1428,
    /// `nwdaf.amf_mobility.max_ues`; at least 1). Lowering it evicts at the next
    /// report for a new SUPI.
    pub fn set_max_tracked_ues(&mut self, max: usize) {
        self.ue_bound.max = max.max(1);
    }

    /// The bound set by [`set_max_tracked_ues`](Self::set_max_tracked_ues).
    pub fn max_tracked_ues(&self) -> usize {
        self.ue_bound.max
    }

    /// The SUPIs whose mobility history is held now.
    pub fn tracked_ue_count(&self) -> usize {
        self.ue_cells.len()
    }

    /// The cells whose `UserLocation` is held now.
    pub fn tracked_cell_count(&self) -> usize {
        self.cell_locations.len()
    }

    /// SUPIs evicted by the bound since start.
    pub fn evicted_ue_count(&self) -> u64 {
        self.ue_bound.evicted
    }

    /// Records a UE location reported by the AMF (nextgsim#466): the cell goes
    /// into the history [`ingest_ue_cell`](Self::ingest_ue_cell) keeps, and `loc`
    /// (the report's TS 29.571 `UserLocation`) is kept per cell so the answer can
    /// carry it back verbatim.
    pub fn ingest_ue_location(
        &mut self,
        supi: &str,
        cell_id: u64,
        loc: serde_json::Value,
        timestamp: u64,
    ) {
        self.ingest_ue_cell(supi, cell_id, timestamp);
        self.cell_locations.insert(cell_id, loc);
    }

    /// The `(cell_id, unix seconds)` history of `supi`, oldest first.
    pub fn ue_cell_history(&self, supi: &str) -> Option<&[(u64, u64)]> {
        self.ue_cells
            .get(supi)
            .map(Vec::as_slice)
            .filter(|h| !h.is_empty())
    }

    /// The `UserLocation` last reported for `cell_id`.
    pub fn cell_location(&self, cell_id: u64) -> Option<&serde_json::Value> {
        self.cell_locations.get(&cell_id)
    }

    /// Predicts a UE's next cell from its cell history: the cell it moved to most
    /// often from the cell it is in now. Only the transitions out of the current
    /// cell count (a first-order transition count over the held history), not how
    /// often each cell was visited.
    ///
    /// #2332: only a change of cell is a transition. Two consecutive reports from
    /// the same cell (a UE reporting again without moving) count for nothing, so
    /// the prediction is the most likely *different* next cell, never the current
    /// one: what its consumers want (the D440C paging target after the last cell,
    /// the D441C handover target). A UE seen in one cell only has no prediction.
    ///
    /// #2328: a tie goes to the candidate whose latest transition out of the
    /// current cell is the most recent in the history (report order). The answer
    /// depends on the history alone; before, it followed `HashMap` iteration
    /// order, which differs from one process (and one map) to the next.
    ///
    /// `prediction_probability` is the predicted cell's share of the transitions
    /// out of the current cell to another cell. With none yet, `predicted_next_cell`
    /// is `None` and the probability 0.
    pub fn predict_mobility(&self, supi: &str) -> Option<UeMobilityPrediction> {
        let history = self.ue_cells.get(supi)?;
        let current_cell = history.last()?.0;

        // Per candidate next cell: the transitions into it from the current cell,
        // and the history index of the latest one.
        let mut next_counts: HashMap<u64, (u32, usize)> = HashMap::new();
        for (i, step) in history.windows(2).enumerate() {
            if step[0].0 == current_cell && step[1].0 != current_cell {
                let (count, latest) = next_counts.entry(step[1].0).or_default();
                *count += 1;
                *latest = i;
            }
        }

        // Most transitions, then the most recent one. No two candidates share a
        // latest index, so the key is unique and the map's order cannot matter.
        let (next_cell, count) = next_counts
            .iter()
            .max_by_key(|(_, &(count, latest))| (count, latest))
            .map(|(&cell, &(count, _))| (Some(cell), count))
            .unwrap_or((None, 0));

        let total = next_counts.values().map(|&(n, _)| n).sum::<u32>().max(1);
        let probability = count as f64 / total as f64;

        Some(UeMobilityPrediction {
            supi: supi.into(),
            current_cell,
            predicted_next_cell: next_cell,
            prediction_probability: probability,
            predicted_move_in_secs: 30,
        })
    }

    /// Records an anomaly for a UE
    pub fn record_anomaly(&mut self, record: AbnormalBehaviourRecord) {
        let buf = self.anomaly_scores.entry(record.supi.clone()).or_default();
        if buf.len() >= 20 {
            buf.remove(0);
        }
        buf.push(record);
    }

    /// Returns recent anomaly records for a UE
    pub fn get_anomalies(&self, supi: &str) -> &[AbnormalBehaviourRecord] {
        self.anomaly_scores
            .get(supi)
            .map(|v| v.as_slice())
            .unwrap_or(&[])
    }
}

/// The percentage of `w` that each status held, from 1 to 100 and 100 together. A status
/// that held for less than half a percent has 1, one that did not hold is left out.
fn status_shares(
    changes: &[(u64, Option<&'static str>)],
    w: ObservationWindow,
) -> Option<Vec<(&'static str, u64)>> {
    let mut held: Vec<(&'static str, u64)> = Vec::new();
    for (i, (since, status)) in changes.iter().enumerate() {
        let until = changes.get(i + 1).map_or(w.end, |next| next.0.min(w.end));
        let secs = until.saturating_sub((*since).max(w.start));
        let Some(status) = status.filter(|_| secs > 0) else {
            continue;
        };
        match held.iter_mut().find(|(name, _)| *name == status) {
            Some((_, sum)) => *sum += secs,
            None => held.push((status, secs)),
        }
    }
    let total: u64 = held.iter().map(|(_, secs)| secs).sum();
    if total == 0 {
        // No time to share: the status at the end is all there is.
        let last = changes.iter().rev().find(|(since, _)| *since <= w.end)?;
        return Some(vec![(last.1?, 100)]);
    }
    // The longest one gets what the others leave, so that rounding keeps the sum at 100.
    held.sort_by_key(|(_, secs)| std::cmp::Reverse(*secs));
    let mut left = 100;
    for (_, share) in held.iter_mut().skip(1) {
        *share = ((*share * 100 + total / 2) / total).max(1);
        left -= *share;
    }
    held[0].1 = left;
    Some(held)
}

/// The load that held at `t`: that of the last sample not after it.
fn held_load(samples: &[NfLoadSample], t: u64) -> Option<f64> {
    samples
        .iter()
        .rev()
        .find(|s| s.timestamp <= t)
        .map(|s| s.cpu_usage)
}

/// The time-weighted average and the peak of the load in `w` (#2887). The value
/// that held at the start counts from the start; before the first sample nothing
/// is known, so that time does not count. `None` when no value held in `w`.
fn load_statistics(samples: &[NfLoadSample], w: ObservationWindow) -> Option<(f64, f64)> {
    let mut at = w.start;
    let mut held = held_load(samples, w.start);
    let (mut sum, mut secs) = (0.0, 0u64);
    let mut peak = held;
    for s in samples
        .iter()
        .filter(|s| s.timestamp > w.start && s.timestamp <= w.end)
    {
        if let Some(value) = held {
            let held_for = s.timestamp.saturating_sub(at);
            sum += value * held_for as f64;
            secs += held_for;
        }
        at = at.max(s.timestamp);
        held = Some(s.cpu_usage);
        peak = Some(peak.unwrap_or(0.0).max(s.cpu_usage));
    }
    let last = held?;
    let rest = w.end.saturating_sub(at);
    sum += last * rest as f64;
    secs += rest;
    let average = if secs == 0 { last } else { sum / secs as f64 };
    Some((average, peak?))
}

/// The median time between the latest samples, 0 with fewer than two.
fn usual_gap(samples: &[NfLoadSample]) -> u64 {
    let latest = &samples[samples.len().saturating_sub(6)..];
    let mut gaps: Vec<u64> = latest
        .windows(2)
        .map(|p| p[1].timestamp.saturating_sub(p[0].timestamp))
        .collect();
    gaps.sort_unstable();
    gaps.get(gaps.len() / 2).copied().unwrap_or(0)
}

/// The average and the peak, between `from` and `to`, of the line through
/// `points` (at least one, ascending in time).
fn line_statistics(points: &[(f64, f64)], from: f64, to: f64) -> (f64, f64) {
    let at = |t: f64| {
        points
            .windows(2)
            .find(|p| t <= p[1].0)
            .map_or(points[points.len() - 1].1, |p| {
                let ((t0, v0), (t1, v1)) = (p[0], p[1]);
                v0 + (v1 - v0) * (t - t0) / (t1 - t0)
            })
    };
    let mut part = vec![(from, at(from))];
    part.extend(points.iter().filter(|(t, _)| *t > from && *t < to));
    part.push((to, at(to)));
    let peak = part.iter().map(|(_, v)| *v).fold(0.0, f64::max);
    if to <= from {
        return (at(to), peak);
    }
    let area: f64 = part
        .windows(2)
        .map(|p| (p[1].0 - p[0].0) * (p[0].1 + p[1].1) / 2.0)
        .sum();
    (area / (to - from), peak)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The time the tests take as now.
    const NOW: u64 = 1_000_000;

    /// An engine with one AMF that had these loads (percent) at these seconds
    /// before [`NOW`].
    fn engine_with(loads: &[(u64, u32)]) -> AnalyticsEngine {
        let mut engine = AnalyticsEngine::new();
        for (ago, load) in loads {
            engine.ingest_nf_load(NfLoadSample {
                nf_type: "AMF".into(),
                nf_instance_id: "amf-01".into(),
                cpu_usage: f64::from(*load) / 100.0,
                mem_usage: 0.0,
                active_sessions: 0,
                timestamp: NOW - ago,
            });
        }
        engine
    }

    fn past(from: u64, to: u64) -> Option<TargetPeriod> {
        Some(TargetPeriod::Statistics(ObservationWindow::new(
            NOW - from,
            NOW - to,
        )))
    }

    fn next(from: u64, to: u64) -> Option<TargetPeriod> {
        Some(TargetPeriod::Prediction(ObservationWindow::new(
            NOW + from,
            NOW + to,
        )))
    }

    fn percent(v: f64) -> u32 {
        (v * 100.0).round() as u32
    }

    /// Average and peak in percent.
    fn load(engine: &AnalyticsEngine, period: Option<TargetPeriod>) -> Option<(u32, u32)> {
        let r = engine.nf_load("amf-01", period, NOW)?;
        Some((percent(r.average), percent(r.peak)))
    }

    /// The example of #2887: 90 for an hour, then 10, 12, 10 within 15 s.
    #[test]
    fn the_average_is_weighted_with_the_time_a_load_held() {
        let engine = engine_with(&[(3615, 90), (15, 10), (10, 12), (5, 10)]);
        assert_eq!(load(&engine, past(3615, 0)), Some((90, 90)));
        assert_eq!(load(&engine, past(15, 0)), Some((11, 12)));
    }

    #[test]
    fn a_period_without_a_change_has_the_load_that_held() {
        let engine = engine_with(&[(5000, 40), (1000, 70)]);
        assert_eq!(load(&engine, past(3000, 2000)), Some((40, 40)));
        assert_eq!(load(&engine, past(500, 400)), Some((70, 70)));
        // The peak includes the value at the start of the period.
        let engine = engine_with(&[(5000, 80), (1000, 20)]);
        assert_eq!(load(&engine, past(1100, 0)), Some((25, 80)));
        // A point in time.
        assert_eq!(load(&engine, past(2000, 2000)), Some((80, 80)));
    }

    #[test]
    fn nothing_is_known_before_the_first_sample() {
        let engine = engine_with(&[(100, 40)]);
        assert_eq!(load(&engine, past(300, 101)), None);
        // The unknown part of a period does not count as load 0.
        assert_eq!(load(&engine, past(300, 50)), Some((40, 40)));
        assert_eq!(load(&engine, past(300, 100)), Some((40, 40)));
        assert!(engine.nf_load("smf-01", None, NOW).is_none());
    }

    #[test]
    fn without_a_period_the_last_five_minutes_count() {
        let engine = engine_with(&[(90_000, 100), (80_000, 30)]);
        assert_eq!(load(&engine, None), Some((30, 30)));
        let engine = engine_with(&[(90_000, 100), (150, 30)]);
        assert_eq!(load(&engine, None), Some((65, 100)));
    }

    /// #2886: with a load that rises from 10 to 90 the consumer read 50.
    #[test]
    fn a_prediction_follows_the_rise_of_the_load() {
        let engine = engine_with(&[(240, 10), (180, 30), (120, 50), (60, 70), (0, 90)]);
        let r = engine.nf_load("amf-01", next(0, 60), NOW).expect("load");
        // The line goes from 90 now to 100 (110, limited) in a minute.
        assert_eq!((percent(r.average), percent(r.peak)), (95, 100));
        assert!(r.confidence.expect("a prediction has a confidence") > 0.99);
        let past = engine.nf_load("amf-01", past(240, 0), NOW).expect("load");
        assert!(past.average < r.average);
        assert!(past.confidence.is_none(), "statistics have none");
    }

    /// The value is that of the requested period, not of the next sample.
    #[test]
    fn a_later_period_has_a_later_value() {
        let engine = engine_with(&[(240, 10), (180, 20), (120, 30), (60, 40), (0, 50)]);
        assert_eq!(load(&engine, next(0, 60)), Some((55, 60)));
        assert_eq!(load(&engine, next(60, 120)), Some((65, 70)));
        assert_eq!(load(&engine, next(180, 240)), Some((85, 90)));
        // A point in time.
        assert_eq!(load(&engine, next(90, 90)), Some((65, 65)));
        // A falling load ends at 0.
        let engine = engine_with(&[(240, 60), (180, 45), (120, 30), (60, 15), (0, 0)]);
        assert_eq!(load(&engine, next(60, 120)), Some((0, 0)));
    }

    #[test]
    fn a_load_that_does_not_change_is_predicted_to_stay() {
        let engine = engine_with(&[(7200, 42)]);
        assert_eq!(load(&engine, next(0, 3600)), Some((42, 42)));
        // A rise that ended an hour ago does not go on.
        let engine = engine_with(&[(3630, 10), (3615, 30), (3600, 50)]);
        assert_eq!(load(&engine, next(0, 600)), Some((50, 50)));
    }

    #[test]
    fn nothing_is_predicted_further_ahead_than_the_samples_go_back() {
        let engine = engine_with(&[(600, 40), (300, 50)]);
        assert!(load(&engine, next(0, 600)).is_some());
        assert_eq!(load(&engine, next(0, 601)), None);
        assert_eq!(load(&engine_with(&[(0, 40)]), next(0, 60)), None);
        let max = Some(TargetPeriod::Prediction(ObservationWindow::new(
            NOW,
            u64::MAX,
        )));
        assert_eq!(load(&engine, max), None);
    }

    #[test]
    fn test_mobility_prediction() {
        let mut engine = AnalyticsEngine::new();
        let supi = "imsi-001011234567890";
        // UE visits: cell 1 → 2 → 1 → 2 → 1 → 2
        for i in 0..6u64 {
            engine.ingest_ue_cell(supi, if i % 2 == 0 { 1 } else { 2 }, i * 30);
        }
        let pred = engine.predict_mobility(supi).unwrap();
        assert_eq!(pred.current_cell, 2); // last cell is 2
                                          // From cell 2, most transitions go to cell 1
        assert_eq!(pred.predicted_next_cell, Some(1));
    }

    /// #2328: a tie between candidate next cells goes to the most recent
    /// transition out of the current cell, the same way on every call. Each call
    /// builds a fresh `HashMap` (a fresh `RandomState`), and 49 tied candidates
    /// give its iteration order room to differ, so a pick that followed the map
    /// would not come out the same 200 times.
    ///
    /// REVERT-VERIFIED: with the code before #2328 (the tie left to `max_by_key`
    /// over the map's order), this fails at "49 cells tied at one transition each"
    /// (cell 21, 23 or 48 in three runs); ranking by recency alone, at "7 moved
    /// last of the two".
    #[test]
    fn a_tie_between_next_cells_goes_to_the_most_recent_transition_2328() {
        let predict = |cells: &[u64]| {
            let mut engine = AnalyticsEngine::new();
            for (t, &cell) in cells.iter().enumerate() {
                engine.ingest_ue_cell("imsi-001010000002328", cell, t as u64);
            }
            engine
                .predict_mobility("imsi-001010000002328")
                .expect("a history is held")
        };

        // From cell 1000 to each of 49 cells once, in order, back to 1000 each
        // time: the last of them is the most recent.
        let current = 1000;
        let mut tied = Vec::new();
        for next in 1..=49 {
            tied.extend([current, next]);
        }
        tied.push(current);
        for _ in 0..200 {
            let pred = predict(&tied);
            assert_eq!(
                pred.predicted_next_cell,
                Some(49),
                "49 cells tied at one transition each"
            );
            assert!((pred.prediction_probability - 1.0 / 49.0).abs() < 1e-12);
        }

        // The issue's example: B→A, then B→C, now in B. C is the more recent.
        let (a, b, c) = (0xA, 0xB, 0xC);
        for _ in 0..200 {
            let pred = predict(&[b, a, b, c, b]);
            assert_eq!(
                (pred.current_cell, pred.predicted_next_cell),
                (b, Some(c)),
                "the issue's B→A, B→C example"
            );
            assert_eq!(pred.prediction_probability, 0.5);
        }

        // The count comes first: 7 and 8 have two transitions each, 9 only one,
        // though 9's is the most recent of all. Of 7 and 8, the one that moved
        // last wins.
        for _ in 0..200 {
            let pred = predict(&[5, 7, 5, 8, 5, 8, 5, 7, 5, 9, 5]);
            assert_eq!(pred.predicted_next_cell, Some(7), "7 moved last of the two");
            let pred = predict(&[5, 7, 5, 8, 5, 7, 5, 8, 5, 9, 5]);
            assert_eq!(pred.predicted_next_cell, Some(8), "8 moved last of the two");
            assert_eq!(pred.prediction_probability, 0.4);
        }
    }

    /// #2332: a repeated report from the same cell is no transition. The
    /// prediction is the most likely different next cell, so a UE that reports
    /// again without moving does not predict "stays", and the repeats do not
    /// dilute the probability or win a #2328 tie by recency.
    ///
    /// REVERT-VERIFIED: counting self-transitions again, this fails at "the last
    /// two reports are from B" (the answer is B itself).
    #[test]
    fn a_repeated_report_is_no_transition_2332() {
        let predict = |cells: &[u64]| {
            let mut engine = AnalyticsEngine::new();
            for (t, &cell) in cells.iter().enumerate() {
                engine.ingest_ue_cell("imsi-001010000002332", cell, t as u64);
            }
            engine
                .predict_mobility("imsi-001010000002332")
                .expect("a history is held")
        };
        let (a, b, c) = (0xA, 0xB, 0xC);

        // The issue's case: B to A once, B to C once, then B reported twice. B→B
        // was the most recent "transition" and won the tie; now A and C tie and C,
        // the more recent move, wins.
        let pred = predict(&[b, a, b, c, b, b]);
        assert_eq!(
            (pred.current_cell, pred.predicted_next_cell),
            (b, Some(c)),
            "the last two reports are from B"
        );
        assert_eq!(pred.prediction_probability, 0.5);

        // Repeats anywhere in the history: B→B→B→A counts once, B→C once, and the
        // three B→B pairs neither win nor dilute. A is two moves out of three.
        let pred = predict(&[b, b, b, a, b, c, b, b, a, a, b, b]);
        assert_eq!(pred.predicted_next_cell, Some(a));
        assert!((pred.prediction_probability - 2.0 / 3.0).abs() < 1e-12);

        // A UE that never left its cell has no next cell to predict.
        let pred = predict(&[b, b, b, b]);
        assert_eq!((pred.current_cell, pred.predicted_next_cell), (b, None));
        assert_eq!(pred.prediction_probability, 0.0);
        let pred = predict(&[b]);
        assert_eq!(pred.predicted_next_cell, None);

        // Never the current cell, whatever the history.
        for history in [
            &[a, a, b, b, a, a][..],
            &[c, b, c, c, c],
            &[a, b, a, b, b, b, b, b, b, b, b],
        ] {
            let pred = predict(history);
            assert_ne!(
                pred.predicted_next_cell,
                Some(pred.current_cell),
                "{history:?}"
            );
            assert!(pred.predicted_next_cell.is_some(), "{history:?}");
        }
    }

    /// #1428: past the bound, the SUPI reported least recently is evicted with
    /// its history; the newest, and a UE reported again since, are still held.
    #[test]
    fn the_least_recently_reported_ue_is_evicted_past_the_bound() {
        let mut engine = AnalyticsEngine::new();
        assert_eq!(engine.max_tracked_ues(), DEFAULT_MAX_TRACKED_UES);
        engine.set_max_tracked_ues(3);
        let loc = |c: u64| serde_json::json!({ "nrLocation": { "ncgi": { "nrCellId": c } } });
        engine.ingest_ue_location("imsi-1", 10, loc(10), 1);
        engine.ingest_ue_location("imsi-2", 20, loc(20), 2);
        engine.ingest_ue_location("imsi-3", 30, loc(30), 3);
        // imsi-1 reports again, so imsi-2 is now the least recent. Its report
        // carries an older timestamp: recency is report order, not timestamps.
        engine.ingest_ue_location("imsi-1", 11, loc(11), 0);
        engine.ingest_ue_location("imsi-4", 40, loc(40), 4);

        assert_eq!(engine.tracked_ue_count(), 3);
        assert_eq!(engine.evicted_ue_count(), 1);
        assert!(engine.ue_cell_history("imsi-2").is_none(), "evicted");
        assert_eq!(engine.ue_cell_history("imsi-4"), Some(&[(40, 4)][..]));
        assert_eq!(
            engine.ue_cell_history("imsi-1"),
            Some(&[(10, 1), (11, 0)][..])
        );
        assert!(engine.ue_cell_history("imsi-3").is_some());
        // imsi-2's only cell went with it; the others are still named.
        assert!(engine.cell_location(20).is_none());
        assert_eq!(engine.cell_location(40), Some(&loc(40)));
        assert_eq!(engine.tracked_cell_count(), 4);

        // A UE already held never evicts another.
        for t in 5..10 {
            engine.ingest_ue_cell("imsi-4", 40, t);
        }
        assert_eq!(engine.evicted_ue_count(), 1);
    }

    /// #1428: a cell's location is dropped with the last sample that names it,
    /// including a sample rolled out of a full per-SUPI history.
    #[test]
    fn a_cell_location_goes_with_its_last_sample() {
        let mut engine = AnalyticsEngine::new();
        let loc = serde_json::json!({ "nrLocation": { "ncgi": { "nrCellId": "7" } } });
        engine.ingest_ue_location("imsi-a", 7, loc.clone(), 0);
        engine.ingest_ue_location("imsi-b", 7, loc.clone(), 0);
        for t in 1..=MAX_SAMPLES as u64 {
            engine.ingest_ue_cell("imsi-a", 8, t);
        }
        assert_eq!(engine.cell_location(7), Some(&loc), "imsi-b still names 7");
        for t in 1..=MAX_SAMPLES as u64 {
            engine.ingest_ue_cell("imsi-b", 8, t);
        }
        assert!(engine.cell_location(7).is_none(), "no history names 7");
        assert_eq!(
            engine.ue_cell_history("imsi-a").map(<[_]>::len),
            Some(MAX_SAMPLES)
        );
    }

    #[test]
    fn test_anomaly_recording() {
        let mut engine = AnalyticsEngine::new();
        let supi = "imsi-001011234567890";
        engine.record_anomaly(AbnormalBehaviourRecord {
            supi: supi.into(),
            anomaly_type: "UNEXPECTED_LOCATION".into(),
            score: 75,
            detected_at: 1000,
        });
        let records = engine.get_anomalies(supi);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].score, 75);
    }

    #[test]
    fn test_samples_bounded() {
        let mut engine = AnalyticsEngine::new();
        for _ in 0..150 {
            engine.ingest_nf_load(NfLoadSample::now("SMF", "smf-01", 0.5, 0.5, 0));
        }
        assert!(engine.nf_samples["smf-01"].len() <= MAX_SAMPLES);
    }
}

#[cfg(test)]
mod inference_wiring_tests {
    use super::*;

    /// A model that always says 87 % and needs `0` values.
    struct FixedModel(usize);
    impl crate::ml_service::InferenceModel for FixedModel {
        fn model_id(&self) -> &str {
            "fixed-test"
        }
        fn predict_series(&self, series: &[f64]) -> Option<(f64, f64)> {
            (series.len() >= self.0).then_some((0.87, 0.42))
        }
    }

    /// #26, #2886: the active model decides the prediction, and only that.
    #[test]
    fn a_prediction_comes_from_the_active_model() {
        let now = 10_000;
        let mut engine = AnalyticsEngine::new();
        for i in 0..6u32 {
            engine.ingest_nf_load(NfLoadSample {
                nf_type: "AMF".into(),
                nf_instance_id: "amf-01".into(),
                cpu_usage: 0.1 + 0.05 * f64::from(i),
                mem_usage: 0.0,
                active_sessions: 0,
                timestamp: now - 60 * u64::from(5 - i),
            });
        }
        let future = Some(TargetPeriod::Prediction(ObservationWindow::new(
            now + 60,
            now + 120,
        )));
        let of = |engine: &AnalyticsEngine, period| engine.nf_load("amf-01", period, now);
        assert_eq!(engine.predictor_id(), "ols-linear");
        let default = of(&engine, future).expect("prediction");
        let statistics = of(&engine, None).expect("statistics");
        assert!((default.average - 0.425).abs() < 1e-9);

        engine.set_predictor(Box::new(FixedModel(6)));
        let r = of(&engine, future).expect("prediction");
        assert!((r.average - 0.87).abs() < 1e-9);
        assert!((r.peak - 0.87).abs() < 1e-9);
        assert_eq!(r.confidence, Some(0.42));
        let same = of(&engine, None).expect("statistics");
        assert_eq!(same.average, statistics.average);
        assert_eq!(same.confidence, None);

        // A model that needs more values than there are gives no answer.
        engine.set_predictor(Box::new(FixedModel(7)));
        assert!(of(&engine, future).is_none());
    }
}
