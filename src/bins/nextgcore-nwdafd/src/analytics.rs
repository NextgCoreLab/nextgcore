//! NWDAF Analytics Engine (TS 23.288 §6)
//!
//! Implements analytics computation for:
//! - NF Load (§6.2.4): CPU/memory/session utilization per NF
//! - UE Mobility (§6.7): predicted mobility patterns
//! - QoS Sustainability (§6.9): predicted QoS degradation
//! - Slice Load (§6.10): per-slice resource utilization
//! - Abnormal Behaviour (§6.5): anomaly detection
//!
//! # OPERATIONAL ALGORITHM
//!
//! **NF_LOAD prediction is routed through the pluggable
//! `ml_service::InferenceModel` (issue #26); the default model is ordinary
//! least-squares linear regression on the last N samples, and the other
//! analytics in this module use the same OLS approach inline.** The `confidence` field is the regression R² (the
//! fraction of variance the linear fit explains, nwafd-10) — it reflects how
//! well the predictor fits the observed data, NOT trained-model accuracy. No ML
//! model is used. When `Nnwdaf_MLModelProvision` models are integrated, the
//! prediction path should switch to model-accuracy metrics (TS 23.288 §6.14).

use std::collections::HashMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// NF load sample collected from OAM/metrics
#[derive(Debug, Clone)]
pub struct NfLoadSample {
    /// NF type (e.g., "AMF", "SMF")
    pub nf_type: String,
    /// NF instance ID
    pub nf_instance_id: String,
    /// CPU utilization 0.0–1.0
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

/// A closed observation window in Unix seconds, inclusive at both ends.
///
/// Issue #171: TS 29.520 NOTE 7 on `AnalyticsData` — when the requested
/// analytics target period (`ana-req.startTs`/`endTs`) refers to the PAST, the
/// reported analytics are *statistics over that period*, so the samples they are
/// computed from must come from that period and no other. Without this, a
/// request for statistics over last Tuesday is answered with today's numbers
/// carrying last Tuesday's `start`/`expiry` — a fabricated label on real data.
///
/// A *future* target period is deliberately NOT expressed as a window: a
/// prediction is computed *from* past samples, so restricting the input to the
/// prediction interval would leave nothing to predict from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObservationWindow {
    /// Earliest sample timestamp to consider (inclusive).
    pub start: u64,
    /// Latest sample timestamp to consider (inclusive).
    pub end: u64,
}

impl ObservationWindow {
    pub fn new(start: u64, end: u64) -> Self {
        Self { start, end }
    }

    /// Whether a sample timestamp falls inside this window.
    pub fn contains(&self, timestamp: u64) -> bool {
        timestamp >= self.start && timestamp <= self.end
    }
}

/// Cached per-NF-instance profile metadata sourced from NRF
/// NFStatusSubscribe/Notify (TS 29.510 §5.2.2.5/§5.2.2.6). This is the
/// authoritative record of what the NRF last told us about an instance —
/// `nf_status` feeds the emitted `NfLoadLevelInformation.nfStatus` and
/// `last_load` is the base value `profileChanges` `/load` deltas apply to.
#[derive(Debug, Clone)]
pub struct NfProfileMeta {
    /// NF type from the NRF profile (e.g., "AMF")
    pub nf_type: String,
    /// NF status token from the NRF profile ("REGISTERED" / "SUSPENDED" / ...)
    pub nf_status: String,
    /// Last known NFProfile.load (0..=100), when the profile carried one
    pub last_load: Option<u8>,
}

/// NF load analytics report
#[derive(Debug, Clone)]
pub struct NfLoadAnalytics {
    pub nf_type: String,
    pub nf_instance_id: String,
    /// Mean CPU load over the observation window
    pub mean_cpu: f64,
    /// Peak CPU over the window
    pub peak_cpu: f64,
    /// Predicted load at next interval (simple linear projection)
    pub predicted_load: f64,
    /// Confidence (0.0–1.0)
    pub confidence: f64,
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

    /// Compute NF load analytics for a given instance.
    ///
    /// OPERATIONAL ALGORITHM: ordinary least-squares linear regression over the
    /// last N samples (up to 5). `predicted_load` is the fitted value projected
    /// one step ahead, clamped to [0, 1].
    ///
    /// `predicted_load` and `confidence` are produced by the active
    /// `ml_service::InferenceModel` (issue #26). The default model is the OLS
    /// baseline whose confidence (nwafd-10) is the regression **R²** — the
    /// fraction of the window's CPU variance explained by the linear fit,
    /// clamped to [0, 1] — byte-identical to the math this method previously
    /// inlined. HONESTY NOTE: the baselines are statistical predictors, NOT
    /// trained ML models; the feature-gated `onnx-model` backend loads real
    /// (linear) model files, and each model documents its own confidence
    /// semantics (TS 23.288 §6.14).
    pub fn compute_nf_load(&self, nf_instance_id: &str) -> Option<NfLoadAnalytics> {
        self.compute_nf_load_in_window(nf_instance_id, None)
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

    /// Compute NF load analytics from the samples inside `window` only
    /// (issue #171).
    ///
    /// `None` considers every stored sample and is exactly
    /// [`compute_nf_load`](Self::compute_nf_load). A `Some(window)` restricts the
    /// input to samples observed inside it, so a request for statistics over a
    /// past analytics target period is answered from *that* period's data — and
    /// returns `None` when the window holds no sample, which is what lets the
    /// AnalyticsInfo handler distinguish "no data for the requested period"
    /// (`500 UNAVAILABLE_DATA`, TS 29.520 §4.3.2.2.2) from "no data at all".
    pub fn compute_nf_load_in_window(
        &self,
        nf_instance_id: &str,
        window: Option<ObservationWindow>,
    ) -> Option<NfLoadAnalytics> {
        let samples = self.nf_samples.get(nf_instance_id)?;
        let windowed: Vec<&NfLoadSample> = match window {
            Some(w) => samples.iter().filter(|s| w.contains(s.timestamp)).collect(),
            None => samples.iter().collect(),
        };
        if windowed.is_empty() {
            return None;
        }
        let mean_cpu = windowed.iter().map(|s| s.cpu_usage).sum::<f64>() / windowed.len() as f64;
        let peak_cpu = windowed.iter().map(|s| s.cpu_usage).fold(0.0f64, f64::max);

        // Issue #26: route the prediction through the active inference model
        // (default: the OLS baseline, byte-identical to the formerly inline
        // least-squares fit). A model that declines (window too short) falls
        // back to (mean, no-confidence), preserving the pre-#26 contract.
        let values: Vec<f64> = windowed.iter().map(|s| s.cpu_usage).collect();
        let (predicted_load, confidence) = self
            .predictor
            .0
            .predict_series(&values)
            .unwrap_or((mean_cpu, 0.0));

        Some(NfLoadAnalytics {
            nf_type: windowed[0].nf_type.clone(),
            nf_instance_id: nf_instance_id.into(),
            mean_cpu,
            peak_cpu,
            predicted_load,
            confidence,
        })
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_nf_load_analytics() {
        let mut engine = AnalyticsEngine::new();
        for i in 0..10 {
            let sample =
                NfLoadSample::now("AMF", "amf-01", 0.3 + i as f64 * 0.05, 0.4, 100 + i * 10);
            engine.ingest_nf_load(sample);
        }
        let analytics = engine.compute_nf_load("amf-01").unwrap();
        assert!(analytics.mean_cpu > 0.3);
        assert!(analytics.peak_cpu <= 1.0);
        assert!(analytics.confidence > 0.0);
    }

    /// nwafd-10: confidence is the regression R² — high for a clean linear
    /// trend, much lower for noisy zig-zag input, and never the old constant.
    #[test]
    fn test_confidence_reflects_fit_quality() {
        let mut clean = AnalyticsEngine::new();
        for i in 0..5 {
            clean.ingest_nf_load(NfLoadSample::now(
                "AMF",
                "amf-clean",
                0.3 + i as f64 * 0.05,
                0.4,
                0,
            ));
        }
        let clean_r = clean.compute_nf_load("amf-clean").expect("analytics");

        let mut noisy = AnalyticsEngine::new();
        for v in [0.3, 0.7, 0.3, 0.7, 0.3] {
            noisy.ingest_nf_load(NfLoadSample::now("AMF", "amf-noisy", v, 0.4, 0));
        }
        let noisy_r = noisy.compute_nf_load("amf-noisy").expect("analytics");

        assert!(
            clean_r.confidence > 0.9,
            "a clean linear trend must yield near-1.0 R² confidence, got {}",
            clean_r.confidence
        );
        assert!(
            noisy_r.confidence < clean_r.confidence,
            "noisy input must yield lower confidence than a clean trend"
        );
        assert!(
            noisy_r.confidence < 0.5,
            "a trendless zig-zag must yield low R², got {}",
            noisy_r.confidence
        );
        // The previous synthetic constant (sample-count ratio) is gone: with 5
        // of 100 samples it would have been 0.05, not ~1.0 for the clean trend.
        assert!((clean_r.confidence - 0.05).abs() > 0.1);
    }

    /// Issue #171: a past analytics target period must be answered from the
    /// samples observed inside it, and a window holding no sample must return
    /// `None` rather than silently widening to every sample.
    #[test]
    fn test_windowed_nf_load_uses_only_samples_in_the_window() {
        let mut engine = AnalyticsEngine::new();
        // Three samples at t = 1000, 2000, 3000 with distinct CPU values.
        for (ts, cpu) in [(1000u64, 0.20), (2000, 0.60), (3000, 1.00)] {
            engine.ingest_nf_load(NfLoadSample {
                nf_type: "AMF".into(),
                nf_instance_id: "amf-window".into(),
                cpu_usage: cpu,
                mem_usage: 0.0,
                active_sessions: 0,
                timestamp: ts,
            });
        }

        // No window → every sample: mean of 0.2/0.6/1.0 = 0.6.
        let all = engine.compute_nf_load("amf-window").expect("analytics");
        assert!((all.mean_cpu - 0.6).abs() < 1e-9, "{}", all.mean_cpu);
        assert!((all.peak_cpu - 1.0).abs() < 1e-9);

        // A window covering only the first two samples → mean 0.4, peak 0.6.
        // A whole-series computation could not produce either number.
        let early = engine
            .compute_nf_load_in_window("amf-window", Some(ObservationWindow::new(900, 2500)))
            .expect("analytics inside the window");
        assert!((early.mean_cpu - 0.4).abs() < 1e-9, "{}", early.mean_cpu);
        assert!((early.peak_cpu - 0.6).abs() < 1e-9, "{}", early.peak_cpu);

        // Inclusive at both ends.
        let exact = engine
            .compute_nf_load_in_window("amf-window", Some(ObservationWindow::new(1000, 1000)))
            .expect("boundary sample is inside the window");
        assert!((exact.mean_cpu - 0.2).abs() < 1e-9);

        // A window with no sample in it → None, which is what makes
        // `500 UNAVAILABLE_DATA` an evidence-based answer rather than a guess.
        assert!(engine
            .compute_nf_load_in_window("amf-window", Some(ObservationWindow::new(1, 999)))
            .is_none());
        assert!(engine
            .compute_nf_load_in_window("amf-window", Some(ObservationWindow::new(3001, 4000)))
            .is_none());

        // An unknown instance is still None regardless of window.
        assert!(engine
            .compute_nf_load_in_window("nope", Some(ObservationWindow::new(0, u64::MAX)))
            .is_none());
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

    /// Issue #26 acceptance: the NF_LOAD analytics values are produced by the
    /// active `ml_service::InferenceModel` — a swapped model changes the
    /// computed prediction/confidence.
    struct FixedModel;
    impl crate::ml_service::InferenceModel for FixedModel {
        fn model_id(&self) -> &str {
            "fixed-test"
        }
        fn predict_series(&self, _series: &[f64]) -> Option<(f64, f64)> {
            Some((0.87, 0.42))
        }
    }

    #[test]
    fn compute_nf_load_uses_active_model() {
        let mut engine = AnalyticsEngine::new();
        for i in 0..6 {
            engine.ingest_nf_load(NfLoadSample::now(
                "AMF",
                "amf-01",
                0.1 + 0.05 * f64::from(i),
                0.0,
                0,
            ));
        }
        assert_eq!(engine.predictor_id(), "ols-linear");
        let default_result = engine.compute_nf_load("amf-01").unwrap();

        engine.set_predictor(Box::new(FixedModel));
        assert_eq!(engine.predictor_id(), "fixed-test");
        let r = engine.compute_nf_load("amf-01").unwrap();
        assert!((r.predicted_load - 0.87).abs() < 1e-9);
        assert!((r.confidence - 0.42).abs() < 1e-9);
        // mean/peak are engine statistics, unaffected by the model swap.
        assert!((r.mean_cpu - default_result.mean_cpu).abs() < 1e-9);
        assert!((r.peak_cpu - default_result.peak_cpu).abs() < 1e-9);
    }
}
