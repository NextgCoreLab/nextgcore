//! NWDAF Federation and DCCF/MFAF Integration (TS 23.288 §6.1A, Rel-17)
//!
//! Implements federated analytics:
//! - DCCF (Data Collection Co-ordination Function) consumer interface
//! - MFAF (Messaging Framework Adaptor Function) forwarding
//! - Cross-PLMN analytics federation for roaming scenarios
//! - Local FedAvg aggregation rounds (element-wise mean of participant
//!   updates) — real, tested computation, kept as an internal library
//! - [`aggregate_weighted`]: sample-weighted FedAvg for horizontal federated
//!   learning among NWDAFs (TS 23.288 §6.2C, nextgsim#482). It validates every
//!   update and sums in a fixed order, so a rerun gives the same bits.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::context::AnalyticsId;

/// Federation peer type
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FederationPeerType {
    /// Another NWDAF in the same PLMN
    LocalNwdaf,
    /// NWDAF in a roaming PLMN
    RemoteNwdaf,
    /// DCCF (Data Collection Coordination Function)
    Dccf,
    /// MFAF (Messaging Framework Adaptor Function)
    Mfaf,
    /// ADRF (Analytics Data Repository Function, Rel-17)
    Adrf,
}

/// Federation peer descriptor
#[derive(Debug, Clone)]
pub struct FederationPeer {
    /// NF instance ID of the peer
    pub instance_id: String,
    /// SBI base URI
    pub sbi_uri: String,
    /// PLMN ID of the peer (for cross-PLMN)
    pub plmn_id: Option<String>,
    /// Peer type
    pub peer_type: FederationPeerType,
    /// Supported analytics IDs
    pub supported_analytics: Vec<AnalyticsId>,
    /// Last heartbeat timestamp (UNIX seconds)
    pub last_heartbeat: u64,
    /// Whether this peer is currently reachable
    pub reachable: bool,
}

impl FederationPeer {
    pub fn new(
        instance_id: String,
        sbi_uri: String,
        peer_type: FederationPeerType,
        supported_analytics: Vec<AnalyticsId>,
    ) -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_secs();
        Self {
            instance_id,
            sbi_uri,
            plmn_id: None,
            peer_type,
            supported_analytics,
            last_heartbeat: now,
            reachable: true,
        }
    }

    /// Returns true if this peer supports the given analytics type
    pub fn supports(&self, analytics_id: AnalyticsId) -> bool {
        self.supported_analytics.contains(&analytics_id)
    }
}

/// FL (Federated Learning) aggregation round
///
/// NWDAF acts as aggregator for distributed model updates from UPFs/gNBs.
#[derive(Debug, Clone)]
pub struct FlAggregationRound {
    /// Round ID
    pub round_id: u32,
    /// Analytics ID this round trains for
    pub analytics_id: AnalyticsId,
    /// Expected number of participant updates
    pub expected_participants: u32,
    /// Received gradient updates (participant ID → raw update vector), in
    /// participant ID order so that [`FlAggregationRound::aggregate`] sums in a
    /// fixed order.
    pub received_updates: BTreeMap<String, Vec<f64>>,
    /// Aggregated global model update (FedAvg result)
    pub aggregated_update: Option<Vec<f64>>,
}

impl FlAggregationRound {
    pub fn new(round_id: u32, analytics_id: AnalyticsId, expected: u32) -> Self {
        Self {
            round_id,
            analytics_id,
            expected_participants: expected,
            received_updates: BTreeMap::new(),
            aggregated_update: None,
        }
    }

    /// Registers a model update from a participant
    pub fn add_update(&mut self, participant_id: String, update: Vec<f64>) {
        self.received_updates.insert(participant_id, update);
    }

    /// Returns true if all expected updates have been received
    pub fn is_ready_to_aggregate(&self) -> bool {
        self.received_updates.len() >= self.expected_participants as usize
    }

    /// Performs FedAvg aggregation (element-wise mean of all updates).
    ///
    /// Unweighted, and it does not validate: an update longer than the first
    /// one has its extra elements skipped. New code uses [`aggregate_weighted`].
    pub fn aggregate(&mut self) -> Option<&Vec<f64>> {
        if !self.is_ready_to_aggregate() || self.received_updates.is_empty() {
            return None;
        }
        let n = self.received_updates.len();
        let dim = self.received_updates.values().next()?.len();
        let mut avg = vec![0.0f64; dim];
        for update in self.received_updates.values() {
            for (i, &v) in update.iter().enumerate() {
                if i < dim {
                    avg[i] += v / n as f64;
                }
            }
        }
        self.aggregated_update = Some(avg);
        self.aggregated_update.as_ref()
    }
}

/// One client's contribution to a federated round: its local model and the
/// number of samples it trained on. The sample count has no TS 29.520 field;
/// in nextgsim#482 it travels inside the opaque `mlFile` (non-normative).
#[derive(Debug, Clone, PartialEq)]
pub struct WeightedUpdate {
    /// The client's local model parameters.
    pub model: Vec<f64>,
    /// The number of samples the client trained on (its FedAvg weight).
    pub num_samples: u64,
}

/// Why [`aggregate_weighted`] refused a round. Each per-client variant names
/// the client, so a caller can drop it and aggregate the rest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AggregationError {
    /// No update at all.
    NoUpdates,
    /// `sample_cap` is 0, so no client could carry any weight.
    InvalidCap,
    /// A model with no parameters.
    EmptyModel { client: String },
    /// A model whose length differs from the first client's (in key order).
    DimensionMismatch {
        client: String,
        expected: usize,
        got: usize,
    },
    /// A NaN or infinite parameter, at `index`.
    NonFinite { client: String, index: usize },
    /// A client that trained on no samples.
    ZeroSamples { client: String },
    /// The weighted mean overflowed at `index` (defensive: the weights sum to
    /// 1, so finite inputs cannot reach it but for rounding at `f64::MAX`).
    NonFiniteResult { index: usize },
}

impl std::fmt::Display for AggregationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoUpdates => write!(f, "no updates"),
            Self::InvalidCap => write!(f, "sample_cap must be at least 1"),
            Self::EmptyModel { client } => write!(f, "client {client}: empty model"),
            Self::DimensionMismatch {
                client,
                expected,
                got,
            } => write!(
                f,
                "client {client}: model has {got} parameters, expected {expected}"
            ),
            Self::NonFinite { client, index } => {
                write!(f, "client {client}: parameter {index} is not finite")
            }
            Self::ZeroSamples { client } => write!(f, "client {client}: num_samples is 0"),
            Self::NonFiniteResult { index } => {
                write!(f, "the weighted mean is not finite at parameter {index}")
            }
        }
    }
}

impl std::error::Error for AggregationError {}

/// Sample-weighted FedAvg (the aggregation rule is non-normative in TS 23.288
/// §6.2C).
///
/// The result is the sum over clients of `(w_c / W) * model_c`, where
/// `w_c = min(num_samples, sample_cap)` and `W` is the sum of the `w_c`. A count
/// above `sample_cap` is capped, not refused, so no client can dominate a round
/// by claiming more samples.
///
/// Every update is checked before any arithmetic, and the first failure in key
/// order is returned: no updates, a zero `sample_cap`, an empty model, a length
/// different from the first client's, a NaN or infinite parameter, or zero
/// samples. A refused round produces no partial result.
///
/// The formula is pinned, normalise then multiply: for each client in key
/// order, `mean[i] += (w_c as f64 / W as f64) * model_c[i]`, starting from
/// `0.0`. Summing `w_c * model_c[i]` first and dividing by `W` at the end gives
/// different bits for some inputs (and can overflow), so it is not an
/// equivalent rewrite; `the_formula_is_normalise_then_multiply` fails on it.
///
/// Clients are summed in the map's key order (the client ID's string order,
/// so `c10` comes before `c2`), never in arrival order, so the same updates give
/// the same bits on every run.
pub fn aggregate_weighted(
    updates: &BTreeMap<String, WeightedUpdate>,
    sample_cap: u64,
) -> Result<Vec<f64>, AggregationError> {
    if sample_cap == 0 {
        return Err(AggregationError::InvalidCap);
    }
    let dim = updates
        .values()
        .next()
        .ok_or(AggregationError::NoUpdates)?
        .model
        .len();
    let mut total: u128 = 0;
    for (client, update) in updates {
        if update.model.is_empty() {
            return Err(AggregationError::EmptyModel {
                client: client.clone(),
            });
        }
        if update.model.len() != dim {
            return Err(AggregationError::DimensionMismatch {
                client: client.clone(),
                expected: dim,
                got: update.model.len(),
            });
        }
        if let Some(index) = update.model.iter().position(|v| !v.is_finite()) {
            return Err(AggregationError::NonFinite {
                client: client.clone(),
                index,
            });
        }
        if update.num_samples == 0 {
            return Err(AggregationError::ZeroSamples {
                client: client.clone(),
            });
        }
        total += u128::from(update.num_samples.min(sample_cap));
    }
    let total = total as f64;
    let mut mean = vec![0.0f64; dim];
    for update in updates.values() {
        // Normalise first, then scale: each weight is in (0, 1], so no
        // product exceeds the parameter it scales.
        let weight = u128::from(update.num_samples.min(sample_cap)) as f64 / total;
        for (acc, &v) in mean.iter_mut().zip(&update.model) {
            *acc += weight * v;
        }
    }
    if let Some(index) = mean.iter().position(|v| !v.is_finite()) {
        return Err(AggregationError::NonFiniteResult { index });
    }
    Ok(mean)
}

/// NWDAF federation manager
#[derive(Debug, Default)]
pub struct FederationManager {
    /// Known federation peers
    peers: HashMap<String, FederationPeer>,
    /// Active FL rounds
    fl_rounds: HashMap<u32, FlAggregationRound>,
}

impl FederationManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a federation peer
    pub fn register_peer(&mut self, peer: FederationPeer) {
        self.peers.insert(peer.instance_id.clone(), peer);
    }

    /// Finds peers that can serve a given analytics ID
    pub fn find_peers_for(&self, analytics_id: AnalyticsId) -> Vec<&FederationPeer> {
        self.peers
            .values()
            .filter(|p| p.reachable && p.supports(analytics_id))
            .collect()
    }

    /// Updates peer reachability
    pub fn update_reachability(&mut self, instance_id: &str, reachable: bool) {
        if let Some(p) = self.peers.get_mut(instance_id) {
            p.reachable = reachable;
            if reachable {
                p.last_heartbeat = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or(Duration::ZERO)
                    .as_secs();
            }
        }
    }

    /// Creates a new FL aggregation round
    pub fn start_fl_round(&mut self, round: FlAggregationRound) -> u32 {
        let id = round.round_id;
        self.fl_rounds.insert(id, round);
        id
    }

    /// Adds a participant update to an FL round
    pub fn add_fl_update(
        &mut self,
        round_id: u32,
        participant_id: String,
        update: Vec<f64>,
    ) -> bool {
        if let Some(round) = self.fl_rounds.get_mut(&round_id) {
            round.add_update(participant_id, update);
            true
        } else {
            false
        }
    }

    /// Runs aggregation for a round, returns aggregated update
    pub fn aggregate_fl_round(&mut self, round_id: u32) -> Option<Vec<f64>> {
        self.fl_rounds.get_mut(&round_id)?.aggregate().cloned()
    }

    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_peer_registration_and_discovery() {
        let mut mgr = FederationManager::new();
        let peer = FederationPeer::new(
            "nwdaf-02".into(),
            "http://nwdaf-02:7815".into(),
            FederationPeerType::LocalNwdaf,
            vec![AnalyticsId::NfLoad, AnalyticsId::UeMobility],
        );
        mgr.register_peer(peer);
        assert_eq!(mgr.peer_count(), 1);
        let found = mgr.find_peers_for(AnalyticsId::NfLoad);
        assert_eq!(found.len(), 1);
        let not_found = mgr.find_peers_for(AnalyticsId::SliceLoadLevel);
        assert!(not_found.is_empty());
    }

    #[test]
    fn test_fl_aggregation_fedavg() {
        let mut mgr = FederationManager::new();
        let round = FlAggregationRound::new(1, AnalyticsId::NfLoad, 2);
        mgr.start_fl_round(round);
        mgr.add_fl_update(1, "p1".into(), vec![1.0, 2.0, 3.0]);
        mgr.add_fl_update(1, "p2".into(), vec![3.0, 4.0, 5.0]);
        let agg = mgr.aggregate_fl_round(1).unwrap();
        // FedAvg: mean of [1,2,3] and [3,4,5] = [2,3,4]
        assert!((agg[0] - 2.0).abs() < 1e-9);
        assert!((agg[1] - 3.0).abs() < 1e-9);
        assert!((agg[2] - 4.0).abs() < 1e-9);
    }

    #[test]
    fn test_fl_not_ready_without_all_updates() {
        let mut round = FlAggregationRound::new(1, AnalyticsId::NfLoad, 3);
        round.add_update("p1".into(), vec![1.0]);
        assert!(!round.is_ready_to_aggregate());
        assert!(round.aggregate().is_none());
    }

    // ---- aggregate_weighted (nextgsim#482) ----------------------------------

    fn upd(model: &[f64], num_samples: u64) -> WeightedUpdate {
        WeightedUpdate {
            model: model.to_vec(),
            num_samples,
        }
    }

    fn round(updates: &[(&str, WeightedUpdate)]) -> BTreeMap<String, WeightedUpdate> {
        updates
            .iter()
            .map(|(c, u)| (c.to_string(), u.clone()))
            .collect()
    }

    fn bits(v: &[f64]) -> Vec<u64> {
        v.iter().map(|x| x.to_bits()).collect()
    }

    #[test]
    fn weighted_mean_is_sample_weighted_and_bit_exact() {
        // 600 and 200 samples: weights 0.75 and 0.25, exact in binary. The
        // unweighted mean would be [2, 4, 0].
        let r = round(&[
            ("a", upd(&[1.0, 2.0, -4.0], 600)),
            ("b", upd(&[3.0, 6.0, 4.0], 200)),
        ]);
        let mean = aggregate_weighted(&r, u64::MAX).unwrap();
        assert_eq!(bits(&mean), bits(&[1.5, 3.0, -2.0]));
    }

    #[test]
    fn the_formula_is_normalise_then_multiply() {
        // Weights 1/3 and 2/3, which binary cannot hold exactly: the two
        // formulas round differently here.
        let r = round(&[("a", upd(&[0.1], 1)), ("b", upd(&[0.7], 2))]);
        let normalise_then_multiply: f64 = (0.0 + (1.0 / 3.0) * 0.1) + (2.0 / 3.0) * 0.7;
        let sum_then_divide: f64 = (1.0 * 0.1 + 2.0 * 0.7) / 3.0;
        assert_ne!(
            normalise_then_multiply.to_bits(),
            sum_then_divide.to_bits(),
            "precondition: the inputs must tell the two formulas apart"
        );
        assert_eq!(
            aggregate_weighted(&r, u64::MAX).unwrap()[0].to_bits(),
            normalise_then_multiply.to_bits()
        );
    }

    #[test]
    fn sample_counts_above_the_cap_are_capped() {
        let r = round(&[
            ("a", upd(&[1.0, 2.0, -4.0], 600)),
            ("b", upd(&[3.0, 6.0, 4.0], 200)),
        ]);
        // Both capped to 200: equal weights, the unweighted mean.
        assert_eq!(
            bits(&aggregate_weighted(&r, 200).unwrap()),
            bits(&[2.0, 4.0, 0.0])
        );
        // Capped to 300 and 200: weights 0.6 and 0.4, in the function's order.
        let (wa, wb) = (300.0 / 500.0, 200.0 / 500.0);
        let want = [
            0.0 + wa * 1.0 + wb * 3.0,
            0.0 + wa * 2.0 + wb * 6.0,
            0.0 + wa * -4.0 + wb * 4.0,
        ];
        assert_eq!(bits(&aggregate_weighted(&r, 300).unwrap()), bits(&want));
        // A count exactly at the cap is its own weight.
        assert_eq!(
            bits(&aggregate_weighted(&r, 600).unwrap()),
            bits(&[1.5, 3.0, -2.0])
        );
    }

    #[test]
    fn weights_are_summed_without_overflow() {
        // Two counts of u64::MAX would wrap a u64 total; they weigh 0.5 each.
        let r = round(&[("a", upd(&[2.0], u64::MAX)), ("b", upd(&[4.0], u64::MAX))]);
        assert_eq!(
            bits(&aggregate_weighted(&r, u64::MAX).unwrap()),
            bits(&[3.0])
        );
    }

    #[test]
    fn the_result_does_not_depend_on_insertion_order() {
        // Equal weights of 1/3, and values whose float sum depends on the
        // order of addition.
        let w = 1.0f64 / 3.0;
        let (a, b, c) = (1.0, 1.0e16, -1.0e16);
        let in_key_order = ((0.0 + w * a) + w * b) + w * c;
        let reverse_order = ((0.0 + w * c) + w * b) + w * a;
        assert_ne!(
            in_key_order.to_bits(),
            reverse_order.to_bits(),
            "precondition: the values must be order-sensitive"
        );
        let updates = [("a", a), ("b", b), ("c", c)];
        let orders = [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ];
        for order in orders {
            let mut r = BTreeMap::new();
            for i in order {
                let (client, v) = updates[i];
                r.insert(client.to_string(), upd(&[v], 7));
            }
            let mean = aggregate_weighted(&r, u64::MAX).unwrap();
            assert_eq!(
                mean[0].to_bits(),
                in_key_order.to_bits(),
                "insertion order {order:?}"
            );
        }
    }

    #[test]
    fn invalid_rounds_are_refused_naming_the_client() {
        let ok = upd(&[1.0, 2.0], 10);
        assert_eq!(
            aggregate_weighted(&BTreeMap::new(), 10),
            Err(AggregationError::NoUpdates)
        );
        assert_eq!(
            aggregate_weighted(&round(&[("a", ok.clone())]), 0),
            Err(AggregationError::InvalidCap)
        );
        assert_eq!(
            aggregate_weighted(&round(&[("a", upd(&[], 10))]), 10),
            Err(AggregationError::EmptyModel { client: "a".into() })
        );
        for got in [1, 3] {
            let model = vec![1.0; got];
            assert_eq!(
                aggregate_weighted(&round(&[("a", ok.clone()), ("b", upd(&model, 10))]), 10),
                Err(AggregationError::DimensionMismatch {
                    client: "b".into(),
                    expected: 2,
                    got,
                })
            );
        }
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(
                aggregate_weighted(
                    &round(&[("a", ok.clone()), ("b", upd(&[1.0, bad], 10))]),
                    10
                ),
                Err(AggregationError::NonFinite {
                    client: "b".into(),
                    index: 1,
                })
            );
        }
        assert_eq!(
            aggregate_weighted(&round(&[("a", ok.clone()), ("b", upd(&[1.0, 2.0], 0))]), 10),
            Err(AggregationError::ZeroSamples { client: "b".into() })
        );
    }

    #[test]
    fn a_single_client_is_its_own_mean() {
        let model = [0.1, -7.25, 1.0e-300, 3.0e300];
        for n in [1, 5, 1_000_000] {
            let r = round(&[("only", upd(&model, n))]);
            assert_eq!(bits(&aggregate_weighted(&r, 100).unwrap()), bits(&model));
        }
    }

    #[test]
    fn large_magnitudes_stay_finite() {
        let r = round(&[
            ("a", upd(&[f64::MAX / 2.0, -f64::MAX], 1)),
            ("b", upd(&[f64::MAX / 4.0, -f64::MAX], 3)),
        ]);
        let mean = aggregate_weighted(&r, u64::MAX).unwrap();
        assert!(mean.iter().all(|v| v.is_finite()), "{mean:?}");
    }

    #[test]
    fn test_peer_unreachable_excluded() {
        let mut mgr = FederationManager::new();
        let peer = FederationPeer::new(
            "nwdaf-down".into(),
            "http://nwdaf-down:7815".into(),
            FederationPeerType::RemoteNwdaf,
            vec![AnalyticsId::NfLoad],
        );
        mgr.register_peer(peer);
        mgr.update_reachability("nwdaf-down", false);
        assert!(mgr.find_peers_for(AnalyticsId::NfLoad).is_empty());
    }
}
