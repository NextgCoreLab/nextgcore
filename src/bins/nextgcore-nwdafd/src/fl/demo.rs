//! The D445E demo's pieces on top of the FL protocol (nextgsim#482 PR 5, cargo
//! feature `demo-d445e-nwdaf-hfl`): the seeded data and its scoring ([`data`]),
//! the FL client's trainer, the FL server's global model and scorecard, and the
//! FL model's consumer ([`consumer`]).
//!
//! Nothing here runs unless the `demo:` block enables `d445e-nwdaf-hfl` and
//! `nwdaf.hfl_data` is present. Everything is synthetic and non-normative.
//!
//! # `nwdaf.hfl_data`
//! - `seed`: every instance of a run uses the same one.
//! - `shard` (FL client only, required there): 1 or 2, whose data it holds.
//! - `delay` (FL client only): `{round, kind, secs}`: training of that round
//!   takes `secs` longer. `kind: notified` sends the Delay Event of TS 23.288
//!   §6.2C.2.2 step 4; `kind: silent` does not.
//!
//! # What is simulator ground truth
//! The hold-out and the pooled model are regenerated from the seed. The pooled
//! model needs both clients' data, which a real FL server never has: it is a
//! reference for the scorecard only. No client's data is ever sent.

pub mod consumer;
pub mod data;

use std::sync::Arc;
use std::time::Duration;

use nextgcore_demo::demo_log;

use super::client::{LocalUpdate, Trainer};
use super::server::GlobalModel;
use super::{Capability, Plan, DEMO_KEY};
use crate::context::AnalyticsId;
use crate::ml_service::InferenceModel;
use crate::onnx_model::OnnxLinearRegressor;
use data::Sample;

/// The event the demo's data and model are for.
pub const EVENT: AnalyticsId = AnalyticsId::NfLoad;

/// A late round an FL client injects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Delay {
    pub round: u32,
    /// No Delay Event.
    pub silent: bool,
    pub secs: u32,
}

/// `nwdaf.hfl_data`, validated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataConfig {
    pub seed: u64,
    /// 0 or 1 (configured as 1 or 2); `None` when not configured.
    pub shard: Option<usize>,
    pub delay: Option<Delay>,
}

/// Refuse a key of `map` (at `path`) that is not in `known`.
fn known_keys(v: &serde_yaml::Value, path: &str, known: &[&str]) -> Result<(), String> {
    let map = v
        .as_mapping()
        .ok_or_else(|| format!("{path} must be a mapping"))?;
    match map
        .keys()
        .find(|k| k.as_str().is_none_or(|k| !known.contains(&k)))
    {
        Some(k) => Err(format!("unknown key {k:?} in {path}")),
        None => Ok(()),
    }
}

/// Parse `nwdaf.hfl_data`; `None` when absent.
pub fn data_config(root: &serde_yaml::Value) -> Result<Option<DataConfig>, String> {
    let Some(block) = root.get("nwdaf").and_then(|n| n.get("hfl_data")) else {
        return Ok(None);
    };
    known_keys(block, "nwdaf.hfl_data", &["seed", "shard", "delay"])?;
    let int = |v: &serde_yaml::Value, key: &str, min: u64, max: u64| {
        v.get(key)
            .and_then(serde_yaml::Value::as_u64)
            .filter(|n| (min..=max).contains(n))
            .ok_or_else(|| format!("nwdaf.hfl_data: {key} must be an integer {min}..={max}"))
    };
    let seed = int(block, "seed", 0, u64::MAX)?;
    let shard = match block.get("shard") {
        Some(_) => Some(int(block, "shard", 1, 2)? as usize - 1),
        None => None,
    };
    let delay = match block.get("delay") {
        Some(d) => {
            known_keys(d, "nwdaf.hfl_data.delay", &["round", "kind", "secs"])?;
            let silent = match d.get("kind").and_then(|k| k.as_str()) {
                Some("notified") => false,
                Some("silent") => true,
                _ => return Err("nwdaf.hfl_data.delay: kind must be notified or silent".into()),
            };
            Some(Delay {
                round: int(d, "round", 1, 1000)? as u32,
                silent,
                secs: int(d, "secs", 1, 60)? as u32,
            })
        }
        None => None,
    };
    Ok(Some(DataConfig { seed, shard, delay }))
}

/// What the demo gives this NWDAF.
#[derive(Default)]
pub struct Pieces {
    pub trainer: Option<Arc<dyn Trainer>>,
    pub model: Option<Arc<dyn GlobalModel>>,
    pub consumer: Option<consumer::Config>,
}

/// Start-up: read the demo's config and build what this NWDAF's part in it
/// needs. With the demo off (`mode` none) nothing is read. An error fails
/// start-up.
pub fn resolve(
    mode: Option<&str>,
    plan: &Plan,
    root: &serde_yaml::Value,
    role: crate::role::Role,
) -> Result<Pieces, String> {
    let mut pieces = Pieces::default();
    if mode.is_none() {
        return Ok(pieces);
    }
    let cfg = data_config(root)?;
    pieces.consumer = consumer::config(root, role, cfg.as_ref())?;
    let Some(cfg) = cfg else {
        return Ok(pieces);
    };
    let capability = match plan {
        Plan::Configured(fl) => {
            if fl.analytics_ids != [EVENT] {
                return Err(format!(
                    "nwdaf.hfl_data has data for {} only; nwdaf.fl.analytics_ids names others",
                    EVENT.as_str()
                ));
            }
            Some(fl.capability)
        }
        _ => None,
    };
    if capability != Some(Capability::Client) && (cfg.shard.is_some() || cfg.delay.is_some()) {
        return Err("nwdaf.hfl_data: shard and delay apply only to an FL client".into());
    }
    match capability {
        Some(Capability::Client) => {
            let shard = cfg
                .shard
                .ok_or("nwdaf.hfl_data: shard is required for an FL client")?;
            let trainer = DemoTrainer::new(cfg.seed, shard, cfg.delay)?;
            demo_log!(info, DEMO_KEY, "{}", trainer.local_only_line());
            pieces.trainer = Some(Arc::new(trainer));
        }
        Some(Capability::Server) => pieces.model = Some(Arc::new(DemoModel::new(cfg.seed)?)),
        None => {}
    }
    Ok(pieces)
}

/// An FL client's data and training.
pub struct DemoTrainer {
    shard: usize,
    data: Vec<Sample>,
    holdout: Vec<Sample>,
    own_holdout: Vec<Sample>,
    /// The best model of this client's data alone: the baseline.
    local_only: Vec<f64>,
    delay: Option<Delay>,
}

impl DemoTrainer {
    pub fn new(seed: u64, shard: usize, delay: Option<Delay>) -> Result<Self, String> {
        let data = data::shard(seed, shard);
        let local_only = data::fit(&data).ok_or("nwdaf.hfl_data: the shard cannot be fitted")?;
        Ok(DemoTrainer {
            shard,
            holdout: data::holdout(seed),
            own_holdout: data::own_holdout(seed, shard),
            data,
            local_only,
            delay,
        })
    }

    /// The baseline's score: on the common hold-out, and on this client's own
    /// regime.
    pub fn local_only_line(&self) -> String {
        format!(
            "hfl local_only mse={:.6} own_mse={:.6} shard={} samples={}",
            data::mse(&self.local_only, &self.holdout),
            data::mse(&self.local_only, &self.own_holdout),
            self.shard + 1,
            self.data.len()
        )
    }

    /// The federated model against the baseline, on this client's own regime.
    pub fn own_regime_line(&self, weights: &[f64]) -> String {
        format!(
            "hfl own_regime local_only_mse={:.6} fed_mse={:.6} shard={}",
            data::mse(&self.local_only, &self.own_holdout),
            data::mse(weights, &self.own_holdout),
            self.shard + 1
        )
    }
}

impl Trainer for DemoTrainer {
    fn dimension(&self, _event: AnalyticsId) -> usize {
        data::DIMENSION
    }

    fn estimate(&self, _event: AnalyticsId) -> Duration {
        Duration::ZERO
    }

    fn train(
        &self,
        _event: AnalyticsId,
        global: &[f64],
        round: u32,
    ) -> Result<LocalUpdate, String> {
        if let Some(d) = self.delay.filter(|d| d.round == round) {
            demo_log!(
                info,
                DEMO_KEY,
                "hfl delay injected round={round} secs={} silent={}",
                d.secs,
                d.silent
            );
            std::thread::sleep(Duration::from_secs(u64::from(d.secs)));
        }
        let (weights, loss) = data::train(global, &self.data);
        Ok(LocalUpdate {
            weights,
            num_samples: self.data.len() as u64,
            loss,
        })
    }

    fn silent(&self, round: u32) -> bool {
        self.delay.is_some_and(|d| d.silent && d.round == round)
    }

    fn finished(&self, _event: AnalyticsId, weights: &[f64]) {
        demo_log!(info, DEMO_KEY, "{}", self.own_regime_line(weights));
    }
}

/// The FL server's global model and its scorecard.
pub struct DemoModel {
    holdout: Vec<Sample>,
    /// The MSE of the model fitted on both shards together (ground truth).
    pooled_mse: f64,
}

impl DemoModel {
    pub fn new(seed: u64) -> Result<Self, String> {
        let holdout = data::holdout(seed);
        let mut all = data::shard(seed, 0);
        all.extend(data::shard(seed, 1));
        let pooled = data::fit(&all).ok_or("nwdaf.hfl_data: the shards cannot be fitted")?;
        Ok(DemoModel {
            pooled_mse: data::mse(&pooled, &holdout),
            holdout,
        })
    }

    pub fn scorecard_line(&self, weights: &[f64]) -> String {
        let mse = data::mse(weights, &self.holdout);
        format!(
            "hfl scorecard fed_mse={mse:.6} fed_mse_bits=0x{:016x} pooled={:.6} digest={:016x}",
            mse.to_bits(),
            self.pooled_mse,
            data::digest(weights)
        )
    }
}

impl GlobalModel for DemoModel {
    fn initial(&self, _event: AnalyticsId) -> Vec<f64> {
        vec![0.0; data::DIMENSION]
    }

    fn accuracy(&self, _event: AnalyticsId, weights: &[f64]) -> Result<f64, String> {
        Ok(data::accuracy(
            data::mse(weights, &self.holdout),
            &self.holdout,
        ))
    }

    fn predictor(
        &self,
        _event: AnalyticsId,
        weights: &[f64],
    ) -> Result<Box<dyn InferenceModel>, String> {
        let (coefficients, intercept) = data::served(weights);
        let bytes = crate::onnx_export::encode_linear_regressor(&coefficients, intercept);
        let model = OnnxLinearRegressor::from_bytes(&bytes, "hfl-d445e")?;
        Ok(Box::new(model))
    }

    fn finished(&self, _event: AnalyticsId, weights: &[f64]) {
        demo_log!(info, DEMO_KEY, "{}", self.scorecard_line(weights));
    }
}

#[cfg(test)]
mod tests;
