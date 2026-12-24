//! The D445E demo's data, scoring and config (nextgsim#482 PR 5).
use super::data::*;
use super::*;
use crate::federation::{aggregate_weighted, WeightedUpdate};
use crate::fl::client::MlFile;
use crate::fl::FlConfig;
use crate::role::Role;
use std::collections::BTreeMap;

/// The seed the demo pins.
const PINNED: u64 = 482;

struct Run {
    weights: Vec<f64>,
    accuracies: Vec<f64>,
}

/// The rounds the FL server runs with both clients, each hop through an
/// `mlFile`, until `target` percent or `rounds_max`.
fn federated(seed: u64, target: f64, rounds_max: u32) -> Run {
    let clients = [0, 1].map(|r| DemoTrainer::new(seed, r, None).unwrap());
    let model = DemoModel::new(seed).unwrap();
    let mut weights = model.initial(EVENT);
    let mut accuracies = Vec::new();
    for round in 1..=rounds_max {
        let mut updates = BTreeMap::new();
        for (r, c) in clients.iter().enumerate() {
            let global = hop(&weights, 0).weights;
            let u = c.train(EVENT, &global, round).unwrap();
            let file = hop(&u.weights, u.num_samples);
            let update = WeightedUpdate {
                model: file.weights,
                num_samples: file.num_samples,
            };
            updates.insert(format!("c{r}"), update);
        }
        weights = aggregate_weighted(&updates, 100_000).unwrap();
        accuracies.push(model.accuracy(EVENT, &weights).unwrap());
        if *accuracies.last().unwrap() >= target {
            break;
        }
    }
    Run {
        weights,
        accuracies,
    }
}

fn hop(weights: &[f64], num_samples: u64) -> MlFile {
    let text = MlFile {
        weights: weights.to_vec(),
        num_samples,
    }
    .render();
    MlFile::parse(&text, DIMENSION).unwrap()
}

/// `key=value` lines of the committed golden file.
fn golden() -> BTreeMap<String, String> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../docker/rust/configs/demo-d445e/golden-digest"
    );
    let text = std::fs::read_to_string(path).expect(path);
    text.lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

/// The pinned seed ends where the committed file says, bit for bit, after at
/// least two rounds and below the target in round 1. The demo's check compares
/// a live run's `digest=` with the same file.
#[test]
fn the_pinned_seed_gives_the_committed_digest() {
    let g = golden();
    assert_eq!(g["seed"], PINNED.to_string());
    let run = federated(PINNED, g["target_accuracy"].parse().unwrap(), 50);
    let got = format!(
        "rounds={} digest={:016x}",
        run.accuracies.len(),
        digest(&run.weights)
    );
    assert_eq!(
        got,
        format!("rounds={} digest={}", g["rounds"], g["digest"])
    );
    assert!(run.accuracies.len() >= 2, "{:?}", run.accuracies);
}

/// What the scorecard claims, on the pinned seed and 40 others. Within 1.2 times
/// the pooled model's MSE: on every seed. Better than both local-only models:
/// on every seed after 50 rounds, but after the pinned run's fewer rounds only
/// on 39 of the 41, the pinned one among them.
#[test]
fn the_ratios_on_41_seeds() {
    let rounds: u32 = golden()["rounds"].parse().unwrap();
    for (rounds, expected) in [(rounds, 39), (50, 41)] {
        let mut beaten_by_local = Vec::new();
        for seed in (0..40).chain([PINNED]) {
            let run = federated(seed, f64::INFINITY, rounds);
            assert_eq!(run.accuracies.len() as u32, rounds);
            let model = DemoModel::new(seed).unwrap();
            let fed = mse(&run.weights, &model.holdout);
            let pooled = model.pooled_mse;
            assert!(fed <= 1.2 * pooled, "seed {seed}: {fed} pooled {pooled}");
            let local = [0, 1].map(|r| {
                let t = DemoTrainer::new(seed, r, None).unwrap();
                mse(&t.local_only, &t.holdout)
            });
            if fed >= local[0].min(local[1]) {
                beaten_by_local.push(seed);
            }
        }
        assert_eq!(41 - beaten_by_local.len(), expected, "{beaten_by_local:?}");
        assert!(!beaten_by_local.contains(&PINNED));
    }
}

/// Same seed, same bits; another seed, other data. The shards are unequal, the
/// regimes differ, and no hold-out sample is a training sample.
#[test]
fn the_data_is_a_function_of_the_seed() {
    let (a, b) = (shard(7, 0), shard(7, 1));
    assert_eq!(a, shard(7, 0));
    assert_ne!(a, shard(8, 0));
    assert_eq!((a.len(), b.len()), (600, 200));
    let mean = |d: &[Sample]| d.iter().map(|s| s.next).sum::<f64>() / d.len() as f64;
    assert!(mean(&b) - mean(&a) > 1.0, "non-IID levels");
    let test = holdout(7);
    assert_eq!(test.len(), 2 * HOLDOUT_SAMPLES);
    assert_eq!(test[..HOLDOUT_SAMPLES], own_holdout(7, 0));
    assert_eq!(test[HOLDOUT_SAMPLES..], own_holdout(7, 1));
    assert!(test.iter().all(|s| !a.contains(s) && !b.contains(s)));
}

/// The window is the last [`LAGS`] values, oldest first, then the next one.
#[test]
fn a_window_slides_by_one() {
    let d = shard(7, 1);
    for w in d.windows(2) {
        assert_eq!(w[1].window[..LAGS - 1], w[0].window[1..]);
        assert_eq!(w[1].window[LAGS - 1], w[0].next);
    }
}

/// Least squares recovers an exact linear relation; data that do not determine
/// one give none.
#[test]
fn fit_solves_the_normal_equations() {
    let want = [0.3, -0.2, 0.1, 0.4, 0.05, -0.7];
    let mut d = shard(3, 0);
    for s in &mut d {
        s.next = s.window.iter().zip(&want).map(|(x, w)| x * w).sum::<f64>() + want[LAGS];
    }
    for (got, want) in fit(&d).unwrap().iter().zip(want) {
        assert!((got - want).abs() < 1e-9, "{got} {want}");
    }
    let flat = vec![d[0].clone(); 50];
    assert_eq!(fit(&flat), None);
}

/// `max(0, 1 - MSE/Var) * 100`: 100 for a perfect model, 0 for one no better
/// than the mean, never negative.
#[test]
fn the_accuracy_is_the_explained_variance_in_percent() {
    let d = holdout(PINNED);
    assert_eq!(accuracy(0.0, &d), 100.0);
    let n = d.len() as f64;
    let mean = d.iter().map(|s| s.next).sum::<f64>() / n;
    let var = d.iter().map(|s| (s.next - mean).powi(2)).sum::<f64>() / n * SCALE * SCALE;
    assert!(accuracy(var, &d).abs() < 1e-9);
    assert!((accuracy(var / 4.0, &d) - 75.0).abs() < 1e-9);
    assert_eq!(accuracy(2.0 * var, &d), 0.0);
}

/// What is scored is what is served: the predictor's linear form gives the
/// server's MSE bit for bit, and it is the trained function on raw loads.
#[test]
fn the_served_model_scores_the_same_bits() {
    let run = federated(PINNED, f64::INFINITY, 3);
    let model = DemoModel::new(PINNED).unwrap();
    let predictor = model.predictor(EVENT, &run.weights).unwrap();
    let (c, i) = predictor.linear_form().unwrap();
    let got = served_mse(&c, i, &model.holdout);
    let line = model.scorecard_line(&run.weights);
    assert!(
        line.contains(&format!("fed_mse_bits=0x{:016x} ", got.to_bits())),
        "{line}"
    );
    let raw = [0.41, 0.52, 0.47, 0.6, 0.55];
    let scaled: f64 = raw
        .iter()
        .zip(&run.weights)
        .map(|(x, w)| w * (x - CENTRE) / SCALE)
        .sum();
    let want = CENTRE + SCALE * (scaled + run.weights[LAGS]);
    let got: f64 = raw.iter().zip(&c).map(|(x, w)| x * w).sum::<f64>() + i;
    assert!((got - want).abs() < 1e-6, "{got} {want}");
}

/// The lines a check reads, and that a client's own-regime scores are reported
/// even though the federated model is worse there.
#[test]
fn the_client_reports_both_models() {
    let t = DemoTrainer::new(PINNED, 1, None).unwrap();
    let line = t.local_only_line();
    assert!(line.starts_with("hfl local_only mse=0.00"), "{line}");
    assert!(line.ends_with("shard=2 samples=200"), "{line}");
    let own = t.own_regime_line(&t.local_only);
    let own_mse = format!("{:.6}", mse(&t.local_only, &t.own_holdout));
    assert_eq!(
        own,
        format!("hfl own_regime local_only_mse={own_mse} fed_mse={own_mse} shard=2")
    );
    assert!(line.contains(&format!("own_mse={own_mse}")), "{line}");
}

/// A `silent` delay is silent in its round only.
#[test]
fn a_delay_applies_to_its_round() {
    let delay = |silent| {
        Some(Delay {
            round: 2,
            silent,
            secs: 1,
        })
    };
    let t = DemoTrainer::new(1, 0, delay(true)).unwrap();
    assert_eq!([1, 2, 3].map(|r| t.silent(r)), [false, true, false]);
    let t = DemoTrainer::new(1, 0, delay(false)).unwrap();
    assert!(!t.silent(2));
    let took = |round| {
        let t0 = std::time::Instant::now();
        t.train(EVENT, &[0.0; DIMENSION], round).unwrap();
        t0.elapsed()
    };
    assert!(took(2) >= Duration::from_secs(1));
    assert!(took(1) < Duration::from_secs(1));
}

// ── Config ──

fn yaml(s: &str) -> serde_yaml::Value {
    serde_yaml::from_str(s).unwrap()
}

fn start(
    mode: Option<&str>,
    cap: Option<Capability>,
    role: Role,
    y: &str,
) -> Result<Pieces, String> {
    let plan = cap.map_or(Plan::Off, |c| Plan::Configured(FlConfig::new(c)));
    resolve(mode, &plan, &yaml(y), role)
}

const ON: Option<&str> = Some("federated");

/// Each role gets its own piece and nothing else. Demo off: nothing, not even
/// an error for a malformed block. No block: nothing.
#[test]
fn each_role_gets_its_piece() {
    let parts = |p: Pieces| (p.trainer.is_some(), p.model.is_some(), p.consumer.is_some());
    let client = "nwdaf: {hfl_data: {seed: 482, shard: 2}}";
    let server = "nwdaf: {hfl_data: {seed: 482}}";
    let consumer = "nwdaf: {hfl_data: {seed: 482}, hfl_consumer: {analytics: NF_LOAD}}";
    let (c, s) = (Some(Capability::Client), Some(Capability::Server));
    for (cap, role, y, want) in [
        (c, Role::Mtlf, client, (true, false, false)),
        (s, Role::Mtlf, server, (false, true, false)),
        (None, Role::Anlf, consumer, (false, false, true)),
        (None, Role::Anlf, server, (false, false, false)),
        (c, Role::Mtlf, "nwdaf: {}", (false, false, false)),
    ] {
        let got = start(ON, cap, role, y).map(parts);
        assert_eq!(got, Ok(want), "{y}");
        assert_eq!(
            start(None, cap, role, y).map(parts).unwrap(),
            (false, false, false)
        );
    }
    for bad in ["nwdaf: {hfl_data: 3}", "nwdaf: {hfl_consumer: 3}"] {
        assert!(start(None, c, Role::Mtlf, bad).is_ok(), "{bad}");
        assert!(start(ON, c, Role::Mtlf, bad).is_err(), "{bad}");
    }
}

/// A malformed block fails start-up and names what is wrong.
#[test]
fn a_malformed_block_is_refused() {
    let data = |s: &str| format!("nwdaf: {{hfl_data: {{{s}}}}}");
    let (c, s) = (Some(Capability::Client), Some(Capability::Server));
    for (cap, block, why) in [
        (c, "shard: 1", "seed"),
        (c, "seed: -1, shard: 1", "seed"),
        (c, "seed: 1", "shard is required"),
        (c, "seed: 1, shard: 0", "shard"),
        (c, "seed: 1, shard: 3", "shard"),
        (c, "seed: 1, shard: 1, extra: 1", "unknown key"),
        (s, "seed: 1, shard: 1", "only to an FL client"),
        (None, "seed: 1, shard: 1", "only to an FL client"),
        (c, "seed: 1, shard: 1, delay: 3", "must be a mapping"),
        (c, "seed: 1, shard: 1, delay: {round: 1, secs: 1}", "kind"),
        (
            c,
            "seed: 1, shard: 1, delay: {round: 0, kind: silent, secs: 1}",
            "round",
        ),
        (
            c,
            "seed: 1, shard: 1, delay: {round: 1, kind: silent, secs: 61}",
            "secs",
        ),
        (
            c,
            "seed: 1, shard: 1, delay: {round: 1, kind: silent, secs: 1, x: 1}",
            "unknown key",
        ),
    ] {
        let e = start(ON, cap, Role::Mtlf, &data(block)).err().expect(block);
        assert!(e.contains(why), "{block}: {e}");
    }
    let mut fl = FlConfig::new(Capability::Client);
    fl.analytics_ids.push(AnalyticsId::UeMobility);
    let root = yaml(&data("seed: 1, shard: 1"));
    let e = resolve(ON, &Plan::Configured(fl), &root, Role::Mtlf).err();
    assert!(e.unwrap().contains("NF_LOAD only"));
}

#[test]
fn a_malformed_consumer_is_refused() {
    let full = "nwdaf: {hfl_data: {seed: 1}, hfl_consumer: {analytics: NF_LOAD}}";
    for (role, y, why) in [
        (Role::Mtlf, full, "role anlf"),
        (Role::Both, full, "role anlf"),
        (
            Role::Anlf,
            "nwdaf: {hfl_consumer: {analytics: NF_LOAD}}",
            "hfl_data",
        ),
        (
            Role::Anlf,
            "nwdaf: {hfl_data: {seed: 1}, hfl_consumer: {}}",
            "analytics",
        ),
        (
            Role::Anlf,
            "nwdaf: {hfl_data: {seed: 1}, hfl_consumer: {analytics: UE_MOBILITY}}",
            "analytics",
        ),
        (
            Role::Anlf,
            "nwdaf: {hfl_data: {seed: 1}, hfl_consumer: {analytics: NF_LOAD, threshold: 1}}",
            "unknown key",
        ),
    ] {
        let e = start(ON, None, role, y).err().expect(y);
        assert!(e.contains(why), "{y}: {e}");
    }
}
