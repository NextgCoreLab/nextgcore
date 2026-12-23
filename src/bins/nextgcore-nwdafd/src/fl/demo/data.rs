//! D445E's seeded data, the local training and the scoring (nextgsim#482 PR 5).
//! Non-normative: 3GPP leaves the model, the algorithm and the metric open.
//!
//! # The data
//! Two synthetic NF-load regimes, one per FL client: AR(5) series with their
//! own level, coefficients and noise, so the clients' data are non-IID. Every
//! sample is a pure function of `(seed, stream, step)`. The shards are unequal
//! ([`SHARD_SAMPLES`]). The hold-out is a **50/50 mixture of both regimes**, from
//! streams no shard uses.
//!
//! On such a mixture a model that saw one regime only is at a disadvantage by
//! construction. "The federated model beats each local-only model" is therefore
//! a statement about this data, not a general one.
//!
//! # The model
//! Six weights: five lag coefficients, oldest first, and a bias, on inputs
//! scaled by [`CENTRE`] and [`SCALE`] so that gradient descent converges. The
//! model served is the same function on the raw series ([`served`]), rounded to
//! float32 as the ONNX artefact is, so the server's score and the score of
//! whoever downloads the artefact agree bit for bit.
//!
//! Only `+ - * /` on f64 in a fixed order is used, no libm: a seed gives the same
//! bits on every platform.

/// The number of lags: the window of the NF_LOAD predictor.
pub const LAGS: usize = crate::ml_service::OLS_EXPORT_WINDOW;
/// The number of weights: the lags and the bias.
pub const DIMENSION: usize = LAGS + 1;
/// The training samples of client 1 and client 2.
pub const SHARD_SAMPLES: [usize; 2] = [600, 200];
/// The hold-out samples per regime.
pub const HOLDOUT_SAMPLES: usize = 300;
/// The inputs' fixed centre and scale, the same for everyone: they are not
/// computed from anyone's data.
pub const CENTRE: f64 = 0.5;
pub const SCALE: f64 = 0.1;
/// Full-batch gradient steps per FL round, and their size.
pub const LOCAL_STEPS: usize = 5;
pub const LEARNING_RATE: f64 = 0.02;
/// Steps a series runs before its first sample is used.
const BURN_IN: usize = 64;

/// A client's regime.
struct Regime {
    level: f64,
    /// The AR coefficients, lag 1 first.
    phi: [f64; LAGS],
    /// The half-width of the uniform noise.
    noise: f64,
}

const REGIMES: [Regime; 2] = [
    Regime {
        level: 0.42,
        phi: [0.55, 0.20, 0.0, -0.10, 0.0],
        noise: 0.10,
    },
    Regime {
        level: 0.60,
        phi: [0.10, 0.45, 0.20, 0.0, 0.10],
        noise: 0.08,
    },
];

/// One sample: the scaled window, oldest first, and the scaled next value.
#[derive(Debug, Clone, PartialEq)]
pub struct Sample {
    pub window: [f64; LAGS],
    pub next: f64,
}

/// splitmix64: a fixed, well-mixed hash of `x`.
fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// Uniform in [-1, 1) at `step` of `stream`.
fn noise(seed: u64, stream: u64, step: u64) -> f64 {
    let h = splitmix64(seed ^ splitmix64((stream << 32) | step));
    (h >> 11) as f64 / (1u64 << 53) as f64 * 2.0 - 1.0
}

/// `n` samples of regime `r` from `stream`.
fn samples(seed: u64, r: usize, stream: u64, n: usize) -> Vec<Sample> {
    let regime = &REGIMES[r];
    let mut x = [regime.level; LAGS];
    let mut out = Vec::with_capacity(n);
    for step in 0..BURN_IN + n {
        let mut next = regime.level + regime.noise * noise(seed, stream, step as u64);
        for (phi, past) in regime.phi.iter().zip(x.iter().rev()) {
            next += phi * (past - regime.level);
        }
        let next = next.clamp(0.0, 1.0);
        if step >= BURN_IN {
            out.push(Sample {
                window: x.map(|v| (v - CENTRE) / SCALE),
                next: (next - CENTRE) / SCALE,
            });
        }
        x.rotate_left(1);
        x[LAGS - 1] = next;
    }
    out
}

/// The training shard of client `r` (0 or 1).
pub fn shard(seed: u64, r: usize) -> Vec<Sample> {
    samples(seed, r, r as u64, SHARD_SAMPLES[r])
}

/// The hold-out of regime `r` alone.
pub fn own_holdout(seed: u64, r: usize) -> Vec<Sample> {
    samples(seed, r, 2 + r as u64, HOLDOUT_SAMPLES)
}

/// The scoring hold-out: both regimes in equal parts.
pub fn holdout(seed: u64) -> Vec<Sample> {
    let mut all = own_holdout(seed, 0);
    all.extend(own_holdout(seed, 1));
    all
}

fn predict(weights: &[f64], s: &Sample) -> f64 {
    let mut y = weights[LAGS];
    for (w, x) in weights.iter().zip(&s.window) {
        y += w * x;
    }
    y
}

/// The mean squared error of `weights` on `data`, in squared load units.
fn scaled_mse(weights: &[f64], data: &[Sample]) -> f64 {
    let mut sum = 0.0;
    for s in data {
        let e = predict(weights, s) - s.next;
        sum += e * e;
    }
    sum / data.len() as f64 * (SCALE * SCALE)
}

/// One FL round at a client: [`LOCAL_STEPS`] full-batch gradient steps from
/// `global`. The new weights and their loss on `data`.
pub fn train(global: &[f64], data: &[Sample]) -> (Vec<f64>, f64) {
    let mut w = global.to_vec();
    for _ in 0..LOCAL_STEPS {
        let mut grad = [0.0; DIMENSION];
        for s in data {
            let e = predict(&w, s) - s.next;
            for (g, x) in grad.iter_mut().zip(&s.window) {
                *g += e * x;
            }
            grad[LAGS] += e;
        }
        for (w, g) in w.iter_mut().zip(&grad) {
            *w -= LEARNING_RATE * 2.0 * g / data.len() as f64;
        }
    }
    let loss = scaled_mse(&w, data);
    (w, loss)
}

/// The least-squares weights on `data`: the best model these data allow, which
/// the baselines use. `None` when the normal equations are singular.
pub fn fit(data: &[Sample]) -> Option<Vec<f64>> {
    let mut m = [[0.0f64; DIMENSION + 1]; DIMENSION];
    for s in data {
        let mut row = [1.0; DIMENSION];
        row[..LAGS].copy_from_slice(&s.window);
        for i in 0..DIMENSION {
            for j in 0..DIMENSION {
                m[i][j] += row[i] * row[j];
            }
            m[i][DIMENSION] += row[i] * s.next;
        }
    }
    // Gauss-Jordan with partial pivoting.
    for c in 0..DIMENSION {
        let p = (c..DIMENSION).max_by(|a, b| m[*a][c].abs().total_cmp(&m[*b][c].abs()))?;
        if m[p][c].abs() < 1e-9 {
            return None;
        }
        m.swap(c, p);
        let pivot = m[c];
        for (r, row) in m.iter_mut().enumerate() {
            if r != c {
                let f = row[c] / pivot[c];
                for (v, p) in row.iter_mut().zip(&pivot) {
                    *v -= f * p;
                }
            }
        }
    }
    Some((0..DIMENSION).map(|i| m[i][DIMENSION] / m[i][i]).collect())
}

/// `weights` as a linear function of the raw window, `(coefficients,
/// intercept)`, rounded to float32: what the ONNX artefact holds.
pub fn served(weights: &[f64]) -> (Vec<f64>, f64) {
    let coefficients = &weights[..LAGS];
    let mut intercept = CENTRE + SCALE * weights[LAGS];
    for c in coefficients {
        intercept -= CENTRE * c;
    }
    let round = |v: f64| f64::from(v as f32);
    (
        coefficients.iter().copied().map(round).collect(),
        round(intercept),
    )
}

/// The MSE of a served model on `data`, in squared load units.
pub fn served_mse(coefficients: &[f64], intercept: f64, data: &[Sample]) -> f64 {
    let mut sum = 0.0;
    for s in data {
        let mut y = intercept;
        for (c, x) in coefficients.iter().zip(&s.window) {
            y += c * (CENTRE + SCALE * x);
        }
        let e = y - (CENTRE + SCALE * s.next);
        sum += e * e;
    }
    sum / data.len() as f64
}

/// [`served_mse`] of `weights` as they would be served.
pub fn mse(weights: &[f64], data: &[Sample]) -> f64 {
    let (coefficients, intercept) = served(weights);
    served_mse(&coefficients, intercept, data)
}

/// The accuracy in percent (non-normative): `max(0, 1 - MSE / Var(y)) * 100`.
pub fn accuracy(mse: f64, data: &[Sample]) -> f64 {
    let n = data.len() as f64;
    let mean = data.iter().map(|s| s.next).sum::<f64>() / n;
    let var = data
        .iter()
        .map(|s| (s.next - mean) * (s.next - mean))
        .sum::<f64>()
        / n
        * (SCALE * SCALE);
    (1.0 - mse / var).max(0.0) * 100.0
}

/// FNV-1a over the weights' f64 bits, big endian.
pub fn digest(weights: &[f64]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for byte in weights.iter().flat_map(|w| w.to_bits().to_be_bytes()) {
        h = (h ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
    }
    h
}
