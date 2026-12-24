//! A mirror of the gNB's seeded detection stage, `nextgsim-isac`
//! `DetectionStage` (nextgsim#713, #469 S2; the S2 design note
//! `specs/sensing-469-s2-gnb-sene.md` §6), and of the gNB's SEN2 encoding of
//! its output.
//!
//! The replay must draw what the gNB draws, so this copies the stage's
//! algorithm step for step, with the same random stream: `ChaCha8Rng` from
//! `rand_chacha` 0.3, seeded with `seed_from_u64(seed ^ nci)`, and `rand` 0.8's
//! `gen::<f64>()` and `gen_range`. Draw order per call:
//!
//! 1. **Targets**, in scene order. A point beyond `max_range_m`, or within
//!    1 mm of the sensor, is skipped with no draw. Otherwise one uniform
//!    against `pd`. If detected, one Gaussian each for range, azimuth and
//!    elevation, then one for Doppler if the point has a velocity. A
//!    detection whose noisy range lands beyond `max_range_m` is dropped after
//!    its draws.
//! 2. **False alarms.** A Knuth Poisson count with mean `fa_rate`, then three
//!    uniforms each:
//!    - range `max_range_m · U^(1/3)`;
//!    - azimuth uniform in [−180, 180);
//!    - elevation `asin(2U − 1)`;
//!    - no Doppler.
//! 3. **Ghosts**, of the target detections in order. One uniform against
//!    `ghost_rate`; if it fires, one more uniform `U`. The ghost has the same
//!    azimuth and Doppler, elevation `−el`, and range
//!    `range + ghost_extra_range_m · (1 + U)`. It is dropped beyond
//!    `max_range_m` after its draws.
//! 4. **Shuffle and cut.** A Fisher-Yates shuffle, then the list is cut to 64.
//!
//! A Gaussian is Box-Muller on `(1 − U1, U2)`: exactly two uniforms.
//!
//! The engine measures azimuth as `atan2(north, east)` (from east,
//! counter-clockwise) and Doppler in Hz, positive approaching. The gNB's SEN2
//! encoder converts to sen2/v0 (`docs/sen2-v0.md` §2):
//! - `azDeg = wrap(90° − az)`;
//! - `dopplerMps = −f_d · c / (2 f_c)`;
//! - the σ values likewise.
//!
//! [`encode`] does the same. The demo modes act on the encoder's output only:
//! - `biased` adds +2 m to `rangeM` and drops a detection that is pushed past
//!   the sensing range;
//! - `overconfident` halves every σ.

use std::f64::consts::PI;

use rand08::{Rng, SeedableRng};
use rand_chacha03::ChaCha8Rng;

use crate::tracker::linalg::V3;
use crate::tracker::{Detection, Sigma};

/// The speed of light, m/s.
const C: f64 = 299_792_458.0;
/// The most detections one call returns (the SEN2 report bound).
pub const MAX_DETECTIONS_PER_REPORT: usize = 64;
const MIN_RANGE_M: f64 = 0.01;
const MIN_TARGET_RANGE_M: f64 = 0.001;

/// The stage's model, as the gNB builds it from its `sen2.model` config.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Model {
    pub sigma_range_m: f64,
    pub sigma_az_deg: f64,
    pub sigma_el_deg: f64,
    pub sigma_doppler_hz: f64,
    pub carrier_hz: f64,
    pub pd: f64,
    pub fa_rate: f64,
    pub ghost_rate: f64,
    pub ghost_extra_range_m: f64,
    pub max_range_m: f64,
}

impl Model {
    /// The d442a demo model:
    /// - the plan's noise: σ_r 0.5 m, σ_az = σ_el 0.3°, Doppler σ 0.2 m/s at
    ///   3.5 GHz;
    /// - Pd 0.98 and a false-alarm rate of 0.02 per period (the gNB's
    ///   defaults);
    /// - ghosts at 0.05 per target detection and 4.0 m (the values S2b's
    ///   d442a config uses).
    pub fn d442a(max_range_m: f64) -> Self {
        let carrier_hz = 3.5e9;
        Self {
            sigma_range_m: 0.5,
            sigma_az_deg: 0.3,
            sigma_el_deg: 0.3,
            sigma_doppler_hz: 0.2 * 2.0 * carrier_hz / C,
            carrier_hz,
            pd: 0.98,
            fa_rate: 0.02,
            ghost_rate: 0.05,
            ghost_extra_range_m: 4.0,
            max_range_m,
        }
    }
}

/// One scene point: a position and, once known, a velocity. No identity.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ScenePoint {
    pub position: V3,
    pub velocity: Option<V3>,
}

/// What made a detection (the stage's `DetectionKind`; never encoded).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Target,
    FalseAlarm,
    Ghost,
}

/// A detection in the engine's conventions.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct EngineDetection {
    pub range_m: f64,
    /// From east, counter-clockwise, degrees in [−180, 180).
    pub az_deg: f64,
    pub el_deg: f64,
    /// Hz, positive approaching.
    pub doppler_hz: Option<f64>,
    pub sigma_range_m: f64,
    pub sigma_az_deg: f64,
    pub sigma_el_deg: f64,
    pub sigma_doppler_hz: Option<f64>,
    pub kind: Kind,
}

/// The stage: a model and one random stream.
#[derive(Debug, Clone)]
pub struct Stage {
    model: Model,
    rng: ChaCha8Rng,
}

impl Stage {
    /// The gNB seeds its stage with `seed ^ nci`.
    pub fn new(model: Model, seed: u64, nci: u64) -> Self {
        Self {
            model,
            rng: ChaCha8Rng::seed_from_u64(seed ^ nci),
        }
    }

    fn uniform(&mut self) -> f64 {
        self.rng.gen::<f64>()
    }

    fn gaussian(&mut self) -> f64 {
        let u1 = 1.0 - self.uniform();
        let u2 = self.uniform();
        (-2.0 * u1.ln()).sqrt() * (2.0 * PI * u2).cos()
    }

    fn poisson(&mut self, lambda: f64) -> usize {
        if lambda <= 0.0 {
            return 0;
        }
        let limit = (-lambda).exp();
        let mut k = 0usize;
        let mut p = 1.0;
        loop {
            p *= self.uniform();
            if p <= limit || k >= MAX_DETECTIONS_PER_REPORT {
                return k;
            }
            k += 1;
        }
    }

    /// One report period's detections by a sensor at `sensor` of `scene`.
    pub fn detect(&mut self, sensor: V3, scene: &[ScenePoint]) -> Vec<EngineDetection> {
        let m = self.model;
        let mut out: Vec<EngineDetection> = Vec::new();
        for point in scene {
            let d = [
                point.position[0] - sensor[0],
                point.position[1] - sensor[1],
                point.position[2] - sensor[2],
            ];
            let r = (d[0] * d[0] + d[1] * d[1] + d[2] * d[2]).sqrt();
            if !r.is_finite() || r > m.max_range_m || r < MIN_TARGET_RANGE_M {
                continue;
            }
            if self.uniform() >= m.pd {
                continue;
            }
            let az = d[1].atan2(d[0]).to_degrees();
            let el = (d[2] / r).clamp(-1.0, 1.0).asin().to_degrees();
            let range_m = (r + m.sigma_range_m * self.gaussian()).max(MIN_RANGE_M);
            let az_deg = wrap_deg(az + m.sigma_az_deg * self.gaussian());
            let el_deg = (el + m.sigma_el_deg * self.gaussian()).clamp(-90.0, 90.0);
            let doppler_hz = point.velocity.map(|v| {
                let range_rate = (v[0] * d[0] + v[1] * d[1] + v[2] * d[2]) / r;
                -2.0 * range_rate * m.carrier_hz / C + m.sigma_doppler_hz * self.gaussian()
            });
            if range_m > m.max_range_m {
                continue;
            }
            out.push(EngineDetection {
                range_m,
                az_deg,
                el_deg,
                doppler_hz,
                sigma_range_m: m.sigma_range_m,
                sigma_az_deg: m.sigma_az_deg,
                sigma_el_deg: m.sigma_el_deg,
                sigma_doppler_hz: doppler_hz.map(|_| m.sigma_doppler_hz),
                kind: Kind::Target,
            });
        }
        for _ in 0..self.poisson(m.fa_rate) {
            let range_m = (m.max_range_m * self.uniform().cbrt()).max(MIN_RANGE_M);
            let az_deg = wrap_deg(self.uniform() * 360.0 - 180.0);
            let el_deg = (2.0 * self.uniform() - 1.0).asin().to_degrees();
            out.push(EngineDetection {
                range_m,
                az_deg,
                el_deg,
                doppler_hz: None,
                sigma_range_m: m.sigma_range_m,
                sigma_az_deg: m.sigma_az_deg,
                sigma_el_deg: m.sigma_el_deg,
                sigma_doppler_hz: None,
                kind: Kind::FalseAlarm,
            });
        }
        let targets: Vec<EngineDetection> = out
            .iter()
            .filter(|d| d.kind == Kind::Target)
            .copied()
            .collect();
        for det in targets {
            if self.uniform() >= m.ghost_rate {
                continue;
            }
            let range_m = det.range_m + m.ghost_extra_range_m * (1.0 + self.uniform());
            if range_m > m.max_range_m {
                continue;
            }
            out.push(EngineDetection {
                range_m,
                el_deg: -det.el_deg,
                kind: Kind::Ghost,
                ..det
            });
        }
        for i in (1..out.len()).rev() {
            let j = self.rng.gen_range(0..=i);
            out.swap(i, j);
        }
        out.truncate(MAX_DETECTIONS_PER_REPORT);
        out
    }
}

/// `deg` wrapped into [−180, 180).
pub fn wrap_deg(deg: f64) -> f64 {
    let w = (deg + 180.0).rem_euclid(360.0) - 180.0;
    if w >= 180.0 {
        w - 360.0
    } else {
        w
    }
}

/// The gNB's demo mode, applied to the encoder's output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Honest,
    /// +2 m on `rangeM`; a detection pushed past the sensing range is dropped.
    Biased,
    /// Every σ halved.
    Overconfident,
    /// Every σ stated 1.5 times too large. A control of the replay only: the
    /// gNB has no such mode.
    Underconfident,
}

/// Every stated σ times `k`.
fn scale_sigmas(s: &mut Sigma, k: f64) {
    s.range_m *= k;
    s.az_deg *= k;
    s.el_deg *= k;
    s.doppler_mps = s.doppler_mps.map(|d| d * k);
}

/// The SEN2 encoding of an engine detection (sen2/v0 conventions), after the
/// demo mode; `None` when `biased` pushes it past `sensing_range_m`.
pub fn encode(
    d: &EngineDetection,
    carrier_hz: f64,
    sensing_range_m: f64,
    mode: Mode,
) -> Option<Detection> {
    let hz_to_mps = C / (2.0 * carrier_hz);
    let mut out = Detection {
        range_m: d.range_m,
        az_deg: wrap_deg(90.0 - d.az_deg),
        el_deg: d.el_deg,
        doppler_mps: d.doppler_hz.map(|f| -f * hz_to_mps),
        sigma: Sigma {
            range_m: d.sigma_range_m,
            az_deg: d.sigma_az_deg,
            el_deg: d.sigma_el_deg,
            doppler_mps: d.sigma_doppler_hz.map(|s| s * hz_to_mps),
        },
    };
    match mode {
        Mode::Honest => {}
        Mode::Biased => {
            out.range_m += 2.0;
            if out.range_m > sensing_range_m {
                return None;
            }
        }
        Mode::Overconfident => scale_sigmas(&mut out.sigma, 0.5),
        Mode::Underconfident => scale_sigmas(&mut out.sigma, 1.5),
    }
    Some(out)
}
