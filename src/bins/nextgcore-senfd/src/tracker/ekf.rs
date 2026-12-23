//! The constant-velocity extended Kalman filter (nextgsim#469 plan §5 item 5).
//!
//! The state is `[e, n, u, ve, vn, vu]` in the deployment's shared ENU frame
//! (metres, metres per second). A SenE measures the object in polar form from
//! its own position: range, azimuth as a bearing from north towards east, and
//! elevation above the e-n plane, the sen2/v0 conventions (`docs/sen2-v0.md`
//! §2). The filter linearises that model at the predicted state.

use super::linalg::{self, M3, M6, V3, V6};
use super::Detection;

/// A state and its covariance.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Estimate {
    pub x: V6,
    pub p: M6,
}

/// Below this horizontal distance (metres) between the object and the SenE the
/// azimuth is undefined: the detection is not used for an update.
pub const MIN_HORIZONTAL_M: f64 = 1e-3;

/// `a` wrapped into [−π, π).
pub fn wrap_pi(a: f64) -> f64 {
    (a + std::f64::consts::PI).rem_euclid(std::f64::consts::TAU) - std::f64::consts::PI
}

/// The polar measurement of an ENU position seen from `sene`, as
/// `[range m, azimuth rad in [−π, π), elevation rad]`.
pub fn polar_of(pos: &V3, sene: &V3) -> V3 {
    let d = [pos[0] - sene[0], pos[1] - sene[1], pos[2] - sene[2]];
    let rho = (d[0] * d[0] + d[1] * d[1]).sqrt();
    let r = (rho * rho + d[2] * d[2]).sqrt();
    [r, wrap_pi(d[0].atan2(d[1])), d[2].atan2(rho)]
}

/// The ENU position of a polar measurement `[range m, az rad, el rad]` from
/// `sene` (`docs/sen2-v0.md` §2).
pub fn enu_of(z: &V3, sene: &V3) -> V3 {
    let (r, az, el) = (z[0], z[1], z[2]);
    [
        sene[0] + r * el.cos() * az.sin(),
        sene[1] + r * el.cos() * az.cos(),
        sene[2] + r * el.sin(),
    ]
}

/// The detection's measurement `[range m, az rad, el rad]` and its noise
/// covariance (diagonal, from its own 1-σ values).
pub fn measurement(d: &Detection) -> (V3, M3) {
    let z = [d.range_m, d.az_deg.to_radians(), d.el_deg.to_radians()];
    let s = [
        d.sigma.range_m,
        d.sigma.az_deg.to_radians(),
        d.sigma.el_deg.to_radians(),
    ];
    let mut r = [[0.0; 3]; 3];
    for i in 0..3 {
        r[i][i] = s[i] * s[i];
    }
    (z, r)
}

/// The state transition and the white-noise-acceleration process noise over
/// `dt` seconds, with spectral density `q` (m²/s³) on each axis.
fn transition(dt: f64, q: f64) -> (M6, M6) {
    let mut f = linalg::identity::<6>();
    let mut qm = [[0.0; 6]; 6];
    let (q11, q12, q22) = (q * dt * dt * dt / 3.0, q * dt * dt / 2.0, q * dt);
    for i in 0..3 {
        f[i][i + 3] = dt;
        qm[i][i] = q11;
        qm[i][i + 3] = q12;
        qm[i + 3][i] = q12;
        qm[i + 3][i + 3] = q22;
    }
    (f, qm)
}

/// The estimate predicted `dt` seconds ahead (`dt` ≥ 0).
pub fn predict(est: &Estimate, dt: f64, q: f64) -> Estimate {
    if dt <= 0.0 {
        return *est;
    }
    let (f, qm) = transition(dt, q);
    let x = linalg::mul_v(&f, &est.x);
    let p = linalg::add(&linalg::mul(&linalg::mul(&f, &est.p), &linalg::t(&f)), &qm);
    Estimate {
        x,
        p: linalg::symmetrize(&p),
    }
}

/// The measurement Jacobian at `x` seen from `sene`; `None` when the object is
/// (almost) straight above or below the SenE or on it.
fn jacobian(x: &V6, sene: &V3) -> Option<[[f64; 6]; 3]> {
    let d = [x[0] - sene[0], x[1] - sene[1], x[2] - sene[2]];
    let rho2 = d[0] * d[0] + d[1] * d[1];
    let rho = rho2.sqrt();
    let r2 = rho2 + d[2] * d[2];
    let r = r2.sqrt();
    if rho < MIN_HORIZONTAL_M || !r.is_finite() {
        return None;
    }
    let mut h = [[0.0; 6]; 3];
    h[0][0] = d[0] / r;
    h[0][1] = d[1] / r;
    h[0][2] = d[2] / r;
    h[1][0] = d[1] / rho2;
    h[1][1] = -d[0] / rho2;
    h[2][0] = -d[0] * d[2] / (r2 * rho);
    h[2][1] = -d[1] * d[2] / (r2 * rho);
    h[2][2] = rho / r2;
    Some(h)
}

/// The innovation of measurement `z` (noise `r`) against the predicted
/// estimate, ready to gate and to apply.
#[derive(Debug, Clone, Copy)]
pub struct Innovation {
    pub nu: V3,
    pub s_inv: M3,
    /// The squared Mahalanobis distance `νᵀ S⁻¹ ν` (3 degrees of freedom).
    pub d2: f64,
    h: [[f64; 6]; 3],
}

pub fn innovation(est: &Estimate, z: &V3, r: &M3, sene: &V3) -> Option<Innovation> {
    let h = jacobian(&est.x, sene)?;
    let zp = polar_of(&[est.x[0], est.x[1], est.x[2]], sene);
    let nu = [z[0] - zp[0], wrap_pi(z[1] - zp[1]), z[2] - zp[2]];
    let s = linalg::add(&linalg::mul(&linalg::mul(&h, &est.p), &linalg::t(&h)), r);
    let s_inv = linalg::inv3(&linalg::symmetrize(&s))?;
    let d2 = linalg::quad3(&s_inv, &nu);
    if !d2.is_finite() {
        return None;
    }
    Some(Innovation { nu, s_inv, d2, h })
}

/// The most Gauss-Newton steps of the iterated update.
pub const MAX_ITERATIONS: usize = 10;

/// The estimate updated with measurement `z` (noise `r`) from `sene`, whose
/// innovation against `est` is `inn`.
///
/// The update is the **iterated** EKF (Gauss-Newton on the polar model): it
/// relinearises at the updated state until the step is below a micrometre,
/// at most [`MAX_ITERATIONS`] times. One linearisation at the prediction is not
/// enough while a track is young: with a 5 m/s velocity prior a 10 m/s object
/// lands ~10 m from its prediction, and a single polar linearisation there
/// misplaces the update by metres, so the next detection falls outside the
/// gate. The covariance is the Joseph form at the final linearisation.
pub fn update(est: &Estimate, inn: &Innovation, z: &V3, r: &M3, sene: &V3) -> Estimate {
    let (mut h, mut s_inv) = (inn.h, inn.s_inv);
    let mut xi = est.x;
    let mut k = [[0.0; 3]; 6];
    for _ in 0..MAX_ITERATIONS {
        k = linalg::mul(&linalg::mul(&est.p, &linalg::t(&h)), &s_inv); // 6×3
                                                                       // z − h(xᵢ) − Hᵢ (x̂ − xᵢ)
        let zp = polar_of(&[xi[0], xi[1], xi[2]], sene);
        let mut dxp = [0.0; 6];
        for n in 0..6 {
            dxp[n] = est.x[n] - xi[n];
        }
        let hd = linalg::mul_v(&h, &dxp);
        let nu = [
            z[0] - zp[0] - hd[0],
            wrap_pi(z[1] - zp[1]) - hd[1],
            z[2] - zp[2] - hd[2],
        ];
        let dx = linalg::mul_v(&k, &nu);
        let mut next = est.x;
        for n in 0..6 {
            next[n] += dx[n];
        }
        let step = (0..3).map(|n| (next[n] - xi[n]).abs()).fold(0.0, f64::max);
        xi = next;
        if step < 1e-6 {
            break;
        }
        // Relinearise at the new state; if that is impossible (straight above
        // the SenE, singular S), keep the step just taken.
        let Some(hn) = jacobian(&xi, sene) else { break };
        let sn = linalg::add(&linalg::mul(&linalg::mul(&hn, &est.p), &linalg::t(&hn)), r);
        let Some(sn_inv) = linalg::inv3(&linalg::symmetrize(&sn)) else {
            break;
        };
        h = hn;
        s_inv = sn_inv;
    }
    let i_kh = linalg::sub(&linalg::identity::<6>(), &linalg::mul(&k, &h));
    let p = linalg::add(
        &linalg::mul(&linalg::mul(&i_kh, &est.p), &linalg::t(&i_kh)),
        &linalg::mul(&linalg::mul(&k, r), &linalg::t(&k)),
    );
    Estimate {
        x: xi,
        p: linalg::symmetrize(&p),
    }
}

/// The range rate of the object at `x` seen from `sene` (dr/dt in m/s,
/// positive receding: `docs/sen2-v0.md` §2) and its gradient in `x`; `None`
/// when the object is on the SenE.
pub fn range_rate(x: &V6, sene: &V3) -> Option<(f64, V6)> {
    let d = [x[0] - sene[0], x[1] - sene[1], x[2] - sene[2]];
    let r = (d[0] * d[0] + d[1] * d[1] + d[2] * d[2]).sqrt();
    if r < MIN_HORIZONTAL_M || !r.is_finite() {
        return None;
    }
    let rate = (d[0] * x[3] + d[1] * x[4] + d[2] * x[5]) / r;
    let mut h = [0.0; 6];
    for i in 0..3 {
        h[i] = (x[i + 3] - rate * d[i] / r) / r;
        h[i + 3] = d[i] / r;
    }
    Some((rate, h))
}

/// The squared distance of a measured range rate (m/s, 1-σ `sigma`) from the
/// one `est` predicts, in its standard deviations (1 degree of freedom).
pub fn range_rate_d2(est: &Estimate, rate: f64, sigma: f64, sene: &V3) -> Option<f64> {
    let (predicted, h) = range_rate(&est.x, sene)?;
    let ph = linalg::mul_v(&est.p, &h);
    let s = h.iter().zip(&ph).map(|(a, b)| a * b).sum::<f64>() + sigma * sigma;
    let d2 = (rate - predicted).powi(2) / s;
    (s > 0.0 && d2.is_finite()).then_some(d2)
}

/// A new estimate from one detection: the position is the detection's, with
/// the polar noise carried into ENU through the conversion's Jacobian; the
/// velocity is zero with standard deviation `sigma_v` (m/s) on each axis.
pub fn initiate(z: &V3, r: &M3, sene: &V3, sigma_v: f64) -> Estimate {
    let pos = enu_of(z, sene);
    let (rg, az, el) = (z[0], z[1], z[2]);
    let g = [
        [
            el.cos() * az.sin(),
            rg * el.cos() * az.cos(),
            -rg * el.sin() * az.sin(),
        ],
        [
            el.cos() * az.cos(),
            -rg * el.cos() * az.sin(),
            -rg * el.sin() * az.cos(),
        ],
        [el.sin(), 0.0, rg * el.cos()],
    ];
    let pp = linalg::symmetrize(&linalg::mul(&linalg::mul(&g, r), &linalg::t(&g)));
    let mut p = [[0.0; 6]; 6];
    for i in 0..3 {
        for j in 0..3 {
            p[i][j] = pp[i][j];
        }
        p[i + 3][i + 3] = sigma_v * sigma_v;
    }
    Estimate {
        x: [pos[0], pos[1], pos[2], 0.0, 0.0, 0.0],
        p,
    }
}
