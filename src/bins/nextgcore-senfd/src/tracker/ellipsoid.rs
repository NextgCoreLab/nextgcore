//! The joint 3-D 95 % confidence ellipsoid of a position estimate
//! (nextgsim#469 plan §5 item 7, lens A 469-1).
//!
//! A Gaussian position error `x ~ N(μ, P)` lies inside
//! `{x : (x − μ)ᵀ P⁻¹ (x − μ) ≤ χ²₃(0.95)}` with probability 0.95. The
//! ellipsoid's semi-axes are `√χ²₃(0.95) ≈ 2.7955` times the 1-σ axes. senfd
//! reports a TS 29.572 `PointAltitudeUncertainty` with `confidence: 95` and no
//! `vConfidence`, its horizontal ellipse and altitude uncertainty scaled by
//! that same factor; the coverage check (`cov95`) is the exact ellipsoid test.

use super::linalg::{self, M3, V3};

/// The 0.95 quantile of χ² with 3 degrees of freedom.
pub const CHI2_3_95: f64 = 7.814_727_903_251_178;

/// `√χ²₃(0.95)`: the 1-σ to 95 % scale of each axis.
pub fn scale95() -> f64 {
    CHI2_3_95.sqrt()
}

/// A position estimate's 95 % ellipsoid: its centre and covariance (ENU,
/// metres).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Ellipsoid95 {
    pub center: V3,
    pub cov: M3,
}

/// The ellipsoid's projection onto the TS 29.572 `PointAltitudeUncertainty`
/// members, in metres and degrees.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GadAxes {
    /// `uncertaintyEllipse.semiMajor`.
    pub semi_major_m: f64,
    /// `uncertaintyEllipse.semiMinor`.
    pub semi_minor_m: f64,
    /// `uncertaintyEllipse.orientationMajor`: the major axis, clockwise from
    /// north, in [0, 180).
    pub orientation_major_deg: f64,
    /// `uncertaintyAltitude`.
    pub uncertainty_altitude_m: f64,
}

impl Ellipsoid95 {
    /// `(p − μ)ᵀ P⁻¹ (p − μ)`; `None` when the covariance is singular.
    pub fn mahalanobis2(&self, p: &V3) -> Option<f64> {
        let inv = linalg::inv3(&self.cov)?;
        let d = [
            p[0] - self.center[0],
            p[1] - self.center[1],
            p[2] - self.center[2],
        ];
        Some(linalg::quad3(&inv, &d))
    }

    /// Whether `p` lies inside the joint 3-D 95 % ellipsoid (boundary
    /// included). A singular covariance contains nothing.
    pub fn contains(&self, p: &V3) -> bool {
        self.mahalanobis2(p).is_some_and(|d2| d2 <= CHI2_3_95)
    }

    /// The horizontal ellipse (the e-n marginal) and the altitude uncertainty,
    /// each scaled to the joint 3-D 95 % ellipsoid.
    pub fn gad_axes(&self) -> GadAxes {
        let k = scale95();
        let (l1, l2, theta) = linalg::eig_sym2(self.cov[0][0], self.cov[0][1], self.cov[1][1]);
        // theta is measured from east towards north; a bearing is measured
        // from north towards east.
        let bearing = theta.cos().atan2(theta.sin()).to_degrees();
        let orientation = bearing.rem_euclid(180.0);
        GadAxes {
            semi_major_m: k * l1.max(0.0).sqrt(),
            semi_minor_m: k * l2.max(0.0).sqrt(),
            orientation_major_deg: if orientation >= 180.0 {
                0.0
            } else {
                orientation
            },
            uncertainty_altitude_m: k * self.cov[2][2].max(0.0).sqrt(),
        }
    }
}
