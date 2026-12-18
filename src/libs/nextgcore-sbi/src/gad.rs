//! TS 29.572 GAD shapes and the typed horizontal-with-vertical velocity
//! (nextgsim#469 C2).
//!
//! The SBI JSON forms of the TS 23.032 shapes, as TS 29.572 defines them:
//!
//! - `GeographicalCoordinates` (§6.1.6.2.4), `UncertaintyEllipse` (§6.1.6.2.22);
//! - `GeographicArea` (§6.1.6.2.5), tagged on `shape` (`GADShape`'s
//!   discriminator, `TS29572_Nlmf_Location.yaml` `GADShape`), over `Point`,
//!   `PointUncertaintyCircle`, `PointUncertaintyEllipse`, `Polygon`,
//!   `PointAltitude`, `PointAltitudeUncertainty` and `EllipsoidArc`
//!   (§6.1.6.2.6-§6.1.6.2.12);
//! - `HorizontalVelocity` (§6.1.6.2.18) and `HorizontalWithVerticalVelocity`
//!   (§6.1.6.2.19), two of the `VelocityEstimate` alternatives (§6.1.6.2.17),
//!   with `VerticalDirection` (§6.1.6.3.13). Their speeds are in km/h.
//!
//! lmfd's location responses and notifications use these types (it re-exports
//! them), so their JSON is lmfd's wire format, pinned by golden tests here and
//! in lmfd. The TS 23.032 octet encodings stay in lmfd.

use serde::{Deserialize, Serialize};

/// `SupportedGADShapes` string values (TS 29.572 §6.1.6.3.4) for the shapes
/// [`GeographicArea`] models. Kept as `&str` constants so an (extensible) shape
/// list such as lmfd's `supportedGADShapes` can be matched without forcing a
/// closed enum on the wire.
pub mod shape {
    pub const POINT: &str = "POINT";
    pub const POINT_UNCERTAINTY_CIRCLE: &str = "POINT_UNCERTAINTY_CIRCLE";
    pub const POINT_UNCERTAINTY_ELLIPSE: &str = "POINT_UNCERTAINTY_ELLIPSE";
    pub const POLYGON: &str = "POLYGON";
    pub const POINT_ALTITUDE: &str = "POINT_ALTITUDE";
    pub const POINT_ALTITUDE_UNCERTAINTY: &str = "POINT_ALTITUDE_UNCERTAINTY";
    pub const ELLIPSOID_ARC: &str = "ELLIPSOID_ARC";
}

/// `GeographicalCoordinates` (TS 29.572 §6.1.6.2.4): decimal-degree lon/lat.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq)]
pub struct GeographicalCoordinates {
    pub lon: f64,
    pub lat: f64,
}

/// `UncertaintyEllipse` (TS 29.572 §6.1.6.2.22).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq)]
pub struct UncertaintyEllipse {
    #[serde(rename = "semiMajor")]
    pub semi_major: f64,
    #[serde(rename = "semiMinor")]
    pub semi_minor: f64,
    #[serde(rename = "orientationMajor")]
    pub orientation_major: u16,
}

/// `GeographicArea` (TS 29.572 §6.1.6.2.5): a TS 23.032 shape, tagged on
/// `shape`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "shape")]
pub enum GeographicArea {
    /// `Point` (§6.1.6.2.6).
    #[serde(rename = "POINT")]
    Point { point: GeographicalCoordinates },
    /// `PointUncertaintyCircle` (§6.1.6.2.7).
    #[serde(rename = "POINT_UNCERTAINTY_CIRCLE")]
    PointUncertaintyCircle {
        point: GeographicalCoordinates,
        uncertainty: f64,
    },
    /// `PointUncertaintyEllipse` (§6.1.6.2.8).
    #[serde(rename = "POINT_UNCERTAINTY_ELLIPSE")]
    PointUncertaintyEllipse {
        point: GeographicalCoordinates,
        #[serde(rename = "uncertaintyEllipse")]
        uncertainty_ellipse: UncertaintyEllipse,
        confidence: u8,
    },
    /// `Polygon` (§6.1.6.2.9).
    #[serde(rename = "POLYGON")]
    Polygon {
        #[serde(rename = "pointList")]
        point_list: Vec<GeographicalCoordinates>,
    },
    /// `PointAltitude` (§6.1.6.2.10).
    #[serde(rename = "POINT_ALTITUDE")]
    PointAltitude {
        point: GeographicalCoordinates,
        altitude: f64,
    },
    /// `PointAltitudeUncertainty` (§6.1.6.2.11). `confidence` is the
    /// horizontal confidence when `vConfidence` is present.
    #[serde(rename = "POINT_ALTITUDE_UNCERTAINTY")]
    PointAltitudeUncertainty {
        point: GeographicalCoordinates,
        altitude: f64,
        #[serde(rename = "uncertaintyEllipse")]
        uncertainty_ellipse: UncertaintyEllipse,
        #[serde(rename = "uncertaintyAltitude")]
        uncertainty_altitude: f64,
        confidence: u8,
        #[serde(rename = "vConfidence", skip_serializing_if = "Option::is_none")]
        v_confidence: Option<u8>,
    },
    /// `EllipsoidArc` (§6.1.6.2.12).
    #[serde(rename = "ELLIPSOID_ARC")]
    EllipsoidArc {
        point: GeographicalCoordinates,
        #[serde(rename = "innerRadius")]
        inner_radius: u32,
        #[serde(rename = "uncertaintyRadius")]
        uncertainty_radius: f64,
        #[serde(rename = "offsetAngle")]
        offset_angle: u16,
        #[serde(rename = "includedAngle")]
        included_angle: u16,
        confidence: u8,
    },
}

impl GeographicArea {
    /// The `shape` discriminator value carried on the wire.
    pub fn shape(&self) -> &'static str {
        match self {
            GeographicArea::Point { .. } => shape::POINT,
            GeographicArea::PointUncertaintyCircle { .. } => shape::POINT_UNCERTAINTY_CIRCLE,
            GeographicArea::PointUncertaintyEllipse { .. } => shape::POINT_UNCERTAINTY_ELLIPSE,
            GeographicArea::Polygon { .. } => shape::POLYGON,
            GeographicArea::PointAltitude { .. } => shape::POINT_ALTITUDE,
            GeographicArea::PointAltitudeUncertainty { .. } => shape::POINT_ALTITUDE_UNCERTAINTY,
            GeographicArea::EllipsoidArc { .. } => shape::ELLIPSOID_ARC,
        }
    }
}

/// `VerticalDirection` (TS 29.572 §6.1.6.3.13): the direction of a vertical
/// speed.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VerticalDirection {
    Upward,
    Downward,
}

/// `HorizontalVelocity` (TS 29.572 §6.1.6.2.18), both members mandatory: a
/// `VelocityEstimate` alternative for a fix with no vertical velocity.
///
/// `hSpeed` is in **kilometres per hour** (`HorizontalSpeed` 0..2047) and
/// `bearing` in whole degrees clockwise from North (`Angle` 0..360). Build one
/// from a velocity in metres per second with [`HorizontalVelocity::from_en_mps`].
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub struct HorizontalVelocity {
    #[serde(rename = "hSpeed")]
    pub h_speed: f64,
    pub bearing: u16,
}

/// `HorizontalWithVerticalVelocity` (TS 29.572 §6.1.6.2.19), all four members
/// mandatory.
///
/// Units are the spec's: `hSpeed` and `vSpeed` in **kilometres per hour**
/// (`HorizontalSpeed` 0..2047, `VerticalSpeed` 0..255), `bearing` in whole
/// degrees clockwise from North (`Angle` 0..360). Build one from a velocity in
/// metres per second with [`HorizontalWithVerticalVelocity::from_enu_mps`].
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub struct HorizontalWithVerticalVelocity {
    #[serde(rename = "hSpeed")]
    pub h_speed: f64,
    pub bearing: u16,
    #[serde(rename = "vSpeed")]
    pub v_speed: f64,
    #[serde(rename = "vDirection")]
    pub v_direction: VerticalDirection,
}

/// `HorizontalSpeed` maximum, km/h (TS 29.572 §6.1.6.3.2).
pub const MAX_HORIZONTAL_SPEED_KMH: f64 = 2047.0;
/// `VerticalSpeed` maximum, km/h (TS 29.572 §6.1.6.3.2).
pub const MAX_VERTICAL_SPEED_KMH: f64 = 255.0;

const KMH_PER_MPS: f64 = 3.6;

impl HorizontalVelocity {
    /// The horizontal velocity whose local east and north components are
    /// `east` and `north` metres per second.
    ///
    /// - `hSpeed` is converted to km/h and capped at 2047, since a value above
    ///   it cannot be sent.
    /// - `bearing` is the direction of travel, clockwise from North, rounded to
    ///   a whole degree in 0..=359. It is 0 when there is no motion.
    ///
    /// `None` when a component is not finite: there is no velocity to report.
    pub fn from_en_mps(east: f64, north: f64) -> Option<Self> {
        if !(east.is_finite() && north.is_finite()) {
            return None;
        }
        let speed = east.hypot(north);
        let bearing = if speed == 0.0 {
            0
        } else {
            let deg = east.atan2(north).to_degrees().rem_euclid(360.0).round();
            // 359.5.. rounds to 360, which is North again.
            (deg as u16) % 360
        };
        Some(Self {
            h_speed: (speed * KMH_PER_MPS).min(MAX_HORIZONTAL_SPEED_KMH),
            bearing,
        })
    }
}

impl HorizontalWithVerticalVelocity {
    /// The velocity whose local east, north and up components are `east`,
    /// `north` and `up` metres per second.
    ///
    /// - `hSpeed` and `bearing` are [`HorizontalVelocity::from_en_mps`]'s.
    /// - `vSpeed` is converted to km/h and capped at 255.
    /// - `vDirection` is `UPWARD` for `up >= 0` (so a level target reports
    ///   `vSpeed` 0 and `UPWARD`), `DOWNWARD` otherwise.
    ///
    /// `None` when a component is not finite: there is no velocity to report.
    pub fn from_enu_mps(east: f64, north: f64, up: f64) -> Option<Self> {
        if !up.is_finite() {
            return None;
        }
        let HorizontalVelocity { h_speed, bearing } = HorizontalVelocity::from_en_mps(east, north)?;
        Some(Self {
            h_speed,
            bearing,
            v_speed: (up.abs() * KMH_PER_MPS).min(MAX_VERTICAL_SPEED_KMH),
            v_direction: if up >= 0.0 {
                VerticalDirection::Upward
            } else {
                VerticalDirection::Downward
            },
        })
    }
}

#[cfg(test)]
#[path = "gad_tests.rs"]
mod tests;
