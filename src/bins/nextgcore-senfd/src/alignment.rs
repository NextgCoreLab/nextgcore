//! Truth alignment on the wire representation (nextgsim#469 C5b2c; the AF
//! scores what it receives, so the check does too).
//!
//! **What is validated is what the AF is told.** [`WireObject::decode`] reads
//! an S-P `objects[]` entry back from the `serde_json::Value` that
//! [`crate::report::object_json`] builds, the same Value the Notify body
//! serialises, and never the tracker's internal estimate. serde_json writes
//! f64 in shortest round-trip form, so a consumer parsing the body gets the
//! same numbers and the same verdict on the same epoch.
//!
//! [`align`] compares one decoded object with the truth `T` at the object's own
//! `timestampOfLocationEstimate`
//! ([`crate::assistance::TruthStore::truth_at`] interpolates it between the two
//! samples around that time), nextgcore#2536:
//!
//! 1. **An object without a `velocity` member is not aligned** ([`align`] is
//!    `None`): it is not the report a consumer was promised. senfd sends a
//!    velocity with every finite estimate, so in an honest run this does not
//!    happen.
//! 2. `d = T − p`, `p` the `location` in the tracking frame
//!    ([`GeoOrigin::to_enu`]). The errors: horizontal `hypot(d_e, d_n)`,
//!    vertical `|d_u|`, against the unchanged category-3 thresholds.
//! 3. cov95: `x = d_e·sin θ + d_n·cos θ` (along the major axis, θ =
//!    `orientationMajor` clockwise from north), `y = d_e·cos θ − d_n·sin θ`;
//!    inside iff `(x/a)² + (y/b)² + (d_u/h)² ≤ 1`. Each axis is 1σ times
//!    √χ²₃(0.95), so for a calibrated estimate this holds for 95 % of the
//!    epochs, apart from the east/north-to-up correlation, which the wire does
//!    not carry. The ellipse and the altitude band taken one by one would hold
//!    for about 97.5 %.
//!
//! Until #2536 the estimate was moved along its velocity to the nearest truth
//! sample, up to 0.6 s away, and every axis grown by
//! `velocityAccuracyMps·|Δt|`. With the 97.5 % test that passed 723 of 1000
//! replays of a SenE that reports half its σ; now none pass
//! (`tracker::replay::tests::calibration_verdicts`).
//!
//! The quantised inputs are the wire's own: `bearing` and `orientationMajor`
//! are whole degrees, `hSpeed` and `vSpeed` floats in km/h. The truth is the
//! simulator's position to the millimetre, the one the SenEs measure, so there
//! is no rounding allowance.
//!
//! The golden rows G1–G8 are this module's tests; nextgsim's scorer reproduces
//! the same rows.

// The validation hook (demo d442a) and nextgsim#451's rolling verdict call it.
#![cfg_attr(not(any(test, feature = "demo-d442a-senf-tracking")), allow(dead_code))]

use crate::assistance::Enu;
use crate::geo::{GeoOrigin, Geodetic};
use crate::validation::{MatchedEpoch, TRUTH_GAP_MS};
use nextgcore_sbi::gad::{GeographicArea, HorizontalWithVerticalVelocity, VerticalDirection};
use serde_json::Value;

/// km/h per m/s, as the wire's speeds are encoded (TS 29.572).
const KMH_PER_MPS: f64 = 3.6;

/// An S-P `objects[]` entry as the AF reads it, decoded into the tracking
/// frame.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct WireObject {
    /// `objectId`, a decimal string on the wire.
    pub object_id: u64,
    /// `timestampOfLocationEstimate`, Unix-epoch ms.
    pub t_ms: u64,
    /// `location` (point and altitude) in the tracking frame, metres.
    pub position_enu_m: [f64; 3],
    pub semi_major_m: f64,
    pub semi_minor_m: f64,
    /// Whole degrees, clockwise from north.
    pub orientation_major_deg: u16,
    pub uncertainty_altitude_m: f64,
    /// From `velocity`, m/s; `None` without it.
    pub velocity_enu_mps: Option<[f64; 3]>,
    /// `reportedSpp.velocityAccuracyMps`.
    pub velocity_accuracy_mps: f64,
    /// `predictedLocation`'s point and altitude in the tracking frame, if
    /// present and well-formed.
    pub predicted_enu_m: Option<[f64; 3]>,
}

/// A `POINT_ALTITUDE_UNCERTAINTY` as (ENU position, a, b, θ, h).
fn point(origin: GeoOrigin, v: &Value) -> Option<([f64; 3], f64, f64, u16, f64)> {
    match serde_json::from_value::<GeographicArea>(v.clone()).ok()? {
        GeographicArea::PointAltitudeUncertainty {
            point,
            altitude,
            uncertainty_ellipse: e,
            uncertainty_altitude,
            ..
        } => {
            let p = origin.to_enu(Geodetic {
                lat_deg: point.lat,
                lon_deg: point.lon,
                height_m: altitude,
            });
            Some((
                p,
                e.semi_major,
                e.semi_minor,
                e.orientation_major,
                uncertainty_altitude,
            ))
        }
        _ => None,
    }
}

/// senfd's own time form, `YYYY-MM-DDTHH:MM:SS.mmmZ`
/// ([`crate::report::rfc3339_ms`]), as Unix-epoch ms.
fn rfc3339_ms(s: &str) -> Option<u64> {
    let (secs, ms) = s.strip_suffix('Z')?.split_once('.')?;
    if ms.len() != 3 || !ms.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let secs = nextgcore_sbi::datetime::rfc3339_to_epoch(&format!("{secs}Z"))?;
    secs.checked_mul(1000)?.checked_add(ms.parse().ok()?)
}

impl WireObject {
    /// Decode `obj`, one entry of an S-P report's `objects`, with the frame's
    /// `origin`. `None` when a member the rule needs is missing or malformed:
    /// `objectId`, `location`, `timestampOfLocationEstimate`,
    /// `reportedSpp.velocityAccuracyMps` (and `velocity` when present).
    pub fn decode(origin: GeoOrigin, obj: &Value) -> Option<Self> {
        let object_id = obj.get("objectId")?.as_str()?.parse().ok()?;
        let (position_enu_m, semi_major_m, semi_minor_m, orientation_major_deg, h) =
            point(origin, obj.get("location")?)?;
        let t_ms = rfc3339_ms(obj.get("timestampOfLocationEstimate")?.as_str()?)?;
        let velocity_enu_mps = match obj.get("velocity") {
            None => None,
            Some(v) => {
                let v: HorizontalWithVerticalVelocity = serde_json::from_value(v.clone()).ok()?;
                let h = v.h_speed / KMH_PER_MPS;
                let b = f64::from(v.bearing).to_radians();
                let up = match v.v_direction {
                    VerticalDirection::Upward => 1.0,
                    VerticalDirection::Downward => -1.0,
                };
                Some([h * b.sin(), h * b.cos(), up * v.v_speed / KMH_PER_MPS])
            }
        };
        let velocity_accuracy_mps = obj
            .get("reportedSpp")?
            .get("velocityAccuracyMps")?
            .as_f64()?;
        let predicted_enu_m = obj
            .get("predictedLocation")
            .and_then(|p| point(origin, p))
            .map(|(p, ..)| p);
        Some(Self {
            object_id,
            t_ms,
            position_enu_m,
            semi_major_m,
            semi_minor_m,
            orientation_major_deg,
            uncertainty_altitude_m: h,
            velocity_enu_mps,
            velocity_accuracy_mps,
            predicted_enu_m,
        })
    }

    /// The horizontal speed, m/s, if the object has a velocity.
    pub fn speed_h_mps(&self) -> Option<f64> {
        self.velocity_enu_mps.map(|v| v[0].hypot(v[1]))
    }
}

/// The truth at `t_ms` on the line between the samples `before` and `after` it
/// (either may be of that very time); `None` when they are more than
/// [`TRUTH_GAP_MS`] apart.
pub fn truth_between(before: (u64, Enu), after: (u64, Enu), t_ms: u64) -> Option<Enu> {
    let ((t0, a), (t1, b)) = (before, after);
    if t0 == t1 {
        return Some(a);
    }
    if t1 - t0 > TRUTH_GAP_MS {
        return None;
    }
    let f = (t_ms - t0) as f64 / (t1 - t0) as f64;
    Some(std::array::from_fn(|i| a[i] + (b[i] - a[i]) * f))
}

/// The module doc's rule: `obj` against `truth`, the position at `obj.t_ms`.
/// `None` when the object has no velocity.
pub fn align(obj: &WireObject, truth: &Enu) -> Option<MatchedEpoch> {
    obj.velocity_enu_mps?;
    let d: [f64; 3] = std::array::from_fn(|i| truth[i] - obj.position_enu_m[i]);
    let th = f64::from(obj.orientation_major_deg).to_radians();
    let x = d[0] * th.sin() + d[1] * th.cos();
    let y = d[0] * th.cos() - d[1] * th.sin();
    let q = (x / obj.semi_major_m).powi(2)
        + (y / obj.semi_minor_m).powi(2)
        + (d[2] / obj.uncertainty_altitude_m).powi(2);
    Some(MatchedEpoch {
        horizontal_err_m: d[0].hypot(d[1]),
        vertical_err_m: d[2].abs(),
        inside_95: q <= 1.0,
    })
}

/// The +[`PRED_AHEAD_MS`](crate::validation::PRED_AHEAD_MS) prediction's 3-D
/// error: `predictedLocation` as sent against `truth`, the position at
/// `t + PRED_AHEAD_MS`, which [`PRED_M`](crate::validation::PRED_M) bounds.
/// `None` without a predicted location or a velocity.
pub fn prediction_err_m(obj: &WireObject, truth: &Enu) -> Option<f64> {
    let p = obj.predicted_enu_m?;
    obj.velocity_enu_mps?;
    let d: [f64; 3] = std::array::from_fn(|i| truth[i] - p[i]);
    Some((d[0] * d[0] + d[1] * d[1] + d[2] * d[2]).sqrt())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::validation::{ACC_H_M, ACC_V_M};
    use serde_json::json;

    const T0: u64 = 1_797_595_200_000;

    /// The golden table's shared inputs: p (10, 20, 30); a 2, b 1, θ 90,
    /// h 3; 9.0 km/h (2.5 m/s) at bearing 90, vSpeed 0; s 0.4 m/s.
    fn base() -> WireObject {
        WireObject {
            object_id: 1,
            t_ms: T0,
            position_enu_m: [10.0, 20.0, 30.0],
            semi_major_m: 2.0,
            semi_minor_m: 1.0,
            orientation_major_deg: 90,
            uncertainty_altitude_m: 3.0,
            velocity_enu_mps: Some(wire_velocity(9.0, 90, 0.0, true)),
            velocity_accuracy_mps: 0.4,
            predicted_enu_m: None,
        }
    }

    /// Step 2 from wire values, the way `decode` does it.
    fn wire_velocity(h_kmh: f64, bearing: u16, v_kmh: f64, up: bool) -> [f64; 3] {
        let h = h_kmh / KMH_PER_MPS;
        let b = f64::from(bearing).to_radians();
        let s = if up { 1.0 } else { -1.0 };
        [h * b.sin(), h * b.cos(), s * v_kmh / KMH_PER_MPS]
    }

    /// (err_h, err_v, acc_h, acc_v, cov95) against a golden row, errors to 1e-9.
    fn check(name: &str, got: Option<MatchedEpoch>, err_h: f64, err_v: f64, flags: [bool; 3]) {
        let got = got.unwrap_or_else(|| panic!("{name}: not aligned"));
        assert!(
            (got.horizontal_err_m - err_h).abs() < 1e-9,
            "{name} err_h {got:?}"
        );
        assert!(
            (got.vertical_err_m - err_v).abs() < 1e-9,
            "{name} err_v {got:?}"
        );
        assert_eq!(
            [
                got.horizontal_err_m <= ACC_H_M,
                got.vertical_err_m <= ACC_V_M,
                got.inside_95
            ],
            flags,
            "{name} {got:?}"
        );
    }

    /// The golden rows, as nextgsim's scorer has them (test_d442a_score.py).
    #[test]
    fn the_golden_rows_g1_to_g8_2536() {
        let turned = |deg: u16| WireObject {
            orientation_major_deg: deg,
            ..base()
        };
        // G1: q = 0.09 + 0.09 + 0.0178.
        check(
            "G1",
            align(&base(), &[10.6, 20.3, 30.4]),
            0.670_820_393_249_936_9,
            0.4,
            [true, true, true],
        );
        // G2, G3: along the major axis (east), either side of a = 2.
        check(
            "G2",
            align(&base(), &[11.999, 20.0, 30.0]),
            1.999,
            0.0,
            [false, true, true],
        );
        check(
            "G3",
            align(&base(), &[12.001, 20.0, 30.0]),
            2.001,
            0.0,
            [false, true, false],
        );
        // G4: the same miss across the minor axis is outside.
        check(
            "G4",
            align(&turned(0), &[11.5, 20.0, 30.0]),
            1.5,
            0.0,
            [false, true, false],
        );
        // G5: up, against h = 3.
        check(
            "G5",
            align(&base(), &[10.0, 20.0, 32.999]),
            0.0,
            2.999,
            [true, false, true],
        );
        // G6: 0.8 of the ellipse and 0.7 of the altitude: each on its own
        // inside, together outside (q = 1.13).
        check(
            "G6",
            align(&base(), &[11.6, 20.0, 32.1]),
            1.6,
            2.1,
            [false, false, false],
        );
        // G7: 0.6 and 0.7 (q = 0.85): inside.
        check(
            "G7",
            align(&base(), &[11.2, 20.0, 32.1]),
            1.2,
            2.1,
            [false, false, true],
        );
        // G8: a major axis at 45°, the miss along it.
        check(
            "G8",
            align(&turned(45), &[11.4, 21.4, 30.0]),
            1.979_898_987_322_333,
            0.0,
            [false, true, true],
        );
    }

    #[test]
    fn the_truth_between_two_samples_is_on_their_line_2536() {
        let (a, b) = ((T0, [0.0, 10.0, 30.0]), (T0 + 1000, [2.5, 10.0, 28.0]));
        assert_eq!(truth_between(a, b, T0), Some(a.1));
        assert_eq!(truth_between(a, b, T0 + 1000), Some(b.1));
        assert_eq!(truth_between(a, b, T0 + 400), Some([1.0, 10.0, 29.2]));
        assert_eq!(truth_between(a, a, T0), Some(a.1));
        let late = |ms| (T0 + ms, b.1);
        assert!(truth_between(a, late(TRUTH_GAP_MS), T0 + 1).is_some());
        assert_eq!(truth_between(a, late(TRUTH_GAP_MS + 1), T0 + 1), None);
    }

    /// G9: the location is a real lat/lon/altitude about the d442a origin,
    /// decoded through the Value the way the AF reads it
    /// (`specs/evidence-469-c5b2c/golden_g9.py`).
    #[test]
    fn the_golden_row_g9_decodes_a_geodetic_location_469() {
        let origin = GeoOrigin {
            lat_deg: 37.5665,
            lon_deg: 126.978,
            height_m: 0.0,
        };
        let v = json!({
            "objectId": "7",
            "location": {
                "shape": "POINT_ALTITUDE_UNCERTAINTY",
                "point": {"lat": 37.56646305866772, "lon": 126.97839842700748},
                "altitude": 30.000098331831396,
                "uncertaintyEllipse": {"semiMajor": 1.8, "semiMinor": 0.9, "orientationMajor": 80},
                "uncertaintyAltitude": 2.5,
                "confidence": 95
            },
            "velocity": {"hSpeed": 3.6, "bearing": 90, "vSpeed": 0.72, "vDirection": "DOWNWARD"},
            "timestampOfLocationEstimate": "2026-12-18T12:00:00.000Z",
            "detectionTime": "2026-12-18T11:59:59.950Z",
            "reportedSpp": {"positionAccuracyM": 1.8, "velocityAccuracyMps": 0.3}
        });
        let o = WireObject::decode(origin, &v).expect("decodes");
        assert_eq!((o.object_id, o.t_ms), (7, T0));
        let want = [
            35.199_999_998_597_136,
            -4.100_000_000_966_839,
            29.999_999_999_497,
        ];
        for i in 0..3 {
            assert!((o.position_enu_m[i] - want[i]).abs() < 1e-9, "{o:?}");
        }
        assert_eq!(o.predicted_enu_m, None);
        check(
            "G9",
            align(&o, &[35.4, -4.0, 29.5]),
            0.223_606_799_406_2,
            0.499_999_999_497,
            [true, true, true],
        );
    }

    /// Without a velocity the object is not aligned: it is not the report a
    /// consumer was promised.
    #[test]
    fn an_object_without_velocity_is_not_aligned_469() {
        let mut v = report_value();
        v.as_object_mut().unwrap().remove("velocity");
        let mut o = WireObject::decode(origin(), &v).expect("still decodes");
        assert_eq!(o.velocity_enu_mps, None);
        assert_eq!(o.speed_h_mps(), None);
        let at_own_time = o.position_enu_m;
        assert_eq!(align(&o, &at_own_time), None);
        o.predicted_enu_m = Some(o.position_enu_m);
        assert_eq!(prediction_err_m(&o, &at_own_time), None);
    }

    /// The no-velocity path is defensive: `object_json` sends a velocity with
    /// every finite estimate (still, level, climbing, descending, fast), and
    /// leaves it out only for a non-finite one.
    #[test]
    fn every_finite_estimate_is_sent_with_its_velocity_469() {
        for v in [
            [0.0, 0.0, 0.0],
            [1.0, 0.0, 0.0],
            [-2.5, 2.5, 0.0],
            [0.0, 0.0, 3.0],
            [0.0, 0.0, -3.0],
            [600.0, 0.0, 80.0],
            [1e-12, -1e-12, 0.0],
        ] {
            let json = crate::report::object_json(origin(), &reported(v));
            let o = WireObject::decode(origin(), &json).unwrap();
            assert!(o.velocity_enu_mps.is_some(), "{v:?}: {json}");
        }
        for v in [
            [f64::NAN, 0.0, 0.0],
            [0.0, f64::INFINITY, 0.0],
            [0.0, 0.0, f64::NAN],
        ] {
            let json = crate::report::object_json(origin(), &reported(v));
            assert!(json.get("velocity").is_none(), "{v:?}: {json}");
        }
    }

    fn origin() -> GeoOrigin {
        GeoOrigin {
            lat_deg: 50.005,
            lon_deg: 10.005,
            height_m: 0.0,
        }
    }

    /// A report entry as `report::object_json` builds it.
    fn report_value() -> Value {
        crate::report::object_json(origin(), &reported([1.0, 2.0, -0.5]))
    }

    /// The reported object behind [`report_value`], moving at `v`.
    fn reported(v: [f64; 3]) -> crate::tracking::ReportedObject {
        use crate::tracker::ellipsoid::Ellipsoid95;
        use crate::tracker::ObjectEstimate;
        let mut cov = [[0.0; 6]; 6];
        for (k, s) in [2.0, 1.0, 3.0, 0.5, 0.5, 0.5].iter().enumerate() {
            cov[k][k] = s * s;
        }
        let est = ObjectEstimate {
            object_id: 42,
            t_ms: T0 + 250,
            last_detection_ms: T0 + 200,
            position_enu_m: [12.0, -7.0, 31.0],
            velocity_enu_mps: v,
            cov,
            ellipsoid: Ellipsoid95 {
                center: [12.0, -7.0, 31.0],
                cov: [[4.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 9.0]],
            },
        };
        let predicted = ObjectEstimate {
            t_ms: est.t_ms + crate::tracking::PREDICTION_MS,
            position_enu_m: [17.0, 3.0, 28.5],
            ..est
        };
        crate::tracking::ReportedObject {
            estimate: est,
            predicted,
        }
    }

    #[test]
    fn decode_reads_back_what_object_json_writes_469() {
        let v = report_value();
        // Through the text, as the AF gets it.
        let text = serde_json::from_str(&v.to_string()).unwrap();
        let o = WireObject::decode(origin(), &text).unwrap();
        // serde_json's default float parser may land 1 ulp off the written
        // value, so the text path agrees with the Value path to 1e-6, not bit
        // for bit.
        let direct = WireObject::decode(origin(), &v).unwrap();
        let near = |a: f64, b: f64| (a - b).abs() < 1e-6;
        assert_eq!(
            (o.object_id, o.t_ms, o.orientation_major_deg),
            (direct.object_id, direct.t_ms, direct.orientation_major_deg)
        );
        let flat = |w: &WireObject| {
            let v = w.velocity_enu_mps.unwrap();
            let p = w.predicted_enu_m.unwrap();
            [
                w.position_enu_m[0],
                w.position_enu_m[1],
                w.position_enu_m[2],
                w.semi_major_m,
                w.semi_minor_m,
                w.uncertainty_altitude_m,
                v[0],
                v[1],
                v[2],
                w.velocity_accuracy_mps,
                p[0],
                p[1],
                p[2],
            ]
        };
        let (a, b) = (flat(&o), flat(&direct));
        assert!(
            a.iter().zip(&b).all(|(x, y)| near(*x, *y)),
            "{o:?} {direct:?}"
        );
        assert_eq!((o.object_id, o.t_ms), (42, T0 + 250));
        for (i, want) in [12.0, -7.0, 31.0].iter().enumerate() {
            assert!((o.position_enu_m[i] - want).abs() < 1e-6, "{o:?}");
        }
        // The wire's bearing is a whole degree: atan2(1, 2) = 26.57° goes as
        // 27, so the decoded velocity is close to, not exactly, the estimate.
        let [e, n, u] = o.velocity_enu_mps.unwrap();
        assert!((e.hypot(n) - 5f64.sqrt()).abs() < 1e-9, "{o:?}");
        assert!((e.atan2(n).to_degrees() - 27.0).abs() < 1e-9, "{o:?}");
        assert!((u + 0.5).abs() < 1e-9, "{o:?}");
        let p = o.predicted_enu_m.unwrap();
        for (i, want) in [17.0, 3.0, 28.5].iter().enumerate() {
            assert!((p[i] - want).abs() < 1e-6, "{o:?}");
        }
        assert!(o.semi_major_m > o.semi_minor_m && o.velocity_accuracy_mps > 0.0);
    }

    #[test]
    fn decode_refuses_a_malformed_object_469() {
        let cases: [(&str, Value); 6] = [
            ("objectId", json!(42)),
            ("objectId", json!("4x")),
            (
                "location",
                json!({"shape": "POINT", "point": {"lat": 1.0, "lon": 2.0}}),
            ),
            ("timestampOfLocationEstimate", json!("2026-12-18T12:00:00Z")),
            ("velocity", json!({"hSpeed": 1.0})),
            ("reportedSpp", json!({"positionAccuracyM": 1.0})),
        ];
        for (key, bad) in cases {
            let mut v = report_value();
            v[key] = bad.clone();
            assert_eq!(WireObject::decode(origin(), &v), None, "{key} {bad}");
            v.as_object_mut().unwrap().remove(key);
            if key != "velocity" {
                assert_eq!(WireObject::decode(origin(), &v), None, "{key} missing");
            }
        }
    }

    #[test]
    fn the_time_form_is_senfds_own_469() {
        assert_eq!(rfc3339_ms("2026-12-18T12:00:00.250Z"), Some(T0 + 250));
        assert_eq!(
            rfc3339_ms(&crate::report::rfc3339_ms(T0 + 999)),
            Some(T0 + 999)
        );
        for bad in [
            "2026-12-18T12:00:00Z",
            "2026-12-18T12:00:00.25Z",
            "2026-12-18T12:00:00.2500Z",
            "2026-12-18T12:00:00.250+00:00",
            "2026-12-18T12:00:00.2a0Z",
        ] {
            assert_eq!(rfc3339_ms(bad), None, "{bad}");
        }
    }

    /// The prediction golden rows: the predicted point (22.5, 20, 30) against
    /// the truth at its own time, as a 3-D distance bounded by `PRED_M`.
    #[test]
    fn the_prediction_golden_rows_p1_and_p2_2536() {
        let mut o = base();
        o.predicted_enu_m = Some([22.5, 20.0, 30.0]);
        let p1 = prediction_err_m(&o, &[23.5, 21.0, 31.0]).unwrap();
        assert!((p1 - 3.0f64.sqrt()).abs() < 1e-9, "{p1}");
        assert!(p1 <= crate::validation::PRED_M);
        let p2 = prediction_err_m(&o, &[22.5, 22.5, 32.0]).unwrap();
        assert!((p2 - 10.25f64.sqrt()).abs() < 1e-9, "{p2}");
        assert!(p2 > crate::validation::PRED_M);
        assert_eq!(prediction_err_m(&base(), &[0.0; 3]), None, "no prediction");
    }
}
