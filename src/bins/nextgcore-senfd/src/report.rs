//! An S-P report's objects on the wire (nextgsim#469 C4b2).
//!
//! TS 23.137 Table 5.4.3-1 lists what a sensing result carries for each object
//! (Object Id, location, velocity, the time). No Stage 3 defines Nsenf, so the
//! members are this tree's, in TS 29.572 shapes (plan §5 item 7):
//!
//! ```json
//! {"objectId": "1",
//!  "location": {"shape": "POINT_ALTITUDE_UNCERTAINTY", ...},
//!  "velocity": {"hSpeed": 3.6, "bearing": 90, "vSpeed": 0.0, "vDirection": "UPWARD"},
//!  "timestampOfLocationEstimate": "2026-12-19T01:02:03.500Z",
//!  "detectionTime": "2026-12-19T01:02:03.456Z",
//!  "predictedLocation": {"shape": "POINT_ALTITUDE_UNCERTAINTY", ...},
//!  "reportedSpp": {"positionAccuracyM": 1.2, "velocityAccuracyMps": 0.4}}
//! ```
//!
//! - `objectId` is the tracker's Object Id as a **decimal string**: a JSON
//!   number would lose a `u64`'s precision in a JavaScript client. S-E events
//!   (C5b) use the same form.
//! - `location` is TS 29.572 `PointAltitudeUncertainty` (§6.1.6.2.11) with
//!   `confidence` 95 and no `vConfidence`: the horizontal ellipse and the
//!   altitude uncertainty of the joint 3-D 95 % ellipsoid
//!   ([`crate::tracker::ellipsoid`]). `altitude` is the height above the WGS-84
//!   ellipsoid.
//! - `velocity` is `HorizontalWithVerticalVelocity` (§6.1.6.2.19), km/h and
//!   whole degrees; it is left out when the estimate is not finite.
//! - `timestampOfLocationEstimate` (TS 29.572 `LocationData`'s name) is the
//!   time `location` and `velocity` are at: the report's time, RFC 3339 with
//!   milliseconds. A scorer compares truth at this time, not at the Notify's
//!   arrival.
//! - `detectionTime` is the measurement time of the last detection the track
//!   used, RFC 3339 with milliseconds; it is at or before the location's time.
//! - `predictedLocation` (non-normative; TS 23.137 leaves prediction FFS) is
//!   the same track [`crate::tracking::PREDICTION_MS`] ahead.
//! - `reportedSpp` (non-normative) mirrors the request's `spp` members:
//!   `positionAccuracyM` is the location's 95 % semi-major axis, and
//!   `velocityAccuracyMps` the largest horizontal velocity semi-axis at the
//!   same 95 % scale.
//!
//! **Which objects.** A confirmed object is reported when its `[east, north]`
//! lies inside or on the target area (converted once into the tracking frame,
//! [`target_enu`]) and, if the request gives an `altitudeRange`, its altitude
//! above sea level lies within it (bounds included). The range has another
//! reference than the reported `altitude`: [`in_scope`] converts.

use crate::area::Polygon;
use crate::geo::{polygon_enu, GeoOrigin};
use crate::subscription::{AltitudeRange, Subscription};
use crate::tracker::ellipsoid;
use crate::tracker::linalg;
use crate::tracker::ObjectEstimate;
use crate::tracking::ReportedObject;
use nextgcore_sbi::datetime::epoch_to_rfc3339;
use nextgcore_sbi::gad::{
    GeographicArea, GeographicalCoordinates, HorizontalWithVerticalVelocity, UncertaintyEllipse,
};
use serde_json::{json, Map, Value};

/// The `confidence` of every reported location, in percent.
pub const CONFIDENCE: u8 = 95;

/// `sub`'s target area in the tracking frame, as `(east, north)` metres.
pub fn target_enu(origin: &GeoOrigin, sub: &Subscription) -> Polygon {
    Polygon {
        points: polygon_enu(origin, &sub.target_area)
            .into_iter()
            .map(|[e, n]| (e, n))
            .collect(),
    }
}

/// Whether `est` belongs in a report for a target area `target` (in the
/// tracking frame) and an optional altitude range. The range is above sea level
/// (TS 23.137 Table 5.4.2-1) and the estimate's height above the ellipsoid, so
/// `geoid_height_m`, the geoid's height above the ellipsoid, is taken off first.
pub fn in_scope(
    origin: GeoOrigin,
    target: &Polygon,
    altitude: Option<AltitudeRange>,
    geoid_height_m: f64,
    est: &ObjectEstimate,
) -> bool {
    let [e, n, _] = est.position_enu_m;
    if !target.contains_point((e, n)) {
        return false;
    }
    match altitude {
        None => true,
        Some(r) => {
            let h = origin.to_geodetic(est.position_enu_m).height_m - geoid_height_m;
            (r.min_m..=r.max_m).contains(&h)
        }
    }
}

/// `est`'s position as a TS 29.572 `PointAltitudeUncertainty`.
pub fn location(origin: GeoOrigin, est: &ObjectEstimate) -> GeographicArea {
    let at = origin.to_geodetic(est.position_enu_m);
    let axes = est.ellipsoid.gad_axes();
    // `orientationMajor` is a whole degree in 0..=179 (TS 29.572 `Orientation`).
    let orientation = (axes.orientation_major_deg.round() as u16) % 180;
    GeographicArea::PointAltitudeUncertainty {
        point: GeographicalCoordinates {
            lon: at.lon_deg,
            lat: at.lat_deg,
        },
        altitude: at.height_m,
        uncertainty_ellipse: UncertaintyEllipse {
            semi_major: axes.semi_major_m,
            semi_minor: axes.semi_minor_m,
            orientation_major: orientation,
        },
        uncertainty_altitude: axes.uncertainty_altitude_m,
        confidence: CONFIDENCE,
        v_confidence: None,
    }
}

/// The largest horizontal velocity semi-axis at the joint 95 % scale (m/s).
fn velocity_accuracy_mps(est: &ObjectEstimate) -> f64 {
    let c = &est.cov;
    let (l1, _, _) = linalg::eig_sym2(c[3][3], c[3][4], c[4][4]);
    ellipsoid::scale95() * l1.max(0.0).sqrt()
}

/// An epoch time in milliseconds as RFC 3339 with milliseconds, UTC.
pub fn rfc3339_ms(ms: u64) -> String {
    let secs = epoch_to_rfc3339(ms / 1000);
    format!("{}.{:03}Z", secs.trim_end_matches('Z'), ms % 1000)
}

/// One entry of an S-P report's `objects`.
pub fn object_json(origin: GeoOrigin, o: &ReportedObject) -> Value {
    let est = &o.estimate;
    let mut m = Map::new();
    m.insert("objectId".into(), json!(est.object_id.to_string()));
    m.insert("location".into(), json!(location(origin, est)));
    let [ve, vn, vu] = est.velocity_enu_mps;
    if let Some(v) = HorizontalWithVerticalVelocity::from_enu_mps(ve, vn, vu) {
        m.insert("velocity".into(), json!(v));
    }
    m.insert(
        "timestampOfLocationEstimate".into(),
        json!(rfc3339_ms(est.t_ms)),
    );
    m.insert(
        "detectionTime".into(),
        json!(rfc3339_ms(est.last_detection_ms)),
    );
    m.insert(
        "predictedLocation".into(),
        json!(location(origin, &o.predicted)),
    );
    m.insert(
        "reportedSpp".into(),
        json!({
            "positionAccuracyM": est.ellipsoid.gad_axes().semi_major_m,
            "velocityAccuracyMps": velocity_accuracy_mps(est),
        }),
    );
    Value::Object(m)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tracker::ellipsoid::Ellipsoid95;

    const ORIGIN: GeoOrigin = GeoOrigin {
        lat_deg: 50.005,
        lon_deg: 10.005,
        height_m: 0.0,
    };

    /// An estimate at `p` moving at `v`, with 1-σ 2 m east, 1 m north, 3 m up
    /// and 0.5 m/s in velocity.
    fn est(id: u64, p: [f64; 3], v: [f64; 3]) -> ObjectEstimate {
        let mut cov = [[0.0; 6]; 6];
        for (k, s) in [2.0, 1.0, 3.0, 0.5, 0.5, 0.5].iter().enumerate() {
            cov[k][k] = s * s;
        }
        ObjectEstimate {
            object_id: id,
            t_ms: 1_797_595_200_000,
            last_detection_ms: 1_797_595_199_876,
            position_enu_m: p,
            velocity_enu_mps: v,
            cov,
            ellipsoid: Ellipsoid95 {
                center: p,
                cov: [[4.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 9.0]],
            },
        }
    }

    fn square_enu(half: f64) -> Polygon {
        Polygon {
            points: vec![(-half, -half), (half, -half), (half, half), (-half, half)],
        }
    }

    #[test]
    fn an_object_is_reported_inside_or_on_the_area_and_within_the_altitude_range() {
        let area = square_enu(100.0);
        let at = |e: f64, n: f64, u: f64| est(1, [e, n, u], [0.0; 3]);
        assert!(in_scope(ORIGIN, &area, None, 0.0, &at(0.0, 0.0, 30.0)));
        assert!(
            in_scope(ORIGIN, &area, None, 0.0, &at(100.0, 0.0, 30.0)),
            "on the edge"
        );
        assert!(!in_scope(ORIGIN, &area, None, 0.0, &at(100.01, 0.0, 30.0)));
        assert!(!in_scope(ORIGIN, &area, None, 0.0, &at(0.0, -150.0, 30.0)));
        let r = Some(AltitudeRange {
            min_m: 20.0,
            max_m: 40.0,
        });
        assert!(in_scope(ORIGIN, &area, r, 0.0, &at(0.0, 0.0, 30.0)));
        // The bounds are included: a range ending exactly at the object's
        // ellipsoid height (computed, so the comparison is exact) holds it.
        let o = at(10.0, 5.0, 30.0);
        let h = ORIGIN.to_geodetic(o.position_enu_m).height_m;
        let ending = |min_m: f64, max_m: f64| Some(AltitudeRange { min_m, max_m });
        assert!(
            in_scope(ORIGIN, &area, ending(h, h + 10.0), 0.0, &o),
            "at the minimum"
        );
        assert!(
            in_scope(ORIGIN, &area, ending(h - 10.0, h), 0.0, &o),
            "at the maximum"
        );
        assert!(!in_scope(ORIGIN, &area, r, 0.0, &at(0.0, 0.0, 19.9)));
        assert!(!in_scope(ORIGIN, &area, r, 0.0, &at(0.0, 0.0, 40.1)));
        assert!(
            !in_scope(ORIGIN, &area, r, 0.0, &at(500.0, 0.0, 30.0)),
            "outside the area"
        );
    }

    #[test]
    fn the_target_area_converts_into_the_tracking_frame() {
        let sub = crate::subscription::parse(
            &crate::subscription::tests::s_p(),
            crate::subscription::tests::NOW_S,
        )
        .unwrap();
        let t = target_enu(&ORIGIN, &sub);
        assert_eq!(t.points.len(), 4);
        // The 0.01° square is centred on the origin: about ±358 m east and
        // ±556 m north at latitude 50.
        let (e, n) = t.points[0];
        assert!(
            (e + 358.3).abs() < 1.0 && (n + 555.9).abs() < 1.0,
            "{e} {n}"
        );
        assert!(t.contains_point((0.0, 0.0)));
        assert!(!t.contains_point((400.0, 0.0)));
    }

    #[test]
    fn an_object_on_the_wire() {
        let o = ReportedObject {
            estimate: est(7, [0.0, 0.0, 30.0], [3.0, 4.0, -0.5]),
            predicted: est(7, [15.0, 20.0, 27.5], [3.0, 4.0, -0.5]),
        };
        let v = object_json(ORIGIN, &o);
        assert_eq!(v["objectId"], "7", "a decimal string");
        let loc = &v["location"];
        assert_eq!(loc["shape"], "POINT_ALTITUDE_UNCERTAINTY");
        assert!((loc["point"]["lat"].as_f64().unwrap() - 50.005).abs() < 1e-9);
        assert!((loc["point"]["lon"].as_f64().unwrap() - 10.005).abs() < 1e-9);
        assert!((loc["altitude"].as_f64().unwrap() - 30.0).abs() < 1e-6);
        let k = ellipsoid::scale95();
        // σ east 2 m and north 1 m: the major axis lies east-west, at 90°.
        let ell = &loc["uncertaintyEllipse"];
        assert!((ell["semiMajor"].as_f64().unwrap() - 2.0 * k).abs() < 1e-9);
        assert!((ell["semiMinor"].as_f64().unwrap() - k).abs() < 1e-9);
        assert_eq!(ell["orientationMajor"], 90);
        assert!((loc["uncertaintyAltitude"].as_f64().unwrap() - 3.0 * k).abs() < 1e-9);
        assert_eq!(loc["confidence"], 95);
        assert!(loc.get("vConfidence").is_none());
        // 5 m/s towards bearing 36.87°, sinking at 0.5 m/s.
        assert_eq!(
            v["velocity"],
            json!({"hSpeed": 18.0, "bearing": 37, "vSpeed": 1.8, "vDirection": "DOWNWARD"})
        );
        assert_eq!(v["timestampOfLocationEstimate"], "2026-12-18T12:00:00.000Z");
        assert_eq!(v["detectionTime"], "2026-12-18T11:59:59.876Z");
        let pred = &v["predictedLocation"];
        assert_eq!(pred["shape"], "POINT_ALTITUDE_UNCERTAINTY");
        assert!(pred["point"]["lon"].as_f64() > loc["point"]["lon"].as_f64());
        assert!((pred["altitude"].as_f64().unwrap() - 27.5).abs() < 1e-3);
        assert!((v["reportedSpp"]["positionAccuracyM"].as_f64().unwrap() - 2.0 * k).abs() < 1e-9);
        assert!((v["reportedSpp"]["velocityAccuracyMps"].as_f64().unwrap() - 0.5 * k).abs() < 1e-9);
    }

    #[test]
    fn a_velocity_that_is_not_finite_is_left_out() {
        let mut e = est(1, [0.0; 3], [f64::NAN, 0.0, 0.0]);
        let v = object_json(
            ORIGIN,
            &ReportedObject {
                estimate: e,
                predicted: e,
            },
        );
        assert!(v.get("velocity").is_none());
        assert!(v.get("location").is_some());
        e.velocity_enu_mps = [0.0, 0.0, f64::INFINITY];
        let v = object_json(
            ORIGIN,
            &ReportedObject {
                estimate: e,
                predicted: e,
            },
        );
        assert!(v.get("velocity").is_none());
    }

    #[test]
    fn the_ellipse_orientation_is_a_whole_degree_below_180() {
        let mut e = est(1, [0.0; 3], [0.0; 3]);
        // Major axis just west of north: a bearing of 179.7°, sent as 0.
        let a = 179.7_f64.to_radians();
        let (s, c) = (a.sin(), a.cos());
        let (l1, l2) = (9.0, 1.0);
        e.ellipsoid.cov = [
            [l1 * s * s + l2 * c * c, (l1 - l2) * s * c, 0.0],
            [(l1 - l2) * s * c, l1 * c * c + l2 * s * s, 0.0],
            [0.0, 0.0, 1.0],
        ];
        let GeographicArea::PointAltitudeUncertainty {
            uncertainty_ellipse,
            ..
        } = location(ORIGIN, &e)
        else {
            panic!("shape");
        };
        assert_eq!(uncertainty_ellipse.orientation_major, 0);
    }

    #[test]
    fn detection_time_keeps_its_milliseconds() {
        assert_eq!(rfc3339_ms(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(rfc3339_ms(1_797_595_200_007), "2026-12-18T12:00:00.007Z");
        assert_eq!(rfc3339_ms(1_797_595_199_999), "2026-12-18T11:59:59.999Z");
    }

    /// #3101: the range is above sea level (TS 23.137 Table 5.4.2-1). With the
    /// geoid 25 m above the ellipsoid, an object 110 m above sea level (135 m
    /// above the ellipsoid) is within 0-120 m and one at 130 m is not; with
    /// the geoid 25 m below, the shift is the other way.
    #[test]
    fn the_altitude_range_is_above_sea_level_3101() {
        let area = square_enu(100.0);
        let r = Some(AltitudeRange {
            min_m: 0.0,
            max_m: 120.0,
        });
        let above_sea = |h: f64, geoid: f64| {
            in_scope(
                ORIGIN,
                &area,
                r,
                geoid,
                &est(1, [0.0, 0.0, h + geoid], [0.0; 3]),
            )
        };
        for geoid in [25.0, -25.0] {
            assert!(above_sea(110.0, geoid), "{geoid}");
            assert!(!above_sea(130.0, geoid), "{geoid}");
            assert!(above_sea(1.0, geoid), "{geoid}");
            assert!(!above_sea(-1.0, geoid), "{geoid}");
        }
    }
}
