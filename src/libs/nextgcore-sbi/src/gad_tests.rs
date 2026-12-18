//! Golden JSON for every type in `gad` (nextgsim#469 C2): the exact bytes, in
//! TS 29.572 member order, and that each reads back.

use super::*;

fn golden<T>(value: &T, wire: &str)
where
    T: Serialize + for<'de> Deserialize<'de> + PartialEq + std::fmt::Debug,
{
    assert_eq!(serde_json::to_string(value).unwrap(), wire);
    assert_eq!(&serde_json::from_str::<T>(wire).unwrap(), value, "{wire}");
}

const P: GeographicalCoordinates = GeographicalCoordinates {
    lon: 13.375,
    lat: -52.5,
};
const E: UncertaintyEllipse = UncertaintyEllipse {
    semi_major: 2.8,
    semi_minor: 1.4,
    orientation_major: 180,
};

/// TS 29.572 §6.1.6.2.4: `lon`, `lat`, both M.
#[test]
fn geographical_coordinates_469() {
    golden(&P, r#"{"lon":13.375,"lat":-52.5}"#);
}

/// TS 29.572 §6.1.6.2.22: `semiMajor`, `semiMinor`, `orientationMajor`.
#[test]
fn uncertainty_ellipse_469() {
    golden(
        &E,
        r#"{"semiMajor":2.8,"semiMinor":1.4,"orientationMajor":180}"#,
    );
}

/// TS 29.572 §6.1.6.2.6-§6.1.6.2.12: each shape, tagged on `shape` first.
#[test]
fn every_geographic_area_shape_469() {
    let cases = [
        (
            GeographicArea::Point { point: P },
            r#"{"shape":"POINT","point":{"lon":13.375,"lat":-52.5}}"#,
        ),
        (
            GeographicArea::PointUncertaintyCircle {
                point: P,
                uncertainty: 5.0,
            },
            r#"{"shape":"POINT_UNCERTAINTY_CIRCLE","point":{"lon":13.375,"lat":-52.5},"uncertainty":5.0}"#,
        ),
        (
            GeographicArea::PointUncertaintyEllipse {
                point: P,
                uncertainty_ellipse: E,
                confidence: 95,
            },
            r#"{"shape":"POINT_UNCERTAINTY_ELLIPSE","point":{"lon":13.375,"lat":-52.5},"uncertaintyEllipse":{"semiMajor":2.8,"semiMinor":1.4,"orientationMajor":180},"confidence":95}"#,
        ),
        (
            GeographicArea::Polygon {
                point_list: vec![P, P, P],
            },
            r#"{"shape":"POLYGON","pointList":[{"lon":13.375,"lat":-52.5},{"lon":13.375,"lat":-52.5},{"lon":13.375,"lat":-52.5}]}"#,
        ),
        (
            GeographicArea::PointAltitude {
                point: P,
                altitude: 30.0,
            },
            r#"{"shape":"POINT_ALTITUDE","point":{"lon":13.375,"lat":-52.5},"altitude":30.0}"#,
        ),
        // The #469 SenF report: confidence 95 and no vConfidence.
        (
            GeographicArea::PointAltitudeUncertainty {
                point: P,
                altitude: 30.0,
                uncertainty_ellipse: E,
                uncertainty_altitude: 1.4,
                confidence: 95,
                v_confidence: None,
            },
            r#"{"shape":"POINT_ALTITUDE_UNCERTAINTY","point":{"lon":13.375,"lat":-52.5},"altitude":30.0,"uncertaintyEllipse":{"semiMajor":2.8,"semiMinor":1.4,"orientationMajor":180},"uncertaintyAltitude":1.4,"confidence":95}"#,
        ),
        (
            GeographicArea::PointAltitudeUncertainty {
                point: P,
                altitude: -1.5,
                uncertainty_ellipse: E,
                uncertainty_altitude: 1.4,
                confidence: 68,
                v_confidence: Some(95),
            },
            r#"{"shape":"POINT_ALTITUDE_UNCERTAINTY","point":{"lon":13.375,"lat":-52.5},"altitude":-1.5,"uncertaintyEllipse":{"semiMajor":2.8,"semiMinor":1.4,"orientationMajor":180},"uncertaintyAltitude":1.4,"confidence":68,"vConfidence":95}"#,
        ),
        (
            GeographicArea::EllipsoidArc {
                point: P,
                inner_radius: 327_675,
                uncertainty_radius: 0.5,
                offset_angle: 360,
                included_angle: 1,
                confidence: 0,
            },
            r#"{"shape":"ELLIPSOID_ARC","point":{"lon":13.375,"lat":-52.5},"innerRadius":327675,"uncertaintyRadius":0.5,"offsetAngle":360,"includedAngle":1,"confidence":0}"#,
        ),
    ];
    let mut seen = Vec::new();
    for (area, wire) in cases {
        golden(&area, wire);
        assert!(
            wire.starts_with(&format!(r#"{{"shape":"{}","#, area.shape())),
            "{wire}"
        );
        seen.push(area.shape());
    }
    seen.dedup();
    assert_eq!(
        seen,
        [
            shape::POINT,
            shape::POINT_UNCERTAINTY_CIRCLE,
            shape::POINT_UNCERTAINTY_ELLIPSE,
            shape::POLYGON,
            shape::POINT_ALTITUDE,
            shape::POINT_ALTITUDE_UNCERTAINTY,
            shape::ELLIPSOID_ARC,
        ]
    );
}

/// A shape this module does not model, or a missing mandatory member, does
/// not read as some other shape.
#[test]
fn an_unmodelled_or_incomplete_shape_is_refused_469() {
    for wire in [
        r#"{"shape":"LOCAL_2D_POINT_UNCERTAINTY_ELLIPSE","point":{"lon":1.0,"lat":2.0}}"#,
        r#"{"point":{"lon":1.0,"lat":2.0}}"#,
        r#"{"shape":"POINT_UNCERTAINTY_CIRCLE","point":{"lon":1.0,"lat":2.0}}"#,
        r#"{"shape":"POINT_ALTITUDE_UNCERTAINTY","point":{"lon":1.0,"lat":2.0},"altitude":1.0,"uncertaintyAltitude":1.0,"confidence":95}"#,
    ] {
        assert!(
            serde_json::from_str::<GeographicArea>(wire).is_err(),
            "{wire}"
        );
    }
}

/// TS 29.572 §6.1.6.3.13: `UPWARD`, `DOWNWARD`, nothing else.
#[test]
fn vertical_direction_469() {
    golden(&VerticalDirection::Upward, r#""UPWARD""#);
    golden(&VerticalDirection::Downward, r#""DOWNWARD""#);
    assert!(serde_json::from_str::<VerticalDirection>(r#""Upward""#).is_err());
    assert!(serde_json::from_str::<VerticalDirection>(r#""LEVEL""#).is_err());
}

/// TS 29.572 §6.1.6.2.19: `hSpeed`, `bearing`, `vSpeed`, `vDirection`, all M.
#[test]
fn horizontal_with_vertical_velocity_469() {
    golden(
        &HorizontalWithVerticalVelocity {
            h_speed: 3.6,
            bearing: 90,
            v_speed: 0.0,
            v_direction: VerticalDirection::Upward,
        },
        r#"{"hSpeed":3.6,"bearing":90,"vSpeed":0.0,"vDirection":"UPWARD"}"#,
    );
    golden(
        &HorizontalWithVerticalVelocity {
            h_speed: 2047.0,
            bearing: 359,
            v_speed: 255.0,
            v_direction: VerticalDirection::Downward,
        },
        r#"{"hSpeed":2047.0,"bearing":359,"vSpeed":255.0,"vDirection":"DOWNWARD"}"#,
    );
    for missing in [
        r#"{"bearing":90,"vSpeed":0.0,"vDirection":"UPWARD"}"#,
        r#"{"hSpeed":3.6,"vSpeed":0.0,"vDirection":"UPWARD"}"#,
        r#"{"hSpeed":3.6,"bearing":90,"vDirection":"UPWARD"}"#,
        r#"{"hSpeed":3.6,"bearing":90,"vSpeed":0.0}"#,
    ] {
        assert!(
            serde_json::from_str::<HorizontalWithVerticalVelocity>(missing).is_err(),
            "{missing}"
        );
    }
}

/// From local east/north/up m/s: km/h, a clockwise-from-North bearing, the
/// vertical direction from the sign of `up`.
#[test]
fn a_velocity_from_east_north_up_469() {
    let v = |e, n, u| HorizontalWithVerticalVelocity::from_enu_mps(e, n, u).unwrap();
    let close = |a: f64, b: f64| (a - b).abs() < 1e-9;

    // The #469 drone: 1 m/s due east, level.
    let east = v(1.0, 0.0, 0.0);
    assert!(close(east.h_speed, 3.6), "{east:?}");
    assert_eq!(
        (east.bearing, east.v_speed, east.v_direction),
        (90, 0.0, VerticalDirection::Upward)
    );

    // Bearing, clockwise from North.
    for ((e, n), bearing) in [
        ((0.0, 1.0), 0),
        ((1.0, 1.0), 45),
        ((1.0, 0.0), 90),
        ((0.0, -1.0), 180),
        ((-1.0, 0.0), 270),
        ((-1.0, 1.0), 315),
        // 359.7 degrees rounds to 360, which is North: 0, never 360.
        ((-0.005_236, 1.0), 0),
        ((-0.012, 1.0), 359),
    ] {
        assert_eq!(v(e, n, 0.0).bearing, bearing, "({e}, {n})");
    }

    // 3-4-5: 5 m/s horizontal is 18 km/h; up and down.
    let climb = v(3.0, 4.0, 2.0);
    assert!(
        close(climb.h_speed, 18.0) && close(climb.v_speed, 7.2),
        "{climb:?}"
    );
    assert_eq!(climb.v_direction, VerticalDirection::Upward);
    let sink = v(0.0, 0.0, -2.5);
    assert!(close(sink.v_speed, 9.0), "{sink:?}");
    assert_eq!(
        (sink.bearing, sink.v_direction),
        (0, VerticalDirection::Downward)
    );
    // No horizontal motion has bearing 0, whatever the signs of the zeros
    // (atan2(0, -0) alone would say 180).
    for (e, n) in [(0.0, -0.0), (-0.0, -0.0), (-0.0, 0.0)] {
        assert_eq!(v(e, n, 1.0).bearing, 0, "({e}, {n})");
    }

    // Capped at the type maxima.
    let fast = v(1000.0, 0.0, -100.0);
    assert_eq!(
        (fast.h_speed, fast.v_speed),
        (MAX_HORIZONTAL_SPEED_KMH, MAX_VERTICAL_SPEED_KMH)
    );

    // No velocity from a non-finite component.
    for (e, n, u) in [
        (f64::NAN, 0.0, 0.0),
        (0.0, f64::INFINITY, 0.0),
        (0.0, 0.0, f64::NEG_INFINITY),
    ] {
        assert_eq!(HorizontalWithVerticalVelocity::from_enu_mps(e, n, u), None);
    }
}

/// TS 29.572 §6.1.6.2.18: `hSpeed`, `bearing`, both M, and nothing else.
#[test]
fn horizontal_velocity_2467() {
    golden(
        &HorizontalVelocity {
            h_speed: 40.0,
            bearing: 90,
        },
        r#"{"hSpeed":40.0,"bearing":90}"#,
    );
    for missing in [r#"{"bearing":90}"#, r#"{"hSpeed":40.0}"#] {
        assert!(
            serde_json::from_str::<HorizontalVelocity>(missing).is_err(),
            "{missing}"
        );
    }
}

/// From local east/north m/s: km/h and a clockwise-from-North bearing, the
/// same conversion as the horizontal part of `from_enu_mps`.
#[test]
fn a_horizontal_velocity_from_east_north_2467() {
    let h = |e, n| HorizontalVelocity::from_en_mps(e, n).unwrap();
    let close = |a: f64, b: f64| (a - b).abs() < 1e-9;
    let v = h(3.0, 4.0);
    assert!(close(v.h_speed, 18.0), "{v:?}");
    assert_eq!(v.bearing, 37);
    for ((e, n), bearing) in [
        ((0.0, 1.0), 0),
        ((1.0, 0.0), 90),
        ((0.0, -1.0), 180),
        ((-1.0, 0.0), 270),
        ((-0.005_236, 1.0), 0),
        ((0.0, -0.0), 0),
    ] {
        assert_eq!(h(e, n).bearing, bearing, "({e}, {n})");
    }
    assert_eq!(h(1000.0, 0.0).h_speed, MAX_HORIZONTAL_SPEED_KMH);
    assert_eq!(HorizontalVelocity::from_en_mps(f64::NAN, 0.0), None);
    assert_eq!(HorizontalVelocity::from_en_mps(0.0, f64::INFINITY), None);
    for (e, n) in [(1.0, 2.0), (-3.5, 0.25), (0.0, 0.0)] {
        let full = HorizontalWithVerticalVelocity::from_enu_mps(e, n, 1.0).unwrap();
        assert_eq!(
            (full.h_speed, full.bearing),
            (h(e, n).h_speed, h(e, n).bearing)
        );
    }
}
