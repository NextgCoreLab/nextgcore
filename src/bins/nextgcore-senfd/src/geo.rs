//! The tracking frame's geodetic origin, and the exact WGS-84 conversions
//! between it and longitude, latitude and height (nextgsim#469 C4b).
//!
//! The tracker works in a local east-north-up (ENU) frame in metres: the SenE
//! positions of SEN2 setup and every track live there. TS 29.572 shapes speak
//! WGS-84 degrees, so a reported location and every sensing area cross this
//! module. The origin is configured, not guessed:
//!
//! ```yaml
//! senf:
//!   tracking:
//!     origin:
//!       lat: 37.5665    # degrees, WGS-84
//!       lon: 126.9780   # degrees, WGS-84
//!       height: 0.0     # optional, metres above the ellipsoid; default 0
//! ```
//!
//! The conversions go through ECEF and are exact to well under a millimetre
//! (the inverse iterates to convergence). TS 23.032 is not vendored, so the
//! WGS-84 constants are cited from the NGA definition (NGA.STND.0036).
//!
//! An area is converted once into ENU ([`polygon_enu`]) and membership is
//! tested there, in metres, so a band such as the S-E events' 1.5 m is a
//! distance and not a fraction of a degree.
#![cfg_attr(not(test), allow(dead_code))] // nextgsim#469 C4b wires the origin

use crate::area::Polygon;

/// A point of the tracking frame (east, north, up metres), as the tracker's.
pub type V3 = [f64; 3];

/// WGS-84 semi-major axis (m).
const A: f64 = 6_378_137.0;
/// WGS-84 flattening.
const F: f64 = 1.0 / 298.257_223_563;
/// First eccentricity squared, f(2 - f).
const E2: f64 = F * (2.0 - F);

/// A WGS-84 point. Latitude and longitude are always named, never positional:
/// both are `f64`, so a swapped pair would compile and be kilometres off.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Geodetic {
    pub lat_deg: f64,
    pub lon_deg: f64,
    /// Metres above the WGS-84 ellipsoid.
    pub height_m: f64,
}

/// The origin of the tracking frame: ENU (0, 0, 0) is this point, east along
/// its parallel, north along its meridian, up along its ellipsoid normal.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GeoOrigin {
    pub lat_deg: f64,
    pub lon_deg: f64,
    /// Metres above the WGS-84 ellipsoid.
    pub height_m: f64,
}

/// The prime-vertical radius of curvature at latitude `lat` (radians).
fn radius_n(lat: f64) -> f64 {
    A / (1.0 - E2 * lat.sin().powi(2)).sqrt()
}

fn to_ecef(lat_deg: f64, lon_deg: f64, h: f64) -> V3 {
    let (lat, lon) = (lat_deg.to_radians(), lon_deg.to_radians());
    let n = radius_n(lat);
    [
        (n + h) * lat.cos() * lon.cos(),
        (n + h) * lat.cos() * lon.sin(),
        (n * (1.0 - E2) + h) * lat.sin(),
    ]
}

/// ECEF to (lat°, lon°, h). Iterates tan φ = (z + e²·N(φ)·sin φ) / r, which
/// converges everywhere, the poles included, until φ moves less than 1e-14 rad
/// (a twentieth of a nanometre); near the surface that takes three or four
/// rounds, and the loop is bounded in any case. The height then comes from
/// the projection onto the normal, r·cos φ + z·sin φ − a·√(1 − e²·sin²φ),
/// which is well conditioned at every latitude (r/cos φ − N is not near a
/// pole).
fn from_ecef(p: V3) -> (f64, f64, f64) {
    let [x, y, z] = p;
    let lon = y.atan2(x);
    let r = x.hypot(y);
    let mut lat = z.atan2(r * (1.0 - E2));
    for _ in 0..16 {
        let next = (z + E2 * radius_n(lat) * lat.sin()).atan2(r);
        let done = (next - lat).abs() < 1e-14;
        lat = next;
        if done {
            break;
        }
    }
    let (s, c) = lat.sin_cos();
    let h = r * c + z * s - A * (1.0 - E2 * s * s).sqrt();
    (lat.to_degrees(), lon.to_degrees(), h)
}

impl GeoOrigin {
    /// A checked origin: latitude within ±90, longitude within ±180, every
    /// value finite.
    pub fn new(at: Geodetic) -> Result<Self, String> {
        let Geodetic {
            lat_deg,
            lon_deg,
            height_m,
        } = at;
        if !lat_deg.is_finite() || !(-90.0..=90.0).contains(&lat_deg) {
            return Err(format!("lat {lat_deg} is not within -90..=90"));
        }
        if !lon_deg.is_finite() || !(-180.0..=180.0).contains(&lon_deg) {
            return Err(format!("lon {lon_deg} is not within -180..=180"));
        }
        if !height_m.is_finite() {
            return Err(format!("height {height_m} is not finite"));
        }
        Ok(Self {
            lat_deg,
            lon_deg,
            height_m,
        })
    }

    /// `senf.tracking.origin.geoid_height`: how far the geoid (mean sea level)
    /// lies above the WGS-84 ellipsoid in the sensing area, metres (negative
    /// where it lies below). A height above sea level is the height above the
    /// ellipsoid less this. `Ok(None)` when absent: senfd then cannot tell a
    /// height above sea level (#3101).
    pub fn geoid_height_from_config(root: &serde_yaml::Value) -> Result<Option<f64>, String> {
        let Some(v) = root
            .get("senf")
            .and_then(|s| s.get("tracking"))
            .and_then(|t| t.get("origin"))
            .and_then(|o| o.get("geoid_height"))
        else {
            return Ok(None);
        };
        // The geoid lies within -107..=86 m of the ellipsoid (EGM96).
        v.as_f64()
            .filter(|h| (-150.0..=150.0).contains(h))
            .map(Some)
            .ok_or_else(|| {
                "senf.tracking.origin.geoid_height must be a number of metres within -150..=150"
                    .into()
            })
    }

    /// `senf.tracking.origin`: `Ok(None)` when absent (the caller decides
    /// whether that is allowed: the tracking demo requires it). A value that is
    /// present but malformed, out of range, or carries an unknown key is an
    /// error naming the key, so it fails start-up and is never read as 0/0.
    pub fn from_config(root: &serde_yaml::Value) -> Result<Option<Self>, String> {
        const KEY: &str = "senf.tracking.origin";
        let Some(origin) = root
            .get("senf")
            .and_then(|s| s.get("tracking"))
            .and_then(|t| t.get("origin"))
        else {
            return Ok(None);
        };
        let map = origin.as_mapping().ok_or_else(|| {
            format!("{KEY} must be a mapping of lat, lon, height and geoid_height")
        })?;
        if let Some(k) = map
            .keys()
            .find(|k| !matches!(k.as_str(), Some("lat" | "lon" | "height" | "geoid_height")))
        {
            return Err(format!("{KEY}: unknown key {k:?}"));
        }
        let number = |name: &str| -> Result<Option<f64>, String> {
            match map.get(name) {
                None => Ok(None),
                Some(v) => v
                    .as_f64()
                    .map(Some)
                    .ok_or_else(|| format!("{KEY}.{name} must be a number")),
            }
        };
        let lat = number("lat")?.ok_or_else(|| format!("{KEY}.lat is required"))?;
        let lon = number("lon")?.ok_or_else(|| format!("{KEY}.lon is required"))?;
        let height = number("height")?.unwrap_or(0.0);
        Self::new(Geodetic {
            lat_deg: lat,
            lon_deg: lon,
            height_m: height,
        })
        .map(Some)
        .map_err(|e| format!("{KEY}: {e}"))
    }

    /// The rotation's sines and cosines at the origin.
    fn trig(self) -> (f64, f64, f64, f64) {
        let (lat, lon) = (self.lat_deg.to_radians(), self.lon_deg.to_radians());
        (lat.sin(), lat.cos(), lon.sin(), lon.cos())
    }

    /// A WGS-84 point in the tracking frame (east, north, up metres).
    pub fn to_enu(self, at: Geodetic) -> V3 {
        let p = to_ecef(at.lat_deg, at.lon_deg, at.height_m);
        let o = to_ecef(self.lat_deg, self.lon_deg, self.height_m);
        let d = [p[0] - o[0], p[1] - o[1], p[2] - o[2]];
        let (sl, cl, so, co) = self.trig();
        [
            -so * d[0] + co * d[1],
            -sl * co * d[0] - sl * so * d[1] + cl * d[2],
            cl * co * d[0] + cl * so * d[1] + sl * d[2],
        ]
    }

    /// A point of the tracking frame as a WGS-84 point.
    pub fn to_geodetic(self, enu: V3) -> Geodetic {
        let [e, n, u] = enu;
        let (sl, cl, so, co) = self.trig();
        let o = to_ecef(self.lat_deg, self.lon_deg, self.height_m);
        let p = [
            o[0] - so * e - sl * co * n + cl * co * u,
            o[1] + co * e - sl * so * n + cl * so * u,
            o[2] + cl * n + sl * u,
        ];
        let (lat_deg, lon_deg, height_m) = from_ecef(p);
        Geodetic {
            lat_deg,
            lon_deg,
            height_m,
        }
    }
}

/// `poly` in the tracking frame: each vertex at the origin's height, as
/// `[east, north]` metres, in the polygon's order, without a closing repeat.
pub fn polygon_enu(origin: &GeoOrigin, poly: &Polygon) -> Vec<[f64; 2]> {
    poly.points
        .iter()
        .map(|&(lon, lat)| {
            let [e, n, _] = origin.to_enu(Geodetic {
                lat_deg: lat,
                lon_deg: lon,
                height_m: origin.height_m,
            });
            [e, n]
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEMO: GeoOrigin = GeoOrigin {
        lat_deg: 37.5665,
        lon_deg: 126.978,
        height_m: 0.0,
    };

    /// Reference values from an independent Python implementation of the
    /// same WGS-84 transform (kept with the C4b spec note's evidence), ENU →
    /// (lat, lon, h), at the demo origin: the story's points.
    const VECTORS: [(V3, f64, f64, f64); 5] = [
        ([15.0, 0.0, 30.0], 37.566_500_000, 126.978_169_784, 30.0),
        ([105.0, 0.0, 30.0], 37.566_499_994, 126.979_188_490, 30.0009),
        ([0.0, 22.3, 10.0], 37.566_700_922, 126.978_000_000, 10.0),
        (
            [120.0, -22.3, 10.0],
            37.566_299_070,
            126.979_358_275,
            10.0012,
        ),
        ([150.0, 150.0, 0.0], 37.567_851_482, 126.979_697_882, 0.0035),
    ];

    fn yaml(s: &str) -> serde_yaml::Value {
        serde_yaml::from_str(s).expect("yaml")
    }

    #[test]
    fn the_origin_is_enu_zero() {
        let e = DEMO.to_enu(Geodetic {
            lon_deg: DEMO.lon_deg,
            lat_deg: DEMO.lat_deg,
            height_m: DEMO.height_m,
        });
        assert!(e.iter().all(|c| c.abs() < 1e-9), "{e:?}");
        let Geodetic {
            lon_deg: lon,
            lat_deg: lat,
            height_m: h,
        } = DEMO.to_geodetic([0.0; 3]);
        assert!((lon - DEMO.lon_deg).abs() < 1e-12 && (lat - DEMO.lat_deg).abs() < 1e-12);
        assert!(h.abs() < 1e-6, "{h}");
    }

    #[test]
    fn the_story_points_match_the_reference_vectors() {
        for (enu, lat, lon, h) in VECTORS {
            let Geodetic {
                lon_deg: glon,
                lat_deg: glat,
                height_m: gh,
            } = DEMO.to_geodetic(enu);
            // 1e-9° is about 0.1 mm; the vectors carry 9 decimals.
            assert!((glat - lat).abs() < 1e-9, "{enu:?}: lat {glat} vs {lat}");
            assert!((glon - lon).abs() < 1e-9, "{enu:?}: lon {glon} vs {lon}");
            // Up is along the origin's normal, so h grows with the distance.
            assert!((gh - h).abs() < 1e-4, "{enu:?}: h {gh} vs {h}");
            let back = DEMO.to_enu(Geodetic {
                lon_deg: glon,
                lat_deg: glat,
                height_m: gh,
            });
            for k in 0..3 {
                assert!((back[k] - enu[k]).abs() < 1e-6, "{enu:?} -> {back:?}");
            }
        }
    }

    #[test]
    fn latitude_and_longitude_keep_their_names_end_to_end() {
        // The demo origin has lat 37.6 and lon 127.0: a swap anywhere would be
        // out of range or thousands of kilometres off.
        let o = GeoOrigin::from_config(&yaml(
            "senf: {tracking: {origin: {lat: 37.5665, lon: 126.978}}}",
        ))
        .unwrap()
        .unwrap();
        assert_eq!((o.lat_deg, o.lon_deg), (37.5665, 126.978));
        let p = o.to_geodetic([0.0; 3]);
        assert!((p.lat_deg - 37.5665).abs() < 1e-12, "{p:?}");
        assert!((p.lon_deg - 126.978).abs() < 1e-12, "{p:?}");
        // A thousandth of a degree north is about 111 m north and nothing east.
        let [e, n, _] = o.to_enu(Geodetic {
            lat_deg: 37.5675,
            lon_deg: 126.978,
            height_m: 0.0,
        });
        assert!(e.abs() < 1e-6 && (n - 111.0).abs() < 0.5, "{e} {n}");
        // ... and a thousandth east about 88 m east and nothing north.
        let [e, n, _] = o.to_enu(Geodetic {
            lat_deg: 37.5665,
            lon_deg: 126.979,
            height_m: 0.0,
        });
        assert!((e - 88.3).abs() < 0.5 && n.abs() < 0.01, "{e} {n}");
    }

    #[test]
    fn axes_point_east_north_and_up() {
        // A metre east is a larger longitude, a metre north a larger latitude,
        // a metre up a larger height, each nearly alone.
        let Geodetic {
            lon_deg: lon,
            lat_deg: lat,
            height_m: _,
        } = DEMO.to_geodetic([1.0, 0.0, 0.0]);
        assert!(lon > DEMO.lon_deg && (lat - DEMO.lat_deg).abs() < 1e-10);
        let Geodetic {
            lon_deg: lon,
            lat_deg: lat,
            height_m: _,
        } = DEMO.to_geodetic([0.0, 1.0, 0.0]);
        assert!(lat > DEMO.lat_deg && (lon - DEMO.lon_deg).abs() < 1e-12);
        let Geodetic {
            lon_deg: lon,
            lat_deg: lat,
            height_m: h,
        } = DEMO.to_geodetic([0.0, 0.0, 1.0]);
        assert!((h - 1.0).abs() < 1e-9 && (lon - DEMO.lon_deg).abs() < 1e-12);
        assert!((lat - DEMO.lat_deg).abs() < 1e-12);
    }

    #[test]
    fn a_degree_of_latitude_is_the_meridian_arc() {
        // At the equator the meridian radius is a(1 - e²), so 1e-3° north is
        // a(1 - e²)·π/180·1e-3 m, a value independent of this module's code.
        let eq = GeoOrigin::new(Geodetic {
            lat_deg: 0.0,
            lon_deg: 0.0,
            height_m: 0.0,
        })
        .unwrap();
        let n = eq.to_enu(Geodetic {
            lon_deg: 0.0,
            lat_deg: 1e-3,
            height_m: 0.0,
        })[1];
        let expect = A * (1.0 - E2) * 1e-3_f64.to_radians();
        assert!((n - expect).abs() < 1e-6, "{n} vs {expect}");
        // ... and 1e-3° east is a·π/180·1e-3 m (the equator is a circle).
        let e = eq.to_enu(Geodetic {
            lon_deg: 1e-3,
            lat_deg: 0.0,
            height_m: 0.0,
        })[0];
        assert!((e - A * 1e-3_f64.to_radians()).abs() < 1e-6, "{e}");
    }

    #[test]
    fn round_trips_hold_far_from_the_origin_and_at_hard_places() {
        let origins = [
            DEMO,
            GeoOrigin::new(Geodetic {
                lat_deg: 0.0,
                lon_deg: 0.0,
                height_m: 0.0,
            })
            .unwrap(),
            GeoOrigin::new(Geodetic {
                lat_deg: -33.8688,
                lon_deg: 151.2093,
                height_m: 58.0,
            })
            .unwrap(),
            GeoOrigin::new(Geodetic {
                lat_deg: 51.4778,
                lon_deg: -0.0015,
                height_m: 45.0,
            })
            .unwrap(),
            GeoOrigin::new(Geodetic {
                lat_deg: 0.0,
                lon_deg: 180.0,
                height_m: 0.0,
            })
            .unwrap(),
            GeoOrigin::new(Geodetic {
                lat_deg: 89.9999,
                lon_deg: 10.0,
                height_m: 0.0,
            })
            .unwrap(),
            GeoOrigin::new(Geodetic {
                lat_deg: -90.0,
                lon_deg: 0.0,
                height_m: 0.0,
            })
            .unwrap(),
        ];
        let points = [
            [0.0, 0.0, 0.0],
            [10_000.0, -7_000.0, 300.0],
            [-25_000.0, 25_000.0, -50.0],
            [0.3, 0.2, 0.1],
        ];
        for o in origins {
            for p in points {
                let Geodetic {
                    lon_deg: lon,
                    lat_deg: lat,
                    height_m: h,
                } = o.to_geodetic(p);
                assert!((-90.0..=90.0).contains(&lat), "{o:?} {p:?}: lat {lat}");
                let back = o.to_enu(Geodetic {
                    lon_deg: lon,
                    lat_deg: lat,
                    height_m: h,
                });
                for k in 0..3 {
                    assert!((back[k] - p[k]).abs() < 1e-6, "{o:?} {p:?} -> {back:?}");
                }
            }
        }
    }

    #[test]
    fn polygon_enu_keeps_order_and_puts_vertices_at_the_origin_height() {
        // The demo origin, and one 2 km up with a 1 km polygon: there a vertex
        // put at height 0 instead of the origin's lands about 0.3 m off.
        let high = GeoOrigin::new(Geodetic {
            lat_deg: 37.5665,
            lon_deg: 126.978,
            height_m: 2000.0,
        })
        .unwrap();
        for (origin, scale) in [(DEMO, 1.0), (high, 10.0)] {
            let corners = [[0.0, 0.0], [100.0, 0.0], [100.0, 50.0], [0.0, 50.0]]
                .map(|[e, n]| [e * scale, n * scale]);
            let poly = Polygon {
                points: corners
                    .iter()
                    .map(|&[e, n]| {
                        let Geodetic {
                            lon_deg: lon,
                            lat_deg: lat,
                            height_m: _,
                        } = origin.to_geodetic([e, n, 0.0]);
                        (lon, lat)
                    })
                    .collect(),
            };
            let got = polygon_enu(&origin, &poly);
            assert_eq!(got.len(), 4);
            for (g, c) in got.iter().zip(corners) {
                // At the origin's height the plane's up offset is dropped; the
                // plane and the ellipsoid part by about 0.1 mm over 1 km.
                assert!(
                    (g[0] - c[0]).abs() < 1e-3 && (g[1] - c[1]).abs() < 1e-3,
                    "{origin:?}: {g:?} vs {c:?}"
                );
            }
        }
    }

    #[test]
    fn the_config_key_is_read_checked_and_never_defaulted() {
        let none = yaml("senf: {sen2: {}}");
        assert_eq!(GeoOrigin::from_config(&none), Ok(None));
        assert_eq!(GeoOrigin::from_config(&serde_yaml::Value::Null), Ok(None));

        let full = yaml("senf: {tracking: {origin: {lat: 37.5665, lon: 126.978, height: 12.5}}}");
        assert_eq!(
            GeoOrigin::from_config(&full),
            Ok(Some(
                GeoOrigin::new(Geodetic {
                    lat_deg: 37.5665,
                    lon_deg: 126.978,
                    height_m: 12.5
                })
                .unwrap()
            ))
        );
        let no_height = yaml("senf: {tracking: {origin: {lat: 1, lon: -2}}}");
        assert_eq!(
            GeoOrigin::from_config(&no_height),
            Ok(Some(
                GeoOrigin::new(Geodetic {
                    lat_deg: 1.0,
                    lon_deg: -2.0,
                    height_m: 0.0
                })
                .unwrap()
            ))
        );

        let refused = [
            (
                "senf: {tracking: {origin: [1, 2]}}",
                "senf.tracking.origin must be a mapping",
            ),
            (
                "senf: {tracking: {origin: {lon: 2}}}",
                "senf.tracking.origin.lat is required",
            ),
            (
                "senf: {tracking: {origin: {lat: 1}}}",
                "senf.tracking.origin.lon is required",
            ),
            (
                "senf: {tracking: {origin: {lat: '1', lon: 2}}}",
                "senf.tracking.origin.lat must be a number",
            ),
            (
                "senf: {tracking: {origin: {lat: 1, lon: 2, height: x}}}",
                "senf.tracking.origin.height must be a number",
            ),
            (
                "senf: {tracking: {origin: {lat: 90.5, lon: 2}}}",
                "senf.tracking.origin: lat 90.5",
            ),
            (
                "senf: {tracking: {origin: {lat: 1, lon: -180.5}}}",
                "senf.tracking.origin: lon -180.5",
            ),
            (
                "senf: {tracking: {origin: {lat: .nan, lon: 2}}}",
                "senf.tracking.origin: lat NaN",
            ),
            (
                "senf: {tracking: {origin: {lat: 1, lon: 2, height: .inf}}}",
                "senf.tracking.origin: height inf",
            ),
            (
                "senf: {tracking: {origin: {lat: 1, lon: 2, alt: 3}}}",
                "senf.tracking.origin: unknown key",
            ),
            (
                "senf: {tracking: {origin: null}}",
                "senf.tracking.origin must be a mapping",
            ),
        ];
        for (y, want) in refused {
            let got = GeoOrigin::from_config(&yaml(y)).unwrap_err();
            assert!(got.starts_with(want), "{y}: {got}");
        }
    }

    #[test]
    fn the_flat_form_agrees_within_millimetres_in_the_story_area() {
        // The flat form a client may use for polygon vertices: lat0 + n/M,
        // lon0 + e/(N cos lat0). Within 150 m it is within 5 mm of exact.
        let lat0 = DEMO.lat_deg.to_radians();
        let s2 = lat0.sin().powi(2);
        let m = A * (1.0 - E2) / (1.0 - E2 * s2).powf(1.5);
        let n = radius_n(lat0);
        for (enu, ..) in VECTORS {
            let flat_lat = DEMO.lat_deg + (enu[1] / m).to_degrees();
            let flat_lon = DEMO.lon_deg + (enu[0] / (n * lat0.cos())).to_degrees();
            let back = DEMO.to_enu(Geodetic {
                lon_deg: flat_lon,
                lat_deg: flat_lat,
                height_m: enu[2],
            });
            let err = (back[0] - enu[0]).hypot(back[1] - enu[1]);
            assert!(err < 5e-3, "{enu:?}: {err} m");
        }
    }

    #[test]
    fn the_geoid_height_is_read_from_the_origin_3101() {
        let read = |origin: &str| {
            let root = serde_yaml::from_str(&format!(
                "senf: {{tracking: {{origin: {{lat: 1.0, lon: 2.0{origin}}}}}}}"
            ))
            .unwrap();
            assert!(GeoOrigin::from_config(&root).is_ok(), "{origin}");
            GeoOrigin::geoid_height_from_config(&root)
        };
        assert_eq!(read(""), Ok(None));
        assert_eq!(read(", geoid_height: 23.5"), Ok(Some(23.5)));
        assert_eq!(read(", geoid_height: -106"), Ok(Some(-106.0)));
        for bad in ["high", "151", ".nan", "null"] {
            let e = read(&format!(", geoid_height: {bad}")).unwrap_err();
            assert!(e.contains("geoid_height"), "{e}");
        }
    }
}
