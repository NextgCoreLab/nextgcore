//! Sensing areas: the TS 29.572 `GeographicArea` shapes senfd accepts, and the
//! containment and overlap tests the AF authorisation needs (TS 23.137 Table
//! 5.1.2-1, "Allowed/Not allowed area for sensing").
//!
//! Only `POLYGON` is accepted (TS 29.572 `Polygon`: a `pointList` of 3 to 15
//! `GeographicalCoordinates`). Sensing areas are small (the #469 story's is a
//! few hundred metres), so the tests treat longitude and latitude as planar
//! coordinates. A polygon wider than 180° of longitude (one that would cross
//! the antimeridian) or a self-intersecting one is refused rather than
//! answered wrongly.

use serde_json::Value;

/// A simple polygon in (longitude, latitude) degrees, without the closing
/// repeat of the first vertex.
#[derive(Debug, Clone, PartialEq)]
pub struct Polygon {
    pub points: Vec<(f64, f64)>,
}

/// Why a `GeographicArea` was refused, with the JSON pointer (relative to the
/// area) of the offending member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AreaError {
    pub pointer: String,
    pub reason: &'static str,
}

fn err(pointer: impl Into<String>, reason: &'static str) -> AreaError {
    AreaError {
        pointer: pointer.into(),
        reason,
    }
}

impl Polygon {
    /// Parse a TS 29.572 `GeographicArea`. Pointers in the error are relative
    /// to the area (`""` is the area itself).
    pub fn from_geographic_area(v: &Value) -> Result<Self, AreaError> {
        let o = v.as_object().ok_or_else(|| err("", "not an object"))?;
        match o.get("shape").and_then(Value::as_str) {
            Some("POLYGON") => {}
            Some(_) => return Err(err("/shape", "only POLYGON is supported")),
            None => return Err(err("/shape", "missing")),
        }
        let list = o
            .get("pointList")
            .and_then(Value::as_array)
            .ok_or_else(|| err("/pointList", "missing or not an array"))?;
        if !(3..=15).contains(&list.len()) {
            return Err(err("/pointList", "3 to 15 points"));
        }
        let mut points = Vec::with_capacity(list.len());
        for (i, p) in list.iter().enumerate() {
            let lon = p.get("lon").and_then(Value::as_f64);
            let lat = p.get("lat").and_then(Value::as_f64);
            match (lon, lat) {
                (Some(lon), _) if !(-180.0..=180.0).contains(&lon) => {
                    return Err(err(format!("/pointList/{i}/lon"), "out of range"))
                }
                (_, Some(lat)) if !(-90.0..=90.0).contains(&lat) => {
                    return Err(err(format!("/pointList/{i}/lat"), "out of range"))
                }
                (Some(lon), Some(lat)) => points.push((lon, lat)),
                (None, _) => return Err(err(format!("/pointList/{i}/lon"), "missing")),
                (_, None) => return Err(err(format!("/pointList/{i}/lat"), "missing")),
            }
        }
        let (min, max) = points.iter().fold((f64::MAX, f64::MIN), |(lo, hi), p| {
            (lo.min(p.0), hi.max(p.0))
        });
        if max - min > 180.0 {
            return Err(err("/pointList", "wider than 180 degrees of longitude"));
        }
        let poly = Polygon { points };
        if poly.area2().abs() < 1e-18 {
            return Err(err("/pointList", "degenerate (zero area)"));
        }
        if poly.self_intersects() {
            return Err(err("/pointList", "self-intersecting"));
        }
        Ok(poly)
    }

    fn edges(&self) -> impl Iterator<Item = ((f64, f64), (f64, f64))> + '_ {
        let n = self.points.len();
        (0..n).map(move |i| (self.points[i], self.points[(i + 1) % n]))
    }

    /// Twice the signed area (shoelace).
    fn area2(&self) -> f64 {
        self.edges().map(|(a, b)| a.0 * b.1 - b.0 * a.1).sum()
    }

    fn self_intersects(&self) -> bool {
        let n = self.points.len();
        let e: Vec<_> = self.edges().collect();
        for i in 0..n {
            for j in i + 1..n {
                // Adjacent edges share a vertex; the first and last are adjacent.
                if j == i + 1 || (i == 0 && j == n - 1) {
                    continue;
                }
                if segments_cross(e[i].0, e[i].1, e[j].0, e[j].1) {
                    return true;
                }
            }
        }
        false
    }

    /// Whether `p` is inside or on the boundary.
    pub fn contains_point(&self, p: (f64, f64)) -> bool {
        if self.edges().any(|(a, b)| on_segment(a, b, p)) {
            return true;
        }
        let mut inside = false;
        for (a, b) in self.edges() {
            if (a.1 > p.1) != (b.1 > p.1) {
                let x = a.0 + (p.1 - a.1) * (b.0 - a.0) / (b.1 - a.1);
                if p.0 < x {
                    inside = !inside;
                }
            }
        }
        inside
    }

    /// Whether `self` lies entirely within `outer` (boundaries may touch).
    pub fn within(&self, outer: &Polygon) -> bool {
        self.points.iter().all(|p| outer.contains_point(*p))
            && !self
                .edges()
                .any(|(a, b)| outer.edges().any(|(c, d)| segments_cross(a, b, c, d)))
    }

    /// Whether `self` and `other` share any interior or boundary point.
    pub fn overlaps(&self, other: &Polygon) -> bool {
        self.points.iter().any(|p| other.contains_point(*p))
            || other.points.iter().any(|p| self.contains_point(*p))
            || self
                .edges()
                .any(|(a, b)| other.edges().any(|(c, d)| segments_cross(a, b, c, d)))
    }
}

fn orient(a: (f64, f64), b: (f64, f64), c: (f64, f64)) -> f64 {
    (b.0 - a.0) * (c.1 - a.1) - (b.1 - a.1) * (c.0 - a.0)
}

fn on_segment(a: (f64, f64), b: (f64, f64), p: (f64, f64)) -> bool {
    orient(a, b, p).abs() < 1e-12
        && p.0 >= a.0.min(b.0) - 1e-12
        && p.0 <= a.0.max(b.0) + 1e-12
        && p.1 >= a.1.min(b.1) - 1e-12
        && p.1 <= a.1.max(b.1) + 1e-12
}

/// Whether segments `ab` and `cd` cross at a point interior to both.
fn segments_cross(a: (f64, f64), b: (f64, f64), c: (f64, f64), d: (f64, f64)) -> bool {
    let (d1, d2) = (orient(c, d, a), orient(c, d, b));
    let (d3, d4) = (orient(a, b, c), orient(a, b, d));
    ((d1 > 1e-12 && d2 < -1e-12) || (d1 < -1e-12 && d2 > 1e-12))
        && ((d3 > 1e-12 && d4 < -1e-12) || (d3 < -1e-12 && d4 > 1e-12))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn poly(pts: &[(f64, f64)]) -> Value {
        json!({
            "shape": "POLYGON",
            "pointList": pts.iter().map(|(lon, lat)| json!({"lon": lon, "lat": lat})).collect::<Vec<_>>()
        })
    }

    fn square(x0: f64, y0: f64, s: f64) -> Polygon {
        Polygon::from_geographic_area(&poly(&[
            (x0, y0),
            (x0 + s, y0),
            (x0 + s, y0 + s),
            (x0, y0 + s),
        ]))
        .unwrap()
    }

    #[test]
    fn a_ts_29572_polygon_parses_and_other_shapes_or_bad_points_are_refused() {
        assert_eq!(square(0.0, 0.0, 1.0).points.len(), 4);
        let point = json!({"shape": "POINT", "point": {"lon": 0.0, "lat": 0.0}});
        assert_eq!(
            Polygon::from_geographic_area(&point).unwrap_err().pointer,
            "/shape"
        );
        let two = poly(&[(0.0, 0.0), (1.0, 0.0)]);
        assert_eq!(
            Polygon::from_geographic_area(&two).unwrap_err().pointer,
            "/pointList"
        );
        let sixteen: Vec<_> = (0..16)
            .map(|i| (f64::from(i).cos(), f64::from(i).sin()))
            .collect();
        assert_eq!(
            Polygon::from_geographic_area(&poly(&sixteen))
                .unwrap_err()
                .pointer,
            "/pointList"
        );
        let bad_lat = poly(&[(0.0, 0.0), (1.0, 91.0), (1.0, 1.0)]);
        assert_eq!(
            Polygon::from_geographic_area(&bad_lat).unwrap_err().pointer,
            "/pointList/1/lat"
        );
        let no_lon = json!({"shape": "POLYGON", "pointList": [{"lat": 0.0}, {"lon": 1.0, "lat": 0.0}, {"lon": 1.0, "lat": 1.0}]});
        assert_eq!(
            Polygon::from_geographic_area(&no_lon).unwrap_err().pointer,
            "/pointList/0/lon"
        );
    }

    #[test]
    fn degenerate_antimeridian_and_self_intersecting_polygons_are_refused() {
        let line = poly(&[(0.0, 0.0), (1.0, 1.0), (2.0, 2.0)]);
        assert_eq!(
            Polygon::from_geographic_area(&line).unwrap_err().reason,
            "degenerate (zero area)"
        );
        let wide = poly(&[(-179.0, 0.0), (179.0, 0.0), (179.0, 1.0)]);
        assert_eq!(
            Polygon::from_geographic_area(&wide).unwrap_err().reason,
            "wider than 180 degrees of longitude"
        );
        // Asymmetric, so its lobes do not cancel to a zero signed area.
        let bowtie = poly(&[(0.0, 0.0), (2.0, 2.0), (2.0, 0.0), (0.0, 1.0)]);
        assert_eq!(
            Polygon::from_geographic_area(&bowtie).unwrap_err().reason,
            "self-intersecting"
        );
    }

    #[test]
    fn within_and_overlap_follow_the_geometry() {
        let outer = square(0.0, 0.0, 10.0);
        let inner = square(2.0, 2.0, 2.0);
        let straddling = square(9.0, 9.0, 2.0);
        let apart = square(20.0, 20.0, 1.0);
        assert!(inner.within(&outer));
        assert!(outer.within(&outer), "a polygon is within itself");
        assert!(!straddling.within(&outer));
        assert!(!outer.within(&inner));
        assert!(inner.overlaps(&outer) && outer.overlaps(&inner));
        assert!(straddling.overlaps(&outer));
        assert!(!apart.overlaps(&outer));
        // A cross shape: neither has a vertex inside the other, the edges cross.
        let tall = Polygon::from_geographic_area(&poly(&[
            (4.0, -5.0),
            (6.0, -5.0),
            (6.0, 15.0),
            (4.0, 15.0),
        ]))
        .unwrap();
        let wide = Polygon::from_geographic_area(&poly(&[
            (-5.0, 4.0),
            (15.0, 4.0),
            (15.0, 6.0),
            (-5.0, 6.0),
        ]))
        .unwrap();
        assert!(tall.overlaps(&wide));
        assert!(!tall.within(&wide));
        // A concave outer: the inner's vertices are all inside, but an edge
        // leaves through the notch.
        let u = Polygon::from_geographic_area(&poly(&[
            (0.0, 0.0),
            (10.0, 0.0),
            (10.0, 10.0),
            (7.0, 10.0),
            (7.0, 3.0),
            (3.0, 3.0),
            (3.0, 10.0),
            (0.0, 10.0),
        ]))
        .unwrap();
        let bridge =
            Polygon::from_geographic_area(&poly(&[(1.0, 8.0), (9.0, 8.0), (9.0, 9.0), (1.0, 9.0)]))
                .unwrap();
        assert!(!bridge.within(&u), "the bridge crosses the notch");
        // Touching boundaries count as an overlap (a shared edge is shared area).
        let neighbour = square(10.0, 0.0, 5.0);
        assert!(neighbour.overlaps(&outer));
    }
}
