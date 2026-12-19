//! S-E area events: an object entering or leaving a subscription's area
//! (TS 23.137 Table 5.4.2-1 event conditions, l.320; nextgsim#469 plan §5
//! item 7, row C5).
//!
//! The area is the event condition's polygon in the shared local ENU frame,
//! horizontal only: it holds at all altitudes (the `no-fly` polygon, plan §5
//! "One flight"). A tracked object's side of it has hysteresis, a 3 m band
//! around the edge ([`BAND_M`] each way):
//!
//! - **ENTERING** once the object is at least 1.5 m inside;
//! - **LEAVING** once it is at least 1.5 m outside, after an ENTERING;
//! - inside the band, nothing changes, so a track that jitters across the
//!   edge by less than 1.5 m reports one crossing, not many (plan §7.7).
//!
//! An object first seen inside the area is ENTERING: for the AF it has
//! entered, whatever came before its track. One first seen outside reports
//! nothing until it enters. One first seen inside the band waits until it
//! leaves the band. A track that ends gives no event and its state goes:
//! senfd cannot tell a drone that left from one it stopped seeing.
//!
//! [`crate::nsenf`] runs one watch per event condition of an S-E subscription,
//! every tick, while its window is open (C5b2b).

use std::collections::HashMap;

/// The half-width of the hysteresis band, metres (plan §5 item 7).
pub const BAND_M: f64 = 1.5;

/// An area in the ENU plane: a simple polygon's vertices `[e, n]`, metres.
#[derive(Debug, Clone, PartialEq)]
pub struct AreaEnu {
    vertices: Vec<[f64; 2]>,
}

/// Why an [`AreaEnu`] was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BadArea {
    TooFewVertices,
    NotFinite,
    /// Every vertex on one line: the area is empty.
    Degenerate,
}

impl AreaEnu {
    /// The polygon with these vertices, in order (either winding).
    pub fn new(vertices: Vec<[f64; 2]>) -> Result<Self, BadArea> {
        if vertices.len() < 3 {
            return Err(BadArea::TooFewVertices);
        }
        if vertices.iter().flatten().any(|v| !v.is_finite()) {
            return Err(BadArea::NotFinite);
        }
        let twice_area: f64 = edges(&vertices)
            .map(|(a, b)| a[0] * b[1] - b[0] * a[1])
            .sum();
        if twice_area.abs() < 1e-9 {
            return Err(BadArea::Degenerate);
        }
        Ok(Self { vertices })
    }

    /// Whether `p` is inside (even-odd rule; a point on an edge counts either
    /// way, which the band makes irrelevant).
    pub fn contains(&self, p: [f64; 2]) -> bool {
        let mut inside = false;
        for (a, b) in edges(&self.vertices) {
            if (a[1] > p[1]) != (b[1] > p[1]) {
                let e_at = a[0] + (p[1] - a[1]) * (b[0] - a[0]) / (b[1] - a[1]);
                if p[0] < e_at {
                    inside = !inside;
                }
            }
        }
        inside
    }

    /// The horizontal distance from `p` to the nearest edge: positive inside,
    /// negative outside.
    pub fn signed_distance(&self, p: [f64; 2]) -> f64 {
        let d = edges(&self.vertices)
            .map(|(a, b)| segment_distance(p, a, b))
            .fold(f64::INFINITY, f64::min);
        if self.contains(p) {
            d
        } else {
            -d
        }
    }
}

fn edges(v: &[[f64; 2]]) -> impl Iterator<Item = ([f64; 2], [f64; 2])> + '_ {
    v.iter()
        .zip(v.iter().cycle().skip(1))
        .map(|(a, b)| (*a, *b))
}

fn segment_distance(p: [f64; 2], a: [f64; 2], b: [f64; 2]) -> f64 {
    let ab = [b[0] - a[0], b[1] - a[1]];
    let ap = [p[0] - a[0], p[1] - a[1]];
    let len2 = ab[0] * ab[0] + ab[1] * ab[1];
    let t = if len2 == 0.0 {
        0.0
    } else {
        ((ap[0] * ab[0] + ap[1] * ab[1]) / len2).clamp(0.0, 1.0)
    };
    (ap[0] - t * ab[0]).hypot(ap[1] - t * ab[1])
}

/// The two S-E event kinds (the subscription's `eventConditions[].type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Crossing {
    Entering,
    Leaving,
}

impl Crossing {
    /// The event condition's type on the wire.
    pub fn wire(self) -> &'static str {
        match self {
            Self::Entering => "OBJECT_ENTERING_AREA",
            Self::Leaving => "OBJECT_LEAVING_AREA",
        }
    }

    /// The word in senfd's log line, `SENF event=<word> obj=<o> area=<a>`.
    pub fn word(self) -> &'static str {
        match self {
            Self::Entering => "ENTERING",
            Self::Leaving => "LEAVING",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    Inside,
    Outside,
}

/// One area's watch over the tracked objects: their sides, with hysteresis.
#[derive(Debug, Clone)]
pub struct AreaWatch {
    area: AreaEnu,
    /// The settled side of each object seen; none while it has only been in
    /// the band.
    sides: HashMap<u64, Option<Side>>,
}

impl AreaWatch {
    pub fn new(area: AreaEnu) -> Self {
        Self {
            area,
            sides: HashMap::new(),
        }
    }

    /// Update with the objects tracked now, `(objectId, [e, n])`, and return
    /// the crossings, in the order given. Objects not listed are forgotten.
    pub fn update(&mut self, objects: &[(u64, [f64; 2])]) -> Vec<(u64, Crossing)> {
        self.sides
            .retain(|id, _| objects.iter().any(|(o, _)| o == id));
        let mut out = Vec::new();
        for &(id, p) in objects {
            let d = self.area.signed_distance(p);
            let now = if d >= BAND_M {
                Some(Side::Inside)
            } else if d <= -BAND_M {
                Some(Side::Outside)
            } else {
                None
            };
            let side = self.sides.entry(id).or_insert(None);
            match (*side, now) {
                (Some(Side::Inside), Some(Side::Outside)) => out.push((id, Crossing::Leaving)),
                (Some(Side::Outside) | None, Some(Side::Inside)) => {
                    out.push((id, Crossing::Entering))
                }
                _ => {}
            }
            if now.is_some() {
                *side = now;
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The story's `no-fly` polygon: x ∈ [25, 45], y ∈ [−15, 15].
    fn no_fly() -> AreaEnu {
        AreaEnu::new(vec![
            [25.0, -15.0],
            [45.0, -15.0],
            [45.0, 15.0],
            [25.0, 15.0],
        ])
        .unwrap()
    }

    /// An L shape, not convex: the square [0,20]² less [10,20]×[10,20].
    fn ell() -> AreaEnu {
        AreaEnu::new(vec![
            [0.0, 0.0],
            [20.0, 0.0],
            [20.0, 10.0],
            [10.0, 10.0],
            [10.0, 20.0],
            [0.0, 20.0],
        ])
        .unwrap()
    }

    #[test]
    fn a_bad_polygon_is_refused_469() {
        assert_eq!(
            AreaEnu::new(vec![[0.0, 0.0], [1.0, 0.0]]),
            Err(BadArea::TooFewVertices)
        );
        assert_eq!(
            AreaEnu::new(vec![[0.0, 0.0], [1.0, f64::NAN], [0.0, 1.0]]),
            Err(BadArea::NotFinite)
        );
        assert_eq!(
            AreaEnu::new(vec![[0.0, 0.0], [1.0, 1.0], [2.0, 2.0]]),
            Err(BadArea::Degenerate)
        );
        // Either winding is accepted.
        assert!(AreaEnu::new(vec![[0.0, 0.0], [0.0, 1.0], [1.0, 0.0]]).is_ok());
    }

    #[test]
    fn signed_distance_is_to_the_nearest_edge_inside_and_out_469() {
        let a = no_fly();
        assert_eq!(
            a.signed_distance([35.0, 0.0]),
            10.0,
            "centre: 10 m to x = 25 and x = 45"
        );
        assert_eq!(a.signed_distance([26.5, 0.0]), 1.5);
        assert_eq!(a.signed_distance([23.5, 0.0]), -1.5);
        assert_eq!(
            a.signed_distance([35.0, 14.0]),
            1.0,
            "nearer the y = 15 edge"
        );
        // Past a corner, the distance is to the vertex.
        assert_eq!(a.signed_distance([48.0, 19.0]), -5.0);
        // The L: (15, 15) is in the notch, outside, 5 m from both inner edges.
        let l = ell();
        assert!(!l.contains([15.0, 15.0]));
        assert_eq!(l.signed_distance([15.0, 15.0]), -5.0);
        assert_eq!(l.signed_distance([5.0, 15.0]), 5.0);
        assert_eq!(l.signed_distance([15.0, 5.0]), 5.0);
        // Altitude plays no part: the API takes [e, n] only.
    }

    #[test]
    fn a_crossing_needs_1_5_m_each_way_469() {
        let mut w = AreaWatch::new(no_fly());
        let mut at = |e: f64| w.update(&[(7, [e, 0.0])]);
        assert_eq!(at(20.0), []);
        assert_eq!(at(25.0), [], "on the edge: the band");
        assert_eq!(at(26.49), [], "1.49 m inside: still the band");
        assert_eq!(
            at(26.5),
            [(7, Crossing::Entering)],
            "1.5 m inside, inclusive"
        );
        assert_eq!(at(30.0), []);
        assert_eq!(at(45.0), []);
        assert_eq!(at(46.49), []);
        assert_eq!(
            at(46.5),
            [(7, Crossing::Leaving)],
            "1.5 m outside, inclusive"
        );
        assert_eq!(at(60.0), []);
    }

    #[test]
    fn jitter_inside_the_band_gives_one_entering_and_one_leaving_469() {
        // The story's flight across no-fly at 1 m/s, sampled at 1 Hz, with a
        // deterministic ±1.4 m jitter along e (just inside the band).
        let mut w = AreaWatch::new(no_fly());
        let mut events = Vec::new();
        for t in 0..=80 {
            let jitter = if t % 2 == 0 { 1.4 } else { -1.4 };
            let e = 10.0 + f64::from(t) + jitter;
            for (id, c) in w.update(&[(3, [e, 2.0])]) {
                events.push((t, id, c));
            }
        }
        assert_eq!(
            events.iter().map(|(_, _, c)| *c).collect::<Vec<_>>(),
            [Crossing::Entering, Crossing::Leaving]
        );
        // Truth enters at e = 25 (t = 15) and leaves at e = 45 (t = 35); the
        // jittered events come within the band of those.
        let (te, tl) = (events[0].0, events[1].0);
        assert!((14..=19).contains(&te), "ENTERING at t = {te}");
        assert!((34..=39).contains(&tl), "LEAVING at t = {tl}");
    }

    #[test]
    fn jitter_beyond_the_band_does_flap_so_the_band_matters_469() {
        let mut w = AreaWatch::new(no_fly());
        let mut n = 0;
        for t in 0..20 {
            let e = 25.0 + if t % 2 == 0 { 1.6 } else { -1.6 };
            n += w.update(&[(1, [e, 0.0])]).len();
        }
        assert_eq!(n, 20, "every sample crosses: ENTERING, LEAVING, ...");
    }

    #[test]
    fn first_sightings_469() {
        let mut w = AreaWatch::new(no_fly());
        // Inside at once: ENTERING. Outside: nothing. In the band: nothing yet.
        assert_eq!(
            w.update(&[(1, [35.0, 0.0]), (2, [0.0, 0.0]), (3, [25.5, 0.0])]),
            [(1, Crossing::Entering)]
        );
        // Object 3 leaves the band inward: ENTERING.
        assert_eq!(
            w.update(&[(1, [35.0, 0.0]), (2, [0.0, 0.0]), (3, [27.0, 0.0])]),
            [(3, Crossing::Entering)]
        );
        // Object 4 leaves the band outward: nothing, as it never entered.
        let mut w = AreaWatch::new(no_fly());
        w.update(&[(4, [25.5, 0.0])]);
        assert_eq!(w.update(&[(4, [23.0, 0.0])]), []);
        assert_eq!(w.update(&[(4, [23.0, 0.0])]), []);
    }

    #[test]
    fn a_track_that_ends_is_forgotten_without_an_event_469() {
        let mut w = AreaWatch::new(no_fly());
        assert_eq!(w.update(&[(1, [35.0, 0.0])]), [(1, Crossing::Entering)]);
        assert_eq!(w.update(&[]), [], "lost inside: no LEAVING");
        // The same id again inside is a new sighting: ENTERING again.
        assert_eq!(w.update(&[(1, [35.0, 0.0])]), [(1, Crossing::Entering)]);
    }

    #[test]
    fn a_track_seen_only_in_the_band_then_dropped_gives_no_event_469() {
        let mut w = AreaWatch::new(no_fly());
        assert_eq!(
            w.update(&[(5, [25.5, 0.0])]),
            [],
            "first sighted 0.5 m inside"
        );
        assert_eq!(w.update(&[(5, [24.0, 0.0])]), [], "still in the band");
        assert_eq!(w.update(&[]), [], "dropped: no event");
        // Seen again outside, it is a new sighting: still nothing.
        assert_eq!(w.update(&[(5, [20.0, 0.0])]), []);
    }

    #[test]
    fn objects_are_independent_469() {
        let mut w = AreaWatch::new(no_fly());
        w.update(&[(1, [35.0, 0.0]), (2, [0.0, 0.0])]);
        assert_eq!(
            w.update(&[(1, [60.0, 0.0]), (2, [35.0, 0.0])]),
            [(1, Crossing::Leaving), (2, Crossing::Entering)]
        );
    }

    #[test]
    fn the_notch_of_a_non_convex_area_is_outside_469() {
        let mut w = AreaWatch::new(ell());
        assert_eq!(w.update(&[(1, [5.0, 5.0])]), [(1, Crossing::Entering)]);
        // Through the notch corner region on the way to (15, 15).
        assert_eq!(w.update(&[(1, [15.0, 15.0])]), [(1, Crossing::Leaving)]);
        assert_eq!(w.update(&[(1, [15.0, 5.0])]), [(1, Crossing::Entering)]);
    }

    #[test]
    fn wire_names_and_log_words_469() {
        assert_eq!(Crossing::Entering.wire(), "OBJECT_ENTERING_AREA");
        assert_eq!(Crossing::Leaving.wire(), "OBJECT_LEAVING_AREA");
        assert_eq!(
            (Crossing::Entering.word(), Crossing::Leaving.word()),
            ("ENTERING", "LEAVING")
        );
    }
}
