//! The AF's geofence policy (nextgsim#798): which moment restricts the drone's
//! PDU session, and which lifts the restriction. Pure: it is told the time, and it
//! sends nothing.
//!
//! senfd's S-E events name an object, not a drone, and an object that senfd loses
//! inside the area gives no LEAVING. So the AF also reads the S-P reports, which
//! list every tracked object about once a second:
//!
//! - **Which object is the drone:** the reported one nearest to the drone's
//!   simulated ground truth, within `gate_m`. **Non-normative, a demo aid**: a real
//!   AF has no ground truth, and would need the object's identity from elsewhere.
//!   An ENTERING of any other object is rejected, and counted.
//! - **Restrict** when the drone's object is ENTERING.
//! - **Lift** when it is LEAVING (`leaving`); when the drone is tracked again under
//!   a new objectId and is outside the area, or has been listed outside for
//!   [`LEAVING_LATE_MS`] with no LEAVING (`left-unseen`); or when no report has
//!   listed it for `hold` (`track-lost`).
//!
//! `track-lost` **fails open**: a drone that is still inside, but that the network
//! no longer sees, gets its full rate back. The AF cannot tell it from one that
//! left unseen, and holding for ever would leave that one restricted until its PDU
//! session ends. A drone tracked again inside within `hold` keeps the restriction,
//! under its new objectId.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// senfd's hysteresis (`area_events::BAND_M`): outside is 1.5 m beyond the edge.
pub const BAND_M: f64 = 1.5;
/// Truth comes once a second and through a relay, so a report meets truth that is
/// 1 to 2 s old. It is extended in a straight line up to this far.
pub const TRUTH_MAX_AGE_MS: u64 = 3000;
/// To extend it, the drone's speed is taken over at least this long.
const SPEED_OVER_MS: u64 = 500;
/// How long an ENTERING is judged, report by report, before it is rejected: one
/// late truth point or one missing report must not lose the drone's.
pub const JUDGE_MS: u64 = 3000;
/// A drone listed outside this long has left, whether or not its LEAVING arrives.
pub const LEAVING_LATE_MS: u64 = 3000;
/// How much truth is kept.
const TRUTH_KEPT_MS: u64 = 30_000;

/// The tracking frame's origin.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Origin {
    pub lat: f64,
    pub lon: f64,
}

impl Origin {
    /// `lat,lon` in degrees.
    pub fn parse(text: &str) -> Option<Self> {
        let (lat, lon) = text.split_once(',')?;
        let (lat, lon) = (lat.trim().parse().ok()?, lon.trim().parse().ok()?);
        // Not at the poles, where east has no scale.
        let ok = (-89.0..=89.0).contains(&lat) && (-180.0..=180.0).contains(&lon);
        ok.then_some(Self { lat, lon })
    }

    /// East and north of `(lat, lon)`, metres, by the WGS 84 radii of curvature at
    /// the origin: well under a centimetre off senfd's own conversion over the
    /// demo's 200 m.
    pub fn enu(&self, lat: f64, lon: f64) -> [f64; 2] {
        const A: f64 = 6_378_137.0;
        const E2: f64 = 0.006_694_379_990_14;
        let phi = self.lat.to_radians();
        let w = (1.0 - E2 * phi.sin().powi(2)).sqrt();
        let (prime, meridian) = (A / w, A * (1.0 - E2) / w.powi(3));
        [
            (lon - self.lon).to_radians() * prime * phi.cos(),
            (lat - self.lat).to_radians() * meridian,
        ]
    }
}

/// The no-fly area in the ENU plane.
#[derive(Debug, Clone, PartialEq)]
pub struct Area(Vec<[f64; 2]>);

impl Area {
    /// The `POLYGON` of `--event-area` (TS 29.572 `pointList`).
    pub fn parse(area: &serde_json::Value, origin: Origin) -> Option<Self> {
        let points = area.get("pointList")?.as_array()?;
        let vertices: Vec<[f64; 2]> = points
            .iter()
            .map(|p| Some(origin.enu(p.get("lat")?.as_f64()?, p.get("lon")?.as_f64()?)))
            .collect::<Option<_>>()?;
        (vertices.len() >= 3).then_some(Self(vertices))
    }

    /// Metres to the edge: positive inside, negative outside.
    pub fn signed_distance(&self, p: [f64; 2]) -> f64 {
        let mut inside = false;
        let mut nearest = f64::INFINITY;
        for (i, &a) in self.0.iter().enumerate() {
            let b = self.0[(i + 1) % self.0.len()];
            if (a[1] > p[1]) != (b[1] > p[1])
                && p[0] < (b[0] - a[0]) * (p[1] - a[1]) / (b[1] - a[1]) + a[0]
            {
                inside = !inside;
            }
            let (dx, dy) = (b[0] - a[0], b[1] - a[1]);
            let len2 = dx * dx + dy * dy;
            let t = if len2 > 0.0 {
                (((p[0] - a[0]) * dx + (p[1] - a[1]) * dy) / len2).clamp(0.0, 1.0)
            } else {
                0.0
            };
            nearest = nearest.min((p[0] - a[0] - t * dx).hypot(p[1] - a[1] - t * dy));
        }
        if inside {
            nearest
        } else {
            -nearest
        }
    }
}

/// Why the restriction is lifted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lift {
    Leaving,
    LeftUnseen,
    TrackLost,
}

impl Lift {
    pub fn label(self) -> &'static str {
        match self {
            Self::Leaving => "leaving",
            Self::LeftUnseen => "left-unseen",
            Self::TrackLost => "track-lost",
        }
    }
}

/// Why an ENTERING is not the drone's.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Reject {
    /// The object is this far from the drone, or another one is nearer.
    NotTheDrone { distance_m: f64 },
    /// No truth point near the report's time.
    NoTruth,
    /// No report listed the object.
    Unlisted,
}

/// What the AF decided.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Decision {
    Restrict {
        object: u64,
        distance_m: f64,
    },
    Lift {
        object: u64,
        why: Lift,
    },
    /// The drone, still restricted, is tracked under a new objectId.
    Rebind {
        from: u64,
        to: u64,
    },
    Reject {
        object: u64,
        why: Reject,
    },
}

/// Which object the last report showed to be the drone.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Drone {
    At {
        object: u64,
        distance_m: f64,
    },
    NotListed,
    /// The truth does not reach the report's time.
    Unknown,
}

pub struct Geofence {
    gate_m: f64,
    hold_ms: u64,
    area: Area,
    truth: VecDeque<(u64, [f64; 2])>,
    /// The last report's objects, and when it came.
    listed: BTreeMap<u64, [f64; 2]>,
    reported_ms: Option<u64>,
    /// Objects whose last event is ENTERING and that senfd still tracks.
    inside: BTreeSet<u64>,
    /// ENTERINGs not judged yet, and when they came.
    pending: BTreeMap<u64, u64>,
    /// The restricted object, and when the drone was last listed.
    restricted: Option<(u64, u64)>,
    /// Since when the reports show the restricted object outside the area.
    outside_ms: Option<u64>,
    pub entering: u32,
    pub rejected: u32,
}

impl Geofence {
    pub fn new(area: Area, gate_m: f64, hold_ms: u64) -> Self {
        Self {
            gate_m,
            hold_ms,
            area,
            truth: VecDeque::new(),
            listed: BTreeMap::new(),
            reported_ms: None,
            inside: BTreeSet::new(),
            pending: BTreeMap::new(),
            restricted: None,
            outside_ms: None,
            entering: 0,
            rejected: 0,
        }
    }

    pub fn is_restricted(&self) -> bool {
        self.restricted.is_some()
    }

    /// The restriction ended from outside (the PCF terminated the app session):
    /// only a new ENTERING restricts again.
    pub fn forget(&mut self) {
        self.restricted = None;
    }

    /// Where the drone was at `t_ms`.
    pub fn truth(&mut self, t_ms: u64, en: [f64; 2]) {
        self.truth.push_back((t_ms, en));
        while self
            .truth
            .front()
            .is_some_and(|(t, _)| t + TRUTH_KEPT_MS < t_ms)
        {
            self.truth.pop_front();
        }
    }

    /// Where the drone was at `t_ms`: on the line through the two truth points
    /// around it, or through the last two before it.
    fn truth_at(&self, t_ms: u64) -> Option<[f64; 2]> {
        let after = self.truth.partition_point(|(t, _)| *t < t_ms);
        let i = after.min(self.truth.len().checked_sub(1)?);
        let &(tb, b) = self.truth.get(i)?;
        if tb.abs_diff(t_ms) > TRUTH_MAX_AGE_MS {
            return None;
        }
        // To extend, points this close together do not give a speed, and points far
        // apart (the log had a gap) do not either.
        let least = if tb < t_ms { SPEED_OVER_MS } else { 1 };
        let earlier = self.truth.range(..i).rev().find(|(t, _)| tb - t >= least);
        let Some(&(ta, a)) = earlier.filter(|(ta, _)| tb - ta <= TRUTH_MAX_AGE_MS) else {
            return Some(b);
        };
        let k = (t_ms as f64 - ta as f64) / (tb - ta) as f64;
        Some([a[0] + k * (b[0] - a[0]), a[1] + k * (b[1] - a[1])])
    }

    fn drone(&self) -> Drone {
        let Some(truth) = self.reported_ms.and_then(|at| self.truth_at(at)) else {
            return Drone::Unknown;
        };
        self.listed
            .iter()
            .map(|(&object, p)| (object, (p[0] - truth[0]).hypot(p[1] - truth[1])))
            .min_by(|a, b| a.1.total_cmp(&b.1))
            .filter(|(_, d)| *d <= self.gate_m)
            .map_or(Drone::NotListed, |(object, distance_m)| Drone::At {
                object,
                distance_m,
            })
    }

    /// An S-P report: every object senfd tracks in the target area.
    pub fn report(&mut self, now_ms: u64, objects: &[(u64, [f64; 2])]) -> Vec<Decision> {
        let before = std::mem::replace(&mut self.listed, objects.iter().copied().collect());
        self.reported_ms = Some(now_ms);
        // Listed before and not now: senfd dropped it, and its side with it.
        let listed = &self.listed;
        self.inside
            .retain(|o| listed.contains_key(o) || !before.contains_key(o));
        self.decide(now_ms)
    }

    pub fn entering(&mut self, now_ms: u64, object: u64) -> Vec<Decision> {
        self.entering += 1;
        self.inside.insert(object);
        self.pending.insert(object, now_ms);
        self.decide(now_ms)
    }

    pub fn leaving(&mut self, now_ms: u64, object: u64) -> Vec<Decision> {
        self.inside.remove(&object);
        self.pending.remove(&object);
        if self.restricted.is_some_and(|(o, _)| o == object) {
            self.restricted = None;
            return vec![Decision::Lift {
                object,
                why: Lift::Leaving,
            }];
        }
        self.decide(now_ms)
    }

    /// Time passing, with or without reports: a silent SENF is a lost track too.
    pub fn tick(&mut self, now_ms: u64) -> Vec<Decision> {
        self.decide(now_ms)
    }

    fn decide(&mut self, now_ms: u64) -> Vec<Decision> {
        let mut out = Vec::new();
        let drone = self.drone();
        // Is the last report news? An old one says nothing about now.
        let fresh = self.reported_ms == Some(now_ms);

        for (object, since) in self.pending.clone() {
            if let Drone::At {
                object: nearest,
                distance_m,
            } = drone
            {
                if nearest == object {
                    self.pending.remove(&object);
                    match self.restricted.replace((object, now_ms)) {
                        // The same stay under a new objectId.
                        Some((held, _)) if held != object => {
                            out.push(Decision::Rebind {
                                from: held,
                                to: object,
                            });
                        }
                        Some(_) => {}
                        None => {
                            self.outside_ms = None;
                            out.push(Decision::Restrict { object, distance_m });
                        }
                    }
                    continue;
                }
            }
            if now_ms.saturating_sub(since) < JUDGE_MS {
                continue;
            }
            let why = match (self.distance(object), drone) {
                _ if !self.listed.contains_key(&object) => Reject::Unlisted,
                (Some(distance_m), Drone::At { .. } | Drone::NotListed) => {
                    Reject::NotTheDrone { distance_m }
                }
                _ => Reject::NoTruth,
            };
            self.pending.remove(&object);
            self.rejected += 1;
            out.push(Decision::Reject { object, why });
        }

        let Some((held, seen)) = self.restricted else {
            return out;
        };
        match drone {
            Drone::At { object, .. } if fresh => {
                let outside = self.area.signed_distance(self.listed[&object]) <= -BAND_M;
                let since = outside.then(|| self.outside_ms.unwrap_or(now_ms));
                self.outside_ms = since;
                let late = since.is_some_and(|t| now_ms.saturating_sub(t) >= LEAVING_LATE_MS);
                if outside && (late || (object != held && !self.inside.contains(&object))) {
                    self.restricted = None;
                    out.push(Decision::Lift {
                        object,
                        why: Lift::LeftUnseen,
                    });
                    return out;
                }
                if object != held {
                    out.push(Decision::Rebind {
                        from: held,
                        to: object,
                    });
                }
                self.restricted = Some((object, now_ms));
            }
            // Without truth, the object itself still listed is the drone.
            Drone::Unknown if fresh && self.listed.contains_key(&held) => {
                self.restricted = Some((held, now_ms));
            }
            _ if now_ms.saturating_sub(seen) >= self.hold_ms => {
                self.restricted = None;
                out.push(Decision::Lift {
                    object: held,
                    why: Lift::TrackLost,
                });
            }
            _ => {}
        }
        out
    }

    fn distance(&self, object: u64) -> Option<f64> {
        let t = self.truth_at(self.reported_ms?)?;
        let p = self.listed.get(&object)?;
        Some((p[0] - t[0]).hypot(p[1] - t[1]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOLD_MS: u64 = 10_000;

    /// The area is 0..100 m east and north; the drone flies along north = 50.
    fn fence() -> Geofence {
        let square = vec![[0.0, 0.0], [100.0, 0.0], [100.0, 100.0], [0.0, 100.0]];
        Geofence::new(Area(square), 10.0, HOLD_MS)
    }

    /// The drone is truly at `east`, and a report lists `objects` (id, east).
    fn seen(f: &mut Geofence, t: u64, east: f64, objects: &[(u64, f64)]) -> Vec<Decision> {
        f.truth(t, [east, 50.0]);
        let objects: Vec<_> = objects.iter().map(|&(id, e)| (id, [e, 50.0])).collect();
        f.report(t, &objects)
    }

    /// Restricted at t = 1000 through object 7.
    fn restricted() -> Geofence {
        let mut f = fence();
        assert_eq!(seen(&mut f, 1000, 2.0, &[(7, 2.5)]), []);
        let out = f.entering(1000, 7);
        assert_eq!(
            out,
            [Decision::Restrict {
                object: 7,
                distance_m: 0.5
            }]
        );
        f
    }

    fn lift(object: u64, why: Lift) -> Vec<Decision> {
        vec![Decision::Lift { object, why }]
    }

    #[test]
    fn the_drone_entering_restricts_and_its_leaving_lifts() {
        let mut f = restricted();
        assert_eq!(seen(&mut f, 2000, 10.0, &[(7, 10.0)]), []);
        assert_eq!(f.leaving(3000, 7), lift(7, Lift::Leaving));
        assert!(!f.is_restricted());
        assert_eq!(f.tick(60_000), [], "nothing is left to lift");
        assert_eq!((f.entering, f.rejected), (1, 0));
    }

    #[test]
    fn a_repeated_entering_decides_nothing_new() {
        let mut f = restricted();
        assert_eq!(f.entering(1500, 7), []);
        assert!(f.is_restricted());
    }

    #[test]
    fn another_objects_entering_is_rejected_and_its_leaving_lifts_nothing() {
        let mut f = fence();
        seen(&mut f, 1000, -50.0, &[(7, -50.0), (9, 20.0)]);
        assert_eq!(f.entering(1000, 9), [], "judged for a while first");
        let out = seen(&mut f, 1000 + JUDGE_MS, -40.0, &[(7, -40.0), (9, 20.0)]);
        assert_eq!(
            out,
            [Decision::Reject {
                object: 9,
                why: Reject::NotTheDrone { distance_m: 60.0 }
            }]
        );
        assert_eq!((f.entering, f.rejected), (1, 1));
        let mut f = restricted();
        assert_eq!(f.leaving(2000, 9), []);
        assert!(f.is_restricted());
    }

    #[test]
    fn the_nearest_object_is_the_drone_and_a_ghost_in_the_gate_is_not() {
        let mut f = fence();
        seen(&mut f, 1000, 2.0, &[(7, 2.5), (9, 8.0)]);
        assert_eq!(f.entering(1000, 9), []);
        assert!(!f.is_restricted());
        assert_eq!(f.entering(1100, 7).len(), 1);
        assert!(f.is_restricted());
    }

    #[test]
    fn an_entering_before_the_objects_first_report_waits_for_it() {
        let mut f = fence();
        assert_eq!(f.entering(1000, 7), []);
        assert!(matches!(
            seen(&mut f, 1800, 2.0, &[(7, 2.0)])[..],
            [Decision::Restrict { object: 7, .. }]
        ));
    }

    #[test]
    fn one_report_far_from_the_truth_does_not_lose_the_drone() {
        let mut f = fence();
        seen(&mut f, 1000, 2.0, &[(7, 20.0)]);
        assert_eq!(f.entering(1000, 7), []);
        assert!(matches!(
            seen(&mut f, 2000, 12.0, &[(7, 13.0)])[..],
            [Decision::Restrict { object: 7, .. }]
        ));
    }

    /// At 15 m/s, truth that is 2 s old is 30 m behind: far outside the gate.
    #[test]
    fn late_truth_is_extended_to_the_reports_time() {
        let mut f = fence();
        f.truth(1000, [-28.0, 50.0]);
        f.truth(2000, [-13.0, 50.0]);
        f.report(4000, &[(7, [17.5, 50.0])]);
        assert_eq!(
            f.entering(4000, 7),
            [Decision::Restrict {
                object: 7,
                distance_m: 0.5
            }]
        );
        f.truth(5000, [32.0, 50.0]);
        assert_eq!(f.truth_at(4000), Some([17.0, 50.0]), "between two points");
        assert_eq!(f.truth_at(8001), None, "too late to extend");
        f.truth(20_000, [90.0, 50.0]);
        assert_eq!(
            f.truth_at(21_000),
            Some([90.0, 50.0]),
            "no speed over a gap"
        );
        f.truth(20_010, [91.0, 50.0]);
        assert_eq!(f.truth_at(21_000), Some([91.0, 50.0]), "nor over 10 ms");
    }

    #[test]
    fn an_unlisted_object_and_a_missing_truth_are_named() {
        let mut f = fence();
        f.entering(1000, 7);
        assert_eq!(f.tick(1000 + JUDGE_MS - 1), []);
        assert_eq!(
            f.tick(1000 + JUDGE_MS),
            [Decision::Reject {
                object: 7,
                why: Reject::Unlisted
            }]
        );
        let mut f = fence();
        f.truth(1000, [2.0, 50.0]);
        // The truth stopped long before this report.
        f.report(9000, &[(7, [2.0, 50.0])]);
        f.entering(9000, 7);
        assert_eq!(
            f.tick(9000 + JUDGE_MS),
            [Decision::Reject {
                object: 7,
                why: Reject::NoTruth
            }]
        );
    }

    #[test]
    fn a_lost_track_holds_then_lifts_as_track_lost() {
        let mut f = restricted();
        for t in (2000..1000 + HOLD_MS).step_by(1000) {
            assert_eq!(seen(&mut f, t, 50.0, &[]), [], "held at {t}");
        }
        assert_eq!(f.tick(1000 + HOLD_MS - 1), []);
        assert_eq!(f.tick(1000 + HOLD_MS), lift(7, Lift::TrackLost));
        assert!(!f.is_restricted());
    }

    #[test]
    fn a_silent_senf_is_a_lost_track() {
        let mut f = restricted();
        assert_eq!(f.tick(1000 + HOLD_MS - 1), []);
        assert_eq!(f.tick(1000 + HOLD_MS), lift(7, Lift::TrackLost));
    }

    #[test]
    fn a_ghost_does_not_keep_the_restriction() {
        let mut f = restricted();
        let mut out = Vec::new();
        for t in (2000..=1000 + HOLD_MS).step_by(1000) {
            out = seen(&mut f, t, 50.0, &[(9, 90.0)]);
        }
        assert_eq!(out, lift(7, Lift::TrackLost));
    }

    #[test]
    fn a_new_track_inside_keeps_the_restriction_under_its_id() {
        let mut f = restricted();
        assert_eq!(seen(&mut f, 2000, 30.0, &[]), []);
        assert_eq!(
            seen(&mut f, 6000, 50.0, &[(8, 50.0)]),
            [Decision::Rebind { from: 7, to: 8 }]
        );
        assert_eq!(f.entering(6100, 8), [], "no second restriction");
        assert_eq!(f.tick(6000 + HOLD_MS - 1), [], "the hold starts again");
        assert_eq!(f.leaving(15_999, 8), lift(8, Lift::Leaving));
    }

    #[test]
    fn the_new_tracks_entering_may_come_before_its_report() {
        let mut f = restricted();
        assert_eq!(seen(&mut f, 2000, 30.0, &[]), []);
        assert_eq!(f.entering(5500, 8), []);
        assert_eq!(
            seen(&mut f, 6000, 50.0, &[(8, 50.0)]),
            [Decision::Rebind { from: 7, to: 8 }]
        );
        assert!(f.is_restricted());
    }

    #[test]
    fn a_new_track_outside_lifts_as_left_unseen() {
        let mut f = restricted();
        assert_eq!(seen(&mut f, 2000, 90.0, &[]), []);
        assert_eq!(
            seen(&mut f, 5000, 120.0, &[(8, 120.0)]),
            lift(8, Lift::LeftUnseen)
        );
    }

    #[test]
    fn a_new_track_in_the_hysteresis_band_is_not_outside() {
        let mut f = restricted();
        assert_eq!(
            seen(&mut f, 5000, 101.0, &[(8, 101.0)]),
            [Decision::Rebind { from: 7, to: 8 }]
        );
    }

    #[test]
    fn a_leaving_that_never_comes_lifts_as_left_unseen() {
        let mut f = restricted();
        assert_eq!(seen(&mut f, 20_000 - 11_000, 110.0, &[(7, 110.0)]), []);
        let late = 9000 + LEAVING_LATE_MS;
        assert_eq!(seen(&mut f, late - 1, 120.0, &[(7, 120.0)]), []);
        assert_eq!(
            seen(&mut f, late, 121.0, &[(7, 121.0)]),
            lift(7, Lift::LeftUnseen)
        );
    }

    #[test]
    fn without_truth_the_listed_object_keeps_the_restriction() {
        let mut f = restricted();
        for t in (2000..40_000).step_by(1000) {
            assert_eq!(f.report(t, &[(7, [50.0, 50.0])]), [], "at {t}");
        }
        assert!(f.is_restricted());
    }

    #[test]
    fn after_a_termination_only_a_new_entering_restricts() {
        let mut f = restricted();
        f.forget();
        assert_eq!(seen(&mut f, 2000, 20.0, &[(7, 20.0)]), []);
        assert!(!f.is_restricted());
        assert_eq!(f.leaving(3000, 7), []);
        seen(&mut f, 4000, 2.0, &[(7, 2.0)]);
        assert_eq!(f.entering(4000, 7).len(), 1);
    }

    #[test]
    fn the_plane_matches_known_distances() {
        let o = Origin::parse("37.5665, 126.978").expect("valid");
        // One arc-minute of latitude at 37.57 degrees is 1849.8 m, of longitude
        // 1472.3 m (WGS 84).
        let [e, n] = o.enu(37.5665 + 1.0 / 60.0, 126.978 + 1.0 / 60.0);
        assert!((n - 1849.8).abs() < 0.5, "{n}");
        assert!((e - 1472.3).abs() < 0.5, "{e}");
        for bad in ["", "37.5", "91,0", "0,181", "NaN,0", "a,b", "90,0"] {
            assert_eq!(Origin::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_signed_distance_is_positive_inside() {
        let a = &fence().area;
        assert_eq!(a.signed_distance([10.0, 50.0]), 10.0);
        assert_eq!(a.signed_distance([-3.0, 50.0]), -3.0);
        assert_eq!(a.signed_distance([103.0, 104.0]), -5.0);
    }
}
