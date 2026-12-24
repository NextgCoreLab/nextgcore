//! Tracker core tests (nextgsim#469 C4a1). The seeded replay harness and the
//! calibration are C4a2; these tests pin each mechanism on small, exact or
//! seeded scenes.

use super::ellipsoid::{scale95, Ellipsoid95, CHI2_3_95};
use super::reorder::{Push, ReorderBuffer, MAX_BUFFERED, REORDER_WINDOW_MS};
use super::*;

const T0: u64 = 1_797_595_200_000; // the sen2/v0 fixtures' clock

/// splitmix64 with Box-Muller: a self-contained seeded noise source for these
/// tests (C4a2's harness mirrors the gNB's own generator instead).
struct Rng(u64);
impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn uniform(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64 + 0.5) / (1u64 << 53) as f64
    }
    fn gauss(&mut self) -> f64 {
        let (u1, u2) = (self.uniform(), self.uniform());
        (-2.0 * u1.ln()).sqrt() * (std::f64::consts::TAU * u2).cos()
    }
}

const SIG: Sigma = Sigma {
    range_m: 0.5,
    az_deg: 0.3,
    el_deg: 0.3,
    doppler_mps: None,
};

fn sene(id: &str, p: V3, range: f64) -> SenE {
    SenE {
        id: id.into(),
        position_enu_m: p,
        sensing_range_m: range,
    }
}

/// The detection of `truth` from `s`, with Gaussian noise when `rng` is given.
fn det(s: &SenE, truth: V3, rng: Option<&mut Rng>) -> Detection {
    let z = ekf::polar_of(&truth, &s.position_enu_m);
    let (mut r, mut az, mut el) = (z[0], z[1].to_degrees(), z[2].to_degrees());
    if let Some(rng) = rng {
        r += SIG.range_m * rng.gauss();
        az += SIG.az_deg * rng.gauss();
        el += SIG.el_deg * rng.gauss();
    }
    Detection {
        range_m: r,
        az_deg: az,
        el_deg: el,
        doppler_mps: None,
        sigma: SIG,
    }
}

fn report(s: &SenE, seq: u64, t_ms: u64, detections: Vec<Detection>) -> Report {
    Report {
        sene: s.clone(),
        seq,
        t_ms,
        detections,
    }
}

fn west() -> SenE {
    sene("gnb-west", [0.0, 22.3, 10.0], 90.0)
}
fn east() -> SenE {
    sene("gnb-east", [120.0, -22.3, 10.0], 90.0)
}

fn close(a: f64, b: f64, tol: f64) -> bool {
    (a - b).abs() <= tol
}

// ---------------------------------------------------------------- geometry

/// The polar conversions are the sen2/v0 page's formulas (§2): azimuth is a
/// bearing from north towards east, elevation is above the e-n plane.
#[test]
fn polar_conversion_follows_the_sen2_v0_conventions() {
    let s = [10.0, 20.0, 5.0];
    for (p, az, el) in [
        ([10.0, 30.0, 5.0], 0.0, 0.0),    // due north
        ([20.0, 20.0, 5.0], 90.0, 0.0),   // due east
        ([10.0, 10.0, 5.0], -180.0, 0.0), // due south: [−180, 180)
        ([0.0, 20.0, 15.0], -90.0, 45.0), // west, 45° up
    ] {
        let z = ekf::polar_of(&p, &s);
        let az_got = ekf::wrap_pi(z[1]).to_degrees();
        assert!(close(az_got, az, 1e-9), "{p:?}: az {az_got} != {az}");
        assert!(close(z[2].to_degrees(), el, 1e-9), "{p:?}: el");
        let back = ekf::enu_of(&z, &s);
        for k in 0..3 {
            assert!(close(back[k], p[k], 1e-9), "{p:?}: round trip {back:?}");
        }
    }
}

/// The sen2/v0 conventions fixture (#2486): for each case the tracker's polar
/// model gives the expected measurement of the truth, the expected measurement
/// converts back to the truth, and the fixture's Doppler sign is dr/dt
/// (positive receding) of the truth velocity.
#[test]
fn the_polar_model_matches_the_sen2_v0_conventions_fixture() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/sen2-v0/conventions/polar-doppler.json"
    );
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let enu = |o: &serde_json::Value| -> V3 {
        [
            o["e"].as_f64().unwrap(),
            o["n"].as_f64().unwrap(),
            o["u"].as_f64().unwrap(),
        ]
    };
    let s = enu(&v["senePositionEnuM"]);
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 6, "{} cases", cases.len());
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let (p, vel, x) = (
            enu(&c["positionEnuM"]),
            enu(&c["velocityEnuMps"]),
            &c["expected"],
        );
        let want = [
            x["rangeM"].as_f64().unwrap(),
            x["azDeg"].as_f64().unwrap(),
            x["elDeg"].as_f64().unwrap(),
        ];
        let z = ekf::polar_of(&p, &s);
        let got = [z[0], z[1].to_degrees(), z[2].to_degrees()];
        for k in 0..3 {
            assert!(close(got[k], want[k], 1e-6), "{name}: {got:?} vs {want:?}");
        }
        let back = ekf::enu_of(&[want[0], want[1].to_radians(), want[2].to_radians()], &s);
        for k in 0..3 {
            assert!(close(back[k], p[k], 1e-6), "{name}: {back:?} vs {p:?}");
        }
        let state = [p[0], p[1], p[2], vel[0], vel[1], vel[2]];
        let (rdot, _) = ekf::range_rate(&state, &s).expect("not on the SenE");
        assert!(
            close(rdot, x["dopplerMps"].as_f64().unwrap(), 1e-6),
            "{name}: dr/dt {rdot}"
        );
    }
}

/// The analytic Jacobian matches finite differences of the polar model.
#[test]
fn the_measurement_jacobian_matches_finite_differences() {
    let s = [0.0, 22.3, 10.0];
    let est = Estimate {
        x: [40.0, -7.0, 31.0, 1.0, 0.0, 0.0],
        p: linalg::identity::<6>(),
    };
    // With P = I, S = H Hᵀ + R, so recover H from an innovation's inputs instead:
    // compare ν for z = h(x + δ) against H δ for a small δ.
    let r = [[1e-14, 0.0, 0.0], [0.0, 1e-14, 0.0], [0.0, 0.0, 1e-14]];
    for axis in 0..3 {
        let mut p2 = [est.x[0], est.x[1], est.x[2]];
        p2[axis] += 1e-4;
        let z = ekf::polar_of(&p2, &s);
        let inn = ekf::innovation(&est, &z, &r, &s).expect("not overhead");
        // The update with a tiny R and P = I moves x by ≈ Hᵀ(HHᵀ)⁻¹ ν = δ.
        let upd = ekf::update(&est, &inn, &z, &r, &s);
        for k in 0..3 {
            let want = est.x[k] + if k == axis { 1e-4 } else { 0.0 };
            assert!(
                close(upd.x[k], want, 1e-8),
                "axis {axis} k {k}: {} vs {want}",
                upd.x[k]
            );
        }
    }
}

/// The range rate's gradient matches finite differences, and its distance is
/// in standard deviations of the state's and the measurement's noise together.
#[test]
fn the_range_rate_gradient_matches_finite_differences_2488() {
    let s = [0.0, 22.3, 10.0];
    let x = [40.0, -7.0, 31.0, 1.5, -2.0, 0.5];
    let (rate, h) = ekf::range_rate(&x, &s).unwrap();
    for k in 0..6 {
        let (mut up, mut down) = (x, x);
        up[k] += 1e-5;
        down[k] -= 1e-5;
        let slope =
            (ekf::range_rate(&up, &s).unwrap().0 - ekf::range_rate(&down, &s).unwrap().0) / 2e-5;
        assert!(close(h[k], slope, 1e-8), "{k}: {} vs {slope}", h[k]);
    }
    // With P = 0.01 I the state adds 0.01 |h|² to the variance.
    let est = Estimate {
        x,
        p: linalg::identity::<6>().map(|row| row.map(|v| 0.01 * v)),
    };
    let var = 0.01 * h.iter().map(|v| v * v).sum::<f64>() + 0.04;
    let d2 = ekf::range_rate_d2(&est, rate + 0.6, 0.2, &s).unwrap();
    assert!(close(d2, 0.36 / var, 1e-12), "{d2}");
    assert!(ekf::range_rate(&[0.0, 22.3, 10.0, 1.0, 0.0, 0.0], &s).is_none());
}

/// Straight above a SenE the azimuth is undefined: no innovation, no update.
#[test]
fn an_object_straight_above_a_sene_is_not_updated() {
    let s = [0.0, 0.0, 10.0];
    let est = Estimate {
        x: [0.0, 0.0, 40.0, 0.0, 0.0, 0.0],
        p: linalg::identity::<6>(),
    };
    let r = [[0.25, 0.0, 0.0], [0.0, 1e-4, 0.0], [0.0, 0.0, 1e-4]];
    assert!(ekf::innovation(&est, &[30.0, 0.0, 1.5], &r, &s).is_none());
}

// ---------------------------------------------------------------- filter

/// Noiseless detections of a 1 m/s straight flight: the filter converges on
/// the truth, position and velocity.
#[test]
fn the_filter_converges_on_a_noiseless_straight_flight() {
    let w = west();
    let mut tr = Tracker::new(TrackerConfig::default());
    let truth = |k: u64| [15.0 + k as f64, 0.0, 30.0];
    for k in 0..40 {
        tr.process(&report(&w, k, T0 + 1000 * k, vec![det(&w, truth(k), None)]));
    }
    let objs = tr.objects(T0 + 39_000);
    assert_eq!(objs.len(), 1);
    let o = objs[0];
    let t = truth(39);
    for k in 0..3 {
        assert!(
            close(o.position_enu_m[k], t[k], 0.05),
            "pos {:?} vs {t:?}",
            o.position_enu_m
        );
    }
    assert!(
        close(o.velocity_enu_mps[0], 1.0, 0.05),
        "ve {:?}",
        o.velocity_enu_mps
    );
    assert!(close(o.velocity_enu_mps[1], 0.0, 0.05) && close(o.velocity_enu_mps[2], 0.0, 0.05));
    // The +5 s prediction is the straight line.
    let p5 = tr.object(o.object_id, T0 + 44_000).expect("confirmed");
    assert!(
        close(p5.position_enu_m[0], 15.0 + 44.0, 0.3),
        "+5 s {:?}",
        p5.position_enu_m
    );
    assert_eq!(p5.t_ms, T0 + 44_000);
    assert_eq!(p5.last_detection_ms, T0 + 39_000);
    // Prediction widens the ellipsoid.
    assert!(p5.ellipsoid.gad_axes().semi_major_m > o.ellipsoid.gad_axes().semi_major_m);
}

// ---------------------------------------------------------------- lifecycle

/// At one report a second, 3 hits in the first 4 opportunities confirm, and
/// two misses in a row delete a tentative track.
#[test]
fn confirmation_is_three_of_four_opportunities() {
    let w = west();
    let p = [30.0, 0.0, 30.0];
    // H M H H: confirmed on the fourth report.
    let mut tr = Tracker::new(TrackerConfig::default());
    let pattern = [true, false, true, true];
    for (k, &h) in pattern.iter().enumerate() {
        let dets = if h { vec![det(&w, p, None)] } else { vec![] };
        let out = tr.process(&report(&w, k as u64, T0 + 1000 * k as u64, dets));
        assert_eq!(
            out.confirmed,
            if k == 3 { vec![1] } else { vec![] },
            "report {k}"
        );
    }
    // H M M: deleted on the third report, before any confirmation.
    let mut tr = Tracker::new(TrackerConfig::default());
    for (k, h) in [true, false, false].into_iter().enumerate() {
        let dets = if h { vec![det(&w, p, None)] } else { vec![] };
        tr.process(&report(&w, k as u64, T0 + 1000 * k as u64, dets));
        assert_eq!(tr.track_count(), usize::from(k < 2), "report {k}");
    }
    assert_eq!(tr.stats().tracks_confirmed, 0);
}

/// The tracker decides alike at any report period (nextgcore#2504): a track is
/// confirmed at the first report that is 0.7 s after its first hit and at least
/// its third, and lost after 3 s of misses; a short run of hits confirms
/// nothing, and one with too many misses goes at 3 s.
#[test]
fn confirmation_and_deletion_take_the_same_time_at_any_period_2504() {
    let w = west();
    let p = [30.0, 0.0, 30.0];
    for period in [100u64, 200, 500, 1_000] {
        // The track's life when it is seen where `seen` says: the ages, in ms,
        // at which it was confirmed, lost and gone.
        let life = |seen: &dyn Fn(u64) -> bool| {
            let mut tr = Tracker::new(TrackerConfig::default());
            let (mut confirmed, mut lost, mut gone) = (None, None, None);
            for k in 0..=8_000 / period {
                let age = k * period;
                let dets = if seen(k) {
                    vec![det(&w, p, None)]
                } else {
                    vec![]
                };
                let out = tr.process(&report(&w, k, T0 + age, dets));
                confirmed = confirmed.or((!out.confirmed.is_empty()).then_some(age));
                lost = lost.or((!out.lost.is_empty()).then_some(age));
                gone = gone.or((tr.track_count() == 0).then_some(age));
            }
            (confirmed, lost, gone)
        };
        let until = |ms: u64| move |k: u64| k * period <= ms;
        // Seen for 4 s: the first miss is one period later.
        let confirmed = (700u64.div_ceil(period) * period).max(2 * period);
        let lost = 4_000 + period + 3_000;
        assert_eq!(
            life(&until(4_000)),
            (Some(confirmed), Some(lost), Some(lost)),
            "{period} ms"
        );
        // Seen for 0.4 s: never confirmed, gone 2 s after its last hit.
        assert_eq!(
            life(&until(400)),
            (None, None, Some(400 / period * period + 2_000)),
            "{period} ms"
        );
    }
    // Every other report hit is below 3 of 4: dropped at 3 s, unconfirmed.
    let mut tr = Tracker::new(TrackerConfig::default());
    for k in 0..=30u64 {
        let dets = if k % 2 == 0 && k < 30 {
            vec![det(&w, p, None)]
        } else {
            vec![]
        };
        tr.process(&report(&w, k, T0 + 100 * k, dets));
        assert_eq!(tr.track_count(), usize::from(k < 30), "{k}");
    }
    assert_eq!(tr.stats().tracks_confirmed, 0);
}

/// At one report a second a track is confirmed on 3 hits in its first 4
/// opportunities, as before nextgcore#2504: one miss among them does not drop
/// it. `confirm_after_ms` changes nothing at that period.
#[test]
fn three_hits_in_the_first_four_confirm_at_one_report_a_second_2504() {
    let w = west();
    let p = [30.0, 0.0, 30.0];
    for confirm_after_ms in [0, TrackerConfig::default().confirm_after_ms] {
        for later in 0u32..8 {
            let seen: Vec<bool> = (0..4)
                .map(|k| k == 0 || later >> (k - 1) & 1 == 1)
                .collect();
            let mut tr = Tracker::new(TrackerConfig {
                confirm_after_ms,
                ..TrackerConfig::default()
            });
            let mut confirmed = None;
            for (k, &hit) in seen.iter().enumerate() {
                let k = k as u64;
                let dets = if hit { vec![det(&w, p, None)] } else { vec![] };
                let out = tr.process(&report(&w, k, T0 + 1_000 * k, dets));
                confirmed = confirmed.or((!out.confirmed.is_empty()).then_some(k));
            }
            // The report of the third hit, if there is one.
            let third = (0..4u64).filter(|&k| seen[k as usize]).nth(2);
            assert_eq!(confirmed, third, "{seen:?}, {confirm_after_ms} ms");
        }
    }
}

/// Two SenEs that each report once a second, half a second apart, both seeing
/// the object: the third hit can come after 1 s, and 3 of 4 is taken over all
/// opportunities since the track's first detection. An object missed twice at
/// the start is below that for 3 s, so its track is dropped and the next one is
/// confirmed. (Before nextgcore#2504 the last four opportunities counted, and
/// it was confirmed at 2.5 s.)
#[test]
fn two_senes_half_a_second_apart_confirm_on_three_of_four_2504() {
    let senes = [west(), east()];
    let p = [60.0, 0.0, 30.0];
    for (missed, confirmed_ms) in [
        (&[][..], 1_000),
        (&[1], 1_500),
        (&[2], 1_500),
        (&[1, 2], 4_500),
    ] {
        let mut tr = Tracker::new(TrackerConfig::default());
        let first = (0..12u64).find(|&k| {
            let s = &senes[(k % 2) as usize];
            let dets = if missed.contains(&k) {
                vec![]
            } else {
                vec![det(s, p, None)]
            };
            let out = tr.process(&report(s, k, T0 + 500 * k, dets));
            !out.confirmed.is_empty()
        });
        assert_eq!(first.map(|k| 500 * k), Some(confirmed_ms), "{missed:?}");
    }
}

/// An object drifting slowly past due south of a SenE, where the bearing
/// wraps from −180° to 180°: with noise, the measured and the predicted
/// bearings fall on opposite sides of the wrap again and again, and the
/// azimuth innovation must wrap too, in the gate and in the update, for one
/// track to follow it.
#[test]
fn the_azimuth_innovation_wraps_due_south_of_a_sene() {
    let s = sene("s", [0.0, 0.0, 10.0], 90.0);
    for seed in 0..20 {
        let mut rng = Rng(300 + seed);
        let mut tr = Tracker::new(TrackerConfig::default());
        for k in 0..=40u64 {
            // 0.2 m/s across e = 0 at 40 m: σ_az of 0.3° is 0.2 m across.
            let truth = [-4.0 + 0.2 * k as f64, -40.0, 30.0];
            let out = tr.process(&report(
                &s,
                k,
                T0 + 1000 * k,
                vec![det(&s, truth, Some(&mut rng))],
            ));
            assert!(out.lost.is_empty(), "seed {seed} k {k}: lost");
        }
        assert_eq!(
            tr.stats().tracks_started,
            1,
            "seed {seed}: {:?}",
            tr.stats()
        );
        let o = tr.objects(T0 + 40_000);
        assert_eq!(o.len(), 1);
        assert!(
            close(o[0].position_enu_m[0], 4.0, 1.0),
            "seed {seed}: {:?}",
            o[0].position_enu_m
        );
    }
}

/// A new track's velocity is unknown (σ 5 m/s per axis), so an object at
/// 10 m/s is confirmed on its first three detections, one second apart.
#[test]
fn a_fast_object_is_confirmed_on_its_first_three_detections() {
    let w = west();
    let mut tr = Tracker::new(TrackerConfig::default());
    let mut confirmed = Vec::new();
    for k in 0..3u64 {
        let truth = [10.0 + 10.0 * k as f64, 0.0, 30.0];
        confirmed.extend(
            tr.process(&report(&w, k, T0 + 1000 * k, vec![det(&w, truth, None)]))
                .confirmed,
        );
    }
    assert_eq!(confirmed, vec![1], "{:?}", tr.stats());
    assert_eq!(tr.stats().tracks_started, 1);
}

/// A report from a SenE whose range does not cover the track is no
/// opportunity: it neither confirms nor deletes it.
#[test]
fn a_report_from_a_sene_that_cannot_see_the_track_is_no_opportunity() {
    let (w, far) = (west(), sene("far", [1000.0, 0.0, 10.0], 90.0));
    let p = [30.0, 0.0, 30.0];
    let mut tr = Tracker::new(TrackerConfig::default());
    tr.process(&report(&w, 0, T0, vec![det(&w, p, None)]));
    for k in 1..=3 {
        tr.process(&report(&far, k, T0 + 300 * k, vec![]));
    }
    assert_eq!(tr.track_count(), 1, "far reports are not misses");
    tr.process(&report(&w, 1, T0 + 1000, vec![det(&w, p, None)]));
    let out = tr.process(&report(&w, 2, T0 + 2000, vec![det(&w, p, None)]));
    assert_eq!(
        out.confirmed,
        vec![1],
        "H H H after three non-opportunities"
    );
}

/// `one-of-one` (C4b's mode): a single detection confirms.
/// A report from a SenE that has the track within `coverage_margin_m` of
/// its range is no opportunity: the SenE drops a detection whose noisy range
/// lands past its range, so a miss there says little (C4a2 calibration).
#[test]
fn a_report_from_a_sene_with_the_track_at_its_edge_is_no_opportunity() {
    let w = west();
    let p = [30.0, 0.0, 30.0];
    // 89 m from p: inside the 90 m range, but within the 2 m margin.
    let edge = sene("edge", [30.0, 89.0, 30.0], 90.0);
    // 87.9 m from p: inside the range by more than the margin.
    let inner = sene("inner", [30.0, -87.9, 30.0], 90.0);
    let mut tr = Tracker::new(TrackerConfig::default());
    for k in 0..3 {
        tr.process(&report(&w, k, T0 + 1000 * k, vec![det(&w, p, None)]));
    }
    assert_eq!(tr.objects(T0 + 2000).len(), 1);
    for k in 0..6 {
        let out = tr.process(&report(&edge, k, T0 + 2100 + 600 * k, vec![]));
        assert!(out.lost.is_empty(), "edge report {k}: no miss");
    }
    // Seen by the west SenE again, so the coast time does not end the track.
    tr.process(&report(&w, 3, T0 + 5150, vec![det(&w, p, None)]));
    for k in 0..=30 {
        let out = tr.process(&report(&inner, k, T0 + 5200 + 100 * k, vec![]));
        assert_eq!(
            out.lost,
            if k == 30 { vec![1] } else { vec![] },
            "inner miss {k}"
        );
    }
}

#[test]
fn one_of_one_confirms_on_the_first_detection() {
    let w = west();
    let cfg = TrackerConfig {
        confirm_hits: 1,
        confirm_after_ms: 0,
        ..TrackerConfig::default()
    };
    let mut tr = Tracker::new(cfg);
    let out = tr.process(&report(&w, 0, T0, vec![det(&w, [30.0, 0.0, 30.0], None)]));
    assert_eq!(out.confirmed, vec![1]);
}

/// A confirmed track goes once its misses in a row span `max_miss_ms`, the
/// fourth miss at one report a second, and the Object Id is reported lost and
/// never reused.
#[test]
fn a_confirmed_track_is_lost_after_max_miss_ms_and_its_id_is_not_reused() {
    let w = west();
    let p = [30.0, 0.0, 30.0];
    let mut tr = Tracker::new(TrackerConfig::default());
    let mut k = 0u64;
    let mut step = |tr: &mut Tracker, dets: Vec<Detection>| {
        let out = tr.process(&report(&w, k, T0 + 1000 * k, dets));
        k += 1;
        out
    };
    for _ in 0..3 {
        step(&mut tr, vec![det(&w, p, None)]);
    }
    assert_eq!(tr.objects(T0).len(), 1);
    for i in 0..4 {
        let out = step(&mut tr, vec![]);
        assert_eq!(out.lost, if i == 3 { vec![1] } else { vec![] }, "miss {i}");
    }
    for _ in 0..3 {
        step(&mut tr, vec![det(&w, p, None)]);
    }
    let ids: Vec<u64> = tr
        .objects(T0 + 20_000)
        .iter()
        .map(|o| o.object_id)
        .collect();
    assert_eq!(ids, vec![2]);
}

/// A track nobody reports on is deleted after `max_coast_ms` without a
/// detection, at the next report of any SenE.
#[test]
fn a_track_with_no_detection_for_max_coast_is_deleted() {
    let (w, far) = (west(), sene("far", [1000.0, 0.0, 10.0], 90.0));
    let p = [30.0, 0.0, 30.0];
    let mut tr = Tracker::new(TrackerConfig::default());
    for k in 0..3 {
        tr.process(&report(&w, k, T0 + 1000 * k, vec![det(&w, p, None)]));
    }
    let last = T0 + 2000;
    let out = tr.process(&report(&far, 0, last + 5_000, vec![]));
    assert!(out.lost.is_empty(), "exactly max_coast_ms is kept");
    let out = tr.process(&report(&far, 1, last + 5_001, vec![]));
    assert_eq!(out.lost, vec![1]);
    assert_eq!(tr.track_count(), 0);
}

/// [`Tracker::expire`] at any time between two reports changes when a coasted
/// track goes, and nothing else: the same Object Ids, estimates and counters after
/// every report, over gaps shorter and longer than `max_coast_ms`.
#[test]
fn expiring_between_reports_changes_no_track() {
    let w = west();
    let (a, b) = ([30.0, 0.0, 30.0], [60.0, 10.0, 25.0]);
    let (mut plain, mut expiring) = (
        Tracker::new(TrackerConfig::default()),
        Tracker::new(TrackerConfig::default()),
    );
    let (mut t, mut early, mut lost) = (T0, 0, (vec![], vec![]));
    let gaps = [
        1_000, 1_000, 1_000, 1_000, 4_999, 1_000, 5_000, 1_000, 5_001, 1_000, 1_000, 1_000, 300,
        300, 9_000, 1_000, 1_000, 1_000,
    ];
    for (k, gap) in gaps.into_iter().enumerate() {
        for horizon in (t..t + gap).step_by(100).chain([t + gap - 1]) {
            let gone = expiring.expire(horizon);
            early += gone.len();
            lost.1.extend(gone);
        }
        t += gap;
        let mut dets = vec![det(&w, a, None)];
        if k % 5 != 3 {
            dets.push(det(&w, b, None));
        }
        let r = report(&w, k as u64, t, dets);
        let (p, e) = (plain.process(&r), expiring.process(&r));
        assert_eq!(
            (&p.confirmed, &p.updated),
            (&e.confirmed, &e.updated),
            "{k}"
        );
        lost.0.extend(p.lost);
        lost.1.extend(e.lost);
        // Of two tracks that go in one gap, the one unseen for longer goes first.
        lost.0.sort_unstable();
        lost.1.sort_unstable();
        assert_eq!(lost.0, lost.1, "{k}");
        assert_eq!(plain.objects(t), expiring.objects(t), "{k}");
        assert_eq!(plain.stats(), expiring.stats(), "{k}");
    }
    assert!(early >= 2, "tracks went between reports: {early}");
}

/// Beyond `max_tracks`, a detection starts nothing and is counted.
#[test]
fn the_track_cap_refuses_and_counts() {
    let w = west();
    let cfg = TrackerConfig {
        max_tracks: 3,
        ..TrackerConfig::default()
    };
    let mut tr = Tracker::new(cfg);
    let dets = (0..5)
        .map(|i| det(&w, [20.0 + 10.0 * i as f64, 0.0, 30.0], None))
        .collect();
    tr.process(&report(&w, 0, T0, dets));
    assert_eq!(tr.track_count(), 3);
    assert_eq!(tr.stats().tracks_refused, 2);
}

/// A detection the tracker cannot use is counted and changes nothing.
#[test]
fn invalid_detections_are_counted_and_ignored() {
    let w = west();
    let mut tr = Tracker::new(TrackerConfig::default());
    let good = det(&w, [30.0, 0.0, 30.0], None);
    let mut nan = good;
    nan.az_deg = f64::NAN;
    let mut zero_sigma = good;
    zero_sigma.sigma.range_m = 0.0;
    let mut zero_range = good;
    zero_range.range_m = 0.0;
    tr.process(&report(&w, 0, T0, vec![nan, zero_sigma, zero_range]));
    assert_eq!(tr.stats().invalid_detections, 3);
    assert_eq!(tr.track_count(), 0);
}

/// A report whose SenE description is unusable is counted and ignored, and
/// does not move the tracker's clock.
#[test]
fn a_report_from_an_unusable_sene_is_ignored() {
    let mut tr = Tracker::new(TrackerConfig::default());
    let p = [30.0, 0.0, 30.0];
    for (k, s) in [
        sene("nan", [f64::NAN, 0.0, 10.0], 90.0),
        sene("zero", [0.0, 0.0, 10.0], 0.0),
        sene("inf", [0.0, 0.0, 10.0], f64::INFINITY),
    ]
    .iter()
    .enumerate()
    {
        let mut d = det(&west(), p, None);
        d.range_m = 30.0;
        tr.process(&report(s, k as u64, T0 + 5000, vec![d]));
    }
    assert_eq!(tr.stats().invalid_reports, 3);
    assert_eq!((tr.stats().reports, tr.track_count()), (0, 0));
    tr.process(&report(&west(), 0, T0, vec![det(&west(), p, None)]));
    assert_eq!(tr.stats().out_of_order, 0, "the clock did not move");
    assert_eq!(tr.track_count(), 1);
}

/// A report older than the last one processed is counted and ignored.
#[test]
fn an_out_of_order_report_is_ignored() {
    let w = west();
    let mut tr = Tracker::new(TrackerConfig::default());
    tr.process(&report(&w, 1, T0 + 1000, vec![]));
    tr.process(&report(&w, 0, T0, vec![det(&w, [30.0, 0.0, 30.0], None)]));
    assert_eq!(tr.stats().out_of_order, 1);
    assert_eq!(tr.track_count(), 0);
}

// ---------------------------------------------------------------- association

/// A detection outside the gate of the only track starts a second track; one
/// inside it updates the track.
#[test]
fn the_gate_decides_between_update_and_a_new_track() {
    let w = west();
    let mut tr = Tracker::new(TrackerConfig::default());
    for k in 0..5 {
        tr.process(&report(
            &w,
            k,
            T0 + 1000 * k,
            vec![det(&w, [30.0, 0.0, 30.0], None)],
        ));
    }
    let before = tr.stats().tracks_started;
    tr.process(&report(
        &w,
        5,
        T0 + 5000,
        vec![det(&w, [30.3, 0.0, 30.0], None)],
    ));
    assert_eq!(
        tr.stats().tracks_started,
        before,
        "30 cm off: inside the gate"
    );
    tr.process(&report(
        &w,
        6,
        T0 + 6000,
        vec![det(&w, [45.0, 0.0, 30.0], None)],
    ));
    assert_eq!(
        tr.stats().tracks_started,
        before + 1,
        "15 m off: outside the gate"
    );
}

/// The assignment is the minimum-cost one among the gated pairs, checked
/// against brute force on random small matrices.
#[test]
fn the_assignment_is_optimal_against_brute_force() {
    fn best(cost: &[Vec<Option<f64>>], cols: usize) -> (usize, f64) {
        // Maximise the number of gated pairs, then minimise their cost.
        fn go(
            i: usize,
            cost: &[Vec<Option<f64>>],
            used: &mut Vec<bool>,
            n: usize,
            c: f64,
            b: &mut (usize, f64),
        ) {
            if i == cost.len() {
                if n > b.0 || (n == b.0 && c < b.1 - 1e-12) {
                    *b = (n, c);
                }
                return;
            }
            go(i + 1, cost, used, n, c, b);
            for j in 0..used.len() {
                if let (false, Some(x)) = (used[j], cost[i][j]) {
                    used[j] = true;
                    go(i + 1, cost, used, n + 1, c + x, b);
                    used[j] = false;
                }
            }
        }
        let mut b = (0, f64::INFINITY);
        go(0, cost, &mut vec![false; cols], 0, 0.0, &mut b);
        if b.0 == 0 {
            b.1 = 0.0;
        }
        b
    }
    let mut rng = Rng(7);
    for case in 0..2000 {
        let rows = 1 + (rng.next_u64() % 5) as usize;
        let cols = 1 + (rng.next_u64() % 5) as usize;
        let cost: Vec<Vec<Option<f64>>> = (0..rows)
            .map(|_| {
                (0..cols)
                    .map(|_| {
                        (rng.uniform() < 0.6)
                            .then(|| (rng.uniform() * 25.0 * 1000.0).round() / 1000.0)
                    })
                    .collect()
            })
            .collect();
        let pairs = assign::assign(&cost, cols);
        let mut seen_c = vec![false; cols];
        let mut total = 0.0;
        for &(i, j) in &pairs {
            assert!(!seen_c[j], "case {case}: column used twice");
            seen_c[j] = true;
            total += cost[i][j].expect("only gated pairs");
        }
        let (n, c) = best(&cost, cols);
        assert_eq!(pairs.len(), n, "case {case}: {cost:?}");
        assert!(
            close(total, c, 1e-9),
            "case {case}: {total} vs {c}: {cost:?}"
        );
        assert_eq!(pairs, assign::assign(&cost, cols), "deterministic");
    }
}

/// One object flying out of the west SenE's coverage into the east one's,
/// seen by both in the overlap: one Object Id throughout, never lost.
#[test]
fn one_object_across_two_senes_keeps_one_object_id() {
    for seed in 0..20 {
        let (w, e) = (west(), east());
        let mut rng = Rng(seed);
        let mut tr = Tracker::new(TrackerConfig::default());
        for k in 0..=120u64 {
            let truth = [5.0 + k as f64, 0.0, 30.0];
            for (s, off, seq) in [(&w, 0u64, k), (&e, 400, k)] {
                let in_range = dist(&truth, &s.position_enu_m) <= s.sensing_range_m;
                let dets = if in_range {
                    vec![det(s, truth, Some(&mut rng))]
                } else {
                    vec![]
                };
                let out = tr.process(&report(s, seq, T0 + 1000 * k + off, dets));
                assert!(
                    out.lost.is_empty(),
                    "seed {seed} t {k}: lost {:?}",
                    out.lost
                );
            }
        }
        assert_eq!(
            tr.stats().tracks_confirmed,
            1,
            "seed {seed}: {:?}",
            tr.stats()
        );
        let o = tr.objects(T0 + 120_400);
        assert_eq!(o.len(), 1);
        assert!(
            close(o[0].position_enu_m[0], 125.0, 2.0),
            "seed {seed}: {:?}",
            o[0].position_enu_m
        );
    }
}

/// Two objects whose paths cross in an X at the same altitude, seen by both
/// SenEs, passing the crossing point 3 s apart (closest approach 2.1 m, about
/// 4σ of one detection): two Object Ids over 400 seeds, never merged, never
/// swapped. These detections carry no Doppler: position alone cannot promise
/// this when the two are at the same point at the same instant
/// ([`crossing_objects_with_doppler_do_not_swap_2488`] can).
#[test]
fn two_crossing_objects_neither_merge_nor_swap() {
    for seed in 0..400 {
        let (w, e) = (west(), east());
        let mut rng = Rng(1000 + seed);
        let mut tr = Tracker::new(TrackerConfig::default());
        // a flies east and passes (60, 0, 30) at k = 30; b flies north and
        // passes it at k = 33.
        let a = |k: u64| [30.0 + k as f64, 0.0, 30.0];
        let b = |k: u64| [60.0, -33.0 + k as f64, 30.0];
        let mut ids: Option<(u64, u64)> = None;
        for k in 0..=60u64 {
            for (s, off, seq) in [(&w, 0u64, k), (&e, 500, k)] {
                let mut dets = vec![det(s, a(k), Some(&mut rng)), det(s, b(k), Some(&mut rng))];
                if rng.uniform() < 0.5 {
                    dets.swap(0, 1); // the report's order says nothing
                }
                let out = tr.process(&report(s, seq, T0 + 1000 * k + off, dets));
                assert!(
                    out.lost.is_empty(),
                    "seed {seed} k {k}: lost {:?}",
                    out.lost
                );
            }
            let objs = tr.objects(T0 + 1000 * k + 500);
            if k >= 3 {
                assert_eq!(objs.len(), 2, "seed {seed} k {k}: {} objects", objs.len());
                let nearest = |p: V3| {
                    objs.iter()
                        .min_by(|x, y| {
                            dist(&x.position_enu_m, &p).total_cmp(&dist(&y.position_enu_m, &p))
                        })
                        .map(|o| o.object_id)
                        .unwrap()
                };
                let pair = (nearest(a(k)), nearest(b(k)));
                if (12..=27).contains(&k) || k >= 38 {
                    // away from the crossing the pairing must be the first one
                    let first = *ids.get_or_insert(pair);
                    assert_ne!(pair.0, pair.1, "seed {seed} k {k}: merged");
                    assert_eq!(pair, first, "seed {seed} k {k}: swapped");
                }
            }
        }
        assert_eq!(
            tr.stats().tracks_confirmed,
            2,
            "seed {seed}: {:?}",
            tr.stats()
        );
    }
}

/// [`det`] with noise, and the Doppler of an object moving at `v`, σ 0.2 m/s.
fn det_doppler(s: &SenE, truth: V3, v: V3, rng: &mut Rng) -> Detection {
    let mut d = det(s, truth, Some(rng));
    let x = [truth[0], truth[1], truth[2], v[0], v[1], v[2]];
    let (rate, _) = ekf::range_rate(&x, &s.position_enu_m).expect("not on the SenE");
    d.doppler_mps = Some(rate + 0.2 * rng.gauss());
    d.sigma.doppler_mps = Some(0.2);
    d
}

/// Two objects seen by both SenEs, each a function of time (s) giving its
/// position and the velocity its Doppler shows, with one report per SenE every
/// `period_ms` until `until_s`. Returns whether the objects held at the end
/// the Object Ids they held in the last second before `apart_s`.
fn keep_their_ids(
    seed: u64,
    period_ms: u64,
    (apart_s, until_s): (f64, f64),
    objects: [&dyn Fn(f64) -> (V3, V3); 2],
) -> bool {
    let (w, e) = (west(), east());
    let mut rng = Rng(seed);
    let mut tr = Tracker::new(TrackerConfig::default());
    let (mut before, mut after) = (None, None);
    for k in 0u64.. {
        for (s, off) in [(&w, 0), (&e, period_ms / 2)] {
            let ms = k * period_ms + off;
            let t = ms as f64 / 1000.0;
            if t > until_s {
                assert!(
                    before.is_some(),
                    "seed {seed}: two objects before {apart_s} s"
                );
                return before == after;
            }
            let mut dets: Vec<Detection> = objects
                .iter()
                .map(|o| det_doppler(s, o(t).0, o(t).1, &mut rng))
                .collect();
            if rng.uniform() < 0.5 {
                dets.swap(0, 1); // the report's order says nothing
            }
            tr.process(&report(s, k, T0 + ms, dets));
            let held = tr.objects(T0 + ms);
            let nearest = |p: V3| {
                held.iter()
                    .min_by(|x, y| {
                        dist(&x.position_enu_m, &p).total_cmp(&dist(&y.position_enu_m, &p))
                    })
                    .map(|o| o.object_id)
            };
            let ids = objects.map(|o| nearest(o(t).0));
            let ids = (held.len() == 2 && ids[0] != ids[1]).then_some(ids);
            if (apart_s - 1.0..apart_s).contains(&t) {
                before = ids;
            }
            after = ids;
        }
    }
    unreachable!()
}

/// nextgcore#2488: two objects at 1 m/s on paths at right angles, at the same
/// point at the same instant and 0.71 m apart at the closest. Their positions
/// cannot tell them apart there, their Dopplers can (they differ by about
/// 1.2 m/s, σ 0.2): no swap over 400 seeds. On position alone 24 and 10 swap.
#[test]
fn crossing_objects_with_doppler_do_not_swap_2488() {
    for behind_m in [0.0, 1.0] {
        let a = |t: f64| ([30.0 + t, 0.0, 30.0], [1.0, 0.0, 0.0]);
        let b = |t: f64| ([60.0, -30.0 - behind_m + t, 30.0], [0.0, 1.0, 0.0]);
        let swaps = (1000..1400)
            .filter(|&seed| !keep_their_ids(seed, 500, (20.0, 60.0), [&a, &b]))
            .count();
        assert_eq!(swaps, 0, "{behind_m} m behind");
    }
}

/// One object hovers; the other starts from a hover 3 m away at `speed` m/s and
/// passes it 1 m off. Its Doppler is `lag_s` old, so it can still show a hover
/// when they are closest. In how many of `seeds` they swap.
fn swaps_in_passing(speed: f64, lag_s: f64, seeds: std::ops::Range<u64>) -> usize {
    let hover = |_t: f64| ([60.0, 0.0, 30.0], [0.0; 3]);
    let mover = |t: f64| {
        let v = if t > 20.0 + lag_s { speed } else { 0.0 };
        let e = 57.0 + speed * (t - 20.0).max(0.0);
        ([e, -1.0, 30.0], [v, 0.0, 0.0])
    };
    seeds
        .filter(|&seed| !keep_their_ids(seed, 100, (20.0, 26.0), [&hover, &mover]))
        .count()
}

/// The rows of the two tests below: the speed (m/s), the Doppler's age (s) and
/// the swaps allowed in 100 passes.
const PASSING: [(f64, f64, f64); 4] = [
    (2.5, 2.0, 2.0),
    (5.0, 2.0, 2.0),
    (2.5, 0.0, 0.0),
    (5.0, 0.0, 0.0),
];

/// An old Doppler does not overrule the positions (nextgcore#2488), nor does
/// the manoeuvre step (nextgcore#2614) mix up a drone that passes another. With
/// a current Doppler none swap.
#[test]
fn a_passing_drone_keeps_its_object_id_2488_2614() {
    for (speed, lag_s, percent) in PASSING {
        let swaps = swaps_in_passing(speed, lag_s, 5_000..5_400);
        assert!(
            swaps as f64 <= 4.0 * percent,
            "{speed} m/s, Doppler {lag_s} s old: {swaps} of 400"
        );
    }
}

/// The evidence for [`PASSING`]'s limits. Chosen on seeds 1 000 000 and up,
/// checked here on others.
#[test]
#[ignore = "calibration: 80 000 passes; run with --release"]
fn calibration_passing() {
    for (speed, lag_s, percent) in PASSING {
        let swaps = swaps_in_passing(speed, lag_s, 2_000_000..2_020_000);
        eprintln!("{speed} m/s, Doppler {lag_s} s old: {swaps} of 20000 swap");
        assert!(swaps as f64 <= 200.0 * percent, "{speed} {lag_s}: {swaps}");
    }
}

/// nextgcore#2488: Doppler chooses between pairs and does nothing else. For a
/// lone object, any Doppler, right, absurd or unusable, gives bit-identical
/// tracks to none at all.
#[test]
fn doppler_neither_gates_nor_updates_a_track_2488() {
    let run = |doppler: Option<(f64, f64)>| {
        let w = west();
        let mut rng = Rng(3);
        let mut tr = Tracker::new(TrackerConfig::default());
        for k in 0..50u64 {
            let mut d = det(&w, [15.0 + 0.1 * k as f64, 0.0, 30.0], Some(&mut rng));
            d.doppler_mps = doppler.map(|(rate, _)| rate);
            d.sigma.doppler_mps = doppler.map(|(_, sigma)| sigma);
            tr.process(&report(&w, k, T0 + 100 * k, vec![d]));
        }
        assert_eq!(tr.stats().tracks_started, 1, "{doppler:?}");
        tr.objects(T0 + 5_000)
    };
    let none = run(None);
    assert_eq!(none.len(), 1);
    for doppler in [(0.6, 0.2), (300.0, 0.01), (f64::NAN, 0.2), (0.6, 0.0)] {
        assert_eq!(run(Some(doppler)), none, "{doppler:?}");
    }
}

// ---------------------------------------------------------------- reorder buffer

fn flight_reports(seed: u64) -> Vec<Report> {
    let (w, e) = (west(), east());
    let mut rng = Rng(seed);
    let mut out = Vec::new();
    for k in 0..60u64 {
        let truth = [15.0 + 1.5 * k as f64, 0.0, 30.0];
        for (s, off) in [(&w, 0u64), (&e, 0u64), (&w, 500), (&e, 500)] {
            let seq = 2 * k + off / 500;
            let mut dets = vec![];
            if dist(&truth, &s.position_enu_m) <= s.sensing_range_m && rng.uniform() < 0.95 {
                dets.push(det(s, truth, Some(&mut rng)));
            }
            if rng.uniform() < 0.05 {
                let fa = [
                    rng.uniform() * 100.0,
                    rng.uniform() * 60.0 - 30.0,
                    rng.uniform() * 40.0,
                ];
                dets.push(det(s, fa, Some(&mut rng)));
            }
            out.push(report(s, seq, T0 + 1000 * k + off, dets));
        }
    }
    out
}

/// Runs reports through the buffer and the tracker. Each report arrives at
/// `t_ms + delay` (delay < 200 ms); arrivals are applied in arrival order, the
/// clock released every 50 ms. Returns the bits of every object estimate.
fn run_with_delays(reports: &[Report], delays: &[u64]) -> (Vec<Vec<u64>>, reorder::ReorderStats) {
    let mut arrivals: Vec<(u64, usize)> = reports
        .iter()
        .zip(delays)
        .enumerate()
        .map(|(i, (r, d))| (r.t_ms + d, i))
        .collect();
    arrivals.sort();
    let mut buf = ReorderBuffer::new();
    let mut tr = Tracker::new(TrackerConfig::default());
    let mut snapshots = Vec::new();
    let mut ai = 0;
    let end = reports.iter().map(|r| r.t_ms).max().unwrap() + 1000;
    let mut now = reports[0].t_ms;
    while now <= end {
        while ai < arrivals.len() && arrivals[ai].0 <= now {
            let r = reports[arrivals[ai].1].clone();
            assert_eq!(buf.push(r, arrivals[ai].0), Push::Buffered);
            ai += 1;
        }
        for r in buf.release(now) {
            tr.process(&r);
            let bits: Vec<u64> = tr
                .objects(r.t_ms)
                .iter()
                .flat_map(|o| {
                    let mut v = vec![o.object_id];
                    v.extend(
                        o.position_enu_m
                            .iter()
                            .chain(&o.velocity_enu_mps)
                            .map(|x| x.to_bits()),
                    );
                    v.extend(o.cov.iter().flatten().map(|x| x.to_bits()));
                    v
                })
                .collect();
            snapshots.push(bits);
        }
        now += 50;
    }
    (snapshots, buf.stats())
}

/// Permuted arrival within the 200 ms window gives bit-identical tracks.
#[test]
fn permuted_arrival_gives_bit_identical_tracks() {
    for seed in 0..10 {
        let reports = flight_reports(seed);
        let in_order = vec![0u64; reports.len()];
        let (base, st) = run_with_delays(&reports, &in_order);
        assert_eq!(st.released as usize, reports.len());
        assert!(
            base.iter().any(|s| !s.is_empty()),
            "seed {seed}: something was tracked"
        );
        let mut rng = Rng(99 + seed);
        for _ in 0..5 {
            let delays: Vec<u64> = (0..reports.len())
                .map(|_| rng.next_u64() % REORDER_WINDOW_MS)
                .collect();
            let (got, st) = run_with_delays(&reports, &delays);
            assert_eq!(st.late_dropped, 0);
            assert_eq!(got, base, "seed {seed}: arrival order changed the tracks");
        }
    }
}

/// The lateness edge: a report exactly 200 ms old on arrival is late; 199 ms
/// old is held. A report at or before the release horizon is late.
#[test]
fn late_reports_are_dropped_at_the_200_ms_edge_and_counted() {
    let w = west();
    let mut buf = ReorderBuffer::new();
    assert_eq!(
        buf.push(report(&w, 0, T0, vec![]), T0 + 199),
        Push::Buffered
    );
    assert_eq!(buf.push(report(&w, 1, T0, vec![]), T0 + 200), Push::Late);
    assert_eq!(buf.release(T0 + 199).len(), 0, "not yet 200 ms old");
    assert_eq!(buf.release(T0 + 200).len(), 1);
    // The horizon is now T0: a fresh-looking report for T0 is late, T0 + 1 is not.
    assert_eq!(buf.push(report(&w, 2, T0, vec![]), T0 + 10), Push::Late);
    assert_eq!(
        buf.push(report(&w, 3, T0 + 1, vec![]), T0 + 10),
        Push::Buffered
    );
    // The clock stepping back neither releases nor moves the horizon back.
    assert!(buf.release(T0).is_empty());
    assert_eq!(buf.push(report(&w, 4, T0, vec![]), T0), Push::Late);
    assert_eq!(buf.stats().late_dropped, 3);
    assert_eq!(buf.len(), 1);
}

/// Release order is (tMs, seneId, seq), whatever the push order.
#[test]
fn release_order_is_time_then_sene_then_seq() {
    let (w, e) = (west(), east());
    let mut buf = ReorderBuffer::new();
    for (s, seq, t) in [
        (&w, 5, T0 + 10),
        (&e, 3, T0),
        (&w, 2, T0),
        (&w, 1, T0),
        (&e, 9, T0 + 10),
    ] {
        buf.push(report(s, seq, t, vec![]), T0);
    }
    let order: Vec<(u64, String, u64)> = buf
        .release(T0 + 1000)
        .into_iter()
        .map(|r| (r.t_ms - T0, r.sene.id, r.seq))
        .collect();
    let want = [
        (0, "gnb-east", 3),
        (0, "gnb-west", 1),
        (0, "gnb-west", 2),
        (10, "gnb-east", 9),
        (10, "gnb-west", 5),
    ];
    let want: Vec<(u64, String, u64)> = want
        .iter()
        .map(|(t, s, q)| (*t, s.to_string(), *q))
        .collect();
    assert_eq!(order, want);
}

/// A full buffer drops and counts.
#[test]
fn a_full_buffer_drops_and_counts() {
    let w = west();
    let mut buf = ReorderBuffer::new();
    for i in 0..MAX_BUFFERED as u64 {
        assert_eq!(
            buf.push(report(&w, i, T0 + 100, vec![]), T0),
            Push::Buffered
        );
    }
    assert_eq!(
        buf.push(report(&w, 0, T0 + 100, vec![]), T0),
        Push::Overflow
    );
    assert_eq!(buf.stats().overflow_dropped, 1);
}

// ---------------------------------------------------------------- ellipsoid

/// The GAD axes of known covariances: 2.7955σ on each, the major axis's
/// bearing clockwise from north.
#[test]
fn the_gad_axes_are_the_joint_95_ellipsoid_of_the_covariance() {
    let k = scale95();
    assert!(close(k, 2.795_483_482_915_108, 1e-12), "√χ²₃(0.95)");
    let e = |cov: M3| {
        Ellipsoid95 {
            center: [0.0; 3],
            cov,
        }
        .gad_axes()
    };
    // σe = 2, σn = 1, σu = 3: major along east, bearing 90°.
    let a = e([[4.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 9.0]]);
    assert!(close(a.semi_major_m, 2.0 * k, 1e-12) && close(a.semi_minor_m, k, 1e-12));
    assert!(close(a.orientation_major_deg, 90.0, 1e-9), "{a:?}");
    assert!(close(a.uncertainty_altitude_m, 3.0 * k, 1e-12));
    // Major along north: 0°.
    let a = e([[1.0, 0.0, 0.0], [0.0, 4.0, 0.0], [0.0, 0.0, 1.0]]);
    assert!(close(a.orientation_major_deg, 0.0, 1e-9), "{a:?}");
    // Major along north-east (variance 5 along it, 1 across): 45°.
    let a = e([[3.0, 2.0, 0.0], [2.0, 3.0, 0.0], [0.0, 0.0, 1.0]]);
    assert!(close(a.orientation_major_deg, 45.0, 1e-9), "{a:?}");
    assert!(close(a.semi_major_m, 5f64.sqrt() * k, 1e-12) && close(a.semi_minor_m, k, 1e-12));
    // Major along north-west: 135°.
    let a = e([[3.0, -2.0, 0.0], [-2.0, 3.0, 0.0], [0.0, 0.0, 1.0]]);
    assert!(close(a.orientation_major_deg, 135.0, 1e-9), "{a:?}");
}

/// `contains` is the exact χ²₃(0.95) test, boundary included; a singular
/// covariance contains nothing.
#[test]
fn contains_is_the_exact_ellipsoid_test() {
    let el = Ellipsoid95 {
        center: [1.0, 2.0, 3.0],
        cov: [[4.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 9.0]],
    };
    let r = CHI2_3_95.sqrt();
    assert!(el.contains(&[1.0 + 2.0 * r * (1.0 - 1e-12), 2.0, 3.0]));
    assert!(!el.contains(&[1.0 + 2.0 * r * (1.0 + 1e-9), 2.0, 3.0]));
    assert!(el.contains(&[1.0, 2.0, 3.0 - 3.0 * r * (1.0 - 1e-12)]));
    let flat = Ellipsoid95 {
        center: [0.0; 3],
        cov: [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 0.0]],
    };
    assert!(!flat.contains(&[0.0; 3]));
}

/// nextgsim#451's seam (C4b3): `updated` names the detection each confirmed
/// track took, by its index in the report as sent (an invalid detection
/// before it still counts), including the report that confirms the track;
/// tentative tracks are not listed.
#[test]
fn updated_names_the_raw_detection_index_of_confirmed_tracks() {
    let s = west();
    let mut t = Tracker::new(TrackerConfig::default());
    let truth = [40.0, 30.0, 30.0];
    let mut bad = det(&s, truth, None);
    bad.range_m = f64::NAN;
    let mut got = Vec::new();
    for seq in 0..4u64 {
        let out = t.process(&report(
            &s,
            seq,
            T0 + 1_000 * seq,
            vec![bad, det(&s, truth, None)],
        ));
        got.push((out.confirmed, out.updated));
    }
    assert_eq!(
        got,
        [
            (vec![], vec![]),
            (vec![], vec![]),
            (vec![1], vec![(1, 1)]),
            (vec![], vec![(1, 1)]),
        ]
    );
    // A miss updates nothing.
    let out = t.process(&report(&s, 4, T0 + 4_000, vec![]));
    assert!(out.updated.is_empty());
}

/// On one detection (`one-of-one`) the track that starts is confirmed at
/// once, and its first detection is its update.
#[test]
fn a_track_confirmed_on_its_first_detection_lists_that_detection() {
    let s = west();
    let cfg = TrackerConfig {
        confirm_hits: 1,
        confirm_after_ms: 0,
        ..TrackerConfig::default()
    };
    let mut t = Tracker::new(cfg);
    let out = t.process(&report(&s, 0, T0, vec![det(&s, [40.0, 30.0, 30.0], None)]));
    assert_eq!(out.confirmed, [1]);
    assert_eq!(out.updated, [(0, 1)]);
}

/// Trackers sharing an Object Id source never reuse an Id, across them or
/// within one.
#[test]
fn trackers_sharing_object_ids_never_give_the_same_id() {
    let ids = object_ids_from(0);
    let cfg = TrackerConfig {
        confirm_hits: 1,
        confirm_after_ms: 0,
        ..TrackerConfig::default()
    };
    let (w, e) = (west(), east());
    let mut a = Tracker::with_ids(cfg, ids.clone());
    let mut b = Tracker::with_ids(cfg, ids.clone());
    let p = [60.0, 0.0, 30.0];
    let one = a
        .process(&report(&w, 0, T0, vec![det(&w, p, None)]))
        .confirmed;
    let two = b
        .process(&report(&e, 0, T0, vec![det(&e, p, None)]))
        .confirmed;
    let three = a
        .process(&report(
            &w,
            1,
            T0 + 1_000,
            vec![det(&w, [-60.0, 50.0, 30.0], None)],
        ))
        .confirmed;
    assert_eq!((one, two, three), (vec![1], vec![2], vec![3]));
    assert_eq!(
        Tracker::new(cfg)
            .process(&report(&w, 0, T0, vec![det(&w, p, None)]))
            .confirmed,
        [1]
    );
}

#[test]
fn stats_add_field_by_field() {
    let a = TrackerStats {
        reports: 1,
        out_of_order: 2,
        invalid_reports: 3,
        detections: 4,
        invalid_detections: 5,
        tracks_refused: 6,
        tracks_started: 7,
        tracks_confirmed: 8,
        tracks_deleted: 9,
        manoeuvres: 10,
    };
    let mut sum = a;
    sum += a;
    assert_eq!(
        sum,
        TrackerStats {
            reports: 2,
            out_of_order: 4,
            invalid_reports: 6,
            detections: 8,
            invalid_detections: 10,
            tracks_refused: 12,
            tracks_started: 14,
            tracks_confirmed: 16,
            tracks_deleted: 18,
            manoeuvres: 20,
        }
    );
}

/// The bits of every object's state and covariance at `t_ms`.
fn object_bits(tr: &Tracker, t_ms: u64) -> Vec<u64> {
    tr.objects(t_ms)
        .iter()
        .flat_map(|o| {
            let state = o.position_enu_m.into_iter().chain(o.velocity_enu_mps);
            std::iter::once(o.object_id).chain(
                state
                    .chain(o.cov.into_iter().flatten())
                    .map(f64::to_bits)
                    .collect::<Vec<_>>(),
            )
        })
        .collect()
}

/// A track is the same to the bit with and without the manoeuvre step until the
/// step is first taken (nextgcore#2614): never on a steady flight, and only
/// after it has sped up on one that does.
#[test]
fn a_track_that_does_not_manoeuvre_is_bit_identical_2614() {
    let (w, e) = (west(), east());
    for accelerates in [false, true] {
        let mut on = Tracker::new(TrackerConfig::default());
        let mut off = Tracker::new(TrackerConfig {
            manoeuvre_d2: f64::INFINITY,
            ..Default::default()
        });
        let mut rng = Rng(2614);
        let mut stepped_at = None;
        for k in 0..300u64 {
            let t_ms = T0 + k * 100;
            let t = k as f64 / 10.0;
            let fast = if accelerates {
                2.0 * (t - 20.0).max(0.0).powi(2)
            } else {
                0.0
            };
            let truth = [30.0 + t + fast.min(40.0), 5.0, 30.0];
            let s = if k % 2 == 0 { &w } else { &e };
            let r = report(s, k, t_ms, vec![det(s, truth, Some(&mut rng))]);
            on.process(&r);
            off.process(&r);
            if on.stats().manoeuvres == 0 {
                assert_eq!(object_bits(&on, t_ms), object_bits(&off, t_ms), "{t} s");
            } else if stepped_at.is_none() {
                stepped_at = Some(t);
            }
        }
        assert!(!on.objects(T0 + 29_900).is_empty());
        assert_eq!(off.stats().manoeuvres, 0);
        match stepped_at {
            Some(t) => assert!(accelerates && (20.0..22.0).contains(&t), "{t} s"),
            None => assert!(!accelerates, "no step"),
        }
    }
}

/// A bird that crosses a hovering drone, through it or up to 4 m beside it,
/// does not take its Object Id (nextgcore#2614: the step widens the drone's
/// velocity only if the drone's own detections move).
#[test]
fn a_crossing_bird_does_not_take_the_drones_object_id_2614() {
    let (w, e) = (west(), east());
    let drone = [60.0, 0.0, 30.0];
    let mut swapped = 0;
    for speed in [3.0, 8.0, 15.0] {
        for beside in [0.0, 1.0, 2.0, 4.0] {
            for seed in 0..40 {
                let mut rng = Rng(9_000 + seed);
                let mut tr = Tracker::new(TrackerConfig::default());
                let mut ids = [None; 2];
                let mut birds = 0;
                for k in 0..700u64 {
                    let s = if k % 2 == 0 { &w } else { &e };
                    let t = k as f64 / 20.0;
                    let bird = [60.0 + beside, (t - 20.0) * speed, 30.0];
                    let mut dets = vec![det(s, drone, Some(&mut rng))];
                    if bird[1].abs() < 40.0 {
                        dets.push(det(s, bird, Some(&mut rng)));
                    }
                    if rng.uniform() < 0.5 {
                        dets.reverse();
                    }
                    tr.process(&report(s, k, T0 + k * 50, dets));
                    let objects = tr.objects(T0 + k * 50);
                    birds = birds.max(objects.len());
                    let nearest = objects.iter().min_by(|a, b| {
                        dist(&a.position_enu_m, &drone).total_cmp(&dist(&b.position_enu_m, &drone))
                    });
                    ids[usize::from(t >= 5.0)] = nearest.map(|o| o.object_id);
                }
                assert_eq!(birds, 2, "the bird was not tracked");
                assert!(ids[0].is_some());
                swapped += u32::from(ids[0] != ids[1]);
            }
        }
    }
    // 2 of 4 800 with the step off and on, both with the slowest bird flying
    // through the drone.
    assert!(swapped <= 1, "{swapped} of 480");
}
