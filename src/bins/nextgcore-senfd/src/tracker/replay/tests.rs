use super::scene::{sim_coord, EchoSource, SOURCE_TIMEOUT_MS};
use super::stage::{encode, EngineDetection, Kind, Mode, Model, ScenePoint, Stage};
use super::*;
use crate::tracker::ekf::{enu_of, measurement};
use crate::tracker::truth::{truth_association, TruthAssociation, TRUTH_ASSOCIATION_M};

const C: f64 = 299_792_458.0;

fn golden_line(scenario: &str, call: usize, d: &EngineDetection) -> String {
    let kind = match d.kind {
        Kind::Target => "T",
        Kind::FalseAlarm => "F",
        Kind::Ghost => "G",
    };
    let dop = d
        .doppler_hz
        .map_or("-".to_string(), |f| format!("{:016x}", f.to_bits()));
    format!(
        "{scenario} {call} {kind} {:016x} {:016x} {:016x} {dop}",
        d.range_m.to_bits(),
        d.az_deg.to_bits(),
        d.el_deg.to_bits()
    )
}

fn dump(
    out: &mut Vec<String>,
    name: &str,
    stage: &mut Stage,
    calls: usize,
    sensor: V3,
    scene: impl Fn(usize) -> Vec<ScenePoint>,
) {
    for k in 0..calls {
        for d in stage.detect(sensor, &scene(k)) {
            out.push(golden_line(name, k, &d));
        }
    }
}

/// The mirror draws exactly what the gNB's stage draws: the fixture is the
/// stage's own output for three scenarios that reach every branch (misses,
/// false alarms, ghosts, range drops, a point at the sensor, a point out of
/// range, and the cut at 64). Each detection's scenario, call and kind must
/// match exactly, in order, and each value to 1e-9 relative. The values are
/// bit for bit on the platform that wrote the fixture (macOS arm64), but
/// `ln`, `cos`, `atan2`, `asin` and `cbrt` are not correctly rounded, so
/// another libm (glibc in CI) can differ in the last bit.
#[test]
fn stage_matches_the_gnb_stage() {
    let mut got = Vec::new();
    let mut a = Stage::new(Model::d442a(90.0), 0x5eed, 0x10);
    dump(&mut got, "A", &mut a, 40, [0.0, 22.0, 10.0], |k| {
        vec![ScenePoint {
            position: [15.0 + 0.5 * k as f64, 0.0, 30.0],
            velocity: (k > 0).then_some([0.5, 0.0, 0.0]),
        }]
    });
    let mb = Model {
        pd: 0.7,
        fa_rate: 3.0,
        ghost_rate: 0.5,
        ..Model::d442a(90.0)
    };
    let mut b = Stage::new(mb, 7, 0x20);
    dump(&mut got, "B", &mut b, 25, [120.0, -22.0, 10.0], |k| {
        vec![
            ScenePoint {
                position: [105.0, 0.0, 30.0],
                velocity: Some([-1.0, 0.0, 0.0]),
            },
            ScenePoint {
                position: [36.0, 0.0, 30.0 + 0.1 * k as f64],
                velocity: None,
            },
            ScenePoint {
                position: [120.0, -22.0, 10.0],
                velocity: None,
            },
            ScenePoint {
                position: [0.0, 0.0, 30.0],
                velocity: None,
            },
        ]
    });
    let mc = Model {
        fa_rate: 64.0,
        ..Model::d442a(50.0)
    };
    let mut c = Stage::new(mc, 99, 0);
    dump(&mut got, "C", &mut c, 3, [0.0, 0.0, 0.0], |_| {
        vec![ScenePoint {
            position: [10.0, 10.0, 10.0],
            velocity: Some([1.0, 2.0, 3.0]),
        }]
    });

    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/s2-stage/golden.txt"
    );
    let want: Vec<String> = std::fs::read_to_string(path)
        .expect("the S2 stage fixture")
        .lines()
        .filter(|l| !l.starts_with('#'))
        .map(str::to_owned)
        .collect();
    assert_eq!(want.len(), 360, "the fixture's detection count");
    assert_eq!(got.len(), want.len());
    let value = |hex: &str| f64::from_bits(u64::from_str_radix(hex, 16).expect("hex bits"));
    for (i, (g, w)) in got.iter().zip(&want).enumerate() {
        let (gf, wf): (Vec<&str>, Vec<&str>) = (g.split(' ').collect(), w.split(' ').collect());
        assert_eq!(gf.len(), 7, "detection {i}: {g}");
        assert_eq!(gf[..3], wf[..3], "detection {i}: {g} vs {w}");
        for k in 3..7 {
            if gf[k] == "-" || wf[k] == "-" {
                assert_eq!(gf[k], wf[k], "detection {i} field {k}: {g} vs {w}");
                continue;
            }
            let (a, b) = (value(gf[k]), value(wf[k]));
            assert!(
                (a - b).abs() <= 1e-9 * b.abs().max(1.0),
                "detection {i} field {k}: {a} vs {b} ({g} vs {w})"
            );
        }
    }
}

/// The encoder's conventions: engine azimuth from east counter-clockwise
/// becomes a bearing from north clockwise, and approaching Doppler in Hz
/// becomes a negative range rate.
#[test]
fn encode_converts_to_sen2_conventions() {
    let det = |az_deg: f64, doppler_hz: Option<f64>| EngineDetection {
        range_m: 50.0,
        az_deg,
        el_deg: 10.0,
        doppler_hz,
        sigma_range_m: 0.5,
        sigma_az_deg: 0.3,
        sigma_el_deg: 0.3,
        sigma_doppler_hz: doppler_hz.map(|_| 4.0),
        kind: Kind::Target,
    };
    let f = 3.5e9;
    for (engine, bearing) in [
        (0.0, 90.0),
        (90.0, 0.0),
        (180.0, -90.0),
        (-180.0, -90.0),
        (-90.0, -180.0),
        (45.0, 45.0),
        (135.0, -45.0),
    ] {
        let e = encode(&det(engine, None), f, 90.0, Mode::Honest).unwrap();
        assert!(
            (e.az_deg - bearing).abs() < 1e-12,
            "{engine} -> {}",
            e.az_deg
        );
        assert!(e.doppler_mps.is_none() && e.sigma.doppler_mps.is_none());
    }
    // Approaching at 1 m/s: f_d = +2 f_c / c; SEN2 has −1 m/s.
    let e = encode(&det(0.0, Some(2.0 * f / C)), f, 90.0, Mode::Honest).unwrap();
    assert!((e.doppler_mps.unwrap() + 1.0).abs() < 1e-12);
    let s = e.sigma.doppler_mps.unwrap();
    assert!((s - 4.0 * C / (2.0 * f)).abs() < 1e-12);

    let b = encode(&det(0.0, None), f, 90.0, Mode::Biased).unwrap();
    assert_eq!(b.range_m, 52.0);
    assert_eq!(b.sigma.range_m, 0.5);
    assert!(encode(&det(0.0, None), f, 51.9, Mode::Biased).is_none());
    assert!(encode(&det(0.0, None), f, 52.0, Mode::Biased).is_some());
    let o = encode(&det(0.0, Some(0.0)), f, 90.0, Mode::Overconfident).unwrap();
    assert_eq!(o.range_m, 50.0);
    assert_eq!(
        (o.sigma.range_m, o.sigma.az_deg, o.sigma.el_deg),
        (0.25, 0.15, 0.15)
    );
    assert!((o.sigma.doppler_mps.unwrap() - 2.0 * C / (2.0 * f)).abs() < 1e-12);
}

/// Stage, encoder and tracker agree on the frame: a noise-free detection,
/// encoded, is placed by the tracker's measurement model back on the point.
#[test]
fn a_noise_free_detection_lands_on_the_point() {
    let model = Model {
        sigma_range_m: 0.0,
        sigma_az_deg: 0.0,
        sigma_el_deg: 0.0,
        sigma_doppler_hz: 0.0,
        pd: 1.0,
        fa_rate: 0.0,
        ghost_rate: 0.0,
        ..Model::d442a(90.0)
    };
    for (s, sensor) in story_senes().iter().map(|s| (s, s.sene.position_enu_m)) {
        let mut stage = Stage::new(model, 1, s.nci);
        for p in [
            // Each in range of both SenEs; one at the SenEs' altitude.
            [60.0, 0.0, 30.0],
            [60.0, 40.0, 5.0],
            [60.0, -40.0, 30.0],
            [40.0, 10.0, 10.0],
        ] {
            let scene = [ScenePoint {
                position: p,
                velocity: None,
            }];
            let dets = stage.detect(sensor, &scene);
            assert_eq!(dets.len(), 1, "{} {p:?}", s.sene.id);
            let d = encode(&dets[0], model.carrier_hz, 90.0, Mode::Honest).unwrap();
            let (z, _) = measurement(&d);
            let q = enu_of(&z, &sensor);
            for k in 0..3 {
                assert!((q[k] - p[k]).abs() < 1e-9, "{} {p:?} -> {q:?}", s.sene.id);
            }
        }
    }
}

#[test]
fn sim_coord_keeps_each_axis_to_the_millimetre() {
    assert_eq!(sim_coord(&[15.5, -0.25, 29.4904]), [15.5, -0.25, 29.49]);
    assert_eq!(sim_coord(&[104.0, 0.4996, -2.5]), [104.0, 0.5, -2.5]);
}

#[test]
fn echo_source_velocity_window_and_timeout() {
    let mut src = EchoSource::default();
    assert!(src.scene_at(T0).is_empty(), "no Echo yet");
    src.echo(T0, [15.0, 0.0, 30.0]);
    let one = src.scene_at(T0 + 500);
    assert_eq!(one.len(), 1);
    assert_eq!(one[0].position, [15.0, 0.0, 30.0], "no velocity: not moved");
    assert!(one[0].velocity.is_none(), "the first Echo has no Doppler");
    // At 1 Hz the velocity is the last period's: it follows a start at once.
    for (k, x) in [(1u64, 15.0), (2, 15.0), (3, 15.0), (4, 15.5), (5, 18.0)] {
        src.echo(T0 + 1000 * k, [x, 0.0, 30.0]);
    }
    let v = src.velocity().unwrap();
    assert!((v[0] - 2.5).abs() < 1e-12, "{v:?}");
    let s = src.scene_at(T0 + 5_400);
    assert!((s[0].position[0] - 19.0).abs() < 1e-12, "{s:?}");
    assert_eq!(src.scene_at(T0 + 5_000 + SOURCE_TIMEOUT_MS).len(), 1);
    assert!(src.scene_at(T0 + 5_001 + SOURCE_TIMEOUT_MS).is_empty());
}

/// A carried velocity counts from its own heartbeat on, also from one in the
/// same millisecond as the last, and a heartbeat without one goes back to the
/// difference (nextgsim#825).
#[test]
fn echo_source_takes_the_carried_velocity() {
    let mut src = EchoSource::default();
    let p = [30.0, -32.0, 40.0];
    src.echo_moving(T0, p, [0.0; 3]);
    src.echo_moving(T0 + 1_000, p, [0.0; 3]);
    src.echo_moving(T0 + 1_000, p, [2.0, 0.0, 0.0]);
    assert_eq!(src.scene_at(T0 + 1_500)[0].position, [31.0, -32.0, 40.0]);
    src.echo(T0 + 2_000, [32.0, -32.0, 40.0]);
    let v = src.velocity().unwrap();
    assert!((v[0] - 2.0).abs() < 1e-12, "{v:?}");
    src.echo(T0 + 3_000, [32.0, -32.0, 40.0]);
    assert_eq!(src.velocity().unwrap()[0], 0.0);
}

/// The SenEs stand where the demo's configs put them, in whole metres;
/// the calibrations hold for these positions.
#[test]
fn story_senes_are_the_demo_positions() {
    let at: Vec<(String, V3)> = story_senes()
        .into_iter()
        .map(|s| (s.sene.id, s.sene.position_enu_m))
        .collect();
    assert_eq!(
        at,
        [
            ("gnb-west".to_string(), [0.0, 22.0, 10.0]),
            ("gnb-east".to_string(), [120.0, -22.0, 10.0]),
        ]
    );
    let live = ReplayConfig::story_live();
    assert_eq!(live.report_period_ms, crate::sen2::ACTIVE_PERIOD_MS);
    assert_eq!(live.report_period_ms, 100);
    assert_eq!(ReplayConfig::story().report_period_ms, 1_000);
}

#[test]
fn story_truth_hovers_moves_and_stops() {
    assert_eq!(story_truth(0), [15.0, 0.0, 30.0]);
    assert_eq!(story_truth(20_000), [15.0, 0.0, 30.0]);
    assert_eq!(story_truth(20_500), [15.5, 0.0, 30.0]);
    assert_eq!(story_truth(110_000), [105.0, 0.0, 30.0]);
    assert_eq!(story_truth(129_000), [105.0, 0.0, 30.0]);
}

/// A replay is a pure function of its seed.
#[test]
fn a_replay_is_deterministic() {
    let cfg = ReplayConfig::story();
    let a = run(&cfg, 11);
    let b = run(&cfg, 11);
    assert_eq!(a.epochs, b.epochs);
    assert_eq!(a.tracker, b.tracker);
    let c = run(&cfg, 12);
    assert_ne!(a.epochs, c.epochs);
}

/// What a set of replays measured.
#[derive(Debug, Default)]
struct Tally {
    replays: u32,
    /// Replays with exactly one truth-associated Object Id, with none, and
    /// with more than one (a broken track).
    one_of_one: u32,
    none: u32,
    several: u32,
    /// Replays with at least one ghost Object Id, all ghosts, and the fewest
    /// and the most in one replay.
    with_ghost: u32,
    ghosts: u64,
    ghosts_min: Option<usize>,
    ghosts_max: usize,
    /// Replays by ghost count, capped at 20.
    ghost_hist: [u32; 21],
    /// The most truth-matched epochs of any object other than the drone,
    /// per replay.
    ghost_max_matched: Vec<u32>,
    /// Epochs where the drone was reported, and where its ellipsoid held the
    /// truth: in total, and in the 10 s after the hover-to-move step.
    drone_epochs: u64,
    covered: u64,
    step_epochs: u64,
    step_covered: u64,
    /// Epochs with truth and no drone estimate, after the first 10 s.
    missing: u64,
    late_dropped: u64,
    /// The drone track's updates: by a target detection, by a ghost, by a
    /// false alarm; and the replays with any non-target update.
    drone_updates: [u64; 3],
    replays_with_capture: u32,
    /// Per active-set phase ({west}, {west,east}, {east}): drone epochs,
    /// covered, horizontal error ≤ 1 m, vertical error ≤ 1 m.
    phase: [[u64; 4]; 3],
}

/// The active-set phases of the story, as C5's validation splits them.
const PHASES: [&str; 3] = ["{west}", "{west,east}", "{east}"];

impl Tally {
    fn add(&mut self, r: &ReplayResult, a: &TruthAssociation) {
        self.replays += 1;
        self.one_of_one += u32::from(a.associated.len() == 1);
        self.none += u32::from(a.associated.is_empty());
        self.several += u32::from(a.associated.len() > 1);
        self.with_ghost += u32::from(!a.ghosts.is_empty());
        self.ghosts += a.ghosts.len() as u64;
        self.ghosts_min = Some(
            self.ghosts_min
                .map_or(a.ghosts.len(), |m| m.min(a.ghosts.len())),
        );
        self.ghosts_max = self.ghosts_max.max(a.ghosts.len());
        self.ghost_hist[a.ghosts.len().min(20)] += 1;
        self.ghost_max_matched.push(
            a.matched
                .iter()
                .filter(|(id, _)| Some(**id) != a.drone)
                .map(|(_, n)| *n)
                .max()
                .unwrap_or(0),
        );
        self.late_dropped += r.reorder.late_dropped;
        let mut captured = false;
        for &(id, kind) in &r.updates {
            if Some(id) != a.drone {
                continue;
            }
            let k = match kind {
                Kind::Target => 0,
                Kind::Ghost => 1,
                Kind::FalseAlarm => 2,
            };
            self.drone_updates[k] += 1;
            captured |= k != 0;
        }
        self.replays_with_capture += u32::from(captured);
        for e in &r.epochs {
            let (Some(t), Some(id)) = (e.truth, a.drone) else {
                continue;
            };
            let since = e.t_ms - T0;
            let Some(o) = e.objects.iter().find(|o| o.object_id == id) else {
                if since >= 10_000 {
                    self.missing += 1;
                }
                continue;
            };
            let inside = u64::from(o.ellipsoid.contains(&t));
            self.drone_epochs += 1;
            self.covered += inside;
            let ph = match since {
                ..43_500 => 0,
                43_500..89_900 => 1,
                _ => 2,
            };
            let p = o.position_enu_m;
            let h = ((p[0] - t[0]).powi(2) + (p[1] - t[1]).powi(2)).sqrt();
            self.phase[ph][0] += 1;
            self.phase[ph][1] += inside;
            self.phase[ph][2] += u64::from(h <= 1.0);
            self.phase[ph][3] += u64::from((p[2] - t[2]).abs() <= 1.0);
            if (20_000..30_000).contains(&since) {
                self.step_epochs += 1;
                self.step_covered += inside;
            }
        }
    }

    fn cov95(&self) -> f64 {
        self.covered as f64 / self.drone_epochs as f64
    }

    /// Phase `ph`'s fraction for column `col` (1 cov95, 2 acc_h, 3 acc_v).
    fn phase_rate(&self, ph: usize, col: usize) -> f64 {
        self.phase[ph][col] as f64 / self.phase[ph][0] as f64
    }

    /// The smallest M that the ghosts of at most `allowed` replays reach.
    fn m_for(&self, allowed: usize) -> u32 {
        let mut v = self.ghost_max_matched.clone();
        v.sort_unstable_by(|a, b| b.cmp(a));
        v.get(allowed).map_or(1, |n| n + 1).max(1)
    }

    fn summary(&self) -> String {
        let mut top = self.ghost_max_matched.clone();
        top.sort_unstable_by(|a, b| b.cmp(a));
        top.truncate(5);
        let phases: Vec<String> = (0..3)
            .map(|ph| {
                format!(
                    "{} n {} cov95 {:.4} acc_h {:.4} acc_v {:.4}",
                    PHASES[ph],
                    self.phase[ph][0],
                    self.phase_rate(ph, 1),
                    self.phase_rate(ph, 2),
                    self.phase_rate(ph, 3)
                )
            })
            .collect();
        format!(
            "replays {} | one-of-one {} none {} several {} | ghosts: replays {} total {} min {} max {} by count {:?} \
             | cov95 {:.4} ({} / {}) step {:.4} ({} / {}) | missing {} late-dropped {} \
             | drone updates target/ghost/false-alarm {:?} (replays with any non-target {}) \
             | {} | ghost matched-epochs top {:?} -> M(≤3 of replays) {}",
            self.replays,
            self.one_of_one,
            self.none,
            self.several,
            self.with_ghost,
            self.ghosts,
            self.ghosts_min.unwrap_or(0),
            self.ghosts_max,
            self.ghost_hist,
            self.cov95(),
            self.covered,
            self.drone_epochs,
            self.step_covered as f64 / self.step_epochs as f64,
            self.step_covered,
            self.step_epochs,
            self.missing,
            self.late_dropped,
            self.drone_updates,
            self.replays_with_capture,
            phases.join("; "),
            top,
            self.m_for(3),
        )
    }
}

fn tally(cfg: &ReplayConfig, seeds: std::ops::Range<u64>) -> Tally {
    let mut t = Tally::default();
    for seed in seeds {
        let r = run(cfg, seed);
        let a = truth_association(&r.epochs, TRUTH_ASSOCIATION_M);
        t.add(&r, &a);
    }
    t
}

/// The story with gnb-east in `mode`, as the control arms run it (plan §8).
fn with_mode(mode: Mode) -> ReplayConfig {
    let mut cfg = ReplayConfig::story();
    for s in cfg.senes.iter_mut().filter(|s| s.sene.id == "gnb-east") {
        s.mode = mode;
    }
    cfg
}

/// The story under the `one-of-one` mode: confirm on the first detection.
fn one_of_one_mode() -> ReplayConfig {
    let mut cfg = ReplayConfig::story();
    cfg.tracker.confirm_hits = 1;
    cfg.tracker.confirm_after_ms = 0;
    cfg
}

/// The story's honest coverage: at least 0.95 less a point, and below what
/// sensors that state their σ 1.5 times too large give (nextgcore#2614).
/// Measured at one report a second and at 100 ms: honest 0.981 and 0.984,
/// [`underconfident_mode`] 0.996 and 0.993. The margin at 100 ms is thin: less
/// than a point between the two. `q_accel` stays: a smaller one
/// would bring the honest story nearer 0.95 but lower the coverage of a flight
/// that turns ([`calibration_d442s`]), where it is short of 0.95 already.
const HONEST_COV95: std::ops::RangeInclusive<f64> = 0.94..=0.988;

/// The story with both SenEs' σ stated 1.5 times too large: the control for
/// [`HONEST_COV95`]'s upper bound.
fn underconfident_mode() -> ReplayConfig {
    let mut cfg = ReplayConfig::story();
    for s in &mut cfg.senes {
        s.mode = Mode::Underconfident;
    }
    cfg
}

/// The underconfident arm covers more than an honest one may.
fn assert_underconfident(t: &Tally) {
    assert_eq!(t.one_of_one, t.replays, "{}", t.summary());
    assert!(t.cov95() > *HONEST_COV95.end(), "{}", t.summary());
}

/// The CI smoke (plan §6 row C4): 1000 honest replays of the story. Every one
/// has exactly one truth-associated Object Id, the drone is reported at every
/// epoch after its first 10 s, no ghost reaches M truth-matched epochs, and
/// the 95 % ellipsoid covers the truth in [`HONEST_COV95`] of the epochs.
#[test]
fn honest_replays_smoke() {
    let t = tally(&ReplayConfig::story(), 0..1000);
    eprintln!("honest smoke: {}", t.summary());
    assert_eq!(t.one_of_one, t.replays, "{}", t.summary());
    assert_eq!(t.missing, 0, "{}", t.summary());
    assert_eq!(
        t.drone_updates[1] + t.drone_updates[2],
        0,
        "the drone took a ghost or a false alarm: {}",
        t.summary()
    );
    assert!(t.m_for(0) <= TRUTH_ASSOCIATION_M, "{}", t.summary());
    assert!(HONEST_COV95.contains(&t.cov95()), "{}", t.summary());
    for ph in 0..3 {
        assert!(t.phase_rate(ph, 2) > 0.9, "{}: {}", PHASES[ph], t.summary());
    }
}

/// The controls fail validation, not tracking (plan §7 item 6): with gnb-east
/// `biased` or `overconfident`, every replay still has exactly one
/// truth-associated Object Id, while the {east} phase's accuracy (`biased`)
/// or coverage (`overconfident`) collapses, which is what C5's checks catch.
#[test]
fn control_replays_still_track() {
    let biased = tally(&with_mode(Mode::Biased), 2000..2200);
    eprintln!("biased smoke: {}", biased.summary());
    assert_eq!(biased.one_of_one, biased.replays, "{}", biased.summary());
    assert!(biased.phase_rate(2, 2) < 0.5, "{}", biased.summary());

    let over = tally(&with_mode(Mode::Overconfident), 3000..3200);
    eprintln!("overconfident smoke: {}", over.summary());
    assert_eq!(over.one_of_one, over.replays, "{}", over.summary());
    assert!(over.phase_rate(2, 1) < 0.8, "{}", over.summary());

    let under = tally(&underconfident_mode(), 3200..3400);
    eprintln!("underconfident smoke: {}", under.summary());
    assert_underconfident(&under);
}

/// `one-of-one` (plan §8 arm) confirms every false alarm and ghost, so it
/// reports more ghosts than the 3-of-4 rule on the same seeds.
#[test]
fn one_of_one_reports_more_ghosts() {
    let base = tally(&ReplayConfig::story(), 4000..4100);
    let loose = tally(&one_of_one_mode(), 4000..4100);
    eprintln!("3-of-4: {}\n1-of-1: {}", base.summary(), loose.summary());
    assert!(
        loose.ghosts > 10 * base.ghosts.max(1),
        "{} vs {}",
        loose.ghosts,
        base.ghosts
    );
    assert_eq!(loose.one_of_one, loose.replays, "{}", loose.summary());
}

/// The `per-sene` arm (plan §8, C4b3): one tracker per SenE, so the drone
/// gets an Object Id from each SenE, and each of the two is truth-associated
/// (it matches truth for at least M epochs), the arm's positive signature.
#[test]
fn per_sene_gives_the_drone_two_truth_associated_object_ids() {
    // At 1 s and at the live 100 ms period the demo runs at.
    for (mut cfg, seeds) in [
        (ReplayConfig::story(), 7000..7100),
        (ReplayConfig::story_live(), 7100..7130),
    ] {
        cfg.tracking = crate::tracking::TrackingMode::PerSene;
        for seed in seeds {
            let r = run(&cfg, seed);
            let a = truth_association(&r.epochs, TRUTH_ASSOCIATION_M);
            assert_eq!(
                a.associated.len(),
                2,
                "{} ms, seed {seed}: {:?}",
                cfg.report_period_ms,
                a.associated
            );
        }
    }
}

/// The calibration (plan §7 items 5, 6 and 16): 10 000 replays per mode. Run
/// it with `cargo test -p nextgcore-senfd --release --bin nextgcore-senfd
/// tracker::replay::tests::calibration -- --ignored --nocapture`; its output
/// is the evidence for [`TRUTH_ASSOCIATION_M`], the ghost bound and cov95.
#[test]
#[ignore = "10 000 replays per mode: run by hand, in release"]
fn calibration() {
    let honest = tally(&ReplayConfig::story(), 0..10_000);
    eprintln!("calibration honest: {}", honest.summary());
    let loose = tally(&one_of_one_mode(), 300_000..310_000);
    eprintln!("calibration one-of-one: {}", loose.summary());
    for (mode, base) in [(Mode::Biased, 100_000), (Mode::Overconfident, 200_000)] {
        let t = tally(&with_mode(mode), base..base + 10_000);
        eprintln!("calibration {mode:?}: {}", t.summary());
        assert!(t.one_of_one >= 9_990, "{mode:?}: {}", t.summary());
    }
    let under = tally(&underconfident_mode(), 400_000..410_000);
    eprintln!("calibration Underconfident: {}", under.summary());
    assert_underconfident(&under);
    assert!(honest.one_of_one >= 9_997, "{}", honest.summary());
    // The `one-of-one` arm's signature is a ghost count above the honest
    // bound: how often a replay shows it.
    let above: u32 = loose.ghost_hist[honest.ghosts_max + 1..].iter().sum();
    eprintln!(
        "one-of-one replays with more ghosts than the honest maximum {}: {above}",
        honest.ghosts_max
    );
    assert!(above >= 9_990, "{}", loose.summary());
    assert_eq!(loose.one_of_one, loose.replays, "{}", loose.summary());
    assert!(
        honest.m_for(3) <= TRUTH_ASSOCIATION_M,
        "{}",
        honest.summary()
    );
    assert!(
        HONEST_COV95.contains(&honest.cov95()),
        "{}",
        honest.summary()
    );
}

/// `cfg` at SEN2's live ACTIVE period (100 ms), as the demo runs.
fn live(mut cfg: ReplayConfig) -> ReplayConfig {
    cfg.report_period_ms = ReplayConfig::story_live().report_period_ms;
    cfg
}

/// The control arms' signatures at the live period,
/// which the demo's checks (S3's scorer, C8's analyzer) must expect; `honest`
/// ran on the same period.
/// - `biased` gnb-east: still one Object Id; the {east} phase's horizontal
///   accuracy collapses.
/// - `overconfident` gnb-east: the coverage collapses with both SenEs and with
///   the east one alone, where `honest` keeps it. (An earlier check asked for a
///   split drone in a fifth of the replays. That measured the late take-off of
///   heartbeats without a velocity, NextgCoreLab/nextgsim#825, and how soon a
///   lost track was replaced, nextgcore#2504: with a velocity in them this arm
///   splits none.)
/// - `one-of-one`: more ghosts than the honest maximum in every replay; a
///   few replays split the drone too.
fn assert_live_controls(honest: &Tally, biased: &Tally, over: &Tally, loose: &Tally) {
    assert_eq!(biased.one_of_one, biased.replays, "{}", biased.summary());
    assert!(biased.phase_rate(2, 2) < 0.5, "{}", biased.summary());

    for ph in [1, 2] {
        assert!(over.phase_rate(ph, 1) < 0.8, "{}", over.summary());
        assert!(honest.phase_rate(ph, 1) > 0.9, "{}", honest.summary());
    }

    let above: u32 = loose.ghost_hist[honest.ghosts_max + 1..].iter().sum();
    assert_eq!(above, loose.replays, "{}", loose.summary());
    assert!(
        loose.ghosts > 10 * honest.ghosts.max(1),
        "{}",
        loose.summary()
    );
}

/// The CI smoke at the live period: fewer replays than the 1 s smoke, each
/// with ten times the reports. [`calibration_live`] is the evidence.
#[test]
fn live_period_smoke() {
    let honest = tally(&ReplayConfig::story_live(), 5000..5100);
    eprintln!("live honest smoke: {}", honest.summary());
    assert_eq!(honest.one_of_one, honest.replays, "{}", honest.summary());
    assert_eq!(
        honest.drone_updates[1] + honest.drone_updates[2],
        0,
        "the drone took a ghost or a false alarm: {}",
        honest.summary()
    );
    for ph in 0..3 {
        assert!(
            honest.phase_rate(ph, 2) > 0.9,
            "{}: {}",
            PHASES[ph],
            honest.summary()
        );
    }
    assert!(
        HONEST_COV95.contains(&honest.cov95()),
        "{}",
        honest.summary()
    );
    let biased = tally(&live(with_mode(Mode::Biased)), 5100..5150);
    let over = tally(&live(with_mode(Mode::Overconfident)), 5150..5200);
    let loose = tally(&live(one_of_one_mode()), 5000..5050);
    assert_underconfident(&tally(&live(underconfident_mode()), 5200..5300));
    eprintln!(
        "live biased smoke: {}\nlive overconfident smoke: {}\nlive one-of-one smoke: {}",
        biased.summary(),
        over.summary(),
        loose.summary()
    );
    assert_live_controls(&honest, &biased, &over, &loose);
}

/// The calibration at SEN2's live ACTIVE period (100 ms), the one the demo
/// runs at: 10 000 honest replays (the coverage and the ghost bound), and
/// 1 000 per control arm (their signatures). Run it with `cargo test -p
/// nextgcore-senfd --release --bin nextgcore-senfd
/// tracker::replay::tests::calibration_live -- --ignored --nocapture`.
#[test]
#[ignore = "14 000 replays at 100 ms: run by hand, in release"]
fn calibration_live() {
    let honest = tally(&ReplayConfig::story_live(), 0..10_000);
    eprintln!("calibration live honest: {}", honest.summary());
    let biased = tally(&live(with_mode(Mode::Biased)), 100_000..101_000);
    eprintln!("calibration live Biased: {}", biased.summary());
    let over = tally(&live(with_mode(Mode::Overconfident)), 200_000..201_000);
    eprintln!("calibration live Overconfident: {}", over.summary());
    let loose = tally(&live(one_of_one_mode()), 300_000..301_000);
    eprintln!("calibration live one-of-one: {}", loose.summary());
    let under = tally(&live(underconfident_mode()), 400_000..401_000);
    eprintln!("calibration live Underconfident: {}", under.summary());
    assert_underconfident(&under);
    // The 1 s calibration's bars.
    assert!(honest.one_of_one >= 9_997, "{}", honest.summary());
    assert!(
        honest.m_for(3) <= TRUTH_ASSOCIATION_M,
        "{}",
        honest.summary()
    );
    assert!(
        HONEST_COV95.contains(&honest.cov95()),
        "{}",
        honest.summary()
    );
    assert_live_controls(&honest, &biased, &over, &loose);
}

/// The update tags are real: under `one-of-one` with many ghosts, ghost
/// tracks confirm and are updated by later ghosts, and the replay tags
/// those updates `Ghost`, while the drone's are `Target`.
#[test]
fn the_replay_tags_each_update_with_its_detection_kind() {
    let mut cfg = one_of_one_mode();
    cfg.model.ghost_rate = 0.5;
    for seed in 6000..6003 {
        let r = run(&cfg, seed);
        let a = truth_association(&r.epochs, TRUTH_ASSOCIATION_M);
        let drone = a.drone.expect("a drone");
        let kinds = |own: bool, k: Kind| {
            r.updates
                .iter()
                .filter(|&&(id, kind)| (id == drone) == own && kind == k)
                .count()
        };
        assert!(kinds(true, Kind::Target) > 100, "seed {seed}");
        assert_eq!(kinds(true, Kind::Ghost), 0, "seed {seed}");
        assert!(
            kinds(false, Kind::Ghost) > 0,
            "seed {seed}: no ghost track update"
        );
    }
}

/// What the wider gate costs: how often the drone's
/// track took a ghost or a false alarm instead of a target detection, and
/// the ghost tracks, at gate 25 and 64, for honest, `one-of-one` and a
/// ghost-heavy model (ghost rate 0.5, one false alarm per period). Run in
/// release like `calibration`.
#[test]
#[ignore = "10 000 replays per case: run by hand, in release"]
fn gate_cost() {
    let heavy = |mut cfg: ReplayConfig| {
        cfg.model.ghost_rate = 0.5;
        cfg.model.fa_rate = 1.0;
        cfg
    };
    for gate in [25.0, 64.0] {
        for (name, mut cfg, base) in [
            ("honest", ReplayConfig::story(), 0),
            ("one-of-one", one_of_one_mode(), 300_000),
            ("ghost-heavy", heavy(ReplayConfig::story()), 400_000),
        ] {
            cfg.tracker.gate_d2 = gate;
            let t = tally(&cfg, base..base + 10_000);
            eprintln!("gate {gate} {name}: {}", t.summary());
        }
    }
}

/// Demo D442S's flight (nextgsim#451) `t_ms` after the UE starts, its hover
/// 60 s long, at `speed_mps`.
fn d442s_truth(t_ms: u64, speed_mps: f64) -> V3 {
    const ROUTE: [[f64; 2]; 5] = [
        [30.0, -32.0],
        [48.0, -14.0],
        [60.0, -5.0],
        [72.0, -1.0],
        [85.0, 0.0],
    ];
    let mut left = (t_ms as f64 / 1000.0 - 60.0).max(0.0) * speed_mps;
    for leg in ROUTE.windows(2) {
        let (dx, dy) = (leg[1][0] - leg[0][0], leg[1][1] - leg[0][1]);
        let length = dx.hypot(dy);
        if left < length {
            let f = left / length;
            return [leg[0][0] + dx * f, leg[0][1] + dy * f, 40.0];
        }
        left -= length;
    }
    [85.0, 0.0, 40.0]
}

fn d442s_p1(t_ms: u64) -> V3 {
    d442s_truth(t_ms, 2.5)
}

fn d442s_p2(t_ms: u64) -> V3 {
    d442s_truth(t_ms, 1.5)
}

/// What the validation of the HINT the gNB acts on finds over `seeds` honest
/// replays of `truth`.
#[derive(Debug, Default)]
struct HintTally {
    pass: u32,
    fail: u32,
    unknown: u32,
    /// Matched epochs in flight, and those cov95 held for.
    flight: (u32, u32),
}

impl HintTally {
    fn flight_cov95(&self) -> f64 {
        f64::from(self.flight.1) / f64::from(self.flight.0)
    }
}

/// The epoch `e` of `r` as live validation scores it: the drone's S-P object, as
/// the wire carries it, through [`crate::alignment::align`] against the truth at
/// its own time.
fn scored(r: &ReplayResult, e: &SpEpoch) -> Option<crate::validation::MatchedEpoch> {
    use crate::alignment::{align, truth_between, WireObject};
    let i = r.epochs.partition_point(|h| h.t_ms < e.t_ms);
    let sample = |h: &ReportedEpoch| h.truth.map(|t| (h.t_ms, t));
    let after = r.epochs.get(i).and_then(sample)?;
    let before = if after.0 == e.t_ms {
        after
    } else {
        sample(&r.epochs[i.checked_sub(1)?])?
    };
    let truth = truth_between(before, after, e.t_ms)?;
    e.objects
        .iter()
        .filter_map(|(json, _)| WireObject::decode(ORIGIN, json))
        .filter_map(|o| align(&o, &truth))
        .min_by(|a, b| a.horizontal_err_m.total_cmp(&b.horizontal_err_m))
}

/// Replays `truth` with gnb-east joining at `east_ms`, and scores the epochs a
/// HINT rests on when it must act at `act_ms` as live validation does
/// ([`scored`]), under [`crate::rolling::POLICY`]. The last 2 s are not yet
/// settled then.
fn hint_verdicts(
    truth: fn(u64) -> V3,
    east_ms: u64,
    act_ms: u64,
    seeds: std::ops::Range<u64>,
) -> HintTally {
    use crate::rolling::{MAX_AGE_MS, POLICY};
    use crate::validation::{Counts, Verdict};
    let mut tally = HintTally::default();
    for seed in seeds {
        let mut cfg = ReplayConfig::story_run(act_ms + 1_000);
        cfg.truth = truth;
        for s in &mut cfg.senes {
            let from = if s.sene.id == "gnb-east" { east_ms } else { 0 };
            s.active_ms = (from, u64::MAX);
        }
        let r = run(&cfg, seed);
        let mut counts = Counts::default();
        for e in &r.sp {
            let at = e.t_ms - T0;
            if at + MAX_AGE_MS < act_ms || at + 2_000 > act_ms {
                continue;
            }
            if let Some(m) = scored(&r, e) {
                counts.record(&m);
                if at >= 60_000 {
                    tally.flight.0 += 1;
                    tally.flight.1 += u32::from(m.inside_95);
                }
            }
        }
        match counts.verdict(&POLICY) {
            Verdict::Pass => tally.pass += 1,
            Verdict::Fail => tally.fail += 1,
            _ => tally.unknown += 1,
        }
    }
    tally
}

/// nextgcore#2582: an honest HINT is not refused on D442S's flights, whose legs
/// are neither along an axis nor a whole metre a second. #469's story is both,
/// so it cannot show an error in how positions between metres travel: with
/// whole-metre heartbeats 260 of 1000 honest p1 runs were refused.
#[test]
fn an_honest_d442s_hint_passes_validation() {
    for (name, truth, east_ms, act_ms, floor) in [
        ("p1", d442s_p1 as fn(u64) -> V3, 63_000, 74_000, 0.75),
        ("p2", d442s_p2, 65_000, 83_500, 0.87),
    ] {
        let t = hint_verdicts(truth, east_ms, act_ms, 0..200);
        eprintln!("{name}: {t:?} cov95 in flight {:.3}", t.flight_cov95());
        assert_eq!((t.pass, t.fail, t.unknown), (200, 0, 0), "{name}: {t:?}");
        assert!(t.flight_cov95() >= floor, "{name}: {t:?}");
    }
}

/// The evidence for the test above: 10 000 honest replays per flight. Run it
/// with `cargo test -p nextgcore-senfd --release --bin nextgcore-senfd
/// tracker::replay::tests::calibration_d442s -- --ignored --nocapture`.
#[test]
#[ignore = "20 000 replays at 100 ms: run by hand, in release"]
fn calibration_d442s() {
    for (name, truth, east_ms, act_ms) in [
        ("p1", d442s_p1 as fn(u64) -> V3, 63_000, 74_000),
        ("p2", d442s_p2, 65_000, 83_500),
    ] {
        let t = hint_verdicts(truth, east_ms, act_ms, 0..10_000);
        eprintln!("{name}: {t:?} cov95 in flight {:.3}", t.flight_cov95());
        assert!(t.fail + t.unknown <= 10, "{name}: {t:?}");
    }
}

/// Per phase of the story ([`PHASES`]), over replays as long as a live run: how
/// many the demo's validation verdict ([`crate::validation::STORY`]) passes, and
/// how many it fails on accuracy and on cov95 (one may fail on both).
#[derive(Debug, Default)]
struct PhaseVerdicts {
    replays: u32,
    pass: [u32; 3],
    fail_acc: [u32; 3],
    fail_cov: [u32; 3],
}

/// nextgcore#2536: one verdict per replay and phase, scored as live validation
/// scores a run ([`scored`]). The pooled rates of [`Tally`] do not tell how often
/// a run passes.
fn phase_verdicts(mode: Mode, seeds: std::ops::Range<u64>) -> PhaseVerdicts {
    use crate::validation::{Counts, Verdict, STORY};
    let mut cfg = ReplayConfig::story_run(230_000);
    for s in cfg.senes.iter_mut().filter(|s| s.sene.id == "gnb-east") {
        s.mode = mode;
    }
    let mut v = PhaseVerdicts::default();
    for seed in seeds {
        let r = run(&cfg, seed);
        let mut counts: [Counts; 3] = Default::default();
        for e in &r.sp {
            let ph = match e.t_ms - T0 {
                0..10_000 => continue,
                10_000..43_500 => 0,
                43_500..89_900 => 1,
                _ => 2,
            };
            if let Some(m) = scored(&r, e) {
                counts[ph].record(&m);
            }
        }
        v.replays += 1;
        for (ph, c) in counts.iter().enumerate() {
            let k = STORY.k(c.n);
            v.pass[ph] += u32::from(c.verdict(&STORY) == Verdict::Pass);
            v.fail_acc[ph] += u32::from(c.acc_h < k || c.acc_v < k);
            v.fail_cov[ph] += u32::from(c.cov95 < k);
        }
    }
    v
}

/// The verdicts the demo's arms expect, in every replay: the story passes in
/// each phase; a gnb-east that reports half its σ fails {east} on cov95; a
/// biased one fails {west,east} on cov95 and {east} on accuracy.
fn assert_phase_verdicts(n: u64) {
    let honest = phase_verdicts(Mode::Honest, 600_000..600_000 + n);
    let over = phase_verdicts(Mode::Overconfident, 700_000..700_000 + n);
    let biased = phase_verdicts(Mode::Biased, 800_000..800_000 + n);
    eprintln!("honest {honest:?}\noverconfident {over:?}\nbiased {biased:?}");
    assert_eq!(honest.pass, [honest.replays; 3], "{honest:?}");
    assert_eq!(over.pass[0], over.replays, "{over:?}");
    assert_eq!(over.fail_cov[2], over.replays, "{over:?}");
    assert_eq!(biased.pass[0], biased.replays, "{biased:?}");
    assert_eq!(biased.fail_cov[1], biased.replays, "{biased:?}");
    assert_eq!(biased.fail_acc[2], biased.replays, "{biased:?}");
}

#[test]
fn each_arm_gets_its_validation_verdict_2536() {
    assert_phase_verdicts(30);
}

/// The evidence for the test above, run like [`calibration_d442s`].
#[test]
#[ignore = "3000 replays of 230 s at 100 ms: run by hand, in release"]
fn calibration_verdicts() {
    assert_phase_verdicts(1000);
}

/// The drone's whole flight on each demo path, at the live report period, with
/// the heartbeats timed as on a live run: the hover, the take-off and the way
/// to the last waypoint. In the last one a heartbeat goes out just before the
/// take-off instead of on it, so only one sent for the take-off tells of it
/// within the second.
fn flights(heartbeats: Heartbeats) -> [(&'static str, ReplayConfig); 4] {
    let d442s = |truth, end_ms, east_ms| {
        let mut cfg = ReplayConfig::story_run(end_ms);
        cfg.truth = truth;
        for s in &mut cfg.senes {
            let from = if s.sene.id == "gnb-east" { east_ms } else { 0 };
            s.active_ms = (from, u64::MAX);
        }
        cfg
    };
    [
        ("p1", 0, d442s(d442s_p1 as fn(u64) -> V3, 95_000, 63_000)),
        ("p2", 0, d442s(d442s_p2, 112_000, 65_000)),
        ("story", 0, ReplayConfig::story_live()),
        ("p1 early", 1_000 - STEP_MS, d442s(d442s_p1, 95_000, 63_000)),
    ]
    .map(|(name, phase_ms, mut cfg)| {
        cfg.heartbeats = heartbeats;
        cfg.heartbeat_phase_ms = Some(phase_ms);
        (name, cfg)
    })
}

/// In how many replays one Object Id has the drone from its first detection to
/// the end: no other confirmed track ever takes a detection of it.
fn one_object_id(cfg: &ReplayConfig, seeds: std::ops::Range<u64>) -> usize {
    seeds
        .filter(|&seed| {
            let r = run(cfg, seed);
            let ids: std::collections::BTreeSet<u64> = r
                .updates
                .iter()
                .filter(|u| u.1 == Kind::Target)
                .map(|u| u.0)
                .collect();
            ids.len() == 1
        })
        .count()
}

/// The heartbeats with a velocity, 20 ms on their way.
const MOTION: Heartbeats = Heartbeats::Motion { delay_ms: 20 };

/// The drone keeps one Object Id for the whole flight (nextgsim#825). The floor
/// is [`calibration_one_object_id`]'s: at most 3 of 10 000 replays split the
/// drone, so one of these 200 may.
#[test]
fn the_drone_keeps_one_object_id_sim825() {
    for (name, cfg) in flights(MOTION) {
        let one = one_object_id(&cfg, 0..200);
        assert!(one >= 199, "{name}: {one} of 200");
    }
}

/// The defect of nextgsim#825 as the live runs had it: with heartbeats that
/// carry only the position, the gNBs keep the drone hovering for up to a second
/// after take-off and then move it 2.5 m at once. On p1 that costs it its
/// Object Id in about one flight of seven (1 402 of 10 000 replays, and one of
/// the six recorded p1 runs of 2026-12-23).
#[test]
fn a_late_take_off_splits_the_drone_sim825() {
    let [(name, cfg), ..] = flights(Heartbeats::Position);
    let one = one_object_id(&cfg, 0..200);
    assert!((150..=190).contains(&one), "{name}: {one} of 200");
}

/// The measurement behind the floor. Measured: p1 9 998, p2 9 997, story 9 998,
/// p1 early 9 998 of 10 000 with 20 ms on the way.
#[test]
#[ignore = "calibration: 10 000 replays per path; run with --release"]
fn calibration_one_object_id() {
    for (name, cfg) in flights(MOTION) {
        let one = one_object_id(&cfg, 0..10_000);
        eprintln!("{name}: one Object Id in {one} of 10000");
        assert!(one >= 9_990, "{name}: {one} of 10000");
    }
}

/// From 10 m east, 70 m further east after a 30 s hover, reaching `V` dm/s at
/// `A` dm/s² (0: at once).
fn dash<const V: u64, const A: u64>(t_ms: u64) -> V3 {
    let t = (t_ms as f64 / 1000.0 - 30.0).max(0.0);
    let (v, a) = (V as f64 / 10.0, A as f64 / 10.0);
    let ramp_s = if A == 0 { 0.0 } else { v / a };
    let x = if t < ramp_s {
        a * t * t / 2.0
    } else {
        v * (t - ramp_s / 2.0)
    };
    [10.0 + x.min(70.0), 0.0, 30.0]
}

/// A flight of [`dash`] at the live report period; `manoeuvre_d2` infinite turns the manoeuvre step off.
fn dash_cfg(truth: fn(u64) -> V3, manoeuvre_d2: f64) -> ReplayConfig {
    let mut cfg = ReplayConfig::story_run(60_000);
    cfg.truth = truth;
    cfg.tracker.manoeuvre_d2 = manoeuvre_d2;
    for s in &mut cfg.senes {
        let from = if s.sene.id == "gnb-east" { 33_000 } else { 0 };
        s.active_ms = (from, u64::MAX);
    }
    cfg
}

/// The story in heavy clutter, a ghost every other report and one false alarm
/// in each, with every detection confirming a track: the step acts on confirmed
/// tracks only, and the default rule confirms only about one ghost a replay here.
fn cluttered(manoeuvre_d2: f64) -> ReplayConfig {
    let mut cfg = live(one_of_one_mode());
    cfg.model.ghost_rate = 0.5;
    cfg.model.fa_rate = 1.0;
    cfg.tracker.manoeuvre_d2 = manoeuvre_d2;
    cfg
}

/// A drone that accelerates to 10 m/s after a hover keeps its Object Id
/// (nextgcore#2614). Without the manoeuvre step it loses it nearly every time.
#[test]
fn an_accelerating_drone_keeps_its_object_id_2614() {
    for (name, truth) in [
        ("5 m/s at 4 m/s2", dash::<50, 40> as fn(u64) -> V3),
        ("10 m/s at 2 m/s2", dash::<100, 20>),
        ("10 m/s at 4 m/s2", dash::<100, 40>),
    ] {
        let limit = TrackerConfig::default().manoeuvre_d2;
        let one = one_object_id(&dash_cfg(truth, limit), 0..100);
        assert!(one >= 99, "{name}: {one} of 100");
    }
    let one = one_object_id(&dash_cfg(dash::<100, 20>, f64::INFINITY), 0..100);
    assert!(one <= 5, "without the step: {one} of 100");
}

/// The manoeuvre step neither splits the drone in heavy clutter nor makes more
/// ghosts of it (nextgcore#2614).
#[test]
fn the_manoeuvre_step_is_harmless_in_clutter_2614() {
    let on = tally(&cluttered(TrackerConfig::default().manoeuvre_d2), 0..10);
    let off = tally(&cluttered(f64::INFINITY), 0..10);
    assert_eq!(on.one_of_one, on.replays, "{}", on.summary());
    assert!(on.ghosts > 5_000, "not cluttered: {}", on.summary());
    assert!(
        on.ghosts * 100 <= off.ghosts * 102,
        "{} against {} without",
        on.ghosts,
        off.ghosts
    );
}

/// The evidence for the manoeuvre step, off and on: on seeds its constants were
/// not chosen on, replays of 10 000 in which the drone keeps one Object Id, the
/// largest horizontal error and the coverage in flight.
#[test]
#[ignore = "calibration: 200 000 replays; run with --release"]
fn calibration_manoeuvre() {
    const SEEDS: std::ops::Range<u64> = 2_000_000..2_010_000;
    let row = |name: &str, cfg: &ReplayConfig, from: u64, to: u64| {
        let one = one_object_id(cfg, SEEDS);
        let (mut n, mut inside, mut max, mut steps) = (0u32, 0u32, 0.0f64, 0u64);
        for seed in SEEDS {
            let r = run(cfg, seed);
            steps += r.tracker.manoeuvres;
            for e in &r.sp {
                if (from..to).contains(&(e.t_ms - T0)) {
                    if let Some(m) = scored(&r, e) {
                        n += 1;
                        inside += u32::from(m.inside_95);
                        max = max.max(m.horizontal_err_m);
                    }
                }
            }
        }
        eprintln!(
            "{name}: one Object Id {one} | max error {max:.2} m | cov95 {:.3} | steps {steps}",
            f64::from(inside) / f64::from(n.max(1))
        );
        one
    };
    for limit in [f64::INFINITY, TrackerConfig::default().manoeuvre_d2] {
        eprintln!("limit {limit}");
        let [(_, p1), (_, p2), ..] = flights(MOTION);
        for (name, mut cfg, to) in [("p1", p1, 73_000), ("p2", p2, 82_500)] {
            cfg.tracker.manoeuvre_d2 = limit;
            let one = row(name, &cfg, 60_000, to);
            assert!(one >= 9_990, "{name}: {one}");
        }
        for (name, truth, floor) in [
            ("2.5 m/s at once", dash::<25, 0> as fn(u64) -> V3, 9_990),
            ("5 m/s at 2 m/s2", dash::<50, 20>, 9_990),
            ("5 m/s at 4 m/s2", dash::<50, 40>, 9_990),
            ("5 m/s at once", dash::<50, 0>, 0),
            ("10 m/s at 2 m/s2", dash::<100, 20>, 9_950),
            ("10 m/s at 4 m/s2", dash::<100, 40>, 9_950),
            ("10 m/s at once", dash::<100, 0>, 0),
            ("15 m/s at 4 m/s2", dash::<150, 40>, 0),
        ] {
            let one = row(name, &dash_cfg(truth, limit), 30_000, 45_000);
            assert!(limit.is_infinite() || one >= floor, "{name}: {one}");
        }
    }
}
