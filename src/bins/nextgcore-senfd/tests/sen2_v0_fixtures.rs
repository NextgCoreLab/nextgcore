//! The `sen2/v0` golden fixtures agree with `docs/sen2-v0.md` (#2438).
//!
//! SEN2 is non-normative: TS 23.137 §4.3.2 and §5.3 leave it to RAN WG3.
//! The page pins our research shape and these fixtures pin its bytes, for
//! senfd (NextgCoreLab/nextgsim#469 C3c) and the nextgsim gNB client
//! (NextgCoreLab/nextgsim#713). This test holds the two together until
//! senfd has its own SEN2 decoder. A small reference check of the page's
//! rules is applied to every fixture: the valid ones must pass it, and
//! each invalid one must fail it with exactly the status, cause and JSON
//! pointer that `invalid/manifest.json` gives.

use serde_json::{Map, Value};
use std::collections::{BTreeSet, HashSet};
use std::path::{Path, PathBuf};

/// The SenF clock the fixtures assume: 2026-12-18T12:00:00Z.
const NOW_MS: i64 = 1_797_595_200_000;
const MAX_DETECTIONS: usize = 64;
const MAX_TRACKS: usize = 64;
const MAX_SKEW_MS: i64 = 5_000;
const MAX_JSON_INT: u64 = (1 << 53) - 1;

/// A refusal: status, cause, JSON pointer.
type Refusal = (u16, &'static str, Option<String>);

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sen2-v0")
}

fn load(rel: &str) -> Value {
    let p = dir().join(rel);
    let text = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

fn json_files(d: &Path) -> BTreeSet<String> {
    std::fs::read_dir(d)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.ends_with(".json"))
        .collect()
}

fn fmt(p: String) -> Refusal {
    (400, "INVALID_MSG_FORMAT", Some(p))
}

fn range(p: String) -> Refusal {
    (400, "VALUE_OUT_OF_RANGE", Some(p))
}

/// The members of `o` must be a subset of `allowed`.
fn only(o: &Map<String, Value>, allowed: &[&str], at: &str) -> Result<(), Refusal> {
    match o.keys().find(|k| !allowed.contains(&k.as_str())) {
        Some(k) => Err(fmt(format!("{at}/{k}"))),
        None => Ok(()),
    }
}

fn obj<'a>(v: &'a Value, at: &str) -> Result<&'a Map<String, Value>, Refusal> {
    v.as_object().ok_or_else(|| fmt(at.to_string()))
}

fn num(o: &Map<String, Value>, k: &str, at: &str) -> Result<f64, Refusal> {
    o.get(k)
        .and_then(Value::as_f64)
        .ok_or_else(|| fmt(format!("{at}/{k}")))
}

fn uint(o: &Map<String, Value>, k: &str, at: &str) -> Result<u64, Refusal> {
    o.get(k)
        .and_then(Value::as_u64)
        .filter(|n| *n <= MAX_JSON_INT)
        .ok_or_else(|| fmt(format!("{at}/{k}")))
}

fn opt_num(o: &Map<String, Value>, k: &str, at: &str) -> Result<Option<f64>, Refusal> {
    match o.get(k) {
        None => Ok(None),
        Some(v) => v.as_f64().map(Some).ok_or_else(|| fmt(format!("{at}/{k}"))),
    }
}

fn sene_id(o: &Map<String, Value>, at: &str) -> Result<(), Refusal> {
    let ok = o.get("seneId").and_then(Value::as_str).is_some_and(|s| {
        (1..=64).contains(&s.len())
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
    });
    if ok {
        Ok(())
    } else {
        Err(fmt(format!("{at}/seneId")))
    }
}

/// `{e, n, u}` in format; returns the values for the range step.
fn enu(v: Option<&Value>, at: &str) -> Result<[f64; 3], Refusal> {
    let o = obj(v.ok_or_else(|| fmt(at.to_string()))?, at)?;
    only(o, &["e", "n", "u"], at)?;
    Ok([num(o, "e", at)?, num(o, "n", at)?, num(o, "u", at)?])
}

fn enu_within(xs: [f64; 3], max: f64, at: &str) -> Result<(), Refusal> {
    for (x, k) in xs.iter().zip(["e", "n", "u"]) {
        if x.abs() > max {
            return Err(range(format!("{at}/{k}")));
        }
    }
    Ok(())
}

/// A sigma block in format: rangeM, azDeg, elDeg, and dopplerMps if and
/// only if `doppler` (`None` = optional, as in the setup's nominal sigma).
fn sigma_format(v: Option<&Value>, at: &str, doppler: Option<bool>) -> Result<(), Refusal> {
    let o = obj(v.ok_or_else(|| fmt(at.to_string()))?, at)?;
    only(o, &["rangeM", "azDeg", "elDeg", "dopplerMps"], at)?;
    for k in ["rangeM", "azDeg", "elDeg"] {
        num(o, k, at)?;
    }
    let has = opt_num(o, "dopplerMps", at)?.is_some();
    if doppler.is_some_and(|d| d != has) {
        return Err(fmt(format!("{at}/dopplerMps")));
    }
    Ok(())
}

fn sigma_ranges(o: &Map<String, Value>, at: &str) -> Result<(), Refusal> {
    for (k, cap) in [
        ("rangeM", 1000.0),
        ("azDeg", 90.0),
        ("elDeg", 90.0),
        ("dopplerMps", 100.0),
    ] {
        if let Some(x) = o.get(k).and_then(Value::as_f64) {
            if !(x > 0.0 && x <= cap) {
                return Err(range(format!("{at}/{k}")));
            }
        }
    }
    Ok(())
}

/// docs/sen2-v0.md §3.1 and the setup order in §4.4 (stateless steps).
fn check_setup(v: &Value) -> Result<(), Refusal> {
    let o = obj(v, "")?;
    only(
        o,
        &["seneId", "nci", "positionEnuM", "sensingRangeM", "sigma"],
        "",
    )?;
    sene_id(o, "")?;
    let nci_ok = o
        .get("nci")
        .and_then(Value::as_str)
        .is_some_and(|s| s.len() == 9 && s.bytes().all(|b| b.is_ascii_hexdigit()));
    if !nci_ok {
        return Err(fmt("/nci".into()));
    }
    let pos = enu(o.get("positionEnuM"), "/positionEnuM")?;
    let r = num(o, "sensingRangeM", "")?;
    sigma_format(o.get("sigma"), "/sigma", None)?;
    enu_within(pos, 100_000.0, "/positionEnuM")?;
    if !(r > 0.0 && r <= 10_000.0) {
        return Err(range("/sensingRangeM".into()));
    }
    sigma_ranges(o["sigma"].as_object().unwrap(), "/sigma")
}

/// docs/sen2-v0.md §4 in §4.4 order, without the stateful steps (body
/// size, security, rate, session, duplicate seq).
fn check_report(v: &Value, sensing_range_m: f64) -> Result<(), Refusal> {
    let o = obj(v, "")?;
    // Step 3: format.
    only(o, &["seneId", "seq", "tMs", "detections", "tracks"], "")?;
    sene_id(o, "")?;
    uint(o, "seq", "")?;
    let t_ms = uint(o, "tMs", "")?;
    let dets = o
        .get("detections")
        .and_then(Value::as_array)
        .ok_or_else(|| fmt("/detections".into()))?;
    for (i, d) in dets.iter().enumerate() {
        let at = format!("/detections/{i}");
        let d = obj(d, &at)?;
        only(
            d,
            &[
                "detectionId",
                "rangeM",
                "azDeg",
                "elDeg",
                "dopplerMps",
                "sigma",
            ],
            &at,
        )?;
        uint(d, "detectionId", &at)?;
        for k in ["rangeM", "azDeg", "elDeg"] {
            num(d, k, &at)?;
        }
        let has_doppler = opt_num(d, "dopplerMps", &at)?.is_some();
        sigma_format(d.get("sigma"), &format!("{at}/sigma"), Some(has_doppler))?;
    }
    let tracks = match o.get("tracks") {
        None => &[][..],
        Some(t) => t
            .as_array()
            .ok_or_else(|| fmt("/tracks".into()))?
            .as_slice(),
    };
    for (i, t) in tracks.iter().enumerate() {
        let at = format!("/tracks/{i}");
        let t = obj(t, &at)?;
        only(t, &["localTrackId", "positionEnuM", "velocityEnuMps"], &at)?;
        uint(t, "localTrackId", &at)?;
        enu(t.get("positionEnuM"), &format!("{at}/positionEnuM"))?;
        if t.contains_key("velocityEnuMps") {
            enu(t.get("velocityEnuMps"), &format!("{at}/velocityEnuMps"))?;
        }
    }
    // Step 6: detections length.
    if dets.len() > MAX_DETECTIONS {
        return Err((400, "TOO_MANY_DETECTIONS", Some("/detections".into())));
    }
    // Step 7: value ranges.
    for (i, d) in dets.iter().enumerate() {
        let at = format!("/detections/{i}");
        let d = d.as_object().unwrap();
        let f = |k: &str| d[k].as_f64().unwrap();
        if d["detectionId"].as_u64().unwrap() > 65_535 {
            return Err(range(format!("{at}/detectionId")));
        }
        if !(f("rangeM") > 0.0 && f("rangeM") <= sensing_range_m) {
            return Err(range(format!("{at}/rangeM")));
        }
        if !(-180.0..180.0).contains(&f("azDeg")) {
            return Err(range(format!("{at}/azDeg")));
        }
        if !(-90.0..=90.0).contains(&f("elDeg")) {
            return Err(range(format!("{at}/elDeg")));
        }
        if d.contains_key("dopplerMps") && f("dopplerMps").abs() > 300.0 {
            return Err(range(format!("{at}/dopplerMps")));
        }
        sigma_ranges(d["sigma"].as_object().unwrap(), &format!("{at}/sigma"))?;
    }
    if tracks.len() > MAX_TRACKS {
        return Err(range("/tracks".into()));
    }
    for (i, t) in tracks.iter().enumerate() {
        let at = format!("/tracks/{i}");
        let t = t.as_object().unwrap();
        if t["localTrackId"].as_u64().unwrap() > 65_535 {
            return Err(range(format!("{at}/localTrackId")));
        }
        let pos = enu(t.get("positionEnuM"), "")?;
        enu_within(pos, 100_000.0, &format!("{at}/positionEnuM"))?;
        if t.contains_key("velocityEnuMps") {
            let vel = enu(t.get("velocityEnuMps"), "")?;
            enu_within(vel, 300.0, &format!("{at}/velocityEnuMps"))?;
        }
    }
    // Step 8: detectionId unique within the report.
    let mut seen = HashSet::new();
    for (i, d) in dets.iter().enumerate() {
        if !seen.insert(d["detectionId"].as_u64().unwrap()) {
            return Err((
                400,
                "DUPLICATE_DETECTION_ID",
                Some(format!("/detections/{i}/detectionId")),
            ));
        }
    }
    // Step 9: clock.
    if (t_ms as i64 - NOW_MS).abs() > MAX_SKEW_MS {
        return Err((400, "CLOCK_SKEW", Some("/tMs".into())));
    }
    Ok(())
}

/// docs/sen2-v0.md §5.1 and §5.3. `tolerant` reads it as the gNB does:
/// unknown command types and unknown members inside a command are ignored.
/// Returns the known command types, in order.
fn check_directive(v: &Value, tolerant: bool) -> Vec<String> {
    let o = v.as_object().expect("directive is an object");
    let mut keys: Vec<_> = o.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["commands", "reportPeriodMs", "state"]);
    let state = o["state"].as_str().unwrap();
    assert!(state == "ACTIVE" || state == "IDLE", "state {state}");
    let period = o["reportPeriodMs"].as_u64().unwrap();
    assert!((50..=60_000).contains(&period), "reportPeriodMs {period}");
    let cmds = o["commands"].as_array().unwrap();
    assert!(cmds.len() <= 8);
    let mut known = Vec::new();
    for c in cmds {
        let c = c.as_object().unwrap();
        let ty = c["type"].as_str().unwrap();
        let (allowed, mandatory): (&[&str], &[&str]) = match ty {
            "ACTIVATE" => (&["type", "reportPeriodMs"], &["reportPeriodMs"]),
            "DEACTIVATE" => (&["type"], &[]),
            "PARAMS" => (&["type", "reportPeriodMs", "maxDetections"], &[]),
            // A gNB without demo d442s ignores a HINT, whatever it holds.
            "HINT" if tolerant => continue,
            "HINT" => (HINT_MEMBERS, HINT_MEMBERS),
            _ => {
                assert!(tolerant, "unknown command {ty} in a strict fixture");
                continue;
            }
        };
        if !tolerant {
            for k in c.keys() {
                assert!(allowed.contains(&k.as_str()), "{ty} has unknown member {k}");
            }
        }
        for k in mandatory {
            assert!(c.contains_key(*k), "{ty} lacks {k}");
        }
        if let Some(p) = c.get("reportPeriodMs") {
            assert!((50..=60_000).contains(&p.as_u64().unwrap()));
        }
        if ty == "HINT" {
            check_hint(c);
        }
        if ty == "PARAMS" {
            assert!(c.contains_key("reportPeriodMs") || c.contains_key("maxDetections"));
            if let Some(m) = c.get("maxDetections") {
                assert!((1..=64).contains(&m.as_u64().unwrap()));
            }
        }
        known.push(ty.to_string());
    }
    // The top-level state agrees with the last state-changing command.
    match known
        .iter()
        .rev()
        .find(|t| *t != "PARAMS" && *t != "HINT")
        .map(String::as_str)
    {
        Some("ACTIVATE") => assert_eq!(state, "ACTIVE"),
        Some("DEACTIVATE") => assert_eq!(state, "IDLE"),
        _ => {}
    }
    known
}

/// Every member of a `HINT` (§5.4); all are mandatory.
const HINT_MEMBERS: &[&str] = &[
    "type",
    "objectId",
    "reportSeq",
    "detectionIds",
    "nextSenE",
    "crossingInMs",
    "predictedPositionEnuM",
    "unc95M",
    "validation",
    "validationN",
];

/// A §5.4 `objectId`: a decimal u64 ≥ 1, digits only, no leading zero.
/// Digits without a leading zero that parse as a u64 are ≥ 1.
fn object_id_ok(id: &str) -> bool {
    id.bytes().all(|b| b.is_ascii_digit()) && !id.starts_with('0') && id.parse::<u64>().is_ok()
}

/// The §5.4 value rules of a `HINT`.
fn check_hint(c: &Map<String, Value>) {
    let id = c["objectId"].as_str().expect("objectId is a string");
    assert!(object_id_ok(id), "objectId {id}");
    assert!(c["reportSeq"].as_u64().is_some_and(|x| x <= MAX_JSON_INT));
    let ids = c["detectionIds"].as_array().unwrap();
    assert!((1..=MAX_DETECTIONS).contains(&ids.len()));
    assert!(ids.iter().all(|d| d.as_u64().is_some_and(|d| d <= 65_535)));
    let next = c["nextSenE"].as_object().unwrap();
    let mut keys: Vec<_> = next.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["nci", "seneId"]);
    assert!(sene_id(next, "/nextSenE").is_ok());
    let nci = next["nci"].as_str().unwrap();
    assert!(
        nci.len() == 9 && nci.chars().all(|ch| ch.is_ascii_hexdigit()),
        "nci {nci}"
    );
    let in_ms = c["crossingInMs"].as_i64().unwrap();
    assert!((-1_000..=3_000).contains(&in_ms), "crossingInMs {in_ms}");
    let p = obj(&c["predictedPositionEnuM"], "/p").unwrap();
    let mut keys: Vec<_> = p.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["e", "n", "u"]);
    assert!(p.values().all(|x| x.as_f64().is_some_and(f64::is_finite)));
    assert!(c["unc95M"]
        .as_f64()
        .is_some_and(|u| u.is_finite() && u >= 0.0));
    let v = c["validation"].as_str().unwrap();
    assert!(["PASS", "FAIL", "UNKNOWN"].contains(&v), "validation {v}");
    let n = c["validationN"].as_u64().unwrap();
    assert!(n <= 30);
    assert!(v != "PASS" || n >= 20, "a PASS rests on at least 20 epochs");
}

fn setup_range_m() -> f64 {
    load("setup-request.json")["sensingRangeM"]
        .as_f64()
        .unwrap()
}

#[test]
fn the_valid_requests_pass_every_rule_on_the_page() {
    check_setup(&load("setup-request.json")).unwrap();
    let r = setup_range_m();
    for f in [
        "report.json",
        "report-poll.json",
        "report-with-tracks.json",
        "report-after-gap.json",
    ] {
        check_report(&load(f), r).unwrap_or_else(|e| panic!("{f}: {e:?}"));
    }
    // The poll is empty; one detection carries Doppler and one does not.
    assert!(load("report-poll.json")["detections"]
        .as_array()
        .unwrap()
        .is_empty());
    let dets = load("report.json")["detections"].clone();
    let with: Vec<bool> = dets
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d.get("dopplerMps").is_some())
        .collect();
    assert_eq!(with, [true, false]);
}

#[test]
fn a_report_after_a_seq_gap_is_valid() {
    // seq advances on every POST, so a refused or lost report leaves a gap
    // (§4.1); only a repeat is refused. The gap fixture follows the
    // highest-seq valid report with a gap of at least one.
    let seq = |f: &str| load(f)["seq"].as_u64().unwrap();
    let last = ["report.json", "report-poll.json", "report-with-tracks.json"]
        .map(seq)
        .into_iter()
        .max()
        .unwrap();
    assert!(seq("report-after-gap.json") > last + 1);
    check_report(&load("report-after-gap.json"), setup_range_m()).unwrap();
}

/// §2: the bearing from north, clockwise, in [-180, 180); the elevation
/// above the e-n plane; Doppler = dr/dt, positive receding.
fn polar(sene: [f64; 3], pos: [f64; 3], vel: [f64; 3]) -> [f64; 4] {
    let d = [pos[0] - sene[0], pos[1] - sene[1], pos[2] - sene[2]];
    let r = (d[0] * d[0] + d[1] * d[1] + d[2] * d[2]).sqrt();
    let mut az = d[0].atan2(d[1]).to_degrees();
    if az >= 180.0 {
        az -= 360.0;
    }
    let el = (d[2] / r).asin().to_degrees();
    let doppler = (d[0] * vel[0] + d[1] * vel[1] + d[2] * vel[2]) / r;
    [r, az, el, doppler]
}

fn xyz(v: &Value) -> [f64; 3] {
    ["e", "n", "u"].map(|k| v[k].as_f64().unwrap())
}

#[test]
fn the_conventions_fixture_pins_the_bearing_elevation_and_doppler_signs() {
    let c = load("conventions/polar-doppler.json");
    let sene = xyz(&c["senePositionEnuM"]);
    assert_eq!(sene, xyz(&load("setup-request.json")["positionEnuM"]));
    let cases = c["cases"].as_array().unwrap();
    let mut seen = (false, false, false);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let got = polar(
            sene,
            xyz(&case["positionEnuM"]),
            xyz(&case["velocityEnuMps"]),
        );
        let e = &case["expected"];
        let want = ["rangeM", "azDeg", "elDeg", "dopplerMps"].map(|k| e[k].as_f64().unwrap());
        for (g, w) in got.iter().zip(want) {
            assert!((g - w).abs() < 1e-6, "{name}: got {got:?}, want {want:?}");
        }
        // The page's polar -> ENU formula inverts the measurement.
        let (r, az, el) = (want[0], want[1].to_radians(), want[2].to_radians());
        let back = [
            sene[0] + r * el.cos() * az.sin(),
            sene[1] + r * el.cos() * az.cos(),
            sene[2] + r * el.sin(),
        ];
        for (b, p) in back.iter().zip(xyz(&case["positionEnuM"])) {
            assert!((b - p).abs() < 1e-6, "{name}: polar -> ENU gives {back:?}");
        }
        assert!((-180.0..180.0).contains(&want[1]), "{name}: azDeg range");
        seen.0 |= want[3] > 0.0;
        seen.1 |= want[3] < 0.0;
        seen.2 |= want[1] == -180.0;
    }
    assert_eq!(seen, (true, true, true), "receding, approaching, due south");
}

#[test]
fn the_directives_are_well_formed_and_the_gnb_ignores_what_it_does_not_know() {
    let strict = [
        ("setup-response-idle.json", vec![]),
        ("setup-response-restart-active.json", vec!["ACTIVATE"]),
        ("directive-activate.json", vec!["ACTIVATE"]),
        ("directive-deactivate.json", vec!["DEACTIVATE"]),
        ("directive-params.json", vec!["PARAMS"]),
        ("directive-hint.json", vec!["HINT"]),
    ];
    for (f, want) in strict {
        assert_eq!(check_directive(&load(f), false), want, "{f}");
    }
    // HINT and a future command type are skipped; a future member inside a
    // known command does not stop the gNB from applying it.
    let v = load("directive-unknown-commands.json");
    assert_eq!(check_directive(&v, true), ["ACTIVATE"]);
    let types: Vec<_> = v["commands"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["type"].as_str().unwrap())
        .collect();
    assert!(types.contains(&"HINT"), "the fixture must exercise HINT");
}

#[test]
fn each_invalid_request_fails_for_exactly_the_reason_its_manifest_gives() {
    let manifest = load("invalid/manifest.json");
    let cases = manifest["cases"].as_object().unwrap();
    let mut files = json_files(&dir().join("invalid"));
    files.remove("manifest.json");
    let listed: BTreeSet<String> = cases.keys().cloned().collect();
    assert_eq!(
        files, listed,
        "the manifest must name every invalid fixture"
    );

    let r = setup_range_m();
    for (name, want) in cases {
        let want_status = want["status"].as_u64().unwrap() as u16;
        let want_cause = want["cause"].as_str().unwrap();
        let want_param = want["param"].as_str().map(str::to_string);
        let text = std::fs::read_to_string(dir().join("invalid").join(name)).unwrap();
        let got = match serde_json::from_str::<Value>(&text) {
            Err(_) => (400, "INVALID_MSG_FORMAT", None),
            Ok(v) => match want["endpoint"].as_str().unwrap() {
                "/sen2/v0/setup" => check_setup(&v),
                "/sen2/v0/reports" => check_report(&v, r),
                e => panic!("{name}: unknown endpoint {e}"),
            }
            .expect_err(name),
        };
        assert_eq!(
            got,
            (want_status, cause_ref(want_cause), want_param),
            "{name}"
        );
    }
}

/// Map a manifest cause onto the reference check's static strings, failing
/// on a cause the page does not define.
fn cause_ref(c: &str) -> &'static str {
    CAUSES
        .iter()
        .find(|(_, k)| *k == c)
        .unwrap_or_else(|| panic!("cause {c} is not on the page"))
        .1
}

/// docs/sen2-v0.md §6, without the security policy's own causes.
const CAUSES: [(u16, &str); 11] = [
    (400, "INVALID_MSG_FORMAT"),
    (400, "VALUE_OUT_OF_RANGE"),
    (400, "TOO_MANY_DETECTIONS"),
    (400, "DUPLICATE_DETECTION_ID"),
    (400, "CLOCK_SKEW"),
    (400, "DUPLICATE_SEQ"),
    (403, "SENE_NOT_ALLOWED"),
    (409, "SETUP_REQUIRED"),
    (413, "MAX_JSON_SIZE_EXCEEDED"),
    (429, "REPORT_RATE_EXCEEDED"),
    (500, "INSUFFICIENT_RESOURCES"),
];

#[test]
fn there_is_one_error_fixture_per_cause_and_each_is_problem_details() {
    let errors: BTreeSet<String> = json_files(&dir())
        .into_iter()
        .filter(|n| n.starts_with("error-"))
        .collect();
    let want: BTreeSet<String> = CAUSES
        .iter()
        .map(|(s, c)| format!("error-{s}-{}.json", c.to_lowercase().replace('_', "-")))
        .collect();
    assert_eq!(errors, want);
    for (status, cause) in CAUSES {
        let f = format!(
            "error-{status}-{}.json",
            cause.to_lowercase().replace('_', "-")
        );
        let v = load(&f);
        assert_eq!(v["status"].as_u64(), Some(u64::from(status)), "{f}");
        assert_eq!(v["cause"].as_str(), Some(cause), "{f}");
        for k in ["title", "detail"] {
            assert!(v[k].as_str().is_some_and(|s| !s.is_empty()), "{f}: {k}");
        }
        if let Some(ps) = v.get("invalidParams") {
            for p in ps.as_array().unwrap() {
                assert!(p["param"].as_str().unwrap().starts_with('/'), "{f}");
            }
        }
    }
}

#[test]
fn the_not_json_fixture_really_is_not_json_and_the_rest_are() {
    for sub in ["", "invalid", "conventions"] {
        for f in json_files(&dir().join(sub)) {
            let text = std::fs::read_to_string(dir().join(sub).join(&f)).unwrap();
            let parsed = serde_json::from_str::<Value>(&text).is_ok();
            assert_eq!(parsed, f != "report-not-json-nan.json", "{sub}/{f}");
        }
    }
}

#[test]
fn every_json_example_on_the_page_is_a_fixture() {
    let page = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../docs/sen2-v0.md");
    let page = std::fs::read_to_string(&page).unwrap();
    let fixtures: Vec<Value> = json_files(&dir()).iter().map(|f| load(f)).collect();
    let mut blocks = 0;
    for block in page.split("```json\n").skip(1) {
        let body = block.split("\n```").next().unwrap();
        let v: Value = serde_json::from_str(body).unwrap_or_else(|e| panic!("{e}: {body}"));
        assert!(
            fixtures.contains(&v),
            "a page example matches no fixture: {body}"
        );
        blocks += 1;
    }
    assert_eq!(
        blocks, 5,
        "setup, directive, report, HINT and error examples"
    );
}

/// A HINT's `objectId` is a decimal string (§5.4): the integer form, which
/// an earlier draft used, fails a strict check.
#[test]
#[should_panic(expected = "objectId is a string")]
fn a_hint_with_an_integer_object_id_is_rejected() {
    let mut v = load("directive-hint.json");
    v["commands"][0]["objectId"] = serde_json::json!(42);
    check_directive(&v, false);
}

/// The string forms §5.4 allows, and the ones it does not.
#[test]
fn the_hint_object_id_is_a_decimal_u64_from_one() {
    for ok in ["1", "42", "18446744073709551615"] {
        assert!(object_id_ok(ok), "{ok}");
    }
    for bad in [
        "",
        "0",
        "042",
        "+42",
        "-1",
        " 42",
        "4 2",
        "4.2",
        "0x2a",
        "18446744073709551616",
    ] {
        assert!(!object_id_ok(bad), "{bad}");
    }
}
