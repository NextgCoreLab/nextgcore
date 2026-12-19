//! The stateless checks of a SEN2 request (`docs/sen2-v0.md` §3.1, §4.1-§4.3),
//! split along the §4.4 validation order so that [`crate::sen2`] can put its
//! stateful steps (rate, session, `seq`) between them:
//!
//! - setup: [`parse_setup`] is step 3 (format); [`Setup::check_ranges`] is the
//!   value-range step after the allow-list;
//! - report: [`parse_report`] is step 3; [`Report::check`] is steps 6-9
//!   (detections length, value ranges, `detectionId` uniqueness, clock), after
//!   the session step, since the range check needs the session's
//!   `sensingRangeM`.
//!
//! The first failure decides the answer, and its JSON pointer is the first
//! offending member in document order, as the fixture manifest pins
//! (`tests/fixtures/sen2-v0/invalid/manifest.json`).

use serde_json::{Map, Value};
use std::collections::HashSet;

/// The largest integer a JSON number carries exactly (2^53 - 1).
pub const MAX_JSON_INT: u64 = (1 << 53) - 1;
/// §4.1: detections per report.
pub const MAX_DETECTIONS: usize = 64;
/// §4.3: tracks per report.
pub const MAX_TRACKS: usize = 64;
/// §4.1: |`tMs` - senfd's clock| at most this.
pub const MAX_SKEW_MS: u64 = 5_000;
/// §4.2, §4.3: `detectionId` and `localTrackId` range.
const MAX_ID: u64 = 65_535;
/// §3.1, §4.3: |e|, |n|, |u| of a position.
const MAX_POSITION_M: f64 = 100_000.0;
/// §4.3: |e|, |n|, |u| of a velocity.
const MAX_VELOCITY_MPS: f64 = 300.0;
/// §3.1: `sensingRangeM` is in (0, this].
const MAX_SENSING_RANGE_M: f64 = 10_000.0;
/// §4.2: |`dopplerMps`| at most this.
const MAX_DOPPLER_MPS: f64 = 300.0;
/// §4.2: each sigma member is in (0, cap].
const SIGMA_CAPS: [(&str, f64); 4] = [
    ("rangeM", 1_000.0),
    ("azDeg", 90.0),
    ("elDeg", 90.0),
    ("dopplerMps", 100.0),
];

/// A refused SEN2 request: the `ProblemDetails` status and cause, and the JSON
/// pointer of the offending member with its `reason` (`None` when the body is
/// not JSON or the refusal names no member). `detail` and `reason` are human
/// text (§6).
#[derive(Debug, Clone, PartialEq)]
pub struct Refusal {
    pub status: u16,
    pub cause: &'static str,
    pub param: Option<(String, &'static str)>,
    pub detail: String,
}

impl Refusal {
    pub fn new(status: u16, cause: &'static str, detail: impl Into<String>) -> Self {
        Self {
            status,
            cause,
            param: None,
            detail: detail.into(),
        }
    }

    pub fn at(
        status: u16,
        cause: &'static str,
        (param, reason): (String, &'static str),
        detail: String,
    ) -> Self {
        Self {
            status,
            cause,
            param: Some((param, reason)),
            detail,
        }
    }
}

/// Step 3: a member missing, of the wrong type or malformed.
fn fmt(param: String) -> Refusal {
    let detail = format!("{param} is missing, of the wrong type or malformed");
    Refusal::at(400, "INVALID_MSG_FORMAT", (param, "invalid"), detail)
}

/// Step 7: a value outside its range.
fn range(param: String) -> Refusal {
    let detail = format!("{param} is out of range");
    Refusal::at(400, "VALUE_OUT_OF_RANGE", (param, "out of range"), detail)
}

/// The members of `o` must be a subset of `allowed`.
fn only(o: &Map<String, Value>, allowed: &[&str], at: &str) -> Result<(), Refusal> {
    match o.keys().find(|k| !allowed.contains(&k.as_str())) {
        Some(k) => {
            let param = format!("{at}/{k}");
            let detail = format!("unknown member {param}");
            Err(Refusal::at(
                400,
                "INVALID_MSG_FORMAT",
                (param, "unknown member"),
                detail,
            ))
        }
        None => Ok(()),
    }
}

fn obj<'a>(v: Option<&'a Value>, at: &str) -> Result<&'a Map<String, Value>, Refusal> {
    v.and_then(Value::as_object)
        .ok_or_else(|| fmt(at.to_string()))
}

fn num(o: &Map<String, Value>, k: &str, at: &str) -> Result<f64, Refusal> {
    o.get(k)
        .and_then(Value::as_f64)
        .ok_or_else(|| fmt(format!("{at}/{k}")))
}

fn opt_num(o: &Map<String, Value>, k: &str, at: &str) -> Result<Option<f64>, Refusal> {
    match o.get(k) {
        None => Ok(None),
        Some(v) => v.as_f64().map(Some).ok_or_else(|| fmt(format!("{at}/{k}"))),
    }
}

/// A non-negative JSON integer that a JSON number carries exactly.
fn uint(o: &Map<String, Value>, k: &str, at: &str) -> Result<u64, Refusal> {
    o.get(k)
        .and_then(Value::as_u64)
        .filter(|n| *n <= MAX_JSON_INT)
        .ok_or_else(|| fmt(format!("{at}/{k}")))
}

/// §3.1: 1-64 characters from `[A-Za-z0-9._-]`.
pub fn is_sene_id(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

fn sene_id(o: &Map<String, Value>) -> Result<&str, Refusal> {
    o.get("seneId")
        .and_then(Value::as_str)
        .filter(|s| is_sene_id(s))
        .ok_or_else(|| fmt("/seneId".into()))
}

/// `{e, n, u}` in format.
fn enu(v: Option<&Value>, at: &str) -> Result<[f64; 3], Refusal> {
    let o = obj(v, at)?;
    only(o, &["e", "n", "u"], at)?;
    Ok([num(o, "e", at)?, num(o, "n", at)?, num(o, "u", at)?])
}

fn enu_within(xs: [f64; 3], max: f64, at: &str) -> Result<(), Refusal> {
    for (x, k) in xs.iter().zip(["e", "n", "u"]) {
        if x.is_nan() || x.abs() > max {
            return Err(range(format!("{at}/{k}")));
        }
    }
    Ok(())
}

/// A sigma block in format: `rangeM`, `azDeg`, `elDeg`, and `dopplerMps` if
/// and only if `doppler` (`None`: optional, as in the setup's nominal sigma).
fn sigma_format<'a>(
    v: Option<&'a Value>,
    at: &str,
    doppler: Option<bool>,
) -> Result<&'a Map<String, Value>, Refusal> {
    let o = obj(v, at)?;
    only(o, &["rangeM", "azDeg", "elDeg", "dopplerMps"], at)?;
    for k in ["rangeM", "azDeg", "elDeg"] {
        num(o, k, at)?;
    }
    let has = opt_num(o, "dopplerMps", at)?.is_some();
    if doppler.is_some_and(|d| d != has) {
        return Err(fmt(format!("{at}/dopplerMps")));
    }
    Ok(o)
}

fn sigma_ranges(o: &Map<String, Value>, at: &str) -> Result<(), Refusal> {
    for (k, cap) in SIGMA_CAPS {
        if let Some(x) = o.get(k).and_then(Value::as_f64) {
            if !(x > 0.0 && x <= cap) {
                return Err(range(format!("{at}/{k}")));
            }
        }
    }
    Ok(())
}

/// A setup in format (§3.1).
#[derive(Debug)]
pub struct Setup<'a> {
    pub sene_id: &'a str,
    pub nci: &'a str,
    pub position_enu_m: [f64; 3],
    pub sensing_range_m: f64,
    sigma: &'a Map<String, Value>,
}

/// Step 3 of a setup: format, patterns and unknown members.
pub fn parse_setup(v: &Value) -> Result<Setup<'_>, Refusal> {
    let o = obj(Some(v), "")?;
    only(
        o,
        &["seneId", "nci", "positionEnuM", "sensingRangeM", "sigma"],
        "",
    )?;
    let sene_id = sene_id(o)?;
    let nci = o
        .get("nci")
        .and_then(Value::as_str)
        .filter(|s| s.len() == 9 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| fmt("/nci".into()))?;
    let position_enu_m = enu(o.get("positionEnuM"), "/positionEnuM")?;
    let sensing_range_m = num(o, "sensingRangeM", "")?;
    let sigma = sigma_format(o.get("sigma"), "/sigma", None)?;
    Ok(Setup {
        sene_id,
        nci,
        position_enu_m,
        sensing_range_m,
        sigma,
    })
}

impl Setup<'_> {
    /// The value ranges of §3.1, in member order.
    pub fn check_ranges(&self) -> Result<(), Refusal> {
        enu_within(self.position_enu_m, MAX_POSITION_M, "/positionEnuM")?;
        let r = self.sensing_range_m;
        if !(r > 0.0 && r <= MAX_SENSING_RANGE_M) {
            return Err(range("/sensingRangeM".into()));
        }
        sigma_ranges(self.sigma, "/sigma")
    }
}

/// A report in format (§4.1).
#[derive(Debug)]
pub struct Report<'a> {
    pub sene_id: &'a str,
    pub seq: u64,
    pub t_ms: u64,
    pub detections: &'a [Value],
    pub tracks: &'a [Value],
}

/// Step 3 of a report: format, conditional members and unknown members.
pub fn parse_report(v: &Value) -> Result<Report<'_>, Refusal> {
    let o = obj(Some(v), "")?;
    only(o, &["seneId", "seq", "tMs", "detections", "tracks"], "")?;
    let sene_id = sene_id(o)?;
    let seq = uint(o, "seq", "")?;
    let t_ms = uint(o, "tMs", "")?;
    let detections = o
        .get("detections")
        .and_then(Value::as_array)
        .ok_or_else(|| fmt("/detections".into()))?;
    for (i, d) in detections.iter().enumerate() {
        let at = format!("/detections/{i}");
        let d = obj(Some(d), &at)?;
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
        let t = obj(Some(t), &at)?;
        only(t, &["localTrackId", "positionEnuM", "velocityEnuMps"], &at)?;
        uint(t, "localTrackId", &at)?;
        enu(t.get("positionEnuM"), &format!("{at}/positionEnuM"))?;
        if t.contains_key("velocityEnuMps") {
            enu(t.get("velocityEnuMps"), &format!("{at}/velocityEnuMps"))?;
        }
    }
    Ok(Report {
        sene_id,
        seq,
        t_ms,
        detections,
        tracks,
    })
}

/// A member [`parse_report`] has checked is a number; NaN otherwise, which
/// every range check refuses.
fn f(o: &Map<String, Value>, k: &str) -> f64 {
    o.get(k).and_then(Value::as_f64).unwrap_or(f64::NAN)
}

fn id(o: &Map<String, Value>, k: &str) -> u64 {
    o.get(k).and_then(Value::as_u64).unwrap_or(u64::MAX)
}

impl Report<'_> {
    /// The detections as the tracker takes them; call after [`Self::check`].
    pub fn tracker_detections(&self) -> Vec<crate::tracker::Detection> {
        let empty = Map::new();
        self.detections
            .iter()
            .map(|d| {
                let d = d.as_object().unwrap_or(&empty);
                let s = d.get("sigma").and_then(Value::as_object).unwrap_or(&empty);
                crate::tracker::Detection {
                    range_m: f(d, "rangeM"),
                    az_deg: f(d, "azDeg"),
                    el_deg: f(d, "elDeg"),
                    doppler_mps: d.get("dopplerMps").and_then(Value::as_f64),
                    sigma: crate::tracker::Sigma {
                        range_m: f(s, "rangeM"),
                        az_deg: f(s, "azDeg"),
                        el_deg: f(s, "elDeg"),
                        doppler_mps: s.get("dopplerMps").and_then(Value::as_f64),
                    },
                }
            })
            .collect()
    }

    /// Steps 6-9 of §4.4: the detections length, the value ranges (`rangeM`
    /// against the session's `sensing_range_m`), `detectionId` uniqueness and
    /// the clock (`now_ms`, senfd's).
    pub fn check(&self, sensing_range_m: f64, now_ms: i64) -> Result<(), Refusal> {
        // parse_report has checked that these are objects; an empty one in
        // their place fails every check below rather than panicking.
        let empty = Map::new();
        // Step 6.
        if self.detections.len() > MAX_DETECTIONS {
            return Err(Refusal::at(
                400,
                "TOO_MANY_DETECTIONS",
                ("/detections".into(), "more than 64 items"),
                format!(
                    "{} detections, at most {MAX_DETECTIONS}",
                    self.detections.len()
                ),
            ));
        }
        // Step 7: detections, then tracks.
        for (i, d) in self.detections.iter().enumerate() {
            let at = format!("/detections/{i}");
            let d = d.as_object().unwrap_or(&empty);
            if id(d, "detectionId") > MAX_ID {
                return Err(range(format!("{at}/detectionId")));
            }
            let r = f(d, "rangeM");
            if !(r > 0.0 && r <= sensing_range_m) {
                return Err(range(format!("{at}/rangeM")));
            }
            if !(-180.0..180.0).contains(&f(d, "azDeg")) {
                return Err(range(format!("{at}/azDeg")));
            }
            if !(-90.0..=90.0).contains(&f(d, "elDeg")) {
                return Err(range(format!("{at}/elDeg")));
            }
            let doppler = f(d, "dopplerMps");
            if d.contains_key("dopplerMps") && (doppler.is_nan() || doppler.abs() > MAX_DOPPLER_MPS)
            {
                return Err(range(format!("{at}/dopplerMps")));
            }
            let sigma = d.get("sigma").and_then(Value::as_object).unwrap_or(&empty);
            sigma_ranges(sigma, &format!("{at}/sigma"))?;
        }
        if self.tracks.len() > MAX_TRACKS {
            return Err(range("/tracks".into()));
        }
        for (i, t) in self.tracks.iter().enumerate() {
            let at = format!("/tracks/{i}");
            let t = t.as_object().unwrap_or(&empty);
            if id(t, "localTrackId") > MAX_ID {
                return Err(range(format!("{at}/localTrackId")));
            }
            let pos = enu(t.get("positionEnuM"), &at)?;
            enu_within(pos, MAX_POSITION_M, &format!("{at}/positionEnuM"))?;
            if t.contains_key("velocityEnuMps") {
                let vel = enu(t.get("velocityEnuMps"), &at)?;
                enu_within(vel, MAX_VELOCITY_MPS, &format!("{at}/velocityEnuMps"))?;
            }
        }
        // Step 8.
        let mut seen = HashSet::with_capacity(self.detections.len());
        for (i, d) in self.detections.iter().enumerate() {
            let d = d.as_object().unwrap_or(&empty);
            if !seen.insert(id(d, "detectionId")) {
                let param = format!("/detections/{i}/detectionId");
                let detail = format!("detectionId {} appears twice", id(d, "detectionId"));
                return Err(Refusal::at(
                    400,
                    "DUPLICATE_DETECTION_ID",
                    (param, "duplicate"),
                    detail,
                ));
            }
        }
        // Step 9.
        let skew = i64::try_from(self.t_ms)
            .unwrap_or(i64::MAX)
            .saturating_sub(now_ms)
            .unsigned_abs();
        if skew > MAX_SKEW_MS {
            return Err(Refusal::at(
                400,
                "CLOCK_SKEW",
                ("/tMs".into(), "clock skew"),
                format!("tMs is {skew} ms from the SenF clock, at most {MAX_SKEW_MS}"),
            ));
        }
        Ok(())
    }
}
