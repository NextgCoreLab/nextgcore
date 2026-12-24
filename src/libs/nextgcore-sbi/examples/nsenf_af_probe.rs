//! The sensing demo's AF (nextgsim#469 C6, Act 1): subscribe to
//! Nsenf_SensingService on a live SENF, record every Notify it sends, and feed
//! it the drone's simulated ground truth as assistance data.
//!
//! # What it does
//!
//! 1. Finds SENF: through the NRF (`--nrf`, TS 29.510 discovery of nfType
//!    `SENF` with service `nsenf-sensing`), or at `--senf` directly.
//! 2. With `--oauth2-key`, gets a Client Credentials token as an AF for the
//!    `nsenf-sensing` scope and sends it on every SENF request.
//! 3. Subscribes twice (TS 23.137 §7.3.2.2), both with `afId`,
//!    `notificationTargetAddress`, `notificationCorrelationId` and
//!    `sensingTimeWindow`:
//!    - **S-P**: `OBJECT_TRACKING`, `PERIODIC` every `--period-ms`, over
//!      `--target-area`;
//!    - **S-E** (with `--event-area`): `EVENT_TRIGGERED` on
//!      `OBJECT_ENTERING_AREA` and `OBJECT_LEAVING_AREA` of that area, named
//!      [`EVENT_AREA_NAME`] for senfd's log.
//! 4. Answers each Notify (§7.3.2.4) and writes it to `af-notifies.jsonl`:
//!    204 for one that names a live subscription, 400 for anything else.
//! 5. With `--truth`, reads the UE's `sim_truth_log` as it grows and POSTs
//!    it to the S-P subscription's assistance resource, once a second.
//!    A POST answered 404 with cause `SUBSCRIPTION_NOT_FOUND` means SENF has
//!    lost the subscriptions (senfd keeps them in memory, so a restart loses
//!    them): the probe re-creates them (`Resubscriber`, nextgcore#2543).
//!    Without `--truth` nothing probes them, and a loss goes unnoticed (Nsenf
//!    has no GET on a subscription).
//! 6. Ends when every subscription has been terminated (the sensing time
//!    window ended), or on SIGINT/SIGTERM after deleting the live ones.
//!
//! **It judges nothing.** Ghost objects, flapping events and empty reports are
//! recorded as they arrive; the demo's scorer decides what they mean.
//!
//! **Non-normative.** No Stage 3 defines Nsenf. The bodies are senfd's own
//! (`nextgcore-senfd` `subscription.rs`, `nsenf.rs`); the assistance resource
//! is the demo's validation side channel (plan §5 step 8).
//!
//! # The geofence policy (nextgsim#798)
//!
//! Only with `--geofence-pcf`: when the drone's object enters the event area, the
//! probe creates an Npcf_PolicyAuthorization application session (TS 29.514) on the
//! UE's PDU session, and deletes it when the drone leaves or its track is lost for
//! `--geofence-hold-s`. [`geofence`] has the rules and [`enforcer`] the requests.
//! Without the flag nothing of it runs.
//!
//! # Usage and exit status
//!
//! `nsenf_af_probe --help` prints both ([`USAGE`]). In short: 0 when every
//! subscription terminated (or on a signal, after deleting the live ones), 2
//! for a usage error, 3 when SENF refused a Subscribe, 4 when SENF or a token
//! cannot be had, 5 when no termination arrived by the window end plus
//! `--grace-s`, and 6 when an app session of the geofence policy was left behind.

use nextgcore_sbi::client::{SbiClient, SbiClientConfig};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::oauth::OAuth2Client;
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use nextgcore_sbi::types::NfType;
use serde_json::{json, Value};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, watch};

#[path = "nsenf_af_probe/enforcer.rs"]
mod enforcer;
#[cfg(test)]
#[path = "nsenf_af_probe/enforcer_tests.rs"]
mod enforcer_tests;
#[path = "nsenf_af_probe/geofence.rs"]
mod geofence;

/// The Nsenf subscription collection (senfd `nsenf::COLLECTION`).
const COLLECTION: &str = "/nsenf-sensing/v1/subscriptions";
/// The S-E area's `areaName` (senfd `subscription.rs`, non-normative): the
/// demo's no-fly area, named in senfd's `SENF event=` log line.
const EVENT_AREA_NAME: &str = "no-fly";
/// The Nsenf service name and OAuth2 scope.
const NSENF_SERVICE: &str = "nsenf-sensing";
/// The PCF's service name and OAuth2 scope for `--geofence-pcf`.
const PA_SERVICE: &str = "npcf-policyauthorization";
/// The most truth points in one assistance POST (C5a2's cap).
const MAX_TRUTH_PER_POST: usize = 1000;
/// How often the assistance feed reads the truth log and POSTs.
const ASSISTANCE_PERIOD: Duration = Duration::from_secs(1);
/// At most one WARN about failed assistance POSTs per this interval.
const WARN_INTERVAL: Duration = Duration::from_secs(10);
/// The longest raw Notify text kept in a `rejected` record.
const MAX_RAW_KEPT: usize = 4096;
/// The cause SENF answers for a subscription it does not hold (senfd
/// `nsenf.rs`). Only this cause means the subscription was lost: SENF's
/// generic 404 for an unknown resource is `RESOURCE_NOT_FOUND`.
const SUBSCRIPTION_NOT_FOUND: &str = "SUBSCRIPTION_NOT_FOUND";
/// The most re-subscribe attempts in one run.
const MAX_RESUBSCRIBES: u32 = 3;
/// How long a lost subscription is left before it is re-created, so that a
/// termination already on its way lands first.
const RESUBSCRIBE_SETTLE: Duration = Duration::from_secs(2);
/// After attempt k, no attempt for this times 2^(k-1).
const RESUBSCRIBE_BACKOFF: Duration = Duration::from_secs(2);
/// No re-subscribe this close to the window end: SENF refuses a window whose
/// end has passed, and the terminations are due.
const RESUBSCRIBE_END_MARGIN_MS: u64 = 1000;

/// `--help`: the flags and every exit status.
const USAGE: &str = "\
usage: nsenf_af_probe (--nrf <http://host:port> | --senf <http://host:port>) --af-id <id>
    --notify-bind <ip:port> --notify-base <http://host:port>
    --target-area <json|@file> [--event-area <json|@file>]
    (--window-s <n> | --window-start <rfc3339> --window-end <rfc3339>)
    --out-dir <dir> [--truth <truth.jsonl> [--truth-offset-m <m>]] [--period-ms <ms>]
    [--oauth2-key <pem> --instance-id <uuid>] [--wait-s <s>] [--grace-s <s>] [--verbose]
    [--geofence-pcf <http://host:port> --geofence-ue-ipv4 <addr|@file>
     --geofence-origin <lat,lon> [--geofence-af-app-id <id>] [--geofence-hold-s <3-60>]
     [--geofence-gate-m <1-100>]]

exit status:
  0  every subscription terminated, or a signal after deleting the live ones
  2  a usage error
  3  SENF refused a Subscribe (the AF: SUBSCRIBE REFUSED line names the cause);
     any subscription it had accepted is deleted first
  4  SENF not found or not reachable, or no token
  5  no termination Notify by the window end plus --grace-s; the live
     subscriptions are deleted first
  6  --geofence-pcf: the run would end 0, but an app session could not be deleted

With --truth, an assistance POST answered 404 SUBSCRIPTION_NOT_FOUND (SENF
lost the subscriptions, e.g. on a restart) re-creates every live one with
the same window, at most 3 times a run, never at or after the window end.

With --geofence-pcf (needs --event-area and --truth) the drone entering the event
area gets a PolicyAuthorization app session with --geofence-af-app-id (default
d442f-no-fly), deleted when the drone leaves, or when no report has listed it for
--geofence-hold-s (default 10): this fails open. Which object is the drone comes
from --truth, within --geofence-gate-m (default 10): a demo aid, non-normative.
";

const EXIT_OK: i32 = 0;
const EXIT_USAGE: i32 = 2;
const EXIT_REFUSED: i32 = 3;
const EXIT_UNREACHABLE: i32 = 4;
const EXIT_NO_TERMINATION: i32 = 5;
const EXIT_APP_SESSION_LEFT: i32 = 6;

// ---------------------------------------------------------------------------
// The agreed shapes. Each lives in one function, so a change is one edit.
// ---------------------------------------------------------------------------

/// One line of the UE's `sim_truth_log` (nextgsim#469 S1, `sim_truth.rs`):
/// `{"t_ms":<Unix-epoch ms>,"x":..,"y":..,"z":..}`, metres, with decimals
/// when the position is between whole ones (nextgcore#2582).
#[derive(Debug, Clone, Copy, PartialEq)]
struct TruthPoint {
    t_ms: u64,
    x: f64,
    y: f64,
    z: f64,
}

/// Parse one complete truth line; `None` for anything else.
fn parse_truth_line(line: &str) -> Option<TruthPoint> {
    let v: Value = serde_json::from_str(line.trim()).ok()?;
    Some(TruthPoint {
        t_ms: v.get("t_ms")?.as_u64()?,
        x: v.get("x")?.as_f64()?,
        y: v.get("y")?.as_f64()?,
        z: v.get("z")?.as_f64()?,
    })
}

/// The simulator position in the deployment's ENU frame (docs/sen2-v0.md
/// l.72): east = x, north = y, up = z, same origin, no rotation.
///
/// The nextgsim#469 frame agreement (2026-12-18, recorded in the S2a spec
/// note `sensing-469-s2-gnb-sene.md` §7 "Frame"): the deployment ENU frame is
/// the simulator frame, and its origin is the simulator origin. The gNB SenE
/// computes its detections in sim axes, checked against
/// `conventions/polar-doppler.json`. With d442a on, gNB start-up fails unless
/// its `sen2.position_enu_m` equals its `sim_position` (S2b). So the truth
/// maps across unchanged.
///
/// `offset_e_m` is the `--truth-offset-m` control (nextgsim#451 §7.6): every
/// point moves that many metres east, so the validation verdict must FAIL
/// while the track, which never sees the truth, stays the same. Without it the
/// point goes out unchanged.
fn truth_enu(p: &TruthPoint, offset_e_m: Option<f64>) -> Value {
    match offset_e_m {
        None => json!({"e": p.x, "n": p.y, "u": p.z}),
        Some(m) => json!({"e": p.x + m, "n": p.y, "u": p.z}),
    }
}

/// One assistance entry (C5a2).
///
/// **The assistance shape is pinned** (fixed for demo d442a; C5a2
/// matches it). It is `POST {apiRoot}/nsenf-sensing/v1/subscriptions/{S-P
/// id}/assistance` with `{"truth":[{"tMs":<u64>,"positionEnuM":{"e","n","u"}}]}`,
/// using the SEN2 position object (docs/sen2-v0.md l.107). The rules:
/// - success is 204;
/// - 1-1000 entries per POST;
/// - `tMs` ascending;
/// - over the bound, 500 `INSUFFICIENT_RESOURCES`;
/// - owner only, else 403 `NOT_SUBSCRIPTION_OWNER`.
///
/// Every non-2xx answer drops that batch, counted and not retried.
fn assistance_entry(p: &TruthPoint, offset_e_m: Option<f64>) -> Value {
    json!({"tMs": p.t_ms, "positionEnuM": truth_enu(p, offset_e_m)})
}

/// One assistance POST body (C5a2).
fn assistance_body(points: &[TruthPoint], offset_e_m: Option<f64>) -> Value {
    json!({"truth": points
        .iter()
        .map(|p| assistance_entry(p, offset_e_m))
        .collect::<Vec<_>>()})
}

/// The assistance resource of subscription `id` (C5a2).
fn assistance_path(id: &str) -> String {
    format!("{COLLECTION}/{id}/assistance")
}

/// Which of the AF's two subscriptions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Periodic,
    Event,
}

impl Role {
    fn label(self) -> &'static str {
        match self {
            Self::Periodic => "periodic",
            Self::Event => "event",
        }
    }
    /// The notification path under `--notify-base`.
    fn notify_path(self) -> &'static str {
        match self {
            Self::Periodic => "/s-p",
            Self::Event => "/s-e",
        }
    }
}

/// The Subscribe body (senfd `subscription::parse`).
fn subscription_body(
    role: Role,
    cfg: &Config,
    correlation_id: &str,
    window_s: (i64, i64),
) -> Value {
    let mut body = json!({
        "afId": cfg.af_id,
        "notificationTargetAddress": format!("{}{}", cfg.notify_base, role.notify_path()),
        "notificationCorrelationId": correlation_id,
        "sensingType": "OBJECT_TRACKING",
        "targetSensingArea": cfg.target_area,
        "sensingTimeWindow": {
            "start": nextgcore_sbi::datetime::epoch_to_rfc3339_signed(window_s.0),
            "end": nextgcore_sbi::datetime::epoch_to_rfc3339_signed(window_s.1),
        },
    });
    body["reportingMode"] = match role {
        Role::Periodic => json!({"type": "PERIODIC", "periodMs": cfg.period_ms}),
        Role::Event => {
            let area = cfg.event_area.clone().unwrap_or(Value::Null);
            json!({
                "type": "EVENT_TRIGGERED",
                "eventConditions": [
                    {"type": "OBJECT_ENTERING_AREA", "area": area, "areaName": EVENT_AREA_NAME},
                    {"type": "OBJECT_LEAVING_AREA", "area": area, "areaName": EVENT_AREA_NAME},
                ],
            })
        }
    };
    body
}

/// What a Notify is (senfd `nsenf.rs`). A report has `reportId` (from 0 per
/// subscription) and `objects`. An S-E event has `reportId` and
/// `event: {type, objectId, eventTime}`. A termination has `terminationCause`
/// (`SENSING_TIME_WINDOW_ENDED`). senfd counts any 2xx as delivered.
#[derive(Debug, Clone, PartialEq)]
enum NotifyKind {
    /// A result: `reportId` and `objects`.
    Report,
    /// An S-E area event: `ENTERING` or `LEAVING`, and the objectId.
    Event {
        direction: &'static str,
        object: String,
    },
    /// The end of the subscription: `terminationCause`.
    Termination { cause: String },
}

/// Read an S-E Notify's event (senfd `nsenf.rs`, nextgsim#469 C5b2b):
/// `event.type` and `event.objectId`, a decimal string as in an S-P report's
/// `objects[]`, and an `eventTime` string, which the probe records but does not
/// read. `None` if any is missing or of another shape.
fn event_of(body: &Value) -> Option<(&'static str, String)> {
    let event = body.get("event")?;
    let direction = match event.get("type")?.as_str()? {
        "OBJECT_ENTERING_AREA" => "ENTERING",
        "OBJECT_LEAVING_AREA" => "LEAVING",
        _ => return None,
    };
    event.get("eventTime")?.as_str()?;
    let object = event.get("objectId")?.as_str()?;
    if object.is_empty() || !object.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((direction, object.to_string()))
}

/// Classify a Notify body for a subscription of `role`. `Err` is the reason
/// it is refused.
fn classify(role: Role, body: &Value) -> Result<NotifyKind, &'static str> {
    if let Some(cause) = body.get("terminationCause") {
        return match cause.as_str() {
            Some(c) if !c.is_empty() => Ok(NotifyKind::Termination {
                cause: c.to_string(),
            }),
            _ => Err("terminationCause is not a non-empty string"),
        };
    }
    match role {
        Role::Periodic => {
            if !body.get("reportId").is_some_and(Value::is_u64) {
                return Err("a report needs an integer reportId");
            }
            if !body.get("objects").is_some_and(Value::is_array) {
                return Err("a report needs an objects array");
            }
            Ok(NotifyKind::Report)
        }
        Role::Event => match event_of(body) {
            Some((direction, object)) => Ok(NotifyKind::Event { direction, object }),
            None => Err("an event needs event.type, a decimal event.objectId and event.eventTime"),
        },
    }
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// `http://host[:port]` as `(host, port)`. Only h2c: the demo's SBI profile.
fn parse_http_authority(text: &str) -> Result<(String, u16), String> {
    let rest = text
        .strip_prefix("http://")
        .ok_or_else(|| format!("{text}: only http:// is supported (the demo runs h2c)"))?;
    let authority = rest.split('/').next().unwrap_or_default();
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (h, after) = v6
            .split_once(']')
            .ok_or_else(|| format!("{text}: unclosed IPv6 literal"))?;
        (h.to_string(), after.strip_prefix(':').unwrap_or(""))
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p),
            None => (authority.to_string(), ""),
        }
    };
    if host.is_empty() {
        return Err(format!("{text}: no host"));
    }
    let port = if port.is_empty() {
        80
    } else {
        port.parse()
            .map_err(|_| format!("{text}: the port is not a number"))?
    };
    Ok((host, port))
}

/// A JSON object given inline or as `@file`.
fn json_arg(flag: &str, text: &str) -> Result<Value, String> {
    let raw = match text.strip_prefix('@') {
        Some(path) => {
            std::fs::read_to_string(path).map_err(|e| format!("{flag}: cannot read {path}: {e}"))?
        }
        None => text.to_string(),
    };
    let v: Value = serde_json::from_str(&raw).map_err(|e| format!("{flag}: not JSON: {e}"))?;
    if !v.is_object() {
        return Err(format!("{flag}: not a JSON object"));
    }
    Ok(v)
}

/// The sensing time window: relative to the start of the run, or fixed.
#[derive(Debug, Clone, PartialEq)]
enum Window {
    FromNow { seconds: i64 },
    Fixed { start: i64, end: i64 },
}

impl Window {
    fn resolve(&self, now_s: i64) -> (i64, i64) {
        match *self {
            Self::FromNow { seconds } => (now_s, now_s + seconds),
            Self::Fixed { start, end } => (start, end),
        }
    }
}

#[derive(Debug, Clone)]
struct Config {
    /// Where SENF is: `Some` with `--senf`, `None` to discover it.
    senf: Option<(String, u16)>,
    nrf: Option<String>,
    af_id: String,
    /// `(key file, NF instance id)`.
    oauth2: Option<(PathBuf, String)>,
    notify_bind: SocketAddr,
    notify_base: String,
    target_area: Value,
    event_area: Option<Value>,
    period_ms: u64,
    window: Window,
    truth: Option<PathBuf>,
    /// `--truth-offset-m`: metres east added to every truth point.
    truth_offset_m: Option<f64>,
    out_dir: PathBuf,
    wait: Duration,
    grace: Duration,
    /// [`RESUBSCRIBE_SETTLE`] and [`RESUBSCRIBE_BACKOFF`]; not flags, shorter
    /// in the tests.
    resubscribe_settle: Duration,
    resubscribe_backoff: Duration,
    geofence: Option<enforcer::Settings>,
    verbose: bool,
}

fn parse_args(argv: &[String]) -> Result<Config, String> {
    let mut it = argv.iter();
    let mut get = std::collections::HashMap::<&str, String>::new();
    let mut verbose = false;
    const VALUED: &[&str] = &[
        "--nrf",
        "--senf",
        "--af-id",
        "--oauth2-key",
        "--instance-id",
        "--notify-bind",
        "--notify-base",
        "--target-area",
        "--event-area",
        "--period-ms",
        "--window-s",
        "--window-start",
        "--window-end",
        "--truth",
        "--truth-offset-m",
        "--out-dir",
        "--wait-s",
        "--grace-s",
        "--geofence-pcf",
        "--geofence-ue-ipv4",
        "--geofence-origin",
        "--geofence-af-app-id",
        "--geofence-hold-s",
        "--geofence-gate-m",
    ];
    while let Some(flag) = it.next() {
        if flag == "--verbose" {
            verbose = true;
            continue;
        }
        let Some(name) = VALUED.iter().find(|f| **f == flag.as_str()) else {
            return Err(format!("unknown argument {flag}"));
        };
        let value = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
        if get.insert(name, value.clone()).is_some() {
            return Err(format!("{flag} given twice"));
        }
    }
    let required = |k: &str| {
        get.get(k)
            .cloned()
            .ok_or_else(|| format!("{k} is required"))
    };
    let number = |k: &str, default: u64| -> Result<u64, String> {
        match get.get(k) {
            None => Ok(default),
            Some(v) => v
                .parse::<u64>()
                .map_err(|_| format!("{k}: not a whole number")),
        }
    };

    let senf = get
        .get("--senf")
        .map(|s| parse_http_authority(s))
        .transpose()?;
    let nrf = get.get("--nrf").cloned();
    if let Some(n) = &nrf {
        parse_http_authority(n)?;
    }
    if senf.is_none() && nrf.is_none() {
        return Err("one of --nrf or --senf is required".into());
    }
    let af_id = required("--af-id")?;
    if af_id.is_empty() || af_id.len() > 256 || af_id.chars().any(char::is_control) {
        return Err("--af-id: 1-256 characters, no control characters".into());
    }
    let oauth2 = match (get.get("--oauth2-key"), get.get("--instance-id")) {
        (Some(k), Some(i)) => {
            if nrf.is_none() {
                return Err("--oauth2-key needs --nrf (the token endpoint)".into());
            }
            Some((PathBuf::from(k), i.clone()))
        }
        (None, None) => None,
        _ => return Err("--oauth2-key and --instance-id go together".into()),
    };
    let notify_bind: SocketAddr = required("--notify-bind")?
        .parse()
        .map_err(|_| "--notify-bind: not an ip:port".to_string())?;
    let notify_base = required("--notify-base")?;
    parse_http_authority(&notify_base)?;
    let notify_base = notify_base.trim_end_matches('/').to_string();
    let target_area = json_arg("--target-area", &required("--target-area")?)?;
    let event_area = get
        .get("--event-area")
        .map(|v| json_arg("--event-area", v))
        .transpose()?;
    let period_ms = number("--period-ms", 1000)?;
    if period_ms == 0 {
        return Err("--period-ms must be > 0".into());
    }
    let window = match (
        get.get("--window-s"),
        get.get("--window-start"),
        get.get("--window-end"),
    ) {
        (Some(s), None, None) => {
            let seconds = s
                .parse::<i64>()
                .ok()
                .filter(|s| *s > 0)
                .ok_or("--window-s: a whole number > 0")?;
            Window::FromNow { seconds }
        }
        (None, Some(a), Some(b)) => {
            let time = |flag: &str, t: &str| {
                nextgcore_sbi::datetime::rfc3339_to_epoch_signed(t)
                    .ok_or_else(|| format!("{flag}: not an RFC 3339 date-time with a zone"))
            };
            let (start, end) = (time("--window-start", a)?, time("--window-end", b)?);
            if start >= end {
                return Err("--window-start must be before --window-end".into());
            }
            Window::Fixed { start, end }
        }
        _ => return Err("give --window-s, or --window-start with --window-end".into()),
    };
    let truth_offset_m = match get.get("--truth-offset-m") {
        None => None,
        Some(_) if !get.contains_key("--truth") => {
            return Err("--truth-offset-m needs --truth".into());
        }
        Some(v) => Some(
            v.parse::<f64>()
                .ok()
                .filter(|m| m.is_finite() && m.abs() <= 1000.0)
                .ok_or("--truth-offset-m: metres, a finite number within ±1000")?,
        ),
    };
    let geofence = geofence_args(&get, event_area.as_ref())?;
    Ok(Config {
        geofence,
        senf,
        nrf,
        af_id,
        oauth2,
        notify_bind,
        notify_base,
        target_area,
        event_area,
        period_ms,
        window,
        truth: get.get("--truth").map(PathBuf::from),
        truth_offset_m,
        out_dir: PathBuf::from(required("--out-dir")?),
        wait: Duration::from_secs(number("--wait-s", 60)?),
        grace: Duration::from_secs(number("--grace-s", 15)?),
        resubscribe_settle: RESUBSCRIBE_SETTLE,
        resubscribe_backoff: RESUBSCRIBE_BACKOFF,
        verbose,
    })
}

/// The `--geofence-*` flags. `Ok(None)` without `--geofence-pcf`.
fn geofence_args(
    get: &std::collections::HashMap<&str, String>,
    event_area: Option<&Value>,
) -> Result<Option<enforcer::Settings>, String> {
    let Some(pcf) = get.get("--geofence-pcf") else {
        return match get.keys().find(|k| k.starts_with("--geofence-")) {
            Some(k) => Err(format!("{k} needs --geofence-pcf")),
            None => Ok(None),
        };
    };
    let pcf = parse_http_authority(pcf)?;
    if !get.contains_key("--truth") {
        return Err("--geofence-pcf needs --truth".into());
    }
    let event_area = event_area.ok_or("--geofence-pcf needs --event-area")?;
    let required = |k: &str| get.get(k).cloned().ok_or(format!("{k} is required"));
    let bounded = |k: &str, default: f64, low: f64, high: f64| match get.get(k) {
        None => Ok(default),
        Some(v) => v
            .parse::<f64>()
            .ok()
            .filter(|n| (low..=high).contains(n))
            .ok_or(format!("{k}: a number from {low} to {high}")),
    };
    let origin = geofence::Origin::parse(&required("--geofence-origin")?)
        .ok_or("--geofence-origin: <lat>,<lon> in degrees")?;
    let area = geofence::Area::parse(event_area, origin)
        .ok_or("--event-area: --geofence-pcf needs a POLYGON with a pointList")?;
    let ue_ipv4 = required("--geofence-ue-ipv4")?;
    if !ue_ipv4.starts_with('@') && ue_ipv4.parse::<std::net::Ipv4Addr>().is_err() {
        return Err("--geofence-ue-ipv4: an IPv4 address, or @file".into());
    }
    let af_app_id = get
        .get("--geofence-af-app-id")
        .map_or("d442f-no-fly", String::as_str);
    if af_app_id.is_empty() {
        return Err("--geofence-af-app-id must not be empty".into());
    }
    Ok(Some(enforcer::Settings {
        pcf,
        ue_ipv4,
        af_app_id: af_app_id.to_string(),
        origin,
        area,
        gate_m: bounded("--geofence-gate-m", 10.0, 1.0, 100.0)?,
        hold: Duration::from_secs_f64(bounded("--geofence-hold-s", 10.0, 3.0, 60.0)?),
    }))
}

// ---------------------------------------------------------------------------
// Shared state, records and log lines
// ---------------------------------------------------------------------------

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// One subscription as the AF knows it.
#[derive(Debug, Clone)]
struct Sub {
    role: Role,
    correlation_id: String,
    /// Set from the 201's `Location`; replaced by a re-subscribe.
    id: Option<String>,
    /// The Subscribe body SENF accepted, sent again by a re-subscribe.
    body: Option<Value>,
    /// Terminated by SENF, or deleted by the AF.
    ended: bool,
    /// A Subscribe is in flight: SENF may notify before its 201 is read, so
    /// the Notifies that arrive wait in `held` for the id it creates.
    subscribing: bool,
    held: Vec<Noted>,
}

/// One accepted Notify, to record.
#[derive(Debug, Clone)]
struct Noted {
    role: Role,
    corr: String,
    kind: NotifyKind,
    body: Value,
    t_ms: u64,
}

struct Shared {
    subs: Mutex<Vec<Sub>>,
    af_log: Mutex<File>,
    notify_log: Mutex<File>,
    /// Woken on every termination.
    changed: tokio::sync::Notify,
    /// With `--geofence-pcf`: where the policy takes its Notifies from, and the app
    /// session it holds.
    geofence: Option<(mpsc::UnboundedSender<enforcer::Input>, enforcer::Held)>,
    verbose: bool,
}

impl Shared {
    fn record(file: &Mutex<File>, mut v: Value) {
        if v.get("tMs").is_none() {
            v["tMs"] = json!(now_ms());
        }
        if let Ok(mut f) = file.lock() {
            let _ = writeln!(f, "{v}");
        }
    }
    fn action(&self, v: Value) {
        Self::record(&self.af_log, v);
    }
    fn to_geofence(&self, input: impl FnOnce() -> enforcer::Input) {
        if let Some((inputs, _)) = &self.geofence {
            let _ = inputs.send(input());
        }
    }
    fn debug(&self, msg: &str) {
        if self.verbose {
            println!("DEBUG AF: {msg}");
        }
    }
    fn sub_id(&self, role: Role) -> Option<String> {
        let subs = self.subs.lock().unwrap();
        subs.iter()
            .find(|s| s.role == role)
            .and_then(|s| s.id.clone())
    }
    fn ended(&self, role: Role) -> bool {
        let subs = self.subs.lock().unwrap();
        subs.iter().find(|s| s.role == role).is_none_or(|s| s.ended)
    }
    fn all_ended(&self) -> bool {
        self.subs.lock().unwrap().iter().all(|s| s.ended)
    }
    /// POST `role`'s Subscribe; the subscription is the created one from here
    /// on, and the Notifies that came before the answer are recorded under it
    /// (after a refusal, under the id the subscription had).
    async fn subscribe(
        &self,
        senf: &Senf,
        role: Role,
        body: &Value,
    ) -> Result<String, Result<SbiResponse, String>> {
        self.set_subscribing(role);
        let request = SbiRequest::post(COLLECTION).with_body(body.to_string(), "application/json");
        let outcome = senf.send(request).await;
        let created = created_id(&outcome);
        self.settle(role, created.as_deref(), body);
        created.ok_or(outcome)
    }
    fn set_subscribing(&self, role: Role) {
        let mut subs = self.subs.lock().unwrap();
        if let Some(s) = subs.iter_mut().find(|s| s.role == role) {
            s.subscribing = true;
        }
    }
    fn settle(&self, role: Role, created: Option<&str>, body: &Value) {
        let mut subs = self.subs.lock().unwrap();
        let Some(s) = subs.iter_mut().find(|s| s.role == role) else {
            return;
        };
        s.subscribing = false;
        if let Some(id) = created {
            s.id = Some(id.to_string());
            s.body = Some(body.clone());
        }
        // Under the lock, so a Notify that comes now is recorded after these.
        for n in std::mem::take(&mut s.held) {
            self.note(s.id.as_deref(), n);
        }
    }
    /// Record an accepted Notify of subscription `sub_id`. Takes no `subs` lock.
    fn note(&self, sub_id: Option<&str>, n: Noted) {
        let role = n.role;
        let sub = sub_id.unwrap_or("?");
        let label = match &n.kind {
            NotifyKind::Report => "report",
            NotifyKind::Event { .. } => "event",
            NotifyKind::Termination { .. } => "termination",
        };
        Self::record(
            &self.notify_log,
            json!({"kind": label, "role": role.label(), "sub": sub_id, "correlationId": n.corr,
                   "status": 204, "body": n.body, "tMs": n.t_ms}),
        );
        match n.kind {
            NotifyKind::Report => {
                let count = n.body["objects"].as_array().map_or(0, Vec::len);
                self.debug(&format!(
                    "report sub={sub} reportId={} objects={count}",
                    n.body["reportId"]
                ));
                self.to_geofence(|| enforcer::Input::Report(n.body));
            }
            NotifyKind::Event { direction, object } => {
                println!("AF: EVENT {direction} obj={object} sub={sub}");
                self.to_geofence(|| enforcer::Input::Event { direction, object });
            }
            NotifyKind::Termination { cause } => {
                println!("AF: TERMINATED sub={sub} cause={cause}");
                self.action(json!({"action": "terminated", "role": role.label(),
                                   "sub": sub_id, "cause": cause}));
                self.changed.notify_waiters();
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The Notify listener
// ---------------------------------------------------------------------------

fn bad_request(reason: &str) -> SbiResponse {
    let body = json!({"title": "Bad Request", "status": 400, "detail": reason,
                      "cause": "INVALID_MSG_FORMAT"});
    SbiResponse::with_status(400).with_body(body.to_string(), "application/problem+json")
}

/// Answer and record one Notify.
fn on_notify(shared: &Shared, path: &str, content: Option<&str>) -> SbiResponse {
    let refuse = |reason: &'static str, corr: Option<&str>, body: Value| {
        Shared::record(
            &shared.notify_log,
            json!({"kind": "rejected", "path": path, "correlationId": corr,
                   "reason": reason, "status": 400, "body": body}),
        );
        shared.debug(&format!("Notify refused 400: {reason}"));
        bad_request(reason)
    };
    let raw = content.unwrap_or_default();
    let Ok(body) = serde_json::from_str::<Value>(raw) else {
        let kept: String = raw.chars().take(MAX_RAW_KEPT).collect();
        return refuse("the body is not JSON", None, Value::String(kept));
    };
    if !body.is_object() {
        return refuse("the body is not a JSON object", None, body);
    }
    let Some(corr) = body
        .get("notificationCorrelationId")
        .and_then(Value::as_str)
    else {
        return refuse("no notificationCorrelationId", None, body);
    };
    let corr = corr.to_string();
    // Look the subscription up and, for a termination, end it under one lock,
    // so two racing terminations end it once.
    let (sub_id, noted) = {
        let mut subs = shared.subs.lock().unwrap();
        let Some(sub) = subs.iter_mut().find(|s| s.correlation_id == corr) else {
            drop(subs);
            return refuse("unknown notificationCorrelationId", Some(&corr), body);
        };
        if path != sub.role.notify_path() {
            drop(subs);
            return refuse(
                "the correlation id belongs to another path",
                Some(&corr),
                body,
            );
        }
        if sub.ended {
            drop(subs);
            return refuse("the subscription has ended", Some(&corr), body);
        }
        let kind = match classify(sub.role, &body) {
            Ok(k) => k,
            Err(reason) => {
                drop(subs);
                return refuse(reason, Some(&corr), body);
            }
        };
        if matches!(kind, NotifyKind::Termination { .. }) {
            sub.ended = true;
        }
        let noted = Noted {
            role: sub.role,
            corr,
            kind,
            body,
            t_ms: now_ms(),
        };
        if sub.subscribing {
            sub.held.push(noted);
            return SbiResponse::no_content();
        }
        (sub.id.clone(), noted)
    };
    shared.note(sub_id.as_deref(), noted);
    SbiResponse::no_content()
}

// ---------------------------------------------------------------------------
// SENF: discovery, token, requests
// ---------------------------------------------------------------------------

/// The `nsenf-sensing` endpoint of the first SENF in a discovery result.
fn senf_from_discovery(result: &Value) -> Option<(String, u16)> {
    for profile in result.get("nfInstances")?.as_array()? {
        let services = profile.get("nfServices").and_then(Value::as_array);
        for svc in services.into_iter().flatten() {
            if svc.get("serviceName").and_then(Value::as_str) != Some(NSENF_SERVICE) {
                continue;
            }
            let ep = svc
                .get("ipEndPoints")
                .and_then(Value::as_array)
                .and_then(|e| e.first());
            let host = ep
                .and_then(|e| e.get("ipv4Address"))
                .or_else(|| profile.get("ipv4Addresses").and_then(|a| a.get(0)))
                .and_then(Value::as_str);
            let port = ep
                .and_then(|e| e.get("port"))
                .and_then(Value::as_u64)
                .and_then(|p| u16::try_from(p).ok());
            if let (Some(h), Some(p)) = (host, port) {
                return Some((h.to_string(), p));
            }
        }
    }
    None
}

fn client(host: &str, port: u16) -> SbiClient {
    SbiClient::new(
        SbiClientConfig::new(host, port)
            .with_connect_timeout(Duration::from_secs(5))
            .with_request_timeout(Duration::from_secs(10)),
    )
}

/// Discover SENF at the NRF, retrying until `wait` runs out.
async fn discover(nrf: &str, wait: Duration) -> Result<(String, u16), String> {
    let (host, port) = parse_http_authority(nrf)?;
    let nrf_client = client(&host, port);
    let deadline = Instant::now() + wait;
    loop {
        let last;
        let request = SbiRequest::get(format!(
            "/nnrf-disc/v1/nf-instances?target-nf-type=SENF&requester-nf-type=AF\
             &service-names={NSENF_SERVICE}"
        ));
        match nrf_client.send_request(request).await {
            Ok(r) if r.status == 200 => {
                let found = r
                    .http
                    .content
                    .as_deref()
                    .and_then(|c| serde_json::from_str::<Value>(c).ok())
                    .as_ref()
                    .and_then(senf_from_discovery);
                match found {
                    Some(ep) => return Ok(ep),
                    None => last = "no SENF with an nsenf-sensing endpoint".into(),
                }
            }
            Ok(r) => last = format!("status {}", r.status),
            Err(e) => last = format!("transport: {e}"),
        }
        if Instant::now() >= deadline {
            return Err(last);
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Sends requests to one NF, with the bearer token when one is configured.
struct Peer {
    client: SbiClient,
    oauth2: Option<OAuth2Client>,
    nf: NfType,
    /// The service name, which is the token's scope.
    service: &'static str,
}

/// The [`Peer`] that is SENF.
type Senf = Peer;

impl Peer {
    async fn bearer(&self) -> Result<Option<String>, String> {
        match &self.oauth2 {
            None => Ok(None),
            Some(o) => o
                .get_token(self.nf, self.service)
                .await
                .map(Some)
                .map_err(|e| format!("no {} token: {e}", self.service)),
        }
    }
    async fn send(&self, mut request: SbiRequest) -> Result<SbiResponse, String> {
        if let Some(t) = self.bearer().await? {
            request = request.with_header("Authorization", format!("Bearer {t}"));
        }
        self.client
            .send_request(request)
            .await
            .map_err(|e| format!("transport: {e}"))
    }
}

/// The subscription id in a Subscribe's 201 `Location`.
fn created_id(outcome: &Result<SbiResponse, String>) -> Option<String> {
    match outcome {
        Ok(r) if r.status == 201 => r
            .http
            .get_header("Location")
            .and_then(|l| l.rsplit('/').next())
            .filter(|id| !id.is_empty())
            .map(str::to_string),
        _ => None,
    }
}

/// A refusal's ProblemDetails cause, or `-`.
fn cause_of(r: &SbiResponse) -> String {
    r.http
        .content
        .as_deref()
        .and_then(|c| serde_json::from_str::<Value>(c).ok())
        .and_then(|v| v.get("cause").and_then(Value::as_str).map(str::to_string))
        .unwrap_or_else(|| "-".into())
}

/// DELETE every subscription that has an id and has not ended.
async fn delete_live_subscriptions(senf: &Senf, shared: &Shared) {
    let live: Vec<(Role, String)> = {
        let mut subs = shared.subs.lock().unwrap();
        subs.iter_mut()
            .filter(|s| !s.ended)
            .filter_map(|s| {
                s.ended = true;
                s.id.clone().map(|id| (s.role, id))
            })
            .collect()
    };
    for (role, id) in live {
        let status = match senf
            .send(SbiRequest::delete(format!("{COLLECTION}/{id}")))
            .await
        {
            Ok(r) => r.status.to_string(),
            Err(e) => e,
        };
        println!("AF: UNSUBSCRIBED sub={id} status={status}");
        shared.action(
            json!({"action": "unsubscribed", "role": role.label(), "sub": id,
                             "status": status}),
        );
    }
}

// ---------------------------------------------------------------------------
// Assistance
// ---------------------------------------------------------------------------

/// Re-creates the subscriptions SENF has lost (nextgcore#2543).
///
/// senfd keeps its subscriptions in memory, so a restart loses them, and with
/// them the sensing: senfd tells its SenEs ACTIVE only while a subscription
/// window is open. The feed learns of it from an assistance POST answered 404
/// `SUBSCRIPTION_NOT_FOUND`, and calls [`Resubscriber::lost`], which:
/// - does nothing once [`MAX_RESUBSCRIBES`] attempts are spent, or inside the
///   backoff after the last one (`backoff` × 2^(k-1) after attempt k);
/// - waits `settle`, then does nothing if S-P has ended meanwhile (its
///   termination was on its way: SENF removes a subscription at its window
///   end, then notifies), if another attempt replaced it already, or if the
///   window ends within [`RESUBSCRIBE_END_MARGIN_MS`];
/// - re-POSTs the stored body of every subscription that has not ended (the
///   same window, correlation id and notification address, so its Notifies
///   keep their path). Any other than the lost one is DELETEd first, and left
///   alone unless the DELETE answers 204 or 404 `SUBSCRIPTION_NOT_FOUND`: it is
///   never duplicated.
///
/// Each attempt prints one `AF: RESUBSCRIBING` line and the usual
/// `AF: SUBSCRIBED` line per subscription created; `af.jsonl` gets
/// `resubscribe`, `resubscribe-delete`, `subscribed` (with `resubscribe`: the
/// attempt) and `resubscribe-refused` records.
struct Resubscriber {
    window_s: (i64, i64),
    end_ms: u64,
    settle: Duration,
    backoff: Duration,
    attempts: u32,
    next_ok: Option<tokio::time::Instant>,
    skipped: bool,
}

impl Resubscriber {
    fn new(cfg: &Config, window_s: (i64, i64)) -> Self {
        Self {
            window_s,
            end_ms: u64::try_from(window_s.1).unwrap_or(0) * 1000,
            settle: cfg.resubscribe_settle,
            backoff: cfg.resubscribe_backoff,
            attempts: 0,
            next_ok: None,
            skipped: false,
        }
    }

    /// SENF answered `SUBSCRIPTION_NOT_FOUND` for S-P's `lost` id.
    async fn lost(
        &mut self,
        senf: &Senf,
        shared: &Shared,
        lost: &str,
        stop: &mut watch::Receiver<bool>,
    ) {
        if self.attempts >= MAX_RESUBSCRIBES
            || self
                .next_ok
                .is_some_and(|t| tokio::time::Instant::now() < t)
        {
            return;
        }
        tokio::select! {
            _ = tokio::time::sleep(self.settle) => {}
            _ = stop.changed() => return,
        }
        if shared.ended(Role::Periodic) || shared.sub_id(Role::Periodic).as_deref() != Some(lost) {
            return;
        }
        if now_ms() + RESUBSCRIBE_END_MARGIN_MS >= self.end_ms {
            if !self.skipped {
                self.skipped = true;
                shared.action(json!({"action": "resubscribe-skipped", "lost": lost,
                                     "reason": "window-ended"}));
            }
            return;
        }
        self.attempts += 1;
        let k = self.attempts;
        self.next_ok =
            Some(tokio::time::Instant::now() + self.backoff * 2u32.saturating_pow(k - 1));
        println!(
            "AF: RESUBSCRIBING after {SUBSCRIPTION_NOT_FOUND} sub={lost} \
             attempt={k}/{MAX_RESUBSCRIBES}"
        );
        shared.action(json!({"action": "resubscribe", "attempt": k, "lost": lost,
                             "cause": SUBSCRIPTION_NOT_FOUND}));
        let live: Vec<(Role, Option<String>, String, Value)> = shared
            .subs
            .lock()
            .unwrap()
            .iter()
            .filter(|s| !s.ended)
            .filter_map(|s| {
                let body = s.body.clone()?;
                Some((s.role, s.id.clone(), s.correlation_id.clone(), body))
            })
            .collect();
        for (role, id, corr, body) in live {
            if let Some(old) = id.as_deref().filter(|old| *old != lost) {
                let outcome = senf
                    .send(SbiRequest::delete(format!("{COLLECTION}/{old}")))
                    .await;
                let status = match &outcome {
                    Ok(r) => r.status.to_string(),
                    Err(e) => e.clone(),
                };
                shared.action(json!({"action": "resubscribe-delete", "role": role.label(),
                                     "sub": old, "status": status}));
                let gone = match &outcome {
                    Ok(r) => {
                        r.status == 204
                            || (r.status == 404 && cause_of(r) == SUBSCRIPTION_NOT_FOUND)
                    }
                    Err(_) => false,
                };
                if !gone {
                    continue;
                }
            }
            let outcome = match shared.subscribe(senf, role, &body).await {
                Ok(new) => {
                    println!("AF: SUBSCRIBED sub={new} mode={}", role.label());
                    shared.action(
                        json!({"action": "subscribed", "role": role.label(), "sub": new,
                                         "correlationId": corr,
                                         "window": [self.window_s.0, self.window_s.1],
                                         "resubscribe": k}),
                    );
                    continue;
                }
                Err(outcome) => outcome,
            };
            let (status, cause) = match &outcome {
                Ok(r) => (r.status.to_string(), cause_of(r)),
                Err(e) => ("-".to_string(), e.clone()),
            };
            eprintln!(
                "WARN AF: RESUBSCRIBE REFUSED mode={} status={status} cause={cause}",
                role.label()
            );
            shared.action(
                json!({"action": "resubscribe-refused", "role": role.label(),
                                 "status": status, "cause": cause, "attempt": k}),
            );
        }
    }
}

/// Reads the truth log as it grows: only complete lines, each point once, in
/// ascending `t_ms`.
struct TruthTail {
    path: PathBuf,
    offset: u64,
    partial: String,
    last_t_ms: Option<u64>,
    malformed: u64,
    out_of_order: u64,
}

impl TruthTail {
    fn new(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
            offset: 0,
            partial: String::new(),
            last_t_ms: None,
            malformed: 0,
            out_of_order: 0,
        }
    }

    /// The new points since the last call.
    fn read_new(&mut self) -> Vec<TruthPoint> {
        let Ok(mut file) = File::open(&self.path) else {
            return Vec::new();
        };
        let len = file.metadata().map(|m| m.len()).unwrap_or(0);
        if len < self.offset {
            // Truncated: the UE restarted and recreated the log.
            self.offset = 0;
            self.partial.clear();
        }
        let mut bytes = Vec::new();
        if file.seek(SeekFrom::Start(self.offset)).is_err() || file.read_to_end(&mut bytes).is_err()
        {
            return Vec::new();
        }
        self.offset += bytes.len() as u64;
        // The writer emits ASCII; a stray byte spoils one line, never the feed.
        self.partial.push_str(&String::from_utf8_lossy(&bytes));
        let Some(cut) = self.partial.rfind('\n') else {
            return Vec::new();
        };
        let complete: String = self.partial.drain(..=cut).collect();
        let mut points = Vec::new();
        for line in complete.lines().filter(|l| !l.trim().is_empty()) {
            let Some(p) = parse_truth_line(line) else {
                self.malformed += 1;
                continue;
            };
            if self.last_t_ms.is_some_and(|last| p.t_ms <= last) {
                self.out_of_order += 1;
                continue;
            }
            self.last_t_ms = Some(p.t_ms);
            points.push(p);
        }
        points
    }
}

/// Counters for the assistance feed, and the WARN rate limit.
#[derive(Default)]
struct FeedStats {
    sent_points: u64,
    dropped_points: u64,
    first_logged: bool,
    last_warn: Option<Instant>,
    failures_since_warn: u64,
}

impl FeedStats {
    fn failed(&mut self, n: usize, what: &str) {
        self.dropped_points += n as u64;
        self.failures_since_warn += 1;
        if self.last_warn.is_none_or(|t| t.elapsed() >= WARN_INTERVAL) {
            eprintln!(
                "WARN AF: assistance POST failed ({what}); {} failure(s) since the last \
                 warning, {} point(s) dropped in all",
                self.failures_since_warn, self.dropped_points
            );
            self.last_warn = Some(Instant::now());
            self.failures_since_warn = 0;
        }
    }
}

/// POST the truth to the S-P subscription once a second until it ends. A POST
/// answered 404 `SUBSCRIPTION_NOT_FOUND` hands the lost subscription to
/// `resubscriber`.
async fn feed_assistance(
    senf: Arc<Senf>,
    shared: Arc<Shared>,
    truth: PathBuf,
    offset_e_m: Option<f64>,
    mut resubscriber: Resubscriber,
    mut stop: watch::Receiver<bool>,
) {
    let mut tail = TruthTail::new(&truth);
    let mut stats = FeedStats::default();
    loop {
        tokio::select! {
            _ = tokio::time::sleep(ASSISTANCE_PERIOD) => {}
            _ = stop.changed() => break,
        }
        if shared.ended(Role::Periodic) {
            break;
        }
        if shared.sub_id(Role::Periodic).is_none() {
            continue;
        }
        let points = tail.read_new();
        for chunk in points.chunks(MAX_TRUTH_PER_POST) {
            if shared.ended(Role::Periodic) {
                break;
            }
            // Read per chunk: a re-subscribe replaces it.
            let Some(id) = shared.sub_id(Role::Periodic) else {
                break;
            };
            let request = SbiRequest::post(assistance_path(&id)).with_body(
                assistance_body(chunk, offset_e_m).to_string(),
                "application/json",
            );
            match senf.send(request).await {
                Ok(r) if (200..300).contains(&r.status) => {
                    stats.sent_points += chunk.len() as u64;
                    if !stats.first_logged {
                        println!(
                            "AF: assistance sub={id} first batch n={} status={}",
                            chunk.len(),
                            r.status
                        );
                        stats.first_logged = true;
                    }
                    shared.debug(&format!("assistance n={} status={}", chunk.len(), r.status));
                    shared.action(json!({"action": "assistance", "sub": id,
                                         "n": chunk.len(), "status": r.status}));
                }
                Ok(r) => {
                    let what = format!("status {} cause {}", r.status, cause_of(&r));
                    shared.action(json!({"action": "assistance", "sub": id, "n": chunk.len(),
                                         "status": r.status, "cause": cause_of(&r),
                                         "dropped": true}));
                    stats.failed(chunk.len(), &what);
                    if r.status == 404 && cause_of(&r) == SUBSCRIPTION_NOT_FOUND {
                        resubscriber.lost(&senf, &shared, &id, &mut stop).await;
                    }
                }
                Err(e) => {
                    shared.action(json!({"action": "assistance", "sub": id, "n": chunk.len(),
                                         "error": e, "dropped": true}));
                    stats.failed(chunk.len(), &e);
                }
            }
        }
    }
    shared.action(
        json!({"action": "assistance-ended", "sent": stats.sent_points,
                         "dropped": stats.dropped_points, "malformed": tail.malformed,
                         "outOfOrder": tail.out_of_order}),
    );
    println!(
        "AF: assistance ended sent={} dropped={} malformed={} out_of_order={}",
        stats.sent_points, stats.dropped_points, tail.malformed, tail.out_of_order
    );
}

// ---------------------------------------------------------------------------
// The run
// ---------------------------------------------------------------------------

fn open_log(dir: &Path, name: &str) -> Result<File, String> {
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join(name))
        .map_err(|e| format!("cannot open {}: {e}", dir.join(name).display()))
}

/// Run the AF until it ends; returns the exit status. `listener` is the bound
/// `--notify-bind` socket; `stop` turning `true` is a signal.
async fn run(cfg: Config, listener: std::net::TcpListener, mut stop: watch::Receiver<bool>) -> i32 {
    if let Err(e) = std::fs::create_dir_all(&cfg.out_dir) {
        eprintln!("AF: cannot create {}: {e}", cfg.out_dir.display());
        return EXIT_USAGE;
    }
    let (af_log, notify_log) = match (
        open_log(&cfg.out_dir, "af.jsonl"),
        open_log(&cfg.out_dir, "af-notifies.jsonl"),
    ) {
        (Ok(a), Ok(n)) => (a, n),
        (Err(e), _) | (_, Err(e)) => {
            eprintln!("AF: {e}");
            return EXIT_USAGE;
        }
    };
    let tag = format!("{:x}", now_ms() ^ u64::from(std::process::id()));
    let mut subs = vec![Sub {
        role: Role::Periodic,
        correlation_id: format!("{}-s-p-{tag}", cfg.af_id),
        id: None,
        body: None,
        ended: false,
        subscribing: false,
        held: Vec::new(),
    }];
    if cfg.event_area.is_some() {
        subs.push(Sub {
            role: Role::Event,
            correlation_id: format!("{}-s-e-{tag}", cfg.af_id),
            id: None,
            body: None,
            ended: false,
            subscribing: false,
            held: Vec::new(),
        });
    }
    let (inputs, held) = (mpsc::unbounded_channel(), enforcer::Held::default());
    let geofence = cfg.geofence.is_some().then(|| (inputs.0, held.clone()));
    let shared = Arc::new(Shared {
        geofence,
        subs: Mutex::new(subs),
        af_log: Mutex::new(af_log),
        notify_log: Mutex::new(notify_log),
        changed: tokio::sync::Notify::new(),
        verbose: cfg.verbose,
    });

    // The listener first: SENF may notify before its 201 reaches us.
    let server = SbiServer::on_listener(SbiServerConfig::new(cfg.notify_bind), listener);
    let handler_state = shared.clone();
    let started = server
        .start(move |req: SbiRequest| {
            let shared = handler_state.clone();
            async move {
                let path = req
                    .header
                    .uri
                    .split('?')
                    .next()
                    .unwrap_or_default()
                    .to_string();
                if req.header.method != "POST" {
                    return SbiResponse::with_status(405);
                }
                let content = req.http.content.as_deref();
                match &shared.geofence {
                    Some((inputs, held))
                        if path.strip_prefix(enforcer::NOTIF_PATH) == Some("/terminate") =>
                    {
                        enforcer::on_terminate(held, inputs, content)
                    }
                    _ => on_notify(&shared, &path, content),
                }
            }
        })
        .await;
    if let Err(e) = started {
        eprintln!("AF: the Notify listener could not start: {e}");
        return EXIT_USAGE;
    }
    let code = run_subscribed(&cfg, shared, inputs.1, held, &mut stop).await;
    let _ = server.stop().await;
    code
}

async fn run_subscribed(
    cfg: &Config,
    shared: Arc<Shared>,
    inputs: mpsc::UnboundedReceiver<enforcer::Input>,
    held: enforcer::Held,
    stop: &mut watch::Receiver<bool>,
) -> i32 {
    // Find SENF.
    let (host, port) = match &cfg.senf {
        Some(ep) => ep.clone(),
        None => {
            let nrf = cfg.nrf.as_deref().unwrap_or_default();
            match discover(nrf, cfg.wait).await {
                Ok(ep) => ep,
                Err(e) => {
                    println!("AF: SENF NOT FOUND ({e})");
                    shared.action(json!({"action": "discovery-failed", "reason": e}));
                    return EXIT_UNREACHABLE;
                }
            }
        }
    };
    println!("AF: SENF at {host}:{port}");
    shared.action(json!({"action": "senf", "host": host, "port": port}));

    let token_client = match &cfg.oauth2 {
        None => None,
        Some((key_file, instance_id)) => {
            // Refuse an absent key: the loader would create one the NRF has
            // never seen, and the failure would look like a refusal.
            if !key_file.exists() {
                println!("AF: TOKEN FAILED (the --oauth2-key file does not exist)");
                return EXIT_UNREACHABLE;
            }
            let key = match nextgcore_sbi::oauth::load_or_create_es256_key(key_file) {
                Ok(k) => Arc::new(k),
                Err(_) => {
                    println!("AF: TOKEN FAILED (the --oauth2-key file is not an ES256 key)");
                    return EXIT_UNREACHABLE;
                }
            };
            let nrf = cfg.nrf.clone().unwrap_or_default();
            let instance_id = instance_id.clone();
            Some(move || {
                OAuth2Client::new(nrf.clone(), instance_id.clone(), NfType::Af)
                    .with_cca_signing_key(key.clone())
            })
        }
    };
    let senf = Arc::new(Senf {
        client: client(&host, port),
        oauth2: token_client.as_ref().map(|new| new()),
        nf: NfType::Senf,
        service: NSENF_SERVICE,
    });
    if senf.oauth2.is_some() {
        // Fail early, and wait for the NRF to know SENF (#1391).
        let deadline = Instant::now() + cfg.wait;
        loop {
            match senf.bearer().await {
                Ok(_) => break,
                Err(e) if Instant::now() >= deadline => {
                    println!("AF: TOKEN FAILED ({e})");
                    shared.action(json!({"action": "token-failed"}));
                    return EXIT_UNREACHABLE;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(500)).await,
            }
        }
        println!("AF: token for scope {NSENF_SERVICE} obtained");
    }

    // Before the Subscribes: the first Notify may come before their answers.
    let geofence = cfg
        .geofence
        .clone()
        .zip(cfg.truth.clone())
        .map(|(g, truth)| {
            let pcf = Peer {
                client: client(&g.pcf.0, g.pcf.1),
                oauth2: token_client.as_ref().map(|new| new()),
                nf: NfType::Pcf,
                service: PA_SERVICE,
            };
            tokio::spawn(enforcer::run(
                g,
                truth,
                pcf,
                cfg.notify_base.clone(),
                shared.clone(),
                held,
                inputs,
            ))
        });

    // Subscribe, S-P first.
    let now_s = (now_ms() / 1000) as i64;
    let window_s = cfg.window.resolve(now_s);
    let roles: Vec<(Role, String)> = shared
        .subs
        .lock()
        .unwrap()
        .iter()
        .map(|s| (s.role, s.correlation_id.clone()))
        .collect();
    for (role, corr) in roles {
        let body = subscription_body(role, cfg, &corr, window_s);
        let outcome = match shared.subscribe(&senf, role, &body).await {
            Ok(id) => {
                println!("AF: SUBSCRIBED sub={id} mode={}", role.label());
                shared.action(
                    json!({"action": "subscribed", "role": role.label(), "sub": id,
                                     "correlationId": corr, "window": [window_s.0, window_s.1]}),
                );
                continue;
            }
            Err(outcome) => outcome,
        };
        let (status, cause) = match &outcome {
            Ok(r) => (r.status.to_string(), cause_of(r)),
            Err(e) => ("-".to_string(), e.clone()),
        };
        println!(
            "AF: SUBSCRIBE REFUSED mode={} status={status} cause={cause}",
            role.label()
        );
        shared.action(
            json!({"action": "refused", "role": role.label(), "status": status,
                             "cause": cause}),
        );
        // The refused one never existed; the accepted ones are deleted.
        {
            let mut subs = shared.subs.lock().unwrap();
            if let Some(s) = subs.iter_mut().find(|s| s.role == role) {
                s.ended = true;
            }
        }
        delete_live_subscriptions(&senf, &shared).await;
        return if outcome.is_ok() {
            EXIT_REFUSED
        } else {
            EXIT_UNREACHABLE
        };
    }

    if let Some(m) = cfg.truth_offset_m {
        println!("AF: truth offset east={m} m (a control: the validation verdict must FAIL)");
    }
    let end_ms = u64::try_from(window_s.1).unwrap_or(0) * 1000;
    let feed = cfg.truth.clone().map(|truth| {
        let resubscriber = Resubscriber::new(cfg, window_s);
        tokio::spawn(feed_assistance(
            senf.clone(),
            shared.clone(),
            truth,
            cfg.truth_offset_m,
            resubscriber,
            stop.clone(),
        ))
    });

    // Wait for the terminations, a signal, or the window end plus grace.
    let deadline = tokio::time::Instant::now()
        + Duration::from_millis(end_ms.saturating_sub(now_ms()))
        + cfg.grace;
    let mut code = loop {
        let changed = shared.changed.notified();
        if shared.all_ended() {
            shared.to_geofence(|| enforcer::Input::End("window-ended"));
            break EXIT_OK;
        }
        tokio::select! {
            _ = changed => {}
            _ = stop.changed() => {
                println!("AF: stopping on a signal");
                // Before the DELETEs: a slow SENF must not keep the restriction.
                shared.to_geofence(|| enforcer::Input::End("stopping"));
                delete_live_subscriptions(&senf, &shared).await;
                break EXIT_OK;
            }
            _ = tokio::time::sleep_until(deadline) => {
                eprintln!(
                    "WARN AF: no termination Notify by the window end plus {} s",
                    cfg.grace.as_secs()
                );
                shared.to_geofence(|| enforcer::Input::End("no-termination"));
                delete_live_subscriptions(&senf, &shared).await;
                break EXIT_NO_TERMINATION;
            }
        }
    };
    if let Some(g) = geofence {
        if !g.await.unwrap_or(false) && code == EXIT_OK {
            code = EXIT_APP_SESSION_LEFT;
        }
    }
    if let Some(f) = feed {
        let _ = f.await;
    }
    code
}

#[tokio::main]
async fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.iter().any(|a| a == "--help" || a == "-h") {
        print!("{USAGE}");
        std::process::exit(EXIT_OK);
    }
    let cfg = match parse_args(&argv) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("nsenf_af_probe: {e}\n{USAGE}");
            std::process::exit(EXIT_USAGE);
        }
    };
    let listener = match std::net::TcpListener::bind(cfg.notify_bind) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("nsenf_af_probe: cannot bind {}: {e}", cfg.notify_bind);
            std::process::exit(EXIT_USAGE);
        }
    };
    let (stop_tx, stop_rx) = watch::channel(false);
    tokio::spawn(async move {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("a SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
        let _ = stop_tx.send(true);
    });
    std::process::exit(run(cfg, listener, stop_rx).await);
}

#[cfg(test)]
mod tests {
    //! The self-test: the probe against an in-process stub SENF and NRF
    //! (nextgsim#469 plan §6 C6, §7.27, §7.33).

    use super::*;
    use std::collections::VecDeque;

    // ---- pure functions --------------------------------------------------

    fn argv(s: &str) -> Vec<String> {
        s.split_whitespace().map(str::to_string).collect()
    }

    const BASE: &str = "--senf http://10.0.0.5:7820 --af-id af-1 --notify-bind 0.0.0.0:9000 \
                        --notify-base http://10.0.0.9:9000/ --target-area {} --window-s 60 \
                        --out-dir /tmp/x";

    #[test]
    fn the_arguments_parse_with_their_defaults() {
        let c = parse_args(&argv(BASE)).expect("valid");
        assert_eq!(c.senf, Some(("10.0.0.5".to_string(), 7820)));
        assert_eq!(
            c.notify_base, "http://10.0.0.9:9000",
            "the trailing / is dropped"
        );
        assert_eq!(c.period_ms, 1000);
        assert_eq!(c.window, Window::FromNow { seconds: 60 });
        assert_eq!((c.wait.as_secs(), c.grace.as_secs()), (60, 15));
        assert!(c.event_area.is_none() && c.truth.is_none() && c.oauth2.is_none());
        let c = parse_args(&argv(&format!(
            "{BASE} --event-area {{\"a\":1}} --period-ms 250 --verbose --truth /t.jsonl"
        )))
        .expect("valid");
        assert_eq!(c.event_area, Some(json!({"a": 1})));
        assert_eq!(c.period_ms, 250);
        assert!(c.verbose);
        let fixed = "--nrf http://nrf:8000 --af-id a --notify-bind 0.0.0.0:1 \
                     --notify-base http://h:1 --target-area {} --out-dir /o \
                     --window-start 2026-12-18T10:00:00Z --window-end 2026-12-18T10:02:00Z";
        let c = parse_args(&argv(fixed)).expect("valid");
        assert_eq!(c.senf, None);
        assert_eq!(c.window.resolve(0).1 - c.window.resolve(0).0, 120);
    }

    #[test]
    fn a_bad_argument_is_a_usage_error_naming_it() {
        for (args, needle) in [
            (
                BASE.replace("--senf http://10.0.0.5:7820", ""),
                "--nrf or --senf",
            ),
            (
                BASE.replace("http://10.0.0.5:7820", "https://10.0.0.5:7820"),
                "only http://",
            ),
            (BASE.replace("--af-id af-1", ""), "--af-id is required"),
            (
                BASE.replace("--target-area {}", "--target-area []"),
                "not a JSON object",
            ),
            (
                BASE.replace("--target-area {}", "--target-area {"),
                "not JSON",
            ),
            (BASE.replace("--window-s 60", "--window-s 0"), "--window-s"),
            (BASE.replace("--window-s 60", ""), "--window-s, or"),
            (format!("{BASE} --period-ms 0"), "--period-ms"),
            (format!("{BASE} --oauth2-key /k.pem"), "go together"),
            (
                format!("{BASE} --oauth2-key /k.pem --instance-id i"),
                "needs --nrf",
            ),
            (format!("{BASE} --af-id b"), "given twice"),
            (
                format!("{BASE} --geofence x"),
                "unknown argument --geofence",
            ),
            (format!("{BASE} --truth"), "needs a value"),
            (format!("{BASE} --truth-offset-m 15"), "needs --truth"),
            (
                format!("{BASE} --truth /t.jsonl --truth-offset-m x"),
                "--truth-offset-m: metres",
            ),
            (
                format!("{BASE} --truth /t.jsonl --truth-offset-m NaN"),
                "--truth-offset-m: metres",
            ),
            (
                format!("{BASE} --truth /t.jsonl --truth-offset-m 1000.5"),
                "--truth-offset-m: metres",
            ),
        ] {
            let e = parse_args(&argv(&args)).expect_err(&args);
            assert!(e.contains(needle), "{args}: {e}");
        }
    }

    /// `--help` lists every exit status and every flag the parser takes.
    #[test]
    fn the_usage_lists_every_exit_status_and_flag() {
        for code in [
            EXIT_OK,
            EXIT_USAGE,
            EXIT_REFUSED,
            EXIT_UNREACHABLE,
            EXIT_NO_TERMINATION,
            EXIT_APP_SESSION_LEFT,
        ] {
            assert!(USAGE.contains(&format!("\n  {code}  ")), "exit {code}");
        }
        for flag in [
            "--nrf",
            "--senf",
            "--af-id",
            "--oauth2-key",
            "--instance-id",
            "--notify-bind",
            "--notify-base",
            "--target-area",
            "--event-area",
            "--period-ms",
            "--window-s",
            "--window-start",
            "--window-end",
            "--truth",
            "--out-dir",
            "--wait-s",
            "--grace-s",
            "--geofence-pcf",
            "--geofence-ue-ipv4",
            "--geofence-origin",
            "--geofence-af-app-id",
            "--geofence-hold-s",
            "--geofence-gate-m",
            "--verbose",
        ] {
            assert!(USAGE.contains(flag), "{flag}");
        }
    }

    #[test]
    fn a_truth_line_is_metres_and_epoch_ms() {
        assert_eq!(
            parse_truth_line(r#"{"t_ms":1797600000123,"x":15,"y":-2,"z":30}"#),
            Some(TruthPoint {
                t_ms: 1_797_600_000_123,
                x: 15.0,
                y: -2.0,
                z: 30.0
            })
        );
        assert_eq!(
            parse_truth_line(r#"{"t_ms":7,"x":48.25,"y":-14.5,"z":40}"#),
            Some(TruthPoint {
                t_ms: 7,
                x: 48.25,
                y: -14.5,
                z: 40.0
            }),
            "between whole metres"
        );
        for bad in [
            "",
            "{",
            r#"{"t_ms":1,"x":1,"y":2}"#,
            r#"{"t_ms":-1,"x":1,"y":2,"z":3}"#,
            r#"{"t_ms":1,"x":"1.5","y":2,"z":3}"#,
            r#"{"t_ms":1.5,"x":1,"y":2,"z":3}"#,
            r#"[1,2,3]"#,
        ] {
            assert_eq!(parse_truth_line(bad), None, "{bad}");
        }
    }

    /// The frame (docs/sen2-v0.md l.72): x east, y north, z up, no offset.
    #[test]
    fn the_truth_maps_onto_enu_unchanged() {
        let p = TruthPoint {
            t_ms: 7,
            x: 15.0,
            y: -2.0,
            z: 30.0,
        };
        assert_eq!(
            truth_enu(&p, None),
            json!({"e": 15.0, "n": -2.0, "u": 30.0})
        );
        assert_eq!(
            assistance_body(&[p], None),
            json!({"truth": [{"tMs": 7, "positionEnuM": {"e": 15.0, "n": -2.0, "u": 30.0}}]})
        );
        assert_eq!(
            assistance_path("ab"),
            "/nsenf-sensing/v1/subscriptions/ab/assistance"
        );
    }

    /// `--truth-offset-m` (nextgsim#451 §7.6) moves every point east by
    /// exactly the offset, once, and nothing else; without it the bytes are
    /// unchanged.
    #[test]
    fn the_truth_offset_moves_each_point_east_once() {
        let c = parse_args(&argv(&format!(
            "{BASE} --truth /t.jsonl --truth-offset-m 15"
        )))
        .expect("valid");
        assert_eq!(c.truth_offset_m, Some(15.0));
        assert_eq!(parse_args(&argv(BASE)).expect("valid").truth_offset_m, None);
        let neg = parse_args(&argv(&format!(
            "{BASE} --truth /t.jsonl --truth-offset-m -2.5"
        )))
        .expect("valid");
        assert_eq!(neg.truth_offset_m, Some(-2.5));
        let pts = [
            TruthPoint {
                t_ms: 7,
                x: 15.0,
                y: -2.0,
                z: 30.0,
            },
            TruthPoint {
                t_ms: 8,
                x: 16.0,
                y: -2.0,
                z: 30.0,
            },
        ];
        assert_eq!(
            assistance_body(&pts, Some(15.0)),
            json!({"truth": [
                {"tMs": 7, "positionEnuM": {"e": 30.0, "n": -2.0, "u": 30.0}},
                {"tMs": 8, "positionEnuM": {"e": 31.0, "n": -2.0, "u": 30.0}},
            ]})
        );
        assert_eq!(
            truth_enu(&pts[0], Some(-2.5)),
            json!({"e": 12.5, "n": -2.0, "u": 30.0})
        );
        let plain = assistance_body(&pts, None);
        assert_eq!(plain["truth"][1]["positionEnuM"]["e"], 16.0);
    }

    #[test]
    fn a_notify_is_classified_by_its_members() {
        let report = json!({"notificationCorrelationId": "c", "reportId": 3, "objects": []});
        assert_eq!(classify(Role::Periodic, &report), Ok(NotifyKind::Report));
        let end = json!({"notificationCorrelationId": "c", "terminationCause": "SENSING_TIME_WINDOW_ENDED"});
        for role in [Role::Periodic, Role::Event] {
            assert_eq!(
                classify(role, &end),
                Ok(NotifyKind::Termination {
                    cause: "SENSING_TIME_WINDOW_ENDED".into()
                })
            );
        }
        // senfd's S-E Notify (nsenf.rs `Stored::event`).
        let event = |t: &str, o: Value| {
            json!({"notificationCorrelationId": "c", "reportId": 4, "event":
                {"type": t, "objectId": o, "eventTime": "2026-12-18T12:00:01.250Z"}})
        };
        assert_eq!(
            classify(Role::Event, &event("OBJECT_ENTERING_AREA", json!("7"))),
            Ok(NotifyKind::Event {
                direction: "ENTERING",
                object: "7".into()
            })
        );
        assert_eq!(
            classify(Role::Event, &event("OBJECT_LEAVING_AREA", json!("12"))),
            Ok(NotifyKind::Event {
                direction: "LEAVING",
                object: "12".into()
            })
        );
        let mut no_time = event("OBJECT_LEAVING_AREA", json!("12"));
        no_time["event"]
            .as_object_mut()
            .unwrap()
            .remove("eventTime");
        for bad in [
            report.clone(),
            no_time,
            event("OBJECT_ENTERING_AREA", json!(7)),
            event("OBJECT_ENTERING_AREA", json!("o-2")),
            event("OBJECT_ENTERING_AREA", json!("")),
            event("OBJECT_COUNT_EXCEEDED", json!("7")),
        ] {
            assert!(classify(Role::Event, &bad).is_err(), "{bad}");
        }
        for bad in [
            json!({"reportId": "3", "objects": []}),
            json!({"reportId": 3}),
            json!({"objects": []}),
            json!({"terminationCause": ""}),
            json!({"terminationCause": 1}),
        ] {
            assert!(classify(Role::Periodic, &bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_subscribe_bodies_carry_what_senfd_reads() {
        let mut c = parse_args(&argv(BASE)).expect("valid");
        c.target_area = json!({"shape": "POLYGON"});
        c.event_area = Some(json!({"shape": "POLYGON", "n": 1}));
        let p = subscription_body(Role::Periodic, &c, "corr-p", (1_797_600_000, 1_797_600_120));
        assert_eq!(
            p,
            json!({
                "afId": "af-1",
                "notificationTargetAddress": "http://10.0.0.9:9000/s-p",
                "notificationCorrelationId": "corr-p",
                "sensingType": "OBJECT_TRACKING",
                "targetSensingArea": {"shape": "POLYGON"},
                "sensingTimeWindow": {"start": "2026-12-18T13:20:00Z", "end": "2026-12-18T13:22:00Z"},
                "reportingMode": {"type": "PERIODIC", "periodMs": 1000},
            })
        );
        let e = subscription_body(Role::Event, &c, "corr-e", (1_797_600_000, 1_797_600_120));
        assert_eq!(e["notificationTargetAddress"], "http://10.0.0.9:9000/s-e");
        assert_eq!(
            e["reportingMode"],
            json!({"type": "EVENT_TRIGGERED", "eventConditions": [
                {"type": "OBJECT_ENTERING_AREA", "area": {"shape": "POLYGON", "n": 1}, "areaName": "no-fly"},
                {"type": "OBJECT_LEAVING_AREA", "area": {"shape": "POLYGON", "n": 1}, "areaName": "no-fly"},
            ]})
        );
    }

    #[test]
    fn discovery_takes_the_nsenf_endpoint() {
        let r = json!({"nfInstances": [
            {"nfType": "SENF", "nfServices": [{"serviceName": "other",
                "ipEndPoints": [{"ipv4Address": "10.0.0.1", "port": 1}]}]},
            {"nfType": "SENF", "ipv4Addresses": ["10.0.0.7"], "nfServices": [
                {"serviceName": "nsenf-sensing", "ipEndPoints": [{"port": 7820}]}]},
        ]});
        assert_eq!(senf_from_discovery(&r), Some(("10.0.0.7".into(), 7820)));
        let no_port = json!({"nfInstances": [{"ipv4Addresses": ["10.0.0.7"],
            "nfServices": [{"serviceName": "nsenf-sensing"}]}]});
        assert_eq!(senf_from_discovery(&no_port), None);
        assert_eq!(senf_from_discovery(&json!({"nfInstances": []})), None);
    }

    // ---- the stub SENF and NRF -------------------------------------------

    #[derive(Debug, Clone)]
    pub(crate) struct Seen {
        pub(crate) method: String,
        pub(crate) path: String,
        pub(crate) bearer: Option<String>,
        pub(crate) body: Value,
    }

    /// What the stub SENF answers.
    #[derive(Default)]
    pub(crate) struct Script {
        /// A refusal `(status, cause)` for the S-E Subscribe.
        refuse_event: Option<(u16, &'static str)>,
        /// Answers for successive assistance POSTs; 204 once empty.
        assistance: VecDeque<(u16, &'static str)>,
        /// Ids SENF no longer holds (it restarted): their assistance POSTs and
        /// DELETEs get senfd's 404 SUBSCRIPTION_NOT_FOUND.
        lost: Vec<String>,
        /// A refusal for each Subscribe after a role's first.
        refuse_again: Option<(u16, &'static str)>,
        /// Answers for successive DELETEs of ids not lost; 204 once empty.
        delete: VecDeque<(u16, &'static str)>,
        /// How long each DELETE waits for its answer.
        pub(crate) delete_delay: Duration,
        /// The Subscribes created so far: S-P, S-E.
        created: (u32, u32),
        /// Notify `(port, path, body)`, 200 ms before answering the next Subscribe.
        notify_first: Option<(u16, &'static str, Value)>,
        /// The answers those Notifies got.
        notify_answers: Vec<u16>,
    }

    /// senfd's own answers: `Nsenf::not_found` for a subscription it does
    /// not hold, and main.rs's generic 404 for any other resource (the
    /// assistance route when demo d442a is off).
    fn senfd_problem(status: u16, cause: &str) -> SbiResponse {
        use nextgcore_sbi::server::{send_error, send_not_found};
        match (status, cause) {
            (404, SUBSCRIPTION_NOT_FOUND) => {
                send_error(404, "Not Found", "no such subscription", Some(cause))
            }
            (404, "RESOURCE_NOT_FOUND") => send_not_found("no such SENF resource", Some(cause)),
            _ => SbiResponse::with_status(status).with_body(
                json!({"status": status, "cause": cause}).to_string(),
                "application/problem+json",
            ),
        }
    }

    pub(crate) struct Stub {
        seen: Arc<Mutex<Vec<Seen>>>,
        pub(crate) script: Arc<Mutex<Script>>,
        pub(crate) port: u16,
        _server: SbiServer,
    }

    impl Stub {
        /// SENF restarts: it no longer holds `ids`.
        fn lose(&self, ids: &[&str]) {
            let mut script = self.script.lock().unwrap();
            script.lost.extend(ids.iter().map(|i| i.to_string()));
        }
        pub(crate) fn seen(&self) -> Vec<Seen> {
            self.seen.lock().unwrap().clone()
        }
        pub(crate) fn count(&self, method: &str, path_part: &str) -> usize {
            self.seen()
                .iter()
                .filter(|s| s.method == method && s.path.contains(path_part))
                .count()
        }
    }

    pub(crate) async fn start_stub_senf(script: Script) -> Stub {
        let seen = Arc::new(Mutex::new(Vec::<Seen>::new()));
        let script = Arc::new(Mutex::new(script));
        let (listener, _) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let port = listener.local_addr().unwrap().port();
        let server = SbiServer::on_listener(SbiServerConfig::default(), listener);
        let (seen2, script2) = (seen.clone(), script.clone());
        let script = script.clone();
        server
            .start(move |req: SbiRequest| {
                let (seen, script) = (seen2.clone(), script2.clone());
                async move {
                    let body: Value = req
                        .http
                        .content
                        .as_deref()
                        .and_then(|c| serde_json::from_str(c).ok())
                        .unwrap_or(Value::Null);
                    let path = req.header.uri.clone();
                    seen.lock().unwrap().push(Seen {
                        method: req.header.method.clone(),
                        path: path.clone(),
                        bearer: req.http.get_header("authorization").cloned(),
                        body: body.clone(),
                    });
                    if req.header.method == "POST" && path == COLLECTION {
                        let first = script.lock().unwrap().notify_first.take();
                        if let Some((port, to, mut n)) = first {
                            n["notificationCorrelationId"] =
                                body["notificationCorrelationId"].clone();
                            let status = notify(port, to, &n.to_string()).await;
                            script.lock().unwrap().notify_answers.push(status);
                            tokio::time::sleep(Duration::from_millis(200)).await;
                        }
                    }
                    if req.header.method == "DELETE" {
                        let delay = script.lock().unwrap().delete_delay;
                        tokio::time::sleep(delay).await;
                    }
                    let problem = senfd_problem;
                    let mut script = script.lock().unwrap();
                    let id = path
                        .strip_prefix(COLLECTION)
                        .and_then(|r| r.strip_prefix('/'))
                        .and_then(|r| r.split('/').next())
                        .unwrap_or_default()
                        .to_string();
                    let lost = script.lost.contains(&id);
                    match req.header.method.as_str() {
                        "POST" if path == COLLECTION => {
                            let event = body["reportingMode"]["type"] == "EVENT_TRIGGERED";
                            if event {
                                if let Some((s, c)) = script.refuse_event {
                                    return problem(s, c);
                                }
                            }
                            let made = if event {
                                script.created.1
                            } else {
                                script.created.0
                            };
                            if made > 0 {
                                if let Some((s, c)) = script.refuse_again {
                                    return problem(s, c);
                                }
                            }
                            let n = made + 1;
                            let id = if event {
                                script.created.1 = n;
                                format!("e0000000000000e{n}")
                            } else {
                                script.created.0 = n;
                                format!("p0000000000000p{n}")
                            };
                            SbiResponse::with_status(201)
                                .with_header("Location", format!("{COLLECTION}/{id}"))
                                .with_body(body.to_string(), "application/json")
                        }
                        _ if lost => problem(404, SUBSCRIPTION_NOT_FOUND),
                        "POST" if path.ends_with("/assistance") => {
                            match script.assistance.pop_front() {
                                Some((s, c)) if s >= 300 => problem(s, c),
                                Some((s, _)) => SbiResponse::with_status(s),
                                None => SbiResponse::no_content(),
                            }
                        }
                        "DELETE" => match script.delete.pop_front() {
                            Some((s, c)) if s >= 300 => problem(s, c),
                            Some((s, _)) => SbiResponse::with_status(s),
                            None => SbiResponse::no_content(),
                        },
                        _ => SbiResponse::with_status(404),
                    }
                }
            })
            .await
            .expect("stub SENF");
        Stub {
            seen,
            script,
            port,
            _server: server,
        }
    }

    /// A stub NRF: discovery points at `senf_port` (none with `None`), and
    /// every token request is granted.
    pub(crate) async fn start_stub_nrf(senf_port: Option<u16>) -> Stub {
        let seen = Arc::new(Mutex::new(Vec::<Seen>::new()));
        let (listener, _) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let port = listener.local_addr().unwrap().port();
        let server = SbiServer::on_listener(SbiServerConfig::default(), listener);
        let seen2 = seen.clone();
        server
            .start(move |req: SbiRequest| {
                let seen = seen2.clone();
                async move {
                    seen.lock().unwrap().push(Seen {
                        method: req.header.method.clone(),
                        path: req.header.uri.clone(),
                        bearer: None,
                        body: json!(req.http.params),
                    });
                    if req.header.uri.starts_with("/nnrf-disc/") {
                        let instances = match senf_port {
                            Some(p) => json!([{"nfType": "SENF", "nfServices": [{
                                "serviceName": "nsenf-sensing",
                                "ipEndPoints": [{"ipv4Address": "127.0.0.1", "port": p}]}]}]),
                            None => json!([]),
                        };
                        return SbiResponse::ok().with_body(
                            json!({"nfInstances": instances}).to_string(),
                            "application/json",
                        );
                    }
                    SbiResponse::ok().with_body(
                        json!({"access_token": "aGVhZA.Ym9keQ.c2ln", "token_type": "Bearer",
                               "expires_in": 3600, "scope": NSENF_SERVICE})
                        .to_string(),
                        "application/json",
                    )
                }
            })
            .await
            .expect("stub NRF");
        Stub {
            seen,
            script: Arc::default(),
            port,
            _server: server,
        }
    }

    pub(crate) fn temp_dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "nsenf-af-probe-{name}-{}-{}",
            std::process::id(),
            now_ms()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// A probe config against `senf_port`, with its Notify listener bound.
    fn probe(dir: &Path, senf_port: u16, extra: &str) -> (Config, std::net::TcpListener, u16) {
        probe_with_area(dir, senf_port, extra, r#"{"nofly":1}"#)
    }

    pub(crate) fn probe_with_area(
        dir: &Path,
        senf_port: u16,
        extra: &str,
        event_area: &str,
    ) -> (Config, std::net::TcpListener, u16) {
        let (listener, _) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let port = listener.local_addr().unwrap().port();
        let args = format!(
            "--senf http://127.0.0.1:{senf_port} --af-id af-1 --notify-bind 127.0.0.1:{port} \
             --notify-base http://127.0.0.1:{port} --target-area {{\"t\":1}} \
             --event-area {event_area} --window-s 600 --out-dir {} --wait-s 2 {extra}",
            dir.display()
        );
        (parse_args(&argv(&args)).expect("valid"), listener, port)
    }

    pub(crate) fn lines(dir: &Path, name: &str) -> Vec<Value> {
        std::fs::read_to_string(dir.join(name))
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str(l).expect("JSONL"))
            .collect()
    }

    pub(crate) async fn until(what: &str, mut f: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !f() {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// The correlation id the probe sent for `role`'s Subscribe.
    pub(crate) fn correlation(stub: &Stub, mode: &str) -> String {
        stub.seen()
            .iter()
            .find(|s| s.path == COLLECTION && s.body["reportingMode"]["type"] == mode)
            .and_then(|s| {
                s.body["notificationCorrelationId"]
                    .as_str()
                    .map(str::to_string)
            })
            .expect("subscribed")
    }

    pub(crate) async fn notify(port: u16, path: &str, body: &str) -> u16 {
        SbiClient::with_host_port("127.0.0.1", port)
            .send_request(SbiRequest::post(path).with_body(body.to_string(), "application/json"))
            .await
            .expect("delivered")
            .status
    }

    /// `af.jsonl`'s records of `action`.
    pub(crate) fn actions(dir: &Path, action: &str) -> Vec<Value> {
        lines(dir, "af.jsonl")
            .into_iter()
            .filter(|l| l["action"] == action)
            .collect()
    }

    /// Append one truth point, for the feed's next POST.
    fn add_truth(truth: &Path, t_ms: u64) {
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(truth)
            .unwrap();
        writeln!(f, "{{\"t_ms\":{t_ms},\"x\":1,\"y\":0,\"z\":30}}").unwrap();
    }

    /// A probe with `--truth`, whose re-subscribe settles in `settle` and
    /// backs off from `backoff`.
    fn resubscribing_probe(
        dir: &Path,
        senf_port: u16,
        settle_ms: u64,
        backoff_ms: u64,
    ) -> (Config, std::net::TcpListener, u16, PathBuf) {
        let truth = dir.join("truth.jsonl");
        let (mut cfg, listener, port) =
            probe(dir, senf_port, &format!("--truth {}", truth.display()));
        cfg.resubscribe_settle = Duration::from_millis(settle_ms);
        cfg.resubscribe_backoff = Duration::from_millis(backoff_ms);
        (cfg, listener, port, truth)
    }

    fn subscribes(stub: &Stub, mode: &str) -> Vec<Value> {
        stub.seen()
            .into_iter()
            .filter(|s| s.method == "POST" && s.path == COLLECTION)
            .filter(|s| s.body["reportingMode"]["type"] == mode)
            .map(|s| s.body)
            .collect()
    }

    fn subscribed(dir: &Path) -> usize {
        lines(dir, "af.jsonl")
            .iter()
            .filter(|l| l["action"] == "subscribed")
            .count()
    }

    // ---- the self-test -----------------------------------------------------

    /// Discovery, both Subscribes, and every Notify recorded as it came: two
    /// objectIds in one report (a ghost), flapping ENTERING/LEAVING, garbage
    /// refused 400, the terminations, and an S-P Notify after its termination
    /// refused. It ends 0 without a DELETE (SENF ended both).
    #[tokio::test]
    async fn the_probe_records_every_notify_and_ends_on_the_terminations() {
        let senf = start_stub_senf(Script::default()).await;
        let nrf = start_stub_nrf(Some(senf.port)).await;
        let dir = temp_dir("story");
        let (mut cfg, listener, port) = probe(&dir, senf.port, "");
        cfg.senf = None;
        cfg.nrf = Some(format!("http://127.0.0.1:{}", nrf.port));
        let (_stop_tx, stop) = watch::channel(false);
        let run = tokio::spawn(run(cfg, listener, stop));
        until("both subscriptions", || subscribed(&dir) == 2).await;

        let disc: Vec<Seen> = nrf
            .seen()
            .into_iter()
            .filter(|s| s.path == "/nnrf-disc/v1/nf-instances")
            .collect();
        assert_eq!(disc.len(), 1);
        assert_eq!(
            disc[0].body,
            json!({"target-nf-type": "SENF", "requester-nf-type": "AF",
                   "service-names": "nsenf-sensing"})
        );
        let subs: Vec<Seen> = senf
            .seen()
            .into_iter()
            .filter(|s| s.path == COLLECTION)
            .collect();
        assert_eq!(subs.len(), 2);
        assert_eq!(
            subs[0].body["reportingMode"]["type"], "PERIODIC",
            "S-P first"
        );
        assert!(
            subs.iter().all(|s| s.bearer.is_none()),
            "no token without --oauth2-key"
        );
        let (p, e) = (
            correlation(&senf, "PERIODIC"),
            correlation(&senf, "EVENT_TRIGGERED"),
        );
        assert_ne!(p, e);

        let report = |id: u64, objects: Value| {
            json!({"notificationCorrelationId": p, "reportId": id, "objects": objects}).to_string()
        };
        let event = |t: &str| {
            json!({"notificationCorrelationId": e, "reportId": 0,
                   "event": {"type": t, "objectId": "7", "eventTime": "2026-12-18T13:20:01.000Z"}})
            .to_string()
        };
        assert_eq!(notify(port, "/s-p", &report(0, json!([]))).await, 204);
        let ghost = json!([{"objectId": "7"}, {"objectId": "9"}]);
        assert_eq!(notify(port, "/s-p", &report(1, ghost)).await, 204);
        for t in [
            "OBJECT_ENTERING_AREA",
            "OBJECT_LEAVING_AREA",
            "OBJECT_ENTERING_AREA",
            "OBJECT_LEAVING_AREA",
        ] {
            assert_eq!(notify(port, "/s-e", &event(t)).await, 204, "{t}");
        }
        for (path, garbage) in [
            ("/s-p", "not json".to_string()),
            ("/s-p", "[1]".to_string()),
            ("/s-p", json!({"reportId": 2, "objects": []}).to_string()),
            (
                "/s-p",
                json!({"notificationCorrelationId": "other", "reportId": 2, "objects": []})
                    .to_string(),
            ),
            ("/s-e", report(2, json!([]))),
            (
                "/s-p",
                json!({"notificationCorrelationId": p, "reportId": "x", "objects": []}).to_string(),
            ),
        ] {
            assert_eq!(notify(port, path, &garbage).await, 400, "{path} {garbage}");
        }
        let end = |c: &str| {
            json!({"notificationCorrelationId": c, "terminationCause": "SENSING_TIME_WINDOW_ENDED"})
                .to_string()
        };
        assert_eq!(notify(port, "/s-p", &end(&p)).await, 204);
        assert_eq!(
            notify(port, "/s-p", &report(3, json!([]))).await,
            400,
            "after its end"
        );
        assert_eq!(
            notify(port, "/s-p", &end(&p)).await,
            400,
            "a second termination"
        );
        assert!(!run.is_finished(), "S-E is still live");
        assert_eq!(notify(port, "/s-e", &end(&e)).await, 204);
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), run)
                .await
                .unwrap()
                .unwrap(),
            EXIT_OK
        );

        assert_eq!(
            senf.count("DELETE", ""),
            0,
            "SENF ended both; nothing to delete"
        );
        let notifies = lines(&dir, "af-notifies.jsonl");
        let kinds: Vec<&str> = notifies
            .iter()
            .map(|n| n["kind"].as_str().unwrap())
            .collect();
        assert_eq!(
            kinds,
            [
                "report",
                "report",
                "event",
                "event",
                "event",
                "event",
                "rejected",
                "rejected",
                "rejected",
                "rejected",
                "rejected",
                "rejected",
                "termination",
                "rejected",
                "rejected",
                "termination"
            ]
        );
        assert_eq!(
            notifies[1]["body"]["objects"].as_array().unwrap().len(),
            2,
            "the ghost kept"
        );
        assert_eq!(notifies[2]["sub"], "e0000000000000e1");
        assert_eq!(notifies[6]["body"], "not json");
        assert_eq!(notifies[13]["reason"], "the subscription has ended");
        assert!(notifies
            .iter()
            .filter(|n| n["kind"] == "rejected")
            .all(|n| n["status"] == 400));
        let terminated: Vec<Value> = lines(&dir, "af.jsonl")
            .into_iter()
            .filter(|l| l["action"] == "terminated")
            .collect();
        assert_eq!(terminated.len(), 2);
        assert!(terminated
            .iter()
            .all(|t| t["cause"] == "SENSING_TIME_WINDOW_ENDED"));
    }

    /// Plan §7.33: S-E refused 403 AREA_NOT_ALLOWED → exit 3, the cause
    /// recorded, and the S-P SENF had accepted is deleted.
    #[tokio::test]
    async fn a_refused_subscribe_deletes_the_accepted_one_and_exits_3() {
        let senf = start_stub_senf(Script {
            refuse_event: Some((403, "AREA_NOT_ALLOWED")),
            ..Script::default()
        })
        .await;
        let dir = temp_dir("refused");
        let (cfg, listener, _) = probe(&dir, senf.port, "--truth /nonexistent/truth.jsonl");
        let (_stop_tx, stop) = watch::channel(false);
        assert_eq!(run(cfg, listener, stop).await, EXIT_REFUSED);
        let refused: Vec<Value> = lines(&dir, "af.jsonl")
            .into_iter()
            .filter(|l| l["action"] == "refused")
            .collect();
        assert_eq!(refused.len(), 1);
        assert_eq!(refused[0]["role"], "event");
        assert_eq!(refused[0]["status"], "403");
        assert_eq!(refused[0]["cause"], "AREA_NOT_ALLOWED");
        let deletes: Vec<String> = senf
            .seen()
            .into_iter()
            .filter(|s| s.method == "DELETE")
            .map(|s| s.path)
            .collect();
        assert_eq!(deletes, [format!("{COLLECTION}/p0000000000000p1")]);
        assert_eq!(
            senf.count("POST", "/assistance"),
            0,
            "no assistance after a refusal"
        );
    }

    /// No SENF at the NRF within --wait-s: exit 4. Then, on another run, a
    /// signal after both Subscribes deletes both and exits 0.
    #[tokio::test]
    async fn no_senf_is_exit_4_and_a_signal_deletes_both() {
        // Discovery finds nothing within --wait-s.
        let nrf = start_stub_nrf(None).await;
        let dir = temp_dir("nosenf");
        let (mut cfg, listener, _) = probe(&dir, 1, "");
        cfg.senf = None;
        cfg.nrf = Some(format!("http://127.0.0.1:{}", nrf.port));
        cfg.wait = Duration::from_millis(300);
        let (_stop_tx, stop) = watch::channel(false);
        assert_eq!(run(cfg, listener, stop).await, EXIT_UNREACHABLE);

        // A signal after both subscriptions: DELETE each, exit 0.
        let senf = start_stub_senf(Script::default()).await;
        let dir = temp_dir("signal");
        let (cfg, listener, _) = probe(&dir, senf.port, "");
        let (stop_tx, stop) = watch::channel(false);
        let run = tokio::spawn(run(cfg, listener, stop));
        until("both subscriptions", || subscribed(&dir) == 2).await;
        stop_tx.send(true).unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), run)
                .await
                .unwrap()
                .unwrap(),
            EXIT_OK
        );
        let mut deletes: Vec<String> = senf
            .seen()
            .into_iter()
            .filter(|s| s.method == "DELETE")
            .map(|s| s.path)
            .collect();
        deletes.sort();
        assert_eq!(
            deletes,
            [
                format!("{COLLECTION}/e0000000000000e1"),
                format!("{COLLECTION}/p0000000000000p1")
            ]
        );
    }

    /// No termination by the window end plus grace: exit 5 after deleting both.
    #[tokio::test]
    async fn a_missing_termination_is_exit_5() {
        let senf = start_stub_senf(Script::default()).await;
        let dir = temp_dir("noterm");
        let (mut cfg, listener, _) = probe(&dir, senf.port, "");
        cfg.window = Window::FromNow { seconds: 1 };
        cfg.grace = Duration::from_millis(200);
        let (_stop_tx, stop) = watch::channel(false);
        let code = tokio::time::timeout(Duration::from_secs(10), run(cfg, listener, stop))
            .await
            .expect("ends");
        assert_eq!(code, EXIT_NO_TERMINATION);
        assert_eq!(senf.count("DELETE", ""), 2);
    }

    /// The assistance feed: complete lines only, malformed and out-of-order
    /// points skipped, ascending tMs within and across batches, a 500
    /// INSUFFICIENT_RESOURCES batch dropped (not retried), and nothing after
    /// S-P's termination.
    #[tokio::test]
    async fn assistance_sends_the_complete_truth_in_order_until_s_p_ends() {
        let senf = start_stub_senf(Script {
            assistance: VecDeque::from([(204, ""), (500, "INSUFFICIENT_RESOURCES")]),
            ..Script::default()
        })
        .await;
        let dir = temp_dir("assist");
        let truth = dir.join("truth.jsonl");
        let (cfg, listener, port) = probe(&dir, senf.port, &format!("--truth {}", truth.display()));
        let (_stop_tx, stop) = watch::channel(false);
        let run = tokio::spawn(run(cfg, listener, stop));
        until("both subscriptions", || subscribed(&dir) == 2).await;

        let line = |t: u64, x: f64| format!("{{\"t_ms\":{t},\"x\":{x},\"y\":0,\"z\":30}}\n");
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&truth)
            .unwrap();
        // Batch 1 (204): 1000, 1100; a malformed line; 1050 out of order; a partial line.
        write!(
            f,
            "{}not json\n{}{}{{\"t_ms\":1200,",
            line(1000, 1.0),
            line(1100, 2.25),
            line(1050, 9.0)
        )
        .unwrap();
        f.flush().unwrap();
        until("batch 1", || senf.count("POST", "/assistance") == 1).await;
        // Batch 2 (500, dropped): the partial line completed, and 1300.
        write!(f, "\"x\":3,\"y\":0,\"z\":30}}\n{}", line(1300, 4.0)).unwrap();
        f.flush().unwrap();
        until("batch 2", || senf.count("POST", "/assistance") == 2).await;
        // Batch 3 (204): 1400. The dropped points are not sent again.
        write!(f, "{}", line(1400, 5.0)).unwrap();
        f.flush().unwrap();
        until("batch 3", || senf.count("POST", "/assistance") == 3).await;

        let p = correlation(&senf, "PERIODIC");
        let end = json!({"notificationCorrelationId": p, "terminationCause": "SENSING_TIME_WINDOW_ENDED"});
        assert_eq!(notify(port, "/s-p", &end.to_string()).await, 204);
        write!(f, "{}", line(1500, 6.0)).unwrap();
        f.flush().unwrap();
        tokio::time::sleep(ASSISTANCE_PERIOD * 2).await;

        let posts: Vec<Seen> = senf
            .seen()
            .into_iter()
            .filter(|s| s.path.ends_with("/assistance"))
            .collect();
        assert_eq!(posts.len(), 3, "nothing after S-P ended, and no retry");
        assert!(posts
            .iter()
            .all(|s| s.path == assistance_path("p0000000000000p1")));
        let times: Vec<Vec<u64>> = posts
            .iter()
            .map(|s| {
                s.body["truth"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|e| e["tMs"].as_u64().unwrap())
                    .collect()
            })
            .collect();
        assert_eq!(times, [vec![1000, 1100], vec![1200, 1300], vec![1400]]);
        assert_eq!(
            posts[0].body["truth"][1]["positionEnuM"],
            json!({"e": 2.25, "n": 0.0, "u": 30.0})
        );

        let actions = lines(&dir, "af.jsonl");
        let dropped: Vec<&Value> = actions.iter().filter(|a| a["dropped"] == true).collect();
        assert_eq!(dropped.len(), 1);
        assert_eq!(dropped[0]["cause"], "INSUFFICIENT_RESOURCES");
        assert_eq!(dropped[0]["n"], 2);
        let ended = actions
            .iter()
            .find(|a| a["action"] == "assistance-ended")
            .expect("ended");
        assert_eq!(
            (
                &ended["sent"],
                &ended["dropped"],
                &ended["malformed"],
                &ended["outOfOrder"]
            ),
            (&json!(3), &json!(2), &json!(1), &json!(1))
        );

        let e = correlation(&senf, "EVENT_TRIGGERED");
        let end = json!({"notificationCorrelationId": e, "terminationCause": "SENSING_TIME_WINDOW_ENDED"});
        assert_eq!(notify(port, "/s-e", &end.to_string()).await, 204);
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), run)
                .await
                .unwrap()
                .unwrap(),
            EXIT_OK
        );
    }

    // ---- re-subscribing (nextgcore#2543) -----------------------------------

    /// SENF restarted and lost both: the S-P assistance POST's 404
    /// SUBSCRIPTION_NOT_FOUND re-creates both, with the bodies SENF accepted
    /// (the same window and correlation ids), after DELETEing the old S-E.
    /// The feed and the Notifies follow the new ids, and the new
    /// subscriptions' terminations end the run 0.
    #[tokio::test]
    async fn a_lost_subscription_is_created_again_and_the_run_ends_0() {
        let senf = start_stub_senf(Script::default()).await;
        let dir = temp_dir("resub");
        let (cfg, listener, port, truth) = resubscribing_probe(&dir, senf.port, 50, 10_000);
        let (_stop_tx, stop) = watch::channel(false);
        let run = tokio::spawn(run(cfg, listener, stop));
        until("both subscriptions", || subscribed(&dir) == 2).await;
        add_truth(&truth, 1000);
        until("assistance 1", || senf.count("POST", "/assistance") == 1).await;

        senf.lose(&["p0000000000000p1", "e0000000000000e1"]);
        add_truth(&truth, 1100);
        until("both again", || subscribed(&dir) == 4).await;

        let attempts = actions(&dir, "resubscribe");
        assert_eq!(attempts.len(), 1);
        assert_eq!(
            (
                &attempts[0]["attempt"],
                &attempts[0]["lost"],
                &attempts[0]["cause"]
            ),
            (
                &json!(1),
                &json!("p0000000000000p1"),
                &json!("SUBSCRIPTION_NOT_FOUND")
            )
        );
        let deletes = actions(&dir, "resubscribe-delete");
        assert_eq!(deletes.len(), 1, "only the S-E is deleted: {deletes:?}");
        assert_eq!(
            (
                &deletes[0]["role"],
                &deletes[0]["sub"],
                &deletes[0]["status"]
            ),
            (&json!("event"), &json!("e0000000000000e1"), &json!("404"))
        );
        let again: Vec<Value> = actions(&dir, "subscribed")
            .into_iter()
            .filter(|a| a["resubscribe"] == 1)
            .collect();
        let ids: Vec<&Value> = again.iter().map(|a| &a["sub"]).collect();
        assert_eq!(
            ids,
            [&json!("p0000000000000p2"), &json!("e0000000000000e2")]
        );
        for mode in ["PERIODIC", "EVENT_TRIGGERED"] {
            let bodies = subscribes(&senf, mode);
            assert_eq!(bodies.len(), 2, "{mode}");
            assert_eq!(bodies[0], bodies[1], "{mode}: the same request again");
        }
        assert_eq!(senf.count("DELETE", "p0000000000000p1"), 0);

        // The feed follows the new S-P, and so does the Notify record.
        add_truth(&truth, 1200);
        until("assistance to p2", || {
            senf.count("POST", "p0000000000000p2/assistance") == 1
        })
        .await;
        let p = correlation(&senf, "PERIODIC");
        let report = json!({"notificationCorrelationId": p, "reportId": 0, "objects": []});
        assert_eq!(notify(port, "/s-p", &report.to_string()).await, 204);
        let notifies = lines(&dir, "af-notifies.jsonl");
        assert_eq!(notifies.last().unwrap()["sub"], "p0000000000000p2");

        for (path, mode) in [("/s-p", "PERIODIC"), ("/s-e", "EVENT_TRIGGERED")] {
            let end = json!({"notificationCorrelationId": correlation(&senf, mode),
                             "terminationCause": "SENSING_TIME_WINDOW_ENDED"});
            assert_eq!(notify(port, path, &end.to_string()).await, 204);
        }
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), run)
                .await
                .unwrap()
                .unwrap(),
            EXIT_OK
        );
        assert_eq!(
            senf.count("POST", COLLECTION) - senf.count("POST", "/assistance"),
            4
        );
    }

    /// SENF notifies before the AF has read its 201 (nextgcore#2586): the
    /// report counts under the subscription that Subscribe creates, the first
    /// one and a re-subscribe's, with the time it arrived.
    #[tokio::test]
    async fn a_notify_before_the_201_belongs_to_the_created_subscription() {
        let senf = start_stub_senf(Script::default()).await;
        let dir = temp_dir("early");
        let (cfg, listener, port, truth) = resubscribing_probe(&dir, senf.port, 50, 10_000);
        let early = |id: u32| Some((port, "/s-p", json!({"reportId": id, "objects": []})));
        senf.script.lock().unwrap().notify_first = early(0);
        let (stop_tx, stop) = watch::channel(false);
        let run = tokio::spawn(run(cfg, listener, stop));
        until("both subscriptions", || subscribed(&dir) == 2).await;

        senf.lose(&["p0000000000000p1", "e0000000000000e1"]);
        senf.script.lock().unwrap().notify_first = early(1);
        add_truth(&truth, 1000);
        until("both again", || subscribed(&dir) == 4).await;
        let p = correlation(&senf, "PERIODIC");
        let next = json!({"notificationCorrelationId": p, "reportId": 2, "objects": []});
        assert_eq!(notify(port, "/s-p", &next.to_string()).await, 204);

        assert_eq!(senf.script.lock().unwrap().notify_answers, [204, 204]);
        let reports = lines(&dir, "af-notifies.jsonl");
        let got: Vec<_> = reports
            .iter()
            .map(|r| (r["sub"].as_str(), r["body"]["reportId"].as_u64()))
            .collect();
        let (p1, p2) = (Some("p0000000000000p1"), Some("p0000000000000p2"));
        assert_eq!(got, [(p1, Some(0)), (p2, Some(1)), (p2, Some(2))]);
        let created: Vec<u64> = actions(&dir, "subscribed")
            .iter()
            .filter(|a| a["role"] == "periodic")
            .map(|a| a["tMs"].as_u64().unwrap())
            .collect();
        for (report, created) in reports.iter().zip(created) {
            let came = report["tMs"].as_u64().unwrap();
            assert!(came + 100 <= created, "{report} created {created}");
        }
        stop_tx.send(true).unwrap();
        assert_eq!(run.await.unwrap(), EXIT_OK);
    }

    /// A refused re-subscribe creates nothing: a Notify that came meanwhile
    /// keeps the id the subscription had.
    #[tokio::test]
    async fn a_notify_during_a_refused_resubscribe_is_kept() {
        let senf = start_stub_senf(Script {
            refuse_again: Some((403, "FORBIDDEN")),
            ..Script::default()
        })
        .await;
        let dir = temp_dir("early-refused");
        let (cfg, listener, port, truth) = resubscribing_probe(&dir, senf.port, 50, 10_000);
        let (stop_tx, stop) = watch::channel(false);
        let run = tokio::spawn(run(cfg, listener, stop));
        until("both subscriptions", || subscribed(&dir) == 2).await;
        senf.lose(&["p0000000000000p1", "e0000000000000e1"]);
        let report = json!({"reportId": 7, "objects": []});
        senf.script.lock().unwrap().notify_first = Some((port, "/s-p", report));
        add_truth(&truth, 1000);
        until("the refusals", || {
            actions(&dir, "resubscribe-refused").len() == 2
        })
        .await;
        let reports = lines(&dir, "af-notifies.jsonl");
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0]["sub"], "p0000000000000p1");
        assert_eq!(reports[0]["body"]["reportId"], 7);
        stop_tx.send(true).unwrap();
        assert_eq!(run.await.unwrap(), EXIT_OK);
    }

    /// The off arm, from its real record (OpenShift, d442a `off`): senfd's
    /// assistance route is off, so every POST gets main.rs's generic 404
    /// RESOURCE_NOT_FOUND (224 of them in that run's af.jsonl). They never
    /// re-subscribe; nor does SUBSCRIPTION_NOT_FOUND on another status.
    #[tokio::test]
    async fn only_a_404_subscription_not_found_resubscribes() {
        let senf = start_stub_senf(Script {
            assistance: VecDeque::from([
                (404, "RESOURCE_NOT_FOUND"),
                (404, "RESOURCE_NOT_FOUND"),
                (403, "SUBSCRIPTION_NOT_FOUND"),
            ]),
            ..Script::default()
        })
        .await;
        let dir = temp_dir("off");
        let (cfg, listener, _, truth) = resubscribing_probe(&dir, senf.port, 10, 10);
        let (stop_tx, stop) = watch::channel(false);
        let run = tokio::spawn(run(cfg, listener, stop));
        until("both subscriptions", || subscribed(&dir) == 2).await;
        for (i, t) in [1000, 1100, 1200].into_iter().enumerate() {
            add_truth(&truth, t);
            until("a refused assistance", || {
                senf.count("POST", "/assistance") == i + 1
            })
            .await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        stop_tx.send(true).unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), run)
                .await
                .unwrap()
                .unwrap(),
            EXIT_OK
        );
        let dropped: Vec<Value> = actions(&dir, "assistance")
            .into_iter()
            .filter(|a| a["dropped"] == true)
            .collect();
        let causes: Vec<&Value> = dropped.iter().map(|a| &a["cause"]).collect();
        assert_eq!(
            causes,
            [
                &json!("RESOURCE_NOT_FOUND"),
                &json!("RESOURCE_NOT_FOUND"),
                &json!("SUBSCRIPTION_NOT_FOUND")
            ]
        );
        assert!(actions(&dir, "resubscribe").is_empty());
        assert_eq!(subscribes(&senf, "PERIODIC").len(), 1);
        assert_eq!(subscribes(&senf, "EVENT_TRIGGERED").len(), 1);
    }

    /// S-P's termination lands while the loss settles (SENF removed it at
    /// its window end, then notified): it is not created again.
    #[tokio::test]
    async fn a_termination_while_it_settles_is_not_resubscribed() {
        let senf = start_stub_senf(Script::default()).await;
        let dir = temp_dir("settle");
        let (cfg, listener, port, truth) = resubscribing_probe(&dir, senf.port, 800, 10);
        let (stop_tx, stop) = watch::channel(false);
        let run = tokio::spawn(run(cfg, listener, stop));
        until("both subscriptions", || subscribed(&dir) == 2).await;
        senf.lose(&["p0000000000000p1"]);
        add_truth(&truth, 1000);
        until("the 404", || senf.count("POST", "/assistance") == 1).await;
        let end = json!({"notificationCorrelationId": correlation(&senf, "PERIODIC"),
                         "terminationCause": "SENSING_TIME_WINDOW_ENDED"});
        assert_eq!(notify(port, "/s-p", &end.to_string()).await, 204);
        tokio::time::sleep(Duration::from_millis(1200)).await;
        stop_tx.send(true).unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), run)
                .await
                .unwrap()
                .unwrap(),
            EXIT_OK
        );
        assert!(actions(&dir, "resubscribe").is_empty());
        assert_eq!(subscribes(&senf, "PERIODIC").len(), 1);
    }

    /// SENF refuses every Subscribe again: 3 attempts, each after the last's
    /// backoff (1.2 s, then 2.4 s; the 404s inside it change nothing), then
    /// none; the run ends 5 at the window end.
    #[tokio::test]
    async fn refused_resubscribes_stop_after_3_and_back_off() {
        let senf = start_stub_senf(Script {
            refuse_again: Some((403, "SUBSCRIPTION_NOT_ALLOWED")),
            ..Script::default()
        })
        .await;
        let dir = temp_dir("bound");
        let (mut cfg, listener, _, truth) = resubscribing_probe(&dir, senf.port, 10, 1200);
        cfg.window = Window::FromNow { seconds: 10 };
        cfg.grace = Duration::from_millis(200);
        let (_stop_tx, stop) = watch::channel(false);
        let run = tokio::spawn(run(cfg, listener, stop));
        until("both subscriptions", || subscribed(&dir) == 2).await;
        senf.lose(&["p0000000000000p1"]);
        // Two new points a second: every feed round POSTs, and gets the 404.
        let writer = {
            let truth = truth.clone();
            tokio::spawn(async move {
                for i in 0..20u64 {
                    add_truth(&truth, 1000 + i * 100);
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            })
        };
        let code = tokio::time::timeout(Duration::from_secs(14), run)
            .await
            .unwrap()
            .unwrap();
        writer.abort();
        assert_eq!(code, EXIT_NO_TERMINATION);
        let attempts = actions(&dir, "resubscribe");
        let k: Vec<&Value> = attempts.iter().map(|a| &a["attempt"]).collect();
        assert_eq!(k, [&json!(1), &json!(2), &json!(3)]);
        let t: Vec<u64> = attempts
            .iter()
            .map(|a| a["tMs"].as_u64().unwrap())
            .collect();
        assert!(t[1] - t[0] >= 1200 && t[2] - t[1] >= 2400, "backoff: {t:?}");
        let lost_posts = senf.count("POST", "p0000000000000p1/assistance");
        assert!(
            lost_posts >= 6,
            "404s inside the backoff and after: {lost_posts}"
        );
        // Each attempt re-POSTs S-P (refused) and, after a 204 DELETE, S-E
        // (refused): never more.
        assert_eq!(subscribes(&senf, "PERIODIC").len(), 4);
        assert_eq!(subscribes(&senf, "EVENT_TRIGGERED").len(), 4);
        assert_eq!(actions(&dir, "resubscribe-refused").len(), 6);
    }

    /// The bound holds even when the backoff lets every feed round try: 3
    /// attempts, then the 404s change nothing.
    #[tokio::test]
    async fn no_more_than_3_attempts_however_short_the_backoff() {
        let senf = start_stub_senf(Script {
            refuse_again: Some((403, "SUBSCRIPTION_NOT_ALLOWED")),
            ..Script::default()
        })
        .await;
        let dir = temp_dir("bound3");
        let (mut cfg, listener, _, truth) = resubscribing_probe(&dir, senf.port, 10, 10);
        cfg.window = Window::FromNow { seconds: 7 };
        cfg.grace = Duration::from_millis(200);
        let (_stop_tx, stop) = watch::channel(false);
        let run = tokio::spawn(run(cfg, listener, stop));
        until("both subscriptions", || subscribed(&dir) == 2).await;
        senf.lose(&["p0000000000000p1"]);
        let writer = {
            let truth = truth.clone();
            tokio::spawn(async move {
                for i in 0..14u64 {
                    add_truth(&truth, 1000 + i * 100);
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            })
        };
        let code = tokio::time::timeout(Duration::from_secs(12), run)
            .await
            .unwrap()
            .unwrap();
        writer.abort();
        assert_eq!(code, EXIT_NO_TERMINATION);
        let lost_posts = senf.count("POST", "p0000000000000p1/assistance");
        assert!(
            lost_posts >= 5,
            "404s after the third attempt: {lost_posts}"
        );
        assert_eq!(actions(&dir, "resubscribe").len(), 3);
        assert_eq!(subscribes(&senf, "PERIODIC").len(), 4);
    }

    /// The loss settles past the window end (less than 1 s left): nothing is
    /// created, the skip is recorded once, and the run ends 5.
    #[tokio::test]
    async fn no_resubscribe_at_the_window_end() {
        let senf = start_stub_senf(Script::default()).await;
        let dir = temp_dir("late");
        let (mut cfg, listener, _, truth) = resubscribing_probe(&dir, senf.port, 1500, 10);
        cfg.window = Window::FromNow { seconds: 2 };
        // Past the settle, so the probe is still running when it ends.
        cfg.grace = Duration::from_millis(2000);
        let (_stop_tx, stop) = watch::channel(false);
        let run = tokio::spawn(run(cfg, listener, stop));
        until("both subscriptions", || subscribed(&dir) == 2).await;
        senf.lose(&["p0000000000000p1", "e0000000000000e1"]);
        add_truth(&truth, 1000);
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(8), run)
                .await
                .unwrap()
                .unwrap(),
            EXIT_NO_TERMINATION
        );
        assert!(actions(&dir, "resubscribe").is_empty());
        let skipped = actions(&dir, "resubscribe-skipped");
        assert_eq!(skipped.len(), 1);
        assert_eq!(skipped[0]["reason"], "window-ended");
        assert_eq!(subscribes(&senf, "PERIODIC").len(), 1);
    }

    /// The old S-E's DELETE fails (not 204, not SUBSCRIPTION_NOT_FOUND): it
    /// may still be live, so it is left alone; S-P is created again.
    #[tokio::test]
    async fn an_s_e_whose_delete_fails_is_left_alone() {
        let senf = start_stub_senf(Script {
            delete: VecDeque::from([(500, "SYSTEM_FAILURE")]),
            ..Script::default()
        })
        .await;
        let dir = temp_dir("sedel");
        let (cfg, listener, _, truth) = resubscribing_probe(&dir, senf.port, 10, 10_000);
        let (stop_tx, stop) = watch::channel(false);
        let run = tokio::spawn(run(cfg, listener, stop));
        until("both subscriptions", || subscribed(&dir) == 2).await;
        senf.lose(&["p0000000000000p1"]);
        add_truth(&truth, 1000);
        until("S-P again", || subscribed(&dir) == 3).await;
        stop_tx.send(true).unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), run)
                .await
                .unwrap()
                .unwrap(),
            EXIT_OK
        );
        let deletes = actions(&dir, "resubscribe-delete");
        assert_eq!(deletes.len(), 1);
        assert_eq!(deletes[0]["status"], "500");
        assert_eq!(subscribes(&senf, "EVENT_TRIGGERED").len(), 1);
        assert_eq!(subscribes(&senf, "PERIODIC").len(), 2);
        let again: Vec<Value> = actions(&dir, "subscribed")
            .into_iter()
            .filter(|a| a["resubscribe"] == 1)
            .collect();
        assert_eq!(again.len(), 1);
        assert_eq!(again[0]["role"], "periodic");
    }

    /// With --oauth2-key, every SENF request carries the NRF's token.
    #[tokio::test]
    async fn the_token_rides_every_senf_request() {
        let senf = start_stub_senf(Script::default()).await;
        let nrf = start_stub_nrf(Some(senf.port)).await;
        let dir = temp_dir("oauth2");
        let key = dir.join("af-cca.pem");
        nextgcore_sbi::oauth::load_or_create_es256_key(&key).expect("a key");
        let truth = dir.join("truth.jsonl");
        std::fs::write(&truth, "{\"t_ms\":1,\"x\":0,\"y\":0,\"z\":0}\n").unwrap();
        let (cfg, listener, _) = probe(
            &dir,
            senf.port,
            &format!(
                "--nrf http://127.0.0.1:{} --oauth2-key {} \
                 --instance-id 6f0d5a39-1a2b-4c3d-8e9f-0a1b2c3d4e5f --truth {}",
                nrf.port,
                key.display(),
                truth.display()
            ),
        );
        let (stop_tx, stop) = watch::channel(false);
        let run = tokio::spawn(run(cfg, listener, stop));
        until("an assistance POST", || {
            senf.count("POST", "/assistance") == 1
        })
        .await;
        stop_tx.send(true).unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), run)
                .await
                .unwrap()
                .unwrap(),
            EXIT_OK
        );
        let seen = senf.seen();
        assert_eq!(
            seen.len(),
            5,
            "two Subscribes, one assistance, two DELETEs: {seen:?}"
        );
        assert!(
            seen.iter()
                .all(|s| s.bearer.as_deref() == Some("Bearer aGVhZA.Ym9keQ.c2ln")),
            "{seen:?}"
        );
        assert!(nrf.count("POST", "") >= 1, "the token came from the NRF");
    }
}
