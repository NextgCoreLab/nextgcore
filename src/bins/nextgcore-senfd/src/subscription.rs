//! The Nsenf_SensingService subscription (TS 23.137 §7.3.2.2) and its
//! validation.
//!
//! **Non-normative JSON.** TS 23.137 lists the request's parameters (Table
//! 5.4.2-1, `23137-k00.txt` l.290-306) and the Subscribe inputs (§7.3.2.2
//! l.486: AF Identifier, Notification Target Address, Notification Correlation
//! ID), but no Stage 3 defines Nsenf. The member names here are this tree's,
//! in the TS 29.5xx style, and reuse TS 29.572 `GeographicArea` and TS 29.571
//! `DateTime` where the TS points at TS 23.032 shapes and times.
//!
//! A refusal carries a TS 29.500 Table 5.2.7.2-1 cause: `MANDATORY_IE_MISSING`,
//! `MANDATORY_IE_INCORRECT` or `OPTIONAL_IE_INCORRECT` (all 400), with the JSON
//! pointer of the offending member in `invalidParams`. Unknown members are
//! ignored (TS 29.501 §5.2.6 extensibility).

use crate::area::Polygon;
use serde_json::Value;

/// TS 23.137 Table 5.4.2-1 "Sensing Type".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SensingType {
    ObjectDetection,
    ObjectTracking,
}

impl SensingType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ObjectDetection => "OBJECT_DETECTION",
            Self::ObjectTracking => "OBJECT_TRACKING",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "OBJECT_DETECTION" => Some(Self::ObjectDetection),
            "OBJECT_TRACKING" => Some(Self::ObjectTracking),
            _ => None,
        }
    }
}

/// TS 23.137 Table 5.4.2-1 event conditions that senfd supports: "object
/// entering/leaving an area". The other three conditions of the table
/// (a point in time, an altitude range, an object count) are refused as
/// `MANDATORY_IE_INCORRECT` until a result path serves them.
///
/// **`areaName`** (non-normative, optional): a name for the area in senfd's
/// `SENF event=` log line, matching `[A-Za-z0-9._-]{1,64}`. Anything else is
/// refused `OPTIONAL_IE_INCORRECT`, so the log never carries a string the AF
/// chose freely. Without it the line names the condition's index.
#[derive(Debug, Clone, PartialEq)]
pub struct EventCondition {
    pub kind: EventKind,
    pub area: Polygon,
    pub name: Option<String>,
}

/// Whether `s` is a valid `areaName`: 1 to 64 of `[A-Za-z0-9._-]`.
pub fn is_area_name(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventKind {
    ObjectEnteringArea,
    ObjectLeavingArea,
}

/// TS 23.137 Table 5.4.2-1 "Sensing Reporting Mode".
#[derive(Debug, Clone, PartialEq)]
pub enum ReportingMode {
    /// A single result, optionally at `report_time_s` (epoch seconds).
    OneTime { report_time_s: Option<i64> },
    /// A result every `period_ms`, at most `max_reports` of them.
    Periodic {
        period_ms: u64,
        max_reports: Option<u64>,
    },
    /// A result when one of `conditions` is met.
    EventTriggered { conditions: Vec<EventCondition> },
}

impl ReportingMode {
    pub fn label(&self) -> &'static str {
        match self {
            Self::OneTime { .. } => "ONE_TIME",
            Self::Periodic { .. } => "PERIODIC",
            Self::EventTriggered { .. } => "EVENT_TRIGGERED",
        }
    }
}

/// Altitude range in metres above sea level (Table 5.4.2-1 "Altitude
/// information"). A reported `altitude` is above the WGS-84 ellipsoid instead
/// (TS 29.572, TS 23.032); `senf.tracking.origin.geoid_height` is the
/// difference.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AltitudeRange {
    pub min_m: f64,
    pub max_m: f64,
}

/// TS 23.137 §5.6 sensing performance parameters, as requested.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Spp {
    pub position_accuracy_m: Option<f64>,
    pub velocity_accuracy_mps: Option<f64>,
    pub missed_detection_probability: Option<f64>,
    pub false_alarm_probability: Option<f64>,
}

/// A validated Nsenf subscription.
#[derive(Debug, Clone, PartialEq)]
pub struct Subscription {
    pub af_id: String,
    pub notification_target_address: String,
    /// The authority of `notification_target_address`, lower-cased, as
    /// `(host, port)`; `port` is `None` when the URI gives none.
    pub notification_target: (String, Option<u16>),
    pub notification_correlation_id: String,
    pub sensing_type: SensingType,
    pub target_area: Polygon,
    pub altitude: Option<AltitudeRange>,
    /// The sensing time window, epoch seconds, `start < end`.
    pub window_s: (i64, i64),
    pub mode: ReportingMode,
    pub spp: Spp,
}

impl Subscription {
    /// Every polygon the subscription asks senfd to sense or watch: the target
    /// area and each event condition's area. The AF authorisation checks all
    /// of them.
    pub fn areas(&self) -> impl Iterator<Item = &Polygon> {
        let events: &[EventCondition] = match &self.mode {
            ReportingMode::EventTriggered { conditions } => conditions,
            _ => &[],
        };
        std::iter::once(&self.target_area).chain(events.iter().map(|c| &c.area))
    }
}

/// A 400 refusal: the TS 29.500 cause and the offending member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invalid {
    pub cause: &'static str,
    pub pointer: String,
    pub reason: String,
}

fn missing(pointer: &str) -> Invalid {
    Invalid {
        cause: "MANDATORY_IE_MISSING",
        pointer: pointer.to_string(),
        reason: "missing".into(),
    }
}

fn incorrect(pointer: impl Into<String>, reason: impl Into<String>) -> Invalid {
    Invalid {
        cause: "MANDATORY_IE_INCORRECT",
        pointer: pointer.into(),
        reason: reason.into(),
    }
}

fn optional_incorrect(pointer: impl Into<String>, reason: impl Into<String>) -> Invalid {
    Invalid {
        cause: "OPTIONAL_IE_INCORRECT",
        pointer: pointer.into(),
        reason: reason.into(),
    }
}

/// The largest identifier strings senfd stores.
const MAX_ID_LEN: usize = 256;
/// The shortest and longest periodic reporting intervals senfd honours.
pub const MIN_PERIOD_MS: u64 = 100;
pub const MAX_PERIOD_MS: u64 = 3_600_000;
/// The most event conditions one subscription may carry.
pub const MAX_EVENT_CONDITIONS: usize = 4;

fn id_string(o: &serde_json::Map<String, Value>, key: &str) -> Result<String, Invalid> {
    let p = format!("/{key}");
    let s = o.get(key).ok_or_else(|| missing(&p))?;
    let s = s.as_str().ok_or_else(|| incorrect(&p, "not a string"))?;
    if s.is_empty() || s.len() > MAX_ID_LEN || s.chars().any(char::is_control) {
        return Err(incorrect(&p, "1-256 characters, no control characters"));
    }
    Ok(s.to_string())
}

fn time(v: Option<&Value>, p: &str) -> Result<i64, Invalid> {
    let s = v.ok_or_else(|| missing(p))?;
    s.as_str()
        .and_then(nextgcore_sbi::datetime::rfc3339_to_epoch_signed)
        .ok_or_else(|| incorrect(p, "not an RFC 3339 date-time with a zone"))
}

fn area(v: Option<&Value>, p: &str) -> Result<Polygon, Invalid> {
    let v = v.ok_or_else(|| missing(p))?;
    Polygon::from_geographic_area(v).map_err(|e| incorrect(format!("{p}{}", e.pointer), e.reason))
}

/// Parse the authority of a notification URI: `http(s)://host[:port][/path]`,
/// no user information. Returns the lower-cased host (an IPv6 literal without
/// its brackets) and the port.
pub fn notification_authority(uri: &str) -> Option<(String, Option<u16>)> {
    let rest = uri
        .strip_prefix("https://")
        .or_else(|| uri.strip_prefix("http://"))?;
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (h, tail) = v6.split_once(']')?;
        match tail {
            "" => (h, None),
            t => (h, Some(t.strip_prefix(':')?)),
        }
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };
    if host.is_empty() || host.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let port = match port {
        None => None,
        Some(p) => Some(p.parse::<u16>().ok().filter(|p| *p != 0)?),
    };
    Some((host.to_ascii_lowercase(), port))
}

/// Validate a Subscribe (or Modify) body against `now_s` (epoch seconds).
pub fn parse(body: &Value, now_s: i64) -> Result<Subscription, Invalid> {
    let o = body
        .as_object()
        .ok_or_else(|| incorrect("", "the body is not a JSON object"))?;
    let af_id = id_string(o, "afId")?;
    let notification_target_address = id_string(o, "notificationTargetAddress")?;
    let notification_target =
        notification_authority(&notification_target_address).ok_or_else(|| {
            incorrect(
                "/notificationTargetAddress",
                "not an absolute http or https URI with a host",
            )
        })?;
    nextgcore_sbi::callback::CallbackUri::new(&notification_target_address)
        .map_err(|why| incorrect("/notificationTargetAddress", why.reason()))?;
    let notification_correlation_id = id_string(o, "notificationCorrelationId")?;
    let sensing_type = match o.get("sensingType") {
        None => return Err(missing("/sensingType")),
        Some(v) => v
            .as_str()
            .and_then(SensingType::parse)
            .ok_or_else(|| incorrect("/sensingType", "OBJECT_DETECTION or OBJECT_TRACKING"))?,
    };
    let target_area = area(o.get("targetSensingArea"), "/targetSensingArea")?;
    let altitude = match o.get("altitudeRange") {
        None => None,
        Some(v) => {
            let min = v.get("min").and_then(Value::as_f64);
            let max = v.get("max").and_then(Value::as_f64);
            match (min, max) {
                (Some(min_m), Some(max_m))
                    if min_m < max_m && min_m >= -1_000.0 && max_m <= 20_000.0 =>
                {
                    Some(AltitudeRange { min_m, max_m })
                }
                _ => {
                    return Err(optional_incorrect(
                        "/altitudeRange",
                        "{min, max} metres, min < max, within [-1000, 20000]",
                    ))
                }
            }
        }
    };
    let w = o
        .get("sensingTimeWindow")
        .ok_or_else(|| missing("/sensingTimeWindow"))?;
    let start = time(w.get("start"), "/sensingTimeWindow/start")?;
    let end = time(w.get("end"), "/sensingTimeWindow/end")?;
    if end <= start {
        return Err(incorrect("/sensingTimeWindow/end", "not after start"));
    }
    if end <= now_s {
        return Err(incorrect("/sensingTimeWindow/end", "already past"));
    }
    let mode = parse_mode(o.get("reportingMode"), (start, end))?;
    let spp = parse_spp(o.get("spp"))?;
    Ok(Subscription {
        af_id,
        notification_target_address,
        notification_target,
        notification_correlation_id,
        sensing_type,
        target_area,
        altitude,
        window_s: (start, end),
        mode,
        spp,
    })
}

fn parse_mode(v: Option<&Value>, window: (i64, i64)) -> Result<ReportingMode, Invalid> {
    let p = "/reportingMode";
    let v = v.ok_or_else(|| missing(p))?;
    let kind = v
        .get("type")
        .ok_or_else(|| missing("/reportingMode/type"))?
        .as_str()
        .unwrap_or_default();
    match kind {
        "ONE_TIME" => {
            let report_time_s = match v.get("reportTime") {
                None => None,
                Some(t) => {
                    let s = t
                        .as_str()
                        .and_then(nextgcore_sbi::datetime::rfc3339_to_epoch_signed)
                        .filter(|s| (window.0..=window.1).contains(s))
                        .ok_or_else(|| {
                            optional_incorrect(
                                "/reportingMode/reportTime",
                                "an RFC 3339 date-time inside the sensing time window",
                            )
                        })?;
                    Some(s)
                }
            };
            Ok(ReportingMode::OneTime { report_time_s })
        }
        "PERIODIC" => {
            let period_ms = v
                .get("periodMs")
                .ok_or_else(|| missing("/reportingMode/periodMs"))?
                .as_u64()
                .filter(|p| (MIN_PERIOD_MS..=MAX_PERIOD_MS).contains(p))
                .ok_or_else(|| {
                    incorrect(
                        "/reportingMode/periodMs",
                        format!("an integer in [{MIN_PERIOD_MS}, {MAX_PERIOD_MS}]"),
                    )
                })?;
            let max_reports = match v.get("maxReports") {
                None => None,
                Some(n) => Some(n.as_u64().filter(|n| *n >= 1).ok_or_else(|| {
                    optional_incorrect("/reportingMode/maxReports", "an integer >= 1")
                })?),
            };
            Ok(ReportingMode::Periodic {
                period_ms,
                max_reports,
            })
        }
        "EVENT_TRIGGERED" => {
            let list = v
                .get("eventConditions")
                .ok_or_else(|| missing("/reportingMode/eventConditions"))?
                .as_array()
                .filter(|l| (1..=MAX_EVENT_CONDITIONS).contains(&l.len()))
                .ok_or_else(|| {
                    incorrect(
                        "/reportingMode/eventConditions",
                        format!("an array of 1 to {MAX_EVENT_CONDITIONS} conditions"),
                    )
                })?;
            let mut conditions = Vec::with_capacity(list.len());
            for (i, c) in list.iter().enumerate() {
                let at = format!("/reportingMode/eventConditions/{i}");
                let kind = match c.get("type").and_then(Value::as_str) {
                    Some("OBJECT_ENTERING_AREA") => EventKind::ObjectEnteringArea,
                    Some("OBJECT_LEAVING_AREA") => EventKind::ObjectLeavingArea,
                    _ => {
                        return Err(incorrect(
                            format!("{at}/type"),
                            "OBJECT_ENTERING_AREA or OBJECT_LEAVING_AREA",
                        ))
                    }
                };
                let area = area(c.get("area"), &format!("{at}/area"))?;
                let name = match c.get("areaName") {
                    None => None,
                    Some(n) => Some(
                        n.as_str()
                            .filter(|n| is_area_name(n))
                            .ok_or_else(|| {
                                optional_incorrect(
                                    format!("{at}/areaName"),
                                    "1 to 64 of A-Z a-z 0-9 . _ -",
                                )
                            })?
                            .to_string(),
                    ),
                };
                conditions.push(EventCondition { kind, area, name });
            }
            Ok(ReportingMode::EventTriggered { conditions })
        }
        _ => Err(incorrect(
            "/reportingMode/type",
            "ONE_TIME, PERIODIC or EVENT_TRIGGERED",
        )),
    }
}

fn parse_spp(v: Option<&Value>) -> Result<Spp, Invalid> {
    let Some(v) = v else {
        return Ok(Spp::default());
    };
    let o = v
        .as_object()
        .ok_or_else(|| optional_incorrect("/spp", "not an object"))?;
    let positive = |k: &str| -> Result<Option<f64>, Invalid> {
        match o.get(k) {
            None => Ok(None),
            Some(x) => x
                .as_f64()
                .filter(|x| *x > 0.0)
                .map(Some)
                .ok_or_else(|| optional_incorrect(format!("/spp/{k}"), "a number > 0")),
        }
    };
    let probability = |k: &str| -> Result<Option<f64>, Invalid> {
        match o.get(k) {
            None => Ok(None),
            Some(x) => x
                .as_f64()
                .filter(|x| *x > 0.0 && *x < 1.0)
                .map(Some)
                .ok_or_else(|| optional_incorrect(format!("/spp/{k}"), "a number in (0, 1)")),
        }
    };
    Ok(Spp {
        position_accuracy_m: positive("positionAccuracyM")?,
        velocity_accuracy_mps: positive("velocityAccuracyMps")?,
        missed_detection_probability: probability("missedDetectionProbability")?,
        false_alarm_probability: probability("falseAlarmProbability")?,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::json;

    /// 2026-12-18T12:00:00Z.
    pub const NOW_S: i64 = 1_797_595_200;

    pub fn square(lon: f64, lat: f64, s: f64) -> Value {
        json!({"shape": "POLYGON", "pointList": [
            {"lon": lon, "lat": lat}, {"lon": lon + s, "lat": lat},
            {"lon": lon + s, "lat": lat + s}, {"lon": lon, "lat": lat + s}
        ]})
    }

    /// The #469 story's S-P: periodic object tracking, 1 s.
    pub fn s_p() -> Value {
        json!({
            "afId": "af-drone-ops",
            "notificationTargetAddress": "https://af.local:8080/sensing/notify",
            "notificationCorrelationId": "s-p-1",
            "sensingType": "OBJECT_TRACKING",
            "targetSensingArea": square(10.0, 50.0, 0.01),
            "sensingTimeWindow": {"start": "2026-12-18T12:00:00Z", "end": "2026-12-18T13:00:00Z"},
            "reportingMode": {"type": "PERIODIC", "periodMs": 1000},
            "spp": {"positionAccuracyM": 2.0, "falseAlarmProbability": 0.02}
        })
    }

    /// The #469 story's S-E: entering and leaving the no-fly polygon.
    pub fn s_e() -> Value {
        let mut v = s_p();
        v["notificationCorrelationId"] = json!("s-e-1");
        v["reportingMode"] = json!({"type": "EVENT_TRIGGERED", "eventConditions": [
            {"type": "OBJECT_ENTERING_AREA", "area": square(10.004, 50.004, 0.002), "areaName": "no-fly"},
            {"type": "OBJECT_LEAVING_AREA", "area": square(10.004, 50.004, 0.002), "areaName": "no-fly"}
        ]});
        v
    }

    fn refused(v: &Value) -> (&'static str, String) {
        let e = parse(v, NOW_S).expect_err("refused");
        (e.cause, e.pointer)
    }

    #[test]
    fn the_story_s_p_and_s_e_parse() {
        let p = parse(&s_p(), NOW_S).unwrap();
        assert_eq!(p.sensing_type, SensingType::ObjectTracking);
        assert_eq!(
            p.mode,
            ReportingMode::Periodic {
                period_ms: 1000,
                max_reports: None
            }
        );
        assert_eq!(p.window_s, (NOW_S, NOW_S + 3600));
        assert_eq!(p.notification_target, ("af.local".into(), Some(8080)));
        assert_eq!(p.spp.position_accuracy_m, Some(2.0));
        assert_eq!(p.areas().count(), 1);
        let e = parse(&s_e(), NOW_S).unwrap();
        assert_eq!(e.mode.label(), "EVENT_TRIGGERED");
        assert_eq!(e.areas().count(), 3, "the target area and two event areas");
        let ReportingMode::EventTriggered { conditions } = &e.mode else {
            panic!("{:?}", e.mode)
        };
        let named: Vec<_> = conditions
            .iter()
            .map(|c| (c.kind, c.name.as_deref()))
            .collect();
        assert_eq!(
            named,
            [
                (EventKind::ObjectEnteringArea, Some("no-fly")),
                (EventKind::ObjectLeavingArea, Some("no-fly"))
            ]
        );
    }

    #[test]
    fn an_area_name_is_optional_and_checked_469() {
        let mut v = s_e();
        v["reportingMode"]["eventConditions"][1]
            .as_object_mut()
            .unwrap()
            .remove("areaName");
        let ReportingMode::EventTriggered { conditions } = parse(&v, NOW_S).unwrap().mode else {
            panic!("not S-E")
        };
        assert_eq!(conditions[1].name, None);
        let longest = "a".repeat(64);
        for good in ["no-fly", "A.z_0-9", "x", longest.as_str()] {
            let mut v = s_e();
            v["reportingMode"]["eventConditions"][0]["areaName"] = json!(good);
            assert!(parse(&v, NOW_S).is_ok(), "{good}");
        }
        for bad in [
            json!(""),
            json!("a".repeat(65)),
            json!("no fly"),
            json!("no-fly\n"),
            json!("zone/1"),
            json!("caf\u{e9}"),
            json!(7),
            json!(null),
        ] {
            let mut v = s_e();
            v["reportingMode"]["eventConditions"][1]["areaName"] = bad.clone();
            assert_eq!(
                refused(&v),
                (
                    "OPTIONAL_IE_INCORRECT",
                    "/reportingMode/eventConditions/1/areaName".into()
                ),
                "{bad}"
            );
        }
    }

    #[test]
    fn each_mandatory_member_missing_is_mandatory_ie_missing_with_its_pointer() {
        for (key, ptr) in [
            ("afId", "/afId"),
            ("notificationTargetAddress", "/notificationTargetAddress"),
            ("notificationCorrelationId", "/notificationCorrelationId"),
            ("sensingType", "/sensingType"),
            ("targetSensingArea", "/targetSensingArea"),
            ("sensingTimeWindow", "/sensingTimeWindow"),
            ("reportingMode", "/reportingMode"),
        ] {
            let mut v = s_p();
            v.as_object_mut().unwrap().remove(key);
            assert_eq!(refused(&v), ("MANDATORY_IE_MISSING", ptr.into()), "{key}");
        }
        let mut v = s_p();
        v["reportingMode"] = json!({"type": "PERIODIC"});
        assert_eq!(
            refused(&v),
            ("MANDATORY_IE_MISSING", "/reportingMode/periodMs".into())
        );
    }

    #[test]
    fn incorrect_members_are_refused_with_the_right_cause_and_pointer() {
        let cases: Vec<(&str, Value, &str, &str)> = vec![
            ("afId", json!(""), "MANDATORY_IE_INCORRECT", "/afId"),
            ("afId", json!(7), "MANDATORY_IE_INCORRECT", "/afId"),
            (
                "notificationTargetAddress",
                json!("ftp://af/x"),
                "MANDATORY_IE_INCORRECT",
                "/notificationTargetAddress",
            ),
            (
                "notificationTargetAddress",
                json!("https://user@af/x"),
                "MANDATORY_IE_INCORRECT",
                "/notificationTargetAddress",
            ),
            (
                "notificationTargetAddress",
                json!("https://af:99999/x"),
                "MANDATORY_IE_INCORRECT",
                "/notificationTargetAddress",
            ),
            (
                "sensingType",
                json!("RADAR"),
                "MANDATORY_IE_INCORRECT",
                "/sensingType",
            ),
            (
                "targetSensingArea",
                json!({"shape": "POINT"}),
                "MANDATORY_IE_INCORRECT",
                "/targetSensingArea/shape",
            ),
            (
                "sensingTimeWindow",
                json!({"start": "2026-12-18T12:00:00", "end": "2026-12-18T13:00:00Z"}),
                "MANDATORY_IE_INCORRECT",
                "/sensingTimeWindow/start",
            ),
            (
                "sensingTimeWindow",
                json!({"start": "2026-12-18T13:00:00Z", "end": "2026-12-18T12:00:00Z"}),
                "MANDATORY_IE_INCORRECT",
                "/sensingTimeWindow/end",
            ),
            (
                "sensingTimeWindow",
                json!({"start": "2026-12-18T10:00:00Z", "end": "2026-12-18T11:00:00Z"}),
                "MANDATORY_IE_INCORRECT",
                "/sensingTimeWindow/end",
            ),
            (
                "reportingMode",
                json!({"type": "CONTINUOUS"}),
                "MANDATORY_IE_INCORRECT",
                "/reportingMode/type",
            ),
            (
                "reportingMode",
                json!({"type": "PERIODIC", "periodMs": 99}),
                "MANDATORY_IE_INCORRECT",
                "/reportingMode/periodMs",
            ),
            (
                "reportingMode",
                json!({"type": "PERIODIC", "periodMs": 1000, "maxReports": 0}),
                "OPTIONAL_IE_INCORRECT",
                "/reportingMode/maxReports",
            ),
            (
                "reportingMode",
                json!({"type": "EVENT_TRIGGERED", "eventConditions": []}),
                "MANDATORY_IE_INCORRECT",
                "/reportingMode/eventConditions",
            ),
            (
                "reportingMode",
                json!({"type": "EVENT_TRIGGERED", "eventConditions": [{"type": "OBJECT_COUNT_EXCEEDED", "area": square(0.0, 0.0, 1.0)}]}),
                "MANDATORY_IE_INCORRECT",
                "/reportingMode/eventConditions/0/type",
            ),
            (
                "reportingMode",
                json!({"type": "EVENT_TRIGGERED", "eventConditions": [{"type": "OBJECT_ENTERING_AREA"}]}),
                "MANDATORY_IE_MISSING",
                "/reportingMode/eventConditions/0/area",
            ),
            (
                "reportingMode",
                json!({"type": "ONE_TIME", "reportTime": "2026-12-18T14:00:00Z"}),
                "OPTIONAL_IE_INCORRECT",
                "/reportingMode/reportTime",
            ),
            (
                "altitudeRange",
                json!({"min": 200.0, "max": 100.0}),
                "OPTIONAL_IE_INCORRECT",
                "/altitudeRange",
            ),
            (
                "spp",
                json!({"missedDetectionProbability": 1.0}),
                "OPTIONAL_IE_INCORRECT",
                "/spp/missedDetectionProbability",
            ),
            (
                "spp",
                json!({"positionAccuracyM": 0}),
                "OPTIONAL_IE_INCORRECT",
                "/spp/positionAccuracyM",
            ),
        ];
        for (key, value, cause, ptr) in cases {
            let mut v = s_p();
            v[key] = value.clone();
            assert_eq!(refused(&v), (cause, ptr.to_string()), "{key} = {value}");
        }
        assert_eq!(
            refused(&json!([1, 2])),
            ("MANDATORY_IE_INCORRECT", String::new())
        );
    }

    #[test]
    fn unknown_members_are_ignored_and_a_window_already_running_is_accepted() {
        let mut v = s_p();
        v["supportedFeatures"] = json!("0");
        v["sensingTimeWindow"] =
            json!({"start": "2026-12-18T11:00:00Z", "end": "2026-12-18T12:00:01Z"});
        assert!(parse(&v, NOW_S).is_ok());
    }

    #[test]
    fn notification_authorities_parse_hosts_ports_and_ipv6_literals() {
        assert_eq!(
            notification_authority("https://AF.Example:443/n"),
            Some(("af.example".into(), Some(443)))
        );
        assert_eq!(
            notification_authority("http://10.0.0.5/n?x=1"),
            Some(("10.0.0.5".into(), None))
        );
        assert_eq!(
            notification_authority("http://[fd00::5]:8080/n"),
            Some(("fd00::5".into(), Some(8080)))
        );
        assert_eq!(
            notification_authority("http://[fd00::5]/n"),
            Some(("fd00::5".into(), None))
        );
        for bad in [
            "http:///n",
            "af/n",
            "http://a@b/n",
            "http://h:0/n",
            "http://h:x/n",
            "http://[fd00::5/n",
        ] {
            assert_eq!(notification_authority(bad), None, "{bad}");
        }
    }
}
