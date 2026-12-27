//! AF authorisation of a sensing request (TS 23.137 §5.1.2).
//!
//! §5.1.2 is normative: "The SenF authorizes the received Sensing Service
//! Request, considering the Sensing Authorization information described in
//! Table 5.1.2-1" and rejects it otherwise, "optionally with a corresponding
//! cause value"; the information "is pre-configured or configured by OAM"
//! (`23137-k00.txt` l.236-240). Table 5.1.2-1 itself is an **Example** (l.242),
//! so the items here are modelled on it: AF ID, allowed sensing types, allowed
//! and not-allowed areas (NOTE 1: neither present means every area), and an
//! allowed time period. Two items are this tree's own: the token subjects an
//! AF ID may be used by, and the hosts its notifications may go to.
//!
//! The 403 causes are this tree's placeholders, since no Stage 3 names them:
//! `AF_NOT_ALLOWED`, `NOTIFICATION_TARGET_NOT_ALLOWED`,
//! `SENSING_TYPE_NOT_ALLOWED`, `AREA_NOT_ALLOWED` and `TIME_NOT_ALLOWED`.
//!
//! The configuration (`senf.af_authorization` in the YAML) is checked at
//! start-up; a malformed entry fails it. **With no entry, no AF is
//! authorised.**

use crate::area::Polygon;
use crate::subscription::{SensingType, Subscription};
use serde_json::Value;

/// One AF's authorisation data.
#[derive(Debug, Clone, PartialEq)]
pub struct AfAuthorization {
    pub af_id: String,
    /// OAuth2 token subjects (NF instance IDs) that may act as this AF. Empty:
    /// any verified subject, or none in a deployment without tokens.
    pub token_subjects: Vec<String>,
    pub allowed_sensing_types: Vec<SensingType>,
    /// Empty: every area not in `not_allowed_areas` (Table 5.1.2-1 NOTE 1).
    pub allowed_areas: Vec<Polygon>,
    pub not_allowed_areas: Vec<Polygon>,
    /// Epoch seconds; `None`: any time.
    pub allowed_period_s: Option<(i64, i64)>,
    /// `host` (any port) or `host:port`, lower-case; an IPv6 literal in
    /// brackets for `host:port`.
    pub notification_hosts: Vec<(String, Option<u16>)>,
}

/// Why a request was refused: the 403 cause.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denied {
    AfNotAllowed,
    NotificationTargetNotAllowed,
    SensingTypeNotAllowed,
    AreaNotAllowed,
    TimeNotAllowed,
}

impl Denied {
    pub fn cause(self) -> &'static str {
        match self {
            Self::AfNotAllowed => "AF_NOT_ALLOWED",
            Self::NotificationTargetNotAllowed => "NOTIFICATION_TARGET_NOT_ALLOWED",
            Self::SensingTypeNotAllowed => "SENSING_TYPE_NOT_ALLOWED",
            Self::AreaNotAllowed => "AREA_NOT_ALLOWED",
            Self::TimeNotAllowed => "TIME_NOT_ALLOWED",
        }
    }

    pub const ALL: [Denied; 5] = [
        Self::AfNotAllowed,
        Self::NotificationTargetNotAllowed,
        Self::SensingTypeNotAllowed,
        Self::AreaNotAllowed,
        Self::TimeNotAllowed,
    ];
}

/// The configured authorisation data for every AF.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Authorizer {
    pub entries: Vec<AfAuthorization>,
}

impl Authorizer {
    /// Read `senf.af_authorization` from the config root. Absent: no AF is
    /// authorised.
    pub fn from_root(root: &serde_yaml::Value) -> Result<Self, String> {
        let Some(list) = root.get("senf").and_then(|s| s.get("af_authorization")) else {
            return Ok(Self::default());
        };
        let list: Value =
            serde_json::to_value(list).map_err(|e| format!("senf.af_authorization: {e}"))?;
        let list = list
            .as_array()
            .ok_or("senf.af_authorization must be a list")?;
        let mut entries: Vec<AfAuthorization> = Vec::with_capacity(list.len());
        for (i, e) in list.iter().enumerate() {
            let entry = parse_entry(e).map_err(|m| format!("senf.af_authorization[{i}]: {m}"))?;
            if entries.iter().any(|x| x.af_id == entry.af_id) {
                return Err(format!(
                    "senf.af_authorization[{i}]: af_id '{}' is listed twice",
                    entry.af_id
                ));
            }
            entries.push(entry);
        }
        Ok(Self { entries })
    }

    /// Authorise `sub`, requested by the verified token `subject` (if any),
    /// in the order: AF, notification target, sensing type, area, time.
    pub fn authorize(&self, sub: &Subscription, subject: Option<&str>) -> Result<(), Denied> {
        let af = self
            .entries
            .iter()
            .find(|e| e.af_id == sub.af_id)
            .ok_or(Denied::AfNotAllowed)?;
        if !af.token_subjects.is_empty()
            && !subject.is_some_and(|s| af.token_subjects.iter().any(|t| t == s))
        {
            return Err(Denied::AfNotAllowed);
        }
        let (host, port) = &sub.notification_target;
        if !af
            .notification_hosts
            .iter()
            .any(|(h, p)| h == host && (p.is_none() || p == port))
        {
            return Err(Denied::NotificationTargetNotAllowed);
        }
        if !af.allowed_sensing_types.contains(&sub.sensing_type) {
            return Err(Denied::SensingTypeNotAllowed);
        }
        for area in sub.areas() {
            let allowed =
                af.allowed_areas.is_empty() || af.allowed_areas.iter().any(|a| area.within(a));
            if !allowed || af.not_allowed_areas.iter().any(|n| area.overlaps(n)) {
                return Err(Denied::AreaNotAllowed);
            }
        }
        if let Some((from, to)) = af.allowed_period_s {
            if sub.window_s.0 < from || sub.window_s.1 > to {
                return Err(Denied::TimeNotAllowed);
            }
        }
        Ok(())
    }
}

fn strings(e: &Value, key: &str) -> Result<Vec<String>, String> {
    match e.get(key) {
        None => Ok(Vec::new()),
        Some(Value::Array(a)) => a
            .iter()
            .map(|s| {
                s.as_str()
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .ok_or_else(|| format!("{key} must be a list of non-empty strings"))
            })
            .collect(),
        Some(_) => Err(format!("{key} must be a list")),
    }
}

fn areas(e: &Value, key: &str) -> Result<Vec<Polygon>, String> {
    match e.get(key) {
        None => Ok(Vec::new()),
        Some(Value::Array(a)) => a
            .iter()
            .enumerate()
            .map(|(i, v)| {
                Polygon::from_geographic_area(v)
                    .map_err(|err| format!("{key}[{i}]{}: {}", err.pointer, err.reason))
            })
            .collect(),
        Some(_) => Err(format!("{key} must be a list of GeographicArea polygons")),
    }
}

/// `host` or `host:port` (`[v6]:port` for an IPv6 literal with a port).
fn notification_host(s: &str) -> Option<(String, Option<u16>)> {
    crate::subscription::notification_authority(&format!("http://{s}/"))
}

fn parse_entry(e: &Value) -> Result<AfAuthorization, String> {
    let af_id = e
        .get("af_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or("af_id is required")?
        .to_string();
    let allowed_sensing_types = strings(e, "allowed_sensing_types")?
        .iter()
        .map(|s| {
            SensingType::parse(s).ok_or_else(|| {
                format!("allowed_sensing_types: '{s}' is not OBJECT_DETECTION or OBJECT_TRACKING")
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    if allowed_sensing_types.is_empty() {
        return Err("allowed_sensing_types must name at least one type".into());
    }
    let allowed_period_s = match e.get("allowed_time_period") {
        None => None,
        Some(p) => {
            let t = |k: &str| {
                p.get(k)
                    .and_then(Value::as_str)
                    .and_then(nextgcore_sbi::datetime::rfc3339_to_epoch_signed)
                    .ok_or(format!(
                        "allowed_time_period.{k} must be an RFC 3339 date-time with a zone"
                    ))
            };
            let (from, to) = (t("start")?, t("end")?);
            if to <= from {
                return Err("allowed_time_period.end must be after start".into());
            }
            Some((from, to))
        }
    };
    let notification_hosts = strings(e, "notification_hosts")?
        .iter()
        .map(|h| {
            notification_host(h).ok_or(format!(
                "notification_hosts: '{h}' is not host or host:port"
            ))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if notification_hosts.is_empty() {
        return Err("notification_hosts must name at least one host".into());
    }
    Ok(AfAuthorization {
        af_id,
        token_subjects: strings(e, "token_subjects")?,
        allowed_sensing_types,
        allowed_areas: areas(e, "allowed_areas")?,
        not_allowed_areas: areas(e, "not_allowed_areas")?,
        allowed_period_s,
        notification_hosts,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::subscription::{parse, tests as sub};
    use serde_json::json;

    /// The authorisation for the story's AF: tracking and detection, inside a
    /// 0.1° square, never over a 0.001° "hospital" square, for 2026-12-18.
    pub const YAML: &str = r#"
senf:
  af_authorization:
    - af_id: af-drone-ops
      allowed_sensing_types: [OBJECT_TRACKING, OBJECT_DETECTION]
      allowed_areas:
        - shape: POLYGON
          pointList:
            - {lon: 10.0, lat: 50.0}
            - {lon: 10.1, lat: 50.0}
            - {lon: 10.1, lat: 50.1}
            - {lon: 10.0, lat: 50.1}
      not_allowed_areas:
        - shape: POLYGON
          pointList:
            - {lon: 10.05, lat: 50.05}
            - {lon: 10.051, lat: 50.05}
            - {lon: 10.051, lat: 50.051}
            - {lon: 10.05, lat: 50.051}
      allowed_time_period: {start: "2026-12-18T00:00:00Z", end: "2026-12-19T00:00:00Z"}
      notification_hosts: ["af.local:8080", "10.0.0.5"]
    - af_id: af-detect-only
      token_subjects: ["5a1c0de0-0000-4000-8000-000000000001"]
      allowed_sensing_types: [OBJECT_DETECTION]
      notification_hosts: ["af.local"]
"#;

    pub fn authorizer() -> Authorizer {
        Authorizer::from_root(&serde_yaml::from_str(YAML).unwrap()).unwrap()
    }

    fn check(v: Value, subject: Option<&str>) -> Result<(), Denied> {
        authorizer().authorize(&parse(&v, sub::NOW_S).unwrap(), subject)
    }

    #[test]
    fn the_story_subscriptions_are_authorised() {
        assert_eq!(check(sub::s_p(), None), Ok(()));
        assert_eq!(check(sub::s_e(), None), Ok(()));
    }

    #[test]
    fn each_table_5_1_2_1_item_refuses_with_its_own_cause() {
        let mut v = sub::s_p();
        v["afId"] = json!("af-unlisted");
        assert_eq!(check(v, None), Err(Denied::AfNotAllowed));

        let mut v = sub::s_p();
        v["notificationTargetAddress"] = json!("https://evil.example:8080/n");
        assert_eq!(check(v, None), Err(Denied::NotificationTargetNotAllowed));
        let mut v = sub::s_p();
        v["notificationTargetAddress"] = json!("https://af.local:9999/n");
        assert_eq!(
            check(v, None),
            Err(Denied::NotificationTargetNotAllowed),
            "wrong port"
        );
        let mut v = sub::s_p();
        v["notificationTargetAddress"] = json!("https://10.0.0.5:1234/n");
        assert_eq!(
            check(v, None),
            Ok(()),
            "a host entry with no port allows any port"
        );

        let mut v = sub::s_p();
        v["afId"] = json!("af-detect-only");
        v["notificationTargetAddress"] = json!("https://af.local/n");
        assert_eq!(
            check(v.clone(), Some("5a1c0de0-0000-4000-8000-000000000001")),
            Err(Denied::SensingTypeNotAllowed)
        );
        v["sensingType"] = json!("OBJECT_DETECTION");
        assert_eq!(
            check(v.clone(), Some("5a1c0de0-0000-4000-8000-000000000001")),
            Ok(())
        );
        assert_eq!(
            check(v.clone(), Some("someone-else")),
            Err(Denied::AfNotAllowed)
        );
        assert_eq!(
            check(v, None),
            Err(Denied::AfNotAllowed),
            "a bound AF needs a token"
        );

        // Outside the allowed square.
        let mut v = sub::s_p();
        v["targetSensingArea"] = sub::square(10.09, 50.09, 0.02);
        assert_eq!(check(v, None), Err(Denied::AreaNotAllowed));
        // Over the not-allowed square.
        let mut v = sub::s_p();
        v["targetSensingArea"] = sub::square(10.04, 50.04, 0.02);
        assert_eq!(check(v, None), Err(Denied::AreaNotAllowed));
        // An event area outside, with an allowed target area.
        let mut v = sub::s_e();
        v["reportingMode"]["eventConditions"][1]["area"] = sub::square(11.0, 50.0, 0.01);
        assert_eq!(check(v, None), Err(Denied::AreaNotAllowed));

        let mut v = sub::s_p();
        v["sensingTimeWindow"] =
            json!({"start": "2026-12-18T23:00:00Z", "end": "2026-12-19T01:00:00Z"});
        assert_eq!(check(v, None), Err(Denied::TimeNotAllowed));
    }

    #[test]
    fn with_no_configuration_no_af_is_authorised() {
        let none = Authorizer::from_root(&serde_yaml::Value::Null).unwrap();
        let v = parse(&sub::s_p(), sub::NOW_S).unwrap();
        assert_eq!(none.authorize(&v, None), Err(Denied::AfNotAllowed));
    }

    #[test]
    fn malformed_configuration_fails_with_the_entry_and_the_reason() {
        for (yaml, needle) in [
            ("senf: {af_authorization: {}}", "must be a list"),
            ("senf: {af_authorization: [{allowed_sensing_types: [OBJECT_TRACKING], notification_hosts: [a]}]}", "[0]: af_id is required"),
            ("senf: {af_authorization: [{af_id: a, allowed_sensing_types: [], notification_hosts: [a]}]}", "at least one type"),
            ("senf: {af_authorization: [{af_id: a, allowed_sensing_types: [RADAR], notification_hosts: [a]}]}", "'RADAR'"),
            ("senf: {af_authorization: [{af_id: a, allowed_sensing_types: [OBJECT_TRACKING]}]}", "notification_hosts must name"),
            ("senf: {af_authorization: [{af_id: a, allowed_sensing_types: [OBJECT_TRACKING], notification_hosts: ['h:0']}]}", "'h:0'"),
            ("senf: {af_authorization: [{af_id: a, allowed_sensing_types: [OBJECT_TRACKING], notification_hosts: [h], allowed_areas: [{shape: POINT}]}]}", "allowed_areas[0]/shape"),
            ("senf: {af_authorization: [{af_id: a, allowed_sensing_types: [OBJECT_TRACKING], notification_hosts: [h], allowed_time_period: {start: '2026-12-19T00:00:00Z', end: '2026-12-18T00:00:00Z'}}]}", "end must be after start"),
            ("senf: {af_authorization: [{af_id: a, allowed_sensing_types: [OBJECT_TRACKING], notification_hosts: [h]}, {af_id: a, allowed_sensing_types: [OBJECT_TRACKING], notification_hosts: [h]}]}", "[1]: af_id 'a' is listed twice"),
        ] {
            let e = Authorizer::from_root(&serde_yaml::from_str(yaml).unwrap()).unwrap_err();
            assert!(e.contains(needle), "{yaml}: {e}");
        }
    }
}
