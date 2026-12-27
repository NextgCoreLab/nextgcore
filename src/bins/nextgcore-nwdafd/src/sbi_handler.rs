//! NWDAF SBI Handler
//!
//! Implements Nnwdaf SBI services (TS 23.288):
//! - Nnwdaf_AnalyticsInfo: Analytics query and retrieval
//! - Nnwdaf_EventsSubscription: Analytics subscription management
//! - Nnwdaf_MLModelProvision: ML model provision Subscribe/Notify (nwafd-05)

use crate::analytics::{ObservationWindow, TargetPeriod};
use crate::context::*;
use crate::notification_dispatcher::{compute_event_infos, EventInfoFilter};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::owner_binding;
use nextgcore_sbi::server::{send_bad_request, send_error, send_not_found};
use nextgcore_sbi::uri_encode::decode_query_value;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

/// Validity of an `AnalyticsData` report when the consumer requested no
/// analytics target period, and the span of a target period the consumer bounded
/// on only one side (issue #171).
///
/// TS 29.520 NOTE 7 on `AnalyticsData` leaves the validity period to "NWDAF
/// internal logic" as long as it is a subset of the requested target period, so
/// this keeps the pre-#171 one hour: a consumer that sends no `ana-req` sees
/// byte-unchanged `start`/`expiry`.
const DEFAULT_ANALYTICS_VALIDITY_SECS: i64 = 3600;

/// Seconds since the Unix epoch.
fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or(std::time::Duration::ZERO)
        .as_secs()
}

// ── query-string + S-NSSAI parsing helpers ───────────────────────────────────

/// Parse the query string out of a full request URI (`/path?k=v&...`) into a
/// key→value map. Keys and values are percent-decoded. Done in-handler rather
/// than relying on the server glue so unit tests can drive it directly from
/// `SbiRequest::get(uri_with_query)`.
fn parse_query(uri: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let query = match uri.split_once('?') {
        Some((_, q)) => q,
        None => return map,
    };
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        map.insert(decode_query_value(k), decode_query_value(v));
    }
    map
}

/// Collect the request's query parameters from BOTH sources: the query string
/// embedded in `header.uri` (unit tests build requests that way) and
/// `http.params` (the live SBI server strips the query from the path and
/// stores decoded pairs there). They take precedence, and are not decoded again:
/// the `+` of a time offset would become a space (#3374).
fn request_query_params(request: &SbiRequest) -> HashMap<String, String> {
    let mut map = parse_query(&request.header.uri);
    for (k, v) in &request.http.params {
        map.insert(k.clone(), v.clone());
    }
    map
}

/// Parse an S-NSSAI JSON object (`{ "sst": <int>, "sd": <hex-string|int> }`).
pub(crate) fn parse_snssai(v: &serde_json::Value) -> Option<SNssai> {
    let sst = v.get("sst").and_then(|x| x.as_u64())? as u8;
    let sd = v.get("sd").and_then(|x| {
        x.as_u64().or_else(|| {
            x.as_str()
                .and_then(|s| u32::from_str_radix(s, 16).ok())
                .map(u64::from)
        })
    });
    Some(SNssai {
        sst,
        sd: sd.map(|n| n as u32),
    })
}

/// Echo a stored `EventSubscription` back as a TS 29.520 `EventSubscription`
/// JSON object (used in the 201/200 subscription bodies).
fn event_subscription_json(e: &EventSubscription) -> serde_json::Value {
    let mut obj = serde_json::Map::new();
    obj.insert("event".to_string(), serde_json::json!(e.event.as_str()));
    if let Some(nm) = e.notification_method {
        obj.insert(
            "notificationMethod".to_string(),
            serde_json::json!(nm.as_str()),
        );
    }
    if let Some(rp) = e.rep_period_secs {
        obj.insert("repetitionPeriod".to_string(), serde_json::json!(rp));
    }
    let thresholds = e.load_level_thresholds();
    if e.event == AnalyticsId::NfLoad && !thresholds.is_empty() {
        let levels: Vec<_> = thresholds
            .iter()
            .map(|t| serde_json::json!({ "nfLoadLevel": t }))
            .collect();
        obj.insert("nfLoadLvlThds".to_string(), serde_json::json!(levels));
    }
    if let Some(dir) = &e.matching_dir {
        obj.insert("matchingDir".to_string(), serde_json::json!(dir));
    }
    if !e.snssais.is_empty() {
        obj.insert(
            "snssais".to_string(),
            serde_json::json!(e.snssais.iter().map(SNssai::to_wire).collect::<Vec<_>>()),
        );
    }
    for (name, values) in [
        ("nfInstanceIds", &e.nf_instance_ids),
        ("nfTypes", &e.nf_types),
        ("nfSetIds", &e.nf_set_ids),
    ] {
        if !values.is_empty() {
            obj.insert(name.to_string(), serde_json::json!(values));
        }
    }
    for (name, value) in [
        ("tgtUe", &e.tgt_ue),
        ("extraReportReq", &e.extra_report_req),
    ] {
        if let Some(value) = value {
            obj.insert(name.to_string(), value.clone());
        }
    }
    serde_json::Value::Object(obj)
}

/// The string members of a JSON array property, or empty when the property is
/// absent, null or not an array of strings.
pub(crate) fn json_string_array(v: &serde_json::Value, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(|x| x.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|s| s.as_str())
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

/// Parse the `event-filter` query parameter (TS 29.520 `EventFilter`, JSON in
/// the query per the AnalyticsInfo yaml) into an [`EventInfoFilter`]. Only the
/// `nfInstanceIds`/`nfTypes` members are honored (G2-1); other members are
/// ignored. `None` param → no filter; present-but-invalid JSON → `Err` (400).
fn parse_event_filter(raw: Option<&String>) -> Result<EventInfoFilter, String> {
    let raw = match raw {
        Some(r) if !r.is_empty() => r,
        _ => return Ok(EventInfoFilter::none()),
    };
    let v: serde_json::Value = serde_json::from_str(raw)
        .map_err(|e| format!("event-filter is not valid EventFilter JSON: {e}"))?;
    Ok(EventInfoFilter {
        nf_instance_ids: json_string_array(&v, "nfInstanceIds"),
        nf_types: json_string_array(&v, "nfTypes"),
        nf_set_ids: json_string_array(&v, "nfSetIds"),
        snssais: match v.get("snssais").and_then(|x| x.as_array()) {
            Some(a) => a
                .iter()
                .map(|s| parse_snssai(s).ok_or("event-filter.snssais has a wrong S-NSSAI"))
                .collect::<Result<_, _>>()?,
            None => Vec::new(),
        },
        period: None,
    })
}

/// The `tgt-ue` query parameter of `GET /analytics`: TS 29.520
/// `TargetUeInformation` (`TS29520_Nnwdaf_AnalyticsInfo.yaml:62-69`).
///
/// Only the members that decide *scope* are modelled — whether the request
/// applies to every UE or to an identified set. `ueIpAddrs` counts as an
/// identified set without its shape being modelled: it still names specific UEs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct TargetUeInfo {
    /// `anyUe` — the request applies to every UE (default false when omitted).
    any_ue: bool,
    /// `supis`
    supis: Vec<String>,
    /// `gpsis`
    gpsis: Vec<String>,
    /// `intGroupIds`
    int_group_ids: Vec<String>,
    /// Whether `ueIpAddrs` was present.
    ue_ip_addrs: bool,
}

impl TargetUeInfo {
    /// The shape of this `tgt-ue` for a log line, e.g. `supis=1`: which members
    /// are present and how many entries each holds, never the identifiers
    /// themselves (#1494).
    fn log_summary(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if self.any_ue {
            parts.push("anyUe".to_string());
        }
        for (name, n) in [
            ("supis", self.supis.len()),
            ("gpsis", self.gpsis.len()),
            ("intGroupIds", self.int_group_ids.len()),
        ] {
            if n > 0 {
                parts.push(format!("{name}={n}"));
            }
        }
        if self.ue_ip_addrs {
            parts.push("ueIpAddrs".to_string());
        }
        parts.join(" ")
    }

    /// Whether this restricts the request to an identified set of UEs, as
    /// opposed to `anyUe`.
    fn names_specific_ues(&self) -> bool {
        !self.supis.is_empty()
            || !self.gpsis.is_empty()
            || !self.int_group_ids.is_empty()
            || self.ue_ip_addrs
    }

    /// Whether this `TargetUeInformation` identifies any target at all. A body
    /// that sets neither `anyUe` nor any identifier scopes nothing, which is a
    /// malformed query parameter rather than an empty filter.
    fn identifies_a_target(&self) -> bool {
        self.any_ue || self.names_specific_ues()
    }
}

/// Parse the `tgt-ue` query parameter into [`TargetUeInfo`] (issue #171).
///
/// `Ok(None)` = the parameter was absent. Present-but-not-JSON, or a
/// `TargetUeInformation` identifying no target, is `Err` → 400: the yaml declares
/// this parameter as `content: application/json`, so a bare identifier string is
/// not a conformant value, and quietly ignoring it is precisely the defect.
fn parse_target_ue(raw: Option<&String>) -> Result<Option<TargetUeInfo>, String> {
    let raw = match raw {
        Some(r) if !r.is_empty() => r,
        _ => return Ok(None),
    };
    let v: serde_json::Value = serde_json::from_str(raw)
        .map_err(|e| format!("tgt-ue is not valid TargetUeInformation JSON: {e}"))?;
    let info = TargetUeInfo {
        any_ue: v.get("anyUe").and_then(|x| x.as_bool()).unwrap_or(false),
        supis: json_string_array(&v, "supis"),
        gpsis: json_string_array(&v, "gpsis"),
        int_group_ids: json_string_array(&v, "intGroupIds"),
        ue_ip_addrs: v.get("ueIpAddrs").is_some_and(|x| !x.is_null()),
    };
    if !info.identifies_a_target() {
        return Err(
            "tgt-ue identifies no target UE: one of anyUe/supis/gpsis/intGroupIds/ueIpAddrs \
             is required"
                .to_string(),
        );
    }
    Ok(Some(info))
}

/// The analytics target period a consumer asked for, derived from the `ana-req`
/// query parameter (TS 29.520 `EventReportingRequirement`, issue #171).
///
/// Never straddles the present — see [`parse_analytics_target_period`] — so
/// [`is_statistics`](Self::is_statistics) is a total classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AnalyticsTargetPeriod {
    pub(crate) start: chrono::DateTime<chrono::Utc>,
    pub(crate) end: chrono::DateTime<chrono::Utc>,
}

impl AnalyticsTargetPeriod {
    /// Whether this period refers to the past, i.e. the consumer asked for
    /// STATISTICS rather than a prediction (TS 29.520 NOTE 7 on `AnalyticsData`).
    fn is_statistics(&self, now: chrono::DateTime<chrono::Utc>) -> bool {
        self.end <= now
    }

    /// The same period in Unix seconds.
    fn observation_window(&self) -> ObservationWindow {
        ObservationWindow::new(
            self.start.timestamp().max(0) as u64,
            self.end.timestamp().max(0) as u64,
        )
    }

    /// The same period for the analytics engine.
    pub(crate) fn for_engine(&self, now: chrono::DateTime<chrono::Utc>) -> TargetPeriod {
        if self.is_statistics(now) {
            TargetPeriod::Statistics(self.observation_window())
        } else {
            TargetPeriod::Prediction(self.observation_window())
        }
    }
}

/// `t + d`, or a 400-shaped error when the result leaves the representable
/// `DateTime` range (reachable from a consumer-supplied instant at the edge of
/// the calendar).
fn shifted(
    t: chrono::DateTime<chrono::Utc>,
    d: chrono::Duration,
) -> Result<chrono::DateTime<chrono::Utc>, (String, &'static str)> {
    t.checked_add_signed(d).ok_or_else(|| {
        (
            "the analytics target period falls outside the representable DateTime range"
                .to_string(),
            "INVALID_QUERY_PARAM",
        )
    })
}

/// Parse the `ana-req` query parameter into the requested analytics target
/// period (issue #171).
///
/// `ana-req` is TS 29.520 `EventReportingRequirement`
/// (`TS29520_Nnwdaf_AnalyticsInfo.yaml:41-48`); the target period is
/// `startTs`/`endTs`, with `offsetPeriod` as the relative alternative (negative =
/// statistics over the past offset period, positive = prediction over the future
/// one). `Ok(None)` means the consumer requested no period, which keeps the
/// pre-#171 internal default window.
///
/// Two deliberate shapes:
///
/// - **`400 BOTH_STAT_PRED_NOT_ALLOWED`** when `startTs` is in the past and
///   `endTs` in the future (TS 29.520 §4.3.2.2.2, table 5.2.7.3-1): that asks for
///   statistics and prediction in one request.
/// - A period the consumer bounded on **one** side has the other bound derived
///   and **clamped to `now`**, so a derived period never straddles the present.
///   That keeps `BOTH_STAT_PRED_NOT_ALLOWED` tied to a period the consumer
///   actually asked to straddle, which is how the spec words it.
///
/// Every malformed value fails closed with `400 INVALID_QUERY_PARAM` rather than
/// silently falling back to the default window.
fn parse_analytics_target_period(
    raw: Option<&String>,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<Option<AnalyticsTargetPeriod>, (String, &'static str)> {
    let raw = match raw {
        Some(r) if !r.is_empty() => r,
        _ => return Ok(None),
    };
    let v: serde_json::Value = serde_json::from_str(raw).map_err(|e| {
        (
            format!("ana-req is not valid EventReportingRequirement JSON: {e}"),
            "INVALID_QUERY_PARAM",
        )
    })?;

    let instant =
        |key: &str| -> Result<Option<chrono::DateTime<chrono::Utc>>, (String, &'static str)> {
            match v.get(key) {
                None | Some(serde_json::Value::Null) => Ok(None),
                Some(x) => {
                    let s = x.as_str().ok_or_else(|| {
                        (
                            format!("ana-req.{key} must be an RFC-3339 DateTime string"),
                            "INVALID_QUERY_PARAM",
                        )
                    })?;
                    let dt = chrono::DateTime::parse_from_rfc3339(s).map_err(|e| {
                        (
                            format!("ana-req.{key} is not a valid RFC-3339 DateTime: {e}"),
                            "INVALID_QUERY_PARAM",
                        )
                    })?;
                    Ok(Some(dt.with_timezone(&chrono::Utc)))
                }
            }
        };

    let start_ts = instant("startTs")?;
    let end_ts = instant("endTs")?;
    let default = chrono::Duration::seconds(DEFAULT_ANALYTICS_VALIDITY_SECS);

    let (start, end) = match (start_ts, end_ts) {
        (Some(s), Some(e)) => {
            if e < s {
                return Err((
                    "ana-req.endTs is earlier than ana-req.startTs".to_string(),
                    "INVALID_QUERY_PARAM",
                ));
            }
            if s < now && e > now {
                return Err((
                    "the analytics target period starts in the past and ends in the future, \
                     which requests both statistics and prediction"
                        .to_string(),
                    "BOTH_STAT_PRED_NOT_ALLOWED",
                ));
            }
            (s, e)
        }
        (Some(s), None) if s < now => (s, now),
        (Some(s), None) => (s, shifted(s, default)?),
        (None, Some(e)) if e > now => (now, e),
        (None, Some(e)) => (shifted(e, -default)?, e),
        (None, None) => match v.get("offsetPeriod") {
            None | Some(serde_json::Value::Null) => return Ok(None),
            Some(x) => {
                let offset = x.as_i64().ok_or_else(|| {
                    (
                        "ana-req.offsetPeriod must be an integer number of seconds".to_string(),
                        "INVALID_QUERY_PARAM",
                    )
                })?;
                if offset == 0 {
                    return Ok(None);
                }
                let d = chrono::Duration::try_seconds(offset).ok_or_else(|| {
                    (
                        "ana-req.offsetPeriod is out of range".to_string(),
                        "INVALID_QUERY_PARAM",
                    )
                })?;
                if offset < 0 {
                    (shifted(now, d)?, now)
                } else {
                    (now, shifted(now, d)?)
                }
            }
        },
    };

    Ok(Some(AnalyticsTargetPeriod { start, end }))
}

/// The target period of a subscribed event at `now` (#2885), by the rules of the query.
fn subscribed_period(
    extra_report_req: Option<&serde_json::Value>,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<Option<AnalyticsTargetPeriod>, (String, &'static str)> {
    let raw = extra_report_req.map(|v| v.to_string());
    parse_analytics_target_period(raw.as_ref(), now).map_err(|(detail, cause)| {
        let cause = match cause {
            "INVALID_QUERY_PARAM" => "OPTIONAL_IE_INCORRECT",
            other => other,
        };
        (detail.replace("ana-req", "extraReportReq"), cause)
    })
}

/// The target period of the report of `e` at `now`. A period that was in the future when
/// it was subscribed to and has begun is reported from `now` on.
pub(crate) fn reported_period(
    e: &EventSubscription,
    now: chrono::DateTime<chrono::Utc>,
) -> Option<AnalyticsTargetPeriod> {
    let extra = e.extra_report_req.as_ref();
    match subscribed_period(extra, now) {
        Ok(period) => period,
        Err(_) => {
            let end = extra?.get("endTs")?.as_str()?;
            let end = chrono::DateTime::parse_from_rfc3339(end).ok()?;
            Some(AnalyticsTargetPeriod {
                start: now,
                end: end.with_timezone(&chrono::Utc),
            })
        }
    }
}

/// Refuse a subscription to statistics over a period of which nothing is known
/// (TS 29.520 §4.2.2.2.2).
fn refuse_without_data(context: &NwdafContext, sub: &AnalyticsSubscription) -> Option<SbiResponse> {
    let now = chrono::Utc::now();
    let engine = context.lock_engine();
    let lacks_data = |e: &EventSubscription| {
        let given = e.extra_report_req.as_ref();
        let fixed = given.is_some_and(|v| v.get("endTs").is_some() || v.get("startTs").is_some());
        let period = reported_period(e, now).map(|p| p.for_engine(now));
        let filter = EventInfoFilter::from_event_subscription(e, period);
        fixed
            && matches!(period, Some(TargetPeriod::Statistics(_)))
            && compute_event_infos(&engine, e.event, &filter)
                .as_array()
                .is_none_or(|a| a.is_empty())
    };
    let mut supported = sub.events.iter().filter(|e| e.event.is_supported());
    supported.any(lacks_data).then(|| {
        send_error(
            500,
            "Internal Server Error",
            "no data was collected inside the requested analytics target period",
            Some("UNAVAILABLE_DATA"),
        )
    })
}

/// Handle Nnwdaf_AnalyticsInfo query against an explicit context
/// (isolated-context variant used by tests; mirrors the DI pilot in `main.rs`).
///
/// TS 29.520 §4.3.2.2.2: `GET /analytics` with an `event-id` query parameter
/// (plus optional `event-filter`, `tgt-ue`, `ana-req`, `supported-features`)
/// and **no** request body; the 200 response is an `AnalyticsData` object
/// whose per-event `*Infos` array matches the requested event.
///
/// G2-1: analytics come from the **shared** NRF-fed engine in the context —
/// never a fresh per-request engine, never a synthetic sample. When the
/// requested analytics data does not exist (empty infos) the response is
/// **204 No Content** per TS 29.520 §4.3.2.2.2 ("If the requested NWDAF
/// Analytics data does not exist, the NWDAF shall respond with 204") — this
/// is the shared G2-1/G2-3 boundary piece, landed here because G2-1 merges
/// first.
///
/// G2-3 (supported-events honesty): a recognised event with **no live
/// collector** (not in [`SUPPORTED_EVENTS`]) is also 204 — its analytics data
/// cannot exist. Only tokens outside the `NwdafEvent` enum are 400
/// `INVALID_ANALYTICS_TYPE`. The former non-spec `tgtUe` echo is removed.
///
/// Issue #171: `tgt-ue` and `ana-req` are now typed, validated and acted on
/// instead of being bound to unused locals.
///
/// - The reported `start`/`expiry` are a subset of the requested analytics target
///   period (`ana-req.startTs`/`endTs`/`offsetPeriod`), per NOTE 7 on
///   `AnalyticsData`, and default to `now`/`now + 3600 s` when none is requested.
/// - A target period in the **past** is a request for statistics over it; if no
///   value is known for it the answer is `500 UNAVAILABLE_DATA`.
/// - One in the **future** is a request for a prediction for it, which comes from
///   the active model; if the model cannot predict that far the answer is 204.
/// - A period starting in the past and ending in the future is
///   `400 BOTH_STAT_PRED_NOT_ALLOWED`.
/// - `tgt-ue` scoping follows §4.3.2.2.2 for NF_LOAD (see the inline gate).
pub async fn handle_analytics_info_query_with_ctx(
    ctx: &Arc<RwLock<NwdafContext>>,
    request: &SbiRequest,
) -> SbiResponse {
    let params = request_query_params(request);
    let response = analytics_info_answer(ctx, &params).await;
    log::info!("{}", analytics_info_log_line(&params, &response));
    #[cfg(feature = "demo-d446c-agent-oauth")]
    crate::agent_oauth::log_answer(&loggable_event(&params), request, &response);
    response
}

/// The one log line of a Nnwdaf_AnalyticsInfo answer (#1494): the `event-id`,
/// the shape of `tgt-ue`, the status, and what the answer carries.
///
/// The live SBI server strips the query from `header.uri`, so logging the URI
/// named no event, and a UE_MOBILITY query from amfd could not be told from
/// pcfd's NF_LOAD polls. This line is built from the parsed query and the
/// response instead.
///
/// No subscriber identifier is logged: `tgt-ue` is summarised as counts
/// (`supis=1`), never its SUPIs, GPSIs or group ids. The answer is described by
/// its cells (`nrCellId`/`eutraCellId`), a ProblemDetails `cause`, or the
/// length of its analytics member, none of which identifies a UE.
fn analytics_info_log_line(params: &HashMap<String, String>, response: &SbiResponse) -> String {
    let event = loggable_event(params);
    let tgt_ue = match parse_target_ue(params.get("tgt-ue")) {
        Ok(None) => String::new(),
        Ok(Some(t)) => format!(" (tgt-ue {})", t.log_summary()),
        Err(_) => " (tgt-ue malformed)".to_string(),
    };
    let body: Option<serde_json::Value> = response
        .http
        .content
        .as_deref()
        .and_then(|c| serde_json::from_str(c).ok());
    let detail = match (&body, response.status) {
        (Some(b), 200) => analytics_data_summary(b),
        (Some(b), _) => b
            .get("cause")
            .and_then(|c| c.as_str())
            .map(|c| format!(" {}", loggable_token(c)))
            .unwrap_or_default(),
        (None, _) => String::new(),
    };
    format!("AnalyticsInfo {event}{tgt_ue}: {}{detail}", response.status)
}

/// The query's `event-id` as it may be logged.
fn loggable_event(params: &HashMap<String, String>) -> String {
    params
        .get("event-id")
        .map(String::as_str)
        .filter(|t| !t.is_empty())
        .map_or_else(|| "<no event-id>".to_string(), loggable_token)
}

/// A query token (`event-id`, a `cause`) as it may be logged: kept when it is an
/// enumeration-shaped token, otherwise replaced, so a client cannot inject
/// line breaks or an unbounded string into the log.
pub(crate) fn loggable_token(token: &str) -> String {
    if !token.is_empty()
        && token.len() <= 64
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        token.to_string()
    } else {
        "<invalid token>".to_string()
    }
}

/// `, 1 UE, predicted 000000020` for a `ueMobs` answer, `, nfLoadLevelInfos: 3`
/// for any other `AnalyticsData` member.
fn analytics_data_summary(body: &serde_json::Value) -> String {
    let Some(obj) = body.as_object() else {
        return String::new();
    };
    if let Some(mobs) = obj.get("ueMobs").and_then(|m| m.as_array()) {
        let loc_infos = || {
            mobs.iter()
                .filter_map(|m| m.get("locInfos").and_then(|l| l.as_array()))
                .flatten()
        };
        let mut cells: Vec<&str> = Vec::new();
        for info in loc_infos() {
            let Some(loc) = info.get("loc") else { continue };
            let cell = loc
                .pointer("/nrLocation/ncgi/nrCellId")
                .or_else(|| loc.pointer("/eutraLocation/ecgi/eutraCellId"))
                .and_then(|c| c.as_str());
            if let Some(cell) = cell {
                if !cells.contains(&cell) {
                    cells.push(cell);
                }
            }
        }
        // A prediction's locInfos carry `confidence`; statistics' never do
        // (TS 29.520 Table 5.1.6.2.11-1, `amf_mobility::ue_mobility_infos`).
        let kind = if loc_infos().any(|i| i.get("confidence").is_some()) {
            "predicted"
        } else {
            "observed"
        };
        let ues = if mobs.len() == 1 { "UE" } else { "UEs" };
        let cells: Vec<String> = cells.into_iter().map(loggable_token).collect();
        return format!(", {} {ues}, {kind} {}", mobs.len(), cells.join(" "));
    }
    obj.iter()
        .find_map(|(k, v)| v.as_array().map(|a| format!(", {k}: {}", a.len())))
        .unwrap_or_default()
}

/// The Nnwdaf_AnalyticsInfo answer for `params`; see
/// [`handle_analytics_info_query_with_ctx`].
async fn analytics_info_answer(
    ctx: &Arc<RwLock<NwdafContext>>,
    params: &HashMap<String, String>,
) -> SbiResponse {
    let event_token = match params.get("event-id") {
        Some(t) if !t.is_empty() => t.as_str(),
        _ => {
            return send_bad_request(
                "event-id query parameter is mandatory",
                Some("MANDATORY_QUERY_PARAM_INCORRECT"),
            )
        }
    };

    // Issue #16 (non-normative 6G ISAC): sensing-summary surface. Not a TS
    // 29.520 NwdafEvent token, so intercept before AnalyticsId parsing.
    #[cfg(feature = "sensing")]
    if event_token == "ISAC_SENSING" {
        // Fail closed on a malformed optional event-filter, matching the
        // TS 29.520 path below (INVALID_QUERY_PARAM).
        if let Err(detail) = parse_event_filter(params.get("event-filter")) {
            return send_bad_request(&detail, Some("INVALID_QUERY_PARAM"));
        }
        return isac_sensing_summary_with_ctx(ctx);
    }

    // Issue #175: `event-id` is typed `EventId`
    // (`TS29520_Nnwdaf_AnalyticsInfo.yaml:35-40`), NOT the `NwdafEvent` the
    // EventsSubscription API uses. The two enumerations differ, so parsing this
    // with `from_str` rejected `LOAD_LEVEL_INFORMATION` — the spec's own token for
    // slice load level on THIS API — while accepting `SLICE_LOAD_LEVEL` and
    // `PFD_DETERMINATION`, which `EventId` does not define.
    let analytics_id = match AnalyticsId::from_event_id(event_token) {
        Some(id) => id,
        None => {
            return send_bad_request(
                &format!("Invalid event-id: {event_token} is not a TS 29.520 EventId value"),
                Some("INVALID_ANALYTICS_TYPE"),
            )
        }
    };

    // ── request validation (issue #171) ──────────────────────────────────────
    // `ana-req` and `tgt-ue` are parsed BEFORE the supported-events gate below:
    // a malformed request is malformed whether or not the event could be served,
    // which is the order the existing `event-id` validation already establishes.
    // Both fail closed, like `event-filter`: answering over a window or a
    // population the consumer did not ask for is the defect being fixed.
    let now = chrono::Utc::now();
    let target_period = match parse_analytics_target_period(params.get("ana-req"), now) {
        Ok(p) => p,
        Err((detail, cause)) => return send_bad_request(&detail, Some(cause)),
    };
    let target_ue = match parse_target_ue(params.get("tgt-ue")) {
        Ok(t) => t,
        Err(detail) => return send_bad_request(&detail, Some("INVALID_QUERY_PARAM")),
    };
    // `supported-features` is read and acknowledged. No optional feature of this
    // API is implemented, so nothing is negotiated away — logged rather than
    // silently dropped (SBI feature negotiation is issue #65).
    if let Some(features) = params.get("supported-features") {
        log::debug!(
            "AnalyticsInfo supported-features={features}: this NWDAF negotiates no optional \
             feature of TS 29.520, so the response carries no suppFeat"
        );
    }

    // G2-3 (supported-events honesty): a recognised NwdafEvent token with no
    // live collector means the requested analytics data cannot exist → 204 No
    // Content (TS 29.520 §4.3.2.2.2), NOT 400/501 and never an empty-200.
    // Unrecognised tokens were already rejected above with 400
    // INVALID_ANALYTICS_TYPE. Derived from context::SUPPORTED_EVENTS.
    //
    // nextgsim#466: `is_served_by_analytics_info` is that same set, plus
    // UE_MOBILITY while the `amf-mobility` feature serves it; a default build, and
    // the feature's `baseline` mode, answer 204 here exactly as before.
    if !analytics_id.is_served_by_analytics_info() {
        return SbiResponse::with_status(204);
    }
    #[cfg(feature = "amf-mobility")]
    if analytics_id == AnalyticsId::UeMobility {
        return ue_mobility_response(ctx, target_ue.as_ref(), target_period, now).await;
    }
    // nextgsim#465: USER_DATA_CONGESTION from RAN cell reports.
    #[cfg(feature = "demo-d441a-congestion-loop")]
    if analytics_id == AnalyticsId::UserDataCongestion {
        return crate::ran_congestion::udc_response(
            crate::ran_congestion::store(),
            target_ue.as_ref().is_some_and(|t| t.any_ue),
            target_ue
                .as_ref()
                .is_some_and(TargetUeInfo::names_specific_ues),
            params.get("event-filter").map(String::as_str),
            target_period.map(|p| (p.start, p.end, p.is_statistics(now))),
            now,
        );
    }

    // event-filter (G2-1): nfInstanceIds/nfTypes are honored; malformed JSON
    // fails closed with 400.
    let filter = match parse_event_filter(params.get("event-filter")) {
        Ok(f) => f,
        Err(detail) => return send_bad_request(&detail, Some("INVALID_QUERY_PARAM")),
    };

    // tgt-ue scoping (issue #171). TS 29.520 §4.3.2.2.2 for NF_LOAD — the only
    // event with a live collector, so the only one whose tgt-ue semantics are
    // reachable; a future collector for a UE-scoped event needs its own arm here:
    //
    //  * NOTE 4 — "Only NF instances of type AMF and SMF which are serving the UE
    //    can be determined using a SUPI in supis". Resolving a SUPI to the NF
    //    instances *serving* it needs a UE→serving-NF view this NWDAF does not
    //    collect, so the requested analytics data does not exist → 204. Reporting
    //    every AMF/SMF instead would relabel a whole-network figure as that UE's.
    //  * NOTE 5 — "If a list of the NF Instance IDs ... is provided ... the target
    //    UE(s) of the Analytics Reporting need be ignored". So a UE-scoped tgt-ue
    //    accompanied by event-filter.nfInstanceIds or nfSetIds IS served.
    //
    // `anyUe`, and an absent tgt-ue, impose no restriction. §4.3.2.2.2 says a
    // NF_LOAD consumer *shall* provide tgt-ue, but that mandate is conditional on
    // the `NfLoad` feature being negotiated and `supported-features` is not acted
    // on yet (issue #65), so absence is treated as "no UE restriction" rather
    // than rejected.
    if target_ue
        .as_ref()
        .is_some_and(TargetUeInfo::names_specific_ues)
        && filter.nf_instance_ids.is_empty()
        && filter.nf_set_ids.is_empty()
    {
        log::info!(
            "AnalyticsInfo {}: tgt-ue names specific UEs but this NWDAF holds no \
             UE-to-serving-NF mapping and the query names no nfInstanceIds, so no analytics \
             exist for that scope → 204 (TS 29.520 §4.3.2.2.2 NOTE 4/NOTE 5)",
            analytics_id.as_str()
        );
        return SbiResponse::with_status(204);
    }

    // A period in the past asks for statistics over it, one in the future for a
    // prediction for it (NOTE 7 on `AnalyticsData`, #2886).
    let mut filter = filter;
    filter.period = target_period.map(|p| p.for_engine(now));

    // Lock order (nf-context-lock-deadlocks): context read → engine mutex.
    let infos = match ctx.read() {
        Ok(guard) => {
            let engine = guard.lock_engine();
            compute_event_infos(&engine, analytics_id, &filter)
        }
        Err(e) => {
            log::error!("handle_analytics_info_query: failed to read context: {e}");
            return nextgcore_sbi::server::send_internal_error("context unavailable");
        }
    };

    if infos.as_array().is_none_or(|a| a.is_empty()) {
        // TS 29.520 §4.3.2.2.2: "If the statistics in the past are requested but
        // the necessary data to perform the service is unavailable, the NWDAF
        // shall reject the request with an HTTP 500 ... cause UNAVAILABLE_DATA."
        // Only a past target period escalates: without a period, or for one that
        // the model cannot predict, it stays 204 ("the requested analytics data
        // does not exist").
        if let Some(TargetPeriod::Statistics(window)) = filter.period {
            log::info!(
                "AnalyticsInfo {}: no load is known for the requested statistics period \
                 [{}, {}] → 500 UNAVAILABLE_DATA",
                analytics_id.as_str(),
                window.start,
                window.end
            );
            return send_error(
                500,
                "Internal Server Error",
                "no data was collected inside the requested analytics target period, so the \
                 requested statistics cannot be computed",
                Some("UNAVAILABLE_DATA"),
            );
        }
        return SbiResponse::with_status(204);
    }

    // The reported validity period is a subset of the requested analytics target
    // period (NOTE 7 on `AnalyticsData`), or the internal default hour when the
    // consumer requested none.
    let (period_start, period_end) = match target_period {
        Some(p) => (p.start, p.end),
        None => (
            now,
            now + chrono::Duration::seconds(DEFAULT_ANALYTICS_VALIDITY_SECS),
        ),
    };
    let start = period_start.to_rfc3339();
    let expiry = period_end.to_rfc3339();

    // Build the AnalyticsData object with the event-specific payload member.
    //
    // Issue #172: the member name comes from `AnalyticsData`, NOT from the
    // EventsSubscription `EventNotification` schema — they disagree for four
    // tokens. `None` means `AnalyticsData` defines no member for this event
    // (PFD_DETERMINATION, which is not even an `EventId` value), so there is no
    // conformant body to return and the honest answer is 204 rather than a
    // fabricated member name. Unreachable while that event has no collector, but
    // it is the guard a future collector needs.
    let Some(infos_key) = analytics_id.analytics_data_key() else {
        log::info!(
            "AnalyticsInfo {}: TS 29.520 AnalyticsData defines no member for this event (it is \
             not an EventId value — subscribe/notify only), so no conformant response body \
             exists → 204",
            analytics_id.as_str()
        );
        return SbiResponse::with_status(204);
    };
    let mut analytics_data = serde_json::Map::new();
    analytics_data.insert(infos_key.to_string(), infos);
    analytics_data.insert("start".to_string(), serde_json::json!(start));
    analytics_data.insert("expiry".to_string(), serde_json::json!(expiry));
    analytics_data.insert(
        "timeStampGen".to_string(),
        serde_json::json!(now.to_rfc3339()),
    );

    SbiResponse::with_status(200)
        .with_json_body(&serde_json::Value::Object(analytics_data))
        .unwrap_or_else(|_| SbiResponse::with_status(200))
}

/// nextgsim#466: the `Nnwdaf_AnalyticsInfo` answer for UE_MOBILITY, served from
/// the AMF LOCATION_REPORT history (`amf_mobility`).
///
/// TS 29.520 §4.3.2.2.2 (`29520-k00.txt:5174-5178`): for UE_MOBILITY the consumer
/// *"shall provide ... identification of target UE(s) ... by "supis" or
/// "intGroupIds" attribute in the "tgt-ue" attribute"*. So:
///
/// - no `tgt-ue`, or one with neither: 400 `MANDATORY_QUERY_PARAM_INCORRECT`;
/// - `intGroupIds` only: 204, because this NWDAF resolves no group membership;
/// - `supis`: one `UeMobility` per SUPI with data; none → 204, or for a past
///   `ana-req` period 500 `UNAVAILABLE_DATA`, the NF_LOAD rules.
///
/// A past (or absent) `ana-req` period is statistics over the observed history,
/// a future one a prediction (NOTE 7 on `AnalyticsData`).
#[cfg(feature = "amf-mobility")]
async fn ue_mobility_response(
    ctx: &Arc<RwLock<NwdafContext>>,
    target_ue: Option<&TargetUeInfo>,
    target_period: Option<AnalyticsTargetPeriod>,
    now: chrono::DateTime<chrono::Utc>,
) -> SbiResponse {
    use crate::amf_mobility::{ue_mobility_infos, Ask};
    let Some(target) = target_ue.filter(|t| !t.supis.is_empty() || !t.int_group_ids.is_empty())
    else {
        return send_bad_request(
            "UE_MOBILITY requires tgt-ue with supis or intGroupIds (TS 29.520 §4.3.2.2.2)",
            Some("MANDATORY_QUERY_PARAM_INCORRECT"),
        );
    };
    if target.supis.is_empty() {
        log::info!(
            "AnalyticsInfo UE_MOBILITY: tgt-ue names only intGroupIds and this NWDAF resolves \
             no group membership → 204"
        );
        return SbiResponse::with_status(204);
    }
    let unix = |t: chrono::DateTime<chrono::Utc>| t.timestamp().max(0) as u64;
    let ask = match target_period {
        Some(p) if p.is_statistics(now) => Ask::Statistics(Some(p.observation_window())),
        Some(p) => Ask::Prediction {
            start: unix(p.start),
            end: unix(p.end),
        },
        None => Ask::Statistics(None),
    };
    // #2893: a UE whose user did not agree is skipped, as long as there is another one
    // (TS 29.520 §4.3.2.2.2 NOTE 15).
    let gate = ctx.read().ok().and_then(|guard| guard.consent_gate());
    let agreed = match gate {
        None => target.supis.clone(),
        Some(gate) => gate.granted(&target.supis).await,
    };
    if agreed.is_empty() {
        return send_error(
            403,
            "Forbidden",
            "the user consent is not granted",
            Some("USER_CONSENT_NOT_GRANTED"),
        );
    }
    let infos = match ctx.read() {
        Ok(guard) => ue_mobility_infos(&guard.lock_engine(), &agreed, ask),
        Err(e) => {
            log::error!("ue_mobility_response: failed to read context: {e}");
            return nextgcore_sbi::server::send_internal_error("context unavailable");
        }
    };
    if infos.is_empty() {
        if let Ask::Statistics(Some(_)) = ask {
            return send_error(
                500,
                "Internal Server Error",
                "no UE location was collected inside the requested analytics target period",
                Some("UNAVAILABLE_DATA"),
            );
        }
        return SbiResponse::with_status(204);
    }
    let (start, expiry) = match target_period {
        Some(p) => (p.start, p.end),
        None => (
            now,
            now + chrono::Duration::seconds(DEFAULT_ANALYTICS_VALIDITY_SECS),
        ),
    };
    let body = serde_json::json!({
        "ueMobs": infos,
        "start": start.to_rfc3339(),
        "expiry": expiry.to_rfc3339(),
        "timeStampGen": now.to_rfc3339(),
    });
    SbiResponse::with_status(200)
        .with_json_body(&body)
        .unwrap_or_else(|_| SbiResponse::with_status(200))
}

/// Handle Nnwdaf_AnalyticsInfo query against the global context.
pub async fn handle_analytics_info_query(request: &SbiRequest) -> SbiResponse {
    let ctx = nwdaf_self();
    handle_analytics_info_query_with_ctx(&ctx, request).await
}

// ── Nnwdaf_AnalyticsInfo_ContextTransfer (TS 29.520 §4.3.2.3, issue #171) ─────

/// One entry of the `context-ids` query parameter: TS 29.520
/// `AnalyticsContextIdentifier`, which requires `subscriptionId` plus at least
/// one of `nfAnaCtxts`/`ueAnaCtxts`.
#[derive(Debug, Clone)]
struct RequestedAnalyticsContext {
    /// `subscriptionId` — the analytics subscription this context belongs to.
    subscription_id: String,
    /// `nfAnaCtxts` — the NF-related analytics types whose context is wanted.
    /// Empty means the consumer asked only for UE-related contexts.
    nf_ana_ctxts: Vec<String>,
    /// Whether `ueAnaCtxts` was present. Carried so the handler can say plainly
    /// that no UE-related analytics context exists here, rather than answering
    /// with NF contexts the consumer did not ask for.
    wants_ue_contexts: bool,
}

/// Parse the mandatory `context-ids` query parameter (TS 29.520 `ContextIdList`).
fn parse_context_id_list(
    raw: Option<&String>,
) -> Result<Vec<RequestedAnalyticsContext>, (String, &'static str)> {
    let raw = match raw {
        Some(r) if !r.is_empty() => r,
        _ => {
            return Err((
                "context-ids query parameter is mandatory".to_string(),
                "MANDATORY_QUERY_PARAM_INCORRECT",
            ))
        }
    };
    let v: serde_json::Value = serde_json::from_str(raw).map_err(|e| {
        (
            format!("context-ids is not valid ContextIdList JSON: {e}"),
            "INVALID_QUERY_PARAM",
        )
    })?;
    let ids = v
        .get("contextIds")
        .and_then(|x| x.as_array())
        .filter(|a| !a.is_empty())
        .ok_or_else(|| {
            (
                "context-ids.contextIds is a required member with minItems 1".to_string(),
                "INVALID_QUERY_PARAM",
            )
        })?;

    let mut out = Vec::with_capacity(ids.len());
    for item in ids {
        let subscription_id = item
            .get("subscriptionId")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                (
                    "every AnalyticsContextIdentifier requires a subscriptionId".to_string(),
                    "INVALID_QUERY_PARAM",
                )
            })?;
        let nf_ana_ctxts = json_string_array(item, "nfAnaCtxts");
        let wants_ue_contexts = item
            .get("ueAnaCtxts")
            .and_then(|x| x.as_array())
            .is_some_and(|a| !a.is_empty());
        if nf_ana_ctxts.is_empty() && !wants_ue_contexts {
            return Err((
                "every AnalyticsContextIdentifier requires nfAnaCtxts or ueAnaCtxts".to_string(),
                "INVALID_QUERY_PARAM",
            ));
        }
        out.push(RequestedAnalyticsContext {
            subscription_id: subscription_id.to_string(),
            nf_ana_ctxts,
            wants_ue_contexts,
        });
    }
    Ok(out)
}

/// Parse the optional `req-context` query parameter (TS 29.520
/// `RequestedContext`), returning the requested `ContextType` tokens.
///
/// `Ok(None)` = absent, which §4.3.2.3.2 leaves as "whatever is available".
/// `contexts` is a required member with minItems 1, so present-but-empty is a
/// 400. Unrecognised tokens are CARRIED rather than rejected: `ContextType` has a
/// free-form `anyOf` alternative for forward compatibility, exactly like
/// `NwdafEvent` (issue #108).
fn parse_requested_context(
    raw: Option<&String>,
) -> Result<Option<Vec<String>>, (String, &'static str)> {
    let raw = match raw {
        Some(r) if !r.is_empty() => r,
        _ => return Ok(None),
    };
    let v: serde_json::Value = serde_json::from_str(raw).map_err(|e| {
        (
            format!("req-context is not valid RequestedContext JSON: {e}"),
            "INVALID_QUERY_PARAM",
        )
    })?;
    let contexts = json_string_array(&v, "contexts");
    if contexts.is_empty() {
        return Err((
            "req-context.contexts is a required member with minItems 1".to_string(),
            "INVALID_QUERY_PARAM",
        ));
    }
    Ok(Some(contexts))
}

/// Format a Unix-seconds timestamp as the RFC-3339 string a TS 29.571 `DateTime`
/// requires, or `None` when the value is not a representable instant.
fn rfc3339_from_unix(secs: u64) -> Option<String> {
    chrono::DateTime::from_timestamp(i64::try_from(secs).ok()?, 0).map(|dt| dt.to_rfc3339())
}

/// Handle `GET /nnwdaf-analyticsinfo/v1/context` against an explicit context.
///
/// The Nnwdaf_AnalyticsInfo_ContextTransfer service operation (`GetNwdafContext`,
/// TS 29.520 §4.3.2.3, `TS29520_Nnwdaf_AnalyticsInfo.yaml:118`). Issue #171: this
/// route did not exist, so an operation on an otherwise-advertised API surface
/// 404'd.
///
/// For each requested `AnalyticsContextIdentifier` naming a **known**
/// subscription, the `ContextData` response carries a `ContextElement` with:
///
/// - `contextId` — `{subscriptionId, nfAnaCtxts}`, where `nfAnaCtxts` is the
///   intersection of the requested analytics types with the subscription's events
///   **that have a live collector**. An event with no collector has no analytics
///   context to transfer, so the `SUPPORTED_EVENTS` gate every other wire surface
///   uses applies here too. An empty intersection contributes no element (and
///   `nfAnaCtxts` has `minItems: 1`, so an empty array would be schema-invalid).
/// - `lastOutputTime` — the subscription's last dispatched notification, when one
///   has gone out and the consumer asked for `PENDING_ANALYTICS` and/or
///   `HISTORICAL_ANALYTICS` (or sent no `req-context` at all).
///
/// Nothing matching → **204**, per "if the requested context information does not
/// exist, the NWDAF shall respond with 204 No Content".
///
/// WHAT IS OMITTED, AND WHY THAT IS CONFORMANT RATHER THAN A FACADE: every other
/// `ContextElement` member is conditional on the information being *available*.
/// This NWDAF stores no analytics history and no aggregation state, so
/// `pendAnalytics`, `histAnalytics`, `histData`, `aggrSubs`, `aggrNwdafIds`,
/// `adrfId`/`adrfDataTypes`, `anaAccuInfos` and `modelAccuInfos` are absent, and
/// the requested-but-unavailable types are named in a log line. `modelInfo` is
/// absent for a different reason worth recording: it describes ML models the
/// *consumer* NWDAF subscribes to for the analytics, whereas this NWDAF is the
/// MTLF serving its own artefact (issue #109) — emitting our own model there
/// would be the wrong direction, not merely incomplete.
///
/// `pendAnalytics` was considered and rejected rather than overlooked: the only
/// code that builds `EventNotification[]` is
/// `notification_dispatcher::build_event_notifications`, which MUTATES THRESHOLD
/// edge-detection state via `set_event_level`. Calling it from a GET would let a
/// read suppress a later THRESHOLD notification. Serving analytics history needs
/// its own storage and belongs in its own issue.
pub async fn handle_nwdaf_context_query_with_ctx(
    ctx: &Arc<RwLock<NwdafContext>>,
    request: &SbiRequest,
) -> SbiResponse {
    log::info!(
        "NWDAF Context Transfer: {}",
        nextgcore_sbi::log_redact::redact_callback_tokens(&request.header.uri)
    );

    let params = request_query_params(request);
    let requested_ids = match parse_context_id_list(params.get("context-ids")) {
        Ok(ids) => ids,
        Err((detail, cause)) => return send_bad_request(&detail, Some(cause)),
    };
    let requested_contexts = match parse_requested_context(params.get("req-context")) {
        Ok(c) => c,
        Err((detail, cause)) => return send_bad_request(&detail, Some(cause)),
    };

    // §4.3.2.3.2 reports `lastOutputTime` when the consumer indicated the pending
    // and/or historical output-analytics context types; an absent `req-context`
    // asks for whatever is available.
    let wants_output_time = requested_contexts.as_ref().is_none_or(|types| {
        types
            .iter()
            .any(|t| t == "PENDING_ANALYTICS" || t == "HISTORICAL_ANALYTICS")
    });
    if let Some(types) = &requested_contexts {
        log::info!(
            "NWDAF context transfer requested context types {types:?}: this NWDAF stores no \
             analytics history, aggregation state or ADRF data, so only contextId and \
             lastOutputTime are returned (TS 29.520 §4.3.2.3.2 makes every other \
             ContextElement member conditional on availability)"
        );
    }

    let guard = match ctx.read() {
        Ok(guard) => guard,
        Err(e) => {
            log::error!("handle_nwdaf_context_query: failed to read context: {e}");
            return nextgcore_sbi::server::send_internal_error("context unavailable");
        }
    };

    let mut elements: Vec<serde_json::Value> = Vec::new();
    for requested in &requested_ids {
        if requested.wants_ue_contexts {
            log::info!(
                "NWDAF context transfer: no UE-related analytics context exists for \
                 subscription {} — this NWDAF has no UE-scoped analytics collector, so \
                 ueAnaCtxts is not answered",
                requested.subscription_id
            );
        }
        let Some(sub) = guard.get_subscription(&requested.subscription_id) else {
            log::info!(
                "NWDAF context transfer: subscription {} is unknown — omitted from ContextData",
                requested.subscription_id
            );
            continue;
        };

        // The analytics contexts that actually exist for this subscription.
        let mut available: Vec<&'static str> = Vec::new();
        for event in &sub.events {
            let token = event.event.as_str();
            if !event.event.is_supported() || available.contains(&token) {
                continue;
            }
            if !requested.nf_ana_ctxts.iter().any(|r| r == token) {
                continue;
            }
            available.push(token);
        }
        if available.is_empty() {
            log::info!(
                "NWDAF context transfer: subscription {} has no analytics context matching \
                 the requested types {:?} that also has a live collector — omitted",
                requested.subscription_id,
                requested.nf_ana_ctxts
            );
            continue;
        }

        let mut context_id = serde_json::Map::new();
        context_id.insert(
            "subscriptionId".to_string(),
            serde_json::json!(sub.subscription_id),
        );
        context_id.insert("nfAnaCtxts".to_string(), serde_json::json!(available));

        let mut element = serde_json::Map::new();
        element.insert(
            "contextId".to_string(),
            serde_json::Value::Object(context_id),
        );
        if wants_output_time {
            if let Some(last) = sub.last_notification_time.and_then(rfc3339_from_unix) {
                element.insert("lastOutputTime".to_string(), serde_json::json!(last));
            }
        }
        elements.push(serde_json::Value::Object(element));
    }
    drop(guard);

    if elements.is_empty() {
        return SbiResponse::with_status(204);
    }

    SbiResponse::with_status(200)
        .with_json_body(&serde_json::json!({ "contextElems": elements }))
        .unwrap_or_else(|_| SbiResponse::with_status(200))
}

/// Handle `GET /nnwdaf-analyticsinfo/v1/context` against the global context.
pub async fn handle_nwdaf_context_query(request: &SbiRequest) -> SbiResponse {
    let ctx = nwdaf_self();
    handle_nwdaf_context_query_with_ctx(&ctx, request).await
}

/// Issue #16 (non-normative 6G ISAC): ingest one `SensingResult` posted to
/// `POST /nnwdaf-sensingdata/v1/results`, against the global context.
#[cfg(feature = "sensing")]
pub async fn handle_sensing_result_post(request: &SbiRequest) -> SbiResponse {
    let ctx = nwdaf_self();
    handle_sensing_result_post_with_ctx(&ctx, request).await
}

/// Ingest one sensing result: store in the bounded ring buffer, publish an
/// `SbiEventCategory::Isac` event, bump the `ISAC_SENSING_RESULTS` counter.
#[cfg(feature = "sensing")]
pub async fn handle_sensing_result_post_with_ctx(
    ctx: &Arc<RwLock<NwdafContext>>,
    request: &SbiRequest,
) -> SbiResponse {
    let body = match &request.http.content {
        Some(content) => content,
        None => return send_bad_request("Missing request body", Some("MISSING_BODY")),
    };
    let result: nextgcore_proto::SensingResult = match serde_json::from_str(body) {
        Ok(r) => r,
        Err(e) => {
            return send_bad_request(
                &format!("Invalid SensingResult JSON: {e}"),
                Some("INVALID_JSON"),
            )
        }
    };

    // Lock order (nf-context-lock-deadlocks): context read → one interior
    // lock at a time (ring buffer inside push, then broker inside publish).
    let (total, subscribers) = match ctx.read() {
        Ok(guard) => {
            let total = guard.push_sensing_result(result);
            let subscribers = guard.publish_isac_event("SENSING_RESULT", body.clone());
            (total, subscribers)
        }
        Err(e) => {
            log::error!("handle_sensing_result_post: failed to read context: {e}");
            return nextgcore_sbi::server::send_internal_error("context unavailable");
        }
    };
    log::info!(
        "ISAC sensing result ingested: {}={total}, subscribers_notified={subscribers}",
        nextgcore_metrics::ai_native::ISAC_SENSING_RESULTS.name
    );

    SbiResponse::with_status(201)
        .with_json_body(&serde_json::json!({ "ingestedTotal": total }))
        .unwrap_or_else(|_| SbiResponse::with_status(201))
}

/// Issue #16: sensing summary for `GET ...analytics?event-id=ISAC_SENSING` —
/// count + latest result; 204 when nothing has been ingested (house style for
/// "requested analytics data does not exist").
#[cfg(feature = "sensing")]
fn isac_sensing_summary_with_ctx(ctx: &Arc<RwLock<NwdafContext>>) -> SbiResponse {
    let (total, buffered, latest) = match ctx.read() {
        Ok(guard) => guard.sensing_snapshot(),
        Err(e) => {
            log::error!("isac_sensing_summary: failed to read context: {e}");
            return nextgcore_sbi::server::send_internal_error("context unavailable");
        }
    };
    if total == 0 {
        return SbiResponse::with_status(204);
    }
    let summary = serde_json::json!({
        "isacSensingSummary": {
            "ingestedTotal": total,
            "buffered": buffered,
            "latest": latest,
        }
    });
    SbiResponse::with_status(200)
        .with_json_body(&summary)
        .unwrap_or_else(|_| SbiResponse::with_status(200))
}

/// Shared parser for the `NnwdafEventsSubscription` request body used by both
/// POST (create) and PUT (update, TS 29.520 §5.1.3.3.3.2). Builds the
/// `AnalyticsSubscription` keyed by `subscription_id`. On a validation failure
/// returns a tiny `(detail, cause)` pair the caller turns into a 400 (keeps the
/// Err variant small — clippy::result_large_err).
pub(crate) fn parse_events_subscription(
    request: &SbiRequest,
    subscription_id: String,
) -> Result<AnalyticsSubscription, (String, &'static str)> {
    let body = match &request.http.content {
        Some(content) => content,
        None => return Err(("Missing request body".to_string(), "MISSING_BODY")),
    };
    let data: serde_json::Value =
        serde_json::from_str(body).map_err(|e| (format!("Invalid JSON: {e}"), "INVALID_JSON"))?;

    // nwafd-09: notificationURI (exact casing), mandatory — no localhost default.
    let notification_uri = match data.get("notificationURI").and_then(|v| v.as_str()) {
        Some(u) if !u.is_empty() => u.to_string(),
        _ => {
            return Err((
                "notificationURI is a mandatory IE".to_string(),
                "MANDATORY_IE_MISSING",
            ))
        }
    };
    nextgcore_sbi::callback::CallbackUri::new(&notification_uri).map_err(|why| {
        let detail = format!("notificationURI is {why}");
        (detail, "MANDATORY_IE_INCORRECT")
    })?;

    let event_array = match data.get("eventSubscriptions").and_then(|v| v.as_array()) {
        Some(arr) if !arr.is_empty() => arr,
        _ => {
            return Err((
                "eventSubscriptions is a mandatory IE and must be non-empty".to_string(),
                "MANDATORY_IE_MISSING",
            ))
        }
    };

    let mut events: Vec<EventSubscription> = Vec::with_capacity(event_array.len());
    let mut unknown_events: Vec<String> = Vec::new();
    for es in event_array {
        let event_token = es.get("event").and_then(|v| v.as_str()).unwrap_or("");
        let event = match AnalyticsId::from_str(event_token) {
            Some(e) => e,
            None => {
                // Issue #108: an event outside the enumeration fails on its own,
                // not for the whole subscription. TS 29.520 §4.2.2.4.2 reports
                // events the NWDAF cannot serve via `failEventReports`, and the
                // `NwdafEvent` yaml has a free-form `anyOf` alternative
                // expressly for forward compatibility — so a consumer asking for
                // a newer analytics type must still receive the events it *is*
                // entitled to. Rejecting the lot with 400
                // INVALID_ANALYTICS_TYPE made that brittle.
                //
                // An `event` member that is absent entirely is a different
                // thing: it is a missing mandatory IE, not an unknown value.
                if event_token.is_empty() {
                    return Err((
                        "eventSubscriptions[] entry is missing the mandatory 'event' member"
                            .to_string(),
                        "MANDATORY_IE_MISSING",
                    ));
                }
                log::info!(
                    "subscription requests unrecognised event {event_token:?}; reporting it in \
                     failEventReports rather than rejecting the subscription"
                );
                unknown_events.push(event_token.to_string());
                continue;
            }
        };

        let notification_method = match es.get("notificationMethod") {
            None | Some(serde_json::Value::Null) => None,
            Some(v) => match v.as_str().and_then(NotificationMethod::from_wire) {
                Some(method) => Some(method),
                None => {
                    return Err((
                        "notificationMethod is not known".to_string(),
                        "OPTIONAL_IE_INCORRECT",
                    ))
                }
            },
        };
        let rep_period_secs = crate::reporting::parse_period(es, "repetitionPeriod")?;

        // TS 29.520 EventSubscription threshold source depends on the event:
        //  - SLICE_LOAD_LEVEL / NSI_LOAD_LEVEL use the scalar `loadLevelThreshold`.
        //  - NF_LOAD (and other NF-load events) use `nfLoadLvlThds[].nfLoadLevel`
        //    (ThresholdLevel, §5.1.6.2.30).
        // Issue #108: `nfLoadLvlThds` is a LIST of ThresholdLevel and a
        // THRESHOLD notification fires when ANY entry is crossed; only `[0]`
        // used to be read, so every additional threshold was inert.
        //
        // #2888: an entry without `nfLoadLevel` is a threshold on the CPU, memory
        // or storage usage, which this NWDAF does not have. The event is reported
        // as failed, since it could not report what was asked for.
        if event == AnalyticsId::NfLoad
            && es
                .get("nfLoadLvlThds")
                .and_then(|v| v.as_array())
                .is_some_and(|a| a.iter().any(|t| t.get("nfLoadLevel").is_none()))
        {
            log::info!(
                "NF_LOAD is subscribed to with a threshold on a value that is not collected; \
                 reporting it in failEventReports"
            );
            unknown_events.push(event.as_str().to_string());
            continue;
        }
        let mut all_thresholds: Vec<u64> = match event {
            AnalyticsId::SliceLoadLevel | AnalyticsId::NsiLoadLevel => es
                .get("loadLevelThreshold")
                .and_then(|v| v.as_u64())
                .into_iter()
                .collect(),
            _ => es
                .get("nfLoadLvlThds")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|t| t.get("nfLoadLevel").and_then(|v| v.as_u64()))
                        .collect()
                })
                .unwrap_or_default(),
        };
        let load_level_threshold = (!all_thresholds.is_empty()).then(|| all_thresholds.remove(0));
        let extra_load_level_thresholds = all_thresholds;

        let matching_dir = es
            .get("matchingDir")
            .and_then(|v| v.as_str())
            .map(String::from);

        let snssais = es
            .get("snssais")
            .and_then(|v| v.as_array())
            .map(|arr| arr.iter().filter_map(parse_snssai).collect())
            .unwrap_or_default();

        // G2-1: per-event NF filters (TS 29.520 EventSubscription
        // `nfInstanceIds` / `nfTypes`), honored by NF_LOAD computation.
        let string_array = |key: &str| -> Vec<String> {
            es.get(key)
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|s| s.as_str())
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default()
        };
        let nf_instance_ids = string_array("nfInstanceIds");
        let nf_types = string_array("nfTypes");
        let nf_set_ids = string_array("nfSetIds");

        // #2892: the NFs that serve a UE are not known here. When the NFs are named the
        // UE is not needed (TS 23.288 §6.5.1), else the event cannot be served.
        let tgt_ue = es.get("tgtUe").filter(|v| !v.is_null()).cloned();
        let raw_ue = tgt_ue.as_ref().map(|v| v.to_string());
        let target = parse_target_ue(raw_ue.as_ref())
            .map_err(|detail| (detail.replace("tgt-ue", "tgtUe"), "OPTIONAL_IE_INCORRECT"))?;
        if event == AnalyticsId::NfLoad
            && target.is_some_and(|t| t.names_specific_ues())
            && nf_instance_ids.is_empty()
            && nf_set_ids.is_empty()
        {
            log::info!(
                "NF_LOAD is subscribed to for the NFs that serve a UE, which are not known; \
                 reporting it in failEventReports"
            );
            unknown_events.push(event.as_str().to_string());
            continue;
        }

        let extra_report_req = es.get("extraReportReq").filter(|v| !v.is_null()).cloned();
        if event.is_supported() {
            subscribed_period(extra_report_req.as_ref(), chrono::Utc::now())?;
        }

        events.push(EventSubscription {
            event,
            notification_method,
            rep_period_secs,
            load_level_threshold,
            extra_load_level_thresholds,
            matching_dir,
            snssais,
            nf_instance_ids,
            nf_types,
            nf_set_ids,
            tgt_ue,
            extra_report_req,
        });
    }

    let notif_corr_id = data
        .get("notifCorrId")
        .and_then(|v| v.as_str())
        .map(String::from)
        .unwrap_or_else(|| format!("corr-{}", uuid::Uuid::new_v4()));

    // Issue #108: the duration and the number of reports come from `evtReq` (TS 29.523
    // `ReportingInformation`); #2881, #2882: so do a method and a period that go before
    // those of the events.
    let evt_req = data.get("evtReq").unwrap_or(&serde_json::Value::Null);
    let max_report_nbr = evt_req.get("maxReportNbr").and_then(|v| v.as_u64());
    let (evt_req, expiry) = crate::reporting::parse_evt_req(evt_req)?;

    let first_snssai = events.first().and_then(|e| e.snssais.first()).cloned();
    let tgt_supi = data
        .get("eventSubscriptions")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .and_then(|e| e.get("tgtUe"))
        .and_then(|t| t.get("supi"))
        .and_then(|v| v.as_str())
        .map(String::from);

    let mut subscription =
        AnalyticsSubscription::new_with_events(subscription_id, events, notification_uri, expiry);
    subscription.notification_correlation_id = notif_corr_id;
    subscription.repetition_period_secs = None;
    subscription.evt_req = evt_req;
    crate::reporting::check_methods(&subscription)?;
    subscription.unknown_events = unknown_events;
    subscription.max_report_nbr = max_report_nbr;
    if let Some(supi) = tgt_supi {
        subscription = subscription.with_target_supi(supi);
    }
    if let Some(s) = first_snssai {
        subscription = subscription.with_target_snssai(s);
    }
    Ok(subscription)
}

/// G2-3: build the TS 29.520 `failEventReports[]` array — one
/// `FailureEventInfo { event, failureCode }` (both mandatory per the yaml)
/// per event this NWDAF cannot serve. Empty when every event is serviceable.
///
/// These reasons land here, all `UNAVAILABLE_DATA`:
///
/// - a **recognised** event with no collector in this build (not in
///   [`SUPPORTED_EVENTS`]);
/// - an **unrecognised** token, i.e. outside the `NwdafEvent` enumeration
///   (issue #108). These used to fail the whole subscription with
///   `400 INVALID_ANALYTICS_TYPE`; they are now reported per-event, so a
///   consumer requesting a newer analytics type keeps the events it is entitled
///   to. The token is echoed back verbatim, since that is what the consumer
///   asked for and `FailureEventInfo.event` is a free-form-capable `NwdafEvent`;
/// - NF_LOAD with a threshold on a value that is not collected (#2888), or for the NFs
///   that serve a UE (#2892).
fn fail_event_reports(sub: &AnalyticsSubscription) -> Vec<serde_json::Value> {
    sub.events
        .iter()
        .filter(|e| !e.event.is_supported())
        .map(|e| {
            serde_json::json!({
                "event": e.event.as_str(),
                "failureCode": "UNAVAILABLE_DATA",
            })
        })
        .chain(sub.unknown_events.iter().map(|token| {
            serde_json::json!({
                "event": token,
                "failureCode": "UNAVAILABLE_DATA",
            })
        }))
        .collect()
}

/// Build the 200/201 body echoing the stored subscription representation.
///
/// G2-3 (partial grant, TS 29.520): the subscription is ACCEPTED as a whole —
/// even when ALL events are unsupported the create still answers 201 (the yaml
/// allows every subscribed event to appear in `failEventReports`) — but each
/// unsupported event is declared failed via `failEventReports[]` with
/// `UNAVAILABLE_DATA`, and the dispatcher never notifies it.
pub(crate) fn events_subscription_echo(sub: &AnalyticsSubscription) -> serde_json::Value {
    let mut obj = serde_json::Map::new();
    obj.insert(
        "subscriptionId".to_string(),
        serde_json::json!(sub.subscription_id),
    );
    obj.insert(
        "notificationURI".to_string(),
        serde_json::json!(sub.notification_uri),
    );
    obj.insert(
        "notifCorrId".to_string(),
        serde_json::json!(sub.notification_correlation_id),
    );
    obj.insert(
        "eventSubscriptions".to_string(),
        serde_json::json!(sub
            .events
            .iter()
            .map(event_subscription_json)
            .collect::<Vec<_>>()),
    );
    if let Some(evt_req) = sub.evt_req_json() {
        obj.insert("evtReq".to_string(), evt_req);
    }
    // failEventReports has minItems 1 in the yaml: omit entirely when empty.
    let failed = fail_event_reports(sub);
    if !failed.is_empty() {
        obj.insert("failEventReports".to_string(), serde_json::json!(failed));
    }
    serde_json::Value::Object(obj)
}

/// #2878: no room for a new subscription: 503 `NF_CONGESTION` (TS 29.500 Table
/// 5.2.7.2-1), since the request is correct. `Retry-After` is one dispatcher tick,
/// after which ended subscriptions are gone.
fn subscription_limit_reached() -> SbiResponse {
    nextgcore_sbi::server::send_error(
        503,
        "Service Unavailable",
        "the subscription limit is reached",
        Some("NF_CONGESTION"),
    )
    .with_header(
        "Retry-After",
        crate::notification_dispatcher::DEFAULT_DISPATCH_INTERVAL_SECS.to_string(),
    )
}

/// Handle analytics subscription creation (POST /subscriptions).
///
/// `required` is the router's SBI profile (`true` = production: the creator must
/// prove an identity), passed in, not read from the process (#2239).
pub async fn handle_subscription_create(request: &SbiRequest, required: bool) -> SbiResponse {
    let ctx = nwdaf_self();
    let Ok(context) = ctx.read() else {
        return subscription_limit_reached();
    };
    handle_subscription_create_with_ctx(&context, request, required)
}

/// [`handle_subscription_create`] on a given context.
pub(crate) fn handle_subscription_create_with_ctx(
    context: &NwdafContext,
    request: &SbiRequest,
    required: bool,
) -> SbiResponse {
    log::info!("Analytics Subscription Create");

    // #1865: bound to the verified identity of its creator, checked before the
    // body is read or anything is stored.
    let owner = match owner_binding::owner_for_new_resource_with(request, "Subscribe", required) {
        Ok(owner) => owner,
        Err(refused) => return *refused,
    };
    let subscription_id = format!("sub-{}", uuid::Uuid::new_v4());
    let mut subscription = match parse_events_subscription(request, subscription_id) {
        Ok(s) => s,
        Err((detail, cause)) => return send_bad_request(&detail, Some(cause)),
    };
    subscription.owner = owner;
    if let Some(refused) = refuse_without_data(context, &subscription) {
        return refused;
    }
    let mut echo = events_subscription_echo(&subscription);
    let mut told = Vec::new();
    if subscription.evt_req.imm_rep == Some(true) {
        let (reports, levels) =
            crate::notification_dispatcher::first_reports(context, &mut subscription);
        if !reports.is_empty() {
            echo["eventNotifications"] = serde_json::Value::Array(reports);
        }
        told = levels;
    }

    match context.add_subscription(subscription) {
        Some(sub_id) => {
            // The stored one: `note_levels` compares the revision, which it has got now.
            if let Some(stored) = context.get_subscription(&sub_id) {
                context.note_levels(&stored, &told);
            }
            SbiResponse::with_status(201)
                .with_header(
                    "Location",
                    format!("/nnwdaf-eventssubscription/v1/subscriptions/{sub_id}"),
                )
                .with_json_body(&echo)
                .unwrap_or_else(|_| SbiResponse::with_status(201))
        }
        None => subscription_limit_reached(),
    }
}

/// Handle `PUT /nnwdaf-eventssubscription/v1/subscriptions/{id}` — replace an
/// existing Individual NWDAF Events Subscription (TS 29.520 §5.1.3.3.3.2,
/// UpdateNWDAFEventsSubscription). 200 + representation on success, 404 if the
/// subscription is unknown.
pub async fn handle_subscription_update(
    subscription_id: &str,
    request: &SbiRequest,
    required: bool,
) -> SbiResponse {
    log::info!("Analytics Subscription Update: {subscription_id}");

    // #1865: only the consumer that created the subscription may replace it,
    // checked before the body is read; the replacement keeps that owner.
    let owner = match analytics_subscription_owner(subscription_id, request, "Update", required) {
        Ok(owner) => owner,
        Err(refused) => return *refused,
    };
    let mut subscription = match parse_events_subscription(request, subscription_id.to_string()) {
        Ok(s) => s,
        Err((detail, cause)) => return send_bad_request(&detail, Some(cause)),
    };
    subscription.owner = owner;
    let echo = events_subscription_echo(&subscription);

    let ctx = nwdaf_self();
    let updated = if let Ok(context) = ctx.read() {
        if let Some(refused) = refuse_without_data(&context, &subscription) {
            return refused;
        }
        context.update_subscription(subscription)
    } else {
        false
    };

    if updated {
        SbiResponse::with_status(200)
            .with_json_body(&echo)
            .unwrap_or_else(|_| SbiResponse::with_status(200))
    } else {
        send_not_found(
            &format!("Subscription {subscription_id} not found"),
            Some("SUBSCRIPTION_NOT_FOUND"),
        )
    }
}

/// #1865: the owner of analytics subscription `subscription_id` when
/// `request` may act on it; `Err` is the 404 (unknown, checked first) or the
/// 403 (not its creator) to send instead.
fn analytics_subscription_owner(
    subscription_id: &str,
    request: &SbiRequest,
    operation: &str,
    required: bool,
) -> Result<Option<String>, Box<SbiResponse>> {
    let existing = nwdaf_self()
        .read()
        .ok()
        .and_then(|context| context.get_subscription(subscription_id));
    let Some(existing) = existing else {
        return Err(Box::new(send_not_found(
            &format!("Subscription {subscription_id} not found"),
            Some("SUBSCRIPTION_NOT_FOUND"),
        )));
    };
    match owner_binding::refuse_non_owner_with(
        existing.owner.as_deref(),
        request,
        operation,
        required,
    ) {
        Some(refused) => Err(Box::new(refused)),
        None => Ok(existing.owner),
    }
}

/// #1865: [`analytics_subscription_owner`] for an ML-provision subscription.
fn ml_prov_subscription_owner(
    subscription_id: &str,
    request: &SbiRequest,
    operation: &str,
    required: bool,
) -> Result<Option<String>, Box<SbiResponse>> {
    let existing = nwdaf_self()
        .read()
        .ok()
        .and_then(|context| context.get_ml_prov_subscription(subscription_id));
    let Some(existing) = existing else {
        return Err(Box::new(send_not_found(
            &format!("ML-provision subscription {subscription_id} not found"),
            Some("SUBSCRIPTION_NOT_FOUND"),
        )));
    };
    match owner_binding::refuse_non_owner_with(
        existing.owner.as_deref(),
        request,
        operation,
        required,
    ) {
        Some(refused) => Err(Box::new(refused)),
        None => Ok(existing.owner),
    }
}

/// Handle subscription retrieval, by the consumer that created it (#1865).
pub async fn handle_subscription_get(
    subscription_id: &str,
    request: &SbiRequest,
    required: bool,
) -> SbiResponse {
    log::debug!("Get subscription: {subscription_id}");
    if let Err(refused) = analytics_subscription_owner(subscription_id, request, "Get", required) {
        return *refused;
    }

    let ctx = nwdaf_self();
    let subscription = if let Ok(context) = ctx.read() {
        context.get_subscription(subscription_id)
    } else {
        None
    };

    match subscription {
        // G2-3: the GET representation is the same echo as 201/200, including
        // failEventReports for events without a collector.
        Some(sub) => SbiResponse::with_status(200)
            .with_json_body(&events_subscription_echo(&sub))
            .unwrap_or_else(|_| SbiResponse::with_status(200)),
        None => send_not_found(
            &format!("Subscription {subscription_id} not found"),
            Some("SUBSCRIPTION_NOT_FOUND"),
        ),
    }
}

/// Handle subscription deletion, by the consumer that created it (#1865).
pub async fn handle_subscription_delete(
    subscription_id: &str,
    request: &SbiRequest,
    required: bool,
) -> SbiResponse {
    log::info!("Delete subscription: {subscription_id}");
    if let Err(refused) =
        analytics_subscription_owner(subscription_id, request, "Unsubscribe", required)
    {
        return *refused;
    }

    let ctx = nwdaf_self();
    let removed = if let Ok(context) = ctx.read() {
        context.remove_subscription(subscription_id)
    } else {
        None
    };

    match removed {
        Some(_) => SbiResponse::with_status(204),
        None => send_not_found(
            &format!("Subscription {subscription_id} not found"),
            Some("SUBSCRIPTION_NOT_FOUND"),
        ),
    }
}

// ── Nnwdaf_MLModelProvision: Subscribe/Notify (nwafd-05, TS 29.520) ──────────

/// Parse the request body of an ML-provision subscription POST/PUT into JSON.
/// On failure returns a small `(detail, cause)` pair the caller turns into a
/// 400 `ProblemDetails` (keeps the `Err` variant tiny — `clippy::result_large_err`).
/// The NF instance id of an NWDAF consumer from its `User-Agent`
/// (`NWDAF-<nfInstanceId>`, TS 29.500 Table 5.2.2.2-1; the NF type is case
/// insensitive, NOTE 1), if it sent one.
pub fn nwdaf_consumer_of(request: &SbiRequest) -> Option<String> {
    let ua = request.http.get_header("User-Agent")?;
    let (nf_type, id) = ua.split_once('-')?;
    (nf_type.eq_ignore_ascii_case("NWDAF") && !id.is_empty()).then(|| id.to_string())
}

fn ml_prov_request_json(
    request: &SbiRequest,
) -> Result<serde_json::Value, (&'static str, &'static str)> {
    let body = match &request.http.content {
        Some(content) => content,
        None => return Err(("Missing request body", "MISSING_BODY")),
    };
    serde_json::from_str(body).map_err(|_| ("Invalid request body JSON", "INVALID_JSON"))
}

/// Handle `POST /nnwdaf-mlmodelprovision/v1/subscriptions`.
///
/// TS 29.520 `NwdafMLModelProvSubsc`: requires `notifUri` and a non-empty
/// `mLEventSubscs[]`. On success returns 201 with a `Location` header pointing
/// at `/nnwdaf-mlmodelprovision/v1/subscriptions/{subscriptionId}` and echoes
/// the subscription representation. There is no `/models` resource.
pub async fn handle_ml_prov_subscription_create(
    request: &SbiRequest,
    required: bool,
) -> SbiResponse {
    let ctx = nwdaf_self();
    let Ok(context) = ctx.read() else {
        return subscription_limit_reached();
    };
    handle_ml_prov_subscription_create_with_ctx(&context, request, required)
}

/// [`handle_ml_prov_subscription_create`] on a given context.
pub fn handle_ml_prov_subscription_create_with_ctx(
    context: &NwdafContext,
    request: &SbiRequest,
    required: bool,
) -> SbiResponse {
    log::info!("ML Model Provision subscribe");

    // #1865: bound to the verified identity of its creator, checked before the
    // body is read or anything is stored.
    let owner = match owner_binding::owner_for_new_resource_with(request, "Subscribe", required) {
        Ok(owner) => owner,
        Err(refused) => return *refused,
    };
    let data = match ml_prov_request_json(request) {
        Ok(d) => d,
        Err((detail, cause)) => return send_bad_request(detail, Some(cause)),
    };

    let supported = context.ml_prov_supported_features();
    let mut parsed = match crate::ml_service::parse_ml_model_prov_subsc_with(&data, supported) {
        Ok(p) => p,
        Err(detail) => return send_bad_request(&detail, Some("MANDATORY_IE_MISSING")),
    };
    let failed = match ml_prov_retain_provisioned(&mut parsed) {
        Ok(f) => f,
        Err(resp) => return *resp,
    };

    let subscription_id = format!("mlsub-{}", uuid::Uuid::new_v4());
    let mut sub = MlProvSubscription::from_parsed(subscription_id.clone(), parsed);
    sub.consumer_id = nwdaf_consumer_of(request);
    sub.owner = owner;
    let mut body = ml_prov_representation(&sub, failed);
    if data["eventReq"]["immRep"] == true {
        if let Some(reports) = first_model_reports(context, &mut sub) {
            body["mLEventNotifs"] = reports;
        }
    }

    match context.add_ml_prov_subscription(sub.clone()) {
        Some(sub_id) => SbiResponse::with_status(201)
            .with_header(
                "Location",
                format!("/nnwdaf-mlmodelprovision/v1/subscriptions/{sub_id}"),
            )
            .with_json_body(&body)
            .unwrap_or_else(|_| SbiResponse::with_status(201)),
        None => subscription_limit_reached(),
    }
}

/// #2884: `mLEventNotifs` for the answer to a new subscription with `immRep`; `sub` then
/// counts as told of the active model. `None` when there is no model to give, and while a
/// federated learning server runs: its models go out through the dispatcher only.
fn first_model_reports(
    context: &NwdafContext,
    sub: &mut MlProvSubscription,
) -> Option<serde_json::Value> {
    if !crate::role::current().serves_mtlf() {
        return None;
    }
    #[cfg(feature = "hfl")]
    if context.fl_server().is_some() {
        return None;
    }
    let model = context.current_model_version()?;
    let base_uri = context.sbi_base_uri();
    let mut body = crate::ml_service::build_ml_model_prov_notif_body(sub, &base_uri, &model)?;
    sub.notified = true;
    sub.delivered_sha256 = Some(model.sha256.clone());
    Some(body[0]["eventNotifs"].take())
}

/// Handle `PUT /nnwdaf-mlmodelprovision/v1/subscriptions/{id}` — replace an
/// existing ML-provision subscription. 200 + representation on success, 404 if
/// the subscription is unknown.
pub async fn handle_ml_prov_subscription_update(
    subscription_id: &str,
    request: &SbiRequest,
    required: bool,
) -> SbiResponse {
    log::info!("ML Model Provision update: {subscription_id}");

    // #1865: only the consumer that created the subscription may replace it,
    // checked before the body is read; the replacement keeps that owner.
    let owner = match ml_prov_subscription_owner(subscription_id, request, "Update", required) {
        Ok(owner) => owner,
        Err(refused) => return *refused,
    };
    let data = match ml_prov_request_json(request) {
        Ok(d) => d,
        Err((detail, cause)) => return send_bad_request(detail, Some(cause)),
    };

    let supported = nwdaf_self()
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .ml_prov_supported_features();
    let mut parsed = match crate::ml_service::parse_ml_model_prov_subsc_with(&data, supported) {
        Ok(p) => p,
        Err(detail) => return send_bad_request(&detail, Some("MANDATORY_IE_MISSING")),
    };
    let failed = match ml_prov_retain_provisioned(&mut parsed) {
        Ok(f) => f,
        Err(resp) => return *resp,
    };

    let mut sub = MlProvSubscription::from_parsed(subscription_id.to_string(), parsed);
    sub.consumer_id = nwdaf_consumer_of(request);
    sub.owner = owner;

    let ctx = nwdaf_self();
    let updated = if let Ok(context) = ctx.read() {
        context.update_ml_prov_subscription(sub.clone())
    } else {
        false
    };

    if updated {
        SbiResponse::with_status(200)
            .with_json_body(&ml_prov_representation(&sub, failed))
            .unwrap_or_else(|_| SbiResponse::with_status(200))
    } else {
        send_not_found(
            &format!("ML-provision subscription {subscription_id} not found"),
            Some("SUBSCRIPTION_NOT_FOUND"),
        )
    }
}

/// Keep the events this MTLF provisions a model for, and return the
/// `failEventReports` for the others (#1452), or the error answer when none is
/// left.
///
/// TS 29.520 §4.5.2.2.2 (`29520-k00.txt:6916-6933`, Subscribe) and §4.5.2.2.3
/// (l.6985-7003, Update): when not all events are accepted the NWDAF answers
/// 201/200 with `failEventReports`; "If there is no associated ML model
/// available for all the listed "mLEvent" attribute\[s\] ... the NWDAF which
/// contains MTLF shall send a "500 Internal Server Error" ... "cause" attribute
/// set to "UNAVAILABLE_ML_MODEL_FOR_ALLEVENTS"", and then no subscription is
/// created or changed.
fn ml_prov_retain_provisioned(
    parsed: &mut crate::ml_service::ParsedMlProvSubsc,
) -> Result<Vec<serde_json::Value>, Box<SbiResponse>> {
    let failed = crate::ml_service::retain_provisioned_events(parsed);
    if parsed.ml_events.is_empty() {
        log::info!(
            "ML Model Provision: no ML model for any requested event ({} failed) → 500 \
             UNAVAILABLE_ML_MODEL_FOR_ALLEVENTS",
            failed.len()
        );
        return Err(Box::new(send_error(
            500,
            "Internal Server Error",
            "this NWDAF provisions an ML model for none of the requested mLEvents",
            Some("UNAVAILABLE_ML_MODEL_FOR_ALLEVENTS"),
        )));
    }
    Ok(failed)
}

/// The 201/200 `NwdafMLModelProvSubsc` representation: the stored subscription,
/// plus `failEventReports` when an event was not accepted (minItems 1, so
/// absent otherwise).
fn ml_prov_representation(
    sub: &MlProvSubscription,
    failed: Vec<serde_json::Value>,
) -> serde_json::Value {
    let mut body = crate::ml_service::ml_prov_subsc_json(sub);
    if !failed.is_empty() {
        body["failEventReports"] = serde_json::Value::Array(failed);
    }
    body
}

/// Handle `DELETE /nnwdaf-mlmodelprovision/v1/subscriptions/{id}`, by the
/// consumer that created it (#1865).
pub async fn handle_ml_prov_subscription_delete(
    subscription_id: &str,
    request: &SbiRequest,
    required: bool,
) -> SbiResponse {
    log::info!("ML Model Provision delete: {subscription_id}");
    if let Err(refused) =
        ml_prov_subscription_owner(subscription_id, request, "Unsubscribe", required)
    {
        return *refused;
    }

    let ctx = nwdaf_self();
    let removed = if let Ok(context) = ctx.read() {
        context.remove_ml_prov_subscription(subscription_id)
    } else {
        None
    };

    match removed {
        Some(_) => SbiResponse::with_status(204),
        None => send_not_found(
            &format!("ML-provision subscription {subscription_id} not found"),
            Some("SUBSCRIPTION_NOT_FOUND"),
        ),
    }
}

/// Serve the ML model artefact a `Nnwdaf_MLModelProvision` notification pointed
/// at (issue #109, TS 29.520 §4.5.2.4.2 `mLFileAddr.mLModelUrl`), or its
/// manifest.
///
/// The last path segment selects (nextgsim#468):
/// - `{sha256}`: that model version's ONNX bytes, exactly, for as long as the
///   version is retained ([`crate::model_store::MAX_RETAINED_VERSIONS`]); then
///   404. Never another version's bytes.
/// - `{sha256}.manifest.json`: that version's nextgsim#463 model manifest.
/// - anything else: the legacy issue #109 `{subscriptionId}` segment, which an
///   older build notified; it serves the active version.
///
/// `{event}` must be an `NwdafEvent`. A 404 with no version at all means this
/// NWDAF's active predictor has no exportable fixed-window linear form (e.g.
/// EWMA), the state in which the service is not advertised and nothing is
/// notified.
pub async fn handle_ml_model_download(event: &str, artefact: &str) -> SbiResponse {
    let ctx = nwdaf_self();
    let Ok(context) = ctx.read() else {
        log::error!("ML model download: failed to read context");
        return send_not_found("ML model store unavailable", Some("MODEL_NOT_AVAILABLE"));
    };
    handle_ml_model_download_with_ctx(&context, event, artefact)
}

/// [`handle_ml_model_download`] on a given context.
pub fn handle_ml_model_download_with_ctx(
    context: &NwdafContext,
    event: &str,
    artefact: &str,
) -> SbiResponse {
    if AnalyticsId::from_str(event).is_none() {
        return send_not_found(
            &format!("no ML model for event {event:?}"),
            Some("MODEL_NOT_AVAILABLE"),
        );
    }
    if let Some(sha) = artefact.strip_suffix(crate::model_store::MANIFEST_SUFFIX) {
        return match context.model_version(sha) {
            Some(version) => SbiResponse::with_status(200)
                .with_json_body(&version.manifest)
                .unwrap_or_else(|_| SbiResponse::with_status(500)),
            None => send_not_found(
                &format!("no model manifest {artefact}"),
                Some("MODEL_NOT_AVAILABLE"),
            ),
        };
    }
    let version = if crate::model_store::is_sha256_hex(artefact) {
        context.model_version(artefact)
    } else {
        context.current_model_version()
    };
    match version {
        Some(version) => {
            log::debug!(
                "Serving ONNX model v{} sha256={} ({} bytes)",
                version.version,
                version.sha256,
                version.bytes.len()
            );
            let mut response = SbiResponse::with_status(200);
            response
                .http
                .set_header("Content-Type", crate::onnx_export::ONNX_CONTENT_TYPE);
            response.http.binary_content = Some(version.bytes.to_vec().into());
            response
        }
        None => send_not_found(
            "no such model version: it was never provisioned here, has been \
             superseded and evicted, or this NWDAF's active prediction model has \
             no exportable form",
            Some("MODEL_NOT_AVAILABLE"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── #1865: these tests act as ONE verified consumer ─────────────────────
    //
    // Under the default (production) SBI profile an anonymous create is
    // refused, and whether a sibling test has already set the `dev` override is
    // a matter of test order. So every handler call below goes through these
    // wrappers, which shadow the glob-imported handlers and give a request with
    // no identity the verified token of [`TEST_CONSUMER_1865`]: the tests pass
    // under either profile. The #1865 tests call `super::` directly.

    const TEST_CONSUMER_1865: &str = "cccccccc-1865-4000-8000-00000000000c";

    fn as_consumer(request: &SbiRequest) -> SbiRequest {
        let mut request = request.clone();
        if request.oauth2_subject.is_none() && request.peer_cert_nf_instance_id.is_none() {
            request.oauth2_subject = Some(TEST_CONSUMER_1865.to_string());
        }
        request
    }

    async fn handle_subscription_create(request: &SbiRequest) -> SbiResponse {
        super::handle_subscription_create(
            &as_consumer(request),
            nextgcore_sbi::owner_binding::identity_required(),
        )
        .await
    }

    async fn handle_subscription_update(id: &str, request: &SbiRequest) -> SbiResponse {
        super::handle_subscription_update(
            id,
            &as_consumer(request),
            nextgcore_sbi::owner_binding::identity_required(),
        )
        .await
    }

    async fn handle_subscription_get(id: &str) -> SbiResponse {
        super::handle_subscription_get(
            id,
            &as_consumer(&SbiRequest::get("/")),
            nextgcore_sbi::owner_binding::identity_required(),
        )
        .await
    }

    async fn handle_ml_prov_subscription_create(request: &SbiRequest) -> SbiResponse {
        super::handle_ml_prov_subscription_create(
            &as_consumer(request),
            nextgcore_sbi::owner_binding::identity_required(),
        )
        .await
    }

    fn handle_ml_prov_subscription_create_with_ctx(
        context: &NwdafContext,
        request: &SbiRequest,
    ) -> SbiResponse {
        super::handle_ml_prov_subscription_create_with_ctx(
            context,
            &as_consumer(request),
            nextgcore_sbi::owner_binding::identity_required(),
        )
    }

    async fn handle_ml_prov_subscription_update(id: &str, request: &SbiRequest) -> SbiResponse {
        super::handle_ml_prov_subscription_update(
            id,
            &as_consumer(request),
            nextgcore_sbi::owner_binding::identity_required(),
        )
        .await
    }

    async fn handle_ml_prov_subscription_delete(id: &str) -> SbiResponse {
        super::handle_ml_prov_subscription_delete(
            id,
            &as_consumer(&SbiRequest::delete("/")),
            nextgcore_sbi::owner_binding::identity_required(),
        )
        .await
    }

    const OWNER_1865: &str = "aaaaaaaa-1865-4000-8000-00000000000a";
    const OTHER_1865: &str = "bbbbbbbb-1865-4000-8000-00000000000b";

    fn owned_1865(mut request: SbiRequest) -> SbiRequest {
        request.oauth2_subject = Some(OWNER_1865.to_string());
        request
    }

    /// Every caller that is not [`OWNER_1865`], each labelled.
    fn strangers_1865(request: impl Fn() -> SbiRequest) -> Vec<(&'static str, SbiRequest)> {
        let mut foreign_cert = request();
        foreign_cert.peer_cert_nf_instance_id = Some(OTHER_1865.to_string());
        // #2065: typed, as a consumer's certificate is (RFC 9310).
        foreign_cert.peer_cert_nf_types = vec!["NEF".into()];
        let mut foreign_token = request();
        foreign_token.oauth2_subject = Some(OTHER_1865.to_string());
        let mut mismatch = request();
        mismatch.peer_cert_nf_instance_id = Some(OWNER_1865.to_string());
        // #2065: typed, as a consumer's certificate is (RFC 9310).
        mismatch.peer_cert_nf_types = vec!["NEF".into()];
        mismatch.oauth2_subject = Some(OTHER_1865.to_string());
        vec![
            ("foreign certificate", foreign_cert),
            ("foreign token", foreign_token),
            ("anonymous", request()),
            ("certificate/token mismatch", mismatch),
        ]
    }

    /// #2878: a full store is the server's trouble, not a fault in the request:
    /// 503 `NF_CONGESTION` with Retry-After, for both kinds of subscription.
    #[test]
    fn a_full_subscription_store_is_answered_503() {
        nextgcore_sbi::test_support::use_dev_profile();
        let mut ctx = NwdafContext::new("nwdaf-2878".to_string());
        ctx.init(1);
        let events = as_consumer(
            &SbiRequest::post("/nnwdaf-eventssubscription/v1/subscriptions").with_body(
                r#"{"eventSubscriptions":[{"event":"NF_LOAD","nfLoadLvlThds":[{"nfLoadLevel":80}]}],"notificationURI":"http://c/n"}"#,
                "application/json",
            ),
        );
        let models = as_consumer(
            &SbiRequest::post("/nnwdaf-mlmodelprovision/v1/subscriptions").with_body(
                r#"{"mLEventSubscs":[{"mLEvent":"NF_LOAD"}],"notifUri":"http://c/n"}"#,
                "application/json",
            ),
        );
        let create = |req: &SbiRequest, events: bool| match events {
            true => handle_subscription_create_with_ctx(&ctx, req, true),
            false => super::handle_ml_prov_subscription_create_with_ctx(&ctx, req, true),
        };
        for (req, is_events) in [(&events, true), (&models, false)] {
            assert_eq!(create(req, is_events).status, 201, "{is_events}");
            let full = create(req, is_events);
            assert_eq!(full.status, 503, "{is_events}");
            let wait = full.http.get_header("Retry-After");
            assert_eq!(wait.map(String::as_str), Some("30"));
            let body = full.http.content.as_deref().expect("a ProblemDetails");
            assert!(body.contains("NF_CONGESTION"), "{body}");
        }
    }

    /// #1865: an analytics (events) subscription is read, replaced and deleted
    /// only by the consumer that created it; every other caller gets 403 and
    /// nothing changes, the owner then succeeds, and the replacement keeps the
    /// owner. REVERT-VERIFIED separately: the update check removed (a stranger's
    /// PUT returns 200 and rewrites notificationURI); the delete check removed
    /// (a stranger's DELETE returns 204); the get check removed (200); the owner
    /// not carried into the replacement (`subscription.owner = owner` dropped:
    /// the stored owner assertion after the PUT fails); the create binding
    /// dropped (the stored owner is `None`).
    #[tokio::test]
    async fn analytics_subscriptions_are_managed_by_their_creator_1865() {
        nextgcore_sbi::test_support::use_dev_profile();
        nwdaf_context_init("nwdaf-test".to_string(), 1024);
        let body = |uri: &str| {
            json!({
                "eventSubscriptions": [{ "event": "NF_LOAD", "nfLoadLvlThds": [{ "nfLoadLevel": 80 }] }],
                "notificationURI": uri,
            })
        };
        let create = super::handle_subscription_create(
            &owned_1865(
                SbiRequest::post("/nnwdaf-eventssubscription/v1/subscriptions")
                    .with_json_body(&body("http://owner.example/cb"))
                    .unwrap(),
            ),
            nextgcore_sbi::owner_binding::identity_required(),
        )
        .await;
        assert_eq!(create.status, 201, "{:?}", create.http.content);
        let id = create
            .http
            .get_header("Location")
            .and_then(|l| l.rsplit('/').next().map(str::to_string))
            .expect("Location");
        let stored = || nwdaf_self().read().unwrap().get_subscription(&id);
        assert_eq!(stored().unwrap().owner.as_deref(), Some(OWNER_1865));

        let put = || {
            SbiRequest::put(format!("/nnwdaf-eventssubscription/v1/subscriptions/{id}"))
                .with_json_body(&body("http://attacker.example/cb"))
                .unwrap()
        };
        for (who, req) in strangers_1865(put) {
            let resp = super::handle_subscription_update(
                &id,
                &req,
                nextgcore_sbi::owner_binding::identity_required(),
            )
            .await;
            assert_eq!(resp.status, 403, "{who} PUT");
            assert_eq!(
                stored().unwrap().notification_uri,
                "http://owner.example/cb",
                "{who}: the PUT applied nothing"
            );
        }
        for (who, req) in strangers_1865(|| SbiRequest::get("/")) {
            assert_eq!(
                super::handle_subscription_get(
                    &id,
                    &req,
                    nextgcore_sbi::owner_binding::identity_required()
                )
                .await
                .status,
                403,
                "{who} GET"
            );
        }
        for (who, req) in strangers_1865(|| SbiRequest::delete("/")) {
            assert_eq!(
                super::handle_subscription_delete(
                    &id,
                    &req,
                    nextgcore_sbi::owner_binding::identity_required()
                )
                .await
                .status,
                403,
                "{who}"
            );
            assert!(
                stored().is_some(),
                "{who}: the subscription is still stored"
            );
        }
        // The owner: replace (proven by certificate), read, then delete.
        let mut by_cert = put();
        by_cert.peer_cert_nf_instance_id = Some(OWNER_1865.to_uppercase());
        // #2065: typed, as a consumer's certificate is (RFC 9310).
        by_cert.peer_cert_nf_types = vec!["NEF".into()];
        assert_eq!(
            super::handle_subscription_update(
                &id,
                &by_cert,
                nextgcore_sbi::owner_binding::identity_required()
            )
            .await
            .status,
            200
        );
        assert_eq!(
            stored().unwrap().notification_uri,
            "http://attacker.example/cb"
        );
        assert_eq!(
            stored().unwrap().owner.as_deref(),
            Some(OWNER_1865),
            "the replacement keeps the owner"
        );
        let get = super::handle_subscription_get(
            &id,
            &owned_1865(SbiRequest::get("/")),
            nextgcore_sbi::owner_binding::identity_required(),
        )
        .await;
        assert_eq!(get.status, 200);
        let owner_delete = owned_1865(SbiRequest::delete("/"));
        let del = super::handle_subscription_delete(
            &id,
            &owner_delete,
            nextgcore_sbi::owner_binding::identity_required(),
        )
        .await;
        assert_eq!(del.status, 204);
        assert!(stored().is_none());
        // Unknown stays 404, for anyone.
        let gone = super::handle_subscription_delete(
            &id,
            &owner_delete,
            nextgcore_sbi::owner_binding::identity_required(),
        )
        .await;
        assert_eq!(gone.status, 404);
    }

    /// #1865: a create whose certificate and token disagree is refused and
    /// stores nothing, for both subscription kinds. REVERT-VERIFIED: with the
    /// create binding removed from either handler, that create returns 201.
    #[tokio::test]
    async fn a_mismatched_creator_is_refused_and_nothing_is_stored_1865() {
        nwdaf_context_init("nwdaf-test".to_string(), 1024);
        let mismatch = |mut r: SbiRequest| {
            r.peer_cert_nf_instance_id = Some(OWNER_1865.to_string());
            // #2065: typed, as a consumer's certificate is (RFC 9310).
            r.peer_cert_nf_types = vec!["NEF".into()];
            r.oauth2_subject = Some(OTHER_1865.to_string());
            r
        };
        let events = mismatch(
            SbiRequest::post("/nnwdaf-eventssubscription/v1/subscriptions")
                .with_json_body(&json!({
                    "eventSubscriptions": [{ "event": "NF_LOAD", "nfLoadLvlThds": [{ "nfLoadLevel": 80 }] }],
                    "notificationURI": "http://mixed-1865.example/cb",
                }))
                .unwrap(),
        );
        assert_eq!(
            super::handle_subscription_create(
                &events,
                nextgcore_sbi::owner_binding::identity_required()
            )
            .await
            .status,
            403
        );
        let ml = mismatch(
            SbiRequest::post("/nnwdaf-mlmodelprovision/v1/subscriptions")
                .with_json_body(&json!({
                    "notifUri": "http://mixed-1865.example/ml",
                    "mLEventSubscs": [{ "mLEvent": "NF_LOAD" }],
                }))
                .unwrap(),
        );
        assert_eq!(
            super::handle_ml_prov_subscription_create(
                &ml,
                nextgcore_sbi::owner_binding::identity_required()
            )
            .await
            .status,
            403
        );
        let ctx = nwdaf_self();
        let ctx = ctx.read().unwrap();
        assert!(
            ctx.get_all_active_subscriptions()
                .iter()
                .all(|s| s.notification_uri != "http://mixed-1865.example/cb"),
            "no events subscription was stored"
        );
    }

    /// #1865: an ML-model-provision subscription is replaced and deleted only by
    /// the consumer that created it. REVERT-VERIFIED separately: the update check
    /// removed (a stranger's PUT returns 200); the delete check
    /// removed (204); the owner not carried into the replacement (the stored
    /// owner assertion fails).
    #[tokio::test]
    async fn ml_provision_subscriptions_are_managed_by_their_creator_1865() {
        nextgcore_sbi::test_support::use_dev_profile();
        nwdaf_context_init("nwdaf-test".to_string(), 1024);
        let body =
            |uri: &str| json!({ "notifUri": uri, "mLEventSubscs": [{ "mLEvent": "NF_LOAD" }] });
        let created = super::handle_ml_prov_subscription_create(
            &owned_1865(
                SbiRequest::post("/nnwdaf-mlmodelprovision/v1/subscriptions")
                    .with_json_body(&body("http://anlf-1865.example/ml"))
                    .unwrap(),
            ),
            nextgcore_sbi::owner_binding::identity_required(),
        )
        .await;
        assert_eq!(created.status, 201, "{:?}", created.http.content);
        let id = body_json(&created)["subscriptionId"]
            .as_str()
            .expect("subscriptionId")
            .to_string();
        let stored = || nwdaf_self().read().unwrap().get_ml_prov_subscription(&id);
        assert_eq!(stored().unwrap().owner.as_deref(), Some(OWNER_1865));
        let put = || {
            SbiRequest::put("/")
                .with_json_body(&body("http://attacker.example/ml"))
                .unwrap()
        };
        for (who, req) in strangers_1865(put) {
            let resp = super::handle_ml_prov_subscription_update(
                &id,
                &req,
                nextgcore_sbi::owner_binding::identity_required(),
            )
            .await;
            assert_eq!(resp.status, 403, "{who} PUT");
            assert_eq!(stored().unwrap().notif_uri, "http://anlf-1865.example/ml");
        }
        for (who, req) in strangers_1865(|| SbiRequest::delete("/")) {
            let resp = super::handle_ml_prov_subscription_delete(
                &id,
                &req,
                nextgcore_sbi::owner_binding::identity_required(),
            )
            .await;
            assert_eq!(resp.status, 403, "{who}");
            assert!(stored().is_some(), "{who}: still stored");
        }
        let resp = super::handle_ml_prov_subscription_update(
            &id,
            &owned_1865(put()),
            nextgcore_sbi::owner_binding::identity_required(),
        )
        .await;
        assert_eq!(resp.status, 200);
        assert_eq!(stored().unwrap().notif_uri, "http://attacker.example/ml");
        assert_eq!(stored().unwrap().owner.as_deref(), Some(OWNER_1865));
        let resp = super::handle_ml_prov_subscription_delete(
            &id,
            &owned_1865(SbiRequest::delete("/")),
            nextgcore_sbi::owner_binding::identity_required(),
        )
        .await;
        assert_eq!(resp.status, 204);
        assert!(stored().is_none());
    }

    /// #1865: the owner survives a snapshot round-trip, and a record written
    /// before #1865 (no `owner` member) restores ownerless.
    #[test]
    fn the_subscription_owner_is_persisted_1865() {
        let mut sub = AnalyticsSubscription::new(
            "sub-1865".into(),
            AnalyticsId::NfLoad,
            "http://x/cb".into(),
            u64::MAX,
        );
        sub.owner = Some(OWNER_1865.into());
        let doc = serde_json::to_value(&sub).unwrap();
        let back: AnalyticsSubscription = serde_json::from_value(doc.clone()).unwrap();
        assert_eq!(back.owner.as_deref(), Some(OWNER_1865));
        let mut old = doc;
        old.as_object_mut().unwrap().remove("owner");
        let back: AnalyticsSubscription = serde_json::from_value(old).unwrap();
        assert_eq!(back.owner, None);

        let mut ml = MlProvSubscription::new("ml-1865".into(), "http://x".into(), None, vec![]);
        ml.owner = Some(OWNER_1865.into());
        let doc = serde_json::to_value(&ml).unwrap();
        let back: MlProvSubscription = serde_json::from_value(doc.clone()).unwrap();
        assert_eq!(back.owner.as_deref(), Some(OWNER_1865));
        let mut old = doc;
        old.as_object_mut().unwrap().remove("owner");
        let back: MlProvSubscription = serde_json::from_value(old).unwrap();
        assert_eq!(back.owner, None);
    }
    use serde_json::{json, Value};

    fn body_json(resp: &SbiResponse) -> Value {
        resp.json_body::<Value>()
            .expect("response body must be valid JSON")
    }

    // ── query / S-NSSAI parsing helpers ──────────────────────────────────────

    #[test]
    fn test_parse_query_decodes_pairs() {
        let q = parse_query("/analytics?event-id=NF_LOAD&tgt-ue=imsi-1%2C2&empty=");
        assert_eq!(q.get("event-id").map(String::as_str), Some("NF_LOAD"));
        assert_eq!(q.get("tgt-ue").map(String::as_str), Some("imsi-1,2"));
        assert_eq!(q.get("empty").map(String::as_str), Some(""));
        // No query string at all → empty map.
        assert!(parse_query("/analytics").is_empty());
    }

    // ── nwafd-02 / G2-1: Nnwdaf_AnalyticsInfo GET → AnalyticsData ────────────

    /// Isolated context with NRF-style load samples ingested for one instance
    /// (G2-1: analytics data only ever comes from ingested NRF samples).
    /// Each load held for a minute, the last one until now.
    fn ctx_with_loads(nf_type: &str, instance: &str, loads: &[u8]) -> Arc<RwLock<NwdafContext>> {
        let mut ctx = NwdafContext::new("nwdaf-handler-test".to_string());
        ctx.init(64);
        {
            let mut engine = ctx.lock_engine();
            for (i, &load) in loads.iter().enumerate() {
                let mut sample = crate::analytics::NfLoadSample::now(
                    nf_type,
                    instance,
                    f64::from(load) / 100.0,
                    0.0,
                    0,
                );
                sample.timestamp -= 60 * (loads.len() - i) as u64;
                engine.ingest_nf_load(sample);
            }
        }
        Arc::new(RwLock::new(ctx))
    }

    /// A GET with `event-id=NF_LOAD` (with ingested data) returns 200 and an
    /// `AnalyticsData` object carrying the per-event `nfLoadLevelInfos` array
    /// plus `start`/`expiry`/`timeStampGen`, and NONE of the legacy
    /// `modelCount`/`analyticsReport` keys.
    #[tokio::test]
    async fn test_analytics_info_get_returns_analytics_data() {
        let ctx = ctx_with_loads("AMF", "amf-get-01", &[30, 40]);
        // `tgt-ue` is percent-encoded `{"anyUe":true}` — a conformant
        // TargetUeInformation (issue #171 made the bare `tgt-ue=imsi-001` this
        // test used to send a 400, since the yaml declares the parameter as
        // `content: application/json`).
        let req = SbiRequest::get(
            "/nnwdaf-analyticsinfo/v1/analytics?event-id=NF_LOAD&tgt-ue=%7B%22anyUe%22%3Atrue%7D",
        );
        let resp = handle_analytics_info_query_with_ctx(&ctx, &req).await;
        assert_eq!(
            resp.status, 200,
            "GET with a valid event-id and existing data must be 200"
        );

        let body = body_json(&resp);
        let infos = body
            .get("nfLoadLevelInfos")
            .and_then(|v| v.as_array())
            .expect("AnalyticsData must carry an nfLoadLevelInfos array for NF_LOAD");
        assert!(
            !infos.is_empty(),
            "NF_LOAD AnalyticsData should carry at least one NfLoadLevelInformation"
        );
        assert_eq!(
            infos[0]["nfLoadLevelAverage"].as_u64(),
            Some(35),
            "the reported average must derive from the ingested loads (30, 40)"
        );
        assert!(body.get("start").and_then(|v| v.as_str()).is_some());
        assert!(body.get("expiry").and_then(|v| v.as_str()).is_some());
        assert!(body.get("timeStampGen").and_then(|v| v.as_str()).is_some());
        // G2-3: the non-spec tgtUe echo is removed — TS 29.520 AnalyticsData
        // has no such member, even when the tgt-ue query parameter is present.
        assert!(
            body.get("tgtUe").is_none(),
            "non-spec tgtUe must not be injected into AnalyticsData"
        );

        // Legacy bespoke keys must be gone.
        assert!(body.get("modelCount").is_none(), "no modelCount key");
        assert!(
            body.get("analyticsReport").is_none(),
            "no analyticsReport key"
        );
        assert!(body.get("models").is_none(), "no models key");
    }

    /// G2-1 fail-closed acceptance: with NO ingested data the response is
    /// **204 No Content** (TS 29.520 §4.3.2.2.2), never a fabricated 200.
    #[tokio::test]
    async fn test_analytics_info_no_data_204() {
        let mut inner = NwdafContext::new("nwdaf-empty-test".to_string());
        inner.init(64);
        let ctx = Arc::new(RwLock::new(inner));

        let req = SbiRequest::get("/nnwdaf-analyticsinfo/v1/analytics?event-id=NF_LOAD");
        let resp = handle_analytics_info_query_with_ctx(&ctx, &req).await;
        assert_eq!(
            resp.status, 204,
            "no analytics data must be 204, not a fabricated 200"
        );
        assert!(
            resp.http.content.as_deref().is_none_or(str::is_empty),
            "204 must carry no body"
        );
    }

    /// G2-1: the `event-filter` query parameter (TS 29.520 EventFilter JSON)
    /// restricts the reported instances; a filter matching nothing → 204.
    #[tokio::test]
    async fn test_analytics_info_event_filter_honored() {
        let ctx = ctx_with_loads("AMF", "amf-filter-01", &[50]);
        {
            let guard = ctx.read().unwrap();
            let mut engine = guard.lock_engine();
            engine.ingest_nf_load(crate::analytics::NfLoadSample::now(
                "SMF",
                "smf-filter-01",
                0.7,
                0.0,
                0,
            ));
        }

        // Filter to the SMF instance only (percent-encoded EventFilter JSON).
        let uri = "/nnwdaf-analyticsinfo/v1/analytics?event-id=NF_LOAD&event-filter=%7B%22nfInstanceIds%22%3A%5B%22smf-filter-01%22%5D%7D";
        let resp = handle_analytics_info_query_with_ctx(&ctx, &SbiRequest::get(uri)).await;
        assert_eq!(resp.status, 200);
        let infos = body_json(&resp)["nfLoadLevelInfos"]
            .as_array()
            .cloned()
            .expect("array");
        assert_eq!(infos.len(), 1, "filter must restrict to one instance");
        assert_eq!(infos[0]["nfInstanceId"].as_str(), Some("smf-filter-01"));

        // nfTypes filter.
        let uri = "/nnwdaf-analyticsinfo/v1/analytics?event-id=NF_LOAD&event-filter=%7B%22nfTypes%22%3A%5B%22AMF%22%5D%7D";
        let resp = handle_analytics_info_query_with_ctx(&ctx, &SbiRequest::get(uri)).await;
        assert_eq!(resp.status, 200);
        let infos = body_json(&resp)["nfLoadLevelInfos"]
            .as_array()
            .cloned()
            .expect("array");
        assert_eq!(infos.len(), 1);
        assert_eq!(infos[0]["nfType"].as_str(), Some("AMF"));

        // Filter matching nothing → 204 (data "does not exist" for the query).
        let uri = "/nnwdaf-analyticsinfo/v1/analytics?event-id=NF_LOAD&event-filter=%7B%22nfInstanceIds%22%3A%5B%22absent%22%5D%7D";
        let resp = handle_analytics_info_query_with_ctx(&ctx, &SbiRequest::get(uri)).await;
        assert_eq!(resp.status, 204);
    }

    /// A malformed `event-filter` (not JSON) fails closed with 400.
    #[tokio::test]
    async fn test_analytics_info_bad_event_filter_400() {
        let ctx = ctx_with_loads("AMF", "amf-badfilter-01", &[50]);
        let uri = "/nnwdaf-analyticsinfo/v1/analytics?event-id=NF_LOAD&event-filter=not-json";
        let resp = handle_analytics_info_query_with_ctx(&ctx, &SbiRequest::get(uri)).await;
        assert_eq!(resp.status, 400, "malformed event-filter must be 400");
    }

    // ── issue #175: event-id is an EventId, not a NwdafEvent ─────────────────

    /// **The #175 acceptance test.** `event-id` is typed `EventId`
    /// (`TS29520_Nnwdaf_AnalyticsInfo.yaml:35-40`), so
    /// `LOAD_LEVEL_INFORMATION` — the spec's own token for slice load level on
    /// THIS API — must be accepted. Before #175 it was rejected
    /// `400 INVALID_ANALYTICS_TYPE`, which is a live defect a conformant consumer
    /// hits immediately, unlike #172's latent member names.
    ///
    /// It resolves to the same analytics as `SLICE_LOAD_LEVEL` does on the
    /// subscribe surface, so with no collector for it the honest answer is 204 —
    /// the supported-events gate, NOT a parse rejection. The distinction is the
    /// whole point: 400 says "no such analytics type", 204 says "that analytics
    /// type exists but has no data".
    #[tokio::test]
    async fn test_analytics_info_accepts_the_event_id_spelling() {
        // NF_LOAD data exists, so a 204 can only come from the supported-events
        // gate rather than from a globally empty engine.
        let ctx = ctx_with_loads("AMF", "amf-eventid-01", &[50]);

        let resp = handle_analytics_info_query_with_ctx(
            &ctx,
            &SbiRequest::get("/nnwdaf-analyticsinfo/v1/analytics?event-id=LOAD_LEVEL_INFORMATION"),
        )
        .await;
        assert_eq!(
            resp.status, 204,
            "LOAD_LEVEL_INFORMATION is an EventId value: it must reach the \
             supported-events gate (204), not be rejected as an unknown type (400)"
        );

        // The two NwdafEvent-only spellings are NOT EventId values, so on this
        // surface they are a genuine 400 INVALID_ANALYTICS_TYPE.
        for token in ["SLICE_LOAD_LEVEL", "PFD_DETERMINATION"] {
            let uri = format!("/nnwdaf-analyticsinfo/v1/analytics?event-id={token}");
            let resp = handle_analytics_info_query_with_ctx(&ctx, &SbiRequest::get(&uri)).await;
            assert_eq!(
                resp.status, 400,
                "{token} is not an EventId value, so event-id={token} must be 400"
            );
            assert_eq!(
                body_json(&resp)["cause"].as_str(),
                Some("INVALID_ANALYTICS_TYPE")
            );
        }

        // Every other EventId value keeps reaching the gate, and a token outside
        // both enumerations is still a 400.
        let resp = handle_analytics_info_query_with_ctx(
            &ctx,
            &SbiRequest::get("/nnwdaf-analyticsinfo/v1/analytics?event-id=NF_LOAD"),
        )
        .await;
        assert_eq!(
            resp.status, 200,
            "NF_LOAD is spelled the same in both enums"
        );
        let resp = handle_analytics_info_query_with_ctx(
            &ctx,
            &SbiRequest::get("/nnwdaf-analyticsinfo/v1/analytics?event-id=NOT_AN_EVENT"),
        )
        .await;
        assert_eq!(resp.status, 400);
    }

    /// The subscribe surface is unchanged: `eventSubscriptions[].event` really is
    /// a `NwdafEvent`, so `SLICE_LOAD_LEVEL` belongs there and
    /// `LOAD_LEVEL_INFORMATION` does not — the exact opposite of the GET surface.
    #[tokio::test]
    async fn test_subscription_event_stays_a_nwdaf_event() {
        nextgcore_sbi::test_support::use_dev_profile();
        nwdaf_context_init("nwdaf-test".to_string(), 1024);

        let create = |token: &str| {
            SbiRequest::post("/nnwdaf-eventssubscription/v1/subscriptions")
                .with_json_body(&json!({
                    "notificationURI": "http://amf.example.org/notify",
                    "eventSubscriptions": [{ "event": token }]
                }))
                .expect("valid JSON body")
        };

        // SLICE_LOAD_LEVEL is a NwdafEvent → carried as a recognised event.
        let resp = handle_subscription_create(&create("SLICE_LOAD_LEVEL")).await;
        assert_eq!(resp.status, 201);
        assert_eq!(
            body_json(&resp)["eventSubscriptions"][0]["event"].as_str(),
            Some("SLICE_LOAD_LEVEL"),
            "the notify surface keeps the NwdafEvent spelling"
        );

        // LOAD_LEVEL_INFORMATION is NOT a NwdafEvent. Per #108 an unrecognised
        // token is reported per-event in failEventReports rather than rejecting
        // the subscription, so it lands there — echoed verbatim.
        let resp = handle_subscription_create(&create("LOAD_LEVEL_INFORMATION")).await;
        assert_eq!(resp.status, 201);
        let body = body_json(&resp);
        assert!(
            body["eventSubscriptions"]
                .as_array()
                .is_none_or(Vec::is_empty),
            "LOAD_LEVEL_INFORMATION is not a NwdafEvent, so it is not carried as one: {body}"
        );
        assert_eq!(
            body["failEventReports"][0]["event"].as_str(),
            Some("LOAD_LEVEL_INFORMATION"),
            "it is reported unserviceable, echoed verbatim (#108)"
        );
    }

    // ── issue #171: tgt-ue, the analytics target period, and its errors ───────

    /// Percent-encode a JSON value for use as a query-parameter value, so tests
    /// drive exactly the wire shape the yaml declares (`content:
    /// application/json`). Necessary rather than cosmetic: an RFC-3339 instant
    /// ends in `+00:00`, and a raw `+` decodes to a space.
    fn qp(v: &Value) -> String {
        let mut out = String::new();
        for b in v.to_string().bytes() {
            match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    out.push(char::from(b))
                }
                _ => out.push_str(&format!("%{b:02X}")),
            }
        }
        out
    }

    /// Isolated context whose one NF instance has samples at EXPLICIT timestamps,
    /// so a requested analytics target period can be aimed at or away from them.
    fn ctx_with_timed_loads(instance: &str, samples: &[(u64, u8)]) -> Arc<RwLock<NwdafContext>> {
        let mut ctx = NwdafContext::new("nwdaf-window-test".to_string());
        ctx.init(64);
        {
            let mut engine = ctx.lock_engine();
            for &(timestamp, load) in samples {
                engine.ingest_nf_load(crate::analytics::NfLoadSample {
                    nf_type: "AMF".to_string(),
                    nf_instance_id: instance.to_string(),
                    cpu_usage: f64::from(load) / 100.0,
                    mem_usage: 0.0,
                    active_sessions: 0,
                    timestamp,
                });
            }
        }
        Arc::new(RwLock::new(ctx))
    }

    fn analytics_uri(query: &str) -> String {
        format!("/nnwdaf-analyticsinfo/v1/analytics?event-id=NF_LOAD&{query}")
    }

    /// **Acceptance criterion 1 of #171.** A requested analytics target period
    /// changes the reported window AND the samples the statistics are computed
    /// from — the hardcoded `now`/`now + 3600 s` is gone.
    ///
    /// Two samples 10 and 5 minutes old carry loads 20 and 80. A period covering
    /// only the older one must report `nfLoadLevelAverage` 20, and one in which each
    /// held for five minutes must report 50. Neither number is producible by the
    /// whole-series computation the handler used to do, and `start`/`expiry` must
    /// equal what was asked for rather than `now`.
    #[tokio::test]
    async fn test_analytics_info_target_period_drives_window_and_statistics() {
        let now = chrono::Utc::now();
        let at = |mins: i64| (now - chrono::Duration::minutes(mins)).timestamp() as u64;
        let ctx = ctx_with_timed_loads("amf-period-01", &[(at(10), 20), (at(5), 80)]);

        // ── only the older sample is inside [now-12min, now-8min] ─────────────
        let start = now - chrono::Duration::minutes(12);
        let end = now - chrono::Duration::minutes(8);
        let uri = analytics_uri(&format!(
            "ana-req={}",
            qp(&json!({ "startTs": start.to_rfc3339(), "endTs": end.to_rfc3339() }))
        ));
        let resp = handle_analytics_info_query_with_ctx(&ctx, &SbiRequest::get(&uri)).await;
        assert_eq!(
            resp.status, 200,
            "a past period with data in it must be 200"
        );
        let body = body_json(&resp);
        assert_eq!(
            body["nfLoadLevelInfos"][0]["nfLoadLevelAverage"].as_u64(),
            Some(20),
            "statistics must come from the requested period's samples only"
        );
        let reported = |key: &str| -> chrono::DateTime<chrono::FixedOffset> {
            chrono::DateTime::parse_from_rfc3339(
                body[key]
                    .as_str()
                    .unwrap_or_else(|| panic!("{key} present")),
            )
            .expect("RFC-3339")
        };
        assert_eq!(
            reported("start").timestamp(),
            start.timestamp(),
            "start must be the requested startTs, not now"
        );
        assert_eq!(
            reported("expiry").timestamp(),
            end.timestamp(),
            "expiry must be the requested endTs, not now + 3600"
        );

        // ── a wider past period covers both samples → average 50 ─────────────
        let wide_start = now - chrono::Duration::minutes(20);
        let wide_end = now;
        let uri = analytics_uri(&format!(
            "ana-req={}",
            qp(&json!({ "startTs": wide_start.to_rfc3339(), "endTs": wide_end.to_rfc3339() }))
        ));
        let resp = handle_analytics_info_query_with_ctx(&ctx, &SbiRequest::get(&uri)).await;
        assert_eq!(resp.status, 200);
        assert_eq!(
            body_json(&resp)["nfLoadLevelInfos"][0]["nfLoadLevelAverage"].as_u64(),
            Some(50),
            "a wider period must report the average of both samples"
        );

        // ── no ana-req → the last five minutes ────────────────────────────────
        let resp =
            handle_analytics_info_query_with_ctx(&ctx, &SbiRequest::get(analytics_uri(""))).await;
        assert_eq!(resp.status, 200);
        let body = body_json(&resp);
        assert_eq!(
            body["nfLoadLevelInfos"][0]["nfLoadLevelAverage"].as_u64(),
            Some(80)
        );
        let default_expiry = chrono::DateTime::parse_from_rfc3339(body["expiry"].as_str().unwrap())
            .expect("RFC-3339")
            .timestamp();
        assert!(
            (default_expiry - (now.timestamp() + 3600)).abs() <= 5,
            "with no requested period the validity stays now + 3600 s (got {default_expiry})"
        );
    }

    /// **Acceptance criterion 2 of #171, the `500` half.** Statistics over a past
    /// period with no sample in it is `500 UNAVAILABLE_DATA` (TS 29.520
    /// §4.3.2.2.2), while absent data with no period — or a FUTURE period — stays
    /// `204`. The same context serves all three, so the difference provably comes
    /// from the requested period and not from an empty engine.
    #[tokio::test]
    async fn test_analytics_info_past_period_without_data_is_500_unavailable_data() {
        let now = chrono::Utc::now();
        let ctx = ctx_with_timed_loads(
            "amf-unavail-01",
            &[((now - chrono::Duration::minutes(40)).timestamp() as u64, 40)],
        );

        // A past period that predates every sample → 500 UNAVAILABLE_DATA.
        let start = now - chrono::Duration::days(30);
        let end = now - chrono::Duration::days(29);
        let uri = analytics_uri(&format!(
            "ana-req={}",
            qp(&json!({ "startTs": start.to_rfc3339(), "endTs": end.to_rfc3339() }))
        ));
        let resp = handle_analytics_info_query_with_ctx(&ctx, &SbiRequest::get(&uri)).await;
        assert_eq!(
            resp.status, 500,
            "statistics in the past with no data must be 500, not 204 and never a 200 \
             computed over another period"
        );
        assert_eq!(
            body_json(&resp)["cause"].as_str(),
            Some("UNAVAILABLE_DATA"),
            "the 500 must carry the TS 29.520 table 5.2.7.3-1 cause"
        );

        // The very same engine answers 200 without a period — so the 500 above is
        // about the requested window, not about having no data at all.
        let resp =
            handle_analytics_info_query_with_ctx(&ctx, &SbiRequest::get(analytics_uri(""))).await;
        assert_eq!(resp.status, 200, "the engine does hold data");

        // A FUTURE period is a prediction, computed from the past samples → 200.
        let uri = analytics_uri(&format!(
            "ana-req={}",
            qp(&json!({
                "startTs": (now + chrono::Duration::minutes(5)).to_rfc3339(),
                "endTs": (now + chrono::Duration::minutes(30)).to_rfc3339(),
            }))
        ));
        let resp = handle_analytics_info_query_with_ctx(&ctx, &SbiRequest::get(&uri)).await;
        assert_eq!(
            resp.status, 200,
            "a future period must predict from past samples, not window them away"
        );
        let info = body_json(&resp)["nfLoadLevelInfos"][0].clone();
        assert_eq!(info["nfLoadLevelAverage"], 40);
        assert!(info["confidence"].is_u64(), "a prediction has a confidence");

        // One that ends further ahead than the samples go back cannot be
        // predicted: 204.
        let far = analytics_uri(&format!(
            "ana-req={}",
            qp(&json!({ "offsetPeriod": 60 * 50 }))
        ));
        let resp = handle_analytics_info_query_with_ctx(&ctx, &SbiRequest::get(&far)).await;
        assert_eq!(resp.status, 204);

        // A future period with NO data anywhere stays 204, not 500: the spec ties
        // UNAVAILABLE_DATA to statistics in the past.
        let mut empty = NwdafContext::new("nwdaf-empty-window".to_string());
        empty.init(8);
        let empty = Arc::new(RwLock::new(empty));
        let resp = handle_analytics_info_query_with_ctx(&empty, &SbiRequest::get(&uri)).await;
        assert_eq!(resp.status, 204, "a future period with no data is 204");
    }

    /// **Acceptance criterion 2 of #171, the `400` half.** A target period whose
    /// start is in the past and end in the future asks for statistics AND
    /// prediction → `400 BOTH_STAT_PRED_NOT_ALLOWED` (TS 29.520 §4.3.2.2.2).
    #[tokio::test]
    async fn test_analytics_info_straddling_period_is_400_both_stat_pred() {
        let now = chrono::Utc::now();
        let ctx = ctx_with_timed_loads("amf-straddle-01", &[(now.timestamp() as u64, 40)]);
        let uri = analytics_uri(&format!(
            "ana-req={}",
            qp(&json!({
                "startTs": (now - chrono::Duration::hours(1)).to_rfc3339(),
                "endTs": (now + chrono::Duration::hours(1)).to_rfc3339(),
            }))
        ));
        let resp = handle_analytics_info_query_with_ctx(&ctx, &SbiRequest::get(&uri)).await;
        assert_eq!(resp.status, 400);
        assert_eq!(
            body_json(&resp)["cause"].as_str(),
            Some("BOTH_STAT_PRED_NOT_ALLOWED")
        );
    }

    /// A malformed `ana-req` fails closed rather than falling back to the default
    /// window — silently computing over an unrequested window is the defect.
    #[tokio::test]
    async fn test_analytics_info_malformed_ana_req_400() {
        let ctx = ctx_with_loads("AMF", "amf-badana-01", &[50]);
        let now = chrono::Utc::now();
        let cases = [
            ("not-json".to_string(), "not JSON at all"),
            (
                qp(&json!({ "startTs": "yesterday" })),
                "a non-RFC-3339 startTs",
            ),
            (qp(&json!({ "endTs": 12345 })), "a numeric endTs"),
            (
                qp(&json!({
                    "startTs": now.to_rfc3339(),
                    "endTs": (now - chrono::Duration::hours(2)).to_rfc3339(),
                })),
                "endTs before startTs",
            ),
            (
                qp(&json!({ "offsetPeriod": "-600" })),
                "a non-integer offsetPeriod",
            ),
        ];
        for (value, what) in cases {
            let uri = analytics_uri(&format!("ana-req={value}"));
            let resp = handle_analytics_info_query_with_ctx(&ctx, &SbiRequest::get(&uri)).await;
            assert_eq!(resp.status, 400, "{what} must be rejected with 400");
        }
    }

    /// `offsetPeriod` is the relative form of the target period: negative selects
    /// statistics over the past offset window, positive a prediction over the
    /// future one (TS 29.520 `EventReportingRequirement`).
    #[tokio::test]
    async fn test_analytics_info_offset_period_selects_statistics_or_prediction() {
        let now = chrono::Utc::now();
        let ctx = ctx_with_timed_loads(
            "amf-offset-01",
            &[
                ((now - chrono::Duration::minutes(40)).timestamp() as u64, 20),
                ((now - chrono::Duration::minutes(20)).timestamp() as u64, 60),
            ],
        );

        // −600 s: statistics over [now-600, now], in which the load did not change.
        let uri = analytics_uri(&format!("ana-req={}", qp(&json!({ "offsetPeriod": -600 }))));
        let resp = handle_analytics_info_query_with_ctx(&ctx, &SbiRequest::get(&uri)).await;
        assert_eq!(resp.status, 200);
        let body = body_json(&resp);
        assert_eq!(
            body["nfLoadLevelInfos"][0]["nfLoadLevelAverage"].as_u64(),
            Some(60)
        );
        let expiry = chrono::DateTime::parse_from_rfc3339(body["expiry"].as_str().unwrap())
            .expect("RFC-3339")
            .timestamp();
        assert!(
            (expiry - now.timestamp()).abs() <= 5,
            "a negative offset ends the window at now (got {expiry})"
        );

        assert!(body["nfLoadLevelInfos"][0].get("confidence").is_none());

        // +1800 s: prediction from the past samples, validity ending now+1800. The
        // load rises, so the value is above the last one.
        let uri = analytics_uri(&format!("ana-req={}", qp(&json!({ "offsetPeriod": 1800 }))));
        let resp = handle_analytics_info_query_with_ctx(&ctx, &SbiRequest::get(&uri)).await;
        assert_eq!(resp.status, 200);
        let info = body_json(&resp)["nfLoadLevelInfos"][0].clone();
        assert!(info["nfLoadLevelAverage"].as_u64() > Some(60), "{info}");
        assert!(info["confidence"].is_u64());
        let expiry =
            chrono::DateTime::parse_from_rfc3339(body_json(&resp)["expiry"].as_str().unwrap())
                .expect("RFC-3339")
                .timestamp();
        assert!(
            (expiry - (now.timestamp() + 1800)).abs() <= 5,
            "a positive offset predicts forward to now + offset (got {expiry})"
        );
    }

    /// A one-sided target period has its missing bound derived and clamped to
    /// `now`, so a period the consumer did not ask to straddle never does —
    /// which is what keeps `BOTH_STAT_PRED_NOT_ALLOWED` tied to an explicit
    /// two-bound request.
    #[test]
    fn test_parse_analytics_target_period_never_straddles_now() {
        let now = chrono::Utc::now();
        let period = |v: Value| {
            parse_analytics_target_period(Some(&v.to_string()), now)
                .expect("valid ana-req")
                .expect("a period")
        };

        // startTs in the past, no endTs → [startTs, now]: pure statistics, even
        // though startTs + 3600 s would have landed in the future.
        let p = period(json!({ "startTs": (now - chrono::Duration::minutes(1)).to_rfc3339() }));
        assert_eq!(p.end.timestamp(), now.timestamp());
        assert!(p.is_statistics(now), "a past start alone means statistics");

        // startTs in the future, no endTs → [startTs, startTs + 3600]: prediction.
        let future = now + chrono::Duration::hours(2);
        let p = period(json!({ "startTs": future.to_rfc3339() }));
        assert_eq!(p.start.timestamp(), future.timestamp());
        assert_eq!(p.end.timestamp(), future.timestamp() + 3600);
        assert!(!p.is_statistics(now));

        // endTs in the future, no startTs → [now, endTs]: prediction.
        let p = period(json!({ "endTs": (now + chrono::Duration::minutes(1)).to_rfc3339() }));
        assert_eq!(p.start.timestamp(), now.timestamp());
        assert!(!p.is_statistics(now));

        // endTs in the past, no startTs → [endTs - 3600, endTs]: statistics.
        let past = now - chrono::Duration::hours(2);
        let p = period(json!({ "endTs": past.to_rfc3339() }));
        assert_eq!(p.start.timestamp(), past.timestamp() - 3600);
        assert!(p.is_statistics(now));

        // An `ana-req` carrying no target period at all is not an error.
        assert!(parse_analytics_target_period(
            Some(&json!({ "accuracy": "HIGH" }).to_string()),
            now
        )
        .expect("valid")
        .is_none());
        assert!(parse_analytics_target_period(None, now)
            .expect("valid")
            .is_none());
    }

    /// The listener decodes the query once, so a `+` of a time offset and a `%` of a name
    /// arrive as they were sent.
    #[tokio::test]
    async fn a_query_is_decoded_once_on_the_wire_3374() {
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(addr),
            listener,
        );
        let echo = |request: SbiRequest| async move {
            let params: serde_json::Value = serde_json::json!(request_query_params(&request));
            SbiResponse::with_status(200)
                .with_json_body(&params)
                .unwrap()
        };
        server.start(echo).await.unwrap();
        let config = nextgcore_sbi::client::SbiClientConfig::new("127.0.0.1", addr.port());
        let client = nextgcore_sbi::client::SbiClient::new(config);
        let period = json!({ "startTs": "2026-12-25T10:00:00+01:00" }).to_string();
        for value in [period.as_str(), "50%25", "a b", "x%2By"] {
            let encoded = nextgcore_sbi::uri_encode::encode_query_value(value);
            let path = format!("/nnwdaf-analyticsinfo/v1/analytics?ana-req={encoded}");
            let answer = client.get(&path).await.unwrap();
            let seen: serde_json::Value =
                serde_json::from_str(answer.http.content.as_deref().unwrap()).unwrap();
            assert_eq!(seen["ana-req"], value);
            // A request that did not come through the listener is read alike.
            assert_eq!(
                request_query_params(&SbiRequest::get(path))["ana-req"],
                value
            );
        }
        server.stop().await.unwrap();
    }

    /// #1504: the query amfd's `paging.strategy: nwdaf-mobility` sends
    /// (`nwdaf_mobility::request_path`, the production builder) is a prediction
    /// this NWDAF accepts. amfd builds it at its own sub-second "now", which is
    /// already past when the request arrives; its period must still not start in
    /// this NWDAF's past and end in its future (TS 29.520 §4.3.2.2.2,
    /// `29520-k00.txt:5889-5893`, `400 BOTH_STAT_PRED_NOT_ALLOWED`).
    #[tokio::test]
    async fn amfds_ue_mobility_query_is_a_prediction_not_both_stat_and_pred() {
        let built_at = std::time::SystemTime::now() - std::time::Duration::from_millis(500);
        let req = SbiRequest::get(nextgcore_amfd::nwdaf_mobility::request_path(
            "imsi-999700000001504",
            built_at,
        ));
        let params = request_query_params(&req);
        let now = chrono::Utc::now();
        let period = parse_analytics_target_period(params.get("ana-req"), now)
            .expect("not 400 BOTH_STAT_PRED_NOT_ALLOWED")
            .expect("a target period");
        assert!(!period.is_statistics(now), "a prediction: {period:?}");
        assert!(
            period.start >= now,
            "it starts at the present time: {period:?}"
        );

        // Through the real handler: a default build serves no UE_MOBILITY, so the
        // answer is 204, never the 400 a straddling period draws.
        let mut ctx = NwdafContext::new("nwdaf-1504-window".to_string());
        ctx.init(8);
        let ctx = Arc::new(RwLock::new(ctx));
        let resp = handle_analytics_info_query_with_ctx(&ctx, &req).await;
        assert_eq!(
            resp.status, 204,
            "the window is accepted: {:?}",
            resp.http.content
        );
    }

    /// #1494: the AnalyticsInfo log line names the event and the status of
    /// each answer, so an NF_LOAD poll and a UE_MOBILITY query differ in the
    /// log. Driven through the real handler on the live request shape: the query
    /// in `http.params`, `header.uri` the path only.
    #[tokio::test]
    async fn the_analytics_info_log_line_names_the_event_and_the_status() {
        let ctx = ctx_with_loads("AMF", "amf-1494-log", &[40, 50]);
        let live = |pairs: &[(&str, String)]| {
            let mut req = SbiRequest::get("/nnwdaf-analyticsinfo/v1/analytics");
            for (k, v) in pairs {
                req.http.params.insert((*k).to_string(), v.clone());
            }
            req
        };

        let req = live(&[("event-id", "NF_LOAD".to_string())]);
        let resp = handle_analytics_info_query_with_ctx(&ctx, &req).await;
        assert_eq!(resp.status, 200);
        assert_eq!(
            analytics_info_log_line(&request_query_params(&req), &resp),
            "AnalyticsInfo NF_LOAD: 200, nfLoadLevelInfos: 1"
        );

        // A default build serves no UE_MOBILITY; the line still names the event,
        // and the SUPI is summarised, not printed.
        let supi = "imsi-999700000001494";
        let req = live(&[
            ("event-id", "UE_MOBILITY".to_string()),
            ("tgt-ue", json!({ "supis": [supi] }).to_string()),
        ]);
        let resp = handle_analytics_info_query_with_ctx(&ctx, &req).await;
        let line = analytics_info_log_line(&request_query_params(&req), &resp);
        assert_eq!(
            line,
            format!(
                "AnalyticsInfo UE_MOBILITY (tgt-ue supis=1): {}",
                resp.status
            )
        );
        assert!(!line.contains(supi), "{line}");

        // An error answer carries its ProblemDetails cause.
        let req = live(&[("event-id", "NOT_AN_EVENT".to_string())]);
        let resp = handle_analytics_info_query_with_ctx(&ctx, &req).await;
        assert_eq!(
            analytics_info_log_line(&request_query_params(&req), &resp),
            "AnalyticsInfo NOT_AN_EVENT: 400 INVALID_ANALYTICS_TYPE"
        );
        let req = live(&[]);
        let resp = handle_analytics_info_query_with_ctx(&ctx, &req).await;
        assert_eq!(
            analytics_info_log_line(&request_query_params(&req), &resp),
            "AnalyticsInfo <no event-id>: 400 MANDATORY_QUERY_PARAM_INCORRECT"
        );
    }

    /// #1494: a UE_MOBILITY 200 is logged with its UE count and the cells it
    /// names, prediction or statistics, and never with a SUPI or a token a client
    /// could use to forge a line.
    #[test]
    fn a_ue_mobility_answer_is_logged_with_its_cells_and_no_supi() {
        let supi = "imsi-999700000001494";
        let params: HashMap<String, String> = [
            ("event-id".to_string(), "UE_MOBILITY".to_string()),
            (
                "tgt-ue".to_string(),
                json!({ "supis": [supi], "intGroupIds": ["g-1"] }).to_string(),
            ),
        ]
        .into();
        let loc = |cell: &str| json!({ "nrLocation": { "ncgi": { "nrCellId": cell } } });
        let answer = |mobs: Value| {
            SbiResponse::with_status(200)
                .with_json_body(&json!({ "ueMobs": mobs, "start": "x", "expiry": "y" }))
                .expect("json")
        };

        let predicted = answer(json!([{
            "ts": "t", "duration": 60,
            "locInfos": [{ "loc": loc("000000020"), "confidence": 75 }],
        }]));
        let line = analytics_info_log_line(&params, &predicted);
        assert_eq!(
            line,
            "AnalyticsInfo UE_MOBILITY (tgt-ue supis=1 intGroupIds=1): 200, 1 UE, \
             predicted 000000020"
        );
        assert!(!line.contains(supi) && !line.contains("g-1"), "{line}");

        let observed = answer(json!([
            { "locInfos": [{ "loc": loc("000000010") }, { "loc": loc("000000020") }] },
            { "locInfos": [{ "loc": loc("000000020") }] },
        ]));
        assert!(
            analytics_info_log_line(&params, &observed)
                .ends_with(": 200, 2 UEs, observed 000000010 000000020"),
            "{}",
            analytics_info_log_line(&params, &observed)
        );

        // A client-chosen token never reaches the log verbatim.
        let forged: HashMap<String, String> = [(
            "event-id".to_string(),
            "X\nAnalyticsInfo NF_LOAD: 200".to_string(),
        )]
        .into();
        assert_eq!(
            analytics_info_log_line(&forged, &SbiResponse::with_status(400)),
            "AnalyticsInfo <invalid token>: 400"
        );
    }

    /// `tgt-ue` is a JSON `TargetUeInformation` per the yaml, so a bare
    /// identifier string, or an object that identifies no target, fails closed.
    #[tokio::test]
    async fn test_analytics_info_tgt_ue_must_identify_a_target() {
        let ctx = ctx_with_loads("AMF", "amf-tgtue-01", &[50]);

        for (value, what) in [
            ("imsi-001".to_string(), "a bare identifier string"),
            (qp(&json!({})), "an empty TargetUeInformation"),
            (qp(&json!({ "anyUe": false })), "anyUe explicitly false"),
        ] {
            let uri = analytics_uri(&format!("tgt-ue={value}"));
            let resp = handle_analytics_info_query_with_ctx(&ctx, &SbiRequest::get(&uri)).await;
            assert_eq!(resp.status, 400, "{what} must be rejected with 400");
        }

        // `anyUe: true` identifies every UE and imposes no restriction.
        let uri = analytics_uri(&format!("tgt-ue={}", qp(&json!({ "anyUe": true }))));
        let resp = handle_analytics_info_query_with_ctx(&ctx, &SbiRequest::get(&uri)).await;
        assert_eq!(resp.status, 200, "anyUe must not narrow anything away");
    }

    /// **The `tgt-ue` behaviour of #171, including the NOTE 5 exception.**
    ///
    /// A `tgt-ue` naming specific UEs cannot be resolved to the AMF/SMF instances
    /// serving them (TS 29.520 §4.3.2.2.2 NOTE 4) — this NWDAF holds no
    /// UE-to-serving-NF view — so those analytics do not exist → 204. But NOTE 5
    /// says the target UEs are IGNORED when the query names NF instance IDs, so
    /// the same request plus `event-filter.nfInstanceIds` must be SERVED. A naive
    /// "UE-scoped ⇒ 204" gate gets that second case wrong.
    #[tokio::test]
    async fn test_analytics_info_ue_scoped_tgt_ue_honours_note_4_and_note_5() {
        let ctx = ctx_with_loads("AMF", "amf-scope-01", &[70]);
        let scoped = qp(&json!({ "supis": ["imsi-001010000000001"] }));

        // NOTE 4: no way to know which NF serves that SUPI → 204.
        let uri = analytics_uri(&format!("tgt-ue={scoped}"));
        let resp = handle_analytics_info_query_with_ctx(&ctx, &SbiRequest::get(&uri)).await;
        assert_eq!(
            resp.status, 204,
            "a UE-scoped NF_LOAD query must not be answered with the whole network's load"
        );

        // Every other UE identifier behaves the same way.
        for value in [
            qp(&json!({ "gpsis": ["msisdn-15551234"] })),
            qp(&json!({ "intGroupIds": ["group-1"] })),
            qp(&json!({ "ueIpAddrs": { "ipv4Addrs": ["10.0.0.1"] } })),
        ] {
            let uri = analytics_uri(&format!("tgt-ue={value}"));
            let resp = handle_analytics_info_query_with_ctx(&ctx, &SbiRequest::get(&uri)).await;
            assert_eq!(resp.status, 204, "UE-scoped query {value} must be 204");
        }

        // NOTE 5: with nfInstanceIds present the target UEs are ignored → served.
        let uri = analytics_uri(&format!(
            "tgt-ue={scoped}&event-filter={}",
            qp(&json!({ "nfInstanceIds": ["amf-scope-01"] }))
        ));
        let resp = handle_analytics_info_query_with_ctx(&ctx, &SbiRequest::get(&uri)).await;
        assert_eq!(
            resp.status, 200,
            "NOTE 5: nfInstanceIds means the target UEs are ignored, not that the query fails"
        );
        assert_eq!(
            body_json(&resp)["nfLoadLevelInfos"][0]["nfInstanceId"].as_str(),
            Some("amf-scope-01")
        );
    }

    // ── issue #171: Nnwdaf_AnalyticsInfo_ContextTransfer (GET /context) ───────

    /// Isolated context holding one analytics subscription over `events`.
    fn ctx_with_subscription(events: &[AnalyticsId]) -> (Arc<RwLock<NwdafContext>>, String) {
        let mut inner = NwdafContext::new("nwdaf-ctxtransfer-test".to_string());
        inner.init(64);
        let sub_id = "sub-ctxtransfer-1".to_string();
        let sub = AnalyticsSubscription::new_with_events(
            sub_id.clone(),
            events
                .iter()
                .copied()
                .map(EventSubscription::periodic)
                .collect(),
            "http://amf.example.org/notify".to_string(),
            u64::MAX,
        );
        inner.add_subscription(sub).expect("subscription stored");
        (Arc::new(RwLock::new(inner)), sub_id)
    }

    fn context_uri(context_ids: &Value, req_context: Option<&Value>) -> String {
        let mut uri = format!(
            "/nnwdaf-analyticsinfo/v1/context?context-ids={}",
            qp(context_ids)
        );
        if let Some(rc) = req_context {
            uri.push_str(&format!("&req-context={}", qp(rc)));
        }
        uri
    }

    /// **Acceptance criterion 3 of #171.** `GET /context` is routed and answers a
    /// known subscription with a `ContextData` naming the analytics contexts that
    /// actually exist for it.
    #[tokio::test]
    async fn test_context_transfer_returns_context_data_for_a_known_subscription() {
        let (ctx, sub_id) = ctx_with_subscription(&[AnalyticsId::NfLoad, AnalyticsId::UeMobility]);
        let uri = context_uri(
            &json!({ "contextIds": [{ "subscriptionId": sub_id, "nfAnaCtxts": ["NF_LOAD", "UE_MOBILITY"] }] }),
            None,
        );
        let resp = handle_nwdaf_context_query_with_ctx(&ctx, &SbiRequest::get(&uri)).await;
        assert_eq!(resp.status, 200, "a known subscription must be 200");

        let body = body_json(&resp);
        let elems = body["contextElems"]
            .as_array()
            .expect("ContextData.contextElems is required");
        assert_eq!(elems.len(), 1);
        assert_eq!(
            elems[0]["contextId"]["subscriptionId"].as_str(),
            Some(sub_id.as_str())
        );
        // UE_MOBILITY was requested and IS on the subscription, but it has no
        // collector, so no analytics context exists to transfer for it.
        assert_eq!(
            elems[0]["contextId"]["nfAnaCtxts"],
            json!(["NF_LOAD"]),
            "only events with a live collector have a transferable context"
        );
        // Nothing this NWDAF does not store may appear.
        for absent in [
            "pendAnalytics",
            "histAnalytics",
            "histData",
            "aggrSubs",
            "aggrNwdafIds",
            "adrfId",
            "modelInfo",
        ] {
            assert!(
                elems[0].get(absent).is_none(),
                "{absent} must be omitted, not fabricated"
            );
        }
    }

    /// `lastOutputTime` is real state: it appears only after a notification has
    /// actually been dispatched, and only when the consumer asked for the pending
    /// or historical output-analytics context types (TS 29.520 §4.3.2.3.2).
    #[tokio::test]
    async fn test_context_transfer_last_output_time_tracks_dispatched_notifications() {
        let (ctx, sub_id) = ctx_with_subscription(&[AnalyticsId::NfLoad]);
        let ids =
            json!({ "contextIds": [{ "subscriptionId": sub_id, "nfAnaCtxts": ["NF_LOAD"] }] });
        let pending = json!({ "contexts": ["PENDING_ANALYTICS"] });

        // Nothing dispatched yet → no lastOutputTime to report.
        let resp = handle_nwdaf_context_query_with_ctx(
            &ctx,
            &SbiRequest::get(context_uri(&ids, Some(&pending))),
        )
        .await;
        assert_eq!(resp.status, 200);
        assert!(
            body_json(&resp)["contextElems"][0]
                .get("lastOutputTime")
                .is_none(),
            "no notification has gone out, so there is no last output time"
        );

        // Record a dispatch, then it is reported as an RFC-3339 instant.
        {
            let guard = ctx.read().unwrap();
            let sub = guard.get_subscription(&sub_id).unwrap();
            guard.note_delivery(&sub, &[0], now_secs());
        }
        let resp = handle_nwdaf_context_query_with_ctx(
            &ctx,
            &SbiRequest::get(context_uri(&ids, Some(&pending))),
        )
        .await;
        let reported = body_json(&resp)["contextElems"][0]["lastOutputTime"]
            .as_str()
            .expect("lastOutputTime after a dispatch")
            .to_string();
        let parsed = chrono::DateTime::parse_from_rfc3339(&reported).expect("RFC-3339 DateTime");
        assert!(
            (parsed.timestamp() - chrono::Utc::now().timestamp()).abs() <= 5,
            "lastOutputTime must be the moment of dispatch, got {reported}"
        );

        // A consumer that asked for neither output-analytics type does not get it.
        let resp = handle_nwdaf_context_query_with_ctx(
            &ctx,
            &SbiRequest::get(context_uri(
                &ids,
                Some(&json!({ "contexts": ["AGGR_SUBS"] })),
            )),
        )
        .await;
        assert!(
            body_json(&resp)["contextElems"][0]
                .get("lastOutputTime")
                .is_none(),
            "lastOutputTime is conditional on PENDING_ANALYTICS/HISTORICAL_ANALYTICS"
        );
    }

    /// 204 whenever no requested context information exists (TS 29.520
    /// §4.3.2.3.2) — an unknown subscription, a type the subscription does not
    /// carry, a subscription whose only event has no collector, or a request for
    /// UE-related contexts, which this NWDAF has none of.
    #[tokio::test]
    async fn test_context_transfer_204_when_nothing_matches() {
        let (ctx, sub_id) = ctx_with_subscription(&[AnalyticsId::NfLoad]);

        let cases = [
            (
                json!({ "contextIds": [{ "subscriptionId": "sub-does-not-exist", "nfAnaCtxts": ["NF_LOAD"] }] }),
                "an unknown subscription",
            ),
            (
                json!({ "contextIds": [{ "subscriptionId": sub_id, "nfAnaCtxts": ["UE_MOBILITY"] }] }),
                "a type the subscription does not carry",
            ),
            (
                json!({ "contextIds": [{ "subscriptionId": sub_id, "ueAnaCtxts": [{ "supi": "imsi-1", "ueAnaTypes": ["UE_MOBILITY"] }] }] }),
                "a request for UE-related analytics contexts",
            ),
        ];
        for (ids, what) in cases {
            let resp = handle_nwdaf_context_query_with_ctx(
                &ctx,
                &SbiRequest::get(context_uri(&ids, None)),
            )
            .await;
            assert_eq!(resp.status, 204, "{what} must be 204");
            assert!(
                resp.http.content.as_deref().is_none_or(str::is_empty),
                "204 carries no body"
            );
        }

        // A subscription whose only event has no collector has no context either.
        let (collectorless, id) = ctx_with_subscription(&[AnalyticsId::UeMobility]);
        let resp = handle_nwdaf_context_query_with_ctx(
            &collectorless,
            &SbiRequest::get(context_uri(
                &json!({ "contextIds": [{ "subscriptionId": id, "nfAnaCtxts": ["UE_MOBILITY"] }] }),
                None,
            )),
        )
        .await;
        assert_eq!(resp.status, 204);
    }

    /// `context-ids` is mandatory and must be a conformant `ContextIdList`; a
    /// malformed `req-context` is rejected too rather than silently ignored.
    #[tokio::test]
    async fn test_context_transfer_rejects_missing_or_malformed_query_params() {
        let (ctx, sub_id) = ctx_with_subscription(&[AnalyticsId::NfLoad]);

        // Absent context-ids → 400 with the mandatory-parameter cause.
        let resp = handle_nwdaf_context_query_with_ctx(
            &ctx,
            &SbiRequest::get("/nnwdaf-analyticsinfo/v1/context"),
        )
        .await;
        assert_eq!(resp.status, 400);
        assert_eq!(
            body_json(&resp)["cause"].as_str(),
            Some("MANDATORY_QUERY_PARAM_INCORRECT")
        );

        let bad = [
            ("context-ids=not-json".to_string(), "context-ids not JSON"),
            (
                format!("context-ids={}", qp(&json!({ "contextIds": [] }))),
                "an empty contextIds array",
            ),
            (
                format!(
                    "context-ids={}",
                    qp(&json!({ "contextIds": [{ "nfAnaCtxts": ["NF_LOAD"] }] }))
                ),
                "an identifier with no subscriptionId",
            ),
            (
                format!(
                    "context-ids={}",
                    qp(&json!({ "contextIds": [{ "subscriptionId": "s" }] }))
                ),
                "an identifier with neither nfAnaCtxts nor ueAnaCtxts",
            ),
            (
                format!(
                    "context-ids={}&req-context={}",
                    qp(
                        &json!({ "contextIds": [{ "subscriptionId": sub_id, "nfAnaCtxts": ["NF_LOAD"] }] })
                    ),
                    qp(&json!({ "contexts": [] }))
                ),
                "an empty req-context.contexts",
            ),
        ];
        for (query, what) in bad {
            let uri = format!("/nnwdaf-analyticsinfo/v1/context?{query}");
            let resp = handle_nwdaf_context_query_with_ctx(&ctx, &SbiRequest::get(&uri)).await;
            assert_eq!(resp.status, 400, "{what} must be 400");
        }
    }

    // ── G2-3: supported-events honesty ────────────────────────────────────────

    /// G2-3 honesty: a GET for a recognised but collector-less event
    /// (UE_MOBILITY) returns **204 No Content** (TS 29.520 §4.3.2.2.2 — the
    /// requested analytics data does not exist), never an empty-200 — even
    /// when OTHER events (NF_LOAD) do have data in the same engine.
    #[tokio::test]
    async fn test_honesty_unsupported_event_get_204() {
        // NF_LOAD data exists, so a 204 here can only come from the
        // supported-events gate, not from the empty-infos path.
        let ctx = ctx_with_loads("AMF", "amf-honesty-01", &[30, 40]);
        let req = SbiRequest::get("/nnwdaf-analyticsinfo/v1/analytics?event-id=UE_MOBILITY");
        let resp = handle_analytics_info_query_with_ctx(&ctx, &req).await;
        assert_eq!(
            resp.status, 204,
            "unsupported event must be 204 No Content, got {}",
            resp.status
        );
        assert!(
            resp.http.content.as_deref().is_none_or(str::is_empty),
            "204 must carry no body"
        );

        // Every recognised-but-unsupported event behaves identically.
        //
        // Issue #175: iterated by the event's `EventId` spelling, because that is
        // what this API's `event-id` parameter is typed as. A token with no
        // EventId value (PFD_DETERMINATION) is not "unsupported analytics" on this
        // surface at all — it is an unknown analytics type, so 400 rather than
        // 204, which `test_analytics_info_accepts_the_event_id_spelling` pins.
        for event in AnalyticsId::ALL {
            if event.is_supported() {
                continue;
            }
            let Some(token) = event.as_event_id() else {
                continue;
            };
            let uri = format!("/nnwdaf-analyticsinfo/v1/analytics?event-id={token}");
            let resp = handle_analytics_info_query_with_ctx(&ctx, &SbiRequest::get(&uri)).await;
            assert_eq!(
                resp.status, 204,
                "GET event-id={token} must be 204 (a 200 here is empty-200 dishonesty)"
            );
        }
    }

    /// Issue #108: the non-spec top-level `expiryTime` is no longer honoured —
    /// TS 29.520's subscription resource has no such member (yaml:414-433), so a
    /// conformant consumer could never set it. Duration comes from `evtReq`.
    #[tokio::test]
    async fn test_duration_comes_from_evt_req_not_expiry_time() {
        nextgcore_sbi::test_support::use_dev_profile();
        nwdaf_context_init("nwdaf-test".to_string(), 1024);

        // A bespoke expiryTime of 1 second must NOT shorten the subscription.
        let req = SbiRequest::post("/nnwdaf-eventssubscription/v1/subscriptions")
            .with_json_body(&json!({
                "notificationURI": "http://amf.example.org/notify",
                "expiryTime": 1,
                "eventSubscriptions": [{ "event": "NF_LOAD", "nfLoadLvlThds": [{ "nfLoadLevel": 80 }] }]
            }))
            .expect("valid JSON body");
        assert_eq!(handle_subscription_create(&req).await.status, 201);
        let ctx = nwdaf_self();
        let stored = ctx
            .read()
            .unwrap()
            .get_all_active_subscriptions()
            .into_iter()
            .next()
            .expect("subscription stored");
        assert_eq!(
            stored.expiry,
            u64::MAX,
            "no evtReq.monDur is no time limit, and the non-spec expiryTime is ignored"
        );
        assert_eq!(stored.max_report_nbr, None, "no evtReq → unlimited reports");

        // evtReq.maxReportNbr and monDur ARE honoured.
        nwdaf_context_init("nwdaf-test2".to_string(), 1024);
        let until = rfc3339_from_unix(now_secs() + 120).unwrap();
        let req = SbiRequest::post("/nnwdaf-eventssubscription/v1/subscriptions")
            .with_json_body(&json!({
                "notificationURI": "http://amf.example.org/notify",
                "evtReq": { "maxReportNbr": 5, "monDur": until },
                "eventSubscriptions": [{ "event": "NF_LOAD", "nfLoadLvlThds": [{ "nfLoadLevel": 80 }] }]
            }))
            .expect("valid JSON body");
        assert_eq!(handle_subscription_create(&req).await.status, 201);
        let stored = nwdaf_self()
            .read()
            .unwrap()
            .get_all_active_subscriptions()
            .into_iter()
            .find(|s| s.max_report_nbr == Some(5))
            .expect("the evtReq subscription");
        assert!(
            stored.expiry <= now_secs() + 121 && stored.expiry > now_secs(),
            "monDur must set the window (expiry={})",
            stored.expiry
        );
    }

    /// Issue #108: a subscription mixing a serviceable event with an
    /// unrecognised token must SUCCEED, listing the unknown one in
    /// `failEventReports` — not die with 400 INVALID_ANALYTICS_TYPE and take the
    /// serviceable event with it. The `NwdafEvent` yaml has a free-form `anyOf`
    /// alternative expressly so consumers can request newer analytics types.
    #[tokio::test]
    async fn test_unrecognised_event_fails_alone_not_the_subscription() {
        nextgcore_sbi::test_support::use_dev_profile();
        nwdaf_context_init("nwdaf-test".to_string(), 1024);
        let req = SbiRequest::post("/nnwdaf-eventssubscription/v1/subscriptions")
            .with_json_body(&json!({
                "notificationURI": "http://amf.example.org/notify",
                "eventSubscriptions": [
                    { "event": "NF_LOAD", "nfLoadLvlThds": [{ "nfLoadLevel": 80 }] },
                    { "event": "SOME_REL20_ANALYTIC" }
                ]
            }))
            .expect("valid JSON body");
        let resp = handle_subscription_create(&req).await;
        assert_eq!(
            resp.status, 201,
            "one unknown token must not reject the whole subscription"
        );

        let body = body_json(&resp);
        // The serviceable event survived.
        let events: Vec<&str> = body["eventSubscriptions"]
            .as_array()
            .expect("eventSubscriptions")
            .iter()
            .filter_map(|e| e["event"].as_str())
            .collect();
        assert_eq!(events, vec!["NF_LOAD"], "the entitled event is kept");

        // The unknown one is reported per-event, echoed verbatim.
        let failed = body["failEventReports"]
            .as_array()
            .expect("failEventReports must list the unknown event");
        assert!(
            failed.iter().any(|f| {
                f["event"].as_str() == Some("SOME_REL20_ANALYTIC")
                    && f["failureCode"].as_str() == Some("UNAVAILABLE_DATA")
            }),
            "got {failed:?}"
        );
    }

    /// A previously-missing but spec-valid token is now recognised, so it is
    /// carried as an event (and reported unsupported because it has no
    /// collector) rather than rejected as an invalid analytics type.
    #[tokio::test]
    async fn test_previously_missing_spec_token_is_accepted() {
        nextgcore_sbi::test_support::use_dev_profile();
        nwdaf_context_init("nwdaf-test".to_string(), 1024);
        let req = SbiRequest::post("/nnwdaf-eventssubscription/v1/subscriptions")
            .with_json_body(&json!({
                "notificationURI": "http://amf.example.org/notify",
                // One of the nine tokens #108 added; before it, this returned 400.
                "eventSubscriptions": [{ "event": "MOVEMENT_BEHAVIOUR" }]
            }))
            .expect("valid JSON body");
        let resp = handle_subscription_create(&req).await;
        assert_eq!(resp.status, 201);

        let body = body_json(&resp);
        assert_eq!(
            body["eventSubscriptions"][0]["event"].as_str(),
            Some("MOVEMENT_BEHAVIOUR"),
            "a spec token must be recognised and carried"
        );
        assert_eq!(
            body["failEventReports"][0]["event"].as_str(),
            Some("MOVEMENT_BEHAVIOUR"),
            "recognised but with no collector → reported unsupported"
        );
    }

    /// An `event` member absent entirely is a missing mandatory IE, which is a
    /// different failure from an unknown value and must stay a 400.
    #[tokio::test]
    async fn test_missing_event_member_is_still_a_bad_request() {
        nwdaf_context_init("nwdaf-test".to_string(), 1024);
        let req = SbiRequest::post("/nnwdaf-eventssubscription/v1/subscriptions")
            .with_json_body(&json!({
                "notificationURI": "http://amf.example.org/notify",
                "eventSubscriptions": [{ "notificationMethod": "PERIODIC" }]
            }))
            .expect("valid JSON body");
        let resp = handle_subscription_create(&req).await;
        assert_eq!(
            resp.status, 400,
            "a missing mandatory IE is not an unknown value"
        );
    }

    /// G2-3 honesty: POST subscription {NF_LOAD, UE_MOBILITY} → 201 whose body
    /// carries `failEventReports` of exactly
    /// `[{event: UE_MOBILITY, failureCode: UNAVAILABLE_DATA}]` (TS 29.520
    /// `FailureEventInfo`; partial grant, the subscription itself is accepted).
    #[tokio::test]
    async fn test_honesty_subscription_fail_event_reports() {
        nextgcore_sbi::test_support::use_dev_profile();
        nwdaf_context_init("nwdaf-test".to_string(), 1024);
        let req = SbiRequest::post("/nnwdaf-eventssubscription/v1/subscriptions")
            .with_json_body(&json!({
                "notificationURI": "http://amf.example.org/notify",
                "eventSubscriptions": [
                    { "event": "NF_LOAD", "nfLoadLvlThds": [{ "nfLoadLevel": 80 }] },
                    { "event": "UE_MOBILITY" }
                ]
            }))
            .expect("valid JSON body");
        let resp = handle_subscription_create(&req).await;
        assert_eq!(resp.status, 201, "partial grant: subscription accepted");

        let body = body_json(&resp);
        let failed = body
            .get("failEventReports")
            .and_then(|v| v.as_array())
            .expect("201 body must carry failEventReports for unsupported events");
        assert_eq!(
            failed,
            &vec![json!({ "event": "UE_MOBILITY", "failureCode": "UNAVAILABLE_DATA" })],
            "exactly one FailureEventInfo: UE_MOBILITY/UNAVAILABLE_DATA"
        );

        // The GET representation reflects the same declared failure.
        let sub_id = body["subscriptionId"].as_str().expect("id").to_string();
        let get_resp = handle_subscription_get(&sub_id).await;
        assert_eq!(get_resp.status, 200);
        assert_eq!(
            body_json(&get_resp)["failEventReports"],
            json!([{ "event": "UE_MOBILITY", "failureCode": "UNAVAILABLE_DATA" }])
        );
    }

    /// G2-3: a fully-supported subscription carries NO failEventReports key
    /// (minItems 1 in the yaml — an empty array would be schema-invalid).
    #[tokio::test]
    async fn test_honesty_supported_only_subscription_has_no_fail_reports() {
        nextgcore_sbi::test_support::use_dev_profile();
        nwdaf_context_init("nwdaf-test".to_string(), 1024);
        let req = SbiRequest::post("/nnwdaf-eventssubscription/v1/subscriptions")
            .with_json_body(&json!({
                "notificationURI": "http://amf.example.org/notify",
                "eventSubscriptions": [ { "event": "NF_LOAD", "nfLoadLvlThds": [{ "nfLoadLevel": 80 }] } ]
            }))
            .expect("valid JSON body");
        let resp = handle_subscription_create(&req).await;
        assert_eq!(resp.status, 201);
        assert!(
            body_json(&resp).get("failEventReports").is_none(),
            "no failEventReports when every event is supported"
        );
    }

    /// G2-3 (documented decision): a subscription whose events are ALL
    /// unsupported is still accepted with 201 — the yaml allows every event to
    /// appear in failEventReports — with every event declared failed.
    #[tokio::test]
    async fn test_honesty_all_unsupported_still_201_all_failed() {
        nextgcore_sbi::test_support::use_dev_profile();
        nwdaf_context_init("nwdaf-test".to_string(), 1024);
        let req = SbiRequest::post("/nnwdaf-eventssubscription/v1/subscriptions")
            .with_json_body(&json!({
                "notificationURI": "http://amf.example.org/notify",
                "eventSubscriptions": [
                    { "event": "UE_MOBILITY" },
                    { "event": "ABNORMAL_BEHAVIOUR" }
                ]
            }))
            .expect("valid JSON body");
        let resp = handle_subscription_create(&req).await;
        assert_eq!(resp.status, 201, "all-unsupported is still a 201");
        let body = body_json(&resp);
        assert_eq!(
            body["failEventReports"],
            json!([
                { "event": "UE_MOBILITY", "failureCode": "UNAVAILABLE_DATA" },
                { "event": "ABNORMAL_BEHAVIOUR", "failureCode": "UNAVAILABLE_DATA" }
            ]),
            "every unsupported event must be declared failed"
        );
    }

    /// G2-3: the PUT (update) response also declares unsupported events failed.
    #[tokio::test]
    async fn test_honesty_subscription_update_fail_event_reports() {
        nextgcore_sbi::test_support::use_dev_profile();
        nwdaf_context_init("nwdaf-test".to_string(), 1024);
        let create = SbiRequest::post("/nnwdaf-eventssubscription/v1/subscriptions")
            .with_json_body(&json!({
                "notificationURI": "http://amf.example.org/notify",
                "eventSubscriptions": [ { "event": "NF_LOAD", "nfLoadLvlThds": [{ "nfLoadLevel": 80 }] } ]
            }))
            .expect("valid JSON body");
        let create_resp = handle_subscription_create(&create).await;
        assert_eq!(create_resp.status, 201);
        let sub_id = body_json(&create_resp)["subscriptionId"]
            .as_str()
            .expect("subscriptionId")
            .to_string();

        let put = SbiRequest::put(format!(
            "/nnwdaf-eventssubscription/v1/subscriptions/{sub_id}"
        ))
        .with_json_body(&json!({
            "notificationURI": "http://amf.example.org/notify",
            "eventSubscriptions": [
                { "event": "NF_LOAD", "nfLoadLvlThds": [{ "nfLoadLevel": 80 }] },
                { "event": "DN_PERFORMANCE" }
            ]
        }))
        .expect("valid JSON body");
        let put_resp = handle_subscription_update(&sub_id, &put).await;
        assert_eq!(put_resp.status, 200);
        assert_eq!(
            body_json(&put_resp)["failEventReports"],
            json!([{ "event": "DN_PERFORMANCE", "failureCode": "UNAVAILABLE_DATA" }]),
            "the 200 update body must declare the unsupported event failed"
        );
    }

    /// A GET with no `event-id` query parameter is rejected with 400.
    #[tokio::test]
    async fn test_analytics_info_missing_event_id_400() {
        let req = SbiRequest::get("/nnwdaf-analyticsinfo/v1/analytics");
        let resp = handle_analytics_info_query(&req).await;
        assert_eq!(resp.status, 400, "missing event-id must be a 400");
    }

    /// A GET with an unrecognised `event-id` token is rejected with 400.
    #[tokio::test]
    async fn test_analytics_info_invalid_event_id_400() {
        let req = SbiRequest::get("/nnwdaf-analyticsinfo/v1/analytics?event-id=NOT_AN_EVENT");
        let resp = handle_analytics_info_query(&req).await;
        assert_eq!(resp.status, 400, "invalid event-id must be a 400");
    }

    /// G2-1: the subscription parser stores per-event `nfInstanceIds` and
    /// `nfTypes` (TS 29.520 EventSubscription) for dispatcher-side filtering.
    #[tokio::test]
    async fn test_subscription_parses_nf_filters() {
        nextgcore_sbi::test_support::use_dev_profile();
        nwdaf_context_init("nwdaf-test".to_string(), 1024);
        let create = SbiRequest::post("/nnwdaf-eventssubscription/v1/subscriptions")
            .with_json_body(&json!({
                "notificationURI": "http://amf.example.org/notify",
                "eventSubscriptions": [{
                    "event": "NF_LOAD",
                    "nfLoadLvlThds": [{ "nfLoadLevel": 80 }],
                    "nfInstanceIds": ["amf-1", "amf-2"],
                    "nfTypes": ["AMF"]
                }]
            }))
            .expect("valid JSON body");
        let resp = handle_subscription_create(&create).await;
        assert_eq!(resp.status, 201);
        let sub_id = body_json(&resp)["subscriptionId"]
            .as_str()
            .expect("subscriptionId")
            .to_string();

        let ctx = nwdaf_self();
        let stored = ctx
            .read()
            .unwrap()
            .get_subscription(&sub_id)
            .expect("subscription");
        assert_eq!(stored.events[0].nf_instance_ids, vec!["amf-1", "amf-2"]);
        assert_eq!(stored.events[0].nf_types, vec!["AMF"]);
    }

    // ── nwafd-03 / nwafd-09: Nnwdaf_EventsSubscription create ─────────────────

    /// A conformant `NnwdafEventsSubscription` body (`notificationURI` +
    /// `eventSubscriptions[]`) yields 201, a Location header pointing at the new
    /// subscription, and a body echoing the standard field names.
    #[tokio::test]
    async fn test_subscription_create_conformant_201() {
        nextgcore_sbi::test_support::use_dev_profile();
        nwdaf_context_init("nwdaf-test".to_string(), 1024);

        let req = SbiRequest::post("/nnwdaf-eventssubscription/v1/subscriptions")
            .with_json_body(&json!({
                "notificationURI": "http://amf.example.org:8080/nnwdaf-notify",
                "notifCorrId": "corr-xyz",
                "eventSubscriptions": [
                    {
                        "event": "NF_LOAD",
                        "notificationMethod": "PERIODIC",
                        "repetitionPeriod": 120
                    }
                ]
            }))
            .expect("valid JSON body");

        let resp = handle_subscription_create(&req).await;
        assert_eq!(resp.status, 201, "conformant subscription must be 201");

        let location = resp
            .http
            .get_header("Location")
            .expect("201 must carry a Location header");
        assert!(
            location.starts_with("/nnwdaf-eventssubscription/v1/subscriptions/"),
            "Location must point at the subscriptions collection, got {location}"
        );

        let body = body_json(&resp);
        assert!(body
            .get("subscriptionId")
            .and_then(|v| v.as_str())
            .is_some());
        assert_eq!(
            body.get("notificationURI").and_then(|v| v.as_str()),
            Some("http://amf.example.org:8080/nnwdaf-notify"),
            "notificationURI must be echoed with exact casing"
        );
        assert_eq!(
            body.get("notifCorrId").and_then(|v| v.as_str()),
            Some("corr-xyz"),
            "consumer-supplied notifCorrId must be echoed, not regenerated"
        );
        let events = body
            .get("eventSubscriptions")
            .and_then(|v| v.as_array())
            .expect("eventSubscriptions must be echoed as an array");
        assert_eq!(events.len(), 1);
        assert_eq!(
            events[0].get("event").and_then(|v| v.as_str()),
            Some("NF_LOAD")
        );
    }

    /// `eventSubscriptions` absent → 400 (mandatory IE, minItems 1).
    #[tokio::test]
    async fn test_subscription_create_missing_event_subscriptions_400() {
        let req = SbiRequest::post("/nnwdaf-eventssubscription/v1/subscriptions")
            .with_json_body(&json!({
                "notificationURI": "http://amf.example.org/notify"
            }))
            .expect("valid JSON body");
        let resp = handle_subscription_create(&req).await;
        assert_eq!(resp.status, 400, "absent eventSubscriptions must be a 400");
    }

    /// An empty `eventSubscriptions` array → 400 (minItems 1).
    #[tokio::test]
    async fn test_subscription_create_empty_event_subscriptions_400() {
        let req = SbiRequest::post("/nnwdaf-eventssubscription/v1/subscriptions")
            .with_json_body(&json!({
                "notificationURI": "http://amf.example.org/notify",
                "eventSubscriptions": []
            }))
            .expect("valid JSON body");
        let resp = handle_subscription_create(&req).await;
        assert_eq!(resp.status, 400, "empty eventSubscriptions must be a 400");
    }

    /// nwafd-09: the lowercase legacy `notificationUri` is NOT accepted — a body
    /// that only carries the legacy casing is treated as missing → 400, and no
    /// localhost default is substituted.
    #[tokio::test]
    async fn test_subscription_create_legacy_lowercase_uri_400() {
        let req = SbiRequest::post("/nnwdaf-eventssubscription/v1/subscriptions")
            .with_json_body(&json!({
                "analyticsId": "NF_LOAD",
                "notificationUri": "http://amf.example.org/notify"
            }))
            .expect("valid JSON body");
        let resp = handle_subscription_create(&req).await;
        assert_eq!(
            resp.status, 400,
            "legacy lowercase notificationUri must not satisfy the mandatory notificationURI IE"
        );
    }

    /// nwafd-09: `notificationURI` absent (but events present) → 400.
    #[tokio::test]
    async fn test_subscription_create_missing_notification_uri_400() {
        let req = SbiRequest::post("/nnwdaf-eventssubscription/v1/subscriptions")
            .with_json_body(&json!({
                "eventSubscriptions": [ { "event": "NF_LOAD", "nfLoadLvlThds": [{ "nfLoadLevel": 80 }] } ]
            }))
            .expect("valid JSON body");
        let resp = handle_subscription_create(&req).await;
        assert_eq!(resp.status, 400, "missing notificationURI must be a 400");
    }

    /// nwafd-09: the subscription GET response emits `notificationURI` (capital
    /// I), never the legacy lowercase spelling.
    #[tokio::test]
    async fn test_subscription_get_emits_notification_uri_casing() {
        nextgcore_sbi::test_support::use_dev_profile();
        nwdaf_context_init("nwdaf-test".to_string(), 1024);

        let create = SbiRequest::post("/nnwdaf-eventssubscription/v1/subscriptions")
            .with_json_body(&json!({
                "notificationURI": "http://smf.example.org/notify",
                "eventSubscriptions": [ { "event": "SLICE_LOAD_LEVEL" } ]
            }))
            .expect("valid JSON body");
        let create_resp = handle_subscription_create(&create).await;
        assert_eq!(create_resp.status, 201);
        let sub_id = body_json(&create_resp)["subscriptionId"]
            .as_str()
            .expect("subscriptionId")
            .to_string();

        let get_resp = handle_subscription_get(&sub_id).await;
        assert_eq!(get_resp.status, 200);
        let body = body_json(&get_resp);
        assert_eq!(
            body.get("notificationURI").and_then(|v| v.as_str()),
            Some("http://smf.example.org/notify")
        );
        assert!(
            body.get("notificationUri").is_none(),
            "GET body must not carry the legacy lowercase notificationUri key"
        );
    }

    // ── nwafd-05: Nnwdaf_MLModelProvision Subscribe/Notify ────────────────────

    /// A private context and an `NwdafMLModelProvSubsc` POST for `events`.
    fn ml_prov_ctx_and_post(events: &[&str]) -> (NwdafContext, SbiRequest) {
        let mut ctx = NwdafContext::new("nwdaf-1452".to_string());
        ctx.init(16);
        let subscs: Vec<Value> = events
            .iter()
            .map(|e| json!({ "mLEvent": e, "mLEventFilter": {} }))
            .collect();
        let req = SbiRequest::post("/nnwdaf-mlmodelprovision/v1/subscriptions")
            .with_json_body(&json!({
                "notifUri": "http://anlf.example.org/ml-cb-1452",
                "mLEventSubscs": subscs,
            }))
            .expect("valid JSON body");
        (ctx, req)
    }

    /// #1452: an event this MTLF provisions no model for is reported in
    /// `failEventReports` with UNAVAILABLE_ML_MODEL (201, TS 29.520
    /// §4.5.2.2.2), and only NF_LOAD is subscribed.
    #[test]
    fn an_unprovisioned_ml_event_is_a_fail_event_report() {
        nextgcore_sbi::test_support::use_dev_profile();
        let (ctx, req) = ml_prov_ctx_and_post(&["NF_LOAD", "UE_MOBILITY", "QOS_SUSTAINABILITY"]);
        let resp = handle_ml_prov_subscription_create_with_ctx(&ctx, &req);
        assert_eq!(resp.status, 201, "{:?}", resp.http.content);
        let body = body_json(&resp);
        assert_eq!(
            body["failEventReports"],
            json!([
                { "event": "UE_MOBILITY", "failureCode": "UNAVAILABLE_ML_MODEL" },
                { "event": "QOS_SUSTAINABILITY", "failureCode": "UNAVAILABLE_ML_MODEL" },
            ])
        );
        assert_eq!(body["mLEventSubscs"], json!([{ "mLEvent": "NF_LOAD" }]));
        let id = body["subscriptionId"].as_str().expect("subscriptionId");
        let stored = ctx.get_ml_prov_subscription(id).expect("stored");
        assert_eq!(stored.ml_events, vec![AnalyticsId::NfLoad]);

        // Every event provisioned: no failEventReports (minItems 1).
        let (ctx, req) = ml_prov_ctx_and_post(&["NF_LOAD"]);
        let resp = handle_ml_prov_subscription_create_with_ctx(&ctx, &req);
        assert_eq!(resp.status, 201);
        assert!(body_json(&resp).get("failEventReports").is_none());
    }

    /// #1452: when no requested event has a model, the MTLF "shall send a 500
    /// ... UNAVAILABLE_ML_MODEL_FOR_ALLEVENTS" (`29520-k00.txt:6928-6933`) and
    /// creates no subscription.
    #[test]
    fn no_provisioned_ml_event_is_500_unavailable_for_all_events() {
        nextgcore_sbi::test_support::use_dev_profile();
        let (ctx, req) = ml_prov_ctx_and_post(&["UE_MOBILITY", "QOS_SUSTAINABILITY"]);
        let resp = handle_ml_prov_subscription_create_with_ctx(&ctx, &req);
        assert_eq!(resp.status, 500);
        assert_eq!(
            body_json(&resp)["cause"].as_str(),
            Some("UNAVAILABLE_ML_MODEL_FOR_ALLEVENTS")
        );
        assert_eq!(ctx.ml_prov_subscription_count(), 0);
    }

    /// #1452: an Update follows the same rule (§4.5.2.2.3,
    /// `29520-k00.txt:6985-7003`): 200 with failEventReports for a mixed list,
    /// 500 for none, and a 500 leaves the subscription as it was.
    #[tokio::test]
    async fn an_ml_prov_update_reports_unprovisioned_events() {
        nextgcore_sbi::test_support::use_dev_profile();
        nwdaf_context_init("nwdaf-test".to_string(), 1024);
        let post = |events: Value| {
            SbiRequest::post("/nnwdaf-mlmodelprovision/v1/subscriptions")
                .with_json_body(&json!({
                    "notifUri": "http://anlf.example.org/ml-cb-1452-put",
                    "mLEventSubscs": events,
                }))
                .expect("valid JSON body")
        };
        let created =
            handle_ml_prov_subscription_create(&post(json!([{ "mLEvent": "NF_LOAD" }]))).await;
        assert_eq!(created.status, 201);
        let id = body_json(&created)["subscriptionId"]
            .as_str()
            .expect("subscriptionId")
            .to_string();

        let mixed = post(json!([{ "mLEvent": "UE_MOBILITY" }, { "mLEvent": "NF_LOAD" }]));
        let resp = handle_ml_prov_subscription_update(&id, &mixed).await;
        assert_eq!(resp.status, 200);
        assert_eq!(
            body_json(&resp)["failEventReports"],
            json!([{ "event": "UE_MOBILITY", "failureCode": "UNAVAILABLE_ML_MODEL" }])
        );

        let none = post(json!([{ "mLEvent": "UE_MOBILITY" }]));
        let resp = handle_ml_prov_subscription_update(&id, &none).await;
        assert_eq!(resp.status, 500);
        assert_eq!(
            body_json(&resp)["cause"].as_str(),
            Some("UNAVAILABLE_ML_MODEL_FOR_ALLEVENTS")
        );
        let stored = nwdaf_self()
            .read()
            .unwrap()
            .get_ml_prov_subscription(&id)
            .expect("still there");
        assert_eq!(stored.ml_events, vec![AnalyticsId::NfLoad]);
        assert_eq!(handle_ml_prov_subscription_delete(&id).await.status, 204);
    }

    /// POST a conformant `NwdafMLModelProvSubsc` → 201, a Location pointing at
    /// the `/subscriptions/{id}` resource (never `/models`), and a body echoing
    /// the `NwdafMLModelProvSubsc` representation.
    #[tokio::test]
    async fn test_ml_prov_subscribe_201() {
        nextgcore_sbi::test_support::use_dev_profile();
        nwdaf_context_init("nwdaf-test".to_string(), 1024);

        let req = SbiRequest::post("/nnwdaf-mlmodelprovision/v1/subscriptions")
            .with_json_body(&json!({
                "notifUri": "http://anlf.example.org/ml-cb",
                "notifCorreId": "corr-ml-1",
                "mLEventSubscs": [
                    { "mLEvent": "NF_LOAD", "mLEventFilter": {} }
                ]
            }))
            .expect("valid JSON body");

        let resp = handle_ml_prov_subscription_create(&req).await;
        assert_eq!(resp.status, 201, "conformant ML-prov subscribe must be 201");

        let location = resp
            .http
            .get_header("Location")
            .expect("201 must carry a Location header");
        assert!(
            location.starts_with("/nnwdaf-mlmodelprovision/v1/subscriptions/"),
            "Location must point at the subscriptions collection, got {location}"
        );
        assert!(
            !location.contains("/models"),
            "the bespoke /models resource must be gone"
        );

        let body = body_json(&resp);
        assert_eq!(
            body.get("notifUri").and_then(|v| v.as_str()),
            Some("http://anlf.example.org/ml-cb")
        );
        assert_eq!(
            body.get("notifCorreId").and_then(|v| v.as_str()),
            Some("corr-ml-1")
        );
        let events = body
            .get("mLEventSubscs")
            .and_then(|v| v.as_array())
            .expect("mLEventSubscs echoed as an array");
        assert_eq!(
            events[0].get("mLEvent").and_then(|v| v.as_str()),
            Some("NF_LOAD")
        );
    }

    /// Missing `notifUri` (a required IE) → 400.
    #[tokio::test]
    async fn test_ml_prov_subscribe_missing_notif_uri_400() {
        let req = SbiRequest::post("/nnwdaf-mlmodelprovision/v1/subscriptions")
            .with_json_body(&json!({
                "mLEventSubscs": [ { "mLEvent": "NF_LOAD" } ]
            }))
            .expect("valid JSON body");
        let resp = handle_ml_prov_subscription_create(&req).await;
        assert_eq!(resp.status, 400, "missing notifUri must be a 400");
    }

    /// PUT updates an existing subscription (200) and 404s an unknown id;
    /// DELETE removes it (204) then 404s.
    #[tokio::test]
    async fn test_ml_prov_update_and_delete() {
        nextgcore_sbi::test_support::use_dev_profile();
        nwdaf_context_init("nwdaf-test".to_string(), 1024);

        let create = SbiRequest::post("/nnwdaf-mlmodelprovision/v1/subscriptions")
            .with_json_body(&json!({
                "notifUri": "http://anlf.example.org/ml-cb",
                "mLEventSubscs": [ { "mLEvent": "NF_LOAD" } ]
            }))
            .expect("valid JSON body");
        let create_resp = handle_ml_prov_subscription_create(&create).await;
        assert_eq!(create_resp.status, 201);
        let sub_id = body_json(&create_resp)["subscriptionId"]
            .as_str()
            .expect("subscriptionId")
            .to_string();

        // PUT a known id → 200 + updated representation.
        let put = SbiRequest::put(format!(
            "/nnwdaf-mlmodelprovision/v1/subscriptions/{sub_id}"
        ))
        .with_json_body(&json!({
            "notifUri": "http://anlf.example.org/ml-cb2",
            "mLEventSubscs": [ { "mLEvent": "NF_LOAD" } ]
        }))
        .expect("valid JSON body");
        let put_resp = handle_ml_prov_subscription_update(&sub_id, &put).await;
        assert_eq!(put_resp.status, 200);
        let put_body = body_json(&put_resp);
        assert_eq!(
            put_body["notifUri"].as_str(),
            Some("http://anlf.example.org/ml-cb2")
        );

        // PUT an unknown id → 404.
        let put_missing = SbiRequest::put("/nnwdaf-mlmodelprovision/v1/subscriptions/nope")
            .with_json_body(&json!({
                "notifUri": "http://x/y",
                "mLEventSubscs": [ { "mLEvent": "NF_LOAD" } ]
            }))
            .expect("valid JSON body");
        let put_missing_resp = handle_ml_prov_subscription_update("nope", &put_missing).await;
        assert_eq!(put_missing_resp.status, 404);

        // DELETE the known id → 204, then 404 on the second attempt.
        assert_eq!(
            handle_ml_prov_subscription_delete(&sub_id).await.status,
            204
        );
        assert_eq!(
            handle_ml_prov_subscription_delete(&sub_id).await.status,
            404
        );
    }

    #[tokio::test]
    async fn test_subscription_put_updates_and_404s() {
        nextgcore_sbi::test_support::use_dev_profile();
        nwdaf_context_init("nwdaf-test".to_string(), 1024);
        let create = SbiRequest::post("/nnwdaf-eventssubscription/v1/subscriptions")
            .with_json_body(&json!({
                "notificationURI": "http://amf.example.org/notify",
                "eventSubscriptions": [ { "event": "NF_LOAD", "nfLoadLvlThds": [{ "nfLoadLevel": 80 }] } ]
            }))
            .expect("valid JSON body");
        let create_resp = handle_subscription_create(&create).await;
        assert_eq!(create_resp.status, 201);
        let sub_id = body_json(&create_resp)["subscriptionId"]
            .as_str()
            .expect("subscriptionId")
            .to_string();

        let put = SbiRequest::put(format!(
            "/nnwdaf-eventssubscription/v1/subscriptions/{sub_id}"
        ))
        .with_json_body(&json!({
            "notificationURI": "http://amf.example.org/notify2",
            "eventSubscriptions": [ { "event": "UE_MOBILITY" } ]
        }))
        .expect("valid JSON body");
        let put_resp = handle_subscription_update(&sub_id, &put).await;
        assert_eq!(
            put_resp.status, 200,
            "PUT on an existing subscription must be 200"
        );
        let put_body = body_json(&put_resp);
        assert_eq!(
            put_body["notificationURI"].as_str(),
            Some("http://amf.example.org/notify2")
        );
        assert_eq!(put_body["subscriptionId"].as_str(), Some(sub_id.as_str()));
        assert_eq!(
            put_body["eventSubscriptions"][0]["event"].as_str(),
            Some("UE_MOBILITY")
        );

        // GET must now reflect the replaced representation.
        let get_resp = handle_subscription_get(&sub_id).await;
        assert_eq!(get_resp.status, 200);
        assert_eq!(
            body_json(&get_resp)["eventSubscriptions"][0]["event"].as_str(),
            Some("UE_MOBILITY")
        );

        // PUT an unknown id -> 404.
        let put_missing = SbiRequest::put("/nnwdaf-eventssubscription/v1/subscriptions/nope")
            .with_json_body(&json!({
                "notificationURI": "http://x/y",
                "eventSubscriptions": [ { "event": "NF_LOAD", "nfLoadLvlThds": [{ "nfLoadLevel": 80 }] } ]
            }))
            .expect("valid JSON body");
        assert_eq!(
            handle_subscription_update("nope", &put_missing)
                .await
                .status,
            404
        );
    }

    #[tokio::test]
    async fn test_nf_load_threshold_parsed_from_nf_load_level() {
        nextgcore_sbi::test_support::use_dev_profile();
        nwdaf_context_init("nwdaf-test".to_string(), 1024);
        let create = SbiRequest::post("/nnwdaf-eventssubscription/v1/subscriptions")
            .with_json_body(&json!({
                "notificationURI": "http://amf.example.org/notify",
                "eventSubscriptions": [{
                    "event": "NF_LOAD",
                    "notificationMethod": "THRESHOLD",
                    "matchingDir": "ASCENDING",
                    "nfLoadLvlThds": [ { "nfLoadLevel": 55 } ]
                }]
            }))
            .expect("valid JSON body");
        let resp = handle_subscription_create(&create).await;
        assert_eq!(resp.status, 201);
        let sub_id = body_json(&resp)["subscriptionId"]
            .as_str()
            .expect("subscriptionId")
            .to_string();

        let ctx = nwdaf_self();
        let stored = ctx
            .read()
            .unwrap()
            .get_subscription(&sub_id)
            .expect("subscription");
        assert_eq!(
            stored.events[0].load_level_threshold,
            Some(55),
            "NF_LOAD threshold must be read from nfLoadLvlThds[].nfLoadLevel, not the absent `loadLevel` field"
        );
    }

    /// #2888: a threshold on a value that is not collected is not taken for a load
    /// threshold and not dropped without notice; other events stay.
    #[tokio::test]
    async fn a_threshold_on_a_value_that_is_not_collected_fails_the_event() {
        nextgcore_sbi::test_support::use_dev_profile();
        nwdaf_context_init("nwdaf-test".to_string(), 1024);
        for thresholds in [
            json!([{ "nfCpuUsage": 50 }]),
            json!([{ "nfMemoryUsage": 50 }]),
            json!([{ "nfStorageUsage": 50 }]),
            json!([{ "nfLoadLevel": 70 }, { "nfCpuUsage": 50 }]),
        ] {
            let create = SbiRequest::post("/nnwdaf-eventssubscription/v1/subscriptions")
                .with_json_body(&json!({
                    "notificationURI": "http://amf.example.org/notify",
                    "eventSubscriptions": [
                        { "event": "NF_LOAD", "notificationMethod": "THRESHOLD",
                          "nfLoadLvlThds": thresholds },
                        { "event": "NF_LOAD", "notificationMethod": "THRESHOLD",
                          "nfLoadLvlThds": [{ "nfLoadLevel": 80, "nfCpuUsage": 60 }] },
                    ]
                }))
                .expect("valid JSON body");
            let resp = handle_subscription_create(&create).await;
            assert_eq!(resp.status, 201);
            let body = body_json(&resp);
            assert_eq!(
                body["failEventReports"],
                json!([{ "event": "NF_LOAD", "failureCode": "UNAVAILABLE_DATA" }]),
                "{thresholds}"
            );
            let id = body["subscriptionId"].as_str().expect("id").to_string();
            let ctx = nwdaf_self();
            let stored = ctx.read().unwrap().get_subscription(&id).expect("stored");
            assert_eq!(stored.events.len(), 1);
            assert_eq!(stored.events[0].load_level_thresholds(), vec![80]);
        }
    }
}

#[cfg(all(test, feature = "sensing"))]
mod sensing_tests {
    use super::*;
    use nextgcore_proto::{SensingMode, SensingResult, SensingType};
    use nextgcore_sbi::pubsub::{EventFilter, Subscription};
    use nextgcore_sbi::SbiEventCategory;

    fn fresh_ctx() -> Arc<RwLock<NwdafContext>> {
        Arc::new(RwLock::new(NwdafContext::new("nwdaf-test".to_string())))
    }

    fn sensing_result_json() -> String {
        serde_json::to_string(&SensingResult {
            sensing_type: SensingType::TargetDetection,
            mode: SensingMode::GnbMonostatic,
            timestamp_us: 1_000_000,
            targets: vec![],
            snr_db: 12.5,
        })
        .expect("serialize SensingResult")
    }

    fn summary_request() -> SbiRequest {
        let mut request = SbiRequest::get("/nnwdaf-analyticsinfo/v1/analytics");
        request
            .http
            .params
            .insert("event-id".to_string(), "ISAC_SENSING".to_string());
        request
    }

    /// Acceptance (issue #16): POST a SensingResult -> 2xx, then the analytics
    /// GET returns the summary with count >= 1.
    #[tokio::test]
    async fn sensing_ingest_then_query_roundtrip() {
        let ctx = fresh_ctx();

        // Nothing ingested yet -> 204 (requested data does not exist).
        let empty = handle_analytics_info_query_with_ctx(&ctx, &summary_request()).await;
        assert_eq!(empty.status, 204);

        let post = SbiRequest::post("/nnwdaf-sensingdata/v1/results")
            .with_body(sensing_result_json(), "application/json");
        let response = handle_sensing_result_post_with_ctx(&ctx, &post).await;
        assert_eq!(response.status, 201);

        let summary = handle_analytics_info_query_with_ctx(&ctx, &summary_request()).await;
        assert_eq!(summary.status, 200);
        let body: serde_json::Value =
            serde_json::from_str(summary.http.content.as_deref().expect("summary body"))
                .expect("summary JSON");
        assert_eq!(body["isacSensingSummary"]["ingestedTotal"], 1);
        assert_eq!(body["isacSensingSummary"]["buffered"], 1);
        assert_eq!(
            body["isacSensingSummary"]["latest"]["snr_db"],
            serde_json::json!(12.5)
        );
    }

    /// Acceptance (issue #16): ingest publishes an SbiEventCategory::Isac
    /// event on the pub-sub bus (subscriber matched, publish counter bumped).
    #[tokio::test]
    async fn sensing_ingest_publishes_isac_event() {
        let ctx = fresh_ctx();

        // Subscribe to Isac events before ingesting.
        {
            let guard = ctx.read().expect("ctx read");
            let mut broker = guard.lock_event_broker();
            let sub_id = broker.alloc_subscription_id();
            broker.subscribe(Subscription::new(
                sub_id,
                "consumer-1",
                "http://consumer:8080/callback",
                EventFilter::category(SbiEventCategory::Isac),
            ));
        }

        let post = SbiRequest::post("/nnwdaf-sensingdata/v1/results")
            .with_body(sensing_result_json(), "application/json");
        let response = handle_sensing_result_post_with_ctx(&ctx, &post).await;
        assert_eq!(response.status, 201);

        let guard = ctx.read().expect("ctx read");
        let broker = guard.lock_event_broker();
        assert_eq!(broker.total_published(), 1);
        assert_eq!(broker.total_delivered(), 1);
    }

    /// Malformed body fails closed with 400, ingesting nothing.
    #[tokio::test]
    async fn sensing_ingest_rejects_bad_json() {
        let ctx = fresh_ctx();
        let post = SbiRequest::post("/nnwdaf-sensingdata/v1/results")
            .with_body("{not json", "application/json");
        let response = handle_sensing_result_post_with_ctx(&ctx, &post).await;
        assert_eq!(response.status, 400);
        let (total, buffered, _) = ctx.read().expect("ctx read").sensing_snapshot();
        assert_eq!((total, buffered), (0, 0));
    }
}
