//! #3025: an AF session with QoS, the AsSessionWithQoS API of TS 29.122 §5.14 with the
//! differences of TS 29.522 §4.4.9.2.
//!
//! An AF asks for QoS for IP flows of one UE, named by its address. This NEF looks up the
//! PCF of that address at the BSF (`Nbsf_Management_Discovery`), creates an application
//! session there (`Npcf_PolicyAuthorization`), and passes the PCF's events on to the AF.
//!
//! What an AF may ask for is `nef.af_qos`: its QoS references, each with the reference and
//! the bit rates that the PCF gets for it. Without an entry every request is refused, in
//! every SBI profile. So is an AF without a verified identity.
//!
//! Not served: Ethernet flows, application identifiers, lists and groups of UEs, individual
//! QoS parameters, alternative QoS, QoS monitoring, usage thresholds and sponsoring.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use nextgcore_sbi::callback_auth::CallbackToken;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::owner_binding::same_nf_instance_id;
use nextgcore_sbi::server::{
    send_bad_request, send_error, send_forbidden, send_internal_error, send_method_not_allowed,
    send_not_found, OAuth2CallbackExemption,
};
use nextgcore_sbi::types::NfType;
use nextgcore_sbi::uri_encode::encode_query_value;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::context::{nef_self, NefContextError};
use crate::{NorthboundApi, NEF_NOTIFY_SEGMENT};

/// The config key, under the `nef:` block.
pub(crate) const AF_QOS_KEY: &str = "af_qos";

/// The apiName (TS 29.122 §5.14.3.1).
pub(crate) const API: &str = "3gpp-as-session-with-qos";

const SUCCESS: &str = "SUCCESSFUL_RESOURCES_ALLOCATION";
const FAILURE: &str = "FAILED_RESOURCES_ALLOCATION";
const TERMINATION: &str = "SESSION_TERMINATION";
/// The events an AF can subscribe to. The last one is reported in any case.
pub(crate) const EVENTS: [&str; 3] = [SUCCESS, FAILURE, TERMINATION];

/// The members of a subscription that name the UE and its session. An update keeps them.
const FIXED: [&str; 5] = ["ueIpv4Addr", "ueIpv6Addr", "ipDomain", "dnn", "snssai"];
/// The members of `AsSessionWithQoSSubscriptionPatch` (TS 29.122 Table 5.14.2.1.3-1) that
/// are served here.
const PATCHABLE: [&str; 4] = [
    "flowInfo",
    "qosReference",
    "events",
    "notificationDestination",
];

const NOT_AUTHORIZED: &str = "REQUESTED_SERVICE_NOT_AUTHORIZED";

// ---------------------------------------------------------------------------
// Policy
// ---------------------------------------------------------------------------

/// What one AF may ask for (an entry of `nef.af_qos`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct AfQos {
    /// The identity this NEF verifies: the token's `sub`, or the certificate's NF instance.
    af: String,
    /// The `{scsAsId}` values it may use.
    scs_as_ids: Vec<String>,
    /// The data networks whose sessions it may name. Empty: all.
    #[serde(default)]
    dnns: Vec<String>,
    qos_references: BTreeMap<String, QosProfile>,
}

/// What a QoS reference of an AF means at the PCF.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct QosProfile {
    /// The PCF's own `qosReference`. Absent: the AF's.
    pcf_reference: Option<String>,
    max_dl: Option<String>,
    max_ul: Option<String>,
}

/// `nef.af_qos`. The default refuses everything.
#[derive(Debug, Clone, Default)]
pub(crate) struct AfQosPolicies(Vec<AfQos>);

impl AfQosPolicies {
    /// From the config root. Anything malformed fails start-up.
    pub(crate) fn from_root(root: &serde_yaml::Value) -> Result<Self, String> {
        let list = match root.get("nef").and_then(|nef| nef.get(AF_QOS_KEY)) {
            None | Some(serde_yaml::Value::Null) => return Ok(Self::default()),
            Some(list) => list.clone(),
        };
        let list: Vec<AfQos> =
            serde_yaml::from_value(list).map_err(|e| format!("nef.{AF_QOS_KEY}: {e}"))?;
        for (i, entry) in list.iter().enumerate() {
            let wrong = |what: &str| Err(format!("nef.{AF_QOS_KEY}[{i}]: {what}"));
            if entry.af.trim().is_empty() || entry.af.trim() != entry.af {
                return wrong("af must be an identity");
            }
            let same = |other: &AfQos| same_nf_instance_id(&other.af, &entry.af);
            if list[..i].iter().any(same) {
                return wrong("a second entry for this AF");
            }
            if entry.scs_as_ids.is_empty()
                || !entry
                    .scs_as_ids
                    .iter()
                    .all(|id| crate::valid_ue_identity(id))
            {
                return wrong("scs_as_ids must name at least one scsAsId");
            }
            if entry.qos_references.is_empty() {
                return wrong("qos_references must name at least one QoS reference");
            }
            for (name, qos) in &entry.qos_references {
                let rates = [&qos.max_dl, &qos.max_ul];
                if !rates.into_iter().flatten().all(|rate| is_bit_rate(rate)) {
                    return wrong(&format!(
                        "{name}: max_dl and max_ul are bit rates, such as \"10 Mbps\""
                    ));
                }
            }
        }
        Ok(Self(list))
    }

    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    fn entry(&self, af: &str, scs_as_id: &str) -> Option<&AfQos> {
        let mut entries = self.0.iter();
        let entry = entries.find(|e| same_nf_instance_id(&e.af, af))?;
        entry
            .scs_as_ids
            .iter()
            .any(|id| id == scs_as_id)
            .then_some(entry)
    }
}

impl AfQos {
    fn admits_dnn(&self, dnn: Option<&str>) -> bool {
        self.dnns.is_empty()
            || dnn.is_some_and(|dnn| self.dnns.iter().any(|d| d.eq_ignore_ascii_case(dnn)))
    }
}

/// A TS 29.571 `BitRate`.
fn is_bit_rate(value: &str) -> bool {
    let Some((number, unit)) = value.split_once(' ') else {
        return false;
    };
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    let (whole, fraction) = number.split_once('.').unwrap_or((number, "0"));
    digits(whole) && digits(fraction) && ["bps", "Kbps", "Mbps", "Gbps", "Tbps"].contains(&unit)
}

// ---------------------------------------------------------------------------
// The stored session
// ---------------------------------------------------------------------------

/// The application session at the PCF.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcfSession {
    host: String,
    port: u16,
    id: String,
}

/// An Individual AS Session with Required QoS Subscription.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QosSession {
    pub id: String,
    pub scs_as_id: String,
    /// The verified identity that created it, the only one that may use it.
    pub owner_id: String,
    /// The `AsSessionWithQoSSubscription` as granted, without `self`.
    data: Value,
    /// The media component that the PCF was last given for it.
    component: Value,
    /// The token in the callback URI that the PCF has.
    notify_token: CallbackToken,
    /// `None` while the PCF has not answered the create. Such a one is not in the state
    /// file, and no AF sees it.
    pub pcf: Option<PcfSession>,
    /// Held during an update or a deletion, so that the PCF and this record see them in
    /// one order.
    #[serde(skip)]
    changing: Arc<tokio::sync::Mutex<()>>,
}

impl QosSession {
    fn is_owned_by(&self, caller: &str, scs_as_id: &str) -> bool {
        same_nf_instance_id(&self.owner_id, caller) && self.scs_as_id == scs_as_id
    }

    fn location(&self) -> String {
        format!("/{API}/v1/{}/subscriptions/{}", self.scs_as_id, self.id)
    }

    fn view(&self) -> Value {
        let mut view = self.data.clone();
        view["self"] = json!(self.location());
        view
    }
}

fn find(id: &str) -> Option<QosSession> {
    nef_self().read().ok()?.qos_session_find(id)
}

fn remove(id: &str) -> Option<QosSession> {
    nef_self().read().ok()?.qos_session_remove(id)
}

fn policies() -> Arc<AfQosPolicies> {
    nef_self().read().map(|c| c.af_qos()).unwrap_or_default()
}

// ---------------------------------------------------------------------------
// The API
// ---------------------------------------------------------------------------

/// The answer to a request that is refused.
type Refused = Box<SbiResponse>;

fn incorrect(detail: &str) -> Refused {
    Box::new(send_bad_request(detail, Some("MANDATORY_IE_INCORRECT")))
}

fn not_authorized(detail: &str) -> Refused {
    Box::new(send_forbidden(detail, Some(NOT_AUTHORIZED)))
}

fn not_found() -> SbiResponse {
    send_not_found(
        "Individual AS Session with Required QoS Subscription not found",
        Some("SUBSCRIPTION_NOT_FOUND"),
    )
}

fn answer(status: u16, body: &Value) -> SbiResponse {
    SbiResponse::with_status(status)
        .with_json_body(body)
        .unwrap_or_else(|_| send_internal_error("could not encode the response"))
}

/// Requests on `/{scsAsId}/subscriptions` and `/{scsAsId}/subscriptions/{id}`.
pub(crate) async fn route(
    method: &str,
    scs_as_id: &str,
    id: Option<&str>,
    request: &SbiRequest,
) -> SbiResponse {
    const OPERATION: &str = "AS session with QoS";
    let caller = match crate::monitoring_caller(OPERATION, request).await {
        Ok(Some(caller)) => caller,
        Ok(None) => {
            return send_forbidden(
                &format!("{OPERATION}: a verified AF identity is required"),
                None,
            )
        }
        Err(refused) => return refused,
    };
    let policies = policies();
    let entry = policies.entry(&caller, scs_as_id);
    let own = |s: &QosSession| s.pcf.is_some() && s.is_owned_by(&caller, scs_as_id);
    let Some(id) = id else {
        return match method {
            "GET" => list(request, own),
            "POST" => match entry {
                Some(entry) => create(scs_as_id, caller, entry, request).await,
                None => {
                    log::warn!("{OPERATION} refused: nef.{AF_QOS_KEY} does not cover the AF");
                    *not_authorized("the AF is not authorized for sessions with QoS")
                }
            },
            _ => send_method_not_allowed(method, "subscriptions"),
        };
    };
    let Some(session) = find(id).filter(own) else {
        return not_found();
    };
    match method {
        "GET" => answer(200, &session.view()),
        "DELETE" => detached(delete(session)).await,
        "PUT" | "PATCH" => match entry {
            Some(entry) => update(method, session, entry.clone(), request).await,
            None => *not_authorized("the AF is not authorized for sessions with QoS"),
        },
        _ => send_method_not_allowed(method, "subscriptions/{subscriptionId}"),
    }
}

/// Run `work` to its end, also when the AF goes away: the PCF and this NEF would else
/// disagree on what exists.
async fn detached<F>(work: F) -> SbiResponse
where
    F: std::future::Future<Output = SbiResponse> + Send + 'static,
{
    crate::spawn_detached(work)
        .await
        .unwrap_or_else(|_| send_internal_error("the request could not be completed"))
}

/// The AF's sessions, or those of the UE addresses in `ip-addrs`.
fn list(request: &SbiRequest, own: impl Fn(&QosSession) -> bool) -> SbiResponse {
    let wanted: Option<Vec<Value>> = match request.http.params.get("ip-addrs") {
        None => None,
        Some(raw) => match serde_json::from_str(raw) {
            Ok(Value::Array(addresses)) => Some(addresses),
            Ok(address @ Value::Object(_)) => Some(vec![address]),
            _ => {
                return send_bad_request(
                    "ip-addrs is no list of IpAddr",
                    Some("INVALID_QUERY_PARAM"),
                )
            }
        },
    };
    let domain = request.http.params.get("ip-domain");
    let named = |s: &QosSession| {
        let same = |a: &Value| {
            let one = |theirs: &str, ours: &str| {
                a.get(theirs).is_some() && a.get(theirs) == s.data.get(ours)
            };
            one("ipv4Addr", "ueIpv4Addr") || one("ipv6Addr", "ueIpv6Addr")
        };
        wanted.as_ref().is_none_or(|w| w.iter().any(same))
            && domain.is_none_or(|d| s.data["ipDomain"] == json!(d))
    };
    let sessions = nef_self()
        .read()
        .map(|c| c.qos_sessions())
        .unwrap_or_default();
    let found: Vec<Value> = sessions
        .iter()
        .filter(|s| own(s) && named(s))
        .map(QosSession::view)
        .collect();
    answer(200, &json!(found))
}

fn body_of(request: &SbiRequest) -> Result<Value, Refused> {
    let Some(body) = request.http.content.as_deref() else {
        return Err(Box::new(send_bad_request(
            "Missing request body",
            Some("MANDATORY_IE_MISSING"),
        )));
    };
    match serde_json::from_str(body) {
        Ok(body @ Value::Object(_)) => Ok(body),
        _ => Err(Box::new(send_bad_request(
            "the body is no JSON object",
            Some("INVALID_MSG_FORMAT"),
        ))),
    }
}

/// Hold the subscription `data` to what this NEF serves and `entry` allows, reduce it to
/// that, and return the QoS it asks for.
fn check(data: &mut Value, entry: &AfQos) -> Result<QosProfile, Refused> {
    crate::t8_features::grant_qos(data).map_err(|why| {
        Box::new(send_bad_request(
            &format!("supportedFeatures {why}"),
            Some("OPTIONAL_IE_INCORRECT"),
        ))
    })?;
    if let Some(data) = data.as_object_mut() {
        data.remove("self");
        data.retain(|_, value| !value.is_null());
    }
    let missing = |name: &str| Box::new(send_bad_request(name, Some("MANDATORY_IE_MISSING")));

    let Some(destination) = data.get("notificationDestination") else {
        return Err(missing("notificationDestination is mandatory"));
    };
    let destination = destination.as_str().unwrap_or_default();
    let callable = nef_self()
        .read()
        .is_ok_and(|c| c.af_notify().admits(destination));
    if crate::parse_http_uri(destination).is_none() || !callable {
        return Err(incorrect(
            "notificationDestination must be a URI this NEF may call: https, or http outside \
             the production profile",
        ));
    }

    let text = |name: &str| data.get(name).map(|v| v.as_str().unwrap_or_default());
    match (text("ueIpv4Addr"), text("ueIpv6Addr")) {
        (Some(v4), None) if v4.parse::<Ipv4Addr>().is_ok() => {}
        (None, Some(v6)) if v6.parse::<Ipv6Addr>().is_ok() => {}
        (None, None) => return Err(missing("one of ueIpv4Addr and ueIpv6Addr is needed")),
        _ => return Err(incorrect("the UE has one valid ueIpv4Addr or ueIpv6Addr")),
    }
    if text("dnn").is_some_and(str::is_empty) || text("ipDomain").is_some_and(str::is_empty) {
        return Err(incorrect("dnn and ipDomain are non-empty strings"));
    }
    if data.get("snssai").is_some_and(|s| !is_snssai(s)) {
        return Err(incorrect("snssai is no Snssai (TS 29.571)"));
    }
    check_flows(
        data.get("flowInfo")
            .ok_or_else(|| missing("flowInfo is needed"))?,
    )?;

    if let Some(events) = data.get("events") {
        if events.as_array().is_none_or(|e| e.is_empty()) {
            return Err(Box::new(send_bad_request(
                &format!("events names none of {EVENTS:?}"),
                Some("OPTIONAL_IE_INCORRECT"),
            )));
        }
    }
    if data.get("usageThreshold").is_some() {
        return Err(not_authorized("usageThreshold is not supported"));
    }
    if data.get("sponsorInfo").is_some() {
        return Err(Box::new(send_forbidden(
            "sponsored data connectivity is not supported",
            Some("UNAUTHORIZED_SPONSORED_DATA_CONNECTIVITY"),
        )));
    }

    let Some(reference) = text("qosReference") else {
        return Err(missing("qosReference is needed"));
    };
    match entry.qos_references.get(reference) {
        Some(qos) => Ok(QosProfile {
            pcf_reference: Some(
                qos.pcf_reference
                    .clone()
                    .unwrap_or_else(|| reference.to_string()),
            ),
            ..qos.clone()
        }),
        None => Err(not_authorized(
            "the AF is not authorized for this qosReference",
        )),
    }
}

fn is_snssai(value: &Value) -> bool {
    let sst = value.get("sst").and_then(Value::as_u64);
    sst.is_some_and(|sst| sst <= 255)
        && value.get("sd").is_none_or(|sd| {
            sd.as_str()
                .is_some_and(|sd| sd.len() == 6 && sd.bytes().all(|b| b.is_ascii_hexdigit()))
        })
}

/// `flowInfo`: at least one flow, each with its own number and one or two IP filter rules
/// (TS 29.214 §5.3.8).
fn check_flows(flows: &Value) -> Result<(), Refused> {
    let filter = |rule: &Value| {
        rule.as_str().is_some_and(|rule| {
            rule.len() <= 512
                && rule.bytes().all(|b| (0x20..0x7f).contains(&b))
                && (rule.starts_with("permit out ") || rule.starts_with("permit in "))
                && rule.contains(" from ")
                && rule.contains(" to ")
        })
    };
    let mut ids = Vec::new();
    for flow in flows.as_array().map(Vec::as_slice).unwrap_or_default() {
        let rules = flow.get("flowDescriptions").and_then(Value::as_array);
        let id = flow.get("flowId").and_then(Value::as_i64);
        match (id, rules) {
            (Some(id), Some(rules))
                if !ids.contains(&id)
                    && (1..=2).contains(&rules.len())
                    && rules.iter().all(filter) =>
            {
                ids.push(id)
            }
            _ => ids.push(i64::MIN),
        }
    }
    if ids.is_empty() || ids.contains(&i64::MIN) {
        return Err(incorrect(
            "flowInfo needs one or more flows, each with its own flowId and one or two \
             flowDescriptions of the form \"permit out|in <protocol> from <address> to <address>\"",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Towards the PCF
// ---------------------------------------------------------------------------

/// The one media component of the session (TS 29.514 `MediaComponent`). Its sub-components
/// are the AF's flows, numbered by their place in `flowInfo`.
fn media_component(data: &Value, qos: &QosProfile) -> Value {
    let flows = data["flowInfo"].as_array().cloned().unwrap_or_default();
    let subs: Map<String, Value> = flows
        .iter()
        .enumerate()
        .map(|(i, flow)| {
            let n = i + 1;
            let sub = json!({ "fNum": n, "fDescs": flow["flowDescriptions"] });
            (n.to_string(), sub)
        })
        .collect();
    let mut component = json!({
        "medCompN": 1,
        "fStatus": "ENABLED",
        "qosReference": qos.pcf_reference,
        "medSubComps": subs,
    });
    for (name, rate) in [("marBwDl", &qos.max_dl), ("marBwUl", &qos.max_ul)] {
        if let Some(rate) = rate {
            component[name] = json!(rate);
        }
    }
    component
}

/// The JSON Merge Patch (RFC 7396) that makes `new` of `old`; `None` when they are equal.
fn merge_diff(old: &Value, new: &Value) -> Option<Value> {
    let (Some(before), Some(after)) = (old.as_object(), new.as_object()) else {
        return (old != new).then(|| new.clone());
    };
    let mut diff = Map::new();
    for name in before.keys().filter(|name| !after.contains_key(*name)) {
        diff.insert(name.clone(), Value::Null);
    }
    for (name, value) in after {
        let change = match before.get(name) {
            Some(old) => merge_diff(old, value),
            None => Some(value.clone()),
        };
        if let Some(change) = change {
            diff.insert(name.clone(), change);
        }
    }
    (!diff.is_empty()).then_some(Value::Object(diff))
}

/// Whether the AF wants `event`. One that names no events gets them all (TS 29.122
/// §4.4.13: "Based on local configuration").
fn wants(data: &Value, event: &str) -> bool {
    match data.get("events").and_then(Value::as_array) {
        Some(events) => event == TERMINATION || events.iter().any(|e| e == event),
        None => EVENTS.contains(&event),
    }
}

/// The events subscription at the PCF; null when it is for none.
fn events_subscription(data: &Value) -> Value {
    let events: Vec<Value> = [SUCCESS, FAILURE]
        .iter()
        .filter(|event| wants(data, event))
        .map(|event| json!({ "event": event }))
        .collect();
    if events.is_empty() {
        return Value::Null;
    }
    json!({ "events": events })
}

/// Why the 5GC does not do what was asked.
#[derive(Debug, PartialEq, Eq)]
enum Failure {
    /// No PDU session has this address.
    NoSession,
    /// The PCF refuses the service information, with its cause and `Retry-After`.
    Refused(Option<String>, Option<String>),
    /// The application session is gone at the PCF.
    Gone,
    /// For the log: what did not work.
    Unavailable(String),
}

impl Failure {
    /// What the AF gets (TS 29.522 §4.4.9.2.0, TS 29.122 Table 5.14.5.3-1).
    fn response(self) -> SbiResponse {
        const TEMPORARILY: &str = "REQUESTED_SERVICE_TEMPORARILY_NOT_AUTHORIZED";
        match self {
            Self::NoSession => send_error(
                500,
                "Internal Server Error",
                "no PDU session has the UE address",
                Some("PDU_SESSION_NOT_AVAILABLE"),
            ),
            Self::Refused(cause, retry_after) => {
                let temporary = cause.as_deref() == Some(TEMPORARILY);
                let cause = if temporary {
                    TEMPORARILY
                } else {
                    NOT_AUTHORIZED
                };
                let response =
                    send_forbidden("the network does not authorize the request", Some(cause));
                match retry_after.filter(|_| temporary) {
                    Some(after) => response.with_header("Retry-After", after),
                    None => response,
                }
            }
            Self::Gone => not_found(),
            Self::Unavailable(why) => {
                log::warn!("AS session with QoS: {why}");
                send_error(
                    503,
                    "Service Unavailable",
                    "the network function in charge cannot be reached",
                    None,
                )
            }
        }
    }

    fn of_pcf(response: &SbiResponse) -> Self {
        let body: Value = response
            .http
            .content
            .as_deref()
            .and_then(|c| serde_json::from_str(c).ok())
            .unwrap_or_default();
        let cause = body["cause"].as_str().map(str::to_string);
        match (response.status, cause.as_deref()) {
            (_, Some("PDU_SESSION_NOT_AVAILABLE")) => Self::NoSession,
            (403, _) => Self::Refused(cause, response.http.get_header("retry-after").cloned()),
            (404, _) => Self::Gone,
            (status, _) => Self::Unavailable(format!("the PCF answered {status}")),
        }
    }
}

/// Where a PCF is.
struct Pcf {
    host: String,
    port: u16,
    /// The data network of the bound PDU session.
    dnn: Option<String>,
}

/// The PCF of the PDU session with the UE address of `data` (`Nbsf_Management_Discovery`,
/// TS 29.521 §4.2.4.2).
async fn discover_pcf(data: &Value) -> Result<Pcf, Failure> {
    let bsf_uri = nef_self().read().ok().and_then(|c| c.bsf_uri());
    let Some(bsf_uri) = bsf_uri else {
        return Err(Failure::Unavailable("no BSF is set (--bsf-uri)".into()));
    };
    let Some((host, port)) = crate::parse_host_port(&bsf_uri) else {
        return Err(Failure::Unavailable("--bsf-uri is no URI".into()));
    };
    let text = |name: &str| data.get(name).and_then(Value::as_str);
    let mut path = "/nbsf-management/v1/pcfBindings?".to_string();
    match (text("ueIpv4Addr"), text("ueIpv6Addr")) {
        (Some(v4), _) => path.push_str(&format!("ipv4Addr={v4}")),
        (_, v6) => {
            let prefix = format!("{}/128", v6.unwrap_or_default());
            path.push_str(&format!("ipv6Prefix={}", encode_query_value(&prefix)));
        }
    }
    for name in ["ipDomain", "dnn"] {
        if let Some(value) = text(name) {
            path.push_str(&format!("&{name}={}", encode_query_value(value)));
        }
    }
    if let Some(snssai) = data.get("snssai") {
        path.push_str(&format!(
            "&snssai={}",
            encode_query_value(&snssai.to_string())
        ));
    }
    let response = crate::service_client(&host, port, NfType::Bsf)
        .get(&path)
        .await
        .map_err(|e| Failure::Unavailable(format!("the BSF does not answer: {e}")))?;
    match response.status {
        200 => {}
        // 400: more than one session has this address, so it names no session.
        204 | 400 | 404 => return Err(Failure::NoSession),
        status => return Err(Failure::Unavailable(format!("the BSF answered {status}"))),
    }
    let binding: Value = response
        .http
        .content
        .as_deref()
        .and_then(|c| serde_json::from_str(c).ok())
        .unwrap_or_default();
    pcf_of_binding(&binding).ok_or_else(|| {
        Failure::Unavailable("the PCF binding names no address of the PCF".to_string())
    })
}

/// `pcfFqdn` is the name in the PCF's certificate, so it is used before an address.
fn pcf_of_binding(binding: &Value) -> Option<Pcf> {
    let endpoint = &binding["pcfIpEndPoints"][0];
    let default = match nextgcore_sbi::security::SbiProfile::resolve().is_production() {
        true => 443,
        false => 80,
    };
    let port = match endpoint.get("port") {
        Some(port) => u16::try_from(port.as_u64()?).ok()?,
        None => default,
    };
    let text = |value: &Value| value.as_str().map(str::to_string);
    let host = text(&binding["pcfFqdn"])
        .or_else(|| text(&endpoint["ipv4Address"]))
        .or_else(|| text(&endpoint["ipv6Address"]).map(|v6| format!("[{v6}]")))?;
    Some(Pcf {
        host,
        port,
        dnn: text(&binding["dnn"]),
    })
}

const APP_SESSIONS: &str = "/npcf-policyauthorization/v1/app-sessions";

/// `Npcf_PolicyAuthorization_Create` for `session`.
async fn authorize(session: &QosSession, pcf: Pcf) -> Result<PcfSession, Failure> {
    let base = nef_self().read().ok().and_then(|c| c.notify_base());
    let Some(base) = base else {
        return Err(Failure::Unavailable("no notify base is set".into()));
    };
    let data = &session.data;
    let mut request = json!({
        // The PCF adds /notify and /terminate (TS 29.514 §4.2.5).
        "notifUri": format!(
            "{base}/{CALLBACK}/v1/{}/{NEF_NOTIFY_SEGMENT}/{}",
            session.id,
            session.notify_token.as_str()
        ),
        "suppFeat": "0",
        "medComponents": { "1": session.component },
    });
    for (ours, theirs) in [
        ("ueIpv4", "ueIpv4Addr"),
        ("ueIpv6", "ueIpv6Addr"),
        ("ipDomain", "ipDomain"),
        ("dnn", "dnn"),
        ("sliceInfo", "snssai"),
    ] {
        if let Some(value) = data.get(theirs) {
            request[ours] = value.clone();
        }
    }
    let events = events_subscription(data);
    if !events.is_null() {
        request["evSubsc"] = events;
    }
    let client = crate::service_client(&pcf.host, pcf.port, NfType::Pcf);
    let response = client
        .post_json(APP_SESSIONS, &json!({ "ascReqData": request }))
        .await
        .map_err(|e| Failure::Unavailable(format!("the PCF does not answer: {e}")))?;
    if response.status != 201 {
        // A create has no session that could be gone.
        return Err(match Failure::of_pcf(&response) {
            Failure::Gone => Failure::Unavailable("the PCF answered 404".into()),
            failure => failure,
        });
    }
    let location = response.http.get_header("location").cloned();
    location
        .and_then(|location| pcf_session(&location, &pcf))
        .ok_or_else(|| Failure::Unavailable("the PCF's 201 has no usable Location".into()))
}

/// The application session that `location` names, at its own authority or at `pcf`.
fn pcf_session(location: &str, pcf: &Pcf) -> Option<PcfSession> {
    let (host, port, path) = crate::parse_http_uri(location)
        .unwrap_or_else(|| (pcf.host.clone(), pcf.port, location.to_string()));
    let id = path.split_once("/app-sessions/")?.1.trim_end_matches('/');
    crate::valid_ue_identity(id).then(|| PcfSession {
        host,
        port,
        id: id.to_string(),
    })
}

/// `Npcf_PolicyAuthorization_Update` with `change`, a merge patch of the `ascReqData`.
async fn patch_at_pcf(pcf: &PcfSession, change: Value) -> Result<(), Failure> {
    let request = SbiRequest::patch(format!("{APP_SESSIONS}/{}", pcf.id))
        .with_json_body(&json!({ "ascReqData": change }))
        .map_err(|e| Failure::Unavailable(e.to_string()))?
        .with_header("Content-Type", "application/merge-patch+json");
    let response = crate::service_client(&pcf.host, pcf.port, NfType::Pcf)
        .send_request(request)
        .await
        .map_err(|e| Failure::Unavailable(format!("the PCF does not answer: {e}")))?;
    match response.status {
        200 | 204 => Ok(()),
        _ => Err(Failure::of_pcf(&response)),
    }
}

/// `Npcf_PolicyAuthorization_Delete`. One that the PCF does not know is deleted.
async fn delete_at_pcf(pcf: &PcfSession) -> Result<(), Failure> {
    let response = crate::service_client(&pcf.host, pcf.port, NfType::Pcf)
        .send_request(SbiRequest::post(format!(
            "{APP_SESSIONS}/{}/delete",
            pcf.id
        )))
        .await
        .map_err(|e| Failure::Unavailable(format!("the PCF does not answer: {e}")))?;
    match response.status {
        200 | 204 | 404 => Ok(()),
        status => Err(Failure::Unavailable(format!("the PCF answered {status}"))),
    }
}

/// Delete an application session that no AF knows of any more.
async fn delete_leftover(pcf: PcfSession) {
    if delete_at_pcf(&pcf).await.is_err() {
        log::error!(
            "AS session with QoS: the PCF at {} may still hold application session {}",
            pcf.host,
            pcf.id
        );
    }
}

// ---------------------------------------------------------------------------
// Create, update, delete
// ---------------------------------------------------------------------------

async fn create(
    scs_as_id: &str,
    owner_id: String,
    entry: &AfQos,
    request: &SbiRequest,
) -> SbiResponse {
    let mut data = match body_of(request) {
        Ok(data) => data,
        Err(refused) => return *refused,
    };
    let qos = match check(&mut data, entry) {
        Ok(qos) => qos,
        Err(refused) => return *refused,
    };
    let session = QosSession {
        id: uuid::Uuid::new_v4().to_string(),
        scs_as_id: scs_as_id.to_string(),
        owner_id,
        component: media_component(&data, &qos),
        data,
        notify_token: CallbackToken::mint(),
        pcf: None,
        changing: Arc::default(),
    };
    detached(establish(session, entry.clone())).await
}

async fn establish(mut session: QosSession, entry: AfQos) -> SbiResponse {
    // Stored first: the PCF can notify before its answer is here.
    let stored = match nef_self().read() {
        Ok(c) => c.qos_session_insert(session.clone()),
        Err(_) => Err(NefContextError::LockPoisoned),
    };
    match stored {
        Ok(()) => {}
        Err(e @ NefContextError::LockPoisoned) => return send_internal_error(e.detail()),
        Err(e) => return send_error(507, "Insufficient Storage", e.detail(), Some(e.cause())),
    }
    let authorized = match discover_pcf(&session.data).await {
        Ok(pcf) if !entry.admits_dnn(pcf.dnn.as_deref()) => {
            remove(&session.id);
            return *not_authorized("the AF is not authorized for sessions of this data network");
        }
        Ok(pcf) => authorize(&session, pcf).await,
        Err(failure) => Err(failure),
    };
    let pcf = match authorized {
        Ok(pcf) => pcf,
        Err(failure) => {
            remove(&session.id);
            return failure.response();
        }
    };
    session.pcf = Some(pcf.clone());
    let kept = nef_self()
        .read()
        .is_ok_and(|c| c.qos_session_replace(session.clone()));
    if !kept {
        // The PCF ended it before its answer was here.
        delete_leftover(pcf).await;
        return Failure::NoSession.response();
    }
    log::info!(
        "AS session with QoS created: id={}, scsAsId={}",
        session.id,
        session.scs_as_id
    );
    answer(201, &session.view()).with_header("Location", session.location())
}

/// PUT replaces the subscription, PATCH changes some of its members. Both keep the UE.
async fn update(
    method: &str,
    session: QosSession,
    entry: AfQos,
    request: &SbiRequest,
) -> SbiResponse {
    let mut body = match body_of(request) {
        Ok(body) => body,
        Err(refused) => return *refused,
    };
    let patch = method == "PATCH";
    if patch {
        if let Err(why) = crate::t8_features::grant_qos(&mut body) {
            return send_bad_request(
                &format!("supportedFeatures {why}"),
                Some("OPTIONAL_IE_INCORRECT"),
            );
        }
        let refused_later = ["usageThreshold", "sponsorInfo"];
        let mut names = body.as_object().into_iter().flat_map(|b| b.keys());
        let known = |name: &str| PATCHABLE.contains(&name) || refused_later.contains(&name);
        if let Some(name) = names.find(|name| !known(name)) {
            return send_bad_request(
                &format!("{name} cannot be changed with PATCH"),
                Some("INVALID_MSG_FORMAT"),
            );
        }
    }
    detached(async move { apply(session, entry, body, patch).await }).await
}

async fn apply(session: QosSession, entry: AfQos, body: Value, patch: bool) -> SbiResponse {
    let changing = session.changing.clone();
    let _changing = changing.lock().await;
    // As the change before this one left it.
    let Some(mut session) = find(&session.id) else {
        return not_found();
    };
    let Some(pcf) = session.pcf.clone() else {
        return not_found();
    };
    let mut data = if patch {
        let mut merged = session.data.clone();
        for (name, value) in body.as_object().into_iter().flatten() {
            merged[name] = value.clone();
        }
        merged
    } else {
        body
    };
    let qos = match check(&mut data, &entry) {
        Ok(qos) => qos,
        Err(refused) => return *refused,
    };
    if let Some(name) = FIXED
        .iter()
        .find(|name| data.get(**name) != session.data.get(**name))
    {
        return *incorrect(&format!("{name} cannot change"));
    }

    let component = media_component(&data, &qos);
    let mut change = json!({});
    if let Some(difference) = merge_diff(&session.component, &component) {
        change["medComponents"] = json!({ "1": difference });
    }
    let events = events_subscription(&data);
    if events != events_subscription(&session.data) {
        change["evSubsc"] = events;
    }
    if change != json!({}) {
        match patch_at_pcf(&pcf, change).await {
            Ok(()) => {}
            Err(failure) => {
                if failure == Failure::Gone {
                    remove(&session.id);
                }
                return failure.response();
            }
        }
    }
    session.data = data;
    session.component = component;
    let kept = nef_self()
        .read()
        .is_ok_and(|c| c.qos_session_replace(session.clone()));
    if !kept {
        return not_found();
    }
    log::info!("AS session with QoS updated: id={}", session.id);
    answer(200, &session.view())
}

async fn delete(session: QosSession) -> SbiResponse {
    let changing = session.changing.clone();
    let _changing = changing.lock().await;
    let Some(pcf) = find(&session.id).and_then(|s| s.pcf) else {
        return not_found();
    };
    // Kept when the PCF does not confirm it, so that the AF can ask again.
    if let Err(failure) = delete_at_pcf(&pcf).await {
        return failure.response();
    }
    remove(&session.id);
    log::info!("AS session with QoS deleted: id={}", session.id);
    SbiResponse::with_status(204)
}

/// End the sessions restored from the state file that `nef.af_qos` no longer covers.
pub(crate) async fn end_uncovered() {
    let policies = policies();
    let sessions = nef_self()
        .read()
        .map(|c| c.qos_sessions())
        .unwrap_or_default();
    for session in sessions {
        let reference = session.data["qosReference"].as_str().unwrap_or_default();
        let covered = policies
            .entry(&session.owner_id, &session.scs_as_id)
            .is_some_and(|entry| entry.qos_references.contains_key(reference));
        if covered {
            continue;
        }
        log::warn!(
            "AS session with QoS {}: nef.{AF_QOS_KEY} no longer covers it, removed",
            session.id
        );
        remove(&session.id);
        if let Some(pcf) = session.pcf.clone() {
            delete_leftover(pcf).await;
        }
        notify_af(&session, json!([{ "event": TERMINATION }])).await;
    }
}

// ---------------------------------------------------------------------------
// From the PCF to the AF
// ---------------------------------------------------------------------------

/// The first segment of the callback path that the PCF gets.
pub(crate) const CALLBACK: &str = "nef-qos-callback";

/// The PCF's notifications carry no access token (TS 33.501 §13.4.1). They need the token
/// of the session and a verified certificate of a PCF (the rule of #1518).
pub(crate) fn oauth2_callback_exemptions() -> Vec<OAuth2CallbackExemption> {
    ["notify", "terminate"]
        .map(|kind| {
            OAuth2CallbackExemption::for_verified_peer(
                "POST",
                format!("/{CALLBACK}/v1/{{var}}/{NEF_NOTIFY_SEGMENT}/{{token}}/{kind}"),
                |cb, peer| async move {
                    let [id] = cb.vars.as_slice() else {
                        return false;
                    };
                    peer.has_nf_type("PCF")
                        && find(id).is_some_and(|s| s.notify_token.matches(&cb.token))
                },
            )
        })
        .into()
}

/// `POST …/notify` and `POST …/terminate` of the PCF (TS 29.514 §4.2.5).
pub(crate) fn from_pcf(id: &str, token: &str, kind: &str, request: &SbiRequest) -> SbiResponse {
    let Some(session) = find(id).filter(|s| s.notify_token.matches(token)) else {
        return not_found();
    };
    let body = match body_of(request) {
        Ok(body) => body,
        Err(refused) => return *refused,
    };
    if kind == "terminate" {
        log::info!("AS session with QoS ended by the network: id={id}");
        // As it is now: the PCF's answer may have come since it was read above.
        let session = remove(id).unwrap_or(session);
        drop(crate::spawn_detached(async move {
            // Without a PCF session the create is still under way: it finds the record gone,
            // deletes the session and tells the AF.
            let Some(pcf) = session.pcf.clone() else {
                return;
            };
            notify_af(&session, json!([{ "event": TERMINATION }])).await;
            // TS 29.514 §4.2.5.3: the NF service consumer then deletes it at the PCF.
            delete_leftover(pcf).await;
        }));
        return SbiResponse::with_status(204);
    }
    let reports = event_reports(&session.data, &body);
    if !reports.is_empty() {
        drop(crate::spawn_detached(async move {
            notify_af(&session, json!(reports)).await;
        }));
    }
    SbiResponse::with_status(204)
}

/// The PCF's `EventsNotification` as TS 29.122 `UserPlaneEventReport`s, for the events the
/// AF wants.
fn event_reports(data: &Value, body: &Value) -> Vec<Value> {
    let list = |value: &Value| value.as_array().cloned().unwrap_or_default();
    list(&body["evNotifs"])
        .iter()
        .filter_map(|notif| {
            let event = notif["event"].as_str()?;
            if ![SUCCESS, FAILURE].contains(&event) || !wants(data, event) {
                return None;
            }
            let mut flows = list(&notif["flows"]);
            if event == FAILURE {
                for report in list(&body["failedResourcAllocReports"]) {
                    flows.extend(list(&report["flows"]));
                }
            }
            let mut report = json!({ "event": event });
            // Without numbers of sub-components the event is about all flows.
            let numbers: Option<Vec<u64>> = flows
                .iter()
                .map(|f| {
                    f["fNums"]
                        .as_array()
                        .map(|n| n.iter().filter_map(Value::as_u64))
                })
                .collect::<Option<Vec<_>>>()
                .map(|numbers| numbers.into_iter().flatten().collect());
            let ids: Vec<Value> = list(&data["flowInfo"])
                .iter()
                .zip(1u64..)
                .filter(|(_, n)| numbers.iter().flatten().any(|named| named == n))
                .map(|(flow, _)| flow["flowId"].clone())
                .collect();
            if !ids.is_empty() {
                report["flowIds"] = json!(ids);
            }
            Some(report)
        })
        .collect()
}

/// Send the AF a TS 29.122 `UserPlaneNotificationData`.
async fn notify_af(session: &QosSession, reports: Value) {
    let destination = session.data["notificationDestination"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let body = json!({ "transaction": session.location(), "eventReports": reports });
    crate::forward_notification_to_af(
        &session.id,
        NorthboundApi::T8MonitoringEvent,
        destination,
        body,
    )
    .await;
}

#[cfg(test)]
#[path = "af_qos_tests.rs"]
mod tests;
