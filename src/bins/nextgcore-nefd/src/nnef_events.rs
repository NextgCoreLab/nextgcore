//! #3019: `Nnef_EventExposure` (TS 29.591 §4.2 and §5.1), the subscriptions of the NFs.
//!
//! A subscription names one or more events and, for each, the UEs by SUPI. Every pair of
//! an event and a UE is a leg: a [`NefMonitoringSubscription`] with a subscription of its
//! own at the UDM or the AMF, kept alive, retried and removed as one made on T8 is. This
//! module is what is above the legs: the resource that the consumer sees.
//!
//! - All the legs are made, or none is: an event that is not served, a UE the consumer may
//!   not monitor or a producer that refuses fails the whole request.
//! - A PUT makes the new legs, then changes the subscription in one step, and then removes
//!   the legs that are left over. A refused PUT changes nothing. An event at a UE that was
//!   there before keeps its leg, whatever its new limits, so none of its reports is lost or
//!   sent twice.
//! - What a new leg reports is held until the create or the PUT is finished.
//! - When the NEF loses a leg for good (its producer dropped it, or never took it), the
//!   whole subscription ends. TS 29.591 has no way to tell the consumer; its next GET is
//!   answered 404, and never with an event that is no longer watched.

use crate::context::{
    nef_self, now_unix_secs, NefMonitoringSubscription, NnefChange, NnefCommit, NnefLeg,
    NnefSubscription,
};
use crate::report_limits::ReportLimits;
use crate::{af_delivery, af_policy, southbound_reconcile, NorthboundApi};
use nextgcore_sbi::message::{InvalidParam, ProblemDetails, SbiRequest, SbiResponse};
use nextgcore_sbi::server::{send_internal_error, send_method_not_allowed, send_not_found};
use nextgcore_sbi::sweep::{sweep, SweepLimits, Verdict};
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;

/// The served events: the `NefEvent`, the TS 29.122 monitoring type that the legs have,
/// and whether the name is an extension of this NEF. `NefEvent` (§5.1.6.3.3) is open, but
/// it has no name for these three, nor `NefEventNotification` a member for what they
/// report, so their notification is the event and its time.
const EVENTS: [(&str, &str, bool); 4] = [
    (UE_MOBILITY, "LOCATION_REPORTING", false),
    ("LOCATION_REPORT", "LOCATION_REPORTING", true),
    ("UE_REACHABILITY", "UE_REACHABILITY", true),
    ("LOSS_OF_CONNECTIVITY", "LOSS_OF_CONNECTIVITY", true),
];
const UE_MOBILITY: &str = "UE_MOBILITY";

/// UeMobility (2) and PerEventRepReq (26) of §5.1.8.
const FEATURES: u64 = 1 << 1 | 1 << 25;

/// How many pairs of an event and a UE one subscription has at most: each is a request to
/// a producer while the consumer waits.
const MAX_LEGS: usize = 64;

/// The `NefEventFilter` members that this NEF does not apply. Left out silently, the
/// consumer would get reports that it did not ask for.
const UNSERVED_FILTERS: [&str; 4] = ["appIds", "locArea", "collAttrs", "tws"];
/// The other ways to name the UEs in `TargetUeIdentification`.
const UNSERVED_TARGETS: [&str; 2] = ["interGroupIds", "ueIpAddr"];
/// The `ReportingInformation` members that this NEF does not apply.
const UNSERVED_REPORTING: [&str; 4] = ["repPeriod", "sampRatio", "partitionCriteria", "grpRepTime"];

const MISSING: &str = "MANDATORY_IE_MISSING";
const INCORRECT: &str = "MANDATORY_IE_INCORRECT";
const OPTIONAL: &str = "OPTIONAL_IE_INCORRECT";

/// Why a request body is refused.
#[derive(Debug, PartialEq, Eq)]
struct Refusal {
    status: u16,
    cause: &'static str,
    /// The JSON pointer of the member.
    param: String,
    reason: String,
}

fn refusal(cause: &'static str, param: impl Into<String>, reason: impl Into<String>) -> Refusal {
    Refusal {
        status: 400,
        cause,
        param: param.into(),
        reason: reason.into(),
    }
}

impl Refusal {
    fn response(self) -> SbiResponse {
        let title = match self.status {
            403 => "Forbidden",
            _ => "Bad Request",
        };
        let mut problem = ProblemDetails::with_status(self.status.into())
            .with_title(title)
            .with_detail(format!("{} {}", self.param, self.reason))
            .with_cause(self.cause);
        problem.invalid_params = Some(vec![InvalidParam {
            param: self.param,
            reason: Some(self.reason),
        }]);
        SbiResponse::with_status(self.status).with_problem(&problem)
    }
}

/// One event at one UE, as asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Leg {
    event: &'static str,
    monitoring_type: &'static str,
    supi: String,
    limits: ReportLimits,
}

impl Leg {
    /// Whether `stored` is this leg already, with whatever limits. One whose reports the
    /// producer counts cannot get another maximum, and is made again.
    fn is(&self, stored: &NefMonitoringSubscription) -> bool {
        stored
            .nnef
            .as_ref()
            .is_some_and(|l| l.event == self.event && !l.limited_there)
            && supi_of(stored).as_deref() == Some(self.supi.as_str())
    }

    /// The request of the one monitoring handler.
    fn as_t8(&self, notif_uri: &str) -> Value {
        json!({
            "notificationDestination": notif_uri,
            "monitoringType": self.monitoring_type,
            "supi": self.supi,
        })
    }
}

/// A request with `body` for a handler of this NEF. It is not sent.
fn carrying(body: Value) -> SbiRequest {
    let mut request = SbiRequest::post("/");
    request.http.content = Some(body.to_string());
    request
}

/// The SUPI that the consumer gave for a leg.
fn supi_of(leg: &NefMonitoringSubscription) -> Option<String> {
    let raw: Value = serde_json::from_str(&leg.raw).ok()?;
    raw.get("supi")?.as_str().map(str::to_string)
}

/// A `NefEventExposureSubsc` that this NEF can serve.
#[derive(Debug)]
struct Wanted {
    notif_id: String,
    notif_uri: String,
    legs: Vec<Leg>,
    /// What the consumer is told it has: the members that are applied, and the features
    /// that both sides have.
    representation: Value,
}

fn present<'a>(of: &'a Value, name: &str) -> Option<&'a Value> {
    of.get(name).filter(|v| !v.is_null())
}

fn mandatory_string(body: &Value, name: &str) -> Result<String, Refusal> {
    let at = format!("/{name}");
    match present(body, name) {
        None => Err(refusal(MISSING, at, "is mandatory")),
        Some(Value::String(s)) if !s.is_empty() => Ok(s.clone()),
        Some(_) => Err(refusal(INCORRECT, at, "must be a non-empty string")),
    }
}

impl Wanted {
    fn of_body(body: &Value, now: u64) -> Result<Self, Refusal> {
        if !body.is_object() {
            return Err(refusal(
                "INVALID_MSG_FORMAT",
                "",
                "the body must be a NefEventExposureSubsc",
            ));
        }
        let notif_uri = mandatory_string(body, "notifUri")?;
        if crate::parse_http_uri(&notif_uri).is_none() {
            return Err(refusal(INCORRECT, "/notifUri", "must be an HTTP URI"));
        }
        let notif_id = mandatory_string(body, "notifId")?;
        if present(body, "dataAccProfId").is_some() {
            return Err(refusal(
                OPTIONAL,
                "/dataAccProfId",
                "is not applied by this NEF",
            ));
        }
        let common = present(body, "eventsRepInfo");
        let (common_limits, common_shown) = reporting(common, "/eventsRepInfo", now)?;

        let subs = match present(body, "eventsSubs") {
            None => {
                return Err(refusal(
                    MISSING,
                    "/eventsSubs",
                    "is mandatory (nefEventSubs and eventId are not read any more)",
                ))
            }
            Some(Value::Array(subs)) if !subs.is_empty() => subs,
            Some(_) => {
                return Err(refusal(
                    INCORRECT,
                    "/eventsSubs",
                    "must be a non-empty array",
                ))
            }
        };
        let (mut legs, mut shown) = (Vec::<Leg>::new(), Vec::new());
        for (i, sub) in subs.iter().enumerate() {
            let at = format!("/eventsSubs/{i}");
            let (event, monitoring_type) = served_event(sub, &at)?;
            let supis = target(sub, &at)?;
            let mut entry =
                json!({ "event": event, "eventFilter": { "tgtUe": { "supis": supis } } });
            let own = present(sub, "eventRepInfo");
            let limits = match own {
                None => common_limits,
                Some(_) => {
                    let (limits, shown) = reporting(own, &format!("{at}/eventRepInfo"), now)?;
                    entry["eventRepInfo"] = shown;
                    limits
                }
            };
            for supi in supis {
                if legs.iter().any(|l| l.event == event && l.supi == supi) {
                    return Err(refusal(
                        INCORRECT,
                        at,
                        "names an event twice for the same UE",
                    ));
                }
                legs.push(Leg {
                    event,
                    monitoring_type,
                    supi,
                    limits,
                });
            }
            shown.push(entry);
        }
        if legs.len() > MAX_LEGS {
            return Err(refusal(
                INCORRECT,
                "/eventsSubs",
                format!("has more than {MAX_LEGS} pairs of an event and a UE"),
            ));
        }
        // Whose reachability it was, the notification could not say.
        let ues: BTreeSet<&str> = legs.iter().map(|l| l.supi.as_str()).collect();
        let extension = |l: &&Leg| EVENTS.iter().any(|(e, _, ext)| *ext && *e == l.event);
        if let Some(leg) = legs.iter().find(extension).filter(|_| ues.len() > 1) {
            return Err(refusal(
                INCORRECT,
                "/eventsSubs",
                format!(
                    "must be for one UE when {} is among the events: a report of this event \
                     does not name its UE",
                    leg.event
                ),
            ));
        }

        let mut representation = json!({
            "eventsSubs": shown, "notifUri": notif_uri, "notifId": notif_id,
        });
        if common.is_some() {
            representation["eventsRepInfo"] = common_shown;
        }
        if let Some(offered) = present(body, "suppFeat") {
            let features =
                crate::t8_features::common(&json!({ "supportedFeatures": offered }), FEATURES)
                    .map_err(|why| refusal(OPTIONAL, "/suppFeat", why))?
                    .unwrap_or_default();
            representation["suppFeat"] = json!(format!("{features:x}"));
        }
        Ok(Self {
            notif_id,
            notif_uri,
            legs,
            representation,
        })
    }
}

/// The served event of a `NefEventSubs`, and its monitoring type.
fn served_event(sub: &Value, at: &str) -> Result<(&'static str, &'static str), Refusal> {
    let at = format!("{at}/event");
    let asked = match present(sub, "event") {
        None => return Err(refusal(MISSING, at, "is mandatory")),
        Some(Value::String(event)) => event,
        Some(_) => return Err(refusal(INCORRECT, at, "must be a string")),
    };
    match EVENTS.iter().find(|(event, ..)| event == asked) {
        Some((event, monitoring_type, _)) => Ok((event, monitoring_type)),
        None => {
            let named = |ext: bool| {
                let of = EVENTS.iter().filter(|(.., e)| *e == ext);
                of.map(|(event, ..)| *event).collect::<Vec<_>>().join(", ")
            };
            Err(refusal(
                INCORRECT,
                at,
                format!(
                    "{asked:?} is not served by this NEF. It serves {} and, as extensions, {}",
                    named(false),
                    named(true)
                ),
            ))
        }
    }
}

/// The SUPIs of a `NefEventSubs`. A refusal does not repeat them.
fn target(sub: &Value, at: &str) -> Result<Vec<String>, Refusal> {
    let filter = present(sub, "eventFilter").unwrap_or(&Value::Null);
    let at = format!("{at}/eventFilter");
    for name in UNSERVED_FILTERS {
        if present(filter, name).is_some() {
            return Err(refusal(
                OPTIONAL,
                format!("{at}/{name}"),
                "is not a filter that this NEF applies",
            ));
        }
    }
    let at = format!("{at}/tgtUe");
    let ue = present(filter, "tgtUe").unwrap_or(&Value::Null);
    let any = present(ue, "anyUeId").is_some_and(|any| *any != json!(false));
    let other = UNSERVED_TARGETS
        .into_iter()
        .find(|name| present(ue, name).is_some())
        .or(any.then_some("anyUeId"));
    if let Some(name) = other {
        return Err(refusal(
            INCORRECT,
            format!("{at}/{name}"),
            "is not served by this NEF: name the UEs in supis",
        ));
    }
    let at = format!("{at}/supis");
    let supis = match present(ue, "supis") {
        None => {
            return Err(refusal(
                MISSING,
                at,
                "is mandatory for the events of this NEF",
            ))
        }
        Some(Value::Array(supis)) if !supis.is_empty() => supis,
        Some(_) => return Err(refusal(INCORRECT, at, "must be a non-empty array")),
    };
    let valid = |supi: &Value| {
        let supi = supi.as_str().filter(|s| crate::valid_ue_identity(s));
        supi.map(str::to_string)
    };
    supis
        .iter()
        .map(valid)
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| refusal(INCORRECT, at, "has an element that is no SUPI"))
}

/// The limits in a `ReportingInformation` (TS 29.523), and the members that are applied.
/// `maxReportNbr` counts for each UE and each event (TS 23.502 §4.15.1).
fn reporting(info: Option<&Value>, at: &str, now: u64) -> Result<(ReportLimits, Value), Refusal> {
    let mut limits = ReportLimits::default();
    let Some(info) = info else {
        return Ok((limits, json!({})));
    };
    let wrong = |name: &str, why: &str| Err(refusal(OPTIONAL, format!("{at}/{name}"), why));
    let Some(members) = info.as_object() else {
        return Err(refusal(OPTIONAL, at, "must be a ReportingInformation"));
    };
    for name in UNSERVED_REPORTING {
        if present(info, name).is_some() {
            return wrong(name, "is not applied by this NEF");
        }
    }
    // §4.2.2.2.2 and Table 5.1.7.3-1.
    let flag = present(info, "notifFlag");
    let mutes = flag.is_some_and(|flag| *flag != json!("ACTIVATE"));
    let other = ["notifFlagInstruct", "mutingSetting"];
    let other = other.into_iter().find(|name| present(info, name).is_some());
    if let Some(name) = mutes.then_some("notifFlag").or(other) {
        return Err(Refusal {
            status: 403,
            ..refusal(
                "MUTING_INSTR_NOT_ACCEPTED",
                format!("{at}/{name}"),
                "asks for muting, which this NEF does not do",
            )
        });
    }
    if present(info, "immRep").is_some_and(|v| *v != json!(false)) {
        return wrong(
            "immRep",
            "must be false: this NEF has no report to answer with",
        );
    }
    if let Some(count) = present(info, "maxReportNbr") {
        match count.as_u64() {
            Some(n) if n > 0 => limits.max_reports = Some(u32::try_from(n).unwrap_or(u32::MAX)),
            _ => return wrong("maxReportNbr", "must be a positive integer"),
        }
    }
    match present(info, "notifMethod").map(Value::as_str) {
        None | Some(Some("ON_EVENT_DETECTION")) => {}
        Some(Some("ONE_TIME")) => limits.max_reports = Some(1),
        _ => return wrong("notifMethod", "must be ON_EVENT_DETECTION or ONE_TIME"),
    }
    if let Some(until) = present(info, "monDur") {
        let until = until
            .as_str()
            .and_then(nextgcore_sbi::datetime::rfc3339_to_epoch);
        match until {
            Some(at) if at > now => limits.expires_at = Some(at),
            Some(_) => return wrong("monDur", "has passed"),
            None => return wrong("monDur", "must be a date-time"),
        }
    }
    let applied = [
        "immRep",
        "notifMethod",
        "maxReportNbr",
        "monDur",
        "notifFlag",
    ];
    let shown: Map<String, Value> = members
        .iter()
        .filter(|(name, value)| applied.contains(&name.as_str()) && !value.is_null())
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    Ok((limits, Value::Object(shown)))
}

/// `/nnef-eventexposure/v1/subscriptions` and `.../subscriptions/{subscriptionId}`.
pub(crate) async fn route(method: &str, id: Option<&str>, request: &SbiRequest) -> SbiResponse {
    match (method, id) {
        ("POST", None) => create(request).await,
        ("GET", Some(id)) => read(id, request).await,
        ("PUT", Some(id)) => replace(id, request).await,
        ("DELETE", Some(id)) => delete(id, request).await,
        (_, None) => send_method_not_allowed(method, "subscriptions"),
        (_, Some(_)) => send_method_not_allowed(method, "subscriptions/{subscriptionId}"),
    }
}

/// The body of a POST or PUT as something this NEF can serve and `caller` may ask for.
/// Nothing has been asked of a producer yet.
#[allow(clippy::result_large_err)] // answered at once
fn accepted(request: &SbiRequest, caller: Option<&str>) -> Result<Wanted, SbiResponse> {
    let body = request.http.content.as_deref().unwrap_or_default();
    let body: Value = serde_json::from_str(body).map_err(|_| {
        refusal("INVALID_MSG_FORMAT", "", "the body must be a JSON object").response()
    })?;
    let wanted = Wanted::of_body(&body, now_unix_secs()).map_err(Refusal::response)?;
    for leg in &wanted.legs {
        let asked = af_policy::Asked {
            api: NorthboundApi::NnefEventExposure,
            scs_as_id: &wanted.notif_id,
            monitoring_type: leg.monitoring_type,
            body: &leg.as_t8(&wanted.notif_uri),
        };
        if let Some(refused) = crate::policy_refusal(caller, &asked) {
            return Err(refused);
        }
    }
    Ok(wanted)
}

async fn create(request: &SbiRequest) -> SbiResponse {
    // #2132: identity first, so that a refused caller learns nothing.
    let caller = match crate::monitoring_caller("Nnef_EventExposure subscribe", request).await {
        Ok(id) => id,
        Err(refused) => return refused,
    };
    let wanted = match accepted(request, caller.as_deref()) {
        Ok(wanted) => wanted,
        Err(refused) => return refused,
    };
    crate::create_detached(create_accepted(wanted, caller)).await
}

async fn create_accepted(wanted: Wanted, caller: Option<String>) -> SbiResponse {
    let sub = NnefSubscription::new(caller.clone(), wanted.representation.clone());
    let (id, change) = (sub.id.clone(), sub.change);
    match nef_self().read() {
        Ok(c) => c.nnef_insert(sub),
        Err(_) => return send_internal_error("NEF context lock poisoned"),
    }
    let made = match establish(&id, change, &wanted, &wanted.legs, caller).await {
        Ok(made) => made,
        Err(refused) => {
            remove(&id).await;
            return refused;
        }
    };
    let legs = made.len();
    if commit(&id, &wanted, Vec::new(), made) != Committed::Done {
        remove(&id).await;
        return send_internal_error("the subscription ended while it was made");
    }
    log::info!(
        "Nnef_EventExposure subscription created: id={id}, {} producer subscription(s)",
        legs
    );
    SbiResponse::with_status(201)
        .with_header("Location", location(&id))
        .with_json_body(&wanted.representation)
        .unwrap_or_else(|_| send_internal_error("could not encode the response"))
}

fn location(id: &str) -> String {
    NorthboundApi::NnefEventExposure.subscription_location("", id)
}

/// Make `legs` for the subscription `id`: their ids. When one cannot be made, those made
/// before it are removed again, and the answer to the consumer is returned.
#[allow(clippy::result_large_err)] // answered at once
async fn establish(
    id: &str,
    change: u64,
    wanted: &Wanted,
    legs: &[Leg],
    caller: Option<String>,
) -> Result<Vec<String>, SbiResponse> {
    let mut made = Vec::with_capacity(legs.len());
    for leg in legs {
        let request = carrying(leg.as_t8(&wanted.notif_uri));
        let part = (NnefLeg::new(id, leg.event, change), leg.limits);
        let answer = crate::handle_monitoring_subscription_create_inner(
            &wanted.notif_id,
            &request,
            NorthboundApi::NnefEventExposure,
            caller.clone(),
            Some(part),
        )
        .await;
        match crate::created_subscription_id(&answer) {
            Some(leg) => made.push(leg),
            None => {
                remove_legs(&made).await;
                return Err(answer);
            }
        }
    }
    Ok(made)
}

/// [`NnefCommit`], with what was held sent.
#[derive(Debug, PartialEq, Eq)]
enum Committed {
    Done,
    LegEnded,
    Gone,
}

/// The subscription `id` now is what is `wanted`: `kept` with their new limits, and `made`.
fn commit(
    id: &str,
    wanted: &Wanted,
    kept: Vec<(String, ReportLimits)>,
    made: Vec<String>,
) -> Committed {
    let change = NnefChange {
        representation: wanted.representation.clone(),
        notif_id: wanted.notif_id.clone(),
        notif_uri: wanted.notif_uri.clone(),
        kept,
        made,
    };
    let done = match nef_self().read() {
        Ok(c) => c.nnef_commit(id, &change),
        Err(_) => NnefCommit::Gone,
    };
    match done {
        NnefCommit::Done(held) => {
            for (leg, notification) in held {
                let api = NorthboundApi::NnefEventExposure;
                af_delivery::send(&leg, api, wanted.notif_uri.clone(), notification);
            }
            // The last report of the last leg may be among them.
            leg_finished(id);
            Committed::Done
        }
        NnefCommit::LegEnded => Committed::LegEnded,
        NnefCommit::Gone => Committed::Gone,
    }
}

/// The subscription `id` when `caller` may act on it, with its legs: the check of every
/// method (#110). For anyone else it is not there.
#[allow(clippy::result_large_err)] // answered at once
fn own(
    id: &str,
    caller: Option<&str>,
) -> Result<(NnefSubscription, Vec<NefMonitoringSubscription>), SbiResponse> {
    let found = match nef_self().read() {
        Ok(c) => c.nnef_find(id).map(|sub| (sub, c.nnef_legs(id))),
        Err(_) => return Err(send_internal_error("NEF context lock poisoned")),
    };
    let now = now_unix_secs();
    found
        .filter(|(sub, _)| !sub.establishing && sub.is_owned_by(caller))
        // At its `monDur` it is over, whether the sweep has come by yet or not.
        .filter(|(_, legs)| legs.iter().any(|leg| !leg.has_expired(now)))
        .ok_or_else(|| {
            send_not_found(
                &format!("Subscription {id} not found"),
                Some("SUBSCRIPTION_NOT_FOUND"),
            )
        })
}

async fn read(id: &str, request: &SbiRequest) -> SbiResponse {
    let caller = match crate::monitoring_caller("Nnef_EventExposure read", request).await {
        Ok(caller) => caller,
        Err(refused) => return refused,
    };
    match own(id, caller.as_deref()) {
        Ok((sub, _)) => shown(&sub.representation),
        Err(refused) => refused,
    }
}

fn shown(representation: &Value) -> SbiResponse {
    SbiResponse::with_status(200)
        .with_json_body(representation)
        .unwrap_or_else(|_| send_internal_error("could not encode the response"))
}

async fn replace(id: &str, request: &SbiRequest) -> SbiResponse {
    let caller = match crate::monitoring_caller("Nnef_EventExposure update", request).await {
        Ok(caller) => caller,
        Err(refused) => return refused,
    };
    // Whose it is comes before what is wrong with the body.
    if let Err(refused) = own(id, caller.as_deref()) {
        return refused;
    }
    let wanted = match accepted(request, caller.as_deref()) {
        Ok(wanted) => wanted,
        Err(refused) => return refused,
    };
    // On its own task: a consumer that goes away does not leave it half done (#1877).
    let id = id.to_string();
    let task = crate::spawn_detached(async move { replace_accepted(&id, wanted, caller).await });
    match task.await {
        Ok(response) => response,
        Err(e) => {
            log::error!("Nnef_EventExposure: the update failed: {e}");
            send_internal_error("the request could not be completed")
        }
    }
}

async fn replace_accepted(id: &str, wanted: Wanted, caller: Option<String>) -> SbiResponse {
    let turn = match own(id, caller.as_deref()) {
        Ok((sub, _)) => sub.changing,
        Err(refused) => return refused,
    };
    let _turn = turn.lock().await;
    // As it is now, after another change.
    if let Err(refused) = own(id, caller.as_deref()) {
        return refused;
    }
    let gone = || {
        send_not_found(
            &format!("Subscription {id} not found"),
            Some("SUBSCRIPTION_NOT_FOUND"),
        )
    };
    let begun = nef_self().read().ok().and_then(|c| c.nnef_begin(id));
    let Some(change) = begun else {
        return gone();
    };
    let mut made: Vec<(Leg, String)> = Vec::new();
    // Again only when a leg to be kept comes to its end meanwhile, which each can do once.
    loop {
        let before = match nef_self().read() {
            Ok(c) => c.nnef_legs(id),
            Err(_) => return send_internal_error("NEF context lock poisoned"),
        };
        let mut old: Vec<NefMonitoringSubscription> = before
            .into_iter()
            .filter(|leg| leg.nnef.as_ref().is_some_and(|of| !of.uncommitted))
            .collect();
        let (mut kept, mut later, mut new) = (Vec::new(), Vec::new(), Vec::new());
        for leg in &wanted.legs {
            if made.iter().any(|(done, _)| done == leg) {
                continue;
            }
            match old.iter().position(|stored| leg.is(stored)) {
                Some(at) => {
                    let stored = old.swap_remove(at);
                    kept.push((stored.id.clone(), leg.limits));
                    later.extend(put_off(stored, leg.limits.expires_at));
                }
                None => new.push(leg.clone()),
            }
        }
        let ids =
            |made: &[(Leg, String)]| made.iter().map(|(_, id)| id.clone()).collect::<Vec<_>>();
        let failed = match establish(id, change, &wanted, &new, caller.clone()).await {
            Err(refused) => Some(refused),
            Ok(established) => {
                made.extend(new.into_iter().zip(established));
                extend(later).await.err()
            }
        };
        if let Some(refused) = failed {
            remove_legs(&ids(&made)).await;
            leg_finished(id);
            return refused;
        }
        let n_kept = kept.len();
        match commit(id, &wanted, kept, ids(&made)) {
            Committed::LegEnded => continue,
            Committed::Gone => {
                remove_legs(&ids(&made)).await;
                return gone();
            }
            Committed::Done => {}
        }
        let old: Vec<String> = old.into_iter().map(|leg| leg.id).collect();
        remove_legs(&old).await;
        log::info!(
            "Nnef_EventExposure subscription {id} changed: {n_kept} kept, {} new, {} removed",
            made.len(),
            old.len()
        );
        return shown(&wanted.representation);
    }
}

/// `leg` with the end `until`, when its producer has been asked for a sooner one.
fn put_off(
    leg: NefMonitoringSubscription,
    until: Option<u64>,
) -> Option<NefMonitoringSubscription> {
    let had = leg.expires_at?;
    let longer = until.is_none_or(|until| until > had);
    (longer && leg.southbound.is_some()).then_some(NefMonitoringSubscription {
        expires_at: until,
        ..leg
    })
}

/// Ask the producers of `legs` to go on until the ends they have there. Longer than the
/// subscription does no harm: the NEF ends it.
#[allow(clippy::result_large_err)] // answered at once
async fn extend(legs: Vec<NefMonitoringSubscription>) -> Result<(), SbiResponse> {
    let legs: Vec<_> = legs
        .into_iter()
        .map(|leg| {
            let southbound = leg.southbound.as_ref();
            let base = southbound.and_then(crate::producer::key_of_leg);
            let base = base.unwrap_or_default();
            (base, leg)
        })
        .collect();
    let n = legs.len();
    let pass = sweep(limits(), legs, now_unix_secs, |_base, leg, now| {
        crate::refresh_one_leg(leg, now)
    })
    .await;
    let done = pass
        .done
        .iter()
        .map(|(_, leg)| leg.report.refreshed + leg.report.lapsed)
        .sum::<usize>();
    // One that is gone there has ended the subscription, which the commit sees.
    if done == n {
        return Ok(());
    }
    log::warn!("Nnef_EventExposure: {done} of {n} producers took the new monDur");
    Err(crate::SouthboundOutcome::failure_response(true))
}

/// The bounds of a pass over the producers of one subscription.
fn limits() -> SweepLimits {
    SweepLimits {
        per_peer: 4,
        global: 8,
        budget: crate::refresh_pass_budget(),
    }
}

async fn delete(id: &str, request: &SbiRequest) -> SbiResponse {
    let caller = match crate::monitoring_caller("Nnef_EventExposure unsubscribe", request).await {
        Ok(caller) => caller,
        Err(refused) => return refused,
    };
    let turn = match own(id, caller.as_deref()) {
        Ok((sub, _)) => sub.changing,
        Err(refused) => return refused,
    };
    let _turn = turn.lock().await;
    if let Err(refused) = own(id, caller.as_deref()) {
        return refused;
    }
    remove(id).await;
    log::info!("Nnef_EventExposure subscription removed: id={id}");
    SbiResponse::with_status(204)
}

/// Take the records of `legs` away. Each one's producer subscription is owed its DELETE
/// before that is persisted (#2086), and nothing more goes to the consumer.
fn take(legs: &[String]) -> Vec<crate::SouthboundRef> {
    let ctx = nef_self();
    let Ok(c) = ctx.read() else {
        return Vec::new();
    };
    let mut southbound = Vec::new();
    for id in legs {
        let leg = c.subscription_find(id).and_then(|leg| leg.southbound);
        if let Some(leg) = leg {
            southbound_reconcile::owe(leg.clone());
            southbound.push(leg);
        }
        c.subscription_remove(id);
        af_delivery::forget(id);
    }
    southbound
}

/// Send the DELETEs that [`take`] has recorded as owed. After one that fails the others at
/// that producer are not tried here: [`southbound_reconcile`] sends them.
async fn unsubscribe(southbound: Vec<crate::SouthboundRef>) {
    let legs: Vec<_> = southbound
        .into_iter()
        .map(|leg| (crate::producer::key_of_leg(&leg), leg))
        .collect();
    sweep(
        limits(),
        legs,
        || (),
        |_key, leg, ()| async move {
            match crate::southbound_unsubscribe(leg).await {
                true => (Verdict::Answered, ()),
                false => (Verdict::PeerDown, ()),
            }
        },
    )
    .await;
}

/// Remove `legs`, here and at their producers. Done to the end when the caller goes away.
async fn remove_legs(legs: &[String]) {
    let southbound = take(legs);
    if !southbound.is_empty() {
        let _ = crate::spawn_detached(unsubscribe(southbound)).await;
    }
}

/// The records of the subscription `id` and all its legs.
fn take_all(id: &str) -> Vec<crate::SouthboundRef> {
    let legs: Vec<String> = match nef_self().read() {
        Ok(c) => {
            c.nnef_remove(id);
            c.nnef_legs(id).into_iter().map(|leg| leg.id).collect()
        }
        Err(_) => return Vec::new(),
    };
    take(&legs)
}

/// Remove the subscription `id`, here and at the producers.
async fn remove(id: &str) {
    let southbound = take_all(id);
    if !southbound.is_empty() {
        let _ = crate::spawn_detached(unsubscribe(southbound)).await;
    }
}

/// Remove `id` without waiting. At start-up, before there is a runtime, the DELETEs are
/// only owed, and [`southbound_reconcile`] sends them.
pub(crate) fn end(id: &str) {
    let southbound = take_all(id);
    if !southbound.is_empty() && tokio::runtime::Handle::try_current().is_ok() {
        drop(crate::spawn_detached(unsubscribe(southbound)));
    }
}

/// Whether `id` is a subscription of this API.
pub(crate) fn exists(id: &str) -> bool {
    nef_self().read().is_ok_and(|c| c.nnef_find(id).is_some())
}

/// A leg of the subscription `id` has come to its own end, after its last report or at its
/// `monDur`. With the last leg the subscription is over.
pub(crate) fn leg_finished(id: &str) {
    if let Ok(c) = nef_self().read() {
        let over =
            c.nnef_find(id).is_some_and(|sub| !sub.establishing) && c.nnef_legs(id).is_empty();
        if over {
            c.nnef_remove(id);
        }
    }
}

/// The `NefEventExposureNotif` for the producer reports `reports` that the leg `sub`
/// forwards. `None` when none of them says what its event has to say.
pub(crate) fn notification(sub: &NefMonitoringSubscription, reports: &[&Value]) -> Option<Value> {
    let event = match &sub.nnef {
        Some(leg) => leg.event.as_str(),
        None => legacy_event(&sub.monitoring_type),
    };
    let now = nextgcore_sbi::datetime::epoch_to_rfc3339(now_unix_secs());
    let mut notifs = Vec::new();
    for report in reports {
        let at = report
            .get("timeStamp")
            .and_then(Value::as_str)
            .unwrap_or(&now);
        let mut notif = json!({ "event": event, "timeStamp": at });
        if event == UE_MOBILITY {
            let Some(info) = mobility(sub, report, at) else {
                crate::DROPPED_PRODUCER_REPORTS.inc(&["no_location"]);
                log::info!(
                    "subscription {}: a location report without a TAI, not forwarded",
                    sub.id
                );
                continue;
            };
            notif["ueMobilityInfos"] = json!([info]);
        }
        notifs.push(notif);
    }
    (!notifs.is_empty()).then(|| json!({ "notifId": sub.scs_as_id, "eventNotifs": notifs }))
}

/// The `UeMobilityInfo` of a location report. The SUPI is the one the consumer named, not
/// the producer's. Without `appId` it holds for every application (§5.1.6.2.10).
fn mobility(sub: &NefMonitoringSubscription, report: &Value, at: &str) -> Option<Value> {
    let (location, ts) = tracking_area(report.get("location")?)?;
    Some(json!({
        "supi": supi_of(sub)?,
        "ueTrajs": [{ "ts": ts.unwrap_or(at), "location": location }],
    }))
}

/// The tracking area in a `UserLocation`, as a `UserLocation`, and since when it is known.
/// The consumer has TA level. The cell is mandatory in an `NrLocation` and an
/// `EutraLocation`, so it is there, with no cell in it, and `ignoreNcgi` or `ignoreEcgi` says
/// so (TS 29.571 Tables 5.4.4.9-1 and 5.4.4.8-1, #3667).
fn tracking_area(location: &Value) -> Option<(Value, Option<&str>)> {
    let accesses = [
        ("nrLocation", "ncgi", "nrCellId", "000000000", "ignoreNcgi"),
        (
            "eutraLocation",
            "ecgi",
            "eutraCellId",
            "0000000",
            "ignoreEcgi",
        ),
    ];
    accesses
        .iter()
        .find_map(|(access, cell, id, none, ignore)| {
            let of = present(location, access)?;
            // Only an `EutraLocation` can have it.
            if of.get("ignoreTai") == Some(&json!(true)) {
                return None;
            }
            let tai = present(of, "tai")?;
            let mut area = json!({
                "tai": tai,
                *cell: { "plmnId": present(tai, "plmnId")?, *id: none },
                *ignore: true,
            });
            for name in ["ageOfLocationInformation", "ueLocationTimestamp"] {
                if let Some(value) = present(of, name) {
                    area[name] = value.clone();
                }
            }
            let ts = present(of, "ueLocationTimestamp").and_then(Value::as_str);
            Some((json!({ *access: area }), ts))
        })
}

/// The event of a subscription from before #3019, which kept the monitoring type only.
fn legacy_event(monitoring_type: &str) -> &str {
    let mut extensions = EVENTS.iter().filter(|(.., extension)| *extension);
    extensions
        .find(|(_, t8, _)| *t8 == monitoring_type)
        .map_or(monitoring_type, |(event, ..)| event)
}

/// The resource of a subscription stored before #3019, which was one leg under its own id.
/// A UE that was named by an MSISDN or external identifier has no member in TS 29.591.
pub(crate) fn from_legacy(leg: &mut NefMonitoringSubscription) -> NnefSubscription {
    let event = legacy_event(&leg.monitoring_type).to_string();
    let mut shown = json!({ "event": event });
    if let Some(supi) = supi_of(leg) {
        shown["eventFilter"] = json!({ "tgtUe": { "supis": [supi] } });
    }
    let representation = json!({
        "eventsSubs": [shown],
        "notifUri": leg.notification_destination,
        "notifId": leg.scs_as_id,
    });
    leg.nnef = Some(NnefLeg {
        subscription: leg.id.clone(),
        event,
        uncommitted: false,
        change: 0,
        limited_there: leg.reports_left.is_some(),
    });
    NnefSubscription {
        id: leg.id.clone(),
        establishing: false,
        ..NnefSubscription::new(leg.owner_id.clone(), representation)
    }
}

#[cfg(test)]
#[path = "nnef_events_tests.rs"]
mod tests;
