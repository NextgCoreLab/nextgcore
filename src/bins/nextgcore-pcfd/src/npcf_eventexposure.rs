//! Npcf_EventExposure service (TS 29.523, `TS29523_Npcf_EventExposure.yaml`).
//!
//! Two resources: a `/subscriptions` collection that accepts POST, and an
//! individual `/subscriptions/{subscriptionId}` that accepts GET, PUT and
//! DELETE. When a policy-control event fires, every matching subscription is
//! POSTed a `PcEventExposureNotif` at its `notifUri`.
//!
//! # What this PCF can actually report
//!
//! `PcEvent` enumerates thirteen tokens. Only four have a real producer in this
//! tree — see [`crate::context::PC_EVENTS_WITH_PRODUCERS`] for the list and for
//! why the other nine are not faked. A subscription is accepted when at least
//! one requested event is serviceable and refused when none is, because a
//! subscription that can never fire is a feed the consumer waits on forever.
//!
//! Note what is deliberately NOT done: an individual unrecognised token is not
//! rejected. `PcEvent` is an `anyOf` over the enum plus a free-form string, so
//! an unknown token is forward-compatibility with a later release, and
//! rejecting it would make this PCF fail against a conformant future consumer.
//!
//! # Filters and reporting options
//!
//! `filterDnns`, `filterSnssais` and `snssaiDnns` are applied (#2865), and of
//! `eventsRepInfo` `immRep`, `notifMethod`, `repPeriod`, `maxReportNbr`, `monDur` and
//! `sampRatio` (#2866). A subscription with a filter or an option that is not served is
//! refused: without it the consumer would get reports it did not ask for.

use crate::context::{pcf_self, EventSubject, PcEventSubscription, PcfSess, PcfUeAm, SNssai};
use nextgcore_sbi::callback::CallbackUri;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::owner_binding;
use nextgcore_sbi::server::{send_bad_request, send_method_not_allowed_with_allow, send_not_found};

/// URI prefix of the individual subscription resource, per the OpenAPI
/// `servers` entry plus the resource path.
const SUBSCRIPTIONS_BASE: &str = "/npcf-eventexposure/v1/subscriptions";

// The RFC 3339 migration: pcfd's own `epoch_to_rfc3339` and `now_secs` used to live
// here. Both are now `nextgcore_sbi::datetime::{epoch_to_rfc3339, now_epoch_secs}`.
//
// `epoch_to_rfc3339` was BYTE-IDENTICAL to the shared module's -- #90 added this
// copy the day before the shared module existed, and both descend from udmd's -- so
// nothing about the emitted timestamp changed. `now_secs` was likewise the shared
// `now_epoch_secs` under a different name, including the same `unwrap_or(0)` for a
// pre-epoch clock.
pub use nextgcore_sbi::datetime::epoch_to_rfc3339;
use nextgcore_sbi::datetime::{now_epoch_secs as now_secs, rfc3339_to_epoch};

/// The events that have a current value, which `immRep` and PERIODIC report.
const EVENTS_WITH_A_VALUE: [&str; 2] = ["AC_TY_CH", "PLMN_CH"];

/// TS 29.523 Table 5.8-1 feature 9, ERIR: the immediate report is in the answer.
const FEATURE_ERIR: u64 = 1 << 8;

/// A `PcEventExposureSubsc` that this PCF serves.
pub(crate) struct ParsedSubsc {
    /// Without ids and owner.
    sub: PcEventSubscription,
    /// `immRep`.
    immediate: bool,
    /// Feature ERIR is agreed.
    in_the_answer: bool,
}

type Refusal = Box<SbiResponse>;

fn refuse(detail: &str) -> Refusal {
    Box::new(send_bad_request(detail, Some("OPTIONAL_IE_INCORRECT")))
}

/// The array `name`, each item read by `read`; empty when it is absent. One that cannot be
/// read is refused: ignored, the filter would let everything pass.
fn list<T>(
    of: &serde_json::Value,
    name: &str,
    read: impl Fn(&serde_json::Value) -> Option<T>,
) -> Result<Vec<T>, Refusal> {
    let Some(value) = of.get(name) else {
        return Ok(Vec::new());
    };
    let items = value.as_array().filter(|a| !a.is_empty());
    items
        .and_then(|a| a.iter().map(read).collect())
        .ok_or_else(|| refuse(&format!("{name} cannot be read, or is empty (TS 29.523)")))
}

fn read_dnn(v: &serde_json::Value) -> Option<String> {
    v.as_str().filter(|s| !s.is_empty()).map(str::to_string)
}

/// An `Snssai` (TS 29.571 §5.4.4.2).
fn read_snssai(v: &serde_json::Value) -> Option<SNssai> {
    let sst = u8::try_from(v.get("sst")?.as_u64()?).ok()?;
    let sd = match v.get("sd") {
        None => None,
        Some(sd) => {
            let hex = sd.as_str().filter(|s| s.len() == 6)?;
            let hex = hex.bytes().all(|b| b.is_ascii_hexdigit()).then_some(hex)?;
            Some(u32::from_str_radix(hex, 16).ok()?)
        }
    };
    Some(SNssai { sst, sd })
}

/// The filters and reporting options of `doc`, put in `sub`. Returns `immRep`.
fn read_options(doc: &serde_json::Value, sub: &mut PcEventSubscription) -> Result<bool, Refusal> {
    for (name, why) in [
        ("groupId", "this PCF does not know the groups of a UE"),
        (
            "filterServices",
            "ExtendedSessionInformation is not supported",
        ),
        ("appIds", "AppDetection is not supported"),
        ("tws", "SignallingInfo is not supported"),
    ] {
        if doc.get(name).is_some() {
            return Err(refuse(&format!("{name}: {why}")));
        }
    }
    sub.filter_dnns = list(doc, "filterDnns", read_dnn)?;
    sub.filter_snssais = list(doc, "filterSnssais", read_snssai)?;
    sub.snssai_dnns = list(doc, "snssaiDnns", |v| {
        let dnns = list(v, "dnns", read_dnn).ok()?;
        Some((read_snssai(v.get("snssai")?)?, dnns))
    })?;

    let none = serde_json::json!({});
    let info = doc.get("eventsRepInfo").unwrap_or(&none);
    if !info.is_object() {
        return Err(refuse("eventsRepInfo is not an object"));
    }
    for name in ["grpRepTime", "partitionCriteria"] {
        if info.get(name).is_some() {
            return Err(refuse(&format!("eventsRepInfo.{name} is not supported")));
        }
    }
    if info.get("notifFlag").is_some_and(|f| f != "ACTIVATE") {
        return Err(refuse("eventsRepInfo.notifFlag: EneNA is not supported"));
    }
    // A number of at least 1.
    let number = |name: &str| match info.get(name) {
        None => Ok(None),
        Some(v) => match v.as_u64().filter(|n| *n > 0) {
            Some(n) => Ok(Some(n)),
            None => Err(refuse(&format!(
                "eventsRepInfo.{name} is not a number above 0"
            ))),
        },
    };
    // A number that does not fit is no limit that is ever reached.
    sub.max_report_nbr = number("maxReportNbr")?.and_then(|n| u32::try_from(n).ok());
    sub.sampling = match number("sampRatio")? {
        None => None,
        Some(n @ 1..=100) => Some(n as u8),
        Some(_) => return Err(refuse("eventsRepInfo.sampRatio is above 100")),
    };
    let period = number("repPeriod")?;
    sub.period = None;
    match info.get("notifMethod").map(|m| m.as_str()) {
        None | Some(Some("ON_EVENT_DETECTION")) => {}
        Some(Some("ONE_TIME")) => sub.max_report_nbr = Some(1),
        Some(Some("PERIODIC")) => {
            let Some(period) = period else {
                return Err(refuse("eventsRepInfo.repPeriod is needed for PERIODIC"));
            };
            let wanted = PcEventSubscription::serviceable_events(&sub.event_subs);
            if !(wanted.iter()).all(|e| EVENTS_WITH_A_VALUE.contains(&e.as_str())) {
                return Err(refuse(&format!(
                    "PERIODIC is supported for {} only",
                    EVENTS_WITH_A_VALUE.join(" and ")
                )));
            }
            sub.period = Some(period);
            sub.period_start = now_secs();
        }
        Some(_) => return Err(refuse("eventsRepInfo.notifMethod is not supported")),
    }
    sub.expiry = match info.get("monDur") {
        None => None,
        Some(v) => {
            let time = v.as_str().and_then(rfc3339_to_epoch);
            let time = time.ok_or_else(|| refuse("eventsRepInfo.monDur is not a DateTime"))?;
            if time <= now_secs() {
                return Err(refuse("eventsRepInfo.monDur has passed"));
            }
            Some(time)
        }
    };
    match info.get("immRep") {
        None => Ok(false),
        Some(v) => v
            .as_bool()
            .ok_or_else(|| refuse("eventsRepInfo.immRep is not a boolean")),
    }
}

/// Validate a `PcEventExposureSubsc` body: the three required members, `minItems: 1` on
/// `eventSubs`, the serviceability rule, and the filters and options (`read_options`).
pub(crate) fn parse_subsc(body: &str) -> Result<ParsedSubsc, Refusal> {
    let mut doc: serde_json::Value = serde_json::from_str(body).map_err(|e| {
        Box::new(send_bad_request(
            &format!("Invalid JSON: {e}"),
            Some("INVALID_JSON"),
        ))
    })?;

    let notif_uri = doc
        .get("notifUri")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            Box::new(send_bad_request(
                "PcEventExposureSubsc.notifUri is mandatory (TS 29.523)",
                Some("MANDATORY_IE_MISSING"),
            ))
        })?
        .to_string();

    // A notifUri that is not an absolute http(s) URI can never be POSTed to, so
    // accepting it would create a subscription guaranteed to fail silently at
    // every notification. Refused at ingress instead, where the consumer can see
    // it, rather than logged per-event forever after.
    if let Err(why) = CallbackUri::new(&notif_uri) {
        return Err(Box::new(send_bad_request(
            &format!("notifUri is {}", why.reason()),
            Some("MANDATORY_IE_INCORRECT"),
        )));
    }

    let notif_id = doc
        .get("notifId")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            Box::new(send_bad_request(
                "PcEventExposureSubsc.notifId is mandatory (TS 29.523)",
                Some("MANDATORY_IE_MISSING"),
            ))
        })?
        .to_string();

    let Some(events) = doc.get("eventSubs").and_then(|v| v.as_array()) else {
        return Err(Box::new(send_bad_request(
            "PcEventExposureSubsc.eventSubs is mandatory (TS 29.523)",
            Some("MANDATORY_IE_MISSING"),
        )));
    };
    // `PcEvent` is `anyOf [enum, string]`, so every member must be A STRING, but
    // the particular token is not constrained. A non-string member is malformed;
    // an unrecognised string is not.
    let mut event_subs: Vec<String> = Vec::with_capacity(events.len());
    for e in events {
        match e.as_str() {
            Some(s) if !s.is_empty() => event_subs.push(s.to_string()),
            _ => {
                return Err(Box::new(send_bad_request(
                    "eventSubs members must be non-empty PcEvent strings",
                    Some("MANDATORY_IE_INCORRECT"),
                )))
            }
        }
    }
    // Schema: minItems 1.
    if event_subs.is_empty() {
        return Err(Box::new(send_bad_request(
            "eventSubs must contain at least one PcEvent (minItems: 1)",
            Some("MANDATORY_IE_INCORRECT"),
        )));
    }

    // Refuse only when NOTHING requested can ever be reported. 400 with a cause
    // naming the events follows the precedent this repo already set for a
    // spec-valid input the NF cannot evaluate (the SubscrCond gate in #68),
    // rather than inventing a new answer: TS 29.523 defines no per-item failure
    // report on this resource, so there is nowhere conformant to say "kept, but
    // cannot serve token X".
    if PcEventSubscription::serviceable_events(&event_subs).is_empty() {
        return Err(Box::new(send_bad_request(
            &format!(
                "none of the requested events can be reported by this PCF: {}. Reportable \
                 events are: {}",
                event_subs.join(", "),
                crate::context::PC_EVENTS_WITH_PRODUCERS.join(", ")
            ),
            Some("EVENT_NOT_SUPPORTED"),
        )));
    }

    // What is agreed, not what the consumer offered (TS 29.500 §6.6.2).
    let mut in_the_answer = false;
    if let Some(offered) = doc.get("suppFeat") {
        let agreed = crate::app::negotiate_features(offered.as_str(), FEATURE_ERIR);
        in_the_answer = agreed != "0";
        doc["suppFeat"] = agreed.into();
    }
    if let Some(members) = doc.as_object_mut() {
        // Only in an answer of the PCF.
        members.remove("eventNotifs");
    }
    let mut sub = PcEventSubscription {
        id: 0,
        subscription_id: String::new(),
        notif_uri,
        notif_id,
        event_subs,
        filter_dnns: Vec::new(),
        filter_snssais: Vec::new(),
        snssai_dnns: Vec::new(),
        group_id: None,
        max_report_nbr: None,
        report_count: 0,
        expiry: None,
        period: None,
        period_start: 0,
        sampling: None,
        raw: serde_json::Value::Null,
        owner: None,
    };
    let immediate = read_options(&doc, &mut sub)?;
    sub.raw = doc;
    Ok(ParsedSubsc {
        sub,
        immediate,
        in_the_answer,
    })
}

/// The first report of a subscription with `immRep` (TS 29.523 §4.2.2.2): the current values.
/// In the answer, which is returned, when ERIR is agreed, else in a notification of its own.
/// Nothing is sent when there are none.
fn answer_with_first_report(
    sub: &PcEventSubscription,
    immediate: bool,
    in_the_answer: bool,
) -> serde_json::Value {
    let mut answer = sub.raw.clone();
    let values = if immediate {
        current_values(sub)
    } else {
        Vec::new()
    };
    if values.is_empty() {
        return answer;
    }
    if in_the_answer {
        let claimed = pcf_self()
            .read()
            .is_ok_and(|context| context.event_sub_claim_report(sub.id));
        if claimed {
            answer["eventNotifs"] = values.into();
        }
    } else {
        crate::event_queue::report(sub, values);
    }
    answer
}

/// The current values of the events of `sub`, for the UEs and sessions that it is about.
fn current_values(sub: &PcEventSubscription) -> Vec<serde_json::Value> {
    let (sessions, associations) = {
        let ctx = pcf_self();
        let Ok(context) = ctx.read() else {
            return Vec::new();
        };
        let asked = |event: &str| sub.event_subs.iter().any(|e| e == event);
        let sessions = match asked("AC_TY_CH") {
            true => context.sess_find_all(|s| s.access_type.is_some()),
            false => Vec::new(),
        };
        let associations = match asked("PLMN_CH") {
            true => context.ue_am_all(),
            false => Vec::new(),
        };
        (sessions, associations)
    };
    let access = sessions.iter().filter_map(access_type_of);
    let plmns = associations.iter().map(serving_plmn_of);
    let plmns = plmns.filter(|(_, extra)| extra["plmnId"]["mcc"] != "");
    (access.map(|v| ("AC_TY_CH", v)))
        .chain(plmns.map(|v| ("PLMN_CH", v)))
        .filter(|(_, (subject, _))| sub.admits(subject))
        .map(|(event, (_, extra))| event_notification(event, extra))
        .collect()
}

/// The access type of a session: who it is about, and the members of a
/// `PcEventNotification`. `None` when it is not known.
pub(crate) fn access_type_of(sess: &PcfSess) -> Option<(EventSubject, serde_json::Value)> {
    let access = match sess.access_type? {
        crate::context::AccessType::ThreeGppAccess => "3GPP_ACCESS",
        crate::context::AccessType::NonThreeGppAccess => "NON_3GPP_ACCESS",
    };
    let ue = pcf_self()
        .read()
        .ok()
        .and_then(|context| context.ue_sm_find_by_id(sess.pcf_ue_sm_id));
    let mut extra = serde_json::json!({ "accType": access });
    let mut put = |name: &str, value: Option<serde_json::Value>| {
        if let Some(value) = value {
            extra[name] = value;
        }
    };
    put("ratType", sess.rat_type.clone().map(Into::into));
    put("supi", ue.as_ref().map(|ue| ue.supi.clone().into()));
    put(
        "gpsi",
        ue.as_ref().and_then(|ue| ue.gpsi.clone()).map(Into::into),
    );
    if let Some(dnn) = &sess.dnn {
        let mut snssai = serde_json::json!({ "sst": sess.s_nssai.sst });
        if let Some(sd) = sess.s_nssai.sd {
            snssai["sd"] = format!("{sd:06X}").into();
        }
        let mut info = serde_json::json!({ "dnn": dnn, "snssai": snssai });
        if let Some(ip) = &sess.ipv4addr_string {
            info["ueIpv4"] = ip.clone().into();
        }
        if let Some(prefix) = &sess.ipv6prefix_string {
            info["ueIpv6"] = prefix.clone().into();
        }
        put("pduSessionInfo", Some(info));
    }
    let subject = EventSubject {
        supi: ue.map(|ue| ue.supi),
        dnn: sess.full_dnn.clone().or_else(|| sess.dnn.clone()),
        s_nssai: Some(sess.s_nssai.clone()),
    };
    Some((subject, extra))
}

/// The serving PLMN of an AM policy association, which has no PDU session.
pub(crate) fn serving_plmn_of(ue: &PcfUeAm) -> (EventSubject, serde_json::Value) {
    let plmn = &ue.guami.plmn_id;
    let mut extra = serde_json::json!({
        "supi": ue.supi,
        "plmnId": { "mcc": plmn.mcc, "mnc": plmn.mnc },
    });
    if let Some(gpsi) = &ue.gpsi {
        extra["gpsi"] = gpsi.clone().into();
    }
    let subject = EventSubject {
        supi: Some(ue.supi.clone()),
        ..Default::default()
    };
    (subject, extra)
}

/// End the subscriptions that are over, and send the PERIODIC reports that are due.
pub(crate) fn run_timer_once() {
    let ctx = pcf_self();
    let due = match ctx.read() {
        Ok(context) => {
            let gone = context.event_subs_sweep();
            if gone > 0 {
                log::info!("Npcf_EventExposure: {gone} subscription(s) ended");
            }
            context.event_subs_periodic_due()
        }
        Err(_) => return,
    };
    for sub in due {
        // A consumer that is slower than its period misses one; what it gets is current.
        if crate::event_queue::is_sending(&sub.subscription_id) {
            log::debug!(
                "PcEvent subscription {}: a period skipped",
                sub.subscription_id
            );
            continue;
        }
        let values = current_values(&sub);
        if !values.is_empty() {
            crate::event_queue::report(&sub, values);
        }
    }
}

/// `run_timer_once` each second, the unit of `repPeriod`.
pub fn spawn_timer() -> tokio::task::JoinHandle<()> {
    tokio::spawn(async {
        let mut timer = tokio::time::interval(std::time::Duration::from_secs(1));
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            timer.tick().await;
            run_timer_once();
        }
    })
}

/// `POST /npcf-eventexposure/v1/subscriptions` — create an Individual Policy
/// Control Events Subscription. 201 with a `Location` header (TS 29.523 §4.2).
pub async fn handle_create(request: &SbiRequest) -> SbiResponse {
    // #1865: bound to the consumer's verified identity, decided before anything
    // is parsed or stored.
    let owner = match owner_binding::owner_for_new_resource(request, "EventExposure Subscribe") {
        Ok(owner) => owner,
        Err(refused) => return *refused,
    };
    let Some(body) = &request.http.content else {
        return send_bad_request("Missing request body", Some("MISSING_BODY"));
    };
    let parsed = match parse_subsc(body) {
        Ok(p) => p,
        Err(resp) => return *resp,
    };

    let ctx = pcf_self();
    let Ok(context) = ctx.read() else {
        return SbiResponse::with_status(500);
    };
    let sub = context.event_sub_add(PcEventSubscription {
        owner,
        ..parsed.sub
    });
    drop(context);

    log::info!(
        "Npcf_EventExposure subscription created (id={}, notifId={}, events={:?})",
        sub.subscription_id,
        sub.notif_id,
        sub.event_subs
    );

    let answer = answer_with_first_report(&sub, parsed.immediate, parsed.in_the_answer);
    let location = format!("{SUBSCRIPTIONS_BASE}/{}", sub.subscription_id);
    SbiResponse::with_status(201)
        .with_json_body(&answer)
        .unwrap_or_else(|_| SbiResponse::with_status(201))
        .with_header("Location", crate::sbi_path::pcf_resource_uri(&location))
}

/// `GET /npcf-eventexposure/v1/subscriptions/{subscriptionId}`, by its owner
/// only (#1865).
pub async fn handle_get(sub_id: &str, request: &SbiRequest) -> SbiResponse {
    let ctx = pcf_self();
    let sub = ctx
        .read()
        .ok()
        .and_then(|c| c.event_sub_find_by_subscription_id(sub_id));
    if let Some(refused) = sub.as_ref().and_then(|s| {
        owner_binding::refuse_non_owner(s.owner.as_deref(), request, "EventExposure Get")
    }) {
        return refused;
    }
    match sub {
        // Echoed verbatim: the resource is what the consumer sent, including
        // members this build does not interpret.
        Some(sub) => SbiResponse::with_status(200)
            .with_json_body(&sub.raw)
            .unwrap_or_else(|_| SbiResponse::with_status(500)),
        None => send_not_found(
            &format!("Policy control events subscription {sub_id} not found"),
            Some("SUBSCRIPTION_NOT_FOUND"),
        ),
    }
}

/// `PUT /npcf-eventexposure/v1/subscriptions/{subscriptionId}` — full
/// replacement of the subscription, answering 200 with the updated resource.
///
/// The pool id and `subscriptionId` are preserved so the resource URI stays
/// valid; so is the number of reports sent, unless the limit changes, because a PUT
/// modifies the subscription rather than starting a new one.
pub async fn handle_update(sub_id: &str, request: &SbiRequest) -> SbiResponse {
    let ctx = pcf_self();
    let existing = ctx
        .read()
        .ok()
        .and_then(|c| c.event_sub_find_by_subscription_id(sub_id));
    let Some(existing) = existing else {
        return send_not_found(
            &format!("Policy control events subscription {sub_id} not found"),
            Some("SUBSCRIPTION_NOT_FOUND"),
        );
    };
    // #1865: only the consumer that subscribed may replace it, checked before the
    // body is read.
    if let Some(refused) =
        owner_binding::refuse_non_owner(existing.owner.as_deref(), request, "EventExposure Modify")
    {
        return refused;
    }
    let Some(body) = &request.http.content else {
        return send_bad_request("Missing request body", Some("MISSING_BODY"));
    };

    let parsed = match parse_subsc(body) {
        Ok(p) => p,
        Err(resp) => return *resp,
    };

    let updated = PcEventSubscription {
        id: existing.id,
        subscription_id: existing.subscription_id.clone(),
        // The same limit still counts from the first report; another one starts anew.
        report_count: match parsed.sub.max_report_nbr == existing.max_report_nbr {
            true => existing.report_count,
            false => 0,
        },
        // A replacement keeps its creator: a PUT is not a transfer.
        owner: existing.owner.clone(),
        ..parsed.sub
    };

    let Ok(context) = ctx.read() else {
        return SbiResponse::with_status(500);
    };
    if !context.event_sub_update(&updated) {
        return SbiResponse::with_status(500);
    }
    drop(context);

    log::info!(
        "Npcf_EventExposure subscription {} updated (events={:?})",
        updated.subscription_id,
        updated.event_subs
    );
    let answer = answer_with_first_report(&updated, parsed.immediate, parsed.in_the_answer);
    SbiResponse::with_status(200)
        .with_json_body(&answer)
        .unwrap_or_else(|_| SbiResponse::with_status(500))
}

/// `DELETE /npcf-eventexposure/v1/subscriptions/{subscriptionId}` — 204, by the
/// consumer that subscribed only (#1865): another gets 403 and it stays.
pub async fn handle_delete(sub_id: &str, request: &SbiRequest) -> SbiResponse {
    let ctx = pcf_self();
    let existing = ctx
        .read()
        .ok()
        .and_then(|c| c.event_sub_find_by_subscription_id(sub_id));
    if let Some(refused) = existing.and_then(|s| {
        owner_binding::refuse_non_owner(s.owner.as_deref(), request, "EventExposure Unsubscribe")
    }) {
        return refused;
    }
    let removed = ctx.read().ok().and_then(|c| c.event_sub_remove(sub_id));
    match removed {
        Some(sub) => {
            crate::event_queue::forget(sub_id);
            log::info!(
                "Npcf_EventExposure subscription {} deleted",
                sub.subscription_id
            );
            SbiResponse::with_status(204)
        }
        None => send_not_found(
            &format!("Policy control events subscription {sub_id} not found"),
            Some("SUBSCRIPTION_NOT_FOUND"),
        ),
    }
}

/// Route an `npcf-eventexposure` request.
///
/// `parts` is the path with the leading '/' trimmed and split on '/', matching
/// what `pcf_sbi_request_handler` builds: `parts[0]` is the service name,
/// `parts[1]` the version, `parts[2]` the resource and `parts[3]` the
/// `{subscriptionId}`. So the collection is length 3 and the individual
/// resource length 4.
pub async fn route(parts: &[&str], method: &str, uri: &str, request: &SbiRequest) -> SbiResponse {
    match (parts.get(2), parts.len(), method) {
        (Some(&"subscriptions"), 3, "POST") => handle_create(request).await,
        (Some(&"subscriptions"), 4, "GET") => handle_get(parts[3], request).await,
        (Some(&"subscriptions"), 4, "PUT") => handle_update(parts[3], request).await,
        (Some(&"subscriptions"), 4, "DELETE") => handle_delete(parts[3], request).await,
        // A known resource reached with the wrong method answers 405 WITH an
        // Allow header, which is what #229 established for the Nudm surface;
        // anything else is a resource this service does not have.
        (Some(&"subscriptions"), 3, _) => {
            send_method_not_allowed_with_allow(method, uri, &["POST"])
        }
        (Some(&"subscriptions"), 4, _) => {
            send_method_not_allowed_with_allow(method, uri, &["GET", "PUT", "DELETE"])
        }
        _ => nextgcore_sbi::server::send_resource_uri_not_found(uri),
    }
}

/// Build a `PcEventNotification` (TS 29.523 §5.6.2.8).
///
/// `extra` carries the event-specific members — for example `accType`/`ratType` for
/// `AC_TY_CH`, or `plmnId` for `PLMN_CH`. Only `event` and `timeStamp` are mandatory, and
/// nothing is invented: a member the caller does not hold is simply absent.
pub fn event_notification(event: &str, extra: serde_json::Value) -> serde_json::Value {
    let mut notif = serde_json::json!({
        "event": event,
        "timeStamp": epoch_to_rfc3339(now_secs()),
    });
    if let (Some(obj), Some(add)) = (notif.as_object_mut(), extra.as_object()) {
        for (k, v) in add {
            obj.insert(k.clone(), v.clone());
        }
    }
    notif
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_to_rfc3339_matches_known_instants() {
        assert_eq!(epoch_to_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(epoch_to_rfc3339(946_684_800), "2000-01-01T00:00:00Z");
        // A leap day, which the civil_from_days conversion has to get right.
        assert_eq!(epoch_to_rfc3339(1_583_020_800), "2020-03-01T00:00:00Z");
    }

    #[test]
    fn event_notification_carries_only_what_it_is_given() {
        let n = event_notification("PLMN_CH", serde_json::json!({}));
        assert_eq!(n["event"], "PLMN_CH");
        assert!(n["timeStamp"].is_string());
        // Nothing fabricated: only the two mandatory members are present.
        let obj = n.as_object().expect("object");
        assert_eq!(
            obj.len(),
            2,
            "an absent member must be omitted, never placeheld: {obj:?}"
        );

        let n = event_notification(
            "AC_TY_CH",
            serde_json::json!({"accType": "NON_3GPP_ACCESS"}),
        );
        assert_eq!(n["accType"], "NON_3GPP_ACCESS");
    }

    #[test]
    fn serviceable_events_keeps_only_tokens_with_producers() {
        let requested: Vec<String> = ["PLMN_CH", "SAC_CH", "AC_TY_CH", "SOME_FUTURE_EVENT"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let ok = PcEventSubscription::serviceable_events(&requested);
        assert_eq!(ok, vec!["PLMN_CH".to_string(), "AC_TY_CH".to_string()]);
    }
}
