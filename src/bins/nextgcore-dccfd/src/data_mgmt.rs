//! `Ndccf_DataManagement` (TS 29.574 §5.1): the two kinds of subscription, their
//! notifications, and what a subscription covers (#112, #3279).
//!
//! The names are those of `TS29574_Ndccf_DataManagement.yaml` (Rel-20, not vendored in
//! this tree). An analytics and a data subscription differ in the names of their
//! attributes and notifications only, so one type serves both.

use std::collections::BTreeSet;

use nextgcore_sbi::callback::{CallbackUri, CallbackUriRefused};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

/// The collection a subscription is in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Collection {
    /// `NdccfAnalyticsSubscription`, collected from an NWDAF.
    #[default]
    Analytics,
    /// `NdccfDataSubscription`, collected from another NF.
    Data,
}

impl Collection {
    /// What a notification to a subscriber of the collection is.
    pub fn callback(self) -> nextgcore_sbi::callback::Callback {
        use nextgcore_sbi::callback::Callback;
        match self {
            Self::Analytics => Callback::NDCCF_ANALYTICS,
            Self::Data => Callback::NDCCF_DATA,
        }
    }

    pub fn segment(self) -> &'static str {
        match self {
            Self::Analytics => "analytics-subscriptions",
            Self::Data => "data-subscriptions",
        }
    }

    /// The resource path of the collection.
    pub fn path(self) -> String {
        format!("/ndccf-datamanagement/v1/{}", self.segment())
    }

    /// The names of the mandatory attributes: subscription, URI, correlation ID.
    pub fn names(self) -> [&'static str; 3] {
        match self {
            Self::Analytics => ["anaSub", "anaNotifUri", "anaNotifCorrId"],
            Self::Data => ["dataSub", "dataNotifUri", "dataNotifCorrId"],
        }
    }
}

/// The features of TS 29.574 Table 5.1.8-1 that this DCCF has.
const USER_CONSENT: u32 = 1;
const TERMINATION_CAUSE: u32 = 4;
const SUBSCRIPTION_TRANSFER: u32 = 7;

/// The attributes both kinds of subscription have and this DCCF keeps.
const COMMON_ATTRIBUTES: &[&str] = &[
    "targetNfId",
    "targetNfSetId",
    "timePeriod",
    "dataCollectPurposes",
    "checkedConsentInd",
];

/// Attributes that ask for something this DCCF does not do (#2905). `ardfSetId` is how
/// TS 29.574 spells it.
const NOT_SUPPORTED: &[&str] = &[
    "formatInstruct",
    "procInstructs",
    "notifEndpoints",
    "adrfId",
    "ardfSetId",
    "adrfSetId",
    "storeHandl",
];

/// Why a subscription is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubscError {
    /// This mandatory attribute is absent or empty.
    Missing(&'static str),
    /// This mandatory attribute has the wrong type.
    Incorrect(&'static str),
    /// Nothing can be sent to this callback URI, and why.
    Callback(&'static str, CallbackUriRefused),
    /// This optional attribute cannot be used, and why.
    OptionalIncorrect(&'static str),
    /// This attribute asks for something the DCCF does not do.
    NotSupported(&'static str),
    /// The notification flag asks for muting.
    Muting,
}

/// A subscription of either kind.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DataManagementSubsc {
    pub collection: Collection,
    /// `anaSub` or `dataSub`.
    pub spec: Value,
    /// `anaNotifUri` or `dataNotifUri`.
    pub notif_uri: String,
    /// `anaNotifCorrId` or `dataNotifCorrId`, sent back in each notification.
    pub notif_corr_id: String,
    /// The NF instance the data is collected from.
    pub target_nf_id: Option<String>,
    /// Its set, as an alternative.
    pub target_nf_set_id: Option<String>,
    /// The time window the data is asked for (`TimeWindow`, TS 29.122).
    pub time_period: Option<Value>,
    /// The other attributes that are kept, as they came.
    pub others: Map<String, Value>,
    /// `suppFeat` of the request.
    pub supp_feat: Option<String>,
}

impl DataManagementSubsc {
    /// Read the body of a create or an update in `collection`.
    pub fn parse(collection: Collection, body: &Value) -> Result<Self, SubscError> {
        let given = |name: &str| body.get(name).filter(|v| !v.is_null());
        let [spec_name, uri_name, corr_name] = collection.names();
        let mandatory_text = |name: &'static str| match given(name) {
            None => Err(SubscError::Missing(name)),
            Some(Value::String(text)) if text.trim().is_empty() => Err(SubscError::Missing(name)),
            Some(Value::String(text)) => Ok(text.clone()),
            Some(_) => Err(SubscError::Incorrect(name)),
        };
        let optional_text = |name: &'static str| match given(name) {
            None => Ok(None),
            Some(Value::String(text)) => Ok(Some(text.clone())),
            Some(_) => Err(SubscError::OptionalIncorrect(name)),
        };
        let spec = given(spec_name).ok_or(SubscError::Missing(spec_name))?;
        if !spec.is_object() {
            return Err(SubscError::Incorrect(spec_name));
        }
        let uri = mandatory_text(uri_name)?;
        CallbackUri::new(&uri).map_err(|why| SubscError::Callback(uri_name, why))?;
        let sub = Self {
            collection,
            spec: spec.clone(),
            notif_uri: uri,
            notif_corr_id: mandatory_text(corr_name)?,
            target_nf_id: optional_text("targetNfId")?,
            target_nf_set_id: optional_text("targetNfSetId")?,
            time_period: given("timePeriod").cloned(),
            others: COMMON_ATTRIBUTES
                .iter()
                .filter_map(|name| Some((name.to_string(), given(name)?.clone())))
                .collect(),
            supp_feat: optional_text("suppFeat")?,
        };
        if sub.target_nf_id.is_some() && sub.target_nf_set_id.is_some() {
            return Err(SubscError::OptionalIncorrect("targetNfSetId"));
        }
        if let Some(name) = NOT_SUPPORTED.iter().find(|name| given(name).is_some()) {
            return Err(SubscError::NotSupported(name));
        }
        if given("storeInd").is_some_and(|v| *v != false) {
            return Err(SubscError::NotSupported("storeInd"));
        }
        if asks_for_muting(spec) {
            return Err(SubscError::Muting);
        }
        Ok(sub)
    }

    /// The representation of the resource, with the features both sides have.
    pub fn to_json(&self) -> Value {
        let [spec_name, uri_name, corr_name] = self.collection.names();
        let mut body = self.others.clone();
        body.insert(spec_name.to_string(), self.spec.clone());
        body.insert(uri_name.to_string(), json!(self.notif_uri));
        body.insert(corr_name.to_string(), json!(self.notif_corr_id));
        if self.supp_feat.is_some() {
            let common: u32 = [USER_CONSENT, TERMINATION_CAUSE, SUBSCRIPTION_TRANSFER]
                .into_iter()
                .filter(|number| self.has_feature(*number))
                .map(|number| 1 << (number - 1))
                .sum();
            body.insert("suppFeat".to_string(), json!(format!("{common:X}")));
        }
        Value::Object(body)
    }

    /// Bring the `reports` of the source's answer to the consumer (#3320): into `answer`, the
    /// representation it gets, or as a notification with the data that is returned. The
    /// subscription of an AMF has no attribute for reports.
    pub fn add_reports(&self, answer: &mut Value, reports: Value) -> Option<Value> {
        if reports.is_null() {
            return None;
        }
        match data_specification(self).ok()?.0 {
            DataSource::Nwdaf => answer["anaSub"]["eventNotifications"] = reports,
            DataSource::Smf => answer["dataSub"]["smfDataSub"]["eventNotifs"] = reports,
            DataSource::Amf => {
                return Some(DataSource::Amf.notification(json!({ "reportList": reports })))
            }
        }
        None
    }

    /// The `reports` of the source's answer as the data of a notification, for an answer that
    /// has no place for them (#3321).
    pub fn reports_as_data(&self, reports: Value) -> Option<Value> {
        if reports.is_null() {
            return None;
        }
        let source = data_specification(self).ok()?.0;
        Some(source.notification(match source {
            DataSource::Amf => json!({ "reportList": reports }),
            DataSource::Smf => json!({ "notifId": self.notif_corr_id, "eventNotifs": reports }),
            DataSource::Nwdaf => json!({ "eventNotifications": reports }),
        }))
    }

    fn has_feature(&self, number: u32) -> bool {
        self.supp_feat
            .as_deref()
            .is_some_and(|f| nextgcore_sbi::service_list::has_feature(f, number))
    }

    /// `timePeriod` in seconds of the epoch: from, until.
    pub fn time_window(&self) -> Result<Option<(i64, i64)>, WindowError> {
        let Some(period) = self.time_period.as_ref() else {
            return Ok(None);
        };
        let at = |name: &str| {
            let text = period.get(name).and_then(|v| v.as_str());
            text.and_then(nextgcore_sbi::datetime::rfc3339_to_epoch_signed)
                .ok_or(WindowError::Incorrect)
        };
        let (start, stop) = (at("startTime")?, at("stopTime")?);
        if stop <= start {
            return Err(WindowError::Incorrect);
        }
        Ok(Some((start, stop)))
    }

    /// Check `timePeriod` of a request that came at `now`. `stored` is the subscription
    /// that it replaces: a window that keeps its start asks for no old data.
    pub fn check_window(&self, now: i64, stored: Option<&Self>) -> Result<(), WindowError> {
        let Some((start, stop)) = self.time_window()? else {
            return Ok(());
        };
        let kept = matches!(stored.map(Self::time_window), Some(Ok(Some((s, _)))) if s == start);
        if stop <= now || (start < now - WINDOW_START_TOLERANCE_SECS && !kept) {
            return Err(WindowError::Past);
        }
        Ok(())
    }

    /// Whether data of `now` is asked for.
    pub fn wants_data_of(&self, now: i64) -> bool {
        !matches!(self.time_window(), Ok(Some((start, stop))) if now < start || now >= stop)
    }

    /// The notification that brings `data` ([`DataSource::notification`]), made at `time`.
    pub fn notification(&self, time: &str, data: Value) -> Value {
        match self.collection {
            Collection::Analytics => json!({
                "anaNotifCorrId": self.notif_corr_id, "timeStamp": time, "anaNotifications": data
            }),
            Collection::Data => json!({
                "dataNotifCorrId": self.notif_corr_id, "timeStamp": time, "dataNotif": data
            }),
        }
    }

    /// The last notification of a subscription that the DCCF ends (TS 23.288 §8.2.4). Only
    /// a data notification has a cause. `revoked` are the purposes for which a user took the
    /// consent back, if that is why.
    pub fn termination(&self, time: &str, revoked: &[String]) -> Value {
        let [_, _, corr_name] = self.collection.names();
        let mut body = json!({"timeStamp": time, "terminationReq": true});
        body[corr_name] = json!(self.notif_corr_id);
        if self.collection == Collection::Data && self.has_feature(TERMINATION_CAUSE) {
            if revoked.is_empty() {
                body["termCause"] = json!("OTHER");
            } else {
                body["termCause"] = json!("USER_CONSENT_REVOKED");
                body["reUserConsentPurs"] = json!(revoked);
            }
        }
        body
    }
}

/// Whether the notification flag of `spec` is another than `ACTIVATE`. Each source has it
/// at a place of its own (`evtReq`, `options`, or the subscription itself).
fn asks_for_muting(spec: &Value) -> bool {
    [Some(spec), spec.get("evtReq"), spec.get("options")]
        .into_iter()
        .chain(["amfDataSub", "smfDataSub"].map(|name| spec.get(name)))
        .chain([spec.pointer("/amfDataSub/options")])
        .flatten()
        .filter_map(|holder| holder.get("notifFlag"))
        .any(|flag| !flag.is_null() && flag != "ACTIVATE")
}

/// The NF a subscription's data is collected from, with the names its event
/// exposure service uses (#2900). `anaSub` is an NWDAF subscription; `dataSub`
/// names its source by its one attribute (`DataSubscription`, TS 29.575).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DataSource {
    /// `Nnwdaf_EventsSubscription` (TS 29.520).
    Nwdaf,
    /// `Namf_EventExposure` (TS 29.518).
    Amf,
    /// `Nsmf_EventExposure` (TS 29.508).
    Smf,
}

/// Attributes of each source's subscription that belong to the consumer, not to
/// the data it asks for. The DCCF subscribes under its own.
const NWDAF_CONSUMER_ATTRIBUTES: &[&str] = &["notificationURI", "notifCorrId", "consNfInfo"];
const AMF_CONSUMER_ATTRIBUTES: &[&str] = &[
    "eventNotifyUri",
    "notifyCorrelationId",
    "nfId",
    "subsChangeNotifyUri",
    "subsChangeNotifyCorrelationId",
];
const SMF_CONSUMER_ATTRIBUTES: &[&str] = &[
    "notifUri",
    "notifId",
    "nfId",
    "subId",
    "altNotifIpv4Addrs",
    "altNotifIpv6Addrs",
    "altNotifFqdns",
];

impl DataSource {
    /// The service the DCCF subscribes at.
    pub fn service_name(self) -> &'static str {
        match self {
            Self::Nwdaf => "nnwdaf-eventssubscription",
            Self::Amf => "namf-evts",
            Self::Smf => "nsmf-event-exposure",
        }
    }

    /// The NF type, as the NRF spells it.
    pub fn nf_type(self) -> &'static str {
        match self {
            Self::Nwdaf => "NWDAF",
            Self::Amf => "AMF",
            Self::Smf => "SMF",
        }
    }

    fn consumer_attributes(self) -> &'static [&'static str] {
        match self {
            Self::Nwdaf => NWDAF_CONSUMER_ATTRIBUTES,
            Self::Amf => AMF_CONSUMER_ATTRIBUTES,
            Self::Smf => SMF_CONSUMER_ATTRIBUTES,
        }
    }

    /// The body of the subscribe request at the source for the data
    /// specification `spec`, with the DCCF's callback and correlation id.
    pub fn subscribe_body(
        self,
        mut spec: Value,
        notify_uri: &str,
        corr_id: &str,
        dccf_id: &str,
    ) -> Value {
        match self {
            Self::Nwdaf => {
                spec["notificationURI"] = notify_uri.into();
                spec["notifCorrId"] = corr_id.into();
                spec
            }
            Self::Amf => {
                spec["eventNotifyUri"] = notify_uri.into();
                spec["notifyCorrelationId"] = corr_id.into();
                spec["nfId"] = dccf_id.into();
                json!({ "subscription": spec })
            }
            Self::Smf => {
                spec["notifUri"] = notify_uri.into();
                spec["notifId"] = corr_id.into();
                spec["nfId"] = dccf_id.into();
                spec
            }
        }
    }

    /// The reports in this source's answer to the subscribe request, `Null` without any.
    pub fn reports_in(self, answer: &Value) -> Value {
        let name = match self {
            Self::Nwdaf => "eventNotifications",
            Self::Amf => "reportList",
            Self::Smf => "eventNotifs",
        };
        let reports = answer
            .get(name)
            .filter(|r| r.as_array().is_some_and(|r| !r.is_empty()));
        reports.cloned().unwrap_or_default()
    }

    /// A notification of this source as the consumer gets it: a
    /// `DataNotification` (TS 29.575) for NF events, the list of the
    /// `NnwdafEventsSubscriptionNotification`s for analytics.
    pub fn notification(self, body: Value) -> Value {
        match self {
            Self::Nwdaf if body.is_array() => body,
            Self::Nwdaf => json!([body]),
            Self::Amf => json!({ "amfEventNotifs": [body] }),
            Self::Smf => json!({ "smfEventNotifs": [body] }),
        }
    }
}

/// Whether the source ends the subscription `spec` without being asked: after a number of
/// reports, after one, or at a time (#3280). A consumer that joined it later would get
/// fewer reports than it asked for, or none. The attributes are looked for at any depth,
/// as an AMF event has its own.
pub fn ends_by_itself(spec: &Value) -> bool {
    const ENDS: &[&str] = &["maxReportNbr", "maxReports", "monDur", "expiry"];
    const METHODS: &[&str] = &["trigger", "notifMethod"];
    has_attribute(spec, &|name, value| {
        (ENDS.contains(&name) && !value.is_null())
            || (METHODS.contains(&name) && value == "ONE_TIME")
    })
}

/// Whether `spec` asks the source for a report at once (#3320). The source gives it with its
/// answer to the subscribe request, so a consumer that joined later would get none.
pub fn wants_report_at_once(spec: &Value) -> bool {
    has_attribute(spec, &|name, value| {
        ["immRep", "ImmeRep", "immediateFlag"].contains(&name) && value == true
    })
}

/// Whether `spec` has, at any depth, an attribute for which `is` holds.
fn has_attribute(spec: &Value, is: &dyn Fn(&str, &Value) -> bool) -> bool {
    match spec {
        Value::Object(map) => map
            .iter()
            .any(|(name, value)| is(name, value) || has_attribute(value, is)),
        Value::Array(items) => items.iter().any(|item| has_attribute(item, is)),
        _ => false,
    }
}

/// How far `timePeriod` may start in the past: the way of the request, and clocks.
const WINDOW_START_TOLERANCE_SECS: i64 = 60;

/// Why a `timePeriod` cannot be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WindowError {
    /// Not a `TimeWindow`, or it ends before it starts.
    Incorrect,
    /// It starts in the past, and there is no source of old data.
    Past,
}

/// Why no source is asked for a subscription.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceError {
    /// The DCCF does not collect from the NF this attribute stands for.
    NotSupported(String),
    /// `dataSub` does not name one source.
    Unclear,
}

/// The data source of `sub` and what is asked of it, without the attributes that
/// belong to the consumer. The error says why no source can serve it.
pub fn data_specification(sub: &DataManagementSubsc) -> Result<(DataSource, Value), SourceError> {
    let (source, spec) = match sub.collection {
        Collection::Analytics => (DataSource::Nwdaf, &sub.spec),
        Collection::Data => {
            let given = sub.spec.as_object().into_iter().flatten();
            let mut named = given.filter(|(_, v)| !v.is_null());
            let (Some((name, spec)), None) = (named.next(), named.next()) else {
                return Err(SourceError::Unclear);
            };
            match name.as_str() {
                "amfDataSub" => (DataSource::Amf, spec),
                "smfDataSub" => (DataSource::Smf, spec),
                _ => return Err(SourceError::NotSupported(name.clone())),
            }
        }
    };
    let Value::Object(mut spec) = spec.clone() else {
        return Err(SourceError::Unclear);
    };
    spec.retain(|key, _| !source.consumer_attributes().contains(&key.as_str()));
    Ok((source, Value::Object(spec)))
}

/// `value` as text that does not depend on the order of its attributes.
fn canonical(value: &Value) -> String {
    fn write(value: &Value, out: &mut String) {
        match value {
            Value::Object(map) => {
                let sorted: std::collections::BTreeMap<_, _> = map.iter().collect();
                out.push('{');
                for (key, val) in sorted {
                    out.push_str(&Value::from(key.as_str()).to_string());
                    out.push(':');
                    write(val, out);
                    out.push(',');
                }
                out.push('}');
            }
            Value::Array(items) => {
                out.push('[');
                for item in items {
                    write(item, out);
                    out.push(',');
                }
                out.push(']');
            }
            other => out.push_str(&other.to_string()),
        }
    }
    let mut out = String::new();
    write(value, &mut out);
    out
}

/// The canonical form of an analytics subscription's data specification.
pub fn analytics_specification(ana_sub: &Value) -> String {
    specification_key(&DataManagementSubsc {
        spec: ana_sub.clone(),
        ..Default::default()
    })
    .map(|(_, key)| key)
    .unwrap_or_default()
}

fn specification_key(sub: &DataManagementSubsc) -> Result<(DataSource, String), SourceError> {
    let (source, spec) = data_specification(sub)?;
    Ok((
        source,
        format!("{} {}", source.service_name(), canonical(&spec)),
    ))
}

/// What a subscription asked for: the set of event identifiers, and the target
/// it is scoped to (#112).
///
/// This is the fan-out key. The old fan-out returned *every* subscriber with a
/// non-empty URI, so a consumer that populated the non-standard `notifyUri`
/// received every other such consumer's collected data — no keying on event or
/// target at all.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionScope {
    /// Event identifiers this subscription covers. Empty means the scope could
    /// not be determined — see [`Self::matches`] for what that implies.
    pub events: BTreeSet<String>,
    /// `targetNfId` / `targetNfSetId`, when the subscription named one, else the
    /// source the DCCF chose.
    pub target: Option<String>,
    /// The NF type the data comes from. `None` when it is not one this DCCF
    /// collects from, and for a notification.
    pub source: Option<DataSource>,
    /// The whole data specification in canonical form (#2898): events, target UE,
    /// filters, thresholds and reporting. Only consumers for which it is equal
    /// share a producer subscription (TS 23.288 §5A.2). It names UEs, so it is
    /// never logged. Empty for a notification.
    pub spec: String,
    /// Set for a request that ends by itself ([`ends_by_itself`]) or wants a report at once
    /// ([`wants_report_at_once`]): no other request has
    /// this scope, so its producer subscription is its own (#3280).
    pub own: Option<String>,
}

impl SubscriptionScope {
    /// Derive the scope from a subscription.
    ///
    /// The events of an analytics subscription are at one place. Those of a data
    /// subscription are looked for by name at any depth, since each source has its own
    /// form. That can only make the scope larger for the subscription's own data.
    pub fn from_subsc(sub: &DataManagementSubsc) -> Self {
        let mut events = BTreeSet::new();
        match sub.collection {
            Collection::Analytics => events_in(&sub.spec, "eventSubscriptions", &mut events),
            Collection::Data => collect_event_strings(&sub.spec, &mut events),
        }
        let (source, spec) = specification_key(sub)
            .map(|(source, spec)| (Some(source), spec))
            .unwrap_or_default();
        Self {
            events,
            target: sub
                .target_nf_id
                .clone()
                .or_else(|| sub.target_nf_set_id.clone()),
            source,
            spec,
            own: None,
        }
    }

    /// Derive the scope of an inbound **producer notification**, so it can be
    /// matched against subscriptions.
    ///
    /// Reads `eventNotifications[].event` of each entry of an NWDAF's list, and looks for
    /// the names at any depth in a notification of another form.
    pub fn from_notification(body: &Value) -> Self {
        let mut events = BTreeSet::new();
        let entries = body
            .as_array()
            .map_or(std::slice::from_ref(body), Vec::as_slice);
        for entry in entries {
            events_in(entry, "eventNotifications", &mut events);
        }
        if events.is_empty() {
            collect_event_strings(body, &mut events);
        }
        Self {
            events,
            target: body
                .get("targetNfId")
                .or_else(|| body.get("nfInstanceId"))
                .and_then(|v| v.as_str())
                .map(str::to_string),
            source: None,
            spec: String::new(),
            own: None,
        }
    }

    /// Should a subscription with this scope receive a notification scoped
    /// `notif`?
    ///
    /// Two rules, both deliberate:
    ///
    /// * **The event sets must intersect.** A subscription whose events are
    ///   unknown (empty set) matches **nothing**. Delivering to it instead — the
    ///   old behaviour — is the cross-consumer disclosure defect; and a
    ///   scope-less subscriber is visible in the logs, which an over-broad
    ///   delivery is not.
    /// * **A target, if named on both sides, must match.** A subscription that
    ///   named no target accepts any, because it constrained nothing. A
    ///   notification that names no target is delivered to any matching event
    ///   subscription, because a producer that did not say which NF the data is
    ///   about cannot be filtered on that basis.
    pub fn matches(&self, notif: &SubscriptionScope) -> bool {
        if self.events.is_empty() || notif.events.is_empty() {
            return false;
        }
        if !self.events.iter().any(|e| notif.events.contains(e)) {
            return false;
        }
        match (&self.target, &notif.target) {
            (Some(mine), Some(theirs)) => mine == theirs,
            _ => true,
        }
    }
}

/// The `event` of each entry of the list `name` of `body`.
fn events_in(body: &Value, name: &str, out: &mut BTreeSet<String>) {
    let list = body.get(name).and_then(Value::as_array);
    for entry in list.into_iter().flatten() {
        if let Some(event) = entry.get("event").and_then(Value::as_str) {
            out.insert(event.to_string());
        }
    }
}

/// Recursively collect every string value under a key named `event`, `eventId`
/// or `type`. Bounded by [`MAX_SCOPE_DEPTH`] so a deeply nested (or
/// adversarially nested) body cannot recurse without limit.
fn collect_event_strings(value: &Value, out: &mut BTreeSet<String>) {
    fn walk(value: &Value, out: &mut BTreeSet<String>, depth: usize) {
        if depth > MAX_SCOPE_DEPTH {
            return;
        }
        match value {
            Value::Object(map) => {
                for (key, val) in map {
                    if matches!(key.as_str(), "event" | "eventId" | "type") {
                        if let Some(s) = val.as_str() {
                            out.insert(s.to_string());
                        }
                    }
                    walk(val, out, depth + 1);
                }
            }
            Value::Array(items) => {
                for item in items {
                    walk(item, out, depth + 1);
                }
            }
            _ => {}
        }
    }
    walk(value, out, 0);
}

/// Depth bound for the scope sweep. A `dataSub` is peer-supplied and this walk
/// runs on the request path, so the recursion needs a ceiling; 16 is far deeper
/// than any nesting in the TS 29.5xx models.
const MAX_SCOPE_DEPTH: usize = 16;

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(collection: Collection, body: Value) -> DataManagementSubsc {
        DataManagementSubsc::parse(collection, &body).expect("parses")
    }

    fn analytics() -> Value {
        json!({
            "anaNotifCorrId": "corr-1", "anaNotifUri": "https://consumer/cb",
            "anaSub": {"eventSubscriptions": [{"event": "SERVICE_EXPERIENCE"}, {"event": "NF_LOAD"}]}
        })
    }

    fn data() -> Value {
        json!({
            "dataNotifCorrId": "corr-1", "dataNotifUri": "https://consumer/cb",
            "dataSub": {"amfDataSub": {"eventList": [{"type": "LOCATION_REPORT"}]}}
        })
    }

    /// #3279: each kind has its own attribute names, and is given back with them.
    #[test]
    fn each_kind_of_subscription_has_its_own_names_3279() {
        for (collection, body, other) in [
            (Collection::Analytics, analytics(), data()),
            (Collection::Data, data(), analytics()),
        ] {
            let sub = parsed(collection, body.clone());
            assert_eq!(sub.notif_uri, "https://consumer/cb");
            assert_eq!(sub.notif_corr_id, "corr-1");
            assert_eq!(sub.to_json(), body);
            for name in collection.names() {
                let refused = |value: Option<Value>| {
                    let mut body = body.clone();
                    match value {
                        Some(value) => body[name] = value,
                        None => drop(body.as_object_mut().unwrap().remove(name)),
                    }
                    DataManagementSubsc::parse(collection, &body).unwrap_err()
                };
                assert_eq!(refused(None), SubscError::Missing(name));
                assert_eq!(refused(Some(Value::Null)), SubscError::Missing(name));
                assert_eq!(refused(Some(json!(5))), SubscError::Incorrect(name));
            }
            let [_, uri_name, corr_name] = collection.names();
            for name in [uri_name, corr_name] {
                let mut body = body.clone();
                body[name] = json!("  ");
                let refused = DataManagementSubsc::parse(collection, &body);
                assert_eq!(refused, Err(SubscError::Missing(name)));
            }
            assert!(DataManagementSubsc::parse(collection, &other).is_err());
        }
        // The names of Nnwdaf_DataManagement.
        let old = json!({
            "notifCorrId": "c", "notificURI": "http://x/cb", "anaSub": analytics()["anaSub"]
        });
        assert_eq!(
            DataManagementSubsc::parse(Collection::Analytics, &old),
            Err(SubscError::Missing("anaNotifUri"))
        );
    }

    /// #3279: only the features both sides have are given back.
    #[test]
    fn the_features_are_negotiated_3279() {
        for (asked, common) in [
            ("8", "8"),
            ("1FF", "49"),
            ("40", "40"),
            ("7", "1"),
            ("6", "0"),
            ("0", "0"),
        ] {
            let mut body = data();
            body["suppFeat"] = json!(asked);
            let sub = parsed(Collection::Data, body);
            assert_eq!(sub.to_json()["suppFeat"], common, "{asked}");
        }
        assert_eq!(
            parsed(Collection::Data, data()).to_json().get("suppFeat"),
            None
        );
    }

    #[test]
    fn the_target_is_an_instance_or_a_set_3279() {
        let mut body = data();
        body["targetNfSetId"] = json!("set-1");
        let scope = SubscriptionScope::from_subsc(&parsed(Collection::Data, body.clone()));
        assert_eq!(scope.target.as_deref(), Some("set-1"));
        body["targetNfId"] = json!("nf-1");
        assert_eq!(
            DataManagementSubsc::parse(Collection::Data, &body),
            Err(SubscError::OptionalIncorrect("targetNfSetId"))
        );
    }

    #[test]
    fn the_events_of_a_subscription_are_its_scope() {
        let events = |collection, body| {
            let scope = SubscriptionScope::from_subsc(&parsed(collection, body));
            scope.events.into_iter().collect::<Vec<_>>()
        };
        assert_eq!(
            events(Collection::Analytics, analytics()),
            ["NF_LOAD", "SERVICE_EXPERIENCE"]
        );
        assert_eq!(events(Collection::Data, data()), ["LOCATION_REPORT"]);
    }

    /// The keying rules: intersect on events, and an unknown scope matches
    /// nothing rather than everything.
    #[test]
    fn matching_requires_an_event_intersection() {
        let a = SubscriptionScope {
            events: ["NF_LOAD".to_string()].into_iter().collect(),
            target: None,
            ..Default::default()
        };
        let b = SubscriptionScope {
            events: ["UE_MOBILITY".to_string()].into_iter().collect(),
            target: None,
            ..Default::default()
        };
        let notif_a = SubscriptionScope {
            events: ["NF_LOAD".to_string()].into_iter().collect(),
            target: None,
            ..Default::default()
        };

        assert!(a.matches(&notif_a));
        assert!(
            !b.matches(&notif_a),
            "a consumer subscribed to a different event must not receive this"
        );

        // An unknown scope on either side matches nothing -- NOT everything,
        // which is the disclosure defect being fixed.
        let unknown = SubscriptionScope::default();
        assert!(!unknown.matches(&notif_a));
        assert!(!a.matches(&SubscriptionScope::default()));
    }

    /// A target named on both sides must agree; a side that named none does not
    /// constrain.
    #[test]
    fn matching_honours_a_target_named_on_both_sides() {
        let events: BTreeSet<String> = ["NF_LOAD".to_string()].into_iter().collect();
        let scoped = SubscriptionScope {
            events: events.clone(),
            target: Some("nf-1".into()),
            ..Default::default()
        };
        let unscoped = SubscriptionScope {
            events: events.clone(),
            target: None,
            ..Default::default()
        };

        assert!(scoped.matches(&SubscriptionScope {
            events: events.clone(),
            target: Some("nf-1".into()),
            ..Default::default()
        }));
        assert!(
            !scoped.matches(&SubscriptionScope {
                events: events.clone(),
                target: Some("nf-2".into()),
                ..Default::default()
            }),
            "data about another NF must not be delivered"
        );
        // Either side unset: no target constraint.
        assert!(scoped.matches(&unscoped));
        assert!(unscoped.matches(&scoped));
    }

    /// TS 29.520: an NWDAF sends a list of notifications.
    #[test]
    fn scope_from_a_producer_notification() {
        let one = |event: &str| {
            json!({
                "subscriptionId": "prod-sub-1",
                "eventNotifications": [{"event": event, "type": "x"}]
            })
        };
        let events = |body: Value| {
            let scope = SubscriptionScope::from_notification(&body);
            scope.events.into_iter().collect::<Vec<_>>()
        };
        assert_eq!(events(one("NF_LOAD")), ["NF_LOAD"]);
        assert_eq!(
            events(json!([one("NF_LOAD"), one("UE_MOBILITY")])),
            ["NF_LOAD", "UE_MOBILITY"]
        );
        assert_eq!(
            events(json!({"reportList": [{"type": "LOCATION_REPORT"}]})),
            ["LOCATION_REPORT"]
        );
    }

    /// #3279: the notifications of TS 29.574 Tables 5.1.6.2.4-1 and 5.1.6.2.5-1.
    #[test]
    fn each_kind_has_its_own_notification_3279() {
        const TIME: &str = "2026-01-01T00:00:00Z";
        let notification = json!({"subscriptionId": "s", "eventNotifications": []});
        let sub = parsed(Collection::Analytics, analytics());
        let want = json!({
            "anaNotifCorrId": "corr-1", "timeStamp": TIME, "anaNotifications": [notification]
        });
        for sent in [notification.clone(), json!([notification])] {
            let data = DataSource::Nwdaf.notification(sent);
            assert_eq!(sub.notification(TIME, data), want);
        }
        assert_eq!(
            sub.termination(TIME, &[]),
            json!({"anaNotifCorrId": "corr-1", "timeStamp": TIME, "terminationReq": true})
        );

        let report = json!({"reportList": []});
        let mut sub = parsed(Collection::Data, data());
        assert_eq!(
            sub.notification(TIME, DataSource::Amf.notification(report.clone())),
            json!({
                "dataNotifCorrId": "corr-1", "timeStamp": TIME,
                "dataNotif": {"amfEventNotifs": [report]}
            })
        );
        let mut ended =
            json!({"dataNotifCorrId": "corr-1", "timeStamp": TIME, "terminationReq": true});
        assert_eq!(sub.termination(TIME, &[]), ended);
        sub.supp_feat = Some("8".to_string());
        ended["termCause"] = json!("OTHER");
        assert_eq!(sub.termination(TIME, &[]), ended, "with the feature only");
    }

    /// The scope sweep terminates on a deeply nested body rather than recursing
    /// without bound: `dataSub` is peer-supplied on the request path.
    #[test]
    fn the_scope_sweep_is_depth_bounded() {
        // Nest well past the ceiling.
        let mut body = json!({"event": "DEEP"});
        for _ in 0..(MAX_SCOPE_DEPTH * 3) {
            body = json!({"nested": body});
        }
        let mut out = BTreeSet::new();
        collect_event_strings(&body, &mut out);
        // It returns (does not hang or overflow) and does not see past the bound.
        assert!(
            out.is_empty(),
            "the sweep must stop at the depth ceiling, got {out:?}"
        );

        // ...while a shallow event is still found.
        let mut out = BTreeSet::new();
        collect_event_strings(&json!({"a": {"event": "SHALLOW"}}), &mut out);
        assert!(out.contains("SHALLOW"));
    }
}
