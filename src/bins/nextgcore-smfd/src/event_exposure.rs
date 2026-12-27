//! `Nsmf_EventExposure` (TS 29.508), issue #79.
//!
//! # What this replaces
//!
//! A facade. `POST /nsmf-event-exposure/v1/subscriptions` ignored the request body,
//! returned `{"subscriptionId": <uuid>}` — which is not a schema in TS 29.508 —
//! persisted nothing, and never notified; `DELETE` answered `204` for any id
//! including one that never existed; there was no `GET` or `PUT` at all. So a
//! consumer (NEF/AF, NWDAF, CHF) received an id that referenced nothing and then
//! waited for notifications that could not arrive.
//!
//! # The resource model
//!
//! TS 29.508 §4.2.2: an event subscription is a **persisted resource**. `POST
//! /subscriptions` creates it and answers `201` + `Location` + the created
//! `NsmfEventExposure` document; `/subscriptions/{subId}` supports `GET` (200),
//! `PUT` (200) and `DELETE` (204), each `404` for an unknown id.
//!
//! # Notification
//!
//! §4.2.3.2: on a matching occurrence the SMF sends an
//! `NsmfEventExposureNotification` to `notifUri`, carrying the subscription's own
//! `notifId` so the consumer can correlate it with the subscription it made.
//!
//! Which events are emitted: `PDU_SES_EST` and `PDU_SES_REL`, the two occurrences
//! the live establishment and release paths reach, and `QOS_MON` (#1390, the
//! `qos_mon` module) for a consumer that negotiated the QoSMonitoring feature
//! ([`feature`]). The other values in `SmfEvent` name occurrences this SMF does
//! not detect (`UP_PATH_CH`, `DISPERSION`, …); subscribing to one is accepted and
//! stored — refusing it would reject a conformant request — and it simply never
//! fires, as does `QOS_MON` without QoSMonitoring. That is stated here rather than
//! left for a consumer to infer from silence.
//!
//! # Reporting options (#2719)
//!
//! `expiry` ends the subscription, `ONE_TIME` ends it after one report and
//! `maxReportNbr` after that many. `ImmeRep` true reports the sessions established now
//! (`PDU_SES_EST`; the other events have no current value). `sampRatio` picks a fixed
//! random part of the UEs. The number of subscriptions is limited, in total and per
//! consumer.
//!
//! Two features are not negotiated: EneNA, which `partitionCriteria` needs, and ERIR,
//! with which the answer to the subscription may carry the immediate report
//! (`eventNotifs`). Without ERIR that report is a notification (§4.2.3.2).
//!
//! Notifications are queued and sent off the request path ([`crate::event_delivery`]).

use std::collections::HashMap;
use std::sync::RwLock;

use serde_json::Value;

use crate::event_delivery;

/// The `SmfEvent` values this SMF actually detects and reports (TS 29.508).
///
/// Named constants rather than string literals at the call sites: a typo in one
/// place would produce a subscription that matches and a notification that does
/// not, and the two are twenty lines apart in different files.
pub mod event {
    /// PDU session establishment.
    pub const PDU_SES_EST: &str = "PDU_SES_EST";
    /// PDU session release.
    pub const PDU_SES_REL: &str = "PDU_SES_REL";
    /// QoS monitoring (#1390): the per QoS flow packet delays the UPF measures
    /// and reports over N4 (TS 29.244 §5.24.4.3), §4.2.3.2 item 12.
    pub const QOS_MON: &str = "QOS_MON";
}

/// The optional features of the Nsmf_EventExposure API this SMF supports (TS
/// 29.508 Table 5.8-1), as SupportedFeatures bits (TS 29.571 §5.2.2: feature
/// n is bit n-1). Negotiated per TS 29.500 §6.6.2 (#1390 review m7).
pub mod feature {
    /// Feature 3, PduSessionStatus (#2734): the DNN, the type and the addresses of the
    /// session with `PDU_SES_EST` and `PDU_SES_REL` (§4.2.2.2 items 6 and 13).
    pub const PDU_SESSION_STATUS: u64 = 1 << 2;
    /// Feature 5, QoSMonitoring: the QOS_MON event's `ulDelays` / `dlDelays` /
    /// `rtDelays` (§4.2.3.2 item 12; Table 5.8-1 NOTE 3: negotiable explicitly
    /// in the Subscribe).
    pub const QOS_MONITORING: u64 = 1 << 4;
    /// Feature 20, PacketDelayFailureReport: `pdmf` (item 12d). It requires
    /// QoSMonitoring.
    pub const PACKET_DELAY_FAILURE_REPORT: u64 = 1 << 19;
    /// Every optional feature this SMF implements.
    pub const SUPPORTED: u64 = PDU_SESSION_STATUS | QOS_MONITORING | PACKET_DELAY_FAILURE_REPORT;

    /// The features both sides support: the consumer's `supportedFeatures`
    /// (hex) intersected with [`SUPPORTED`]. Absent or unreadable: none (TS
    /// 29.500 §6.6.2). PacketDelayFailureReport without QoSMonitoring is
    /// dropped, as Table 5.8-1 makes the one require the other.
    pub fn negotiate(consumer_hex: Option<&str>) -> u64 {
        let consumer = consumer_hex
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|s| {
                // A SupportedFeatures string may be longer than 16 hex digits:
                // only the low 64 features matter here.
                let tail = &s[s.len().saturating_sub(16)..];
                u64::from_str_radix(tail, 16).ok()
            })
            .unwrap_or(0);
        let mut n = consumer & SUPPORTED;
        if n & QOS_MONITORING == 0 {
            n &= !PACKET_DELAY_FAILURE_REPORT;
        }
        n
    }

    /// `features` as a SupportedFeatures string (TS 29.571 §5.2.2).
    pub fn to_hex(features: u64) -> String {
        format!("{features:x}")
    }
}

/// A stored subscription: the parsed document plus the id this SMF assigned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventSubscription {
    /// The SMF-assigned resource id (the `{subId}` path segment).
    pub id: String,
    /// Consumer-assigned notification correlation id (`notifId`, **required**).
    pub notif_id: String,
    /// Where notifications go (`notifUri`, **required**).
    pub notif_uri: String,
    /// The subscribed event names, from `eventSubs[].event` (**required**, minItems 1).
    pub events: Vec<String>,
    /// SUPI filter, when the subscription is scoped to one UE.
    pub supi: Option<String>,
    /// GPSI filter, when the subscription names its UE by GPSI.
    pub gpsi: Option<String>,
    /// The group it is about (`groupId`, #3211).
    pub group: Option<String>,
    /// PDU session id filter, when scoped to one session.
    pub pdu_session_id: Option<u8>,
    /// DNN filter.
    pub dnn: Option<String>,
    /// S-NSSAI filter: SST and SD.
    pub snssai: Option<(u8, Option<String>)>,
    /// The optional features negotiated with the consumer ([`feature`]); 0 when
    /// its document carried no `supportedFeatures`.
    pub features: u64,
    /// When the subscription ends (`expiry`, seconds since the epoch).
    pub expiry: Option<u64>,
    /// How many reports it makes at most: `maxReportNbr`, 1 for `ONE_TIME`.
    pub max_reports: Option<u64>,
    /// The reports made so far.
    pub reports: u64,
    /// Those of a subscription to a group, for each event and member (SUPI): "The count of
    /// number of reports is per UE and per Event Type granularity" (TS 23.502 §4.15.1).
    /// Empty without `max_reports`.
    pub member_reports: HashMap<&'static str, HashMap<String, u64>>,
    /// `ImmeRep`: report what is there when the subscription is made.
    pub immediate: bool,
    /// `sampRatio`, in percent (1 to 100).
    pub sampling: Option<u8>,
    /// The document as received, so `GET` returns what was stored rather than a
    /// re-serialisation of the subset this SMF models. A consumer that sent
    /// `sampRatio` or `partitionCriteria` gets them back.
    pub document: Value,
    /// #1865: the verified NF Instance ID of the consumer that subscribed
    /// (`nextgcore_sbi::owner_binding`), the only one that may read, replace or
    /// remove it. `None` when it subscribed with no verified identity (`dev`).
    pub owner: Option<String>,
}

/// The PDU session an event is about, as far as a subscription can select it.
#[derive(Debug, Clone, Copy)]
pub struct EventSession<'a> {
    /// The UE, as in [`crate::context::PolicyBinding::supi`].
    pub supi: &'a str,
    pub gpsi: Option<&'a str>,
    /// The groups the UE is in.
    pub groups: &'a [String],
    pub psi: u8,
    pub dnn: &'a str,
    pub sst: u8,
    pub sd: Option<&'a str>,
    /// A [`crate::policy::pdu_session_type`]
    pub session_type: u8,
    /// 0.0.0.0 without an IPv4 address
    pub ipv4: [u8; 4],
    /// The /64 of the UE
    pub ipv6: Option<std::net::Ipv6Addr>,
}

impl<'a> From<&'a crate::context::PolicyBinding> for EventSession<'a> {
    fn from(b: &'a crate::context::PolicyBinding) -> Self {
        Self {
            supi: &b.supi,
            gpsi: b.gpsi.as_deref(),
            groups: &b.group_ids,
            psi: b.psi,
            dnn: &b.dnn,
            sst: b.sst,
            sd: b.sd.as_deref(),
            session_type: b.pdu_session_type,
            ipv4: b.ue_ip,
            ipv6: b.ue_ipv6,
        }
    }
}

/// The Network Identifier of a DNN and, with its leading dot, the Operator Identifier (TS
/// 23.003 §9A), if it has one.
pub(crate) fn split_dnn(dnn: &str) -> (&str, Option<&str>) {
    // ".mnc<3 digits>.mcc<3 digits>.gprs"
    const LEN: usize = ".mnc001.mcc001.gprs".len();
    let operator = dnn
        .len()
        .checked_sub(LEN)
        .filter(|at| *at > 0)
        .and_then(|at| Some((dnn.get(..at)?, dnn.get(at..)?)))
        .filter(|(_, oi)| {
            oi.bytes()
                .zip(".mnc000.mcc000.gprs".bytes())
                .all(|(c, want)| match want {
                    b'0' => c.is_ascii_digit(),
                    _ => c.eq_ignore_ascii_case(&want),
                })
        });
    match operator {
        Some((ni, oi)) => (ni, Some(oi)),
        None => (dnn, None),
    }
}

/// Whether two DNNs name the same data network, ignoring case. A DNN may be the full
/// one or its Network Identifier only (TS 29.571 `Dnn`): the Operator Identifiers
/// (TS 23.003 §9A) are compared when both have one.
pub(crate) fn same_dnn(a: &str, b: &str) -> bool {
    let ((a_ni, a_oi), (b_ni, b_oi)) = (split_dnn(a), split_dnn(b));
    a_ni.eq_ignore_ascii_case(b_ni)
        && match (a_oi, b_oi) {
            (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
            _ => true,
        }
}

/// Whether two SDs are the same. "FFFFFF" is the value of a slice without one (TS
/// 23.003 §28.4.2).
fn same_sd(a: Option<&str>, b: Option<&str>) -> bool {
    let norm = |sd: Option<&str>| {
        sd.map(str::to_ascii_lowercase)
            .filter(|sd| sd.as_str() != "ffffff")
    };
    norm(a) == norm(b)
}

impl EventSubscription {
    /// Does an occurrence of `event` on `session` match this subscription?
    ///
    /// Every filter the subscription has must match (TS 29.508 Table 5.6.2.2-1). It
    /// names a UE or a group or has `anyUeInd` true: [`parse_subscription`] refuses the rest.
    /// A member of a group that has had all its reports of `event` does not match any more.
    pub fn matches(&self, event: &str, session: &EventSession<'_>) -> bool {
        self.events.iter().any(|e| e == event)
            && self.supi.as_deref().is_none_or(|w| w == session.supi)
            && self.gpsi.as_deref().is_none_or(|w| Some(w) == session.gpsi)
            && self
                .group
                .as_deref()
                .is_none_or(|w| session.groups.iter().any(|g| g.eq_ignore_ascii_case(w)))
            && self.pdu_session_id.is_none_or(|w| w == session.psi)
            && self.dnn.as_deref().is_none_or(|w| same_dnn(w, session.dnn))
            && self
                .snssai
                .as_ref()
                .is_none_or(|(sst, sd)| *sst == session.sst && same_sd(sd.as_deref(), session.sd))
            && self.sampled(session.supi)
            && self.has_reports_left(event, session.supi)
    }

    /// Whether the UE may still have a report of `event`. The maximum of a subscription to a
    /// group is that of each member; any other subscription ends with its last report.
    fn has_reports_left(&self, event: &str, ue: &str) -> bool {
        let made = || self.member_reports.get(event)?.get(ue);
        self.max_reports
            .is_none_or(|max| made().is_none_or(|made| *made < max))
    }

    /// Whether the UE is in the part `sampRatio` selects. The choice depends on the
    /// subscription and the UE only, so it holds for all events of the UE. A
    /// subscription to one UE has nothing to select from.
    fn sampled(&self, supi: &str) -> bool {
        use std::hash::{Hash, Hasher};
        let Some(ratio) = self
            .sampling
            .filter(|_| self.supi.is_none() && self.gpsi.is_none())
        else {
            return true;
        };
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        (&self.id, supi).hash(&mut hasher);
        hasher.finish() % 100 < u64::from(ratio)
    }

    /// Whether the subscription still holds at `now`.
    fn live(&self, now: u64) -> bool {
        self.expiry.is_none_or(|at| now < at)
    }

    /// Whether `other` is about the same UEs and sessions.
    pub fn same_target(&self, other: &Self) -> bool {
        (
            &self.supi,
            &self.gpsi,
            self.group.as_deref().map(str::to_ascii_lowercase),
            self.pdu_session_id,
            &self.dnn,
            &self.snssai,
        ) == (
            &other.supi,
            &other.gpsi,
            other.group.as_deref().map(str::to_ascii_lowercase),
            other.pdu_session_id,
            &other.dnn,
            &other.snssai,
        )
    }

    /// Whether the consumer negotiated `f` ([`feature`]).
    pub fn supports(&self, f: u64) -> bool {
        self.features & f == f
    }
}

/// The subscription store.
///
/// Process-global and memory-only, like the other subscription stores in this tree.
/// A restart loses the subscriptions, which is the honest behaviour for a resource
/// whose consumer holds a `Location` it will re-create on a `404` — the alternative
/// (persisting them) would have the SMF notifying against `notifUri`s that may have
/// moved while it was down.
static SUBSCRIPTIONS: RwLock<Option<HashMap<String, EventSubscription>>> = RwLock::new(None);

/// Subscriptions this SMF stores, in total and for one consumer. The second keeps one
/// consumer that subscribes again and again from using up the first.
const MAX_SUBSCRIPTIONS: usize = 4096;
const MAX_PER_CONSUMER: usize = 1024;

/// How often expired subscriptions are removed. They are silent from their expiry on.
const SWEEP_PERIOD: std::time::Duration = std::time::Duration::from_secs(10);

/// Sessions one notification reports at most, for `ImmeRep`.
const SESSIONS_PER_NOTIFICATION: usize = 1000;

/// Test-only: seconds the clock of this module runs ahead.
#[cfg(test)]
pub(crate) static CLOCK_AHEAD: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn now() -> u64 {
    let now = nextgcore_sbi::datetime::now_epoch_secs();
    #[cfg(test)]
    let now = now + CLOCK_AHEAD.load(std::sync::atomic::Ordering::SeqCst);
    now
}

fn with_store<T>(f: impl FnOnce(&mut HashMap<String, EventSubscription>) -> T) -> Option<T> {
    let mut guard = SUBSCRIPTIONS.write().ok()?;
    Some(f(guard.get_or_insert_with(HashMap::new)))
}

/// Why a subscription document was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    /// A `required` member is absent. Carries its name for the ProblemDetails.
    Missing(&'static str),
    /// `eventSubs` is present but no entry names an event.
    NoEvent,
    /// The body was not a JSON object.
    NotAnObject,
    /// Neither one UE (`supi`, `gpsi`) nor a group (`groupId`) nor `anyUeInd` true.
    NoTarget,
    /// The attribute's value cannot be used, and why.
    Incorrect(&'static str, &'static str),
    /// The same for a reporting option, which the consumer may leave out.
    IncorrectOption(&'static str, &'static str),
}

impl ParseError {
    pub fn detail(&self) -> String {
        match self {
            Self::Missing(m) => format!("Mandatory attribute '{m}' is missing"),
            Self::NoEvent => {
                "eventSubs is present but no entry names an 'event' (TS 29.508 EventSubscription \
                 requires it)"
                    .to_string()
            }
            Self::NotAnObject => "Request body is not an NsmfEventExposure object".to_string(),
            Self::NoTarget => {
                "The subscription names no target: supi, gpsi, groupId or anyUeInd true is \
                               required (TS 29.508 Table 5.6.2.2-1, NOTE 1)"
                    .to_string()
            }
            Self::Incorrect(attribute, why) | Self::IncorrectOption(attribute, why) => {
                format!("Attribute '{attribute}': {why}")
            }
        }
    }

    pub fn cause(&self) -> &'static str {
        match self {
            Self::Missing(_) | Self::NoEvent | Self::NoTarget => "MANDATORY_IE_MISSING",
            Self::Incorrect(..) => "MANDATORY_IE_INCORRECT",
            Self::IncorrectOption(..) => "OPTIONAL_IE_INCORRECT",
            Self::NotAnObject => "INVALID_MSG_FORMAT",
        }
    }
}

/// A non-empty string attribute; any other value is refused.
fn text(
    obj: &serde_json::Map<String, Value>,
    name: &'static str,
) -> Result<Option<String>, ParseError> {
    match obj.get(name) {
        None => Ok(None),
        Some(v) => v
            .as_str()
            .filter(|s| !s.is_empty())
            .map(|s| Some(s.to_string()))
            .ok_or(ParseError::Incorrect(name, "not a non-empty string")),
    }
}

/// Which sessions a subscription is about.
struct Target {
    supi: Option<String>,
    gpsi: Option<String>,
    group: Option<String>,
    pdu_session_id: Option<u8>,
    dnn: Option<String>,
    snssai: Option<(u8, Option<String>)>,
}

/// Read the target (TS 29.508 Table 5.6.2.2-1, NOTE 1): "the PDU session of a single UE
/// (pduSeId, and gpsi/supi) shall be included; otherwise one and only one of a single UE
/// (gpsi/supi), a group of UEs (groupId), or anyUeInd set to true".
///
/// A target that cannot be read or served is refused and never ignored: without it the
/// subscription would be about more UEs than its consumer named.
fn parse_target(obj: &serde_json::Map<String, Value>) -> Result<Target, ParseError> {
    let group = text(obj, "groupId")?;
    if let Some(group) = &group {
        if !nextgcore_sbi::subscriber::is_group_id(group) {
            return Err(ParseError::Incorrect("groupId", "not a GroupId"));
        }
        if !crate::udm::enabled() {
            return Err(ParseError::Incorrect(
                "groupId",
                "this SMF does not ask the UDM for the groups of a UE; subscribe by supi, gpsi \
                 or anyUeInd",
            ));
        }
    }
    let supi = text(obj, "supi")?;
    let gpsi = text(obj, "gpsi")?;
    let any_ue = match obj.get("anyUeInd") {
        None => false,
        Some(v) => v
            .as_bool()
            .ok_or(ParseError::Incorrect("anyUeInd", "not a boolean"))?,
    };
    let one_ue = supi.is_some() || gpsi.is_some();
    if one_ue && any_ue {
        return Err(ParseError::Incorrect(
            "anyUeInd",
            "true together with supi or gpsi",
        ));
    }
    if group.is_some() && (one_ue || any_ue) {
        return Err(ParseError::Incorrect(
            "groupId",
            "together with supi, gpsi or anyUeInd true",
        ));
    }
    let pdu_session_id = match obj.get("pduSeId") {
        None => None,
        Some(v) => Some(v.as_u64().and_then(|v| u8::try_from(v).ok()).ok_or(
            ParseError::Incorrect("pduSeId", "not a number from 0 to 255"),
        )?),
    };
    if pdu_session_id.is_some() && !one_ue {
        return Err(ParseError::Incorrect("pduSeId", "needs supi or gpsi"));
    }
    if !one_ue && !any_ue && group.is_none() {
        return Err(ParseError::NoTarget);
    }
    let snssai = match obj.get("snssai") {
        None => None,
        Some(v) => Some(parse_snssai(v).ok_or(ParseError::Incorrect("snssai", "not an S-NSSAI"))?),
    };
    Ok(Target {
        supi,
        gpsi,
        group,
        pdu_session_id,
        dnn: text(obj, "dnn")?,
        snssai,
    })
}

/// An `Snssai` (TS 29.571 §5.4.4.2).
fn parse_snssai(v: &Value) -> Option<(u8, Option<String>)> {
    let sst = u8::try_from(v.get("sst")?.as_u64()?).ok()?;
    let sd = match v.get("sd") {
        None => None,
        Some(sd) => Some(
            sd.as_str()
                .filter(|sd| crate::policy::valid_sd(sd))?
                .to_string(),
        ),
    };
    Some((sst, sd))
}

/// Parse an `NsmfEventExposure` document.
///
/// Enforces the three `required` members TS 29.508 declares — `notifId`, `notifUri`
/// and `eventSubs` — and the target ([`parse_target`]). `eventSubs` items require `event`, so an
/// `eventSubs` naming none is refused too: it would create a subscription that can
/// never fire, which is the shape of resource this repo has decided repeatedly not
/// to accept.
///
/// `id` is assigned by the caller, so the same parse serves `POST` and `PUT`.
pub fn parse_subscription(body: &Value, id: String) -> Result<EventSubscription, ParseError> {
    let obj = body.as_object().ok_or(ParseError::NotAnObject)?;
    let notif_id = obj
        .get("notifId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(ParseError::Missing("notifId"))?
        .to_string();
    let notif_uri = obj
        .get("notifUri")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(ParseError::Missing("notifUri"))?
        .to_string();
    let event_subs = obj
        .get("eventSubs")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
        .ok_or(ParseError::Missing("eventSubs"))?;
    let events: Vec<String> = event_subs
        .iter()
        .filter_map(|e| e.get("event").and_then(Value::as_str).map(str::to_string))
        .collect();
    if events.is_empty() {
        return Err(ParseError::NoEvent);
    }

    let target = parse_target(obj)?;
    let options = parse_options(obj)?;

    // TS 29.500 §6.6.2: the consumer lists the features it supports, and the
    // answer (here the stored and echoed document) carries those the SMF
    // supports too.
    let consumer_features = obj.get("supportedFeatures").and_then(Value::as_str);
    let features = feature::negotiate(consumer_features);
    let mut document = body.clone();
    if consumer_features.is_some() {
        document["supportedFeatures"] = Value::String(feature::to_hex(features));
    }

    Ok(EventSubscription {
        id,
        notif_id,
        notif_uri,
        events,
        supi: target.supi,
        gpsi: target.gpsi,
        group: target.group,
        pdu_session_id: target.pdu_session_id,
        dnn: target.dnn,
        snssai: target.snssai,
        features,
        expiry: options.expiry,
        max_reports: options.max_reports,
        reports: 0,
        member_reports: HashMap::new(),
        immediate: options.immediate,
        sampling: options.sampling,
        document,
        owner: None,
    })
}

/// The reporting options of a subscription (TS 29.508 Table 5.6.2.2-1).
struct Options {
    expiry: Option<u64>,
    max_reports: Option<u64>,
    immediate: bool,
    sampling: Option<u8>,
}

fn parse_options(obj: &serde_json::Map<String, Value>) -> Result<Options, ParseError> {
    use ParseError::IncorrectOption;
    let expiry = match obj.get("expiry") {
        None => None,
        Some(v) => {
            let at = v
                .as_str()
                .and_then(nextgcore_sbi::datetime::rfc3339_to_epoch_signed)
                .ok_or(IncorrectOption("expiry", "not a DateTime"))?;
            Some(
                u64::try_from(at)
                    .ok()
                    .filter(|at| *at > now())
                    .ok_or(IncorrectOption("expiry", "the time has passed"))?,
            )
        }
    };
    let max_reports = match obj.get("maxReportNbr") {
        // Not applicable with ONE_TIME (NOTE 5).
        _ if obj.get("notifMethod").and_then(Value::as_str) == Some("ONE_TIME") => Some(1),
        None => None,
        Some(v) => Some(
            v.as_u64()
                .filter(|n| *n > 0)
                .ok_or(IncorrectOption("maxReportNbr", "not a number above 0"))?,
        ),
    };
    let immediate = match obj.get("ImmeRep") {
        None => false,
        Some(v) => v
            .as_bool()
            .ok_or(IncorrectOption("ImmeRep", "not a boolean"))?,
    };
    // TS 29.571 `SamplingRatio`.
    let sampling = match obj.get("sampRatio") {
        None => None,
        Some(v) => Some(
            v.as_u64()
                .filter(|n| (1..=100).contains(n))
                .and_then(|n| u8::try_from(n).ok())
                .ok_or(IncorrectOption("sampRatio", "not a percentage of 1 to 100"))?,
        ),
    };
    Ok(Options {
        expiry,
        max_reports,
        immediate,
        sampling,
    })
}

/// Store a subscription under its id, returning the document to echo; `None`, and
/// nothing stored, when there are too many ([`MAX_SUBSCRIPTIONS`]).
///
/// The echoed document is the stored one with `subId` and `self` filled in, which
/// is what makes the `201` body an `NsmfEventExposure` rather than the bare
/// `{"subscriptionId": ...}` the facade returned.
pub fn insert(sub: EventSubscription) -> Option<Value> {
    let mut document = sub.document.clone();
    if let Some(obj) = document.as_object_mut() {
        obj.insert("subId".to_string(), Value::String(sub.id.clone()));
        obj.insert("self".to_string(), Value::String(resource_path(&sub.id)));
    }
    with_store(|store| {
        let now = now();
        let live = store.values().filter(|s| s.live(now));
        let (all, own) = live.fold((0, 0), |(all, own), s| {
            (all + 1, own + usize::from(s.owner == sub.owner))
        });
        if all >= MAX_SUBSCRIPTIONS || own >= MAX_PER_CONSUMER {
            return None;
        }
        store.insert(sub.id.clone(), sub);
        Some(document)
    })
    .flatten()
}

/// Replace an existing subscription. `false` when the id is unknown — a `PUT` to a
/// resource that does not exist must not create one at a consumer-chosen id.
pub fn replace(id: &str, sub: EventSubscription) -> bool {
    with_store(|store| {
        if !store.get(id).is_some_and(|s| s.live(now())) {
            return false;
        }
        store.insert(id.to_string(), sub);
        true
    })
    .unwrap_or(false)
}

/// The subscription `id`, unless it has expired.
pub fn find(id: &str) -> Option<EventSubscription> {
    SUBSCRIPTIONS
        .read()
        .ok()?
        .as_ref()?
        .get(id)
        .filter(|s| s.live(now()))
        .cloned()
}

/// Remove a subscription and what waits to be sent for it. `None` when it is unknown or
/// has expired.
pub fn remove(id: &str) -> Option<EventSubscription> {
    with_store(|store| {
        let sub = store.remove(id);
        event_delivery::discard(id);
        sub
    })
    .flatten()
    .filter(|s| s.live(now()))
}

/// Remove the expired subscriptions and what waits to be sent for them.
fn expire() -> Vec<String> {
    with_store(|store| {
        let now = now();
        let over: Vec<String> = store
            .values()
            .filter(|s| !s.live(now))
            .map(|s| s.id.clone())
            .collect();
        for id in &over {
            store.remove(id);
            event_delivery::discard(id);
        }
        over
    })
    .unwrap_or_default()
}

/// Remove expired subscriptions, and end their QoS monitoring.
pub(crate) fn sweep_expired() {
    let over = expire();
    if !over.is_empty() {
        log::info!("{} event subscription(s) expired", over.len());
    }
    ended(over);
}

/// Run [`sweep_expired`] every [`SWEEP_PERIOD`] for the life of the process.
pub fn spawn_sweeper() -> tokio::task::JoinHandle<()> {
    tokio::spawn(async {
        let mut timer = tokio::time::interval(SWEEP_PERIOD);
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            timer.tick().await;
            sweep_expired();
        }
    })
}

/// These subscriptions are over: the QoS monitoring they asked for ends too.
fn ended(ids: Vec<String>) {
    for id in ids {
        tokio::spawn(async move { crate::qos_mon::unsubscribed(&id).await });
    }
}

/// Queue one report, `bodies`, for `sub` and count it. `true` when it was the last one of
/// the subscription. One to a group has none: a later member has all its reports. `ues` are
/// the UEs in the report. Called with the store locked, so nothing is queued for a
/// subscription that was removed.
fn report(
    sub: &mut EventSubscription,
    event: &'static str,
    bodies: Vec<Value>,
    ues: &[&str],
) -> bool {
    if bodies.is_empty() {
        return false;
    }
    sub.reports += 1;
    let last = match (&sub.group, sub.max_reports) {
        (_, None) => false,
        (None, Some(max)) => sub.reports >= max,
        (Some(_), Some(_)) => {
            let made = sub.member_reports.entry(event).or_default();
            for ue in ues {
                *made.entry(ue.to_string()).or_default() += 1;
            }
            false
        }
    };
    for body in bodies {
        let notification = event_delivery::Notification {
            callback_uri: sub.notif_uri.clone(),
            body: body.to_string(),
            event,
        };
        event_delivery::enqueue(&sub.id, notification, last);
    }
    last
}

pub fn count() -> usize {
    SUBSCRIPTIONS
        .read()
        .ok()
        .and_then(|g| g.as_ref().map(HashMap::len))
        .unwrap_or(0)
}

/// The ONE agreement about [`SUBSCRIPTIONS`], for tests.
///
/// It lives here, beside the store it protects, so `main.rs`'s router tests and this
/// module's own tests take the SAME lock. They must: `clear_for_test` empties the
/// store for the whole process, so a sibling clearing it between another test's
/// POST and the release that should notify makes the notification simply not
/// happen — which is how `a_released_session_notifies_its_event_subscriber` failed
/// on its first full-suite run while passing alone.
///
/// A `std::sync::Mutex` even though the async holders keep it across awaits (they
/// carry `#[allow(clippy::await_holding_lock)]`): every holder is a test in this
/// crate, none blocks on another, and a second `tokio` lock for the async half
/// would recreate the split this comment exists to prevent.
#[cfg(test)]
pub static STORE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Take [`STORE_LOCK`], recovering a poisoned guard so one failure does not cascade.
#[cfg(test)]
pub fn lock_store() -> std::sync::MutexGuard<'static, ()> {
    STORE_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// Test-only: empty the store so tests do not inherit each other's subscriptions.
#[cfg(test)]
pub fn clear_for_test() {
    with_store(|store| store.clear());
    event_delivery::clear_for_test();
    CLOCK_AHEAD.store(0, std::sync::atomic::Ordering::SeqCst);
}

/// The canonical resource path for a subscription id.
pub fn resource_path(id: &str) -> String {
    format!("/nsmf-event-exposure/v1/subscriptions/{id}")
}

/// Every subscription that matches an occurrence.
pub(crate) fn matching(event: &str, session: &EventSession<'_>) -> Vec<EventSubscription> {
    let now = now();
    SUBSCRIPTIONS
        .read()
        .ok()
        .and_then(|g| {
            g.as_ref().map(|store| {
                store
                    .values()
                    .filter(|s| s.live(now) && s.matches(event, session))
                    .cloned()
                    .collect::<Vec<_>>()
            })
        })
        .unwrap_or_default()
}

/// Build the `NsmfEventExposureNotification` for one occurrence.
///
/// Both members TS 29.508 declares `required` are present: `notifId` (the
/// subscription's, not the SMF's — it is the consumer's correlator) and
/// `eventNotifs`, which is `minItems: 1` and therefore always carries exactly the
/// one occurrence being reported.
///
/// The UE's identities are those the consumer named; for any UE the SUPI and, if
/// available, the GPSI (§4.2.3.2 items 8 and 9). A consumer that knows its UE by GPSI
/// is not told the SUPI.
///
/// With PduSessionStatus an establishment and a release have the DNN, the type and the
/// addresses of the session (items 6 and 13). Their `snssai` needs EneNA, which is not
/// negotiated.
pub fn build_notification(
    sub: &EventSubscription,
    event: &str,
    session: &EventSession<'_>,
) -> Value {
    let any_ue = sub.supi.is_none() && sub.gpsi.is_none();
    let mut notification = serde_json::json!({
        "notifId": sub.notif_id,
        "eventNotifs": [{
            "event": event,
            "timeStamp": nextgcore_sbi::datetime::epoch_to_rfc3339(
                nextgcore_sbi::datetime::now_epoch_secs(),
            ),
            "pduSeId": session.psi,
        }],
    });
    let entry = &mut notification["eventNotifs"][0];
    if (any_ue || sub.supi.is_some()) && !crate::context::is_pei(session.supi) {
        entry["supi"] = serde_json::json!(session.supi);
    }
    if let Some(gpsi) = session.gpsi.filter(|_| any_ue || sub.gpsi.is_some()) {
        entry["gpsi"] = serde_json::json!(gpsi);
    }
    let of_the_session = [event::PDU_SES_EST, event::PDU_SES_REL].contains(&event);
    if of_the_session && sub.supports(feature::PDU_SESSION_STATUS) {
        entry["dnn"] = session.dnn.into();
        entry["pduSessType"] = crate::policy::pdu_session_type_name(session.session_type).into();
        if session.ipv4 != [0; 4] {
            entry["ipv4Addr"] = std::net::Ipv4Addr::from(session.ipv4).to_string().into();
        }
        if let Some(prefix) = session.ipv6 {
            entry["ipv6Prefixes"] = serde_json::json!([format!("{prefix}/64")]);
        }
    }
    notification
}

/// Queue `Nsmf_EventExposure_Notify` for every subscription matching an occurrence
/// (TS 29.508 §4.2.2.2). The procedure that caused the event does not wait for the
/// consumers ([`event_delivery`]).
pub fn notify(event: &'static str, session: &EventSession<'_>) {
    let over = with_store(|store| {
        let now = now();
        let mut over = Vec::new();
        for sub in store
            .values_mut()
            .filter(|s| s.live(now) && s.matches(event, session))
        {
            let body = build_notification(sub, event, session);
            if report(sub, event, vec![body], &[session.supi]) {
                over.push(sub.id.clone());
            }
        }
        for id in &over {
            store.remove(id);
        }
        over
    });
    ended(over.unwrap_or_default());
}

/// `ImmeRep` true (§4.2.3.2): report the PDU sessions established now that the
/// subscription `id` covers. This is one report, in several notifications when there are
/// many sessions. Without a session there is nothing to report.
pub fn report_current(id: &str) {
    let Some(sub) = find(id).filter(|s| s.immediate) else {
        return;
    };
    let mut ues = std::collections::BTreeSet::new();
    let mut entries: Vec<Value> = crate::context::smf_self()
        .read()
        .ok()
        .and_then(|ctx| {
            let covered: Vec<(String, String, Value)> = ctx
                .policy_bindings
                .read()
                .ok()?
                .iter()
                .map(|(r, binding)| (r, EventSession::from(binding)))
                .filter(|(_, session)| sub.matches(event::PDU_SES_EST, session))
                .map(|(r, session)| {
                    let mut body = build_notification(&sub, event::PDU_SES_EST, &session);
                    let ue = session.supi.to_string();
                    (r.clone(), ue, body["eventNotifs"][0].take())
                })
                .collect();
            // Not a PDN connection whose handover from EPS is only prepared.
            let established = |r: &str| {
                !ctx.sess_find_by_sm_context_ref(r)
                    .is_some_and(|s| s.handover.eps_to_5gs)
            };
            Some(
                covered
                    .into_iter()
                    .filter(|(r, ..)| established(r))
                    .map(|(_, ue, entry)| {
                        ues.insert(ue);
                        entry
                    })
                    .collect(),
            )
        })
        .unwrap_or_default();
    let mut bodies = Vec::new();
    while !entries.is_empty() {
        let rest = entries.split_off(entries.len().min(SESSIONS_PER_NOTIFICATION));
        bodies.push(serde_json::json!({
            "notifId": sub.notif_id,
            "eventNotifs": std::mem::replace(&mut entries, rest),
        }));
    }
    let ues: Vec<&str> = ues.iter().map(String::as_str).collect();
    deliver(id, event::PDU_SES_EST, bodies, &ues);
}

/// The `repPeriod` (seconds) of a subscription whose `notifMethod` is PERIODIC
/// (TS 29.508 Table 5.6.2.2-1), else `None`.
pub fn periodic_rep_period(sub: &EventSubscription) -> Option<u32> {
    (sub.document.get("notifMethod").and_then(Value::as_str) == Some("PERIODIC"))
        .then(|| sub.document.get("repPeriod").and_then(Value::as_u64))
        .flatten()
        .filter(|p| *p > 0)
        .map(|p| p.min(u32::MAX as u64) as u32)
}

/// One QoS monitoring result for a QOS_MON notification, in ms (§4.2.3.2 item 12).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QosMonResult {
    pub ul_delay: Option<u32>,
    pub dl_delay: Option<u32>,
    pub rt_delay: Option<u32>,
    /// Packet delay measurement failure (`pdmf`).
    pub failure: bool,
}

/// The `NsmfEventExposureNotification` of one QOS_MON report (#1390, TS 29.508
/// §4.2.3.2 item 12): one element in each of `ulDelays`, `dlDelays`, `rtDelays`
/// (NOTE 8: the UPF reports one measurement per report) when QoSMonitoring was
/// negotiated, and `pdmf: true` when PacketDelayFailureReport was (item 12d).
/// `None` when the report carries nothing the consumer negotiated.
pub fn build_qos_mon_notification(
    sub: &EventSubscription,
    session: &EventSession<'_>,
    r: &QosMonResult,
) -> Option<Value> {
    let mut n = build_notification(sub, event::QOS_MON, session);
    let e = &mut n["eventNotifs"][0];
    let mut any = false;
    if sub.supports(feature::QOS_MONITORING) {
        for (name, v) in [
            ("ulDelays", r.ul_delay),
            ("dlDelays", r.dl_delay),
            ("rtDelays", r.rt_delay),
        ] {
            if let Some(v) = v {
                e[name] = serde_json::json!([v]);
                any = true;
            }
        }
    }
    if r.failure && sub.supports(feature::PACKET_DELAY_FAILURE_REPORT) {
        e["pdmf"] = serde_json::json!(true);
        any = true;
    }
    any.then_some(n)
}

/// The UE of the session `sm_context_ref` is in `groups` now (#3211). The next events of its
/// sessions follow that, and the QoS monitoring of the subscriptions to a group it entered or
/// left does at once.
pub fn groups_are(sm_context_ref: &str, groups: &[String]) {
    let ctx = crate::context::smf_self();
    let Ok(ctx) = ctx.read() else { return };
    let before = ctx.policy_bindings.write().ok().and_then(|mut bindings| {
        let held = &mut bindings.get_mut(sm_context_ref)?.group_ids;
        (held.as_slice() != groups).then(|| std::mem::replace(held, groups.to_vec()))
    });
    let Some(before) = before else { return };
    ctx.persist();
    let is_in = |of: &[String], group: &str| of.iter().any(|g| g.eq_ignore_ascii_case(group));
    let concerned = |sub: &&EventSubscription| {
        let group = sub.group.as_deref();
        group.is_some_and(|group| is_in(&before, group) != is_in(groups, group))
    };
    let subs: Vec<EventSubscription> = with_store(|store| {
        let of_a_group = store.values().filter(concerned);
        of_a_group.cloned().collect()
    })
    .unwrap_or_default();
    for sub in subs {
        tokio::spawn(async move { crate::qos_mon::replaced(&sub).await });
    }
}

/// Queue one report about `ues` for the subscription `id`, if it still holds.
pub fn deliver(id: &str, event: &'static str, bodies: Vec<Value>, ues: &[&str]) {
    let last = with_store(|store| {
        let last = store
            .get_mut(id)
            .filter(|s| s.live(now()))
            .is_some_and(|sub| report(sub, event, bodies, ues));
        if last {
            store.remove(id);
        }
        last
    });
    if last == Some(true) {
        ended(vec![id.to_string()]);
    }
}

/// POST an `NsmfEventExposureNotification` `body` to the `notifyUri` of a PCF QoS
/// monitoring decision (#2208), on behalf of `whom`; failures are logged and swallowed.
pub async fn post_notification(uri: &str, whom: &str, body: &Value, event: &str, psi: u8) {
    match post(uri, &body.to_string()).await {
        Ok(status) => {
            log::info!("Nsmf_EventExposure_Notify {event} (PSI {psi}) → {whom}: status={status}")
        }
        Err(e) => log::warn!("Nsmf_EventExposure_Notify {event} to {whom} failed: {e}"),
    }
}

/// POST `body` to `uri`: the status of the answer, or why there is none.
pub(crate) async fn post(uri: &str, body: &str) -> Result<u16, String> {
    let (host, port) = crate::policy::split_host_port(uri).ok_or_else(|| {
        format!(
            "unusable notification URI '{}'",
            nextgcore_sbi::log_redact::redact_callback_uri(uri)
        )
    })?;
    let request = nextgcore_sbi::callback::Callback::NSMF_EVENT_EXPOSURE
        .request(notify_path(uri))
        .with_body(
            body,
            nextgcore_sbi::constants::content_type::APPLICATION_JSON,
        );
    let client = nextgcore_sbi::client::SbiClient::new(
        nextgcore_sbi::security::sbi_peer_client_config(&host, port)
            .with_connect_timeout(std::time::Duration::from_secs(2))
            .with_request_timeout(std::time::Duration::from_secs(3)),
    );
    match client.send_request(request).await {
        Ok(resp) => Ok(resp.status),
        Err(e) => Err(e.to_string()),
    }
}

/// The path component of a `notifUri`, defaulting to `/` when it names only an
/// authority.
///
/// Split out because the consumer chooses this URI and a bare `http://host:port`
/// is a legal `Uri` — POSTing to an empty path would produce a malformed request
/// line rather than a failed delivery, which is much harder to diagnose.
fn notify_path(uri: &str) -> String {
    let without_scheme = uri
        .strip_prefix("https://")
        .or_else(|| uri.strip_prefix("http://"))
        .unwrap_or(uri);
    match without_scheme.find('/') {
        Some(at) => without_scheme[at..].to_string(),
        None => "/".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn document() -> Value {
        serde_json::json!({
            "notifId": "corr-1",
            "notifUri": "http://127.0.0.1:9/nsmf-events",
            "eventSubs": [{ "event": event::PDU_SES_REL }, { "event": event::PDU_SES_EST }],
            "supi": "imsi-001010000000079",
            "pduSeId": 5,
            // A member this SMF does not model, to prove the document round-trips.
            "sampRatio": 50,
        })
    }

    #[test]
    fn the_three_required_members_are_enforced() {
        let sub = parse_subscription(&document(), "sub-1".into()).expect("parses");
        assert_eq!(sub.notif_id, "corr-1");
        assert_eq!(sub.events, vec!["PDU_SES_REL", "PDU_SES_EST"]);
        assert_eq!(sub.supi.as_deref(), Some("imsi-001010000000079"));
        assert_eq!(sub.pdu_session_id, Some(5));

        for missing in ["notifId", "notifUri", "eventSubs"] {
            let mut doc = document();
            doc.as_object_mut().expect("obj").remove(missing);
            assert_eq!(
                parse_subscription(&doc, "x".into()),
                Err(ParseError::Missing(missing)),
                "{missing} is required by TS 29.508"
            );
        }

        // An eventSubs entry with no `event` cannot ever match, so the subscription
        // is refused rather than stored inert.
        let mut doc = document();
        doc["eventSubs"] = serde_json::json!([{ "referenceId": 7 }]);
        assert_eq!(
            parse_subscription(&doc, "x".into()),
            Err(ParseError::NoEvent)
        );

        // An empty eventSubs violates minItems: 1.
        let mut doc = document();
        doc["eventSubs"] = serde_json::json!([]);
        assert_eq!(
            parse_subscription(&doc, "x".into()),
            Err(ParseError::Missing("eventSubs"))
        );

        assert_eq!(
            parse_subscription(&serde_json::json!("not an object"), "x".into()),
            Err(ParseError::NotAnObject)
        );
    }

    const SUPI: &str = "imsi-001010000000079";

    fn session(supi: &str, psi: u8) -> EventSession<'_> {
        EventSession {
            supi,
            gpsi: Some("msisdn-0900000079"),
            groups: &[],
            psi,
            dnn: "internet",
            sst: 1,
            sd: Some("0000aB"),
            session_type: crate::policy::pdu_session_type::IPV4,
            ipv4: [10, 45, 0, 7],
            ipv6: None,
        }
    }

    /// `document()` with its target replaced by `target`.
    fn aimed(target: Value) -> Result<EventSubscription, ParseError> {
        let mut doc = document();
        let obj = doc.as_object_mut().expect("obj");
        obj.remove("supi");
        obj.remove("pduSeId");
        obj.extend(target.as_object().expect("obj").clone());
        parse_subscription(&doc, "s".into())
    }

    /// #2718, TS 29.508 Table 5.6.2.2-1: dnn, snssai and gpsi select the session too.
    #[test]
    fn dnn_slice_and_gpsi_select_the_session() {
        let hit = |target: Value, s: &EventSession<'_>| {
            aimed(target).expect("parses").matches("PDU_SES_REL", s)
        };
        let s = session(SUPI, 5);
        for (target, expected) in [
            (serde_json::json!({"anyUeInd": true}), true),
            (
                serde_json::json!({"anyUeInd": true, "dnn": "Internet"}),
                true,
            ),
            (
                serde_json::json!({"anyUeInd": true, "dnn": "internet.mnc001.mcc001.gprs"}),
                true,
            ),
            (serde_json::json!({"anyUeInd": true, "dnn": "ims"}), false),
            (
                serde_json::json!({"anyUeInd": true, "snssai": {"sst": 1, "sd": "0000AB"}}),
                true,
            ),
            (
                serde_json::json!({"anyUeInd": true, "snssai": {"sst": 1, "sd": "0000ac"}}),
                false,
            ),
            (
                serde_json::json!({"anyUeInd": true, "snssai": {"sst": 1}}),
                false,
            ),
            (
                serde_json::json!({"anyUeInd": true, "snssai": {"sst": 2, "sd": "0000ab"}}),
                false,
            ),
            (serde_json::json!({"gpsi": "msisdn-0900000079"}), true),
            (serde_json::json!({"gpsi": "msisdn-0900000080"}), false),
            (
                serde_json::json!({"supi": SUPI, "gpsi": "msisdn-0900000080"}),
                false,
            ),
            (serde_json::json!({"supi": SUPI, "dnn": "ims"}), false),
        ] {
            assert_eq!(hit(target.clone(), &s), expected, "{target}");
        }
        let no_gpsi = EventSession { gpsi: None, ..s };
        assert!(!hit(
            serde_json::json!({"gpsi": "msisdn-0900000079"}),
            &no_gpsi
        ));
        let no_sd = EventSession { sd: None, ..s };
        assert!(hit(
            serde_json::json!({"anyUeInd": true, "snssai": {"sst": 1, "sd": "FFFFFF"}}),
            &no_sd
        ));
        assert!(!same_dnn(
            "internet.mnc001.mcc001.gprs",
            "internet.mnc002.mcc001.gprs"
        ));
    }

    /// #2718: a target that is absent, unusable or not supported is refused.
    #[test]
    fn a_target_that_cannot_be_served_is_refused() {
        assert_eq!(aimed(serde_json::json!({})), Err(ParseError::NoTarget));
        assert_eq!(
            aimed(serde_json::json!({"anyUeInd": false})),
            Err(ParseError::NoTarget)
        );
        assert_eq!(ParseError::NoTarget.cause(), "MANDATORY_IE_MISSING");
        for (target, attribute) in [
            (serde_json::json!({"groupId": "group-1"}), "groupId"),
            (
                serde_json::json!({"supi": SUPI, "groupId": "0a0b0c0d-001-01-01"}),
                "groupId",
            ),
            (
                serde_json::json!({"supi": SUPI, "anyUeInd": true}),
                "anyUeInd",
            ),
            (serde_json::json!({"anyUeInd": "true"}), "anyUeInd"),
            (serde_json::json!({"supi": 7}), "supi"),
            (serde_json::json!({"supi": SUPI, "gpsi": ""}), "gpsi"),
            (serde_json::json!({"supi": SUPI, "pduSeId": 256}), "pduSeId"),
            (serde_json::json!({"supi": SUPI, "pduSeId": "5"}), "pduSeId"),
            (
                serde_json::json!({"anyUeInd": true, "pduSeId": 5}),
                "pduSeId",
            ),
            (serde_json::json!({"supi": SUPI, "dnn": 1}), "dnn"),
            (
                serde_json::json!({"supi": SUPI, "snssai": {"sd": "0000ab"}}),
                "snssai",
            ),
            (
                serde_json::json!({"supi": SUPI, "snssai": {"sst": 1, "sd": "ab"}}),
                "snssai",
            ),
        ] {
            let refused = aimed(target.clone()).expect_err("refused");
            assert!(
                matches!(refused, ParseError::Incorrect(a, _) if a == attribute),
                "{target}: {refused:?}"
            );
            assert_eq!(refused.cause(), "MANDATORY_IE_INCORRECT");
        }
    }

    /// #2718: a consumer that named its UE by GPSI is not told the SUPI.
    #[test]
    fn a_notification_names_the_ue_as_the_consumer_did() {
        let entry = |target: Value| {
            let sub = aimed(target).expect("parses");
            build_notification(&sub, "PDU_SES_REL", &session(SUPI, 5))["eventNotifs"][0].clone()
        };
        let by_gpsi = entry(serde_json::json!({"gpsi": "msisdn-0900000079"}));
        assert_eq!(by_gpsi["gpsi"], "msisdn-0900000079");
        assert!(by_gpsi.get("supi").is_none());
        let by_supi = entry(serde_json::json!({"supi": SUPI}));
        assert_eq!(by_supi["supi"], SUPI);
        assert!(by_supi.get("gpsi").is_none());
        let any = entry(serde_json::json!({"anyUeInd": true}));
        assert_eq!(
            (&any["supi"], &any["gpsi"]),
            (&SUPI.into(), &"msisdn-0900000079".into())
        );
    }

    /// An absent filter matches anything; a present one must match exactly.
    ///
    /// The negative direction is the one that matters: a subscription scoped to one
    /// SUPI that matched every UE would leak one subscriber's session events to a
    /// consumer authorised for another.
    #[test]
    fn filters_scope_a_subscription_and_an_absent_filter_matches_anything() {
        let scoped = parse_subscription(&document(), "s".into()).expect("parses");
        assert!(scoped.matches("PDU_SES_REL", &session(SUPI, 5)));
        assert!(
            !scoped.matches("PDU_SES_REL", &session("imsi-999990000000000", 5)),
            "a SUPI-scoped subscription must not match another subscriber"
        );
        assert!(
            !scoped.matches("PDU_SES_REL", &session(SUPI, 6)),
            "a session-scoped subscription must not match another session"
        );
        assert!(
            !scoped.matches("UP_PATH_CH", &session(SUPI, 5)),
            "an event this subscription did not name must not match"
        );

        let mut any = aimed(serde_json::json!({"anyUeInd": true})).expect("parses");
        any.sampling = None;
        assert!(any.matches("PDU_SES_REL", &session("imsi-whoever", 99)));
    }

    #[test]
    fn the_stored_document_is_echoed_with_sub_id_and_self() {
        let _g = lock_store();
        clear_for_test();
        let sub = parse_subscription(&document(), "sub-echo".into()).expect("parses");
        let echoed = insert(sub).unwrap();
        assert_eq!(echoed["subId"], serde_json::json!("sub-echo"));
        assert_eq!(
            echoed["self"],
            serde_json::json!("/nsmf-event-exposure/v1/subscriptions/sub-echo")
        );
        // Required members survive, and so does one this SMF does not model.
        assert_eq!(echoed["notifId"], serde_json::json!("corr-1"));
        assert_eq!(
            echoed["eventSubs"][0]["event"],
            serde_json::json!("PDU_SES_REL")
        );
        assert_eq!(
            echoed["sampRatio"],
            serde_json::json!(50),
            "a member the SMF does not model must round-trip, not be dropped"
        );

        assert!(find("sub-echo").is_some());
        assert!(remove("sub-echo").is_some());
        assert!(find("sub-echo").is_none());
        assert!(
            remove("sub-echo").is_none(),
            "removal is not idempotent-silent"
        );
    }

    #[test]
    fn a_put_to_an_unknown_id_does_not_create_one() {
        let _g = lock_store();
        clear_for_test();
        let sub = parse_subscription(&document(), "never-created".into()).expect("parses");
        assert!(!replace("never-created", sub));
        assert!(
            find("never-created").is_none(),
            "a PUT must not create a resource at a consumer-chosen id"
        );
    }

    #[test]
    fn the_notification_carries_both_required_members() {
        let sub = parse_subscription(&document(), "s".into()).expect("parses");
        let notif = build_notification(&sub, "PDU_SES_REL", &session(SUPI, 5));
        assert_eq!(
            notif["notifId"],
            serde_json::json!("corr-1"),
            "notifId is the CONSUMER's correlator, not an SMF-side id"
        );
        let notifs = notif["eventNotifs"]
            .as_array()
            .expect("eventNotifs required");
        assert_eq!(notifs.len(), 1, "minItems: 1");
        assert_eq!(notifs[0]["event"], serde_json::json!("PDU_SES_REL"));
        assert_eq!(notifs[0]["pduSeId"], serde_json::json!(5));
        assert!(
            notifs[0]["timeStamp"]
                .as_str()
                .is_some_and(|t| t.contains('T')),
            "the timestamp must be an RFC 3339 DateTime, got {}",
            notifs[0]["timeStamp"]
        );
    }

    #[test]
    fn a_notif_uri_naming_only_an_authority_still_yields_a_usable_path() {
        assert_eq!(
            notify_path("http://127.0.0.1:8080/callbacks/smf"),
            "/callbacks/smf"
        );
        assert_eq!(notify_path("https://nef.example.com/x"), "/x");
        assert_eq!(
            notify_path("http://127.0.0.1:8080"),
            "/",
            "a bare authority is a legal Uri, and POSTing to an empty path would be \
             malformed rather than merely undelivered"
        );
    }
}
