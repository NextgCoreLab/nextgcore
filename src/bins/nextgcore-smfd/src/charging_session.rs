//! The charging session of a PDU session at the CHF (#2737): Nchf_ConvergedCharging (TS 32.291)
//! as TS 32.255 has it for the flow based charging of a PDU session, without quota.
//!
//! A session is charged when there may be a CHF at its establishment and a PCC rule is charged
//! ([`begin`]). The UPF counts its traffic by charging key ([`crate::usage_mon`]). A task of the
//! session ([`run`]) does the rest, so that nothing waits for the CHF:
//! - it opens the charging session (Initial);
//! - when a condition changes, it asks the UPF for its counters and closes a container with
//!   them. An immediate trigger and a limit send the containers (Update), a deferred one lets
//!   them wait for that;
//! - at the end it sends the last usage (Termination).
//!
//! The requests are numbered and go one after the other. One without an answer is sent again as
//! it was, with its number, before anything new (TS 32.290 §5.5). Until then what is used goes
//! on being counted; [`CONTAINERS_KEPT`] bounds the containers, not the usage.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nextgcore_core::rand::nextgcore_random32;
use nextgcore_sbi::callback_auth::CallbackToken;
use nextgcore_sbi::datetime::epoch_to_rfc3339_signed;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use tokio::sync::Notify;

use crate::charging::{self, FailureHandling, Key};
use crate::chf::{self, Chf, NoChf};
use crate::context::{log_ue, PolicyBinding};
use crate::n4_build::SessionModificationParams;
use crate::policy::{format_bitrate, pdu_session_type_name, PolicyDecision};
use crate::usage_mon::{self, Usage, UsageReport};
use crate::{lookup_policy_binding, lookup_upf_seid, smf_self};

/// The most closed containers of a session. After that, one more is added to an earlier one of
/// the same key.
const CONTAINERS_KEPT: usize = 100;
/// The wait before a request is sent again, doubled up to [`LONGEST_WAIT`].
const FIRST_WAIT: Duration = Duration::from_millis(if cfg!(test) { 20 } else { 1000 });
const LONGEST_WAIT: Duration = Duration::from_secs(60);
/// The same after the end of the PDU session: many of them may wait for the CHF.
const LONGEST_WAIT_ENDED: Duration = Duration::from_secs(300);
/// After a restart they begin one after the other, on average so far apart.
const RESTORED_APART_MS: u32 = 10;
/// How often in a row a CHF may lose a session that it opened.
const UNKNOWN_MAX: u32 = 3;
/// How long the end waits for the last report of the UPF.
const LAST_REPORT_WAIT: Duration = Duration::from_secs(if cfg!(test) { 3 } else { 10 });
/// The wall clock may be set while a session waits for its time limit.
const LONGEST_SLEEP: Duration = Duration::from_secs(300);

/// Requests that the CHF did not take, and sessions of whose usage it did not get all.
static REQUESTS_FAILED: AtomicU64 = AtomicU64::new(0);
static SESSIONS_LOST: AtomicU64 = AtomicU64::new(0);

const VOLUME_LIMIT: &str = "VOLUME_LIMIT";
const TIME_LIMIT: &str = "TIME_LIMIT";
const CHANGES_LIMIT: &str = "MAX_NUMBER_OF_CHANGES_IN_CHARGING_CONDITIONS";
const REAUTHORISATION: &str = "FORCED_REAUTHORISATION";
const FINAL: &str = "FINAL";
const QOS_CHANGE: &str = "QOS_CHANGE";

/// The conditions whose change is a trigger, and whether it is an immediate one by default (TS
/// 32.255 Table 5.2.1.4.1, converged charging). `qos` stands for that of each key, too.
const CONDITIONS: [(&str, &str, bool); 8] = [
    ("tai", "USER_LOCATION_CHANGE", false),
    ("cell", "USER_LOCATION_CHANGE", false),
    ("amf", "SERVING_NODE_CHANGE", false),
    ("timeZone", "UE_TIMEZONE_CHANGE", true),
    ("plmn", "PLMN_CHANGE", true),
    ("ratType", "RAT_CHANGE", true),
    ("ambr", "SESSION_AMBR_CHANGE", true),
    ("qos", QOS_CHANGE, false),
];

/// The token in the `notifyUri`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Token(CallbackToken);

impl Token {
    pub fn matches(&self, presented: &str) -> bool {
        self.0.matches(presented)
    }
}

impl PartialEq for Token {
    fn eq(&self, other: &Self) -> bool {
        self.matches(other.0.as_str())
    }
}

/// The charging session of one PDU session. Part of the durable state with
/// [`usage_mon::UsageMonitoring`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChargingSession {
    pub charging_id: u32,
    pub token: Token,
    pub chf_for: ForWhom,
    /// The resource at the CHF, once it is created.
    #[serde(default)]
    pub resource: Option<String>,
    /// In force: those of the settings, until the CHF gives others.
    pub time_limit: Option<u32>,
    pub volume_limit: Option<u64>,
    pub changes_limit: Option<u32>,
    /// The triggers that the CHF wants, and whether they are immediate.
    #[serde(default)]
    pub wanted: Option<BTreeMap<String, bool>>,
    /// The `PDUSessionChargingInformation` as it was known last.
    pub information: Value,
    /// What holds for the traffic counted now.
    pub conditions: Conditions,
    /// Counted since the last container.
    #[serde(default)]
    pub open: Vec<Open>,
    #[serde(default)]
    pub closed: Vec<Container>,
    #[serde(default)]
    pub changes: u32,
    /// The last numbers given to a container and a request.
    #[serde(default)]
    pub last_container: u32,
    #[serde(default)]
    pub last_request: u32,
    /// Triggers not looked at yet that are no change of a condition.
    #[serde(default)]
    pub met: Vec<String>,
    /// The immediate triggers met since the last request.
    #[serde(default)]
    pub due: Vec<String>,
    /// When the usage was last reported, or was to be, in ms since 1970.
    pub reported: i64,
    #[serde(default)]
    pub unanswered: Option<Request>,
    /// The PDU session has ended.
    #[serde(default)]
    pub ended: bool,
    /// Its last container is closed.
    #[serde(default)]
    pub all_closed: bool,
    /// The CHF ended it: a Termination is still owed.
    #[serde(default)]
    pub aborted: bool,
    /// Nothing more goes to the CHF, and nothing is counted for it.
    #[serde(default)]
    pub over: bool,
    /// When the PDU session ended, in ms since 1970.
    #[serde(default)]
    pub ended_at: i64,
    /// What the CHF said last about requests without an answer: what happens to the PDU session,
    /// and whether another CHF can go on with the charging session.
    #[serde(default)]
    pub failure_handling: Option<FailureHandling>,
    #[serde(default)]
    pub failover: bool,
    /// It is from the state file: there was a CHF for it.
    #[serde(skip)]
    pub restored: bool,
}

/// [`chf::Session`] in the durable state.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ForWhom {
    supi: Option<String>,
    gpsi: Option<String>,
    sst: u8,
    sd: Option<String>,
    named_by_pcf: Option<String>,
    second_named: Option<String>,
}

impl ForWhom {
    pub(crate) fn of(b: &PolicyBinding) -> Self {
        Self {
            supi: Some(b.supi.clone()).filter(|s| !crate::context::is_pei(s)),
            gpsi: b.gpsi.clone(),
            sst: b.sst,
            sd: b.sd.clone(),
            named_by_pcf: b.pcc_decisions.chf_address.clone(),
            second_named: b.pcc_decisions.second_chf_address.clone(),
        }
    }

    fn session(&self) -> chf::Session {
        chf::Session {
            supi: self.supi.clone(),
            gpsi: self.gpsi.clone(),
            sst: self.sst,
            sd: self.sd.clone(),
            named_by_pcf: self.named_by_pcf.clone(),
            second_named: self.second_named.clone(),
        }
    }
}

/// The charging conditions.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Conditions {
    /// The members of a `PDUContainerInformation`.
    shown: Map<String, Value>,
    /// By the names in [`CONDITIONS`], and `qos <key>`: what a change is seen by.
    compared: BTreeMap<String, Value>,
    /// The `QosData` of the traffic with a key, if it is the same for all of it.
    qos: Vec<(Key, Value)>,
}

/// The usage of one key.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Open {
    key: Key,
    usage: Usage,
    first: Option<i64>,
    last: Option<i64>,
}

/// A closed `UsedUnitContainer`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Container {
    number: u32,
    counted: Open,
    /// Why it was closed, and whether that is an immediate trigger.
    triggers: Vec<(String, bool)>,
    /// In seconds since 1970.
    at: i64,
    information: Map<String, Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Kind {
    Initial,
    Update,
    Termination,
}

/// A request as it is sent, and sent again.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Request {
    kind: Kind,
    number: u32,
    at: i64,
    containers: Vec<Container>,
    triggers: Vec<String>,
    /// The CHF may have processed it.
    sent: bool,
}

fn now_ms() -> i64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.map_or(0, |d| d.as_millis() as i64)
}

fn time(seconds: i64) -> String {
    epoch_to_rfc3339_signed(seconds)
}

fn trigger(name: &str, immediate: bool) -> Value {
    let category = match immediate {
        true => "IMMEDIATE_REPORT",
        false => "DEFERRED_REPORT",
    };
    json!({ "triggerType": name, "triggerCategory": category })
}

fn later<T: Ord>(a: Option<T>, b: Option<T>) -> Option<T> {
    a.max(b)
}

fn earlier<T: Ord>(a: Option<T>, b: Option<T>) -> Option<T> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

impl Open {
    fn add(&mut self, other: &Open) {
        self.usage = self.usage.with(&other.usage, u64::saturating_add);
        self.first = earlier(self.first, other.first);
        self.last = later(self.last, other.last);
    }
}

impl Conditions {
    fn of(b: &PolicyBinding) -> Self {
        let (shown, mut compared) = b.access.for_charging();
        compared.insert("ambr".into(), json!([b.ambr_ul_bps, b.ambr_dl_bps]));
        compared.insert("qos".into(), json!([b.five_qi, b.def_arp]));
        let decisions = &b.pcc_decisions;
        let mut qos: BTreeMap<Key, Option<Value>> = BTreeMap::new();
        for (id, rule) in &decisions.pcc_rules {
            let Some(key) = charging::key_of(decisions, id) else {
                continue;
            };
            let named = rule["refQosData"][0].as_str();
            let data = named.and_then(|q| decisions.qos_decs.get(q)).cloned();
            qos.entry(key)
                .and_modify(|q| *q = q.take().filter(|q| Some(q) == data.as_ref()))
                .or_insert(data);
        }
        let qos: Vec<(Key, Value)> = (qos.into_iter())
            .filter_map(|(key, data)| Some((key, data?)))
            .collect();
        for (key, data) in &qos {
            compared.insert(format!("qos {key:?}"), data.clone());
        }
        Self {
            shown,
            compared,
            qos,
        }
    }

    /// The triggers that the change to `now` meets, and whether each is an immediate one by
    /// default. What was not known before is no change.
    fn changed(&self, now: &Self) -> BTreeMap<&'static str, bool> {
        let differs = |name: &String| {
            let (before, now) = (&self.compared[name], now.compared.get(name));
            now.is_some_and(|n| n != before)
        };
        let names = self.compared.keys().filter(|n| differs(n));
        names
            .filter_map(|name| {
                let name = name.split(' ').next()?;
                let of = CONDITIONS.iter().find(|(n, ..)| *n == name)?;
                Some((of.1, of.2))
            })
            .collect()
    }
}

/// The Charging IDs of new sessions, one after the other from a random one.
static LAST_ID: OnceLock<AtomicU32> = OnceLock::new();
/// The first one has at least so many before that of a restored session.
const IDS_FREE: u32 = 1 << 24;
/// So many random numbers are tried for that.
const FIRST_ID_TRIES: usize = 1000;

/// Where the Charging IDs begin, beside those of the restored sessions.
fn first_id(restored: &[u32], mut random: impl FnMut() -> u32) -> u32 {
    let mut first = 0;
    for _ in 0..FIRST_ID_TRIES {
        first = random();
        if restored.iter().all(|id| id.wrapping_sub(first) >= IDS_FREE) {
            return first;
        }
    }
    // The restored ones leave no such gap: at least not one of them.
    while restored.contains(&first) {
        first = first.wrapping_add(1);
    }
    first
}

impl ChargingSession {
    fn new(b: &PolicyBinding) -> Self {
        let last = LAST_ID.get_or_init(|| AtomicU32::new(nextgcore_random32()));
        let settings = charging::settings();
        let now = now_ms();
        let charging_id = last.fetch_add(1, Relaxed);
        Self {
            charging_id,
            token: Token(CallbackToken::mint()),
            chf_for: ForWhom::of(b),
            resource: None,
            time_limit: Some(settings.time_limit_seconds).filter(|l| *l > 0),
            volume_limit: Some(settings.volume_limit_bytes).filter(|l| *l > 0),
            changes_limit: Some(settings.max_condition_changes).filter(|l| *l > 0),
            wanted: None,
            information: information(b, charging_id, now / 1000),
            conditions: Conditions::of(b),
            open: Vec::new(),
            closed: Vec::new(),
            changes: 0,
            last_container: 0,
            last_request: 0,
            met: Vec::new(),
            due: Vec::new(),
            reported: now,
            unanswered: None,
            ended: false,
            all_closed: false,
            aborted: false,
            over: false,
            ended_at: 0,
            failure_handling: None,
            failover: false,
            restored: false,
        }
    }

    /// Whether traffic is counted for it.
    pub fn is_open(&self) -> bool {
        !self.over && !self.aborted
    }

    pub fn volume_limit(&self) -> Option<u64> {
        self.volume_limit
    }

    /// The UPF counted `report` for `key`.
    pub fn count(&mut self, key: Key, report: &UsageReport) {
        if report.usage.is_zero() {
            return;
        }
        let new = Open {
            key,
            usage: report.usage,
            first: report.first,
            last: report.last,
        };
        match self.open.iter_mut().find(|o| o.key == key) {
            Some(open) => open.add(&new),
            None => self.open.push(new),
        }
    }

    pub fn volume_limit_reached(&mut self) {
        self.meet(VOLUME_LIMIT);
    }

    fn meet(&mut self, trigger: &str) {
        if !self.met.iter().any(|t| t == trigger) {
            self.met.push(trigger.to_string());
        }
    }

    /// The category that holds for `trigger`: whether it is immediate; `None` when the CHF does
    /// not want it.
    fn category(&self, trigger: &str, default: bool) -> Option<bool> {
        match &self.wanted {
            Some(wanted) => wanted.get(trigger).copied(),
            None => Some(default),
        }
    }

    fn time_limit_at(&self) -> Option<i64> {
        Some(self.reported + i64::from(self.time_limit?) * 1000)
    }

    /// The triggers met by `now`, with the conditions `conditions`.
    fn triggers(&self, conditions: &Conditions, now: i64) -> Vec<(String, bool)> {
        let mut met: Vec<(String, bool)> = self.met.iter().map(|t| (t.clone(), true)).collect();
        if self.time_limit_at().is_some_and(|at| at <= now) {
            met.push((TIME_LIMIT.into(), true));
        }
        for (trigger, default) in self.conditions.changed(conditions) {
            if let Some(immediate) = self.category(trigger, default) {
                met.push((trigger.into(), immediate));
            }
        }
        met
    }

    /// The UPF counts for the keys `live` only: close the others. With the last flow of a rating
    /// group that is an immediate trigger (TS 32.255 Table 5.2.1.4.1), whatever the CHF wants.
    pub fn flows_ended(&mut self, live: &[Key]) {
        let (going, ended) =
            (std::mem::take(&mut self.open).into_iter()).partition(|o| live.contains(&o.key));
        self.open = going;
        for open in ended {
            let group = open.key.rating_group;
            let last = !live.iter().any(|k| k.rating_group == group);
            self.close_one(open, vec![(FINAL.into(), last)], now_ms());
        }
    }

    fn close_one(&mut self, open: Open, triggers: Vec<(String, bool)>, now: i64) {
        if self.closed.len() >= CONTAINERS_KEPT {
            let mut same = self.closed.iter_mut().rev();
            if let Some(c) = same.find(|c| c.counted.key == open.key) {
                c.counted.add(&open);
                return;
            }
        }
        let mut information = self.conditions.shown.clone();
        for (name, at) in [
            ("timeofFirstUsage", open.first),
            ("timeofLastUsage", open.last),
        ] {
            if let Some(at) = at {
                information.insert(name.into(), time(at).into());
            }
        }
        let mut qos = self.conditions.qos.iter();
        if let Some((_, qos)) = qos.find(|(key, _)| *key == open.key) {
            information.insert("qoSInformation".into(), qos.clone());
        }
        self.last_container += 1;
        self.closed.push(Container {
            number: self.last_container,
            counted: open,
            triggers,
            at: now / 1000,
            information,
        });
    }

    /// Whether there is usage that no CHF has taken.
    fn has_usage(&self) -> bool {
        let unanswered = self.unanswered.iter().flat_map(|r| &r.containers);
        !self.open.is_empty() || self.closed.iter().chain(unanswered).next().is_some()
    }

    /// Whether what is closed is to be sent now.
    fn is_due(&self) -> bool {
        let mut closed = self.closed.iter().flat_map(|c| &c.triggers);
        !self.due.is_empty() || closed.any(|(_, immediate)| *immediate)
    }

    /// Close what was counted, for `triggers`. From now on `conditions` hold.
    fn close(&mut self, triggers: &[(String, bool)], conditions: Conditions, now: i64) {
        for open in std::mem::take(&mut self.open) {
            self.close_one(open, triggers.to_vec(), now);
        }
        let is_change = |t: &str| CONDITIONS.iter().any(|(_, trigger, _)| *trigger == t);
        if triggers.iter().any(|(t, _)| is_change(t)) {
            self.changes += 1;
        }
        let too_many = |limit| self.changes >= limit;
        let too_many = self.changes_limit.is_some_and(too_many);
        if too_many {
            self.report(CHANGES_LIMIT);
        }
        if too_many || triggers.iter().any(|(_, immediate)| *immediate) {
            // Also when the CHF does not answer: the next one is due after this time again.
            self.reported = now;
        }
        for (trigger, _) in triggers.iter().filter(|(_, immediate)| *immediate) {
            self.report(trigger);
        }
        self.met
            .retain(|t| !triggers.iter().any(|(met, _)| met == t));
        self.conditions = conditions;
    }

    fn report(&mut self, trigger: &str) {
        if !self.due.iter().any(|t| t == trigger) {
            self.due.push(trigger.to_string());
        }
    }

    /// What is to be sent now: the request without an answer, or the next one.
    fn next_request(&mut self, now: i64) -> Option<Request> {
        if self.over {
            return None;
        }
        if self.unanswered.is_none() {
            let kind = match &self.resource {
                None => Kind::Initial,
                Some(_) if self.all_closed => Kind::Termination,
                Some(_) if self.is_due() => Kind::Update,
                Some(_) => return None,
            };
            self.last_request += 1;
            let mut request = Request {
                kind,
                number: self.last_request,
                at: now / 1000,
                containers: Vec::new(),
                triggers: Vec::new(),
                sent: false,
            };
            if kind != Kind::Initial {
                request.containers = std::mem::take(&mut self.closed);
                request.triggers = std::mem::take(&mut self.due);
                self.changes = 0;
            }
            self.unanswered = Some(request);
        }
        self.unanswered.clone()
    }

    /// The `ChargingDataRequest` for `request`.
    fn body(&self, request: &Request, nf_id: &str, notify_uri: &str) -> Value {
        let mut consumer = json!({ "nodeFunctionality": "SMF" });
        if uuid::Uuid::parse_str(nf_id).is_ok() {
            consumer["nFName"] = nf_id.into();
        }
        let mut body = json!({
            "nfConsumerIdentification": consumer,
            "invocationTimeStamp": time(request.at),
            "invocationSequenceNumber": request.number,
            "notifyUri": notify_uri,
            "pDUSessionChargingInformation": self.information,
        });
        if let Some(supi) = &self.chf_for.supi {
            body["subscriberIdentifier"] = supi.as_str().into();
        }
        if request.sent {
            body["retransmissionIndicator"] = true.into();
        }
        if !request.triggers.is_empty() {
            let triggers = request.triggers.iter().map(|t| trigger(t, true));
            body["triggers"] = triggers.collect();
        }
        let mut groups: BTreeMap<u32, Vec<Value>> = BTreeMap::new();
        for container in &request.containers {
            let group = groups.entry(container.counted.key.rating_group);
            group.or_default().push(container.value());
        }
        if !groups.is_empty() {
            let usage = groups.into_iter().map(|(group, containers)| {
                json!({ "ratingGroup": group, "usedUnitContainer": containers })
            });
            body["multipleUnitUsage"] = usage.collect();
        }
        body
    }

    /// The triggers in an answer of the CHF take the place of those before: one that is left out
    /// is off (TS 32.290 §5.4.5). Returns whether the UPF has to hear of it.
    fn take_triggers(&mut self, answer: &Value) -> bool {
        let Some(triggers) = answer["triggers"].as_array().filter(|t| !t.is_empty()) else {
            return false;
        };
        let before = self.volume_limit;
        (self.time_limit, self.volume_limit, self.changes_limit) = (None, None, None);
        let mut wanted = BTreeMap::new();
        for t in triggers {
            let number = |name: &str| t[name].as_u64().filter(|n| *n > 0);
            let short = |name| number(name).map(|n| u32::try_from(n).unwrap_or(u32::MAX));
            match t["triggerType"].as_str() {
                Some(TIME_LIMIT) => self.time_limit = short("timeLimit"),
                Some(VOLUME_LIMIT) => {
                    self.volume_limit = number("volumeLimit64").or(number("volumeLimit"))
                }
                Some(CHANGES_LIMIT) => self.changes_limit = short("maxNumberOfccc"),
                Some(other) => {
                    let immediate = t["triggerCategory"] != "DEFERRED_REPORT";
                    wanted.insert(other.to_string(), immediate);
                }
                None => {}
            }
        }
        self.wanted = Some(wanted);
        before != self.volume_limit
    }

    /// What an answer of the CHF, a good one or not, says about requests without an answer. It
    /// takes the place of what was said before (TS 32.290 §5.5.1.1).
    fn take_handling(&mut self, answer: &Value) {
        let handling = answer["invocationResult"]["failureHandling"].as_str();
        if let Some(handling) = handling.and_then(FailureHandling::named) {
            self.failure_handling = Some(handling);
        }
        if let Some(failover) = answer["sessionFailover"].as_str() {
            self.failover = failover == "FAILOVER_SUPPORTED";
        }
    }
}

impl Container {
    fn value(&self) -> Value {
        let Open { key, usage, .. } = &self.counted;
        let triggers = self
            .triggers
            .iter()
            .map(|(t, immediate)| trigger(t, *immediate));
        let mut value = json!({
            "localSequenceNumber": self.number,
            "quotaManagementIndicator": "OFFLINE_CHARGING",
            "triggers": triggers.collect::<Vec<_>>(),
            "triggerTimestamp": time(self.at),
        });
        if let Some(service) = key.service_id {
            value["serviceId"] = service.into();
        }
        if key.time {
            value["time"] = usage.time.min(u32::MAX.into()).into();
        }
        if key.volume {
            value["totalVolume"] = usage.total.into();
            value["uplinkVolume"] = usage.uplink.into();
            value["downlinkVolume"] = usage.downlink.into();
        }
        if !self.information.is_empty() {
            value["pDUContainerInformation"] = self.information.clone().into();
        }
        value
    }
}

/// The `PDUSessionChargingInformation` of the session (TS 32.255 §6.2.1.2), which began at
/// `started`, in seconds since 1970.
pub(crate) fn information(b: &PolicyBinding, charging_id: u32, started: i64) -> Value {
    let (access, _) = b.access.for_charging();
    let mut snssai = json!({ "sst": b.sst });
    if let Some(sd) = &b.sd {
        snssai["sd"] = sd.as_str().into();
    }
    let ambr = |ul, dl| json!({ "uplink": format_bitrate(ul), "downlink": format_bitrate(dl) });
    let mut session = json!({
        "pduSessionID": b.psi,
        "dnnId": b.dnn,
        "networkSlicingInfo": { "sNSSAI": snssai },
        "pduType": pdu_session_type_name(b.pdu_session_type),
        "authorizedQoSInformation": { "5qi": b.five_qi },
        "authorizedSessionAMBR": ambr(b.ambr_ul_bps, b.ambr_dl_bps),
        "startTime": time(started),
    });
    if let Some(arp) = &b.def_arp {
        session["authorizedQoSInformation"]["arp"] = json!(arp);
    }
    if (1..=3).contains(&b.ssc_mode) {
        session["sscMode"] = format!("SSC_MODE_{}", b.ssc_mode).into();
    }
    let ue = b.ue_address();
    let mut address = Map::new();
    if let Some(v4) = ue.v4 {
        address.insert("pduIPv4Address".into(), json!(v4));
    }
    if let Some(v6) = ue.v6 {
        address.insert("pduIPv6AddresswithPrefix".into(), json!(v6));
        address.insert("pduAddressprefixlength".into(), 64.into());
    }
    if !address.is_empty() {
        session["pduAddress"] = address.into();
    }
    let mut value = json!({ "chargingId": charging_id });
    for (name, known) in access {
        match name.as_str() {
            "userLocationInformation" => value["userLocationinfo"] = known,
            "uetimeZone" => value["uetimeZone"] = known,
            "rATType" => session["ratType"] = known,
            _ => session["servingNetworkFunctionID"] = known[0].clone(),
        }
    }
    let mut user = Map::new();
    if let Some(gpsi) = &b.gpsi {
        user.insert("servedGPSI".into(), gpsi.as_str().into());
    }
    if crate::context::is_pei(&b.supi) {
        user.insert("servedPEI".into(), b.supi.as_str().into());
        user.insert("unauthenticatedFlag".into(), true.into());
    }
    if !user.is_empty() {
        value["userInformation"] = user.into();
    }
    value["pduSessionInformation"] = session;
    value
}

/// Before the UPF gets a new session with `decision`: whether it is counted for a CHF.
pub(crate) fn expect(
    decision: &mut PolicyDecision,
    supi: &str,
    gpsi: Option<&str>,
    (sst, sd): (u8, Option<&str>),
) {
    let session = chf::Session {
        supi: Some(supi.to_string()).filter(|s| !crate::context::is_pei(s)),
        gpsi: gpsi.map(str::to_string),
        sst,
        sd: sd.map(str::to_string),
        named_by_pcf: decision.pcc_decisions.chf_address.clone(),
        second_named: decision.pcc_decisions.second_chf_address.clone(),
    };
    decision.pcc_decisions.counted_for_chf = chf::may_be_there(&session);
}

/// Charge session `r` from now on if it is to be, and is not yet. The caller then has the UPF
/// count ([`usage_mon::apply`]).
pub(crate) fn begin(r: &str) {
    let to_begin = |b: &PolicyBinding| {
        let decisions = &b.pcc_decisions;
        let charged = || {
            let mut rules = decisions.pcc_rules.keys();
            rules.any(|id| charging::key_of(decisions, id).is_some())
                || charging::key_of_default_flow(decisions, &b.pcc_sdf).is_some()
        };
        decisions.counted_for_chf
            && !b.usage.ended
            && b.usage.charging.is_none()
            && b.pcc_sdf_flow.is_some()
            && charged()
    };
    if !lookup_policy_binding(r).is_some_and(|b| to_begin(&b)) {
        return;
    }
    let smf_seid = crate::smf_n4_seid_for(r);
    let mut begun = None;
    crate::session_modification::update_binding(r, |b| {
        if to_begin(b) {
            let session = ChargingSession::new(b);
            begun = Some((session.charging_id, log_ue(&b.supi)));
            b.usage.smf_seid = smf_seid;
            b.usage.charging = Some(Box::new(session));
        }
    });
    if let Some((charging_id, ue)) = begun {
        log::info!("ref={r} ({ue}): charged, Charging ID {charging_id}");
        start(r, smf_seid);
    }
}

/// The PDU session of `binding` ends. Called with the bindings locked.
pub(crate) fn ends(binding: &mut PolicyBinding) {
    let Some(mut session) = binding.usage.charging.take() else {
        return;
    };
    if session.over {
        return;
    }
    refresh(&mut session, binding);
    session.ended_at = now_ms();
    let own = &mut session.information["pduSessionInformation"];
    own["stopTime"] = time(now_ms() / 1000).into();
    own["sessionStopIndicator"] = true.into();
    session.ended = true;
    binding.usage.charging = Some(session);
}

/// Bring what is said of the PDU session up to date.
fn refresh(session: &mut ChargingSession, b: &PolicyBinding) {
    let started = session.information["pduSessionInformation"]["startTime"].take();
    session.information = information(b, session.charging_id, 0);
    session.information["pduSessionInformation"]["startTime"] = started;
}

/// These ended sessions are not kept any longer.
pub(crate) fn given_up(sessions: &[ChargingSession]) {
    for session in sessions {
        SESSIONS_LOST.fetch_add(1, Relaxed);
        log::warn!(
            "Charging ID {}: the last usage of the PDU session is lost: more ended sessions wait \
             for a CHF than are kept (smf.charging.keep_sessions)",
            session.charging_id
        );
    }
}

/// After a restart: go on with the charging sessions.
pub(crate) fn restored() {
    let ended = usage_mon::ended_and_charged();
    let ended: Vec<(String, u64, u32, bool)> = (ended.into_iter())
        .filter_map(|(r, smf_seid)| {
            usage_mon::ended_charging(smf_seid, |s, _| {
                let found = s.chf_for.named_by_pcf.is_none() && !s.over;
                (r, smf_seid, s.charging_id, found)
            })
        })
        .collect();
    let all_ended = ended.len() as u32;
    let mut sessions: Vec<(String, u64, u32, bool)> = {
        let ctx = smf_self();
        let Ok(ctx) = ctx.read() else { return };
        let Ok(bindings) = ctx.policy_bindings.read() else {
            return;
        };
        let charged = bindings.iter().filter_map(|(r, b)| {
            let session = b.usage.charging.as_ref()?;
            let found = session.chf_for.named_by_pcf.is_none() && !session.over;
            Some((r.clone(), b.usage.smf_seid, session.charging_id, found))
        });
        charged.collect()
    };
    let going = sessions.len();
    sessions.extend(ended);
    if all_ended > 0 {
        log::info!("Charging: {all_ended} ended PDU session(s) still wait for a CHF");
    }
    if sessions.iter().any(|(.., found)| *found) {
        chf::was_there_before();
    }
    let ids: Vec<u32> = sessions.iter().map(|(_, _, id, _)| *id).collect();
    LAST_ID.get_or_init(|| AtomicU32::new(first_id(&ids, nextgcore_random32)));
    for (n, (r, smf_seid, ..)) in sessions.into_iter().enumerate() {
        // It may have been on its way when the SMF stopped.
        change(smf_seid, |s| {
            s.restored = true;
            if let Some(request) = &mut s.unanswered {
                request.sent = true;
            }
        });
        let spread = all_ended.saturating_mul(RESTORED_APART_MS);
        let wait = match n < going {
            true => 0,
            false => nextgcore_random32() % spread.max(1),
        };
        start_in(&r, smf_seid, Duration::from_millis(wait.into()));
    }
}

type Tasks = HashMap<u64, Arc<Notify>>;

/// The task of each charging session, by the SMF's N4 SEID.
fn tasks() -> MutexGuard<'static, Tasks> {
    static TASKS: OnceLock<Mutex<Tasks>> = OnceLock::new();
    let tasks = TASKS.get_or_init(Default::default);
    tasks.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Something changed that the task of session `smf_seid` may have to act on.
pub(crate) fn wake(smf_seid: u64) {
    if let Some(task) = tasks().get(&smf_seid) {
        task.notify_one();
    }
}

fn start(r: &str, smf_seid: u64) {
    start_in(r, smf_seid, Duration::ZERO);
}

/// A session has one task, so that its requests go out one after the other: one that it has
/// already ends.
fn start_in(r: &str, smf_seid: u64, wait: Duration) {
    let woken = Arc::new(Notify::new());
    if let Some(replaced) = tasks().insert(smf_seid, woken.clone()) {
        replaced.notify_one();
    }
    let r = r.to_string();
    tokio::spawn(async move {
        tokio::time::sleep(wait).await;
        run(&r, smf_seid, &woken).await;
        let mut tasks = tasks();
        if tasks.get(&smf_seid).is_some_and(|t| Arc::ptr_eq(t, &woken)) {
            tasks.remove(&smf_seid);
        }
    });
}

/// Change the charging session, wherever it is; `None` without one.
fn change<T>(smf_seid: u64, f: impl FnOnce(&mut ChargingSession) -> T) -> Option<T> {
    let mut out = None;
    usage_mon::with_usage_if(smf_seid, |u| {
        // A session that waits for a CHF is looked at again and again.
        let before = u.charging.clone();
        out = u.charging.as_deref_mut().map(f);
        before != u.charging
    });
    out
}

/// The session and its binding, or whether the UPF gave its last report of an ended one.
enum Now {
    Going(Box<PolicyBinding>, Box<ChargingSession>),
    Ended(Box<ChargingSession>, bool),
}

fn look(r: &str, smf_seid: u64) -> Option<Now> {
    let going = lookup_policy_binding(r).filter(|b| b.usage.smf_seid == smf_seid);
    if let Some(mut binding) = going {
        if let Some(session) = binding.usage.charging.take() {
            return Some(Now::Going(Box::new(binding), session));
        }
    }
    usage_mon::ended_charging(smf_seid, |session, complete| {
        Now::Ended(Box::new(session.clone()), complete)
    })
}

/// The task of the charging session of `r`.
async fn run(r: &str, smf_seid: u64, woken: &Arc<Notify>) {
    let mut sending = Sending::default();
    let mut end = None;
    let mut lost = false;
    loop {
        let mut until = None;
        let is_replaced = |t: &Arc<Notify>| !Arc::ptr_eq(t, woken);
        if tasks().get(&smf_seid).is_some_and(is_replaced) {
            return;
        }
        match look(r, smf_seid) {
            None => return,
            Some(Now::Going(binding, session)) => {
                if session.over {
                    return;
                }
                let conditions = Conditions::of(&binding);
                if session.is_open() {
                    if !session.triggers(&conditions, now_ms()).is_empty() {
                        close(r, smf_seid).await;
                        continue;
                    }
                    if session.conditions != conditions {
                        adopt(r, smf_seid).await;
                        continue;
                    }
                    until = session.time_limit_at();
                } else if !session.all_closed {
                    close(r, smf_seid).await;
                    continue;
                }
            }
            Some(Now::Ended(session, complete)) => {
                if session.over {
                    return usage_mon::forget_charging(smf_seid);
                }
                let end = *end.get_or_insert_with(|| {
                    // What was tried before does not count.
                    sending = Sending::default();
                    now_ms() + millis(LAST_REPORT_WAIT)
                });
                if !session.all_closed {
                    if !complete && now_ms() < end {
                        wait(woken, Some(end)).await;
                        continue;
                    }
                    if !complete {
                        log::warn!(
                            "Charging ID {}: ended without the last usage, which the UPF did \
                             not report in time",
                            session.charging_id
                        );
                        lost = true;
                        SESSIONS_LOST.fetch_add(1, Relaxed);
                    }
                    change(smf_seid, |s| {
                        let conditions = s.conditions.clone();
                        s.close(&[(FINAL.into(), true)], conditions, now_ms());
                        s.all_closed = true;
                    });
                    continue;
                }
                sending.ended = true;
                let hours = charging::settings().keep_hours;
                let kept_until = session.ended_at + i64::from(hours) * 3_600_000;
                if now_ms() >= kept_until {
                    SESSIONS_LOST.fetch_add(u64::from(!lost), Relaxed);
                    log::warn!(
                        "Charging ID {}: no CHF has taken the last usage of the PDU session in \
                         {hours} h, it is lost",
                        session.charging_id
                    );
                    return usage_mon::forget_charging(smf_seid);
                }
                until = Some(kept_until);
            }
        }
        match sending.not_before.filter(|at| *at > now_ms()) {
            Some(at) => until = Some(until.map_or(at, |u: i64| u.min(at))),
            None => {
                if let Some(request) = change(smf_seid, |s| s.next_request(now_ms())).flatten() {
                    sending.send(r, smf_seid, request).await;
                    continue;
                }
            }
        }
        wait(woken, until).await;
    }
}

fn millis(d: Duration) -> i64 {
    d.as_millis() as i64
}

/// Until something changes, or `until`, in ms since 1970.
async fn wait(woken: &Notify, until: Option<i64>) {
    let left = until.map(|at| Duration::from_millis((at - now_ms()).max(1) as u64));
    let left = left.unwrap_or(LONGEST_SLEEP).min(LONGEST_SLEEP);
    let _ = tokio::time::timeout(left, woken.notified()).await;
}

/// The conditions changed, and that is no trigger: they were not known before, or the CHF does
/// not want to hear of it.
async fn adopt(r: &str, smf_seid: u64) {
    // What ends with a policy change is closed with the conditions of before.
    let _applying = crate::SmContextLock::acquire(crate::policy_apply_locks(), r).await;
    if let Some(binding) = lookup_policy_binding(r) {
        let conditions = Conditions::of(&binding);
        change(smf_seid, |s| {
            if s.triggers(&conditions, now_ms()).is_empty() {
                s.conditions = conditions;
            }
        });
    }
}

/// Ask the UPF what it counted until now, and close it.
async fn close(r: &str, smf_seid: u64) {
    // The URRs do not change meanwhile.
    let _applying = crate::SmContextLock::acquire(crate::policy_apply_locks(), r).await;
    let Some(binding) = lookup_policy_binding(r) else {
        return;
    };
    let urrs = binding.usage.charging_urrs();
    if let Some(upf_seid) = lookup_upf_seid(r).filter(|_| !urrs.is_empty()) {
        let query = SessionModificationParams {
            query_urr_ids: urrs,
            ..Default::default()
        };
        match crate::pfcp_modify_with(smf_seid, upf_seid, &query).await {
            Ok(answer) => usage_mon::count_answer(smf_seid, &answer),
            Err(e) => log::warn!(
                "ref={r}: the UPF does not say what it counted for charging; that goes with \
                 the next report: {e}"
            ),
        }
    }
    let Some(binding) = lookup_policy_binding(r) else {
        return;
    };
    change(smf_seid, |s| {
        // The end closes the rest.
        if !s.ended {
            let conditions = Conditions::of(&binding);
            let now = now_ms();
            let triggers = match s.aborted {
                true => vec![(FINAL.into(), true)],
                false => s.triggers(&conditions, now),
            };
            s.close(&triggers, conditions, now);
            s.all_closed = s.aborted;
            refresh(s, &binding);
        }
    });
}

/// The requests of one session.
#[derive(Default)]
struct Sending {
    /// Of the request without an answer.
    attempts: u32,
    /// Those of them at the CHF that has the session now.
    here: u32,
    /// The CHFs tried for it in place of that of `resource`, and the one that is tried now.
    tried: Vec<Chf>,
    /// The PDU session has ended.
    ended: bool,
    not_before: Option<i64>,
    /// The CHF that did not take the Initial.
    failed_at: Option<Chf>,
    /// The CHF that the next Initial goes to.
    open_at: Option<Chf>,
    /// How often the CHF did not know the session since it took usage of it.
    unknown: u32,
}

/// What came of a request.
enum Outcome {
    /// The answer, and the resource created.
    Taken(Value, Option<String>),
    /// The CHF does not know the charging session.
    Unknown,
    /// It will not take it.
    Refused(String),
    /// Send it again.
    Failed(String, bool),
    /// There is no CHF now to send it to; whether that is known.
    Waits(&'static str, bool),
    /// There is no CHF for the session.
    NoChf,
}

impl Outcome {
    fn of(kind: Kind, answer: Result<(SbiResponse, Option<String>), chf::Failed>) -> Self {
        let (response, created) = match answer {
            Ok(answered) => answered,
            Err(e) if e.no_chf => return Self::NoChf,
            Err(e) => return Self::Failed(e.why, e.perhaps_processed),
        };
        let status = response.status;
        if response.is_success() {
            return match (kind, &created) {
                (Kind::Initial, None) => Self::Refused("it names no resource (Location)".into()),
                _ => Self::Taken(json_of(&response), created),
            };
        }
        let cause = json_of(&response)["cause"].as_str().map(str::to_string);
        let why = format!("status {status} {}", cause.unwrap_or_default());
        match status {
            404 if kind != Kind::Initial => Self::Unknown,
            408 | 429 | 500.. => Self::Failed(why, true),
            // The client follows a redirect to a CHF that it knows; another one it does not
            // trust. A token that is not taken is no fault of the session either.
            307 | 308 | 401 => Self::Failed(why, false),
            _ => Self::Refused(why),
        }
    }
}

/// Take what the answer says about requests without an answer.
fn hear(smf_seid: u64, answer: &Result<(SbiResponse, Option<String>), chf::Failed>) {
    if let Ok((response, _)) = answer {
        let answer = json_of(response);
        change(smf_seid, |s| s.take_handling(&answer));
    }
}

fn json_of(response: &SbiResponse) -> Value {
    let body = response.http.content.as_deref();
    body.and_then(|b| serde_json::from_str(b).ok())
        .unwrap_or_default()
}

impl Sending {
    async fn send(&mut self, r: &str, smf_seid: u64, request: Request) {
        let kind = request.kind;
        let Some(session) = change(smf_seid, |s| s.clone()) else {
            return;
        };
        let id = session.charging_id;
        // Its number and content are on disk before it is sent.
        let _ = crate::state_writer::written().await;
        let notify_uri = notify_uri(r, &session.token);
        let body = session.body(&request, &crate::self_nf_id().await, &notify_uri);
        let outcome = match (&session.resource, kind) {
            (None, _) => {
                let whom = session.chf_for.session();
                let named = self.open_at.take().map(Ok);
                match named.unwrap_or_else(|| chf::find(&whom, self.failed_at.as_ref())) {
                    Ok(chf) => {
                        let answer = chf::create(&chf, &whom, &body).await;
                        hear(smf_seid, &answer);
                        self.failed_at = Some(chf);
                        Outcome::of(kind, answer)
                    }
                    Err(NoChf::None) if session.restored && !chf::is_off() => {
                        Outcome::Waits("there is none of the CHFs of before the restart", true)
                    }
                    Err(NoChf::None) => Outcome::NoChf,
                    Err(NoChf::NotKnown) => {
                        Outcome::Waits("the NRF has not named a CHF yet", false)
                    }
                    Err(NoChf::Down) => {
                        Outcome::Waits("the NRF lists no CHF for it any more", true)
                    }
                }
            }
            (Some(resource), _) => {
                let operation = match kind {
                    Kind::Termination => "release",
                    _ => "update",
                };
                let answer = match self.tried.last() {
                    None => {
                        let answer = chf::post(&format!("{resource}/{operation}"), &body).await;
                        answer.map(|a| (a, None))
                    }
                    Some(chf) => {
                        let whom = session.chf_for.session();
                        chf::go_on_at(chf, &whom, (resource, operation), &body).await
                    }
                };
                hear(smf_seid, &answer);
                Outcome::of(kind, answer)
            }
        };
        let failed = matches!(&outcome, Outcome::Failed(..) | Outcome::Waits(_, true));
        self.outcome(r, smf_seid, (id, &request), outcome).await;
        if self.ended && self.attempts >= charging::settings().attempts {
            usage_mon::waits_for_chf(smf_seid);
        }
        if failed {
            self.here += 1;
            if self.here >= charging::settings().attempts {
                self.here = 0;
                self.no_answer(r, smf_seid);
            }
        }
    }

    /// The CHF does not answer the request, sent as often as is set (TS 32.290 §5.5.1.1, TS
    /// 32.291 Table 6.1.6.3.11-1).
    fn no_answer(&mut self, r: &str, smf_seid: u64) {
        let Some(session) = change(smf_seid, |s| s.clone()) else {
            return;
        };
        let id = session.charging_id;
        let handling = session.failure_handling;
        let handling = handling.unwrap_or(charging::settings().failure_handling);
        // An Initial has gone to each CHF already.
        if let Some(resource) = &session.resource {
            if session.failover && handling != FailureHandling::Terminate {
                let whom = session.chf_for.session();
                if let Some(chf) = chf::other_than(&whom, resource, &self.tried) {
                    log::warn!("Charging ID {id}: another CHF is asked to go on");
                    self.tried.push(chf);
                    self.not_before = None;
                    return;
                }
            }
            // From the first one again.
            self.tried.clear();
        }
        if handling != FailureHandling::Continue && !session.ended {
            if let Some(binding) = lookup_policy_binding(r) {
                let why = format!("no CHF answers (Charging ID {id}, {handling:?})");
                let cause = crate::policy::gsm_cause::NETWORK_FAILURE;
                crate::start_network_release(r, &binding, cause, &why);
            }
        }
    }

    async fn outcome(
        &mut self,
        r: &str,
        smf_seid: u64,
        (id, request): (u32, &Request),
        outcome: Outcome,
    ) {
        let kind = request.kind;
        match outcome {
            Outcome::Taken(answer, created) => {
                *self = Self {
                    unknown: self.unknown * u32::from(kind == Kind::Initial),
                    ended: self.ended,
                    ..Default::default()
                };
                let limits_changed = change(smf_seid, |s| {
                    s.unanswered = None;
                    if created.is_some() {
                        s.resource = created;
                    }
                    s.over |= kind == Kind::Termination;
                    s.take_triggers(&answer)
                });
                log::info!(
                    "Charging ID {id}: {kind:?} {} taken by the CHF, {} container(s)",
                    request.number,
                    request.containers.len()
                );
                if limits_changed == Some(true) || kind == Kind::Termination {
                    usage_mon::apply_locked(r).await;
                }
            }
            Outcome::Unknown
                if kind == Kind::Termination && request.sent && self.tried.is_empty() =>
            {
                // It took the first one, and the answer was lost.
                change(smf_seid, |s| s.over = true);
            }
            Outcome::Unknown if self.unknown < UNKNOWN_MAX => {
                // It lost the session: open it again, and give it the same usage.
                log::warn!("Charging ID {id}: the CHF does not know the session, opened again");
                self.unknown += 1;
                self.attempts += 1;
                self.later();
                // One that was asked to go on opens it.
                if let Some(chf) = self.tried.pop() {
                    self.open_at = Some(chf);
                    self.tried.clear();
                }
                change(smf_seid, |s| {
                    s.resource = None;
                    if let Some(request) = s.unanswered.take() {
                        let newer = std::mem::replace(&mut s.closed, request.containers);
                        s.closed.extend(newer);
                        for trigger in request.triggers {
                            s.report(&trigger);
                        }
                    }
                });
            }
            Outcome::Failed(why, sent) => {
                REQUESTS_FAILED.fetch_add(1, Relaxed);
                self.attempts += 1;
                let wait = self.later();
                change(smf_seid, |s| {
                    if let Some(request) = &mut s.unanswered {
                        request.sent |= sent;
                    }
                });
                log::warn!(
                    "Charging ID {id}: {kind:?} {} not taken by the CHF, sent again in \
                     {wait:?}: {why}",
                    request.number
                );
            }
            Outcome::Waits(why, _) => {
                self.attempts += 1;
                let wait = self.later();
                log::debug!("Charging ID {id}: {kind:?} waits {wait:?}: {why}");
            }
            Outcome::Unknown => {
                let why = "it opens the session and then does not know it".to_string();
                Box::pin(self.outcome(r, smf_seid, (id, request), Outcome::Refused(why))).await;
            }
            Outcome::Refused(why) => {
                REQUESTS_FAILED.fetch_add(1, Relaxed);
                SESSIONS_LOST.fetch_add(1, Relaxed);
                self.stop(r, smf_seid).await;
                log::warn!(
                    "Charging ID {id}: the CHF refused {kind:?} {}: {why}. The PDU session goes \
                     on and is not charged any more",
                    request.number
                );
            }
            Outcome::NoChf => {
                // What the UPF has counted until now.
                close(r, smf_seid).await;
                if change(smf_seid, |s| s.has_usage()) == Some(true) {
                    SESSIONS_LOST.fetch_add(1, Relaxed);
                    log::warn!(
                        "Charging ID {id}: there is no CHF for the session, which is not charged \
                         any more; its usage is lost"
                    );
                } else {
                    log::info!("Charging ID {id}: there is no CHF, the session is not charged");
                }
                self.stop(r, smf_seid).await;
            }
        }
    }

    /// The charging session is over; the UPF stops counting for it.
    async fn stop(&mut self, r: &str, smf_seid: u64) {
        change(smf_seid, |s| {
            s.over = true;
            s.unanswered = None;
            s.closed.clear();
        });
        usage_mon::apply_locked(r).await;
    }

    /// The next request waits longer than the one before.
    fn later(&mut self) -> Duration {
        let doubled = FIRST_WAIT * 2u32.pow(self.attempts.saturating_sub(1).min(10));
        let wait = doubled.min(match self.ended {
            true => LONGEST_WAIT_ENDED,
            false => LONGEST_WAIT,
        });
        self.not_before = Some(now_ms() + millis(wait));
        wait
    }
}

/// `{apiRoot}/nsmf-callback/v1/{smContextRef}/charging-notify/{token}`.
fn notify_uri(r: &str, token: &Token) -> String {
    format!(
        "{}/nsmf-callback/v1/{r}/charging-notify/{}",
        crate::self_sbi_uri(),
        token.0.as_str()
    )
}

/// Nchf_ConvergedCharging_Notify (TS 32.291 §5.2.2.5): the CHF wants a report now, or ends the
/// charging session (TS 32.290 §5.4.4).
pub(crate) fn handle_notify(r: &str, request: &SbiRequest) -> SbiResponse {
    let body = request.http.content.as_deref();
    let body: Option<Value> = body.and_then(|b| serde_json::from_str(b).ok());
    let kind = body.as_ref().and_then(|b| b["notificationType"].as_str());
    let Some(kind) = kind else {
        return crate::problem_400("MANDATORY_IE_MISSING", "notificationType is required");
    };
    let smf_seid = crate::smf_n4_seid_for(r);
    match kind {
        "ABORT_CHARGING" => {
            let id = change(smf_seid, |s| {
                s.aborted = true;
                s.charging_id
            });
            log::info!("ref={r}: the CHF ends the charging session (Charging ID {id:?})");
        }
        // Another type is of a later release: the CHF gets a report, too.
        _ => {
            change(smf_seid, |s| s.meet(REAUTHORISATION));
        }
    }
    wake(smf_seid);
    SbiResponse::with_status(204)
}

#[cfg(test)]
pub(crate) fn start_for_test(smf_seid: u64) {
    start("", smf_seid);
}

/// The task of session `smf_seid`, which lives as long as this can be upgraded.
#[cfg(test)]
pub(crate) fn task_for_test(smf_seid: u64) -> std::sync::Weak<Notify> {
    tasks().get(&smf_seid).map(Arc::downgrade).expect("a task")
}

#[cfg(test)]
pub(crate) fn lost_for_test() -> u64 {
    SESSIONS_LOST.load(Relaxed)
}

pub(crate) fn render(out: &mut String) {
    let write = |out: &mut String, name, help, value: &AtomicU64| {
        nextgcore_metrics::nf::write_metric(out, name, "counter", help, value.load(Relaxed));
    };
    write(
        out,
        "smf_charging_requests_failed_total",
        "Charging Data Requests that the CHF did not answer or did not take",
        &REQUESTS_FAILED,
    );
    write(
        out,
        "smf_charging_sessions_lost_total",
        "PDU sessions of whose usage a part went to no CHF: none took it, or the UPF did not give the last of it",
        &SESSIONS_LOST,
    );
    nextgcore_metrics::nf::write_metric(
        out,
        "smf_charging_sessions_kept",
        "gauge",
        "Ended PDU sessions whose last usage no CHF has taken yet",
        usage_mon::kept_count() as u64,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(total: u64, at: i64) -> UsageReport {
        UsageReport {
            usage: Usage {
                total,
                uplink: total,
                ..Default::default()
            },
            first: Some(at),
            last: Some(at + 5),
            ..Default::default()
        }
    }

    /// However long no CHF answers, the containers are bounded and no usage is lost.
    #[test]
    fn the_containers_are_bounded_and_the_usage_is_not_2737() {
        let mut session = ChargingSession::new(&PolicyBinding::snapshot_default());
        let key = |rating_group| Key {
            rating_group,
            service_id: None,
            time: false,
            volume: true,
        };
        for n in 0..3 * CONTAINERS_KEPT as i64 {
            session.count(key(1), &report(4, 1000 + n));
            session.count(key(2), &report(3, 1000 + n));
            session.count(key(1), &report(6, 1000 + n));
            session.close(&[(TIME_LIMIT.into(), true)], Conditions::default(), n);
        }
        assert_eq!(session.closed.len(), CONTAINERS_KEPT);
        let of = |group| {
            let of_group = session.closed.iter().map(|c| &c.counted);
            let of_group = of_group.filter(move |o| o.key.rating_group == group);
            of_group.map(|o| o.usage.total).sum::<u64>()
        };
        assert_eq!((of(1), of(2)), (3000, 900));
        let first = session.closed.iter().filter_map(|c| c.counted.first).min();
        let last = session.closed.iter().filter_map(|c| c.counted.last).max();
        assert_eq!((first, last), (Some(1000), Some(1304)));
        let merged = session.closed.last().unwrap();
        assert!(merged.counted.first < merged.counted.last.map(|l| l - 5));
    }

    /// The time limit is since the last report. A change that waits for the next report does not
    /// move it, an immediate trigger and the limit of the changes do.
    #[test]
    fn a_deferred_trigger_does_not_move_the_time_limit_2737() {
        let mut session = ChargingSession::new(&PolicyBinding::snapshot_default());
        (session.time_limit, session.changes_limit) = (Some(1800), Some(3));
        session.reported = 0;
        let mut close = |trigger: &str, immediate, at| {
            let triggers = [(trigger.to_string(), immediate)];
            session.close(&triggers, Conditions::default(), at);
            session.time_limit_at().unwrap() - 1_800_000
        };
        assert_eq!(close("USER_LOCATION_CHANGE", false, 10), 0);
        assert_eq!(close("PLMN_CHANGE", true, 20), 20);
        assert_eq!(close("USER_LOCATION_CHANGE", false, 30), 30, "the third");
        session.changes = 0;
        session.close(&[(TIME_LIMIT.into(), true)], Conditions::default(), 40);
        assert_eq!(session.reported, 40, "also while no CHF answers");
    }

    /// What the CHF says about requests without an answer holds until it says something else.
    #[test]
    fn the_chf_says_what_a_failure_means_2737() {
        let mut session = ChargingSession::new(&PolicyBinding::snapshot_default());
        let mut hear = |answer: Value| {
            session.take_handling(&answer);
            (session.failure_handling, session.failover)
        };
        let handling = |name: &str| json!({ "invocationResult": { "failureHandling": name } });
        assert_eq!(hear(json!({})), (None, false));
        let terminate = Some(FailureHandling::Terminate);
        assert_eq!(hear(handling("TERMINATE")), (terminate, false));
        let supported = json!({ "sessionFailover": "FAILOVER_SUPPORTED" });
        assert_eq!(hear(supported), (terminate, true));
        assert_eq!(hear(json!({})), (terminate, true));
        assert_eq!(hear(handling("LATER_RELEASE")), (terminate, true));
        let retry = Some(FailureHandling::RetryAndTerminate);
        assert_eq!(hear(handling("RETRY_AND_TERMINATE")), (retry, true));
        let not = json!({ "sessionFailover": "FAILOVER_NOT_SUPPORTED" });
        assert_eq!(hear(not), (retry, false));
        assert_eq!(
            hear(handling("CONTINUE")).0,
            Some(FailureHandling::Continue)
        );
    }

    /// A new session does not get the Charging ID of a restored one.
    #[test]
    fn the_charging_ids_begin_beside_the_restored_ones_2737() {
        let mut random = [90, u32::MAX - 5, 101, 7].into_iter();
        let mut first = |restored: &[u32]| first_id(restored, || random.next().unwrap());
        // 90 comes to 100 soon, and the end of the numbers to 3.
        assert_eq!(first(&[100, 3]), 101);
        assert_eq!(first(&[]), 7);
    }

    /// Restored IDs all over the numbers leave no gap. The start of the SMF does not hang.
    #[test]
    fn the_first_charging_id_is_found_without_a_gap_2737() {
        let mut restored: Vec<u32> = (0..512).map(|n| n * (IDS_FREE / 2)).collect();
        restored.extend([1, 2]);
        let mut tries = 0;
        let first = first_id(&restored, || {
            tries += 1;
            assert!(tries <= FIRST_ID_TRIES, "it has an end");
            0
        });
        assert_eq!((first, tries), (3, FIRST_ID_TRIES));
    }

    /// A key that is not counted any more is closed by itself, at once if it was the last one of
    /// its rating group.
    #[test]
    fn a_key_that_ends_is_closed_alone_2737() {
        let mut session = ChargingSession::new(&PolicyBinding::snapshot_default());
        let key = |rating_group, service| Key {
            rating_group,
            service_id: Some(service),
            time: false,
            volume: true,
        };
        let (a, b, c) = (key(1, 1), key(1, 2), key(2, 1));
        for key in [a, b, c] {
            session.count(key, &report(10, 1000));
        }
        session.flows_ended(&[b, c]);
        assert!(!session.is_due(), "the rating group goes on");
        session.flows_ended(&[b]);
        assert!(session.is_due());
        let closed: Vec<_> = (session.closed.iter())
            .map(|x| (x.counted.key, x.triggers[0].1))
            .collect();
        assert_eq!(closed, [(a, false), (c, true)]);
        assert_eq!(session.open.len(), 1);
    }
}
