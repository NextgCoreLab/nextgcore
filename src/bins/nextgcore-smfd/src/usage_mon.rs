//! Usage monitoring control, the SMF's part (#3157, TS 29.512 §4.2.6.5.3, §4.2.4.10,
//! §4.2.5.3, feature UMC).
//!
//! The PCF gives limits in `umDecs` and names one in the session rule (`refUmData`: the
//! whole session) or in PCC rules (their traffic). For each limit in use with a threshold
//! the UPF gets a URR of its own beside the session's ([`crate::SESSION_URR_ID`]), named by
//! the PDRs of the session or of the rules ([`Plan`]). What the URRs measured is collected
//! per limit ([`UsageMonitoring::pending`]) until the PCF has taken it:
//! - at a threshold, and for the rest when a limit ends or the PCF asks (`lastReqUsageData`),
//!   in an Npcf_SMPolicyControl_Update with `US_RE` ([`spawn_report`]). One that the PCF
//!   could not take is sent again until it does or the session ends. Its answer has the next
//!   thresholds; a limit without one is no longer monitored (§4.2.4.10.1);
//! - at the end of the session in the Npcf_SMPolicyControl_Delete, which waits for the
//!   last report of the UPF ([`last_usage`]).
//!
//! The reports are told apart by URR ID and UR-SEQN (TS 29.244 §5.2.2.3), so one sent again
//! is counted once. No URR ID is used twice in a session.
//!
//! Not supported: `monitoringTime` with its thresholds for after it (the UPF of this core has
//! no Monitoring Time), which is logged; a session moved from EPS; the dedicated bearers of a
//! session moved to EPS.
//!
//! The URRs of a charging session (#2737, [`crate::charging_session`]) are kept in line here,
//! too, since a PDR names both kinds; what they measured goes to that session.
//!
//! When the PCF refused an update, the next one has its usage and what came since. When there
//! was no answer, the PCF may have counted it: then the same one is sent again with the same
//! idempotency key (TS 29.500 §5.2.8). A PCF that does not look at the key counts it twice, as
//! does any PCF when the session ends before the answer.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::charging::{self, Key};
use crate::charging_session::{self, ChargingSession};
use crate::context::{smf_self, PolicyBinding};
use crate::final_unit::Action;
use crate::n4_build::{
    apply_action, modify_flags, pfcp_ie, reporting_trigger, FarParams, PdrParams,
    SessionModificationParams, UrrParams,
};
use crate::pcc_sdf::{self, SdfRule};
use crate::policy::{self, PccDecisions};
use crate::quota::Gate;
use crate::sm_policy_association::{RequestInfo, SmPolicyAssociation};
use crate::SESSION_URR_ID;

/// The URR IDs of the limits are above this.
const URR_ID_BASE: u32 = 0x100;
/// The FAR of a URR for the traffic without a quota has its ID with this bit: no other FAR of a
/// session has it, and no URR ID is used twice.
const QUOTA_FAR: u32 = 0x4000_0000;
/// How many ended URRs are remembered, for a report sent again after their end.
const ENDED_KEPT: usize = 8;
/// How many reports of one URR are remembered.
const REPORTS_KEPT: usize = 16;
/// The wait before a report is sent again, doubled up to [`LONGEST_WAIT`].
const FIRST_WAIT: Duration = Duration::from_millis(if cfg!(test) { 20 } else { 1000 });
const LONGEST_WAIT: Duration = Duration::from_secs(60);
/// How long the delete of an SM policy waits for the last report of the UPF.
const LAST_REPORT_WAIT: Duration = Duration::from_secs(if cfg!(test) { 3 } else { 10 });
/// How long the usage of an ended session is kept for that delete.
const ENDED_SESSION_KEPT: Duration = Duration::from_secs(120);

/// Used volume in bytes and time in seconds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Usage {
    pub total: u64,
    pub uplink: u64,
    pub downlink: u64,
    pub time: u64,
}

impl Usage {
    pub(crate) fn is_zero(&self) -> bool {
        *self == Self::default()
    }

    pub(crate) fn with(&self, other: &Usage, f: impl Fn(u64, u64) -> u64) -> Self {
        Self {
            total: f(self.total, other.total),
            uplink: f(self.uplink, other.uplink),
            downlink: f(self.downlink, other.downlink),
            time: f(self.time, other.time),
        }
    }
}

/// Usage by limit (`umId`).
pub type UsageByLimit = BTreeMap<String, Usage>;

/// `accuUsageReports` of `usage` (TS 29.512 §5.6.2.18).
pub fn accumulated(usage: &UsageByLimit) -> Vec<Value> {
    let report = |(id, u): (&String, &Usage)| {
        let mut report = json!({ "refUmIds": id });
        if (u.total, u.uplink, u.downlink) != (0, 0, 0) {
            report["volUsage"] = json!(u.total);
            report["volUsageUplink"] = json!(u.uplink);
            report["volUsageDownlink"] = json!(u.downlink);
        }
        if u.time > 0 {
            report["timeUsage"] = json!(u.time);
        }
        report
    };
    usage.iter().map(report).collect()
}

/// The thresholds of a limit; `volume` is total, uplink, downlink.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Thresholds {
    pub volume: Option<(Option<u64>, Option<u64>, Option<u64>)>,
    pub time: Option<u32>,
    /// `inactivityTime`: the time without a packet after which time is not counted.
    pub inactivity: Option<u32>,
    /// Without thresholds: whether time and volume are counted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub only_counts: Option<(bool, bool)>,
    /// In place of the others for the URR of a rating group.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gate: Option<Gate>,
}

/// The members of `UsageMonitoringData` a report uses up.
const THRESHOLDS: [&str; 4] = [
    "volumeThreshold",
    "volumeThresholdUplink",
    "volumeThresholdDownlink",
    "timeThreshold",
];

impl Thresholds {
    /// Those of a `UsageMonitoringData`; `None` when it has none, and nothing is monitored.
    fn of(data: &Value) -> Option<Self> {
        let volume = |member| data.get(member).and_then(Value::as_u64);
        let seconds = |member| {
            let s = data.get(member).and_then(Value::as_u64)?;
            Some(u32::try_from(s).unwrap_or(u32::MAX))
        };
        let volumes = THRESHOLDS[..3].iter().map(|m| volume(*m));
        let volumes: Vec<Option<u64>> = volumes.collect();
        let time = seconds(THRESHOLDS[3]);
        let any = volumes.iter().any(Option::is_some);
        (any || time.is_some()).then(|| Self {
            volume: any.then(|| (volumes[0], volumes[1], volumes[2])),
            time,
            inactivity: time.and_then(|_| seconds("inactivityTime")),
            only_counts: None,
            gate: None,
        })
    }

    /// What an Update URR cannot change, since an IE left out changes nothing.
    fn kind(&self) -> (bool, bool, Option<u32>, Option<(bool, bool)>, bool) {
        (
            self.volume.is_some(),
            self.time.is_some(),
            self.inactivity,
            self.only_counts,
            self.gate.is_some(),
        )
    }
}

/// What a URR of a charging session counts.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "camelCase")]
pub enum Charged {
    /// The traffic with this key.
    Traffic(Key),
    /// All charged traffic, for the volume limit of the session.
    Session,
}

/// What a URR counts for.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum For {
    /// A limit of the PCF (`umId`).
    Limit(String),
    Charging(Charged),
    /// A rating group with a quota, or with a limit of its own.
    Group(u32),
}

/// No end, for an IE that an Update URR cannot take away.
const NO_VOLUME: u64 = u64::MAX;
const NO_TIME: u32 = u32::MAX;

/// A URR of a limit or of a charging session at the UPF.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Urr {
    pub id: u32,
    /// Empty for one of a charging session, and for one of a limit that is no longer in use
    /// ([`UsageMonitoring::starts_anew`]).
    pub um_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub charged: Option<Charged>,
    /// The rating group, for the URR of its quota.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<u32>,
    pub thresholds: Thresholds,
    /// What the UPF does without a quota. An Update URR cannot take it away, so another one is
    /// another URR.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<Action>,
    /// The UPF removed it.
    pub ended: bool,
    /// The UR-SEQNs of its last reports.
    pub reports: Vec<u32>,
}

impl Urr {
    fn counts_for(&self, what: &For) -> bool {
        match what {
            For::Limit(um_id) => (self.charged, self.group) == (None, None) && self.um_id == *um_id,
            For::Charging(charged) => self.charged == Some(*charged),
            For::Group(group) => self.group == Some(*group),
        }
    }

    fn params(&self) -> UrrParams {
        if let Some(gate) = &self.thresholds.gate {
            return self.gate_params(gate);
        }
        let t = &self.thresholds;
        let (time, volume) = (t.only_counts).unwrap_or((t.time.is_some(), t.volume.is_some()));
        let trigger = |on: bool, bit| if on { bit } else { 0 };
        UrrParams {
            urr_id: self.id,
            measurement_method: (time, volume, false),
            reporting_triggers: trigger(t.volume.is_some(), reporting_trigger::VOLTH)
                | trigger(t.time.is_some(), reporting_trigger::TIMTH),
            volume_threshold: t.volume,
            time_threshold: t.time,
            inactivity_detection_time: t.inactivity,
            ..Default::default()
        }
    }

    /// The FAR for its traffic without a quota.
    fn quota_far(&self) -> Option<FarParams> {
        let url = self.action.as_ref()?.redirect.clone()?;
        Some(FarParams {
            far_id: QUOTA_FAR | self.id,
            apply_action: apply_action::FORW,
            // "to forward the HTTP response message" (TS 29.244 §5.4.7).
            destination_interface: Some(crate::n4_build::interface::ACCESS),
            redirect: Some(url),
            ..Default::default()
        })
    }

    /// It has all limits, so that an Update URR can change each of them.
    fn gate_params(&self, gate: &Gate) -> UrrParams {
        let volumes = |v| match v {
            (None, None, None) => (Some(NO_VOLUME), None, None),
            v => v,
        };
        UrrParams {
            urr_id: self.id,
            measurement_method: (true, true, false),
            reporting_triggers: reporting_trigger::VOLTH
                | reporting_trigger::TIMTH
                | reporting_trigger::VOLQU
                | reporting_trigger::TIMQU,
            volume_threshold: Some(volumes(gate.volume_threshold)),
            time_threshold: Some(gate.time_threshold.unwrap_or(NO_TIME)),
            volume_quota: Some(volumes(gate.volume)),
            time_quota: Some(gate.time.unwrap_or(NO_TIME)),
            quota_far_id: self.quota_far().map(|f| f.far_id),
            exempted: (self.action.as_ref()).map_or_else(Vec::new, |a| a.open.clone()),
            ..Default::default()
        }
    }
}

/// Usage monitoring of one session. Part of its policy binding, and of the durable state.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct UsageMonitoring {
    /// The SMF's N4 SEID of the session, 0 until a limit was in use.
    pub smf_seid: u64,
    pub urrs: Vec<Urr>,
    pub last_urr_id: u32,
    /// The URRs of the limits that each PDR names.
    pub pdrs: BTreeMap<u16, BTreeSet<u32>>,
    /// URRs that a modification that timed out may have created; `pdrs` is then not sure.
    pub unconfirmed: BTreeSet<u32>,
    pub unsure: bool,
    /// Measured, and not taken by the PCF yet.
    pub pending: UsageByLimit,
    /// The part of `pending` in an update that has no answer yet, or got none.
    pub unanswered: Option<Unanswered>,
    /// The session at the CHF.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub charging: Option<Box<ChargingSession>>,
    /// What it was goes to the PCF and the CHF; nothing begins any more ([`session_ends`]).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub ended: bool,
}

/// The monitoring for a PCF: its limits by URR ID, and what it has not taken.
pub(crate) struct Monitored {
    limits: BTreeMap<u32, String>,
    pending: UsageByLimit,
    unanswered: Option<Unanswered>,
}

/// An update that the PCF may have processed.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Unanswered {
    pub idempotency_key: String,
    pub usage: UsageByLimit,
}

impl UsageMonitoring {
    pub(crate) fn live(&self) -> impl Iterator<Item = &Urr> {
        self.urrs.iter().filter(|u| !u.ended)
    }

    fn live_id(&self, what: &For) -> Option<u32> {
        self.live().find(|u| u.counts_for(what)).map(|u| u.id)
    }

    /// The live URRs of the charging session.
    pub(crate) fn charging_urrs(&self) -> Vec<u32> {
        let own = (self.live()).filter(|u| u.charged.is_some() || u.group.is_some());
        own.map(|u| u.id).collect()
    }

    /// The URR of rating group `group`.
    pub(crate) fn group_urr(&self, group: u32) -> Option<u32> {
        self.live_id(&For::Group(group))
    }

    /// Whether the UPF does not have the gates that `session` wants.
    pub(crate) fn gates_wait(&self, session: &ChargingSession) -> bool {
        let at_upf = |group| {
            let urr = self.live().find(|u| u.group == Some(group))?;
            urr.thresholds.gate
        };
        let mut gates = session.gates();
        gates.any(|(group, gate)| at_upf(group) != Some(gate))
    }

    /// The thresholds of the URR for `what`; `None` when there is nothing to count.
    fn thresholds(&self, what: &For, decisions: &PccDecisions) -> Option<Thresholds> {
        match what {
            For::Limit(um_id) => Thresholds::of(decisions.um_decs.get(um_id)?),
            For::Charging(Charged::Traffic(key)) => Some(Thresholds {
                // The CHF chooses what the quota is of.
                only_counts: Some((key.time || key.online, key.volume || key.online)),
                ..Default::default()
            }),
            For::Group(group) => {
                let mut gates = self.charging.as_ref()?.gates();
                let (_, gate) = gates.find(|(of, _)| of == group)?;
                Some(Thresholds {
                    gate: Some(gate),
                    ..Default::default()
                })
            }
            For::Charging(Charged::Session) => {
                let limit = self.charging.as_ref()?.volume_limit()?;
                Some(Thresholds {
                    volume: Some((Some(limit), None, None)),
                    ..Default::default()
                })
            }
        }
    }

    /// Count a report of the UPF; not one of another URR, and none twice.
    fn count(&mut self, report: &UsageReport) {
        let Some(urr) = self.urrs.iter_mut().find(|u| u.id == report.urr_id) else {
            return;
        };
        let Some(seqn) = report.seqn else {
            log::warn!(
                "Usage Report of URR {} without a UR-SEQN: not counted",
                urr.id
            );
            return;
        };
        if urr.reports.contains(&seqn) {
            log::info!(
                "Usage Report {seqn} of URR {} came again: counted once",
                urr.id
            );
            return;
        }
        if urr.reports.len() == REPORTS_KEPT {
            urr.reports.remove(0);
        }
        urr.reports.push(seqn);
        if let Some(group) = urr.group {
            let gate = urr.thresholds.gate.map_or(0, |g| g.number);
            if let Some(session) = &mut self.charging {
                session.count_group(group, report, gate);
            }
        } else if let Some(charged) = urr.charged {
            if let (Charged::Traffic(key), Some(session)) = (charged, &mut self.charging) {
                session.count(key, report);
            }
        } else if !report.usage.is_zero() && !urr.um_id.is_empty() {
            let pending = self.pending.entry(urr.um_id.clone()).or_default();
            *pending = pending.with(&report.usage, u64::saturating_add);
        }
    }

    fn count_all(&mut self, reports: &[UsageReport]) {
        reports.iter().for_each(|r| self.count(r));
    }

    /// The PCF that gave the limits has lost them (#4027): what was used until now counts for
    /// none, and the next [`apply`] counts from nothing for the limits that another PCF gives.
    /// The charging session goes on. What there was, for [`Self::goes_on`].
    pub(crate) fn starts_anew(&mut self) -> Monitored {
        let limits = self.urrs.iter_mut().filter(|u| !u.um_id.is_empty());
        Monitored {
            limits: limits
                .map(|u| (u.id, std::mem::take(&mut u.um_id)))
                .collect(),
            pending: std::mem::take(&mut self.pending),
            unanswered: self.unanswered.take(),
        }
    }

    /// Undo [`Self::starts_anew`].
    pub(crate) fn goes_on(&mut self, was: Monitored) {
        for urr in &mut self.urrs {
            if let Some(um_id) = was.limits.get(&urr.id) {
                urr.um_id.clone_from(um_id);
            }
        }
        self.pending = was.pending;
        self.unanswered = was.unanswered;
    }

    /// The PCF has `sent`, or will not take it.
    fn settled(&mut self, sent: &UsageByLimit) {
        for (id, usage) in sent {
            if let Some(pending) = self.pending.get_mut(id) {
                *pending = pending.with(usage, u64::saturating_sub);
            }
        }
        self.pending.retain(|_, u| !u.is_zero());
        self.unanswered = None;
    }

    /// The PCF will not take `sent`, the report with `idempotency_key`. That is nothing when the
    /// monitoring started anew in the meantime.
    fn refused(&mut self, idempotency_key: &str, sent: &UsageByLimit) {
        let is_it = |u: &Unanswered| u.idempotency_key == idempotency_key;
        if self.unanswered.as_ref().is_some_and(is_it) {
            self.settled(sent);
        }
    }

    /// The UPF has done `plan`.
    fn done(&mut self, plan: &Plan) {
        for urr in &mut self.urrs {
            urr.ended |= plan.remove.contains(&urr.id);
            if let Some(new) = plan.update.iter().find(|u| u.id == urr.id) {
                urr.thresholds = new.thresholds;
            }
        }
        self.urrs.extend(plan.create.iter().cloned());
        let ended = self.urrs.iter().filter(|u| u.ended).count();
        let mut forget = ended.saturating_sub(ENDED_KEPT);
        self.urrs.retain(|u| {
            let keep = !u.ended || forget == 0;
            forget -= usize::from(!keep);
            keep
        });
        let live = self.live().filter_map(|u| match u.charged {
            Some(Charged::Traffic(key)) => Some(key),
            _ => None,
        });
        let live: Vec<Key> = live.collect();
        if let Some(session) = &mut self.charging {
            session.flows_ended(&live);
        }
        self.pdrs = plan.pdrs.clone();
        self.unconfirmed.clear();
        self.unsure = false;
    }
}

/// What the UPF is to change so that it counts for the limits in use.
#[derive(Debug, Default, PartialEq)]
struct Plan {
    create: Vec<Urr>,
    update: Vec<Urr>,
    remove: Vec<u32>,
    /// The FARs of the URRs that are removed.
    remove_fars: Vec<u32>,
    query: Vec<u32>,
    /// The URRs of the limits for each PDR of the session once done, and the PDRs to change.
    pdrs: BTreeMap<u16, BTreeSet<u32>>,
    changed_pdrs: Vec<u16>,
}

impl Plan {
    fn is_empty(&self) -> bool {
        self.create.is_empty()
            && self.update.is_empty()
            && self.remove.is_empty()
            && self.query.is_empty()
            && self.changed_pdrs.is_empty()
    }

    fn modification(&self) -> SessionModificationParams {
        let limits = modify_flags::URR_VOLUME_THRESH
            | modify_flags::URR_TIME_THRESH
            | modify_flags::URR_VOLUME_QUOTA
            | modify_flags::URR_TIME_QUOTA;
        SessionModificationParams {
            create_fars: self.create.iter().filter_map(Urr::quota_far).collect(),
            remove_far_ids: self.remove_fars.clone(),
            create_urrs: self.create.iter().map(Urr::params).collect(),
            update_urrs: (self.update.iter()).map(|u| (u.params(), limits)).collect(),
            remove_urr_ids: self.remove.clone(),
            query_urr_ids: self.query.clone(),
            update_pdr_urrs: (self.changed_pdrs.iter())
                .map(|pdr| {
                    let limits = self.pdrs.get(pdr).into_iter().flatten().copied();
                    let urrs = std::iter::once(SESSION_URR_ID).chain(limits);
                    (*pdr, urrs.collect())
                })
                .collect(),
            ..Default::default()
        }
    }
}

/// What the traffic of each PDR counts for: PDRs 1 and 2 are the default flow,
/// the others are of `rules`, the PCC rules at the UPF.
fn limits_of_pdrs(
    now: &UsageMonitoring,
    decisions: &PccDecisions,
    rules: &[SdfRule],
) -> BTreeMap<u16, BTreeSet<For>> {
    let is_charged = now.charging.as_ref().is_some_and(|c| c.is_open());
    let charged = |key: Option<Key>| {
        let session = now.charging.as_ref();
        let has_gate = |k: &Key| {
            session.is_some_and(|s| {
                (s.is_open() || s.refused && k.online) && s.has_gate(k.rating_group)
            })
        };
        let group = key.filter(has_gate).map(|k| For::Group(k.rating_group));
        let key = key.filter(|_| is_charged);
        let of_session = key.map(|_| For::Charging(Charged::Session));
        let of_key = key.map(|k| For::Charging(Charged::Traffic(k)));
        of_key.into_iter().chain(of_session).chain(group)
    };
    let session = decisions.session_um_id();
    let excluded = excluded_rules(decisions);
    let of_rule = |id: &str| rule_limit(decisions, id).map(|l| For::Limit(l.to_string()));
    let session_unless = |out: bool| session.filter(|_| !out).map(|l| For::Limit(l.to_string()));
    // A rule without PDRs of its own is the default flow ([`needs_pdrs`]).
    let default: Vec<&str> = (decisions.pcc_rules.keys())
        .map(String::as_str)
        .filter(|id| pcc_sdf::enabled() && !rules.iter().any(|r| r.rule_id == **id))
        .collect();
    let default_out = default.iter().any(|id| excluded.contains(id));
    let default: BTreeSet<For> = (default.iter())
        .filter_map(|id| of_rule(id))
        .chain(session_unless(default_out))
        .chain(charged(charging::key_of_default_flow(decisions, rules)))
        .collect();
    let mut pdrs = BTreeMap::from([(1, default.clone()), (2, default)]);
    for rule in rules {
        let limits: BTreeSet<For> = of_rule(&rule.rule_id)
            .into_iter()
            .chain(session_unless(excluded.contains(rule.rule_id.as_str())))
            .chain(charged(charging::key_of(decisions, &rule.rule_id)))
            .collect();
        for pdr in rule.dl_pdr_ids.iter().chain(&rule.ul_pdr_ids) {
            pdrs.insert(*pdr, limits.clone());
        }
    }
    pdrs
}

/// The limit that PCC rule `id` names (`refUmData`, of which there is one at most).
fn rule_limit<'a>(decisions: &'a PccDecisions, id: &str) -> Option<&'a str> {
    let refs = decisions.pcc_rules.get(id)?.get("refUmData")?;
    refs.as_array()?.first()?.as_str()
}

/// The PCC rules whose traffic does not count for the session's limit.
fn excluded_rules(decisions: &PccDecisions) -> BTreeSet<&str> {
    let limit = decisions.session_um_id();
    let data = limit.and_then(|id| decisions.um_decs.get(id));
    let rules = data.and_then(|d| d.get("exUsagePccRuleIds"));
    let rules = rules.and_then(Value::as_array);
    rules
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect()
}

/// Whether PCC rule `id` needs PDRs of its own to be counted right.
pub(crate) fn needs_pdrs(decisions: &PccDecisions, id: &str) -> bool {
    rule_limit(decisions, id).is_some_and(|um| decisions.um_decs.contains_key(um))
        || excluded_rules(decisions).contains(id)
}

/// `actions` is what the UPF is to do without a quota, for each rating group.
fn plan(
    now: &UsageMonitoring,
    decisions: &PccDecisions,
    rules: &[SdfRule],
    actions: &BTreeMap<u32, Action>,
) -> Plan {
    let limits = limits_of_pdrs(now, decisions, rules);
    let in_use: BTreeSet<&For> = limits.values().flatten().collect();
    let mut plan = Plan::default();
    let mut last = now.last_urr_id.max(URR_ID_BASE);
    let mut ids: BTreeMap<&For, u32> = BTreeMap::new();
    for what in in_use {
        let Some(thresholds) = now.thresholds(what, decisions) else {
            continue;
        };
        let urr = now.live().find(|u| u.counts_for(what));
        let action = match what {
            For::Group(group) => actions.get(group),
            _ => None,
        };
        let is_same =
            |u: &&Urr| u.thresholds.kind() == thresholds.kind() && u.action.as_ref() == action;
        match urr.filter(is_same) {
            Some(urr) => {
                ids.insert(what, urr.id);
                if urr.thresholds != thresholds {
                    plan.update.push(Urr {
                        thresholds,
                        ..urr.clone()
                    });
                }
            }
            None => {
                last += 1;
                ids.insert(what, last);
                let (um_id, charged, group) = match what {
                    For::Limit(um_id) => (um_id.clone(), None, None),
                    For::Charging(charged) => (String::new(), Some(*charged), None),
                    For::Group(group) => (String::new(), None, Some(*group)),
                };
                plan.create.push(Urr {
                    id: last,
                    um_id,
                    charged,
                    group,
                    thresholds,
                    action: action.cloned(),
                    ended: false,
                    reports: Vec::new(),
                });
            }
        }
    }
    let kept: BTreeSet<u32> = ids.values().copied().collect();
    let gone = now.live().map(|u| u.id).filter(|id| !kept.contains(id));
    let gone: Vec<u32> = gone.collect();
    plan.remove_fars = (now.live())
        .filter(|u| gone.contains(&u.id))
        .filter_map(|u| Some(u.quota_far()?.far_id))
        .collect();
    plan.remove = gone
        .into_iter()
        .chain(now.unconfirmed.iter().copied())
        .collect();
    let asked = decisions.asked_usage();
    plan.query = (now.live())
        .filter(|u| kept.contains(&u.id) && asked.includes(&u.um_id))
        .map(|u| u.id)
        .collect();
    for (pdr, limits) in &limits {
        let urrs = limits.iter().filter_map(|l| ids.get(l).copied());
        plan.pdrs.insert(*pdr, urrs.collect());
    }
    let named = |pdrs: &BTreeMap<u16, BTreeSet<u32>>, pdr: &u16| pdrs.get(pdr).cloned();
    plan.changed_pdrs = (plan.pdrs.iter())
        .filter(|(pdr, urrs)| now.unsure || named(&now.pdrs, pdr).unwrap_or_default() != **urrs)
        .map(|(pdr, _)| *pdr)
        .collect();
    plan
}

/// Have the charging session of `usage` hold a quota for each rating group with online traffic.
pub(crate) fn hold_quotas(
    usage: &mut UsageMonitoring,
    decisions: &PccDecisions,
    rules: &[SdfRule],
) {
    let own = rules
        .iter()
        .map(|r| charging::key_of(decisions, &r.rule_id));
    let keys = own.chain([charging::key_of_default_flow(decisions, rules)]);
    let online: BTreeMap<u32, bool> = (keys.flatten().filter(|k| k.online))
        .map(|k| {
            (
                k.rating_group,
                charging::may_start(decisions, k.rating_group),
            )
        })
        .collect();
    if let Some(session) = &mut usage.charging {
        session.hold_quotas(&online);
    }
}

/// The IDs of the URRs that the session would get.
#[cfg(test)]
pub(crate) fn planned_ids_for_test(b: &PolicyBinding) -> Vec<u32> {
    let plan = plan(&b.usage, &b.pcc_decisions, &b.pcc_sdf, &BTreeMap::new());
    plan.create.iter().map(|u| u.id).collect()
}

/// What the UPF is to do with the traffic of each rating group whose last quota is used up.
async fn actions(r: &str, binding: &PolicyBinding) -> BTreeMap<u32, Action> {
    let usage = &binding.usage;
    let final_units = (usage.charging.as_deref()).map_or_else(Vec::new, |s| s.final_units());
    if final_units.is_empty() {
        return BTreeMap::new();
    }
    let features = match crate::pfcp_path::client_for_session(crate::smf_n4_seid_for(r)) {
        Some(client) => client.association().await.up_function_features,
        None => None,
    };
    let Some(features) = features else {
        // Not known now: what the UPF has stays.
        let urrs = usage.live();
        return urrs
            .filter_map(|u| Some((u.group?, u.action.clone()?)))
            .collect();
    };
    let dns = crate::dns_servers_for_ue(
        binding.ue_address(),
        binding.easdf_dns_servers(),
        crate::epco_config().0,
    );
    let settings = charging::settings();
    let mut actions = BTreeMap::new();
    for (group, final_unit) in final_units {
        let (action, not_done) = final_unit.action(&features, &dns, &settings);
        for why in not_done {
            charging::action_not_done(why, &binding.dnn);
        }
        actions.extend(action.map(|a| (group, a)));
    }
    actions
}

/// Bring the URRs at the UPF in line with the decisions and the PCC rules that session `r`
/// holds. The caller has the session's policy lock ([`crate::policy_apply_locks`]).
pub(crate) async fn apply(r: &str) {
    let Some(mut binding) = crate::lookup_policy_binding(r) else {
        return;
    };
    let before = binding.usage.clone();
    hold_quotas(&mut binding.usage, &binding.pcc_decisions, &binding.pcc_sdf);
    if binding.usage != before {
        change(r, |b| {
            hold_quotas(&mut b.usage, &b.pcc_decisions, &b.pcc_sdf);
            binding.usage = b.usage.clone();
        });
    }
    let actions = actions(r, &binding).await;
    let plan = plan(
        &binding.usage,
        &binding.pcc_decisions,
        &binding.pcc_sdf,
        &actions,
    );
    if plan.is_empty() {
        charging_session::wake(binding.usage.smf_seid);
        return;
    }
    let Some(upf_seid) = crate::lookup_upf_seid(r) else {
        return;
    };
    if binding.pcc_sdf_flow.is_none() {
        log::warn!(
            "Usage monitoring on ref={r} is not done: the session is from EPS, or from an \
             older state file"
        );
        return;
    }
    for urr in &plan.create {
        let data = binding.pcc_decisions.um_decs.get(&urr.um_id);
        if data.is_some_and(|d| d.get("monitoringTime").is_some()) {
            log::warn!(
                "Usage monitoring {} on ref={r}: monitoringTime is not supported, its \
                 thresholds hold after that time too",
                urr.um_id
            );
        }
    }
    let smf_seid = crate::smf_n4_seid_for(r);
    // Before the UPF can report on one of them.
    change(r, |b| {
        b.usage.smf_seid = smf_seid;
        b.usage.last_urr_id = (plan.create.iter())
            .map(|u| u.id)
            .fold(b.usage.last_urr_id, u32::max);
    });
    let mut modification = plan.modification();
    if let Some(ethernet) = &binding.ethernet {
        ethernet.change_proxy_rules(&mut modification.update_pdr_urrs);
        ethernet.report_in_all(&mut modification.update_pdr_urrs);
    }
    match crate::pfcp_modify_with(smf_seid, upf_seid, &modification).await {
        Ok(body) => {
            log::info!(
                "Usage monitoring on ref={r} (SEID={upf_seid:#x}): URRs created {:?}, updated \
                 {:?}, removed {:?}, queried {:?}",
                ids(&plan.create),
                ids(&plan.update),
                plan.remove,
                plan.query
            );
            let reports = usage_reports(&body, pfcp_ie::USAGE_REPORT_SMR);
            let settle = |u: &mut UsageMonitoring| {
                u.count_all(&reports);
                u.done(&plan);
            };
            if !change(r, |b| {
                settle(&mut b.usage);
                b.pcc_decisions.last_req_usage_data = None;
            }) {
                // Released in the meantime.
                with_ended(smf_seid, |e| settle(&mut e.usage));
            }
            spawn_report(smf_seid);
            charging_session::wake(smf_seid);
        }
        Err(e) => {
            log::warn!(
                "Usage monitoring on ref={r} (SEID={upf_seid:#x}) not changed, tried again with \
                 the next policy change: {e}"
            );
            let with_action = plan.create.iter().filter(|u| u.action.is_some());
            let groups: Vec<u32> = with_action.filter_map(|u| u.group).collect();
            if !groups.is_empty() && refuses_the_content(&e) {
                charging::action_not_done(
                    "the UPF refused it, so the traffic is stopped",
                    &binding.dnn,
                );
                change(r, |b| {
                    if let Some(session) = &mut b.usage.charging {
                        session.drop_final_units(&groups);
                    }
                });
            }
            if pcc_sdf::classify_pfcp_failure(&e).0 == "timeout" {
                change(r, |b| {
                    b.usage.unconfirmed.extend(ids(&plan.create));
                    b.usage.unsure = true;
                });
            }
        }
    }
}

/// Whether the UPF refused what a modification has in it. Not: no session (65), no association
/// (72), congestion (74), or a failure of its own (77), TS 29.244 Table 8.2.1-1.
fn refuses_the_content(e: &anyhow::Error) -> bool {
    use crate::pfcp_path::PfcpRequestError::Rejected;
    let error = e.downcast_ref::<crate::pfcp_path::PfcpRequestError>();
    matches!(error, Some(Rejected { cause, .. }) if !matches!(cause, 65 | 72 | 74 | 77))
}

fn ids(urrs: &[Urr]) -> Vec<u32> {
    urrs.iter().map(|u| u.id).collect()
}

/// [`apply`], with the policy lock taken here.
pub(crate) async fn apply_locked(r: &str) {
    let _applying = crate::SmContextLock::acquire(crate::policy_apply_locks(), r).await;
    apply(r).await;
}

/// New PDRs of the PCC rules `rules` name the URRs at the UPF from the start, so that nothing
/// goes uncounted until [`apply`].
pub(crate) fn count_in_new_pdrs(
    pdrs: &mut [PdrParams],
    now: &UsageMonitoring,
    decisions: &PccDecisions,
    rules: &[SdfRule],
) {
    if now.live().next().is_none() {
        return;
    }
    let limits = limits_of_pdrs(now, decisions, rules);
    for pdr in pdrs {
        let limits = limits.get(&pdr.pdr_id).into_iter().flatten();
        pdr.urr_ids.extend(limits.filter_map(|l| now.live_id(l)));
    }
}

/// The URRs of PDR `pdr`, for one that is created again.
pub(crate) fn urrs_of_pdr(now: &UsageMonitoring, pdr: u16) -> Vec<u32> {
    let limits = now.pdrs.get(&pdr).into_iter().flatten().copied();
    std::iter::once(SESSION_URR_ID).chain(limits).collect()
}

/// Change the binding of session `r` and persist it; `false` without one.
fn change(r: &str, f: impl FnOnce(&mut PolicyBinding)) -> bool {
    let ctx = smf_self();
    let Ok(ctx) = ctx.read() else {
        return false;
    };
    let found = ctx
        .policy_bindings
        .write()
        .ok()
        .and_then(|mut b| b.get_mut(r).map(f))
        .is_some();
    if found {
        ctx.persist();
    }
    found
}

/// The usage of a session that ended, until its SM policy is deleted.
struct Ended {
    r: String,
    usage: UsageMonitoring,
    /// The delete of its SM policy has not taken the usage yet.
    for_policy: bool,
    /// Nothing more comes from the UPF.
    complete: bool,
    since: Instant,
}

/// The sessions that ended, by the SMF's N4 SEID.
#[derive(Default)]
struct AllEnded {
    sessions: HashMap<u64, Ended>,
    /// Those that no CHF took the last usage of, the oldest first ([`waits_for_chf`]).
    waiting: BTreeSet<(i64, u64)>,
}

impl std::ops::Deref for AllEnded {
    type Target = HashMap<u64, Ended>;
    fn deref(&self) -> &Self::Target {
        &self.sessions
    }
}

impl std::ops::DerefMut for AllEnded {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.sessions
    }
}

fn ended() -> std::sync::MutexGuard<'static, AllEnded> {
    static MAP: std::sync::OnceLock<Mutex<AllEnded>> = std::sync::OnceLock::new();
    MAP.get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// An ended session that the CHF has not all of, in the durable state.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Kept {
    pub(crate) reference: String,
    pub(crate) usage: UsageMonitoring,
    complete: bool,
    /// No CHF took the last usage ([`waits_for_chf`]).
    #[serde(default)]
    waits: bool,
}

/// The ended sessions that a restart has to keep.
pub(crate) fn kept() -> Vec<Kept> {
    let ended = ended();
    let waits: BTreeSet<u64> = ended.waiting.iter().map(|(_, seid)| *seid).collect();
    let mut kept: Vec<Kept> = (ended.values())
        .filter(|e| e.usage.charging.is_some())
        .map(|e| Kept {
            reference: e.r.clone(),
            usage: UsageMonitoring {
                smf_seid: e.usage.smf_seid,
                // For a last report that is still to come.
                urrs: match e.complete {
                    true => Vec::new(),
                    false => e.usage.urrs.clone(),
                },
                charging: e.usage.charging.clone(),
                ended: true,
                ..Default::default()
            },
            complete: e.complete,
            waits: waits.contains(&e.usage.smf_seid),
        })
        .collect();
    kept.sort_by_key(|k| k.usage.smf_seid);
    kept
}

/// All of `kept`, also if these are more than may wait: a CHF may take them now.
pub(crate) fn restore_kept(kept: Vec<Kept>) {
    let mut ended = ended();
    for k in kept {
        if let Some(charging) = k.usage.charging.as_ref().filter(|_| k.waits) {
            ended.waiting.insert((charging.ended_at, k.usage.smf_seid));
        }
        let e = Ended {
            r: k.reference,
            for_policy: false,
            complete: k.complete,
            since: Instant::now(),
            usage: k.usage,
        };
        ended.insert(e.usage.smf_seid, e);
    }
}

/// How many ended sessions wait for a CHF that did not take their last usage.
pub(crate) fn kept_count() -> usize {
    ended().waiting.len()
}

/// The last request of the ended session `smf_seid` was tried as often as is set, and no CHF took
/// it. A try that the client held back, since the CHF rejects requests, is one of them. No more than `keep_sessions` wait like this: the oldest ones are lost. A session that is
/// only about to end is none of them, however many there are.
pub(crate) fn waits_for_chf(smf_seid: u64) {
    let most = charging::settings().keep_sessions;
    let mut ended = ended();
    let ended_at = |e: &Ended| {
        let session = e.usage.charging.as_ref().filter(|c| !c.over);
        session.map(|c| c.ended_at)
    };
    let Some(at) = ended.get(&smf_seid).and_then(ended_at) else {
        return;
    };
    let is_new = ended.waiting.insert((at, smf_seid));
    let mut dropped = Vec::new();
    while ended.waiting.len() > most {
        let Some((_, oldest)) = ended.waiting.pop_first() else {
            break;
        };
        let session = ended.get_mut(&oldest).and_then(|e| e.usage.charging.take());
        dropped.extend(session.map(|s| *s));
        taken(&mut ended, oldest);
    }
    drop(ended);
    if is_new || !dropped.is_empty() {
        persist();
    }
    charging_session::given_up(&dropped);
}

fn with_ended<T>(smf_seid: u64, f: impl FnOnce(&mut Ended) -> T) -> Option<T> {
    ended().get_mut(&smf_seid).map(f)
}

/// Who had to take something of an ended session is done with it.
fn taken(all: &mut AllEnded, smf_seid: u64) {
    if (all.get(&smf_seid)).is_some_and(|e| !e.for_policy && e.usage.charging.is_none()) {
        all.remove(&smf_seid);
    }
}

/// The SM policy of `binding`, or `binding` itself, is taken out of the context: what was
/// used goes with the policy's delete ([`last_usage`]). Called with the bindings locked, so
/// a report finds the usage at one place or the other.
pub(crate) fn session_ends(r: &str, binding: &mut PolicyBinding) {
    let smf_seid = binding.usage.smf_seid;
    let for_policy = binding.sm_policy_id.is_some();
    if smf_seid == 0 || !for_policy && binding.usage.charging.is_none() {
        return;
    }
    charging_session::ends(binding);
    let usage = std::mem::take(&mut binding.usage);
    // The association names it by this.
    binding.usage.smf_seid = smf_seid;
    binding.usage.ended = true;
    let complete = usage.live().next().is_none();
    let mut ended = ended();
    // A charging session ends by itself, after its last attempt.
    ended.retain(|_, e| e.usage.charging.is_some() || e.since.elapsed() < ENDED_SESSION_KEPT);
    ended.insert(
        smf_seid,
        Ended {
            r: r.to_string(),
            usage,
            for_policy,
            complete,
            since: Instant::now(),
        },
    );
    drop(ended);
    charging_session::wake(smf_seid);
}

/// Change the usage of the session `smf_seid` wherever it is.
pub(crate) fn with_usage(smf_seid: u64, f: impl FnOnce(&mut UsageMonitoring)) {
    with_usage_if(smf_seid, |u| {
        f(u);
        true
    });
}

/// The same; `f` says whether it changed something, which is then written to the state file.
pub(crate) fn with_usage_if(smf_seid: u64, f: impl FnOnce(&mut UsageMonitoring) -> bool) {
    if smf_seid == 0 {
        return;
    }
    let ctx = smf_self();
    let Ok(ctx) = ctx.read() else {
        return;
    };
    let changed = {
        let Ok(mut bindings) = ctx.policy_bindings.write() else {
            return;
        };
        let holds = |b: &PolicyBinding| b.usage.smf_seid == smf_seid && !b.usage.ended;
        let holder = bindings.iter().find(|(_, b)| holds(b));
        let holder = holder.map(|(r, _)| r.clone());
        match holder.and_then(|r| bindings.get_mut(&r)) {
            Some(b) => f(&mut b.usage),
            None => with_ended(smf_seid, |e| f(&mut e.usage) && e.usage.charging.is_some())
                .unwrap_or(false),
        }
    };
    if changed {
        ctx.persist();
    }
}

fn persist() {
    if let Ok(ctx) = smf_self().read() {
        ctx.persist();
    }
}

/// The Usage Reports of a Session Report Request.
pub(crate) fn on_session_report(smf_seid: u64, payload: &[u8]) {
    let reports = usage_reports(payload, pfcp_ie::USAGE_REPORT_SRR);
    for r in &reports {
        log::info!(
            "PFCP Usage Report: SEID={smf_seid:#x}, URR ID={}, UL={} bytes, DL={} bytes, {} s",
            r.urr_id,
            r.usage.uplink,
            r.usage.downlink,
            r.usage.time
        );
    }
    if reports.iter().any(|r| r.urr_id != SESSION_URR_ID) {
        with_usage(smf_seid, |u| {
            u.count_all(&reports);
            let of_session = u.live().find(|u| u.charged == Some(Charged::Session));
            let of_session = of_session.map(|u| u.id);
            if let Some(session) = &mut u.charging {
                if reports.iter().any(|r| Some(r.urr_id) == of_session) {
                    session.volume_limit_reached();
                }
            }
        });
        spawn_report(smf_seid);
        charging_session::wake(smf_seid);
    }
}

/// Count what the UPF gave in the modification answer `body`.
pub(crate) fn count_answer(smf_seid: u64, body: &[u8]) {
    let reports = usage_reports(body, pfcp_ie::USAGE_REPORT_SMR);
    with_usage(smf_seid, |u| u.count_all(&reports));
    spawn_report(smf_seid);
}

/// The charging session of the ended session `smf_seid`, and whether the UPF has given its
/// last report.
pub(crate) fn ended_charging<T>(
    smf_seid: u64,
    f: impl FnOnce(&mut ChargingSession, bool) -> T,
) -> Option<T> {
    with_ended(smf_seid, |e| {
        let complete = e.complete;
        e.usage.charging.as_mut().map(|c| f(c, complete))
    })?
}

/// No ended session waits for a CHF any more.
#[cfg(test)]
pub(crate) fn forget_all_for_test() {
    let mut ended = ended();
    ended.values_mut().for_each(|e| e.usage.charging = None);
    ended.retain(|_, e| e.for_policy);
    ended.waiting.clear();
}

/// The ended session `smf_seid` has been kept for its longest time.
#[cfg(test)]
pub(crate) fn age_ended_for_test(smf_seid: u64) {
    with_ended(smf_seid, |e| {
        let kept = ENDED_SESSION_KEPT + Duration::from_secs(1);
        e.since = Instant::now().checked_sub(kept).expect("up that long");
    });
}

/// The CHF has all of the ended session `smf_seid`, or will not get it.
pub(crate) fn forget_charging(smf_seid: u64) {
    let mut ended = ended();
    let session = ended.get_mut(&smf_seid);
    if let Some(session) = session.and_then(|e| e.usage.charging.take()) {
        ended.waiting.remove(&(session.ended_at, smf_seid));
    }
    taken(&mut ended, smf_seid);
    drop(ended);
    persist();
}

/// The reference and the N4 SEID of the ended sessions with a charging session.
pub(crate) fn ended_and_charged() -> Vec<(String, u64)> {
    let ended = ended();
    let charged = ended.iter().filter(|(_, e)| e.usage.charging.is_some());
    charged.map(|(seid, e)| (e.r.clone(), *seid)).collect()
}

/// The UPF deleted the session: the last usage of its URRs is in `answer`.
pub(crate) fn on_session_deleted(smf_seid: u64, answer: &[u8]) {
    let reports = usage_reports(answer, pfcp_ie::USAGE_REPORT_SDR);
    with_usage(smf_seid, |u| {
        u.count_all(&reports);
        u.urrs.iter_mut().for_each(|urr| urr.ended = true);
        u.pdrs.clear();
    });
    if with_ended(smf_seid, |e| e.complete = true).is_some() {
        persist();
    }
    spawn_report(smf_seid);
    charging_session::wake(smf_seid);
}

/// The usage that the delete of an SM policy has to give the PCF: after the last report of
/// the UPF and the answer to an update under way, for which it waits a limited time.
pub(crate) async fn last_usage(association: &mut SmPolicyAssociation) {
    let Some(smf_seid) = association.usage_of.take() else {
        return;
    };
    let until = Instant::now() + LAST_REPORT_WAIT;
    loop {
        let Some(complete) = with_ended(smf_seid, |e| e.complete) else {
            return;
        };
        if complete && !is_posting(smf_seid) {
            break;
        }
        if Instant::now() >= until {
            log::warn!(
                "SM policy {}: deleted without the last usage of SEID {smf_seid:#x}, which \
                 the UPF did not report in time",
                association.sm_policy_id
            );
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mut ended = ended();
    if let Some(e) = ended.get_mut(&smf_seid) {
        association.usage = std::mem::take(&mut e.usage.pending);
        e.for_policy = false;
    }
    taken(&mut ended, smf_seid);
}

/// The one task that reports for a session.
#[derive(Default)]
struct Reporting {
    /// There is more since it last looked.
    again: bool,
    /// An update is under way.
    posting: bool,
}

fn reporting() -> std::sync::MutexGuard<'static, HashMap<u64, Reporting>> {
    static MAP: std::sync::OnceLock<Mutex<HashMap<u64, Reporting>>> = std::sync::OnceLock::new();
    MAP.get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

fn is_posting(smf_seid: u64) -> bool {
    reporting().get(&smf_seid).is_some_and(|r| r.posting)
}

fn set_posting(smf_seid: u64, posting: bool) {
    if let Some(r) = reporting().get_mut(&smf_seid) {
        r.posting = posting;
    }
}

/// What is to be reported now for the session `smf_seid`, if it goes on.
struct Next {
    r: String,
    association: SmPolicyAssociation,
    usage: UsageByLimit,
    idempotency_key: String,
    /// It was sent before.
    again: bool,
    /// The limits as they were when they were used.
    limits: serde_json::Map<String, Value>,
}

fn next(smf_seid: u64) -> Option<Next> {
    let ctx = smf_self();
    let ctx = ctx.read().ok()?;
    let bindings = ctx.policy_bindings.read().ok()?;
    let (r, b) = bindings
        .iter()
        .find(|(_, b)| b.usage.smf_seid == smf_seid && !b.usage.pending.is_empty())?;
    let sent = b.usage.unanswered.clone();
    let again = sent.is_some();
    let report = sent.unwrap_or_else(|| Unanswered {
        idempotency_key: uuid::Uuid::new_v4().to_string(),
        usage: b.usage.pending.clone(),
    });
    Some(Next {
        r: r.clone(),
        association: b.sm_policy()?,
        usage: report.usage,
        idempotency_key: report.idempotency_key,
        again,
        limits: b.pcc_decisions.um_decs.clone(),
    })
}

/// Report what is pending for the session `smf_seid` to the PCF, off the caller's path.
pub(crate) fn spawn_report(smf_seid: u64) {
    if next(smf_seid).is_none() {
        return;
    }
    let mut all = reporting();
    if let Some(running) = all.get_mut(&smf_seid) {
        running.again = true;
        return;
    }
    all.insert(smf_seid, Reporting::default());
    drop(all);
    tokio::spawn(async move {
        report(smf_seid).await;
    });
}

async fn report(smf_seid: u64) {
    let mut wait = FIRST_WAIT;
    loop {
        if let Some(r) = reporting().get_mut(&smf_seid) {
            *r = Reporting {
                again: false,
                posting: true,
            };
        }
        let Some(next) = next(smf_seid) else {
            let mut all = reporting();
            if all.get(&smf_seid).is_some_and(|r| r.again) {
                continue;
            }
            all.remove(&smf_seid);
            return;
        };
        let (r, policy_id) = (&next.r, &next.association.sm_policy_id);
        let body = json!({
            "repPolicyCtrlReqTriggers": ["US_RE"],
            "accuUsageReports": accumulated(&next.usage),
        });
        let limits: Vec<&String> = next.usage.keys().collect();
        if !next.again {
            // On disk before it is sent, for a stop of the SMF before the answer.
            with_usage(smf_seid, |u| {
                u.unanswered = Some(Unanswered {
                    idempotency_key: next.idempotency_key.clone(),
                    usage: next.usage.clone(),
                });
            });
            // One that fails is logged; the report goes out all the same.
            let _ = crate::state_writer::written().await;
        }
        let mut info = RequestInfo {
            idempotency_key: &next.idempotency_key,
            sent: next.again,
        };
        let answer = policy::post_usage_report(&next.association, &body, &mut info).await;
        let sent = info.sent;
        match answer {
            Ok(answer) => {
                with_usage(smf_seid, |u| u.settled(&next.usage));
                set_posting(smf_seid, false);
                log::info!(
                    "ref={r}: usage of {limits:?} reported to the PCF (smPolicyId={policy_id})"
                );
                used_up(&next, &answer).await;
                crate::apply_pcf_update_answer(r, answer, "usage report").await;
                apply_locked(r).await;
                wait = FIRST_WAIT;
            }
            Err(policy::PolicyError::Rejected { status, detail })
                if status < 500 && status != 429 =>
            {
                with_usage(smf_seid, |u| u.refused(&next.idempotency_key, &next.usage));
                set_posting(smf_seid, false);
                log::warn!(
                    "ref={r}: the PCF refused the usage of {limits:?}, which is dropped \
                     (smPolicyId={policy_id}): {status} {detail}"
                );
            }
            Err(e) => {
                if !sent {
                    with_usage(smf_seid, |u| u.unanswered = None);
                }
                set_posting(smf_seid, false);
                log::warn!(
                    "ref={r}: usage of {limits:?} not reported to the PCF \
                     (smPolicyId={policy_id}), sent again in {wait:?}: {e}"
                );
                tokio::time::sleep(wait).await;
                wait = (wait * 2).min(LONGEST_WAIT);
            }
        }
    }
}

/// The thresholds of reported limits hold no longer (TS 29.512 §4.2.4.10.1: the answer gives
/// new ones to go on); not those that the PCF changed since. The new ones are held at once, so
/// that no limit is lost when the rest of the answer cannot be applied.
async fn used_up(reported: &Next, answer: &Value) {
    let r = reported.r.as_str();
    let _applying = crate::SmContextLock::acquire(crate::policy_apply_locks(), r).await;
    change(r, |b| {
        for id in reported.usage.keys() {
            let held = b.pcc_decisions.um_decs.get_mut(id);
            let Some(held) = held.filter(|d| Some(&**d) == reported.limits.get(id)) else {
                continue;
            };
            if let Some(held) = held.as_object_mut() {
                held.retain(|member, _| !THRESHOLDS.contains(&member.as_str()));
            }
        }
        if let Some(new) = answer.get("umDecs") {
            b.pcc_decisions.apply(&json!({ "umDecs": new }));
        }
    });
}

/// At the start: report what the PCF had not taken before.
pub(crate) fn restored() {
    let ctx = smf_self();
    let seids: Vec<u64> = ctx
        .read()
        .ok()
        .and_then(|ctx| {
            let bindings = ctx.policy_bindings.read().ok()?;
            let pending = bindings.values().filter(|b| !b.usage.pending.is_empty());
            Some(pending.map(|b| b.usage.smf_seid).collect())
        })
        .unwrap_or_default();
    seids.into_iter().for_each(spawn_report);
}

/// A Usage Report of the UPF (TS 29.244 Tables 7.5.5.2-1, 7.5.7.2-1 and 7.5.8.3-1).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct UsageReport {
    pub urr_id: u32,
    pub seqn: Option<u32>,
    pub usage: Usage,
    /// The times of the first and the last packet, in seconds since 1970.
    pub first: Option<i64>,
    pub last: Option<i64>,
    /// Of its Usage Report Trigger.
    pub volume_threshold: bool,
    pub time_threshold: bool,
    pub volume_quota: bool,
    pub time_quota: bool,
}

/// The Usage Reports in the message `body`, which are IEs of type `ie_type` there. One
/// without a URR ID is left out.
pub(crate) fn usage_reports(body: &[u8], ie_type: u16) -> Vec<UsageReport> {
    let number = |ie: &[u8], t| {
        let value = crate::pfcp_path::find_ie(ie, t)?;
        Some(u32::from_be_bytes(value.get(..4)?.try_into().ok()?))
    };
    let mut out = Vec::new();
    for ie in crate::qos_mon::ies(body, ie_type) {
        let Some(urr_id) = number(&ie, pfcp_ie::URR_ID) else {
            log::warn!("Usage Report without a URR ID: ignored");
            continue;
        };
        let volume = crate::pfcp_path::find_ie(&ie, pfcp_ie::VOLUME_MEASUREMENT);
        let mut usage = volume.map(volume_measurement).unwrap_or_default();
        usage.time = number(&ie, pfcp_ie::DURATION_MEASUREMENT).map_or(0, u64::from);
        let trigger = crate::pfcp_path::find_ie(&ie, pfcp_ie::USAGE_REPORT_TRIGGER);
        let trigger = trigger.unwrap_or_default();
        let is = |octet: usize, bit: u8| trigger.get(octet).is_some_and(|o| o & bit != 0);
        // From 1900 (TS 29.244 §8.2.27, §8.2.28).
        let time = |t| Some(i64::from(number(&ie, t)?) - 2_208_988_800);
        out.push(UsageReport {
            urr_id,
            seqn: number(&ie, pfcp_ie::UR_SEQN),
            usage,
            first: time(pfcp_ie::TIME_OF_FIRST_PACKET),
            last: time(pfcp_ie::TIME_OF_LAST_PACKET),
            volume_threshold: is(0, 2),
            time_threshold: is(0, 4),
            volume_quota: is(1, 1),
            time_quota: is(1, 2),
        });
    }
    out
}

/// Volume Measurement (TS 29.244 §8.2.40): the volumes its flags name, in bytes. A total
/// that is not there is the sum.
fn volume_measurement(value: &[u8]) -> Usage {
    let Some((flags, mut rest)) = value.split_first() else {
        return Usage::default();
    };
    let mut volume = |bit: u8| {
        if flags & bit == 0 || rest.len() < 8 {
            return None;
        }
        let (v, after) = rest.split_at(8);
        rest = after;
        Some(u64::from_be_bytes(v.try_into().ok()?))
    };
    let (total, uplink, downlink) = (volume(1), volume(2), volume(4));
    let (uplink, downlink) = (uplink.unwrap_or(0), downlink.unwrap_or(0));
    Usage {
        total: total.unwrap_or_else(|| uplink.saturating_add(downlink)),
        uplink,
        downlink,
        time: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decisions(data: Value) -> PccDecisions {
        let mut held = PccDecisions::default();
        held.apply(&json!({
            "sessRules": { "s": { "sessRuleId": "s", "refUmData": "m" } },
            "umDecs": { "m": data },
        }));
        held
    }

    fn urrs(plan: &Plan) -> (Vec<u32>, Vec<u32>, Vec<u32>, Vec<u16>) {
        let changed = plan.changed_pdrs.clone();
        (
            ids(&plan.create),
            ids(&plan.update),
            plan.remove.clone(),
            changed,
        )
    }

    /// A URR that may be there after a timeout is removed, and its ID is not used again; the
    /// PDRs are all written again. A limit with another kind of threshold gets a new URR.
    #[test]
    fn a_modification_that_timed_out_is_put_right_3157() {
        let mut now = UsageMonitoring::default();
        let volume = decisions(json!({ "umId": "m", "volumeThreshold": 10 }));
        let first = plan(&now, &volume, &[], &BTreeMap::new());
        assert_eq!(urrs(&first), (vec![0x101], vec![], vec![], vec![1, 2]));
        now.last_urr_id = 0x101;
        now.unconfirmed.insert(0x101);
        now.unsure = true;
        let second = plan(&now, &volume, &[], &BTreeMap::new());
        assert_eq!(
            urrs(&second),
            (vec![0x102], vec![], vec![0x101], vec![1, 2])
        );
        // Without a limit now, the PDRs that may name that URR are written, too.
        let none = plan(&now, &PccDecisions::default(), &[], &BTreeMap::new());
        assert_eq!(urrs(&none), (vec![], vec![], vec![0x101], vec![1, 2]));
        now.last_urr_id = 0x102;
        now.done(&second);
        assert!(plan(&now, &volume, &[], &BTreeMap::new()).is_empty());

        let more = decisions(json!({ "umId": "m", "volumeThreshold": 20 }));
        assert_eq!(
            urrs(&plan(&now, &more, &[], &BTreeMap::new())),
            (vec![], vec![0x102], vec![], vec![])
        );
        let time = decisions(json!({ "umId": "m", "timeThreshold": 20, "inactivityTime": 5 }));
        let third = plan(&now, &time, &[], &BTreeMap::new());
        assert_eq!(urrs(&third), (vec![0x103], vec![], vec![0x102], vec![1, 2]));
        let params = third.create[0].params();
        assert_eq!(params.measurement_method, (true, false, false));
        assert_eq!(params.reporting_triggers, reporting_trigger::TIMTH);
        assert_eq!(params.inactivity_detection_time, Some(5));
    }

    /// What was used for a PCF that lost the limits, also what the UPF reports of it later, or a
    /// late refusal of it, is nothing of what is counted anew. It is all back after an undo.
    #[test]
    fn the_monitoring_starts_anew_4027() {
        let held = decisions(json!({ "umId": "m", "volumeThreshold": 10 }));
        let mut now = UsageMonitoring::default();
        let first = plan(&now, &held, &[], &BTreeMap::new());
        now.last_urr_id = 0x101;
        now.done(&first);
        let used = |total| Usage {
            total,
            ..Default::default()
        };
        let report = |urr_id, seqn, total| UsageReport {
            urr_id,
            seqn: Some(seqn),
            usage: used(total),
            ..Default::default()
        };
        now.count(&report(0x101, 1, 10));
        let sent = Unanswered {
            idempotency_key: "k".into(),
            usage: now.pending.clone(),
        };
        now.unanswered = Some(sent.clone());

        let mut undone = now.clone();
        let was = undone.starts_anew();
        undone.goes_on(was);
        assert_eq!(undone, now);
        undone.refused("k", &sent.usage);
        assert!(undone.pending.is_empty());

        now.starts_anew();
        let next = plan(&now, &held, &[], &BTreeMap::new());
        assert_eq!(urrs(&next), (vec![0x102], vec![], vec![0x101], vec![1, 2]));
        now.done(&next);
        now.count(&report(0x101, 2, 3));
        assert!(now.pending.is_empty());
        now.count(&report(0x102, 1, 7));
        now.refused("k", &sent.usage);
        assert_eq!(now.pending, UsageByLimit::from([("m".into(), used(7))]));
    }

    /// A PDR that is created names the URR of its limit at once.
    #[test]
    fn a_new_pdr_names_the_urr_of_its_limit_3157() {
        let mut now = UsageMonitoring::default();
        let held = decisions(json!({ "umId": "m", "volumeThreshold": 10 }));
        now.done(&plan(&now, &held, &[], &BTreeMap::new()));
        let mut pdrs = [PdrParams {
            pdr_id: 1,
            urr_ids: vec![SESSION_URR_ID],
            ..Default::default()
        }];
        count_in_new_pdrs(&mut pdrs, &now, &held, &[]);
        assert_eq!(pdrs[0].urr_ids, [SESSION_URR_ID, 0x101]);
    }

    /// The last URRs that ended are remembered, for a report that comes late; not all.
    #[test]
    fn ended_urrs_are_forgotten_after_a_while_3157() {
        let mut now = UsageMonitoring::default();
        let on = decisions(json!({ "umId": "m", "volumeThreshold": 10 }));
        let off = PccDecisions::default();
        for _ in 0..20 {
            for held in [&on, &off] {
                let next = plan(&now, held, &[], &BTreeMap::new());
                now.last_urr_id = next
                    .create
                    .iter()
                    .map(|u| u.id)
                    .fold(now.last_urr_id, u32::max);
                now.done(&next);
            }
        }
        let kept: Vec<u32> = ids(&now.urrs);
        assert_eq!(kept, (0x10D..=0x114).collect::<Vec<_>>());
        let late = |urr_id| UsageReport {
            urr_id,
            seqn: Some(0),
            usage: Usage {
                time: 3,
                ..Default::default()
            },
            ..Default::default()
        };
        now.count_all(&[late(0x114), late(0x101), late(0x114)]);
        assert_eq!(now.pending["m"].time, 3);
    }

    /// The members of a Volume Measurement are there as its flags say.
    #[test]
    fn a_volume_measurement_is_read_by_its_flags_3157() {
        let read = |flags: u8, volumes: &[u64]| {
            let octets = volumes.iter().flat_map(|v| v.to_be_bytes());
            let value: Vec<u8> = std::iter::once(flags).chain(octets).collect();
            let u = volume_measurement(&value);
            (u.total, u.uplink, u.downlink)
        };
        assert_eq!(read(7, &[9, 4, 5]), (9, 4, 5));
        assert_eq!(read(6, &[4, 5]), (9, 4, 5));
        assert_eq!(read(4, &[5]), (5, 0, 5));
        assert_eq!(read(7, &[9]), (9, 0, 0), "cut short");
        assert_eq!(volume_measurement(&[]), Usage::default());
    }
}
