//! NSACF Context Management
//!
//! Network Slice Admission Control Function context (TS 23.502 4.2.9,
//! TS 29.536). Counts are membership-based (per SUPI / per PDU-session key)
//! so INCREASE/DECREASE updates are idempotent and a UE is never counted
//! twice for the same slice. Counters survive restarts when a state file is
//! configured (`--state-file`).

use crate::registrations::{Members, PduSession, Registration, UeEntries, UNKNOWN_NF};
use crate::shares::{Counted, Shares};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use tokio::sync::Notify;

/// S-NSSAI (Single Network Slice Selection Assistance Information)
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct SNssai {
    pub sst: u8,
    pub sd: Option<u32>,
    /// The home PLMN of the roamers that it is for, when it is an S-NSSAI of that PLMN
    /// (#4020, TS 23.502 §4.2.11.5.1). `None` for one of this PLMN.
    pub plmn: Option<PlmnId>,
}

impl SNssai {
    pub fn new(sst: u8, sd: Option<u32>) -> Self {
        let plmn = None;
        Self { sst, sd, plmn }
    }

    /// The same values in the home PLMN `plmn`.
    pub fn of_plmn(&self, plmn: Option<PlmnId>) -> Self {
        Self {
            plmn,
            ..self.clone()
        }
    }

    /// Serialize as TS 29.571 Snssai JSON
    pub fn to_json(&self) -> serde_json::Value {
        let mut v = serde_json::json!({ "sst": self.sst });
        if let Some(sd) = self.sd {
            v["sd"] = serde_json::json!(format!("{sd:06x}"));
        }
        v
    }

    /// Parse from TS 29.571 Snssai JSON
    pub fn from_json(v: &serde_json::Value) -> Option<Self> {
        let sst = v.get("sst")?.as_u64()?;
        if sst > 255 {
            return None;
        }
        let sd = match v.get("sd") {
            Some(serde_json::Value::String(s)) => Some(u32::from_str_radix(s, 16).ok()?),
            Some(serde_json::Value::Null) | None => None,
            _ => return None,
        };
        Some(Self::new(sst as u8, sd))
    }

    /// Parse from a URI path segment: `{sst}` or `{sst}-{sd-hex}`
    pub fn from_path_segment(seg: &str) -> Option<Self> {
        match seg.split_once('-') {
            Some((sst, sd)) => Some(Self::new(
                sst.parse().ok()?,
                Some(u32::from_str_radix(sd, 16).ok()?),
            )),
            None => Some(Self::new(seg.parse().ok()?, None)),
        }
    }

    /// Canonical string key for this S-NSSAI: `{sst}` or `{sst}-{sd-hex}`.
    /// Used as the `eacModeList` map key (TS 29.536 §6.1.6.2.4) and as the
    /// per-access membership-map key. Round-trips with `from_path_segment`, except
    /// for one of another PLMN, which has the PLMN in front.
    pub fn to_key(&self) -> String {
        let of = |PlmnId { mcc, mnc }: &PlmnId| format!("{mcc}-{mnc}:");
        let plmn = self.plmn.as_ref().map(of).unwrap_or_default();
        match self.sd {
            Some(sd) => format!("{plmn}{}-{sd:06x}", self.sst),
            None => format!("{plmn}{}", self.sst),
        }
    }
}

/// Access type (TS 29.571 AccessType) used for per-access-type slice admission
/// counting (TS 29.536 §6.1.6.2.9/.10). Only the two NSAC-relevant values are
/// modelled; an absent/unknown `anType` defaults to 3GPP access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccessType {
    /// 3GPP_ACCESS
    ThreeGpp,
    /// NON_3GPP_ACCESS
    NonThreeGpp,
}

impl AccessType {
    /// Map an optional `anType` string to an [`AccessType`], defaulting to
    /// 3GPP access when absent or unrecognised (nsacf-05 accept-and-default).
    pub fn from_an_type(s: Option<&str>) -> AccessType {
        match s {
            Some("NON_3GPP_ACCESS") => AccessType::NonThreeGpp,
            _ => AccessType::ThreeGpp,
        }
    }

    /// Exactly one of the two TS 29.571 names.
    pub fn parse(s: &str) -> Option<AccessType> {
        match s {
            "3GPP_ACCESS" => Some(AccessType::ThreeGpp),
            "NON_3GPP_ACCESS" => Some(AccessType::NonThreeGpp),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            AccessType::ThreeGpp => "3GPP_ACCESS",
            AccessType::NonThreeGpp => "NON_3GPP_ACCESS",
        }
    }

    pub fn is_3gpp(self) -> bool {
        matches!(self, AccessType::ThreeGpp)
    }
}

/// The set of access types a registered UE is currently using
/// (TS 29.536 §5.2.2.2.2: *"the NSACF shall record the access type(s) used by the
/// UE"*, and shall remove the registration entry only when the UE deregisters
/// from **all** of them).
///
/// A two-field struct rather than a `HashSet<AccessType>` because
/// [`AccessType`] has exactly two variants, so this is the *whole* domain: it is
/// `Copy`, allocation-free, and `current_ues_access` scans every member on every
/// admission check. It also makes "remove this one access, keep the entry if
/// another survives" a single expression instead of a set-emptiness dance at each
/// call site.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AccessSet {
    three_gpp: bool,
    non_3gpp: bool,
}

impl AccessSet {
    /// The empty set — no access. Never stored against a registered UE: a member
    /// whose last access is released is removed from the counted set entirely.
    pub fn empty() -> Self {
        Self::default()
    }

    /// A set holding exactly `access`.
    pub fn single(access: AccessType) -> Self {
        Self::empty().with(access)
    }

    /// Every access type. Used for a DECREASE that names no access at all — see
    /// `UeACRequestInfo::release_set`.
    pub fn all() -> Self {
        Self {
            three_gpp: true,
            non_3gpp: true,
        }
    }

    /// `self` plus `access`.
    pub fn with(mut self, access: AccessType) -> Self {
        self.insert(access);
        self
    }

    pub fn insert(&mut self, access: AccessType) {
        match access {
            AccessType::ThreeGpp => self.three_gpp = true,
            AccessType::NonThreeGpp => self.non_3gpp = true,
        }
    }

    pub fn remove(&mut self, access: AccessType) {
        match access {
            AccessType::ThreeGpp => self.three_gpp = false,
            AccessType::NonThreeGpp => self.non_3gpp = false,
        }
    }

    pub fn insert_all(&mut self, other: AccessSet) {
        other.iter().for_each(|access| self.insert(access));
    }

    /// Remove every access in `other` from `self`.
    pub fn remove_all(&mut self, other: AccessSet) {
        self.three_gpp &= !other.three_gpp;
        self.non_3gpp &= !other.non_3gpp;
    }

    pub fn contains(&self, access: AccessType) -> bool {
        match access {
            AccessType::ThreeGpp => self.three_gpp,
            AccessType::NonThreeGpp => self.non_3gpp,
        }
    }

    pub fn is_empty(&self) -> bool {
        !self.three_gpp && !self.non_3gpp
    }

    pub fn len(&self) -> usize {
        usize::from(self.three_gpp) + usize::from(self.non_3gpp)
    }

    /// The accesses in `self` that are NOT in `held` — i.e. what an INCREASE
    /// would actually add.
    pub fn difference(&self, held: AccessSet) -> AccessSet {
        Self {
            three_gpp: self.three_gpp && !held.three_gpp,
            non_3gpp: self.non_3gpp && !held.non_3gpp,
        }
    }

    /// The accesses in both.
    pub fn intersection(&self, other: AccessSet) -> AccessSet {
        Self {
            three_gpp: self.three_gpp && other.three_gpp,
            non_3gpp: self.non_3gpp && other.non_3gpp,
        }
    }

    /// Iterate the accesses present, 3GPP first (stable order, so persisted state
    /// and log lines do not vary run to run).
    pub fn iter(&self) -> impl Iterator<Item = AccessType> + '_ {
        [
            (self.three_gpp, AccessType::ThreeGpp),
            (self.non_3gpp, AccessType::NonThreeGpp),
        ]
        .into_iter()
        .filter_map(|(present, at)| present.then_some(at))
    }

    /// The TS 29.571 `AccessType` strings, for persistence and for the wire.
    pub fn to_json(self) -> serde_json::Value {
        serde_json::Value::Array(
            self.iter()
                .map(|a| serde_json::Value::String(a.as_str().to_string()))
                .collect(),
        )
    }

    /// Decode a persisted value. Accepts BOTH shapes: the array this now writes,
    /// and the bare `AccessType` string written before #95, so a state file from
    /// an older build still loads (see `load_state`).
    pub fn from_json(v: &serde_json::Value) -> Option<Self> {
        if let Some(s) = v.as_str() {
            return Some(Self::single(AccessType::from_an_type(Some(s))));
        }
        let arr = v.as_array()?;
        let mut set = Self::empty();
        for item in arr {
            if let Some(s) = item.as_str() {
                set.insert(AccessType::from_an_type(Some(s)));
            }
        }
        // An empty array is not a valid membership; treat it as "unknown" so the
        // caller applies its own default rather than storing a member with no
        // access at all.
        (!set.is_empty()).then_some(set)
    }
}

/// Optional per-access-type ceilings for a slice quota (TS 29.536 §6.1.6.2.9
/// procedural text). All `None` => aggregate-only counting (legacy path
/// unchanged); a `Some` ceiling enables per-access enforcement for that access.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AccessLimits {
    pub max_ues_3gpp: Option<u64>,
    pub max_ues_n3gpp: Option<u64>,
    pub max_pdu_3gpp: Option<u64>,
    pub max_pdu_n3gpp: Option<u64>,
    /// The access types that are counted and limited (#3004). `None` keeps those of
    /// an existing quota, and is all of them for a new one.
    pub access_types: Option<AccessSet>,
}

/// Outcome of a DECREASE (release) operation (nsacf-10). Distinguishes a clean
/// release from an idempotent no-op (member already absent) and from an
/// S-NSSAI that is not NSAC-subject (no quota configured).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseOutcome {
    /// Member was present and removed; carries any EAC mode transition.
    Released(Option<EacTransition>),
    /// The named access was released but the UE is STILL REGISTERED over another
    /// access, so it stays in the counted set (TS 29.536 §5.2.2.2.2: the entry is
    /// removed only when the UE deregisters from all access types). Issue #95.
    ///
    /// Distinct from [`Self::Released`] because the aggregate registered-UE count
    /// does not change, so there can be no EAC transition — and because a caller
    /// that cannot tell the two apart cannot tell an under-count from a
    /// correct one.
    AccessReleased,
    /// S-NSSAI is NSAC-subject but the member/session was not present.
    MemberAbsent,
    /// S-NSSAI is not NSAC-subject (no quota configured for it).
    SliceNotFound,
}

/// Outcome of an UPDATE (access-type move) operation (nsacf-06).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateOutcome {
    /// The entry has the new access types now, or is gone when the slice does not
    /// count them (#3004); then with the EAC mode transition, if any.
    Updated(Option<EacTransition>),
    /// The new access type is full (#3003). The entry keeps its old one.
    Rejected(AdmissionResult),
    /// S-NSSAI not NSAC-subject, or the member/session is not present.
    NotFound,
}

/// PLMN ID
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct PlmnId {
    pub mcc: String,
    pub mnc: String,
}

impl PlmnId {
    /// Serialize as TS 29.571 PlmnId JSON
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({ "mcc": self.mcc, "mnc": self.mnc })
    }

    /// Parse a TS 29.571 `PlmnId`, rejecting anything that does not actually name a PLMN.
    /// Both members are mandatory in `PlmnId` itself, so a `{}` or a `null` is not a PLMN
    /// and must not satisfy a mandatory `plmnId` IE.
    pub fn from_json(v: &serde_json::Value) -> Option<Self> {
        let digits = |name| v.get(name)?.as_str().filter(|text| !text.is_empty());
        Some(Self {
            mcc: digits("mcc")?.to_string(),
            mnc: digits("mnc")?.to_string(),
        })
    }
}

/// Slice admission result
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionResult {
    /// Admitted
    Admitted,
    /// Rejected - aggregate slice quota exceeded
    RejectedQuotaExceeded,
    /// Rejected - the per-access-type ceiling for this access is exceeded
    /// (aggregate may still have room). Selects the `_3GPP`/`_N3GPP` reason.
    RejectedQuotaExceededPerAccess(AccessType),
    /// Rejected - slice not available
    RejectedSliceNotAvailable,
}

/// Early Admission Control mode transition (TS 23.502 §4.2.9.5)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EacTransition {
    pub s_nssai: SNssai,
    /// true -> EAC mode activated, false -> deactivated
    pub activated: bool,
}

/// The most EAC callbacks held (#3005).
pub const MAX_EAC_SUBSCRIPTIONS: usize = 1024;

/// An EAC callback goes after this many notifications in a row that failed, the last one at
/// least [`EAC_FAILING_SECS`] after the first (#3005).
const EAC_FAILURES: u32 = 3;
const EAC_FAILING_SECS: u64 = 600;

/// The EAC callback of an AMF (TS 29.536 §5.2.2.2.2).
#[derive(Clone)]
struct EacSubscription {
    callback_uri: String,
    /// The verified NF instance that set it; `None` under the `dev` profile only.
    owner: Option<String>,
    /// How many notifications failed since one was taken, and when the first did.
    failures: u32,
    failing_since: u64,
}

/// The quota for the UEs and sessions of a slice in one visited PLMN (#3002).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoamingQuota {
    pub plmn: PlmnId,
    pub max_ues: Option<u64>,
    pub max_pdu_sessions: Option<u64>,
}

/// Slice quota configuration with membership-based counters
#[derive(Debug, Clone)]
pub struct SliceQuota {
    /// Unique ID
    pub id: u64,
    /// S-NSSAI this quota applies to
    pub s_nssai: SNssai,
    /// Maximum number of UEs allowed in this slice (aggregate over accesses)
    pub max_ues: u64,
    /// Maximum number of PDU sessions allowed in this slice (aggregate)
    pub max_pdu_sessions: u64,
    /// Optional per-access-type UE ceiling for 3GPP access (nsacf-05)
    pub max_ues_3gpp: Option<u64>,
    /// Optional per-access-type UE ceiling for non-3GPP access (nsacf-05)
    pub max_ues_n3gpp: Option<u64>,
    /// Optional per-access-type PDU-session ceiling for 3GPP access
    pub max_pdu_3gpp: Option<u64>,
    /// Optional per-access-type PDU-session ceiling for non-3GPP access
    pub max_pdu_n3gpp: Option<u64>,
    /// The access types that admission control applies to (#3004). Another one is
    /// neither counted nor limited.
    pub access_types: AccessSet,
    /// The registered UEs, by SUPI.
    pub(crate) ues: Members<UeEntries>,
    /// The established PDU sessions, by key (`{supi}:{pduSessionId}`).
    pub(crate) pdu_sessions: Members<PduSession>,
    /// Whether EAC mode is currently active for this slice
    pub(crate) eac_active: bool,
    /// Its role in the hierarchical architecture (#3008).
    pub(crate) shares: Shares,
}

impl SliceQuota {
    pub fn new(id: u64, s_nssai: SNssai, max_ues: u64, max_pdu_sessions: u64) -> Self {
        Self {
            id,
            s_nssai,
            max_ues,
            max_pdu_sessions,
            max_ues_3gpp: None,
            max_ues_n3gpp: None,
            max_pdu_3gpp: None,
            max_pdu_n3gpp: None,
            access_types: AccessSet::all(),
            ues: Members::default(),
            pdu_sessions: Members::default(),
            eac_active: false,
            shares: Shares::default(),
        }
    }

    pub fn current_ues(&self) -> u64 {
        self.ues.len()
    }

    pub fn current_pdu_sessions(&self) -> u64 {
        self.pdu_sessions.len()
    }

    /// Registered UE count for a single access type (nsacf-05).
    ///
    /// #95: a dual-access UE is counted in BOTH per-access buckets, which is why
    /// `current_ues_access(3GPP) + current_ues_access(N3GPP)` can now exceed
    /// [`Self::current_ues`]. That is correct — the aggregate counts registered
    /// UEs, the per-access buckets count registrations per access — and it is why
    /// the aggregate is kept as its own set rather than derived by summing.
    pub fn current_ues_access(&self, access: AccessType) -> u64 {
        self.ues.on(access)
    }

    /// The access set a registered UE currently holds; empty when not a member.
    pub fn ue_access_set(&self, supi: &str) -> AccessSet {
        self.ues
            .get(supi)
            .map(UeEntries::accesses)
            .unwrap_or_default()
    }

    /// Established PDU-session count for a single access type (nsacf-05).
    pub fn current_pdu_access(&self, access: AccessType) -> u64 {
        self.pdu_sessions.on(access)
    }

    /// The configured per-access UE ceiling for `access`, if any.
    pub fn max_ues_for(&self, access: AccessType) -> Option<u64> {
        match access {
            AccessType::ThreeGpp => self.max_ues_3gpp,
            AccessType::NonThreeGpp => self.max_ues_n3gpp,
        }
    }

    /// The configured per-access PDU-session ceiling for `access`, if any.
    pub fn max_pdu_for(&self, access: AccessType) -> Option<u64> {
        match access {
            AccessType::ThreeGpp => self.max_pdu_3gpp,
            AccessType::NonThreeGpp => self.max_pdu_n3gpp,
        }
    }

    /// The first of `accesses` whose UE ceiling is reached.
    fn ue_access_full(&self, accesses: AccessSet) -> Option<AccessType> {
        accesses.iter().find(|a| {
            self.max_ues_for(*a)
                .is_some_and(|max| self.current_ues_access(*a) >= max)
        })
    }

    /// The first of `accesses` whose PDU session ceiling is reached.
    fn pdu_access_full(&self, accesses: AccessSet) -> Option<AccessType> {
        accesses.iter().find(|a| {
            self.max_pdu_for(*a)
                .is_some_and(|max| self.current_pdu_access(*a) >= max)
        })
    }

    /// Put `limits` in force and forget what they do not count. Memberships stay.
    pub(crate) fn configure(&mut self, max_ues: u64, max_pdu_sessions: u64, limits: AccessLimits) {
        self.max_ues = max_ues;
        self.max_pdu_sessions = max_pdu_sessions;
        self.max_ues_3gpp = limits.max_ues_3gpp;
        self.max_ues_n3gpp = limits.max_ues_n3gpp;
        self.max_pdu_3gpp = limits.max_pdu_3gpp;
        self.max_pdu_n3gpp = limits.max_pdu_n3gpp;
        if let Some(access_types) = limits.access_types {
            self.access_types = access_types;
        }
        let counted = self.access_types;
        self.ues.change_all(|entries| entries.restrict(counted));
        self.pdu_sessions.change_all(|s| s.restrict(counted));
    }

    /// Take over the members of `other`, a second quota of the same S-NSSAI.
    fn join(&mut self, other: SliceQuota) {
        for (supi, entries) in other.ues.into_entries() {
            self.ues.change(&supi, |mine| {
                for (nf, set) in entries.iter() {
                    mine.entry(nf).insert_all(*set);
                }
            });
        }
        for (key, session) in other.pdu_sessions.into_entries() {
            self.pdu_sessions.change(&key, |mine| mine.join(session));
        }
    }

    /// The numbers to report of this slice as `s_nssai` (TS 29.536
    /// §6.2.6.2.5, #3001): for each access type in `filter`; without one, for each
    /// access type when admission control is configured per access type, else for
    /// all together.
    pub fn statuses(&self, s_nssai: &SNssai, filter: Option<AccessSet>) -> Vec<SliceStatus> {
        let per_access = self.access_types != AccessSet::all()
            || [
                self.max_ues_3gpp,
                self.max_ues_n3gpp,
                self.max_pdu_3gpp,
                self.max_pdu_n3gpp,
            ]
            .iter()
            .any(Option::is_some);
        // The spec's 0..100 integer of current/max.
        let percent = |count: u64, max: u64| (count * 100).checked_div(max).unwrap_or(0).min(100);
        let status = |access: Option<AccessType>| {
            let (num_ues, num_pdu) = match access {
                Some(access) => (
                    self.current_ues_access(access),
                    self.current_pdu_access(access),
                ),
                None => (self.current_ues(), self.current_pdu_sessions()),
            };
            let limit = |own: Option<u64>, all: u64| own.map_or(all, |own| own.min(all));
            let own_ues = access.and_then(|a| self.max_ues_for(a));
            let own_pdu = access.and_then(|a| self.max_pdu_for(a));
            SliceStatus {
                s_nssai: s_nssai.clone(),
                access,
                num_ues,
                perc_ues: percent(num_ues, limit(own_ues, self.max_ues)),
                num_pdu,
                perc_pdu: percent(num_pdu, limit(own_pdu, self.max_pdu_sessions)),
            }
        };
        if filter.is_none() && !per_access {
            return vec![status(None)];
        }
        [AccessType::ThreeGpp, AccessType::NonThreeGpp]
            .into_iter()
            .filter(|a| self.access_types.contains(*a) && filter.is_none_or(|f| f.contains(*a)))
            .map(|a| status(Some(a)))
            .collect()
    }

    /// Get UE utilization percentage
    pub fn ue_utilization(&self) -> f64 {
        if self.max_ues == 0 {
            return 0.0;
        }
        (self.current_ues() as f64 / self.max_ues as f64) * 100.0
    }

    /// Get PDU-session utilization percentage
    pub fn pdu_utilization(&self) -> f64 {
        if self.max_pdu_sessions == 0 {
            return 0.0;
        }
        (self.current_pdu_sessions() as f64 / self.max_pdu_sessions as f64) * 100.0
    }

    pub fn eac_active(&self) -> bool {
        self.eac_active
    }
}

/// SliceEventExposure subscription (TS 29.536 Nnsacf_SliceEventExposure)
#[derive(Debug, Clone)]
pub struct SacSubscription {
    pub subscription_id: String,
    /// Notification callback URI (mandatory)
    pub notification_uri: String,
    /// Subscribed events (mandatory), e.g. NUM_OF_REGISTERED_UES,
    /// NUM_OF_ESTABLISHED_PDU_SESSIONS
    pub events: Vec<String>,
    /// S-NSSAIs of interest, at least one
    pub snssais: Vec<SNssai>,
    pub expiry: Option<String>,
    /// `event.eventTrigger` — `THRESHOLD` or `PERIODIC` (TS 29.536
    /// `SACEventTrigger`). `None` means the consumer did not say; treated as
    /// THRESHOLD, since reporting on a threshold the consumer also did not give
    /// degenerates to "report every change", which is the pre-#96 behaviour.
    pub event_trigger: Option<String>,
    /// `event.notifThreshold` (a TS 29.571 `SACInfo`) — the level at which a
    /// THRESHOLD-triggered subscription reports. Stored verbatim so every member
    /// the consumer set is available to the edge check.
    pub notif_threshold: Option<serde_json::Value>,
    /// `event.notificationPeriod` in seconds, for PERIODIC triggers.
    pub notification_period: Option<u64>,
    /// `event.immediateFlag` — put the current numbers into the answer
    /// (TS 29.536 §5.3.2.2.2, #3000).
    pub immediate_flag: bool,
    /// `maxReports` — the total number of reports this subscription may ever
    /// receive. `None` is unlimited.
    pub max_reports: Option<u32>,
    /// How many reports have been sent. Persisted, so `maxReports` cannot be
    /// reset by restarting the NSACF.
    pub report_count: u32,
    /// `notifyCorrelationId` — echoed in every notification so the consumer can
    /// correlate it with the subscription that produced it.
    pub notify_correlation_id: Option<String>,
    /// `event.accessTypeFilter` (#3001): the access types to report on. `None` is
    /// all that apply to the slice.
    pub access_filter: Option<AccessSet>,
    /// Which of the numbers it watches were at or above the threshold when it was
    /// last evaluated, by slice and access type. A threshold is reported when that
    /// changes, in either direction (TS 29.536 §5.3.2.4.1, #2998).
    pub over_threshold: HashMap<(SNssai, Option<AccessType>), bool>,
    /// Unix seconds from which the current period of a PERIODIC subscription
    /// runs: its last report, or its creation (#2999).
    pub last_report_at: u64,
    /// #1865: the verified NF Instance ID of the consumer that subscribed, the
    /// only one that may modify or unsubscribe (TS 33.501 §13.4.1). Never the
    /// self-declared `nfId`. `None` when it subscribed with no verified
    /// identity (`dev`). Subscriptions are not persisted, so none is restored.
    pub owner: Option<String>,
}

/// The most subscriptions held (#2999), so that a consumer cannot grow the set
/// without limit.
pub const MAX_SUBSCRIPTIONS: usize = 4096;

/// The shortest `notificationPeriod` in seconds (#2999). A shorter one is raised
/// to it, which the answer shows.
pub const MIN_NOTIFICATION_PERIOD: u64 = 5;

/// The numbers of a slice that one report item has: those of one access type, or
/// of all together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SliceStatus {
    pub s_nssai: SNssai,
    pub access: Option<AccessType>,
    pub num_ues: u64,
    pub perc_ues: u64,
    pub num_pdu: u64,
    pub perc_pdu: u64,
}

/// What a subscription is evaluated for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportCause {
    /// The counts or the limits of a slice changed.
    Change,
    /// It was made or modified.
    Subscribed,
    /// Time passed.
    Tick,
}

/// The reports that are due to one subscription.
#[derive(Debug, Clone)]
pub struct DueReports {
    pub notification_uri: String,
    pub notify_correlation_id: Option<String>,
    pub event_type: String,
    pub items: Vec<SliceStatus>,
    /// How many more may follow, with `maxReports`. At 0 the subscription is over.
    pub remaining: Option<u32>,
}

impl SacSubscription {
    /// Whether it has expired. An expiry that cannot be read counts as passed
    /// (#856 review), so that no subscription lives for ever by mistake.
    pub fn is_expired(&self, now_secs: u64) -> bool {
        self.expiry.as_deref().is_some_and(|e| {
            nextgcore_sbi::datetime::rfc3339_to_epoch(e).is_none_or(|deadline| now_secs >= deadline)
        })
    }

    /// Whether `maxReports` is used up.
    pub fn is_spent(&self) -> bool {
        self.max_reports.is_some_and(|max| self.report_count >= max)
    }

    /// Whether `status` is at or above `notifThreshold`. `None` without a
    /// threshold.
    ///
    /// ANY member being met reaches it: the members are alternative ways to
    /// express the same "slice is getting full" condition, so requiring all of
    /// them would silence a subscription that set two.
    pub fn reaches_threshold(&self, status: &SliceStatus) -> Option<bool> {
        let threshold = self.notif_threshold.as_ref()?;
        let limits: Vec<bool> = [
            ("numericValNumUes", status.num_ues),
            ("percValueNumUes", status.perc_ues),
            ("numericValNumPduSess", status.num_pdu),
            ("percValueNumPduSess", status.perc_pdu),
        ]
        .into_iter()
        .filter_map(|(name, actual)| {
            let limit = threshold.get(name)?.as_u64()?;
            Some(actual >= limit)
        })
        .collect();
        (!limits.is_empty()).then(|| limits.contains(&true))
    }

    /// The items of `statuses` that are due to be reported for `cause`, and the
    /// threshold state after it. Nothing is charged: see [`Self::charge`].
    ///
    /// Pure of any clock or store, so the trigger semantics can be tested alone.
    pub fn due(
        &mut self,
        cause: ReportCause,
        statuses: Vec<SliceStatus>,
        now_secs: u64,
    ) -> Vec<SliceStatus> {
        if self.event_trigger.as_deref() == Some("PERIODIC") {
            let period = self
                .notification_period
                .unwrap_or(0)
                .max(MIN_NOTIFICATION_PERIOD);
            let due = cause == ReportCause::Tick
                && now_secs.saturating_sub(self.last_report_at) >= period;
            return if due { statuses } else { Vec::new() };
        }
        // THRESHOLD, an unrecognised (forward-compatible) token, or none:
        // `SACEventTrigger` is an anyOf over the enum plus a free-form string, so an
        // unknown token must not be rejected.
        statuses
            .into_iter()
            .filter(|status| {
                let Some(over) = self.reaches_threshold(status) else {
                    // It gave no threshold: each change is reported.
                    return cause == ReportCause::Change;
                };
                let number = (status.s_nssai.clone(), status.access);
                self.over_threshold.insert(number, over).unwrap_or(false) != over
            })
            .collect()
    }

    /// Charge one report, before it is sent: delivery is a task of its own, and a
    /// burst of admissions would each pass the `maxReports` check meanwhile.
    fn charge(&mut self, items: Vec<SliceStatus>, now_secs: u64) -> DueReports {
        self.report_count = self.report_count.saturating_add(1);
        self.last_report_at = now_secs;
        DueReports {
            notification_uri: self.notification_uri.clone(),
            notify_correlation_id: self.notify_correlation_id.clone(),
            event_type: self.events.first().cloned().unwrap_or_default(),
            items,
            remaining: self
                .max_reports
                .map(|max| max.saturating_sub(self.report_count)),
        }
    }
}

/// NSACF Context - main context structure
pub struct NsacfContext {
    /// Slice quota configurations
    quota_list: RwLock<HashMap<u64, SliceQuota>>,
    /// S-NSSAI -> quota ID hash
    snssai_hash: RwLock<HashMap<SNssai, u64>>,
    /// The quotas of the visited PLMNs, by the S-NSSAI of the configuration (#3002). Not in
    /// [`SliceQuota`]: a quota can be made at runtime or restored, and has none of these.
    roaming: RwLock<HashMap<(u8, Option<u32>), Vec<RoamingQuota>>>,
    /// SliceEventExposure subscriptions by subscriptionId
    subscriptions: RwLock<HashMap<String, SacSubscription>>,
    /// EAC implicit subscriptions, by the nfId of the AMF (TS 29.536 §5.2.2.3.2)
    eac_subscriptions: RwLock<HashMap<String, EacSubscription>>,
    /// Next quota ID generator
    next_quota_id: AtomicUsize,
    /// Maximum number of slice quotas
    max_quotas: usize,
    /// EAC activation threshold in percent of max UEs (TS 23.502 §4.2.9.5)
    eac_threshold_percent: RwLock<u8>,
    /// Optional persistence path; counters survive restarts when set
    state_file: RwLock<Option<PathBuf>>,
    /// Issue #66: set when `load_state` could not read the snapshot. While set,
    /// `save_state` REFUSES to write, so an unreadable file is never replaced by
    /// the empty quota set that failing to read it produced.
    state_unreadable: std::sync::atomic::AtomicBool,
    /// The state file was not written the last time, and why is logged.
    state_write_fails: std::sync::atomic::AtomicBool,
    /// Tells the state writer, if there is one, that something changed (#3006).
    state_writer: std::sync::OnceLock<Arc<Notify>>,
    /// Context initialized flag
    initialized: AtomicBool,
}

impl NsacfContext {
    pub fn new() -> Self {
        Self {
            quota_list: RwLock::new(HashMap::new()),
            snssai_hash: RwLock::new(HashMap::new()),
            roaming: RwLock::new(HashMap::new()),
            subscriptions: RwLock::new(HashMap::new()),
            eac_subscriptions: RwLock::new(HashMap::new()),
            next_quota_id: AtomicUsize::new(1),
            max_quotas: 0,
            eac_threshold_percent: RwLock::new(80),
            state_file: RwLock::new(None),
            state_unreadable: std::sync::atomic::AtomicBool::new(false),
            state_write_fails: std::sync::atomic::AtomicBool::new(false),
            state_writer: std::sync::OnceLock::new(),
            initialized: AtomicBool::new(false),
        }
    }

    pub fn init(&mut self, max_quotas: usize) {
        if self.initialized.load(Ordering::SeqCst) {
            return;
        }
        self.max_quotas = max_quotas;
        self.initialized.store(true, Ordering::SeqCst);
        log::info!("NSACF context initialized with max {max_quotas} slice quotas");
    }

    pub fn fini(&mut self) {
        if !self.initialized.load(Ordering::SeqCst) {
            return;
        }
        if let Ok(mut quota_list) = self.quota_list.write() {
            quota_list.clear();
        }
        if let Ok(mut snssai_hash) = self.snssai_hash.write() {
            snssai_hash.clear();
        }
        if let Ok(mut roaming) = self.roaming.write() {
            roaming.clear();
        }
        if let Ok(mut subs) = self.subscriptions.write() {
            subs.clear();
        }
        if let Ok(mut eac) = self.eac_subscriptions.write() {
            eac.clear();
        }
        self.initialized.store(false, Ordering::SeqCst);
        log::info!("NSACF context finalized");
    }

    /// Set the EAC callback of the AMF `nf_id`, for `owner`. False when
    /// [`MAX_EAC_SUBSCRIPTIONS`] are held; one that fails gives way before that.
    pub fn eac_subscription_set(&self, nf_id: &str, uri: &str, owner: Option<String>) -> bool {
        let mut held = self
            .eac_subscriptions
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if held.len() >= MAX_EAC_SUBSCRIPTIONS && !held.contains_key(nf_id) {
            let failing = held.iter().filter(|(_, s)| s.failures > 0);
            let oldest = failing.min_by_key(|(_, s)| s.failing_since);
            let Some(oldest) = oldest.map(|(nf, _)| nf.clone()) else {
                return false;
            };
            held.remove(&oldest);
        }
        let new = EacSubscription {
            callback_uri: uri.to_string(),
            owner,
            failures: 0,
            failing_since: 0,
        };
        held.insert(nf_id.to_string(), new);
        true
    }

    /// The owner of the EAC callback of `nf_id`, if there is a callback.
    pub fn eac_subscription_owner(&self, nf_id: &str) -> Option<Option<String>> {
        let held = self.eac_subscriptions.read().ok()?;
        held.get(nf_id).map(|s| s.owner.clone())
    }

    /// Whether a notification to the callback `uri` of `nf_id` was taken. The callback goes
    /// when none was for a long time.
    pub fn eac_notified(&self, nf_id: &str, uri: &str, taken: bool, now_secs: u64) {
        let Ok(mut held) = self.eac_subscriptions.write() else {
            return;
        };
        let Some(sub) = held.get_mut(nf_id).filter(|s| s.callback_uri == uri) else {
            return;
        };
        if taken {
            sub.failures = 0;
            return;
        }
        if sub.failures == 0 {
            sub.failing_since = now_secs;
        }
        sub.failures += 1;
        let failing = now_secs.saturating_sub(sub.failing_since);
        if sub.failures >= EAC_FAILURES && failing >= EAC_FAILING_SECS {
            held.remove(nf_id);
            log::warn!(
                "The EAC callback of NF instance {nf_id} was not reachable for {failing} s; \
                 removed. The AMF can set it again"
            );
        }
    }

    /// Whether `nf_id` already had an EAC callback registered.
    ///
    /// TS 29.536 §5.2.2.2.2 requires the immediate EAC notification on the FIRST
    /// subscription, so the caller has to know whether this is a first one; a
    /// re-registration by an AMF that is already subscribed must not re-notify.
    pub fn eac_subscription_exists(&self, nf_id: &str) -> bool {
        self.eac_subscriptions
            .read()
            .map(|m| m.contains_key(nf_id))
            .unwrap_or(false)
    }

    /// The current EAC mode of every NSAC-subject slice, as the
    /// `eacModeList` map TS 29.536 §6.1.6.2.4 defines: S-NSSAI key -> EACMode.
    ///
    /// Used for the immediate notification, which must carry "the most recent EAC
    /// Modes for the subscribed S-NSSAIs" rather than only the slice that most
    /// recently transitioned.
    pub fn eac_mode_list(&self) -> serde_json::Map<String, serde_json::Value> {
        let mut out = serde_json::Map::new();
        if let Ok(quotas) = self.quota_list.read() {
            for q in quotas.values().filter(|q| q.s_nssai.plmn.is_none()) {
                out.insert(
                    q.s_nssai.to_key(),
                    serde_json::Value::String(
                        if q.eac_active() { "ACTIVE" } else { "DEACTIVE" }.to_string(),
                    ),
                );
            }
        }
        out
    }

    /// Remove the EAC notification callback for an AMF nfId (null unsubscribe).
    pub fn eac_subscription_remove(&self, nf_id: &str) -> bool {
        self.eac_subscriptions
            .write()
            .map(|mut m| m.remove(nf_id).is_some())
            .unwrap_or(false)
    }

    /// The AMF and URI of every EAC callback.
    pub fn eac_callbacks(&self) -> Vec<(String, String)> {
        let callback = |(nf, s): (&String, &EacSubscription)| (nf.clone(), s.callback_uri.clone());
        self.eac_subscriptions
            .read()
            .map(|m| m.iter().map(callback).collect())
            .unwrap_or_default()
    }

    pub fn is_initialized(&self) -> bool {
        self.initialized.load(Ordering::SeqCst)
    }

    pub fn set_eac_threshold(&self, percent: u8) {
        if let Ok(mut t) = self.eac_threshold_percent.write() {
            *t = percent.min(100);
        }
    }

    pub fn eac_threshold(&self) -> u8 {
        self.eac_threshold_percent.read().map(|t| *t).unwrap_or(80)
    }

    // ------------------------------------------------------------------
    // Quota management
    // ------------------------------------------------------------------

    pub fn quota_add(
        &self,
        s_nssai: SNssai,
        max_ues: u64,
        max_pdu_sessions: u64,
    ) -> Option<SliceQuota> {
        self.quota_add_with_limits(s_nssai, max_ues, max_pdu_sessions, AccessLimits::default())
    }

    /// Configure the quota of `s_nssai` with optional per-access-type ceilings
    /// (nsacf-05); see [`Self::quota_configure`].
    pub fn quota_add_with_limits(
        &self,
        s_nssai: SNssai,
        max_ues: u64,
        max_pdu_sessions: u64,
        limits: AccessLimits,
    ) -> Option<SliceQuota> {
        self.quota_configure(s_nssai, max_ues, max_pdu_sessions, limits)
            .map(|(quota, _)| quota)
    }

    /// Put the limits of exactly this S-NSSAI, SST and SD, in force (#2996). An
    /// existing quota keeps its members, so a restart that loads the state file and
    /// then the configuration goes on with the counts it had. Otherwise a new quota
    /// is made: that of the whole SST is not touched for an S-NSSAI with an SD.
    ///
    /// With the EAC mode transition that the new limits cause (#3007).
    pub fn quota_configure(
        &self,
        s_nssai: SNssai,
        max_ues: u64,
        max_pdu_sessions: u64,
        limits: AccessLimits,
    ) -> Option<(SliceQuota, Option<EacTransition>)> {
        let threshold = self.eac_threshold();
        let (quota, eac) = {
            let mut quota_list = self.quota_list.write().ok()?;
            let id = quota_list
                .values()
                .find(|q| q.s_nssai == s_nssai)
                .map(|q| q.id);
            let id = match id {
                Some(id) => id,
                None if quota_list.len() >= self.max_quotas => {
                    log::error!(
                        "Maximum number of slice quotas [{}] reached",
                        self.max_quotas
                    );
                    return None;
                }
                None => self.next_quota_id.fetch_add(1, Ordering::SeqCst) as u64,
            };
            let quota = quota_list
                .entry(id)
                .or_insert_with(|| SliceQuota::new(id, s_nssai.clone(), max_ues, max_pdu_sessions));
            quota.configure(max_ues, max_pdu_sessions, limits);
            let eac = update_eac(quota, threshold);
            (quota.clone(), eac)
        }; // quota_list guard dropped before taking snssai_hash (no two-map hold)

        if let Ok(mut snssai_hash) = self.snssai_hash.write() {
            snssai_hash.insert(s_nssai.clone(), quota.id);
        }

        log::info!(
            "Slice quota configured: S-NSSAI {} max_ues={} max_pdu={} with {} UE(s) \
             and {} PDU session(s)",
            s_nssai.to_key(),
            max_ues,
            max_pdu_sessions,
            quota.current_ues(),
            quota.current_pdu_sessions()
        );
        self.state_changed();
        Some((quota, eac))
    }

    fn quota_id_for(&self, s_nssai: &SNssai) -> Option<u64> {
        // Copy the id and drop the hash guard before any other lock is taken
        let hash = self.snssai_hash.read().ok()?;
        // An SD-specific quota takes precedence.
        if let Some(id) = hash.get(s_nssai).copied() {
            return Some(id);
        }
        // Fall back to an SST-wide quota (provisioned with no SD): a per-SST
        // quota caps all SDs of that SST when no SD-specific quota exists. This
        // also absorbs the "no SD" vs SD=0x000000 S-NSSAI representation some
        // NAS encoders emit (TS 23.003 §28.4 — SD is optional). A genuinely
        // unconfigured SST still returns None and is rejected as before.
        if s_nssai.sd.is_some() {
            let whole_sst = SNssai::new(s_nssai.sst, None).of_plmn(s_nssai.plmn.clone());
            return hash.get(&whole_sst).copied();
        }
        None
    }

    /// Whether there is a maximum for the roamers of `plmn`.
    pub fn has_quota_of(&self, plmn: &PlmnId) -> bool {
        let hash = self.snssai_hash.read().unwrap_or_else(|e| e.into_inner());
        hash.keys()
            .any(|s_nssai| s_nssai.plmn.as_ref() == Some(plmn))
    }

    pub fn quota_find_by_snssai(&self, s_nssai: &SNssai) -> Option<SliceQuota> {
        let id = self.quota_id_for(s_nssai)?;
        self.quota_find_by_id(id)
    }

    pub fn quota_find_by_id(&self, id: u64) -> Option<SliceQuota> {
        let quota = self.quota_list.read().ok()?.get(&id).cloned();
        quota
    }

    /// Run `f` on the quota that `s_nssai` falls under.
    pub(crate) fn with_quota<T>(
        &self,
        s_nssai: &SNssai,
        f: impl FnOnce(&mut SliceQuota) -> T,
    ) -> Option<T> {
        let id = self.quota_id_for(s_nssai)?;
        self.quota_list.write().ok()?.get_mut(&id).map(f)
    }

    /// Run `f` on every quota.
    pub(crate) fn change_quotas(&self, f: impl FnMut(&mut SliceQuota)) {
        let mut quotas = self.quota_list.write().unwrap_or_else(|e| e.into_inner());
        quotas.values_mut().for_each(f);
    }

    /// The access types the UE `supi` holds in the slice.
    pub fn ue_accesses(&self, s_nssai: &SNssai, supi: &str) -> AccessSet {
        let id = self.quota_id_for(s_nssai);
        let quotas = self.quota_list.read().unwrap_or_else(|e| e.into_inner());
        id.and_then(|id| quotas.get(&id))
            .map(|quota| quota.ue_access_set(supi))
            .unwrap_or_default()
    }

    /// Set the quotas of the visited PLMNs that the configuration has for `s_nssai`, also when
    /// there are none (#3002).
    pub fn configure_roaming(&self, s_nssai: &SNssai, quotas: Vec<RoamingQuota>) {
        let mut roaming = self.roaming.write().unwrap_or_else(|e| e.into_inner());
        roaming.insert((s_nssai.sst, s_nssai.sd), quotas);
    }

    /// The configured S-NSSAI that `s_nssai` falls under, and what `plmn` has of it: the one
    /// with its SD, else the one for the whole SST. `None` when admission control does not
    /// apply to the slice.
    pub fn roaming_quota(
        &self,
        s_nssai: &SNssai,
        plmn: &PlmnId,
    ) -> Option<(SNssai, Option<RoamingQuota>)> {
        self.quota_id_for(s_nssai)?;
        let configured = self.roaming.read().unwrap_or_else(|e| e.into_inner());
        let of = |sd| Some((sd, configured.get(&(s_nssai.sst, sd))?));
        let Some((sd, quotas)) = of(s_nssai.sd).or_else(|| of(None)) else {
            return Some((s_nssai.clone(), None));
        };
        let quota = quotas.iter().find(|r| r.plmn == *plmn).cloned();
        Some((SNssai::new(s_nssai.sst, sd), quota))
    }

    /// Remove a quota by ID, returning true if it existed.
    pub fn quota_remove(&self, id: u64) -> bool {
        let removed = {
            let mut quota_list = match self.quota_list.write() {
                Ok(l) => l,
                Err(_) => return false,
            };
            quota_list.remove(&id)
        };
        let Some(quota) = removed else {
            return false;
        };
        if let Ok(mut snssai_hash) = self.snssai_hash.write() {
            snssai_hash.remove(&quota.s_nssai);
        }
        log::info!(
            "Slice quota removed: id={} S-NSSAI {}",
            id,
            quota.s_nssai.to_key()
        );
        self.state_changed();
        true
    }

    // ------------------------------------------------------------------
    // UE admission control (TS 29.536 NumOfUEsUpdate, updateFlag INCREASE)
    // ------------------------------------------------------------------

    /// Admit a UE over one or more access types. Returns the admission result and
    /// an EAC transition when the registered-UE count crosses the threshold.
    ///
    /// `accesses` is the request's `anType` plus its `additionalAnType`
    /// (TS 29.536 Table 6.1.6.2.9-1), so a UE registering over both 3GPP and
    /// non-3GPP access in one operation lands in both per-access buckets while
    /// counting ONCE against the aggregate.
    ///
    /// #95: idempotency is now **per access**, not per SUPI. An INCREASE naming
    /// an access the UE already holds is a no-op; one naming a NEW access adds it
    /// — subject to that access's ceiling — without a second aggregate count.
    /// Before this, the whole request was swallowed as idempotent the moment the
    /// SUPI was known, so a UE that later attached over non-3GPP was never
    /// recorded on it and the eventual DECREASE deregistered it entirely.
    ///
    /// `nf_id` is the requester: each NF has an entry of its own (#2995). An access
    /// type that the slice does not count is admitted and not recorded (#3004).
    pub fn admit_ue(
        &self,
        s_nssai: &SNssai,
        nf_id: &str,
        supi: &str,
        accesses: AccessSet,
    ) -> (AdmissionResult, Option<EacTransition>) {
        let Some(id) = self.quota_id_for(s_nssai) else {
            log::warn!(
                "No quota configured for S-NSSAI[SST:{} SD:{:?}]",
                s_nssai.sst,
                s_nssai.sd
            );
            return (AdmissionResult::RejectedSliceNotAvailable, None);
        };
        let threshold = self.eac_threshold();
        let result = {
            let mut quota_list = match self.quota_list.write() {
                Ok(l) => l,
                Err(_) => return (AdmissionResult::RejectedSliceNotAvailable, None),
            };
            let Some(quota) = quota_list.get_mut(&id) else {
                return (AdmissionResult::RejectedSliceNotAvailable, None);
            };
            let accesses = accesses.intersection(quota.access_types);
            let already_member = quota.ues.get(supi).is_some();
            let new = accesses.difference(quota.ue_access_set(supi));

            if accesses.is_empty() {
                (AdmissionResult::Admitted, None)
            } else if !already_member && quota.current_ues() >= quota.own_limit(Counted::Ues) {
                // Aggregate is checked first so it keeps the plain reason; it
                // applies only to a NEW member, because adding an access to an
                // existing one does not change the aggregate count.
                (AdmissionResult::RejectedQuotaExceeded, None)
            } else if let Some(breached) = quota.ue_access_full(new) {
                // Per-access ceiling breached for one of the accesses being added
                // (only when a ceiling is configured for it): selects the
                // _3GPP/_N3GPP reason. The whole operation is rejected rather
                // than partially applied, so the consumer's view of which
                // accesses are registered cannot silently diverge from ours.
                (
                    AdmissionResult::RejectedQuotaExceededPerAccess(breached),
                    None,
                )
            } else {
                quota
                    .ues
                    .change(supi, |entries| entries.entry(nf_id).insert_all(accesses));
                (AdmissionResult::Admitted, update_eac(quota, threshold))
            }
        };
        if result.0 == AdmissionResult::Admitted {
            self.state_changed();
        }
        result
    }

    /// Release a UE from the named access types (updateFlag DECREASE).
    ///
    /// TS 29.536 §5.2.2.2.2: the registration entry is removed **only when the UE
    /// deregisters from all access types**. So a UE holding both accesses that
    /// DECREASEs on one stays in the counted set and yields
    /// [`ReleaseOutcome::AccessReleased`]; the aggregate count drops (and an EAC
    /// transition becomes possible) only when the last access goes.
    ///
    /// Distinguishes a clean release from an idempotent no-op and from an S-NSSAI
    /// that is not NSAC-subject (nsacf-10).
    ///
    /// Of a UE with several entries only that of `nf_id` is released (#2995).
    pub fn release_ue(
        &self,
        s_nssai: &SNssai,
        nf_id: &str,
        supi: &str,
        accesses: AccessSet,
    ) -> ReleaseOutcome {
        self.release_entry(s_nssai, supi, accesses, |ue| ue.entry_to_release(nf_id))
    }

    /// As [`Self::release_ue`], but never the entry of another NF, also when it is the only one.
    pub fn release_ue_of(
        &self,
        s_nssai: &SNssai,
        nf_id: &str,
        supi: &str,
        accesses: AccessSet,
    ) -> ReleaseOutcome {
        self.release_entry(s_nssai, supi, accesses, |ue| ue.entry_of(nf_id))
    }

    fn release_entry(
        &self,
        s_nssai: &SNssai,
        supi: &str,
        accesses: AccessSet,
        entry: impl Fn(&mut UeEntries) -> Option<&mut AccessSet>,
    ) -> ReleaseOutcome {
        let threshold = self.eac_threshold();
        let release = |quota: &mut SliceQuota| {
            quota.ues.change(supi, |entries| {
                entry(entries)?.remove_all(accesses);
                entries.prune();
                Some(())
            })?;
            if quota.ues.get(supi).is_some() {
                return Some(ReleaseOutcome::AccessReleased);
            }
            Some(ReleaseOutcome::Released(update_eac(quota, threshold)))
        };
        self.release(s_nssai, release)
    }

    /// Run `release` on the quota of `s_nssai`; `None` of it is an absent member.
    fn release(
        &self,
        s_nssai: &SNssai,
        release: impl FnOnce(&mut SliceQuota) -> Option<ReleaseOutcome>,
    ) -> ReleaseOutcome {
        let Some(id) = self.quota_id_for(s_nssai) else {
            return ReleaseOutcome::SliceNotFound;
        };
        let outcome = {
            let Ok(mut quota_list) = self.quota_list.write() else {
                return ReleaseOutcome::SliceNotFound;
            };
            let Some(quota) = quota_list.get_mut(&id) else {
                return ReleaseOutcome::SliceNotFound;
            };
            release(quota)
        };
        if outcome.is_some() {
            self.state_changed();
        }
        outcome.unwrap_or(ReleaseOutcome::MemberAbsent)
    }

    /// Set a registered UE's access set to exactly `accesses` (updateFlag UPDATE,
    /// nsacf-06). The aggregate count is unchanged (no double-count); only the
    /// per-access buckets move. `NotFound` when the S-NSSAI is not NSAC-subject or
    /// the UE is not a member.
    ///
    /// #95: UPDATE **replaces** rather than adds, which is what generalises
    /// nsacf-06's "move between buckets" to a set — an AMF reporting
    /// `anType: NON_3GPP_ACCESS` with no `additionalAnType` is stating the UE's
    /// current access, and treating that as an addition would leave a stale 3GPP
    /// registration nothing could ever clear. An empty `accesses` is refused for
    /// the same reason a release is not an update: it would silently deregister.
    ///
    /// #3003: the new access is taken first, and the old one is kept when that is
    /// full. #3004: a move out of the access types that the slice counts ends the
    /// entry, and a move into them is an admission.
    pub fn update_ue_access(
        &self,
        s_nssai: &SNssai,
        nf_id: &str,
        supi: &str,
        accesses: AccessSet,
    ) -> UpdateOutcome {
        if accesses.is_empty() {
            return UpdateOutcome::NotFound;
        }
        let Some(id) = self.quota_id_for(s_nssai) else {
            return UpdateOutcome::NotFound;
        };
        let threshold = self.eac_threshold();
        {
            let Ok(mut quota_list) = self.quota_list.write() else {
                return UpdateOutcome::NotFound;
            };
            let Some(quota) = quota_list.get_mut(&id) else {
                return UpdateOutcome::NotFound;
            };
            let accesses = accesses.intersection(quota.access_types);
            if quota.ues.get(supi).is_some() {
                let new = accesses.difference(quota.ue_access_set(supi));
                if let Some(full) = quota.ue_access_full(new) {
                    return UpdateOutcome::Rejected(
                        AdmissionResult::RejectedQuotaExceededPerAccess(full),
                    );
                }
                quota.ues.change(supi, |entries| {
                    *entries.entry(nf_id) = accesses;
                    entries.prune();
                });
                let eac = update_eac(quota, threshold);
                drop(quota_list);
                self.state_changed();
                return UpdateOutcome::Updated(eac);
            }
            if quota.access_types == AccessSet::all() {
                return UpdateOutcome::NotFound;
            }
        }
        match self.admit_ue(s_nssai, nf_id, supi, accesses) {
            (AdmissionResult::Admitted, eac) => UpdateOutcome::Updated(eac),
            (rejected, _) => UpdateOutcome::Rejected(rejected),
        }
    }

    // ------------------------------------------------------------------
    // PDU session admission control (TS 29.536 NumOfPDUsUpdate)
    // ------------------------------------------------------------------

    /// Admit a PDU session, or a further leg of a multi-access one (#2997): the
    /// session counts once, and each leg against the ceiling of its access type.
    ///
    /// `nf_id` is the SMF, or empty; see [`PduSession`] for an SMF that replaces another.
    pub fn admit_pdu_session(
        &self,
        s_nssai: &SNssai,
        nf_id: &str,
        session_key: &str,
        accesses: AccessSet,
    ) -> AdmissionResult {
        let Some(id) = self.quota_id_for(s_nssai) else {
            return AdmissionResult::RejectedSliceNotAvailable;
        };
        let result = {
            let mut quota_list = match self.quota_list.write() {
                Ok(l) => l,
                Err(_) => return AdmissionResult::RejectedSliceNotAvailable,
            };
            let Some(quota) = quota_list.get_mut(&id) else {
                return AdmissionResult::RejectedSliceNotAvailable;
            };
            let accesses = accesses.intersection(quota.access_types);
            let held = quota.pdu_sessions.get(session_key).map(|s| s.accesses());
            let new = accesses.difference(held.unwrap_or_default());
            if accesses.is_empty() {
                AdmissionResult::Admitted
            } else if held.is_none()
                && quota.current_pdu_sessions() >= quota.own_limit(Counted::PduSessions)
            {
                AdmissionResult::RejectedQuotaExceeded
            } else if let Some(full) = quota.pdu_access_full(new) {
                AdmissionResult::RejectedQuotaExceededPerAccess(full)
            } else {
                quota
                    .pdu_sessions
                    .change(session_key, |s| s.increase(nf_id, accesses));
                AdmissionResult::Admitted
            }
        };
        if result == AdmissionResult::Admitted {
            self.state_changed();
        }
        result
    }

    /// Release the legs of a PDU session on `accesses` (DECREASE). Mirrors
    /// `release_ue` (nsacf-10): "The NSACF shall remove the PDU registration entry
    /// when the PDU session is released from all access types" (TS 29.536
    /// §5.2.2.4.2, #2997). A DECREASE of an SMF that was replaced succeeds and takes
    /// nothing out (#3441).
    pub fn release_pdu_session(
        &self,
        s_nssai: &SNssai,
        nf_id: &str,
        session_key: &str,
        accesses: AccessSet,
    ) -> ReleaseOutcome {
        self.release(s_nssai, |quota| {
            quota.pdu_sessions.get(session_key)?;
            quota
                .pdu_sessions
                .change(session_key, |s| s.decrease(nf_id, accesses));
            if quota.pdu_sessions.get(session_key).is_some() {
                return Some(ReleaseOutcome::AccessReleased);
            }
            Some(ReleaseOutcome::Released(None))
        })
    }

    /// Move a PDU session between access-type buckets (UPDATE, nsacf-06): "the NSACF
    /// shall first increase the number of PDU sessions for the new access type, and if
    /// successful then decrease the number of PDU sessions for the old access type"
    /// (TS 29.536 §5.2.2.4.2, #3003). As [`Self::update_ue_access`] for a slice that
    /// does not count both access types (#3004).
    pub fn update_pdu_access(
        &self,
        s_nssai: &SNssai,
        nf_id: &str,
        session_key: &str,
        accesses: AccessSet,
    ) -> UpdateOutcome {
        let Some(id) = self.quota_id_for(s_nssai) else {
            return UpdateOutcome::NotFound;
        };
        {
            let Ok(mut quota_list) = self.quota_list.write() else {
                return UpdateOutcome::NotFound;
            };
            let Some(quota) = quota_list.get_mut(&id) else {
                return UpdateOutcome::NotFound;
            };
            let accesses = accesses.intersection(quota.access_types);
            let held = quota.pdu_sessions.get(session_key).map(|s| s.accesses());
            if let Some(held) = held {
                if let Some(full) = quota.pdu_access_full(accesses.difference(held)) {
                    return UpdateOutcome::Rejected(
                        AdmissionResult::RejectedQuotaExceededPerAccess(full),
                    );
                }
                quota
                    .pdu_sessions
                    .change(session_key, |s| s.update(nf_id, accesses));
                drop(quota_list);
                self.state_changed();
                return UpdateOutcome::Updated(None);
            }
            if quota.access_types == AccessSet::all() {
                return UpdateOutcome::NotFound;
            }
        }
        match self.admit_pdu_session(s_nssai, nf_id, session_key, accesses) {
            AdmissionResult::Admitted => UpdateOutcome::Updated(None),
            rejected => UpdateOutcome::Rejected(rejected),
        }
    }

    pub fn quota_count(&self) -> usize {
        self.quota_list.read().map(|l| l.len()).unwrap_or(0)
    }

    /// Snapshot of every configured slice quota (nsacf-08 roaming-quotas query).
    pub fn quotas_snapshot(&self) -> Vec<SliceQuota> {
        self.quota_list
            .read()
            .map(|l| l.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Get all quota utilizations: (S-NSSAI, ue%, pdu%)
    pub fn get_utilization(&self) -> Vec<(SNssai, f64, f64)> {
        self.quota_list
            .read()
            .map(|l| {
                l.values()
                    .map(|q| (q.s_nssai.clone(), q.ue_utilization(), q.pdu_utilization()))
                    .collect()
            })
            .unwrap_or_default()
    }

    // ------------------------------------------------------------------
    // SliceEventExposure subscriptions (TS 29.536)
    // ------------------------------------------------------------------

    /// Store a new subscription. False when [`MAX_SUBSCRIPTIONS`] are held.
    pub fn subscription_add(&self, sub: SacSubscription) -> bool {
        let mut subs = self
            .subscriptions
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if subs.len() >= MAX_SUBSCRIPTIONS {
            return false;
        }
        subs.insert(sub.subscription_id.clone(), sub);
        true
    }

    /// Put `sub` in the place of the subscription with its ID. The reports it has
    /// had, its threshold state and its owner stay: a modification is not a new
    /// subscription, and does not give a new `maxReports`. False when it is gone.
    pub fn subscription_replace(&self, sub: SacSubscription) -> bool {
        let mut subs = self
            .subscriptions
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let Some(held) = subs.get_mut(&sub.subscription_id) else {
            return false;
        };
        *held = SacSubscription {
            report_count: held.report_count,
            last_report_at: held.last_report_at,
            over_threshold: std::mem::take(&mut held.over_threshold),
            owner: held.owner.take(),
            ..sub
        };
        true
    }

    /// The numbers of the slices `sub` is for; only of those that share a quota
    /// with `of`, if given.
    fn statuses_for(&self, sub: &SacSubscription, of: Option<u64>) -> Vec<SliceStatus> {
        let quotas = self.quota_list.read().unwrap_or_else(|e| e.into_inner());
        sub.snssais
            .iter()
            .filter_map(|s_nssai| {
                let id = self.quota_id_for(s_nssai)?;
                let quota = quotas.get(&id).filter(|_| of.is_none_or(|of| of == id))?;
                Some(quota.statuses(s_nssai, sub.access_filter))
            })
            .flatten()
            .collect()
    }

    /// The reports that are due after a change of the slice `s_nssai`.
    pub fn reports_after_change(&self, s_nssai: &SNssai, now_secs: u64) -> Vec<DueReports> {
        let Some(quota) = self.quota_id_for(s_nssai) else {
            return Vec::new();
        };
        self.reports(ReportCause::Change, Some(quota), now_secs)
    }

    /// The periodic reports that are due at `now_secs`. Subscriptions that have
    /// expired are removed (#2999).
    pub fn reports_after_time(&self, now_secs: u64) -> Vec<DueReports> {
        self.reports(ReportCause::Tick, None, now_secs)
    }

    /// Evaluate every subscription, under one lock from the counts to the
    /// threshold state, so that of two changes the later one decides the state.
    /// One that is over goes with its last report.
    fn reports(&self, cause: ReportCause, of: Option<u64>, now_secs: u64) -> Vec<DueReports> {
        let mut subs = self
            .subscriptions
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let mut all = Vec::new();
        subs.retain(|id, sub| {
            if sub.is_expired(now_secs) || sub.is_spent() {
                log::info!("SliceEventExposure subscription {id} is over; removed");
                return false;
            }
            // The clock matters to a periodic one only: do not count for the others.
            let periodic = sub.event_trigger.as_deref() == Some("PERIODIC");
            if periodic != (cause == ReportCause::Tick) {
                return true;
            }
            let statuses = self.statuses_for(sub, of);
            let items = sub.due(cause, statuses, now_secs);
            if !items.is_empty() {
                all.push(sub.charge(items, now_secs));
            }
            !sub.is_spent()
        });
        all
    }

    /// Evaluate the subscription `id` that was just made or modified (TS 29.536
    /// §5.3.2.2.2, §5.3.2.4.1).
    ///
    /// With `immediate`, first the report for the answer, with the numbers of
    /// every slice; otherwise the threshold that is reached already, for a
    /// notification. Then the subscription goes if it is over.
    pub fn reports_after_subscribe(
        &self,
        id: &str,
        immediate: bool,
        now_secs: u64,
    ) -> Option<DueReports> {
        let mut subs = self
            .subscriptions
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let sub = subs.get_mut(id)?;
        if sub.is_expired(now_secs) || sub.is_spent() {
            subs.remove(id);
            return None;
        }
        let statuses = self.statuses_for(sub, None);
        // Also with `immediate`, for the threshold state: the answer says it.
        let due = sub.due(ReportCause::Subscribed, statuses.clone(), now_secs);
        let items = if immediate { statuses } else { due };
        let report = (!items.is_empty()).then(|| sub.charge(items, now_secs));
        if sub.is_spent() {
            subs.remove(id);
        }
        report
    }

    pub fn subscription_remove(&self, id: &str) -> bool {
        self.subscriptions
            .write()
            .map(|mut subs| subs.remove(id).is_some())
            .unwrap_or(false)
    }

    pub fn subscription_get(&self, id: &str) -> Option<SacSubscription> {
        let sub = self.subscriptions.read().ok()?.get(id).cloned();
        sub
    }

    /// The callbacks of all subscriptions, for tests.
    #[cfg(test)]
    pub fn subscription_uris(&self) -> Vec<String> {
        let subs = self.subscriptions.read().unwrap_or_else(|e| e.into_inner());
        subs.values().map(|s| s.notification_uri.clone()).collect()
    }

    pub fn subscription_count(&self) -> usize {
        self.subscriptions.read().map(|s| s.len()).unwrap_or(0)
    }

    // ------------------------------------------------------------------
    // Persistence (counters survive restart when a state file is set)
    // ------------------------------------------------------------------

    pub fn set_state_file(&self, path: Option<PathBuf>) {
        if let Ok(mut f) = self.state_file.write() {
            *f = path;
        }
    }

    /// From now on a change does not write the state file itself, and wakes the returned one,
    /// which has to call [`Self::save_state`]. `None` without a state file.
    pub fn state_writer(&self) -> Option<Arc<Notify>> {
        self.state_file.read().ok()?.as_ref()?;
        Some(Arc::clone(self.state_writer.get_or_init(Arc::default)))
    }

    pub(crate) fn state_changed(&self) {
        match self.state_writer.get() {
            Some(writer) => writer.notify_one(),
            None => {
                self.save_state();
            }
        }
    }

    /// Whether there is a state file that could not be read.
    pub fn state_is_unreadable(&self) -> bool {
        self.state_unreadable.load(Ordering::Relaxed)
    }

    /// Write quotas + memberships to the state file (atomic tmp+rename), on this thread.
    /// Best-effort: failures are logged, never fatal. False when the state is not in the file.
    pub fn save_state(&self) -> bool {
        // #2151: each snapshot is numbered as it is taken, under SNAPSHOT_LOCK, and the
        // write is skipped when a later-numbered one already reached the file.
        static SAVE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        static SNAPSHOT_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let path = match self.state_file.read() {
            Ok(p) => match p.clone() {
                Some(p) => p,
                None => return true,
            },
            Err(_) => return false,
        };
        let snapshotting = SNAPSHOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // Issue #66: a failed load left the quota set EMPTY, so writing now would
        // replace the unreadable file with nothing and make the loss permanent.
        if self
            .state_unreadable
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            self.log_state_write(Err(format!(
                "refusing to write {}: its previous contents could not be read, and \
                 overwriting them with the current (empty) state would make the loss \
                 permanent. Move the file aside to start fresh.",
                path.display()
            )));
            return false;
        }
        // Copied first, so that no admission waits for the serialisation.
        let quotas = self.quotas_snapshot();
        let seq = SAVE_SEQ.fetch_add(1, Ordering::SeqCst) + 1;
        drop(snapshotting);
        let quotas: Vec<serde_json::Value> = quotas
            .iter()
            .map(|q| {
                // Per-access membership maps (nsacf-05); absent in legacy
                // state files, so load_state defaults them to 3GPP access.
                // #95: written as an ARRAY of AccessType strings, since a UE
                // may hold both. `AccessSet::from_json` still accepts the bare
                // string this wrote before, so an older state file loads.
                let ues_access: serde_json::Map<String, serde_json::Value> = q
                    .ues
                    .iter()
                    .map(|(k, v)| (k.clone(), v.accesses().to_json()))
                    .collect();
                // #2995: the entries of each UE, `[nfId, [accessType]]`.
                let ues_by_nf: serde_json::Map<String, serde_json::Value> = q
                    .ues
                    .iter()
                    .map(|(supi, entries)| (supi.clone(), by_nf_to_json(entries.iter())))
                    .collect();
                // #2997: an array too; a file from before has one string.
                let pdu_access: serde_json::Map<String, serde_json::Value> = q
                    .pdu_sessions
                    .iter()
                    .map(|(k, v)| (k.clone(), v.accesses().to_json()))
                    .collect();
                // #3441: the SMF of each session, `[nfId, [[nfId, [accessType]]]]` with
                // those it replaced.
                let pdu_by_smf: serde_json::Map<String, serde_json::Value> = q
                    .pdu_sessions
                    .iter()
                    .map(|(k, v)| {
                        let replaced = by_nf_to_json(v.replaced().iter());
                        (k.clone(), serde_json::json!([v.owner(), replaced]))
                    })
                    .collect();
                let mut quota = serde_json::json!({
                    "id": q.id,
                    "sst": q.s_nssai.sst,
                    "sd": q.s_nssai.sd,
                    "plmnId": q.s_nssai.plmn.as_ref().map(PlmnId::to_json),
                    "maxUes": q.max_ues,
                    "maxPduSessions": q.max_pdu_sessions,
                    "maxUes3gpp": q.max_ues_3gpp,
                    "maxUesN3gpp": q.max_ues_n3gpp,
                    "maxPdu3gpp": q.max_pdu_3gpp,
                    "maxPduN3gpp": q.max_pdu_n3gpp,
                    "accessTypes": q.access_types.to_json(),
                    "ues": q.ues.iter().map(|(supi, _)| supi).collect::<Vec<_>>(),
                    "pduSessions": q.pdu_sessions.iter().map(|(key, _)| key).collect::<Vec<_>>(),
                    "uesAccess": serde_json::Value::Object(ues_access),
                    "uesByNf": serde_json::Value::Object(ues_by_nf),
                    "pduSessionsAccess": serde_json::Value::Object(pdu_access),
                    "pduSessionsBySmf": serde_json::Value::Object(pdu_by_smf),
                    "eacActive": q.eac_active,
                });
                q.shares.save(&mut quota);
                quota
            })
            .collect();
        let state = serde_json::json!({
            "nextQuotaId": self.next_quota_id.load(Ordering::SeqCst),
            "quotas": quotas,
        });
        let written = nextgcore_core::state_store::write_snapshot_numbered(&path, seq, &state);
        let failed = written.is_err();
        self.log_state_write(written.map(drop).map_err(|e| e.to_string()));
        if failed {
            // Try again.
            if let Some(writer) = self.state_writer.get() {
                writer.notify_one();
            }
        }
        !failed
    }

    fn log_state_write(&self, written: Result<(), String>) {
        if let Some((level, message)) = self.state_write_message(written) {
            log::log!(level, "{message}");
        }
    }

    /// What to log after a write of the state file, which is tried every second: only that it
    /// begins to fail, and that it works again.
    pub(crate) fn state_write_message(
        &self,
        written: Result<(), String>,
    ) -> Option<(log::Level, String)> {
        let failed_before = self
            .state_write_fails
            .swap(written.is_err(), Ordering::SeqCst);
        match written {
            Err(e) if !failed_before => Some((
                log::Level::Error,
                format!("The NSACF state is not written, a restart loses the changes: {e}"),
            )),
            Ok(()) if failed_before => Some((
                log::Level::Info,
                "The NSACF state is written again".to_string(),
            )),
            _ => None,
        }
    }

    /// Load quotas + memberships from the state file (if present).
    pub fn load_state(&self) -> bool {
        let path = match self.state_file.read() {
            Ok(p) => match p.clone() {
                Some(p) => p,
                None => return false,
            },
            Err(_) => return false,
        };
        let state: serde_json::Value = match nextgcore_core::state_store::read_snapshot(&path) {
            Ok(Some(v)) => v,
            // No file yet: a first boot, not a problem.
            Ok(None) => return false,
            // Issue #66: unreadable or malformed. This used to return false and
            // let the next save_state rewrite the file from the empty quota set,
            // making the loss permanent. Mark it so save_state refuses instead.
            Err(e) => {
                log::error!(
                    "NSACF state load failed, starting EMPTY and refusing to overwrite the \
                     file: {e}"
                );
                self.state_unreadable
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                return false;
            }
        };

        let mut restored = 0usize;
        if let Some(quotas) = state.get("quotas").and_then(|v| v.as_array()) {
            for q in quotas {
                let (Some(id), Some(sst), Some(max_ues), Some(max_pdu)) = (
                    q.get("id").and_then(|v| v.as_u64()),
                    q.get("sst").and_then(|v| v.as_u64()),
                    q.get("maxUes").and_then(|v| v.as_u64()),
                    q.get("maxPduSessions").and_then(|v| v.as_u64()),
                ) else {
                    continue;
                };
                let sd = q.get("sd").and_then(|v| v.as_u64()).map(|v| v as u32);
                let plmn = q.get("plmnId").and_then(PlmnId::from_json);
                let s_nssai = SNssai::new(sst as u8, sd).of_plmn(plmn);
                let mut quota = SliceQuota::new(id, s_nssai.clone(), max_ues, max_pdu);
                // Optional per-access ceilings (nsacf-05); absent in legacy files.
                quota.max_ues_3gpp = q.get("maxUes3gpp").and_then(|v| v.as_u64());
                quota.max_ues_n3gpp = q.get("maxUesN3gpp").and_then(|v| v.as_u64());
                quota.max_pdu_3gpp = q.get("maxPdu3gpp").and_then(|v| v.as_u64());
                quota.max_pdu_n3gpp = q.get("maxPduN3gpp").and_then(|v| v.as_u64());
                quota.access_types = q
                    .get("accessTypes")
                    .and_then(AccessSet::from_json)
                    .unwrap_or_else(AccessSet::all);
                // Legacy state files have no `uesByNf`, or no `uesAccess` and
                // `pduSessionsAccess` either: an entry is then of an unknown NF,
                // and every member defaults to 3GPP access, never to none, which
                // would make the next DECREASE deregister a UE it should not.
                // #95, #2997: an access may be an array or, before, a bare string.
                let names = |member: &str| -> Vec<String> {
                    let list = q.get(member).and_then(|v| v.as_array());
                    let names = list.into_iter().flatten().filter_map(|v| v.as_str());
                    names.map(String::from).collect()
                };
                let access_of = |member: &str, key: &str| {
                    q.get(member)
                        .and_then(|m| m.get(key))
                        .and_then(AccessSet::from_json)
                        .unwrap_or_else(|| AccessSet::single(AccessType::ThreeGpp))
                };
                for supi in names("ues") {
                    let by_nf = q.get("uesByNf").and_then(|m| m.get(&supi));
                    let mut entries = by_nf_from_json(by_nf);
                    if entries.is_empty() {
                        entries.push((UNKNOWN_NF.to_string(), access_of("uesAccess", &supi)));
                    }
                    quota
                        .ues
                        .change(&supi, |new| *new = UeEntries::new(entries));
                }
                for key in names("pduSessions") {
                    let legs = access_of("pduSessionsAccess", &key);
                    let by_smf = q.get("pduSessionsBySmf").and_then(|m| m.get(&key));
                    let owner = by_smf.and_then(|v| v.get(0)?.as_str());
                    let replaced = by_nf_from_json(by_smf.and_then(|v| v.get(1)));
                    let session = PduSession::new(legs, owner.unwrap_or(UNKNOWN_NF), replaced);
                    quota.pdu_sessions.change(&key, |new| *new = session);
                }
                quota.eac_active = q
                    .get("eacActive")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                quota.shares = Shares::load(q);

                // #2996: earlier versions wrote one more quota of a configured
                // S-NSSAI at each restart. They are one, with the members of all.
                let id = match self.quota_list.write() {
                    Ok(mut list) => {
                        let twin = list.values_mut().find(|other| other.s_nssai == s_nssai);
                        match twin {
                            Some(twin) => {
                                twin.join(quota);
                                twin.id
                            }
                            None => {
                                list.insert(id, quota);
                                id
                            }
                        }
                    }
                    Err(_) => continue,
                };
                if let Ok(mut hash) = self.snssai_hash.write() {
                    hash.insert(s_nssai, id);
                }
                restored += 1;
            }
        }
        if let Some(next) = state.get("nextQuotaId").and_then(|v| v.as_u64()) {
            self.next_quota_id.store(next as usize, Ordering::SeqCst);
        }
        if restored > 0 {
            log::info!("Restored {restored} slice quota(s) from {}", path.display());
        }
        restored > 0
    }
}

/// `[[nfId, [accessType]], ...]` of the state file.
fn by_nf_to_json<'a>(entries: impl Iterator<Item = &'a (String, AccessSet)>) -> serde_json::Value {
    entries
        .map(|(nf, set)| serde_json::json!([nf, set.to_json()]))
        .collect()
}

fn by_nf_from_json(entries: Option<&serde_json::Value>) -> Vec<(String, AccessSet)> {
    let entry = |e: &serde_json::Value| {
        let nf = e.get(0)?.as_str()?;
        Some((nf.to_string(), AccessSet::from_json(e.get(1)?)?))
    };
    let entries = entries.and_then(|v| v.as_array()).into_iter().flatten();
    entries.filter_map(entry).collect()
}

/// Update the quota's EAC flag against the threshold; returns the transition
/// (if any). Must be called with the quota mutably borrowed.
///
/// An S-NSSAI of a home PLMN has no EAC mode: the `eacModeList` names an S-NSSAI without
/// its PLMN (TS 29.536 §6.1.6.2.4).
pub(crate) fn update_eac(quota: &mut SliceQuota, threshold_percent: u8) -> Option<EacTransition> {
    if quota.s_nssai.plmn.is_some() {
        return None;
    }
    // u128: a slice without a limit has u64::MAX. One with the limit 0 is full.
    let should_be_active = u128::from(quota.current_ues()) * 100
        >= u128::from(quota.own_limit(Counted::Ues)) * u128::from(threshold_percent);
    if should_be_active != quota.eac_active {
        quota.eac_active = should_be_active;
        Some(EacTransition {
            s_nssai: quota.s_nssai.clone(),
            activated: should_be_active,
        })
    } else {
        None
    }
}

impl Default for NsacfContext {
    fn default() -> Self {
        Self::new()
    }
}

/// Global NSACF context (thread-safe singleton)
static GLOBAL_NSACF_CONTEXT: std::sync::OnceLock<Arc<RwLock<NsacfContext>>> =
    std::sync::OnceLock::new();

/// Get the global NSACF context
pub fn nsacf_self() -> Arc<RwLock<NsacfContext>> {
    GLOBAL_NSACF_CONTEXT
        .get_or_init(|| Arc::new(RwLock::new(NsacfContext::new())))
        .clone()
}

/// Initialize the global NSACF context
pub fn nsacf_context_init(max_quotas: usize) {
    let ctx = nsacf_self();
    if let Ok(mut context) = ctx.write() {
        context.init(max_quotas);
    };
}

/// Finalize the global NSACF context
pub fn nsacf_context_final() {
    let ctx = nsacf_self();
    if let Ok(mut context) = ctx.write() {
        context.fini();
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_nsacf_context_new() {
        let ctx = NsacfContext::new();
        assert!(!ctx.is_initialized());
        assert_eq!(ctx.quota_count(), 0);
    }

    #[test]
    fn test_nsacf_context_init_fini() {
        let mut ctx = NsacfContext::new();
        ctx.init(64);
        assert!(ctx.is_initialized());

        ctx.fini();
        assert!(!ctx.is_initialized());
    }

    #[test]
    fn test_quota_add_and_find() {
        let mut ctx = NsacfContext::new();
        ctx.init(64);

        let s_nssai = SNssai::new(1, Some(0x010203));
        let quota = ctx.quota_add(s_nssai.clone(), 1000, 5000).unwrap();
        assert_eq!(quota.max_ues, 1000);
        assert_eq!(ctx.quota_count(), 1);

        let found = ctx.quota_find_by_snssai(&s_nssai);
        assert!(found.is_some());
    }

    #[test]
    fn test_admit_ue_success_and_idempotent() {
        let mut ctx = NsacfContext::new();
        ctx.init(64);

        let s_nssai = SNssai::new(1, None);
        ctx.quota_add(s_nssai.clone(), 100, 500);

        let (result, _) = ctx.admit_ue(
            &s_nssai,
            "amf-1",
            "imsi-1",
            AccessSet::single(AccessType::ThreeGpp),
        );
        assert_eq!(result, AdmissionResult::Admitted);
        // Same SUPI again: idempotent, still counted once
        let (result, _) = ctx.admit_ue(
            &s_nssai,
            "amf-1",
            "imsi-1",
            AccessSet::single(AccessType::ThreeGpp),
        );
        assert_eq!(result, AdmissionResult::Admitted);
        assert_eq!(ctx.quota_find_by_snssai(&s_nssai).unwrap().current_ues(), 1);
    }

    #[test]
    fn test_admit_ue_quota_exceeded() {
        let mut ctx = NsacfContext::new();
        ctx.init(64);

        let s_nssai = SNssai::new(2, None);
        ctx.quota_add(s_nssai.clone(), 2, 10);

        assert_eq!(
            ctx.admit_ue(
                &s_nssai,
                "amf-1",
                "imsi-1",
                AccessSet::single(AccessType::ThreeGpp)
            )
            .0,
            AdmissionResult::Admitted
        );
        assert_eq!(
            ctx.admit_ue(
                &s_nssai,
                "amf-1",
                "imsi-2",
                AccessSet::single(AccessType::ThreeGpp)
            )
            .0,
            AdmissionResult::Admitted
        );
        assert_eq!(
            ctx.admit_ue(
                &s_nssai,
                "amf-1",
                "imsi-3",
                AccessSet::single(AccessType::ThreeGpp)
            )
            .0,
            AdmissionResult::RejectedQuotaExceeded
        );
        // imsi-1 was already admitted: not rejected
        assert_eq!(
            ctx.admit_ue(
                &s_nssai,
                "amf-1",
                "imsi-1",
                AccessSet::single(AccessType::ThreeGpp)
            )
            .0,
            AdmissionResult::Admitted
        );
    }

    #[test]
    fn test_admit_pdu_sst_wide_quota_matches_sd_specific_request() {
        // A quota provisioned SST-only (no SD) must cover a PDU-session request
        // for that SST carrying SD=0x000000 (the "no SD" value some NAS encoders
        // emit). Regression for the E2E data-plane break where an SST:1 quota
        // failed to match an SST:1/SD:000000 admission and wrongly returned 403.
        let mut ctx = NsacfContext::new();
        ctx.init(64);
        ctx.quota_add(SNssai::new(1, None), 100, 500);

        // Request carries SD=0 → falls back to the SST-wide quota → admitted.
        let with_sd = SNssai::new(1, Some(0));
        assert_eq!(
            ctx.admit_pdu_session(
                &with_sd,
                "",
                "imsi-1:1",
                AccessSet::single(AccessType::ThreeGpp)
            ),
            AdmissionResult::Admitted
        );
        // A genuinely unconfigured SST is still rejected (not-subject semantic).
        assert_eq!(
            ctx.admit_pdu_session(
                &SNssai::new(99, Some(0)),
                "",
                "imsi-1:2",
                AccessSet::single(AccessType::ThreeGpp)
            ),
            AdmissionResult::RejectedSliceNotAvailable
        );
    }

    #[test]
    fn test_admit_ue_not_available() {
        let mut ctx = NsacfContext::new();
        ctx.init(64);

        let s_nssai = SNssai::new(99, None);
        let (result, _) = ctx.admit_ue(
            &s_nssai,
            "amf-1",
            "imsi-1",
            AccessSet::single(AccessType::ThreeGpp),
        );
        assert_eq!(result, AdmissionResult::RejectedSliceNotAvailable);
    }

    #[test]
    fn test_release_ue() {
        let mut ctx = NsacfContext::new();
        ctx.init(64);

        let s_nssai = SNssai::new(3, None);
        ctx.quota_add(s_nssai.clone(), 2, 10);

        ctx.admit_ue(
            &s_nssai,
            "amf-1",
            "imsi-1",
            AccessSet::single(AccessType::ThreeGpp),
        );
        ctx.admit_ue(
            &s_nssai,
            "amf-1",
            "imsi-2",
            AccessSet::single(AccessType::ThreeGpp),
        );
        assert_eq!(
            ctx.admit_ue(
                &s_nssai,
                "amf-1",
                "imsi-3",
                AccessSet::single(AccessType::ThreeGpp)
            )
            .0,
            AdmissionResult::RejectedQuotaExceeded
        );

        // Releasing imsi-2 frees a slot (the EAC transition, if any, is
        // incidental to this test).
        assert!(matches!(
            ctx.release_ue(&s_nssai, "amf-1", "imsi-2", AccessSet::all()),
            ReleaseOutcome::Released(_)
        ));
        assert_eq!(
            ctx.admit_ue(
                &s_nssai,
                "amf-1",
                "imsi-3",
                AccessSet::single(AccessType::ThreeGpp)
            )
            .0,
            AdmissionResult::Admitted
        );
    }

    #[test]
    fn test_pdu_session_admission() {
        let mut ctx = NsacfContext::new();
        ctx.init(64);

        let s_nssai = SNssai::new(4, None);
        ctx.quota_add(s_nssai.clone(), 10, 2);

        assert_eq!(
            ctx.admit_pdu_session(
                &s_nssai,
                "",
                "imsi-1:1",
                AccessSet::single(AccessType::ThreeGpp)
            ),
            AdmissionResult::Admitted
        );
        // idempotent
        assert_eq!(
            ctx.admit_pdu_session(
                &s_nssai,
                "",
                "imsi-1:1",
                AccessSet::single(AccessType::ThreeGpp)
            ),
            AdmissionResult::Admitted
        );
        assert_eq!(
            ctx.admit_pdu_session(
                &s_nssai,
                "",
                "imsi-1:2",
                AccessSet::single(AccessType::ThreeGpp)
            ),
            AdmissionResult::Admitted
        );
        assert_eq!(
            ctx.admit_pdu_session(
                &s_nssai,
                "",
                "imsi-2:1",
                AccessSet::single(AccessType::ThreeGpp)
            ),
            AdmissionResult::RejectedQuotaExceeded
        );
        assert_eq!(
            ctx.release_pdu_session(&s_nssai, "", "imsi-1:2", AccessSet::all()),
            ReleaseOutcome::Released(None)
        );
        assert_eq!(
            ctx.admit_pdu_session(
                &s_nssai,
                "",
                "imsi-2:1",
                AccessSet::single(AccessType::ThreeGpp)
            ),
            AdmissionResult::Admitted
        );
    }

    #[test]
    fn test_eac_subscription_set_and_null_unsubscribe() {
        // TS 29.536 §5.2.2.3.2: a value registers the EAC callback keyed by nfId;
        // an explicit null (modeled as eac_subscription_remove) unsubscribes.
        let ctx = NsacfContext::new();
        assert!(ctx.eac_subscription_set("amf-1", "http://amf-1/cb", None));
        assert_eq!(
            ctx.eac_callbacks(),
            vec![("amf-1".to_string(), "http://amf-1/cb".to_string())]
        );
        assert!(ctx.eac_subscription_remove("amf-1"));
        assert!(ctx.eac_callbacks().is_empty());
        assert!(!ctx.eac_subscription_remove("amf-1"));
    }

    #[test]
    fn test_eac_threshold_crossing() {
        let mut ctx = NsacfContext::new();
        ctx.init(64);
        ctx.set_eac_threshold(80);

        let s_nssai = SNssai::new(5, None);
        ctx.quota_add(s_nssai.clone(), 10, 100);

        // 1..=7 admissions: below 80% threshold, no transition
        for i in 1..=7 {
            let (_, eac) = ctx.admit_ue(
                &s_nssai,
                "amf-1",
                &format!("imsi-{i}"),
                AccessSet::single(AccessType::ThreeGpp),
            );
            assert!(eac.is_none(), "no EAC transition expected at {i}/10");
        }
        // 8th admission: 80% reached -> EAC activated
        let (_, eac) = ctx.admit_ue(
            &s_nssai,
            "amf-1",
            "imsi-8",
            AccessSet::single(AccessType::ThreeGpp),
        );
        assert_eq!(
            eac,
            Some(EacTransition {
                s_nssai: s_nssai.clone(),
                activated: true
            })
        );
        // 9th: still active, no new transition
        let (_, eac) = ctx.admit_ue(
            &s_nssai,
            "amf-1",
            "imsi-9",
            AccessSet::single(AccessType::ThreeGpp),
        );
        assert!(eac.is_none());
        // release back below threshold -> deactivated. A clean release that does
        // NOT cross the threshold is Released(None); the crossing carries the
        // EacTransition.
        let out = ctx.release_ue(&s_nssai, "amf-1", "imsi-9", AccessSet::all());
        assert_eq!(
            out,
            ReleaseOutcome::Released(None),
            "8/10 still at threshold"
        );
        let out = ctx.release_ue(&s_nssai, "amf-1", "imsi-8", AccessSet::all());
        assert_eq!(
            out,
            ReleaseOutcome::Released(Some(EacTransition {
                s_nssai: s_nssai.clone(),
                activated: false
            }))
        );
    }

    /// **Issue #95, gap 4.** [`AccessSet`] is the whole access domain, and its
    /// persisted form round-trips — including the pre-#95 bare-string shape.
    #[test]
    fn access_set_semantics_and_json_round_trip() {
        let three = AccessSet::single(AccessType::ThreeGpp);
        let non3 = AccessSet::single(AccessType::NonThreeGpp);
        let both = AccessSet::all();

        assert_eq!(three.len(), 1);
        assert_eq!(both.len(), 2);
        assert!(AccessSet::empty().is_empty());
        assert!(!three.is_empty());
        assert!(three.contains(AccessType::ThreeGpp) && !three.contains(AccessType::NonThreeGpp));
        assert!(both.contains(AccessType::ThreeGpp) && both.contains(AccessType::NonThreeGpp));

        // `difference` is what makes INCREASE idempotent PER ACCESS.
        assert_eq!(both.difference(three), non3);
        assert_eq!(both.difference(both), AccessSet::empty());
        assert_eq!(three.difference(non3), three);

        // `remove_all` is what keeps a dual-access UE registered.
        let mut remaining = both;
        remaining.remove_all(three);
        assert_eq!(remaining, non3);
        remaining.remove_all(non3);
        assert!(remaining.is_empty());

        // Stable, 3GPP-first iteration order.
        assert_eq!(
            both.iter().collect::<Vec<_>>(),
            vec![AccessType::ThreeGpp, AccessType::NonThreeGpp]
        );

        // JSON: the array this writes, and the legacy bare string it must still
        // accept so a pre-#95 state file loads.
        assert_eq!(
            both.to_json(),
            serde_json::json!(["3GPP_ACCESS", "NON_3GPP_ACCESS"])
        );
        assert_eq!(AccessSet::from_json(&both.to_json()), Some(both));
        assert_eq!(AccessSet::from_json(&three.to_json()), Some(three));
        assert_eq!(
            AccessSet::from_json(&serde_json::json!("NON_3GPP_ACCESS")),
            Some(non3),
            "a pre-#95 bare AccessType string must still decode"
        );
        // An empty array and a non-array/non-string are "unknown", so the caller
        // applies its own default rather than storing a member with no access —
        // which would break the `ues` <-> `ue_access` invariant.
        assert_eq!(AccessSet::from_json(&serde_json::json!([])), None);
        assert_eq!(AccessSet::from_json(&serde_json::json!(7)), None);
    }

    /// **Issue #95, gap 4.** A dual-access UE survives a DECREASE on one access and
    /// leaves the counted set only when the last one goes
    /// (TS 29.536 §5.2.2.2.2), and an INCREASE for a NEW access does not
    /// double-count the aggregate.
    #[test]
    fn dual_access_ue_is_counted_once_and_released_last() {
        let mut ctx = NsacfContext::new();
        ctx.init(64);
        let s_nssai = SNssai::new(41, None);
        ctx.quota_add(s_nssai.clone(), 10, 100);

        // Register on 3GPP only.
        assert_eq!(
            ctx.admit_ue(
                &s_nssai,
                "amf-1",
                "imsi-1",
                AccessSet::single(AccessType::ThreeGpp)
            )
            .0,
            AdmissionResult::Admitted
        );
        let q = ctx.quota_find_by_snssai(&s_nssai).unwrap();
        assert_eq!(q.current_ues(), 1);
        assert_eq!(q.current_ues_access(AccessType::NonThreeGpp), 0);

        // A second INCREASE adding non-3GPP: aggregate STILL 1, both buckets 1.
        // Before #95 the whole request was swallowed as idempotent because the
        // SUPI was already known, so the non-3GPP registration was never recorded.
        assert_eq!(
            ctx.admit_ue(
                &s_nssai,
                "amf-1",
                "imsi-1",
                AccessSet::single(AccessType::NonThreeGpp)
            )
            .0,
            AdmissionResult::Admitted
        );
        let q = ctx.quota_find_by_snssai(&s_nssai).unwrap();
        assert_eq!(q.current_ues(), 1, "no double-count against the aggregate");
        assert_eq!(q.current_ues_access(AccessType::ThreeGpp), 1);
        assert_eq!(q.current_ues_access(AccessType::NonThreeGpp), 1);
        assert_eq!(q.ue_access_set("imsi-1"), AccessSet::all());

        // Fully-idempotent INCREASE: nothing left to add.
        assert_eq!(
            ctx.admit_ue(&s_nssai, "amf-1", "imsi-1", AccessSet::all())
                .0,
            AdmissionResult::Admitted
        );
        assert_eq!(ctx.quota_find_by_snssai(&s_nssai).unwrap().current_ues(), 1);

        // First DECREASE: 3GPP released, entry KEPT.
        assert_eq!(
            ctx.release_ue(
                &s_nssai,
                "amf-1",
                "imsi-1",
                AccessSet::single(AccessType::ThreeGpp)
            ),
            ReleaseOutcome::AccessReleased
        );
        let q = ctx.quota_find_by_snssai(&s_nssai).unwrap();
        assert_eq!(q.current_ues(), 1, "§5.2.2.2.2: still registered");
        assert_eq!(q.current_ues_access(AccessType::ThreeGpp), 0);
        assert_eq!(q.current_ues_access(AccessType::NonThreeGpp), 1);

        // Second DECREASE: last access gone -> a real release.
        assert!(matches!(
            ctx.release_ue(
                &s_nssai,
                "amf-1",
                "imsi-1",
                AccessSet::single(AccessType::NonThreeGpp)
            ),
            ReleaseOutcome::Released(_)
        ));
        let q = ctx.quota_find_by_snssai(&s_nssai).unwrap();
        assert_eq!(q.current_ues(), 0);
        assert_eq!(q.ue_access_set("imsi-1"), AccessSet::empty());

        // And now it is absent, not "released again".
        assert_eq!(
            ctx.release_ue(&s_nssai, "amf-1", "imsi-1", AccessSet::all()),
            ReleaseOutcome::MemberAbsent
        );
    }

    /// **Issue #95, gap 4.** A per-access ceiling still binds when an EXISTING
    /// member adds an access, and the rejected operation applies nothing.
    #[test]
    fn adding_an_access_to_an_existing_member_respects_the_per_access_ceiling() {
        let mut ctx = NsacfContext::new();
        ctx.init(64);
        let s_nssai = SNssai::new(42, None);
        ctx.quota_add_with_limits(
            s_nssai.clone(),
            10,
            100,
            AccessLimits {
                max_ues_n3gpp: Some(1),
                ..Default::default()
            },
        );

        // imsi-a takes the single non-3GPP slot.
        assert_eq!(
            ctx.admit_ue(
                &s_nssai,
                "amf-1",
                "imsi-a",
                AccessSet::single(AccessType::NonThreeGpp)
            )
            .0,
            AdmissionResult::Admitted
        );
        // imsi-b registers on 3GPP (no ceiling there), then tries to ADD non-3GPP.
        assert_eq!(
            ctx.admit_ue(
                &s_nssai,
                "amf-1",
                "imsi-b",
                AccessSet::single(AccessType::ThreeGpp)
            )
            .0,
            AdmissionResult::Admitted
        );
        assert_eq!(
            ctx.admit_ue(
                &s_nssai,
                "amf-1",
                "imsi-b",
                AccessSet::single(AccessType::NonThreeGpp)
            )
            .0,
            AdmissionResult::RejectedQuotaExceededPerAccess(AccessType::NonThreeGpp),
            "the non-3GPP ceiling binds even for an already-registered member"
        );
        // Nothing was applied: imsi-b still holds 3GPP only, and the aggregate is 2.
        let q = ctx.quota_find_by_snssai(&s_nssai).unwrap();
        assert_eq!(
            q.ue_access_set("imsi-b"),
            AccessSet::single(AccessType::ThreeGpp)
        );
        assert_eq!(q.current_ues(), 2);
        assert_eq!(q.current_ues_access(AccessType::NonThreeGpp), 1);
    }

    /// **Issue #95, gap 4.** UPDATE **replaces** the access set, and refuses an
    /// empty one rather than silently deregistering.
    #[test]
    fn update_replaces_the_access_set_and_refuses_an_empty_one() {
        let mut ctx = NsacfContext::new();
        ctx.init(64);
        let s_nssai = SNssai::new(43, None);
        ctx.quota_add(s_nssai.clone(), 10, 100);
        ctx.admit_ue(&s_nssai, "amf-1", "imsi-1", AccessSet::all());

        // Replace both-accesses with non-3GPP only: the stale 3GPP registration is
        // cleared, which an add-only UPDATE could never do.
        assert_eq!(
            ctx.update_ue_access(
                &s_nssai,
                "amf-1",
                "imsi-1",
                AccessSet::single(AccessType::NonThreeGpp)
            ),
            UpdateOutcome::Updated(None)
        );
        let q = ctx.quota_find_by_snssai(&s_nssai).unwrap();
        assert_eq!(q.current_ues(), 1, "the aggregate never moves on UPDATE");
        assert_eq!(q.current_ues_access(AccessType::ThreeGpp), 0);
        assert_eq!(q.current_ues_access(AccessType::NonThreeGpp), 1);

        // An empty set is refused: a release is not an update.
        assert_eq!(
            ctx.update_ue_access(&s_nssai, "amf-1", "imsi-1", AccessSet::empty()),
            UpdateOutcome::NotFound
        );
        assert_eq!(
            ctx.quota_find_by_snssai(&s_nssai).unwrap().current_ues(),
            1,
            "a refused UPDATE must not deregister"
        );
    }

    /// **Issue #95.** A state file written before #95 — `uesAccess` values are bare
    /// `AccessType` strings, not arrays — still loads, with each member's single
    /// access preserved.
    #[test]
    fn a_pre_95_state_file_with_string_ues_access_still_loads() {
        let path =
            std::env::temp_dir().join(format!("nsacf-legacy-access-{}.json", uuid::Uuid::new_v4()));
        // Hand-written in the OLD format, so this is a real compatibility check and
        // not a round-trip through the current writer.
        std::fs::write(
            &path,
            serde_json::json!({
                "quotas": [{
                    "id": 1, "sst": 44, "sd": null,
                    "maxUes": 10, "maxPduSessions": 100,
                    "ues": ["imsi-1", "imsi-2"],
                    "pduSessions": [],
                    "uesAccess": { "imsi-1": "3GPP_ACCESS", "imsi-2": "NON_3GPP_ACCESS" },
                    "pduSessionsAccess": {},
                    "eacActive": false,
                }]
            })
            .to_string(),
        )
        .expect("write legacy state");

        let mut ctx = NsacfContext::new();
        ctx.init(64);
        ctx.set_state_file(Some(path.clone()));
        assert!(ctx.load_state(), "a pre-#95 state file must load");

        let s_nssai = SNssai::new(44, None);
        let q = ctx.quota_find_by_snssai(&s_nssai).expect("quota restored");
        assert_eq!(q.current_ues(), 2);
        assert_eq!(
            q.ue_access_set("imsi-1"),
            AccessSet::single(AccessType::ThreeGpp)
        );
        assert_eq!(
            q.ue_access_set("imsi-2"),
            AccessSet::single(AccessType::NonThreeGpp)
        );

        let _ = std::fs::remove_file(&path);
    }

    /// **Issue #95.** A dual-access membership survives a save/load round-trip, so
    /// the fix is not undone by a restart.
    #[test]
    fn dual_access_membership_survives_a_restart() {
        let path =
            std::env::temp_dir().join(format!("nsacf-dual-access-{}.json", uuid::Uuid::new_v4()));
        let mut ctx = NsacfContext::new();
        ctx.init(64);
        ctx.set_state_file(Some(path.clone()));
        let s_nssai = SNssai::new(45, None);
        ctx.quota_add(s_nssai.clone(), 10, 100);
        ctx.admit_ue(&s_nssai, "amf-1", "imsi-dual", AccessSet::all());

        let mut restarted = NsacfContext::new();
        restarted.init(64);
        restarted.set_state_file(Some(path.clone()));
        assert!(restarted.load_state());

        let q = restarted
            .quota_find_by_snssai(&s_nssai)
            .expect("quota restored");
        assert_eq!(q.current_ues(), 1);
        assert_eq!(
            q.ue_access_set("imsi-dual"),
            AccessSet::all(),
            "both accesses must survive; restoring only one would re-create the \
             premature-deregistration bug after every restart"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn test_state_persistence_roundtrip() {
        let path =
            std::env::temp_dir().join(format!("nsacf-state-test-{}.json", uuid::Uuid::new_v4()));

        let mut ctx = NsacfContext::new();
        ctx.init(64);
        ctx.set_state_file(Some(path.clone()));

        let s_nssai = SNssai::new(6, Some(0x0A0B0C));
        ctx.quota_add(s_nssai.clone(), 5, 10);
        ctx.admit_ue(
            &s_nssai,
            "amf-1",
            "imsi-100",
            AccessSet::single(AccessType::ThreeGpp),
        );
        ctx.admit_ue(
            &s_nssai,
            "amf-1",
            "imsi-101",
            AccessSet::single(AccessType::NonThreeGpp),
        );
        ctx.admit_pdu_session(
            &s_nssai,
            "",
            "imsi-100:1",
            AccessSet::single(AccessType::ThreeGpp),
        );

        // Simulate restart: fresh context restores from the state file
        let mut ctx2 = NsacfContext::new();
        ctx2.init(64);
        ctx2.set_state_file(Some(path.clone()));
        assert!(ctx2.load_state());

        let quota = ctx2.quota_find_by_snssai(&s_nssai).expect("quota restored");
        assert_eq!(quota.max_ues, 5);
        assert_eq!(quota.current_ues(), 2);
        assert_eq!(quota.current_pdu_sessions(), 1);
        // Per-access membership survives the round-trip (nsacf-05): imsi-100 on
        // 3GPP, imsi-101 on non-3GPP.
        assert_eq!(quota.current_ues_access(AccessType::ThreeGpp), 1);
        assert_eq!(quota.current_ues_access(AccessType::NonThreeGpp), 1);
        // Membership survives: re-admitting an existing SUPI is idempotent
        assert_eq!(
            ctx2.admit_ue(
                &s_nssai,
                "amf-1",
                "imsi-100",
                AccessSet::single(AccessType::ThreeGpp)
            )
            .0,
            AdmissionResult::Admitted
        );
        assert_eq!(
            ctx2.quota_find_by_snssai(&s_nssai).unwrap().current_ues(),
            2
        );

        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn test_save_state_offloads_under_runtime() {
        // Under a tokio runtime, save_state() offloads the file write to the
        // blocking pool (fire-and-forget) instead of blocking the worker.
        // Confirm the state still lands and reloads correctly.
        let path =
            std::env::temp_dir().join(format!("nsacf-state-async-{}.json", uuid::Uuid::new_v4()));
        let mut ctx = NsacfContext::new();
        ctx.init(64);
        ctx.set_state_file(Some(path.clone()));

        let s_nssai = SNssai::new(6, Some(0x0A0B0C));
        ctx.quota_add(s_nssai.clone(), 5, 10); // triggers an offloaded save_state

        // The blocking write runs on the pool; poll briefly for it to land.
        let mut persisted = false;
        for _ in 0..100 {
            if path.exists() {
                persisted = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(persisted, "save_state must persist under a tokio runtime");

        let mut ctx2 = NsacfContext::new();
        ctx2.init(64);
        ctx2.set_state_file(Some(path.clone()));
        assert!(ctx2.load_state());
        assert_eq!(
            ctx2.quota_find_by_snssai(&s_nssai)
                .expect("restored")
                .max_ues,
            5
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn test_snssai_path_segment() {
        assert_eq!(SNssai::from_path_segment("1"), Some(SNssai::new(1, None)));
        assert_eq!(
            SNssai::from_path_segment("2-0a0b0c"),
            Some(SNssai::new(2, Some(0x0A0B0C)))
        );
        assert_eq!(SNssai::from_path_segment("bogus"), None);
        assert_eq!(SNssai::from_path_segment("1-zz"), None);
    }

    #[test]
    fn test_ue_utilization() {
        let mut quota = SliceQuota::new(1, SNssai::new(1, None), 100, 500);
        assert_eq!(quota.ue_utilization(), 0.0);

        quota
            .ues
            .change("imsi-1", |e| *e.entry("amf") = AccessSet::all());
        quota
            .ues
            .change("imsi-2", |e| *e.entry("amf") = AccessSet::all());
        assert!((quota.ue_utilization() - 2.0).abs() < 0.01);
    }

    // -----------------------------------------------------------------
    // nsacf-05: per-access-type (anType) counting + per-access reason
    // -----------------------------------------------------------------

    #[test]
    fn test_per_access_ue_counting() {
        let mut ctx = NsacfContext::new();
        ctx.init(64);

        // Per-access quota: aggregate room for 10, but only 1 UE per access.
        let s_nssai = SNssai::new(11, None);
        ctx.quota_add_with_limits(
            s_nssai.clone(),
            10,
            50,
            AccessLimits {
                max_ues_3gpp: Some(1),
                max_ues_n3gpp: Some(1),
                ..Default::default()
            },
        );

        // First 3GPP UE admits; the 3GPP bucket is now full.
        assert_eq!(
            ctx.admit_ue(
                &s_nssai,
                "amf-1",
                "imsi-a",
                AccessSet::single(AccessType::ThreeGpp)
            )
            .0,
            AdmissionResult::Admitted
        );
        // Second 3GPP UE: aggregate has room (1/10) but the 3GPP ceiling is hit
        // -> per-access rejection drives the _3GPP reason (nsacf-05).
        assert_eq!(
            ctx.admit_ue(
                &s_nssai,
                "amf-1",
                "imsi-b",
                AccessSet::single(AccessType::ThreeGpp)
            )
            .0,
            AdmissionResult::RejectedQuotaExceededPerAccess(AccessType::ThreeGpp)
        );
        // An N3GPP UE for the same slice still admits (separate bucket).
        assert_eq!(
            ctx.admit_ue(
                &s_nssai,
                "amf-1",
                "imsi-c",
                AccessSet::single(AccessType::NonThreeGpp)
            )
            .0,
            AdmissionResult::Admitted
        );

        let quota = ctx.quota_find_by_snssai(&s_nssai).unwrap();
        assert_eq!(quota.current_ues(), 2, "aggregate counts both accesses");
        assert_eq!(quota.current_ues_access(AccessType::ThreeGpp), 1);
        assert_eq!(quota.current_ues_access(AccessType::NonThreeGpp), 1);
    }

    #[test]
    fn test_aggregate_only_quota_keeps_plain_reason() {
        let mut ctx = NsacfContext::new();
        ctx.init(64);

        // No per-access ceilings configured -> aggregate path, plain reason.
        let s_nssai = SNssai::new(12, None);
        ctx.quota_add(s_nssai.clone(), 1, 50);
        assert_eq!(
            ctx.admit_ue(
                &s_nssai,
                "amf-1",
                "imsi-a",
                AccessSet::single(AccessType::ThreeGpp)
            )
            .0,
            AdmissionResult::Admitted
        );
        assert_eq!(
            ctx.admit_ue(
                &s_nssai,
                "amf-1",
                "imsi-b",
                AccessSet::single(AccessType::NonThreeGpp)
            )
            .0,
            AdmissionResult::RejectedQuotaExceeded,
            "aggregate-only quota yields the plain reason regardless of anType"
        );
    }

    #[test]
    fn test_per_access_pdu_counting() {
        let mut ctx = NsacfContext::new();
        ctx.init(64);

        let s_nssai = SNssai::new(13, None);
        ctx.quota_add_with_limits(
            s_nssai.clone(),
            50,
            10,
            AccessLimits {
                max_pdu_3gpp: Some(1),
                ..Default::default()
            },
        );
        assert_eq!(
            ctx.admit_pdu_session(
                &s_nssai,
                "",
                "imsi-a:1",
                AccessSet::single(AccessType::ThreeGpp)
            ),
            AdmissionResult::Admitted
        );
        assert_eq!(
            ctx.admit_pdu_session(
                &s_nssai,
                "",
                "imsi-b:1",
                AccessSet::single(AccessType::ThreeGpp)
            ),
            AdmissionResult::RejectedQuotaExceededPerAccess(AccessType::ThreeGpp)
        );
        // N3GPP unconstrained -> admits.
        assert_eq!(
            ctx.admit_pdu_session(
                &s_nssai,
                "",
                "imsi-c:1",
                AccessSet::single(AccessType::NonThreeGpp)
            ),
            AdmissionResult::Admitted
        );
    }

    // -----------------------------------------------------------------
    // nsacf-06: AcuFlag UPDATE moves access buckets without double-counting
    // -----------------------------------------------------------------

    #[test]
    fn test_update_ue_access_moves_bucket() {
        let mut ctx = NsacfContext::new();
        ctx.init(64);

        let s_nssai = SNssai::new(14, None);
        ctx.quota_add(s_nssai.clone(), 10, 50);

        ctx.admit_ue(
            &s_nssai,
            "amf-1",
            "imsi-1",
            AccessSet::single(AccessType::ThreeGpp),
        );
        let q = ctx.quota_find_by_snssai(&s_nssai).unwrap();
        assert_eq!(q.current_ues_access(AccessType::ThreeGpp), 1);
        assert_eq!(q.current_ues_access(AccessType::NonThreeGpp), 0);
        assert_eq!(q.current_ues(), 1);

        // UPDATE to non-3GPP: bucket moves, aggregate unchanged (no double-count).
        assert_eq!(
            ctx.update_ue_access(
                &s_nssai,
                "amf-1",
                "imsi-1",
                AccessSet::single(AccessType::NonThreeGpp)
            ),
            UpdateOutcome::Updated(None)
        );
        let q = ctx.quota_find_by_snssai(&s_nssai).unwrap();
        assert_eq!(q.current_ues_access(AccessType::ThreeGpp), 0);
        assert_eq!(q.current_ues_access(AccessType::NonThreeGpp), 1);
        assert_eq!(q.current_ues(), 1, "aggregate not double-counted on UPDATE");

        // UPDATE again to the same access is idempotent.
        assert_eq!(
            ctx.update_ue_access(
                &s_nssai,
                "amf-1",
                "imsi-1",
                AccessSet::single(AccessType::NonThreeGpp)
            ),
            UpdateOutcome::Updated(None)
        );

        // UPDATE for an unknown SUPI -> NotFound (becomes SLICE_NOT_FOUND).
        assert_eq!(
            ctx.update_ue_access(
                &s_nssai,
                "amf-1",
                "imsi-unknown",
                AccessSet::single(AccessType::ThreeGpp)
            ),
            UpdateOutcome::NotFound
        );
        // UPDATE on an unconfigured slice -> NotFound.
        assert_eq!(
            ctx.update_ue_access(
                &SNssai::new(97, None),
                "amf-1",
                "imsi-1",
                AccessSet::single(AccessType::ThreeGpp)
            ),
            UpdateOutcome::NotFound
        );
    }

    #[test]
    fn test_update_pdu_access_moves_bucket() {
        let mut ctx = NsacfContext::new();
        ctx.init(64);

        let s_nssai = SNssai::new(15, None);
        ctx.quota_add(s_nssai.clone(), 50, 10);
        ctx.admit_pdu_session(
            &s_nssai,
            "",
            "imsi-1:1",
            AccessSet::single(AccessType::ThreeGpp),
        );

        assert_eq!(
            ctx.update_pdu_access(
                &s_nssai,
                "",
                "imsi-1:1",
                AccessSet::single(AccessType::NonThreeGpp)
            ),
            UpdateOutcome::Updated(None)
        );
        let q = ctx.quota_find_by_snssai(&s_nssai).unwrap();
        assert_eq!(q.current_pdu_access(AccessType::ThreeGpp), 0);
        assert_eq!(q.current_pdu_access(AccessType::NonThreeGpp), 1);
        assert_eq!(q.current_pdu_sessions(), 1);

        assert_eq!(
            ctx.update_pdu_access(
                &s_nssai,
                "",
                "imsi-unknown:1",
                AccessSet::single(AccessType::ThreeGpp)
            ),
            UpdateOutcome::NotFound
        );
    }

    // -----------------------------------------------------------------
    // nsacf-10: DECREASE membership/cause correctness
    // -----------------------------------------------------------------

    #[test]
    fn test_release_outcomes() {
        let mut ctx = NsacfContext::new();
        ctx.init(64);

        let s_nssai = SNssai::new(16, None);
        ctx.quota_add(s_nssai.clone(), 10, 50);
        ctx.admit_ue(
            &s_nssai,
            "amf-1",
            "imsi-1",
            AccessSet::single(AccessType::ThreeGpp),
        );

        // Clean release of a present member.
        assert_eq!(
            ctx.release_ue(&s_nssai, "amf-1", "imsi-1", AccessSet::all()),
            ReleaseOutcome::Released(None)
        );
        // Releasing again: slice known, member absent -> idempotent.
        assert_eq!(
            ctx.release_ue(&s_nssai, "amf-1", "imsi-1", AccessSet::all()),
            ReleaseOutcome::MemberAbsent
        );
        // Release on a slice that is not NSAC-subject -> SliceNotFound.
        assert_eq!(
            ctx.release_ue(&SNssai::new(96, None), "amf-1", "imsi-1", AccessSet::all()),
            ReleaseOutcome::SliceNotFound
        );

        // PDU mirror.
        ctx.admit_pdu_session(
            &s_nssai,
            "",
            "imsi-1:1",
            AccessSet::single(AccessType::ThreeGpp),
        );
        assert_eq!(
            ctx.release_pdu_session(&s_nssai, "", "imsi-1:1", AccessSet::all()),
            ReleaseOutcome::Released(None)
        );
        assert_eq!(
            ctx.release_pdu_session(&s_nssai, "", "imsi-1:1", AccessSet::all()),
            ReleaseOutcome::MemberAbsent
        );
        assert_eq!(
            ctx.release_pdu_session(&SNssai::new(96, None), "", "imsi-1:1", AccessSet::all()),
            ReleaseOutcome::SliceNotFound
        );
    }

    #[test]
    fn test_access_type_from_an_type_defaults_3gpp() {
        assert_eq!(
            AccessType::from_an_type(Some("3GPP_ACCESS")),
            AccessType::ThreeGpp
        );
        assert_eq!(
            AccessType::from_an_type(Some("NON_3GPP_ACCESS")),
            AccessType::NonThreeGpp
        );
        // Absent or unrecognised -> default 3GPP (accept-and-default).
        assert_eq!(AccessType::from_an_type(None), AccessType::ThreeGpp);
        assert_eq!(AccessType::from_an_type(Some("WLAN")), AccessType::ThreeGpp);
    }

    #[test]
    fn test_snssai_to_key_roundtrip() {
        assert_eq!(SNssai::new(1, None).to_key(), "1");
        assert_eq!(SNssai::new(2, Some(0x0A0B0C)).to_key(), "2-0a0b0c");
        assert_eq!(
            SNssai::from_path_segment(&SNssai::new(2, Some(0x0A0B0C)).to_key()),
            Some(SNssai::new(2, Some(0x0A0B0C)))
        );
    }

    // ── the counts of a slice: #2995, #2996, #2997, #3003, #3004, #3007 ──────

    const G: AccessType = AccessType::ThreeGpp;
    const N: AccessType = AccessType::NonThreeGpp;

    fn one(access: AccessType) -> AccessSet {
        AccessSet::single(access)
    }

    fn context() -> NsacfContext {
        let mut ctx = NsacfContext::new();
        ctx.init(64);
        ctx
    }

    fn quota(ctx: &NsacfContext, s_nssai: &SNssai) -> SliceQuota {
        ctx.quota_find_by_snssai(s_nssai).expect("quota")
    }

    /// #2995: "the NSACF shall create a new entry for the UE registration associated
    /// with the requester NF and shall also maintain the existing UE registration
    /// entries", and the UE counts until its last entry is gone.
    #[test]
    fn a_ue_that_changes_the_amf_stays_counted_2995() {
        let ctx = context();
        let slice = SNssai::new(1, None);
        ctx.quota_add(slice.clone(), 1, 10);
        assert_eq!(
            ctx.admit_ue(&slice, "a", "imsi-1", AccessSet::all()).0,
            AdmissionResult::Admitted
        );
        // The slice is full, but the UE is in it.
        assert_eq!(
            ctx.admit_ue(&slice, "b", "imsi-1", one(G)).0,
            AdmissionResult::Admitted
        );
        assert_eq!(quota(&ctx, &slice).current_ues(), 1);
        assert_eq!(
            ctx.release_ue(&slice, "a", "imsi-1", AccessSet::all()),
            ReleaseOutcome::AccessReleased
        );
        assert_eq!(quota(&ctx, &slice).current_ues_access(G), 1);
        assert_eq!(quota(&ctx, &slice).current_ues_access(N), 0);
        // The last entry goes, whoever asks: an AMF may come back with a new ID.
        assert!(matches!(
            ctx.release_ue(&slice, "c", "imsi-1", one(G)),
            ReleaseOutcome::Released(_)
        ));
        assert_eq!(quota(&ctx, &slice).current_ues(), 0);

        // Two entries, and neither is of the requester.
        ctx.admit_ue(&slice, "a", "imsi-1", one(G));
        ctx.admit_ue(&slice, "b", "imsi-1", one(G));
        assert_eq!(
            ctx.release_ue(&slice, "c", "imsi-1", one(G)),
            ReleaseOutcome::MemberAbsent
        );
        // The old AMF first.
        let slice = SNssai::new(2, None);
        ctx.quota_add(slice.clone(), 1, 10);
        ctx.admit_ue(&slice, "a", "imsi-1", one(G));
        ctx.release_ue(&slice, "a", "imsi-1", one(G));
        ctx.admit_ue(&slice, "b", "imsi-1", one(G));
        assert_eq!(quota(&ctx, &slice).current_ues(), 1);
    }

    /// #2995, #2996: a state file has the entries of each NF, and the configuration
    /// that is applied after it, at each start, keeps them.
    #[test]
    fn a_configured_quota_keeps_the_restored_counts_2996() {
        let path = std::env::temp_dir().join(format!("nsacf-2996-{}.json", uuid::Uuid::new_v4()));
        let (wide, own) = (SNssai::new(1, None), SNssai::new(1, Some(7)));
        let start = |max_ues: u64| {
            let ctx = context();
            ctx.set_state_file(Some(path.clone()));
            ctx.load_state();
            ctx.quota_add(wide.clone(), 100, 100);
            ctx.quota_add(own.clone(), max_ues, 10);
            ctx
        };
        let ctx = start(2);
        ctx.admit_ue(&wide, "a", "imsi-1", one(G));
        ctx.admit_ue(&own, "a", "imsi-2", one(G));
        ctx.admit_ue(&own, "b", "imsi-2", one(N));
        ctx.admit_ue(&own, "a", "imsi-3", one(G));
        ctx.admit_pdu_session(&own, "", "imsi-2:1", AccessSet::all());

        for max_ues in [2, 3] {
            let ctx = start(max_ues);
            assert_eq!(ctx.quota_count(), 2);
            assert_eq!(quota(&ctx, &wide).current_ues(), 1);
            let q = quota(&ctx, &own);
            assert_eq!((q.max_ues, q.current_ues()), (max_ues, 2));
            let session = q.pdu_sessions.get("imsi-2:1").unwrap();
            assert_eq!(session.accesses(), AccessSet::all());
        }
        let ctx = start(2);
        assert_eq!(
            ctx.admit_ue(&own, "a", "imsi-4", one(G)).0,
            AdmissionResult::RejectedQuotaExceeded
        );
        assert_eq!(
            ctx.release_ue(&own, "a", "imsi-2", one(G)),
            ReleaseOutcome::AccessReleased,
            "the entry of the other AMF was restored"
        );
        let _ = std::fs::remove_file(&path);
    }

    /// #2996: a file in which earlier restarts left a slice twice.
    #[test]
    fn the_twins_of_a_state_file_are_joined_2996() {
        let path = std::env::temp_dir().join(format!("nsacf-twin-{}.json", uuid::Uuid::new_v4()));
        let twin = |id: u64, ue: &str| {
            serde_json::json!({
                "id": id, "sst": 1, "sd": null, "maxUes": 3, "maxPduSessions": 9,
                "ues": [ue, "imsi-0"], "pduSessions": [format!("{ue}:1")],
            })
        };
        let state =
            serde_json::json!({"nextQuotaId": 9, "quotas": [twin(1, "imsi-1"), twin(2, "imsi-2")]});
        std::fs::write(&path, state.to_string()).unwrap();
        let ctx = context();
        ctx.set_state_file(Some(path.clone()));
        assert!(ctx.load_state());
        assert_eq!(ctx.quota_count(), 1);
        let slice = SNssai::new(1, None);
        let q = quota(&ctx, &slice);
        assert_eq!((q.current_ues(), q.current_pdu_sessions()), (3, 2));
        // An entry without an NF is that of the first one that asks.
        ctx.admit_ue(&slice, "a", "imsi-1", one(G));
        assert!(matches!(
            ctx.release_ue(&slice, "a", "imsi-1", one(G)),
            ReleaseOutcome::Released(_)
        ));
        let _ = std::fs::remove_file(&path);
    }

    /// #2997: "The NSACF shall remove the PDU registration entry when the PDU session
    /// is released from all access types."
    #[test]
    fn a_multi_access_session_counts_until_its_last_leg_2997() {
        let ctx = context();
        let slice = SNssai::new(1, None);
        ctx.quota_add(slice.clone(), 10, 1);
        // Two legs in one request, then in two.
        for legs in [&[AccessSet::all()][..], &[one(G), one(N)]] {
            for leg in legs {
                assert_eq!(
                    ctx.admit_pdu_session(&slice, "", "imsi-1:1", *leg),
                    AdmissionResult::Admitted
                );
            }
            let q = quota(&ctx, &slice);
            assert_eq!(q.current_pdu_sessions(), 1);
            assert_eq!((q.current_pdu_access(G), q.current_pdu_access(N)), (1, 1));
            for _ in 0..2 {
                assert_eq!(
                    ctx.release_pdu_session(&slice, "", "imsi-1:1", one(N)),
                    ReleaseOutcome::AccessReleased,
                    "a repeated release does not end the other leg"
                );
            }
            assert_eq!(
                ctx.release_pdu_session(&slice, "", "imsi-1:1", one(G)),
                ReleaseOutcome::Released(None)
            );
            assert_eq!(quota(&ctx, &slice).current_pdu_sessions(), 0);
        }
    }

    /// #3003: a move needs room in the new access type, and loses nothing without.
    #[test]
    fn a_move_respects_the_limit_of_the_new_access_3003() {
        let ctx = context();
        let slice = SNssai::new(1, None);
        let limits = AccessLimits {
            max_ues_3gpp: Some(1),
            max_pdu_3gpp: Some(1),
            ..Default::default()
        };
        ctx.quota_add_with_limits(slice.clone(), 10, 10, limits);
        let full = UpdateOutcome::Rejected(AdmissionResult::RejectedQuotaExceededPerAccess(G));
        for (id, access) in [("imsi-1:1", G), ("imsi-2:1", N)] {
            ctx.admit_ue(&slice, "a", id, one(access));
            ctx.admit_pdu_session(&slice, "", id, one(access));
        }
        assert_eq!(ctx.update_ue_access(&slice, "a", "imsi-2:1", one(G)), full);
        assert_eq!(ctx.update_pdu_access(&slice, "", "imsi-2:1", one(G)), full);
        let q = quota(&ctx, &slice);
        assert_eq!((q.current_ues_access(G), q.current_ues_access(N)), (1, 1));
        assert_eq!((q.current_pdu_access(G), q.current_pdu_access(N)), (1, 1));
        // To the same access, and away from the full one; then there is room.
        let done = UpdateOutcome::Updated(None);
        for access in [G, N] {
            let set = one(access);
            assert_eq!(ctx.update_ue_access(&slice, "a", "imsi-1:1", set), done);
            assert_eq!(ctx.update_pdu_access(&slice, "", "imsi-1:1", set), done);
        }
        assert_eq!(ctx.update_ue_access(&slice, "a", "imsi-2:1", one(G)), done);
        assert_eq!(ctx.update_pdu_access(&slice, "", "imsi-2:1", one(G)), done);
    }

    /// #3004: "If the access type is not configured for NSAC for the indicated
    /// S-NSSAI, the NSACF shall skip the above handling [...] and return successful
    /// handling for this S-NSSAI."
    #[test]
    fn an_access_type_outside_the_quota_is_not_counted_3004() {
        let ctx = context();
        let slice = SNssai::new(1, None);
        let limits = AccessLimits {
            access_types: Some(one(G)),
            ..Default::default()
        };
        ctx.quota_add_with_limits(slice.clone(), 1, 1, limits);
        let counts = || {
            let q = quota(&ctx, &slice);
            (q.current_ues(), q.current_pdu_sessions())
        };
        let admit = |id: &str, set: AccessSet| {
            let ue = ctx.admit_ue(&slice, "a", id, set).0;
            assert_eq!(ue == AdmissionResult::Admitted, {
                ctx.admit_pdu_session(&slice, "", id, set) == AdmissionResult::Admitted
            });
            ue == AdmissionResult::Admitted
        };
        assert!(admit("1", AccessSet::all()));
        assert_eq!(quota(&ctx, &slice).ue_access_set("1"), one(G));
        assert!(!admit("2", one(G)));
        assert!(admit("2", one(N)), "a full slice for 3GPP access only");
        assert_eq!(counts(), (1, 1));
        ctx.release_ue(&slice, "a", "1", one(N));
        ctx.release_pdu_session(&slice, "", "1", one(N));
        assert_eq!(counts(), (1, 1));

        // A move into the counted access is an admission, one out of it a release.
        let into = |id: &str, set: AccessSet| {
            let ue = ctx.update_ue_access(&slice, "a", id, set);
            let pdu = ctx.update_pdu_access(&slice, "", id, set);
            assert_eq!(
                matches!(ue, UpdateOutcome::Updated(_)),
                matches!(pdu, UpdateOutcome::Updated(_))
            );
            matches!(ue, UpdateOutcome::Updated(_))
        };
        assert!(!into("2", one(G)));
        assert!(into("1", one(N)));
        assert_eq!(counts(), (0, 0));
        assert!(into("2", one(G)));
        assert_eq!(counts(), (1, 1));

        // A quota that stops to count an access forgets it.
        let other = SNssai::new(2, None);
        ctx.quota_add(other.clone(), 9, 9);
        ctx.admit_ue(&other, "a", "1", one(N));
        ctx.admit_ue(&other, "a", "2", AccessSet::all());
        ctx.quota_add_with_limits(other.clone(), 9, 9, limits);
        assert_eq!(quota(&ctx, &other).current_ues(), 1);
    }

    /// #3007: a new limit sets the EAC mode at once, also for a slice that is closed
    /// or has no limit.
    #[test]
    fn a_new_limit_sets_the_eac_mode_3007() {
        let ctx = context();
        let slice = SNssai::new(1, None);
        ctx.quota_add(slice.clone(), 100, 10);
        for ue in ["1", "2", "3", "4"] {
            ctx.admit_ue(&slice, "a", ue, one(G));
        }
        let mode = |max_ues: u64| {
            let limits = AccessLimits::default();
            let (_, eac) = ctx
                .quota_configure(slice.clone(), max_ues, 10, limits)
                .unwrap();
            eac.map(|eac| eac.activated)
        };
        assert_eq!(mode(50), None);
        assert_eq!(mode(5), Some(true));
        assert_eq!(mode(4), None);
        assert_eq!(mode(u64::MAX), Some(false));
        assert_eq!(mode(0), Some(true));
        assert_eq!(quota(&ctx, &slice).current_ues(), 4);
    }
}
