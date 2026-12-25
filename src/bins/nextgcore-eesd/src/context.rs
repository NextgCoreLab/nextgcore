//! EES Context Management
//!
//! Edge Enabler Server context (TS 23.558 / TS 29.558).
//! Backs the `eees-easregistration` service API: stores `EASRegistration`
//! resources keyed by a server-minted `registrationId` (eesd-03) and indexes
//! the consumer `easId` separately for discovery.

use crate::acr::{
    acr_params_key, acr_ue_key, ACTStatusNotif, ACTStatusSubsc, AcrContextError, AcrDecReq,
    AcrDetermReq, AcrInitReq, AcrState, AcrStatus, ACT_STATUS_CALLBACK_SUFFIX,
};
use crate::acrevents::{
    ACRCompleteEventInfo, ACREventsSubscription, ACRInfoNotification, TargetInfo,
    ACREVENTS_PATCHABLE_FIELDS,
};
use crate::eec::{
    unfulfill_reason, AcProfile, AcServiceKpis, EecRegistration, UnfulfilledAcProfile,
};
use crate::served::{names_eas, Actor};
use crate::services::{
    ACInfoNotification, ACInfoSubscription, ACInformation, ACRParamsInfo, AcrMgntEventReport,
    AcrMgntEventsNotification, AcrMgntEventsSubscription, EECContext, ACINFO_PATCHABLE_FIELDS,
    ACRMGNT_PATCHABLE_FIELDS,
};
use crate::types::{
    apply_merge_patch, is_expired, DiscoveredEas, EasChange, EasDiscoveryFilter,
    EasDiscoveryNotification, EasDiscoverySubscription, EasProfile, EasRegistration,
};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use uuid::Uuid;

/// Resource collection path for `eees-acrmgntevent` subscriptions (D7); used to
/// build the read-only `self` link stored in each `AcrMgntEventsSubscription`.
const ACRMGNT_SUB_COLLECTION: &str = "/eees-acrmgntevent/v1/subscriptions";

/// Outcome of [`EesContext::match_ac_profiles`] — how many AC profiles a
/// registration's `acProfs` had a matching EAS for, and an entry per profile that
/// did not.
///
/// Both halves are needed because TS 24.558 §5.2.2.2 gives them different
/// consequences: *"when a matching EAS is not identified for even one AC
/// profile"* the registration is refused with `404`/`RESOURCE_NOT_FOUND`, whereas
/// profiles unfulfilled *alongside* at least one fulfilled profile are reported
/// in the created resource. A bare list of failures cannot tell those apart.
#[derive(Debug, Default, PartialEq)]
pub struct AcProfileMatch {
    /// Number of AC profiles a matching EAS was identified for.
    pub fulfilled: usize,
    /// One entry per AC profile with no matching EAS, with the reason.
    pub unfulfilled: Vec<UnfulfilledAcProfile>,
    /// The matching EAS profiles, de-duplicated by `easId`. This is the "list of
    /// matching EASs" §5.2.2.2 step 1 iii) B) has the EES select from when the EEC
    /// sets `easSelReqInd`.
    pub selected: Vec<EasProfile>,
}

impl AcProfileMatch {
    /// True when no AC profile was matched *and* at least one was offered —
    /// §5.2.2.2's "not identified for even one AC profile", which refuses the
    /// request.
    ///
    /// A registration carrying **no** `acProfs` at all is NOT this case: `acProfs`
    /// is optional, and refusing a registration that stated no application
    /// requirement would break the plain EEC registration the rest of this EES
    /// already serves.
    pub fn none_matched(&self) -> bool {
        self.fulfilled == 0 && !self.unfulfilled.is_empty()
    }
}

/// Does `eas` suffice every KPI the AC named in `required`?
///
/// Only the numeric members with an unambiguous EAS-side counterpart are
/// compared. Absent on either side means "not constrained": the AC did not ask,
/// or the EAS did not advertise, and inventing a failure from a missing
/// advertisement would refuse every EAS that registered without KPIs.
///
/// `connBand` is deliberately NOT compared: it is a `BitRate` string
/// (`"100 Mbps"`) on both sides, and a lexical comparison of those would rank
/// `"9 Kbps"` above `"100 Mbps"`. Comparing them needs a BitRate parser, which
/// this tree does not have; a wrong comparison is worse than an absent one
/// because it refuses EASes that do satisfy the requirement.
pub(crate) fn eas_suffices_kpis(eas: &EasProfile, required: Option<&AcServiceKpis>) -> bool {
    kpi_shortfall(eas, required).is_none()
}

/// The first KPI of `required` that `eas` does not suffice, by its AC-side
/// name (`respTime`, `avail`, `reqRate`), or `None` when it suffices them all:
/// [`eas_suffices_kpis`] with the reason kept (nextgsim#472 logs it).
pub(crate) fn kpi_shortfall(
    eas: &EasProfile,
    required: Option<&AcServiceKpis>,
) -> Option<&'static str> {
    let req = required?;
    let advertised = eas.svc_kpi.as_ref();
    // Response time: the EAS's guaranteed maximum must be within what the AC asks.
    // The units differ (#1384): the AC's `respTime` is a DurationSec (TS 24.558)
    // and the EAS's `maxRespTime` is in milliseconds (TS 29.558), so the request
    // is brought to ms first. In u64, because u32::MAX seconds is ~4.3e12 ms and
    // would overflow a u32 multiply.
    if let (Some(want_s), Some(have_ms)) =
        (req.resp_time_s, advertised.and_then(|k| k.max_resp_time_ms))
    {
        if u64::from(have_ms) > u64::from(want_s) * 1000 {
            return Some("respTime");
        }
    }
    // Availability and request rate: the EAS must offer at least what is asked.
    if let (Some(want), Some(have)) = (req.avail, advertised.and_then(|k| k.avail)) {
        if have < want {
            return Some("avail");
        }
    }
    if let (Some(want), Some(have)) = (req.req_rate, advertised.and_then(|k| k.max_req_rate)) {
        if have < want {
            return Some("reqRate");
        }
    }
    None
}

/// Does an AC profile satisfy an AppClientInformation subscription's filters
/// (TS 29.558 §5.5, `ACFilters`)? — #106.
///
/// Semantics, chosen deliberately because the schema states them only as a list
/// of optional members:
///
/// * **No filters at all** (absent, or an empty list) matches everything. The
///   member is optional, so a subscriber that named no filter asked for all AC
///   information; refusing to notify them would make an unfiltered subscription
///   the one shape that never fires.
/// * **Across filter entries: OR.** `acFltrs` is a list, and a list of filters
///   is a set of alternatives — a subscriber naming two AC types wants both.
/// * **Within one entry: AND** over the members that are present, each member
///   being an OR over its own list. An entry naming `acIdsList` *and*
///   `acTypesList` is one narrower criterion, not two broader ones.
///
/// Only `acIdsList` and `acTypesList` are evaluated. `svcArea`, `maxAcKpi`,
/// `minAcKpi` and the schedule members are passthrough `serde_json::Value`s in
/// [`ACFilters`] with no comparable counterpart on [`AcProfile`], and an
/// unparsed JSON blob cannot be compared without inventing a comparison. A
/// present-but-unevaluated member is treated as **not constraining** rather than
/// as a non-match: over-notifying a subscriber that asked for a narrower set is
/// recoverable at the consumer, whereas silently never notifying is the defect
/// this function exists to fix. The limit is stated in the module docs and in
/// the spec so it is not mistaken for a full filter implementation.
///
/// [`ACFilters`]: crate::services::ACFilters
fn ac_profile_matches_filters(
    prof: &AcProfile,
    filters: Option<&[crate::services::ACFilters]>,
) -> bool {
    let Some(filters) = filters.filter(|f| !f.is_empty()) else {
        return true;
    };
    filters.iter().any(|f| {
        let id_ok = match f.ac_ids_list.as_ref().filter(|l| !l.is_empty()) {
            Some(ids) => ids.iter().any(|id| id == &prof.ac_id),
            None => true,
        };
        let type_ok = match f.ac_types_list.as_ref().filter(|l| !l.is_empty()) {
            // An AC profile with no acType cannot satisfy a type filter: the
            // subscriber constrained on a value this profile does not state.
            Some(types) => prof
                .ac_type
                .as_deref()
                .is_some_and(|t| types.iter().any(|want| want == t)),
            None => true,
        };
        id_ok && type_ok
    })
}

/// Outcome of a merge-patch / replace update that can fail for several
/// spec-distinct reasons mapped to different HTTP status codes by the handler.
#[derive(Debug, PartialEq, Eq)]
pub enum UpdateError {
    /// Resource `registrationId` does not exist → 404.
    NotFound,
    /// Attempt to change an immutable identifier (`easId`/`eecId`) → 403.
    IdImmutable,
    /// Result failed re-validation (e.g. missing mandatory IE) → 400.
    Invalid,
    /// R2-m2: the result is present but breaks its schema's constraints (the
    /// reason given) → 400 `MANDATORY_IE_INCORRECT`, as a POST or PUT of the
    /// same body gets.
    Incorrect(String),
    /// The resulting EAS registration is not the caller's to make
    /// (`ees.eas_policy`) → 403.
    NotAuthorized,
    /// The resulting EEC registration is not the caller's to make
    /// (`ees.eec_policy`) → 403.
    EecNotAuthorized,
    /// Internal lock/serialization failure → 500.
    Internal,
}

/// Why an EEC registration was not stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EecRegisterError {
    /// Another consumer holds the `eecId` -> 403.
    HeldByAnother,
    /// No room -> 507.
    Capacity,
}

/// #2317: a replaced EAS registration (PUT or PATCH) — the stored
/// registration before and after, so discovery subscribers can be notified of
/// what changed.
#[derive(Debug, Clone, PartialEq)]
pub struct EasReplaced {
    pub previous: EasRegistration,
    pub current: EasRegistration,
}

/// Whether an ACT result (`info`: the UE and "the other EAS involved")
/// reports on an ACR of `st`'s identity: the same UE, and the named EAS at one
/// of its ends.
fn acr_involves(st: &AcrState, info: &crate::acr::ACTResultInfo) -> bool {
    st.ue_id.as_deref() == Some(info.ue_id.as_str())
        && [&st.s_eas_endpoint, &st.t_eas_endpoint]
            .into_iter()
            .flatten()
            .any(|ep| ep.shares_address(&info.eas_end_point))
}

/// Store an ACR this EES runs as S-EES (determine, initiate, declare,
/// EEL-managed) under `key`. R5-M1: a record there that this EES keeps as
/// T-EES (it has `transferred_cntx_ids`) is another ACR, and its claim on the
/// context transferred for it must survive: it is moved to a key of its own
/// first, never overwritten.
fn put_s_ees_acr(
    states: &mut HashMap<String, AcrState>,
    key: String,
    state: AcrState,
    live: &HashSet<String>,
) {
    if states
        .get(&key)
        .is_some_and(|st| st.transferred_cntx_ids.is_some())
    {
        move_acr_apart(states, &key, live);
    }
    states.insert(key, state);
}

/// How many finished records of one UE or EEC, moved off its key and with no
/// context of theirs still held here, are kept (newest first). They only make
/// a late retransmission of their ACR a silent 204 rather than a 404; without
/// a bound every relocation would leave one behind for good.
pub(crate) const ACR_ARCHIVE_KEEP: usize = 4;

/// The EES-wide order in which ACRs got their result ([`AcrState::finished_seq`]).
static ACR_FINISHED_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// #2541: the lifetime of a discovery subscription whose subscriber sets no
/// `expTime`. TS 24.558 §5.3.2.3.2 e): the response "shall include the
/// expiration time, indicating when the subscription will automatically
/// expire"; the EEC keeps it with an update before then. The same hour as an
/// EEC registration's (`eec::DEFAULT_EEC_REG_LIFETIME_SECS`).
pub const DEFAULT_DISC_SUB_LIFETIME_SECS: i64 = 3600;

/// #2541: the EES-wide sequence of EAS discovery notifications: the `seq=`
/// their enqueue and delivery lines share. Not secret; never reused while the
/// process runs.
static DISC_NOTIFY_SEQ: AtomicU64 = AtomicU64::new(1);

/// #2541: `value` as one log field: as is when it is a plain word or an RFC
/// 3339 time, otherwise quoted and escaped, so a value a client supplied can
/// neither end the line nor forge another field. `-` when absent.
fn log_token(value: Option<&str>) -> String {
    match value {
        None => "-".to_string(),
        Some(v)
            if !v.is_empty()
                && v.chars().all(|c| {
                    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | '+')
                }) =>
        {
            v.to_string()
        }
        Some(v) => format!("{v:?}"),
    }
}

/// #2541: the fields every discovery-subscription line carries after its
/// `subId`: the event type, the expiry and the callback (redacted, `-` when
/// the subscription has none).
fn disc_sub_fields(sub: &EasDiscoverySubscription) -> String {
    let dest = sub
        .notification_destination
        .as_deref()
        .map(nextgcore_sbi::log_redact::redact_last_segment)
        .unwrap_or_else(|| "-".to_string());
    format!(
        "event={} expTime={} dest={dest}",
        log_token(Some(&sub.eas_event_type)),
        log_token(sub.exp_time.as_deref())
    )
}

/// #2541: the line an EAS discovery notification is enqueued with. `subId`
/// and `seq` link it to the delivery line and to the subscriber's own log;
/// `easId` is quoted (`Debug`), as a client-chosen id.
pub(crate) fn disc_notify_line(
    sub_id: &str,
    seq: u64,
    event: &str,
    eas_id: &str,
    status_val: Option<&str>,
    redacted_dest: &str,
) -> String {
    format!(
        "EAS discovery notification subId={sub_id} seq={seq} event={} easId={eas_id:?} \
         statusVal={} dest={redacted_dest}",
        log_token(Some(event)),
        log_token(status_val)
    )
}

/// #2541: `sub` with an `expTime` of now + [`DEFAULT_DISC_SUB_LIFETIME_SECS`]
/// when its subscriber set none.
fn with_minted_exp_time(mut sub: EasDiscoverySubscription) -> EasDiscoverySubscription {
    if sub.exp_time.is_none() {
        sub.exp_time = Some(crate::types::epoch_to_rfc3339(
            crate::types::now_epoch() + DEFAULT_DISC_SUB_LIFETIME_SECS,
        ));
    }
    sub
}

/// #3039: whether an `expTime` is absent or can be read. One that cannot would never expire.
pub fn has_valid_exp_time(exp_time: Option<&str>) -> bool {
    exp_time.is_none_or(|t| crate::types::parse_rfc3339_to_epoch(t).is_some())
}

/// Make room for one more record moved off `base`. A record that still
/// claims a context held here (`live`) is never dropped: its claim keeps that
/// context from being tied to another ACR's report.
fn prune_acr_archive(states: &mut HashMap<String, AcrState>, base: &str, live: &HashSet<String>) {
    let mut dead: Vec<(u64, String)> = states
        .iter()
        .filter(|(_, st)| st.archived_from.as_deref() == Some(base))
        .filter(|(_, st)| st.status.as_ref().is_some_and(AcrStatus::is_terminal))
        .filter(|(_, st)| !claims_live_context(st, live))
        .map(|(k, st)| (st.finished_seq, k.clone()))
        .collect();
    if dead.len() < ACR_ARCHIVE_KEEP {
        return;
    }
    dead.sort();
    for (_, k) in dead.iter().take(dead.len() + 1 - ACR_ARCHIVE_KEEP) {
        states.remove(k);
    }
}

/// Move the record at `base` to a key of its own, never `base`.
fn move_acr_apart(states: &mut HashMap<String, AcrState>, base: &str, live: &HashSet<String>) {
    prune_acr_archive(states, base, live);
    let hint = states
        .get(base)
        .and_then(|st| st.transferred_cntx_ids.as_deref())
        .and_then(|c| c.first())
        .cloned();
    // Computed while `base` is taken, so never `base`.
    let apart = vacant_acr_key(states, base, hint);
    if let Some(mut st) = states.remove(base) {
        st.archived_from = Some(base.to_string());
        states.insert(apart, st);
    }
}

/// Insert `state` at `base`, or beside the record there under a key of its own.
fn insert_acr_apart(
    states: &mut HashMap<String, AcrState>,
    base: &str,
    mut state: AcrState,
    live: &HashSet<String>,
) -> String {
    let hint = state
        .transferred_cntx_ids
        .as_deref()
        .and_then(|c| c.first())
        .cloned();
    if states.contains_key(base) {
        prune_acr_archive(states, base, live);
        state.archived_from = Some(base.to_string());
    }
    let key = vacant_acr_key(states, base, hint);
    states.insert(key.clone(), state);
    key
}

/// A vacant `acr_states` key for another ACR of `base`'s UE or EEC: `base`
/// itself, else `base@<hint>` (the ACR's transferred `cntxId`), else
/// `base@<uuid>`.
fn vacant_acr_key(states: &HashMap<String, AcrState>, base: &str, hint: Option<String>) -> String {
    if !states.contains_key(base) {
        return base.to_string();
    }
    match hint.map(|h| format!("{base}@{h}")) {
        Some(k) if !states.contains_key(&k) => k,
        _ => format!("{base}@{}", Uuid::new_v4()),
    }
}

/// What [`EesContext::acr_status_update`] did: the ACR as it now stands, and
/// whether this report was the one that finished it (`first`), which is when
/// its subscribers are told.
#[derive(Debug, Clone)]
pub struct AcrStatusUpdated {
    pub state: AcrState,
    pub first: bool,
}

/// EES Context - main context structure.
/// #1865: the EES resource families a consumer creates and then manages, each
/// bound to its creator (`EesContext::owners`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Owned {
    /// `eees-easregistration` registrations (EDGE-3).
    EasRegistration,
    /// `eees-eecregistration` registrations (EDGE-1).
    EecRegistration,
    /// `eees-easdiscovery` subscriptions.
    DiscoverySubscription,
    /// `eees-appclientinformation` subscriptions.
    AcInfoSubscription,
    /// `eees-acrmgntevent` subscriptions.
    AcrMgntSubscription,
    /// `eees-acrevents` subscriptions.
    AcrEventsSubscription,
    /// `eees-eel-acr` ACT status subscriptions.
    ActStatusSubscription,
}

/// #3038: how many ACR records and EEC contexts are kept, and for how long.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelocationLimits {
    /// The most ACR records.
    pub acr_records: usize,
    /// The most EEC contexts.
    pub eec_contexts: usize,
    /// How long, in seconds, an ACR without a result is kept, and an EEC context whose
    /// EEC is not registered here.
    pub lifetime_secs: i64,
}

impl RelocationLimits {
    /// The most entries of a store with `total` places that one consumer has: half of
    /// them, so that none can take the whole store.
    fn share(total: usize) -> usize {
        (total / 2).max(1)
    }
}

impl Default for RelocationLimits {
    fn default() -> Self {
        Self {
            acr_records: 4096,
            eec_contexts: 1024,
            lifetime_secs: 3600,
        }
    }
}

/// How long an ACR record is kept after its result: a late or repeated report of the same
/// ACR is then still known.
pub const ACR_FINISHED_KEEP_SECS: i64 = 600;

/// Whether `st` claims an EEC context held here (`live`). Such a record stays: its claim
/// keeps the context from being tied to another ACR's report.
fn claims_live_context(st: &AcrState, live: &HashSet<String>) -> bool {
    [&st.transferred_cntx_ids, &st.held_cntx_ids]
        .into_iter()
        .flatten()
        .flatten()
        .any(|c| live.contains(c))
}

/// Remove the ACR records whose time is over; returns how many.
fn drop_lapsed_acrs(
    states: &mut HashMap<String, AcrState>,
    live: &HashSet<String>,
    now: i64,
    lifetime_secs: i64,
) -> usize {
    let before = states.len();
    states.retain(|_, st| {
        let finished = st.status.as_ref().is_some_and(AcrStatus::is_terminal);
        let keep = if finished {
            ACR_FINISHED_KEEP_SECS.min(lifetime_secs)
        } else {
            lifetime_secs
        };
        now.saturating_sub(st.stored_at) < keep || claims_live_context(st, live)
    });
    before - states.len()
}

/// Remove the oldest finished ACR record that `of` admits and that claims no context held
/// here. False when there is none.
fn drop_oldest_finished_acr(
    states: &mut HashMap<String, AcrState>,
    live: &HashSet<String>,
    of: impl Fn(&AcrState) -> bool,
) -> bool {
    let oldest = states
        .iter()
        .filter(|(_, st)| st.status.as_ref().is_some_and(AcrStatus::is_terminal))
        .filter(|(_, st)| of(st) && !claims_live_context(st, live))
        .min_by_key(|(_, st)| (st.stored_at, st.finished_seq))
        .map(|(k, _)| k.clone());
    oldest.is_some_and(|k| states.remove(&k).is_some())
}

/// Why [`EesContext::eec_contexts_push`] stored nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContextStoreError {
    /// A `cntxId` is held for, or given to, two EECs.
    OtherEec,
    /// The capacity, or the consumer's share of it, is exhausted.
    Capacity,
    /// The context store is not usable.
    Internal,
}

impl std::fmt::Display for ContextStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::OtherEec => "its cntxId is another EEC's",
            Self::Capacity => "capacity exhausted",
            Self::Internal => "context lock failure",
        })
    }
}

pub struct EesContext {
    /// Stored EAS registrations, keyed by the server-minted `registrationId`.
    registrations: RwLock<HashMap<String, EasRegistration>>,
    /// `easId` -> `[registrationId]` index (one easId may map to several
    /// registrations); used for discovery.
    eas_id_index: RwLock<HashMap<String, Vec<String>>>,
    /// EEC registrations (eesd-06), keyed by the server-minted `registrationId`.
    eec_registrations: RwLock<HashMap<String, EecRegistration>>,
    /// EAS discovery-change subscriptions (eesd-05), keyed by `subscriptionId`.
    disc_subscriptions: RwLock<HashMap<String, EasDiscoverySubscription>>,
    /// ACR relocation states (eesd-07), keyed by `"eecId:sEasId"`.
    acr_states: RwLock<HashMap<String, AcrState>>,
    /// AC Information subscriptions (`eees-appclientinformation`, TS 29.558
    /// §8.4). The spec `ACInfoSubscription` body carries NO id field: the
    /// server-minted `subscriptionId` lives only as this map's key (returned
    /// via the `Location` header).
    app_client_infos: RwLock<HashMap<String, ACInfoSubscription>>,
    /// ACR management event subscriptions (`eees-acrmgntevent`, TS 29.558,
    /// D7), keyed by the server-minted `subscriptionId` (the last path segment
    /// of the resource `self` link). Body is the spec-exact
    /// [`AcrMgntEventsSubscription`].
    acr_mgnt_subscriptions: RwLock<HashMap<String, AcrMgntEventsSubscription>>,
    /// ACR events subscriptions (`eees-acrevents`, TS 24.558 §6.4, D5), keyed by
    /// the server-minted `subscriptionId` (the spec body carries no id).
    acrevents_subscriptions: RwLock<HashMap<String, ACREventsSubscription>>,
    /// EEC contexts (`eees-eeccontextreloc`, TS 29.558 §8.7.2), keyed by the
    /// spec pull key `cntxId` (the `eec-cntx-id` query parameter).
    eec_contexts: RwLock<HashMap<String, EECContext>>,
    /// ACT status subscriptions (`eees-eel-acr/v1/subscriptions`, TS 29.558
    /// §5.11, #106), keyed by the server-minted `subscriptionId`. The spec
    /// `ACTStatusSubsc` body carries no id member, so the key lives only here and
    /// in the `Location` header.
    act_status_subscriptions: RwLock<HashMap<String, ACTStatusSubsc>>,
    /// #1865: the verified consumer that created each resource above, the only
    /// one that may modify or delete it (`nextgcore_sbi::owner_binding`). Kept
    /// beside the stores rather than in the resource bodies, which are the
    /// spec wire types (`PartialEq`, serialised as is). One entry per LIVE
    /// owned resource: every removal path forgets it, so it is bounded by the
    /// stores' own caps. A resource with no entry is ownerless.
    owners: RwLock<HashMap<(Owned, String), String>>,
    /// Maximum registrations (applied per resource family).
    max_eas: usize,
    /// #3038: what the ACR and EEC context stores keep.
    limits: RelocationLimits,
    /// Context initialized flag.
    initialized: AtomicBool,
}

impl EesContext {
    pub fn new() -> Self {
        Self {
            registrations: RwLock::new(HashMap::new()),
            eas_id_index: RwLock::new(HashMap::new()),
            eec_registrations: RwLock::new(HashMap::new()),
            disc_subscriptions: RwLock::new(HashMap::new()),
            acr_states: RwLock::new(HashMap::new()),
            app_client_infos: RwLock::new(HashMap::new()),
            acr_mgnt_subscriptions: RwLock::new(HashMap::new()),
            acrevents_subscriptions: RwLock::new(HashMap::new()),
            eec_contexts: RwLock::new(HashMap::new()),
            act_status_subscriptions: RwLock::new(HashMap::new()),
            owners: RwLock::new(HashMap::new()),
            max_eas: 0,
            limits: RelocationLimits::default(),
            initialized: AtomicBool::new(false),
        }
    }

    pub fn init(&mut self, max_eas: usize) {
        if self.initialized.load(Ordering::SeqCst) {
            return;
        }
        self.max_eas = max_eas;
        self.initialized.store(true, Ordering::SeqCst);
        log::info!("EES context initialized with max {max_eas} EAS registrations");
    }

    pub fn set_relocation_limits(&mut self, limits: RelocationLimits) {
        self.limits = limits;
    }

    pub fn fini(&mut self) {
        if !self.initialized.load(Ordering::SeqCst) {
            return;
        }
        if let Ok(mut regs) = self.registrations.write() {
            regs.clear();
        }
        if let Ok(mut index) = self.eas_id_index.write() {
            index.clear();
        }
        if let Ok(mut eecs) = self.eec_registrations.write() {
            eecs.clear();
        }
        if let Ok(mut subs) = self.disc_subscriptions.write() {
            subs.clear();
        }
        if let Ok(mut states) = self.acr_states.write() {
            states.clear();
        }
        if let Ok(mut infos) = self.app_client_infos.write() {
            infos.clear();
        }
        if let Ok(mut subs) = self.acr_mgnt_subscriptions.write() {
            subs.clear();
        }
        if let Ok(mut subs) = self.acrevents_subscriptions.write() {
            subs.clear();
        }
        if let Ok(mut ctxs) = self.eec_contexts.write() {
            ctxs.clear();
        }
        if let Ok(mut subs) = self.act_status_subscriptions.write() {
            subs.clear();
        }
        if let Ok(mut owners) = self.owners.write() {
            owners.clear();
        }
        self.initialized.store(false, Ordering::SeqCst);
        log::info!("EES context finalized");
    }

    pub fn is_initialized(&self) -> bool {
        self.initialized.load(Ordering::SeqCst)
    }

    /// #1865: record the verified consumer that created `kind`/`id`. `None`
    /// (no verified identity) records nothing: the resource is ownerless.
    pub fn set_owner(&self, kind: Owned, id: &str, owner: Option<String>) {
        if let (Some(owner), Ok(mut owners)) = (owner, self.owners.write()) {
            owners.insert((kind, id.to_string()), owner);
        }
    }

    /// #1865: the verified consumer that created `kind`/`id`, if any.
    pub fn owner_of(&self, kind: Owned, id: &str) -> Option<String> {
        self.owners
            .read()
            .ok()?
            .get(&(kind, id.to_string()))
            .cloned()
    }

    /// #1937: the records of `store` that `visible` admits, given each one's
    /// owner. The owner map is copied first, so no store lock is held while
    /// the owner lock is taken.
    fn visible_in<T: Clone>(
        &self,
        kind: Owned,
        store: &RwLock<HashMap<String, T>>,
        visible: &dyn Fn(Option<&str>) -> bool,
    ) -> Vec<T> {
        let owners = self.owners.read().map(|o| o.clone()).unwrap_or_default();
        store
            .read()
            .map(|m| {
                m.iter()
                    .filter(|(id, _)| {
                        visible(owners.get(&(kind, (*id).clone())).map(String::as_str))
                    })
                    .map(|(_, v)| v.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// #1937: the EAS registrations `visible` admits by owner.
    pub fn eas_list_visible(&self, visible: &dyn Fn(Option<&str>) -> bool) -> Vec<EasRegistration> {
        self.visible_in(Owned::EasRegistration, &self.registrations, visible)
    }

    /// #1937: the EEC registrations `visible` admits by owner.
    pub fn eec_list_visible(&self, visible: &dyn Fn(Option<&str>) -> bool) -> Vec<EecRegistration> {
        self.visible_in(Owned::EecRegistration, &self.eec_registrations, visible)
    }

    /// #1937: the discovery subscriptions `visible` admits by owner.
    pub fn disc_sub_list_visible(
        &self,
        visible: &dyn Fn(Option<&str>) -> bool,
    ) -> Vec<EasDiscoverySubscription> {
        self.visible_in(
            Owned::DiscoverySubscription,
            &self.disc_subscriptions,
            visible,
        )
    }

    /// #1937: the ACR management event subscriptions `visible` admits.
    pub fn acrmgnt_sub_list_visible(
        &self,
        visible: &dyn Fn(Option<&str>) -> bool,
    ) -> Vec<AcrMgntEventsSubscription> {
        self.visible_in(
            Owned::AcrMgntSubscription,
            &self.acr_mgnt_subscriptions,
            visible,
        )
    }

    /// #1937: the ACT status subscriptions `visible` admits by owner.
    pub fn act_status_sub_list_visible(
        &self,
        visible: &dyn Fn(Option<&str>) -> bool,
    ) -> Vec<ACTStatusSubsc> {
        self.visible_in(
            Owned::ActStatusSubscription,
            &self.act_status_subscriptions,
            visible,
        )
    }

    /// #1865 tests: how many `kind` resources are stored.
    #[cfg(test)]
    pub fn resource_count(&self, kind: Owned) -> usize {
        fn len<T>(m: &RwLock<HashMap<String, T>>) -> usize {
            m.read().map(|m| m.len()).unwrap_or(0)
        }
        match kind {
            Owned::EasRegistration => len(&self.registrations),
            Owned::EecRegistration => len(&self.eec_registrations),
            Owned::DiscoverySubscription => len(&self.disc_subscriptions),
            Owned::AcInfoSubscription => len(&self.app_client_infos),
            Owned::AcrMgntSubscription => len(&self.acr_mgnt_subscriptions),
            Owned::AcrEventsSubscription => len(&self.acrevents_subscriptions),
            Owned::ActStatusSubscription => len(&self.act_status_subscriptions),
        }
    }

    /// #1865 tests: the stored `kind`/`id` as JSON, to prove a refusal changed
    /// nothing.
    #[cfg(test)]
    pub fn resource_snapshot(&self, kind: Owned, id: &str) -> Option<serde_json::Value> {
        fn json<T: serde::Serialize>(v: Option<T>) -> Option<serde_json::Value> {
            v.and_then(|v| serde_json::to_value(v).ok())
        }
        match kind {
            Owned::EasRegistration => json(self.eas_find(id)),
            Owned::EecRegistration => json(self.eec_find(id)),
            Owned::DiscoverySubscription => json(self.disc_sub_find(id)),
            Owned::AcInfoSubscription => json(self.acinfo_find(id)),
            Owned::AcrMgntSubscription => json(self.acrmgnt_sub_find(id)),
            Owned::AcrEventsSubscription => json(self.acrevents_find(id)),
            Owned::ActStatusSubscription => json(self.act_status_sub_find(id)),
        }
    }

    fn forget_owner(&self, kind: Owned, id: &str) {
        if let Ok(mut owners) = self.owners.write() {
            owners.remove(&(kind, id.to_string()));
        }
    }

    /// Register an Edge Application Server.
    ///
    /// Mints a fresh `registrationId` (UUID) as the resource key and preserves
    /// the consumer-provided `easProf.easId` verbatim (eesd-03). Returns the
    /// stored `EASRegistration` (with `registrationId` populated) or `None`
    /// when capacity is exhausted.
    pub fn eas_register(&self, mut reg: EasRegistration) -> Option<EasRegistration> {
        let mut regs = self.registrations.write().ok()?;
        let mut index = self.eas_id_index.write().ok()?;

        if regs.len() >= self.max_eas {
            log::error!("Maximum EAS registrations [{}] reached", self.max_eas);
            return None;
        }

        let registration_id = Uuid::new_v4().to_string();
        reg.registration_id = Some(registration_id.clone());
        let eas_id = reg.eas_prof.eas_id.clone();

        index
            .entry(eas_id.clone())
            .or_default()
            .push(registration_id.clone());
        regs.insert(registration_id.clone(), reg.clone());
        drop(index);
        drop(regs);

        log::info!("EAS registered: registrationId={registration_id} easId={eas_id}");
        // nextgsim#472: wake the discovery requests waiting for this EAS.
        #[cfg(feature = "demo-d443b-eas-lifecycle")]
        crate::instantiation::on_registered(&eas_id);
        Some(reg)
    }

    /// Deregister an EAS registration by its `registrationId`.
    pub fn eas_deregister(&self, registration_id: &str) -> Option<EasRegistration> {
        let mut regs = self.registrations.write().ok()?;
        let mut index = self.eas_id_index.write().ok()?;

        let removed = regs.remove(registration_id)?;
        if let Some(ids) = index.get_mut(&removed.eas_prof.eas_id) {
            ids.retain(|id| id != registration_id);
            if ids.is_empty() {
                index.remove(&removed.eas_prof.eas_id);
            }
        }
        self.forget_owner(Owned::EasRegistration, registration_id);
        log::info!("EAS deregistered: registrationId={registration_id}");
        Some(removed)
    }

    /// Look up a stored registration by its `registrationId`.
    pub fn eas_find(&self, registration_id: &str) -> Option<EasRegistration> {
        self.registrations
            .read()
            .ok()?
            .get(registration_id)
            .cloned()
    }

    /// Return all stored registrations.
    pub fn eas_list(&self) -> Vec<EasRegistration> {
        self.registrations
            .read()
            .map(|r| r.values().cloned().collect())
            .unwrap_or_default()
    }

    pub fn eas_count(&self) -> usize {
        self.registrations.read().map(|r| r.len()).unwrap_or(0)
    }

    /// The unexpired EAS registrations: registration ID, `easId` and endpoint.
    /// The owner of each is looked up after the store lock is released.
    pub fn live_eas(&self) -> Vec<(String, String, crate::types::EndPoint)> {
        let now = crate::types::now_epoch();
        self.registrations
            .read()
            .map(|regs| {
                regs.iter()
                    .filter(|(_, r)| !is_expired(r.exp_time.as_deref(), now))
                    .map(|(id, r)| {
                        (
                            id.clone(),
                            r.eas_prof.eas_id.clone(),
                            r.eas_prof.end_pt.clone(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The unexpired EEC registrations.
    pub fn live_eec(&self) -> Vec<EecRegistration> {
        let now = crate::types::now_epoch();
        let mut regs = self.eec_list();
        regs.retain(|r| !is_expired(r.exp_time.as_deref(), now));
        regs
    }

    /// Whether an EEC context held here satisfies `wanted`.
    pub fn eec_context_any(&self, wanted: impl Fn(&EECContext) -> bool) -> bool {
        self.eec_contexts
            .read()
            .is_ok_and(|ctxs| ctxs.values().any(wanted))
    }

    /// The ACR records that satisfy `wanted`.
    pub fn acr_states_where(&self, wanted: impl Fn(&AcrState) -> bool) -> Vec<AcrState> {
        self.acr_states
            .read()
            .map(|sts| sts.values().filter(|st| wanted(st)).cloned().collect())
            .unwrap_or_default()
    }

    /// The registered profile of `eas_id` at `at` (#2635). The `easId` alone
    /// names every EAS of the application, the S-EAS of a relocation included.
    pub fn eas_at(&self, eas_id: &str, at: &crate::types::EndPoint) -> Option<EasProfile> {
        self.registrations
            .read()
            .ok()?
            .values()
            .map(|r| &r.eas_prof)
            .find(|p| p.eas_id == eas_id && p.end_pt == *at)
            .cloned()
    }

    /// Minimal EAS discovery by `easId` and/or `type` filter.
    ///
    /// NOTE: the full `EasDiscoveryReq`/`EasDiscoveryFilter`/`EasDiscoveryResp`
    /// model and discovery subscriptions are DEFERRED (eesd-05). This returns
    /// the matching spec `EASProfile`s with no invented scoring.
    pub fn eas_discover(&self, eas_id: Option<&str>, eas_type: Option<&str>) -> Vec<EasProfile> {
        let regs = match self.registrations.read() {
            Ok(r) => r,
            Err(_) => return vec![],
        };
        regs.values()
            .map(|r| &r.eas_prof)
            .filter(|p| eas_id.is_none_or(|id| p.eas_id == id))
            .filter(|p| eas_type.is_none_or(|t| p.eas_type.as_deref() == Some(t)))
            .cloned()
            .collect()
    }

    /// eesd-05: full discovery — return every stored `EASProfile` that satisfies
    /// `filter` (an absent filter returns all served EASs). No invented scoring.
    pub fn eas_discover_filter(&self, filter: Option<&EasDiscoveryFilter>) -> Vec<EasProfile> {
        let regs = match self.registrations.read() {
            Ok(r) => r,
            Err(_) => return vec![],
        };
        regs.values()
            .map(|r| &r.eas_prof)
            .filter(|p| filter.is_none_or(|f| f.matches(p)))
            .cloned()
            .collect()
    }

    /// eesd-04: full-replace an EAS registration (`UpdateIndEASRegistration`,
    /// PUT). Preserves the `registrationId`; rejects an attempt to change the
    /// immutable `easId`. `reg` is assumed already mandatory-IE-validated.
    pub fn eas_update(
        &self,
        registration_id: &str,
        mut reg: EasRegistration,
    ) -> Result<EasReplaced, UpdateError> {
        let mut regs = self
            .registrations
            .write()
            .map_err(|_| UpdateError::Internal)?;
        let existing = regs.get(registration_id).ok_or(UpdateError::NotFound)?;
        if existing.eas_prof.eas_id != reg.eas_prof.eas_id {
            return Err(UpdateError::IdImmutable);
        }
        reg.registration_id = Some(registration_id.to_string());
        let previous = regs.insert(registration_id.to_string(), reg.clone());
        log::info!("EAS registration replaced: registrationId={registration_id}");
        Ok(EasReplaced {
            previous: previous.ok_or(UpdateError::Internal)?,
            current: reg,
        })
    }

    /// eesd-04: RFC 7396 merge-patch an EAS registration
    /// (`ModifyIndEASRegistration`, PATCH). Applies `patch` onto the stored
    /// JSON, re-validates, and rejects an `easId` change. `may_register` decides
    /// on the resulting profile before it is stored.
    pub fn eas_modify(
        &self,
        registration_id: &str,
        patch: &serde_json::Value,
        may_register: impl FnOnce(&EasProfile) -> bool,
    ) -> Result<EasReplaced, UpdateError> {
        let mut regs = self
            .registrations
            .write()
            .map_err(|_| UpdateError::Internal)?;
        let stored = regs.get(registration_id).ok_or(UpdateError::NotFound)?;
        let old_eas_id = stored.eas_prof.eas_id.clone();

        let mut value = serde_json::to_value(stored).map_err(|_| UpdateError::Internal)?;
        apply_merge_patch(&mut value, patch);
        let mut updated: EasRegistration =
            serde_json::from_value(value).map_err(|_| UpdateError::Invalid)?;

        if updated.eas_prof.eas_id != old_eas_id {
            return Err(UpdateError::IdImmutable);
        }
        if updated.eas_prof.eas_id.trim().is_empty() || updated.eas_prof.end_pt.is_empty() {
            return Err(UpdateError::Invalid);
        }
        updated
            .eas_prof
            .validate()
            .map_err(UpdateError::Incorrect)?;
        if !may_register(&updated.eas_prof) {
            return Err(UpdateError::NotAuthorized);
        }
        updated.registration_id = Some(registration_id.to_string());
        let previous = regs.insert(registration_id.to_string(), updated.clone());
        log::info!("EAS registration merge-patched: registrationId={registration_id}");
        Ok(EasReplaced {
            previous: previous.ok_or(UpdateError::Internal)?,
            current: updated,
        })
    }

    // ---- #105: per-AC-Profile EAS matching (TS 24.558 §5.2.2.2 step 1) -------

    /// Determine, for each AC profile, whether a registered EAS fulfils it
    /// (TS 24.558 §5.2.2.2 step 1 ii): the matching EAS shall *"A) be identified
    /// by the `easId` attribute; and B) suffice all information included in the
    /// `minimumReqSvcKPIs` attribute."*
    ///
    /// The rule is conditioned on `eass` being present — *"if `eass` attribute is
    /// included in the AC Profile"*. A profile that names no EAS therefore states
    /// no requirement this EES could fail, and counts as fulfilled. Treating it as
    /// unfulfilled instead would make every `acProfs` body that omits `eass`
    /// (including every body this EES accepted before #105) register with a
    /// spurious `EAS_NOT_AVAILABLE`, or be refused outright.
    ///
    /// `expectedSvcKPIs` deliberately does **not** participate: NOTE 1 of the same
    /// clause leaves its bearing on matching to the implementation, and treating
    /// an *expectation* as a hard requirement would refuse EASes the spec permits.
    pub fn match_ac_profiles(&self, profs: &[AcProfile]) -> AcProfileMatch {
        let easen: Vec<EasProfile> = self
            .registrations
            .read()
            .map(|r| r.values().map(|reg| reg.eas_prof.clone()).collect())
            .unwrap_or_default();

        let mut out = AcProfileMatch::default();
        for prof in profs {
            let Some(wanted) = prof.eass.as_deref().filter(|e| !e.is_empty()) else {
                // No `eass` -> no requirement to fail (see above).
                out.fulfilled += 1;
                continue;
            };
            // Requirement (A): an EAS registered under one of the named easIds.
            let by_id: Vec<&EasProfile> = easen
                .iter()
                .filter(|eas| wanted.iter().any(|d| d.eas_id == eas.eas_id))
                .collect();
            if by_id.is_empty() {
                out.unfulfilled.push(UnfulfilledAcProfile::new(
                    &prof.ac_id,
                    unfulfill_reason::EAS_NOT_AVAILABLE,
                ));
                continue;
            }
            // Requirement (B): that EAS sufficing its own detail's minimum KPIs.
            // Any one satisfying detail fulfils the profile — the AC listed
            // several EASes because any of them will serve it.
            let matching: Vec<&EasProfile> = wanted
                .iter()
                .flat_map(|detail| {
                    by_id.iter().copied().filter(move |eas| {
                        eas.eas_id == detail.eas_id
                            && eas_suffices_kpis(eas, detail.minimum_req_svc_kpis.as_ref())
                    })
                })
                .collect();
            if !matching.is_empty() {
                out.fulfilled += 1;
                for eas in matching {
                    if !out.selected.iter().any(|s| s.eas_id == eas.eas_id) {
                        out.selected.push(eas.clone());
                    }
                }
            } else {
                // The easId IS registered; it is the KPIs that were not met, which
                // is a different remedy for the EEC than "no such EAS".
                out.unfulfilled.push(UnfulfilledAcProfile::new(
                    &prof.ac_id,
                    unfulfill_reason::REQ_UNFULFILLED,
                ));
            }
        }
        out
    }

    // ---- eesd-06: EEC registration store -------------------------------------

    /// Register an EEC for `owner`; mints a `registrationId`, preserves the
    /// `eecId`. An `eecId` has one holder: while another consumer's registration of
    /// it lives, nobody else gets it. Its holder may register again.
    pub fn eec_register(
        &self,
        mut reg: EecRegistration,
        owner: Option<String>,
    ) -> Result<EecRegistration, EecRegisterError> {
        let mut eecs = self
            .eec_registrations
            .write()
            .map_err(|_| EecRegisterError::Capacity)?;
        // An expired registration holds nothing, and must not come back by an update
        // once somebody else has the `eecId`.
        let now = crate::types::now_epoch();
        let same_eec = |r: &EecRegistration| r.eec_id == reg.eec_id;
        eecs.retain(|id, r| {
            let lapsed = same_eec(r) && is_expired(r.exp_time.as_deref(), now);
            if lapsed {
                self.forget_owner(Owned::EecRegistration, id);
            }
            !lapsed
        });
        let is_anothers = |id: &str| match (self.owner_of(Owned::EecRegistration, id), &owner) {
            (None, _) => false,
            (Some(holder), Some(owner)) => {
                !nextgcore_sbi::owner_binding::same_nf_instance_id(&holder, owner)
            }
            (Some(_), None) => true,
        };
        if eecs.iter().any(|(id, r)| same_eec(r) && is_anothers(id)) {
            return Err(EecRegisterError::HeldByAnother);
        }
        if eecs.len() >= self.max_eas {
            log::error!("Maximum EEC registrations [{}] reached", self.max_eas);
            return Err(EecRegisterError::Capacity);
        }
        let registration_id = Uuid::new_v4().to_string();
        reg.registration_id = Some(registration_id.clone());
        // Under the store's lock, so that a second registration sees the holder.
        self.set_owner(Owned::EecRegistration, &registration_id, owner);
        eecs.insert(registration_id.clone(), reg.clone());
        log::info!(
            "EEC registered: registrationId={registration_id} eecId={}",
            reg.eec_id
        );
        Ok(reg)
    }

    pub fn eec_find(&self, registration_id: &str) -> Option<EecRegistration> {
        self.eec_registrations
            .read()
            .ok()?
            .get(registration_id)
            .cloned()
    }

    pub fn eec_list(&self) -> Vec<EecRegistration> {
        self.eec_registrations
            .read()
            .map(|r| r.values().cloned().collect())
            .unwrap_or_default()
    }

    pub fn eec_deregister(&self, registration_id: &str) -> Option<EecRegistration> {
        let removed = self.eec_registrations.write().ok()?.remove(registration_id);
        if removed.is_some() {
            self.forget_owner(Owned::EecRegistration, registration_id);
            log::info!("EEC deregistered: registrationId={registration_id}");
        }
        removed
    }

    /// PUT full-replace an EEC registration; rejects an `eecId` change.
    pub fn eec_update(
        &self,
        registration_id: &str,
        mut reg: EecRegistration,
    ) -> Result<EecRegistration, UpdateError> {
        let mut eecs = self
            .eec_registrations
            .write()
            .map_err(|_| UpdateError::Internal)?;
        let existing = eecs.get(registration_id).ok_or(UpdateError::NotFound)?;
        if existing.eec_id != reg.eec_id {
            return Err(UpdateError::IdImmutable);
        }
        reg.registration_id = Some(registration_id.to_string());
        eecs.insert(registration_id.to_string(), reg.clone());
        Ok(reg)
    }

    /// PATCH merge an EEC registration; rejects an `eecId` change. `may_register`
    /// decides on the result before it is stored.
    pub fn eec_modify(
        &self,
        registration_id: &str,
        patch: &serde_json::Value,
        may_register: impl FnOnce(&EecRegistration) -> bool,
    ) -> Result<EecRegistration, UpdateError> {
        let mut eecs = self
            .eec_registrations
            .write()
            .map_err(|_| UpdateError::Internal)?;
        let stored = eecs.get(registration_id).ok_or(UpdateError::NotFound)?;
        let old_eec_id = stored.eec_id.clone();

        let mut value = serde_json::to_value(stored).map_err(|_| UpdateError::Internal)?;
        apply_merge_patch(&mut value, patch);
        let mut updated: EecRegistration =
            serde_json::from_value(value).map_err(|_| UpdateError::Invalid)?;
        if updated.eec_id != old_eec_id {
            return Err(UpdateError::IdImmutable);
        }
        if updated.validate().is_err() {
            return Err(UpdateError::Invalid);
        }
        if !may_register(&updated) {
            return Err(UpdateError::EecNotAuthorized);
        }
        updated.registration_id = Some(registration_id.to_string());
        eecs.insert(registration_id.to_string(), updated.clone());
        Ok(updated)
    }

    // ---- eesd-05: EAS discovery subscription store ---------------------------

    /// Store a new discovery subscription under a fresh id. #2541: one the
    /// subscriber gave no `expTime` gets [`DEFAULT_DISC_SUB_LIFETIME_SECS`]
    /// (returned to it in the 201 body), after which the sweep removes it.
    pub fn disc_sub_create(
        &self,
        sub: EasDiscoverySubscription,
    ) -> Option<EasDiscoverySubscription> {
        let mut sub = with_minted_exp_time(sub);
        let mut subs = self.disc_subscriptions.write().ok()?;
        if subs.len() >= self.max_eas {
            return None;
        }
        let subscription_id = Uuid::new_v4().to_string();
        sub.subscription_id = Some(subscription_id.clone());
        log::info!(
            "EAS discovery subscription created: subId={subscription_id} {}",
            disc_sub_fields(&sub)
        );
        subs.insert(subscription_id, sub.clone());
        Some(sub)
    }

    pub fn disc_sub_find(&self, subscription_id: &str) -> Option<EasDiscoverySubscription> {
        self.disc_subscriptions
            .read()
            .ok()?
            .get(subscription_id)
            .cloned()
    }

    pub fn disc_sub_list(&self) -> Vec<EasDiscoverySubscription> {
        self.disc_subscriptions
            .read()
            .map(|s| s.values().cloned().collect())
            .unwrap_or_default()
    }

    pub fn disc_sub_delete(&self, subscription_id: &str) -> Option<EasDiscoverySubscription> {
        let removed = self
            .disc_subscriptions
            .write()
            .ok()?
            .remove(subscription_id);
        if removed.is_some() {
            self.forget_owner(Owned::DiscoverySubscription, subscription_id);
            log::info!(
                "EAS discovery subscription deleted: subId={}",
                log_token(Some(subscription_id))
            );
        }
        removed
    }

    /// Replace a discovery subscription (PUT, and PATCH after its merge).
    /// #2541: a replacement without `expTime` gets a fresh
    /// [`DEFAULT_DISC_SUB_LIFETIME_SECS`], so the update the spec expects
    /// "prior to the expiration time" keeps the subscription; a PATCH carries
    /// the stored `expTime` unless it sets one.
    pub fn disc_sub_update(
        &self,
        subscription_id: &str,
        sub: EasDiscoverySubscription,
    ) -> Result<EasDiscoverySubscription, UpdateError> {
        let mut sub = with_minted_exp_time(sub);
        let mut subs = self
            .disc_subscriptions
            .write()
            .map_err(|_| UpdateError::Internal)?;
        if !subs.contains_key(subscription_id) {
            return Err(UpdateError::NotFound);
        }
        sub.subscription_id = Some(subscription_id.to_string());
        log::info!(
            "EAS discovery subscription updated: subId={} {}",
            log_token(Some(subscription_id)),
            disc_sub_fields(&sub)
        );
        subs.insert(subscription_id.to_string(), sub.clone());
        Ok(sub)
    }

    /// eesd-05 (D6), #2317: build an `EasDiscoveryNotification`
    /// (`TS24558_Eees_EASDiscovery.yaml:475-513`) for every discovery
    /// subscription that `change` is an event of, and enqueue each for real
    /// delivery via the shared notifier (D6) to the subscriber's
    /// `notificationDestination`. Returns the number enqueued (kept for
    /// testability).
    ///
    /// Each subscription's own `easEventType` decides whether, and with which
    /// profile, it is notified ([`EasDiscoverySubscription::notification_profile`]),
    /// and the notification reports that event type. #2317: this used to
    /// report `EAS_AVAILABILITY_CHANGE` to every subscriber whose filter
    /// matched, whatever it subscribed to, and only registration called it.
    /// A subscription past its `expTime` is not notified (TS 24.558 §5.3.2.3:
    /// it "will automatically expire").
    ///
    /// Collect-then-enqueue: the `(uri, body)` pairs are built UNDER the
    /// `disc_subscriptions` read lock and enqueued only AFTER it is released —
    /// the documented NF-context AB-BA rule (the notifier is never invoked while
    /// holding an `EesContext` lock). The notifier POST expects a 204 from the
    /// subscriber.
    ///
    /// nextgsim#472 (the d443b demo): under the read lock the build calls
    /// `instantiation::on_filter_miss` and `instantiation::inst_infos_for`,
    /// which take an instantiation slot mutex. The order is always
    /// `disc_subscriptions`, then the slot; the demo never takes an
    /// `EesContext` lock while it holds a slot.
    pub fn notify_discovery_subscribers(&self, change: &EasChange<'_>) -> usize {
        let now = crate::types::now_epoch();
        // (uri, subscriptionId, eventType, easId, statusVal, body)
        type Pending = (
            String,
            String,
            String,
            String,
            Option<String>,
            serde_json::Value,
        );
        let mut pending: Vec<Pending> = Vec::new();
        {
            let subs = match self.disc_subscriptions.read() {
                Ok(s) => s,
                Err(_) => return 0,
            };
            for (id, sub) in subs.iter() {
                if is_expired(sub.exp_time.as_deref(), now) {
                    continue;
                }
                // nextgsim#472: a registration of the EAS this subscription
                // triggered that its filter refuses is logged with why, so a
                // timeout is explained.
                #[cfg(feature = "demo-d443b-eas-lifecycle")]
                if let EasChange::Registered(p) = *change {
                    if !sub.filter_matches(p) {
                        crate::instantiation::on_filter_miss(
                            id,
                            p,
                            sub.eas_discovery_filter.as_ref(),
                        );
                    }
                }
                // #105: `notificationDestination` is OPTIONAL, so a subscription may
                // carry no callback at all. Skipping it is right -- there is nowhere
                // to POST -- and it must not be an empty-string URI, which would be
                // a delivery attempt to nowhere.
                let Some(uri) = sub.notification_destination.clone() else {
                    continue;
                };
                let Some(profile) = sub.notification_profile(change) else {
                    continue;
                };
                let eas_id = profile.eas_id.clone();
                let status_val = profile.status_val.clone();
                // nextgsim#472: the subscription that triggered this EAS hears
                // it is instantiated, once. A pending subscription has never
                // matched the EAS, so this is its first, enabled, profile (a
                // DISABLED one only follows a match).
                #[cfg(feature = "demo-d443b-eas-lifecycle")]
                let eas_inst_infos = crate::instantiation::inst_infos_for(id, &eas_id);
                #[cfg(not(feature = "demo-d443b-eas-lifecycle"))]
                let eas_inst_infos = None;
                let notif = EasDiscoveryNotification {
                    sub_id: id.clone(),
                    event_type: sub.eas_event_type.clone(),
                    discovered_eas: vec![DiscoveredEas::of(profile)],
                    eas_inst_infos,
                };
                if let Ok(body) = serde_json::to_value(&notif) {
                    pending.push((
                        uri,
                        notif.sub_id,
                        notif.event_type,
                        eas_id,
                        status_val,
                        body,
                    ));
                }
            }
        }
        let matched = pending.len();
        for (uri, sub_id, event, eas_id, status_val, body) in pending {
            // #2541: a seq per notification, shared by this line and the
            // notifier's delivery line. Availability changes at INFO; dynamic
            // information (coalesced by the notifier) at DEBUG.
            let seq = DISC_NOTIFY_SEQ.fetch_add(1, Ordering::Relaxed);
            let coalesce = event == crate::types::EAS_DYNAMIC_INFO_CHANGE;
            let line = disc_notify_line(
                &sub_id,
                seq,
                &event,
                &eas_id,
                status_val.as_deref(),
                &nextgcore_sbi::log_redact::redact_last_segment(&uri),
            );
            if coalesce {
                log::debug!("{line}");
            } else {
                log::info!("{line}");
            }
            crate::notifier::enqueue_with_meta(
                uri,
                body,
                "EasDiscoveryNotification",
                crate::notifier::NotifyMeta {
                    sub_id,
                    seq,
                    eas_id,
                    coalesce,
                },
            );
        }
        matched
    }

    // ---- eesd-12: expTime lifecycle sweep ------------------------------------

    /// Drop EAS and EEC registrations whose `expTime` is at/before `now_epoch`.
    /// Absent `expTime` ⇒ never expires. Returns the number removed.
    ///
    /// #2317: an expired EAS registration is a removal like a deregistration,
    /// so discovery subscribers are notified of it — after the registration
    /// locks are released (collect-then-enqueue). Expired discovery
    /// subscriptions are dropped too.
    pub fn sweep_expired(&self, now_epoch: i64) -> usize {
        let mut removed = 0;
        let mut gone: Vec<EasProfile> = Vec::new();

        if let (Ok(mut regs), Ok(mut index)) =
            (self.registrations.write(), self.eas_id_index.write())
        {
            let expired: Vec<String> = regs
                .iter()
                .filter(|(_, r)| is_expired(r.exp_time.as_deref(), now_epoch))
                .map(|(k, _)| k.clone())
                .collect();
            for id in expired {
                if let Some(r) = regs.remove(&id) {
                    self.forget_owner(Owned::EasRegistration, &id);
                    if let Some(ids) = index.get_mut(&r.eas_prof.eas_id) {
                        ids.retain(|x| x != &id);
                        if ids.is_empty() {
                            index.remove(&r.eas_prof.eas_id);
                        }
                    }
                    log::info!("EAS registration expired: registrationId={id}");
                    gone.push(r.eas_prof);
                    removed += 1;
                }
            }
        }

        if let Ok(mut eecs) = self.eec_registrations.write() {
            let expired: Vec<String> = eecs
                .iter()
                .filter(|(_, r)| is_expired(r.exp_time.as_deref(), now_epoch))
                .map(|(k, _)| k.clone())
                .collect();
            for id in expired {
                eecs.remove(&id);
                self.forget_owner(Owned::EecRegistration, &id);
                removed += 1;
            }
        }

        // #2317: expired discovery subscriptions (`expTime`, TS 24.558 §5.3.2.3).
        if let Ok(mut subs) = self.disc_subscriptions.write() {
            let expired: Vec<String> = subs
                .iter()
                .filter(|(_, s)| is_expired(s.exp_time.as_deref(), now_epoch))
                .map(|(k, _)| k.clone())
                .collect();
            for id in expired {
                subs.remove(&id);
                self.forget_owner(Owned::DiscoverySubscription, &id);
                log::info!(
                    "EAS discovery subscription expired: subId={}",
                    log_token(Some(&id))
                );
                removed += 1;
            }
        }

        for p in &gone {
            self.notify_discovery_subscribers(&EasChange::Removed(p));
        }

        // D5: sweep expired ACR-events subscriptions (`eees-acrevents`).
        if let Ok(mut subs) = self.acrevents_subscriptions.write() {
            let expired: Vec<String> = subs
                .iter()
                .filter(|(_, s)| is_expired(s.exp_time.as_deref(), now_epoch))
                .map(|(k, _)| k.clone())
                .collect();
            for id in expired {
                subs.remove(&id);
                self.forget_owner(Owned::AcrEventsSubscription, &id);
                removed += 1;
            }
        }

        // #3039: expired AC information subscriptions (TS 29.558 §5.5.2.2.2).
        if let Ok(mut subs) = self.app_client_infos.write() {
            subs.retain(|id, s| {
                let expired = is_expired(s.exp_time.as_deref(), now_epoch);
                if expired {
                    self.forget_owner(Owned::AcInfoSubscription, id);
                    removed += 1;
                }
                !expired
            });
        }

        removed += self.sweep_relocations(now_epoch);

        if removed > 0 {
            log::info!("EES lifecycle sweep removed {removed} expired registration(s)");
        }
        removed
    }

    /// #3038: remove the EEC contexts and ACR records whose time is over
    /// ([`RelocationLimits`]). A context lives while its EEC is registered here, and the
    /// lifetime after that. An ACR record lives at least as long as the context it claims.
    fn sweep_relocations(&self, now: i64) -> usize {
        let registered: HashSet<String> = self
            .eec_registrations
            .read()
            .map(|eecs| eecs.values().map(|r| r.eec_id.clone()).collect())
            .unwrap_or_default();
        let mut removed = 0;
        if let Ok(mut ctxs) = self.eec_contexts.write() {
            removed += self.drop_lapsed_contexts(&mut ctxs, &registered, now);
        }
        let live = self.live_cntx_ids();
        if let Ok(mut states) = self.acr_states.write() {
            removed += drop_lapsed_acrs(&mut states, &live, now, self.limits.lifetime_secs);
        }
        removed
    }

    fn drop_lapsed_contexts(
        &self,
        ctxs: &mut HashMap<String, EECContext>,
        registered: &HashSet<String>,
        now: i64,
    ) -> usize {
        let before = ctxs.len();
        ctxs.retain(|_, c| {
            if registered.contains(&c.eec_id) {
                c.seen_at = c.seen_at.max(now);
            }
            now.saturating_sub(c.seen_at) < self.limits.lifetime_secs
        });
        before - ctxs.len()
    }

    /// #3038: make sure that a record at `key`, for a request of the consumer `by`, has a
    /// place. When the store or the consumer's share is full, first lapsed and then
    /// finished records go; one in progress never does. Without a `key` the record there
    /// is not replaced but kept beside the new one.
    fn make_acr_room(
        &self,
        states: &mut HashMap<String, AcrState>,
        live: &HashSet<String>,
        key: Option<&str>,
        by: Option<&str>,
    ) -> Result<(), AcrContextError> {
        // A record that replaces its predecessor needs no place of its own.
        let replaces = key
            .and_then(|k| states.get(k))
            .is_some_and(|st| st.transferred_cntx_ids.is_none() && st.stored_by.as_deref() == by);
        if replaces {
            return Ok(());
        }
        let total = self.limits.acr_records.max(1);
        let share = RelocationLimits::share(total);
        let is_by = |st: &AcrState| by.is_some() && st.stored_by.as_deref() == by;
        let over_share = |states: &HashMap<String, AcrState>| {
            states.values().filter(|st| is_by(st)).count() >= share
        };
        if states.len() < total && !over_share(states) {
            return Ok(());
        }
        let now = crate::types::now_epoch();
        drop_lapsed_acrs(states, live, now, self.limits.lifetime_secs);
        let has_room = (!over_share(states) || drop_oldest_finished_acr(states, live, is_by))
            && (states.len() < total || drop_oldest_finished_acr(states, live, |_| true));
        if has_room {
            return Ok(());
        }
        log::warn!(
            "ACR refused: no place for another record ({} of {total} used)",
            states.len()
        );
        Err(AcrContextError::Capacity)
    }

    // ---- eesd-07: Application Context Relocation (ACR) ----------------------

    /// ACR Determine — select a T-EAS candidate for the given (eecId, sEasId).
    ///
    /// ACR Determine (TS 24.558 §6.5.5.2.2). If `easId` is supplied it must be
    /// a registered EAS (else [`AcrContextError::SEasNotFound`]); a T-EAS is
    /// then selected from the registered pool (the first EAS ≠ S-EAS, else
    /// [`AcrContextError::NoTEasAvailable`]). Records `DETERMINED` state keyed
    /// by the UE and returns it.
    ///
    /// `by` is the verified consumer; so for the other operations that record an ACR.
    pub fn acr_determine(
        &self,
        req: &AcrDetermReq,
        by: Option<&str>,
    ) -> Result<AcrState, AcrContextError> {
        let regs = self
            .registrations
            .read()
            .map_err(|_| AcrContextError::Internal)?;

        if let Some(eid) = req.eas_id.as_deref() {
            if !regs.values().any(|r| r.eas_prof.eas_id == eid) {
                return Err(AcrContextError::SEasNotFound);
            }
        }

        // #105: the target EAS serves the SAME application at a DIFFERENT location
        // (TS 23.558 §8.8.3.2: the S-EES discovers a T-EAS using a filter derived
        // from the requesting S-EAS's own profile). This predicate was
        // `p.eas_id != req.eas_id` -- the first EAS whose easId DIFFERS -- which
        // inverted the intent twice over: same-application failover between two
        // same-easId registrations at different endpoints returned
        // `NoTEasAvailable`, and relocation to an UNRELATED application became
        // possible. That is the one relocation path that does run, so it selected
        // the wrong target precisely when continuity was needed.
        //
        // Same `easId`, different endpoint. When the request names no `easId` there
        // is no application to match, so there is no target either -- guessing one
        // would reintroduce the cross-application relocation this fixes.
        let t_profile = req.eas_id.as_deref().and_then(|s_eas_id| {
            regs.values()
                .map(|r| &r.eas_prof)
                // #2635: another server, not another way of writing the S-EAS's
                // endpoint (an FQDN here, the FQDN and its addresses there).
                .find(|p| p.eas_id == s_eas_id && !p.end_pt.shares_address(&req.s_eas_endpoint))
        });
        let (t_eas_id, t_endpoint) = match t_profile {
            Some(p) => (Some(p.eas_id.clone()), Some(p.end_pt.clone())),
            None => return Err(AcrContextError::NoTEasAvailable),
        };
        drop(regs);

        let state = AcrState {
            requestor_id: Some(req.requestor_id.clone()),
            ue_id: req.ue_id.clone(),
            eas_id: req.eas_id.clone(),
            s_eas_endpoint: Some(req.s_eas_endpoint.clone()),
            t_eas_id: t_eas_id.clone(),
            t_eas_endpoint: t_endpoint,
            status: Some(AcrStatus::Determined),
            acr_params: None,
            transferred_cntx_ids: None,
            held_cntx_ids: self.ue_cntx_ids(req.ue_id.as_deref()),
            stored_by: by.map(str::to_string),
            stored_at: crate::types::now_epoch(),
            ..Default::default()
        };
        let key = acr_ue_key(req.ue_id.as_deref(), Some(&req.requestor_id));
        let live = self.live_cntx_ids();
        let mut states = self
            .acr_states
            .write()
            .map_err(|_| AcrContextError::Internal)?;
        self.make_acr_room(&mut states, &live, Some(&key), by)?;
        put_s_ees_acr(&mut states, key, state.clone(), &live);
        drop(states);
        log::debug!(
            "ACR determined: requestorId={} ueId={:?} tEasId={:?}",
            req.requestor_id,
            req.ue_id,
            t_eas_id
        );
        Ok(state)
    }

    /// The `cntxId`s of the EEC contexts this EES holds for `ue` (`None` for
    /// no UE or none held): an S-EES's live contexts for the UE, recorded as
    /// `AcrState::held_cntx_ids`.
    /// The `cntxId`s of every EEC context held here, read before
    /// `acr_states` is locked (the two locks are never nested). Read through
    /// a poisoned lock too: an empty set would let pruning drop a record
    /// whose claim still protects a context.
    fn live_cntx_ids(&self) -> HashSet<String> {
        self.eec_contexts
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .keys()
            .cloned()
            .collect()
    }

    fn ue_cntx_ids(&self, ue: Option<&str>) -> Option<Vec<String>> {
        let ue = ue?;
        let ctxs = self.eec_contexts.read().ok()?;
        let mut ids: Vec<String> = ctxs
            .values()
            .filter(|c| c.ue_id.as_deref() == Some(ue))
            .map(|c| c.cntx_id.clone())
            .collect();
        ids.sort();
        (!ids.is_empty()).then_some(ids)
    }

    /// ACR Initiate (TS 24.558 §6.5.5.2.3) — transition the relocation to
    /// `INITIATED` with the supplied T-EAS endpoint. Keyed by the UE; any
    /// previously-determined `tEasId` is preserved.
    pub fn acr_initiate(
        &self,
        req: &AcrInitReq,
        by: Option<&str>,
    ) -> Result<AcrState, AcrContextError> {
        let key = acr_ue_key(req.ue_id.as_deref(), Some(&req.requestor_id));
        let mut state = AcrState {
            requestor_id: Some(req.requestor_id.clone()),
            ue_id: req.ue_id.clone(),
            eas_id: req.eas_id.clone(),
            s_eas_endpoint: req.s_eas_endpoint.clone(),
            t_eas_id: None,
            t_eas_endpoint: Some(req.t_eas_endpoint.clone()),
            status: Some(AcrStatus::Initiated),
            acr_params: None,
            transferred_cntx_ids: None,
            held_cntx_ids: self.ue_cntx_ids(req.ue_id.as_deref()),
            stored_by: by.map(str::to_string),
            stored_at: crate::types::now_epoch(),
            ..Default::default()
        };
        let live = self.live_cntx_ids();
        let mut states = self
            .acr_states
            .write()
            .map_err(|_| AcrContextError::Internal)?;
        // The determined T-EAS, from this EES's own record (not from a
        // record it keeps as T-EES of another ACR).
        if let Some(prev) = states
            .get(&key)
            .filter(|st| st.transferred_cntx_ids.is_none())
        {
            state.t_eas_id = prev.t_eas_id.clone();
        }
        self.make_acr_room(&mut states, &live, Some(&key), by)?;
        put_s_ees_acr(&mut states, key, state.clone(), &live);
        drop(states);
        log::debug!(
            "ACR initiated: requestorId={} ueId={:?}",
            req.requestor_id,
            req.ue_id
        );
        Ok(state)
    }

    /// ACR Declare (TS 24.558 §6.5.5.2.4) — mark the relocation `COMPLETED`
    /// with the final T-EAS and (stub) notify. Keyed by the UE (`ueId` is
    /// mandatory in `AcrDecReq`). The EES would notify the T-EAS and any
    /// ACR-status subscribers here; delivery is STUB (logged).
    pub fn acr_declare(
        &self,
        req: &AcrDecReq,
        by: Option<&str>,
    ) -> Result<AcrState, AcrContextError> {
        let key = acr_ue_key(Some(&req.ue_id), req.requestor_id.as_deref());
        let state = AcrState {
            requestor_id: req.requestor_id.clone(),
            ue_id: Some(req.ue_id.clone()),
            eas_id: None,
            s_eas_endpoint: None,
            t_eas_id: Some(req.t_eas_id.clone()),
            t_eas_endpoint: Some(req.t_eas_endpoint.clone()),
            status: Some(AcrStatus::Completed),
            acr_params: None,
            transferred_cntx_ids: None,
            held_cntx_ids: self.ue_cntx_ids(Some(req.ue_id.as_str())),
            stored_by: by.map(str::to_string),
            stored_at: crate::types::now_epoch(),
            ..Default::default()
        };
        let live = self.live_cntx_ids();
        let mut states = self
            .acr_states
            .write()
            .map_err(|_| AcrContextError::Internal)?;
        self.make_acr_room(&mut states, &live, Some(&key), by)?;
        put_s_ees_acr(&mut states, key, state.clone(), &live);
        drop(states);
        log::info!(
            "ACR completed (stub notify): ueId={} tEasId={}",
            req.ue_id,
            req.t_eas_id
        );
        Ok(state)
    }

    /// EEL-managed ACR (TS 29.558 §8.8) — determine + initiate internally for
    /// the UE, selecting a T-EAS from the registered pool. Records `INITIATED`.
    pub fn acr_eel_request(
        &self,
        ue_id: &str,
        by: Option<&str>,
    ) -> Result<AcrState, AcrContextError> {
        let regs = self
            .registrations
            .read()
            .map_err(|_| AcrContextError::Internal)?;
        let (t_eas_id, t_endpoint) = match regs.values().map(|r| &r.eas_prof).next() {
            Some(p) => (Some(p.eas_id.clone()), Some(p.end_pt.clone())),
            None => return Err(AcrContextError::NoTEasAvailable),
        };
        drop(regs);

        let state = AcrState {
            requestor_id: None,
            ue_id: Some(ue_id.to_string()),
            eas_id: None,
            s_eas_endpoint: None,
            t_eas_id: t_eas_id.clone(),
            t_eas_endpoint: t_endpoint,
            status: Some(AcrStatus::Initiated),
            acr_params: None,
            transferred_cntx_ids: None,
            held_cntx_ids: self.ue_cntx_ids(Some(ue_id)),
            stored_by: by.map(str::to_string),
            stored_at: crate::types::now_epoch(),
            ..Default::default()
        };
        let key = acr_ue_key(Some(ue_id), None);
        let live = self.live_cntx_ids();
        let mut states = self
            .acr_states
            .write()
            .map_err(|_| AcrContextError::Internal)?;
        self.make_acr_room(&mut states, &live, Some(&key), by)?;
        put_s_ees_acr(&mut states, key, state.clone(), &live);
        drop(states);
        log::debug!("EEL ACR initiated: ueId={ue_id} tEasId={:?}", t_eas_id);
        Ok(state)
    }

    /// ACR status update (TS 29.558 §5.12.2.2, TS 23.558 §8.8.3.8) — apply the
    /// ACT result an EAS (`eas_id`) reports to the ACR it belongs to; `None`
    /// when this EES holds no such ACR.
    ///
    /// The ACR is identified as step 2 says, by `info.ueId` and
    /// `info.easEndPoint`, the endpoint of "the other EAS involved in the
    /// ACT". Two rules, tried in this order (R4 sweep):
    /// - T-EES: an EEC context transferred to this EES for the UE, that no
    ///   ACR has claimed, tied to the report by evidence: the ACR parameters
    ///   received for its EEC (R3-M1), or a session with the EAS at
    ///   `easEndPoint` (R2-M1: a context with neither is no evidence, see
    ///   `acr_as_target`). This EES is then the ACR's T-EES, a different
    ///   server from the S-EES that holds the ACR, and the reporter is the
    ///   T-EAS. It is a new ACR, recorded here (S-EAS endpoint `easEndPoint`,
    ///   T-EAS the reporter's registered endpoint, the transferred `cntxId`s,
    ///   which it now claims) beside any other ACR of the same identity
    ///   (R4-M1).
    /// - Held: an ACR this EES holds for the UE whose S-EAS or T-EAS endpoint
    ///   is `easEndPoint` (one still in progress preferred).
    ///
    /// The T-EES rule goes first because an ACR of the same identity that this
    /// EES holds may be a finished one or a stale one (ping-pong: B->A
    /// initiated here and reported only at A, then A->B again). It cannot take
    /// a report on an ACR this EES runs as S-EES: the contexts held then are
    /// claimed (`AcrState::held_cntx_ids`). A retransmission finds no
    /// unclaimed context, because its context was removed or claimed, and
    /// falls to the held rule.
    ///
    /// The first terminal result is applied (`first` true). A later report for
    /// an ACR already COMPLETED or FAILED (the other EAS reporting too, a
    /// retransmission, or a conflicting result) changes nothing and is not
    /// notified again (R1 m3): the first terminal result stands.
    ///
    /// A failure with cause `ACR_CANCELLATION` removes "the transferred EEC
    /// context" (step 2) only where there is one: the contexts recorded as
    /// transferred for this ACR (R1 M2), less any another ACR still relies on
    /// (R5-M2: an EEC context is per EEC, and two ACs of the EEC may relocate
    /// with it; one AC's cancellation must not take it from the other's
    /// completed or on-going ACR). A context whose other ACR has not been
    /// reported yet is not known to be relied on, and is removed. The EES that holds the ACR as its
    /// S-EES (or as both ends) received none for it, and any context it holds
    /// for the UE is the UE's live one, so it removes nothing.
    pub fn acr_status_update(
        &self,
        eas_id: &str,
        reporter_at: &[crate::types::EndPoint],
        info: &crate::acr::ACTResultInfo,
        status: AcrStatus,
    ) -> Option<AcrStatusUpdated> {
        // R5-M3: the reporter is "the EAS involved in the ACT" other than the
        // one it names (§8.8.3.8 step 2), an EAS registered here. #2634: at
        // `reporter_at`, the endpoints of the caller's own registrations.
        let reporter_is_other_end = |st: &AcrState| {
            let named = |e: &Option<crate::types::EndPoint>| {
                e.as_ref()
                    .is_some_and(|e| e.shares_address(&info.eas_end_point))
            };
            // An end the record does not know cannot be checked: the reporter
            // then only has to be an EAS registered here.
            let reporter = |e: &Option<crate::types::EndPoint>| match e {
                Some(e) => reporter_at.iter().any(|r| r.shares_address(e)),
                None => !reporter_at.is_empty(),
            };
            (named(&st.s_eas_endpoint) && reporter(&st.t_eas_endpoint))
                || (named(&st.t_eas_endpoint) && reporter(&st.s_eas_endpoint))
        };
        let find = |states: &HashMap<String, AcrState>| {
            states
                .iter()
                .filter(|(_, st)| acr_involves(st, info) && reporter_is_other_end(st))
                .max_by_key(|(_, st)| st.status.as_ref().is_some_and(AcrStatus::in_progress))
                .map(|(k, _)| k.clone())
        };
        // Rule 2 first (R4 sweep): a transferred context no ACR has claimed,
        // tied to the report by evidence, is a new ACR at this EES as T-EES,
        // whatever ACR of the same identity rule 1 would find: a finished one
        // (R4-M1, a second ACR of the same identity) or a stale one still in
        // progress (ping-pong: B->A initiated here and reported only at A,
        // then A->B again). It cannot hijack a report on an ACR this EES runs
        // as S-EES: the contexts it held then are claimed (`held_cntx_ids`).
        // A retransmission finds no such context: it was removed
        // (cancellation) or is claimed (otherwise).
        let recorded = self.acr_as_target(eas_id, info, reporter_at);
        let live = self.live_cntx_ids();
        let (state, first, in_use) = {
            let mut states = self.acr_states.write().ok()?;
            let key = match (recorded, find(&states)) {
                // R3-M1: complete the record the ACR parameters made, if it
                // is still unclaimed, rather than mint a second one.
                (Some((Some(params_key), state)), _)
                    if states.get(&params_key).is_some_and(|st| st.ue_id.is_none()) =>
                {
                    let st = states.get_mut(&params_key)?;
                    st.ue_id = state.ue_id;
                    st.transferred_cntx_ids = state.transferred_cntx_ids;
                    st.eas_id.get_or_insert_with(|| eas_id.to_string());
                    st.t_eas_id.get_or_insert_with(|| eas_id.to_string());
                    st.status.get_or_insert(AcrStatus::Initiated);
                    params_key
                }
                (Some((_, state)), _) => {
                    // The UE's key may hold another ACR (one this EES ran as
                    // S-EES, or an earlier one of the same identity): keep it,
                    // with its claim on its context, and key this one apart.
                    let base = acr_ue_key(Some(&info.ue_id), None);
                    insert_acr_apart(&mut states, &base, state, &live)
                }
                // Rule 1: an ACR this EES holds (in progress preferred); a
                // finished one makes the report a repeat.
                (None, Some(key)) => key,
                (None, None) => return None,
            };
            let st = states.get_mut(&key)?;
            let first = !st.status.as_ref().is_some_and(AcrStatus::is_terminal);
            if first {
                st.status = Some(status.clone());
                st.finished_seq =
                    ACR_FINISHED_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                st.stored_at = crate::types::now_epoch();
            }
            let st = st.clone();
            // R5-M2: contexts another ACR still relies on (in progress or
            // completed, as T-EES or S-EES), which a cancellation of this
            // one must leave in place.
            let in_use: Vec<String> = states
                .iter()
                .filter(|(k, _)| **k != key)
                .filter(|(_, o)| {
                    o.status
                        .as_ref()
                        .is_some_and(|s| s.in_progress() || *s == AcrStatus::Completed)
                })
                .flat_map(|(_, o)| [&o.transferred_cntx_ids, &o.held_cntx_ids])
                .flatten()
                .flatten()
                .cloned()
                .collect();
            (st, first, in_use)
        };
        if !first {
            log::info!(
                "ACR status update: ueId={} ACT result {} for an ACR already {:?}: ignored",
                info.ue_id,
                info.act_result,
                state.status
            );
            return Some(AcrStatusUpdated { state, first });
        }
        log::info!(
            "ACR status update: ueId={} status={status:?} (ACT result {})",
            info.ue_id,
            info.act_result
        );
        if status == AcrStatus::Failed
            && info.act_failure_cause.as_deref() == Some(crate::acr::ACT_FAILURE_ACR_CANCELLATION)
        {
            if let (Some(ids), Ok(mut ctxs)) = (
                state.transferred_cntx_ids.as_deref(),
                self.eec_contexts.write(),
            ) {
                let removed = ids
                    .iter()
                    .filter(|id| !in_use.contains(id))
                    .filter(|id| ctxs.remove(*id).is_some())
                    .count();
                log::info!(
                    "ACR cancelled: removed {removed} of {} transferred EEC context(s) for \
                     ueId={} (the rest another ACR still relies on)",
                    ids.len(),
                    info.ue_id
                );
            }
        }
        Some(AcrStatusUpdated { state, first })
    }

    /// R1 M1: the ACR an ACT result reports on, as this EES's record of it as
    /// T-EES, found through an EEC context transferred here for `info.ueId`.
    /// Returns the key of an `acr_states` record to complete, if one is to be
    /// (rule b), and the ACR as this EES records it. `None` when no context
    /// is tied to the report by positive evidence (R2-M1):
    ///
    /// a. R3-M1: the ACR parameters (TS 23.558 §8.8.3.9) the S-EES sent this
    ///    EES for the EEC: `sAsEndPoint` is the reported other EAS,
    ///    `tAsEndPoint` the reporter's registered endpoint. That is the ACR's
    ///    identity (§8.8.2.4 step 2). The context is the EEC's (`eecId`, joined
    ///    to the record's) for the UE. Only a record the parameters alone made
    ///    counts (no ACR determined or initiated here, so no status) and only
    ///    while it names no UE.
    /// b. The context's session contexts name the EAS at `info.easEndPoint`.
    ///    That session is the AC's session with the S-EAS, so the reported
    ///    other EAS is the S-EAS of the transfer that brought the context, and
    ///    this EES its T-EES.
    ///
    /// A context listing no session, with no ACR parameters to tie it, says
    /// nothing about which relocation brought it: it may be the live context
    /// an S-EES received in an earlier relocation, and the report one about a
    /// later ACR it ran (and replaced) itself. Such a report is answered 404
    /// and writes and removes nothing. The pushed `tgtEas` is no better
    /// evidence: it names the reporter as the T-EAS of that earlier transfer,
    /// which the S-EAS of the next ACR also is. A context already recorded as
    /// transferred for another ACR is not taken again.
    fn acr_as_target(
        &self,
        eas_id: &str,
        info: &crate::acr::ACTResultInfo,
        reporter_at: &[crate::types::EndPoint],
    ) -> Option<(Option<String>, AcrState)> {
        let (claimed, params): (Vec<String>, Vec<(String, AcrState)>) = {
            let states = self.acr_states.read().ok()?;
            // R5-M2: a claim holds against reports on an ACR of the claiming
            // record's identity only. A context another ACR (another AC, or
            // another S-EAS/T-EAS pair) took or held stays free for this one.
            let claimed = states
                .values()
                .filter(|st| acr_involves(st, info))
                .flat_map(|st| [&st.transferred_cntx_ids, &st.held_cntx_ids])
                .flatten()
                .flatten()
                .cloned()
                .collect();
            let mut params: Vec<(String, AcrState)> = states
                .iter()
                .filter(|(_, st)| {
                    st.ue_id.is_none()
                        && st.status.is_none()
                        && st.acr_params.is_some()
                        && st
                            .s_eas_endpoint
                            .as_ref()
                            .is_some_and(|e| e.shares_address(&info.eas_end_point))
                        && st
                            .t_eas_endpoint
                            .as_ref()
                            .is_some_and(|t| reporter_at.iter().any(|r| r.shares_address(t)))
                })
                .map(|(k, st)| (k.clone(), st.clone()))
                .collect();
            params.sort_by(|a, b| a.0.cmp(&b.0));
            (claimed, params)
        };
        let ctxs = self.eec_contexts.read().ok()?;
        let unclaimed_of_ue = |c: &&EECContext| {
            c.ue_id.as_deref() == Some(info.ue_id.as_str()) && !claimed.contains(&c.cntx_id)
        };
        let ids_of = |hits: Vec<&EECContext>| {
            let mut ids: Vec<String> = hits.iter().map(|c| c.cntx_id.clone()).collect();
            ids.sort();
            ids
        };
        // a. ACR parameters joined to the EEC's context by eecId.
        for (key, st) in params {
            let eec = st.requestor_id.as_deref().unwrap_or_default();
            let hits: Vec<&EECContext> = ctxs
                .values()
                .filter(unclaimed_of_ue)
                .filter(|c| c.eec_id == eec)
                .collect();
            if !hits.is_empty() {
                let state = AcrState {
                    ue_id: Some(info.ue_id.clone()),
                    transferred_cntx_ids: Some(ids_of(hits)),
                    ..st
                };
                return Some((Some(key), state));
            }
        }
        // b. A session with the reported other EAS. R5-M3: of the reporter's
        // application ("All EAS instances (e.g. of SA6Video application) will
        // share the same EASID", TS 23.558 §7.2.4, and an ACR moves the AC
        // between EASes of one application), and, when the push named the T-EAS
        // (`tgtEas`), from that EAS.
        let (eec_id, cntx_ids) = {
            let mut hits: Vec<&EECContext> = ctxs
                .values()
                .filter(unclaimed_of_ue)
                .filter(|c| {
                    c.pushed_tgt_eas
                        .as_ref()
                        .is_none_or(|t| reporter_at.iter().any(|r| r.shares_address(t)))
                })
                .filter(|c| {
                    c.sess_cntxs.as_ref().is_some_and(|s| {
                        s.sess_cntxs.iter().any(|sc| {
                            sc.eas_id == eas_id && sc.end_pt.shares_address(&info.eas_end_point)
                        })
                    })
                })
                .collect();
            hits.sort_by(|a, b| a.cntx_id.cmp(&b.cntx_id));
            let first = hits.first()?;
            (first.eec_id.clone(), ids_of(hits))
        };
        drop(ctxs);
        // The reporter is the T-EAS, registered here: its endpoint is the
        // T-EAS endpoint (of the reporter's registrations, the one not at the
        // S-EAS's address).
        let t_eas_endpoint = reporter_at
            .iter()
            .find(|e| !e.shares_address(&info.eas_end_point))
            .cloned();
        Some((
            None,
            AcrState {
                requestor_id: Some(eec_id),
                ue_id: Some(info.ue_id.clone()),
                eas_id: Some(eas_id.to_string()),
                s_eas_endpoint: Some(info.eas_end_point.clone()),
                t_eas_id: Some(eas_id.to_string()),
                t_eas_endpoint,
                status: Some(AcrStatus::Initiated),
                acr_params: None,
                transferred_cntx_ids: Some(cntx_ids),
                held_cntx_ids: None,
                stored_at: crate::types::now_epoch(),
                ..Default::default()
            },
        ))
    }

    /// ACR status update, EDGE-3 part (TS 23.558 §8.8.3.8 steps 1-2, TS 29.558
    /// Table 8.9.6.2.2-1): the T-EAS names the EDGE-3 subscriptions it wants
    /// to update (`e3SubscIds`) and/or the Notification Target Address
    /// (`e3NotificationUri`) where it now wants their notifications; "if the
    /// EDGE-3 subscriptions are available in the T-EES ..., the T-EES updates
    /// the Notification Target Address if provided".
    ///
    /// The EDGE-3 subscriptions this EES holds are the ones an EAS creates on
    /// it: AC information (`eees-appclientinformation`), ACR management event
    /// (`eees-acrmgntevent`) and ACT status (`eees-eel-acr`). A subscription is
    /// available to the request when its `easId` is the request's and
    /// `may_touch` admits its owner (#1865: the same consumer that created it).
    /// With `ids`, every listed subscription must be available; without, the
    /// update covers every available subscription of the EAS, and there must
    /// be one. The update is all or nothing: returns `true` ("SUCCESSFUL")
    /// when every target was available (and, with `uri`, redirected), `false`
    /// ("FAILED") with nothing changed otherwise. Subscription IDs are kept,
    /// so the answer carries no updated `e3SubscIds`.
    pub fn e3_subscriptions_update(
        &self,
        eas_id: &str,
        ids: Option<&[String]>,
        uri: Option<&str>,
        may_touch: &dyn Fn(Option<&str>) -> bool,
    ) -> bool {
        let owners = self.owners.read().map(|o| o.clone()).unwrap_or_default();
        let (Ok(mut ac), Ok(mut mgnt), Ok(mut act)) = (
            self.app_client_infos.write(),
            self.acr_mgnt_subscriptions.write(),
            self.act_status_subscriptions.write(),
        ) else {
            return false;
        };
        let available = |kind: Owned, id: &str, sub_eas: &str| {
            sub_eas == eas_id && may_touch(owners.get(&(kind, id.to_string())).map(String::as_str))
        };
        let mut targets: Vec<(Owned, String)> = Vec::new();
        targets.extend(
            ac.iter()
                .filter(|(id, s)| available(Owned::AcInfoSubscription, id, &s.eas_id))
                .map(|(id, _)| (Owned::AcInfoSubscription, id.clone())),
        );
        targets.extend(
            mgnt.iter()
                .filter(|(id, s)| available(Owned::AcrMgntSubscription, id, &s.eas_id))
                .map(|(id, _)| (Owned::AcrMgntSubscription, id.clone())),
        );
        targets.extend(
            act.iter()
                .filter(|(id, s)| available(Owned::ActStatusSubscription, id, &s.eas_id))
                .map(|(id, _)| (Owned::ActStatusSubscription, id.clone())),
        );
        if let Some(ids) = ids {
            if !ids
                .iter()
                .all(|want| targets.iter().any(|(_, id)| id == want))
            {
                log::info!(
                    "ACR status update: EDGE-3 subscription(s) {ids:?} not all available for easId={eas_id}"
                );
                return false;
            }
            targets.retain(|(_, id)| ids.contains(id));
        }
        if targets.is_empty() {
            log::info!("ACR status update: no EDGE-3 subscription available for easId={eas_id}");
            return false;
        }
        if let Some(uri) = uri {
            for (kind, id) in &targets {
                match kind {
                    Owned::AcInfoSubscription => {
                        if let Some(s) = ac.get_mut(id) {
                            s.notification_destination = Some(uri.to_string());
                        }
                    }
                    Owned::AcrMgntSubscription => {
                        if let Some(s) = mgnt.get_mut(id) {
                            s.notification_destination = uri.to_string();
                        }
                    }
                    Owned::ActStatusSubscription => {
                        if let Some(s) = act.get_mut(id) {
                            s.notification_uri = uri.to_string();
                        }
                    }
                    _ => {}
                }
            }
            log::info!(
                "ACR status update: {} EDGE-3 subscription(s) of easId={eas_id} now notify {}",
                targets.len(),
                nextgcore_sbi::log_redact::redact_last_segment(uri)
            );
        }
        true
    }

    #[cfg(test)]
    pub fn acr_states_clear(&self) {
        self.acr_states.write().unwrap().clear();
    }

    /// The `acr_states` keys (test-only inspector: #2319 asserts that a status
    /// update writes no record of its own).
    #[cfg(test)]
    pub fn acr_state_keys(&self) -> Vec<String> {
        self.acr_states
            .read()
            .map(|s| s.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// The ACR state the ACR parameters for `eec_id`'s AC `ac_id` made.
    pub fn acr_params_find(&self, eec_id: &str, ac_id: &str) -> Option<AcrState> {
        self.acr_states
            .read()
            .ok()?
            .get(&acr_params_key(eec_id, ac_id))
            .cloned()
    }

    /// Look up the current ACR state for a UE (or requestor) identity.
    pub fn acr_find(&self, ue_id: Option<&str>, requestor_id: Option<&str>) -> Option<AcrState> {
        let key = acr_ue_key(ue_id, requestor_id);
        self.acr_states.read().ok()?.get(&key).cloned()
    }

    /// D4 (`eees-acr-param` `POST /send-acrparamsinfo`): merge the pushed
    /// `ACRParamsInfo` (source/target AS endpoints + `acrParams`) into the
    /// ACR state of its EEC and AC (created if absent; R5-M2: keyed by
    /// `eecId` and `acId`, [`acr_params_key`]), which
    /// [`acr_params_find`](Self::acr_params_find) reads back.
    ///
    /// R4-M1: parameters for an ACR whose record already has its result are a
    /// new ACR of the same EEC. The finished record is kept under a key of its
    /// own (with its claim on the context transferred for it) and a fresh one
    /// started. Parameters for an ACR still in progress update it.
    pub fn acr_store_params(
        &self,
        info: &ACRParamsInfo,
        by: Option<&str>,
    ) -> Result<(), AcrContextError> {
        let key = acr_params_key(&info.eec_id, &info.ac_id);
        let live = self.live_cntx_ids();
        let mut states = self
            .acr_states
            .write()
            .map_err(|_| AcrContextError::Internal)?;
        let in_progress = states
            .get(&key)
            .is_some_and(|st| !st.status.as_ref().is_some_and(AcrStatus::is_terminal));
        if !in_progress {
            self.make_acr_room(&mut states, &live, None, by)?;
            if states.contains_key(&key) {
                move_acr_apart(&mut states, &key, &live);
            }
        }
        let state = states.entry(key).or_insert_with(|| AcrState {
            stored_by: by.map(str::to_string),
            ..Default::default()
        });
        state.stored_at = crate::types::now_epoch();
        state
            .requestor_id
            .get_or_insert_with(|| info.eec_id.clone());
        state.s_eas_endpoint = Some(info.s_as_end_point.clone());
        state.t_eas_endpoint = Some(info.t_as_end_point.clone());
        state.acr_params = Some(info.acr_params.clone());
        drop(states);
        log::info!(
            "ACR parameters received: eecId={} acId={} requestorId={}",
            info.eec_id,
            info.ac_id,
            info.requestor_id
        );
        Ok(())
    }

    // ---- eees-appclientinformation — AC Information subscriptions (§8.4) -----

    /// Store an `ACInfoSubscription`; mints and returns the server
    /// `subscriptionId` (the map key — the spec wire body carries no id).
    pub fn acinfo_create(&self, sub: ACInfoSubscription) -> Option<String> {
        let mut subs = self.app_client_infos.write().ok()?;
        if subs.len() >= self.max_eas {
            return None;
        }
        let id = Uuid::new_v4().to_string();
        subs.insert(id.clone(), sub.clone());
        log::info!(
            "ACInfoSubscription created: subscriptionId={id} easId={}",
            sub.eas_id
        );
        Some(id)
    }

    pub fn acinfo_find(&self, subscription_id: &str) -> Option<ACInfoSubscription> {
        self.app_client_infos
            .read()
            .ok()?
            .get(subscription_id)
            .cloned()
    }

    pub fn acinfo_delete(&self, subscription_id: &str) -> Option<ACInfoSubscription> {
        let removed = self.app_client_infos.write().ok()?.remove(subscription_id);
        if removed.is_some() {
            self.forget_owner(Owned::AcInfoSubscription, subscription_id);
            log::info!("ACInfoSubscription deleted: subscriptionId={subscription_id}");
        }
        removed
    }

    /// PUT full-replace an existing AC Information subscription
    /// (`UpdateIndAppClientInfoSubscription`, yaml:158-207). `sub` is assumed
    /// already mandatory-IE-validated by the handler.
    pub fn acinfo_update(
        &self,
        subscription_id: &str,
        sub: ACInfoSubscription,
    ) -> Result<ACInfoSubscription, UpdateError> {
        let mut subs = self
            .app_client_infos
            .write()
            .map_err(|_| UpdateError::Internal)?;
        if !subs.contains_key(subscription_id) {
            return Err(UpdateError::NotFound);
        }
        subs.insert(subscription_id.to_string(), sub.clone());
        log::info!("ACInfoSubscription replaced: subscriptionId={subscription_id}");
        Ok(sub)
    }

    /// PATCH merge an AC Information subscription
    /// (`ModifyIndAppClientInfoSubscription`, `application/merge-patch+json`,
    /// yaml:209-266). The RFC 7396 merge is restricted to the
    /// `ACInfoSubscriptionPatch` members (yaml:355-377); any other key in the
    /// patch document — including the immutable `easId` — is ignored.
    pub fn acinfo_modify(
        &self,
        subscription_id: &str,
        patch: &serde_json::Value,
    ) -> Result<ACInfoSubscription, UpdateError> {
        let mut subs = self
            .app_client_infos
            .write()
            .map_err(|_| UpdateError::Internal)?;
        let stored = subs.get(subscription_id).ok_or(UpdateError::NotFound)?;

        // Restrict the merge document to the spec ACInfoSubscriptionPatch keys.
        let filtered = match patch.as_object() {
            Some(map) => serde_json::Value::Object(
                map.iter()
                    .filter(|(k, _)| ACINFO_PATCHABLE_FIELDS.contains(&k.as_str()))
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
            ),
            None => return Err(UpdateError::Invalid),
        };

        let mut value = serde_json::to_value(stored).map_err(|_| UpdateError::Internal)?;
        apply_merge_patch(&mut value, &filtered);
        let updated: ACInfoSubscription =
            serde_json::from_value(value).map_err(|_| UpdateError::Invalid)?;
        if updated.eas_id.trim().is_empty() || !has_valid_exp_time(updated.exp_time.as_deref()) {
            return Err(UpdateError::Invalid);
        }
        subs.insert(subscription_id.to_string(), updated.clone());
        log::info!("ACInfoSubscription merge-patched: subscriptionId={subscription_id}");
        Ok(updated)
    }

    // ---- eees-acrevents — ACR events subscriptions (TS 24.558 §6.4, D5) ------

    /// Store an `ACREventsSubscription`; mints and returns the server
    /// `subscriptionId` (the map key — the spec wire body carries no id).
    pub fn acrevents_create(&self, sub: ACREventsSubscription) -> Option<String> {
        let mut subs = self.acrevents_subscriptions.write().ok()?;
        if subs.len() >= self.max_eas {
            return None;
        }
        let id = Uuid::new_v4().to_string();
        subs.insert(id.clone(), sub.clone());
        log::info!(
            "ACREventsSubscription created: subscriptionId={id} eecId={} eventIds={}",
            sub.eec_id,
            sub.event_ids
        );
        Some(id)
    }

    /// Look up an ACR-events subscription by its `subscriptionId`.
    pub fn acrevents_find(&self, subscription_id: &str) -> Option<ACREventsSubscription> {
        self.acrevents_subscriptions
            .read()
            .ok()?
            .get(subscription_id)
            .cloned()
    }

    /// Delete an ACR-events subscription by its `subscriptionId`.
    pub fn acrevents_delete(&self, subscription_id: &str) -> Option<ACREventsSubscription> {
        let removed = self
            .acrevents_subscriptions
            .write()
            .ok()?
            .remove(subscription_id);
        if removed.is_some() {
            self.forget_owner(Owned::AcrEventsSubscription, subscription_id);
            log::info!("ACREventsSubscription deleted: subscriptionId={subscription_id}");
        }
        removed
    }

    /// PUT full-replace an existing ACR-events subscription
    /// (`UpdateACREventsSubscription`, yaml:117-172). `sub` is assumed already
    /// mandatory-IE-validated by the handler.
    pub fn acrevents_update(
        &self,
        subscription_id: &str,
        sub: ACREventsSubscription,
    ) -> Result<ACREventsSubscription, UpdateError> {
        let mut subs = self
            .acrevents_subscriptions
            .write()
            .map_err(|_| UpdateError::Internal)?;
        if !subs.contains_key(subscription_id) {
            return Err(UpdateError::NotFound);
        }
        subs.insert(subscription_id.to_string(), sub.clone());
        log::info!("ACREventsSubscription replaced: subscriptionId={subscription_id}");
        Ok(sub)
    }

    /// PATCH merge an ACR-events subscription (`ModifyACREventsSubscription`,
    /// `application/merge-patch+json`, yaml:211-267). The RFC 7396 merge is
    /// restricted to the `ACREventsSubscriptionPatch` members
    /// ([`ACREVENTS_PATCHABLE_FIELDS`]); any other key — including the immutable
    /// `eecId` — is ignored. The merged result is re-validated fail-closed.
    pub fn acrevents_modify(
        &self,
        subscription_id: &str,
        patch: &serde_json::Value,
    ) -> Result<ACREventsSubscription, UpdateError> {
        let mut subs = self
            .acrevents_subscriptions
            .write()
            .map_err(|_| UpdateError::Internal)?;
        let stored = subs.get(subscription_id).ok_or(UpdateError::NotFound)?;

        let filtered = match patch.as_object() {
            Some(map) => serde_json::Value::Object(
                map.iter()
                    .filter(|(k, _)| ACREVENTS_PATCHABLE_FIELDS.contains(&k.as_str()))
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
            ),
            None => return Err(UpdateError::Invalid),
        };

        let mut value = serde_json::to_value(stored).map_err(|_| UpdateError::Internal)?;
        apply_merge_patch(&mut value, &filtered);
        let updated: ACREventsSubscription =
            serde_json::from_value(value).map_err(|_| UpdateError::Invalid)?;
        // Re-validate the required IEs after the merge (fail-closed).
        if updated.eec_id.trim().is_empty()
            || updated.event_ids.trim().is_empty()
            || updated.notification_destination.trim().is_empty()
            || updated.eas_ids.is_empty()
            || updated.eas_ids.iter().any(|e| e.trim().is_empty())
        {
            return Err(UpdateError::Invalid);
        }
        subs.insert(subscription_id.to_string(), updated.clone());
        log::info!("ACREventsSubscription merge-patched: subscriptionId={subscription_id}");
        Ok(updated)
    }

    /// Collect the `ACRInfoNotification` callbacks that fire for an ACR
    /// transition. Returns `(notificationDestination, body)` pairs for every
    /// subscription selected by [`ACREventsSubscription::covers`] whose owner still
    /// has the EEC registration it subscribed for, for the UE of the ACR.
    ///
    /// The caller pre-builds the
    /// (registration-derived) `trgt_info`/`acr_status` and enqueues delivery
    /// AFTER this returns and its guard drops — collect-then-enqueue avoids the
    /// NF-context AB-BA deadlock class and never holds a lock across delivery.
    #[allow(clippy::too_many_arguments)]
    pub fn acrevents_collect(
        &self,
        event_id: &str,
        eec_id: Option<&str>,
        ue_id: Option<&str>,
        eas_id: Option<&str>,
        trgt_info: Option<TargetInfo>,
        acr_status: Option<ACRCompleteEventInfo>,
    ) -> Vec<(String, ACRInfoNotification)> {
        // The registrations are looked at after the subscription lock is released.
        let subs: Vec<(String, ACREventsSubscription)> = self
            .acrevents_subscriptions
            .read()
            .map(|subs| {
                subs.iter()
                    .filter(|(_, sub)| sub.covers(event_id, eas_id))
                    .map(|(id, sub)| (id.clone(), sub.clone()))
                    .collect()
            })
            .unwrap_or_default();
        subs.iter()
            .filter(|(id, sub)| {
                let owner = self.owner_of(Owned::AcrEventsSubscription, id);
                self.concerns_subscriber(&Actor::owner(owner), sub, eec_id, ue_id)
            })
            .map(|(id, sub)| {
                let notif = ACRInfoNotification {
                    sub_id: id.clone(),
                    eas_id: eas_id.unwrap_or_default().to_string(),
                    event_id: event_id.to_string(),
                    ac_id: None,
                    trgt_info: trgt_info.clone(),
                    acr_status: acr_status.clone(),
                    eec_ctxt_reloc: None,
                    acr_scenario_list: None,
                    eas_bundle_info: None,
                    t_eas_end_point_bundle_list: None,
                };
                (sub.notification_destination.clone(), notif)
            })
            .collect()
    }

    // ---- eees-eeccontextreloc — EEC contexts (TS 29.558 §8.7.2) --------------

    /// Store EEC contexts, each keyed by the spec pull key `cntxId`
    /// (TS29558_Eees_EECContextRelocation.yaml:236-238): all of them or, when one
    /// cannot be, none.
    ///
    /// A context replaces the one held under its `cntxId` only when both are the
    /// same EEC's (`eecId`), so a relocation never overwrites another EEC's.
    ///
    /// `by` is the EES it came from. When the store or its share is full, contexts whose
    /// time is over make room (#3038).
    pub fn eec_contexts_push(
        &self,
        mut new: Vec<EECContext>,
        by: Option<&str>,
    ) -> Result<(), ContextStoreError> {
        let now = crate::types::now_epoch();
        for ctx in &mut new {
            ctx.seen_at = now;
            ctx.pushed_by = by.map(str::to_string);
        }
        let registered: HashSet<String> = self
            .eec_registrations
            .read()
            .map(|eecs| eecs.values().map(|r| r.eec_id.clone()).collect())
            .unwrap_or_default();
        let mut ctxs = self
            .eec_contexts
            .write()
            .map_err(|_| ContextStoreError::Internal)?;
        let mut added: HashMap<&str, &str> = HashMap::new();
        for ctx in &new {
            let (cntx_id, eec_id) = (ctx.cntx_id.as_str(), ctx.eec_id.as_str());
            let holder = match ctxs.get(cntx_id) {
                Some(held) => held.eec_id.as_str(),
                None => added.entry(cntx_id).or_insert(eec_id),
            };
            if holder != eec_id {
                return Err(ContextStoreError::OtherEec);
            }
        }
        let total = self.limits.eec_contexts.max(1);
        let share = RelocationLimits::share(total);
        let is_by = |c: &EECContext| by.is_some() && c.pushed_by.as_deref() == by;
        let fits = |ctxs: &HashMap<String, EECContext>| {
            let ids: HashSet<&str> = new.iter().map(|c| c.cntx_id.as_str()).collect();
            let added = ids.iter().filter(|id| !ctxs.contains_key(**id)).count();
            let others_of_by = ctxs
                .values()
                .filter(|c| is_by(c) && !ids.contains(c.cntx_id.as_str()))
                .count();
            added == 0
                || (ctxs.len() + added <= total
                    && (by.is_none() || others_of_by + ids.len() <= share))
        };
        if !fits(&ctxs) {
            self.drop_lapsed_contexts(&mut ctxs, &registered, now);
            if !fits(&ctxs) {
                return Err(ContextStoreError::Capacity);
            }
        }
        for ctx in new {
            log::info!(
                "EEC context stored: cntxId={:?} eecId={:?}",
                ctx.cntx_id,
                ctx.eec_id
            );
            ctxs.insert(ctx.cntx_id.clone(), ctx);
        }
        Ok(())
    }

    /// Pull a stored EEC context by its `cntxId` (the `eec-cntx-id` query
    /// parameter of `PullEecContexts`, yaml:87-92).
    pub fn eec_context_pull(&self, cntx_id: &str) -> Option<EECContext> {
        self.eec_contexts.read().ok()?.get(cntx_id).cloned()
    }

    // ---- eesd-13: eees-acrmgntevent — ACR Management Event subscriptions -----

    /// Create an ACR management event subscription (`CreateACRMngEventSubscr`,
    /// yaml:29-163); mints a `subscriptionId` (the map key) and sets the
    /// read-only `self` link. `sub` is assumed already mandatory-IE-validated by
    /// the handler.
    pub fn acrmgnt_sub_create(
        &self,
        mut sub: AcrMgntEventsSubscription,
    ) -> Option<AcrMgntEventsSubscription> {
        let mut subs = self.acr_mgnt_subscriptions.write().ok()?;
        if subs.len() >= self.max_eas {
            return None;
        }
        let id = Uuid::new_v4().to_string();
        sub.self_ = Some(format!("{ACRMGNT_SUB_COLLECTION}/{id}"));
        subs.insert(id.clone(), sub.clone());
        log::info!(
            "ACR management event subscription created: subscriptionId={id} easId={} notificationDestination={}",
            sub.eas_id,
            nextgcore_sbi::log_redact::redact_last_segment(&sub.notification_destination)
        );
        Some(sub)
    }

    pub fn acrmgnt_sub_find(&self, subscription_id: &str) -> Option<AcrMgntEventsSubscription> {
        self.acr_mgnt_subscriptions
            .read()
            .ok()?
            .get(subscription_id)
            .cloned()
    }

    pub fn acrmgnt_sub_list(&self) -> Vec<AcrMgntEventsSubscription> {
        self.acr_mgnt_subscriptions
            .read()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default()
    }

    /// PUT full-replace an ACR management event subscription
    /// (`UpdateIndACRMngEventSubscr`, yaml:262-315). `sub` is assumed already
    /// mandatory-IE-validated by the handler; the immutable `self` link is
    /// re-derived from the resource id.
    pub fn acrmgnt_sub_update(
        &self,
        subscription_id: &str,
        mut sub: AcrMgntEventsSubscription,
    ) -> Result<AcrMgntEventsSubscription, UpdateError> {
        let mut subs = self
            .acr_mgnt_subscriptions
            .write()
            .map_err(|_| UpdateError::Internal)?;
        if !subs.contains_key(subscription_id) {
            return Err(UpdateError::NotFound);
        }
        sub.self_ = Some(format!("{ACRMGNT_SUB_COLLECTION}/{subscription_id}"));
        subs.insert(subscription_id.to_string(), sub.clone());
        Ok(sub)
    }

    /// PATCH merge an ACR management event subscription
    /// (`ModifyIndACRMngEventSubscr`, `application/merge-patch+json`,
    /// yaml:317-372). The RFC 7396 merge is restricted to the
    /// `AcrMgntEventsSubscriptionPatch` members (yaml:521-535); any other key —
    /// including the immutable `easId`/`self` — is ignored. The merged result is
    /// re-validated fail-closed against the required IEs.
    pub fn acrmgnt_sub_modify(
        &self,
        subscription_id: &str,
        patch: &serde_json::Value,
    ) -> Result<AcrMgntEventsSubscription, UpdateError> {
        let mut subs = self
            .acr_mgnt_subscriptions
            .write()
            .map_err(|_| UpdateError::Internal)?;
        let stored = subs.get(subscription_id).ok_or(UpdateError::NotFound)?;

        // Restrict the merge document to the spec AcrMgntEventsSubscriptionPatch keys.
        let filtered = match patch.as_object() {
            Some(map) => serde_json::Value::Object(
                map.iter()
                    .filter(|(k, _)| ACRMGNT_PATCHABLE_FIELDS.contains(&k.as_str()))
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
            ),
            None => return Err(UpdateError::Invalid),
        };

        let mut value = serde_json::to_value(stored).map_err(|_| UpdateError::Internal)?;
        apply_merge_patch(&mut value, &filtered);
        let mut updated: AcrMgntEventsSubscription =
            serde_json::from_value(value).map_err(|_| UpdateError::Invalid)?;
        // Re-validate required IEs after merge (a patch may clear eventSubscs or
        // notificationDestination).
        if updated.eas_id.trim().is_empty()
            || updated.notification_destination.trim().is_empty()
            || updated.event_subscs.is_empty()
            || updated
                .event_subscs
                .iter()
                .any(|e| e.event.trim().is_empty())
        {
            return Err(UpdateError::Invalid);
        }
        updated.self_ = Some(format!("{ACRMGNT_SUB_COLLECTION}/{subscription_id}"));
        subs.insert(subscription_id.to_string(), updated.clone());
        log::info!(
            "ACR management event subscription merge-patched: subscriptionId={subscription_id}"
        );
        Ok(updated)
    }

    pub fn acrmgnt_sub_delete(&self, subscription_id: &str) -> Option<AcrMgntEventsSubscription> {
        let removed = self
            .acr_mgnt_subscriptions
            .write()
            .ok()?
            .remove(subscription_id);
        if removed.is_some() {
            self.forget_owner(Owned::AcrMgntSubscription, subscription_id);
            log::info!(
                "ACR management event subscription deleted: subscriptionId={subscription_id}"
            );
        }
        removed
    }

    // ---- eees-eel-acr — ACT status subscriptions (TS 29.558 §5.11, #106) ----

    /// Store an `ACTStatusSubsc`; mints and returns the server `subscriptionId`.
    ///
    /// `None` on capacity exhaustion (the handler answers 507), matching every
    /// other subscription family in this context.
    pub fn act_status_sub_create(&self, sub: ACTStatusSubsc) -> Option<String> {
        let mut subs = self.act_status_subscriptions.write().ok()?;
        if subs.len() >= self.max_eas {
            return None;
        }
        let id = Uuid::new_v4().to_string();
        subs.insert(id.clone(), sub.clone());
        log::info!(
            "ACTStatusSubsc created: subscriptionId={id} easId={} notificationUri={}",
            sub.eas_id,
            nextgcore_sbi::log_redact::redact_last_segment(&sub.notification_uri)
        );
        Some(id)
    }

    pub fn act_status_sub_find(&self, subscription_id: &str) -> Option<ACTStatusSubsc> {
        self.act_status_subscriptions
            .read()
            .ok()?
            .get(subscription_id)
            .cloned()
    }

    /// All active ACT status subscriptions (`GetACTStatusSubscriptions` returns
    /// the array directly, not a wrapper object).
    pub fn act_status_sub_list(&self) -> Vec<ACTStatusSubsc> {
        self.act_status_subscriptions
            .read()
            .map(|s| s.values().cloned().collect())
            .unwrap_or_default()
    }

    pub fn act_status_sub_count(&self) -> usize {
        self.act_status_subscriptions
            .read()
            .map(|s| s.len())
            .unwrap_or(0)
    }

    /// Emit `ACTStatusNotif` to the ACT status subscribers for `eas_id` (#106).
    ///
    /// Called when an ACR reaches a terminal ACT outcome, which is the only
    /// moment the notification has content: `ACTStatusNotif.actStatus` is an
    /// `ACTResult` of `SUCCESSFUL` or `FAILED`, so an in-progress ACR has nothing
    /// to report.
    ///
    /// Only subscriptions whose `easId` matches are notified. `easId` is the sole
    /// selector the schema offers — there is no per-UE or per-ACR filter — so a
    /// consumer subscribing for one EAS does not receive another's ACT results.
    ///
    /// The notification is POSTed to `{notificationUri}/act-status`, the callback
    /// path the yaml declares. Returns how many were enqueued.
    pub fn notify_act_status_subscribers(&self, eas_id: &str, act_status: &str) -> usize {
        let mut pending: Vec<(String, serde_json::Value)> = Vec::new();
        {
            let subs = match self.act_status_subscriptions.read() {
                Ok(s) => s,
                Err(_) => return 0,
            };
            for (id, sub) in subs.iter() {
                if sub.eas_id != eas_id {
                    continue;
                }
                let notif = ACTStatusNotif {
                    subscription_id: id.clone(),
                    act_status: act_status.to_string(),
                };
                if let Ok(body) = serde_json::to_value(&notif) {
                    // Trailing slashes are trimmed so a consumer that registered
                    // `http://eas/cb/` does not receive a POST to `//act-status`.
                    let uri = format!(
                        "{}{ACT_STATUS_CALLBACK_SUFFIX}",
                        sub.notification_uri.trim_end_matches('/')
                    );
                    pending.push((uri, body));
                }
            }
        }
        let notified = pending.len();
        for (uri, body) in pending {
            crate::notifier::enqueue(uri, body, "ACTStatusNotif");
        }
        if notified > 0 {
            log::info!(
                "ACTStatusNotif({act_status}) enqueued to {notified} subscriber(s) for easId={eas_id}"
            );
        }
        notified
    }

    /// Emit `ACInfoNotification` to every AppClientInformation subscriber whose
    /// filters match the AC profiles of a just-registered EEC
    /// (TS 29.558 §5.5.2.2, #106).
    ///
    /// # Why this exists
    ///
    /// `acinfo_create` stored a subscription and answered `201 + Location`, and
    /// nothing ever produced the callback that gives the subscription its
    /// purpose: `ACInfoNotification` was constructed only in tests. A consumer
    /// that subscribed was therefore never told anything, with no error surface
    /// to reveal it — the worst shape of interop failure, because it looks like
    /// it worked.
    ///
    /// Returns how many subscribers were notified, which is what lets a test
    /// assert *exactly one* emission rather than "at least something happened".
    ///
    /// Collect-then-enqueue, like [`notify_acrmgnt_subscribers`]: the
    /// subscription lock is released before any `notifier::enqueue`, so a slow
    /// or blocking notifier cannot hold the store shut against the SBI handlers.
    ///
    /// [`notify_acrmgnt_subscribers`]: Self::notify_acrmgnt_subscribers
    pub fn notify_acinfo_subscribers(&self, reg: &crate::eec::EecRegistration) -> usize {
        let Some(profs) = reg.ac_profs.as_ref().filter(|p| !p.is_empty()) else {
            // No AC profiles: there is nothing an AC-information filter could
            // match, so this is not a missed notification.
            return 0;
        };

        let mut pending: Vec<(String, serde_json::Value)> = Vec::new();
        {
            // A copy: the registrations are looked at after the lock is released.
            let subs = match self.app_client_infos.read() {
                Ok(s) => s.clone(),
                Err(_) => return 0,
            };
            let now = crate::types::now_epoch();
            for (id, sub) in subs.iter() {
                // An expired subscription must not fire. The sweep is periodic,
                // so an entry can still be present past its expTime. Uses the
                // crate's own `is_expired` rather than a second time comparison,
                // so "expired" means one thing across eesd.
                if is_expired(sub.exp_time.as_deref(), now) {
                    continue;
                }
                // `notificationDestination` is OPTIONAL in the schema, and a
                // subscription without one has nowhere to be delivered. Skipped
                // rather than treated as a match, so the returned count stays
                // "notifications actually enqueued".
                let Some(dest) = sub.notification_destination.as_deref() else {
                    continue;
                };
                // Only for the EAS that subscribed, while it is registered, and only
                // the profiles that name it.
                let owner = self.owner_of(Owned::AcInfoSubscription, id);
                if self
                    .own_eas(&Actor::owner(owner), Some(&sub.eas_id))
                    .is_empty()
                {
                    continue;
                }
                let matched: Vec<serde_json::Value> = profs
                    .iter()
                    .filter(|p| names_eas(p, &sub.eas_id))
                    .filter(|p| ac_profile_matches_filters(p, sub.ac_fltrs.as_deref()))
                    .filter_map(|p| serde_json::to_value(p).ok())
                    .collect();
                if matched.is_empty() {
                    continue;
                }
                let notif = ACInfoNotification {
                    sub_id: id.clone(),
                    ac_infs: vec![ACInformation {
                        ac_profs: matched,
                        ue_ids: reg.ue_id.clone().map(|u| vec![u]),
                        ue_loc_infs: None,
                    }],
                };
                if let Ok(body) = serde_json::to_value(&notif) {
                    pending.push((dest.to_string(), body));
                }
            }
        }
        let notified = pending.len();
        for (uri, body) in pending {
            crate::notifier::enqueue(uri, body, "ACInfoNotification");
        }
        if notified > 0 {
            log::info!(
                "ACInfoNotification enqueued to {notified} subscriber(s) for eecId={}",
                reg.eec_id
            );
        }
        notified
    }

    /// Build + enqueue an `AcrMgntEventsNotification` (yaml:537-554) for every
    /// subscription whose `eventSubscs` include the fired `event` (and, when a
    /// per-event `appGrpId` filter is present, only when it matches). Returns
    /// the number of matched subscriptions (kept for testability).
    ///
    /// Delivery is fire-and-forget via the shared notifier (D6): the callback
    /// `(uri, body)` pairs are collected UNDER the read lock and enqueued only
    /// AFTER it is released — the documented NF-context AB-BA rule (the notifier
    /// must never be invoked while holding the `EesContext` lock).
    pub fn notify_acrmgnt_subscribers(&self, event: &str, app_grp_id: Option<&str>) -> usize {
        let mut pending: Vec<(String, serde_json::Value)> = Vec::new();
        {
            let subs = match self.acr_mgnt_subscriptions.read() {
                Ok(s) => s,
                Err(_) => return 0,
            };
            for (id, sub) in subs.iter() {
                let matches = sub.event_subscs.iter().any(|es| {
                    es.event == event
                        && es
                            .app_grp_id
                            .as_deref()
                            .is_none_or(|g| Some(g) == app_grp_id)
                });
                if !matches {
                    continue;
                }
                let notif = AcrMgntEventsNotification {
                    subp_id: id.clone(),
                    event_reports: vec![AcrMgntEventReport {
                        event: event.to_string(),
                        ..Default::default()
                    }],
                };
                if let Ok(body) = serde_json::to_value(&notif) {
                    pending.push((sub.notification_destination.clone(), body));
                }
            }
        }
        let matched = pending.len();
        for (uri, body) in pending {
            crate::notifier::enqueue(uri, body, "AcrMgntEventsNotification");
        }
        matched
    }
}

impl Default for EesContext {
    fn default() -> Self {
        Self::new()
    }
}

/// Global EES context (thread-safe singleton).
/// One agreement about every process-global in this crate: the EES context, the
/// JWKS store, and the ECS role's enable switch and registry (#107).
///
/// Declared **beside the largest global it guards** rather than in `auth`, where it
/// lived. That mattered as soon as #107 added a second process-global: a test for it
/// naturally reached for a lock in `context`, which would have been a SECOND
/// disjoint agreement over the same ambient state -- #308's defect, and #276 showed
/// that shape HANGS the suite rather than merely flaking it. It cost one collateral
/// failure in this PR before being collapsed, which is exactly how cheap the
/// mistake is to make.
///
/// `auth::GLOBAL_STATE_TEST_LOCK` is now an alias for this static, so the 55 call
/// sites that take it and the new ones that take this one are the same lock.
///
/// `relocation::PULL_HOOK_LOCK` is deliberately a second, INNER lock: it guards a
/// different thing (the test pull hook's installed closure) and is already correct.
/// Order, where both are needed: this one first.
#[cfg(test)]
pub static PROCESS_STATE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

static GLOBAL_EES_CONTEXT: std::sync::OnceLock<Arc<RwLock<EesContext>>> =
    std::sync::OnceLock::new();

/// Get the global EES context.
pub fn ees_self() -> Arc<RwLock<EesContext>> {
    GLOBAL_EES_CONTEXT
        .get_or_init(|| Arc::new(RwLock::new(EesContext::new())))
        .clone()
}

/// Initialize the global EES context.
pub fn ees_context_init(max_eas: usize) {
    let ctx = ees_self();
    if let Ok(mut context) = ctx.write() {
        context.init(max_eas);
    };
}

/// Finalize the global EES context.
pub fn ees_context_final() {
    let ctx = ees_self();
    if let Ok(mut context) = ctx.write() {
        context.fini();
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::EndPoint;

    fn make_reg(eas_id: &str, eas_type: &str) -> EasRegistration {
        EasRegistration {
            eas_prof: EasProfile {
                eas_id: eas_id.to_string(),
                end_pt: EndPoint {
                    fqdn: Some(format!("{eas_id}.edge.local")),
                    ..Default::default()
                },
                prov_id: None,
                eas_type: Some(eas_type.to_string()),
                flex_eas_type: None,
                ac_ids: None,
                svc_area: None,
                svc_kpi: None,
                ..Default::default()
            },
            exp_time: None,
            supp_feat: None,
            registration_id: None,
        }
    }

    #[test]
    fn test_ees_context_new() {
        let ctx = EesContext::new();
        assert!(!ctx.is_initialized());
        assert_eq!(ctx.eas_count(), 0);
    }

    #[test]
    fn test_ees_context_init_fini() {
        let mut ctx = EesContext::new();
        ctx.init(128);
        assert!(ctx.is_initialized());
        ctx.fini();
        assert!(!ctx.is_initialized());
    }

    /// eesd-03: registration mints a UUID `registrationId` distinct from the
    /// consumer `easId`, and preserves the `easId` verbatim.
    #[test]
    fn test_eas_register_mints_registration_id() {
        let mut ctx = EesContext::new();
        ctx.init(128);

        let stored = ctx
            .eas_register(make_reg("eas1.example.com", "VIDEO"))
            .unwrap();
        let reg_id = stored.registration_id.clone().unwrap();
        assert_ne!(reg_id, "eas1.example.com");
        assert_eq!(stored.eas_prof.eas_id, "eas1.example.com");
        assert_eq!(ctx.eas_count(), 1);

        // GET on the registrationId returns the same easId.
        let found = ctx.eas_find(&reg_id).unwrap();
        assert_eq!(found.eas_prof.eas_id, "eas1.example.com");
    }

    #[test]
    fn test_eas_find_deregister() {
        let mut ctx = EesContext::new();
        ctx.init(128);

        let stored = ctx
            .eas_register(make_reg("eas2.example.com", "AR"))
            .unwrap();
        let reg_id = stored.registration_id.unwrap();
        assert!(ctx.eas_find(&reg_id).is_some());

        assert!(ctx.eas_deregister(&reg_id).is_some());
        assert_eq!(ctx.eas_count(), 0);
        assert!(ctx.eas_find(&reg_id).is_none());
        assert!(ctx.eas_deregister(&reg_id).is_none());
    }

    #[test]
    fn test_eas_discover_by_eas_id_and_type() {
        let mut ctx = EesContext::new();
        ctx.init(128);

        ctx.eas_register(make_reg("eas1.example.com", "VIDEO"));
        ctx.eas_register(make_reg("eas2.example.com", "AR"));

        assert_eq!(ctx.eas_discover(Some("eas1.example.com"), None).len(), 1);
        assert_eq!(ctx.eas_discover(None, Some("AR")).len(), 1);
        assert_eq!(ctx.eas_discover(None, None).len(), 2);
        assert!(ctx.eas_discover(Some("nope"), None).is_empty());
    }

    #[test]
    fn test_eas_register_capacity_limit() {
        let mut ctx = EesContext::new();
        ctx.init(1);
        assert!(ctx
            .eas_register(make_reg("a.example.com", "VIDEO"))
            .is_some());
        assert!(ctx
            .eas_register(make_reg("b.example.com", "VIDEO"))
            .is_none());
    }

    /// eesd-04: PUT full-replace preserves the registrationId and rejects an
    /// easId change.
    #[test]
    fn test_eas_update_replace_and_reject_eas_id_change() {
        let mut ctx = EesContext::new();
        ctx.init(8);
        let stored = ctx
            .eas_register(make_reg("eas1.example.com", "VIDEO"))
            .unwrap();
        let reg_id = stored.registration_id.unwrap();

        // Replace svc/type, keep easId → 200-equivalent Ok.
        let mut replacement = make_reg("eas1.example.com", "AR");
        replacement.exp_time = Some("2030-01-01T00:00:00Z".into());
        let updated = ctx.eas_update(&reg_id, replacement).unwrap().current;
        assert_eq!(updated.registration_id.as_deref(), Some(reg_id.as_str()));
        assert_eq!(updated.eas_prof.eas_type.as_deref(), Some("AR"));
        assert_eq!(updated.exp_time.as_deref(), Some("2030-01-01T00:00:00Z"));

        // Changing easId is rejected.
        let changed = make_reg("eas2.example.com", "AR");
        assert_eq!(
            ctx.eas_update(&reg_id, changed),
            Err(UpdateError::IdImmutable)
        );

        // Unknown registrationId → NotFound.
        assert_eq!(
            ctx.eas_update("nope", make_reg("eas1.example.com", "AR")),
            Err(UpdateError::NotFound)
        );
    }

    /// eesd-04: PATCH merge-patch updates mutable fields and rejects easId change.
    #[test]
    fn test_eas_modify_merge_patch() {
        let mut ctx = EesContext::new();
        ctx.init(8);
        let stored = ctx
            .eas_register(make_reg("eas1.example.com", "VIDEO"))
            .unwrap();
        let reg_id = stored.registration_id.unwrap();

        let patch = serde_json::json!({"easProf": {"type": "AR"}});
        let updated = ctx.eas_modify(&reg_id, &patch, |_| true).unwrap().current;
        assert_eq!(updated.eas_prof.eas_type.as_deref(), Some("AR"));
        assert_eq!(updated.eas_prof.eas_id, "eas1.example.com"); // untouched

        // Patching the immutable easId is rejected.
        let bad = serde_json::json!({"easProf": {"easId": "other.example.com"}});
        assert_eq!(
            ctx.eas_modify(&reg_id, &bad, |_| true),
            Err(UpdateError::IdImmutable)
        );
    }

    fn make_eec(eec_id: &str) -> EecRegistration {
        EecRegistration {
            eec_id: eec_id.into(),
            ue_id: Some("gpsi-1".into()),
            ac_profs: None,
            exp_time: None,
            supp_feat: None,
            registration_id: None,
            ..Default::default()
        }
    }

    /// eesd-06: EEC register/find/update/modify/deregister lifecycle.
    #[test]
    fn test_eec_register_lifecycle() {
        let mut ctx = EesContext::new();
        ctx.init(8);

        let stored = ctx
            .eec_register(make_eec("eec1.example.com"), None)
            .unwrap();
        let reg_id = stored.registration_id.clone().unwrap();
        assert_ne!(reg_id, "eec1.example.com");
        assert!(ctx.eec_find(&reg_id).is_some());
        assert_eq!(ctx.eec_list().len(), 1);

        // PUT replace keeps eecId, rejects an eecId change.
        let mut replace = make_eec("eec1.example.com");
        replace.ue_id = Some("gpsi-2".into());
        let updated = ctx.eec_update(&reg_id, replace).unwrap();
        assert_eq!(updated.ue_id.as_deref(), Some("gpsi-2"));
        assert_eq!(
            ctx.eec_update(&reg_id, make_eec("eec2")),
            Err(UpdateError::IdImmutable)
        );

        // PATCH merge.
        let patch = serde_json::json!({"ueId": "gpsi-3"});
        assert_eq!(
            ctx.eec_modify(&reg_id, &patch, |_| true)
                .unwrap()
                .ue_id
                .as_deref(),
            Some("gpsi-3")
        );

        assert!(ctx.eec_deregister(&reg_id).is_some());
        assert!(ctx.eec_find(&reg_id).is_none());
        assert!(ctx.eec_deregister(&reg_id).is_none());
    }

    /// eesd-05 (D6): discovery subscription create/find/delete + notify builds a
    /// spec `EasDiscoveryNotification` and enqueues it via the shared notifier
    /// (collect-then-enqueue; asserted through a fresh `QueueNotifier`).
    #[test]
    fn test_disc_subscription_and_notify() {
        use crate::notifier::Notifier;
        use crate::types::EasDiscoveryNotification;

        // Serialize with the other tests that swap the process-global notifier
        // and install a fresh queue to inspect.
        let _g = crate::auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let n = Arc::new(crate::notifier::QueueNotifier::default());
        crate::notifier::set_notifier(n.clone());
        let _ = n.drain();

        let mut ctx = EesContext::new();
        ctx.init(8);
        ctx.eas_register(make_reg("eas1.example.com", "V2X"));

        let sub = EasDiscoverySubscription {
            eas_event_type: crate::types::EAS_AVAILABILITY_CHANGE.into(),
            notification_destination: Some("http://eec/callback".into()),
            eas_discovery_filter: Some(EasDiscoveryFilter {
                eas_chars: vec![crate::types::EasCharacteristics {
                    std_eas_type: Some("V2X".into()),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            ..Default::default()
        };
        let created = ctx.disc_sub_create(sub).unwrap();
        let sub_id = created.subscription_id.clone().unwrap();
        assert!(ctx.disc_sub_find(&sub_id).is_some());

        // The V2X EAS matches the V2X-filtered subscription.
        let v2x = make_reg("eas1.example.com", "V2X");
        assert_eq!(
            ctx.notify_discovery_subscribers(&EasChange::Registered(&v2x.eas_prof)),
            1
        );

        // Exactly one spec-shaped EasDiscoveryNotification was enqueued.
        let queued = n.drain();
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].callback_uri, "http://eec/callback");
        assert_eq!(queued[0].kind, "EasDiscoveryNotification");
        let notif: EasDiscoveryNotification =
            serde_json::from_value(queued[0].body.clone()).unwrap();
        assert_eq!(notif.sub_id, sub_id);
        assert_eq!(notif.event_type, "EAS_AVAILABILITY_CHANGE");
        assert_eq!(notif.discovered_eas.len(), 1);
        assert_eq!(notif.discovered_eas[0].eas.eas_id, "eas1.example.com");

        // A non-matching EAS fires nothing.
        let ar = make_reg("eas9.example.com", "AR");
        assert_eq!(
            ctx.notify_discovery_subscribers(&EasChange::Registered(&ar.eas_prof)),
            0
        );
        assert!(n.drain().is_empty());

        assert!(ctx.disc_sub_delete(&sub_id).is_some());
        assert!(ctx.disc_sub_find(&sub_id).is_none());

        // Restore the default notifier for the rest of the suite.
        crate::notifier::set_notifier(Arc::new(crate::notifier::QueueNotifier::default()));
    }

    /// #2541: a subscription without `expTime` gets now + 3600 s at create and
    /// at PUT; one with an `expTime` keeps it; the sweep removes the minted
    /// one when it lapses, and it is notified no more.
    #[test]
    fn test_disc_sub_exp_time_minted_and_swept() {
        use crate::notifier::Notifier;
        use crate::types::{now_epoch, parse_rfc3339_to_epoch, EAS_AVAILABILITY_CHANGE};

        let _g = crate::auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let n = Arc::new(crate::notifier::QueueNotifier::default());
        crate::notifier::set_notifier(n.clone());

        let mut ctx = EesContext::new();
        ctx.init(8);
        let sub = |exp: Option<&str>| EasDiscoverySubscription {
            eas_event_type: EAS_AVAILABILITY_CHANGE.into(),
            notification_destination: Some("http://eec/cb".into()),
            exp_time: exp.map(str::to_string),
            ..Default::default()
        };
        let epoch = |s: &EasDiscoverySubscription| {
            parse_rfc3339_to_epoch(s.exp_time.as_deref().expect("expTime set")).expect("RFC 3339")
        };

        let before = now_epoch();
        let minted = ctx.disc_sub_create(sub(None)).unwrap();
        let after = now_epoch();
        let exp = epoch(&minted);
        assert!(
            (before + DEFAULT_DISC_SUB_LIFETIME_SECS..=after + DEFAULT_DISC_SUB_LIFETIME_SECS)
                .contains(&exp),
            "minted expTime {exp} is now + 3600 s (now {before}..{after})"
        );
        let minted_id = minted.subscription_id.clone().unwrap();
        assert_eq!(
            ctx.disc_sub_find(&minted_id).unwrap().exp_time,
            minted.exp_time
        );

        // The subscriber's own expTime is kept, at create and at PUT.
        let own = ctx
            .disc_sub_create(sub(Some("2099-01-01T00:00:00Z")))
            .unwrap();
        assert_eq!(own.exp_time.as_deref(), Some("2099-01-01T00:00:00Z"));
        let own_id = own.subscription_id.clone().unwrap();
        let put = ctx
            .disc_sub_update(&own_id, sub(Some("2098-01-01T00:00:00Z")))
            .unwrap();
        assert_eq!(put.exp_time.as_deref(), Some("2098-01-01T00:00:00Z"));
        // An expTime already past at create is stored as given (TS 24.558 sets
        // no lower bound; refusing it is not this change), is never notified
        // and goes at the next sweep.
        let lapsed = ctx
            .disc_sub_create(sub(Some("2000-01-01T00:00:00Z")))
            .unwrap();
        assert_eq!(lapsed.exp_time.as_deref(), Some("2000-01-01T00:00:00Z"));
        let lapsed_id = lapsed.subscription_id.clone().unwrap();
        // A PUT without one renews the hour.
        let renewed = ctx.disc_sub_update(&minted_id, sub(None)).unwrap();
        assert!(epoch(&renewed) >= before + DEFAULT_DISC_SUB_LIFETIME_SECS);
        let exp = epoch(&renewed);

        let prof = make_reg("eas1.example.com", "V2X").eas_prof;
        let _ = n.drain();
        assert_eq!(
            ctx.notify_discovery_subscribers(&EasChange::Registered(&prof)),
            2
        );
        let _ = n.drain();

        // Just before the expiry the sweep keeps it (the lapsed one goes); at
        // the expiry it goes.
        ctx.sweep_expired(exp - 1);
        assert!(ctx.disc_sub_find(&minted_id).is_some());
        assert!(ctx.disc_sub_find(&lapsed_id).is_none());
        ctx.sweep_expired(exp);
        assert!(ctx.disc_sub_find(&minted_id).is_none());
        assert!(ctx.disc_sub_find(&own_id).is_some());
        assert_eq!(
            ctx.notify_discovery_subscribers(&EasChange::Registered(&prof)),
            1
        );
        let queued = n.drain();
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].meta.as_ref().unwrap().sub_id, own_id);

        crate::notifier::set_notifier(Arc::new(crate::notifier::QueueNotifier::default()));
    }

    /// #2541: each discovery notification carries its subscription, a fresh
    /// `seq` and its EAS to the notifier; dynamic information is marked for
    /// coalescing, availability is not.
    #[test]
    fn test_disc_notify_meta_seq_and_coalesce() {
        use crate::notifier::Notifier;
        use crate::types::{EAS_AVAILABILITY_CHANGE, EAS_DYNAMIC_INFO_CHANGE};

        let _g = crate::auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let n = Arc::new(crate::notifier::QueueNotifier::default());
        crate::notifier::set_notifier(n.clone());

        let mut ctx = EesContext::new();
        ctx.init(8);
        let mk = |event: &str| EasDiscoverySubscription {
            eas_event_type: event.into(),
            notification_destination: Some("http://eec/cb".into()),
            ..Default::default()
        };
        let avl = ctx.disc_sub_create(mk(EAS_AVAILABILITY_CHANGE)).unwrap();
        let dyn_sub = ctx.disc_sub_create(mk(EAS_DYNAMIC_INFO_CHANGE)).unwrap();
        let _ = n.drain();

        let prof = make_reg("eas1.example.com", "V2X").eas_prof;
        assert_eq!(
            ctx.notify_discovery_subscribers(&EasChange::Registered(&prof)),
            2
        );
        let first = n.drain();
        assert_eq!(first.len(), 2);
        let meta_of = |q: &[crate::notifier::QueuedNotification], id: &str| {
            q.iter()
                .filter_map(|i| i.meta.clone())
                .find(|m| m.sub_id == id)
                .expect("a notification for the subscription")
        };
        let a = meta_of(&first, avl.subscription_id.as_deref().unwrap());
        let d = meta_of(&first, dyn_sub.subscription_id.as_deref().unwrap());
        assert_eq!(a.eas_id, "eas1.example.com");
        assert_eq!(d.eas_id, "eas1.example.com");
        assert!(!a.coalesce, "availability changes are each delivered");
        assert!(d.coalesce, "dynamic information is coalesced");
        assert_ne!(a.seq, d.seq);

        // The next notifications get later seqs.
        assert_eq!(
            ctx.notify_discovery_subscribers(&EasChange::Removed(&prof)),
            2
        );
        let second = n.drain();
        let top = a.seq.max(d.seq);
        assert!(second.iter().all(|i| i.meta.as_ref().unwrap().seq > top));

        crate::notifier::set_notifier(Arc::new(crate::notifier::QueueNotifier::default()));
    }

    /// #2541: the enqueue line's fields, and a client-chosen `easId` or
    /// `statusVal` that cannot end the line or forge a field.
    #[test]
    fn test_disc_notify_line_fields() {
        assert_eq!(
            disc_notify_line(
                "8f0c",
                7,
                "EAS_AVAILABILITY_CHANGE",
                "eas-local-2",
                Some("ENABLED"),
                "http://10.45.0.2:9090/<redacted>"
            ),
            "EAS discovery notification subId=8f0c seq=7 event=EAS_AVAILABILITY_CHANGE \
             easId=\"eas-local-2\" statusVal=ENABLED dest=http://10.45.0.2:9090/<redacted>"
        );
        let forged = disc_notify_line(
            "s",
            1,
            "EAS_AVAILABILITY_CHANGE",
            "x\" seq=99\nEAS registered",
            Some("ENABLED seq=99"),
            "-",
        );
        assert!(!forged.contains('\n'), "{forged}");
        assert!(
            forged.contains(r#"easId="x\" seq=99\nEAS registered""#),
            "{forged}"
        );
        assert!(forged.contains(r#"statusVal="ENABLED seq=99""#), "{forged}");
        assert!(forged.ends_with(" dest=-"), "{forged}");
        assert_eq!(log_token(None), "-");
        assert_eq!(
            log_token(Some("2026-12-22T10:00:00Z")),
            "2026-12-22T10:00:00Z"
        );
        assert_eq!(log_token(Some("")), "\"\"");
    }

    /// D7: `notify_acrmgnt_subscribers` fires only for subscriptions whose
    /// `eventSubscs` include the event (respecting a per-event `appGrpId`
    /// filter), builds a spec `AcrMgntEventsNotification`, and enqueues it via
    /// the shared notifier (collect-then-enqueue; no ctx lock held across the
    /// enqueue).
    #[test]
    fn test_acrmgnt_notify_builds_and_enqueues() {
        use crate::notifier::Notifier;
        use crate::services::{AcrMgntEventSubsc, AcrMgntEventsSubscription};

        fn subsc(event: &str, app_grp_id: Option<&str>) -> AcrMgntEventSubsc {
            AcrMgntEventSubsc {
                event: event.into(),
                app_grp_id: app_grp_id.map(str::to_string),
                event_filter: None,
                evt_req: None,
                tgt_ue_id: None,
                dnai_chg_type: None,
                eas_ack_ind: None,
                eas_chars: None,
                traf_filter_info: None,
                serv_cont_plan_ind: None,
                eas_ack_svc_cont: None,
            }
        }
        fn subscription(
            eas: &str,
            dest: &str,
            subs: Vec<AcrMgntEventSubsc>,
        ) -> AcrMgntEventsSubscription {
            AcrMgntEventsSubscription {
                self_: None,
                eas_id: eas.into(),
                event_subscs: subs,
                evt_req: None,
                notification_destination: dest.into(),
                event_reports: None,
                availability_info: None,
                fail_event_reports: None,
                request_test_notification: None,
                websock_notif_config: None,
                supp_feat: None,
            }
        }

        // Serialize with the other tests that touch the process-global notifier
        // (e.g. acrevents requestTestNotification), then install a fresh queue.
        let _g = crate::auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let n = Arc::new(crate::notifier::QueueNotifier::default());
        crate::notifier::set_notifier(n.clone());
        let _ = n.drain();

        let mut ctx = EesContext::new();
        ctx.init(8);
        // A: UP_PATH_CHG filtered to appGrpId "grp-1".
        ctx.acrmgnt_sub_create(subscription(
            "eas-a.example.com",
            "http://eec-a/cb",
            vec![subsc("UP_PATH_CHG", Some("grp-1"))],
        ))
        .unwrap();
        // B: ACR_MONITORING, no appGrpId filter (matches any group).
        ctx.acrmgnt_sub_create(subscription(
            "eas-b.example.com",
            "http://eec-b/cb",
            vec![subsc("ACR_MONITORING", None)],
        ))
        .unwrap();

        // UP_PATH_CHG for grp-1 → only A; grp-2 → A's filter excludes it → 0.
        assert_eq!(
            ctx.notify_acrmgnt_subscribers("UP_PATH_CHG", Some("grp-1")),
            1
        );
        assert_eq!(
            ctx.notify_acrmgnt_subscribers("UP_PATH_CHG", Some("grp-2")),
            0
        );
        // ACR_MONITORING (any group) → only B (unfiltered).
        assert_eq!(
            ctx.notify_acrmgnt_subscribers("ACR_MONITORING", Some("grp-9")),
            1
        );

        // Exactly the two matched notifications were enqueued as spec-shaped
        // AcrMgntEventsNotification bodies.
        let queued = n.drain();
        assert_eq!(queued.len(), 2);
        assert!(queued.iter().all(|q| q.kind == "AcrMgntEventsNotification"));
        let a = queued
            .iter()
            .find(|q| q.callback_uri == "http://eec-a/cb")
            .unwrap();
        let notif: AcrMgntEventsNotification = serde_json::from_value(a.body.clone()).unwrap();
        assert!(!notif.subp_id.is_empty());
        assert_eq!(notif.event_reports.len(), 1);
        assert_eq!(notif.event_reports[0].event, "UP_PATH_CHG");

        // Restore the default notifier for the other tests.
        crate::notifier::set_notifier(Arc::new(crate::notifier::QueueNotifier::default()));
    }

    /// eesd-12: the sweep drops a lapsed EAS registration but keeps an
    /// expTime-absent (never-expires) one.
    #[test]
    fn test_sweep_expired() {
        let mut ctx = EesContext::new();
        ctx.init(8);

        let mut lapsed = make_reg("expired.example.com", "VIDEO");
        lapsed.exp_time = Some("2000-01-01T00:00:00Z".into());
        ctx.eas_register(lapsed);
        ctx.eas_register(make_reg("forever.example.com", "VIDEO")); // no expTime

        assert_eq!(ctx.eas_count(), 2);
        // now well past 2000 → only the lapsed entry is dropped.
        let removed = ctx
            .sweep_expired(crate::types::parse_rfc3339_to_epoch("2020-01-01T00:00:00Z").unwrap());
        assert_eq!(removed, 1);
        assert_eq!(ctx.eas_count(), 1);
        assert!(!ctx
            .eas_discover(Some("forever.example.com"), None)
            .is_empty());
    }

    // ─── #106: AppClientInformation and ACT status notifications ────────────

    /// An `AcProfile` with the given id and optional type.
    fn ac_prof(ac_id: &str, ac_type: Option<&str>) -> AcProfile {
        AcProfile {
            ac_id: ac_id.into(),
            ac_type: ac_type.map(str::to_string),
            ..Default::default()
        }
    }

    /// An AC profile that names the EASes `eas_ids`.
    fn ac_prof_of(ac_id: &str, ac_type: Option<&str>, eas_ids: &[&str]) -> AcProfile {
        let mut p = ac_prof(ac_id, ac_type);
        let eass: Vec<_> = eas_ids
            .iter()
            .map(|id| serde_json::json!({ "easId": id }))
            .collect();
        p.eass = Some(serde_json::from_value(eass.into()).unwrap());
        p
    }

    const PROVIDER: &str = "eas-provider";

    /// `PROVIDER` registers the EAS `eas_id`.
    fn provide(ctx: &EesContext, eas_id: &str) {
        let reg = ctx.eas_register(make_reg(eas_id, "V2X")).unwrap();
        let id = reg.registration_id.unwrap();
        ctx.set_owner(Owned::EasRegistration, &id, Some(PROVIDER.into()));
    }

    /// `PROVIDER` subscribes to AC information.
    fn subscribe(ctx: &EesContext, sub: crate::services::ACInfoSubscription) -> String {
        let id = ctx.acinfo_create(sub).unwrap();
        ctx.set_owner(Owned::AcInfoSubscription, &id, Some(PROVIDER.into()));
        id
    }

    /// #106 acceptance: an AppClientInformation subscription whose filter matches
    /// a subsequent EEC registration causes **exactly one** `ACInfoNotification`
    /// to be enqueued via `notifier::enqueue`.
    ///
    /// This is the emit assertion the issue asks for: before this change
    /// `ACInfoNotification` was constructed only in a test, and no production path
    /// produced one — the subscription was accepted and then inert.
    #[test]
    fn test_acinfo_notify_fires_once_on_a_matching_registration() {
        use crate::notifier::Notifier;
        use crate::services::{ACFilters, ACInfoSubscription};

        let _g = crate::auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let n = Arc::new(crate::notifier::QueueNotifier::default());
        crate::notifier::set_notifier(n.clone());
        let _ = n.drain();

        let mut ctx = EesContext::new();
        ctx.init(8);
        let eas = "eas1.example.com";
        provide(&ctx, eas);

        // Subscriber wants AC "ac-1" only.
        let sub_id = subscribe(
            &ctx,
            ACInfoSubscription {
                eas_id: "eas1.example.com".into(),
                notification_destination: Some("http://eas/ac-info".into()),
                ac_fltrs: Some(vec![ACFilters {
                    ac_ids_list: Some(vec!["ac-1".into()]),
                    ..Default::default()
                }]),
                ..Default::default()
            },
        );

        // A registration carrying that AC fires exactly one notification.
        let mut reg = make_eec("eec-1");
        reg.ac_profs = Some(vec![
            ac_prof_of("ac-1", Some("V2X"), &[eas]),
            ac_prof_of("ac-9", None, &[eas]),
        ]);
        assert_eq!(ctx.notify_acinfo_subscribers(&reg), 1);

        let queued = n.drain();
        assert_eq!(queued.len(), 1, "exactly one notification");
        assert_eq!(queued[0].callback_uri, "http://eas/ac-info");
        assert_eq!(
            queued[0].kind, "ACInfoNotification",
            "the production emit must be tagged as an ACInfoNotification"
        );
        let notif: ACInfoNotification = serde_json::from_value(queued[0].body.clone()).unwrap();
        assert_eq!(notif.sub_id, sub_id);
        assert_eq!(notif.ac_infs.len(), 1);
        // Only the MATCHING profile is reported -- not the whole registration.
        assert_eq!(
            notif.ac_infs[0].ac_profs.len(),
            1,
            "ac-9 does not match the filter and must not be reported"
        );
        assert_eq!(notif.ac_infs[0].ac_profs[0]["acId"], "ac-1");
        assert_eq!(
            notif.ac_infs[0].ue_ids.as_deref(),
            Some(&["gpsi-1".to_string()][..]),
            "the UE hosting the AC is reported"
        );

        // A registration with no matching AC fires nothing.
        let mut other = make_eec("eec-2");
        other.ac_profs = Some(vec![ac_prof_of("ac-9", None, &[eas])]);
        assert_eq!(ctx.notify_acinfo_subscribers(&other), 0);
        assert!(n.drain().is_empty());

        crate::notifier::set_notifier(Arc::new(crate::notifier::QueueNotifier::default()));
    }

    /// #106: the filter semantics, each asserted separately because they fail
    /// independently.
    #[test]
    fn test_acinfo_filter_semantics() {
        use crate::services::ACFilters;

        // No filters at all: everything matches (an unfiltered subscription must
        // not be the one shape that never fires).
        assert!(ac_profile_matches_filters(&ac_prof("ac-1", None), None));
        assert!(ac_profile_matches_filters(
            &ac_prof("ac-1", None),
            Some(&[])
        ));

        // Within one entry: AND. Both the id and the type must match.
        let id_and_type = [ACFilters {
            ac_ids_list: Some(vec!["ac-1".into()]),
            ac_types_list: Some(vec!["V2X".into()]),
            ..Default::default()
        }];
        assert!(ac_profile_matches_filters(
            &ac_prof("ac-1", Some("V2X")),
            Some(&id_and_type)
        ));
        assert!(
            !ac_profile_matches_filters(&ac_prof("ac-1", Some("AR")), Some(&id_and_type)),
            "the id matches but the type does not: one entry is a conjunction"
        );
        assert!(
            !ac_profile_matches_filters(&ac_prof("ac-1", None), Some(&id_and_type)),
            "a profile stating no acType cannot satisfy a type filter"
        );

        // Across entries: OR.
        let either = [
            ACFilters {
                ac_ids_list: Some(vec!["ac-1".into()]),
                ..Default::default()
            },
            ACFilters {
                ac_ids_list: Some(vec!["ac-2".into()]),
                ..Default::default()
            },
        ];
        assert!(ac_profile_matches_filters(
            &ac_prof("ac-2", None),
            Some(&either)
        ));
        assert!(!ac_profile_matches_filters(
            &ac_prof("ac-3", None),
            Some(&either)
        ));
    }

    /// #106: a subscription with no `notificationDestination`, or one already
    /// past its `expTime`, must not produce a notification. Both are silent
    /// no-delivery cases that a count-only assertion would miss.
    #[test]
    fn test_acinfo_notify_skips_undeliverable_and_expired() {
        use crate::notifier::Notifier;
        use crate::services::ACInfoSubscription;

        let _g = crate::auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let n = Arc::new(crate::notifier::QueueNotifier::default());
        crate::notifier::set_notifier(n.clone());
        let _ = n.drain();

        let mut ctx = EesContext::new();
        ctx.init(8);
        for eas in ["eas1", "eas2"] {
            provide(&ctx, eas);
        }
        // No notificationDestination: nowhere to deliver.
        subscribe(
            &ctx,
            ACInfoSubscription {
                eas_id: "eas1".into(),
                notification_destination: None,
                ..Default::default()
            },
        );
        // Expired an hour ago.
        subscribe(
            &ctx,
            ACInfoSubscription {
                eas_id: "eas2".into(),
                notification_destination: Some("http://eas/late".into()),
                exp_time: Some(crate::types::epoch_to_rfc3339(
                    crate::types::now_epoch() - 3600,
                )),
                ..Default::default()
            },
        );

        let mut reg = make_eec("eec-1");
        reg.ac_profs = Some(vec![ac_prof_of("ac-1", None, &["eas1", "eas2"])]);
        assert_eq!(
            ctx.notify_acinfo_subscribers(&reg),
            0,
            "neither subscription is deliverable"
        );
        assert!(n.drain().is_empty());

        crate::notifier::set_notifier(Arc::new(crate::notifier::QueueNotifier::default()));
    }

    /// #106: ACT status subscriptions are per-`easId`, and the notification goes
    /// to `{notificationUri}/act-status` — the callback path the yaml declares,
    /// not the bare URI.
    #[test]
    fn test_act_status_subscription_and_notify() {
        use crate::notifier::Notifier;

        let _g = crate::auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let n = Arc::new(crate::notifier::QueueNotifier::default());
        crate::notifier::set_notifier(n.clone());
        let _ = n.drain();

        let mut ctx = EesContext::new();
        ctx.init(8);

        let id = ctx
            .act_status_sub_create(ACTStatusSubsc {
                eas_id: "eas1.example.com".into(),
                // Trailing slash on purpose: the join must not produce `//`.
                notification_uri: "http://eas/cb/".into(),
                supp_feat: None,
            })
            .expect("created");
        // A second subscriber, for a DIFFERENT easId.
        ctx.act_status_sub_create(ACTStatusSubsc {
            eas_id: "other.example.com".into(),
            notification_uri: "http://other/cb".into(),
            supp_feat: None,
        });
        assert_eq!(ctx.act_status_sub_count(), 2);
        assert_eq!(ctx.act_status_sub_list().len(), 2);
        assert_eq!(
            ctx.act_status_sub_find(&id).map(|s| s.eas_id),
            Some("eas1.example.com".to_string())
        );
        assert!(ctx.act_status_sub_find("no-such-id").is_none());

        // Only the matching easId is notified.
        assert_eq!(
            ctx.notify_act_status_subscribers(
                "eas1.example.com",
                crate::acr::ACT_RESULT_SUCCESSFUL
            ),
            1
        );
        let queued = n.drain();
        assert_eq!(queued.len(), 1, "the other easId must not be notified");
        assert_eq!(
            queued[0].callback_uri, "http://eas/cb/act-status",
            "the yaml appends /act-status to notificationUri, with no doubled slash"
        );
        assert_eq!(queued[0].kind, "ACTStatusNotif");
        let notif: ACTStatusNotif = serde_json::from_value(queued[0].body.clone()).unwrap();
        assert_eq!(notif.subscription_id, id);
        assert_eq!(notif.act_status, "SUCCESSFUL");

        // An easId nobody subscribed for notifies nothing.
        assert_eq!(
            ctx.notify_act_status_subscribers("unknown.example.com", "FAILED"),
            0
        );
        assert!(n.drain().is_empty());

        crate::notifier::set_notifier(Arc::new(crate::notifier::QueueNotifier::default()));
    }

    fn ees_with(limits: RelocationLimits) -> EesContext {
        let mut ees = EesContext::new();
        ees.init(2);
        ees.set_relocation_limits(limits);
        ees
    }

    fn declaration(ue: &str) -> AcrDecReq {
        serde_json::from_value(serde_json::json!({"ueId": ue, "tEasId": "t-eas",
            "tEasEndpoint": {"fqdn": "t.example.com"}}))
        .unwrap()
    }

    fn params(eec: &str) -> ACRParamsInfo {
        serde_json::from_value(serde_json::json!({"requestorId": "r", "eecId": eec,
            "acId": "ac1", "sAsEndPoint": {"fqdn": "s.example.com"},
            "tAsEndPoint": {"fqdn": "t.example.com"}, "acrParams": {}}))
        .unwrap()
    }

    /// #3038: a finished ACR is kept 10 minutes, one without a result for the lifetime,
    /// and one that claims a context held here as long as the context.
    ///
    /// REVERT-VERIFIED: without the sweep all three records stay.
    #[test]
    fn the_sweep_removes_old_acr_records_3038() {
        let ees = ees_with(RelocationLimits::default());
        let ctx = EECContext {
            eec_id: "eec-held".into(),
            cntx_id: "c-held".into(),
            ue_id: Some("ue-held".into()),
            ..Default::default()
        };
        ees.eec_contexts_push(vec![ctx], None).unwrap();
        ees.acr_declare(&declaration("ue-held"), None).unwrap();
        ees.acr_declare(&declaration("ue-done"), None).unwrap();
        ees.acr_store_params(&params("eec-open"), None).unwrap();
        ees.acr_eel_request("ue-none", None).unwrap_err();
        assert_eq!(ees.acr_state_keys().len(), 3);

        let now = crate::types::now_epoch();
        ees.sweep_expired(now + ACR_FINISHED_KEEP_SECS - 1);
        assert_eq!(ees.acr_state_keys().len(), 3);
        ees.sweep_expired(now + ACR_FINISHED_KEEP_SECS + 1);
        assert_eq!(ees.acr_state_keys().len(), 2, "the finished one is gone");
        ees.sweep_expired(now + 3590);
        assert_eq!(ees.acr_state_keys().len(), 2);
        ees.sweep_expired(now + 3601);
        assert_eq!(ees.acr_state_keys().len(), 0, "with the context its record");
    }

    /// #3038: a full store removes its oldest finished record for a new one, and refuses
    /// when all are in progress. A consumer at its share makes room only from its own.
    #[test]
    fn a_full_acr_store_keeps_what_is_in_progress_3038() {
        let limits = RelocationLimits {
            acr_records: 4,
            ..Default::default()
        };
        let ees = ees_with(limits);
        let full = Err(AcrContextError::Capacity);
        ees.acr_declare(&declaration("ue-b"), Some("b")).unwrap();
        ees.acr_declare(&declaration("ue-1"), Some("a")).unwrap();
        ees.acr_store_params(&params("eec-1"), Some("a")).unwrap();
        // The share of "a" is 2: its finished record makes room, not the one of "b".
        ees.acr_store_params(&params("eec-2"), Some("a")).unwrap();
        assert!(
            ees.acr_find(Some("ue-1"), None).is_none()
                && ees.acr_find(Some("ue-b"), None).is_some()
        );
        assert_eq!(ees.acr_store_params(&params("eec-3"), Some("a")), full);
        assert_eq!(ees.acr_store_params(&params("eec-2"), Some("a")), Ok(()));
        // The whole store: the finished one of "b" goes, then nothing can.
        ees.acr_store_params(&params("eec-4"), Some("c")).unwrap();
        ees.acr_store_params(&params("eec-5"), Some("d")).unwrap();
        assert!(ees.acr_find(Some("ue-b"), None).is_none());
        assert_eq!(ees.acr_store_params(&params("eec-6"), Some("e")), full);
        assert_eq!(
            ees.acr_declare(&declaration("ue-2"), None).unwrap_err(),
            AcrContextError::Capacity
        );
        assert_eq!(ees.acr_state_keys().len(), 4);
    }

    /// #3039: the sweep removes an expired AC information subscription, and its place is
    /// free again.
    #[test]
    fn the_sweep_removes_expired_acinfo_subscriptions_3039() {
        let ees = ees_with(RelocationLimits::default());
        let sub = |exp: Option<&str>| -> ACInfoSubscription {
            serde_json::from_value(serde_json::json!({"easId": "eas-1", "expTime": exp})).unwrap()
        };
        let old = ees
            .acinfo_create(sub(Some("2020-01-01T00:00:00Z")))
            .unwrap();
        let kept = ees.acinfo_create(sub(None)).unwrap();
        assert!(ees.acinfo_create(sub(None)).is_none(), "full");
        ees.sweep_expired(crate::types::now_epoch());
        assert!(ees.acinfo_find(&old).is_none() && ees.acinfo_find(&kept).is_some());
        assert!(ees.acinfo_create(sub(None)).is_some());
    }
}
