//! Change notification of provisioned data: from the UDR's Nudr_DM_Notify to the
//! Nudm_SDM_Notification of the AMF and the SMF (#1775, #2783), made durable (#1836).
//!
//! TS 23.502 §4.5.1: "Whenever the user profile is changed for a user in the
//! UDM/UDR and the changes affect the user profile in the AMF, the UDM shall notify
//! these changes to the affected AMF by the means of invoking
//! Nudm_SDM_Notification". The AMF subscribes to the UE's `am-data` at registration
//! (`POST /nudm-sdm/v2/{supi}/sdm-subscriptions`, #1748). The change itself is
//! provisioned in the UDR, so this UDM learns of it from the UDR.
//!
//! §4.5.2 says the same of the SMF, which subscribes to the `sm-data` of a session.
//! The AMF and the SMSF subscribe to the short message service, `sms-data` and `sms-mng-data`
//! (TS 23.502 §4.13.3.1, #3865).
//! The NWDAF and the DCCF subscribe to the user consent, `uc-data` (TS 23.288 §6.2.9).
//! What is said of am-data below holds for each of the `DATA_SETS`.
//!
//! # The UDR leg
//!
//! While at least one SDM subscription of a SUPI monitors provisioned data, this UDM
//! holds one subscription for that SUPI at the UDR
//! (`POST /nudr-dr/v2/subscription-data/subs-to-notify`, TS 29.505 §5.2.20 /
//! §5.4.2.6), monitoring each of the `DATA_SETS` in
//! `/subscription-data/{supi}`. Its
//! `callbackReference` is `/nudm-callback/v1/{supi}/udr-data-change/{token}`, with a
//! token minted per leg: the UDR sends no access token with a notification
//! (TS 33.501 §13.4.1), so the token is what admits it (#1421). No `ueId` is
//! given, so the UDR tells this leg of changes of these only, not of every change of
//! the UE's data.
//!
//! The leg is there before an SDM subscribe is answered 201 ([`leg_is_made`]): the
//! consumer reads the data after it, and a change from then on has to reach this UDM.
//! Without the leg the consumer is refused. After an unsubscribe the legs are reconciled
//! off the answer ([`spawn_reconcile`]). The reconciles of one SUPI run one at a time, so
//! two of them cannot both create a leg. A leg whose SUPI has no am-data subscription any
//! more is deleted at the UDR (a 404 there means it is gone already).
//!
//! # The notification
//!
//! [`handle_udr_data_change`]: the UDR's `DataChangeNotify` carries `ChangeItem`s
//! per changed am-data member (`op`, `path`, `newValue`, `origValue`; arrays
//! replaced whole, TS 29.503 §5.2.2.5.2). This UDM sends them on, unchanged, in a
//! `ModificationNotification` (TS 29.503 §6.1.6.2.21) to the `callbackReference` of
//! each SDM subscription of the SUPI that monitors the data set, naming
//! `/nudm-sdm/v2/{supi}/am-data` and the subscription's id. A subscription to the
//! sm-data of one DNN and slice is told of a change of that part only
//! (`notify_items`). The answers
//! (TS 29.503 Table 6.1.5.2-3):
//! - 2xx: delivered, and never sent to that consumer again;
//! - 404: the subscription is gone at the consumer; it is removed here, and the leg
//!   reconciled;
//! - 408, 429, any 5xx, or no answer: resent to that consumer with backoff (#1836,
//!   `retry_backoff`), for at most `retry_window`; then given up and logged;
//! - any other 4xx: a refusal, not resent. amfd answers 400 for a change it cannot
//!   apply (DECISIONS 2026-11-18-030000), and resending it would only be refused
//!   again.
//!
//! # Accepted, then delivered (#1775 review MAJOR-1)
//!
//! The UDR is answered 204 as soon as the notification is validated (token, body),
//! queued and written to the state file, before any consumer is tried. Acknowledging
//! on acceptance is the option taken over making delivery idempotent: a
//! `ModificationNotification` carries no sequence number or change id the AMF could
//! deduplicate on (TS 29.503 §6.1.6.2.21).
//!
//! Each SUPI has one queue and at most one worker emptying it (`enqueue_locked`,
//! `delivery`). A consumer is told the changes one at a time, in the order the UDR
//! sent them: a later change cannot overtake an earlier one, and that includes a
//! resent one (#1836): its next change waits until it has answered, or been given up.
//! The other consumers do not wait for it (#3983): after a restart of an AMF the
//! subscription of its old address is still there. One that answered 2xx is struck from the
//! change's pending set, so a retry for another consumer never reaches it twice. A
//! resend after a timeout can reach a consumer that did apply the first copy; in
//! order, that is a no-op at amfd ("Retries are idempotent", amfd `sdm_notify.rs`:
//! ADD/REPLACE set the member to its value, a REMOVE of an absent member changes
//! nothing). A queue holds at most [`MAX_QUEUED_PER_SUPI`] notifications. One more takes the
//! place of the oldest one if only consumers that do not answer still wait for that; else it
//! is answered 503, and the UDR resends it at its next pass.
//!
//! # Durability (#1836)
//!
//! With a state file (`--state-file` / `NEXTGCORE_UDM_STATE_FILE`) every SDM
//! subscription, every leg (path, token, callback, expiry), every SUPI's queue
//! (with each change's pending consumers) and every SUPI's `Told` am-data is written
//! before the operation that changed it is answered (`STATE_LOCK`), and restored at
//! start ([`init_state`]). So after a restart the UDR's notifications on a leg are
//! still admitted, an accepted change is still delivered, and the AMF's SDM
//! subscription is still served. Without a state file all of it is memory-only, as
//! before.
//!
//! The file is an append-only log (#1896, [`nextgcore_core::state_log`]): a write appends
//! only the records it names (`Rec`: one SDM subscription, one SUPI's leg, queue
//! or told am-data) as one checksummed line, `fdatasync`ed before the answer, and
//! the log is compacted once it outgrows twice its live size. A write therefore
//! costs the same at 10 000 subscribers as at 100. A #1836 snapshot file is
//! migrated at the first start.
//!
//! The UDR drops a leg on its own: on its `expiry` (TS 29.504 §5.2.2.6.2, which
//! this UDM suggests and refreshes by PATCH, §5.2.2.6.2 last paragraph), or after an
//! hour of failed notifications. [`refresh_legs`] PATCHes each leg periodically; a
//! 404 means it is gone, and the leg is made again. What the AMF missed while it
//! was gone is re-derived (`resync`): this UDM keeps the am-data as the UDR last
//! told it (`Told`), reads the am-data again after the new leg is made, and tells
//! the AMF the member-by-member difference.

use crate::context::{udm_self, UdmSdmSubscription};
use nextgcore_sbi::log_redact::log_ue;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::subscriber::Subscriber;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

mod delivery;
pub(crate) mod information;
pub(crate) mod slice_change;

/// The path segment of the UDR data-change callback; the leg's token follows it,
/// so the shared log redaction hides it.
pub const UDR_DATA_CHANGE_SEGMENT: &str = "udr-data-change";

/// The bound on one consumer call, and on what a consumer waits for the UDR.
const CALL_TIMEOUT: Duration = Duration::from_secs(3);

/// The bound on one UDR call. The SBI client needs 5 s to see that an address is gone, and asks
/// another UDR then (#3984): with less time each call ends before that and goes there again.
const UDR_TIMEOUT: Duration = Duration::from_secs(12);

/// The provisioned data sets whose changes are told: the name at this UDM (TS 29.503
/// §6.1.3.1) and the one at the UDR (TS 29.505 §5.2.1).
const DATA_SETS: [(&str, &str); 6] = [
    ("am-data", "am-data"),
    ("smf-select-data", "smf-selection-subscription-data"),
    ("sm-data", "sm-data"),
    ("uc-data", "uc-data"),
    ("sms-data", "sms-data"),
    ("sms-mng-data", "sms-mng-data"),
];

/// Of the [`DATA_SETS`], by the name at this UDM: the `ChangeItem`s, or the whole data.
type BySet<T> = BTreeMap<String, T>;

/// This UDM's subscription at the UDR for one SUPI's provisioned data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UdrLeg {
    /// The created resource's path at the UDR, for the PATCH and the DELETE.
    subscription_path: String,
    /// The token in the leg's `callbackReference`.
    token: String,
    /// The `callbackReference` the UDR holds for the leg (#1836): a restart on a new
    /// address re-points it.
    #[serde(default)]
    callback_reference: String,
    /// The expiry last confirmed by the UDR (TS 29.504 §5.2.2.6.2), if any.
    #[serde(default)]
    expiry: Option<String>,
    /// The resources it monitors; empty for a leg from before #2783, which monitors
    /// am-data only until its refresh.
    #[serde(default)]
    monitored: Vec<String>,
}

/// SUPI -> its UDR leg. Bounded by the SUPIs with an SDM subscription, which the
/// context caps (`max_num_of_sdm_subscriptions`).
///
/// Test lock: `crate::test_support::CONTEXT_GUARD`.
static LEGS: Mutex<Option<HashMap<String, UdrLeg>>> = Mutex::new(None);

/// SUPI -> the lock its reconciles take (deliveries are ordered by the SUPI's
/// single worker instead, [`QUEUES`]). An entry is dropped when no
/// one else holds it, so the map does not outgrow [`LEGS`]'s SUPIs.
static SUPI_LOCKS: Mutex<Option<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> = Mutex::new(None);

/// Spawned reconciles and delivery workers not yet finished; tests wait for none
/// ([`wait_idle`]).
static IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);

/// The most accepted notifications of one SUPI waiting for delivery. For one more the oldest
/// is given up, or it is answered 503 (`enqueue_locked`).
pub const MAX_QUEUED_PER_SUPI: usize = 32;

/// One accepted notification waiting for delivery.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Queued {
    /// Tells it from the others, in this process only.
    #[serde(skip, default = "next_change_id")]
    id: u64,
    /// What it changes.
    #[serde(deserialize_with = "saved_changes")]
    changes: BySet<Vec<Value>>,
    /// The SDM subscriptions still to be told (#1836): `None` until the worker takes the
    /// change, for every subscription of the SUPI to provisioned data at that time. One that
    /// answered is never told again.
    #[serde(default)]
    pending: Option<BTreeSet<String>>,
    /// #3959: the mark for the subscribed slices in it, if they change and the UDR has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    slices_changed: Option<String>,
}

fn next_change_id() -> u64 {
    static LAST: AtomicU64 = AtomicU64::new(0);
    LAST.fetch_add(1, Ordering::Relaxed)
}

/// The `changes` of a [`Queued`]; those of a state file from before #2783 are to am-data.
fn saved_changes<'de, D: serde::Deserializer<'de>>(d: D) -> Result<BySet<Vec<Value>>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Saved {
        AmData(Vec<Value>),
        BySet(BySet<Vec<Value>>),
    }
    Ok(match Saved::deserialize(d)? {
        Saved::AmData(changes) => BySet::from([("am-data".to_string(), changes)]),
        Saved::BySet(changes) => changes,
    })
}

/// The `docs` of a [`Told`]; in a state file from before #2783 it is `doc`, the am-data.
fn saved_docs<'de, D: serde::Deserializer<'de>>(d: D) -> Result<BySet<Value>, D::Error> {
    let saved = Option::<BySet<Value>>::deserialize(d)?.unwrap_or_default();
    let known = |set: &String| DATA_SETS.iter().any(|(ours, _)| ours == set);
    if saved.keys().all(known) {
        return Ok(saved);
    }
    let am_data = saved.into_iter().collect();
    Ok(BySet::from([(
        "am-data".to_string(),
        Value::Object(am_data),
    )]))
}

/// SUPI -> the accepted changes waiting for delivery, oldest first. An entry
/// exists exactly while that SUPI's worker runs ([`enqueue_locked`]), so the map is
/// bounded by the SUPIs with a leg ([`LEGS`]: only a leg's token is accepted), and
/// each queue by the one in delivery plus [`MAX_QUEUED_PER_SUPI`] waiting (plus one
/// re-derived change, [`resync`]).
///
/// Test lock: `crate::test_support::CONTEXT_GUARD`.
static QUEUES: Mutex<Option<HashMap<String, VecDeque<Queued>>>> = Mutex::new(None);

/// The [`DATA_SETS`] of one SUPI as the UDR last told them (#1836): read after the leg is
/// made, then advanced by every accepted change. It is what a re-made leg diffs the
/// data read then against, so a change the UDR made while the old leg was gone
/// still reaches the consumer.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct Told {
    /// A data set is missing until read, and after a change it cannot follow (then the
    /// next read takes its place, telling nothing).
    #[serde(default, alias = "doc", deserialize_with = "saved_docs")]
    docs: BySet<Value>,
    /// Bumped on every accepted change, so a read that a change overtook is retaken.
    #[serde(default)]
    seq: u64,
    /// The read is still to be made ([`refresh_legs`] retries it).
    #[serde(default)]
    resync: bool,
    /// #2790: the members of the am-data for the UE itself whose change is still to be sent
    /// ([`information`]), with `seq` at the change. A UDM of an older version leaves this and
    /// the next member out when it reads the record.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    waiting: BTreeMap<String, u64>,
    /// #2790: the UE parameters that the UE acknowledged last.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    acknowledged: Option<information::UeParameters>,
}

impl Told {
    /// What stays when the SUPI has no leg any more: what its UE acknowledged.
    fn without_leg(&self) -> Option<Told> {
        let acknowledged = Some(self.acknowledged.clone()?);
        Some(Told {
            acknowledged,
            ..Told::default()
        })
    }
}

/// SUPI -> its [`Told`]. Exists while the SUPI has a leg or one is being made, so bounded
/// like [`LEGS`]. After that only what its UE acknowledged is kept, if anything: one small
/// entry for a subscriber with UE parameters (`information::sweep_acknowledged`).
///
/// Test lock: `crate::test_support::CONTEXT_GUARD`.
static TOLD: Mutex<Option<HashMap<String, Told>>> = Mutex::new(None);

/// Serialises every change to the persisted state with its write (#1836): a change
/// and the snapshot that holds it are one step, so an answer given after it is never
/// for state a crash could lose, and two writers cannot interleave snapshots. Taken
/// before any std lock above, never while holding one.
///
/// Test lock: `crate::test_support::CONTEXT_GUARD`.
static STATE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The state log (#1896, [`nextgcore_core::state_log`]), `None` for memory-only.
static STATE_LOG: Mutex<Option<Arc<Mutex<nextgcore_core::state_log::StateLog>>>> = Mutex::new(None);

/// Bumped by a (simulated) restart: a worker of an older generation stops without
/// touching state.
static GENERATION: AtomicU64 = AtomicU64::new(0);

/// Tests only: a delivery task panics instead of sending (#1896 follow-up), to show a
/// delivery that ends without an answer is resent, not dropped.
#[cfg(test)]
static PANIC_DELIVERY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The first wait before a consumer's notification is resent, in ms (doubling).
static RETRY_BASE_MS: AtomicU64 = AtomicU64::new(1_000);
/// The longest wait between two resends.
const RETRY_MAX_WAIT: Duration = Duration::from_secs(60);
/// How long a consumer's notification is resent before it is given up, in ms.
static RETRY_WINDOW_MS: AtomicU64 = AtomicU64::new(600_000);
/// A notification is tried at least this often before it is given up.
const RETRY_MIN_TRIES: u32 = 3;

/// The wait before resend `attempt` (1-based): [`RETRY_BASE_MS`] doubling, at most
/// [`RETRY_MAX_WAIT`].
pub(crate) fn retry_backoff(attempt: u32) -> Duration {
    let base = Duration::from_millis(RETRY_BASE_MS.load(Ordering::SeqCst));
    base.saturating_mul(1u32 << attempt.saturating_sub(1).min(16))
        .min(RETRY_MAX_WAIT)
}

/// Tests: [`RETRY_BASE_MS`] is another one until this is dropped.
#[cfg(test)]
pub(crate) struct RetryBaseForTest(u64);

#[cfg(test)]
impl RetryBaseForTest {
    pub(crate) fn set(ms: u64) -> Self {
        Self(RETRY_BASE_MS.swap(ms, Ordering::SeqCst))
    }
}

#[cfg(test)]
impl Drop for RetryBaseForTest {
    fn drop(&mut self) {
        RETRY_BASE_MS.store(self.0, Ordering::SeqCst);
    }
}

/// How long a consumer's notification is resent before it is given up: ten minutes,
/// so an AMF restart is ridden out, while the changes for a dead AMF do not fill the SUPI's
/// queue for long (and a dead AMF's subscription goes on its next 404).
fn retry_window() -> Duration {
    Duration::from_millis(RETRY_WINDOW_MS.load(Ordering::SeqCst))
}

fn lock<T>(m: &'static Mutex<Option<T>>) -> std::sync::MutexGuard<'static, Option<T>> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn leg(supi: &str) -> Option<UdrLeg> {
    lock(&LEGS).as_ref().and_then(|m| m.get(supi).cloned())
}

fn set_leg(supi: &str, leg: Option<UdrLeg>) {
    let mut map = lock(&LEGS);
    let map = map.get_or_insert_with(HashMap::new);
    match leg {
        Some(l) => map.insert(supi.to_string(), l),
        None => map.remove(supi),
    };
}

fn told(supi: &str) -> Option<Told> {
    lock(&TOLD).as_ref().and_then(|m| m.get(supi).cloned())
}

fn set_told(supi: &str, told: Option<Told>) {
    let mut map = lock(&TOLD);
    let map = map.get_or_insert_with(HashMap::new);
    match told {
        Some(t) => map.insert(supi.to_string(), t),
        None => map.remove(supi),
    };
}

fn supi_lock(supi: &str) -> Arc<tokio::sync::Mutex<()>> {
    let mut map = SUPI_LOCKS.lock().unwrap_or_else(|e| e.into_inner());
    map.get_or_insert_with(HashMap::new)
        .entry(supi.to_string())
        .or_default()
        .clone()
}

/// Drop `supi`'s lock entry when `held` (the caller's clone) and the map's are its
/// only holders and the SUPI has no leg.
fn release_supi_lock(supi: &str, held: Arc<tokio::sync::Mutex<()>>) {
    let mut map = SUPI_LOCKS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(map) = map.as_mut() {
        if Arc::strong_count(&held) == 2 && leg(supi).is_none() {
            map.remove(supi);
        }
    }
}

// ---------------------------------------------------------------------------
// The state file (#1836)
// ---------------------------------------------------------------------------

/// One persisted SDM subscription (TS 29.503 §6.1.6.2.3 `SdmSubscription`, the
/// members this UDM holds).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SavedSdmSubscription {
    id: String,
    supi: String,
    #[serde(default)]
    nf_instance_id: Option<String>,
    #[serde(default)]
    callback_reference: Option<String>,
    monitored_resource_uris: Vec<String>,
    /// #2733: absent in a record written before it.
    #[serde(default)]
    filter: crate::sm_data::SdmFilter,
    /// #3913: absent in a record written before it.
    #[serde(default)]
    slice_groups: bool,
    /// #1865 (R32 on #1936 M1): the verified consumer that created it, so it is
    /// still that consumer's after a restart. Absent in a record written before
    /// #1865; see [`restored_owner`].
    #[serde(default)]
    owner: Option<String>,
    /// #2770. A record written before has neither this nor `expiry`: its NF is
    /// looked for, as if it had asked for `implicitUnsubscribe`.
    #[serde(default = "implicit_before_2770")]
    implicit: bool,
    #[serde(default)]
    expiry: Option<u64>,
    #[serde(default)]
    unregistered_expiry: Option<u64>,
}

fn implicit_before_2770() -> bool {
    true
}

/// The owner a restored SDM subscription is bound to (#1865, R32 on #1936 M1).
///
/// A record written since #1865 carries its verified creator. One written
/// before has none, and under production an ownerless subscription is frozen:
/// its AMF would get 403 on Unsubscribe forever and nothing caps its lifetime.
/// Such a record is bound to the `nfInstanceId` it was created with (mandatory
/// in `SdmSubscription`, TS 29.503 §6.1.6.2.3): the one subscriber it names,
/// which is the AMF that will next unsubscribe, proving that NF instance.
/// Adopting the first verified caller instead would hand the subscription to
/// any NF that learned its ID before its own AMF came back.
fn restored_owner(saved: &SavedSdmSubscription) -> Option<String> {
    saved.owner.clone().or_else(|| {
        saved
            .nf_instance_id
            .clone()
            .filter(|id| !id.trim().is_empty())
    })
}

/// The state as restored: #1836's snapshot document, and what a replay of the
/// log (#1896) builds.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Snapshot {
    #[serde(default)]
    sdm_subscriptions: Vec<SavedSdmSubscription>,
    #[serde(default)]
    legs: HashMap<String, UdrLeg>,
    #[serde(default)]
    queues: HashMap<String, VecDeque<Queued>>,
    #[serde(default)]
    told: HashMap<String, Told>,
    #[serde(default)]
    ee_subscriptions: Vec<crate::ee_state::Saved>,
}

/// One record of the persisted state (#1896): what a write names, so it writes
/// only these, never the whole state.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Rec<'a> {
    /// The SDM subscription with this id.
    Sub(&'a str),
    /// This SUPI's UDR leg.
    Leg(&'a str),
    /// This SUPI's queue.
    Queue(&'a str),
    /// This SUPI's [`Told`] am-data.
    Told(&'a str),
    /// The EE subscription with this id.
    Ee(&'a str),
}

fn saved(s: UdmSdmSubscription) -> SavedSdmSubscription {
    SavedSdmSubscription {
        id: s.id,
        supi: s.supi,
        nf_instance_id: s.nf_instance_id,
        callback_reference: s.callback_reference,
        monitored_resource_uris: s.monitored_resource_uris,
        filter: s.filter,
        slice_groups: s.slice_groups,
        owner: s.owner,
        implicit: s.implicit,
        expiry: s.expiry,
        unregistered_expiry: s.unregistered_expiry,
    }
}

/// The log operation putting `rec` as it is now in memory, or deleting it when it
/// is not there.
fn record_op(rec: Rec<'_>) -> Value {
    let (t, k, v) = match rec {
        Rec::Sub(id) => {
            let ctx = udm_self();
            let found = ctx
                .read()
                .ok()
                .and_then(|c| c.sdm_subscription_find_by_id(id));
            ("sub", id, found.map(|s| serde_json::to_value(saved(s))))
        }
        Rec::Leg(supi) => ("leg", supi, leg(supi).map(serde_json::to_value)),
        Rec::Queue(supi) => {
            let q = lock(&QUEUES)
                .as_ref()
                .and_then(|m| m.get(supi).cloned())
                .filter(|q| !q.is_empty());
            #[cfg(test)]
            if q.is_none() {
                note_queue_removal_for_test(supi);
            }
            ("queue", supi, q.map(serde_json::to_value))
        }
        Rec::Told(supi) => ("told", supi, told(supi).map(serde_json::to_value)),
        Rec::Ee(id) => (
            "ee",
            id,
            crate::ee_state::saved(id).map(serde_json::to_value),
        ),
    };
    match v.and_then(Result::ok) {
        Some(v) => json!({"t": t, "k": k, "v": v}),
        None => json!({"t": t, "k": k}),
    }
}

/// One put per live record: what a compaction writes.
fn all_ops() -> Vec<Value> {
    let subs: Vec<String> = {
        let ctx = udm_self();
        let guard = ctx.read().ok();
        guard
            .map(|c| c.sdm_subscriptions_all())
            .unwrap_or_default()
            .into_iter()
            .map(|s| s.id)
            .collect()
    };
    let legs: Vec<String> = keys_of(&LEGS);
    let queues: Vec<String> = keys_of(&QUEUES);
    let told: Vec<String> = keys_of(&TOLD);
    let mut ops: Vec<Value> = subs.iter().map(|id| record_op(Rec::Sub(id))).collect();
    ops.extend(legs.iter().map(|s| record_op(Rec::Leg(s))));
    ops.extend(queues.iter().map(|s| record_op(Rec::Queue(s))));
    ops.extend(told.iter().map(|s| record_op(Rec::Told(s))));
    let ee = crate::ee_state::ids();
    ops.extend(ee.iter().map(|id| record_op(Rec::Ee(id))));
    ops.retain(|op| op.get("v").is_some());
    ops
}

fn keys_of<T>(m: &'static Mutex<Option<HashMap<String, T>>>) -> Vec<String> {
    let mut k: Vec<String> = lock(m)
        .as_ref()
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();
    k.sort();
    k
}

/// The state the log's operations build, in order; an operation that is not one
/// of this UDM's records is corruption.
fn replay(ops: Vec<Value>) -> Result<Snapshot, String> {
    let mut subs: std::collections::BTreeMap<String, SavedSdmSubscription> = Default::default();
    let mut ee: std::collections::BTreeMap<String, crate::ee_state::Saved> = Default::default();
    let mut snap = Snapshot::default();
    for (n, op) in ops.into_iter().enumerate() {
        let bad = |why: &str| format!("state log operation {n}: {why}");
        let t = op
            .get("t")
            .and_then(Value::as_str)
            .ok_or_else(|| bad("no kind"))?;
        let k = op
            .get("k")
            .and_then(Value::as_str)
            .ok_or_else(|| bad("no key"))?
            .to_string();
        let v = op.get("v").cloned();
        fn de<T: serde::de::DeserializeOwned>(v: Value) -> Result<T, String> {
            serde_json::from_value(v).map_err(|e| e.to_string())
        }
        match (t, v) {
            ("sub", Some(v)) => {
                subs.insert(k, de(v).map_err(|e| bad(&e))?);
            }
            ("sub", None) => {
                subs.remove(&k);
            }
            ("leg", Some(v)) => {
                snap.legs.insert(k, de(v).map_err(|e| bad(&e))?);
            }
            ("leg", None) => {
                snap.legs.remove(&k);
            }
            ("queue", Some(v)) => {
                snap.queues.insert(k, de(v).map_err(|e| bad(&e))?);
            }
            ("queue", None) => {
                snap.queues.remove(&k);
            }
            ("told", Some(v)) => {
                snap.told.insert(k, de(v).map_err(|e| bad(&e))?);
            }
            ("told", None) => {
                snap.told.remove(&k);
            }
            // Without what is wrong in it: it may name the callback.
            ("ee", Some(v)) => {
                ee.insert(k, de(v).map_err(|_| bad("not an EE subscription"))?);
            }
            ("ee", None) => {
                ee.remove(&k);
            }
            (other, _) => return Err(bad(&format!("unknown kind {other}"))),
        }
    }
    snap.sdm_subscriptions = subs.into_values().collect();
    snap.ee_subscriptions = ee.into_values().collect();
    Ok(snap)
}

/// Take [`STATE_LOCK`]: hold it across a change to the persisted state and its
/// [`persist_locked`].
pub(crate) async fn state_lock() -> tokio::sync::MutexGuard<'static, ()> {
    STATE_LOCK.lock().await
}

/// Write `recs` as they are now in memory to the state log (a no-op without
/// one), durably, before the caller answers: one appended line, so the cost is
/// the size of these records, whatever the size of the state (#1896). When the
/// log is due, it is compacted after the write. A compaction that fails is
/// logged: the write itself is already durable. An append that fails, for example
/// because the file was removed, is made good by writing the whole state anew; only
/// when that fails too is it an error (#2978). The caller holds [`STATE_LOCK`]
/// (`_held`) across the change and this write.
pub(crate) async fn persist_locked(
    _held: &tokio::sync::MutexGuard<'static, ()>,
    recs: &[Rec<'_>],
) -> Result<(), String> {
    let Some(log) = lock(&STATE_LOG).clone() else {
        return Ok(());
    };
    let ops: Vec<Value> = recs.iter().map(|r| record_op(*r)).collect();
    let writer = log.clone();
    let appended = tokio::task::spawn_blocking(move || {
        writer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .append(&ops)
    })
    .await
    .map_err(|e| format!("state write task: {e}"))
    .and_then(|r| r);
    if matches!(appended, Ok(false)) {
        return Ok(());
    }
    // Memory has the change already, so the whole state has it too.
    let all = all_ops();
    let compacted = tokio::task::spawn_blocking(move || {
        log.lock().unwrap_or_else(|e| e.into_inner()).compact(&all)
    })
    .await
    .map_err(|e| format!("compaction task: {e}"))
    .and_then(|r| r);
    match (appended, compacted) {
        (Ok(_), Ok(())) => {}
        (Ok(_), Err(e)) => log::warn!("UDM state log not compacted: {e}"),
        (Err(e), Ok(())) => log::warn!("UDM state log written anew, after: {e}"),
        (Err(e), Err(again)) => return Err(format!("{e}; written anew: {again}")),
    }
    Ok(())
}

/// The last [`init_state`] found no state: no file, or nothing in it.
static STARTED_ANEW: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether this UDM started without a state.
pub(crate) fn started_anew() -> bool {
    STARTED_ANEW.load(Ordering::SeqCst)
}

/// Open the state log `path` (`None`: memory-only) and restore what it holds:
/// the SDM and EE subscriptions, the legs, the queues and the `Told` am-data. Each
/// restored queue's worker is started. A damaged log is an error and nothing is
/// restored (the caller fails the start, and the file is kept); a torn last write
/// is cut off ([`nextgcore_core::state_log`]). A #1836 snapshot at `path` is restored and
/// migrated: the file is rewritten as a log. A log holding more operations than
/// twice its live records is compacted, so the next load stays bounded. Call after
/// `udm_context_init`.
pub async fn init_state(path: Option<std::path::PathBuf>) -> Result<usize, String> {
    let _held = STATE_LOCK.lock().await;
    let mut is_new = path.is_none();
    let (log, snap, compact) = match path {
        None => (None, Snapshot::default(), false),
        Some(path) => {
            let (log, opened) = tokio::task::spawn_blocking(move || {
                nextgcore_core::state_log::StateLog::open(&path)
            })
            .await
            .map_err(|e| format!("state log open task: {e}"))??;
            match opened {
                nextgcore_core::state_log::Opened::Legacy(doc) => {
                    let snap: Snapshot = serde_json::from_value(doc)
                        .map_err(|e| format!("state file does not hold a UDM snapshot: {e}"))?;
                    log::info!("UDM state file holds a #1836 snapshot: migrated to the log");
                    (Some(log), snap, true)
                }
                nextgcore_core::state_log::Opened::Log { ops, .. } => {
                    let count = ops.len();
                    is_new = count == 0;
                    let snap = replay(ops)?;
                    let live = snap.sdm_subscriptions.len()
                        + snap.legs.len()
                        + snap.queues.len()
                        + snap.told.len()
                        + snap.ee_subscriptions.len();
                    (Some(log), snap, count > 2 * live.max(1))
                }
            }
        }
    };
    // Validated whole above; applied below.
    let restored = snap.sdm_subscriptions.len();
    {
        let ctx = udm_self();
        if let Ok(context) = ctx.read() {
            for s in snap.sdm_subscriptions {
                let owner = restored_owner(&s);
                let mut sub = UdmSdmSubscription::for_supi(
                    s.supi,
                    s.nf_instance_id,
                    s.callback_reference,
                    s.monitored_resource_uris,
                );
                sub.id = s.id;
                sub.owner = owner;
                sub.filter = s.filter;
                sub.slice_groups = s.slice_groups;
                sub.implicit = s.implicit;
                sub.expiry = s.expiry;
                sub.unregistered_expiry = s.unregistered_expiry;
                let dropped = context.sdm_subscription_store(sub);
                note_dropped(&dropped.unwrap_or_default());
            }
        };
    }
    let restored_ee = snap.ee_subscriptions.len();
    crate::ee_state::restore(snap.ee_subscriptions);
    let mut snap_queues = snap.queues;
    let mut snap_told = snap.told;
    information::restore(&mut snap_queues, &mut snap_told);
    *lock(&LEGS) = Some(snap.legs);
    *lock(&TOLD) = Some(snap_told);
    let queues: HashMap<String, VecDeque<Queued>> = snap_queues
        .into_iter()
        .filter(|(_, q)| !q.is_empty())
        .map(|(supi, mut q)| {
            q.truncate(MAX_QUEUED_PER_SUPI + 2);
            (supi, q)
        })
        .collect();
    let workers: Vec<String> = queues.keys().cloned().collect();
    *lock(&QUEUES) = Some(queues);
    STARTED_ANEW.store(is_new, Ordering::SeqCst);
    let enabled = log.is_some();
    if let Some(mut log) = log {
        if compact {
            let all = all_ops();
            log = tokio::task::spawn_blocking(move || log.compact(&all).map(|()| log))
                .await
                .map_err(|e| format!("state log compaction task: {e}"))??;
        }
        *lock(&STATE_LOG) = Some(Arc::new(Mutex::new(log)));
    } else {
        *lock(&STATE_LOG) = None;
    }
    for supi in workers {
        delivery::spawn_worker(supi);
    }
    information::spawn_all();
    if enabled {
        log::info!(
            "UDM state restored: {restored} SDM subscriptions, {restored_ee} EE subscriptions, \
             {} UDR legs",
            lock(&LEGS).as_ref().map_or(0, HashMap::len)
        );
    }
    Ok(restored)
}

// ---------------------------------------------------------------------------
// The leg
// ---------------------------------------------------------------------------

/// Whether `token` is `supi`'s leg token: the check both the handler and the
/// server's OAuth2 callback exemption (#1421) apply.
pub(crate) fn token_matches(supi: &str, token: &str) -> bool {
    leg(supi).is_some_and(|l| crate::ee_amf::tokens_equal(&l.token, token))
}

/// `/nudm-callback/v1/{supi}/udr-data-change/{token}`.
pub fn data_change_path(supi: &str, token: &str) -> String {
    format!("/nudm-callback/v1/{supi}/{UDR_DATA_CHANGE_SEGMENT}/{token}")
}

/// The data set of `supi` that the monitored `uri` names, and the query of the URI.
fn data_set_of<'a>(supi: &str, uri: &'a str) -> Option<(&'a str, &'a str)> {
    let (path, query) = uri.split_once('?').unwrap_or((uri, ""));
    let (parent, data_set) = path.trim_end_matches('/').rsplit_once('/')?;
    let (_, ue) = parent.rsplit_once('/')?;
    (nextgcore_sbi::uri_encode::decode_query_value(ue) == supi).then_some((data_set, query))
}

/// Whether a change of `data_set` is found by this leg. The `nssai` is part of am-data.
fn is_provisioned(data_set: &str) -> bool {
    data_set == "nssai" || DATA_SETS.iter().any(|(ours, _)| *ours == data_set)
}

/// Whether a subscription of `supi` to `uri` can be served (#2783): a change of the data
/// set is found here or by `crate::notify`.
pub(crate) fn can_monitor(supi: &str, uri: &str) -> bool {
    data_set_of(supi, uri).is_some_and(|(data_set, _)| {
        is_provisioned(data_set)
            || ["ue-context-in-amf-data", "ue-context-in-smf-data"].contains(&data_set)
    })
}

/// Whether `sub` monitors provisioned data of its UE.
pub(crate) fn monitors_provisioned_data(sub: &UdmSdmSubscription) -> bool {
    sub.monitored_resource_uris
        .iter()
        .filter_map(|uri| data_set_of(&sub.supi, uri))
        .any(|(data_set, _)| is_provisioned(data_set))
}

/// The SDM subscriptions of `supi` that monitor its provisioned data.
fn provisioned_data_subscriptions(supi: &str) -> Vec<UdmSdmSubscription> {
    let ctx = udm_self();
    let Ok(context) = ctx.read() else {
        return Vec::new();
    };
    context
        .sdm_subscriptions_for_supi(supi)
        .into_iter()
        .filter(monitors_provisioned_data)
        .collect()
}

/// The UDR resource of `data_set`, by its name there (TS 29.505 §5.2.1). The user consent
/// is no child of `provisioned-data` (§5.2.51.2).
pub(crate) fn udr_data_path(supi: &str, data_set: &str) -> String {
    match data_set {
        "uc-data" => format!("/nudr-dr/v2/subscription-data/{supi}/uc-data"),
        _ => format!("/nudr-dr/v2/subscription-data/{supi}/provisioned-data/{data_set}"),
    }
}

/// The UDR resources this UDM's leg for `supi` monitors.
fn leg_resources(supi: &str) -> Vec<String> {
    DATA_SETS.map(|(_, udr)| udr_data_path(supi, udr)).to_vec()
}

/// The leg lifetime this UDM suggests and refreshes, in seconds: three refresh
/// periods, so two missed refreshes do not lose it.
fn leg_lifetime_secs() -> u64 {
    refresh_period().as_secs().max(1) * 3
}

/// A suggested `expiry` (TS 29.504 §5.2.2.6.2) for a leg made or refreshed now:
/// [`leg_lifetime_secs`] ahead, plus up to half a refresh period of jitter, so the
/// legs of many SUPIs do not all expire together (the same clause asks this of the
/// UDR's confirmed expiry).
fn suggested_expiry() -> String {
    let jitter_range = (refresh_period().as_secs() / 2).max(1);
    let jitter = u64::from_le_bytes(
        uuid::Uuid::new_v4().as_bytes()[..8]
            .try_into()
            .unwrap_or([0; 8]),
    ) % jitter_range;
    nextgcore_sbi::datetime::epoch_to_rfc3339(
        nextgcore_sbi::datetime::now_epoch_secs() + leg_lifetime_secs() + jitter,
    )
}

/// The `SubscriptionDataSubscriptions` body of `supi`'s leg (TS 29.505).
pub(crate) fn leg_body(base: &str, supi: &str, token: &str) -> Value {
    json!({
        "callbackReference": format!("{base}{}", data_change_path(supi, token)),
        "monitoredResourceUris": leg_resources(supi),
        "expiry": suggested_expiry(),
    })
}

/// Send `request` to a UDR that serves `supi`, bounded by [`UDR_TIMEOUT`]. The path of a leg
/// does not have the SUPI.
async fn udr_call(supi: &str, request: SbiRequest) -> Result<SbiResponse, String> {
    tokio::time::timeout(
        UDR_TIMEOUT,
        Box::pin(crate::sbi_path::send_nudr_dr_for(
            Subscriber::named(supi),
            0,
            0,
            request,
        )),
    )
    .await
    .map_err(|_| "UDR call timed out".to_string())?
}

/// The body of `resp` as JSON, if it has one.
fn json_body(resp: &SbiResponse) -> Option<Value> {
    resp.http
        .content
        .as_deref()
        .and_then(|b| serde_json::from_str::<Value>(b).ok())
}

/// Why there is no leg at the UDR: the status of its answer, if it gave one, and a text for
/// the log.
struct NoLeg {
    answered: Option<u16>,
    why: String,
}

/// Create `supi`'s leg at the UDR.
async fn udr_subscribe(base: &str, supi: &str) -> Result<UdrLeg, NoLeg> {
    let unusable = |answered: u16, why: String| NoLeg {
        answered: Some(answered),
        why,
    };
    let not_reached = |why: String| NoLeg {
        answered: None,
        why,
    };
    let token = uuid::Uuid::new_v4().simple().to_string();
    let body = leg_body(base, supi, &token);
    let request = SbiRequest::post("/nudr-dr/v2/subscription-data/subs-to-notify")
        .with_json_body(&body)
        .map_err(|e| not_reached(format!("body: {e}")))?;
    let resp = udr_call(supi, request).await.map_err(not_reached)?;
    if resp.status != 201 {
        let why = format!("UDR answered {}", resp.status);
        return Err(unusable(resp.status, why));
    }
    let created = json_body(&resp);
    let location = resp
        .http
        .headers
        .get("location")
        .cloned()
        .or_else(|| {
            created
                .as_ref()
                .and_then(|v| v["subscriptionId"].as_str().map(String::from))
                .map(|id| format!("/nudr-dr/v2/subscription-data/subs-to-notify/{id}"))
        })
        .ok_or_else(|| unusable(201, "201 without a Location or subscriptionId".into()))?;
    // An absolute Location keeps only its path: the call goes to the UDR again.
    let subscription_path = match location.split_once("://") {
        Some((_, rest)) => rest
            .find('/')
            .map_or("/".to_string(), |i| rest[i..].to_string()),
        None => location,
    };
    // The confirmed expiry; an answer without one confirms an unlimited leg.
    let expiry = created
        .as_ref()
        .and_then(|v| v.get("expiry"))
        .and_then(Value::as_str)
        .map(String::from);
    Ok(UdrLeg {
        subscription_path,
        token,
        callback_reference: body["callbackReference"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
        expiry,
        monitored: leg_resources(supi),
    })
}

/// Delete a leg at the UDR. Best-effort: a 404 means it is gone already.
async fn udr_unsubscribe(supi: &str, leg: &UdrLeg) {
    match udr_call(supi, SbiRequest::delete(&leg.subscription_path)).await {
        Ok(resp) => log::info!(
            "[{ue}] UDR data subscription {} deleted: status={}",
            leg.subscription_path,
            resp.status,
            ue = log_ue(supi)
        ),
        Err(e) => log::warn!(
            "[{ue}] UDR data subscription {} not deleted: {e}",
            leg.subscription_path,
            ue = log_ue(supi)
        ),
    }
}

/// Reconcile `supi`'s leg after the answer to the operation that changed what it
/// needs.
pub fn spawn_reconcile(supi: &str) {
    // The generation is read here, at the spawn, as `delivery::spawn_worker` reads its own:
    // read inside the task, at its first poll, a reconcile spawned before a
    // restart and first polled after it would take the restarted state for its
    // own (#1896 follow-up, nightly run 45020845018).
    spawn_reconcile_attempt(supi.to_string(), 0, GENERATION.load(Ordering::SeqCst), None);
}

/// Reconcile `supi`'s leg, and wait until it is there: whether the UDR tells this UDM of
/// changes now. True as well without an address for the UDR to call, which is logged; the
/// UDR is not asked then. The wait ends after 3 s (`CALL_TIMEOUT`); a UDR that is asked
/// for longer counts as one that was not reached. It holds only the lock of this SUPI.
///
/// The error is the status that the UDR answered, if it did.
pub async fn leg_is_made(supi: &str) -> Result<(), Option<u16>> {
    let (made, answer) = tokio::sync::oneshot::channel();
    let generation = GENERATION.load(Ordering::SeqCst);
    spawn_reconcile_attempt(supi.to_string(), 0, generation, Some(made));
    let answer = tokio::time::timeout(CALL_TIMEOUT, answer).await;
    answer.ok().and_then(Result::ok).unwrap_or(Err(None))
}

/// The most reconciles of one SUPI in a row whose UDR subscribe failed; after them
/// the leg is left unmade until the SUPI's next SDM subscribe or [`refresh_legs`].
const MAX_RECONCILE_ATTEMPTS: u32 = 8;

/// The wait before reconcile attempt `attempt` (1-based retry): 1 s doubling, at
/// most 60 s, so the eight attempts span about three minutes.
fn reconcile_backoff(attempt: u32) -> Duration {
    Duration::from_secs((1u64 << attempt.min(6).saturating_sub(1)).min(60))
}

/// Run reconcile `attempt` of `supi` now, for the state of `generation`. A failed
/// UDR subscribe is retried with backoff (#1775 review minor) while an SDM subscription
/// needs the leg: a leg that the UDR dropped is made again so. The retries keep the first
/// attempt's `generation`, so a restart ends them. `made`: see [`reconcile_and_tell`].
fn spawn_reconcile_attempt(supi: String, attempt: u32, generation: u64, made: Option<LegMade>) {
    IN_FLIGHT.fetch_add(1, Ordering::SeqCst);
    tokio::spawn(async move {
        let retry = Box::pin(reconcile_and_tell(&supi, generation, made)).await;
        IN_FLIGHT.fetch_sub(1, Ordering::SeqCst);
        if !retry {
            return;
        }
        let next = attempt + 1;
        if next >= MAX_RECONCILE_ATTEMPTS {
            log::error!(
                "[{ue}] UDR data subscription not made after {next} attempts; tried \
                 again at the next leg refresh",
                ue = log_ue(&supi)
            );
            return;
        }
        tokio::time::sleep(reconcile_backoff(next)).await;
        spawn_reconcile_attempt(supi, next, generation, None);
    });
}

/// Wait until no spawned reconcile or worker is running (tests).
pub async fn wait_idle() {
    for _ in 0..500 {
        if IN_FLIGHT.load(Ordering::SeqCst) == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Make `supi`'s leg exist exactly while an SDM subscription of `supi` monitors its
/// provisioned data and this UDM has a callback address to give. `true` when the leg is
/// wanted and the UDR subscribe failed, so it is worth retrying.
///
/// `generation` is the state the reconcile was spawned for ([`spawn_reconcile`]).
pub async fn reconcile(supi: &str, generation: u64) -> bool {
    reconcile_and_tell(supi, generation, None).await
}

/// Whom to tell whether there is a leg.
type LegMade = tokio::sync::oneshot::Sender<Result<(), Option<u16>>>;

/// [`reconcile`]. `made` is told as soon as it is known whether there is a leg, before the
/// data is read; it is dropped untold when no leg is wanted any more.
async fn reconcile_and_tell(supi: &str, generation: u64, made: Option<LegMade>) -> bool {
    let tell = |there: Result<(), Option<u16>>| {
        if let Some(made) = made {
            // The subscriber may have gone.
            let _ = made.send(there);
        }
    };
    // #1896 follow-up: a reconcile that a restart (`GENERATION`) overtook keeps
    // nothing. It decided on the state before the restart, and writing that into
    // the restarted state removed what the restart had restored. One overtaken
    // before it ran does not run at all: not even its UDR subscribe.
    let current = || GENERATION.load(Ordering::SeqCst) == generation;
    if !current() {
        return false;
    }
    let lock = supi_lock(supi);
    let mut retry = false;
    {
        let _serial = lock.lock().await;
        let want = !provisioned_data_subscriptions(supi).is_empty();
        match (want, leg(supi), crate::ee_amf::notify_base()) {
            (true, None, Some(base)) => match udr_subscribe(&base, supi).await {
                Ok(new_leg) => {
                    log::info!(
                        "[{ue}] subscribed at the UDR for data changes: {}",
                        new_leg.subscription_path,
                        ue = log_ue(supi)
                    );
                    let kept = {
                        // The leg first, so the UDR's first notification on it is
                        // admitted; the read that tells what was missed follows.
                        let held = STATE_LOCK.lock().await;
                        if !current() {
                            false
                        } else {
                            set_leg(supi, Some(new_leg));
                            let mut t = told(supi).unwrap_or_default();
                            t.resync = true;
                            set_told(supi, Some(t));
                            if let Err(e) =
                                persist_locked(&held, &[Rec::Leg(supi), Rec::Told(supi)]).await
                            {
                                log::error!(
                                    "[{ue}] UDR leg not written to the state file: {e}",
                                    ue = log_ue(supi)
                                );
                            }
                            true
                        }
                    };
                    tell(kept.then_some(()).ok_or(None));
                    if kept {
                        Box::pin(resync(supi, generation)).await;
                    }
                }
                // Retried with backoff for the subscriptions that stand.
                Err(e) => {
                    tell(Err(e.answered));
                    log::warn!(
                        "[{ue}] UDR data subscription not made: {}; retried",
                        e.why,
                        ue = log_ue(supi)
                    );
                    retry = true;
                }
            },
            (true, None, None) => {
                log::warn!("no advertised SBI address: data changes are not subscribed at the UDR");
                tell(Ok(()));
            }
            (true, Some(_), _) => tell(Ok(())),
            (false, Some(old), _) => {
                let kept = {
                    let held = STATE_LOCK.lock().await;
                    if current() {
                        set_leg(supi, None);
                        set_told(supi, told(supi).and_then(|told| told.without_leg()));
                        if let Err(e) =
                            persist_locked(&held, &[Rec::Leg(supi), Rec::Told(supi)]).await
                        {
                            log::error!(
                                "[{ue}] UDR leg removal not written: {e}",
                                ue = log_ue(supi)
                            );
                        }
                    }
                    current()
                };
                if kept {
                    udr_unsubscribe(supi, &old).await;
                }
            }
            (false, None, _) if told(supi).is_some_and(|t| t.without_leg() != Some(t)) => {
                let held = STATE_LOCK.lock().await;
                if current() {
                    set_told(supi, told(supi).and_then(|told| told.without_leg()));
                    let _ = persist_locked(&held, &[Rec::Told(supi)]).await;
                }
            }
            _ => {}
        }
    }
    release_supi_lock(supi, lock);
    retry
}

// ---------------------------------------------------------------------------
// Re-deriving what was missed (#1836)
// ---------------------------------------------------------------------------

/// The members of a TS 29.505 `AuthenticationSubscription` that are key material
/// (#1797 / #1812). am-data holds none, but every value this UDM tells the AMF from
/// its own diff passes `without_key_material`, as the UDR's notifier does
/// (udrd `KEY_MATERIAL_MEMBERS`, which a test keeps equal to this).
pub const KEY_MATERIAL_MEMBERS: [&str; 3] = ["encPermanentKey", "encOpcKey", "encTopcKey"];

/// `v` with every [`KEY_MATERIAL_MEMBERS`] member removed, at any depth.
fn without_key_material(v: &Value) -> Value {
    match v {
        Value::Object(map) => Value::Object(
            map.iter()
                .filter(|(k, _)| !KEY_MATERIAL_MEMBERS.contains(&k.as_str()))
                .map(|(k, v)| (k.clone(), without_key_material(v)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(without_key_material).collect()),
        other => other.clone(),
    }
}

fn pointer_token(key: &str) -> String {
    key.replace('~', "~0").replace('/', "~1")
}

fn unpointer_token(token: &str) -> String {
    token.replace("~1", "/").replace("~0", "~")
}

/// The `ChangeItem`s (TS 29.571 §5.2.4.8) that take a data set from `old` to `new`, one per
/// top-level member that differs, as the UDR words them (udrd
/// `data_store::provisioned_data_changes`; a test keeps the two equal): `ADD` a member `old`
/// lacks, `REMOVE` one `new` lacks, `REPLACE` one whose value changed, the value
/// carried whole (TS 29.503 §5.2.2.5.2) and `origValue` on `REPLACE` and `REMOVE`. A data
/// set that is an array, as sm-data is, is replaced whole.
/// No change names or carries a key-material member.
pub(crate) fn data_set_diff(old: &Value, new: &Value) -> Vec<Value> {
    if old.is_array() || new.is_array() {
        let (old, new) = (without_key_material(old), without_key_material(new));
        return if old == new {
            Vec::new()
        } else {
            vec![json!({"op": "REPLACE", "path": "", "newValue": new, "origValue": old})]
        };
    }
    let empty = serde_json::Map::new();
    let old = old.as_object().unwrap_or(&empty);
    let new = new.as_object().unwrap_or(&empty);
    let mut keys: Vec<&String> = old.keys().chain(new.keys()).collect();
    keys.sort();
    keys.dedup();
    keys.into_iter()
        .filter(|k| !KEY_MATERIAL_MEMBERS.contains(&k.as_str()))
        .filter_map(|k| {
            let path = format!("/{}", pointer_token(k));
            let clean = without_key_material;
            match (old.get(k), new.get(k)) {
                (None, Some(n)) => Some(json!({"op": "ADD", "path": path, "newValue": clean(n)})),
                (Some(o), None) => {
                    Some(json!({"op": "REMOVE", "path": path, "origValue": clean(o)}))
                }
                (Some(o), Some(n)) if o != n => Some(json!({
                    "op": "REPLACE", "path": path, "newValue": clean(n), "origValue": clean(o)
                })),
                _ => None,
            }
        })
        .collect()
}

/// `doc` with `changes` applied, or `None` when one is not a whole-member (or
/// whole-resource) ADD, REPLACE or REMOVE this UDM can follow.
fn apply_changes(doc: &Value, changes: &[Value]) -> Option<Value> {
    let mut doc = doc.clone();
    for change in changes {
        let op = change.get("op").and_then(Value::as_str)?;
        let path = change.get("path").and_then(Value::as_str)?;
        if path.is_empty() {
            match op {
                "REPLACE" | "ADD" => doc = change.get("newValue")?.clone(),
                "REMOVE" => doc = json!({}),
                _ => return None,
            }
            continue;
        }
        let token = path.strip_prefix('/')?;
        if token.contains('/') {
            return None;
        }
        let key = unpointer_token(token);
        let map = doc.as_object_mut()?;
        match op {
            "ADD" | "REPLACE" => {
                map.insert(key, change.get("newValue")?.clone());
            }
            "REMOVE" => {
                map.remove(&key);
            }
            _ => return None,
        }
    }
    Some(doc)
}

/// `supi`'s [`DATA_SETS`] as the UDR serves them now, without one that it does not have
/// (404), or `None` when one cannot be read.
async fn read_data_sets(supi: &str) -> Option<BySet<Value>> {
    let mut read = BySet::new();
    for (ours, udr) in DATA_SETS {
        let resp = udr_call(supi, SbiRequest::get(udr_data_path(supi, udr)))
            .await
            .map_err(|e| {
                log::warn!(
                    "[{ue}] {ours} not read from the UDR: {e}",
                    ue = log_ue(supi)
                )
            })
            .ok()?;
        match resp.status {
            200 => {
                let data = json_body(&resp).filter(|v| v.is_object() || v.is_array())?;
                read.insert(ours.to_string(), data);
            }
            // No consent is a state that is told: the first one given is a change.
            404 if ours == "uc-data" => {
                read.insert(ours.to_string(), json!({}));
            }
            404 => {}
            status => {
                log::warn!(
                    "[{ue}] {ours} read from the UDR answered {status}",
                    ue = log_ue(supi)
                );
                return None;
            }
        }
    }
    Some(read)
}

/// Re-derive what the consumers missed (#1836): read `supi`'s data and queue the
/// difference from its [`Told`] data, which then becomes the read. Run after a
/// leg is made: the UDR measures a new leg's changes from the am-data as it is at
/// the subscribe, so a change made while there was no leg (it expired, the UDR
/// dropped it, the UDM was down) is told by nothing else. The first leg of a SUPI
/// has nothing to diff against, and tells nothing. A read that an accepted change
/// overtook is retaken; one that cannot be made leaves `resync` set, and
/// [`refresh_legs`] retries it. `generation` is the state it runs for: its
/// caller's, so a restart between the caller and this keeps nothing either.
async fn resync(supi: &str, generation: u64) {
    // #1896 follow-up: as in `reconcile`, a restart in between keeps nothing.
    for _ in 0..3 {
        let Some(before) = told(supi) else {
            return;
        };
        let Some(mut fresh) = read_data_sets(supi).await else {
            return;
        };
        let time = slice_change::of_docs(&mut fresh);
        let held = STATE_LOCK.lock().await;
        if GENERATION.load(Ordering::SeqCst) != generation {
            return;
        }
        let Some(mut now) = told(supi) else {
            return;
        };
        if now.seq != before.seq {
            // A change was accepted while reading: the read may be older than it.
            continue;
        }
        let mut changes: BySet<Vec<Value>> = fresh
            .iter()
            .filter_map(|(set, new)| Some((set.clone(), data_set_diff(now.docs.get(set)?, new))))
            .filter(|(_, changes)| !changes.is_empty())
            .collect();
        let for_the_ue = information::take_out(&mut changes);
        let saved_told = now.clone();
        let saved_queue = lock(&QUEUES).as_ref().and_then(|m| m.get(supi).cloned());
        let started = if changes.is_empty() {
            false
        } else {
            log::info!(
                "[{ue}] {} data changes made while there was no UDR leg: told",
                changes.values().map(Vec::len).sum::<usize>(),
                ue = log_ue(supi)
            );
            enqueue_locked(supi, changes, time, true).unwrap_or(false)
        };
        now.docs = fresh;
        now.resync = false;
        information::mark(&mut now, for_the_ue);
        set_told(supi, Some(now));
        if let Err(e) = persist_locked(&held, &[Rec::Queue(supi), Rec::Told(supi)]).await {
            log::error!(
                "[{ue}] re-derived data changes not written: {e}",
                ue = log_ue(supi)
            );
            // Undo: the resync stays due, and nothing unwritten is delivered.
            set_told(
                supi,
                Some(Told {
                    resync: true,
                    ..saved_told
                }),
            );
            restore_queue(supi, saved_queue);
            return;
        }
        drop(held);
        delivery::start_or_wake(supi, started);
        information::spawn(supi);
        return;
    }
}

// ---------------------------------------------------------------------------
// Refreshing the legs (#1836)
// ---------------------------------------------------------------------------

/// The leg refresh period env var, in seconds.
pub const LEG_REFRESH_ENV: &str = "UDM_UDR_LEG_REFRESH_S";
const DEFAULT_LEG_REFRESH_S: u64 = 300;

fn refresh_period() -> Duration {
    Duration::from_secs(
        std::env::var(LEG_REFRESH_ENV)
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|s| *s > 0)
            .unwrap_or(DEFAULT_LEG_REFRESH_S),
    )
}

/// What a leg's refresh came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refreshed {
    /// The UDR holds it, with the new expiry (and callback).
    Kept,
    /// The UDR answered 404: it is gone, and is being made again.
    Gone,
    /// No answer, or another status, or not asked as the others got none: tried again at the
    /// next refresh, and before it after a data loss (`data_restoration`).
    Failed,
}

/// Refresh `supi`'s leg: PATCH its `expiry` one lifetime ahead (TS 29.504
/// §5.2.2.6.2: "request an extension of the subscription lifetime before the
/// subscription expires ... by issuing a PUT or PATCH"), and its
/// `callbackReference` when this UDM's address is not the one the UDR holds (a
/// restart on a new address). A 404 says the UDR dropped the leg (expired, or after
/// an hour of failed notifications): it is removed here and made again, and what was
/// missed is re-derived ([`resync`]).
async fn refresh_leg(supi: &str, held_leg: UdrLeg) -> Refreshed {
    let expiry = suggested_expiry();
    let mut items = vec![json!({"op": "replace", "path": "/expiry", "value": expiry})];
    let callback = crate::ee_amf::notify_base()
        .map(|base| format!("{base}{}", data_change_path(supi, &held_leg.token)));
    if let Some(cb) = callback
        .as_ref()
        .filter(|cb| **cb != held_leg.callback_reference)
    {
        items.push(json!({"op": "replace", "path": "/callbackReference", "value": cb}));
    }
    if held_leg.monitored != leg_resources(supi) {
        items.push(json!({
            "op": "replace", "path": "/monitoredResourceUris", "value": leg_resources(supi)
        }));
    }
    let request = match SbiRequest::patch(&held_leg.subscription_path).with_json_body(&items) {
        Ok(r) => r,
        Err(_) => return Refreshed::Failed,
    };
    let answer = udr_call(supi, request).await;
    let held = STATE_LOCK.lock().await;
    // Another reconcile may have replaced the leg meanwhile.
    if leg(supi).as_ref().map(|l| &l.token) != Some(&held_leg.token) {
        return Refreshed::Kept;
    }
    match answer {
        Ok(resp) if (200..300).contains(&resp.status) => {
            let confirmed = json_body(&resp)
                .and_then(|v| v.get("expiry").and_then(Value::as_str).map(String::from))
                .unwrap_or(expiry);
            let mut l = held_leg;
            l.expiry = Some(confirmed);
            l.monitored = leg_resources(supi);
            if let Some(cb) = callback {
                l.callback_reference = cb;
            }
            set_leg(supi, Some(l));
            if let Err(e) = persist_locked(&held, &[Rec::Leg(supi)]).await {
                log::error!(
                    "[{ue}] refreshed UDR leg not written: {e}",
                    ue = log_ue(supi)
                );
            }
            Refreshed::Kept
        }
        Ok(resp) if resp.status == 404 => {
            log::warn!(
                "[{ue}] UDR data subscription {} is gone at the UDR: made again",
                held_leg.subscription_path,
                ue = log_ue(supi)
            );
            set_leg(supi, None);
            if let Err(e) = persist_locked(&held, &[Rec::Leg(supi)]).await {
                log::error!("[{ue}] UDR leg removal not written: {e}", ue = log_ue(supi));
            }
            drop(held);
            spawn_reconcile(supi);
            Refreshed::Gone
        }
        Ok(resp) => {
            log::warn!(
                "[{ue}] UDR leg refresh answered {}; tried again",
                resp.status,
                ue = log_ue(supi)
            );
            Refreshed::Failed
        }
        Err(e) => {
            log::warn!(
                "[{ue}] UDR leg refresh: {e}; tried again",
                ue = log_ue(supi)
            );
            Refreshed::Failed
        }
    }
}

/// The most legs that are refreshed at the same time. When so many fail one after the other,
/// the UDR is taken as gone.
const REFRESHED_AT_ONCE: usize = 32;

/// One round of refreshes at a time: a regular one can run when a data loss is notified.
static REFRESHES: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// One refresh of every leg (#1836), at most `REFRESHED_AT_ONCE`: `refresh_leg` each, and
/// the due `resync`s. A SUPI whose leg is wanted but missing (its reconciles gave
/// up) is reconciled again. Returns each SUPI's outcome.
pub async fn refresh_legs() -> Vec<(String, Refreshed)> {
    let out = refresh_each(|_| true).await;
    let wanted: BTreeSet<String> = {
        let ctx = udm_self();
        let guard = ctx.read().ok();
        guard
            .map(|c| c.sdm_subscriptions_all())
            .unwrap_or_default()
            .into_iter()
            .filter(monitors_provisioned_data)
            .map(|s| s.supi)
            .collect()
    };
    for supi in wanted {
        if leg(&supi).is_none() {
            spawn_reconcile(&supi);
        }
    }
    information::sweep_acknowledged().await;
    out
}

/// [`refresh_legs`] for the SUPIs that `of` names, and nothing else. Without a UDR it ends
/// after the first [`REFRESHED_AT_ONCE`], as each call can last [`UDR_TIMEOUT`].
pub(crate) async fn refresh_each(of: impl Fn(&str) -> bool) -> Vec<(String, Refreshed)> {
    let _alone = REFRESHES.lock().await;
    // A new map has an order of its own: the ones left out are not the same each time.
    let legs: HashMap<String, UdrLeg> = lock(&LEGS)
        .iter()
        .flatten()
        .filter(|(supi, _)| of(supi))
        .map(|(supi, l)| (supi.clone(), l.clone()))
        .collect();
    let mut legs = legs.into_iter();
    let mut each = tokio::task::JoinSet::new();
    let mut out = Vec::new();
    let mut failed_in_a_row = 0;
    loop {
        // Each failure takes a place until another one is answered.
        let places = REFRESHED_AT_ONCE.saturating_sub(failed_in_a_row + each.len());
        for (supi, l) in legs.by_ref().take(places) {
            each.spawn(refresh_one(supi, l));
        }
        let Some(done) = each.join_next().await else {
            break;
        };
        match done {
            Ok((supi, outcome)) => {
                let failed = outcome == Refreshed::Failed;
                failed_in_a_row = if failed { failed_in_a_row + 1 } else { 0 };
                out.push((supi, outcome));
            }
            Err(e) => {
                failed_in_a_row += 1;
                log::warn!("The refresh of a UDR leg ended without an outcome: {e}");
            }
        }
    }
    let left: Vec<_> = legs.map(|(supi, _)| (supi, Refreshed::Failed)).collect();
    if !left.is_empty() {
        log::warn!(
            "{REFRESHED_AT_ONCE} UDR leg refreshes failed in a row: {} others are not tried now",
            left.len()
        );
    }
    out.extend(left);
    out
}

async fn refresh_one(supi: String, leg: UdrLeg) -> (String, Refreshed) {
    if told(&supi).is_some_and(|t| t.resync) {
        Box::pin(resync(&supi, GENERATION.load(Ordering::SeqCst))).await;
    }
    let outcome = Box::pin(refresh_leg(&supi, leg)).await;
    (supi, outcome)
}

/// [`refresh_legs`], unless they are being checked after a data loss.
async fn regular_refresh() {
    if !crate::data_restoration::is_checking() {
        refresh_legs().await;
    }
}

/// Refresh the legs now, then every [`LEG_REFRESH_ENV`] seconds (default 300).
pub fn spawn_leg_refresh() {
    let period = refresh_period();
    log::info!("UDR am-data legs refreshed every {} s", period.as_secs());
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(period);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            // The first tick is at once: a restart audits its restored legs.
            tick.tick().await;
            regular_refresh().await;
        }
    });
}

// ---------------------------------------------------------------------------
// The notification
// ---------------------------------------------------------------------------

/// The `ChangeItem`s of a `DataChangeNotify` (TS 29.505 §5.4.2.6) for `supi`, by data set,
/// or why it is malformed. Items naming another resource are skipped: the leg monitors
/// the [`DATA_SETS`] only.
fn provisioned_data_changes(supi: &str, notify: &Value) -> Result<BySet<Vec<Value>>, String> {
    let items = notify
        .get("notifyItems")
        .and_then(Value::as_array)
        .ok_or("DataChangeNotify needs notifyItems")?;
    let mut changes = BySet::<Vec<Value>>::new();
    for item in items {
        let resource = item
            .get("resourceId")
            .and_then(Value::as_str)
            .ok_or("NotifyItem needs resourceId")?;
        let path = resource.split_once("://").map_or(resource, |(_, rest)| {
            rest.find('/').map_or("/", |i| &rest[i..])
        });
        let Some((ours, _)) = DATA_SETS
            .iter()
            .find(|(_, udr)| path.trim_end_matches('/') == udr_data_path(supi, udr))
        else {
            continue;
        };
        let item_changes = item
            .get("changes")
            .and_then(Value::as_array)
            .ok_or("NotifyItem needs changes")?;
        if !item_changes.is_empty() {
            let of_set = changes.entry(ours.to_string()).or_default();
            of_set.extend(item_changes.iter().cloned());
        }
    }
    Ok(changes)
}

/// The changes to the `nssai` resource among those to am-data, of which it is a member.
fn nssai_changes(am_data: &[Value]) -> Vec<Value> {
    let of_nssai = am_data.iter().filter(|change| change["path"] == "/nssai");
    of_nssai
        .map(|change| {
            let mut change = change.clone();
            change["path"] = "".into();
            change
        })
        .collect()
}

/// The changes to the part of sm-data that the `query` of a monitored URI or the `members` of
/// the subscription ask for: only what differs in it. A change that does not carry the data whole is told as it is.
fn sm_data_changes(
    sm_data: &[Value],
    query: &str,
    members: &crate::sm_data::SdmFilter,
) -> Vec<Value> {
    let Ok(filter) = crate::sm_data::SmDataFilter::of_monitored(query, members) else {
        return sm_data.to_vec();
    };
    let asked = |change: &Value| {
        let (Some(old), Some(new)) = (change.get("origValue"), change.get("newValue")) else {
            return Some(change.clone());
        };
        if change["path"] != "" {
            return Some(change.clone());
        }
        let (old, new) = (filter.apply(old), filter.apply(new));
        let mut change = change.clone();
        (old != new).then(|| {
            change["origValue"] = old;
            change["newValue"] = new;
            change
        })
    };
    sm_data.iter().filter_map(asked).collect()
}

/// The changes to uc-data for the `uc-purpose` in the `query` of a monitored URI: only
/// what differs for it. Without the parameter, all of them.
fn uc_data_changes(uc_data: &[Value], query: &str) -> Vec<Value> {
    let purpose = query.split('&').find_map(|p| p.strip_prefix("uc-purpose="));
    let Some(purpose) = purpose.map(nextgcore_sbi::uri_encode::decode_query_value) else {
        return uc_data.to_vec();
    };
    let asked = |change: &Value| {
        let of = |value: &str| change.get(value)?.get(&purpose).cloned();
        let (old, new) = (of("origValue"), of("newValue"));
        let op = match (&old, &new) {
            (None, Some(_)) => "ADD",
            (Some(_), None) => "REMOVE",
            _ if old == new => return None,
            _ => "REPLACE",
        };
        let mut change = json!({"op": op, "path": change["path"]});
        for (name, value) in [("origValue", old), ("newValue", new)] {
            if let Some(value) = value {
                change[name] = json!({ &purpose: value });
            }
        }
        Some(change)
    };
    uc_data.iter().filter_map(asked).collect()
}

/// The `NotifyItem`s (TS 29.571) that tell `sub` of what `changes` in the data it monitors.
fn notify_items(sub: &UdmSdmSubscription, queued: &Queued) -> Vec<Value> {
    let changes = &queued.changes;
    let supi = &sub.supi;
    let of = |set: &str| changes.get(set).map(Vec::as_slice).unwrap_or_default();
    let mut items = Vec::new();
    for uri in &sub.monitored_resource_uris {
        let Some((data_set, query)) = data_set_of(supi, uri) else {
            continue;
        };
        let am_data = || match sub.slice_groups {
            true => of("am-data").to_vec(),
            false => crate::slice_groups::changes_without_groups(of("am-data").to_vec()),
        };
        let mut changes = match data_set {
            "am-data" => am_data(),
            "nssai" => nssai_changes(&am_data()),
            "sm-data" => sm_data_changes(of("sm-data"), query, &sub.filter),
            "uc-data" => uc_data_changes(of("uc-data"), query),
            _ => of(data_set).to_vec(),
        };
        if let Some(time) = &queued.slices_changed {
            slice_change::put_into(&mut changes, data_set, time);
        }
        let item = json!({
            "resourceId": format!("/nudm-sdm/v2/{supi}/{data_set}"),
            "changes": changes,
        });
        if !changes.is_empty() && !items.contains(&item) {
            items.push(item);
        }
    }
    items
}

/// The `ModificationNotification` (TS 29.503 §6.1.6.2.21) telling SDM subscription
/// `subscription_id` of `items`.
fn modification_notification(subscription_id: &str, items: Vec<Value>) -> Value {
    json!({ "notifyItems": items, "subscriptionId": subscription_id })
}

// ---------------------------------------------------------------------------
// The end of a subscription (#2770)
// ---------------------------------------------------------------------------

/// Count and log the subscriptions a full store dropped.
pub(crate) fn note_dropped(dropped: &[UdmSdmSubscription]) {
    let now = crate::context::now_unix_secs();
    for sub in dropped.iter().filter(|sub| !sub.is_expired(now)) {
        crate::metrics::sdm_subscription_dropped();
        log::warn!(
            "SDM subscription {} of NF {} dropped: the store is full",
            sub.id,
            sub.nf_instance_id.as_deref().unwrap_or("-")
        );
    }
}

/// Whether subscription `id` is still held and has not lapsed: looked at right
/// before a notification is sent, since it may have ended while one waited.
pub(crate) fn is_held(id: &str) -> bool {
    udm_self()
        .read()
        .ok()
        .and_then(|context| context.sdm_subscription_find_by_id(id))
        .is_some_and(|sub| !sub.is_expired(crate::context::now_unix_secs()))
}

/// Remove `subs` here and from the state file, and release the UDR subscriptions
/// nobody needs any more. One that cannot be written comes back with a restart,
/// where the sweep ends it again.
async fn end(subs: &[UdmSdmSubscription], why: &str) {
    if subs.is_empty() {
        return;
    }
    {
        let held = STATE_LOCK.lock().await;
        if let Ok(context) = udm_self().read() {
            for sub in subs {
                context.sdm_subscription_remove(&sub.id);
            }
        }
        let recs: Vec<Rec<'_>> = subs.iter().map(|sub| Rec::Sub(&sub.id)).collect();
        if let Err(e) = persist_locked(&held, &recs).await {
            log::error!(
                "The end of {} SDM subscriptions not written: {e}",
                subs.len()
            );
        }
    }
    for sub in subs {
        log::info!("SDM subscription {} ended: {why}", sub.id);
    }
    let supis: BTreeSet<&str> = subs.iter().map(|sub| sub.supi.as_str()).collect();
    for supi in supis {
        spawn_reconcile(supi);
    }
}

/// Whether subscription `sub` lasts as long as NF `nf` is registered for its SUPI.
fn depends_on(sub: &UdmSdmSubscription, nf: &str) -> bool {
    let of = sub.nf_instance_id.as_deref();
    sub.implicit && of.is_some_and(|of| of.eq_ignore_ascii_case(nf))
}

/// The subscriptions of `supi` that last as long as their NF is registered for it.
fn implicit_subscriptions(supi: &str) -> Vec<UdmSdmSubscription> {
    let mut subs = udm_self()
        .read()
        .map(|context| context.sdm_subscriptions_for_supi(supi))
        .unwrap_or_default();
    subs.retain(|sub| sub.implicit && sub.nf_instance_id.is_some());
    subs
}

/// Whether a registration that goes can end a subscription of `supi`.
pub(crate) fn any_implicit(supi: &str) -> bool {
    !implicit_subscriptions(supi).is_empty()
}

/// Whether the registration `subs` depend on is there. If not, they end after the
/// longest lifetime, or when they would have before; if it is, they go on.
async fn note_registration(subs: &[UdmSdmSubscription], registered: bool) {
    let latest = crate::context::now_unix_secs() + crate::context::sdm_max_lifetime_secs();
    let held = STATE_LOCK.lock().await;
    let mut changed = Vec::new();
    if let Ok(context) = udm_self().read() {
        for sub in subs {
            let was_and_is = context.sdm_subscription_modify(&sub.id, |sub| {
                sub.looked_up = true;
                sub.unregistered_expiry =
                    (!registered).then(|| sub.unregistered_expiry.unwrap_or(latest));
            });
            if was_and_is.is_some_and(|(was, is)| was.unregistered_expiry != is.unregistered_expiry)
            {
                changed.push(Rec::Sub(&sub.id));
            }
        }
    }
    if changed.is_empty() {
        return;
    }
    if let Err(e) = persist_locked(&held, &changed).await {
        log::error!("SDM subscription lifetimes not written to the state file: {e}");
    }
}

/// NF `nf` was registered for `supi`: its subscriptions go on.
pub(crate) async fn registered(supi: &str, nf: &str) {
    let mut subs = implicit_subscriptions(supi);
    subs.retain(|sub| depends_on(sub, nf) && (!sub.looked_up || sub.unregistered_expiry.is_some()));
    if !subs.is_empty() {
        note_registration(&subs, true).await;
    }
}

/// See to the subscriptions of `supi` that last as long as their NF is registered for
/// it (TS 29.503 Table 6.1.6.2.3-1, §5.3.2.4.4), after a registration was removed or
/// replaced. `left` is the NF it was of, if that is known.
///
/// Those of `left` end now, unless the UDR has another registration of it. Any other
/// one whose NF is not found gets an expiry: a UDR that lost its data answers as if
/// nobody had ever registered (#2965), and that NF may still serve the UE.
///
/// `false`: the UDR could not answer; the subscriptions stay, and the sweep looks
/// again. Only the subscriptions held before the UDR is asked can end: an NF that
/// comes back meanwhile registers first and subscribes then.
pub(crate) async fn end_unregistered(
    supi: &str,
    left: Option<&str>,
    client: &crate::uecm::UdrClient,
) -> bool {
    use crate::uecm::NfRegistration;
    let mut of_nf: HashMap<String, Vec<UdmSdmSubscription>> = HashMap::new();
    for sub in implicit_subscriptions(supi) {
        if let Some(nf) = sub.nf_instance_id.clone() {
            of_nf.entry(nf).or_default().push(sub);
        }
    }
    let mut answered = true;
    for (nf, subs) in of_nf {
        match crate::uecm::nf_registration(supi, &nf, client).await {
            NfRegistration::Registered => note_registration(&subs, true).await,
            NfRegistration::NotRegistered
                if left.is_some_and(|left| left.eq_ignore_ascii_case(&nf)) =>
            {
                end(&subs, "its NF is not registered for the UE any more").await;
            }
            NfRegistration::NotRegistered => note_registration(&subs, false).await,
            NfRegistration::Unknown => {
                answered = false;
                if let Ok(context) = udm_self().read() {
                    for sub in &subs {
                        context.sdm_subscription_modify(&sub.id, |sub| sub.looked_up = false);
                    }
                }
            }
        }
    }
    answered
}

/// At most this many UEs are looked up in the UDR in one [`sweep`].
const SWEEP_MAX_LOOKUPS: usize = 256;

/// The last UE a [`sweep`] looked up; the next one starts after it.
///
/// Test lock: `crate::test_support::CONTEXT_GUARD`.
static SWEPT_TO: Mutex<Option<String>> = Mutex::new(None);

/// End the subscriptions lapsed at `now`, and look for the registrations that were
/// not looked for yet: after a restart, or when the UDR could not answer. One that is
/// not found gives its subscriptions an expiry, and is not looked for again. Stops at
/// a UE the UDR cannot answer for; the next sweep starts with the one after it.
pub(crate) async fn sweep(now: u64, client: &crate::uecm::UdrClient) {
    let all = udm_self()
        .read()
        .map(|context| context.sdm_subscriptions_all())
        .unwrap_or_default();
    let (lapsed, held): (Vec<_>, Vec<_>) = all.into_iter().partition(|sub| sub.is_expired(now));
    end(&lapsed, "its expiry has passed").await;
    let unseen: BTreeSet<String> = held
        .into_iter()
        .filter(|sub| sub.implicit && !sub.looked_up)
        .map(|sub| sub.supi)
        .collect();
    let from = lock(&SWEPT_TO).clone().unwrap_or_default();
    let (before, after): (Vec<String>, Vec<String>) =
        unseen.into_iter().partition(|supi| *supi <= from);
    for supi in after.iter().chain(&before).take(SWEEP_MAX_LOOKUPS) {
        *lock(&SWEPT_TO) = Some(supi.clone());
        if !end_unregistered(supi, None, client).await {
            return;
        }
    }
}

/// What one consumer's try came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Delivery {
    /// Answered (2xx, a refusal, or 404): not tried again.
    Done,
    /// No answer, 408, 429 or 5xx: tried again after a backoff.
    Retry,
}

/// Tell `sub` of the changes in `queued`, if they are in the data it monitors.
async fn deliver(supi: &str, sub: &UdmSdmSubscription, queued: &Queued) -> Delivery {
    let items = notify_items(sub, queued);
    if items.is_empty() {
        return Delivery::Done;
    }
    match tell(supi, sub, items).await {
        Answer::Taken | Answer::Gone => Delivery::Done,
        Answer::Refused(status) => {
            log::warn!(
                "[{ue}] the data change was refused ({status}); not resent",
                ue = log_ue(supi)
            );
            Delivery::Done
        }
        Answer::None => Delivery::Retry,
    }
}

/// A consumer's answer to a notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    /// 2xx.
    Taken,
    /// 404, or it has no callback: the subscription is gone, and was removed.
    Gone,
    /// Another status that a resend would not change.
    Refused(u16),
    /// No answer, 408, 429 or 5xx.
    None,
}

/// Send `items` to `sub`.
async fn tell(supi: &str, sub: &UdmSdmSubscription, items: Vec<Value>) -> Answer {
    let Some(callback) = sub.callback_reference.as_deref() else {
        return Answer::Gone;
    };
    let target = nextgcore_sbi::log_redact::redact_last_segment(callback);
    let body = modification_notification(&sub.id, items);
    let consumer = sub.consumer();
    let sent = tokio::time::timeout(
        crate::notify_queue::SEND_TIMEOUT,
        crate::sbi_path::udm_sbi_send_callback_notification(
            nextgcore_sbi::callback::Callback::NUDM_SDM,
            callback,
            consumer.as_ref(),
            &body,
        ),
    )
    .await;
    match sent {
        Ok(Ok(resp)) if (200..300).contains(&resp.status) => {
            log::info!(
                "[{ue}] data change notified to {target}: {}",
                resp.status,
                ue = log_ue(supi)
            );
            Answer::Taken
        }
        Ok(Ok(resp)) if resp.status == 404 => {
            log::info!(
                "[{ue}] {target} answered 404: SDM subscription {} is gone, removed",
                sub.id,
                ue = log_ue(supi)
            );
            {
                let held = STATE_LOCK.lock().await;
                let ctx = udm_self();
                if let Ok(context) = ctx.read() {
                    context.sdm_subscription_remove(&sub.id);
                }
                if let Err(e) = persist_locked(&held, &[Rec::Sub(&sub.id)]).await {
                    log::error!(
                        "[{ue}] SDM subscription removal not written: {e}",
                        ue = log_ue(supi)
                    );
                }
            }
            spawn_reconcile(supi);
            Answer::Gone
        }
        Ok(Ok(resp)) if matches!(resp.status, 408 | 429) || resp.status >= 500 => {
            log::warn!(
                "[{ue}] {target} answered {} to the data change; resent",
                resp.status,
                ue = log_ue(supi)
            );
            Answer::None
        }
        Ok(Ok(resp)) => Answer::Refused(resp.status),
        Ok(Err(e)) => {
            log::warn!(
                "[{ue}] data change not delivered: {e}; resent",
                ue = log_ue(supi)
            );
            Answer::None
        }
        Err(_) => {
            log::warn!(
                "[{ue}] data change to {target} timed out; resent",
                ue = log_ue(supi)
            );
            Answer::None
        }
    }
}

/// `POST /nudm-callback/v1/{supi}/udr-data-change/{token}`: the UDR's
/// `DataChangeNotify` for `supi`'s provisioned data. Answered 204 once the change is queued
/// and written; 503 when the queue is full or the write failed (nothing is then
/// kept, and the UDR resends it).
pub async fn handle_udr_data_change(supi: &str, token: &str, request: &SbiRequest) -> SbiResponse {
    if !token_matches(supi, token) {
        // Not a leg this UDM holds (one it deleted, or one from before a restart
        // without a state file): 404, on which the UDR removes it.
        return nextgcore_sbi::server::send_not_found(
            "No such UDR data-change subscription",
            Some("SUBSCRIPTION_NOT_FOUND"),
        );
    }
    let notify: Value = match request
        .http
        .content
        .as_deref()
        .map(serde_json::from_str::<Value>)
    {
        Some(Ok(v)) => v,
        _ => {
            return nextgcore_sbi::server::send_bad_request(
                "DataChangeNotify body is not JSON",
                Some("INVALID_MSG_FORMAT"),
            )
        }
    };
    let mut changes = match provisioned_data_changes(supi, &notify) {
        Ok(c) => c,
        Err(e) => return nextgcore_sbi::server::send_bad_request(&e, Some("INVALID_MSG_FORMAT")),
    };
    if changes.is_empty() {
        return SbiResponse::with_status(204);
    }
    let time = slice_change::of_changes(&mut changes);
    let unavailable =
        |why: &str| nextgcore_sbi::server::send_error(503, "Service Unavailable", why, None);
    let held = STATE_LOCK.lock().await;
    // The leg may have gone while this waited for the lock.
    if !token_matches(supi, token) {
        return nextgcore_sbi::server::send_not_found(
            "No such UDR data-change subscription",
            Some("SUBSCRIPTION_NOT_FOUND"),
        );
    }
    let saved_queue = lock(&QUEUES).as_ref().and_then(|m| m.get(supi).cloned());
    let saved_told = told(supi);
    let mut passed_on = changes.clone();
    let for_the_ue = information::take_out(&mut passed_on);
    let mut t = saved_told.clone().unwrap_or_default();
    let enqueued = if passed_on.is_empty() {
        Ok(false)
    } else {
        enqueue_locked(supi, passed_on, time, false)
    };
    let started = match enqueued {
        Ok(started) => started,
        Err(()) => {
            log::warn!(
                "[{ue}] {MAX_QUEUED_PER_SUPI} data changes already wait for delivery: \
                 503, the UDR resends this one",
                ue = log_ue(supi)
            );
            return unavailable("too many data changes waiting for delivery");
        }
    };
    t.seq += 1;
    for (set, changes) in &changes {
        let followed = t.docs.get(set).and_then(|doc| apply_changes(doc, changes));
        match followed {
            Some(doc) => {
                t.docs.insert(set.clone(), doc);
            }
            None => {
                t.docs.remove(set);
                t.resync = true;
            }
        }
    }
    information::mark(&mut t, for_the_ue);
    set_told(supi, Some(t));
    if let Err(e) = persist_locked(&held, &[Rec::Queue(supi), Rec::Told(supi)]).await {
        // Nothing kept: the UDR keeps its baseline and resends.
        log::error!(
            "[{ue}] data change not written to the state file: {e}; 503",
            ue = log_ue(supi)
        );
        restore_queue(supi, saved_queue);
        set_told(supi, saved_told);
        return unavailable("the change could not be stored");
    }
    drop(held);
    delivery::start_or_wake(supi, started);
    information::spawn(supi);
    SbiResponse::with_status(204)
}

/// Put `supi`'s queue back to `saved` (undoing an enqueue whose write failed).
fn restore_queue(supi: &str, saved: Option<VecDeque<Queued>>) {
    let mut map = lock(&QUEUES);
    let map = map.get_or_insert_with(HashMap::new);
    match saved {
        Some(q) => map.insert(supi.to_string(), q),
        None => map.remove(supi),
    };
}

/// Queue `changes` for delivery to `supi`'s consumers, behind every change accepted
/// before them. `Ok(true)` when the SUPI had no queue, so the caller starts its
/// worker ([`delivery::start_or_wake`]) once the change is written. When the queue is full
/// ([`MAX_QUEUED_PER_SUPI`]) the oldest change is given up if only consumers that do not
/// answer still wait for it, so that they do not keep new changes from the others; `Err` if
/// another one waits for it. `over_cap` lets one re-derived change in past
/// the bound ([`resync`]). The caller holds [`STATE_LOCK`].
fn enqueue_locked(
    supi: &str,
    changes: BySet<Vec<Value>>,
    slices_changed: Option<String>,
    over_cap: bool,
) -> Result<bool, ()> {
    let mut map = lock(&QUEUES);
    let map = map.get_or_insert_with(HashMap::new);
    let entry = Queued {
        id: next_change_id(),
        changes,
        pending: None,
        slices_changed,
    };
    if let Some(queue) = map.get_mut(supi) {
        // A worker runs for the SUPI and takes this one after the others.
        // The head stays in the queue while it is being delivered, so the bound
        // is on the ones waiting behind it.
        let waiting = queue.len().saturating_sub(1);
        if waiting >= MAX_QUEUED_PER_SUPI && !(over_cap && waiting <= MAX_QUEUED_PER_SUPI) {
            let oldest = queue.front();
            if !oldest.is_some_and(|q| delivery::waits_for_failing_only(supi, q)) {
                return Err(());
            }
            let given_up = queue.pop_front().and_then(|q| q.pending);
            log::warn!(
                "[{ue}] {waiting} data changes wait for delivery: the oldest is given up for a \
                 new one, not delivered to SDM subscriptions {:?}",
                given_up.unwrap_or_default(),
                ue = log_ue(supi)
            );
        }
        queue.push_back(entry);
        return Ok(false);
    }
    map.insert(supi.to_string(), VecDeque::from([entry]));
    Ok(true)
}

/// #2211: every queue removal written to the state file, with where it was
/// written from (tests): a test that finds a queue gone from the file can say
/// who removed it instead of only that it is gone.
#[cfg(test)]
static QUEUE_REMOVALS: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());

#[cfg(test)]
fn note_queue_removal_for_test(supi: &str) {
    let trace = std::backtrace::Backtrace::force_capture().to_string();
    let mut removals = QUEUE_REMOVALS.lock().unwrap_or_else(|e| e.into_inner());
    removals.push((supi.to_string(), trace));
    if removals.len() > 64 {
        removals.remove(0);
    }
}

/// The queue removals [`note_queue_removal_for_test`] saw for `supi` (tests).
#[cfg(test)]
pub(crate) fn queue_removals_for_test(supi: &str) -> Vec<String> {
    QUEUE_REMOVALS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .filter(|(s, _)| s == supi)
        .map(|(_, t)| t.clone())
        .collect()
}

/// Forget every leg, queue and told am-data, and stop every worker (tests).
#[cfg(test)]
pub(crate) fn clear_legs() {
    GENERATION.fetch_add(1, Ordering::SeqCst);
    *lock(&LEGS) = None;
    *lock(&QUEUES) = None;
    *lock(&TOLD) = None;
    delivery::wake_all();
    information::clear();
}

/// `supi`'s leg's token, if any (tests).
#[cfg(test)]
pub(crate) fn leg_token(supi: &str) -> Option<String> {
    leg(supi).map(|l| l.token)
}

#[cfg(test)]
mod tests {
    use super::*;

    mod information_tests;
    mod restored_tests;
    mod slice_change_tests;
    mod slice_groups_tests;
    mod upstream_tests;

    /// #1865 (R32 on #1936 M1): a restored SDM subscription keeps its verified
    /// creator; one written before #1865 is bound to the nfInstanceId it names,
    /// never left ownerless (frozen under production).
    /// REVERT-VERIFIED: with `restored_owner` returning `saved.owner` alone the
    /// legacy record restores ownerless and the second assertion fails.
    #[test]
    fn a_restored_sdm_subscription_is_still_bound_1865() {
        let record = |owner: Option<&str>, nf: Option<&str>| SavedSdmSubscription {
            id: "s-1865".into(),
            supi: "imsi-001010000001865".into(),
            nf_instance_id: nf.map(str::to_string),
            callback_reference: Some("http://amf/cb".into()),
            monitored_resource_uris: vec![],
            filter: Default::default(),
            slice_groups: false,
            owner: owner.map(str::to_string),
            implicit: false,
            expiry: None,
            unregistered_expiry: None,
        };
        let amf = "aaaaaaaa-1865-4000-8000-0000000000a1";
        assert_eq!(
            restored_owner(&record(Some(amf), Some("declared"))).as_deref(),
            Some(amf)
        );
        assert_eq!(
            restored_owner(&record(None, Some(amf))).as_deref(),
            Some(amf)
        );
        assert_eq!(restored_owner(&record(None, Some(" "))), None);
        // A pre-#1865 file has no `owner` member at all.
        let legacy: SavedSdmSubscription = serde_json::from_value(serde_json::json!({
            "id": "s-old", "supi": "imsi-1", "nfInstanceId": amf,
            "monitoredResourceUris": []
        }))
        .unwrap();
        assert_eq!(legacy.owner, None);
        assert_eq!(restored_owner(&legacy).as_deref(), Some(amf));
        // And a written record carries it.
        let mut sub =
            crate::context::UdmSdmSubscription::for_supi("imsi-1", Some(amf.into()), None, vec![]);
        sub.owner = Some(amf.into());
        assert_eq!(saved(sub).owner.as_deref(), Some(amf));
    }
    use crate::ee_amf::set_notify_base;
    use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
    use std::sync::Arc;

    type Seen = Arc<Mutex<Vec<(String, String, Value)>>>;

    async fn wait_listening(addr: std::net::SocketAddr) {
        for _ in 0..200 {
            if tokio::net::TcpStream::connect(addr).await.is_ok() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// A peer answering `status` to every request (201 with a Location to a POST
    /// when `status` is 201), recording (method, path, body). Its base URI.
    async fn stub(status: u16) -> (SbiServer, String, Seen) {
        let seen: Seen = Arc::default();
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        let log = seen.clone();
        server
            .start(move |req: SbiRequest| {
                let log = log.clone();
                async move {
                    let body = req
                        .http
                        .content
                        .as_deref()
                        .and_then(|b| serde_json::from_str(b).ok())
                        .unwrap_or(Value::Null);
                    let path = req.header.uri.clone();
                    log.lock()
                        .expect("seen")
                        .push((req.header.method.clone(), path, body));
                    match (req.header.method.as_str(), status) {
                        ("POST", 201) => SbiResponse::with_status(201).with_header(
                            "Location",
                            "/nudr-dr/v2/subscription-data/subs-to-notify/77",
                        ),
                        ("DELETE", _) => SbiResponse::with_status(204),
                        _ => SbiResponse::with_status(status),
                    }
                }
            })
            .await
            .expect("stub starts");
        wait_listening(addr).await;
        (server, format!("http://127.0.0.1:{}", addr.port()), seen)
    }

    fn requests(seen: &Seen, method: &str) -> Vec<(String, Value)> {
        seen.lock()
            .expect("seen")
            .iter()
            .filter(|(m, _, _)| m == method)
            .map(|(_, p, b)| (p.clone(), b.clone()))
            .collect()
    }

    /// The UDM's own SBI listener (its real router); its base URI.
    async fn udm_server() -> (SbiServer, String) {
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let udm = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        udm.start(crate::app::udm_sbi_request_handler)
            .await
            .expect("udm starts");
        wait_listening(addr).await;
        (udm, format!("http://127.0.0.1:{}", addr.port()))
    }

    /// An AMF's SDM subscribe of `supi`'s am-data with `callback`; the reconcile it
    /// spawned has finished on return.
    async fn sdm_subscribe(supi: &str, callback: &str) -> String {
        let mut req = SbiRequest::post(format!("/nudm-sdm/v2/{supi}/sdm-subscriptions"));
        req.http.content = Some(
            json!({
                "nfInstanceId": "amf-1775",
                "callbackReference": callback,
                "monitoredResourceUris": [format!("/nudm-sdm/v2/{supi}/am-data")],
            })
            .to_string(),
        );
        let resp =
            crate::app::handle_sdm_subscribe(supi, &crate::app::as_test_consumer(&req)).await;
        assert_eq!(resp.status, 201);
        wait_idle().await;
        serde_json::from_str::<Value>(resp.http.content.as_deref().expect("body")).expect("json")
            ["subscriptionId"]
            .as_str()
            .expect("id")
            .to_string()
    }

    /// A UDR that takes its time for a subscription (`slow_ms`) and answers it `status`.
    /// The data of the UE changes while it is asked: "after" from the answer on. Its base
    /// URI and the number of subscriptions that it was asked for.
    async fn changing_udr(slow_ms: u64, status: u16) -> (SbiServer, String, Arc<AtomicUsize>) {
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        let (asked, changed) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let count = asked.clone();
        server
            .start(move |req: SbiRequest| {
                let (asked, changed) = (count.clone(), changed.clone());
                async move {
                    match req.header.method.as_str() {
                        "POST" => {
                            asked.fetch_add(1, Ordering::SeqCst);
                            tokio::time::sleep(Duration::from_millis(slow_ms)).await;
                            changed.store(1, Ordering::SeqCst);
                            SbiResponse::with_status(status).with_header(
                                "Location",
                                "/nudr-dr/v2/subscription-data/subs-to-notify/77",
                            )
                        }
                        "GET" => {
                            let now = ["before", "after"][changed.load(Ordering::SeqCst)];
                            let data = json!({"gpsis": [now]});
                            SbiResponse::with_status(200)
                                .with_body(data.to_string(), "application/json")
                        }
                        _ => SbiResponse::with_status(204),
                    }
                }
            })
            .await
            .expect("udr starts");
        wait_listening(addr).await;
        (server, format!("http://127.0.0.1:{}", addr.port()), asked)
    }

    /// A subscription of `supi` to the changes of `data_set`: the answer.
    async fn subscribe_to(supi: &str, data_set: &str) -> SbiResponse {
        subscribe_to_all(supi, &[data_set]).await
    }

    async fn subscribe_to_all(supi: &str, data_sets: &[&str]) -> SbiResponse {
        let uri = |set: &&str| format!("/nudm-sdm/v2/{supi}/{set}");
        let monitored: Vec<String> = data_sets.iter().map(uri).collect();
        let mut req = SbiRequest::post(format!("/nudm-sdm/v2/{supi}/sdm-subscriptions"));
        let body = json!({
            "nfInstanceId": "nf-1",
            "callbackReference": "http://127.0.0.1:9/cb",
            "monitoredResourceUris": monitored,
        });
        req.http.content = Some(body.to_string());
        crate::app::handle_sdm_subscribe(supi, &crate::app::as_test_consumer(&req)).await
    }

    /// The UDM tells of the UE's contexts itself: such a subscription needs no UDR, also
    /// when the UDR refuses the one for other data of the subscriber.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn a_subscription_to_a_ue_context_needs_no_udr_3398() {
        let (_udr, base, asked) = changing_udr(0, 500).await;
        let _locks = setup(&base).await;
        set_notify_base(Some("http://127.0.0.1:9".to_string()));
        let held = |supi: &str| {
            let ctx = udm_self();
            let ctx = ctx.read().expect("ctx");
            ctx.sdm_subscriptions_for_supi(supi).len()
        };
        let contexts = ["ue-context-in-amf-data", "ue-context-in-smf-data"];
        for (n, data_set) in contexts.into_iter().enumerate() {
            let supi = format!("imsi-00101000033980{n}");
            assert_eq!(
                subscribe_to(&supi, data_set).await.status,
                201,
                "{data_set}"
            );
            wait_idle().await;
            assert_eq!(held(&supi), 1, "{data_set}");
            assert_eq!(asked.load(Ordering::SeqCst), 0, "{data_set}: not asked");
        }
        // With am-data it does need it, and what the subscriber has already stays.
        let supi = "imsi-001010000339809";
        assert_eq!(subscribe_to(supi, contexts[0]).await.status, 201);
        let resp = subscribe_to_all(supi, &["ue-context-in-amf-data", "am-data"]).await;
        assert_eq!(resp.status, 502);
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        assert_eq!(held(supi), 1);
        // Nor does it matter that another subscription of the subscriber has no UDR yet.
        let ctx = udm_self();
        let stored = ctx.read().expect("ctx").sdm_subscriptions_for_supi(supi);
        let mut waiting = stored[0].clone();
        waiting.id = "sub-3398-waiting".to_string();
        waiting.monitored_resource_uris = vec![format!("/nudm-sdm/v2/{supi}/am-data")];
        ctx.read().expect("ctx").sdm_subscription_insert(waiting);
        assert_eq!(subscribe_to(supi, contexts[1]).await.status, 201);
        assert_eq!(held(supi), 3);
        ctx.read()
            .expect("ctx")
            .sdm_subscription_remove("sub-3398-waiting");
        wait_idle().await;
        clear_legs();
    }

    /// The consumer reads the data after its 201, and what changes later is notified. So
    /// the UDR has to tell this UDM of changes when the 201 is sent, for each data set.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn no_change_is_lost_between_the_201_and_the_udr_subscription_3398() {
        let (_udr, base, asked) = changing_udr(300, 201).await;
        let _locks = setup(&base).await;
        set_notify_base(Some("http://127.0.0.1:9".to_string()));
        for (n, (data_set, _)) in DATA_SETS.iter().enumerate() {
            let supi = format!("imsi-00101000003398{n}");
            let resp = subscribe_to(&supi, data_set).await;
            assert_eq!(resp.status, 201, "{data_set}");
            assert_eq!(asked.load(Ordering::SeqCst), n + 1, "{data_set}");
            assert!(leg(&supi).is_some(), "{data_set}: the UDR tells changes");
            // A second consumer needs no other one.
            assert_eq!(subscribe_to(&supi, data_set).await.status, 201);
            assert_eq!(asked.load(Ordering::SeqCst), n + 1, "{data_set}");
        }
        wait_idle().await;
        clear_legs();
    }

    /// A UDR that refuses, answers without the subscription or too late: the consumer is
    /// told, and nothing of the subscription is left, not in the state file either. Its next
    /// try is a new one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn a_subscription_without_the_udrs_is_refused_3398() {
        let supi = "imsi-001010000033985";
        let held = || {
            let ctx = udm_self();
            let ctx = ctx.read().expect("ctx");
            ctx.sdm_subscriptions_for_supi(supi).len()
        };
        let (_udr, working, _) = changing_udr(0, 201).await;
        let _locks = setup(&working).await;
        let path = temp_state_path("3398");
        for (slow_ms, status, told_status, cause) in [
            (0, 500, 502, "INBOUND_SERVER_ERROR"),
            (0, 404, 500, "SYSTEM_FAILURE"),
            (0, 200, 500, "SYSTEM_FAILURE"),
            (3_500, 201, 504, "TARGET_NF_NOT_REACHABLE"),
        ] {
            let what = format!("{status} after {slow_ms} ms");
            init_state(Some(path.clone())).await.expect("state file");
            set_notify_base(Some("http://127.0.0.1:9".to_string()));
            let (_udr, base, asked) = changing_udr(slow_ms, status).await;
            let port = |base: &str| base.rsplit(':').next().expect("port").to_string();
            std::env::set_var("UDR_SBI_PORT", port(&base));
            let resp = subscribe_to(supi, "uc-data").await;
            assert_eq!(resp.status, told_status, "{what}");
            assert!(resp.http.get_header("location").is_none(), "{what}");
            let problem = resp.http.content.as_deref().expect("a body");
            let problem: Value = serde_json::from_str(problem).expect("JSON");
            assert_eq!(problem["cause"], cause, "{what}");
            assert_eq!(asked.load(Ordering::SeqCst), 1, "{what}");
            wait_idle().await;
            assert_eq!(held(), 0, "{what}");
            assert!(leg(supi).is_none() && told(supi).is_none(), "{what}");
            crash().await;
            assert_eq!(init_state(Some(path.clone())).await, Ok(0), "{what}");

            std::env::set_var("UDR_SBI_PORT", port(&working));
            assert_eq!(subscribe_to(supi, "uc-data").await.status, 201, "{what}");
            assert!(held() == 1 && leg(supi).is_some(), "{what}: the next try");
            wait_idle().await;
            crash().await;
            let _ = std::fs::remove_file(&path);
        }
        init_state(None).await.expect("memory-only");
    }

    /// The UDR's subscription comes after the consumer was refused, as another exchange of
    /// the subscriber was before it: nobody needs it, so it is deleted.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn a_udr_subscription_after_the_refusal_is_deleted_3398() {
        let supi = "imsi-001010000033986";
        let (_udr, base, asked) = changing_udr(1_000, 201).await;
        let _locks = setup(&base).await;
        set_notify_base(Some("http://127.0.0.1:9".to_string()));
        let lock = supi_lock(supi);
        let other = lock.clone().lock_owned().await;
        let before = async {
            tokio::time::sleep(Duration::from_millis(2_500)).await;
            drop(other);
        };
        let (resp, ()) = tokio::join!(subscribe_to(supi, "uc-data"), before);
        assert_eq!(resp.status, 504);
        wait_idle().await;
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        assert!(leg(supi).is_none(), "deleted again");
        clear_legs();
    }

    /// One change, to am-data.
    fn am_data(change: Value) -> BySet<Vec<Value>> {
        BySet::from([("am-data".to_string(), vec![change])])
    }

    /// The UDR's DataChangeNotify for `supi`'s am-data going from `old` to `new`,
    /// built by udrd's REAL builders.
    fn udr_notify(supi: &str, callback: &str, old: &Value, new: &Value) -> Value {
        udr_notify_of(supi, callback, &[("am-data", old, new)])
    }

    /// The UDR's DataChangeNotify for the data sets `changed`: name, old and new data.
    fn udr_notify_of(supi: &str, callback: &str, changed: &[(&str, &Value, &Value)]) -> Value {
        use nextgcore_udrd::data_store as udr;
        let sub = udr::StoredSub {
            id: "77".to_string(),
            kind: udr::SubKind::SubscriptionData,
            notify_uri: callback.to_string(),
            body: json!({ "callbackReference": callback }),
            owner: None,
        };
        let changed = changed.iter().map(|(set, old, new)| {
            let changes = udr::provisioned_data_changes(old, new);
            (udr::provisioned_data_path(supi, set), changes)
        });
        udr::data_change_notify(&sub, supi, changed.collect())
    }

    /// The Nudm_SDM_Notification of `changes` to `supi`'s am-data.
    fn am_data_notification(supi: &str, subscription_id: &str, changes: &[Value]) -> Value {
        json!({
            "notifyItems": [
                {"resourceId": format!("/nudm-sdm/v2/{supi}/am-data"), "changes": changes}
            ],
            "subscriptionId": subscription_id,
        })
    }

    async fn post(uri: &str, body: &Value) -> u16 {
        crate::sbi_path::udm_sbi_send_callback_notification(
            nextgcore_sbi::callback::Callback::NUDM_SDM,
            uri,
            None,
            body,
        )
        .await
        .expect("answered")
        .status
    }

    /// The locks, a dev profile, fresh UDM and AMF contexts, the UDR env pointed at
    /// `udr_base`. Hold the returned guards.
    #[allow(clippy::await_holding_lock)] // the std guard is the returned serialisation
    async fn setup(
        udr_base: &str,
    ) -> (
        tokio::sync::MutexGuard<'static, ()>,
        std::sync::MutexGuard<'static, ()>,
    ) {
        let udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
        let guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        std::env::remove_var("UDM_NOTIFY_DISABLE");
        crate::context::udm_context_init(64, 64);
        // Other tests' SDM subscriptions stay in the shared context otherwise, and
        // a leg refresh would reconcile them against this test's UDR.
        udm_self().read().expect("ctx").ue_remove_all();
        clear_legs();
        // #1836: memory-only unless a test opens a state file; resends quick.
        init_state(None).await.expect("memory-only");
        RETRY_BASE_MS.store(50, Ordering::SeqCst);
        RETRY_WINDOW_MS.store(600_000, Ordering::SeqCst);
        PANIC_DELIVERY.store(false, Ordering::SeqCst);
        let port = udr_base.rsplit(':').next().expect("port");
        std::env::set_var("UDR_SBI_ADDR", "127.0.0.1");
        std::env::set_var("UDR_SBI_PORT", port);
        (udr_env, guard)
    }

    /// **#1775 acceptance, TS 23.502 §4.5.1, both peers.** The AMF's SDM
    /// subscription to am-data makes this UDM subscribe at the UDR for that am-data
    /// (TS 29.505), with its own tokened callback. A provisioning change of the
    /// subscribed UE-AMBR and GPSI, as udrd's real builders put it in a
    /// DataChangeNotify, posted to that callback on the UDM's real router, reaches
    /// amfd's REAL `sdmsubscription-notify/{token}` handler, which applies it: the
    /// UE's UE-AMBR and GPSI are the new ones. The AMF unsubscribing takes the UDR
    /// subscription with it.
    ///
    /// REVERT-VERIFIED: with `spawn_reconcile` not called at SDM subscribe, no UDR
    /// subscription is made; with the deliveries skipped in
    /// `handle_udr_data_change`, the UDR is answered 204 and the AMF keeps the old
    /// UE-AMBR.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn a_provisioned_am_data_change_reaches_amfd_through_the_udm_1775() {
        let (_udr, udr_base, udr_seen) = stub(201).await;
        let _locks = setup(&udr_base).await;
        let (_udm, udm_base) = udm_server().await;
        set_notify_base(Some(udm_base.clone()));
        let supi = "imsi-001010000017751";
        let amf_token = "0123456789abcdef0123456789a17751";
        let old = json!({
            "subscribedUeAmbr": {"uplink": "1 Mbps", "downlink": "2 Mbps"},
            "gpsis": ["msisdn-4917751"],
        });

        // amfd's REAL Namf router, holding the UE (CM-IDLE) with its am-data.
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let amf = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        amf.start(nextgcore_amfd::namf_request_handler)
            .await
            .expect("amfd starts");
        wait_listening(addr).await;
        nextgcore_amfd::test_support::init_context();
        {
            let ctx = nextgcore_amfd::context::amf_self();
            let guard = ctx.read().expect("amf ctx");
            let ran = guard.ran_ue_add(901_775, 61_775).expect("ran_ue_add");
            let mut ue = guard.amf_ue_add(ran.id).expect("amf_ue_add");
            ue.supi = Some(supi.to_string());
            ue.sdm_notify_token = Some(amf_token.to_string());
            ue.am_data = Some(old.clone());
            ue.gpsi = Some("msisdn-4917751".to_string());
            ue.ue_ambr.uplink = 1_000_000;
            ue.ue_ambr.downlink = 2_000_000;
            ue.ran_ue_id = nextgcore_amfd::context::NEXTGCORE_INVALID_POOL_ID;
            guard.amf_ue_publish(&ue, 61_775, 901_775);
            guard.amf_ue_update(&ue);
        }
        let built = nextgcore_amfd::sbi_path::sdm_callback_reference(supi, Some(amf_token));
        let amf_callback = format!(
            "http://127.0.0.1:{}{}",
            addr.port(),
            &built[built.find("/namf-callback").expect("path")..]
        );

        let sdm_id = sdm_subscribe(supi, &amf_callback).await;
        let made = requests(&udr_seen, "POST");
        assert_eq!(made.len(), 1, "one UDR subscription: {made:?}");
        let (path, body) = &made[0];
        assert_eq!(path, "/nudr-dr/v2/subscription-data/subs-to-notify");
        assert_eq!(
            body["monitoredResourceUris"],
            json!(nextgcore_udrd::data_store::WATCHED_DATA_SETS
                .map(|set| nextgcore_udrd::data_store::provisioned_data_path(supi, set)))
        );
        assert!(
            body.get("ueId").is_none(),
            "the provisioned data only, not every change of the UE"
        );
        let token = leg_token(supi).expect("leg");
        let udm_callback = format!("{udm_base}{}", data_change_path(supi, &token));
        assert_eq!(body["callbackReference"], udm_callback);

        let new = json!({
            "subscribedUeAmbr": {"uplink": "5 Mbps", "downlink": "10 Mbps"},
            "gpsis": ["msisdn-4917759"],
        });
        let notify = udr_notify(supi, &udm_callback, &old, &new);
        assert_eq!(post(&udm_callback, &notify).await, 204);
        // Accepted, then delivered (#1775 review MAJOR-1).
        wait_idle().await;
        let ue = nextgcore_amfd::context::amf_self()
            .read()
            .expect("amf ctx")
            .amf_ue_find_by_supi(supi)
            .expect("ue");
        assert_eq!(
            (ue.ue_ambr.uplink, ue.ue_ambr.downlink),
            (5_000_000, 10_000_000),
            "the new UE-AMBR"
        );
        assert_eq!(ue.gpsi.as_deref(), Some("msisdn-4917759"), "the new GPSI");

        assert_eq!(
            crate::app::handle_sdm_unsubscribe(
                supi,
                &sdm_id,
                &crate::app::as_test_consumer(&SbiRequest::default())
            )
            .await
            .status,
            204
        );
        wait_idle().await;
        assert_eq!(
            requests(&udr_seen, "DELETE"),
            vec![(
                "/nudr-dr/v2/subscription-data/subs-to-notify/77".to_string(),
                Value::Null
            )],
            "the last am-data subscription takes the UDR leg with it"
        );
        assert!(leg_token(supi).is_none());
        amf.stop().await.expect("stop");
    }

    /// **#1775, TS 29.503 Table 6.1.5.2-3 at the consumer.** A notification on a
    /// token this UDM does not hold is 404 (the UDR then removes it) and is sent to
    /// no one. A consumer's 400 is a refusal: the change is sent once and not again,
    /// and the subscription stays. A consumer's 404 says its subscription is gone:
    /// it is removed here, and with it the UDR leg.
    ///
    /// REVERT-VERIFIED: with `token_matches` not checked, the forged notification is
    /// delivered (the 400 consumer sees 2 posts); with the 404 arm not removing the
    /// subscription, it is still stored and no DELETE reaches the UDR.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn refusals_are_not_resent_and_a_gone_consumer_is_removed_1775() {
        let (_udr, udr_base, udr_seen) = stub(201).await;
        let _locks = setup(&udr_base).await;
        let (_udm, udm_base) = udm_server().await;
        set_notify_base(Some(udm_base.clone()));
        let (_refusing, refusing_base, refused) = stub(400).await;
        let (_gone, gone_base, gone) = stub(404).await;
        let supi = "imsi-001010000017752";
        let refusing_id = sdm_subscribe(supi, &format!("{refusing_base}/cb/sdm-notify/a")).await;
        let gone_id = sdm_subscribe(supi, &format!("{gone_base}/cb/sdm-notify/b")).await;
        assert_eq!(requests(&udr_seen, "POST").len(), 1, "one leg per SUPI");
        let token = leg_token(supi).expect("leg");
        let udm_callback = format!("{udm_base}{}", data_change_path(supi, &token));
        let notify = udr_notify(
            supi,
            &udm_callback,
            &json!({"gpsis": ["msisdn-1"]}),
            &json!({"gpsis": ["msisdn-2"]}),
        );

        let forged = format!("{udm_base}{}", data_change_path(supi, "0000forged0000"));
        assert_eq!(
            post(&forged, &notify).await,
            404,
            "not a leg this UDM holds"
        );
        assert!(requests(&refused, "POST").is_empty() && requests(&gone, "POST").is_empty());

        assert_eq!(post(&udm_callback, &notify).await, 204);
        wait_idle().await;
        let sent = requests(&refused, "POST");
        assert_eq!(sent.len(), 1, "a refusal is not resent: {sent:?}");
        assert_eq!(
            sent[0].1,
            am_data_notification(
                supi,
                &refusing_id,
                &[json!({"op": "REPLACE", "path": "/gpsis",
                         "newValue": ["msisdn-2"], "origValue": ["msisdn-1"]})]
            )
        );
        assert_eq!(requests(&gone, "POST").len(), 1);
        let held: Vec<String> = udm_self()
            .read()
            .expect("ctx")
            .sdm_subscriptions_for_supi(supi)
            .into_iter()
            .map(|s| s.id)
            .collect();
        assert_eq!(held, vec![refusing_id.clone()], "the gone one is removed");
        assert!(!held.contains(&gone_id));
        assert!(
            requests(&udr_seen, "DELETE").is_empty(),
            "one still needs the leg"
        );

        assert_eq!(
            crate::app::handle_sdm_unsubscribe(
                supi,
                &refusing_id,
                &crate::app::as_test_consumer(&SbiRequest::default())
            )
            .await
            .status,
            204
        );
        wait_idle().await;
        assert_eq!(requests(&udr_seen, "DELETE").len(), 1);
    }

    /// A consumer that answers 204 to each notification after `delay(body)`. It
    /// records the body when the answer is made (so the record is in answer order),
    /// or on arrival when `on_arrival`. Its base URI.
    async fn slow_consumer(
        delay: fn(&Value) -> Duration,
        on_arrival: bool,
    ) -> (SbiServer, String, Arc<Mutex<Vec<Value>>>) {
        let seen: Arc<Mutex<Vec<Value>>> = Arc::default();
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        let log = seen.clone();
        server
            .start(move |req: SbiRequest| {
                let log = log.clone();
                async move {
                    let body: Value = req
                        .http
                        .content
                        .as_deref()
                        .and_then(|b| serde_json::from_str(b).ok())
                        .unwrap_or(Value::Null);
                    if on_arrival {
                        log.lock().expect("seen").push(body.clone());
                    }
                    tokio::time::sleep(delay(&body)).await;
                    if !on_arrival {
                        log.lock().expect("seen").push(body);
                    }
                    SbiResponse::with_status(204)
                }
            })
            .await
            .expect("consumer starts");
        wait_listening(addr).await;
        (server, format!("http://127.0.0.1:{}", addr.port()), seen)
    }

    /// The `newValue` of the first change of each recorded ModificationNotification.
    fn told_values(seen: &Arc<Mutex<Vec<Value>>>) -> Vec<Value> {
        seen.lock()
            .expect("seen")
            .iter()
            .map(|n| n["notifyItems"][0]["changes"][0]["newValue"].clone())
            .collect()
    }

    /// **#1775 review MAJOR-1** (failure-path check 2, both peers): the UDR's real
    /// delivery (`deliver_notification`, which waits 3 s) is answered 204 as soon as
    /// the UDM has accepted the notification, although its two consumers each take
    /// 2 s to answer, so trying them first would take 4 s, longer than the UDR
    /// waits. So the UDR advances and does not
    /// resend, and each consumer gets exactly one POST.
    ///
    /// REVERT-VERIFIED: with the consumers tried one after another before the UDR is
    /// answered (the code under review), the UDR's delivery times out ("answered
    /// before the consumer").
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn the_udr_is_answered_before_a_slow_consumer_1775() {
        let (_udr, udr_base, _udr_seen) = stub(201).await;
        let _locks = setup(&udr_base).await;
        let (_udm, udm_base) = udm_server().await;
        set_notify_base(Some(udm_base.clone()));
        // 2 s each: 1 s inside the UDM's 3 s bound on a consumer (#1836 resends a
        // timed-out one), and 4 s one after the other, 1 s longer than the UDR
        // waits (R28: the margin either way is 1 s).
        let (_slow, slow_base, seen) = slow_consumer(|_| Duration::from_secs(2), true).await;
        let (_slower, slower_base, seen_too) =
            slow_consumer(|_| Duration::from_secs(2), true).await;
        let supi = "imsi-001010000017754";
        sdm_subscribe(supi, &format!("{slow_base}/cb/sdm-notify/slow")).await;
        sdm_subscribe(supi, &format!("{slower_base}/cb/sdm-notify/slower")).await;
        let token = leg_token(supi).expect("leg");
        let udm_callback = format!("{udm_base}{}", data_change_path(supi, &token));
        let notify = udr_notify(
            supi,
            &udm_callback,
            &json!({"gpsis": ["msisdn-1"]}),
            &json!({"gpsis": ["msisdn-2"]}),
        );
        let answered = nextgcore_udrd::data_store::deliver_notification(
            nextgcore_sbi::callback::Callback::NUDR_SUBSCRIPTION_DATA,
            &udm_callback,
            &notify,
        )
        .await;
        assert_eq!(answered, Ok(204), "answered before the consumer");
        // Each answers within the UDM's bound, and is told once.
        tokio::time::sleep(Duration::from_millis(2500)).await;
        wait_idle().await;
        for seen in [&seen, &seen_too] {
            assert_eq!(
                told_values(seen),
                vec![json!(["msisdn-2"])],
                "exactly one POST"
            );
        }
        clear_legs();
    }

    /// **#1775 review MAJOR-3**: two DataChangeNotify of one SUPI that overlap reach
    /// the consumer in the order the UDR sent them, although the first is the slow
    /// one: the consumer takes 800 ms over the first and none over the second. Both
    /// are accepted (204) at once.
    ///
    /// REVERT-VERIFIED: with a second worker started for the SUPI while one runs
    /// (`enqueue_changes` not joining the running worker's queue), the second
    /// change is told first ("in the order the UDR sent them").
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn overlapping_changes_of_one_supi_arrive_in_order_1775() {
        let (_udr, udr_base, _udr_seen) = stub(201).await;
        let _locks = setup(&udr_base).await;
        let (_udm, udm_base) = udm_server().await;
        set_notify_base(Some(udm_base.clone()));
        let (_slow, slow_base, seen) = slow_consumer(
            |body| {
                if body["notifyItems"][0]["changes"][0]["newValue"] == json!(["msisdn-2"]) {
                    Duration::from_millis(800)
                } else {
                    Duration::ZERO
                }
            },
            false,
        )
        .await;
        let supi = "imsi-001010000017755";
        sdm_subscribe(supi, &format!("{slow_base}/cb/sdm-notify/order")).await;
        let token = leg_token(supi).expect("leg");
        let udm_callback = format!("{udm_base}{}", data_change_path(supi, &token));
        let first = udr_notify(
            supi,
            &udm_callback,
            &json!({"gpsis": ["msisdn-1"]}),
            &json!({"gpsis": ["msisdn-2"]}),
        );
        let second = udr_notify(
            supi,
            &udm_callback,
            &json!({"gpsis": ["msisdn-2"]}),
            &json!({"gpsis": ["msisdn-3"]}),
        );
        assert_eq!(post(&udm_callback, &first).await, 204);
        assert_eq!(post(&udm_callback, &second).await, 204);
        tokio::time::sleep(Duration::from_millis(1200)).await;
        wait_idle().await;
        assert_eq!(
            told_values(&seen),
            vec![json!(["msisdn-2"]), json!(["msisdn-3"])],
            "in the order the UDR sent them"
        );
        clear_legs();
    }

    /// **#1775 review MAJOR-1**: a SUPI's queue is bounded. While its consumer is
    /// slow, the notification after `MAX_QUEUED_PER_SUPI` waiting ones is answered
    /// 503 (the UDR resends it at its next pass); every accepted one is delivered.
    ///
    /// REVERT-VERIFIED: with the bound not checked, that notification is answered
    /// 204 ("bounded").
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn a_full_queue_is_answered_503_1775() {
        let (_udr, udr_base, _udr_seen) = stub(201).await;
        let _locks = setup(&udr_base).await;
        let (_udm, udm_base) = udm_server().await;
        set_notify_base(Some(udm_base.clone()));
        let (_slow, slow_base, seen) = slow_consumer(
            |body| {
                if body["notifyItems"][0]["changes"][0]["newValue"] == json!(0) {
                    Duration::from_millis(1500)
                } else {
                    Duration::ZERO
                }
            },
            false,
        )
        .await;
        let supi = "imsi-001010000017756";
        sdm_subscribe(supi, &format!("{slow_base}/cb/sdm-notify/full")).await;
        let token = leg_token(supi).expect("leg");
        let udm_callback = format!("{udm_base}{}", data_change_path(supi, &token));
        let change =
            |n: usize| udr_notify(supi, &udm_callback, &json!({"n": n + 1}), &json!({"n": n}));
        // The first is taken by the worker and held by the slow consumer; the
        // next MAX_QUEUED_PER_SUPI wait.
        for n in 0..=MAX_QUEUED_PER_SUPI {
            assert_eq!(post(&udm_callback, &change(n)).await, 204, "{n}");
        }
        assert_eq!(
            post(&udm_callback, &change(MAX_QUEUED_PER_SUPI + 1)).await,
            503,
            "bounded"
        );
        tokio::time::sleep(Duration::from_millis(2000)).await;
        wait_idle().await;
        assert_eq!(seen.lock().expect("seen").len(), MAX_QUEUED_PER_SUPI + 1);
        clear_legs();
    }

    /// #1775: only the items of a DataChangeNotify on the data monitored are passed on, with
    /// their ChangeItems unchanged; a malformed one is refused.
    #[test]
    fn only_provisioned_data_changes_are_passed_on_1775() {
        let supi = "imsi-001010000017753";
        let ambr = json!({"op": "REPLACE", "path": "/subscribedUeAmbr", "newValue": {}});
        let notify = json!({
            "ueId": supi,
            "notifyItems": [
                {"resourceId": format!("/nudr-dr/v2/subscription-data/{supi}/pp-data"),
                 "changes": [{"op": "REPLACE", "path": ""}]},
                {"resourceId": format!(
                    "http://udr:7777/nudr-dr/v2/subscription-data/{supi}/provisioned-data/am-data"),
                 "changes": [ambr]},
            ],
        });
        assert_eq!(provisioned_data_changes(supi, &notify), Ok(am_data(ambr)));
        assert!(provisioned_data_changes(supi, &json!({})).is_err());
        let unnamed = json!({"notifyItems": [{"changes": []}]});
        assert!(provisioned_data_changes(supi, &unnamed).is_err());
    }

    // -----------------------------------------------------------------------
    // #1836: durability
    // -----------------------------------------------------------------------

    /// What the programmable UDR holds and was asked.
    #[derive(Default)]
    struct UdrState {
        /// Subscriptions made so far.
        made: u32,
        /// Subscription paths the UDR no longer holds (PATCH answers 404).
        dropped: BTreeSet<String>,
        /// So many PATCHes are answered 500 first: after a 503 the client holds back others.
        refused: usize,
        /// The time that each answer takes.
        slow: Duration,
        /// The am-data a GET answers.
        am_data: Value,
        /// (method, path, body) of every request.
        seen: Vec<(String, String, Value)>,
    }

    /// A UDR that makes subscriptions `.../subs-to-notify/{77 + n}` (echoing the
    /// suggested expiry), answers a PATCH 204 unless the subscription was dropped
    /// (404), and serves `am_data` to a GET. Its base URI.
    async fn programmable_udr(am_data: Value) -> (SbiServer, String, Arc<Mutex<UdrState>>) {
        let state = Arc::new(Mutex::new(UdrState {
            am_data,
            ..Default::default()
        }));
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        let st = state.clone();
        server
            .start(move |req: SbiRequest| {
                let st = st.clone();
                async move {
                    let body: Value = req
                        .http
                        .content
                        .as_deref()
                        .and_then(|b| serde_json::from_str(b).ok())
                        .unwrap_or(Value::Null);
                    let (method, path) = (req.header.method.clone(), req.header.uri.clone());
                    let slow = st.lock().expect("udr").slow;
                    tokio::time::sleep(slow).await;
                    let mut st = st.lock().expect("udr");
                    st.seen.push((method.clone(), path.clone(), body.clone()));
                    match method.as_str() {
                        "POST" => {
                            let n = 77 + st.made;
                            st.made += 1;
                            let mut created = body;
                            created["subscriptionId"] = json!(n.to_string());
                            SbiResponse::with_status(201)
                                .with_header(
                                    "Location",
                                    format!("/nudr-dr/v2/subscription-data/subs-to-notify/{n}"),
                                )
                                .with_body(created.to_string(), "application/json")
                        }
                        "PATCH" if st.refused > 0 => {
                            st.refused -= 1;
                            SbiResponse::with_status(500)
                        }
                        "PATCH" if st.dropped.contains(&path) => SbiResponse::with_status(404),
                        "PATCH" | "DELETE" => SbiResponse::with_status(204),
                        "GET" => SbiResponse::with_status(200)
                            .with_body(st.am_data.to_string(), "application/json"),
                        _ => SbiResponse::with_status(405),
                    }
                }
            })
            .await
            .expect("udr starts");
        wait_listening(addr).await;
        (server, format!("http://127.0.0.1:{}", addr.port()), state)
    }

    /// How many PATCHes the programmable UDR has answered.
    fn patches(udr: &Mutex<UdrState>) -> usize {
        let udr = udr.lock().expect("udr");
        udr.seen.iter().filter(|(m, _, _)| m == "PATCH").count()
    }

    type Answered = Arc<Mutex<Vec<(u16, Value)>>>;

    /// A consumer answering each POST with the next status of `script`, then with
    /// `status`. Records (status, body). Its base URI.
    async fn scripted_consumer(
        script: Vec<u16>,
        status: Arc<std::sync::atomic::AtomicU16>,
    ) -> (SbiServer, String, Answered) {
        let seen: Answered = Arc::default();
        let script = Arc::new(Mutex::new(VecDeque::from(script)));
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        let log = seen.clone();
        server
            .start(move |req: SbiRequest| {
                let (log, script, status) = (log.clone(), script.clone(), status.clone());
                async move {
                    let body: Value = req
                        .http
                        .content
                        .as_deref()
                        .and_then(|b| serde_json::from_str(b).ok())
                        .unwrap_or(Value::Null);
                    let answer = script
                        .lock()
                        .expect("script")
                        .pop_front()
                        .unwrap_or_else(|| status.load(Ordering::SeqCst));
                    log.lock().expect("seen").push((answer, body));
                    SbiResponse::with_status(answer)
                }
            })
            .await
            .expect("consumer starts");
        wait_listening(addr).await;
        (server, format!("http://127.0.0.1:{}", addr.port()), seen)
    }

    /// The `newValue` of the first change of each notification `seen` answered
    /// `status` to.
    fn answered(seen: &Answered, status: Option<u16>) -> Vec<Value> {
        seen.lock()
            .expect("seen")
            .iter()
            .filter(|(s, _)| status.is_none_or(|want| *s == want))
            .map(|(_, n)| n["notifyItems"][0]["changes"][0]["newValue"].clone())
            .collect()
    }

    /// Wait until `seen` holds `n` answers of `status`, for at most 5 s.
    async fn wait_answers(seen: &Answered, status: u16, n: usize) {
        for _ in 0..500 {
            if answered(seen, Some(status)).len() >= n {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// #2211: a state file in a directory of its own, so nothing else in the
    /// shared temporary directory (another test's file, a store's sweep of stale
    /// temporaries) can touch it.
    fn temp_state_path(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "udm-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("state directory");
        dir.join("state.json")
    }

    /// A UDM crash: every worker stops, and everything in memory is gone.
    ///
    /// Under [`STATE_LOCK`], as a real crash cannot land between a change and its
    /// write (#1896 R30): `clear_legs` takes no lock of its own, so a worker that
    /// had passed its generation check could otherwise persist its SUPI's queue
    /// from the emptied maps, as a delete, and the "restarted" UDM would find it
    /// gone (`a_1836_snapshot_is_migrated_to_the_log_1896`, 4 in 6 parallel runs).
    async fn crash() {
        {
            let _held = STATE_LOCK.lock().await;
            clear_legs();
            udm_self().read().expect("ctx").ue_remove_all();
        }
        wait_idle().await;
    }

    fn gpsis(n: u32) -> Value {
        json!({"gpsis": [format!("msisdn-{n}")]})
    }

    /// **#1836 part 1, UDM restart (both peers: the UDR's real builders and
    /// delivery, the UDM's real router).** A change the UDM accepted (204 to the
    /// UDR) while its AMF answered 503 is in the state file. After a crash and a
    /// start on that file, the UDR's next notification on the same leg is admitted
    /// (the token is restored, not answered 404 as before), the change accepted
    /// before the crash is delivered, before the later one and once, and the first
    /// refresh re-points the leg to the restarted UDM's new address with the same
    /// token.
    ///
    /// REVERT-VERIFIED: with `persist_locked` writing nothing, nothing is restored
    /// ("the SDM subscription"); with the legs not restored by `init_state`, the
    /// restarted UDM answers the UDR's notification 404 ("the restored leg admits
    /// the UDR"); with the queues not restored, the change accepted before the
    /// crash never arrives ("delivered after the restart, in order, once").
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn an_accepted_change_survives_a_udm_restart_1836() {
        let (_udr, udr_base, udr) = programmable_udr(gpsis(1)).await;
        let _locks = setup(&udr_base).await;
        let path = temp_state_path("1836-restart");
        init_state(Some(path.clone())).await.expect("state file");
        let (_udm, udm_base) = udm_server().await;
        set_notify_base(Some(udm_base.clone()));
        let status = Arc::new(std::sync::atomic::AtomicU16::new(503));
        let (_amf, amf_base, seen) = scripted_consumer(vec![], status.clone()).await;
        let supi = "imsi-001010000018361";
        let sdm_id = sdm_subscribe(supi, &format!("{amf_base}/cb/sdm-notify/r")).await;
        let token = leg_token(supi).expect("leg");
        let udm_callback = format!("{udm_base}{}", data_change_path(supi, &token));

        let first = udr_notify(supi, &udm_callback, &gpsis(1), &gpsis(2));
        assert_eq!(
            nextgcore_udrd::data_store::deliver_notification(
                nextgcore_sbi::callback::Callback::NUDR_SUBSCRIPTION_DATA,
                &udm_callback,
                &first
            )
            .await,
            Ok(204)
        );
        wait_answers(&seen, 503, 1).await;
        crash().await;
        assert!(!token_matches(supi, &token), "memory is gone");

        // Restarted on a new address, with the AMF back.
        let moved_base = udm_base.replace("127.0.0.1", "localhost");
        set_notify_base(Some(moved_base.clone()));
        status.store(204, Ordering::SeqCst);
        assert_eq!(
            init_state(Some(path.clone())).await,
            Ok(1),
            "the SDM subscription"
        );
        let held: Vec<String> = udm_self()
            .read()
            .expect("ctx")
            .sdm_subscriptions_for_supi(supi)
            .into_iter()
            .map(|s| s.id)
            .collect();
        assert_eq!(held, vec![sdm_id]);
        // #1865 (R32 on #1936 M1): still its creator's after the restart.
        // REVERT-VERIFIED: with `saved()` dropping the owner this is `[None]`
        // (the restore then binds the declared nfInstanceId instead).
        let owners: Vec<Option<String>> = udm_self()
            .read()
            .expect("ctx")
            .sdm_subscriptions_for_supi(supi)
            .into_iter()
            .map(|s| s.owner)
            .collect();
        assert_eq!(
            owners,
            vec![Some(crate::app::TEST_CONSUMER_1865.to_string())]
        );
        let second = udr_notify(supi, &udm_callback, &gpsis(2), &gpsis(3));
        assert_eq!(
            nextgcore_udrd::data_store::deliver_notification(
                nextgcore_sbi::callback::Callback::NUDR_SUBSCRIPTION_DATA,
                &udm_callback,
                &second
            )
            .await,
            Ok(204),
            "the restored leg admits the UDR"
        );
        wait_answers(&seen, 204, 2).await;
        wait_idle().await;
        assert_eq!(
            answered(&seen, Some(204)),
            vec![json!(["msisdn-2"]), json!(["msisdn-3"])],
            "delivered after the restart, in order, once"
        );

        let refreshed = refresh_legs().await;
        assert_eq!(refreshed, vec![(supi.to_string(), Refreshed::Kept)]);
        let patches: Vec<(String, Value)> = udr
            .lock()
            .expect("udr")
            .seen
            .iter()
            .filter(|(m, _, _)| m == "PATCH")
            .map(|(_, p, b)| (p.clone(), b.clone()))
            .collect();
        assert_eq!(patches.len(), 1, "{patches:?}");
        assert_eq!(
            patches[0].0,
            "/nudr-dr/v2/subscription-data/subs-to-notify/77"
        );
        assert_eq!(patches[0].1[0]["path"], "/expiry");
        assert_eq!(
            patches[0].1[1],
            json!({"op": "replace", "path": "/callbackReference",
                   "value": format!("{moved_base}{}", data_change_path(supi, &token))}),
            "re-pointed, same token"
        );
        clear_legs();
        let _ = std::fs::remove_file(&path);
    }

    /// #2978: the state file is removed between two changes. The append of the second
    /// one fails, so the whole state is written anew: the change is accepted, and a
    /// restart has both.
    #[tokio::test]
    async fn a_removed_state_file_is_written_anew_2978() {
        let (_udr, udr_base, _udr_state) = programmable_udr(gpsis(1)).await;
        let _locks = setup(&udr_base).await;
        let path = temp_state_path("2978-removed");
        init_state(Some(path.clone())).await.expect("state file");
        let supi = "imsi-001010000029781";
        let first = sdm_subscribe(supi, "http://127.0.0.1:9/cb/sdm-notify/a").await;
        std::fs::remove_file(&path).expect("rm");
        let second = sdm_subscribe(supi, "http://127.0.0.1:9/cb/sdm-notify/b").await;

        crash().await;
        let ops = match nextgcore_core::state_log::StateLog::open(&path)
            .expect("opens")
            .1
        {
            nextgcore_core::state_log::Opened::Log { ops, .. } => ops,
            nextgcore_core::state_log::Opened::Legacy(_) => panic!("written as a log"),
        };
        let persisted = replay(ops).expect("replays");
        for id in [&first, &second] {
            assert!(
                persisted.sdm_subscriptions.iter().any(|s| &s.id == id),
                "{id} is in the file"
            );
        }
        clear_legs();
        init_state(None).await.expect("memory-only");
        let _ = std::fs::remove_file(&path);
    }

    /// **#1836 part 1, failure-path check 1.** A change whose write to the state
    /// file fails is answered 503 and nothing of it is kept: no consumer is told,
    /// and the UDR (which keeps its baseline on a 5xx) resends it.
    ///
    /// REVERT-VERIFIED: with the failed write ignored, the change is answered 204
    /// ("not stored, so not accepted").
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn a_change_that_cannot_be_stored_is_not_accepted_1836() {
        let (_udr, udr_base, _udr_state) = programmable_udr(gpsis(1)).await;
        let _locks = setup(&udr_base).await;
        let dir = temp_state_path("1836-dir");
        std::fs::create_dir_all(&dir).expect("dir");
        init_state(Some(dir.join("state.json")))
            .await
            .expect("state file");
        let (_udm, udm_base) = udm_server().await;
        set_notify_base(Some(udm_base.clone()));
        let status = Arc::new(std::sync::atomic::AtomicU16::new(204));
        let (_amf, amf_base, seen) = scripted_consumer(vec![], status).await;
        let supi = "imsi-001010000018362";
        sdm_subscribe(supi, &format!("{amf_base}/cb/sdm-notify/w")).await;
        let token = leg_token(supi).expect("leg");
        let udm_callback = format!("{udm_base}{}", data_change_path(supi, &token));
        // The directory goes, and a file takes its place: no write can succeed.
        std::fs::remove_dir_all(&dir).expect("rm");
        std::fs::write(&dir, b"x").expect("file");
        let change = udr_notify(supi, &udm_callback, &gpsis(1), &gpsis(2));
        assert_eq!(
            post(&udm_callback, &change).await,
            503,
            "not stored, so not accepted"
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
        wait_idle().await;
        assert!(answered(&seen, None).is_empty(), "no one told");
        assert!(lock(&QUEUES).as_ref().is_none_or(|m| !m.contains_key(supi)));
        clear_legs();
        init_state(None).await.expect("memory-only");
        let _ = std::fs::remove_file(&dir);
    }

    /// **#1836 part 2, failure-path check 2 (both peers: the UDM's real router and
    /// delivery).** A consumer that answers 503 is resent the change with backoff
    /// until it answers 204, and the change after it waits: it arrives second. The
    /// other consumer of the same SUPI answered the first try, and is not told
    /// again: each consumer gets each change exactly once with a 2xx.
    ///
    /// REVERT-VERIFIED: with a 5xx not resent (`deliver` answering `Done`), the
    /// failing consumer never gets the first change ("resent until it answers");
    /// with every consumer retried (the head's `pending` ignored), the answering one
    /// is told the first change three times ("not told again").
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn a_failed_amf_notification_is_resent_in_order_1836() {
        let (_udr, udr_base, _udr_state) = programmable_udr(gpsis(1)).await;
        let _locks = setup(&udr_base).await;
        let (_udm, udm_base) = udm_server().await;
        set_notify_base(Some(udm_base.clone()));
        let ok = || Arc::new(std::sync::atomic::AtomicU16::new(204));
        let (_flaky, flaky_base, flaky) = scripted_consumer(vec![503, 503], ok()).await;
        let (_steady, steady_base, steady) = scripted_consumer(vec![], ok()).await;
        let supi = "imsi-001010000018363";
        sdm_subscribe(supi, &format!("{flaky_base}/cb/sdm-notify/f")).await;
        sdm_subscribe(supi, &format!("{steady_base}/cb/sdm-notify/s")).await;
        let token = leg_token(supi).expect("leg");
        let udm_callback = format!("{udm_base}{}", data_change_path(supi, &token));
        let first = udr_notify(supi, &udm_callback, &gpsis(1), &gpsis(2));
        let second = udr_notify(supi, &udm_callback, &gpsis(2), &gpsis(3));
        assert_eq!(post(&udm_callback, &first).await, 204);
        assert_eq!(post(&udm_callback, &second).await, 204);
        wait_answers(&flaky, 204, 2).await;
        wait_idle().await;
        assert_eq!(
            answered(&flaky, None),
            vec![
                json!(["msisdn-2"]),
                json!(["msisdn-2"]),
                json!(["msisdn-2"]),
                json!(["msisdn-3"])
            ],
            "resent until it answers, and the next change after it"
        );
        assert_eq!(
            answered(&steady, None),
            vec![json!(["msisdn-2"]), json!(["msisdn-3"])],
            "not told again"
        );
        clear_legs();
    }

    /// #3984: a call to a UDR may take as long as the client needs to see that an address is gone
    /// (5 s) and to ask the next UDR.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn a_udr_call_lasts_until_another_udr_is_asked_3984() {
        let (_udr, udr_base, udr) = programmable_udr(gpsis(1)).await;
        let _locks = setup(&udr_base).await;
        set_notify_base(Some("http://127.0.0.1:9".to_string()));
        let supi = "imsi-001010000039841";
        sdm_subscribe(supi, "http://127.0.0.1:9/cb/sdm-notify/a").await;
        udr.lock().expect("udr").slow = Duration::from_millis(5_500);
        let checked = refresh_each(|s| s == supi).await;
        assert_eq!(checked, [(supi.to_string(), Refreshed::Kept)]);
        clear_legs();
    }

    /// #3983: a consumer that does not answer holds back its own changes only. The other one
    /// is told a new change at once, not after the backoff of the first.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn a_dead_consumer_holds_back_nobody_else_3983() {
        let (_udr, udr_base, _udr_state) = programmable_udr(gpsis(1)).await;
        let _locks = setup(&udr_base).await;
        let _long = RetryBaseForTest::set(60_000);
        let (_udm, udm_base) = udm_server().await;
        set_notify_base(Some(udm_base.clone()));
        let status = |s| Arc::new(std::sync::atomic::AtomicU16::new(s));
        let (_dead, dead_base, dead) = scripted_consumer(vec![], status(503)).await;
        let (_live, live_base, live) = scripted_consumer(vec![], status(204)).await;
        let supi = "imsi-001010000039831";
        sdm_subscribe(supi, &format!("{dead_base}/cb/sdm-notify/d")).await;
        let of_the_dead = held_ids(supi);
        sdm_subscribe(supi, &format!("{live_base}/cb/sdm-notify/l")).await;
        let token = leg_token(supi).expect("leg");
        let udm_callback = format!("{udm_base}{}", data_change_path(supi, &token));
        for n in 1..=3 {
            let change = udr_notify(supi, &udm_callback, &gpsis(n), &gpsis(n + 1));
            assert_eq!(post(&udm_callback, &change).await, 204);
            wait_answers(&live, 204, n as usize).await;
        }
        let first = json!(["msisdn-2"]);
        let all = vec![first.clone(), json!(["msisdn-3"]), json!(["msisdn-4"])];
        assert_eq!(answered(&live, None), all, "each once, in order");
        assert_eq!(
            answered(&dead, None),
            [first],
            "a later one does not overtake it"
        );
        let mut waiting = Vec::new();
        for _ in 0..500 {
            waiting = lock(&QUEUES).as_ref().expect("queues")[supi]
                .iter()
                .map(|q| q.pending.iter().flatten().cloned().collect::<Vec<_>>())
                .collect();
            if waiting.iter().all(|ids| ids.len() == 1) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(waiting, vec![of_the_dead; 3], "kept for the dead one only");
        clear_legs();
        wait_idle().await;
    }

    /// #3983: when the queue is full and only a consumer that does not answer waits for the oldest
    /// change, that one is given up: the other consumer gets the new change.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn a_dead_consumer_does_not_fill_the_queue_3983() {
        let (_udr, udr_base, _udr_state) = programmable_udr(gpsis(1)).await;
        let _locks = setup(&udr_base).await;
        let _long = RetryBaseForTest::set(60_000);
        let (_udm, udm_base) = udm_server().await;
        set_notify_base(Some(udm_base.clone()));
        let status = |s| Arc::new(std::sync::atomic::AtomicU16::new(s));
        let (_dead, dead_base, dead) = scripted_consumer(vec![], status(503)).await;
        let (_live, live_base, live) = scripted_consumer(vec![], status(204)).await;
        let supi = "imsi-001010000039832";
        sdm_subscribe(supi, &format!("{dead_base}/cb/sdm-notify/d")).await;
        sdm_subscribe(supi, &format!("{live_base}/cb/sdm-notify/l")).await;
        let token = leg_token(supi).expect("leg");
        let udm_callback = format!("{udm_base}{}", data_change_path(supi, &token));
        // The first is in delivery, the others wait: with the last two the queue is over full.
        let all = MAX_QUEUED_PER_SUPI + 3;
        for n in 0..all {
            let change = udr_notify(supi, &udm_callback, &json!({"n": n + 1}), &json!({"n": n}));
            assert_eq!(post(&udm_callback, &change).await, 204, "{n}");
            wait_answers(&live, 204, n + 1).await;
            wait_answers(&dead, 503, 1).await;
            // Until the worker has taken note of the answers.
            for _ in 0..500 {
                let noted = lock(&QUEUES).as_ref().expect("queues")[supi]
                    .iter()
                    .all(|q| q.pending.as_ref().is_some_and(|p| p.len() == 1));
                if noted {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
        let numbers = |from: usize| (from..all).map(|n| json!(n)).collect::<Vec<_>>();
        assert_eq!(answered(&live, None), numbers(0), "each once, in order");
        let waiting: Vec<Value> = lock(&QUEUES).as_ref().expect("queues")[supi]
            .iter()
            .map(|q| q.changes["am-data"][0]["newValue"].clone())
            .collect();
        assert_eq!(waiting, numbers(2), "the two oldest are given up");
        clear_legs();
        wait_idle().await;
    }

    /// #3983: a change is given up for a new one while its consumer is told it once more. The
    /// answer does not count for the next change, which the consumer still gets.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn an_answer_to_a_change_given_up_is_for_no_other_3983() {
        use crate::notify_queue::SEND_TIMEOUT;
        static TOLD_SO_FAR: AtomicUsize = AtomicUsize::new(0);
        let (_udr, udr_base, _udr_state) = programmable_udr(gpsis(1)).await;
        let _locks = setup(&udr_base).await;
        let (_udm, udm_base) = udm_server().await;
        set_notify_base(Some(udm_base.clone()));
        // The first time too late for the UDM, the second time in time but slowly.
        let delay = |_: &Value| match TOLD_SO_FAR.fetch_add(1, Ordering::SeqCst) {
            0 => SEND_TIMEOUT + Duration::from_millis(500),
            1 => SEND_TIMEOUT / 2,
            _ => Duration::ZERO,
        };
        let (_slow, slow_base, seen) = slow_consumer(delay, true).await;
        let supi = "imsi-001010000039833";
        sdm_subscribe(supi, &format!("{slow_base}/cb/sdm-notify/s")).await;
        let token = leg_token(supi).expect("leg");
        let udm_callback = format!("{udm_base}{}", data_change_path(supi, &token));
        let change =
            |n: usize| udr_notify(supi, &udm_callback, &json!({"n": n + 1}), &json!({"n": n}));
        for n in 0..=MAX_QUEUED_PER_SUPI {
            assert_eq!(post(&udm_callback, &change(n)).await, 204, "{n}");
        }
        let told = || {
            let seen = seen.lock().expect("seen");
            let value = |n: &Value| n["notifyItems"][0]["changes"][0]["newValue"].clone();
            seen.iter().map(value).collect::<Vec<_>>()
        };
        for _ in 0..1000 {
            if told().len() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(told(), [json!(0), json!(0)]);
        let last = MAX_QUEUED_PER_SUPI + 1;
        assert_eq!(post(&udm_callback, &change(last)).await, 204);
        wait_idle().await;
        let expected = [0].into_iter().chain(0..=last).map(|n| json!(n));
        assert_eq!(told(), expected.collect::<Vec<_>>());
        clear_legs();
    }

    /// #3984: without a UDR a refresh ends after the first legs, as each call can last long. A
    /// UDR that answers one of them is asked for all.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn a_refresh_ends_soon_without_a_udr_3984() {
        let (_udr, udr_base, udr) = programmable_udr(gpsis(1)).await;
        let _locks = setup(&udr_base).await;
        set_notify_base(Some("http://127.0.0.1:9".to_string()));
        let all = 2 * REFRESHED_AT_ONCE + 16;
        for n in 0..all {
            let leg = UdrLeg {
                subscription_path: format!("/nudr-dr/v2/subscription-data/subs-to-notify/{n}"),
                token: format!("token-{n}"),
                callback_reference: String::new(),
                expiry: None,
                monitored: Vec::new(),
            };
            set_leg(&format!("imsi-0010100003984{n:02}"), Some(leg));
        }
        // How many are asked and how many kept, when so many are refused first.
        let refresh = |refused: usize| {
            let udr = udr.clone();
            async move {
                {
                    let mut udr = udr.lock().expect("udr");
                    udr.refused = refused;
                    udr.seen.clear();
                }
                let out = refresh_each(|_| true).await;
                assert_eq!(out.len(), all, "each has an outcome");
                let kept = out.iter().filter(|(_, of)| *of == Refreshed::Kept);
                (patches(&udr), kept.count())
            }
        };
        assert_eq!(refresh(usize::MAX).await, (REFRESHED_AT_ONCE, 0));
        let but_one = REFRESHED_AT_ONCE - 1;
        assert_eq!(refresh(but_one).await, (all, all - but_one));
        assert_eq!(refresh(0).await, (all, all));
        clear_legs();
    }

    /// **#1836 part 2, bounded.** A consumer that never answers 2xx is resent the
    /// change for at most the retry window, then the change is given up and the
    /// SUPI's next change is delivered.
    ///
    /// REVERT-VERIFIED: with the change never given up, the next change does not
    /// arrive ("moves on").
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn a_resend_is_given_up_after_its_window_1836() {
        let (_udr, udr_base, _udr_state) = programmable_udr(gpsis(1)).await;
        let _locks = setup(&udr_base).await;
        RETRY_WINDOW_MS.store(200, Ordering::SeqCst);
        let (_udm, udm_base) = udm_server().await;
        set_notify_base(Some(udm_base.clone()));
        let down = Arc::new(std::sync::atomic::AtomicU16::new(503));
        let (_amf, amf_base, seen) = scripted_consumer(vec![], down.clone()).await;
        let supi = "imsi-001010000018364";
        sdm_subscribe(supi, &format!("{amf_base}/cb/sdm-notify/g")).await;
        let token = leg_token(supi).expect("leg");
        let udm_callback = format!("{udm_base}{}", data_change_path(supi, &token));
        assert_eq!(
            post(
                &udm_callback,
                &udr_notify(supi, &udm_callback, &gpsis(1), &gpsis(2))
            )
            .await,
            204
        );
        assert_eq!(
            post(
                &udm_callback,
                &udr_notify(supi, &udm_callback, &gpsis(2), &gpsis(3))
            )
            .await,
            204
        );
        for _ in 0..300 {
            if answered(&seen, None).contains(&json!(["msisdn-3"])) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let told = answered(&seen, None);
        let tries = told.iter().filter(|v| **v == json!(["msisdn-2"])).count();
        assert!(tries >= RETRY_MIN_TRIES as usize, "tried {tries} times");
        assert!(told.contains(&json!(["msisdn-3"])), "moves on: {told:?}");
        down.store(204, Ordering::SeqCst);
        wait_idle().await;
        clear_legs();
    }

    /// **#1836 part 3 (both peers: the UDM's real router; udrd's side is
    /// `a_leg_refresh_extends_it_and_a_gone_leg_answers_404_1836`).** The UDR drops
    /// the leg (its expiry passed, or an hour of failures), and meanwhile the
    /// subscriber's GPSI is re-provisioned. The UDM's refresh is answered 404: the
    /// leg is made again with a new token, the am-data is read again, and the
    /// change made while there was no leg reaches the AMF, as the UDR words a
    /// change. The old token is no longer admitted.
    ///
    /// REVERT-VERIFIED: with the refresh's 404 not taken as gone, the leg is not
    /// made again ("the refresh learns the leg is gone"); with `resync` telling
    /// nothing, the AMF is not told the GPSI ("the change made while it was gone").
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn a_dropped_udr_leg_is_made_again_and_what_was_missed_told_1836() {
        let (_udr, udr_base, udr) = programmable_udr(gpsis(1)).await;
        let _locks = setup(&udr_base).await;
        let (_udm, udm_base) = udm_server().await;
        set_notify_base(Some(udm_base.clone()));
        let ok = Arc::new(std::sync::atomic::AtomicU16::new(204));
        let (_amf, amf_base, seen) = scripted_consumer(vec![], ok).await;
        let supi = "imsi-001010000018365";
        let sdm_id = sdm_subscribe(supi, &format!("{amf_base}/cb/sdm-notify/d")).await;
        let old_token = leg_token(supi).expect("leg");
        let first = udr
            .lock()
            .expect("udr")
            .seen
            .iter()
            .find(|(m, _, _)| m == "POST")
            .map(|(_, _, b)| b.clone())
            .expect("subscribed");
        assert!(
            first["expiry"].as_str().is_some(),
            "an expiry is suggested: {first}"
        );
        assert!(
            answered(&seen, None).is_empty(),
            "a first leg tells nothing"
        );

        {
            let mut st = udr.lock().expect("udr");
            st.dropped
                .insert("/nudr-dr/v2/subscription-data/subs-to-notify/77".to_string());
            st.am_data = gpsis(2);
        }
        assert_eq!(
            refresh_legs().await,
            vec![(supi.to_string(), Refreshed::Gone)],
            "the refresh learns the leg is gone"
        );
        wait_idle().await;
        assert_eq!(udr.lock().expect("udr").made, 2, "made again");
        let new_token = leg_token(supi).expect("a new leg");
        assert_ne!(new_token, old_token);
        wait_answers(&seen, 204, 1).await;
        let told: Vec<Value> = seen
            .lock()
            .expect("seen")
            .iter()
            .map(|(_, b)| b.clone())
            .collect();
        assert_eq!(
            told,
            vec![am_data_notification(
                supi,
                &sdm_id,
                &nextgcore_udrd::data_store::provisioned_data_changes(&gpsis(1), &gpsis(2))
            )],
            "the change made while it was gone"
        );
        let stale = format!("{udm_base}{}", data_change_path(supi, &old_token));
        let notify = udr_notify(supi, &stale, &gpsis(2), &gpsis(3));
        assert_eq!(
            post(&stale, &notify).await,
            404,
            "the old leg is not admitted"
        );
        clear_legs();
    }

    /// #1836: the UDM's own diff words a change as the UDR's does (udrd
    /// `provisioned_data_changes`), and like the UDR's notifier (#1812) it never names or
    /// carries key material; the key-material list is the UDR's. Applying a diff
    /// to the old am-data gives the new.
    #[test]
    fn the_udm_diff_is_the_udr_diff_without_key_material_1836() {
        assert_eq!(
            KEY_MATERIAL_MEMBERS,
            nextgcore_udrd::data_store::KEY_MATERIAL_MEMBERS
        );
        let old = json!({"gpsis": ["msisdn-1"], "rfspIndex": 3, "a/b": 1});
        let new = json!({"gpsis": ["msisdn-2"], "mpsPriority": true, "a/b": 2});
        let ours = data_set_diff(&old, &new);
        assert_eq!(
            ours,
            nextgcore_udrd::data_store::provisioned_data_changes(&old, &new)
        );
        assert_eq!(apply_changes(&old, &ours), Some(new.clone()));

        let leaky_old = json!({"x": {"encPermanentKey": "00"}, "encOpcKey": "11"});
        let leaky_new = json!({"x": {"encPermanentKey": "22", "y": 1}, "encOpcKey": "33"});
        let text = Value::Array(data_set_diff(&leaky_old, &leaky_new)).to_string();
        for member in KEY_MATERIAL_MEMBERS {
            assert!(!text.contains(member), "{member} in {text}");
        }
        assert!(text.contains("\"y\":1"), "the rest is told: {text}");
    }

    /// #1836: the shipped compose gives the UDM a state file on a named volume, so
    /// a UDM restart keeps its SDM subscriptions, legs and queued changes. Like
    /// udrd's `shipped_docker_config_enables_udr_persistence`, this pins the
    /// configuration, not the restart.
    #[test]
    fn shipped_docker_config_enables_udm_persistence_1836() {
        let compose = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(3)
            .expect("crate is at <root>/src/bins/nextgcore-udmd")
            .join("docker/rust/docker-compose.yml");
        let text = std::fs::read_to_string(&compose).expect("compose");
        let state_file = text
            .lines()
            .find_map(|l| {
                l.trim()
                    .strip_prefix(&format!("{}:", crate::app::STATE_FILE_ENV))
            })
            .map(str::trim)
            .expect("the shipped compose sets NEXTGCORE_UDM_STATE_FILE");
        let dir = state_file
            .rsplit_once('/')
            .map(|(d, _)| d)
            .expect("absolute");
        assert!(
            text.contains(&format!("udm_state:{dir}")),
            "on the udm_state volume"
        );
        assert!(text.contains("\n  udm_state:"), "the volume is declared");
    }

    /// An SDM subscribe of `supi`'s am-data with `callback`, as the handler
    /// answers it (status, ProblemDetails cause).
    async fn try_sdm_subscribe(supi: &str, callback: &str) -> (u16, Value) {
        let mut req = SbiRequest::post(format!("/nudm-sdm/v2/{supi}/sdm-subscriptions"));
        req.http.content = Some(
            json!({
                "nfInstanceId": "amf-1836",
                "callbackReference": callback,
                "monitoredResourceUris": [format!("/nudm-sdm/v2/{supi}/am-data")],
            })
            .to_string(),
        );
        let resp = crate::app::handle_sdm_subscribe(supi, &req).await;
        let cause = json_body(&resp).map_or(Value::Null, |b| b["cause"].clone());
        (resp.status, cause)
    }

    /// The ids of the SDM subscriptions the UDM holds for `supi`.
    fn held_ids(supi: &str) -> Vec<String> {
        udm_self()
            .read()
            .expect("ctx")
            .sdm_subscriptions_for_supi(supi)
            .into_iter()
            .map(|s| s.id)
            .collect()
    }

    /// Requests of `method` the programmable UDR got.
    fn udr_requests(udr: &Arc<Mutex<UdrState>>, method: &str) -> usize {
        udr.lock()
            .expect("udr")
            .seen
            .iter()
            .filter(|(m, _, _)| m == method)
            .count()
    }

    /// A state file whose writes fail from `break_it()` on: its directory is
    /// replaced by a regular file. Returns the directory path (a file afterwards).
    async fn breakable_state(tag: &str) -> std::path::PathBuf {
        let dir = temp_state_path(tag);
        std::fs::create_dir_all(&dir).expect("dir");
        init_state(Some(dir.join("state.json")))
            .await
            .expect("state file");
        dir
    }

    fn break_it(dir: &std::path::Path) {
        std::fs::remove_dir_all(dir).expect("rm");
        std::fs::write(dir, b"x").expect("file");
    }

    /// **#1836 (R28 MAJOR 1), failure-path check 1 at the SDM subscribe.** When the
    /// state file cannot be written, the subscribe is answered 500
    /// INSUFFICIENT_RESOURCES and nothing of it is kept: no SDM subscription, so a
    /// later snapshot cannot write it either, and no UDR leg (no reconcile is
    /// started, so no subscribe reaches the UDR).
    ///
    /// REVERT-VERIFIED: with the rollback's `sdm_subscription_remove` skipped, the
    /// subscription is still held ("stores nothing"); with the failed write
    /// ignored, the subscribe is answered 201 ("refused").
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn a_subscribe_that_cannot_be_stored_keeps_nothing_1836() {
        let (_udr, udr_base, udr) = programmable_udr(gpsis(1)).await;
        let _locks = setup(&udr_base).await;
        let (_udm, udm_base) = udm_server().await;
        set_notify_base(Some(udm_base));
        let dir = breakable_state("1836-sub").await;
        break_it(&dir);
        let supi = "imsi-001010000018366";
        assert_eq!(
            try_sdm_subscribe(supi, "http://127.0.0.1:9/cb/sdm-notify/n").await,
            (500, json!("INSUFFICIENT_RESOURCES")),
            "refused"
        );
        wait_idle().await;
        assert!(held_ids(supi).is_empty(), "stores nothing");
        assert!(leg_token(supi).is_none(), "no leg");
        assert_eq!(udr_requests(&udr, "POST"), 0, "no reconcile");
        clear_legs();
        init_state(None).await.expect("memory-only");
        let _ = std::fs::remove_file(&dir);
    }

    /// **#1836 (R28 minor), failure-path check 1 at the SDM unsubscribe.** When the
    /// state file cannot be written, the unsubscribe is undone and answered 500
    /// INSUFFICIENT_RESOURCES, as the subscribe is: the subscription is still held
    /// (it is still on disk, so a 204 would have it come back after a restart) and
    /// its UDR leg is kept (no DELETE reaches the UDR). The consumer can retry.
    ///
    /// REVERT-VERIFIED: with the removed subscription not put back, it is gone from
    /// memory ("undone"); with the failed write ignored, the unsubscribe is
    /// answered 204 ("refused").
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn an_unsubscribe_that_cannot_be_stored_is_undone_1836() {
        let (_udr, udr_base, udr) = programmable_udr(gpsis(1)).await;
        let _locks = setup(&udr_base).await;
        let (_udm, udm_base) = udm_server().await;
        set_notify_base(Some(udm_base));
        let dir = breakable_state("1836-unsub").await;
        let supi = "imsi-001010000018368";
        let id = sdm_subscribe(supi, "http://127.0.0.1:9/cb/sdm-notify/u").await;
        let token = leg_token(supi).expect("leg");
        break_it(&dir);
        let resp = crate::app::handle_sdm_unsubscribe(
            supi,
            &id,
            &crate::app::as_test_consumer(&SbiRequest::default()),
        )
        .await;
        assert_eq!(
            (
                resp.status,
                json_body(&resp).map_or(Value::Null, |b| b["cause"].clone())
            ),
            (500, json!("INSUFFICIENT_RESOURCES")),
            "refused"
        );
        wait_idle().await;
        assert_eq!(held_ids(supi), vec![id], "undone");
        assert_eq!(leg_token(supi), Some(token), "the leg is kept");
        assert_eq!(udr_requests(&udr, "DELETE"), 0, "no DELETE at the UDR");
        clear_legs();
        init_state(None).await.expect("memory-only");
        let _ = std::fs::remove_file(&dir);
    }

    /// **#1896, the core claim.** With a state log holding 120 SDM subscriptions
    /// (and their legs and told am-data), one more SDM subscribe appends about as
    /// many bytes as the second one did, under 2 KiB: the write names its records
    /// and writes only those, not the state.
    ///
    /// REVERT-VERIFIED: with `persist_locked` writing every record (`all_ops`), the
    /// 121st subscribe appends the whole state ("only the changed record").
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn a_write_appends_only_the_changed_record_1896() {
        let (_udr, udr_base, _udr_state) = programmable_udr(gpsis(1)).await;
        let _locks = setup(&udr_base).await;
        let path = temp_state_path("1896-flat");
        init_state(Some(path.clone())).await.expect("state log");
        // No callback address: no leg is made, so the log holds the SDM
        // subscriptions alone and the measure is of one subscribe's write.
        set_notify_base(None);
        let size = || std::fs::metadata(&path).map_or(0, |m| m.len());
        let subscribe = |n: usize| {
            try_sdm_subscribe_owned(
                format!("imsi-0010100018{n:05}"),
                format!("http://127.0.0.1:9/cb/sdm-notify/{n:05}"),
            )
        };
        assert_eq!(subscribe(0).await.0, 201);
        let first = size();
        assert_eq!(subscribe(1).await.0, 201);
        let second = size() - first;
        for n in 2..120 {
            assert_eq!(subscribe(n).await.0, 201);
        }
        let before = size();
        assert_eq!(subscribe(120).await.0, 201);
        let last = size() - before;
        assert!(
            last < 2048 && last <= second + 16,
            "only the changed record: {last} B after 120, {second} B after 1"
        );
        clear_legs();
        init_state(None).await.expect("memory-only");
        let _ = std::fs::remove_file(&path);
    }

    async fn try_sdm_subscribe_owned(supi: String, callback: String) -> (u16, Value) {
        try_sdm_subscribe(&supi, &callback).await
    }

    /// **#1896, migration (UDM restart).** A state file #1836 wrote (one snapshot
    /// document) is restored at the first start and rewritten as a log: the SDM
    /// subscription, the leg (its token admitted again) and the queued change are
    /// all there, and so they are after a second restart from the log, with a
    /// change made in between. A damaged log fails the start.
    ///
    /// REVERT-VERIFIED: with the migration's compaction skipped, the file is still
    /// the snapshot ("rewritten as a log"), and the change appended to it then makes
    /// the second start fail.

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn a_1836_snapshot_is_migrated_to_the_log_1896() {
        let (_udr, udr_base, _udr_state) = programmable_udr(gpsis(1)).await;
        let _locks = setup(&udr_base).await;
        // #2211: a consumer of this test's own that answers every notification 503,
        // so the queued change is resent and stays queued, whatever happens to be
        // listening (or not) at a fixed address on the host running the test.
        let (_amf, amf_base, _seen) =
            scripted_consumer(vec![], Arc::new(std::sync::atomic::AtomicU16::new(503))).await;
        let supi = "imsi-001010000018961";
        let sub = SavedSdmSubscription {
            id: "sdm-1896".to_string(),
            supi: supi.to_string(),
            nf_instance_id: Some("amf-1896".to_string()),
            // Answers 503: the queued change stays queued.
            callback_reference: Some(format!("{amf_base}/cb/sdm-notify/m")),
            monitored_resource_uris: vec![format!("/nudm-sdm/v2/{supi}/am-data")],
            filter: Default::default(),
            slice_groups: false,
            // A #1836 snapshot predates #1865: no owner.
            owner: None,
            implicit: false,
            expiry: None,
            unregistered_expiry: None,
        };
        let token = "0123456789abcdef0123456789a18961";
        let snapshot = Snapshot {
            ee_subscriptions: Vec::new(),
            sdm_subscriptions: vec![sub],
            legs: HashMap::from([(
                supi.to_string(),
                UdrLeg {
                    subscription_path: "/nudr-dr/v2/subscription-data/subs-to-notify/77"
                        .to_string(),
                    token: token.to_string(),
                    callback_reference: String::new(),
                    expiry: None,
                    monitored: Vec::new(),
                },
            )]),
            queues: HashMap::from([(
                supi.to_string(),
                VecDeque::from([Queued {
                    id: next_change_id(),
                    changes: am_data(json!({"op": "REPLACE", "path": "/gpsis",
                                            "newValue": ["msisdn-2"]})),
                    pending: None,
                    slices_changed: None,
                }]),
            )]),
            told: HashMap::from([(supi.to_string(), Told::default())]),
        };
        let path = temp_state_path("1896-migrate");
        nextgcore_core::state_store::write_snapshot(
            &path,
            &serde_json::to_value(&snapshot).expect("doc"),
        )
        .expect("a #1836 file");

        assert_eq!(init_state(Some(path.clone())).await, Ok(1));
        let first = std::fs::read(&path).expect("read");
        assert!(
            first.first().is_some_and(u8::is_ascii_hexdigit),
            "rewritten as a log: {}",
            String::from_utf8_lossy(&first[..first.len().min(40)])
        );
        assert!(token_matches(supi, token), "the leg");
        assert_eq!(held_ids(supi), vec!["sdm-1896".to_string()]);
        // A change after the migration is appended to the log.
        assert_eq!(
            try_sdm_subscribe(supi, &format!("{amf_base}/cb/sdm-notify/m2"))
                .await
                .0,
            201
        );

        let before_crash = lock(&QUEUES).as_ref().and_then(|m| m.get(supi).cloned());
        crash().await;
        // What the log holds, as the next start replays it.
        let ops = match nextgcore_core::state_log::StateLog::open(&path)
            .expect("opens")
            .1
        {
            nextgcore_core::state_log::Opened::Log { ops, .. } => ops,
            nextgcore_core::state_log::Opened::Legacy(_) => panic!("rewritten as a log"),
        };
        let mine: Vec<&Value> = ops.iter().filter(|op| op["k"] == supi).collect();
        let persisted = replay(ops.clone()).expect("replays");
        // #2211: should this fail again, say what the queue was before the crash,
        // what the log holds for this SUPI, and where every removal of its queue
        // was written from.
        assert!(
            persisted.queues.contains_key(supi),
            "the queue: in memory before the crash {before_crash:?}; the log's records \
             for {supi}: {mine:?}; its queue removals were written from: {:#?}",
            queue_removals_for_test(supi)
        );
        assert_eq!(
            persisted.legs.get(supi).map(|l| l.token.as_str()),
            Some(token)
        );
        assert_eq!(
            init_state(Some(path.clone())).await,
            Ok(2),
            "both, from the log"
        );
        assert!(token_matches(supi, token));

        crash().await;
        let mut damaged = std::fs::read(&path).expect("read");
        damaged[0] = if damaged[0] == b'0' { b'1' } else { b'0' };
        std::fs::write(&path, &damaged).expect("write");
        assert!(
            init_state(Some(path.clone())).await.is_err(),
            "a damaged log fails the start"
        );
        clear_legs();
        init_state(None).await.expect("memory-only");
        let _ = std::fs::remove_file(&path);
    }

    /// **#1896 follow-up, the CI flake.** A reconcile that a restart overtook keeps
    /// nothing. The race behind run 44455660789's "the queue": an SDM subscribe's
    /// reconcile decided, before the test's simulated crash, that its SUPI wanted a
    /// leg and had none, subscribed at the UDR, and wrote after the crash. It wrote
    /// a fresh leg and the crash-emptied queue into the state file, so the file lost
    /// the queue the restart had to find. (Caught with a backtrace on the queue's
    /// removal: `spawn_reconcile_attempt` -> `reconcile` -> `resync`.)
    ///
    /// Here the restored SUPI has its SDM subscription and queue but no leg. The test
    /// holds the state lock, so the reconcile it spawns decides (subscription, no
    /// leg), subscribes at the UDR and waits for the lock. The crash happens under the
    /// held lock, then the reconcile runs on.
    ///
    /// REVERT-VERIFIED: with the generation fence removed from `reconcile` and
    /// `resync`, the file loses the queue ("the queue") and gains a leg.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn a_reconcile_a_restart_overtook_keeps_nothing_1896() {
        let (_udr, udr_base, udr_state) = programmable_udr(gpsis(1)).await;
        let _locks = setup(&udr_base).await;
        set_notify_base(Some("http://127.0.0.1:1".to_string()));
        let supi = "imsi-001010000018963";
        let snapshot = Snapshot {
            ee_subscriptions: Vec::new(),
            sdm_subscriptions: vec![SavedSdmSubscription {
                id: "sdm-18963".to_string(),
                supi: supi.to_string(),
                nf_instance_id: Some("amf-18963".to_string()),
                callback_reference: Some("http://127.0.0.1:9/cb/sdm-notify/r".to_string()),
                monitored_resource_uris: vec![format!("/nudm-sdm/v2/{supi}/am-data")],
                filter: Default::default(),
                slice_groups: false,
                // A record written before #1865 has no owner.
                owner: None,
                implicit: false,
                expiry: None,
                unregistered_expiry: None,
            }],
            legs: HashMap::new(),
            queues: HashMap::from([(
                supi.to_string(),
                VecDeque::from([Queued {
                    id: next_change_id(),
                    changes: am_data(json!({"op": "REPLACE", "path": "/gpsis",
                                            "newValue": ["msisdn-2"]})),
                    pending: None,
                    slices_changed: None,
                }]),
            )]),
            told: HashMap::new(),
        };
        let path = temp_state_path("1896-overtaken");
        nextgcore_core::state_store::write_snapshot(
            &path,
            &serde_json::to_value(&snapshot).expect("doc"),
        )
        .expect("a #1836 file");
        assert_eq!(init_state(Some(path.clone())).await, Ok(1));

        {
            let _state = STATE_LOCK.lock().await;
            spawn_reconcile(supi);
            // Wait until it has decided and subscribed at the UDR.
            for _ in 0..500 {
                let posted = udr_state
                    .lock()
                    .expect("udr")
                    .seen
                    .iter()
                    .any(|(m, _, _)| m == "POST");
                if posted {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(
                udr_state
                    .lock()
                    .expect("udr")
                    .seen
                    .iter()
                    .any(|(m, _, _)| m == "POST"),
                "the reconcile subscribed before the crash"
            );
            // The crash, while the reconcile waits for the lock.
            clear_legs();
            udm_self().read().expect("ctx").ue_remove_all();
        }
        wait_idle().await;

        let persisted = match nextgcore_core::state_log::StateLog::open(&path)
            .expect("opens")
            .1
        {
            nextgcore_core::state_log::Opened::Log { ops, .. } => replay(ops).expect("replays"),
            nextgcore_core::state_log::Opened::Legacy(_) => panic!("rewritten as a log"),
        };
        assert!(persisted.queues.contains_key(supi), "the queue");
        assert!(
            !persisted.legs.contains_key(supi),
            "no leg from before the restart"
        );
        clear_legs();
        init_state(None).await.expect("memory-only");
        let _ = std::fs::remove_file(&path);
    }

    /// **#1896 follow-up, the CI flake again (nightly run 45020845018).** A
    /// reconcile SPAWNED before a restart belongs to the state before it, however
    /// late its task is first polled. The fence above read the generation when the
    /// task began to run, so a task spawned before the crash (here by the SDM
    /// subscribe of `a_1836_snapshot_is_migrated_to_the_log_1896`) and first polled
    /// on another worker just after `clear_legs` adopted the restarted state: the
    /// subscription not yet removed, the leg already gone, it made a new leg and
    /// its resync wrote the crash-emptied queue, so the file lost the queue (the
    /// nightly's backtrace: `spawn_reconcile_attempt` -> `reconcile` -> `resync`).
    ///
    /// On this single-threaded runtime the spawned task cannot run before the
    /// test yields, so the order is fixed: spawn, the crash's `clear_legs`, the
    /// task's first poll (it reads the subscription and the missing leg), then the
    /// crash's `ue_remove_all`.
    ///
    /// REVERT-VERIFIED: with `spawn_reconcile_attempt` reading the generation
    /// inside its task again, the file holds a new leg ("the restored leg") and
    /// no queue ("the queue").
    #[tokio::test(flavor = "current_thread")]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn a_reconcile_spawned_before_a_restart_keeps_nothing_after_it_1896() {
        let (_udr, udr_base, _udr_state) = programmable_udr(gpsis(1)).await;
        let _locks = setup(&udr_base).await;
        set_notify_base(Some("http://127.0.0.1:1".to_string()));
        let supi = "imsi-001010000018964";
        let token = "0123456789abcdef0123456789a18964";
        let snapshot = Snapshot {
            ee_subscriptions: Vec::new(),
            sdm_subscriptions: vec![SavedSdmSubscription {
                id: "sdm-18964".to_string(),
                supi: supi.to_string(),
                nf_instance_id: Some("amf-18964".to_string()),
                callback_reference: Some("http://127.0.0.1:9/cb/sdm-notify/s".to_string()),
                monitored_resource_uris: vec![format!("/nudm-sdm/v2/{supi}/am-data")],
                filter: Default::default(),
                slice_groups: false,
                // A record written before #1865 has no owner.
                owner: None,
                implicit: false,
                expiry: None,
                unregistered_expiry: None,
            }],
            legs: HashMap::from([(
                supi.to_string(),
                UdrLeg {
                    subscription_path: "/nudr-dr/v2/subscription-data/subs-to-notify/78"
                        .to_string(),
                    token: token.to_string(),
                    callback_reference: String::new(),
                    expiry: None,
                    monitored: Vec::new(),
                },
            )]),
            queues: HashMap::from([(
                supi.to_string(),
                VecDeque::from([Queued {
                    id: next_change_id(),
                    changes: am_data(json!({"op": "REPLACE", "path": "/gpsis",
                                            "newValue": ["msisdn-2"]})),
                    pending: None,
                    slices_changed: None,
                }]),
            )]),
            told: HashMap::from([(supi.to_string(), Told::default())]),
        };
        let path = temp_state_path("1896-spawned");
        nextgcore_core::state_store::write_snapshot(
            &path,
            &serde_json::to_value(&snapshot).expect("doc"),
        )
        .expect("a #1836 file");
        assert_eq!(init_state(Some(path.clone())).await, Ok(1));
        assert!(token_matches(supi, token), "restored");

        // Spawned before the crash; with no await before `clear_legs`, not polled.
        spawn_reconcile(supi);
        clear_legs();
        // Its first poll: the SDM subscription is still held, the leg is gone.
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        udm_self().read().expect("ctx").ue_remove_all();
        wait_idle().await;

        let persisted = match nextgcore_core::state_log::StateLog::open(&path)
            .expect("opens")
            .1
        {
            nextgcore_core::state_log::Opened::Log { ops, .. } => replay(ops).expect("replays"),
            nextgcore_core::state_log::Opened::Legacy(_) => panic!("rewritten as a log"),
        };
        assert_eq!(
            persisted.legs.get(supi).map(|l| l.token.as_str()),
            Some(token),
            "the restored leg"
        );
        assert!(persisted.queues.contains_key(supi), "the queue");
        clear_legs();
        init_state(None).await.expect("memory-only");
        let _ = std::fs::remove_file(&path);
    }

    /// **#1896 follow-up.** A delivery task that ends without an outcome (here it
    /// panics) has no answer from its consumer: the change is resent to it, and its
    /// queue is kept. Before, the drain counted such a task as answered, removed the
    /// change, and wrote the queue's removal.
    ///
    /// REVERT-VERIFIED: with a `JoinError` counted as answered again, the queue is
    /// gone after one attempt ("resent, not dropped").
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn a_delivery_that_ends_without_an_answer_is_resent_1896() {
        let (_udr, udr_base, _udr_state) = programmable_udr(gpsis(1)).await;
        let _locks = setup(&udr_base).await;
        let (_udm, udm_base) = udm_server().await;
        set_notify_base(Some(udm_base.clone()));
        let supi = "imsi-001010000018962";
        sdm_subscribe(supi, "http://127.0.0.1:9/cb/sdm-notify/p").await;
        let token = leg_token(supi).expect("leg");
        PANIC_DELIVERY.store(true, Ordering::SeqCst);
        let notify = udr_notify(
            supi,
            &format!("{udm_base}{}", data_change_path(supi, &token)),
            &json!({"gpsis": ["msisdn-1"]}),
            &json!({"gpsis": ["msisdn-2"]}),
        );
        assert_eq!(
            post(
                &format!("{udm_base}{}", data_change_path(supi, &token)),
                &notify
            )
            .await,
            204
        );
        // Let several attempts end (RETRY_BASE_MS is 50 ms under `setup`).
        tokio::time::sleep(Duration::from_millis(600)).await;
        let kept = lock(&QUEUES)
            .as_ref()
            .and_then(|m| m.get(supi).map(VecDeque::len))
            .unwrap_or(0);
        PANIC_DELIVERY.store(false, Ordering::SeqCst);
        assert_eq!(kept, 1, "resent, not dropped");
        crash().await;
    }

    // ----- #2770: how long a subscription lasts ----------------------------

    /// A UDR that keeps `context-data`, takes the am-data subscriptions, and answers
    /// 503 to everything while `down`.
    #[derive(Default)]
    struct KeepingUdr {
        docs: std::collections::BTreeMap<String, Value>,
        /// The GETs of registrations.
        asked: usize,
        down: bool,
        subscribed: usize,
        unsubscribed: usize,
        /// The next read of provisioned data is answered when this has a permit, with what
        /// was there when it came.
        held: Option<Arc<tokio::sync::Semaphore>>,
    }

    async fn keeping_udr() -> (SbiServer, String, Arc<Mutex<KeepingUdr>>) {
        let state: Arc<Mutex<KeepingUdr>> = Arc::default();
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        let udr = state.clone();
        server
            .start(move |req: SbiRequest| {
                let mut udr = udr.lock().expect("udr");
                let answer = answer_as_udr(&mut udr, &req);
                let provisioned = req.header.uri.contains("/provisioned-data");
                let held = udr.held.take_if(|_| provisioned);
                async move {
                    if let Some(held) = held {
                        held.acquire().await.expect("open").forget();
                    }
                    answer
                }
            })
            .await
            .expect("udr starts");
        wait_listening(addr).await;
        (server, format!("http://127.0.0.1:{}", addr.port()), state)
    }

    fn answer_as_udr(udr: &mut KeepingUdr, req: &SbiRequest) -> SbiResponse {
        let path = req.header.uri.split('?').next().unwrap_or_default();
        let method = req.header.method.as_str();
        if udr.down {
            return SbiResponse::with_status(503);
        }
        if path.contains("subs-to-notify") {
            return match method {
                "POST" => {
                    udr.subscribed += 1;
                    SbiResponse::with_status(201).with_header(
                        "Location",
                        "/nudr-dr/v2/subscription-data/subs-to-notify/77",
                    )
                }
                "DELETE" => {
                    udr.unsubscribed += 1;
                    SbiResponse::with_status(204)
                }
                _ => SbiResponse::with_status(204),
            };
        }
        if path.ends_with("/am-data") {
            return match udr.docs.get(path) {
                Some(Value::Null) => SbiResponse::with_status(404),
                Some(doc) => SbiResponse::ok().with_json_body(doc).unwrap(),
                None => SbiResponse::ok().with_json_body(&gpsis(1)).unwrap(),
            };
        }
        if path.contains("/provisioned-data/") {
            return match udr.docs.get(path) {
                Some(doc) => SbiResponse::ok().with_json_body(doc).unwrap(),
                None => SbiResponse::with_status(404),
            };
        }
        if path.ends_with("/uc-data") {
            let consent = udr.docs.get(path).map(|doc| doc[PURPOSES].clone());
            let of = |purpose: &String| consent.as_ref().and_then(|c| c.get(purpose)).cloned();
            let asked = match req.http.params.get("uc-purpose") {
                Some(purpose) => of(purpose).map(|given| json!({ purpose: given })),
                None => consent,
            };
            let not_found = || json!({"status": 404, "cause": "DATA_NOT_FOUND"});
            return match asked {
                Some(consent) => SbiResponse::ok()
                    .with_json_body(&json!({ PURPOSES: consent }))
                    .unwrap(),
                None => SbiResponse::with_status(404)
                    .with_json_body(&not_found())
                    .unwrap(),
            };
        }
        udr.asked += usize::from(method == "GET");
        match method {
            "PUT" => {
                let body = req.http.content.as_deref().unwrap_or("null");
                let doc = serde_json::from_str(body).expect("JSON");
                udr.docs.insert(path.to_string(), doc);
                SbiResponse::with_status(204)
            }
            "DELETE" => {
                udr.docs.remove(path);
                SbiResponse::with_status(204)
            }
            "GET" if path.ends_with("/smf-registrations") => {
                let all: Vec<&Value> = udr
                    .docs
                    .iter()
                    .filter(|(p, _)| p.starts_with(&format!("{path}/")))
                    .map(|(_, doc)| doc)
                    .collect();
                SbiResponse::ok().with_json_body(&all).unwrap()
            }
            "GET" => match udr.docs.get(path) {
                Some(doc) => SbiResponse::ok().with_json_body(doc).unwrap(),
                None => SbiResponse::with_status(404),
            },
            _ => SbiResponse::with_status(405),
        }
    }

    /// `method` on the UDM's own router: the status and the body.
    async fn on_udm(base: &str, method: &str, path: &str, body: Value) -> (u16, Value) {
        let port = base.rsplit(':').next().unwrap().parse().expect("port");
        let client = nextgcore_sbi::client::SbiClient::with_host_port("127.0.0.1", port);
        let mut req = SbiRequest::get(path);
        req.header.method = method.to_string();
        if !body.is_null() {
            req = req.with_json_body(&body).unwrap();
        }
        let resp = client.send_request(req).await.expect("the UDM answers");
        (resp.status, json_body(&resp).unwrap_or(Value::Null))
    }

    /// AMF `nf` registers for `supi` over `access` (a UECM resource name).
    async fn register_amf(base: &str, supi: &str, access: &str, nf: &str) {
        let mut body = json!({
            "amfInstanceId": nf,
            "deregCallbackUri": "http://127.0.0.1:9/dereg",
            "guami": {"plmnId": {"mcc": "001", "mnc": "01"}, "amfId": "cafe00"},
            "ratType": "NR",
        });
        if access == "amf-non-3gpp-access" {
            body["imsVoPs"] = "HOMOGENEOUS_SUPPORT".into();
        }
        let path = format!("/nudm-uecm/v1/{supi}/registrations/{access}");
        let (status, answer) = on_udm(base, "PUT", &path, body).await;
        assert!(matches!(status, 200 | 201), "{status} {answer}");
    }

    async fn purge_amf(base: &str, supi: &str, access: &str) {
        let path = format!("/nudm-uecm/v1/{supi}/registrations/{access}");
        let guami = json!({"plmnId": {"mcc": "001", "mnc": "01"}, "amfId": "cafe00"});
        let purge = json!({"guami": guami, "purgeFlag": true});
        let (status, _) = on_udm(base, "PATCH", &path, purge).await;
        assert_eq!(status, 204);
    }

    /// `nf` subscribes to `supi`'s `data` with the further `members`: the answer.
    async fn subscribe_as(
        base: &str,
        supi: &str,
        nf: &str,
        data: &str,
        callback: &str,
        members: Value,
    ) -> (u16, Value) {
        let mut body = json!({
            "nfInstanceId": nf,
            "callbackReference": callback,
            "monitoredResourceUris": [format!("/nudm-sdm/v2/{supi}/{data}")],
        });
        for (member, value) in members.as_object().expect("members") {
            body[member] = value.clone();
        }
        let path = format!("/nudm-sdm/v2/{supi}/sdm-subscriptions");
        on_udm(base, "POST", &path, body).await
    }

    fn id_of((status, body): (u16, Value)) -> String {
        assert_eq!(status, 201, "{body}");
        body["subscriptionId"].as_str().expect("id").to_string()
    }

    const NOWHERE: &str = "http://127.0.0.1:9/cb/sdm-notify/n";

    /// When the first subscription of `supi` ends for want of a registration.
    fn unregistered_expiry(supi: &str) -> Option<u64> {
        let subs = udm_self()
            .read()
            .expect("ctx")
            .sdm_subscriptions_for_supi(supi);
        subs.iter().filter_map(|sub| sub.unregistered_expiry).min()
    }

    fn dropped_total() -> f64 {
        let metrics = crate::metrics::render_prometheus();
        nextgcore_metrics::nf::sample_value(&metrics, "udm_sdm_subscriptions_dropped_total")
            .expect("in /metrics")
    }

    fn set_max_ue(max_ue: usize) -> usize {
        let ctx = udm_self();
        let mut context = ctx.write().expect("ctx");
        let before = context.max_ue();
        context.set_max_ue(max_ue);
        before
    }

    /// #2770: an AMF registers a UE, subscribes, and the UE leaves, in that order and
    /// more often than there is room for subscriptions. Each time the subscription ends
    /// with the registration, and so does this UDM's own one at the UDR.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn an_amfs_subscription_ends_with_its_registration_2770() {
        let (_udr, udr_base, udr) = keeping_udr().await;
        let _locks = setup(&udr_base).await;
        let (_udm, udm) = udm_server().await;
        set_notify_base(Some(udm.clone()));
        let limit = set_max_ue(2);
        let dropped = dropped_total();
        let supi = "imsi-001010000027701";
        let mut held = Vec::new();
        for _ in 0..12 {
            register_amf(&udm, supi, "amf-3gpp-access", "amf-a").await;
            let asked = json!({"implicitUnsubscribe": true});
            let answer = subscribe_as(&udm, supi, "amf-a", "am-data", NOWHERE, asked).await;
            assert_eq!(answer.1["implicitUnsubscribe"], true);
            assert!(answer.1.get("expires").is_none(), "{}", answer.1);
            let id = id_of(answer);
            wait_idle().await;
            let while_registered = held_ids(supi) == [id];
            purge_amf(&udm, supi, "amf-3gpp-access").await;
            wait_idle().await;
            held.push((while_registered, held_ids(supi).len()));
        }
        set_max_ue(limit);
        let udr = udr.lock().expect("udr");
        assert_eq!(held, [(true, 0); 12]);
        assert_eq!((udr.subscribed, udr.unsubscribed), (12, 12));
        assert_eq!(dropped_total(), dropped);
    }

    /// #2770: another AMF replaces the UE's one: the old AMF's subscription ends,
    /// unless it still serves the UE over the other access; the new one's stays.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn a_replaced_amfs_subscription_ends_2770() {
        let (_udr, udr_base, _state) = keeping_udr().await;
        let _locks = setup(&udr_base).await;
        let (_udm, udm) = udm_server().await;
        set_notify_base(Some(udm.clone()));
        let asked = || json!({"implicitUnsubscribe": true});
        let mut left = Vec::new();
        for (supi, both) in [
            ("imsi-001010000027702", false),
            ("imsi-001010000027703", true),
        ] {
            register_amf(&udm, supi, "amf-3gpp-access", "amf-a").await;
            if both {
                register_amf(&udm, supi, "amf-non-3gpp-access", "amf-a").await;
            }
            let old = id_of(subscribe_as(&udm, supi, "amf-a", "am-data", NOWHERE, asked()).await);
            register_amf(&udm, supi, "amf-3gpp-access", "amf-b").await;
            let new = id_of(subscribe_as(&udm, supi, "amf-b", "am-data", NOWHERE, asked()).await);
            let mut held = |step: &str| {
                let ids = held_ids(supi);
                left.push((step.to_string(), ids.contains(&old), ids.contains(&new)));
            };
            held("replaced");
            if both {
                purge_amf(&udm, supi, "amf-non-3gpp-access").await;
                held("purged");
            }
        }
        wait_idle().await;
        let expected = [
            ("replaced", false, true),
            ("replaced", true, true),
            ("purged", false, true),
        ];
        assert_eq!(
            left,
            expected.map(|(s, old, new)| (s.to_string(), old, new))
        );
    }

    /// #2770, TS 29.503 §5.3.2.4.4: an SMF's subscription ends with its last PDU session
    /// of the UE, not before; another SMF's stays.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn an_smfs_subscription_ends_with_its_last_session_2770() {
        let (_udr, udr_base, _state) = keeping_udr().await;
        let _locks = setup(&udr_base).await;
        let (_udm, udm) = udm_server().await;
        set_notify_base(Some(udm.clone()));
        let supi = "imsi-001010000027704";
        let session =
            |psi: u8| format!("/nudm-uecm/v1/{supi}/registrations/smf-registrations/{psi}");
        for (psi, smf) in [(1, "smf-a"), (2, "smf-a"), (3, "smf-b")] {
            let body = json!({
                "smfInstanceId": smf, "pduSessionId": psi, "dnn": "internet",
                "singleNssai": {"sst": 1}, "plmnId": {"mcc": "001", "mnc": "01"},
            });
            assert_eq!(on_udm(&udm, "PUT", &session(psi), body).await.0, 201);
        }
        let asked = json!({"implicitUnsubscribe": true});
        let a = subscribe_as(&udm, supi, "smf-a", "sm-data", NOWHERE, asked.clone()).await;
        let b = subscribe_as(&udm, supi, "smf-b", "sm-data", NOWHERE, asked).await;
        let (a, b) = (id_of(a), id_of(b));
        let mut held = Vec::new();
        for psi in [1, 2] {
            assert_eq!(
                on_udm(&udm, "DELETE", &session(psi), Value::Null).await.0,
                204
            );
            let ids = held_ids(supi);
            held.push((ids.contains(&a), ids.contains(&b)));
        }
        wait_idle().await;
        assert_eq!(held, [(true, true), (false, true)]);
    }

    /// #2770: who is not registered, or proposes an `expires`, is granted an expiry of
    /// at most a day. A request with neither member lasts as long as its NF is
    /// registered, if it is.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn an_expiry_is_granted_2770() {
        let (_udr, udr_base, _state) = keeping_udr().await;
        let _locks = setup(&udr_base).await;
        let (_udm, udm) = udm_server().await;
        set_notify_base(Some(udm.clone()));
        let supi = "imsi-001010000027705";
        register_amf(&udm, supi, "amf-3gpp-access", "amf-a").await;
        let now = crate::context::now_unix_secs();
        let at = |secs: u64| nextgcore_sbi::datetime::epoch_to_rfc3339(now + secs);
        let day = 86_400;

        let mut granted = Vec::new();
        for (nf, members) in [
            ("amf-a", json!({})),
            (
                "amf-a",
                json!({"implicitUnsubscribe": true, "expires": at(3_600)}),
            ),
            ("amf-a", json!({"implicitUnsubscribe": false})),
            ("nef", json!({})),
            ("nef", json!({"implicitUnsubscribe": true})),
            ("nef", json!({"expires": at(3_600)})),
            ("nef", json!({"expires": at(10 * day)})),
        ] {
            let (status, body) = subscribe_as(&udm, supi, nf, "am-data", NOWHERE, members).await;
            assert_eq!(status, 201, "{body}");
            let ahead = body["expires"]
                .as_str()
                .map(|at| nextgcore_sbi::datetime::rfc3339_to_epoch(at).expect("DateTime") - now);
            granted.push(ahead);
        }
        let mut refused = Vec::new();
        for members in [
            json!({"expires": "2020-01-01T00:00:00Z"}),
            json!({"expires": "tomorrow"}),
            json!({"implicitUnsubscribe": "yes"}),
        ] {
            let (status, body) = subscribe_as(&udm, supi, "nef", "am-data", NOWHERE, members).await;
            refused.push((status, body["cause"].clone()));
        }
        wait_idle().await;

        // A second may pass between the clock here and the UDM's.
        let about = |ahead: Option<u64>, secs: u64| {
            ahead.is_some_and(|ahead| (secs..secs + 30).contains(&ahead))
        };
        assert_eq!(granted[0], None);
        assert!(
            about(granted[1], 3_600) && about(granted[5], 3_600),
            "{granted:?}"
        );
        for i in [2, 3, 4, 6] {
            assert!(about(granted[i], day), "{i}: {granted:?}");
        }
        assert_eq!(refused, vec![(400, json!("OPTIONAL_IE_INCORRECT")); 3]);
    }

    fn lapse(id: &str) {
        let ctx = udm_self();
        let context = ctx.read().expect("ctx");
        let mut sub = context.sdm_subscription_find_by_id(id).expect("held");
        sub.expiry = Some(crate::context::now_unix_secs());
        assert!(context.sdm_subscription_update(&sub));
    }

    /// #2770: a lapsed subscription is told nothing more, not even a change that was
    /// queued before; it is not found, and the sweep takes it and the one at the UDR away.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn a_lapsed_subscription_is_told_nothing_2770() {
        let (_udr, udr_base, udr) = keeping_udr().await;
        let _locks = setup(&udr_base).await;
        let (_udm, udm) = udm_server().await;
        set_notify_base(Some(udm.clone()));
        let status = Arc::new(std::sync::atomic::AtomicU16::new(503));
        let (_nef, nef_base, seen) = scripted_consumer(vec![], status.clone()).await;
        let supi = "imsi-001010000027706";
        let callback = format!("{nef_base}/cb/sdm-notify/x");
        let id = id_of(subscribe_as(&udm, supi, "nef", "am-data", &callback, json!({})).await);
        wait_idle().await;
        let token = leg_token(supi).expect("subscribed at the UDR");
        let leg = format!("{udm}{}", data_change_path(supi, &token));

        // Queued while the consumer does not take it, and its subscription lapses.
        let change = udr_notify(supi, &leg, &gpsis(1), &gpsis(2));
        assert_eq!(post(&leg, &change).await, 204);
        wait_answers(&seen, 503, 1).await;
        lapse(&id);
        status.store(204, Ordering::SeqCst);
        wait_idle().await;
        let told = answered(&seen, Some(204)).len();
        let path = format!("/nudm-sdm/v2/{supi}/sdm-subscriptions/{id}");
        let unsubscribed = on_udm(&udm, "DELETE", &path, Value::Null).await.0;

        let client = crate::uecm::UdrClient::Live;
        sweep(crate::context::now_unix_secs(), &client).await;
        wait_idle().await;
        let held = udm_self().read().expect("ctx").sdm_subscription_count();
        assert_eq!((told, unsubscribed, held), (0, 404, 0));
        assert_eq!(udr.lock().expect("udr").unsubscribed, 1);
        assert!(leg_token(supi).is_none());
    }

    /// #2770, TS 29.503 §5.2.2.7.2: a consumer prolongs its subscription and changes what
    /// it monitors, also in the state file; what may not be changed, or is wrong,
    /// changes nothing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn a_subscription_is_modified_2770() {
        let (_udr, udr_base, udr) = keeping_udr().await;
        let _locks = setup(&udr_base).await;
        let path = temp_state_path("2770-modify");
        init_state(Some(path.clone())).await.expect("state file");
        let (_udm, udm) = udm_server().await;
        set_notify_base(Some(udm.clone()));
        let supi = "imsi-001010000027709";
        let now = crate::context::now_unix_secs();
        let at = |secs: u64| nextgcore_sbi::datetime::epoch_to_rfc3339(now + secs);
        let soon = json!({"expires": at(60)});
        let id = id_of(subscribe_as(&udm, supi, "nef", "am-data", NOWHERE, soon).await);
        wait_idle().await;
        let resource = |supi: &str, id: &str| format!("/nudm-sdm/v2/{supi}/sdm-subscriptions/{id}");
        let own = resource(supi, &id);

        let mut refused = Vec::new();
        for (path, patch) in [
            (&own, json!({"expires": "2020-01-01T00:00:00Z"})),
            (&own, json!({"expires": null})),
            (
                &own,
                json!({"expires": at(7_200), "monitoredResourceUris": []}),
            ),
            (&own, json!(["expires"])),
            (
                &own,
                json!({"callbackReference": "http://127.0.0.1:9/other"}),
            ),
            (&resource(supi, "none"), json!({"expires": at(7_200)})),
            (
                &resource("imsi-001010000027700", &id),
                json!({"expires": at(7_200)}),
            ),
        ] {
            let (status, body) = on_udm(&udm, "PATCH", path, patch).await;
            refused.push((
                status,
                body["cause"].as_str().unwrap_or_default().to_string(),
            ));
        }
        let held = || {
            let ctx = udm_self();
            let context = ctx.read().expect("ctx");
            let sub = context.sdm_subscription_find_by_id(&id).expect("held");
            (sub.expiry, sub.monitored_resource_uris)
        };
        let after_refusals = held();

        let am_data = format!("/nudm-sdm/v2/{supi}/am-data");
        let context = format!("/nudm-sdm/v2/{supi}/ue-context-in-amf-data");
        let longer = on_udm(&udm, "PATCH", &own, json!({"expires": at(7_200)})).await;
        let capped = on_udm(&udm, "PATCH", &own, json!({"expires": at(864_000)})).await;
        let unsupported = format!("/nudm-sdm/v2/{supi}/trace-data");
        let patch = json!({"monitoredResourceUris": [&unsupported]});
        let none = on_udm(&udm, "PATCH", &own, patch).await;
        let patch = json!({"monitoredResourceUris": [&unsupported, &context]});
        let other = on_udm(&udm, "PATCH", &own, patch).await;
        wait_idle().await;
        crash().await;
        let restored = init_state(Some(path.clone())).await;
        let after = held();
        clear_legs();
        init_state(None).await.expect("memory-only");
        let _ = std::fs::remove_file(&path);

        let incorrect = (400, "OPTIONAL_IE_INCORRECT".to_string());
        assert_eq!(
            refused[..3],
            [incorrect.clone(), incorrect.clone(), incorrect]
        );
        assert_eq!(refused[3], (400, "INVALID_MSG_FORMAT".to_string()));
        assert_eq!(refused[4], (403, "MODIFICATION_NOT_ALLOWED".to_string()));
        assert_eq!(refused[5], (404, "SUBSCRIPTION_NOT_FOUND".to_string()));
        assert_eq!(refused[6], refused[5]);
        assert_eq!(after_refusals, (Some(now + 60), vec![am_data.clone()]));
        assert_eq!((longer.0, capped.0, other.0), (200, 200, 200));
        assert_eq!(longer.1["expires"], at(7_200));
        assert_eq!(longer.1["monitoredResourceUris"], json!([am_data]));
        assert_eq!(other.1["monitoredResourceUris"], json!([context]));
        let granted = after.0.expect("an expiry") - now;
        assert!((86_400..86_430).contains(&granted), "{granted}");
        assert_eq!(other.1["expires"], capped.1["expires"]);
        assert_eq!(after.1, [context]);
        assert_eq!(
            (none.0, &none.1["cause"]),
            (501, &json!("UNSUPPORTED_RESOURCE_URI"))
        );
        assert_eq!(restored, Ok(1));
        let udr = udr.lock().expect("udr");
        assert_eq!(
            (udr.subscribed, udr.unsubscribed),
            (1, 1),
            "no provisioned data any more"
        );
    }

    /// #2770: both members survive a restart. A record from before them is looked up
    /// too. While the UDR cannot answer nothing ends; then the one whose NF is gone does.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn the_lifetime_survives_a_restart_2770() {
        let (_udr, udr_base, udr) = keeping_udr().await;
        let _locks = setup(&udr_base).await;
        let path = temp_state_path("2770-restart");
        init_state(Some(path.clone())).await.expect("state file");
        let (_udm, udm) = udm_server().await;
        set_notify_base(Some(udm.clone()));
        let (stays, gone) = ("imsi-001010000027707", "imsi-001010000027708");
        for supi in [stays, gone] {
            register_amf(&udm, supi, "amf-3gpp-access", "amf-a").await;
            let asked = json!({"implicitUnsubscribe": true});
            id_of(subscribe_as(&udm, supi, "amf-a", "am-data", NOWHERE, asked).await);
        }
        let nef = id_of(subscribe_as(&udm, stays, "nef", "am-data", NOWHERE, json!({})).await);
        wait_idle().await;
        let expiry = |id: &str| {
            let sub = udm_self()
                .read()
                .expect("ctx")
                .sdm_subscription_find_by_id(id);
            sub.and_then(|sub| sub.expiry)
        };
        let granted = expiry(&nef);
        crash().await;
        assert_eq!(init_state(Some(path.clone())).await, Ok(3));
        let restored = expiry(&nef);

        // The AMF of `gone` left while this UDM was down.
        let client = crate::uecm::UdrClient::Live;
        let now = crate::context::now_unix_secs();
        {
            let mut udr = udr.lock().expect("udr");
            udr.docs.retain(|path, _| !path.contains(gone));
            udr.down = true;
        }
        for _ in 0..3 {
            sweep(now, &client).await;
        }
        let while_down = (held_ids(stays).len(), held_ids(gone).len());
        udr.lock().expect("udr").down = false;
        for _ in 0..2 {
            sweep(now, &client).await;
        }
        let after = (held_ids(stays).len(), held_ids(gone).len());
        let lapses = (unregistered_expiry(stays), unregistered_expiry(gone));
        wait_idle().await;
        crash().await;
        let written = init_state(Some(path.clone())).await;
        sweep(now, &client).await;
        let lapses_again = unregistered_expiry(gone);
        let asked = udr.lock().expect("udr").asked;
        sweep(now, &client).await;
        let lookups = udr.lock().expect("udr").asked - asked;
        sweep(now + 86_430, &client).await;
        let at_the_end = held_ids(gone).len();
        wait_idle().await;
        clear_legs();
        init_state(None).await.expect("memory-only");
        let _ = std::fs::remove_file(&path);

        assert!(granted.is_some());
        assert_eq!(restored, granted);
        assert_eq!(while_down, (2, 1));
        assert_eq!(after, (2, 1), "the UDR may have lost the registration");
        assert!(lapses.0.is_none());
        let ahead = lapses.1.expect("an expiry") - now;
        assert!((86_400..86_430).contains(&ahead), "{ahead}");
        assert_eq!(written, Ok(3));
        assert_eq!(lapses_again, lapses.1, "a restart does not prolong it");
        assert_eq!(lookups, 0, "not looked for in every sweep");
        assert_eq!(at_the_end, 0);
        let before_2770: SavedSdmSubscription = serde_json::from_value(json!({
            "id": "1", "supi": gone, "nfInstanceId": "amf-a", "monitoredResourceUris": ["/x"],
        }))
        .expect("an older record");
        assert!(before_2770.implicit && before_2770.expiry.is_none());
    }

    /// #2770: a full store refuses no subscription. The oldest one of the NF with the
    /// most for one UE makes room, is counted, and leaves the state file.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn a_full_store_makes_room_2770() {
        let (_udr, udr_base, _state) = keeping_udr().await;
        let _locks = setup(&udr_base).await;
        let path = temp_state_path("2770-full");
        init_state(Some(path.clone())).await.expect("state file");
        let (_udm, udm) = udm_server().await;
        set_notify_base(Some(udm.clone()));
        let limit = set_max_ue(2);
        let dropped = dropped_total();
        let supi = |i: usize| format!("imsi-00101000002771{i}");
        let mut ids = Vec::new();
        // Eight fit. UE 3 has three subscriptions of one NF, the others one each.
        for i in [0, 1, 2, 3, 3, 3, 4, 5, 6, 7] {
            let answer = subscribe_as(&udm, &supi(i), "nef", "am-data", NOWHERE, json!({})).await;
            ids.push(id_of(answer));
        }
        wait_idle().await;
        // #3398: one that is refused, as the UDR does not subscribe, costs nobody a place.
        let (_refusing, refusing, _) = changing_udr(0, 500).await;
        std::env::set_var("UDR_SBI_PORT", refusing.rsplit(':').next().expect("port"));
        assert_eq!(subscribe_to(&supi(8), "am-data").await.status, 502);
        wait_idle().await;
        let held: Vec<usize> = (0..8).map(|i| held_ids(&supi(i)).len()).collect();
        let of_3 = held_ids(&supi(3));
        let counted = dropped_total() - dropped;
        crash().await;
        let restored = init_state(Some(path.clone())).await;
        set_max_ue(limit);
        clear_legs();
        init_state(None).await.expect("memory-only");
        let _ = std::fs::remove_file(&path);

        assert_eq!(held, [1; 8]);
        assert_eq!(of_3, [ids[5].clone()]);
        assert_eq!(counted, 2.0);
        assert_eq!(restored, Ok(8));
    }

    /// #2770, #2965: the UDR lost its data and answers as if nobody had registered.
    /// Only the subscriptions of the NF that left end; the ones of the others get an
    /// expiry, which goes when their NF registers again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn an_udr_that_lost_its_data_ends_nothing_of_others_2770() {
        let (_udr, udr_base, udr) = keeping_udr().await;
        let _locks = setup(&udr_base).await;
        let (_udm, udm) = udm_server().await;
        set_notify_base(Some(udm.clone()));
        let supi = "imsi-001010000027710";
        let uecm = format!("/nudm-uecm/v1/{supi}/registrations");
        let register = |nf: &'static str, psi: u8| {
            let (path, body) = if nf.starts_with("smsf") {
                let body = json!({
                    "smsfInstanceId": nf, "plmnId": {"mcc": "001", "mnc": "01"},
                });
                (format!("{uecm}/smsf-3gpp-access"), body)
            } else {
                let body = json!({
                    "smfInstanceId": nf, "pduSessionId": psi, "dnn": "internet",
                    "singleNssai": {"sst": 1}, "plmnId": {"mcc": "001", "mnc": "01"},
                });
                (format!("{uecm}/smf-registrations/{psi}"), body)
            };
            let udm = udm.clone();
            async move {
                let status = on_udm(&udm, "PUT", &path, body).await.0;
                assert!(matches!(status, 200 | 201), "{nf}: {status}");
            }
        };
        register_amf(&udm, supi, "amf-3gpp-access", "amf-a").await;
        for (nf, psi) in [("smf-1", 1), ("smf-2", 2), ("smsf", 0)] {
            register(nf, psi).await;
        }
        let mut ids = HashMap::new();
        for nf in ["amf-a", "smf-1", "smf-2", "smsf"] {
            let asked = json!({"implicitUnsubscribe": true});
            ids.insert(
                nf,
                id_of(subscribe_as(&udm, supi, nf, "am-data", NOWHERE, asked).await),
            );
        }
        // Which are held, and which of those end for want of a registration.
        let state = || {
            let ctx = udm_self();
            let context = ctx.read().expect("ctx");
            let of = |nf: &str| context.sdm_subscription_find_by_id(&ids[nf]);
            ["amf-a", "smf-1", "smf-2", "smsf"]
                .map(|nf| of(nf).map(|sub| sub.unregistered_expiry.is_some()))
        };
        let client = crate::uecm::UdrClient::Live;
        let now = crate::context::now_unix_secs();
        assert_eq!(state(), [Some(false); 4]);

        // All is lost but the registration of the session SMF 1 releases now.
        let of_smf_1 = "/smf-registrations/1";
        udr.lock()
            .expect("udr")
            .docs
            .retain(|p, _| p.ends_with(of_smf_1));
        let path = format!("{uecm}{of_smf_1}");
        assert_eq!(on_udm(&udm, "DELETE", &path, Value::Null).await.0, 204);
        let released = state();
        register("smf-2", 2).await;
        register("smsf", 0).await;
        let seen_again = state();

        // Lost again: the AMF is replaced.
        udr.lock().expect("udr").docs.clear();
        register_amf(&udm, supi, "amf-3gpp-access", "amf-b").await;
        let replaced = state();

        // Another session of SMF 2 whose registration was lost: who left is not known.
        let path = format!("{uecm}/smf-registrations/2");
        assert_eq!(on_udm(&udm, "DELETE", &path, Value::Null).await.0, 204);
        sweep(now, &client).await;
        let not_known = state();
        wait_idle().await;

        // The AMF is the one this UDM has in its context.
        assert_eq!(released, [Some(false), None, Some(true), Some(true)]);
        assert_eq!(seen_again, [Some(false), None, Some(false), Some(false)]);
        assert_eq!(replaced, [None, None, Some(true), Some(true)]);
        assert_eq!(not_known, replaced);
    }

    /// sm-data as udrd serves it, with this session AMBR for `internet` and for `ims` of
    /// the slice (1, no SD), and an unchanged second slice.
    fn sm_data(internet: &str, ims: &str) -> Value {
        let dnn = |ambr: &str| json!({"sessionAmbr": {"uplink": ambr, "downlink": ambr}});
        json!([
            {"singleNssai": {"sst": 1},
             "dnnConfigurations": {"internet": dnn(internet), "ims": dnn(ims)}},
            {"singleNssai": {"sst": 1, "sd": "00000a"},
             "dnnConfigurations": {"internet": dnn("9 Mbps")}},
        ])
    }

    /// #2783 (TS 23.502 §4.5.2, TS 29.503 §5.2.2.5.2): a changed session AMBR reaches the
    /// SMF that subscribed to the sm-data of that DNN and slice, with the configuration of
    /// that DNN, and nobody else. A change of the slice selection data and of the NSSAI
    /// reaches those who monitor them.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn a_changed_session_ambr_reaches_the_smf_2783() {
        let (_udr, udr_base, _seen) = stub(201).await;
        let _locks = setup(&udr_base).await;
        let (_udm, udm) = udm_server().await;
        set_notify_base(Some(udm.clone()));
        let supi = "imsi-001010000027831";
        let (_consumer, consumer, seen) = stub(204).await;
        let whole = "single-nssai=%7B%22sst%22%3A1%7D";
        let monitored = [
            ("internet", "sm-data?dnn=internet&sst=1".to_string()),
            ("ims", "sm-data?dnn=ims&sst=1".to_string()),
            ("sd", "sm-data?dnn=internet&sst=1&sd=00000A".to_string()),
            ("slice", format!("sm-data?{whole}")),
            ("all", "sm-data".to_string()),
            ("selection", "smf-select-data".to_string()),
            ("nssai", "nssai".to_string()),
            ("am", "am-data".to_string()),
        ];
        for (name, data) in &monitored {
            let callback = format!("{consumer}/{name}");
            id_of(subscribe_as(&udm, supi, name, data, &callback, json!({})).await);
        }
        wait_idle().await;
        let token = leg_token(supi).expect("a leg");
        let callback = format!("{udm}{}", data_change_path(supi, &token));
        // Who is told of `changed`, with the resource and the changes.
        let told = |changed: Vec<(&'static str, Value, Value)>| {
            let (callback, seen) = (callback.clone(), seen.clone());
            async move {
                seen.lock().expect("seen").clear();
                let changed: Vec<_> = changed.iter().map(|(s, o, n)| (*s, o, n)).collect();
                let notify = udr_notify_of(supi, &callback, &changed);
                assert_eq!(post(&callback, &notify).await, 204);
                wait_idle().await;
                let mut told = requests(&seen, "POST");
                told.sort_by(|a, b| a.0.cmp(&b.0));
                told
            }
        };
        let names = |told: &[(String, Value)]| -> Vec<String> {
            told.iter().map(|(path, _)| path[1..].to_string()).collect()
        };

        let (old, new) = (sm_data("1 Mbps", "2 Mbps"), sm_data("5 Mbps", "2 Mbps"));
        let of_ambr = told(vec![("sm-data", old.clone(), new.clone())]).await;
        assert_eq!(names(&of_ambr), ["all", "internet", "slice"]);
        let item = |n: usize| &of_ambr[n].1["notifyItems"][0];
        assert_eq!(item(0)["changes"][0]["newValue"], new, "the array whole");
        assert_eq!(
            item(1)["resourceId"],
            format!("/nudm-sdm/v2/{supi}/sm-data")
        );
        let change = &item(1)["changes"][0];
        assert_eq!(
            (&change["op"], &change["path"]),
            (&json!("REPLACE"), &json!(""))
        );
        let configurations =
            |ambr: &str| json!({"internet": {"sessionAmbr": {"uplink": ambr, "downlink": ambr}}});
        for (member, ambr) in [("newValue", "5 Mbps"), ("origValue", "1 Mbps")] {
            let entries = change[member].as_array().expect("entries");
            assert_eq!(entries.len(), 1, "one slice: {change}");
            assert_eq!(entries[0]["dnnConfigurations"], configurations(ambr));
        }

        // The subscription to a DNN that is gone is told of an empty list.
        let mut without = new.clone();
        without[0]["dnnConfigurations"]
            .as_object_mut()
            .expect("configurations")
            .remove("ims");
        let of_ims = told(vec![("sm-data", new, without)]).await;
        assert_eq!(names(&of_ims), ["all", "ims", "slice"]);
        let change = &of_ims[1].1["notifyItems"][0]["changes"][0];
        assert_eq!(change["newValue"], json!([]));

        let selection = |dnn: &str| json!({"subscribedSnssaiInfos": {"1": {"dnnInfos": [dnn]}}});
        let nssai = |sst: u8| json!({"nssai": {"defaultSingleNssais": [{"sst": sst}]}});
        let others = told(vec![
            (
                "smf-selection-subscription-data",
                selection("a"),
                selection("b"),
            ),
            ("am-data", nssai(1), nssai(2)),
        ])
        .await;
        assert_eq!(names(&others), ["am", "nssai", "selection"]);
        let items = others.iter().map(|(_, body)| &body["notifyItems"][0]);
        let items: Vec<_> = items
            .map(|i| (i["resourceId"].clone(), i["changes"][0]["path"].clone()))
            .collect();
        let want = [
            ("am-data", "/nssai"),
            ("nssai", ""),
            ("smf-select-data", "/subscribedSnssaiInfos"),
        ];
        let want =
            want.map(|(set, path)| (json!(format!("/nudm-sdm/v2/{supi}/{set}")), json!(path)));
        assert_eq!(items, want);
        // Only the GPSI: nothing for the NSSAI.
        let of_gpsi = told(vec![("am-data", gpsis(1), gpsis(2))]).await;
        assert_eq!(names(&of_gpsi), ["am"]);
        clear_legs();
    }

    /// #2733 (TS 29.503 Table 6.1.6.2.3-1): `singleNssai` and `dnn` of a subscription are the
    /// filter for its sm-data, where the URI has no query. They are in the answers and in the
    /// state file.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn the_members_of_a_subscription_filter_its_sm_data_2733() {
        let (_udr, udr_base, _seen) = stub(201).await;
        let _locks = setup(&udr_base).await;
        let (_udm, udm) = udm_server().await;
        set_notify_base(Some(udm.clone()));
        let path = temp_state_path("2733-filter");
        init_state(Some(path.clone())).await.expect("state file");
        let supi = "imsi-001010000027331";
        let (_consumer, consumer, seen) = stub(204).await;
        let slice = |sd: Option<&str>| match sd {
            Some(sd) => json!({"sst": 1, "sd": sd}),
            None => json!({"sst": 1}),
        };
        let mut ids = Vec::new();
        for (name, data, members) in [
            (
                "internet",
                "sm-data",
                json!({"singleNssai": slice(None), "dnn": "internet"}),
            ),
            (
                "ims",
                "sm-data",
                json!({"singleNssai": slice(None), "dnn": "ims"}),
            ),
            (
                "sd",
                "sm-data",
                json!({"singleNssai": slice(Some("00000A")), "dnn": "internet"}),
            ),
            ("dnn", "sm-data", json!({"dnn": "internet"})),
            ("slice", "sm-data", json!({"singleNssai": slice(None)})),
            // The query goes before.
            ("query", "sm-data?dnn=internet", json!({"dnn": "ims"})),
            ("all", "sm-data", json!({})),
        ] {
            let callback = format!("{consumer}/{name}");
            let made = subscribe_as(&udm, supi, name, data, &callback, members.clone()).await;
            for member in ["singleNssai", "dnn"] {
                assert_eq!(made.1.get(member), members.get(member), "{name}");
            }
            ids.push((id_of(made), members));
        }
        wait_idle().await;
        let (id, members) = &ids[2];
        let of_it = format!("/nudm-sdm/v2/{supi}/sdm-subscriptions/{id}");
        let (status, modified) = on_udm(&udm, "PATCH", &of_it, json!({})).await;
        assert_eq!(
            (status, &modified["singleNssai"]),
            (200, &members["singleNssai"])
        );
        assert_eq!(modified["dnn"], members["dnn"]);

        let token = leg_token(supi).expect("a leg");
        let callback = format!("{udm}{}", data_change_path(supi, &token));
        let (old, new) = (sm_data("1 Mbps", "2 Mbps"), sm_data("5 Mbps", "2 Mbps"));
        let notify = udr_notify_of(supi, &callback, &[("sm-data", &old, &new)]);
        assert_eq!(post(&callback, &notify).await, 204);
        wait_idle().await;
        let mut told = requests(&seen, "POST");
        told.sort_by(|a, b| a.0.cmp(&b.0));
        let names: Vec<_> = told.iter().map(|(path, _)| &path[1..]).collect();
        assert_eq!(names, ["all", "dnn", "internet", "query", "slice"]);
        let of_internet = &told[2].1["notifyItems"][0]["changes"][0]["newValue"];
        assert_eq!(of_internet.as_array().map(Vec::len), Some(1), "one slice");
        let configurations = of_internet[0]["dnnConfigurations"].as_object();
        assert_eq!(configurations.map(|all| all.len()), Some(1), "one DNN");

        // After a restart too, and a record from before has none.
        let filters = || {
            let ctx = udm_self();
            let held = ctx.read().expect("ctx").sdm_subscriptions_for_supi(supi);
            let mut held: Vec<_> = held.into_iter().map(|s| (s.id, s.filter)).collect();
            held.sort_by(|a, b| a.0.cmp(&b.0));
            held
        };
        let before = filters();
        crash().await;
        assert_eq!(init_state(Some(path.clone())).await, Ok(7));
        assert_eq!(filters(), before);
        let old = json!({"id": "a", "supi": supi, "monitoredResourceUris": []});
        let old: SavedSdmSubscription = serde_json::from_value(old).expect("an older record");
        assert_eq!(old.filter, Default::default());

        for (member, wrong) in [
            ("singleNssai", json!({"sd": "000001"})),
            ("singleNssai", json!(1)),
            ("dnn", json!("")),
            ("dnn", json!(["internet"])),
        ] {
            let members = json!({ member: wrong });
            let refused = subscribe_as(&udm, supi, "smf", "sm-data", NOWHERE, members).await;
            assert_eq!(
                (refused.0, &refused.1["cause"]),
                (400, &json!("OPTIONAL_IE_INCORRECT"))
            );
        }
        clear_legs();
        init_state(None).await.expect("memory-only");
        let _ = std::fs::remove_file(&path);
    }

    /// #2783 (TS 29.503 §5.2.2.3.2): 501 when no change of what is asked for is notified;
    /// of a mixed list the answer has those that are.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn a_subscription_to_unsupported_data_only_is_501_2783() {
        let (_udr, udr_base, _seen) = stub(201).await;
        let _locks = setup(&udr_base).await;
        let (_udm, udm) = udm_server().await;
        set_notify_base(Some(udm.clone()));
        let supi = "imsi-001010000027832";
        let uri = |data: &str| format!("/nudm-sdm/v2/{supi}/{data}");
        let ask = |uris: Value| {
            let udm = udm.clone();
            async move {
                let members = json!({"monitoredResourceUris": uris});
                subscribe_as(&udm, supi, "smf-a", "x", NOWHERE, members).await
            }
        };
        let count = || {
            let ctx = udm_self();
            let context = ctx.read().expect("ctx");
            context.sdm_subscriptions_for_supi(supi).len()
        };
        let other_ue = "/nudm-sdm/v2/imsi-001010000027839/am-data";
        for refused in [
            json!([uri("trace-data")]),
            json!([uri("v2x-data"), uri("lcs-mo-data?x=/am-data")]),
            json!([other_ue]),
            json!(["am-data"]),
            json!([""]),
        ] {
            let (status, body) = ask(refused.clone()).await;
            assert_eq!(status, 501, "{refused}");
            assert_eq!(body["cause"], "UNSUPPORTED_RESOURCE_URI");
        }
        assert_eq!(count(), 0, "nothing is held");

        let whole = format!("http://udm:7777{}", uri("sm-data?dnn=internet"));
        let mixed = json!([uri("trace-data"), &whole, uri("ue-context-in-smf-data")]);
        let (status, body) = ask(mixed).await;
        assert_eq!(status, 201);
        assert_eq!(
            body["monitoredResourceUris"],
            json!([whole, uri("ue-context-in-smf-data")])
        );
        assert_eq!(count(), 1);
        wait_idle().await;
        assert!(leg_token(supi).is_some(), "sm-data alone needs a leg");
        clear_legs();
    }

    /// #2786 (TS 29.503 §5.2.2.2.5): the sm-data of the slice and the DNN asked for, 404
    /// when it is not subscribed and 400 for a slice that is none.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn sm_data_is_that_of_the_slice_and_the_dnn_2786() {
        let (_udr, udr_base, udr) = keeping_udr().await;
        let _locks = setup(&udr_base).await;
        let (_udm, udm) = udm_server().await;
        let (supi, empty) = ("imsi-001010000027861", "imsi-001010000027862");
        for (supi, data) in [(supi, sm_data("1 Mbps", "2 Mbps")), (empty, json!([]))] {
            let path = udr_data_path(supi, "sm-data");
            udr.lock().expect("udr").docs.insert(path, data);
        }
        let get = |supi: &str, query: &str| {
            let (udm, path) = (udm.clone(), format!("/nudm-sdm/v2/{supi}/sm-data{query}"));
            async move { on_udm(&udm, "GET", &path, Value::Null).await }
        };
        // {"sst":1,"sd":"ffffff"} and {"sst":2}
        let no_sd = "single-nssai=%7B%22sst%22%3A1%2C%22sd%22%3A%22ffffff%22%7D";
        let other = "single-nssai=%7B%22sst%22%3A2%7D";
        let (status, all) = get(supi, "").await;
        assert_eq!((status, all), (200, sm_data("1 Mbps", "2 Mbps")));
        let (status, one) = get(supi, &format!("?{no_sd}&dnn=ims")).await;
        assert_eq!((status, one.as_array().map(Vec::len)), (200, Some(1)));
        let left = one[0]["dnnConfigurations"].as_object().expect("left");
        assert_eq!(left.keys().collect::<Vec<_>>(), ["ims"]);
        let (status, both) = get(supi, "?dnn=internet").await;
        assert_eq!((status, both.as_array().map(Vec::len)), (200, Some(2)));

        for (supi, query) in [
            (supi, format!("?{other}")),
            (supi, "?dnn=video".to_string()),
            (supi, format!("?{no_sd}&dnn=video")),
            (empty, String::new()),
        ] {
            let (status, body) = get(supi, &query).await;
            assert_eq!(status, 404, "{query}");
            assert_eq!(body["cause"], "DATA_NOT_FOUND", "{query}");
        }
        let (status, body) = get(supi, "?single-nssai=1").await;
        assert_eq!(status, 400);
        assert_eq!(body["cause"], "OPTIONAL_QUERY_PARAM_INCORRECT");
        let (status, body) = get("imsi-001010000027863", "?dnn=internet").await;
        assert_eq!((status, body), (404, Value::Null), "the UDR's own answer");
    }

    const PURPOSES: &str = "userConsentPerPurposeList";

    fn uc_data(purposes: Value) -> Value {
        json!({ PURPOSES: purposes })
    }

    /// #3355 (TS 29.503 §5.2.2.2.24): the consent as the UDR has it, for one purpose with
    /// `uc-purpose`. 404 when there is none, 5xx when the UDR cannot say.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn the_user_consent_is_read_by_purpose_3355() {
        let (server, udr_base, udr) = keeping_udr().await;
        let _locks = setup(&udr_base).await;
        let (_udm, udm) = udm_server().await;
        let supi = "imsi-001010000033551";
        let consent = json!({"ANALYTICS": "CONSENT_GIVEN", "MODEL_TRAINING": "CONSENT_NOT_GIVEN"});
        let path = format!("/nudr-dr/v2/subscription-data/{supi}/uc-data");
        let keep = |data: Value| udr.lock().expect("udr").docs.insert(path.clone(), data);
        keep(uc_data(consent.clone()));
        let get = |supi: &str, query: &str| {
            let (udm, path) = (udm.clone(), format!("/nudm-sdm/v2/{supi}/uc-data{query}"));
            async move { on_udm(&udm, "GET", &path, Value::Null).await }
        };
        assert_eq!(get(supi, "").await, (200, uc_data(consent)));
        for (purpose, given) in [
            ("ANALYTICS", "CONSENT_GIVEN"),
            ("MODEL_TRAINING", "CONSENT_NOT_GIVEN"),
        ] {
            let answer = get(supi, &format!("?uc-purpose={purpose}")).await;
            assert_eq!(answer, (200, uc_data(json!({ purpose: given }))));
        }
        for (supi, query) in [
            (supi, "?uc-purpose=ENERGY"),
            (supi, "?uc-purpose=analytics"),
            ("imsi-001010000033559", ""),
        ] {
            let (status, body) = get(supi, query).await;
            assert_eq!((status, &body["cause"]), (404, &json!("DATA_NOT_FOUND")));
        }
        let (status, body) = get(supi, "?uc-purpose=").await;
        assert_eq!(status, 400);
        assert_eq!(body["cause"], "OPTIONAL_QUERY_PARAM_INCORRECT");
        udr.lock().expect("udr").down = true;
        assert_eq!(
            get(supi, "").await.0,
            502,
            "not known is not \"no consent\""
        );
        server.stop().await.expect("stop");
        assert_eq!(get(supi, "").await.0, 504, "nor is no answer");
    }

    /// #3355 (TS 23.288 §6.2.9): a revocation reaches who subscribed to the consent, for a
    /// purpose only when the consent for that one changed. So does a consent given or
    /// removed while this UDM had no subscription at the UDR.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn a_revoked_consent_reaches_the_subscriber_3355() {
        let (_udr, udr_base, udr) = keeping_udr().await;
        let _locks = setup(&udr_base).await;
        let (_udm, udm) = udm_server().await;
        set_notify_base(Some(udm.clone()));
        let supi = "imsi-001010000033552";
        let (_consumer, consumer, seen) = stub(204).await;
        for (name, data) in [
            ("all", "uc-data"),
            ("analytics", "uc-data?uc-purpose=ANALYTICS"),
            ("training", "uc-data?uc-purpose=MODEL_TRAINING"),
            ("am", "am-data"),
        ] {
            let callback = format!("{consumer}/{name}");
            id_of(subscribe_as(&udm, supi, name, data, &callback, json!({})).await);
        }
        wait_idle().await;
        let token = leg_token(supi).expect("a leg");
        let callback = format!("{udm}{}", data_change_path(supi, &token));
        // Who was told, and of what change.
        let told = || {
            let mut told: Vec<(String, Value)> = requests(&seen, "POST")
                .into_iter()
                .map(|(path, body)| {
                    let item = &body["notifyItems"][0];
                    assert_eq!(item["resourceId"], format!("/nudm-sdm/v2/{supi}/uc-data"));
                    (path[1..].to_string(), item["changes"].clone())
                })
                .collect();
            told.sort_by(|a, b| a.0.cmp(&b.0));
            seen.lock().expect("seen").clear();
            told
        };
        let change = |op: &str, old: Option<Value>, new: Option<Value>| {
            let mut change = json!({"op": op, "path": format!("/{PURPOSES}")});
            for (name, value) in [("origValue", old), ("newValue", new)] {
                if let Some(value) = value {
                    change[name] = value;
                }
            }
            json!([change])
        };
        let consent =
            |analytics: &str| json!({"ANALYTICS": analytics, "MODEL_TRAINING": "CONSENT_GIVEN"});
        let (given, revoked) = (consent("CONSENT_GIVEN"), consent("CONSENT_NOT_GIVEN"));
        let to = |name: &str, change: Value| (name.to_string(), change);

        // Given while there is no leg.
        let path = udr_data_path(supi, "uc-data");
        udr.lock()
            .expect("udr")
            .docs
            .insert(path.clone(), uc_data(given.clone()));
        let generation = GENERATION.load(Ordering::SeqCst);
        Box::pin(resync(supi, generation)).await;
        wait_idle().await;
        let of = |purpose: &str, value: &str| Some(json!({ purpose: value }));
        assert_eq!(
            told(),
            [
                to("all", change("ADD", None, Some(given.clone()))),
                to(
                    "analytics",
                    change("ADD", None, of("ANALYTICS", "CONSENT_GIVEN"))
                ),
                to(
                    "training",
                    change("ADD", None, of("MODEL_TRAINING", "CONSENT_GIVEN"))
                ),
            ]
        );

        let (old, new) = (uc_data(given.clone()), uc_data(revoked.clone()));
        let notify = udr_notify_of(supi, &callback, &[("uc-data", &old, &new)]);
        assert_eq!(post(&callback, &notify).await, 204);
        wait_idle().await;
        let (yes, no) = ("CONSENT_GIVEN", "CONSENT_NOT_GIVEN");
        let of_analytics = change("REPLACE", of("ANALYTICS", yes), of("ANALYTICS", no));
        assert_eq!(
            told(),
            [
                to("all", change("REPLACE", Some(given), Some(revoked.clone()))),
                to("analytics", of_analytics),
            ]
        );

        // Removed while there is no leg.
        udr.lock().expect("udr").docs.remove(&path);
        Box::pin(resync(supi, generation)).await;
        wait_idle().await;
        let removed = told();
        assert_eq!(removed.len(), 3);
        assert_eq!(removed[0], to("all", change("REMOVE", Some(revoked), None)));
        assert_eq!(
            removed[1],
            to("analytics", change("REMOVE", of("ANALYTICS", no), None))
        );
        clear_legs();
    }

    /// #2783: the state file of a UDM from before it. Its leg gets the other data at the
    /// refresh, what it was told and what waits is am-data, and the am-data read later is
    /// compared with it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn the_state_of_an_older_udm_is_read_2783() {
        let queued: Queued = serde_json::from_value(json!({
            "changes": [{"op": "REPLACE", "path": "/gpsis"}], "pending": null
        }))
        .expect("a queued change");
        let gpsi = json!({"op": "REPLACE", "path": "/gpsis"});
        assert_eq!(queued.changes, am_data(gpsi));
        let again = serde_json::to_value(&queued).expect("JSON");
        let again: Queued = serde_json::from_value(again).expect("read again");
        assert_eq!(again.changes, queued.changes);
        let old: Told = serde_json::from_value(json!({
            "doc": gpsis(1), "seq": 3, "resync": false
        }))
        .expect("the am-data told");
        assert_eq!(old.docs, BySet::from([("am-data".to_string(), gpsis(1))]));
        let again = serde_json::to_value(&old).expect("JSON");
        let again: Told = serde_json::from_value(again).expect("read again");
        assert_eq!(again.docs, old.docs);
        let none: Told =
            serde_json::from_value(json!({"doc": null, "seq": 3, "resync": true})).expect("none");
        assert!(none.docs.is_empty());

        let (_udr, udr_base, seen) = stub(200).await;
        let _locks = setup(&udr_base).await;
        set_notify_base(Some("http://127.0.0.1:9".to_string()));
        let supi = "imsi-001010000027833";
        let leg: UdrLeg = serde_json::from_value(json!({
            "subscriptionPath": "/nudr-dr/v2/subscription-data/subs-to-notify/77",
            "token": "0123456789abcdef0123456789a27833",
            "callbackReference": "http://127.0.0.1:9/x",
        }))
        .expect("a leg");
        *LEGS.lock().expect("legs") = Some(HashMap::from([(supi.to_string(), leg)]));
        let the_leg = || {
            let held = LEGS.lock().expect("legs");
            let held = held.as_ref().and_then(|legs| legs.get(supi));
            held.expect("the leg").clone()
        };
        assert!(the_leg().monitored.is_empty());
        for _ in 0..2 {
            Box::pin(refresh_leg(supi, the_leg())).await;
        }
        let patches = requests(&seen, "PATCH");
        let of_uris = |(_, body): &(String, Value)| {
            let ops = body.as_array().expect("operations");
            let mut ops = ops.iter();
            ops.find(|op| op["path"] == "/monitoredResourceUris")
                .map(|op| op["value"].clone())
        };
        let uris: Vec<_> = patches.iter().map(of_uris).collect();
        assert_eq!(uris, [Some(json!(leg_resources(supi))), None], "once");
        assert_eq!(the_leg().monitored, leg_resources(supi));
        clear_legs();
    }

    /// #2979: the UDR lost its data. On its notification, sent to the callback of this UDM's
    /// NF profile, the UDM makes its subscription at the UDR again and tells the AMF that
    /// asks for it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn the_udm_restores_after_a_data_loss_at_the_udr_2979() {
        use nextgcore_sbi::callback::Callback;
        use nextgcore_sbi::test_support::restoration_peers::{RestorationPeers, Subscribes};
        use nextgcore_udrd::data_store::deliver_notification;

        let (_udr, udr_base, udr) = programmable_udr(gpsis(1)).await;
        let _locks = setup(&udr_base).await;
        let (_udm, udm_base) = udm_server().await;
        set_notify_base(None);
        let profile = || {
            let http = nextgcore_sbi::types::UriScheme::Http;
            crate::app::build_udm_nf_profile("id", "10.0.0.1", 7777, http)
        };
        let none = profile().get("defaultNotificationSubscriptions").cloned();
        assert_eq!(none, None, "no address, no subscription");
        set_notify_base(Some(udm_base.clone()));
        sdm_subscribe("imsi-001010000002979", "http://127.0.0.1:1/cb").await;
        let made = |udr: &Mutex<UdrState>| udr.lock().expect("udr").made;
        assert_eq!(made(&udr), 1);

        let peers = RestorationPeers::start(&[
            ("AMF", "amf-1", Subscribes::InTheProfile),
            ("SMF", "smf-1", Subscribes::Not),
            ("PCF", "pcf-1", Subscribes::InTheProfile),
        ])
        .await;
        let sbi = nextgcore_sbi::context::global_context();
        sbi.set_nrf_uri(peers.uri.clone()).await;

        let profile = profile();
        let subscription = &profile["defaultNotificationSubscriptions"][0];
        assert_eq!(
            subscription["notificationType"],
            "DATA_RESTORATION_NOTIFICATION"
        );
        let uri = subscription["callbackUri"].as_str().expect("callbackUri");
        assert!(uri.starts_with(&udm_base), "at the address of this UDM");
        let restoration = Callback::NUDR_DATA_RESTORATION;
        let tell = |uri: String, body: Value| async move {
            deliver_notification(restoration, &uri, &body).await
        };

        // Refused, or without a data loss: nothing is done.
        let lost = json!({"supiRanges": [{"start": "001010000000000", "end": "001010000009999"}],
            "lastReplicationTime": "2026-12-26T00:00:00Z", "udrGroupId": "group-1",
            "udmDataToResync": ["UDM_UECM_REGISTRATION"]});
        assert_eq!(tell(format!("{uri}0"), lost.clone()).await, Ok(404));
        assert_eq!(tell(uri.to_string(), json!([])).await, Ok(400));
        let moved = json!({"udrRediscoveryInd": true, "noResynchronizationRequired": true});
        assert_eq!(tell(uri.to_string(), moved).await, Ok(204));
        crate::data_restoration::settled().await;
        assert_eq!(peers.discoveries(), 0);
        assert_eq!(made(&udr), 1);

        let lost_leg = "/nudr-dr/v2/subscription-data/subs-to-notify/77";
        let dropped = lost_leg.to_string();
        {
            // #3984: the first two checks get no good answer, as when the UDR has a new address.
            let mut udr = udr.lock().expect("udr");
            udr.dropped.insert(dropped);
            udr.refused = 2;
        }
        assert_eq!(tell(uri.to_string(), lost.clone()).await, Ok(204));
        crate::data_restoration::settled().await;
        // It is made in a task of its own.
        wait_idle().await;
        assert_eq!(made(&udr), 2, "the lost subscription is made again");
        let told = peers.told();
        assert_eq!(told.len(), 1, "{told:?}");
        assert_eq!(told[0].consumer, "amf-1");
        assert_eq!(told[0].callback, "Nudm_UECM_dataRestorationNotification");
        let mut forwarded = lost;
        let members = forwarded.as_object_mut().expect("object");
        members.remove("udrGroupId");
        let data = members.remove("udmDataToResync").expect("sent");
        members.insert("dataToResync".to_string(), data);
        assert_eq!(told[0].body, forwarded, "what the UDM's type has too");
        // The UDR, and each type of consumer once.
        let types = ["AMF", "AUSF", "NEF", "SMF", "SMSF", "UDR"];
        assert_eq!(peers.discovered(), types);

        // An AMF that does not take it is told three times.
        peers.answers("amf-1", 503);
        assert_eq!(tell(uri.to_string(), json!({})).await, Ok(204));
        crate::data_restoration::settled().await;
        assert_eq!(peers.told().len(), 1 + 3);

        sbi.clear_nrf_uri().await;
        set_notify_base(None);
        clear_legs();
    }

    /// #3984: the consumers are told of the data loss while the UDR does not answer the checks.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn the_consumers_do_not_wait_for_the_checks_at_the_udr_3984() {
        use nextgcore_sbi::test_support::restoration_peers::{RestorationPeers, Subscribes};

        let (_udr, udr_base, udr) = programmable_udr(gpsis(1)).await;
        let _locks = setup(&udr_base).await;
        let (_udm, udm_base) = udm_server().await;
        set_notify_base(Some(udm_base.clone()));
        sdm_subscribe("imsi-001010000039842", "http://127.0.0.1:1/cb").await;
        let peers = RestorationPeers::start(&[("AMF", "amf-1", Subscribes::InTheProfile)]).await;
        let sbi = nextgcore_sbi::context::global_context();
        sbi.set_nrf_uri(peers.uri.clone()).await;
        let http = nextgcore_sbi::types::UriScheme::Http;
        let profile = crate::app::build_udm_nf_profile("id", "10.0.0.1", 7777, http);
        let uri = &profile["defaultNotificationSubscriptions"][0]["callbackUri"];
        let uri = uri.as_str().expect("callbackUri");

        udr.lock().expect("udr").slow = Duration::from_secs(6);
        let lost = json!({"udmDataToResync": ["UDM_UECM_REGISTRATION"]});
        assert_eq!(post(uri, &lost).await, 204);
        for _ in 0..500 {
            if !peers.told().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(peers.told().len(), 1);
        assert_eq!(patches(&udr), 0, "the check has no answer yet");
        crate::data_restoration::settled().await;
        assert_eq!(patches(&udr), 1);

        sbi.clear_nrf_uri().await;
        set_notify_base(None);
        clear_legs();
    }

    /// A UDR that is down after its data loss is asked for longer, a few at a time, by one
    /// check: neither the regular refresh nor another notification adds one. When it is back,
    /// all are checked.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn one_check_at_a_udr_that_is_down_4048() {
        let (_udr, udr_base, udr) = programmable_udr(gpsis(1)).await;
        let _locks = setup(&udr_base).await;
        let (_udm, udm_base) = udm_server().await;
        set_notify_base(Some(udm_base));
        sdm_subscribe("imsi-001010000040461", "http://127.0.0.1:1/cb").await;
        sdm_subscribe("imsi-001010000040462", "http://127.0.0.1:1/cb").await;
        wait_idle().await;
        let http = nextgcore_sbi::types::UriScheme::Http;
        let profile = crate::app::build_udm_nf_profile("id", "10.0.0.1", 7777, http);
        let uri = &profile["defaultNotificationSubscriptions"][0]["callbackUri"];
        let uri = uri.as_str().expect("callbackUri");
        let before = patches(&udr);
        udr.lock().expect("udr").refused = 7;
        assert_eq!(post(uri, &json!({})).await, 204);
        assert!(crate::data_restoration::is_checking());
        regular_refresh().await;
        // Again when three rounds were refused: the fourth one is for both.
        while udr.lock().expect("udr").refused > 1 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(post(uri, &json!({ "resetIds": ["1"] })).await, 204);
        crate::data_restoration::settled().await;
        let asked = patches(&udr) - before - 7;
        assert!((2..=5).contains(&asked), "{asked} after the 7 refused");
        assert_eq!(udr.lock().expect("udr").refused, 0);
        regular_refresh().await;
        assert_eq!(
            patches(&udr) - before,
            7 + asked + 2,
            "the regular one again"
        );
        set_notify_base(None);
        clear_legs();
    }

    /// Notifications that come together make one check, and the regular refresh does not wait
    /// for it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn many_notifications_are_one_check_4048() {
        let (_udr, udr_base, udr) = programmable_udr(gpsis(1)).await;
        let _locks = setup(&udr_base).await;
        let (_udm, udm_base) = udm_server().await;
        set_notify_base(Some(udm_base));
        sdm_subscribe("imsi-001010000040463", "http://127.0.0.1:1/cb").await;
        wait_idle().await;
        let http = nextgcore_sbi::types::UriScheme::Http;
        let profile = crate::app::build_udm_nf_profile("id", "10.0.0.1", 7777, http);
        let uri = &profile["defaultNotificationSubscriptions"][0]["callbackUri"];
        let uri = uri.as_str().expect("callbackUri");
        let before = patches(&udr);
        udr.lock().expect("udr").refused = usize::MAX;
        // No check gets on while the test has this.
        let held = REFRESHES.lock().await;
        for _ in 0..5 {
            assert_eq!(post(uri, &json!({})).await, 204);
        }
        assert!(crate::data_restoration::is_checking());
        let regular = tokio::time::timeout(Duration::from_secs(2), regular_refresh()).await;
        assert!(regular.is_ok(), "it waits for the check");
        drop(held);
        crate::data_restoration::settled().await;
        // One check asks 8 times, and starts anew at most once here.
        let asked = patches(&udr) - before;
        assert!((8..=16).contains(&asked), "{asked}");
        set_notify_base(None);
        clear_legs();
    }
}
