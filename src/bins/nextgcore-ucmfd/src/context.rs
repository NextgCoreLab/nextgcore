//! UCMF dictionary, subscriptions and provisionings (TS 23.501 §5.4.4.1a,
//! TS 29.673, TS 29.675).
//!
//! Pure state and rules, no HTTP: the SBI layer in `main.rs` maps requests onto
//! these calls and these results onto responses. A `Ucmf` is an ordinary value,
//! so every test builds its own and none shares process-wide state.

use crate::racs_id::{RacsId, MAX_RCI};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use nextgcore_core::state_store::{Loaded, StateStore};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// TS 29.673 §6.1.6.3.4 `RacFormat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RacFormat {
    /// TS 38.331 format.
    FiveGs,
    /// TS 36.331 format.
    Eps,
}

impl RacFormat {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "5GS" => Some(Self::FiveGs),
            "EPS" => Some(Self::Eps),
            _ => None,
        }
    }
}

/// TS 23.501 §5.4.4.1a NG-RAN / UCMF mode of operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModeOfOperation {
    /// RAN provides both formats; the UCMF need not transcode.
    A,
    /// RAN provides the TS 38.331 format only.
    B,
}

/// UE radio capability information in each format the UCMF may hold
/// (TS 23.501 §5.4.4.1a: capability and capability-for-paging, NR and E-UTRA).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Capabilities {
    pub cap_5gs: Option<Vec<u8>>,
    pub cap_eps: Option<Vec<u8>>,
    pub paging_5gs: Option<Vec<u8>>,
    pub paging_eps: Option<Vec<u8>>,
}

impl Capabilities {
    fn has_any(&self) -> bool {
        self.cap_5gs.is_some() || self.cap_eps.is_some()
    }

    /// The provided formats agree with `stored`, and at least one was provided.
    fn matches(&self, stored: &Capabilities) -> bool {
        let agrees = |p: &Option<Vec<u8>>, s: &Option<Vec<u8>>| p.is_none() || p == s;
        self.has_any()
            && agrees(&self.cap_5gs, &stored.cap_5gs)
            && agrees(&self.cap_eps, &stored.cap_eps)
    }

    /// [`Self::matches`] for a provisioned entry, which was built from a list
    /// of RAT containers: the containers are compared, not the octets around
    /// them (#3129).
    fn matches_provisioned(&self, stored: &Capabilities) -> bool {
        let agrees =
            |p: &Option<Vec<u8>>, s: &Option<Vec<u8>>, same: fn(&[u8], &[u8]) -> bool| match (p, s)
            {
                (None, _) => true,
                (Some(p), Some(s)) => p == s || same(p, s),
                (Some(_), None) => false,
            };
        self.has_any()
            && agrees(
                &self.cap_5gs,
                &stored.cap_5gs,
                crate::rac::same_containers_5gs,
            )
            && agrees(
                &self.cap_eps,
                &stored.cap_eps,
                crate::rac::same_containers_eps,
            )
    }

    /// A provisioned capability of a state file written before #3129 holds the
    /// container list as the AF sent it. Put it into the form the dictionary
    /// holds and derive the rest. `true` when something changed.
    fn wrap_provisioned_lists(&mut self) -> bool {
        let mut changed = false;
        for (cap, known, wrap) in [
            (
                &mut self.cap_5gs,
                crate::rac::is_5gs as fn(&[u8]) -> bool,
                crate::rac::wrap_list_5gs as fn(&[u8]) -> Result<Vec<u8>, crate::rac::RacError>,
            ),
            (
                &mut self.cap_eps,
                crate::rac::is_eps,
                crate::rac::wrap_list_eps,
            ),
        ] {
            let wrapped = cap
                .as_deref()
                .filter(|c| !known(c))
                .and_then(|c| wrap(c).ok());
            if wrapped.is_some() {
                *cap = wrapped;
                changed = true;
            }
        }
        if changed {
            self.complete();
        }
        changed
    }

    /// Fill what this capability lacks from what it has (TS 23.501 §5.4.4.1a, #585):
    /// the other format by transcoding between TS 38.331 and TS 36.331, then each
    /// format's UE radio capability for paging by deriving it from the full
    /// capability. Never overwrites bytes that were provided, and leaves a part
    /// absent when the bytes cannot be read as the format they claim to be (the
    /// failure is logged; Resolve then reports the format as not stored).
    pub fn complete(&mut self) {
        let log_err = |what: &str, e: crate::rac::RacError| {
            log::warn!("UE radio capability: {what} not derived: {e}");
        };
        if self.cap_eps.is_none() {
            if let Some(nr) = &self.cap_5gs {
                match crate::rac::transcode_5gs_to_eps(nr) {
                    Ok(eps) => self.cap_eps = Some(eps),
                    Err(e) => log_err("EPS format (TS 36.331)", e),
                }
            }
        }
        if self.cap_5gs.is_none() {
            if let Some(eps) = &self.cap_eps {
                match crate::rac::transcode_eps_to_5gs(eps) {
                    Ok(nr) => self.cap_5gs = Some(nr),
                    Err(e) => log_err("5GS format (TS 38.331)", e),
                }
            }
        }
        if self.paging_5gs.is_none() {
            if let Some(nr) = &self.cap_5gs {
                match crate::rac::derive_paging_5gs(nr) {
                    Ok(p) => self.paging_5gs = Some(p),
                    Err(e) => log_err("5GS capability for paging", e),
                }
            }
        }
        if self.paging_eps.is_none() {
            if let Some(eps) = &self.cap_eps {
                match crate::rac::derive_paging_eps(eps) {
                    Ok(p) => self.paging_eps = Some(p),
                    Err(e) => log_err("EPS capability for paging", e),
                }
            }
        }
    }

    /// Fill formats `stored` lacks from `self` (never overwrite stored bytes).
    fn fill_missing_into(&self, stored: &mut Capabilities) {
        for (p, s) in [
            (&self.cap_5gs, &mut stored.cap_5gs),
            (&self.cap_eps, &mut stored.cap_eps),
            (&self.paging_5gs, &mut stored.paging_5gs),
            (&self.paging_eps, &mut stored.paging_eps),
        ] {
            if s.is_none() {
                s.clone_from(p);
            }
        }
    }
}

/// One dictionary entry (TS 29.673 `DicEntryData`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DicEntry {
    pub id: u32,
    /// TS 29.571 `TypeAllocationCode`s associated to the entry. The first is the
    /// one `DicEntryData.typeAllocationCode` reports.
    pub tacs: Vec<String>,
    pub plmn_id: Option<RacsId>,
    pub man_id: Option<RacsId>,
    pub caps: Capabilities,
    /// The Nucmf_Provisioning resource that created this entry, if any.
    pub provisioning_id: Option<String>,
}

/// A Nucmf_UECapabilityManagement subscription (TS 29.673 §5.2.2.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subscription {
    pub id: String,
    pub nf_id: Option<String>,
    pub notification_uri: String,
    pub expires: Option<DateTime<Utc>>,
    /// #1862: the verified NF Instance ID of the consumer that subscribed, the
    /// only one that may unsubscribe (TS 29.673 §5.2.2.5, TS 33.501 §13.4.1).
    /// Never the self-declared `nfId`. `None` when it subscribed with no verified
    /// identity (`dev`) or was restored from a state file written before #1862.
    pub owner: Option<String>,
}

/// Operator policy for Nucmf_Provisioning (#1939, `ucmf.provisioning`).
///
/// Both members default to "no restriction beyond #1916" (the NEF / AF consumer
/// rule and the creator binding), so an unconfigured UCMF behaves as before.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProvisioningPolicy {
    /// #1939 item 5, TS 29.675 §4.1.3.2: an AF provisions directly only as a
    /// TRUSTED AF; an untrusted one goes through the NEF. When `Some`, a caller
    /// whose verified certificate names AF must be one of these NF Instance IDs.
    /// When `None`, an AF that reached this SBI (which production fronts with
    /// mTLS and NRF tokens, so it is inside the operator's domain, TS 23.501
    /// §6.2.10) is taken as trusted.
    pub trusted_afs: Option<Vec<String>>,
    /// #1939 item 3: the TS 23.003 §29.2 Vendor IDs each consumer (NF Instance
    /// ID) may provision manufacturer-assigned IDs under, so a NEF / AF cannot
    /// squat another manufacturer's RACS IDs first-come. Empty: no restriction.
    /// When not empty, a consumer it does not name may provision none.
    pub vendor_ids: BTreeMap<String, Vec<u32>>,
}

impl ProvisioningPolicy {
    /// Whether `consumer` (a verified NF Instance ID, if any) may provision the
    /// manufacturer-assigned RACS ID `racs_key`. A key that is not a valid
    /// manufacturer-assigned ID is not judged here: provisioning reports it.
    pub fn may_provision(&self, consumer: Option<&str>, racs_key: &str) -> bool {
        if self.vendor_ids.is_empty() {
            return true;
        }
        let Ok(RacsId::ManufacturerAssigned { vendor_id, .. }) = RacsId::from_digit_str(racs_key)
        else {
            return true;
        };
        let Some(consumer) = consumer else {
            return false;
        };
        self.vendor_ids
            .iter()
            .find(|(id, _)| id.trim().eq_ignore_ascii_case(consumer.trim()))
            .is_some_and(|(_, vendors)| vendors.contains(&vendor_id))
    }

    /// Whether an AF-typed caller with NF Instance ID `af` is trusted (item 5).
    pub fn trusts_af(&self, af: Option<&str>) -> bool {
        match (&self.trusted_afs, af) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(list), Some(af)) => list
                .iter()
                .any(|t| t.trim().eq_ignore_ascii_case(af.trim())),
        }
    }
}

/// An "Individual UE radio capability provisioning" (TS 29.675 §5.2.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provisioning {
    pub id: String,
    /// Successfully provisioned RACS configurations, keyed by RACS ID, exactly
    /// as the consumer sent them (TS 29.122 `RacsConfiguration`).
    pub configs: Map<String, Value>,
    pub supp_feat: Option<String>,
    /// #1916: the verified NF Instance ID of the NEF / AF that created it, the
    /// only consumer that may read, replace, modify or delete it (TS 29.675
    /// §4.2.3-§4.2.4, TS 33.501 §13.4.1). `None` when it was created with no
    /// verified identity (`dev`) or restored from a state file written before
    /// #1916; such a resource is managed as before.
    pub owner: Option<String>,
}

/// What a PUT or PATCH of a provisioning gives: the resource, the RACS IDs that
/// failed and the notifications to send, or, when none of the new
/// configurations could be provisioned, only the failures.
pub type UpdateOutcome = Result<
    (Provisioning, Vec<(String, &'static str)>, Vec<Notification>),
    Vec<(String, &'static str)>,
>;

/// TS 29.122 Table 5.16.2.2.3-1 `RacsFailureCode`.
pub const RACS_ID_DUPLICATED: &str = "RACS_ID_DUPLICATED";
/// TS 29.122 Table 5.16.2.2.3-1: no room for the data, which itself is in order (#3133).
pub const RACS_RESOURCE_LIMITATION: &str = "RESOURCE_LIMITATION";
pub const RACS_OTHER_REASON: &str = "OTHER_REASON";

/// Resolve failures (TS 29.673 Table 6.1.7.3-1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolveError {
    /// `NO_DICTIONARY_ENTRY_FOUND`.
    NotFound,
    /// `OUT_DATED_VERSION_ID_IN_RAC_ID` (TS 23.501 §5.4.4.1a).
    OutdatedVersionId,
    /// The entry exists but not in the requested format, and the format it has
    /// could not be transcoded to it (#585: the stored bytes are not a valid
    /// TS 36.331 / TS 38.331 capability, or carry no RAT the other format holds).
    FormatNotStored,
}

/// Assign failures (TS 29.673 §5.2.2.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssignError {
    BadTac,
    NoCapability,
    /// Mode A: both formats are required unless the input matches an entry.
    ModeARequiresBothFormats,
    /// The 11-digit RCI space for the current Version ID is used up.
    IdSpaceExhausted,
    /// The dictionary holds [`Limits::max_dic_entries`] entries (#786).
    DictionaryFull,
    /// The ID reservation could not be written to the state file, so no ID is
    /// handed out (#843 review): one handed out above what is on disk could be
    /// issued again after a restart.
    StateNotPersisted,
    /// UEs of this type use manufacturer-assigned IDs (#3132).
    ManufacturerAssigned,
}

/// Subscribe failures (#786).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubscribeError {
    /// [`Limits::max_subscriptions`] subscriptions are active.
    TooManySubscriptions,
    /// This consumer holds [`Limits::max_subscriptions_per_consumer`].
    TooManyForConsumer,
    /// The subscription ID counter is at the top of its range.
    IdSpaceExhausted,
    /// The ID reservation could not be written (#843 review).
    StateNotPersisted,
}

/// A notification to deliver to every active subscriber (TS 29.673 §5.2.2.6).
#[derive(Debug, Clone, PartialEq)]
pub struct Notification {
    pub uris: Vec<String>,
    pub body: Value,
}

/// The default and maximum subscription lifetime this UCMF grants.
pub const MAX_SUBSCRIPTION_LIFETIME_SECS: i64 = 24 * 3600;
/// Up to this much is taken off each granted expiry, varying per subscription,
/// so many subscriptions never expire together (TS 29.673 §5.2.2.4.1).
const EXPIRY_SPREAD_SECS: i64 = 600;

/// The dictionary entries with the indexes every lookup uses (#786): by UE radio
/// capability ID (Resolve, the provisioning duplicate check) and by TAC (Assign).
/// Before #786 each of those scanned every entry while holding the state write
/// lock, so the cost of a request grew with the dictionary.
///
/// Every change goes through [`Dictionary::insert`], [`Dictionary::remove`] or
/// [`Dictionary::set_plmn_id`], which keep the indexes in step with the entries.
#[derive(Default)]
struct Dictionary {
    /// Shared, so a snapshot takes a pointer per entry under the state lock
    /// rather than a copy of every capability (#843 review); a change copies
    /// only the entry it changes, and only while a snapshot still holds it.
    entries: BTreeMap<u32, Arc<DicEntry>>,
    by_racs_id: HashMap<RacsId, u32>,
    by_tac: HashMap<String, Vec<u32>>,
}

impl Dictionary {
    fn len(&self) -> usize {
        self.entries.len()
    }

    fn get(&self, id: u32) -> Option<&DicEntry> {
        self.entries.get(&id).map(|e| &**e)
    }

    fn values(&self) -> impl Iterator<Item = &DicEntry> {
        self.entries.values().map(|e| &**e)
    }

    fn by_racs_id(&self, id: &RacsId) -> Option<&DicEntry> {
        self.by_racs_id
            .get(id)
            .and_then(|e| self.entries.get(e))
            .map(|e| &**e)
    }

    fn with_tac<'a>(&'a self, tac: &str) -> impl Iterator<Item = &'a DicEntry> + 'a {
        self.by_tac
            .get(tac)
            .into_iter()
            .flatten()
            .filter_map(|e| self.entries.get(e).map(|e| &**e))
    }

    fn insert(&mut self, entry: DicEntry) {
        if let Some(old) = self.remove(entry.id) {
            log::warn!("dictionary entry {} replaced", old.id);
        }
        for id in entry.plmn_id.iter().chain(entry.man_id.iter()) {
            self.by_racs_id.insert(*id, entry.id);
        }
        for tac in &entry.tacs {
            let ids = self.by_tac.entry(tac.clone()).or_default();
            if !ids.contains(&entry.id) {
                ids.push(entry.id);
            }
        }
        self.entries.insert(entry.id, Arc::new(entry));
    }

    fn remove(&mut self, id: u32) -> Option<DicEntry> {
        let entry = Arc::unwrap_or_clone(self.entries.remove(&id)?);
        for racs in entry.plmn_id.iter().chain(entry.man_id.iter()) {
            if self.by_racs_id.get(racs) == Some(&id) {
                self.by_racs_id.remove(racs);
            }
        }
        for tac in &entry.tacs {
            if let Some(ids) = self.by_tac.get_mut(tac) {
                ids.retain(|e| *e != id);
                if ids.is_empty() {
                    self.by_tac.remove(tac);
                }
            }
        }
        Some(entry)
    }

    /// Replace (or clear) an entry's PLMN-assigned ID, and its index.
    fn set_plmn_id(&mut self, id: u32, plmn_id: Option<RacsId>) {
        let Some(e) = self.entries.get_mut(&id).map(Arc::make_mut) else {
            return;
        };
        if let Some(old) = e.plmn_id.take() {
            if self.by_racs_id.get(&old) == Some(&id) {
                self.by_racs_id.remove(&old);
            }
        }
        if let Some(new) = plmn_id {
            self.by_racs_id.insert(new, id);
        }
        e.plmn_id = plmn_id;
    }

    /// Every index entry points at an entry that has that key, and every key
    /// of every entry is indexed.
    #[cfg(test)]
    fn assert_consistent(&self) {
        let mut ids = 0;
        let mut tacs = 0;
        for e in self.entries.values().map(|e| &**e) {
            for id in e.plmn_id.iter().chain(e.man_id.iter()) {
                assert_eq!(self.by_racs_id.get(id), Some(&e.id), "{id:?}");
                ids += 1;
            }
            for t in &e.tacs {
                assert!(self.by_tac[t].contains(&e.id), "{t}");
                tacs += 1;
            }
        }
        assert_eq!(self.by_racs_id.len(), ids, "stale ID index entries");
        assert_eq!(
            self.by_tac.values().map(Vec::len).sum::<usize>(),
            tacs,
            "stale TAC index entries"
        );
    }

    /// The entry's capabilities, for changes that touch no indexed field.
    fn caps_mut(&mut self, id: u32) -> Option<&mut Capabilities> {
        self.entries
            .get_mut(&id)
            .map(|e| &mut Arc::make_mut(e).caps)
    }

    /// The entries as shared pointers, for a snapshot (#843 review).
    fn shared(&self) -> Vec<Arc<DicEntry>> {
        self.entries.values().cloned().collect()
    }
}

/// Capacity limits (#786). Assign, Subscribe and Provisioning are open to any
/// SBI peer that the OAuth2 policy admits, and that policy is off by default. So
/// the dictionary and the subscriptions are bounded, and the bound is reached
/// with an error rather than with memory exhaustion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Dictionary entries in total, assigned and provisioned.
    pub max_dic_entries: usize,
    /// Subscriptions in total.
    pub max_subscriptions: usize,
    /// Subscriptions per consumer, identified by `nfId` or else by the
    /// notification URI's authority.
    pub max_subscriptions_per_consumer: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            // Each entry holds the full capability in both formats and both
            // paging forms. A UE-NR-Capability with band combinations runs to
            // tens of kB, so 10 000 entries can be a few hundred MB. That is
            // still well above the number of distinct (TAC, capability) pairs,
            // i.e. device models and software versions, a PLMN sees.
            max_dic_entries: 10_000,
            max_subscriptions: 10_000,
            max_subscriptions_per_consumer: 16,
        }
    }
}

/// What a [`Ucmf::set_manufacturer_tacs`] notification names (TS 29.673
/// `ManAssOpRequestlist`): one of the two in a PLMN (TS 23.501 §5.4.4.1a NOTE 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SwitchForm {
    /// The UE types.
    #[default]
    Tacs,
    /// The PLMN-assigned IDs that UEs of these types have.
    Ids,
}

pub struct Ucmf {
    /// The UE types that use manufacturer-assigned IDs (#3132, TS 23.501
    /// §5.4.4.1a), by type allocation code.
    manufacturer_tacs: BTreeSet<String>,
    switch_form: SwitchForm,
    /// #1939: who may provision what (Nucmf_Provisioning).
    provisioning_policy: ProvisioningPolicy,
    version_id: u8,
    mode: ModeOfOperation,
    next_entry_id: u32,
    next_rci: u64,
    entries: Dictionary,
    limits: Limits,
    subscriptions: BTreeMap<String, Subscription>,
    next_sub_seq: u64,
    provisionings: BTreeMap<String, Provisioning>,
    next_prov_seq: u64,
    persister: Arc<Persister>,
    /// Bumped by every change; orders snapshot writes (#786).
    generation: u64,
    /// Write-behind (#786): changes mark the state dirty and a flusher writes
    /// it, instead of every change rewriting the whole snapshot under the lock.
    write_behind: bool,
    dirty: bool,
    /// In write-behind mode, the counter values the last written snapshot
    /// claims. IDs are handed out only below them, so a crash that loses the
    /// unflushed tail never makes a restarted UCMF hand out an ID again.
    reserved: Counters,
}

/// The four ID counters, as a snapshot stores them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Counters {
    entry_id: u32,
    rci: u64,
    sub_seq: u64,
    prov_seq: u64,
}

/// How many IDs of each kind one synchronous reservation write covers (#786).
const ID_RESERVATION: u64 = 1024;

/// A snapshot's contents copied out of the state (#843 review), serialised by
/// [`SnapshotSource::to_json`] outside the state lock.
#[derive(Debug, Clone)]
pub struct SnapshotSource {
    version_id: u8,
    manufacturer_tacs: BTreeSet<String>,
    counters: Counters,
    entries: Vec<Arc<DicEntry>>,
    subscriptions: Vec<Subscription>,
    provisionings: Vec<Provisioning>,
}

impl SnapshotSource {
    pub fn to_json(&self) -> Value {
        let opt_b64 = |b: &Option<Vec<u8>>| b.as_ref().map(|v| B64.encode(v));
        json!({
            "versionId": self.version_id,
            "manufacturerTacs": self.manufacturer_tacs,
            "nextEntryId": self.counters.entry_id,
            "nextRci": self.counters.rci,
            "nextSubSeq": self.counters.sub_seq,
            "nextProvSeq": self.counters.prov_seq,
            "entries": self.entries.iter().map(|e| json!({
                "id": e.id,
                "tacs": e.tacs,
                "plmnId": e.plmn_id.map(|i| i.to_nucmf()),
                "manId": e.man_id.map(|i| i.to_nucmf()),
                "cap5gs": opt_b64(&e.caps.cap_5gs),
                "capEps": opt_b64(&e.caps.cap_eps),
                "paging5gs": opt_b64(&e.caps.paging_5gs),
                "pagingEps": opt_b64(&e.caps.paging_eps),
                "provisioningId": e.provisioning_id,
            })).collect::<Vec<_>>(),
            "subscriptions": self.subscriptions.iter().map(|s| json!({
                "id": s.id,
                "nfId": s.nf_id,
                "uri": s.notification_uri,
                "expires": s.expires.map(|t| t.to_rfc3339()),
                "owner": s.owner,
            })).collect::<Vec<_>>(),
            "provisionings": self.provisionings.iter().map(|p| json!({
                "id": p.id,
                "configs": p.configs,
                "suppFeat": p.supp_feat,
                "owner": p.owner,
            })).collect::<Vec<_>>(),
        })
    }
}

/// Writes snapshots in generation order (#786).
///
/// Snapshots are taken under the state lock but may be written after it is
/// released, so two writes could land out of order. This writes a snapshot only
/// when it is newer than the last one written.
#[derive(Debug, Default)]
pub struct Persister {
    store: StateStore,
    written: std::sync::Mutex<u64>,
    /// The last write failed. Only the first failure in a row is logged: the
    /// flusher repeats a write until it succeeds (#3131).
    failing: AtomicBool,
}

impl Persister {
    /// Whether to repeat the write of `generation` that failed: not when a newer
    /// one was written since, and not when the file could not be read at the
    /// start, which refuses every write.
    fn is_wanted(&self, generation: u64) -> bool {
        let written = self
            .written
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *written < generation && !self.store.is_poisoned()
    }

    /// Write `doc` unless a newer generation is already on disk. `Err` when the
    /// write failed (#843 review): a caller that needs the write to have happened
    /// (an ID reservation) must not proceed.
    pub fn write(&self, generation: u64, doc: &Value) -> Result<(), String> {
        let mut written = self
            .written
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if generation <= *written {
            return Ok(());
        }
        match self.store.persist(doc) {
            Ok(()) => {
                *written = generation;
                if self.failing.swap(false, Ordering::Relaxed) {
                    log::info!("UCMF state is persisted again");
                }
                Ok(())
            }
            Err(e) => {
                if !self.failing.swap(true, Ordering::Relaxed) {
                    log::error!("UCMF state not persisted: {e}");
                }
                Err(e.to_string())
            }
        }
    }
}

impl Ucmf {
    pub fn new(version_id: u8, mode: ModeOfOperation) -> Self {
        Self {
            provisioning_policy: ProvisioningPolicy::default(),
            manufacturer_tacs: BTreeSet::new(),
            switch_form: SwitchForm::default(),
            version_id,
            mode,
            next_entry_id: 1,
            next_rci: 0,
            entries: Dictionary::default(),
            limits: Limits::default(),
            subscriptions: BTreeMap::new(),
            next_sub_seq: 1,
            provisionings: BTreeMap::new(),
            next_prov_seq: 1,
            persister: Arc::new(Persister::default()),
            generation: 0,
            write_behind: false,
            dirty: false,
            reserved: Counters::default(),
        }
    }

    pub fn version_id(&self) -> u8 {
        self.version_id
    }

    pub fn mode(&self) -> ModeOfOperation {
        self.mode
    }

    /// The highest Dictionary Entry ID allocated so far, 0 when none. IDs are
    /// allocated in increasing order (TS 29.673 §5.2.2.4.1 NOTE).
    pub fn highest_entry_id(&self) -> u32 {
        self.next_entry_id.saturating_sub(1)
    }

    pub fn entry(&self, id: u32) -> Option<&DicEntry> {
        self.entries.get(id)
    }

    /// Set the capacity limits (configuration, #786).
    pub fn set_limits(&mut self, limits: Limits) {
        self.limits = limits;
    }

    /// #1939: who may provision what (from `ucmf.provisioning`).
    pub fn set_provisioning_policy(&mut self, policy: ProvisioningPolicy) {
        self.provisioning_policy = policy;
    }

    pub fn provisioning_policy(&self) -> &ProvisioningPolicy {
        &self.provisioning_policy
    }

    pub fn subscription_count(&self) -> usize {
        self.subscriptions.len()
    }

    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }

    // ---------------------------------------------------------------- Resolve

    /// TS 29.673 §5.2.2.2.1: find the entry for a UE radio capability ID.
    pub fn resolve(
        &self,
        id: &RacsId,
        format: Option<RacFormat>,
    ) -> Result<&DicEntry, ResolveError> {
        if let RacsId::PlmnAssigned { version_id, .. } = id {
            // TS 23.501 §5.4.4.1a: an old Version ID is an error even if an
            // entry with that ID still exists.
            if *version_id != self.version_id {
                return Err(ResolveError::OutdatedVersionId);
            }
        }
        let entry = self.entries.by_racs_id(id).ok_or(ResolveError::NotFound)?;
        Self::check_format(entry, format)?;
        Ok(entry)
    }

    /// TS 29.673 §5.2.2.2.2: an entry by its Dictionary Entry ID.
    pub fn get_entry(&self, id: u32, format: Option<RacFormat>) -> Result<&DicEntry, ResolveError> {
        let entry = self.entries.get(id).ok_or(ResolveError::NotFound)?;
        Self::check_format(entry, format)?;
        Ok(entry)
    }

    fn check_format(entry: &DicEntry, format: Option<RacFormat>) -> Result<(), ResolveError> {
        let stored = match format {
            Some(RacFormat::FiveGs) => entry.caps.cap_5gs.is_some(),
            Some(RacFormat::Eps) => entry.caps.cap_eps.is_some(),
            None => true,
        };
        if stored {
            Ok(())
        } else {
            Err(ResolveError::FormatNotStored)
        }
    }

    // ----------------------------------------------------------------- Assign

    /// TS 29.673 §5.2.2.3 / TS 23.502 §5.2.18.3.2: obtain a PLMN-assigned ID for
    /// a UE's capability. Returns the entry ID, the ID, and the notification to
    /// send when a new entry was created.
    pub fn assign(
        &mut self,
        tac: &str,
        caps: Capabilities,
        now: DateTime<Utc>,
    ) -> Result<(u32, RacsId, Option<Notification>), AssignError> {
        if !is_tac(tac) {
            return Err(AssignError::BadTac);
        }
        if !caps.has_any() {
            return Err(AssignError::NoCapability);
        }
        if self.manufacturer_tacs.contains(tac) {
            return Err(AssignError::ManufacturerAssigned);
        }
        let matched = self
            .entries
            .with_tac(tac)
            .find(|e| {
                if e.provisioning_id.is_some() {
                    caps.matches_provisioned(&e.caps)
                } else {
                    caps.matches(&e.caps)
                }
            })
            .map(|e| (e.id, e.plmn_id));

        if let Some((entry_id, existing)) = matched {
            let current = self.version_id;
            let id = match existing {
                Some(id @ RacsId::PlmnAssigned { version_id, .. }) if version_id == current => id,
                // No PLMN-assigned ID yet (a provisioned manufacturer entry), or
                // one under an old Version ID: assign a current one.
                _ => self.allocate_plmn_id()?,
            };
            self.entries.set_plmn_id(entry_id, Some(id));
            if let Some(stored) = self.entries.caps_mut(entry_id) {
                caps.fill_missing_into(stored);
                stored.complete();
            }
            self.persist();
            return Ok((entry_id, id, None));
        }

        if self.mode == ModeOfOperation::A && !(caps.cap_5gs.is_some() && caps.cap_eps.is_some()) {
            return Err(AssignError::ModeARequiresBothFormats);
        }
        if self.entries.len() >= self.limits.max_dic_entries {
            log::warn!(
                "Assign refused: the dictionary holds the configured maximum of {} entries",
                self.limits.max_dic_entries
            );
            return Err(AssignError::DictionaryFull);
        }
        let entry_id = self.allocate_entry_id()?;
        let id = self.allocate_plmn_id()?;
        let mut caps = caps;
        caps.complete();
        self.entries.insert(DicEntry {
            id: entry_id,
            tacs: vec![tac.to_string()],
            plmn_id: Some(id),
            man_id: None,
            caps,
            provisioning_id: None,
        });
        self.persist();
        Ok((entry_id, id, self.creation_notification(now)))
    }

    fn allocate_plmn_id(&mut self) -> Result<RacsId, AssignError> {
        self.reserve_ids()
            .map_err(|_| AssignError::StateNotPersisted)?;
        if self.next_rci > MAX_RCI {
            return Err(AssignError::IdSpaceExhausted);
        }
        let id = RacsId::plmn_assigned(self.version_id, self.next_rci)
            .map_err(|_| AssignError::IdSpaceExhausted)?;
        self.next_rci += 1;
        Ok(id)
    }

    /// The next Dictionary Entry ID. `StateNotPersisted` when the reservation could
    /// not be written (#843 review), `IdSpaceExhausted` when the counter cannot
    /// advance: handing out its last value again would give two entries one ID.
    fn allocate_entry_id(&mut self) -> Result<u32, AssignError> {
        self.reserve_ids()
            .map_err(|_| AssignError::StateNotPersisted)?;
        let id = self.next_entry_id;
        self.next_entry_id = id.checked_add(1).ok_or(AssignError::IdSpaceExhausted)?;
        Ok(id)
    }

    fn creation_notification(&mut self, now: DateTime<Utc>) -> Option<Notification> {
        self.notification(
            now,
            json!({
                "dicEntryId": self.highest_entry_id(),
                "eventType": "CREATION_OF_DICTIONARY_ENTRY",
            }),
        )
    }

    fn notification(&mut self, now: DateTime<Utc>, body: Value) -> Option<Notification> {
        let uris = self.active_notification_uris(now);
        (!uris.is_empty()).then_some(Notification { uris, body })
    }

    // ------------------------------------------------------------- Version ID

    /// Install a new Version ID (operator configuration). PLMN-assigned IDs
    /// under the old Version ID stop resolving (TS 23.501 §5.4.4.1a). Returns
    /// the `NEW_VERSION_ID_OF_PLMN_ASSIGNED_IDs` notification when it changed.
    pub fn set_version_id(&mut self, version_id: u8, now: DateTime<Utc>) -> Option<Notification> {
        if version_id == self.version_id {
            return None;
        }
        self.version_id = version_id;
        self.persist();
        self.notification(
            now,
            json!({
                "dicEntryId": self.highest_entry_id(),
                "eventType": "NEW_VERSION_ID_OF_PLMN_ASSIGNED_IDs",
                "versionId": version_id,
            }),
        )
    }

    /// Delete every PLMN-assigned ID that is not under the current Version ID,
    /// notifying `DELETION_OF_PLMN_ASSIGNED_IDS` with the complete list.
    /// Entries left with neither ID are removed.
    pub fn purge_outdated_plmn_ids(&mut self, now: DateTime<Utc>) -> Option<Notification> {
        let current = self.version_id;
        let deleted = self.delete_plmn_ids(|e| {
            matches!(e.plmn_id,
                Some(RacsId::PlmnAssigned { version_id, .. }) if version_id != current)
        });
        if deleted.is_empty() {
            return None;
        }
        self.persist();
        self.notification(
            now,
            json!({
                "dicEntryId": self.highest_entry_id(),
                "eventType": "DELETION_OF_PLMN_ASSIGNED_IDS",
                "manAssOpRequestlist": { "plmnAssiUeRadioCapId": deleted },
            }),
        )
    }

    /// Delete the PLMN-assigned IDs of the entries that `which` picks. An entry
    /// left with neither ID is removed. The deleted IDs.
    fn delete_plmn_ids(&mut self, which: impl Fn(&DicEntry) -> bool) -> Vec<String> {
        let picked: Vec<(u32, RacsId, bool)> = self
            .entries
            .values()
            .filter(|e| which(e))
            .filter_map(|e| Some((e.id, e.plmn_id?, e.man_id.is_some())))
            .collect();
        let mut deleted = Vec::with_capacity(picked.len());
        for (entry_id, id, has_man_id) in picked {
            deleted.push(id.to_nucmf());
            if has_man_id {
                self.entries.set_plmn_id(entry_id, None);
            } else {
                self.entries.remove(entry_id);
            }
        }
        deleted
    }

    // ------------------------------------------ Manufacturer-assigned UE types

    /// Install the UE types that use manufacturer-assigned IDs (operator
    /// configuration, TS 23.501 §5.4.4.1a): they get no PLMN-assigned ID any
    /// more, and the ones that they have are deleted. Returns the notification
    /// for the UE types that are new in `tacs`.
    ///
    /// An entry can be for several UE types. The AMF learns of the deletion of its
    /// ID by the ID itself, or by the types when all of them are switched, so in
    /// the form [`SwitchForm::Tacs`] the ID stays until then.
    pub fn set_manufacturer_tacs(
        &mut self,
        tacs: BTreeSet<String>,
        form: SwitchForm,
        now: DateTime<Utc>,
    ) -> Option<Notification> {
        self.switch_form = form;
        let added: Vec<String> = tacs.difference(&self.manufacturer_tacs).cloned().collect();
        let changed = tacs != self.manufacturer_tacs;
        let deleted = self.delete_plmn_ids(|e| match form {
            SwitchForm::Tacs => !e.tacs.is_empty() && e.tacs.iter().all(|t| tacs.contains(t)),
            SwitchForm::Ids => e.tacs.iter().any(|t| tacs.contains(t)),
        });
        self.manufacturer_tacs = tacs;
        if changed || !deleted.is_empty() {
            self.persist();
        }
        let list = match form {
            SwitchForm::Tacs if !added.is_empty() => json!({ "typeAllocationCode": added }),
            SwitchForm::Ids if !deleted.is_empty() => json!({ "plmnAssiUeRadioCapId": deleted }),
            _ => return None,
        };
        let body = self.deletion_body(list);
        self.notification(now, body)
    }

    /// The UE types for a new subscriber: AMF and UCMF have the same list at all
    /// times (TS 23.501 §5.4.4.1a). None when IDs are notified and not types.
    pub fn manufacturer_tacs_for(&self, uri: &str) -> Option<Notification> {
        if self.switch_form != SwitchForm::Tacs || self.manufacturer_tacs.is_empty() {
            return None;
        }
        let list = json!({ "typeAllocationCode": self.manufacturer_tacs });
        Some(Notification {
            uris: vec![uri.to_string()],
            body: self.deletion_body(list),
        })
    }

    fn deletion_body(&self, list: Value) -> Value {
        json!({
            "dicEntryId": self.highest_entry_id(),
            "eventType": "DELETION_OF_PLMN_ASSIGNED_IDS",
            "manAssOpRequestlist": list,
        })
    }

    // ---------------------------------------------------------- Subscriptions

    /// TS 29.673 §5.2.2.4: create a subscription, granting an expiry no later
    /// than both the consumer's hint and this UCMF's maximum lifetime.
    #[cfg(test)]
    pub fn subscribe(
        &mut self,
        nf_id: Option<String>,
        notification_uri: String,
        suggested: Option<DateTime<Utc>>,
        now: DateTime<Utc>,
    ) -> Result<Subscription, SubscribeError> {
        self.subscribe_owned(nf_id, notification_uri, suggested, now, None)
    }

    /// TS 29.673 §5.2.2.4, bound to `owner` (#1862).
    pub fn subscribe_owned(
        &mut self,
        nf_id: Option<String>,
        notification_uri: String,
        suggested: Option<DateTime<Utc>>,
        now: DateTime<Utc>,
        owner: Option<String>,
    ) -> Result<Subscription, SubscribeError> {
        self.purge_expired(now);
        if self.subscriptions.len() >= self.limits.max_subscriptions {
            log::warn!(
                "Subscribe refused: {} subscriptions are active, the configured maximum",
                self.limits.max_subscriptions
            );
            return Err(SubscribeError::TooManySubscriptions);
        }
        // #843 review: the consumer is self-declared by `nfId`, so a cap keyed on it
        // alone is sidestepped by varying it. A subscription counts against both
        // its nfId and its notification URI's authority, and either reaching the
        // cap refuses.
        let by_nf = nf_id.as_deref().map(|id| {
            self.subscriptions
                .values()
                .filter(|s| s.nf_id.as_deref() == Some(id))
                .count()
        });
        let authority = uri_authority(&notification_uri);
        let by_uri = self
            .subscriptions
            .values()
            .filter(|s| uri_authority(&s.notification_uri) == authority)
            .count();
        let consumer = consumer_of(nf_id.as_deref(), &notification_uri);
        let held = by_nf.unwrap_or(0).max(by_uri);
        if held >= self.limits.max_subscriptions_per_consumer {
            log::warn!(
                "Subscribe refused: consumer {consumer} (callback {authority}) holds {held} \
                 subscriptions, the configured maximum"
            );
            return Err(SubscribeError::TooManyForConsumer);
        }
        self.reserve_ids()
            .map_err(|_| SubscribeError::StateNotPersisted)?;
        let seq = self.next_sub_seq;
        // The counter is restored from the state file, so it is not trusted not
        // to be near the top of its range. At the top it refuses rather than
        // hand out an ID again.
        self.next_sub_seq = seq.checked_add(1).ok_or(SubscribeError::IdSpaceExhausted)?;
        // Deterministic per-subscription spread, so consecutive subscriptions
        // never share an expiry. `(seq mod m)·37 mod m` is `seq·37 mod m`
        // without the multiplication overflowing.
        let m = EXPIRY_SPREAD_SECS as u64;
        let spread = ChronoDuration::seconds((((seq % m) * 37) % m) as i64);
        let ceiling = now + ChronoDuration::seconds(MAX_SUBSCRIPTION_LIFETIME_SECS) - spread;
        let expires = match suggested {
            Some(s) if s < ceiling => s,
            _ => ceiling,
        };
        let sub = Subscription {
            // #1862: 128 random bits, so one consumer's ID says nothing about
            // another's. `seq` still drives the expiry spread and the reservation.
            id: crate::owner_binding::unguessable_id(),
            nf_id,
            notification_uri,
            expires: Some(expires),
            owner,
        };
        self.subscriptions.insert(sub.id.clone(), sub.clone());
        self.persist();
        Ok(sub)
    }

    /// TS 29.673 §5.2.2.5. `false` when no such subscription exists.
    pub fn unsubscribe(&mut self, id: &str) -> bool {
        let removed = self.subscriptions.remove(id).is_some();
        if removed {
            self.persist();
        }
        removed
    }

    pub fn subscription(&self, id: &str) -> Option<&Subscription> {
        self.subscriptions.get(id)
    }

    fn purge_expired(&mut self, now: DateTime<Utc>) {
        let before = self.subscriptions.len();
        self.subscriptions
            .retain(|_, s| s.expires.is_none_or(|e| e > now));
        if self.subscriptions.len() != before {
            self.persist();
        }
    }

    fn active_notification_uris(&mut self, now: DateTime<Utc>) -> Vec<String> {
        self.purge_expired(now);
        self.subscriptions
            .values()
            .map(|s| s.notification_uri.clone())
            .collect()
    }

    // ----------------------------------------------------------- Provisioning

    /// TS 29.675 §5.2.2.2: provision manufacturer-assigned dictionary entries.
    /// Returns the new resource (when at least one RACS ID was provisioned),
    /// the per-RACS-ID failure reports, and the creation notification.
    #[cfg(test)]
    pub fn create_provisioning(
        &mut self,
        racs_configs: &Map<String, Value>,
        supp_feat: Option<String>,
        now: DateTime<Utc>,
    ) -> (
        Option<Provisioning>,
        Vec<(String, &'static str)>,
        Option<Notification>,
    ) {
        self.create_provisioning_owned(racs_configs, supp_feat, now, None)
    }

    /// TS 29.675 §5.2.2.2, bound to `owner` (#1916).
    pub fn create_provisioning_owned(
        &mut self,
        racs_configs: &Map<String, Value>,
        supp_feat: Option<String>,
        now: DateTime<Utc>,
        owner: Option<String>,
    ) -> (
        Option<Provisioning>,
        Vec<(String, &'static str)>,
        Option<Notification>,
    ) {
        if self.reserve_ids().is_err() {
            // TS 29.122 RacsFailureCode: nothing is provisioned without an ID that
            // is safe to hand out (#843 review).
            let failed = racs_configs
                .keys()
                .map(|k| (k.clone(), RACS_OTHER_REASON))
                .collect();
            return (None, failed, None);
        }
        let Some(next_prov_seq) = self.next_prov_seq.checked_add(1) else {
            // The counter cannot advance: refuse rather than reuse an ID.
            log::error!("Provisioning refused: the provisioning ID space is used up");
            let failed = racs_configs
                .keys()
                .map(|k| (k.clone(), RACS_RESOURCE_LIMITATION))
                .collect();
            return (None, failed, None);
        };
        let prov_id = self.next_prov_seq.to_string();
        let (ok, failed) = self.provision_entries(&prov_id, racs_configs);
        if ok.is_empty() {
            return (None, failed, None);
        }
        self.next_prov_seq = next_prov_seq;
        let prov = Provisioning {
            id: prov_id,
            configs: ok,
            supp_feat,
            owner,
        };
        self.provisionings.insert(prov.id.clone(), prov.clone());
        self.persist();
        let note = self.creation_notification(now);
        (Some(prov), failed, note)
    }

    pub fn provisioning(&self, id: &str) -> Option<&Provisioning> {
        self.provisionings.get(id)
    }

    /// TS 29.675 §4.2.3.2 (PUT): replace a provisioning's RACS configurations.
    /// `None` when no such resource; `Err(reports)` when nothing in the new
    /// set could be provisioned, in which case the resource is left unchanged.
    ///
    /// A RACS ID whose configuration stays the same keeps its dictionary
    /// entry, and with it the PLMN-assigned ID. One whose new configuration
    /// fails keeps its old one (#3130).
    pub fn replace_provisioning(
        &mut self,
        id: &str,
        racs_configs: &Map<String, Value>,
        supp_feat: Option<String>,
        now: DateTime<Utc>,
    ) -> Option<UpdateOutcome> {
        let current = self.provisionings.get(id)?;
        let mut changes: Vec<(String, Option<Value>)> = current
            .configs
            .keys()
            .filter(|k| !racs_configs.contains_key(*k))
            .map(|k| (k.clone(), None))
            .collect();
        // The removed ones first: they make room in the dictionary.
        changes.extend(
            racs_configs
                .iter()
                .map(|(k, v)| (k.clone(), Some(v.clone()))),
        );
        Some(self.update_provisioning(id, changes, supp_feat, now))
    }

    /// TS 29.675 §4.2.3.2 (PATCH, RFC 7396): only the RACS IDs that
    /// `RacsDataPatch.racsConfigs` names change. `null` removes one, an object
    /// is merged into (or adds) one. Removing the last one leaves the resource
    /// with no RACS ID; its creator adds some again or deletes it.
    pub fn patch_provisioning(
        &mut self,
        id: &str,
        patch: &Map<String, Value>,
        now: DateTime<Utc>,
    ) -> Option<UpdateOutcome> {
        let current = self.provisionings.get(id)?;
        let changes = patch
            .iter()
            .map(|(racs_id, change)| {
                let new = (!change.is_null()).then(|| {
                    let mut base = current
                        .configs
                        .get(racs_id)
                        .cloned()
                        .unwrap_or_else(|| json!({}));
                    // Anything but an object replaces the base and is then
                    // refused as a configuration.
                    merge_patch(&mut base, change);
                    base
                });
                (racs_id.clone(), new)
            })
            .collect();
        let supp_feat = current.supp_feat.clone();
        Some(self.update_provisioning(id, changes, supp_feat, now))
    }

    /// Apply `changes` (a RACS ID and its new configuration, or `None` to
    /// remove it) to provisioning `id`, which exists. When every new
    /// configuration fails, nothing changes at all.
    fn update_provisioning(
        &mut self,
        id: &str,
        changes: Vec<(String, Option<Value>)>,
        supp_feat: Option<String>,
        now: DateTime<Utc>,
    ) -> UpdateOutcome {
        let mut prov = self.provisionings[id].clone();
        let mut removed: Vec<DicEntry> = Vec::new();
        let mut failed = Vec::new();
        let (mut provisioned, mut created) = (0, false);
        for (key, config) in changes {
            let Some(config) = config else {
                prov.configs.remove(&key);
                removed.extend(self.take_entry(id, &key));
                continue;
            };
            if prov.configs.get(&key) == Some(&config) {
                provisioned += 1;
                continue;
            }
            let old = self.take_entry(id, &key);
            match self.provision_entry(id, &key, &config) {
                Ok(()) => {
                    removed.extend(old);
                    prov.configs.insert(key, config);
                    provisioned += 1;
                    created = true;
                }
                Err(code) => {
                    if let Some(old) = old {
                        self.entries.insert(old);
                    }
                    failed.push((key, code));
                }
            }
        }
        if provisioned == 0 && !failed.is_empty() {
            for e in removed {
                self.entries.insert(e);
            }
            return Err(failed);
        }
        prov.supp_feat = supp_feat;
        self.provisionings.insert(prov.id.clone(), prov.clone());
        self.persist();
        // The removed entries are gone, and with them any PLMN-assigned ID an Assign
        // had added to one: those IDs no longer resolve, so subscribers are told
        // before they are told about the new entries (#585).
        let mut notes: Vec<Notification> = self
            .plmn_id_deletion_notification(&removed, now)
            .into_iter()
            .collect();
        if created {
            notes.extend(self.creation_notification(now));
        }
        Ok((prov, failed, notes))
    }

    /// Take the dictionary entry of RACS ID `racs_key` of provisioning `prov_id`
    /// out of the dictionary.
    fn take_entry(&mut self, prov_id: &str, racs_key: &str) -> Option<DicEntry> {
        let man_id = RacsId::from_digit_str(racs_key).ok()?;
        let entry = self.entries.by_racs_id(&man_id)?;
        if entry.provisioning_id.as_deref() != Some(prov_id) {
            return None;
        }
        let entry_id = entry.id;
        self.entries.remove(entry_id)
    }

    /// TS 29.675 §4.2.4: remove the resource and its dictionary entries. `None`
    /// when no such resource; otherwise the notification to send, if any (#585).
    ///
    /// TS 29.673 can only notify the deletion of PLMN-assigned IDs
    /// (`DELETION_OF_PLMN_ASSIGNED_IDS`, Table 6.1.6.3.3-1). A provisioned entry
    /// has one whenever an Assign matched it, and that ID stops resolving with the
    /// entry, so it is notified. For the manufacturer-assigned IDs themselves
    /// TS 29.673 V20.0.0 defines no event type. TS 23.502 §5.2.18.3.5 lists a
    /// "deletion" notification, but the stage 3 has no way to carry one. Inventing
    /// an `eventType` no AMF understands would tell nobody anything, so none is
    /// sent; a subscriber that resolves such an ID gets `404`.
    pub fn delete_provisioning(
        &mut self,
        id: &str,
        now: DateTime<Utc>,
    ) -> Option<Option<Notification>> {
        self.provisionings.remove(id)?;
        let removed = self.take_entries_of(id);
        self.persist();
        Some(self.plmn_id_deletion_notification(&removed, now))
    }

    /// `DELETION_OF_PLMN_ASSIGNED_IDS` for the PLMN-assigned IDs of `removed`, or
    /// `None` when they had none.
    fn plmn_id_deletion_notification(
        &mut self,
        removed: &[DicEntry],
        now: DateTime<Utc>,
    ) -> Option<Notification> {
        let deleted: Vec<String> = removed
            .iter()
            .filter_map(|e| e.plmn_id.map(|i| i.to_nucmf()))
            .collect();
        if deleted.is_empty() {
            return None;
        }
        self.notification(
            now,
            json!({
                "dicEntryId": self.highest_entry_id(),
                "eventType": "DELETION_OF_PLMN_ASSIGNED_IDS",
                "manAssOpRequestlist": { "plmnAssiUeRadioCapId": deleted },
            }),
        )
    }

    fn take_entries_of(&mut self, prov_id: &str) -> Vec<DicEntry> {
        let ids: Vec<u32> = self
            .entries
            .values()
            .filter(|e| e.provisioning_id.as_deref() == Some(prov_id))
            .map(|e| e.id)
            .collect();
        ids.into_iter()
            .filter_map(|i| self.entries.remove(i))
            .collect()
    }

    /// Create one entry per valid RACS configuration.
    fn provision_entries(
        &mut self,
        prov_id: &str,
        racs_configs: &Map<String, Value>,
    ) -> (Map<String, Value>, Vec<(String, &'static str)>) {
        let mut ok = Map::new();
        let mut failed = Vec::new();
        for (racs_key, config) in racs_configs {
            match self.provision_entry(prov_id, racs_key, config) {
                Ok(()) => {
                    ok.insert(racs_key.clone(), config.clone());
                }
                Err(code) => failed.push((racs_key.clone(), code)),
            }
        }
        (ok, failed)
    }

    /// Create the entry of one RACS configuration. A RACS ID already in the
    /// dictionary is `RACS_ID_DUPLICATED` (TS 29.675 §5.2.2.2.2); no room for
    /// one more is `RESOURCE_LIMITATION`; an unusable key or configuration is
    /// `OTHER_REASON`.
    fn provision_entry(
        &mut self,
        prov_id: &str,
        racs_key: &str,
        config: &Value,
    ) -> Result<(), &'static str> {
        let Ok(man_id @ RacsId::ManufacturerAssigned { .. }) = RacsId::from_digit_str(racs_key)
        else {
            return Err(RACS_OTHER_REASON);
        };
        let (tacs, mut caps) = parse_racs_configuration(config).ok_or(RACS_OTHER_REASON)?;
        if self.entries.by_racs_id(&man_id).is_some() {
            return Err(RACS_ID_DUPLICATED);
        }
        if self.entries.len() >= self.limits.max_dic_entries {
            log::warn!(
                "Provisioning of {racs_key} refused: the dictionary holds the configured \
                 maximum of {} entries",
                self.limits.max_dic_entries
            );
            return Err(RACS_RESOURCE_LIMITATION);
        }
        let entry_id = self.allocate_entry_id().map_err(|e| match e {
            AssignError::IdSpaceExhausted => RACS_RESOURCE_LIMITATION,
            _ => RACS_OTHER_REASON,
        })?;
        caps.complete();
        self.entries.insert(DicEntry {
            id: entry_id,
            tacs,
            plmn_id: None,
            man_id: Some(man_id),
            caps,
            provisioning_id: Some(prov_id.to_string()),
        });
        Ok(())
    }

    // ------------------------------------------------------------ Persistence

    /// Back this UCMF with a snapshot file and load it. A configured Version ID
    /// that differs from the stored one is applied by the caller afterwards
    /// with [`Ucmf::set_version_id`], so subscribers are told.
    pub fn attach_store(&mut self, path: Option<PathBuf>) -> Result<bool, String> {
        let mut store = StateStore::new(path);
        let loaded = store.load();
        self.persister = Arc::new(Persister {
            store,
            written: std::sync::Mutex::new(0),
            failing: AtomicBool::new(false),
        });
        match loaded {
            Ok(Loaded::Absent) => Ok(false),
            Ok(Loaded::Snapshot(doc)) => {
                // #1937 (R32 on #1975): a cap applied at restore is written back
                // at once, or every restart would grant another 24 h.
                if self.restore(&doc) {
                    self.persist();
                }
                Ok(true)
            }
            Err(e) => Err(e.to_string()),
        }
    }

    /// Switch to write-behind persistence (#786): changes are written by
    /// [`Ucmf::take_pending_write`]'s caller, not by the change itself.
    pub fn set_write_behind(&mut self, on: bool) {
        self.write_behind = on;
        self.reserved = self.counters();
    }

    fn counters(&self) -> Counters {
        Counters {
            entry_id: self.next_entry_id,
            rci: self.next_rci,
            sub_seq: self.next_sub_seq,
            prov_seq: self.next_prov_seq,
        }
    }

    /// Record a change: written now, or marked for the flusher.
    fn persist(&mut self) {
        self.generation += 1;
        if self.write_behind {
            self.dirty = true;
        } else {
            self.write_now();
        }
    }

    /// Write the snapshot now, under the caller's lock.
    fn write_now(&mut self) {
        self.generation += 1;
        self.dirty = false;
        let doc = self.snapshot();
        // A failed write is logged by the persister and the change stays in memory,
        // for the flusher once there is one; the reservation path below is the one
        // that must not proceed on failure.
        if self.persister.write(self.generation, &doc).is_err() {
            self.write_failed(self.generation);
        }
    }

    /// The write of `generation` failed: the next flush repeats it, with what has
    /// changed since (#3131).
    pub fn write_failed(&mut self, generation: u64) {
        self.dirty |= self.persister.is_wanted(generation);
    }

    /// In write-behind mode, make sure every counter is below what the written
    /// snapshot claims before an ID is handed out: when one reaches its
    /// reservation, reserve [`ID_RESERVATION`] more of each and write that
    /// synchronously. One write per 1024 IDs, and a crash leaves gaps, never
    /// reuse.
    ///
    /// Fail-closed (#843 review): the reservation counts only once it is on disk.
    /// When the write fails, `reserved` stays where it was and the caller refuses
    /// the allocation, so no ID is ever handed out above what a restart resumes
    /// from.
    fn reserve_ids(&mut self) -> Result<(), String> {
        if !self.write_behind {
            return Ok(());
        }
        let c = self.counters();
        let r = self.reserved;
        if c.entry_id < r.entry_id
            && c.rci < r.rci
            && c.sub_seq < r.sub_seq
            && c.prov_seq < r.prov_seq
        {
            return Ok(());
        }
        let step = ID_RESERVATION;
        let previous = self.reserved;
        self.reserved = Counters {
            entry_id: c.entry_id.saturating_add(step as u32),
            rci: c.rci.saturating_add(step),
            sub_seq: c.sub_seq.saturating_add(step),
            prov_seq: c.prov_seq.saturating_add(step),
        };
        self.generation += 1;
        let doc = self.snapshot();
        match self.persister.write(self.generation, &doc) {
            Ok(()) => {
                self.dirty = false;
                Ok(())
            }
            Err(e) => {
                self.reserved = previous;
                // The in-memory changes still need writing.
                self.dirty = true;
                log::error!(
                    "UCMF ID reservation not written ({e}); no ID is handed out until the \
                     state file can be written"
                );
                Err(e)
            }
        }
    }

    /// In write-behind mode, the snapshot to write if anything changed since the
    /// last one, with its generation and the writer to hand it to. Taken under
    /// the state lock; the caller writes it after releasing the lock.
    pub fn take_pending_write(&mut self) -> Option<(Arc<Persister>, u64, SnapshotSource)> {
        if !self.dirty {
            return None;
        }
        self.dirty = false;
        Some((
            self.persister.clone(),
            self.generation,
            self.snapshot_source(),
        ))
    }

    pub fn snapshot(&self) -> Value {
        self.snapshot_source().to_json()
    }

    /// What a snapshot is made of, copied out of the state (#843 review). The
    /// copy is taken under the state lock; the JSON and base64 serialisation of
    /// every capability is done from it after the lock is released.
    fn snapshot_source(&self) -> SnapshotSource {
        SnapshotSource {
            version_id: self.version_id,
            manufacturer_tacs: self.manufacturer_tacs.clone(),
            // In write-behind mode the reservations, so a restart after a crash
            // continues above every ID handed out (#786).
            counters: if self.write_behind {
                self.reserved
            } else {
                self.counters()
            },
            entries: self.entries.shared(),
            subscriptions: self.subscriptions.values().cloned().collect(),
            provisionings: self.provisionings.values().cloned().collect(),
        }
    }

    /// Install the snapshot `doc`. `true` when restoring changed a record
    /// relative to `doc` (a capped ownerless expiry, #1937, or a provisioned
    /// container list put into its dictionary form, #3129), so the caller must
    /// write the state back.
    fn restore(&mut self, doc: &Value) -> bool {
        let mut changed = false;
        let u64_of = |k: &str| doc.get(k).and_then(Value::as_u64);
        if let Some(v) = u64_of("versionId") {
            self.version_id = v as u8;
        }
        self.manufacturer_tacs = doc
            .get("manufacturerTacs")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|t| t.as_str().map(str::to_string))
            .collect();
        if let Some(v) = u64_of("nextEntryId") {
            self.next_entry_id = u32::try_from(v).unwrap_or(u32::MAX);
        }
        if let Some(v) = u64_of("nextRci") {
            self.next_rci = v;
        }
        if let Some(v) = u64_of("nextSubSeq") {
            self.next_sub_seq = v;
        }
        if let Some(v) = u64_of("nextProvSeq") {
            self.next_prov_seq = v;
        }
        let b64 = |v: &Value, k: &str| {
            v.get(k)
                .and_then(Value::as_str)
                .and_then(|s| B64.decode(s).ok())
        };
        let id = |v: &Value, k: &str| {
            v.get(k)
                .and_then(Value::as_str)
                .and_then(|s| RacsId::from_nucmf(s).ok())
        };
        for e in doc
            .get("entries")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(entry_id) = e.get("id").and_then(Value::as_u64) else {
                continue;
            };
            let tacs = e
                .get("tacs")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|t| t.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let mut caps = Capabilities {
                cap_5gs: b64(e, "cap5gs"),
                cap_eps: b64(e, "capEps"),
                paging_5gs: b64(e, "paging5gs"),
                paging_eps: b64(e, "pagingEps"),
            };
            if e.get("provisioningId").is_some_and(Value::is_string) {
                changed |= caps.wrap_provisioned_lists();
            }
            self.entries.insert(DicEntry {
                id: entry_id as u32,
                tacs,
                plmn_id: id(e, "plmnId"),
                man_id: id(e, "manId"),
                caps,
                provisioning_id: e
                    .get("provisioningId")
                    .and_then(Value::as_str)
                    .map(str::to_string),
            });
        }
        for s in doc
            .get("subscriptions")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let (Some(sid), Some(uri)) = (
                s.get("id").and_then(Value::as_str),
                s.get("uri").and_then(Value::as_str),
            ) else {
                continue;
            };
            let owner = s.get("owner").and_then(Value::as_str).map(str::to_string);
            let expires = s
                .get("expires")
                .and_then(Value::as_str)
                .and_then(|t| DateTime::parse_from_rfc3339(t).ok())
                .map(|t| t.with_timezone(&Utc));
            self.subscriptions.insert(
                sid.to_string(),
                Subscription {
                    id: sid.to_string(),
                    nf_id: s.get("nfId").and_then(Value::as_str).map(str::to_string),
                    notification_uri: uri.to_string(),
                    expires: {
                        let capped = restored_expiry(expires, owner.is_none(), Utc::now());
                        changed |= capped != expires;
                        capped
                    },
                    owner,
                },
            );
        }
        for p in doc
            .get("provisionings")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(pid) = p.get("id").and_then(Value::as_str) else {
                continue;
            };
            self.provisionings.insert(
                pid.to_string(),
                Provisioning {
                    id: pid.to_string(),
                    configs: p
                        .get("configs")
                        .and_then(Value::as_object)
                        .cloned()
                        .unwrap_or_default(),
                    supp_feat: p
                        .get("suppFeat")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    owner: p.get("owner").and_then(Value::as_str).map(str::to_string),
                },
            );
        }
        changed
    }
}

/// #1937: the expiry a restored subscription keeps. An ownerless one (written
/// before #1862) is frozen under the production profile, so nobody can
/// unsubscribe it; it must not outlive the UCMF's own maximum either. It is
/// capped at [`MAX_SUBSCRIPTION_LIFETIME_SECS`] from the restart, whatever
/// (or however absent) its stored expiry, after which it lapses and its
/// consumer re-subscribes, bound. An owned subscription keeps its expiry: its
/// owner can still manage it.
fn restored_expiry(
    stored: Option<DateTime<Utc>>,
    ownerless: bool,
    now: DateTime<Utc>,
) -> Option<DateTime<Utc>> {
    if !ownerless {
        return stored;
    }
    let cap = now + ChronoDuration::seconds(MAX_SUBSCRIPTION_LIFETIME_SECS);
    Some(stored.map_or(cap, |t| t.min(cap)))
}

/// The authority (`host[:port]`) of a notification URI.
fn uri_authority(notification_uri: &str) -> &str {
    let rest = notification_uri
        .split_once("://")
        .map_or(notification_uri, |(_, r)| r);
    rest.split('/').next().unwrap_or(rest)
}

/// Who a subscription belongs to, for logging the per-consumer cap (#786): its
/// `nfId` when given, else the authority (`host[:port]`) of its notification URI.
fn consumer_of(nf_id: Option<&str>, notification_uri: &str) -> String {
    match nf_id {
        Some(id) => format!("nf:{id}"),
        None => {
            let rest = notification_uri
                .split_once("://")
                .map_or(notification_uri, |(_, r)| r);
            format!("uri:{}", rest.split('/').next().unwrap_or(rest))
        }
    }
}

/// TS 29.571 `TypeAllocationCode`: `^[0-9]{8}$`.
pub fn is_tac(s: &str) -> bool {
    s.len() == 8 && s.bytes().all(|b| b.is_ascii_digit())
}

/// TS 29.122 `RacsConfiguration`: `imeiTacs` (at least one TAC) and the
/// capability in `racsParamEps` and/or `racsParam5Gs`. Each is a
/// `UE-CapabilityRAT-ContainerList` of TS 36.331 §6.3.6 or TS 38.331 §6.3.3, as a
/// hexadecimal octet string (see the module gaps note in `main.rs`). It is put
/// into the form the dictionary holds, the S1AP or NGAP UE Radio Capability
/// (#3129).
fn parse_racs_configuration(config: &Value) -> Option<(Vec<String>, Capabilities)> {
    let tacs: Vec<String> = config
        .get("imeiTacs")?
        .as_array()?
        .iter()
        .map(|t| t.as_str().filter(|s| is_tac(s)).map(str::to_string))
        .collect::<Option<Vec<_>>>()?;
    if tacs.is_empty() {
        return None;
    }
    type Wrap = fn(&[u8]) -> Result<Vec<u8>, crate::rac::RacError>;
    let param = |member: &str, wrap: Wrap| -> Option<Option<Vec<u8>>> {
        let octets = match config.get(member) {
            None | Some(Value::Null) => return Some(None),
            Some(Value::String(s)) => decode_hex(s)?,
            Some(_) => return None,
        };
        wrap(&octets)
            .map_err(|e| log::debug!("provisioned {member} refused: {e}"))
            .ok()
            .map(Some)
    };
    let caps = Capabilities {
        cap_eps: param("racsParamEps", crate::rac::wrap_list_eps)?,
        cap_5gs: param("racsParam5Gs", crate::rac::wrap_list_5gs)?,
        paging_5gs: None,
        paging_eps: None,
    };
    caps.has_any().then_some((tacs, caps))
}

/// A non-empty, even-length string of ASCII hexadecimal digits as octets, or
/// `None`.
///
/// Works on the bytes, never on `&str` slices: `racsParamEps` / `racsParam5Gs`
/// arrive from any SBI peer, and slicing a `&str` at a byte offset that is not
/// a char boundary panics (#725). Any byte outside `[0-9A-Fa-f]`, which
/// includes every byte of a multi-byte UTF-8 character, is refused.
fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() {
        return None;
    }
    nextgcore_core::conv::hex_decode(s)
}

/// RFC 7396 JSON merge patch.
fn merge_patch(target: &mut Value, patch: &Value) {
    if let Value::Object(p) = patch {
        if !target.is_object() {
            *target = json!({});
        }
        if let Value::Object(t) = target {
            for (k, v) in p {
                if v.is_null() {
                    t.remove(k);
                } else {
                    merge_patch(t.entry(k.clone()).or_insert(Value::Null), v);
                }
            }
        }
    } else {
        *target = patch.clone();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #1862: a subscription's verified owner survives a restart, and one written
    /// before #1862 restores ownerless.
    #[test]
    fn the_subscription_owner_is_persisted_1862() {
        let owner = "aaaaaaaa-1862-4000-8000-00000000000a";
        let now = Utc::now();
        let mut u = Ucmf::new(0x05, ModeOfOperation::B);
        let sub = u
            .subscribe_owned(
                None,
                "http://amf-a/cb".into(),
                None,
                now,
                Some(owner.into()),
            )
            .expect("subscribe");
        let doc = u.snapshot();
        let mut restored = Ucmf::new(0x05, ModeOfOperation::B);
        restored.restore(&doc);
        assert_eq!(
            restored
                .subscription(&sub.id)
                .and_then(|s| s.owner.clone())
                .as_deref(),
            Some(owner)
        );
        let mut old = doc;
        for s in old["subscriptions"].as_array_mut().unwrap() {
            s.as_object_mut().unwrap().remove("owner");
        }
        let mut restored = Ucmf::new(0x05, ModeOfOperation::B);
        restored.restore(&old);
        assert_eq!(restored.subscription(&sub.id).unwrap().owner, None);
    }

    /// R32 on #1975: the cap is written back when it is applied, so a second
    /// restart does not grant another 24 h: the expiry after two restarts is
    /// no later than after the first.
    ///
    /// REVERT-VERIFIED: with `attach_store` not persisting after a capping
    /// restore, the second restart re-caps from its own clock and the expiry
    /// moves later, failing the assertion.
    #[test]
    fn a_capped_expiry_does_not_move_later_on_each_restart_1937() {
        let path = std::env::temp_dir().join(format!(
            "ucmfd-1937-{}-{}.json",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let far = Utc::now() + ChronoDuration::days(30);
        std::fs::write(
            &path,
            serde_json::to_vec(&serde_json::json!({
                "subscriptions": [
                    {"id": "ownerless-far", "uri": "http://amf/cb", "expires": far.to_rfc3339()}
                ]
            }))
            .unwrap(),
        )
        .unwrap();
        let restart = || {
            let mut u = Ucmf::new(0x05, ModeOfOperation::B);
            assert_eq!(u.attach_store(Some(path.clone())), Ok(true));
            u.subscription("ownerless-far").unwrap().expires.unwrap()
        };
        let first = restart();
        assert!(first < far, "capped at the first restart");
        std::thread::sleep(std::time::Duration::from_millis(20));
        let second = restart();
        assert!(
            second <= first,
            "a second restart must not extend it ({first} -> {second})"
        );
        let _ = std::fs::remove_file(&path);
    }

    /// #1937: a restored ownerless subscription lapses within the UCMF's
    /// maximum lifetime of the restart, whether its stored expiry was far away
    /// or absent; an owned one keeps its stored expiry.
    ///
    /// REVERT-VERIFIED: with `restored_expiry` returning `stored` unchanged,
    /// the ownerless 30-day subscription keeps its expiry and the first
    /// assertion fails.
    #[test]
    fn a_restored_ownerless_subscription_lapses_within_the_maximum_1937() {
        let far = Utc::now() + ChronoDuration::days(30);
        let doc = serde_json::json!({
            "subscriptions": [
                {"id": "ownerless-far", "uri": "http://amf/cb", "expires": far.to_rfc3339()},
                {"id": "ownerless-none", "uri": "http://amf/cb"},
                {"id": "owned-far", "uri": "http://amf/cb", "expires": far.to_rfc3339(),
                 "owner": "aaaaaaaa-1937-4000-8000-00000000000a"},
            ]
        });
        let mut u = Ucmf::new(0x05, ModeOfOperation::B);
        let before = Utc::now();
        u.restore(&doc);
        let limit = Utc::now() + ChronoDuration::seconds(MAX_SUBSCRIPTION_LIFETIME_SECS);
        for id in ["ownerless-far", "ownerless-none"] {
            let expires = u.subscription(id).unwrap().expires.expect("an expiry");
            assert!(
                expires <= limit && expires > before,
                "{id}: lapses within the maximum ({expires})"
            );
        }
        let owned = u.subscription("owned-far").unwrap().expires.unwrap();
        assert!(
            (owned - far).num_seconds().abs() <= 1,
            "an owned subscription keeps its stored expiry"
        );
    }

    /// #1916: a provisioning's verified owner survives a restart and a replace,
    /// and one written before #1916 restores ownerless.
    #[test]
    fn the_provisioning_owner_is_persisted_1916() {
        let owner = "aaaaaaaa-1916-4000-8000-00000000000a";
        let mut u = Ucmf::new(0x05, ModeOfOperation::B);
        let (prov, _, _) =
            u.create_provisioning_owned(&racs(MAN, "0a0b"), None, now(), Some(owner.into()));
        let prov = prov.expect("provisioned");
        assert!(matches!(
            u.replace_provisioning(&prov.id, &racs(MAN, "0c"), None, now()),
            Some(Ok(_))
        ));
        let doc = u.snapshot();
        let mut restored = Ucmf::new(0x05, ModeOfOperation::B);
        restored.restore(&doc);
        assert_eq!(
            restored
                .provisioning(&prov.id)
                .and_then(|p| p.owner.as_deref()),
            Some(owner)
        );
        let mut old = doc;
        for p in old["provisionings"].as_array_mut().unwrap() {
            p.as_object_mut().unwrap().remove("owner");
        }
        let mut restored = Ucmf::new(0x05, ModeOfOperation::B);
        restored.restore(&old);
        assert_eq!(restored.provisioning(&prov.id).unwrap().owner, None);
    }

    fn now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-10-21T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    fn caps(nr: &[u8]) -> Capabilities {
        Capabilities {
            cap_5gs: Some(nr.to_vec()),
            ..Default::default()
        }
    }

    #[test]
    fn assign_gives_a_current_version_id_and_the_same_id_for_the_same_input() {
        let mut u = Ucmf::new(0x05, ModeOfOperation::B);
        let (e1, id1, _) = u.assign("35123456", caps(&[1, 2, 3]), now()).unwrap();
        assert_eq!(
            id1,
            RacsId::PlmnAssigned {
                version_id: 0x05,
                rci: 0
            }
        );
        // Same TAC + same capability → the already assigned ID (TS 29.673 §5.2.2.3 2a).
        let (e2, id2, note) = u.assign("35123456", caps(&[1, 2, 3]), now()).unwrap();
        assert_eq!((e2, id2), (e1, id1));
        assert!(note.is_none());
        // A different capability → a new entry and ID.
        let (e3, id3, _) = u.assign("35123456", caps(&[9]), now()).unwrap();
        assert_ne!(e3, e1);
        assert_eq!(
            id3,
            RacsId::PlmnAssigned {
                version_id: 0x05,
                rci: 1
            }
        );
        // The same capability under another TAC is another device model.
        let (e4, _, _) = u.assign("35999999", caps(&[1, 2, 3]), now()).unwrap();
        assert_ne!(e4, e1);
    }

    #[test]
    fn resolve_finds_by_either_id_and_refuses_an_outdated_version_id() {
        let mut u = Ucmf::new(0x05, ModeOfOperation::B);
        let (_, id, _) = u.assign("35123456", caps(&[1, 2, 3]), now()).unwrap();
        assert_eq!(
            u.resolve(&id, Some(RacFormat::FiveGs))
                .unwrap()
                .caps
                .cap_5gs,
            Some(vec![1, 2, 3])
        );
        // Not stored in EPS format, and this UCMF does not transcode.
        assert_eq!(
            u.resolve(&id, Some(RacFormat::Eps)),
            Err(ResolveError::FormatNotStored)
        );
        let unknown = RacsId::plmn_assigned(0x05, 77).unwrap();
        assert_eq!(u.resolve(&unknown, None), Err(ResolveError::NotFound));
        // TS 23.501 §5.4.4.1a: after a Version ID change the old ID is outdated
        // even though its entry still exists, and Assign hands out a new one.
        u.set_version_id(0x06, now());
        assert_eq!(u.resolve(&id, None), Err(ResolveError::OutdatedVersionId));
        let (_, fresh, _) = u.assign("35123456", caps(&[1, 2, 3]), now()).unwrap();
        assert!(matches!(
            fresh,
            RacsId::PlmnAssigned {
                version_id: 0x06,
                ..
            }
        ));
        assert!(u.resolve(&fresh, None).is_ok());
    }

    #[test]
    fn mode_a_requires_both_formats_unless_the_input_matches() {
        let mut u = Ucmf::new(1, ModeOfOperation::A);
        assert_eq!(
            u.assign("35123456", caps(&[1]), now()),
            Err(AssignError::ModeARequiresBothFormats)
        );
        let both = Capabilities {
            cap_5gs: Some(vec![1]),
            cap_eps: Some(vec![2]),
            ..Default::default()
        };
        let (_, id, _) = u.assign("35123456", both, now()).unwrap();
        // One format that matches the stored entry is accepted (§5.2.2.3 2b).
        let (_, again, _) = u.assign("35123456", caps(&[1]), now()).unwrap();
        assert_eq!(again, id);
    }

    #[test]
    fn assign_refuses_a_bad_tac_and_no_capability() {
        let mut u = Ucmf::new(1, ModeOfOperation::B);
        assert_eq!(
            u.assign("3512345", caps(&[1]), now()),
            Err(AssignError::BadTac)
        );
        assert_eq!(
            u.assign("35123456", Capabilities::default(), now()),
            Err(AssignError::NoCapability)
        );
    }

    #[test]
    fn creation_is_notified_to_active_subscribers_with_the_highest_entry_id() {
        let mut u = Ucmf::new(1, ModeOfOperation::B);
        let sub = u
            .subscribe(None, "http://amf/notify".into(), None, now())
            .unwrap();
        assert!(
            sub.expires.unwrap() <= now() + ChronoDuration::seconds(MAX_SUBSCRIPTION_LIFETIME_SECS)
        );
        let (eid, _, note) = u.assign("35123456", caps(&[1]), now()).unwrap();
        let note = note.unwrap();
        assert_eq!(note.uris, ["http://amf/notify"]);
        assert_eq!(note.body["eventType"], "CREATION_OF_DICTIONARY_ENTRY");
        assert_eq!(note.body["dicEntryId"], eid);
        assert!(u.unsubscribe(&sub.id));
        assert!(!u.unsubscribe(&sub.id));
        let (_, _, none) = u.assign("35123456", caps(&[2]), now()).unwrap();
        assert!(none.is_none());
    }

    #[test]
    fn subscription_expiry_honours_the_hint_the_ceiling_and_lapses() {
        let mut u = Ucmf::new(1, ModeOfOperation::B);
        let hint = now() + ChronoDuration::seconds(60);
        assert_eq!(
            u.subscribe(None, "http://a/n".into(), Some(hint), now())
                .unwrap()
                .expires,
            Some(hint)
        );
        let far = now() + ChronoDuration::days(30);
        let a = u
            .subscribe(None, "http://b/n".into(), Some(far), now())
            .unwrap()
            .expires
            .unwrap();
        let b = u
            .subscribe(None, "http://c/n".into(), Some(far), now())
            .unwrap()
            .expires
            .unwrap();
        assert!(a < far && b < far);
        assert_ne!(a, b, "two subscriptions must not share an expiry");
        // After the hinted expiry the first subscriber is no longer notified.
        let later = now() + ChronoDuration::seconds(120);
        let (_, _, note) = u.assign("35123456", caps(&[1]), later).unwrap();
        assert_eq!(note.unwrap().uris.len(), 2);
    }

    #[test]
    fn version_change_and_purge_are_notified() {
        let mut u = Ucmf::new(1, ModeOfOperation::B);
        let (_, old, _) = u.assign("35123456", caps(&[1]), now()).unwrap();
        u.subscribe(None, "http://amf/n".into(), None, now())
            .unwrap();
        let v = u.set_version_id(2, now()).unwrap();
        assert_eq!(v.body["eventType"], "NEW_VERSION_ID_OF_PLMN_ASSIGNED_IDs");
        assert_eq!(v.body["versionId"], 2);
        assert!(u.set_version_id(2, now()).is_none());
        let d = u.purge_outdated_plmn_ids(now()).unwrap();
        assert_eq!(d.body["eventType"], "DELETION_OF_PLMN_ASSIGNED_IDS");
        assert_eq!(
            d.body["manAssOpRequestlist"]["plmnAssiUeRadioCapId"],
            json!([old.to_nucmf()])
        );
        assert_eq!(
            u.entry_count(),
            0,
            "an entry with neither ID left is removed"
        );
    }

    /// One RACS ID with an NR container of the octets `nr_hex`.
    fn racs(key: &str, nr_hex: &str) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert(
            key.into(),
            json!({"imeiTacs": ["35123456"], "racsParam5Gs": nr_list(nr_hex)}),
        );
        m
    }

    const MAN: &str = "000007ed900000000abc";

    #[test]
    fn provisioning_creates_manufacturer_entries_and_reports_duplicates() {
        let mut u = Ucmf::new(1, ModeOfOperation::B);
        let (prov, failed, _) = u.create_provisioning(&racs(MAN, "0a0b"), None, now());
        let prov = prov.unwrap();
        assert!(failed.is_empty());
        let man = RacsId::from_digit_str(MAN).unwrap();
        assert_eq!(
            u.resolve(&man, Some(RacFormat::FiveGs))
                .unwrap()
                .caps
                .cap_5gs,
            Some(nr_cap("0a0b"))
        );
        // The same RACS ID again → RACS_ID_DUPLICATED, and no resource.
        let (none, failed, _) = u.create_provisioning(&racs(MAN, "0c"), None, now());
        assert!(none.is_none());
        assert_eq!(failed, [(MAN.to_string(), RACS_ID_DUPLICATED)]);
        // A key that is not a manufacturer-assigned ID → OTHER_REASON.
        let (_, failed, _) = u.create_provisioning(&racs("10500000000001", "0c"), None, now());
        assert_eq!(failed, [("10500000000001".to_string(), RACS_OTHER_REASON)]);
        // Assign over the provisioned entry adds a PLMN-assigned ID to it.
        let (eid, plmn, _) = u.assign("35123456", caps(&nr_cap("0a0b")), now()).unwrap();
        assert_eq!(u.entry(eid).unwrap().man_id, Some(man));
        assert_eq!(u.entry(eid).unwrap().plmn_id, Some(plmn));
        assert!(u.delete_provisioning(&prov.id, now()).is_some());
        assert!(u.resolve(&man, None).is_err());
        assert!(u.delete_provisioning(&prov.id, now()).is_none());
    }

    #[test]
    fn provisioning_patch_merges_and_null_removes() {
        let mut u = Ucmf::new(1, ModeOfOperation::B);
        let (prov, _, _) = u.create_provisioning(&racs(MAN, "0a"), None, now());
        let pid = prov.unwrap().id;
        let mut patch = Map::new();
        patch.insert(MAN.into(), json!({"racsParam5Gs": nr_list("ff")}));
        let (p, _, _) = u.patch_provisioning(&pid, &patch, now()).unwrap().unwrap();
        assert_eq!(p.configs[MAN]["racsParam5Gs"], nr_list("ff"));
        assert_eq!(p.configs[MAN]["imeiTacs"], json!(["35123456"]));
        let man = RacsId::from_digit_str(MAN).unwrap();
        assert_eq!(
            u.resolve(&man, None).unwrap().caps.cap_5gs,
            Some(nr_cap("ff"))
        );
        // Removing the only RACS ID leaves an empty resource, which its creator
        // can fill again (#3130).
        let mut remove = Map::new();
        remove.insert(MAN.into(), Value::Null);
        let (p, failed, _) = u.patch_provisioning(&pid, &remove, now()).unwrap().unwrap();
        assert!(p.configs.is_empty() && failed.is_empty());
        assert!(u.resolve(&man, None).is_err());
        assert_eq!(u.entry_count(), 0);
        assert!(u
            .patch_provisioning(&pid, &racs(MAN, "0a"), now())
            .unwrap()
            .is_ok());
        assert!(u.resolve(&man, None).is_ok());
        assert!(u.patch_provisioning("nope", &remove, now()).is_none());
    }

    // ----------------------------------------------------------------- #585

    use crate::rac::tests::{cap_5gs, cap_eps, hex, list_of_5gs, list_of_eps, nr_cap, nr_list};

    /// TS 23.501 §5.4.4.1a, Mode of operation B: the AMF sends the TS 38.331 format
    /// only, and the UCMF holds the TS 36.331 format and both paging capabilities.
    #[test]
    fn a_5gs_assign_is_transcoded_to_eps_and_both_paging_capabilities_derived() {
        let mut u = Ucmf::new(1, ModeOfOperation::B);
        let nr = cap_5gs();
        let (_, id, _) = u.assign("35123456", caps(&nr), now()).unwrap();
        let e = u
            .resolve(&id, Some(RacFormat::Eps))
            .expect("an EPS resolve of a 5GS-only assign must succeed: the UCMF transcodes");
        assert_eq!(
            e.caps.cap_5gs.as_deref(),
            Some(&nr[..]),
            "the provided bytes are kept"
        );
        assert_eq!(
            e.caps.cap_eps,
            Some(crate::rac::transcode_5gs_to_eps(&nr).unwrap())
        );
        assert_eq!(
            e.caps.paging_5gs,
            Some(crate::rac::derive_paging_5gs(&nr).unwrap())
        );
        assert!(e.caps.paging_eps.is_some());

        // The same capability again matches the entry (the comparison is on the
        // provided format), so no second ID.
        let (_, again, _) = u.assign("35123456", caps(&nr), now()).unwrap();
        assert_eq!(again, id);
    }

    #[test]
    fn a_paging_capability_the_amf_provided_is_not_replaced() {
        let mut u = Ucmf::new(1, ModeOfOperation::B);
        let mut c = caps(&cap_5gs());
        c.paging_5gs = Some(vec![0x42]);
        let (_, id, _) = u.assign("35123456", c, now()).unwrap();
        assert_eq!(
            u.resolve(&id, None).unwrap().caps.paging_5gs,
            Some(vec![0x42])
        );
    }

    #[test]
    fn an_eps_only_provisioning_resolves_in_5gs_format() {
        let mut u = Ucmf::new(1, ModeOfOperation::B);
        let eps = cap_eps(false);
        let mut m = Map::new();
        m.insert(
            MAN.into(),
            json!({"imeiTacs": ["35123456"], "racsParamEps": hex(&list_of_eps(&eps))}),
        );
        let (prov, failed, _) = u.create_provisioning(&m, None, now());
        assert!(prov.is_some() && failed.is_empty());
        let man = RacsId::from_digit_str(MAN).unwrap();
        let e = u.resolve(&man, Some(RacFormat::FiveGs)).unwrap();
        assert_eq!(
            e.caps.cap_5gs,
            Some(crate::rac::transcode_eps_to_5gs(&eps).unwrap())
        );
        assert!(e.caps.paging_eps.is_some());
    }

    /// TS 29.675 §4.2.4 removes the entries; TS 29.673 notifies what it can express of
    /// that, the PLMN-assigned IDs that went with them.
    #[test]
    fn deleting_a_provisioning_notifies_the_plmn_assigned_ids_it_removed() {
        let mut u = Ucmf::new(1, ModeOfOperation::B);
        u.subscribe(None, "http://amf/n".into(), None, now())
            .unwrap();
        let (prov, _, _) = u.create_provisioning(&racs(MAN, "0a0b"), None, now());
        let pid = prov.unwrap().id;
        // An AMF assigns over the provisioned entry: it now also has a PLMN ID.
        let (_, plmn, _) = u.assign("35123456", caps(&nr_cap("0a0b")), now()).unwrap();

        let note = u
            .delete_provisioning(&pid, now())
            .expect("the provisioning exists")
            .expect("the PLMN-assigned ID went with the entry, so it is notified");
        assert_eq!(note.uris, ["http://amf/n"]);
        assert_eq!(note.body["eventType"], "DELETION_OF_PLMN_ASSIGNED_IDS");
        assert_eq!(
            note.body["manAssOpRequestlist"]["plmnAssiUeRadioCapId"],
            json!([plmn.to_nucmf()])
        );
        assert_eq!(u.resolve(&plmn, None), Err(ResolveError::NotFound));
    }

    #[test]
    fn deleting_a_provisioning_no_one_assigned_over_notifies_nothing() {
        // TS 29.673 has no event for manufacturer-assigned IDs (see
        // `delete_provisioning`), so a subscriber is not sent an invented one.
        let mut u = Ucmf::new(1, ModeOfOperation::B);
        u.subscribe(None, "http://amf/n".into(), None, now())
            .unwrap();
        let (prov, _, _) = u.create_provisioning(&racs(MAN, "0a0b"), None, now());
        assert_eq!(u.delete_provisioning(&prov.unwrap().id, now()), Some(None));
    }

    #[test]
    fn replacing_a_provisioning_notifies_the_deleted_plmn_id_before_the_creation() {
        let mut u = Ucmf::new(1, ModeOfOperation::B);
        u.subscribe(None, "http://amf/n".into(), None, now())
            .unwrap();
        let (prov, _, _) = u.create_provisioning(&racs(MAN, "0a0b"), None, now());
        let pid = prov.unwrap().id;
        let (_, plmn, _) = u.assign("35123456", caps(&nr_cap("0a0b")), now()).unwrap();
        let (_, _, notes) = u
            .replace_provisioning(&pid, &racs(MAN, "0c"), None, now())
            .unwrap()
            .unwrap();
        let events: Vec<&str> = notes
            .iter()
            .map(|n| n.body["eventType"].as_str().unwrap())
            .collect();
        assert_eq!(
            events,
            [
                "DELETION_OF_PLMN_ASSIGNED_IDS",
                "CREATION_OF_DICTIONARY_ENTRY"
            ]
        );
        assert_eq!(
            notes[0].body["manAssOpRequestlist"]["plmnAssiUeRadioCapId"],
            json!([plmn.to_nucmf()])
        );
    }

    // ----------------------------------------------------------------- #725

    /// `"aéa"` is four bytes, so it passed the even-length check and then
    /// panicked slicing `s[0..2]` across the `é`. Each of these lands a
    /// multi-byte character on an even byte offset, or is otherwise not hex.
    #[test]
    fn a_racs_param_that_is_not_ascii_hex_is_other_reason_not_a_panic() {
        for bad in [
            "aéa", "éé", "0é0", "€0", "0g", " 0a", "0a ", "+1", "0x0a", "a", "",
        ] {
            for member in ["racsParam5Gs", "racsParamEps"] {
                let mut u = Ucmf::new(1, ModeOfOperation::B);
                let mut m = Map::new();
                m.insert(MAN.into(), json!({"imeiTacs": ["35123456"], member: bad}));
                let (prov, failed, _) = u.create_provisioning(&m, None, now());
                assert!(prov.is_none(), "{member}={bad:?} must not provision");
                assert_eq!(
                    failed,
                    [(MAN.to_string(), RACS_OTHER_REASON)],
                    "{member}={bad:?}"
                );
                assert_eq!(u.entry_count(), 0);
            }
        }
    }

    #[test]
    fn decode_hex_takes_either_case_and_refuses_odd_or_empty() {
        assert_eq!(decode_hex("00aAfF19"), Some(vec![0x00, 0xAA, 0xFF, 0x19]));
        assert_eq!(decode_hex("abc"), None);
        assert_eq!(decode_hex(""), None);
    }

    /// The provisioning and subscription counters are restored from the state
    /// file. At the top of their range they used to overflow (`+= 1`, and
    /// `seq * 37` in the expiry spread), which panics under the state lock.
    #[test]
    fn counters_at_the_top_of_their_range_do_not_overflow() {
        let mut u = Ucmf::new(1, ModeOfOperation::B);
        u.restore(&json!({"nextSubSeq": u64::MAX - 1, "nextProvSeq": u64::MAX - 1}));
        let a = u
            .subscribe(None, "http://amf/n".into(), None, now())
            .unwrap();
        // #1862: the id is random; the counter still drives the expiry spread and
        // the reservation, and still refuses at its top.
        assert_eq!(a.id.len(), 32, "{}", a.id);
        let ceiling = now() + ChronoDuration::seconds(MAX_SUBSCRIPTION_LIFETIME_SECS);
        assert!(a.expires.unwrap() <= ceiling);
        // At the top the counter refuses rather than hand out an ID again.
        assert_eq!(
            u.subscribe(None, "http://amf/m".into(), None, now()),
            Err(SubscribeError::IdSpaceExhausted)
        );
        let (prov, _, _) = u.create_provisioning(&racs(MAN, "0a"), None, now());
        assert_eq!(prov.unwrap().id, (u64::MAX - 1).to_string());
        let other = "000007ed900000000abd";
        let (prov, failed, _) = u.create_provisioning(&racs(other, "0b"), None, now());
        assert!(prov.is_none());
        assert_eq!(failed, [(other.to_string(), RACS_RESOURCE_LIMITATION)]);
    }

    /// The Dictionary Entry ID counter refuses at u32::MAX instead of
    /// saturating into a reused ID (#725 review).
    #[test]
    fn the_entry_id_counter_refuses_at_its_top() {
        let mut u = Ucmf::new(1, ModeOfOperation::B);
        u.restore(&json!({"nextEntryId": u64::from(u32::MAX) - 1}));
        let (e, _, _) = u.assign("35123456", caps(&[1]), now()).unwrap();
        assert_eq!(e, u32::MAX - 1);
        assert_eq!(
            u.assign("35123456", caps(&[2]), now()),
            Err(AssignError::IdSpaceExhausted)
        );
        let (prov, failed, _) = u.create_provisioning(&racs(MAN, "0a"), None, now());
        assert!(prov.is_none());
        assert_eq!(failed, [(MAN.to_string(), RACS_RESOURCE_LIMITATION)]);
        // An out-of-range stored value is clamped, not truncated to a low ID.
        let mut v = Ucmf::new(1, ModeOfOperation::B);
        v.restore(&json!({"nextEntryId": u64::from(u32::MAX) + 5}));
        assert_eq!(
            v.assign("35123456", caps(&[1]), now()),
            Err(AssignError::IdSpaceExhausted)
        );
    }

    mod fuzz {
        use super::*;
        use proptest::prelude::*;

        /// The reference: what a hex octet string is, written the obvious way.
        fn reference(s: &str) -> Option<Vec<u8>> {
            let ok = !s.is_empty()
                && s.len().is_multiple_of(2)
                && s.chars().all(|c| c.is_ascii_hexdigit());
            ok.then(|| {
                (0..s.len() / 2)
                    .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
                    .collect()
            })
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(2000))]

            /// Any string at all, multi-byte characters included.
            #[test]
            fn decode_hex_never_panics_and_agrees_with_the_reference(s in any::<String>()) {
                prop_assert_eq!(decode_hex(&s), reference(&s));
            }

            /// Strings drawn mostly from hex digits, with the odd non-ASCII
            /// character, so the even-length, mostly-valid cases are reached.
            #[test]
            fn near_hex_strings_agree_with_the_reference(s in "[0-9a-fA-Fé€ g]{0,24}") {
                prop_assert_eq!(decode_hex(&s), reference(&s));
            }

            #[test]
            fn hex_of_any_octets_round_trips(b in proptest::collection::vec(any::<u8>(), 1..64)) {
                prop_assert_eq!(decode_hex(&hex(&b)), Some(b.clone()));
                prop_assert_eq!(decode_hex(&hex(&b).to_uppercase()), Some(b));
            }

            /// Whole `RacsConfiguration`s from arbitrary JSON-ish members.
            #[test]
            fn any_racs_configuration_is_provisioned_or_refused(
                key in "[0-9a-f]{0,22}|.{0,22}",
                tac in "[0-9]{8}|.{0,10}",
                p5 in proptest::option::of(any::<String>()),
                peps in proptest::option::of("[0-9a-f]{0,40}|.{0,40}"),
            ) {
                let mut u = Ucmf::new(1, ModeOfOperation::B);
                let mut cfg = json!({"imeiTacs": [tac]});
                if let Some(p) = p5 { cfg["racsParam5Gs"] = json!(p); }
                if let Some(p) = peps { cfg["racsParamEps"] = json!(p); }
                let mut m = Map::new();
                m.insert(key.clone(), cfg);
                let (prov, failed, _) = u.create_provisioning(&m, None, now());
                prop_assert!(prov.is_some() == failed.is_empty());
                prop_assert_eq!(u.entry_count(), usize::from(prov.is_some()));
            }
        }
    }

    #[test]
    fn state_survives_a_restart() {
        let dir = std::env::temp_dir().join(format!("ucmf-state-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("ucmf.json");
        let _ = std::fs::remove_file(&path);
        let (id, sub_id) = {
            let mut u = Ucmf::new(3, ModeOfOperation::B);
            assert_eq!(u.attach_store(Some(path.clone())), Ok(false));
            let (_, id, _) = u.assign("35123456", caps(&[7, 7]), now()).unwrap();
            let sub = u
                .subscribe(Some("nf-1".into()), "http://amf/n".into(), None, now())
                .unwrap();
            u.create_provisioning(&racs(MAN, "0a"), None, now());
            (id, sub.id)
        };
        let mut u = Ucmf::new(0, ModeOfOperation::B);
        assert_eq!(u.attach_store(Some(path.clone())), Ok(true));
        assert_eq!(u.version_id(), 3);
        assert_eq!(u.resolve(&id, None).unwrap().caps.cap_5gs, Some(vec![7, 7]));
        assert_eq!(
            u.subscription(&sub_id).unwrap().nf_id.as_deref(),
            Some("nf-1")
        );
        assert!(u
            .resolve(&RacsId::from_digit_str(MAN).unwrap(), None)
            .is_ok());
        // A new ID after restart does not reuse an RCI.
        let (_, next, _) = u.assign("35123456", caps(&[8]), now()).unwrap();
        assert_eq!(
            next,
            RacsId::PlmnAssigned {
                version_id: 3,
                rci: 1
            }
        );
        // A corrupt file is refused and not overwritten.
        std::fs::write(&path, "{not json").unwrap();
        let mut bad = Ucmf::new(3, ModeOfOperation::B);
        assert!(bad.attach_store(Some(path.clone())).is_err());
        let _ = bad.assign("35123456", caps(&[1]), now());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{not json");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ----------------------------------------------------------------- #786

    fn limited(max_dic_entries: usize, max_subscriptions: usize, per_consumer: usize) -> Ucmf {
        let mut u = Ucmf::new(1, ModeOfOperation::B);
        u.set_limits(Limits {
            max_dic_entries,
            max_subscriptions,
            max_subscriptions_per_consumer: per_consumer,
        });
        u
    }

    /// #843 review MINOR 4: the nfId is self-declared, so varying it must not
    /// sidestep the per-consumer cap: one callback authority is one consumer.
    #[test]
    fn varying_the_nf_id_does_not_sidestep_the_per_consumer_cap() {
        let mut u = limited(10, 10, 2);
        for i in 0..2 {
            u.subscribe(Some(format!("nf-{i}")), "http://a:80/n".into(), None, now())
                .unwrap();
        }
        assert_eq!(
            u.subscribe(
                Some("nf-new".into()),
                "http://a:80/other".into(),
                None,
                now()
            )
            .map(|s| s.id),
            Err(SubscribeError::TooManyForConsumer)
        );
        // One nfId across callback hosts is still one consumer.
        let mut u = limited(10, 10, 2);
        for host in ["b", "c"] {
            u.subscribe(Some("nf-x".into()), format!("http://{host}/n"), None, now())
                .unwrap();
        }
        assert_eq!(
            u.subscribe(Some("nf-x".into()), "http://d/n".into(), None, now())
                .map(|s| s.id),
            Err(SubscribeError::TooManyForConsumer)
        );
        // Another consumer is unaffected.
        assert!(u
            .subscribe(Some("nf-y".into()), "http://e/n".into(), None, now())
            .is_ok());
    }

    #[test]
    fn the_dictionary_is_capped_and_a_matching_assign_still_works() {
        let mut u = limited(2, 10, 10);
        let (_, first, _) = u.assign("35123456", caps(&[1]), now()).unwrap();
        u.assign("35123456", caps(&[2]), now()).unwrap();
        assert_eq!(
            u.assign("35123456", caps(&[3]), now()),
            Err(AssignError::DictionaryFull)
        );
        // An Assign that matches an entry creates nothing, so it is not refused.
        assert_eq!(u.assign("35123456", caps(&[1]), now()).unwrap().1, first);
        // Provisioning counts against the same cap.
        let (prov, failed, _) = u.create_provisioning(&racs(MAN, "0a"), None, now());
        assert!(prov.is_none());
        assert_eq!(failed, [(MAN.to_string(), RACS_RESOURCE_LIMITATION)]);
        assert_eq!(u.entry_count(), 2);
    }

    /// #3133: of several RACS IDs, those that do not fit are named, with the reason.
    #[test]
    fn provisioning_over_the_limit_names_the_ids_that_did_not_fit() {
        let mut u = limited(1, 10, 10);
        let mut both = racs(MAN, "0a");
        both.extend(racs("000007ed900000000abd", "0b"));
        let (prov, failed, _) = u.create_provisioning(&both, None, now());
        assert_eq!(prov.unwrap().configs.len(), 1);
        assert_eq!(failed.len(), 1);
        assert_eq!(failed[0].1, "RESOURCE_LIMITATION");
        assert_eq!(u.entry_count(), 1);
    }

    // ---------------------------------------------------------------- #3132

    const TAC_A: &str = "35123456";
    const TAC_B: &str = "35999999";

    fn tacs(list: &[&str]) -> BTreeSet<String> {
        list.iter().map(|t| t.to_string()).collect()
    }

    fn subscribed() -> Ucmf {
        let mut u = Ucmf::new(1, ModeOfOperation::B);
        u.subscribe(None, "http://amf/n".into(), None, now())
            .unwrap();
        u
    }

    #[test]
    fn a_switched_ue_type_is_notified_and_gets_no_plmn_assigned_id() {
        let mut u = subscribed();
        u.assign(TAC_A, caps(&[1]), now()).unwrap();
        let (_, kept, _) = u.assign(TAC_B, caps(&[2]), now()).unwrap();
        let n = u
            .set_manufacturer_tacs(tacs(&[TAC_A]), SwitchForm::Tacs, now())
            .unwrap();
        assert_eq!(n.uris, ["http://amf/n"]);
        assert_eq!(n.body["eventType"], "DELETION_OF_PLMN_ASSIGNED_IDS");
        assert_eq!(
            n.body["manAssOpRequestlist"],
            json!({ "typeAllocationCode": [TAC_A] })
        );
        assert_eq!(u.entry_count(), 1, "the entry of the other type stays");
        // Neither an old nor a new capability gets this type an ID.
        for c in [1, 2, 3] {
            assert_eq!(
                u.assign(TAC_A, caps(&[c]), now()),
                Err(AssignError::ManufacturerAssigned)
            );
        }
        assert_eq!(u.assign(TAC_B, caps(&[2]), now()).unwrap().1, kept);
        // The same list again says nothing, one more type says only that one.
        assert!(u
            .set_manufacturer_tacs(tacs(&[TAC_A]), SwitchForm::Tacs, now())
            .is_none());
        let n = u
            .set_manufacturer_tacs(tacs(&[TAC_A, TAC_B]), SwitchForm::Tacs, now())
            .unwrap();
        assert_eq!(
            n.body["manAssOpRequestlist"],
            json!({ "typeAllocationCode": [TAC_B] })
        );
        assert_eq!(u.entry_count(), 0);
        // A type that is no longer in the list gets IDs again.
        u.set_manufacturer_tacs(tacs(&[TAC_B]), SwitchForm::Tacs, now());
        assert!(u.assign(TAC_A, caps(&[1]), now()).is_ok());
    }

    #[test]
    fn a_switch_can_be_notified_by_the_deleted_ids() {
        let mut u = subscribed();
        let (_, id, _) = u.assign(TAC_A, caps(&[1]), now()).unwrap();
        u.assign(TAC_B, caps(&[2]), now()).unwrap();
        let n = u
            .set_manufacturer_tacs(tacs(&[TAC_A]), SwitchForm::Ids, now())
            .unwrap();
        assert_eq!(
            n.body["manAssOpRequestlist"],
            json!({ "plmnAssiUeRadioCapId": [id.to_nucmf()] })
        );
        assert_eq!(u.entry_count(), 1);
        // The deleted ID is not given to another UE type (§5.4.4.1a).
        assert_ne!(u.assign(TAC_B, caps(&[1]), now()).unwrap().1, id);
        assert!(u.manufacturer_tacs_for("http://amf2/n").is_none());
    }

    /// An ID that UEs of two types have goes with the second type when types are
    /// notified, and at once when IDs are.
    #[test]
    fn an_id_of_two_ue_types_is_deleted_when_the_amf_learns_of_it() {
        for (form, left) in [(SwitchForm::Tacs, 1), (SwitchForm::Ids, 0)] {
            let mut u = subscribed();
            u.entries.insert(DicEntry {
                id: 1,
                tacs: vec![TAC_A.into(), TAC_B.into()],
                plmn_id: Some(RacsId::plmn_assigned(1, 0).unwrap()),
                man_id: None,
                caps: caps(&[1]),
                provisioning_id: None,
            });
            u.set_manufacturer_tacs(tacs(&[TAC_A]), form, now());
            assert_eq!(u.entry_count(), left, "{form:?}");
            u.set_manufacturer_tacs(tacs(&[TAC_A, TAC_B]), form, now());
            assert_eq!(u.entry_count(), 0, "{form:?}");
        }
    }

    #[test]
    fn a_restart_does_not_notify_the_same_switch_again() {
        let dir = std::env::temp_dir().join(format!("ucmf-switch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ucmf.json");
        let mut u = Ucmf::new(1, ModeOfOperation::B);
        u.attach_store(Some(path.clone())).unwrap();
        u.subscribe(None, "http://amf/n".into(), None, now())
            .unwrap();
        assert!(u
            .set_manufacturer_tacs(tacs(&[TAC_A]), SwitchForm::Tacs, now())
            .is_some());
        let mut u = Ucmf::new(1, ModeOfOperation::B);
        assert_eq!(u.attach_store(Some(path)), Ok(true));
        assert!(u
            .set_manufacturer_tacs(tacs(&[TAC_A]), SwitchForm::Tacs, now())
            .is_none());
        assert_eq!(
            u.assign(TAC_A, caps(&[1]), now()),
            Err(AssignError::ManufacturerAssigned)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn subscriptions_are_capped_in_total_and_per_consumer() {
        let mut u = limited(10, 3, 2);
        u.subscribe(Some("amf-1".into()), "http://a/1".into(), None, now())
            .unwrap();
        u.subscribe(Some("amf-1".into()), "http://b/1".into(), None, now())
            .unwrap();
        assert_eq!(
            u.subscribe(Some("amf-1".into()), "http://c/1".into(), None, now()),
            Err(SubscribeError::TooManyForConsumer),
            "the nfId is the consumer"
        );
        // Without an nfId the consumer is the notification URI's authority.
        u.subscribe(None, "http://amf2:80/x".into(), None, now())
            .unwrap();
        assert_eq!(
            u.subscribe(None, "http://amf3/x".into(), None, now()),
            Err(SubscribeError::TooManySubscriptions)
        );
        let mut v = limited(10, 10, 1);
        v.subscribe(None, "http://amf2:80/x".into(), None, now())
            .unwrap();
        assert_eq!(
            v.subscribe(None, "http://amf2:80/y".into(), None, now()),
            Err(SubscribeError::TooManyForConsumer)
        );
        // An expired subscription no longer counts.
        let mut w = limited(10, 1, 1);
        let soon = now() + ChronoDuration::seconds(1);
        w.subscribe(None, "http://a/n".into(), Some(soon), now())
            .unwrap();
        let later = now() + ChronoDuration::seconds(5);
        assert!(w.subscribe(None, "http://a/n".into(), None, later).is_ok());
    }

    /// Write-behind (#786): a change marks the state dirty instead of rewriting
    /// the snapshot, and the flusher's write carries it.
    #[test]
    fn write_behind_defers_the_snapshot_to_the_flusher() {
        let dir = std::env::temp_dir().join(format!("ucmf-wb-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("ucmf.json");
        let _ = std::fs::remove_file(&path);
        let mut u = Ucmf::new(3, ModeOfOperation::B);
        u.attach_store(Some(path.clone())).unwrap();
        u.set_write_behind(true);
        // The first ID reserves, so that one write is synchronous.
        let (_, id, _) = u.assign("35123456", caps(&[7]), now()).unwrap();
        let reserved = std::fs::read_to_string(&path).unwrap();
        u.assign("35123456", caps(&[8]), now()).unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            reserved,
            "the second Assign did not rewrite the snapshot"
        );
        let (persister, generation, doc) = u.take_pending_write().expect("dirty");
        assert!(u.take_pending_write().is_none(), "taken once");
        persister.write(generation, &doc.to_json()).unwrap();
        let mut back = Ucmf::new(0, ModeOfOperation::B);
        assert_eq!(back.attach_store(Some(path.clone())), Ok(true));
        assert_eq!(back.entry_count(), 2);
        assert!(back.resolve(&id, None).is_ok());
        // An older snapshot written late does not overwrite a newer one.
        persister
            .write(generation - 1, &json!({"versionId": 9}))
            .unwrap();
        let on_disk: Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(on_disk["versionId"], 3, "the newer snapshot stays");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A crash loses the unflushed tail, but a restarted UCMF never hands out an
    /// ID it handed out before: the written snapshot claims the reservation.
    /// #843 review MINOR 1: the snapshot taken under the lock shares the entries
    /// (a pointer each, no capability copied), and a change made after it was
    /// taken copies only the entry it changes, so the snapshot still says what the
    /// state was when it was taken.
    #[test]
    fn the_snapshot_shares_entries_and_a_later_change_does_not_reach_it() {
        let mut u = Ucmf::new(3, ModeOfOperation::B);
        u.set_write_behind(true);
        let (entry, _, _) = u.assign("35123456", caps(&[1]), now()).unwrap();
        let (_, _, source) = u.take_pending_write().expect("dirty");
        assert!(
            Arc::ptr_eq(&source.entries[0], u.entries.entries.get(&entry).unwrap()),
            "shared, not copied"
        );
        let before = source.to_json();
        u.entries.set_plmn_id(entry, None);
        assert!(!Arc::ptr_eq(
            &source.entries[0],
            u.entries.entries.get(&entry).unwrap()
        ));
        assert_eq!(source.to_json(), before, "the snapshot is what it was");
        assert!(u.entries.get(entry).unwrap().plmn_id.is_none());
    }

    #[test]
    fn a_crash_before_the_flush_never_reissues_an_id() {
        let dir = std::env::temp_dir().join(format!("ucmf-crash-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("ucmf.json");
        let _ = std::fs::remove_file(&path);
        let mut handed_out = Vec::new();
        {
            let mut u = Ucmf::new(3, ModeOfOperation::B);
            u.attach_store(Some(path.clone())).unwrap();
            u.set_write_behind(true);
            for i in 0..5u8 {
                handed_out.push(u.assign("35123456", caps(&[i]), now()).unwrap().1);
            }
            u.subscribe(None, "http://a/n".into(), None, now()).unwrap();
            // Dropped without a flush: the crash.
        }
        let mut u = Ucmf::new(3, ModeOfOperation::B);
        u.attach_store(Some(path.clone())).unwrap();
        u.set_write_behind(true);
        let (entry, next, _) = u.assign("35123456", caps(&[99]), now()).unwrap();
        assert!(
            !handed_out.contains(&next),
            "{next:?} was handed out before the crash"
        );
        assert!(entry > 5);
        let sub = u.subscribe(None, "http://a/n".into(), None, now()).unwrap();
        assert_ne!(sub.id, "1");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #843 review MAJOR: when the reservation cannot be written, no ID is handed
    /// out. Before, `reserved` advanced anyway, IDs were issued above what was on
    /// disk, and after a crash RCI 0 was issued again. The store is made
    /// unwritable by putting a FILE where its directory was (ENOTDIR), which
    /// fails for root too, unlike a read-only mode.
    #[test]
    fn an_unwritable_reservation_hands_out_no_id() {
        let dir = std::env::temp_dir().join(format!("ucmf-ro-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_file(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ucmf.json");
        let mut handed_out = Vec::new();
        {
            let mut u = Ucmf::new(3, ModeOfOperation::B);
            u.attach_store(Some(path.clone())).unwrap();
            u.set_write_behind(true);
            // Sabotage: the state directory becomes a file.
            std::fs::remove_dir_all(&dir).unwrap();
            std::fs::write(&dir, b"not a directory").unwrap();
            for i in 0..3u8 {
                assert_eq!(
                    u.assign("35123456", caps(&[i]), now()).map(|r| r.1),
                    Err(AssignError::StateNotPersisted),
                    "no RCI without a reservation on disk"
                );
            }
            assert_eq!(
                u.subscribe(None, "http://a/n".into(), None, now())
                    .map(|s| s.id),
                Err(SubscribeError::StateNotPersisted)
            );
            let mut configs = Map::new();
            configs.insert(
                "01ABCDEF".into(),
                json!({ "imeiTacs": ["35123456"], "racsParam5Gs": nr_list("0102") }),
            );
            let (prov, failed, _) = u.create_provisioning(&configs, None, now());
            assert!(prov.is_none());
            assert_eq!(failed, vec![("01ABCDEF".to_string(), RACS_OTHER_REASON)]);
            // The store heals: allocation resumes.
            std::fs::remove_file(&dir).unwrap();
            std::fs::create_dir_all(&dir).unwrap();
            for i in 0..3u8 {
                handed_out.push(u.assign("35123456", caps(&[i]), now()).unwrap().1);
            }
            // Dropped without a flush: the crash.
        }
        let mut u = Ucmf::new(3, ModeOfOperation::B);
        u.attach_store(Some(path.clone())).unwrap();
        u.set_write_behind(true);
        let next = u.assign("35123456", caps(&[99]), now()).unwrap().1;
        assert!(
            !handed_out.contains(&next),
            "{next:?} was handed out before the crash"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    mod index {
        use super::*;
        use proptest::prelude::*;

        #[derive(Debug, Clone)]
        enum Op {
            Assign(u8, u8),
            Provision(u8, u8),
            Replace(u8, u8),
            Delete,
            NewVersion,
            Purge,
        }

        fn op() -> impl Strategy<Value = Op> {
            prop_oneof![
                (0..3u8, 0..4u8).prop_map(|(t, c)| Op::Assign(t, c)),
                (0..3u8, 0..4u8).prop_map(|(m, c)| Op::Provision(m, c)),
                (0..3u8, 0..4u8).prop_map(|(m, c)| Op::Replace(m, c)),
                Just(Op::Delete),
                Just(Op::NewVersion),
                Just(Op::Purge),
            ]
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(300))]

            /// Any sequence of dictionary changes keeps the indexes exact, and
            /// Resolve by index agrees with a scan of every entry.
            #[test]
            fn the_indexes_follow_every_change(ops in proptest::collection::vec(op(), 1..30)) {
                let mut u = Ucmf::new(1, ModeOfOperation::B);
                let tac = |t: u8| format!("3512345{t}");
                let man = |m: u8| format!("000007ed90000000000{m}");
                let mut version = 1u8;
                for op in ops {
                    match op {
                        Op::Assign(t, c) => { let _ = u.assign(&tac(t), caps(&[c]), now()); }
                        Op::Provision(m, c) => {
                            let mut cfg = Map::new();
                            cfg.insert(man(m), json!({"imeiTacs": [tac(m)], "racsParam5Gs": nr_list(&format!("0{c}"))}));
                            u.create_provisioning(&cfg, None, now());
                        }
                        Op::Replace(m, c) => {
                            let mut cfg = Map::new();
                            cfg.insert(man(m), json!({"imeiTacs": [tac(c % 3)], "racsParam5Gs": nr_list(&format!("1{c}"))}));
                            u.replace_provisioning("1", &cfg, None, now());
                        }
                        Op::Delete => { u.delete_provisioning("1", now()); }
                        Op::NewVersion => { version = version.wrapping_add(1); u.set_version_id(version, now()); }
                        Op::Purge => { u.purge_outdated_plmn_ids(now()); }
                    }
                    u.entries.assert_consistent();
                    for e in u.entries.values() {
                        for id in e.plmn_id.iter().chain(e.man_id.iter()) {
                            let scanned = u.entries.values().find(|x| x.plmn_id.as_ref() == Some(id) || x.man_id.as_ref() == Some(id)).map(|x| x.id);
                            prop_assert_eq!(u.entries.by_racs_id(id).map(|x| x.id), scanned);
                        }
                    }
                }
            }
        }
    }

    // ------------------------------------------------------- #3129 and #3130

    /// #3129: an AF provisions the container list of a UE type (TS 29.122
    /// §5.16.2.1.4). The dictionary holds the RAN's form of it, both formats and
    /// the paging parts, and the Assign of a UE with that capability finds the
    /// entry in either format.
    #[test]
    fn a_provisioned_container_list_resolves_as_the_rans_capability_3129() {
        let nr = cap_5gs();
        let eps = crate::rac::transcode_5gs_to_eps(&nr).unwrap();
        // The UE's own message, with another transaction and paging information.
        let ue_eps = cap_eps(true);
        for (member, list, ue) in [
            ("racsParam5Gs", list_of_5gs(&nr), caps(&nr)),
            (
                "racsParamEps",
                list_of_eps(&eps),
                Capabilities {
                    cap_eps: Some(eps.clone()),
                    ..Default::default()
                },
            ),
            (
                "racsParamEps",
                list_of_eps(&ue_eps),
                Capabilities {
                    cap_eps: Some(ue_eps),
                    ..Default::default()
                },
            ),
        ] {
            let mut u = Ucmf::new(1, ModeOfOperation::B);
            let mut m = Map::new();
            m.insert(
                MAN.into(),
                json!({"imeiTacs": ["35123456"], member: hex(&list)}),
            );
            let (prov, failed, _) = u.create_provisioning(&m, None, now());
            assert!(failed.is_empty(), "{member}");
            assert_eq!(prov.unwrap().configs, m, "the AF reads what it sent");
            let man = RacsId::from_digit_str(MAN).unwrap();
            let e = u.resolve(&man, None).unwrap().clone();
            assert!(crate::rac::is_5gs(e.caps.cap_5gs.as_deref().unwrap()));
            assert!(crate::rac::is_eps(e.caps.cap_eps.as_deref().unwrap()));
            assert!(e.caps.paging_5gs.is_some() && e.caps.paging_eps.is_some());
            let (entry, _, note) = u.assign("35123456", ue, now()).unwrap();
            assert_eq!((entry, note), (e.id, None), "{member}: the same entry");
            // Another capability of that TAC is another entry.
            let (other, _, _) = u.assign("35123456", caps(&nr_cap("01")), now()).unwrap();
            assert_ne!(other, e.id);
        }
    }

    /// #3129: a state file from before holds the bare list of a provisioned
    /// entry. It is put into the dictionary form once, at the restore; an
    /// assigned entry and one that is right already are left alone.
    #[test]
    fn a_restored_bare_list_is_wrapped_3129() {
        let mut u = Ucmf::new(1, ModeOfOperation::B);
        let nr = cap_5gs();
        let mut m = Map::new();
        m.insert(
            MAN.into(),
            json!({"imeiTacs": ["35123456"], "racsParam5Gs": hex(&list_of_5gs(&nr))}),
        );
        u.create_provisioning(&m, None, now());
        u.assign("35123457", caps(&[7, 7]), now()).unwrap();
        let right = u.snapshot();
        let mut old = right.clone();
        for e in old["entries"].as_array_mut().unwrap() {
            if e["provisioningId"].is_string() {
                e["cap5gs"] = json!(B64.encode(list_of_5gs(&nr)));
                for k in ["capEps", "paging5gs", "pagingEps"] {
                    e[k] = Value::Null;
                }
            }
        }
        assert_ne!(old["entries"], right["entries"]);
        let mut restored = Ucmf::new(1, ModeOfOperation::B);
        assert!(restored.restore(&old), "written back");
        assert_eq!(restored.snapshot()["entries"], right["entries"]);
        let mut again = Ucmf::new(1, ModeOfOperation::B);
        assert!(!again.restore(&right), "nothing to change");
        assert_eq!(again.snapshot()["entries"], right["entries"]);
    }

    const MAN2: &str = "000007ed900000000abd";
    const MAN3: &str = "000007ed900000000abe";

    /// MAN, MAN2 and MAN3 provisioned with TAC 35123456 and the containers 01,
    /// 02 and 03, each with a PLMN-assigned ID, and one subscriber.
    fn three() -> (Ucmf, String, Vec<(u32, RacsId)>) {
        let mut u = Ucmf::new(1, ModeOfOperation::B);
        u.subscribe(None, "http://amf/n".into(), None, now())
            .unwrap();
        let mut m = racs(MAN, "01");
        m.extend(racs(MAN2, "02"));
        m.extend(racs(MAN3, "03"));
        let id = u.create_provisioning(&m, None, now()).0.unwrap().id;
        let ids = ["01", "02", "03"]
            .map(|c| {
                let (e, p, note) = u.assign("35123456", caps(&nr_cap(c)), now()).unwrap();
                assert!(note.is_none(), "{c}: the provisioned entry");
                (e, p)
            })
            .to_vec();
        (u, id, ids)
    }

    fn holds(u: &Ucmf, (entry, plmn): (u32, RacsId)) -> bool {
        u.entry(entry).and_then(|e| e.plmn_id) == Some(plmn)
    }

    fn deleted(note: &Notification) -> Value {
        assert_eq!(note.body["eventType"], "DELETION_OF_PLMN_ASSIGNED_IDS");
        note.body["manAssOpRequestlist"]["plmnAssiUeRadioCapId"].clone()
    }

    /// #3130: a PATCH changes the RACS IDs it names: one removed, one replaced
    /// and one added leave the third with its entry and its PLMN-assigned ID,
    /// and the subscribers hear of the two that are gone.
    #[test]
    fn a_patch_changes_only_the_racs_ids_it_names_3130() {
        let (mut u, id, ids) = three();
        let added = "000007ed900000000abf";
        let mut patch = racs(added, "05");
        patch.insert(MAN.into(), Value::Null);
        patch.insert(MAN2.into(), json!({"racsParam5Gs": nr_list("04")}));
        let (p, failed, notes) = u.patch_provisioning(&id, &patch, now()).unwrap().unwrap();
        assert!(failed.is_empty());
        let keys: std::collections::BTreeSet<&str> = p.configs.keys().map(String::as_str).collect();
        assert_eq!(keys.into_iter().collect::<Vec<_>>(), [MAN2, MAN3, added]);
        assert_eq!(u.provisioning(&id), Some(&p));
        assert!(holds(&u, ids[2]));
        assert!(u.entry(ids[0].0).is_none() && u.entry(ids[1].0).is_none());
        assert_eq!(notes.len(), 2);
        assert_eq!(
            deleted(&notes[0]),
            json!([ids[0].1.to_nucmf(), ids[1].1.to_nucmf()])
        );
        assert_eq!(notes[1].body["eventType"], "CREATION_OF_DICTIONARY_ENTRY");
        u.entries.assert_consistent();

        // Only a removal, and one of an ID that is not there: no new entry.
        let mut patch = Map::new();
        patch.insert(MAN2.into(), Value::Null);
        patch.insert(MAN.into(), Value::Null);
        let (_, _, notes) = u.patch_provisioning(&id, &patch, now()).unwrap().unwrap();
        assert!(notes.is_empty(), "MAN2 had no PLMN-assigned ID any more");
        assert!(holds(&u, ids[2]));
    }

    /// #3130: a RACS ID that fails keeps its old entry, whether another one
    /// succeeds or not, and so do all when none succeeds.
    #[test]
    fn a_racs_id_that_fails_keeps_its_entry_3130() {
        let (mut u, id, ids) = three();
        let mut patch = Map::new();
        patch.insert(MAN.into(), json!({"racsParam5Gs": "0c"}));
        patch.insert(MAN2.into(), json!({"imeiTacs": ["35123456", "35123457"]}));
        let (p, failed, notes) = u.patch_provisioning(&id, &patch, now()).unwrap().unwrap();
        assert_eq!(failed, [(MAN.to_string(), RACS_OTHER_REASON)]);
        assert_eq!(p.configs[MAN], racs(MAN, "01")[MAN]);
        assert!(holds(&u, ids[0]) && holds(&u, ids[2]));
        assert_eq!(deleted(&notes[0]), json!([ids[1].1.to_nucmf()]));

        let before = u.snapshot();
        for bad in [json!({"racsParam5Gs": "0c"}), json!("text"), json!([])] {
            let mut patch = Map::new();
            patch.insert(MAN.into(), bad);
            patch.insert(MAN3.into(), Value::Null);
            let failed = u
                .patch_provisioning(&id, &patch, now())
                .unwrap()
                .unwrap_err();
            assert_eq!(failed, [(MAN.to_string(), RACS_OTHER_REASON)]);
        }
        let mut put = Map::new();
        put.insert(MAN.into(), json!({"imeiTacs": [], "racsParam5Gs": "0c"}));
        assert!(u
            .replace_provisioning(&id, &put, None, now())
            .unwrap()
            .is_err());
        assert_eq!(u.snapshot(), before, "nothing changed");
        u.entries.assert_consistent();
    }

    /// #3130: a PUT keeps the entry of a RACS ID whose configuration is the
    /// same, removes the ones it does not name, and can use their room.
    #[test]
    fn a_put_keeps_the_entries_that_stay_the_same_3130() {
        let (mut u, id, ids) = three();
        u.set_limits(Limits {
            max_dic_entries: 3,
            ..Limits::default()
        });
        let added = "000007ed900000000abf";
        let mut put = racs(MAN, "01");
        put.extend(racs(MAN3, "03"));
        put.extend(racs(added, "05"));
        let (p, failed, notes) = u
            .replace_provisioning(&id, &put, None, now())
            .unwrap()
            .unwrap();
        assert!(failed.is_empty(), "{failed:?}");
        assert_eq!(p.configs, put);
        assert!(holds(&u, ids[0]) && holds(&u, ids[2]));
        assert!(u.entry(ids[1].0).is_none());
        assert_eq!(deleted(&notes[0]), json!([ids[1].1.to_nucmf()]));
        assert_eq!(notes.len(), 2);
        // The same set again: nothing to tell.
        let (_, _, notes) = u
            .replace_provisioning(&id, &put, None, now())
            .unwrap()
            .unwrap();
        assert!(notes.is_empty());
        assert!(holds(&u, ids[0]) && holds(&u, ids[2]));
    }
}
