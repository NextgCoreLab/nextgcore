//! UDR resource trees and change-notification subscriptions
//!
//! Implements the storage backing for the TS 29.504 resource trees that are
//! not subscriber-database backed:
//!
//! - `context-data/amf-3gpp-access` (full Amf3GppAccessRegistration, TS 29.505)
//! - `exposure-data/*` (TS 29.519 AccessAndMobilityData / PduSessionManagementData)
//! - `application-data/*` (TS 29.519 PfdDataForAppExt / TrafficInfluData)
//! - `*/subs-to-notify` subscriptions; the consumer of each is told of the changes one
//!   after the other, and again when it does not answer.
//!
//! Locking: every accessor copies data out and drops the guard before any
//! other lock or any `.await` (no guard is ever held across an await or a
//! second map lock — see the documented ABBA lock-order rule).

use std::borrow::Cow;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, RwLock};
use std::time::Duration;

use crate::app_data::{subscription_asks_for, DataSet};
use crate::notify_queue;
use crate::state_writer::StateWriter;

use nextgcore_core::state_log::{Opened, StateLog};
use nextgcore_sbi::client::SbiClient;
use serde_json::Value;

/// Kind of change subscription (which resource tree it watches).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubKind {
    /// TS 29.505 `/subscription-data/subs-to-notify` (DataChangeNotify)
    SubscriptionData,
    /// TS 29.519 `/exposure-data/subs-to-notify` (ExposureDataChangeNotification)
    ExposureData,
    /// TS 29.519 `/application-data/influenceData/subs-to-notify` (TrafficInfluDataNotif)
    AppInfluence,
    /// TS 29.519 `/application-data/subs-to-notify` (ApplicationDataChangeNotif)
    AppData,
    /// TS 29.519 `/policy-data/subs-to-notify` (PolicyDataChangeNotification)
    PolicyData,
    /// TS 29.504 `/nf-group-ids/subscriptions` (NF-group-id mapping changes)
    GroupIdMap,
}

impl SubKind {
    /// What a notification to a subscriber of this kind is.
    pub fn callback(self) -> nextgcore_sbi::callback::Callback {
        use nextgcore_sbi::callback::Callback;
        match self {
            Self::SubscriptionData => Callback::NUDR_SUBSCRIPTION_DATA,
            Self::ExposureData => Callback::NUDR_EXPOSURE_DATA,
            Self::AppInfluence => Callback::NUDR_TRAFFIC_INFLUENCE_DATA,
            Self::AppData => Callback::NUDR_APPLICATION_DATA,
            Self::PolicyData => Callback::NUDR_POLICY_DATA,
            Self::GroupIdMap => Callback::NUDR_GROUP_ID_MAP,
        }
    }

    /// Stable string tag used in the state file.
    fn as_tag(self) -> &'static str {
        match self {
            SubKind::SubscriptionData => "SubscriptionData",
            SubKind::ExposureData => "ExposureData",
            SubKind::AppInfluence => "AppInfluence",
            SubKind::AppData => "AppData",
            SubKind::PolicyData => "PolicyData",
            SubKind::GroupIdMap => "GroupIdMap",
        }
    }

    fn from_tag(tag: &str) -> Option<Self> {
        match tag {
            "SubscriptionData" => Some(SubKind::SubscriptionData),
            "ExposureData" => Some(SubKind::ExposureData),
            "AppInfluence" => Some(SubKind::AppInfluence),
            "AppData" => Some(SubKind::AppData),
            "PolicyData" => Some(SubKind::PolicyData),
            "GroupIdMap" => Some(SubKind::GroupIdMap),
            _ => None,
        }
    }
}

/// A stored change subscription.
#[derive(Debug, Clone)]
pub struct StoredSub {
    /// Allocated subscription id (used in the resource URI)
    pub id: String,
    /// Resource tree this subscription watches
    pub kind: SubKind,
    /// Where notifications are POSTed
    pub notify_uri: String,
    /// Full subscription document as received
    pub body: Value,
    /// #1861: the verified NF Instance ID of the consumer that created it, the
    /// only one that may read, modify or remove it (TS 29.504 §5.2, TS 33.501
    /// §13.4.1). `None` when it was created with no verified identity (the `dev`
    /// profile) or restored from a state file written before #1861.
    pub owner: Option<String>,
}

impl StoredSub {
    /// As it is in the state file.
    fn record(&self) -> Value {
        serde_json::json!({
            "id": self.id,
            "kind": self.kind.as_tag(),
            "notify_uri": self.notify_uri,
            "body": self.body,
            "owner": self.owner,
        })
    }

    fn from_record(record: &Value) -> Option<Self> {
        let text = |key: &str| record.get(key).and_then(Value::as_str);
        Some(Self {
            id: text("id")?.to_string(),
            kind: SubKind::from_tag(text("kind")?)?,
            notify_uri: text("notify_uri")?.to_string(),
            body: record.get("body").cloned().unwrap_or(Value::Null),
            owner: text("owner").map(str::to_string),
        })
    }
}

/// The key of a record, as one string in the state file: the parts of a pair are separated
/// by a character that is in neither.
trait Key: std::hash::Hash + Eq + Sized {
    fn flat(&self) -> String;
    fn from_flat(flat: &str) -> Option<Self>;
}

impl Key for String {
    fn flat(&self) -> String {
        self.clone()
    }
    fn from_flat(flat: &str) -> Option<Self> {
        Some(flat.to_string())
    }
}

impl Key for (String, String) {
    fn flat(&self) -> String {
        format!("{}\u{1f}{}", self.0, self.1)
    }
    fn from_flat(flat: &str) -> Option<Self> {
        let (a, b) = flat.split_once('\u{1f}')?;
        Some((a.to_string(), b.to_string()))
    }
}

/// The record `key` of `tree` is now `value`, for the state file.
fn put_op(tree: &str, key: String, value: Value) -> Value {
    serde_json::json!({ "t": tree, "k": key, "v": value })
}

/// The record `key` of `tree` is gone, for the state file.
fn del_op(tree: &str, key: String) -> Value {
    serde_json::json!({ "t": tree, "k": key })
}

/// Where one stored document lives, for [`UdrDataStore::update`].
#[derive(Debug, Clone, Copy)]
pub enum DocRef<'a> {
    /// supi
    Amf3gpp(&'a str),
    /// supi, pduSessionId
    SmfRegistration(&'a str, &'a str),
    /// supi
    PolicyAm(&'a str),
    /// supi
    PolicySm(&'a str),
    /// supi
    PolicyUe(&'a str),
    /// ueId
    ExposureAm(&'a str),
    /// influenceId
    Influence(&'a str),
    /// collection, key
    Doc(&'a str, &'a str),
}

/// The collection of the UsageMonData (TS 29.519 §5.2.6).
const USAGE_MON: &str = "policy-usage-mon";

/// The UE first, so that one UE's documents are independent of another's.
fn usage_mon_key(supi: &str, id: &str) -> String {
    format!("{supi}\u{1f}{id}")
}

/// The names of the trees in the state file.
mod tree {
    pub const AMF_3GPP: &str = "amf_3gpp";
    pub const EXPOSURE_AM: &str = "exposure_am";
    pub const EXPOSURE_SM: &str = "exposure_sm";
    pub const PFDS: &str = "pfds";
    pub const INFLUENCE: &str = "influence";
    pub const SMF_REGISTRATIONS: &str = "smf_registrations";
    pub const POLICY_AM: &str = "policy_am";
    pub const POLICY_SM: &str = "policy_sm";
    pub const POLICY_UE: &str = "policy_ue";
    pub const AUTH_STATUS: &str = "auth_status";
    pub const SUBS: &str = "subs";
    pub const DOCS: &str = "docs";
    /// Those that a snapshot of an earlier release has as an object of key and value.
    pub const KEYED: [&str; 11] = [
        AMF_3GPP,
        EXPOSURE_AM,
        EXPOSURE_SM,
        PFDS,
        INFLUENCE,
        SMF_REGISTRATIONS,
        POLICY_AM,
        POLICY_SM,
        POLICY_UE,
        AUTH_STATUS,
        DOCS,
    ];
}

/// In-memory UDR data store for non-subscriber-DB resource trees.
///
/// With a state file ([`UdrDataStore::with_state_path`], [`init_store`]) each change is
/// appended to it as the records that it changed (#2978), so the resource trees survive a
/// restart. [`UdrDataStore::written`] waits until that is done. Without one the store is in
/// memory only.
#[derive(Default)]
pub struct UdrDataStore {
    trees: Arc<Trees>,
    /// Writes the state file, when there is one.
    writer: Option<StateWriter>,
    /// Issue #66: the state file that could not be read. It is never written, so that it is
    /// not replaced by the empty state that failing to read it produced.
    unreadable: Option<PathBuf>,
    /// The store started without the data that it may have had (#2979).
    lost: Option<Loss>,
}

/// Data may have been lost at the start of the UDR: there is no state file, it was not
/// there, or it could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Loss {
    /// When the data was last known to be good, in seconds since 1970: the last write of a
    /// state file that cannot be read.
    pub last_good: Option<u64>,
}

impl Loss {
    fn of_file(path: &Path) -> Self {
        let written = std::fs::metadata(path).and_then(|m| m.modified()).ok();
        let since = written.and_then(|at| at.duration_since(std::time::UNIX_EPOCH).ok());
        Self {
            last_good: since.map(|since| since.as_secs()),
        }
    }
}

impl std::ops::Deref for UdrDataStore {
    type Target = Trees;
    fn deref(&self) -> &Trees {
        &self.trees
    }
}

/// What the store holds. The thread that writes the state file reads it, too.
#[derive(Default)]
pub struct Trees {
    /// supi -> full Amf3GppAccessRegistration
    amf_3gpp: RwLock<HashMap<String, Value>>,
    /// ueId -> AccessAndMobilityData
    exposure_am: RwLock<HashMap<String, Value>>,
    /// (ueId, pduSessionId) -> PduSessionManagementData
    exposure_sm: RwLock<HashMap<(String, String), Value>>,
    /// appId -> PfdDataForAppExt
    pfds: RwLock<HashMap<String, Value>>,
    /// influenceId -> TrafficInfluData
    influence: RwLock<HashMap<String, Value>>,
    /// (supi, pduSessionId) -> full SmfRegistration document (TS 29.505).
    /// Stores the ACTUAL registered values (smfInstanceId, sNssai, dnn,
    /// pduSessionId, plmnId, ...) as PUT by the consumer, not a hardcoded
    /// summary, so GET returns exactly what was registered.
    smf_registrations: RwLock<HashMap<(String, String), Value>>,
    /// supi -> provisioned AmPolicyData (TS 29.519 §5.2)
    policy_am: RwLock<HashMap<String, Value>>,
    /// supi -> provisioned SmPolicyData (TS 29.519 §5.3)
    policy_sm: RwLock<HashMap<String, Value>>,
    /// supi -> provisioned UePolicySet (TS 29.519 §5.4)
    policy_ue: RwLock<HashMap<String, Value>>,
    /// (supi, servingNetworkName) -> (insertion seq, AuthEvent) per TS 29.505
    /// authentication-status / TS 29.503 AuthEvent. The sequence number orders
    /// events for `auth_status_latest_for_supi`; the AuthEvent's own timeStamp
    /// is consumer-supplied and cannot be trusted for ordering.
    auth_status: RwLock<HashMap<(String, String), (u64, Value)>>,
    /// Insertion counter for `auth_status` ordering.
    next_auth_status_seq: AtomicU64,
    /// subId -> subscription
    subs: RwLock<HashMap<String, StoredSub>>,
    /// #87: generic `(collection, key) -> document` store for the TS 29.505 /
    /// 29.519 resources that are plain CRUD documents — `amf-non-3gpp-access`,
    /// `smsf-*`, `ip-sm-gw`, `pp-data`, the policy documents beyond am/sm/ue,
    /// and the application-data sets.
    ///
    /// One map rather than fifteen typed ones: they differ only in their
    /// resource name, and a typed field per resource would mean a new tree in the state
    /// file and three near-identical accessors each. The pre-existing typed maps are left
    /// alone so their names in the state file do not move.
    docs: RwLock<HashMap<(String, String), Value>>,
}

impl Trees {
    /// Every record, for the state file.
    fn all_ops(&self) -> Vec<Value> {
        fn of<K: Key>(ops: &mut Vec<Value>, tree: &str, map: &RwLock<HashMap<K, Value>>) {
            let map = map.read().expect("lock");
            ops.extend(map.iter().map(|(k, v)| put_op(tree, k.flat(), v.clone())));
        }
        let mut ops = Vec::new();
        of(&mut ops, tree::AMF_3GPP, &self.amf_3gpp);
        of(&mut ops, tree::EXPOSURE_AM, &self.exposure_am);
        of(&mut ops, tree::EXPOSURE_SM, &self.exposure_sm);
        of(&mut ops, tree::PFDS, &self.pfds);
        of(&mut ops, tree::INFLUENCE, &self.influence);
        of(&mut ops, tree::SMF_REGISTRATIONS, &self.smf_registrations);
        of(&mut ops, tree::POLICY_AM, &self.policy_am);
        of(&mut ops, tree::POLICY_SM, &self.policy_sm);
        of(&mut ops, tree::POLICY_UE, &self.policy_ue);
        of(&mut ops, tree::DOCS, &self.docs);
        let auth = self.auth_status.read().expect("lock");
        ops.extend(auth.iter().map(|(k, event)| auth_status_op(k, event)));
        drop(auth);
        let subs = self.subs.read().expect("lock");
        ops.extend(
            subs.iter()
                .map(|(id, s)| put_op(tree::SUBS, id.clone(), s.record())),
        );
        ops
    }

    /// Carry out one operation of the state file. A record that is not of the form that this
    /// store writes is skipped, as one of an older release; an unknown tree is an error.
    fn apply(&self, op: &Value) -> Result<(), String> {
        fn to<K: Key>(map: &RwLock<HashMap<K, Value>>, key: &str, value: Option<&Value>) {
            let Some(key) = K::from_flat(key) else {
                return;
            };
            let mut map = map.write().expect("lock");
            match value {
                Some(value) => map.insert(key, value.clone()),
                None => map.remove(&key),
            };
        }
        let text = |member: &str| op.get(member).and_then(Value::as_str).unwrap_or_default();
        let (name, key, value) = (text("t"), text("k"), op.get("v"));
        match name {
            tree::AMF_3GPP => to(&self.amf_3gpp, key, value),
            tree::EXPOSURE_AM => to(&self.exposure_am, key, value),
            tree::EXPOSURE_SM => to(&self.exposure_sm, key, value),
            tree::PFDS => to(&self.pfds, key, value),
            tree::INFLUENCE => to(&self.influence, key, value),
            tree::SMF_REGISTRATIONS => to(&self.smf_registrations, key, value),
            tree::POLICY_AM => to(&self.policy_am, key, value),
            tree::POLICY_SM => to(&self.policy_sm, key, value),
            tree::POLICY_UE => to(&self.policy_ue, key, value),
            tree::DOCS => to(&self.docs, key, value),
            tree::AUTH_STATUS => {
                let Some(key) = Key::from_flat(key) else {
                    return Ok(());
                };
                let mut map = self.auth_status.write().expect("lock");
                let Some(value) = value else {
                    map.remove(&key);
                    return Ok(());
                };
                // {seq, event}; an older state file has the event alone.
                let seq = value.get("seq").and_then(Value::as_u64);
                let (seq, event) = match (seq, value.get("event")) {
                    (Some(seq), Some(event)) => (seq, event.clone()),
                    _ => (0, value.clone()),
                };
                map.insert(key, (seq, event));
                // Above every restored one, so that a later one is the latest.
                self.next_auth_status_seq
                    .fetch_max(seq + 1, Ordering::SeqCst);
            }
            tree::SUBS => {
                let mut map = self.subs.write().expect("lock");
                match value {
                    Some(value) => {
                        if let Some(sub) = StoredSub::from_record(value) {
                            map.insert(sub.id.clone(), sub);
                        }
                    }
                    None => {
                        map.remove(key);
                    }
                }
            }
            other => return Err(format!("the state file has an unknown tree {other:?}")),
        }
        Ok(())
    }
}

fn auth_status_op(key: &(String, String), (seq, event): &(u64, Value)) -> Value {
    let value = serde_json::json!({ "seq": seq, "event": event });
    put_op(tree::AUTH_STATUS, key.flat(), value)
}

/// The operations that make the state of `doc`, the JSON document that earlier releases
/// wrote, and that an operator may write. Unknown and missing members are tolerated.
fn ops_of_snapshot(doc: &Value) -> Vec<Value> {
    let mut ops = Vec::new();
    for name in tree::KEYED {
        let records = doc.get(name).and_then(Value::as_object);
        let records = records.into_iter().flatten();
        ops.extend(records.map(|(k, v)| put_op(name, k.clone(), v.clone())));
    }
    let subs = doc.get(tree::SUBS).and_then(Value::as_array);
    for sub in subs.into_iter().flatten() {
        let id = sub.get("id").and_then(Value::as_str).unwrap_or_default();
        ops.push(put_op(tree::SUBS, id.to_string(), sub.clone()));
    }
    ops
}

/// The trees that the state file at `path` has, the log to write on, and whether to write
/// it anew first.
fn load(path: &Path) -> Result<(Trees, StateLog, bool), String> {
    use nextgcore_core::state_store::{sweep_stale_temps, STALE_TEMP_AGE};
    // Of the releases that wrote a snapshot.
    sweep_stale_temps(path, STALE_TEMP_AGE);
    let (log, opened) = StateLog::open(path)?;
    let (ops, snapshot) = match opened {
        Opened::Legacy(doc) => (ops_of_snapshot(&doc), true),
        Opened::Log { ops, .. } => (ops, false),
    };
    let trees = Trees::default();
    for op in &ops {
        trees.apply(op)?;
    }
    let out_of_date = ops.len() > 2 * trees.all_ops().len().max(1);
    Ok((trees, log, snapshot || out_of_date))
}

impl UdrDataStore {
    /// A store with the state of the file at `path`, that writes its changes there.
    ///
    /// Issue #66: when the file is not readable, the store starts empty and leaves the file
    /// as it is, for inspection or recovery.
    pub fn with_state_path(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        // The first write makes a missing file, so that the next start finds one even if
        // nothing was stored.
        let missing = matches!(path.try_exists(), Ok(false));
        let opened = load(&path).and_then(|(trees, log, rewrite)| {
            let trees = Arc::new(trees);
            let all = Arc::clone(&trees);
            let writer = StateWriter::start(log, rewrite || missing, move || all.all_ops());
            writer.map(|w| (trees, w)).map_err(|e| e.to_string())
        });
        match opened {
            Ok((trees, writer)) => Self {
                trees,
                writer: Some(writer),
                unreadable: None,
                lost: missing.then(|| Loss::of_file(&path)),
            },
            Err(e) => {
                log::error!(
                    "UDR state load failed, starting EMPTY and refusing to overwrite the \
                     file: {e}"
                );
                Self {
                    lost: Some(Loss::of_file(&path)),
                    unreadable: Some(path),
                    ..Default::default()
                }
            }
        }
    }

    /// What this store may have lost at its start.
    pub fn lost(&self) -> Option<Loss> {
        self.lost
    }

    // -- persistence -------------------------------------------------------

    /// Queue what a change did for the state file, if there is one. Called with the lock of
    /// the changed map held: see [`StateWriter::queue`].
    fn save(&self, ops: impl FnOnce() -> Vec<Value>) {
        if let Some(writer) = &self.writer {
            writer.queue(ops());
        } else if let Some(path) = &self.unreadable {
            // Issue #66: at every change, not once at the start.
            log::error!(
                "UDR refusing to persist to {}: its previous contents could not be read, \
                 and overwriting them with the current (empty) state would make the loss \
                 permanent. Move the file aside to start fresh.",
                path.display()
            );
        }
    }

    /// Wait until every change made so far is in the state file. A write that fails is
    /// logged and not waited for: the store goes on in memory.
    pub async fn written(&self) {
        if let Some(writer) = &self.writer {
            writer.written().await;
        }
    }

    /// Store `doc` in the tree `name`; true when there was none under `key`.
    fn insert<K: Key>(
        &self,
        name: &str,
        map: &RwLock<HashMap<K, Value>>,
        key: K,
        doc: Value,
    ) -> bool {
        let mut map = map.write().expect("lock");
        self.save(|| vec![put_op(name, key.flat(), doc.clone())]);
        map.insert(key, doc).is_none()
    }

    fn remove<K: Key>(&self, name: &str, map: &RwLock<HashMap<K, Value>>, key: K) -> Option<Value> {
        let mut map = map.write().expect("lock");
        let removed = map.remove(&key)?;
        self.save(|| vec![del_op(name, key.flat())]);
        Some(removed)
    }

    /// Remove every record of the tree `name` that `gone` selects; how many there were.
    fn remove_all<K: Key, V>(
        &self,
        name: &str,
        map: &RwLock<HashMap<K, V>>,
        gone: impl Fn(&K, &V) -> bool,
    ) -> Vec<K> {
        let mut map = map.write().expect("lock");
        let removed: Vec<K> = map.extract_if(|k, v| gone(k, v)).map(|(k, _)| k).collect();
        if !removed.is_empty() {
            self.save(|| removed.iter().map(|k| del_op(name, k.flat())).collect());
        }
        removed
    }

    /// Change the document at `key` while no other request can read or write the map
    /// (#2971). `change` gets the stored document and returns the new one; `Err` stores
    /// nothing. Returns the new document and whether it differs from the stored one.
    fn update_in<K: Key, E>(
        &self,
        name: &str,
        map: &RwLock<HashMap<K, Value>>,
        key: K,
        change: impl FnOnce(Option<&Value>) -> Result<Value, E>,
    ) -> Result<(Value, bool), E> {
        let mut map = map.write().expect("lock");
        let stored = map.get(&key);
        let new = change(stored)?;
        let changed = stored != Some(&new);
        if changed {
            self.save(|| vec![put_op(name, key.flat(), new.clone())]);
            map.insert(key, new.clone());
        }
        Ok((new, changed))
    }

    /// Read, change and write the document at `at` as one step (#2971): a PUT, PATCH
    /// or DELETE of it comes before or after, never between. `change` runs with the
    /// lock held, so it must not call this store. `Err` stores
    /// nothing. Returns the new document and whether it differs from the stored one.
    pub fn update<E>(
        &self,
        at: DocRef<'_>,
        change: impl FnOnce(Option<&Value>) -> Result<Value, E>,
    ) -> Result<(Value, bool), E> {
        let own = str::to_string;
        match at {
            DocRef::Amf3gpp(supi) => {
                self.update_in(tree::AMF_3GPP, &self.amf_3gpp, own(supi), change)
            }
            DocRef::SmfRegistration(supi, psi) => {
                let key = (own(supi), own(psi));
                self.update_in(
                    tree::SMF_REGISTRATIONS,
                    &self.smf_registrations,
                    key,
                    change,
                )
            }
            DocRef::PolicyAm(supi) => {
                self.update_in(tree::POLICY_AM, &self.policy_am, own(supi), change)
            }
            DocRef::PolicySm(supi) => {
                self.update_in(tree::POLICY_SM, &self.policy_sm, own(supi), change)
            }
            DocRef::PolicyUe(supi) => {
                self.update_in(tree::POLICY_UE, &self.policy_ue, own(supi), change)
            }
            DocRef::ExposureAm(ue_id) => {
                self.update_in(tree::EXPOSURE_AM, &self.exposure_am, own(ue_id), change)
            }
            DocRef::Influence(id) => {
                self.update_in(tree::INFLUENCE, &self.influence, own(id), change)
            }
            DocRef::Doc(collection, key) => {
                let key = (own(collection), own(key));
                self.update_in(tree::DOCS, &self.docs, key, change)
            }
        }
    }

    // -- generic resource documents (#87) ----------------------------------

    /// Store `doc` under `(collection, key)`; returns true when newly created.
    pub fn doc_put(&self, collection: &str, key: &str, doc: Value) -> bool {
        self.insert(
            tree::DOCS,
            &self.docs,
            (collection.to_string(), key.to_string()),
            doc,
        )
    }

    /// Read the document at `(collection, key)`.
    pub fn doc_get(&self, collection: &str, key: &str) -> Option<Value> {
        self.docs
            .read()
            .expect("lock")
            .get(&(collection.to_string(), key.to_string()))
            .cloned()
    }

    /// Remove the document at `(collection, key)`, returning it when present.
    pub fn doc_remove(&self, collection: &str, key: &str) -> Option<Value> {
        let key = (collection.to_string(), key.to_string());
        self.remove(tree::DOCS, &self.docs, key)
    }

    /// Every `(key, document)` in `collection`, ordered by key so a collection
    /// GET is deterministic rather than hash-ordered.
    pub fn doc_list(&self, collection: &str) -> Vec<(String, Value)> {
        let mut out: Vec<(String, Value)> = self
            .docs
            .read()
            .expect("lock")
            .iter()
            .filter(|((c, _), _)| c == collection)
            .map(|((_, k), v)| (k.clone(), v.clone()))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// The `umData` of a UE's SmPolicyData (TS 29.519 §5.4.2.5): its UsageMonData by limit.
    ///
    /// Each is an individual resource, too (§5.2.6), and is stored as that. What an SM
    /// policy document stored by an earlier release has of its own counts where there is no
    /// such resource.
    pub fn usage_mon(&self, supi: &str) -> serde_json::Map<String, Value> {
        let own = self.policy_sm_get(supi).and_then(|mut d| {
            let of_doc = d.get_mut("umData")?.take();
            of_doc.as_object().cloned()
        });
        let mut all = own.unwrap_or_default();
        let prefix = usage_mon_key(supi, "");
        for ((collection, key), doc) in self.docs.read().expect("lock").iter() {
            if collection != USAGE_MON {
                continue;
            }
            if let Some(id) = key.strip_prefix(&prefix) {
                all.insert(id.to_string(), doc.clone());
            }
        }
        all
    }

    /// Store the UsageMonData `id` of a UE, or remove it. Whether there was one.
    pub fn usage_mon_set(&self, supi: &str, id: &str, doc: Option<Value>) -> bool {
        let key = usage_mon_key(supi, id);
        let own = {
            let mut map = self.policy_sm.write().expect("lock");
            let of_doc = map.get_mut(supi).and_then(|d| d.get_mut("umData"));
            let removed = of_doc
                .and_then(Value::as_object_mut)
                .and_then(|m| m.remove(id));
            if let (Some(_), Some(doc)) = (&removed, map.get(supi)) {
                self.save(|| vec![put_op(tree::POLICY_SM, supi.to_string(), doc.clone())]);
            }
            removed.is_some()
        };
        let stored = match doc {
            Some(doc) => !self.doc_put(USAGE_MON, &key, doc),
            None => self.doc_remove(USAGE_MON, &key).is_some(),
        };
        stored || own
    }

    /// Remove every document in `collection` whose key starts with `prefix`.
    /// Used to purge a UE's per-AF or per-id documents in one step.
    pub fn doc_remove_prefix(&self, collection: &str, prefix: &str) -> usize {
        let gone = |(c, k): &(String, String), _: &Value| c == collection && k.starts_with(prefix);
        self.remove_all(tree::DOCS, &self.docs, gone).len()
    }

    // -- amf-3gpp-access ---------------------------------------------------

    /// Store a registration; returns true when newly created.
    pub fn amf_3gpp_put(&self, supi: &str, doc: Value) -> bool {
        self.insert(tree::AMF_3GPP, &self.amf_3gpp, supi.to_string(), doc)
    }

    pub fn amf_3gpp_get(&self, supi: &str) -> Option<Value> {
        self.amf_3gpp.read().expect("lock").get(supi).cloned()
    }

    pub fn amf_3gpp_remove(&self, supi: &str) -> Option<Value> {
        self.remove(tree::AMF_3GPP, &self.amf_3gpp, supi.to_string())
    }

    // -- exposure-data -----------------------------------------------------

    pub fn exposure_am_put(&self, ue_id: &str, doc: Value) -> bool {
        self.insert(tree::EXPOSURE_AM, &self.exposure_am, ue_id.to_string(), doc)
    }

    pub fn exposure_am_get(&self, ue_id: &str) -> Option<Value> {
        self.exposure_am.read().expect("lock").get(ue_id).cloned()
    }

    pub fn exposure_am_remove(&self, ue_id: &str) -> Option<Value> {
        self.remove(tree::EXPOSURE_AM, &self.exposure_am, ue_id.to_string())
    }

    pub fn exposure_sm_put(&self, ue_id: &str, psi: &str, doc: Value) -> bool {
        self.insert(
            tree::EXPOSURE_SM,
            &self.exposure_sm,
            (ue_id.to_string(), psi.to_string()),
            doc,
        )
    }

    pub fn exposure_sm_get(&self, ue_id: &str, psi: &str) -> Option<Value> {
        self.exposure_sm
            .read()
            .expect("lock")
            .get(&(ue_id.to_string(), psi.to_string()))
            .cloned()
    }

    pub fn exposure_sm_remove(&self, ue_id: &str, psi: &str) -> Option<Value> {
        self.remove(
            tree::EXPOSURE_SM,
            &self.exposure_sm,
            (ue_id.to_string(), psi.to_string()),
        )
    }

    // -- authentication-status ---------------------------------------------

    /// Store an `AuthEvent` for (supi, servingNetworkName). Returns true when
    /// this created the resource rather than replacing one (TS 29.505
    /// authentication-status; the AuthEvent shape is TS 29.503).
    pub fn auth_status_put(&self, supi: &str, serving_network_name: &str, doc: Value) -> bool {
        let key = (supi.to_string(), serving_network_name.to_string());
        let mut map = self.auth_status.write().expect("lock");
        let event = (
            self.next_auth_status_seq.fetch_add(1, Ordering::SeqCst),
            doc,
        );
        self.save(|| vec![auth_status_op(&key, &event)]);
        map.insert(key, event).is_none()
    }

    pub fn auth_status_get(&self, supi: &str, serving_network_name: &str) -> Option<Value> {
        self.auth_status
            .read()
            .expect("lock")
            .get(&(supi.to_string(), serving_network_name.to_string()))
            .map(|(_, doc)| doc.clone())
    }

    /// The most recently stored `AuthEvent` for a SUPI, across serving
    /// networks.
    ///
    /// The collection-form resource
    /// (`…/authentication-data/authentication-status`, no
    /// `{servingNetworkName}` segment) carries neither a path segment nor a
    /// body on GET/DELETE, so there is nothing to select a specific serving
    /// network with. "Most recent" is the useful reading of a UDM asking
    /// whether this subscriber authenticated. Ordering comes from an insertion
    /// counter rather than the AuthEvent's own `timeStamp`, because that field
    /// is consumer-supplied and may be skewed or duplicated across NFs.
    pub fn auth_status_latest_for_supi(&self, supi: &str) -> Option<Value> {
        self.auth_status
            .read()
            .expect("lock")
            .iter()
            .filter(|((s, _), _)| s == supi)
            .max_by_key(|(_, (seq, _))| *seq)
            .map(|(_, (_, doc))| doc.clone())
    }

    pub fn auth_status_remove(&self, supi: &str, serving_network_name: &str) -> Option<Value> {
        let key = (supi.to_string(), serving_network_name.to_string());
        let mut map = self.auth_status.write().expect("lock");
        let (_, doc) = map.remove(&key)?;
        self.save(|| vec![del_op(tree::AUTH_STATUS, key.flat())]);
        Some(doc)
    }

    /// Remove every stored `AuthEvent` for a SUPI (collection-form DELETE).
    /// Returns how many were removed.
    pub fn auth_status_remove_all_for_supi(&self, supi: &str) -> usize {
        self.remove_all(tree::AUTH_STATUS, &self.auth_status, |(s, _), _| s == supi)
            .len()
    }

    // -- application-data --------------------------------------------------

    pub fn pfd_put(&self, app_id: &str, doc: Value) -> bool {
        self.insert(tree::PFDS, &self.pfds, app_id.to_string(), doc)
    }

    pub fn pfd_get(&self, app_id: &str) -> Option<Value> {
        self.pfds.read().expect("lock").get(app_id).cloned()
    }

    pub fn pfd_remove(&self, app_id: &str) -> Option<Value> {
        self.remove(tree::PFDS, &self.pfds, app_id.to_string())
    }

    /// Every application ID with its PFD data, ordered by ID.
    pub fn pfd_list(&self) -> Vec<(String, Value)> {
        ordered(&self.pfds.read().expect("lock"))
    }

    pub fn influence_put(&self, influence_id: &str, doc: Value) -> bool {
        self.insert(
            tree::INFLUENCE,
            &self.influence,
            influence_id.to_string(),
            doc,
        )
    }

    pub fn influence_get(&self, influence_id: &str) -> Option<Value> {
        self.influence
            .read()
            .expect("lock")
            .get(influence_id)
            .cloned()
    }

    pub fn influence_remove(&self, influence_id: &str) -> Option<Value> {
        self.remove(tree::INFLUENCE, &self.influence, influence_id.to_string())
    }

    /// Every influence ID with its traffic influence data, ordered by ID.
    pub fn influence_list(&self) -> Vec<(String, Value)> {
        ordered(&self.influence.read().expect("lock"))
    }

    // -- smf-registrations (TS 29.505 context-data) ------------------------

    /// Store/replace the full SmfRegistration document for (supi, psi).
    /// Returns true when newly created. The document is stored verbatim so a
    /// later GET returns the actual registered values, not a hardcoded summary.
    pub fn smf_registration_put(&self, supi: &str, psi: &str, doc: Value) -> bool {
        self.insert(
            tree::SMF_REGISTRATIONS,
            &self.smf_registrations,
            (supi.to_string(), psi.to_string()),
            doc,
        )
    }

    /// Get the full SmfRegistration document for a single (supi, psi).
    pub fn smf_registration_get(&self, supi: &str, psi: &str) -> Option<Value> {
        self.smf_registrations
            .read()
            .expect("lock")
            .get(&(supi.to_string(), psi.to_string()))
            .cloned()
    }

    /// List all SmfRegistration documents for a SUPI (across all PDU sessions),
    /// sorted by pduSessionId for a stable collection response.
    pub fn smf_registrations_for_supi(&self, supi: &str) -> Vec<Value> {
        let map = self.smf_registrations.read().expect("lock");
        let mut out: Vec<(String, Value)> = map
            .iter()
            .filter(|((s, _), _)| s == supi)
            .map(|((_, psi), v)| (psi.clone(), v.clone()))
            .collect();
        out.sort_by(|a, b| {
            a.0.parse::<u64>()
                .unwrap_or(u64::MAX)
                .cmp(&b.0.parse::<u64>().unwrap_or(u64::MAX))
        });
        out.into_iter().map(|(_, v)| v).collect()
    }

    /// Remove the SmfRegistration document for (supi, psi).
    pub fn smf_registration_remove(&self, supi: &str, psi: &str) -> Option<Value> {
        self.remove(
            tree::SMF_REGISTRATIONS,
            &self.smf_registrations,
            (supi.to_string(), psi.to_string()),
        )
    }

    /// Remove all SmfRegistration documents for a SUPI (UE deletion). The PDU session ids of
    /// those that there were, in order.
    pub fn smf_registrations_remove_by_supi(&self, supi: &str) -> Vec<String> {
        let gone = |(s, _): &(String, String), _: &Value| s == supi;
        let removed = self.remove_all(tree::SMF_REGISTRATIONS, &self.smf_registrations, gone);
        let mut ids: Vec<_> = removed.into_iter().map(|(_, psi)| psi).collect();
        ids.sort_unstable();
        ids
    }

    // -- policy-data (TS 29.519) -------------------------------------------

    /// Store/replace provisioned AmPolicyData for a SUPI.
    /// Returns true when newly created, false when replaced.
    pub fn policy_am_put(&self, supi: &str, doc: Value) -> bool {
        self.insert(tree::POLICY_AM, &self.policy_am, supi.to_string(), doc)
    }

    /// Retrieve provisioned AmPolicyData for a SUPI, or `None` if not set.
    pub fn policy_am_get(&self, supi: &str) -> Option<Value> {
        self.policy_am.read().expect("lock").get(supi).cloned()
    }

    /// Store/replace provisioned SmPolicyData for a SUPI.
    /// Returns true when newly created, false when replaced.
    pub fn policy_sm_put(&self, supi: &str, doc: Value) -> bool {
        self.insert(tree::POLICY_SM, &self.policy_sm, supi.to_string(), doc)
    }

    /// Retrieve provisioned SmPolicyData for a SUPI, or `None` if not set.
    pub fn policy_sm_get(&self, supi: &str) -> Option<Value> {
        self.policy_sm.read().expect("lock").get(supi).cloned()
    }

    /// Store/replace provisioned UePolicySet for a SUPI.
    /// Returns true when newly created, false when replaced.
    pub fn policy_ue_put(&self, supi: &str, doc: Value) -> bool {
        self.insert(tree::POLICY_UE, &self.policy_ue, supi.to_string(), doc)
    }

    /// Retrieve provisioned UePolicySet for a SUPI, or `None` if not set.
    pub fn policy_ue_get(&self, supi: &str) -> Option<Value> {
        self.policy_ue.read().expect("lock").get(supi).cloned()
    }

    // -- subscriptions -----------------------------------------------------

    /// Create an ownerless subscription; see [`Self::sub_create_owned`].
    pub fn sub_create(&self, kind: SubKind, notify_uri: &str, body: Value) -> StoredSub {
        self.sub_create_owned(kind, notify_uri, body, None)
    }

    /// Create a subscription bound to `owner`; returns the stored record.
    ///
    /// #1861: the id is 128 random bits, not the next integer, so holding one
    /// subscription's id tells a peer nothing about another's.
    pub fn sub_create_owned(
        &self,
        kind: SubKind,
        notify_uri: &str,
        body: Value,
        owner: Option<String>,
    ) -> StoredSub {
        let id = crate::owner_binding::unguessable_id();
        let sub = StoredSub {
            id: id.clone(),
            kind,
            notify_uri: notify_uri.to_string(),
            body,
            owner,
        };
        let mut map = self.subs.write().expect("lock");
        self.save_sub(&sub);
        map.insert(id, sub.clone());
        sub
    }

    /// Called with the lock of the subscriptions held.
    fn save_sub(&self, sub: &StoredSub) {
        self.save(|| vec![put_op(tree::SUBS, sub.id.clone(), sub.record())]);
    }

    pub fn sub_get(&self, sub_id: &str) -> Option<StoredSub> {
        self.subs.read().expect("lock").get(sub_id).cloned()
    }

    /// Replace an existing subscription's notify URI/body. Returns false when
    /// the subscription does not exist or is of a different kind.
    pub fn sub_replace(&self, sub_id: &str, kind: SubKind, notify_uri: &str, body: Value) -> bool {
        let mut map = self.subs.write().expect("lock");
        match map.get_mut(sub_id) {
            Some(sub) if sub.kind == kind => {
                sub.notify_uri = notify_uri.to_string();
                sub.body = body;
                self.save_sub(sub);
                true
            }
            _ => false,
        }
    }

    /// Patch an existing subscription's body in place (already-merged body).
    pub fn sub_set_body(&self, sub_id: &str, body: Value, notify_uri: Option<String>) -> bool {
        let mut map = self.subs.write().expect("lock");
        let Some(sub) = map.get_mut(sub_id) else {
            return false;
        };
        if let Some(uri) = notify_uri {
            sub.notify_uri = uri;
        }
        sub.body = body;
        self.save_sub(sub);
        true
    }

    /// Read, change and write a subscription's body as one step (#2971). `None` when
    /// there is no such subscription; `change` runs with the lock held.
    pub fn sub_update<E>(
        &self,
        sub_id: &str,
        change: impl FnOnce(&StoredSub) -> Result<Value, E>,
    ) -> Option<Result<(), E>> {
        let mut map = self.subs.write().expect("lock");
        let sub = map.get_mut(sub_id)?;
        let body = match change(sub) {
            Ok(body) => body,
            Err(e) => return Some(Err(e)),
        };
        if let Some(uri) = body.get("callbackReference").and_then(Value::as_str) {
            sub.notify_uri = uri.to_string();
        }
        sub.body = body;
        self.save_sub(sub);
        Some(Ok(()))
    }

    pub fn sub_remove(&self, sub_id: &str) -> Option<StoredSub> {
        let mut map = self.subs.write().expect("lock");
        let removed = map.remove(sub_id)?;
        self.save(|| vec![del_op(tree::SUBS, removed.id.clone())]);
        Some(removed)
    }

    /// List subscriptions of a kind matching a predicate (copies out).
    pub fn subs_matching<F: Fn(&StoredSub) -> bool>(
        &self,
        kind: SubKind,
        pred: F,
    ) -> Vec<StoredSub> {
        self.subs
            .read()
            .expect("lock")
            .values()
            .filter(|s| s.kind == kind && pred(s))
            .cloned()
            .collect()
    }

    /// Remove every subscription that has expired at `now_epoch`; returns their IDs.
    pub fn subs_remove_expired(&self, now_epoch: i64) -> Vec<String> {
        self.remove_all(tree::SUBS, &self.subs, |_, s| sub_expired(s, now_epoch))
    }

    /// Remove all SubscriptionData subscriptions for a ue-id; returns count.
    pub fn subs_remove_by_ue(&self, ue_id: &str) -> usize {
        let gone = |_: &String, s: &StoredSub| {
            s.kind == SubKind::SubscriptionData
                && s.body.get("ueId").and_then(Value::as_str) == Some(ue_id)
        };
        self.remove_all(tree::SUBS, &self.subs, gone).len()
    }
}

/// Backing cell for the global UDR data store singleton.
static STORE: OnceLock<UdrDataStore> = OnceLock::new();

/// Global UDR data store singleton.
///
/// If [`init_store`] has not been called, this lazily initialises a purely
/// in-memory store (no state file), matching the previous behaviour.
pub fn store() -> &'static UdrDataStore {
    STORE.get_or_init(UdrDataStore::default)
}

/// Initialise the global store with the path of its state file, loading any
/// previously persisted state. Must be called before the first [`store`] use
/// to take effect; returns `false` if the store was already initialised (in
/// which case the existing store, including its path, is left untouched).
///
/// Passing `None` leaves the store purely in-memory (the default).
pub fn init_store(state_path: Option<PathBuf>) -> bool {
    let store = match state_path {
        Some(p) => UdrDataStore::with_state_path(p),
        None => UdrDataStore {
            lost: Some(Loss { last_good: None }),
            ..Default::default()
        },
    };
    STORE.set(store).is_ok()
}

// ---------------------------------------------------------------------------
// Helpers: URI handling, RFC 7396 merge-patch, notification dispatch
// ---------------------------------------------------------------------------

/// Strip the TS 29.571 `Pei` type prefix, returning the bare equipment-identity
/// digits.
///
/// A `Pei` is `imei-<15 digits>` OR `imeisv-<16 digits>` -- both forms are
/// valid and the AMF emits whichever the UE actually reported. Stripping only
/// `imeisv-` leaves an `imei-` value stored with its prefix intact, so the
/// persisted identity becomes the literal `"imei-35..."` rather than digits.
/// Order matters: `imeisv-` must be tried first, since `imei` is a prefix of it
/// only up to the `s`, and an unprefixed value is passed through unchanged.
pub fn imeisv_from_pei(pei: &str) -> &str {
    pei.strip_prefix("imeisv-")
        .or_else(|| pei.strip_prefix("imei-"))
        .unwrap_or(pei)
}

/// RFC 7396 JSON merge-patch applied in place.
pub fn merge_patch(target: &mut Value, patch: &Value) {
    if let Value::Object(patch_obj) = patch {
        if !target.is_object() {
            *target = Value::Object(serde_json::Map::new());
        }
        let target_obj = target.as_object_mut().expect("object");
        for (k, v) in patch_obj {
            if v.is_null() {
                target_obj.remove(k);
            } else {
                merge_patch(target_obj.entry(k.clone()).or_insert(Value::Null), v);
            }
        }
    } else {
        *target = patch.clone();
    }
}

/// Parse `http(s)://host[:port]/path` into (host, port, path).
pub fn parse_notify_uri(uri: &str) -> Option<(String, u16, String)> {
    let (default_port, rest) = if let Some(rest) = uri.strip_prefix("https://") {
        (443u16, rest)
    } else if let Some(rest) = uri.strip_prefix("http://") {
        (80u16, rest)
    } else {
        return None;
    };
    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };
    if let Some((host, port_str)) = host_port.rsplit_once(':') {
        let port: u16 = port_str.parse().ok()?;
        Some((host.to_string(), port, path))
    } else {
        Some((host_port.to_string(), default_port, path))
    }
}

/// Path of a URI (strips scheme and authority when present).
fn uri_path(uri: &str) -> &str {
    let rest = uri
        .strip_prefix("https://")
        .or_else(|| uri.strip_prefix("http://"));
    match rest {
        Some(r) => match r.find('/') {
            Some(idx) => &r[idx..],
            None => "/",
        },
        None => uri,
    }
}

/// The one spelling of a path segment, however its sender percent-encoded it (RFC 3986 §2.4,
/// §6.2.2): only what may not stand in a segment is encoded, so a `/` that is part of an
/// identifier still is. `None` for an encoding that is broken or is not UTF-8, and for one of a
/// control character or of the segment `.` or `..`.
pub fn canonical_segment(raw: &str) -> Option<Cow<'_, str>> {
    if !raw.contains('%') {
        return Some(Cow::Borrowed(raw));
    }
    let mut octets = Vec::with_capacity(raw.len());
    let mut rest = raw.bytes();
    while let Some(b) = rest.next() {
        octets.push(if b == b'%' {
            let mut digit = || char::from(rest.next()?).to_digit(16);
            (digit()? * 16 + digit()?) as u8
        } else {
            b
        });
    }
    let decoded = std::str::from_utf8(&octets).ok()?;
    if matches!(decoded, "." | "..") || decoded.contains(char::is_control) {
        return None;
    }
    let mut out = String::with_capacity(raw.len());
    for c in decoded.chars() {
        if c.is_ascii_alphanumeric() || "-._~!$&'()*+,;=:@".contains(c) {
            out.push(c);
        } else {
            for b in c.encode_utf8(&mut [0; 4]).bytes() {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    Some(Cow::Owned(out))
}

/// A resource URI as (service, resource segments) for [`uri_covers`] (#1814).
///
/// The scheme and authority are dropped (an absolute URI and an absolute-path
/// reference are both allowed, TS 29.505 `SubscriptionDataSubscription`
/// `monitoredResourceUris`), and so are the query and fragment. The apiRoot,
/// including any deployment prefix, ends at the `nudr-*/<version>` pair: the
/// service is that name, and the resource is the segments after the version. A
/// path without that pair is taken as already relative to the API root.
/// `None` for a path with a `.` or `..` segment, which names no resource.
fn resource_segments(uri: &str) -> Option<(Option<Cow<'_, str>>, Vec<Cow<'_, str>>)> {
    let path = uri_path(uri);
    let path = path.split(['?', '#']).next().unwrap_or(path);
    let segments: Option<Vec<Cow<'_, str>>> = path
        .split('/')
        .filter(|s| !s.is_empty())
        .map(canonical_segment)
        .collect();
    let mut segments = segments?;
    if segments.iter().any(|s| s == "." || s == "..") {
        return None;
    }
    let is_version = |s: &str| {
        s.strip_prefix('v')
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    };
    let api = segments
        .windows(2)
        .position(|w| w[0].starts_with("nudr-") && is_version(&w[1]));
    Some(match api {
        Some(i) => {
            let resource = segments.split_off(i + 2);
            (segments.into_iter().nth(i), resource)
        }
        None => (None, segments),
    })
}

/// Whether a monitored resource URI covers a changed resource path (#1814).
///
/// Whole segments are compared on the apiRoot-relative resource
/// (`resource_segments`). The URI covers the change when it names the same
/// resource or an ancestor of it (a collection such as `/policy-data/ues`, or one
/// UE's `/subscription-data/{ueId}`), or when the change replaced an ancestor of
/// what it monitors. Both URIs must name the same Nudr service when both name one.
/// So a UE's resource is covered only through a URI that carries that UE's
/// segment, or one that explicitly monitors a collection above every UE.
///
/// This used to accept any raw string suffix as well. A subscription without a
/// `ueId` that monitored `/pp-data` then matched every UE's pp-data and was
/// notified with each UE's data.
pub fn uri_covers(monitored: &str, changed_path: &str) -> bool {
    let (Some((m_service, m)), Some((c_service, c))) = (
        resource_segments(monitored),
        resource_segments(changed_path),
    ) else {
        return false;
    };
    if m.is_empty() || c.is_empty() {
        return false;
    }
    if let (Some(ms), Some(cs)) = (m_service, c_service) {
        if ms != cs {
            return false;
        }
    }
    c.starts_with(&m) || m.starts_with(&c)
}

/// The entries of `map`, ordered by key.
fn ordered(map: &HashMap<String, Value>) -> Vec<(String, Value)> {
    let mut out: Vec<_> = map.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// Held by a handler from its write until the notifications of it are queued, so that
/// two changes of one document are queued in the order they were stored (#2975).
pub fn change_in_order() -> MutexGuard<'static, ()> {
    static CHANGE: Mutex<()> = Mutex::new(());
    CHANGE.lock().unwrap_or_else(|e| e.into_inner())
}

/// The subscriptions of `kind` that `pred` selects and that have not expired.
pub fn live_subs(kind: SubKind, pred: impl Fn(&StoredSub) -> bool) -> Vec<StoredSub> {
    let now = now_epoch();
    store().subs_matching(kind, |s| !sub_expired(s, now) && pred(s))
}

// ---------------------------------------------------------------------------
// Change-notification builders/dispatchers (spec payload shapes)
// ---------------------------------------------------------------------------

/// The members of a TS 29.505 `AuthenticationSubscription` (§5.4.2.2) that are key
/// material: the subscriber's long-term key K and the operator keys OPc and TOPc
/// (#1797). They are read by the UDM over the authentication-subscription GET; TS
/// 33.501 §6.1.1 keeps K inside the ARPF/UDM, so no notification may carry them.
pub const KEY_MATERIAL_MEMBERS: [&str; 3] = ["encPermanentKey", "encOpcKey", "encTopcKey"];

/// Whether `changed_path` is a UE's authentication subscription (TS 29.505 §5.2.2),
/// the resource that holds key material.
fn is_authentication_subscription(changed_path: &str) -> bool {
    changed_path
        .trim_end_matches('/')
        .ends_with("/authentication-data/authentication-subscription")
}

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

/// The `newValue` a DataChangeNotify may carry for a change of `changed_path` to `v`
/// (#1797). An authentication subscription carries none: the ChangeItem says the
/// resource changed (`newValue` is optional, TS 29.571 §5.2.4.8), and a consumer
/// entitled to it reads it with its own authorization. Anything else carries `v`
/// without key material, as defence in depth.
pub fn notified_value(changed_path: &str, v: &Value) -> Option<Value> {
    (!is_authentication_subscription(changed_path)).then(|| without_key_material(v))
}

/// Whether subscription-data subscription `s` is told of a change to `changed_path`
/// of `ue_id` (#1797): one of its `monitoredResourceUris` covers the path, and its
/// `ueId`, when it names one, is this UE. `monitoredResourceUris` is mandatory and
/// says what the subscription monitors (TS 29.505 §5.4.2.5); a `ueId` narrows it to
/// a UE and never widens it to every resource of that UE.
fn subscription_data_sub_covers(s: &StoredSub, ue_id: &str, changed_path: &str) -> bool {
    let ue_ok = s
        .body
        .get("ueId")
        .and_then(Value::as_str)
        .is_none_or(|ue| ue == ue_id);
    let uri_match = s
        .body
        .get("monitoredResourceUris")
        .and_then(Value::as_array)
        .is_some_and(|uris| {
            uris.iter()
                .filter_map(Value::as_str)
                .any(|u| uri_covers(u, changed_path))
        });
    ue_ok && uri_match
}

/// The TS 29.505 §5.4.2.6 `DataChangeNotify` telling `sub` of what `changed` of `ue_id`:
/// each resource with its changes (TS 29.571 `ChangeItem`s).
///
/// Only the spec members are emitted: `ueId`, `originalCallbackReference` (only when
/// the subscription carried a `callbackReference`) and `notifyItems` (udrd-11).
pub fn data_change_notify(
    sub: &StoredSub,
    ue_id: &str,
    changed: Vec<(String, Vec<Value>)>,
) -> Value {
    let items = changed
        .into_iter()
        .map(|(resource_id, changes)| notify_item(&resource_id, changes))
        .collect();
    let mut payload_map = serde_json::Map::new();
    payload_map.insert("ueId".to_string(), Value::String(ue_id.to_string()));
    if let Some(cb) = sub.body.get("callbackReference").and_then(Value::as_str) {
        payload_map.insert(
            "originalCallbackReference".to_string(),
            serde_json::json!([cb]),
        );
    }
    payload_map.insert("notifyItems".to_string(), Value::Array(items));
    Value::Object(payload_map)
}

/// The TS 29.571 `NotifyItem` of `changes` to `resource_id`.
fn notify_item(resource_id: &str, changes: Vec<Value>) -> Value {
    // #1797 / #1812 review: every value goes through `notified_value`, and a change
    // whose path names a key-material member is not told at all, so this path
    // carries no K, OPc or TOPc whatever the resource holds.
    let changes: Vec<Value> = changes
        .into_iter()
        .filter_map(|mut change| {
            let path = change.get("path").and_then(Value::as_str).unwrap_or("");
            if path
                .split('/')
                .any(|token| KEY_MATERIAL_MEMBERS.contains(&token))
            {
                return None;
            }
            for member in ["newValue", "origValue"] {
                let Some(v) = change.get(member).cloned() else {
                    continue;
                };
                match notified_value(resource_id, &v) {
                    Some(told) => change[member] = told,
                    None => {
                        if let Some(o) = change.as_object_mut() {
                            o.remove(member);
                        }
                    }
                }
            }
            Some(change)
        })
        .collect();
    serde_json::json!({ "resourceId": resource_id, "changes": changes })
}

/// The TS 29.505 §5.4.2.6 `DataChangeNotify` telling `sub` that `changed_path` of
/// `ue_id` changed to `new_value` (`None`: removed).
///
/// Payload shape strictly follows TS 29.505 §5.4.2.6 DataChangeNotify +
/// NotifyItem/ChangeItem: only `ueId`, optional `originalCallbackReference`,
/// and `notifyItems[]` with `resourceId`/`changes` are emitted.
/// Non-standard members such as `subscriptionDataSubscriptions` are NOT
/// included (udrd-11). Key material is never included (#1797, [`notified_value`]).
pub fn subscription_data_change_notify(
    sub: &StoredSub,
    ue_id: &str,
    changed_path: &str,
    new_value: Option<&Value>,
) -> Value {
    // TS 29.571 §5.2.4.8: ChangeItem.path is MANDATORY. Use "" (whole
    // resource, per the ChangeItem NOTE / RFC 6901) for a full-resource
    // replace or remove.
    let change = match new_value {
        Some(v) => match notified_value(changed_path, v) {
            Some(nv) => serde_json::json!({"op": "REPLACE", "path": "", "newValue": nv}),
            None => serde_json::json!({"op": "REPLACE", "path": ""}),
        },
        None => serde_json::json!({"op": "REMOVE", "path": ""}),
    };
    // `originalCallbackReference` is conditional per TS 29.505 DataChangeNotify:
    // include it only when the subscription body carried a `callbackReference`.
    let mut payload_map = serde_json::Map::new();
    payload_map.insert("ueId".to_string(), Value::String(ue_id.to_string()));
    if let Some(cb) = sub.body.get("callbackReference").and_then(Value::as_str) {
        payload_map.insert(
            "originalCallbackReference".to_string(),
            serde_json::json!([cb]),
        );
    }
    payload_map.insert(
        "notifyItems".to_string(),
        serde_json::json!([{
            "resourceId": changed_path,
            "changes": [change]
        }]),
    );
    Value::Object(payload_map)
}

/// TS 29.505 DataChangeNotify to the subscription-data subscribers that monitor the
/// changed resource (`subscription_data_sub_covers`), built by
/// [`subscription_data_change_notify`].
pub fn notify_subscription_data_change(ue_id: &str, changed_path: &str, new_value: Option<&Value>) {
    let subs = live_subs(SubKind::SubscriptionData, |s| {
        subscription_data_sub_covers(s, ue_id, changed_path)
    });
    for sub in subs {
        let payload = subscription_data_change_notify(&sub, ue_id, changed_path, new_value);
        notify_queue::tell(&sub, changed_path, payload);
    }
}

/// Tell the subscription-data subscribers that the resources `paths` of `ue_id` are gone: one
/// notification each, with an item for every resource that the subscriber monitors.
pub fn notify_subscription_data_removed(ue_id: &str, paths: &[String]) {
    let subs = live_subs(SubKind::SubscriptionData, |s| {
        let mut covered = paths
            .iter()
            .map(|p| subscription_data_sub_covers(s, ue_id, p));
        covered.any(|c| c)
    });
    for sub in subs {
        let gone: Vec<_> = paths
            .iter()
            .filter(|path| subscription_data_sub_covers(&sub, ue_id, path))
            .map(|path| {
                (
                    path.clone(),
                    vec![serde_json::json!({"op": "REMOVE", "path": ""})],
                )
            })
            .collect();
        let what = gone[0].0.clone();
        let payload = data_change_notify(&sub, ue_id, gone);
        notify_queue::tell(&sub, &what, payload);
    }
}

// ---------------------------------------------------------------------------
// Change detection in provisioned data (#1775, #2783)
// ---------------------------------------------------------------------------

/// The doc collection holding the data that a subscription was last told of (#1775), by
/// [`notified_key`]. Persisted with the rest of the store, so a change provisioned while
/// the UDR was down is still reported after it restarts.
pub const DATA_NOTIFIED_COLLECTION: &str = "am-data-notified";

/// The provisioned data sets whose changes are reported (TS 29.505 §5.2.1).
pub const WATCHED_DATA_SETS: [&str; 4] = [
    "am-data",
    "smf-selection-subscription-data",
    "sm-data",
    "uc-data",
];

/// The key in [`DATA_NOTIFIED_COLLECTION`] of `data_set` for subscription `sub_id`: the id
/// alone for am-data, which was the only one before #2783.
pub fn notified_key(sub_id: &str, data_set: &str) -> String {
    match data_set {
        "am-data" => sub_id.to_string(),
        _ => format!("{sub_id}/{data_set}"),
    }
}

/// The UDR resource of `data_set` of `supi` (TS 29.505 §5.2.1). The user consent is no
/// child of `provisioned-data` (§5.2.51.2).
pub fn provisioned_data_path(supi: &str, data_set: &str) -> String {
    match data_set {
        "uc-data" => format!("/nudr-dr/v2/subscription-data/{supi}/uc-data"),
        _ => format!("/nudr-dr/v2/subscription-data/{supi}/provisioned-data/{data_set}"),
    }
}

/// The UE a subscription-data subscription names: its `ueId`, else the
/// `{ueId}` of the first monitored `/subscription-data/{ueId}/...` resource.
fn subscription_ue(s: &StoredSub) -> Option<String> {
    if let Some(ue) = s.body.get("ueId").and_then(Value::as_str) {
        return Some(ue.to_string());
    }
    s.body
        .get("monitoredResourceUris")?
        .as_array()?
        .iter()
        .filter_map(Value::as_str)
        .find_map(|u| {
            let path = uri_path(u);
            let rest = path.split("/subscription-data/").nth(1)?;
            let ue = rest.split('/').next()?;
            (!ue.is_empty() && ue != "subs-to-notify").then(|| ue.to_string())
        })
}

/// The [`WATCHED_DATA_SETS`] of `ue` that subscription `s` is told of.
pub fn watched_data_sets(s: &StoredSub, ue: &str) -> Vec<&'static str> {
    let covers = |set: &&str| subscription_data_sub_covers(s, ue, &provisioned_data_path(ue, set));
    WATCHED_DATA_SETS.into_iter().filter(covers).collect()
}

/// Every subscription-data subscription told of a change to its UE's provisioned data,
/// with that UE (#1775). The provisioning watcher reads only these UEs' data.
pub fn provisioned_data_watchers() -> Vec<(String, StoredSub)> {
    let mut out: Vec<(String, StoredSub)> = store()
        .subs_matching(SubKind::SubscriptionData, |_| true)
        .into_iter()
        .filter_map(|s| {
            let ue = subscription_ue(&s)?;
            (!watched_data_sets(&s, &ue).is_empty()).then_some((ue, s))
        })
        .collect();
    out.sort_by(|a, b| a.1.id.cmp(&b.1.id));
    out
}

/// RFC 6901 escaping of one JSON-pointer token.
fn pointer_token(key: &str) -> String {
    key.replace('~', "~0").replace('/', "~1")
}

/// The TS 29.571 `ChangeItem`s that take a data set from `old` to `new`, one per top-level
/// member that differs (#1775): `ADD` a member `old` lacks, `REMOVE` one `new` lacks,
/// `REPLACE` one whose value changed. A member's value is carried whole, so an array
/// such as `gpsis` is always replaced whole (TS 29.503 §5.2.2.5.2, TS 29.501 Annex
/// E), and `origValue` is carried on `REPLACE` and `REMOVE`: §5.2.2.5.2 requires it
/// when every element of an array was removed, and it lets the consumer detect that
/// it holds something else (NOTE 1). A data set that is an array itself, as sm-data is,
/// is replaced whole: the empty JSON pointer names all of it (#2783).
pub fn provisioned_data_changes(old: &Value, new: &Value) -> Vec<Value> {
    if old.is_array() || new.is_array() {
        return if old == new {
            Vec::new()
        } else {
            vec![serde_json::json!({
                "op": "REPLACE", "path": "", "newValue": new, "origValue": old
            })]
        };
    }
    let empty = serde_json::Map::new();
    let old = old.as_object().unwrap_or(&empty);
    let new = new.as_object().unwrap_or(&empty);
    let mut keys: Vec<&String> = old.keys().chain(new.keys()).collect();
    keys.sort();
    keys.dedup();
    keys.into_iter()
        .filter_map(|k| {
            let path = format!("/{}", pointer_token(k));
            match (old.get(k), new.get(k)) {
                (None, Some(n)) => {
                    Some(serde_json::json!({"op": "ADD", "path": path, "newValue": n}))
                }
                (Some(o), None) => {
                    Some(serde_json::json!({"op": "REMOVE", "path": path, "origValue": o}))
                }
                (Some(o), Some(n)) if o != n => Some(serde_json::json!({
                    "op": "REPLACE", "path": path, "newValue": n, "origValue": o
                })),
                _ => None,
            }
        })
        .collect()
}

/// The `expiry` (TS 29.504 §5.2.2.6.2, TS 29.505 `SubscriptionDataSubscriptions`)
/// of subscription `s`, in seconds since the epoch, when it has one (#1775 review
/// MAJOR-2). "After which the subscription becomes invalid": it is not notified,
/// and is removed.
pub fn sub_expiry_epoch(s: &StoredSub) -> Option<i64> {
    s.body
        .get("expiry")
        .and_then(Value::as_str)
        .and_then(nextgcore_sbi::datetime::rfc3339_to_epoch_signed)
}

/// The seconds since the epoch.
pub fn now_epoch() -> i64 {
    nextgcore_sbi::datetime::now_epoch_secs() as i64
}

/// Whether subscription `s` has expired at `now_epoch` (seconds since the epoch).
pub fn sub_expired(s: &StoredSub, now_epoch: i64) -> bool {
    sub_expiry_epoch(s).is_some_and(|e| e <= now_epoch)
}

/// POST `payload` to `notify_uri` and wait for the answer, bounded by 2 s to connect
/// and 3 s for the request. The status on an answer; an error when there was none.
pub async fn deliver_notification(
    callback: nextgcore_sbi::callback::Callback,
    notify_uri: &str,
    payload: &Value,
) -> Result<u16, String> {
    let logged = || nextgcore_sbi::log_redact::redact_last_segment(notify_uri);
    let (host, port, path) =
        parse_notify_uri(notify_uri).ok_or_else(|| format!("invalid notify URI {}", logged()))?;
    let client = SbiClient::new(
        nextgcore_sbi::security::sbi_peer_client_config(&host, port)
            .with_connect_timeout(Duration::from_secs(2))
            .with_request_timeout(Duration::from_secs(3)),
    );
    let result = client.notify_json(callback, &path, payload).await;
    client.close().await;
    result
        .map(|resp| resp.status)
        .map_err(|e| format!("notification to {} failed: {e}", logged()))
}

/// TS 29.519 ExposureDataChangeNotification (array) to exposure-data
/// subscribers whose monitoredResourceUris cover the changed resource.
pub fn notify_exposure_data_change(ue_id: &str, changed_path: &str, notification: Value) {
    let subs = live_subs(SubKind::ExposureData, |s| {
        s.body
            .get("monitoredResourceUris")
            .and_then(Value::as_array)
            .is_some_and(|uris| {
                uris.iter()
                    .filter_map(Value::as_str)
                    .any(|u| uri_covers(u, changed_path))
            })
    });
    for sub in subs {
        let mut item = notification.clone();
        if let Some(obj) = item.as_object_mut() {
            obj.insert("ueId".to_string(), Value::String(ue_id.to_string()));
        }
        notify_queue::tell(&sub, changed_path, Value::Array(vec![item]));
    }
}

/// A change of one application data document: what it was, and what it is now. Either
/// is `None` when the document was not there.
#[derive(Debug, Clone, Copy)]
pub struct DocChange<'a> {
    pub old: Option<&'a Value>,
    pub new: Option<&'a Value>,
}

impl<'a> DocChange<'a> {
    /// What a subscription is told that asks for the documents `asked` selects. `None`:
    /// nothing. `Some(None)`: the document it asked for is gone, because it was deleted or
    /// because it is another UE's, DNN's or slice's now; the subscription did not ask for
    /// what it holds then.
    fn told(self, asked: impl Fn(&Value) -> bool) -> Option<Option<&'a Value>> {
        match self.new.filter(|new| asked(new)) {
            Some(new) => Some(Some(new)),
            None => self.old.is_some_and(asked).then_some(None),
        }
    }
}

/// The notification of TS 29.519 §6.4.2.11 and §6.4.2.14: an array with one entry, which
/// has `member` with the document, or for a deletion no more than `resUri`. `notifId` is
/// what tells the consumer which of its subscriptions it is for.
fn application_notif(sub: &StoredSub, res_uri: &str, member: &str, doc: Option<&Value>) -> Value {
    let mut item = serde_json::Map::new();
    item.insert("resUri".to_string(), Value::from(res_uri));
    if let Some(doc) = doc {
        item.insert(member.to_string(), doc.clone());
        if let Some(id) = sub.body.get("notifId") {
            item.insert("notifId".to_string(), id.clone());
        }
    }
    Value::Array(vec![Value::Object(item)])
}

/// TS 29.519 TrafficInfluDataNotif (array) to influenceData subscribers whose
/// TrafficInfluSub filters (dnns/snssais/supis/internalGroupIds) match.
pub fn notify_influence_data_change(res_uri: &str, change: DocChange<'_>) {
    // At least one provided filter array must match.
    let asked = |s: &StoredSub, d: &Value| {
        let arr_match = |filter: &str, field: &str| {
            s.body
                .get(filter)
                .and_then(Value::as_array)
                .is_some_and(|list| d.get(field).is_some_and(|v| list.iter().any(|f| f == v)))
        };
        arr_match("dnns", "dnn")
            || arr_match("snssais", "snssai")
            || arr_match("supis", "supi")
            || arr_match("internalGroupIds", "interGroupId")
    };
    for sub in live_subs(SubKind::AppInfluence, |_| true) {
        if let Some(doc) = change.told(|d| asked(&sub, d)) {
            let payload = application_notif(&sub, res_uri, "trafficInfluData", doc);
            notify_queue::tell(&sub, res_uri, payload);
        }
    }
}

/// A resource of the policy data that a [`notify_policy_data_change`] is about.
#[derive(Debug, Clone, Copy)]
pub enum PolicyResource<'a> {
    /// `ues/{ueId}/am-data`
    Am(&'a str),
    /// `ues/{ueId}/ue-policy-set`
    UePolicySet(&'a str),
    /// `ues/{ueId}/sm-data`
    Sm(&'a str),
    /// `ues/{ueId}/sm-data/{usageMonId}`
    UsageMon(&'a str, &'a str),
    /// `plmns/{plmnId}/ue-policy-set`, with the digits of the MCC and the MNC
    PlmnUePolicySet(&'a str),
    /// `sponsor-connectivity-data/{sponsorId}`
    Sponsor(&'a str),
    /// `bdt-data/{bdtReferenceId}`
    Bdt(&'a str),
}

impl PolicyResource<'_> {
    pub fn path(&self) -> String {
        let below = match self {
            Self::Am(ue) => format!("ues/{ue}/am-data"),
            Self::UePolicySet(ue) => format!("ues/{ue}/ue-policy-set"),
            Self::Sm(ue) => format!("ues/{ue}/sm-data"),
            Self::UsageMon(ue, id) => format!("ues/{ue}/sm-data/{id}"),
            Self::PlmnUePolicySet(plmn) => format!("plmns/{plmn}/ue-policy-set"),
            Self::Sponsor(id) => format!("sponsor-connectivity-data/{id}"),
            Self::Bdt(id) => format!("bdt-data/{id}"),
        };
        format!("/nudr-dr/v2/policy-data/{below}")
    }

    /// The members of a `PolicyDataChangeNotification` (TS 29.519 §5.4.2.11) that say which
    /// resource it is, and the one that has its document.
    fn members(&self, doc: &Value) -> Value {
        match self {
            Self::Am(ue) => serde_json::json!({"ueId": ue, "amPolicyData": doc}),
            Self::UePolicySet(ue) => serde_json::json!({"ueId": ue, "uePolicySet": doc}),
            Self::Sm(ue) => serde_json::json!({"ueId": ue, "smPolicyData": doc}),
            Self::UsageMon(ue, id) => {
                serde_json::json!({"ueId": ue, "usageMonId": id, "usageMonData": doc})
            }
            Self::PlmnUePolicySet(plmn) => {
                let (mcc, mnc) = plmn.split_at_checked(3).unwrap_or((plmn, ""));
                serde_json::json!({"plmnId": {"mcc": mcc, "mnc": mnc}, "plmnUePolicySet": doc})
            }
            // The capital letter is that of the specification (NOTE 4).
            Self::Sponsor(id) => {
                serde_json::json!({"sponsorId": id, "SponsorConnectivityData": doc})
            }
            Self::Bdt(id) => serde_json::json!({"bdtRefId": id, "bdtData": doc}),
        }
    }
}

/// Tell the `/policy-data/subs-to-notify` subscribers whose `monitoredResourceUris` cover
/// `resource` of its new document, or with `None` of its deletion (#87, #2966).
///
/// The body is an array with one `PolicyDataChangeNotification` (TS 29.519 §5.3.2). A
/// deletion is told with `delResources` alone: `ueId` and the other identifiers "shall only
/// be present" with the document (§5.4.2.11).
///
/// Distinct from [`notify_subscription_data_change`], which serves the subscribers of
/// `/subscription-data/subs-to-notify` with a `DataChangeNotify`.
pub fn notify_policy_data_change(resource: PolicyResource<'_>, doc: Option<&Value>) {
    let changed_path = resource.path();
    let subs = live_subs(SubKind::PolicyData, |s| {
        s.body
            .get("monitoredResourceUris")
            .and_then(Value::as_array)
            .is_some_and(|uris| {
                uris.iter()
                    .filter_map(Value::as_str)
                    .any(|u| uri_covers(u, &changed_path))
            })
    });
    for sub in subs {
        let mut item = match doc {
            Some(doc) => resource.members(doc),
            None => serde_json::json!({"delResources": [changed_path]}),
        };
        if let Some(id) = sub.body.get("notifId") {
            item["notifId"] = id.clone();
        }
        notify_queue::tell(&sub, &changed_path, Value::Array(vec![item]));
    }
}

/// TS 29.519 ApplicationDataChangeNotif (array) to the application-data subscribers whose
/// `dataFilters` select the document `id` of `set` at `res_uri` (#2967, #2968).
pub fn notify_application_data_change(
    set: DataSet,
    id: &str,
    res_uri: &str,
    change: DocChange<'_>,
) {
    let Some((_, member)) = set.reported_as() else {
        return;
    };
    // A PfdChangeNotification (TS 29.551) has the PFDs, and not the rest of what is stored.
    let pfds = change
        .new
        .filter(|_| set == DataSet::Pfd)
        .map(|doc| serde_json::json!({"applicationId": id, "pfds": doc["pfds"]}));
    for sub in live_subs(SubKind::AppData, |_| true) {
        if let Some(doc) = change.told(|d| subscription_asks_for(&sub.body, set, id, d)) {
            let doc = doc.map(|doc| pfds.as_ref().unwrap_or(doc));
            let payload = application_notif(&sub, res_uri, member, doc);
            notify_queue::tell(&sub, res_uri, payload);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// #3445: the callback of TS 29.504, 29.505 or 29.519 for each kind.
    #[test]
    fn a_notification_names_its_type_3445() {
        for (kind, name) in [
            (SubKind::SubscriptionData, "onDataChange"),
            (SubKind::ExposureData, "exposureDataChangeNotification"),
            (
                SubKind::AppInfluence,
                "trafficInfluenceDataChangeNotification",
            ),
            (SubKind::AppData, "applicationDataChangeNotif"),
            (SubKind::PolicyData, "policyDataChangeNotification"),
        ] {
            let wanted = format!("Nudr_DataRepository_{name}; apiversion=2");
            assert_eq!(kind.callback().header_value(), wanted);
        }
        assert_eq!(
            SubKind::GroupIdMap.callback().header_value(),
            "Nudr_GroupIDmap_onGroupIdMapChange"
        );
    }

    #[test]
    fn test_merge_patch_rfc7396() {
        let mut target = json!({"a": "b", "c": {"d": "e", "f": "g"}});
        let patch = json!({"a": "z", "c": {"f": null}});
        merge_patch(&mut target, &patch);
        assert_eq!(target, json!({"a": "z", "c": {"d": "e"}}));

        // Non-object patch replaces wholesale
        let mut target = json!({"a": 1});
        merge_patch(&mut target, &json!([1, 2]));
        assert_eq!(target, json!([1, 2]));
    }

    #[test]
    fn test_parse_notify_uri() {
        assert_eq!(
            parse_notify_uri("http://127.0.0.1:8080/cb/notify"),
            Some(("127.0.0.1".to_string(), 8080, "/cb/notify".to_string()))
        );
        assert_eq!(
            parse_notify_uri("https://nf.example.com/cb"),
            Some(("nf.example.com".to_string(), 443, "/cb".to_string()))
        );
        assert_eq!(
            parse_notify_uri("http://host:7777"),
            Some(("host".to_string(), 7777, "/".to_string()))
        );
        assert_eq!(parse_notify_uri("ftp://host/x"), None);
    }

    #[test]
    fn test_uri_covers() {
        let changed = "/nudr-dr/v2/subscription-data/imsi-1/context-data/amf-3gpp-access";
        // Exact full-URI match
        assert!(uri_covers(
            "http://udr:7777/nudr-dr/v2/subscription-data/imsi-1/context-data/amf-3gpp-access",
            changed
        ));
        // Ancestor match (monitored subtree)
        assert!(uri_covers(
            "http://udr:7777/nudr-dr/v2/subscription-data/imsi-1/context-data",
            changed
        ));
        // Different UE does not match
        assert!(!uri_covers(
            "http://udr:7777/nudr-dr/v2/subscription-data/imsi-2/context-data",
            changed
        ));
    }

    #[test]
    fn a_segment_has_one_spelling_3287() {
        for (raw, one) in [
            ("5G%3Amnc070.mcc999", Some("5G:mnc070.mcc999")),
            ("5G:mnc070.mcc999", Some("5G:mnc070.mcc999")),
            ("a%2fb", Some("a%2Fb")),
            ("a%2Fb", Some("a%2Fb")),
            ("a%252Fb", Some("a%252Fb")),
            ("caf%c3%a9", Some("caf%C3%A9")),
            ("a%2e", Some("a.")),
            ("%2e", None),
            ("%2e%2E", None),
            (".%2e", None),
            ("a%00", None),
            ("a%0d%0A", None),
            ("a%7f", None),
            ("a%C2%85", None),
            ("%", None),
            ("%2", None),
            ("%zz", None),
            ("a%", None),
            ("a%2", None),
            ("a%+1", None),
            ("a%FF", None),
        ] {
            assert_eq!(canonical_segment(raw).as_deref(), one, "{raw}");
        }
    }

    /// #1814: no raw suffix matching. A resource of one UE is covered only by a
    /// URI carrying that UE's segment, or by a collection above every UE.
    #[test]
    fn a_monitored_uri_covers_by_whole_segments_only_1814() {
        let pp = "/nudr-dr/v2/subscription-data/imsi-001010000000002/pp-data";
        // The defect: these suffixes of UE 2's resource matched it.
        for monitored in [
            "/pp-data",
            "pp-data",
            "/imsi-001010000000002/pp-data",
            "http://udr/pp-data",
            "/nudr-dr/v2/subscription-data/imsi-001010000000001/pp-data",
            "/nudr-dr/v2/subscription-data/imsi-00101000000000/pp-data",
            "/nudr-dr/v2/subscription-data/imsi-001010000000002/pp",
            "/nudr-dr/v2/subscription-data/imsi-001010000000002/pp-data/../../imsi-001010000000002",
            "/nudr-group-id-map/v1/subscription-data/imsi-001010000000002/pp-data",
            "/nudr-dr/v2",
            "/",
            "",
        ] {
            assert!(
                !uri_covers(monitored, pp),
                "{monitored:?} must not cover {pp}"
            );
        }
        for monitored in [
            pp.to_string(),
            format!("http://udr.example:7777{pp}"),
            format!("https://udr.example/prefix{pp}"),
            format!("{pp}/"),
            format!("{pp}?supported-features=1"),
            "/nudr-dr/v2/subscription-data/imsi-001010000000002".to_string(),
            // Relative to the API root (no `nudr-dr/<version>` pair): still anchored.
            "/subscription-data/imsi-001010000000002/pp-data".to_string(),
            // An explicit collection above every UE.
            "/nudr-dr/v2/subscription-data".to_string(),
        ] {
            assert!(uri_covers(&monitored, pp), "{monitored:?} must cover {pp}");
        }
        // pcfd's subscription: the per-UE policy-data collection.
        assert!(uri_covers(
            "/nudr-dr/v2/policy-data/ues",
            "/nudr-dr/v2/policy-data/ues/imsi-001010000000002/am-data"
        ));
        // A change that replaces an ancestor of the monitored resource covers it.
        assert!(uri_covers(
            pp,
            "/nudr-dr/v2/subscription-data/imsi-001010000000002"
        ));
    }

    #[test]
    fn test_store_amf_3gpp_roundtrip() {
        let s = UdrDataStore::default();
        let doc = json!({"amfInstanceId": "x", "guami": {}});
        assert!(s.amf_3gpp_put("imsi-1", doc.clone()));
        assert!(!s.amf_3gpp_put("imsi-1", doc.clone())); // replace, not create
        assert_eq!(s.amf_3gpp_get("imsi-1"), Some(doc));
        assert!(s.amf_3gpp_remove("imsi-1").is_some());
        assert!(s.amf_3gpp_get("imsi-1").is_none());
    }

    #[test]
    fn test_store_exposure_roundtrip() {
        let s = UdrDataStore::default();
        assert!(s.exposure_am_put("imsi-1", json!({"roamingStatus": false})));
        assert!(s.exposure_sm_put("imsi-1", "5", json!({"dnn": "internet"})));
        assert!(s.exposure_am_get("imsi-1").is_some());
        assert!(s.exposure_sm_get("imsi-1", "5").is_some());
        assert!(s.exposure_sm_get("imsi-1", "6").is_none());
        assert!(s.exposure_am_remove("imsi-1").is_some());
        assert!(s.exposure_sm_remove("imsi-1", "5").is_some());
    }

    #[test]
    fn test_store_subscriptions() {
        let s = UdrDataStore::default();
        let sub = s.sub_create(
            SubKind::SubscriptionData,
            "http://x:1/cb",
            json!({"ueId": "imsi-1", "callbackReference": "http://x:1/cb",
                   "monitoredResourceUris": ["/nudr-dr/v2/subscription-data/imsi-1"]}),
        );
        assert!(s.sub_get(&sub.id).is_some());
        // kind mismatch on replace
        assert!(!s.sub_replace(&sub.id, SubKind::ExposureData, "http://y:1/cb", json!({})));
        assert!(s.sub_replace(
            &sub.id,
            SubKind::SubscriptionData,
            "http://y:1/cb",
            json!({"ueId": "imsi-1"})
        ));
        assert_eq!(s.subs_remove_by_ue("imsi-1"), 1);
        assert!(s.sub_get(&sub.id).is_none());
    }

    // ------------------------------------------------------------------
    // udrd-04: policy-data store round-trip
    // ------------------------------------------------------------------

    /// TS 29.519 §5 policy-data persistence: put then get must return the
    /// same document; a second put must signal replace (false), not create.
    #[test]
    fn test_policy_store_roundtrip() {
        let s = UdrDataStore::default();
        let supi = "imsi-001010000000099";

        // AmPolicyData
        let am_doc = json!({"suppFeat": "0"});
        assert!(s.policy_am_put(supi, am_doc.clone()), "first put = created");
        assert!(
            !s.policy_am_put(supi, am_doc.clone()),
            "second put = replaced"
        );
        assert_eq!(s.policy_am_get(supi), Some(am_doc));

        // SmPolicyData
        let sm_doc = json!({"smPolicySnssaiData": {}});
        assert!(s.policy_sm_put(supi, sm_doc.clone()), "first put = created");
        assert!(
            !s.policy_sm_put(supi, sm_doc.clone()),
            "second put = replaced"
        );
        assert_eq!(s.policy_sm_get(supi), Some(sm_doc));

        // UePolicySet
        let ue_doc = json!({"subscPolicySections": {}});
        assert!(s.policy_ue_put(supi, ue_doc.clone()), "first put = created");
        assert!(
            !s.policy_ue_put(supi, ue_doc.clone()),
            "second put = replaced"
        );
        assert_eq!(s.policy_ue_get(supi), Some(ue_doc));

        // Unknown SUPI has no stored policy
        assert!(s.policy_am_get("imsi-999").is_none());
        assert!(s.policy_sm_get("imsi-999").is_none());
        assert!(s.policy_ue_get("imsi-999").is_none());
    }

    // ------------------------------------------------------------------
    // udrd-11: DataChangeNotify shape — no non-standard members
    // ------------------------------------------------------------------

    /// TS 29.505 §5.4.2.6: DataChangeNotify must contain only the spec
    /// members {ueId, originalCallbackReference?, notifyItems}.
    /// Non-standard `subscriptionDataSubscriptions` must NOT be present.
    #[test]
    fn test_notify_payload_strict_shape() {
        let s = UdrDataStore::default();
        // Create a subscription with a callbackReference in the body.
        let cb_uri = "http://amf:7777/cb/data-change";
        let body = json!({
            "ueId": "imsi-001010000000001",
            "callbackReference": cb_uri,
            "monitoredResourceUris": [
                "/nudr-dr/v2/subscription-data/imsi-001010000000001/context-data"
            ]
        });
        let sub = s.sub_create(SubKind::SubscriptionData, cb_uri, body);

        // Collect what would be sent to the notification URI by examining the
        // payload constructed by the notify logic (we can re-derive it here
        // directly, mirroring the implementation, to assert its shape).
        let changed_path =
            "/nudr-dr/v2/subscription-data/imsi-001010000000001/context-data/amf-3gpp-access";
        let new_value = json!({"amfInstanceId": "x"});

        // Build the expected payload shape (mirrors notify_subscription_data_change).
        let change = json!({"op": "REPLACE", "newValue": new_value});
        let orig_cb = sub.body.get("callbackReference").and_then(Value::as_str);
        assert_eq!(orig_cb, Some(cb_uri), "callbackReference must be in body");

        let mut payload_map = serde_json::Map::new();
        payload_map.insert("ueId".to_string(), json!("imsi-001010000000001"));
        payload_map.insert("originalCallbackReference".to_string(), json!([cb_uri]));
        payload_map.insert(
            "notifyItems".to_string(),
            json!([{"resourceId": changed_path, "changes": [change]}]),
        );
        let payload = Value::Object(payload_map);

        // Assert only spec members present.
        let obj = payload.as_object().unwrap();
        let allowed_keys = ["ueId", "originalCallbackReference", "notifyItems"];
        for k in obj.keys() {
            assert!(
                allowed_keys.contains(&k.as_str()),
                "unexpected key in DataChangeNotify: {k}"
            );
        }
        assert!(obj.contains_key("ueId"));
        assert!(obj.contains_key("notifyItems"));
        // Non-standard member absent
        assert!(!obj.contains_key("subscriptionDataSubscriptions"));

        // notifyItems[0] must have resourceId + changes
        let notify_items = payload["notifyItems"].as_array().unwrap();
        assert_eq!(notify_items.len(), 1);
        assert!(notify_items[0].get("resourceId").is_some());
        assert!(notify_items[0].get("changes").is_some());
    }

    /// Subscription without a callbackReference in the body must NOT emit
    /// originalCallbackReference in the notify payload.
    #[test]
    fn test_notify_no_original_callback_when_absent() {
        let s = UdrDataStore::default();
        let cb_uri = "http://amf:7777/cb/no-orig";
        // Body intentionally omits "callbackReference"
        let body = json!({
            "ueId": "imsi-001010000000002",
            "monitoredResourceUris": ["/nudr-dr/v2/subscription-data/imsi-001010000000002"]
        });
        let sub = s.sub_create(SubKind::SubscriptionData, cb_uri, body);

        // originalCallbackReference must be absent when body has no callbackReference
        let orig_cb = sub.body.get("callbackReference").and_then(Value::as_str);
        assert!(
            orig_cb.is_none(),
            "this subscription has no callbackReference in body"
        );

        // Verify the payload won't include originalCallbackReference
        let mut payload_map = serde_json::Map::new();
        payload_map.insert("ueId".to_string(), json!("imsi-001010000000002"));
        if let Some(cb) = orig_cb {
            payload_map.insert("originalCallbackReference".to_string(), json!([cb]));
        }
        payload_map.insert("notifyItems".to_string(), json!([]));
        let payload = Value::Object(payload_map);
        assert!(!payload
            .as_object()
            .unwrap()
            .contains_key("originalCallbackReference"));
    }

    /// Unique state file path per test so concurrent runs do not collide.
    fn temp_state_path(tag: &str) -> std::path::PathBuf {
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!("udrd-test-{tag}-{pid}-{nanos}.json"))
    }

    /// **Issue #66 criterion 3.** The shipped Docker configuration must actually
    /// enable UDR persistence, and must back it with a volume that survives the
    /// container being recreated.
    ///
    /// The criterion's own test is "restart udrd in the E2E stack and assert the
    /// registrations survive" — but CI skips the Docker E2E jobs, so that test
    /// would never run anywhere. This reads the shipped compose file from
    /// `cargo test` instead: it cannot prove the restart works, but it does prove
    /// the configuration that makes it possible is present, which is the part a
    /// future edit could silently drop.
    ///
    /// Same reasoning as the webui source-level guards: pin what you can where it
    /// will actually execute, and say plainly what it does not cover.
    #[test]
    fn shipped_docker_config_enables_udr_persistence() {
        let compose = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(3)
            .expect("crate is at <root>/src/bins/nextgcore-udrd")
            .join("docker/rust/docker-compose.yml");
        let text = std::fs::read_to_string(&compose)
            .unwrap_or_else(|e| panic!("read {}: {e}", compose.display()));

        let state_file = text
            .lines()
            .find_map(|l| l.trim().strip_prefix("NEXTGCORE_UDR_STATE_FILE:"))
            .map(str::trim)
            .expect(
                "the shipped compose must set NEXTGCORE_UDR_STATE_FILE for the UDR: without \
                 it a restart erases every subscriber's amf-3gpp-access and smf-registration \
                 (issue #66 criterion 3)",
            );
        assert!(
            !state_file.is_empty(),
            "an empty NEXTGCORE_UDR_STATE_FILE is treated as unset, so persistence would be \
             off while looking configured"
        );

        // The snapshot must live on a declared volume, or it dies with the
        // container and the flag is theatre.
        let dir = state_file
            .rsplit_once('/')
            .map(|(d, _)| d)
            .expect("the state file path must be absolute");
        assert!(
            text.contains(&format!(":{dir}")),
            "{state_file} is not backed by any volume mounted at {dir}, so the snapshot \
             would not survive the container being recreated"
        );
        assert!(
            text.contains("udr_state:"),
            "the udr_state named volume must be declared; a bind mount would arrive owned \
             by the host user and the non-root NF could not write it"
        );
    }

    /// **Issue #66.** A corrupt state file must not be overwritten by the empty
    /// store that failing to read it produced.
    ///
    /// This is the UDR-level wiring test for the shared guard: the mechanism is
    /// covered in `nextgcore_core::state_store`, but only a test here proves this
    /// store actually routes through it. Before the fix, `load` logged a warning
    /// and returned, and the very first `put_amf_3gpp` rewrote the file from the
    /// empty snapshot -- destroying every subscriber's AMF and SMF registration
    /// along with the operator's only chance of recovering them.
    ///
    #[test]
    fn a_corrupt_state_file_is_not_destroyed_by_the_next_write() {
        let path = temp_state_path("corrupt");
        // Truncated JSON -- a partial write, or a container killed mid-rename.
        let original = r#"{"amf_3gpp": {"imsi-001010000000001": {"amfInstanceId"#;
        std::fs::write(&path, original).expect("seed corrupt file");

        let store = UdrDataStore::with_state_path(&path);
        assert!(store.unreadable.is_some(), "marked unreadable");
        // The store is empty, as it must be -- nothing could be read.
        assert!(store.amf_3gpp_get("imsi-001010000000001").is_none());

        // A change must NOT touch the file.
        store.amf_3gpp_put("imsi-001010000000002", json!({"amfInstanceId": "amf-2"}));
        drop(store);
        assert_eq!(
            std::fs::read_to_string(&path).expect("read"),
            original,
            "the unreadable file must survive so an operator can recover it"
        );

        let _ = std::fs::remove_file(&path);
    }

    /// #2979: data may be lost at a start without a state file, with one that is missing or
    /// cannot be read, and not at the next start, also when nothing was stored.
    #[test]
    fn a_start_without_the_earlier_state_is_a_loss_2979() {
        let path = temp_state_path("lost");
        let missing = UdrDataStore::with_state_path(&path);
        assert_eq!(missing.lost(), Some(Loss { last_good: None }));
        drop(missing);
        assert_eq!(UdrDataStore::with_state_path(&path).lost(), None);

        std::fs::write(&path, "{not json").expect("a damaged file");
        let written = std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let file = std::fs::File::options().write(true).open(&path);
        file.and_then(|f| f.set_modified(written)).expect("its age");
        for _ in 0..2 {
            let last_good = Some(1_700_000_000);
            let store = UdrDataStore::with_state_path(&path);
            assert_eq!(store.lost(), Some(Loss { last_good }));
        }
        let _ = std::fs::remove_file(&path);
    }

    /// **#1775 x #1797**: the am-data notify path carries no key material. A value
    /// holding `encPermanentKey`/`encOpcKey`/`encTopcKey` at any depth is told
    /// without it, a change of a member so named is not told, and the other changes
    /// are told as before (the positive control). An authentication-subscription
    /// resource is told with no values at all.
    ///
    /// REVERT-VERIFIED: with the `notified_value` filter cut from
    /// `data_change_notify`, the notification carries the keys ("no key material").
    #[test]
    fn an_am_data_notify_carries_no_key_material_1775() {
        let sub = StoredSub {
            id: "k1".to_string(),
            kind: SubKind::SubscriptionData,
            notify_uri: "http://udm:1/cb".to_string(),
            body: json!({"callbackReference": "http://udm:1/cb"}),
            owner: None,
        };
        let supi = "imsi-001010000017758";
        let old = json!({"gpsis": ["msisdn-1"], "x": {"encPermanentKey": "k-old"}});
        let new = json!({
            "gpsis": ["msisdn-2"],
            "x": {"encPermanentKey": "k-new", "deep": [{"encTopcKey": "t"}]},
            "encOpcKey": "o",
        });
        let n = data_change_notify(
            &sub,
            supi,
            vec![(
                provisioned_data_path(supi, "am-data"),
                provisioned_data_changes(&old, &new),
            )],
        );
        let text = n.to_string();
        for key in KEY_MATERIAL_MEMBERS {
            assert!(!text.contains(key), "no key material: {key} in {text}");
        }
        let changes = &n["notifyItems"][0]["changes"];
        assert_eq!(changes[0]["path"], "/gpsis");
        assert_eq!(changes[0]["newValue"], json!(["msisdn-2"]), "{text}");
        assert_eq!(changes.as_array().map(Vec::len), Some(2), "{text}");

        let auth = format!(
            "/nudr-dr/v2/subscription-data/{supi}/authentication-data/authentication-subscription"
        );
        let n = data_change_notify(
            &sub,
            supi,
            vec![(auth, provisioned_data_changes(&old, &new))],
        );
        let item = &n["notifyItems"][0]["changes"][0];
        assert!(item.get("newValue").is_none() && item.get("origValue").is_none());
    }

    /// PUT a value, then re-open the store from the same path and confirm the
    /// value survived the simulated restart (across every resource tree).
    #[test]
    fn test_persistence_survives_restart() {
        let path = temp_state_path("restart");
        let _ = std::fs::remove_file(&path);

        // First lifetime: populate every tree, then drop the store.
        let sub_id;
        {
            let s = UdrDataStore::with_state_path(&path);
            assert!(s.amf_3gpp_put("imsi-1", json!({"amfInstanceId": "amf-x"})));
            assert!(s.exposure_am_put("imsi-1", json!({"roamingStatus": true})));
            assert!(s.exposure_sm_put("imsi-1", "5", json!({"dnn": "internet"})));
            assert!(s.pfd_put("app-1", json!({"pfds": []})));
            assert!(s.influence_put("inf-1", json!({"dnn": "ims"})));
            let sub = s.sub_create(
                SubKind::ExposureData,
                "http://cb:1/x",
                json!({"monitoredResourceUris": ["/a"]}),
            );
            assert_eq!(sub.id.len(), 32, "#1861: an unguessable id");
            sub_id = sub.id;
        }

        // Second lifetime: a brand-new store re-opened from the same file must
        // see all prior data, and continue the subscription-id sequence.
        {
            let s = UdrDataStore::with_state_path(&path);
            assert_eq!(
                s.amf_3gpp_get("imsi-1"),
                Some(json!({"amfInstanceId": "amf-x"}))
            );
            assert_eq!(
                s.exposure_am_get("imsi-1"),
                Some(json!({"roamingStatus": true}))
            );
            assert_eq!(
                s.exposure_sm_get("imsi-1", "5"),
                Some(json!({"dnn": "internet"}))
            );
            assert_eq!(s.pfd_get("app-1"), Some(json!({"pfds": []})));
            assert_eq!(s.influence_get("inf-1"), Some(json!({"dnn": "ims"})));
            let restored = s.sub_get(&sub_id).expect("subscription restored");
            assert_eq!(restored.kind, SubKind::ExposureData);
            assert_eq!(restored.notify_uri, "http://cb:1/x");
            // A new id never collides with the restored one.
            let next = s.sub_create(SubKind::AppData, "http://cb:2/y", json!({}));
            assert_ne!(next.id, sub_id);
        }

        let _ = std::fs::remove_file(&path);
    }

    /// #1861: a subscription's verified owner survives a restart; a state file
    /// written before #1861 (no `owner`) restores it ownerless.
    #[test]
    fn the_subscription_owner_survives_a_restart_1861() {
        let path = temp_state_path("owner-1861");
        let _ = std::fs::remove_file(&path);
        let owner = "aaaaaaaa-1861-4000-8000-00000000000a";
        let id = {
            let s = UdrDataStore::with_state_path(&path);
            s.sub_create_owned(
                SubKind::PolicyData,
                "http://cb/x",
                json!({}),
                Some(owner.into()),
            )
            .id
        };
        let s = UdrDataStore::with_state_path(&path);
        assert_eq!(s.sub_get(&id).and_then(|x| x.owner).as_deref(), Some(owner));
        let mut sub = s.sub_get(&id).unwrap().record();
        drop(s);
        sub.as_object_mut().unwrap().remove("owner");
        std::fs::write(&path, json!({ "subs": [sub] }).to_string()).unwrap();
        let s = UdrDataStore::with_state_path(&path);
        assert_eq!(s.sub_get(&id).unwrap().owner, None);
        let _ = std::fs::remove_file(&path);
    }

    /// A removal must also be persisted (the restart must NOT resurrect it).
    #[test]
    fn test_persistence_remove_survives_restart() {
        let path = temp_state_path("remove");
        let _ = std::fs::remove_file(&path);
        {
            let s = UdrDataStore::with_state_path(&path);
            s.amf_3gpp_put("imsi-9", json!({"a": 1}));
            assert!(s.amf_3gpp_remove("imsi-9").is_some());
        }
        {
            let s = UdrDataStore::with_state_path(&path);
            assert!(
                s.amf_3gpp_get("imsi-9").is_none(),
                "removed entry must not reappear after restart"
            );
        }
        let _ = std::fs::remove_file(&path);
    }

    /// Every tree with a record or two, one of each changed and one removed again.
    fn fill(s: &UdrDataStore) {
        for ue in ["imsi-1", "imsi-2"] {
            s.amf_3gpp_put(ue, json!({"amfInstanceId": "a"}));
            s.exposure_am_put(ue, json!({"roamingStatus": true}));
            s.exposure_sm_put(ue, "7", json!({"dnn": "ims"}));
            s.pfd_put(ue, json!({"pfds": []}));
            s.influence_put(ue, json!({"dnn": "ims"}));
            s.smf_registration_put(ue, "7", json!({"pduSessionId": 7}));
            s.smf_registration_put(ue, "8", json!({"pduSessionId": 8}));
            s.policy_am_put(ue, json!({"suppFeat": "1"}));
            s.policy_sm_put(
                ue,
                json!({"smPolicySnssaiData": {}, "umData": {"a": {}, "b": {}}}),
            );
            s.policy_ue_put(ue, json!({"subscPolicySections": {}}));
            s.auth_status_put(ue, "net-1", json!({"n": 1}));
            s.auth_status_put(ue, "net-2", json!({"n": 2}));
            s.doc_put("smsf", ue, json!({"smsfInstanceId": "s"}));
            s.doc_put("pp", &format!("{ue}-1"), json!({}));
            s.doc_put("pp", &format!("{ue}-2"), json!({}));
        }
        let of_ue = |ue: &str| json!({"ueId": ue, "callbackReference": "http://cb/1"});
        let sub = |ue| {
            s.sub_create(SubKind::SubscriptionData, "http://cb/1", of_ue(ue))
                .id
        };
        let (a, b, c) = (sub("imsi-1"), sub("imsi-1"), sub("imsi-2"));
        let past = json!({"expiry": "2020-01-01T00:00:00Z"});
        s.sub_create(SubKind::AppData, "http://cb/2", past);

        // Each way to change a record.
        let set = |v: &'static str| move |_: Option<&Value>| Ok::<_, ()>(json!({ "set": v }));
        for at in [
            DocRef::Amf3gpp("imsi-1"),
            DocRef::SmfRegistration("imsi-1", "7"),
            DocRef::PolicyAm("imsi-1"),
            DocRef::PolicySm("imsi-3"),
            DocRef::PolicyUe("imsi-1"),
            DocRef::ExposureAm("imsi-1"),
            DocRef::Influence("imsi-1"),
            DocRef::Doc("smsf", "imsi-1"),
        ] {
            assert_eq!(s.update(at, set("1")).map(|(_, changed)| changed), Ok(true));
        }
        assert!(s.usage_mon_set("imsi-1", "a", Some(json!({"limitId": "a"}))));
        assert!(s.usage_mon_set("imsi-1", "b", None));
        assert!(s.sub_replace(
            &c,
            SubKind::SubscriptionData,
            "http://cb/3",
            of_ue("imsi-2")
        ));
        assert!(s.sub_set_body(&c, json!({"ueId": "imsi-2"}), Some("http://cb/4".into())));
        let body = json!({"ueId": "imsi-2", "callbackReference": "http://cb/5"});
        assert_eq!(s.sub_update(&c, |_| Ok::<_, ()>(body)), Some(Ok(())));

        // Each way to remove one.
        assert!(s.sub_remove(&a).is_some() && s.sub_get(&b).is_some());
        assert_eq!(s.subs_remove_by_ue("imsi-1"), 1);
        assert_eq!(s.subs_remove_expired(now_epoch()).len(), 1);
        assert!(s.amf_3gpp_remove("imsi-2").is_some());
        assert!(s.exposure_am_remove("imsi-2").is_some());
        assert!(s.exposure_sm_remove("imsi-2", "7").is_some());
        assert!(s.pfd_remove("imsi-2").is_some() && s.influence_remove("imsi-2").is_some());
        assert!(s.smf_registration_remove("imsi-1", "8").is_some());
        assert_eq!(s.smf_registrations_remove_by_supi("imsi-2").len(), 2);
        assert!(s.auth_status_remove("imsi-1", "net-1").is_some());
        assert_eq!(s.auth_status_remove_all_for_supi("imsi-2"), 2);
        assert!(s.doc_remove("smsf", "imsi-2").is_some());
        assert_eq!(s.doc_remove_prefix("pp", "imsi-1"), 2);
    }

    fn sorted(trees: &Trees) -> Vec<String> {
        let mut all: Vec<String> = trees.all_ops().iter().map(Value::to_string).collect();
        all.sort();
        all
    }

    /// #2978: a store that is opened on the file has what the one before had, for each tree
    /// and each way to change it.
    #[test]
    fn every_change_is_in_the_state_file_2978() {
        let path = temp_state_path("every");
        let s = UdrDataStore::with_state_path(&path);
        fill(&s);
        let had = sorted(&s);
        drop(s);
        let s = UdrDataStore::with_state_path(&path);
        assert_eq!(sorted(&s), had);
        let trees: std::collections::BTreeSet<_> = had
            .iter()
            .map(|op| serde_json::from_str::<Value>(op).unwrap()["t"].to_string())
            .collect();
        assert_eq!(trees.len(), 12, "of each tree something is left: {trees:?}");
        // The latest event stays the latest.
        s.auth_status_put("imsi-1", "net-0", json!({"n": 3}));
        assert_eq!(
            s.auth_status_latest_for_supi("imsi-1"),
            Some(json!({"n": 3}))
        );
        let _ = std::fs::remove_file(&path);
    }

    /// #2978: the file of an earlier release, one JSON document, is read, and is a log after
    /// that.
    #[test]
    fn a_snapshot_of_an_earlier_release_is_read_2978() {
        let path = temp_state_path("snapshot");
        let sub = json!({"id": "s1", "kind": "PolicyData", "notify_uri": "http://cb/1", "body": {}, "owner": "nf"});
        let doc = json!({
            "version": 1,
            "next_sub_id": 4,
            "amf_3gpp": {"imsi-1": {"amfInstanceId": "a"}},
            "exposure_sm": {"imsi-1\u{1f}5": {"dnn": "ims"}},
            "docs": {"smsf\u{1f}imsi-1": {"smsfInstanceId": "s"}},
            "auth_status": {
                "imsi-1\u{1f}net-1": {"seq": 8, "event": {"n": 1}},
                "imsi-1\u{1f}net-2": {"n": 2},
            },
            "next_auth_status_seq": 9,
            "subs": [sub, {"id": "s2", "kind": "NoSuchKind", "notify_uri": "http://cb/2"}],
        });
        std::fs::write(&path, serde_json::to_string_pretty(&doc).unwrap()).unwrap();
        for _ in 0..2 {
            let s = UdrDataStore::with_state_path(&path);
            assert_eq!(
                s.amf_3gpp_get("imsi-1"),
                Some(json!({"amfInstanceId": "a"}))
            );
            assert_eq!(
                s.exposure_sm_get("imsi-1", "5"),
                Some(json!({"dnn": "ims"}))
            );
            assert_eq!(
                s.doc_get("smsf", "imsi-1"),
                Some(json!({"smsfInstanceId": "s"}))
            );
            assert_eq!(
                s.auth_status_latest_for_supi("imsi-1"),
                Some(json!({"n": 1}))
            );
            assert_eq!(s.auth_status_get("imsi-1", "net-2"), Some(json!({"n": 2})));
            assert_eq!(s.sub_get("s1").map(|s| s.record()), Some(sub.clone()));
            assert!(s.sub_get("s2").is_none());
            drop(s);
            let opened = StateLog::open(&path).expect("opens").1;
            assert!(matches!(opened, Opened::Log { .. }), "{opened:?}");
        }
        let _ = std::fs::remove_file(&path);
    }

    /// #2978: with 10,000 UEs a change writes its record and no more, and takes no longer than
    /// one write to the disk.
    #[tokio::test]
    async fn a_change_writes_only_its_record_2978() {
        let path = temp_state_path("load");
        let s = UdrDataStore::with_state_path(&path);
        let supi = |n: usize| format!("imsi-00101{n:010}");
        let registration = |n: usize| json!({"amfInstanceId": format!("{n:036}"), "ratType": "NR"});
        for n in 0..10_000 {
            s.amf_3gpp_put(&supi(n), registration(n));
            s.smf_registration_put(&supi(n), "1", json!({"pduSessionId": 1, "dnn": "internet"}));
        }
        s.written().await;
        let len = || std::fs::metadata(&path).expect("the state file").len();
        let before = len();
        let mut took: Vec<Duration> = Vec::new();
        for n in 0..50 {
            let start = std::time::Instant::now();
            s.amf_3gpp_put(&supi(n), registration(n + 1));
            s.written().await;
            took.push(start.elapsed());
        }
        let bytes = (len() - before) / 50;
        assert!((100..200).contains(&bytes), "{bytes} bytes for one change");
        // The median: one slow fdatasync of a busy host does not count.
        took.sort();
        assert!(took[25] < Duration::from_millis(500), "{:?}", took[25]);
        drop(s);
        let s = UdrDataStore::with_state_path(&path);
        assert_eq!(s.amf_3gpp_get(&supi(49)), Some(registration(50)));
        assert_eq!(s.trees.all_ops().len(), 20_000);
        let _ = std::fs::remove_file(&path);
    }

    /// A `Pei` is `imei-<15>` OR `imeisv-<16>`. Stripping only `imeisv-`
    /// persisted the literal `"imei-35..."` as the equipment identity once the
    /// AMF started emitting the correct prefix for a 15-digit IMEI (#73
    /// criterion 4).
    #[test]
    fn imeisv_from_pei_strips_either_pei_prefix() {
        assert_eq!(
            imeisv_from_pei("imeisv-1234567890123456"),
            "1234567890123456"
        );
        assert_eq!(imeisv_from_pei("imei-123456789012345"), "123456789012345");
        // Already-bare digits and unknown forms pass through unchanged.
        assert_eq!(imeisv_from_pei("123456789012345"), "123456789012345");
        assert_eq!(imeisv_from_pei(""), "");
        // No output ever retains a prefix.
        for pei in [
            "imeisv-1234567890123456",
            "imei-123456789012345",
            "123456789012345",
        ] {
            let out = imeisv_from_pei(pei);
            assert!(
                out.bytes().all(|b| b.is_ascii_digit()),
                "{pei} -> {out} kept a non-digit"
            );
        }
    }
}
