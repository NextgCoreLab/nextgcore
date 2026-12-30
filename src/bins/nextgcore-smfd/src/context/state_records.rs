//! What the state file gets: the records that changed (#3232).
//!
//! The file is a log ([`StateLog`]): one line for a write, with the records that changed
//! since the last one. So a write costs what the change is, not what the SMF holds. The
//! whole state is written at the start, when the log has grown to about twice of it, and
//! after a write that failed.
//!
//! - **What changed.** The maps of the context note the keys ([`Noted`]). What other parts
//!   keep, such as the address pools and the N4 deletions, is compared with what was written.
//! - **Never half a change.** A change of several maps holds a [`Change`], and the
//!   records are taken while nobody does. They are one line, which is read whole or not at
//!   all.
//! - **In order.** A record is taken with the value it has then, by one writer at a time
//!   ([`Records`] is locked until the line is on disk). A later line never has an older value.
//! - **Read again** as the JSON document of the files before ([`document`]), so one function
//!   restores both.

use super::*;
use nextgcore_core::state_log::{Opened, StateLog};
use serde_json::Value;
use std::cell::Cell;
use std::collections::HashSet;
use std::hash::{Hash, Hasher};
use std::ops::Deref;
use std::sync::{MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// The kinds of the records. The key of each is a string.
mod kind {
    pub const VERSION: &str = "version";
    pub const BOOT_EPOCH: &str = "bootEpoch";
    pub const PFCP_SESSION: &str = "pfcpSession";
    pub const BINDING: &str = "policyBinding";
    pub const CP_N4_SEID: &str = "cpN4Seid";
    pub const FAR_PEERS: &str = "farPeers";
    pub const SESSION_UPF: &str = "sessionUpf";
    pub const IUPF_LEG: &str = "iupfLeg";
    pub const UPLINK: &str = "upfUlEndpoint";
    pub const FAILED_PATH: &str = "failedUpPath";
    pub const IPV4: &str = "ipv4";
    pub const RESTING: &str = "ipv6Resting";
    pub const CLEANUP: &str = "pendingCleanup";
    pub const N4_DELETION: &str = "pendingN4Deletion";
    pub const KEPT_CHARGING: &str = "keptCharging";
}

/// How long after a failed write or compaction it is tried again without a new change.
pub(crate) const RETRY: Duration = Duration::from_millis(if cfg!(test) { 100 } else { 10_000 });

/// A map that notes the keys whose value may have changed.
///
/// It reads as a [`HashMap`]. A value is changed through the methods here only, and each of
/// them notes its key. So no value may have a part that changes behind a shared reference and
/// that the file has. The tests compare each write with the whole state (`Records::compare`).
#[derive(Debug)]
pub struct Noted<K, V> {
    map: HashMap<K, V>,
    changed: HashSet<K>,
    /// Without a state file nobody takes the notes, so there are none.
    noting: bool,
}

impl<K, V> Default for Noted<K, V> {
    fn default() -> Self {
        Self {
            map: HashMap::new(),
            changed: HashSet::new(),
            noting: false,
        }
    }
}

impl<K, V> Deref for Noted<K, V> {
    type Target = HashMap<K, V>;

    fn deref(&self) -> &HashMap<K, V> {
        &self.map
    }
}

impl<K: Clone + Eq + Hash, V: Clone + Sync> Noted<K, V> {
    fn note(&mut self, key: &K) {
        if self.noting && !self.changed.contains(key) {
            self.changed.insert(key.clone());
        }
    }

    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        self.note(&key);
        self.map.insert(key, value)
    }

    pub fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: std::borrow::Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        let (key, value) = self.map.remove_entry(key)?;
        self.note(&key);
        Some(value)
    }

    pub fn get_mut<Q>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: std::borrow::Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        if self.noting {
            let key = self.map.get_key_value(key)?.0.clone();
            self.changed.insert(key);
        }
        self.map.get_mut(key)
    }

    /// Change the values that `which` picks.
    pub fn change_each(
        &mut self,
        which: impl Fn(&K, &V) -> bool,
        mut change: impl FnMut(&K, &mut V),
    ) {
        let (changed, noting) = (&mut self.changed, self.noting);
        for (key, value) in self.map.iter_mut().filter(|(k, v)| which(k, v)) {
            if noting {
                changed.insert(key.clone());
            }
            change(key, value);
        }
    }

    pub fn retain(&mut self, keep: impl Fn(&K, &V) -> bool) {
        let gone: Vec<K> = (self.map.iter())
            .filter(|(k, v)| !keep(k, v))
            .map(|(k, _)| k.clone())
            .collect();
        for key in gone {
            self.remove(&key);
        }
    }

    pub fn extend(&mut self, with: impl IntoIterator<Item = (K, V)>) {
        for (key, value) in with {
            self.insert(key, value);
        }
    }

    #[cfg(test)]
    pub fn clear(&mut self) {
        self.retain(|_, _| false);
    }

    fn set_noting(&mut self, noting: bool) {
        self.noting = noting;
        self.changed = HashSet::new();
    }

    /// The records of the noted keys, with `None` for one that is gone, and all records when
    /// `whole`. The notes are cleared.
    fn take(&mut self, whole: bool) -> Taken<K, V> {
        let changed = std::mem::take(&mut self.changed).into_iter();
        let changed = changed.map(|key| {
            let value = self.map.get(&key).cloned();
            (key, value)
        });
        let changed = changed.collect();
        let all = self.map.iter().filter(|_| whole);
        let whole = all.map(|(k, v)| (k.clone(), v.clone())).collect();
        Taken { changed, whole }
    }
}

/// Records of one map, taken for a write.
struct Taken<K, V> {
    changed: Vec<(K, Option<V>)>,
    whole: Vec<(K, V)>,
}

/// The records that `new` has and `old` has not, or with another value; `None` for the
/// ones it has no more. Both are sorted by key.
fn difference<K: Ord + Clone, V: PartialEq + Clone>(
    old: &[(K, V)],
    new: &[(K, V)],
) -> Vec<(K, Option<V>)> {
    use std::cmp::Ordering::{Equal, Greater, Less};
    let (mut old, mut new) = (old.iter().peekable(), new.iter().peekable());
    let mut changes = Vec::new();
    loop {
        let order = match (old.peek(), new.peek()) {
            (None, None) => return changes,
            (Some(_), None) => Less,
            (None, Some(_)) => Greater,
            (Some((a, _)), Some((b, _))) => a.cmp(b),
        };
        let was = (order != Greater).then(|| old.next()).flatten();
        let is = (order != Less).then(|| new.next()).flatten();
        match (was, is) {
            (Some((_, a)), Some((_, b))) if order == Equal && a == b => {}
            (_, Some((key, value))) => changes.push((key.clone(), Some(value.clone()))),
            (Some((key, _)), None) => changes.push((key.clone(), None)),
            (None, None) => {}
        }
    }
}

/// What is not in a map of the context: the records as they are now, sorted by key.
#[derive(Clone, Default)]
struct Others {
    ipv4: Vec<(Ipv4Addr, ())>,
    resting: Vec<(Ipv6Addr, u64)>,
    /// Oldest first, as they are tried.
    cleanups: Vec<crate::reconcile::Cleanup>,
    n4_deletions: Vec<(u64, crate::n4_release::Pending)>,
    kept: Vec<(u64, crate::usage_mon::Kept)>,
}

type Fars = BTreeMap<u32, FarPeer>;

/// The state taken for one write.
struct Batch {
    sessions: Taken<String, u64>,
    bindings: Taken<String, PolicyBinding>,
    cp_n4_seids: Taken<String, u64>,
    far_peers: Taken<u64, Fars>,
    session_upfs: Taken<u64, String>,
    iupf_legs: Taken<u64, crate::iupf::IupfLeg>,
    uplinks: Taken<String, (u32, [u8; 4])>,
    failed_paths: Taken<String, u64>,
    others: Others,
    boot_epoch: u64,
    /// Whether it has the whole state.
    whole: bool,
}

/// The operations of one line.
#[derive(Default)]
struct Ops(Vec<Value>);

impl Ops {
    fn put(
        &mut self,
        kind: &str,
        key: impl ToString,
        value: Option<impl serde::Serialize>,
    ) -> Result<(), String> {
        let mut op = serde_json::Map::new();
        op.insert("t".to_string(), Value::from(kind));
        op.insert("k".to_string(), Value::from(key.to_string()));
        if let Some(value) = value {
            let value = serde_json::to_value(value).map_err(|e| format!("a {kind} record: {e}"))?;
            op.insert("v".to_string(), value);
        }
        self.0.push(Value::Object(op));
        Ok(())
    }

    fn put_all<K: ToString, V: serde::Serialize>(
        &mut self,
        kind: &str,
        records: impl IntoIterator<Item = (K, Option<V>)>,
    ) -> Result<(), String> {
        records
            .into_iter()
            .try_for_each(|(key, value)| self.put(kind, key, value))
    }
}

/// A cleanup has nothing but itself to name it.
fn keys(cleanups: &[crate::reconcile::Cleanup]) -> Result<Vec<String>, String> {
    let json = |c| serde_json::to_string(c).map_err(|e| e.to_string());
    cleanups.iter().map(json).collect()
}

fn uplink((teid, addr): (u32, [u8; 4])) -> UplinkEndpoint {
    let addr = Ipv4Addr::from(addr);
    UplinkEndpoint { teid, addr }
}

fn some<K, V>(records: Vec<(K, V)>) -> impl Iterator<Item = (K, Option<V>)> {
    records.into_iter().map(|(key, value)| (key, Some(value)))
}

/// The hash of the JSON of `value`, without a copy of it.
fn hash(value: &Value) -> u64 {
    struct Text(std::collections::hash_map::DefaultHasher);
    impl std::io::Write for Text {
        fn write(&mut self, text: &[u8]) -> std::io::Result<usize> {
            self.0.write(text);
            Ok(text.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut text = Text(std::collections::hash_map::DefaultHasher::new());
    // It cannot fail: a value is JSON, and the hasher takes all.
    let _ = serde_json::to_writer(&mut text, value);
    text.0.finish()
}

/// The state file, and what it has.
pub(crate) struct Records {
    log: StateLog,
    /// The file has not all of the state before: nothing yet, or a write failed or panicked.
    behind: bool,
    /// The log is due for a compaction, not before this time.
    compact_at: Option<Instant>,
    others: Others,
    /// The hash of each binding as written. Most of them are looked up to be changed and are
    /// not, or in a field that no file has.
    bindings: HashMap<String, u64>,
    /// The SEIDs below the ones of 5GS that have a record in the file.
    inherited: HashSet<u64>,
    /// The last operation of each record that is there ([`Records::compare`]).
    #[cfg(test)]
    written: BTreeMap<(String, String), Value>,
}

/// The records of the state file; `None` without one.
pub(crate) type StateFile = Option<Arc<std::sync::Mutex<Records>>>;

fn lock(records: &std::sync::Mutex<Records>) -> MutexGuard<'_, Records> {
    records.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Records {
    /// Open the state file, with the document it holds, if it has one.
    pub(super) fn open(path: &std::path::Path) -> Result<(Self, Option<Value>), String> {
        // The first write is a rename, so no smfd leaves a file with nothing in it.
        if std::fs::metadata(path).is_ok_and(|m| m.len() == 0) {
            let path = path.display();
            return Err(format!(
                "state file {path} is empty; refusing to overwrite it"
            ));
        }
        let (log, opened) = StateLog::open(path)?;
        let doc = match opened {
            Opened::Legacy(doc) => Some(doc),
            Opened::Log { ops, .. } if ops.is_empty() => None,
            Opened::Log { ops, .. } => Some(document(ops)?),
        };
        let records = Self {
            log,
            behind: true,
            compact_at: None,
            others: Others::default(),
            bindings: HashMap::new(),
            inherited: HashSet::new(),
            #[cfg(test)]
            written: BTreeMap::new(),
        };
        Ok((records, doc))
    }

    /// The operations of what changed.
    fn changes(&mut self, batch: &mut Batch) -> Result<Vec<Value>, String> {
        let mut ops = Ops::default();
        let take = std::mem::take::<Vec<(String, Option<u64>)>>;
        ops.put_all(kind::PFCP_SESSION, take(&mut batch.sessions.changed))?;
        ops.put_all(kind::CP_N4_SEID, take(&mut batch.cp_n4_seids.changed))?;
        ops.put_all(kind::FAILED_PATH, take(&mut batch.failed_paths.changed))?;
        for (reference, binding) in std::mem::take(&mut batch.bindings.changed) {
            let Some(binding) = binding else {
                self.bindings.remove(&reference);
                ops.put(kind::BINDING, reference, None::<()>)?;
                continue;
            };
            let binding = serde_json::to_value(binding).map_err(|e| e.to_string())?;
            let hash = hash(&binding);
            if self.bindings.insert(reference.clone(), hash) != Some(hash) {
                ops.put(kind::BINDING, reference, Some(binding))?;
            }
        }
        let uplinks = std::mem::take(&mut batch.uplinks.changed).into_iter();
        let uplinks = uplinks.map(|(r, at)| (r, at.map(uplink)));
        ops.put_all(kind::UPLINK, uplinks)?;
        self.by_seid(&mut ops, kind::FAR_PEERS, &mut batch.far_peers.changed)?;
        self.by_seid(&mut ops, kind::SESSION_UPF, &mut batch.session_upfs.changed)?;
        self.by_seid(&mut ops, kind::IUPF_LEG, &mut batch.iupf_legs.changed)?;

        let (old, new) = (&self.others, &batch.others);
        let ipv4 = difference(&old.ipv4, &new.ipv4).into_iter();
        ops.put_all(
            kind::IPV4,
            ipv4.map(|(ip, there)| (ip, there.map(|()| true))),
        )?;
        ops.put_all(kind::RESTING, difference(&old.resting, &new.resting))?;
        ops.put_all(
            kind::N4_DELETION,
            difference(&old.n4_deletions, &new.n4_deletions),
        )?;
        ops.put_all(kind::KEPT_CHARGING, difference(&old.kept, &new.kept))?;
        if old.cleanups != new.cleanups {
            let (was, is) = (keys(&old.cleanups)?, keys(&new.cleanups)?);
            let old: HashSet<&String> = was.iter().collect();
            let new: HashSet<&String> = is.iter().collect();
            let gone = was.iter().filter(|c| !new.contains(c));
            ops.put_all(kind::CLEANUP, gone.map(|c| (c, None::<bool>)))?;
            let came = is.iter().filter(|c| !old.contains(c));
            ops.put_all(kind::CLEANUP, came.map(|c| (c, Some(true))))?;
        }
        Ok(ops.0)
    }

    /// The records under the SEID of a session. One below the SEIDs of 5GS is written while
    /// an SM context has inherited it; the others of those are of sessions in EPS.
    fn by_seid<V: serde::Serialize>(
        &mut self,
        ops: &mut Ops,
        kind: &str,
        changed: &mut Vec<(u64, Option<V>)>,
    ) -> Result<(), String> {
        for (seid, value) in std::mem::take(changed) {
            if value.is_some() && seid < FIVE_G_CP_SEID_BASE {
                self.inherited.insert(seid);
            }
            if seid >= FIVE_G_CP_SEID_BASE || self.inherited.contains(&seid) {
                ops.put(kind, seid, value)?;
            }
        }
        Ok(())
    }

    /// The operations of the whole state, which are what is written from here on.
    fn everything(&mut self, batch: &mut Batch) -> Result<Vec<Value>, String> {
        fn sorted<K: Ord, V>(records: &mut Vec<(K, V)>) -> Vec<(K, V)> {
            let mut records = std::mem::take(records);
            records.sort_by(|(a, _), (b, _)| a.cmp(b));
            records
        }
        let mut ops = Ops::default();
        // The first line has the version, whatever comes after it.
        ops.put(kind::VERSION, "", Some(SmfContext::SNAPSHOT_VERSION))?;
        ops.put(kind::BOOT_EPOCH, "", Some(batch.boot_epoch))?;
        ops.put_all(kind::PFCP_SESSION, some(sorted(&mut batch.sessions.whole)))?;
        ops.put_all(kind::CP_N4_SEID, some(sorted(&mut batch.cp_n4_seids.whole)))?;
        let paths = some(sorted(&mut batch.failed_paths.whole));
        ops.put_all(kind::FAILED_PATH, paths)?;
        self.bindings = HashMap::with_capacity(batch.bindings.whole.len());
        for (reference, binding) in sorted(&mut batch.bindings.whole) {
            let binding = serde_json::to_value(binding).map_err(|e| e.to_string())?;
            self.bindings.insert(reference.clone(), hash(&binding));
            ops.put(kind::BINDING, reference, Some(binding))?;
        }
        let uplinks = sorted(&mut batch.uplinks.whole).into_iter();
        ops.put_all(kind::UPLINK, uplinks.map(|(r, at)| (r, Some(uplink(at)))))?;
        self.inherited.clear();
        let mut fars = some(sorted(&mut batch.far_peers.whole)).collect();
        self.by_seid(&mut ops, kind::FAR_PEERS, &mut fars)?;
        let mut upfs = some(sorted(&mut batch.session_upfs.whole)).collect();
        self.by_seid(&mut ops, kind::SESSION_UPF, &mut upfs)?;
        let mut legs = some(sorted(&mut batch.iupf_legs.whole)).collect();
        self.by_seid(&mut ops, kind::IUPF_LEG, &mut legs)?;
        let others = batch.others.clone();
        let ipv4 = others.ipv4.into_iter();
        ops.put_all(kind::IPV4, ipv4.map(|(ip, ())| (ip, Some(true))))?;
        ops.put_all(kind::RESTING, some(others.resting))?;
        ops.put_all(kind::N4_DELETION, some(others.n4_deletions))?;
        ops.put_all(kind::KEPT_CHARGING, some(others.kept))?;
        let cleanups = keys(&others.cleanups)?.into_iter();
        ops.put_all(kind::CLEANUP, cleanups.map(|c| (c, Some(true))))?;
        Ok(ops.0)
    }

    /// Write `batch`: the whole state when it has it, else what changed. `behind`: the file
    /// had not all of the state before.
    fn write(&mut self, mut batch: Batch, behind: bool) -> Result<(), String> {
        let result = self.try_write(&mut batch, behind);
        // What failed is not in the file, and its notes are gone.
        self.behind = result.is_err();
        self.others = batch.others;
        result
    }

    fn try_write(&mut self, batch: &mut Batch, behind: bool) -> Result<(), String> {
        if batch.whole {
            let changes = match behind {
                true => None,
                false => Some(self.changes(batch)?),
            };
            let (started, before) = (Instant::now(), self.log.len());
            let inherited = self.inherited.clone();
            let ops = self.everything(batch)?;
            let compacted = self.log.compact(&ops);
            self.compact_at = None;
            match (compacted, changes) {
                (Ok(()), _) => {
                    log::info!(
                        "SMF state: written whole in {} ms, {} bytes ({before} before)",
                        started.elapsed().as_millis(),
                        self.log.len()
                    );
                    #[cfg(test)]
                    {
                        self.written.clear();
                        self.note_written(&ops);
                    }
                    return Ok(());
                }
                (Err(e), None) => return Err(e),
                (Err(e), Some(changes)) => {
                    log::warn!("SMF state: the log is not compacted, it goes on growing: {e}");
                    self.inherited.extend(inherited);
                    self.append(&changes)?;
                    self.compact_at = Some(Instant::now() + RETRY);
                    return Ok(());
                }
            }
        }
        let changes = self.changes(batch)?;
        self.append(&changes)?;
        #[cfg(test)]
        self.compare(batch);
        Ok(())
    }

    #[cfg(test)]
    fn note_written(&mut self, ops: &[Value]) {
        for op in ops {
            let record = (op["t"].to_string(), op["k"].to_string());
            match op.get("v") {
                Some(_) => self.written.insert(record, op.clone()),
                None => self.written.remove(&record),
            };
        }
    }

    /// Each write of each test: what is in the file is the whole state. A change that is not
    /// noted ends the test run.
    #[cfg(test)]
    fn compare(&mut self, batch: &mut Batch) {
        let read = |ops: Vec<Value>| {
            let mut state = document(ops).expect("a document");
            let cleanups = state["pendingCleanups"].as_array_mut().expect("a list");
            cleanups.sort_by_key(Value::to_string);
            state
        };
        let kept = (self.bindings.clone(), self.inherited.clone());
        let all = read(self.everything(batch).expect("all of it"));
        (self.bindings, self.inherited) = kept;
        let written = read(self.written.values().cloned().collect());
        if written == all {
            return;
        }
        for (what, there) in all.as_object().expect("an object") {
            if written[what] != *there {
                // Not `eprintln`, which a test captures.
                let in_file = &written[what];
                let _ = std::io::Write::write_fmt(
                    &mut std::io::stderr(),
                    format_args!("{what} is\n{there}\nand the state file has\n{in_file}\n"),
                );
            }
        }
        std::process::abort();
    }

    fn append(&mut self, ops: &[Value]) -> Result<(), String> {
        if ops.is_empty() {
            return Ok(());
        }
        if self.log.append(ops)? && self.compact_at.is_none() {
            self.compact_at = Some(Instant::now());
        }
        #[cfg(test)]
        self.note_written(ops);
        Ok(())
    }

    fn is_due(&self) -> bool {
        self.compact_at.is_some_and(|at| at <= Instant::now())
    }
}

/// Write what changed in the context, or all of it when `whole`. The context is released
/// before that, when it is a guard. Whether the log is due for a compaction then.
pub(super) fn write(
    state: &std::sync::Mutex<Records>,
    ctx: impl Deref<Target = SmfContext>,
    whole: bool,
) -> Result<bool, String> {
    let mut records = lock(state);
    let started = Instant::now();
    ctx.persist_writes.fetch_add(1, Ordering::Relaxed);
    // From here to the end of a good write the file lacks what the notes say, also when a
    // panic ends this.
    let behind = std::mem::replace(&mut records.behind, true);
    let batch = ctx.take_batch(whole || behind);
    drop(ctx);
    let result = records.write(batch, behind);
    crate::state_writer::observe(started.elapsed(), result.is_err());
    result.map(|()| records.is_due())
}

/// The state of `ctx` as a state file has it.
#[cfg(test)]
pub(crate) fn document_for_test(ctx: &SmfContext) -> Value {
    let mut batch = ctx.take_batch(true);
    let path = std::path::Path::new("/nowhere/at/all");
    let (mut records, _) = Records::open(path).expect("there is none");
    document(records.everything(&mut batch).expect("records")).expect("a document")
}

/// What the state file at `path` has, while it may be written.
#[cfg(test)]
pub(crate) fn file_for_test(path: &std::path::Path) -> Option<Value> {
    let bytes = std::fs::read(path).ok()?;
    let whole = bytes.iter().rposition(|b| *b == b'\n')?;
    // Opening cuts what is not whole off.
    let copy = path.with_extension(uuid::Uuid::new_v4().to_string());
    std::fs::write(&copy, &bytes[..=whole]).expect("a copy");
    let read = Records::open(&copy).expect("it is read").1;
    std::fs::remove_file(&copy).expect("the copy is there");
    read
}

/// The document of `ops`, as the state files had it before the log.
fn document(ops: Vec<Value>) -> Result<Value, String> {
    // By kind and key; the number keeps the order in which they came.
    let mut kinds: HashMap<String, BTreeMap<String, (usize, Value)>> = HashMap::new();
    for (n, mut op) in ops.into_iter().enumerate() {
        let text = |v: &Value| v.as_str().map(str::to_string);
        let (Some(kind), Some(key)) = (text(&op["t"]), text(&op["k"])) else {
            return Err(format!(
                "the state log has an operation {n} without its key"
            ));
        };
        let records = kinds.entry(kind).or_default();
        match op.get_mut("v") {
            Some(value) => records.insert(key, (n, value.take())),
            None => records.remove(&key),
        };
    }
    let mut take = |kind: &str| kinds.remove(kind).unwrap_or_default();
    let mut only = |kind: &str| take(kind).remove("").map(|(_, value)| value);
    let version = only(kind::VERSION).ok_or("the state log has no version")?;
    let boot_epoch = only(kind::BOOT_EPOCH);

    let object = |records: BTreeMap<String, (usize, Value)>| -> Value {
        let records = records.into_iter().map(|(key, (_, value))| (key, value));
        Value::Object(records.collect())
    };
    let list = |records: BTreeMap<String, (usize, Value)>| -> Value {
        records.into_values().map(|(_, value)| value).collect()
    };
    let sessions = take(kind::PFCP_SESSION);
    let cp_n4_seids = take(kind::CP_N4_SEID);
    // The SEID of each session, for the records that are under it.
    let seids: Vec<(String, String)> = (sessions.keys())
        .map(|r| {
            let inherited = cp_n4_seids.get(r).and_then(|(_, seid)| seid.as_u64());
            let seid = inherited.unwrap_or_else(|| derive_cp_n4_seid(r));
            (r.clone(), seid.to_string())
        })
        .collect();
    let mut by_reference = |kind: &str| -> Value {
        let mut records = take(kind);
        let of_sessions = seids.iter().filter_map(|(r, seid)| {
            let (_, value) = records.remove(seid)?;
            Some((r.clone(), value))
        });
        Value::Object(of_sessions.collect())
    };
    let far_peers = by_reference(kind::FAR_PEERS);
    let session_upfs = by_reference(kind::SESSION_UPF);
    let iupf_legs = by_reference(kind::IUPF_LEG);
    let mut uplinks = take(kind::UPLINK);
    uplinks.retain(|r, _| sessions.contains_key(r));
    let mut cleanups: Vec<(usize, String)> = (take(kind::CLEANUP).into_iter())
        .map(|(cleanup, (n, _))| (n, cleanup))
        .collect();
    cleanups.sort_unstable();
    let cleanups = cleanups.iter().map(|(_, c)| serde_json::from_str(c));
    let cleanups: Vec<Value> = cleanups
        .collect::<Result<_, _>>()
        .map_err(|e| e.to_string())?;
    let resting: Vec<(String, Value)> = (take(kind::RESTING).into_iter())
        .map(|(prefix, (_, since))| (prefix, since))
        .collect();
    let allocations: Vec<String> = take(kind::IPV4).into_keys().collect();
    let kept = list(take(kind::KEPT_CHARGING));
    let mut doc = serde_json::json!({
        "version": version,
        "pfcpSessions": object(sessions),
        "policyBindings": object(take(kind::BINDING)),
        "ipv4Allocations": allocations,
        "ipv6Resting": resting,
        "cpN4Seids": object(cp_n4_seids),
        "farPeers": far_peers,
        "sessionUpfs": session_upfs,
        "iupfLegs": iupf_legs,
        "upfUlEndpoints": object(uplinks),
        "failedUpPaths": object(take(kind::FAILED_PATH)),
        "bootEpoch": boot_epoch,
        "pendingCleanups": cleanups,
        "pendingN4Deletions": list(take(kind::N4_DELETION)),
    });
    if kept.as_array().is_some_and(|k| !k.is_empty()) {
        doc["keptCharging"] = kept;
    }
    Ok(doc)
}

/// Held shared by a change of several records ([`change`]), and exclusively while the records
/// are taken for a write.
///
/// The order of the locks: `SM_CONTEXT_TAKE`, this one, and then the maps and the records of
/// the process (`n4_release`, `usage_mon`, `reconcile`, the pools), of which nobody has a guard
/// when a change begins or a write is asked for. The lock of the global context has no place in
/// it: a write and [`SmfContext::change`] take it before this one, [`change`] after it. So it
/// is taken shared only once tasks run. One that waits for it exclusively would stop a change
/// that has this one, for which it may be waiting itself; that is why the shutdown
/// ([`SmfContext::fini`]) takes it shared too.
static RUNNING: std::sync::RwLock<()> = std::sync::RwLock::new(());

thread_local! {
    /// How many [`Change`]s this thread is in.
    static CHANGES: Cell<u32> = const { Cell::new(0) };
    /// Whether one of them asked for a write.
    static ASKED: Cell<bool> = const { Cell::new(false) };
}

/// A change of several records, which one line of the state file has. A write that is asked
/// for meanwhile is asked for at its end.
#[must_use = "it ends when it is dropped"]
pub(crate) struct Change<'a> {
    /// The context, when the caller has it already.
    ctx: Option<&'a SmfContext>,
    /// The outermost one of the thread has it.
    running: Option<std::sync::RwLockReadGuard<'static, ()>>,
}

impl<'a> Change<'a> {
    fn begin(ctx: Option<&'a SmfContext>) -> Self {
        let first = CHANGES.get() == 0;
        let running = first.then(|| RUNNING.read().unwrap_or_else(PoisonError::into_inner));
        CHANGES.set(CHANGES.get() + 1);
        Change { ctx, running }
    }
}

/// Hold this while several records of the global context or of the process change that belong
/// together. It is taken before the guard of any of them, and not held over an `await`.
pub(crate) fn change() -> Change<'static> {
    Change::begin(None)
}

impl Drop for Change<'_> {
    fn drop(&mut self) {
        CHANGES.set(CHANGES.get() - 1);
        if self.running.take().is_none() || !ASKED.take() {
            return;
        }
        match self.ctx {
            Some(ctx) => ctx.persist(),
            None => {
                let handle = smf_self();
                let ctx = handle.read().unwrap_or_else(PoisonError::into_inner);
                ctx.persist();
            }
        }
    }
}

impl SmfContext {
    /// [`change`], for a caller that has the context.
    pub(crate) fn change(&self) -> Change<'_> {
        Change::begin(Some(self))
    }

    /// Whether a [`Change`] runs in this thread; it asks for the write when it ends.
    pub(super) fn asked_in_change(&self) -> bool {
        let running = CHANGES.get() > 0;
        if running {
            ASKED.set(true);
        }
        running
    }

    pub(super) fn set_state(&mut self, state: StateFile) {
        let noting = state.is_some();
        self.state = state;
        fn set<K: Clone + Eq + Hash, V: Clone + Sync>(map: &RwLock<Noted<K, V>>, noting: bool) {
            if let Ok(mut map) = map.write() {
                map.set_noting(noting);
            }
        }
        set(&self.pfcp_sessions, noting);
        set(&self.policy_bindings, noting);
        set(&self.cp_n4_seids, noting);
        set(&self.far_peers, noting);
        set(&self.session_upfs, noting);
        set(&self.iupf_legs, noting);
        set(&self.upf_ul_endpoints, noting);
        set(&self.failed_up_paths, noting);
    }

    /// Take the records to write. The guard of each map is held for its own records only, so
    /// no order between them matters.
    fn take_batch(&self, whole: bool) -> Batch {
        fn take<K: Clone + Eq + Hash, V: Clone + Sync>(
            map: &RwLock<Noted<K, V>>,
            whole: bool,
        ) -> Taken<K, V> {
            let mut map = map.write().unwrap_or_else(PoisonError::into_inner);
            map.take(whole || cfg!(test))
        }
        let _none_runs = RUNNING.write().unwrap_or_else(PoisonError::into_inner);
        let (cp_n4_seids, inherited) = {
            let map = &self.cp_n4_seids;
            let mut map = map.write().unwrap_or_else(PoisonError::into_inner);
            let inherited: HashSet<u64> = map.values().copied().collect();
            (map.take(whole || cfg!(test)), inherited)
        };
        // Of what is under the SEID of a session the file has the 5G sessions only. When an SM
        // context inherits a SEID, what is there already comes with it.
        let came = cp_n4_seids.changed.iter();
        let came: Vec<u64> = came.filter_map(|(_, seid)| *seid).collect();
        let of_5gs = |seid: u64| {
            (seid >= FIVE_G_CP_SEID_BASE && !crate::iupf::is_leg_seid(seid))
                || inherited.contains(&seid)
        };
        fn take_by_seid<V: Clone + Sync>(
            map: &RwLock<Noted<u64, V>>,
            whole: bool,
            came: &[u64],
            of_5gs: impl Fn(u64) -> bool,
        ) -> Taken<u64, V> {
            {
                let mut map = map.write().unwrap_or_else(PoisonError::into_inner);
                for seid in came {
                    if map.contains_key(seid) {
                        map.note(seid);
                    }
                }
            }
            let mut taken = take(map, whole);
            for (seid, value) in &mut taken.changed {
                if !of_5gs(*seid) {
                    *value = None;
                }
            }
            taken.whole.retain(|(seid, _)| of_5gs(*seid));
            taken
        }
        let bindings = take(&self.policy_bindings, whole);
        Batch {
            sessions: take(&self.pfcp_sessions, whole),
            cp_n4_seids,
            far_peers: take_by_seid(&self.far_peers, whole, &came, of_5gs),
            session_upfs: take_by_seid(&self.session_upfs, whole, &came, of_5gs),
            iupf_legs: take_by_seid(&self.iupf_legs, whole, &came, of_5gs),
            uplinks: take(&self.upf_ul_endpoints, whole),
            failed_paths: take(&self.failed_up_paths, whole),
            bindings,
            // After the bindings: a charging session that ends meanwhile is then in both, not
            // in none.
            others: self.others(),
            boot_epoch: self.boot_epoch.load(Ordering::SeqCst),
            whole,
        }
    }

    fn others(&self) -> Others {
        // Ascending already.
        let ipv4 = self.ipv4_pool.allocated_addrs().into_iter();
        let mut resting = self.ipv6_pool.resting();
        resting.sort_unstable();
        // The records of the process are the global context's.
        let (recorded, mut kept) = match self.is_global {
            true => (crate::n4_release::snapshot(), crate::usage_mon::kept()),
            false => Default::default(),
        };
        let mut n4: BTreeMap<u64, crate::n4_release::Pending> = (self.eps_sessions_to_delete())
            .into_iter()
            .map(|p| (p.smf_seid, p))
            .collect();
        if !n4.is_empty() {
            // One that moves to 5GS has an SM context already, which ends it.
            let inherited: HashMap<String, u64> =
                (**read_through(&self.cp_n4_seids, "cp_n4_seids")).clone();
            let sessions = read_through(&self.pfcp_sessions, "pfcp_sessions");
            for (_, seid) in inherited.iter().filter(|(r, _)| sessions.contains_key(*r)) {
                n4.remove(seid);
            }
        }
        n4.extend(recorded.into_iter().map(|p| (p.smf_seid, p)));
        kept.sort_by_key(|k| k.usage.smf_seid);
        Others {
            ipv4: ipv4.map(|ip| (ip, ())).collect(),
            resting,
            cleanups: crate::reconcile::snapshot(),
            n4_deletions: n4.into_iter().collect(),
            kept: kept.into_iter().map(|k| (k.usage.smf_seid, k)).collect(),
        }
    }
}

#[cfg(test)]
#[path = "../tests/state_records.rs"]
mod tests;
