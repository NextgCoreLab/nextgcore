//! The UE contexts for SMS, in memory and in the state file.
//!
//! Each change is in the file before it counts and before the request that made it is
//! answered; one that cannot be written is not made. One thread writes ([`Writer`]), so no
//! async worker waits for the disk, and changes that come during a write share the next one.
//! A file that cannot be read is left as it is, and no context is taken then.

use nextgcore_core::state_log::{Opened, StateLog};
use nextgcore_sbi::callback_auth::token_eq;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::{mpsc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;

/// The wait before a compaction that failed is tried again.
const RETRY: Duration = Duration::from_secs(10);

/// The kind of record in the state file.
const UE: &str = "ue";

/// The SMS management subscription data of a subscriber (TS 29.503 §6.1.6.2.31).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Management {
    pub mo: bool,
    pub mt: bool,
    pub mo_barred: bool,
    pub mt_barred: bool,
}

impl Management {
    pub fn of(data: &Value) -> Self {
        let is = |name: &str| data[name] == true;
        Self {
            mo: is("moSmsSubscribed"),
            mt: is("mtSmsSubscribed"),
            mo_barred: is("moSmsBarringAll"),
            mt_barred: is("mtSmsBarringAll"),
        }
    }

    pub fn is_subscribed(self) -> bool {
        self.mo || self.mt
    }
}

/// A subscription to changes of the SMS management data.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subscription {
    pub id: String,
    /// The part of the callback URI that names the subscription, and its secret.
    pub reference: String,
    pub token: String,
    /// The UDM that made it, if that is known.
    pub udm: Option<(String, u16)>,
    /// `None` when the UDM names none: it lasts as long as the registration.
    pub expiry: Option<Expiry>,
}

/// The expiry that the UDM confirmed for a subscription (TS 29.503 table 6.1.6.2.3-1), in
/// seconds since the epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Expiry {
    pub at: i64,
    /// When this SMSF asks for a later one.
    pub renew_at: i64,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UeContext {
    pub gpsi: Option<String>,
    /// The AMF of the UE; the NRF has its address.
    pub amf_id: String,
    /// When that AMF sent the activation, by its clock, in ms since the epoch.
    pub sent: Option<i64>,
    pub etag: String,
    pub management: Management,
    pub subscription: Option<Subscription>,
}

#[derive(Default)]
struct Contexts {
    by_supi: HashMap<String, UeContext>,
    /// The SUPI of each `Subscription::reference`.
    by_reference: HashMap<String, String>,
}

impl Contexts {
    fn take(&mut self, supi: &str) -> Option<UeContext> {
        let old = self.by_supi.remove(supi)?;
        if let Some(s) = &old.subscription {
            self.by_reference.remove(&s.reference);
        }
        Some(old)
    }

    fn put(&mut self, supi: String, ue: UeContext) {
        self.take(&supi);
        if let Some(s) = &ue.subscription {
            self.by_reference.insert(s.reference.clone(), supi.clone());
        }
        self.by_supi.insert(supi, ue);
    }
}

/// Where the contexts are kept.
enum Kept {
    InMemory,
    InFile(Writer),
    /// The file is there and cannot be read.
    Nowhere,
}

/// A change was not made, as it cannot be kept.
#[derive(Debug, PartialEq, Eq)]
pub struct NotKept;

/// The callers make the changes of one UE one after the other.
pub struct Store {
    contexts: Mutex<Contexts>,
    kept: Kept,
}

impl Store {
    /// The store of the file at `path`, or one in memory only.
    pub fn open(path: Option<&Path>) -> Self {
        let empty = |kept| Self {
            contexts: Mutex::default(),
            kept,
        };
        let Some(path) = path else {
            return empty(Kept::InMemory);
        };
        Self::load(path).unwrap_or_else(|why| {
            log::error!(
                "The SMSF state file cannot be read. It is left as it is, and no SMS is \
                 activated until it is repaired or moved away and the SMSF is started again: \
                 {why}"
            );
            empty(Kept::Nowhere)
        })
    }

    fn load(path: &Path) -> Result<Self, String> {
        let (log, opened) = StateLog::open(path)?;
        let Opened::Log { ops, .. } = opened else {
            return Err("it is not a state log".to_string());
        };
        let mut live = Live::default();
        for op in &ops {
            live.apply(op)?;
        }
        let mut contexts = Contexts::default();
        for ((kind, supi), value) in &live.0 {
            if kind != UE {
                return Err(format!("it has an unknown kind of record, {kind:?}"));
            }
            // The error of serde can have a value in it.
            let ue = serde_json::from_value(value.clone())
                .map_err(|_| "it has a UE context that cannot be read".to_string())?;
            contexts.put(supi.clone(), ue);
        }
        let rewrite = ops.len() > live.0.len();
        let writer = Writer::start(log, live, rewrite).map_err(|e| e.to_string())?;
        Ok(Self {
            contexts: Mutex::new(contexts),
            kept: Kept::InFile(writer),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Contexts> {
        self.contexts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn get(&self, supi: &str) -> Option<UeContext> {
        self.lock().by_supi.get(supi).cloned()
    }

    pub fn count(&self) -> usize {
        self.lock().by_supi.len()
    }

    /// Who the subscription with this reference and this token is for.
    pub fn subscriber_of(&self, reference: &str, token: &str) -> Option<String> {
        let contexts = self.lock();
        let supi = contexts.by_reference.get(reference)?;
        let held = contexts.by_supi.get(supi)?.subscription.as_ref()?;
        token_eq(&held.token, token).then(|| supi.clone())
    }

    /// The UEs whose subscription is to be renewed at `now`, and the UDM that has it.
    pub fn due(&self, now: i64) -> Vec<(Option<(String, u16)>, String)> {
        let contexts = self.lock();
        let due = contexts.by_supi.iter().filter_map(|(supi, ue)| {
            let held = ue.subscription.as_ref()?;
            let is_due = held.expiry?.renew_at <= now;
            is_due.then(|| (held.udm.clone(), supi.clone()))
        });
        due.collect()
    }

    /// Keep `ue`, in place of the context that the UE had.
    pub async fn put(&self, supi: &str, ue: UeContext) -> Result<(), NotKept> {
        self.write(json!({"t": UE, "k": supi, "v": ue})).await?;
        self.lock().put(supi.to_string(), ue);
        Ok(())
    }

    pub async fn remove(&self, supi: &str) -> Result<(), NotKept> {
        self.write(json!({"t": UE, "k": supi})).await?;
        self.lock().take(supi);
        Ok(())
    }

    async fn write(&self, op: Value) -> Result<(), NotKept> {
        match &self.kept {
            Kept::InMemory => Ok(()),
            Kept::InFile(writer) => writer.write(op).await,
            Kept::Nowhere => Err(NotKept),
        }
    }
}

/// The records of the state file that count, by kind and key.
#[derive(Default)]
struct Live(BTreeMap<(String, String), Value>);

impl Live {
    fn apply(&mut self, op: &Value) -> Result<(), String> {
        let (Some(kind), Some(key)) = (op["t"].as_str(), op["k"].as_str()) else {
            return Err("it has a record without kind or key".to_string());
        };
        let at = (kind.to_string(), key.to_string());
        match op.get("v") {
            Some(value) => self.0.insert(at, value.clone()),
            None => self.0.remove(&at),
        };
        Ok(())
    }

    fn all(&self) -> Vec<Value> {
        let put = |((kind, key), value): (&(String, String), &Value)| json!({"t": kind, "k": key, "v": value});
        self.0.iter().map(put).collect()
    }
}

struct Write {
    op: Value,
    done: oneshot::Sender<Result<(), NotKept>>,
}

/// The one thread that writes the state file.
struct Writer {
    queue: Option<mpsc::Sender<Write>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Writer {
    fn start(log: StateLog, live: Live, rewrite: bool) -> std::io::Result<Self> {
        let (queue, writes) = mpsc::channel();
        let thread = std::thread::Builder::new()
            .name("smsf-state".to_string())
            .spawn(move || write_all(&writes, log, live, rewrite))?;
        Ok(Self {
            queue: Some(queue),
            thread: Some(thread),
        })
    }

    /// Returns when `op` is in the file, or cannot be written.
    async fn write(&self, op: Value) -> Result<(), NotKept> {
        let (done, written) = oneshot::channel();
        let queue = self.queue.as_ref().ok_or(NotKept)?;
        queue.send(Write { op, done }).map_err(|_| NotKept)?;
        written.await.unwrap_or(Err(NotKept))
    }
}

/// What is queued is written before the store is gone.
impl Drop for Writer {
    fn drop(&mut self) {
        self.queue = None;
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn write_all(writes: &mpsc::Receiver<Write>, mut log: StateLog, mut live: Live, rewrite: bool) {
    // When the file is to be written anew.
    let mut due = rewrite.then(Instant::now);
    loop {
        let first = match due {
            Some(at) => writes.recv_timeout(at.saturating_duration_since(Instant::now())),
            None => writes.recv().map_err(Into::into),
        };
        let closed = matches!(first, Err(mpsc::RecvTimeoutError::Disconnected));
        let batch: Vec<Write> = first.into_iter().chain(writes.try_iter()).collect();
        if !batch.is_empty() {
            let ops: Vec<Value> = batch.iter().map(|w| w.op.clone()).collect();
            let written = log.append(&ops);
            match &written {
                Ok(full) => {
                    for op in &ops {
                        // Ours have a kind and a key.
                        let _ = live.apply(op);
                    }
                    if *full && due.is_none() {
                        due = Some(Instant::now());
                    }
                }
                Err(e) => log::error!("The SMSF state file cannot be written: {e}"),
            }
            for write in batch {
                let _ = write
                    .done
                    .send(written.as_ref().map(|_| ()).map_err(|_| NotKept));
            }
        }
        if due.is_some_and(|at| closed || at <= Instant::now()) {
            due = match log.compact(&live.all()) {
                Ok(()) => None,
                Err(e) => {
                    log::warn!("The SMSF state file was not compacted: {e}");
                    Some(Instant::now() + RETRY)
                }
            };
        }
        if closed {
            return;
        }
    }
}

#[cfg(test)]
#[path = "store_tests.rs"]
mod tests;
