//! The messages that wait for their receiver, in memory and in the state file, and when each
//! is tried again.
//!
//! A message is the TPDU as it came. Neither it nor a number goes into a log line: a
//! [`Message`] has no `Debug`.

use crate::store::{NotKept, Store};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::BuildHasher;
use std::sync::{Mutex, MutexGuard, PoisonError};

/// The kind of record in the state file.
pub const MESSAGE: &str = "sms";

/// How long the same TPDU of the same sender is a repetition, in seconds: the sender did not
/// get the RP-ACK.
const REPEATED_WITHIN: i64 = 600;

/// TP-RD in the first octet of an SMS-SUBMIT (TS 23.040 §9.2.3.25). A repetition may have it.
const REJECT_DUPLICATES: u8 = 0x04;

/// How many messages wait at most, and how long, in seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub per_receiver: usize,
    pub per_sender: usize,
    pub total: usize,
    /// Of a message without TP-VP.
    pub default_validity: i64,
    /// Also of one with a longer TP-VP.
    pub max_validity: i64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            per_receiver: 50,
            per_sender: 50,
            total: 10_000,
            default_validity: 24 * 3600,
            max_validity: 7 * 24 * 3600,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Kind {
    /// An SMS-SUBMIT of a UE.
    Submit,
    /// An SMS-STATUS-REPORT of this SMSF.
    StatusReport,
}

/// All times are in seconds since the epoch.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Message {
    pub kind: Kind,
    /// The SUPI of the receiver.
    pub to: String,
    /// The SUPI and the number of the sender. A status report has none.
    pub from: Option<(String, String)>,
    #[serde(with = "hex")]
    pub tpdu: Vec<u8>,
    pub stored_at: i64,
    /// From then on it is too old.
    pub ends_at: i64,
    pub attempts: u32,
    pub next_at: i64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Taken {
    Stored(u64),
    /// It was taken before, at this time.
    Repeated(i64),
}

#[derive(Debug, PartialEq, Eq)]
pub enum NotTaken {
    /// A limit is reached.
    Full,
    NotKept,
}

/// The wait after this many attempts, in seconds.
fn wait_after(attempts: u32) -> i64 {
    match attempts {
        0 | 1 => 60,
        2 => 5 * 60,
        3 => 15 * 60,
        _ => 60 * 60,
    }
}

struct Held {
    message: Message,
    /// It is in the file. Before that it only counts for the limits.
    is_kept: bool,
}

#[derive(Default)]
struct Waiting {
    /// In the order in which they came.
    by_id: BTreeMap<u64, Held>,
    last_id: u64,
    /// When a TPDU was taken, by its keyed hash.
    taken: HashMap<(u64, u64), i64>,
}

#[derive(Default)]
pub struct Messages {
    waiting: Mutex<Waiting>,
    limits: Limits,
    /// Two keys of 128 bits, new at each start.
    keys: (RandomState, RandomState),
}

impl Messages {
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            ..Self::default()
        }
    }

    fn lock(&self) -> MutexGuard<'_, Waiting> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn hash(&self, sender: &str, tpdu: &[u8]) -> (u64, u64) {
        let mut tpdu = tpdu.to_vec();
        if let Some(first) = tpdu.first_mut() {
            *first &= !REJECT_DUPLICATES;
        }
        let of = (sender, tpdu);
        (self.keys.0.hash_one(&of), self.keys.1.hash_one(&of))
    }

    /// What tells a repetition of `message`. A status report is never one.
    fn mark_of(&self, message: &Message) -> Option<(u64, u64)> {
        let (sender, _) = message.from.as_ref()?;
        Some(self.hash(sender, &message.tpdu))
    }

    /// A message of the state file.
    pub fn restore(&self, id: u64, message: Message) {
        let mark = self.mark_of(&message);
        let mut waiting = self.lock();
        waiting.last_id = waiting.last_id.max(id);
        if let Some(mark) = mark {
            waiting.taken.insert(mark, message.stored_at);
        }
        let is_kept = true;
        waiting.by_id.insert(id, Held { message, is_kept });
    }

    /// A place for `message`, or why there is none.
    fn reserve(&self, message: &Message) -> Result<u64, Result<Taken, NotTaken>> {
        let mark = self.mark_of(message);
        let now = message.stored_at;
        let mut waiting = self.lock();
        waiting.taken.retain(|_, at| now - *at < REPEATED_WITHIN);
        if let Some(at) = mark.and_then(|mark| waiting.taken.get(&mark)) {
            return Err(Ok(Taken::Repeated(*at)));
        }
        let count = |is: &dyn Fn(&Message) -> bool| {
            waiting.by_id.values().filter(|h| is(&h.message)).count()
        };
        let sender = |m: &Message| m.from.as_ref().map(|(supi, _)| supi.clone());
        let of = sender(message);
        let is_full = waiting.by_id.len() >= self.limits.total
            || count(&|m| m.to == message.to) >= self.limits.per_receiver
            || of.is_some() && count(&|m| sender(m) == of) >= self.limits.per_sender;
        if is_full {
            return Err(Err(NotTaken::Full));
        }
        waiting.last_id += 1;
        let id = waiting.last_id;
        let held = Held {
            message: message.clone(),
            is_kept: false,
        };
        waiting.by_id.insert(id, held);
        Ok(id)
    }

    /// The message, if it still waits.
    pub fn get(&self, id: u64) -> Option<Message> {
        let waiting = self.lock();
        let held = waiting.by_id.get(&id).filter(|h| h.is_kept)?;
        Some(held.message.clone())
    }

    /// The first message for `to`, and its ID.
    pub fn first_for(&self, to: &str) -> Option<(u64, Message)> {
        let waiting = self.lock();
        let mut kept = waiting.by_id.iter().filter(|(_, h)| h.is_kept);
        let (id, held) = kept.find(|(_, h)| h.message.to == to)?;
        Some((*id, held.message.clone()))
    }

    /// How many messages wait for `to`.
    pub fn count_for(&self, to: &str) -> usize {
        let waiting = self.lock();
        let kept = waiting.by_id.values().filter(|h| h.is_kept);
        kept.filter(|h| h.message.to == to).count()
    }

    /// The receivers whose first message is to be tried at `now`. The others for the same
    /// receiver wait for that one.
    pub fn due(&self, now: i64) -> Vec<String> {
        let waiting = self.lock();
        let mut seen = HashSet::new();
        let kept = waiting.by_id.values().filter(|h| h.is_kept);
        let first = kept.filter(|h| seen.insert(h.message.to.as_str()));
        let due = first.filter(|h| h.message.next_at <= now);
        due.map(|h| h.message.to.clone()).collect()
    }

    pub fn limits(&self) -> Limits {
        self.limits
    }

    /// The messages that are too old at `now`.
    pub fn too_old(&self, now: i64) -> Vec<(u64, Message)> {
        let waiting = self.lock();
        let kept = waiting.by_id.iter().filter(|(_, h)| h.is_kept);
        let old = kept.filter(|(_, h)| h.message.ends_at <= now);
        old.map(|(id, h)| (*id, h.message.clone())).collect()
    }

    pub fn count(&self) -> usize {
        self.lock().by_id.len()
    }
}

/// The key of a record. The records of the file are in the order of their keys.
fn key(id: u64) -> String {
    format!("{id:020}")
}

impl Store {
    /// Keep `message`. It is in the file when this returns [`Taken::Stored`].
    ///
    /// The messages of one sender come one after the other.
    pub async fn take(&self, message: Message) -> Result<Taken, NotTaken> {
        let id = match self.messages.reserve(&message) {
            Ok(id) => id,
            Err(known) => return known,
        };
        let op = json!({"t": MESSAGE, "k": key(id), "v": message});
        let written = self.write(op).await;
        let mark = self.messages.mark_of(&message);
        let mut waiting = self.messages.lock();
        if written.is_err() {
            waiting.by_id.remove(&id);
            return Err(NotTaken::NotKept);
        }
        if let Some(held) = waiting.by_id.get_mut(&id) {
            held.is_kept = true;
        }
        if let Some(mark) = mark {
            waiting.taken.insert(mark, message.stored_at);
        }
        Ok(Taken::Stored(id))
    }

    /// An attempt for the message failed at `now`.
    pub async fn postpone(&self, id: u64, now: i64) -> Result<(), NotKept> {
        let Some(mut message) = self.messages.get(id) else {
            return Ok(());
        };
        message.attempts = message.attempts.saturating_add(1);
        message.next_at = now + wait_after(message.attempts);
        let op = json!({"t": MESSAGE, "k": key(id), "v": message});
        // Also when it is not written: else it would be tried again at once.
        let written = self.write(op).await;
        if let Some(held) = self.messages.lock().by_id.get_mut(&id) {
            held.message = message;
        }
        written
    }

    /// The message is delivered, refused or too old. Its text leaves the file within
    /// [`crate::store::ERASED_WITHIN`].
    pub async fn finish(&self, id: u64) -> Result<(), NotKept> {
        // Also when it is not written: a message that the UE has is not sent again before a
        // restart.
        self.messages.lock().by_id.remove(&id);
        self.write(json!({"t": MESSAGE, "k": key(id)})).await
    }
}

#[cfg(test)]
#[path = "messages_tests.rs"]
mod tests;
