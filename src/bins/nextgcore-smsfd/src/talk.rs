//! The transactions with a UE that go on now (SM-CP, TS 24.011 §5): one that the UE began and
//! one that the SMSF began. They are in memory only.

use nextgcore_sms::cp::{CpCause, CpMessage, TransactionId};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Notify};

/// How long the SMSF waits. TS 24.011 §10 leaves the values on the network side open.
#[derive(Debug, Clone, Copy)]
pub struct Timers {
    /// TC1*: for the CP-ACK to a CP-DATA, which is sent again after that.
    pub tc1: Duration,
    /// TR1N: for the RP-ACK to an RP-DATA.
    pub tr1n: Duration,
    /// To the next request to an AMF where the UE is busy.
    pub busy: Duration,
}

/// How often a CP-DATA is sent (§5.3.2.2: 1 to 3 retransmissions).
pub const SENT_AT_MOST: usize = 3;

impl Default for Timers {
    fn default() -> Self {
        Self {
            tc1: Duration::from_secs(10),
            tr1n: Duration::from_secs(40),
            busy: Duration::from_secs(2),
        }
    }
}

/// How long the UE can repeat the CP-DATA of a transaction that is over, as our CP-ACK got
/// lost.
const REPEATS_FOR: Duration = Duration::from_secs(60);

/// How many messages of one UE wait to be read at most.
const UNREAD_MAX: usize = 8;

/// A transaction that the UE began.
struct Originated {
    ti: TransactionId,
    rpdu: Vec<u8>,
    acked: Arc<Notify>,
}

/// A transaction that the SMSF began.
struct Terminated {
    ti: TransactionId,
    events: mpsc::Sender<CpMessage>,
}

#[derive(Default)]
struct State {
    originated: Option<Originated>,
    unread: usize,
    terminated: Option<Terminated>,
    /// The last one that is over.
    ended: Option<(TransactionId, Instant)>,
    last_ti: u8,
    last_reference: u8,
    /// Somebody delivers to the UE, or ends messages for it.
    is_claimed: bool,
    /// Deliver once more after that; whether also before its time.
    again: Option<bool>,
    /// The UE was reported to be reachable since then.
    is_back: bool,
}

#[derive(Default)]
pub struct Talk {
    state: Mutex<State>,
    /// The messages of one UE are stored one after the other.
    pub storing: tokio::sync::Mutex<()>,
}

pub enum Begun {
    /// A new transaction. The result is told when the UE has the answer.
    New(Arc<Notify>),
    /// The same CP-DATA again: our CP-ACK got lost.
    Repeated,
    TooMany,
}

impl Talk {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A CP-DATA of the UE, in a transaction that it began.
    ///
    /// A UE with another message sends no CP-ACK for the last one. The CP-DATA with another TI
    /// stands for it (§5.4).
    pub fn begin(&self, ti: TransactionId, rpdu: &[u8]) -> Begun {
        let mut state = self.lock();
        if let Some(now) = &state.originated {
            if now.ti == ti && now.rpdu == rpdu {
                return Begun::Repeated;
            }
        }
        if state.unread >= UNREAD_MAX {
            return Begun::TooMany;
        }
        state.unread += 1;
        let acked = Arc::new(Notify::new());
        let begun = Originated {
            ti,
            rpdu: rpdu.to_vec(),
            acked: acked.clone(),
        };
        if let Some(old) = state.originated.replace(begun) {
            old.acked.notify_one();
        }
        Begun::New(acked)
    }

    pub fn is_read(&self) {
        let mut state = self.lock();
        state.unread = state.unread.saturating_sub(1);
    }

    /// A CP-ACK or CP-ERROR of the UE, in a transaction that it began.
    pub fn acked(&self, ti: TransactionId) {
        if let Some(now) = self.lock().originated.as_ref().filter(|now| now.ti == ti) {
            now.acked.notify_one();
        }
    }

    /// The transaction that [`Self::begin`] gave `acked` for is over.
    pub fn end(&self, acked: &Arc<Notify>) {
        let mut state = self.lock();
        let is_it = |now: &mut Originated| Arc::ptr_eq(&now.acked, acked);
        state.originated.take_if(is_it);
    }

    /// Begin a transaction with the UE. The RP message reference is for it, too.
    pub fn open(&self) -> Open<'_> {
        let mut state = self.lock();
        state.last_ti = (state.last_ti + 1) % 7;
        state.last_reference = state.last_reference.wrapping_add(1);
        // 0 to 6 is always good.
        let ti = TransactionId::new(false, state.last_ti);
        let ti = ti.unwrap_or_else(|_| unreachable!("a TI of 0 to 6"));
        let (events, receiver) = mpsc::channel(8);
        state.terminated = Some(Terminated { ti, events });
        Open {
            talk: self,
            ti,
            reference: state.last_reference,
            events: receiver,
        }
    }

    /// A message of the UE in a transaction that the SMSF began, for the one who waits for it.
    /// Otherwise, what to answer.
    pub fn take(&self, message: CpMessage) -> Option<CpMessage> {
        let ti = message.ti().of_peer();
        let state = self.lock();
        if let Some(now) = state.terminated.as_ref().filter(|now| now.ti == ti) {
            // When there are too many, the rest are repetitions.
            let _ = now.events.try_send(message);
            return None;
        }
        if !matches!(message, CpMessage::Data { .. }) {
            return None;
        }
        let lately = |(_, at): &(TransactionId, Instant)| at.elapsed() < REPEATS_FOR;
        Some(match state.ended.filter(lately) {
            Some((ended, _)) if ended == ti => CpMessage::Ack { ti },
            _ => CpMessage::Error {
                ti,
                cause: CpCause::INVALID_TRANSACTION_IDENTIFIER,
            },
        })
    }

    /// Whether the UE can still repeat a message of the last transaction.
    fn is_recent(&self) -> bool {
        let ended = self.lock().ended;
        ended.is_some_and(|(_, at)| at.elapsed() < REPEATS_FOR)
    }

    /// Whether the caller is the one that now delivers to the UE. Otherwise that one does it
    /// once more, `early` also before the time of the next attempt.
    pub fn claim(&self, early: bool) -> bool {
        let mut state = self.lock();
        if state.is_claimed {
            state.again = Some(early || state.again == Some(true));
            return false;
        }
        state.is_claimed = true;
        true
    }

    /// [`Self::claim`] as the UE is reported to be reachable. Who delivers to it now does it
    /// once more, unless the report was of its own attempt ([`Self::was_there`]).
    pub fn claim_as_back(&self) -> bool {
        let mut state = self.lock();
        state.is_back = state.is_claimed;
        !std::mem::replace(&mut state.is_claimed, true)
    }

    /// The UE was there in this attempt, which failed for another reason: a report that it can
    /// be reached says nothing new.
    pub fn was_there(&self) {
        self.lock().is_back = false;
    }

    /// Only if nobody has it. Nothing is asked of who has.
    pub fn try_claim(&self) -> bool {
        !std::mem::replace(&mut self.lock().is_claimed, true)
    }

    /// The end of a claim, if nobody asked for once more.
    pub fn release(&self) -> Option<bool> {
        let mut state = self.lock();
        let is_back = std::mem::take(&mut state.is_back).then_some(true);
        let again = is_back.or(state.again.take());
        state.is_claimed = again.is_some();
        again
    }
}

/// A transaction that the SMSF began. It is over when this is dropped.
pub struct Open<'a> {
    talk: &'a Talk,
    pub ti: TransactionId,
    pub reference: u8,
    pub events: mpsc::Receiver<CpMessage>,
}

impl Drop for Open<'_> {
    fn drop(&mut self) {
        let mut state = self.talk.lock();
        state.terminated = None;
        state.ended = Some((self.ti, Instant::now()));
    }
}

/// By the SUPI of the UE.
#[derive(Default)]
pub struct Talks(Mutex<HashMap<String, Arc<Talk>>>);

impl Talks {
    pub fn of(&self, supi: &str) -> Arc<Talk> {
        let mut talks = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if talks.len() >= 1024 {
            talks.retain(|_, talk| Arc::strong_count(talk) > 1 || talk.is_recent());
        }
        talks.entry(supi.to_string()).or_default().clone()
    }
}
