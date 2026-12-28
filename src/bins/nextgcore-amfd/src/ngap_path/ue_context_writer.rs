//! The writer of the UE context store: a thread of its own doing the blocking store calls,
//! so the NGAP task only ever enqueues (#686).

use super::ue_context_store::{StoredUeContext, UeContextBackend, Written};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

enum Op {
    Put(Box<StoredUeContext>),
    /// The UE registered here: the record is this AMF's, whoever it names.
    Claim(Box<StoredUeContext>),
    /// With this AMF's instance.
    Delete(String),
}

enum Turn {
    Supi(String),
    Flush(tokio::sync::oneshot::Sender<()>),
}

/// What waits for the store: one operation per UE at most, because a newer one takes the
/// place of the one before. So the queue does not grow while the store hangs (#3164).
#[derive(Default)]
struct Queue {
    turns: VecDeque<Turn>,
    ops: HashMap<String, Op>,
    /// The SUPIs whose claim is not done yet. What is written for them next is a claim too.
    unclaimed: HashSet<String>,
    closed: bool,
}

#[derive(Default)]
struct Shared {
    queue: Mutex<Queue>,
    changed: Condvar,
    failed: Mutex<HashSet<String>>,
    lost: Mutex<HashSet<String>>,
}

fn lock<T>(of: &Mutex<T>) -> MutexGuard<'_, T> {
    of.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A write or delete the store refused, or did not answer in time, is reported in `failed`
/// (#1176 review m1), by SUPI, until a later operation for that SUPI succeeds. The next
/// sweep retries it: a write that was done after all is the same when it is done again.
///
/// `lost` has the SUPIs whose record another AMF instance holds now (#1185 review M1).
pub struct UeContextWriter {
    shared: Arc<Shared>,
}

impl UeContextWriter {
    pub fn spawn(backend: Arc<dyn UeContextBackend>) -> Self {
        let shared = Arc::<Shared>::default();
        let own = Arc::clone(&shared);
        let spawned = std::thread::Builder::new()
            .name("amf-ue-store".into())
            .spawn(move || own.run(&*backend));
        if let Err(e) = spawned {
            log::error!("The UE context writer thread did not start: {e}");
        }
        Self { shared }
    }

    /// The SUPIs another AMF instance took over, taken.
    pub(super) fn take_lost(&self) -> HashSet<String> {
        std::mem::take(&mut *lock(&self.shared.lost))
    }

    /// The SUPIs whose last write or delete failed, taken.
    pub(super) fn take_failed(&self) -> HashSet<String> {
        std::mem::take(&mut *lock(&self.shared.failed))
    }

    pub(super) fn put(&self, rec: StoredUeContext) {
        self.enqueue(rec.supi.clone(), Op::Put(Box::new(rec)));
    }

    /// Write the record of a UE that registered here (see [`UeContextBackend::claim`]).
    pub(super) fn claim(&self, rec: StoredUeContext) {
        self.enqueue(rec.supi.clone(), Op::Claim(Box::new(rec)));
    }

    pub(super) fn delete(&self, supi: &str, instance: &str) {
        self.enqueue(supi.to_string(), Op::Delete(instance.to_string()));
    }

    fn enqueue(&self, supi: String, op: Op) {
        let mut queue = lock(&self.shared.queue);
        let op = match op {
            Op::Put(rec) if queue.unclaimed.contains(&supi) => Op::Claim(rec),
            op => op,
        };
        if matches!(op, Op::Claim(_)) {
            queue.unclaimed.insert(supi.clone());
            lock(&self.shared.lost).remove(&supi);
        } else {
            queue.unclaimed.remove(&supi);
        }
        if queue.ops.insert(supi.clone(), op).is_none() {
            queue.turns.push_back(Turn::Supi(supi));
        }
        self.shared.changed.notify_one();
    }

    /// Resolves once everything enqueued before it was tried at the store.
    pub(super) fn flush(&self) -> tokio::sync::oneshot::Receiver<()> {
        let (done, wait) = tokio::sync::oneshot::channel();
        lock(&self.shared.queue).turns.push_back(Turn::Flush(done));
        self.shared.changed.notify_one();
        wait
    }

    /// How many operations wait.
    #[cfg(test)]
    pub(super) fn waiting(&self) -> usize {
        lock(&self.shared.queue).turns.len()
    }
}

impl Drop for UeContextWriter {
    /// The thread does what waits, and ends.
    fn drop(&mut self) {
        lock(&self.shared.queue).closed = true;
        self.shared.changed.notify_one();
    }
}

impl Shared {
    fn next(&self) -> Option<(Turn, Option<Op>)> {
        let mut queue = lock(&self.queue);
        loop {
            if let Some(turn) = queue.turns.pop_front() {
                let op = match &turn {
                    Turn::Supi(supi) => queue.ops.remove(supi),
                    Turn::Flush(_) => None,
                };
                return Some((turn, op));
            }
            if queue.closed {
                return None;
            }
            queue = self
                .changed
                .wait(queue)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    fn run(&self, backend: &dyn UeContextBackend) {
        // One line when the store begins to fail and one when it works again, not one per UE.
        let mut failing = false;
        while let Some((turn, op)) = self.next() {
            let supi = match turn {
                Turn::Supi(supi) => supi,
                Turn::Flush(done) => {
                    let _ = done.send(());
                    continue;
                }
            };
            let is_claim = matches!(op, Some(Op::Claim(_)));
            let done = match op {
                Some(Op::Claim(rec)) => backend.claim(&rec),
                Some(Op::Put(rec)) => backend.put(&rec).map(|written| {
                    let queue = lock(&self.queue);
                    // The UE can have registered here during the write.
                    if written == Written::Lost && !queue.unclaimed.contains(&supi) {
                        log::info!("A UE context is held by another AMF of the set now");
                        lock(&self.lost).insert(supi.clone());
                    }
                }),
                Some(Op::Delete(instance)) => backend.delete(&supi, &instance),
                None => continue,
            };
            match done {
                Ok(()) => {
                    lock(&self.failed).remove(&supi);
                    let mut queue = lock(&self.queue);
                    if is_claim && !matches!(queue.ops.get(&supi), Some(Op::Claim(_))) {
                        queue.unclaimed.remove(&supi);
                    }
                    drop(queue);
                    if std::mem::take(&mut failing) {
                        log::info!("The UE context store works again");
                    }
                }
                Err(e) => {
                    lock(&self.failed).insert(supi);
                    if !std::mem::replace(&mut failing, true) {
                        log::warn!("A UE context was not stored or deleted (retried): {e}");
                    }
                }
            }
        }
    }
}
