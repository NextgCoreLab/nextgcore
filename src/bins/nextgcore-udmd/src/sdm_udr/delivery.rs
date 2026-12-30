//! The worker that tells the SDM consumers of one SUPI its data changes.
//!
//! Each consumer gets the changes one at a time, in their order, and a change that it did not
//! answer comes again with backoff. It holds back its own later changes only (#3983).

use super::*;
use std::time::Instant;
use tokio::sync::Notify;
use tokio::task::{Id, JoinError, JoinSet};

/// SUPI -> what wakes its worker for a new change. An entry is there while the worker runs.
static WAKE: Mutex<Option<HashMap<String, Arc<Notify>>>> = Mutex::new(None);

/// A consumer that has not answered its oldest change yet.
struct Unanswered {
    tries: u32,
    since: Instant,
    next: Instant,
}

/// A change was queued for `supi`: start its worker if it is the first one (`started`), and
/// wake the one that runs otherwise.
pub(super) fn start_or_wake(supi: &str, started: bool) {
    if started {
        return spawn_worker(supi.to_string());
    }
    if let Some(wake) = lock(&WAKE).as_ref().and_then(|m| m.get(supi)) {
        wake.notify_one();
    }
}

/// Every worker looks whether it is still wanted (tests).
#[cfg(test)]
pub(super) fn wake_all() {
    for wake in lock(&WAKE).iter().flat_map(HashMap::values) {
        wake.notify_one();
    }
}

/// Start `supi`'s worker: it empties the SUPI's queue ([`drain`]).
pub(super) fn spawn_worker(supi: String) {
    let generation = GENERATION.load(Ordering::SeqCst);
    let wake = Arc::new(Notify::new());
    lock(&WAKE)
        .get_or_insert_with(HashMap::new)
        .insert(supi.clone(), wake.clone());
    IN_FLIGHT.fetch_add(1, Ordering::SeqCst);
    tokio::spawn(async move {
        Box::pin(drain(&supi, generation, &wake)).await;
        if let Some(map) = lock(&WAKE).as_mut() {
            // The worker of a later queue may have its own here already.
            if map.get(&supi).is_some_and(|w| Arc::ptr_eq(w, &wake)) {
                map.remove(&supi);
            }
        }
        IN_FLIGHT.fetch_sub(1, Ordering::SeqCst);
    });
}

/// What is left of a queue.
struct Left {
    /// The oldest change that each consumer still has to be told.
    due: Vec<(UdmSdmSubscription, BySet<Vec<Value>>)>,
    /// The queue is not what the state file has.
    changed: bool,
}

/// Strike the consumers in `done` from their oldest change, and those that are not among
/// `consumers` any more from every change. A change that nobody has to be told goes. When none
/// is left the queue is removed, under the same lock, so the next accepted change starts a new
/// worker. `None` without a queue.
fn advance(supi: &str, consumers: &[UdmSdmSubscription], done: &[String]) -> Option<Left> {
    let mut map = lock(&QUEUES);
    let map = map.as_mut()?;
    let queue = map.get_mut(supi)?;
    let mut changed = !done.is_empty();
    for change in queue.iter_mut() {
        // Not written: a restart takes the consumers of that time, as none was told.
        let pending = change
            .pending
            .get_or_insert_with(|| consumers.iter().map(|c| c.id.clone()).collect());
        let before = pending.len();
        pending.retain(|id| consumers.iter().any(|c| c.id == *id));
        changed |= pending.len() != before;
    }
    let oldest = |queue: &VecDeque<Queued>, id: &str| {
        queue
            .iter()
            .position(|q| q.pending.as_ref().is_some_and(|p| p.contains(id)))
    };
    for id in done {
        if let Some(pending) = oldest(queue, id).and_then(|at| queue[at].pending.as_mut()) {
            pending.remove(id);
        }
    }
    let before = queue.len();
    queue.retain(|q| q.pending.as_ref().is_none_or(|p| !p.is_empty()));
    changed |= queue.len() != before;
    let due = consumers
        .iter()
        .filter_map(|c| Some((c.clone(), queue[oldest(queue, &c.id)?].changes.clone())))
        .collect();
    if queue.is_empty() {
        map.remove(supi);
    }
    Some(Left { due, changed })
}

/// Empty `supi`'s queue. Each step is written before the next (#1836), so a restart resumes
/// where it stopped and tells no one twice who had answered. A consumer is given up for a
/// change after [`retry_window`]. Stops when a restart's generation replaced `generation`.
async fn drain(supi: &str, generation: u64, wake: &Notify) {
    let mut telling: JoinSet<Delivery> = JoinSet::new();
    let mut told_by: HashMap<Id, String> = HashMap::new();
    let mut unanswered: HashMap<String, Unanswered> = HashMap::new();
    let mut done: Vec<String> = Vec::new();
    loop {
        let due = {
            // Under the state lock, so a change is taken only once it is written.
            let held = STATE_LOCK.lock().await;
            if GENERATION.load(Ordering::SeqCst) != generation {
                return;
            }
            let consumers = provisioned_data_subscriptions(supi);
            let Some(left) = advance(supi, &consumers, &done) else {
                return;
            };
            done.clear();
            if consumers.is_empty() {
                // Its subscriptions went without an unsubscribe (the UE was removed).
                spawn_reconcile(supi);
            }
            if left.changed {
                if let Err(e) = persist_locked(&held, &[Rec::Queue(supi)]).await {
                    log::error!(
                        "[{ue}] data delivery progress not written: {e}",
                        ue = log_ue(supi)
                    );
                }
            }
            left.due
        };
        if due.is_empty() {
            return;
        }
        if !crate::notify::notifications_enabled() {
            done = due.into_iter().map(|(consumer, _)| consumer.id).collect();
            continue;
        }
        unanswered.retain(|id, _| due.iter().any(|(consumer, _)| consumer.id == *id));
        let now = Instant::now();
        for (consumer, changes) in due {
            let waits = unanswered.get(&consumer.id).is_some_and(|u| u.next > now);
            if waits || told_by.values().any(|id| *id == consumer.id) {
                continue;
            }
            let (supi, id) = (supi.to_string(), consumer.id.clone());
            let task = telling.spawn(async move {
                #[cfg(test)]
                if PANIC_DELIVERY.load(Ordering::SeqCst) {
                    panic!("delivery task panicked (test)");
                }
                deliver(&supi, &consumer, &changes).await
            });
            told_by.insert(task.id(), id);
        }
        let idle = |u: &&Unanswered| u.next > now;
        let next = unanswered.values().filter(idle).map(|u| u.next).min();
        let mut ended = tokio::select! {
            Some(ended) = telling.join_next_with_id() => Some(ended),
            () = wake.notified() => None,
            () = tokio::time::sleep_until(next.unwrap_or(now).into()), if next.is_some() => None,
        };
        while let Some(result) = ended {
            if let Some(id) = answered(supi, result, &mut told_by, &mut unanswered) {
                done.push(id);
            }
            ended = telling.try_join_next_with_id();
        }
    }
}

/// One delivery has ended. The consumer, if it is done with its oldest change.
fn answered(
    supi: &str,
    result: Result<(Id, Delivery), JoinError>,
    told_by: &mut HashMap<Id, String>,
    unanswered: &mut HashMap<String, Unanswered>,
) -> Option<String> {
    let (task, delivery) = result.unwrap_or_else(|e| {
        // #1896 follow-up: a delivery task that ended without an outcome (it panicked, or was
        // cancelled) has no answer from its consumer, so the change is resent to it.
        log::warn!(
            "[{ue}] data delivery task ended without an answer: {e}",
            ue = log_ue(supi)
        );
        (e.id(), Delivery::Retry)
    });
    let id = told_by.remove(&task)?;
    if delivery == Delivery::Done {
        unanswered.remove(&id);
        return Some(id);
    }
    let now = Instant::now();
    let this = unanswered.entry(id.clone()).or_insert(Unanswered {
        tries: 0,
        since: now,
        next: now,
    });
    this.tries += 1;
    this.next = now + retry_backoff(this.tries);
    if this.tries < RETRY_MIN_TRIES || this.since.elapsed() < retry_window() {
        return None;
    }
    log::error!(
        "[{ue}] data change not delivered to SDM subscription {id} in {} s ({} tries): given up",
        retry_window().as_secs(),
        this.tries,
        ue = log_ue(supi)
    );
    unanswered.remove(&id);
    Some(id)
}
