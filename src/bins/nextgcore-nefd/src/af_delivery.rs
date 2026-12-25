//! #2638: notifications to an AF, in order and tried again.
//!
//! The notifications of one subscription wait in a queue of their own, and a task sends
//! them one after the other, so an AF that does not answer delays only itself. An attempt
//! that fails for the moment (no answer, 429, 500, 502 to 504) is repeated up to
//! [`ATTEMPTS`] times, with growing waits or after the `Retry-After` of the AF (TS 29.500
//! §6.4). A lost answer cannot be told from a lost request, so an AF may get one twice.
//! What is given up on is counted in [`GIVEN_UP`]. The queues are not kept over a restart.

use crate::NorthboundApi;
use serde_json::Value;
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

const ATTEMPTS: u32 = 5;
/// The wait after the first attempt; each one after it is twice as long. Together they
/// outlast [`nextgcore_sbi::throttle::MAX_RETRY_AFTER`], for which the client holds back
/// what else goes to an AF that sent a `Retry-After`.
const FIRST_WAIT: Duration = Duration::from_millis(if cfg!(test) { 10 } else { 1000 });
/// A `Retry-After` above this is not waited for.
const LONGEST_WAIT: Duration = Duration::from_secs(60);
/// How many notifications of one subscription wait. One more takes the place of the oldest.
const WAITING: usize = 32;

/// Notifications that no AF got, by reason.
pub(crate) static GIVEN_UP: nextgcore_metrics::nf::CounterFamily =
    nextgcore_metrics::nf::CounterFamily::new(
        "nef_af_notifications_given_up_total",
        "Notifications to an AF given up on, by reason",
        &["reason"],
    );

/// How one attempt ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Attempt {
    Delivered,
    /// Another attempt gives the same.
    Refused,
    /// Worth another attempt, after the time the AF asked for, if it did.
    Failed(Option<Duration>),
}

impl Attempt {
    /// From the status and the `Retry-After` of the AF's answer.
    pub(crate) fn of(status: u16, retry_after: Option<&str>) -> Self {
        match status {
            200..=299 => Self::Delivered,
            429 | 500 | 502 | 503 | 504 => {
                let secs = retry_after.and_then(|v| v.trim().parse().ok());
                Self::Failed(secs.map(Duration::from_secs))
            }
            _ => Self::Refused,
        }
    }
}

struct Notification {
    api: NorthboundApi,
    destination: String,
    body: Value,
}

/// What waits for one subscription, whose task runs as long as this is there.
#[derive(Default)]
struct Queue {
    waiting: VecDeque<Notification>,
    /// The AF has deleted the subscription.
    forgotten: bool,
}

static QUEUES: Mutex<BTreeMap<String, Queue>> = Mutex::new(BTreeMap::new());

fn queues() -> MutexGuard<'static, BTreeMap<String, Queue>> {
    QUEUES.lock().unwrap_or_else(|e| e.into_inner())
}

/// Send `body` to the AF after what already waits for `sub_id`. Needs a runtime.
pub(crate) fn send(sub_id: &str, api: NorthboundApi, destination: String, body: Value) {
    let mut queues = queues();
    let new_task = !queues.contains_key(sub_id);
    let waiting = &mut queues.entry(sub_id.to_string()).or_default().waiting;
    if waiting.len() >= WAITING {
        waiting.pop_front();
        give_up(sub_id, "queue_full", 1);
    }
    waiting.push_back(Notification {
        api,
        destination,
        body,
    });
    drop(queues);
    if new_task {
        drop(crate::spawn_detached(drain(sub_id.to_string())));
    }
}

/// The AF has deleted `sub_id`: what it has not got yet is not sent any more.
pub(crate) fn forget(sub_id: &str) {
    if let Some(queue) = queues().get_mut(sub_id) {
        queue.waiting.clear();
        queue.forgotten = true;
    }
}

fn give_up(sub_id: &str, reason: &'static str, count: usize) {
    for _ in 0..count {
        GIVEN_UP.inc(&[reason]);
    }
    if count > 0 {
        log::warn!("{count} notification(s) of {sub_id} not delivered to the AF: {reason}");
    }
}

/// Removes the queue of a task that did not come to its end, because it panicked.
struct Task {
    sub_id: String,
    ended: bool,
}

impl Drop for Task {
    fn drop(&mut self) {
        if !self.ended {
            let left = queues().remove(&self.sub_id);
            give_up(&self.sub_id, "stopped", left.map_or(0, |q| q.waiting.len()));
        }
    }
}

async fn drain(sub_id: String) {
    let mut task = Task {
        sub_id,
        ended: false,
    };
    loop {
        let next = {
            let mut queues = queues();
            let next = queues
                .get_mut(&task.sub_id)
                .and_then(|queue| queue.waiting.pop_front());
            if next.is_none() {
                // Under the same lock: what comes after this starts a new task.
                queues.remove(&task.sub_id);
                task.ended = true;
            }
            next
        };
        let Some(next) = next else {
            return;
        };
        if let Err(reason) = deliver(&task.sub_id, &next).await {
            give_up(&task.sub_id, reason, 1);
        }
    }
}

async fn deliver(sub_id: &str, notification: &Notification) -> Result<(), &'static str> {
    let Notification {
        api,
        destination,
        body,
    } = notification;
    let mut wait = FIRST_WAIT;
    for attempt in 1..=ATTEMPTS {
        match crate::forward_notification_to_af(sub_id, *api, destination.clone(), body.clone())
            .await
        {
            Attempt::Delivered => return Ok(()),
            Attempt::Refused => return Err("refused"),
            Attempt::Failed(_) if attempt == ATTEMPTS => break,
            Attempt::Failed(Some(asked)) if asked > LONGEST_WAIT => return Err("retry_after"),
            Attempt::Failed(asked) => tokio::time::sleep(asked.unwrap_or(wait)).await,
        }
        wait *= 2;
        if queues().get(sub_id).is_some_and(|queue| queue.forgotten) {
            return Ok(());
        }
    }
    Err("no_success")
}

#[cfg(test)]
#[path = "af_delivery_tests.rs"]
mod tests;
