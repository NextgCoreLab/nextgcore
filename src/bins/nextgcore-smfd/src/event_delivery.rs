//! Delivery of Nsmf_EventExposure notifications off the request path (#2720).
//!
//! An event is queued for its subscription and the procedure that caused it goes on.
//! Each subscription has its own queue and at most one task that empties it, so its
//! events arrive in order. After a failure the task waits, twice as long after each one,
//! before it tries again.
//!
//! The number of notifications in flight is limited, and consumers that do not answer do
//! not use up that limit for the others: one address (host and port) has at most
//! [`MAX_PER_TARGET`] of them, whatever number of subscriptions names it, and a
//! subscription whose last attempt failed takes its place from a smaller pool of its own.
//!
//! The queues are in memory only, like the subscriptions themselves.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore, SemaphorePermit};

/// Notifications one subscription may have waiting. Above it the oldest is dropped.
pub(crate) const MAX_WAITING: usize = 256;

/// How often one notification is sent before it is given up.
const MAX_ATTEMPTS: u32 = 5;

/// The longest wait after a failure.
const MAX_BACKOFF: Duration = Duration::from_secs(60);

/// Notifications in flight at the same time, over all subscriptions that have not failed.
const MAX_IN_FLIGHT: usize = 64;

/// The same for subscriptions whose last attempt failed.
const MAX_RETRIES_IN_FLIGHT: usize = 16;

/// Notifications in flight to one host and port, of both kinds.
const MAX_PER_TARGET: usize = 8;

static IN_FLIGHT: Semaphore = Semaphore::const_new(MAX_IN_FLIGHT);
static RETRIES_IN_FLIGHT: Semaphore = Semaphore::const_new(MAX_RETRIES_IN_FLIGHT);

type Target = (String, u16);

/// The limit of each host and port that notifications are in flight to or wait for.
static TARGETS: Mutex<Option<HashMap<Target, Arc<Semaphore>>>> = Mutex::new(None);

/// A place in flight: one of the target's and one of the pool's. The target's is taken
/// first, so that what waits for a busy target holds no place in the pool.
struct Place {
    target: Target,
    of_target: Option<OwnedSemaphorePermit>,
    _of_pool: Option<SemaphorePermit<'static>>,
}

impl Place {
    /// `failed`: the last attempt for this subscription failed.
    async fn take(target: Target, failed: bool) -> Self {
        let limit = TARGETS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_or_insert_with(HashMap::new)
            .entry(target.clone())
            .or_insert_with(|| Arc::new(Semaphore::new(MAX_PER_TARGET)))
            .clone();
        let pool = if failed {
            &RETRIES_IN_FLIGHT
        } else {
            &IN_FLIGHT
        };
        // The semaphores are never closed, so both are granted.
        Self {
            target,
            of_target: limit.acquire_owned().await.ok(),
            _of_pool: pool.acquire().await.ok(),
        }
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut targets = TARGETS.lock().unwrap_or_else(PoisonError::into_inner);
        self.of_target = None;
        // The map has the only reference: nobody else sends to this target or waits for it.
        if let Some(targets) = targets.as_mut() {
            if targets
                .get(&self.target)
                .is_some_and(|limit| Arc::strong_count(limit) == 1)
            {
                targets.remove(&self.target);
            }
        }
    }
}

/// `smf_event_notifications_total{result}`: `delivered` (2xx), `refused` (another answer
/// that a repetition does not change), `failed` (one attempt without an answer, or with
/// 429 or 5xx), `dropped` (given up: too many attempts, or too many waiting).
pub static NOTIFICATIONS: nextgcore_metrics::nf::CounterFamily =
    nextgcore_metrics::nf::CounterFamily::new(
        "smf_event_notifications_total",
        "Nsmf_EventExposure notifications by result; failed counts attempts",
        &["result"],
    );

/// One notification: where it goes and its body.
pub(crate) struct Notification {
    pub callback_uri: String,
    pub body: String,
    /// The event name, for logs.
    pub event: &'static str,
}

#[derive(Default)]
struct Queue {
    waiting: VecDeque<Notification>,
    /// A task is emptying this queue.
    running: bool,
    /// Failed attempts since the last answer.
    failures: u32,
    /// The time before which nothing is sent, after a failure.
    not_before: Option<tokio::time::Instant>,
    /// The subscription has made its last report: the queue goes when it is empty.
    last: bool,
}

static QUEUES: Mutex<Option<HashMap<String, Queue>>> = Mutex::new(None);

fn lock() -> MutexGuard<'static, Option<HashMap<String, Queue>>> {
    QUEUES.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Work on the queue of `subscription`, if there is one.
fn with_queue<T>(subscription: &str, f: impl FnOnce(&mut Queue) -> T) -> Option<T> {
    lock().as_mut()?.get_mut(subscription).map(f)
}

/// The wait after `failures` failed attempts in a row.
fn backoff(failures: u32) -> Duration {
    let first = if cfg!(test) {
        Duration::from_millis(20)
    } else {
        Duration::from_secs(1)
    };
    first
        .saturating_mul(1 << failures.saturating_sub(1).min(16))
        .min(MAX_BACKOFF)
}

/// Queue `notification` for `subscription`. `last`: the subscription ended with this
/// report, which is still delivered.
pub(crate) fn enqueue(subscription: &str, notification: Notification, last: bool) {
    let (start, dropped) = {
        let mut queues = lock();
        let queue = queues
            .get_or_insert_with(HashMap::new)
            .entry(subscription.to_string())
            .or_default();
        queue.waiting.push_back(notification);
        queue.last |= last;
        let dropped = queue.waiting.len() > MAX_WAITING && queue.waiting.pop_front().is_some();
        (!std::mem::replace(&mut queue.running, true), dropped)
    };
    if dropped {
        NOTIFICATIONS.inc(&["dropped"]);
        log::debug!(
            "Event subscription {subscription}: too many notifications wait, the oldest is dropped"
        );
    }
    if start {
        let subscription = subscription.to_string();
        tokio::spawn(async move { empty(&subscription).await });
    }
}

/// The subscription is gone (removed or expired): nothing more is sent for it.
pub(crate) fn discard(subscription: &str) {
    if let Some(queues) = lock().as_mut() {
        queues.remove(subscription);
    }
}

/// The next notification of `subscription`. With none left its task ends; the queue is
/// kept only for the failures it remembers.
fn next(subscription: &str) -> Option<Notification> {
    let mut queues = lock();
    let queues = queues.as_mut()?;
    let queue = queues.get_mut(subscription)?;
    if let Some(notification) = queue.waiting.pop_front() {
        return Some(notification);
    }
    queue.running = false;
    if queue.last || queue.failures == 0 {
        queues.remove(subscription);
    }
    None
}

/// Send what waits for `subscription`, one after the other.
async fn empty(subscription: &str) {
    while let Some(notification) = next(subscription) {
        send(subscription, &notification).await;
    }
}

async fn send(subscription: &str, notification: &Notification) {
    let event = notification.event;
    for _ in 0..MAX_ATTEMPTS {
        // `None`: the subscription was removed while this one was waiting.
        let Some((not_before, failed)) =
            with_queue(subscription, |q| (q.not_before, q.failures > 0))
        else {
            return;
        };
        if let Some(at) = not_before {
            tokio::time::sleep_until(at).await;
        }
        let answer = {
            // An address that cannot be read fails below, without a connection.
            let target =
                crate::policy::split_host_port(&notification.callback_uri).unwrap_or_default();
            let _place = Place::take(target, failed).await;
            if with_queue(subscription, |_| ()).is_none() {
                return;
            }
            crate::event_exposure::post(&notification.callback_uri, &notification.body).await
        };
        let why = match answer {
            Ok(status) if status != 429 && status < 500 => {
                with_queue(subscription, |q| {
                    q.failures = 0;
                    q.not_before = None;
                });
                if (200..300).contains(&status) {
                    NOTIFICATIONS.inc(&["delivered"]);
                    log::debug!("Event subscription {subscription}: {event} delivered ({status})");
                } else {
                    NOTIFICATIONS.inc(&["refused"]);
                    log::warn!(
                        "Event subscription {subscription}: the consumer answered {status} to \
                         {event}; it is not sent again"
                    );
                }
                return;
            }
            Ok(status) => format!("status {status}"),
            Err(e) => e,
        };
        NOTIFICATIONS.inc(&["failed"]);
        let failures = with_queue(subscription, |q| {
            q.failures = q.failures.saturating_add(1);
            q.not_before = Some(tokio::time::Instant::now() + backoff(q.failures));
            q.failures
        });
        // Said once per outage at warn level.
        if failures == Some(1) {
            log::warn!("Event subscription {subscription}: {event} not delivered ({why}); tried again later");
        } else {
            log::debug!("Event subscription {subscription}: {event} not delivered ({why})");
        }
    }
    NOTIFICATIONS.inc(&["dropped"]);
    log::warn!("Event subscription {subscription}: {event} given up after {MAX_ATTEMPTS} attempts");
}

/// Whether notifications are on their way to consumers that have not failed: what a
/// graceful shutdown waits for.
pub(crate) fn first_attempts_running() -> bool {
    lock()
        .as_ref()
        .is_some_and(|q| q.values().any(|q| q.running && q.failures == 0))
}

/// Test-only: forget every queue.
#[cfg(test)]
pub(crate) fn clear_for_test() {
    lock().take();
}

/// Test-only: wait until no notification is queued or in flight.
#[cfg(test)]
pub(crate) async fn settled() {
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while lock()
        .as_ref()
        .is_some_and(|q| q.values().any(|q| q.running))
    {
        assert!(
            std::time::Instant::now() < deadline,
            "notifications still queued"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[cfg(test)]
#[path = "tests/event_delivery.rs"]
mod tests;
