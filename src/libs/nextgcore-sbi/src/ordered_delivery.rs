//! Notifications to a consumer, in order and tried again (#2638).
//!
//! The notifications of one subscription wait in a queue of their own, and a task sends
//! them one after the other, so a consumer that does not answer delays only itself. An
//! attempt that fails for the moment (no answer, 429, 500, 502 to 504) is repeated, with
//! growing waits or after the `Retry-After` of the consumer (TS 29.500 §6.4). A lost answer
//! cannot be told from a lost request, so a consumer may get one twice. What is given up on
//! is counted. The queues are not kept over a restart.

use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use nextgcore_metrics::nf::CounterFamily;

/// How long and how often a notification is tried, and how many wait.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// The attempts for one notification.
    pub attempts: u32,
    /// The wait after the first attempt; each one after it is twice as long. Together they
    /// have to outlast [`crate::throttle::MAX_RETRY_AFTER`], for which the client holds back
    /// what else goes to a consumer that sent a `Retry-After`.
    pub first_wait: Duration,
    /// A `Retry-After` above this is not waited for.
    pub longest_wait: Duration,
    /// How many notifications of one subscription wait. One more takes the place of the
    /// oldest.
    pub waiting: usize,
    /// A notification that waited longer for its turn is not sent any more.
    pub oldest: Duration,
}

/// How one attempt ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attempt {
    Delivered,
    /// Another attempt gives the same.
    Refused,
    /// Not sent: the subscription has expired. That is not given up on.
    Expired,
    /// Worth another attempt, after the time the consumer asked for, if it did.
    Failed(Option<Duration>),
}

impl Attempt {
    /// From the status and the `Retry-After` of the consumer's answer.
    pub fn of(status: u16, retry_after: Option<&str>) -> Self {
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

type Sending = Pin<Box<dyn Future<Output = Attempt> + Send>>;

struct Notification {
    /// One attempt.
    send: Box<dyn Fn() -> Sending + Send + Sync>,
    since: Instant,
}

/// What waits for one subscription, whose task runs as long as this is there.
#[derive(Default)]
struct Queue {
    waiting: VecDeque<Notification>,
    /// The subscription is deleted, or has expired.
    forgotten: bool,
}

/// The queues of one kind of subscription. An NF declares it as a `static`.
pub struct OrderedDelivery {
    /// Who gets the notifications, for the log.
    consumer: &'static str,
    limits: Limits,
    /// Counts what is given up on, by its label `reason`.
    given_up: &'static CounterFamily,
    queues: Mutex<BTreeMap<String, Queue>>,
}

impl OrderedDelivery {
    pub const fn new(
        consumer: &'static str,
        limits: Limits,
        given_up: &'static CounterFamily,
    ) -> Self {
        Self {
            consumer,
            limits,
            given_up,
            queues: Mutex::new(BTreeMap::new()),
        }
    }

    fn queues(&self) -> MutexGuard<'_, BTreeMap<String, Queue>> {
        self.queues.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Queue a notification after what already waits for `subscription`; `send` makes one
    /// attempt. The caller has to spawn the task that it gets, if it gets one.
    #[must_use = "the task sends the notifications"]
    pub fn queue<F, S>(
        &'static self,
        subscription: &str,
        send: F,
    ) -> Option<impl Future<Output = ()> + Send + 'static>
    where
        F: Fn() -> S + Send + Sync + 'static,
        S: Future<Output = Attempt> + Send + 'static,
    {
        let mut queues = self.queues();
        let new_task = !queues.contains_key(subscription);
        let waiting = &mut queues.entry(subscription.to_string()).or_default().waiting;
        let full = waiting.len() >= self.limits.waiting;
        if full {
            waiting.pop_front();
        }
        waiting.push_back(Notification {
            send: Box::new(move || Box::pin(send())),
            since: Instant::now(),
        });
        drop(queues);
        self.give_up(subscription, "queue_full", usize::from(full));
        // Made here: should the caller drop it unused, the queue goes with it.
        let task = new_task.then(|| Task {
            delivery: self,
            subscription: subscription.to_string(),
            ended: false,
        })?;
        Some(task.run())
    }

    /// `subscription` is deleted, or has expired: what waits for it is not sent any more.
    pub fn forget(&self, subscription: &str) {
        if let Some(queue) = self.queues().get_mut(subscription) {
            queue.waiting.clear();
            queue.forgotten = true;
        }
    }

    /// Whether something waits for `subscription`, or is on its way.
    pub fn is_busy(&self, subscription: &str) -> bool {
        self.queues().contains_key(subscription)
    }

    fn give_up(&self, subscription: &str, reason: &'static str, count: usize) {
        for _ in 0..count {
            self.given_up.inc(&[reason]);
        }
        if count > 0 {
            log::warn!(
                "{count} notification(s) of {subscription} not delivered to the {}: {reason}",
                self.consumer
            );
        }
    }

    async fn deliver(&self, subscription: &str, next: Notification) -> Result<(), &'static str> {
        if next.since.elapsed() > self.limits.oldest {
            return Err("too_old");
        }
        let mut wait = self.limits.first_wait;
        for attempt in 1..=self.limits.attempts {
            match (next.send)().await {
                Attempt::Delivered | Attempt::Expired => return Ok(()),
                Attempt::Refused => return Err("refused"),
                Attempt::Failed(_) if attempt == self.limits.attempts => break,
                Attempt::Failed(Some(asked)) if asked > self.limits.longest_wait => {
                    return Err("retry_after")
                }
                Attempt::Failed(asked) => tokio::time::sleep(asked.unwrap_or(wait)).await,
            }
            wait *= 2;
            let queues = self.queues();
            if queues.get(subscription).is_some_and(|q| q.forgotten) {
                return Ok(());
            }
        }
        Err("no_success")
    }
}

/// The task of one queue. When it does not come to its end, because it panicked, it takes
/// the queue with it.
struct Task {
    delivery: &'static OrderedDelivery,
    subscription: String,
    ended: bool,
}

impl Drop for Task {
    fn drop(&mut self) {
        if !self.ended {
            let left = self.delivery.queues().remove(&self.subscription);
            let left = left.map_or(0, |q| q.waiting.len());
            self.delivery.give_up(&self.subscription, "stopped", left);
        }
    }
}

impl Task {
    async fn run(mut self) {
        while let Some(next) = self.next() {
            if let Err(reason) = self.delivery.deliver(&self.subscription, next).await {
                self.delivery.give_up(&self.subscription, reason, 1);
            }
        }
    }

    fn next(&mut self) -> Option<Notification> {
        let mut queues = self.delivery.queues();
        let next = queues
            .get_mut(&self.subscription)
            .and_then(|queue| queue.waiting.pop_front());
        if next.is_none() {
            // Under the same lock: what comes after this starts a new task.
            queues.remove(&self.subscription);
            self.ended = true;
        }
        next
    }
}

#[cfg(test)]
#[path = "ordered_delivery_tests.rs"]
mod tests;
