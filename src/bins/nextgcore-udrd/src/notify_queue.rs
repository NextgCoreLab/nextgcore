//! The change notifications that wait for a consumer, one queue per subscription (#2975).
//!
//! The notifications of a subscription are sent one after the other by one task, so they
//! arrive in order and a consumer that does not answer holds up nobody else. One that
//! fails is sent again after a while, with the document as it is then: a later change of a
//! document takes the place of an earlier one that still waits. The queues are in memory:
//! a restart of the UDR loses what is in them.

use crate::data_store::{deliver_notification, now_epoch, store, sub_expired, StoredSub};
use serde_json::Value;
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::Duration;
use tokio::time::Instant;

/// The most documents whose change waits for one subscription.
const MAX_WAITING: usize = 256;
/// The longest wait before a notification is sent again. The first is one second, and
/// each is twice the one before.
const BACKOFF_MAX: Duration = Duration::from_secs(60);
/// A consumer that has failed for this long, and this often, is gone: its subscription is
/// removed, as after a 404.
const GONE_AFTER: Duration = Duration::from_secs(3600);
const GONE_MIN_FAILURES: u32 = 5;

struct Waiting {
    /// The resource that changed.
    resource: String,
    payload: Value,
    /// Which change it is, to tell it from the one that takes its place.
    change: u64,
}

#[derive(Default)]
struct Queues {
    /// By subscription ID. A queue is there exactly while its task runs.
    waiting: HashMap<String, VecDeque<Waiting>>,
    changes: u64,
}

static QUEUES: Mutex<Option<Queues>> = Mutex::new(None);

fn with_queues<T>(f: impl FnOnce(&mut Queues) -> T) -> T {
    let mut queues = QUEUES.lock().unwrap_or_else(|e| e.into_inner());
    f(queues.get_or_insert_with(Queues::default))
}

/// Tell the consumer of `sub` that `resource` changed, with `payload`.
pub(crate) fn tell(sub: &StoredSub, resource: &str, payload: Value) {
    let (start, dropped) = with_queues(|queues| {
        queues.changes += 1;
        let change = queues.changes;
        let start = !queues.waiting.contains_key(&sub.id);
        let queue = queues.waiting.entry(sub.id.clone()).or_default();
        if let Some(earlier) = queue.iter_mut().find(|w| w.resource == resource) {
            (earlier.payload, earlier.change) = (payload, change);
            return (start, false);
        }
        let dropped = queue.len() >= MAX_WAITING && queue.pop_front().is_some();
        queue.push_back(Waiting {
            resource: resource.to_string(),
            payload,
            change,
        });
        (start, dropped)
    });
    if dropped {
        log::warn!(
            "Subscription {}: more than {MAX_WAITING} changes wait for its consumer, the oldest \
             is dropped",
            sub.id
        );
    }
    if start {
        tokio::spawn(send_in_order(sub.id.clone()));
    }
}

/// The change to send next, or the end of the queue.
fn next_change(sub_id: &str) -> Option<(u64, Value)> {
    with_queues(|queues| {
        let first = queues.waiting.get(sub_id).and_then(VecDeque::front);
        let first = first.map(|w| (w.change, w.payload.clone()));
        if first.is_none() {
            queues.waiting.remove(sub_id);
        }
        first
    })
}

/// `change` was answered. A later one of the same document stays.
fn answered(sub_id: &str, change: u64) {
    with_queues(|queues| {
        if let Some(queue) = queues.waiting.get_mut(sub_id) {
            queue.retain(|w| w.change != change);
        }
    });
}

/// The subscription, unless it was removed or has expired.
fn live_sub(sub_id: &str) -> Option<StoredSub> {
    let sub = store().sub_get(sub_id)?;
    (!sub_expired(&sub, now_epoch())).then_some(sub)
}

fn backoff(failures: u32) -> Duration {
    Duration::from_secs(1 << failures.saturating_sub(1).min(16)).min(BACKOFF_MAX)
}

/// One attempt: the status of the answer, or why there is none.
async fn attempt(sub: &StoredSub, payload: &Value) -> Result<u16, String> {
    // The consumer learns of a change only when a restart keeps it.
    store().written().await;
    deliver_notification(sub.kind.callback(), &sub.notify_uri, payload).await
}

/// The task of a queue. When it stops before the queue has ended, because the
/// subscription is gone or because it panicked, the queue goes with it: a queue without a
/// task would keep every later change.
struct Sender {
    sub_id: String,
    ended: bool,
}

impl Drop for Sender {
    fn drop(&mut self) {
        if !self.ended {
            with_queues(|queues| queues.waiting.remove(&self.sub_id));
        }
    }
}

async fn send_in_order(sub_id: String) {
    let mut sender = Sender {
        sub_id,
        ended: false,
    };
    sender.ended = send_all(&sender.sub_id).await;
}

/// Send what waits for the subscription until nothing does; `false` when the subscription
/// is gone. Otherwise [`next_change`] has ended the queue, and there may be a new one
/// already, which is another task's.
async fn send_all(sub_id: &str) -> bool {
    let (mut failures, mut failing_since) = (0u32, None);
    while let Some((change, payload)) = next_change(sub_id) {
        // Read for every attempt: a PUT may have changed the notification URI.
        let Some(sub) = live_sub(sub_id) else {
            return false;
        };
        let target = nextgcore_sbi::log_redact::redact_last_segment(&sub.notify_uri);
        let problem = match attempt(&sub, &payload).await {
            Ok(404) => {
                log::info!("{target} answered 404: subscription {sub_id} is gone, removed");
                store().sub_remove(sub_id);
                return false;
            }
            Ok(status) if !matches!(status, 408 | 429) && status < 500 => {
                if status < 300 {
                    log::debug!("Notification delivered to {target} ({status})");
                } else {
                    log::warn!("Notification to {target} refused: {status}; not sent again");
                }
                answered(sub_id, change);
                (failures, failing_since) = (0, None);
                continue;
            }
            Ok(status) => format!("status {status}"),
            Err(e) => e,
        };
        failures += 1;
        let since = *failing_since.get_or_insert_with(Instant::now);
        if failures >= GONE_MIN_FAILURES && since.elapsed() >= GONE_AFTER {
            log::warn!(
                "Subscription {sub_id}: no answer from {target} for {} s ({failures} tries): \
                 the consumer is gone, removed",
                GONE_AFTER.as_secs()
            );
            store().sub_remove(sub_id);
            return false;
        }
        let wait = backoff(failures);
        log::warn!(
            "Notification to {target} failed (try {failures}), sent again in {} s: {problem}",
            wait.as_secs()
        );
        tokio::time::sleep(wait).await;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data_store::SubKind;
    use nextgcore_sbi::message::{SbiRequest, SbiResponse};
    use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
    use serde_json::json;
    use std::sync::atomic::{AtomicU16, Ordering};
    use std::sync::Arc;

    struct Consumer {
        _server: SbiServer,
        uri: String,
        seen: Arc<Mutex<Vec<Value>>>,
        /// What it answers; nothing while it is 0.
        status: Arc<AtomicU16>,
    }

    impl Consumer {
        async fn answering(status: u16) -> Self {
            use nextgcore_sbi::security::{set_sbi_profile_override, SbiProfile};
            set_sbi_profile_override(SbiProfile::Dev);
            let (seen, status) = (Arc::default(), Arc::new(AtomicU16::new(status)));
            let (sink, answer): (Arc<Mutex<Vec<Value>>>, _) = (Arc::clone(&seen), status.clone());
            let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
            let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
            let handler = move |req: SbiRequest| {
                nextgcore_sbi::test_support::assert_callback(
                    &req,
                    Some("Nudr_DataRepository_policyDataChangeNotification; apiversion=2"),
                );
                let body = req.http.content.as_deref().unwrap_or_default();
                sink.lock()
                    .unwrap()
                    .push(serde_json::from_str(body).unwrap());
                let status = answer.load(Ordering::SeqCst);
                async move {
                    if status == 0 {
                        std::future::pending::<()>().await;
                    }
                    SbiResponse::with_status(status)
                }
            };
            server.start(handler).await.expect("consumer starts");
            Self {
                _server: server,
                uri: format!("http://127.0.0.1:{}/cb", addr.port()),
                seen,
                status,
            }
        }

        fn subscribe(&self) -> StoredSub {
            store().sub_create(SubKind::PolicyData, &self.uri, json!({}))
        }

        fn seen(&self) -> Vec<Value> {
            self.seen.lock().unwrap().clone()
        }

        async fn sees(&self, wanted: &[Value]) {
            let what = format!("{wanted:?}");
            until(&what, || self.seen() == wanted).await;
        }
    }

    async fn until(what: &str, mut done: impl FnMut() -> bool) {
        for _ in 0..10_000 {
            if done() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        panic!("not within 10 s: {what}");
    }

    fn waiting(sub: &StoredSub) -> Option<usize> {
        with_queues(|q| q.waiting.get(&sub.id).map(VecDeque::len))
    }

    /// #2975: a consumer that answers 503 once gets the change on the next attempt, and
    /// of a document that changed again meanwhile only the later state.
    #[tokio::test]
    async fn a_failed_notification_is_sent_again_with_the_latest_state_2975() {
        let consumer = Consumer::answering(503).await;
        let sub = consumer.subscribe();
        tell(&sub, "/a", json!({"a": 1}));
        consumer.sees(&[json!({"a": 1})]).await;
        tell(&sub, "/b", json!({"b": 1}));
        tell(&sub, "/a", json!({"a": 2}));
        tell(&sub, "/a", json!({"a": 3}));
        assert_eq!(waiting(&sub), Some(2), "one per document");
        consumer.status.store(204, Ordering::SeqCst);
        let all = [json!({"a": 1}), json!({"a": 3}), json!({"b": 1})];
        consumer.sees(&all).await;
        until("the queue ends", || waiting(&sub).is_none()).await;
        assert_eq!(consumer.seen(), all, "nothing is sent twice");
        store().sub_remove(&sub.id);
    }

    /// #2975: changes made while an earlier one is on its way arrive after it, in order.
    #[tokio::test]
    async fn changes_arrive_in_the_order_they_were_made_2975() {
        let consumer = Consumer::answering(204).await;
        let sub = consumer.subscribe();
        let changes: Vec<Value> = (0..20).map(|n| json!({ "n": n })).collect();
        for (n, change) in changes.iter().enumerate() {
            tell(&sub, &format!("/{n}"), change.clone());
        }
        consumer.sees(&changes).await;
        store().sub_remove(&sub.id);
    }

    /// #2975: a change made just as the queue of the one before it ends is sent too.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn no_change_is_lost_when_a_queue_ends_2975() {
        let consumer = Consumer::answering(204).await;
        let sub = consumer.subscribe();
        for n in 0..2000 {
            tell(&sub, "/a", json!({ "n": n }));
            // The next change comes at the moment the queue ends.
            while waiting(&sub).is_some() {
                std::hint::spin_loop();
            }
        }
        assert_eq!(consumer.seen().len(), 2000);
        store().sub_remove(&sub.id);
    }

    /// #2975: a queue whose task was stopped does not keep the changes that come later.
    #[tokio::test]
    async fn a_queue_goes_with_its_task_2975() {
        let consumer = Consumer::answering(0).await;
        let sub = consumer.subscribe();
        let waits = Waiting {
            resource: "/a".to_string(),
            payload: json!({}),
            change: 0,
        };
        with_queues(|q| q.waiting.insert(sub.id.clone(), [waits].into()));
        let task = tokio::spawn(send_in_order(sub.id.clone()));
        until("it is being sent", || !consumer.seen().is_empty()).await;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(waiting(&sub), None);
        consumer.status.store(204, Ordering::SeqCst);
        tell(&sub, "/b", json!({"b": 1}));
        consumer.sees(&[json!({}), json!({"b": 1})]).await;
        store().sub_remove(&sub.id);
    }

    /// #2975: a consumer that never answers holds up nobody else, and no more than
    /// [`MAX_WAITING`] changes wait for it: the oldest go.
    #[tokio::test]
    async fn a_silent_consumer_holds_up_nobody_and_its_queue_is_limited_2975() {
        let (silent, other) = (Consumer::answering(0).await, Consumer::answering(204).await);
        let (dead, live) = (silent.subscribe(), other.subscribe());
        for n in 0..MAX_WAITING + 3 {
            tell(&dead, &format!("/{n}"), json!({ "n": n }));
        }
        assert_eq!(waiting(&dead), Some(MAX_WAITING));
        let first = with_queues(|q| q.waiting[&dead.id][0].payload.clone());
        assert_eq!(first, json!({"n": 3}));
        let told = Instant::now();
        tell(&live, "/x", json!({"x": 1}));
        other.sees(&[json!({"x": 1})]).await;
        assert!(told.elapsed() < Duration::from_secs(2), "it did not wait");
        store().sub_remove(&dead.id);
        store().sub_remove(&live.id);
    }

    /// #2969: a 404 removes the subscription and what waits for it. Another refusal
    /// is not sent again and does not remove it.
    #[tokio::test]
    async fn a_404_removes_the_subscription_and_another_refusal_does_not_2969() {
        let consumer = Consumer::answering(400).await;
        let sub = consumer.subscribe();
        tell(&sub, "/a", json!({"a": 1}));
        until("the refused one is dropped", || waiting(&sub).is_none()).await;
        assert_eq!(consumer.seen().len(), 1);
        assert!(store().sub_get(&sub.id).is_some());

        consumer.status.store(404, Ordering::SeqCst);
        tell(&sub, "/a", json!({"a": 2}));
        tell(&sub, "/b", json!({"b": 2}));
        until("the subscription is removed", || {
            store().sub_get(&sub.id).is_none() && waiting(&sub).is_none()
        })
        .await;
        assert_eq!(consumer.seen().len(), 2, "/b is not sent any more");
    }

    /// #2969: a consumer that does not answer for an hour is gone. The clock is
    /// stopped, so the waits take no time.
    #[tokio::test(start_paused = true)]
    async fn a_consumer_that_is_away_for_an_hour_loses_its_subscription_2969() {
        let sub = store().sub_create(SubKind::PolicyData, "http://127.0.0.1:1/cb", json!({}));
        let from = Instant::now();
        tell(&sub, "/a", json!({"a": 1}));
        while store().sub_get(&sub.id).is_some() {
            assert!(from.elapsed() < GONE_AFTER * 2, "never removed");
            tokio::time::sleep(Duration::from_secs(10)).await;
        }
        assert!(from.elapsed() >= GONE_AFTER, "{:?}", from.elapsed());
    }

    /// #2969: what still waits when the subscription expires is not sent, and a changed
    /// notification URI is used for it when it does not.
    #[tokio::test]
    async fn the_subscription_is_read_again_for_every_attempt_2969() {
        let (away, back) = (
            Consumer::answering(503).await,
            Consumer::answering(204).await,
        );
        let (moved, expired) = (away.subscribe(), away.subscribe());
        tell(&moved, "/a", json!({"moved": 1}));
        tell(&expired, "/a", json!({"expired": 1}));
        until("both are tried", || away.seen().len() == 2).await;
        store().sub_set_body(&moved.id, json!({}), Some(back.uri.clone()));
        let past = json!({"expiry": "2020-01-01T00:00:00Z"});
        store().sub_set_body(&expired.id, past, Some(back.uri.clone()));
        back.sees(&[json!({"moved": 1})]).await;
        until("the queues end", || {
            waiting(&moved).is_none() && waiting(&expired).is_none()
        })
        .await;
        assert_eq!(back.seen().len(), 1);
        store().sub_remove(&moved.id);
        store().sub_remove(&expired.id);
    }

    #[test]
    fn the_wait_doubles_up_to_a_minute_2975() {
        let secs: Vec<u64> = (1..=8).map(|n| backoff(n).as_secs()).collect();
        assert_eq!(secs, [1, 2, 4, 8, 16, 32, 60, 60]);
        assert_eq!(backoff(u32::MAX), BACKOFF_MAX);
    }
}
