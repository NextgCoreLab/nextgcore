//! Nsenf_SensingService_Notify delivery (TS 23.137 §7.3.2.4).
//!
//! "SenF reports the determined sensing result to the consumer ... and/or
//! notifies about a failure/termination cause" (`23137-k00.txt` l.495-503).
//! The Notify is a `POST` of a JSON body to the subscription's
//! `notificationTargetAddress`. The body is non-normative: no Stage 3 defines
//! Nsenf.
//!
//! **Delivery never blocks senfd, and a dead AF costs bounded memory**
//! (nextgsim#469 plan §7.10 and §7.19):
//! - Each subscription has its own queue of at most [`QUEUE_PER_SUBSCRIPTION`]
//!   notifications and one sender task, so a slow or dead AF delays only its
//!   own notifications.
//! - A full queue drops its **oldest** notification (sensing results are
//!   perishable), counted in `senf_notify_dropped_total`.
//! - Each `POST` has [`TIMEOUT`]. A timeout, a transport error or a non-2xx
//!   answer is counted in `senf_notify_failed_total` and never retried: the
//!   next period carries a newer result. The subscription is kept.
//! - Failures log at most one WARN per [`WARN_INTERVAL`], with the count since
//!   the last one; the rest are at DEBUG.
//!
//! The target was authorised at Subscribe (`notification_hosts`, plan §7.11),
//! so senfd only ever sends to an allow-listed host and port. The connection
//! follows the SBI profile (h2c or TLS), not the URI's scheme, as smfd's
//! `post_notification` does.

use nextgcore_sbi::client::SbiClient;
use nextgcore_sbi::constants::content_type::APPLICATION_JSON;
use serde_json::Value;
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The most notifications waiting for one subscription (plan §7.10).
pub const QUEUE_PER_SUBSCRIPTION: usize = 64;
/// The time one Notify may take, connection included (plan §7.19).
pub const TIMEOUT: Duration = Duration::from_secs(2);
/// At most one WARN about failed deliveries per this interval.
pub const WARN_INTERVAL: Duration = Duration::from_secs(10);

/// One notification for a subscription.
#[derive(Debug, Clone, PartialEq)]
pub struct Notification {
    /// The subscription's `notificationTargetAddress`.
    pub notification_uri: String,
    pub body: Value,
    /// `"report"` or `"termination"`, for the logs.
    pub what: &'static str,
}

/// The status of a delivered `POST`, or why it could not be made.
pub type SendFuture = Pin<Box<dyn Future<Output = Result<u16, String>> + Send>>;
/// Sends one Notify body to a URI. senfd uses [`sbi_transport`]; a test
/// substitutes its own sink.
pub type Transport = Arc<dyn Fn(String, Value) -> SendFuture + Send + Sync>;

/// The per-subscription queues and the delivery counters.
pub struct Notifier {
    transport: Transport,
    timeout: Duration,
    /// A lane exists while its sender task runs; the task removes it when the
    /// queue is empty.
    lanes: Mutex<HashMap<String, VecDeque<Notification>>>,
    sent: AtomicU64,
    failed: AtomicU64,
    dropped: AtomicU64,
    warned: Mutex<Warned>,
}

/// A rate-limited WARN: one per [`WARN_INTERVAL`], carrying the count since the
/// last one. SEN2 uses it too.
#[derive(Default)]
pub(crate) struct Warned {
    last: Option<Instant>,
    since: u64,
}

impl Warned {
    /// Count a failure at `now`; `Some(n)` when a WARN is due, `n` being the
    /// failures since the last one (this one included).
    pub(crate) fn due(&mut self, now: Instant) -> Option<u64> {
        self.since += 1;
        if self
            .last
            .is_none_or(|t| now.saturating_duration_since(t) >= WARN_INTERVAL)
        {
            self.last = Some(now);
            Some(std::mem::take(&mut self.since))
        } else {
            None
        }
    }
}

impl Notifier {
    pub fn new(transport: Transport) -> Arc<Self> {
        Self::with_timeout(transport, TIMEOUT)
    }

    /// As [`Notifier::new`], with another per-Notify timeout (tests).
    pub fn with_timeout(transport: Transport, timeout: Duration) -> Arc<Self> {
        Arc::new(Self {
            transport,
            timeout,
            lanes: Mutex::new(HashMap::new()),
            sent: AtomicU64::new(0),
            failed: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            warned: Mutex::new(Warned::default()),
        })
    }

    fn lanes(&self) -> std::sync::MutexGuard<'_, HashMap<String, VecDeque<Notification>>> {
        self.lanes.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Queue `n` for subscription `id`, dropping that subscription's oldest
    /// waiting notification if its queue is full. Must run inside a Tokio
    /// runtime: the first notification of an idle lane starts its sender.
    pub fn enqueue(self: &Arc<Self>, id: &str, n: Notification) {
        let start = {
            let mut lanes = self.lanes();
            let start = !lanes.contains_key(id);
            let queue = lanes.entry(id.to_string()).or_default();
            if queue.len() >= QUEUE_PER_SUBSCRIPTION {
                if let Some(old) = queue.pop_front() {
                    self.dropped.fetch_add(1, Ordering::Relaxed);
                    log::debug!(
                        "Nsenf Notify queue for subscription {id} is full: dropped its oldest {}",
                        old.what
                    );
                }
            }
            queue.push_back(n);
            start
        };
        if start {
            let me = Arc::clone(self);
            let id = id.to_string();
            tokio::spawn(async move { me.drain(id).await });
        }
    }

    /// Discard what is waiting for subscription `id` (it was deleted). A
    /// `POST` already in flight completes.
    pub fn forget(&self, id: &str) {
        if let Some(queue) = self.lanes().get_mut(id) {
            if !queue.is_empty() {
                log::debug!(
                    "Nsenf subscription {id} deleted: {} waiting notification(s) discarded",
                    queue.len()
                );
            }
            queue.clear();
        }
    }

    /// The notifications waiting, over all subscriptions.
    pub fn queued(&self) -> usize {
        self.lanes().values().map(VecDeque::len).sum()
    }

    async fn drain(self: Arc<Self>, id: String) {
        loop {
            let next = {
                let mut lanes = self.lanes();
                match lanes.get_mut(&id).and_then(VecDeque::pop_front) {
                    Some(n) => n,
                    None => {
                        lanes.remove(&id);
                        return;
                    }
                }
            };
            self.deliver(&id, next).await;
        }
    }

    async fn deliver(&self, id: &str, n: Notification) {
        let outcome =
            tokio::time::timeout(self.timeout, (self.transport)(n.notification_uri, n.body)).await;
        match outcome {
            Ok(Ok(status)) if (200..300).contains(&status) => {
                self.sent.fetch_add(1, Ordering::Relaxed);
                log::debug!("Nsenf Notify {} for subscription {id}: {status}", n.what);
            }
            Ok(Ok(status)) => self.failure(id, n.what, &format!("the AF answered {status}")),
            Ok(Err(e)) => self.failure(id, n.what, &e),
            Err(_) => self.failure(
                id,
                n.what,
                &format!("no answer within {} ms", self.timeout.as_millis()),
            ),
        }
    }

    fn failure(&self, id: &str, what: &str, why: &str) {
        self.failed.fetch_add(1, Ordering::Relaxed);
        let due = self
            .warned
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .due(Instant::now());
        if let Some(n) = due {
            log::warn!(
                "Nsenf Notify failed {n} time(s) since the last warning (latest: {what} for \
                 subscription {id}: {why}); not retried, the subscription is kept"
            );
        } else {
            log::debug!("Nsenf Notify {what} for subscription {id} failed: {why}");
        }
    }

    /// The Notify metric families.
    pub fn render_metrics(&self, out: &mut String) {
        use std::fmt::Write as _;
        for (name, help, v) in [
            (
                "senf_notify_sent_total",
                "Nsenf Notify requests the AF answered with 2xx.",
                self.sent.load(Ordering::Relaxed),
            ),
            (
                "senf_notify_failed_total",
                "Nsenf Notify requests that timed out, failed, or got a non-2xx answer.",
                self.failed.load(Ordering::Relaxed),
            ),
            (
                "senf_notify_dropped_total",
                "Nsenf notifications dropped from a full queue, oldest first.",
                self.dropped.load(Ordering::Relaxed),
            ),
        ] {
            let _ = writeln!(
                out,
                "# HELP {name} {help}\n# TYPE {name} counter\n{name} {v}"
            );
        }
        let _ = writeln!(
            out,
            "# HELP senf_notify_queued Nsenf notifications waiting to be sent.\n\
             # TYPE senf_notify_queued gauge\n\
             senf_notify_queued {}",
            self.queued()
        );
    }
}

/// The path of a notification URI, `/` when it names only an authority (a
/// bare `http://host:port` is legal; an empty request path is not).
pub fn uri_path(uri: &str) -> String {
    let rest = uri
        .strip_prefix("https://")
        .or_else(|| uri.strip_prefix("http://"))
        .unwrap_or(uri);
    match rest.find(['/', '?']) {
        Some(at) if rest[at..].starts_with('/') => rest[at..].to_string(),
        Some(at) => format!("/{}", &rest[at..]),
        None => "/".to_string(),
    }
}

/// The SBI transport: `POST` the body to the URI's host and port (443 or 80
/// when absent, by the URI's scheme) under the SBI profile.
pub fn sbi_transport() -> Transport {
    Arc::new(|uri: String, body: Value| -> SendFuture {
        Box::pin(async move {
            let (host, port) = crate::subscription::notification_authority(&uri)
                .ok_or_else(|| "the notification URI is unusable".to_string())?;
            let port = port.unwrap_or(if uri.starts_with("https://") { 443 } else { 80 });
            let request = nextgcore_sbi::callback::Callback::NSENF_SENSING
                .request(uri_path(&uri))
                .with_body(body.to_string(), APPLICATION_JSON);
            let client = SbiClient::new(
                nextgcore_sbi::security::sbi_peer_client_config(&host, port)
                    .with_connect_timeout(TIMEOUT)
                    .with_request_timeout(TIMEOUT),
            );
            client
                .send_request(request)
                .await
                .map(|r| r.status)
                .map_err(|e| e.to_string())
        })
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::json;

    /// A sink that records each body and answers `status`.
    pub(crate) fn recording(status: u16) -> (Transport, Arc<Mutex<Vec<(String, Value)>>>) {
        let got = Arc::new(Mutex::new(Vec::new()));
        let g = Arc::clone(&got);
        let t: Transport = Arc::new(move |uri, body| -> SendFuture {
            g.lock().unwrap().push((uri, body));
            Box::pin(async move { Ok(status) })
        });
        (t, got)
    }

    /// An AF that accepts the connection and never answers.
    pub(crate) fn black_hole() -> (Transport, Arc<AtomicU64>) {
        let calls = Arc::new(AtomicU64::new(0));
        let c = Arc::clone(&calls);
        let t: Transport = Arc::new(move |_, _| -> SendFuture {
            c.fetch_add(1, Ordering::SeqCst);
            Box::pin(std::future::pending())
        });
        (t, calls)
    }

    fn note(i: u64) -> Notification {
        Notification {
            notification_uri: "http://af.local:8080/notify".into(),
            body: json!({"reportId": i}),
            what: "report",
        }
    }

    /// Wait until `f` holds, polling the runtime; fail after `ms`.
    pub(crate) async fn until(ms: u64, f: impl Fn() -> bool) {
        let end = Instant::now() + Duration::from_millis(ms);
        while !f() {
            assert!(Instant::now() < end, "condition not met within {ms} ms");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    #[tokio::test]
    async fn each_notification_is_posted_once_in_order() {
        let (t, got) = recording(204);
        let n = Notifier::new(t);
        for i in 0..5 {
            n.enqueue("s1", note(i));
        }
        until(2000, || n.sent.load(Ordering::Relaxed) == 5).await;
        let ids: Vec<u64> = got
            .lock()
            .unwrap()
            .iter()
            .map(|(_, b)| b["reportId"].as_u64().unwrap())
            .collect();
        assert_eq!(ids, [0, 1, 2, 3, 4]);
        until(2000, || n.lanes().is_empty()).await;
        assert_eq!(n.failed.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn a_black_hole_af_costs_bounded_memory_and_counts_failures() {
        let (t, calls) = black_hole();
        let n = Notifier::with_timeout(t, Duration::from_millis(20));
        // Far more than the queue holds, faster than the AF "answers".
        for i in 0..1000 {
            n.enqueue("dead", note(i));
            assert!(n.queued() <= QUEUE_PER_SUBSCRIPTION);
        }
        // The first went in flight at once; the rest overflowed the queue.
        let dropped = n.dropped.load(Ordering::Relaxed);
        assert!(
            dropped >= 1000 - QUEUE_PER_SUBSCRIPTION as u64 - 1,
            "{dropped}"
        );
        until(5000, || n.failed.load(Ordering::Relaxed) >= 3).await;
        assert_eq!(n.sent.load(Ordering::Relaxed), 0);
        assert!(calls.load(Ordering::SeqCst) >= 3);
        // The newest survive: the last one queued is still waiting.
        let last = n.lanes()["dead"].back().cloned().unwrap();
        assert_eq!(last.body["reportId"], 999);
        let mut m = String::new();
        n.render_metrics(&mut m);
        assert!(
            m.contains(&format!("senf_notify_dropped_total {dropped}")),
            "{m}"
        );
    }

    #[tokio::test]
    async fn a_dead_af_does_not_delay_another_subscriptions_notify() {
        let (dead, _) = black_hole();
        let (alive, got) = recording(204);
        let t: Transport = Arc::new(move |uri: String, body| {
            if uri.contains("dead") {
                dead(uri, body)
            } else {
                alive(uri, body)
            }
        });
        let n = Notifier::with_timeout(t, Duration::from_secs(60));
        let mut d = note(0);
        d.notification_uri = "http://dead.local/notify".into();
        n.enqueue("s-dead", d);
        n.enqueue("s-alive", note(1));
        until(2000, || got.lock().unwrap().len() == 1).await;
        assert_eq!(
            n.failed.load(Ordering::Relaxed),
            0,
            "the dead AF is still in flight"
        );
    }

    #[tokio::test]
    async fn a_non_2xx_answer_or_a_transport_error_is_a_failure_not_a_retry() {
        let (t, got) = recording(500);
        let n = Notifier::new(t);
        n.enqueue("s1", note(0));
        until(2000, || n.failed.load(Ordering::Relaxed) == 1).await;
        let err: Transport =
            Arc::new(|_, _| -> SendFuture { Box::pin(async { Err("refused".into()) }) });
        let n2 = Notifier::new(err);
        n2.enqueue("s1", note(0));
        until(2000, || n2.failed.load(Ordering::Relaxed) == 1).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(got.lock().unwrap().len(), 1, "posted once, never retried");
        assert_eq!(
            n.sent.load(Ordering::Relaxed) + n2.sent.load(Ordering::Relaxed),
            0
        );
    }

    #[tokio::test]
    async fn forget_discards_what_waits_but_not_other_subscriptions() {
        let (t, _) = black_hole();
        let n = Notifier::with_timeout(t, Duration::from_secs(60));
        for i in 0..10 {
            n.enqueue("gone", note(i));
            n.enqueue("kept", note(i));
        }
        // Let both senders take their first notification in flight.
        tokio::time::sleep(Duration::from_millis(20)).await;
        n.forget("gone");
        assert_eq!(n.lanes()["gone"].len(), 0);
        assert_eq!(n.lanes()["kept"].len(), 9, "one is in flight");
        n.forget("never-existed");
    }

    #[test]
    fn failures_warn_at_most_once_per_interval_with_the_count_since() {
        let mut w = Warned::default();
        let t0 = Instant::now();
        assert_eq!(w.due(t0), Some(1));
        for _ in 0..99 {
            assert_eq!(w.due(t0 + Duration::from_secs(5)), None);
        }
        assert_eq!(w.due(t0 + WARN_INTERVAL - Duration::from_millis(1)), None);
        assert_eq!(w.due(t0 + WARN_INTERVAL), Some(101));
        assert_eq!(w.due(t0 + WARN_INTERVAL), None);
    }

    #[test]
    fn the_request_path_comes_from_the_uri() {
        assert_eq!(uri_path("http://af.local:8080/cb/notify"), "/cb/notify");
        assert_eq!(uri_path("https://af.local"), "/");
        assert_eq!(uri_path("http://[::1]:80/n?x=1"), "/n?x=1");
        assert_eq!(uri_path("http://af.local?x=1"), "/?x=1");
    }
}
