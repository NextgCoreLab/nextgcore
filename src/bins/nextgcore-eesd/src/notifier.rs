//! Notification delivery seam (D5 stub → D6 real sender).
//!
//! Several EES service APIs POST a callback to a subscriber's
//! `notificationDestination` when an event fires (ACR events, AC information,
//! EAS-discovery change, ACR-management events). D5 introduces the [`Notifier`]
//! trait as the single hand-off point plus a queue-backed default stub, so the
//! `eees-acrevents` emission path can build spec-exact bodies and enqueue them
//! **without** the outbound-HTTP machinery yet existing.
//!
//! D6 adds the real [`SbiNotifier`]: queues drained by background
//! tokio tasks that POST each notification to its `notificationDestination`
//! over `nextgcore-sbi`'s [`SbiClient`], with bounded retry + backoff that
//! honours `Retry-After` (TS 29.558 §6 / TS 29.122 notification pattern; the
//! subscriber answers 204). It is installed as the process notifier at eesd
//! startup via [`install_sbi_notifier`]; the D5/D7 unit tests keep using the
//! default [`QueueNotifier`] (which records each enqueued notification on an
//! in-memory queue inspected via [`Notifier::drain`]).
//!
//! Delivery is fire-and-forget: [`Notifier::enqueue`] must never block or fail
//! the triggering request (fail-closed applies to *inbound* validation, not
//! *outbound* delivery). Callers MUST collect the `(uri, body)` pairs under any
//! `EesContext` lock and enqueue only after releasing it (the documented
//! NF-context AB-BA rule) — [`SbiNotifier::enqueue`] never waits and
//! never touches an `EesContext` lock, so the hand-off cannot
//! deadlock even if a caller enqueues while holding a context read guard.
//!
//! ## Delivery success vs. the generic SBI retry policy
//!
//! For a callback, *success* is a 204 (200 is accepted leniently with a warn);
//! **any** other status — 4xx/5xx included — is a delivery failure worth
//! retrying, which is a broader retryable set than the generic SBI client's
//! (429/503 only, TS 29.500 §6.5). The notifier therefore owns its own bounded
//! attempt loop over a single-shot [`SbiClient`] rather than delegating to
//! [`nextgcore_sbi::RetryPolicy`], so "exactly N attempts then drop" is
//! observable and the callback semantics are exact.
//!
//! ## One queue per callback (#3033)
//!
//! Each callback URI has its own queue and, while that is not empty, its own task. So a
//! subscriber that answers slowly, never, or with a long `Retry-After` delays only its own
//! notifications. What one URI gets stays in order. The limits:
//!
//! - all queues together hold [`SbiNotifierConfig::queue_capacity`] notifications, and one
//!   queue [`SbiNotifierConfig::queue_per_callback`] of them;
//! - [`SbiNotifierConfig::max_in_flight`] requests are sent at the same time, and
//!   [`SbiNotifierConfig::max_in_flight_per_host`] to one host and port, so that many URIs of
//!   one host that never answers do not take every place;
//! - a `Retry-After` above [`SbiNotifierConfig::max_retry_after`] is not waited for: the
//!   notification is dropped, and the callback is left alone for that time, at most
//!   [`MAX_LEFT_ALONE`].
//!
//! Two more guards (#2541):
//!
//! - **Coalescing.** A notification whose [`NotifyMeta::coalesce`] is set (an
//!   `EAS_DYNAMIC_INFO_CHANGE`) has at most one pending item per (subscription,
//!   EAS): a newer one replaces the body of the item still waiting, so a burst
//!   of EAS updates queues one delivery, which carries the newest state.
//! - **Fail-fast.** A callback URI that has just exhausted its attempts is not
//!   tried again for [`SbiNotifierConfig::fail_fast_window`]: notifications to
//!   it are dropped (logged, counted) at once instead of each waiting out its
//!   own timeouts.
//!
//! **`seq` is enqueue order, not delivery order.** A coalesced replacement
//! keeps the queue slot of the item it replaces, so it is delivered where
//! that item stood: with dynamic information `seq 1` queued, availability
//! `seq 2` queued, then `seq 3` replacing `seq 1`, the subscriber gets `seq 3`
//! and then `seq 2`. Availability changes are never coalesced and keep their
//! order among themselves, and each (subscription, EAS) still ends at its
//! newest dynamic information and its last availability change. A receiver
//! links a delivery to its enqueue line by `subId` + `seq`, never orders
//! deliveries by `seq`.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, RwLock};
use std::time::{Duration, Instant};

use nextgcore_sbi::{SbiClient, SbiClientConfig, SbiRequest, SbiResponse, UriScheme};
use tokio::sync::Semaphore;

/// One queued outbound notification: the callback URI, the JSON body, and a
/// static `kind` tag naming the spec schema (for logging/metrics).
#[derive(Debug, Clone, PartialEq)]
pub struct QueuedNotification {
    /// Absolute callback URI (`notificationDestination`) to POST to.
    /// The consumer's callback URI; logged only redacted (#1047 review).
    pub callback_uri: String,
    /// The serialized spec notification body (`application/json`).
    pub body: serde_json::Value,
    /// Schema name of `body` (e.g. `"ACRInfoNotification"`), for logs/metrics.
    pub kind: &'static str,
    /// #2541: the ids an EAS discovery notification is logged with, and
    /// whether it may be coalesced. `None` for every other kind.
    pub meta: Option<NotifyMeta>,
}

/// #2541: what the notifier knows about an `EasDiscoveryNotification` beyond
/// its body: the ids its enqueue and delivery lines share, so a reader can link
/// the two (and the subscriber's own log) without relying on clock order.
#[derive(Debug, Clone, PartialEq)]
pub struct NotifyMeta {
    /// The discovery subscription notified (server-minted UUID).
    pub sub_id: String,
    /// Per-process sequence number of the notification (not secret, never
    /// reused while the process runs). It is the ENQUEUE order: a coalesced
    /// dynamic-information notification takes the queue slot of the one it
    /// replaced, so it can reach the subscriber before an availability
    /// notification with a lower `seq` (see the module doc). An id to link
    /// lines by, not a delivery-order key.
    pub seq: u64,
    /// The EAS the notification reports on.
    pub eas_id: String,
    /// Coalesce with a pending notification for the same (subscription, EAS)
    /// and log the delivery at DEBUG: set for `EAS_DYNAMIC_INFO_CHANGE`, whose
    /// newest state supersedes the older ones. Availability changes are each
    /// delivered and logged at INFO.
    pub coalesce: bool,
}

impl NotifyMeta {
    /// ` subId=<id> seq=<n>`, for the delivery and drop lines.
    fn ids(&self) -> String {
        format!(" subId={} seq={}", self.sub_id, self.seq)
    }
}

/// #2547: the request header that carries a discovery notification's `seq`
/// to the subscriber, so it can log the same `seq=<k>` as eesd's enqueue and
/// delivery lines. Not 3GPP (TS 24.558's `EasDiscoveryNotification` has no
/// such member, and the body stays as the spec has it); for linking log lines
/// only. It is not a delivery-order key (see the module doc). Sent only on a
/// notification with [`NotifyMeta`], i.e. an `EasDiscoveryNotification`.
pub const NOTIFY_SEQ_HEADER: &str = "x-nextg-notify-seq";

/// #2551: the tail every delivery-attempt outcome line ends in:
/// `<ids> status=<status> attempt=<attempt>/<max> dest=<dest>`, where `<ids>`
/// is [`ids_of`] (empty for a kind without [`NotifyMeta`]), `status` the HTTP
/// code or `error` for a transport error, and `dest` the callback URI already
/// passed through `redact_last_segment`. One shape for all four outcomes, so a
/// log reader matches them with one pattern.
fn attempt_fields(
    meta: Option<&NotifyMeta>,
    status: &str,
    attempt: u32,
    max: u32,
    dest: &str,
) -> String {
    format!(
        "{} status={status} attempt={attempt}/{max} dest={dest}",
        ids_of(meta)
    )
}

/// #2551: the level of a delivered or retried attempt's line: INFO for an EAS
/// availability notification (a discovery item that is never coalesced),
/// DEBUG for coalesced dynamic information and every other kind.
fn attempt_level(meta: Option<&NotifyMeta>) -> log::Level {
    match meta {
        Some(m) if !m.coalesce => log::Level::Info,
        _ => log::Level::Debug,
    }
}

/// #2551: what one delivery attempt's result means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AttemptNext {
    /// The subscriber took it (204, or a lenient 200).
    Delivered,
    /// It failed and the budget allows another attempt.
    Retry,
    /// It failed on the last attempt: dropped.
    GiveUp,
}

/// #2551: the outcome of attempt `attempt` of `max`, with the level and text
/// of its one log line. `result` is the HTTP status, or the transport error's
/// text. Every line ends in [`attempt_fields`]; `dest` must already be
/// redacted.
fn attempt_outcome(
    kind: &str,
    meta: Option<&NotifyMeta>,
    result: Result<u16, &str>,
    attempt: u32,
    max: u32,
    dest: &str,
) -> (AttemptNext, log::Level, String) {
    let status = match result {
        Ok(code) => code.to_string(),
        Err(_) => "error".to_string(),
    };
    let fields = attempt_fields(meta, &status, attempt, max, dest);
    match result {
        Ok(204) => (
            AttemptNext::Delivered,
            attempt_level(meta),
            format!("EES notifier delivered {kind}{fields}"),
        ),
        Ok(200) => (
            AttemptNext::Delivered,
            log::Level::Warn,
            format!("EES notifier delivered {kind}{fields} (200; spec expects 204, accepted)"),
        ),
        _ if attempt >= max => {
            let line = match result {
                Err(e) => {
                    format!("EES notifier giving up on {kind}{fields} (transport error: {e})")
                }
                Ok(_) => format!("EES notifier giving up on {kind}{fields}"),
            };
            (AttemptNext::GiveUp, log::Level::Error, line)
        }
        _ => (
            AttemptNext::Retry,
            attempt_level(meta),
            format!("EES notifier attempt failed {kind}{fields}; retrying"),
        ),
    }
}

/// The ids of `meta` for a log line, or nothing.
fn ids_of(meta: Option<&NotifyMeta>) -> String {
    meta.map(NotifyMeta::ids).unwrap_or_default()
}

/// The delivery seam. D5 ships the queue-backed stub ([`QueueNotifier`]); D6
/// provides an `SbiClient` sender implementing this trait.
pub trait Notifier: Send + Sync {
    /// Hand a built notification off for delivery. Fire-and-forget: never
    /// blocks, never fails the triggering request.
    fn enqueue(&self, item: QueuedNotification);

    /// Stub/test inspection hook: drain (and clear) the queued notifications.
    /// A real (D6) sender keeps nothing queued and returns an empty vec.
    fn drain(&self) -> Vec<QueuedNotification> {
        Vec::new()
    }
}

/// D5 default [`Notifier`]: appends every notification to an in-memory queue
/// instead of performing outbound HTTP. Replaced by the real sender in D6.
#[derive(Default)]
pub struct QueueNotifier {
    queue: RwLock<Vec<QueuedNotification>>,
}

impl Notifier for QueueNotifier {
    fn enqueue(&self, item: QueuedNotification) {
        log::info!(
            "notification queued (D5 stub — delivery lands in D6): kind={} uri={}",
            item.kind,
            nextgcore_sbi::log_redact::redact_last_segment(&item.callback_uri)
        );
        if let Ok(mut q) = self.queue.write() {
            q.push(item);
        }
    }

    fn drain(&self) -> Vec<QueuedNotification> {
        self.queue
            .write()
            .map(|mut q| std::mem::take(&mut *q))
            .unwrap_or_default()
    }
}

/// Process-wide notifier slot. Default = the D5 [`QueueNotifier`]; D6 swaps in
/// the real sender via [`set_notifier`]. Mirrors the `auth` JWKS-slot pattern.
static NOTIFIER: OnceLock<RwLock<Arc<dyn Notifier>>> = OnceLock::new();

fn slot() -> &'static RwLock<Arc<dyn Notifier>> {
    NOTIFIER.get_or_init(|| RwLock::new(Arc::new(QueueNotifier::default())))
}

/// The current process-wide notifier (default: the D5 queue stub).
pub fn notifier() -> Arc<dyn Notifier> {
    slot()
        .read()
        .map(|g| g.clone())
        .unwrap_or_else(|e| e.into_inner().clone())
}

/// Install a [`Notifier`] implementation (the D6 real sender, or a test
/// double). Idempotent; last writer wins.
pub fn set_notifier(n: Arc<dyn Notifier>) {
    if let Ok(mut g) = slot().write() {
        *g = n;
    }
}

/// Build a [`QueuedNotification`] and hand it to the current notifier.
pub fn enqueue(uri: String, body: serde_json::Value, kind: &'static str) {
    notifier().enqueue(QueuedNotification {
        callback_uri: uri,
        body,
        kind,
        meta: None,
    });
}

/// #2541: [`enqueue`] with the ids of an EAS discovery notification.
pub fn enqueue_with_meta(
    uri: String,
    body: serde_json::Value,
    kind: &'static str,
    meta: NotifyMeta,
) {
    notifier().enqueue(QueuedNotification {
        callback_uri: uri,
        body,
        kind,
        meta: Some(meta),
    });
}

// ===========================================================================
// D6 — real callback sender (SbiClient + bounded retry/backoff).
// ===========================================================================

/// Tuning for the real [`SbiNotifier`]. Defaults follow the D6 spec: 3 attempts,
/// 1 s base backoff, honour `Retry-After`, 5 s per-attempt request timeout, and
/// a bounded in-memory queue so a slow/absent subscriber cannot grow memory
/// without bound (excess is dropped-with-log, never blocking the caller).
#[derive(Debug, Clone)]
pub struct SbiNotifierConfig {
    /// Total delivery attempts per notification, including the first
    /// (clamped to ≥ 1). Exhausting the budget logs an error and drops.
    pub max_attempts: u32,
    /// Backoff between attempts when the response carries no honoured
    /// `Retry-After`. Zero disables the wait.
    pub base_backoff: Duration,
    /// Honour a `Retry-After` (delta-seconds) header on a failed attempt in
    /// preference to `base_backoff` (RFC 9110 §10.2.3).
    pub honor_retry_after: bool,
    /// Per-attempt request timeout handed to the [`SbiClient`].
    pub request_timeout: Duration,
    /// The longest `Retry-After` that is waited for (#3033). It is honoured only if
    /// `honor_retry_after` is set.
    pub max_retry_after: Duration,
    /// The most notifications waiting for all callbacks; one more is dropped with a warn.
    pub queue_capacity: usize,
    /// The same for one callback URI.
    pub queue_per_callback: usize,
    /// The most requests sent at the same time.
    pub max_in_flight: usize,
    /// The same for one host and port.
    pub max_in_flight_per_host: usize,
    /// #2541: how long a callback URI that has just exhausted its attempts is
    /// not tried again (its notifications are dropped at once). Zero disables
    /// the guard.
    pub fail_fast_window: Duration,
}

impl Default for SbiNotifierConfig {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            base_backoff: Duration::from_secs(1),
            honor_retry_after: true,
            request_timeout: Duration::from_secs(5),
            max_retry_after: Duration::from_secs(60),
            queue_capacity: 1024,
            queue_per_callback: 128,
            max_in_flight: 64,
            max_in_flight_per_host: 4,
            fail_fast_window: Duration::from_secs(30),
        }
    }
}

/// The longest time a callback is left alone because of its `Retry-After`.
pub const MAX_LEFT_ALONE: Duration = Duration::from_secs(300);

/// The real (D6) [`Notifier`]: a queue and a background tokio task for each
/// `notificationDestination` with something to deliver.
///
/// [`enqueue`](SbiNotifier::enqueue) never awaits, never blocks the triggering
/// request, and never touches an `EesContext` lock, so it is safe to call while
/// holding a context guard.
pub struct SbiNotifier {
    shared: Arc<Shared>,
    /// Where the tasks run: `enqueue` may be called from outside the runtime.
    runtime: tokio::runtime::Handle,
}

/// What the callers and the tasks share.
struct Shared {
    config: SbiNotifierConfig,
    /// Count of notifications abandoned (retry budget exhausted, unparseable
    /// URI, queue full, or a callback in its fail-fast window). Observable so
    /// tests and operators can assert the fail-open drop path fired rather
    /// than hanging.
    dropped: AtomicU64,
    /// Held only for map operations, never across an await.
    queues: Mutex<Queues>,
    in_flight: Semaphore,
}

#[derive(Default)]
struct Queues {
    /// Callback URI -> its waiting notifications, oldest first. An entry exists exactly
    /// while a task serves the URI.
    by_callback: HashMap<String, VecDeque<QueuedNotification>>,
    /// The notifications in all queues.
    waiting: usize,
    /// #2541: callback URI -> the end of its fail-fast window.
    failing: HashMap<String, Instant>,
    /// `host:port` -> its places for requests.
    hosts: HashMap<String, Arc<Semaphore>>,
}

/// The coalescing key of `item`, when it has one.
fn coalesce_key(item: &QueuedNotification) -> Option<(&str, &str)> {
    item.meta
        .as_ref()
        .filter(|m| m.coalesce)
        .map(|m| (m.sub_id.as_str(), m.eas_id.as_str()))
}

impl Shared {
    fn queues(&self) -> MutexGuard<'_, Queues> {
        self.queues.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Count and log a notification that is not delivered.
    fn drop_item(&self, item: &QueuedNotification, reason: &str) {
        log::warn!(
            "EES notifier dropping {}{} to {} ({reason})",
            item.kind,
            ids_of(item.meta.as_ref()),
            nextgcore_sbi::log_redact::redact_last_segment(&item.callback_uri)
        );
        self.dropped.fetch_add(1, Ordering::SeqCst);
    }

    /// The next notification for `uri`, and whether the callback is in its fail-fast
    /// window. With none waiting the queue is removed, and its task has to end.
    fn next(&self, uri: &str) -> Option<(QueuedNotification, bool)> {
        let mut queues = self.queues();
        let Some(item) = queues.by_callback.get_mut(uri)?.pop_front() else {
            queues.by_callback.remove(uri);
            return None;
        };
        queues.waiting -= 1;
        let failing = queues
            .failing
            .get(uri)
            .is_some_and(|until| Instant::now() < *until);
        Some((item, failing))
    }

    /// Record how the delivery to `uri` ended.
    fn delivered(&self, uri: &str, delivery: &Delivery) {
        let mut queues = self.queues();
        let window = match delivery {
            Delivery::Taken => {
                queues.failing.remove(uri);
                return;
            }
            Delivery::Failed => self.config.fail_fast_window,
            Delivery::LeaveAlone(time) => (*time).max(self.config.fail_fast_window),
        };
        if !window.is_zero() {
            let now = Instant::now();
            queues.failing.retain(|_, until| now < *until);
            queues.failing.insert(uri.to_string(), now + window);
        }
    }

    /// Send one request, when `host` and the notifier have a place for it.
    async fn send(
        &self,
        host: &str,
        client: &SbiClient,
        request: SbiRequest,
    ) -> nextgcore_sbi::SbiResult<SbiResponse> {
        let places = self
            .queues()
            .hosts
            .entry(host.to_string())
            .or_insert_with(|| Arc::new(Semaphore::new(self.config.max_in_flight_per_host.max(1))))
            .clone();
        let response = {
            // The host's place first: who waits for that holds none of the others'.
            let _host_place = places.acquire().await;
            let _place = self.in_flight.acquire().await;
            client.send_request(request).await
        };
        drop(places);
        let mut queues = self.queues();
        if queues
            .hosts
            .get(host)
            .is_some_and(|p| Arc::strong_count(p) == 1)
        {
            queues.hosts.remove(host);
        }
        response
    }

    /// Deliver the queue of `uri`, one after the other, until it is empty.
    async fn serve(self: Arc<Self>, uri: String) {
        while let Some((item, failing)) = self.next(&uri) {
            if failing {
                self.drop_item(&item, "its callback failed or asked to be left alone");
                continue;
            }
            // In a task of its own: a delivery that panics must not take this one with it, or
            // the queue would stay without a task that serves it.
            let shared = self.clone();
            let delivery = tokio::spawn(async move { shared.deliver(item).await }).await;
            let delivery = delivery.unwrap_or_else(|e| {
                log::error!("EES notifier: a delivery ended early ({e}); dropped");
                self.dropped.fetch_add(1, Ordering::SeqCst);
                Delivery::Failed
            });
            self.delivered(&uri, &delivery);
        }
    }
}

impl SbiNotifier {
    /// Create the sender. Its tasks run on the current tokio runtime, so it MUST
    /// be called from within one (eesd's `#[tokio::main]` provides one).
    pub fn spawn(config: SbiNotifierConfig) -> Self {
        Self {
            shared: Arc::new(Shared {
                dropped: AtomicU64::new(0),
                queues: Mutex::default(),
                in_flight: Semaphore::new(config.max_in_flight.max(1)),
                config,
            }),
            runtime: tokio::runtime::Handle::current(),
        }
    }

    /// Total notifications dropped (delivery exhausted / bad URI / queue full).
    #[cfg(test)]
    pub fn dropped_count(&self) -> u64 {
        self.shared.dropped.load(Ordering::SeqCst)
    }
}

impl Notifier for SbiNotifier {
    /// Queue `item` for its callback. A full queue drops it (with a warn + drop-count
    /// bump) rather than blocking the triggering request.
    fn enqueue(&self, item: QueuedNotification) {
        let config = &self.shared.config;
        let uri = item.callback_uri.clone();
        let mut queues = self.shared.queues();
        // #2541: a coalescible notification whose key already has an item waiting
        // replaces that item instead of queueing another.
        if let Some(key) = coalesce_key(&item) {
            let mut waiting = queues.by_callback.get_mut(&uri).into_iter().flatten();
            if let Some(waiting) = waiting.find(|w| coalesce_key(w) == Some(key)) {
                log::debug!(
                    "EES notifier: {}{} supersedes the pending one{}",
                    item.kind,
                    ids_of(item.meta.as_ref()),
                    ids_of(waiting.meta.as_ref())
                );
                *waiting = item;
                return;
            }
        }
        let of_callback = queues.by_callback.get(&uri).map_or(0, VecDeque::len);
        let full = if queues.waiting >= config.queue_capacity.max(1) {
            Some("queue full")
        } else if of_callback >= config.queue_per_callback.max(1) {
            Some("too many are waiting for this callback")
        } else {
            None
        };
        if let Some(reason) = full {
            drop(queues);
            self.shared.drop_item(&item, reason);
            return;
        }
        queues.waiting += 1;
        let served = queues.by_callback.contains_key(&uri);
        queues
            .by_callback
            .entry(uri.clone())
            .or_default()
            .push_back(item);
        drop(queues);
        if !served {
            self.runtime.spawn(self.shared.clone().serve(uri));
        }
    }
    // drain() keeps the trait default (empty): the real sender queues nothing
    // for inspection — it delivers.
}

/// Install the real [`SbiNotifier`] as the process notifier (D6). Called once
/// at eesd startup from within the tokio runtime.
pub fn install_sbi_notifier(config: SbiNotifierConfig) {
    log::info!(
        "EES notifier: real callback sender active (max_attempts={}, base_backoff={:?}, honor_retry_after={}, fail_fast_window={:?})",
        config.max_attempts,
        config.base_backoff,
        config.honor_retry_after,
        config.fail_fast_window
    );
    set_notifier(Arc::new(SbiNotifier::spawn(config)));
}

/// How a delivery ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Delivery {
    /// The subscriber took it, or nothing was tried because its URI cannot be parsed.
    Taken,
    /// The attempts are used up.
    Failed,
    /// #3033: the subscriber asked for a longer wait than is waited for.
    LeaveAlone(Duration),
}

impl Shared {
    /// Deliver one notification with bounded retry/backoff. A 204 (or a lenient
    /// 200) ends the exchange; any other status or a transport error is retried
    /// until the attempt budget is spent, after which the notification is dropped
    /// (logged + counted). Never panics; never blocks a caller (runs on the
    /// callback's task).
    async fn deliver(&self, item: QueuedNotification) -> Delivery {
        let QueuedNotification {
            callback_uri,
            body,
            kind,
            meta,
        } = item;
        #[cfg(test)]
        assert_ne!(kind, tests::PANICS, "a delivery that panics");
        let config = &self.config;
        let dest = nextgcore_sbi::log_redact::redact_last_segment(&callback_uri);

        let Some((scheme, host, port, path)) = parse_callback_uri(&callback_uri) else {
            log::error!("EES notifier: unparseable callback URI {dest:?} for {kind}; dropping");
            self.dropped.fetch_add(1, Ordering::SeqCst);
            return Delivery::Taken;
        };

        let peer = format!("{host}:{port}");
        let client = SbiClient::new(
            SbiClientConfig::new(host, port)
                .with_scheme(scheme)
                .with_request_timeout(config.request_timeout)
                .with_pool_size(1),
        );
        let body_str = body.to_string();
        let max = config.max_attempts.max(1);

        let mut attempt: u32 = 0;
        loop {
            attempt += 1;
            let mut request =
                SbiRequest::post(path.clone()).with_body(body_str.clone(), "application/json");
            if let Some(m) = &meta {
                request = request.with_header(NOTIFY_SEQ_HEADER, m.seq.to_string());
            }
            let resp = self.send(&peer, &client, request).await;
            let error_text = resp.as_ref().err().map(|e| e.to_string());
            let result = match (&resp, &error_text) {
                (Ok(r), _) => Ok(r.status),
                (Err(_), text) => Err(text.as_deref().unwrap_or_default()),
            };
            let (next, level, line) =
                attempt_outcome(kind, meta.as_ref(), result, attempt, max, &dest);
            log::log!(level, "{line}");
            let wait = match next {
                AttemptNext::Delivered => return Delivery::Taken,
                AttemptNext::GiveUp | AttemptNext::Retry => retry_delay(config, resp.as_ref().ok()),
            };
            if let RetryDelay::TooLong(asked) = wait {
                log::warn!(
                    "EES notifier dropping {kind}{} to {dest}: Retry-After of {asked:?} is longer \
                     than {:?}",
                    ids_of(meta.as_ref()),
                    config.max_retry_after
                );
                self.dropped.fetch_add(1, Ordering::SeqCst);
                return Delivery::LeaveAlone(asked.min(MAX_LEFT_ALONE));
            }
            if next == AttemptNext::GiveUp {
                self.dropped.fetch_add(1, Ordering::SeqCst);
                return Delivery::Failed;
            }
            if let RetryDelay::Wait(d) = wait {
                tokio::time::sleep(d).await;
            }
        }
    }
}

/// What to do before the next attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RetryDelay {
    None,
    Wait(Duration),
    /// The `Retry-After` is above [`SbiNotifierConfig::max_retry_after`].
    TooLong(Duration),
}

/// Backoff before the next retry: an honoured `Retry-After` (delta-seconds)
/// when present, else the policy base backoff.
fn retry_delay(config: &SbiNotifierConfig, response: Option<&SbiResponse>) -> RetryDelay {
    let asked = response
        .filter(|_| config.honor_retry_after)
        .and_then(|r| r.http.get_header("Retry-After"))
        .and_then(|v| parse_retry_after(v));
    match asked {
        Some(after) if after > config.max_retry_after => RetryDelay::TooLong(after),
        Some(after) => RetryDelay::Wait(after),
        None if config.base_backoff.is_zero() => RetryDelay::None,
        None => RetryDelay::Wait(config.base_backoff),
    }
}

/// Parse a `Retry-After` value (RFC 9110 §10.2.3), delta-seconds form only.
/// The HTTP-date form yields `None` (caller falls back to base backoff).
fn parse_retry_after(value: &str) -> Option<Duration> {
    value.trim().parse::<u64>().ok().map(Duration::from_secs)
}

/// Split an absolute callback URI into `(scheme, host, port, path)` for the
/// [`SbiClient`]. Defaults the port per scheme (80/443) and the path to `/`.
/// Returns `None` for a relative or non-http(s) URI (dropped fail-open).
pub(crate) fn parse_callback_uri(uri: &str) -> Option<(UriScheme, String, u16, String)> {
    let (scheme, rest) = if let Some(r) = uri.strip_prefix("https://") {
        (UriScheme::Https, r)
    } else if let Some(r) = uri.strip_prefix("http://") {
        (UriScheme::Http, r)
    } else {
        return None;
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return None;
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().ok()?),
        None => (
            authority.to_string(),
            match scheme {
                UriScheme::Https => 443,
                _ => 80,
            },
        ),
    };
    if host.is_empty() {
        return None;
    }
    let path = if path.is_empty() {
        "/".to_string()
    } else {
        path.to_string()
    };
    Some((scheme, host, port, path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_queue_notifier_enqueue_then_drain() {
        let n = QueueNotifier::default();
        assert!(n.drain().is_empty());
        n.enqueue(QueuedNotification {
            callback_uri: "http://cb/1".into(),
            body: serde_json::json!({"subId":"s1"}),
            kind: "ACRInfoNotification",
            meta: None,
        });
        n.enqueue(QueuedNotification {
            callback_uri: "http://cb/2".into(),
            body: serde_json::json!({"subId":"s2"}),
            kind: "ACRInfoNotification",
            meta: None,
        });
        let drained = n.drain();
        assert_eq!(drained.len(), 2);
        assert_eq!(drained[0].callback_uri, "http://cb/1");
        // drain clears the queue.
        assert!(n.drain().is_empty());
    }

    // ---- parse_callback_uri / retry_delay unit tests -----------------------

    #[test]
    fn test_parse_callback_uri() {
        assert_eq!(
            parse_callback_uri("http://127.0.0.1:8080/acr-cb"),
            Some((
                UriScheme::Http,
                "127.0.0.1".to_string(),
                8080,
                "/acr-cb".to_string()
            ))
        );
        // Default ports per scheme when the authority omits a port.
        assert_eq!(
            parse_callback_uri("http://eec.example.com/cb"),
            Some((
                UriScheme::Http,
                "eec.example.com".to_string(),
                80,
                "/cb".to_string()
            ))
        );
        assert_eq!(
            parse_callback_uri("https://eec.example.com/cb?x=1"),
            Some((
                UriScheme::Https,
                "eec.example.com".to_string(),
                443,
                "/cb?x=1".to_string()
            ))
        );
        // No path → "/".
        assert_eq!(
            parse_callback_uri("http://h:1"),
            Some((UriScheme::Http, "h".to_string(), 1, "/".to_string()))
        );
        // Relative / non-http(s) / empty-authority / bad-port → None (dropped).
        assert!(parse_callback_uri("/relative/cb").is_none());
        assert!(parse_callback_uri("ftp://h/cb").is_none());
        assert!(parse_callback_uri("http:///cb").is_none());
        assert!(parse_callback_uri("http://h:notaport/cb").is_none());
    }

    #[test]
    fn test_retry_delay_prefers_retry_after() {
        let cfg = SbiNotifierConfig {
            base_backoff: Duration::from_millis(50),
            honor_retry_after: true,
            ..Default::default()
        };
        // A parseable Retry-After wins over base_backoff.
        let resp = SbiResponse::with_status(503).with_header("Retry-After", "2");
        assert_eq!(
            retry_delay(&cfg, Some(&resp)),
            RetryDelay::Wait(Duration::from_secs(2))
        );
        // No Retry-After → base_backoff.
        let plain = SbiResponse::with_status(500);
        assert_eq!(
            retry_delay(&cfg, Some(&plain)),
            RetryDelay::Wait(Duration::from_millis(50))
        );
        // Transport error (no response) → base_backoff.
        assert_eq!(
            retry_delay(&cfg, None),
            RetryDelay::Wait(Duration::from_millis(50))
        );
        // #3033: the limit is still waited for, one second more is not, and neither is
        // the largest value.
        for (asked, delay) in [
            ("60", RetryDelay::Wait(Duration::from_secs(60))),
            ("61", RetryDelay::TooLong(Duration::from_secs(61))),
            (
                "18446744073709551615",
                RetryDelay::TooLong(Duration::from_secs(u64::MAX)),
            ),
            // No delta-seconds that can be read: the base backoff.
            (
                "18446744073709551616",
                RetryDelay::Wait(Duration::from_millis(50)),
            ),
            ("-1", RetryDelay::Wait(Duration::from_millis(50))),
        ] {
            let resp = SbiResponse::with_status(503).with_header("Retry-After", asked);
            assert_eq!(retry_delay(&cfg, Some(&resp)), delay, "{asked}");
        }
        // honor_retry_after=false ignores the header.
        let cfg_off = SbiNotifierConfig {
            honor_retry_after: false,
            ..cfg.clone()
        };
        assert_eq!(
            retry_delay(&cfg_off, Some(&resp)),
            RetryDelay::Wait(Duration::from_millis(50))
        );
        // Zero base backoff → no wait.
        let cfg_zero = SbiNotifierConfig {
            base_backoff: Duration::ZERO,
            honor_retry_after: false,
            ..cfg
        };
        assert_eq!(retry_delay(&cfg_zero, None), RetryDelay::None);
    }

    // ---- SbiNotifier loopback integration ----------------------------------

    /// Response strategy for the loopback receiver: given the 0-based request
    /// index, return `(status, Retry-After?)`.
    type Responder = Arc<dyn Fn(usize) -> (u16, Option<String>) + Send + Sync>;

    /// Reserve a loopback port for a test server by KEEPING IT BOUND (#313).
    ///
    /// Every caller here goes on to serve the port, so none of them wants the
    /// bare number `free_port` returns: that leaves the port unbound between
    /// selection and use, and a concurrently-starting test binary can take it.
    fn reserve_port() -> nextgcore_sbi::test_support::BoundListener {
        nextgcore_sbi::test_support::bound_listener()
    }

    /// Spin a `nextgcore-sbi` `SbiServer` on the reserved port acting as the
    /// subscriber callback receiver. It counts every POST, records the decoded
    /// JSON body, and answers per `responder`.
    async fn start_receiver(
        reservation: nextgcore_sbi::test_support::BoundListener,
        counter: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        bodies: Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
        responder: Responder,
    ) -> nextgcore_sbi::SbiServer {
        let (listener, addr) = reservation.into_parts();
        let server = nextgcore_sbi::SbiServer::on_listener(
            nextgcore_sbi::SbiServerConfig::new(addr),
            listener,
        );
        let handler = move |req: SbiRequest| {
            let counter = counter.clone();
            let bodies = bodies.clone();
            let responder = responder.clone();
            async move {
                let nth = counter.fetch_add(1, Ordering::SeqCst);
                if let Some(content) = req.http.content.as_deref() {
                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(content) {
                        if let Ok(mut b) = bodies.lock() {
                            b.push(v);
                        }
                    }
                }
                let (status, retry_after) = responder(nth);
                let mut resp = SbiResponse::with_status(status);
                if let Some(ra) = retry_after {
                    resp = resp.with_header("Retry-After", ra);
                }
                resp
            }
        };
        server.start(handler).await.expect("receiver starts");
        server
    }

    async fn wait_until<F: Fn() -> bool>(pred: F, timeout: Duration) -> bool {
        let start = std::time::Instant::now();
        while !pred() {
            if start.elapsed() > timeout {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        true
    }

    fn notif_body() -> serde_json::Value {
        serde_json::json!({"subId":"s1","easId":"eas1.example.com","eventId":"ACR_COMPLETE"})
    }

    /// The happy path: one enqueue → exactly one POST arrives, the body is the
    /// spec JSON we sent, the receiver's 204 ends the exchange, nothing dropped.
    #[tokio::test]
    async fn test_sbi_notifier_delivers_one_post() {
        let reservation = reserve_port();
        let port = reservation.port();
        let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let bodies = Arc::new(std::sync::Mutex::new(Vec::new()));
        let responder: Responder = Arc::new(|_| (204, None));
        let server = start_receiver(reservation, counter.clone(), bodies.clone(), responder).await;

        let n = SbiNotifier::spawn(SbiNotifierConfig {
            base_backoff: Duration::from_millis(10),
            ..Default::default()
        });
        n.enqueue(QueuedNotification {
            callback_uri: format!("http://127.0.0.1:{port}/acr-cb"),
            body: notif_body(),
            kind: "ACRInfoNotification",
            meta: None,
        });

        assert!(
            wait_until(
                || counter.load(Ordering::SeqCst) >= 1,
                Duration::from_secs(5)
            )
            .await,
            "the notification should be POSTed to the subscriber"
        );
        // Settle: assert exactly one POST (no spurious retry on success).
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(counter.load(Ordering::SeqCst), 1);
        assert_eq!(n.dropped_count(), 0);
        {
            let b = bodies.lock().unwrap();
            assert_eq!(b.len(), 1);
            assert_eq!(b[0]["subId"], "s1");
            assert_eq!(b[0]["eventId"], "ACR_COMPLETE");
        }
        let _ = server.stop().await;
    }

    /// Retry then succeed: the receiver 500s twice then 204s → exactly 3
    /// attempts observed and eventual success (no drop).
    #[tokio::test]
    async fn test_sbi_notifier_retries_then_succeeds() {
        let reservation = reserve_port();
        let port = reservation.port();
        let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let bodies = Arc::new(std::sync::Mutex::new(Vec::new()));
        let responder: Responder = Arc::new(|n| if n < 2 { (500, None) } else { (204, None) });
        let server = start_receiver(reservation, counter.clone(), bodies.clone(), responder).await;

        let n = SbiNotifier::spawn(SbiNotifierConfig {
            max_attempts: 3,
            base_backoff: Duration::from_millis(10),
            ..Default::default()
        });
        n.enqueue(QueuedNotification {
            callback_uri: format!("http://127.0.0.1:{port}/acr-cb"),
            body: notif_body(),
            kind: "ACRInfoNotification",
            meta: None,
        });

        assert!(
            wait_until(
                || counter.load(Ordering::SeqCst) >= 3,
                Duration::from_secs(5)
            )
            .await,
            "three attempts (two 500s then a 204)"
        );
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(counter.load(Ordering::SeqCst), 3, "exactly 3 attempts");
        assert_eq!(n.dropped_count(), 0, "eventual success ⇒ no drop");
        let _ = server.stop().await;
    }

    /// Exhaust and drop: the receiver always 500s → exactly `max_attempts`
    /// POSTs then a counted drop (no infinite loop, no panic).
    #[tokio::test]
    async fn test_sbi_notifier_exhausts_then_drops() {
        let reservation = reserve_port();
        let port = reservation.port();
        let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let bodies = Arc::new(std::sync::Mutex::new(Vec::new()));
        let responder: Responder = Arc::new(|_| (500, None));
        let server = start_receiver(reservation, counter.clone(), bodies.clone(), responder).await;

        let n = SbiNotifier::spawn(SbiNotifierConfig {
            max_attempts: 3,
            base_backoff: Duration::from_millis(10),
            ..Default::default()
        });
        n.enqueue(QueuedNotification {
            callback_uri: format!("http://127.0.0.1:{port}/acr-cb"),
            body: notif_body(),
            kind: "ACRInfoNotification",
            meta: None,
        });

        assert!(
            wait_until(|| n.dropped_count() >= 1, Duration::from_secs(5)).await,
            "delivery should be abandoned after the attempt budget is spent"
        );
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(
            counter.load(Ordering::SeqCst),
            3,
            "exactly max_attempts POSTs"
        );
        assert_eq!(n.dropped_count(), 1);
        let _ = server.stop().await;
    }

    /// Retry-After honoured: a 503 + `Retry-After: 1` then 204 → the retry waits
    /// ~1 s (far above the tiny base backoff), proving the header is honoured.
    #[tokio::test]
    async fn test_sbi_notifier_honors_retry_after() {
        let reservation = reserve_port();
        let port = reservation.port();
        let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let bodies = Arc::new(std::sync::Mutex::new(Vec::new()));
        let responder: Responder = Arc::new(|n| {
            if n == 0 {
                (503, Some("1".to_string()))
            } else {
                (204, None)
            }
        });
        let server = start_receiver(reservation, counter.clone(), bodies.clone(), responder).await;

        let n = SbiNotifier::spawn(SbiNotifierConfig {
            max_attempts: 3,
            base_backoff: Duration::from_millis(20),
            honor_retry_after: true,
            ..Default::default()
        });
        let start = std::time::Instant::now();
        n.enqueue(QueuedNotification {
            callback_uri: format!("http://127.0.0.1:{port}/acr-cb"),
            body: notif_body(),
            kind: "ACRInfoNotification",
            meta: None,
        });

        assert!(
            wait_until(
                || counter.load(Ordering::SeqCst) >= 2,
                Duration::from_secs(6)
            )
            .await,
            "second attempt (after the Retry-After wait) succeeds"
        );
        let elapsed = start.elapsed();
        assert!(
            elapsed >= Duration::from_millis(900),
            "Retry-After:1 must delay the retry ~1s (got {elapsed:?}); base backoff was 20ms"
        );
        assert_eq!(n.dropped_count(), 0);
        let _ = server.stop().await;
    }

    /// #2541: a discovery notification for the notifier tests.
    fn disc_item(uri: &str, eas_id: &str, n: u64, coalesce: bool) -> QueuedNotification {
        QueuedNotification {
            callback_uri: uri.to_string(),
            body: serde_json::json!({ "subId": "s1", "n": n }),
            kind: "EasDiscoveryNotification",
            meta: Some(NotifyMeta {
                sub_id: "s1".into(),
                seq: n,
                eas_id: eas_id.into(),
                coalesce,
            }),
        }
    }

    /// A receiver like [`start_receiver`] that answers 204, holding its first
    /// answer for `first_delay`, so the worker is busy while a test queues.
    async fn start_slow_receiver(
        reservation: nextgcore_sbi::test_support::BoundListener,
        counter: Arc<std::sync::atomic::AtomicUsize>,
        bodies: Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
        first_delay: Duration,
    ) -> nextgcore_sbi::SbiServer {
        let (listener, addr) = reservation.into_parts();
        let server = nextgcore_sbi::SbiServer::on_listener(
            nextgcore_sbi::SbiServerConfig::new(addr),
            listener,
        );
        let handler = move |req: SbiRequest| {
            let counter = counter.clone();
            let bodies = bodies.clone();
            async move {
                if let Some(v) = req
                    .http
                    .content
                    .as_deref()
                    .and_then(|c| serde_json::from_str::<serde_json::Value>(c).ok())
                {
                    bodies.lock().unwrap().push(v);
                }
                if counter.fetch_add(1, Ordering::SeqCst) == 0 {
                    tokio::time::sleep(first_delay).await;
                }
                SbiResponse::with_status(204)
            }
        };
        server.start(handler).await.expect("receiver starts");
        server
    }

    /// #2541: dynamic-information notifications for one (subscription, EAS)
    /// queued while the worker is busy are delivered once, with the newest
    /// body; another EAS's is not folded into them.
    #[tokio::test]
    async fn test_sbi_notifier_coalesces_dynamic_info() {
        let reservation = reserve_port();
        let port = reservation.port();
        let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let bodies = Arc::new(std::sync::Mutex::new(Vec::new()));
        let server = start_slow_receiver(
            reservation,
            counter.clone(),
            bodies.clone(),
            Duration::from_millis(400),
        )
        .await;
        let uri = format!("http://127.0.0.1:{port}/disc-cb");

        let n = SbiNotifier::spawn(SbiNotifierConfig {
            base_backoff: Duration::from_millis(10),
            ..Default::default()
        });
        n.enqueue(disc_item(&uri, "eas1", 0, true));
        assert!(
            wait_until(
                || counter.load(Ordering::SeqCst) >= 1,
                Duration::from_secs(5)
            )
            .await,
            "the first notification reaches the receiver"
        );
        // The worker is held in that delivery: queue 200 more for the same key
        // and one for another EAS.
        for i in 1..=200 {
            n.enqueue(disc_item(&uri, "eas1", i, true));
        }
        n.enqueue(disc_item(&uri, "eas2", 999, true));
        // Availability changes for the same (subscription, EAS) are each
        // delivered: never coalesced.
        for i in 1001..=1003 {
            n.enqueue(disc_item(&uri, "eas1", i, false));
        }

        assert!(
            wait_until(
                || counter.load(Ordering::SeqCst) >= 6,
                Duration::from_secs(5)
            )
            .await,
            "the coalesced eas1 item, the eas2 item and the three availability items"
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            counter.load(Ordering::SeqCst),
            6,
            "200 updates, one delivery; 3 availability changes, 3"
        );
        let b = bodies.lock().unwrap().clone();
        assert_eq!(b[1]["n"], 200, "the newest body is the one delivered");
        assert_eq!(b[2]["n"], 999);
        let avl: Vec<_> = b[3..].iter().map(|v| v["n"].clone()).collect();
        assert_eq!(
            avl,
            [1001, 1002, 1003],
            "each availability change, in order"
        );
        assert_eq!(n.dropped_count(), 0);
        let _ = server.stop().await;
    }

    /// #2541: `seq` is enqueue order, not delivery order. With the worker
    /// busy, dynamic information `seq 1`, availability `seq 2` and dynamic
    /// information `seq 3` for one (subscription, EAS) are delivered as `seq 3`
    /// (in `seq 1`'s slot) then `seq 2`; the end state is the newest dynamic
    /// information and the one availability change, each delivered once.
    #[tokio::test]
    async fn test_sbi_notifier_coalesced_item_may_overtake_availability() {
        let reservation = reserve_port();
        let port = reservation.port();
        let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let bodies = Arc::new(std::sync::Mutex::new(Vec::new()));
        let server = start_slow_receiver(
            reservation,
            counter.clone(),
            bodies.clone(),
            Duration::from_millis(300),
        )
        .await;
        let uri = format!("http://127.0.0.1:{port}/disc-cb");

        let n = SbiNotifier::spawn(SbiNotifierConfig {
            base_backoff: Duration::from_millis(10),
            ..Default::default()
        });
        // Hold the worker in a delivery for another EAS.
        n.enqueue(disc_item(&uri, "eas-other", 0, false));
        assert!(
            wait_until(
                || counter.load(Ordering::SeqCst) >= 1,
                Duration::from_secs(5)
            )
            .await
        );
        n.enqueue(disc_item(&uri, "eas1", 1, true));
        n.enqueue(disc_item(&uri, "eas1", 2, false));
        n.enqueue(disc_item(&uri, "eas1", 3, true));

        assert!(
            wait_until(
                || counter.load(Ordering::SeqCst) >= 3,
                Duration::from_secs(5)
            )
            .await
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
        let delivered: Vec<_> = bodies
            .lock()
            .unwrap()
            .iter()
            .map(|v| v["n"].clone())
            .collect();
        assert_eq!(
            delivered,
            [0, 3, 2],
            "the coalesced seq 3 goes in seq 1's slot, ahead of availability seq 2"
        );
        assert_eq!(n.dropped_count(), 0);
        let _ = server.stop().await;
    }

    /// #2541: a subscriber whose callback never answers, sent a burst of
    /// dynamic-information updates about 20 EASes, does not hold up a live
    /// subscriber's availability notification queued after them: its first
    /// item exhausts its attempts and the rest are dropped at once. Without
    /// fail-fast the 20 coalesced items cost about 20 x 2 x 300 ms.
    #[tokio::test]
    async fn test_sbi_notifier_dead_subscriber_does_not_stall_others() {
        // Bound and never accepted: a connect completes, no answer ever comes.
        let black_hole = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let dead = format!(
            "http://127.0.0.1:{}/disc-cb",
            black_hole.local_addr().unwrap().port()
        );
        let reservation = reserve_port();
        let port = reservation.port();
        let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let bodies = Arc::new(std::sync::Mutex::new(Vec::new()));
        let responder: Responder = Arc::new(|_| (204, None));
        let server = start_receiver(reservation, counter.clone(), bodies.clone(), responder).await;

        let n = SbiNotifier::spawn(SbiNotifierConfig {
            max_attempts: 2,
            base_backoff: Duration::from_millis(10),
            request_timeout: Duration::from_millis(300),
            ..Default::default()
        });
        for round in 0..10 {
            for eas in 0..20 {
                n.enqueue(disc_item(
                    &dead,
                    &format!("eas{eas}"),
                    round * 20 + eas,
                    true,
                ));
            }
        }
        let start = std::time::Instant::now();
        n.enqueue(disc_item(
            &format!("http://127.0.0.1:{port}/disc-cb"),
            "eas-live",
            9999,
            false,
        ));
        assert!(
            wait_until(
                || counter.load(Ordering::SeqCst) >= 1,
                Duration::from_secs(4)
            )
            .await,
            "the live subscriber is served within 4 s (took {:?})",
            start.elapsed()
        );
        assert_eq!(bodies.lock().unwrap()[0]["n"], 9999);
        assert!(
            wait_until(|| n.dropped_count() == 20, Duration::from_secs(5)).await,
            "one exhausted, 19 dropped by fail-fast"
        );
        drop(black_hole);
        let _ = server.stop().await;
    }

    fn acr_item(uri: &str, n: u64) -> QueuedNotification {
        QueuedNotification {
            callback_uri: uri.to_string(),
            body: serde_json::json!({ "n": n }),
            kind: "ACRInfoNotification",
            meta: None,
        }
    }

    /// #3033: one subscriber answers 503 with a `Retry-After`, one that is waited for or one
    /// that is not. The other subscriber gets its notification at once. A longer
    /// `Retry-After` than the limit drops the notification after its first attempt, and
    /// later ones without an attempt.
    ///
    /// REVERT-VERIFIED: with one queue for all callbacks the second subscriber gets nothing
    /// within the 2 s.
    #[tokio::test]
    async fn a_retry_after_holds_back_only_its_own_subscriber_3033() {
        for (retry_after, too_long) in [("30", false), ("4000000000", true)] {
            let (slow, live) = (reserve_port(), reserve_port());
            let slow_uri = format!("http://127.0.0.1:{}/cb", slow.port());
            let live_uri = format!("http://127.0.0.1:{}/cb", live.port());
            let slow_asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let live_asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let refuse: Responder = Arc::new(move |_| (503, Some(retry_after.to_string())));
            let slow = start_receiver(slow, slow_asked.clone(), Arc::default(), refuse).await;
            let bodies = Arc::new(std::sync::Mutex::new(Vec::new()));
            let accept: Responder = Arc::new(|_| (204, None));
            let live = start_receiver(live, live_asked.clone(), bodies.clone(), accept).await;

            let n = SbiNotifier::spawn(SbiNotifierConfig::default());
            for i in 0..3 {
                n.enqueue(acr_item(&slow_uri, i));
            }
            let asked = || slow_asked.load(Ordering::SeqCst);
            assert!(wait_until(|| asked() == 1, Duration::from_secs(5)).await);
            for i in 10..13 {
                n.enqueue(acr_item(&live_uri, i));
            }
            let served = || live_asked.load(Ordering::SeqCst);
            assert!(
                wait_until(|| served() == 3, Duration::from_secs(2)).await,
                "Retry-After {retry_after}: the other subscriber waits"
            );
            let order: Vec<_> = bodies
                .lock()
                .unwrap()
                .iter()
                .map(|b| b["n"].clone())
                .collect();
            assert_eq!(order, [10, 11, 12], "in order");
            if too_long {
                assert!(wait_until(|| n.dropped_count() == 3, Duration::from_secs(2)).await);
            } else {
                assert_eq!(n.dropped_count(), 0);
            }
            assert_eq!(asked(), 1, "no attempt before the time it asked for");
            let _ = (slow.stop().await, live.stop().await);
        }
    }

    /// #3033: many callbacks of one host that never answers take only the places of that
    /// host, and one callback cannot fill the whole queue.
    ///
    /// REVERT-VERIFIED: without the limit for one host, the live subscriber waits for the
    /// first timeout.
    #[tokio::test]
    async fn one_host_or_callback_takes_only_its_share_3033() {
        // Bound and never accepted: a connect completes, no answer ever comes.
        let black_hole = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let dead = format!("http://{}", black_hole.local_addr().unwrap());
        let reservation = reserve_port();
        let live_uri = format!("http://127.0.0.1:{}/cb", reservation.port());
        let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let accept: Responder = Arc::new(|_| (204, None));
        let live = start_receiver(reservation, counter.clone(), Arc::default(), accept).await;

        let n = SbiNotifier::spawn(SbiNotifierConfig {
            queue_capacity: 40,
            queue_per_callback: 8,
            max_in_flight: 4,
            max_in_flight_per_host: 2,
            ..Default::default()
        });
        for i in 0..20 {
            n.enqueue(acr_item(&format!("{dead}/cb/{i}"), i));
        }
        // On this thread's runtime no task has run yet: all are still queued.
        for i in 0..20 {
            n.enqueue(acr_item(&format!("{dead}/one"), i));
        }
        assert_eq!(n.dropped_count(), 12, "one callback has 8 places");
        n.enqueue(acr_item(&live_uri, 1));
        assert!(
            wait_until(
                || counter.load(Ordering::SeqCst) == 1,
                Duration::from_secs(2)
            )
            .await,
            "the live subscriber waits for the dead host"
        );
        for i in 0..100 {
            n.enqueue(acr_item(&format!("{dead}/more/{i}"), i));
        }
        assert!(n.shared.queues().waiting <= 40, "the total limit holds");
        assert!(n.dropped_count() > 12);
        let _ = live.stop().await;
    }

    /// A delivery that panics costs its notification only: the next one for the callback is
    /// delivered, and the queue ends as always.
    ///
    /// REVERT-VERIFIED: with the delivery in the task of the queue, the queue never gets empty.
    #[tokio::test]
    async fn a_delivery_that_panics_does_not_stop_its_queue() {
        let reservation = reserve_port();
        let uri = format!("http://127.0.0.1:{}/cb", reservation.port());
        let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let accept: Responder = Arc::new(|_| (204, None));
        let server = start_receiver(reservation, counter.clone(), Arc::default(), accept).await;
        let n = SbiNotifier::spawn(SbiNotifierConfig {
            fail_fast_window: Duration::ZERO,
            ..Default::default()
        });
        n.enqueue(QueuedNotification {
            kind: PANICS,
            ..acr_item(&uri, 0)
        });
        n.enqueue(acr_item(&uri, 1));
        let idle = || n.shared.queues().by_callback.is_empty();
        assert!(wait_until(idle, Duration::from_secs(5)).await);
        assert_eq!(counter.load(Ordering::SeqCst), 1);
        assert_eq!((n.shared.queues().waiting, n.dropped_count()), (0, 1));
        let _ = server.stop().await;
    }

    /// The kind of a notification whose delivery panics.
    pub(super) const PANICS: &str = "Panics";

    /// Nothing is left behind for a callback once its queue is empty.
    #[tokio::test]
    async fn an_idle_notifier_keeps_no_queue_or_host_3033() {
        let reservation = reserve_port();
        let port = reservation.port();
        let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let accept: Responder = Arc::new(|_| (204, None));
        let server = start_receiver(reservation, counter.clone(), Arc::default(), accept).await;
        let n = SbiNotifier::spawn(SbiNotifierConfig::default());
        for i in 0..20 {
            n.enqueue(acr_item(
                &format!("http://127.0.0.1:{port}/cb/{}", i % 5),
                i,
            ));
        }
        n.enqueue(acr_item("not a uri", 1));
        let idle = || {
            let q = n.shared.queues();
            q.by_callback.is_empty() && q.hosts.is_empty() && q.failing.is_empty()
        };
        assert!(wait_until(idle, Duration::from_secs(5)).await);
        assert_eq!(counter.load(Ordering::SeqCst), 20);
        assert_eq!((n.shared.queues().waiting, n.dropped_count()), (0, 1));
        let _ = server.stop().await;
    }

    /// #2541: the fail-fast window drops without an attempt, and ends: after
    /// it the callback gets its full attempts again.
    #[tokio::test]
    async fn test_sbi_notifier_fail_fast_window_expires() {
        let reservation = reserve_port();
        let port = reservation.port();
        let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let bodies = Arc::new(std::sync::Mutex::new(Vec::new()));
        let responder: Responder = Arc::new(|_| (500, None));
        let server = start_receiver(reservation, counter.clone(), bodies.clone(), responder).await;
        let uri = format!("http://127.0.0.1:{port}/disc-cb");

        let n = SbiNotifier::spawn(SbiNotifierConfig {
            max_attempts: 2,
            base_backoff: Duration::from_millis(10),
            fail_fast_window: Duration::from_millis(500),
            ..Default::default()
        });
        n.enqueue(disc_item(&uri, "eas1", 1, false));
        assert!(wait_until(|| n.dropped_count() >= 1, Duration::from_secs(5)).await);
        assert_eq!(counter.load(Ordering::SeqCst), 2, "full attempts first");

        n.enqueue(disc_item(&uri, "eas1", 2, false));
        assert!(wait_until(|| n.dropped_count() >= 2, Duration::from_secs(5)).await);
        assert_eq!(
            counter.load(Ordering::SeqCst),
            2,
            "no attempt inside the window"
        );

        tokio::time::sleep(Duration::from_millis(600)).await;
        n.enqueue(disc_item(&uri, "eas1", 3, false));
        assert!(wait_until(|| n.dropped_count() >= 3, Duration::from_secs(5)).await);
        assert_eq!(
            counter.load(Ordering::SeqCst),
            4,
            "full attempts after the window"
        );
        let _ = server.stop().await;
    }

    /// #2541: a callback that recovers is served again once its window ends,
    /// and its later notifications are not dropped.
    #[tokio::test]
    async fn test_sbi_notifier_fail_fast_recovered_callback() {
        let reservation = reserve_port();
        let port = reservation.port();
        let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let bodies = Arc::new(std::sync::Mutex::new(Vec::new()));
        // Down for the first two requests, then up.
        let responder: Responder = Arc::new(|i| if i < 2 { (500, None) } else { (204, None) });
        let server = start_receiver(reservation, counter.clone(), bodies.clone(), responder).await;
        let uri = format!("http://127.0.0.1:{port}/disc-cb");

        let n = SbiNotifier::spawn(SbiNotifierConfig {
            max_attempts: 2,
            base_backoff: Duration::from_millis(10),
            fail_fast_window: Duration::from_millis(300),
            ..Default::default()
        });
        n.enqueue(disc_item(&uri, "eas1", 1, false));
        assert!(wait_until(|| n.dropped_count() >= 1, Duration::from_secs(5)).await);

        tokio::time::sleep(Duration::from_millis(400)).await;
        for i in 2..=4 {
            n.enqueue(disc_item(&uri, "eas1", i, false));
        }
        assert!(
            wait_until(
                || counter.load(Ordering::SeqCst) >= 5,
                Duration::from_secs(5)
            )
            .await,
            "the three later notifications reach the recovered callback"
        );
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(counter.load(Ordering::SeqCst), 5);
        assert_eq!(n.dropped_count(), 1, "only the one sent while it was down");
        let _ = server.stop().await;
    }

    fn meta(seq: u64, coalesce: bool) -> NotifyMeta {
        NotifyMeta {
            sub_id: "s1".into(),
            seq,
            eas_id: "eas1".into(),
            coalesce,
        }
    }

    /// #2551: one field tail, in one order, for every outcome.
    #[test]
    fn test_attempt_fields_shape() {
        let dest = "http://h:1/cb/<redacted>";
        assert_eq!(
            attempt_fields(Some(&meta(7, false)), "503", 1, 3, dest),
            " subId=s1 seq=7 status=503 attempt=1/3 dest=http://h:1/cb/<redacted>"
        );
        assert_eq!(
            attempt_fields(None, "error", 3, 3, dest),
            " status=error attempt=3/3 dest=http://h:1/cb/<redacted>"
        );
    }

    /// #2551: every attempt result, its outcome, level and line.
    #[test]
    fn test_attempt_outcome_table() {
        use log::Level::{Debug, Error, Info, Warn};
        let k = "EasDiscoveryNotification";
        let d = "http://h:1/cb/<redacted>";
        let avail = meta(7, false);
        let dyn_info = meta(8, true);
        let tail = |seq: u64, st: &str, a: u32| {
            format!(" subId=s1 seq={seq} status={st} attempt={a}/3 dest={d}")
        };
        let cases: Vec<(Option<&NotifyMeta>, Result<u16, &str>, u32, AttemptNext, log::Level, String)> = vec![
            (Some(&avail), Ok(204), 1, AttemptNext::Delivered, Info,
             format!("EES notifier delivered {k}{}", tail(7, "204", 1))),
            (Some(&dyn_info), Ok(204), 2, AttemptNext::Delivered, Debug,
             format!("EES notifier delivered {k}{}", tail(8, "204", 2))),
            (Some(&avail), Ok(200), 1, AttemptNext::Delivered, Warn,
             format!("EES notifier delivered {k}{} (200; spec expects 204, accepted)", tail(7, "200", 1))),
            (Some(&avail), Ok(503), 1, AttemptNext::Retry, Info,
             format!("EES notifier attempt failed {k}{}; retrying", tail(7, "503", 1))),
            (Some(&dyn_info), Ok(404), 2, AttemptNext::Retry, Debug,
             format!("EES notifier attempt failed {k}{}; retrying", tail(8, "404", 2))),
            (Some(&avail), Err("connection refused"), 2, AttemptNext::Retry, Info,
             format!("EES notifier attempt failed {k}{}; retrying", tail(7, "error", 2))),
            (Some(&avail), Ok(503), 3, AttemptNext::GiveUp, Error,
             format!("EES notifier giving up on {k}{}", tail(7, "503", 3))),
            (Some(&avail), Err("connection refused"), 3, AttemptNext::GiveUp, Error,
             format!("EES notifier giving up on {k}{} (transport error: connection refused)", tail(7, "error", 3))),
            (None, Ok(503), 1, AttemptNext::Retry, Debug,
             format!("EES notifier attempt failed ACRInfoNotification status=503 attempt=1/3 dest={d}; retrying")),
        ];
        for (m, result, attempt, next, level, line) in cases {
            let kind = if m.is_some() {
                k
            } else {
                "ACRInfoNotification"
            };
            assert_eq!(
                attempt_outcome(kind, m, result, attempt, 3, d),
                (next, level, line),
                "{result:?} attempt {attempt}"
            );
        }
        // A budget of one: the only failure gives up, never retries.
        assert_eq!(
            attempt_outcome(k, Some(&avail), Ok(503), 1, 1, d).0,
            AttemptNext::GiveUp
        );
    }

    /// #2547: a discovery notification carries its `seq` in
    /// `x-nextg-notify-seq`, as exactly its decimal digits, on every attempt;
    /// another kind carries none; the body is unchanged.
    #[tokio::test]
    async fn test_sbi_notifier_sends_the_seq_header_on_discovery_only() {
        let reservation = reserve_port();
        let port = reservation.port();
        let (listener, addr) = reservation.into_parts();
        let server = nextgcore_sbi::SbiServer::on_listener(
            nextgcore_sbi::SbiServerConfig::new(addr),
            listener,
        );
        // (seq header, body) per request; the first request is refused once,
        // so the retry is seen too.
        let seen: Arc<std::sync::Mutex<Vec<(Option<String>, serde_json::Value)>>> = Arc::default();
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (seen_h, calls_h) = (seen.clone(), calls.clone());
        server
            .start(move |req: SbiRequest| {
                let (seen, calls) = (seen_h.clone(), calls_h.clone());
                async move {
                    let body = req
                        .http
                        .content
                        .as_deref()
                        .and_then(|c| serde_json::from_str(c).ok())
                        .unwrap_or_default();
                    let seq = req.http.get_header(NOTIFY_SEQ_HEADER).cloned();
                    seen.lock().unwrap().push((seq, body));
                    if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                        SbiResponse::with_status(503)
                    } else {
                        SbiResponse::with_status(204)
                    }
                }
            })
            .await
            .expect("receiver starts");
        let uri = format!("http://127.0.0.1:{port}/disc-cb");

        let n = SbiNotifier::spawn(SbiNotifierConfig {
            base_backoff: Duration::from_millis(10),
            ..Default::default()
        });
        // u64::MAX: a narrowed, signed or float rendering would differ.
        let seq = u64::MAX;
        n.enqueue(disc_item(&uri, "eas1", seq, false));
        n.enqueue(QueuedNotification {
            callback_uri: uri.clone(),
            body: notif_body(),
            kind: "ACRInfoNotification",
            meta: None,
        });
        assert!(wait_until(|| calls.load(Ordering::SeqCst) >= 3, Duration::from_secs(5)).await);
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 3);
        // Exactly the decimal NotifyMeta.seq: no prefix, padding or spaces,
        // since the subscriber parses it.
        assert_eq!(
            seen[0].0.as_deref(),
            Some("18446744073709551615"),
            "first attempt"
        );
        let v = seen[0].0.as_deref().unwrap();
        assert!(v.bytes().all(|b| b.is_ascii_digit()), "{v:?}");
        assert_eq!(v.parse::<u64>().ok(), Some(seq));
        assert_eq!(seen[1].0, seen[0].0, "the retry carries the same value");
        assert_eq!(seen[1].1, serde_json::json!({ "subId": "s1", "n": seq }));
        assert_eq!(seen[2].0, None, "no seq header on another kind");
        assert_eq!(n.dropped_count(), 0);
        let _ = server.stop().await;
    }

    /// Lock-safety + discovery-path integration: build an `EesContext` with a
    /// matching discovery subscription, install the real sender, and fire
    /// `notify_discovery_subscribers` **while holding a context read guard**
    /// (the `main.rs` call pattern). It must not deadlock (bounded by a
    /// timeout), and the delivered body must be a spec `EasDiscoveryNotification`.
    // The std `GLOBAL_STATE_TEST_LOCK` is intentionally held across awaits to
    // serialize the process-global notifier swap with the other tests; it is a
    // test-only mutex guarding shared state, not a runtime lock.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn test_notify_discovery_delivers_under_context_lock() {
        use crate::context::EesContext;
        use crate::types::{
            EasDiscoveryNotification, EasDiscoverySubscription, EasProfile, EndPoint,
            EAS_AVAILABILITY_CHANGE,
        };

        // Serialize with the other tests that swap the process-global notifier.
        let _g = crate::auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        let reservation = reserve_port();
        let port = reservation.port();
        let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let bodies = Arc::new(std::sync::Mutex::new(Vec::new()));
        let responder: Responder = Arc::new(|_| (204, None));
        let server = start_receiver(reservation, counter.clone(), bodies.clone(), responder).await;

        // Install the real sender as THE process notifier for this test.
        install_sbi_notifier(SbiNotifierConfig {
            base_backoff: Duration::from_millis(10),
            ..Default::default()
        });

        // A local context with a filter-less discovery subscription (matches any EAS).
        let mut ctx = EesContext::new();
        ctx.init(64);
        ctx.disc_sub_create(EasDiscoverySubscription {
            eas_event_type: EAS_AVAILABILITY_CHANGE.into(),
            notification_destination: Some(format!("http://127.0.0.1:{port}/disc-cb")),
            ..Default::default()
        })
        .expect("subscription created");
        let ctx_lock = std::sync::RwLock::new(ctx);

        let prof = EasProfile {
            eas_id: "eas-lock.example.com".into(),
            end_pt: EndPoint {
                fqdn: Some("eas-lock.edge.example.com".into()),
                ..Default::default()
            },
            prov_id: None,
            eas_type: Some("VIDEO".into()),
            flex_eas_type: None,
            ac_ids: None,
            svc_area: None,
            svc_kpi: None,
            ..Default::default()
        };

        // The main.rs pattern: hold a read guard on the context and notify.
        // Bounded by a timeout: a deadlock (or a blocking enqueue) trips it.
        let matched = tokio::time::timeout(Duration::from_secs(3), async {
            let guard = ctx_lock.read().unwrap();
            guard.notify_discovery_subscribers(&crate::types::EasChange::Registered(&prof))
        })
        .await
        .expect("notify while holding a context read lock must not deadlock");
        assert_eq!(matched, 1, "the filter-less subscription matches");

        assert!(
            wait_until(
                || counter.load(Ordering::SeqCst) >= 1,
                Duration::from_secs(5)
            )
            .await,
            "the discovery notification is delivered by the real sender"
        );
        let delivered = bodies.lock().unwrap()[0].clone();
        let notif: EasDiscoveryNotification =
            serde_json::from_value(delivered).expect("spec EasDiscoveryNotification");
        assert!(!notif.sub_id.is_empty());
        assert_eq!(notif.event_type, EAS_AVAILABILITY_CHANGE);
        assert_eq!(notif.discovered_eas.len(), 1);
        assert_eq!(notif.discovered_eas[0].eas.eas_id, "eas-lock.example.com");

        // Restore the default notifier for the rest of the suite.
        set_notifier(Arc::new(QueueNotifier::default()));
        let _ = server.stop().await;
    }
}
