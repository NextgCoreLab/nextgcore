//! Notification delivery seam (D5 stub → D6 real sender).
//!
//! Several EES service APIs POST a callback to a subscriber's
//! `notificationDestination` when an event fires (ACR events, AC information,
//! EAS-discovery change, ACR-management events). D5 introduces the [`Notifier`]
//! trait as the single hand-off point plus a queue-backed default stub, so the
//! `eees-acrevents` emission path can build spec-exact bodies and enqueue them
//! **without** the outbound-HTTP machinery yet existing.
//!
//! D6 adds the real [`SbiNotifier`]: an mpsc queue drained by a background
//! tokio task that POSTs each notification to its `notificationDestination`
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
//! NF-context AB-BA rule) — [`SbiNotifier::enqueue`] is a non-blocking
//! `try_send` that never touches an `EesContext` lock, so the hand-off cannot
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
//! ## Head-of-line guards (#2541)
//!
//! The worker is serial, so one subscriber whose callback never answers costs
//! every other subscriber `max_attempts` x `request_timeout` per queued item.
//! Two guards bound that:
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

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use nextgcore_sbi::{SbiClient, SbiClientConfig, SbiRequest, SbiResponse, UriScheme};
use tokio::sync::mpsc;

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
    /// Bounded queue depth; a full queue drops the newest with a warn.
    pub queue_capacity: usize,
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
            queue_capacity: 1024,
            fail_fast_window: Duration::from_secs(30),
        }
    }
}

/// The real (D6) [`Notifier`]: an mpsc sender feeding a background tokio task
/// that POSTs each notification to its `notificationDestination`.
///
/// [`enqueue`](SbiNotifier::enqueue) is a non-blocking `try_send` — it never
/// awaits, never blocks the triggering request, and never touches an
/// `EesContext` lock, so it is safe to call while holding a context guard.
pub struct SbiNotifier {
    tx: mpsc::Sender<QueuedNotification>,
    /// Count of notifications abandoned (retry budget exhausted, unparseable
    /// URI, queue full, or a callback in its fail-fast window). Observable so
    /// tests and operators can assert the fail-open drop path fired rather
    /// than hanging.
    dropped: Arc<AtomicU64>,
    /// #2541: the coalescible notifications queued and not yet taken by the
    /// worker, newest body per (subscription, EAS). The queue holds one item
    /// per key; the worker delivers whatever this map holds for it when it
    /// gets there. Held only for a map operation, never across an await.
    pending: Arc<Mutex<HashMap<(String, String), QueuedNotification>>>,
}

/// The coalescing key of `item`, when it has one.
fn coalesce_key(item: &QueuedNotification) -> Option<(String, String)> {
    item.meta
        .as_ref()
        .filter(|m| m.coalesce)
        .map(|m| (m.sub_id.clone(), m.eas_id.clone()))
}

impl SbiNotifier {
    /// Create the sender and spawn its background delivery worker on the
    /// current tokio runtime. MUST be called from within a runtime (eesd's
    /// `#[tokio::main]` provides one).
    pub fn spawn(config: SbiNotifierConfig) -> Self {
        let (tx, mut rx) = mpsc::channel(config.queue_capacity.max(1));
        let dropped = Arc::new(AtomicU64::new(0));
        let pending: Arc<Mutex<HashMap<(String, String), QueuedNotification>>> = Arc::default();
        let worker_dropped = dropped.clone();
        let worker_pending = pending.clone();
        let worker_cfg = config;
        tokio::spawn(async move {
            // #2541: callback URI -> the end of its fail-fast window. Only this
            // worker reads or writes it.
            let mut failing: HashMap<String, Instant> = HashMap::new();
            while let Some(item) = rx.recv().await {
                // A coalescible item stands for the newest body queued for its
                // key: take that one (and free the key for the next burst).
                let item = match coalesce_key(&item) {
                    Some(key) => worker_pending
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&key)
                        .unwrap_or(item),
                    None => item,
                };
                let now = Instant::now();
                if failing
                    .get(&item.callback_uri)
                    .is_some_and(|until| now < *until)
                {
                    log::warn!(
                        "EES notifier dropping {}{} to {} (callback failed within the last {:?})",
                        item.kind,
                        ids_of(item.meta.as_ref()),
                        nextgcore_sbi::log_redact::redact_last_segment(&item.callback_uri),
                        worker_cfg.fail_fast_window
                    );
                    worker_dropped.fetch_add(1, Ordering::SeqCst);
                    continue;
                }
                let uri = item.callback_uri.clone();
                let delivered = deliver(item, &worker_cfg, &worker_dropped).await;
                if delivered {
                    failing.remove(&uri);
                } else if !worker_cfg.fail_fast_window.is_zero() {
                    let now = Instant::now();
                    failing.retain(|_, until| now < *until);
                    failing.insert(uri, now + worker_cfg.fail_fast_window);
                }
            }
            log::debug!("EES notifier worker stopped (queue closed)");
        });
        Self {
            tx,
            dropped,
            pending,
        }
    }

    /// Queue `item` for the worker. Fire-and-forget, non-blocking: a full or
    /// closed queue drops it (with a warn + drop-count bump) rather than
    /// blocking the triggering request or awaiting here. Returns whether it
    /// was queued.
    fn send(&self, item: QueuedNotification) -> bool {
        let Err(e) = self.tx.try_send(item) else {
            return true;
        };
        let (reason, dropped) = match e {
            mpsc::error::TrySendError::Full(it) => ("queue full", it),
            mpsc::error::TrySendError::Closed(it) => ("worker stopped", it),
        };
        log::warn!(
            "EES notifier dropping {}{} to {} ({reason})",
            dropped.kind,
            ids_of(dropped.meta.as_ref()),
            nextgcore_sbi::log_redact::redact_last_segment(&dropped.callback_uri)
        );
        self.dropped.fetch_add(1, Ordering::SeqCst);
        false
    }

    /// Total notifications dropped (delivery exhausted / bad URI / queue full).
    #[cfg(test)]
    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::SeqCst)
    }
}

impl Notifier for SbiNotifier {
    fn enqueue(&self, item: QueuedNotification) {
        // #2541: a coalescible notification whose key already has an item
        // waiting replaces that item's body instead of queueing another. The
        // map lock is held across the (non-blocking) `try_send`, so a key is
        // in the map exactly when an item for it is in the queue.
        let Some(key) = coalesce_key(&item) else {
            self.send(item);
            return;
        };
        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(waiting) = pending.get_mut(&key) {
            log::debug!(
                "EES notifier: {}{} supersedes the pending one{}",
                item.kind,
                ids_of(item.meta.as_ref()),
                ids_of(waiting.meta.as_ref())
            );
            *waiting = item;
            return;
        }
        if self.send(item.clone()) {
            pending.insert(key, item);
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

/// Deliver one notification with bounded retry/backoff. A 204 (or a lenient
/// 200) ends the exchange; any other status or a transport error is retried
/// until the attempt budget is spent, after which the notification is dropped
/// (logged + counted). Never panics; never blocks a caller (runs on the
/// background worker). Returns whether the subscriber took it; an unparseable
/// URI is not a failed delivery (nothing was tried) and returns `true` so it
/// opens no fail-fast window.
async fn deliver(
    item: QueuedNotification,
    config: &SbiNotifierConfig,
    dropped: &AtomicU64,
) -> bool {
    let QueuedNotification {
        callback_uri,
        body,
        kind,
        meta,
    } = item;
    let dest = nextgcore_sbi::log_redact::redact_last_segment(&callback_uri);

    let Some((scheme, host, port, path)) = parse_callback_uri(&callback_uri) else {
        log::error!("EES notifier: unparseable callback URI {dest:?} for {kind}; dropping");
        dropped.fetch_add(1, Ordering::SeqCst);
        return true;
    };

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
        let resp = client.send_request(request).await;
        let error_text = resp.as_ref().err().map(|e| e.to_string());
        let result = match (&resp, &error_text) {
            (Ok(r), _) => Ok(r.status),
            (Err(_), text) => Err(text.as_deref().unwrap_or_default()),
        };
        let (next, level, line) = attempt_outcome(kind, meta.as_ref(), result, attempt, max, &dest);
        log::log!(level, "{line}");
        match next {
            AttemptNext::Delivered => return true,
            AttemptNext::GiveUp => {
                dropped.fetch_add(1, Ordering::SeqCst);
                return false;
            }
            AttemptNext::Retry => {
                if let Some(d) = retry_delay(config, resp.as_ref().ok()) {
                    tokio::time::sleep(d).await;
                }
            }
        }
    }
}

/// Backoff before the next retry: an honoured `Retry-After` (delta-seconds)
/// when present, else the policy base backoff. `None` means "no wait".
fn retry_delay(config: &SbiNotifierConfig, response: Option<&SbiResponse>) -> Option<Duration> {
    if config.honor_retry_after {
        if let Some(after) = response
            .and_then(|r| r.http.get_header("Retry-After"))
            .and_then(|v| parse_retry_after(v))
        {
            return Some(after);
        }
    }
    if config.base_backoff.is_zero() {
        None
    } else {
        Some(config.base_backoff)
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
fn parse_callback_uri(uri: &str) -> Option<(UriScheme, String, u16, String)> {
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
        assert_eq!(retry_delay(&cfg, Some(&resp)), Some(Duration::from_secs(2)));
        // No Retry-After → base_backoff.
        let plain = SbiResponse::with_status(500);
        assert_eq!(
            retry_delay(&cfg, Some(&plain)),
            Some(Duration::from_millis(50))
        );
        // Transport error (no response) → base_backoff.
        assert_eq!(retry_delay(&cfg, None), Some(Duration::from_millis(50)));
        // honor_retry_after=false ignores the header.
        let cfg_off = SbiNotifierConfig {
            honor_retry_after: false,
            ..cfg.clone()
        };
        assert_eq!(
            retry_delay(&cfg_off, Some(&resp)),
            Some(Duration::from_millis(50))
        );
        // Zero base backoff → no wait.
        let cfg_zero = SbiNotifierConfig {
            base_backoff: Duration::ZERO,
            honor_retry_after: false,
            ..cfg
        };
        assert_eq!(retry_delay(&cfg_zero, None), None);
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
        assert_eq!(
            n.dropped_count(),
            20,
            "one exhausted, 19 dropped by fail-fast"
        );
        drop(black_hole);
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
