//! NWDAF Event-Notification Dispatcher (TS 29.520 Nnwdaf_EventsSubscription)
//!
//! When an analytics event triggers (periodic interval or threshold breach),
//! the NWDAF SHALL POST an `Nnwdaf_EventsSubscription_Notify` carrying an
//! `NnwdafEventsSubscriptionNotification` to the consumer's `notificationURI`.
//! The schema lives in `components.schemas.NnwdafEventsSubscriptionNotification`
//! of `TS29520_Nnwdaf_EventsSubscription.yaml`.
//!
//! # Notify body shape
//!
//! ```json
//! {
//!   "subscriptionId": "<sub id>",
//!   "notifCorrId":    "<from subscription, optional>",
//!   "eventNotifications": [
//!     {
//!       "event":  "NF_LOAD",
//!       "start":  "<RFC-3339>",
//!       "expiry": "<RFC-3339>",
//!       "nfLoadLevelInfos": [ { ... } ]   // per-event *Infos array
//!     }
//!   ]
//! }
//! ```
//!
//! # When a report is sent
//!
//! `crate::reporting` has the notification method and the period of each event. A
//! periodic event is reported when its own period is over. The analytic of a threshold
//! event is compared with its thresholds and `matchingDir` ([`threshold_crossed`]) after
//! each load sample and on each tick, against the last level of the same NF instance, so
//! a crossing is reported once. The level is kept as seen only when nothing was crossed
//! or the consumer took the report (#2890).
//!
//! # Consumers that do not answer (#2891)
//!
//! Each subscription is served by a task of its own, one at a time, up to
//! [`MAX_IN_FLIGHT`] together and [`MAX_IN_FLIGHT_PER_CONSUMER`] to one consumer. After a
//! failure the subscription waits, longer each time (`crate::reporting::Backoff`).

use crate::analytics::{AnalyticsEngine, NfProfileMeta, TargetPeriod};
use crate::context::{
    unix_now, AnalyticsId, AnalyticsSubscription, EventSubscription, MatchingDirection,
    NwdafContext, SNssai, SeenLevel,
};
use crate::reporting::Method;
use nextgcore_sbi::callback::CallbackUri;
use nextgcore_sbi::client::SbiClient;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

// ── connection timeouts (mirror the AMF pattern: namf_server.rs:693-698) ──
const NOTIFY_CONNECT_TIMEOUT_SECS: u64 = 5;
const NOTIFY_REQUEST_TIMEOUT_SECS: u64 = 10;

// ── background task default tick period ──
/// How often (seconds) the background dispatcher tick runs.
/// Each tick: run analytics + check subscriptions + POST any due notifications.
pub const DEFAULT_DISPATCH_INTERVAL_SECS: u64 = 30;

/// How many subscriptions are notified at the same time (#2891), and how many of one
/// consumer (host and port). Our numbers: no clause gives any.
pub const MAX_IN_FLIGHT: usize = 64;
pub const MAX_IN_FLIGHT_PER_CONSUMER: usize = 8;

/// How often the dispatcher looks for a period that is over and for new load samples.
const LOOK_EVERY: Duration = Duration::from_secs(1);

/// How many ticks the termination notice of an ended subscription is tried (#2878)
/// before the subscription is removed without it. No clause gives a number.
pub const TERMINATION_NOTICE_TRIES: u32 = 3;

// ─────────────────────────────────────────────────────────────────────────────
// URI parsing (mirrors namf_server.rs:701-730)
// ─────────────────────────────────────────────────────────────────────────────

/// Parse an absolute `http[s]://host[:port][/path]` URI into `(host, port, path)`.
/// Returns `None` for unsupported schemes or malformed host fields.
pub(crate) fn parse_notify_uri(uri: &str) -> Option<(String, u16, String)> {
    let (default_port, rest) = if let Some(r) = uri.strip_prefix("https://") {
        (443u16, r)
    } else if let Some(r) = uri.strip_prefix("http://") {
        (80u16, r)
    } else {
        return None;
    };

    let (host_port, path) = match rest.split_once('/') {
        Some((hp, p)) => (hp, format!("/{p}")),
        None => (rest, "/".to_string()),
    };

    if host_port.is_empty() {
        return None;
    }

    match host_port.rsplit_once(':') {
        Some((host, port_str)) => {
            if host.is_empty() {
                return None;
            }
            let port: u16 = port_str.parse().ok()?;
            Some((host.to_string(), port, path))
        }
        None => Some((host_port.to_string(), default_port, path)),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Client factory (mirrors namf_server.rs:693-698)
// ─────────────────────────────────────────────────────────────────────────────

/// The client for a request to the NRF at `nrf_uri` (#1617): the NRF client TLS
/// (https + this NF's certificate) for an https NRF URI or the production
/// profile, with the notification timeouts. `None` for an unparseable URI.
pub(crate) fn nrf_client(nrf_uri: &str) -> Option<SbiClient> {
    nextgcore_sbi::nrf_tls::nrf_client_config_for_uri(nrf_uri).map(|config| {
        SbiClient::new(
            config
                .with_connect_timeout(Duration::from_secs(NOTIFY_CONNECT_TIMEOUT_SECS))
                .with_request_timeout(Duration::from_secs(NOTIFY_REQUEST_TIMEOUT_SECS)),
        )
    })
}

/// The client for the callback URI of a consumer: its scheme decides on TLS (#3265).
pub(crate) fn callback_client(uri: &CallbackUri) -> SbiClient {
    with_timeouts(uri.client_config())
}

/// The client for another NF at `host:port`, with the notification timeouts.
pub(crate) fn notify_client(host: &str, port: u16) -> SbiClient {
    with_timeouts(nextgcore_sbi::security::sbi_peer_client_config(host, port))
}

fn with_timeouts(config: nextgcore_sbi::client::SbiClientConfig) -> SbiClient {
    let config = config
        .with_connect_timeout(Duration::from_secs(NOTIFY_CONNECT_TIMEOUT_SECS))
        .with_request_timeout(Duration::from_secs(NOTIFY_REQUEST_TIMEOUT_SECS));
    SbiClient::new(config)
}

// ─────────────────────────────────────────────────────────────────────────────
// nwafd-07: THRESHOLD evaluation
// ─────────────────────────────────────────────────────────────────────────────

/// TS 29.520 THRESHOLD predicate. Returns `true` when `current` satisfies the
/// crossing condition for `threshold` under `dir`, given the previously observed
/// level `previous` (`None` on the first observation).
///
/// - `ASCENDING`: fires on the rising edge to/above the threshold.
/// - `DESCENDING`: fires on the falling edge to/below the threshold.
/// - `CROSSED`: fires whenever the value moves across the threshold in either
///   direction relative to `previous`.
pub fn threshold_crossed(
    previous: Option<f64>,
    current: f64,
    threshold: f64,
    dir: MatchingDirection,
) -> bool {
    match dir {
        MatchingDirection::Ascending => {
            current >= threshold && previous.is_none_or(|p| p < threshold)
        }
        MatchingDirection::Descending => {
            current <= threshold && previous.is_none_or(|p| p > threshold)
        }
        MatchingDirection::Crossed => match previous {
            Some(p) => (p < threshold) != (current < threshold),
            None => current >= threshold,
        },
    }
}

/// Extract the per-instance scalar levels (0–100) used for THRESHOLD evaluation
/// from a previously-computed per-event `*Infos` array, paired with the instance
/// each came from.
///
/// Only `NF_LOAD` exposes such a scalar today (`nfLoadLevelAverage`); other
/// events yield an empty vector, so a THRESHOLD subscription on them cannot be
/// evaluated and is suppressed.
///
/// Issue #108: this used to return only `infos.first()`, so a subscription
/// watching an NF type with several instances was evaluated against whichever
/// one happened to sort first and the rest could cross a threshold unnoticed.
/// The instance id comes back with the level because the edge-detection state has
/// to be kept per instance — see [`crate::context::NwdafContext::get_event_level`].
fn extract_levels(event: AnalyticsId, infos: &Value) -> Vec<(String, f64)> {
    let Some(arr) = infos.as_array() else {
        return Vec::new();
    };
    match event {
        AnalyticsId::NfLoad => arr
            .iter()
            .filter_map(|info| {
                let level = info.get("nfLoadLevelAverage")?.as_f64()?;
                // An info entry without an instance id cannot have its own
                // edge state; key it by the empty string so it still evaluates
                // rather than being silently dropped.
                let instance = info
                    .get("nfInstanceId")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                Some((instance, level))
            })
            .collect(),
        _ => Vec::new(),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Analytics runner
// ─────────────────────────────────────────────────────────────────────────────

/// Per-event analytics filter (TS 29.520 `EventFilter` /
/// `EventSubscription.nfInstanceIds`/`nfTypes`). Empty vectors = no filter.
#[derive(Debug, Clone, Default)]
pub struct EventInfoFilter {
    /// Restrict to these NF instance IDs (`nfInstanceIds`), when non-empty.
    pub nf_instance_ids: Vec<String>,
    /// Restrict to these NF types (`nfTypes`), when non-empty.
    pub nf_types: Vec<String>,
    /// Restrict to the members of these NF sets (`nfSetIds`), when non-empty.
    pub nf_set_ids: Vec<String>,
    /// Restrict to the NFs that serve one of these slices (`snssais`), when non-empty.
    pub snssais: Vec<SNssai>,
    /// The analytics target period, `None` for the default statistics period.
    pub period: Option<TargetPeriod>,
}

impl EventInfoFilter {
    /// No filtering: report every instance with data.
    pub fn none() -> Self {
        Self::default()
    }

    /// The filter of a subscribed event (TS 29.520 `EventSubscription`).
    pub fn from_event_subscription(e: &EventSubscription, period: Option<TargetPeriod>) -> Self {
        Self {
            nf_instance_ids: e.nf_instance_ids.clone(),
            nf_types: e.nf_types.clone(),
            nf_set_ids: e.nf_set_ids.clone(),
            snssais: e.snssais.clone(),
            period,
        }
    }

    /// Whether an NF instance is designated. The NF instance IDs and the NF set IDs are
    /// two ways to name instances: either is enough (TS 23.288 §6.5.1).
    fn matches(&self, nf_instance_id: &str, nf_type: &str, meta: Option<&NfProfileMeta>) -> bool {
        let named = self.nf_instance_ids.iter().any(|i| i == nf_instance_id);
        let in_set = meta.is_some_and(|m| m.nf_set_ids.iter().any(|s| self.nf_set_ids.contains(s)));
        let not_limited = self.nf_instance_ids.is_empty() && self.nf_set_ids.is_empty();
        (not_limited || named || in_set)
            && (self.nf_types.is_empty() || self.nf_types.iter().any(|t| t == nf_type))
    }

    /// The slices to report an NF instance for: `None` once without a slice filter, else
    /// each slice of the filter that it serves.
    fn slices(&self, meta: Option<&NfProfileMeta>) -> Vec<Option<&SNssai>> {
        if self.snssais.is_empty() {
            return vec![None];
        }
        let serves = |slice: &&SNssai| {
            meta.is_some_and(|m| m.snssais.is_empty() || m.snssais.contains(slice))
        };
        self.snssais.iter().filter(serves).map(Some).collect()
    }
}

/// Compute the per-event `*Infos` **array** for a single analytics event.
///
/// Always an array, whichever surface consumes it: the per-surface member NAME
/// comes from `AnalyticsId::notification_infos_key` / `analytics_data_key`, and
/// the one event whose notify payload is a single object is reshaped by
/// [`notification_payload`] at emission time (issue #172).
///
/// Shared by `Nnwdaf_AnalyticsInfo` (GET → `AnalyticsData`) and the
/// `Nnwdaf_EventsSubscription_Notify` dispatcher so both stay wire-aligned on
/// TS 29.520. Only NF_LOAD has a live analytics path today (linear
/// regression); which events are live is declared by
/// `context::SUPPORTED_EVENTS` (G2-3) and both callers gate on it before
/// emitting anything for an event.
///
/// G2-1: NF_LOAD is computed from **NRF-sourced samples only** (TS 23.288
/// §6.5 Table 6.5.2-1: the NF load data source is the NRF). One
/// `NfLoadLevelInformation` is emitted per NF instance with samples, honoring
/// `filter`. No samples → empty array — never fabricated data. The former
/// hard-coded synthetic self-sample placeholder is gone.
///
/// `filter.period` says whether the values are statistics or a prediction. An
/// instance without a value for that period contributes nothing, exactly like
/// one excluded by `nfInstanceIds`.
///
/// Emission shape per TS 29.520 `NfLoadLevelInformation`: `nfType` and
/// `nfInstanceId` are mandatory; `nfStatus` is present when the NRF gave a
/// status, as the share of time per status (#2889); `confidence` is present for a prediction only. `nfCpuUsage`,
/// `nfMemoryUsage` and `nfStorageUsage` are left out, as this NWDAF has no source
/// for them (#2888).
pub fn compute_event_infos(
    engine: &AnalyticsEngine,
    event: AnalyticsId,
    filter: &EventInfoFilter,
) -> Value {
    match event {
        AnalyticsId::NfLoad => {
            let now = chrono::Utc::now().timestamp().max(0) as u64;
            let percent = |v: f64| json!((v * 100.0).round().clamp(0.0, 100.0) as u64);
            let mut infos: Vec<Value> = Vec::new();
            for instance_id in engine.nf_instance_ids() {
                let Some(r) = engine.nf_load(&instance_id, filter.period, now) else {
                    continue;
                };
                let meta = engine.nf_meta(&instance_id);
                if !filter.matches(&instance_id, &r.nf_type, meta) {
                    continue;
                }
                let mut obj = Map::new();
                obj.insert("nfType".to_string(), json!(r.nf_type));
                obj.insert("nfInstanceId".to_string(), json!(r.nf_instance_id));
                if let Some(shares) = engine.nf_status_shares(&instance_id, filter.period, now) {
                    let shares: Map<String, Value> = shares
                        .into_iter()
                        .map(|(name, percent)| (name.to_string(), json!(percent)))
                        .collect();
                    obj.insert("nfStatus".to_string(), Value::Object(shares));
                }
                obj.insert("nfLoadLevelAverage".to_string(), percent(r.average));
                obj.insert("nfLoadLevelpeak".to_string(), percent(r.peak));
                if let Some(confidence) = r.confidence {
                    obj.insert("confidence".to_string(), percent(confidence));
                }
                for slice in filter.slices(meta) {
                    let mut obj = obj.clone();
                    if let Some(slice) = slice {
                        obj.insert("snssai".to_string(), slice.to_wire());
                    }
                    infos.push(Value::Object(obj));
                }
            }
            Value::Array(infos)
        }
        // G2-3: events without a live collector never reach an emitted
        // surface — the AnalyticsInfo GET answers 204 before computing and the
        // dispatcher skips them (declared failed via failEventReports at
        // subscription time). This defensive arm only makes the honest
        // "no data exists" outcome explicit for any future caller.
        _ => Value::Array(Vec::new()),
    }
}

/// Shape the computed per-event `*Infos` array for the `EventNotification`
/// surface (issue #172).
///
/// Almost every payload member of `EventNotification` is a `minItems: 1` array
/// and the computed value is emitted unchanged. `SLICE_LOAD_LEVEL` is the sole
/// exception: its member `sliceLoadLevelInfo` is a bare
/// `SliceLoadLevelInformation` object
/// (`TS29520_Nnwdaf_EventsSubscription.yaml:835-836`), so the first computed
/// entry is unwrapped. Returns `None` when there is nothing to emit, which the
/// caller turns into "do not report this event" — the same fail-closed rule the
/// empty-array check above applies.
fn notification_payload(event: AnalyticsId, infos: Value) -> Option<Value> {
    if !event.notification_payload_is_single_object() {
        return Some(infos);
    }
    match infos {
        Value::Array(mut entries) if !entries.is_empty() => Some(entries.swap_remove(0)),
        _ => None,
    }
}

/// What a look at a subscription found.
#[derive(Default)]
struct Look {
    /// `eventNotifications[]`: one `EventNotification` per event to report.
    notifications: Vec<Value>,
    /// The places in `events` of the events reported.
    reported: Vec<usize>,
    /// Levels that crossed nothing: seen, whatever becomes of the report.
    quiet: Vec<SeenLevel>,
    /// Levels of the events reported: seen once the consumer took the report.
    told: Vec<SeenLevel>,
}

/// Compute the events of `sub` that are due at `now`.
///
/// An event without data is not reported (G2-1), nor one that this NWDAF has no source
/// for (G2-3): that one was declared failed in the answer to the subscription. For a
/// threshold every reported instance is compared with every threshold (#108).
///
/// With `immediate` every event with data is reported, due and crossed or not (#2884).
fn look_at(
    ctx: &NwdafContext,
    engine: &AnalyticsEngine,
    sub: &AnalyticsSubscription,
    now: u64,
    immediate: bool,
) -> Look {
    let time = chrono::Utc::now();
    let mut look = Look::default();

    for (index, e) in sub.events.iter().enumerate() {
        if !e.event.is_supported() || !(immediate || sub.event_is_due(index, now)) {
            continue;
        }
        // #2885: `offsetPeriod` is relative to this report.
        let period = crate::sbi_handler::reported_period(e, time);
        let filter =
            EventInfoFilter::from_event_subscription(e, period.map(|p| p.for_engine(time)));
        let (start, expiry) = match period {
            Some(p) => (p.start, p.end),
            None => (time, time + chrono::Duration::seconds(3600)),
        };
        let infos = compute_event_infos(engine, e.event, &filter);
        if infos.as_array().is_none_or(|a| a.is_empty()) {
            continue;
        }
        if sub.method_of(e) == Method::Threshold {
            let thresholds = e.load_level_thresholds();
            let direction = e.matching_direction();
            let mut crossed = false;
            let mut levels = Vec::new();
            for (instance, level) in extract_levels(e.event, &infos) {
                let previous = ctx.get_event_level(&sub.subscription_id, e.event, &instance);
                crossed |= thresholds
                    .iter()
                    .any(|th| threshold_crossed(previous, level, *th as f64, direction));
                levels.push((e.event, instance, level));
            }
            if !crossed && !immediate {
                look.quiet.extend(levels);
                continue;
            }
            look.told.extend(levels);
        }
        // Issue #172: the member name AND its shape come from `EventNotification`,
        // not from the AnalyticsInfo `AnalyticsData` schema.
        let Some(payload) = notification_payload(e.event, infos) else {
            continue;
        };
        let mut obj = Map::new();
        obj.insert("event".to_string(), json!(e.event.as_str()));
        obj.insert("start".to_string(), json!(start.to_rfc3339()));
        obj.insert("expiry".to_string(), json!(expiry.to_rfc3339()));
        obj.insert(e.event.notification_infos_key().to_string(), payload);
        look.notifications.push(Value::Object(obj));
        look.reported.push(index);
    }
    look
}

/// #2884: the reports for the answer to a new subscription with `immRep`, and the levels
/// they told. They count as one report of `sub`, which is not stored yet.
pub(crate) fn first_reports(
    ctx: &NwdafContext,
    sub: &mut AnalyticsSubscription,
) -> (Vec<Value>, Vec<SeenLevel>) {
    let now = unix_now();
    let look = look_at(ctx, &ctx.lock_engine(), sub, now, true);
    if !look.notifications.is_empty() {
        sub.last_notification_time = Some(now);
        sub.reports_sent = 1;
        sub.event_reports = look.reported.iter().map(|i| (*i, now)).collect();
    }
    (look.notifications, look.told)
}

// ─────────────────────────────────────────────────────────────────────────────
// Notify body builder (pure, testable without network)
// ─────────────────────────────────────────────────────────────────────────────

/// Build one `NnwdafEventsSubscriptionNotification` object.
///
/// This is a single element of the callback body, **not** the body itself — see
/// [`build_notify_callback_body`], which wraps it in the array TS 29.520
/// requires.
/// ```json
/// {
///   "subscriptionId": "...",
///   "notifCorrId":    "...",
///   "eventNotifications": [ { "event": "...", "start": "...", "<event>Infos": [...] } ]
/// }
/// ```
pub fn build_notify_body(sub: &AnalyticsSubscription, event_notifications: Vec<Value>) -> Value {
    json!({
        "subscriptionId":     sub.subscription_id,
        "notifCorrId":        sub.notification_correlation_id,
        "eventNotifications": event_notifications,
    })
}

/// Build the termination callback body for a subscription that has stopped
/// reporting (issue #108).
///
/// TS 29.520 `NnwdafEventsSubscriptionNotification` carries `termCause`; before
/// this the NF just stopped appearing in `get_all_active_subscriptions` when its
/// bespoke `expiryTime` passed, so a consumer could not distinguish a deliberate
/// termination from a lost subscription and could not re-subscribe
/// deterministically. Array-shaped like every other callback body.
pub fn build_termination_callback_body(
    sub: &AnalyticsSubscription,
    cause: crate::context::TerminationCause,
) -> Value {
    json!([{
        "subscriptionId": sub.subscription_id,
        "notifCorrId":    sub.notification_correlation_id,
        "termCause":      cause.as_str(),
    }])
}

/// Build the Nnwdaf_EventsSubscription **callback body** (issue #108).
///
/// TS 29.520 §4.2.2.2.2 declares the notify `requestBody` as
/// `type: array, items: NnwdafEventsSubscriptionNotification, minItems: 1`
/// (`TS29520_Nnwdaf_EventsSubscription.yaml:82-90`). This NF POSTed the bare
/// object instead, so a conformant consumer deserialising an array rejected
/// **every** notification the NWDAF emitted — an interop hard stop that made
/// closed-loop automation silently never fire.
///
/// The ML-provision path in [`crate::ml_service::build_ml_model_prov_notif_body`]
/// already wrapped correctly; the two paths disagreeing is what made this easy
/// to miss. Both are now array-shaped, and a test asserts they agree.
pub fn build_notify_callback_body(
    sub: &AnalyticsSubscription,
    event_notifications: Vec<Value>,
) -> Value {
    // minItems: 1 — one subscription's notification per POST, so exactly one
    // element. The array is the contract, not a batching mechanism.
    json!([build_notify_body(sub, event_notifications)])
}

// ─────────────────────────────────────────────────────────────────────────────
// Dispatcher entry point (called by the background task)
// ─────────────────────────────────────────────────────────────────────────────

/// The notifications under way, so that no subscription has two and no consumer more
/// than its share.
#[derive(Default)]
struct InFlight {
    /// Subscription ID to consumer (host and port).
    running: HashMap<String, String>,
    /// The load samples there were when a subscription was last looked at.
    looked: HashMap<String, u64>,
}

/// Sends the reports and termination notices, each subscription in a task of its own.
#[derive(Clone)]
pub(crate) struct Reporter {
    ctx: Arc<RwLock<NwdafContext>>,
    in_flight: Arc<Mutex<InFlight>>,
}

/// Takes a subscription out of [`InFlight`] when its task ends, however it ends.
struct Running(Arc<Mutex<InFlight>>, String);

impl Drop for Running {
    fn drop(&mut self) {
        lock(&self.0).running.remove(&self.1);
    }
}

fn lock(in_flight: &Mutex<InFlight>) -> std::sync::MutexGuard<'_, InFlight> {
    in_flight
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Reporter {
    pub(crate) fn new(ctx: Arc<RwLock<NwdafContext>>) -> Self {
        Self {
            ctx,
            in_flight: Arc::default(),
        }
    }

    /// Start what there is to do now. On a `tick` every subscription is looked at and the
    /// ended ones get their notice, else only those with a period that is over or with a
    /// threshold and a sample since their last look. One that finds no place is looked at
    /// again the next time.
    pub(crate) fn start_due(&self, tick: bool) -> Vec<tokio::task::JoinHandle<()>> {
        let now = unix_now();
        let (mut subs, samples) = match self.ctx.read() {
            Ok(guard) => (guard.get_all_active_subscriptions(), guard.load_samples()),
            Err(e) => {
                log::error!("dispatch_notifications: failed to read context: {e}");
                return Vec::new();
            }
        };
        let mut in_flight = lock(&self.in_flight);
        if tick {
            let held: std::collections::HashSet<&str> =
                subs.iter().map(|s| s.subscription_id.as_str()).collect();
            in_flight.looked.retain(|id, _| held.contains(id.as_str()));
        }
        // Consumers that answer go first.
        subs.sort_by_key(|s| s.backoff.failures());
        let mut started = Vec::new();
        for sub in subs {
            let id = sub.subscription_id.clone();
            if in_flight.running.len() >= MAX_IN_FLIGHT {
                break;
            }
            let new_sample = in_flight.looked.get(&id) != Some(&samples);
            let retry = sub.backoff.failures() > 0;
            let wanted = if sub.termination_cause().is_some() {
                tick
            } else {
                sub.is_due_for_notification()
                    && (tick || new_sample || retry || sub.has_due_period(now))
            };
            if !wanted || in_flight.running.contains_key(&id) {
                continue;
            }
            let consumer = parse_notify_uri(&sub.notification_uri)
                .map(|(host, port, _)| format!("{host}:{port}"))
                .unwrap_or_default();
            let of_consumer = in_flight.running.values().filter(|c| **c == consumer);
            if of_consumer.count() >= MAX_IN_FLIGHT_PER_CONSUMER {
                continue;
            }
            in_flight.looked.insert(id.clone(), samples);
            in_flight.running.insert(id.clone(), consumer);
            let running = Running(self.in_flight.clone(), id);
            let ctx = self.ctx.clone();
            started.push(tokio::spawn(async move {
                let _running = running;
                serve_subscription(&ctx, &sub).await;
            }));
        }
        started
    }
}

/// Send `sub` its termination notice or the report of what is due.
async fn serve_subscription(ctx: &RwLock<NwdafContext>, sub: &AnalyticsSubscription) {
    let id = &sub.subscription_id;
    // Issue #108: a subscription that has hit a stop condition gets a termination
    // notification carrying termCause, then nothing. #2878: once the consumer took it, or
    // did not in TERMINATION_NOTICE_TRIES ticks, the subscription is removed.
    if let Some(cause) = sub.termination_cause() {
        let handled = notify_termination(sub, cause).await;
        if let Ok(guard) = ctx.read() {
            if handled {
                guard.remove_ended_subscription(id);
            } else if guard.note_termination_try(id) >= TERMINATION_NOTICE_TRIES {
                log::warn!(
                    "dispatch: termination notice for sub={id} given up after \
                     {TERMINATION_NOTICE_TRIES} tries"
                );
                guard.remove_ended_subscription(id);
            }
        }
        return;
    }

    // Lock order (nf-context-lock-deadlocks): context read → engine mutex.
    let look = match ctx.read() {
        Ok(guard) => {
            let look = look_at(&guard, &guard.lock_engine(), sub, unix_now(), false);
            guard.note_levels(sub, &look.quiet);
            look
        }
        Err(e) => {
            log::error!("dispatch_notifications: failed to read context: {e}");
            return;
        }
    };
    if look.notifications.is_empty() {
        return;
    }
    let body = build_notify_callback_body(sub, look.notifications);
    let outcome = post_report(sub, &body).await;
    let Ok(guard) = ctx.read() else {
        return;
    };
    match outcome {
        Outcome::Taken => {
            guard.note_levels(sub, &look.told);
            guard.note_delivery(sub, &look.reported, unix_now());
        }
        // #1571: TS 29.500 §6.2.3: terminate it rather than keep notifying until it
        // expires. The removal is persisted, so a restart does not resurrect it.
        Outcome::Gone(status) => {
            if guard.remove_subscription(id).is_some() {
                log::info!(
                    "dispatch: subscription {id} removed: its notificationUri answered {status} \
                     (the consumer no longer holds it, TS 29.500 §6.2.3)"
                );
            }
        }
        Outcome::Failed => {
            if guard.note_failure(sub, unix_now()) && guard.remove_subscription(id).is_some() {
                log::warn!(
                    "dispatch: subscription {id} removed: its consumer took no notification \
                     for {} s",
                    crate::reporting::GIVE_UP_SECS
                );
            }
        }
    }
}

enum Outcome {
    Taken,
    /// The consumer does not know the subscription; the status of its answer.
    Gone(u16),
    Failed,
}

async fn post_report(sub: &AnalyticsSubscription, body: &Value) -> Outcome {
    let uri = nextgcore_sbi::log_redact::redact_last_segment(&sub.notification_uri);
    let id = &sub.subscription_id;
    let to = match CallbackUri::new(&sub.notification_uri) {
        Ok(to) => to,
        Err(why) => {
            log::warn!("dispatch: notificationUri '{uri}' for sub={id} is {why}");
            return Outcome::Failed;
        }
    };
    match callback_client(&to)
        .notify_json(
            nextgcore_sbi::callback::Callback::NNWDAF_EVENTS,
            to.path(),
            body,
        )
        .await
    {
        Ok(resp) if resp.is_success() => {
            log::debug!("dispatch: notification delivered sub={id} uri={uri}");
            Outcome::Taken
        }
        Ok(resp) if notify_says_subscription_gone(&resp) => Outcome::Gone(resp.status),
        Ok(resp) => {
            log::warn!(
                "dispatch: notify POST returned non-success status={} sub={id}",
                resp.status
            );
            Outcome::Failed
        }
        Err(e) => {
            log::warn!("dispatch: notify POST failed sub={id} uri={uri}: {e}");
            Outcome::Failed
        }
    }
}

/// One whole tick, waiting for all it started: the NRF subscription, the reports, the
/// ML-provision callbacks and the state file.
#[cfg(test)]
pub async fn dispatch_notifications(ctx: Arc<RwLock<NwdafContext>>) {
    crate::nrf_collector::maybe_renew_nrf_subscription(&ctx).await;
    for task in Reporter::new(ctx.clone()).start_due(true) {
        task.await.expect("a report task");
    }
    dispatch_ml_prov_notifications(ctx.clone()).await;
    if let Ok(guard) = ctx.read() {
        guard.flush_state_if_dirty();
    }
}

/// Deliver `Nnwdaf_MLModelProvision` callbacks: one per subscription per model
/// version.
///
/// For each subscription not yet notified of the active model version, POST an
/// array of `NwdafMLModelProvNotif` (built by
/// [`crate::ml_service::build_ml_model_prov_notif_body`]) to its `notifUri` and,
/// on success, record that version as delivered. A new version (the predictor
/// changed) makes every subscription pending again, once: TS 23.288 §6.2E.2
/// step 13, "sends new or re-trained ML Model ... by invoking
/// Nnwdaf_MLModelProvision_Notify" (nextgsim#468). With no exportable model
/// nothing is sent, since an `MLEventNotif` must carry a model address.
/// This reuses the same URI parsing + client plumbing as the analytics path.
pub(crate) async fn dispatch_ml_prov_notifications(ctx: Arc<RwLock<NwdafContext>>) {
    dispatch_ml_prov_notifications_as(ctx, crate::role::current()).await;
}

/// [`dispatch_ml_prov_notifications`] for a given role. An AnLF-only NWDAF
/// (nextgsim#468) contains no MTLF, so it notifies nothing, not even
/// subscriptions restored from a snapshot it wrote as `both`: their URLs would
/// 404 on this instance.
pub(crate) async fn dispatch_ml_prov_notifications_as(
    ctx: Arc<RwLock<NwdafContext>>,
    role: crate::role::Role,
) {
    if !role.serves_mtlf() {
        return;
    }
    // nextgsim#482: one sender at a time while an FL server runs, and which FL
    // events are held is read before the active model (`Server::gate`).
    #[cfg(feature = "hfl")]
    let fl = ctx.read().ok().and_then(|guard| guard.fl_server());
    #[cfg(feature = "hfl")]
    let _one_sender = match &fl {
        Some(server) => Some(server.dispatching().await),
        None => None,
    };
    #[cfg(feature = "hfl")]
    let gate = fl.as_ref().map(|server| server.gate());
    // The model URL must resolve back to this NF, and is only emitted when the
    // active predictor is actually exportable (issue #109). Both are read once
    // here, under the same guard as the pending list, rather than per
    // subscription.
    let (pending, base_uri, model) = match ctx.read() {
        Ok(guard) => {
            let Some(model) = guard.current_model_version() else {
                return;
            };
            (
                guard.get_pending_ml_prov_subscriptions(&model.sha256),
                guard.sbi_base_uri(),
                model,
            )
        }
        Err(e) => {
            log::error!("dispatch_ml_prov_notifications: failed to read context: {e}");
            return;
        }
    };

    #[cfg(feature = "hfl")]
    let pending = match (&fl, &gate) {
        (Some(server), Some(gate)) => server.without_held(gate, pending),
        _ => pending,
    };

    for sub in &pending {
        let Some(body) = crate::ml_service::build_ml_model_prov_notif_body(sub, &base_uri, &model)
        else {
            // #1452: a restored subscription for events this MTLF provisions no
            // model for; there is nothing to notify.
            continue;
        };

        let to = match CallbackUri::new(&sub.notif_uri) {
            Ok(to) => to,
            Err(why) => {
                log::warn!(
                    "dispatch: ML-prov notifUri '{}' for sub={} is {why}",
                    nextgcore_sbi::log_redact::redact_last_segment(&sub.notif_uri),
                    sub.subscription_id
                );
                continue;
            }
        };

        let client = callback_client(&to);
        match client
            .notify_json(
                nextgcore_sbi::callback::Callback::NNWDAF_ML_MODEL_PROVISION,
                to.path(),
                &body,
            )
            .await
        {
            Ok(resp) if resp.is_success() => {
                log::info!(
                    "MLModelProvision: model v{} provisioned sha256={} sub={}",
                    model.version,
                    model.sha256,
                    sub.subscription_id
                );
                if let Ok(guard) = ctx.read() {
                    guard.mark_ml_prov_notified(&sub.subscription_id, &model.sha256);
                }
            }
            Ok(resp) if notify_says_subscription_gone(&resp) => {
                // #1474: a restarted AnLF serves a new callback token, so its old
                // subscription's notifUri answers 404 for ever. Retrying it every
                // tick, and keeping one more persisted record per restart, is
                // what TS 29.500 §6.2.3 says not to do.
                let removed = ctx
                    .read()
                    .ok()
                    .and_then(|guard| guard.remove_ml_prov_subscription(&sub.subscription_id));
                if removed.is_some() {
                    log::info!(
                        "MLModelProvision: subscription {} removed: its notifUri answered {} \
                         (the consumer no longer holds it, TS 29.500 §6.2.3)",
                        sub.subscription_id,
                        resp.status
                    );
                }
            }
            Ok(resp) => log::warn!(
                "dispatch: ML-prov notify non-success status={} sub={}",
                resp.status,
                sub.subscription_id
            ),
            Err(e) => log::warn!(
                "dispatch: ML-prov notify POST failed sub={} uri={}: {e}",
                sub.subscription_id,
                nextgcore_sbi::log_redact::redact_last_segment(&sub.notif_uri)
            ),
        }
    }
}

/// Tell the consumer of `sub` that it ended. `false` when the next tick has to try
/// again: no answer, or one that neither takes the notice nor says that the
/// subscription is unknown there.
async fn notify_termination(
    sub: &AnalyticsSubscription,
    cause: crate::context::TerminationCause,
) -> bool {
    let id = &sub.subscription_id;
    let to = match CallbackUri::new(&sub.notification_uri) {
        Ok(to) => to,
        Err(why) => {
            log::warn!(
                "dispatch: notificationUri '{}' for terminating sub={id} is {why}",
                nextgcore_sbi::log_redact::redact_last_segment(&sub.notification_uri)
            );
            return true;
        }
    };
    let body = build_termination_callback_body(sub, cause);
    match callback_client(&to)
        .notify_json(
            nextgcore_sbi::callback::Callback::NNWDAF_EVENTS,
            to.path(),
            &body,
        )
        .await
    {
        Ok(resp) if resp.is_success() => {
            log::info!(
                "dispatch: termination notified sub={id} cause={}",
                cause.as_str()
            );
            true
        }
        Ok(resp) => {
            log::warn!(
                "dispatch: termination notify non-success status={} sub={id}",
                resp.status
            );
            notify_says_subscription_gone(&resp)
        }
        Err(e) => {
            log::warn!("dispatch: termination notify POST failed sub={id}: {e}");
            false
        }
    }
}

/// Whether a Notify answer tells the producer that the consumer no longer holds
/// the subscription, so it is terminated rather than retried (#1474, and #1571
/// for Nnwdaf_EventsSubscription).
///
/// TS 29.500 §6.2.3 (`29500-j70.txt:5942-5962`): a producer "should consider that
/// the subscription is no longer valid and terminate the subscription" on
/// `400 RESOURCE_CONTEXT_NOT_FOUND` or `404 SUBSCRIPTION_NOT_FOUND`, and "should
/// not keep on sending notification requests ... and may consider that the
/// subscription is no longer valid" on a `404` without, or with another,
/// application error. Every 404 is therefore terminal: the target resource, the
/// callback, does not exist (§5.2.7.2, `29500-j70.txt:4596-4597`). Transport
/// errors, 5xx and every other 4xx are retried.
pub(crate) fn notify_says_subscription_gone(resp: &nextgcore_sbi::message::SbiResponse) -> bool {
    match resp.status {
        404 => true,
        400 => resp
            .http
            .content
            .as_deref()
            .and_then(|c| serde_json::from_str::<Value>(c).ok())
            .is_some_and(|b| {
                b.get("cause").and_then(|c| c.as_str()) == Some("RESOURCE_CONTEXT_NOT_FOUND")
            }),
        _ => false,
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Background task spawner
// ─────────────────────────────────────────────────────────────────────────────

/// Spawn the background tokio task that periodically runs analytics and
/// dispatches notifications to all due subscriptions.
///
/// `interval_secs` controls the tick period; pass `DEFAULT_DISPATCH_INTERVAL_SECS`
/// for the standard 30-second default.
pub fn spawn_dispatcher(ctx: Arc<RwLock<NwdafContext>>, interval_secs: u64) {
    let tick = Duration::from_secs(interval_secs.max(1));
    tokio::spawn(async move {
        log::info!(
            "NWDAF notification dispatcher started (interval={}s)",
            interval_secs
        );
        run_dispatcher(ctx, tick, LOOK_EVERY).await;
    });
}

/// Look for due reports every `look_every`. On each `tick` also keep the NRF subscription
/// alive, send the pending ML-provision callbacks, and write the state, none of which
/// waits for a consumer (#2891).
pub(crate) async fn run_dispatcher(
    ctx: Arc<RwLock<NwdafContext>>,
    tick: Duration,
    look_every: Duration,
) {
    let reporter = Reporter::new(ctx.clone());
    let mut last_tick = Instant::now();
    let mut upkeep: Option<tokio::task::JoinHandle<()>> = None;
    loop {
        tokio::time::sleep(look_every.min(tick)).await;
        let is_tick = last_tick.elapsed() >= tick;
        reporter.start_due(is_tick);
        if !is_tick {
            continue;
        }
        last_tick = Instant::now();
        if upkeep.as_ref().is_none_or(|task| task.is_finished()) {
            let ctx = ctx.clone();
            upkeep = Some(tokio::spawn(async move {
                crate::nrf_collector::maybe_renew_nrf_subscription(&ctx).await;
                // nwafd-05: deliver pending Nnwdaf_MLModelProvision callbacks.
                dispatch_ml_prov_notifications(ctx).await;
            }));
        }
        // Issue #66/#192: the bookkeeping of all reports is written ONCE per tick; a
        // no-op when nothing changed, and without a state file. What a report changes
        // after this is written on the next tick, or at the end of the process.
        if let Ok(guard) = ctx.read() {
            guard.flush_state_if_dirty();
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::{AnalyticsId, AnalyticsSubscription, NotificationMethod, NwdafContext};
    use std::sync::{Arc, RwLock};

    // ── helper ──────────────────────────────────────────────────────────────

    /// What `sub` is told now, as if its consumer took it.
    fn build_event_notifications(
        ctx: &NwdafContext,
        engine: &AnalyticsEngine,
        sub: &AnalyticsSubscription,
    ) -> Vec<Value> {
        let look = look_at(ctx, engine, sub, unix_now(), false);
        ctx.note_levels(sub, &look.quiet);
        ctx.note_levels(sub, &look.told);
        look.notifications
    }

    fn make_ctx_with_sub(
        notification_uri: &str,
        repetition_period_secs: Option<u64>,
    ) -> (Arc<RwLock<NwdafContext>>, String) {
        let mut ctx = NwdafContext::new("nwdaf-test".to_string());
        ctx.init(100);

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or(std::time::Duration::ZERO)
            .as_secs();

        let mut sub = AnalyticsSubscription::new(
            "sub-test-001".to_string(),
            AnalyticsId::NfLoad,
            notification_uri.to_string(),
            now + 3600,
        );
        sub.notification_correlation_id = "corr-abc123".to_string();
        sub.repetition_period_secs = repetition_period_secs;

        let sub_id = sub.subscription_id.clone();
        ctx.add_subscription(sub);

        (Arc::new(RwLock::new(ctx)), sub_id)
    }

    // ── T5.3: notify body shape ──────────────────────────────────────────────

    /// Ingest `n` NRF-style load samples (0..=100) for an instance into the
    /// context's shared engine (G2-1: samples only ever come from NRF data).
    /// Each load held for a minute, the last one until now.
    fn ingest_loads(ctx: &NwdafContext, nf_type: &str, instance: &str, loads: &[u8]) {
        let mut engine = ctx.lock_engine();
        for (i, &load) in loads.iter().enumerate() {
            let mut sample = crate::analytics::NfLoadSample::now(
                nf_type,
                instance,
                f64::from(load) / 100.0,
                0.0,
                0,
            );
            sample.timestamp -= 60 * (loads.len() - i) as u64;
            engine.ingest_nf_load(sample);
        }
    }

    /// **The #108 acceptance test.** TS 29.520 §4.2.2.2.2 declares the notify
    /// `requestBody` as `type: array, items: NnwdafEventsSubscriptionNotification,
    /// minItems: 1`. This NF POSTed the bare object, so every conformant consumer
    /// rejected every notification it emitted — closed-loop automation silently
    /// never fired. The callback body must be an array.
    #[test]
    fn test_notify_callback_body_is_an_array() {
        let (ctx_arc, sub_id) = make_ctx_with_sub("http://amf.local:8080/notify", Some(60));
        let ctx = ctx_arc.read().unwrap();
        ingest_loads(&ctx, "AMF", "amf-array-shape", &[30, 32]);
        let sub = ctx.get_subscription(&sub_id).unwrap();

        let engine = ctx.lock_engine();
        let event_notifications = build_event_notifications(&ctx, &engine, &sub);
        drop(engine);
        let body = build_notify_callback_body(&sub, event_notifications);

        let arr = body
            .as_array()
            .expect("the callback body must be a JSON array, not an object");
        assert_eq!(arr.len(), 1, "minItems: 1 — one notification per POST");
        // The element is the object the old code POSTed unwrapped.
        assert_eq!(arr[0]["subscriptionId"].as_str(), Some("sub-test-001"));
        assert!(arr[0]["eventNotifications"].is_array());
    }

    /// The EventsSubscription and ML-provision notification paths must agree on
    /// top-level wire shape. They disagreeing — ML-provision wrapped, events did
    /// not — is what let the events-path defect go unnoticed.
    #[test]
    fn test_both_notification_paths_are_array_shaped() {
        let (ctx_arc, sub_id) = make_ctx_with_sub("http://amf.local:8080/notify", Some(60));
        let ctx = ctx_arc.read().unwrap();
        let sub = ctx.get_subscription(&sub_id).unwrap();
        let events_body = build_notify_callback_body(&sub, Vec::new());

        let ml_sub = crate::context::MlProvSubscription::new(
            "mlsub-shape".to_string(),
            "http://anlf.local/cb".to_string(),
            None,
            vec![AnalyticsId::NfLoad],
        );
        let model = ctx
            .current_model_version()
            .expect("the default predictor is exportable");
        let ml_body =
            crate::ml_service::build_ml_model_prov_notif_body(&ml_sub, "http://x", &model)
                .expect("NF_LOAD is provisioned");

        assert!(events_body.is_array(), "EventsSubscription notify");
        assert!(ml_body.is_array(), "MLModelProvision notify");
        assert_eq!(
            events_body.as_array().map(Vec::len),
            ml_body.as_array().map(Vec::len),
            "both paths deliver exactly one notification per POST"
        );
    }

    /// nwafd-04: the Notify body is an `NnwdafEventsSubscriptionNotification`:
    /// it MUST carry `subscriptionId`, `notifCorrId`, and `eventNotifications[]`
    /// where each entry has `event` and the event-specific `*Infos` **array**
    /// (`nfLoadLevelInfos` for NF_LOAD). The legacy `reportList` /
    /// `notificationCorrelationId` keys MUST be gone.
    ///
    /// G2-1: the reported data comes from ingested NRF-sourced samples — the
    /// old synthetic self-sample is gone, so the test seeds real samples.
    #[test]
    fn test_notify_body_shape() {
        let (ctx_arc, sub_id) = make_ctx_with_sub("http://amf.local:8080/notify", Some(60));
        let ctx = ctx_arc.read().unwrap();
        ingest_loads(&ctx, "AMF", "amf-notify-shape", &[30, 32]);
        let sub = ctx.get_subscription(&sub_id).unwrap();

        let engine = ctx.lock_engine();
        let event_notifications = build_event_notifications(&ctx, &engine, &sub);
        drop(engine);
        let body = build_notify_body(&sub, event_notifications);

        assert_eq!(
            body["notifCorrId"].as_str(),
            Some("corr-abc123"),
            "notifCorrId must be echoed from the subscription"
        );
        assert_eq!(
            body["subscriptionId"].as_str(),
            Some("sub-test-001"),
            "subscriptionId must identify the subscription"
        );
        assert!(
            body.get("reportList").is_none(),
            "legacy reportList key must be gone"
        );
        assert!(
            body.get("notificationCorrelationId").is_none(),
            "legacy notificationCorrelationId key must be gone"
        );

        let notifs = body["eventNotifications"]
            .as_array()
            .expect("eventNotifications must be an array");
        assert_eq!(notifs.len(), 1, "one event → one EventNotification");

        let entry = &notifs[0];
        assert_eq!(entry["event"].as_str(), Some("NF_LOAD"));
        assert!(
            entry["start"].as_str().is_some(),
            "EventNotification must carry a start timestamp"
        );
        let infos = entry["nfLoadLevelInfos"]
            .as_array()
            .expect("NF_LOAD notification must carry an nfLoadLevelInfos array");
        assert!(
            !infos.is_empty(),
            "NF_LOAD nfLoadLevelInfos must have at least one element"
        );
    }

    // ── T5.3: subscription matching ─────────────────────────────────────────

    /// Only subscriptions whose `is_due_for_notification()` returns true should
    /// be selected by the dispatcher.  A freshly-created subscription (no last
    /// notification yet) is always due.
    #[test]
    fn test_subscription_matching_fresh_is_due() {
        let (ctx_arc, sub_id) = make_ctx_with_sub("http://amf.local/notify", Some(60));
        let ctx = ctx_arc.read().unwrap();
        let sub = ctx.get_subscription(&sub_id).unwrap();
        assert!(
            sub.is_due_for_notification(),
            "a fresh subscription must be due immediately"
        );
    }

    // ── T5.3: periodicity guard ─────────────────────────────────────────────

    /// After recording a notification, a subscription with a 60-second period
    /// must NOT be due again immediately.
    #[test]
    fn test_periodicity_guard_suppresses_too_soon() {
        let (ctx_arc, sub_id) = make_ctx_with_sub("http://amf.local/notify", Some(60));

        // Record that a notification was just sent
        {
            let ctx = ctx_arc.read().unwrap();
            ctx.note_delivery(&ctx.get_subscription(&sub_id).unwrap(), &[0], unix_now());
        }

        // Immediately check: must NOT be due (0 seconds < 60 second period)
        let ctx = ctx_arc.read().unwrap();
        let sub = ctx.get_subscription(&sub_id).unwrap();
        assert!(
            !sub.is_due_for_notification(),
            "subscription must NOT be due immediately after a notification"
        );
    }

    /// A one-shot subscription (None period) must be due exactly once.
    #[test]
    fn test_one_shot_due_exactly_once() {
        let (ctx_arc, sub_id) = make_ctx_with_sub("http://amf.local/notify", None);

        {
            let ctx = ctx_arc.read().unwrap();
            let sub = ctx.get_subscription(&sub_id).unwrap();
            assert!(
                sub.is_due_for_notification(),
                "one-shot must be due before first notification"
            );
        }

        // Simulate notification sent
        {
            let ctx = ctx_arc.read().unwrap();
            ctx.note_delivery(&ctx.get_subscription(&sub_id).unwrap(), &[0], unix_now());
        }

        {
            let ctx = ctx_arc.read().unwrap();
            let sub = ctx.get_subscription(&sub_id).unwrap();
            assert!(
                !sub.is_due_for_notification(),
                "one-shot must NOT be due after the first notification"
            );
        }
    }

    // ── URI parser ──────────────────────────────────────────────────────────

    #[test]
    fn test_parse_notify_uri() {
        assert_eq!(
            parse_notify_uri("http://1.2.3.4:8080/notify"),
            Some(("1.2.3.4".to_string(), 8080, "/notify".to_string()))
        );
        assert_eq!(
            parse_notify_uri("http://amf.local/cb"),
            Some(("amf.local".to_string(), 80, "/cb".to_string()))
        );
        assert_eq!(
            parse_notify_uri("https://secure.host"),
            Some(("secure.host".to_string(), 443, "/".to_string()))
        );
        assert_eq!(parse_notify_uri("ftp://host/x"), None);
        assert_eq!(parse_notify_uri("http://:80/x"), None);
        assert_eq!(parse_notify_uri(""), None);
    }

    // ── dispatch_notifications: skips invalid URI ───────────────────────────

    /// When a subscription has an invalid notificationUri, the dispatcher
    /// must log + skip it rather than panic.  We test this by running the
    /// dispatcher against a context whose subscription has a bad URI.
    #[tokio::test]
    async fn test_dispatch_skips_invalid_uri() {
        let (ctx_arc, _sub_id) = make_ctx_with_sub("not-a-valid-uri", Some(60));
        // Should complete without panicking
        dispatch_notifications(ctx_arc).await;
    }

    // ── nwafd-07: THRESHOLD evaluation ───────────────────────────────────────

    /// The pure predicate honours every `matchingDir` and is edge-triggered.
    #[test]
    fn test_threshold_predicate_directions() {
        // ASCENDING: fires only on the rising edge to/above the threshold.
        assert!(!threshold_crossed(
            None,
            30.0,
            80.0,
            MatchingDirection::Ascending
        ));
        assert!(threshold_crossed(
            None,
            90.0,
            80.0,
            MatchingDirection::Ascending
        ));
        // Already above → no re-fire.
        assert!(!threshold_crossed(
            Some(90.0),
            95.0,
            80.0,
            MatchingDirection::Ascending
        ));

        // DESCENDING: fires on the falling edge to/below the threshold.
        assert!(threshold_crossed(
            None,
            30.0,
            80.0,
            MatchingDirection::Descending
        ));
        assert!(!threshold_crossed(
            None,
            90.0,
            80.0,
            MatchingDirection::Descending
        ));

        // CROSSED: fires on a crossing in either direction, not otherwise.
        assert!(threshold_crossed(
            Some(30.0),
            90.0,
            80.0,
            MatchingDirection::Crossed
        ));
        assert!(threshold_crossed(
            Some(90.0),
            30.0,
            80.0,
            MatchingDirection::Crossed
        ));
        assert!(!threshold_crossed(
            Some(85.0),
            95.0,
            80.0,
            MatchingDirection::Crossed
        ));
    }

    /// Issue #108: the termination notification carries `termCause`, in the same
    /// array shape as every other callback body.
    #[test]
    fn test_termination_body_carries_term_cause() {
        let (ctx_arc, sub_id) = make_ctx_with_sub("http://amf.local:8080/notify", Some(60));
        let ctx = ctx_arc.read().unwrap();
        let sub = ctx.get_subscription(&sub_id).unwrap();

        for cause in [
            crate::context::TerminationCause::MonitoringDurationExpiry,
            crate::context::TerminationCause::MaxNumberOfReportsReached,
        ] {
            let body = build_termination_callback_body(&sub, cause);
            let arr = body.as_array().expect("array-shaped like every callback");
            assert_eq!(arr.len(), 1);
            assert_eq!(arr[0]["subscriptionId"].as_str(), Some("sub-test-001"));
            assert_eq!(arr[0]["notifCorrId"].as_str(), Some("corr-abc123"));
            assert_eq!(
                arr[0]["termCause"].as_str(),
                Some(cause.as_str()),
                "the consumer must be told WHY reporting stopped"
            );
            // A termination report is not an event report.
            assert!(arr[0].get("eventNotifications").is_none());
        }
    }

    /// Issue #108: a threshold beyond `nfLoadLvlThds[0]` must still fire. Only
    /// index 0 was evaluated, so every additional configured threshold was inert.
    #[test]
    fn test_every_configured_threshold_is_evaluated() {
        let ctx = NwdafContext::new("nwdaf-test".to_string());
        ingest_loads(&ctx, "AMF", "amf-multi-thr", &[55, 55]);

        let mut e = EventSubscription::periodic(AnalyticsId::NfLoad);
        e.notification_method = Some(NotificationMethod::Threshold);
        e.matching_dir = Some("ASCENDING".to_string());
        // Primary threshold is far above the ingested load 55, so only the
        // SECOND entry can make this fire.
        e.load_level_threshold = Some(90);
        e.extra_load_level_thresholds = vec![40];
        assert_eq!(e.load_level_thresholds(), vec![90, 40]);

        let mut sub = AnalyticsSubscription::new(
            "sub-multi-thr".into(),
            AnalyticsId::NfLoad,
            "http://x/y".into(),
            u64::MAX,
        );
        sub.events = vec![e];
        let engine = ctx.lock_engine();
        assert_eq!(
            build_event_notifications(&ctx, &engine, &sub).len(),
            1,
            "a crossing of nfLoadLvlThds[1] must fire, not just [0]"
        );
    }

    /// Issue #108: with several instances reporting, a crossing on any of them
    /// must fire — `infos.first()` meant only one instance was ever checked —
    /// and their edge state must stay separate.
    #[test]
    fn test_thresholds_are_evaluated_per_instance() {
        let mut ctx = NwdafContext::new("nwdaf-test".to_string());
        ctx.init(1);
        // Two instances of the same NF type: one quiet, one hot.
        ingest_loads(&ctx, "AMF", "amf-quiet", &[10, 10]);
        ingest_loads(&ctx, "AMF", "amf-hot", &[95, 95]);

        let mut e = EventSubscription::periodic(AnalyticsId::NfLoad);
        e.notification_method = Some(NotificationMethod::Threshold);
        e.matching_dir = Some("ASCENDING".to_string());
        e.load_level_threshold = Some(80);

        let mut sub = AnalyticsSubscription::new(
            "sub-per-instance".into(),
            AnalyticsId::NfLoad,
            "http://x/y".into(),
            u64::MAX,
        );
        sub.events = vec![e];
        ctx.add_subscription(sub).unwrap();
        let sub = ctx.get_subscription("sub-per-instance").unwrap();

        let engine = ctx.lock_engine();
        assert_eq!(
            build_event_notifications(&ctx, &engine, &sub).len(),
            1,
            "the hot instance crossing 80 must fire even if another is quiet"
        );
        drop(engine);

        // Both instances' levels were recorded, separately.
        assert_eq!(
            ctx.get_event_level("sub-per-instance", AnalyticsId::NfLoad, "amf-quiet"),
            Some(10.0)
        );
        assert_eq!(
            ctx.get_event_level("sub-per-instance", AnalyticsId::NfLoad, "amf-hot"),
            Some(95.0)
        );

        // ASCENDING is edge-triggered: with both levels now recorded and
        // unchanged, a second evaluation must NOT re-fire.
        let engine = ctx.lock_engine();
        assert!(
            build_event_notifications(&ctx, &engine, &sub).is_empty(),
            "an unchanged level must not re-fire an ASCENDING threshold"
        );
    }

    /// A THRESHOLD event is suppressed below its threshold and emitted at/above
    /// it; a PERIODIC event is unaffected. G2-1: the load level under test is
    /// **ingested** (NRF-sourced samples at load 30), not the former synthetic
    /// self-sample constant.
    #[test]
    fn test_threshold_event_gating_vs_periodic() {
        let ctx = NwdafContext::new("nwdaf-test".to_string());
        ingest_loads(&ctx, "AMF", "amf-thr-01", &[30, 30]);

        let thr_event = |threshold: u64| {
            let mut e = EventSubscription::periodic(AnalyticsId::NfLoad);
            e.notification_method = Some(NotificationMethod::Threshold);
            e.load_level_threshold = Some(threshold);
            e.matching_dir = Some("ASCENDING".to_string());
            e
        };

        // Threshold 80 > ingested load 30 → suppressed (no event reported).
        let mut sub_high = AnalyticsSubscription::new(
            "sub-high".into(),
            AnalyticsId::NfLoad,
            "http://x/y".into(),
            u64::MAX,
        );
        sub_high.events = vec![thr_event(80)];
        let engine = ctx.lock_engine();
        assert!(
            build_event_notifications(&ctx, &engine, &sub_high).is_empty(),
            "THRESHOLD must not fire when ingested load (30) is below threshold 80"
        );

        // Threshold 20 ≤ ingested load 30 → fires (one EventNotification).
        let mut sub_low = AnalyticsSubscription::new(
            "sub-low".into(),
            AnalyticsId::NfLoad,
            "http://x/y".into(),
            u64::MAX,
        );
        sub_low.events = vec![thr_event(20)];
        assert_eq!(
            build_event_notifications(&ctx, &engine, &sub_low).len(),
            1,
            "THRESHOLD must fire when ingested load (30) is at/above threshold 20"
        );

        // PERIODIC (the default from `new`) is unaffected by thresholds.
        let sub_periodic = AnalyticsSubscription::new(
            "sub-per".into(),
            AnalyticsId::NfLoad,
            "http://x/y".into(),
            u64::MAX,
        );
        assert_eq!(
            build_event_notifications(&ctx, &engine, &sub_periodic).len(),
            1,
            "PERIODIC subscription must always report when data exists"
        );
    }

    // ── issue #172: per-surface payload member names and shapes ─────────────

    /// **Issue #172, the shape half.** `SLICE_LOAD_LEVEL`'s `EventNotification`
    /// member is a bare `SliceLoadLevelInformation` object
    /// (`TS29520_Nnwdaf_EventsSubscription.yaml:835-836`), not the `minItems: 1`
    /// array every other payload member is — and not the array its own
    /// `AnalyticsData` counterpart `sliceLoadLevelInfos` is either. So the
    /// computed array is unwrapped for that one event and passed through for the
    /// rest.
    #[test]
    fn test_notification_payload_unwraps_only_slice_load_level() {
        let entry = || json!({ "loadLevelInformation": 42 });
        let two = Value::Array(vec![entry(), json!({ "loadLevelInformation": 7 })]);

        // SLICE_LOAD_LEVEL: a single OBJECT, not an array.
        let shaped = notification_payload(AnalyticsId::SliceLoadLevel, two.clone())
            .expect("non-empty input yields a payload");
        assert!(
            shaped.is_object(),
            "sliceLoadLevelInfo is an object in EventNotification, got {shaped}"
        );
        assert_eq!(shaped, entry(), "the first computed entry is the payload");

        // Every other event keeps the array — including NSI_LOAD_LEVEL, which
        // used to share SLICE_LOAD_LEVEL's member and would otherwise inherit
        // its shape.
        for event in AnalyticsId::ALL {
            if *event == AnalyticsId::SliceLoadLevel {
                continue;
            }
            let shaped = notification_payload(*event, two.clone()).expect("payload");
            assert!(
                shaped.is_array(),
                "{} must stay a minItems:1 array, got {shaped}",
                event.as_str()
            );
            assert_eq!(shaped.as_array().map(Vec::len), Some(2));
        }

        // Nothing to unwrap → no payload, so the caller drops the event rather
        // than emitting `sliceLoadLevelInfo: null`.
        assert!(notification_payload(AnalyticsId::SliceLoadLevel, json!([])).is_none());
        assert!(notification_payload(AnalyticsId::SliceLoadLevel, Value::Null).is_none());
    }

    /// The emitted `EventNotification` keys its payload by the notify-surface
    /// member name, and NF_LOAD's stays the array it has always been — a
    /// regression guard on the #172 accessor split for the one event with a
    /// live collector.
    #[test]
    fn test_event_notification_uses_the_notify_surface_member() {
        let ctx = NwdafContext::new("nwdaf-test".to_string());
        ingest_loads(&ctx, "AMF", "amf-key-surface", &[40, 60]);
        let sub = AnalyticsSubscription::new(
            "sub-key-surface".into(),
            AnalyticsId::NfLoad,
            "http://x/y".into(),
            u64::MAX,
        );

        let engine = ctx.lock_engine();
        let notifications = build_event_notifications(&ctx, &engine, &sub);
        assert_eq!(notifications.len(), 1);
        let notification = &notifications[0];

        assert_eq!(
            AnalyticsId::NfLoad.notification_infos_key(),
            "nfLoadLevelInfos"
        );
        assert!(
            notification["nfLoadLevelInfos"].is_array(),
            "NF_LOAD's notify payload is a minItems:1 array: {notification}"
        );
        // No stray member from the other surface or the pre-#172 spellings.
        for absent in [
            "wlanPerfInfos",
            "smcInfos",
            "sliceLoadLevelInfo",
            "abnormalTraffic",
        ] {
            assert!(
                notification.get(absent).is_none(),
                "{absent} must not appear in an NF_LOAD EventNotification"
            );
        }
    }

    // ── G2-3: supported-events honesty in the dispatcher ────────────────────

    /// G2-3: a subscription covering {NF_LOAD, UE_MOBILITY} (UE_MOBILITY was
    /// declared failed via failEventReports at create time) notifies ONLY
    /// NF_LOAD: no UE_MOBILITY entry, no empty-array `*Infos` entry, ever —
    /// even though NF_LOAD data exists in the same engine.
    #[test]
    fn test_honesty_dispatcher_skips_unsupported_events() {
        let ctx = NwdafContext::new("nwdaf-test".to_string());
        ingest_loads(&ctx, "AMF", "amf-honesty-disp", &[25, 35]);

        let mut sub = AnalyticsSubscription::new(
            "sub-honesty".into(),
            AnalyticsId::NfLoad,
            "http://x/y".into(),
            u64::MAX,
        );
        sub.events = vec![
            EventSubscription::periodic(AnalyticsId::NfLoad),
            EventSubscription::periodic(AnalyticsId::UeMobility),
        ];

        let engine = ctx.lock_engine();
        let notifications = build_event_notifications(&ctx, &engine, &sub);

        assert_eq!(
            notifications.len(),
            1,
            "only the supported event may be notified"
        );
        assert_eq!(
            notifications[0]["event"].as_str(),
            Some("NF_LOAD"),
            "the single EventNotification must be NF_LOAD"
        );
        assert!(
            notifications
                .iter()
                .all(|n| n["event"].as_str() != Some("UE_MOBILITY")),
            "the failed-at-subscribe UE_MOBILITY event must never be notified"
        );
        // No entry may carry an empty *Infos array (the old empty-array leak).
        for n in &notifications {
            let obj = n.as_object().expect("EventNotification object");
            for (key, value) in obj {
                if let Some(arr) = value.as_array() {
                    assert!(
                        !arr.is_empty(),
                        "no EventNotification may carry an empty {key} array"
                    );
                }
            }
        }
    }

    // ── G2-1: NRF-sourced NF_LOAD computation ────────────────────────────────

    /// The hard-coded self-sample is gone: with an empty engine, NF_LOAD
    /// computes NO infos, and a PERIODIC subscription reports NOTHING (no
    /// fabricated data, no empty-array entry).
    #[test]
    fn test_no_ingested_data_reports_nothing() {
        let ctx = NwdafContext::new("nwdaf-test".to_string());
        let engine = ctx.lock_engine();

        let infos = compute_event_infos(&engine, AnalyticsId::NfLoad, &EventInfoFilter::none());
        assert_eq!(
            infos.as_array().map(Vec::len),
            Some(0),
            "no samples → empty infos, never a fabricated self-sample"
        );

        let sub = AnalyticsSubscription::new(
            "sub-empty".into(),
            AnalyticsId::NfLoad,
            "http://x/y".into(),
            u64::MAX,
        );
        assert!(
            build_event_notifications(&ctx, &engine, &sub).is_empty(),
            "an event with no data must be suppressed entirely"
        );
    }

    /// One NfLoadLevelInformation per NF instance with samples; the
    /// per-event `nfTypes`/`nfInstanceIds` filters are honored.
    #[test]
    fn test_per_instance_infos_and_filters() {
        let ctx = NwdafContext::new("nwdaf-test".to_string());
        ingest_loads(&ctx, "AMF", "amf-multi-01", &[10, 20]);
        ingest_loads(&ctx, "SMF", "smf-multi-01", &[40, 50]);
        ingest_loads(&ctx, "UPF", "upf-multi-01", &[70, 80]);
        let engine = ctx.lock_engine();

        // Unfiltered: 3 instances → 3 infos (sorted by instance id).
        let infos = compute_event_infos(&engine, AnalyticsId::NfLoad, &EventInfoFilter::none());
        let arr = infos.as_array().expect("array");
        assert_eq!(arr.len(), 3, "one info per instance with samples");
        assert_eq!(arr[0]["nfInstanceId"].as_str(), Some("amf-multi-01"));
        assert_eq!(arr[0]["nfLoadLevelAverage"].as_u64(), Some(15));
        assert_eq!(arr[0]["nfLoadLevelpeak"].as_u64(), Some(20));

        // nfTypes filter.
        let by_type = compute_event_infos(
            &engine,
            AnalyticsId::NfLoad,
            &EventInfoFilter {
                nf_instance_ids: Vec::new(),
                nf_types: vec!["SMF".to_string()],
                ..Default::default()
            },
        );
        let arr = by_type.as_array().expect("array");
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["nfType"].as_str(), Some("SMF"));

        // nfInstanceIds filter.
        let by_id = compute_event_infos(
            &engine,
            AnalyticsId::NfLoad,
            &EventInfoFilter {
                nf_instance_ids: vec!["upf-multi-01".to_string()],
                nf_types: Vec::new(),
                ..Default::default()
            },
        );
        let arr = by_id.as_array().expect("array");
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["nfInstanceId"].as_str(), Some("upf-multi-01"));

        // Non-matching filter → empty.
        let none = compute_event_infos(
            &engine,
            AnalyticsId::NfLoad,
            &EventInfoFilter {
                nf_instance_ids: vec!["nope".to_string()],
                nf_types: Vec::new(),
                ..Default::default()
            },
        );
        assert_eq!(none.as_array().map(Vec::len), Some(0));
    }

    /// #26, #2886: the values of a prediction on the wire are those of the active
    /// model; statistics have no `confidence`.
    #[test]
    fn a_prediction_on_the_wire_is_the_output_of_the_model() {
        struct FixedModel;
        impl crate::ml_service::InferenceModel for FixedModel {
            fn model_id(&self) -> &str {
                "fixed-test"
            }
            fn predict_series(&self, _series: &[f64]) -> Option<(f64, f64)> {
                Some((0.87, 0.42))
            }
        }
        let ctx = NwdafContext::new("nwdaf-test".to_string());
        ingest_loads(&ctx, "AMF", "amf-fixed-01", &[10, 20, 30]);
        let mut engine = ctx.lock_engine();
        engine.set_predictor(Box::new(FixedModel));
        let now = chrono::Utc::now().timestamp() as u64;
        let future = crate::analytics::ObservationWindow::new(now + 60, now + 120);
        let filter = EventInfoFilter {
            period: Some(TargetPeriod::Prediction(future)),
            ..Default::default()
        };
        let infos = compute_event_infos(&engine, AnalyticsId::NfLoad, &filter);
        assert_eq!(infos[0]["nfInstanceId"], "amf-fixed-01");
        assert_eq!(infos[0]["nfLoadLevelAverage"], 87);
        assert_eq!(infos[0]["nfLoadLevelpeak"], 87);
        assert_eq!(infos[0]["confidence"], 42);

        let infos = compute_event_infos(&engine, AnalyticsId::NfLoad, &EventInfoFilter::none());
        assert_eq!(infos[0]["nfLoadLevelAverage"], 20);
        assert!(infos[0].get("confidence").is_none());
    }

    /// The TS 29.520 shape of the statistics: `nfStatus` is the object form
    /// sourced from the cached NRF profile, and there is no attribute for a value
    /// that is not measured (#2888).
    #[test]
    fn test_nf_load_info_spec_shape() {
        use crate::analytics::NfProfileMeta;

        let ctx = NwdafContext::new("nwdaf-test".to_string());
        ingest_loads(&ctx, "AMF", "amf-shape-01", &[10, 20, 30]);
        {
            let mut engine = ctx.lock_engine();
            engine.upsert_nf_meta(
                "amf-shape-01",
                NfProfileMeta {
                    nf_type: "AMF".to_string(),
                    nf_status: "REGISTERED".to_string(),
                    last_load: Some(30),
                    ..Default::default()
                },
            );
        }
        let engine = ctx.lock_engine();
        let infos = compute_event_infos(&engine, AnalyticsId::NfLoad, &EventInfoFilter::none());
        let info = &infos.as_array().expect("array")[0];

        for absent in [
            "confidence",
            "predictedLoad",
            "nfCpuUsage",
            "nfMemoryUsage",
            "nfStorageUsage",
        ] {
            assert!(info.get(absent).is_none(), "{absent} must not be sent");
        }

        // nfStatus: TS 29.520 object form from the cached NRF profile.
        assert_eq!(
            info["nfStatus"]["statusRegistered"].as_u64(),
            Some(100),
            "nfStatus must be the object form sourced from the NRF profile"
        );
        assert!(
            !info["nfStatus"].is_string(),
            "nfStatus must never be a bare string literal"
        );

        // Mandatory IEs per the yaml allOf.
        assert!(info["nfType"].is_string());
        assert!(info["nfInstanceId"].is_string());
    }

    /// An instance whose cached NRF status is SUSPENDED reports
    /// `statusUnregistered`, and NF_DEREGISTERED removal drops its data.
    #[test]
    fn test_nf_status_object_and_removal() {
        use crate::analytics::NfProfileMeta;

        let ctx = NwdafContext::new("nwdaf-test".to_string());
        ingest_loads(&ctx, "SMF", "smf-status-01", &[42]);
        {
            let mut engine = ctx.lock_engine();
            engine.upsert_nf_meta(
                "smf-status-01",
                NfProfileMeta {
                    nf_type: "SMF".to_string(),
                    nf_status: "SUSPENDED".to_string(),
                    last_load: Some(42),
                    ..Default::default()
                },
            );
        }
        {
            let engine = ctx.lock_engine();
            let infos = compute_event_infos(&engine, AnalyticsId::NfLoad, &EventInfoFilter::none());
            let info = &infos.as_array().expect("array")[0];
            assert_eq!(info["nfStatus"]["statusUnregistered"].as_u64(), Some(100));
        }

        // NF_DEREGISTERED → all data for the instance is dropped.
        ctx.lock_engine().remove_nf_instance("smf-status-01");
        let engine = ctx.lock_engine();
        let infos = compute_event_infos(&engine, AnalyticsId::NfLoad, &EventInfoFilter::none());
        assert_eq!(
            infos.as_array().map(Vec::len),
            Some(0),
            "a deregistered instance must not be reported"
        );
    }
}

/// nextgsim#468: `Nnwdaf_MLModelProvision_Notify` once per subscription per
/// model version, over real HTTP to a consumer, and the notified URLs serve
/// exactly the notified bytes.
#[cfg(test)]
mod ml_prov_version_tests {
    use super::*;
    use crate::context::{MlProvSubscription, NwdafContext};
    use nextgcore_sbi::message::{SbiRequest, SbiResponse};
    use std::sync::Mutex;

    type Seen = Arc<Mutex<Vec<Value>>>;

    /// A consumer that records every notify body and answers 204.
    async fn consumer() -> (nextgcore_sbi::SbiServer, u16, Seen) {
        let seen: Seen = Arc::new(Mutex::new(Vec::new()));
        let sink = seen.clone();
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = nextgcore_sbi::SbiServer::on_listener(
            nextgcore_sbi::SbiServerConfig::new(addr),
            listener,
        );
        server
            .start(move |req: SbiRequest| {
                let sink = sink.clone();
                async move {
                    nextgcore_sbi::test_support::assert_callback(
                        &req,
                        Some("Nnwdaf_MLModelProvision_myNotification"),
                    );
                    if let Some(v) = req
                        .http
                        .content
                        .as_deref()
                        .and_then(|c| serde_json::from_str::<Value>(c).ok())
                    {
                        sink.lock().unwrap().push(v);
                    }
                    SbiResponse::with_status(204)
                }
            })
            .await
            .expect("consumer starts");
        (server, addr.port(), seen)
    }

    fn mtlf(port: u16, sub_id: &str) -> Arc<RwLock<NwdafContext>> {
        let mut ctx = NwdafContext::new("nwdaf-mtlf-468".to_string());
        ctx.init(16);
        ctx.set_sbi_base_uri("http://10.0.0.5:7777");
        ctx.add_ml_prov_subscription(MlProvSubscription::new(
            sub_id.to_string(),
            format!("http://127.0.0.1:{port}/anlf/ml-notify"),
            None,
            vec![AnalyticsId::NfLoad],
        ))
        .expect("subscription added");
        Arc::new(RwLock::new(ctx))
    }

    fn url_of(body: &Value) -> String {
        body[0]["eventNotifs"][0]["mLFileAddr"]["mLModelUrl"]
            .as_str()
            .expect("mLModelUrl")
            .to_string()
    }

    /// GET a notified URL through the real route handler.
    fn fetch(ctx: &Arc<RwLock<NwdafContext>>, url: &str) -> SbiResponse {
        let path = url.strip_prefix("http://10.0.0.5:7777").expect("own base");
        let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        assert_eq!(parts[..3], ["nnwdaf-mlmodelprovision", "v1", "models"]);
        let guard = ctx.read().unwrap();
        crate::sbi_handler::handle_ml_model_download_with_ctx(&guard, parts[3], parts[4])
    }

    fn a_different_linear_model() -> Box<dyn crate::ml_service::InferenceModel> {
        let bytes = crate::onnx_export::encode_linear_regressor(&[0.1, 0.2, 0.3, 0.4], 0.0);
        Box::new(
            crate::onnx_model::OnnxLinearRegressor::from_bytes(&bytes, "refit").expect("parses"),
        )
    }

    #[tokio::test]
    async fn a_new_model_version_is_notified_once_and_the_old_url_keeps_its_bytes() {
        // #1666: the notification client follows the SBI profile, and this
        // drives it at a loopback plaintext peer, i.e. a dev deployment.
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let (server, port, seen) = consumer().await;
        let ctx = mtlf(port, "mlsub-468-a");

        dispatch_ml_prov_notifications(ctx.clone()).await;
        dispatch_ml_prov_notifications(ctx.clone()).await;
        let bodies = seen.lock().unwrap().clone();
        assert_eq!(bodies.len(), 1, "v1 is notified once, not per tick");
        let v1_url = url_of(&bodies[0]);
        let v1 = fetch(&ctx, &v1_url);
        assert_eq!(v1.status, 200);
        let v1_bytes = v1.http.binary_content.clone().expect("v1 bytes");
        assert_eq!(
            v1_url.rsplit('/').next(),
            Some(crate::model_store::sha256_hex(&v1_bytes).as_str()),
            "the URL names the sha256 of the bytes it serves"
        );

        // The MTLF's model changes (PR 4's refit does exactly this).
        ctx.read()
            .unwrap()
            .lock_engine()
            .set_predictor(a_different_linear_model());
        dispatch_ml_prov_notifications(ctx.clone()).await;
        dispatch_ml_prov_notifications(ctx.clone()).await;
        let bodies = seen.lock().unwrap().clone();
        assert_eq!(bodies.len(), 2, "v2 is notified once more, and only once");
        let v2_url = url_of(&bodies[1]);
        assert_ne!(v1_url, v2_url);
        assert_eq!(bodies[1][0]["subscriptionId"], "mlsub-468-a");

        let v2 = fetch(&ctx, &v2_url);
        assert_eq!(v2.status, 200);
        let v2_bytes = v2.http.binary_content.clone().expect("v2 bytes");
        assert_ne!(v1_bytes, v2_bytes);
        assert_eq!(
            fetch(&ctx, &v1_url).http.binary_content,
            Some(v1_bytes),
            "after v2, the v1 URL still serves v1's bytes"
        );
        let manifest: Value = fetch(&ctx, &format!("{v2_url}.manifest.json"))
            .json_body()
            .expect("v2 manifest");
        assert_eq!(manifest["version"], "2");
        assert_eq!(
            manifest["sha256"],
            crate::model_store::sha256_hex(&v2_bytes)
        );

        server.stop().await.expect("stop");
    }

    /// With no exportable model there is nothing an `MLEventNotif` could carry
    /// (`oneOf [mLFileAddr, mLModelAdrf]`), so nothing is sent.
    #[tokio::test]
    async fn no_exportable_model_sends_no_notification() {
        let (server, port, seen) = consumer().await;
        let ctx = mtlf(port, "mlsub-468-b");
        ctx.read()
            .unwrap()
            .lock_engine()
            .set_predictor(Box::new(crate::ml_service::EwmaModel::default()));
        dispatch_ml_prov_notifications(ctx.clone()).await;
        assert!(seen.lock().unwrap().is_empty());
        assert!(ctx.read().unwrap().current_model_version().is_none());
        server.stop().await.expect("stop");
    }

    /// nextgsim#468: an AnLF-only NWDAF does not notify its (restored)
    /// ML-provision subscriptions; the same context as an MTLF does.
    #[tokio::test]
    async fn an_anlf_role_dispatches_no_ml_provision_notifies() {
        // #1666: the notification client follows the SBI profile, and this
        // drives it at a loopback plaintext peer, i.e. a dev deployment.
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let (server, port, seen) = consumer().await;
        let ctx = mtlf(port, "mlsub-468-role");
        dispatch_ml_prov_notifications_as(ctx.clone(), crate::role::Role::Anlf).await;
        assert!(seen.lock().unwrap().is_empty());
        dispatch_ml_prov_notifications_as(ctx.clone(), crate::role::Role::Mtlf).await;
        assert_eq!(seen.lock().unwrap().len(), 1);
        server.stop().await.expect("stop");
    }

    /// A consumer that answers every Notify with `status` and `body`, counting
    /// the POSTs it receives.
    async fn consumer_answering(
        status: u16,
        body: Option<Value>,
    ) -> (nextgcore_sbi::SbiServer, u16, Arc<Mutex<usize>>) {
        let posts = Arc::new(Mutex::new(0usize));
        let count = posts.clone();
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = nextgcore_sbi::SbiServer::on_listener(
            nextgcore_sbi::SbiServerConfig::new(addr),
            listener,
        );
        server
            .start(move |_req: SbiRequest| {
                let count = count.clone();
                let body = body.clone();
                async move {
                    *count.lock().unwrap() += 1;
                    let resp = SbiResponse::with_status(status);
                    match body {
                        Some(b) => resp.with_json_body(&b).expect("json"),
                        None => resp,
                    }
                }
            })
            .await
            .expect("consumer starts");
        (server, addr.port(), posts)
    }

    /// #1474: a notifUri that answers 404 (a restarted AnLF's old token) or
    /// 400 RESOURCE_CONTEXT_NOT_FOUND ends the subscription after one Notify,
    /// TS 29.500 §6.2.3. The next tick sends nothing to it.
    #[tokio::test]
    async fn a_notify_answered_404_removes_the_ml_provision_subscription() {
        // #1666: the notification client follows the SBI profile, and this
        // drives it at a loopback plaintext peer, i.e. a dev deployment.
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        for (status, body) in [
            (404, None),
            (
                404,
                Some(json!({ "status": 404, "cause": "SUBSCRIPTION_NOT_FOUND" })),
            ),
            (
                400,
                Some(json!({ "status": 400, "cause": "RESOURCE_CONTEXT_NOT_FOUND" })),
            ),
        ] {
            let (server, port, posts) = consumer_answering(status, body.clone()).await;
            let ctx = mtlf(port, "mlsub-1474-gone");
            assert_eq!(ctx.read().unwrap().ml_prov_subscription_count(), 1);

            dispatch_ml_prov_notifications(ctx.clone()).await;
            assert_eq!(*posts.lock().unwrap(), 1, "{status} {body:?}: one Notify");
            {
                let guard = ctx.read().unwrap();
                assert!(
                    guard.get_ml_prov_subscription("mlsub-1474-gone").is_none(),
                    "{status} {body:?}: the subscription is gone"
                );
                assert_eq!(guard.ml_prov_subscription_count(), 0);
            }

            dispatch_ml_prov_notifications(ctx.clone()).await;
            assert_eq!(*posts.lock().unwrap(), 1, "{status} {body:?}: no retry");
            server.stop().await.expect("stop");
        }
    }

    /// #1474: a 5xx or any other 4xx is not "gone": the subscription stays
    /// pending and the next tick notifies it again.
    #[tokio::test]
    async fn a_notify_answered_500_or_another_400_is_retried() {
        // #1666: the notification client follows the SBI profile, and this
        // drives it at a loopback plaintext peer, i.e. a dev deployment.
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        for (status, body) in [
            (500, None),
            (503, None),
            (
                400,
                Some(json!({ "status": 400, "cause": "MANDATORY_IE_MISSING" })),
            ),
        ] {
            let (server, port, posts) = consumer_answering(status, body.clone()).await;
            let ctx = mtlf(port, "mlsub-1474-kept");
            dispatch_ml_prov_notifications(ctx.clone()).await;
            dispatch_ml_prov_notifications(ctx.clone()).await;
            assert_eq!(*posts.lock().unwrap(), 2, "{status} {body:?}: retried");
            {
                let guard = ctx.read().unwrap();
                let active = guard.current_model_version().unwrap();
                let pending = guard.get_pending_ml_prov_subscriptions(&active.sha256);
                assert_eq!(pending.len(), 1, "{status} {body:?}: still pending");
                assert_eq!(pending[0].subscription_id, "mlsub-1474-kept");
            }
            server.stop().await.expect("stop");
        }
    }

    /// A failed delivery leaves the subscription pending for the next tick.
    #[tokio::test]
    async fn a_failed_delivery_is_retried() {
        let down = nextgcore_sbi::test_support::down_port();
        let ctx = mtlf(down.addr().port(), "mlsub-468-c");
        dispatch_ml_prov_notifications(ctx.clone()).await;
        let guard = ctx.read().unwrap();
        let active = guard.current_model_version().unwrap();
        assert_eq!(
            guard
                .get_pending_ml_prov_subscriptions(&active.sha256)
                .len(),
            1
        );
    }

    /// An events subscription whose notificationUri is the test consumer, due
    /// now, with NF_LOAD data to report. With `state`, the context persists to
    /// that file.
    fn events_ctx(
        port: u16,
        sub_id: &str,
        state: Option<&std::path::Path>,
    ) -> Arc<RwLock<NwdafContext>> {
        let mut ctx = NwdafContext::new("nwdaf-1571".to_string());
        ctx.init(16);
        if let Some(path) = state {
            ctx.set_state_file(path.to_path_buf()).expect("state file");
        }
        let mut sub = crate::context::AnalyticsSubscription::new(
            sub_id.to_string(),
            AnalyticsId::NfLoad,
            format!("http://127.0.0.1:{port}/consumer/notify"),
            u64::MAX,
        );
        sub.notification_correlation_id = "corr-1571".to_string();
        // Due on every tick: no wait between the two dispatches below.
        sub.repetition_period_secs = Some(0);
        ctx.add_subscription(sub).expect("subscription added");
        {
            let mut engine = ctx.lock_engine();
            for load in [30.0, 32.0] {
                engine.ingest_nf_load(crate::analytics::NfLoadSample::now(
                    "AMF",
                    "amf-1571",
                    load / 100.0,
                    0.0,
                    0,
                ));
            }
        }
        Arc::new(RwLock::new(ctx))
    }

    /// #1571: an Nnwdaf_EventsSubscription Notify answered 404 (with or without
    /// a ProblemDetails) or 400 RESOURCE_CONTEXT_NOT_FOUND ends the subscription
    /// after one Notify (TS 29.500 §6.2.3), the removal reaches the state file,
    /// and the next tick sends nothing to it.
    #[tokio::test]
    async fn an_events_notify_answered_404_removes_the_subscription() {
        // #1666: the notification client follows the SBI profile, and this
        // drives it at a loopback plaintext peer, i.e. a dev deployment.
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        for (i, (status, body)) in [
            (404, None),
            (
                404,
                Some(json!({ "status": 404, "cause": "SUBSCRIPTION_NOT_FOUND" })),
            ),
            (
                400,
                Some(json!({ "status": 400, "cause": "RESOURCE_CONTEXT_NOT_FOUND" })),
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let path = std::env::temp_dir().join(format!(
                "nextgcore-nwdaf-1571-{}-{i}-{nanos}.json",
                std::process::id()
            ));
            let (server, port, posts) = consumer_answering(status, body.clone()).await;
            let ctx = events_ctx(port, "sub-1571-gone", Some(&path));

            dispatch_notifications(ctx.clone()).await;
            assert_eq!(*posts.lock().unwrap(), 1, "{status} {body:?}: one Notify");
            assert!(
                ctx.read()
                    .unwrap()
                    .get_subscription("sub-1571-gone")
                    .is_none(),
                "{status} {body:?}: the subscription is gone"
            );

            dispatch_notifications(ctx.clone()).await;
            assert_eq!(*posts.lock().unwrap(), 1, "{status} {body:?}: no retry");
            server.stop().await.expect("stop");

            let mut restarted = NwdafContext::new("nwdaf-1571".to_string());
            restarted.init(16);
            restarted.set_state_file(path.clone()).expect("restore");
            assert!(
                restarted.get_subscription("sub-1571-gone").is_none(),
                "{status} {body:?}: a restart does not resurrect it"
            );
            let _ = std::fs::remove_file(&path);
        }
    }

    /// #1571: a 5xx or any other 4xx (429, 403, another 400) is not "gone": the
    /// events subscription stays and is notified again, but not at once (#2891).
    #[tokio::test]
    async fn an_events_notify_answered_5xx_or_another_4xx_is_retried() {
        // #1666: the notification client follows the SBI profile, and this
        // drives it at a loopback plaintext peer, i.e. a dev deployment.
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        for (status, body) in [
            (500, None),
            (503, None),
            (429, None),
            (403, None),
            (
                400,
                Some(json!({ "status": 400, "cause": "MANDATORY_IE_MISSING" })),
            ),
        ] {
            let (server, port, posts) = consumer_answering(status, body.clone()).await;
            let ctx = events_ctx(port, "sub-1571-kept", None);
            dispatch_notifications(ctx.clone()).await;
            dispatch_notifications(ctx.clone()).await;
            assert_eq!(*posts.lock().unwrap(), 1, "{status} {body:?}: it waits");
            {
                let guard = ctx.read().unwrap();
                let sub = guard.get_subscription("sub-1571-kept").unwrap();
                guard.with_revision(&sub, |held| held.backoff.end_wait());
            }
            dispatch_notifications(ctx.clone()).await;
            assert_eq!(*posts.lock().unwrap(), 2, "{status} {body:?}: retried");
            assert!(
                ctx.read()
                    .unwrap()
                    .get_subscription("sub-1571-kept")
                    .is_some(),
                "{status} {body:?}: the subscription is kept"
            );
            server.stop().await.expect("stop");
        }
    }

    /// #1571: a transport error (nothing listening) keeps the events
    /// subscription.
    #[tokio::test]
    async fn an_events_notify_transport_error_keeps_the_subscription() {
        let down = nextgcore_sbi::test_support::down_port();
        let ctx = events_ctx(down.addr().port(), "sub-1571-down", None);
        dispatch_notifications(ctx.clone()).await;
        assert!(ctx
            .read()
            .unwrap()
            .get_subscription("sub-1571-down")
            .is_some());
    }

    /// #2878: a subscription ends with its last report (`maxReportNbr`), its
    /// consumer is told once, and it leaves the store and the state file. So more
    /// of them than the limit can follow each other, a live one stays, and a
    /// restart brings none back.
    #[tokio::test]
    async fn finished_subscriptions_make_room_for_new_ones() {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let path =
            std::env::temp_dir().join(format!("nextgcore-nwdaf-2878-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let (server, port, posts) = consumer_answering(204, None).await;
        let mut ctx = NwdafContext::new("nwdaf-2878".to_string());
        ctx.init(2);
        ctx.set_state_file(path.clone()).expect("state file");
        for load in [30.0, 32.0] {
            ctx.lock_engine()
                .ingest_nf_load(crate::analytics::NfLoadSample::now(
                    "AMF", "amf-1", load, 0.0, 0,
                ));
        }
        let ctx = Arc::new(RwLock::new(ctx));
        let add = |id: String, max: Option<u64>| {
            let mut sub = AnalyticsSubscription::new(
                id,
                AnalyticsId::NfLoad,
                format!("http://127.0.0.1:{port}/n"),
                u64::MAX,
            );
            sub.repetition_period_secs = Some(3600);
            sub.max_report_nbr = max;
            ctx.read().unwrap().add_subscription(sub).is_some()
        };
        let held = |id: &str| ctx.read().unwrap().get_subscription(id).is_some();
        assert!(add("live".into(), None));
        for i in 0..5 {
            let id = format!("sub-{i}");
            assert!(add(id.clone(), Some(1)), "{id} refused");
            assert!(!add("one-more".into(), Some(1)), "two are live");
            dispatch_notifications(ctx.clone()).await;
            assert!(held(&id), "{id}: reported, not told of the end yet");
            dispatch_notifications(ctx.clone()).await;
            assert!(!held(&id), "{id} ended");
        }
        dispatch_notifications(ctx.clone()).await;
        assert_eq!(
            *posts.lock().unwrap(),
            1 + 5 * 2,
            "one report of the live one; a report and a notice of each other"
        );
        assert!(held("live"));
        server.stop().await.expect("stop");

        let mut restarted = NwdafContext::new("nwdaf-2878".to_string());
        restarted.init(2);
        assert_eq!(restarted.set_state_file(path.clone()).expect("restore"), 1);
        assert!(restarted.get_subscription("live").is_some());
        let _ = std::fs::remove_file(&path);
    }

    /// #2878: a termination notice that is not taken is tried on the next ticks,
    /// TERMINATION_NOTICE_TRIES in all, before the subscription goes without it. A
    /// consumer that no longer knows the subscription gets one only.
    #[tokio::test]
    async fn a_termination_notice_is_retried_before_the_subscription_goes() {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        for (status, tries) in [(500, TERMINATION_NOTICE_TRIES), (404, 1)] {
            let (server, port, posts) = consumer_answering(status, None).await;
            let id = "sub-2878";
            let ctx = events_ctx(port, id, None);
            {
                let guard = ctx.read().unwrap();
                let mut sub = guard.get_subscription(id).unwrap();
                sub.expiry = 1;
                assert!(guard.update_subscription(sub));
            }
            for n in 1..=tries {
                assert!(
                    ctx.read().unwrap().get_subscription(id).is_some(),
                    "{status}: held before try {n}"
                );
                dispatch_notifications(ctx.clone()).await;
                assert_eq!(*posts.lock().unwrap(), n as usize, "{status}");
            }
            assert!(ctx.read().unwrap().get_subscription(id).is_none());
            dispatch_notifications(ctx.clone()).await;
            assert_eq!(*posts.lock().unwrap(), tries as usize, "{status}: no more");
            server.stop().await.expect("stop");
        }
    }
}
