//! UE Mobility analytics from AMF location events (nextgsim#466, demo
//! `d441c-amf-mobility`). Cargo feature `amf-mobility`, off by default.
//!
//! TS 23.288 §6.7.2.2 Table 6.7.2.2-1 (`23288-k10.txt:14940-14967`) sources UE
//! Mobility's input, "TA or cells that the UE enters" with a timestamp, from the
//! AMF. This module is that input path and the answer built from it:
//!
//! 1. **Subscribe.** At start-up the NWDAF discovers an AMF at the NRF and sends it
//!    `Namf_EventExposure_Subscribe` for `LOCATION_REPORT`, `anyUE`
//!    (`TS29518_Namf_EventExposure.yaml`), retrying until the AMF answers 201.
//! 2. **Notify.** The AMF POSTs `AmfEventNotification`s to
//!    `/nnwdaf-callback/v1/amf-location-notify/{token}` on the NWDAF's existing SBI
//!    listener. TS 33.501 §13.4.1 says *"The OAuth 2.0 framework does not apply to
//!    the notification operation"* (`33501-k20.txt:14458`), so the AMF sends no
//!    access token; what makes a notify genuine is the per-process random token in
//!    the `eventNotifyUri` this NWDAF gave the AMF, the pattern amfd's own
//!    NF-status and deregistration callbacks use (#940, #753). An unknown token is
//!    404 and ingests nothing. The token is redacted from SBI log lines
//!    (`nextgcore_sbi::log_redact`).
//! 3. **Ingest.** Each `LOCATION_REPORT` with an NR or an E-UTRA cell goes into
//!    [`AnalyticsEngine::ingest_ue_location`](crate::analytics::AnalyticsEngine::ingest_ue_location).
//! 4. **Answer.** `Nnwdaf_AnalyticsInfo` `UE_MOBILITY` builds TS 29.520
//!    `UeMobility` (`TS29520_Nnwdaf_EventsSubscription.yaml:1180-1208`) from the
//!    history ([`ue_mobility_infos`]).
//!
//! # Modes
//!
//! | config                                         | subscribes | UE_MOBILITY       |
//! |------------------------------------------------|------------|-------------------|
//! | demo `d441c-amf-mobility` mode `on`            | yes        | served, advertised |
//! | demo `d441c-amf-mobility` mode `baseline`      | no         | 204, not advertised |
//! | no active demo, `nwdaf.amf_mobility.enabled: true` | yes    | served, advertised |
//! | no active demo, knob absent or false (default) | no         | 204, not advertised |
//!
//! An active demo block supersedes the knob. The decision is made once at start-up
//! ([`resolve`]) and switched by config plus restart only.
//!
//! # Honesty
//!
//! The cell history is whatever the simulator's gNBs report. The prediction is a
//! first-order transition count (`AnalyticsEngine::predict_mobility`), not a
//! learned model, and its `confidence` is the share of observed transitions out of
//! the current cell that went to the predicted one. Only a change of cell is a
//! transition (#2332): the prediction is the most likely different next cell, never
//! "stays in the current cell", and a UE seen in one cell only gets no prediction.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use serde_json::{json, Value};

use crate::analytics::{AnalyticsEngine, ObservationWindow};
use crate::context::NwdafContext;

/// The demo key (nextgsim#458 convention).
pub const DEMO_KEY: &str = "d441c-amf-mobility";
/// Mode: subscribe to the AMF, ingest, serve UE_MOBILITY.
pub const MODE_ON: &str = "on";
/// Mode: no AMF subscription; UE_MOBILITY is 204 and not advertised.
pub const MODE_BASELINE: &str = "baseline";

/// What this binary registers in its demo registry under the `amf-mobility`
/// feature.
pub const DEMO_SPEC: nextgcore_demo::DemoSpec = nextgcore_demo::DemoSpec {
    key: DEMO_KEY,
    modes: &[MODE_ON, MODE_BASELINE],
    requires: &[],
};

/// The callback path segment; the next segment is the token. Listed in
/// `nextgcore_sbi::log_redact::CALLBACK_TOKEN_SEGMENTS` so the token is never
/// logged.
pub const CALLBACK_SEGMENT: &str = "amf-location-notify";

/// `notifyCorrelationId` of the subscription (TS 29.518 `AmfEventSubscription`).
pub const NOTIFY_CORRELATION_ID: &str = "nwdaf-ue-mobility";

/// Whether UE_MOBILITY is served by this process. Set once at start-up by
/// [`install`]; never written by a test (tests use `ServingOnThisThread`).
static SERVING: AtomicBool = AtomicBool::new(false);

/// The callback token of this process's subscription.
static CALLBACK_TOKEN: OnceLock<String> = OnceLock::new();

/// LOCATION_REPORTs ingested, and notifies refused, for `/metrics`.
static INGESTED: AtomicU64 = AtomicU64::new(0);
static REFUSED: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
thread_local! {
    static SERVING_ON_THIS_THREAD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Test-only: serve UE_MOBILITY on the current thread for the guard's lifetime,
/// without touching the process-wide [`SERVING`], so a test that needs it served
/// cannot race one that asserts the 204 (`#[tokio::test]` runs its handlers on
/// the test's own thread).
#[cfg(test)]
pub(crate) struct ServingOnThisThread;

#[cfg(test)]
impl ServingOnThisThread {
    pub(crate) fn new() -> Self {
        SERVING_ON_THIS_THREAD.with(|s| s.set(true));
        Self
    }
}

#[cfg(test)]
impl Drop for ServingOnThisThread {
    fn drop(&mut self) {
        SERVING_ON_THIS_THREAD.with(|s| s.set(false));
    }
}

/// Whether UE_MOBILITY is served: mode `on`, or the knob with no demo active.
pub fn serving() -> bool {
    #[cfg(test)]
    if SERVING_ON_THIS_THREAD.with(|s| s.get()) {
        return true;
    }
    SERVING.load(Ordering::Relaxed)
}

/// The start-up decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Plan {
    /// Neither the demo nor the knob: the default build's behaviour.
    Off,
    /// Subscribe and serve. `demo` = the demo block asked for it (log lines carry
    /// the `[demo:d441c-amf-mobility]` prefix).
    On { demo: bool },
    /// Demo mode `baseline`: the control arm.
    Baseline,
}

impl Plan {
    /// Whether this plan subscribes to the AMF and serves UE_MOBILITY.
    pub fn serves(self) -> bool {
        matches!(self, Plan::On { .. })
    }
}

/// Decide the plan from the active demo mode (`nextgcore_demo::active_mode`) and
/// the `nwdaf.amf_mobility.enabled` knob. An active demo supersedes the knob.
pub fn resolve(demo_mode: Option<&str>, knob: bool) -> Plan {
    match demo_mode {
        Some(MODE_ON) => Plan::On { demo: true },
        Some(_) => Plan::Baseline,
        None if knob => Plan::On { demo: false },
        None => Plan::Off,
    }
}

/// `nwdaf.amf_mobility.enabled` from the config root. Absent means false; a
/// present value that is not a boolean fails start-up.
pub fn knob_from_root(root: &serde_yaml::Value) -> Result<bool, String> {
    match root.get("nwdaf").and_then(|n| n.get("amf_mobility")) {
        None | Some(serde_yaml::Value::Null) => Ok(false),
        Some(section) => match section.get("enabled") {
            None | Some(serde_yaml::Value::Null) => Ok(false),
            Some(serde_yaml::Value::Bool(b)) => Ok(*b),
            Some(other) => Err(format!(
                "nwdaf.amf_mobility.enabled must be a boolean, got {other:?}"
            )),
        },
    }
}

/// `nwdaf.amf_mobility.max_ues` from the config root (#1428): how many SUPIs'
/// mobility histories are held, the least recently reported evicted past it.
/// Absent means [`DEFAULT_MAX_TRACKED_UES`](crate::analytics::DEFAULT_MAX_TRACKED_UES);
/// a present value that is not a positive integer fails start-up.
pub fn max_ues_from_root(root: &serde_yaml::Value) -> Result<usize, String> {
    let value = root
        .get("nwdaf")
        .and_then(|n| n.get("amf_mobility"))
        .and_then(|s| s.get("max_ues"));
    match value {
        None | Some(serde_yaml::Value::Null) => Ok(crate::analytics::DEFAULT_MAX_TRACKED_UES),
        Some(v) => v
            .as_u64()
            .filter(|n| *n >= 1)
            .and_then(|n| usize::try_from(n).ok())
            .ok_or_else(|| {
                format!("nwdaf.amf_mobility.max_ues must be a positive integer, got {v:?}")
            }),
    }
}

/// Record the plan for this process. Call once, before the NRF registration, so
/// the profile advertises UE_MOBILITY exactly when it is served.
pub fn install(plan: Plan) {
    SERVING.store(plan.serves(), Ordering::Relaxed);
    match plan {
        Plan::On { demo } => line(
            demo,
            "ue-mobility: on (subscribing to AMF LOCATION_REPORT; UE_MOBILITY served)",
        ),
        Plan::Baseline => nextgcore_demo::demo_log!(
            info,
            DEMO_KEY,
            "ue-mobility: baseline (no AMF subscription; UE_MOBILITY answers 204)"
        ),
        Plan::Off => {}
    }
}

/// An INFO line, `[demo:<key>]`-prefixed when the demo asked for this.
fn line(demo: bool, msg: &str) {
    if demo {
        nextgcore_demo::demo_log!(info, DEMO_KEY, "{msg}");
    } else {
        log::info!("{msg}");
    }
}

/// The scripts of the demo read which UE a cell is of (#3882). In any other run the log
/// does not name the subscriber (#3878).
fn ingest_line(demo: bool, supi: &str, cell: &str) -> String {
    let ue = if demo {
        supi.to_string()
    } else {
        nextgcore_sbi::log_redact::log_ue(supi)
    };
    format!("ue-mobility ingest supi={ue} cell={cell}")
}

fn demo_active() -> bool {
    nextgcore_demo::active_mode(DEMO_KEY).is_some()
}

/// This process's callback token: 128 random bits, hex.
pub fn callback_token() -> &'static str {
    CALLBACK_TOKEN.get_or_init(|| uuid::Uuid::new_v4().simple().to_string())
}

/// The `eventNotifyUri` this NWDAF subscribes with.
pub fn notify_uri(sbi_base: &str) -> String {
    format!(
        "{}/nnwdaf-callback/v1/{CALLBACK_SEGMENT}/{}",
        sbi_base.trim_end_matches('/'),
        callback_token()
    )
}

/// The TS 29.518 `AmfCreateEventSubscription` body: LOCATION_REPORT for any UE,
/// on TA and cell changes.
pub fn subscription_body(notify_uri: &str, nf_id: &str, expiry: u64) -> Value {
    json!({
        "subscription": {
            // TS 29.518 Table 6.2.6.2.3-1: without a filter the AMF reports TA
            // changes only; UE Mobility needs "cells that the UE enters" too
            // (TS 23.288 Table 6.7.2.2-1), and an intra-TA handover changes only
            // the cell.
            "eventList": [{
                "type": "LOCATION_REPORT",
                "locationFilterList": ["TAI", "CELL_ID"],
            }],
            "eventNotifyUri": notify_uri,
            "notifyCorrelationId": NOTIFY_CORRELATION_ID,
            "nfId": nf_id,
            "anyUE": true,
            // TS 29.518 AmfEventMode: a bounded subscription, renewed by
            // [`maintain_subscription`], so one left behind by a restarted NWDAF
            // (whose token is gone) expires at the AMF instead of being notified
            // forever.
            "options": { "trigger": "CONTINUOUS", "expiry": rfc3339(expiry) },
        }
    })
}

/// A subscription the AMF accepted: its `subscriptionId` and the AMF that holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AmfSubscription {
    pub id: String,
    pub host: String,
    pub port: u16,
}

/// How long a subscription is asked for, and how often it is renewed.
#[derive(Debug, Clone, Copy)]
pub struct Lifetime {
    /// `options.expiry` = now + this.
    pub ttl: Duration,
    /// Renew (PATCH the expiry) this often; well inside `ttl`.
    pub renew_every: Duration,
}

impl Lifetime {
    /// Production: a 10-minute subscription renewed every 2 minutes, so an AMF
    /// that lost it (restart) is re-subscribed within 2 minutes.
    pub const DEFAULT: Lifetime = Lifetime {
        ttl: Duration::from_secs(600),
        renew_every: Duration::from_secs(120),
    };
}

/// The subscription this process currently holds, for `/metrics` and tests.
static CURRENT: std::sync::Mutex<Option<AmfSubscription>> = std::sync::Mutex::new(None);

/// The subscription this process currently holds at the AMF, if any.
pub fn current_subscription() -> Option<AmfSubscription> {
    CURRENT.lock().map(|g| g.clone()).unwrap_or(None)
}

fn set_current(sub: Option<AmfSubscription>) {
    if let Ok(mut g) = CURRENT.lock() {
        *g = sub;
    }
}

/// Why a renewal failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RenewError {
    /// The AMF no longer holds the subscription (404): re-subscribe.
    Gone,
    /// Anything else: retry the renewal.
    Other(String),
}

/// PATCH the subscription's `options/expiry` (TS 29.518 §5.3.2.4, the
/// `AmfUpdateEventSubscriptionItem` array).
pub async fn renew_once(sub: &AmfSubscription, expiry: u64) -> Result<(), RenewError> {
    let mut amf = crate::notification_dispatcher::notify_client(&sub.host, sub.port);
    if let Some(oauth2) = crate::oauth2_client() {
        amf = amf.with_oauth2(oauth2, nextgcore_sbi::types::NfType::Amf);
    }
    let body = json!([{
        "op": "replace",
        "path": "/subscription/options/expiry",
        "value": rfc3339(expiry),
    }]);
    let resp = amf
        .patch_json(&format!("/namf-evts/v1/subscriptions/{}", sub.id), &body)
        .await
        .map_err(|e| RenewError::Other(e.to_string()))?;
    match resp.status {
        200..=299 => Ok(()),
        404 => Err(RenewError::Gone),
        s => Err(RenewError::Other(format!("the AMF answered {s}"))),
    }
}

/// The `namf-evts` endpoint of the first AMF in a TS 29.510 `SearchResult`: the
/// service's first `ipEndPoints` entry, else the instance's first IPv4 address or
/// FQDN on port 80 (the http default the profile's `scheme` implies).
pub fn amf_endpoint_from_search_result(result: &Value) -> Option<(String, u16)> {
    let instances = result.get("nfInstances")?.as_array()?;
    for inst in instances {
        if inst.get("nfType").and_then(Value::as_str) != Some("AMF") {
            continue;
        }
        let service = inst
            .get("nfServices")
            .and_then(Value::as_array)
            .and_then(|s| {
                s.iter()
                    .find(|s| s.get("serviceName").and_then(Value::as_str) == Some("namf-evts"))
            });
        if let Some(host) = nextgcore_sbi::nf_addressing::service_host(inst, service) {
            let port = nextgcore_sbi::nf_addressing::service_port(service).unwrap_or(80);
            return Some((host, port));
        }
    }
    None
}

/// One subscribe attempt: discover the AMF at `nrf_uri`, then POST the
/// subscription. The AMF's `subscriptionId` on success.
pub async fn subscribe_once(
    nrf_uri: &str,
    sbi_base: &str,
    nf_id: &str,
    expiry: u64,
) -> Result<AmfSubscription, String> {
    let body = subscription_body(&notify_uri(sbi_base), nf_id, expiry);
    subscribe_with_body(nrf_uri, &body).await
}

/// Discover an AMF at `nrf_uri`, then POST `body` (an
/// `AmfCreateEventSubscription`) to it. Shared with nextgsim#465's
/// UES_IN_AREA_REPORT subscription.
pub async fn subscribe_with_body(nrf_uri: &str, body: &Value) -> Result<AmfSubscription, String> {
    subscribe_with_body_answer(nrf_uri, body)
        .await
        .map(|(sub, _)| sub)
}

/// [`subscribe_with_body`], also returning the AMF's 201 body, whose
/// `reportList` carries the immediate reports (TS 29.518 §5.3.2.2.2).
pub async fn subscribe_with_body_answer(
    nrf_uri: &str,
    body: &Value,
) -> Result<(AmfSubscription, Value), String> {
    let (_, _, nrf_base) = crate::notification_dispatcher::parse_notify_uri(nrf_uri)
        .ok_or_else(|| format!("invalid NRF URI {nrf_uri:?}"))?;
    let nrf = crate::notification_dispatcher::nrf_client(nrf_uri)
        .ok_or_else(|| format!("invalid NRF URI {nrf_uri:?}"))?;
    let disc = format!(
        "{}/nnrf-disc/v1/nf-instances?target-nf-type=AMF&requester-nf-type=NWDAF\
         &service-names=namf-evts",
        nrf_base.trim_end_matches('/')
    );
    let resp = nrf
        .get(&disc)
        .await
        .map_err(|e| format!("AMF discovery at the NRF failed: {e}"))?;
    if resp.status != 200 {
        return Err(format!("AMF discovery answered {}", resp.status));
    }
    let result: Value = serde_json::from_str(resp.http.content.as_deref().unwrap_or(""))
        .map_err(|e| format!("AMF discovery answer is not JSON: {e}"))?;
    let (host, port) = amf_endpoint_from_search_result(&result)
        .ok_or("the NRF knows no AMF offering namf-evts")?;

    let mut amf = crate::notification_dispatcher::notify_client(&host, port);
    if let Some(oauth2) = crate::oauth2_client() {
        amf = amf.with_oauth2(oauth2, nextgcore_sbi::types::NfType::Amf);
    }
    let resp = amf
        .post_json("/namf-evts/v1/subscriptions", body)
        .await
        .map_err(|e| format!("Namf_EventExposure_Subscribe to {host}:{port} failed: {e}"))?;
    if resp.status != 201 {
        return Err(format!(
            "Namf_EventExposure_Subscribe to {host}:{port} answered {}",
            resp.status
        ));
    }
    let created: Value = serde_json::from_str(resp.http.content.as_deref().unwrap_or(""))
        .map_err(|e| format!("subscription answer is not JSON: {e}"))?;
    let id = created
        .get("subscriptionId")
        .and_then(Value::as_str)
        .ok_or("the 201 carries no subscriptionId")?;
    let sub = AmfSubscription {
        id: id.to_string(),
        host,
        port,
    };
    Ok((sub, created))
}

/// Hold an AMF LOCATION_REPORT subscription for the life of the process:
/// subscribe (retrying 2 s doubling to 30 s), then renew every
/// `lifetime.renew_every`. A renewal answered 404 means the AMF lost it (an AMF
/// restart keeps subscriptions in memory only), so this subscribes again; any
/// other failure is retried at the next renewal, and once the expiry has passed
/// the subscription is treated as lost too.
pub async fn maintain_subscription(
    nrf_uri: String,
    sbi_base: String,
    nf_id: String,
    lifetime: Lifetime,
) {
    loop {
        let mut backoff = Duration::from_secs(2).min(lifetime.renew_every);
        let sub = loop {
            match subscribe_once(
                &nrf_uri,
                &sbi_base,
                &nf_id,
                unix_now() + lifetime.ttl.as_secs(),
            )
            .await
            {
                Ok(sub) => break sub,
                Err(e) => {
                    log::warn!("ue-mobility: AMF LOCATION_REPORT subscription: {e}; retrying");
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                }
            }
        };
        line(
            demo_active(),
            &format!("subscribed to AMF LOCATION_REPORT id={}", sub.id),
        );
        set_current(Some(sub.clone()));
        let mut valid_until = unix_now() + lifetime.ttl.as_secs();
        loop {
            tokio::time::sleep(lifetime.renew_every).await;
            let expiry = unix_now() + lifetime.ttl.as_secs();
            match renew_once(&sub, expiry).await {
                Ok(()) => valid_until = expiry,
                Err(RenewError::Gone) => {
                    log::warn!(
                        "ue-mobility: the AMF no longer holds subscription {}; subscribing again",
                        sub.id
                    );
                    break;
                }
                Err(RenewError::Other(e)) if unix_now() >= valid_until => {
                    log::warn!(
                        "ue-mobility: subscription {} expired unrenewed ({e}); subscribing again",
                        sub.id
                    );
                    break;
                }
                Err(RenewError::Other(e)) => {
                    log::warn!(
                        "ue-mobility: renewing subscription {}: {e}; retrying",
                        sub.id
                    );
                }
            }
        }
        set_current(None);
    }
}

/// [`maintain_subscription`] with [`Lifetime::DEFAULT`], on a background task.
pub fn spawn_subscriber(nrf_uri: String, sbi_base: String, nf_id: String) {
    tokio::spawn(maintain_subscription(
        nrf_uri,
        sbi_base,
        nf_id,
        Lifetime::DEFAULT,
    ));
}

/// One `LOCATION_REPORT` with a cell.
#[derive(Debug, Clone, PartialEq)]
pub struct LocationSample {
    pub supi: String,
    /// The cell in the history ([`cell_of`]).
    pub cell: u64,
    /// The TS 29.571 `UserLocation`.
    pub loc: Value,
    /// Unix seconds.
    pub ts: u64,
}

impl LocationSample {
    /// Put it into the history.
    pub fn ingest(self, engine: &mut AnalyticsEngine) {
        let Self {
            supi,
            cell,
            loc,
            ts,
        } = self;
        let demo = demo_active();
        line(demo, &ingest_line(demo, &supi, &describe(&loc)));
        engine.ingest_ue_location(&supi, cell, loc, ts);
        INGESTED.fetch_add(1, Ordering::Relaxed);
    }
}

/// Set in the history's number of an E-UTRA cell. An NR cell identity has 36 bits and an
/// E-UTRA one 28 (TS 29.571 Table 5.4.2-1), so the two never have the same number (#3667).
const E_UTRA: u64 = 1 << 36;

/// The number of the cell of a `UserLocation` in the history: the NR cell, or else the
/// E-UTRA cell. `None` without a cell, or when its flag says to ignore it.
fn cell_of(loc: &Value) -> Option<u64> {
    let cell = |access: &str, cell: &str, id: &str, ignore: &str, digits: usize| {
        let of = loc.get(access)?;
        let id = of.get(cell)?.get(id)?.as_str()?;
        let is_one = id.len() == digits && id.bytes().all(|b| b.is_ascii_hexdigit());
        if !is_one || of.get(ignore) == Some(&json!(true)) {
            return None;
        }
        u64::from_str_radix(id, 16).ok()
    };
    let nr = cell("nrLocation", "ncgi", "nrCellId", "ignoreNcgi", 9);
    nr.or_else(|| {
        let e_utra = cell("eutraLocation", "ecgi", "eutraCellId", "ignoreEcgi", 7);
        e_utra.map(|id| id | E_UTRA)
    })
}

/// The `LOCATION_REPORT`s of an `AmfEventNotification` that carry a SUPI and an
/// NR or an E-UTRA cell. Other report types and reports without such a cell are
/// skipped: the history is keyed by cell.
pub fn location_samples(notification: &Value, now: u64) -> Vec<LocationSample> {
    let Some(reports) = notification.get("reportList").and_then(Value::as_array) else {
        return Vec::new();
    };
    reports
        .iter()
        .filter(|r| r.get("type").and_then(Value::as_str) == Some("LOCATION_REPORT"))
        .filter_map(|r| {
            let supi = r.get("supi").and_then(Value::as_str)?;
            let loc = r.get("location")?;
            let cell = cell_of(loc)?;
            let ts = r
                .get("timeStamp")
                .and_then(Value::as_str)
                .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
                .and_then(|t| u64::try_from(t.timestamp()).ok())
                .unwrap_or(now);
            Some(LocationSample {
                supi: supi.to_string(),
                cell,
                loc: loc.clone(),
                ts,
            })
        })
        .collect()
}

/// `PLMN-<cell> tac=<tac>` of a `UserLocation`, for the ingest log line. An E-UTRA cell has 7
/// digits, an NR cell 9.
fn describe(loc: &Value) -> String {
    let is_nr = cell_of(loc).is_some_and(|cell| cell & E_UTRA == 0);
    let (of, cell) = match is_nr {
        true => (&loc["nrLocation"], &loc["nrLocation"]["ncgi"]),
        false => (&loc["eutraLocation"], &loc["eutraLocation"]["ecgi"]),
    };
    let id = if is_nr { "nrCellId" } else { "eutraCellId" };
    let plmn = &cell["plmnId"];
    format!(
        "{}{}-{} tac={}",
        plmn["mcc"].as_str().unwrap_or("?"),
        plmn["mnc"].as_str().unwrap_or("?"),
        cell[id].as_str().unwrap_or("?"),
        of["tai"]["tac"].as_str().unwrap_or("?"),
    )
}

/// Whether `token` is this process's subscription callback token while
/// UE_MOBILITY is served: the check both the handler and the server's OAuth2
/// callback exemption (#1421) apply.
pub fn holds_callback_token(token: &str) -> bool {
    serving()
        && CALLBACK_TOKEN
            .get()
            .is_some_and(|t| token_matches(t, token))
}

/// `POST /nnwdaf-callback/v1/amf-location-notify/{token}`: Namf_EventExposure
/// Notify from the AMF this NWDAF subscribed to.
///
/// - not serving UE_MOBILITY, or a token this process did not hand out: 404,
///   nothing ingested;
/// - a body that is not JSON or has no `reportList`: 400;
/// - otherwise 204, every `LOCATION_REPORT` with a cell ingested, if consent is required
///   ([`crate::user_consent`]) only those of users who agreed.
pub fn handle_location_notify(
    ctx: &Arc<RwLock<NwdafContext>>,
    token: &str,
    request: &SbiRequest,
) -> SbiResponse {
    if !holds_callback_token(token) {
        REFUSED.fetch_add(1, Ordering::Relaxed);
        log::warn!(
            "ue-mobility: location notify on a subscription this NWDAF does not hold; refused"
        );
        return nextgcore_sbi::server::send_not_found(
            "no such AMF event subscription callback",
            Some("RESOURCE_URI_STRUCTURE_NOT_FOUND"),
        );
    }
    let body: Value = match request
        .http
        .content
        .as_deref()
        .map(serde_json::from_str::<Value>)
    {
        Some(Ok(v)) if v.get("reportList").is_some_and(Value::is_array) => v,
        _ => {
            return nextgcore_sbi::server::send_bad_request(
                "an AmfEventNotification with a reportList is required",
                Some("MANDATORY_IE_MISSING"),
            )
        }
    };
    let now = unix_now();
    let samples = location_samples(&body, now);
    let gate = ctx.read().ok().and_then(|guard| guard.consent_gate());
    if let Some(gate) = gate {
        // #2893: only with the consent of the user.
        for sample in samples {
            gate.take(ctx, sample);
        }
    } else if let Ok(guard) = ctx.read() {
        let mut engine = guard.lock_engine();
        for sample in samples {
            sample.ingest(&mut engine);
        }
    }
    SbiResponse::with_status(204)
}

/// Constant-time comparison of the callback token, so its bytes cannot be
/// learned from response timing.
fn token_matches(expected: &str, got: &str) -> bool {
    let (e, g) = (expected.as_bytes(), got.as_bytes());
    e.len() == g.len() && e.iter().zip(g).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn rfc3339(secs: u64) -> String {
    i64::try_from(secs)
        .ok()
        .and_then(|s| chrono::DateTime::from_timestamp(s, 0))
        .unwrap_or_default()
        .to_rfc3339()
}

/// What the consumer asked for, from `ana-req` (TS 29.520 NOTE 7 on
/// `AnalyticsData`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ask {
    /// Statistics: the observed history, optionally restricted to a past window.
    Statistics(Option<ObservationWindow>),
    /// A prediction over a future period `[start, end]` (unix seconds).
    Prediction { start: u64, end: u64 },
}

/// The `LocationInfo.loc` for `cell`: the `UserLocation` the AMF reported, else a
/// bare NCGI (never reached: every ingested cell has a location).
fn loc_of(engine: &AnalyticsEngine, cell: u64) -> Value {
    engine.cell_location(cell).cloned().unwrap_or_else(
        || json!({ "nrLocation": { "ncgi": { "nrCellId": format!("{cell:09X}") } } }),
    )
}

/// The `ueMobs` array for `supis` (TS 29.520 `UeMobility`, one entry per SUPI
/// with data, in request order). Empty when none has data, which the caller
/// answers 204 (or 500 UNAVAILABLE_DATA for a past window).
///
/// - **Statistics.** One aggregated `UeMobility` per UE (`ueLocOrderInd` absent,
///   Table 5.1.6.2.71-1 NOTE 2): `ts` the first observation, `duration` the
///   observed span, `locInfos` every cell in first-visit order. No `ratio` (it
///   *"Shall be present if the analytics result applies for a group of UEs"*,
///   Table 5.1.6.2.11-1) and no `confidence` (for predictions only).
/// - **Prediction.** `ts` the period start, `duration` its length, and one
///   `locInfos` entry, the predicted next cell, with `confidence` = the transition
///   share in percent. No entry when no transition out of the current cell has
///   been observed.
pub fn ue_mobility_infos(engine: &AnalyticsEngine, supis: &[String], ask: Ask) -> Vec<Value> {
    let mut out = Vec::new();
    for supi in supis {
        let Some(history) = engine.ue_cell_history(supi) else {
            continue;
        };
        match ask {
            Ask::Statistics(window) => {
                let samples: Vec<(u64, u64)> = history
                    .iter()
                    .copied()
                    .filter(|(_, ts)| window.is_none_or(|w| w.contains(*ts)))
                    .collect();
                let (Some(first), Some(last)) = (samples.first(), samples.last()) else {
                    continue;
                };
                let mut cells: Vec<u64> = Vec::new();
                for (cell, _) in &samples {
                    if !cells.contains(cell) {
                        cells.push(*cell);
                    }
                }
                let loc_infos: Vec<Value> = cells
                    .iter()
                    .map(|c| json!({ "loc": loc_of(engine, *c) }))
                    .collect();
                out.push(json!({
                    "ts": rfc3339(first.1),
                    "duration": last.1.saturating_sub(first.1),
                    "locInfos": loc_infos,
                }));
            }
            Ask::Prediction { start, end } => {
                let Some(p) = engine.predict_mobility(supi) else {
                    continue;
                };
                let Some(next) = p.predicted_next_cell else {
                    continue;
                };
                let confidence = (p.prediction_probability * 100.0).round().clamp(0.0, 100.0);
                out.push(json!({
                    "ts": rfc3339(start),
                    "duration": end.saturating_sub(start),
                    "locInfos": [{ "loc": loc_of(engine, next), "confidence": confidence as u64 }],
                }));
            }
        }
    }
    out
}

/// This module's `/metrics` families.
pub fn render_metrics(out: &mut String) {
    use std::fmt::Write as _;
    nextgcore_metrics::nf::write_metric(
        out,
        "nwdaf_ue_mobility_serving",
        "gauge",
        "1 when UE_MOBILITY analytics are served from AMF LOCATION_REPORTs (nextgsim#466)",
        u8::from(serving()),
    );
    nextgcore_metrics::nf::write_metric(
        out,
        "nwdaf_ue_mobility_amf_subscribed",
        "gauge",
        "1 while this NWDAF holds an AMF LOCATION_REPORT subscription (nextgsim#466)",
        u8::from(current_subscription().is_some()),
    );
    nextgcore_metrics::nf::write_header(
        out,
        "nwdaf_ue_mobility_location_reports_total",
        "counter",
        "AMF LOCATION_REPORT notifies by outcome: reports ingested, notifies refused",
    );
    let _ = writeln!(
        out,
        "nwdaf_ue_mobility_location_reports_total{{result=\"ingested\"}} {}",
        INGESTED.load(Ordering::Relaxed)
    );
    let _ = writeln!(
        out,
        "nwdaf_ue_mobility_location_reports_total{{result=\"refused\"}} {}",
        REFUSED.load(Ordering::Relaxed)
    );
    // #1428: the bounded history. Lock order: context read → engine mutex.
    if let Ok(guard) = crate::context::nwdaf_self().read() {
        render_history_metrics(out, &guard.lock_engine());
    }
}

/// The #1428 history families for `engine`.
fn render_history_metrics(out: &mut String, engine: &AnalyticsEngine) {
    nextgcore_metrics::nf::write_metric(
        out,
        "nwdaf_ue_mobility_tracked_ues",
        "gauge",
        "SUPIs whose UE mobility history is held (bounded by nwdaf.amf_mobility.max_ues)",
        engine.tracked_ue_count(),
    );
    nextgcore_metrics::nf::write_metric(
        out,
        "nwdaf_ue_mobility_max_tracked_ues",
        "gauge",
        "The nwdaf.amf_mobility.max_ues bound on tracked SUPIs",
        engine.max_tracked_ues(),
    );
    nextgcore_metrics::nf::write_metric(
        out,
        "nwdaf_ue_mobility_tracked_cells",
        "gauge",
        "Cells whose reported UserLocation is held for UE_MOBILITY answers",
        engine.tracked_cell_count(),
    );
    nextgcore_metrics::nf::write_metric(
        out,
        "nwdaf_ue_mobility_evicted_ues_total",
        "counter",
        "SUPIs evicted, least recently reported first, at the nwdaf.amf_mobility.max_ues bound",
        engine.evicted_ue_count(),
    );
}

/// #1428: the `max_ues` knob and the history metrics. Kept out of `tests.rs`,
/// which another open change edits.
#[cfg(test)]
mod bound_tests {
    use super::*;

    fn root(yaml: &str) -> serde_yaml::Value {
        serde_yaml::from_str(yaml).expect("yaml")
    }

    #[test]
    fn max_ues_defaults_and_rejects_a_non_positive_value() {
        assert_eq!(
            max_ues_from_root(&root("nwdaf: {}")),
            Ok(crate::analytics::DEFAULT_MAX_TRACKED_UES)
        );
        assert_eq!(
            max_ues_from_root(&root("nwdaf: {amf_mobility: {enabled: true}}")),
            Ok(crate::analytics::DEFAULT_MAX_TRACKED_UES)
        );
        assert_eq!(
            max_ues_from_root(&root("nwdaf: {amf_mobility: {max_ues: 250}}")),
            Ok(250)
        );
        for bad in ["0", "-1", "lots", "1.5"] {
            let yaml = format!("nwdaf: {{amf_mobility: {{max_ues: {bad}}}}}");
            assert!(max_ues_from_root(&root(&yaml)).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_history_metrics_report_the_bound() {
        let mut engine = AnalyticsEngine::new();
        engine.set_max_tracked_ues(2);
        for supi in ["imsi-1", "imsi-2", "imsi-3"] {
            engine.ingest_ue_location(supi, 1, json!({}), 0);
        }
        let mut out = String::new();
        render_history_metrics(&mut out, &engine);
        for line in [
            "nwdaf_ue_mobility_tracked_ues 2",
            "nwdaf_ue_mobility_max_tracked_ues 2",
            "nwdaf_ue_mobility_tracked_cells 1",
            "nwdaf_ue_mobility_evicted_ues_total 1",
        ] {
            assert!(out.lines().any(|l| l == line), "{line} in:\n{out}");
        }
    }
}

#[cfg(test)]
mod tests;
