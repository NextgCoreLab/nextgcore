//! AMF-detected Nudm_EE events, subscribed at the serving AMF (#1440).
//!
//! TS 23.502 §4.15.3.2.3 step 3a (`23502-k20.txt:29103-29108`): *"If the
//! requested event (e.g. monitoring of Loss of Connectivity) requires AMF
//! assistance, then the UDM sends the Namf_EventExposure_Subscribe to the AMF
//! serving the requested user."* The AMF then notifies the NEF directly (steps
//! 4-6), so the report carries what only the AMF knows, such as the TS 29.518
//! `lossOfConnectReason`, and fires on every trigger the AMF detects (the
//! mobile-reachable timer as well as deregistration), not only the UECM purge.
//!
//! The UDM *"shall additionally provide the notification endpoint of itself"*
//! (`:29115-29119`) so it hears about subscription changes: on an AMF change the
//! new AMF takes the subscription over and reports its new id there
//! (`SUBSCRIPTION_ID_CHANGE`, TS 29.518 §5.2.2.2.3.1).
//!
//! # What this module owns
//!
//! One [`AmfEeLeg`] per Nudm_EE subscription, reconciled against what the
//! subscription asks for (events, callback) and where the UE is served
//! ([`reconcile`]). Reconciles run **after** the triggering operation answered
//! ([`spawn_reconcile`]): at subscribe, at PATCH and at every UECM AMF
//! registration. A consumer's own timeout (nefd's is 3 s) must never be spent
//! waiting on an AMF, and the UECM-derived report covers the gap. Reconciles of
//! one subscription are serialised, so two of them cannot both create a leg.
//!
//! The location and the reachability for data are subscribed the same way (#3023). For the
//! location there is no fallback, so a subscribe that fails is tried again (`retry_later`).
//!
//! The UDM stops raising an AMF-assisted event itself only while the leg is
//! **confirmed** for the subscription as it is now ([`amf_reports`]): made for
//! its current callback, at the serving AMF. Any other state (none yet, a stale
//! AMF, a changed callback, a refused or unreachable AMF) keeps the
//! UECM-derived fallback, so a consumer may hear a loss twice but never not at
//! all.
//!
//! # Scope
//!
//! Only the subscriptions for one UE are forwarded. An `anyUE` one would go to
//! every AMF in the PLMN; it keeps the fallback.

use crate::context::{udm_self, AmfEeLeg, UdmEeSubscription};
use crate::ee_state::set_leg;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::types::NfType;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};

/// Nudm_EE event types the AMF detects, with the Namf_EventExposure
/// `AmfEventType` each is subscribed as (TS 29.518 §6.2.6.3.3).
pub const AMF_ASSISTED_EVENTS: &[(&str, &str)] = &[
    ("LOSS_OF_CONNECTIVITY", "LOSS_OF_CONNECTIVITY"),
    ("LOCATION_REPORTING", "LOCATION_REPORT"),
    ("UE_REACHABILITY_FOR_DATA", "REACHABILITY_REPORT"),
    // Of a UE that has an SMSF. That it gets one is for the UDM to report.
    (crate::notify::REACHABLE_FOR_SMS, "REACHABILITY_REPORT"),
];

/// The base (`scheme://host:port`) of this UDM's own SBI endpoint, for the
/// `subsChangeNotifyUri` it hands the AMF. Set once at startup from the
/// advertised address ([`set_notify_base`]); `None` when nothing reachable is
/// advertised, in which case no change endpoint is offered.
///
/// Test lock: `crate::test_support::CONTEXT_GUARD`, which every test that makes a
/// UECM registration already holds.
static NOTIFY_BASE: RwLock<Option<String>> = RwLock::new(None);

/// One async lock per EE subscription id, so its reconciles, its subscription
/// changes and its release run one at a time (#1449 review: two concurrent
/// reconciles both saw no leg, both subscribed, and one AMF subscription leaked).
/// Entries are dropped on [`release`].
static LEG_LOCKS: Mutex<Option<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> = Mutex::new(None);

/// The bound on one AMF call (subscribe or delete), in milliseconds, so a
/// blackholed AMF cannot hold a subscription's reconciles for the client's
/// 30 s default. A subscribe that times out is treated as refused (fallback).
/// Test lock: `CONTEXT_GUARD`.
pub(crate) static AMF_CALL_TIMEOUT_MS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(5_000);

fn amf_call_timeout() -> std::time::Duration {
    std::time::Duration::from_millis(AMF_CALL_TIMEOUT_MS.load(Ordering::Relaxed))
}

/// Spawned reconciles not yet finished. Tests wait for it to reach zero
/// ([`wait_idle`]) instead of sleeping. Test lock: `CONTEXT_GUARD`.
static IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);

/// Record this UDM's callback base (`None` to clear).
pub fn set_notify_base(base: Option<String>) {
    if let Ok(mut slot) = NOTIFY_BASE.write() {
        *slot = base;
    }
}

pub(crate) fn notify_base() -> Option<String> {
    NOTIFY_BASE.read().ok().and_then(|b| b.clone())
}

fn leg_lock(id: &str) -> Arc<tokio::sync::Mutex<()>> {
    let mut map = LEG_LOCKS.lock().unwrap_or_else(|e| e.into_inner());
    map.get_or_insert_with(HashMap::new)
        .entry(id.to_string())
        .or_default()
        .clone()
}

fn drop_leg_lock(id: &str) {
    let mut map = LEG_LOCKS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(map) = map.as_mut() {
        map.remove(id);
    }
}

/// How many per-subscription locks exist (tests: the map must not grow from
/// wire input, #1449 review 10).
#[cfg(test)]
fn leg_lock_count() -> usize {
    LEG_LOCKS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map_or(0, HashMap::len)
}

/// The stored subscription `id`, if any.
fn find_subscription(id: &str) -> Option<UdmEeSubscription> {
    let ctx = udm_self();
    let guard = ctx.read().ok()?;
    guard.ee_subscription_find_by_id(id)
}

/// Whether `token` is the change token of `id`'s stored leg: the check both
/// the handler and the server's OAuth2 callback exemption (#1421) apply.
pub(crate) fn token_matches(id: &str, token: &str) -> bool {
    find_subscription(id)
        .and_then(|s| s.amf_leg)
        .is_some_and(|l| tokens_equal(&l.change_token, token))
}

/// The path segment of the UDM's subscription-change callback; the capability
/// token follows it, so the shared log redaction hides it.
pub const SUBS_CHANGE_SEGMENT: &str = "ee-amf-subs-change";

/// `/nudm-callback/v1/{eeSubscriptionId}/ee-amf-subs-change/{token}`.
pub fn subs_change_path(ee_subscription_id: &str, token: &str) -> String {
    format!("/nudm-callback/v1/{ee_subscription_id}/{SUBS_CHANGE_SEGMENT}/{token}")
}

/// The `AmfEvent`s `sub` needs the AMF for (TS 29.518 §6.2.6.2.3), one per event type.
///
/// - The location: the AMF reports changes of the TA, with a filter also those of the cell.
/// - The reachability for data, and for SMS, is "UE Reachability for DL Traffic" at the AMF. With
///   `INDIRECT_REPORT` for the data the UDM reports it itself (TS 29.503 Table 6.4.6.3.3-1).
fn amf_events(sub: &UdmEeSubscription) -> Vec<Value> {
    let body: Value = serde_json::from_str(&sub.raw).unwrap_or_default();
    let configurations = |event_type: &str| -> Vec<&Value> {
        let configs = body["monitoringConfigurations"].as_object();
        let of_type = |c: &&Value| c["eventType"] == event_type;
        configs
            .into_iter()
            .flat_map(|c| c.values())
            .filter(of_type)
            .collect()
    };
    let mut events = Vec::new();
    for (ee_type, amf_type) in AMF_ASSISTED_EVENTS {
        let configs = configurations(ee_type);
        // One event at the AMF is for the data and for SMS.
        if configs.is_empty() || events.iter().any(|e: &Value| e["type"] == *amf_type) {
            continue;
        }
        let mut event = json!({ "type": amf_type });
        match *amf_type {
            "LOCATION_REPORT" => {
                let cell = json!("CELL_LEVEL");
                let accuracy = "/locationReportingConfiguration/accuracy";
                if configs.iter().any(|c| c.pointer(accuracy) == Some(&cell)) {
                    event["locationFilterList"] = json!(["TAI", "CELL_ID"]);
                }
            }
            "REACHABILITY_REPORT" => {
                let for_data = configurations(crate::notify::REACHABLE);
                let cfg = |member: &'static str| {
                    for_data
                        .iter()
                        .map(move |c| &c["reachabilityForDataCfg"][member])
                };
                if cfg("reportCfg").any(|v| *v == "INDIRECT_REPORT") {
                    continue;
                }
                event["reachabilityFilter"] = json!("UE_REACHABLE_DL_TRAFFIC");
                if let Some(seconds) = cfg("minInterval").find(|v| v.is_u64()) {
                    event["minInterval"] = seconds.clone();
                }
            }
            _ => {}
        }
        events.push(event);
    }
    events
}

/// Whether `sub` is addressed to one UE by SUPI (TS 23.003 §2.2A: `imsi-` or
/// `nai-`), the only form forwarded.
fn is_supi(ue_identity: &str) -> bool {
    ue_identity.starts_with("imsi-") || ue_identity.starts_with("nai-")
}

/// Whether the serving AMF, not the UDM, reports `ee_event_type` to `sub` now.
///
/// True only while the leg is confirmed for the subscription as it is: made for
/// its current callback and events, at `serving_amf` (the UE's serving AMF, or
/// `None` once the UE is deregistered, when the leg's own confirmed AMF stands).
pub fn amf_reports(
    sub: &UdmEeSubscription,
    ee_event_type: &str,
    serving_amf: Option<&str>,
) -> bool {
    let Some(leg) = &sub.amf_leg else {
        return false;
    };
    let Some(amf_event) = AMF_ASSISTED_EVENTS
        .iter()
        .find(|(ee, _)| *ee == ee_event_type)
        .map(|(_, amf)| *amf)
    else {
        return false;
    };
    let confirmed_at = match (serving_amf, leg.amf_instance_id.as_deref()) {
        (Some(serving), Some(leg_amf)) => serving == leg_amf,
        (None, Some(_)) => true,
        (_, None) => false,
    };
    confirmed_at
        && leg.notify_uri == sub.callback_reference
        && leg.events.iter().any(|e| e["type"] == amf_event)
}

/// `scheme://host:port` of a URI, for comparing which AMF two URIs name.
fn authority(uri: &str) -> Option<&str> {
    let rest = uri
        .strip_prefix("http://")
        .or_else(|| uri.strip_prefix("https://"))?;
    let end = rest.find('/').unwrap_or(rest.len());
    Some(&uri[..uri.len() - rest.len() + end])
}

/// Split an absolute `http(s)://host[:port]/path` into `(host, port, path)`.
fn split_uri(uri: &str) -> Option<(String, u16, String)> {
    let (default_port, rest) = if let Some(r) = uri.strip_prefix("https://") {
        (443u16, r)
    } else {
        (80u16, uri.strip_prefix("http://")?)
    };
    let (auth, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, "/".to_string()),
    };
    if auth.is_empty() {
        return None;
    }
    // `[v6]:port`, `[v6]`, `host:port` or `host`.
    let (host, port) = if let Some(v6) = auth.strip_prefix('[') {
        let (h, tail) = v6.split_once(']')?;
        match tail.strip_prefix(':') {
            Some(p) => (h.to_string(), p.parse().ok()?),
            None if tail.is_empty() => (h.to_string(), default_port),
            None => return None,
        }
    } else {
        match auth.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse().ok()?),
            None => (auth.to_string(), default_port),
        }
    };
    Some((host, port, path))
}

/// The client for an AMF: carries the NRF-issued OAuth2 bearer whenever
/// enforcement is on (TS 33.501 §13.4.1), as every other udmd peer call does
/// (#1449 review: without it the production profile answered 401).
async fn amf_client(host: &str, port: u16) -> Arc<nextgcore_sbi::client::SbiClient> {
    crate::app::peer_client(host, port, NfType::Amf).await
}

/// `scheme://host:port` of the AMF instance `amf_instance_id`'s Namf_EventExposure
/// endpoint: from the NF-instance cache, else by NRF discovery of that instance
/// (TS 29.510 `target-nf-instance-id`). Never "any AMF": a subscription at an AMF
/// that does not serve the UE would never fire.
async fn resolve_amf(amf_instance_id: &str) -> Option<String> {
    let ctx = nextgcore_sbi::context::global_context();
    if ctx.get_nf_instance(amf_instance_id).await.is_none() {
        // Under the same cap as the AMF calls: it runs holding the leg lock
        // (#1449 review 11).
        let discovered = tokio::time::timeout(
            amf_call_timeout(),
            crate::sbi_path::udm_nrf_discover_instance(NfType::Amf, amf_instance_id),
        )
        .await
        .unwrap_or_else(|_| Err("NRF discovery timed out".to_string()));
        if let Err(e) = discovered {
            log::warn!("AMF {amf_instance_id} is not known and could not be discovered: {e}");
            return None;
        }
    }
    let instance = ctx.get_nf_instance(amf_instance_id).await?;
    let service = instance
        .find_service(nextgcore_sbi::types::SbiServiceType::NamfEvts)
        .or_else(|| instance.services.first());
    let host = match service {
        Some(service) => instance.endpoint_for(service.service_type)?.0,
        None => instance.host()?.clone(),
    };
    let port = service.map(|s| s.port).filter(|p| *p != 0).unwrap_or(80);
    let scheme = match service.map(|s| s.scheme) {
        Some(nextgcore_sbi::types::UriScheme::Https) => "https",
        _ => "http",
    };
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host
    };
    Some(format!("{scheme}://{host}:{port}"))
}

/// The Namf_EventExposure_Subscribe body for `sub` (TS 29.518 §6.2.6.2.3
/// `AmfEventSubscription`): the consumer's own callback as `eventNotifyUri`, so
/// the AMF notifies it directly (step 4), and this UDM's change endpoint.
pub(crate) fn subscribe_body(
    sub: &UdmEeSubscription,
    events: &[Value],
    change_token: &str,
) -> Value {
    subscribe_body_at(sub, events, change_token, crate::context::now_unix_secs())
}

/// #2156 (R42 on #2155): how long an AMF leg of a subscription that asked for
/// no expiry is granted at a time. It is renewed before it lapses
/// ([`renew_amf_legs`]), so it lives as long as the subscription, and a UDM
/// restart that loses the leg orphans it at the AMF for at most this long.
pub const UNBOUNDED_LEG_LIFETIME_SECS: u64 = 3600;

/// #2156: renew an AMF leg once its granted expiry is this close.
pub const LEG_RENEW_MARGIN_SECS: u64 = 120;

/// #2156: the expiry an AMF leg of `sub` asks for at `now`: the subscription's
/// own, else [`UNBOUNDED_LEG_LIFETIME_SECS`] ahead.
pub(crate) fn leg_expiry_target(sub: &UdmEeSubscription, now: u64) -> u64 {
    sub.expiry
        .unwrap_or_else(|| now.saturating_add(UNBOUNDED_LEG_LIFETIME_SECS))
}

/// [`subscribe_body`] as of `now`.
pub(crate) fn subscribe_body_at(
    sub: &UdmEeSubscription,
    events: &[Value],
    change_token: &str,
    now: u64,
) -> Value {
    let mut subscription = json!({
        "eventList": events,
        "eventNotifyUri": sub.callback_reference,
        "notifyCorrelationId": sub.id,
        "nfId": nextgcore_sbi::nf_instance_id::nf_instance_id(NfType::Udm).to_string(),
        "supi": sub.supi,
    });
    // #2149 (R42 on #2144): the AMF leg lapses with the Nudm_EE subscription it
    // serves, so a UDM restart between the two cannot orphan it at the AMF
    // (TS 29.518 §6.2.6.2.4 AmfEventMode: `trigger` is mandatory there).
    // #2156: a subscription with no expiry gets a bounded leg too, renewed.
    subscription["options"] = json!({
        "trigger": "CONTINUOUS",
        "expiry": nextgcore_sbi::datetime::epoch_to_rfc3339(leg_expiry_target(sub, now)),
    });
    if let Some(base) = notify_base() {
        subscription["subsChangeNotifyUri"] =
            json!(format!("{base}{}", subs_change_path(&sub.id, change_token)));
        subscription["subsChangeNotifyCorrelationId"] = json!(sub.id);
    }
    let mut body = json!({ "subscription": subscription });
    if sub.restored {
        // TS 29.518 Table 6.2.6.2.12-1: the AMF may have the subscription already.
        body["udrRestartInd"] = true.into();
    }
    body
}

/// #2149: move an AMF leg's expiry to `expiry` (TS 29.518 §6.2.6.2.7
/// AmfUpdateEventOptionItem, `replace /options/expiry`). `false` when the AMF
/// did not take it (no answer, a non-2xx), or when there is no expiry to set:
/// an AmfUpdateEventOptionItem cannot remove one, so the caller subscribes
/// afresh.
async fn amf_refresh_expiry(subscription_uri: &str, expiry: Option<u64>) -> Option<u64> {
    match amf_modify_expiry(subscription_uri, expiry?).await {
        Modify::Granted(granted) => Some(granted),
        Modify::Refused | Modify::Unreachable => None,
    }
}

/// #2182: what an AMF did with a Namf_EventExposure modify of a leg's expiry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Modify {
    /// Taken; the expiry the AMF granted.
    Granted(u64),
    /// Answered, but not taken (404: it no longer holds the leg; another 4xx).
    Refused,
    /// No answer, or a 5xx: the AMF is not working now.
    Unreachable,
}

async fn amf_modify_expiry(subscription_uri: &str, expiry: u64) -> Modify {
    let Some((host, port, path)) = split_uri(subscription_uri) else {
        return Modify::Refused;
    };
    let client = crate::app::uncached_peer_client(&host, port, NfType::Amf).await;
    let patch = json!([{
        "op": "replace",
        "path": "/options/expiry",
        "value": nextgcore_sbi::datetime::epoch_to_rfc3339(expiry),
    }]);
    match tokio::time::timeout(amf_call_timeout(), client.patch_json(&path, &patch)).await {
        // #2156: the AMF's AmfUpdatedEventSubscription names what it granted.
        Ok(Ok(resp)) if resp.is_success() => {
            Modify::Granted(granted_expiry(&resp).unwrap_or(expiry))
        }
        Ok(Ok(resp)) => {
            log::warn!(
                "Namf_EventExposure modify of {subscription_uri}'s expiry returned {}",
                resp.status
            );
            if resp.status >= 500 {
                Modify::Unreachable
            } else {
                Modify::Refused
            }
        }
        Ok(Err(e)) => {
            log::warn!("Namf_EventExposure modify of {subscription_uri} failed: {e}");
            Modify::Unreachable
        }
        Err(_) => {
            log::warn!("Namf_EventExposure modify of {subscription_uri} timed out");
            Modify::Unreachable
        }
    }
}

/// #2156 (R42 on #2155): the expiry an AMF's subscribe or modify answer grants:
/// `subscription.options.expiry` of AmfCreatedEventSubscription /
/// AmfUpdatedEventSubscription (TS 29.518 §6.2.6.2.4, the AMF may shorten it).
fn granted_expiry(resp: &SbiResponse) -> Option<u64> {
    let body: Value = serde_json::from_str(resp.http.content.as_deref()?).ok()?;
    body.pointer("/subscription/options/expiry")
        .or_else(|| body.pointer("/options/expiry"))
        .and_then(Value::as_str)
        .and_then(nextgcore_sbi::datetime::rfc3339_to_epoch)
}

/// POST the subscription to the AMF at `amf_base`; the created resource's
/// absolute URI on 201.
async fn amf_subscribe(amf_base: &str, body: &Value) -> Result<(String, Option<u64>), String> {
    let (host, port, _) = split_uri(amf_base).ok_or("bad AMF URI")?;
    let client = amf_client(&host, port).await;
    let resp = tokio::time::timeout(
        amf_call_timeout(),
        client.post_json("/namf-evts/v1/subscriptions", body),
    )
    .await
    .map_err(|_| format!("Namf_EventExposure_Subscribe to {amf_base} timed out"))?
    .map_err(|e| format!("Namf_EventExposure_Subscribe to {amf_base} failed: {e}"))?;
    if resp.status != 201 {
        return Err(format!(
            "Namf_EventExposure_Subscribe to {amf_base} returned {}",
            resp.status
        ));
    }
    let location = resp
        .http
        .headers
        .get("location")
        .cloned()
        .or_else(|| {
            resp.http
                .content
                .as_deref()
                .and_then(|b| serde_json::from_str::<Value>(b).ok())
                .and_then(|v| v["subscriptionId"].as_str().map(String::from))
                .map(|id| format!("/namf-evts/v1/subscriptions/{id}"))
        })
        .ok_or("201 without a Location or subscriptionId")?;
    let uri = if location.starts_with("http://") || location.starts_with("https://") {
        location
    } else {
        format!("{amf_base}{location}")
    };
    // #2156: and what the AMF granted, which may be shorter than asked.
    Ok((uri, granted_expiry(&resp)))
}

/// DELETE an AMF subscription (TS 29.518 §5.3.2.3). One that fails is parked
/// for the reconciler and retried until the AMF takes it (#1877): it used to be
/// tried once and only logged, so an AMF that was down for a moment kept
/// reporting to the UDM for a subscription nobody holds.
async fn amf_unsubscribe(subscription_uri: &str) {
    if !try_amf_unsubscribe(subscription_uri).await {
        park_unsubscribe(subscription_uri);
    }
}

/// One DELETE of an AMF subscription: whether the AMF answered 2xx, or 404 (it
/// does not hold the subscription, the state wanted). A URI that is not one
/// cannot be retried and counts as done.
async fn try_amf_unsubscribe(subscription_uri: &str) -> bool {
    let Some((host, port, path)) = split_uri(subscription_uri) else {
        return true;
    };
    // The URI can be one the AMF supplied (SUBSCRIPTION_ID_CHANGE), so it does
    // not go through the tokened-client cache (#1659 review m2).
    let client = crate::app::uncached_peer_client(&host, port, NfType::Amf).await;
    match tokio::time::timeout(
        amf_call_timeout(),
        client.send_request(SbiRequest::delete(&path)),
    )
    .await
    {
        Ok(Ok(resp)) => {
            log::info!(
                "Namf_EventExposure_Unsubscribe {subscription_uri}: status={}",
                resp.status
            );
            resp.is_success() || resp.status == 404
        }
        Ok(Err(e)) => {
            log::warn!("Namf_EventExposure_Unsubscribe {subscription_uri} failed: {e}");
            false
        }
        Err(_) => {
            log::warn!("Namf_EventExposure_Unsubscribe {subscription_uri} timed out");
            false
        }
    }
}

// ---- #1877: the reconciler for AMF unsubscribes that failed ----

/// AMF unsubscribes parked before the oldest is abandoned.
pub const MAX_PENDING_UNSUBSCRIBES: usize = 4096;

/// How often a parked AMF unsubscribe is retried.
#[cfg(not(test))]
pub const UNSUBSCRIBE_RECONCILE_PERIOD: std::time::Duration = std::time::Duration::from_secs(30);
#[cfg(test)]
pub const UNSUBSCRIBE_RECONCILE_PERIOD: std::time::Duration = std::time::Duration::from_millis(20);

/// The longest one pass sends for.
#[cfg(not(test))]
const UNSUBSCRIBE_MAX_PASS: std::time::Duration = std::time::Duration::from_secs(30);
#[cfg(test)]
const UNSUBSCRIBE_MAX_PASS: std::time::Duration = std::time::Duration::from_millis(500);

/// How many AMFs one pass sends parked unsubscribes to at once (#1987): each AMF
/// is a lane, so dead AMFs cost a timeout each in parallel, not in turn.
const UNSUBSCRIBE_MAX_LANES: usize = 64;

/// #2029 (the shared #1994 backoff): the first wait before an AMF whose DELETE
/// failed is tried again, doubled after each further failure up to
/// [`UNSUBSCRIBE_BACKOFF_MAX`], and cleared by a delivery. An AMF that is backing
/// off takes no lane slot, so dead AMFs past the first pass do not keep a healthy
/// one waiting for a slot.
pub const UNSUBSCRIBE_BACKOFF_BASE: std::time::Duration = std::time::Duration::from_secs(30);
/// The longest a failing AMF is left alone between attempts.
pub const UNSUBSCRIBE_BACKOFF_MAX: std::time::Duration = std::time::Duration::from_secs(600);

/// Per AMF (URI authority): its backoff. Guarded like [`parked_unsubscribes`].
static UNSUBSCRIBE_BACKOFF: nextgcore_core::backoff::PeerBackoff =
    nextgcore_core::backoff::PeerBackoff::with_clock(
        UNSUBSCRIBE_BACKOFF_BASE,
        UNSUBSCRIBE_BACKOFF_MAX,
        unsubscribe_backoff_now,
    );

/// The time [`UNSUBSCRIBE_BACKOFF`] reads: the runtime's clock.
#[cfg(not(test))]
fn unsubscribe_backoff_now() -> tokio::time::Instant {
    tokio::time::Instant::now()
}

/// #2196: in tests, [`UNSUBSCRIBE_BACKOFF`] reads a clock that moves only when a
/// test calls [`advance_unsubscribe_backoff_clock_for_test`]. The reconciler
/// tests drive real sockets on a multi-thread runtime, which tokio cannot pause,
/// and a wall-clock window lost the race on a loaded host: "the second pass ran
/// inside the backoff window" failed at seed 11 when the time from pass 1's
/// failure to pass 2 outran the 300 ms test base. A backoff now ends only when a
/// test says time has passed.
///
/// **The contract (#2217, R41): manual only, for every udmd test.** An AMF that
/// fails in a test stays backing off however long the test sleeps (udmd's tests
/// cannot pause time: its dev-dependencies do not enable tokio `test-util`). A
/// test that
/// needs the AMF tried again advances this clock past the wait
/// ([`UNSUBSCRIBE_BACKOFF_BASE`] after a first failure, doubled after each
/// further one), or starts clean with `clear_parked_unsubscribes_for_test`,
/// which forgets every backoff. It is not opt-in on purpose: falling back to
/// real time when a test does not opt in would put the wall-clock window back
/// for any test that forgets to, which is the #2196 flake.
///
/// Part of the backoff's state, so guarded like it: by
/// `crate::test_support::CONTEXT_GUARD`.
#[cfg(test)]
static UNSUBSCRIBE_BACKOFF_CLOCK_MS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

#[cfg(test)]
fn unsubscribe_backoff_now() -> tokio::time::Instant {
    static EPOCH: std::sync::OnceLock<tokio::time::Instant> = std::sync::OnceLock::new();
    *EPOCH.get_or_init(tokio::time::Instant::now)
        + std::time::Duration::from_millis(UNSUBSCRIBE_BACKOFF_CLOCK_MS.load(Ordering::SeqCst))
}

/// Move [`UNSUBSCRIBE_BACKOFF`]'s clock on by `by` (tests; hold `CONTEXT_GUARD`).
/// The only thing that moves it: see [`UNSUBSCRIBE_BACKOFF_CLOCK_MS`].
#[cfg(test)]
fn advance_unsubscribe_backoff_clock_for_test(by: std::time::Duration) {
    let by = u64::try_from(by.as_millis()).unwrap_or(u64::MAX);
    UNSUBSCRIBE_BACKOFF_CLOCK_MS.fetch_add(by, Ordering::SeqCst);
}

/// The AMF a parked unsubscribe goes to (its URI authority): its lane and its
/// backoff key.
fn amf_of(uri: &str) -> String {
    authority(uri).unwrap_or(uri).to_string()
}

/// `udm_ee_amf_unsubscribes_reconciled_total{result}`: parked AMF unsubscribes
/// the reconciler ended, `delivered` (2xx or 404), `abandoned` (evicted at the
/// bound) or `expired` (parked longer than [`UNSUBSCRIBE_MAX_AGE`]).
pub static UNSUBSCRIBES_RECONCILED: nextgcore_metrics::nf::CounterFamily =
    nextgcore_metrics::nf::CounterFamily::new(
        "udm_ee_amf_unsubscribes_reconciled_total",
        "Namf_EventExposure unsubscribes that failed and were parked, by how the reconciler \
         ended them",
        &["result"],
    );

/// How long an AMF unsubscribe stays parked before it is given up (`expired`): an
/// AMF that has not answered for a day is decommissioned, not restarting (R30).
pub const UNSUBSCRIBE_MAX_AGE: std::time::Duration = std::time::Duration::from_secs(24 * 3600);

/// One parked AMF unsubscribe: the subscription URI, and when it was first parked.
#[derive(Debug, Clone)]
struct ParkedUnsubscribe {
    uri: String,
    since: std::time::Instant,
}

/// The parked AMF unsubscribes, in the order they get their next turn.
///
/// Tests that read or write it hold `crate::test_support::CONTEXT_GUARD`, the lock
/// beside the UDM's process-global state this set belongs to: any test whose AMF
/// unsubscribe fails parks into it, so a test asserts on its own URIs.
fn parked_unsubscribes() -> &'static std::sync::Mutex<std::collections::VecDeque<ParkedUnsubscribe>>
{
    static PARKED: std::sync::Mutex<std::collections::VecDeque<ParkedUnsubscribe>> =
        std::sync::Mutex::new(std::collections::VecDeque::new());
    &PARKED
}

fn lock_parked() -> std::sync::MutexGuard<'static, std::collections::VecDeque<ParkedUnsubscribe>> {
    parked_unsubscribes()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

fn evict_unsubscribes(set: &mut std::collections::VecDeque<ParkedUnsubscribe>) {
    // The oldest by park time, wherever rotation has put it.
    for old in nextgcore_core::backoff::evict_oldest(set, MAX_PENDING_UNSUBSCRIBES, |p| p.since) {
        log::error!(
            "Namf_EventExposure_Unsubscribe {} abandoned: \
             {MAX_PENDING_UNSUBSCRIBES} are already pending",
            old.uri
        );
        UNSUBSCRIBES_RECONCILED.inc(&["abandoned"]);
    }
}

/// Park an AMF unsubscribe that failed. One already parked is not added twice.
pub(crate) fn park_unsubscribe(subscription_uri: &str) {
    let mut set = lock_parked();
    if set.iter().any(|p| p.uri == subscription_uri) {
        return;
    }
    log::warn!(
        "Namf_EventExposure_Unsubscribe {subscription_uri} parked; retried every \
         {UNSUBSCRIBE_RECONCILE_PERIOD:?}"
    );
    set.push_back(ParkedUnsubscribe {
        uri: subscription_uri.to_string(),
        since: std::time::Instant::now(),
    });
    evict_unsubscribes(&mut set);
}

/// How many AMF unsubscribes are parked.
pub fn parked_unsubscribe_count() -> usize {
    lock_parked().len()
}

/// Forget every parked AMF unsubscribe (tests).
#[cfg(test)]
pub fn clear_parked_unsubscribes_for_test() {
    lock_parked().clear();
    UNSUBSCRIBE_BACKOFF.clear();
}

/// One reconcile pass over the parked AMF unsubscribes, in turn order, for at most
/// `UNSUBSCRIBE_MAX_PASS`. Returns how many ended.
///
/// R30: no AMF can starve the others. Once a DELETE to an AMF (its authority)
/// fails in a pass, its other parked unsubscribes wait for the next pass instead of
/// each costing a timeout; and an unsubscribe that was tried goes to the BACK of
/// the queue, while one this pass did not reach keeps its place at the front.
///
/// #1987: each AMF is its own lane, and up to `UNSUBSCRIBE_MAX_LANES` lanes send
/// at once, so a healthy AMF's unsubscribe is not queued behind the timeouts of
/// dead AMFs ahead of it: it was, by about one pass per six dead AMFs.
///
/// #2029: an AMF whose DELETE failed backs off ([`UNSUBSCRIBE_BACKOFF_BASE`],
/// doubling to [`UNSUBSCRIBE_BACKOFF_MAX`]) and takes no slot while it does. So
/// with more than `UNSUBSCRIBE_MAX_LANES` dead AMFs, a healthy one waits for a
/// slot in the first pass at most, not in every pass.
pub async fn reconcile_unsubscribes_once() -> usize {
    let batch: Vec<ParkedUnsubscribe> = lock_parked().drain(..).collect();
    let deadline = tokio::time::Instant::now() + UNSUBSCRIBE_MAX_PASS;
    let mut ended = 0;
    // The lanes, in the order of each AMF's first turn; each holds its entries in
    // turn order, with their place in the batch.
    let mut lanes: Vec<(String, Vec<(usize, ParkedUnsubscribe)>)> = Vec::new();
    let mut lane_of: HashMap<String, usize> = HashMap::new();
    for (place, parked) in batch.into_iter().enumerate() {
        if parked.since.elapsed() > UNSUBSCRIBE_MAX_AGE {
            log::error!(
                "Namf_EventExposure_Unsubscribe {} expired after {UNSUBSCRIBE_MAX_AGE:?}",
                parked.uri
            );
            UNSUBSCRIBES_RECONCILED.inc(&["expired"]);
            ended += 1;
            continue;
        }
        let amf = amf_of(&parked.uri);
        let lane = *lane_of.entry(amf.clone()).or_insert_with(|| {
            lanes.push((amf, Vec::new()));
            lanes.len() - 1
        });
        lanes[lane].1.push((place, parked));
    }

    // #2186: the shared bounded per-peer sweep: one in flight per AMF, up to
    // UNSUBSCRIBE_MAX_LANES AMFs at once, an AMF that fails parked for the rest
    // of the pass, nothing new after the pass deadline. #2029: an AMF that is
    // backing off is not tried, and takes no slot.
    let mut outcomes: Vec<(usize, ParkedUnsubscribe, UnsubscribeOutcome)> = Vec::new();
    let mut items = Vec::new();
    for (amf, lane) in lanes {
        if UNSUBSCRIBE_BACKOFF.backing_off(&amf) {
            outcomes.extend(
                lane.into_iter()
                    .map(|(place, p)| (place, p, UnsubscribeOutcome::Untried)),
            );
        } else {
            items.extend(lane.into_iter().map(|e| (amf.clone(), e)));
        }
    }
    let limits = nextgcore_sbi::sweep::SweepLimits {
        per_peer: 1,
        global: UNSUBSCRIBE_MAX_LANES,
        budget: deadline.saturating_duration_since(tokio::time::Instant::now()),
    };
    let report = nextgcore_sbi::sweep::sweep(
        limits,
        items,
        || (),
        |_amf, (place, parked): (usize, ParkedUnsubscribe), ()| async move {
            if try_amf_unsubscribe(&parked.uri).await {
                (
                    nextgcore_sbi::sweep::Verdict::Answered,
                    (place, parked, UnsubscribeOutcome::Delivered),
                )
            } else {
                (
                    nextgcore_sbi::sweep::Verdict::PeerDown,
                    (place, parked, UnsubscribeOutcome::Failed),
                )
            }
        },
    )
    .await;
    // A lane that failed backs its AMF off; one that delivered and did not fail
    // clears it.
    let mut failed_amfs: Vec<String> = Vec::new();
    let mut delivered_amfs: Vec<String> = Vec::new();
    for (amf, (place, parked, outcome)) in report.done {
        let list = if matches!(outcome, UnsubscribeOutcome::Failed) {
            &mut failed_amfs
        } else {
            &mut delivered_amfs
        };
        if !list.contains(&amf) {
            list.push(amf);
        }
        outcomes.push((place, parked, outcome));
    }
    for (_, (place, parked), _) in report.skipped {
        outcomes.push((place, parked, UnsubscribeOutcome::Untried));
    }
    for amf in &failed_amfs {
        UNSUBSCRIBE_BACKOFF.note_failure(amf);
    }
    for amf in delivered_amfs.iter().filter(|a| !failed_amfs.contains(a)) {
        UNSUBSCRIBE_BACKOFF.note_success(amf);
    }
    outcomes.sort_by_key(|(place, _, _)| *place);

    let mut untried = Vec::new();
    let mut failed = Vec::new();
    for (_, parked, outcome) in outcomes {
        match outcome {
            UnsubscribeOutcome::Delivered => {
                UNSUBSCRIBES_RECONCILED.inc(&["delivered"]);
                ended += 1;
            }
            UnsubscribeOutcome::Failed => failed.push(parked),
            UnsubscribeOutcome::Untried => untried.push(parked),
        }
    }
    let mut set = lock_parked();
    // Untried first, in order (they keep their turn), then anything parked during
    // the pass, then the ones tried and failed.
    for parked in untried.into_iter().rev() {
        if !set.iter().any(|p| p.uri == parked.uri) {
            set.push_front(parked);
        }
    }
    for parked in failed {
        if !set.iter().any(|p| p.uri == parked.uri) {
            set.push_back(parked);
        }
    }
    evict_unsubscribes(&mut set);
    // #2029: forget the backoff of an AMF with nothing left parked.
    let live: std::collections::HashSet<String> = set.iter().map(|p| amf_of(&p.uri)).collect();
    drop(set);
    UNSUBSCRIBE_BACKOFF.retain(|amf| live.contains(amf));
    ended
}

/// What one pass did with a parked AMF unsubscribe.
enum UnsubscribeOutcome {
    Delivered,
    Failed,
    Untried,
}

/// Run [`reconcile_unsubscribes_once`] every [`UNSUBSCRIBE_RECONCILE_PERIOD`].
pub fn spawn_unsubscribe_reconciler() -> tokio::task::JoinHandle<()> {
    tokio::spawn(async {
        let mut timer = tokio::time::interval(UNSUBSCRIBE_RECONCILE_PERIOD);
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        timer.tick().await;
        loop {
            timer.tick().await;
            reconcile_unsubscribes_once().await;
        }
    })
}

/// The reconciler's families, for `/metrics`.
pub fn render_unsubscribe_reconciler(out: &mut String) {
    use std::fmt::Write as _;
    nextgcore_metrics::nf::write_header(
        out,
        "udm_ee_amf_unsubscribes_pending",
        "gauge",
        "Namf_EventExposure unsubscribes parked for the reconciler",
    );
    let _ = writeln!(
        out,
        "udm_ee_amf_unsubscribes_pending {}",
        parked_unsubscribe_count()
    );
    UNSUBSCRIBES_RECONCILED.render(out);
}

/// Drop `sub`'s leg at the AMF and here: the fallback resumes.
async fn drop_leg(id: &str, sub: &UdmEeSubscription, why: &str) {
    if let Some(leg) = &sub.amf_leg {
        log::info!(
            "EE subscription {id}: dropping AMF subscription {} ({why}); the UDM reports \
             AMF-assisted events from UECM again",
            leg.subscription_uri
        );
        amf_unsubscribe(&leg.subscription_uri).await;
        set_leg(id, None).await;
    }
}

/// Run [`reconcile`] for `id` after the caller has answered. The fallback
/// covers the time until the leg is confirmed.
pub fn spawn_reconcile(id: &str) {
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    struct Done;
    impl Drop for Done {
        fn drop(&mut self) {
            IN_FLIGHT.fetch_sub(1, Ordering::SeqCst);
        }
    }
    IN_FLIGHT.fetch_add(1, Ordering::SeqCst);
    let done = Done;
    let id = id.to_string();
    handle.spawn(async move {
        let _done = done;
        reconcile(&id).await;
    });
}

/// Wait until no spawned reconcile is running (tests).
pub async fn wait_idle() {
    for _ in 0..2000 {
        if IN_FLIGHT.load(Ordering::SeqCst) == 0 {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
}

/// Bring subscription `id`'s AMF leg in line with what it asks for and where its
/// UE is served now (see the module docs). Never fails the caller: a refused or
/// unreachable AMF drops any stale leg so the UECM-derived fallback applies, and
/// is logged.
pub async fn reconcile(id: &str) {
    if find_subscription(id).is_none() {
        return;
    }
    let lock = leg_lock(id);
    let _held = lock.lock().await;
    let sub = {
        let ctx = udm_self();
        let Ok(context) = ctx.read() else {
            return;
        };
        let Some(sub) = context.ee_subscription_find_by_id(id) else {
            // Removed meanwhile; `release` may already have dropped the entry.
            drop(context);
            drop_leg_lock(id);
            return;
        };
        sub
    };
    let events = amf_events(&sub);
    let supi = sub.supi.clone().filter(|supi| is_supi(supi));
    let (false, Some(supi)) = (events.is_empty(), supi) else {
        drop_leg(id, &sub, "no AMF-assisted event is subscribed").await;
        return;
    };
    // A deregistered UE keeps its leg: the AMF subscription outlives the UE
    // context, and the UE most often returns to the same AMF. So does one whose
    // serving AMF the UDR cannot name now (#2769).
    let serving_amf = match crate::uecm::serving_amf(&supi).await {
        Ok(Some(amf)) => amf,
        Ok(None) => return,
        Err(_) => {
            retry_later(id);
            return;
        }
    };
    let fits = |leg: &AmfEeLeg| leg.notify_uri == sub.callback_reference && leg.events == events;
    if let Some(leg) = &sub.amf_leg {
        if fits(leg) && leg.amf_instance_id.as_deref() == Some(serving_amf.as_str()) {
            // #2156: a subscription with no expiry has a bounded leg that
            // `renew_amf_legs` keeps alive; nothing to move here.
            if leg.expiry == sub.expiry || sub.expiry.is_none() {
                return;
            }
            // #2149: the subscription was refreshed (or its expiry dropped):
            // move the leg's expiry by Namf_EventExposure modify rather than
            // subscribing again. A leg the AMF no longer takes this for is
            // replaced below.
            if let Some(granted) = amf_refresh_expiry(&leg.subscription_uri, sub.expiry).await {
                let now = crate::context::now_unix_secs();
                if grant_too_short(granted, leg_expiry_target(&sub, now), now) {
                    refuse_short_grant(id, &sub, granted, now).await;
                    return;
                }
                set_leg(
                    id,
                    Some(AmfEeLeg {
                        expiry: sub.expiry,
                        amf_expiry: Some(granted),
                        ..leg.clone()
                    }),
                )
                .await;
                return;
            }
        }
    }
    let Some(amf_base) = resolve_amf(&serving_amf).await else {
        drop_leg(id, &sub, "the serving AMF cannot be resolved").await;
        retry_later(id);
        return;
    };
    if let Some(leg) = &sub.amf_leg {
        if fits(leg) && authority(&leg.subscription_uri) == Some(amf_base.as_str()) {
            // A taken-over leg (SUBSCRIPTION_ID_CHANGE) at the AMF that now
            // serves the UE: confirm it rather than subscribe a second time.
            set_leg(
                id,
                Some(AmfEeLeg {
                    amf_instance_id: Some(serving_amf),
                    ..leg.clone()
                }),
            )
            .await;
            return;
        }
    }
    // #2182: an AMF that granted under MIN_LEG_GRANT_SECS is not asked again
    // until its backoff ends (the timer that set it reconciles then); the UDM
    // reports from UECM meanwhile.
    if SHORT_GRANT_BACKOFF.backing_off(id) {
        drop_leg(id, &sub, "the AMF's last grant was too short").await;
        return;
    }
    let change_token = uuid::Uuid::new_v4().simple().to_string();
    let now = crate::context::now_unix_secs();
    let asked = leg_expiry_target(&sub, now);
    match amf_subscribe(
        &amf_base,
        &subscribe_body_at(&sub, &events, &change_token, now),
    )
    .await
    {
        Ok((subscription_uri, granted)) => {
            let granted = granted.unwrap_or(asked);
            if grant_too_short(granted, asked, now) {
                // Not kept: release what the AMF made, and the old leg too.
                amf_unsubscribe(&subscription_uri).await;
                refuse_short_grant(id, &sub, granted, now).await;
                return;
            }
            note_grant(id, granted, asked, now);
            LEG_RETRY.note_success(id);
            log::info!(
                "EE subscription {id} ({events:?}) forwarded to AMF {serving_amf}: {subscription_uri}"
            );
            let leg = AmfEeLeg {
                subscription_uri: subscription_uri.clone(),
                change_token,
                amf_instance_id: Some(serving_amf),
                notify_uri: sub.callback_reference.clone(),
                events,
                expiry: sub.expiry,
                amf_expiry: Some(granted),
            };
            renew_soon_if_short(id, granted, asked, now);
            if !set_leg(id, Some(leg)).await {
                // Unsubscribed while the AMF answered: do not leave it behind.
                amf_unsubscribe(&subscription_uri).await;
                return;
            }
            // The previous leg (another AMF, or another callback) is replaced.
            if let Some(old) = sub.amf_leg {
                amf_unsubscribe(&old.subscription_uri).await;
            }
        }
        Err(e) => {
            log::warn!("EE subscription {id}: {e}");
            drop_leg(id, &sub, "the serving AMF refused or is unreachable").await;
            retry_later(id);
        }
    }
}

/// The first wait before a subscription that has no leg at a serving AMF is reconciled
/// again (#3023), doubled after each further failure up to [`LEG_RETRY_MAX`]. The location
/// has no other source than the AMF, so it cannot wait for the next registration.
#[cfg(not(test))]
pub const LEG_RETRY_BASE: std::time::Duration = std::time::Duration::from_secs(10);
#[cfg(test)]
pub const LEG_RETRY_BASE: std::time::Duration = std::time::Duration::from_millis(300);
/// The longest wait between two attempts.
pub const LEG_RETRY_MAX: std::time::Duration = std::time::Duration::from_secs(300);

/// Per EE subscription id, cleared by a leg and on release.
static LEG_RETRY: nextgcore_core::backoff::PeerBackoff =
    nextgcore_core::backoff::PeerBackoff::new(LEG_RETRY_BASE, LEG_RETRY_MAX);

/// The subscriptions with a retry under way, so that each has one timer.
static RETRYING: Mutex<std::collections::BTreeSet<String>> =
    Mutex::new(std::collections::BTreeSet::new());

/// Reconcile `id` again after its backoff.
fn retry_later(id: &str) {
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let retrying = || RETRYING.lock().unwrap_or_else(|e| e.into_inner());
    if !retrying().insert(id.to_string()) {
        return;
    }
    let wait = LEG_RETRY.note_failure(id);
    let id = id.to_string();
    handle.spawn(async move {
        tokio::time::sleep(wait).await;
        retrying().remove(&id);
        if find_subscription(&id).is_some() {
            spawn_reconcile(&id);
        } else {
            LEG_RETRY.note_success(&id);
        }
    });
}

/// Reconcile, after this returns, every EE subscription for `supi` whose serving
/// AMF changed or was confirmed (UECM AMF registration).
pub fn on_amf_registered(supi: &str) {
    let ids: Vec<String> = {
        let ctx = udm_self();
        let Ok(context) = ctx.read() else {
            return;
        };
        context
            .ee_subscriptions_for_supi(supi)
            .into_iter()
            .filter(|s| s.supi.as_deref() == Some(supi))
            .map(|s| s.id)
            .collect()
    };
    for id in ids {
        spawn_reconcile(&id);
    }
}

/// #2156 (R42 on #2155): renew every AMF leg whose granted expiry is within
/// [`LEG_RENEW_MARGIN_SECS`] of `now` and earlier than the leg needs
/// (`leg_expiry_target`): an AMF that granted less than asked stops
/// reporting at its own time, and a leg of a subscription with no expiry is
/// bounded. Renewed by Namf modify, recording what the AMF grants. A leg the
/// AMF refuses (404: it no longer holds it) is dropped and subscribed afresh.
/// Returns how many were renewed.
///
/// #2182 (R42 on #2156), the #2128 / #2149 shape, on the shared sweep since
/// #2186: legs are renewed per AMF, in the order they lapse, up to
/// [`LEG_RENEW_MAX_AMFS`] AMFs at once, and an AMF
/// that does not answer one renewal (no answer, a 5xx) is not tried again this
/// pass; its legs stay and are tried on the next one. So a dead AMF with many
/// due legs costs one call timeout per pass, and other AMFs' legs are renewed
/// regardless, well inside the margin. It runs on its own task
/// ([`spawn_amf_leg_renewal`]), not the 30 s lapse sweep's.
pub async fn renew_amf_legs(now: u64) -> usize {
    let mut due: Vec<(Option<String>, u64, String)> = {
        let ctx = udm_self();
        let Ok(context) = ctx.read() else {
            return 0;
        };
        SHORT_GRANT_BACKOFF.retain(|id| context.ee_subscription_find_by_id(id).is_some());
        context
            .ee_subscriptions_with_amf_leg()
            .into_iter()
            .filter(|sub| !sub.is_expired(now))
            .filter_map(|sub| {
                let granted = sub.amf_leg.as_ref()?.amf_expiry?;
                (granted <= now.saturating_add(LEG_RENEW_MARGIN_SECS)
                    && granted < leg_expiry_target(&sub, now))
                .then(|| (leg_authority(&sub), granted, sub.id))
            })
            .collect()
    };
    due.sort_by_key(|(_, granted, _)| *granted);
    // #2186: on the shared sweep: one renewal in flight per AMF, up to
    // LEG_RENEW_MAX_AMFS AMFs at once, an unreachable AMF parked for the rest of
    // the pass (its legs stay for the next one), nothing new after one tick, and
    // the time read per leg (`now` plus the time the pass has run).
    let started = tokio::time::Instant::now();
    let limits = nextgcore_sbi::sweep::SweepLimits {
        per_peer: 1,
        global: LEG_RENEW_MAX_AMFS,
        budget: LEG_RENEW_TICK,
    };
    let report = nextgcore_sbi::sweep::sweep(
        limits,
        due.into_iter().map(|(amf, _, id)| (amf, id)),
        move || now.saturating_add(started.elapsed().as_secs()),
        |_amf, id: String, at| async move {
            match renew_one(&id, at).await {
                Modify::Granted(_) => (nextgcore_sbi::sweep::Verdict::Answered, true),
                Modify::Refused => (nextgcore_sbi::sweep::Verdict::Answered, false),
                // This AMF is not answering: its other legs wait for the next pass.
                Modify::Unreachable => (nextgcore_sbi::sweep::Verdict::PeerDown, false),
            }
        },
    )
    .await;
    report.done.iter().filter(|(_, renewed)| *renewed).count()
}

/// #2182: at most this many AMFs have legs renewed at once in a pass.
pub const LEG_RENEW_MAX_AMFS: usize = 8;

/// #2182: how often [`renew_amf_legs`] runs. Well inside
/// [`LEG_RENEW_MARGIN_SECS`], so a pass that took one call timeout for a dead
/// AMF still leaves the next pass time to renew.
pub const LEG_RENEW_TICK: std::time::Duration = std::time::Duration::from_secs(10);

/// #2182: run [`renew_amf_legs`] every [`LEG_RENEW_TICK`], on a task of its own.
pub fn spawn_amf_leg_renewal() {
    tokio::spawn(async {
        let mut tick = tokio::time::interval(LEG_RENEW_TICK);
        tick.tick().await;
        loop {
            tick.tick().await;
            renew_amf_legs(crate::context::now_unix_secs()).await;
        }
    });
}

/// Renew `id`'s AMF leg (under its leg lock). A refused one is dropped and
/// reconciled.
async fn renew_one(id: &str, now: u64) -> Modify {
    let lock = leg_lock(id);
    let _held = lock.lock().await;
    let Some(sub) = find_subscription(id) else {
        return Modify::Refused;
    };
    let Some(leg) = sub.amf_leg.clone() else {
        return Modify::Refused;
    };
    let target = leg_expiry_target(&sub, now);
    let outcome = amf_modify_expiry(&leg.subscription_uri, target).await;
    match outcome {
        // #2182: a grant too short to keep is a refusal to keep the leg.
        Modify::Granted(granted) if grant_too_short(granted, target, now) => {
            refuse_short_grant(id, &sub, granted, now).await;
            return Modify::Refused;
        }
        Modify::Granted(granted) => {
            note_grant(id, granted, target, now);
            set_leg(
                id,
                Some(AmfEeLeg {
                    amf_expiry: Some(granted),
                    ..leg
                }),
            )
            .await;
            renew_soon_if_short(id, granted, target, now);
        }
        Modify::Refused => {
            drop_leg(id, &sub, "the AMF did not renew it").await;
            spawn_reconcile(id);
        }
        Modify::Unreachable => {}
    }
    outcome
}

/// #2182 (R42 on #2156): a grant too short for [`LEG_RENEW_TICK`] to catch
/// (under two ticks left, and short of what the leg needs) is renewed at half
/// its remaining time, but never sooner than [`LEG_RENEW_MIN_DELAY`], on its
/// own timer, rather than lapsing between passes. The timer renews only if the
/// leg still holds this grant, so a renewal by the tick ends the chain rather
/// than starting a second one. A grant under [`MIN_LEG_GRANT_SECS`] never gets
/// here ([`grant_too_short`]), so the delay is in practice at least half that.
fn renew_soon_if_short(id: &str, granted: u64, target: u64, now: u64) {
    let left = granted.saturating_sub(now);
    if granted >= target || left >= 2 * LEG_RENEW_TICK.as_secs() {
        return;
    }
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let delay = std::time::Duration::from_secs(left / 2).max(LEG_RENEW_MIN_DELAY);
    let id = id.to_string();
    handle.spawn(async move {
        tokio::time::sleep(delay).await;
        let holds = find_subscription(&id)
            .and_then(|s| s.amf_leg)
            .is_some_and(|leg| leg.amf_expiry == Some(granted));
        if holds {
            renew_one(&id, crate::context::now_unix_secs()).await;
        }
    });
}

/// #2182 (R42 on #2156): the shortest grant an AMF leg is kept for. TS 29.518
/// lets the AMF shorten `options.expiry`, so a grant of a second (or none at
/// all, an expiry already reached) cannot be chased with renewals: the AMF would
/// set the request rate. A grant under this, and short of what the leg needs,
/// is taken as the AMF declining to keep the leg (`refuse_short_grant`).
pub const MIN_LEG_GRANT_SECS: u64 = LEG_RENEW_TICK.as_secs();

/// #2182: the soonest a short grant's own timer renews it.
pub const LEG_RENEW_MIN_DELAY: std::time::Duration = std::time::Duration::from_secs(1);

/// #2182: the first wait before a subscription whose AMF granted too short a
/// leg is subscribed at the AMF again, doubled after each further short grant up
/// to [`SHORT_GRANT_BACKOFF_MAX`], and cleared by a grant of two ticks or more.
#[cfg(not(test))]
pub const SHORT_GRANT_BACKOFF_BASE: std::time::Duration = std::time::Duration::from_secs(30);
#[cfg(test)]
pub const SHORT_GRANT_BACKOFF_BASE: std::time::Duration = std::time::Duration::from_millis(300);
/// The longest a subscription waits between short-granted attempts.
pub const SHORT_GRANT_BACKOFF_MAX: std::time::Duration = std::time::Duration::from_secs(600);

/// Per EE subscription id: its short-grant backoff. Pruned to live
/// subscriptions on every renewal pass and cleared on release, so it is bounded
/// by the EE subscription store.
static SHORT_GRANT_BACKOFF: nextgcore_core::backoff::PeerBackoff =
    nextgcore_core::backoff::PeerBackoff::new(SHORT_GRANT_BACKOFF_BASE, SHORT_GRANT_BACKOFF_MAX);

/// Whether an AMF's `granted` expiry, answering a leg that asked for
/// `target`, is too short to keep the leg at `now`.
fn grant_too_short(granted: u64, target: u64, now: u64) -> bool {
    granted < target && granted.saturating_sub(now) < MIN_LEG_GRANT_SECS
}

/// A grant that was kept: one of two ticks or more (or all that was asked)
/// clears any short-grant backoff; a shorter one leaves it to keep growing.
fn note_grant(id: &str, granted: u64, target: u64, now: u64) {
    if granted >= target || granted.saturating_sub(now) >= 2 * LEG_RENEW_TICK.as_secs() {
        SHORT_GRANT_BACKOFF.note_success(id);
    }
}

/// #2182: the AMF granted `id`'s leg too little to keep. Handled as a refused
/// renewal is: the leg is dropped at the AMF and here, so the UDM reports from
/// UECM again. Unlike a refusal it is not resubscribed at once (the AMF would
/// answer the same): a reconcile is scheduled after the subscription's backoff.
async fn refuse_short_grant(id: &str, sub: &UdmEeSubscription, granted: u64, now: u64) {
    let wait = SHORT_GRANT_BACKOFF.note_failure(id);
    log::warn!(
        "EE subscription {id}: the AMF granted its leg {}s (under {MIN_LEG_GRANT_SECS}s); \
         not kept, asked again in {wait:?}",
        granted.saturating_sub(now)
    );
    drop_leg(id, sub, "the AMF granted too short an expiry").await;
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let id = id.to_string();
    handle.spawn(async move {
        tokio::time::sleep(wait).await;
        spawn_reconcile(&id);
    });
}

/// Delete `sub`'s AMF leg, for a subscription that has been removed. Waits for
/// a reconcile in flight; one that finishes later finds the subscription gone and
/// deletes what it made.
pub async fn release(sub: &UdmEeSubscription) {
    release_with(sub, true).await;
}

/// [`release`], trying the DELETE now only when `attempt` (else it is parked
/// for the unsubscribe reconciler straight away). Whether the AMF took it now:
/// `true` too for a subscription with no leg.
pub(crate) async fn release_with(sub: &UdmEeSubscription, attempt: bool) -> bool {
    let lock = leg_lock(&sub.id);
    let delivered = {
        let _held = lock.lock().await;
        // `sub` is the copy removed from the store, so it carries any leg a
        // reconcile stored before the removal.
        match &sub.amf_leg {
            None => true,
            Some(leg) => {
                let delivered = attempt && try_amf_unsubscribe(&leg.subscription_uri).await;
                if !delivered {
                    park_unsubscribe(&leg.subscription_uri);
                }
                delivered
            }
        }
    };
    drop_leg_lock(&sub.id);
    SHORT_GRANT_BACKOFF.note_success(&sub.id);
    LEG_RETRY.note_success(&sub.id);
    delivered
}

/// #2149: the `scheme://host:port` of the AMF holding `sub`'s leg, for grouping
/// releases by producer. `None` without a leg.
pub(crate) fn leg_authority(sub: &UdmEeSubscription) -> Option<String> {
    sub.amf_leg
        .as_ref()
        .and_then(|leg| authority(&leg.subscription_uri))
        .map(str::to_string)
}

/// Compare two tokens without an early exit on the first differing byte.
pub(crate) fn tokens_equal(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

/// `POST /nudm-callback/v1/{eeSubscriptionId}/ee-amf-subs-change/{token}`: an
/// AMF reports the new id of a subscription it took over on an AMF change
/// (TS 29.518 §5.2.2.2.3.1, `SUBSCRIPTION_ID_CHANGE`).
///
/// The token must be this leg's: the body names a URI the UDM will later DELETE,
/// so only the AMF this UDM gave the endpoint to may move it. The new URI must be
/// an absolute Namf_EventExposure subscription resource (§6.2.6.2.5).
pub async fn handle_subs_change(
    ee_subscription_id: &str,
    token: &str,
    request: &SbiRequest,
) -> SbiResponse {
    let not_found = || {
        nextgcore_sbi::server::send_not_found(
            "No such subscription-change endpoint",
            Some("RESOURCE_URI_NOT_FOUND"),
        )
    };
    // Refuse an unknown id or a wrong token BEFORE a lock entry exists for it:
    // the id is wire input, and an entry per forged id grew the map without
    // bound (#1449 review 10).
    if !token_matches(ee_subscription_id, token) {
        return not_found();
    }
    let lock = leg_lock(ee_subscription_id);
    let _held = lock.lock().await;
    // Re-read under the lock: a reconcile or release may have run meanwhile.
    let Some(leg) = find_subscription(ee_subscription_id)
        .and_then(|s| s.amf_leg)
        .filter(|l| tokens_equal(&l.change_token, token))
    else {
        if find_subscription(ee_subscription_id).is_none() {
            drop_leg_lock(ee_subscription_id);
        }
        return not_found();
    };
    let Some(body) = request
        .http
        .content
        .as_deref()
        .and_then(|b| serde_json::from_str::<Value>(b).ok())
    else {
        return nextgcore_sbi::server::send_bad_request("Invalid JSON", Some("INVALID_MSG_FORMAT"));
    };
    let new_uri = body["reportList"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|r| r["type"] == "SUBSCRIPTION_ID_CHANGE")
        .find_map(|r| r["subscriptionId"].as_str());
    let Some(new_uri) = new_uri else {
        return nextgcore_sbi::server::send_bad_request(
            "no SUBSCRIPTION_ID_CHANGE report with a subscriptionId",
            Some("MANDATORY_IE_MISSING"),
        );
    };
    let is_namf_subscription = split_uri(new_uri)
        .is_some_and(|(_, _, path)| path.starts_with("/namf-evts/v1/subscriptions/"));
    if !is_namf_subscription {
        return nextgcore_sbi::server::send_bad_request(
            "subscriptionId is not an absolute Namf_EventExposure subscription URI",
            Some("MANDATORY_IE_INCORRECT"),
        );
    }
    if new_uri == leg.subscription_uri {
        return SbiResponse::no_content();
    }
    if authority(new_uri) == authority(&leg.subscription_uri) {
        // The UDM already re-subscribed at this AMF (the UECM registration
        // overtook this notification): keep one, drop the transferred copy.
        log::info!(
            "EE subscription {ee_subscription_id}: AMF reports transferred {new_uri}, \
             but {} is already held there; deleting the duplicate",
            leg.subscription_uri
        );
        amf_unsubscribe(new_uri).await;
        return SbiResponse::no_content();
    }
    log::info!(
        "EE subscription {ee_subscription_id}: AMF subscription moved {} -> {new_uri}",
        leg.subscription_uri
    );
    // Not yet confirmed at a serving AMF: the next UECM registration matches it
    // (by authority) and confirms it, and until then the fallback stays on.
    set_leg(
        ee_subscription_id,
        Some(AmfEeLeg {
            subscription_uri: new_uri.to_string(),
            amf_instance_id: None,
            ..leg.clone()
        }),
    )
    .await;
    // The source AMF's copy, if it kept one (best-effort; 404 if it did not).
    amf_unsubscribe(&leg.subscription_uri).await;
    SbiResponse::no_content()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::uecm::{
        process_amf_deregistration, process_amf_registration, UdrClient, UecmAccess,
    };
    use nextgcore_sbi::context::{global_context, NfInstance, NfService};
    use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
    use nextgcore_sbi::types::SbiServiceType;
    use std::time::Duration;

    type Seen = Arc<Mutex<Vec<(String, Option<String>, Value)>>>;

    /// A loopback server recording `(path, authorization, body)` of every request
    /// and answering with `answer(path)`.
    async fn recorder<F>(answer: F) -> (SbiServer, std::net::SocketAddr, Seen)
    where
        F: Fn(&str) -> SbiResponse + Send + Sync + 'static,
    {
        let seen: Seen = Arc::default();
        let sink = Arc::clone(&seen);
        let answer = Arc::new(answer);
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        server
            .start(move |req: SbiRequest| {
                let sink = Arc::clone(&sink);
                let answer = Arc::clone(&answer);
                async move {
                    let path = req.header.uri.clone();
                    let auth = req.http.headers.get("authorization").cloned();
                    let body = req
                        .http
                        .content
                        .as_deref()
                        .and_then(|b| serde_json::from_str::<Value>(b).ok())
                        .unwrap_or(Value::Null);
                    sink.lock().expect("sink").push((path.clone(), auth, body));
                    answer(&path)
                }
            })
            .await
            .expect("stub starts");
        wait_listening(addr).await;
        (server, addr, seen)
    }

    /// A NEF: records every notification body.
    async fn nef_stub(name: &str) -> (SbiServer, String, Seen) {
        let (server, addr, seen) = recorder(|_| SbiResponse::with_status(204)).await;
        (
            server,
            format!(
                "http://127.0.0.1:{}/nnef-eventexposure/v1/notify/{name}",
                addr.port()
            ),
            seen,
        )
    }

    fn bodies(seen: &Seen) -> Vec<Value> {
        seen.lock()
            .expect("sink")
            .iter()
            .map(|(_, _, b)| b.clone())
            .collect()
    }

    /// Notifications the UDM raised itself (Nudm_EE, `eventType`), as opposed to
    /// the AMF's (Namf, `type`).
    fn udm_raised(seen: &Seen) -> usize {
        bodies(seen)
            .iter()
            .filter(|b| b["reportList"][0].get("eventType").is_some())
            .count()
    }

    async fn wait_listening(addr: std::net::SocketAddr) {
        for _ in 0..200 {
            if tokio::net::TcpStream::connect(addr).await.is_ok() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    async fn register_amf_instance(amf_instance_id: &str, port: u16) {
        let mut instance = NfInstance::new(amf_instance_id, NfType::Amf);
        instance.ipv4_addresses.push("127.0.0.1".to_string());
        let mut svc = NfService::new("namf-evts", SbiServiceType::NamfEvts);
        svc.versions = vec!["v1".to_string()];
        svc.ip_addresses.push("127.0.0.1".to_string());
        svc.port = port;
        instance.add_service(svc);
        // #1822 item 6: removed again when the test's guard drops.
        crate::test_support::cache_nf_instance_for_test(instance).await;
    }

    /// amfd's REAL Namf handler on loopback, registered in the NF-instance cache as
    /// `amf_instance_id`. Returns the server (hold it) and its base URI.
    async fn real_amf(amf_instance_id: &str) -> (SbiServer, String) {
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        server
            .start(nextgcore_amfd::namf_request_handler)
            .await
            .expect("amfd Namf server starts");
        wait_listening(addr).await;
        register_amf_instance(amf_instance_id, addr.port()).await;
        (server, format!("http://127.0.0.1:{}", addr.port()))
    }

    fn amf_registration(amf_instance_id: &str) -> Value {
        json!({
            "amfInstanceId": amf_instance_id,
            "deregCallbackUri": "http://amf.example.org:7777/namf-callback/v1/imsi-x/dereg-notify",
            "guami": { "plmnId": { "mcc": "001", "mnc": "01" }, "amfId": "cafe00" },
            "ratType": "NR"
        })
    }

    fn mock_udr() -> UdrClient {
        UdrClient::Mock(Arc::new(crate::uecm::MockUdr::new()))
    }

    /// A UECM AMF registration, then the reconciles it spawned.
    async fn register(supi: &str, amf_instance_id: &str, client: &UdrClient) -> u16 {
        let resp = process_amf_registration(
            supi,
            &amf_registration(amf_instance_id),
            client,
            UecmAccess::ThreeGpp,
        )
        .await;
        wait_idle().await;
        resp.status
    }

    fn loc() -> Value {
        json!({ "loc": { "eventType": "LOSS_OF_CONNECTIVITY" } })
    }

    /// A real Nudm_EE subscribe; returns the id once its reconcile is done.
    async fn ee_subscribe(supi: &str, callback: &str, configs: Value) -> String {
        let mut req = SbiRequest::post(format!("/nudm-ee/v1/{supi}/ee-subscriptions"));
        req.http.content = Some(
            json!({ "callbackReference": callback, "monitoringConfigurations": configs })
                .to_string(),
        );
        let resp = crate::app::handle_ee_subscribe(supi, &crate::app::as_test_consumer(&req)).await;
        assert_eq!(resp.status, 201);
        wait_idle().await;
        let body: Value =
            serde_json::from_str(resp.http.content.as_deref().expect("body")).expect("json");
        body["eeSubscription"]["subscriptionId"]
            .as_str()
            .expect("id")
            .to_string()
    }

    async fn ee_patch(supi: &str, id: &str, ops: Value) -> u16 {
        let mut patch = SbiRequest::patch(format!("/nudm-ee/v1/{supi}/ee-subscriptions/{id}"));
        patch.http.content = Some(ops.to_string());
        let status = crate::app::handle_ee_modify(supi, id, &crate::app::as_test_consumer(&patch))
            .await
            .status;
        wait_idle().await;
        status
    }

    fn stored(id: &str) -> Option<UdmEeSubscription> {
        let ctx = udm_self();
        let context = ctx.read().expect("context");
        context.ee_subscription_find_by_id(id)
    }

    fn leg_of(id: &str) -> Option<AmfEeLeg> {
        stored(id).and_then(|s| s.amf_leg)
    }

    fn amf_subscription(uri: &str) -> Option<nextgcore_amfd::context::EventSubscription> {
        let id = uri.rsplit('/').next()?;
        let ctx = nextgcore_amfd::context::amf_self();
        let guard = ctx.read().ok()?;
        guard.event_subscription_find(id)
    }

    /// amfd's subscriptions for `supi` that notify `notify_uri`.
    fn amf_subscriptions_to(supi: &str, notify_uri: &str) -> usize {
        let ctx = nextgcore_amfd::context::amf_self();
        let guard = ctx.read().expect("amf ctx");
        guard
            .event_subscriptions_matching("LOSS_OF_CONNECTIVITY", Some(supi))
            .iter()
            .filter(|s| s.notify_uri == notify_uri)
            .count()
    }

    async fn wait_for(seen: &Seen, n: usize) -> Vec<Value> {
        for _ in 0..300 {
            let got = bodies(seen);
            if got.len() >= n {
                return got;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        bodies(seen)
    }

    fn clear(supi: &str) {
        let ctx = udm_self();
        let context = ctx.read().expect("context");
        for sub in context.ee_subscriptions_for_supi(supi) {
            context.ee_subscription_remove(&sub.id);
        }
    }

    /// What [`setup`] returns: the context lock, and (dropped first, so under the
    /// lock) the removal of every AMF the test cached (#1822 item 6).
    struct EeAmfTestGuard {
        _cached: crate::test_support::CachedNfCleanup,
        _lock: std::sync::MutexGuard<'static, ()>,
    }

    /// The common preamble: the guard, a plaintext dev profile, a fresh context,
    /// an AMF context, and no OAuth2 override.
    fn setup(supi: &str) -> EeAmfTestGuard {
        let guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        std::env::remove_var("UDM_NOTIFY_DISABLE");
        crate::context::udm_context_init(1024, 4096);
        nextgcore_amfd::test_support::init_context();
        set_notify_base(Some("http://udm.example.org:7777".to_string()));
        *crate::app::OAUTH2_CLIENT_TEST_OVERRIDE
            .write()
            .expect("override") = None;
        AMF_CALL_TIMEOUT_MS.store(5_000, Ordering::Relaxed);
        clear(supi);
        EeAmfTestGuard {
            _cached: crate::test_support::CachedNfCleanup,
            _lock: guard,
        }
    }

    /// The callback for a change of the subscription, with the scheme of a listener under
    /// `production`, is one that amfd takes there. One in clear is not.
    #[test]
    fn amfd_takes_the_callback_of_this_udm_under_production_3685() {
        nextgcore_sbi::test_support::run_in_production(
            "ee_amf::tests::amfd_takes_the_callback_of_this_udm_under_production",
        );
    }

    #[tokio::test]
    #[ignore = "run by amfd_takes_the_callback_of_this_udm_under_production_3685"]
    async fn amfd_takes_the_callback_of_this_udm_under_production() {
        use nextgcore_sbi::types::UriScheme::{Http, Https};
        nextgcore_amfd::test_support::init_context();
        let supi = "imsi-001010000003685";
        let sub = UdmEeSubscription::for_ue(
            supi,
            "https://nef.example.org/cb".to_string(),
            json!({}).to_string(),
        );
        let events = [json!({ "type": "LOSS_OF_CONNECTIVITY" })];
        let own_id = nextgcore_sbi::nf_instance_id::nf_instance_id(NfType::Udm).to_string();
        for (scheme, status) in [(Https, 201), (Http, 400)] {
            let base = nextgcore_sbi::uri_encode::uri_base(scheme, "udm.example.org", 7777);
            set_notify_base(Some(base.clone()));
            let body = subscribe_body_at(&sub, &events, "token", 0);
            let asked = SbiRequest::post("/namf-evts/v1/subscriptions").with_json_body(&body);
            let mut asked = asked.expect("a body");
            asked.peer_cert_present = true;
            asked.peer_cert_nf_instance_id = Some(own_id.clone());
            asked.peer_cert_nf_types = vec!["UDM".to_string()];
            let resp = nextgcore_amfd::namf_request_handler(asked).await;
            assert_eq!(resp.status, status, "{base}: {:?}", resp.http.content);
        }
    }

    /// **#1822 item 6.** A test that caches an AMF through `real_amf` leaves none
    /// behind: dropping [`setup`]'s guard removes it, under the context lock. Before,
    /// the AMF outlived its server and #1771's Namf_MT test had to clear it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM/AMF state
    async fn an_amf_a_test_caches_is_removed_when_it_ends_1822() {
        let id = "amf-1822-cleanup";
        {
            let _guard = setup("imsi-001010000001822");
            let (_amf, _base) = real_amf(id).await;
            assert!(
                global_context().get_nf_instance(id).await.is_some(),
                "control: cached while the test runs"
            );
        }
        assert!(
            global_context().get_nf_instance(id).await.is_none(),
            "removed when the test's guard drops"
        );
    }

    /// **#1440, TS 23.502 §4.15.3.2.3 steps 3a-6, end to end against amfd's real
    /// Namf_EventExposure handler.**
    ///
    /// 1. The UE is registered at AMF `amf-1440`; a NEF subscribes to LoC.
    /// 2. Step 3a: the UDM subscribes at that AMF, for that SUPI, with the NEF's
    ///    callback as `eventNotifyUri` and its own `subsChangeNotifyUri`.
    /// 3. Steps 4-6: the AMF's LoC reaches the NEF directly, with its reason.
    /// 4. On deregistration the UDM does NOT also raise LoC (the AMF does).
    /// 5. Unsubscribing deletes the AMF subscription.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM/AMF state
    async fn loss_of_connectivity_is_subscribed_at_the_serving_amf() {
        let supi = "imsi-001010000001440";
        let _guard = setup(supi);
        let (_amf, amf_base) = real_amf("amf-1440").await;
        let (_nef, nef_uri, nef_seen) = nef_stub("n1").await;
        let client = mock_udr();

        assert_eq!(register(supi, "amf-1440", &client).await, 201);
        let id = ee_subscribe(supi, &nef_uri, loc()).await;

        let leg = leg_of(&id).expect("the UDM holds an AMF subscription");
        assert!(
            leg.subscription_uri
                .starts_with(&format!("{amf_base}/namf-evts/v1/subscriptions/")),
            "{leg:?}"
        );
        assert_eq!(leg.amf_instance_id.as_deref(), Some("amf-1440"));
        let at_amf = amf_subscription(&leg.subscription_uri).expect("amfd stored it");
        assert_eq!(at_amf.event_types, vec!["LOSS_OF_CONNECTIVITY".to_string()]);
        assert_eq!(at_amf.supi.as_deref(), Some(supi));
        assert_eq!(
            at_amf.notify_uri, nef_uri,
            "the AMF notifies the NEF directly"
        );
        assert_eq!(
            at_amf.subs_change_notify_uri,
            Some(format!(
                "http://udm.example.org:7777/nudm-callback/v1/{id}/ee-amf-subs-change/{}",
                leg.change_token
            )),
            "the UDM provides its own endpoint too (step 3a)"
        );

        nextgcore_amfd::namf_server::fire_amf_event_for(
            "LOSS_OF_CONNECTIVITY",
            Some(supi),
            None,
            None,
            json!({ "lossOfConnectReason": "MAX_DETECTION_TIME_EXPIRED" }),
        );
        let got = wait_for(&nef_seen, 1).await;
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0]["reportList"][0]["type"], "LOSS_OF_CONNECTIVITY");
        assert_eq!(
            got[0]["reportList"][0]["lossOfConnectReason"],
            "MAX_DETECTION_TIME_EXPIRED"
        );

        // Awaited notifications: whatever the UDM sent is recorded on return.
        let resp = process_amf_deregistration(supi, &client, UecmAccess::ThreeGpp).await;
        assert_eq!(resp.status, 204);
        crate::notify_queue::wait_idle(supi).await;
        assert_eq!(
            udm_raised(&nef_seen),
            0,
            "the AMF reports LoC; not the UDM as well"
        );
        assert!(leg_of(&id).is_some(), "the leg outlives the UE context");

        let resp = crate::app::handle_ee_unsubscribe(
            supi,
            &id,
            &crate::app::as_test_consumer(&SbiRequest::default()),
        )
        .await;
        assert_eq!(resp.status, 204);
        assert!(
            amf_subscription(&leg.subscription_uri).is_none(),
            "deleted at the AMF"
        );
    }

    /// #3628: a consumer gives its subscription again after a data loss. It keeps its ID and
    /// what the AMF has for it. A new one, of a UDM that does not have it, is marked to the AMF.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM/AMF state
    async fn a_restored_subscription_takes_its_old_place_3628() {
        let supi = "imsi-001010000003628";
        let _guard = setup(supi);
        let (_amf, _) = real_amf("amf-3628").await;
        let (_nef, nef_uri, _seen) = nef_stub("n3628").await;
        assert_eq!(register(supi, "amf-3628", &mock_udr()).await, 201);
        let id = ee_subscribe(supi, &nef_uri, loc()).await;
        let leg = leg_of(&id).expect("at the AMF").subscription_uri;

        let again = |callback: &str, more: Value, consumer: Option<&str>| {
            let mut body = json!({ "callbackReference": callback,
                "monitoringConfigurations": loc() });
            for (member, value) in more.as_object().expect("members") {
                body[member] = value.clone();
            }
            let mut request = SbiRequest::post("/").with_json_body(&body).expect("json");
            request.oauth2_subject = consumer.map(str::to_string);
            async move {
                let request = crate::app::as_test_consumer(&request);
                let answer = crate::app::handle_ee_subscribe(supi, &request).await;
                wait_idle().await;
                let body = answer.http.content.as_deref().unwrap_or("null");
                let body: Value = serde_json::from_str(body).expect("json");
                let id = body["eeSubscription"]["subscriptionId"].as_str();
                (answer.status, id.unwrap_or_default().to_string())
            }
        };
        let marked = |id: &str| {
            json!({ "udrRestartInd": true, "subscriptionId": id,
                "lastSynchronizationTime": "2026-01-01T00:00:00Z" })
        };
        // By its callback, then by its ID with another callback, and back.
        let moved = format!("{nef_uri}-moved");
        for (callback, old) in [(&nef_uri, "unknown"), (&moved, &id), (&nef_uri, &id)] {
            assert_eq!(again(callback, marked(old), None).await, (201, id.clone()));
            let held = stored(&id).expect("held");
            assert_eq!(&held.callback_reference, callback);
            assert!(!held.raw.contains("udrRestartInd"), "{}", held.raw);
            assert!(!held.raw.contains("lastSynchronizationTime"));
            assert!(!held.restored, "the AMF has it");
            if old == "unknown" {
                assert_eq!(leg_of(&id).expect("kept").subscription_uri, leg);
            }
            assert_eq!(amf_subscriptions_to(supi, callback), 1);
        }
        assert_eq!(amf_subscriptions_to(supi, &moved), 0);

        // Not marked, or of another consumer: another subscription.
        let (status, new) = again(&nef_uri, json!({}), None).await;
        assert!(status == 201 && new != id);
        let (status, other) = again(&nef_uri, marked(&id), Some("another-nef")).await;
        assert!(status == 201 && other != id && other != new);
        let (status, _) = again(&nef_uri, json!({ "udrRestartInd": "yes" }), None).await;
        assert_eq!(status, 400);

        let mut sub = stored(&id).expect("held");
        let body = |sub: &UdmEeSubscription| subscribe_body(sub, &[], "token");
        assert_eq!(body(&sub).get("udrRestartInd"), None);
        sub.restored = true;
        assert_eq!(body(&sub)["udrRestartInd"], true);
        assert_eq!(body(&sub)["subscription"].get("udrRestartInd"), None);
        clear(supi);
    }

    /// #4108: a UDM that lost its state does not know the subscription that it made at the AMF. The
    /// consumer gives its own again, which gets its old ID, and the AMF has one, not two.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM/AMF state
    async fn a_subscription_that_this_udm_lost_is_one_at_the_amf_4108() {
        let supi = "imsi-001010000004108";
        let _guard = setup(supi);
        let (_amf, _) = real_amf("amf-4108").await;
        let (_nef, nef_uri, seen) = nef_stub("n4108").await;
        assert_eq!(register(supi, "amf-4108", &mock_udr()).await, 201);
        let id = ee_subscribe(supi, &nef_uri, loc()).await;
        let lost = leg_of(&id).expect("at the AMF").subscription_uri;

        let again = |mark: bool, old_id: &str, consumer: Option<&str>| {
            let mut body = json!({ "callbackReference": nef_uri, "subscriptionId": old_id,
                "monitoringConfigurations": loc() });
            if mark {
                body["udrRestartInd"] = true.into();
            }
            let mut request = SbiRequest::post("/").with_json_body(&body).expect("json");
            request.oauth2_subject = consumer.map(str::to_string);
            async move {
                let request = crate::app::as_test_consumer(&request);
                let answer = crate::app::handle_ee_subscribe(supi, &request).await;
                wait_idle().await;
                assert_eq!(answer.status, 201);
                let body = answer.http.content.as_deref().unwrap_or("null");
                let body: Value = serde_json::from_str(body).expect("json");
                let id = body["eeSubscription"]["subscriptionId"].as_str();
                id.expect("an ID").to_string()
            }
        };
        clear(supi); // the state is lost
        assert_eq!(amf_subscriptions_to(supi, &nef_uri), 1);
        assert_eq!(again(true, &id, None).await, id);
        let leg = leg_of(&id).expect("at the AMF again").subscription_uri;
        assert!(amf_subscription(&leg).is_some());
        assert!(leg == lost || amf_subscription(&lost).is_none());
        assert_eq!(amf_subscriptions_to(supi, &nef_uri), 1);

        // The ID of one that is here is not given to another consumer, nor one without the mark,
        // nor what is no ID of a UDM.
        let other = again(true, &id, Some("another-nef")).await;
        assert_ne!(other, id);
        assert!(stored(&id).is_some_and(|sub| sub.owner != stored(&other).expect("held").owner));
        clear(supi);
        assert_ne!(again(false, &id, None).await, id);
        clear(supi);
        for odd in ["", "../x", &id.to_uppercase(), &format!("{{{id}}}")] {
            assert_ne!(again(true, odd, None).await, odd);
            clear(supi);
        }
        assert!(bodies(&seen).is_empty(), "nothing was to be reported");
    }

    /// #3628: one callback for all subscriptions of a consumer to a UE. Each takes its own place,
    /// and none that of another.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM/AMF state
    async fn restored_subscriptions_with_one_callback_stay_apart_3628() {
        let supi = "imsi-001010000036284";
        let _guard = setup(supi);
        // Subscription `n`, which differs from the others in the time of its event only.
        let of = |n: usize, more: Value| {
            let mut body = json!({ "callbackReference": "http://127.0.0.1:1/one",
                "udrRestartInd": true,
                "monitoringConfigurations": { "1": { "eventType": "LOSS_OF_CONNECTIVITY",
                    "lossConnectivityCfg": { "maxDetectionTime": n } } } });
            for (member, value) in more.as_object().expect("members") {
                body[member] = value.clone();
            }
            body
        };
        let subscribe = |body: Value| async move {
            let request = SbiRequest::post("/").with_json_body(&body).expect("json");
            let request = crate::app::as_test_consumer(&request);
            let answer = crate::app::handle_ee_subscribe(supi, &request).await;
            assert_eq!(answer.status, 201);
            let body = answer.http.content.as_deref().unwrap_or("null");
            let body: Value = serde_json::from_str(body).expect("json");
            let id = body["eeSubscription"]["subscriptionId"].as_str();
            id.expect("an ID").to_string()
        };
        let events = |id: &str| {
            let raw: Value = serde_json::from_str(&stored(id).expect("held").raw).expect("json");
            raw["monitoringConfigurations"].clone()
        };

        // This UDM has none of them any more, so their old IDs say nothing.
        let mut ids = Vec::new();
        for n in 0..8 {
            let old = json!({ "subscriptionId": format!("lost-{n}") });
            ids.push(subscribe(of(n, old)).await);
        }
        for (n, id) in ids.iter().enumerate() {
            assert_eq!(events(id), of(n, json!({}))["monitoringConfigurations"]);
        }
        // Again, as after an answer that was lost.
        for (n, id) in ids.iter().enumerate() {
            let old = json!({ "subscriptionId": format!("lost-{n}") });
            assert_eq!(&subscribe(of(n, old)).await, id);
        }
        // The ID comes first: with the events that the next one has, too.
        for (n, id) in ids.iter().enumerate() {
            let next = of((n + 1) % 8, json!({ "subscriptionId": id }));
            assert_eq!(&subscribe(next).await, id);
        }
        for (n, id) in ids.iter().enumerate() {
            let next = of((n + 1) % 8, json!({}));
            assert_eq!(events(id), next["monitoringConfigurations"]);
        }
        // The same events under another correlation ID are another subscription.
        let new = subscribe(of(0, json!({ "notifyCorrelationId": "b" }))).await;
        assert!(!ids.contains(&new));
        clear(supi);
    }

    /// **#1449 review 5.** The subscribe answers at once even when the serving AMF
    /// never answers: the leg is made after the 201, and until then (here: never)
    /// the UDM reports LoC itself.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM/AMF state
    async fn a_silent_amf_does_not_delay_the_subscribe() {
        let supi = "imsi-001010000005449";
        let _guard = setup(supi);
        AMF_CALL_TIMEOUT_MS.store(300, Ordering::Relaxed);
        // Accepts TCP connections and never answers.
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        register_amf_instance("amf-silent-5449", silent.local_addr().expect("addr").port()).await;
        let (_nef, nef_uri, nef_seen) = nef_stub("n5").await;
        let client = mock_udr();
        assert_eq!(register(supi, "amf-silent-5449", &client).await, 201);

        let mut req = SbiRequest::post(format!("/nudm-ee/v1/{supi}/ee-subscriptions"));
        req.http.content = Some(
            json!({ "callbackReference": nef_uri, "monitoringConfigurations": loc() }).to_string(),
        );
        let started = std::time::Instant::now();
        let resp = crate::app::handle_ee_subscribe(supi, &crate::app::as_test_consumer(&req)).await;
        let took = started.elapsed();
        assert_eq!(resp.status, 201);
        assert!(
            took < Duration::from_millis(250),
            "the 201 must not wait for the AMF (nefd gives up after 3 s): took {took:?}"
        );
        wait_idle().await;
        let id: Value = serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let id = id["eeSubscription"]["subscriptionId"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(leg_of(&id).is_none(), "a timed-out AMF holds no leg");

        let resp = process_amf_deregistration(supi, &client, UecmAccess::ThreeGpp).await;
        assert_eq!(resp.status, 204);
        crate::notify_queue::wait_idle(supi).await;
        assert_eq!(udm_raised(&nef_seen), 1, "the fallback reports the loss");
        drop(silent);
        clear(supi);
    }

    /// **#1440.** A subscription made before the UE registers is forwarded when it
    /// does; re-registration at the same AMF keeps one leg; a PATCH that drops LoC
    /// releases it at the AMF.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM/AMF state
    async fn registration_forwards_and_patch_releases() {
        let supi = "imsi-001010000002440";
        let _guard = setup(supi);
        let (_amf, _amf_base) = real_amf("amf-2440").await;
        let client = mock_udr();

        let id = ee_subscribe(supi, "http://nef.example.org/notify", loc()).await;
        assert!(leg_of(&id).is_none(), "no serving AMF yet");

        assert_eq!(register(supi, "amf-2440", &client).await, 201);
        let leg = leg_of(&id).expect("forwarded on registration");
        assert!(amf_subscription(&leg.subscription_uri).is_some());

        assert_eq!(register(supi, "amf-2440", &client).await, 200);
        assert_eq!(
            leg_of(&id),
            Some(leg.clone()),
            "one leg, not a second subscribe"
        );

        let ops = json!([{
            "op": "replace",
            "path": "/monitoringConfigurations",
            "value": { "r": { "eventType": "PDN_CONNECTIVITY_STATUS" } },
        }]);
        assert_eq!(ee_patch(supi, &id, ops).await, 204);
        assert!(leg_of(&id).is_none());
        assert!(
            amf_subscription(&leg.subscription_uri).is_none(),
            "released at the AMF"
        );
        clear(supi);
    }

    fn location(accuracy: &str) -> Value {
        json!({ "eventType": "LOCATION_REPORTING", "locationReportingConfiguration":
                { "currentLocation": true, "accuracy": accuracy } })
    }

    /// #3023: what each configuration asks the AMF for.
    #[test]
    fn the_amf_events_of_the_configurations_3023() {
        let of = |configs: Value| {
            let raw = json!({ "monitoringConfigurations": configs }).to_string();
            amf_events(&UdmEeSubscription::for_ue("imsi-1", "http://nef/n", raw))
        };
        let reachability = |cfg: Value| json!({ "eventType": "UE_REACHABILITY_FOR_DATA", "reachabilityForDataCfg": cfg });
        let for_data = json!({ "eventType": "UE_REACHABILITY_FOR_DATA" });
        let for_sms = json!({ "eventType": "UE_REACHABILITY_FOR_SMS" });
        let ta = json!({ "type": "LOCATION_REPORT" });
        let cell = json!({ "type": "LOCATION_REPORT", "locationFilterList": ["TAI", "CELL_ID"] });
        let dl = json!({ "type": "REACHABILITY_REPORT", "reachabilityFilter": "UE_REACHABLE_DL_TRAFFIC" });
        let mut spaced = dl.clone();
        spaced["minInterval"] = json!(60);
        let direct = reachability(json!({ "reportCfg": "DIRECT_REPORT", "minInterval": 60 }));
        let indirect = reachability(json!({ "reportCfg": "INDIRECT_REPORT" }));
        for (configs, wanted) in [
            (json!({ "1": location("TA_LEVEL") }), vec![ta]),
            (
                json!({ "1": location("CELL_LEVEL"), "2": location("TA_LEVEL") }),
                vec![cell],
            ),
            (json!({ "1": for_data }), vec![dl.clone()]),
            (json!({ "1": direct }), vec![spaced]),
            (json!({ "1": indirect }), vec![]),
            (json!({ "1": for_sms }), vec![dl.clone()]),
            (json!({ "1": for_sms, "2": for_data }), vec![dl.clone()]),
            (json!({ "1": for_sms, "2": indirect }), vec![]),
            (
                json!({ "1": { "eventType": "PDN_CONNECTIVITY_STATUS" } }),
                vec![],
            ),
        ] {
            assert_eq!(of(configs.clone()), wanted, "{configs}");
        }
    }

    /// The SMSF orders the reachability for SMS: the UDM reports it when an SMSF registers for
    /// the UE, also while the AMF reports the activity of the UE.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM/AMF state
    async fn the_reachability_for_sms_is_reported_3865() {
        let supi = "imsi-001010000003865";
        let _guard = setup(supi);
        let (_amf, _) = real_amf("amf-3865").await;
        let (_smsf, uri, seen) = nef_stub("sms3865").await;
        let client = mock_udr();
        assert_eq!(register(supi, "amf-3865", &client).await, 201);
        let configs = json!({ "1": { "eventType": "UE_REACHABILITY_FOR_SMS" } });
        let id = ee_subscribe(supi, &uri, configs).await;
        let leg = leg_of(&id).expect("subscribed at the serving AMF");
        let at_amf = amf_subscription(&leg.subscription_uri).expect("the AMF has it");
        assert!(at_amf.reachability_filter.is_some());
        assert_eq!(at_amf.notify_uri, uri);

        let smsf = json!({
            "smsfInstanceId": "smsf-1",
            "plmnId": { "mcc": "001", "mnc": "01" },
        });
        for (n, access) in [UecmAccess::ThreeGpp, UecmAccess::Non3Gpp]
            .into_iter()
            .enumerate()
        {
            let answer = crate::uecm::process_smsf_registration(supi, &smsf, &client, access).await;
            assert_eq!(answer.status, 201);
            crate::notify_queue::wait_idle(supi).await;
            assert_eq!(udm_raised(&seen), n + 1);
            let last = bodies(&seen).pop().expect("a report");
            let report = &last["reportList"][0];
            assert_eq!(report["eventType"], "UE_REACHABILITY_FOR_SMS");
            assert_eq!(
                report["report"],
                json!({ "smsfAccessType": access.access_type() })
            );
        }
        // The registration of an AMF is not for SMS.
        assert_eq!(register(supi, "amf-3865", &client).await, 200);
        crate::notify_queue::wait_idle(supi).await;
        assert_eq!(udm_raised(&seen), 2);
        clear(supi);
    }

    /// #3023: the location and the reachability are subscribed at the AMF that serves the
    /// UE, and at the next one when the UE changes to it. The reports of each go to the NEF.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM/AMF state
    async fn location_and_reachability_follow_the_serving_amf_3023() {
        let supi = "imsi-001010000003023";
        let _guard = setup(supi);
        let (_first, first_base) = real_amf("amf-3023-1").await;
        let (_second, second_base) = real_amf("amf-3023-2").await;
        let (_nef, nef_uri, seen) = nef_stub("n3023").await;
        let client = mock_udr();
        assert_eq!(register(supi, "amf-3023-2", &client).await, 201);
        let configs = json!({
            "1": location("CELL_LEVEL"),
            "2": { "eventType": "UE_REACHABILITY_FOR_DATA" },
        });
        let id = ee_subscribe(supi, &nef_uri, configs).await;

        let mut last: Option<String> = None;
        for (n, (amf, base)) in [("amf-3023-2", second_base), ("amf-3023-1", first_base)]
            .into_iter()
            .enumerate()
        {
            if n > 0 {
                assert_eq!(register(supi, amf, &client).await, 200);
            }
            let leg = leg_of(&id).expect("subscribed at the serving AMF");
            assert_eq!(leg.amf_instance_id.as_deref(), Some(amf));
            assert!(leg.subscription_uri.starts_with(&base), "{leg:?}");
            let at_amf = amf_subscription(&leg.subscription_uri).expect("the AMF has it");
            assert_eq!(at_amf.location_filters, ["TAI", "CELL_ID"]);
            assert!(at_amf.reachability_filter.is_some());
            assert_eq!(at_amf.notify_uri, nef_uri);
            if let Some(old) = last.replace(leg.subscription_uri.clone()) {
                assert!(amf_subscription(&old).is_none(), "gone at the AMF before");
            }
            let before = bodies(&seen).len();
            nextgcore_amfd::namf_server::fire_amf_event_for(
                "LOCATION_REPORT",
                Some(supi),
                None,
                None,
                json!({ "location": { "nrLocation": {} } }),
            );
            let got = wait_for(&seen, before + 1).await;
            let is_location = |b: &Value| b["reportList"][0]["type"] == "LOCATION_REPORT";
            let reported = got[before..].iter().filter(|b| is_location(b)).count();
            assert_eq!(reported, 1, "{got:?}");
        }
        // The registration at the next AMF came before its subscription: the UDM told of
        // the reachability itself. An update at the same AMF is left to the AMF.
        let raised = udm_raised(&seen);
        assert_eq!(register(supi, "amf-3023-1", &client).await, 200);
        crate::notify_queue::wait_idle(supi).await;
        assert_eq!(udm_raised(&seen), raised);
        clear(supi);
    }

    /// #3023: an AMF that does not take the subscription is asked again, without a further
    /// registration of the UE, until it does or the subscription ends.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn an_amf_that_refuses_is_asked_again_3023() {
        let supi = "imsi-001010000013023";
        let _guard = setup(supi);
        let left = Arc::new(AtomicUsize::new(2));
        let refusals = Arc::clone(&left);
        let (_amf, addr, seen) = recorder(move |_| {
            let refuse = |n: usize| n.checked_sub(1);
            match refusals.fetch_update(Ordering::SeqCst, Ordering::SeqCst, refuse) {
                Ok(_) => SbiResponse::with_status(503),
                Err(_) => SbiResponse::with_status(201)
                    .with_header("Location", "/namf-evts/v1/subscriptions/s-13023"),
            }
        })
        .await;
        register_amf_instance("amf-13023", addr.port()).await;
        let client = mock_udr();
        assert_eq!(register(supi, "amf-13023", &client).await, 201);
        let configs = || json!({ "1": location("TA_LEVEL") });
        let id = ee_subscribe(supi, "http://nef.example.org/notify", configs()).await;
        assert!(leg_of(&id).is_none(), "refused");
        for _ in 0..500 {
            if leg_of(&id).is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(leg_of(&id).is_some(), "asked again");
        assert_eq!(bodies(&seen).len(), 3);
        assert_eq!(LEG_RETRY.current(&id), None);

        // One that ends meanwhile is not asked for again.
        left.store(9, Ordering::SeqCst);
        let ended = ee_subscribe(supi, "http://nef.example.org/notify", configs()).await;
        clear(supi);
        tokio::time::sleep(LEG_RETRY_BASE * 2).await;
        wait_idle().await;
        assert_eq!(bodies(&seen).len(), 4);
        assert_eq!(LEG_RETRY.current(&ended), None);
    }

    /// #1877: an EE unsubscribe dropped while its AMF release waits for a reconcile
    /// in flight still releases the AMF subscription: the release runs on its own
    /// task, and the record it would otherwise be found by is already gone.
    ///
    /// REVERT-VERIFIED: with `ee_amf::release` awaited inline again, this fails:
    /// the AMF keeps the subscription.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM/AMF state
    async fn an_unsubscribe_dropped_mid_release_still_releases_at_the_amf_1877() {
        let supi = "imsi-001010000018771";
        let _guard = setup(supi);
        let (_amf, _amf_base) = real_amf("amf-18771").await;
        let client = mock_udr();
        let id = ee_subscribe(supi, "http://nef.example.org/notify", loc()).await;
        assert_eq!(register(supi, "amf-18771", &client).await, 201);
        let leg = leg_of(&id).expect("forwarded on registration");
        assert!(amf_subscription(&leg.subscription_uri).is_some());

        // A reconcile of this subscription holds its leg lock.
        let lock = leg_lock(&id);
        let held = lock.lock().await;
        {
            let request = crate::app::as_test_consumer(&SbiRequest::default());
            let mut unsubscribe = Box::pin(crate::app::handle_ee_unsubscribe(supi, &id, &request));
            let _ =
                tokio::time::timeout(std::time::Duration::from_millis(100), &mut unsubscribe).await;
            // Dropped here, unanswered: the consumer went away.
        }
        drop(held);
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while amf_subscription(&leg.subscription_uri).is_some()
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let kept = amf_subscription(&leg.subscription_uri).is_some();
        clear(supi);

        assert!(stored(&id).is_none(), "the record is gone");
        assert!(!kept, "and so is the AMF subscription");
    }

    /// #1877: an AMF unsubscribe that fails is parked and retried until the AMF
    /// takes it.
    ///
    /// REVERT-VERIFIED: with `amf_unsubscribe` not parking a failure, this fails:
    /// nothing is parked.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // the UDM state guard, held across the test
    async fn a_failed_amf_unsubscribe_is_reconciled_1877() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        clear_parked_unsubscribes_for_test();
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let status = Arc::new(std::sync::atomic::AtomicU16::new(503));
        let answer = status.clone();
        let (_amf, addr, seen) =
            recorder(move |_| SbiResponse::with_status(answer.load(Ordering::SeqCst))).await;
        let uri = format!(
            "http://127.0.0.1:{}/namf-evts/v1/subscriptions/s-18772",
            addr.port()
        );

        let ours = |uri: &str| lock_parked().iter().any(|p| p.uri == uri);
        amf_unsubscribe(&uri).await;
        let parked_after_failure = ours(&uri);
        status.store(204, Ordering::SeqCst);
        reconcile_unsubscribes_once().await;
        let parked_after = ours(&uri);
        let tries = seen.lock().unwrap().len();
        clear_parked_unsubscribes_for_test();

        assert!(parked_after_failure, "the failed unsubscribe is parked");
        assert!(!parked_after, "and delivered once the AMF answers");
        assert_eq!(tries, 2);
    }

    /// #1877 (R30): parked unsubscribes on a blackholed AMF ahead of one on a
    /// healthy AMF do not starve it. Once the blackholed AMF fails in a pass, its
    /// other unsubscribes wait for the next pass, and a tried one goes to the back.
    ///
    /// #2196: the blackholed AMF holds every DELETE until the healthy AMF has
    /// answered its own, and only then drops the connection, so its DELETE fails.
    /// Nothing here races a timer: the healthy DELETE has the full 5 s call cap
    /// (a 200 ms cap timed out on a loaded host at seed 11), and the second pass
    /// skips the blackholed AMF because its backoff clock has not moved.
    ///
    /// REVERT-VERIFIED: with every URI tried in turn (`UNSUBSCRIBE_MAX_LANES` at 1)
    /// and a backing-off AMF tried anyway, this fails 3/3: the healthy AMF's
    /// unsubscribe is never sent in two passes (the blackholed DELETE ahead of it
    /// is held to the call cap, past the pass deadline, every pass). With the
    /// healthy AMF's answer stalled 300 ms, the old 200 ms-cap version failed 3/3
    /// and this one passes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // the UDM state guard, held across the test
    async fn a_blackholed_amf_does_not_starve_a_healthy_one_1877() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        clear_parked_unsubscribes_for_test();
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        AMF_CALL_TIMEOUT_MS.store(5_000, Ordering::Relaxed);
        let answered = Arc::new(tokio::sync::Notify::new());
        // An AMF that accepts connections and answers nothing. Once the healthy
        // AMF has answered, it drops them, and every later one at once.
        let blackhole = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hole = blackhole.local_addr().unwrap();
        let release = answered.clone();
        let held = tokio::spawn(async move {
            let mut conns = Vec::new();
            loop {
                tokio::select! {
                    accepted = blackhole.accept() => match accepted {
                        Ok((c, _)) => conns.push(c),
                        Err(_) => return,
                    },
                    () = release.notified() => break,
                }
            }
            drop(conns);
            while blackhole.accept().await.is_ok() {}
        });
        let signal = answered.clone();
        let (_amf, healthy, seen) = recorder(move |_| {
            // A stored permit: the blackhole is released even if it is not
            // waiting yet.
            signal.notify_one();
            SbiResponse::with_status(204)
        })
        .await;
        for n in 0..3 {
            park_unsubscribe(&format!(
                "http://{hole}/namf-evts/v1/subscriptions/dead-{n}"
            ));
        }
        let live = format!("http://{healthy}/namf-evts/v1/subscriptions/live-1877");
        park_unsubscribe(&live);

        reconcile_unsubscribes_once().await;
        reconcile_unsubscribes_once().await;
        let delivered = seen.lock().unwrap().len();
        let still: Vec<String> = lock_parked()
            .iter()
            .map(|p| p.uri.clone())
            .filter(|u| u.contains(&hole.to_string()) || *u == live)
            .collect();
        clear_parked_unsubscribes_for_test();
        held.abort();

        assert_eq!(delivered, 1, "the healthy AMF's unsubscribe is delivered");
        assert!(!still.contains(&live));
        assert_eq!(still.len(), 3, "the blackholed ones stay parked: {still:?}");
    }

    /// **#2149** (R42 on #2144): the expiry sweep releases AMF legs per AMF, up to
    /// eight AMFs at once, and an AMF that fails one release is not tried again
    /// that sweep (its remaining legs are parked at once). Two blackholed AMFs
    /// with two lapsed legs each and a healthy AMF with one: the sweep takes
    /// about one call timeout, the healthy leg is deleted, and the four dead
    /// legs are parked for the unsubscribe reconciler.
    ///
    /// REVERT-VERIFIED: with the releases awaited one at a time in sweep order
    /// (the pre-#2149 loop), the sweep takes at least four timeouts and "about
    /// one call timeout" fails; with a failed AMF tried again for each of its
    /// legs, it takes at least two and fails the same way.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // the UDM state guard, held across the test
    async fn the_expiry_sweep_releases_per_amf_in_parallel_2149() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        clear_parked_unsubscribes_for_test();
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        crate::context::udm_context_init(1024, 4096);
        const TIMEOUT_MS: u64 = 600;
        AMF_CALL_TIMEOUT_MS.store(TIMEOUT_MS, Ordering::Relaxed);
        let mut holes = Vec::new();
        let mut held = Vec::new();
        for _ in 0..2 {
            let hole = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            holes.push(hole.local_addr().unwrap());
            held.push(tokio::spawn(async move {
                let mut conns = Vec::new();
                while let Ok((c, _)) = hole.accept().await {
                    conns.push(c);
                }
            }));
        }
        let (_amf, healthy, seen) = recorder(|_| SbiResponse::with_status(204)).await;
        let now = crate::context::now_unix_secs();
        let lapsed_at = |amf: std::net::SocketAddr, n: &str| {
            let mut sub = UdmEeSubscription::for_ue(
                "imsi-001010000021490",
                "http://nef.example.org/ee-notify",
                json!({
                    "callbackReference": "http://nef.example.org/ee-notify",
                    "monitoringConfigurations": {"1": {"eventType": "LOSS_OF_CONNECTIVITY"}},
                    "reportingOptions": {
                        "expiry": nextgcore_sbi::datetime::epoch_to_rfc3339(now - 1)
                    },
                })
                .to_string(),
            );
            sub.amf_leg = Some(AmfEeLeg {
                subscription_uri: format!("http://{amf}/namf-evts/v1/subscriptions/{n}"),
                change_token: "t".to_string(),
                amf_instance_id: Some("amf".to_string()),
                notify_uri: "http://nef.example.org/ee-notify".to_string(),
                events: vec![json!({ "type": "LOSS_OF_CONNECTIVITY" })],
                expiry: Some(now - 1),
                amf_expiry: None,
            });
            assert!(sub.is_expired(now), "the fixture has lapsed");
            udm_self().read().unwrap().ee_subscription_insert(sub);
        };
        for (i, hole) in holes.iter().enumerate() {
            lapsed_at(*hole, &format!("dead-{i}-a"));
            lapsed_at(*hole, &format!("dead-{i}-b"));
        }
        lapsed_at(healthy, "live-2149");

        let started = std::time::Instant::now();
        let swept = crate::app::sweep_expired_ee_subscriptions(now).await;
        let took = started.elapsed();
        let parked: Vec<String> = lock_parked()
            .iter()
            .map(|p| p.uri.clone())
            .filter(|u| holes.iter().any(|h| u.contains(&h.to_string())))
            .collect();
        clear_parked_unsubscribes_for_test();
        AMF_CALL_TIMEOUT_MS.store(5_000, Ordering::Relaxed);
        for h in held {
            h.abort();
        }

        assert_eq!(swept, 5);
        assert!(
            took < std::time::Duration::from_millis(TIMEOUT_MS * 2 - 100),
            "about one call timeout: {took:?}"
        );
        assert_eq!(seen.lock().unwrap().len(), 1, "the healthy leg is deleted");
        assert_eq!(parked.len(), 4, "the dead legs are parked: {parked:?}");
    }

    /// #1987: eight dead AMFs, each with an unsubscribe parked ahead of a healthy
    /// AMF's, do not delay it: one pass delivers it. Sent in turn, the dead ones
    /// cost 8 x 450 ms against the 500 ms pass, and the healthy one waited passes.
    /// The 450 ms call timeout leaves the healthy DELETE room on a loaded host.
    ///
    /// REVERT-VERIFIED: with `UNSUBSCRIBE_MAX_LANES` at 1 (the lanes sent in turn,
    /// as before), this fails: nothing is delivered in the first pass.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // the UDM state guard, held across the test
    async fn dead_amfs_ahead_do_not_delay_a_healthy_one_1987() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        clear_parked_unsubscribes_for_test();
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        AMF_CALL_TIMEOUT_MS.store(450, Ordering::Relaxed);
        // Eight AMFs that accept connections and never answer.
        let mut holes = Vec::new();
        let mut held = Vec::new();
        for _ in 0..8 {
            let blackhole = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            holes.push(blackhole.local_addr().unwrap().to_string());
            held.push(tokio::spawn(async move {
                let mut conns = Vec::new();
                while let Ok((c, _)) = blackhole.accept().await {
                    conns.push(c);
                }
            }));
        }
        let (_amf, healthy, seen) = recorder(|_| SbiResponse::with_status(204)).await;
        let dead: Vec<String> = holes
            .iter()
            .enumerate()
            .map(|(n, hole)| format!("http://{hole}/namf-evts/v1/subscriptions/dead-1987-{n}"))
            .collect();
        for uri in &dead {
            park_unsubscribe(uri);
        }
        let live = format!("http://{healthy}/namf-evts/v1/subscriptions/live-1987");
        park_unsubscribe(&live);

        reconcile_unsubscribes_once().await;
        let delivered = seen.lock().unwrap().len();
        let still: Vec<String> = lock_parked()
            .iter()
            .map(|p| p.uri.clone())
            .filter(|u| dead.contains(u) || *u == live)
            .collect();
        clear_parked_unsubscribes_for_test();
        AMF_CALL_TIMEOUT_MS.store(5_000, Ordering::Relaxed);
        for h in held {
            h.abort();
        }

        assert_eq!(
            delivered, 1,
            "the healthy AMF's unsubscribe is sent in one pass"
        );
        assert!(!still.contains(&live));
        assert_eq!(still.len(), 8, "the dead AMFs' stay parked: {still:?}");
    }

    /// **#2186** (R44 minor 3): a release sweep dropped mid-pass (shutdown) parks
    /// every leg it had not settled, the one in flight included, for the
    /// unsubscribe reconciler: the records are already gone, so nothing else
    /// would release them.
    ///
    /// REVERT-VERIFIED: without `UnsettledLegs`' drop parking them, the legs
    /// behind the one in flight are lost.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // the UDM state guard, held across the test
    async fn a_cancelled_release_sweep_parks_what_it_had_not_settled_2186() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        clear_parked_unsubscribes_for_test();
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        crate::context::udm_context_init(1024, 4096);
        AMF_CALL_TIMEOUT_MS.store(2_000, Ordering::Relaxed);
        let hole = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = hole.local_addr().unwrap();
        let held = tokio::spawn(async move {
            let mut conns = Vec::new();
            while let Ok((c, _)) = hole.accept().await {
                conns.push(c);
            }
        });
        let now = crate::context::now_unix_secs();
        let mut uris = Vec::new();
        for n in 0..3 {
            let uri = format!("http://{addr}/namf-evts/v1/subscriptions/cancel-2186-{n}");
            let mut sub = UdmEeSubscription::for_ue(
                "imsi-001010000021860",
                "http://nef.example.org/ee-notify",
                json!({
                    "callbackReference": "http://nef.example.org/ee-notify",
                    "monitoringConfigurations": {"1": {"eventType": "LOSS_OF_CONNECTIVITY"}},
                    "reportingOptions": {
                        "expiry": nextgcore_sbi::datetime::epoch_to_rfc3339(now - 1)
                    },
                })
                .to_string(),
            );
            sub.amf_leg = Some(AmfEeLeg {
                subscription_uri: uri.clone(),
                change_token: "t".to_string(),
                amf_instance_id: Some("amf".to_string()),
                notify_uri: "http://nef.example.org/ee-notify".to_string(),
                events: vec![json!({ "type": "LOSS_OF_CONNECTIVITY" })],
                expiry: Some(now - 1),
                amf_expiry: Some(now - 1),
            });
            udm_self().read().unwrap().ee_subscription_insert(sub);
            uris.push(uri);
        }
        let pass = crate::app::sweep_expired_ee_subscriptions(now);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(300), pass)
                .await
                .is_err(),
            "the pass is still in flight when dropped"
        );
        // The aborted tasks drop their state on the runtime; give it a moment.
        let mut parked = 0;
        for _ in 0..50 {
            parked = lock_parked()
                .iter()
                .filter(|p| uris.contains(&p.uri))
                .count();
            if parked == 3 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        clear_parked_unsubscribes_for_test();
        AMF_CALL_TIMEOUT_MS.store(5_000, Ordering::Relaxed);
        held.abort();
        assert_eq!(parked, 3, "every unsettled leg is parked");
    }

    /// **#2186.** The unsubscribe reconciler runs on the shared sweep: an AMF that
    /// fails one DELETE (a 503 here) is parked for the rest of the pass, so its
    /// other parked unsubscribes are not sent this pass and stay parked.
    ///
    /// REVERT-VERIFIED: with a failed DELETE answered `Verdict::Answered` (no
    /// parking), all three are sent in the pass.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // the UDM state guard, held across the test
    async fn a_failing_amf_is_parked_for_the_rest_of_the_pass_2186() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        clear_parked_unsubscribes_for_test();
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let (_amf, failing, seen) = recorder(|_| SbiResponse::with_status(503)).await;
        let uris: Vec<String> = (0..3)
            .map(|n| format!("http://{failing}/namf-evts/v1/subscriptions/park-2186-{n}"))
            .collect();
        for uri in &uris {
            park_unsubscribe(uri);
        }
        reconcile_unsubscribes_once().await;
        let sent = seen.lock().unwrap().len();
        let still = lock_parked()
            .iter()
            .filter(|p| uris.contains(&p.uri))
            .count();
        clear_parked_unsubscribes_for_test();
        assert_eq!(sent, 1, "one DELETE, then the AMF is parked for the pass");
        assert_eq!(still, 3, "all three stay parked");
    }

    /// An AMF that accepts connections and never answers, counting them: its
    /// address, how many it accepted, and its task (abort it at the end).
    async fn blackhole_2029() -> (String, Arc<Accepted2029>, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let accepted = Arc::new(Accepted2029::default());
        let seen = accepted.clone();
        let task = tokio::spawn(async move {
            let mut conns = Vec::new();
            while let Ok((c, peer)) = listener.accept().await {
                seen.peers.lock().unwrap().push(peer);
                seen.arrived.notify_waiters();
                conns.push(c);
            }
        });
        (addr, accepted, task)
    }

    /// The connections a [`blackhole_2029`] accepted, in accept order.
    #[derive(Default)]
    struct Accepted2029 {
        peers: std::sync::Mutex<Vec<std::net::SocketAddr>>,
        arrived: tokio::sync::Notify,
        probes: std::sync::atomic::AtomicUsize,
    }

    impl Accepted2029 {
        /// #2196: how many connections the code under test has made to `hole` so
        /// far. A count read right after a pass raced the accept task: on a loaded
        /// host the pass's connection sat in the listen backlog, not yet accepted,
        /// and the count read 0 ("tried in the first pass", 1 run in 3 on seed 11).
        /// So connect a probe of our own and wait until it is accepted: the
        /// backlog is accepted in order, so every connection made before the probe
        /// is counted by then. The probes are not counted.
        async fn attempts(&self, hole: &str) -> usize {
            let probe = tokio::net::TcpStream::connect(hole).await.expect("probe");
            let me = probe.local_addr().expect("probe address");
            self.probes.fetch_add(1, Ordering::SeqCst);
            tokio::time::timeout(std::time::Duration::from_secs(10), async {
                loop {
                    let arrived = self.arrived.notified();
                    if self.peers.lock().unwrap().contains(&me) {
                        return;
                    }
                    arrived.await;
                }
            })
            .await
            .expect("the probe is accepted");
            self.peers.lock().unwrap().len() - self.probes.load(Ordering::SeqCst)
        }
    }

    fn ours_2029(uris: &[&String]) -> Vec<String> {
        lock_parked()
            .iter()
            .map(|p| p.uri.clone())
            .filter(|u| uris.contains(&u))
            .collect()
    }

    /// #2029: the requeue keeps turn order, not the order the lanes finished in.
    /// A blackholed AMF's entry, parked first, fails after the call timeout; a
    /// refusing AMF's, parked second, fails at once. Both go to the back, the
    /// blackholed one still first.
    ///
    /// REVERT-VERIFIED: with the requeue sort removed, this fails: the refusing
    /// AMF's entry, which finished first, comes first.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // the UDM state guard, held across the test
    async fn the_requeue_keeps_turn_order_2029() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        clear_parked_unsubscribes_for_test();
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        AMF_CALL_TIMEOUT_MS.store(200, Ordering::Relaxed);
        let (hole, _accepted, held) = blackhole_2029().await;
        let (_amf, refusing, _seen) = recorder(|_| SbiResponse::with_status(503)).await;
        let slow = format!("http://{hole}/namf-evts/v1/subscriptions/slow-2029");
        let fast = format!("http://{refusing}/namf-evts/v1/subscriptions/fast-2029");
        park_unsubscribe(&slow);
        park_unsubscribe(&fast);

        reconcile_unsubscribes_once().await;
        let order = ours_2029(&[&slow, &fast]);
        clear_parked_unsubscribes_for_test();
        AMF_CALL_TIMEOUT_MS.store(5_000, Ordering::Relaxed);
        held.abort();

        assert_eq!(order, vec![slow, fast], "turn order kept");
    }

    /// #2029: an AMF whose DELETE failed backs off: the next pass does not try it
    /// (nor hold a lane slot for it), and the one after its wait does.
    ///
    /// REVERT-VERIFIED: with the `backing_off` check removed, this fails: the
    /// blackholed AMF is connected to again in the second pass. With the backoff
    /// reading the wall clock again (#2196), it fails the other way: the third
    /// pass, past the wait on the test clock, still skips it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // the UDM state guard, held across the test
    async fn a_failed_amf_backs_off_2029() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        clear_parked_unsubscribes_for_test();
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        AMF_CALL_TIMEOUT_MS.store(100, Ordering::Relaxed);
        let (hole, accepted, held) = blackhole_2029().await;
        let dead = format!("http://{hole}/namf-evts/v1/subscriptions/dead-2029");
        park_unsubscribe(&dead);

        reconcile_unsubscribes_once().await;
        let first = accepted.attempts(&hole).await;
        let backoff = UNSUBSCRIBE_BACKOFF.current(&amf_of(&dead));
        // #2196: the backoff's clock moves only when this test moves it, so the
        // second pass is inside the window however loaded the host is, and the
        // third is past it.
        advance_unsubscribe_backoff_clock_for_test(
            UNSUBSCRIBE_BACKOFF_BASE - std::time::Duration::from_millis(1),
        );
        reconcile_unsubscribes_once().await;
        let second = accepted.attempts(&hole).await;
        advance_unsubscribe_backoff_clock_for_test(std::time::Duration::from_millis(1));
        reconcile_unsubscribes_once().await;
        let third = accepted.attempts(&hole).await;
        let still = ours_2029(&[&dead]);
        clear_parked_unsubscribes_for_test();
        AMF_CALL_TIMEOUT_MS.store(5_000, Ordering::Relaxed);
        held.abort();

        assert!(first >= 1, "tried in the first pass");
        assert_eq!(backoff, Some(UNSUBSCRIBE_BACKOFF_BASE));
        assert_eq!(second, first, "not tried while backing off");
        assert!(third > second, "tried again once its wait ran out");
        assert_eq!(still, vec![dead], "and still parked");
    }

    /// **#2217** (R41): the test backoff clock's contract, pinned. An AMF that
    /// failed stays backing off through a sleep (the clock does not move), and
    /// its wait ends once a test advances the clock past it, with no real time
    /// passing.
    ///
    /// REVERT-VERIFIED: with the test clock reading the runtime's
    /// `tokio::time::Instant::now()` (the production clock), and with
    /// `advance_unsubscribe_backoff_clock_for_test` a no-op, "advancing the
    /// clock past the wait ends it" fails; with R41's opt-in alternative (the
    /// real clock plus the advanced offset), "a sleep does not move the clock"
    /// fails.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // the UDM state guard, held across the test
    async fn the_test_backoff_clock_moves_only_when_a_test_advances_it_2217() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        clear_parked_unsubscribes_for_test();
        let amf = amf_of("http://127.0.0.1:22170/namf-evts/v1/subscriptions/clock-2217");
        UNSUBSCRIBE_BACKOFF.note_failure(&amf);
        // R48: the clock itself, not the backoff, which a 20 ms sleep against a
        // 30 s base could not end under any clock.
        let t0 = unsubscribe_backoff_now();
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let clock_after_sleep = unsubscribe_backoff_now();
        let after_sleep = UNSUBSCRIBE_BACKOFF.backing_off(&amf);
        advance_unsubscribe_backoff_clock_for_test(UNSUBSCRIBE_BACKOFF_BASE);
        let after_clock_advance = UNSUBSCRIBE_BACKOFF.backing_off(&amf);
        clear_parked_unsubscribes_for_test();

        assert_eq!(clock_after_sleep, t0, "a sleep does not move the clock");
        assert!(after_sleep, "a sleep does not end it");
        assert!(
            !after_clock_advance,
            "advancing the clock past the wait ends it"
        );
    }

    /// #2029: a pass forgets the backoff of an AMF with nothing parked, and keeps
    /// that of one still holding parked unsubscribes.
    ///
    /// REVERT-VERIFIED: with the prune removed, this fails: the AMF with nothing
    /// parked keeps its backoff.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // the UDM state guard, held across the test
    async fn an_amf_with_nothing_parked_is_pruned_2029() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        clear_parked_unsubscribes_for_test();
        let gone = amf_of("http://127.0.0.1:19941/namf-evts/v1/subscriptions/gone-2029");
        let kept_uri = "http://127.0.0.1:19942/namf-evts/v1/subscriptions/kept-2029";
        let kept = amf_of(kept_uri);
        UNSUBSCRIBE_BACKOFF.note_failure(&gone);
        UNSUBSCRIBE_BACKOFF.note_failure(&kept);
        // Backing off, so not contacted: it stays parked.
        park_unsubscribe(kept_uri);
        reconcile_unsubscribes_once().await;
        let after = (
            UNSUBSCRIBE_BACKOFF.current(&gone),
            UNSUBSCRIBE_BACKOFF.current(&kept),
        );
        clear_parked_unsubscribes_for_test();

        assert_eq!(after.0, None, "nothing parked: pruned");
        assert_eq!(
            after.1,
            Some(UNSUBSCRIBE_BACKOFF_BASE),
            "still parked: kept"
        );
    }

    /// **#1449 review 2.** A PATCH of `callbackReference` re-subscribes at the AMF
    /// for the new callback and deletes the old subscription: the AMF must not keep
    /// notifying the old NEF while the UDM stays silent toward the new one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM/AMF state
    async fn a_callback_patch_moves_the_amf_subscription() {
        let supi = "imsi-001010000002449";
        let _guard = setup(supi);
        let (_amf, _amf_base) = real_amf("amf-2449").await;
        let (_nef1, nef1, _seen1) = nef_stub("nef1").await;
        let (_nef2, nef2, seen2) = nef_stub("nef2").await;
        let client = mock_udr();
        assert_eq!(register(supi, "amf-2449", &client).await, 201);
        let id = ee_subscribe(supi, &nef1, loc()).await;
        let old = leg_of(&id).expect("leg for nef1");

        let ops = json!([{ "op": "replace", "path": "/callbackReference", "value": nef2 }]);
        assert_eq!(ee_patch(supi, &id, ops).await, 204);
        let new = leg_of(&id).expect("leg for nef2");
        assert_eq!(new.notify_uri, nef2);
        assert_ne!(new.subscription_uri, old.subscription_uri);
        assert_eq!(
            amf_subscription(&new.subscription_uri).map(|s| s.notify_uri),
            Some(nef2.clone()),
            "the AMF notifies the new callback"
        );
        assert!(
            amf_subscription(&old.subscription_uri).is_none(),
            "the old one is deleted"
        );
        assert_eq!(amf_subscriptions_to(supi, &nef1), 0);

        nextgcore_amfd::namf_server::fire_amf_event_for(
            "LOSS_OF_CONNECTIVITY",
            Some(supi),
            None,
            None,
            json!({ "lossOfConnectReason": "DEREGISTERED" }),
        );
        assert_eq!(
            wait_for(&seen2, 1).await.len(),
            1,
            "nef2 hears the AMF's LoC"
        );
        clear(supi);
    }

    /// **#2156** (R42 on #2155): an AMF that grants less than asked is believed,
    /// and the leg is renewed before the AMF's own expiry; a renewal the AMF
    /// refuses drops the leg and subscribes afresh. A subscription that asked for
    /// no expiry still gets a bounded leg (`UNBOUNDED_LEG_LIFETIME_SECS`), renewed
    /// the same way, so a restart cannot orphan an unbounded one at the AMF.
    ///
    /// REVERT-VERIFIED: with the AMF's answered expiry ignored (`amf_expiry` set
    /// to what was asked), "the AMF's shorter grant is recorded" fails; with
    /// `renew_amf_legs` renewing nothing, "renewed before the AMF's expiry"
    /// fails; with no `options` for a subscription without an expiry, "bounded
    /// at the AMF" fails.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM/AMF state
    async fn the_amf_leg_follows_the_amf_grant_and_is_renewed_2156() {
        let supi = "imsi-001010000021560";
        let _guard = setup(supi);
        let now = crate::context::now_unix_secs();
        let at = |s: u64| nextgcore_sbi::datetime::epoch_to_rfc3339(s);
        // A stub AMF that grants `granted` on subscribe and on modify, and
        // answers a modify with `patch_status`.
        let granted = Arc::new(std::sync::atomic::AtomicU64::new(now + 300));
        let patch_status = Arc::new(std::sync::atomic::AtomicU16::new(200));
        let (g, p) = (granted.clone(), patch_status.clone());
        let (_amf, amf_addr, seen) = recorder(move |path: &str| {
            let body = json!({ "subscription": { "options": {
                "trigger": "CONTINUOUS",
                "expiry": nextgcore_sbi::datetime::epoch_to_rfc3339(g.load(Ordering::SeqCst)),
            }}});
            if path == "/namf-evts/v1/subscriptions" {
                SbiResponse::with_status(201)
                    .with_header("location", "/namf-evts/v1/subscriptions/s-2156")
                    .with_json_body(&body)
                    .expect("json")
            } else {
                SbiResponse::with_status(p.load(Ordering::SeqCst))
                    .with_json_body(&body)
                    .expect("json")
            }
        })
        .await;
        register_amf_instance("amf-2156", amf_addr.port()).await;
        let (_nef, nef, _nef_seen) = nef_stub("nef-2156").await;
        let client = mock_udr();
        assert_eq!(register(supi, "amf-2156", &client).await, 201);
        let posts = || {
            seen.lock()
                .unwrap()
                .iter()
                .filter(|(p, _, _)| p == "/namf-evts/v1/subscriptions")
                .count()
        };
        let asked_expiries = || -> Vec<Option<u64>> {
            seen.lock()
                .unwrap()
                .iter()
                .map(|(_, _, b)| {
                    b.pointer("/subscription/options/expiry")
                        .or_else(|| b.pointer("/0/value"))
                        .and_then(Value::as_str)
                        .and_then(nextgcore_sbi::datetime::rfc3339_to_epoch)
                })
                .collect()
        };

        // Asked for 600 s; the AMF grants 300.
        let mut req = SbiRequest::post(format!("/nudm-ee/v1/{supi}/ee-subscriptions"));
        req.http.content = Some(
            json!({
                "callbackReference": nef,
                "monitoringConfigurations": loc(),
                "reportingOptions": { "expiry": at(now + 600) },
            })
            .to_string(),
        );
        let resp = crate::app::handle_ee_subscribe(supi, &crate::app::as_test_consumer(&req)).await;
        assert_eq!(resp.status, 201, "{:?}", resp.http.content);
        wait_idle().await;
        let body: Value = serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let id = body["eeSubscription"]["subscriptionId"]
            .as_str()
            .unwrap()
            .to_string();
        let leg = leg_of(&id).expect("leg");
        assert_eq!(
            asked_expiries(),
            vec![Some(now + 600)],
            "asked for the UDM grant"
        );
        assert_eq!(
            leg.amf_expiry,
            Some(now + 300),
            "the AMF's shorter grant is recorded"
        );

        // Not yet due: nothing sent.
        assert_eq!(renew_amf_legs(now).await, 0);
        assert_eq!(seen.lock().unwrap().len(), 1);
        // Due (within the margin of the AMF's grant): renewed, asking the UDM grant.
        granted.store(now + 500, Ordering::SeqCst);
        assert_eq!(
            renew_amf_legs(now + 300 - LEG_RENEW_MARGIN_SECS).await,
            1,
            "renewed before the AMF's expiry"
        );
        assert_eq!(asked_expiries().last().copied().flatten(), Some(now + 600));
        assert_eq!(leg_of(&id).and_then(|l| l.amf_expiry), Some(now + 500));

        // A renewal the AMF refuses: the leg is dropped and subscribed afresh.
        patch_status.store(404, Ordering::SeqCst);
        granted.store(now + 600, Ordering::SeqCst);
        assert_eq!(renew_amf_legs(now + 500 - LEG_RENEW_MARGIN_SECS).await, 0);
        wait_idle().await;
        assert_eq!(posts(), 2, "subscribed afresh");
        assert_eq!(leg_of(&id).and_then(|l| l.amf_expiry), Some(now + 600));

        // No expiry asked: a bounded leg all the same.
        patch_status.store(200, Ordering::SeqCst);
        granted.store(now + UNBOUNDED_LEG_LIFETIME_SECS, Ordering::SeqCst);
        let open = ee_subscribe(supi, &nef, loc()).await;
        let asked = asked_expiries()
            .last()
            .copied()
            .flatten()
            .expect("an expiry");
        assert!(
            (now + UNBOUNDED_LEG_LIFETIME_SECS
                ..=crate::context::now_unix_secs() + UNBOUNDED_LEG_LIFETIME_SECS)
                .contains(&asked),
            "bounded at the AMF: {asked}"
        );
        assert!(stored(&open).and_then(|s| s.expiry).is_none());
        let due = leg_of(&open).and_then(|l| l.amf_expiry).unwrap();
        granted.store(due + UNBOUNDED_LEG_LIFETIME_SECS, Ordering::SeqCst);
        assert!(renew_amf_legs(due - 1).await >= 1, "and renewed");
        assert_eq!(
            leg_of(&open).and_then(|l| l.amf_expiry),
            Some(due + UNBOUNDED_LEG_LIFETIME_SECS)
        );
        clear(supi);
    }

    /// **#2182** (R42 on #2156): renewals go per AMF, up to eight at once, and an
    /// AMF that does not answer is not tried again that pass. One blackholed AMF
    /// with ten due legs and a healthy AMF with one: the pass takes about one
    /// call timeout, the healthy leg is renewed, the dead AMF is asked once, and
    /// its legs are kept for the next pass (not dropped).
    ///
    /// REVERT-VERIFIED: with the AMFs renewed one at a time
    /// (`LEG_RENEW_MAX_AMFS` = 1 and no skip), the pass takes ten timeouts and
    /// "about one call timeout" fails.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // the UDM state guard, held across the test
    async fn a_dead_amf_does_not_delay_a_healthy_renewal_2182() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        crate::context::udm_context_init(1024, 4096);
        const TIMEOUT_MS: u64 = 400;
        AMF_CALL_TIMEOUT_MS.store(TIMEOUT_MS, Ordering::Relaxed);
        let hole = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hole_addr = hole.local_addr().unwrap();
        let held = tokio::spawn(async move {
            let mut conns = Vec::new();
            while let Ok((c, _)) = hole.accept().await {
                conns.push(c);
            }
        });
        let now = crate::context::now_unix_secs();
        let (_amf, healthy, seen) = recorder(move |_| {
            SbiResponse::with_status(200)
                .with_json_body(&json!({ "subscription": { "options": {
                    "trigger": "CONTINUOUS",
                    "expiry": nextgcore_sbi::datetime::epoch_to_rfc3339(now + 600),
                }}}))
                .expect("json")
        })
        .await;
        let due_leg = |amf: std::net::SocketAddr, n: &str| {
            let mut sub = UdmEeSubscription::for_ue(
                "imsi-001010000021820",
                "http://nef.example.org/ee-notify",
                json!({
                    "callbackReference": "http://nef.example.org/ee-notify",
                    "monitoringConfigurations": {"1": {"eventType": "LOSS_OF_CONNECTIVITY"}},
                    "reportingOptions": {
                        "expiry": nextgcore_sbi::datetime::epoch_to_rfc3339(now + 600)
                    },
                })
                .to_string(),
            );
            sub.amf_leg = Some(AmfEeLeg {
                subscription_uri: format!("http://{amf}/namf-evts/v1/subscriptions/{n}"),
                change_token: "t".to_string(),
                amf_instance_id: Some("amf".to_string()),
                notify_uri: "http://nef.example.org/ee-notify".to_string(),
                events: vec![json!({ "type": "LOSS_OF_CONNECTIVITY" })],
                expiry: Some(now + 600),
                amf_expiry: Some(now + 60),
            });
            let id = sub.id.clone();
            udm_self().read().unwrap().ee_subscription_insert(sub);
            id
        };
        let dead: Vec<String> = (0..10)
            .map(|i| due_leg(hole_addr, &format!("dead-{i}")))
            .collect();
        let live = due_leg(healthy, "live-2182");

        let started = std::time::Instant::now();
        let renewed = renew_amf_legs(now).await;
        let took = started.elapsed();
        AMF_CALL_TIMEOUT_MS.store(5_000, Ordering::Relaxed);
        held.abort();

        assert_eq!(renewed, 1, "the healthy leg is renewed");
        assert!(
            took < std::time::Duration::from_millis(TIMEOUT_MS * 2),
            "about one call timeout: {took:?}"
        );
        assert_eq!(seen.lock().unwrap().len(), 1);
        assert_eq!(
            stored(&live)
                .and_then(|s| s.amf_leg)
                .and_then(|l| l.amf_expiry),
            Some(now + 600)
        );
        for id in &dead {
            assert_eq!(
                stored(id)
                    .and_then(|s| s.amf_leg)
                    .and_then(|l| l.amf_expiry),
                Some(now + 60),
                "a dead AMF's leg is kept for the next pass"
            );
        }
        for id in dead.iter().chain([&live]) {
            udm_self().read().unwrap().ee_subscription_remove(id);
        }
    }

    /// **#2182** (R42 on #2156): a grant too short for the renewal tick is
    /// renewed on its own timer, at half its remaining time, rather than lapsing
    /// between passes.
    ///
    /// REVERT-VERIFIED: with `renew_soon_if_short` doing nothing, no PATCH
    /// reaches the AMF and "renewed before it lapses" fails.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // the UDM state guard, held across the test
    async fn a_short_grant_is_renewed_on_its_own_timer_2182() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        crate::context::udm_context_init(1024, 4096);
        let now = crate::context::now_unix_secs();
        let (_amf, amf, seen) = recorder(move |_| {
            SbiResponse::with_status(200)
                .with_json_body(&json!({ "subscription": { "options": {
                    "trigger": "CONTINUOUS",
                    "expiry": nextgcore_sbi::datetime::epoch_to_rfc3339(now + 600),
                }}}))
                .expect("json")
        })
        .await;
        let mut sub = UdmEeSubscription::for_ue(
            "imsi-001010000021821",
            "http://nef.example.org/ee-notify",
            json!({
                "callbackReference": "http://nef.example.org/ee-notify",
                "monitoringConfigurations": {"1": {"eventType": "LOSS_OF_CONNECTIVITY"}},
                "reportingOptions": { "expiry": nextgcore_sbi::datetime::epoch_to_rfc3339(now + 600) },
            })
            .to_string(),
        );
        sub.amf_leg = Some(AmfEeLeg {
            subscription_uri: format!("http://{amf}/namf-evts/v1/subscriptions/short"),
            change_token: "t".to_string(),
            amf_instance_id: Some("amf".to_string()),
            notify_uri: "http://nef.example.org/ee-notify".to_string(),
            events: vec![json!({ "type": "LOSS_OF_CONNECTIVITY" })],
            expiry: Some(now + 600),
            amf_expiry: Some(now + 15),
        });
        let id = sub.id.clone();
        udm_self().read().unwrap().ee_subscription_insert(sub);
        // 15 s granted, seen 2 s before it lapses: renewed after the 1 s floor.
        renew_soon_if_short(&id, now + 15, now + 600, now + 13);
        let mut renewed = false;
        for _ in 0..40 {
            if stored(&id)
                .and_then(|s| s.amf_leg)
                .and_then(|l| l.amf_expiry)
                == Some(now + 600)
            {
                renewed = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert!(
            renewed,
            "renewed before it lapses: {:?}",
            seen.lock().unwrap()
        );
        udm_self().read().unwrap().ee_subscription_remove(&id);
    }

    /// A stand-in AMF answering every request with a 600 s grant from `now`,
    /// recording when each arrived; and a subscription for `supi` whose leg at
    /// it holds `granted`.
    async fn short_grant_leg(
        supi: &str,
        granted: u64,
        now: u64,
    ) -> (SbiServer, String, Arc<Mutex<Vec<std::time::Instant>>>) {
        let arrivals: Arc<Mutex<Vec<std::time::Instant>>> = Arc::default();
        let at = arrivals.clone();
        let (server, amf, _seen) = recorder(move |_| {
            at.lock().unwrap().push(std::time::Instant::now());
            SbiResponse::with_status(200)
                .with_json_body(&json!({ "subscription": { "options": {
                    "trigger": "CONTINUOUS",
                    "expiry": nextgcore_sbi::datetime::epoch_to_rfc3339(now + 600),
                }}}))
                .expect("json")
        })
        .await;
        let mut sub = UdmEeSubscription::for_ue(
            supi,
            "http://nef.example.org/ee-notify",
            json!({
                "callbackReference": "http://nef.example.org/ee-notify",
                "monitoringConfigurations": {"1": {"eventType": "LOSS_OF_CONNECTIVITY"}},
                "reportingOptions": { "expiry": nextgcore_sbi::datetime::epoch_to_rfc3339(now + 600) },
            })
            .to_string(),
        );
        sub.amf_leg = Some(AmfEeLeg {
            subscription_uri: format!("http://{amf}/namf-evts/v1/subscriptions/short"),
            change_token: "t".to_string(),
            amf_instance_id: Some("amf".to_string()),
            notify_uri: "http://nef.example.org/ee-notify".to_string(),
            events: vec![json!({ "type": "LOSS_OF_CONNECTIVITY" })],
            expiry: Some(now + 600),
            amf_expiry: Some(granted),
        });
        let id = sub.id.clone();
        udm_self().read().unwrap().ee_subscription_insert(sub);
        (server, id, arrivals)
    }

    /// **#2226** (R42 on #2182): a short-grant timer armed for one grant does
    /// not renew once a newer grant has replaced it on the leg (the tick, or
    /// another timer, renewed it meanwhile). Otherwise every renewal would start
    /// one more timer chain.
    ///
    /// REVERT-VERIFIED: with the timer renewing without checking that the leg
    /// still holds its grant, the AMF gets a modify and "a stale timer does not
    /// renew" fails.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // the UDM state guard, held across the test
    async fn a_timer_for_a_replaced_grant_does_not_renew_2226() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        crate::context::udm_context_init(1024, 4096);
        let now = crate::context::now_unix_secs();
        let (_amf, id, arrivals) = short_grant_leg("imsi-001010000022260", now + 15, now).await;
        // Armed for the 15 s grant, seen 2 s before it lapses: fires after 1 s.
        renew_soon_if_short(&id, now + 15, now + 600, now + 13);
        // A newer grant replaces it before the timer fires.
        let leg = stored(&id).and_then(|s| s.amf_leg).expect("leg");
        set_leg(
            &id,
            Some(AmfEeLeg {
                amf_expiry: Some(now + 300),
                ..leg
            }),
        )
        .await;
        tokio::time::sleep(LEG_RENEW_MIN_DELAY + Duration::from_millis(800)).await;
        let sent = arrivals.lock().unwrap().len();
        let kept = stored(&id)
            .and_then(|s| s.amf_leg)
            .and_then(|l| l.amf_expiry);
        udm_self().read().unwrap().ee_subscription_remove(&id);

        assert_eq!(sent, 0, "a stale timer does not renew");
        assert_eq!(kept, Some(now + 300), "the newer grant stands");
    }

    /// **#2226** (R42 on #2182): a grant whose half-life is under a second (here
    /// 1 s left, so `left / 2` is 0) still waits [`LEG_RENEW_MIN_DELAY`] before
    /// its timer renews, so an AMF cannot set the renewal rate. Then it renews.
    ///
    /// REVERT-VERIFIED: without the floor (`left / 2` alone), the modify arrives
    /// at once and "waits at least the floor" fails.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // the UDM state guard, held across the test
    async fn a_sub_second_timer_waits_the_floor_2226() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        crate::context::udm_context_init(1024, 4096);
        let now = crate::context::now_unix_secs();
        let (_amf, id, arrivals) = short_grant_leg("imsi-001010000022261", now + 1, now).await;
        let armed = std::time::Instant::now();
        renew_soon_if_short(&id, now + 1, now + 600, now);
        let mut first = None;
        for _ in 0..60 {
            if let Some(t) = arrivals.lock().unwrap().first().copied() {
                first = Some(t);
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        udm_self().read().unwrap().ee_subscription_remove(&id);

        let waited = first.map(|t| t - armed).expect("renewed after the floor");
        assert!(
            waited >= LEG_RENEW_MIN_DELAY,
            "waits at least the floor: renewed after {waited:?}"
        );
    }

    /// **#2182** (R42 on #2182): an AMF that grants a leg 0 s, then 1 s on every
    /// later answer, is not chased. Such a grant is taken as the AMF declining
    /// the leg: what it made is unsubscribed, no leg is kept (so the UDM reports
    /// from UECM), and the subscription is asked again only after a backoff that
    /// grows. Over 2.5 s the AMF sees a handful of requests, not hundreds.
    ///
    /// REVERT-VERIFIED: on 7c0094d5 (a 0 s timer re-armed on each 1 s grant),
    /// "bounded" fails with hundreds of renewals; with `grant_too_short` always
    /// `false`, "no leg is kept" fails; with `refuse_short_grant` reconciling at
    /// once instead of after the backoff, "bounded" fails.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM/AMF state
    async fn an_amf_granting_almost_nothing_is_not_chased_2182() {
        let supi = "imsi-001010000021822";
        let _guard = setup(supi);
        let subscribes = Arc::new(AtomicUsize::new(0));
        let counted = subscribes.clone();
        let (_amf, amf_addr, seen) = recorder(move |path: &str| {
            let now = crate::context::now_unix_secs();
            let grant = |left: u64| {
                json!({ "subscription": { "options": {
                    "trigger": "CONTINUOUS",
                    "expiry": nextgcore_sbi::datetime::epoch_to_rfc3339(now + left),
                }}})
            };
            if path == "/namf-evts/v1/subscriptions" {
                let n = counted.fetch_add(1, Ordering::SeqCst);
                // 0 s on the first subscribe, 1 s from then on.
                SbiResponse::with_status(201)
                    .with_header(
                        "location",
                        format!("/namf-evts/v1/subscriptions/s-2182-{n}"),
                    )
                    .with_json_body(&grant(u64::from(n > 0)))
                    .expect("json")
            } else {
                SbiResponse::with_status(200)
                    .with_json_body(&grant(1))
                    .expect("json")
            }
        })
        .await;
        register_amf_instance("amf-2182", amf_addr.port()).await;
        let (_nef, nef, _nef_seen) = nef_stub("nef-2182").await;
        let client = mock_udr();
        assert_eq!(register(supi, "amf-2182", &client).await, 201);
        let now = crate::context::now_unix_secs();
        let mut req = SbiRequest::post(format!("/nudm-ee/v1/{supi}/ee-subscriptions"));
        req.http.content = Some(
            json!({
                "callbackReference": nef,
                "monitoringConfigurations": loc(),
                "reportingOptions": {
                    "expiry": nextgcore_sbi::datetime::epoch_to_rfc3339(now + 600)
                },
            })
            .to_string(),
        );
        let resp = crate::app::handle_ee_subscribe(supi, &crate::app::as_test_consumer(&req)).await;
        assert_eq!(resp.status, 201, "{:?}", resp.http.content);
        let body: Value = serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let id = body["eeSubscription"]["subscriptionId"]
            .as_str()
            .unwrap()
            .to_string();
        wait_idle().await;

        tokio::time::sleep(Duration::from_millis(2_500)).await;
        let requests = seen.lock().unwrap().len();
        let posts = subscribes.load(Ordering::SeqCst);
        let leg = leg_of(&id);
        let backoff = SHORT_GRANT_BACKOFF.current(&id);
        clear(supi);
        SHORT_GRANT_BACKOFF.note_success(&id);

        assert!(
            requests <= 12,
            "bounded: {requests} AMF requests in 2.5 s ({posts} subscribes)"
        );
        assert!(posts >= 2, "asked again after its backoff: {posts}");
        assert!(
            leg.is_none(),
            "no leg is kept on a 0 or 1 s grant, so the UDM reports from UECM: {leg:?}"
        );
        assert!(
            backoff > Some(SHORT_GRANT_BACKOFF_BASE),
            "the backoff grows: {backoff:?}"
        );
    }

    /// An AMF that holds every request until `gate` opens, counting how many
    /// of its (and its siblings') requests are in flight at once in `in_flight`
    /// and the most there ever were in `peak`.
    async fn gated_amf(
        gate: Arc<tokio::sync::Semaphore>,
        in_flight: Arc<AtomicUsize>,
        peak: Arc<AtomicUsize>,
        expiry: u64,
    ) -> (SbiServer, std::net::SocketAddr) {
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        server
            .start(move |_req: SbiRequest| {
                let (gate, in_flight, peak) = (gate.clone(), in_flight.clone(), peak.clone());
                async move {
                    let now = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(now, Ordering::SeqCst);
                    drop(gate.acquire().await.expect("gate"));
                    in_flight.fetch_sub(1, Ordering::SeqCst);
                    SbiResponse::with_status(200)
                        .with_json_body(&json!({ "subscription": { "options": {
                            "trigger": "CONTINUOUS",
                            "expiry": nextgcore_sbi::datetime::epoch_to_rfc3339(expiry),
                        }}}))
                        .expect("json")
                }
            })
            .await
            .expect("stub starts");
        wait_listening(addr).await;
        (server, addr)
    }

    /// **#2182** (R42 minor on #2182): legs at different AMFs are renewed in
    /// parallel, [`LEG_RENEW_MAX_AMFS`] (8) AMFs at once and no more. Nine AMFs,
    /// each holding one due leg and holding its renewal until the test opens
    /// the gate: eight renewals are in flight at once, the ninth is not sent
    /// while they are held, and once the gate opens all nine are renewed.
    ///
    /// #2235: no wall clock. The AMFs used to answer after 300 ms, and the test
    /// timed the pass ("two waves": under 900 ms). On a loaded host the eight
    /// renewals did not all reach their AMFs within 300 ms of the first, so
    /// "renewals overlap, up to the cap" read 6 or 7 (3 of 6 runs at seed 2121,
    /// `--test-threads=1`), and "two waves" failed once in parallel. Overlap and
    /// the cap are now read from the AMFs' in-flight count while they hold.
    ///
    /// REVERT-VERIFIED: with `LEG_RENEW_MAX_AMFS` = 1, "eight renewals in
    /// flight at once" times out (one at a time); with no cap (a semaphore of
    /// 64), "the ninth waits for a slot" fails at 9.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)] // the UDM state guard, held across the test
    async fn legs_at_different_amfs_are_renewed_in_parallel_2182() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        crate::context::udm_context_init(1024, 4096);
        AMF_CALL_TIMEOUT_MS.store(5_000, Ordering::Relaxed);
        // Pinned as numbers, not from the constant, so lowering it fails here.
        const AMFS: usize = 9;
        const CAP: usize = 8;
        let now = crate::context::now_unix_secs();
        let (in_flight, peak) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let mut amfs = Vec::new();
        let mut ids = Vec::new();
        for n in 0..AMFS {
            let (server, addr) =
                gated_amf(gate.clone(), in_flight.clone(), peak.clone(), now + 600).await;
            amfs.push(server);
            let mut sub = UdmEeSubscription::for_ue(
                format!("imsi-00101000002183{n}"),
                "http://nef.example.org/ee-notify",
                json!({
                    "callbackReference": "http://nef.example.org/ee-notify",
                    "monitoringConfigurations": {"1": {"eventType": "LOSS_OF_CONNECTIVITY"}},
                    "reportingOptions": {
                        "expiry": nextgcore_sbi::datetime::epoch_to_rfc3339(now + 600)
                    },
                })
                .to_string(),
            );
            sub.amf_leg = Some(AmfEeLeg {
                subscription_uri: format!("http://{addr}/namf-evts/v1/subscriptions/slow-{n}"),
                change_token: "t".to_string(),
                amf_instance_id: Some(format!("amf-{n}")),
                notify_uri: "http://nef.example.org/ee-notify".to_string(),
                events: vec![json!({ "type": "LOSS_OF_CONNECTIVITY" })],
                expiry: Some(now + 600),
                amf_expiry: Some(now + 60),
            });
            ids.push(sub.id.clone());
            udm_self().read().unwrap().ee_subscription_insert(sub);
        }

        let pass = tokio::spawn(renew_amf_legs(now));
        // Every slot is taken: eight renewals are held at their AMFs at once.
        let all_in = tokio::time::timeout(Duration::from_secs(4), async {
            while in_flight.load(Ordering::SeqCst) < CAP {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        // While they are held, the ninth is not sent. (A pass with no cap sends
        // it at once; this window only lets a broken cap show.)
        tokio::time::sleep(Duration::from_millis(100)).await;
        let held = in_flight.load(Ordering::SeqCst);
        gate.add_permits(AMFS);
        let renewed = pass.await.expect("the pass");
        for id in &ids {
            udm_self().read().unwrap().ee_subscription_remove(id);
        }

        assert!(all_in.is_ok(), "eight renewals in flight at once");
        assert_eq!(held, CAP, "the ninth waits for a slot");
        assert_eq!(renewed, AMFS, "every leg is renewed");
        assert_eq!(peak.load(Ordering::SeqCst), CAP, "never more than the cap");
    }

    /// **#2149** (R42 on #2144): the AMF leg carries the Nudm_EE subscription's
    /// granted expiry (`options.expiry`, TS 29.518 AmfEventMode), so it lapses at
    /// the AMF with it. A refresh moves the leg's expiry by Namf modify: the same
    /// AMF subscription, its expiry moved, no second one.
    ///
    /// REVERT-VERIFIED: with `subscribe_body` sending no `options`, the AMF
    /// subscription's expiry is `None` and "the AMF leg lapses with it" fails;
    /// with the reconcile ignoring an expiry change, "the refresh moves the
    /// AMF leg's expiry" fails.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM/AMF state
    async fn the_amf_leg_lapses_with_its_ee_subscription_2149() {
        let supi = "imsi-001010000002149";
        let _guard = setup(supi);
        let (_amf, _amf_base) = real_amf("amf-2149").await;
        let (_nef, nef, _seen) = nef_stub("nef-2149").await;
        let client = mock_udr();
        assert_eq!(register(supi, "amf-2149", &client).await, 201);
        let now = crate::context::now_unix_secs();
        let at = |s: u64| nextgcore_sbi::datetime::epoch_to_rfc3339(s);
        let mut req = SbiRequest::post(format!("/nudm-ee/v1/{supi}/ee-subscriptions"));
        req.http.content = Some(
            json!({
                "callbackReference": nef,
                "monitoringConfigurations": loc(),
                "reportingOptions": { "expiry": at(now + 600) },
            })
            .to_string(),
        );
        let resp = crate::app::handle_ee_subscribe(supi, &crate::app::as_test_consumer(&req)).await;
        assert_eq!(resp.status, 201, "{:?}", resp.http.content);
        wait_idle().await;
        let body: Value = serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let id = body["eeSubscription"]["subscriptionId"]
            .as_str()
            .unwrap()
            .to_string();
        let amf_expiry = |uri: &str| {
            amf_subscription(uri)
                .and_then(|s| s.expiry)
                .and_then(|e| e.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
        };
        let leg = leg_of(&id).expect("leg");
        assert_eq!(leg.expiry, Some(now + 600));
        assert_eq!(
            amf_expiry(&leg.subscription_uri),
            Some(now + 600),
            "the AMF leg lapses with it"
        );

        let ops = json!([{
            "op": "add", "path": "/reportingOptions", "value": { "expiry": at(now + 1200) }
        }]);
        assert_eq!(ee_patch(supi, &id, ops).await, 204);
        let moved = leg_of(&id).expect("leg");
        assert_eq!(
            moved.subscription_uri, leg.subscription_uri,
            "the same AMF subscription"
        );
        assert_eq!(moved.expiry, Some(now + 1200));
        assert_eq!(
            amf_expiry(&moved.subscription_uri),
            Some(now + 1200),
            "the refresh moves the AMF leg's expiry"
        );
        assert_eq!(
            amf_subscriptions_to(supi, &nef),
            1,
            "no second AMF subscription"
        );
        clear(supi);
    }

    /// **#1449 review 3.** A leg that is no longer at the serving AMF does not
    /// silence the fallback: the UE moves to an AMF this UDM cannot resolve, the
    /// old leg is dropped (and deleted), and the NEF hears the UDM's LoC. The same
    /// holds when the new AMF refuses the subscription.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM/AMF state
    async fn a_stale_leg_does_not_silence_the_fallback() {
        let supi = "imsi-001010000003449";
        let _guard = setup(supi);
        let (_amf, _amf_base) = real_amf("amf-9449").await;
        let (_nef, nef_uri, nef_seen) = nef_stub("n3").await;
        let client = mock_udr();
        assert_eq!(register(supi, "amf-9449", &client).await, 201);
        let id = ee_subscribe(supi, &nef_uri, loc()).await;
        let old = leg_of(&id).expect("leg at amf-9449");

        // Unresolvable new AMF.
        assert_eq!(register(supi, "amf-unknown-3449", &client).await, 200);
        assert!(leg_of(&id).is_none(), "the stale leg is dropped");
        assert!(
            amf_subscription(&old.subscription_uri).is_none(),
            "and deleted at the old AMF"
        );
        let resp = process_amf_deregistration(supi, &client, UecmAccess::ThreeGpp).await;
        assert_eq!(resp.status, 204);
        crate::notify_queue::wait_idle(supi).await;
        assert_eq!(udm_raised(&nef_seen), 1, "the fallback reports the loss");

        // A new AMF that refuses: back at amf-9449 first, then to the refuser.
        assert_eq!(register(supi, "amf-9449", &client).await, 201);
        assert!(leg_of(&id).is_some());
        let (_refuser, refuser_addr, _) = recorder(|_| SbiResponse::with_status(403)).await;
        register_amf_instance("amf-refuses-3449", refuser_addr.port()).await;
        assert_eq!(register(supi, "amf-refuses-3449", &client).await, 200);
        assert!(
            leg_of(&id).is_none(),
            "a refused subscribe drops the stale leg"
        );
        let resp = process_amf_deregistration(supi, &client, UecmAccess::ThreeGpp).await;
        assert_eq!(resp.status, 204);
        crate::notify_queue::wait_idle(supi).await;
        assert_eq!(udm_raised(&nef_seen), 2);
        clear(supi);
    }

    /// **#1449 review 3, the window.** While a reconcile has not yet run after an
    /// AMF change, the leg at the previous AMF does not suppress the UDM's report.
    #[test]
    fn suppression_needs_the_leg_at_the_serving_amf() {
        let mut sub = UdmEeSubscription::for_ue(
            "imsi-001010000006449",
            "http://nef/cb",
            json!({ "callbackReference": "http://nef/cb", "monitoringConfigurations": loc() })
                .to_string(),
        );
        assert!(
            !amf_reports(&sub, "LOSS_OF_CONNECTIVITY", Some("amf-a")),
            "no leg"
        );
        let leg = AmfEeLeg {
            subscription_uri: "http://amf-a/namf-evts/v1/subscriptions/s".to_string(),
            change_token: "t".to_string(),
            amf_instance_id: Some("amf-a".to_string()),
            notify_uri: "http://nef/cb".to_string(),
            events: vec![json!({ "type": "LOSS_OF_CONNECTIVITY" })],
            expiry: None,
            amf_expiry: None,
        };
        sub.amf_leg = Some(leg.clone());
        assert!(amf_reports(&sub, "LOSS_OF_CONNECTIVITY", Some("amf-a")));
        assert!(
            amf_reports(&sub, "LOSS_OF_CONNECTIVITY", None),
            "deregistered: the leg stands"
        );
        assert!(
            !amf_reports(&sub, "LOSS_OF_CONNECTIVITY", Some("amf-b")),
            "another AMF serves"
        );
        assert!(!amf_reports(
            &sub,
            "UE_REACHABILITY_FOR_DATA",
            Some("amf-a")
        ));
        sub.callback_reference = "http://nef2/cb".to_string();
        assert!(
            !amf_reports(&sub, "LOSS_OF_CONNECTIVITY", Some("amf-a")),
            "callback moved"
        );
        sub.callback_reference = "http://nef/cb".to_string();
        sub.amf_leg = Some(AmfEeLeg {
            amf_instance_id: None,
            ..leg
        });
        assert!(
            !amf_reports(&sub, "LOSS_OF_CONNECTIVITY", None),
            "unconfirmed take-over"
        );
    }

    /// **#1449 review 6.** Reconciles racing on one subscription (its subscribe,
    /// UECM registrations, a second explicit one) leave exactly one AMF
    /// subscription, and a PATCH write-back of a clone read earlier does not
    /// restore an older leg.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM/AMF state
    async fn concurrent_reconciles_leave_one_amf_subscription() {
        let supi = "imsi-001010000004449";
        let _guard = setup(supi);
        let (_amf, _amf_base) = real_amf("amf-4449").await;
        let (_nef, nef_uri, _seen) = nef_stub("n4").await;
        let client = mock_udr();
        // Serving AMF known, but no subscription yet.
        let resp = process_amf_registration(
            supi,
            &amf_registration("amf-4449"),
            &client,
            UecmAccess::ThreeGpp,
        )
        .await;
        assert_eq!(resp.status, 201);
        let mut req = SbiRequest::post(format!("/nudm-ee/v1/{supi}/ee-subscriptions"));
        req.http.content = Some(
            json!({ "callbackReference": nef_uri, "monitoringConfigurations": loc() }).to_string(),
        );
        let resp = crate::app::handle_ee_subscribe(supi, &crate::app::as_test_consumer(&req)).await;
        let id: Value = serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let id = id["eeSubscription"]["subscriptionId"]
            .as_str()
            .unwrap()
            .to_string();
        let stale_clone = stored(&id).expect("stored");
        for _ in 0..4 {
            spawn_reconcile(&id);
            on_amf_registered(supi);
        }
        wait_idle().await;
        assert_eq!(
            amf_subscriptions_to(supi, &nef_uri),
            1,
            "exactly one AMF subscription"
        );
        let leg = leg_of(&id).expect("leg");

        {
            let ctx = udm_self();
            let context = ctx.read().expect("context");
            assert!(context.ee_subscription_update(stale_clone));
        }
        assert_eq!(
            leg_of(&id),
            Some(leg),
            "the write-back keeps the stored leg"
        );
        crate::app::handle_ee_unsubscribe(
            supi,
            &id,
            &crate::app::as_test_consumer(&SbiRequest::default()),
        )
        .await;
        assert_eq!(amf_subscriptions_to(supi, &nef_uri), 0);
    }

    /// **#1449 review 1.** Under OAuth2 enforcement the AMF calls carry the
    /// NRF-issued bearer, as every other udmd peer call does. The stub serves the
    /// NRF token endpoint and records the AMF requests.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM/AMF state
    async fn amf_calls_carry_the_oauth2_bearer() {
        let supi = "imsi-001010000001449";
        let _guard = setup(supi);
        let (_stub, addr, seen) = recorder(|path| {
            if path.contains("access-token") || path.contains("oauth2/token") {
                SbiResponse::with_status(200)
                    .with_json_body(&json!({
                        "access_token": "tok-1449",
                        "token_type": "Bearer",
                        "expires_in": 3600,
                    }))
                    .expect("json")
            } else if path.starts_with("/namf-evts/v1/subscriptions/") {
                SbiResponse::with_status(204)
            } else {
                SbiResponse::with_status(201)
                    .with_header("location", "/namf-evts/v1/subscriptions/sub-1449")
            }
        })
        .await;
        *crate::app::OAUTH2_CLIENT_TEST_OVERRIDE
            .write()
            .expect("override") = Some(Arc::new(nextgcore_sbi::oauth::OAuth2Client::new(
            format!("http://127.0.0.1:{}", addr.port()),
            "udm-1449",
            NfType::Udm,
        )));
        register_amf_instance("amf-oauth-1449", addr.port()).await;
        let client = mock_udr();
        assert_eq!(register(supi, "amf-oauth-1449", &client).await, 201);
        let id = ee_subscribe(supi, "http://nef.example.org/notify", loc()).await;
        assert!(leg_of(&id).is_some());
        crate::app::handle_ee_unsubscribe(
            supi,
            &id,
            &crate::app::as_test_consumer(&SbiRequest::default()),
        )
        .await;
        *crate::app::OAUTH2_CLIENT_TEST_OVERRIDE
            .write()
            .expect("override") = None;

        let calls = seen.lock().expect("sink").clone();
        let amf_calls: Vec<_> = calls
            .iter()
            .filter(|(p, _, _)| p.starts_with("/namf-evts/"))
            .collect();
        assert_eq!(amf_calls.len(), 2, "subscribe and delete: {calls:?}");
        for (path, auth, _) in amf_calls {
            assert_eq!(
                auth.as_deref(),
                Some("Bearer tok-1449"),
                "{path} without the bearer"
            );
        }
    }

    /// **#1440, the fallback and #1444.** With no reachable serving AMF the UDM
    /// raises LoC itself on deregistration, as a TS 29.503 §6.4.6.2.17
    /// LossConnectivityReport with a top-level timeStamp.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn without_an_amf_leg_the_udm_reports_loc_with_its_reason() {
        let supi = "imsi-001010000003440";
        let _guard = setup(supi);
        let (_nef, nef_uri, nef_seen) = nef_stub("n6").await;
        let client = mock_udr();
        assert_eq!(register(supi, "amf-unknown-3440", &client).await, 201);
        let id = ee_subscribe(supi, &nef_uri, loc()).await;
        assert!(leg_of(&id).is_none());

        let resp = process_amf_deregistration(supi, &client, UecmAccess::ThreeGpp).await;
        assert_eq!(resp.status, 204);
        crate::notify_queue::wait_idle(supi).await;
        let got = bodies(&nef_seen);
        assert_eq!(got.len(), 1, "{got:?}");
        let report = &got[0]["reportList"][0];
        assert_eq!(report["eventType"], "LOSS_OF_CONNECTIVITY");
        assert_eq!(report["referenceId"], "loc");
        assert!(report["timeStamp"].is_string(), "{report}");
        assert_eq!(
            report["report"],
            json!({ "lossOfConnectReason": "DEREGISTERED" })
        );
        clear(supi);
    }

    /// **#1449 review 4, with amfd's REAL take-over.** The UE's context is
    /// transferred to a target AMF (amfd's real take-over of the
    /// subscription the UDM made); amfd posts SUBSCRIPTION_ID_CHANGE to the UDM's
    /// real SBI handler; the leg moves to the absolute URI amfd reports, and the
    /// source AMF's copy is deleted (review 7). The next UECM registration at the
    /// target confirms it without a second subscribe.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM/AMF state
    async fn amfd_take_over_moves_the_leg() {
        let supi = "imsi-001010000007449";
        let _guard = setup(supi);
        // The UDM's own SBI listener, so amfd's notification reaches the router.
        let (udm_listener, udm_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let udm = SbiServer::on_listener(SbiServerConfig::new(udm_addr), udm_listener);
        udm.start(crate::app::udm_sbi_request_handler)
            .await
            .expect("udm starts");
        wait_listening(udm_addr).await;
        set_notify_base(Some(format!("http://127.0.0.1:{}", udm_addr.port())));
        let (_source, _source_base) = real_amf("amf-src-7449").await;
        let (_nef, nef_uri, _seen) = nef_stub("n7").await;
        let client = mock_udr();
        assert_eq!(register(supi, "amf-src-7449", &client).await, 201);
        let id = ee_subscribe(supi, &nef_uri, loc()).await;
        let old = leg_of(&id).expect("leg at the source AMF");

        // The target AMF receives the context with the subscription in it, as the
        // source AMF holds it.
        let transferred = subscribe_body(
            &stored(&id).expect("stored"),
            &[json!({ "type": "LOSS_OF_CONNECTIVITY" })],
            &old.change_token,
        )["subscription"]
            .clone();
        let ue_context = json!({ "supi": supi, "eventSubscriptionList": [transferred] });
        let taken = nextgcore_amfd::namf_server::take_over_transferred_event_subscriptions(
            supi,
            Some(supi),
            &ue_context,
        );
        assert_eq!(taken.len(), 1);

        let mut moved = None;
        for _ in 0..300 {
            if let Some(leg) = leg_of(&id).filter(|l| l.subscription_uri != old.subscription_uri) {
                moved = Some(leg);
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let moved = moved.expect("amfd's SUBSCRIPTION_ID_CHANGE was accepted");
        let target_base = nextgcore_amfd::sbi_path::advertised_sbi_base();
        assert!(
            moved
                .subscription_uri
                .starts_with(&format!("{target_base}/namf-evts/v1/subscriptions/")),
            "amfd reports the absolute URI: {moved:?}"
        );
        assert_eq!(
            moved.amf_instance_id, None,
            "not yet confirmed at a serving AMF"
        );
        assert!(
            amf_subscription(&moved.subscription_uri).is_some(),
            "the URI names the subscription amfd took over"
        );
        for _ in 0..300 {
            if amf_subscription(&old.subscription_uri).is_none() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            amf_subscription(&old.subscription_uri).is_none(),
            "the source copy is deleted"
        );
        drop(udm);
        clear(supi);
    }

    /// **#1440, the UDM's change endpoint.** Only the token this UDM handed the AMF
    /// moves a leg, only to a Namf_EventExposure subscription URI; a transferred
    /// copy at an AMF the UDM already subscribed at is not adopted.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn subscription_change_moves_the_leg_only_with_its_token() {
        let supi = "imsi-001010000004440";
        let _guard = setup(supi);
        let mut sub = UdmEeSubscription::for_ue(
            supi,
            "http://nef.example.org/notify",
            json!({
                "callbackReference": "http://nef.example.org/notify",
                "monitoringConfigurations": loc(),
            })
            .to_string(),
        );
        // Ports nothing listens on: a best-effort DELETE to them fails at once.
        let (old_port, new_port) = (
            nextgcore_sbi::test_support::down_port(),
            nextgcore_sbi::test_support::down_port(),
        );
        let old = format!(
            "http://127.0.0.1:{}/namf-evts/v1/subscriptions/sub-old",
            old_port.addr().port()
        );
        sub.amf_leg = Some(AmfEeLeg {
            subscription_uri: old.clone(),
            change_token: "tok-4440".to_string(),
            amf_instance_id: Some("amf-old".to_string()),
            notify_uri: "http://nef.example.org/notify".to_string(),
            events: vec![json!({ "type": "LOSS_OF_CONNECTIVITY" })],
            expiry: None,
            amf_expiry: None,
        });
        let id = sub.id.clone();
        {
            let ctx = udm_self();
            ctx.read().expect("context").ee_subscription_insert(sub);
        }
        let change = |token: &str, uri: &str| {
            let mut req = SbiRequest::post(subs_change_path(&id, token));
            req.http.content = Some(
                json!({
                    "subsChangeNotifyCorrelationId": id,
                    "reportList": [{
                        "type": "SUBSCRIPTION_ID_CHANGE",
                        "state": { "active": true },
                        "timeStamp": "2026-11-12T00:00:00Z",
                        "subscriptionId": uri,
                    }],
                })
                .to_string(),
            );
            req
        };
        let new = format!(
            "http://127.0.0.1:{}/namf-evts/v1/subscriptions/sub-new",
            new_port.addr().port()
        );
        let resp = crate::app::udm_sbi_request_handler(change("forged", &new)).await;
        assert_eq!(resp.status, 404, "a wrong token is refused");
        let resp =
            crate::app::udm_sbi_request_handler(change("tok-4440", "http://evil.example/x")).await;
        assert_eq!(
            resp.status, 400,
            "only a Namf_EventExposure subscription URI"
        );
        let resp = crate::app::udm_sbi_request_handler(change(
            "tok-4440",
            "/namf-evts/v1/subscriptions/sub-relative",
        ))
        .await;
        assert_eq!(resp.status, 400, "only an absolute one (§6.2.6.2.5)");
        assert_eq!(leg_of(&id).map(|l| l.subscription_uri), Some(old));

        let resp = crate::app::udm_sbi_request_handler(change("tok-4440", &new)).await;
        assert_eq!(resp.status, 204);
        assert_eq!(
            leg_of(&id).map(|l| l.subscription_uri),
            Some(new.clone()),
            "the leg follows the subscription to the new AMF"
        );

        // A second id at the SAME AMF is a duplicate of the one held: kept as is.
        let dup = format!(
            "http://127.0.0.1:{}/namf-evts/v1/subscriptions/sub-dup",
            new_port.addr().port()
        );
        let resp = crate::app::udm_sbi_request_handler(change("tok-4440", &dup)).await;
        assert_eq!(resp.status, 204);
        assert_eq!(leg_of(&id).map(|l| l.subscription_uri), Some(new));
        clear(supi);
    }

    /// **#1421.** Behind an OAuth2-required listener, the AMF's token-less
    /// subscription-change notification reaches the handler on the leg's change
    /// token and moves the leg. A forged or missing token, and a service request
    /// without a bearer, are refused 401 before the router and move nothing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn an_oauth2_listener_admits_the_subscription_change_on_its_token_only() {
        let supi = "imsi-001010000014210";
        let _guard = setup(supi);
        let mut sub = UdmEeSubscription::for_ue(
            supi,
            "http://nef.example.org/notify",
            json!({
                "callbackReference": "http://nef.example.org/notify",
                "monitoringConfigurations": loc(),
            })
            .to_string(),
        );
        let (old_port, new_port) = (
            nextgcore_sbi::test_support::down_port(),
            nextgcore_sbi::test_support::down_port(),
        );
        let old = format!(
            "http://127.0.0.1:{}/namf-evts/v1/subscriptions/sub-old",
            old_port.addr().port()
        );
        let token = uuid::Uuid::new_v4().simple().to_string();
        sub.amf_leg = Some(AmfEeLeg {
            subscription_uri: old.clone(),
            change_token: token.clone(),
            amf_instance_id: Some("amf-old".to_string()),
            notify_uri: "http://nef.example.org/notify".to_string(),
            events: vec![json!({ "type": "LOSS_OF_CONNECTIVITY" })],
            expiry: None,
            amf_expiry: None,
        });
        let id = sub.id.clone();
        {
            let ctx = udm_self();
            ctx.read().expect("context").ee_subscription_insert(sub);
        }

        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let mut cfg = nextgcore_sbi::server::SbiServerConfig::new(addr)
            .with_oauth2_callback_exemptions(crate::app::oauth2_callback_exemptions());
        cfg.require_oauth2 = true;
        cfg.oauth2_jwks = Some(json!({"keys": []}));
        let server = nextgcore_sbi::server::SbiServer::on_listener(cfg, listener);
        server
            .start(crate::app::udm_sbi_request_handler)
            .await
            .expect("server start");
        let client = nextgcore_sbi::client::SbiClient::with_host_port("127.0.0.1", addr.port());
        let new = format!(
            "http://127.0.0.1:{}/namf-evts/v1/subscriptions/sub-new",
            new_port.addr().port()
        );
        let body = json!({
            "subsChangeNotifyCorrelationId": id,
            "reportList": [{
                "type": "SUBSCRIPTION_ID_CHANGE",
                "state": { "active": true },
                "timeStamp": "2026-11-15T00:00:00Z",
                "subscriptionId": new,
            }],
        })
        .to_string();
        let send = |req: SbiRequest| {
            let client = &client;
            async move {
                tokio::time::timeout(std::time::Duration::from_secs(5), client.send_request(req))
                    .await
                    .expect("bounded")
                    .expect("response")
                    .status
            }
        };
        let post =
            |path: String| SbiRequest::post(path).with_body(body.clone(), "application/json");

        let forged = uuid::Uuid::new_v4().simple().to_string();
        assert_eq!(send(post(subs_change_path(&id, &forged))).await, 401);
        assert_eq!(
            send(post(format!(
                "/nudm-callback/v1/{id}/{SUBS_CHANGE_SEGMENT}"
            )))
            .await,
            401
        );
        assert_eq!(send(post(subs_change_path("ee-other", &token))).await, 401);
        assert_eq!(
            send(SbiRequest::get(format!("/nudm-sdm/v2/{supi}/am-data"))).await,
            401
        );
        assert_eq!(leg_of(&id).map(|l| l.subscription_uri), Some(old));

        assert_eq!(send(post(subs_change_path(&id, &token))).await, 204);
        assert_eq!(
            leg_of(&id).map(|l| l.subscription_uri),
            Some(new),
            "the admitted notification moves the leg"
        );
        server.stop().await.expect("stop");
        clear(supi);
    }

    /// **#1421.** The server the composition root builds registers the
    /// subscription-change callback exemption.
    #[test]
    fn the_udm_server_registers_its_callback_exemptions() {
        let server = crate::app::sbi_server(nextgcore_sbi::server::SbiServerConfig::new(
            std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
        ));
        let routes: Vec<String> = server
            .config()
            .oauth2_callback_exemptions
            .iter()
            .map(|e| e.route())
            .collect();
        assert_eq!(
            routes,
            [
                "POST /nudm-callback/v1/{var}/ee-amf-subs-change/{token}",
                // #1775: the UDR's am-data DataChangeNotify.
                "POST /nudm-callback/v1/{var}/udr-data-change/{token}",
                // #2979: the UDR's DataRestorationNotification.
                "POST /nudm-callback/v1/udr-data-restoration/{token}",
            ]
        );
    }

    /// **#1449 review 10.** Forged subscription-change calls (unknown ids, and a
    /// real id with a wrong token) are refused without creating a lock entry, so
    /// wire input cannot grow the lock map.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn forged_subscription_changes_leave_the_lock_map_unchanged() {
        let supi = "imsi-001010000010449";
        let _guard = setup(supi);
        let mut sub = UdmEeSubscription::for_ue(
            supi,
            "http://nef.example.org/notify",
            json!({ "callbackReference": "http://nef.example.org/notify", "monitoringConfigurations": loc() })
                .to_string(),
        );
        sub.amf_leg = Some(AmfEeLeg {
            subscription_uri: "http://127.0.0.1:9/namf-evts/v1/subscriptions/s".to_string(),
            change_token: "tok-10449".to_string(),
            amf_instance_id: Some("amf-10449".to_string()),
            notify_uri: "http://nef.example.org/notify".to_string(),
            events: vec![json!({ "type": "LOSS_OF_CONNECTIVITY" })],
            expiry: None,
            amf_expiry: None,
        });
        let id = sub.id.clone();
        udm_self()
            .read()
            .expect("context")
            .ee_subscription_insert(sub);
        let before = leg_lock_count();
        let post = |path: String| {
            let mut req = SbiRequest::post(path);
            req.http.content = Some(json!({ "reportList": [] }).to_string());
            req
        };
        for n in 0..1000 {
            let resp = crate::app::udm_sbi_request_handler(post(subs_change_path(
                &format!("forged-{n}"),
                "x",
            )))
            .await;
            assert_eq!(resp.status, 404);
        }
        let resp = crate::app::udm_sbi_request_handler(post(subs_change_path(&id, "wrong"))).await;
        assert_eq!(resp.status, 404);
        assert_eq!(
            leg_lock_count(),
            before,
            "forged calls must not add lock entries"
        );
        clear(supi);
    }

    /// **#1449 review 11.** NRF discovery of an unknown serving AMF runs under the
    /// same cap as the AMF calls: an NRF that never answers does not hold the
    /// subscription's lock for the client's 30 s default.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn a_silent_nrf_is_bounded_by_the_amf_call_cap() {
        let supi = "imsi-001010000011449";
        let _guard = setup(supi);
        AMF_CALL_TIMEOUT_MS.store(300, Ordering::Relaxed);
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let ctx = global_context();
        ctx.set_nrf_uri(format!("http://{}", silent.local_addr().expect("addr")))
            .await;
        let client = mock_udr();
        let id = ee_subscribe(supi, "http://nef.example.org/notify", loc()).await;
        let resp = process_amf_registration(
            supi,
            &amf_registration("amf-undiscovered-11449"),
            &client,
            UecmAccess::ThreeGpp,
        )
        .await;
        assert_eq!(resp.status, 201);
        let started = std::time::Instant::now();
        wait_idle().await;
        let took = started.elapsed();
        // The process-wide NRF URI cannot be unset: leave it at a refused port, which
        // fails at once exactly as "no NRF" does for every later test.
        ctx.set_nrf_uri(format!(
            "http://127.0.0.1:{}",
            nextgcore_sbi::test_support::refused_port()
        ))
        .await;
        assert!(
            took < Duration::from_secs(2),
            "the discovery must give up at the cap: took {took:?}"
        );
        assert!(leg_of(&id).is_none());
        drop(silent);
        clear(supi);
    }

    #[test]
    fn uri_helpers() {
        assert_eq!(
            authority("http://10.0.0.1:7777/namf-evts/v1/subscriptions/x"),
            Some("http://10.0.0.1:7777")
        );
        assert_eq!(
            authority("https://amf.example:443"),
            Some("https://amf.example:443")
        );
        assert_eq!(authority("ftp://x"), None);
        assert_eq!(
            split_uri("http://10.0.0.1:7777/namf-evts/v1/subscriptions/x"),
            Some((
                "10.0.0.1".to_string(),
                7777,
                "/namf-evts/v1/subscriptions/x".to_string()
            ))
        );
        assert_eq!(
            split_uri("http://amf/p"),
            Some(("amf".to_string(), 80, "/p".to_string()))
        );
        assert_eq!(split_uri("x://amf/p"), None);
        assert_eq!(
            split_uri("http://[::1]:8080/p"),
            Some(("::1".to_string(), 8080, "/p".to_string()))
        );
        assert!(tokens_equal("abc", "abc"));
        assert!(!tokens_equal("abc", "abd"));
        assert!(!tokens_equal("abc", "ab"));
        assert!(is_supi("imsi-001010000000001"));
        assert!(!is_supi("anyUE"));
        assert!(!is_supi("msisdn-491700000001"));
    }
}
