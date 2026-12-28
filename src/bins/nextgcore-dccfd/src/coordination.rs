//! Producer-subscription coordination — the DCCF's defining function (#112).
//!
//! TS 23.288 §5A.2: the DCCF collects from a producer **once** and shares the
//! data with every analytics consumer that asked for it, instead of each
//! consumer subscribing to the producer directly. Without this the DCCF is a
//! passive callback registry: it adds a hop and reduces no signalling.
//!
//! # Flow
//!
//! On a consumer subscribe:
//!
//! 1. the source is the NF the consumer names (`targetNfId`); without one, an
//!    NWDAF that registered the same analytics with `Ndccf_ContextManagement`,
//!    else the only NF of the source type the NRF knows ([`resolve_scope`]);
//! 2. a producer subscription with an equal data specification at that source is
//!    **reused** (the whole point, TS 23.288 §5A.2);
//! 3. otherwise the DCCF subscribes at the source's event exposure service with
//!    the consumer's data specification and its own callback, and records the
//!    resource URI, refcounted by consumer, so the last consumer to unsubscribe
//!    deletes it.
//!
//! A subscription no source serves is refused, never answered 201 (#2899).
//!
//! # Off by default
//!
//! Gated behind `--coordination` / `DCCF_COORDINATION` / `dccf.coordination`,
//! default **off** (#2897). While it is off the DCCF has nothing to deliver: its
//! services are not registered at the NRF and requests for them are answered 501.
//! A runtime switch, not a cargo feature, so CI compiles and tests both states.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use nextgcore_sbi::client::SbiClient;

use nextgcore_sbi::callback_auth::CallbackToken;

use crate::context::{
    dccf_context_abandon_producer_sub, dccf_context_claim_producer_sub,
    dccf_context_record_producer_sub, ProducerClaim,
};
use crate::data_mgmt::{
    data_specification, ends_by_itself, wants_report_at_once, DataManagementSubsc, DataSource,
    SourceError, SubscriptionScope,
};
use nextgcore_sbi::message::SbiResponse;
use nextgcore_sbi::server::send_error;

/// Is coordination enabled for this process?
static COORDINATION_ENABLED: AtomicBool = AtomicBool::new(false);

/// The path prefix of the `notificationURI` this DCCF hands a producer (#1518):
/// `{apiRoot}{PRODUCER_NOTIFY_PREFIX}/{token}`. Its last segment is in
/// `nextgcore_sbi::log_redact::CALLBACK_TOKEN_SEGMENTS`.
pub const PRODUCER_NOTIFY_PREFIX: &str = "/ndccf-datamanagement/v1/notify/dccf-data-notify";

/// The `notificationURI` for the producer subscription holding `token` (#1518).
pub fn producer_notify_uri(own_api_root: &str, token: &CallbackToken) -> String {
    format!(
        "{}{PRODUCER_NOTIFY_PREFIX}/{}",
        own_api_root.trim_end_matches('/'),
        token.as_str()
    )
}

/// The NRF to resolve producers through, and this DCCF's own apiRoot.
static COORDINATION_CONFIG: std::sync::RwLock<Option<CoordinationConfig>> =
    std::sync::RwLock::new(None);

/// What the coordination path needs to reach the NRF and to be called back.
#[derive(Debug, Clone)]
pub struct CoordinationConfig {
    /// NRF root, e.g. `http://127.0.0.1:7777`.
    pub nrf_uri: String,
    /// This DCCF's own apiRoot, e.g. `http://10.0.0.9:7777`. Producers are handed
    /// `notificationURI`s under it, each with its subscription's token (#1518), so
    /// their data arrives here rather than at the consumer.
    pub own_api_root: String,
    /// This DCCF's NF instance ID, which the AMF and the SMF want in a subscription.
    pub nf_instance_id: String,
}

/// Enable coordination with the given config (called once at startup).
pub fn enable_coordination(config: CoordinationConfig) {
    *COORDINATION_CONFIG
        .write()
        .unwrap_or_else(|e| e.into_inner()) = Some(config);
    COORDINATION_ENABLED.store(true, Ordering::SeqCst);
    log::info!("[DCCF] producer-subscription coordination ENABLED (TS 23.288 §5A.2)");
}

/// Coordinate nothing more: the shutdown has begun.
pub fn disable() {
    COORDINATION_ENABLED.store(false, Ordering::SeqCst);
}

/// The apiRoot producers send to, while coordination is on.
pub fn own_api_root() -> Option<String> {
    config().map(|c| c.own_api_root)
}

/// Whether coordination is enabled.
pub fn coordination_enabled() -> bool {
    COORDINATION_ENABLED.load(Ordering::SeqCst)
}

/// Test-only: set the config and toggle without going through startup.
///
/// The switch is process-global, so the caller must hold
/// `context::GLOBAL_TEST_LOCK`; this panics when the lock is free (#1822 item 3).
#[cfg(test)]
#[track_caller]
pub fn set_coordination_for_test(config: Option<CoordinationConfig>) {
    if crate::context::GLOBAL_TEST_LOCK.try_lock().is_ok() {
        panic!(
            "the coordination switch was flipped with GLOBAL_TEST_LOCK free: take it in \
             this test (#1822)"
        );
    }
    match config {
        Some(c) => {
            // Replaced per test: each runs its own loopback NRF.
            *COORDINATION_CONFIG
                .write()
                .unwrap_or_else(|e| e.into_inner()) = Some(c);
            COORDINATION_ENABLED.store(true, Ordering::SeqCst);
        }
        None => COORDINATION_ENABLED.store(false, Ordering::SeqCst),
    }
    WITHOUT_PRODUCER.store(false, Ordering::SeqCst);
}

/// Test-only: accept subscriptions without signalling a producer, for the tests of
/// the consumer's side. Until the next [`set_coordination_for_test`].
#[cfg(test)]
static WITHOUT_PRODUCER: AtomicBool = AtomicBool::new(false);

#[cfg(test)]
#[track_caller]
pub fn accept_without_producer_for_test() {
    set_coordination_for_test(None);
    WITHOUT_PRODUCER.store(true, Ordering::SeqCst);
}

/// Whether subscriptions are taken without a producer: never outside tests.
fn without_producer() -> bool {
    #[cfg(test)]
    return WITHOUT_PRODUCER.load(Ordering::SeqCst);
    #[cfg(not(test))]
    false
}

/// Whether this DCCF takes subscriptions and data collection profiles.
pub fn accepting() -> bool {
    coordination_enabled() || without_producer()
}

/// The current coordination config, when enabled.
fn config() -> Option<CoordinationConfig> {
    coordination_enabled()
        .then(|| {
            COORDINATION_CONFIG
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
        })
        .flatten()
}

/// Why a subscription is refused (TS 23.288 §8.2.2: "When the subscription is not
/// accepted: An error response").
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// Coordination is switched off.
    Disabled,
    /// No service of this DCCF collects from the source of the request.
    Unsupported(String),
    /// The request does not lead to one source: none is registered or named, there is more
    /// than one, or it offers no event exposure.
    NoProducer(String),
    /// The source or the NRF did not answer, or refused.
    ProducerFailed(String),
}

impl Refusal {
    /// The error answer to the consumer.
    pub fn response(&self) -> SbiResponse {
        match self {
            Self::Disabled => send_error(
                501,
                "Not Implemented",
                "Data collection coordination is not enabled at this DCCF",
                None,
            ),
            Self::Unsupported(why) => send_error(501, "Not Implemented", why, None),
            // TS 29.574 Table 5.1.7.3-1.
            Self::NoProducer(why) => send_error(
                400,
                "Bad Request",
                why,
                Some("SUBSCRIPTION_CANNOT_BE_SERVED"),
            ),
            Self::ProducerFailed(why) => send_error(502, "Bad Gateway", why, None),
        }
    }
}

impl From<SourceError> for Refusal {
    fn from(error: SourceError) -> Self {
        match error {
            SourceError::NotSupported(name) => {
                Self::Unsupported(format!("this DCCF does not collect the data of {name}"))
            }
            SourceError::Unclear => {
                Self::NoProducer("dataSub must have the subscription for one source".to_string())
            }
        }
    }
}

/// The scope of `sub` with the source its data is collected from (TS 23.288 §5A.2:
/// the DCCF determines it when the request does not name it).
pub async fn resolve_scope(sub: &DataManagementSubsc) -> Result<SubscriptionScope, Refusal> {
    let mut scope = SubscriptionScope::from_subsc(sub);
    let (source, spec) = data_specification(sub)?;
    // A notification reaches a consumer by its event.
    if scope.events.is_empty() {
        let why = "the subscription names no event";
        return Err(Refusal::NoProducer(why.to_string()));
    }
    if without_producer() {
        return Ok(scope);
    }
    let cfg = config().ok_or(Refusal::Disabled)?;
    if ends_by_itself(&spec) || wants_report_at_once(&spec) {
        scope.own = Some(uuid::Uuid::new_v4().to_string());
    }
    if sub.target_nf_id.is_some() {
        return Ok(scope);
    }
    let set = sub.target_nf_set_id.as_deref();
    let collecting = match set {
        None => crate::profiles::collector_of(&scope.spec),
        Some(_) => None,
    };
    scope.target = Some(match collecting {
        Some(nwdaf) => nwdaf,
        None => discover_producer(&cfg.nrf_uri, source, set).await?,
    });
    Ok(scope)
}

/// Ensure a producer subscription exists for `scope`, creating one only if no
/// existing subscription already covers it. Returns once the producer has it, with the
/// reports of its answer ([`DataSource::reports_in`]), or with the reason why the consumer
/// gets no data (#2899).
pub async fn ensure_producer_subscription(
    consumer_id: &str,
    scope: &SubscriptionScope,
    sub: &DataManagementSubsc,
) -> Result<serde_json::Value, Refusal> {
    if without_producer() {
        return Ok(serde_json::Value::Null);
    }
    let cfg = config().ok_or(Refusal::Disabled)?;
    let (source, spec) = data_specification(sub)?;
    // Reuse first: this is the whole point of the DCCF, so it must be checked
    // before any producer signalling. A claim that needs a create holds the
    // subscription in flight, so a concurrent consumer of the same scope reuses it.
    let target = scope.target.clone();
    let (notify_token, claim_seq) =
        match dccf_context_claim_producer_sub(consumer_id, scope, target.as_deref()) {
            ProducerClaim::Reused {
                producer_id,
                mut created,
            } => {
                // Still in flight: this consumer gets the outcome of that create.
                return match created.wait_for(|created| *created).await {
                    Ok(_) => Ok(serde_json::Value::Null),
                    Err(_) => Err(Refusal::ProducerFailed(format!(
                        "NF {producer_id} did not accept the subscription"
                    ))),
                };
            }
            ProducerClaim::NoProducer => {
                return Err(Refusal::NoProducer("no data source is named".to_string()));
            }
            ProducerClaim::NeedsCreate {
                notify_token,
                claim_seq,
            } => (notify_token, claim_seq),
        };
    // From here every exit, an await cancelled included, records or abandons this
    // claim.
    let claim = InFlightClaim {
        scope: scope.clone(),
        claim_seq,
        armed: true,
    };
    // #1755: the discovery, the producer POST and its commit run on a task that owns
    // the claim, NOT in the consumer's request future. That future is dropped when
    // the consumer's client goes away; dropping it mid-POST used to drop the claim
    // after the producer had accepted, so the claim was abandoned and its token
    // forgotten while the producer subscription lived on, recorded nowhere and
    // deleted by no one. Now the task reads the producer's answer whatever the
    // consumer does, and commits it (or deletes a 201 no claim wants, below).
    let task = crate::spawn_detached(create_producer_subscription(
        cfg,
        claim,
        target.unwrap_or_default(),
        notify_token,
        source,
        spec,
    ));
    match task.await {
        Ok(outcome) => outcome,
        Err(e) => Err(Refusal::ProducerFailed(format!(
            "producer coordination task failed: {e}"
        ))),
    }
}

/// #1755: everything after the claim: discover the producer, POST the subscription
/// and commit it. Owns `claim`, so every exit of this task records or abandons it.
async fn create_producer_subscription(
    cfg: CoordinationConfig,
    claim: InFlightClaim,
    target: String,
    notify_token: CallbackToken,
    source: DataSource,
    spec: serde_json::Value,
) -> Result<serde_json::Value, Refusal> {
    let created = async {
        let profile = fetch_nf_profile(&cfg.nrf_uri, &target).await?;
        let service = source.service_name();
        let api_root = event_exposure_endpoint(&profile, service).ok_or_else(|| {
            Refusal::NoProducer(format!("NF {target} offers no {service} service"))
        })?;
        // The consumer's own data specification under this DCCF's callback: the DCCF
        // subscribes on its behalf, it does not invent a subscription.
        let body = source.subscribe_body(
            spec,
            &producer_notify_uri(&cfg.own_api_root, &notify_token),
            // Not the ID of a consumer's subscription: others can read this at the producer.
            &format!("dccf-{}", uuid::Uuid::new_v4()),
            &cfg.nf_instance_id,
        );
        post_producer_subscription(&api_root, service, &body)
            .await
            .map_err(Refusal::ProducerFailed)
    }
    .await;
    match created {
        Ok((resource_uri, answer)) => {
            claim.committed(resource_uri);
            Ok(source.reports_in(&answer))
        }
        Err(refusal) => {
            log::warn!("[DCCF] no producer subscription on {target}: {refusal:?}");
            Err(refusal)
        }
    }
}

/// A producer-subscription claim held in flight (#1747 review). Dropped without
/// [`InFlightClaim::committed`] (the create failed, or the future running it was
/// cancelled) it abandons the claim, so the scope can be claimed again rather than
/// being reused forever by consumers no producer subscription serves.
struct InFlightClaim {
    scope: SubscriptionScope,
    claim_seq: u64,
    /// Cleared once committed: drop then leaves the entry alone.
    armed: bool,
}

impl InFlightClaim {
    /// The producer created it at `resource_uri`: record it. When the claim went
    /// while the create was in flight (every consumer left, or the scope was
    /// claimed anew), delete it at the producer instead, on its own task so that
    /// cancelling this future cannot leak it.
    fn committed(mut self, resource_uri: String) {
        self.armed = false;
        if !dccf_context_record_producer_sub(&self.scope, self.claim_seq, resource_uri.clone()) {
            log::info!(
                "[DCCF] producer subscription {resource_uri} created for a claim no longer \
                 held; deleting it"
            );
            crate::spawn_detached(async move { delete_producer_subscription(&resource_uri).await });
        }
    }
}

impl Drop for InFlightClaim {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let left = dccf_context_abandon_producer_sub(&self.scope, self.claim_seq);
        if !left.is_empty() {
            log::warn!(
                "[DCCF] producer subscription for {} consumer(s) {left:?} not created; they \
                 are refused",
                left.len()
            );
        }
    }
}

/// The waits before a DELETE at the producer is tried again (#2901).
const DELETE_RETRIES: [Duration; 3] = [
    Duration::from_secs(1),
    Duration::from_secs(5),
    Duration::from_secs(30),
];

/// Delete a producer subscription that has lost its last consumer. One that fails
/// for now is tried again in the background.
pub async fn delete_producer_subscription(resource_uri: &str) {
    if try_delete(resource_uri).await {
        return;
    }
    let resource_uri = resource_uri.to_string();
    crate::spawn_detached(async move {
        for wait in DELETE_RETRIES {
            tokio::time::sleep(wait).await;
            if try_delete(&resource_uri).await {
                return;
            }
        }
        log::error!("[DCCF] producer subscription {resource_uri} stays at the producer");
    });
}

/// One DELETE. `false` when it is worth another try: no answer, or a 5xx.
async fn try_delete(resource_uri: &str) -> bool {
    let Some((host, port, path)) = split_uri(resource_uri) else {
        log::warn!("[DCCF] cannot delete producer subscription: unparseable URI {resource_uri}");
        return true;
    };
    let client = producer_client(&host, port, path.trim_start_matches('/'));
    match client.delete(&path).await {
        Ok(resp) => {
            log::info!(
                "[DCCF] deleted producer subscription {resource_uri} -> status={}",
                resp.status
            );
            resp.status < 500
        }
        Err(e) => {
            log::warn!("[DCCF] deleting producer subscription {resource_uri} failed: {e}");
            false
        }
    }
}

/// `GET {nrf}{path}` as JSON, with the status when it is not 200.
async fn nrf_get(nrf_uri: &str, path: &str) -> Result<serde_json::Value, NrfError> {
    // #1617: the NRF client TLS (https + this NF's certificate) for an https
    // NRF URI or the production profile.
    let client = SbiClient::for_nrf_uri(nrf_uri)
        .ok_or_else(|| NrfError::Failed(format!("unparseable NRF URI {nrf_uri}")))?;
    let resp = client
        .get(path)
        .await
        .map_err(|e| NrfError::Failed(format!("the NRF did not answer: {e}")))?;
    match resp.status {
        200 => serde_json::from_str(resp.http.content.as_deref().unwrap_or("{}"))
            .map_err(|e| NrfError::Failed(format!("unparseable answer of the NRF: {e}"))),
        404 => Err(NrfError::NotFound),
        status => Err(NrfError::Failed(format!("the NRF answered {status}"))),
    }
}

enum NrfError {
    NotFound,
    Failed(String),
}

/// The one NF of `source`'s type at the NRF, or one of the NF set `set`: the members
/// of a set are interchangeable (TS 23.501 §5.21.3), other instances are not.
async fn discover_producer(
    nrf_uri: &str,
    source: DataSource,
    set: Option<&str>,
) -> Result<String, Refusal> {
    let nf_type = source.nf_type();
    let mut path = format!(
        "/nnrf-disc/v1/nf-instances?target-nf-type={nf_type}&requester-nf-type=DCCF\
         &service-names={}",
        source.service_name()
    );
    if let Some(set) = set {
        path.push_str("&target-nf-set-id=");
        path.push_str(&nextgcore_sbi::uri_encode::encode_query_value(set));
    }
    let found = match nrf_get(nrf_uri, &path).await {
        Ok(found) => found,
        Err(NrfError::NotFound) => serde_json::Value::Null,
        Err(NrfError::Failed(why)) => return Err(Refusal::ProducerFailed(why)),
    };
    let ids: Vec<&str> = found
        .get("nfInstances")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter_map(|nf| nf.get("nfInstanceId")?.as_str())
        .collect();
    match (ids.as_slice(), set) {
        ([], _) => Err(Refusal::NoProducer(format!(
            "the NRF knows no {nf_type} for this request"
        ))),
        ([one], _) | ([one, ..], Some(_)) => Ok((*one).to_string()),
        (_, None) => Err(Refusal::NoProducer(format!(
            "there is more than one {nf_type}: targetNfId or targetNfSetId is needed"
        ))),
    }
}

/// How often the NFs that registered a data collection profile are looked up.
const PROFILE_SWEEP_INTERVAL: Duration = Duration::from_secs(300);

/// Drop the data collection profiles of NFs that have left the network (#2909).
pub async fn sweep_profiles_forever() {
    loop {
        tokio::time::sleep(PROFILE_SWEEP_INTERVAL).await;
        sweep_profiles().await;
    }
}

/// One round: only an NF the NRF does not know has left; an NRF that does not answer
/// says nothing about it.
pub async fn sweep_profiles() {
    let Some(cfg) = config() else {
        return;
    };
    for nf in crate::profiles::registered_nfs() {
        let path = format!("/nnrf-nfm/v1/nf-instances/{nf}");
        match nrf_get(&cfg.nrf_uri, &path).await {
            Ok(_) => {}
            Err(NrfError::NotFound) => {
                let dropped = crate::profiles::drop_of(&nf);
                log::info!(
                    "[DCCF] NF {nf} left the network: {dropped} collection profile(s) dropped"
                );
            }
            Err(NrfError::Failed(why)) => {
                log::warn!("[DCCF] collection profiles not checked: {why}");
                return;
            }
        }
    }
}

/// Whether an id of a consumer's request can be used as one path segment at the NRF.
pub fn is_nf_instance_id(id: &str) -> bool {
    !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// `GET {nrf}/nnrf-nfm/v1/nf-instances/{nfInstanceId}` — TS 29.510 NF profile
/// retrieval. Returns the profile JSON.
async fn fetch_nf_profile(
    nrf_uri: &str,
    nf_instance_id: &str,
) -> Result<serde_json::Value, Refusal> {
    if !is_nf_instance_id(nf_instance_id) {
        return Err(Refusal::NoProducer(
            "targetNfId is not an NF instance ID".to_string(),
        ));
    }
    match nrf_get(
        nrf_uri,
        &format!("/nnrf-nfm/v1/nf-instances/{nf_instance_id}"),
    )
    .await
    {
        Ok(profile) => Ok(profile),
        Err(NrfError::NotFound) => Err(Refusal::NoProducer(format!(
            "NF {nf_instance_id} is not registered"
        ))),
        Err(NrfError::Failed(why)) => Err(Refusal::ProducerFailed(why)),
    }
}

/// The apiRoot of `service_name` in an NF profile.
fn event_exposure_endpoint(profile: &serde_json::Value, service_name: &str) -> Option<String> {
    let services = profile.get("nfServices").and_then(|v| v.as_array())?;
    let service = services
        .iter()
        .find(|s| s.get("serviceName").and_then(|n| n.as_str()) == Some(service_name))?;

    // apiRoot: prefer the service's own ipEndPoints, then the profile's
    // addresses. A profile with neither is not reachable and is skipped rather
    // than dialled at a guessed port.
    let scheme = service
        .get("scheme")
        .and_then(|s| s.as_str())
        .unwrap_or("http");
    // #1324: the endpoint's IPv4 or IPv6 address, else the service's or the NF's
    // (IPv4, IPv6, FQDN); an IPv6 host is bracketed in the URI.
    let addr = nextgcore_sbi::nf_addressing::service_host(profile, Some(service))?;
    let port = nextgcore_sbi::nf_addressing::service_port(Some(service)).unwrap_or(80);
    Some(format!(
        "{scheme}://{}",
        nextgcore_sbi::uri_encode::uri_authority(&addr, port)
    ))
}

/// POST the subscription to the producer's event-exposure service. Returns the
/// created resource as an absolute URI: a relative `Location` is under `api_root`
/// (#2901), with the body of the answer. A 201 without a `Location` is an error, since
/// nothing could delete it.
async fn post_producer_subscription(
    api_root: &str,
    service_name: &str,
    body: &serde_json::Value,
) -> Result<(String, serde_json::Value), String> {
    let Some((host, port, _)) = split_uri(api_root) else {
        return Err(format!("unparseable producer apiRoot {api_root}"));
    };
    let client = producer_client(&host, port, service_name);
    let path = format!("/{service_name}/v1/subscriptions");
    let resp = client
        .post_json(&path, body)
        .await
        .map_err(|e| e.to_string())?;
    if resp.status != 201 && resp.status != 200 {
        return Err(format!("producer answered {} for {path}", resp.status));
    }
    let location = resp
        .http
        .get_header("location")
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .ok_or_else(|| format!("producer answered {} without a Location", resp.status))?;
    let resource_uri = if location.contains("://") {
        location.to_string()
    } else {
        format!("{api_root}/{}", location.trim_start_matches('/'))
    };
    let answer = resp.http.content.as_deref().unwrap_or_default();
    Ok((
        resource_uri,
        serde_json::from_str(answer).unwrap_or_default(),
    ))
}

/// The client for a service request to the producer at `host:port` (#1663):
/// the SBI profile applies (`for_peer`), and the installed OAuth2 client is
/// attached for the producer's NF type, read from the service name `service`
/// starts with: API names follow `n<nftype>-<service>` (TS 29.501 §4.4.1's
/// example is `nsmf-pdusession`), so `nnwdaf-...` is the NWDAF. A service name
/// that names no known NF type gets no token rather than one for a guessed
/// audience.
fn producer_client(host: &str, port: u16, service: &str) -> SbiClient {
    let client = SbiClient::for_peer(host, port);
    match producer_nf_type(service) {
        Some(target) => crate::attach_oauth2(client, target),
        None => {
            log::warn!(
                "[DCCF] service {service:?} names no known producer NF type; sending without \
                 an access token"
            );
            client
        }
    }
}

/// The producer NF type a TS 29.501 service name (or a path starting with one)
/// names: `namf-evts` is AMF, `nnwdaf-eventssubscription` NWDAF.
fn producer_nf_type(service: &str) -> Option<nextgcore_sbi::types::NfType> {
    let api_name = service.split('/').next()?;
    let nf = api_name.split('-').next()?.strip_prefix('n')?;
    nextgcore_sbi::types::NfType::from_name(&nf.to_ascii_uppercase())
}

/// Split `scheme://host:port/path` into `(host, port, path)`.
///
/// Shared by all three calls above so the parsing rule (and the default port per
/// scheme) is stated once.
fn split_uri(uri: &str) -> Option<(String, u16, String)> {
    let (default_port, rest) = if let Some(r) = uri.strip_prefix("https://") {
        (443u16, r)
    } else if let Some(r) = uri.strip_prefix("http://") {
        (80u16, r)
    } else {
        (80u16, uri)
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, "/".to_string()),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse().unwrap_or(default_port)),
        None => (authority.to_string(), default_port),
    };
    if host.is_empty() {
        return None;
    }
    Some((host, port, path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_uri_handles_scheme_port_and_path() {
        assert_eq!(
            split_uri("http://10.0.0.1:7777/nnrf-nfm/v1/x"),
            Some(("10.0.0.1".to_string(), 7777, "/nnrf-nfm/v1/x".to_string()))
        );
        // Default ports per scheme.
        assert_eq!(
            split_uri("http://nrf.example"),
            Some(("nrf.example".to_string(), 80, "/".to_string()))
        );
        assert_eq!(
            split_uri("https://nrf.example/x"),
            Some(("nrf.example".to_string(), 443, "/x".to_string()))
        );
        assert_eq!(split_uri("http://"), None);
    }

    /// Each source's service is found by its name, `nsmf-event-exposure` included
    /// (#2900), and its own `ipEndPoints` win over the profile-level address.
    #[test]
    fn the_endpoint_is_that_of_the_sources_service() {
        let profile = serde_json::json!({
            "ipv4Addresses": ["10.0.0.9"],
            "nfServices": [
                {"serviceName": "namf-comm", "scheme": "http"},
                {"serviceName": "namf-evts", "scheme": "http",
                 "ipEndPoints": [{"ipv4Address": "10.0.0.10", "port": 8080}]},
                {"serviceName": "nsmf-event-exposure", "scheme": "http"}
            ]
        });
        let at = |source: DataSource| event_exposure_endpoint(&profile, source.service_name());
        assert_eq!(
            at(DataSource::Amf).as_deref(),
            Some("http://10.0.0.10:8080")
        );
        assert_eq!(at(DataSource::Smf).as_deref(), Some("http://10.0.0.9:80"));
        assert_eq!(at(DataSource::Nwdaf), None, "not offered");
        assert_eq!(
            event_exposure_endpoint(
                &serde_json::json!({ "nfServices": [{"serviceName": "namf-evts"}] }),
                "namf-evts"
            ),
            None,
            "no address: not dialled at a guessed one"
        );
    }

    /// #2899: each reason has its own answer, and none is a success.
    #[test]
    fn every_refusal_is_an_error_answer() {
        for (refusal, status, cause) in [
            (Refusal::Disabled, 501, None),
            (Refusal::Unsupported("x".into()), 501, None),
            (
                Refusal::NoProducer("x".into()),
                400,
                Some("SUBSCRIPTION_CANNOT_BE_SERVED"),
            ),
            (Refusal::ProducerFailed("x".into()), 502, None),
        ] {
            let resp = refusal.response();
            assert_eq!(resp.status, status, "{refusal:?}");
            let problem: serde_json::Value =
                serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
            assert_eq!(problem["cause"].as_str(), cause, "{refusal:?}");
        }
    }

    /// #1663: the producer NF type comes from the service name, and an unknown
    /// one yields none rather than a guess.
    #[test]
    fn the_producer_type_is_read_from_the_service_name() {
        use nextgcore_sbi::types::NfType;
        assert_eq!(producer_nf_type("namf-evts"), Some(NfType::Amf));
        assert_eq!(producer_nf_type("nsmf-event-exposure"), Some(NfType::Smf));
        assert_eq!(
            producer_nf_type("nnwdaf-eventssubscription"),
            Some(NfType::Nwdaf)
        );
        assert_eq!(producer_nf_type("npcf-eventexposure"), Some(NfType::Pcf));
        assert_eq!(
            producer_nf_type("namf-evts/v1/subscriptions/s1"),
            Some(NfType::Amf)
        );
        assert_eq!(producer_nf_type("xyz-evts"), None);
        assert_eq!(producer_nf_type("nfoo-evts"), None);
    }

    /// #1663, failure-path property 1 (a failed request applies nothing): when
    /// the token cannot be obtained, neither the producer subscription's create
    /// nor its delete is sent, not even bare. The recorder here is UNGATED, so it
    /// would see a bare send. The create's error means `ensure_producer_subscription`
    /// records no producer subscription.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_token_fetch_sends_nothing_1663() {
        use nextgcore_sbi::test_support::oauth2 as stand_in;
        use nextgcore_sbi::types::NfType;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let seen = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sink = std::sync::Arc::clone(&seen);
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let recorder = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(addr),
            listener,
        );
        recorder
            .start(move |_req| {
                let sink = std::sync::Arc::clone(&sink);
                async move {
                    sink.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    nextgcore_sbi::message::SbiResponse::with_status(201)
                        .with_header("location", "/x/v1/subscriptions/s-1")
                }
            })
            .await
            .expect("recorder starts");
        let api_root = format!("http://127.0.0.1:{}", addr.port());
        // Port 1 on loopback: nothing listens, so the token request fails.
        let no_nrf = stand_in::oauth2_client_for(1, NfType::Dccf);
        let create = crate::TEST_OAUTH2_CLIENT
            .scope(
                std::sync::Arc::clone(&no_nrf),
                post_producer_subscription(&api_root, "namf-evts", &serde_json::json!({})),
            )
            .await;
        crate::TEST_OAUTH2_CLIENT
            .scope(
                no_nrf,
                delete_producer_subscription(&format!("{api_root}/namf-evts/v1/subscriptions/s-1")),
            )
            .await;

        assert!(
            create.as_ref().is_err_and(|e| e.contains("access token")),
            "the token error, not a producer answer: {create:?}"
        );
        assert_eq!(
            seen.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "no token: nothing is sent, not even bare"
        );
    }

    /// #1663: the producer subscription's create and delete pass an
    /// OAuth2-required producer with the installed client, and the create is
    /// refused 401 without one. The stand-in AMF is gated by nextgcore-sbi's own
    /// check (JWKS, audience AMF), so a recorded request passed it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn producer_subscription_create_and_delete_pass_an_oauth2_required_amf_1663() {
        use nextgcore_sbi::test_support::oauth2 as stand_in;
        use nextgcore_sbi::types::NfType;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let sk = nextgcore_sbi::oauth::generate_es256_key();
        let (_nrf, nrf_port) = stand_in::token_nrf(sk.clone()).await;
        let (_amf, amf_port, seen) = stand_in::oauth2_producer(&sk, NfType::Amf, |req| {
            if req.header.method == "DELETE" {
                nextgcore_sbi::message::SbiResponse::with_status(204)
            } else {
                nextgcore_sbi::message::SbiResponse::with_status(201)
                    .with_header("location", "/namf-evts/v1/subscriptions/s-1663")
            }
        })
        .await;
        let api_root = format!("http://127.0.0.1:{amf_port}");
        let body = serde_json::json!({ "eventList": [] });

        let without = post_producer_subscription(&api_root, "namf-evts", &body).await;
        let oauth2 = stand_in::oauth2_client_for(nrf_port, NfType::Dccf);
        let with = crate::TEST_OAUTH2_CLIENT
            .scope(
                std::sync::Arc::clone(&oauth2),
                post_producer_subscription(&api_root, "namf-evts", &body),
            )
            .await;
        crate::TEST_OAUTH2_CLIENT
            .scope(
                oauth2,
                delete_producer_subscription(with.as_ref().map_or("", |(uri, _)| uri)),
            )
            .await;

        assert!(
            without.as_ref().is_err_and(|e| e.contains("401")),
            "refused without a token: {without:?}"
        );
        assert_eq!(
            with.map(|(uri, _)| uri),
            Ok(format!("{api_root}/namf-evts/v1/subscriptions/s-1663")),
            "a relative Location is under the producer's apiRoot"
        );
        assert_eq!(
            stand_in::bearer_requests(&seen, "POST", "/namf-evts/v1/subscriptions"),
            1
        );
        assert_eq!(
            stand_in::bearer_requests(&seen, "DELETE", "/namf-evts/v1/subscriptions/s-1663"),
            1
        );
    }

    /// With coordination off, nothing is attempted — the guard on the default
    /// posture.
    #[test]
    fn coordination_is_off_by_default() {
        // #1785: the coordination switch is process-global, and the
        // data-management tests switch it on under this lock; flipping it off
        // without the lock disabled their coordination mid-test.
        let _g = crate::context::GLOBAL_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        set_coordination_for_test(None);
        let outcome = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime")
            .block_on(ensure_producer_subscription(
                "c1",
                &SubscriptionScope::default(),
                &DataManagementSubsc::default(),
            ));
        assert_eq!(outcome, Err(Refusal::Disabled));
    }
}

/// #1324 review: producer to consumer. A peer profile built with an IPv4, IPv6 or
/// FQDN host (as this codebase's producers build them) resolves to that host.
#[cfg(test)]
mod tests_peer_host_kind_1324 {
    use super::*;
    use nextgcore_sbi::nf_addressing::{dialled_host, sample_search_result, SAMPLE_HOSTS};

    #[test]
    fn a_peer_at_any_host_type_is_resolved() {
        for host in SAMPLE_HOSTS {
            let r = sample_search_result("NWDAF", "nnwdaf-eventssubscription", host, 7799);
            let uri = event_exposure_endpoint(&r["nfInstances"][0], "nnwdaf-eventssubscription")
                .expect("an endpoint");
            let want = format!(
                "http://{}",
                nextgcore_sbi::uri_encode::uri_authority(&dialled_host(host), 7799)
            );
            assert_eq!(uri, want);
        }
    }
}
