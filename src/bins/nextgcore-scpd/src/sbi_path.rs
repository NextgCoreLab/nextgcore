//! SCP SBI Path Functions
//!
//! Port of src/scp/sbi-path.c - SBI server/client path functions
//!
//! The SCP acts as a proxy that:
//! - Receives requests from NF consumers
//! - Performs NF discovery delegation when needed
//! - Forwards requests to target NFs
//! - Routes responses back to original requesters
//!
//! The actual HTTP/2 forwarding data path (Model C / Model D per TS 29.500
//! §6.10, routing by a binding per §6.12, ProblemDetails error semantics) lives
//! in [`crate::proxy::ScpProxy`]; this module keeps the parsing and
//! producer-selection helpers it builds on.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};

use nextgcore_sbi::subscriber::Subscriber;
use nextgcore_sbi::types::UriScheme;

use crate::next_hop::Plmn;
use crate::proxy::{split_absolute_uri, ApiRoot};

/// SBI server configuration
#[derive(Debug, Clone)]
pub struct SbiServerConfig {
    pub addr: String,
    pub port: u16,
    pub tls_enabled: bool,
    pub tls_cert: Option<String>,
    pub tls_key: Option<String>,
}

impl Default for SbiServerConfig {
    fn default() -> Self {
        Self {
            addr: "127.0.0.1".to_string(),
            port: 7777, // Default SCP port
            tls_enabled: false,
            tls_cert: None,
            tls_key: None,
        }
    }
}

/// SBI server state
static SBI_SERVER_RUNNING: AtomicBool = AtomicBool::new(false);

/// Custom HTTP headers used by SCP.
///
/// **`nextgcore_sbi::constants::{custom_header, discovery_header}` is the one
/// spelling** for every name here, and the proxy uses those exclusively. The
/// `3gpp-Sbi-Callback` duplicate was removed from this module (scpd-#210): a
/// second, lowercased copy of a header name made the capability look implemented
/// while the routing path had zero readers of it.
///
/// The remaining constants are the same duplication and have no readers either;
/// they are left in place because #210 asks only about `CALLBACK`, and collapsing
/// the module is a change to this crate's public re-exports (`main.rs`) that no
/// issue has asked for. Flagged rather than silently widened.
pub mod headers {
    pub const TARGET_APIROOT: &str = "3gpp-sbi-target-apiroot";
    pub const NRF_URI: &str = "3gpp-sbi-nrf-uri";
    pub const DISCOVERY_TARGET_NF_TYPE: &str = "3gpp-sbi-discovery-target-nf-type";
    pub const DISCOVERY_REQUESTER_NF_TYPE: &str = "3gpp-sbi-discovery-requester-nf-type";
    pub const DISCOVERY_TARGET_NF_INSTANCE_ID: &str = "3gpp-sbi-discovery-target-nf-instance-id";
    pub const DISCOVERY_REQUESTER_NF_INSTANCE_ID: &str =
        "3gpp-sbi-discovery-requester-nf-instance-id";
    pub const DISCOVERY_SERVICE_NAMES: &str = "3gpp-sbi-discovery-service-names";
    pub const DISCOVERY_SNSSAIS: &str = "3gpp-sbi-discovery-snssais";
    pub const DISCOVERY_GUAMI: &str = "3gpp-sbi-discovery-guami";
    pub const DISCOVERY_DNN: &str = "3gpp-sbi-discovery-dnn";
    pub const DISCOVERY_TAI: &str = "3gpp-sbi-discovery-tai";
    pub const DISCOVERY_TARGET_PLMN_LIST: &str = "3gpp-sbi-discovery-target-plmn-list";
    pub const DISCOVERY_HNRF_URI: &str = "3gpp-sbi-discovery-hnrf-uri";
    pub const DISCOVERY_REQUESTER_PLMN_LIST: &str = "3gpp-sbi-discovery-requester-plmn-list";
    pub const DISCOVERY_REQUESTER_FEATURES: &str = "3gpp-sbi-discovery-requester-features";
    pub const PRODUCER_ID: &str = "3gpp-sbi-producer-id";
    pub const USER_AGENT: &str = "user-agent";
}

/// Open SBI server
/// Port of scp_sbi_open
pub fn scp_sbi_open(config: Option<SbiServerConfig>) -> Result<(), String> {
    if SBI_SERVER_RUNNING.load(Ordering::SeqCst) {
        return Err("SBI server already running".to_string());
    }

    let config = config.unwrap_or_default();

    log::info!("Opening SCP SBI server on {}:{}", config.addr, config.port);

    // The HTTP/2 listener itself is started in main.rs
    // (nextgcore_sbi::server::SbiServer fronting crate::proxy::ScpProxy); this
    // function tracks the lifecycle state used by the state machine.
    SBI_SERVER_RUNNING.store(true, Ordering::SeqCst);

    log::info!("SCP SBI server opened successfully");
    Ok(())
}

/// Close SBI server
/// Port of scp_sbi_close
pub fn scp_sbi_close() {
    if !SBI_SERVER_RUNNING.load(Ordering::SeqCst) {
        return;
    }

    log::info!("Closing SCP SBI server");

    // The HTTP/2 listener is stopped in main.rs (SbiServer::stop); this
    // function tracks the lifecycle state used by the state machine.
    SBI_SERVER_RUNNING.store(false, Ordering::SeqCst);

    log::info!("SCP SBI server closed");
}

/// Check if SBI server is running
pub fn scp_sbi_is_running() -> bool {
    SBI_SERVER_RUNNING.load(Ordering::SeqCst)
}

// ============================================================================
// NF Instance Selection & Request Routing
// ============================================================================

/// One service instance of an NF profile, with the address to send its requests
/// to (TS 29.510 Table 6.2.6.2.4-1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NfServiceEndpoint {
    /// `serviceName`, e.g. `nudm-sdm`. `None` for a profile without a service
    /// list: its one endpoint takes every request, as there is nothing to compare.
    pub service_name: Option<String>,
    pub service_instance_id: Option<String>,
    /// `nfServiceSetIdList`.
    pub service_set_ids: Vec<String>,
    /// `versions[].apiVersionInUri` values, e.g. `["v1"]`. Empty when the profile
    /// declares none, which matches any version.
    pub versions: Vec<String>,
    pub scheme: UriScheme,
    /// Host of the authority; an IPv6 address is in brackets.
    pub host: String,
    pub port: u16,
    /// `apiPrefix`, empty when absent.
    pub prefix: String,
    /// `priority` and `capacity` of the service, else of the NF.
    pub priority: u16,
    pub capacity: u16,
    /// `load` in percent, of the service, else of the NF.
    pub load: u16,
}

/// An NF instance of a SearchResult, reduced to what selection needs.
#[derive(Debug, Clone)]
pub struct NfInstanceCandidate {
    pub nf_instance_id: String,
    /// Whether `nfStatus` is REGISTERED.
    pub registered: bool,
    /// The services that are REGISTERED and have an address.
    pub services: Vec<NfServiceEndpoint>,
    /// `nfSetIdList`. Held on the candidate, which the discovery cache stores, so
    /// that a cache hit reports the same identifiers as the miss before it.
    pub nf_set_ids: Vec<String>,
    /// The NF group id of whichever info object the profile has, surfaced as
    /// `3gpp-Sbi-Target-Nf-Group-Id`.
    pub nf_group_id: Option<String>,
    /// `plmnList`.
    pub plmns: Vec<Plmn>,
    /// `defaultNotificationSubscriptions` of the NF and of its services.
    pub default_subscriptions: Vec<DefaultSubscription>,
}

/// A default notification subscription (TS 29.510 §6.1.6.2.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultSubscription {
    notification_type: String,
    /// `n1MessageClass` or `n2InformationClass`, as the type has one.
    message_class: Option<String>,
    /// `versions`. Empty when there are none, which matches any version.
    versions: Vec<String>,
    of_a_service: bool,
    callback: Callback,
    /// `interPlmnCallbackUri`, for a sender in another PLMN.
    inter_plmn_callback: Option<Callback>,
}

/// A callback URI: the authority with the priority and capacity of its owner, and the
/// path with the query.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Callback {
    endpoint: NfServiceEndpoint,
    path: String,
}

/// The default subscription that a notification is for (TS 29.500 §6.10.3.3).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WantedSubscription {
    pub notification_type: String,
    /// The N1 message class or N2 information class, for the types that have one.
    pub message_class: Option<String>,
    /// The API major version of the notification, e.g. `v1`.
    pub version: String,
}

/// The attribute and the discovery factor with the class of a notification type.
pub fn class_of_notification_type(kind: &str) -> Option<(&'static str, &'static str)> {
    match kind {
        "N1_MESSAGES" => Some(("n1MessageClass", "n1-msg-class")),
        "N2_INFORMATION" => Some(("n2InformationClass", "n2-info-class")),
        _ => None,
    }
}

/// Why no producer endpoint could be selected for a requested service and API
/// version (TS 29.510 §6.2.6.2). The variants are kept distinct because the
/// SCP owes the consumer three *different* answers: nothing to choose from,
/// nobody offers the service, and the service exists in another version only —
/// the last of which is `INVALID_API` rather than a discovery failure
/// (TS 29.500 Table 5.2.7.2-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointSelectionError {
    /// The candidate list is empty, or holds nothing selectable.
    NoCandidate,
    /// Candidates exist but none registers the requested `serviceName`.
    ServiceNotOffered,
    /// The requested `serviceName` is registered, but no candidate declares the
    /// requested API major version for it.
    UnsupportedApiVersion,
    /// No NF has a default subscription for the notification.
    NoDefaultSubscription,
}

/// A selected service instance and the NF instance it belongs to.
#[derive(Debug, Clone, Copy)]
pub struct SelectedEndpoint<'a> {
    pub candidate: &'a NfInstanceCandidate,
    pub service: &'a NfServiceEndpoint,
    /// The path of the callback URI, when this is a default subscription.
    pub callback_path: Option<&'a str>,
}

impl SelectedEndpoint<'_> {
    /// The share of new requests this endpoint takes among those of the same
    /// priority: its capacity less its load. One with a capacity that is fully
    /// loaded keeps the smallest share, as the load is as old as the profile.
    fn weight(&self) -> u32 {
        let free = 100u32.saturating_sub(u32::from(self.service.load));
        match u32::from(self.service.capacity) {
            0 => 0,
            capacity => (capacity * free / 100).max(1),
        }
    }
}

/// True when `service` is the service the consumer asked for. A `None` request
/// service name matches everything (the caller could not determine one).
fn service_name_matches(service: &NfServiceEndpoint, requested: Option<&str>) -> bool {
    match (requested, service.service_name.as_deref()) {
        (Some(requested), Some(name)) => name.eq_ignore_ascii_case(requested),
        _ => true,
    }
}

/// True when `service` serves the requested API major version. A service that
/// declares **no** `versions` matches any version, and so does a request without
/// one.
fn service_version_matches(service: &NfServiceEndpoint, requested: Option<&str>) -> bool {
    match requested {
        None => true,
        Some(version) => {
            service.versions.is_empty()
                || service
                    .versions
                    .iter()
                    .any(|v| v.eq_ignore_ascii_case(version))
        }
    }
}

/// Every endpoint for the requested service name and API major version (TS 29.510
/// §6.2.6.2), in the order in which the SCP tries them.
///
/// The lowest `priority` value comes first. Within one priority the order is
/// random in proportion to the capacity, as RFC 2782 chooses servers by weight
/// (TS 29.510 Table 6.2.6.2.3-1 NOTE 2), so that equal producers share the
/// requests and the alternates of a failed attempt follow the same rule.
pub fn rank_nf_service_endpoints<'a>(
    candidates: &'a [NfInstanceCandidate],
    service_name: Option<&str>,
    api_version: Option<&str>,
) -> Result<Vec<SelectedEndpoint<'a>>, EndpointSelectionError> {
    let matching = match_endpoints(candidates, service_name, api_version)?;
    Ok(rank(matching, |total| rand::random_range(0..total)))
}

/// The callback URIs for a notification to a default subscription, in the order in which
/// the SCP tries them, which is that of [`rank_nf_service_endpoints`].
///
/// In an NF where services have a subscription of the type, those of the NF itself are not
/// used (TS 29.510 Table 6.1.6.2.2-1 NOTE 10). `is_foreign` says that an NF is in another
/// PLMN.
pub fn rank_default_subscriptions<'a>(
    candidates: &'a [NfInstanceCandidate],
    wanted: &WantedSubscription,
    is_foreign: impl Fn(&NfInstanceCandidate) -> bool,
) -> Result<Vec<SelectedEndpoint<'a>>, EndpointSelectionError> {
    let mut found = Vec::new();
    for candidate in candidates {
        let of_type = || {
            candidate
                .default_subscriptions
                .iter()
                .filter(|s| s.notification_type == wanted.notification_type)
        };
        let of_services = of_type().any(|s| s.of_a_service);
        let foreign = is_foreign(candidate);
        found.extend(
            of_type()
                .filter(|s| s.of_a_service == of_services)
                .filter(|s| s.message_class == wanted.message_class)
                .filter(|s| s.versions.is_empty() || s.versions.contains(&wanted.version))
                .map(|s| {
                    let inter_plmn = s.inter_plmn_callback.as_ref().filter(|_| foreign);
                    let callback = inter_plmn.unwrap_or(&s.callback);
                    SelectedEndpoint {
                        candidate,
                        service: &callback.endpoint,
                        callback_path: Some(&callback.path),
                    }
                }),
        );
    }
    if found.is_empty() {
        return Err(EndpointSelectionError::NoDefaultSubscription);
    }
    Ok(rank(found, |total| rand::random_range(0..total)))
}

/// Order `endpoints` by priority and, within one, by weight. `draw(n)` gives a
/// number below `n`.
fn rank<'a>(
    mut endpoints: Vec<SelectedEndpoint<'a>>,
    mut draw: impl FnMut(u32) -> u32,
) -> Vec<SelectedEndpoint<'a>> {
    // A SUSPENDED NF is no alternate to a REGISTERED one (TS 29.510 `nfStatus`).
    // Only when the NRF reports nothing REGISTERED at all, everything is tried.
    if endpoints.iter().any(|e| e.candidate.registered) {
        endpoints.retain(|e| e.candidate.registered);
    }
    let mut ranked = Vec::with_capacity(endpoints.len());
    while let Some(best) = endpoints.iter().map(|e| e.service.priority).min() {
        let of_best = || {
            endpoints
                .iter()
                .enumerate()
                .filter(|(_, e)| e.service.priority == best)
        };
        let total: u32 = of_best().map(|(_, e)| e.weight()).sum();
        // Endpoints without any capacity left are drawn with equal chances.
        let weight = |e: &SelectedEndpoint<'_>| if total == 0 { 1 } else { e.weight() };
        let mut left = draw(of_best().map(|(_, e)| weight(e)).sum());
        let mut chosen = 0;
        for (i, endpoint) in of_best() {
            chosen = i;
            match left.checked_sub(weight(endpoint)) {
                Some(rest) => left = rest,
                None => break,
            }
        }
        ranked.push(endpoints.remove(chosen));
    }
    ranked
}

/// The endpoints for the requested service name and API version, in SearchResult
/// order. "Offered in another version" and "not offered" are different answers to
/// the consumer, so the two are matched one after the other.
fn match_endpoints<'a>(
    candidates: &'a [NfInstanceCandidate],
    service_name: Option<&str>,
    api_version: Option<&str>,
) -> Result<Vec<SelectedEndpoint<'a>>, EndpointSelectionError> {
    if candidates.is_empty() {
        return Err(EndpointSelectionError::NoCandidate);
    }
    let mut offered = candidates
        .iter()
        .flat_map(|candidate| {
            candidate
                .services
                .iter()
                .map(move |service| SelectedEndpoint {
                    candidate,
                    service,
                    callback_path: None,
                })
        })
        .filter(|e| service_name_matches(e.service, service_name))
        .peekable();
    if offered.peek().is_none() {
        return Err(EndpointSelectionError::ServiceNotOffered);
    }
    let matching: Vec<SelectedEndpoint<'a>> = offered
        .filter(|e| service_version_matches(e.service, api_version))
        .collect();
    if matching.is_empty() {
        return Err(EndpointSelectionError::UnsupportedApiVersion);
    }
    Ok(matching)
}

// ============================================================================
// NF Discovery Cache
// ============================================================================

/// Cached NF discovery result with TTL.
#[derive(Debug, Clone)]
struct DiscoveryCacheEntry {
    candidates: Vec<NfInstanceCandidate>,
    cached_at: std::time::Instant,
    ttl: std::time::Duration,
}

impl DiscoveryCacheEntry {
    fn is_expired(&self) -> bool {
        self.cached_at.elapsed() >= self.ttl
    }
}

/// NF discovery results by query, each for the `validityPeriod` of its
/// SearchResult.
///
/// The key stands for the whole query to the NRF ([`discovery_cache_key`]): the
/// answer depends on every factor in it, the requester's included.
pub struct DiscoveryCache {
    entries: std::sync::RwLock<HashMap<String, DiscoveryCacheEntry>>,
    /// Hard ceiling on cached SearchResults (scpd-#102): the key comes from
    /// request headers, so without one the map grows with the traffic (TS 33.522
    /// §4.2.3.3).
    max_entries: usize,
}

/// The cache key of a query with these `nnrf-disc` parameters: a hash, as a value
/// can be long and can be a subscriber identifier. The map gives the parameters
/// one order, and each name and value is hashed with its length.
pub fn discovery_cache_key(params: &std::collections::BTreeMap<String, String>) -> String {
    use base64::Engine;
    use sha2::Digest;
    let mut hash = sha2::Sha256::new();
    for text in params.iter().flat_map(|(name, value)| [name, value]) {
        hash.update((text.len() as u64).to_be_bytes());
        hash.update(text.as_bytes());
    }
    base64::engine::general_purpose::STANDARD_NO_PAD.encode(hash.finalize())
}

impl DiscoveryCache {
    /// Create a discovery cache bounded to `max_entries` (clamped to >= 1).
    pub fn with_max_entries(max_entries: usize) -> Self {
        Self {
            entries: std::sync::RwLock::new(HashMap::new()),
            max_entries: max_entries.max(1),
        }
    }

    /// The result stored for `key`, if it is still valid.
    pub fn get(&self, key: &str) -> Option<Vec<NfInstanceCandidate>> {
        let entries = self.entries.read().ok()?;
        entries
            .get(key)
            .filter(|entry| !entry.is_expired())
            .map(|entry| entry.candidates.clone())
    }

    /// Store a discovery result in the cache.
    pub fn put(&self, key: String, candidates: Vec<NfInstanceCandidate>, ttl: std::time::Duration) {
        if let Ok(mut entries) = self.entries.write() {
            // Enforce the size bound (scpd-#102): when the key is new and the
            // cache is full, drop expired entries first and, failing that, evict
            // the oldest by insertion time so the ceiling is a hard bound.
            if !entries.contains_key(&key) && entries.len() >= self.max_entries {
                entries.retain(|_, v| !v.is_expired());
                if entries.len() >= self.max_entries {
                    if let Some(oldest) = entries
                        .iter()
                        .min_by_key(|(_, v)| v.cached_at)
                        .map(|(k, _)| k.clone())
                    {
                        entries.remove(&oldest);
                    }
                }
            }
            entries.insert(
                key,
                DiscoveryCacheEntry {
                    candidates,
                    cached_at: std::time::Instant::now(),
                    ttl,
                },
            );
        }
    }

    /// Purge expired entries.
    pub fn purge_expired(&self) {
        if let Ok(mut entries) = self.entries.write() {
            entries.retain(|_, v| !v.is_expired());
        }
    }

    /// Number of cached entries (including any not-yet-purged expired ones).
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.read().map(|e| e.len()).unwrap_or(0)
    }
}

/// The NF instances of a SearchResult (TS 29.510 Table 6.2.6.2.2-1) that have the `data_set`
/// that was asked for. An NRF may ignore this parameter, and the consumer does not see which
/// data the UDR has that it gets (#3599).
pub fn parse_search_result(body: &[u8], data_set: Option<&str>) -> Vec<NfInstanceCandidate> {
    let value: serde_json::Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => {
            log::error!("Failed to parse NF discovery response: {e}");
            return Vec::new();
        }
    };
    let wanted = Subscriber {
        data_set: data_set.filter(|set| !set.is_empty()),
        ..Default::default()
    };
    let instances = value.get("nfInstances").and_then(|v| v.as_array());
    let instances = instances.map(Vec::as_slice).unwrap_or_default();
    let with: Vec<_> = instances
        .iter()
        .filter(|nf| wanted.is_served_by(nf))
        .collect();
    if let (Some(data_set), true, false) = (data_set, with.is_empty(), instances.is_empty()) {
        log::warn!(
            "none of the {} instances that the NRF found has the data set {data_set:?}",
            instances.len()
        );
    }
    with.into_iter().map(candidate_from_profile).collect()
}

fn text<'a>(value: &'a serde_json::Value, name: &str) -> Option<&'a str> {
    value
        .get(name)
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
}

fn texts(value: &serde_json::Value, name: &str) -> Vec<String> {
    value
        .get(name)
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str())
        .map(str::to_string)
        .collect()
}

fn candidate_from_profile(profile: &serde_json::Value) -> NfInstanceCandidate {
    let nf_instance_id = text(profile, "nfInstanceId").unwrap_or_default();
    // The services come as a map when the consumer's requester-features, which
    // the SCP passes on, have "Service-Map" (TS 29.510 Table 6.2.6.2.3-1 NOTE 10).
    let registered = nextgcore_sbi::service_list::services_of(profile);
    let services: Vec<NfServiceEndpoint> = if registered.is_empty() {
        endpoint_of(profile, &serde_json::Value::Null)
            .into_iter()
            .collect()
    } else {
        registered
            .iter()
            .filter(|service| is_registered(service))
            .filter_map(|service| endpoint_of(profile, service))
            .collect()
    };
    let of_services = registered
        .iter()
        .filter(|service| is_registered(service))
        .flat_map(|service| default_subscriptions_of(profile, service));
    let default_subscriptions: Vec<DefaultSubscription> =
        default_subscriptions_of(profile, &serde_json::Value::Null)
            .into_iter()
            .chain(of_services)
            .collect();
    if services.is_empty() && default_subscriptions.is_empty() {
        log::debug!("NF {nf_instance_id} has no registered service with an address");
    }
    NfInstanceCandidate {
        nf_instance_id: nf_instance_id.to_string(),
        registered: text(profile, "nfStatus").is_none_or(|status| status == "REGISTERED"),
        services,
        nf_set_ids: texts(profile, "nfSetIdList"),
        nf_group_id: nf_group_id_from_profile(profile),
        plmns: profile
            .get("plmnList")
            .map(Plmn::list_of)
            .unwrap_or_default(),
        default_subscriptions,
    }
}

fn is_registered(service: &serde_json::Value) -> bool {
    text(service, "nfServiceStatus").is_none_or(|status| status == "REGISTERED")
}

/// A number of the service, else of the NF.
fn number_of(profile: &serde_json::Value, service: &serde_json::Value, name: &str) -> Option<u16> {
    [service, profile]
        .iter()
        .find_map(|v| v.get(name).and_then(|v| v.as_u64()))
        .map(|n| n.min(u64::from(u16::MAX)) as u16)
}

/// The default subscriptions of one service, or of the NF itself if that is `Null`. One
/// without a usable callback URI, or without the class that its type must have, is left
/// out.
fn default_subscriptions_of(
    profile: &serde_json::Value,
    service: &serde_json::Value,
) -> Vec<DefaultSubscription> {
    let owner = if service.is_null() { profile } else { service };
    let callback = |uri: &str| {
        let (root, path) = split_absolute_uri(uri)?;
        let root = ApiRoot::parse(&root).ok()?;
        Some(Callback {
            endpoint: NfServiceEndpoint {
                service_name: None,
                service_instance_id: text(service, "serviceInstanceId").map(str::to_string),
                service_set_ids: texts(service, "nfServiceSetIdList"),
                versions: Vec::new(),
                scheme: root.scheme,
                host: root.host,
                port: root.port,
                prefix: String::new(),
                priority: number_of(profile, service, "priority").unwrap_or(50),
                capacity: number_of(profile, service, "capacity").unwrap_or(100),
                load: number_of(profile, service, "load").unwrap_or(0),
            },
            path,
        })
    };
    owner
        .get("defaultNotificationSubscriptions")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter_map(|subscription| {
            let notification_type = text(subscription, "notificationType")?;
            let message_class = match class_of_notification_type(notification_type) {
                Some((attribute, _)) => Some(text(subscription, attribute)?.to_string()),
                None => None,
            };
            Some(DefaultSubscription {
                notification_type: notification_type.to_string(),
                message_class,
                versions: texts(subscription, "versions"),
                of_a_service: !service.is_null(),
                callback: callback(text(subscription, "callbackUri")?)?,
                inter_plmn_callback: text(subscription, "interPlmnCallbackUri").and_then(callback),
            })
        })
        .collect()
}

/// The endpoint of one service (`Null` for a profile without a service list).
/// `None` when neither the service nor the NF has an address.
fn endpoint_of(
    profile: &serde_json::Value,
    service: &serde_json::Value,
) -> Option<NfServiceEndpoint> {
    let scheme = match text(service, "scheme") {
        Some(scheme) if scheme.eq_ignore_ascii_case("https") => UriScheme::Https,
        _ => UriScheme::Http,
    };
    let end_point = tcp_end_point(service);
    Some(NfServiceEndpoint {
        service_name: text(service, "serviceName").map(str::to_string),
        service_instance_id: text(service, "serviceInstanceId").map(str::to_string),
        service_set_ids: texts(service, "nfServiceSetIdList"),
        versions: service_versions(service),
        scheme,
        host: service_host(profile, service, end_point, scheme)?,
        // Without a port the default one of the scheme applies (TS 29.510
        // Table 6.1.6.2.3-1 NOTE 2).
        port: end_point
            .and_then(|ep| ep.get("port"))
            .and_then(|v| v.as_u64())
            .and_then(|port| u16::try_from(port).ok())
            .unwrap_or(match scheme {
                UriScheme::Https => 443,
                UriScheme::Http => 80,
            }),
        prefix: text(service, "apiPrefix").unwrap_or_default().to_string(),
        priority: number_of(profile, service, "priority").unwrap_or(50),
        capacity: number_of(profile, service, "capacity").unwrap_or(100),
        load: number_of(profile, service, "load").unwrap_or(0),
    })
}

/// The `ipEndPoints` entry to use: one marked `transport: TCP`, else the first.
fn tcp_end_point(service: &serde_json::Value) -> Option<&serde_json::Value> {
    let end_points = service.get("ipEndPoints")?.as_array()?;
    end_points
        .iter()
        .find(|ep| text(ep, "transport").is_some_and(|t| t.eq_ignore_ascii_case("TCP")))
        .or_else(|| end_points.first())
}

/// The host of a service (TS 29.510 Table 6.2.6.2.4-1, `ipEndPoints` and NOTE 1).
///
/// With TLS the FQDN of the service, else that of the NF, as the certificate names
/// it. Without TLS the addresses of `ipEndPoints` come before the FQDNs. The
/// addresses of the NF are used when the service has nothing of its own.
fn service_host(
    profile: &serde_json::Value,
    service: &serde_json::Value,
    end_point: Option<&serde_json::Value>,
    scheme: UriScheme,
) -> Option<String> {
    let own_address = || {
        let end_point = end_point?;
        text(end_point, "ipv4Address")
            .map(str::to_string)
            .or_else(|| text(end_point, "ipv6Address").map(bracketed))
    };
    let fqdn = |of: &serde_json::Value| text(of, "fqdn").map(str::to_string);
    let nf_ipv4 = || texts(profile, "ipv4Addresses").into_iter().next();
    let nf_ipv6 = || {
        texts(profile, "ipv6Addresses")
            .first()
            .map(|a| bracketed(a))
    };
    match scheme {
        UriScheme::Https => fqdn(service)
            .or_else(|| fqdn(profile))
            .or_else(own_address)
            .or_else(nf_ipv4)
            .or_else(nf_ipv6),
        UriScheme::Http => own_address()
            .or_else(|| fqdn(service))
            .or_else(nf_ipv4)
            .or_else(|| fqdn(profile))
            .or_else(nf_ipv6),
    }
}

/// An IPv6 address as host of an authority (RFC 3986 §3.2.2).
fn bracketed(address: &str) -> String {
    format!("[{}]", address.trim_matches(['[', ']']))
}

/// The producer's NF group id, from whichever per-type info object the profile
/// carries (UDM/UDR/AUSF/PCF group membership, TS 29.510 §6.1.6.2.x).
fn nf_group_id_from_profile(profile: &serde_json::Value) -> Option<String> {
    ["udmInfo", "udrInfo", "ausfInfo", "pcfInfo"]
        .iter()
        .find_map(|info| text(profile.get(info)?, "groupId"))
        .map(str::to_string)
}

/// `versions[].apiVersionInUri` values (TS 29.510 §6.1.6.2.12). Entries without
/// one are skipped rather than guessed at from `apiFullVersion`.
fn service_versions(service: &serde_json::Value) -> Vec<String> {
    service
        .get("versions")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter_map(|v| text(v, "apiVersionInUri"))
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sbi_server_config_default() {
        let config = SbiServerConfig::default();
        assert_eq!(config.addr, "127.0.0.1");
        assert_eq!(config.port, 7777);
        assert!(!config.tls_enabled);
    }

    /// Serialises the tests that drive the process-global SBI_SERVER_RUNNING
    /// lifecycle flag.
    ///
    /// `store(false)` at the top of each test is not isolation: cargo runs the
    /// tests of one binary on parallel threads, so a second test's reset or its
    /// `scp_sbi_open` can land between this test's open and its assert. Observed
    /// as `test_sbi_open_close` failing on `assert!(result.is_ok())` because
    /// `test_sbi_open_already_running` had already set the flag, making open
    /// return Err("SBI server already running"). Rare (it needs the two threads
    /// to interleave inside a few instructions) but a real race, not an
    /// environment artefact.
    fn sbi_lifecycle_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
        LOCK.get_or_init(|| std::sync::Mutex::new(()))
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    #[test]
    fn test_sbi_open_close() {
        let _serial = sbi_lifecycle_lock();
        // Reset state
        SBI_SERVER_RUNNING.store(false, Ordering::SeqCst);

        let result = scp_sbi_open(None);
        assert!(result.is_ok());
        assert!(scp_sbi_is_running());

        scp_sbi_close();
        assert!(!scp_sbi_is_running());
    }

    #[test]
    fn test_sbi_open_already_running() {
        let _serial = sbi_lifecycle_lock();
        // Reset state
        SBI_SERVER_RUNNING.store(false, Ordering::SeqCst);

        let _ = scp_sbi_open(None);
        let result = scp_sbi_open(None);
        assert!(result.is_err());

        scp_sbi_close();
    }

    // ------------------------------------------------------------------
    // Reading a SearchResult (TS 29.510 §6.2.6.2)
    // ------------------------------------------------------------------

    fn search_result(instances: serde_json::Value) -> Vec<NfInstanceCandidate> {
        parse_search_result(
            &serde_json::to_vec(&serde_json::json!({ "nfInstances": instances })).expect("JSON"),
            None,
        )
    }

    /// The candidate of one UDM with `profile` over the usual attributes.
    fn udm(profile: serde_json::Value) -> NfInstanceCandidate {
        let mut all = serde_json::json!({
            "nfInstanceId": "udm-1", "nfType": "UDM", "nfStatus": "REGISTERED"
        });
        all.as_object_mut()
            .expect("object")
            .extend(profile.as_object().expect("object").clone());
        search_result(serde_json::json!([all])).remove(0)
    }

    /// The addresses of the services of a UDM with this profile, as apiRoots.
    fn addresses(profile: serde_json::Value) -> Vec<String> {
        udm(profile)
            .services
            .iter()
            .map(|s| format!("{}://{}:{}{}", s.scheme, s.host, s.port, s.prefix))
            .collect()
    }

    /// Without TLS the address of the service comes first, then its FQDN, and only
    /// then what the NF has (TS 29.510 Table 6.2.6.2.4-1, `ipEndPoints`, NOTE 1).
    #[test]
    fn a_service_without_tls_is_reached_at_its_own_address() {
        let nf = serde_json::json!({"ipv4Addresses": ["10.0.0.1"], "fqdn": "udm.example.org"});
        let with = |service: serde_json::Value, nf: &serde_json::Value| {
            let mut profile = nf.clone();
            profile["nfServices"] = serde_json::json!([service]);
            addresses(profile)
        };
        for (service, expected) in [
            (
                serde_json::json!({"serviceName": "nudm-sdm", "fqdn": "sdm.example.org",
                    "ipEndPoints": [{"ipv4Address": "10.0.0.9", "port": 8080}]}),
                "http://10.0.0.9:8080",
            ),
            (
                serde_json::json!({"serviceName": "nudm-sdm",
                    "ipEndPoints": [{"ipv6Address": "2001:db8::9", "port": 8080}]}),
                "http://[2001:db8::9]:8080",
            ),
            (
                serde_json::json!({"serviceName": "nudm-sdm", "fqdn": "sdm.example.org",
                    "ipEndPoints": [{"port": 8080}]}),
                "http://sdm.example.org:8080",
            ),
            (
                serde_json::json!({"serviceName": "nudm-sdm", "ipEndPoints": [{"port": 8080}]}),
                "http://10.0.0.1:8080",
            ),
            // No port: the default one of the scheme (NOTE 2).
            (
                serde_json::json!({"serviceName": "nudm-sdm"}),
                "http://10.0.0.1:80",
            ),
        ] {
            assert_eq!(with(service.clone(), &nf), [expected], "{service}");
        }
        for (nf, expected) in [
            (
                serde_json::json!({"fqdn": "udm.example.org", "ipv6Addresses": ["2001:db8::1"]}),
                "http://udm.example.org:80",
            ),
            (
                serde_json::json!({"ipv6Addresses": ["2001:db8::1"]}),
                "http://[2001:db8::1]:80",
            ),
        ] {
            let service = serde_json::json!({"serviceName": "nudm-sdm"});
            assert_eq!(with(service, &nf), [expected], "{nf}");
        }
    }

    /// With TLS the name comes first, as the certificate has it: that of the
    /// service, then that of the NF.
    #[test]
    fn a_service_with_tls_is_reached_by_its_name() {
        let end_points = serde_json::json!([{"ipv4Address": "10.0.0.9", "port": 8443}]);
        for (nf_fqdn, service_fqdn, expected) in [
            (
                Some("udm.example.org"),
                Some("sdm.example.org"),
                "https://sdm.example.org:8443",
            ),
            (
                Some("udm.example.org"),
                None,
                "https://udm.example.org:8443",
            ),
            (None, None, "https://10.0.0.9:8443"),
        ] {
            let mut service = serde_json::json!({
                "serviceName": "nudm-sdm", "scheme": "https", "ipEndPoints": end_points
            });
            let mut nf = serde_json::json!({"ipv4Addresses": ["10.0.0.1"]});
            if let Some(name) = service_fqdn {
                service["fqdn"] = name.into();
            }
            if let Some(name) = nf_fqdn {
                nf["fqdn"] = name.into();
            }
            nf["nfServices"] = serde_json::json!([service]);
            assert_eq!(addresses(nf), [expected]);
        }
        let only_ip = serde_json::json!({
            "ipv4Addresses": ["10.0.0.1"],
            "nfServices": [{"serviceName": "nudm-sdm", "scheme": "https"}]
        });
        assert_eq!(addresses(only_ip), ["https://10.0.0.1:443"]);
    }

    /// The endpoint marked TCP is used, not an SCTP one before it.
    #[test]
    fn the_tcp_end_point_is_preferred() {
        assert_eq!(
            addresses(serde_json::json!({
                "ipv4Addresses": ["10.0.0.3"],
                "nfServices": [{"serviceName": "nudm-sdm", "ipEndPoints": [
                    {"transport": "SCTP", "ipv4Address": "10.0.0.4", "port": 9999},
                    {"transport": "TCP", "ipv4Address": "10.0.0.5", "port": 8888}
                ]}]
            })),
            ["http://10.0.0.5:8888"]
        );
    }

    /// Nothing to connect to is no candidate: the SCP does not dial a guess.
    #[test]
    fn a_service_without_an_address_is_left_out() {
        let candidate = udm(serde_json::json!({
            "nfServices": [
                {"serviceName": "nudm-uecm", "ipEndPoints": [{"port": 1}]},
                {"serviceName": "nudm-sdm", "ipEndPoints": [{"ipv4Address": "10.0.0.9", "port": 2}]}
            ]
        }));
        assert_eq!(candidate.services.len(), 1);
        assert_eq!(
            rank_nf_service_endpoints(&[candidate], Some("nudm-uecm"), None).unwrap_err(),
            EndpointSelectionError::ServiceNotOffered
        );
        assert!(udm(serde_json::json!({})).services.is_empty());
    }

    /// A service that is SUSPENDED or UNDISCOVERABLE takes no new requests, also
    /// when its NF is REGISTERED.
    #[test]
    fn a_service_that_is_not_registered_is_left_out() {
        let service = |status: &str, port: u16| {
            serde_json::json!({
                "serviceName": "nudm-uecm", "nfServiceStatus": status,
                "ipEndPoints": [{"port": port}]
            })
        };
        let of = |services: serde_json::Value| {
            addresses(serde_json::json!({
                "ipv4Addresses": ["10.0.0.1"], "nfServices": services
            }))
        };
        assert_eq!(
            of(serde_json::json!([
                service("SUSPENDED", 1),
                service("UNDISCOVERABLE", 2),
                service("REGISTERED", 3)
            ])),
            ["http://10.0.0.1:3"]
        );
        // All of them out is not the same as a profile without a service list.
        assert!(of(serde_json::json!([service("SUSPENDED", 1)])).is_empty());
        assert_eq!(of(serde_json::json!([])), ["http://10.0.0.1:80"]);
    }

    /// Two services of one NF, each with its own port, prefix, scheme and address.
    /// Both have version v1, so that only the name tells them apart.
    fn two_services() -> serde_json::Value {
        serde_json::json!({
            "nfInstanceId": "udm-multi",
            "nfType": "UDM",
            "nfStatus": "REGISTERED",
            "ipv4Addresses": ["10.0.0.9"],
            "nfServices": [
                {
                    "serviceInstanceId": "s0",
                    "serviceName": "nudm-uecm",
                    "apiPrefix": "/uecm",
                    "versions": [{"apiVersionInUri": "v1"}],
                    "ipEndPoints": [{"transport": "TCP", "port": 8080}]
                },
                {
                    "serviceInstanceId": "s1",
                    "serviceName": "nudm-sdm",
                    "scheme": "https",
                    "apiPrefix": "/sdm",
                    "versions": [{"apiVersionInUri": "v1"}],
                    "ipEndPoints": [{"transport": "TCP", "port": 8443}]
                }
            ]
        })
    }

    /// The requested service's endpoint is used, for both services, from the array
    /// and from the map `nfServiceList` (#2707).
    #[test]
    fn the_endpoint_of_the_requested_service_is_used() {
        let array = two_services();
        let mut map = array.clone();
        let services = map["nfServices"].as_array().expect("array").clone();
        nextgcore_sbi::service_list::set_services(&mut map, services, true);
        assert!(map.get("nfServices").is_none());
        for profile in [array, map] {
            let candidates = search_result(serde_json::json!([profile]));
            for (name, root) in [
                ("nudm-uecm", (UriScheme::Http, 8080, "/uecm")),
                ("nudm-sdm", (UriScheme::Https, 8443, "/sdm")),
            ] {
                let ranked = rank_nf_service_endpoints(&candidates, Some(name), Some("v1"))
                    .expect("offered");
                assert_eq!(ranked.len(), 1, "{name}");
                let service = ranked[0].service;
                assert_eq!(
                    (service.scheme, service.port, service.prefix.as_str()),
                    root,
                    "{name}"
                );
            }
        }
    }

    /// "Not offered", "offered in another version" and "nothing found" are three
    /// answers to the consumer.
    #[test]
    fn a_version_mismatch_is_not_a_missing_service() {
        let candidates = search_result(serde_json::json!([two_services()]));
        for (found, name, version, error) in [
            (
                &candidates[..],
                "nudm-uecm",
                "v2",
                EndpointSelectionError::UnsupportedApiVersion,
            ),
            (
                &candidates[..],
                "nudm-ueau",
                "v1",
                EndpointSelectionError::ServiceNotOffered,
            ),
            (&[], "nudm-uecm", "v1", EndpointSelectionError::NoCandidate),
        ] {
            assert_eq!(
                rank_nf_service_endpoints(found, Some(name), Some(version)).unwrap_err(),
                error
            );
        }
    }

    /// A service without `versions` serves any version, and a profile without a
    /// service list any service.
    #[test]
    fn a_silent_profile_matches() {
        for profile in [
            serde_json::json!({"ipv4Addresses": ["10.0.0.1"],
                "nfServices": [{"serviceName": "nudm-uecm"}]}),
            serde_json::json!({"ipv4Addresses": ["10.0.0.1"]}),
        ] {
            let candidates = [udm(profile)];
            for version in ["v1", "v9"] {
                assert_eq!(
                    rank_nf_service_endpoints(&candidates, Some("nudm-uecm"), Some(version))
                        .expect("matches")
                        .len(),
                    1
                );
            }
        }
    }

    /// #3599: what an NRF that ignores `data-set` answers.
    #[test]
    fn a_udr_without_the_data_that_was_asked_for_is_no_candidate_3599() {
        let udr = |id: &str, info: serde_json::Value| serde_json::json!({"nfInstanceId": id, "nfType": "UDR", "udrInfo": info});
        let sets = |sets: &[&str]| serde_json::json!({ "supportedDataSets": sets });
        let without = udr("subscriptions", sets(&["SUBSCRIPTION"]));
        let body = serde_json::json!({"nfInstances": [
            without, udr("policies", sets(&["POLICY"])), udr("all", serde_json::json!({})),
        ]});
        let ids = |body: &serde_json::Value, data_set: Option<&str>| {
            let found = parse_search_result(body.to_string().as_bytes(), data_set);
            let ids = found.into_iter().map(|found| found.nf_instance_id);
            ids.collect::<Vec<_>>()
        };
        assert_eq!(ids(&body, Some("P_UE")), ["policies", "all"]);
        assert_eq!(ids(&body, Some("SUBSCRIPTION")), ["subscriptions", "all"]);
        for not_asked in [None, Some("")] {
            assert_eq!(ids(&body, not_asked).len(), 3, "an older consumer");
        }
        let only = serde_json::json!({"nfInstances": [without]});
        assert_eq!(ids(&only, Some("P_UE")), [""; 0]);
    }

    #[test]
    fn a_malformed_search_result_has_no_candidates() {
        for body in ["", "{", "[]", r#"{"nfInstances": 7}"#, "{}"] {
            assert!(
                parse_search_result(body.as_bytes(), None).is_empty(),
                "{body}"
            );
        }
    }

    // ------------------------------------------------------------------
    // The order of the candidates
    // ------------------------------------------------------------------

    /// A producer of `nudm-uecm` with these selection attributes.
    fn producer(id: &str, status: &str, attributes: serde_json::Value) -> serde_json::Value {
        let mut profile = serde_json::json!({
            "nfInstanceId": id, "nfType": "UDM", "nfStatus": status,
            "ipv4Addresses": ["10.0.0.1"],
            "nfServices": [{"serviceName": "nudm-uecm"}]
        });
        profile
            .as_object_mut()
            .expect("object")
            .extend(attributes.as_object().expect("object").clone());
        profile
    }

    /// The instance IDs in the order for `draw`.
    fn order(candidates: &[NfInstanceCandidate], draw: impl FnMut(u32) -> u32) -> Vec<&str> {
        let matching = match_endpoints(candidates, Some("nudm-uecm"), None).expect("matching");
        rank(matching, draw)
            .iter()
            .map(|e| e.candidate.nf_instance_id.as_str())
            .collect()
    }

    /// How often each producer comes first when every number is drawn once.
    fn shares(candidates: &[NfInstanceCandidate], total: u32) -> HashMap<String, u32> {
        let mut shares = HashMap::new();
        for number in 0..total {
            let mut first = Some(number);
            let head = order(candidates, |n| match first.take() {
                Some(number) => {
                    assert_eq!(n, total, "the sum of the weights");
                    number
                }
                None => 0,
            })[0]
                .to_string();
            *shares.entry(head).or_insert(0) += 1;
        }
        shares
    }

    /// The lowest priority value first, whatever is drawn. The priority of the
    /// service prevails over that of the NF.
    #[test]
    fn the_lowest_priority_comes_first() {
        let mut of_service = producer(
            "service-1",
            "REGISTERED",
            serde_json::json!({"priority": 9}),
        );
        of_service["nfServices"][0]["priority"] = 1.into();
        let candidates = search_result(serde_json::json!([
            producer(
                "nf-5",
                "REGISTERED",
                serde_json::json!({"priority": 5, "capacity": 1000})
            ),
            of_service,
            producer(
                "nf-3",
                "REGISTERED",
                serde_json::json!({"priority": 3, "load": 99})
            ),
        ]));
        for last in [false, true] {
            assert_eq!(
                order(&candidates, |n| if last { n - 1 } else { 0 }),
                ["service-1", "nf-3", "nf-5"]
            );
        }
    }

    /// Equal priorities share the requests by capacity, less the load.
    #[test]
    fn equal_priorities_share_by_free_capacity() {
        let candidates = search_result(serde_json::json!([
            producer("one", "REGISTERED", serde_json::json!({"capacity": 10})),
            producer("three", "REGISTERED", serde_json::json!({"capacity": 30})),
            producer(
                "busy",
                "REGISTERED",
                serde_json::json!({"capacity": 100, "load": 80})
            ),
            producer(
                "full",
                "REGISTERED",
                serde_json::json!({"capacity": 100, "load": 100})
            ),
            producer("none", "REGISTERED", serde_json::json!({"capacity": 0})),
        ]));
        let shares = shares(&candidates, 61);
        for (id, share) in [("one", 10), ("three", 30), ("busy", 20), ("full", 1)] {
            assert_eq!(shares.get(id), Some(&share), "{id}");
        }
        assert_eq!(shares.get("none"), None);
        // But it is an alternate, after all the others.
        assert_eq!(order(&candidates, |_| 0).last(), Some(&"none"));
    }

    /// Producers without any capacity are still used when there are no others.
    #[test]
    fn producers_without_capacity_share_evenly() {
        let zero = serde_json::json!({"capacity": 0});
        let candidates = search_result(serde_json::json!([
            producer("a", "REGISTERED", zero.clone()),
            producer("b", "REGISTERED", zero),
        ]));
        let shares = shares(&candidates, 2);
        assert_eq!((shares["a"], shares["b"]), (1, 1));
    }

    /// The public entry point draws: two equal producers both come first.
    #[test]
    fn equal_producers_both_get_requests() {
        let candidates = search_result(serde_json::json!([
            producer("a", "REGISTERED", serde_json::json!({})),
            producer("b", "REGISTERED", serde_json::json!({})),
        ]));
        let mut heads = std::collections::HashSet::new();
        for _ in 0..200 {
            let ranked =
                rank_nf_service_endpoints(&candidates, Some("nudm-uecm"), None).expect("ranked");
            assert_eq!(ranked.len(), 2);
            heads.insert(ranked[0].candidate.nf_instance_id.clone());
        }
        assert_eq!(heads.len(), 2);
    }

    /// A SUSPENDED NF is neither chosen nor an alternate while a REGISTERED one
    /// matches; without any it is tried.
    #[test]
    fn a_suspended_nf_is_no_alternate_to_a_registered_one() {
        let suspended = producer("down", "SUSPENDED", serde_json::json!({"priority": 1}));
        let up = producer("up", "REGISTERED", serde_json::json!({"priority": 50}));
        let both = search_result(serde_json::json!([suspended, up]));
        assert_eq!(order(&both, |_| 0), ["up"]);
        let one = search_result(serde_json::json!([suspended]));
        assert_eq!(order(&one, |_| 0), ["down"]);
    }

    /// An NF with a better priority that does not offer the service is no candidate.
    #[test]
    fn only_producers_of_the_service_are_ranked() {
        let mut other = producer("other", "REGISTERED", serde_json::json!({"priority": 1}));
        other["nfServices"][0]["serviceName"] = "nudm-sdm".into();
        let candidates = search_result(serde_json::json!([
            other,
            producer("this", "REGISTERED", serde_json::json!({"priority": 90})),
        ]));
        assert_eq!(order(&candidates, |_| 0), ["this"]);
    }

    // ------------------------------------------------------------------
    // The discovery cache
    // ------------------------------------------------------------------

    const HOUR: std::time::Duration = std::time::Duration::from_secs(3600);

    fn key(factors: &[(&str, &str)]) -> String {
        discovery_cache_key(
            &factors
                .iter()
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect(),
        )
    }

    /// A query that differs in one parameter, whichever, has another key.
    #[test]
    fn the_cache_key_covers_every_parameter() {
        let query = [("target-nf-type", "UDM"), ("requester-nf-type", "AMF")];
        let base = key(&query);
        assert_eq!(base, key(&[query[1], query[0]]), "the order does not count");
        for (name, value) in [
            ("requester-nf-type", "SMF"),
            ("requester-nf-instance-id", "amf-1"),
            ("supi", "imsi-1"),
            ("target-nf-set-id", "set1"),
            ("a-parameter-of-a-later-release", ""),
        ] {
            assert_ne!(base, key(&[query[0], query[1], (name, value)]), "{name}");
        }
        // A value cannot pass for the next name.
        assert_ne!(key(&[("a", "bc")]), key(&[("ab", "c")]));
        assert!(!key(&[("supi", "imsi-001010000000001")]).contains("imsi"));
    }

    /// The bound is a hard one: the oldest entry makes room (scpd-#102).
    #[test]
    fn a_full_cache_evicts_the_oldest() {
        let cache = DiscoveryCache::with_max_entries(2);
        for key in ["1", "2", "3"] {
            cache.put(key.to_string(), Vec::new(), HOUR);
        }
        assert_eq!(cache.len(), 2);
        assert!(cache.get("1").is_none());
        assert!(cache.get("2").is_some() && cache.get("3").is_some());
    }

    /// An entry past its validity is not served, and the purge frees its place.
    #[test]
    fn an_expired_entry_is_not_served() {
        let cache = DiscoveryCache::with_max_entries(8);
        cache.put("1".to_string(), Vec::new(), std::time::Duration::ZERO);
        assert!(cache.get("1").is_none());
        assert_eq!(cache.len(), 1);
        cache.purge_expired();
        assert_eq!(cache.len(), 0);
    }
}
