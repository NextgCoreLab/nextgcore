//! SBI Context Management
//!
//! Context management for SBI operations, including NF instance management
//! and service discovery context.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{watch, RwLock};

use crate::client::{canonical_host, SbiClient};
use crate::client_cache::ClientCache;
use crate::message::{PlmnId, SNssai};
use crate::oauth::TokenPlmns;
use crate::selection::{order_instances, Among, DEFAULT_CAPACITY, DEFAULT_PRIORITY};
use crate::types::{NfType, SbiServiceType, UriScheme};

/// NF Service information
#[derive(Debug, Clone)]
pub struct NfService {
    /// Service name
    pub name: String,
    /// Service type
    pub service_type: SbiServiceType,
    /// API versions supported
    pub versions: Vec<String>,
    /// Service URI scheme
    pub scheme: UriScheme,
    /// Service FQDN
    pub fqdn: Option<String>,
    /// Service IP addresses
    pub ip_addresses: Vec<String>,
    /// Service port
    pub port: u16,
    /// The NFService's `serviceInstanceId` (TS 29.510 §6.1.6.2.3), when the
    /// profile names one.
    pub service_instance_id: Option<String>,
    /// The NFService's `defaultNotificationSubscriptions` (TS 29.510
    /// §6.1.6.2.3) as the NRF returned them: this service instance's defaults,
    /// which a consumer that named it takes before its NF's (TS 29.518
    /// §5.2.2.3.5.3 step 1). Empty when it names none.
    pub default_notification_subscriptions: Vec<serde_json::Value>,
    /// The NFService's own `priority` (TS 29.510 §6.1.6.2.3), which goes before its
    /// NF's (#2919). `None` when it states none.
    pub priority: Option<u16>,
    /// The NFService's own `capacity`, likewise.
    pub capacity: Option<u16>,
}

impl NfService {
    pub fn new(name: impl Into<String>, service_type: SbiServiceType) -> Self {
        Self {
            name: name.into(),
            service_type,
            versions: vec!["v1".to_string()],
            scheme: UriScheme::Http,
            fqdn: None,
            ip_addresses: Vec::new(),
            port: 80,
            service_instance_id: None,
            default_notification_subscriptions: Vec::new(),
            priority: None,
            capacity: None,
        }
    }
}

/// NF Instance information - matches nextgcore_sbi_nf_instance_t
#[derive(Debug, Clone)]
pub struct NfInstance {
    /// NF Instance ID (UUID)
    pub id: String,
    /// NF Type
    pub nf_type: NfType,
    /// NF Status
    pub nf_status: NfStatus,
    /// FQDN
    pub fqdn: Option<String>,
    /// IPv4 addresses
    pub ipv4_addresses: Vec<String>,
    /// IPv6 addresses
    pub ipv6_addresses: Vec<String>,
    /// PLMN list
    pub plmn_list: Vec<PlmnId>,
    /// S-NSSAI list
    pub s_nssai_list: Vec<SNssai>,
    /// Services provided
    pub services: Vec<NfService>,
    /// Heartbeat timer interval (seconds)
    pub heartbeat_interval: u32,
    /// Load percentage (0-100)
    pub load: u8,
    /// Priority
    pub priority: u16,
    /// Capacity
    pub capacity: u16,
    /// The profile's `lmfInfo` as the NRF returned it (TS 29.510 §6.1.6.2.46), for
    /// an LMF consumer's selection (TS 23.273 §5.1, #997). `None` when absent.
    pub lmf_info: Option<serde_json::Value>,
    /// Of the profile of an SMF, the members that say what it serves, as the NRF returned
    /// them: `smfInfo`, `smfInfoList`, `sNssais` and `perPlmnSnssaiList` (TS 29.510
    /// §6.1.6.2.2). For an SMF consumer's selection (TS 23.501 §6.3.2, #2813).
    pub smf_info: Option<serde_json::Value>,
    /// What the profile says about the subscribers that this NF serves
    /// ([`crate::subscriber::of_profile`], #3511). `None`: it serves everybody.
    pub subscriber_info: Option<serde_json::Value>,
    /// The profile's `nfSetIdList` (TS 29.510 §6.1.6.2.2): the NF sets this instance
    /// belongs to (TS 23.501 §5.21.3). Empty when the profile names none. A consumer
    /// that bound a context to a set reads it to tell whether another instance may
    /// stand in for the one it bound to (#1518).
    pub nf_set_ids: Vec<String>,
    /// The profile's `defaultNotificationSubscriptions` (TS 29.510 §6.1.6.2.2,
    /// `DefaultNotificationSubscription` §6.1.6.2.4) as the NRF returned them:
    /// where this NF takes a notification it never subscribed to, e.g. an LMF's
    /// uplink LPP or NRPPa (TS 29.518 §5.2.2.3.5.3, §5.2.2.3.6.3). Empty when
    /// the profile names none.
    pub default_notification_subscriptions: Vec<serde_json::Value>,
}

impl NfInstance {
    pub fn new(id: impl Into<String>, nf_type: NfType) -> Self {
        Self {
            id: id.into(),
            nf_type,
            nf_status: NfStatus::Registered,
            fqdn: None,
            ipv4_addresses: Vec::new(),
            ipv6_addresses: Vec::new(),
            plmn_list: Vec::new(),
            s_nssai_list: Vec::new(),
            services: Vec::new(),
            heartbeat_interval: 10,
            load: 0,
            priority: DEFAULT_PRIORITY,
            capacity: DEFAULT_CAPACITY,
            lmf_info: None,
            smf_info: None,
            subscriber_info: None,
            nf_set_ids: Vec::new(),
            default_notification_subscriptions: Vec::new(),
        }
    }

    /// The `nfSetIdList` of an NFProfile as the NRF returned it (TS 29.510
    /// §6.1.6.2.2), the non-empty string entries only.
    pub fn set_ids_from_profile(profile: &serde_json::Value) -> Vec<String> {
        profile
            .get("nfSetIdList")
            .and_then(|l| l.as_array())
            .map(|l| {
                l.iter()
                    .filter_map(|s| s.as_str())
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Whether this instance is in any of `sets` (#1518). NF Set IDs are compared
    /// case-insensitively: "NF Set ID shall be handled as case-insensitive string"
    /// (TS 29.571 §5.4.2 `NfSetId`, TS 23.003 §28.12).
    pub fn in_any_set(&self, sets: &[String]) -> bool {
        self.nf_set_ids
            .iter()
            .any(|mine| sets.iter().any(|s| s.eq_ignore_ascii_case(mine)))
    }

    /// Add a service to this NF instance
    pub fn add_service(&mut self, service: NfService) {
        self.services.push(service);
    }

    /// This instance's own host (TS 29.510 §6.1.6.2.2): its first IPv4 address, else
    /// its first IPv6 address, else its FQDN (#1324); over TLS its FQDN first (#2918).
    pub fn host(&self) -> Option<&String> {
        self.host_of(None)
    }

    /// The host to dial for `service`, else for the instance. Over TLS it is the
    /// service's FQDN, else the instance's (TS 29.510 Table 6.2.6.2.4-1 NOTE 1), and
    /// the client connects to the address noted for it
    /// ([`crate::nf_addressing::note_address`]).
    fn host_of<'a>(&'a self, service: Option<&'a NfService>) -> Option<&'a String> {
        let address = service
            .and_then(|s| s.ip_addresses.first())
            .or(self.ipv4_addresses.first())
            .or(self.ipv6_addresses.first());
        let stated = |name: &'a Option<String>| name.as_ref().filter(|n| !n.is_empty());
        let name = service
            .and_then(|s| stated(&s.fqdn))
            .or_else(|| stated(&self.fqdn));
        let scheme = service.map(|s| s.scheme).unwrap_or_default();
        match (name, address) {
            (Some(name), Some(address)) if crate::nf_addressing::over_tls(scheme) => {
                let port = service.or(self.services.first()).map_or(80, |s| s.port);
                crate::nf_addressing::note_address(name, port, address);
                Some(name)
            }
            (name, address) => address.or(name),
        }
    }

    /// Find a service by type
    pub fn find_service(&self, service_type: SbiServiceType) -> Option<&NfService> {
        self.services
            .iter()
            .find(|s| s.service_type == service_type)
    }

    /// The `(host, port)` a consumer dials for `service_type` on this instance:
    /// the service's own IP, else the instance IPv4, else its IPv6, else the service FQDN, else
    /// the instance FQDN, on the service's port; over TLS the FQDNs first (#2918). The one
    /// spelling every
    /// consumer uses, so a failed endpoint can be matched back to its profile
    /// (#435, #664).
    pub fn endpoint_for(&self, service_type: SbiServiceType) -> Option<(String, u16)> {
        let svc = self.find_service(service_type)?;
        // #1324: an IPv6-only instance is reachable too.
        Some((self.host_of(Some(svc))?.clone(), svc.port))
    }

    /// Whether this instance serves `service` at `host:port`, `host` in the spelling of
    /// [`canonical_host`] (#2925).
    fn serves_at(&self, service: SbiServiceType, host: &str, port: u16) -> bool {
        self.services
            .iter()
            .filter(|s| s.service_type == service && s.port == port)
            .any(|s| {
                s.ip_addresses
                    .iter()
                    .chain(&self.ipv4_addresses)
                    .chain(&self.ipv6_addresses)
                    .chain(&s.fqdn)
                    .chain(&self.fqdn)
                    .any(|h| canonical_host(h) == host)
            })
    }

    /// Every `(host, port)` this instance can be reached at, for any service.
    fn endpoints(&self) -> impl Iterator<Item = (&str, u16)> + '_ {
        self.services.iter().flat_map(move |svc| {
            svc.ip_addresses
                .iter()
                .chain(self.ipv4_addresses.iter())
                .chain(self.ipv6_addresses.iter())
                .chain(svc.fqdn.iter())
                .chain(self.fqdn.iter())
                .map(move |h| (h.as_str(), svc.port))
        })
    }
}

/// NF Status
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NfStatus {
    Registered,
    Suspended,
    Undiscoverable,
}

/// Subscription information for NF status notifications
#[derive(Debug, Clone)]
pub struct NfSubscription {
    /// Subscription ID
    pub id: String,
    /// Callback URI for notifications
    pub callback_uri: String,
    /// NF type to subscribe to
    pub nf_type: Option<NfType>,
    /// Service names to subscribe to
    pub service_names: Vec<String>,
    /// Validity time (seconds from now)
    pub validity_time: Option<u64>,
}

/// A discovered NF instance plus the deadline after which it must not be
/// selected again (#235).
///
/// The deadline is a monotonic [`Instant`], not a wall-clock time, so a clock
/// step cannot make a live entry look expired or vice versa.
#[derive(Debug, Clone)]
struct CachedNfInstance {
    instance: NfInstance,
    /// `None` means "never expires" — the state every entry was in before #235,
    /// and still what [`SbiContext::add_nf_instance`] produces.
    expires_at: Option<Instant>,
}

impl CachedNfInstance {
    /// Whether this entry is past its validity deadline.
    ///
    /// A zero validity expires immediately and deterministically, which is what
    /// lets the expiry tests run without sleeping.
    fn is_expired(&self) -> bool {
        self.expires_at
            .is_some_and(|deadline| Instant::now() >= deadline)
    }
}

/// Cache validity applied to a discovered NF profile when the NRF's
/// `SearchResult` omits `validityPeriod` (#235).
///
/// 3600s, matching `nrfd`'s own `NRF_DISC_VALIDITY_PERIOD` default. The point of
/// having a fallback at all is that a *foreign* NRF which omits the member must
/// not mean "cache this peer forever" — an hour is a bound, not a guess at what
/// that NRF intended.
pub const DEFAULT_NF_DISCOVERY_VALIDITY_SECS: u64 = 3600;

/// The longest a validity a peer states is believed (#2916): a discovery answer's
/// `validityPeriod`, an OCI's `Period-of-Validity`. An absurd one must not overflow
/// the deadline computed from it.
pub(crate) const MAX_PEER_VALIDITY: Duration = Duration::from_secs(24 * 3600);

/// Read a discovery `SearchResult`'s `validityPeriod` (seconds, TS 29.510
/// §6.1.6.2.x) as a cache TTL, falling back to
/// [`DEFAULT_NF_DISCOVERY_VALIDITY_SECS`].
///
/// A `validityPeriod` of `0` is honoured as zero rather than coerced to the
/// default: an NRF saying "do not cache this" is a legitimate instruction, and
/// silently replacing it with an hour would be the lower-layer-can-never-win
/// mistake.
pub fn search_result_validity(search_result: &serde_json::Value) -> Duration {
    match search_result.get("validityPeriod").and_then(|v| v.as_u64()) {
        Some(secs) => Duration::from_secs(secs).min(MAX_PEER_VALIDITY),
        None => Duration::from_secs(DEFAULT_NF_DISCOVERY_VALIDITY_SECS),
    }
}

/// How long an endpoint that just failed at the transport level is avoided
/// (#664). Long enough to outlast an NRF that still lists a dead pod's profile
/// (heartbeat expiry is 2 x heartBeatTimer, 20 s by default), short enough that
/// a peer which comes back at the same address is used again soon. A success
/// to the endpoint clears it at once.
pub const ENDPOINT_HOLD_DOWN: Duration = Duration::from_secs(30);

/// How many endpoints with evicted instances are remembered; the oldest goes first. There is no
/// time limit: a resource can be as old as this process (#4007).
const MAX_EVICTED: usize = 1024;

/// How long the NRF is not asked again for a service at an endpoint that has no instance
/// any more, after it answered.
const SEARCH_FOR_EVICTED: Duration = Duration::from_secs(5);

/// How a search for other instances than those evicted from an endpoint ended (#3896).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Searched {
    /// The NRF named an instance with the service at another endpoint.
    Named,
    /// It answered and named none.
    Nothing,
    /// It did not answer. That says nothing about the instances, so it may be asked again.
    Failed,
}

/// When and how a search ended; `None` while it goes on. Closed with `None`: it was dropped.
pub(crate) type SearchEnd = Option<(Instant, Searched)>;

/// What a request may do that has no instance to go to.
pub(crate) enum MaySearch {
    /// Ask the NRF, and say here how that ended.
    Now(watch::Sender<SearchEnd>),
    /// Another request is asking already.
    Wait(watch::Receiver<SearchEnd>),
    /// The NRF was asked a moment ago.
    No,
}

/// The instances that were at an endpoint when they were evicted or left it, the last of each NF
/// type, when that was, and the last search for others with each service.
struct Evicted {
    at: Instant,
    instances: Vec<NfInstance>,
    searched: HashMap<SbiServiceType, watch::Receiver<SearchEnd>>,
}

/// A transport failure recorded against an endpoint (#664).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndpointFailure {
    /// When it failed.
    pub at: Instant,
    /// `true` when the request provably never reached the peer (connection
    /// refused/reset before sending, connect timeout): safe to resend anywhere.
    pub undelivered: bool,
}

/// Re-runs NRF discovery for `(target NF type, service name)` on behalf of the
/// SBI client (#664), and says whether the NRF answered. Each NF registers its
/// own, because the discovery query (requester type, extra query factors) is
/// NF-specific.
pub type RediscoveryHook = Arc<
    dyn Fn(NfType, String) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send>>
        + Send
        + Sync,
>;

/// The most clients [`SbiContext::get_client`] and
/// [`SbiContext::get_tokened_client`] each cache (#1659, #2921).
pub const PEER_CLIENTS_MAX: usize = 128;

/// The most clients [`SbiContext::get_callback_client`] caches (#2921).
pub const CALLBACK_CLIENTS_MAX: usize = 64;

fn lock<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// SBI Context - manages NF instances and clients
pub struct SbiContext {
    /// Self NF instance
    self_instance: RwLock<Option<NfInstance>>,
    /// Discovered NF instances by ID, each with its validity deadline (#235)
    nf_instances: RwLock<HashMap<String, CachedNfInstance>>,
    /// Clients by endpoint. As the two below, a std lock never held across an await.
    clients: std::sync::Mutex<ClientCache<String>>,
    /// Token-carrying clients by (target NF type, endpoint, OAuth2 client, PLMNs), for
    /// [`SbiContext::get_tokened_client`] (#1659).
    tokened_clients: std::sync::Mutex<ClientCache<(NfType, String, usize, Option<TokenPlmns>)>>,
    /// Clients for addresses a peer supplied (#2921), apart from `clients`: a
    /// consumer that names many cannot push out the client of a producer.
    callback_clients: std::sync::Mutex<ClientCache<String>>,
    /// Subscriptions
    subscriptions: RwLock<HashMap<String, NfSubscription>>,
    /// NRF URI
    nrf_uri: RwLock<Option<String>>,
    /// Endpoints (`host:port`) whose last transport attempt failed (#664).
    /// A std lock: never held across an await, and read from sync sort keys.
    failed_endpoints: std::sync::RwLock<HashMap<String, EndpointFailure>>,
    /// Endpoints (`host:port`) whose instances were evicted, and these (#3896).
    evicted: std::sync::RwLock<HashMap<String, Evicted>>,
    /// NRF re-discovery, registered by the NF (#664).
    rediscovery: std::sync::RwLock<Option<RediscoveryHook>>,
    /// How long the clients of this context try to connect to a peer, if the NF set it.
    connect_timeout: std::sync::OnceLock<Duration>,
}

/// #1681: the largest answer a client reads from a peer that is not the NRF, for
/// a configuration from [`crate::security::sbi_peer_client_config`] whose caller
/// sets no other limit, those of [`SbiContext::get_client`] and
/// [`SbiContext::get_tokened_client`] among them. It is the NRF discovery bound
/// amfd uses (#1674). A larger body is refused, announced or streamed, so a
/// faulty or compromised peer cannot make the NF buffer it.
pub const PEER_MAX_RESPONSE_BODY: usize = 4 * 1024 * 1024;

impl SbiContext {
    /// Create a new SBI context
    pub fn new() -> Self {
        Self {
            self_instance: RwLock::new(None),
            nf_instances: RwLock::new(HashMap::new()),
            clients: std::sync::Mutex::new(ClientCache::new(PEER_CLIENTS_MAX)),
            tokened_clients: std::sync::Mutex::new(ClientCache::new(PEER_CLIENTS_MAX)),
            callback_clients: std::sync::Mutex::new(ClientCache::new(CALLBACK_CLIENTS_MAX)),
            subscriptions: RwLock::new(HashMap::new()),
            nrf_uri: RwLock::new(None),
            failed_endpoints: std::sync::RwLock::new(HashMap::new()),
            evicted: std::sync::RwLock::new(HashMap::new()),
            rediscovery: std::sync::RwLock::new(None),
            connect_timeout: std::sync::OnceLock::new(),
        }
    }

    /// Record a transport failure to `host:port` (#664). Instances reachable
    /// there sort last in every lookup for [`ENDPOINT_HOLD_DOWN`].
    pub fn note_endpoint_failure(&self, host: &str, port: u16, undelivered: bool) {
        if let Ok(mut map) = self.failed_endpoints.write() {
            // #2921: one that is over says nothing any more.
            map.retain(|_, f| f.at.elapsed() < ENDPOINT_HOLD_DOWN);
            map.insert(
                format!("{host}:{port}"),
                EndpointFailure {
                    at: Instant::now(),
                    undelivered,
                },
            );
        }
    }

    /// The peer at `host:port` answered: it is not dead, whatever happened before.
    pub fn clear_endpoint_failure(&self, host: &str, port: u16) {
        let key = format!("{host}:{port}");
        let present = self
            .failed_endpoints
            .read()
            .map(|m| m.contains_key(&key))
            .unwrap_or(false);
        if present {
            if let Ok(mut map) = self.failed_endpoints.write() {
                map.remove(&key);
            }
        }
    }

    /// The failure recorded against `host:port` within the hold-down, if any.
    pub fn endpoint_failure(&self, host: &str, port: u16) -> Option<EndpointFailure> {
        let map = self.failed_endpoints.read().ok()?;
        map.get(&format!("{host}:{port}"))
            .copied()
            .filter(|f| f.at.elapsed() < ENDPOINT_HOLD_DOWN)
    }

    /// Whether `host:port` failed within the hold-down.
    pub fn endpoint_held_down(&self, host: &str, port: u16) -> bool {
        self.endpoint_failure(host, port).is_some()
    }

    /// Whether any endpoint of `instance` is held down.
    pub fn instance_held_down(&self, instance: &NfInstance) -> bool {
        let Ok(map) = self.failed_endpoints.read() else {
            return false;
        };
        if map.is_empty() {
            return false;
        }
        instance.endpoints().any(|(h, p)| {
            map.get(&format!("{h}:{p}"))
                .is_some_and(|f| f.at.elapsed() < ENDPOINT_HOLD_DOWN)
        })
    }

    /// Order `instances` for selection ([`crate::selection`], #2919), held-down ones
    /// last, and before them those whose traffic is being reduced (#2922). A held-down
    /// instance stays selectable when nothing else exists: avoiding a peer is not the
    /// same as refusing the only one there is.
    fn in_order(
        &self,
        instances: Vec<NfInstance>,
        service: Option<SbiServiceType>,
        among: Among,
    ) -> Vec<NfInstance> {
        let now = Instant::now();
        let reduced = |i: &NfInstance| {
            i.endpoints()
                .any(|(h, p)| crate::throttle::status_throttle().reduces(h, p, now))
        };
        order_instances(instances, service, among, |i| {
            (self.instance_held_down(i), reduced(i))
        })
    }

    /// How long the clients of [`Self::get_client`] and [`Self::get_tokened_client`] try to
    /// connect to a peer other than the NRF. For an NF that gives up a request before the
    /// usual limit: an address that does not answer at all is noted as failed, and the request
    /// sent to the next one (#664), only when the connect has failed while somebody waits for
    /// it. To be set once, before the first client is made.
    pub fn set_connect_timeout(&self, limit: Duration) {
        let _ = self.connect_timeout.set(limit);
    }

    /// Register this NF's NRF re-discovery (#664).
    pub fn set_rediscovery_hook(&self, hook: RediscoveryHook) {
        if let Ok(mut slot) = self.rediscovery.write() {
            *slot = Some(hook);
        }
    }

    /// Run the registered re-discovery, if any. Returns whether the NRF answered it.
    pub async fn rediscover(&self, nf_type: NfType, service_name: &str) -> bool {
        let hook = self.rediscovery.read().ok().and_then(|h| h.clone());
        match hook {
            Some(hook) => hook(nf_type, service_name.to_string()).await,
            None => false,
        }
    }

    /// Replace every cached instance of `nf_type` with the profiles one discovery
    /// answer returned (#664), each valid for `validity`.
    ///
    /// Discovery used to MERGE into the cache, so a profile the NRF had dropped
    /// (a restarted pod registers under a new random instance id) stayed
    /// selectable for its whole validity, next to its replacement. The answer is
    /// the NRF's current view; anything of that type it no longer lists goes.
    pub async fn replace_nf_instances(
        &self,
        nf_type: NfType,
        fresh: Vec<NfInstance>,
        validity: Duration,
    ) {
        let mut instances = self.nf_instances.write().await;
        let keep: std::collections::HashSet<&str> = fresh.iter().map(|i| i.id.as_str()).collect();
        let dropped: Vec<String> = instances
            .iter()
            .filter(|(id, c)| c.instance.nf_type == nf_type && !keep.contains(id.as_str()))
            .map(|(id, _)| id.clone())
            .collect();
        for id in &dropped {
            if let Some(gone) = instances.remove(id) {
                self.remember_left(&gone.instance, None);
            }
        }
        let expires_at = Some(Instant::now() + validity.min(MAX_PEER_VALIDITY));
        for instance in fresh {
            let cached = CachedNfInstance {
                instance,
                expires_at,
            };
            self.put(&mut instances, cached);
        }
        drop(instances);
        for id in dropped {
            log::info!(
                "Dropped {} instance {id} from the discovery cache: the NRF no longer lists it",
                nf_type.to_str()
            );
        }
    }

    /// Set the self NF instance
    pub async fn set_self_instance(&self, instance: NfInstance) {
        let mut self_instance = self.self_instance.write().await;
        *self_instance = Some(instance);
    }

    /// Get the self NF instance
    pub async fn get_self_instance(&self) -> Option<NfInstance> {
        let self_instance = self.self_instance.read().await;
        self_instance.clone()
    }

    /// Set the NRF URI.
    ///
    /// [`SbiContext::get_client`] dials this URI's authority with the NRF
    /// client TLS (#1617), so a client cached for the old or the new NRF
    /// authority is dropped: it was built for the other role.
    pub async fn set_nrf_uri(&self, uri: impl Into<String>) {
        let uri = uri.into();
        crate::nrf_tls::log_nrf_client_tls(&uri);
        let old = self.nrf_uri.write().await.replace(uri.clone());
        self.forget_nrf_clients(old.iter().chain(std::iter::once(&uri)))
            .await;
    }

    /// Forget the NRF URI (a test restoring the "no NRF configured" state).
    pub async fn clear_nrf_uri(&self) {
        let old = self.nrf_uri.write().await.take();
        self.forget_nrf_clients(old.iter()).await;
    }

    async fn forget_nrf_clients(&self, uris: impl Iterator<Item = &String>) {
        let uris: Vec<&String> = uris.collect();
        for cache in [&self.clients, &self.callback_clients] {
            lock(cache).retain(|_, client| {
                let c = client.config();
                !uris
                    .iter()
                    .any(|u| crate::nrf_tls::is_nrf_authority(u, &c.host, c.port))
            });
        }
    }

    /// Get the NRF URI
    pub async fn get_nrf_uri(&self) -> Option<String> {
        let nrf_uri = self.nrf_uri.read().await;
        nrf_uri.clone()
    }

    /// Add an NF instance that **never expires**.
    ///
    /// This is the pre-#235 behaviour, kept for callers that seed the registry
    /// by hand (tests, and the strict-peer harnesses that stand in for a real
    /// NRF). A production discovery path should use
    /// [`Self::add_nf_instance_with_validity`] instead: an entry added here is
    /// selected for the whole process lifetime, which is exactly the permanent
    /// staleness #235 was filed about.
    pub async fn add_nf_instance(&self, instance: NfInstance) {
        let mut instances = self.nf_instances.write().await;
        let cached = CachedNfInstance {
            instance,
            expires_at: None,
        };
        self.put(&mut instances, cached);
    }

    /// Add a discovered NF instance that stops being selectable after
    /// `validity` (#235, TS 29.510 §6.1.6.2.x `validityPeriod`).
    ///
    /// Once the deadline passes, the reads below behave as if the entry were
    /// absent, so the caller's "not in cache -> discover" branch runs again and
    /// picks up whatever the NRF says now. A `validity` of zero expires the
    /// entry immediately, which is the lever the tests use.
    pub async fn add_nf_instance_with_validity(&self, instance: NfInstance, validity: Duration) {
        let mut instances = self.nf_instances.write().await;
        let cached = CachedNfInstance {
            instance,
            expires_at: Some(Instant::now() + validity.min(MAX_PEER_VALIDITY)),
        };
        self.put(&mut instances, cached);
    }

    /// Remove an NF instance
    pub async fn remove_nf_instance(&self, id: &str) -> Option<NfInstance> {
        let mut instances = self.nf_instances.write().await;
        let gone = instances.remove(id).map(|cached| cached.instance)?;
        self.remember_left(&gone, None);
        Some(gone)
    }

    /// Cache a profile in the place of the one that its instance had.
    fn put(&self, instances: &mut HashMap<String, CachedNfInstance>, cached: CachedNfInstance) {
        let id = cached.instance.id.clone();
        if let Some(old) = instances.remove(&id) {
            self.remember_left(&old.instance, Some(&cached.instance));
        }
        instances.insert(id, cached);
    }

    /// Remember that `old` was at the endpoints that its profile `now` is without (#4007). An
    /// NF that stops deregisters, so its profile goes before any request to it fails. Who has
    /// something there still sends its next request to the old address.
    fn remember_left(&self, old: &NfInstance, now: Option<&NfInstance>) {
        let left: std::collections::HashSet<(&str, u16)> = old
            .endpoints()
            .filter(|at| !now.is_some_and(|now| now.endpoints().any(|e| e == *at)))
            .collect();
        for (host, port) in left {
            self.remember_evicted(format!("{host}:{port}"), std::slice::from_ref(old));
        }
    }

    /// Evict a cached NF instance because sending to it failed (#235).
    ///
    /// Returns whether an entry was actually removed, so a caller can log the
    /// difference between "we dropped the stale peer" and "someone else already
    /// had". Separate from [`Self::remove_nf_instance`] so the *reason* is
    /// legible at the call site: a delivery failure is evidence the profile is
    /// wrong, and the next request should re-discover rather than retry an
    /// endpoint the NRF may already have replaced.
    pub async fn evict_nf_instance_on_failure(&self, id: &str) -> bool {
        let removed = {
            let mut instances = self.nf_instances.write().await;
            let gone = instances.remove(id);
            if let Some(gone) = &gone {
                self.remember_left(&gone.instance, None);
            }
            gone.is_some()
        };
        if removed {
            log::info!(
                "Evicted NF instance {id} from the discovery cache after a delivery failure"
            );
        }
        removed
    }

    /// Evict every cached NF instance reachable at `host:port`, because a
    /// transport attempt to that endpoint just failed (#435).
    ///
    /// The endpoint-keyed sibling of [`Self::evict_nf_instance_on_failure`]. The
    /// SBI client calls it, so callers that only hold `(host, port)` get the
    /// eviction: by the time a request fails, most of them no longer know which
    /// cache entry they resolved from. Before #435 only `udmd` evicted, so an AMF
    /// or AUSF kept dialling a replaced pod's IP for the whole `validityPeriod`
    /// (3600 s by default).
    ///
    /// "Reachable at" mirrors how consumers resolve a cached profile: a service
    /// on `port` whose own IP or FQDN, or else the instance's IPv4 address or
    /// FQDN, is `host`. Returns the evicted IDs; an endpoint matching nothing
    /// (the NRF itself, a notification URI, an env-var fallback) evicts nothing.
    pub async fn evict_nf_instances_at_endpoint(&self, host: &str, port: u16) -> Vec<String> {
        self.take_nf_instances_at_endpoint(host, port)
            .await
            .into_iter()
            .map(|i| i.id)
            .collect()
    }

    /// [`Self::evict_nf_instances_at_endpoint`], returning the evicted profiles
    /// themselves, so the SBI client knows which NF type and service to find a
    /// replacement for (#664).
    pub async fn take_nf_instances_at_endpoint(&self, host: &str, port: u16) -> Vec<NfInstance> {
        let mut instances = self.nf_instances.write().await;
        let dead: Vec<String> = instances
            .iter()
            .filter(|(_, cached)| {
                cached
                    .instance
                    .endpoints()
                    .any(|(h, p)| h == host && p == port)
            })
            .map(|(id, _)| id.clone())
            .collect();
        let taken: Vec<NfInstance> = dead
            .iter()
            .filter_map(|id| instances.remove(id).map(|c| c.instance))
            .collect();
        drop(instances);
        for inst in &taken {
            log::info!(
                "Evicted NF instance {} from the discovery cache: {host}:{port} is unreachable",
                inst.id
            );
        }
        if !taken.is_empty() {
            self.remember_evicted(format!("{host}:{port}"), &taken);
        }
        taken
    }

    fn remember_evicted(&self, endpoint: String, instances: &[NfInstance]) {
        let Ok(mut evicted) = self.evicted.write() else {
            return;
        };
        if evicted.len() >= MAX_EVICTED && !evicted.contains_key(&endpoint) {
            let oldest = evicted.iter().min_by_key(|(_, e)| e.at);
            if let Some(oldest) = oldest.map(|(endpoint, _)| endpoint.clone()) {
                evicted.remove(&oldest);
            }
        }
        let mut instances = instances.to_vec();
        // What was asked already still counts.
        let before = evicted.remove(&endpoint);
        let (others, searched) = before.map(|e| (e.instances, e.searched)).unzip();
        // An NF of another type had the address earlier: its resources are looked for too.
        let mut others: Vec<NfInstance> = others.unwrap_or_default();
        others.retain(|o| instances.iter().all(|i| i.nf_type != o.nf_type));
        instances.append(&mut others);
        evicted.insert(
            endpoint,
            Evicted {
                at: Instant::now(),
                instances,
                searched: searched.unwrap_or_default(),
            },
        );
    }

    /// The instances that served `service` at `host:port` and were evicted last (#3896), or
    /// whose profile went or changed (#4007). A
    /// consumer that chose one of them earlier still sends its next requests there. An
    /// address may be another NF's by now, so only an NF of the type that has the service is
    /// named. Its profile may be without it: discovery gives only the services asked for.
    pub(crate) fn evicted_from(
        &self,
        service: SbiServiceType,
        (host, port): (&str, u16),
    ) -> Vec<NfInstance> {
        let Ok(evicted) = self.evicted.read() else {
            return Vec::new();
        };
        let known = evicted.get(&format!("{host}:{port}"));
        let known = known.map_or(&[][..], |e| &e.instances);
        let host = canonical_host(host);
        let served = known
            .iter()
            .filter(|i| i.nf_type.has_service(service) || i.serves_at(service, &host, port));
        served.cloned().collect()
    }

    /// Whether the NRF may be asked now for another instance with `service` than those
    /// evicted from `host:port`. `is_cached`: another one is in the cache, so what the NRF
    /// named is still there. The answer for another service of the NF takes its place.
    pub(crate) fn search_for_evicted(
        &self,
        service: SbiServiceType,
        (host, port): (&str, u16),
        is_cached: bool,
    ) -> MaySearch {
        let Ok(mut evicted) = self.evicted.write() else {
            return MaySearch::No;
        };
        let Some(known) = evicted.get_mut(&format!("{host}:{port}")) else {
            return MaySearch::No;
        };
        if let Some(last) = known.searched.get(&service) {
            let end = *last.borrow();
            match end {
                // Not closed: whoever asks is still there.
                None if last.has_changed().is_ok() => return MaySearch::Wait(last.clone()),
                Some((at, how)) if at.elapsed() < SEARCH_FOR_EVICTED => match how {
                    Searched::Nothing => return MaySearch::No,
                    Searched::Named if is_cached => return MaySearch::No,
                    _ => {}
                },
                _ => {}
            }
        }
        let (asks, end) = watch::channel(None);
        known.searched.insert(service, end);
        MaySearch::Now(asks)
    }

    /// Drop every entry past its validity deadline, returning how many went.
    ///
    /// The reads below already ignore expired entries, so this is bookkeeping
    /// rather than correctness — it stops a long-lived consumer accumulating
    /// dead profiles it will never look at. Who was at an address stays remembered (#4007): what
    /// an NF holds there can be older than the validity of a profile.
    pub async fn purge_expired_nf_instances(&self) -> usize {
        let mut instances = self.nf_instances.write().await;
        let mut gone = Vec::new();
        instances.retain(|_, cached| {
            let expired = cached.is_expired();
            if expired {
                gone.push(cached.clone());
            }
            !expired
        });
        // The last one at an address is the one to remember.
        gone.sort_by_key(|cached| cached.expires_at);
        for cached in &gone {
            self.remember_left(&cached.instance, None);
        }
        gone.len()
    }

    /// Get an NF instance by ID, or `None` if it is absent **or expired**.
    pub async fn get_nf_instance(&self, id: &str) -> Option<NfInstance> {
        let instances = self.nf_instances.read().await;
        instances
            .get(id)
            .filter(|cached| !cached.is_expired())
            .map(|cached| cached.instance.clone())
    }

    /// Find non-expired NF instances by type, in the order to take them: the lowest
    /// priority value first, among equals at random by capacity (#2919).
    ///
    /// Instances with a held-down endpoint (#664) come last, so `first()` picks a
    /// peer that has not just failed whenever one exists.
    pub async fn find_nf_instances_by_type(&self, nf_type: NfType) -> Vec<NfInstance> {
        let found: Vec<NfInstance> = {
            let instances = self.nf_instances.read().await;
            instances
                .values()
                .filter(|cached| !cached.is_expired() && cached.instance.nf_type == nf_type)
                .map(|cached| cached.instance.clone())
                .collect()
        };
        self.in_order(found, None, Among::ByCapacity)
    }

    /// Find non-expired NF instances by service type, in the order to take them: the
    /// lowest priority value first, among equals at random by capacity (#2919). A
    /// consumer that keeps something at the producer records which one it took.
    pub async fn find_nf_instances_by_service(
        &self,
        service_type: SbiServiceType,
    ) -> Vec<NfInstance> {
        self.find_nf_instances_by_service_among(service_type, Among::ByCapacity)
            .await
    }

    /// [`Self::find_nf_instances_by_service`], with equals ordered as `among` says.
    pub async fn find_nf_instances_by_service_among(
        &self,
        service_type: SbiServiceType,
        among: Among,
    ) -> Vec<NfInstance> {
        let found: Vec<NfInstance> = {
            let instances = self.nf_instances.read().await;
            instances
                .values()
                .filter(|cached| {
                    !cached.is_expired()
                        && cached
                            .instance
                            .services
                            .iter()
                            .any(|s| s.service_type == service_type)
                })
                .map(|cached| cached.instance.clone())
                .collect()
        };
        // Held-down instances last (#664), as in `find_nf_instances_by_type`.
        self.in_order(found, Some(service_type), among)
    }

    /// The known instances that serve `service` at `host:port` (#2925).
    pub(crate) async fn producers_at(
        &self,
        service: SbiServiceType,
        host: &str,
        port: u16,
    ) -> Vec<NfInstance> {
        let instances = self.nf_instances.read().await;
        instances
            .values()
            .filter(|c| !c.is_expired() && c.instance.serves_at(service, host, port))
            .map(|c| c.instance.clone())
            .collect()
    }

    /// The client configuration for dialling `host:port`.
    ///
    /// Issue #63: these caches hand out clients for dialling PEER NFs, so they
    /// must honour the SBI security profile. Left cleartext they would silently
    /// undo the outbound half for every NF that resolves peers through them.
    async fn peer_client_config(&self, host: &str, port: u16) -> crate::client::SbiClientConfig {
        let nrf_scheme = self.nrf_uri.read().await.as_deref().and_then(|uri| {
            crate::nrf_tls::is_nrf_authority(uri, host, port)
                .then(|| crate::nrf_tls::parse_nrf_uri(uri))
                .flatten()
                .map(|(scheme, _, _)| {
                    crate::nrf_tls::nrf_scheme(scheme, crate::security::SbiProfile::resolve())
                })
        });
        match nrf_scheme {
            Some(scheme) => crate::nrf_tls::nrf_client_config(scheme, host, port),
            None => {
                let config = crate::security::sbi_peer_client_config(host, port);
                match self.connect_timeout.get() {
                    Some(limit) => config.with_connect_timeout(*limit),
                    None => config,
                }
            }
        }
    }

    /// Get or create a client for the given endpoint.
    ///
    /// The NRF's authority (from [`SbiContext::set_nrf_uri`]) gets the NRF
    /// client TLS ([`crate::nrf_tls::nrf_client_config`], #1617); every other
    /// peer the process-wide SBI profile (#63).
    ///
    /// Not for an address a peer supplied: that is
    /// [`SbiContext::get_callback_client`].
    pub async fn get_client(&self, host: &str, port: u16) -> Arc<SbiClient> {
        self.client_from(&self.clients, host, port).await
    }

    /// [`SbiContext::get_client`] for an address a peer supplied (#2921), such as the AMF
    /// that a registration names. Its clients are cached apart, so the addresses consumers
    /// choose never cost a producer its connection. A callback URI goes to
    /// [`SbiContext::callback_client`].
    pub async fn get_callback_client(&self, host: &str, port: u16) -> Arc<SbiClient> {
        self.client_from(&self.callback_clients, host, port).await
    }

    /// The client for the callback URI of a consumer (#3265), such as the `notifyUri` of a
    /// subscription. The scheme of the URI decides on TLS. Cached with those of
    /// [`SbiContext::get_callback_client`]. A consumer that is gone shows after 2 s, so that
    /// there is time to look for it ([`crate::moved_consumer`]).
    pub fn callback_client(&self, uri: &crate::callback::CallbackUri) -> Arc<SbiClient> {
        let config = uri.client_config();
        let config = config.with_connect_timeout(Duration::from_secs(2));
        let client = Arc::new(SbiClient::new(config));
        // One that is there already is kept.
        lock(&self.callback_clients).insert(uri.origin(), client)
    }

    async fn client_from(
        &self,
        cache: &std::sync::Mutex<ClientCache<String>>,
        host: &str,
        port: u16,
    ) -> Arc<SbiClient> {
        let key = format!("{host}:{port}");
        if let Some(client) = lock(cache).get(&key) {
            return client;
        }
        let client = Arc::new(SbiClient::new(self.peer_client_config(host, port).await));
        lock(cache).insert(key, client)
    }

    /// The client for a **service request** to the `target` producer at
    /// `host:port`, carrying an NRF-issued token from `oauth2` (#1659): the
    /// consumer presents its token on each service request (TS 33.501
    /// §13.4.1.1.2, TS 29.500 §6.7.3). The token-carrying twin of
    /// [`SbiContext::get_client`], with the same SBI security profile.
    ///
    /// One client per (target, peer, OAuth2 client), reused, so its HTTP/2
    /// connection carries every request to that producer, the way `get_client`'s
    /// do (the #1669 review M1 point). The token is fetched and refreshed per
    /// request by `oauth2`'s cache, so caching the client does not pin a token.
    ///
    /// Only for discovered or configured peers, never an authority a peer
    /// supplied (a callback URI, or a resource URI a peer handed back): build
    /// those an uncached client instead. At most [`PEER_CLIENTS_MAX`] are cached,
    /// and the least recently used one makes room for a new peer's (#2921).
    pub async fn get_tokened_client(
        &self,
        host: &str,
        port: u16,
        target: NfType,
        oauth2: Arc<crate::oauth::OAuth2Client>,
    ) -> Arc<SbiClient> {
        self.get_tokened_client_in(host, port, target, oauth2, None)
            .await
    }

    /// [`Self::get_tokened_client`] for a producer that can be in another PLMN: its
    /// tokens are requested for `plmns`. `None` is a producer of the own PLMN.
    pub async fn get_tokened_client_in(
        &self,
        host: &str,
        port: u16,
        target: NfType,
        oauth2: Arc<crate::oauth::OAuth2Client>,
        plmns: Option<TokenPlmns>,
    ) -> Arc<SbiClient> {
        let key = (
            target,
            format!("{host}:{port}"),
            Arc::as_ptr(&oauth2) as usize,
            plmns.clone(),
        );
        if let Some(client) = lock(&self.tokened_clients).get(&key) {
            return client;
        }
        // The same configuration `get_client` would choose (profile, or the NRF's TLS).
        let config = self.peer_client_config(host, port).await;
        let client = Arc::new(
            SbiClient::new(config)
                .with_oauth2(oauth2, target)
                .with_token_plmns(plmns),
        );
        lock(&self.tokened_clients).insert(key, client)
    }

    /// Add a subscription
    pub async fn add_subscription(&self, subscription: NfSubscription) {
        let mut subscriptions = self.subscriptions.write().await;
        subscriptions.insert(subscription.id.clone(), subscription);
    }

    /// Remove a subscription
    pub async fn remove_subscription(&self, id: &str) -> Option<NfSubscription> {
        let mut subscriptions = self.subscriptions.write().await;
        subscriptions.remove(id)
    }

    /// Get a subscription by ID
    pub async fn get_subscription(&self, id: &str) -> Option<NfSubscription> {
        let subscriptions = self.subscriptions.read().await;
        subscriptions.get(id).cloned()
    }

    /// Clear all NF instances
    pub async fn clear_nf_instances(&self) {
        let mut instances = self.nf_instances.write().await;
        instances.clear();
    }

    /// Clear all clients
    pub async fn clear_clients(&self) {
        lock(&self.clients).clear();
        lock(&self.tokened_clients).clear();
        lock(&self.callback_clients).clear();
    }

    /// Get the number of **selectable** NF instances.
    ///
    /// Counts what the reads above would return, so it cannot report a peer that
    /// `find_nf_instances_by_type` has already stopped handing out.
    pub async fn nf_instance_count(&self) -> usize {
        let instances = self.nf_instances.read().await;
        instances
            .values()
            .filter(|cached| !cached.is_expired())
            .count()
    }
}

impl Default for SbiContext {
    fn default() -> Self {
        Self::new()
    }
}

/// Global SBI context (thread-safe singleton pattern)
static GLOBAL_CONTEXT: std::sync::OnceLock<Arc<SbiContext>> = std::sync::OnceLock::new();

/// Serialises this crate's tests that install a re-discovery hook or rely on the
/// global context's failover (#664). The hook is one process-wide slot, so two
/// tests installing different stand-in NRFs would answer each other's lookups.
/// Declared beside the global it guards, never in a `mod tests`.
#[cfg(test)]
pub(crate) static GLOBAL_FAILOVER_TEST_LOCK: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());

/// Get the global SBI context
pub fn global_context() -> Arc<SbiContext> {
    GLOBAL_CONTEXT
        .get_or_init(|| Arc::new(SbiContext::new()))
        .clone()
}

impl SbiContext {
    /// Create a fresh, independent `SbiContext` that is **not** the global
    /// singleton.
    ///
    /// Use this in tests to obtain a context whose NF-instance registry and
    /// discovery table are fully isolated from other tests and from the
    /// production singleton.
    ///
    /// # Example
    /// ```
    /// # use nextgcore_sbi::context::SbiContext;
    /// let ctx = SbiContext::new_isolated();
    /// // ctx is independent — changes here never affect global_context()
    /// ```
    pub fn new_isolated() -> Arc<SbiContext> {
        Arc::new(SbiContext::new())
    }
}

/// Reset the global SBI context to an empty state.
///
/// **Only for use in tests.** Because `OnceLock` cannot be replaced on stable
/// Rust, this clears the contents of the already-initialised singleton through
/// its internal `RwLock`s rather than re-creating the lock.  Call this in
/// `#[cfg(test)]` teardown so that NF instances and clients registered during
/// one test do not bleed into subsequent ones.
///
/// Note: if the global singleton has not been initialised yet this is a no-op.
#[cfg(any(test, feature = "test-helpers"))]
pub async fn global_context_reset() {
    if let Some(ctx) = GLOBAL_CONTEXT.get() {
        ctx.clear_nf_instances().await;
        ctx.clear_clients().await;
        {
            let mut subscriptions = ctx.subscriptions.write().await;
            subscriptions.clear();
        }
        {
            let mut self_instance = ctx.self_instance.write().await;
            *self_instance = None;
        }
        {
            let mut nrf_uri = ctx.nrf_uri.write().await;
            *nrf_uri = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #1681: every client the shared caches hand out reads a peer's answer with a
    /// bound: [`PEER_MAX_RESPONSE_BODY`] for a peer, [`crate::nrf_tls::NRF_MAX_RESPONSE_BODY`]
    /// for this NF's NRF. They used to read any body whole.
    ///
    /// REVERT-VERIFIED: with the `get_or_insert` in `peer_client_config` removed,
    /// the peer client's bound is `None`.
    #[tokio::test]
    async fn the_shared_clients_read_answers_with_a_bound_1681() {
        let ctx = SbiContext::new();
        let peer = ctx.get_client("127.0.0.1", 7001).await;
        assert_eq!(
            peer.config().max_response_body,
            Some(PEER_MAX_RESPONSE_BODY)
        );
        let oauth2 = Arc::new(crate::oauth::OAuth2Client::isolated_for_test(
            "http://127.0.0.1:1",
            "amf-1681",
            NfType::Amf,
        ));
        let tokened = ctx
            .get_tokened_client("127.0.0.1", 7002, NfType::Udm, oauth2)
            .await;
        assert_eq!(
            tokened.config().max_response_body,
            Some(PEER_MAX_RESPONSE_BODY)
        );
        ctx.set_nrf_uri("http://127.0.0.1:7003").await;
        let nrf = ctx.get_client("127.0.0.1", 7003).await;
        assert_eq!(
            nrf.config().max_response_body,
            Some(crate::nrf_tls::NRF_MAX_RESPONSE_BODY)
        );
    }

    /// #1659, failure-path property 3 (cancellation is safe): a
    /// `get_tokened_client` dropped at its await (the NRF-URI read, held here by
    /// a writer) leaves no entry, half-built or otherwise, and the next call
    /// builds and caches the client normally.
    #[tokio::test]
    async fn a_cancelled_get_tokened_client_leaves_nothing_behind_1659() {
        let ctx = SbiContext::new();
        let oauth2 = Arc::new(crate::oauth::OAuth2Client::isolated_for_test(
            "http://127.0.0.1:1",
            "udm-cancel-1659",
            NfType::Udm,
        ));
        let cached = || {
            ctx.tokened_clients
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .len()
        };
        {
            let _writer = ctx.nrf_uri.write().await;
            let pending =
                ctx.get_tokened_client("127.0.0.1", 7777, NfType::Amf, Arc::clone(&oauth2));
            let outcome = tokio::time::timeout(std::time::Duration::from_millis(20), pending).await;
            assert!(outcome.is_err(), "the call is parked on the NRF-URI read");
        }
        assert_eq!(cached(), 0, "the dropped call cached nothing");
        let client = ctx
            .get_tokened_client("127.0.0.1", 7777, NfType::Amf, Arc::clone(&oauth2))
            .await;
        assert_eq!(cached(), 1);
        let again = ctx
            .get_tokened_client("127.0.0.1", 7777, NfType::Amf, oauth2)
            .await;
        assert!(Arc::ptr_eq(&client, &again));
    }

    /// #2921: after many different peers each cache stays within its limit, the
    /// newest peer's client is cached (its connection is reused), and one that a
    /// caller still holds was not replaced.
    #[tokio::test]
    async fn after_many_peers_a_new_one_is_still_cached_2921() {
        let ctx = SbiContext::new();
        let oauth2 = Arc::new(crate::oauth::OAuth2Client::isolated_for_test(
            "http://127.0.0.1:1",
            "udm-cap-1659",
            NfType::Udm,
        ));
        let tokened = |port| ctx.get_tokened_client("127.0.0.1", port, NfType::Amf, oauth2.clone());
        let (held, held_tokened) = (
            ctx.get_client("127.0.0.1", 10_000).await,
            tokened(10_000).await,
        );
        for port in 10_001..=11_000 {
            ctx.get_client("127.0.0.1", port).await;
            ctx.get_callback_client("127.0.0.1", port).await;
            tokened(port).await;
        }
        assert_eq!(lock(&ctx.clients).len(), PEER_CLIENTS_MAX);
        assert_eq!(lock(&ctx.tokened_clients).len(), PEER_CLIENTS_MAX);
        assert_eq!(lock(&ctx.callback_clients).len(), CALLBACK_CLIENTS_MAX);

        for port in [11_000, 11_001] {
            let first = ctx.get_client("127.0.0.1", port).await;
            assert!(Arc::ptr_eq(
                &first,
                &ctx.get_client("127.0.0.1", port).await
            ));
            let first = tokened(port).await;
            assert!(Arc::ptr_eq(&first, &tokened(port).await));
            let first = ctx.get_callback_client("127.0.0.1", port).await;
            assert!(Arc::ptr_eq(
                &first,
                &ctx.get_callback_client("127.0.0.1", port).await
            ));
        }
        assert!(Arc::ptr_eq(
            &held,
            &ctx.get_client("127.0.0.1", 10_000).await
        ));
        assert!(Arc::ptr_eq(&held_tokened, &tokened(10_000).await));
    }

    /// #3265: `http` and `https` at one address are two origins, each with its client, and
    /// the callback clients stay within their limit.
    #[tokio::test]
    async fn a_callback_client_is_kept_for_each_origin_3265() {
        use crate::callback::CallbackUri;
        let ctx = SbiContext::new();
        let client = |uri: &str| {
            let uri = CallbackUri::under(uri, crate::security::SbiProfile::Dev).unwrap();
            ctx.callback_client(&uri)
        };
        let plain = client("http://127.0.0.1:9000/a");
        assert_eq!(plain.config().scheme, crate::types::UriScheme::Http);
        assert!(Arc::ptr_eq(&plain, &client("http://127.0.0.1:9000/b")));
        let tls = client("https://127.0.0.1:9000/a");
        assert_eq!(tls.config().scheme, crate::types::UriScheme::Https);
        for port in 10_000..10_000 + CALLBACK_CLIENTS_MAX + 10 {
            client(&format!("http://127.0.0.1:{port}/a"));
        }
        assert_eq!(lock(&ctx.callback_clients).len(), CALLBACK_CLIENTS_MAX);
    }

    /// #2921: addresses a peer supplies never cost a producer its client.
    #[tokio::test]
    async fn callback_addresses_do_not_push_out_a_producer_2921() {
        let ctx = SbiContext::new();
        let producer = Arc::downgrade(&ctx.get_client("127.0.0.1", 10_000).await);
        for port in 10_000..11_000 {
            ctx.get_callback_client("127.0.0.1", port).await;
        }
        let again = ctx.get_client("127.0.0.1", 10_000).await;
        assert!(producer.ptr_eq(&Arc::downgrade(&again)), "still cached");
    }

    /// #2921: a hold-down that is over is forgotten, also without a later success.
    #[test]
    fn expired_hold_downs_are_removed_2921() {
        let ctx = SbiContext::new();
        let long_ago = Instant::now()
            .checked_sub(ENDPOINT_HOLD_DOWN)
            .expect("the machine is up for longer");
        ctx.failed_endpoints.write().expect("lock").insert(
            "10.0.0.1:7777".into(),
            EndpointFailure {
                at: long_ago,
                undelivered: true,
            },
        );
        ctx.note_endpoint_failure("10.0.0.2", 7777, true);
        ctx.note_endpoint_failure("10.0.0.3", 7777, true);
        let map = ctx.failed_endpoints.read().expect("lock");
        assert_eq!(map.len(), 2);
        assert!(!map.contains_key("10.0.0.1:7777"));
    }

    /// #1659: a tokened client passes an OAuth2-required producer, and the cache
    /// hands the same client back for the same (target, peer, OAuth2 client), so
    /// its connection is reused; another target or OAuth2 client is another client.
    #[tokio::test]
    async fn a_tokened_client_passes_an_oauth2_required_producer_and_is_reused_1659() {
        use crate::test_support::oauth2 as stand_in;
        crate::security::set_sbi_profile_override(crate::security::SbiProfile::Dev);
        let sk = crate::oauth::generate_es256_key();
        let (_nrf, nrf_port) = stand_in::token_nrf(sk.clone()).await;
        let (_amf, amf_port, seen) = stand_in::oauth2_producer(&sk, NfType::Amf, |_| {
            crate::message::SbiResponse::with_status(200)
        })
        .await;
        let ctx = SbiContext::new();
        let oauth2 = stand_in::oauth2_client_for(nrf_port, NfType::Udm);

        let client = ctx
            .get_tokened_client("127.0.0.1", amf_port, NfType::Amf, Arc::clone(&oauth2))
            .await;
        let resp = client
            .get("/namf-mt/v1/ue-contexts/imsi-001011659")
            .await
            .expect("send");
        assert_eq!(resp.status, 200);
        assert_eq!(
            stand_in::bearer_requests(&seen, "GET", "/namf-mt/v1/ue-contexts/"),
            1
        );

        let again = ctx
            .get_tokened_client("127.0.0.1", amf_port, NfType::Amf, Arc::clone(&oauth2))
            .await;
        assert!(
            Arc::ptr_eq(&client, &again),
            "the same peer reuses its client"
        );
        let other_target = ctx
            .get_tokened_client("127.0.0.1", amf_port, NfType::Ausf, Arc::clone(&oauth2))
            .await;
        assert!(!Arc::ptr_eq(&client, &other_target));
        let other_oauth2 = ctx
            .get_tokened_client(
                "127.0.0.1",
                amf_port,
                NfType::Amf,
                stand_in::oauth2_client_for(nrf_port, NfType::Udm),
            )
            .await;
        assert!(!Arc::ptr_eq(&client, &other_oauth2));
    }

    #[tokio::test]
    async fn test_nf_instance() {
        let mut instance = NfInstance::new("test-id", NfType::Amf);
        instance.add_service(NfService::new("namf-comm", SbiServiceType::NamfComm));

        assert_eq!(instance.id, "test-id");
        assert_eq!(instance.nf_type, NfType::Amf);
        assert!(instance.find_service(SbiServiceType::NamfComm).is_some());
    }

    #[tokio::test]
    async fn test_sbi_context() {
        let ctx = SbiContext::new();

        let instance = NfInstance::new("nf-1", NfType::Smf);
        ctx.add_nf_instance(instance).await;

        assert_eq!(ctx.nf_instance_count().await, 1);

        let found = ctx.get_nf_instance("nf-1").await;
        assert!(found.is_some());
        assert_eq!(found.unwrap().nf_type, NfType::Smf);
    }

    #[tokio::test]
    async fn test_find_by_type() {
        let ctx = SbiContext::new();

        ctx.add_nf_instance(NfInstance::new("amf-1", NfType::Amf))
            .await;
        ctx.add_nf_instance(NfInstance::new("smf-1", NfType::Smf))
            .await;
        ctx.add_nf_instance(NfInstance::new("amf-2", NfType::Amf))
            .await;

        let amfs = ctx.find_nf_instances_by_type(NfType::Amf).await;
        assert_eq!(amfs.len(), 2);
    }

    // ─── #235: discovery-cache validity ──────────────────────────────────────

    /// An entry past its validity must read as ABSENT on every path, not merely
    /// be flagged — the caller's "not in cache -> discover" branch is what
    /// re-discovery hangs off, so anything that still returns the instance keeps
    /// the consumer pointed at a dead endpoint.
    ///
    /// `Duration::ZERO` expires immediately, so this is deterministic without
    /// sleeping.
    #[tokio::test]
    async fn expired_instance_reads_as_a_cache_miss_on_every_path() {
        let ctx = SbiContext::new();

        let mut instance = NfInstance::new("udr-stale", NfType::Udr);
        instance.add_service(NfService::new("nudr-dr", SbiServiceType::NudrDr));
        ctx.add_nf_instance_with_validity(instance, Duration::ZERO)
            .await;

        assert!(
            ctx.get_nf_instance("udr-stale").await.is_none(),
            "get_nf_instance must not return an expired profile"
        );
        assert!(
            ctx.find_nf_instances_by_type(NfType::Udr).await.is_empty(),
            "find_nf_instances_by_type must not return an expired profile"
        );
        assert!(
            ctx.find_nf_instances_by_service(SbiServiceType::NudrDr)
                .await
                .is_empty(),
            "find_nf_instances_by_service must not return an expired profile"
        );
        assert_eq!(
            ctx.nf_instance_count().await,
            0,
            "the count must agree with what the reads hand out"
        );
    }

    /// The complement: a validity that has not elapsed leaves the entry usable,
    /// so the expiry check cannot be passing the test above by rejecting
    /// everything.
    #[tokio::test]
    async fn instance_within_its_validity_stays_selectable() {
        let ctx = SbiContext::new();

        let mut instance = NfInstance::new("udr-live", NfType::Udr);
        instance.add_service(NfService::new("nudr-dr", SbiServiceType::NudrDr));
        ctx.add_nf_instance_with_validity(instance, Duration::from_secs(3600))
            .await;

        assert!(ctx.get_nf_instance("udr-live").await.is_some());
        assert_eq!(ctx.find_nf_instances_by_type(NfType::Udr).await.len(), 1);
        assert_eq!(
            ctx.find_nf_instances_by_service(SbiServiceType::NudrDr)
                .await
                .len(),
            1
        );
        assert_eq!(ctx.nf_instance_count().await, 1);
    }

    /// `add_nf_instance` deliberately opts out of expiry, so the strict-peer
    /// harnesses that seed the registry by hand keep working. Pinned as a test
    /// because it is a behaviour difference between two adjacent methods, and the
    /// kind of thing a later reader would "tidy" into consistency.
    #[tokio::test]
    async fn add_without_validity_never_expires() {
        let ctx = SbiContext::new();
        ctx.add_nf_instance(NfInstance::new("udr-forever", NfType::Udr))
            .await;

        assert!(ctx.get_nf_instance("udr-forever").await.is_some());
        assert_eq!(
            ctx.purge_expired_nf_instances().await,
            0,
            "an entry with no deadline is never purged"
        );
        assert!(ctx.get_nf_instance("udr-forever").await.is_some());
    }

    /// Purging drops expired entries and leaves live ones, and reports the count
    /// it dropped.
    #[tokio::test]
    async fn purge_expired_drops_only_the_expired() {
        let ctx = SbiContext::new();

        ctx.add_nf_instance_with_validity(NfInstance::new("gone-1", NfType::Udr), Duration::ZERO)
            .await;
        ctx.add_nf_instance_with_validity(NfInstance::new("gone-2", NfType::Ausf), Duration::ZERO)
            .await;
        ctx.add_nf_instance_with_validity(
            NfInstance::new("kept", NfType::Udm),
            Duration::from_secs(3600),
        )
        .await;

        assert_eq!(ctx.purge_expired_nf_instances().await, 2);
        assert!(ctx.get_nf_instance("kept").await.is_some());
        assert_eq!(ctx.purge_expired_nf_instances().await, 0);
    }

    /// A delivery failure evicts the entry, and the return value distinguishes
    /// "we dropped it" from "it was already gone" — which is what lets a caller
    /// log the difference instead of claiming an eviction it did not perform.
    #[tokio::test]
    async fn eviction_on_failure_removes_the_entry_and_reports_whether_it_did() {
        let ctx = SbiContext::new();
        ctx.add_nf_instance_with_validity(
            NfInstance::new("udr-dead", NfType::Udr),
            Duration::from_secs(3600),
        )
        .await;

        assert!(
            ctx.evict_nf_instance_on_failure("udr-dead").await,
            "the first eviction removed a live entry"
        );
        assert!(ctx.get_nf_instance("udr-dead").await.is_none());
        assert!(
            !ctx.evict_nf_instance_on_failure("udr-dead").await,
            "a second eviction must report that there was nothing to remove"
        );
        assert!(
            !ctx.evict_nf_instance_on_failure("never-cached").await,
            "evicting an unknown id must not claim a removal"
        );
    }

    /// #435: endpoint-keyed eviction removes exactly the instances a consumer
    /// would have resolved to `host:port`, and nothing else.
    #[tokio::test]
    async fn eviction_by_endpoint_matches_how_consumers_resolve_a_profile() {
        fn instance(id: &str, ip: &str, svc_ip: Option<&str>, port: u16) -> NfInstance {
            let mut inst = NfInstance::new(id, NfType::Ausf);
            inst.ipv4_addresses = vec![ip.to_string()];
            let mut svc = NfService::new("nausf-auth", SbiServiceType::NausfAuth);
            svc.port = port;
            if let Some(a) = svc_ip {
                svc.ip_addresses = vec![a.to_string()];
            }
            inst.services = vec![svc];
            inst
        }
        let ctx = SbiContext::new();
        let ttl = Duration::from_secs(3600);
        // Dead endpoint 10.0.0.9:7777, reached two ways a consumer resolves it.
        ctx.add_nf_instance_with_validity(instance("by-inst-ip", "10.0.0.9", None, 7777), ttl)
            .await;
        ctx.add_nf_instance_with_validity(
            instance("by-svc-ip", "10.9.9.9", Some("10.0.0.9"), 7777),
            ttl,
        )
        .await;
        // Same IP, different port: a different endpoint, so it must survive.
        ctx.add_nf_instance_with_validity(instance("other-port", "10.0.0.9", None, 8080), ttl)
            .await;
        // A live peer elsewhere.
        ctx.add_nf_instance_with_validity(instance("live", "10.0.0.20", None, 7777), ttl)
            .await;

        let mut evicted = ctx.evict_nf_instances_at_endpoint("10.0.0.9", 7777).await;
        evicted.sort();
        assert_eq!(
            evicted,
            vec!["by-inst-ip".to_string(), "by-svc-ip".to_string()]
        );
        assert!(ctx.get_nf_instance("by-inst-ip").await.is_none());
        assert!(ctx.get_nf_instance("by-svc-ip").await.is_none());
        assert!(
            ctx.get_nf_instance("other-port").await.is_some(),
            "the same IP on another port is a different endpoint"
        );
        assert!(
            ctx.get_nf_instance("live").await.is_some(),
            "a live peer must survive"
        );
        assert!(
            ctx.evict_nf_instances_at_endpoint("10.0.0.9", 7777)
                .await
                .is_empty(),
            "nothing left at that endpoint to evict"
        );
    }

    fn svc_instance(id: &str, nf_type: NfType, host: &str, port: u16) -> NfInstance {
        let mut inst = NfInstance::new(id, nf_type);
        let mut svc = NfService::new("nsmf-pdusession", SbiServiceType::NsmfPdusession);
        svc.ip_addresses = vec![host.to_string()];
        svc.port = port;
        inst.services = vec![svc];
        inst
    }

    /// #664: a discovery answer replaces what the cache holds for that NF type.
    /// A profile the NRF no longer lists goes; other types are untouched.
    #[tokio::test]
    async fn a_discovery_answer_replaces_the_cached_profiles_of_its_type() {
        let ctx = SbiContext::new();
        let ttl = Duration::from_secs(3600);
        ctx.add_nf_instance_with_validity(svc_instance("old", NfType::Smf, "10.0.0.1", 7777), ttl)
            .await;
        ctx.add_nf_instance_with_validity(svc_instance("pcf", NfType::Pcf, "10.0.0.9", 7777), ttl)
            .await;
        ctx.replace_nf_instances(
            NfType::Smf,
            vec![svc_instance("new", NfType::Smf, "10.0.0.2", 7777)],
            ttl,
        )
        .await;
        assert!(
            ctx.get_nf_instance("old").await.is_none(),
            "dropped by the NRF"
        );
        assert!(ctx.get_nf_instance("new").await.is_some());
        assert!(
            ctx.get_nf_instance("pcf").await.is_some(),
            "another type is untouched"
        );
    }

    /// #664: an endpoint that just failed sorts last, so `first()` picks the peer
    /// that has not; a success clears it; with no alternative it stays usable.
    #[tokio::test]
    async fn a_failed_endpoint_sorts_last_until_it_answers() {
        let ctx = SbiContext::new();
        let ttl = Duration::from_secs(3600);
        ctx.add_nf_instance_with_validity(svc_instance("a", NfType::Smf, "10.0.0.1", 7777), ttl)
            .await;
        ctx.add_nf_instance_with_validity(svc_instance("b", NfType::Smf, "10.0.0.2", 7777), ttl)
            .await;
        for dead in ["10.0.0.1", "10.0.0.2"] {
            ctx.note_endpoint_failure(dead, 7777, true);
            let other = if dead == "10.0.0.1" { "b" } else { "a" };
            for _ in 0..10 {
                let by_svc = ctx
                    .find_nf_instances_by_service(SbiServiceType::NsmfPdusession)
                    .await;
                assert_eq!(by_svc[0].id, other, "{dead} failed");
                assert_eq!(
                    ctx.find_nf_instances_by_type(NfType::Smf).await[0].id,
                    other
                );
            }
            assert_eq!(
                ctx.find_nf_instances_by_type(NfType::Smf).await.len(),
                2,
                "held down is not removed"
            );
            ctx.clear_endpoint_failure(dead, 7777);
            assert!(!ctx.endpoint_held_down(dead, 7777));
        }
    }

    /// `validityPeriod` drives the TTL; a MISSING member falls back to the
    /// bounded default; and an explicit `0` is honoured as zero rather than
    /// coerced to the default, because an NRF saying "do not cache this" is an
    /// instruction, not an omission.
    #[test]
    fn search_result_validity_reads_the_member_and_honours_zero() {
        assert_eq!(
            search_result_validity(&serde_json::json!({"validityPeriod": 120})),
            Duration::from_secs(120)
        );
        assert_eq!(
            search_result_validity(&serde_json::json!({"validityPeriod": 0})),
            Duration::ZERO
        );
        assert_eq!(
            search_result_validity(&serde_json::json!({"nfInstances": []})),
            Duration::from_secs(DEFAULT_NF_DISCOVERY_VALIDITY_SECS)
        );
        // A non-numeric value is not a validity; fall back rather than panic.
        assert_eq!(
            search_result_validity(&serde_json::json!({"validityPeriod": "3600"})),
            Duration::from_secs(DEFAULT_NF_DISCOVERY_VALIDITY_SECS)
        );
    }

    /// #2916: `u64::MAX` seconds overflowed the deadline and panicked the caller.
    #[tokio::test]
    async fn a_huge_discovery_validity_is_capped() {
        let huge = search_result_validity(&serde_json::json!({"validityPeriod": u64::MAX}));
        assert_eq!(huge, MAX_PEER_VALIDITY);
        let ctx = SbiContext::new();
        let nf = |id: &str| NfInstance::new(id, NfType::Udm);
        ctx.add_nf_instance_with_validity(nf("a"), Duration::MAX)
            .await;
        assert!(ctx.get_nf_instance("a").await.is_some());
        ctx.replace_nf_instances(NfType::Udm, vec![nf("b")], Duration::MAX)
            .await;
        assert!(ctx.get_nf_instance("b").await.is_some());
    }

    /// #2922: an instance that rejects requests is chosen only when no other fits.
    #[tokio::test]
    async fn an_instance_that_rejects_requests_comes_last() {
        let ctx = SbiContext::new();
        for n in 1..=6u8 {
            let mut i = NfInstance::new(format!("udm-{n}"), NfType::Udm);
            i.ipv4_addresses = vec![format!("192.0.2.{n}")];
            let mut s = NfService::new("nudm-sdm", SbiServiceType::NudmSdm);
            s.port = 2922;
            i.add_service(s);
            ctx.add_nf_instance(i).await;
        }
        let first = ctx.find_nf_instances_by_type(NfType::Udm).await[0].clone();
        crate::throttle::status_throttle().note(
            &format!("{}:2922 nudm-sdm", first.ipv4_addresses[0]),
            crate::message_priority::DEFAULT_PRIORITY,
            crate::throttle::Outcome::Rejected(Some(Duration::from_secs(20))),
            Instant::now(),
        );
        let found = ctx
            .find_nf_instances_by_service(SbiServiceType::NudmSdm)
            .await;
        assert_eq!(found.len(), 6);
        assert_eq!(found[5].id, first.id);
    }
}
