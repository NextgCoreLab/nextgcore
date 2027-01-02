//! SBI HTTP/2 Client
//!
//! HTTP/2 client implementation using hyper for SBI communication.
//! Matches the interface in lib/sbi/client.h

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::http2::SendRequest;
use hyper::{Method, Request, Uri};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;

use crate::callback::Callback;
use crate::conn_limits::ConnectionLimits;
use crate::constants::custom_header;
use crate::delegated::Wanted;
use crate::error::{SbiError, SbiResult};
use crate::message::{SbiRequest, SbiResponse, TlsExporterSecret};
use crate::oauth::{OAuth2Client, TokenConsumer, TokenPlmns};
use crate::overload::{OverloadRegistry, SendDecision, ShedPolicy};
use crate::revocation::{Crls, Revocation};
use crate::throttle::{producer_key, status_throttle, Outcome};
use crate::tls;
use crate::trace_context::{Trace, TRACEPARENT};
use crate::types::{NfType, UriScheme};

/// Fill an `N`-byte buffer with CSPRNG output, never returning all-zero
/// (sbi-09). W3C Trace Context forbids an all-zero trace-id/span-id; the
/// retry makes that pathological case impossible rather than merely unlikely.
fn random_nonzero_bytes<const N: usize>() -> [u8; N] {
    use rand::RngCore;
    let mut buf = [0u8; N];
    let mut rng = rand::rng();
    loop {
        rng.fill_bytes(&mut buf);
        if buf.iter().any(|&b| b != 0) {
            return buf;
        }
    }
}

/// Generate a random 16-byte W3C trace-id (sbi-09). Random, not clock-derived,
/// so trace-ids are unpredictable and collision-resistant under load.
pub(crate) fn new_trace_id() -> [u8; 16] {
    random_nonzero_bytes::<16>()
}

/// Generate a random 8-byte W3C span ID (sbi-09).
pub(crate) fn new_span_id() -> [u8; 8] {
    random_nonzero_bytes::<8>()
}

/// Default connection timeout in seconds
const DEFAULT_CONNECT_TIMEOUT: u64 = 5;
/// Default request timeout in seconds
const DEFAULT_REQUEST_TIMEOUT: u64 = 30;
/// Default number of pooled HTTP/2 connections per target.
///
/// Each connection multiplexes many concurrent streams, so a small pool is
/// plenty. The pool's purpose is not raw stream throughput (HTTP/2 already
/// multiplexes) but to ensure a (re)connect on one slot does not serialize
/// every concurrent request behind a single mutex during connection churn.
const DEFAULT_POOL_SIZE: usize = 4;

/// Maximum number of 307/308 redirects the client follows before giving up
/// (sbi-04). TS 29.500 §6.4.2.4 / §6.10.9: an SCP/SEPP may answer with a
/// redirect; the consumer re-issues to the indicated target. A small bound
/// stops a redirect loop from spinning forever.
const MAX_REDIRECTS: u32 = 3;

/// Default backoff between retry attempts when no `Retry-After` is supplied
/// (sbi-05). Only consulted when a retry actually happens, i.e. when the retry
/// policy is opted into (`max_attempts > 1`); the default policy
/// (`max_attempts == 1`) never reaches this.
const DEFAULT_RETRY_BACKOFF: Duration = Duration::from_millis(200);

/// Bounded retry / NF-reselection policy (sbi-05).
///
/// **Dormant by default**: `max_attempts == 1` means a single attempt with no
/// retry loop and no backoff — byte-for-byte and call-sequence identical to the
/// pre-sbi-05 client. Set `max_attempts > 1` (via
/// [`SbiClient::with_retry_policy`]) to enable bounded retry of retryable
/// failures (connection errors, timeouts, 429/503) per TS 29.500 §6.5.
#[derive(Debug, Clone)]
pub struct RetryPolicy {
    /// Total attempts including the first. `1` (default) disables retry.
    pub max_attempts: u32,
    /// Backoff between attempts when the response carries no `Retry-After`.
    pub base_backoff: Duration,
    /// Honour a `Retry-After` header (delta-seconds) on 429/503 responses
    /// (RFC 9110 §10.2.3) in preference to `base_backoff`.
    pub honor_retry_after: bool,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        // max_attempts = 1 ⇒ no retry: preserves the prior single-attempt
        // behaviour unless a caller opts in.
        Self {
            max_attempts: 1,
            base_backoff: DEFAULT_RETRY_BACKOFF,
            honor_retry_after: true,
        }
    }
}

impl RetryPolicy {
    /// Build a policy with a given attempt budget (clamped to ≥ 1).
    pub fn with_max_attempts(max_attempts: u32) -> Self {
        Self {
            max_attempts: max_attempts.max(1),
            ..Default::default()
        }
    }

    /// Set the base backoff used when no `Retry-After` is present.
    pub fn with_base_backoff(mut self, backoff: Duration) -> Self {
        self.base_backoff = backoff;
        self
    }

    /// Enable or disable honouring the `Retry-After` response header.
    pub fn with_honor_retry_after(mut self, honor: bool) -> Self {
        self.honor_retry_after = honor;
        self
    }
}

/// Where to dial for a single send attempt. `None` (the default for the first
/// attempt) uses the client's pooled connection to `config.host:config.port`;
/// `Some` is used only when following a 307/308 redirect to a different
/// authority (sbi-04), where a fresh, non-pooled connection is made.
#[derive(Debug, Clone)]
pub(crate) struct ConnectTarget {
    pub(crate) scheme: UriScheme,
    pub(crate) host: String,
    pub(crate) port: u16,
}

impl ConnectTarget {
    /// `scheme://host:port` — the key overload state is recorded against, and
    /// the same spelling [`SbiClientConfig::base_uri`] produces for the primary,
    /// so an alternate and a primary naming the same producer share one entry.
    pub(crate) fn base_uri(&self) -> String {
        format!(
            "{}://{}",
            self.scheme,
            crate::uri_encode::uri_authority(&self.host, self.port)
        )
    }
}

/// A host the client is about to dial OTHER than the one it was built for: a
/// 307/308 redirect's target or an overload alternate (#1915). Handed to the
/// caller's [`SbiTargetPolicy`] before any byte is sent there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SbiTarget {
    pub scheme: UriScheme,
    pub host: String,
    pub port: u16,
}

/// A caller's rule for which [`SbiTarget`]s this client may reach (#1915).
/// `Err` carries the reason; the target is then never dialled, so neither the
/// request nor its `Authorization` reach it.
pub type SbiTargetPolicy = Arc<dyn Fn(&SbiTarget) -> Result<(), String> + Send + Sync>;

/// SBI Client configuration
#[derive(Debug, Clone)]
pub struct SbiClientConfig {
    /// URI scheme (http or https)
    pub scheme: UriScheme,
    /// Target host (FQDN or IP)
    pub host: String,
    /// Target port
    pub port: u16,
    /// The longest the TCP connect may take, and then again the TLS handshake.
    pub connect_timeout: Duration,
    /// The longest one request may take, from the wait for a connection to the end
    /// of the answer, redirects that are followed included (#2920). A request sent
    /// to another producer, or again by the [`RetryPolicy`], starts anew.
    pub request_timeout: Duration,
    /// Skip TLS verification (for testing)
    pub insecure_skip_verify: bool,
    /// CA certificate path
    pub ca_cert: Option<String>,
    /// The revocation lists the server certificate is checked with (#2928).
    /// Defaults to the environment's setting for the SBI.
    pub revocation: Revocation,
    /// Client certificate path
    pub client_cert: Option<String>,
    /// Client private key path
    pub client_key: Option<String>,
    /// Number of pooled HTTP/2 connections to the target (min 1).
    pub pool_size: usize,
    /// Largest response body accepted, in bytes; `None` (the default) is
    /// unlimited, as before. A larger body, announced by `Content-Length` or
    /// found while reading, fails the request with `InvalidResponse`
    /// (nextgsim#468: a model download must not exhaust memory).
    pub max_response_body: Option<usize>,
    /// Hand over the body of a response as it was received, for a proxy that
    /// sends it on: `http.binary_content` has the bytes, `http.content` the same
    /// as text if it is UTF-8, and `multipart/related` is not taken apart into
    /// `http.parts`. Default `false`.
    pub raw_body: bool,
    /// Send the last `3gpp-Sbi-Binding` of the target as `3gpp-Sbi-Routing-Binding`
    /// with the next request (TS 29.500 §6.12.2). Default `true`. A proxy sets `false`:
    /// that binding is of a resource of another consumer, and a request to the target
    /// NF has none (§6.12.1, #3080).
    pub sends_learned_binding: bool,
    /// The SCPs that the requests go through; `None` (the default) sends them to the
    /// producer itself ([`crate::scp`]).
    pub scps: Option<Arc<crate::scp::Scps>>,
    /// Name the server certificate of `host` is verified against (and sent as
    /// SNI) instead of `host` itself; `None` (the default) uses `host`. For a
    /// server dialled by an address its certificate does not name, e.g. the
    /// NRF on loopback (`NEXTGCORE_NRF_TLS_SERVER_NAME`, #1617). A redirect or
    /// an alternate target to another host is verified against that host.
    pub tls_server_name: Option<String>,
    /// A TLS configuration error found while building this config (#1617:
    /// half a client certificate/key pair). Set, every `https` connection
    /// fails with it instead of dialling without the intended certificate.
    pub tls_config_error: Option<String>,
    /// #1667: this config dials this NF's NRF ([`crate::nrf_tls::nrf_client_config`]
    /// sets it). A client built from it with no OAuth2 client of its own
    /// attaches, at send time, the process's NRF OAuth2 client
    /// ([`crate::nrf_tls::nrf_oauth2_client`]) with target NF type NRF. Read at
    /// send time rather than when the client is built, because NRF clients are
    /// cached (`GlobalContext::get_client`) and can predate the installation.
    pub nrf_oauth2: bool,
    /// Take the RFC 5705 exporter secret of each TLS connection and give it to
    /// the responses received on it ([`SbiResponse::tls_exporter_secret`]).
    /// Default `false`. Only the N32-c client of a SEPP needs it.
    pub tls_exporter_secret: bool,
    /// #2926: how long the peer may be silent before it is sent a PING. Defaults
    /// to the environment's value
    /// ([`PING_INTERVAL_ENV`](crate::conn_limits::PING_INTERVAL_ENV)). Set with
    /// [`SbiClientConfig::with_ping`], which keeps to TS 29.500 §5.2.6.
    pub(crate) ping_interval: Duration,
    /// How long the peer has to answer a PING. A connection that fails it is
    /// closed, and the next request opens another one.
    pub(crate) ping_timeout: Duration,
}

impl Default for SbiClientConfig {
    fn default() -> Self {
        let limits = ConnectionLimits::default();
        Self {
            ping_interval: limits.ping_interval,
            ping_timeout: limits.ping_timeout,
            scheme: UriScheme::Http,
            host: "localhost".to_string(),
            port: 80,
            connect_timeout: Duration::from_secs(DEFAULT_CONNECT_TIMEOUT),
            request_timeout: Duration::from_secs(DEFAULT_REQUEST_TIMEOUT),
            insecure_skip_verify: false,
            ca_cert: None,
            revocation: Revocation::from_env(),
            client_cert: None,
            client_key: None,
            pool_size: DEFAULT_POOL_SIZE,
            max_response_body: None,
            raw_body: false,
            sends_learned_binding: true,
            scps: None,
            tls_server_name: None,
            tls_config_error: None,
            nrf_oauth2: false,
            tls_exporter_secret: false,
        }
    }
}

impl SbiClientConfig {
    /// Create a new client configuration
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
            ..Default::default()
        }
    }

    /// Set the URI scheme
    pub fn with_scheme(mut self, scheme: UriScheme) -> Self {
        self.scheme = scheme;
        self
    }

    /// Set HTTPS scheme
    pub fn with_https(mut self) -> Self {
        self.scheme = UriScheme::Https;
        self
    }

    /// Set connection timeout
    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Set request timeout
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Send the peer a PING after `interval` of silence, at least 60 s (TS 29.500
    /// §5.2.6), and close the connection if it does not answer within `timeout`.
    pub fn with_ping(mut self, interval: Duration, timeout: Duration) -> Self {
        let limits = ConnectionLimits::default().with_ping_interval(interval);
        self.ping_interval = limits.ping_interval;
        self.ping_timeout = timeout;
        self
    }

    /// Cap response bodies at `bytes` (see [`SbiClientConfig::max_response_body`]).
    pub fn with_max_response_body(mut self, bytes: usize) -> Self {
        self.max_response_body = Some(bytes);
        self
    }

    /// Verify the server certificate against `name` instead of the dialled host
    /// (see [`SbiClientConfig::tls_server_name`]).
    pub fn with_tls_server_name(mut self, name: impl Into<String>) -> Self {
        self.tls_server_name = Some(name.into());
        self
    }

    /// Set the connection pool size (clamped to a minimum of 1).
    pub fn with_pool_size(mut self, pool_size: usize) -> Self {
        self.pool_size = pool_size.max(1);
        self
    }

    /// Build the base URI
    pub fn base_uri(&self) -> String {
        format!(
            "{}://{}",
            self.scheme,
            crate::uri_encode::uri_authority(&self.host, self.port)
        )
    }
}

/// Connection state for HTTP/2
#[derive(Clone)]
struct ConnectionState {
    sender: SendRequest<Full<Bytes>>,
    /// Set when a request on this connection got no answer; no later request may
    /// use it. It belongs to the connection, not to the pool slot, so it can be
    /// set without the slot's lock and never hits a connection dialled since.
    distrusted: Arc<AtomicBool>,
    /// With [`SbiClientConfig::tls_exporter_secret`], the one of this connection.
    exporter_secret: Option<TlsExporterSecret>,
    /// The certificate of the server, DER, on a connection with TLS.
    certificate: Option<Arc<[u8]>>,
}

impl ConnectionState {
    fn new(sender: SendRequest<Full<Bytes>>, exporter_secret: Option<TlsExporterSecret>) -> Self {
        Self {
            sender,
            exporter_secret,
            certificate: None,
            distrusted: Arc::new(AtomicBool::new(false)),
        }
    }

    fn is_usable(&self) -> bool {
        self.sender.is_ready() && !self.distrusted.load(Ordering::Acquire)
    }
}

/// One slot of the pool. Its lock is held while the slot is dialled, so requests
/// that need the same connection wait for one attempt.
#[derive(Default)]
struct PoolSlot {
    connection: Option<ConnectionState>,
    /// When the last attempt failed, and how. The requests that waited for that
    /// attempt fail with it instead of each making its own (#2920).
    failed: Option<(Instant, SbiError)>,
}

impl PoolSlot {
    fn usable(&self) -> Option<&ConnectionState> {
        self.connection.as_ref().filter(|c| c.is_usable())
    }
}

/// A failed attempt to connect, for another request that waited for it. Nothing was
/// sent in either case.
fn same_failure(error: &SbiError) -> SbiError {
    match error {
        SbiError::ConnectionError(reason) => SbiError::ConnectionError(reason.clone()),
        SbiError::TlsError(reason) => SbiError::TlsError(reason.clone()),
        other => SbiError::ConnectionError(other.to_string()),
    }
}

/// Distrusts the connection a request is on unless [`InFlight::answered`] is
/// called: also when the caller gives up first and drops the request (#2910).
struct InFlight {
    distrusted: Option<Arc<AtomicBool>>,
}

impl InFlight {
    fn on(connection: &ConnectionState) -> Self {
        Self {
            distrusted: Some(connection.distrusted.clone()),
        }
    }

    fn answered(mut self) {
        self.distrusted = None;
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        if let Some(distrusted) = &self.distrusted {
            distrusted.store(true, Ordering::Release);
        }
    }
}

/// Whether an instance can take the place of the one a consumer selected
/// ([`SbiClient::with_failover_among`]).
pub type InstanceFilter = Arc<dyn Fn(&crate::context::NfInstance) -> bool + Send + Sync>;

/// SBI Client - HTTP/2 client for SBI communication
/// Matches nextgcore_sbi_client_t
///
/// A clone has the same connections, and the same knowledge of its producers.
#[derive(Clone)]
pub struct SbiClient {
    /// Client configuration
    config: SbiClientConfig,
    /// Pool of lazily-initialized HTTP/2 connections. Each slot is an
    /// independent multiplexed connection; requests round-robin across slots so
    /// a (re)connect on one slot does not block requests routed to others.
    pool: Arc<Vec<Mutex<PoolSlot>>>,
    /// Round-robin cursor for slot selection.
    next_slot: Arc<AtomicUsize>,
    /// OAuth2 client for automatic token attachment
    oauth2: Option<Arc<OAuth2Client>>,
    /// Target NF type for OAuth2 scope resolution
    target_nf_type: Option<NfType>,
    /// The PLMNs its tokens are for, when the producer is in another PLMN
    token_plmns: Option<TokenPlmns>,
    /// This NF's own type, used to stamp `User-Agent` on outbound requests
    /// (sbi-03). `None` (default) preserves the prior no-header behaviour.
    client_nf_type: Option<NfType>,
    /// This NF's own instance ID / FQDN, combined with `client_nf_type` as the
    /// `User-Agent` value `<NFTYPE>-<id>` (sbi-03).
    client_nf_id: Option<String>,
    /// Bounded retry / NF-reselection policy (sbi-05). Defaults to a single
    /// attempt (`max_attempts == 1`), so retry is dormant unless opted in.
    retry: RetryPolicy,
    /// #65: which producers have reported overload, and what to do about it.
    /// Shared behind an `Arc` because a clone of this client must react to an
    /// OCI the original recorded — per-clone state would forget it.
    overload: Arc<OverloadRegistry>,
    /// #65: alternate producers to reselect to when the primary reports overload
    /// or fails before the request was sent (TS 29.500 §6.5). Empty by default,
    /// in which case reselection is a no-op and behaviour is unchanged.
    alternates: Arc<Vec<ConnectTarget>>,
    /// #65: binding indications learned from `3gpp-Sbi-Binding` on responses,
    /// echoed back as `3gpp-Sbi-Routing-Binding` on later requests to the same
    /// resource (TS 29.500 §6.12.2).
    bindings: Arc<StdMutex<LearnedBindings>>,
    /// #1915: the caller's rule for redirect and alternate targets, checked
    /// after the built-in no-downgrade rule. `None`: that rule alone.
    target_policy: Option<SbiTargetPolicy>,
    /// #2813: the instances that [`Self::failover_target`] may take.
    failover_among: Option<InstanceFilter>,
    /// #1915: whether a 307/308 is followed at all (after the checks). `false`
    /// hands every redirect back to the caller verbatim.
    follow_redirects: bool,
    /// #1986: `(target NF type, scope, producer instance)` triples whose fresh
    /// token the producer ALSO refused with `invalid_token`, until when the
    /// refusal is believed to persist ([`TOKEN_REFUSAL_BACKOFF`]). #2023: the
    /// instance ([`refusing_instance`]) keeps one misconfigured producer behind
    /// an SCP from suspending the resend for its healthy peers.
    /// #2031: bounded ([`record_refusal`]), with a type-wide backstop.
    token_refusals: Arc<StdMutex<HashMap<RefusalKey, Instant>>>,
    /// The producer that the SCP is to find. This client then has no address of one.
    wanted: Option<Arc<Wanted>>,
    /// The only NF instance that gets a request ([`Self::with_expected_peer`]).
    pub(crate) expected_peer: Option<Arc<crate::expected_peer::ExpectedPeer>>,
}

/// #1986: how long a persistent `invalid_token` refusal (the fresh token was
/// refused too, e.g. the NRF keeps minting an `aud` the producer rejects)
/// suspends the evict-and-resend for that target and scope. Each request then
/// costs one producer hit and no NRF fetch, instead of two and one. Short, so a
/// fixed NRF or producer is picked up within seconds: the first refusal after
/// it evicts and resends again.
const TOKEN_REFUSAL_BACKOFF: Duration = Duration::from_secs(10);

/// #2031: when this many instances of one target type and scope are backed
/// off at once, the whole type and scope is ([`TYPE_WIDE_REFUSAL`]). A
/// producer (or an SCP) naming a new `3gpp-Sbi-Producer-Id` on every answer
/// would otherwise open a new key, and so revive one NRF token fetch, per
/// request.
const TOKEN_REFUSAL_TYPE_WIDE_AFTER: usize = 8;
/// #2031: the most refusal entries one client holds. A new key past it backs
/// off its whole type and scope instead (evicting the entry nearest expiry to
/// make room if it must), so the map stays bounded by more than its expiry.
const TOKEN_REFUSAL_CAP: usize = 256;
/// #2031: the instance key of a type-wide refusal.
const TYPE_WIDE_REFUSAL: &str = "*";

type RefusalKey = (NfType, String, String);

/// #2031: whether `key` is backed off at `now`: its own instance, or its
/// whole type and scope. Expired entries are dropped first.
fn refusal_active(
    refusals: &mut HashMap<RefusalKey, Instant>,
    key: &RefusalKey,
    now: Instant,
) -> bool {
    refusals.retain(|_, until| *until > now);
    let wide = (key.0, key.1.clone(), TYPE_WIDE_REFUSAL.to_string());
    refusals.contains_key(key) || refusals.contains_key(&wide)
}

/// #2031: record a persistent refusal by `key`'s instance until `until`,
/// bounded: [`TOKEN_REFUSAL_TYPE_WIDE_AFTER`] instances of one type and scope,
/// or a full map ([`TOKEN_REFUSAL_CAP`]), back off the type and scope instead.
fn record_refusal(
    refusals: &mut HashMap<RefusalKey, Instant>,
    key: RefusalKey,
    now: Instant,
    until: Instant,
) {
    refusals.retain(|_, t| *t > now);
    let wide = (key.0, key.1.clone(), TYPE_WIDE_REFUSAL.to_string());
    let same_type = refusals
        .keys()
        .filter(|k| k.0 == key.0 && k.1 == key.1 && k.2 != TYPE_WIDE_REFUSAL && **k != key)
        .count();
    let target = if refusals.contains_key(&key) || refusals.len() < TOKEN_REFUSAL_CAP {
        if same_type + 1 >= TOKEN_REFUSAL_TYPE_WIDE_AFTER {
            wide
        } else {
            key
        }
    } else {
        wide
    };
    if !refusals.contains_key(&target) && refusals.len() >= TOKEN_REFUSAL_CAP {
        if let Some(soonest) = refusals
            .iter()
            .min_by_key(|(_, t)| **t)
            .map(|(k, _)| k.clone())
        {
            refusals.remove(&soonest);
        }
    }
    if target.2 == TYPE_WIDE_REFUSAL {
        // The instances it now covers need no entries of their own.
        refusals.retain(|k, _| !(k.0 == target.0 && k.1 == target.1));
    }
    refusals.insert(target, until);
}

impl SbiClient {
    /// Create a new SBI client
    pub fn new(config: SbiClientConfig) -> Self {
        let pool_size = config.pool_size.max(1);
        let pool = (0..pool_size).map(|_| Mutex::default()).collect();
        Self {
            config,
            pool: Arc::new(pool),
            next_slot: Arc::new(AtomicUsize::new(0)),
            oauth2: None,
            target_nf_type: None,
            token_plmns: None,
            client_nf_type: None,
            client_nf_id: None,
            retry: RetryPolicy::default(),
            overload: Arc::new(OverloadRegistry::new()),
            alternates: Arc::new(Vec::new()),
            bindings: Arc::default(),
            target_policy: None,
            failover_among: None,
            follow_redirects: true,
            token_refusals: Arc::new(StdMutex::new(HashMap::new())),
            wanted: None,
            expected_peer: None,
        }
    }

    /// A client for the producer that the SCP of this NF finds for each request (#2931,
    /// [`crate::delegated`]). A request has a path only, and the answer names the producer: in
    /// `3gpp-Sbi-Target-apiRoot`, and here in the authority of its header.
    ///
    /// With [`Self::with_oauth2`] it asks for no token: the SCP does.
    pub fn delegated(wanted: Wanted) -> Self {
        let config = crate::security::sbi_peer_client_config("producer.invalid", 0);
        Self::delegated_with(config, wanted)
    }

    /// [`Self::delegated`] with the SCPs and the limits of `config`. Its host is not used.
    pub fn delegated_with(config: SbiClientConfig, wanted: Wanted) -> Self {
        let mut client = Self::new(config);
        client.wanted = Some(Arc::new(wanted));
        client
    }

    /// Whether the SCP finds the producer.
    pub(crate) fn is_delegated(&self) -> bool {
        self.wanted.is_some()
    }

    /// Whether a request may go over `connection` ([`Self::with_expected_peer`]). One that is
    /// refused is not used again: the peer can have its right certificate by then.
    fn check_peer(&self, connection: &ConnectionState) -> SbiResult<()> {
        let Some(expected) = &self.expected_peer else {
            return Ok(());
        };
        let checked = expected.check(connection.certificate.as_deref());
        if checked.is_err() {
            connection.distrusted.store(true, Ordering::Release);
        }
        checked
    }

    /// This NF, for the SCP that asks the NRF for it.
    pub(crate) fn requester(&self) -> Option<(NfType, String)> {
        if let Some(oauth2) = &self.oauth2 {
            let own = oauth2.self_consumer();
            return Some((own.nf_type, own.nf_instance_id));
        }
        if let (Some(nf_type), Some(id)) = (self.client_nf_type, &self.client_nf_id) {
            return Some((nf_type, id.clone()));
        }
        let nf_type = crate::nf_instance_id::own_nf_type()?;
        let id = crate::nf_instance_id::nf_instance_id(nf_type);
        Some((nf_type, id.to_string()))
    }

    /// The assertion of the NF `id`, which is this one, for the NRF and a `producer`.
    pub(crate) fn cca_for(&self, producer: NfType, id: &str) -> Option<String> {
        if let Some(oauth2) = &self.oauth2 {
            return oauth2.build_delegation_cca(producer);
        }
        let key = crate::oauth::cca_signing_key_default()?;
        let chain = crate::oauth::cca_cert_chain_default();
        Some(crate::oauth::mint_delegation_cca(
            &key, id, producer, &chain,
        ))
    }

    /// Check every redirect and alternate target against `policy` before it is
    /// dialled (#1915, TS 29.500 §6.10.9: a consumer applies its own security
    /// policy to the target a redirect names). A target the policy refuses is
    /// never contacted: a redirect to it fails the request, an alternate is
    /// skipped. Applies after the built-in rule that `https` never redirects to
    /// `http`.
    ///
    /// Without a policy, a redirect to another origin is followed only to a producer
    /// known from discovery (#2925); any other goes back to the caller.
    pub fn with_target_policy(mut self, policy: SbiTargetPolicy) -> Self {
        self.target_policy = Some(policy);
        self
    }

    /// Send a request whose producer cannot be reached only to another instance that
    /// `serves` it (#2813). For a producer that was selected by more than its service:
    /// without this the request goes to any instance with the service (#664).
    pub fn with_failover_among(mut self, serves: InstanceFilter) -> Self {
        self.failover_among = Some(serves);
        self
    }

    /// Never follow a 307/308: hand it back to the caller verbatim (#1915).
    pub fn without_redirects(mut self) -> Self {
        self.follow_redirects = false;
        self
    }

    /// See [`SbiClientConfig::tls_exporter_secret`].
    pub fn with_tls_exporter_secret(mut self) -> Self {
        self.config.tls_exporter_secret = true;
        self
    }

    /// Whether `target` is this client's configured origin: the same scheme,
    /// normalised host and port (#1915).
    fn same_origin(&self, target: &ConnectTarget) -> bool {
        target.scheme == self.config.scheme
            && target.port == self.config.port
            && target.host == canonical_host(&self.config.host)
    }

    /// Whether this client may dial `target`, a host other than the configured
    /// one (#1915). Built-in: a client configured for `https` never moves to
    /// `http` (no downgrade, so no bearer or SUPI in cleartext). Then the
    /// caller's [`SbiTargetPolicy`], if any.
    fn check_target(&self, target: &ConnectTarget) -> Result<(), String> {
        if self.config.scheme == UriScheme::Https && target.scheme != UriScheme::Https {
            return Err(format!(
                "{} would downgrade an https client to cleartext",
                target.base_uri()
            ));
        }
        match &self.target_policy {
            Some(policy) => policy(&SbiTarget {
                scheme: target.scheme,
                host: target.host.clone(),
                port: target.port,
            }),
            None => Ok(()),
        }
    }

    /// Create a client with host and port
    pub fn with_host_port(host: impl Into<String>, port: u16) -> Self {
        Self::new(SbiClientConfig::new(host, port))
    }

    /// A client for dialling a **peer NF**, honouring the process-wide SBI
    /// security profile (issue #63): `https` with this NF's client certificate
    /// under `production`, plain `http` under `dev`.
    ///
    /// This is what production code should use to reach another NF.
    /// [`SbiClient::with_host_port`] deliberately stays profile-blind: it is
    /// plain `http` always, which is what tests spinning up a loopback server
    /// need. Making the general constructor profile-aware instead would have
    /// broken every such test — `cargo test` sets no `NEXTGCORE_SBI_PROFILE`, so
    /// it resolves to `production` and the client would try to speak TLS to a
    /// plaintext server. `cfg!(test)` is no help either: it is false when this
    /// crate is compiled as a dependency of the binaries, so the binaries' own
    /// tests would still break.
    pub fn for_peer(host: impl Into<String>, port: u16) -> Self {
        Self::new(crate::security::sbi_peer_client_config(&host.into(), port))
    }

    /// A client for dialling **this NF's NRF** at `nrf_uri` (#1617): `https`
    /// with the NRF client TLS ([`crate::nrf_tls`]) when the URI is `https://`
    /// or the profile is `production`, plain `http` otherwise. `None` when the
    /// URI does not parse. Use this, not [`SbiClient::for_peer`] or
    /// [`SbiClient::with_host_port`], for every request to the NRF: the NRF
    /// identifies a registrant by the client certificate this presents.
    ///
    /// #1667: when this NF has installed an NRF OAuth2 client
    /// ([`crate::nrf_tls::set_nrf_oauth2_client`], its `sbi.oauth2.require` or
    /// the `production` profile on), every request also carries an access token
    /// for the NRF, scoped to the invoked API (`nnrf-nfm` / `nnrf-disc`) and
    /// fail-closed as any OAuth2 client. So does any client built from
    /// [`crate::nrf_tls::nrf_client_config`] ([`SbiClientConfig::nrf_oauth2`]).
    pub fn for_nrf_uri(nrf_uri: &str) -> Option<Self> {
        crate::nrf_tls::nrf_client_config_for_uri(nrf_uri).map(Self::new)
    }

    /// [`SbiClient::for_nrf_uri`] carrying `oauth2`'s token for the NRF, rather
    /// than the process's (tests: they never install the process-wide one).
    pub fn for_nrf_uri_with(nrf_uri: &str, oauth2: Arc<OAuth2Client>) -> Option<Self> {
        Self::for_nrf_uri(nrf_uri).map(|c| c.with_oauth2(oauth2, NfType::Nrf))
    }

    /// Attach an OAuth2 client for automatic Bearer token attachment.
    ///
    /// When set, the client will request a token from the NRF before each
    /// SBI request that does not already carry an Authorization header.
    pub fn with_oauth2(mut self, oauth2: Arc<OAuth2Client>, target_nf_type: NfType) -> Self {
        self.oauth2 = Some(oauth2);
        self.target_nf_type = Some(target_nf_type);
        self
    }

    /// The tokens of [`Self::with_oauth2`] are requested for these PLMNs. `None`: this NF
    /// has one PLMN, and the producer is in it.
    pub fn with_token_plmns(mut self, plmns: Option<TokenPlmns>) -> Self {
        self.token_plmns = plmns;
        self
    }

    /// This NF as the consumer that `oauth2` asks a token for.
    fn token_consumer(&self, oauth2: &OAuth2Client) -> TokenConsumer {
        oauth2.self_consumer().with_plmns(self.token_plmns.clone())
    }

    /// The `Authorization` header of a request with `scope` to a `target` producer.
    async fn bearer(
        &self,
        oauth2: &OAuth2Client,
        target: NfType,
        scope: &str,
    ) -> SbiResult<String> {
        let consumer = self.token_consumer(oauth2);
        let token = oauth2
            .get_token_on_behalf_of(&consumer, target, scope)
            .await?;
        Ok(format!("Bearer {token}"))
    }

    /// Set this NF's own identity for the outbound `User-Agent` header (sbi-03).
    ///
    /// Per TS 29.500 Table 5.2.2.2-1, `User-Agent` should be included on every
    /// SBI request to identify the requester NF type (an SCP derives the
    /// requester NF type from it for delegated discovery, NOTE 3). When set,
    /// every request without a caller-supplied `User-Agent` carries
    /// `<NFTYPE>-<nfInstanceId>` (e.g. `AMF-<uuid>`). Unset (default) preserves
    /// the prior behaviour of emitting no `User-Agent`.
    pub fn with_client_identity(mut self, nf_type: NfType, nf_id: impl Into<String>) -> Self {
        self.client_nf_type = Some(nf_type);
        self.client_nf_id = Some(nf_id.into());
        self
    }

    /// Set the bounded retry / NF-reselection policy (sbi-05).
    ///
    /// The default policy is a single attempt (`max_attempts == 1`), i.e. retry
    /// is **dormant** and the send path is identical to the pre-sbi-05 client.
    /// Supplying a policy with `max_attempts > 1` enables bounded retry of
    /// retryable failures (connection errors, timeouts, 429/503) with backoff
    /// and optional `Retry-After` honouring.
    pub fn with_retry_policy(mut self, retry: RetryPolicy) -> Self {
        self.retry = retry;
        self
    }

    /// Register **alternate producers** for overload reselection and pre-send
    /// failure reselection (#65, TS 29.500 §6.5).
    ///
    /// A consumer that discovered several instances of a producer NF from the NRF
    /// passes the runners-up here. When the primary reports overload, or fails in
    /// a way that proves the request was never processed, the request goes to the
    /// first alternate that is not itself under a live OCI instead of failing.
    ///
    /// Default is empty, which makes reselection a no-op: existing callers are
    /// byte-for-byte unchanged.
    pub fn with_alternate_targets<I, S>(mut self, targets: I) -> Self
    where
        I: IntoIterator<Item = (S, u16)>,
        S: Into<String>,
    {
        let scheme = self.config.scheme;
        self.alternates = Arc::new(
            targets
                .into_iter()
                .map(|(host, port)| ConnectTarget {
                    scheme,
                    host: host.into(),
                    port,
                })
                .collect(),
        );
        self
    }

    /// Widen TS 29.500 §6.4.2.2 local shedding to **any** OCI, including one that
    /// omits the mandatory `Period-of-Validity` ([`ShedPolicy::Always`]).
    ///
    /// Shedding against a *conformant* OCI is already the default (#273), so this
    /// is no longer the switch that turns abatement on — it is the switch that
    /// drops the validity requirement. See [`ShedPolicy`] for what that trades
    /// away.
    pub fn with_overload_shedding(mut self) -> Self {
        self.overload = Arc::new(OverloadRegistry::with_shedding());
        self
    }

    /// Disable local shedding on this client: record and reselect only
    /// ([`ShedPolicy::Never`]), the pre-#273 default.
    ///
    /// For a consumer whose caller cannot distinguish a local
    /// [`SbiError::OverloadShed`] from a real outage and would rather send into
    /// the declared overload.
    pub fn without_overload_shedding(mut self) -> Self {
        self.overload = Arc::new(OverloadRegistry::without_shedding());
        self
    }

    /// Set this client's [`ShedPolicy`] explicitly, ignoring the process-wide
    /// resolution from
    /// [`SHED_POLICY_ENV`](crate::overload::SHED_POLICY_ENV).
    pub fn with_shed_policy(mut self, policy: ShedPolicy) -> Self {
        self.overload = Arc::new(OverloadRegistry::with_policy(policy));
        self
    }

    /// The overload registry, for an NF that wants to inspect or reset what this
    /// client has recorded about its producers.
    pub fn overload_registry(&self) -> &Arc<OverloadRegistry> {
        &self.overload
    }

    /// Get the client configuration
    pub fn config(&self) -> &SbiClientConfig {
        &self.config
    }

    /// Build a TLS connector from the client config
    fn build_tls_connector(&self) -> SbiResult<TlsConnector> {
        if let Some(e) = &self.config.tls_config_error {
            return Err(SbiError::TlsError(e.clone()));
        }
        let skip = self.config.insecure_skip_verify;
        let crls = if skip {
            Crls::none()
        } else {
            self.config.revocation.load()?
        };
        let pair = self
            .config
            .client_cert
            .as_deref()
            .zip(self.config.client_key.as_deref());
        let client_config =
            tls::client_config_from_files(pair, self.config.ca_cert.as_deref(), skip, &crls)?;

        Ok(TlsConnector::from(Arc::new(client_config)))
    }

    /// Connect to the configured server (`config.host:config.port`).
    ///
    /// Thin forwarder over [`connect_target`](Self::connect_target) with the
    /// client's configured scheme/host/port, so the pooled connection path is
    /// byte-for-byte identical to the pre-refactor inline code.
    async fn connect(&self) -> SbiResult<ConnectionState> {
        self.connect_target(self.config.scheme, &self.config.host, self.config.port)
            .await
    }

    /// Open a fresh (non-pooled) connection to an explicit redirect target
    /// (sbi-04). Used only when following a 307/308 to a different authority.
    async fn connect_to(&self, target: &ConnectTarget) -> SbiResult<ConnectionState> {
        self.connect_target(target.scheme, &target.host, target.port)
            .await
    }

    /// Connect to an arbitrary `scheme://host:port`, performing the TLS
    /// handshake for `https`. The TLS material
    /// (CA / client cert / verify policy) is taken from the client config; only
    /// the dial target (scheme/host/port) is parametrised so the same logic
    /// serves both the configured target and a redirect target.
    async fn connect_target(
        &self,
        scheme: UriScheme,
        host: &str,
        port: u16,
    ) -> SbiResult<ConnectionState> {
        // An IPv6 literal is bracketed, or `fd00::1:7777` is no socket address.
        let addr = crate::uri_encode::uri_authority(host, port);

        // A TLS configuration that cannot be used fails before anything is
        // dialled (#1690 review m5): no TCP connection is opened for a request
        // that can never be sent.
        if scheme == UriScheme::Https {
            if let Some(e) = &self.config.tls_config_error {
                return Err(SbiError::TlsError(e.clone()));
            }
        }

        // #664: a connect-phase timeout is a CONNECTION error, not
        // `SbiError::Timeout`. Nothing was sent, so the request may be resent
        // anywhere — the same reading `scpd`'s `is_provably_undelivered` and the
        // failover below give `ConnectionError`. `Timeout` is kept for a request
        // that was handed to the connection and may have been processed.
        let stream = tokio::time::timeout(
            self.config.connect_timeout,
            open_tcp(scheme, host, port, &addr),
        )
        .await
        .map_err(|_| {
            SbiError::ConnectionError(format!(
                "connect to {addr} timed out after {:?}",
                self.config.connect_timeout
            ))
        })?
        .map_err(|e| SbiError::ConnectionError(e.to_string()))?;

        if scheme == UriScheme::Https {
            let connector = self.build_tls_connector()?;
            // The configured name stands in for the configured host and port only: a
            // redirect or alternate elsewhere, also on that host, is verified as itself.
            let configured =
                port == self.config.port && host.eq_ignore_ascii_case(&self.config.host);
            let verify_as = match &self.config.tls_server_name {
                Some(name) if configured => name.as_str(),
                _ => host.trim_start_matches('[').trim_end_matches(']'),
            };
            let server_name = ServerName::try_from(verify_as.to_string())
                .map_err(|e| SbiError::TlsError(format!("Invalid server name: {e}")))?;

            let tls_stream = tokio::time::timeout(
                self.config.connect_timeout,
                connector.connect(server_name, stream),
            )
            .await
            .map_err(|_| {
                SbiError::ConnectionError(format!(
                    "TLS handshake with {addr} timed out after {:?}",
                    self.config.connect_timeout
                ))
            })?
            .map_err(|e| SbiError::TlsError(format!("TLS handshake failed: {e}")))?;

            let exporter_secret = if self.config.tls_exporter_secret {
                let (_, connection) = tls_stream.get_ref();
                let secret = crate::tls::export_n32_master_key(connection, None)
                    .map_err(|e| SbiError::TlsError(format!("TLS exporter: {e}")))?;
                Some(TlsExporterSecret::new(secret))
            } else {
                None
            };

            let certificates = tls_stream.get_ref().1.peer_certificates();
            let certificate =
                certificates.and_then(|chain| Some(Arc::from(chain.first()?.as_ref())));

            let io = TokioIo::new(tls_stream);

            let sender = self.http2(io, "SBI client HTTP/2 TLS", addr).await?;
            Ok(ConnectionState {
                certificate,
                ..ConnectionState::new(sender, exporter_secret)
            })
        } else {
            let io = TokioIo::new(stream);

            let sender = self.http2(io, "SBI client HTTP/2", addr).await?;
            Ok(ConnectionState::new(sender, None))
        }
    }

    /// Start HTTP/2 on `io`, a connection to `peer`.
    ///
    /// #2926: an idle connection is tested with PINGs too (TS 29.500 §5.2.6). A
    /// peer that vanished without closing it is noticed then, and not by a request
    /// that waits for its time-out.
    async fn http2<I>(
        &self,
        io: I,
        what: &'static str,
        peer: String,
    ) -> SbiResult<SendRequest<Full<Bytes>>>
    where
        I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
    {
        let executor = hyper_util::rt::TokioExecutor::new();
        let (sender, conn) = hyper::client::conn::http2::Builder::new(executor)
            .timer(hyper_util::rt::TokioTimer::new())
            .keep_alive_interval(self.config.ping_interval)
            .keep_alive_timeout(self.config.ping_timeout)
            .keep_alive_while_idle(true)
            .handshake(io)
            .await
            .map_err(|e| SbiError::ConnectionError(e.to_string()))?;
        tokio::spawn(async move {
            if let Err(e) = conn.await {
                crate::conn_end::log_conn_end(what, &peer, &e);
            }
        });
        Ok(sender)
    }

    /// Get or create a connection from the pool.
    ///
    /// Picks a slot round-robin, reuses its cached multiplexed connection when
    /// it is still usable, and otherwise (re)connects that slot. Only the
    /// chosen slot's mutex is held across the connect, so concurrent requests
    /// routed to other slots are not blocked during connection establishment.
    async fn get_connection(
        &self,
        deadline: tokio::time::Instant,
    ) -> SbiResult<(usize, ConnectionState)> {
        let slot = self.next_slot.fetch_add(1, Ordering::Relaxed) % self.pool.len();
        Ok((slot, self.connection_of_slot(slot, deadline).await?))
    }

    /// The usable connection of pool slot `slot`, dialled when it has none.
    ///
    /// #2920: a request that waited while another one dialled shares the outcome,
    /// also a failure, so many requests to a dead peer fail together and not one
    /// connect time-out after the other. A request that comes after the failure
    /// makes its own attempt, so a peer that is back is used at once.
    async fn connection_of_slot(
        &self,
        slot: usize,
        deadline: tokio::time::Instant,
    ) -> SbiResult<ConnectionState> {
        let since = Instant::now();
        self.before(deadline, async {
            let mut pooled = self.pool[slot].lock().await;
            if let Some(connection) = pooled.usable() {
                return Ok(connection.clone());
            }
            if let Some((at, error)) = &pooled.failed {
                if *at >= since {
                    return Err(same_failure(error));
                }
            }
            match self.connect().await {
                Ok(connection) => {
                    *pooled = PoolSlot {
                        connection: Some(connection.clone()),
                        failed: None,
                    };
                    Ok(connection)
                }
                Err(error) => {
                    pooled.failed = Some((Instant::now(), same_failure(&error)));
                    Err(error)
                }
            }
        })
        .await
    }

    /// Whether the peer can be connected to now: an error is that of the attempt. Nothing is
    /// sent, and a new connection is kept for the next request.
    pub async fn reach(&self) -> SbiResult<()> {
        self.get_connection(self.request_deadline()).await?;
        Ok(())
    }

    /// When a request sent now is given up. Sent to another producer, or again by the
    /// [`RetryPolicy`], it starts anew.
    pub(crate) fn request_deadline(&self) -> tokio::time::Instant {
        tokio::time::Instant::now() + self.config.request_timeout
    }

    /// `connecting`, given up at `deadline`. Nothing was sent by then, so that is a
    /// connection error and not [`SbiError::Timeout`] (#664, #2920).
    async fn before(
        &self,
        deadline: tokio::time::Instant,
        connecting: impl std::future::Future<Output = SbiResult<ConnectionState>>,
    ) -> SbiResult<ConnectionState> {
        tokio::time::timeout_at(deadline, connecting)
            .await
            .unwrap_or_else(|_| {
                Err(SbiError::ConnectionError(format!(
                    "no connection within the request timeout of {:?}",
                    self.config.request_timeout
                )))
            })
    }

    /// Send an SBI request and receive a response.
    ///
    /// Layering (all dormant by default):
    /// * Outbound headers (OAuth2 Bearer, `User-Agent`, `x-request-id`,
    ///   `traceparent`) are stamped once in `prepare_request`.
    /// * **sbi-04**: 307/308 responses are followed (bounded by
    ///   `MAX_REDIRECTS`) in `send_following_redirects`.
    /// * **sbi-05**: retryable failures are retried per the
    ///   [`RetryPolicy`]; with the default `max_attempts == 1` the retry loop is
    ///   skipped entirely (fast path), so a normal request is byte-for-byte and
    ///   call-sequence identical to the pre-sbi-04/05 client.
    /// * **#1676**: when this client attached the Bearer token itself and the
    ///   producer answers 401 with `error="invalid_token"` (RFC 6750 §3.1), the
    ///   cached token for that target and scope is evicted and the request is sent
    ///   ONCE more with a freshly fetched token. A rotated NRF signing key, a
    ///   restarted NRF or a revoked token otherwise kept every request to that
    ///   producer failing until the cached token expired. `insufficient_scope`
    ///   (a fresh token carries the same scope) and a caller-supplied
    ///   `Authorization` are left alone.
    /// * **#1986**: when the fresh token is refused with `invalid_token` too,
    ///   the refusal is taken as persistent for that target and scope for
    ///   `TOKEN_REFUSAL_BACKOFF`: its `invalid_token` answers are returned
    ///   without an eviction or a resend until then.
    pub async fn send_request(&self, mut request: SbiRequest) -> SbiResult<SbiResponse> {
        self.check_way_to_expected_peer()?;
        // #2923: a request made while serving another one inherits its priority.
        if request
            .http
            .get_header(custom_header::MESSAGE_PRIORITY)
            .is_none()
        {
            if let Some(priority) = crate::message_priority::served_priority() {
                request
                    .http
                    .set_header(custom_header::MESSAGE_PRIORITY, priority.to_string());
            }
        }
        if let Some(wanted) = &self.wanted {
            // Boxed, as below.
            return Box::pin(self.send_delegated(wanted, request)).await;
        }
        // The token is ours to replace only when this client attaches it: OAuth2
        // applies to the request, and the caller set no Authorization. It is
        // attached here, as `prepare_request` would, so the token the producer
        // refuses is known (review m1: only that token is evicted). A failure to
        // obtain one is left to `prepare_request`, which fails closed (#63).
        let scope = request_access_scope(&request);
        let ours = request.http.get_header("Authorization").is_none() && !scope.is_empty();
        let mut resend = None;
        if let Some((oauth2, target)) = ours
            .then(|| self.oauth2_for(&request.header.uri, crate::nrf_tls::nrf_oauth2_client()))
            .flatten()
        {
            if let Ok(header) = self.bearer(&oauth2, target, &scope).await {
                resend = Some((oauth2, target, request.clone(), header.clone()));
                request.http.set_header("Authorization", header);
            }
        }
        // Boxed (#1676): two inline sends doubled this future, and every peer call
        // in an NF carries it, so a deep async test stack (amfd's
        // an_n1_only_page_..._1643) overflowed 2 MiB with it inline.
        let response = Box::pin(self.send_with_overload_reaction(request)).await?;
        let Some((oauth2, target, resend, header)) = resend else {
            return Ok(response);
        };
        // #1964 (R31 M2): a 403 carrying `invalid_token` is TS 29.500 §6.7.3's
        // ACCESS_TOKEN_CLAIM_MISMATCH, e.g. a resource-scoped token whose `aud`
        // nrfd pinned to the producers registered at mint time, sent to one that
        // registered later. §6.7.3: after a 401 or 403 with a Bearer challenge
        // the consumer "may repeat the same request with a new OAuth 2.0 access
        // token", and a new token is re-evaluated against the current producers.
        // A 403 `insufficient_scope` is not retried: a fresh token carries the
        // same scope.
        if !matches!(response.status, 401 | 403)
            || response
                .http
                .get_header("WWW-Authenticate")
                .and_then(|v| bearer_challenge_error(v))
                .is_none_or(|e| e != "invalid_token")
        {
            return Ok(response);
        }
        let refusal = (target, scope.clone(), refusing_instance(&resend, &response));
        let now = Instant::now();
        {
            let mut refusals = self
                .token_refusals
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if refusal_active(&mut refusals, &refusal, now) {
                log::debug!(
                    "{} {}: {} invalid_token again within the refusal backoff for {} \
                     scope '{scope}'; not resending",
                    resend.header.method,
                    crate::log_redact::redact_uri(&resend.header.uri),
                    response.status,
                    target.to_str()
                );
                return Ok(response);
            }
        }
        log::warn!(
            "{} {}: the producer refused our access token ({} invalid_token); evicting \
             the cached {} token for scope '{scope}' and resending once with a fresh one",
            resend.header.method,
            crate::log_redact::redact_uri(&resend.header.uri),
            response.status,
            target.to_str()
        );
        let rejected = header.strip_prefix("Bearer ").unwrap_or(&header);
        oauth2
            .invalidate_token_if(&self.token_consumer(&oauth2), target, &scope, rejected)
            .await;
        let request_of_resend = resend.clone();
        let response = Box::pin(self.send_with_overload_reaction(resend)).await?;
        // #1986: the fresh token refused as well is not a stale token: back off.
        if matches!(response.status, 401 | 403)
            && response
                .http
                .get_header("WWW-Authenticate")
                .and_then(|v| bearer_challenge_error(v))
                .is_some_and(|e| e == "invalid_token")
        {
            log::warn!(
                "the producer refused a fresh {} token for scope '{scope}' too ({} \
                 invalid_token); not resending for that target and scope for {}s",
                target.to_str(),
                response.status,
                TOKEN_REFUSAL_BACKOFF.as_secs()
            );
            // #2023: the instance that refused the fresh token, which behind an
            // SCP may not be the one that refused the first.
            let refusal = (
                target,
                scope.clone(),
                refusing_instance(&request_of_resend, &response),
            );
            let now = Instant::now();
            record_refusal(
                &mut self
                    .token_refusals
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()),
                refusal,
                now,
                now + TOKEN_REFUSAL_BACKOFF,
            );
        }
        Ok(response)
    }

    /// #65: the TS 29.500 §6.4/§6.5 reaction that used to be missing entirely.
    ///
    /// `overload.rs` could parse an OCI and decide whether to shed since sbi-08,
    /// but no code path called it, so a 503 carrying an OCI was handed to the
    /// caller and the very next request went straight back to the producer that
    /// had just said it was overloaded. This is the layer that closes that loop:
    /// consult before sending, record after responding.
    ///
    /// Order of preference, deliberately: **reselect, then shed, then send
    /// anyway**. Rerouting keeps the request alive, so it wins whenever an
    /// alternate exists; shedding only happens when there is nowhere else to go
    /// AND an operator enabled it; otherwise the request is sent and the OCI is
    /// logged, which is the pre-#65 behaviour and the default.
    async fn send_with_overload_reaction(&self, request: SbiRequest) -> SbiResult<SbiResponse> {
        let primary = self.config.base_uri();
        let now = Instant::now();
        // #2923: which requests are held back depends on their priority.
        let priority = crate::message_priority::stated_priority(&request.http)
            .unwrap_or(crate::message_priority::DEFAULT_PRIORITY);

        // #2917: an answer of the NRF to these can carry a new heart-beat time.
        let nf_update = (matches!(request.header.method.as_str(), "PUT" | "PATCH")
            && request.header.uri.contains("/nnrf-nfm/v1/nf-instances/"))
        .then(|| request.header.uri.clone());

        // Pick a target: the primary, or an alternate when the primary is under a
        // live OCI. One decision per request: a second draw would shed more than
        // the producer asked for (#2923).
        let resource = resource_path(&request.header.uri).to_string();
        let deletes = request.header.method.eq_ignore_ascii_case("DELETE");
        let alternate = self.first_healthy_alternate(&request, now);
        let decision = self
            .overload
            .decide_for(&primary, alternate.is_some(), priority, now);
        let mut reselected = match decision {
            SendDecision::Send => None,
            SendDecision::Reselect(oci) => {
                if let Some(alt) = &alternate {
                    log::info!(
                        "Reselecting away from overloaded producer {primary} \
                         (Overload-Reduction-Metric: {}) to {}://{}:{} (TS 29.500 §6.5)",
                        oci.reduction_metric,
                        alt.scheme,
                        alt.host,
                        alt.port
                    );
                }
                alternate.clone()
            }
            SendDecision::Shed(oci) => {
                log::warn!(
                    "Shedding request to {primary}: producer asked for {}% traffic reduction \
                     (TS 29.500 §6.4.2.2) and no healthy alternate target is configured",
                    oci.reduction_metric
                );
                return Err(SbiError::OverloadShed(format!(
                    "{primary} requested {}% reduction",
                    oci.reduction_metric
                )));
            }
        };

        // #2922: a producer that answers 503 or 429 gets less traffic too. The same
        // policy switches it off.
        let throttled = self.overload.sheds();
        if throttled && reselected.is_none() {
            let key = producer_key(&request, &self.config.host, self.config.port);
            if let Some(reason) = status_throttle().held_back(&key, priority, now) {
                match alternate {
                    Some(alt) => {
                        log::info!(
                            "Reselecting away from {key} to {}:{}: {reason} \
                             (TS 29.500 §6.4.2)",
                            alt.host,
                            alt.port
                        );
                        reselected = Some(alt);
                    }
                    None => {
                        log::warn!("Holding back a request to {key}: {reason} (TS 29.500 §6.4.2)");
                        return Err(SbiError::OverloadShed(format!("{key}: {reason}")));
                    }
                }
            }
        }

        let mut target_key = match &reselected {
            Some(alt) => alt.base_uri(),
            None => primary.clone(),
        };
        // The endpoint this attempt actually dials, kept for #435's eviction below
        // (`reselected` moves into `dispatch`).
        let (mut target_host, mut target_port) = match &reselected {
            Some(alt) => (alt.host.clone(), alt.port),
            None => (self.config.host.clone(), self.config.port),
        };

        let mut counted = throttled.then(|| producer_key(&request, &target_host, target_port));

        // Kept for a #664 failover resend; cloned only when a failover is
        // possible at all (a primary attempt, not an overload reselection).
        let failover_copy = reselected.is_none().then(|| request.clone());
        let mut moved_to = None;
        let mut result = self
            .dispatch(request, reselected, &target_key, &mut moved_to)
            .await;
        // #2925: after a redirect the outcome is that of the producer it led to.
        if let Some(to) = moved_to.filter(|to| !self.same_origin(to)) {
            counted = counted.map(|key| {
                let service = key.rsplit_once(' ').map_or("other", |(_, service)| service);
                format!("{}:{} {service}", to.host, to.port)
            });
            target_key = to.base_uri();
            (target_host, target_port) = (to.host, to.port);
        }
        if let Some(key) = counted {
            let outcome = match &result {
                Ok(response) if self.is_of_scp(response) => None,
                Ok(response) => Some(Outcome::of(response)),
                Err(SbiError::Timeout) if self.config.scps.is_none() => Some(Outcome::TimedOut),
                Err(_) => None,
            };
            if let Some(outcome) = outcome {
                status_throttle().note(&key, priority, outcome, Instant::now());
            }
        }

        // #435/#664: a TRANSPORT failure, after any retries, is evidence that a
        // cached discovery profile naming this endpoint is stale -- the peer pod
        // was replaced and its old IP is dead. Evict it so the next lookup
        // re-discovers, and hold the endpoint down so a re-discovery that still
        // lists it (the NRF has not expired the old profile yet) does not pick
        // it again. Deliberately NOT for an error status (the peer answered,
        // so its profile is right), a TLS error (misconfiguration, not a dead
        // peer), or OverloadShed (decided locally, returned before dispatch).
        if let Err(err) = &result {
            if self.producer_failed(err) {
                let undelivered = err.is_undelivered();
                let ctx = crate::context::global_context();
                ctx.note_endpoint_failure(&target_host, target_port, undelivered);
                let evicted = ctx
                    .take_nf_instances_at_endpoint(&target_host, target_port)
                    .await;
                // #664: when the request provably never left, send it ONCE to
                // another instance of the same service instead of failing the
                // procedure (TS 29.500 §6.5 reselection). Only for an endpoint
                // that came from discovery: an env-var Service name has no
                // profile to replace, and the NRF itself is not discovered.
                if let Some(request) = failover_copy {
                    if err.may_go_elsewhere(&request.header.method) {
                        let failed = (target_host.as_str(), target_port);
                        // On the heap: the callers' futures are large already.
                        let other = Box::pin(self.failover_target(&request, failed, &evicted));
                        if let Some(alt) = other.await {
                            log::warn!(
                                "SBI peer {target_host}:{target_port} is unreachable ({err}); \
                                 resending once to {}:{} (re-discovered)",
                                alt.host,
                                alt.port
                            );
                            let alt_key = alt.base_uri();
                            let (alt_host, alt_port) = (alt.host.clone(), alt.port);
                            let mut request = request;
                            if !request.header.uri.starts_with("http") {
                                request.header.uri = format!("{alt_key}{}", request.header.uri);
                            }
                            result = self.dispatch(request, Some(alt), &alt_key, &mut None).await;
                            match &result {
                                Ok(_) => ctx.clear_endpoint_failure(&alt_host, alt_port),
                                Err(e) if self.producer_failed(e) => {
                                    ctx.note_endpoint_failure(
                                        &alt_host,
                                        alt_port,
                                        e.is_undelivered(),
                                    );
                                    ctx.take_nf_instances_at_endpoint(&alt_host, alt_port).await;
                                }
                                Err(_) => {}
                            }
                            if let Ok(response) = &mut result {
                                self.record_overload_and_binding(
                                    &alt_key, &resource, deletes, response,
                                );
                                // #669: say which peer answered, so a consumer that
                                // must address later requests to the SAME producer
                                // (an SM context lives in one SMF) can follow the
                                // resend instead of the dead endpoint it asked for.
                                // An SCP may have chosen yet another one.
                                response.header.authority.get_or_insert_with(|| {
                                    crate::uri_encode::uri_authority(&alt_host, alt_port)
                                });
                            }
                            return result;
                        }
                    }
                }
            }
        } else if !result.as_ref().is_ok_and(|r| self.is_of_scp(r)) {
            // The peer answered: whatever failed against it before is over.
            crate::context::global_context().clear_endpoint_failure(&target_host, target_port);
        }

        // Record what the response reported, whether it was a 503 or a 200: an
        // OCI can ride on ANY response (§6.4.3.2), and a producer signals recovery
        // by sending metric 0 — which only lands if success responses are read too.
        if let Ok(response) = &result {
            if let Some(uri) = &nf_update {
                crate::heartbeat::note_heartbeat_timer(uri, response);
            }
            self.record_overload_and_binding(&target_key, &resource, deletes, response);
        }
        result
    }

    /// Another instance to resend an undelivered request to (#664): one serving
    /// the request's service (the first path segment, e.g. `nsmf-pdusession`)
    /// whose endpoint is not held down. Looked up in the discovery cache first;
    /// when it has none, the NF's registered NRF re-discovery, if any, runs and the
    /// cache is consulted again. `None` when the failed endpoint was not a discovered
    /// profile, or no alternative exists.
    ///
    /// #2385: a request that carries a `3gpp-Sbi-Routing-Binding` targets a resource
    /// only its binding entity has access to, so only that entity is a candidate,
    /// then the backup NF it names (TS 29.500 §6.12.1, §6.12.2: the consumer "shall
    /// use this information for selecting or reselecting an NF Service Producer which
    /// has access to the NF Service Resource context"). Any other instance of the
    /// service holds no such resource.
    ///
    /// #3704: a held-down endpoint is the last choice, after the re-discovery, as in
    /// every lookup ([`crate::context::ENDPOINT_HOLD_DOWN`]): its NF may be back. The
    /// endpoint that `failed` just now is none.
    ///
    /// #3896: without a binding, a request for a resource that its producer holds
    /// ([`crate::resource_holder`]) goes only to the same instance at another address, or
    /// to one of its NF set (TS 23.527 §6.5.3). And the instances that `failed` had are
    /// also known when an earlier request `evicted` them; the NRF is asked now and then for
    /// others, not for each request.
    async fn failover_target(
        &self,
        request: &SbiRequest,
        failed: (&str, u16),
        evicted: &[crate::context::NfInstance],
    ) -> Option<ConnectTarget> {
        let path = request
            .header
            .uri
            .split_once("://")
            .map(|(_, rest)| rest.split_once('/').map_or("", |(_, p)| p))
            .unwrap_or_else(|| request.header.uri.trim_start_matches('/'));
        let service_name = path.split(['/', '?']).next().unwrap_or("");
        let service = crate::types::SbiServiceType::from_name(service_name)?;
        let ctx = crate::context::global_context();
        // With those `evicted`, unless another NF had the address at last.
        let before = ctx.evicted_from(service, failed);
        let evicted = if before.is_empty() { evicted } else { &before };
        let first = evicted.first()?;
        let bound = request
            .http
            .routing_binding()
            .and_then(|b| crate::binding::parse_routing_binding(b));
        let held = bound.is_none() && crate::resource_holder::is_held(path);
        let has_it = |i: &crate::context::NfInstance| {
            let same = |e: &crate::context::NfInstance| {
                crate::owner_binding::same_nf_instance_id(&e.id, &i.id)
                    || i.in_any_set(&e.nf_set_ids)
            };
            !held || evicted.iter().any(same)
        };
        let pick = |instances: &[crate::context::NfInstance], held_down: bool| {
            let usable = |i: &crate::context::NfInstance| {
                if !has_it(i) {
                    return None;
                }
                if self
                    .failover_among
                    .as_ref()
                    .is_some_and(|serves| !serves(i))
                {
                    return None;
                }
                let (host, port) = i.endpoint_for(service)?;
                let usable = (host.as_str(), port) != failed
                    && ctx.endpoint_held_down(&host, port) == held_down;
                usable.then_some((host, port))
            };
            match &bound {
                None => instances.iter().find_map(usable),
                Some(entity) => instances
                    .iter()
                    .filter(|i| entity.admits(&i.id, &i.nf_set_ids))
                    .find_map(usable)
                    .or_else(|| {
                        instances
                            .iter()
                            .filter(|i| entity.is_backup(&i.id))
                            .find_map(usable)
                    }),
            }
        };
        let cached = ctx.find_nf_instances_by_service(service).await;
        let found = match pick(&cached, false) {
            Some(ep) => ep,
            None => {
                let until = self.request_deadline();
                let nf_type = first.nf_type;
                let suits = |i: &[crate::context::NfInstance]| pick(i, false).is_some();
                let cached = Self::search_others(service, nf_type, failed, until, suits).await;
                pick(&cached, false).or_else(|| pick(&cached, true))?
            }
        };
        Some(ConnectTarget {
            scheme: self.config.scheme,
            host: found.0,
            port: found.1,
        })
    }

    /// The instances with `service`, once one of them `suits` or the NRF was asked for
    /// others than those evicted from `failed` (#3896).
    ///
    /// Requests that need the same share one question. A request waits for the answer to
    /// another's until its own deadline, and asks itself when that one was dropped.
    async fn search_others(
        service: crate::types::SbiServiceType,
        nf_type: crate::types::NfType,
        failed: (&str, u16),
        until: tokio::time::Instant,
        suits: impl Fn(&[crate::context::NfInstance]) -> bool,
    ) -> Vec<crate::context::NfInstance> {
        use crate::context::{MaySearch, Searched};
        /// An answer for another service can take the place of this one's in the cache.
        const SEARCHES: usize = 2;
        let ctx = crate::context::global_context();
        let has_other = |i: &crate::context::NfInstance| {
            let at = i.endpoint_for(service);
            at.is_some_and(|(host, port)| (host.as_str(), port) != failed)
        };
        // One that failed a moment ago is no reason not to ask, unless that was just done.
        let is_down = |i: &crate::context::NfInstance| {
            let at = i.endpoint_for(service);
            at.is_some_and(|(host, port)| ctx.endpoint_held_down(&host, port))
        };
        let mut waited = false;
        for left in (0..SEARCHES).rev() {
            // Until it is this request's turn to ask.
            let asks = loop {
                let cached = ctx.find_nf_instances_by_service(service).await;
                if suits(&cached) {
                    return cached;
                }
                let is_cached = cached
                    .iter()
                    .any(|i| has_other(i) && (waited || !is_down(i)));
                match ctx.search_for_evicted(service, failed, is_cached) {
                    MaySearch::Now(asks) => break asks,
                    MaySearch::No => return cached,
                    // The question to the NRF cannot wait for itself.
                    MaySearch::Wait(_) if nf_type == crate::types::NfType::Nrf => return cached,
                    MaySearch::Wait(mut end) => {
                        let end =
                            async { end.wait_for(Option::is_some).await.ok().and_then(|e| *e) };
                        match tokio::time::timeout_at(until, end).await {
                            Err(_) | Ok(Some((_, Searched::Nothing | Searched::Failed))) => {
                                return ctx.find_nf_instances_by_service(service).await;
                            }
                            // Named, or dropped before it ended.
                            Ok(_) => waited = true,
                        }
                    }
                }
            };
            let answered = ctx.rediscover(nf_type, service.to_name()).await;
            let cached = ctx.find_nf_instances_by_service(service).await;
            let how = if cached.iter().any(has_other) {
                Searched::Named
            } else if !answered {
                Searched::Failed
            } else if left > 0
                && cached.is_empty()
                && !ctx.find_nf_instances_by_type(nf_type).await.is_empty()
            {
                // Only profiles without the service: another answer has replaced this one.
                continue;
            } else {
                Searched::Nothing
            };
            asks.send_replace(Some((std::time::Instant::now(), how)));
            return cached;
        }
        ctx.find_nf_instances_by_service(service).await
    }

    /// Send via the retry/redirect stack, optionally against a reselected target.
    /// `moved_to` is where a redirect led the last attempt, if one did.
    async fn dispatch(
        &self,
        request: SbiRequest,
        reselected: Option<ConnectTarget>,
        target_key: &str,
        moved_to: &mut Option<ConnectTarget>,
    ) -> SbiResult<SbiResponse> {
        let mut request = request;
        // Echo a previously learned binding indication back to this producer
        // (TS 29.500 §6.12.2): the producer told us which instance/set holds the
        // resource, and a consumer is expected to convey it on subsequent
        // requests so an SCP can route them there.
        // #2385: as a Routing Binding (§5.2.3.2.5), which carries the binding entity
        // only, not the Binding's scope, recovery time or group parameters.
        if let Some(binding) = self.learned_binding(target_key, &request.header.uri) {
            if request.http.routing_binding().is_none() {
                if let Some(routing) = crate::binding::routing_binding_of(&binding) {
                    request.http.set_routing_binding(routing);
                }
            }
        }

        match reselected {
            // Reselected: one direct attempt against the alternate. The pooled
            // connection belongs to the primary, so this deliberately bypasses it
            // rather than reusing a connection to the overloaded producer.
            Some(target) => {
                self.prepare_request(&mut request).await?;
                let deadline = self.request_deadline();
                Box::pin(self.send_once(&request, Some(&target), deadline)).await
            }
            None if self.retry.max_attempts <= 1 => {
                // Fast path: a single attempt, no retry loop, no request clone.
                Box::pin(self.send_following_redirects(request, moved_to)).await
            }
            None => Box::pin(self.send_with_retry(request, moved_to)).await,
        }
    }

    /// The first alternate with no live OCI recorded against it that does not reject
    /// requests either (#2922).
    fn first_healthy_alternate(&self, request: &SbiRequest, now: Instant) -> Option<ConnectTarget> {
        self.alternates
            .iter()
            // #1915: an alternate the target policy refuses is never chosen.
            .filter(|alt| self.check_target(alt).is_ok())
            .filter(|alt| {
                let named = request.http.get_header(custom_header::TARGET_APIROOT);
                named.is_some() || !status_throttle().reduces(&alt.host, alt.port, now)
            })
            .find(|alt| {
                self.overload
                    .effective_oci(&alt.base_uri(), now)
                    .map(|oci| oci.reduction_metric == 0)
                    .unwrap_or(true)
            })
            .cloned()
    }

    /// Store every OCI occurrence and any binding indication from a response.
    /// `resource` is the path of the request, and `deletes` whether it was a DELETE.
    fn record_overload_and_binding(
        &self,
        target_key: &str,
        resource: &str,
        deletes: bool,
        response: &SbiResponse,
    ) {
        if self.is_of_scp(response) {
            return;
        }
        // get_header_all, not get_header: §6.4.3 allows one occurrence per
        // reporting scope, and reading only the first (or last) would silently
        // discard the rest.
        let ocis = response.http.get_header_all(custom_header::OCI);
        if !ocis.is_empty() {
            let stored = self.overload.record(target_key, &ocis, Instant::now());
            log::debug!(
                "Recorded {stored} OCI occurrence(s) from {target_key} (status {})",
                response.status
            );
        }
        let mut bindings = self.bindings.lock().unwrap_or_else(|e| e.into_inner());
        let ends = matches!(response.status, 404 | 410)
            || (deletes && (200..300).contains(&response.status));
        if ends {
            bindings.forget(target_key, resource);
        } else if let Some(binding) = response.http.binding() {
            // The binding of an answer that creates a resource is of that one.
            let of = match response.status {
                201 => response
                    .http
                    .get_header("Location")
                    .map(|l| resource_path(l)),
                _ => Some(resource),
            };
            if let Some(of) = of {
                bindings.learn(target_key, of, binding);
            }
        }
    }

    /// The binding indication previously learned for the resource of `uri` at this producer.
    fn learned_binding(&self, target_key: &str, uri: &str) -> Option<String> {
        if !self.config.sends_learned_binding {
            return None;
        }
        let bindings = self.bindings.lock().unwrap_or_else(|e| e.into_inner());
        bindings.of(target_key, resource_path(uri))
    }

    /// Whether an SCP on the way made `response`, so that it says nothing of the producer.
    fn is_of_scp(&self, response: &SbiResponse) -> bool {
        self.config.scps.is_some() && crate::scp::made_by_relay(response)
    }

    /// Whether `error` is evidence that the producer is gone. Through an SCP only the SCP
    /// can tell ([`Self::send_through`]): a time-out can be its own.
    fn producer_failed(&self, error: &SbiError) -> bool {
        match error {
            SbiError::ConnectionError(_) | SbiError::TargetNotReached(_) => true,
            SbiError::Timeout | SbiError::HyperError(_) | SbiError::SentButFailed(_) => {
                self.config.scps.is_none()
            }
            _ => false,
        }
    }

    /// The OAuth2 client, and its target NF type, a request to `uri` takes its
    /// token from: this client's own ([`SbiClient::with_oauth2`]), else, for a
    /// client of this NF's NRF ([`SbiClientConfig::nrf_oauth2`]) invoking one of
    /// the two NRF APIs a token is used on (TS 29.510 §6.1.8, §6.2.8), the
    /// process's NRF client `process_nrf` with target NRF (#1667). Read at send
    /// time, as NRF clients are cached and can predate its installation. Never
    /// for the NRF's token or JWKS endpoints, which stay reachable without one.
    fn oauth2_for(
        &self,
        uri: &str,
        process_nrf: Option<Arc<OAuth2Client>>,
    ) -> Option<(Arc<OAuth2Client>, NfType)> {
        match (&self.oauth2, &self.target_nf_type) {
            (Some(oauth2), Some(target)) => Some((oauth2.clone(), *target)),
            _ if self.config.nrf_oauth2 && is_nrf_token_api(uri) => {
                process_nrf.map(|c| (c, NfType::Nrf))
            }
            _ => None,
        }
    }

    /// Stamp the standard outbound headers on `request` exactly once before the
    /// (possibly retried / redirected) send. Mutations are identical, and in the
    /// same order, to the pre-refactor inline code.
    /// Returns `Err` when OAuth2 is configured for this client but a token could
    /// not be obtained (issue #63). See the token block below for why that is not
    /// a warning.
    async fn prepare_request(&self, request: &mut SbiRequest) -> SbiResult<()> {
        // Automatically attach Bearer token if OAuth2 is configured
        // and the request does not already carry an Authorization header
        let oauth2_target =
            self.oauth2_for(&request.header.uri, crate::nrf_tls::nrf_oauth2_client());
        if let Some((oauth2, target_nf_type)) = &oauth2_target {
            // get_header() is case-insensitive: an "authorization" header
            // copied from a hyper (lowercased HTTP/2) message also counts.
            if request.http.get_header("Authorization").is_none() {
                // Derive scope from the request URI service name
                let scope = request_access_scope(request);
                if !scope.is_empty() {
                    match self.bearer(oauth2, *target_nf_type, &scope).await {
                        Ok(auth_value) => {
                            request.http.set_header("Authorization", auth_value);
                        }
                        Err(e) => {
                            // Issue #63: FAIL CLOSED. This used to log a warning
                            // and send the request anyway, so a token endpoint
                            // that was unreachable or misconfigured silently
                            // stripped SBI authentication from every outbound
                            // request -- the posture degraded to unauthenticated
                            // with nothing but a warn-level line to show it, which
                            // is precisely the regression an operator cannot see
                            // (TS 33.501 13.4.1.1).
                            //
                            // Only reachable when OAuth2 IS configured on this
                            // client, i.e. the deployment asked for authenticated
                            // SBI. A client with no OAuth2 configured is untouched,
                            // so this cannot break the default or E2E paths -- it
                            // only stops a deployment that wanted authentication
                            // from silently losing it.
                            // #1867: the URI can be a callback carrying its
                            // notified NF's token (`.../dereg-notify/{token}`),
                            // so it is logged redacted, as on every other path
                            // (#940). The error is redacted too: it is free text.
                            log::error!(
                                "OAuth2 token acquisition failed; refusing to send {} {} \
                                 unauthenticated: {}",
                                request.header.method,
                                crate::log_redact::redact_uri(&request.header.uri),
                                crate::log_redact::redact_uri(&e.to_string())
                            );
                            return Err(SbiError::AuthenticationFailed(format!(
                                "could not obtain an access token for scope '{scope}': {e}"
                            )));
                        }
                    }
                }
            }
        }

        self.stamp_request(request);
        Ok(())
    }

    /// The headers of [`Self::prepare_request`] that need no token.
    pub(crate) fn stamp_request(&self, request: &mut SbiRequest) {
        // ── sbi-03: stamp User-Agent with this NF's identity ─────────────────
        // TS 29.500 Table 5.2.2.2-1: User-Agent should be on every SBI request
        // to identify the requester NF type. Only set when an identity was
        // configured and the caller did not supply their own User-Agent.
        if let (Some(nf_type), Some(nf_id)) = (&self.client_nf_type, &self.client_nf_id) {
            if request
                .http
                .get_header(crate::constants::header::USER_AGENT)
                .is_none()
            {
                request.http.set_header(
                    crate::constants::header::USER_AGENT,
                    format!("{}-{}", nf_type.as_server_token(), nf_id),
                );
            }
        }

        // ── T6.4: propagate correlation / request ID outbound ────────────────
        // If the SbiRequest carries a non-empty correlation_id (set by the
        // server glue when the request arrived from a peer), echo it as
        // `x-request-id` so the downstream NF can correlate log entries.
        // Do not overwrite a caller-supplied `x-request-id`.
        if !request.correlation_id.is_empty() && request.http.get_header("x-request-id").is_none() {
            request
                .http
                .set_header("x-request-id", request.correlation_id.clone());
        }

        // G32/G43: Propagate W3C traceparent header for distributed tracing.
        // One the caller set is left as it is. Otherwise the request belongs to the
        // trace of the work it is sent for (#2932), and to a new one outside of any.
        if request.http.get_header(TRACEPARENT).is_none() {
            let traceparent = Trace::current_or_new().traceparent();
            request.http.set_header(TRACEPARENT, traceparent);
        }
    }

    /// sbi-05 retry wrapper. Only entered when `max_attempts > 1`. Re-runs the
    /// full redirect-following send on a retryable failure (connection error,
    /// timeout, 429/503) until the attempt budget is spent, with backoff
    /// honouring `Retry-After` when present.
    async fn send_with_retry(
        &self,
        request: SbiRequest,
        moved_to: &mut Option<ConnectTarget>,
    ) -> SbiResult<SbiResponse> {
        let max_attempts = self.retry.max_attempts.max(1);
        let mut attempt: u32 = 0;
        loop {
            attempt += 1;
            let last = attempt >= max_attempts;
            match self
                .send_following_redirects(request.clone(), moved_to)
                .await
            {
                Ok(resp) => {
                    if !last && is_retryable_status(resp.status) {
                        if let Some(delay) = self.retry_delay(Some(&resp)) {
                            tokio::time::sleep(delay).await;
                        }
                        continue;
                    }
                    return Ok(resp);
                }
                Err(e) => {
                    if !last && e.is_retryable_for(&request.header.method) {
                        if let Some(delay) = self.retry_delay(None) {
                            tokio::time::sleep(delay).await;
                        }
                        continue;
                    }
                    return Err(e);
                }
            }
        }
    }

    /// Compute the backoff before the next retry: `Retry-After` (delta-seconds)
    /// when honoured and present, otherwise the policy's base backoff. `None`
    /// means "no wait".
    fn retry_delay(&self, response: Option<&SbiResponse>) -> Option<Duration> {
        if self.retry.honor_retry_after {
            if let Some(after) = response
                .and_then(|r| r.http.get_header("Retry-After"))
                .and_then(|v| parse_retry_after(v))
            {
                return Some(after);
            }
        }
        if self.retry.base_backoff.is_zero() {
            None
        } else {
            Some(self.retry.base_backoff)
        }
    }

    /// sbi-04 redirect follower. Stamps the outbound headers once, then sends;
    /// on a 307/308 with a usable `Location` it re-dials the indicated target
    /// (honouring `3gpp-Sbi-Target-apiRoot`), preserving method + body, bounded
    /// by [`MAX_REDIRECTS`]. A normal (non-redirect) response takes a single
    /// `send_once` call against the pooled connection — identical to before.
    ///
    /// #2925: with no [`SbiTargetPolicy`], a redirect to another origin is followed to a
    /// producer that [`crate::redirect::admit`] knows, and later requests about the same
    /// resource go there at once (TS 29.500 §6.5.3.3 step 5).
    async fn send_following_redirects(
        &self,
        mut request: SbiRequest,
        moved_to: &mut Option<ConnectTarget>,
    ) -> SbiResult<SbiResponse> {
        use crate::redirect::{admit, moved_resources};
        self.prepare_request(&mut request).await?;

        // First attempt uses the pooled connection (target = None).
        let mut target: Option<ConnectTarget> = None;
        let mut redirects_left = MAX_REDIRECTS;
        // #2920: one deadline for the wait for a connection, the answer and any
        // redirect that is followed.
        let deadline = self.request_deadline();

        let root = self.config.base_uri();
        let own_rule = self.follow_redirects && self.target_policy.is_none();
        let asked_uri = request.header.uri.clone();
        // The producer the last redirect led to, by this client's own rule.
        let mut led_to: Option<crate::redirect::Producer> = None;
        // The request as it is without what is known of the resource's new place.
        let mut unmoved: Option<SbiRequest> = None;
        // The new place's answer that the resource is not there, while the old one is asked.
        let mut not_there: Option<(SbiResponse, ConnectTarget)> = None;
        if let Some((uri, moved)) = own_rule
            .then(|| moved_resources().find(&root, &request))
            .flatten()
        {
            unmoved = Some(request.clone());
            request.header.uri = uri;
            target = Some(moved.target);
        }
        loop {
            moved_to.clone_from(&target);
            // Boxed with what it calls: the futures of a request are large, and every NF sends
            // its requests deep inside a procedure (#3451).
            let sent = Box::pin(self.send_once(&request, target.as_ref(), deadline));
            let response = match sent.await {
                Ok(response) => response,
                Err(e) => {
                    // The new place is no better than the old one.
                    if own_rule && target.is_some() {
                        moved_resources().forget(&root, &asked_uri);
                    }
                    let may_go = e.may_go_elsewhere(&request.header.method);
                    match unmoved.take().filter(|_| may_go) {
                        Some(original) => {
                            request = original;
                            target = None;
                            continue;
                        }
                        None => {
                            // The old place is out of service: the answer that there is stands.
                            return match not_there.take().filter(|_| may_go) {
                                Some((answer, from)) => {
                                    *moved_to = Some(from);
                                    Ok(answer)
                                }
                                None => Err(e),
                            };
                        }
                    }
                }
            };

            // Not at the place remembered. The resource can be at the old one, as one
            // entry can cover several, and nothing was carried out.
            if matches!(response.status, 404 | 410) {
                if let Some(original) = unmoved.take() {
                    moved_resources().forget(&root, &asked_uri);
                    not_there = target.take().map(|from| (response, from));
                    request = original;
                    continue;
                }
            }

            // sbi-04: follow a 307/308 redirect when a budget remains.
            if self.follow_redirects && matches!(response.status, 307 | 308) {
                match next_redirect(&response)? {
                    Some((new_uri, new_target)) => {
                        // #1915: the request and its Authorization never reach an
                        // origin nobody admitted. A caller's policy decides, or this
                        // client's own rule (#2925); without either the redirect goes
                        // back to the caller unfollowed.
                        let mut producer = None;
                        if own_rule && !self.same_origin(&new_target) {
                            let admitted = tokio::time::timeout_at(
                                deadline,
                                Box::pin(admit(
                                    &crate::context::global_context(),
                                    &request,
                                    &response,
                                    &new_target,
                                    self.target_nf_type,
                                )),
                            )
                            .await
                            .unwrap_or(Err("the search for the producer took too long"));
                            match admitted {
                                Ok(found) => producer = Some(found),
                                Err(reason) => {
                                    log::info!(
                                        "not following a {} redirect to {}: {reason}",
                                        response.status,
                                        new_target.base_uri()
                                    );
                                    return Ok(response);
                                }
                            }
                        }
                        // #1915: the redirect target is checked before anything
                        // is sent there. Refused, it is never dialled, so the
                        // request and its Authorization stay here.
                        if let Err(reason) = self.check_target(&new_target) {
                            log::warn!(
                                "refusing {} redirect to {}: {reason}",
                                response.status,
                                new_target.base_uri()
                            );
                            return Err(SbiError::ClientError(format!(
                                "redirect to {} refused: {reason}",
                                new_target.base_uri()
                            )));
                        }
                        if redirects_left == 0 {
                            return Err(SbiError::ClientError(
                                "redirect loop: exceeded maximum redirects".into(),
                            ));
                        }
                        redirects_left -= 1;
                        // 307/308 preserve the method and body; re-target the
                        // request URI. The absolute Location is authoritative,
                        // so any pre-existing query params are dropped to avoid
                        // double-encoding.
                        request.header.uri = new_uri;
                        request.http.params.clear();
                        target = Some(new_target);
                        led_to = producer;
                        unmoved = None;
                        continue;
                    }
                    // 307/308 without a usable Location: nothing to follow —
                    // hand the response back to the caller verbatim.
                    None => return Ok(response),
                }
            }

            if own_rule && response.status == 201 {
                // What had this ID before is no more, wherever it was.
                let at_root = led_to.is_none() && unmoved.is_none();
                moved_resources().forget_former(&root, &asked_uri, &response, at_root);
            }
            if let (true, Some(target)) = (own_rule, &target) {
                let gone = matches!(response.status, 404 | 410)
                    || ((200..300).contains(&response.status)
                        && crate::redirect::ends_resource(&request));
                match led_to {
                    Some(producer) if !gone => moved_resources().learn(
                        &root,
                        &asked_uri,
                        &request.header.uri,
                        target,
                        producer,
                        &response,
                    ),
                    // Still where it was known to be.
                    None if unmoved.is_some() && !gone => {}
                    _ => moved_resources().forget(&root, &asked_uri),
                }
            }
            return Ok(response);
        }
    }

    /// Perform exactly one request/response round-trip over either the pooled
    /// connection (`target == None`) or a fresh connection to a redirect target
    /// (`target == Some`). Does not mutate `request`.
    async fn send_once(
        &self,
        request: &SbiRequest,
        target: Option<&ConnectTarget>,
        deadline: tokio::time::Instant,
    ) -> SbiResult<SbiResponse> {
        if let Some(scps) = &self.config.scps {
            let origin = target.map_or_else(|| self.config.base_uri(), ConnectTarget::base_uri);
            // Boxed, as below.
            return Box::pin(self.send_through(scps, request, Some(&origin), deadline)).await;
        }
        let (pooled, connection) = match target {
            None => {
                let (slot, connection) = Box::pin(self.get_connection(deadline)).await?;
                (Some((self, slot)), connection)
            }
            Some(t) => (None, self.before(deadline, self.connect_to(t)).await?),
        };
        // Boxed: every request of an NF carries this future, often deep in its own stack.
        Box::pin(self.exchange(request, pooled, connection, deadline)).await
    }

    /// [`Self::send_once`] to the producer at `origin` through an SCP. The next one is
    /// tried when an SCP cannot be connected to. Without an origin the SCP finds the producer.
    ///
    /// What an SCP says of the way to the producer is an error here, as without an SCP, and
    /// not an answer of the producer ([`crate::scp::failure`]).
    pub(crate) async fn send_through(
        &self,
        scps: &crate::scp::Scps,
        request: &SbiRequest,
        origin: Option<&str>,
        deadline: tokio::time::Instant,
    ) -> SbiResult<SbiResponse> {
        let priority = crate::message_priority::stated_priority(&request.http)
            .unwrap_or(crate::message_priority::DEFAULT_PRIORITY);
        let mut why = String::new();
        for hop in scps.in_order(priority, Instant::now())? {
            let relayed = hop.relayed(request, origin);
            let result = match hop.client.get_connection(deadline).await {
                Ok((slot, connection)) => {
                    let over = Some((&hop.client, slot));
                    self.exchange(&relayed, over, connection, deadline).await
                }
                Err(e) => Err(e),
            };
            let mut response = match result {
                Ok(response) => response,
                Err(e @ (SbiError::ConnectionError(_) | SbiError::TlsError(_))) => {
                    log::warn!("the SCP {} cannot be used: {e}", hop.origin);
                    hop.connected(false);
                    why = format!("{}: {e}", hop.origin);
                    continue;
                }
                Err(e) => return Err(e),
            };
            hop.connected(true);
            hop.note_overload(&response, Instant::now());
            let failure = match origin {
                Some(origin) => crate::scp::failure(&response, &hop.origin, origin),
                None => {
                    crate::delegated::note_producer(Some(&response));
                    crate::delegated::failure(&response, &hop.origin)
                }
            };
            if let Some(failure) = failure {
                return Err(failure);
            }
            // The SCP chose another producer: the resource is there (TS 29.500 §5.2.3.2.4).
            // It adds no apiRoot to an absolute `Location`, which says it alone (§6.10.4,
            // §6.10.9.1). That may also be another name of the producer at `origin`, and then
            // is where that one wants the later requests (TS 29.501 §4.6.1.1.1.2).
            let location = || response.http.get_header("Location");
            let named = response
                .http
                .target_apiroot()
                .or_else(|| (response.status == 201).then(location).flatten());
            let other = named.and_then(|root| parse_connect_target(root).ok());
            let known =
                |o: &ConnectTarget| origin.is_some_and(|at| o.base_uri().eq_ignore_ascii_case(at));
            if let Some(other) = other.filter(|o| !known(o)) {
                response.header.authority =
                    Some(crate::uri_encode::uri_authority(&other.host, other.port));
            }
            return Ok(response);
        }
        Err(SbiError::ScpUnreachable(why))
    }

    /// One request and its answer over `connection`, which is of slot `pooled` of the pool
    /// of a client, or of none.
    async fn exchange(
        &self,
        request: &SbiRequest,
        pooled: Option<(&SbiClient, usize)>,
        connection: ConnectionState,
        deadline: tokio::time::Instant,
    ) -> SbiResult<SbiResponse> {
        self.check_peer(&connection)?;
        let mut in_flight = InFlight::on(&connection);
        let result = self
            .send_on(request, pooled, connection, &mut in_flight, deadline)
            .await;
        // #664: a pooled connection whose request timed out, or that failed
        // mid-request, is not trusted again. `is_ready()` stays true for a peer
        // that vanished without a RST (a deleted pod), so without this every
        // later request on the slot waited out the full request timeout until
        // the kernel gave up on the TCP connection, and a hostname-keyed pool
        // (the NRF, an env-var Service name) never re-resolved its target.
        // #2910: `in_flight` does the same when the caller gives up before
        // `request_timeout` and this future is dropped.
        let no_answer = matches!(
            result,
            Err(SbiError::Timeout | SbiError::HyperError(_) | SbiError::SentButFailed(_))
        );
        if !no_answer {
            in_flight.answered();
            return result;
        }
        drop(in_flight);
        if let Some((owner, slot)) = pooled {
            // Only the connection that failed: another request may have redialled.
            let mut pooled = owner.pool[slot].lock().await;
            if pooled.usable().is_none() {
                pooled.connection = None;
            }
        }
        result
    }

    /// The body of [`Self::send_once`] once a connection is chosen.
    async fn send_on(
        &self,
        request: &SbiRequest,
        pooled: Option<(&SbiClient, usize)>,
        mut connection: ConnectionState,
        in_flight: &mut InFlight,
        deadline: tokio::time::Instant,
    ) -> SbiResult<SbiResponse> {
        #[cfg(test)]
        if pooled.is_some() {
            test_hooks::before_pooled_send();
        }

        // Build the URI
        let uri_str = if request.header.uri.starts_with("http") {
            request.header.uri.clone()
        } else {
            format!("{}{}", self.config.base_uri(), request.header.uri)
        };

        // Add query parameters
        let uri_with_params = if request.http.params.is_empty() {
            uri_str
        } else {
            let params: Vec<String> = request
                .http
                .params
                .iter()
                // Issue #101: percent-encode BOTH key and value. Joining them raw
                // meant any structured SBI query factor -- an S-NSSAI list, a
                // GUAMI, a TAI, a PLMN list -- contained `[`, `{`, `"` or `:`,
                // which made the `Uri::parse` below reject the whole URI. The SCP's
                // delegated discovery therefore died with 502 before the request
                // ever left the process (TS 29.500 6.10.3.2).
                //
                // Encoded here, in the one place every SBI query passes through,
                // rather than at each call site -- a caller cannot forget.
                .map(|(k, v)| {
                    format!(
                        "{}={}",
                        crate::uri_encode::encode_query_value(k),
                        crate::uri_encode::encode_query_value(v)
                    )
                })
                .collect();
            format!("{}?{}", uri_str, params.join("&"))
        };

        let uri: Uri = uri_with_params.parse().map_err(|e| {
            SbiError::InvalidUri(format!(
                "{}: {e}",
                crate::log_redact::target_origin(&uri_with_params)
            ))
        })?;

        // Build the HTTP method
        let method = match request.header.method.to_uppercase().as_str() {
            "GET" => Method::GET,
            "POST" => Method::POST,
            "PUT" => Method::PUT,
            "DELETE" => Method::DELETE,
            "PATCH" => Method::PATCH,
            "OPTIONS" => Method::OPTIONS,
            other => return Err(SbiError::InvalidMethod(other.to_string())),
        };

        // Build the request body. Binary N1/N2 parts are encoded as
        // multipart/related with the JSON content as the root part
        // (TS 29.500 §6.1.2.3). `send_once` never mutates `request`, so the
        // multipart Content-Type is computed locally and substituted for any
        // pre-existing Content-Type header below (matching the prior
        // set_header-then-iterate behaviour: exactly one Content-Type on the
        // wire).
        let mut multipart_content_type: Option<String> = None;
        let body_bytes: Bytes = if !request.http.parts.is_empty() {
            let boundary = crate::multipart::generate_boundary();
            multipart_content_type = Some(crate::multipart::content_type_with_boundary(&boundary));
            Bytes::from(crate::multipart::encode(
                request.http.content.as_deref(),
                &request.http.parts,
                &boundary,
            ))
        } else if let Some(binary) = &request.http.binary_content {
            // As in a response: these bytes are the whole body.
            binary.clone()
        } else {
            request
                .http
                .content
                .as_deref()
                .map(|c| Bytes::from(c.to_owned()))
                .unwrap_or_default()
        };
        let body = Full::new(body_bytes);

        // Build the HTTP request
        let mut req_builder = Request::builder().method(method).uri(uri);

        // Add headers. When a multipart body overrides Content-Type, skip any
        // caller-supplied Content-Type and stamp the multipart one once.
        for (key, value) in &request.http.headers {
            if multipart_content_type.is_some() && key.eq_ignore_ascii_case("content-type") {
                continue;
            }
            req_builder = req_builder.header(key.as_str(), value.as_str());
        }
        if let Some(ct) = multipart_content_type {
            req_builder = req_builder.header(crate::constants::header::CONTENT_TYPE, ct);
        }

        let http_request = req_builder
            .body(body)
            .map_err(|e| SbiError::ClientError(e.to_string()))?;

        // Send the request with timeout.
        //
        // A pooled connection can be dead even though it looked ready a moment
        // ago: its driver task runs on the tokio runtime that dialled it, and if
        // that runtime is shutting down (every `#[tokio::test]` owns one; the
        // client cache is process-wide) the driver vanishes between the
        // `is_ready()` check and this send ("dispatch task is gone").
        // `try_send_request` hands the request back when hyper never queued it
        // on the wire, so it is safe to redial and send it once more: no
        // request is ever transmitted twice, which keeps non-idempotent
        // methods (POST/PATCH) correct. A request that was handed to the
        // connection and then failed is NOT retried here — that is the
        // sbi-05 RetryPolicy's call, as before.
        let first =
            tokio::time::timeout_at(deadline, connection.sender.try_send_request(http_request))
                .await
                .map_err(|_| SbiError::Timeout)?;
        let response = match first {
            Ok(response) => response,
            Err(mut err) => match (pooled, (err.error().to_string(), err.take_message())) {
                (Some((owner, slot)), (_, Some(unsent))) => {
                    log::debug!(
                        "pooled SBI connection to {} was dead before the request \
                         was sent; redialling slot {slot} and sending once",
                        owner.config.base_uri()
                    );
                    connection = owner.connection_of_slot(slot, deadline).await?;
                    self.check_peer(&connection)?;
                    *in_flight = InFlight::on(&connection);
                    tokio::time::timeout_at(deadline, connection.sender.send_request(unsent))
                        .await
                        .map_err(|_| SbiError::Timeout)?
                        .map_err(|e| SbiError::HyperError(e.to_string()))?
                }
                (_, (reason, _)) => return Err(SbiError::HyperError(reason)),
            },
        };

        // Convert to SbiResponse. #2910: the body has what is left of the same
        // deadline. Giving up drops the body, which resets the stream, and
        // `send_once` then drops the pooled connection, as for a late answer.
        let mut response = tokio::time::timeout_at(deadline, self.convert_response(response))
            .await
            .map_err(|_| SbiError::Timeout)??;
        response.tls_exporter_secret = connection.exporter_secret;
        Ok(response)
    }

    /// Convert hyper response to SbiResponse
    async fn convert_response(
        &self,
        response: hyper::Response<Incoming>,
    ) -> SbiResult<SbiResponse> {
        let status = response.status().as_u16();

        // Extract headers.
        //
        // #65: repeated field lines are APPENDED, not overwritten. A producer
        // reporting overload for several scopes sends one `3gpp-Sbi-Oci` per
        // scope (TS 29.500 §6.4.3); inserting into the map by name kept only the
        // last, so the abatement below would have acted on one scope and
        // silently ignored the rest. `SbiHttpMessage::get_header_all` splits them
        // back apart.
        let mut http_headers = crate::message::SbiHttpMessage::new();
        for (key, value) in response.headers() {
            if let Ok(v) = value.to_str() {
                http_headers.append_header(key.to_string(), v.to_string());
            }
        }
        let headers = http_headers.headers;

        // Read body, bounded when the caller set `max_response_body`: refused
        // up front on a larger `Content-Length`, and while reading otherwise.
        let body_bytes = match self.config.max_response_body {
            None => response
                .into_body()
                .collect()
                .await
                .map_err(|e| SbiError::InvalidResponse(e.to_string()))?
                .to_bytes(),
            Some(max) => {
                let announced = response
                    .headers()
                    .get(hyper::header::CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.trim().parse::<u64>().ok());
                if announced.is_some_and(|n| n > max as u64) {
                    return Err(SbiError::InvalidResponse(format!(
                        "response body of {} bytes exceeds the {max}-byte limit",
                        announced.unwrap_or(0)
                    )));
                }
                http_body_util::Limited::new(response.into_body(), max)
                    .collect()
                    .await
                    .map_err(|e| {
                        SbiError::InvalidResponse(format!(
                            "response body over the {max}-byte limit or unreadable: {e}"
                        ))
                    })?
                    .to_bytes()
            }
        };

        let mut sbi_response = SbiResponse::with_status(status);
        sbi_response.http.headers = headers;

        // multipart/related responses (N1/N2 binary containers, TS 29.500
        // §6.1.2.3) are decoded into the JSON root + binary parts before any
        // UTF-8 conversion so binary content survives byte-exact.
        if self.config.raw_body && !body_bytes.is_empty() {
            sbi_response.http.content = std::str::from_utf8(&body_bytes).ok().map(str::to_string);
            sbi_response.http.binary_content = Some(body_bytes);
        } else if !body_bytes.is_empty() {
            let multipart_content_type = sbi_response
                .http
                .get_header(crate::constants::header::CONTENT_TYPE)
                .filter(|ct| crate::multipart::is_multipart_related(ct))
                .cloned();
            match multipart_content_type {
                Some(ct) => {
                    let decoded = crate::multipart::decode(&ct, &body_bytes)?;
                    sbi_response.http.content = decoded.json;
                    for part in decoded.parts {
                        sbi_response.http.add_part(part);
                    }
                }
                None => {
                    sbi_response.http.content =
                        Some(String::from_utf8_lossy(&body_bytes).to_string());
                    // nextgsim#468: an `application/octet-stream` body (an ML
                    // model file) is also kept byte-exact; `content` above is
                    // lossy for non-UTF-8 bytes. Nothing else changes.
                    if sbi_response
                        .http
                        .get_header(crate::constants::header::CONTENT_TYPE)
                        .is_some_and(|ct| is_octet_stream(ct))
                    {
                        sbi_response.http.binary_content = Some(body_bytes.clone());
                    }
                }
            }
            if crate::json_limits::body_nests_too_deeply(&sbi_response.http) {
                // A file is left to the caller, which reads its bytes.
                if sbi_response.http.binary_content.is_none() {
                    return Err(SbiError::InvalidResponse(format!(
                        "the JSON body has more than {} levels",
                        crate::json_limits::MAX_JSON_DEPTH
                    )));
                }
                sbi_response.http.content = None;
            }
        }

        Ok(sbi_response)
    }

    /// Send a GET request
    pub async fn get(&self, path: &str) -> SbiResult<SbiResponse> {
        self.send_request(SbiRequest::get(path)).await
    }

    /// Send a POST request with JSON body
    pub async fn post_json<T: serde::Serialize>(
        &self,
        path: &str,
        body: &T,
    ) -> SbiResult<SbiResponse> {
        let request = SbiRequest::post(path).with_json_body(body)?;
        self.send_request(request).await
    }

    /// Send a notification or callback, which names its type (TS 29.500 §6.10.7).
    pub async fn notify_json<T: serde::Serialize>(
        &self,
        callback: Callback,
        path: &str,
        body: &T,
    ) -> SbiResult<SbiResponse> {
        let request = callback.request(path).with_json_body(body)?;
        self.send_request(request).await
    }

    /// Send a PUT request with JSON body
    pub async fn put_json<T: serde::Serialize>(
        &self,
        path: &str,
        body: &T,
    ) -> SbiResult<SbiResponse> {
        let request = SbiRequest::put(path).with_json_body(body)?;
        self.send_request(request).await
    }

    /// Send a DELETE request
    pub async fn delete(&self, path: &str) -> SbiResult<SbiResponse> {
        self.send_request(SbiRequest::delete(path)).await
    }

    /// Send a PATCH request with JSON body
    pub async fn patch_json<T: serde::Serialize>(
        &self,
        path: &str,
        body: &T,
    ) -> SbiResult<SbiResponse> {
        let request = SbiRequest::patch(path).with_json_body(body)?;
        self.send_request(request).await
    }

    /// Close all pooled connections.
    pub async fn close(&self) {
        for slot in self.pool.iter() {
            slot.lock().await.connection = None;
        }
    }
}

/// The path of `uri`, relative or absolute, without the query.
fn resource_path(uri: &str) -> &str {
    let path = match uri.split_once("://") {
        Some((_, rest)) => rest.find('/').map_or("", |n| &rest[n..]),
        None => uri,
    };
    path.split(['?', '#'])
        .next()
        .unwrap_or("")
        .trim_end_matches('/')
}

/// The most resources whose binding one client keeps. The oldest makes room.
const LEARNED_BINDINGS_MAX: usize = 1024;

/// The binding indications of the resources of the producers, by producer and path. Each is
/// "for a particular resource" (TS 29.500 §6.12.1): one of another resource can name an NF
/// that does not have this one.
#[derive(Default)]
struct LearnedBindings {
    by_resource: HashMap<String, (u64, String)>,
    learned: u64,
}

impl LearnedBindings {
    fn learn(&mut self, producer: &str, path: &str, binding: &str) {
        self.learned += 1;
        let key = format!("{producer}{path}");
        self.by_resource
            .insert(key, (self.learned, binding.to_string()));
        if self.by_resource.len() > LEARNED_BINDINGS_MAX {
            let oldest = self.by_resource.iter().min_by_key(|(_, (at, _))| *at);
            if let Some(oldest) = oldest.map(|(key, _)| key.clone()) {
                self.by_resource.remove(&oldest);
            }
        }
    }

    /// The one of `path`, or of the nearest resource that it is under.
    fn of(&self, producer: &str, path: &str) -> Option<String> {
        let mut path = path;
        loop {
            if let Some((_, binding)) = self.by_resource.get(&format!("{producer}{path}")) {
                return Some(binding.clone());
            }
            path = path.rsplit_once('/')?.0;
        }
    }

    fn forget(&mut self, producer: &str, path: &str) {
        self.by_resource.remove(&format!("{producer}{path}"));
    }
}

/// Client callback type for async responses
pub type ClientCallback = Box<dyn Fn(SbiResult<SbiResponse>) + Send + Sync>;

/// Derive the OAuth2 scope from the request URI.
///
/// The scope is the SBI service name (the apiName of the TS 29.501 §4.4
/// URI structure). For example, `/nsmf-pdusession/v1/sm-contexts` yields
/// `nsmf-pdusession`.
/// #1667: whether `uri` invokes Nnrf_NFManagement or Nnrf_NFDiscovery, the NRF
/// APIs an access token is used on (TS 29.510 §6.1.8, §6.2.8).
fn is_nrf_token_api(uri: &str) -> bool {
    matches!(
        derive_scope_from_uri(uri).as_str(),
        "nnrf-nfm" | "nnrf-disc"
    )
}

/// The `error` parameter of a `Bearer` challenge (RFC 6750 §3): `invalid_token`,
/// `insufficient_scope` or `invalid_request`. `None` for another scheme or a
/// challenge with no `error` (#1676).
fn bearer_challenge_error(www_authenticate: &str) -> Option<String> {
    let v = www_authenticate.trim_start();
    let (scheme, params) = v.split_once(char::is_whitespace).unwrap_or((v, ""));
    if !scheme.eq_ignore_ascii_case("Bearer") {
        return None;
    }
    params.split(',').find_map(|p| {
        let (k, val) = p.split_once('=')?;
        k.trim()
            .eq_ignore_ascii_case("error")
            .then(|| val.trim().trim_matches('"').to_string())
    })
}

/// #2023: which producer instance refused a token, as a backoff key.
/// #2031: always in `nfinst=<id>` form (lowercase), whichever header named it,
/// so the same instance is one key.
///
/// - The instance the request named (`3gpp-Sbi-Target-Nf-Id`, else
///   `3gpp-Sbi-Discovery-target-nf-instance-id`) wins: a
///   `3gpp-Sbi-Producer-Id` naming another instance is ignored, so an answer
///   cannot move the backoff off the instance this client addressed.
/// - Else the answer's `3gpp-Sbi-Producer-Id` (TS 29.500 §5.2.3.2.x: its
///   `nfinst` parameter, or a bare NF instance ID).
/// - Else the request's `3gpp-Sbi-Target-apiRoot`, as `apiroot=<uri>`, since
///   it names no instance ID.
/// - Else `""`: this client's one producer (direct communication).
fn refusing_instance(request: &SbiRequest, response: &SbiResponse) -> String {
    use crate::constants::{custom_header, discovery_header};
    let header = |v: Option<&String>| {
        v.map(|v| v.trim().to_ascii_lowercase())
            .filter(|v| !v.is_empty())
    };
    let named = header(request.http.get_header(custom_header::TARGET_NF_ID))
        .or_else(|| {
            header(
                request
                    .http
                    .get_header(discovery_header::TARGET_NF_INSTANCE_ID),
            )
        })
        .and_then(|v| nf_instance_of(&v));
    if let Some(named) = named {
        return format!("nfinst={named}");
    }
    if let Some(producer) = header(response.http.get_header(custom_header::PRODUCER_ID))
        .and_then(|v| nf_instance_of(&v))
    {
        return format!("nfinst={producer}");
    }
    header(request.http.get_header(custom_header::TARGET_APIROOT))
        .map(|root| format!("apiroot={root}"))
        .unwrap_or_default()
}

/// #2031: the NF instance ID a (lowercased) header value names: the `nfinst`
/// parameter of a `3gpp-Sbi-Producer-Id`-style value (`nfinst=<id>; nfset=...`),
/// or the value itself when it carries no parameters.
pub(crate) fn nf_instance_of(value: &str) -> Option<String> {
    let id = if value.contains('=') {
        value.split(';').find_map(|p| {
            let (k, v) = p.split_once('=')?;
            (k.trim() == "nfinst").then(|| v.trim().to_string())
        })?
    } else {
        value.to_string()
    };
    (!id.is_empty()).then_some(id)
}

/// #1811: the scope this client asks the NRF for to send `request`: the
/// service-level scope plus the resource-level scope the operation needs, if
/// any (TS 29.500 §6.7.3; [`crate::resource_scope`]). A producer that enforces
/// a resource scope refuses a token for the service alone.
pub(crate) fn request_access_scope(request: &SbiRequest) -> String {
    crate::resource_scope::access_token_scope(
        &derive_scope_from_uri(&request.header.uri),
        &request.header.method,
        &request.header.uri,
    )
}

fn derive_scope_from_uri(uri: &str) -> String {
    crate::message::UriComponents::parse(uri)
        .api_name
        .unwrap_or_default()
}

/// A TCP connection to `addr`, which is `host:port`. With `https` and a host whose
/// profile gave an IP address, that address is tried first and the name only if it
/// refuses (#2918): the TLS handshake proves who answered.
async fn open_tcp(
    scheme: UriScheme,
    host: &str,
    port: u16,
    addr: &str,
) -> std::io::Result<TcpStream> {
    if scheme == UriScheme::Https {
        if let Some(address) = crate::nf_addressing::noted_address(host, port) {
            let address = crate::uri_encode::uri_authority(&address, port);
            match TcpStream::connect(&address).await {
                Ok(stream) => return Ok(stream),
                Err(e) => log::debug!("{addr} is not at {address}: {e}"),
            }
        }
    }
    TcpStream::connect(addr).await
}

/// Whether a Content-Type names `application/octet-stream` (parameters and
/// case ignored).
fn is_octet_stream(content_type: &str) -> bool {
    content_type
        .split(';')
        .next()
        .is_some_and(|t| t.trim().eq_ignore_ascii_case("application/octet-stream"))
}

/// sbi-04: decide the next hop for a 307/308 response.
///
/// Returns `Some((new_request_uri, connect_target))` when the redirect is
/// followable, or `Ok(None)` when there is no usable `Location` (the caller
/// then hands the 307/308 back verbatim). The new connection target is taken
/// from `3gpp-Sbi-Target-apiRoot` when present (TS 29.500 §6.10.x indirect
/// communication), otherwise from the `Location` authority. The new request URI
/// is the absolute `Location` (307/308 preserve method + body).
fn next_redirect(response: &SbiResponse) -> SbiResult<Option<(String, ConnectTarget)>> {
    let location = match response.http.get_header(crate::constants::header::LOCATION) {
        Some(l) if !l.trim().is_empty() => l.trim().to_string(),
        _ => return Ok(None),
    };
    // A relative Location cannot be re-dialled on its own; require an absolute
    // URI (as SBI mandates for 307/308).
    if !location.starts_with("http://") && !location.starts_with("https://") {
        return Ok(None);
    }
    // `3gpp-Sbi-Target-apiRoot`, when present, selects the producer apiRoot to
    // dial for indirect communication; otherwise dial Location's authority.
    let dial_uri = response
        .http
        .target_apiroot()
        .map(String::as_str)
        .unwrap_or(location.as_str());
    let target = parse_connect_target(dial_uri)?;
    Ok(Some((location, target)))
}

/// Parse an absolute `scheme://host[:port][/...]` URI into a dial target.
/// Defaults the port to 80 (`http`) / 443 (`https`) when absent.
///
/// #1915 review: the authority is normalised before any policy sees it, so a
/// string-compare allow-list cannot be fooled. Userinfo (`a@b`) is refused; the
/// authority ends at the first `/`, `?` or `#`; an IPv6 literal is unbracketed
/// (`[::1]` with no port takes the default); and the host goes through
/// [`canonical_host`], so `127.1`, `0x7f.1` and `2130706433` all become
/// `127.0.0.1`.
pub(crate) fn parse_connect_target(uri: &str) -> SbiResult<ConnectTarget> {
    // #2576: the origin only; a redirect to a callback carries its token.
    let invalid = |why: &str| {
        let origin = crate::log_redact::target_origin(uri);
        SbiError::InvalidUri(format!("redirect target {why}: {origin}"))
    };
    let (scheme, rest) = if let Some(r) = uri.strip_prefix("https://") {
        (UriScheme::Https, r)
    } else if let Some(r) = uri.strip_prefix("http://") {
        (UriScheme::Http, r)
    } else {
        return Err(invalid("is not an absolute URI"));
    };
    let default_port = match scheme {
        UriScheme::Https => 443,
        _ => 80,
    };
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    if authority.contains('@') {
        return Err(invalid("carries userinfo"));
    }
    let parse_port = |p: &str| p.parse::<u16>().map_err(|_| invalid("has an invalid port"));
    let (host, port) = if let Some(inner) = authority.strip_prefix('[') {
        let (v6, after) = inner
            .split_once(']')
            .ok_or_else(|| invalid("has an unterminated IPv6 literal"))?;
        let v6: std::net::Ipv6Addr = v6
            .parse()
            .map_err(|_| invalid("has an invalid IPv6 literal"))?;
        let port = match after {
            "" => default_port,
            p => parse_port(
                p.strip_prefix(':')
                    .ok_or_else(|| invalid("has an invalid port"))?,
            )?,
        };
        (canonical_v6(v6), port)
    } else {
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), parse_port(p)?),
            None => (authority.to_string(), default_port),
        };
        // #1932: an IPv6 literal in an authority is bracketed (RFC 3986
        // §3.2.2). Unbracketed, `fd00::1:8080` would split into host `fd00::1`
        // and port 8080 -- or `fd00::1` alone into host `fd00:` -- so a colon
        // left in the host is refused, never guessed at.
        if host.is_empty() || host.contains(':') {
            return Err(invalid(
                "has no usable host (an IPv6 literal must be bracketed)",
            ));
        }
        (canonical_host(&host), port)
    };
    Ok(ConnectTarget { scheme, host, port })
}

/// A host as policies compare it (#1915): lowercase, no trailing root dot, no
/// IPv6 brackets, and an IPv4 literal in any inet_aton form (`127.1`,
/// `0x7f.1`, `017700000001`, `2130706433`) rewritten dotted-quad, because the
/// resolver dials all of those as the same address. #1932: so is an
/// IPv4-mapped IPv6 address (`::ffff:127.0.0.1`, RFC 4291 §2.5.5.2), which is
/// unmapped to its IPv4 address.
pub(crate) fn canonical_host(host: &str) -> String {
    let host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if let Ok(v6) = host.parse::<std::net::Ipv6Addr>() {
        return canonical_v6(v6);
    }
    match inet_aton(&host) {
        Some(v4) => v4.to_string(),
        None => host,
    }
}

/// An IPv6 address as policies compare it (#1932): an IPv4-mapped address
/// (`::ffff:a.b.c.d`) is its IPv4 address, since a dual-stack socket dials it as
/// that; any other address in its canonical RFC 5952 text. `to_ipv4_mapped`,
/// not `to_ipv4`: the latter also reads IPv4-compatible addresses, so `::1`
/// (loopback) would become `0.0.0.1`.
fn canonical_v6(v6: std::net::Ipv6Addr) -> String {
    match v6.to_ipv4_mapped() {
        Some(v4) => v4.to_string(),
        None => v6.to_string(),
    }
}

/// inet_aton(3): one to four parts, each decimal, `0x` hex or leading-`0`
/// octal, the last part filling the remaining bytes. `None` for anything that
/// is not such a literal (a DNS name).
fn inet_aton(s: &str) -> Option<std::net::Ipv4Addr> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let num = |p: &str| -> Option<u64> {
        if p.is_empty() {
            return None;
        }
        if let Some(h) = p.strip_prefix("0x").or_else(|| p.strip_prefix("0X")) {
            return if h.is_empty() {
                Some(0)
            } else {
                u64::from_str_radix(h, 16).ok()
            };
        }
        if p.len() > 1 && p.starts_with('0') {
            return u64::from_str_radix(&p[1..], 8).ok();
        }
        p.parse::<u64>().ok()
    };
    let vals: Vec<u64> = parts.iter().map(|p| num(p)).collect::<Option<_>>()?;
    let (last, head) = vals.split_last()?;
    if head.iter().any(|v| *v > 255) {
        return None;
    }
    let rest_bits = 8 * (4 - head.len() as u32);
    if rest_bits < 64 && *last >= 1u64 << rest_bits {
        return None;
    }
    let mut ip: u64 = 0;
    for (i, v) in head.iter().enumerate() {
        ip |= v << (24 - 8 * i as u32);
    }
    ip |= last;
    Some(std::net::Ipv4Addr::from(ip as u32))
}

/// sbi-05: which response status codes are retryable. Mirrors the HTTP arms of
/// [`SbiError::is_retryable`] — only 429 (Too Many Requests) and 503 (Service
/// Unavailable), the codes TS 29.500 §6.5 marks for retransmission.
fn is_retryable_status(status: u16) -> bool {
    matches!(status, 429 | 503)
}

/// sbi-05: parse a `Retry-After` value (RFC 9110 §10.2.3) into a `Duration`.
/// Supports the delta-seconds form (a non-negative integer). The HTTP-date form
/// is not parsed (no date dependency in this lib) and yields `None`, so the
/// caller falls back to its base backoff.
fn parse_retry_after(value: &str) -> Option<Duration> {
    value.trim().parse::<u64>().ok().map(Duration::from_secs)
}

/// Test-only seam between picking a pooled connection and sending on it, so a
/// test can kill the connection's driver runtime inside that window
/// deterministically instead of racing a runtime shutdown.
#[cfg(test)]
pub(crate) mod test_hooks {
    use std::cell::RefCell;

    thread_local! {
        static BEFORE_POOLED_SEND: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
    }

    /// Run `hook` once, on this thread, right before the next pooled send.
    pub(crate) fn set_before_pooled_send(hook: impl FnOnce() + 'static) {
        BEFORE_POOLED_SEND.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
    }

    pub(crate) fn before_pooled_send() {
        if let Some(hook) = BEFORE_POOLED_SEND.with(|h| h.borrow_mut().take()) {
            hook();
        }
    }
}

#[cfg(test)]
mod tests {

    /// #3451: what sends a request does not have the whole exchange on its stack.
    #[test]
    fn the_future_of_a_request_is_small_3451() {
        let client = SbiClient::with_host_port("127.0.0.1", 1);
        let get = || SbiRequest::get("/nnrf-nfm/v1/nf-instances");
        let mut moved_to = None;
        let sent = client.send_following_redirects(get(), &mut moved_to);
        assert!(std::mem::size_of_val(&sent) < 6_000);
        drop(sent);
        let sent = client.send_with_overload_reaction(get());
        assert!(std::mem::size_of_val(&sent) < 9_000);
        let sent = client.send_request(get());
        assert!(std::mem::size_of_val(&sent) < 7_000);
    }

    /// #2910: `request_timeout` covers the body too. A peer that sends the
    /// headers and then nothing, or half a body, gives `Timeout` in time, with and
    /// without a size limit, and the pooled connection is not used again.
    #[tokio::test]
    async fn a_stalled_response_body_times_out() {
        for sent in [&b""[..], &b"{\"a\":"[..]] {
            for limit in [None, Some(1024)] {
                let (addr, seen) = crate::test_support::stalling_peer(200, sent).await;
                let mut config = SbiClientConfig::new("127.0.0.1", addr.port())
                    .with_request_timeout(Duration::from_millis(300))
                    .with_pool_size(1);
                config.max_response_body = limit;
                let client = SbiClient::new(config);
                let answer =
                    tokio::time::timeout(Duration::from_secs(20), client.get("/nx-test/v1/x"))
                        .await
                        .expect("the request ends by itself");
                assert!(matches!(answer, Err(SbiError::Timeout)), "{answer:?}");
                assert_eq!(seen.load(Ordering::SeqCst), 1, "sent once");
                assert!(
                    client.pool[0].lock().await.connection.is_none(),
                    "connection dropped"
                );
            }
        }
    }

    /// #2910: a caller that gives up before `request_timeout` drops the request.
    /// The connection got no answer all the same, so the next request opens
    /// another one, also while the pool slot is locked at that moment.
    #[tokio::test]
    async fn a_request_its_caller_gave_up_on_does_not_keep_the_connection() {
        let (addr, connections) = crate::test_support::first_connection_silent().await;
        let client =
            SbiClient::new(SbiClientConfig::new("127.0.0.1", addr.port()).with_pool_size(1));
        {
            let request = client.get("/nx-test/v1/x");
            tokio::pin!(request);
            tokio::time::timeout(Duration::from_millis(300), &mut request)
                .await
                .expect_err("the first connection never answers");
            assert_eq!(connections.load(Ordering::SeqCst), 1, "premise: connected");
            let _locked = client.pool[0].try_lock().expect("premise: not locked");
            // Dropped here, before the lock.
        }
        let answer = tokio::time::timeout(Duration::from_secs(10), client.get("/nx-test/v1/x"))
            .await
            .expect("not on the silent connection")
            .expect("answered");
        assert_eq!(answer.status, 204);
        assert_eq!(connections.load(Ordering::SeqCst), 2);

        // A connection that answers is kept.
        client.get("/nx-test/v1/x").await.expect("answered");
        assert_eq!(connections.load(Ordering::SeqCst), 2);
    }

    /// A peer that accepts TCP connections and never answers a TLS handshake, as one
    /// that drops SYNs looks to `connect_timeout`; and how many it accepted.
    async fn silent_tls_peer() -> (u16, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("address").port();
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = accepted.clone();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                held.push(stream);
            }
        });
        (port, accepted)
    }

    fn silent_tls_config(port: u16) -> SbiClientConfig {
        let mut config = SbiClientConfig::new("127.0.0.1", port).with_https();
        config.insecure_skip_verify = true;
        config
    }

    /// #2920: many requests at once to a peer that does not answer all fail when the
    /// attempt they wait for fails, not one connect time-out after the other.
    #[tokio::test]
    async fn requests_that_wait_for_one_attempt_fail_with_it_2920() {
        let (port, accepted) = silent_tls_peer().await;
        let client = Arc::new(SbiClient::new(
            silent_tls_config(port).with_connect_timeout(Duration::from_secs(1)),
        ));
        let started = Instant::now();
        let requests: Vec<_> = (0..100)
            .map(|_| {
                let client = client.clone();
                tokio::spawn(async move { client.get("/nx-test/v1/x").await })
            })
            .collect();
        for request in requests {
            let answer = request.await.expect("no panic");
            assert!(
                matches!(answer, Err(SbiError::ConnectionError(_))),
                "{answer:?}"
            );
        }
        let took = started.elapsed();
        assert!(took < Duration::from_millis(1900), "took {took:?}");
        assert_eq!(accepted.load(Ordering::SeqCst), DEFAULT_POOL_SIZE);

        // One that comes later makes its own attempt.
        client.get("/nx-test/v1/x").await.expect_err("still silent");
        assert_eq!(accepted.load(Ordering::SeqCst), DEFAULT_POOL_SIZE + 1);
    }

    /// #2920: a peer that is back is used by the next request.
    #[tokio::test]
    async fn a_peer_that_is_back_is_used_at_once_2920() {
        let down = crate::test_support::down_port();
        let addr = down.addr();
        let config = SbiClientConfig::new("127.0.0.1", addr.port()).with_pool_size(1);
        let client = SbiClient::new(config);
        let answer = client.get("/nx-test/v1/x").await;
        assert!(
            matches!(answer, Err(SbiError::ConnectionError(_))),
            "{answer:?}"
        );
        let server = crate::server::SbiServer::on_listener(
            crate::server::SbiServerConfig::new(addr),
            down.listen(),
        );
        server
            .start(|_req: SbiRequest| async { SbiResponse::with_status(204) })
            .await
            .expect("the port was held");
        assert_eq!(client.get("/nx-test/v1/x").await.expect("back").status, 204);
        server.stop().await.expect("stop");
    }

    /// #2920: `request_timeout` covers the wait for a connection. The request was
    /// never sent, so the error is a connection error, which may be sent elsewhere.
    #[tokio::test]
    async fn the_request_timeout_covers_the_connection_2920() {
        let (port, _) = silent_tls_peer().await;
        let client = SbiClient::new(
            silent_tls_config(port)
                .with_connect_timeout(Duration::from_secs(30))
                .with_request_timeout(Duration::from_millis(300)),
        );
        let answer = tokio::time::timeout(Duration::from_secs(10), client.get("/nx-test/v1/x"))
            .await
            .expect("the request ends by itself");
        assert!(
            matches!(answer, Err(SbiError::ConnectionError(_))),
            "{answer:?}"
        );
    }

    /// #2920: a redirect that is followed has what is left of the same time.
    #[tokio::test]
    async fn a_followed_redirect_shares_the_deadline_2920() {
        let served = Arc::new(AtomicUsize::new(0));
        let moved_to = Arc::new(std::sync::OnceLock::new());
        let (count, location) = (served.clone(), moved_to.clone());
        let (server, addr) =
            crate::test_support::sbi_server_on_free_port(move |req: SbiRequest| {
                count.fetch_add(1, Ordering::SeqCst);
                let location = location.get().cloned().unwrap_or_default();
                async move {
                    tokio::time::sleep(Duration::from_millis(600)).await;
                    if req.header.uri.contains("moved") {
                        return SbiResponse::with_status(204);
                    }
                    SbiResponse::with_status(307).with_header("Location", location)
                }
            })
            .await;
        moved_to
            .set(format!("http://127.0.0.1:{}/nx-test/v1/moved", addr.port()))
            .expect("set once");
        let get = |millis| async move {
            SbiClient::new(
                SbiClientConfig::new("127.0.0.1", addr.port())
                    .with_request_timeout(Duration::from_millis(millis)),
            )
            .get("/nx-test/v1/x")
            .await
        };
        let answer = get(1000).await;
        assert!(matches!(answer, Err(SbiError::Timeout)), "{answer:?}");
        assert_eq!(
            served.load(Ordering::SeqCst),
            2,
            "the redirect was followed"
        );
        assert_eq!(get(10_000).await.expect("in time").status, 204);
        server.stop().await.expect("stop");
    }

    /// #2910: a late failure on a replaced connection leaves the new one alone.
    #[tokio::test]
    async fn a_failure_on_an_old_connection_keeps_the_new_one() {
        let (addr, connections) = crate::test_support::first_connection_silent().await;
        let client = SbiClient::new(
            SbiClientConfig::new("127.0.0.1", addr.port())
                .with_pool_size(1)
                .with_request_timeout(Duration::from_secs(1)),
        );
        let (late, _) = tokio::join!(client.get("/nx-test/v1/x"), async {
            // On the same connection, given up early; the next one is on a new one.
            tokio::time::sleep(Duration::from_millis(200)).await;
            let _ =
                tokio::time::timeout(Duration::from_millis(100), client.get("/nx-test/v1/x")).await;
            client.get("/nx-test/v1/x").await.expect("answered");
        });
        assert!(matches!(late, Err(SbiError::Timeout)), "{late:?}");
        client.get("/nx-test/v1/x").await.expect("answered");
        assert_eq!(connections.load(Ordering::SeqCst), 2, "still the new one");
    }

    /// nextgsim#468: `max_response_body` refuses a body over the cap and
    /// accepts one at it; the default stays unlimited.
    #[tokio::test]
    async fn max_response_body_caps_the_body() {
        let (server, addr) =
            crate::test_support::sbi_server_on_free_port(|_req: SbiRequest| async move {
                let mut r = SbiResponse::with_status(200);
                r.http
                    .set_header("Content-Type", "application/octet-stream");
                r.http.binary_content = Some(vec![7u8; 4096].into());
                r
            })
            .await;
        let capped = |max| {
            SbiClient::new(
                SbiClientConfig::new("127.0.0.1", addr.port()).with_max_response_body(max),
            )
        };
        let err = capped(4095)
            .get("/nx-test/v1/big")
            .await
            .expect_err("a 4096-byte body over a 4095-byte cap");
        assert!(
            matches!(&err, SbiError::InvalidResponse(m) if m.contains("4095-byte limit")),
            "{err:?}"
        );
        let ok = capped(4096)
            .get("/nx-test/v1/big")
            .await
            .expect("at the cap");
        assert_eq!(ok.http.binary_content.map(|b| b.len()), Some(4096));
        let unlimited = SbiClient::new(SbiClientConfig::new("127.0.0.1", addr.port()));
        assert_eq!(unlimited.config().max_response_body, None);
        assert!(unlimited.get("/nx-test/v1/big").await.is_ok());
        server.stop().await.expect("stop");
    }

    /// #2926: a relay in front of `to`. `silent` makes the connections that are
    /// open vanish: they stay open and carry nothing more. Counts connections.
    async fn relay(to: std::net::SocketAddr) -> (u16, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (opened, silent) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (count, up_to) = (opened.clone(), silent.clone());
        tokio::spawn(async move {
            while let Ok((mut near, _)) = listener.accept().await {
                let number = count.fetch_add(1, Ordering::SeqCst) + 1;
                let up_to = up_to.clone();
                tokio::spawn(async move {
                    let mut far = TcpStream::connect(to).await.unwrap();
                    let vanished = async {
                        while up_to.load(Ordering::SeqCst) < number {
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                    };
                    tokio::select! {
                        _ = tokio::io::copy_bidirectional(&mut near, &mut far) => {}
                        () = vanished => std::future::pending().await,
                    }
                });
            }
        });
        (port, opened, silent)
    }

    /// #2926: an idle connection whose peer vanished leaves the pool before the
    /// next request, which uses a new one. One with a peer that answers stays.
    #[tokio::test]
    async fn an_idle_connection_is_tested_and_a_dead_one_is_dropped_2926() {
        let (_server, addr) =
            crate::test_support::sbi_server_on_free_port(|_req: SbiRequest| async {
                SbiResponse::with_status(204)
            })
            .await;
        let (port, opened, silent) = relay(addr).await;
        let mut config = SbiClientConfig::new("127.0.0.1", port).with_pool_size(1);
        config.ping_interval = Duration::from_millis(50);
        config.ping_timeout = Duration::from_secs(2);
        let client = SbiClient::new(config);
        assert_eq!(client.get("/nx-test/v1/a").await.unwrap().status, 204);
        // Many PINGs that are answered.
        tokio::time::sleep(Duration::from_millis(800)).await;
        assert_eq!(client.get("/nx-test/v1/b").await.unwrap().status, 204);
        assert_eq!(opened.load(Ordering::SeqCst), 1);

        silent.store(1, Ordering::SeqCst);
        let usable = || async { client.pool[0].lock().await.usable().is_some() };
        for _ in 0..500 {
            if !usable().await {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(!usable().await, "the dead connection is still in the pool");
        assert_eq!(client.get("/nx-test/v1/c").await.unwrap().status, 204);
        assert_eq!(opened.load(Ordering::SeqCst), 2);
    }

    /// TS 29.500 §5.2.6: "A PING frame shall not be sent more often than every
    /// 60 s on each path."
    #[test]
    fn a_ping_is_not_sent_more_often_than_every_minute_2926() {
        let set = |secs| {
            let config = SbiClientConfig::new("127.0.0.1", 1)
                .with_ping(Duration::from_secs(secs), Duration::from_secs(3));
            (
                config.ping_interval.as_secs(),
                config.ping_timeout.as_secs(),
            )
        };
        assert_eq!(set(0), (60, 3));
        assert_eq!(set(59), (60, 3));
        assert_eq!(set(61), (61, 3));
        assert!(SbiClientConfig::default().ping_interval >= Duration::from_secs(60));
    }

    /// #2933: the clients that NFs build with `sbi_peer_client_config`.
    #[tokio::test]
    async fn a_peer_answer_is_bounded_without_further_settings_2933() {
        use crate::context::PEER_MAX_RESPONSE_BODY as LIMIT;
        let (_server, addr) =
            crate::test_support::sbi_server_on_free_port(|req: SbiRequest| async move {
                let size = LIMIT + usize::from(req.header.uri.ends_with("/over"));
                let mut answer = SbiResponse::with_status(200);
                answer.http.content = Some("x".repeat(size));
                answer
            })
            .await;
        let config = || {
            let dev = crate::security::SbiProfile::Dev;
            crate::security::sbi_client_config_for_profile("127.0.0.1", addr.port(), dev)
        };
        let client = SbiClient::new(config());
        let most = client.get("/nx-test/v1/most").await.unwrap();
        assert_eq!(most.http.content.map(|c| c.len()), Some(LIMIT));
        let err = client.get("/nx-test/v1/over").await.unwrap_err();
        assert!(matches!(err, SbiError::InvalidResponse(_)), "{err:?}");
        let larger = SbiClient::new(config().with_max_response_body(LIMIT + 1));
        let over = larger.get("/nx-test/v1/over").await.unwrap();
        assert_eq!(over.http.content.map(|c| c.len()), Some(LIMIT + 1));
        // The production profile has the same limit.
        let production = crate::security::SbiProfile::Production;
        let config = crate::security::sbi_client_config_for_profile("peer", 443, production);
        assert_eq!(config.max_response_body, Some(LIMIT));
    }

    /// A body streamed in chunks with no size hint, so hyper sends no
    /// `Content-Length` and only the streamed cap can stop it.
    struct Chunked(std::collections::VecDeque<bytes::Bytes>);

    impl hyper::body::Body for Chunked {
        type Data = bytes::Bytes;
        type Error = std::convert::Infallible;
        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
            std::task::Poll::Ready(self.0.pop_front().map(|b| Ok(hyper::body::Frame::data(b))))
        }
    }

    /// nextgsim#468 review: with no `Content-Length`, the cap is enforced
    /// while reading (`http_body_util::Limited`), not only by the pre-check.
    #[tokio::test]
    async fn max_response_body_caps_a_streamed_body_without_content_length() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let io = hyper_util::rt::TokioIo::new(stream);
                    let svc = hyper::service::service_fn(|_req: hyper::Request<Incoming>| async {
                        let chunks = (0..8)
                            .map(|_| bytes::Bytes::from(vec![9u8; 1024]))
                            .collect();
                        let mut resp = hyper::Response::new(Chunked(chunks));
                        resp.headers_mut().insert(
                            hyper::header::CONTENT_TYPE,
                            "application/octet-stream".parse().unwrap(),
                        );
                        Ok::<_, std::convert::Infallible>(resp)
                    });
                    let _ = hyper::server::conn::http2::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection(io, svc)
                    .await;
                });
            }
        });
        let client = |max| {
            SbiClient::new(
                SbiClientConfig::new("127.0.0.1", addr.port()).with_max_response_body(max),
            )
        };
        let ok = client(8192)
            .get("/nx-test/v1/stream")
            .await
            .expect("at the cap");
        assert!(
            ok.http.get_header("content-length").is_none(),
            "premise: the body is streamed with no Content-Length"
        );
        assert_eq!(ok.http.binary_content.map(|b| b.len()), Some(8192));
        let err = client(8191)
            .get("/nx-test/v1/stream")
            .await
            .expect_err("8192 streamed bytes over an 8191-byte cap");
        assert!(
            matches!(&err, SbiError::InvalidResponse(m) if m.contains("over the 8191-byte limit")),
            "{err:?}"
        );
    }

    /// nextgsim#468: an `application/octet-stream` body reaches the caller
    /// byte-exact in `binary_content` (an ML model file is not UTF-8), and a
    /// JSON body is decoded exactly as before, with no `binary_content`.
    #[tokio::test]
    async fn an_octet_stream_body_is_kept_byte_exact() {
        const BYTES: &[u8] = &[0x08, 0xff, 0x00, 0x80, 0xc3, 0x28, 0xfe];
        let (server, addr) =
            crate::test_support::sbi_server_on_free_port(|req: SbiRequest| async move {
                if req.header.uri.ends_with("/bin") {
                    let mut r = SbiResponse::with_status(200);
                    r.http
                        .set_header("Content-Type", "Application/Octet-Stream; x=1");
                    r.http.binary_content = Some(BYTES.to_vec().into());
                    r
                } else {
                    SbiResponse::with_status(200)
                        .with_json_body(&serde_json::json!({"a": 1}))
                        .unwrap()
                }
            })
            .await;
        let client = SbiClient::new(SbiClientConfig::new("127.0.0.1", addr.port()));
        let bin = client.get("/nx-test/v1/bin").await.expect("bin");
        assert_eq!(bin.http.binary_content.as_deref(), Some(BYTES));
        let json = client.get("/nx-test/v1/json").await.expect("json");
        assert!(json.http.binary_content.is_none());
        assert_eq!(json.http.content.as_deref(), Some(r#"{"a":1}"#));
        assert!(is_octet_stream("application/octet-stream"));
        assert!(!is_octet_stream("application/json"));
        server.stop().await.expect("stop");
    }

    use super::*;

    /// Requests that need the same search at the NRF (#3896).
    mod search;

    /// #435, through the real send path: a request to a dead endpoint evicts the
    /// cached profile naming it from the GLOBAL discovery cache (the one every
    /// daemon's resolver reads), so the next lookup re-discovers. A request that
    /// gets an error STATUS from a live peer must evict nothing.
    ///
    /// Uses `LMF` and literal IDs no other test in this crate caches; the global
    /// cache is otherwise untouched by this crate's tests.
    #[tokio::test]
    async fn a_transport_failure_evicts_the_cached_profile_but_an_error_status_does_not() {
        use crate::context::{global_context, NfInstance, NfService};
        use crate::types::{NfType, SbiServiceType};

        fn cached(id: &str, port: u16) -> NfInstance {
            let mut inst = NfInstance::new(id, NfType::Lmf);
            inst.ipv4_addresses = vec!["127.0.0.1".to_string()];
            let mut svc = NfService::new("nlmf-loc", SbiServiceType::NlmfLoc);
            svc.port = port;
            inst.services = vec![svc];
            inst
        }
        let ctx = global_context();
        let ttl = Duration::from_secs(3600);

        // A dead endpoint: a port held bound but not listening, so it refuses for the
        // whole test (#1316). Reserving and releasing it let the live server below (or
        // a sibling test) be handed the same port by `bind(:0)`.
        let dead = crate::test_support::down_port();
        let dead_port = dead.port();
        // A live peer that answers 503: an error STATUS, not a transport failure.
        let (server, live) =
            crate::test_support::sbi_server_on_free_port(|_req: SbiRequest| async {
                SbiResponse::with_status(503)
            })
            .await;

        let _guard = crate::context::GLOBAL_FAILOVER_TEST_LOCK.lock().await;
        let dead_id = "lmf-0435-dead";
        let live_id = "lmf-0435-live";
        // Only the dead profile is cached while the dead request runs: with a
        // live alternative cached too, #664's failover would (correctly) resend
        // the request there, and this test is about the eviction alone.
        ctx.add_nf_instance_with_validity(cached(dead_id, dead_port), ttl)
            .await;

        let to_dead = SbiClient::new(
            SbiClientConfig::new("127.0.0.1", dead_port)
                .with_connect_timeout(Duration::from_millis(500)),
        );
        let err = to_dead
            .send_request(SbiRequest::get("/nlmf-loc/v1/x"))
            .await
            .expect_err("nothing listens on the dead port");
        assert!(
            matches!(err, SbiError::ConnectionError(_) | SbiError::Timeout),
            "premise: a transport failure, got {err:?}"
        );
        assert!(
            ctx.get_nf_instance(dead_id).await.is_none(),
            "a transport failure must evict the profile naming that endpoint (#435)"
        );
        ctx.add_nf_instance_with_validity(cached(live_id, live.port()), ttl)
            .await;

        let to_live = SbiClient::with_host_port("127.0.0.1", live.port());
        let resp = to_live
            .send_request(SbiRequest::get("/nlmf-loc/v1/x"))
            .await
            .expect("the live peer answers");
        assert_eq!(
            resp.status, 503,
            "premise: an error status from a live peer"
        );
        assert!(
            ctx.get_nf_instance(live_id).await.is_some(),
            "a peer that answered, even with 503, keeps its cached profile"
        );

        ctx.remove_nf_instance(live_id).await;
        ctx.remove_nf_instance(dead_id).await;
        server.stop().await.expect("stop");
    }

    /// A cached SMF-like profile at `127.0.0.1:port` serving `nsmf-pdusession`.
    fn smf_profile(id: &str, port: u16) -> crate::context::NfInstance {
        use crate::context::{NfInstance, NfService};
        use crate::types::{NfType, SbiServiceType};
        let mut inst = NfInstance::new(id, NfType::Smf);
        inst.ipv4_addresses = vec!["127.0.0.1".to_string()];
        let mut svc = NfService::new("nsmf-pdusession", SbiServiceType::NsmfPdusession);
        svc.ip_addresses = vec!["127.0.0.1".to_string()];
        svc.port = port;
        inst.services = vec![svc];
        inst
    }

    /// A port nothing listens on, held for as long as the caller keeps the value
    /// (#1316). It used to be reserved and released, so a `bind(:0)` elsewhere could be
    /// handed it and the "dead" peer answered.
    fn dead_port() -> crate::test_support::DownPort {
        crate::test_support::down_port()
    }

    /// #664: the peer restarted at a NEW address. The consumer still holds the
    /// old profile, and the NRF still lists it (its heartbeat has not expired)
    /// next to the new one. The SAME request must reach the new peer: the dead
    /// endpoint refuses the connection (provably undelivered), the profile is
    /// evicted and held down, re-discovery runs, and the request is resent once
    /// to the instance that did not just fail.
    ///
    /// Before #664 the request failed (the AMF rejected the PDU session with
    /// #26), and the merge-only re-discovery could hand the dead IP back.
    #[tokio::test]
    async fn a_peer_restarted_at_a_new_address_gets_the_same_request() {
        use crate::context::global_context;
        use crate::types::{NfType, SbiServiceType};
        let _guard = crate::context::GLOBAL_FAILOVER_TEST_LOCK.lock().await;
        let ctx = global_context();
        let ttl = Duration::from_secs(3600);

        let old = dead_port();
        let old_port = old.port();
        let hits = Arc::new(AtomicUsize::new(0));
        let new_peer = serve_fixed(201, vec![], "{}", hits.clone()).await;
        let (old_id, new_id) = ("smf-0664-old", "smf-0664-new");
        ctx.replace_nf_instances(NfType::Smf, vec![smf_profile(old_id, old_port)], ttl)
            .await;

        // The stand-in NRF: lists the dead profile AND its replacement.
        let rediscoveries = Arc::new(AtomicUsize::new(0));
        let seen = rediscoveries.clone();
        let new_port = new_peer.port();
        ctx.set_rediscovery_hook(Arc::new(move |nf_type, service| {
            let seen = seen.clone();
            Box::pin(async move {
                assert_eq!(nf_type, NfType::Smf);
                assert_eq!(service, "nsmf-pdusession");
                seen.fetch_add(1, Ordering::SeqCst);
                global_context()
                    .replace_nf_instances(
                        NfType::Smf,
                        vec![smf_profile(old_id, old_port), smf_profile(new_id, new_port)],
                        Duration::from_secs(3600),
                    )
                    .await;
                true
            })
        }));

        let client = SbiClient::new(
            SbiClientConfig::new("127.0.0.1", old_port)
                .with_connect_timeout(Duration::from_millis(500)),
        );
        let resp = client
            .send_request(
                SbiRequest::post("/nsmf-pdusession/v1/sm-contexts")
                    .with_body("{}".to_string(), "application/json"),
            )
            .await
            .expect("the request must be resent to the restarted peer");
        assert_eq!(resp.status, 201);
        assert_eq!(
            resp.header.authority.as_deref(),
            Some(format!("127.0.0.1:{new_port}").as_str()),
            "#669: the response names the peer that answered the resend"
        );
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "the new peer served it, once"
        );
        assert_eq!(
            rediscoveries.load(Ordering::SeqCst),
            1,
            "re-discovered once"
        );

        // The NRF still lists the dead profile; selection must not pick it.
        let first = ctx
            .find_nf_instances_by_service(SbiServiceType::NsmfPdusession)
            .await
            .into_iter()
            .next()
            .expect("cached SMF");
        assert_eq!(
            first.id, new_id,
            "a held-down endpoint sorts after the one that answered"
        );

        ctx.replace_nf_instances(NfType::Smf, vec![], ttl).await;
        ctx.clear_endpoint_failure("127.0.0.1", old_port);
        ctx.set_rediscovery_hook(Arc::new(|_, _| Box::pin(async { true })));
    }

    /// #2385: an undelivered request that carries a `3gpp-Sbi-Routing-Binding` is
    /// resent only to its binding entity, then the backup NF the binding names, never
    /// to another instance of the service: that one has no access to the resource
    /// (TS 29.500 §6.12.1, §6.12.2). An NF set binding admits any member of the set.
    #[tokio::test]
    async fn an_undelivered_request_is_resent_only_to_its_binding_entity_2385() {
        use crate::context::global_context;
        use crate::types::NfType;
        let _guard = crate::context::GLOBAL_FAILOVER_TEST_LOCK.lock().await;
        let ctx = global_context();
        let ttl = Duration::from_secs(3600);
        let other_hits = Arc::new(AtomicUsize::new(0));
        let bound_hits = Arc::new(AtomicUsize::new(0));
        let other = serve_fixed(200, vec![], "{}", other_hits.clone()).await;
        let bound = serve_fixed(200, vec![], "{}", bound_hits.clone()).await;
        let (old_id, other_id, bound_id) = ("smf-2385-old", "smf-2385-other", "SMF-2385-BOUND");
        let mut in_set = smf_profile(bound_id, bound.port());
        in_set.nf_set_ids = vec!["set1.smfset.5gc.mnc012.mcc345".to_string()];

        let send = |binding: &'static str| {
            let in_set = in_set.clone();
            async move {
                let old = dead_port();
                let profiles = vec![
                    smf_profile(old_id, old.port()),
                    smf_profile(other_id, other.port()),
                    in_set.clone(),
                ];
                global_context()
                    .replace_nf_instances(NfType::Smf, profiles, Duration::from_secs(3600))
                    .await;
                let client = SbiClient::new(
                    SbiClientConfig::new("127.0.0.1", old.port())
                        .with_connect_timeout(Duration::from_millis(500)),
                );
                let mut request = SbiRequest::post("/nsmf-pdusession/v1/sm-contexts/r1/modify")
                    .with_body("{}".to_string(), "application/json");
                request.http.set_routing_binding(binding);
                let result = client.send_request(request).await;
                global_context().clear_endpoint_failure("127.0.0.1", old.port());
                result
            }
        };

        for binding in [
            "bl=nf-instance; nfinst=smf-2385-bound",
            "bl=nf-set; nfset=SET1.smfset.5gc.mnc012.mcc345",
            "bl=nf-instance; nfinst=smf-2385-gone; backupnf=smf-2385-bound",
        ] {
            let before = bound_hits.load(Ordering::SeqCst);
            let resp = send(binding).await.expect("resent to the binding entity");
            assert_eq!(resp.status, 200, "{binding}");
            assert_eq!(bound_hits.load(Ordering::SeqCst), before + 1, "{binding}");
            assert_eq!(other_hits.load(Ordering::SeqCst), 0, "{binding}");
        }

        // An instance binding to an instance not cached: no other SMF has the context.
        let err = send("bl=nf-instance; nfinst=smf-2385-gone")
            .await
            .expect_err("no candidate");
        assert!(matches!(err, SbiError::ConnectionError(_)), "{err:?}");
        assert_eq!(other_hits.load(Ordering::SeqCst), 0);

        ctx.replace_nf_instances(NfType::Smf, vec![], ttl).await;
        ctx.set_rediscovery_hook(Arc::new(|_, _| Box::pin(async { true })));
    }

    /// #3704: an instance that failed a moment ago is the last choice for the resend: not
    /// before another one, but before giving up, for it may be back. The endpoint that
    /// failed just now is none, though the NRF still lists it.
    #[tokio::test]
    async fn a_held_down_instance_is_the_last_choice_for_a_resend_3704() {
        use crate::context::global_context;
        use crate::types::NfType;
        let _guard = crate::context::GLOBAL_FAILOVER_TEST_LOCK.lock().await;
        let ctx = global_context();
        let ttl = Duration::from_secs(3600);
        let (back_hits, other_hits) = (Arc::default(), Arc::default());
        let back = serve_fixed(200, vec![], "{}", Arc::clone(&back_hits)).await;
        let other = serve_fixed(200, vec![], "{}", Arc::clone(&other_hits)).await;
        let old = dead_port();
        let old_profile = smf_profile("smf-3704-old", old.port());
        let back_profile = smf_profile("smf-3704-back", back.port());
        let other_profile = smf_profile("smf-3704-other", other.port());

        // What is cached, what the NRF adds, and which of `back` and `other` is asked.
        let cases = [
            (vec![&old_profile, &back_profile], None, (1, 0)),
            (
                vec![&old_profile, &back_profile, &other_profile],
                None,
                (0, 1),
            ),
            (
                vec![&old_profile, &back_profile],
                Some(&other_profile),
                (0, 1),
            ),
        ];
        for (n, (cached, found, asked)) in cases.into_iter().enumerate() {
            back_hits.store(0, Ordering::SeqCst);
            other_hits.store(0, Ordering::SeqCst);
            ctx.note_endpoint_failure("127.0.0.1", back.port(), true);
            let cached: Vec<_> = cached.into_iter().cloned().collect();
            ctx.replace_nf_instances(NfType::Smf, cached, ttl).await;
            let found = found.cloned();
            let looked = Arc::new(AtomicUsize::new(0));
            let seen = Arc::clone(&looked);
            ctx.set_rediscovery_hook(Arc::new(move |_, _| {
                seen.fetch_add(1, Ordering::SeqCst);
                let found = found.clone();
                Box::pin(async move {
                    if let Some(found) = found {
                        global_context()
                            .add_nf_instance_with_validity(found, ttl)
                            .await;
                    }
                    true
                })
            }));
            let client = SbiClient::new(
                SbiClientConfig::new("127.0.0.1", old.port())
                    .with_connect_timeout(Duration::from_millis(500)),
            );
            let request = SbiRequest::post("/nsmf-pdusession/v1/sm-contexts");
            let result = client.send_request(request).await;
            assert!(result.is_ok(), "case {n}: {result:?}");
            let hits = (
                back_hits.load(Ordering::SeqCst),
                other_hits.load(Ordering::SeqCst),
            );
            assert_eq!(hits, asked, "case {n}");
            // Only a case with another instance in the cache needs no NRF.
            let looked = looked.load(Ordering::SeqCst);
            assert_eq!(looked, usize::from(n != 1), "case {n}: the NRF is asked");
        }

        // The NRF lists only the failed one: that is not dialled a second time, which its
        // listener, up since the question to the NRF, would see.
        let port = old.port();
        ctx.replace_nf_instances(NfType::Smf, vec![old_profile.clone()], ttl)
            .await;
        let (down, up) = (std::sync::Mutex::new(Some(old)), Arc::default());
        let is_up: Arc<std::sync::Mutex<Option<std::net::TcpListener>>> = Arc::clone(&up);
        ctx.set_rediscovery_hook(Arc::new(move |_, _| {
            let down = down.lock().unwrap().take().expect("asked once");
            *is_up.lock().unwrap() = Some(down.listen());
            let listed = old_profile.clone();
            Box::pin(async move {
                global_context()
                    .add_nf_instance_with_validity(listed, ttl)
                    .await;
                true
            })
        }));
        let client = SbiClient::with_host_port("127.0.0.1", port);
        let request = SbiRequest::post("/nsmf-pdusession/v1/sm-contexts");
        let limit = Duration::from_secs(2);
        let result = tokio::time::timeout(limit, client.send_request(request)).await;
        assert!(matches!(result, Ok(Err(_))), "no other peer: {result:?}");
        let up = up.lock().unwrap().take().expect("the NRF was asked");
        up.set_nonblocking(true).unwrap();
        assert!(up.accept().is_err(), "the failed peer is not dialled again");

        ctx.replace_nf_instances(NfType::Smf, vec![], ttl).await;
        ctx.clear_endpoint_failure("127.0.0.1", back.port());
        ctx.clear_endpoint_failure("127.0.0.1", port);
        ctx.set_rediscovery_hook(Arc::new(|_, _| Box::pin(async { true })));
    }

    /// #2385 condition 3: without a usable `3gpp-Sbi-Routing-Binding` the #664 resend
    /// is exactly as before #2385: a request that creates a resource goes to the first
    /// cached instance of the service that is not held down. A binding that does not
    /// parse restricts nothing either.
    #[tokio::test]
    async fn without_a_routing_binding_the_resend_is_unrestricted_2385() {
        use crate::context::global_context;
        use crate::types::NfType;
        let _guard = crate::context::GLOBAL_FAILOVER_TEST_LOCK.lock().await;
        let ctx = global_context();
        let ttl = Duration::from_secs(3600);
        let other_hits = Arc::new(AtomicUsize::new(0));
        let other = serve_fixed(200, vec![], "{}", other_hits.clone()).await;

        for binding in [None, Some("not a binding")] {
            let old = dead_port();
            ctx.replace_nf_instances(
                NfType::Smf,
                vec![
                    smf_profile("smf-2385-old", old.port()),
                    smf_profile("smf-2385-any", other.port()),
                ],
                ttl,
            )
            .await;
            let client = SbiClient::new(
                SbiClientConfig::new("127.0.0.1", old.port())
                    .with_connect_timeout(Duration::from_millis(500)),
            );
            let mut request = SbiRequest::post("/nsmf-pdusession/v1/sm-contexts")
                .with_body("{}".to_string(), "application/json");
            if let Some(binding) = binding {
                request.http.set_routing_binding(binding);
            }
            let before = other_hits.load(Ordering::SeqCst);
            let resp = client
                .send_request(request)
                .await
                .expect("resent to the other instance");
            assert_eq!(resp.status, 200, "{binding:?}");
            assert_eq!(
                resp.header.authority.as_deref(),
                Some(format!("127.0.0.1:{}", other.port()).as_str()),
                "{binding:?}"
            );
            assert_eq!(other_hits.load(Ordering::SeqCst), before + 1, "{binding:?}");
            ctx.clear_endpoint_failure("127.0.0.1", old.port());
        }

        ctx.replace_nf_instances(NfType::Smf, vec![], ttl).await;
        ctx.set_rediscovery_hook(Arc::new(|_, _| Box::pin(async { true })));
    }

    /// #3896: a request for an SM context goes to no SMF that cannot have it: not to
    /// another one, but to the same one at a new address and to one of its set
    /// (TS 23.527 §6.5.3). Another SMF would say 404, as if the context were gone.
    #[tokio::test]
    async fn a_request_for_a_held_resource_goes_only_to_who_can_have_it() {
        use crate::context::global_context;
        use crate::types::NfType;
        let _guard = crate::context::GLOBAL_FAILOVER_TEST_LOCK.lock().await;
        let ctx = global_context();
        let ttl = Duration::from_secs(3600);
        let set = |name: &str| vec![format!("{name}.smfset.5gc.mnc001.mcc001")];
        let hits = Arc::new(AtomicUsize::new(0));
        let other = serve_fixed(200, vec![], "{}", hits.clone()).await;

        let held = "/nsmf-pdusession/v1/sm-contexts/r1/modify";
        for (path, id, sets, goes) in [
            (held, "smf-held-other", vec![], false),
            (held, "smf-held-other", set("set2"), false),
            (held, "smf-held-other", set("SET1"), true),
            (held, "SMF-held-old", vec![], true),
            (
                "/nsmf-pdusession/v1/sm-contexts",
                "smf-held-other",
                vec![],
                true,
            ),
        ] {
            let old = dead_port();
            let mut had = smf_profile("smf-held-old", old.port());
            had.nf_set_ids = set("set1");
            let mut candidate = smf_profile(id, other.port());
            candidate.nf_set_ids = sets.clone();
            ctx.replace_nf_instances(NfType::Smf, vec![had], ttl).await;
            let listed = candidate.clone();
            ctx.set_rediscovery_hook(Arc::new(move |_, _| {
                let listed = vec![listed.clone()];
                Box::pin(async move {
                    global_context()
                        .replace_nf_instances(NfType::Smf, listed, ttl)
                        .await;
                    true
                })
            }));
            let config = SbiClientConfig::new("127.0.0.1", old.port());
            let client = SbiClient::new(config);
            // The second request comes when the profile is evicted already.
            for _ in 0..2 {
                let before = hits.load(Ordering::SeqCst);
                let request =
                    SbiRequest::post(path).with_body("{}".to_string(), "application/json");
                let answer = client.send_request(request).await;
                let what = format!("{path} {id} {sets:?}");
                assert_eq!(answer.is_ok(), goes, "{what}: {answer:?}");
                let sent = hits.load(Ordering::SeqCst) - before;
                assert_eq!(sent, usize::from(goes), "{what}");
            }
            ctx.clear_endpoint_failure("127.0.0.1", old.port());
        }

        ctx.replace_nf_instances(NfType::Smf, vec![], ttl).await;
        ctx.set_rediscovery_hook(Arc::new(|_, _| Box::pin(async { true })));
    }

    /// #4007: an NF that stops deregisters, and comes back at another address. Nothing failed
    /// at the old one so far, and what is held there is asked for at the new one.
    #[tokio::test]
    async fn an_address_is_remembered_when_its_profile_goes_or_changes_4007() {
        use crate::context::{global_context, NfInstance};
        use crate::types::NfType;
        let _guard = crate::context::GLOBAL_FAILOVER_TEST_LOCK.lock().await;
        let ctx = global_context();
        let ttl = Duration::from_secs(3600);
        let hits = Arc::new(AtomicUsize::new(0));
        let new = serve_fixed(200, vec![], "{}", hits.clone()).await.port();
        ctx.set_rediscovery_hook(Arc::new(|_, _| Box::pin(async { true })));
        let held = "/nsmf-pdusession/v1/sm-contexts/r1/modify";

        for (n, how) in [
            "gone", "evicted", "expired", "unlisted", "replaced", "changed", "added",
        ]
        .into_iter()
        .enumerate()
        {
            let old = dead_port();
            let id = format!("smf-4007-{how}");
            ctx.add_nf_instance(smf_profile(&id, old.port())).await;
            let now = vec![smf_profile(&id, new)];
            match how {
                "gone" => drop(ctx.remove_nf_instance(&id).await),
                "evicted" => assert!(ctx.evict_nf_instance_on_failure(&id).await),
                "expired" => {
                    let was = smf_profile(&id, old.port());
                    ctx.add_nf_instance_with_validity(was, Duration::ZERO).await;
                    ctx.purge_expired_nf_instances().await;
                    assert!(ctx.get_nf_instance(&id).await.is_none());
                }
                "unlisted" => ctx.replace_nf_instances(NfType::Smf, vec![], ttl).await,
                "replaced" => {
                    ctx.replace_nf_instances(NfType::Smf, now.clone(), ttl)
                        .await
                }
                "changed" => {
                    let changed = now[0].clone();
                    ctx.add_nf_instance_with_validity(changed, ttl).await;
                }
                _ => ctx.add_nf_instance(now[0].clone()).await,
            }
            // An NF of another type has the address in between.
            let mut udm: NfInstance = smf_profile("udm-4007", old.port());
            udm.nf_type = NfType::Udm;
            ctx.add_nf_instance(udm).await;
            ctx.remove_nf_instance("udm-4007").await;
            ctx.add_nf_instance(now[0].clone()).await;

            let client = SbiClient::new(SbiClientConfig::new("127.0.0.1", old.port()));
            let request = SbiRequest::post(held).with_body("{}".to_string(), "application/json");
            let answer = client.send_request(request).await;
            assert_eq!(answer.expect(how).status, 200, "{how}");
            assert_eq!(hits.load(Ordering::SeqCst), n + 1, "{how}");
            ctx.remove_nf_instance(&id).await;
            ctx.clear_endpoint_failure("127.0.0.1", old.port());
        }
    }

    /// #3896: while nobody else serves the requests to a dead address, the NRF is asked for
    /// the first one and not for each, and not for a service that nobody had there.
    #[tokio::test]
    async fn the_nrf_is_not_asked_for_each_request_to_a_dead_address() {
        use crate::context::{global_context, NfService};
        use crate::types::{NfType, SbiServiceType};
        let _guard = crate::context::GLOBAL_FAILOVER_TEST_LOCK.lock().await;
        let ctx = global_context();
        let old = dead_port();
        let smf = smf_profile("smf-3896-old", old.port());
        let pcf_hits = Arc::new(AtomicUsize::new(0));
        let pcf_peer = serve_fixed(200, vec![], "{}", pcf_hits.clone()).await;
        let mut pcf = smf_profile("pcf-3896", pcf_peer.port());
        let service = SbiServiceType::NpcfSmpolicycontrol;
        (pcf.nf_type, pcf.services) = (NfType::Pcf, vec![NfService::new("npcf", service)]);
        pcf.services[0].port = pcf_peer.port();
        ctx.add_nf_instance(pcf).await;
        ctx.replace_nf_instances(NfType::Smf, vec![smf], Duration::from_secs(3600))
            .await;
        let searches = Arc::new(AtomicUsize::new(0));
        let seen = searches.clone();
        ctx.set_rediscovery_hook(Arc::new(move |_, _| {
            seen.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { true })
        }));
        let client = SbiClient::new(SbiClientConfig::new("127.0.0.1", old.port()));
        for path in [
            "/nsmf-pdusession/v1/sm-contexts",
            "/nsmf-pdusession/v1/sm-contexts",
            "/npcf-smpolicycontrol/v1/sm-policies",
        ] {
            let sent = client.send_request(SbiRequest::get(path)).await;
            assert!(sent.is_err(), "{path}");
            assert_eq!(searches.load(Ordering::SeqCst), 1, "{path}");
        }
        assert_eq!(
            pcf_hits.load(Ordering::SeqCst),
            0,
            "no PCF was at the address"
        );

        ctx.remove_nf_instance("pcf-3896").await;
        ctx.clear_endpoint_failure("127.0.0.1", old.port());
        ctx.set_rediscovery_hook(Arc::new(|_, _| Box::pin(async { true })));
    }

    /// Discovery gives the profile with the service asked for only, in the place of the one
    /// with another service. Requests for both in turn reach the other UDM each time (#3896).
    #[tokio::test]
    async fn each_service_of_an_nf_that_is_down_is_asked_for_at_another_one() {
        use crate::context::{global_context, NfInstance, NfService};
        use crate::types::{NfType, SbiServiceType};
        let _guard = crate::context::GLOBAL_FAILOVER_TEST_LOCK.lock().await;
        let ctx = global_context();
        fn udm(id: &str, port: u16, name: &str) -> NfInstance {
            let service = SbiServiceType::from_name(name).expect("a service");
            let mut udm = smf_profile(id, port);
            (udm.nf_type, udm.services) = (NfType::Udm, vec![NfService::new(name, service)]);
            udm.services[0].port = port;
            udm
        }
        let old = dead_port();
        let hits = Arc::new(AtomicUsize::new(0));
        let other = serve_fixed(200, vec![], "{}", hits.clone()).await.port();
        let ttl = Duration::from_secs(3600);
        let first = vec![udm("udm-3896-old", old.port(), "nudm-uecm")];
        ctx.replace_nf_instances(NfType::Udm, first, ttl).await;
        ctx.set_rediscovery_hook(Arc::new(move |_, name| {
            Box::pin(async move {
                let found = vec![udm("udm-3896-other", other, &name)];
                let ctx = global_context();
                ctx.replace_nf_instances(NfType::Udm, found, ttl).await;
                true
            })
        }));
        let client = SbiClient::new(SbiClientConfig::new("127.0.0.1", old.port()));
        for (n, path) in [
            "/nudm-uecm/v1/imsi-1/registrations",
            "/nudm-sdm/v2/imsi-1/am-data",
            "/nudm-uecm/v1/imsi-1/registrations",
            "/nudm-sdm/v2/imsi-1/am-data",
        ]
        .into_iter()
        .enumerate()
        {
            let sent = client.send_request(SbiRequest::get(path)).await;
            assert_eq!(sent.expect("the other UDM").status, 200, "{path}");
            assert_eq!(hits.load(Ordering::SeqCst), n + 1, "{path}");
        }

        ctx.remove_nf_instance("udm-3896-other").await;
        ctx.clear_endpoint_failure("127.0.0.1", old.port());
        ctx.set_rediscovery_hook(Arc::new(|_, _| Box::pin(async { true })));
    }

    /// #2385 F1: a request the peer received and then reset (a failure after
    /// send, not a refused connection) is never resent to another instance: the
    /// peer may have processed it (TS 29.500 §5.2.8).
    #[tokio::test]
    async fn a_request_reset_after_receipt_is_not_resent_to_another_peer_2385() {
        use crate::context::global_context;
        use crate::types::NfType;
        let _guard = crate::context::GLOBAL_FAILOVER_TEST_LOCK.lock().await;
        let ctx = global_context();
        let ttl = Duration::from_secs(3600);

        let (reset, received) = crate::test_support::reset_after_receipt().await;
        let alt_hits = Arc::new(AtomicUsize::new(0));
        let alt = serve_fixed(201, vec![], "{}", alt_hits.clone()).await;
        ctx.replace_nf_instances(
            NfType::Smf,
            vec![
                smf_profile("smf-2385-reset", reset.port()),
                smf_profile("smf-2385-alt", alt.port()),
            ],
            ttl,
        )
        .await;

        let client = SbiClient::new(SbiClientConfig::new("127.0.0.1", reset.port()));
        let err = client
            .send_request(
                SbiRequest::post("/nsmf-pdusession/v1/sm-contexts")
                    .with_body("{}".to_string(), "application/json"),
            )
            .await
            .expect_err("the peer reset the stream");
        assert!(!err.is_undelivered(), "got {err:?}");
        assert_eq!(
            received.load(Ordering::SeqCst),
            1,
            "the peer received it once"
        );
        assert_eq!(
            alt_hits.load(Ordering::SeqCst),
            0,
            "no resend after a failure after send"
        );

        ctx.replace_nf_instances(NfType::Smf, vec![], ttl).await;
        ctx.clear_endpoint_failure("127.0.0.1", reset.port());
    }

    /// #664: a request that may have been processed (a REQUEST timeout, not a
    /// refused connection) is never resent elsewhere -- a duplicated SM Context
    /// Create or UE authentication is worse than a failed one.
    #[tokio::test]
    async fn a_request_timeout_is_not_resent_to_another_peer() {
        use crate::context::global_context;
        use crate::types::NfType;
        let _guard = crate::context::GLOBAL_FAILOVER_TEST_LOCK.lock().await;
        let ctx = global_context();
        let ttl = Duration::from_secs(3600);

        // A peer that accepts the connection and never answers.
        let (silent, _silent_hits) = serve_silent().await;
        let alt_hits = Arc::new(AtomicUsize::new(0));
        let alt = serve_fixed(201, vec![], "{}", alt_hits.clone()).await;
        ctx.replace_nf_instances(
            NfType::Smf,
            vec![
                smf_profile("smf-0664-silent", silent.port()),
                smf_profile("smf-0664-alt", alt.port()),
            ],
            ttl,
        )
        .await;

        let client = SbiClient::new(
            SbiClientConfig::new("127.0.0.1", silent.port())
                .with_request_timeout(Duration::from_millis(300)),
        );
        let err = client
            .send_request(SbiRequest::post("/nsmf-pdusession/v1/sm-contexts"))
            .await
            .expect_err("the silent peer never answers");
        assert!(matches!(err, SbiError::Timeout), "got {err:?}");
        assert_eq!(
            alt_hits.load(Ordering::SeqCst),
            0,
            "no resend after a request timeout"
        );
        assert!(
            client.pool[0].lock().await.connection.is_none(),
            "the connection whose request timed out is dropped, so the next request redials"
        );

        ctx.replace_nf_instances(NfType::Smf, vec![], ttl).await;
        ctx.clear_endpoint_failure("127.0.0.1", silent.port());
    }

    /// #2442: with retry enabled (`max_attempts > 1`), a request that timed out may
    /// have been processed, so a POST is not resent (TS 29.500 §5.2.8); a GET,
    /// idempotent, still is.
    #[tokio::test]
    async fn a_timed_out_post_is_not_retried_and_a_get_is_2442() {
        for (request, sent) in [
            (SbiRequest::post("/nsmf-pdusession/v1/sm-contexts"), 1),
            (SbiRequest::get("/nudm-sdm/v1/x"), 2),
        ] {
            let method = request.header.method.clone();
            let (silent, hits) = serve_silent().await;
            let client = SbiClient::new(
                SbiClientConfig::new("127.0.0.1", silent.port())
                    .with_request_timeout(Duration::from_millis(200)),
            )
            .with_retry_policy(RetryPolicy::with_max_attempts(2));
            let err = client
                .send_request(request)
                .await
                .expect_err("the silent peer never answers");
            assert!(matches!(err, SbiError::Timeout), "{method}: {err:?}");
            assert_eq!(hits.load(Ordering::SeqCst), sent, "{method}");
            crate::context::global_context().clear_endpoint_failure("127.0.0.1", silent.port());
        }
    }

    /// An HTTP/2 server that accepts requests and never responds.
    async fn serve_silent() -> (std::net::SocketAddr, Arc<AtomicUsize>) {
        let hits = Arc::new(AtomicUsize::new(0));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let counter = hits.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let counter = counter.clone();
                tokio::spawn(async move {
                    let io = hyper_util::rt::TokioIo::new(stream);
                    let svc = hyper::service::service_fn(move |_req: hyper::Request<Incoming>| {
                        let counter = counter.clone();
                        async move {
                            counter.fetch_add(1, Ordering::SeqCst);
                            tokio::time::sleep(Duration::from_secs(3600)).await;
                            Ok::<_, std::convert::Infallible>(hyper::Response::new(
                                http_body_util::Full::new(bytes::Bytes::new()),
                            ))
                        }
                    });
                    let _ = hyper::server::conn::http2::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection(io, svc)
                    .await;
                });
            }
        });
        (addr, hits)
    }

    /// #664: a connect-phase timeout is a connection error (nothing was sent),
    /// not the request `Timeout` that may have been processed.
    #[tokio::test]
    async fn a_connect_timeout_reports_a_connection_error() {
        // TEST-NET-1 (RFC 5737): never routed, so the SYN goes unanswered (or
        // the host reports it unreachable at once -- a connection error too).
        let client = SbiClient::new(
            SbiClientConfig::new("192.0.2.1", 7777)
                .with_connect_timeout(Duration::from_millis(200)),
        );
        let err = client
            .send_request(SbiRequest::get("/nsmf-pdusession/v1/x"))
            .await
            .expect_err("unreachable");
        assert!(matches!(err, SbiError::ConnectionError(_)), "got {err:?}");
    }

    #[test]
    fn test_client_config() {
        let config = SbiClientConfig::new("localhost", 8080)
            .with_https()
            .with_connect_timeout(Duration::from_secs(10));

        assert_eq!(config.host, "localhost");
        assert_eq!(config.port, 8080);
        assert_eq!(config.scheme, UriScheme::Https);
        assert_eq!(config.base_uri(), "https://localhost:8080");
    }

    #[test]
    fn test_client_creation() {
        let client = SbiClient::with_host_port("127.0.0.1", 7777);
        assert_eq!(client.config().host, "127.0.0.1");
        assert_eq!(client.config().port, 7777);
        // Default pool is created with DEFAULT_POOL_SIZE slots.
        assert_eq!(client.pool.len(), DEFAULT_POOL_SIZE);
    }

    #[test]
    fn test_pool_size_config() {
        // Explicit pool size is honored.
        let client = SbiClient::new(SbiClientConfig::new("h", 1).with_pool_size(2));
        assert_eq!(client.pool.len(), 2);

        // pool_size of 0 is clamped to a single slot (never an empty pool,
        // which would panic on the modulo in get_connection).
        let client0 = SbiClient::new(SbiClientConfig::new("h", 1).with_pool_size(0));
        assert_eq!(client0.pool.len(), 1);
    }

    #[test]
    /// #1667: a client built from the NRF client config takes the process's NRF
    /// OAuth2 client, target NRF, for Nnrf_NFManagement and Nnrf_NFDiscovery
    /// (relative or absolute URI), and not for the token or JWKS endpoints. A
    /// peer client never does, and a client's own OAuth2 client wins.
    ///
    /// REVERT-VERIFIED: with `nrf_oauth2` not set by `nrf_client_config`, the NRF
    /// client takes no token for NFRegister.
    fn an_nrf_client_takes_the_process_nrf_token_for_the_nrf_apis_only_1667() {
        let process = Arc::new(OAuth2Client::new(
            "http://127.0.0.1:7777",
            "1667a0a0-0000-4000-8000-00000000000a",
            NfType::Amf,
        ));
        let nrf = SbiClient::new(crate::nrf_tls::nrf_client_config(
            UriScheme::Http,
            "127.0.0.1",
            7777,
        ));
        for uri in [
            "/nnrf-nfm/v1/nf-instances/1667a0a0-0000-4000-8000-00000000000a",
            "/nnrf-disc/v1/nf-instances?target-nf-type=SMF&requester-nf-type=AMF",
            "http://127.0.0.1:7777/nnrf-nfm/v1/subscriptions",
        ] {
            let (client, target) = nrf
                .oauth2_for(uri, Some(process.clone()))
                .unwrap_or_else(|| panic!("{uri}: takes the NRF token"));
            assert!(Arc::ptr_eq(&client, &process), "{uri}");
            assert_eq!(target, NfType::Nrf, "{uri}");
        }
        for uri in [
            "/oauth2/token",
            "/nnrf-oauth2/v1/access-token",
            "/nnrf-oauth2/v1/jwks",
            "/",
        ] {
            assert!(
                nrf.oauth2_for(uri, Some(process.clone())).is_none(),
                "{uri}: no token"
            );
        }
        assert!(
            nrf.oauth2_for("/nnrf-nfm/v1/nf-instances/x", None)
                .is_none(),
            "none installed: no token, as before"
        );

        let peer = SbiClient::with_host_port("127.0.0.1", 7777);
        assert!(
            peer.oauth2_for("/nnrf-nfm/v1/nf-instances/x", Some(process.clone()))
                .is_none(),
            "a peer client does not take the NRF token"
        );

        let own = Arc::new(OAuth2Client::new(
            "http://127.0.0.1:7777",
            "1667b0b0-0000-4000-8000-00000000000b",
            NfType::Amf,
        ));
        let explicit = SbiClient::new(crate::nrf_tls::nrf_client_config(
            UriScheme::Http,
            "127.0.0.1",
            7777,
        ))
        .with_oauth2(own.clone(), NfType::Udm);
        let (client, target) = explicit
            .oauth2_for("/nnrf-nfm/v1/nf-instances/x", Some(process))
            .expect("its own");
        assert!(Arc::ptr_eq(&client, &own));
        assert_eq!(target, NfType::Udm);
    }

    #[test]
    fn the_auth_subscription_token_asks_for_the_resource_scope_1811() {
        let path = "/nudr-dr/v2/subscription-data/imsi-001010000000001/authentication-data/authentication-subscription";
        assert_eq!(
            request_access_scope(&SbiRequest::get(path)),
            "nudr-dr nudr-dr:subscription-data:authentication-subscription:read"
        );
        assert_eq!(
            request_access_scope(&SbiRequest::patch(path)),
            "nudr-dr nudr-dr:subscription-data:authentication-subscription:modify"
        );
        assert_eq!(
            request_access_scope(&SbiRequest::get(
                "/nudr-dr/v2/subscription-data/imsi-001010000000001/provisioned-data/am-data"
            )),
            "nudr-dr"
        );
    }

    #[test]
    fn test_derive_scope_from_uri() {
        assert_eq!(
            derive_scope_from_uri("/nsmf-pdusession/v1/sm-contexts"),
            "nsmf-pdusession"
        );
        assert_eq!(
            derive_scope_from_uri("/nudm-uecm/v1/imsi-123/registrations/amf-3gpp-access"),
            "nudm-uecm"
        );
        assert_eq!(derive_scope_from_uri("/"), "");
        assert_eq!(derive_scope_from_uri(""), "");
        assert_eq!(
            derive_scope_from_uri("/nbsf-management/v1/pcfBindings?ipv4Addr=10.0.0.1"),
            "nbsf-management"
        );
    }

    // --- T1.1: automatic OAuth2 token acquisition + attachment ---

    /// A combined stub that serves the NRF token endpoint
    /// (`/oauth2/token`) and echoes the request's
    /// `authorization` header back as the response body for every other path.
    /// Returns the bound socket address.
    async fn serve_token_and_echo(token: &'static str) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let io = hyper_util::rt::TokioIo::new(stream);
                    let svc = hyper::service::service_fn(move |req: hyper::Request<Incoming>| {
                        let path = req.uri().path().to_string();
                        let auth = req
                            .headers()
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("<none>")
                            .to_string();
                        async move {
                            let body = if path == OAuth2Client::TOKEN_PATH_STANDARD {
                                format!(
                                    r#"{{"access_token":"{token}","token_type":"Bearer","expires_in":3600}}"#
                                )
                            } else {
                                // Echo the authorization header the client sent.
                                format!(r#"{{"authorization":"{auth}"}}"#)
                            };
                            Ok::<_, std::convert::Infallible>(hyper::Response::new(
                                http_body_util::Full::new(bytes::Bytes::from(body)),
                            ))
                        }
                    });
                    let _ = hyper::server::conn::http2::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection(io, svc)
                    .await;
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn test_oauth2_token_attached_when_enabled() {
        let addr = serve_token_and_echo("test-access-token").await;
        let nrf_uri = format!("http://{addr}");

        // Point both the NRF (token source) and the target NF at the stub.
        let oauth2 = Arc::new(OAuth2Client::new(nrf_uri, "amf-instance-1", NfType::Amf));
        let client = SbiClient::with_host_port("127.0.0.1", addr.port())
            .with_oauth2(oauth2.clone(), NfType::Udm);

        // A request without an Authorization header gets a Bearer token
        // acquired from the NRF and attached automatically.
        let request = SbiRequest::get("/nudm-sdm/v2/imsi-1/am-data");
        let response = client.send_request(request).await.expect("request sent");
        let body = response.http.content.as_deref().expect("echo body");
        assert!(
            body.contains("Bearer test-access-token"),
            "expected attached bearer token, got: {body}"
        );

        // The token was cached for (target NF type, scope).
        assert!(oauth2.get_token(NfType::Udm, "nudm-sdm").await.is_ok());
    }

    /// #1811 review m2: `prepare_request` is the second attach site. It runs when
    /// `send_request`'s own attach got no token, here because the NRF refuses the
    /// FIRST token request. It must ask for the resource scope too, or a udrd
    /// enforcing it refuses the request 403.
    ///
    /// REVERT-VERIFIED: with `prepare_request`'s scope back to
    /// `derive_scope_from_uri`, the producer answers 403 insufficient_scope and the
    /// status assertion fails.
    #[tokio::test]
    async fn the_retried_attach_asks_for_the_resource_scope_too_1811() {
        use crate::test_support::oauth2 as stand_in;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let sk = crate::oauth::generate_es256_key();
        let token_requests = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&token_requests);
        let signer = sk.clone();
        let (nrf_listener, nrf_addr) = crate::test_support::bound_listener().into_parts();
        let nrf = crate::server::SbiServer::on_listener(
            crate::server::SbiServerConfig::new(nrf_addr),
            nrf_listener,
        );
        nrf.start(move |req: SbiRequest| {
            let seen = Arc::clone(&seen);
            let sk = signer.clone();
            async move {
                if seen.fetch_add(1, Ordering::SeqCst) == 0 {
                    return SbiResponse::with_status(503);
                }
                let form = req.http.content.clone().unwrap_or_default();
                let field = |name: &str| {
                    form.split('&')
                        .find_map(|kv| kv.strip_prefix(&format!("{name}=")))
                        .map(crate::uri_encode::decode_form_value)
                        .unwrap_or_default()
                };
                let token = stand_in::es256_access_token(
                    &sk,
                    stand_in::TEST_NRF_KID,
                    &field("targetNfType"),
                    &field("scope"),
                );
                SbiResponse::with_status(200)
                    .with_json_body(&serde_json::json!({
                        "access_token": token, "token_type": "Bearer", "expires_in": 3600
                    }))
                    .unwrap_or_else(|_| SbiResponse::with_status(500))
            }
        })
        .await
        .expect("nrf starts");

        let (udr_listener, udr_addr) = crate::test_support::bound_listener().into_parts();
        let mut cfg = crate::server::SbiServerConfig::new(udr_addr)
            .with_expected_audience_nf_type(NfType::Udr)
            .with_oauth2_resource_scopes(crate::resource_scope::required_resource_scope);
        cfg.require_oauth2 = true;
        cfg.oauth2_jwks = Some(stand_in::jwks_for(&sk, stand_in::TEST_NRF_KID));
        let udr = crate::server::SbiServer::on_listener(cfg, udr_listener);
        udr.start(|_req: SbiRequest| async { SbiResponse::with_status(200) })
            .await
            .expect("udr starts");

        let client = SbiClient::with_host_port("127.0.0.1", udr_addr.port()).with_oauth2(
            stand_in::oauth2_client_for(nrf_addr.port(), NfType::Udm),
            NfType::Udr,
        );
        let path = "/nudr-dr/v2/subscription-data/imsi-001010000018113/authentication-data/authentication-subscription";
        let resp = client
            .send_request(SbiRequest::get(path))
            .await
            .expect("response");
        udr.stop().await.expect("stop udr");
        nrf.stop().await.expect("stop nrf");

        assert_eq!(
            token_requests.load(Ordering::SeqCst),
            2,
            "the first attach failed, so prepare_request fetched the token"
        );
        assert_eq!(
            resp.status,
            200,
            "{:?}",
            resp.http.get_header("www-authenticate")
        );
    }

    #[tokio::test]
    async fn test_oauth2_not_attached_when_disabled() {
        let addr = serve_token_and_echo("test-access-token").await;

        // No OAuth2 configured on the client (default off): no token attached.
        let client = SbiClient::with_host_port("127.0.0.1", addr.port());
        let request = SbiRequest::get("/nudm-sdm/v2/imsi-1/am-data");
        let response = client.send_request(request).await.expect("request sent");
        let body = response.http.content.as_deref().expect("echo body");
        assert!(
            body.contains("<none>"),
            "expected no authorization header, got: {body}"
        );
    }

    // --- #1676: a producer's 401 invalid_token evicts the cached token ---

    /// Counters of a [`serve_rotating_token_producer`] stub.
    #[derive(Default)]
    struct TokenStubCounts1676 {
        token_fetches: std::sync::atomic::AtomicUsize,
        producer_hits: std::sync::atomic::AtomicUsize,
    }

    /// A stub that is both the NRF token endpoint and the producer. The token
    /// endpoint hands out `token-1`, `token-2`, ... in turn. The producer refuses
    /// every token in `refused` with `status` and a `WWW-Authenticate: Bearer`
    /// challenge carrying `error`, and answers 200 echoing the header otherwise.
    async fn serve_rotating_token_producer(
        refused: &'static [&'static str],
        status: u16,
        error: &'static str,
    ) -> (std::net::SocketAddr, Arc<TokenStubCounts1676>) {
        use std::sync::atomic::Ordering::SeqCst;
        let counts = Arc::new(TokenStubCounts1676::default());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let c = counts.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let c = c.clone();
                tokio::spawn(async move {
                    let io = hyper_util::rt::TokioIo::new(stream);
                    let svc = hyper::service::service_fn(move |req: hyper::Request<Incoming>| {
                        let c = c.clone();
                        let path = req.uri().path().to_string();
                        let auth = req
                            .headers()
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("<none>")
                            .to_string();
                        async move {
                            let mut resp = if path == OAuth2Client::TOKEN_PATH_STANDARD {
                                let n = c.token_fetches.fetch_add(1, SeqCst) + 1;
                                hyper::Response::new(http_body_util::Full::new(bytes::Bytes::from(
                                    format!(
                                        r#"{{"access_token":"token-{n}","token_type":"Bearer","expires_in":3600}}"#
                                    ),
                                )))
                            } else {
                                c.producer_hits.fetch_add(1, SeqCst);
                                let token = auth.strip_prefix("Bearer ").unwrap_or("");
                                if refused.contains(&token) {
                                    let mut r = hyper::Response::new(http_body_util::Full::new(
                                        bytes::Bytes::from_static(b"{}"),
                                    ));
                                    *r.status_mut() = hyper::StatusCode::from_u16(status).unwrap();
                                    // An empty `error`: a challenge with none.
                                    let challenge = if error.is_empty() {
                                        "Bearer realm=\"5gc\"".to_string()
                                    } else {
                                        format!(
                                            "Bearer realm=\"5gc\", error=\"{error}\", \
                                             error_description=\"refused, by the stub\""
                                        )
                                    };
                                    r.headers_mut()
                                        .insert("www-authenticate", challenge.parse().unwrap());
                                    r
                                } else {
                                    hyper::Response::new(http_body_util::Full::new(
                                        bytes::Bytes::from(format!(
                                            r#"{{"authorization":"{auth}"}}"#
                                        )),
                                    ))
                                }
                            };
                            resp.headers_mut()
                                .insert("content-type", "application/json".parse().unwrap());
                            Ok::<_, std::convert::Infallible>(resp)
                        }
                    });
                    let _ = hyper::server::conn::http2::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection(io, svc)
                    .await;
                });
            }
        });
        (addr, counts)
    }

    fn client_1676(addr: std::net::SocketAddr) -> (SbiClient, Arc<OAuth2Client>) {
        let oauth2 = Arc::new(OAuth2Client::new(
            format!("http://{addr}"),
            "amf-1676",
            NfType::Amf,
        ));
        let client = SbiClient::with_host_port("127.0.0.1", addr.port())
            .with_oauth2(oauth2.clone(), NfType::Udm);
        (client, oauth2)
    }

    /// **#1676, RFC 6750 §3.1.** A producer that refuses the cached token with
    /// 401 `invalid_token` (a rotated NRF key, say) gets the request again, once,
    /// with a fresh token, and the fresh token replaces the cached one. The
    /// client kept sending the refused token until it expired.
    ///
    /// REVERT-VERIFIED: without the eviction, the resend carries token-1 and fails.
    #[tokio::test]
    async fn a_401_invalid_token_evicts_the_token_and_resends_once_1676() {
        use std::sync::atomic::Ordering::SeqCst;
        let (addr, counts) =
            serve_rotating_token_producer(&["token-1"], 401, "invalid_token").await;
        let (client, oauth2) = client_1676(addr);

        let response = client
            .send_request(SbiRequest::get("/nudm-sdm/v2/imsi-1/am-data"))
            .await
            .expect("sent");
        assert_eq!(
            response.status, 200,
            "the resend with a fresh token succeeds"
        );
        assert!(
            response
                .http
                .content
                .as_deref()
                .is_some_and(|b| b.contains("Bearer token-2")),
            "the resend carried the fresh token: {:?}",
            response.http.content
        );
        assert_eq!(
            (
                counts.token_fetches.load(SeqCst),
                counts.producer_hits.load(SeqCst)
            ),
            (2, 2)
        );
        assert_eq!(
            oauth2.get_token(NfType::Udm, "nudm-sdm").await.unwrap(),
            "token-2",
            "the fresh token is the cached one now"
        );

        // A later request reuses it: no third fetch.
        let response = client
            .send_request(SbiRequest::get("/nudm-sdm/v2/imsi-1/am-data"))
            .await
            .expect("sent");
        assert_eq!(response.status, 200);
        assert_eq!(counts.token_fetches.load(SeqCst), 2);
    }

    /// **#1964 (R31 M2), TS 29.500 §6.7.3.** A producer that refuses the cached
    /// token with 403 `invalid_token` (ACCESS_TOKEN_CLAIM_MISMATCH: a token whose
    /// `aud` nrfd pinned before this producer registered) gets the request again,
    /// once, with a fresh token, as for a 401. Before, only a 401 evicted, so the
    /// UDM's K read and the AKA failed until the token expired.
    ///
    /// REVERT-VERIFIED: with eviction back on 401 only, the 403 is returned and
    /// the first assertion fails.
    #[tokio::test]
    async fn a_403_claim_mismatch_evicts_the_token_and_resends_once_1964() {
        use std::sync::atomic::Ordering::SeqCst;
        let (addr, counts) =
            serve_rotating_token_producer(&["token-1"], 403, "invalid_token").await;
        let (client, oauth2) = client_1676(addr);
        let response = client
            .send_request(SbiRequest::get("/nudm-sdm/v2/imsi-1/am-data"))
            .await
            .expect("sent");
        assert_eq!(
            response.status, 200,
            "the resend with a fresh token succeeds"
        );
        assert_eq!(
            (
                counts.token_fetches.load(SeqCst),
                counts.producer_hits.load(SeqCst)
            ),
            (2, 2)
        );
        assert_eq!(
            oauth2.get_token(NfType::Udm, "nudm-sdm").await.unwrap(),
            "token-2"
        );
    }

    /// **#1676.** The resend happens once: a producer that refuses every token
    /// gets two requests, and the caller gets its 401.
    ///
    /// REVERT-VERIFIED: with a second evict-and-resend, three fetches.
    #[tokio::test]
    async fn a_second_invalid_token_is_returned_not_retried_1676() {
        use std::sync::atomic::Ordering::SeqCst;
        let (addr, counts) =
            serve_rotating_token_producer(&["token-1", "token-2", "token-3"], 401, "invalid_token")
                .await;
        let (client, _) = client_1676(addr);
        let response = client
            .send_request(SbiRequest::get("/nudm-sdm/v2/imsi-1/am-data"))
            .await
            .expect("sent");
        assert_eq!(response.status, 401);
        assert_eq!(
            (
                counts.token_fetches.load(SeqCst),
                counts.producer_hits.load(SeqCst)
            ),
            (2, 2)
        );
    }

    /// **#1986.** A refusal that persists (the fresh token is refused too) is
    /// not resent again for [`TOKEN_REFUSAL_BACKOFF`]: the next request costs
    /// one producer hit and no NRF fetch, and another scope is not affected.
    /// Once the backoff is over, the next refusal evicts and resends again.
    ///
    /// REVERT-VERIFIED: without the backoff, the second request costs two more
    /// hits and one more fetch and the first assertion after it fails.
    #[tokio::test]
    async fn a_persistent_invalid_token_backs_off_the_resend_1986() {
        use std::sync::atomic::Ordering::SeqCst;
        let (addr, counts) = serve_rotating_token_producer(
            &["token-1", "token-2", "token-3", "token-4"],
            403,
            "invalid_token",
        )
        .await;
        let (client, _) = client_1676(addr);
        let counted = || {
            (
                counts.token_fetches.load(SeqCst),
                counts.producer_hits.load(SeqCst),
            )
        };
        let get = || SbiRequest::get("/nudm-sdm/v2/imsi-1/am-data");
        assert_eq!(client.send_request(get()).await.expect("sent").status, 403);
        assert_eq!(counted(), (2, 2), "one evict-and-resend");
        assert_eq!(client.send_request(get()).await.expect("sent").status, 403);
        assert_eq!(counted(), (2, 3), "backing off: one hit, no fetch");
        // Another scope is not backed off by this one's refusal.
        assert_eq!(
            client
                .send_request(SbiRequest::get("/nudm-uecm/v1/imsi-1/registrations"))
                .await
                .expect("sent")
                .status,
            403
        );
        assert_eq!(counted(), (4, 5), "another scope still evicts and resends");
        // The backoff over, a refusal evicts and resends again, and a token the
        // producer now accepts (token-5) is used.
        for until in client.token_refusals.lock().unwrap().values_mut() {
            *until = Instant::now();
        }
        assert_eq!(client.send_request(get()).await.expect("sent").status, 200);
        assert_eq!(counted(), (5, 7), "after the backoff, one evict-and-resend");
    }

    /// **#2023.** Behind an SCP one client reaches many instances of a type: the
    /// backoff a persistent refusal by one instance starts does not suspend the
    /// evict-and-resend for another. Keyed by the instance the request names
    /// (here `3gpp-Sbi-Discovery-target-nf-instance-id`) or the answer's
    /// `3gpp-Sbi-Producer-Id`.
    ///
    /// REVERT-VERIFIED: with the instance left out of the key, instance B's
    /// refusal is not resent and the first assertion after it fails (403).
    #[tokio::test]
    async fn the_refusal_backoff_is_per_producer_instance_2023() {
        use std::sync::atomic::Ordering::SeqCst;
        let (addr, counts) =
            serve_rotating_token_producer(&["token-1", "token-2"], 403, "invalid_token").await;
        let (client, _) = client_1676(addr);
        let counted = || {
            (
                counts.token_fetches.load(SeqCst),
                counts.producer_hits.load(SeqCst),
            )
        };
        let to = |instance: &str| {
            let mut r = SbiRequest::get("/nudm-sdm/v2/imsi-1/am-data");
            r.http.set_header(
                crate::constants::discovery_header::TARGET_NF_INSTANCE_ID,
                instance,
            );
            r
        };
        let a = "20230000-0000-4000-8000-00000000000a";
        let b = "20230000-0000-4000-8000-00000000000b";
        assert_eq!(client.send_request(to(a)).await.expect("sent").status, 403);
        assert_eq!(counted(), (2, 2), "instance A refuses the fresh token too");
        // Instance B, through the same client, still gets its one resend.
        assert_eq!(client.send_request(to(b)).await.expect("sent").status, 200);
        assert_eq!(counted(), (3, 4), "B: evicted and resent");
        // And the Producer-Id of the answer, when given, is the instance.
        let other = SbiResponse::with_status(403)
            .with_header(crate::constants::custom_header::PRODUCER_ID, "nfinst=CCCC");
        assert_eq!(
            refusing_instance(&SbiRequest::get("/x"), &other),
            "nfinst=cccc"
        );
        assert_eq!(
            refusing_instance(&SbiRequest::get("/x"), &SbiResponse::with_status(403)),
            ""
        );
    }

    /// **#2031.** The refusal key is one `nfinst=<id>` form whichever header
    /// named the instance, and a `3gpp-Sbi-Producer-Id` naming another instance
    /// than the request did is ignored.
    ///
    /// REVERT-VERIFIED: keyed by the raw header value, the same instance named
    /// three ways is three keys; with the Producer-Id preferred again, the
    /// mismatching one moves the key off the named instance.
    #[test]
    fn the_refusal_key_is_the_named_nf_instance_in_nfinst_form_2031() {
        use crate::constants::{custom_header, discovery_header};
        let req = |h: &[(&str, &str)]| {
            let mut r = SbiRequest::get("/nudm-sdm/v2/imsi-1/am-data");
            for (k, v) in h {
                r.http.set_header(*k, *v);
            }
            r
        };
        let answer = |pid: Option<&str>| {
            let r = SbiResponse::with_status(403);
            match pid {
                Some(p) => r.with_header(custom_header::PRODUCER_ID, p),
                None => r,
            }
        };
        let id = "2031AAAA-0000-4000-8000-00000000000A";
        let key = "nfinst=2031aaaa-0000-4000-8000-00000000000a";
        // The same instance, three ways: one key.
        assert_eq!(
            refusing_instance(&req(&[(custom_header::TARGET_NF_ID, id)]), &answer(None)),
            key
        );
        assert_eq!(
            refusing_instance(
                &req(&[(discovery_header::TARGET_NF_INSTANCE_ID, id)]),
                &answer(None)
            ),
            key
        );
        let pid = format!("nfinst={id}; nfset=set1.udmset.5gc.mnc001.mcc001");
        assert_eq!(refusing_instance(&req(&[]), &answer(Some(&pid))), key);
        assert_eq!(refusing_instance(&req(&[]), &answer(Some(id))), key);
        // A Producer-Id naming another instance than the request is ignored.
        assert_eq!(
            refusing_instance(
                &req(&[(discovery_header::TARGET_NF_INSTANCE_ID, id)]),
                &answer(Some("nfinst=2031bbbb-0000-4000-8000-00000000000b"))
            ),
            key
        );
        // A Producer-Id without an nfinst names no instance.
        assert_eq!(
            refusing_instance(&req(&[]), &answer(Some("nfset=set1"))),
            ""
        );
        assert_eq!(
            refusing_instance(
                &req(&[(custom_header::TARGET_APIROOT, "http://UDM1:8080")]),
                &answer(None)
            ),
            "apiroot=http://udm1:8080"
        );
    }

    /// **#2031.** The refusal map is bounded: once
    /// `TOKEN_REFUSAL_TYPE_WIDE_AFTER` instances of one type and scope are
    /// backed off, the whole type and scope is, so a new instance (a fresh
    /// random Producer-Id) costs no NRF fetch; and the map never exceeds
    /// `TOKEN_REFUSAL_CAP`, a new key past it backing off its type and scope.
    ///
    /// REVERT-VERIFIED: without the type-wide backstop, a ninth instance is not
    /// backed off; without the cap, the map grows past it.
    #[test]
    fn the_refusal_map_is_capped_with_a_type_wide_backstop_2031() {
        let now = Instant::now();
        let until = now + TOKEN_REFUSAL_BACKOFF;
        let key = |scope: &str, i: usize| (NfType::Udm, scope.to_string(), format!("nfinst={i}"));
        let mut m = HashMap::new();
        for i in 0..TOKEN_REFUSAL_TYPE_WIDE_AFTER - 1 {
            record_refusal(&mut m, key("nudm-sdm", i), now, until);
        }
        assert!(
            !refusal_active(&mut m, &key("nudm-sdm", 999), now),
            "not yet type-wide"
        );
        record_refusal(&mut m, key("nudm-sdm", 1000), now, until);
        assert!(
            refusal_active(&mut m, &key("nudm-sdm", 999), now),
            "a new instance of the type and scope is backed off"
        );
        assert!(
            !refusal_active(&mut m, &key("nudm-uecm", 999), now),
            "another scope is not"
        );
        assert_eq!(
            m.len(),
            1,
            "the type-wide entry replaces its instances: {m:?}"
        );
        // Past expiry, nothing.
        assert!(!refusal_active(&mut m, &key("nudm-sdm", 999), until));

        // The cap: one instance in each of many scopes (none type-wide).
        let mut m = HashMap::new();
        for i in 0..TOKEN_REFUSAL_CAP + 50 {
            record_refusal(&mut m, key(&format!("s{i}"), i), now, until);
            assert!(m.len() <= TOKEN_REFUSAL_CAP, "{} entries", m.len());
        }
        let last = key(&format!("s{}", TOKEN_REFUSAL_CAP + 49), 1);
        assert!(
            refusal_active(&mut m, &last, now),
            "a key past the cap backs off its type and scope"
        );
    }

    /// **#1676.** `insufficient_scope` is not a stale token: a fresh one carries
    /// the same scope, so nothing is evicted and nothing is resent. Neither is
    /// a 401 to a request whose `Authorization` the caller set: that token is
    /// not the client's to replace.
    ///
    /// REVERT-VERIFIED: retrying any 4xx, or replacing a caller's token, adds a fetch.
    #[tokio::test]
    async fn insufficient_scope_and_a_caller_token_are_not_retried_1676() {
        use std::sync::atomic::Ordering::SeqCst;
        let (addr, counts) =
            serve_rotating_token_producer(&["token-1"], 403, "insufficient_scope").await;
        let (client, oauth2) = client_1676(addr);
        let response = client
            .send_request(SbiRequest::get("/nudm-sdm/v2/imsi-1/am-data"))
            .await
            .expect("sent");
        assert_eq!(response.status, 403);
        assert_eq!(
            (
                counts.token_fetches.load(SeqCst),
                counts.producer_hits.load(SeqCst)
            ),
            (1, 1)
        );
        assert_eq!(
            oauth2.get_token(NfType::Udm, "nudm-sdm").await.unwrap(),
            "token-1"
        );

        let (addr, counts) = serve_rotating_token_producer(&["mine"], 401, "invalid_token").await;
        let (client, _) = client_1676(addr);
        let mut request = SbiRequest::get("/nudm-sdm/v2/imsi-1/am-data");
        request.http.set_header("Authorization", "Bearer mine");
        let response = client.send_request(request).await.expect("sent");
        assert_eq!(response.status, 401);
        assert_eq!(
            (
                counts.token_fetches.load(SeqCst),
                counts.producer_hits.load(SeqCst)
            ),
            (0, 1)
        );
    }

    /// **#1676 review M1.** Only `invalid_token` evicts: a 401 whose challenge has
    /// no `error` (RFC 6750 §3.1: the request lacked authentication) or
    /// `error="invalid_request"` is returned to the caller after one producer hit,
    /// with no token refetched and the cached token kept.
    ///
    /// REVERT-VERIFIED: resending on any 401 (the `invalid_token` comparison
    /// dropped) makes both cases two hits and two fetches.
    #[tokio::test]
    async fn a_401_other_than_invalid_token_is_returned_not_retried_1676() {
        use std::sync::atomic::Ordering::SeqCst;
        for error in ["", "invalid_request"] {
            let (addr, counts) = serve_rotating_token_producer(&["token-1"], 401, error).await;
            let (client, oauth2) = client_1676(addr);
            let response = client
                .send_request(SbiRequest::get("/nudm-sdm/v2/imsi-1/am-data"))
                .await
                .expect("sent");
            assert_eq!(response.status, 401, "{error:?}");
            assert_eq!(
                (
                    counts.token_fetches.load(SeqCst),
                    counts.producer_hits.load(SeqCst)
                ),
                (1, 1),
                "{error:?}: one hit, no refetch"
            );
            assert_eq!(
                oauth2.get_token(NfType::Udm, "nudm-sdm").await.unwrap(),
                "token-1",
                "{error:?}: the cached token is kept"
            );
        }
    }

    /// **#1779 review m1, superseded in part by #1964 (R31 M2).** Since #1766 a
    /// producer answers a token for another producer with 403 and
    /// `error="invalid_token"` (TS 29.500 §6.7.3 claims mismatch), and a token
    /// without the scope with 403 `insufficient_scope`. #1779 returned both
    /// without a refetch, on the ground that a fresh token does not fix either.
    /// Since nrfd pins a resource-scoped token's `aud` to the producers
    /// registered at mint time (#1964), a fresh token DOES fix a claims mismatch
    /// (§6.7.3: the consumer "may repeat the same request with a new OAuth 2.0
    /// access token"), so that case is retried once (covered by
    /// `a_403_claim_mismatch_evicts_the_token_and_resends_once_1964`, and bounded
    /// to once by `a_second_invalid_token_is_returned_not_retried_1676`).
    /// `insufficient_scope` still is not: a fresh token carries the same scope.
    ///
    /// REVERT-VERIFIED: with the eviction condition widened to any 403, the
    /// `insufficient_scope` case makes two hits and two fetches.
    #[tokio::test]
    async fn a_403_insufficient_scope_is_returned_not_retried_1779() {
        use std::sync::atomic::Ordering::SeqCst;
        let (addr, counts) =
            serve_rotating_token_producer(&["token-1"], 403, "insufficient_scope").await;
        let (client, oauth2) = client_1676(addr);
        let response = client
            .send_request(SbiRequest::get("/nudm-sdm/v2/imsi-1/am-data"))
            .await
            .expect("sent");
        assert_eq!(response.status, 403);
        assert_eq!(
            (
                counts.token_fetches.load(SeqCst),
                counts.producer_hits.load(SeqCst)
            ),
            (1, 1),
            "one hit, no refetch"
        );
        assert_eq!(
            oauth2.get_token(NfType::Udm, "nudm-sdm").await.unwrap(),
            "token-1",
            "the cached token is kept"
        );
    }

    #[test]
    fn bearer_challenge_error_reads_the_error_parameter_1676() {
        assert_eq!(
            bearer_challenge_error(r#"Bearer realm="x", error="invalid_token""#).as_deref(),
            Some("invalid_token")
        );
        assert_eq!(
            bearer_challenge_error(r#"bearer error=insufficient_scope"#).as_deref(),
            Some("insufficient_scope")
        );
        assert_eq!(bearer_challenge_error(r#"Bearer realm="x""#), None);
        assert_eq!(
            bearer_challenge_error(r#"Basic error="invalid_token""#),
            None
        );
    }

    /// **#1676, both peers.** This crate's own SBI server answers a bearer it
    /// cannot verify with 401 and `WWW-Authenticate: Bearer ... error="invalid_token"`
    /// (server.rs, RFC 6750 §3). The client reads that challenge as a stale token:
    /// it evicts token-1, fetches token-2 and resends once; the server refuses that
    /// too (its JWKS is empty), so the caller gets the 401 after exactly two fetches.
    ///
    /// REVERT-VERIFIED: with the `invalid_token` comparison changed, one fetch.
    #[tokio::test]
    async fn the_sbi_server_s_invalid_token_challenge_gets_one_fresh_token_1676() {
        use std::sync::atomic::Ordering::SeqCst;
        let (nrf, counts) = serve_rotating_token_producer(&[], 401, "invalid_token").await;
        let (listener, addr) = crate::test_support::bound_listener().into_parts();
        let mut cfg = crate::server::SbiServerConfig::new(addr);
        cfg.require_oauth2 = true;
        cfg.oauth2_jwks = Some(serde_json::json!({"keys": []}));
        let server = crate::server::SbiServer::on_listener(cfg, listener);
        server
            .start(|_req: SbiRequest| async { SbiResponse::with_status(200) })
            .await
            .expect("producer starts");
        for _ in 0..200 {
            if tokio::net::TcpStream::connect(addr).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let oauth2 = Arc::new(OAuth2Client::new(
            format!("http://{nrf}"),
            "amf-1676",
            NfType::Amf,
        ));
        let client =
            SbiClient::with_host_port("127.0.0.1", addr.port()).with_oauth2(oauth2, NfType::Udm);
        let response = client
            .send_request(SbiRequest::get("/nudm-sdm/v2/imsi-1/am-data"))
            .await
            .expect("sent");
        server.stop().await.expect("stop");
        assert_eq!(response.status, 401);
        assert!(response
            .http
            .get_header("WWW-Authenticate")
            .is_some_and(|v| v.contains("error=\"invalid_token\"")));
        assert_eq!(
            counts.token_fetches.load(SeqCst),
            2,
            "token-1 evicted on the challenge, token-2 fetched for the one resend"
        );
    }

    // --- sbi-09: randomized W3C traceparent trace-id / span-id ---

    #[test]
    fn test_trace_and_span_ids_are_random_and_nonzero() {
        // Two generated trace-ids/span-ids differ (random, not clock-derived)
        // and are never all-zero (W3C Trace Context requirement).
        let t1 = new_trace_id();
        let t2 = new_trace_id();
        assert_ne!(t1, t2, "successive trace-ids must differ");
        assert!(t1.iter().any(|&b| b != 0), "trace-id must not be all-zero");
        assert!(t2.iter().any(|&b| b != 0));

        let s1 = new_span_id();
        let s2 = new_span_id();
        assert_ne!(s1, s2, "successive span-ids must differ");
        assert!(s1.iter().any(|&b| b != 0), "span-id must not be all-zero");

        // Hex encodings are the W3C-mandated 32 / 16 chars.
        assert_eq!(hex::encode(t1).len(), 32);
        assert_eq!(hex::encode(s1).len(), 16);
    }

    // --- sbi-03: User-Agent on outbound requests ---

    /// Serve any path by echoing the request's `user-agent` header back in the
    /// JSON body. Returns the bound socket address.
    async fn serve_user_agent_echo() -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let io = hyper_util::rt::TokioIo::new(stream);
                    let svc = hyper::service::service_fn(move |req: hyper::Request<Incoming>| {
                        let ua = req
                            .headers()
                            .get("user-agent")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("<none>")
                            .to_string();
                        async move {
                            Ok::<_, std::convert::Infallible>(hyper::Response::new(
                                http_body_util::Full::new(bytes::Bytes::from(format!(
                                    r#"{{"user-agent":"{ua}"}}"#
                                ))),
                            ))
                        }
                    });
                    let _ = hyper::server::conn::http2::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection(io, svc)
                    .await;
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn test_user_agent_stamped_when_identity_set() {
        let addr = serve_user_agent_echo().await;
        let client = SbiClient::with_host_port("127.0.0.1", addr.port())
            .with_client_identity(NfType::Amf, "3fa85f64-5717-4562-b3fc-2c963f66afa6");

        let request = SbiRequest::get("/nudm-sdm/v2/imsi-1/am-data");
        let response = client.send_request(request).await.expect("request sent");
        let body = response.http.content.as_deref().expect("echo body");
        assert!(
            body.contains("AMF-3fa85f64-5717-4562-b3fc-2c963f66afa6"),
            "expected stamped User-Agent, got: {body}"
        );
    }

    #[tokio::test]
    async fn test_user_agent_absent_when_no_identity() {
        // Default client (no identity) emits no User-Agent (prior behaviour).
        let addr = serve_user_agent_echo().await;
        let client = SbiClient::with_host_port("127.0.0.1", addr.port());
        let request = SbiRequest::get("/nudm-sdm/v2/imsi-1/am-data");
        let response = client.send_request(request).await.expect("request sent");
        let body = response.http.content.as_deref().expect("echo body");
        assert!(
            body.contains("<none>"),
            "expected no User-Agent, got: {body}"
        );
    }

    #[tokio::test]
    async fn test_user_agent_caller_value_preserved() {
        let addr = serve_user_agent_echo().await;
        let client = SbiClient::with_host_port("127.0.0.1", addr.port())
            .with_client_identity(NfType::Amf, "amf-1");
        // A caller-supplied User-Agent is not overwritten.
        let request = SbiRequest::get("/nudm-sdm/v2/imsi-1/am-data")
            .with_header("User-Agent", "custom-agent/1.0");
        let response = client.send_request(request).await.expect("request sent");
        let body = response.http.content.as_deref().expect("echo body");
        assert!(
            body.contains("custom-agent/1.0"),
            "caller User-Agent should be preserved, got: {body}"
        );
    }

    #[tokio::test]
    async fn test_oauth2_explicit_header_not_overwritten() {
        let addr = serve_token_and_echo("nrf-token").await;
        let nrf_uri = format!("http://{addr}");
        let oauth2 = Arc::new(OAuth2Client::new(nrf_uri, "amf-instance-1", NfType::Amf));
        let client =
            SbiClient::with_host_port("127.0.0.1", addr.port()).with_oauth2(oauth2, NfType::Udm);

        // A caller-supplied Authorization header is respected (not replaced by
        // an NRF-acquired token).
        let request = SbiRequest::get("/nudm-sdm/v2/imsi-1/am-data")
            .with_header("Authorization", "Bearer caller-supplied");
        let response = client.send_request(request).await.expect("request sent");
        let body = response.http.content.as_deref().expect("echo body");
        assert!(
            body.contains("Bearer caller-supplied"),
            "caller header should be preserved, got: {body}"
        );
    }

    // --- helper-fn unit tests (sbi-04 / sbi-05) ---

    #[test]
    fn test_parse_connect_target() {
        let t = parse_connect_target("http://10.0.0.1:8080/x/y").unwrap();
        assert_eq!(t.scheme, UriScheme::Http);
        assert_eq!(t.host, "10.0.0.1");
        assert_eq!(t.port, 8080);

        // Default ports per scheme when the authority omits a port.
        assert_eq!(parse_connect_target("http://nrf").unwrap().port, 80);
        let s = parse_connect_target("https://nrf.local").unwrap();
        assert_eq!(s.scheme, UriScheme::Https);
        assert_eq!(s.port, 443);

        // A relative / schemeless target is rejected.
        assert!(parse_connect_target("/relative/path").is_err());
        assert!(parse_connect_target("http://:8080").is_err());
    }

    /// #2576: a refused target URI is named by its origin in the error, in
    /// Display and Debug, whatever refused it: the send itself, a query, or a
    /// redirect's `Location` or apiRoot.
    #[tokio::test]
    async fn a_refused_target_uri_is_never_quoted_2576() {
        let check = |err: SbiError, origin: &str| {
            for text in [err.to_string(), format!("{err:?}")] {
                assert!(text.contains(origin), "names {origin}: {text}");
                for secret in ["SECRET", "/cb", "k="] {
                    assert!(!text.contains(secret), "{secret} in {text}");
                }
            }
        };
        // The client connects before it parses the URI; nothing is ever sent.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let client = SbiClient::new(SbiClientConfig::new("127.0.0.1", port));
        for path in [
            "/cb/SECRET%token x",
            "/cb/SECRET?k=SECRET2 x",
            "/cb/SECRET\u{e9}\n",
        ] {
            let err = client
                .send_request(SbiRequest::post(path))
                .await
                .expect_err("refused");
            assert!(matches!(err, SbiError::InvalidUri(_)), "{err:?}");
            check(err, &format!("127.0.0.1:{port}"));
        }
        for location in [
            "http://10.0.0.1:x/cb/SECRET",
            "http://u:SECRET@10.0.0.1/cb/SECRET?k=1",
            "http://[::1/cb/SECRET",
        ] {
            let mut response = SbiResponse::with_status(307);
            response.http.set_header("location", location);
            let err = next_redirect(&response).expect_err(location);
            check(err, "redirect target");
        }
    }

    #[test]
    fn test_is_retryable_status() {
        assert!(is_retryable_status(429));
        assert!(is_retryable_status(503));
        assert!(!is_retryable_status(200));
        assert!(!is_retryable_status(404));
        assert!(!is_retryable_status(500));
    }

    #[test]
    fn test_parse_retry_after() {
        assert_eq!(parse_retry_after("1"), Some(Duration::from_secs(1)));
        assert_eq!(parse_retry_after(" 120 "), Some(Duration::from_secs(120)));
        // HTTP-date form is not parsed (no date dep) → None (caller backs off).
        assert_eq!(parse_retry_after("Wed, 21 Oct 2015 07:28:00 GMT"), None);
        assert_eq!(parse_retry_after("-3"), None);
    }

    #[test]
    fn test_retry_policy_default_is_dormant() {
        // The default client uses a single-attempt (dormant) retry policy.
        let client = SbiClient::with_host_port("127.0.0.1", 1);
        assert_eq!(client.retry.max_attempts, 1);
    }

    // --- test servers for redirect / retry ---

    /// Serve a fixed `status` with the supplied headers and body on every
    /// request. Counts the requests it received in `counter`.
    async fn serve_fixed(
        status: u16,
        headers: Vec<(String, String)>,
        body: &'static str,
        counter: Arc<AtomicUsize>,
    ) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        // #3704: an earlier test may have left this port held down.
        crate::context::global_context().clear_endpoint_failure("127.0.0.1", addr.port());
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let headers = headers.clone();
                let counter = counter.clone();
                tokio::spawn(async move {
                    let io = hyper_util::rt::TokioIo::new(stream);
                    let svc = hyper::service::service_fn(move |_req: hyper::Request<Incoming>| {
                        let headers = headers.clone();
                        let counter = counter.clone();
                        async move {
                            counter.fetch_add(1, Ordering::SeqCst);
                            let mut builder = hyper::Response::builder().status(status);
                            for (k, v) in &headers {
                                builder = builder.header(k.as_str(), v.as_str());
                            }
                            Ok::<_, std::convert::Infallible>(
                                builder
                                    .body(http_body_util::Full::new(bytes::Bytes::from(body)))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = hyper::server::conn::http2::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection(io, svc)
                    .await;
                });
            }
        });
        addr
    }

    /// Serve 200 echoing the request method + body. Counts requests.
    async fn serve_echo_method_body(counter: Arc<AtomicUsize>) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let counter = counter.clone();
                tokio::spawn(async move {
                    let io = hyper_util::rt::TokioIo::new(stream);
                    let svc = hyper::service::service_fn(move |req: hyper::Request<Incoming>| {
                        let counter = counter.clone();
                        let method = req.method().to_string();
                        async move {
                            counter.fetch_add(1, Ordering::SeqCst);
                            let body = req
                                .into_body()
                                .collect()
                                .await
                                .map(|c| c.to_bytes())
                                .unwrap_or_default();
                            let payload = format!(
                                r#"{{"method":"{method}","body":"{}"}}"#,
                                String::from_utf8_lossy(&body)
                            );
                            Ok::<_, std::convert::Infallible>(hyper::Response::new(
                                http_body_util::Full::new(bytes::Bytes::from(payload)),
                            ))
                        }
                    });
                    let _ = hyper::server::conn::http2::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection(io, svc)
                    .await;
                });
            }
        });
        addr
    }

    /// Serve 503 the first `fail_times` requests, then 200 (echoing body).
    async fn serve_503_then_ok(
        fail_times: usize,
        counter: Arc<AtomicUsize>,
    ) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let counter = counter.clone();
                tokio::spawn(async move {
                    let io = hyper_util::rt::TokioIo::new(stream);
                    let svc = hyper::service::service_fn(move |_req: hyper::Request<Incoming>| {
                        let counter = counter.clone();
                        async move {
                            let n = counter.fetch_add(1, Ordering::SeqCst);
                            let (status, body) = if n < fail_times {
                                (503u16, "unavailable")
                            } else {
                                (200u16, "ok")
                            };
                            Ok::<_, std::convert::Infallible>(
                                hyper::Response::builder()
                                    .status(status)
                                    .body(http_body_util::Full::new(bytes::Bytes::from(body)))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = hyper::server::conn::http2::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection(io, svc)
                    .await;
                });
            }
        });
        addr
    }

    // --- (a) a normal 200 request is unchanged ---

    #[tokio::test]
    async fn test_normal_request_single_call_unchanged() {
        let counter = Arc::new(AtomicUsize::new(0));
        let addr = serve_echo_method_body(counter.clone()).await;
        let client = SbiClient::with_host_port("127.0.0.1", addr.port());

        let request = SbiRequest::post("/nudm-sdm/v2/imsi-1/x").with_body("hello", "text/plain");
        let response = client.send_request(request).await.expect("request sent");
        assert_eq!(response.status, 200);
        let body = response.http.content.as_deref().unwrap();
        assert!(body.contains(r#""method":"POST""#), "got: {body}");
        assert!(body.contains(r#""body":"hello""#), "got: {body}");
        // Exactly one round-trip: no redirect, no retry.
        assert_eq!(counter.load(Ordering::SeqCst), 1);
    }

    // --- (b) a 307/308 with target-apiRoot is followed to the new root ---

    #[tokio::test]
    async fn test_redirect_307_honours_target_apiroot() {
        // Final producer: echoes the POST body at 200.
        let final_count = Arc::new(AtomicUsize::new(0));
        let final_addr = serve_echo_method_body(final_count.clone()).await;

        // Redirector: 307 with a *bogus* Location authority but a valid
        // 3gpp-Sbi-Target-apiRoot → success proves target-apiRoot is dialled.
        let redir_count = Arc::new(AtomicUsize::new(0));
        let redir_addr = serve_fixed(
            307,
            vec![
                (
                    "Location".to_string(),
                    "http://127.0.0.1:1/redirected".to_string(),
                ),
                (
                    "3gpp-Sbi-Target-apiRoot".to_string(),
                    format!("http://{final_addr}"),
                ),
            ],
            "redirecting",
            redir_count.clone(),
        )
        .await;

        // #1915: a cross-origin redirect is followed only on an explicit opt-in.
        let client = SbiClient::with_host_port("127.0.0.1", redir_addr.port())
            .with_target_policy(admit_all());
        let request =
            SbiRequest::post("/nudm-sdm/v2/imsi-1/x").with_body("payload-307", "text/plain");
        let response = client
            .send_request(request)
            .await
            .expect("redirect followed");

        assert_eq!(response.status, 200);
        let body = response.http.content.as_deref().unwrap();
        assert!(
            body.contains(r#""method":"POST""#),
            "method preserved: {body}"
        );
        assert!(body.contains("payload-307"), "body preserved: {body}");
        assert_eq!(redir_count.load(Ordering::SeqCst), 1);
        assert_eq!(final_count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn test_redirect_308_follows_location_without_apiroot() {
        let final_count = Arc::new(AtomicUsize::new(0));
        let final_addr = serve_echo_method_body(final_count.clone()).await;

        // 308 with only a Location (no target-apiRoot): dial Location's authority.
        let redir_count = Arc::new(AtomicUsize::new(0));
        let redir_addr = serve_fixed(
            308,
            vec![(
                "Location".to_string(),
                format!("http://{final_addr}/redirected"),
            )],
            "moved",
            redir_count.clone(),
        )
        .await;

        // #1915: a cross-origin redirect is followed only on an explicit opt-in.
        let client = SbiClient::with_host_port("127.0.0.1", redir_addr.port())
            .with_target_policy(admit_all());
        let response = client
            .send_request(SbiRequest::get("/nudm-sdm/v2/imsi-1/x"))
            .await
            .expect("redirect followed");
        assert_eq!(response.status, 200);
        assert_eq!(final_count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn test_redirect_budget_exhaustion_errors() {
        // Always 307 pointing back at itself → exceeds MAX_REDIRECTS.
        let count = Arc::new(AtomicUsize::new(0));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let self_loc = format!("http://{addr}/loop");
        let count2 = count.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let self_loc = self_loc.clone();
                let count2 = count2.clone();
                tokio::spawn(async move {
                    let io = hyper_util::rt::TokioIo::new(stream);
                    let svc = hyper::service::service_fn(move |_req: hyper::Request<Incoming>| {
                        let self_loc = self_loc.clone();
                        let count2 = count2.clone();
                        async move {
                            count2.fetch_add(1, Ordering::SeqCst);
                            Ok::<_, std::convert::Infallible>(
                                hyper::Response::builder()
                                    .status(307)
                                    .header("Location", self_loc.as_str())
                                    .body(http_body_util::Full::new(bytes::Bytes::from("loop")))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = hyper::server::conn::http2::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection(io, svc)
                    .await;
                });
            }
        });

        let client = SbiClient::with_host_port("127.0.0.1", addr.port());
        let err = client
            .send_request(SbiRequest::get("/x/v1/y"))
            .await
            .expect_err("redirect loop must error");
        assert!(matches!(err, SbiError::ClientError(_)), "got: {err:?}");
        // 1 initial + MAX_REDIRECTS follows = 4 round-trips.
        assert_eq!(count.load(Ordering::SeqCst), (MAX_REDIRECTS + 1) as usize);
    }

    // --- (c) max_attempts == 1 does not retry ---

    #[tokio::test]
    async fn test_max_attempts_one_does_not_retry() {
        let count = Arc::new(AtomicUsize::new(0));
        let addr = serve_fixed(503, vec![], "unavailable", count.clone()).await;
        // Default client: single attempt (dormant retry).
        let client = SbiClient::with_host_port("127.0.0.1", addr.port());
        let response = client
            .send_request(SbiRequest::get("/x/v1/y"))
            .await
            .expect("503 is returned, not retried");
        assert_eq!(response.status, 503);
        assert_eq!(count.load(Ordering::SeqCst), 1, "must not retry by default");
    }

    #[tokio::test]
    async fn test_retry_recovers_after_503() {
        let count = Arc::new(AtomicUsize::new(0));
        // 503 once, then 200.
        let addr = serve_503_then_ok(1, count.clone()).await;
        let client = SbiClient::with_host_port("127.0.0.1", addr.port()).with_retry_policy(
            RetryPolicy::with_max_attempts(3).with_base_backoff(Duration::from_millis(1)),
        );
        let response = client
            .send_request(SbiRequest::get("/x/v1/y"))
            .await
            .expect("retry recovers");
        assert_eq!(response.status, 200);
        assert_eq!(count.load(Ordering::SeqCst), 2, "one retry then success");
    }

    #[tokio::test]
    async fn test_retry_gives_up_after_budget() {
        let count = Arc::new(AtomicUsize::new(0));
        let addr = serve_fixed(503, vec![], "down", count.clone()).await;
        let client = SbiClient::with_host_port("127.0.0.1", addr.port()).with_retry_policy(
            RetryPolicy::with_max_attempts(2).with_base_backoff(Duration::from_millis(1)),
        );
        let response = client
            .send_request(SbiRequest::get("/x/v1/y"))
            .await
            .expect("returns last 503");
        assert_eq!(response.status, 503);
        assert_eq!(
            count.load(Ordering::SeqCst),
            2,
            "exactly max_attempts tries"
        );
    }

    // ── issue #63: the consumer client must not fail OPEN ──────────────────

    /// **The #63 fail-open fix.** When OAuth2 is configured but a token cannot be
    /// obtained, the request must FAIL rather than go out unauthenticated.
    ///
    /// The load-bearing assertion is the error KIND. Before this, token
    /// acquisition failure logged a warning and the request proceeded, so the
    /// caller saw whatever the target replied -- a success against a producer that
    /// does not enforce tokens, or a connection error. Either way the token
    /// failure was invisible. Now it surfaces as `AuthenticationFailed`, which is
    /// distinguishable from `ConnectionError` and cannot be mistaken for the
    /// target being down.
    #[tokio::test]
    async fn token_acquisition_failure_fails_the_request_not_the_authentication() {
        // Token endpoint on a closed port: acquisition cannot succeed.
        let oauth2 = std::sync::Arc::new(crate::oauth::OAuth2Client::new(
            "http://127.0.0.1:1",
            "amf-63-test",
            NfType::Amf,
        ));
        // The TARGET is also unreachable, deliberately: if the fix regressed, the
        // request would proceed and fail with ConnectionError instead, so the
        // assertion below distinguishes "refused to send" from "sent and failed".
        let client = SbiClient::with_host_port("127.0.0.1", 1).with_oauth2(oauth2, NfType::Udm);

        let result = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            client.send_request(SbiRequest::get("/nudm-sdm/v1/imsi-001010000000001/am-data")),
        )
        .await
        .expect("must not hang");

        let err = result.expect_err("a request with no obtainable token must fail");
        assert!(
            matches!(err, SbiError::AuthenticationFailed(_)),
            "the token failure must surface as AuthenticationFailed, not as a \
             transport error or a success: got {err:?}"
        );
        assert_eq!(
            err.status_code(),
            Some(401),
            "the surfaced error should map to 401"
        );
    }

    /// A client with NO OAuth2 configured is untouched: it still attempts the
    /// send. This is why the fail-closed change cannot break the default or E2E
    /// paths -- only a deployment that asked for authenticated SBI is affected.
    #[tokio::test]
    async fn a_client_without_oauth2_still_attempts_the_send() {
        let client = SbiClient::with_host_port("127.0.0.1", 1);
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            client.send_request(SbiRequest::get("/nudm-sdm/v1/imsi-001010000000001/am-data")),
        )
        .await
        .expect("must not hang");

        let err = result.expect_err("the target is closed, so the send fails");
        assert!(
            !matches!(err, SbiError::AuthenticationFailed(_)),
            "a client with no OAuth2 must not fail on authentication: got {err:?}"
        );
    }

    /// #65 acceptance: the query the client puts ON THE WIRE is percent-encoded.
    ///
    /// Asserted against the raw query string the peer received, not against a
    /// decoded param — the encode and decode halves are separate defects, and a
    /// test that encodes then decodes in-process passes even if both are wrong in
    /// the same way. Reserved characters must be absent from the wire form.
    ///
    /// The encoding itself landed in #101; this pins it from the wire side, which
    /// is what §5.2.10.2 actually constrains, and is the assertion the #65
    /// criterion asks for.
    #[tokio::test]
    async fn the_emitted_query_is_percent_encoded_on_the_wire() {
        let seen: Arc<StdMutex<Option<String>>> = Arc::new(StdMutex::new(None));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen_srv = seen.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let seen_srv = seen_srv.clone();
                tokio::spawn(async move {
                    let io = hyper_util::rt::TokioIo::new(stream);
                    let svc = hyper::service::service_fn(move |req: hyper::Request<Incoming>| {
                        let seen_srv = seen_srv.clone();
                        async move {
                            *seen_srv.lock().unwrap_or_else(|e| e.into_inner()) =
                                req.uri().query().map(|q| q.to_string());
                            Ok::<_, std::convert::Infallible>(
                                hyper::Response::builder()
                                    .status(204)
                                    .body(http_body_util::Full::new(bytes::Bytes::new()))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = hyper::server::conn::http2::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection(io, svc)
                    .await;
                });
            }
        });

        let client = SbiClient::with_host_port("127.0.0.1", addr.port());
        let mut request = SbiRequest::get("/nnrf-disc/v1/nf-instances");
        request
            .http
            .set_param("snssais", r#"[{"sst":1,"sd":"000001"}]"#);
        assert_eq!(
            client.send_request(request).await.expect("response").status,
            204
        );

        let query = seen
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .expect("the peer saw a query");
        assert_eq!(
            query, "snssais=%5B%7B%22sst%22%3A1%2C%22sd%22%3A%22000001%22%7D%5D",
            "the JSON value must arrive percent-encoded (TS 29.500 §5.2.10.2)"
        );
        for reserved in ['[', ']', '{', '}', '"'] {
            assert!(
                !query.contains(reserved),
                "{reserved:?} must not appear unencoded in the query, got {query}"
            );
        }
    }

    // ─── #65: overload reaction (TS 29.500 §6.4.2.2 / §6.5) ─────────────────

    /// An OCI header value at the given metric, with a declared validity so a
    /// recorded entry cannot outlive the test process.
    ///
    /// Conformant (TS 29.500 §5.2.3.2.9 makes `Period-of-Validity` mandatory),
    /// which since #273 also makes it shed-eligible at a default consumer. Use
    /// [`unbounded_oci_header`] for the non-conformant shape.
    fn oci_header(metric: u8) -> (String, String) {
        (
            custom_header::OCI.to_string(),
            format!(
                "Timestamp: 2026-01-01T00:00:00Z; Period-of-Validity: 30s; \
                 Overload-Reduction-Metric: {metric}"
            ),
        )
    }

    /// An OCI omitting the mandatory `Period-of-Validity` — the shape #273
    /// decided must never cause a local drop.
    fn unbounded_oci_header(metric: u8) -> (String, String) {
        (
            custom_header::OCI.to_string(),
            format!("Timestamp: 2026-01-01T00:00:00Z; Overload-Reduction-Metric: {metric}"),
        )
    }

    /// #65 acceptance, the default posture: after a 503 carrying OCI, the NEXT
    /// request is **rerouted to an alternate** rather than sent back into the
    /// overloaded producer (and rather than the caller getting a bare 503).
    ///
    /// The counters are the assertion: the primary is hit exactly once, and the
    /// alternate serves the second request. Asserting only on the second
    /// response's status would pass even if the request had gone to the primary
    /// and the primary had recovered.
    #[tokio::test]
    async fn a_503_with_oci_reroutes_the_next_request_to_an_alternate() {
        let primary_hits = Arc::new(AtomicUsize::new(0));
        let primary = serve_fixed(
            503,
            vec![oci_header(60)],
            "overloaded",
            primary_hits.clone(),
        )
        .await;
        let alt_hits = Arc::new(AtomicUsize::new(0));
        let alternate = serve_fixed(200, vec![], "served", alt_hits.clone()).await;

        let client = SbiClient::with_host_port("127.0.0.1", primary.port())
            .with_alternate_targets([("127.0.0.1", alternate.port())]);

        // First request: nothing is known yet, so it goes to the primary and the
        // caller sees its 503. This is the response that TEACHES the client.
        let first = client
            .send_request(SbiRequest::get("/nudm-sdm/v2/imsi-1/x"))
            .await
            .expect("a 503 is a response, not an error");
        assert_eq!(first.status, 503);
        assert_eq!(primary_hits.load(Ordering::SeqCst), 1);
        assert_eq!(alt_hits.load(Ordering::SeqCst), 0);

        // Second request: the OCI is live, so it must be rerouted.
        let second = client
            .send_request(SbiRequest::get("/nudm-sdm/v2/imsi-1/x"))
            .await
            .expect("rerouted request succeeds");
        assert_eq!(
            second.status, 200,
            "the second request must be served by the alternate, not answered 503"
        );
        assert_eq!(
            primary_hits.load(Ordering::SeqCst),
            1,
            "the overloaded producer must NOT be dialled again"
        );
        assert_eq!(
            alt_hits.load(Ordering::SeqCst),
            1,
            "the alternate must have served exactly the second request"
        );
    }

    /// #65 acceptance, the opt-in half: with shedding enabled and no alternate,
    /// the second request is **throttled locally** — it never reaches the wire.
    ///
    /// `primary_hits` staying at 1 is what proves abatement happened; a test that
    /// only asserted on the error would also pass if the request had been sent and
    /// 503'd again.
    #[tokio::test]
    async fn shedding_stops_the_next_request_from_being_sent_at_all() {
        let primary_hits = Arc::new(AtomicUsize::new(0));
        let primary = serve_fixed(
            503,
            // 100% reduction makes the probabilistic shed deterministic.
            vec![oci_header(100)],
            "overloaded",
            primary_hits.clone(),
        )
        .await;

        let client =
            SbiClient::with_host_port("127.0.0.1", primary.port()).with_overload_shedding();

        assert_eq!(
            client
                .send_request(SbiRequest::get("/x"))
                .await
                .expect("response")
                .status,
            503
        );
        assert_eq!(primary_hits.load(Ordering::SeqCst), 1);

        let err = client
            .send_request(SbiRequest::get("/x"))
            .await
            .expect_err("the second request must be shed");
        assert!(
            matches!(err, SbiError::OverloadShed(_)),
            "expected a local shed, got {err:?}"
        );
        assert_eq!(
            primary_hits.load(Ordering::SeqCst),
            1,
            "a shed request must never reach the producer"
        );
        // It still reports as 503 onward, so a caller relaying the failure is
        // unaffected by the distinction.
        assert_eq!(err.status_code(), Some(503));
    }

    /// #273 decision 1 — the INVERSION of #272's `the_default_client_records_oci_
    /// but_does_not_shed`, which asserted that a default client sent into a
    /// declared overload. It now sheds.
    ///
    /// The name is kept because it still describes what the test pins: a default
    /// client records an OCI, and what it does about it now depends on whether the
    /// OCI is conformant. Kept as ONE test over two producers rather than split,
    /// because the whole content of decision 1 is the CONTRAST between them — a
    /// split pair would let one half be deleted and the other still read as a
    /// complete guard on the default.
    ///
    /// `hits` is the load-bearing assertion in both halves. Asserting only on the
    /// returned error would pass if the request had been sent and 503'd again.
    #[tokio::test]
    async fn the_default_client_records_oci_but_does_not_shed() {
        // ── Half 1: a CONFORMANT OCI is abated against. §6.4.2.2 now happens in
        //    a default deployment, which is the substance of #65's complaint.
        let hits = Arc::new(AtomicUsize::new(0));
        let producer = serve_fixed(503, vec![oci_header(100)], "overloaded", hits.clone()).await;
        let client = SbiClient::with_host_port("127.0.0.1", producer.port());

        // The first request teaches the client: nothing is known yet, so it goes.
        assert_eq!(
            client
                .send_request(SbiRequest::get("/x"))
                .await
                .expect("the first request is always sent")
                .status,
            503
        );
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        for attempt in 0..3 {
            let err = client
                .send_request(SbiRequest::get("/x"))
                .await
                .expect_err("a default client must abate against a conformant 100% reduction");
            assert!(
                matches!(err, SbiError::OverloadShed(_)),
                "attempt {attempt}: expected a local shed, got {err:?}"
            );
        }
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "a shed request must never reach the producer"
        );
        assert!(
            client
                .overload_registry()
                .effective_oci(&client.config().base_uri(), Instant::now())
                .is_some(),
            "the OCI must be recorded, which is what the shedding decision reads"
        );

        // ── Half 2: an OCI omitting the mandatory Period-of-Validity is recorded
        //    but never shed against, at any metric. No shape of peer header can
        //    wedge a default consumer off a healthy NF.
        let loose_hits = Arc::new(AtomicUsize::new(0));
        let loose_producer = serve_fixed(
            503,
            vec![unbounded_oci_header(100)],
            "overloaded",
            loose_hits.clone(),
        )
        .await;
        let loose_client = SbiClient::with_host_port("127.0.0.1", loose_producer.port());

        for _ in 0..4 {
            let resp = loose_client
                .send_request(SbiRequest::get("/x"))
                .await
                .expect("an unbounded OCI must not fail a request locally");
            assert_eq!(resp.status, 503);
        }
        assert_eq!(
            loose_hits.load(Ordering::SeqCst),
            4,
            "every request must reach a producer whose OCI declared no validity"
        );
        assert!(
            loose_client
                .overload_registry()
                .effective_oci(&loose_client.config().base_uri(), Instant::now())
                .is_some(),
            "it is still RECORDED — reselection uses it, and a conformant \
             restatement supersedes it"
        );
    }

    /// #273: the operator's opt-out is real. With [`ShedPolicy::Never`] a default
    /// -conformant OCI at 100% still does not withhold a request.
    ///
    /// Exists because "the default changed" is only defensible if the previous
    /// behaviour remains reachable for an operator who needs it, and a switch with
    /// no test is a switch that rots.
    #[tokio::test]
    async fn an_operator_can_opt_out_of_shedding_entirely() {
        let hits = Arc::new(AtomicUsize::new(0));
        let producer = serve_fixed(503, vec![oci_header(100)], "overloaded", hits.clone()).await;

        let client =
            SbiClient::with_host_port("127.0.0.1", producer.port()).without_overload_shedding();
        for _ in 0..3 {
            assert_eq!(
                client
                    .send_request(SbiRequest::get("/x"))
                    .await
                    .expect("ShedPolicy::Never must never fail a request locally")
                    .status,
                503
            );
        }
        assert_eq!(
            hits.load(Ordering::SeqCst),
            3,
            "an opted-out client must send every request"
        );
        // Distinguishes opting out from the reaction being broken: the OCI was
        // recorded, so the machinery ran and the POLICY is what declined.
        assert!(client
            .overload_registry()
            .effective_oci(&client.config().base_uri(), Instant::now())
            .is_some());
    }

    /// #65: an OCI riding on a **success** response is recorded and acted on
    /// (TS 29.500 §6.4.3.2 — an OCI may accompany any response, not only a 503).
    ///
    /// Positive by construction: the alternate serving the second request is the
    /// only way this passes. The first version of this test asserted that a
    /// metric-0 OCI caused NO reroute, which passed with the whole reaction
    /// reverted — an absence is satisfied by a code path that never arrives.
    /// Recovery (metric 0 superseding a live reduction) is pinned in
    /// `overload::tests::metric_zero_supersedes_a_live_reduction`, where both
    /// states can be asserted.
    #[tokio::test]
    async fn an_oci_on_a_success_response_is_recorded_and_acted_on() {
        let primary_hits = Arc::new(AtomicUsize::new(0));
        // 200, not 503: the producer is serving requests AND asking for reduction.
        let primary = serve_fixed(200, vec![oci_header(100)], "served", primary_hits.clone()).await;
        let alt_hits = Arc::new(AtomicUsize::new(0));
        let alternate = serve_fixed(200, vec![], "alt", alt_hits.clone()).await;

        let client = SbiClient::with_host_port("127.0.0.1", primary.port())
            .with_alternate_targets([("127.0.0.1", alternate.port())]);

        assert_eq!(
            client
                .send_request(SbiRequest::get("/x"))
                .await
                .expect("first")
                .status,
            200
        );
        assert_eq!(primary_hits.load(Ordering::SeqCst), 1);

        client
            .send_request(SbiRequest::get("/x"))
            .await
            .expect("second");
        assert_eq!(
            alt_hits.load(Ordering::SeqCst),
            1,
            "an OCI on a 200 must still drive reselection"
        );
        assert_eq!(
            primary_hits.load(Ordering::SeqCst),
            1,
            "the producer that asked for 100% reduction must not be dialled again"
        );
    }

    /// #65: a `3gpp-Sbi-Binding` learned from a response is echoed back as
    /// `3gpp-Sbi-Routing-Binding` on the next request to that producer
    /// (TS 29.500 §6.12.2).
    ///
    /// The get/set helpers for both headers existed and had no caller; this is
    /// the consumer behaviour the spec actually asks for, and the reason the
    /// helpers are no longer dead.
    #[tokio::test]
    async fn a_learned_binding_is_echoed_on_the_next_request() {
        // Capture what the producer received on each request.
        let seen: Arc<StdMutex<Vec<Option<String>>>> = Arc::new(StdMutex::new(Vec::new()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen_srv = seen.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let seen_srv = seen_srv.clone();
                tokio::spawn(async move {
                    let io = hyper_util::rt::TokioIo::new(stream);
                    let svc = hyper::service::service_fn(move |req: hyper::Request<Incoming>| {
                        let seen_srv = seen_srv.clone();
                        async move {
                            let observed = req
                                .headers()
                                .get(custom_header::ROUTING_BINDING)
                                .and_then(|v| v.to_str().ok())
                                .map(|s| s.to_string());
                            seen_srv
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .push(observed);
                            Ok::<_, std::convert::Infallible>(
                                hyper::Response::builder()
                                    .status(200)
                                    .header(
                                        custom_header::BINDING,
                                        "bl=nf-set; nfset=set1.smfset.5gc.mnc012.mcc345",
                                    )
                                    .body(http_body_util::Full::new(bytes::Bytes::from("ok")))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = hyper::server::conn::http2::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection(io, svc)
                    .await;
                });
            }
        });

        let client = SbiClient::with_host_port("127.0.0.1", addr.port());
        client
            .send_request(SbiRequest::get("/x"))
            .await
            .expect("first");
        client
            .send_request(SbiRequest::get("/x"))
            .await
            .expect("second");

        let observed = seen.lock().unwrap_or_else(|e| e.into_inner()).clone();
        assert_eq!(observed.len(), 2);
        assert!(
            observed[0].is_none(),
            "nothing is known before the first response, so the first request \
             carries no routing binding"
        );
        assert_eq!(
            observed[1].as_deref(),
            Some("bl=nf-set; nfset=set1.smfset.5gc.mnc012.mcc345"),
            "the binding learned from the first response must be conveyed back"
        );
    }

    // --- A cached client outliving the runtime that drove its connection ---

    /// An HTTP/2 echo server on its OWN thread and runtime, so it outlives any
    /// client-side runtime a test creates and drops.
    fn serve_on_own_runtime() -> std::net::SocketAddr {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                tx.send(listener.local_addr().unwrap()).unwrap();
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        break;
                    };
                    tokio::spawn(async move {
                        let io = hyper_util::rt::TokioIo::new(stream);
                        let svc =
                            hyper::service::service_fn(|_req: hyper::Request<Incoming>| async {
                                Ok::<_, std::convert::Infallible>(hyper::Response::new(
                                    http_body_util::Full::new(bytes::Bytes::from_static(b"{}")),
                                ))
                            });
                        let _ = hyper::server::conn::http2::Builder::new(
                            hyper_util::rt::TokioExecutor::new(),
                        )
                        .serve_connection(io, svc)
                        .await;
                    });
                }
            });
        });
        rx.recv().unwrap()
    }

    /// The SBI client cache (`SbiContext::get_client`) is process-wide, but a
    /// pooled HTTP/2 connection is driven by a task spawned on whichever tokio
    /// runtime first dialled it. When that runtime is dropped — every
    /// `#[tokio::test]` has its own — the driver dies with it, and the cached
    /// sender must not be handed to the next runtime's request as if usable.
    #[test]
    fn a_connection_whose_driver_runtime_died_is_redialled_not_reused() {
        let addr = serve_on_own_runtime();
        // One pooled connection, so every round lands on the slot the
        // previous round's (now dead) runtime dialled.
        let client = Arc::new(SbiClient::new(
            SbiClientConfig::new(addr.ip().to_string(), addr.port()).with_pool_size(1),
        ));

        for round in 0..3 {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let c = client.clone();
            let res = rt.block_on(async move { c.send_request(SbiRequest::get("/x")).await });
            assert!(
                res.is_ok(),
                "round {round}: request on a fresh runtime failed: {:?}",
                res.err()
            );
            drop(rt);
        }
    }

    /// The race the previous test cannot hit by itself: the pooled sender is
    /// READY when picked (its driver runtime is alive), and that runtime dies
    /// before the request is handed over. The seam in `send_once` lets the test
    /// kill the runtime exactly there. Without the unsent-request redial the
    /// send fails with hyper's "dispatch task is gone"; with it the request is
    /// sent exactly once on a fresh connection.
    #[test]
    fn a_driver_dying_between_ready_check_and_send_is_redialled_once() {
        let addr = serve_on_own_runtime();
        let client = Arc::new(SbiClient::new(
            SbiClientConfig::new(addr.ip().to_string(), addr.port()).with_pool_size(1),
        ));

        // Runtime A dials the only pooled connection; its driver lives on A.
        let (kill_tx, kill_rx) = std::sync::mpsc::channel::<()>();
        let (dead_tx, dead_rx) = std::sync::mpsc::channel::<()>();
        let (dialled_tx, dialled_rx) = std::sync::mpsc::channel::<()>();
        let ca = client.clone();
        let a = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move { ca.send_request(SbiRequest::get("/a")).await })
                .expect("runtime A's own request");
            dialled_tx.send(()).unwrap();
            kill_rx.recv().unwrap();
            drop(rt);
            dead_tx.send(()).unwrap();
        });
        dialled_rx.recv().unwrap();

        // Runtime B picks that (still ready) connection; the hook then kills A.
        test_hooks::set_before_pooled_send(move || {
            kill_tx.send(()).unwrap();
            dead_rx.recv().unwrap();
        });
        let rt_b = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let cb = client.clone();
        let res = rt_b.block_on(async move { cb.send_request(SbiRequest::get("/b")).await });
        a.join().unwrap();
        assert!(
            res.is_ok(),
            "a request whose pooled connection died before it was sent must be \
             redialled and sent once: {:?}",
            res.err()
        );
    }

    // --- #1338: how a pooled connection's end is reported ---

    /// A one-connection HTTP/2 peer that answers every request 200 until
    /// `kill` fires, then drops the socket WITHOUT a GOAWAY. With `reset` the
    /// socket has `SO_LINGER = 0`, so the drop is a TCP RST instead of a FIN.
    async fn one_connection_peer(
        reset: bool,
    ) -> (std::net::SocketAddr, tokio::sync::oneshot::Sender<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (kill, killed) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            if reset {
                stream.set_linger(Some(Duration::ZERO)).unwrap();
            }
            let svc = hyper::service::service_fn(|_req: hyper::Request<Incoming>| async {
                Ok::<_, std::convert::Infallible>(hyper::Response::new(Full::new(Bytes::new())))
            });
            let conn =
                hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), svc);
            let mut conn = std::pin::pin!(conn);
            tokio::select! {
                _ = conn.as_mut() => {}
                _ = killed => {
                    // Keep reading for a moment first: closing a socket with
                    // unread bytes (the client's trailing WINDOW_UPDATE) makes
                    // Linux send RST, not FIN, and the "orderly close" test
                    // would then see a reset.
                    let _ = tokio::time::timeout(Duration::from_millis(200), conn.as_mut()).await;
                } // then drop the connection: no GOAWAY
            }
        });
        (addr, kill)
    }

    /// Watch the connection-end records for `peer`. The needle is
    /// `"with <peer> "`, so port 4567 never matches 45678. A watch, not
    /// `captured`: the shared capture buffer evicts under parallel trace output,
    /// and that is what made these tests flake (#1360).
    fn watch_conn_end(peer: &str) -> nextgcore_core::test_log::Watch {
        nextgcore_core::test_log::watch(format!("with {peer} "))
    }

    /// The watch's records, once at least one has arrived (5 s budget).
    async fn conn_end_records(watch: &nextgcore_core::test_log::Watch) -> Vec<String> {
        crate::test_support::poll_until(Duration::from_secs(5), Duration::from_millis(20), || {
            let found = watch.records();
            async move { (!found.is_empty()).then_some(found) }
        })
        .await
        .unwrap_or_default()
    }

    /// #1338: a peer that drops a pooled connection (EOF, no GOAWAY) is an
    /// orderly close: `debug`, naming the peer. It used to be the bare stderr
    /// line `HTTP/2 connection error: connection error`.
    #[tokio::test]
    async fn a_peer_closing_a_pooled_connection_is_logged_at_debug_with_the_peer() {
        assert!(
            nextgcore_core::test_log::init(),
            "premise: the capture logger"
        );
        let (addr, kill) = one_connection_peer(false).await;
        let peer = format!("127.0.0.1:{}", addr.port());
        let watch = watch_conn_end(&peer);
        let client = SbiClient::new(SbiClientConfig::new("127.0.0.1", addr.port()));
        let res = client
            .send_request(SbiRequest::get("/x"))
            .await
            .expect("served");
        assert_eq!(res.status, 200);
        let _ = kill.send(());

        let records = conn_end_records(&watch).await;
        assert_eq!(records.len(), 1, "one connection-end record: {records:?}");
        assert!(
            records[0].starts_with("DEBUG ")
                && records[0].contains(&format!("SBI client HTTP/2 connection with {peer}"))
                && records[0].contains("closed by peer"),
            "{records:?}"
        );
    }

    /// #1338: a genuine I/O error (the peer RESETS the connection) is `warn`,
    /// naming the peer and the cause hyper's own `Display` leaves out.
    #[tokio::test]
    async fn a_reset_pooled_connection_is_logged_at_warn_with_the_peer_and_cause() {
        assert!(
            nextgcore_core::test_log::init(),
            "premise: the capture logger"
        );
        let (addr, kill) = one_connection_peer(true).await;
        let peer = format!("127.0.0.1:{}", addr.port());
        let watch = watch_conn_end(&peer);
        let client = SbiClient::new(SbiClientConfig::new("127.0.0.1", addr.port()));
        let res = client
            .send_request(SbiRequest::get("/x"))
            .await
            .expect("served");
        assert_eq!(res.status, 200);
        let _ = kill.send(());

        let records = conn_end_records(&watch).await;
        assert_eq!(records.len(), 1, "one connection-end record: {records:?}");
        assert!(
            records[0].starts_with("WARN ")
                && records[0].contains(&format!("SBI client HTTP/2 connection with {peer} failed"))
                && records[0].contains("reset"),
            "{records:?}"
        );
    }

    /// #1338: a server that stops gracefully sends GOAWAY(NO_ERROR) before it
    /// closes; the client driver must not report that as a failure.
    #[tokio::test]
    async fn a_graceful_server_stop_is_not_logged_as_a_failure() {
        assert!(
            nextgcore_core::test_log::init(),
            "premise: the capture logger"
        );
        let (server, addr) =
            crate::test_support::sbi_server_on_free_port(|_req: SbiRequest| async {
                SbiResponse::with_status(200)
            })
            .await;
        let peer = format!("127.0.0.1:{}", addr.port());
        let watch = watch_conn_end(&peer);
        let client =
            SbiClient::new(SbiClientConfig::new("127.0.0.1", addr.port()).with_pool_size(1));
        let res = client
            .send_request(SbiRequest::get("/x"))
            .await
            .expect("served");
        assert_eq!(res.status, 200);
        server.stop().await.expect("stop");

        // The driver has seen the close once the pooled sender is no longer
        // ready; only then is the absence of a WARN meaningful.
        let closed = crate::test_support::poll_until(
            Duration::from_secs(5),
            Duration::from_millis(20),
            || {
                let pool = client.pool.clone();
                async move {
                    let slot = pool[0].lock().await;
                    (!slot
                        .connection
                        .as_ref()
                        .is_some_and(|s| s.sender.is_ready()))
                    .then_some(())
                }
            },
        )
        .await;
        assert!(
            closed.is_some(),
            "premise: the client saw the server go away"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
        let records = watch.records();
        assert!(
            records.iter().all(|r| !r.starts_with("WARN ")),
            "a GOAWAY(NO_ERROR) close is not a failure: {records:?}"
        );
    }

    /// #1338, the other half of the root cause: nothing on the SBI path ends an
    /// idle pooled connection. Neither end configures a hyper timer, so there is
    /// no keep-alive ping or idle timeout to fire. Characterisation, not a
    /// regression test: it passed before the fix too, and pins that the 7.5 s
    /// churn was not the client or the server dropping an idle connection.
    /// Idles past one full 7.5 s period.
    #[tokio::test]
    async fn an_idle_pooled_connection_to_the_sbi_server_stays_up_and_is_reused() {
        assert!(
            nextgcore_core::test_log::init(),
            "premise: the capture logger"
        );
        let (server, addr) =
            crate::test_support::sbi_server_on_free_port(|_req: SbiRequest| async {
                SbiResponse::with_status(200)
            })
            .await;
        let peer = format!("127.0.0.1:{}", addr.port());
        let watch = watch_conn_end(&peer);
        let client =
            SbiClient::new(SbiClientConfig::new("127.0.0.1", addr.port()).with_pool_size(1));
        let res = client
            .send_request(SbiRequest::get("/x"))
            .await
            .expect("served");
        assert_eq!(res.status, 200);

        tokio::time::sleep(Duration::from_millis(8_000)).await;

        {
            let slot = client.pool[0].lock().await;
            let state = slot
                .connection
                .as_ref()
                .expect("the slot holds a connection");
            assert!(
                state.sender.is_ready(),
                "the idle connection is still usable"
            );
        }
        let res = client
            .send_request(SbiRequest::get("/x"))
            .await
            .expect("served");
        assert_eq!(res.status, 200);
        let ended = watch.records();
        assert!(ended.is_empty(), "no connection to {peer} ended: {ended:?}");
        server.stop().await.expect("stop");
    }

    // ------------------------------------------------------------------
    // #1915: redirect and alternate targets are checked before any dial
    // ------------------------------------------------------------------

    fn only_host(host: &'static str) -> SbiTargetPolicy {
        Arc::new(move |t: &SbiTarget| {
            if t.host == host {
                Ok(())
            } else {
                Err(format!("{} is not {host}", t.host))
            }
        })
    }

    /// #1915: a redirect to a host the caller's policy refuses is never dialled,
    /// so the request and its Authorization never reach it; the request fails
    /// naming the refusal. The same redirect with a policy admitting the host is
    /// followed, so the zero is the policy's.
    #[tokio::test]
    async fn a_redirect_the_target_policy_refuses_is_never_dialled_1915() {
        let final_count = Arc::new(AtomicUsize::new(0));
        let final_addr = serve_echo_method_body(final_count.clone()).await;
        let redir_count = Arc::new(AtomicUsize::new(0));
        // `localhost` reaches the same listener as 127.0.0.1, so following it
        // would be observable on `final_count`.
        let redir = serve_fixed(
            307,
            vec![(
                "Location".to_string(),
                format!("http://localhost:{}/redirected", final_addr.port()),
            )],
            "redirecting",
            redir_count.clone(),
        )
        .await;
        let request = || {
            SbiRequest::post("/nudm-uecm/v1/imsi-1/registrations")
                .with_header("Authorization", "Bearer must-not-leave")
                .with_body("payload", "text/plain")
        };

        let refusing = SbiClient::with_host_port("127.0.0.1", redir.port())
            .with_target_policy(only_host("127.0.0.1"));
        let err = refusing.send_request(request()).await.unwrap_err();
        assert!(err.to_string().contains("refused"), "{err}");
        assert_eq!(
            final_count.load(Ordering::SeqCst),
            0,
            "the refused target is never dialled"
        );

        let admitting = SbiClient::with_host_port("127.0.0.1", redir.port())
            .with_target_policy(only_host("localhost"));
        let response = admitting.send_request(request()).await.expect("followed");
        assert_eq!(response.status, 200);
        assert_eq!(final_count.load(Ordering::SeqCst), 1);
    }

    /// #1915: an https client never follows a redirect to http (no downgrade),
    /// with or without a caller policy; https stays admissible.
    #[test]
    fn an_https_client_never_redirects_to_cleartext_1915() {
        let client = SbiClient::new(SbiClientConfig::new("udm.example", 443).with_https());
        let to = |scheme| ConnectTarget {
            scheme,
            host: "udm2.example".to_string(),
            port: 8443,
        };
        let err = client.check_target(&to(UriScheme::Http)).unwrap_err();
        assert!(err.contains("downgrade"), "{err}");
        assert!(client.check_target(&to(UriScheme::Https)).is_ok());
        let with_policy = client.with_target_policy(Arc::new(|_: &SbiTarget| Ok(())));
        assert!(with_policy.check_target(&to(UriScheme::Http)).is_err());
    }

    /// #1915: `without_redirects` hands the 307 back verbatim and dials nothing.
    #[tokio::test]
    async fn without_redirects_a_307_is_returned_not_followed_1915() {
        let final_count = Arc::new(AtomicUsize::new(0));
        let final_addr = serve_echo_method_body(final_count.clone()).await;
        let redir = serve_fixed(
            307,
            vec![(
                "Location".to_string(),
                format!("http://{final_addr}/redirected"),
            )],
            "redirecting",
            Arc::new(AtomicUsize::new(0)),
        )
        .await;
        let client = SbiClient::with_host_port("127.0.0.1", redir.port()).without_redirects();
        let response = client
            .send_request(SbiRequest::get("/nudm-sdm/v2/imsi-1/x"))
            .await
            .expect("a 307 is a response");
        assert_eq!(response.status, 307);
        assert_eq!(final_count.load(Ordering::SeqCst), 0);
    }

    /// #1915: the OCI alternate path runs the same check, so an alternate the
    /// policy refuses is never chosen and never dialled.
    #[tokio::test]
    async fn an_alternate_the_target_policy_refuses_is_never_dialled_1915() {
        let primary_hits = Arc::new(AtomicUsize::new(0));
        let primary = serve_fixed(
            503,
            vec![oci_header(60)],
            "overloaded",
            primary_hits.clone(),
        )
        .await;
        let alt_hits = Arc::new(AtomicUsize::new(0));
        let alternate = serve_fixed(200, vec![], "served", alt_hits.clone()).await;
        let client = SbiClient::with_host_port("127.0.0.1", primary.port())
            .with_alternate_targets([("localhost", alternate.port())])
            .with_target_policy(only_host("127.0.0.1"));

        let _ = client
            .send_request(SbiRequest::get("/nudm-sdm/v2/imsi-1/x"))
            .await;
        let _ = client
            .send_request(SbiRequest::get("/nudm-sdm/v2/imsi-1/x"))
            .await;
        assert_eq!(
            alt_hits.load(Ordering::SeqCst),
            0,
            "a refused alternate is never dialled"
        );
    }

    fn admit_all() -> SbiTargetPolicy {
        Arc::new(|_: &SbiTarget| Ok(()))
    }

    /// #1915, safe by default: with no target policy a cross-origin 307 (here
    /// another port) is handed back unfollowed and the other origin gets
    /// nothing; a same-origin redirect is still followed.
    #[tokio::test]
    async fn by_default_a_cross_origin_redirect_is_returned_not_followed_1915() {
        let other_count = Arc::new(AtomicUsize::new(0));
        let other = serve_echo_method_body(other_count.clone()).await;
        let redir = serve_fixed(
            307,
            vec![("Location".to_string(), format!("http://{other}/moved"))],
            "redirecting",
            Arc::new(AtomicUsize::new(0)),
        )
        .await;
        let client = SbiClient::with_host_port("127.0.0.1", redir.port());
        let response = client
            .send_request(
                SbiRequest::get("/nudm-sdm/v2/imsi-1/x")
                    .with_header("Authorization", "Bearer must-not-leave"),
            )
            .await
            .expect("a 307 is a response");
        assert_eq!(response.status, 307, "returned to the caller, not followed");
        assert_eq!(
            other_count.load(Ordering::SeqCst),
            0,
            "the other origin got nothing"
        );

        // Same origin (`127.1` is 127.0.0.1, same port): followed by default.
        let port = Arc::new(std::sync::atomic::AtomicU16::new(0));
        let seen = port.clone();
        let (server, addr) =
            crate::test_support::sbi_server_on_free_port(move |req: SbiRequest| {
                let port = seen.load(Ordering::SeqCst);
                async move {
                    if req.header.uri.starts_with("/start") {
                        SbiResponse::with_status(307)
                            .with_header("Location", format!("http://127.1:{port}/end"))
                    } else {
                        SbiResponse::with_status(200)
                    }
                }
            })
            .await;
        port.store(addr.port(), Ordering::SeqCst);
        let response = SbiClient::with_host_port("127.0.0.1", addr.port())
            .send_request(SbiRequest::get("/start"))
            .await
            .expect("same-origin redirect followed");
        assert_eq!(
            response.status, 200,
            "a same-origin redirect is followed by default"
        );
        server.stop().await.expect("stop");
    }

    /// #1915: end to end, an https client that receives a 307 to `http://`
    /// dials nothing there, with no policy (cross-origin, returned) and with an
    /// admit-all policy (the no-downgrade rule refuses it).
    #[tokio::test]
    async fn an_https_redirect_to_cleartext_dials_nothing_end_to_end_1915() {
        let key = rcgen::KeyPair::generate().expect("key");
        let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .expect("params")
            .self_signed(&key)
            .expect("cert");
        let dir = tempfile::Builder::new()
            .prefix("sbi-1915-")
            .tempdir()
            .expect("dir");
        let key_path = dir.path().join("key.pem");
        let cert_path = dir.path().join("cert.pem");
        std::fs::write(&key_path, key.serialize_pem()).unwrap();
        std::fs::write(&cert_path, cert.pem()).unwrap();
        let key_path = key_path.to_string_lossy().into_owned();
        let cert_path = cert_path.to_string_lossy().into_owned();

        let plain_count = Arc::new(AtomicUsize::new(0));
        let plain = serve_echo_method_body(plain_count.clone()).await;
        let location = format!("http://localhost:{}/downgraded", plain.port());
        let (server, addr) = crate::test_support::sbi_server_on_free_port_with(
            |addr| {
                crate::server::SbiServerConfig::new(addr)
                    .with_tls(key_path.clone(), cert_path.clone())
            },
            move |_req: SbiRequest| {
                let location = location.clone();
                async move { SbiResponse::with_status(307).with_header("Location", location) }
            },
        )
        .await;
        let https_client = || {
            let mut config = SbiClientConfig::new("localhost", addr.port()).with_https();
            config.ca_cert = Some(cert_path.clone());
            SbiClient::new(config)
        };
        let request = || {
            SbiRequest::get("/nudm-sdm/v2/imsi-1/x").with_header("Authorization", "Bearer secret")
        };

        let response = https_client()
            .send_request(request())
            .await
            .expect("the 307 itself arrives over TLS");
        assert_eq!(response.status, 307, "cross-origin: handed back");

        let err = https_client()
            .with_target_policy(admit_all())
            .send_request(request())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("downgrade"), "{err}");
        assert_eq!(
            plain_count.load(Ordering::SeqCst),
            0,
            "nothing reached the cleartext host"
        );
        server.stop().await.expect("stop");
    }

    /// #1915 review m1/m2: what a policy is handed is normalised. Userinfo is
    /// refused, `?`/`#` end the authority, IPv4 literals in any inet_aton form
    /// are dotted-quad, IPv6 is unbracketed with the scheme's default port.
    #[test]
    fn redirect_targets_are_normalised_before_any_policy_1915() {
        let t = |u: &str| parse_connect_target(u).map(|t| (t.host, t.port));
        assert!(t("http://good.example@127.0.0.1:80/x").is_err(), "userinfo");
        assert_eq!(
            t("http://127.1:8080/x").unwrap(),
            ("127.0.0.1".to_string(), 8080)
        );
        assert_eq!(t("http://0x7f.1/x").unwrap(), ("127.0.0.1".to_string(), 80));
        assert_eq!(
            t("http://2130706433:81").unwrap(),
            ("127.0.0.1".to_string(), 81)
        );
        assert_eq!(
            t("http://017700000001/").unwrap(),
            ("127.0.0.1".to_string(), 80)
        );
        assert_eq!(t("https://[::1]/x").unwrap(), ("::1".to_string(), 443));
        assert_eq!(
            t("https://[::1]:8443/x").unwrap(),
            ("::1".to_string(), 8443)
        );
        assert_eq!(
            t("http://UDM.Example.:7777?x").unwrap(),
            ("udm.example".to_string(), 7777)
        );
        assert!(t("http://127.0.0.1#@evil.example/x").is_ok_and(|(h, _)| h == "127.0.0.1"));
        assert!(t("http://[::1/x").is_err());
        assert!(
            t("http://1.2.3.4.5/x").is_ok_and(|(h, _)| h == "1.2.3.4.5"),
            "not an IPv4 literal"
        );
        assert_eq!(canonical_host("[FD00::1]"), "fd00::1");
    }

    /// **#1932.** An IPv4-mapped IPv6 address is unmapped before any policy sees
    /// it, so `[::ffff:127.0.0.1]` is `127.0.0.1` to an allow- or deny-list, and
    /// an unbracketed IPv6 literal in the authority is refused, never split into
    /// a host and a port.
    ///
    /// REVERT-VERIFIED: with `canonical_v6` returning `v6.to_string()`, the
    /// mapped assertions fail; with the unbracketed-colon refusal removed,
    /// `http://fd00::1:8080/x` parses to host `fd00::1` and the refusal
    /// assertions fail.
    #[test]
    fn redirect_targets_unmap_ipv4_and_refuse_unbracketed_ipv6_1932() {
        let t = |u: &str| parse_connect_target(u).map(|t| (t.host, t.port));
        assert_eq!(
            t("http://[::ffff:127.0.0.1]:8080/x").unwrap(),
            ("127.0.0.1".to_string(), 8080)
        );
        assert_eq!(
            t("https://[::FFFF:7f00:1]/x").unwrap(),
            ("127.0.0.1".to_string(), 443),
            "the hex spelling is the same address"
        );
        assert_eq!(canonical_host("[::ffff:10.0.0.1]"), "10.0.0.1");
        assert_eq!(canonical_host("::ffff:10.0.0.1"), "10.0.0.1");
        // Not mapped: kept as IPv6, loopback included.
        assert_eq!(t("http://[::1]/x").unwrap(), ("::1".to_string(), 80));
        assert_eq!(canonical_host("::1"), "::1");
        assert_eq!(
            t("http://[fd00::1]:9/").unwrap(),
            ("fd00::1".to_string(), 9)
        );
        // Unbracketed IPv6 in the authority: refused.
        for bad in [
            "http://fd00::1:8080/x",
            "http://fd00::1/x",
            "http://::1/x",
            "http://::ffff:127.0.0.1/x",
        ] {
            assert!(t(bad).is_err(), "{bad} must be refused");
        }
        // A host:port with one colon still parses.
        assert_eq!(t("http://udm:7777/").unwrap(), ("udm".to_string(), 7777));
    }
}
