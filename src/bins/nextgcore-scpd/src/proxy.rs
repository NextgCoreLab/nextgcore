//! SCP HTTP/2 Forwarding Engine (TS 29.500 §6.10)
//!
//! Real proxy data path for the SCP, replacing the former comment stubs in
//! `sbi_path.rs`:
//!
//! - **Model C** (indirect communication without delegated discovery): the
//!   consumer sets `3gpp-Sbi-Target-apiRoot`; the SCP opens an HTTP/2 client
//!   connection to that apiRoot and relays the request/response.
//! - **Model D** (indirect communication with delegated discovery): the
//!   consumer sets `3gpp-Sbi-Discovery-*` headers; the SCP queries the NRF
//!   (`nnrf-disc`), parses the SearchResult, selects a producer, forwards,
//!   and returns `3gpp-Sbi-Producer-Id` to the consumer.
//! - **Routing by a binding** (TS 29.500 §6.12): the SCP asks the NRF for the
//!   producers that a `3gpp-Sbi-Routing-Binding` names, when the request has no
//!   target or its target is not reachable.
//! - **Notifications to a default subscription** (TS 29.500 §6.10.3.3): the SCP
//!   selects the subscription and sends the notification to its callback URI.
//! - **The next hop** ([`crate::next_hop`]) is the producer, another SCP, or the SEPP
//!   for a producer in another PLMN.
//! - **Oci/Lci** (`3gpp-Sbi-Oci`, `3gpp-Sbi-Lci`) and all other end-to-end
//!   headers are propagated untouched in both directions.
//!
//! Header handling is case-insensitive throughout (hyper lowercases all
//! HTTP/2 header names on the wire). Hop-by-hop headers (RFC 9110 §7.6.1)
//! and the SCP-consumed `3gpp-Sbi-Target-apiRoot` / `3gpp-Sbi-Discovery-*` /
//! `3gpp-Sbi-Routing-Binding` headers are stripped before forwarding.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nextgcore_sbi::client::{SbiClient, SbiClientConfig};
use nextgcore_sbi::constants::{custom_header, discovery_header};
use nextgcore_sbi::message::{
    InvalidParam, ProblemDetails, SbiHttpMessage, SbiRequest, SbiResponse, UriComponents,
};
use nextgcore_sbi::oauth::{OAuth2Client, TokenRefusalCode};
use nextgcore_sbi::overload::ShedPolicy;
use nextgcore_sbi::security::{SbiProfile, TlsPaths, LAB_PROFILE_HINT};
use nextgcore_sbi::throttle::Outcome;
use nextgcore_sbi::types::{NfType, UriScheme};
use nextgcore_sbi::SbiError;

use crate::access_token::consumer_token_serves;
use crate::binding::{binding_queries, set_query, Members, ProducerQuery, MAX_QUERIES};
use crate::cache::BoundedCache;
use crate::circuit_breaker::{Admission, CircuitBreaker};
use crate::consumer_identity::{
    assertion_is_for_the_producer, claimed_consumer, Consumer, Own, Policy, Refusal, Sender,
};
use crate::location::absolute_location;
use crate::next_hop::{NextHop, NextHops, NoSepp, Plmn};
use crate::nrfs::{Nrf, Nrfs, Refused};
use crate::overload::{Overloaded, Peer, ProducerOverload, SetDecisions};
use crate::reselection::{no_retries, response_info_says, Attempts};
use crate::sbi_path::{
    class_of_notification_type, discovery_cache_key, parse_search_result,
    rank_default_subscriptions, rank_nf_service_endpoints, DiscoveryCache, EndpointSelectionError,
    NfInstanceCandidate, SelectedEndpoint, WantedSubscription,
};

/// Default upstream connect timeout (bounded per TS 29.500 §6.11 guidance).
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// Default upstream request timeout.
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Default hard ceiling on entries in each proxy cache (scpd-#102). Bounds the
/// peer-influenced discovery / client / circuit-breaker maps against slow-memory-growth
/// (TS 33.522 §4.2.3.3).
const DEFAULT_MAX_CACHE_ENTRIES: usize = 4096;
/// Default cache entry lifetime for the client / circuit-breaker
/// caches. The discovery cache keeps its own per-entry `validityPeriod` TTL.
const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(3600);
/// Default consecutive failures before a producer's circuit trips Open.
const DEFAULT_CIRCUIT_FAILURE_THRESHOLD: u32 = 5;
/// Default time a tripped circuit stays Open before admitting a probe.
const DEFAULT_CIRCUIT_OPEN_TIMEOUT: Duration = Duration::from_secs(30);
/// Fallback NF Instance ID claimed by the SCP when acquiring delegated OAuth2
/// access tokens (`nfInstanceId` in the TS 29.510 token request) if none is
/// configured. A stable value keeps NRF-side token bookkeeping coherent.
const DEFAULT_SCP_NF_INSTANCE_ID: &str = "nextgcore-scp";

/// Default SCP own-FQDN used to build the `Via` (relayed errors, §6.10.8.3),
/// `Server` (SCP-originated errors, §6.10.8.2) and loop-detection identity
/// (`SCP-<FQDN>`, §6.10.10.3) when none is configured.
const DEFAULT_SCP_FQDN: &str = "scp.5gc.local";

/// `Via` header name (RFC 9110 §7.6.3; reused for SCP loop detection /
/// relayed-error annotation per TS 29.500 §6.10.8.3 / §6.10.10.3).
const VIA_HEADER: &str = "Via";
/// `Server` header name (RFC 9110 §10.2.4; SCP-originated error identity,
/// TS 29.500 §6.10.8.2).
const SERVER_HEADER: &str = "Server";
/// `3gpp-Sbi-Max-Forward-Hops` header (TS 29.500 §5.2.3.2.14 / §6.10.10.2).
/// Not in `nextgcore_sbi::custom_header`; defined locally (additive, consumer-side).
const MAX_FORWARD_HOPS_HEADER: &str = "3gpp-Sbi-Max-Forward-Hops";
/// `WWW-Authenticate` response header (RFC 9110 §11.6.1) carrying the
/// producer's Bearer challenge (TS 29.500 §6.10.11.2.3).
const WWW_AUTHENTICATE_HEADER: &str = "WWW-Authenticate";

/// The path of a notification whose callback URI the SCP is to find
/// (TS 29.500 §6.10.2.4).
const DEFAULT_SUBSCRIPTION_PATH: &str = "/scp-default-sub-notify-uri";

/// Query parameters the SCP consumes internally and MUST NOT forward to the
/// producer. `ck` is the cache-key (TS 29.500 §6.10.2.6); the list is a const
/// so future SCP-internal params can be added in one place (scpd-05).
const SCP_INTERNAL_PARAMS: &[&str] = &["ck"];

/// Hop-by-hop headers that must not be forwarded by a proxy
/// (RFC 9110 §7.6.1; `host`/`content-length` are recomputed by the client).
const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
];

/// SCP proxy configuration.
#[derive(Debug, Clone)]
pub struct ScpProxyConfig {
    /// NRF base URI for Model D delegated discovery
    /// (e.g. `http://127.0.0.1:7777`). When unset, Model D requests are
    /// rejected with 503.
    pub nrf_uri: Option<String>,
    /// Further NRFs that a consumer may name in `3gpp-Sbi-Nrf-Uri` (TS 29.500 §6.10.3.2).
    /// It may also name `nrf_uri`, and no other is ever asked.
    pub other_nrf_uris: Vec<String>,
    /// Upstream connect timeout.
    pub connect_timeout: Duration,
    /// Upstream request timeout.
    pub request_timeout: Duration,
    /// The SCP's own NF Instance ID, sent as `nfInstanceId` in delegated
    /// OAuth2 token requests to the NRF (TS 29.510 §6.3). When `None`, a
    /// stable default (`DEFAULT_SCP_NF_INSTANCE_ID`) is used.
    pub nf_instance_id: Option<String>,
    /// The SCP's own FQDN/identity, used to build `Via` (relayed errors,
    /// §6.10.8.3), `Server` (SCP-originated errors, §6.10.8.2) and the
    /// loop-detection identity `SCP-<FQDN>` (§6.10.10.3). Defaults to
    /// [`DEFAULT_SCP_FQDN`].
    pub own_fqdn: String,
    /// Which targets are reached through a SEPP or another SCP, and where these are
    /// (TS 29.500 §6.10.2.3). By default every target is connected to directly.
    pub next_hops: NextHops,
    /// Hard ceiling on entries in each proxy cache (client pools, discovery cache,
    /// circuit breakers) — scpd-#102.
    pub max_cache_entries: usize,
    /// Lifetime of a client / circuit-breaker cache entry. The
    /// discovery cache keeps its own per-entry `validityPeriod` TTL.
    pub cache_ttl: Duration,
    /// Consecutive failures before a producer's circuit trips Open.
    pub circuit_failure_threshold: u32,
    /// Time a tripped circuit stays Open before admitting a probe.
    pub circuit_open_timeout: Duration,
    /// The CAs (DER) that issue the NFs' certificates for signing Client
    /// Credentials Assertions, `scp.sbi.oauth2.cca_trust_anchors`. With them the
    /// SCP verifies a consumer's assertion itself; `None` means it cannot, see
    /// [`crate::consumer_identity`].
    pub cca_trust_anchors: Option<Vec<Vec<u8>>>,
    /// Maximum producers a single Model D request may be forwarded to before the
    /// SCP gives up (scpd-#209). `1` disables reselection; the default `3` bounds
    /// the fan-out so one consumer request cannot walk a large `SearchResult`.
    /// Clamped to at least 1. Only reached on a *provably undelivered* forward, so
    /// this is not a retry budget for a producer that answered.
    pub max_producer_attempts: usize,
    /// The SBI security profile the forwarding client follows (#1868,
    /// TS 33.501 §13.1.0). Under [`SbiProfile::Production`] every forwarded
    /// request goes over `https` with [`Self::forward_tls`]; a target whose
    /// apiRoot is `http` is refused, never dialled, so a consumer's bearer (Model
    /// C) or a delegated one (Model D) cannot leave the SCP in cleartext. Under
    /// [`SbiProfile::Dev`] the target's own scheme is used, as before. Defaults to
    /// [`SbiProfile::resolve`].
    pub sbi_profile: SbiProfile,
    /// The TLS material the forwarding client uses under production: the profile
    /// CA verifies the producer and the SCP's own client certificate is presented
    /// to it (mTLS, TS 33.501 §13.1.0). Defaults to [`TlsPaths::from_env`], the
    /// same files and `NEXTGCORE_SBI_TLS_*` overrides every NF dials peers with.
    pub forward_tls: TlsPaths,
}

/// Default number of producers one Model D request may be forwarded to
/// (scpd-#209): the selected one plus two alternates.
const DEFAULT_MAX_PRODUCER_ATTEMPTS: usize = 3;

impl Default for ScpProxyConfig {
    fn default() -> Self {
        Self {
            nrf_uri: None,
            other_nrf_uris: Vec::new(),
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            nf_instance_id: None,
            own_fqdn: DEFAULT_SCP_FQDN.to_string(),
            next_hops: NextHops::default(),
            max_cache_entries: DEFAULT_MAX_CACHE_ENTRIES,
            cache_ttl: DEFAULT_CACHE_TTL,
            circuit_failure_threshold: DEFAULT_CIRCUIT_FAILURE_THRESHOLD,
            circuit_open_timeout: DEFAULT_CIRCUIT_OPEN_TIMEOUT,
            cca_trust_anchors: None,
            max_producer_attempts: DEFAULT_MAX_PRODUCER_ATTEMPTS,
            sbi_profile: SbiProfile::resolve(),
            forward_tls: TlsPaths::from_env(),
        }
    }
}

/// A parsed `apiRoot` per TS 29.501 §4.4.1:
/// `scheme://host[:port][/deployment-prefix]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiRoot {
    pub scheme: UriScheme,
    pub host: String,
    pub port: u16,
    /// Optional deployment-specific path prefix (leading `/`, no trailing).
    pub prefix: String,
}

impl ApiRoot {
    /// Parse an apiRoot URI. Rejects anything without an `http`/`https`
    /// scheme or with an empty/invalid authority.
    pub fn parse(uri: &str) -> Result<Self, String> {
        let uri = uri.trim();
        let (scheme, rest) = if let Some(rest) = uri.strip_prefix("https://") {
            (UriScheme::Https, rest)
        } else if let Some(rest) = uri.strip_prefix("http://") {
            (UriScheme::Http, rest)
        } else {
            return Err(format!("apiRoot has no http/https scheme: {uri}"));
        };

        let (authority, path) = match rest.split_once('/') {
            Some((a, p)) => (a, format!("/{p}")),
            None => (rest, String::new()),
        };
        if authority.is_empty() {
            return Err(format!("apiRoot has empty authority: {uri}"));
        }

        let (host, port) = match authority.rsplit_once(':') {
            // Avoid mis-parsing a bare IPv6 literal as host:port
            Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => {
                let port: u16 = p
                    .parse()
                    .map_err(|_| format!("apiRoot has invalid port: {uri}"))?;
                (h.to_string(), port)
            }
            _ => {
                let default_port = match scheme {
                    UriScheme::Https => 443,
                    UriScheme::Http => 80,
                };
                (authority.to_string(), default_port)
            }
        };

        Ok(Self {
            scheme,
            host,
            port,
            prefix: path.trim_end_matches('/').to_string(),
        })
    }

    /// Canonical `scheme://host:port[/prefix]` form.
    pub fn to_uri(&self) -> String {
        format!("{}{}", self.authority_key(), self.prefix)
    }

    /// `scheme://host:port`, the client-cache and circuit-breaker key. An IPv6 host
    /// is bracketed whether or not it was given so (RFC 3986 §3.2.2, #1298): an
    /// unbracketed `fd00::1` made `http://fd00::1:8080`, no valid URI, and gave the
    /// same producer a second key.
    pub fn authority_key(&self) -> String {
        format!(
            "{}://{}",
            self.scheme,
            nextgcore_sbi::uri_encode::uri_authority(&self.host, self.port)
        )
    }
}

/// The access token to request for the consumer (TS 33.501 §13.4.1.3.2). It takes
/// the place of an `Authorization` header the consumer sent.
#[derive(Clone)]
struct TokenGrant {
    /// The NF Service Consumer that sent the request, as established by
    /// [`Sender::of`].
    consumer: Consumer,
    wanted: WantedToken,
}

/// What a request needs an access token for.
#[derive(Clone)]
struct WantedToken {
    /// NF type of the discovered producer: the token's `targetNfType`.
    target_nf_type: NfType,
    /// `3gpp-Sbi-Access-Scope` when the consumer sent it, else the scope the
    /// request needs ([`delegated_token_scope`]).
    scope: String,
    /// The client for the NRF to request it from.
    oauth2: Arc<OAuth2Client>,
}

/// The answer to a request with delegated discovery whose consumer was not accepted. For a
/// request that needs a token (TS 29.500 §6.10.11.2.2): 400 `MISSING_ACCESS_TOKEN_INFO`
/// naming the header when the request does not say who the consumer is, 403
/// `ACCESS_TOKEN_DENIED` when it says so without proof. For any other: 400
/// `INVALID_CLIENT`, as an NRF answers it (TS 29.510 Table 6.2.3.2.3.1-3).
fn identity_refusal_response(refusal: &Refusal, needs_token: bool) -> SbiResponse {
    match refusal {
        Refusal::MissingInfo { header, reason } => {
            let mut problem = ProblemDetails::with_status(400)
                .with_title("Bad Request")
                .with_detail(format!(
                    "SCP cannot request an access token for the consumer: {header} is missing or \
                     invalid"
                ))
                .with_cause("MISSING_ACCESS_TOKEN_INFO");
            problem.invalid_params = Some(vec![InvalidParam {
                param: (*header).to_string(),
                reason: Some((*reason).to_string()),
            }]);
            SbiResponse::with_status(400).with_problem(&problem)
        }
        Refusal::NotShown(why) if !needs_token => problem_response(
            400,
            "Bad Request",
            &format!("SCP did not ask for a producer for the consumer: {why}"),
            "INVALID_CLIENT",
        ),
        Refusal::NotShown(why) => problem_response(
            403,
            "Forbidden",
            &format!("SCP did not request an access token for the consumer: {why}"),
            "ACCESS_TOKEN_DENIED",
        ),
    }
}

/// Map a `3gpp-Sbi-Discovery-target-nf-type` header value (e.g. `"UDM"`,
/// case-insensitive) to an [`NfType`] for OAuth2 token scoping. Mirrors
/// [`NfType::to_str`]; unknown values yield `None` (the SCP then forwards
/// without minting a token rather than guessing a wrong audience).
pub(crate) fn nf_type_from_str(s: &str) -> Option<NfType> {
    let upper = s.trim().to_ascii_uppercase();
    let nf = match upper.as_str() {
        "NRF" => NfType::Nrf,
        "UDM" => NfType::Udm,
        "AMF" => NfType::Amf,
        "SMF" => NfType::Smf,
        "AUSF" => NfType::Ausf,
        "NEF" => NfType::Nef,
        "PCF" => NfType::Pcf,
        "SMSF" => NfType::Smsf,
        "NSSF" => NfType::Nssf,
        "UDR" => NfType::Udr,
        "LMF" => NfType::Lmf,
        "GMLC" => NfType::Gmlc,
        "5G_EIR" => NfType::FiveGEir,
        "SEPP" => NfType::Sepp,
        "UPF" => NfType::Upf,
        "N3IWF" => NfType::N3iwf,
        "AF" => NfType::Af,
        "UDSF" => NfType::Udsf,
        "BSF" => NfType::Bsf,
        "CHF" => NfType::Chf,
        "NWDAF" => NfType::Nwdaf,
        "PCSCF" => NfType::Pcscf,
        "CBCF" => NfType::Cbcf,
        "HSS" => NfType::Hss,
        "UCMF" => NfType::Ucmf,
        "SCP" => NfType::Scp,
        "NSSAAF" => NfType::Nssaaf,
        "MFAF" => NfType::Mfaf,
        // #1680: TS 29.510 spells it MB_SMF; "MBSMF" is accepted on input only.
        "MB_SMF" | "MBSMF" => NfType::Mbsmf,
        "MBSTF" => NfType::Mbstf,
        "PANF" => NfType::Panf,
        "TSCTSF" => NfType::Tsctsf,
        "EASDF" => NfType::Easdf,
        "EES" => NfType::Ees,
        "DCCF" => NfType::Dccf,
        "NSACF" => NfType::Nsacf,
        "PKMF" => NfType::Pkmf,
        "MNPF" => NfType::Mnpf,
        "SMSF_5G" => NfType::Smsf5G,
        "SENF" => NfType::Senf,
        "NSWOF" => NfType::Nswof,
        _ => return None,
    };
    Some(nf)
}

/// Case-insensitive header lookup on a plain header map (used for forwardable
/// request headers, which are a bare `HashMap` rather than an `SbiHttpMessage`).
fn header_get<'a>(headers: &'a HashMap<String, String>, name: &str) -> Option<&'a String> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v)
}

/// Case-insensitive header set on a plain header map: removes any case-variant
/// of `name` then inserts `value` under `name`.
fn header_set(headers: &mut HashMap<String, String>, name: &str, value: String) {
    headers.retain(|k, _| !k.eq_ignore_ascii_case(name));
    headers.insert(name.to_string(), value);
}

/// True for SCP-internal query params that must never reach the producer
/// (currently just the `ck` cache-key, TS 29.500 §6.10.2.6).
fn is_scp_internal_param(name: &str) -> bool {
    SCP_INTERNAL_PARAMS
        .iter()
        .any(|p| name.eq_ignore_ascii_case(p))
}

/// True when a `WWW-Authenticate` challenge on the response names the `Bearer`
/// scheme (TS 29.500 §6.10.11.2.3 token-retry trigger).
fn www_authenticate_is_bearer(response: &SbiResponse) -> bool {
    response
        .http
        .get_header(WWW_AUTHENTICATE_HEADER)
        .map(|v| v.to_ascii_lowercase().contains("bearer"))
        .unwrap_or(false)
}

/// True when a producer's answer says that the producer as a whole takes no more
/// requests: 503, unless its cause names another error, or 429 with a time to wait
/// (TS 29.500 §6.4.2). Any other error is the answer to one request and says nothing
/// about the next.
pub(crate) fn shows_overload(response: &SbiResponse) -> bool {
    match Outcome::of(response) {
        Outcome::Rejected(_) => {
            response.status == 503 || response.http.get_header("Retry-After").is_some()
        }
        Outcome::Accepted | Outcome::TimedOut => false,
    }
}

/// A request that a circuit breaker admitted. It ends with [`Self::record`]. When it is
/// dropped before, as when the consumer goes away, a probe makes room for the next one. A
/// consumer that waits for less than [`ScpProxyConfig::connect_timeout`] would hide that the
/// producer is not there, so the connection is then tried to the end without it.
struct CircuitPermit {
    breaker: Arc<Mutex<CircuitBreaker>>,
    admission: Admission,
    recorded: bool,
    /// Of the endpoint, once the request is sent with it.
    client: Option<Arc<SbiClient>>,
}

impl CircuitPermit {
    fn record(mut self, success: bool) {
        self.recorded = true;
        self.breaker
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .record(self.admission, success);
    }
}

impl Drop for CircuitPermit {
    fn drop(&mut self) {
        if self.recorded {
            return;
        }
        let admission = self.admission;
        let mut breaker = self.breaker.lock().unwrap_or_else(|p| p.into_inner());
        let runtime = tokio::runtime::Handle::try_current();
        let (Some(client), Ok(runtime)) = (self.client.take(), runtime) else {
            return breaker.release(admission);
        };
        if breaker.start_check(admission) {
            let breaker = self.breaker.clone();
            runtime.spawn(async move {
                let reached = client.reach().await;
                if let Err(e) = &reached {
                    log::info!("SCP: a consumer gave up, and the producer is not there: {e}");
                }
                let mut breaker = breaker.lock().unwrap_or_else(|p| p.into_inner());
                breaker.end_check(admission, reached.is_ok());
            });
        }
    }
}

/// Whether an error says that the resource moved to the producer that answered
/// (`context-transferred=true`, TS 29.500 §5.2.3.3.8).
fn context_transferred(response: &SbiResponse) -> bool {
    response.status >= 400 && response_info_says(response, "context-transferred")
}

/// The listener of the SCP hands over request bodies as they came: the SCP sends
/// them on and reads none (TS 29.500 §6.10.2.4).
pub fn unread_request_bodies(
    mut config: nextgcore_sbi::server::SbiServerConfig,
) -> nextgcore_sbi::server::SbiServerConfig {
    config.raw_body = true;
    config
}

/// Parse a `3gpp-Sbi-Max-Forward-Hops` value (TS 29.500 §5.2.3.2.14), e.g.
/// `5; nodetype=scp`, into `(hop_count, nodetype)`. Returns `None` when the
/// leading hop count is not a number.
fn parse_max_forward_hops(value: &str) -> Option<(u32, Option<String>)> {
    let mut parts = value.split(';');
    let count = parts.next()?.trim().parse::<u32>().ok()?;
    let mut nodetype = None;
    for p in parts {
        if let Some((k, v)) = p.split_once('=') {
            if k.trim().eq_ignore_ascii_case("nodetype") {
                nodetype = Some(v.trim().to_string());
            }
        }
    }
    Some((count, nodetype))
}

/// How many further SCPs the request may go through (TS 29.500 §6.10.10.2). `None` when it
/// does not say so.
fn scp_hops_left(headers: &HashMap<String, String>) -> Option<u32> {
    let (count, nodetype) = parse_max_forward_hops(header_get(headers, MAX_FORWARD_HOPS_HEADER)?)?;
    nodetype
        .is_none_or(|nodetype| nodetype.eq_ignore_ascii_case("scp"))
        .then_some(count)
}

/// `<x>` of a `3gpp-Sbi-Discovery-<x>` header name, in lower case: the name of the
/// nnrf-disc query parameter it stands for (TS 29.500 §6.10.3.2, TS 29.510
/// §6.2.3.2.3). `None` for any other header.
fn discovery_factor(header: &str) -> Option<String> {
    let prefix = header.get(..discovery_header::PREFIX.len())?;
    let factor = &header[prefix.len()..];
    (prefix.eq_ignore_ascii_case(discovery_header::PREFIX) && !factor.is_empty())
        .then(|| factor.to_ascii_lowercase())
}

/// Every discovery factor of a request, by nnrf-disc parameter name.
fn discovery_factors(http: &SbiHttpMessage) -> BTreeMap<String, String> {
    http.headers
        .iter()
        .filter_map(|(name, value)| Some((discovery_factor(name)?, value.trim().to_string())))
        .collect()
}

/// A producer found by discovery, with the identifiers the SCP surfaces to the
/// consumer.
#[derive(Debug, Clone)]
struct DiscoveredProducer {
    target: ApiRoot,
    nf_instance_id: String,
    service_instance_id: Option<String>,
    nf_set_ids: Vec<String>,
    service_set_id: Option<String>,
    nf_group_id: Option<String>,
    /// `plmnList` of its profile.
    plmns: Vec<Plmn>,
    /// For a default subscription, the path to send the notification to.
    callback_path: Option<String>,
}

impl From<SelectedEndpoint<'_>> for DiscoveredProducer {
    fn from(selected: SelectedEndpoint<'_>) -> Self {
        let service = selected.service;
        Self {
            target: ApiRoot {
                scheme: service.scheme,
                host: service.host.clone(),
                port: service.port,
                prefix: service.prefix.clone(),
            },
            nf_instance_id: selected.candidate.nf_instance_id.clone(),
            service_instance_id: service.service_instance_id.clone(),
            nf_set_ids: selected.candidate.nf_set_ids.clone(),
            service_set_id: service.service_set_ids.first().cloned(),
            nf_group_id: selected.candidate.nf_group_id.clone(),
            plmns: selected.candidate.plmns.clone(),
            callback_path: selected.callback_path.map(str::to_string),
        }
    }
}

impl DiscoveredProducer {
    /// The value of `3gpp-Sbi-Producer-Id` (TS 29.500 §5.2.3.2.8). `None` without an
    /// NF instance ID, which it must have.
    fn producer_id(&self) -> Option<String> {
        if self.nf_instance_id.is_empty() {
            return None;
        }
        let mut value = format!("nfinst={}", self.nf_instance_id);
        for (name, id) in [
            ("nfservinst", self.service_instance_id.as_deref()),
            ("nfset", self.nf_set_ids.first().map(String::as_str)),
            ("nfserviceset", self.service_set_id.as_deref()),
        ] {
            if let Some(id) = id.filter(|id| !id.is_empty()) {
                value.push_str(&format!("; {name}={id}"));
            }
        }
        Some(value)
    }
}

/// What the SCP decided about the target, carried into the response relay because
/// the fix-ups it owes the consumer depend on it (TS 29.500 §6.10.3.4 / §6.10.4).
#[derive(Debug, Default, Clone, Copy)]
struct RelayContext<'a> {
    /// The `3gpp-Sbi-Producer-Id` value to surface, when the SCP has one.
    producer_id: Option<&'a str>,
    /// The producer's NF group id for `3gpp-Sbi-Target-Nf-Group-Id`.
    group_id: Option<&'a str>,
    /// True when the **SCP** chose the producer rather than the consumer naming it in
    /// `3gpp-Sbi-Target-apiRoot`.
    ///
    /// This is the §6.10.4 trigger: after retargeting, the consumer does not know
    /// which apiRoot the created resource lives on, so a relative `Location` it
    /// receives is unusable. In Model C the consumer picked the target itself and
    /// needs no help.
    retargeted: bool,
    /// The PLMNs that the producer is in, or else those that the request asks for.
    plmns: &'a [Plmn],
    /// The NF sets of a producer that the SCP chose.
    sets: &'a [String],
}

/// A forward that provably never reached the producer, so another candidate may
/// still serve it (scpd-#209).
struct Undeliverable {
    /// The producer apiRoot that could not be reached, for the error detail.
    target: String,
    /// The transport error, or `None` when the SCP's own circuit breaker for this
    /// producer was Open and nothing was sent at all.
    error: Option<SbiError>,
    /// The SCP tried to connect. That counts as the one time that a request without
    /// retries is sent.
    tried: bool,
}

/// The result of forwarding to **one** producer (scpd-#209).
///
/// `Undeliverable` is separated from `Final` so the Model D path can tell "try
/// the next candidate" from "this is the answer" — the distinction the old
/// single-`SbiResponse` return could not express, which is why reselection was
/// impossible without this split.
enum ForwardOutcome {
    /// The producer answered, at any status. Relay it.
    Answered(SbiResponse),
    /// The request never reached this producer.
    Undeliverable(Undeliverable),
    /// An SCP-originated answer no other candidate could improve on: a delegated
    /// token the NRF refused (same for every instance of the target NF type), or
    /// a transport failure that may have delivered the request already.
    Final {
        response: SbiResponse,
        /// The request was sent.
        sent: bool,
    },
}

impl ForwardOutcome {
    /// Whether the producer had the request, or the SCP could not connect to it.
    fn was_tried(&self) -> bool {
        match self {
            Self::Answered(_) => true,
            Self::Undeliverable(undeliverable) => undeliverable.tried,
            Self::Final { sent, .. } => *sent,
        }
    }
}

/// True when `err` proves the request never left the SCP, so replaying it on
/// another producer cannot duplicate work (scpd-#209 idempotency decision).
///
/// **This is the whole idempotency argument, and it is deliberately narrow.** In
/// `nextgcore_sbi::client`, `ConnectionError` is produced only by the TCP connect
/// (`client.rs:452`) and the HTTP/2 handshake (`:514`, `:529`), and `TlsError`
/// only by server-name validation and the TLS handshake (`:457`, `:465`) — every
/// one of them before a single request byte is written. So reselecting after one
/// is safe even for a `POST`.
///
/// `Timeout` is excluded although it looks like a transport failure: the same
/// variant is produced by the connect phase (`:451`, `:464`) **and** by the
/// send/response phase (`:892`), so it cannot distinguish "never sent" from "sent
/// and the producer is still working on it". Replaying a non-idempotent request
/// on a timeout could duplicate a registration or a charging record.
/// `HyperError` (`:893`) is likewise post-send. Taking the conservative reading
/// means there is no exposure to document rather than an exposure documented.
fn is_provably_undelivered(err: &SbiError) -> bool {
    matches!(err, SbiError::ConnectionError(_) | SbiError::TlsError(_))
}

/// True for header names a proxy must not forward, in either direction:
/// HTTP/2 pseudo-headers and RFC 9110 hop-by-hop headers.
fn is_hop_by_hop(name: &str) -> bool {
    name.starts_with(':')
        || HOP_BY_HOP_HEADERS
            .iter()
            .any(|h| name.eq_ignore_ascii_case(h))
}

/// True for request headers the SCP itself consumes and must strip before
/// forwarding to the producer (TS 29.500 §5.2.3.2.4 / §5.2.3.2.7 / §6.12).
fn is_scp_consumed(name: &str) -> bool {
    let lower_eq = |c: &str| name.eq_ignore_ascii_case(c);
    lower_eq(custom_header::TARGET_APIROOT)
        || lower_eq(custom_header::ROUTING_BINDING)
        || name
            .get(..discovery_header::PREFIX.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(discovery_header::PREFIX))
}

/// #2080: request headers that assert who the caller is. A consumer can write
/// anything in them, and the next hop (nrfd trusts this SCP as an XFCC
/// terminator, #1990) would believe it as the SCP's word. They are never
/// forwarded as received: `x-forwarded-client-cert` is set again from the
/// certificate this SCP verified ([`forwarded_client_cert`]); `x-caller-supi`
/// the SCP cannot vouch for, so it goes.
///
/// #2103 (R30 on #2095): `3gpp-Sbi-Consumer-Info` is not one of them. It is the
/// consumer's TS 29.500 §5.2.3.3.7 consumer information (supported services, API
/// versions and features, accepted encodings, callback roots) that a producer may
/// use for the notifications it sends, not an identity claim, so it is forwarded.
const CALLER_IDENTITY_HEADERS: &[&str] = &["x-forwarded-client-cert", "x-caller-supi"];

fn is_caller_identity(name: &str) -> bool {
    CALLER_IDENTITY_HEADERS
        .iter()
        .any(|h| name.eq_ignore_ascii_case(h))
}

/// #2080: the Envoy-style `x-forwarded-client-cert` this SCP vouches for: the
/// client certificate it verified on the inbound connection, as `Hash=` (the
/// SHA-256 of its DER) and the URL-encoded PEM in `Cert=`, which is what nrfd
/// believes from a declared terminator (#1990). `None` with no verified client
/// certificate: then the next hop gets no XFCC at all.
pub fn forwarded_client_cert(request: &SbiRequest) -> Option<String> {
    use base64::Engine;
    use sha2::Digest;
    let der = request.peer_cert_der.as_deref()?;
    if der.is_empty() {
        return None;
    }
    let hash: String = sha2::Sha256::digest(der)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    Some(format!(
        "Hash={hash};Cert=\"{}\"",
        nextgcore_sbi::uri_encode::encode_query_value(&pem)
    ))
}

/// Copy request headers for forwarding: drops pseudo/hop-by-hop headers and
/// the SCP-consumed routing headers; everything else (including
/// `3gpp-Sbi-Oci`, `3gpp-Sbi-Lci`, `3gpp-Sbi-Binding`, `Authorization`, ...)
/// passes through untouched. See [`headers_for_relay`] for another SCP or a SEPP.
pub fn forwardable_request_headers(headers: &HashMap<String, String>) -> HashMap<String, String> {
    headers
        .iter()
        .filter(|(k, _)| !is_hop_by_hop(k) && !is_scp_consumed(k) && !is_caller_identity(k))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

/// The headers that an SCP or a SEPP gets, and the producer does not: the binding
/// (TS 29.500 §6.12.1), and the discovery headers for an SCP that selects (§6.10.3.2).
fn headers_for_relay(
    headers: &HashMap<String, String>,
    selects: bool,
) -> impl Iterator<Item = (String, String)> + '_ {
    headers
        .iter()
        .filter(move |(name, _)| {
            name.eq_ignore_ascii_case(custom_header::ROUTING_BINDING)
                || (selects && discovery_factor(name).is_some())
        })
        .map(|(name, value)| (name.clone(), value.clone()))
}

/// Copy response headers for relaying back to the consumer: drops only
/// pseudo/hop-by-hop headers; `3gpp-Sbi-Binding`, `3gpp-Sbi-Oci`,
/// `3gpp-Sbi-Lci` and all other end-to-end headers are relayed untouched.
pub fn relayable_response_headers(headers: &HashMap<String, String>) -> HashMap<String, String> {
    headers
        .iter()
        .filter(|(k, _)| !is_hop_by_hop(k))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

/// Build a ProblemDetails error response (`application/problem+json`,
/// TS 29.500 §5.2.7).
fn problem_response(status: u16, title: &str, detail: &str, cause: &str) -> SbiResponse {
    let problem = ProblemDetails::with_status(status as i32)
        .with_title(title)
        .with_detail(detail)
        .with_cause(cause);
    SbiResponse::with_status(status).with_problem(&problem)
}

/// The answer when a producer may have got the request but gave no response:
/// timeout → 504 Gateway Timeout, anything else → 502 Bad Gateway.
///
/// Without a cause: TS 29.500 Table 5.2.7.4-1 has none for it. `TARGET_NF_NOT_REACHABLE`
/// would let the consumer take the request to another producer, a second time perhaps, and
/// `TIMED_OUT_REQUEST` is for one that the consumer itself gave up (§6.11.2).
fn upstream_error_response(target: &str, err: &SbiError) -> SbiResponse {
    let (status, title, detail) = match err {
        SbiError::Timeout => (
            504,
            "Gateway Timeout",
            format!("{target} did not answer in time"),
        ),
        other => (
            502,
            "Bad Gateway",
            format!("Failed to forward request to {target}: {other}"),
        ),
    };
    let problem = ProblemDetails::with_status(status)
        .with_title(title)
        .with_detail(detail);
    SbiResponse::with_status(status as u16).with_problem(&problem)
}

/// The answer when circuit breakers kept the request from every producer. That is load
/// shedding, not unreachability: 503 says "retry shortly".
fn circuit_open_response(target: &str) -> SbiResponse {
    problem_response(
        503,
        "Service Unavailable",
        &format!("SCP circuit breaker is open for {target} (recent failures)"),
        "TARGET_NF_NOT_REACHABLE",
    )
}

/// The answer when `target`, the last producer left, is overloaded and gets less traffic.
/// Without a cause: `NF_CONGESTION` would say that the SCP is overloaded (TS 29.500 Table
/// 5.2.7.4-1).
fn overloaded_response(target: &str, overloaded: &Overloaded) -> SbiResponse {
    let problem = ProblemDetails::with_status(503)
        .with_title("Service Unavailable")
        .with_detail(format!(
            "{target} is overloaded, the request was not sent: {}",
            overloaded.why
        ));
    let mut response = SbiResponse::with_status(503).with_problem(&problem);
    if let Some(wait) = overloaded.retry_after {
        // Rounded up: earlier, the next request would be held back too.
        let seconds = wait.as_millis().div_ceil(1000);
        response.http.set_header("Retry-After", seconds.to_string());
    }
    response
}

/// The PLMNs of `3gpp-Sbi-Discovery-target-plmn-list`.
fn target_plmns(http: &SbiHttpMessage) -> Vec<Plmn> {
    http.get_header(discovery_header::TARGET_PLMN_LIST)
        .and_then(|list| serde_json::from_str(list).ok())
        .map(|list| Plmn::list_of(&list))
        .unwrap_or_default()
}

/// The default subscription that a notification is for, as its discovery headers say
/// (TS 29.500 §6.10.3.3). `Err` names a header that is missing.
fn wanted_subscription(http: &SbiHttpMessage) -> Result<WantedSubscription, String> {
    let factor = |factor: &str| {
        let header = format!("{}{factor}", discovery_header::PREFIX);
        http.get_header(&header)
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .ok_or(header)
    };
    let notification_type = factor("notification-type")?;
    let message_class = class_of_notification_type(&notification_type)
        .map(|(_, class)| factor(class))
        .transpose()?;
    // `<operation>; apiversion=<major>`, without the version when it is 1 (§5.2.3.2.3).
    let version = http
        .get_header(custom_header::CALLBACK)
        .and_then(|callback| {
            callback.split(';').skip(1).find_map(|parameter| {
                let (name, value) = parameter.split_once('=')?;
                name.trim()
                    .eq_ignore_ascii_case("apiversion")
                    .then(|| value.trim().to_string())
            })
        })
        .unwrap_or_else(|| "1".to_string());
    Ok(WantedSubscription {
        notification_type,
        message_class,
        version: format!("v{version}"),
    })
}

/// Check, at startup, the TLS material the production forwarding client needs
/// (#1868 review): the CA that verifies producers, and the SCP's own client
/// certificate and key, without which every mTLS producer refuses the SCP. Each
/// must be configured and exist, named when it does not, so a missing file is a
/// startup error rather than a TLS failure on the first forward (as #1795 makes
/// it for the listener). Dev needs none.
pub fn check_forward_tls(profile: SbiProfile, tls: &TlsPaths) -> Result<(), String> {
    if !profile.is_production() {
        return Ok(());
    }
    let required = [
        ("CA certificate (NEXTGCORE_SBI_TLS_CA)", Some(&tls.ca_cert)),
        (
            "client certificate (NEXTGCORE_SBI_TLS_CLIENT_CERT)",
            tls.client_cert.as_ref(),
        ),
        (
            "client private key (NEXTGCORE_SBI_TLS_CLIENT_KEY)",
            tls.client_key.as_ref(),
        ),
    ];
    for (label, path) in required {
        match path {
            Some(p) if std::path::Path::new(p).is_file() => {}
            Some(p) => {
                return Err(format!(
                    "the SBI profile is production and the SCP's forwarding {label} {p} does \
                     not exist. {LAB_PROFILE_HINT}"
                ))
            }
            None => {
                return Err(format!(
                    "the SBI profile is production and no SCP forwarding {label} is \
                     configured, so mTLS producers would refuse every forward"
                ))
            }
        }
    }
    Ok(())
}

/// The 400 for a pinned `http` target under the production profile (#1868).
///
/// TS 33.501 §13.1.0 puts every SBI hop on TLS, and the request names a target
/// the SCP may not dial, so the header the consumer supplied is incorrect:
/// `MANDATORY_IE_INCORRECT` (TS 29.500 Table 5.2.7.2-1), as for any other
/// unusable `3gpp-Sbi-Target-apiRoot`.
fn cleartext_target_response(target: &str) -> SbiResponse {
    problem_response(
        400,
        "Bad Request",
        &format!(
            "Target {target} is not https; under the production SBI profile the SCP \
             forwards over TLS only (TS 33.501 §13.1.0)"
        ),
        "MANDATORY_IE_INCORRECT",
    )
}

/// Map a transport failure while querying the NRF for delegated discovery
/// (scpd-#211, TS 29.500 §6.10.8.2).
///
/// `504` + `NRF_NOT_REACHABLE`, and the two halves of that carry different
/// information. The **cause** names the node that actually failed: routing an NRF
/// outage through [`upstream_error_response`] reported
/// `TARGET_NF_NOT_REACHABLE`, which points the operator at a producer that is
/// up. The **status** is `504` for both a refused connection and a timeout,
/// because to the consumer they are the same actionable fact — infrastructure is
/// down and a retry may help — unlike an empty `SearchResult`, where the
/// consumer's own criteria matched nothing and retrying cannot help.
fn nrf_unreachable_response(nrf: &str, err: &SbiError) -> SbiResponse {
    problem_response(
        504,
        "Gateway Timeout",
        &format!("SCP could not reach the NRF at {nrf} for delegated discovery: {err}"),
        "NRF_NOT_REACHABLE",
    )
}

/// The answer when the NRF answered a discovery request with something else than a
/// `SearchResult` (TS 29.500 §6.10.8.2).
///
/// - 5xx, 429, and any answer that is no refusal: 502 `NF_DISCOVERY_ERROR`.
/// - 4xx: the refusal is for the consumer, whose discovery headers the NRF got, so it gets
///   the status, the cause and the `invalidParams`. But 401, 404 and 410 become 400: from
///   the SCP the consumer would take them for its own token or for its resource.
fn nrf_refusal_response(answer: &SbiResponse) -> SbiResponse {
    let refused = (400..=499).contains(&answer.status) && answer.status != 429;
    if !refused {
        return problem_response(
            502,
            "Bad Gateway",
            &format!("NRF discovery failed with status {}", answer.status),
            "NF_DISCOVERY_ERROR",
        );
    }
    let status = match answer.status {
        401 | 404 | 410 => 400,
        status => status,
    };
    let of_nrf: Option<ProblemDetails> = answer.json_body().ok();
    let (cause, invalid_params) = of_nrf
        .map(|problem| (problem.cause, problem.invalid_params))
        .unwrap_or_default();
    let mut problem = ProblemDetails::with_status(i32::from(status))
        .with_title("NF discovery refused")
        .with_detail(format!(
            "The NRF refused the discovery with status {}",
            answer.status
        ))
        .with_cause(cause.unwrap_or_else(|| "NF_DISCOVERY_FAILURE".to_string()));
    problem.invalid_params = invalid_params;
    SbiResponse::with_status(status).with_problem(&problem)
}

/// The queries for the producers that the `3gpp-Sbi-Routing-Binding` of a request names,
/// none without one. `factors` are the discovery factors of the request.
fn queries_of_binding(
    request: &SbiRequest,
    factors: &BTreeMap<String, String>,
) -> Vec<ProducerQuery> {
    let Some(binding) = request.http.routing_binding() else {
        return Vec::new();
    };
    let (service, _) = requested_service_and_version(request);
    binding_queries(
        binding,
        factors,
        service.as_deref(),
        request.http.get_header("User-Agent").map(String::as_str),
    )
}

/// The service name and API major version the request is *for*, used to select
/// the producer's matching `NFService` endpoint (TS 29.510 §6.2.6.2).
///
/// **The request URI is authoritative**, because it is what the producer will be
/// asked for: `/nudm-uecm/v1/registrations` names service `nudm-uecm` at version
/// `v1`. `3gpp-Sbi-Discovery-service-names` is only a fallback for a URI with no
/// `{apiName}/{apiVersion}` pair, and only when it names exactly **one** service
/// — a list leaves the endpoint ambiguous, and picking an element of it would
/// reinstate the arbitrary choice this selection exists to remove.
fn requested_service_and_version(request: &SbiRequest) -> (Option<String>, Option<String>) {
    let parsed = UriComponents::parse(&request.header.uri);
    let single_named_service = || {
        request
            .http
            .get_header(discovery_header::SERVICE_NAMES)
            .and_then(|value| {
                let mut names = value.split(',').map(str::trim).filter(|s| !s.is_empty());
                let first = names.next()?;
                names.next().is_none().then(|| first.to_string())
            })
    };
    let service = parsed.api_name.clone().or_else(single_named_service);
    (service, parsed.api_version)
}

/// Map an endpoint-selection failure to the answer the consumer is owed
/// (TS 29.510 §6.2.6.2, TS 29.500 Table 5.2.7.2-1).
///
/// The version case is `400 INVALID_API` and not a discovery failure: the NRF
/// did its job and returned the producer, and it is the consumer's requested API
/// version that cannot be served — retrying will not help, so telling it
/// `NF_DISCOVERY_FAILURE` would send it looking in the wrong place.
fn endpoint_selection_error_response(
    err: EndpointSelectionError,
    service: Option<&str>,
    version: Option<&str>,
) -> SbiResponse {
    let service = service.unwrap_or("(unnamed)");
    match err {
        EndpointSelectionError::UnsupportedApiVersion => problem_response(
            400,
            "Bad Request",
            &format!(
                "No discovered producer serves service {service} at API version {}",
                version.unwrap_or("(unnamed)")
            ),
            "INVALID_API",
        ),
        // #3067: the discovery headers of the consumer match nothing (TS 29.500
        // §6.10.8.2). No 404, which would say that its resource does not exist.
        EndpointSelectionError::ServiceNotOffered => problem_response(
            400,
            "Bad Request",
            &format!("NRF discovery returned no NF instance offering service {service}"),
            "NF_DISCOVERY_FAILURE",
        ),
        // §6.10.8.2 and §6.10.6.
        EndpointSelectionError::NoDefaultSubscription => problem_response(
            400,
            "Bad Request",
            "No NF has a default notification subscription for this notification",
            "NF_DISCOVERY_FAILURE",
        ),
        EndpointSelectionError::NoCandidate => problem_response(
            400,
            "Bad Request",
            "NRF discovery returned no usable NF instance",
            "NF_DISCOVERY_FAILURE",
        ),
    }
}

/// Map a delegated OAuth2 access-token acquisition failure to the mandated
/// SCP ProblemDetails (TS 29.500 §6.10.11.2.2 / §6.10.11.2.2A):
///
/// * the SCP cannot form a valid Access Token Request, or the NRF rejects it
///   with `MISSING_PARAMETER` (missing requester info) → 400 with cause
///   `MISSING_ACCESS_TOKEN_INFO`;
/// * any other NRF rejection / failure to obtain a token → 403 with cause
///   `ACCESS_TOKEN_DENIED`.
///
/// The NRF's error code (`SbiError::TokenRequestRefused`) picks between them. No
/// other text of the NRF's answer decides it or reaches the consumer (#2626).
fn token_acquisition_failure_response(err: &SbiError) -> SbiResponse {
    let detail = err.to_string();
    let missing_info = matches!(
        err,
        SbiError::TokenRequestRefused {
            code: TokenRefusalCode::MissingParameter,
            ..
        }
    );
    if missing_info {
        problem_response(
            400,
            "Bad Request",
            &format!("SCP could not issue the access token request: {detail}"),
            "MISSING_ACCESS_TOKEN_INFO",
        )
    } else {
        problem_response(
            403,
            "Forbidden",
            &format!("SCP could not obtain an access token for the producer: {detail}"),
            "ACCESS_TOKEN_DENIED",
        )
    }
}

/// Split an **absolute** request URI into its apiRoot and the origin-form path
/// the SCP must forward (scpd-#210).
///
/// A notification arrives addressed to the callback URI the consumer handed the
/// producer, which may be absolute. Forwarding an absolute URI as the HTTP/2
/// `:path` would be wrong, so the authority becomes the target and the remainder
/// (path plus any query, sliced from the original string so nothing is dropped)
/// becomes the forwarded URI.
///
/// The split is at the **first** `/` after the authority, so a deployment prefix
/// stays in the path rather than being parsed into `ApiRoot::prefix` — otherwise
/// `forward_once`, which prepends `target.prefix`, would emit it twice.
pub(crate) fn split_absolute_uri(uri: &str) -> Option<(String, String)> {
    let uri = uri.trim();
    let (scheme_len, rest) = if let Some(r) = uri.strip_prefix("http://") {
        ("http://".len(), r)
    } else if let Some(r) = uri.strip_prefix("https://") {
        ("https://".len(), r)
    } else {
        return None;
    };
    let authority_end = rest.find('/').unwrap_or(rest.len());
    if authority_end == 0 {
        return None;
    }
    let api_root = uri[..scheme_len + authority_end].to_string();
    let path = if authority_end == rest.len() {
        "/".to_string()
    } else {
        rest[authority_end..].to_string()
    };
    Some((api_root, path))
}

/// How the proxy decided where to route a request.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RouteDecision {
    /// scpd-#210: `3gpp-Sbi-Callback` marks a notification/callback request
    /// (TS 29.500 §6.10.7). Routed straight to the callback URI with **no**
    /// discovery and **no** access-token acquisition.
    Callback {
        target: ApiRoot,
        /// Set when the callback URI was absolute and the forwarded URI must be
        /// rewritten to its origin form.
        forward_uri: Option<String>,
    },
    /// A notification to a default subscription, which the SCP selects (§6.10.3.3).
    DefaultSubscription,
    /// Model C: `3gpp-Sbi-Target-apiRoot` was present.
    TargetApiRoot(ApiRoot),
    /// `3gpp-Sbi-Routing-Binding` names the producers (§6.12).
    Binding,
    /// Model D: delegated discovery is required.
    Discover,
    /// Neither Target-apiRoot, a Routing-Binding with an entity, nor Discovery headers.
    Reject,
}

/// The SCP proxy: per-request async forwarding engine.
pub struct ScpProxy {
    config: ScpProxyConfig,
    /// HTTP/2 client cache keyed by `scheme://host:port`, for forwarding and NRF
    /// discovery. None of them attaches an access token by itself. Bounded and
    /// TTL'd (scpd-#102) so idle producer connections are reclaimed.
    clients: BoundedCache<String, Arc<SbiClient>>,
    /// Per-endpoint circuit breakers keyed by target authority
    /// `scheme://host:port` (scpd-#102). An Open circuit short-circuits
    /// `forward` to 503 so a flapping/down producer cannot amplify latency.
    circuit_breakers: BoundedCache<String, Arc<Mutex<CircuitBreaker>>>,
    /// Which producers asked for less traffic.
    overload: ProducerOverload,
    /// Per-instance NF discovery cache (scpd-08): Model D SearchResults are
    /// cached with their `validityPeriod` TTL so repeated requests for the same
    /// target do not re-query the NRF (TS 29.500 §6.10.3). Per-instance (not the
    /// process-global cache) so each SCP — and each test — has an isolated view.
    discovery_cache: DiscoveryCache,
    /// The NRFs, each with an OAuth2 client for the tokens of the consumers. Without one
    /// the SCP requests no token, and `Authorization` is left as received.
    nrfs: Nrfs,
}

impl ScpProxy {
    pub fn new(config: ScpProxyConfig) -> Self {
        // The SCP asks its NRF for tokens for its consumers, lazily per
        // (consumer, target NF type, scope). It requests none for itself.
        let nrfs = Nrfs::new(
            config.nrf_uri.as_deref(),
            &config.other_nrf_uris,
            config
                .nf_instance_id
                .as_deref()
                .unwrap_or(DEFAULT_SCP_NF_INSTANCE_ID),
        );
        let max = config.max_cache_entries;
        let ttl = config.cache_ttl;
        Self {
            clients: BoundedCache::new(max, ttl),
            circuit_breakers: BoundedCache::new(max, ttl),
            overload: ProducerOverload::new(ShedPolicy::resolve()),
            discovery_cache: DiscoveryCache::with_max_entries(max),
            nrfs,
            config,
        }
    }

    /// Sweep expired entries from every bounded cache. Called periodically from
    /// the SCP main loop (scpd-#102) so idle/expired entries are reclaimed
    /// without waiting for the next `insert` on that key.
    pub fn purge_expired_caches(&self) {
        self.clients.purge_expired();
        self.circuit_breakers.purge_expired();
        self.overload.forget_expired(Instant::now());
        self.discovery_cache.purge_expired();
    }

    /// Get or create the circuit breaker for a target authority key.
    fn circuit_breaker_for(&self, key: &str) -> Arc<Mutex<CircuitBreaker>> {
        if let Some(cb) = self.circuit_breakers.get(&key.to_string()) {
            return cb;
        }
        let cb = Arc::new(Mutex::new(CircuitBreaker::new(
            self.config.circuit_failure_threshold,
            self.config.circuit_open_timeout,
        )));
        self.circuit_breakers.insert(key.to_string(), cb.clone());
        cb
    }

    /// Leave to send a request to `target_key`, or `None` when its circuit is open.
    /// The breaker lock is never held across the forward await.
    fn circuit_permit(&self, target_key: &str) -> Option<CircuitPermit> {
        let breaker = self.circuit_breaker_for(target_key);
        let admission = breaker.lock().unwrap_or_else(|p| p.into_inner()).admit()?;
        Some(CircuitPermit {
            breaker,
            admission,
            recorded: false,
            client: None,
        })
    }

    /// The SCP's own `Via`/`Server` identity token `SCP-<own-fqdn>`
    /// (TS 29.500 §6.10.8.2/§6.10.8.3/§6.10.10.3).
    fn scp_node_id(&self) -> String {
        format!("SCP-{}", self.config.own_fqdn)
    }

    /// Stamp the `Server` header with this SCP's identity on an SCP-originated
    /// error response (TS 29.500 §6.10.8.2). Never applied to relayed producer
    /// responses (those keep the producer's `Server`).
    fn stamp_server(&self, mut response: SbiResponse) -> SbiResponse {
        response.http.set_header(SERVER_HEADER, self.scp_node_id());
        response
    }

    /// Append this SCP's `Via` entry (`2.0 SCP-<fqdn>`) to an existing Via list,
    /// preserving any upstream tokens (comma-separated, RFC 9110 §7.6.3).
    fn append_via(&self, http: &mut SbiHttpMessage) {
        let entry = format!("2.0 {}", self.scp_node_id());
        let value = match http.get_header(VIA_HEADER) {
            Some(existing) if !existing.trim().is_empty() => format!("{existing}, {entry}"),
            _ => entry,
        };
        http.set_header(VIA_HEADER, value);
    }

    /// Like [`append_via`](Self::append_via) but on a bare forwardable-request
    /// header map.
    fn append_request_via(&self, headers: &mut HashMap<String, String>) {
        let entry = format!("2.0 {}", self.scp_node_id());
        let value = match header_get(headers, VIA_HEADER) {
            Some(existing) if !existing.trim().is_empty() => format!("{existing}, {entry}"),
            _ => entry,
        };
        header_set(headers, VIA_HEADER, value);
    }

    /// True when a received `Via` header lists this SCP's own identity
    /// (`SCP-<fqdn>`), indicating the request has already transited this SCP
    /// (TS 29.500 §6.10.10.3). `Via` is a comma-separated list of
    /// `received-protocol received-by [comment]` elements (RFC 9110 §7.6.3);
    /// loop detection is defined over those discrete tokens, NOT over a
    /// substring of the concatenated value. Each element is split on whitespace
    /// (a trailing `(comment)` dropped) and every token compared for exact
    /// case-insensitive equality — so a peer token that merely *contains* this
    /// SCP's identity as a substring (e.g. `SCP-scp.5gc.local2` vs
    /// `SCP-scp.5gc.local`) does not raise a false `MSG_LOOP_DETECTED`.
    fn via_lists_self(&self, via: &str) -> bool {
        let self_token = self.scp_node_id();
        via.split(',').any(|element| {
            let element = element.split('(').next().unwrap_or(element);
            element
                .split_whitespace()
                .any(|tok| tok.eq_ignore_ascii_case(&self_token))
        })
    }

    /// scpd-04: the loop guard. An own `SCP-<FQDN>` in a received `Via` is answered with
    /// 400 `MSG_LOOP_DETECTED` (TS 29.500 §6.10.10.3).
    fn ingress_guard(&self, request: &SbiRequest) -> Option<SbiResponse> {
        if let Some(via) = request.http.get_header(VIA_HEADER) {
            if self.via_lists_self(via) {
                return Some(self.stamp_server(problem_response(
                    400,
                    "Bad Request",
                    "Request looped back to this SCP (own identity present in Via header)",
                    "MSG_LOOP_DETECTED",
                )));
            }
        }
        None
    }

    /// The loop protection of a forwarded request: this SCP's `Via`, and `to_scp`, when the
    /// next hop is an SCP, one less in an scp-typed `3gpp-Sbi-Max-Forward-Hops` (TS 29.500
    /// §6.10.10.2). That header is never added.
    fn apply_forward_loop_headers(&self, headers: &mut HashMap<String, String>, to_scp: bool) {
        if let Some(hops) = scp_hops_left(headers).filter(|_| to_scp) {
            let value = format!("{}; nodetype=scp", hops.saturating_sub(1));
            header_set(headers, MAX_FORWARD_HOPS_HEADER, value);
        }
        self.append_request_via(headers);
    }

    /// Get or create a pooled HTTP/2 client for a target authority. It attaches no
    /// access token: the caller sets the consumer's.
    fn client_for(&self, target: &ApiRoot) -> Arc<SbiClient> {
        let key = target.authority_key();
        if let Some(client) = self.clients.get(&key) {
            return client;
        }
        // `self.overload` does that, for the producers that the SCP selected. A consumer that
        // names its producer holds back requests itself (TS 29.500 §6.4).
        let client = Arc::new(
            SbiClient::new(self.forward_client_config(target)).without_overload_shedding(),
        );
        self.clients.insert(key, client.clone());
        client
    }

    /// Whether the profile forbids dialling `target`: under production the SCP
    /// forwards over `https` only (#1868, TS 33.501 §13.1.0). Checked before any
    /// client is built, so a refused target is never contacted.
    fn refuses_cleartext(&self, target: &ApiRoot) -> bool {
        self.config.sbi_profile.is_production() && target.scheme == UriScheme::Http
    }

    /// The client configuration for forwarding to `target` (#1868).
    ///
    /// Under [`SbiProfile::Dev`] it is the target's own scheme with no TLS
    /// material, exactly as before. Under [`SbiProfile::Production`] it is
    /// `https`, verifies the producer against the profile CA and presents the
    /// SCP's own client certificate: an mTLS producer refuses a client with no
    /// certificate, and public roots do not anchor an operator PKI. Only reached
    /// for an `https` target there; [`Self::refuses_cleartext`] stops `http`
    /// first.
    fn forward_client_config(&self, target: &ApiRoot) -> SbiClientConfig {
        let mut config = SbiClientConfig::new(target.host.clone(), target.port)
            .with_connect_timeout(self.config.connect_timeout)
            .with_request_timeout(self.config.request_timeout);
        // The consumer gets the body as the producer sent it.
        config.raw_body = true;
        config.sends_learned_binding = false;
        if !self.config.sbi_profile.is_production() {
            config.scheme = target.scheme;
            return config;
        }
        let tls = &self.config.forward_tls;
        let mut config = config.with_https();
        config.ca_cert = Some(tls.ca_cert.clone());
        config.client_cert = tls.client_cert.clone();
        config.client_key = tls.client_key.clone();
        config
    }

    /// Get or create the pooled client for this SCP's NRF (delegated
    /// discovery). The scheme is the NRF URI's; an `https` NRF is dialled with
    /// the NRF client TLS, i.e. the NRF's CA and this SCP's certificate
    /// (#1617), not the generic forwarding client's public roots.
    fn client_for_nrf(&self, nrf: &ApiRoot) -> Arc<SbiClient> {
        let key = format!("nrf|{}", nrf.authority_key());
        if let Some(client) = self.clients.get(&key) {
            return client;
        }
        let config = nextgcore_sbi::nrf_tls::nrf_client_config(nrf.scheme, &nrf.host, nrf.port)
            .with_connect_timeout(self.config.connect_timeout)
            .with_request_timeout(self.config.request_timeout);
        let client = Arc::new(SbiClient::new(config));
        self.clients.insert(key, client.clone());
        client
    }

    /// The access token that a request to a producer needs, whichever way the
    /// producer was found (TS 29.500 §6.10.11.2.1).
    ///
    /// `Ok(None)` when the SCP requests none, and an `Authorization` header goes on
    /// as received: the consumer's token serves, this SCP has no NRF, or the request
    /// does not have what a consumer adds for the SCP to request one (the target and
    /// requester NF types).
    ///
    /// `nrf` is the one to request it from.
    fn wanted_token(
        &self,
        request: &SbiRequest,
        now: u64,
        nrf: Option<&Nrf>,
    ) -> Result<Option<WantedToken>, Refusal> {
        let Some(nrf) = nrf.filter(|_| !consumer_token_serves(request, now)) else {
            return Ok(None);
        };

        let access_scope = request
            .http
            .get_header(custom_header::ACCESS_SCOPE)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let nf_type = |header| request.http.get_header(header).map(String::as_str);
        let (target, requester) = (
            nf_type(discovery_header::TARGET_NF_TYPE).and_then(nf_type_from_str),
            nf_type(discovery_header::REQUESTER_NF_TYPE),
        );
        let (Some(target_nf_type), Some(_)) = (target, requester) else {
            // With a scope the consumer asks for a token, which needs both headers.
            // A token that it sent may still do for the producer.
            if access_scope.is_some() && request.http.get_header("Authorization").is_none() {
                return Err(Refusal::MissingInfo {
                    header: match target {
                        None => discovery_header::TARGET_NF_TYPE,
                        Some(_) => discovery_header::REQUESTER_NF_TYPE,
                    },
                    reason: "required to request an access token for the consumer",
                });
            }
            return Ok(None);
        };

        let scope = access_scope.unwrap_or_else(|| delegated_token_scope(request));
        if scope.is_empty() {
            return Ok(None);
        }

        Ok(Some(WantedToken {
            target_nf_type,
            scope,
            oauth2: nrf.oauth2.clone(),
        }))
    }

    /// Establish who sent a request that needs a token or a discovery, before the NRF or a
    /// producer is asked anything. Both are for that NF, never for the SCP or for whom
    /// the request names without proof. `Err` is the refusal.
    ///
    /// `discovery` are the discovery factors. They come back with the requester that is
    /// shown. `by_binding`: the routing binding says what to ask for, so the request need
    /// not name its NF type.
    fn check_sender(
        &self,
        request: &SbiRequest,
        now: u64,
        wanted: Option<WantedToken>,
        discovery: Option<&mut BTreeMap<String, String>>,
        by_binding: bool,
    ) -> Result<Option<TokenGrant>, Refusal> {
        if wanted.is_none() && discovery.is_none() {
            return Ok(None);
        }
        let production = self.config.sbi_profile.is_production();
        let policy = Policy {
            production,
            cca_trust_anchors: self.config.cca_trust_anchors.as_deref(),
        };
        let sender = Sender::of(request, policy, wanted.is_some(), now).map_err(|why| {
            // A request that does not say who it is from is told that first.
            match claimed_consumer(request) {
                Err(missing) if wanted.is_some() => missing,
                _ => Refusal::NotShown(why),
            }
        })?;
        let grant = match wanted {
            Some(wanted) => sender
                .consumer(request)?
                .map(|consumer| TokenGrant { consumer, wanted }),
            None => None,
        };
        if let Some(factors) = discovery {
            let own = Own {
                next_hops: &self.config.next_hops,
                fqdn: &self.config.own_fqdn,
                production,
            };
            sender.check_requester(request, factors, by_binding, own)?;
        }
        Ok(grant)
    }

    /// Log a refusal of [`Self::check_sender`] and answer with it.
    fn refuse_sender(&self, refusal: &Refusal, needs_token: bool) -> SbiResponse {
        if needs_token {
            log::warn!("SCP: request refused, no access token requested: {refusal:?}");
        } else {
            log::warn!("SCP: request refused, no discovery: {refusal:?}");
        }
        self.stamp_server(identity_refusal_response(refusal, needs_token))
    }

    /// The answer to a `3gpp-Sbi-Nrf-Uri` that this SCP does not follow. That NRF is not
    /// contacted, and no other one is asked in its place: it would know other producers.
    fn refuse_nrf(&self, refused: Refused) -> SbiResponse {
        let mut problem = ProblemDetails::with_status(400)
            .with_title("Bad Request")
            .with_detail(format!("{}: {}", custom_header::NRF_URI, refused.0))
            .with_cause("OPTIONAL_IE_INCORRECT");
        problem.invalid_params = Some(vec![InvalidParam {
            param: custom_header::NRF_URI.to_string(),
            reason: Some(refused.0.to_string()),
        }]);
        self.stamp_server(SbiResponse::with_status(400).with_problem(&problem))
    }

    /// The producer's access token for `grant`. The cache serves only a consumer
    /// this SCP verified on this request ([`Consumer::may_use_cached_token`]); for
    /// any other the NRF is asked each time.
    async fn delegated_token(grant: &TokenGrant) -> Result<String, SbiError> {
        let oauth2 = &grant.wanted.oauth2;
        let (consumer, target) = (&grant.consumer.token, grant.wanted.target_nf_type);
        if grant.consumer.may_use_cached_token() {
            oauth2
                .get_token_on_behalf_of(consumer, target, &grant.wanted.scope)
                .await
        } else {
            oauth2
                .request_token_on_behalf_of(consumer, target, &grant.wanted.scope)
                .await
                .map(|response| response.access_token)
        }
    }

    /// Decide how to route an incoming request (TS 29.500 §6.10.2):
    /// a `3gpp-Sbi-Callback` notification first; then Target-apiRoot; otherwise a
    /// Routing-Binding that names a binding entity; otherwise delegated
    /// discovery when Discovery headers are present; otherwise the request is
    /// malformed.
    ///
    /// **Precedence of `3gpp-Sbi-Callback`** (scpd-#210, TS 29.500 §6.10.7). It is
    /// checked **first**, and it is not in competition with `Target-apiRoot`: the
    /// callback header decides the *mode* (no discovery, no token) while
    /// `Target-apiRoot` supplies the *address*, so a callback carrying one is
    /// routed there. With no `Target-apiRoot`, the address comes from an absolute
    /// request URI — the normal callback case, since the callback URI is already
    /// known and needs no discovery.
    ///
    /// It outranks `Routing-Binding` and the `Discovery-*` headers because a
    /// notification's destination is fixed by the consumer that registered the
    /// callback; discovering a producer for it would address the wrong node
    /// entirely, and minting a token for a discovered producer is an NRF
    /// round-trip for a credential the callback target never asked for.
    ///
    /// If the header is present but **no** callback URI can be determined (no
    /// `Target-apiRoot`, relative request URI), the marker is logged and ignored
    /// and routing falls through to the ordinary precedence. Rejecting instead
    /// would regress a deployment whose callbacks currently reach their target via
    /// the Discovery headers — badly, but successfully.
    fn route(&self, request: &SbiRequest) -> RouteDecision {
        // Nobody serves this path, so it is never one to forward to a target.
        if request.header.uri.split('?').next() == Some(DEFAULT_SUBSCRIPTION_PATH) {
            return RouteDecision::DefaultSubscription;
        }

        if request.http.get_header(custom_header::CALLBACK).is_some() {
            match self.callback_target(request) {
                Some((target, forward_uri)) => {
                    return RouteDecision::Callback {
                        target,
                        forward_uri,
                    }
                }
                None => log::warn!(
                    "SCP: request carries {} but names no callback URI (no {} and a relative \
                     request URI); ignoring the marker and routing normally",
                    custom_header::CALLBACK,
                    custom_header::TARGET_APIROOT
                ),
            }
        }

        if let Some(api_root) = request.http.target_apiroot() {
            return match ApiRoot::parse(api_root) {
                Ok(target) => RouteDecision::TargetApiRoot(target),
                Err(_) => RouteDecision::Reject,
            };
        }

        let factors = discovery_factors(&request.http);
        if !queries_of_binding(request, &factors).is_empty() {
            RouteDecision::Binding
        } else if !factors.is_empty() {
            RouteDecision::Discover
        } else {
            RouteDecision::Reject
        }
    }

    /// Resolve where a `3gpp-Sbi-Callback` request should go (scpd-#210): the
    /// `3gpp-Sbi-Target-apiRoot` when the producer supplied one, otherwise the
    /// authority of an absolute request URI. Returns the target and, for the
    /// absolute case, the origin-form URI to forward.
    ///
    /// **In practice `Target-apiRoot` is the only conveyance that survives the
    /// wire.** The shared SBI server records only the path
    /// (`libs/nextgcore-sbi/src/server.rs:563`, `req.uri().path()`), and over
    /// HTTP/2 the authority is the SCP's own, so a producer sending a notification
    /// *through* this SCP must name the callback apiRoot in the header — which is
    /// the same convention Model C already uses. The absolute-URI arm is retained
    /// for in-process callers of the public [`ScpProxy::handle`] and would become
    /// wire-reachable if the ingress ever preserved the authority; it is not
    /// claimed as wire behaviour, and its test says so.
    fn callback_target(&self, request: &SbiRequest) -> Option<(ApiRoot, Option<String>)> {
        if let Some(api_root) = request.http.target_apiroot() {
            // A malformed Target-apiRoot is NOT silently ignored in favour of the
            // request URI: the producer named a destination and got it wrong, and
            // quietly routing somewhere else would hide that.
            return ApiRoot::parse(api_root).ok().map(|t| (t, None));
        }
        if let Some((api_root, path)) = split_absolute_uri(&request.header.uri) {
            return ApiRoot::parse(&api_root).ok().map(|t| (t, Some(path)));
        }

        // #259: the authority the peer addressed, now preserved beside the path
        // rather than discarded. This is the TS 29.500 §6.10.7 case -- a producer
        // names its callback target with an absolute URI and no Target-apiRoot --
        // and before this it was unreachable over the wire, which made #210's
        // routing rule a no-op outside in-process tests.
        let authority = request.header.authority.as_deref()?;

        // The authority on a request that reached THIS SCP is normally the SCP's
        // own address, i.e. how it was dialled rather than where the callback
        // should go. Forwarding there would loop back into this proxy, which is
        // worse than the mis-route being fixed -- so an authority naming us is
        // not a destination.
        if self.authority_is_own(authority) {
            log::debug!(
                "SCP: callback authority {authority} is this SCP's own address; not \
                 treating it as a callback target"
            );
            return None;
        }

        // A bare authority carries no scheme. Under dev `http` matches the scheme
        // the SCP listens on; under production the SBI is TLS end to end, so the
        // callback is dialled over `https` (#1868).
        let scheme = if self.config.sbi_profile.is_production() {
            "https"
        } else {
            "http"
        };
        ApiRoot::parse(&format!("{scheme}://{authority}"))
            .ok()
            .map(|t| (t, Some(request.header.uri.clone())))
    }

    /// Whether `authority` names this SCP, comparing host only so that a peer
    /// dialling us with or without an explicit port is recognised either way.
    ///
    /// The bracketed-IPv6 form is why this is not a bare `rsplit_once(':')`:
    /// `[::1]:7777` splits at the LAST colon, which falls INSIDE the address and
    /// yields `[::1`, letting a loopback authority through as a callback target.
    /// Caught by the test rather than by inspection.
    fn authority_is_own(&self, authority: &str) -> bool {
        fn host_of(s: &str) -> String {
            let s = s.trim();
            // RFC 3986 §3.2.2: an IPv6 literal is bracketed, and only a colon
            // AFTER the closing bracket separates the port.
            let host = if let Some(rest) = s.strip_prefix('[') {
                rest.split_once(']').map_or(rest, |(inner, _)| inner)
            } else {
                s.rsplit_once(':').map_or(s, |(h, _)| h)
            };
            host.to_ascii_lowercase()
        }

        let host = host_of(authority);
        host == host_of(&self.config.own_fqdn)
            || host == "localhost"
            || host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    }

    /// Model D delegated discovery (TS 29.500 §6.10.3, TS 29.510 §5.3.2):
    /// query the NRF's `nnrf-disc` service with the parameters carried in
    /// the `3gpp-Sbi-Discovery-*` request headers, parse the SearchResult,
    /// and select a producer. The requester identity comes from
    /// `3gpp-Sbi-Discovery-requester-nf-type` (NOT User-Agent).
    ///
    /// `nrf` is the one to ask. Returns the producers that `query` means, in the order in which to try them.
    /// There is at least one.
    async fn discover(
        &self,
        request: &SbiRequest,
        query: &ProducerQuery,
        nrf: Option<&Nrf>,
    ) -> Result<Vec<DiscoveredProducer>, SbiResponse> {
        let ProducerQuery {
            factors,
            members,
            subscription,
        } = query;
        for factor in ["target-nf-type", "requester-nf-type"] {
            if factors.get(factor).is_none_or(|value| value.is_empty()) {
                return Err(problem_response(
                    400,
                    "Bad Request",
                    &format!(
                        "{}{factor} header is required for delegated discovery",
                        discovery_header::PREFIX
                    ),
                    "MANDATORY_IE_MISSING",
                ));
            }
        }

        let nrf = nrf.ok_or_else(|| {
            problem_response(
                503,
                "Service Unavailable",
                "SCP has no NRF configured for delegated discovery",
                "NRF_NOT_AVAILABLE",
            )
        })?;

        // Every factor is in the key, those that name the requester included: the
        // NRF applies the access lists of the producers to them (TS 29.500
        // §6.10.3.4 NOTE 2, TS 29.510 §5.3.2.2.2). Another NRF has other producers.
        let cache_key = format!("{}|{}", nrf.uri, discovery_cache_key(factors));

        // The endpoint is the one of the service and API version in the request URI
        // (TS 29.510 §6.2.6.2).
        let (requested_service, requested_version) = requested_service_and_version(request);
        let asked_plmns = target_plmns(&request.http);
        let is_foreign = |candidate: &NfInstanceCandidate| {
            let plmns = if candidate.plmns.is_empty() {
                &asked_plmns
            } else {
                &candidate.plmns
            };
            self.config.next_hops.is_foreign("", plmns)
        };
        let select = |candidates: &[NfInstanceCandidate]| {
            match subscription {
                Some(wanted) => rank_default_subscriptions(candidates, wanted, is_foreign),
                None => rank_nf_service_endpoints(
                    candidates,
                    requested_service.as_deref(),
                    requested_version.as_deref(),
                ),
            }
            .and_then(|mut ranked| {
                ranked.retain(|endpoint| members.include(endpoint));
                ranked.sort_by_key(|endpoint| !members.prefer(endpoint));
                if ranked.is_empty() {
                    return Err(EndpointSelectionError::NoCandidate);
                }
                Ok(ranked.into_iter().map(DiscoveredProducer::from).collect())
            })
        };
        // A cached set that cannot serve THIS request goes on to a new query: a
        // producer with the requested service or version may have registered since.
        if let Some(producers) = self
            .discovery_cache
            .get(&cache_key)
            .and_then(|cached| select(&cached).ok())
        {
            return Ok(producers);
        }

        let nrf = nrf.api_root.as_ref().map_err(|e| {
            problem_response(
                503,
                "Service Unavailable",
                &format!("SCP NRF URI is invalid: {e}"),
                "NRF_NOT_AVAILABLE",
            )
        })?;

        let mut disc = SbiRequest::get(format!("{}/nnrf-disc/v1/nf-instances", nrf.prefix));
        for (name, value) in factors {
            disc = disc.with_param(name, value);
        }

        // scpd-#211: an NRF that cannot be reached is reported as the NRF, not as
        // the target NF (TS 29.500 §6.10.8.2).
        let response = self
            .client_for_nrf(nrf)
            .send_request(disc)
            .await
            .map_err(|e| nrf_unreachable_response(&nrf.to_uri(), &e))?;

        if response.status != 200 {
            return Err(nrf_refusal_response(&response));
        }

        let body = response.http.content.as_deref().unwrap_or("");
        let value: serde_json::Value =
            serde_json::from_slice(body.as_bytes()).unwrap_or(serde_json::Value::Null);
        let data_set = factors.get("data-set").map(String::as_str);
        let candidates = parse_search_result(body.as_bytes(), data_set);

        // scpd-08: cache the parsed candidates with the SearchResult
        // `validityPeriod` (seconds) as TTL (default 3600 when absent). Cached
        // BEFORE selection (scpd-#207): the cache holds what the NRF answered,
        // which is still valid for other requests even when it cannot serve this
        // one's API version.
        if !candidates.is_empty() {
            let validity = value
                .get("validityPeriod")
                .and_then(|v| v.as_u64())
                .unwrap_or(3600);
            self.discovery_cache
                .put(cache_key, candidates.clone(), Duration::from_secs(validity));
        }

        select(&candidates).map_err(|e| {
            endpoint_selection_error_response(
                e,
                requested_service.as_deref(),
                requested_version.as_deref(),
            )
        })
    }

    /// Tell the consumer where the producer is that the SCP chose (TS 29.500
    /// §6.10.4), so that its next request about the resource gets there.
    ///
    /// - A relative `Location` becomes an absolute URI at the producer. The consumer
    ///   would resolve it against the SCP. `3gpp-Sbi-Target-apiRoot` goes with it,
    ///   for a consumer that keeps the address and the path apart.
    /// - Without a `Location`, `3gpp-Sbi-Target-apiRoot` alone says it: on a 2xx, and
    ///   on an error that comes with a transferred context.
    ///
    /// An absolute `Location` says it already. The header of an SCP behind this one
    /// stays, as that SCP chose last.
    fn report_changed_target(
        &self,
        relayed: &mut SbiResponse,
        target: &ApiRoot,
        sent: &SbiRequest,
    ) {
        let success = (200..=299).contains(&relayed.status);
        let location = relayed.http.get_header("Location").cloned();
        let names_target = match location {
            Some(location) => {
                let absolute = (200..=399)
                    .contains(&relayed.status)
                    .then(|| absolute_location(&location, target, &sent.header.uri))
                    .flatten();
                if let Some(absolute) = &absolute {
                    relayed.http.set_header("Location", absolute.clone());
                }
                success && absolute.is_some()
            }
            None => success || context_transferred(relayed),
        };
        if names_target
            && relayed
                .http
                .get_header(custom_header::TARGET_APIROOT)
                .is_none()
        {
            relayed
                .http
                .set_header(custom_header::TARGET_APIROOT, target.to_uri());
        }
    }

    /// Forward to the producer at `target`, by the way that leads there. Without one
    /// nothing is sent (TS 29.500 §6.1.4.3.3).
    async fn forward_once(
        &self,
        request: &SbiRequest,
        target: &ApiRoot,
        relay: RelayContext<'_>,
        grant: Option<TokenGrant>,
    ) -> ForwardOutcome {
        match self.config.next_hops.to(target, relay.plmns) {
            Ok(hop) => self.forward_by(request, target, &hop, relay, grant).await,
            Err(NoSepp) => {
                log::warn!(
                    "SCP: {} is in another PLMN and no SEPP is set: not forwarded",
                    target.to_uri()
                );
                ForwardOutcome::Undeliverable(Undeliverable {
                    target: target.to_uri(),
                    error: Some(SbiError::ConnectionError(
                        "in another PLMN, and the SCP knows no SEPP".to_string(),
                    )),
                    tried: false,
                })
            }
        }
    }

    /// Forward to exactly **one** next hop, reporting whether the request was
    /// delivered (scpd-#209). See [`ForwardOutcome`] and
    /// [`Self::forward_to_first_reachable`]. When `hop` is an SCP or a SEPP, the
    /// connection goes there, with `target` in `3gpp-Sbi-Target-apiRoot`. When `target` is
    /// that SCP itself, there is no such header: the SCP is to find the producer.
    ///
    /// Success and error responses of the producer are both relayed as they are:
    /// status, end-to-end headers and body. With a `grant` the SCP requests the access
    /// token for the producer (TS 33.501 §13.4.1.3.2). Without one an `Authorization`
    /// header goes on as received.
    async fn forward_by(
        &self,
        request: &SbiRequest,
        target: &ApiRoot,
        hop: &NextHop,
        relay: RelayContext<'_>,
        grant: Option<TokenGrant>,
    ) -> ForwardOutcome {
        let next = hop.relay().unwrap_or(target);
        // scpd-#102: consult this producer's circuit breaker before forwarding.
        // An Open circuit short-circuits without contacting the producer, so a
        // flapping/down backend cannot amplify latency across consumers.
        //
        // scpd-#209: this is reported as Undeliverable rather than as a finished
        // 503, so the Model D path can try a DIFFERENT producer. That is the exact
        // gap #209 names: the breaker stopped us hammering a dead producer but did
        // not send us to a live one, so the first request after the circuit opened
        // still failed.
        // #1868: under production a discovered producer advertising `http` is not
        // a usable endpoint. Reported undeliverable (nothing was sent), so Model D
        // reselection moves on to an `https` candidate instead of leaking the
        // delegated token in cleartext. A target the consumer named was refused before.
        if self.refuses_cleartext(target) {
            log::warn!(
                "SCP: skipping cleartext producer {} under the production SBI profile",
                target.to_uri()
            );
            return ForwardOutcome::Undeliverable(Undeliverable {
                target: target.to_uri(),
                error: Some(SbiError::TlsError(format!(
                    "{} is not https; the production SBI profile forwards over TLS only",
                    target.to_uri()
                ))),
                tried: false,
            });
        }

        let to_scp = matches!(hop, NextHop::Scp { .. });
        if to_scp && scp_hops_left(&request.http.headers) == Some(0) {
            return ForwardOutcome::Final {
                response: self.stamp_server(problem_response(
                    502,
                    "Bad Gateway",
                    "Maximum number of SCP hops reached",
                    "MAX_SCP_HOPS_REACHED",
                )),
                sent: false,
            };
        }

        let Some(mut permit) = self.circuit_permit(&next.authority_key()) else {
            return ForwardOutcome::Undeliverable(Undeliverable {
                target: target.to_uri(),
                error: None,
                tried: false,
            });
        };

        let mut fwd = SbiRequest::default();
        fwd.header.method = request.header.method.clone();
        fwd.header.uri = format!("{}{}", next.prefix, request.header.uri);
        fwd.http.params = request.http.params.clone();
        // scpd-05: never leak the SCP cache-key (`ck`) or any other SCP-internal
        // query parameter to the producer (TS 29.500 §6.10.2.6).
        fwd.http.params.retain(|k, _| !is_scp_internal_param(k));
        fwd.http.headers = forwardable_request_headers(&request.http.headers);
        // #2080: and the client certificate this SCP verified, in place of any
        // the consumer sent.
        if let Some(xfcc) = forwarded_client_cert(request) {
            fwd.http
                .headers
                .insert("x-forwarded-client-cert".to_string(), xfcc);
        }
        fwd.http.content = request.http.content.clone();
        fwd.http.parts = request.http.parts.clone();
        fwd.http.binary_content = request.http.binary_content.clone();

        self.apply_forward_loop_headers(&mut fwd.http.headers, to_scp);

        if let Some(root) = hop.relay() {
            let kept = headers_for_relay(&request.http.headers, hop.selects());
            fwd.http.headers.extend(kept);
            if root != target {
                header_set(
                    &mut fwd.http.headers,
                    custom_header::TARGET_APIROOT,
                    target.to_uri(),
                );
            }
        }

        let client = self.client_for(next);
        let peer = Peer {
            target,
            sets: relay.sets,
        };

        // The consumer's assertion goes to those that it is for (TS 33.501 §13.3.8.2,
        // §13.4.1.3): the producer when the audience has its NF type, and an SCP that
        // selects when that SCP is to request the token. A producer in another PLMN cannot
        // verify it (§13.3.8.1).
        let for_the_producer =
            !matches!(hop, NextHop::Sepp(_)) && assertion_is_for_the_producer(request);
        let for_the_token = grant.is_none() && hop.selects();
        if !for_the_producer && !for_the_token {
            fwd.http
                .headers
                .retain(|k, _| !k.eq_ignore_ascii_case(custom_header::CLIENT_CREDENTIALS));
        }

        // The token must be there *before* the request is forwarded: without one the
        // consumer gets 400 MISSING_ACCESS_TOKEN_INFO or 403 ACCESS_TOKEN_DENIED
        // (TS 29.500 §6.10.11.2.2 / §6.10.11.2.2A). It is always the consumer's
        // (#101): `client` never attaches one of its own.
        let grant = grant.as_ref();

        // scpd-07: keep a pristine (pre-token) copy for a single refresh-and-
        // retry on a delegated 401/403 Bearer challenge. Cloned BEFORE the
        // Bearer header is set, so the retry cannot replay the token the
        // producer just refused.
        let retry_fwd = grant.map(|_| fwd.clone());

        if let Some(grant) = grant {
            match Self::delegated_token(grant).await {
                Ok(token) => fwd
                    .http
                    .set_header("Authorization", format!("Bearer {token}")),
                Err(e) => {
                    // scpd-#209: Final, not Undeliverable. The token is minted
                    // for (consumer, target NF TYPE, scope), so every instance
                    // of that type would get the same refusal — reselecting
                    // would just repeat the NRF round-trip.
                    return ForwardOutcome::Final {
                        response: self.stamp_server(token_acquisition_failure_response(&e)),
                        sent: false,
                    };
                }
            }
        }

        permit.client = Some(client.clone());
        let mut upstream = match client.send_request(fwd).await {
            Ok(response) => response,
            Err(e) => {
                // scpd-#102: a transport failure (connect refused / timeout) is
                // a circuit failure.
                permit.record(false);
                if hop.relay().is_none() && matches!(e, SbiError::Timeout) {
                    self.overload.note(request, peer, None, relay.retargeted);
                }
                // scpd-#209: only a provably-undelivered failure may be replayed
                // on another producer; see `is_provably_undelivered`.
                return if is_provably_undelivered(&e) {
                    ForwardOutcome::Undeliverable(Undeliverable {
                        target: target.to_uri(),
                        error: Some(e),
                        tried: true,
                    })
                } else {
                    ForwardOutcome::Final {
                        response: self.stamp_server(upstream_error_response(&target.to_uri(), &e)),
                        sent: true,
                    }
                };
            }
        };

        // scpd-07: when the producer rejects the token of this SCP with
        // 401/403 + a Bearer `WWW-Authenticate`, the cached token was refused —
        // invalidate it, mint a fresh one, and retry exactly once
        // (TS 29.500 §6.10.11.2.3). If it still fails, the response is relayed.
        // Without a fresh token there is nothing to retry with. Neither is there a retry
        // when the consumer or the producer wants none (§5.2.3.3.13, §5.2.3.3.8).
        if matches!(upstream.status, 401 | 403) && www_authenticate_is_bearer(&upstream) {
            let once = no_retries(request) || response_info_says(&upstream, "no-retry");
            if let (Some(grant), Some(mut retry)) = (grant, retry_fwd) {
                // #101 criterion 4: evict only THIS consumer's token. The
                // producer refused a token minted for this consumer, which says
                // nothing about any other consumer's — and clearing the whole
                // cache would make one consumer's 401 re-mint the entire
                // fleet's tokens.
                if grant.consumer.may_use_cached_token() {
                    grant
                        .wanted
                        .oauth2
                        .invalidate_token(
                            &grant.consumer.token,
                            grant.wanted.target_nf_type,
                            &grant.wanted.scope,
                        )
                        .await;
                }
                let fresh = match once {
                    true => None,
                    false => Some(Self::delegated_token(grant).await),
                };
                match fresh {
                    None => {}
                    Some(Ok(token)) => {
                        retry
                            .http
                            .set_header("Authorization", format!("Bearer {token}"));
                        if let Ok(retried) = client.send_request(retry).await {
                            upstream = retried;
                        }
                    }
                    Some(Err(_)) => log::warn!(
                        "SCP: no fresh access token after the producer refused the last \
                         one; relaying the producer's answer"
                    ),
                }
            }
        }

        self.overload
            .note(request, peer, Some(&upstream), relay.retargeted);

        // scpd-#102: record the forward outcome against the circuit breaker.
        // An SCP or SEPP has many producers behind it. The overload of one of them is no
        // reason to stop the requests to the others.
        permit.record(hop.relay().is_some() || !shows_overload(&upstream));

        let mut relayed = SbiResponse::with_status(upstream.status);
        relayed.http.headers = relayable_response_headers(&upstream.http.headers);
        relayed.http.content = upstream.http.content.clone();
        relayed.http.parts = upstream.http.parts.clone();
        relayed.http.binary_content = upstream.http.binary_content.clone();

        // scpd-02/scpd-12: tell the consumer which producer the SCP (re)selected,
        // in `nfinst=<uuid>[; nfset=<set>]` ABNF form, plus its NF group id —
        // for a success, and for an error of a producer that has the context now
        // (TS 29.500 §5.2.3.2.8 / §6.10.3.4).
        if (200..=299).contains(&upstream.status) || context_transferred(&upstream) {
            // scpd-#208: PRESERVE a Producer-Id the producer or a downstream SCP
            // already supplied instead of overwriting it (§6.10.3.4). `set_header`
            // replaced it, which discarded the more authoritative value: a
            // downstream SCP's is derived from the profile of the instance IT
            // selected, and a producer naming itself is first-hand. Ours is
            // second-hand by comparison, so it belongs only where there is nothing.
            let downstream_producer_id = relayed
                .http
                .get_header(custom_header::PRODUCER_ID)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty());
            match downstream_producer_id {
                Some(existing) => log::debug!(
                    "SCP relay: keeping downstream 3gpp-Sbi-Producer-Id {existing} rather than \
                     replacing it with our own"
                ),
                None => {
                    if let Some(id) = relay.producer_id.filter(|s| !s.is_empty()) {
                        relayed.http.set_header(custom_header::PRODUCER_ID, id);
                    }
                }
            }
            if let Some(g) = relay.group_id.filter(|s| !s.is_empty()) {
                relayed
                    .http
                    .set_header(custom_header::TARGET_NF_GROUP_ID, g);
            }
        }
        if relay.retargeted {
            self.report_changed_target(&mut relayed, target, request);
        }

        // scpd-03: a relayed producer error (4xx/5xx) carries this SCP's Via
        // (TS 29.500 §6.10.8.3); its body/status stay verbatim.
        if upstream.status >= 400 {
            self.append_via(&mut relayed.http);
        }

        // scpd-#209: the producer ANSWERED, so this is the answer even at 4xx/5xx.
        // Reselecting on a producer-generated error would be wrong twice: the
        // producer is up (so the set is not the problem), and a 409 or a 404 is
        // frequently the semantically correct answer that a sibling instance would
        // have no business overriding.
        ForwardOutcome::Answered(relayed)
    }

    /// Send the request to the first producer that can be reached, and relay its answer
    /// (scpd-#209, #3062, TS 29.500 §6.10.8.2).
    ///
    /// `named` is the target that the consumer named, if it did. The producers that the
    /// `queries` find follow, one query after the other. A producer is only left for the
    /// next one when the request provably never got to it. `max_producer_attempts`
    /// bounds the number of producers, the named one included, and [`MAX_QUERIES`] the
    /// number of queries, those that find nothing included. `nrf` is the one to ask.
    ///
    /// A consumer can ask for one attempt only, and an error tells it which producers were
    /// tried, see [`Attempts::tell`].
    async fn forward_to_first_reachable(
        &self,
        request: &SbiRequest,
        named: Option<ApiRoot>,
        queries: Vec<ProducerQuery>,
        nrf: Option<&Nrf>,
        grant: Option<TokenGrant>,
    ) -> SbiResponse {
        let mut attempts = Attempts::default();
        let mut response = self
            .try_producers(request, named, queries, nrf, grant, &mut attempts)
            .await;
        attempts.tell(&mut response, no_retries(request));
        response
    }

    /// [`Self::forward_to_first_reachable`], with the attempts noted.
    async fn try_producers(
        &self,
        request: &SbiRequest,
        named: Option<ApiRoot>,
        queries: Vec<ProducerQuery>,
        nrf: Option<&Nrf>,
        grant: Option<TokenGrant>,
        attempts: &mut Attempts,
    ) -> SbiResponse {
        let once = no_retries(request);
        let max_attempts = self.config.max_producer_attempts.max(1);
        let asked_plmns = target_plmns(&request.http);
        let mut tried: Vec<ApiRoot> = Vec::new();
        let mut last_undeliverable: Option<Undeliverable> = None;
        let mut any_transport_failure = false;
        let mut discovery_error: Option<SbiResponse> = None;
        // Those that the request was held back from. They are no attempts: nothing was sent.
        let mut held_back: Vec<ApiRoot> = Vec::new();
        let mut set_decisions = SetDecisions::new();
        let mut overloaded: Option<SbiResponse> = None;

        if let Some(target) = named {
            // #1868: a target that is not `https` is a bad request under production,
            // refused before anything is dialled. Its bearer never leaves the SCP.
            if self.refuses_cleartext(&target) {
                log::warn!(
                    "SCP: refusing to forward to cleartext target {} under the production \
                     SBI profile",
                    target.to_uri()
                );
                return self.stamp_server(cleartext_target_response(&target.to_uri()));
            }
            // The consumer named the target, so there is nothing to tell it.
            let relay = RelayContext {
                plmns: &asked_plmns,
                ..RelayContext::default()
            };
            let outcome = self
                .forward_once(request, &target, relay, grant.clone())
                .await;
            if outcome.was_tried() {
                attempts.note_named();
            }
            match outcome {
                ForwardOutcome::Answered(response) | ForwardOutcome::Final { response, .. } => {
                    return response
                }
                ForwardOutcome::Undeliverable(u) => {
                    any_transport_failure = u.error.is_some();
                    last_undeliverable = Some(u);
                }
            }
            tried.push(target);
        }

        let mut queries = std::collections::VecDeque::from(queries);
        let mut asked = 0;
        'queries: while let Some(query) = queries.pop_front() {
            if tried.len() >= max_attempts || (once && !attempts.is_empty()) {
                break;
            }
            if asked == MAX_QUERIES {
                log::warn!(
                    "SCP: gave up after {MAX_QUERIES} NRF queries for one request, others \
                     are left out"
                );
                break;
            }
            asked += 1;
            let producers = match self.discover(request, &query, nrf).await {
                Ok(producers) => producers,
                Err(response) => {
                    // The next query would not fare better at an NRF that is out of
                    // order. One that found nothing can still know another entity.
                    let nrf_failed = response.status >= 500;
                    discovery_error.get_or_insert(response);
                    if nrf_failed {
                        break;
                    }
                    continue;
                }
            };
            // A consumer that names the NF instance lets the SCP find its NF set
            // (§6.10.5.1 NOTE 4).
            if query.factors.contains_key("target-nf-instance-id")
                && query.members == Members::default()
            {
                queries.extend(
                    producers
                        .iter()
                        .flat_map(|producer| &producer.nf_set_ids)
                        .filter_map(|set| set_query(&query.factors, set))
                        .map(|of_set| ProducerQuery {
                            subscription: query.subscription.clone(),
                            ..of_set
                        })
                        .take(MAX_QUERIES),
                );
            }
            for producer in producers {
                if once && !attempts.is_empty() {
                    break 'queries;
                }
                if tried.contains(&producer.target) || held_back.contains(&producer.target) {
                    continue;
                }
                if tried.len() >= max_attempts {
                    log::warn!(
                        "SCP: gave up after {max_attempts} producer(s), others are untried \
                         because max_producer_attempts is {max_attempts}"
                    );
                    break 'queries;
                }
                let peer = Peer {
                    target: &producer.target,
                    sets: &producer.nf_set_ids,
                };
                let now = Instant::now();
                if let Some(reason) =
                    self.overload
                        .holds_back(request, peer, &mut set_decisions, now)
                {
                    let target = producer.target.to_uri();
                    log::warn!(
                        "SCP: not sent to {target}, {} (TS 29.500 §6.4.2)",
                        reason.why
                    );
                    overloaded = Some(overloaded_response(&target, &reason));
                    attempts.note_held_back(producer.producer_id());
                    held_back.push(producer.target);
                    continue;
                }
                log::debug!(
                    "SCP: {} {} -> {} (producer {}, attempt {})",
                    request.header.method,
                    nextgcore_sbi::log_redact::redact_callback_tokens(&request.header.uri),
                    producer.target.to_uri(),
                    producer.nf_instance_id,
                    tried.len() + 1
                );
                let producer_id = producer.producer_id();
                let relay = RelayContext {
                    producer_id: producer_id.as_deref(),
                    group_id: producer.nf_group_id.as_deref(),
                    retargeted: true,
                    sets: &producer.nf_set_ids,
                    plmns: if producer.plmns.is_empty() {
                        &asked_plmns
                    } else {
                        &producer.plmns
                    },
                };
                let notification = producer.callback_path.map(|path| {
                    let mut notification = request.clone();
                    notification.header.uri = path;
                    notification
                });
                let request = notification.as_ref().unwrap_or(request);
                let outcome = self
                    .forward_once(request, &producer.target, relay, grant.clone())
                    .await;
                if outcome.was_tried() {
                    attempts.note(&producer.nf_instance_id, producer_id.as_deref());
                } else if matches!(outcome, ForwardOutcome::Undeliverable(_))
                    && overloaded.is_none()
                {
                    // The answer is that of an overloaded one, if there is one.
                    attempts.note_held_back(producer_id.clone());
                }
                match outcome {
                    ForwardOutcome::Answered(response) | ForwardOutcome::Final { response, .. } => {
                        return response
                    }
                    ForwardOutcome::Undeliverable(u) => {
                        any_transport_failure |= u.error.is_some();
                        last_undeliverable = Some(u);
                    }
                }
                tried.push(producer.target);
            }
        }

        // A producer is there, only not for this request now. A consumer that wants one attempt
        // gets the result of that, if there was one.
        if let Some(response) = overloaded.filter(|_| !once || attempts.is_empty()) {
            return self.stamp_server(response);
        }
        self.stamp_server(match last_undeliverable {
            Some(u) if any_transport_failure => {
                return self.unreachable_response(tried.len(), &u);
            }
            // Every producer was shed by its circuit breaker, so nothing was sent.
            Some(u) => circuit_open_response(&u.target),
            // No producer was found. Without an error there was no query, which no
            // route does.
            None => discovery_error.unwrap_or_else(|| {
                endpoint_selection_error_response(EndpointSelectionError::NoCandidate, None, None)
            }),
        })
    }

    /// Hand the request to the SCP that does the selection (TS 29.500 §6.10.3.2), as
    /// received but for the token.
    async fn delegate(
        &self,
        request: &SbiRequest,
        scp: &ApiRoot,
        grant: Option<TokenGrant>,
    ) -> SbiResponse {
        let hop = NextHop::Scp {
            api_root: scp.clone(),
            selects: true,
        };
        let relay = RelayContext::default();
        match self.forward_by(request, scp, &hop, relay, grant).await {
            ForwardOutcome::Answered(response) | ForwardOutcome::Final { response, .. } => response,
            ForwardOutcome::Undeliverable(u) if u.error.is_none() => {
                self.stamp_server(circuit_open_response(&u.target))
            }
            ForwardOutcome::Undeliverable(u) => self.unreachable_response(1, &u),
        }
    }

    /// The answer when no request got to any of `tried` producers, the last one of which
    /// was `last`.
    fn unreachable_response(&self, tried: usize, last: &Undeliverable) -> SbiResponse {
        let reason = last
            .error
            .as_ref()
            .map_or_else(|| "circuit open".to_string(), SbiError::to_string);
        self.stamp_server(problem_response(
            504,
            "Gateway Timeout",
            &format!(
                "SCP could not reach any of {tried} producer(s); last was {} ({reason})",
                last.target
            ),
            "TARGET_NF_NOT_REACHABLE",
        ))
    }

    /// Handle one inbound SBI request end-to-end (the server handler entry
    /// point).
    pub async fn handle(&self, mut request: SbiRequest) -> SbiResponse {
        // scpd-04: reject looped requests before any forwarding.
        if let Some(rejection) = self.ingress_guard(&request) {
            return rejection;
        }

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(u64::MAX);
        match self.route(&request) {
            // scpd-#210: a notification goes straight to its callback URI — no
            // discovery query, and no token (`grant: None`), because
            // the callback target is not a discovered producer and never asked for
            // one (TS 29.500 §6.10.7).
            //
            // `3gpp-Sbi-Callback` itself is deliberately **not** added to
            // `is_scp_consumed`: it identifies the message as a notification to the
            // receiver, so stripping it would remove information the SCP merely
            // read.
            RouteDecision::Callback {
                target,
                forward_uri,
            } => {
                if let Some(uri) = forward_uri {
                    request.header.uri = uri;
                }
                // The request URI of a relayed callback can carry the notified
                // NF's bearer token (#940, #789): logged redacted.
                log::debug!(
                    "SCP callback: {} {} -> {} (no discovery, no token)",
                    request.header.method,
                    nextgcore_sbi::log_redact::redact_callback_tokens(&request.header.uri),
                    target.to_uri()
                );
                self.forward_to_first_reachable(&request, Some(target), Vec::new(), None, None)
                    .await
            }
            // No token either: a default subscription is a callback too.
            RouteDecision::DefaultSubscription => {
                let mut factors = discovery_factors(&request.http);
                if let Err(refusal) =
                    self.check_sender(&request, now, None, Some(&mut factors), false)
                {
                    return self.refuse_sender(&refusal, false);
                }
                if let Some(scp) = self.config.next_hops.selecting_scp() {
                    return self.delegate(&request, scp, None).await;
                }
                let nrf = match self.nrfs.asked_by(&request) {
                    Ok(asked) => asked.discovery,
                    Err(refused) => return self.refuse_nrf(refused),
                };
                let subscription = match wanted_subscription(&request.http) {
                    Ok(subscription) => subscription,
                    Err(header) => {
                        return self.stamp_server(problem_response(
                            400,
                            "Bad Request",
                            &format!(
                                "{header} is required to select a default notification \
                                 subscription"
                            ),
                            "MANDATORY_IE_MISSING",
                        ))
                    }
                };
                let query = ProducerQuery {
                    factors,
                    members: Members::default(),
                    subscription: Some(subscription),
                };
                self.forward_to_first_reachable(&request, None, vec![query], nrf, None)
                    .await
            }
            decision @ (RouteDecision::TargetApiRoot(_)
            | RouteDecision::Binding
            | RouteDecision::Discover) => {
                // Who sent the request is settled first: a refused consumer costs
                // no NRF request and learns nothing about the producers.
                let asked = self.nrfs.asked_by(&request);
                let token_nrf = asked.map_or(self.nrfs.own(), |asked| asked.token);
                let wanted = match self.wanted_token(&request, now, token_nrf) {
                    Ok(wanted) => wanted,
                    Err(refusal) => return self.refuse_sender(&refusal, true),
                };
                let named = match decision {
                    RouteDecision::TargetApiRoot(target) => Some(target),
                    _ => None,
                };
                let mut factors = discovery_factors(&request.http);
                let by_binding = !queries_of_binding(&request, &factors).is_empty();
                let mut discovers = named.is_none() || by_binding || !factors.is_empty();
                let claims_requester = factors.keys().any(|name| name.starts_with("requester-"));
                let needs_token = wanted.is_some();
                let discovery = discovers.then_some(&mut factors);
                let grant = match self.check_sender(&request, now, wanted, discovery, by_binding) {
                    Ok(grant) => grant,
                    // The consumer named the target and claims nothing. It gets there, and
                    // nothing is asked for a consumer that is not known.
                    Err(refusal) if named.is_some() && !needs_token && !claims_requester => {
                        log::info!("SCP: no other producer than the named target: {refusal:?}");
                        discovers = false;
                        None
                    }
                    Err(refusal) => return self.refuse_sender(&refusal, needs_token),
                };
                // An SCP that selects also selects again when a target is down.
                let selecting = self.config.next_hops.selecting_scp();
                if let (None, Some(scp)) = (&named, selecting) {
                    if let (Err(refused), true) = (asked, needs_token) {
                        return self.refuse_nrf(refused);
                    }
                    return self.delegate(&request, scp, grant).await;
                }
                // A binding names every producer with the context of the resource, so
                // no other one is asked when these are gone. Without a binding, the
                // discovery headers select (§6.10.8.2).
                let mut queries = queries_of_binding(&request, &factors);
                if queries.is_empty() && !factors.is_empty() {
                    queries.push(ProducerQuery {
                        factors,
                        ..ProducerQuery::default()
                    });
                }
                if selecting.is_some() || !discovers {
                    queries.clear();
                }
                let nrf = match asked {
                    Ok(asked) => asked.discovery,
                    Err(refused) if needs_token || !queries.is_empty() => {
                        return self.refuse_nrf(refused)
                    }
                    Err(_) => None,
                };
                self.forward_to_first_reachable(&request, named, queries, nrf, grant)
                    .await
            }
            // scpd-03: SCP-originated routing rejection carries our `Server`.
            RouteDecision::Reject => self.stamp_server(problem_response(
                400,
                "Bad Request",
                "Request carries neither a valid 3gpp-Sbi-Target-apiRoot, a \
                 3gpp-Sbi-Routing-Binding with a binding entity, nor 3gpp-Sbi-Discovery-* headers",
                "MANDATORY_IE_MISSING",
            )),
        }
    }
}

/// #1811: the scope the SCP asks for on the consumer's behalf when the request
/// names none in `3gpp-Sbi-Access-Scope`: the service scope plus the
/// resource-level scope the operation needs (TS 29.500 §6.7.3), exactly what a
/// direct consumer asks for ([`nextgcore_sbi::resource_scope`]). Empty when the
/// request names no service.
fn delegated_token_scope(request: &SbiRequest) -> String {
    nextgcore_sbi::resource_scope::access_token_scope(
        &UriComponents::parse(&request.header.uri)
            .api_name
            .unwrap_or_default(),
        &request.header.method,
        &request.header.uri,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The proxy config these tests run under: the dev profile, because every
    /// peer here is a loopback cleartext stand-in (#1868). Set on the config
    /// rather than through the process-global override, so the production tests
    /// below can sit beside them without a lock.
    fn dev_config() -> ScpProxyConfig {
        ScpProxyConfig {
            sbi_profile: SbiProfile::Dev,
            ..ScpProxyConfig::default()
        }
    }

    /// A Client Credentials Assertion with valid claims for `nf_instance_id`. No
    /// certificate: the SCPs of this module have no trust anchors and leave the
    /// verification to the NRF.
    fn consumer_cca(nf_instance_id: &str) -> String {
        let key = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).expect("key");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        nextgcore_sbi::oauth::mint_cca(&key, nf_instance_id, "NRF", now, 300, &[])
    }

    trait SentBy {
        /// The request as sent by the consumer `nf_instance_id`, with its CCA.
        fn sent_by(self, nf_instance_id: &str) -> Self;
    }

    impl SentBy for SbiRequest {
        fn sent_by(self, nf_instance_id: &str) -> Self {
            self.with_header(discovery_header::REQUESTER_NF_INSTANCE_ID, nf_instance_id)
                .with_header(
                    custom_header::CLIENT_CREDENTIALS,
                    consumer_cca(nf_instance_id),
                )
        }
    }

    /// #1680: the SCP scopes a token for the MB-SMF from either spelling, and maps
    /// it to the library's `MB_SMF`.
    #[test]
    fn the_scp_maps_both_mb_smf_spellings_1680() {
        for raw in ["MB_SMF", "mb_smf", "MBSMF"] {
            assert_eq!(nf_type_from_str(raw), Some(NfType::Mbsmf), "{raw}");
        }
        assert_eq!(NfType::Mbsmf.to_str(), "MB_SMF");
    }

    /// nextgsim#469 C1: this table mirrors the library's parser for every
    /// TS 29.510 spelling the library emits, `SENF` included, so a request
    /// routed to a SenF gets a SENF-audience token.
    #[test]
    fn the_scp_parses_every_library_nf_type_469() {
        for raw in [
            "NRF", "UDM", "AMF", "SMF", "AUSF", "NEF", "PCF", "SMSF", "NSSF", "UDR", "LMF", "GMLC",
            "5G_EIR", "SEPP", "UPF", "N3IWF", "AF", "UDSF", "BSF", "CHF", "NWDAF", "PCSCF", "CBCF",
            "HSS", "UCMF", "SCP", "NSSAAF", "MFAF", "MB_SMF", "MBSTF", "PANF", "TSCTSF", "EASDF",
            "EES", "DCCF", "NSACF", "PKMF", "MNPF", "SMSF_5G", "SENF",
        ] {
            let nf = NfType::from_nf_type_str(raw).expect(raw);
            assert_eq!(nf.to_str(), raw);
            assert_eq!(nf_type_from_str(raw), Some(nf), "{raw}");
        }
        assert_eq!(nf_type_from_str("senf"), Some(NfType::Senf));
    }
    use std::sync::atomic::{AtomicU64, Ordering};

    // ------------------------------------------------------------------
    // Unit tests: parsing, header stripping, binding normalization
    // ------------------------------------------------------------------

    #[test]
    fn test_token_acquisition_failure_mapping() {
        // NRF MISSING_PARAMETER (or the SCP lacking requester info) -> 400
        // MISSING_ACCESS_TOKEN_INFO (TS 29.500 §6.10.11.2.2).
        let missing = token_acquisition_failure_response(&SbiError::TokenRequestRefused {
            status: 400,
            code: TokenRefusalCode::MissingParameter,
        });
        assert_eq!(missing.status, 400);
        assert!(missing
            .http
            .content
            .as_deref()
            .unwrap_or_default()
            .contains("MISSING_ACCESS_TOKEN_INFO"));

        // Any other rejection / unreachable NRF -> 403 ACCESS_TOKEN_DENIED.
        for e in [
            SbiError::TokenRequestRefused {
                status: 403,
                code: TokenRefusalCode::InvalidClient,
            },
            // The word in a text decides nothing (#2626).
            SbiError::AuthorizationFailed("MISSING_PARAMETER".into()),
            SbiError::Timeout,
        ] {
            let denied = token_acquisition_failure_response(&e);
            assert_eq!(denied.status, 403);
            assert!(denied
                .http
                .content
                .as_deref()
                .unwrap_or_default()
                .contains("ACCESS_TOKEN_DENIED"));
        }
    }

    #[test]
    fn test_apiroot_parse_variants() {
        let r = ApiRoot::parse("http://10.0.0.1:7778").unwrap();
        assert_eq!(r.scheme, UriScheme::Http);
        assert_eq!(r.host, "10.0.0.1");
        assert_eq!(r.port, 7778);
        assert_eq!(r.prefix, "");

        let r = ApiRoot::parse("https://udm.5gc.example.org").unwrap();
        assert_eq!(r.scheme, UriScheme::Https);
        assert_eq!(r.port, 443);

        let r = ApiRoot::parse("http://smf.local").unwrap();
        assert_eq!(r.port, 80);

        let r = ApiRoot::parse("http://nrf:7777/prefix/a/").unwrap();
        assert_eq!(r.prefix, "/prefix/a");
        assert_eq!(r.to_uri(), "http://nrf:7777/prefix/a");

        assert!(ApiRoot::parse("ftp://x:21").is_err());
        assert!(ApiRoot::parse("no-scheme").is_err());
        assert!(ApiRoot::parse("http://").is_err());
        // A numeric port that overflows u16 is rejected; a non-numeric
        // ":suffix" is treated as part of the (opaque) host, default port.
        assert!(ApiRoot::parse("http://h:99999").is_err());
        assert_eq!(ApiRoot::parse("http://h:notaport").unwrap().port, 80);
    }

    #[test]
    fn test_forwardable_request_headers_strip() {
        let mut headers = HashMap::new();
        headers.insert(":authority".to_string(), "scp:7777".to_string());
        headers.insert("connection".to_string(), "keep-alive".to_string());
        headers.insert("Transfer-Encoding".to_string(), "chunked".to_string());
        headers.insert("content-length".to_string(), "42".to_string());
        headers.insert(
            "3gpp-sbi-target-apiroot".to_string(),
            "http://udm:7777".to_string(),
        );
        // Case-variant SCP-consumed headers must also be stripped
        // (hyper lowercases on the wire, but in-process casing varies).
        headers.insert(
            "3GPP-SBI-DISCOVERY-TARGET-NF-TYPE".to_string(),
            "UDM".to_string(),
        );
        headers.insert(
            "3gpp-Sbi-Routing-Binding".to_string(),
            "bl=nf-instance; nfinst=x".to_string(),
        );
        // End-to-end headers must pass through untouched.
        headers.insert("content-type".to_string(), "application/json".to_string());
        headers.insert("3gpp-sbi-oci".to_string(), "Timestamp: x; oci".to_string());
        headers.insert("3gpp-Sbi-Lci".to_string(), "Timestamp: y; lci".to_string());
        headers.insert("authorization".to_string(), "Bearer tok".to_string());

        let fwd = forwardable_request_headers(&headers);
        assert!(!fwd.keys().any(|k| k.starts_with(':')));
        assert!(!fwd.contains_key("connection"));
        assert!(!fwd.contains_key("Transfer-Encoding"));
        assert!(!fwd.contains_key("content-length"));
        assert!(!fwd.contains_key("3gpp-sbi-target-apiroot"));
        assert!(!fwd.contains_key("3GPP-SBI-DISCOVERY-TARGET-NF-TYPE"));
        assert!(!fwd.contains_key("3gpp-Sbi-Routing-Binding"));
        assert_eq!(
            fwd.get("content-type").map(String::as_str),
            Some("application/json")
        );
        assert_eq!(
            fwd.get("3gpp-sbi-oci").map(String::as_str),
            Some("Timestamp: x; oci")
        );
        assert_eq!(
            fwd.get("3gpp-Sbi-Lci").map(String::as_str),
            Some("Timestamp: y; lci")
        );
        assert_eq!(
            fwd.get("authorization").map(String::as_str),
            Some("Bearer tok")
        );
    }

    #[test]
    fn test_relayable_response_headers_keep_sbi_custom() {
        let mut headers = HashMap::new();
        headers.insert("connection".to_string(), "close".to_string());
        headers.insert("content-length".to_string(), "10".to_string());
        headers.insert(
            "3gpp-sbi-binding".to_string(),
            "bl=nf-instance; nfinst=abc".to_string(),
        );
        headers.insert("3gpp-sbi-oci".to_string(), "oci-val".to_string());
        headers.insert("3gpp-sbi-lci".to_string(), "lci-val".to_string());

        let relayed = relayable_response_headers(&headers);
        assert!(!relayed.contains_key("connection"));
        assert!(!relayed.contains_key("content-length"));
        // Binding/Oci/Lci are end-to-end: relayed untouched.
        assert_eq!(
            relayed.get("3gpp-sbi-binding").map(String::as_str),
            Some("bl=nf-instance; nfinst=abc")
        );
        assert_eq!(
            relayed.get("3gpp-sbi-oci").map(String::as_str),
            Some("oci-val")
        );
        assert_eq!(
            relayed.get("3gpp-sbi-lci").map(String::as_str),
            Some("lci-val")
        );
    }

    #[test]
    fn test_route_decision_priority() {
        let proxy = ScpProxy::new(dev_config());

        // Target-apiRoot wins even when discovery headers are present.
        let mut req = SbiRequest::get("/nudm-sdm/v1/x");
        req.http.set_target_apiroot("http://udm:7777");
        req.http.set_header(discovery_header::TARGET_NF_TYPE, "UDM");
        assert!(matches!(proxy.route(&req), RouteDecision::TargetApiRoot(_)));

        // Discovery headers alone -> Discover.
        let mut req = SbiRequest::get("/nudm-sdm/v1/x");
        req.http.set_header(discovery_header::TARGET_NF_TYPE, "UDM");
        assert_eq!(proxy.route(&req), RouteDecision::Discover);

        // A Routing-Binding that names no entity is as good as none.
        let mut req = SbiRequest::get("/nudm-sdm/v1/x");
        req.http.set_routing_binding("bl=nf-instance");
        assert_eq!(proxy.route(&req), RouteDecision::Reject);
        req.http.set_header(discovery_header::TARGET_NF_TYPE, "UDM");
        assert_eq!(proxy.route(&req), RouteDecision::Discover);

        // A Routing-Binding goes before the discovery headers.
        req.http
            .set_routing_binding("bl=nf-instance; nfinst=udm-instance-1");
        assert_eq!(proxy.route(&req), RouteDecision::Binding);

        // Nothing at all -> Reject.
        let req = SbiRequest::get("/nudm-sdm/v1/x");
        assert_eq!(proxy.route(&req), RouteDecision::Reject);
    }

    // ------------------------------------------------------------------
    // Strict-peer tests: missing mandatory headers -> 400 ProblemDetails
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn test_reject_without_routing_headers_is_400_problem() {
        let proxy = ScpProxy::new(dev_config());
        let response = proxy.handle(SbiRequest::get("/nudm-sdm/v1/x")).await;
        assert_eq!(response.status, 400);
        assert_eq!(
            response.http.get_header("content-type").map(String::as_str),
            Some("application/problem+json")
        );
        let problem: ProblemDetails = response.json_body().unwrap();
        assert_eq!(problem.status, Some(400));
        assert_eq!(problem.cause.as_deref(), Some("MANDATORY_IE_MISSING"));
    }

    #[tokio::test]
    async fn test_discovery_missing_requester_nf_type_is_400() {
        let proxy = ScpProxy::new(ScpProxyConfig {
            nrf_uri: Some("http://127.0.0.1:1".into()),
            ..dev_config()
        });
        let mut req = SbiRequest::get("/nudm-sdm/v1/x");
        req.http.set_header(discovery_header::TARGET_NF_TYPE, "UDM");
        let response = proxy.handle(req).await;
        assert_eq!(response.status, 400);
        let problem: ProblemDetails = response.json_body().unwrap();
        assert_eq!(problem.cause.as_deref(), Some("MANDATORY_IE_MISSING"));
        assert!(problem
            .detail
            .as_deref()
            .unwrap()
            .contains("requester-nf-type"));
    }

    #[tokio::test]
    async fn test_discovery_without_nrf_configured_is_503() {
        let proxy = ScpProxy::new(dev_config());
        let mut req = SbiRequest::get("/nudm-sdm/v1/x");
        req.http.set_header(discovery_header::TARGET_NF_TYPE, "UDM");
        req.http
            .set_header(discovery_header::REQUESTER_NF_TYPE, "AMF");
        let response = proxy.handle(req).await;
        assert_eq!(response.status, 503);
        let problem: ProblemDetails = response.json_body().unwrap();
        assert_eq!(problem.cause.as_deref(), Some("NRF_NOT_AVAILABLE"));
    }

    #[tokio::test]
    async fn test_invalid_target_apiroot_is_400() {
        let proxy = ScpProxy::new(dev_config());
        let mut req = SbiRequest::get("/nudm-sdm/v1/x");
        req.http.set_target_apiroot("not-a-uri");
        let response = proxy.handle(req).await;
        assert_eq!(response.status, 400);
    }

    // ------------------------------------------------------------------
    // HTTP-level integration tests: real HTTP/2 hops through the SCP
    // (ephemeral ports, bounded timeouts, fully async — no blocking threads)
    // ------------------------------------------------------------------

    /// Reserve a loopback port for a test server.
    ///
    /// Delegates to the shared helper. This crate previously carried its own
    /// process-wide dedup (PR #138); that logic now lives in one place so all
    /// 21 crates share it and there is a single site to harden further.
    /// Reserve a loopback port by KEEPING IT BOUND (#313).
    ///
    /// Every port this module acquires is then served -- by one of the
    /// `start_*` helpers or by an inline `SbiServer` -- so none of them wants
    /// the bare number `free_port` returns. That number leaves the port unbound
    /// between selection and use, and this file is where the symptom was first
    /// measured: roughly 1 run in 10 failed to bind before the in-process
    /// issued-port set was added, and that set does not cover a second test
    /// BINARY.
    fn reserve_port() -> nextgcore_sbi::test_support::BoundListener {
        nextgcore_sbi::test_support::bound_listener()
    }

    /// Start a mock producer that echoes the request (method, uri, body and
    /// selected headers) as JSON and returns Binding/Oci headers.
    async fn start_mock_producer(
        reservation: nextgcore_sbi::test_support::BoundListener,
    ) -> nextgcore_sbi::server::SbiServer {
        let (listener, addr) = reservation.into_parts();
        let server = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(addr),
            listener,
        );
        server
            .start(|request: SbiRequest| async move {
                let echoed = serde_json::json!({
                    "method": request.header.method,
                    "uri": request.header.uri,
                    "body": request.http.content,
                    "sawTargetApiroot": request.http.target_apiroot().is_some(),
                    "targetApiroot": request.http.target_apiroot(),
                    "sawDiscovery": request.http.headers.keys()
                        .any(|k| k.to_ascii_lowercase().starts_with("3gpp-sbi-discovery-")),
                    "sawRoutingBinding": request.http.routing_binding().is_some(),
                    "oci": request.http.get_header("3gpp-Sbi-Oci"),
                    "lci": request.http.get_header("3gpp-Sbi-Lci"),
                    "param": request.http.get_param("k"),
                    // scpd-05/scpd-04 observability: the producer surfaces the
                    // (forbidden) ck cache-key param, our inserted Via, and the
                    // decremented Max-Forward-Hops so tests can assert them.
                    "ck": request.http.get_param("ck"),
                    "via": request.http.get_header("Via"),
                    "maxHops": request.http.get_header("3gpp-Sbi-Max-Forward-Hops"),
                    // #2080: the caller-identity headers the producer is handed.
                    "xfcc": request.http.get_header("x-forwarded-client-cert"),
                    "callerSupi": request.http.get_header("x-caller-supi"),
                    "consumerInfo": request.http.get_header("3gpp-Sbi-Consumer-Info"),
                });
                SbiResponse::ok()
                    .with_body(echoed.to_string(), "application/json")
                    .with_header("3gpp-Sbi-Binding", "bl=nf-instance; nfinst=udm-instance-1")
                    .with_header("3gpp-Sbi-Oci", "producer-oci")
                    .with_header("3gpp-Sbi-Lci", "producer-lci")
            })
            .await
            .expect("producer start");
        server
    }

    /// Start the SCP itself: an SbiServer fronting a ScpProxy.
    async fn start_scp(
        reservation: nextgcore_sbi::test_support::BoundListener,
        config: ScpProxyConfig,
    ) -> nextgcore_sbi::server::SbiServer {
        start_scp_with_proxy(reservation, config).await.0
    }

    /// [`start_scp`], also handing back the proxy so a test can reach its
    /// per-producer state (the circuit breakers, #1392).
    async fn start_scp_with_proxy(
        reservation: nextgcore_sbi::test_support::BoundListener,
        config: ScpProxyConfig,
    ) -> (nextgcore_sbi::server::SbiServer, Arc<ScpProxy>) {
        let proxy = Arc::new(ScpProxy::new(config));
        let handle = proxy.clone();
        let (listener, addr) = reservation.into_parts();
        let server = nextgcore_sbi::server::SbiServer::on_listener(
            unread_request_bodies(nextgcore_sbi::server::SbiServerConfig::new(addr)),
            listener,
        );
        server
            .start(move |request: SbiRequest| {
                let proxy = proxy.clone();
                async move { proxy.handle(request).await }
            })
            .await
            .expect("scp start");
        (server, handle)
    }

    fn fast_client(port: u16) -> SbiClient {
        let mut config = SbiClientConfig::new("127.0.0.1", port)
            .with_connect_timeout(Duration::from_secs(2))
            .with_request_timeout(Duration::from_secs(5));
        // Each test says itself which binding it sends.
        config.sends_learned_binding = false;
        SbiClient::new(config)
    }

    #[tokio::test]
    async fn test_model_c_forwarding_end_to_end() {
        let producer_listener = reserve_port();
        let producer_port = producer_listener.port();
        let scp_listener = reserve_port();
        let scp_port = scp_listener.port();
        let producer = start_mock_producer(producer_listener).await;
        let scp = start_scp(scp_listener, dev_config()).await;

        let request = SbiRequest::post("/nudm-uecm/v1/registrations")
            .with_body(r#"{"hello":"world"}"#, "application/json")
            .with_param("k", "v")
            .with_header(
                "3gpp-Sbi-Target-apiRoot",
                format!("http://127.0.0.1:{producer_port}"),
            )
            .with_header("3gpp-Sbi-Oci", "consumer-oci")
            .with_header("3gpp-Sbi-Lci", "consumer-lci");

        let response = fast_client(scp_port)
            .send_request(request)
            .await
            .expect("model C roundtrip");

        assert_eq!(response.status, 200);
        let echoed: serde_json::Value = response.json_body().unwrap();
        // Method, path, query and body all relayed.
        assert_eq!(echoed["method"], "POST");
        assert_eq!(echoed["uri"], "/nudm-uecm/v1/registrations");
        assert_eq!(echoed["body"], r#"{"hello":"world"}"#);
        assert_eq!(echoed["param"], "v");
        // SCP-consumed header stripped before the producer saw it.
        assert_eq!(echoed["sawTargetApiroot"], false);
        // Oci/Lci propagated untouched to the producer...
        assert_eq!(echoed["oci"], "consumer-oci");
        assert_eq!(echoed["lci"], "consumer-lci");
        // ...and from the producer back to the consumer.
        assert_eq!(
            response.http.get_header("3gpp-Sbi-Oci").map(String::as_str),
            Some("producer-oci")
        );
        assert_eq!(
            response.http.get_header("3gpp-Sbi-Lci").map(String::as_str),
            Some("producer-lci")
        );
        // The producer's Binding header is relayed to the consumer.
        assert_eq!(
            response.http.binding().map(String::as_str),
            Some("bl=nf-instance; nfinst=udm-instance-1")
        );
        // Model C adds no Producer-Id.
        assert!(response.http.producer_id().is_none());

        scp.stop().await.expect("scp stop");
        producer.stop().await.expect("producer stop");
    }

    /// Start a mock NRF whose nnrf-disc answers with a single-producer
    /// SearchResult, counting how many discovery queries it served.
    async fn start_mock_nrf(
        reservation: nextgcore_sbi::test_support::BoundListener,
        producer_port: u16,
        hits: Arc<AtomicU64>,
    ) -> nextgcore_sbi::server::SbiServer {
        let (listener, addr) = reservation.into_parts();
        let server = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(addr),
            listener,
        );
        server
            .start(move |request: SbiRequest| {
                let hits = hits.clone();
                async move {
                    // A real NRF serves both nnrf-disc and nnrf-oauth2; the SCP
                    // acquires a delegated token before forwarding (TS 33.501 §13).
                    if request.header.uri == "/oauth2/token" {
                        return SbiResponse::ok().with_body(
                            r#"{"access_token":"scp-test-token","token_type":"Bearer","expires_in":3600}"#.to_string(),
                            "application/json",
                        );
                    }
                    assert_eq!(request.header.uri, "/nnrf-disc/v1/nf-instances");
                    // The SCP must put the requester identity from the
                    // Discovery-requester-nf-type header into the query.
                    assert_eq!(
                        request.http.get_param("target-nf-type").map(String::as_str),
                        Some("UDM")
                    );
                    assert_eq!(
                        request
                            .http
                            .get_param("requester-nf-type")
                            .map(String::as_str),
                        Some("AMF")
                    );
                    hits.fetch_add(1, Ordering::SeqCst);
                    let search_result = serde_json::json!({
                        "validityPeriod": 3600,
                        "nfInstances": [{
                            "nfInstanceId": "udm-instance-1",
                            "nfType": "UDM",
                            "nfStatus": "REGISTERED",
                            "ipv4Addresses": ["127.0.0.1"],
                            "priority": 1,
                            "capacity": 100,
                            "load": 0,
                            "nfServices": [{
                                "serviceInstanceId": "nudm-uecm-1",
                                "serviceName": "nudm-uecm",
                                "ipEndPoints": [{"ipv4Address": "127.0.0.1", "port": producer_port}]
                            }]
                        }]
                    });
                    SbiResponse::ok().with_body(search_result.to_string(), "application/json")
                }
            })
            .await
            .expect("nrf start");
        server
    }

    #[tokio::test]
    async fn test_model_d_discovery_forwarding_and_routing_binding() {
        let producer_listener = reserve_port();
        let producer_port = producer_listener.port();
        let nrf_listener = reserve_port();
        let nrf_port = nrf_listener.port();
        let scp_listener = reserve_port();
        let scp_port = scp_listener.port();
        let nrf_hits = Arc::new(AtomicU64::new(0));

        let producer = start_mock_producer(producer_listener).await;
        let nrf = start_mock_nrf(nrf_listener, producer_port, nrf_hits.clone()).await;
        let scp = start_scp(
            scp_listener,
            ScpProxyConfig {
                nrf_uri: Some(format!("http://127.0.0.1:{nrf_port}")),
                ..dev_config()
            },
        )
        .await;

        // --- Model D: delegated discovery ---
        let request = SbiRequest::post("/nudm-uecm/v1/registrations")
            .with_body(r#"{"amf":"reg"}"#, "application/json")
            .with_header("3gpp-Sbi-Discovery-target-nf-type", "UDM")
            .with_header("3gpp-Sbi-Discovery-requester-nf-type", "AMF")
            .sent_by("amf-instance-7")
            .with_header("3gpp-Sbi-Discovery-service-names", "nudm-uecm");

        let client = fast_client(scp_port);
        let response = client
            .send_request(request)
            .await
            .expect("model D roundtrip");

        assert_eq!(response.status, 200);
        assert_eq!(nrf_hits.load(Ordering::SeqCst), 1);
        // scpd-02: Producer-Id is returned in the TS 29.500 §5.2.3.2.8 ABNF
        // `nfinst=<id>` form (not the bare instance id), gated on a 2xx.
        assert_eq!(
            response.http.producer_id().map(String::as_str),
            Some("nfinst=udm-instance-1; nfservinst=nudm-uecm-1")
        );
        let echoed: serde_json::Value = response.json_body().unwrap();
        assert_eq!(echoed["body"], r#"{"amf":"reg"}"#);
        // Discovery headers were consumed by the SCP, not forwarded.
        assert_eq!(echoed["sawDiscovery"], false);
        // Producer announced its Binding; SCP relays it.
        let binding = response.http.binding().cloned().expect("binding relayed");

        // --- §6.12: a Routing-Binding finds the same producer, and the NRF is asked
        // once for it ---
        let sticky = || {
            SbiRequest::get("/nudm-uecm/v1/registrations/1")
                .with_header("3gpp-Sbi-Routing-Binding", binding.clone())
                .with_header("User-Agent", "AMF-7")
        };
        let response = client.send_request(sticky()).await.expect("bound request");
        assert_eq!(response.status, 200);
        let response = client.send_request(sticky()).await.expect("bound request");
        assert_eq!(response.status, 200);
        let echoed: serde_json::Value = response.json_body().unwrap();
        assert_eq!(echoed["uri"], "/nudm-uecm/v1/registrations/1");
        // Routing-Binding was consumed by the SCP, not forwarded.
        assert_eq!(echoed["sawRoutingBinding"], false);
        assert_eq!(nrf_hits.load(Ordering::SeqCst), 2);

        scp.stop().await.expect("scp stop");
        nrf.stop().await.expect("nrf stop");
        producer.stop().await.expect("producer stop");
    }

    #[tokio::test]
    async fn test_upstream_error_body_is_preserved() {
        // A producer that always answers 409 with a ProblemDetails body:
        // the SCP must relay it verbatim, not replace it.
        let producer_listener = reserve_port();
        let producer_port = producer_listener.port();
        let scp_listener = reserve_port();
        let scp_port = scp_listener.port();
        let server = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(producer_listener.addr()),
            producer_listener.into_listener(),
        );
        server
            .start(|_request: SbiRequest| async move {
                SbiResponse::with_status(409).with_body(
                    r#"{"status":409,"cause":"DUPLICATE_REGISTRATION"}"#,
                    "application/problem+json",
                )
            })
            .await
            .expect("producer start");
        let scp = start_scp(scp_listener, dev_config()).await;

        let request = SbiRequest::post("/nudm-uecm/v1/registrations").with_header(
            "3gpp-Sbi-Target-apiRoot",
            format!("http://127.0.0.1:{producer_port}"),
        );
        let response = fast_client(scp_port)
            .send_request(request)
            .await
            .expect("error relay roundtrip");

        assert_eq!(response.status, 409);
        assert!(response
            .http
            .content
            .as_deref()
            .unwrap()
            .contains("DUPLICATE_REGISTRATION"));

        scp.stop().await.expect("scp stop");
        server.stop().await.expect("producer stop");
    }

    #[tokio::test]
    async fn an_unreachable_target_is_504_3062() {
        // Port 1 on localhost refuses connections immediately.
        let proxy = ScpProxy::new(ScpProxyConfig {
            connect_timeout: Duration::from_millis(500),
            request_timeout: Duration::from_millis(500),
            ..dev_config()
        });
        let mut req = SbiRequest::get("/nudm-sdm/v1/x");
        req.http.set_target_apiroot("http://127.0.0.1:1");
        let response = proxy.handle(req).await;
        assert_eq!(response.status, 504);
        let problem: ProblemDetails = response.json_body().unwrap();
        assert_eq!(problem.cause.as_deref(), Some("TARGET_NF_NOT_REACHABLE"));
    }

    #[tokio::test]
    async fn test_slow_producer_is_504_within_bounded_timeout() {
        // A producer that never answers within the SCP's request timeout.
        let producer_listener = reserve_port();
        let producer_port = producer_listener.port();
        let server = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(producer_listener.addr()),
            producer_listener.into_listener(),
        );
        server
            .start(|_request: SbiRequest| async move {
                tokio::time::sleep(Duration::from_secs(5)).await;
                SbiResponse::ok()
            })
            .await
            .expect("producer start");

        let proxy = ScpProxy::new(ScpProxyConfig {
            connect_timeout: Duration::from_millis(500),
            request_timeout: Duration::from_millis(300),
            ..dev_config()
        });
        let mut req = SbiRequest::get("/nudm-sdm/v1/x");
        req.http
            .set_target_apiroot(format!("http://127.0.0.1:{producer_port}"));

        let started = std::time::Instant::now();
        let response = proxy.handle(req).await;
        assert_eq!(response.status, 504);
        // Bounded: the proxy gave up at its request timeout, not the
        // producer's sleep.
        assert!(started.elapsed() < Duration::from_secs(3));
        let problem: ProblemDetails = response.json_body().unwrap();
        assert_eq!(problem.cause, None, "it may have the request");

        server.stop().await.expect("producer stop");
    }

    /// #3067: an empty `SearchResult` is `400 NF_DISCOVERY_FAILURE` (TS 29.500 §6.10.8.2).
    /// A 404 would tell the consumer that its resource is gone.
    #[tokio::test]
    async fn test_nrf_returning_no_candidates_is_400_discovery_failure() {
        let nrf_listener = reserve_port();
        let nrf_port = nrf_listener.port();
        let server = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(nrf_listener.addr()),
            nrf_listener.into_listener(),
        );
        server
            .start(|_request: SbiRequest| async move {
                SbiResponse::ok().with_body(r#"{"nfInstances":[]}"#, "application/json")
            })
            .await
            .expect("nrf start");

        let proxy = ScpProxy::new(ScpProxyConfig {
            nrf_uri: Some(format!("http://127.0.0.1:{nrf_port}")),
            connect_timeout: Duration::from_millis(500),
            request_timeout: Duration::from_millis(500),
            ..dev_config()
        });
        let mut req = SbiRequest::get("/nudm-sdm/v1/x").sent_by("amf-instance-7");
        req.http.set_header(discovery_header::TARGET_NF_TYPE, "UDM");
        req.http
            .set_header(discovery_header::REQUESTER_NF_TYPE, "AMF");
        let response = proxy.handle(req).await;
        assert_eq!(response.status, 400);
        let problem: ProblemDetails = response.json_body().unwrap();
        assert_eq!(problem.cause.as_deref(), Some("NF_DISCOVERY_FAILURE"));

        server.stop().await.expect("nrf stop");
    }

    // ------------------------------------------------------------------
    // scpd-#211: the three delegated-discovery failure conditions are
    // reported distinctly (TS 29.500 §6.10.8.2)
    // ------------------------------------------------------------------

    /// Drive one Model D request against `proxy` and return its
    /// `(status, cause)`.
    async fn discovery_failure_of(proxy: &ScpProxy) -> (u16, String) {
        let mut req = SbiRequest::get("/nudm-sdm/v1/x").sent_by("amf-instance-7");
        req.http.set_header(discovery_header::TARGET_NF_TYPE, "UDM");
        req.http
            .set_header(discovery_header::REQUESTER_NF_TYPE, "AMF");
        let response = proxy.handle(req).await;
        let problem: ProblemDetails = response
            .json_body()
            .expect("a ProblemDetails body on every SCP-originated discovery error");
        (
            response.status,
            problem.cause.unwrap_or_else(|| "(no cause)".to_string()),
        )
    }

    /// A ScpProxy pointed at `nrf_uri`, with short timeouts.
    fn proxy_with_nrf(nrf_uri: String) -> ScpProxy {
        ScpProxy::new(ScpProxyConfig {
            nrf_uri: Some(nrf_uri),
            connect_timeout: Duration::from_millis(500),
            request_timeout: Duration::from_millis(500),
            ..dev_config()
        })
    }

    /// scpd-#211 acceptance: an unreachable NRF is `504 NRF_NOT_REACHABLE` — and
    /// explicitly **not** `TARGET_NF_NOT_REACHABLE`, which named the wrong node
    /// and sent the investigation to a healthy producer. The negative assertion is
    /// paired with the positive one on purpose: asserting only "cause is
    /// NRF_NOT_REACHABLE" would still pass if some other path also started
    /// claiming the target NF was at fault.
    #[tokio::test]
    async fn test_unreachable_nrf_is_504_nrf_not_reachable() {
        // Port 1 on loopback refuses connections immediately.
        let proxy = proxy_with_nrf("http://127.0.0.1:1".to_string());
        let (status, cause) = discovery_failure_of(&proxy).await;
        assert_eq!(status, 504);
        assert_eq!(cause, "NRF_NOT_REACHABLE");
        assert_ne!(
            cause, "TARGET_NF_NOT_REACHABLE",
            "the NRF is not the target NF; naming it sends the operator to the wrong node"
        );
    }

    /// #3067: what the consumer gets for each answer of the NRF (TS 29.500 §6.10.8.2).
    #[tokio::test]
    async fn the_answer_of_the_nrf_decides_the_error_3067() {
        const REFUSAL: &str = r#"{"cause":"MANDATORY_QUERY_PARAM_MISSING",
            "invalidParams":[{"param":"requester-plmn-list"}]}"#;
        for (nrf_status, body, status, cause) in [
            (400, REFUSAL, 400, "MANDATORY_QUERY_PARAM_MISSING"),
            (403, r#"{"cause":"X"}"#, 403, "X"),
            (403, "", 403, "NF_DISCOVERY_FAILURE"),
            (414, "no JSON", 414, "NF_DISCOVERY_FAILURE"),
            // Not what these mean to the consumer.
            (401, r#"{"cause":"X"}"#, 400, "X"),
            (404, r#"{"cause":"X"}"#, 400, "X"),
            (410, "{}", 400, "NF_DISCOVERY_FAILURE"),
            (429, r#"{"cause":"X"}"#, 502, "NF_DISCOVERY_ERROR"),
            (500, r#"{"cause":"X"}"#, 502, "NF_DISCOVERY_ERROR"),
            (503, "", 502, "NF_DISCOVERY_ERROR"),
            (204, "", 502, "NF_DISCOVERY_ERROR"),
        ] {
            let (nrf, addr) = nextgcore_sbi::test_support::sbi_server_on_free_port(
                move |_request: SbiRequest| async move {
                    let answer = SbiResponse::with_status(nrf_status);
                    if body.is_empty() {
                        return answer;
                    }
                    answer.with_body(body, "application/problem+json")
                },
            )
            .await;
            let proxy = proxy_with_nrf(format!("http://{addr}"));
            let mut req = SbiRequest::get("/nudm-sdm/v1/x").sent_by("amf-instance-7");
            req.http.set_header(discovery_header::TARGET_NF_TYPE, "UDM");
            req.http
                .set_header(discovery_header::REQUESTER_NF_TYPE, "AMF");
            let response = proxy.handle(req).await;
            let problem: ProblemDetails = response.json_body().unwrap();
            let got = (response.status, problem.cause.as_deref());
            assert_eq!(got, (status, Some(cause)), "NRF {nrf_status} {body}");
            assert_eq!(problem.status, Some(i32::from(status)));
            // The SCP made it (§6.10.8.2).
            let server = response.http.get_header("Server").map(String::as_str);
            assert_eq!(server, Some("SCP-scp.5gc.local"));
            assert!(response.http.get_header("WWW-Authenticate").is_none());
            let params = problem.invalid_params.unwrap_or_default();
            let params: Vec<&str> = params.iter().map(|p| p.param.as_str()).collect();
            let expected: &[&str] = match body == REFUSAL {
                true => &["requester-plmn-list"],
                false => &[],
            };
            assert_eq!(params, expected, "NRF {nrf_status}");
            nrf.stop().await.expect("nrf stop");
        }
    }

    /// #3067: an NRF that fails is `502 NF_DISCOVERY_ERROR`.
    #[tokio::test]
    async fn test_nrf_error_response_is_502_discovery_error() {
        let nrf_listener = reserve_port();
        let nrf_port = nrf_listener.port();
        let server = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(nrf_listener.addr()),
            nrf_listener.into_listener(),
        );
        server
            .start(|_request: SbiRequest| async move {
                SbiResponse::with_status(500)
                    .with_body(r#"{"cause":"NRF_BROKE"}"#, "application/json")
            })
            .await
            .expect("nrf start");

        let proxy = proxy_with_nrf(format!("http://127.0.0.1:{nrf_port}"));
        let (status, cause) = discovery_failure_of(&proxy).await;
        assert_eq!(status, 502);
        assert_eq!(cause, "NF_DISCOVERY_ERROR");

        server.stop().await.expect("nrf stop");
    }

    /// scpd-#211 acceptance, the load-bearing one: the three conditions must be
    /// distinguishable **from each other**, not merely each "not 200".
    ///
    /// All three are driven here and their `(status, cause)` pairs asserted
    /// pairwise distinct, so collapsing any two of them back together fails this
    /// test even if each individual test above were adjusted to match.
    #[tokio::test]
    async fn test_three_discovery_failures_are_pairwise_distinct() {
        // 1. NRF unreachable.
        let unreachable =
            discovery_failure_of(&proxy_with_nrf("http://127.0.0.1:1".to_string())).await;

        // 2. NRF answers non-200.
        let erroring_listener = reserve_port();
        let erroring_port = erroring_listener.port();
        let erroring = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(erroring_listener.addr()),
            erroring_listener.into_listener(),
        );
        erroring
            .start(|_request: SbiRequest| async move { SbiResponse::with_status(503) })
            .await
            .expect("erroring nrf start");
        let nrf_error =
            discovery_failure_of(&proxy_with_nrf(format!("http://127.0.0.1:{erroring_port}")))
                .await;

        // 3. NRF answers 200 with an empty SearchResult.
        let empty_listener = reserve_port();
        let empty_port = empty_listener.port();
        let empty = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(empty_listener.addr()),
            empty_listener.into_listener(),
        );
        empty
            .start(|_request: SbiRequest| async move {
                SbiResponse::ok().with_body(r#"{"nfInstances":[]}"#, "application/json")
            })
            .await
            .expect("empty nrf start");
        let empty_result =
            discovery_failure_of(&proxy_with_nrf(format!("http://127.0.0.1:{empty_port}"))).await;

        assert_eq!(unreachable, (504, "NRF_NOT_REACHABLE".to_string()));
        assert_eq!(nrf_error, (502, "NF_DISCOVERY_ERROR".to_string()));
        assert_eq!(empty_result, (400, "NF_DISCOVERY_FAILURE".to_string()));

        assert_ne!(unreachable, nrf_error, "NRF down vs NRF erroring");
        assert_ne!(
            unreachable, empty_result,
            "NRF down vs criteria matched none"
        );
        assert_ne!(
            nrf_error, empty_result,
            "NRF erroring vs criteria matched none"
        );

        erroring.stop().await.expect("erroring nrf stop");
        empty.stop().await.expect("empty nrf stop");
    }

    // ------------------------------------------------------------------
    // T1.6: delegated (Model D) OAuth2 token attachment
    // ------------------------------------------------------------------

    #[test]
    fn test_nf_type_from_str_mapping() {
        assert_eq!(nf_type_from_str("UDM"), Some(NfType::Udm));
        // Case-insensitive and whitespace-tolerant.
        assert_eq!(nf_type_from_str("  udm "), Some(NfType::Udm));
        assert_eq!(nf_type_from_str("5G_EIR"), Some(NfType::FiveGEir));
        assert_eq!(nf_type_from_str("SCP"), Some(NfType::Scp));
        // Unknown -> None (the SCP then forwards without minting a token).
        assert_eq!(nf_type_from_str("NOT_A_NF"), None);
    }

    /// A mock NRF that serves BOTH nnrf-disc (one-producer SearchResult) and
    /// the nnrf-oauth2 access-token endpoint, so the SCP can perform delegated
    /// discovery and then acquire an OAuth2 token. Counts token requests.
    async fn start_mock_nrf_with_oauth2(
        reservation: nextgcore_sbi::test_support::BoundListener,
        producer_port: u16,
        token: &'static str,
        token_hits: Arc<AtomicU64>,
    ) -> nextgcore_sbi::server::SbiServer {
        let (listener, addr) = reservation.into_parts();
        let server = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(addr),
            listener,
        );
        server
            .start(move |request: SbiRequest| {
                let token_hits = token_hits.clone();
                async move {
                    if request.header.uri == "/oauth2/token" {
                        // The token is the consumer's (an AMF), for the producer (UDM).
                        let body = request.http.content.clone().unwrap_or_default();
                        assert!(
                            body.contains("nfType=AMF"),
                            "the token request must name the consumer, got: {body}"
                        );
                        assert!(
                            body.contains("targetNfType=UDM"),
                            "token request must target UDM, got: {body}"
                        );
                        token_hits.fetch_add(1, Ordering::SeqCst);
                        let resp = format!(
                            r#"{{"access_token":"{token}","token_type":"Bearer","expires_in":3600}}"#
                        );
                        return SbiResponse::ok().with_body(resp, "application/json");
                    }
                    // Otherwise: delegated discovery.
                    assert_eq!(request.header.uri, "/nnrf-disc/v1/nf-instances");
                    let search_result = serde_json::json!({
                        "validityPeriod": 3600,
                        "nfInstances": [{
                            "nfInstanceId": "udm-instance-1",
                            "nfType": "UDM",
                            "nfStatus": "REGISTERED",
                            "ipv4Addresses": ["127.0.0.1"],
                            "priority": 1,
                            "capacity": 100,
                            "load": 0,
                            "nfServices": [{
                                "serviceInstanceId": "nudm-uecm-1",
                                "serviceName": "nudm-uecm",
                                "ipEndPoints": [{"ipv4Address": "127.0.0.1", "port": producer_port}]
                            }]
                        }]
                    });
                    SbiResponse::ok().with_body(search_result.to_string(), "application/json")
                }
            })
            .await
            .expect("nrf start");
        server
    }

    /// A producer that echoes back the Authorization header it received, so a
    /// test can assert the SCP attached a delegated Bearer token.
    async fn start_auth_echo_producer(
        reservation: nextgcore_sbi::test_support::BoundListener,
    ) -> nextgcore_sbi::server::SbiServer {
        let (listener, addr) = reservation.into_parts();
        let server = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(addr),
            listener,
        );
        server
            .start(|request: SbiRequest| async move {
                let auth = request
                    .http
                    .get_header("Authorization")
                    .cloned()
                    .unwrap_or_default();
                let echoed = serde_json::json!({ "authorization": auth });
                SbiResponse::ok().with_body(echoed.to_string(), "application/json")
            })
            .await
            .expect("producer start");
        server
    }

    /// T1.6: a delegated (Model D) forward must attach a valid OAuth2 Bearer
    /// token acquired by the SCP from the NRF, in place of a token of the consumer
    /// that does not show the scope it asks for.
    #[tokio::test]
    async fn test_model_d_attaches_delegated_bearer_token() {
        let producer_listener = reserve_port();
        let producer_port = producer_listener.port();
        let nrf_listener = reserve_port();
        let nrf_port = nrf_listener.port();
        let scp_listener = reserve_port();
        let scp_port = scp_listener.port();
        let token_hits = Arc::new(AtomicU64::new(0));

        let producer = start_auth_echo_producer(producer_listener).await;
        let nrf = start_mock_nrf_with_oauth2(
            nrf_listener,
            producer_port,
            "scp-delegated-token",
            token_hits.clone(),
        )
        .await;
        let scp = start_scp(
            scp_listener,
            ScpProxyConfig {
                nrf_uri: Some(format!("http://127.0.0.1:{nrf_port}")),
                nf_instance_id: Some("scp-instance-1".into()),
                ..dev_config()
            },
        )
        .await;

        let request = SbiRequest::post("/nudm-uecm/v1/registrations")
            .with_body(r#"{"amf":"reg"}"#, "application/json")
            .with_header(discovery_header::TARGET_NF_TYPE, "UDM")
            .with_header(discovery_header::REQUESTER_NF_TYPE, "AMF")
            .sent_by("amf-instance-7")
            .with_header(discovery_header::SERVICE_NAMES, "nudm-uecm")
            .with_header(custom_header::ACCESS_SCOPE, "nudm-uecm")
            .with_header("Authorization", "Bearer consumer-supplied-stale");

        let response = fast_client(scp_port)
            .send_request(request)
            .await
            .expect("model D roundtrip");
        assert_eq!(response.status, 200);

        let echoed: serde_json::Value = response.json_body().unwrap();
        // The producer saw the SCP's freshly minted delegated token, NOT the
        // consumer's stale opaque one.
        assert_eq!(
            echoed["authorization"], "Bearer scp-delegated-token",
            "SCP must attach the delegated OAuth2 token on Model D forwards"
        );
        // The SCP actually went to the NRF's token endpoint.
        assert_eq!(token_hits.load(Ordering::SeqCst), 1);

        scp.stop().await.expect("scp stop");
        nrf.stop().await.expect("nrf stop");
        producer.stop().await.expect("producer stop");
    }

    // ------------------------------------------------------------------
    // #101 criteria 2-4: delegated token identity, scope and per-consumer cache
    // ------------------------------------------------------------------

    /// A mock NRF that RECORDS each token-request body rather than asserting on
    /// it, so each test states its own expectation about the identity the SCP
    /// asserted.
    async fn start_recording_nrf(
        reservation: nextgcore_sbi::test_support::BoundListener,
        producer_port: u16,
        token: &'static str,
        token_bodies: Arc<tokio::sync::Mutex<Vec<String>>>,
    ) -> nextgcore_sbi::server::SbiServer {
        let (listener, addr) = reservation.into_parts();
        let server = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(addr),
            listener,
        );
        server
            .start(move |request: SbiRequest| {
                let token_bodies = token_bodies.clone();
                async move {
                    if request.header.uri == "/oauth2/token" {
                        let body = request.http.content.clone().unwrap_or_default();
                        token_bodies.lock().await.push(body);
                        let resp = format!(
                            r#"{{"access_token":"{token}","token_type":"Bearer","expires_in":3600}}"#
                        );
                        return SbiResponse::ok().with_body(resp, "application/json");
                    }
                    assert_eq!(request.header.uri, "/nnrf-disc/v1/nf-instances");
                    let search_result = serde_json::json!({
                        "validityPeriod": 3600,
                        "nfInstances": [{
                            "nfInstanceId": "udm-instance-1",
                            "nfType": "UDM",
                            "nfStatus": "REGISTERED",
                            "ipv4Addresses": ["127.0.0.1"],
                            "priority": 1,
                            "capacity": 100,
                            "load": 0,
                            "nfServices": [{
                                "serviceInstanceId": "nudm-uecm-1",
                                "serviceName": "nudm-uecm",
                                "ipEndPoints": [{"ipv4Address": "127.0.0.1", "port": producer_port}]
                            }]
                        }]
                    });
                    SbiResponse::ok().with_body(search_result.to_string(), "application/json")
                }
            })
            .await
            .expect("nrf start");
        server
    }

    /// A producer that echoes the Authorization it received AND whether the
    /// consumer's CCA header leaked through to it.
    async fn start_header_echo_producer(
        reservation: nextgcore_sbi::test_support::BoundListener,
    ) -> nextgcore_sbi::server::SbiServer {
        let (listener, addr) = reservation.into_parts();
        let server = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(addr),
            listener,
        );
        server
            .start(|request: SbiRequest| async move {
                let echoed = serde_json::json!({
                    "authorization": request
                        .http
                        .get_header("Authorization")
                        .cloned()
                        .unwrap_or_default(),
                    "cca_leaked": request
                        .http
                        .get_header(custom_header::CLIENT_CREDENTIALS)
                        .is_some(),
                });
                SbiResponse::ok().with_body(echoed.to_string(), "application/json")
            })
            .await
            .expect("producer start");
        server
    }

    /// The Authorization a producer got for `request`, and how many tokens the NRF
    /// was asked for. `to_known_target` names the producer in Target-apiRoot.
    async fn authorization_at_the_producer(
        mut request: SbiRequest,
        to_known_target: bool,
    ) -> (u16, String, usize) {
        let producer_listener = reserve_port();
        let producer_port = producer_listener.port();
        let nrf_listener = reserve_port();
        let nrf_port = nrf_listener.port();
        let bodies = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let producer = start_auth_echo_producer(producer_listener).await;
        let nrf = start_recording_nrf(nrf_listener, producer_port, "new", bodies.clone()).await;
        if to_known_target {
            request
                .http
                .set_target_apiroot(format!("http://127.0.0.1:{producer_port}"));
        }
        let proxy = proxy_with_nrf(format!("http://127.0.0.1:{nrf_port}"));
        let response = proxy.handle(request).await;
        nrf.stop().await.expect("nrf stop");
        producer.stop().await.expect("producer stop");
        let seen = response
            .json_body::<serde_json::Value>()
            .ok()
            .and_then(|body| body["authorization"].as_str().map(str::to_string))
            .unwrap_or_default();
        let requests = bodies.lock().await.len();
        (response.status, seen, requests)
    }

    /// #3072: which token the producer gets for what the consumer sent, in both
    /// ways to a producer (TS 29.500 §6.10.11.2.1).
    #[tokio::test]
    async fn the_token_of_the_consumer_is_used_when_it_serves_3072() {
        let jwt = |scope: &str, exp: u64| {
            crate::access_token::test_token(&serde_json::json!({"scope": scope, "exp": exp}))
        };
        let (later, past) = (u64::from(u32::MAX), 1);
        let sent = jwt("nudm-uecm", later);
        let expired = jwt("nudm-uecm", past);
        for known in [false, true] {
            for (token, scope, expected) in [
                // As sent: without a scope header, or with one that it covers.
                (Some("opaque"), None, "Bearer opaque"),
                (Some(&sent[..]), None, &format!("Bearer {sent}")[..]),
                (Some(&sent), Some("nudm-uecm"), &format!("Bearer {sent}")),
                // A new one.
                (Some(&sent), Some("nudm-uecm nudm-uecm:x"), "Bearer new"),
                (Some(&expired), None, "Bearer new"),
                (None, None, "Bearer new"),
                (None, Some("nudm-uecm"), "Bearer new"),
            ] {
                let mut request = model_d_request(scope);
                if let Some(token) = token {
                    request
                        .http
                        .set_header("Authorization", format!("Bearer {token}"));
                }
                let (status, seen, requests) = authorization_at_the_producer(request, known).await;
                let case = format!("known {known}, scope {scope:?}, expected {expected}");
                assert_eq!((status, &seen[..]), (200, expected), "{case}");
                assert_eq!(requests, usize::from(expected == "Bearer new"), "{case}");
            }
        }
    }

    /// #3072: a token is never removed without another in its place, here because
    /// the request does not say for whom and what to request one.
    #[tokio::test]
    async fn a_token_is_not_removed_when_no_other_can_be_requested_3072() {
        let request = SbiRequest::get("/nudm-uecm/v1/registrations/1")
            .with_header(custom_header::ACCESS_SCOPE, "nudm-uecm")
            .with_header("Authorization", "Bearer opaque");
        let (status, seen, requests) = authorization_at_the_producer(request, true).await;
        assert_eq!((status, &seen[..], requests), (200, "Bearer opaque", 0));
    }

    /// Without a token, a request that names a scope but not the NF types is
    /// refused (TS 29.500 §6.10.11.2.2). One without a scope goes on: Model C.
    #[tokio::test]
    async fn a_scope_without_the_nf_types_is_400_3081() {
        let plain = SbiRequest::get("/nudm-uecm/v1/registrations/1");
        let (status, seen, _) = authorization_at_the_producer(plain.clone(), true).await;
        assert_eq!((status, &seen[..]), (200, ""));

        let scoped = plain.with_header(custom_header::ACCESS_SCOPE, "nudm-uecm");
        for (request, missing) in [
            (scoped.clone(), discovery_header::TARGET_NF_TYPE),
            (
                scoped.with_header(discovery_header::TARGET_NF_TYPE, "UDM"),
                discovery_header::REQUESTER_NF_TYPE,
            ),
        ] {
            let proxy = proxy_with_nrf("http://127.0.0.1:1".to_string());
            let mut request = request;
            request.http.set_target_apiroot("http://127.0.0.1:1");
            let response = proxy.handle(request).await;
            assert_eq!(response.status, 400);
            let problem: serde_json::Value = response.json_body().expect("problem");
            assert_eq!(problem["cause"], "MISSING_ACCESS_TOKEN_INFO");
            assert_eq!(problem["invalidParams"][0]["param"], missing);
        }
    }

    /// #3072: the producer's refusal of the consumer's own token goes back to the
    /// consumer, and the SCP does not try again (TS 29.500 §6.10.11.2.3).
    #[tokio::test]
    async fn a_refused_token_of_the_consumer_is_not_replaced_3072() {
        let producer_listener = reserve_port();
        let producer_port = producer_listener.port();
        let nrf_listener = reserve_port();
        let nrf_port = nrf_listener.port();
        let bodies = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let producer = start_token_gated_producer(producer_listener, 1).await;
        let nrf = start_recording_nrf(nrf_listener, producer_port, "new", bodies.clone()).await;
        let proxy = proxy_with_nrf(format!("http://127.0.0.1:{nrf_port}"));

        let request = model_d_request(None).with_header("Authorization", "Bearer own");
        let response = proxy.handle(request).await;
        assert_eq!(response.status, 401);
        assert!(www_authenticate_is_bearer(&response));
        assert!(bodies.lock().await.is_empty(), "no token was requested");

        nrf.stop().await.expect("nrf stop");
        producer.stop().await.expect("producer stop");
    }

    /// #3081: a created resource is updated and deleted without a token of the
    /// consumer, at the returned address and by the binding, at a producer that
    /// takes no request without one.
    #[tokio::test]
    async fn requests_to_an_existing_resource_get_a_token_3081() {
        let producer_listener = reserve_port();
        let producer_port = producer_listener.port();
        let nrf_listener = reserve_port();
        let nrf_port = nrf_listener.port();
        let bodies = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let (listener, addr) = producer_listener.into_parts();
        let producer = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(addr),
            listener,
        );
        producer
            .start(|request: SbiRequest| async move {
                let token = request.http.get_header("Authorization");
                if token.map(String::as_str) != Some("Bearer new") {
                    return SbiResponse::with_status(401)
                        .with_header(WWW_AUTHENTICATE_HEADER, "Bearer");
                }
                match request.header.method.as_str() {
                    "POST" => SbiResponse::with_status(201)
                        .with_header("Location", "/nudm-uecm/v1/registrations/1")
                        .with_header(
                            custom_header::BINDING,
                            "bl=nf-instance; nfinst=udm-instance-1",
                        ),
                    _ => SbiResponse::with_status(204),
                }
            })
            .await
            .expect("producer start");
        let nrf = start_recording_nrf(nrf_listener, producer_port, "new", bodies.clone()).await;
        let proxy = proxy_with_nrf(format!("http://127.0.0.1:{nrf_port}"));

        let created = proxy.handle(model_d_request(None)).await;
        assert_eq!(created.status, 201);
        let api_root = created
            .http
            .get_header(custom_header::TARGET_APIROOT)
            .cloned()
            .expect("the address of the producer");
        let binding = created.http.binding().cloned().expect("binding");

        for method in ["PATCH", "DELETE"] {
            for (header, value) in [
                (custom_header::TARGET_APIROOT, &api_root),
                (custom_header::ROUTING_BINDING, &binding),
            ] {
                let mut request = model_d_request(Some("nudm-uecm"));
                request.header.method = method.to_string();
                request.header.uri = "/nudm-uecm/v1/registrations/1".to_string();
                request.http.set_header(header, value.clone());
                let response = proxy.handle(request).await;
                assert_eq!(response.status, 204, "{method} with {header}");
            }
        }
        // Each token was requested for the consumer.
        let bodies = bodies.lock().await;
        assert_eq!(bodies.len(), 5);
        assert!(bodies
            .iter()
            .all(|body| body.contains("nfInstanceId=amf-instance-7")));

        nrf.stop().await.expect("nrf stop");
        producer.stop().await.expect("producer stop");
    }

    /// #3081: a consumer that is not shown gets no token on these ways either, and
    /// its request does not reach the producer.
    #[tokio::test]
    async fn an_unproven_consumer_gets_no_token_for_a_known_target_3081() {
        let mut request = model_d_request(None);
        request
            .http
            .headers
            .retain(|name, _| !name.eq_ignore_ascii_case(custom_header::CLIENT_CREDENTIALS));
        let (status, _, requests) = authorization_at_the_producer(request, true).await;
        assert_eq!((status, requests), (403, 0));
    }

    /// #1811: with no Access-Scope header, a delegated token for the UDR's
    /// AuthenticationSubscription requests its resource scope too. The token is the
    /// consumer's, so the NRF grants it to a UDM and refuses it to others.
    #[test]
    fn the_delegated_scope_carries_the_resource_scope_1811() {
        let path = "/nudr-dr/v2/subscription-data/imsi-001010000000001/authentication-data/authentication-subscription";
        assert_eq!(
            delegated_token_scope(&SbiRequest::get(path)),
            "nudr-dr nudr-dr:subscription-data:authentication-subscription:read"
        );
        for path in ["pp-data", "pp-data-store/af-1"] {
            let path = format!("/nudr-dr/v2/subscription-data/imsi-001010000000001/{path}");
            for (request, scope) in [
                (SbiRequest::put(&path), "nudr-dr nudr-dr:subscription-data"),
                (
                    SbiRequest::patch(&path),
                    "nudr-dr nudr-dr:subscription-data",
                ),
                (
                    SbiRequest::delete(&path),
                    "nudr-dr nudr-dr:subscription-data",
                ),
                (SbiRequest::get(&path), "nudr-dr"),
            ] {
                assert_eq!(delegated_token_scope(&request), scope, "{path}");
            }
        }
        assert_eq!(
            delegated_token_scope(&SbiRequest::post("/nudm-uecm/v1/registrations")),
            "nudm-uecm"
        );
    }

    /// A Model D request from consumer `amf-instance-7`, optionally naming an
    /// explicit access scope.
    fn model_d_request(access_scope: Option<&str>) -> SbiRequest {
        let mut request = SbiRequest::post("/nudm-uecm/v1/registrations")
            .with_body(r#"{"amf":"reg"}"#, "application/json")
            .with_header(discovery_header::TARGET_NF_TYPE, "UDM")
            .with_header(discovery_header::REQUESTER_NF_TYPE, "AMF")
            .sent_by("amf-instance-7")
            .with_header(discovery_header::SERVICE_NAMES, "nudm-uecm");
        if let Some(scope) = access_scope {
            request = request.with_header(custom_header::ACCESS_SCOPE, scope);
        }
        request
    }

    /// #101 criterion 2: when the consumer attests itself with its own CCA, the
    /// delegated token request must name the CONSUMER — not `nextgcore-scp` /
    /// `NfType::Scp` — and must forward that CCA so the NRF can verify it
    /// against the consumer's registered key (TS 33.501 §13.4.1.3.2).
    #[tokio::test]
    async fn delegated_token_asserts_the_consumer_identity_when_the_consumer_attests_it() {
        let producer_listener = reserve_port();
        let producer_port = producer_listener.port();
        let nrf_listener = reserve_port();
        let nrf_port = nrf_listener.port();
        let scp_listener = reserve_port();
        let scp_port = scp_listener.port();
        let bodies = Arc::new(tokio::sync::Mutex::new(Vec::new()));

        let producer = start_header_echo_producer(producer_listener).await;
        let nrf = start_recording_nrf(
            nrf_listener,
            producer_port,
            "consumer-token",
            bodies.clone(),
        )
        .await;
        let scp = start_scp(
            scp_listener,
            ScpProxyConfig {
                nrf_uri: Some(format!("http://127.0.0.1:{nrf_port}")),
                nf_instance_id: Some("scp-instance-1".into()),
                ..dev_config()
            },
        )
        .await;

        let response = fast_client(scp_port)
            .send_request(model_d_request(None))
            .await
            .expect("model D roundtrip");
        assert_eq!(response.status, 200);

        let bodies = bodies.lock().await;
        assert_eq!(bodies.len(), 1, "exactly one token request");
        let body = &bodies[0];
        assert!(
            body.contains("nfInstanceId=amf-instance-7"),
            "token must be minted for the consumer, got: {body}"
        );
        assert!(
            body.contains("nfType=AMF"),
            "token nfType must be the consumer's, got: {body}"
        );
        assert!(
            !body.contains("scp-instance-1") && !body.contains("nfType=SCP"),
            "the SCP must not name itself once the consumer is attested, got: {body}"
        );
        // The consumer's assertion is forwarded.
        assert!(
            body.contains("&cca=eyJ"),
            "the consumer's CCA must be forwarded, got: {body}"
        );

        // The CCA authenticates to the NRF only; it must not reach the producer.
        let echoed: serde_json::Value = response.json_body().unwrap();
        assert_eq!(echoed["authorization"], "Bearer consumer-token");
        assert_eq!(
            echoed["cca_leaked"], false,
            "3gpp-Sbi-Client-Credentials must not be relayed to the producer"
        );

        scp.stop().await.expect("scp stop");
        nrf.stop().await.expect("nrf stop");
        producer.stop().await.expect("producer stop");
    }

    /// #101 criterion 3: `3gpp-Sbi-Access-Scope` names the scope the consumer
    /// needs, and it must win over the scope derived from the request URI's
    /// service name. Here the URI says `nudm-uecm` and the header says
    /// `nudm-sdm`, so only reading the header can produce the right token.
    #[tokio::test]
    async fn access_scope_header_sets_the_delegated_token_scope() {
        let producer_listener = reserve_port();
        let producer_port = producer_listener.port();
        let nrf_listener = reserve_port();
        let nrf_port = nrf_listener.port();
        let scp_listener = reserve_port();
        let scp_port = scp_listener.port();
        let bodies = Arc::new(tokio::sync::Mutex::new(Vec::new()));

        let producer = start_header_echo_producer(producer_listener).await;
        let nrf = start_recording_nrf(nrf_listener, producer_port, "tok", bodies.clone()).await;
        let scp = start_scp(
            scp_listener,
            ScpProxyConfig {
                nrf_uri: Some(format!("http://127.0.0.1:{nrf_port}")),
                nf_instance_id: Some("scp-instance-1".into()),
                ..dev_config()
            },
        )
        .await;

        let response = fast_client(scp_port)
            .send_request(model_d_request(Some("nudm-sdm")))
            .await
            .expect("model D roundtrip");
        assert_eq!(response.status, 200);

        let bodies = bodies.lock().await;
        let body = &bodies[0];
        assert!(
            body.contains("scope=nudm-sdm"),
            "Access-Scope must set the token scope, got: {body}"
        );
        assert!(
            !body.contains("scope=nudm-uecm"),
            "the URI-derived scope must not win over an explicit Access-Scope, got: {body}"
        );

        scp.stop().await.expect("scp stop");
        nrf.stop().await.expect("nrf stop");
        producer.stop().await.expect("producer stop");
    }

    /// #101 criterion 4, end to end: two different consumers of the SAME
    /// (target, scope) must each cause their OWN token request. Before the
    /// cache key gained its consumer component the second consumer silently
    /// reused the first's token — one consumer receiving another's
    /// authorisation at the producer.
    #[tokio::test]
    async fn two_consumers_of_one_target_scope_each_get_their_own_token() {
        let producer_listener = reserve_port();
        let producer_port = producer_listener.port();
        let nrf_listener = reserve_port();
        let nrf_port = nrf_listener.port();
        let scp_listener = reserve_port();
        let scp_port = scp_listener.port();
        let bodies = Arc::new(tokio::sync::Mutex::new(Vec::new()));

        let producer = start_header_echo_producer(producer_listener).await;
        let nrf = start_recording_nrf(nrf_listener, producer_port, "tok", bodies.clone()).await;
        let scp = start_scp(
            scp_listener,
            ScpProxyConfig {
                nrf_uri: Some(format!("http://127.0.0.1:{nrf_port}")),
                nf_instance_id: Some("scp-instance-1".into()),
                ..dev_config()
            },
        )
        .await;

        let client = fast_client(scp_port);
        // Consumer A, attested.
        let first = model_d_request(None);
        assert_eq!(client.send_request(first).await.expect("A").status, 200);
        // Consumer B: same target and scope, different identity and assertion.
        let second = SbiRequest::post("/nudm-uecm/v1/registrations")
            .with_body(r#"{"smf":"reg"}"#, "application/json")
            .with_header(discovery_header::TARGET_NF_TYPE, "UDM")
            .with_header(discovery_header::REQUESTER_NF_TYPE, "SMF")
            .sent_by("smf-instance-9")
            .with_header(discovery_header::SERVICE_NAMES, "nudm-uecm");
        assert_eq!(client.send_request(second).await.expect("B").status, 200);

        let bodies = bodies.lock().await;
        assert_eq!(
            bodies.len(),
            2,
            "each consumer must trigger its own token request, got: {bodies:?}"
        );
        assert!(bodies
            .iter()
            .any(|b| b.contains("nfInstanceId=amf-instance-7")));
        assert!(bodies
            .iter()
            .any(|b| b.contains("nfInstanceId=smf-instance-9")));

        scp.stop().await.expect("scp stop");
        nrf.stop().await.expect("nrf stop");
        producer.stop().await.expect("producer stop");
    }

    // ------------------------------------------------------------------
    // scpd-01: Model D ApiRoot derivation honours producer NF profile
    // ------------------------------------------------------------------

    /// scpd-01 acceptance: a SearchResult with `scheme:"https"`, an IPv6
    /// address, and `apiPrefix` produces `ApiRoot` `https://[v6]:port/prefix`.
    /// The existing http/ipv4 path is unchanged.
    #[test]
    fn test_discover_builds_apiroot_from_https_ipv6_apiprefix_profile() {
        let https_ipv6_result = serde_json::json!({
            "validityPeriod": 3600,
            "nfInstances": [{
                "nfInstanceId": "udm-tls-v6",
                "nfType": "UDM",
                "nfStatus": "REGISTERED",
                "ipv6Addresses": ["2001:db8::cafe"],
                "priority": 1,
                "capacity": 100,
                "load": 0,
                "nfServices": [{
                    "serviceName": "nudm-sdm",
                    "scheme": "https",
                    "apiPrefix": "/5g/v1",
                    "ipEndPoints": [{"transport": "TCP", "port": 8443}]
                }]
            }]
        });
        let body = serde_json::to_vec(&https_ipv6_result).unwrap();
        let candidates = parse_search_result(&body, None);
        let selected = rank_nf_service_endpoints(&candidates, Some("nudm-sdm"), Some("v1"))
            .expect("candidate selected")[0];

        let target = DiscoveredProducer::from(selected).target;

        assert_eq!(target.scheme, UriScheme::Https);
        assert_eq!(target.host, "[2001:db8::cafe]");
        assert_eq!(target.port, 8443);
        assert_eq!(target.prefix, "/5g/v1");
        assert_eq!(target.to_uri(), "https://[2001:db8::cafe]:8443/5g/v1");
    }

    /// scpd-01 acceptance: a plain http/ipv4 profile (no scheme or apiPrefix
    /// in the SearchResult) still yields the existing `http://ipv4:port` root
    /// — backward-compat is preserved, so the matched-sim Model D path is
    /// unchanged.
    #[test]
    fn test_discover_builds_apiroot_from_http_ipv4_profile_unchanged() {
        let http_ipv4_result = serde_json::json!({
            "validityPeriod": 3600,
            "nfInstances": [{
                "nfInstanceId": "udm-plain",
                "nfType": "UDM",
                "nfStatus": "REGISTERED",
                "ipv4Addresses": ["10.0.0.1"],
                "priority": 1,
                "capacity": 100,
                "load": 0,
                "nfServices": [{
                    "serviceName": "nudm-uecm",
                    "ipEndPoints": [{"port": 7777}]
                }]
            }]
        });
        let body = serde_json::to_vec(&http_ipv4_result).unwrap();
        let candidates = parse_search_result(&body, None);
        let selected = rank_nf_service_endpoints(&candidates, Some("nudm-uecm"), Some("v1"))
            .expect("candidate selected")[0];

        let target = DiscoveredProducer::from(selected).target;

        assert_eq!(target.scheme, UriScheme::Http);
        assert_eq!(target.host, "10.0.0.1");
        assert_eq!(target.port, 7777);
        assert_eq!(target.prefix, "");
        assert_eq!(target.to_uri(), "http://10.0.0.1:7777");
    }

    // ------------------------------------------------------------------
    // scpd-#207: Model D endpoint selection matches serviceName + API version
    // (TS 29.510 §6.2.6.2)
    // ------------------------------------------------------------------

    /// A producer that answers 200 with `{"servedBy":"<name>"}` and counts its
    /// hits, so a test can assert **which** endpoint served a request — and that
    /// a live producer was *not* contacted.
    async fn start_named_producer(
        reservation: nextgcore_sbi::test_support::BoundListener,
        name: &'static str,
        hits: Arc<AtomicU64>,
    ) -> nextgcore_sbi::server::SbiServer {
        let (listener, addr) = reservation.into_parts();
        let server = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(addr),
            listener,
        );
        server
            .start(move |request: SbiRequest| {
                let hits = hits.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    SbiResponse::ok().with_body(
                        serde_json::json!({"servedBy": name, "uri": request.header.uri})
                            .to_string(),
                        "application/json",
                    )
                }
            })
            .await
            .expect("producer start");
        server
    }

    /// A mock NRF that answers every `nnrf-disc` query with `search_result`, and
    /// serves the token endpoint the Model D path needs.
    async fn start_nrf_serving(
        reservation: nextgcore_sbi::test_support::BoundListener,
        search_result: serde_json::Value,
    ) -> nextgcore_sbi::server::SbiServer {
        let (listener, addr) = reservation.into_parts();
        let server = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(addr),
            listener,
        );
        server
            .start(move |request: SbiRequest| {
                let search_result = search_result.clone();
                async move {
                    if request.header.uri == "/oauth2/token" {
                        return SbiResponse::ok().with_body(
                            r#"{"access_token":"scp-test-token","token_type":"Bearer","expires_in":3600}"#.to_string(),
                            "application/json",
                        );
                    }
                    SbiResponse::ok().with_body(search_result.to_string(), "application/json")
                }
            })
            .await
            .expect("nrf start");
        server
    }

    /// scpd-#207 acceptance: a two-service producer on differing ports is
    /// addressed on the **requested** service's port.
    ///
    /// `nudm-sdm` is deliberately `nfServices[0]`, so the pre-fix code — which
    /// took the endpoint from the first service unconditionally — would send this
    /// `nudm-uecm` request to the sdm port and the assertion would name the wrong
    /// producer. Asserting on `servedBy` rather than on a 200 is what makes that
    /// visible: the sdm producer is live and would have answered 200 too.
    #[tokio::test]
    async fn test_model_d_addresses_the_requested_services_endpoint() {
        let sdm_listener = reserve_port();
        let sdm_port = sdm_listener.port();
        let uecm_listener = reserve_port();
        let uecm_port = uecm_listener.port();
        let nrf_listener = reserve_port();
        let nrf_port = nrf_listener.port();
        let scp_listener = reserve_port();
        let scp_port = scp_listener.port();
        let sdm_hits = Arc::new(AtomicU64::new(0));
        let uecm_hits = Arc::new(AtomicU64::new(0));

        let sdm = start_named_producer(sdm_listener, "sdm", sdm_hits.clone()).await;
        let uecm = start_named_producer(uecm_listener, "uecm", uecm_hits.clone()).await;
        let nrf = start_nrf_serving(
            nrf_listener,
            serde_json::json!({
                "validityPeriod": 3600,
                "nfInstances": [{
                    "nfInstanceId": "udm-multi-service",
                    "nfType": "UDM",
                    "nfStatus": "REGISTERED",
                    "ipv4Addresses": ["127.0.0.1"],
                    "priority": 1,
                    "nfServices": [
                        {
                            "serviceName": "nudm-sdm",
                            "versions": [{"apiVersionInUri": "v1"}],
                            "ipEndPoints": [{"transport": "TCP", "port": sdm_port}]
                        },
                        {
                            "serviceName": "nudm-uecm",
                            "versions": [{"apiVersionInUri": "v1"}],
                            "ipEndPoints": [{"transport": "TCP", "port": uecm_port}]
                        }
                    ]
                }]
            }),
        )
        .await;
        let scp = start_scp(
            scp_listener,
            ScpProxyConfig {
                nrf_uri: Some(format!("http://127.0.0.1:{nrf_port}")),
                ..dev_config()
            },
        )
        .await;

        let request = SbiRequest::post("/nudm-uecm/v1/registrations")
            .with_header(discovery_header::TARGET_NF_TYPE, "UDM")
            .with_header(discovery_header::REQUESTER_NF_TYPE, "AMF")
            .sent_by("amf-instance-7")
            .with_header(discovery_header::SERVICE_NAMES, "nudm-uecm");
        let response = fast_client(scp_port)
            .send_request(request)
            .await
            .expect("roundtrip");
        assert_eq!(response.status, 200);
        let body: serde_json::Value = response.json_body().unwrap();
        assert_eq!(
            body["servedBy"], "uecm",
            "the requested service's endpoint must serve the request, not nfServices[0]'s"
        );
        assert_eq!(uecm_hits.load(Ordering::SeqCst), 1);
        assert_eq!(
            sdm_hits.load(Ordering::SeqCst),
            0,
            "the unrequested service's endpoint must not be contacted"
        );

        scp.stop().await.expect("scp stop");
        nrf.stop().await.expect("nrf stop");
        uecm.stop().await.expect("uecm stop");
        sdm.stop().await.expect("sdm stop");
    }

    /// scpd-#207 acceptance: an API version no discovered producer serves is
    /// `400 INVALID_API` (TS 29.500 Table 5.2.7.2-1) and the request is **not**
    /// forwarded — asserted against a live producer, so a zero hit count means
    /// the SCP declined rather than that the forward happened to fail.
    #[tokio::test]
    async fn test_model_d_unsupported_api_version_is_400_invalid_api() {
        let producer_listener = reserve_port();
        let producer_port = producer_listener.port();
        let nrf_listener = reserve_port();
        let nrf_port = nrf_listener.port();
        let scp_listener = reserve_port();
        let scp_port = scp_listener.port();
        let hits = Arc::new(AtomicU64::new(0));

        let producer = start_named_producer(producer_listener, "uecm-v1", hits.clone()).await;
        let nrf = start_nrf_serving(
            nrf_listener,
            serde_json::json!({
                "validityPeriod": 3600,
                "nfInstances": [{
                    "nfInstanceId": "udm-v1-only",
                    "nfType": "UDM",
                    "nfStatus": "REGISTERED",
                    "ipv4Addresses": ["127.0.0.1"],
                    "priority": 1,
                    "nfServices": [{
                        "serviceName": "nudm-uecm",
                        "versions": [{"apiVersionInUri": "v1"}],
                        "ipEndPoints": [{"transport": "TCP", "port": producer_port}]
                    }]
                }]
            }),
        )
        .await;
        let scp = start_scp(
            scp_listener,
            ScpProxyConfig {
                nrf_uri: Some(format!("http://127.0.0.1:{nrf_port}")),
                ..dev_config()
            },
        )
        .await;

        let client = fast_client(scp_port);

        // v2 is not registered: 400 INVALID_API, nothing forwarded.
        let v2 = SbiRequest::post("/nudm-uecm/v2/registrations")
            .with_header(discovery_header::TARGET_NF_TYPE, "UDM")
            .with_header(discovery_header::REQUESTER_NF_TYPE, "AMF")
            .sent_by("amf-instance-7")
            .with_header(discovery_header::SERVICE_NAMES, "nudm-uecm");
        let response = client.send_request(v2).await.expect("roundtrip");
        assert_eq!(response.status, 400);
        let problem: ProblemDetails = response.json_body().unwrap();
        assert_eq!(problem.cause.as_deref(), Some("INVALID_API"));
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "an unsupported API version must not be forwarded"
        );

        // The same producer still serves v1, so the rejection is version-specific
        // rather than the SCP having broken this profile outright.
        let v1 = SbiRequest::post("/nudm-uecm/v1/registrations")
            .with_header(discovery_header::TARGET_NF_TYPE, "UDM")
            .with_header(discovery_header::REQUESTER_NF_TYPE, "AMF")
            .sent_by("amf-instance-7")
            .with_header(discovery_header::SERVICE_NAMES, "nudm-uecm");
        let response = client.send_request(v1).await.expect("roundtrip");
        assert_eq!(response.status, 200);
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        scp.stop().await.expect("scp stop");
        nrf.stop().await.expect("nrf stop");
        producer.stop().await.expect("producer stop");
    }

    // ------------------------------------------------------------------
    // scpd-#209: alternate-producer reselection on an undelivered forward
    // (TS 29.500 §6.10.8.2)
    // ------------------------------------------------------------------

    /// A `SearchResult` naming `ports` as separate UDM instances serving
    /// `nudm-uecm`, in ascending `priority` — so the FIRST port listed is the one
    /// selection picks first and reselection walks the rest in order.
    fn uecm_instances(ports: &[u16]) -> serde_json::Value {
        let instances: Vec<serde_json::Value> = ports
            .iter()
            .enumerate()
            .map(|(i, port)| {
                serde_json::json!({
                    "nfInstanceId": format!("udm-{i}"),
                    "nfType": "UDM",
                    "nfStatus": "REGISTERED",
                    "ipv4Addresses": ["127.0.0.1"],
                    "priority": (i as u64) + 1,
                    "capacity": 100,
                    "load": 0,
                    "nfServices": [{
                        "serviceName": "nudm-uecm",
                        "ipEndPoints": [{"transport": "TCP", "port": port}]
                    }]
                })
            })
            .collect();
        serde_json::json!({"validityPeriod": 3600, "nfInstances": instances})
    }

    fn model_d_uecm_request() -> SbiRequest {
        SbiRequest::post("/nudm-uecm/v1/registrations")
            .with_header(discovery_header::TARGET_NF_TYPE, "UDM")
            .with_header(discovery_header::REQUESTER_NF_TYPE, "AMF")
            .sent_by("amf-instance-7")
            .with_header(discovery_header::SERVICE_NAMES, "nudm-uecm")
    }

    /// scpd-#209 acceptance: with two candidates where the first refuses
    /// connections, the **second** serves the request.
    ///
    /// Two candidates is the minimum that can distinguish reselection from a
    /// retry, which is why the issue asks for it: a single-candidate test would
    /// pass against code that merely dialled the same dead producer twice.
    #[tokio::test]
    async fn test_model_d_reselects_the_next_candidate_when_the_first_refuses() {
        // Port 1 on loopback refuses immediately (privileged, nothing listening).
        const DEAD_PORT: u16 = 1;
        let live_listener = reserve_port();
        let live_port = live_listener.port();
        let nrf_listener = reserve_port();
        let nrf_port = nrf_listener.port();
        let scp_listener = reserve_port();
        let scp_port = scp_listener.port();
        let live_hits = Arc::new(AtomicU64::new(0));

        let live = start_named_producer(live_listener, "second", live_hits.clone()).await;
        let nrf = start_nrf_serving(nrf_listener, uecm_instances(&[DEAD_PORT, live_port])).await;
        let scp = start_scp(
            scp_listener,
            ScpProxyConfig {
                nrf_uri: Some(format!("http://127.0.0.1:{nrf_port}")),
                connect_timeout: Duration::from_millis(500),
                request_timeout: Duration::from_millis(500),
                ..dev_config()
            },
        )
        .await;

        let response = fast_client(scp_port)
            .send_request(model_d_uecm_request())
            .await
            .expect("roundtrip");
        assert_eq!(
            response.status, 200,
            "a registered healthy sibling must serve a request the first candidate could not"
        );
        let body: serde_json::Value = response.json_body().unwrap();
        assert_eq!(body["servedBy"], "second");
        assert_eq!(live_hits.load(Ordering::SeqCst), 1);
        // scpd-02/#209: the reselected producer reports ITS OWN instance id, not
        // the one originally selected.
        assert_eq!(
            response.http.producer_id().map(String::as_str),
            Some("nfinst=udm-1"),
            "Producer-Id must name the producer that actually served the request"
        );

        scp.stop().await.expect("scp stop");
        nrf.stop().await.expect("nrf stop");
        live.stop().await.expect("live stop");
    }

    /// scpd-#209 acceptance: exhausting the candidate list on connection-refused
    /// is `504`, and is distinguishable from the `502 NF_DISCOVERY_ERROR` a
    /// genuine discovery error gives.
    ///
    /// Both are driven here so the distinction is asserted rather than assumed —
    /// and note the pair `(504, TARGET_NF_NOT_REACHABLE)` does not collide with
    /// #211's `(504, NRF_NOT_REACHABLE)`: the cause still names which node failed.
    #[tokio::test]
    async fn test_model_d_exhausted_candidates_is_504_distinct_from_discovery_failure() {
        let nrf_listener = reserve_port();
        let nrf_port = nrf_listener.port();
        // Two candidates, both refusing.
        let nrf = start_nrf_serving(nrf_listener, uecm_instances(&[1, 2])).await;
        let proxy = ScpProxy::new(ScpProxyConfig {
            nrf_uri: Some(format!("http://127.0.0.1:{nrf_port}")),
            connect_timeout: Duration::from_millis(500),
            request_timeout: Duration::from_millis(500),
            ..dev_config()
        });
        let exhausted = proxy.handle(model_d_uecm_request()).await;
        let problem: ProblemDetails = exhausted.json_body().unwrap();
        let exhausted = (exhausted.status, problem.cause.unwrap_or_default());
        assert_eq!(exhausted, (504, "TARGET_NF_NOT_REACHABLE".to_string()));

        // A genuine discovery error: the NRF answers non-200.
        let broken_listener = reserve_port();
        let broken_port = broken_listener.port();
        let broken = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(broken_listener.addr()),
            broken_listener.into_listener(),
        );
        broken
            .start(|_r: SbiRequest| async move { SbiResponse::with_status(500) })
            .await
            .expect("broken nrf start");
        let proxy = ScpProxy::new(ScpProxyConfig {
            nrf_uri: Some(format!("http://127.0.0.1:{broken_port}")),
            connect_timeout: Duration::from_millis(500),
            request_timeout: Duration::from_millis(500),
            ..dev_config()
        });
        let discovery_error = proxy.handle(model_d_uecm_request()).await;
        let problem: ProblemDetails = discovery_error.json_body().unwrap();
        let discovery_error = (discovery_error.status, problem.cause.unwrap_or_default());
        assert_eq!(discovery_error, (502, "NF_DISCOVERY_ERROR".to_string()));

        assert_ne!(
            exhausted, discovery_error,
            "an exhausted producer set and a discovery error must not read alike"
        );

        nrf.stop().await.expect("nrf stop");
        broken.stop().await.expect("broken nrf stop");
    }

    /// scpd-#209 acceptance: a producer-generated 5xx is **relayed**, not
    /// reselected. The producer answered, so the set is not the problem — and a
    /// sibling has no business overriding a 409 or a 404 the first one returned.
    ///
    /// The second candidate is live and counted, so the assertion distinguishes
    /// "did not reselect" from "reselected and the second also failed".
    #[tokio::test]
    async fn test_model_d_does_not_reselect_on_a_producer_error() {
        let erroring_listener = reserve_port();
        let erroring_port = erroring_listener.port();
        let live_listener = reserve_port();
        let live_port = live_listener.port();
        let nrf_listener = reserve_port();
        let nrf_port = nrf_listener.port();
        let scp_listener = reserve_port();
        let scp_port = scp_listener.port();
        let erroring_hits = Arc::new(AtomicU64::new(0));
        let live_hits = Arc::new(AtomicU64::new(0));

        let erroring = start_counting_status_producer(
            erroring_listener,
            500,
            &[],
            Duration::ZERO,
            erroring_hits.clone(),
        )
        .await;
        let live = start_named_producer(live_listener, "second", live_hits.clone()).await;
        let nrf =
            start_nrf_serving(nrf_listener, uecm_instances(&[erroring_port, live_port])).await;
        let scp = start_scp(
            scp_listener,
            ScpProxyConfig {
                nrf_uri: Some(format!("http://127.0.0.1:{nrf_port}")),
                connect_timeout: Duration::from_millis(500),
                request_timeout: Duration::from_millis(500),
                ..dev_config()
            },
        )
        .await;

        let response = fast_client(scp_port)
            .send_request(model_d_uecm_request())
            .await
            .expect("roundtrip");
        assert_eq!(response.status, 500, "the producer's answer is relayed");
        assert_eq!(erroring_hits.load(Ordering::SeqCst), 1);
        assert_eq!(
            live_hits.load(Ordering::SeqCst),
            0,
            "a producer that ANSWERED must not trigger failover to a sibling"
        );

        scp.stop().await.expect("scp stop");
        nrf.stop().await.expect("nrf stop");
        live.stop().await.expect("live stop");
        erroring.stop().await.expect("erroring stop");
    }

    /// scpd-#209: `max_producer_attempts` really bounds the walk.
    ///
    /// Three candidates, the first two refusing and the third live, with the bound
    /// set to 2: the request must FAIL even though a healthy producer was in the
    /// set and one more attempt would have reached it. Asserting the failure is
    /// how the bound is observed — counting connects to a dead port is not
    /// possible.
    #[tokio::test]
    async fn test_max_producer_attempts_bounds_the_reselection_walk() {
        let live_listener = reserve_port();
        let live_port = live_listener.port();
        let nrf_listener = reserve_port();
        let nrf_port = nrf_listener.port();
        let live_hits = Arc::new(AtomicU64::new(0));

        let live = start_named_producer(live_listener, "third", live_hits.clone()).await;
        let nrf = start_nrf_serving(nrf_listener, uecm_instances(&[1, 2, live_port])).await;

        let bounded = ScpProxy::new(ScpProxyConfig {
            nrf_uri: Some(format!("http://127.0.0.1:{nrf_port}")),
            connect_timeout: Duration::from_millis(500),
            request_timeout: Duration::from_millis(500),
            max_producer_attempts: 2,
            ..dev_config()
        });
        let response = bounded.handle(model_d_uecm_request()).await;
        assert_eq!(response.status, 504, "the bound stopped the walk short");
        assert_eq!(
            live_hits.load(Ordering::SeqCst),
            0,
            "the third candidate was never tried"
        );

        // Raising the bound reaches it, so the failure above is the bound and not
        // a broken third candidate.
        let unbounded = ScpProxy::new(ScpProxyConfig {
            nrf_uri: Some(format!("http://127.0.0.1:{nrf_port}")),
            connect_timeout: Duration::from_millis(500),
            request_timeout: Duration::from_millis(500),
            max_producer_attempts: 3,
            ..dev_config()
        });
        let response = unbounded.handle(model_d_uecm_request()).await;
        assert_eq!(response.status, 200);
        assert_eq!(live_hits.load(Ordering::SeqCst), 1);

        nrf.stop().await.expect("nrf stop");
        live.stop().await.expect("live stop");
    }

    /// scpd-#209 + scpd-#102: **an open circuit reselects instead of shedding.**
    ///
    /// This is the interaction the issue names in as many words: the breaker
    /// stopped the SCP hammering a dead producer but never sent it to a live one,
    /// so "the first request after the circuit opens still fails". Here the first
    /// candidate answers 500 twice to trip its own breaker; the third request must
    /// be served by the sibling rather than shed with a 503.
    #[tokio::test]
    async fn test_an_open_circuit_reselects_rather_than_shedding() {
        let flapping_listener = reserve_port();
        let flapping_port = flapping_listener.port();
        let live_listener = reserve_port();
        let live_port = live_listener.port();
        let nrf_listener = reserve_port();
        let nrf_port = nrf_listener.port();
        let scp_listener = reserve_port();
        let scp_port = scp_listener.port();
        let flapping_hits = Arc::new(AtomicU64::new(0));
        let live_hits = Arc::new(AtomicU64::new(0));

        let flapping = start_counting_status_producer(
            flapping_listener,
            503,
            &[],
            Duration::ZERO,
            flapping_hits.clone(),
        )
        .await;
        let live = start_named_producer(live_listener, "sibling", live_hits.clone()).await;
        let nrf =
            start_nrf_serving(nrf_listener, uecm_instances(&[flapping_port, live_port])).await;
        let scp = start_scp(
            scp_listener,
            ScpProxyConfig {
                nrf_uri: Some(format!("http://127.0.0.1:{nrf_port}")),
                connect_timeout: Duration::from_millis(500),
                request_timeout: Duration::from_millis(500),
                circuit_failure_threshold: 2,
                circuit_open_timeout: Duration::from_secs(30),
                ..dev_config()
            },
        )
        .await;

        let client = fast_client(scp_port);

        // Two overload answers trip the first candidate's breaker. Both are relayed —
        // a producer that answers is not reselected.
        for _ in 0..2 {
            let response = client
                .send_request(model_d_uecm_request())
                .await
                .expect("roundtrip");
            assert_eq!(response.status, 503);
        }
        assert_eq!(flapping_hits.load(Ordering::SeqCst), 2);
        assert_eq!(live_hits.load(Ordering::SeqCst), 0);

        // The breaker for the first candidate is now Open. Pre-#209 this request
        // was shed with 503; it must now be served by the sibling.
        let response = client
            .send_request(model_d_uecm_request())
            .await
            .expect("roundtrip");
        assert_eq!(
            response.status, 200,
            "an open circuit must send the request to a sibling, not shed it"
        );
        let body: serde_json::Value = response.json_body().unwrap();
        assert_eq!(body["servedBy"], "sibling");
        assert_eq!(live_hits.load(Ordering::SeqCst), 1);
        assert_eq!(
            flapping_hits.load(Ordering::SeqCst),
            2,
            "the open circuit still protects the failing producer from more traffic"
        );

        scp.stop().await.expect("scp stop");
        nrf.stop().await.expect("nrf stop");
        live.stop().await.expect("live stop");
        flapping.stop().await.expect("flapping stop");
    }

    /// scpd-#209 unit: the idempotency rule. `ConnectionError` and `TlsError` are
    /// produced only before any request byte is written, so replaying them is
    /// safe; `Timeout` and `HyperError` can both occur *after* the request was
    /// sent, so replaying a `POST` on one could duplicate work.
    #[test]
    fn test_only_pre_send_failures_are_replayable() {
        assert!(is_provably_undelivered(&SbiError::ConnectionError(
            "Connection refused (os error 111)".to_string()
        )));
        assert!(is_provably_undelivered(&SbiError::TlsError(
            "TLS handshake failed".to_string()
        )));
        // The load-bearing negatives: a timeout may mean the producer received the
        // request and is still working on it.
        assert!(!is_provably_undelivered(&SbiError::Timeout));
        assert!(!is_provably_undelivered(&SbiError::HyperError(
            "stream closed".to_string()
        )));
        assert!(!is_provably_undelivered(&SbiError::InvalidResponse(
            "garbage".to_string()
        )));
    }

    /// scpd-#209: a timeout on the FIRST candidate is not replayed on the second,
    /// because the request may already have been delivered. The live sibling stays
    /// untouched and the consumer gets the 504 the slow producer earned.
    #[tokio::test]
    async fn test_a_timeout_does_not_reselect() {
        let slow_listener = reserve_port();
        let slow_port = slow_listener.port();
        let live_listener = reserve_port();
        let live_port = live_listener.port();
        let nrf_listener = reserve_port();
        let nrf_port = nrf_listener.port();
        let live_hits = Arc::new(AtomicU64::new(0));

        let slow = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(slow_listener.addr()),
            slow_listener.into_listener(),
        );
        slow.start(|_r: SbiRequest| async move {
            tokio::time::sleep(Duration::from_secs(5)).await;
            SbiResponse::ok()
        })
        .await
        .expect("slow producer start");
        let live = start_named_producer(live_listener, "second", live_hits.clone()).await;
        let nrf = start_nrf_serving(nrf_listener, uecm_instances(&[slow_port, live_port])).await;

        let proxy = ScpProxy::new(ScpProxyConfig {
            nrf_uri: Some(format!("http://127.0.0.1:{nrf_port}")),
            connect_timeout: Duration::from_millis(500),
            request_timeout: Duration::from_millis(300),
            ..dev_config()
        });
        let response = proxy.handle(model_d_uecm_request()).await;
        assert_eq!(response.status, 504);
        let problem: ProblemDetails = response.json_body().unwrap();
        assert_eq!(problem.cause, None, "it may have the request");
        assert_eq!(
            live_hits.load(Ordering::SeqCst),
            0,
            "a possibly-delivered request must not be replayed on a sibling"
        );

        nrf.stop().await.expect("nrf stop");
        live.stop().await.expect("live stop");
        slow.stop().await.expect("slow stop");
    }

    // ------------------------------------------------------------------
    // scpd-#208: response-relay metadata and retargeting fix-ups
    // (TS 29.500 §6.10.3.4 / §6.10.4)
    // ------------------------------------------------------------------

    /// A producer answering `201` with `Location: <location>`, optionally naming
    /// itself in `3gpp-Sbi-Producer-Id`, and echoing the URI it was asked for.
    async fn start_location_producer(
        reservation: nextgcore_sbi::test_support::BoundListener,
        location: Option<&'static str>,
        own_producer_id: Option<&'static str>,
    ) -> nextgcore_sbi::server::SbiServer {
        let (listener, addr) = reservation.into_parts();
        let server = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(addr),
            listener,
        );
        server
            .start(move |request: SbiRequest| async move {
                let mut response = SbiResponse::with_status(201).with_body(
                    serde_json::json!({"uri": request.header.uri}).to_string(),
                    "application/json",
                );
                if let Some(loc) = location {
                    response.http.set_header("Location", loc);
                }
                if let Some(pid) = own_producer_id {
                    response.http.set_header(custom_header::PRODUCER_ID, pid);
                }
                response
            })
            .await
            .expect("producer start");
        server
    }

    /// A UDM profile on `port` declaring an NF set and a UDM group.
    fn udm_with_set_and_group(port: u16) -> serde_json::Value {
        serde_json::json!({
            "validityPeriod": 3600,
            "nfInstances": [{
                "nfInstanceId": "udm-in-a-set",
                "nfType": "UDM",
                "nfStatus": "REGISTERED",
                "ipv4Addresses": ["127.0.0.1"],
                "priority": 1,
                "nfSetIdList": ["set1.udmset.5gc.mnc012.mcc345"],
                "udmInfo": {"groupId": "udm-group-7"},
                "nfServices": [{
                    "serviceName": "nudm-uecm",
                    "ipEndPoints": [{"transport": "TCP", "port": port}]
                }]
            }]
        })
    }

    /// scpd-#208 acceptance, the load-bearing one: the relayed `Producer-Id` is
    /// **identical** on a discovery-cache miss and on the following hit.
    ///
    /// The bug was that `nfSetId`/`nfGroupId` were read from the raw SearchResult,
    /// which the cache does not store — so `nfset=` was present on the miss and
    /// gone on the hit, making producer routing metadata depend on SCP cache state
    /// and look intermittent. Asserting only the miss path is exactly what hid it,
    /// so this drives both and compares them.
    #[tokio::test]
    async fn test_producer_id_is_identical_on_a_cache_miss_and_the_following_hit() {
        let producer_listener = reserve_port();
        let producer_port = producer_listener.port();
        let nrf_listener = reserve_port();
        let nrf_port = nrf_listener.port();
        let scp_listener = reserve_port();
        let scp_port = scp_listener.port();
        let hits = Arc::new(AtomicU64::new(0));

        let producer = start_named_producer(producer_listener, "udm", hits.clone()).await;
        let nrf = start_nrf_serving(nrf_listener, udm_with_set_and_group(producer_port)).await;
        let scp = start_scp(
            scp_listener,
            ScpProxyConfig {
                nrf_uri: Some(format!("http://127.0.0.1:{nrf_port}")),
                ..dev_config()
            },
        )
        .await;

        let client = fast_client(scp_port);
        let mut seen = Vec::new();
        for _ in 0..2 {
            let response = client
                .send_request(model_d_uecm_request())
                .await
                .expect("roundtrip");
            assert_eq!(response.status, 200);
            seen.push((
                response.http.producer_id().cloned(),
                response
                    .http
                    .get_header(custom_header::TARGET_NF_GROUP_ID)
                    .cloned(),
            ));
        }
        // The second request was served from the discovery cache.
        assert_eq!(hits.load(Ordering::SeqCst), 2, "both reached the producer");

        let expected = (
            Some("nfinst=udm-in-a-set; nfset=set1.udmset.5gc.mnc012.mcc345".to_string()),
            Some("udm-group-7".to_string()),
        );
        assert_eq!(seen[0], expected, "cache miss carries set and group");
        assert_eq!(
            seen[1], expected,
            "cache HIT carries the same set and group"
        );
        assert_eq!(
            seen[0], seen[1],
            "producer routing metadata must not depend on SCP cache state"
        );

        scp.stop().await.expect("scp stop");
        nrf.stop().await.expect("nrf stop");
        producer.stop().await.expect("producer stop");
    }

    /// scpd-#208 acceptance: a `3gpp-Sbi-Producer-Id` the producer (or a downstream
    /// SCP) already supplied is **preserved**, not overwritten.
    ///
    /// The SCP's own value is second-hand — derived from the profile it read — so
    /// where a first-hand one exists it wins. The assertion names the producer's
    /// value explicitly rather than merely checking the header is present, which
    /// would pass against the overwriting code.
    #[tokio::test]
    async fn test_a_downstream_producer_id_is_not_overwritten() {
        let producer_listener = reserve_port();
        let producer_port = producer_listener.port();
        let nrf_listener = reserve_port();
        let nrf_port = nrf_listener.port();
        let scp_listener = reserve_port();
        let scp_port = scp_listener.port();

        let producer =
            start_location_producer(producer_listener, None, Some("nfinst=downstream-chosen"))
                .await;
        let nrf = start_nrf_serving(nrf_listener, udm_with_set_and_group(producer_port)).await;
        let scp = start_scp(
            scp_listener,
            ScpProxyConfig {
                nrf_uri: Some(format!("http://127.0.0.1:{nrf_port}")),
                ..dev_config()
            },
        )
        .await;

        let response = fast_client(scp_port)
            .send_request(model_d_uecm_request())
            .await
            .expect("roundtrip");
        assert_eq!(response.status, 201);
        assert_eq!(
            response.http.producer_id().map(String::as_str),
            Some("nfinst=downstream-chosen"),
            "the downstream value must survive; ours would have been nfinst=udm-in-a-set"
        );

        scp.stop().await.expect("scp stop");
        nrf.stop().await.expect("nrf stop");
        producer.stop().await.expect("producer stop");
    }

    /// scpd-#208, #3066: a **relative** `Location` on a 2xx after retargeting becomes
    /// absolute and comes with `3gpp-Sbi-Target-apiRoot`, and the follow-up the consumer builds from
    /// it **reaches the same producer**.
    ///
    /// The round-trip is the point. Asserting only that the header appears would
    /// pass against a value the consumer cannot use; feeding it back through
    /// `route()`'s Model C path proves it is actionable.
    #[tokio::test]
    async fn test_relative_location_after_retargeting_is_absolute_and_usable() {
        let producer_listener = reserve_port();
        let producer_port = producer_listener.port();
        let nrf_listener = reserve_port();
        let nrf_port = nrf_listener.port();
        let scp_listener = reserve_port();
        let scp_port = scp_listener.port();

        let producer = start_location_producer(
            producer_listener,
            Some("/nudm-uecm/v1/registrations/42"),
            None,
        )
        .await;
        let nrf = start_nrf_serving(nrf_listener, udm_with_set_and_group(producer_port)).await;
        let scp = start_scp(
            scp_listener,
            ScpProxyConfig {
                nrf_uri: Some(format!("http://127.0.0.1:{nrf_port}")),
                ..dev_config()
            },
        )
        .await;

        let client = fast_client(scp_port);
        let created = client
            .send_request(model_d_uecm_request())
            .await
            .expect("roundtrip");
        assert_eq!(created.status, 201);
        assert_eq!(
            created.http.get_header("Location").cloned(),
            Some(format!(
                "http://127.0.0.1:{producer_port}/nudm-uecm/v1/registrations/42"
            ))
        );
        let api_root = created
            .http
            .get_header(custom_header::TARGET_APIROOT)
            .cloned()
            .expect("a retargeted 2xx with a relative Location conveys the producer apiRoot");
        assert_eq!(api_root, format!("http://127.0.0.1:{producer_port}"));

        // The consumer's follow-up: the relative Location plus the conveyed
        // apiRoot, which is Model C and must reach the same producer.
        let follow_up = SbiRequest::get("/nudm-uecm/v1/registrations/42")
            .with_header(custom_header::TARGET_APIROOT, api_root);
        let response = client
            .send_request(follow_up)
            .await
            .expect("follow-up roundtrip");
        assert_eq!(response.status, 201);
        let body: serde_json::Value = response.json_body().unwrap();
        assert_eq!(
            body["uri"], "/nudm-uecm/v1/registrations/42",
            "the follow-up reached the producer holding the created resource"
        );

        scp.stop().await.expect("scp stop");
        nrf.stop().await.expect("nrf stop");
        producer.stop().await.expect("producer stop");
    }

    /// scpd-#208: an **absolute** `Location` is already addressable, so it is left
    /// alone and no `Target-apiRoot` is added — the fix-up is narrow rather than
    /// applied to every 2xx.
    #[tokio::test]
    async fn test_absolute_location_gets_no_target_apiroot() {
        let producer_listener = reserve_port();
        let producer_port = producer_listener.port();
        let nrf_listener = reserve_port();
        let nrf_port = nrf_listener.port();
        let scp_listener = reserve_port();
        let scp_port = scp_listener.port();

        let producer = start_location_producer(
            producer_listener,
            Some("http://udm.example.org:8080/nudm-uecm/v1/registrations/42"),
            None,
        )
        .await;
        let nrf = start_nrf_serving(nrf_listener, udm_with_set_and_group(producer_port)).await;
        let scp = start_scp(
            scp_listener,
            ScpProxyConfig {
                nrf_uri: Some(format!("http://127.0.0.1:{nrf_port}")),
                ..dev_config()
            },
        )
        .await;

        let response = fast_client(scp_port)
            .send_request(model_d_uecm_request())
            .await
            .expect("roundtrip");
        assert_eq!(response.status, 201);
        assert_eq!(
            response.http.get_header("Location").map(String::as_str),
            Some("http://udm.example.org:8080/nudm-uecm/v1/registrations/42")
        );
        assert!(
            response
                .http
                .get_header(custom_header::TARGET_APIROOT)
                .is_none(),
            "an absolute Location needs no apiRoot annotation"
        );

        scp.stop().await.expect("scp stop");
        nrf.stop().await.expect("nrf stop");
        producer.stop().await.expect("producer stop");
    }

    /// scpd-#208: Model C gets **no** fix-up even with a relative `Location`. The
    /// consumer named the target itself, so it can already resolve the URI — and
    /// echoing its own apiRoot back at it would be noise.
    #[tokio::test]
    async fn test_model_c_relative_location_is_not_annotated() {
        let producer_listener = reserve_port();
        let producer_port = producer_listener.port();
        let scp_listener = reserve_port();
        let scp_port = scp_listener.port();

        let producer = start_location_producer(
            producer_listener,
            Some("/nudm-uecm/v1/registrations/42"),
            None,
        )
        .await;
        let scp = start_scp(scp_listener, dev_config()).await;

        let request = SbiRequest::post("/nudm-uecm/v1/registrations").with_header(
            custom_header::TARGET_APIROOT,
            format!("http://127.0.0.1:{producer_port}"),
        );
        let response = fast_client(scp_port)
            .send_request(request)
            .await
            .expect("roundtrip");
        assert_eq!(response.status, 201);
        assert_eq!(
            response.http.get_header("Location").map(String::as_str),
            Some("/nudm-uecm/v1/registrations/42")
        );
        assert!(
            response
                .http
                .get_header(custom_header::TARGET_APIROOT)
                .is_none(),
            "Model C is not retargeting: the consumer already knows the apiRoot"
        );

        scp.stop().await.expect("scp stop");
        producer.stop().await.expect("producer stop");
    }

    /// What a consumer gets back (Location, Target-apiRoot) for this answer of a
    /// discovered producer. "HOST" in an expected value is that producer.
    async fn reported_target(
        status: u16,
        headers: &'static [(&'static str, &'static str)],
    ) -> (Option<String>, Option<String>) {
        let producer_listener = reserve_port();
        let host = format!("127.0.0.1:{}", producer_listener.port());
        let port = producer_listener.port();
        let nrf_listener = reserve_port();
        let nrf_uri = format!("http://127.0.0.1:{}", nrf_listener.port());
        let hits = Arc::new(AtomicU64::new(0));
        let producer = start_counting_status_producer(
            producer_listener,
            status,
            headers,
            Duration::ZERO,
            hits,
        )
        .await;
        let nrf = start_nrf_serving(nrf_listener, udm_with_set_and_group(port)).await;
        let response = proxy_with_nrf(nrf_uri).handle(model_d_uecm_request()).await;
        assert_eq!(response.status, status);
        nrf.stop().await.expect("nrf stop");
        producer.stop().await.expect("producer stop");
        let seen = |name| {
            response
                .http
                .get_header(name)
                .map(|value| value.replace(&host, "HOST"))
        };
        (seen("Location"), seen(custom_header::TARGET_APIROOT))
    }

    /// #3066: the consumer learns the address of the producer that the SCP chose
    /// from every answer that is about a resource there (TS 29.500 §6.10.4).
    #[tokio::test]
    async fn the_changed_target_is_reported_3066() {
        const MOVED: (&str, &str) = (
            custom_header::RESPONSE_INFO,
            "no-retry=true; context-transferred=true",
        );
        let resource = "http://HOST/nudm-uecm/v1/registrations/7";
        let here = Some("http://HOST");
        for (status, headers, location, target) in [
            (200, &[][..], None, here),
            (204, &[], None, here),
            (
                201,
                &[("Location", "registrations/7")],
                Some(resource),
                here,
            ),
            // Not a creation, but as useless to the consumer when it is relative.
            (
                307,
                &[("Location", "/nudm-uecm/v1/registrations/7")],
                Some(resource),
                None,
            ),
            (404, &[], None, None),
            (404, &[MOVED], None, here),
            (
                503,
                &[(custom_header::RESPONSE_INFO, "context-transferred=false")],
                None,
                None,
            ),
            // Another SCP on the way chose later.
            (
                204,
                &[(custom_header::TARGET_APIROOT, "http://other:1")],
                None,
                Some("http://other:1"),
            ),
        ] {
            assert_eq!(
                reported_target(status, headers).await,
                (location.map(str::to_string), target.map(str::to_string)),
                "{status} {headers:?}"
            );
        }
    }

    // ------------------------------------------------------------------
    // #3077: the SCP forwards the bytes of a body, whatever they are
    // ------------------------------------------------------------------

    /// Every byte value, a gzip member and a multipart body with its own boundary
    /// arrive unchanged in both directions, with their headers.
    #[tokio::test]
    async fn bodies_pass_unchanged_3077() {
        let all_bytes: Vec<u8> = (0..=255).collect();
        let gzip = vec![
            0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        let multipart = b"--x\r\nContent-Type: application/json\r\n\r\n{}\r\n--x\r\n\
            Content-Type: application/vnd.3gpp.5gnas\r\nContent-Id: n1\r\n\r\n\x7e\xff\x00\r\n--x--\r\n"
            .to_vec();
        let (listener, addr) = reserve_port().into_parts();
        let target = format!("http://{addr}");
        // The producer sends back what it got.
        let producer = nextgcore_sbi::server::SbiServer::on_listener(
            unread_request_bodies(nextgcore_sbi::server::SbiServerConfig::new(addr)),
            listener,
        );
        producer
            .start(|request: SbiRequest| async move {
                let mut response = SbiResponse::ok();
                response.http.binary_content = request.http.binary_content.clone();
                for name in ["Content-Type", "Content-Encoding"] {
                    if let Some(value) = request.http.get_header(name) {
                        response.http.set_header(name, value.clone());
                    }
                }
                response
            })
            .await
            .expect("producer start");
        let scp_listener = reserve_port();
        let scp_port = scp_listener.port();
        let scp = start_scp(scp_listener, dev_config()).await;
        let mut config = SbiClientConfig::new("127.0.0.1", scp_port);
        config.raw_body = true;
        let client = SbiClient::new(config);

        for (body, content_type, encoding) in [
            (all_bytes, "application/octet-stream", None),
            (gzip, "application/json", Some("gzip")),
            (multipart, "multipart/related; boundary=x", None),
            (br#"{"text":"\u00e9"}"#.to_vec(), "application/json", None),
        ] {
            let mut request = SbiRequest::post("/nnef-pfdmanagement/v1/x")
                .with_header(custom_header::TARGET_APIROOT, target.clone())
                .with_header("Content-Type", content_type);
            if let Some(encoding) = encoding {
                request.http.set_header("Content-Encoding", encoding);
            }
            request.http.binary_content = Some(body.clone().into());
            let response = client.send_request(request).await.expect("roundtrip");
            assert_eq!(response.status, 200);
            assert_eq!(
                response.http.binary_content.as_deref(),
                Some(&body[..]),
                "{content_type}"
            );
            let header = |name| response.http.get_header(name).map(String::as_str);
            assert_eq!(header("Content-Type"), Some(content_type));
            assert_eq!(header("Content-Encoding"), encoding);
        }
        scp.stop().await.expect("scp stop");
        producer.stop().await.expect("producer stop");
    }

    // ------------------------------------------------------------------
    // scpd-#210: 3gpp-Sbi-Callback routes without a discovery or OAuth gate
    // (TS 29.500 §6.10.7)
    // ------------------------------------------------------------------

    /// An NRF that **counts every request it receives**, split by endpoint, and
    /// answers discovery with a profile pointing at `producer_port`.
    ///
    /// The counters are the point: the callback path must not touch either
    /// endpoint, and asserting a 200 alone would pass while a token was minted.
    async fn start_counting_nrf(
        reservation: nextgcore_sbi::test_support::BoundListener,
        producer_port: u16,
        disc_hits: Arc<AtomicU64>,
        token_hits: Arc<AtomicU64>,
    ) -> nextgcore_sbi::server::SbiServer {
        let (listener, addr) = reservation.into_parts();
        let server = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(addr),
            listener,
        );
        server
            .start(move |request: SbiRequest| {
                let disc_hits = disc_hits.clone();
                let token_hits = token_hits.clone();
                async move {
                    if request.header.uri == "/oauth2/token" {
                        token_hits.fetch_add(1, Ordering::SeqCst);
                        return SbiResponse::ok().with_body(
                            r#"{"access_token":"scp-test-token","token_type":"Bearer","expires_in":3600}"#.to_string(),
                            "application/json",
                        );
                    }
                    disc_hits.fetch_add(1, Ordering::SeqCst);
                    SbiResponse::ok().with_body(
                        uecm_instances(&[producer_port]).to_string(),
                        "application/json",
                    )
                }
            })
            .await
            .expect("nrf start");
        server
    }

    /// scpd-#210, **the discriminating test**: a callback carrying Discovery
    /// headers and **no** `Target-apiRoot` must go to its callback URI, not take
    /// the delegated path. This is the case the issue names, and it is the only one
    /// where the callback rule changes an outcome.
    ///
    /// With the rule removed, this request routes to `Discover`: the SCP queries
    /// the NRF, mints a token, and delivers the notification to a *discovered
    /// producer* — the wrong node entirely. All three are asserted at zero against
    /// live counters, so none of them can pass by accident.
    ///
    /// In process, necessarily: the destination here comes from the absolute
    /// request URI, which the SBI server discards (see
    /// `test_callback_with_an_absolute_uri_is_routed_in_process`).
    #[tokio::test]
    async fn test_callback_with_discovery_headers_is_not_discovery_gated() {
        let callback_listener = reserve_port();
        let callback_port = callback_listener.port();
        let decoy_listener = reserve_port();
        let decoy_port = decoy_listener.port();
        let nrf_listener = reserve_port();
        let nrf_port = nrf_listener.port();
        let callback_hits = Arc::new(AtomicU64::new(0));
        let decoy_hits = Arc::new(AtomicU64::new(0));
        let disc_hits = Arc::new(AtomicU64::new(0));
        let token_hits = Arc::new(AtomicU64::new(0));

        let callback_target =
            start_named_producer(callback_listener, "callback-target", callback_hits.clone()).await;
        let decoy = start_named_producer(decoy_listener, "decoy", decoy_hits.clone()).await;
        let nrf = start_counting_nrf(
            nrf_listener,
            decoy_port,
            disc_hits.clone(),
            token_hits.clone(),
        )
        .await;
        let proxy = ScpProxy::new(ScpProxyConfig {
            nrf_uri: Some(format!("http://127.0.0.1:{nrf_port}")),
            connect_timeout: Duration::from_millis(500),
            request_timeout: Duration::from_millis(500),
            ..dev_config()
        });

        let request = SbiRequest::post(format!(
            "http://127.0.0.1:{callback_port}/namf-comm/v1/subscriptions/1/notify"
        ))
        .with_body(r#"{"event":"ping"}"#, "application/json")
        .with_header(custom_header::CALLBACK, "Namf_Communication_N1N2Notify")
        .with_header(discovery_header::TARGET_NF_TYPE, "UDM")
        .with_header(discovery_header::REQUESTER_NF_TYPE, "AMF")
        .sent_by("amf-instance-7");

        let response = proxy.handle(request).await;
        assert_eq!(response.status, 200);
        let body: serde_json::Value = response.json_body().unwrap();
        assert_eq!(body["servedBy"], "callback-target");
        assert_eq!(callback_hits.load(Ordering::SeqCst), 1);

        assert_eq!(
            disc_hits.load(Ordering::SeqCst),
            0,
            "a callback must not trigger a discovery query"
        );
        assert_eq!(
            token_hits.load(Ordering::SeqCst),
            0,
            "a callback must not trigger an access-token request"
        );
        assert_eq!(
            decoy_hits.load(Ordering::SeqCst),
            0,
            "the notification must not be delivered to a discovered producer"
        );

        nrf.stop().await.expect("nrf stop");
        decoy.stop().await.expect("decoy stop");
        callback_target.stop().await.expect("callback stop");
    }

    /// scpd-#210 over the wire: a callback addressed by `3gpp-Sbi-Target-apiRoot`
    /// reaches its target with no discovery and no token.
    ///
    /// **Honest scope: this was already true before the change**, because
    /// `Target-apiRoot` outranks the Discovery headers and the Model C path passes
    /// `grant: None`. It is kept as a *regression* guard — the callback rule now
    /// runs ahead of that precedence, and this pins that it did not disturb the
    /// outcome — not as evidence the rule does anything here. The test that
    /// discriminates is `test_callback_with_discovery_headers_is_not_discovery_gated`.
    #[tokio::test]
    async fn test_callback_routes_without_discovery_or_token() {
        let callback_listener = reserve_port();
        let callback_port = callback_listener.port();
        let nrf_listener = reserve_port();
        let nrf_port = nrf_listener.port();
        let scp_listener = reserve_port();
        let scp_port = scp_listener.port();
        let callback_hits = Arc::new(AtomicU64::new(0));
        let disc_hits = Arc::new(AtomicU64::new(0));
        let token_hits = Arc::new(AtomicU64::new(0));
        // A producer the SCP would have discovered had it taken the delegated path.
        let decoy_listener = reserve_port();
        let decoy_port = decoy_listener.port();
        let decoy_hits = Arc::new(AtomicU64::new(0));

        let callback_target =
            start_named_producer(callback_listener, "callback-target", callback_hits.clone()).await;
        let decoy = start_named_producer(decoy_listener, "decoy", decoy_hits.clone()).await;
        let nrf = start_counting_nrf(
            nrf_listener,
            decoy_port,
            disc_hits.clone(),
            token_hits.clone(),
        )
        .await;
        let scp = start_scp(
            scp_listener,
            ScpProxyConfig {
                nrf_uri: Some(format!("http://127.0.0.1:{nrf_port}")),
                ..dev_config()
            },
        )
        .await;

        // A notification, marked as a callback, addressed by Target-apiRoot, and
        // carrying Discovery headers the SCP must now ignore.
        let request = SbiRequest::post("/namf-comm/v1/subscriptions/1/notify")
            .with_body(r#"{"event":"ping"}"#, "application/json")
            .with_header(custom_header::CALLBACK, "Namf_Communication_N1N2Notify")
            .with_header(
                custom_header::TARGET_APIROOT,
                format!("http://127.0.0.1:{callback_port}"),
            )
            .with_header(discovery_header::TARGET_NF_TYPE, "UDM")
            .with_header(discovery_header::REQUESTER_NF_TYPE, "AMF")
            .sent_by("amf-instance-7");

        let response = fast_client(scp_port)
            .send_request(request)
            .await
            .expect("callback roundtrip");
        assert_eq!(response.status, 200);
        let body: serde_json::Value = response.json_body().unwrap();
        assert_eq!(body["servedBy"], "callback-target");
        assert_eq!(callback_hits.load(Ordering::SeqCst), 1);

        // The load-bearing assertions.
        assert_eq!(
            disc_hits.load(Ordering::SeqCst),
            0,
            "a callback must not trigger a discovery query"
        );
        assert_eq!(
            token_hits.load(Ordering::SeqCst),
            0,
            "a callback must not trigger an access-token request"
        );
        assert_eq!(
            decoy_hits.load(Ordering::SeqCst),
            0,
            "the notification must not reach a discovered producer"
        );

        scp.stop().await.expect("scp stop");
        nrf.stop().await.expect("nrf stop");
        decoy.stop().await.expect("decoy stop");
        callback_target.stop().await.expect("callback stop");
    }

    /// scpd-#210: a callback whose destination comes from an **absolute request
    /// URI** rather than `Target-apiRoot`, with no Discovery headers at all.
    ///
    /// **This test drives `handle()` in process, deliberately, and that is a
    /// statement about reachability rather than convenience.** The shared SBI
    /// server keeps only the path — `libs/nextgcore-sbi/src/server.rs:563` is
    /// `req.uri().path().to_string()` — and over HTTP/2 the authority a consumer
    /// dialled is the SCP's own. So an absolute callback URI **cannot** survive
    /// the wire hop into `route()`, and an end-to-end test asserting this would be
    /// asserting something the transport makes impossible. The branch is kept
    /// because `handle` is public and because it is the correct handling if the
    /// ingress ever preserves the authority; it is not claimed as wire behaviour.
    ///
    /// Also pins the URI rewrite: the target receives the origin-form path with
    /// its query intact, not the absolute URI.
    #[tokio::test]
    async fn test_callback_with_an_absolute_uri_is_routed_in_process() {
        let callback_listener = reserve_port();
        let callback_port = callback_listener.port();
        let nrf_listener = reserve_port();
        let nrf_port = nrf_listener.port();
        let callback_hits = Arc::new(AtomicU64::new(0));
        let disc_hits = Arc::new(AtomicU64::new(0));
        let token_hits = Arc::new(AtomicU64::new(0));

        let callback_target =
            start_named_producer(callback_listener, "callback-target", callback_hits.clone()).await;
        let nrf = start_counting_nrf(
            nrf_listener,
            callback_port,
            disc_hits.clone(),
            token_hits.clone(),
        )
        .await;
        let proxy = ScpProxy::new(ScpProxyConfig {
            nrf_uri: Some(format!("http://127.0.0.1:{nrf_port}")),
            connect_timeout: Duration::from_millis(500),
            request_timeout: Duration::from_millis(500),
            ..dev_config()
        });

        let request = SbiRequest::post(format!(
            "http://127.0.0.1:{callback_port}/namf-comm/v1/subscriptions/1/notify"
        ))
        .with_body(r#"{"event":"ping"}"#, "application/json")
        .with_header(custom_header::CALLBACK, "Namf_Communication_N1N2Notify");

        let response = proxy.handle(request).await;
        assert_eq!(
            response.status, 200,
            "a fully-specified callback must not be rejected for want of Discovery headers"
        );
        let body: serde_json::Value = response.json_body().unwrap();
        assert_eq!(body["servedBy"], "callback-target");
        assert_eq!(
            body["uri"], "/namf-comm/v1/subscriptions/1/notify",
            "the callback target receives the origin-form path, not the absolute URI"
        );
        assert_eq!(disc_hits.load(Ordering::SeqCst), 0);
        assert_eq!(token_hits.load(Ordering::SeqCst), 0);
        assert_eq!(callback_hits.load(Ordering::SeqCst), 1);

        nrf.stop().await.expect("nrf stop");
        callback_target.stop().await.expect("callback stop");
    }

    /// scpd-#210 unit: `3gpp-Sbi-Callback` outranks Routing-Binding and the
    /// Discovery headers, takes its address from `Target-apiRoot` when present, and
    /// falls through to ordinary routing when it names no destination at all.
    #[test]
    fn test_callback_route_precedence() {
        let proxy = ScpProxy::new(dev_config());

        // Callback + Target-apiRoot + Discovery headers -> Callback, addressed by
        // the Target-apiRoot, with no URI rewrite (the request URI is relative).
        let mut req = SbiRequest::get("/namf-comm/v1/x");
        req.http.set_header(custom_header::CALLBACK, "Notify");
        req.http.set_target_apiroot("http://amf:8080");
        req.http.set_header(discovery_header::TARGET_NF_TYPE, "UDM");
        assert_eq!(
            proxy.route(&req),
            RouteDecision::Callback {
                target: ApiRoot::parse("http://amf:8080").unwrap(),
                forward_uri: None,
            }
        );

        // Callback + absolute URI, nothing else -> Callback, with the path split out.
        let mut req = SbiRequest::get("http://amf:8080/namf-comm/v1/x?y=1");
        req.http.set_header(custom_header::CALLBACK, "Notify");
        assert_eq!(
            proxy.route(&req),
            RouteDecision::Callback {
                target: ApiRoot::parse("http://amf:8080").unwrap(),
                forward_uri: Some("/namf-comm/v1/x?y=1".to_string()),
            }
        );

        // Callback beats a Routing-Binding, which would otherwise win.
        let mut req = SbiRequest::get("http://amf:8080/namf-comm/v1/x");
        req.http.set_header(custom_header::CALLBACK, "Notify");
        req.http
            .set_routing_binding("bl=nf-instance; nfinst=cb-known");
        assert!(matches!(
            proxy.route(&req),
            RouteDecision::Callback { target, .. } if target.host == "amf"
        ));

        // Callback naming no destination falls THROUGH rather than rejecting, so a
        // deployment whose callbacks currently reach their target via Discovery
        // headers is not regressed.
        let mut req = SbiRequest::get("/namf-comm/v1/x");
        req.http.set_header(custom_header::CALLBACK, "Notify");
        req.http.set_header(discovery_header::TARGET_NF_TYPE, "UDM");
        assert_eq!(proxy.route(&req), RouteDecision::Discover);

        // ...and with nothing to fall through to, it is still a Reject.
        let mut req = SbiRequest::get("/namf-comm/v1/x");
        req.http.set_header(custom_header::CALLBACK, "Notify");
        assert_eq!(proxy.route(&req), RouteDecision::Reject);
    }

    /// #259: an absolute callback URI reaches the SCP as (path + authority), and
    /// that authority now names the callback target.
    ///
    /// This is the case #259 filed: over HTTP/2 the server discarded the
    /// authority, so `callback_target`'s absolute-URI arm was unreachable on the
    /// wire and a §6.10.7-conformant producer was sent through delegated
    /// discovery to the wrong node. Asserted POSITIVELY on the resolved target,
    /// not merely on "not Discover".
    #[test]
    fn a_callback_authority_names_the_target_when_no_target_apiroot_is_sent() {
        let proxy = ScpProxy::new(ScpProxyConfig {
            own_fqdn: "scp.5gc.local".to_string(),
            ..dev_config()
        });

        // What convert_request now produces for
        // `POST http://amf.5gc.local:8080/namf-comm/v1/callback`: path in `uri`,
        // authority beside it.
        let mut req = SbiRequest::post("/namf-comm/v1/callback");
        req.header.authority = Some("amf.5gc.local:8080".to_string());
        req.http.set_header(custom_header::CALLBACK, "Notify");
        // Discovery headers are present precisely so that a fall-through to
        // Discover would be observable if the authority were ignored.
        req.http.set_header(discovery_header::TARGET_NF_TYPE, "UDM");

        match proxy.route(&req) {
            RouteDecision::Callback {
                target,
                forward_uri,
            } => {
                assert_eq!((target.host.as_str(), target.port), ("amf.5gc.local", 8080));
                assert_eq!(forward_uri.as_deref(), Some("/namf-comm/v1/callback"));
            }
            other => panic!("expected Callback to the authority, got {other:?}"),
        }
    }

    /// The authority on a request that reached THIS SCP is how it was dialled,
    /// not where a callback should go. Treating it as a target would forward the
    /// notification back into this proxy -- a loop, which is worse than the
    /// mis-route #259 fixes.
    #[test]
    fn a_callback_authority_naming_the_scp_itself_is_not_a_target() {
        let proxy = ScpProxy::new(ScpProxyConfig {
            own_fqdn: "scp.5gc.local".to_string(),
            ..dev_config()
        });

        for authority in [
            "scp.5gc.local",      // exact
            "scp.5gc.local:8080", // with a port
            "SCP.5GC.LOCAL",      // case-insensitive per RFC 3986 §3.2.2
            "localhost:7777",
            "127.0.0.1:7777",
            "[::1]:7777",
        ] {
            let mut req = SbiRequest::post("/namf-comm/v1/callback");
            req.header.authority = Some(authority.to_string());
            req.http.set_header(custom_header::CALLBACK, "Notify");
            req.http.set_header(discovery_header::TARGET_NF_TYPE, "UDM");

            assert_eq!(
                proxy.route(&req),
                RouteDecision::Discover,
                "authority {authority:?} names this SCP and must not be a callback target"
            );
        }
    }

    /// Precedence is unchanged: an explicit `Target-apiRoot` still outranks both
    /// an absolute URI and an authority, because a producer that names its
    /// destination explicitly must win over one inferred from the transport.
    #[test]
    fn target_apiroot_still_outranks_the_authority() {
        let proxy = ScpProxy::new(dev_config());

        let mut req = SbiRequest::post("/namf-comm/v1/callback");
        req.header.authority = Some("wrong.example:9999".to_string());
        req.http.set_header(custom_header::CALLBACK, "Notify");
        req.http.set_target_apiroot("http://right.example:8080");

        match proxy.route(&req) {
            RouteDecision::Callback { target, .. } => {
                assert_eq!((target.host.as_str(), target.port), ("right.example", 8080));
            }
            other => panic!("expected the Target-apiRoot target, got {other:?}"),
        }
    }

    /// scpd-#210 unit: `split_absolute_uri`.
    #[test]
    fn test_split_absolute_uri_unit() {
        assert_eq!(
            split_absolute_uri("http://h:1/a/b?q=1"),
            Some(("http://h:1".to_string(), "/a/b?q=1".to_string()))
        );
        assert_eq!(
            split_absolute_uri("https://h/a"),
            Some(("https://h".to_string(), "/a".to_string()))
        );
        // No path at all still yields a forwardable origin-form root.
        assert_eq!(
            split_absolute_uri("http://h:1"),
            Some(("http://h:1".to_string(), "/".to_string()))
        );
        // A deployment prefix stays in the PATH, so `forward_once` prepending
        // `target.prefix` cannot emit it twice.
        assert_eq!(
            split_absolute_uri("http://h:1/deploy/namf-comm/v1/x"),
            Some((
                "http://h:1".to_string(),
                "/deploy/namf-comm/v1/x".to_string()
            ))
        );
        // Relative URIs and empty authorities are not callback destinations.
        assert_eq!(split_absolute_uri("/namf-comm/v1/x"), None);
        assert_eq!(split_absolute_uri("http:///a"), None);
        assert_eq!(split_absolute_uri("ftp://h/a"), None);
    }

    /// When no NRF (and thus no OAuth2 client) is configured, a Model C forward
    /// leaves the consumer's Authorization untouched (the consumer remains the
    /// OAuth2 client; the SCP does not strip or replace it).
    #[tokio::test]
    async fn test_model_c_preserves_consumer_authorization() {
        let producer_listener = reserve_port();
        let producer_port = producer_listener.port();
        let scp_listener = reserve_port();
        let scp_port = scp_listener.port();
        let producer = start_auth_echo_producer(producer_listener).await;
        let scp = start_scp(scp_listener, dev_config()).await;

        let request = SbiRequest::post("/nudm-uecm/v1/registrations")
            .with_header(
                "3gpp-Sbi-Target-apiRoot",
                format!("http://127.0.0.1:{producer_port}"),
            )
            .with_header("Authorization", "Bearer consumer-token");
        let response = fast_client(scp_port)
            .send_request(request)
            .await
            .expect("model C roundtrip");
        assert_eq!(response.status, 200);
        let echoed: serde_json::Value = response.json_body().unwrap();
        assert_eq!(echoed["authorization"], "Bearer consumer-token");

        scp.stop().await.expect("scp stop");
        producer.stop().await.expect("producer stop");
    }

    // ------------------------------------------------------------------
    // scpd-03/04/05/06/07/08/09/10/11/12: relaying obligations, loop
    // protection, ck-stripping, full discovery factors, token retry,
    // discovery cache, apiPrefix, next-hop-SCP,
    // producer-id / group-id.
    // ------------------------------------------------------------------

    /// A producer that always answers a fixed error status with a small body.
    async fn start_status_producer(
        reservation: nextgcore_sbi::test_support::BoundListener,
        status: u16,
    ) -> nextgcore_sbi::server::SbiServer {
        let (listener, addr) = reservation.into_parts();
        let server = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(addr),
            listener,
        );
        server
            .start(move |_request: SbiRequest| async move {
                SbiResponse::with_status(status).with_body(
                    format!(r#"{{"status":{status},"cause":"PRODUCER_ERROR"}}"#),
                    "application/problem+json",
                )
            })
            .await
            .expect("producer start");
        server
    }

    /// A producer that 401s (Bearer challenge) for its first `fail_count`
    /// requests, then answers 200 — used to drive the scpd-07 token retry.
    async fn start_token_gated_producer(
        reservation: nextgcore_sbi::test_support::BoundListener,
        fail_count: u64,
    ) -> nextgcore_sbi::server::SbiServer {
        let (listener, addr) = reservation.into_parts();
        let server = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(addr),
            listener,
        );
        let calls = Arc::new(AtomicU64::new(0));
        server
            .start(move |_request: SbiRequest| {
                let calls = calls.clone();
                async move {
                    let n = calls.fetch_add(1, Ordering::SeqCst);
                    if n < fail_count {
                        SbiResponse::with_status(401)
                            .with_body(
                                r#"{"status":401,"cause":"UNAUTHORIZED"}"#,
                                "application/problem+json",
                            )
                            .with_header(
                                "WWW-Authenticate",
                                r#"Bearer realm="5gc", error="invalid_token""#,
                            )
                    } else {
                        SbiResponse::ok().with_body(r#"{"ok":true}"#, "application/json")
                    }
                }
            })
            .await
            .expect("producer start");
        server
    }

    /// An NRF whose nnrf-disc records every query parameter it received into
    /// `captured`, then returns a one-producer SearchResult.
    async fn start_mock_nrf_capturing(
        reservation: nextgcore_sbi::test_support::BoundListener,
        producer_port: u16,
        captured: Arc<std::sync::Mutex<HashMap<String, String>>>,
    ) -> nextgcore_sbi::server::SbiServer {
        let (listener, addr) = reservation.into_parts();
        let server = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(addr),
            listener,
        );
        server
            .start(move |request: SbiRequest| {
                let captured = captured.clone();
                async move {
                    // Serve the SCP's delegated OAuth2 token before discovery
                    // capture, so the token request is not recorded as a factor.
                    if request.header.uri == "/oauth2/token" {
                        return SbiResponse::ok().with_body(
                            r#"{"access_token":"scp-test-token","token_type":"Bearer","expires_in":3600}"#.to_string(),
                            "application/json",
                        );
                    }
                    if let Ok(mut map) = captured.lock() {
                        for (k, v) in &request.http.params {
                            map.insert(k.clone(), v.clone());
                        }
                    }
                    let search_result = serde_json::json!({
                        "validityPeriod": 3600,
                        "nfInstances": [{
                            "nfInstanceId": "udm-instance-1",
                            "nfType": "UDM",
                            "nfStatus": "REGISTERED",
                            "ipv4Addresses": ["127.0.0.1"],
                            "nfServices": [{
                                "serviceName": "nudm-uecm",
                                "ipEndPoints": [{"ipv4Address": "127.0.0.1", "port": producer_port}]
                            }]
                        }]
                    });
                    SbiResponse::ok().with_body(search_result.to_string(), "application/json")
                }
            })
            .await
            .expect("nrf start");
        server
    }

    /// scpd-03: an SCP-originated error (here a routing Reject) carries the
    /// SCP's own identity in the `Server` header.
    #[tokio::test]
    async fn test_scp_originated_error_carries_server_header() {
        let proxy = ScpProxy::new(dev_config());
        let response = proxy.handle(SbiRequest::get("/nudm-sdm/v1/x")).await;
        assert_eq!(response.status, 400);
        assert_eq!(
            response.http.get_header(SERVER_HEADER).map(String::as_str),
            Some("SCP-scp.5gc.local")
        );
    }

    /// scpd-03: a relayed producer 4xx/5xx gains the SCP's `Via` while the
    /// body and status stay verbatim; the SCP does not stamp `Server` on it.
    #[tokio::test]
    async fn test_relayed_error_gains_via_verbatim_body() {
        let producer_listener = reserve_port();
        let producer_port = producer_listener.port();
        let scp_listener = reserve_port();
        let scp_port = scp_listener.port();
        let producer = start_status_producer(producer_listener, 409).await;
        let scp = start_scp(scp_listener, dev_config()).await;

        let request = SbiRequest::post("/nudm-uecm/v1/registrations").with_header(
            "3gpp-Sbi-Target-apiRoot",
            format!("http://127.0.0.1:{producer_port}"),
        );
        let response = fast_client(scp_port)
            .send_request(request)
            .await
            .expect("error relay roundtrip");

        assert_eq!(response.status, 409);
        assert!(response
            .http
            .content
            .as_deref()
            .unwrap()
            .contains("PRODUCER_ERROR"));
        // Via appended on the relayed error (TS 29.500 §6.10.8.3).
        assert_eq!(
            response.http.get_header(VIA_HEADER).map(String::as_str),
            Some("2.0 SCP-scp.5gc.local")
        );
        // Relayed (not SCP-originated) → no Server header added by the SCP.
        assert!(response.http.get_header(SERVER_HEADER).is_none());

        scp.stop().await.expect("scp stop");
        producer.stop().await.expect("producer stop");
    }

    /// scpd-04: a request whose `Via` already lists this SCP loops → 400
    /// MSG_LOOP_DETECTED before any forwarding.
    #[tokio::test]
    async fn test_ingress_via_loop_detected() {
        let proxy = ScpProxy::new(dev_config());
        let req = SbiRequest::get("/nudm-sdm/v1/x")
            .with_header("Via", "2.0 SCP-scp.5gc.local")
            .with_header("3gpp-Sbi-Target-apiRoot", "http://127.0.0.1:1");
        let response = proxy.handle(req).await;
        assert_eq!(response.status, 400);
        let problem: ProblemDetails = response.json_body().unwrap();
        assert_eq!(problem.cause.as_deref(), Some("MSG_LOOP_DETECTED"));
        assert_eq!(
            response.http.get_header(SERVER_HEADER).map(String::as_str),
            Some("SCP-scp.5gc.local")
        );
    }

    /// #2080 (R32's audit): the probe. A consumer forges
    /// `x-forwarded-client-cert` and `x-caller-supi` (in any case) and sends them
    /// through the SCP. The producer sees neither. #2103: the
    /// `3gpp-Sbi-Consumer-Info` it also sends is consumer information, not an
    /// identity claim, and reaches the producer as sent.
    ///
    /// REVERT-VERIFIED (#2103): with `3gpp-Sbi-Consumer-Info` back in
    /// `CALLER_IDENTITY_HEADERS`, "forwarded as sent" fails. With a client certificate the SCP verified, the producer sees the
    /// SCP's own XFCC for that certificate (its SHA-256 in `Hash=`, its PEM in
    /// `Cert=`), not the forged one.
    ///
    /// REVERT-VERIFIED: with the identity headers forwarded, the forged XFCC
    /// reaches the producer; without the SCP setting its own, the verified
    /// certificate's XFCC is missing.
    #[tokio::test]
    async fn caller_identity_headers_are_the_scps_own_2080() {
        use sha2::Digest;
        let producer_listener = reserve_port();
        let producer_port = producer_listener.port();
        let producer = start_mock_producer(producer_listener).await;
        let proxy = ScpProxy::new(dev_config());
        let forged = || {
            SbiRequest::get("/nudm-uecm/v1/registrations")
                .with_header(
                    "3gpp-Sbi-Target-apiRoot",
                    format!("http://127.0.0.1:{producer_port}"),
                )
                .with_header(
                    "X-Forwarded-Client-Cert",
                    "By=x;Cert=\"forged\";URI=urn:uuid:victim",
                )
                .with_header("x-caller-supi", "imsi-001010000002080")
                .with_header("3GPP-SBI-CONSUMER-INFO", "forged")
        };
        let echoed = |r: SbiResponse| -> serde_json::Value {
            assert_eq!(r.status, 200, "{:?}", r.http.content);
            r.json_body().unwrap()
        };

        let seen = echoed(proxy.handle(forged()).await);
        assert!(
            seen["xfcc"].is_null(),
            "a forged XFCC is not forwarded: {seen}"
        );
        assert!(seen["callerSupi"].is_null(), "{seen}");
        // #2103: consumer information, not an identity claim: forwarded as sent.
        assert_eq!(seen["consumerInfo"], "forged", "{seen}");

        let der = b"a verified client certificate".to_vec();
        let mut verified = forged();
        verified.peer_cert_present = true;
        verified.peer_cert_der = Some(Arc::new(der.clone()));
        let seen = echoed(proxy.handle(verified).await);
        let xfcc = seen["xfcc"].as_str().expect("the SCP's own XFCC");
        let hash: String = sha2::Sha256::digest(&der)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert!(xfcc.starts_with(&format!("Hash={hash};Cert=")), "{xfcc}");
        assert!(
            !xfcc.contains("forged") && !xfcc.contains("victim"),
            "{xfcc}"
        );
        assert!(seen["callerSupi"].is_null() && seen["consumerInfo"] == "forged");

        producer.stop().await.expect("producer stop");
    }

    /// #2080: the XFCC the SCP sets carries the verified certificate's PEM.
    #[test]
    fn forwarded_client_cert_carries_the_verified_pem_2080() {
        use base64::Engine;
        let mut request = SbiRequest::default();
        assert!(
            forwarded_client_cert(&request).is_none(),
            "no certificate, no XFCC"
        );
        let der = vec![0x30u8; 100];
        request.peer_cert_der = Some(Arc::new(der.clone()));
        let xfcc = forwarded_client_cert(&request).unwrap();
        let cert = xfcc.split("Cert=\"").nth(1).unwrap().trim_end_matches('"');
        let pem = nextgcore_sbi::uri_encode::decode_query_value(cert);
        let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(body)
                .unwrap(),
            der
        );
    }

    /// scpd-04: the producer sees the SCP's own Via. #3071: the hop count is for SCPs, so
    /// it stays as it is.
    #[tokio::test]
    async fn test_forward_keeps_hops_and_inserts_via() {
        let producer_listener = reserve_port();
        let producer_port = producer_listener.port();
        let scp_listener = reserve_port();
        let scp_port = scp_listener.port();
        let producer = start_mock_producer(producer_listener).await;
        let scp = start_scp(scp_listener, dev_config()).await;

        let request = SbiRequest::get("/nudm-uecm/v1/registrations")
            .with_header(
                "3gpp-Sbi-Target-apiRoot",
                format!("http://127.0.0.1:{producer_port}"),
            )
            .with_header("3gpp-Sbi-Max-Forward-Hops", "5; nodetype=scp");
        let response = fast_client(scp_port)
            .send_request(request)
            .await
            .expect("roundtrip");
        assert_eq!(response.status, 200);
        let echoed: serde_json::Value = response.json_body().unwrap();
        assert_eq!(echoed["maxHops"], "5; nodetype=scp");
        assert_eq!(
            echoed["via"].as_str(),
            Some("2.0 SCP-scp.5gc.local"),
            "the producer must see the SCP's inserted Via"
        );

        scp.stop().await.expect("scp stop");
        producer.stop().await.expect("producer stop");
    }

    /// scpd-05: the `ck` cache-key param is stripped before forwarding; other
    /// params pass through (TS 29.500 §6.10.2.6).
    #[tokio::test]
    async fn test_ck_cache_key_param_is_stripped() {
        let producer_listener = reserve_port();
        let producer_port = producer_listener.port();
        let scp_listener = reserve_port();
        let scp_port = scp_listener.port();
        let producer = start_mock_producer(producer_listener).await;
        let scp = start_scp(scp_listener, dev_config()).await;

        let request = SbiRequest::get("/nudm-uecm/v1/registrations")
            .with_param("ck", "cache-key-abc")
            .with_param("k", "v")
            .with_header(
                "3gpp-Sbi-Target-apiRoot",
                format!("http://127.0.0.1:{producer_port}"),
            );
        let response = fast_client(scp_port)
            .send_request(request)
            .await
            .expect("roundtrip");
        assert_eq!(response.status, 200);
        let echoed: serde_json::Value = response.json_body().unwrap();
        assert_eq!(echoed["param"], "v");
        assert!(
            echoed["ck"].is_null(),
            "ck must not reach the producer, got: {}",
            echoed["ck"]
        );

        scp.stop().await.expect("scp stop");
        producer.stop().await.expect("producer stop");
    }

    /// scpd-06: every conveyed `3gpp-Sbi-Discovery-*` factor is forwarded to the
    /// NRF as its nnrf-disc query parameter.
    #[tokio::test]
    async fn test_all_discovery_factors_forwarded_to_nrf() {
        let producer_listener = reserve_port();
        let producer_port = producer_listener.port();
        let nrf_listener = reserve_port();
        let nrf_port = nrf_listener.port();
        let scp_listener = reserve_port();
        let scp_port = scp_listener.port();
        let captured = Arc::new(std::sync::Mutex::new(HashMap::new()));

        let producer = start_mock_producer(producer_listener).await;
        let nrf = start_mock_nrf_capturing(nrf_listener, producer_port, captured.clone()).await;
        let scp = start_scp(
            scp_listener,
            ScpProxyConfig {
                nrf_uri: Some(format!("http://127.0.0.1:{nrf_port}")),
                ..dev_config()
            },
        )
        .await;

        // NOTE: the factor *values* here are query-safe tokens, which keeps this
        // test about the header→param *mapping* (scpd-06) and nothing else. The
        // lib gap this note used to cite is closed: the client percent-encodes
        // query values (#101) and the server percent-decodes them (#65), so a
        // reserved-character factor now survives the proxy hop too — see
        // `server_percent_decodes_query_parameters` in nextgcore-sbi.
        let request = SbiRequest::post("/nudm-uecm/v1/registrations")
            .with_header("3gpp-Sbi-Discovery-target-nf-type", "UDM")
            .with_header("3gpp-Sbi-Discovery-requester-nf-type", "AMF")
            .sent_by("amf-instance-7")
            .with_header("3gpp-Sbi-Discovery-service-names", "nudm-uecm")
            .with_header("3gpp-Sbi-Discovery-guami", "001-01-cafe00")
            .with_header("3gpp-Sbi-Discovery-tai", "001-01-000001")
            .with_header("3gpp-Sbi-Discovery-target-plmn-list", "001-01")
            .with_header("3gpp-Sbi-Discovery-requester-features", "2b");
        let response = fast_client(scp_port)
            .send_request(request)
            .await
            .expect("roundtrip");
        assert_eq!(response.status, 200);

        // Snapshot the captured params (releasing the lock) before any await.
        let params: HashMap<String, String> = captured.lock().unwrap().clone();
        assert_eq!(
            params.get("target-nf-type").map(String::as_str),
            Some("UDM")
        );
        assert_eq!(
            params.get("requester-nf-type").map(String::as_str),
            Some("AMF")
        );
        assert_eq!(
            params.get("service-names").map(String::as_str),
            Some("nudm-uecm")
        );
        assert!(params.contains_key("guami"), "guami factor forwarded");
        assert!(params.contains_key("tai"), "tai factor forwarded");
        assert!(
            params.contains_key("target-plmn-list"),
            "target-plmn-list factor forwarded"
        );
        assert_eq!(
            params.get("requester-features").map(String::as_str),
            Some("2b")
        );

        scp.stop().await.expect("scp stop");
        nrf.stop().await.expect("nrf stop");
        producer.stop().await.expect("producer stop");
    }

    /// scpd-07: a delegated forward that the producer 401s with a Bearer
    /// challenge invalidates the cached token, mints a fresh one and retries
    /// once — the consumer sees 200 and the NRF served ≥2 token requests.
    #[tokio::test]
    async fn test_delegated_401_refreshes_token_and_retries_once() {
        let producer_listener = reserve_port();
        let producer_port = producer_listener.port();
        let nrf_listener = reserve_port();
        let nrf_port = nrf_listener.port();
        let scp_listener = reserve_port();
        let scp_port = scp_listener.port();
        let token_hits = Arc::new(AtomicU64::new(0));

        let producer = start_token_gated_producer(producer_listener, 1).await;
        let nrf = start_mock_nrf_with_oauth2(
            nrf_listener,
            producer_port,
            "scp-delegated-token",
            token_hits.clone(),
        )
        .await;
        let scp = start_scp(
            scp_listener,
            ScpProxyConfig {
                nrf_uri: Some(format!("http://127.0.0.1:{nrf_port}")),
                nf_instance_id: Some("scp-instance-1".into()),
                ..dev_config()
            },
        )
        .await;

        let request = SbiRequest::post("/nudm-uecm/v1/registrations")
            .with_body(r#"{"amf":"reg"}"#, "application/json")
            .with_header(discovery_header::TARGET_NF_TYPE, "UDM")
            .with_header(discovery_header::REQUESTER_NF_TYPE, "AMF")
            .sent_by("amf-instance-7")
            .with_header(discovery_header::SERVICE_NAMES, "nudm-uecm");
        let response = fast_client(scp_port)
            .send_request(request)
            .await
            .expect("roundtrip");

        assert_eq!(response.status, 200, "retry with fresh token succeeds");
        assert!(
            token_hits.load(Ordering::SeqCst) >= 2,
            "the SCP must mint a second token after the 401, got {}",
            token_hits.load(Ordering::SeqCst)
        );

        scp.stop().await.expect("scp stop");
        nrf.stop().await.expect("nrf stop");
        producer.stop().await.expect("producer stop");
    }

    /// scpd-07: a producer that keeps returning 401 → the response is relayed
    /// to the consumer after the single retry.
    #[tokio::test]
    async fn test_delegated_persistent_401_is_relayed() {
        let producer_listener = reserve_port();
        let producer_port = producer_listener.port();
        let nrf_listener = reserve_port();
        let nrf_port = nrf_listener.port();
        let scp_listener = reserve_port();
        let scp_port = scp_listener.port();
        let token_hits = Arc::new(AtomicU64::new(0));

        let producer = start_token_gated_producer(producer_listener, u64::MAX).await;
        let nrf = start_mock_nrf_with_oauth2(
            nrf_listener,
            producer_port,
            "scp-delegated-token",
            token_hits.clone(),
        )
        .await;
        let scp = start_scp(
            scp_listener,
            ScpProxyConfig {
                nrf_uri: Some(format!("http://127.0.0.1:{nrf_port}")),
                nf_instance_id: Some("scp-instance-1".into()),
                ..dev_config()
            },
        )
        .await;

        let request = SbiRequest::post("/nudm-uecm/v1/registrations")
            .with_header(discovery_header::TARGET_NF_TYPE, "UDM")
            .with_header(discovery_header::REQUESTER_NF_TYPE, "AMF")
            .sent_by("amf-instance-7")
            .with_header(discovery_header::SERVICE_NAMES, "nudm-uecm");
        let response = fast_client(scp_port)
            .send_request(request)
            .await
            .expect("roundtrip");
        assert_eq!(response.status, 401, "persistent 401 is relayed verbatim");

        scp.stop().await.expect("scp stop");
        nrf.stop().await.expect("nrf stop");
        producer.stop().await.expect("producer stop");
    }

    /// scpd-08: two consecutive Model D requests for the same target produce a
    /// single NRF discovery hit (the second is served from the cache).
    #[tokio::test]
    async fn test_discovery_cache_serves_second_request() {
        let producer_listener = reserve_port();
        let producer_port = producer_listener.port();
        let nrf_listener = reserve_port();
        let nrf_port = nrf_listener.port();
        let scp_listener = reserve_port();
        let scp_port = scp_listener.port();
        let nrf_hits = Arc::new(AtomicU64::new(0));

        let producer = start_mock_producer(producer_listener).await;
        let nrf = start_mock_nrf(nrf_listener, producer_port, nrf_hits.clone()).await;
        let scp = start_scp(
            scp_listener,
            ScpProxyConfig {
                nrf_uri: Some(format!("http://127.0.0.1:{nrf_port}")),
                ..dev_config()
            },
        )
        .await;

        let client = fast_client(scp_port);
        for _ in 0..2 {
            let request = SbiRequest::post("/nudm-uecm/v1/registrations")
                .with_header("3gpp-Sbi-Discovery-target-nf-type", "UDM")
                .with_header("3gpp-Sbi-Discovery-requester-nf-type", "AMF")
                .sent_by("amf-instance-7")
                .with_header("3gpp-Sbi-Discovery-service-names", "nudm-uecm");
            let response = client.send_request(request).await.expect("roundtrip");
            assert_eq!(response.status, 200);
        }
        assert_eq!(
            nrf_hits.load(Ordering::SeqCst),
            1,
            "second Model D request must be served from the discovery cache"
        );

        scp.stop().await.expect("scp stop");
        nrf.stop().await.expect("nrf stop");
        producer.stop().await.expect("producer stop");
    }

    /// scpd (TS 29.500 §6.10.11.2.2A): on the Model D delegated path, if the NRF
    /// rejects the SCP's access-token request, the SCP must surface 403 with
    /// cause ACCESS_TOKEN_DENIED rather than forwarding tokenless.
    #[tokio::test]
    async fn test_delegated_token_rejection_maps_to_403() {
        // (not with MISSING_PARAMETER)
        let response = delegated_token_refusal(403, r#"{"error":"invalid_client"}"#).await;
        assert_eq!(response.status, 403);
        let body = response.http.content.unwrap_or_default();
        assert!(body.contains("ACCESS_TOKEN_DENIED"), "{body}");
    }

    /// #2626: the NRF's code alone decides between 400 and 403, and nothing else of
    /// its answer reaches the consumer.
    #[tokio::test]
    async fn a_delegated_token_refusal_is_judged_by_its_code_2626() {
        for (nrf_body, status, cause) in [
            (
                r#"{"error":"MISSING_PARAMETER","error_description":"nrf-text"}"#,
                400,
                "MISSING_ACCESS_TOKEN_INFO",
            ),
            (
                r#"{"detail":"nrf-text","cause":"MISSING_PARAMETER"}"#,
                400,
                "MISSING_ACCESS_TOKEN_INFO",
            ),
            (
                r#"{"error":"invalid_scope","error_description":"nrf-text MISSING_PARAMETER"}"#,
                403,
                "ACCESS_TOKEN_DENIED",
            ),
            (r#"nrf-text MISSING_PARAMETER"#, 403, "ACCESS_TOKEN_DENIED"),
        ] {
            let response = delegated_token_refusal(400, nrf_body).await;
            assert_eq!(response.status, status, "{nrf_body}");
            let body = response.http.content.unwrap_or_default();
            assert!(body.contains(cause), "{nrf_body}: {body}");
            assert!(!body.contains("nrf-text"), "{nrf_body}: {body}");
        }
    }

    /// The SCP's answer to a Model D request when the NRF answers discovery and
    /// refuses the access token request with `status` and `body`.
    async fn delegated_token_refusal(status: u16, body: &'static str) -> SbiResponse {
        let producer_listener = reserve_port();
        let producer_port = producer_listener.port();
        let nrf_listener = reserve_port();
        let nrf_port = nrf_listener.port();
        let scp_listener = reserve_port();
        let scp_port = scp_listener.port();

        let producer = start_mock_producer(producer_listener).await;
        let nrf_server = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(nrf_listener.addr()),
            nrf_listener.into_listener(),
        );
        nrf_server
            .start(move |request: SbiRequest| async move {
                if request.header.uri == "/oauth2/token" {
                    return SbiResponse::with_status(status)
                        .with_body(body.to_string(), "application/json");
                }
                let search_result = serde_json::json!({
                    "validityPeriod": 3600,
                    "nfInstances": [{
                        "nfInstanceId": "udm-instance-1",
                        "nfType": "UDM",
                        "nfStatus": "REGISTERED",
                        "ipv4Addresses": ["127.0.0.1"],
                        "nfServices": [{
                            "serviceName": "nudm-uecm",
                            "ipEndPoints": [{"ipv4Address": "127.0.0.1", "port": producer_port}]
                        }]
                    }]
                });
                SbiResponse::ok().with_body(search_result.to_string(), "application/json")
            })
            .await
            .expect("nrf start");

        let scp = start_scp(
            scp_listener,
            ScpProxyConfig {
                nrf_uri: Some(format!("http://127.0.0.1:{nrf_port}")),
                ..dev_config()
            },
        )
        .await;

        let client = fast_client(scp_port);
        let request = SbiRequest::post("/nudm-uecm/v1/registrations")
            .with_header("3gpp-Sbi-Discovery-target-nf-type", "UDM")
            .with_header("3gpp-Sbi-Discovery-requester-nf-type", "AMF")
            .sent_by("amf-instance-7")
            .with_header("3gpp-Sbi-Discovery-service-names", "nudm-uecm");
        let response = client.send_request(request).await.expect("roundtrip");

        scp.stop().await.expect("scp stop");
        nrf_server.stop().await.expect("nrf stop");
        producer.stop().await.expect("producer stop");
        response
    }

    /// scpd-09: a discovered `apiPrefix` is prepended to the forwarded request
    /// URI seen by the producer.
    #[tokio::test]
    async fn test_apiprefix_propagates_into_forwarded_uri() {
        let producer_listener = reserve_port();
        let producer_port = producer_listener.port();
        let nrf_listener = reserve_port();
        let nrf_port = nrf_listener.port();
        let scp_listener = reserve_port();
        let scp_port = scp_listener.port();

        let producer = start_mock_producer(producer_listener).await;
        let nrf_server = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(nrf_listener.addr()),
            nrf_listener.into_listener(),
        );
        nrf_server
            .start(move |request: SbiRequest| async move {
                // A real NRF serves both nnrf-disc and nnrf-oauth2; the SCP
                // acquires a delegated token before forwarding (TS 33.501 §13).
                if request.header.uri == "/oauth2/token" {
                    return SbiResponse::ok().with_body(
                        r#"{"access_token":"scp-test-token","token_type":"Bearer","expires_in":3600}"#.to_string(),
                        "application/json",
                    );
                }
                let search_result = serde_json::json!({
                    "validityPeriod": 3600,
                    "nfInstances": [{
                        "nfInstanceId": "udm-prefixed",
                        "nfType": "UDM",
                        "nfStatus": "REGISTERED",
                        "ipv4Addresses": ["127.0.0.1"],
                        "nfServices": [{
                            "serviceName": "nudm-uecm",
                            "apiPrefix": "/deploy",
                            "ipEndPoints": [{"ipv4Address": "127.0.0.1", "port": producer_port}]
                        }]
                    }]
                });
                SbiResponse::ok().with_body(search_result.to_string(), "application/json")
            })
            .await
            .expect("nrf start");
        let scp = start_scp(
            scp_listener,
            ScpProxyConfig {
                nrf_uri: Some(format!("http://127.0.0.1:{nrf_port}")),
                ..dev_config()
            },
        )
        .await;

        let request = SbiRequest::post("/nudm-uecm/v1/registrations")
            .with_header("3gpp-Sbi-Discovery-target-nf-type", "UDM")
            .with_header("3gpp-Sbi-Discovery-requester-nf-type", "AMF")
            .sent_by("amf-instance-7")
            .with_header("3gpp-Sbi-Discovery-service-names", "nudm-uecm");
        let response = fast_client(scp_port)
            .send_request(request)
            .await
            .expect("roundtrip");
        assert_eq!(response.status, 200);
        let echoed: serde_json::Value = response.json_body().unwrap();
        assert_eq!(echoed["uri"], "/deploy/nudm-uecm/v1/registrations");

        scp.stop().await.expect("scp stop");
        nrf_server.stop().await.expect("nrf stop");
        producer.stop().await.expect("producer stop");
    }

    /// #1298: an IPv6 producer behind the SCP. The forward target's URI and its
    /// client / circuit-breaker key bracket the address however it was spelled
    /// (RFC 3986 §3.2.2), and a Model C request with a bracketed IPv6
    /// `3gpp-Sbi-Target-apiRoot` reaches a producer listening on `[::1]`.
    #[tokio::test]
    async fn an_ipv6_producer_is_forwarded_to() {
        for host in ["fd00::9", "[fd00::9]"] {
            let t = ApiRoot {
                scheme: UriScheme::Http,
                host: host.into(),
                port: 8080,
                prefix: "/p".into(),
            };
            assert_eq!(t.to_uri(), "http://[fd00::9]:8080/p");
            assert_eq!(t.authority_key(), "http://[fd00::9]:8080");
        }

        let listener = std::net::TcpListener::bind("[::1]:0").expect("an IPv6 loopback");
        let producer_addr = listener.local_addr().unwrap();
        let producer = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(producer_addr),
            listener,
        );
        producer
            .start(|request: SbiRequest| async move {
                SbiResponse::ok().with_body(
                    serde_json::json!({ "uri": request.header.uri }).to_string(),
                    "application/json",
                )
            })
            .await
            .expect("producer start");
        let scp_listener = reserve_port();
        let scp_port = scp_listener.port();
        let scp = start_scp(scp_listener, dev_config()).await;
        let request = SbiRequest::post("/nudm-uecm/v1/registrations").with_header(
            "3gpp-Sbi-Target-apiRoot",
            format!("http://[::1]:{}", producer_addr.port()),
        );
        let response = fast_client(scp_port)
            .send_request(request)
            .await
            .expect("roundtrip");
        assert_eq!(response.status, 200);
        let echoed: serde_json::Value = response.json_body().unwrap();
        assert_eq!(echoed["uri"], "/nudm-uecm/v1/registrations");
        scp.stop().await.expect("scp stop");
        producer.stop().await.expect("producer stop");
    }

    /// scpd-12: a request that the SCP routes by a binding tells the consumer which
    /// producer served it.
    #[tokio::test]
    async fn a_bound_request_reports_the_producer_id() {
        let producer_listener = reserve_port();
        let producer_port = producer_listener.port();
        let nrf_listener = reserve_port();
        let nrf_port = nrf_listener.port();
        let scp_listener = reserve_port();
        let scp_port = scp_listener.port();
        let nrf_hits = Arc::new(AtomicU64::new(0));

        let producer = start_mock_producer(producer_listener).await;
        let nrf = start_mock_nrf(nrf_listener, producer_port, nrf_hits.clone()).await;
        let scp = start_scp(
            scp_listener,
            ScpProxyConfig {
                nrf_uri: Some(format!("http://127.0.0.1:{nrf_port}")),
                ..dev_config()
            },
        )
        .await;
        let client = fast_client(scp_port);

        // Model D to learn the producer's Binding (bl=nf-instance; nfinst=udm-instance-1).
        let model_d = SbiRequest::post("/nudm-uecm/v1/registrations")
            .with_header("3gpp-Sbi-Discovery-target-nf-type", "UDM")
            .with_header("3gpp-Sbi-Discovery-requester-nf-type", "AMF")
            .sent_by("amf-instance-7")
            .with_header("3gpp-Sbi-Discovery-service-names", "nudm-uecm");
        let resp = client.send_request(model_d).await.expect("model D");
        let binding = resp.http.binding().cloned().expect("binding");

        // Sticky request: the response carries the bound producer id in nfinst= form.
        let sticky = SbiRequest::get("/nudm-uecm/v1/registrations/1")
            .with_header("3gpp-Sbi-Routing-Binding", binding)
            .with_header("User-Agent", "AMF-7");
        let resp = client.send_request(sticky).await.expect("sticky");
        assert_eq!(resp.status, 200);
        assert_eq!(
            resp.http.producer_id().map(String::as_str),
            Some("nfinst=udm-instance-1; nfservinst=nudm-uecm-1")
        );

        scp.stop().await.expect("scp stop");
        nrf.stop().await.expect("nrf stop");
        producer.stop().await.expect("producer stop");
    }

    /// scpd-12: a Model D selection of a group-member producer carries
    /// `3gpp-Sbi-Target-Nf-Group-Id`; scpd-02: also a `nfinst=...; nfset=...`
    /// Producer-Id when the profile declares an NF set.
    #[tokio::test]
    async fn test_group_and_set_member_selection_reports_ids() {
        let producer_listener = reserve_port();
        let producer_port = producer_listener.port();
        let nrf_listener = reserve_port();
        let nrf_port = nrf_listener.port();
        let scp_listener = reserve_port();
        let scp_port = scp_listener.port();

        let producer = start_mock_producer(producer_listener).await;
        let nrf_server = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(nrf_listener.addr()),
            nrf_listener.into_listener(),
        );
        nrf_server
            .start(move |request: SbiRequest| async move {
                // A real NRF serves both nnrf-disc and nnrf-oauth2; the SCP
                // acquires a delegated token before forwarding (TS 33.501 §13).
                if request.header.uri == "/oauth2/token" {
                    return SbiResponse::ok().with_body(
                        r#"{"access_token":"scp-test-token","token_type":"Bearer","expires_in":3600}"#.to_string(),
                        "application/json",
                    );
                }
                let search_result = serde_json::json!({
                    "validityPeriod": 3600,
                    "nfInstances": [{
                        "nfInstanceId": "udm-grouped",
                        "nfType": "UDM",
                        "nfStatus": "REGISTERED",
                        "ipv4Addresses": ["127.0.0.1"],
                        "nfSetIdList": ["set1.udmset.5gc.mnc012.mcc345"],
                        "udmInfo": {"groupId": "udm-group-1"},
                        "nfServices": [{
                            "serviceName": "nudm-uecm",
                            "ipEndPoints": [{"ipv4Address": "127.0.0.1", "port": producer_port}]
                        }]
                    }]
                });
                SbiResponse::ok().with_body(search_result.to_string(), "application/json")
            })
            .await
            .expect("nrf start");
        let scp = start_scp(
            scp_listener,
            ScpProxyConfig {
                nrf_uri: Some(format!("http://127.0.0.1:{nrf_port}")),
                ..dev_config()
            },
        )
        .await;

        let request = SbiRequest::post("/nudm-uecm/v1/registrations")
            .with_header("3gpp-Sbi-Discovery-target-nf-type", "UDM")
            .with_header("3gpp-Sbi-Discovery-requester-nf-type", "AMF")
            .sent_by("amf-instance-7")
            .with_header("3gpp-Sbi-Discovery-service-names", "nudm-uecm");
        let response = fast_client(scp_port)
            .send_request(request)
            .await
            .expect("roundtrip");
        assert_eq!(response.status, 200);
        // scpd-02: Producer-Id carries both nfinst and nfset.
        assert_eq!(
            response.http.producer_id().map(String::as_str),
            Some("nfinst=udm-grouped; nfset=set1.udmset.5gc.mnc012.mcc345")
        );
        // scpd-12: group membership surfaced as Target-Nf-Group-Id.
        assert_eq!(
            response
                .http
                .get_header(custom_header::TARGET_NF_GROUP_ID)
                .map(String::as_str),
            Some("udm-group-1")
        );

        scp.stop().await.expect("scp stop");
        nrf_server.stop().await.expect("nrf stop");
        producer.stop().await.expect("producer stop");
    }

    /// scpd-02: a relayed producer error (no reselection) carries NO
    /// Producer-Id (status-gated to 2xx), but still gains the relay Via.
    #[tokio::test]
    async fn test_relayed_500_carries_no_producer_id() {
        let producer_listener = reserve_port();
        let producer_port = producer_listener.port();
        let nrf_listener = reserve_port();
        let nrf_port = nrf_listener.port();
        let scp_listener = reserve_port();
        let scp_port = scp_listener.port();
        let nrf_hits = Arc::new(AtomicU64::new(0));

        let producer = start_status_producer(producer_listener, 500).await;
        let nrf = start_mock_nrf(nrf_listener, producer_port, nrf_hits.clone()).await;
        let scp = start_scp(
            scp_listener,
            ScpProxyConfig {
                nrf_uri: Some(format!("http://127.0.0.1:{nrf_port}")),
                ..dev_config()
            },
        )
        .await;

        let request = SbiRequest::post("/nudm-uecm/v1/registrations")
            .with_header("3gpp-Sbi-Discovery-target-nf-type", "UDM")
            .with_header("3gpp-Sbi-Discovery-requester-nf-type", "AMF")
            .sent_by("amf-instance-7")
            .with_header("3gpp-Sbi-Discovery-service-names", "nudm-uecm");
        let response = fast_client(scp_port)
            .send_request(request)
            .await
            .expect("roundtrip");
        assert_eq!(response.status, 500);
        assert!(
            response.http.producer_id().is_none(),
            "no Producer-Id on a relayed error without reselection"
        );
        assert_eq!(
            response.http.get_header(VIA_HEADER).map(String::as_str),
            Some("2.0 SCP-scp.5gc.local")
        );

        scp.stop().await.expect("scp stop");
        nrf.stop().await.expect("nrf stop");
        producer.stop().await.expect("producer stop");
    }

    /// scpd-04 unit: Max-Forward-Hops parsing.
    #[test]
    fn test_parse_max_forward_hops_unit() {
        assert_eq!(
            parse_max_forward_hops("5; nodetype=scp"),
            Some((5, Some("scp".to_string())))
        );
        assert_eq!(parse_max_forward_hops("0"), Some((0, None)));
        assert_eq!(parse_max_forward_hops("notanumber"), None);
    }

    // ------------------------------------------------------------------
    // #3062 to #3065, #3080: bindings and reselection (TS 29.500 §6.12.1, §6.10.8.2)
    // ------------------------------------------------------------------

    const SET_S: &str = "set1.udmset.5gc.mnc001.mcc001";
    /// Port 1 on loopback refuses connections at once.
    const DEAD: u16 = 1;

    /// A UDM profile with one `nudm-uecm` service at `port`.
    fn udm(id: &str, port: u16, nf_set: Option<&str>) -> serde_json::Value {
        let mut profile = serde_json::json!({
            "nfInstanceId": id, "nfType": "UDM", "nfStatus": "REGISTERED",
            "ipv4Addresses": ["127.0.0.1"],
            "nfServices": [{
                "serviceInstanceId": "uecm", "serviceName": "nudm-uecm", "scheme": "http",
                "nfServiceStatus": "REGISTERED",
                "versions": [{"apiVersionInUri": "v1", "apiFullVersion": "1.0.0"}],
                "ipEndPoints": [{"ipv4Address": "127.0.0.1", "port": port}]
            }]
        });
        if let Some(set) = nf_set {
            profile["nfSetIdList"] = serde_json::json!([set]);
        }
        profile
    }

    /// An SCP between UDMs, with an NRF that knows them.
    struct Network {
        proxy: ScpProxy,
        nrf: nextgcore_sbi::server::SbiServer,
        producers: Vec<nextgcore_sbi::server::SbiServer>,
        /// Who got a request, in order, and the `3gpp-Sbi-Routing-Binding` in it.
        served: Arc<Mutex<Vec<(String, Option<String>)>>>,
        /// The queries that the NRF got.
        queries: Arc<Mutex<Vec<HashMap<String, String>>>>,
        ports: Vec<u16>,
    }

    impl Network {
        /// `names` are the UDMs that run. Each answers with the binding `binding`.
        /// `profiles` gives the registry, from their ports. The NRF finds an NF by its
        /// instance or its set ID and, like nrfd, by no NF service set ID.
        async fn start(
            names: &[&str],
            binding: Option<&'static str>,
            profiles: impl Fn(&[u16]) -> Vec<serde_json::Value>,
        ) -> Self {
            let served = Arc::new(Mutex::new(Vec::new()));
            let (mut producers, mut ports) = (Vec::new(), Vec::new());
            for name in names {
                let (listener, addr) = reserve_port().into_parts();
                let server = nextgcore_sbi::server::SbiServer::on_listener(
                    nextgcore_sbi::server::SbiServerConfig::new(addr),
                    listener,
                );
                let (name, served) = (name.to_string(), served.clone());
                server
                    .start(move |request: SbiRequest| {
                        served
                            .lock()
                            .unwrap()
                            .push((name.clone(), request.http.routing_binding().cloned()));
                        let mut response = SbiResponse::with_status(201);
                        if let Some(binding) = binding {
                            response.http.set_header(custom_header::BINDING, binding);
                        }
                        async move { response }
                    })
                    .await
                    .expect("producer start");
                producers.push(server);
                ports.push(addr.port());
            }

            let registry = profiles(&ports);
            let queries = Arc::new(Mutex::new(Vec::new()));
            let (listener, addr) = reserve_port().into_parts();
            let nrf = nextgcore_sbi::server::SbiServer::on_listener(
                nextgcore_sbi::server::SbiServerConfig::new(addr),
                listener,
            );
            let asked = queries.clone();
            nrf.start(move |request: SbiRequest| {
                let params = request.http.params.clone();
                let wanted = |param: &str, has: &dyn Fn(&str) -> bool| {
                    params.get(param).is_none_or(|value| has(value))
                };
                let found: Vec<_> = registry
                    .iter()
                    .filter(|p| {
                        wanted("target-nf-instance-id", &|id| p["nfInstanceId"] == id)
                            && wanted("target-nf-set-id", &|set| p["nfSetIdList"][0] == set)
                    })
                    .cloned()
                    .collect();
                let response = if request.header.uri == "/oauth2/token" {
                    serde_json::json!({"access_token": "t", "token_type": "Bearer", "expires_in": 60})
                } else {
                    asked.lock().unwrap().push(params.clone());
                    serde_json::json!({"validityPeriod": 60, "nfInstances": found})
                };
                async move {
                    SbiResponse::ok().with_body(response.to_string(), "application/json")
                }
            })
            .await
            .expect("nrf start");
            Self {
                proxy: proxy_with_nrf(format!("http://{addr}")),
                nrf,
                producers,
                served,
                queries,
                ports,
            }
        }

        /// Send a request with `headers`, on behalf of an AMF. The status, the cause,
        /// and the UDMs that got it.
        async fn send(&self, headers: &[(&str, &str)]) -> (u16, Option<String>, Vec<String>) {
            let (response, served) = self.exchange(headers).await;
            let cause = response
                .json_body::<ProblemDetails>()
                .ok()
                .and_then(|problem| problem.cause);
            (response.status, cause, served)
        }

        async fn exchange(&self, headers: &[(&str, &str)]) -> (SbiResponse, Vec<String>) {
            let before = self.served.lock().unwrap().len();
            let mut request =
                SbiRequest::get("/nudm-uecm/v1/registrations/1").with_header("User-Agent", "AMF-7");
            for (name, value) in headers {
                request.http.set_header(*name, *value);
            }
            let response = self.proxy.handle(request).await;
            let served = self.served.lock().unwrap()[before..]
                .iter()
                .map(|(name, _)| name.clone())
                .collect();
            (response, served)
        }

        async fn stop(self) {
            self.nrf.stop().await.expect("nrf stop");
            for producer in self.producers {
                producer.stop().await.expect("producer stop");
            }
        }
    }

    /// The discovery headers of an AMF that looks for a UDM.
    const DISCOVERY: [(&str, &str); 3] = [
        (discovery_header::TARGET_NF_TYPE, "UDM"),
        (discovery_header::REQUESTER_NF_TYPE, "AMF"),
        // Not under test here, and it keeps the SCP from asking for one.
        ("Authorization", "Bearer opaque"),
    ];

    /// #3599: this NRF ignores `data-set`, as one before that release does.
    #[tokio::test]
    async fn a_udr_without_the_data_of_the_request_is_not_chosen_3599() {
        let network = Network::start(&["subscriptions", "policies"], None, |ports| {
            let udr = |id: &str, port: u16, set: &str| {
                let mut udr = udm(id, port, None);
                udr["nfType"] = "UDR".into();
                udr["udrInfo"] = serde_json::json!({ "supportedDataSets": [set] });
                udr
            };
            vec![
                udr("subscriptions", ports[0], "SUBSCRIPTION"),
                udr("policies", ports[1], "POLICY"),
            ]
        })
        .await;
        let ask = |data_set: &'static str| {
            let mut headers = DISCOVERY.to_vec();
            headers[0].1 = "UDR";
            headers.push(("3gpp-Sbi-Discovery-data-set", data_set));
            headers
        };
        for (data_set, udr) in [("P_UE", "policies"), ("SUBSCRIPTION", "subscriptions")] {
            for _ in 0..4 {
                let (status, _, served) = network.send(&ask(data_set)).await;
                assert_eq!((status, served), (201, vec![udr.to_string()]));
            }
        }
        let (status, cause, served) = network.send(&ask("EXPOSURE")).await;
        assert_eq!(
            (status, cause.as_deref()),
            (400, Some("NF_DISCOVERY_FAILURE"))
        );
        assert_eq!(served, [""; 0]);
        let queries = network.queries.lock().unwrap().clone();
        let named: Vec<_> = queries.iter().map(|q| q["data-set"].as_str()).collect();
        assert_eq!(named, ["P_UE", "SUBSCRIPTION", "EXPOSURE"]);
        network.stop().await;
    }

    /// #3063: an SCP that never saw the binding finds the producer it names, by the
    /// value of the Binding as well as by the Routing Binding made from it.
    #[tokio::test]
    async fn a_new_scp_routes_by_a_binding_3063() {
        let network = Network::start(&["a", "b"], None, |ports| {
            vec![udm("a", ports[0], None), udm("b", ports[1], None)]
        })
        .await;
        for binding in [
            "bl=nf-instance; nfinst=b",
            "BL=nf-instance;NFINST=b",
            "bl=nf-instance; nfinst=b; recoverytime= \"Tue, 04 Feb 2020 08:49:37 GMT\"",
        ] {
            let bound = (custom_header::ROUTING_BINDING, binding);
            for _ in 0..3 {
                let (status, _, served) = network.send(&[bound]).await;
                assert_eq!((status, served), (201, vec!["b".to_string()]), "{binding}");
            }
        }
        // One query, made for the consumer. The other answers came from the cache.
        let queries = network.queries.lock().unwrap().clone();
        assert_eq!(queries.len(), 1);
        for (name, value) in [
            ("target-nf-type", "UDM"),
            ("requester-nf-type", "AMF"),
            ("service-names", "nudm-uecm"),
            ("target-nf-instance-id", "b"),
        ] {
            assert_eq!(queries[0].get(name).map(String::as_str), Some(value));
        }
        network.stop().await;
    }

    /// #3063, #3065: the bound instance is down, so another member of its set serves,
    /// and the consumer is told which.
    #[tokio::test]
    async fn another_member_of_the_set_takes_over_and_is_named_3065() {
        let network = Network::start(&["other", "b"], None, |ports| {
            vec![
                udm("a", DEAD, Some(SET_S)),
                udm("other", ports[0], None),
                udm("b", ports[1], Some(SET_S)),
            ]
        })
        .await;
        for level in ["nf-instance", "nf-set"] {
            let binding = format!("bl={level}; nfinst=a; nfset={SET_S}");
            let (response, served) = network
                .exchange(&[(custom_header::ROUTING_BINDING, &binding)])
                .await;
            assert_eq!((response.status, served), (201, vec!["b".to_string()]));
            assert_eq!(
                response.http.producer_id().cloned(),
                Some(format!("nfinst=b; nfservinst=uecm; nfset={SET_S}")),
                "{level}"
            );
            assert_eq!(
                response.http.target_apiroot().cloned(),
                Some(format!("http://127.0.0.1:{}", network.ports[1]))
            );
        }
        network.stop().await;
    }

    /// #3063: of an NF service set, a member serves, and then one of the equivalent set
    /// of another NF instance before the others of the NF set.
    #[tokio::test]
    async fn an_equivalent_service_set_goes_before_the_rest_of_the_nf_set_3063() {
        let service_set =
            |set: &str, nf: &str| format!("{set}.snnudm-uecm.nfi{nf}.5gc.mnc001.mcc001");
        let with_set = |mut profile: serde_json::Value, set: String| {
            profile["nfServices"][0]["nfServiceSetIdList"] = serde_json::json!([set]);
            profile
        };
        let network = Network::start(&["b", "c", "d"], None, |ports| {
            vec![
                with_set(udm("a", DEAD, Some(SET_S)), service_set("setx", "a")),
                with_set(udm("b", ports[0], Some(SET_S)), service_set("sety", "b")),
                with_set(udm("c", ports[1], Some(SET_S)), service_set("setx", "c")),
                with_set(udm("d", ports[2], Some(SET_S)), service_set("sety", "d")),
            ]
        })
        .await;
        // The NRF knows no service sets, and the SCP does not take its word for it.
        let direct = format!(
            "bl=nfservice-set; nfserviceset={}",
            service_set("sety", "b")
        );
        let equivalent = format!(
            "bl=nfservice-set; nfserviceset={}; nfset={SET_S}",
            service_set("setx", "a")
        );
        for _ in 0..5 {
            for (binding, name) in [(&direct, "b"), (&equivalent, "c")] {
                let (_, _, served) = network
                    .send(&[(custom_header::ROUTING_BINDING, binding)])
                    .await;
                assert_eq!(served, [name], "{binding}");
            }
        }
        let unknown = "bl=nfservice-set; nfserviceset=setz";
        let (status, _, served) = network
            .send(&[(custom_header::ROUTING_BINDING, unknown)])
            .await;
        assert_eq!((status, served.len()), (400, 0));
        network.stop().await;
    }

    /// #3063: no producer without the context gets a bound request, also when the
    /// discovery headers would find one.
    #[tokio::test]
    async fn a_bound_request_goes_to_no_other_producer_3063() {
        let network = Network::start(&["a"], None, |ports| {
            vec![udm("a", ports[0], None), udm("gone", DEAD, None)]
        })
        .await;
        for (nf, status, cause) in [
            ("unknown", 400, "NF_DISCOVERY_FAILURE"),
            ("gone", 504, "TARGET_NF_NOT_REACHABLE"),
        ] {
            let binding = format!("bl=nf-instance; nfinst={nf}");
            let mut headers = DISCOVERY.to_vec();
            headers.push((custom_header::ROUTING_BINDING, &binding));
            let expected = (status, Some(cause.to_string()), Vec::new());
            assert_eq!(network.send(&headers).await, expected, "{nf}");
        }
        network.stop().await;
    }

    /// #3063: a usual binding gets a query for each of its entities. A long list, and an
    /// NF in many sets, get no more than the limit.
    #[tokio::test]
    async fn the_nrf_queries_of_one_request_are_bounded_3063() {
        let network = Network::start(&["last"], None, |ports| {
            let mut in_many_sets = udm("many", DEAD, None);
            in_many_sets["nfSetIdList"] = (0..300)
                .map(|i| format!("many{i}"))
                .collect::<Vec<_>>()
                .into();
            vec![udm("last", ports[0], Some(SET_S)), in_many_sets]
        })
        .await;
        let asked = || network.queries.lock().unwrap().len();

        // Only the last of six entities is known.
        let all = format!(
            "bl=nfservice-instance; nfservinst=x; nfinst=i1; nfserviceset=s1; backupnf=i2; \
             backupamfinst=i3; nfset={SET_S}"
        );
        let bound = [(custom_header::ROUTING_BINDING, all.as_str())];
        let (status, _, served) = network.send(&bound).await;
        assert_eq!((status, served), (201, vec!["last".to_string()]));
        let usual = asked();
        assert!((5..=6).contains(&usual), "{usual}");

        let long = (0..300)
            .map(|i| format!("bl=nf-set; nfset=made-up{i}"))
            .collect::<Vec<_>>()
            .join(", ");
        let (status, cause, _) = network
            .send(&[(custom_header::ROUTING_BINDING, &long)])
            .await;
        assert_eq!(
            (status, cause.as_deref()),
            (400, Some("NF_DISCOVERY_FAILURE"))
        );
        assert_eq!(asked(), usual + MAX_QUERIES);

        let mut headers = DISCOVERY.to_vec();
        headers.push(("3gpp-Sbi-Discovery-target-nf-instance-id", "many"));
        assert_eq!(network.send(&headers).await.0, 504);
        assert_eq!(asked(), usual + 2 * MAX_QUERIES);
        network.stop().await;
    }

    /// #3063: without an NRF the SCP cannot tell who has the context.
    #[tokio::test]
    async fn a_binding_needs_an_nrf_3063() {
        for (nrf_uri, status, cause) in [
            (None, 503, "NRF_NOT_AVAILABLE"),
            (Some("http://127.0.0.1:1"), 504, "NRF_NOT_REACHABLE"),
        ] {
            let proxy = ScpProxy::new(ScpProxyConfig {
                nrf_uri: nrf_uri.map(str::to_string),
                ..dev_config()
            });
            let request = SbiRequest::get("/nudm-uecm/v1/registrations/1").with_header(
                custom_header::ROUTING_BINDING,
                "bl=nf-set; nfset=a; nfinst=b",
            );
            let response = proxy.handle(request).await;
            let problem: ProblemDetails = response.json_body().unwrap();
            assert_eq!(
                (response.status, problem.cause.as_deref()),
                (status, Some(cause))
            );
        }
    }

    /// #3064: a producer outside of a set does not get the requests for the set by
    /// answering with a binding to it.
    #[tokio::test]
    async fn a_producer_cannot_claim_a_set_3064() {
        let claim = "bl=nf-set; nfset=set1.udmset.5gc.mnc001.mcc001";
        let network = Network::start(&["outside", "member"], Some(claim), |ports| {
            vec![
                udm("outside", ports[0], None),
                udm("member", ports[1], Some(SET_S)),
            ]
        })
        .await;
        let outside = format!("http://127.0.0.1:{}", network.ports[0]);
        for _ in 0..3 {
            let (_, _, served) = network
                .send(&[(custom_header::TARGET_APIROOT, &outside)])
                .await;
            assert_eq!(served, ["outside"]);
            let (_, _, served) = network
                .send(&[(custom_header::ROUTING_BINDING, claim)])
                .await;
            assert_eq!(served, ["member"]);
        }
        network.stop().await;
    }

    /// #3062: the target is down. Another producer is found by the binding, else by the
    /// discovery headers, else by the set of the instance that they name. The consumer
    /// is told where it is.
    #[tokio::test]
    async fn an_unreachable_target_is_replaced_3062() {
        let network = Network::start(&["other", "b"], None, |ports| {
            vec![
                udm("a", DEAD, Some(SET_S)),
                udm("b", ports[1], Some(SET_S)),
                {
                    let mut last = udm("other", ports[0], None);
                    last["priority"] = 65_535.into();
                    last
                },
            ]
        })
        .await;
        let dead = format!("http://127.0.0.1:{DEAD}");
        let binding = format!("bl=nf-instance; nfinst=a; nfset={SET_S}");
        let instance = format!("{}target-nf-instance-id", discovery_header::PREFIX);
        let by_instance = [&DISCOVERY[..], &[(instance.as_str(), "a")]].concat();
        for (name, headers) in [
            (
                "binding",
                vec![(custom_header::ROUTING_BINDING, binding.as_str())],
            ),
            ("discovery", DISCOVERY.to_vec()),
            ("instance", by_instance.clone()),
        ] {
            let mut headers = headers;
            headers.push((custom_header::TARGET_APIROOT, &dead));
            let (response, served) = network.exchange(&headers).await;
            assert_eq!(
                (response.status, served),
                (201, vec!["b".to_string()]),
                "{name}"
            );
            assert_eq!(
                response.http.target_apiroot().cloned(),
                Some(format!("http://127.0.0.1:{}", network.ports[1])),
                "{name}"
            );
            assert!(
                response.http.producer_id().unwrap().contains("nfinst=b;"),
                "{name}"
            );
        }
        // The set of the named instance also serves the first request of Model D.
        let (_, _, served) = network.send(&by_instance).await;
        assert_eq!(served, ["b"]);

        // Neither a binding nor discovery headers: nobody else is asked.
        let queries = network.queries.lock().unwrap().len();
        let (status, cause, served) = network
            .send(&[(custom_header::TARGET_APIROOT, &dead)])
            .await;
        assert_eq!(status, 504);
        assert_eq!(cause.as_deref(), Some("TARGET_NF_NOT_REACHABLE"));
        assert!(served.is_empty());
        assert_eq!(network.queries.lock().unwrap().len(), queries);
        network.stop().await;
    }

    /// #3062: a target that is reachable is used, whatever else the request says, and
    /// its answer is final.
    #[tokio::test]
    async fn a_reachable_target_is_not_replaced_3062() {
        let network = Network::start(&["a", "b"], None, |ports| {
            vec![udm("a", ports[0], None), udm("b", ports[1], None)]
        })
        .await;
        let target = format!("http://127.0.0.1:{}", network.ports[0]);
        let (response, served) = network
            .exchange(&[
                (custom_header::TARGET_APIROOT, &target),
                (custom_header::ROUTING_BINDING, "bl=nf-instance; nfinst=b"),
            ])
            .await;
        assert_eq!((response.status, served), (201, vec!["a".to_string()]));
        // Model C: the consumer knows where its request went.
        assert_eq!(response.http.producer_id(), None);
        assert!(network.queries.lock().unwrap().is_empty());
        network.stop().await;
    }

    /// #3062: a request that the target may have got is not sent to another one.
    #[tokio::test]
    async fn a_request_that_may_have_arrived_is_not_repeated_3062() {
        let network = Network::start(&["b"], None, |ports| {
            vec![udm("a", DEAD, Some(SET_S)), udm("b", ports[0], Some(SET_S))]
        })
        .await;
        let hits = Arc::new(AtomicU64::new(0));
        let listener = reserve_port();
        let slow = format!("http://127.0.0.1:{}", listener.port());
        let wait = Duration::from_secs(3);
        let server = start_counting_status_producer(listener, 200, &[], wait, hits.clone()).await;
        let binding = format!("bl=nf-set; nfset={SET_S}");
        let (status, _, served) = network
            .send(&[
                (custom_header::TARGET_APIROOT, &slow),
                (custom_header::ROUTING_BINDING, &binding),
            ])
            .await;
        assert_eq!((status, served.len()), (504, 0));
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        server.stop().await.expect("producer stop");
        network.stop().await;
    }

    /// #3062: the target counts as one of `max_producer_attempts`, and a circuit that
    /// is open is no attempt on the wire.
    #[tokio::test]
    async fn the_attempts_are_bounded_with_a_target_3062() {
        let mut network = Network::start(&["b"], None, |ports| {
            vec![udm("a", 2, Some(SET_S)), udm("b", ports[0], None)]
        })
        .await;
        let dead = format!("http://127.0.0.1:{DEAD}");
        let binding = format!("bl=nf-set; nfset={SET_S}; nfinst=b");
        let headers = [
            (custom_header::TARGET_APIROOT, dead.as_str()),
            (custom_header::ROUTING_BINDING, binding.as_str()),
        ];
        // The target, the set member at port 2, then the instance.
        network.proxy.config.max_producer_attempts = 2;
        assert_eq!(network.send(&headers).await.0, 504);
        network.proxy.config.max_producer_attempts = 3;
        assert_eq!(network.send(&headers).await.2, ["b"]);

        // Every circuit is open: 503.
        for port in [DEAD, 2, network.ports[0]] {
            let breaker = network
                .proxy
                .circuit_breaker_for(&format!("http://127.0.0.1:{port}"));
            let mut breaker = breaker.lock().unwrap();
            for _ in 0..5 {
                breaker.record(Admission::Normal, false);
            }
        }
        let (status, _, served) = network.send(&headers).await;
        assert_eq!((status, served.len()), (503, 0));
        network.stop().await;
    }

    /// #3062: a notification goes to its callback URI or nowhere.
    #[tokio::test]
    async fn a_notification_is_not_sent_to_another_nf_3062() {
        let network =
            Network::start(&["b"], None, |ports| vec![udm("b", ports[0], Some(SET_S))]).await;
        let binding = format!("bl=nf-set; nfset={SET_S}");
        let (status, _, served) = network
            .send(&[
                (custom_header::CALLBACK, "Nudm_Notify"),
                (custom_header::TARGET_APIROOT, "http://127.0.0.1:1"),
                (custom_header::ROUTING_BINDING, &binding),
            ])
            .await;
        assert_eq!((status, served.len()), (504, 0));
        network.stop().await;
    }

    /// #3080: the target NF gets no Routing Binding, neither the consumer's nor one
    /// from an earlier answer to another consumer.
    #[tokio::test]
    async fn the_producer_gets_no_routing_binding_3080() {
        let network = Network::start(&["a"], Some("bl=nf-instance; nfinst=a"), |ports| {
            vec![udm("a", ports[0], None)]
        })
        .await;
        let target = format!("http://127.0.0.1:{}", network.ports[0]);
        for headers in [
            vec![(custom_header::TARGET_APIROOT, target.as_str())],
            vec![(custom_header::TARGET_APIROOT, target.as_str())],
            vec![(custom_header::ROUTING_BINDING, "bl=nf-instance; nfinst=a")],
            DISCOVERY.to_vec(),
        ] {
            assert_eq!(network.send(&headers).await.0, 201);
        }
        let served = network.served.lock().unwrap().clone();
        assert_eq!(served, vec![("a".to_string(), None); 4]);
        network.stop().await;
    }

    /// #3065: `3gpp-Sbi-Producer-Id` has every identifier of the profile, in the order
    /// of the ABNF.
    #[test]
    fn the_producer_id_is_made_from_the_profile_3065() {
        let mut producer = DiscoveredProducer {
            target: ApiRoot::parse("http://udm:7777").unwrap(),
            nf_instance_id: "uuid-1".to_string(),
            service_instance_id: None,
            nf_set_ids: Vec::new(),
            service_set_id: None,
            nf_group_id: None,
            plmns: Vec::new(),
            callback_path: None,
        };
        assert_eq!(producer.producer_id().as_deref(), Some("nfinst=uuid-1"));
        producer.nf_set_ids = vec!["setX".to_string(), "setY".to_string()];
        assert_eq!(
            producer.producer_id().as_deref(),
            Some("nfinst=uuid-1; nfset=setX")
        );
        producer.service_instance_id = Some("sdm-1".to_string());
        producer.service_set_id = Some("setS".to_string());
        assert_eq!(
            producer.producer_id().as_deref(),
            Some("nfinst=uuid-1; nfservinst=sdm-1; nfset=setX; nfserviceset=setS")
        );
        producer.nf_instance_id.clear();
        assert_eq!(producer.producer_id(), None);
    }

    /// scpd-06 unit: discovery-header → nnrf-disc param mapping.
    #[test]
    fn test_discovery_factor_unit() {
        for (header, factor) in [
            ("3gpp-Sbi-Discovery-guami", Some("guami")),
            (
                "3GPP-SBI-DISCOVERY-Target-Plmn-List",
                Some("target-plmn-list"),
            ),
            ("3gpp-sbi-discovery-target-nf-type", Some("target-nf-type")),
            ("3gpp-Sbi-Discovery-", None),
            ("3gpp-Sbi-Discovery", None),
            ("content-type", None),
        ] {
            assert_eq!(discovery_factor(header).as_deref(), factor, "{header}");
        }
    }

    /// #3061: two consumers that differ only in who they are, or in any other
    /// factor, never share an answer of the NRF.
    #[tokio::test]
    async fn a_cached_discovery_result_serves_only_the_same_query_3061() {
        let nrf_listener = reserve_port();
        let nrf_port = nrf_listener.port();
        let (listener, addr) = nrf_listener.into_parts();
        let queries = Arc::new(Mutex::new(Vec::new()));
        let nrf = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(addr),
            listener,
        );
        let seen = queries.clone();
        nrf.start(move |request: SbiRequest| {
            // The NRF answers with an instance named after the query.
            let mut params: Vec<_> = request.http.params.clone().into_iter().collect();
            params.sort();
            let name = format!("{params:?}");
            seen.lock().unwrap().push(name.clone());
            async move {
                SbiResponse::ok().with_body(
                    serde_json::json!({"validityPeriod": 3600, "nfInstances": [{
                        "nfInstanceId": name, "nfType": "UDM", "nfStatus": "REGISTERED",
                        "ipv4Addresses": ["127.0.0.1"]
                    }]})
                    .to_string(),
                    "application/json",
                )
            }
        })
        .await
        .expect("nrf start");
        let proxy = proxy_with_nrf(format!("http://127.0.0.1:{nrf_port}"));

        let variants: &[&[(&str, &str)]] = &[
            &[],
            &[("requester-nf-type", "SMF")],
            &[("requester-nf-instance-id", "amf-1")],
            &[("requester-nf-instance-id", "amf-2")],
            &[("requester-plmn-list", r#"[{"mcc":"001","mnc":"01"}]"#)],
            &[("target-nf-set-id", "set1.udmset.5gc.mnc001.mcc001")],
            &[("supi", "imsi-001010000000001")],
            &[("supi", "imsi-001010000000002")],
            &[(
                "tai",
                r#"{"plmnId":{"mcc":"001","mnc":"01"},"tac":"000001"}"#,
            )],
            &[(
                "tai",
                r#"{"plmnId":{"mcc":"001","mnc":"01"},"tac":"000002"}"#,
            )],
        ];
        for round in 0..2 {
            for variant in variants {
                let mut request = SbiRequest::get("/nudm-sdm/v2/x")
                    .with_header(discovery_header::TARGET_NF_TYPE, "UDM")
                    .with_header(discovery_header::REQUESTER_NF_TYPE, "AMF");
                for (factor, value) in *variant {
                    request.http.set_header(
                        format!("{}{factor}", discovery_header::PREFIX),
                        value.to_string(),
                    );
                }
                let query = ProducerQuery {
                    factors: discovery_factors(&request.http),
                    members: Members::default(),
                    subscription: None,
                };
                let producers = match proxy.discover(&request, &query, proxy.nrfs.own()).await {
                    Ok(producers) => producers,
                    Err(response) => panic!("status {}", response.status),
                };
                for (factor, value) in *variant {
                    assert!(
                        producers[0]
                            .nf_instance_id
                            .contains(&format!("{:?}", (factor, value))),
                        "round {round}: {factor} got the answer to another query: {}",
                        producers[0].nf_instance_id
                    );
                }
            }
            // The second round is served from the cache, each query its own.
            assert_eq!(queries.lock().unwrap().len(), variants.len());
        }
        nrf.stop().await.expect("nrf stop");
    }

    // ------------------------------------------------------------------
    // scpd-#102: tokenised Via, bounded caches, per-endpoint circuit breaker
    // ------------------------------------------------------------------

    /// scpd-#102: loop detection is over discrete `Via` tokens, not a substring
    /// of the concatenated value. A peer token that is a strict superstring of
    /// this SCP's identity must NOT be treated as a loop; an exact self-token
    /// must be.
    #[test]
    fn test_via_loop_detection_is_tokenised() {
        // Default identity is SCP-scp.5gc.local.
        let proxy = ScpProxy::new(dev_config());

        // Exact self-token -> loop.
        assert!(proxy.via_lists_self("2.0 SCP-scp.5gc.local"));
        // Case-insensitive exact match -> loop.
        assert!(proxy.via_lists_self("2.0 scp-SCP.5GC.LOCAL"));
        // Strict superstring peer token -> NOT a loop (the substring-match bug).
        assert!(!proxy.via_lists_self("2.0 SCP-scp.5gc.local2"));
        // An exact self-token among several Via elements -> loop.
        assert!(proxy.via_lists_self("2.0 SCP-other.example, 2.0 SCP-scp.5gc.local"));
        // A trailing RFC 9110 comment is ignored around the token.
        assert!(proxy.via_lists_self("2.0 SCP-scp.5gc.local (nextgcore)"));
        // No self-token anywhere -> not a loop.
        assert!(!proxy.via_lists_self("2.0 SCP-a.example, 2.0 SCP-b.example"));
    }

    /// scpd-#102 end-to-end: a `Via` peer token that is a strict superstring of
    /// this SCP's identity is NOT rejected as a loop (it proceeds to forward),
    /// whereas the exact self-token IS rejected `MSG_LOOP_DETECTED`.
    #[tokio::test]
    async fn test_ingress_via_superstring_is_not_a_loop() {
        let proxy = ScpProxy::new(ScpProxyConfig {
            connect_timeout: Duration::from_millis(300),
            request_timeout: Duration::from_millis(300),
            ..dev_config()
        });

        // Superstring peer identity: not a loop, so it forwards and fails to
        // reach the (refused) port 1 -> 504, NOT 400 MSG_LOOP_DETECTED.
        let mut req = SbiRequest::get("/nudm-sdm/v1/x");
        req.http.set_header("Via", "2.0 SCP-scp.5gc.local2");
        req.http.set_target_apiroot("http://127.0.0.1:1");
        let response = proxy.handle(req).await;
        assert_ne!(
            response.status, 400,
            "a superstring peer Via token must not be treated as a loop"
        );

        // Exact self-token IS a loop.
        let mut looped = SbiRequest::get("/nudm-sdm/v1/x");
        looped.http.set_header("Via", "2.0 SCP-scp.5gc.local");
        looped.http.set_target_apiroot("http://127.0.0.1:1");
        let response = proxy.handle(looped).await;
        assert_eq!(response.status, 400);
        let problem: ProblemDetails = response.json_body().unwrap();
        assert_eq!(problem.cause.as_deref(), Some("MSG_LOOP_DETECTED"));
    }

    /// scpd-#102: purge_expired_caches (called periodically from the main loop)
    /// reclaims expired entries so the bounded caches shrink between inserts.
    #[test]
    fn test_purge_expired_caches_shrinks() {
        // cache_ttl of zero => every entry is immediately expired.
        let proxy = ScpProxy::new(ScpProxyConfig {
            cache_ttl: Duration::ZERO,
            ..dev_config()
        });
        proxy.circuit_breaker_for("http://smf1:7778");
        assert_eq!(proxy.circuit_breakers.len(), 1, "present until purged");
        proxy.purge_expired_caches();
        assert_eq!(proxy.circuit_breakers.len(), 0, "purge reclaims it");
    }

    /// scpd-#102: the proxy caches are bounded: inserting past the ceiling evicts the
    /// oldest entry rather than growing without limit.
    #[test]
    fn the_proxy_caches_are_bounded_102() {
        let proxy = ScpProxy::new(ScpProxyConfig {
            max_cache_entries: 2,
            ..dev_config()
        });
        for port in 1..=3 {
            proxy.circuit_breaker_for(&format!("http://smf:{port}"));
        }
        assert_eq!(proxy.circuit_breakers.len(), 2);
    }

    /// A producer that answers with `status` and these headers, and counts the
    /// requests that reach it.
    async fn start_counting_status_producer(
        reservation: nextgcore_sbi::test_support::BoundListener,
        status: u16,
        headers: &'static [(&'static str, &'static str)],
        delay: Duration,
        hits: Arc<AtomicU64>,
    ) -> nextgcore_sbi::server::SbiServer {
        let (listener, addr) = reservation.into_parts();
        let server = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(addr),
            listener,
        );
        server
            .start(move |_request: SbiRequest| {
                let hits = hits.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(delay).await;
                    let mut response = SbiResponse::with_status(status);
                    for (name, value) in headers {
                        response.http.set_header(*name, *value);
                    }
                    response
                }
            })
            .await
            .expect("producer start");
        server
    }

    /// How many of ten requests reach a producer that answers each with `status`,
    /// behind a breaker that opens at five.
    async fn reached_of_ten(status: u16, headers: &'static [(&'static str, &'static str)]) -> u64 {
        let listener = reserve_port();
        let target = format!("http://127.0.0.1:{}", listener.port());
        let hits = Arc::new(AtomicU64::new(0));
        let producer =
            start_counting_status_producer(listener, status, headers, Duration::ZERO, hits.clone())
                .await;
        let proxy = ScpProxy::new(dev_config());
        for _ in 0..10 {
            let request = SbiRequest::get("/nudm-sdm/v2/x")
                .with_header(custom_header::TARGET_APIROOT, target.clone());
            proxy.handle(request).await;
        }
        producer.stop().await.expect("producer stop");
        hits.load(Ordering::SeqCst)
    }

    /// #3076: an error that belongs to one request does not block the producer for
    /// the others. An overload answer does.
    #[tokio::test]
    async fn only_an_overloaded_producer_is_blocked_3076() {
        for status in [429, 500, 501, 504] {
            assert_eq!(reached_of_ten(status, &[]).await, 10, "{status}");
        }
        assert_eq!(reached_of_ten(503, &[]).await, 5);
        assert_eq!(reached_of_ten(429, &[("Retry-After", "3")]).await, 5);
    }

    /// #2931: of two UDMs one is gone, and the other answers that the UDR fails it, which is so
    /// for some subscribers only. The circuit of each is its own, and that of the second stays
    /// closed: every request gets there.
    #[tokio::test]
    async fn a_udm_without_its_udr_is_not_blocked_2931() {
        let gone_port = nextgcore_sbi::test_support::refused_port();
        let hits = Arc::new(AtomicU64::new(0));
        let sink = hits.clone();
        let (udm, addr) =
            nextgcore_sbi::test_support::sbi_server_on_free_port(move |_: SbiRequest| {
                sink.fetch_add(1, Ordering::SeqCst);
                async { nextgcore_sbi::server::send_service_unavailable("UDR unavailable") }
            })
            .await;
        let nrf_listener = reserve_port();
        let nrf_uri = format!("http://127.0.0.1:{}", nrf_listener.port());
        let ports = [gone_port, addr.port()];
        let nrf = start_nrf_serving(nrf_listener, uecm_instances(&ports)).await;
        let proxy = ScpProxy::new(ScpProxyConfig {
            nrf_uri: Some(nrf_uri),
            ..dev_config()
        });
        for sent in 1..=20 {
            let answer = proxy.handle(model_d_uecm_request()).await;
            assert_eq!(answer.status, 503);
            let of_the_scp = answer.http.get_header(SERVER_HEADER);
            assert_eq!(of_the_scp, None, "request {sent}");
            assert_eq!(hits.load(Ordering::SeqCst), sent);
        }
        let state = |port: u16| {
            let breaker = proxy.circuit_breaker_for(&format!("http://127.0.0.1:{port}"));
            let breaker = breaker.lock().unwrap();
            (breaker.state, breaker.failure_count)
        };
        use crate::circuit_breaker::CircuitState;
        assert_eq!(state(addr.port()), (CircuitState::Closed, 0));
        assert_ne!(state(gone_port).1, 0);
        nrf.stop().await.expect("nrf stop");
        udm.stop().await.expect("udm stop");
    }

    /// #3076: failed connections open the circuit: the SCP no longer dials.
    #[tokio::test]
    async fn failed_connections_open_the_circuit_3076() {
        let port = nextgcore_sbi::test_support::refused_port();
        let proxy = ScpProxy::new(dev_config());
        for attempt in 1..=6 {
            let request = SbiRequest::get("/nudm-sdm/v2/x").with_header(
                custom_header::TARGET_APIROOT,
                format!("http://127.0.0.1:{port}"),
            );
            let status = proxy.handle(request).await.status;
            assert_eq!(status, if attempt <= 5 { 504 } else { 503 }, "{attempt}");
        }
    }

    /// #3076: when the open time ends, one of ten parallel requests is sent.
    #[tokio::test]
    async fn one_of_ten_parallel_requests_is_the_probe_3076() {
        let listener = reserve_port();
        let target = format!("http://127.0.0.1:{}", listener.port());
        let hits = Arc::new(AtomicU64::new(0));
        let slow = Duration::from_millis(300);
        let producer = start_counting_status_producer(listener, 200, &[], slow, hits.clone()).await;
        let proxy = Arc::new(ScpProxy::new(dev_config()));
        let breaker = proxy.circuit_breaker_for(&target);
        {
            let mut breaker = breaker.lock().unwrap();
            for _ in 0..5 {
                breaker.record(Admission::Normal, false);
            }
            breaker.expire_open_window();
        }
        let mut requests = tokio::task::JoinSet::new();
        for _ in 0..10 {
            let (proxy, target) = (proxy.clone(), target.clone());
            requests.spawn(async move {
                let request = SbiRequest::get("/nudm-sdm/v2/x")
                    .with_header(custom_header::TARGET_APIROOT, target);
                proxy.handle(request).await.status
            });
        }
        let mut statuses = requests.join_all().await;
        statuses.sort_unstable();
        assert_eq!(statuses, [vec![200], vec![503; 9]].concat());
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        producer.stop().await.expect("producer stop");
    }

    /// #3076: a consumer that goes away during its probe does not block the
    /// producer: the next request is the probe.
    #[tokio::test]
    async fn an_abandoned_probe_does_not_block_the_producer_3076() {
        let proxy = ScpProxy::new(dev_config());
        let breaker = proxy.circuit_breaker_for("http://udm:80");
        {
            let mut breaker = breaker.lock().unwrap();
            for _ in 0..5 {
                breaker.record(Admission::Normal, false);
            }
            breaker.expire_open_window();
        }
        let probe = proxy.circuit_permit("http://udm:80").expect("the probe");
        assert!(proxy.circuit_permit("http://udm:80").is_none());
        drop(probe);
        assert!(proxy.circuit_permit("http://udm:80").is_some());
    }

    /// scpd-#102: repeated overload answers trip the per-endpoint circuit breaker;
    /// once Open the SCP sheds load with a 503 without contacting the producer,
    /// and after the open timeout admits a single half-open probe.
    ///
    /// #1392: no wall-clock window. The open timeout is an hour, so the shed
    /// request cannot arrive after it however loaded the host is, and the test
    /// ends the window itself (`expire_open_window`) instead of sleeping past a
    /// 200 ms timeout that a slow third request could also outlive.
    #[tokio::test]
    async fn test_circuit_breaker_opens_sheds_load_then_probes() {
        let producer_listener = reserve_port();
        let producer_port = producer_listener.port();
        let scp_listener = reserve_port();
        let scp_port = scp_listener.port();
        let hits = Arc::new(AtomicU64::new(0));

        let producer = start_counting_status_producer(
            producer_listener,
            503,
            &[("Retry-After", "1")],
            Duration::ZERO,
            hits.clone(),
        )
        .await;
        let (scp, proxy) = start_scp_with_proxy(
            scp_listener,
            ScpProxyConfig {
                circuit_failure_threshold: 2,
                circuit_open_timeout: Duration::from_secs(3600),
                ..dev_config()
            },
        )
        .await;
        use crate::circuit_breaker::CircuitState;
        let key = ApiRoot::parse(&format!("http://127.0.0.1:{producer_port}"))
            .expect("producer apiRoot")
            .authority_key();
        let breaker = || proxy.circuit_breaker_for(&key);
        let breaker_state = || breaker().lock().unwrap_or_else(|p| p.into_inner()).state;

        // The consumer sends every request: what is held back here is the SCP's doing.
        let client = fast_client(scp_port).without_overload_shedding();
        let make = || {
            SbiRequest::post("/nudm-uecm/v1/registrations").with_header(
                "3gpp-Sbi-Target-apiRoot",
                format!("http://127.0.0.1:{producer_port}"),
            )
        };

        // Two forwards reach the producer and trip the breaker.
        assert_eq!(client.send_request(make()).await.unwrap().status, 503);
        assert_eq!(client.send_request(make()).await.unwrap().status, 503);
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        assert_eq!(breaker_state(), CircuitState::Open);

        // Circuit now Open: the next request is shed with 503, producer untouched.
        let shed = client.send_request(make()).await.unwrap();
        assert_eq!(shed.status, 503);
        let problem: ProblemDetails = shed.json_body().unwrap();
        assert_eq!(problem.cause.as_deref(), Some("TARGET_NF_NOT_REACHABLE"));
        assert_eq!(
            hits.load(Ordering::SeqCst),
            2,
            "an open circuit must not contact the producer"
        );
        // SCP-originated 503 carries the SCP's Server identity.
        assert_eq!(
            shed.http.get_header(SERVER_HEADER).map(String::as_str),
            Some("SCP-scp.5gc.local")
        );

        assert_eq!(
            breaker_state(),
            CircuitState::Open,
            "shedding keeps it Open"
        );

        // Once the open window ends, one probe is admitted (HalfOpen) and reaches
        // the producer.
        breaker()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .expire_open_window();
        let probe = client.send_request(make()).await.unwrap();
        assert_eq!(
            probe.http.get_header("Retry-After").map(String::as_str),
            Some("1"),
            "half-open admits a probe to the producer"
        );
        assert_eq!(
            hits.load(Ordering::SeqCst),
            3,
            "the half-open probe reached the producer"
        );
        assert_eq!(
            breaker_state(),
            CircuitState::Open,
            "the failed probe reopens the circuit"
        );

        scp.stop().await.expect("scp stop");
        producer.stop().await.expect("producer stop");
    }

    /// scpd-#102: a healthy producer (2xx) never trips the breaker even across
    /// many forwards — success resets the failure count.
    #[tokio::test]
    async fn test_circuit_breaker_stays_closed_on_success() {
        let producer_listener = reserve_port();
        let producer_port = producer_listener.port();
        let scp_listener = reserve_port();
        let scp_port = scp_listener.port();
        let producer = start_mock_producer(producer_listener).await;
        let scp = start_scp(
            scp_listener,
            ScpProxyConfig {
                circuit_failure_threshold: 2,
                ..dev_config()
            },
        )
        .await;
        let client = fast_client(scp_port);

        for _ in 0..5 {
            let req = SbiRequest::post("/nudm-uecm/v1/registrations").with_header(
                "3gpp-Sbi-Target-apiRoot",
                format!("http://127.0.0.1:{producer_port}"),
            );
            assert_eq!(client.send_request(req).await.unwrap().status, 200);
        }

        scp.stop().await.expect("scp stop");
        producer.stop().await.expect("producer stop");
    }

    // ------------------------------------------------------------------
    // #1868: under the production profile the SCP forwards over TLS only
    // ------------------------------------------------------------------

    fn production_config() -> ScpProxyConfig {
        ScpProxyConfig {
            sbi_profile: SbiProfile::Production,
            forward_tls: TlsPaths {
                cert: "/tls/scp/server.crt".to_string(),
                key: "/tls/scp/server.key".to_string(),
                ca_cert: "/tls/ca/ca.crt".to_string(),
                client_cert: Some("/tls/scp/client.crt".to_string()),
                client_key: Some("/tls/scp/client.key".to_string()),
            },
            ..dev_config()
        }
    }

    fn model_c_with_bearer(target: &str) -> SbiRequest {
        let mut req = SbiRequest::get("/nudm-sdm/v2/imsi-001010000000001/am-data");
        req.http.set_target_apiroot(target);
        req.http
            .set_header("Authorization", "Bearer consumer-secret-token");
        req
    }

    /// #1868: a Model C `http` Target-apiRoot under production is a 400
    /// ProblemDetails, and the producer is never dialled, so the consumer's
    /// bearer does not leave the SCP in cleartext. The dev half proves the same
    /// request does reach the same producer, so the zero is the guard's.
    #[tokio::test]
    async fn production_refuses_a_cleartext_model_c_target_without_dialling_it_1868() {
        let listener = reserve_port();
        let port = listener.port();
        let hits = Arc::new(AtomicU64::new(0));
        let producer = start_named_producer(listener, "cleartext", hits.clone()).await;
        let target = format!("http://127.0.0.1:{port}");

        let production = ScpProxy::new(production_config());
        let response = production.handle(model_c_with_bearer(&target)).await;
        assert_eq!(
            response.status, 400,
            "an http target is refused under production"
        );
        let problem: serde_json::Value = response.json_body().unwrap();
        assert_eq!(problem["cause"], "MANDATORY_IE_INCORRECT");
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "the producer must not be dialled over http under production"
        );

        let dev = ScpProxy::new(dev_config());
        let response = dev.handle(model_c_with_bearer(&target)).await;
        assert_eq!(response.status, 200, "dev keeps the target's own scheme");
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        producer.stop().await.expect("producer stop");
    }

    /// #1868: Model D under production skips a discovered `http` producer
    /// without opening so much as a TCP connection to it (not even an upgraded
    /// TLS one), and reselection moves on to the next candidate rather than
    /// putting the delegated token on a cleartext hop.
    #[tokio::test]
    async fn production_model_d_skips_a_cleartext_candidate_1868() {
        // A bare listener nobody accepts on: any dial, http or https, leaves a
        // connection in its backlog for `accept` to find afterwards.
        let (cleartext, addr) = reserve_port().into_parts();
        cleartext.set_nonblocking(true).unwrap();

        const NRF: &str = "https://127.0.0.1:1";
        let proxy = ScpProxy::new(ScpProxyConfig {
            nrf_uri: Some(NRF.to_string()),
            connect_timeout: Duration::from_millis(500),
            request_timeout: Duration::from_millis(500),
            ..production_config()
        });
        // Nothing listens on port 1: the attempt is observable as the last undeliverable
        // target, which is how the test sees the walk moved on.
        let candidate = |id: &str, priority: u16, scheme: &str, port: u16| {
            serde_json::json!({
                "nfInstanceId": id, "nfType": "UDM", "nfStatus": "REGISTERED",
                "ipv4Addresses": ["127.0.0.1"], "fqdn": "127.0.0.1", "priority": priority,
                "nfServices": [{
                    "serviceInstanceId": "uecm", "serviceName": "nudm-uecm", "scheme": scheme,
                    "nfServiceStatus": "REGISTERED",
                    "versions": [{"apiVersionInUri": "v1", "apiFullVersion": "1.0.0"}],
                    "ipEndPoints": [{"ipv4Address": "127.0.0.1", "port": port}]
                }]
            })
        };
        let found = serde_json::json!({"nfInstances": [
            candidate("udm-cleartext", 1, "http", addr.port()),
            candidate("udm-tls", 2, "https", 1),
        ]});
        let request = model_d_uecm_request();
        let factors = discovery_factors(&request.http);
        proxy.discovery_cache.put(
            format!("{NRF}|{}", discovery_cache_key(&factors)),
            parse_search_result(found.to_string().as_bytes(), None),
            Duration::from_secs(60),
        );
        let query = ProducerQuery {
            factors,
            members: Members::default(),
            subscription: None,
        };
        let response = proxy
            .forward_to_first_reachable(&request, None, vec![query], proxy.nrfs.own(), None)
            .await;

        assert_eq!(
            cleartext.accept().map(|_| ()).map_err(|e| e.kind()),
            Err(std::io::ErrorKind::WouldBlock),
            "the http candidate must not be dialled at all under production"
        );
        assert_eq!(response.status, 504);
        let problem: serde_json::Value = response.json_body().unwrap();
        assert_eq!(problem["cause"], "TARGET_NF_NOT_REACHABLE");
        assert!(
            problem["detail"]
                .as_str()
                .unwrap()
                .contains("https://127.0.0.1:1"),
            "reselection reached the https candidate: {problem}"
        );
    }

    /// #1868: the production forwarding client, Model D's too, is https, verifies
    /// the producer against the profile CA and presents the SCP's own client
    /// certificate (mTLS). Dev keeps the target's scheme and carries no TLS
    /// material.
    #[test]
    fn production_forwarding_client_presents_the_scp_certificate_1868() {
        let proxy = ScpProxy::new(ScpProxyConfig {
            nrf_uri: Some("https://nrf.5gc.example:7777".to_string()),
            ..production_config()
        });
        let target = ApiRoot::parse("https://udm.5gc.example:8443").unwrap();
        let client = proxy.client_for(&target);
        let config = client.config();
        assert_eq!(config.scheme, UriScheme::Https);
        assert_eq!(config.ca_cert.as_deref(), Some("/tls/ca/ca.crt"));
        assert_eq!(config.client_cert.as_deref(), Some("/tls/scp/client.crt"));
        assert_eq!(config.client_key.as_deref(), Some("/tls/scp/client.key"));
        assert!(!config.insecure_skip_verify);

        let dev = ScpProxy::new(dev_config());
        let config = dev
            .client_for(&ApiRoot::parse("http://udm:7777").unwrap())
            .config()
            .clone();
        assert_eq!(config.scheme, UriScheme::Http);
        assert_eq!(config.ca_cert, None);
        assert_eq!(config.client_cert, None);
    }

    /// #1868: a callback addressed by a bare authority is dialled over https
    /// under production (it was always http), and over http under dev.
    #[test]
    fn production_dials_a_bare_callback_authority_over_https_1868() {
        let callback = || {
            let mut req = SbiRequest::post("/namf-comm/v1/callback");
            req.header.authority = Some("amf.5gc.local:8080".to_string());
            req.http.set_header(custom_header::CALLBACK, "Notify");
            req
        };
        let scheme_of = |config: ScpProxyConfig| {
            ScpProxy::new(config)
                .callback_target(&callback())
                .expect("callback target")
                .0
                .scheme
        };
        assert_eq!(scheme_of(production_config()), UriScheme::Https);
        assert_eq!(scheme_of(dev_config()), UriScheme::Http);
    }

    /// #1868 review: under production a missing forwarding CA, client
    /// certificate or key is a startup error naming it; all present passes; dev
    /// needs none.
    #[test]
    fn production_refuses_to_start_without_the_forwarding_material_1868() {
        let dir = std::env::temp_dir().join(format!(
            "h2-1868-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let file = |name: &str| {
            let p = dir.join(name);
            std::fs::write(&p, "pem").unwrap();
            p.to_string_lossy().into_owned()
        };
        let complete = TlsPaths {
            cert: file("server.crt"),
            key: file("server.key"),
            ca_cert: file("ca.crt"),
            client_cert: Some(file("client.crt")),
            client_key: Some(file("client.key")),
        };
        assert!(check_forward_tls(SbiProfile::Production, &complete).is_ok());

        let mut no_cert = complete.clone();
        no_cert.client_cert = None;
        let err = check_forward_tls(SbiProfile::Production, &no_cert).unwrap_err();
        assert!(err.contains("client certificate"), "{err}");

        let mut missing = complete.clone();
        missing.client_key = Some(dir.join("absent.key").to_string_lossy().into_owned());
        let err = check_forward_tls(SbiProfile::Production, &missing).unwrap_err();
        assert!(err.contains("absent.key"), "{err}");
        assert!(err.contains("NEXTGCORE_SBI_PROFILE=dev"), "{err}");

        assert!(check_forward_tls(SbiProfile::Dev, &no_cert).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
