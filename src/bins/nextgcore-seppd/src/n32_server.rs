//! N32 HTTP server and client paths (TS 29.573).
//!
//! Server side (one listener serves both N32-c and N32-f):
//! - POST /n32c-handshake/v1/exchange-capability  (sec 6.1.5.2)
//! - POST /n32c-handshake/v1/exchange-params      (sec 6.1.5.3)
//! - POST /n32c-handshake/v1/n32f-error           (sec 6.1.5.4)
//! - POST /n32f-forward/v1/n32f-process           (sec 6.2, PRINS mode)
//! - any other path: an SBI request in TLS mode   (sec 5.3.3.1)
//!
//! Client side: `initiate_n32c_handshake` drives exchange-capability and
//! (for PRINS) exchange-params against a peer SEPP; `forward_via_n32f`
//! sends a protected SBI request; `send_n32f_error` reports decode/verify
//! failures back to the sending SEPP.
//!
//! mTLS: the listener supports TLS with client-certificate verification
//! (`verify_client_cacert`) and the client presents a certificate when
//! `client_cert`/`client_key` are configured — both via the existing
//! rustls plumbing in nextgcore-sbi.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use nextgcore_sbi::client::{SbiClient, SbiClientConfig};
use nextgcore_sbi::constants::custom_header::MAX_RSP_TIME;
use nextgcore_sbi::error::SbiError;
use nextgcore_sbi::log_redact::target_origin;
use nextgcore_sbi::message::{
    InvalidParam, ProblemDetails, SbiRequest as HttpRequest, SbiResponse as HttpResponse,
};
use nextgcore_sbi::revocation::Revocation;
use nextgcore_sbi::security::{SbiProfile, TlsPaths};
use nextgcore_sbi::server::{
    send_error, SbiServer, SbiServerConfig, DEFAULT_MAX_REQUEST_BODY_SIZE,
};
use tokio::time::Instant;

use crate::client_pool::{self, Key};
use crate::context::{
    normalized_sepp_fqdn, sepp_self, PlmnId, SecurityCapability, SeppNode, StoreRefusal,
};
use crate::enc_block_index;
use crate::indirect::{self, NoPeer};
use crate::intermediary::ApiCall;
use crate::jose::{json_error, JoseError};
use crate::n32c_build::{
    build_security_capability_request, build_security_capability_response, PlmnIdJson,
    SecurityCapabilityRequestJson, SecurityCapabilityResponseJson,
};
use crate::n32c_handler::{
    self, ExchangeParamsError, SecNegotiateReqData, SecNegotiateRspData, SecParamExchReqData,
    SecParamExchRspData,
};
use crate::network_id::{self, Originating};
use crate::peer_policy::{plmn_from_digits, plmn_text, PeerPolicy, PeerRefusal};
use crate::prins::{
    self, logged_fqdn, logged_id, logged_method, logged_service, N32fErrorInfo, N32fErrorType,
    N32fReformattedMessage, N32fUnprotectError,
};
use crate::telescopic;
use crate::topology;

/// Bounded timeouts for all N32 client calls
const N32_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const N32_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// How long a PRINS context takes messages after another one has replaced it: a
/// minute, or longer if a request can be under way for longer.
pub(crate) const OLD_CONTEXT_TIME: Duration = {
    let (minute, request) = (60, (N32_REQUEST_TIMEOUT.as_secs() + OLD_CONTEXT_MARGIN));
    Duration::from_secs(if minute > request { minute } else { request })
};
/// How long this SEPP sends with it at most: every request then ends before the
/// context does, also at a peer that replaced it a little earlier.
pub(crate) const SEND_ON_OLD_CONTEXT: Duration = Duration::from_secs(
    OLD_CONTEXT_TIME.as_secs() - N32_REQUEST_TIMEOUT.as_secs() - OLD_CONTEXT_MARGIN,
);
const OLD_CONTEXT_MARGIN: u64 = 5;

// ============================================================================
// Listener
// ============================================================================

/// TLS settings for the N32 listener / client
#[derive(Debug, Clone, Default)]
pub struct N32TlsConfig {
    /// Server certificate (PEM)
    pub cert: Option<String>,
    /// Server private key (PEM)
    pub key: Option<String>,
    /// CA bundle for verifying peer-SEPP client certificates; enables mTLS
    pub verify_client_cacert: Option<String>,
    /// Client certificate presented on outgoing N32 connections (mTLS)
    pub client_cert: Option<String>,
    /// Client private key for outgoing N32 connections (mTLS)
    pub client_key: Option<String>,
    /// CA bundle for verifying the peer server certificate
    pub ca_cert: Option<String>,
    /// Explicitly disable mTLS client verification on the N32-c listener.
    /// mTLS is REQUIRED by default whenever TLS is configured (TS 33.501:
    /// N32-c is a mutually-authenticated TLS connection); this escape hatch
    /// is for constrained lab setups only.
    pub allow_insecure_no_mtls: bool,
    /// The revocation lists the certificates of peer SEPPs are checked with, in
    /// both directions (TS 33.310 §5.2.2.2), given or fetched. The lists of the SBI
    /// (`NEXTGCORE_SBI_TLS_CRL`) are not used: a peer has a CA of its operator.
    pub revocation: Revocation,
}

impl N32TlsConfig {
    /// The effective CA bundle used to verify peer-SEPP client certificates.
    /// Defaults to the explicit `verify_client_cacert`, falling back to the
    /// peer server CA bundle (`ca_cert`), so mTLS is on by default whenever
    /// any CA material is configured.
    pub fn effective_client_cacert(&self) -> Option<&str> {
        self.verify_client_cacert
            .as_deref()
            .or(self.ca_cert.as_deref())
    }
}

/// #3689: a listener with `--tls` never serves in clear.
const TLS_WITHOUT_CERTIFICATE: &str = "--tls needs --tls-cert and --tls-key";

/// Start the N32 listener. Returns the server handle (caller stops it). The CAs
/// of the peer SEPPs are those of the context's `peer_policy` at this moment.
pub async fn start_n32_listener(
    host: &str,
    port: u16,
    tls: Option<&N32TlsConfig>,
) -> Result<SbiServer, String> {
    let mut config = SbiServerConfig::with_host_port(host, port).map_err(|e| e.to_string())?;
    config = config.with_interface("n32");
    config.raw_body = true;

    let mut mtls_on = false;
    if let Some(tls_cfg) = tls {
        let (Some(key), Some(cert)) = (&tls_cfg.key, &tls_cfg.cert) else {
            return Err(TLS_WITHOUT_CERTIFICATE.to_string());
        };
        config = config.with_tls(key.clone(), cert.clone());
        config.revocation = tls_cfg.revocation.clone();
        // N32-c MUST be mutually-authenticated TLS (TS 33.501). mTLS is
        // ON by default whenever TLS is configured; it is only skipped
        // when explicitly opted out, and even then we warn loudly.
        // TS 33.501 §13.1.2: a peer with its own CA is verified against
        // that CA only.
        let anchors = peer_policy().trust_anchors();
        match tls_cfg.effective_client_cacert() {
            Some(ca) if !tls_cfg.allow_insecure_no_mtls => {
                config.verify_client = true;
                config.verify_client_cacert = Some(ca.to_string());
                config.client_trust_anchors = anchors;
                mtls_on = true;
            }
            None if !tls_cfg.allow_insecure_no_mtls && !anchors.is_empty() => {
                config.verify_client = true;
                config.client_trust_anchors = anchors;
                mtls_on = true;
            }
            Some(_) => {
                log::warn!(
                    "N32-c mTLS explicitly DISABLED (allow_insecure_no_mtls) on \
                     {host}:{port}; peer SEPPs will NOT be client-authenticated"
                );
            }
            None if !tls_cfg.allow_insecure_no_mtls => {
                return Err(format!(
                    "N32-c on {host}:{port} requires mTLS but no client CA bundle \
                     (n32_mtls_cacert / n32_ca_cert) is configured; provide one or set \
                     allow_insecure_no_mtls for lab use"
                ));
            }
            None => {
                log::warn!(
                    "N32-c mTLS DISABLED with no client CA on {host}:{port} \
                     (allow_insecure_no_mtls)"
                );
            }
        }
    }

    let server = SbiServer::new(config);
    server
        .start(n32_request_handler)
        .await
        .map_err(|e| format!("N32 listener start failed: {e}"))?;
    log::info!("N32 listener on {host}:{port} (mTLS={mtls_on})");
    Ok(server)
}

/// The apiRoot of the target NF (TS 29.500 §5.2.3.2.4).
const TARGET_APIROOT: &str = crate::sbi_path::headers::TARGET_APIROOT;

/// The sender in the TLS-mode messages of older versions of seppd.
const SENDER_SEPP: &str = "3gpp-sbi-sender-sepp";

/// Top-level N32 request router
async fn n32_request_handler(request: HttpRequest) -> HttpResponse {
    if let Some(refusal) = crate::rate_limit::over_limit(&request) {
        return refusal;
    }
    let method = request.header.method.clone();
    let path = request.header.uri.clone();
    let body = request.http.content.clone().unwrap_or_default();
    // T1.5b: real RFC 5705 exporter secret threaded in by the server glue.
    let tls_secret = request.tls_exporter_secret.clone();
    // T6.4: correlation id from inbound request.
    let cid = request.correlation_id.clone();

    log::debug!(
        "N32 request: cid={cid} {} ({}B)",
        logged_method(&method),
        body.len()
    );

    match (method.as_str(), path.as_str()) {
        ("POST", "/n32c-handshake/v1/exchange-capability") => {
            handle_exchange_capability(&body, &cid, &request).await
        }
        ("POST", "/n32c-handshake/v1/exchange-params") => {
            handle_exchange_params(
                &body,
                tls_secret.as_ref().map(|secret| secret.as_bytes()),
                &cid,
                &request,
            )
            .await
        }
        ("POST", "/n32c-handshake/v1/n32f-error") => handle_n32f_error_report(&body, &request),
        // Issue #99: N32-f context termination (TS 29.573 5.2.4). Mandatory, and
        // previously absent -- a peer's terminate request fell through to the 404
        // below, so terminated contexts and their keys persisted indefinitely.
        ("POST", "/n32c-handshake/v1/n32f-terminate") => handle_n32f_terminate(&body, &request),
        ("POST", "/n32f-forward/v1/n32f-process") => handle_n32f_process(&body, &request).await,
        _ if path.starts_with("/n32c-handshake/") || path.starts_with("/n32f-forward/") => {
            send_error(
                404,
                "Not Found",
                "No such N32 resource",
                Some("RESOURCE_NOT_FOUND"),
            )
        }
        _ => handle_tls_mode_request(&request).await,
    }
}

// ============================================================================
// JSON <-> internal conversions
// ============================================================================

fn plmns_from_json(list: &[PlmnIdJson]) -> Result<Vec<PlmnId>, String> {
    list.iter()
        .map(|j| plmn_from_digits("plmnIdList", &j.mcc, &j.mnc))
        .collect()
}

fn req_data_from_json(j: &SecurityCapabilityRequestJson) -> Result<SecNegotiateReqData, String> {
    Ok(SecNegotiateReqData {
        sender: j.sender.clone(),
        supported_sec_capability_list: j
            .supported_sec_capability_list
            .iter()
            .map(|s| SecurityCapability::from_string(s))
            .collect(),
        target_apiroot_supported: j.target_apiroot_supported,
        plmn_id_list: plmns_from_json(&j.plmn_id_list)?,
        target_plmn_id: j
            .target_plmn_id
            .as_ref()
            .map(|p| plmn_from_digits("targetPlmnId", &p.mcc, &p.mnc))
            .transpose()?,
        supported_features: j.supported_features.clone(),
    })
}

fn rsp_data_from_json(j: &SecurityCapabilityResponseJson) -> Result<SecNegotiateRspData, String> {
    Ok(SecNegotiateRspData {
        sender: j.sender.clone(),
        selected_sec_capability: SecurityCapability::from_string(&j.selected_sec_capability),
        target_apiroot_supported: j.target_apiroot_supported,
        plmn_id_list: plmns_from_json(&j.plmn_id_list)?,
        supported_features: j.supported_features.clone(),
    })
}

// ============================================================================
// Server-side handlers
// ============================================================================

/// The node of the SEPP `sender`, added if there is none.
/// Copies the node out; no context guard is held by the caller afterwards.
fn find_or_add_node(sender: &str) -> Option<SeppNode> {
    let ctx = sepp_self();
    let context = ctx.read().ok()?;
    context.node_find_or_add(sender, None)
}

/// Store the peer SEPP `fqdn` with its configured apiRoot. Done for every
/// `--peer-sepp` before the first contact, so whoever starts the handshake, and
/// whatever becomes of it, this SEPP can reach that peer.
pub fn configure_peer(fqdn: &str, api_root: &str) -> Result<SeppNode, String> {
    parse_api_root(api_root)?;
    let ctx = sepp_self();
    let context = ctx.read().map_err(|_| "context poisoned".to_string())?;
    context
        .node_find_or_add(fqdn, Some(api_root))
        .ok_or_else(|| format!("no room for the peer SEPP [{fqdn}]"))
}

/// An N32-c exchange of this SEPP ended, or a handshake with a peer completed.
static HANDSHAKE_CHANGED: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// How long a request of a peer SEPP waits for the end of an exchange that this
/// SEPP started. The peer refuses that exchange at once when the two cross, so
/// this is long only if the peer cannot be reached; and the peer waits for its
/// answer for [`N32_REQUEST_TIMEOUT`].
const OWN_EXCHANGE_WAIT: Duration = Duration::from_secs(3);
const _: () = assert!(OWN_EXCHANGE_WAIT.as_millis() < N32_REQUEST_TIMEOUT.as_millis());

/// How long this SEPP waits for the handshake that the peer continues, two
/// requests, after the peer refused its own.
const PEER_HANDSHAKE_WAIT: Duration = Duration::from_secs(2 * N32_REQUEST_TIMEOUT.as_secs());

/// The causes of TS 29.573 §5.2.2 and §5.2.3.2 for exchanges that cross.
const CAPABILITY_ONGOING: &str = "N32C_EXCHANGE_CAPABILITY_ONGOING";
const PARAMS_COLLISION: &str = "SECURITY_PARAM_EXCHANGE_COLLISION";

/// The causes of TS 29.573 Table 6.1.6.3-1 and Table 6.2.4.2.2-2 for a
/// negotiation that a SEPP does not allow, and for a context that it does not have.
const NOT_ALLOWED: &str = "NEGOTIATION_NOT_ALLOWED";
const PARAM_MISMATCH: &str = "REQUESTED_PARAM_MISMATCH";
const NO_CONTEXT: &str = "CONTEXT_NOT_FOUND";

/// An N32-c exchange that this SEPP started with a peer; it ends on drop.
struct OwnExchange(u64);

impl OwnExchange {
    /// `None` if this SEPP has one with the peer already. Else also the node, as
    /// it is at the start.
    fn begin(node_id: u64) -> Option<(Self, SeppNode)> {
        let ctx = sepp_self();
        let context = ctx.read().ok()?;
        let node = context.node_begin_exchange(node_id)?;
        Some((Self(node_id), node))
    }
}

impl Drop for OwnExchange {
    fn drop(&mut self) {
        if let Ok(context) = sepp_self().read() {
            context.node_end_exchange(self.0);
        }
        HANDSHAKE_CHANGED.notify_waiters();
    }
}

/// How long a message waits for the end of a handshake that this SEPP started.
/// The peer has the new context when it answers, and can use it before this SEPP
/// has read the answer.
const NEW_CONTEXT_WAIT: Duration = Duration::from_secs(1);

/// What `find` finds, also if it is there only once the handshakes that this
/// SEPP started have ended.
async fn once_handshakes_end<T>(find: impl Fn() -> Option<T>) -> Option<T> {
    let wait = async {
        loop {
            let changed = HANDSHAKE_CHANGED.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if let Some(found) = find() {
                return Some(found);
            }
            let nodes = sepp_self().read().ok()?.node_list();
            if !nodes.iter().any(|node| node.own_exchange) {
                return None;
            }
            changed.await;
        }
    };
    tokio::time::timeout(NEW_CONTEXT_WAIT, wait)
        .await
        .ok()
        .flatten()
}

/// Wait until `done` holds for the node, at most for `limit`. The node then.
pub(crate) async fn wait_for_node(
    node_id: u64,
    limit: Duration,
    done: impl Fn(&SeppNode) -> bool,
) -> Option<SeppNode> {
    let wait = async {
        loop {
            let changed = HANDSHAKE_CHANGED.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let node = sepp_self().read().ok()?.node_find(node_id)?;
            if done(&node) {
                return Some(node);
            }
            changed.await;
        }
    };
    tokio::time::timeout(limit, wait).await.ok().flatten()
}

/// Exchanges that cross (TS 29.573 §5.2.2, §5.2.3.2): when `peer` starts one
/// while one of this SEPP is not finished, the SEPP whose FQDN comes first goes
/// on with its own and refuses the other with `cause`. The other SEPP takes the
/// peer's exchange once its own has ended, so that never two contexts are made
/// at a time. `Some` is the refusal.
async fn refuse_crossing(peer: &str, cid: &str, cause: &'static str) -> Option<HttpResponse> {
    let (own, node) = {
        let ctx = sepp_self();
        let context = ctx.read().ok()?;
        let node = context.node_find_by_receiver(peer)?;
        (context.sender.clone().unwrap_or_default(), node)
    };
    if !node.own_exchange {
        return None;
    }
    let goes_on = normalized_sepp_fqdn(&own) < normalized_sepp_fqdn(peer);
    if !goes_on
        && wait_for_node(node.id, OWN_EXCHANGE_WAIT, |node| !node.own_exchange)
            .await
            .is_some()
    {
        return None;
    }
    Some(crossing_refused(&node.receiver, cid, cause))
}

/// The answer to an exchange of a peer SEPP that crosses one of this SEPP.
fn crossing_refused(peer: &str, cid: &str, cause: &'static str) -> HttpResponse {
    log::info!("cid={cid} peer=[{peer}] {cause}: this SEPP's own exchange goes on");
    send_error(
        409,
        "Conflict",
        "The answering SEPP has started an N32-c exchange itself, which goes on",
        Some(cause),
    )
}

/// The configured peer SEPPs and their PLMN IDs.
fn peer_policy() -> PeerPolicy {
    sepp_self()
        .read()
        .map(|c| c.peer_policy.clone())
        .unwrap_or_default()
}

/// The PLMN IDs to bind to peer SEPP `fqdn`, whose N32-c message claims
/// `claimed` (TS 33.501 §5.9.3.2; see [`PeerPolicy::authorize`]).
fn authorize_peer_plmns(fqdn: &str, claimed: &[PlmnId]) -> Result<Vec<PlmnId>, PeerRefusal> {
    let policy = peer_policy();
    let plmns = policy.authorize(fqdn, claimed, SbiProfile::resolve().is_production())?;
    if !policy.is_configured(fqdn) {
        log::warn!(
            "peer SEPP [{fqdn}] has no --peer-plmn: its own PLMN list {:?} is taken unchecked \
             (dev SBI profile)",
            plmns.iter().map(plmn_text).collect::<Vec<_>>()
        );
    }
    Ok(plmns)
}

/// Why this SEPP does not store what it agreed on with a peer SEPP.
#[derive(Debug)]
enum NotStored {
    /// The exchange crosses one of this SEPP.
    Crossing,
    /// The peer may not represent a PLMN ID of its list.
    Plmn(PeerRefusal),
    Internal,
}

impl From<StoreRefusal> for NotStored {
    fn from(refusal: StoreRefusal) -> Self {
        match refusal {
            StoreRefusal::OwnExchange => Self::Crossing,
            StoreRefusal::PlmnTaken(plmn) => Self::Plmn(PeerRefusal::PlmnNotAllowed(plmn)),
            StoreRefusal::NoNode => Self::Internal,
        }
    }
}

/// Store the result of an exchange: see
/// [`crate::context::SeppContext::node_store_capabilities`] and
/// [`crate::context::SeppContext::node_store_context`].
fn store_capabilities(agreed: &SeppNode, by_peer: bool) -> Result<(), NotStored> {
    let ctx = sepp_self();
    let context = ctx.read().map_err(|_| NotStored::Internal)?;
    context.node_store_capabilities(agreed, by_peer)?;
    HANDSHAKE_CHANGED.notify_waiters();
    Ok(())
}

fn store_context(agreed: &SeppNode, by_peer: bool) -> Result<(), NotStored> {
    let ctx = sepp_self();
    let context = ctx.read().map_err(|_| NotStored::Internal)?;
    context.node_store_context(agreed, by_peer)?;
    HANDSHAKE_CHANGED.notify_waiters();
    let previous = context.node_find(agreed.id).and_then(|n| n.n32f_previous);
    if let Some(previous) = previous {
        let (id, until, kid) = (agreed.id, previous.until, previous.security.kid.clone());
        tokio::spawn(async move {
            tokio::time::sleep_until(until).await;
            if let Ok(context) = sepp_self().read() {
                context.node_end_previous(id, &kid);
            }
        });
    }
    Ok(())
}

/// The answer to an N32-c request of a peer SEPP that is not configured, or that
/// claims a PLMN ID it may not represent. It does not say who holds the PLMN ID.
fn refuse_peer_plmns(cid: &str, peer: &str, refusal: &PeerRefusal) -> HttpResponse {
    log::warn!(
        "cid={cid} peer=[{peer}] exchange-capability refused, nothing stored: {refusal}; the \
         PLMN IDs of a peer SEPP are configured with --peer-plmn"
    );
    send_error(
        403,
        "Forbidden",
        &refusal.to_string(),
        Some("NEGOTIATION_NOT_ALLOWED"),
    )
}

/// #2076: refuse an N32-c request whose claimed peer, the FQDN of the SEPP it
/// says it is (a `sender`, or the peer an `n32fContextId` belongs to), is not
/// the SEPP on the other end of this connection. A SEPP is identified by the
/// FQDN its certificate names in a dNSName SubjectAltName (TS 33.310 §6.1.4a;
/// TS 29.573 §5.2: N32-c runs over mutually authenticated TLS between the two
/// SEPPs), so the claim must be one of the verified certificate's DNS SANs,
/// compared without case or a trailing dot. With no verified client certificate
/// (an N32-c listener with `allow_insecure_no_mtls`) nothing binds the claim:
/// refused under the `production` SBI profile, admitted under `dev` (lab).
/// 403 before anything is read or changed. `Some` is the refusal.
fn refuse_unbound_peer(
    request: &HttpRequest,
    claimed: &str,
    operation: &str,
) -> Option<HttpResponse> {
    let claimed = normalized_sepp_fqdn(claimed);
    let binding = peer_binding_of(request, &claimed);
    let claimed = logged_fqdn(&claimed);
    match binding {
        PeerBinding::Bound => return None,
        PeerBinding::NoCertificate => {
            log::warn!("{operation} from [{claimed}] refused: no verified peer SEPP certificate");
            return Some(send_error(
                403,
                "Forbidden",
                &format!("{operation}: no verified peer SEPP certificate binds [{claimed}]"),
                None,
            ));
        }
        PeerBinding::OtherPeer => {}
    }
    log::warn!(
        "{operation} refused: it claims SEPP [{claimed}], but the peer certificate names {:?}",
        request.peer_cert_dns_sans
    );
    Some(send_error(
        403,
        "Forbidden",
        &format!("{operation}: the peer certificate does not name SEPP [{claimed}]"),
        None,
    ))
}

/// [`refuse_unbound_peer`]'s decision, without its log line or its refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeerBinding {
    /// The connection's verified certificate names the claimed SEPP, or there
    /// is no certificate and the `dev` profile admits that.
    Bound,
    /// No verified peer certificate, under the `production` profile.
    NoCertificate,
    /// The verified certificate names another SEPP.
    OtherPeer,
}

/// Whether the SEPP on the other end of this connection is SEPP `claimed`
/// (#2076; see [`refuse_unbound_peer`] for the rule). Logs nothing and builds
/// nothing, so a caller that must answer a refusal exactly as another outcome
/// (#2112: a foreign `n32f-terminate` as an unknown context) can.
fn peer_binding(request: &HttpRequest, claimed: &str) -> PeerBinding {
    peer_binding_of(request, &normalized_sepp_fqdn(claimed))
}

/// [`peer_binding`] for a `claimed` already [`normalized_sepp_fqdn`] (#2137:
/// normalised once, by whichever caller holds it).
fn peer_binding_of(request: &HttpRequest, claimed: &str) -> PeerBinding {
    if !request.peer_cert_present {
        return if nextgcore_sbi::security::SbiProfile::resolve().is_production() {
            PeerBinding::NoCertificate
        } else {
            PeerBinding::Bound
        };
    }
    if request.peer_cert_dns_sans.iter().any(|san| san == claimed) {
        PeerBinding::Bound
    } else {
        PeerBinding::OtherPeer
    }
}

async fn handle_exchange_capability(body: &str, cid: &str, request: &HttpRequest) -> HttpResponse {
    let json: SecurityCapabilityRequestJson = match serde_json::from_str(body) {
        Ok(j) => j,
        Err(e) => {
            log::warn!(
                "cid={cid} reason=MALFORMED_EXCHANGE_CAPABILITY: {}",
                json_error(&e)
            );
            return send_error(
                400,
                "Bad Request",
                &format!("Malformed SecNegotiateReqData: {}", json_error(&e)),
                Some("MANDATORY_IE_INCORRECT"),
            );
        }
    };
    let mut req_data = match req_data_from_json(&json) {
        Ok(data) => data,
        Err(e) => {
            log::warn!("cid={cid} reason=MALFORMED_PLMN_ID: {e}");
            return send_error(400, "Bad Request", &e, Some("OPTIONAL_IE_INCORRECT"));
        }
    };
    if req_data.supported_sec_capability_list.is_empty() {
        return send_error(
            400,
            "Bad Request",
            "supportedSecCapabilityList is empty",
            Some("MANDATORY_IE_INCORRECT"),
        );
    }
    // #2076: the sender is the SEPP that called, before a node is found or made.
    if let Some(refused) = refuse_unbound_peer(request, &req_data.sender, "exchange-capability") {
        return refused;
    }
    // TS 33.501 §5.9.3.2: and one that may represent the PLMN IDs it lists.
    // Before a node is made, so a refused SEPP takes no place in the peer pool.
    req_data.plmn_id_list = match authorize_peer_plmns(&req_data.sender, &req_data.plmn_id_list) {
        Ok(plmns) => plmns,
        Err(refusal) => return refuse_peer_plmns(cid, &req_data.sender, &refusal),
    };

    if let Some(refused) = refuse_crossing(&req_data.sender, cid, CAPABILITY_ONGOING).await {
        return refused;
    }

    let mut node = match find_or_add_node(&req_data.sender) {
        Some(n) => n,
        None => {
            return send_error(
                500,
                "Internal Server Error",
                "Cannot allocate SEPP node",
                Some("SYSTEM_FAILURE"),
            )
        }
    };

    match n32c_handler::handle_security_capability_request(&mut node, &req_data) {
        Ok(()) => {
            // TLS selected -> handshake complete; PRINS -> awaiting exchange-params
            match store_capabilities(&node, true) {
                Ok(()) => {}
                Err(NotStored::Crossing) => {
                    return crossing_refused(&node.receiver, cid, CAPABILITY_ONGOING)
                }
                Err(NotStored::Plmn(refusal)) => {
                    return refuse_peer_plmns(cid, &node.receiver, &refusal)
                }
                Err(NotStored::Internal) => return HttpResponse::internal_error(),
            }
            // Peer-initiated TLS handshake completes here.
            if node.negotiated_security_scheme == SecurityCapability::Tls {
                register_n32f_client_for_node(&node, false);
            }

            match build_security_capability_response(&node) {
                Some(rsp) => {
                    let rsp_json = SecurityCapabilityResponseJson::from(&rsp);
                    HttpResponse::ok()
                        .with_json_body(&rsp_json)
                        .unwrap_or_else(|_| HttpResponse::internal_error())
                }
                None => send_error(
                    500,
                    "Internal Server Error",
                    "Cannot build SecNegotiateRspData",
                    Some("SYSTEM_FAILURE"),
                ),
            }
        }
        Err(e) => {
            // Capability mismatch => negotiation failure per TS 29.573
            // (Table 6.1.6.3-1)
            log::warn!("cid={cid} reason=NEGOTIATION_NOT_ALLOWED: {e}");
            send_error(403, "Forbidden", &e, Some("NEGOTIATION_NOT_ALLOWED"))
        }
    }
}

/// Resolve which peer an `exchange-params` request came from.
///
/// `sender` is OPTIONAL in `SecParamExchReqData`, so it cannot be the only source
/// of the peer's identity. In order:
///
/// 1. `sender` when present — the normal case, and the only one that needs no
///    inference.
/// 2. The single SEPP node whose N32-c is negotiated but not yet established. This
///    is what the spec relies on implicitly: `exchange-params` arrives on the same
///    N32-c TLS connection as the capability negotiation, so the peer is known from
///    the connection — an identity this server does not currently plumb through to
///    the handler. Restricted to the *single*-candidate case on purpose: with two
///    peers mid-handshake, picking one would derive keys against the wrong exporter
///    secret and produce a silently unusable N32-f context.
///
/// `None` means the request is genuinely unattributable. That is not the
/// over-rejection this fix is about — a spec-valid body in any deployment with one
/// handshake in flight is accepted.
fn resolve_exchange_params_peer(req: &SecParamExchReqData) -> Option<String> {
    if let Some(sender) = req.sender.as_deref().filter(|s| !s.trim().is_empty()) {
        return Some(sender.to_string());
    }
    let nodes = sepp_self().read().ok()?.node_list();
    if !req.is_update() {
        return single_pending_peer(&nodes);
    }
    // The context is there, and the peer gave it its ID.
    let mut of_context = nodes.iter().filter(|node| {
        let id = node.n32f_security.as_ref().map(|c| &c.peer_context_id);
        id.is_some_and(|id| id.eq_ignore_ascii_case(&req.n32f_context_id))
    });
    match (of_context.next(), of_context.next()) {
        (Some(node), None) => Some(node.receiver.clone()),
        _ => None,
    }
}

/// The one SEPP node with an N32-c handshake in flight, or `None` when there is not
/// exactly one.
///
/// Split out as a pure function over the node list rather than reading the global
/// context directly, so it can be tested without mutating the process-wide peer list
/// every other test in this module shares. Doing it the other way first made a
/// pre-existing TLS-mode test fail about one run in five, because the setup had to
/// clear that list.
fn single_pending_peer(nodes: &[crate::context::SeppNode]) -> Option<String> {
    let mut pending = nodes
        .iter()
        .filter(|n| n.handshake_state == crate::handshake_sm::HandshakeState::WillEstablish)
        .filter(|n| !n.receiver.is_empty());
    let first = pending.next()?;
    if pending.next().is_some() {
        // Two candidates: picking one would derive the N32-f key hierarchy against
        // the wrong peer's exporter secret and produce a context that establishes and
        // then cannot decrypt anything.
        return None;
    }
    log::debug!(
        "exchange-params omitted sender; attributing to the single \
         in-flight N32-c association [{}]",
        first.receiver
    );
    Some(first.receiver.clone())
}

/// Handle an exchange-params request (responder side). `tls_secret` is the RFC
/// 5705 exporter secret of the TLS connection that the request came on.
async fn handle_exchange_params(
    body: &str,
    tls_secret: Option<&[u8]>,
    cid: &str,
    request: &HttpRequest,
) -> HttpResponse {
    let req: SecParamExchReqData = match serde_json::from_str(body) {
        Ok(j) => j,
        Err(e) => {
            log::warn!(
                "cid={cid} reason=MALFORMED_EXCHANGE_PARAMS: {}",
                json_error(&e)
            );
            return send_error(
                400,
                "Bad Request",
                &format!("Malformed SecParamExchReqData: {}", json_error(&e)),
                Some("MANDATORY_IE_INCORRECT"),
            );
        }
    };

    let Some(peer) = resolve_exchange_params_peer(&req) else {
        log::warn!("cid={cid} reason=UNATTRIBUTABLE_EXCHANGE_PARAMS: no sender");
        return send_error(
            400,
            "Bad Request",
            "sender omitted and the requesting peer could not be determined from the \
             association (not exactly one N32-c handshake in flight)",
            Some("MANDATORY_IE_INCORRECT"),
        );
    };

    // #2076: the peer is the SEPP that called, before its secret or node is touched.
    if let Some(refused) = refuse_unbound_peer(request, &peer, "exchange-params") {
        return refused;
    }

    if let Some(refused) = refuse_crossing(&peer, cid, PARAMS_COLLISION).await {
        return refused;
    }

    // Only a peer whose exchange-capability was accepted has a node, with the
    // PLMN IDs it may represent; no node is made here.
    let known = sepp_self()
        .read()
        .ok()
        .and_then(|c| c.node_find_by_receiver(&peer));
    let Some(mut node) = known else {
        log::warn!("cid={cid} peer=[{peer}] exchange-params before exchange-capability refused");
        return send_error(
            403,
            "Forbidden",
            "exchange-params requires negotiated PRINS",
            Some("NEGOTIATION_NOT_ALLOWED"),
        );
    };

    let refused = |e: ExchangeParamsError| {
        let (status, cause) = e.status_and_cause();
        log::warn!("cid={cid} peer=[{peer}] reason={cause}: {e}");
        let title = match status {
            400 => "Bad Request",
            403 => "Forbidden",
            404 => "Not Found",
            409 => "Conflict",
            _ => "Internal Server Error",
        };
        send_error(status, title, &e.to_string(), Some(cause))
    };
    if req.is_update() {
        return match update_context(&node, &req) {
            Ok(rsp) => {
                log::info!("cid={cid} peer=[{peer}] N32-f parameters updated");
                HttpResponse::ok()
                    .with_json_body(&rsp)
                    .unwrap_or_else(|_| HttpResponse::internal_error())
            }
            Err(e) => refused(e),
        };
    }

    match n32c_handler::handle_exchange_params_request(&mut node, &req, tls_secret) {
        Ok(rsp) => {
            match store_context(&node, true) {
                Ok(()) => {}
                Err(NotStored::Crossing) => {
                    return crossing_refused(&node.receiver, cid, PARAMS_COLLISION)
                }
                Err(_) => return HttpResponse::internal_error(),
            }
            // Peer-initiated PRINS handshake completes here.
            register_n32f_client_for_node(&node, false);
            HttpResponse::ok()
                .with_json_body(&rsp)
                .unwrap_or_else(|_| HttpResponse::internal_error())
        }
        Err(e) => refused(e),
    }
}

/// An exchange without cipher suites: check it, then change the context in use.
fn update_context(
    node: &SeppNode,
    req: &SecParamExchReqData,
) -> Result<n32c_handler::SecParamExchRspData, ExchangeParamsError> {
    let (answer, update) = n32c_handler::handle_parameter_update(node, req)?;
    sepp_self()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .node_update_context(node.id, &answer.n32f_context_id, update)
        .map_err(|_| ExchangeParamsError::NoContext)?;
    Ok(answer)
}

/// The n32f-error reports received from one peer SEPP.
#[derive(Default)]
struct PeerErrorReports {
    /// #2087: the latest [`MAX_RECEIVED_N32F_ERRORS`], oldest dropped first.
    reports: std::collections::VecDeque<N32fErrorInfo>,
    /// When a report of this peer was last logged.
    logged: Option<std::time::Instant>,
    /// Reports since then.
    unlogged: u64,
}

/// Received n32f-error reports (consumed: logged, counted, and inspectable), by
/// the FQDN of the peer SEPP that sent them. Only a peer with an N32-f context
/// has an entry, so there are at most `--max-node`; and one peer's reports do
/// not displace another's.
static RECEIVED_N32F_ERRORS: LazyLock<Mutex<std::collections::BTreeMap<String, PeerErrorReports>>> =
    LazyLock::new(|| Mutex::new(std::collections::BTreeMap::new()));

/// #2087: how many received n32f-error reports are kept per peer SEPP.
pub const MAX_RECEIVED_N32F_ERRORS: usize = 64;

/// At most one log line per peer SEPP in this time for received reports.
const N32F_ERROR_LOG_INTERVAL: Duration = Duration::from_secs(10);

/// Drain the received n32f-error reports, each with the FQDN of the peer SEPP
/// that sent it (used by operators/tests).
pub fn take_received_n32f_errors() -> Vec<(String, N32fErrorInfo)> {
    let Ok(mut peers) = RECEIVED_N32F_ERRORS.lock() else {
        return Vec::new();
    };
    peers
        .iter_mut()
        .flat_map(|(peer, received)| {
            std::mem::take(&mut received.reports)
                .into_iter()
                .map(|info| (peer.clone(), info))
        })
        .collect()
}

/// The peer SEPP whose N32-f context a report is about, if it is the caller's
/// own (#2076's rule for the certificate). The id is the one this SEPP gave the
/// context (TS 29.573 §6.1.5.2.11); the peer's own id is taken too, which
/// earlier versions of this SEPP send. A report with no id needs a certificate
/// that names a peer with an established context.
fn n32f_error_reporter(request: &HttpRequest, context_id: Option<&str>) -> Option<SeppNode> {
    let nodes = sepp_self().read().ok()?.node_list();
    nodes
        .into_iter()
        .filter(|node| match (context_id, &node.n32f_security) {
            (Some(id), Some(sec)) => sec.local_context_id == id || sec.peer_context_id == id,
            (Some(_), None) => false,
            (None, _) => {
                request.peer_cert_present
                    && node.handshake_state == crate::handshake_sm::HandshakeState::Established
            }
        })
        .find(|node| peer_binding(request, &node.receiver) == PeerBinding::Bound)
}

fn handle_n32f_error_report(body: &str, request: &HttpRequest) -> HttpResponse {
    let info: N32fErrorInfo = match serde_json::from_str(body) {
        Ok(i) => i,
        Err(e) => {
            return send_error(
                400,
                "Bad Request",
                &format!("Malformed N32fErrorInfo: {}", json_error(&e)),
                Some("MANDATORY_IE_INCORRECT"),
            )
        }
    };

    // Another peer's context is answered exactly as an unknown one, and as
    // quietly, as for n32f-terminate (#2096, #2112).
    let Some(node) = n32f_error_reporter(request, info.n32f_context_id.as_deref()) else {
        log::debug!("n32f-error answered 404: not about an N32-f context of the calling SEPP");
        return send_error(
            404,
            "Not Found",
            "Unknown n32fContextId",
            Some("CONTEXT_NOT_FOUND"),
        );
    };

    // This SEPP sends no modificationsBlock, and only an older one demands it. With an
    // intermediary on the way the block can be there and wrong.
    if info.n32f_error_type == N32fErrorType::IntegrityCheckOnModificationsFailed
        && n32c_handler::intermediaries_of(&node.receiver).is_none()
    {
        log_older_form(&node);
    }

    if let Ok(mut peers) = RECEIVED_N32F_ERRORS.lock() {
        let received = peers
            .entry(normalized_sepp_fqdn(&node.receiver))
            .or_default();
        if received
            .logged
            .is_none_or(|at| at.elapsed() >= N32F_ERROR_LOG_INTERVAL)
        {
            log::error!(
                "Peer SEPP [{}] reported N32-f failure: msg_id={} type={} reasons={:?} \
                 ({} earlier reports not logged)",
                node.receiver,
                logged_id(&info.n32f_message_id),
                prins::logged_value(&info.n32f_error_type),
                info.error_details_list
                    .iter()
                    .filter_map(|detail| detail.msg_reconstruct_fail_reason.as_ref())
                    .take(8)
                    .map(prins::logged_value)
                    .collect::<Vec<_>>(),
                received.unlogged
            );
            received.logged = Some(std::time::Instant::now());
            received.unlogged = 0;
        } else {
            received.unlogged += 1;
        }
        if received.reports.len() >= MAX_RECEIVED_N32F_ERRORS {
            received.reports.pop_front();
        }
        received.reports.push_back(info);
    }
    HttpResponse::no_content()
}

/// Reconstructed request returned by /n32f-process (the receiving SEPP
/// would forward this to the target NF; we echo it for verification).
#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReconstructedRequestJson {
    pub method: String,
    pub url: String,
    pub headers: std::collections::HashMap<String, String>,
    /// base64url-encoded body
    pub body: Option<String>,
    pub message_id: Option<String>,
}

async fn handle_n32f_process(body: &str, request: &HttpRequest) -> HttpResponse {
    let json: serde_json::Value = match serde_json::from_str(body) {
        Ok(j) => j,
        Err(e) => {
            return send_error(
                400,
                "Bad Request",
                &format!("Malformed N32-f message: {}", json_error(&e)),
                Some("MANDATORY_IE_INCORRECT"),
            )
        }
    };

    if json.get("reformattedData").is_some() {
        // PRINS-protected message
        let msg: N32fReformattedMessage = match serde_json::from_value(json) {
            Ok(m) => m,
            Err(e) => {
                return send_error(
                    400,
                    "Bad Request",
                    &format!("Malformed N32fReformattedMessage: {}", json_error(&e)),
                    Some("MANDATORY_IE_INCORRECT"),
                )
            }
        };
        handle_prins_message(&msg).await
    } else if json.get("requestLine").is_some() {
        refuse_wrapped_request(&json, request)
    } else {
        send_error(
            400,
            "Bad Request",
            "Not an N32-f message in PRINS mode",
            Some("MANDATORY_IE_INCORRECT"),
        )
    }
}

/// An SBI request from a peer SEPP in TLS mode: the request itself, sent to the
/// apiRoot of this SEPP with the target NF in `3gpp-Sbi-Target-apiRoot`
/// (TS 29.573 §5.3.3.1, TS 29.500 §6.1.4.3.4). It goes on to the target NF
/// after the same checks as a request in PRINS mode.
async fn handle_tls_mode_request(request: &HttpRequest) -> HttpResponse {
    let via = request
        .http
        .get_header("Via")
        .and_then(|via| last_sepp(via));
    once_handshakes_end(|| find_n32f_tls_peer(request, via).ok()).await;
    let peer = match n32f_tls_peer(request, via) {
        Ok(node) => node,
        Err(refused) => return *refused,
    };
    let mut headers = request.http.headers.clone();
    if request.http.get_header(TARGET_APIROOT).is_none() {
        // The request URI has the target NF only if a SEPP does not support the
        // header.
        let target = request
            .header
            .authority
            .as_deref()
            .map(|authority| format!("https://{authority}"))
            .filter(|target| !target_header_negotiated(&peer) && !is_this_sepp(target));
        if let Some(target) = target {
            headers.insert(TARGET_APIROOT.to_string(), target);
        } else if !indirect::is_for_an_scp(&headers) {
            return send_error(
                400,
                "Bad Request",
                "3gpp-Sbi-Target-apiRoot is missing",
                Some("MANDATORY_IE_MISSING"),
            );
        }
    }
    let mut rec = prins::ReconstructedRequest {
        method: request.header.method.clone(),
        url: path_and_query(request),
        headers,
        body: body_of(&request.http),
        // Of PRINS mode only.
        message_id: String::new(),
    };
    if let Err(refused) = check_originating_network(&peer, &mut rec) {
        return *refused;
    }
    log::info!(
        "N32-f request in TLS mode from [{}], forwarding to the target NF: {} {}",
        peer.receiver,
        logged_method(&rec.method),
        logged_service(&rec.url)
    );
    let (status, headers, body) = forward_to_target_nf(peer.id, &rec).await;
    let mut answer = HttpResponse::with_status(status);
    for (name, value) in headers {
        answer.http.set_header(name, value);
    }
    answer.http.binary_content = body.map(Into::into);
    answer
}

/// The body of a message, byte for byte.
fn body_of(http: &nextgcore_sbi::message::SbiHttpMessage) -> Option<Vec<u8>> {
    match &http.binary_content {
        Some(bytes) => Some(bytes.to_vec()),
        None => http.content.clone().map(String::into_bytes),
    }
}

/// The SEPP that a `Via` value names last: the one that sent the message
/// (TS 29.500 Table 5.2.2.2-2, `<protocol> SEPP-<FQDN>`).
fn last_sepp(via: &str) -> Option<&str> {
    via.rsplit(',').find_map(|entry| {
        let received_by = entry.split_whitespace().nth(1)?;
        received_by.strip_prefix("SEPP-")
    })
}

/// Whether `api_root` is that of this SEPP. A request to it names no target NF (TS 29.500
/// §6.10.12.3.4).
fn is_this_sepp(api_root: &str) -> bool {
    let Ok((_, host, _)) = parse_api_root(api_root) else {
        return false;
    };
    sepp_self().read().is_ok_and(|context| {
        let own = context.sender.as_deref().map(normalized_sepp_fqdn);
        own.is_some_and(|own| own == normalized_sepp_fqdn(&host))
    })
}

/// Whether both SEPPs support `3gpp-Sbi-Target-apiRoot` on N32-f in TLS mode
/// (`3GppSbiTargetApiRootSupported`, TS 29.573 §6.1.5.2).
fn target_header_negotiated(peer: &SeppNode) -> bool {
    peer.target_apiroot_supported
        && sepp_self()
            .read()
            .is_ok_and(|context| context.target_apiroot_supported)
}

/// The answer to a TLS-mode request in the JSON object that seppd used before
/// it sent the request itself. TS 29.573 has no such message.
fn refuse_wrapped_request(message: &serde_json::Value, request: &HttpRequest) -> HttpResponse {
    let text = |field: &serde_json::Value, key: &str| Some(field.get(key)?.as_str()?.to_string());
    let stated = message["header"].as_array().and_then(|fields| {
        fields
            .iter()
            .find(|f| text(f, "name").is_some_and(|n| n.eq_ignore_ascii_case(SENDER_SEPP)))
            .and_then(|f| text(f, "value"))
    });
    let peer = match n32f_tls_peer(request, stated.as_deref()) {
        Ok(node) => node,
        Err(refused) => return *refused,
    };
    log::warn!(
        "[DROP] N32-f request in TLS mode from peer SEPP [{}] in the JSON form of an older seppd: \
         that SEPP must be upgraded",
        peer.receiver
    );
    send_error(
        400,
        "Bad Request",
        "In TLS mode N32-f has the HTTP request itself (TS 29.573 §5.3.3.1): the sending SEPP \
         must be upgraded",
        Some("INVALID_MSG_FORMAT"),
    )
}

/// `POST /n32c-handshake/v1/n32f-terminate` — N32-f context termination
/// (TS 29.573 §5.2.4, response body `N32fContextInfo` per §6.1.5.2).
///
/// Deletes the addressed N32-f context **and its keys**: the key hierarchy lives
/// inside `SeppNode::n32f_security`, so clearing that `Option` is the deletion.
/// `handshake_state` is reset too, so a later N32-f message cannot ride a context
/// whose keys are gone.
///
/// Deliberately NOT `node_remove`. TS 29.573 §5.2.4 terminates an
/// `n32fContextId`, not the peer: the peer's N32-c API root and negotiated
/// capabilities are provisioning state that must survive an N32-f teardown, or a
/// re-handshake could not find its own peer configuration. Terminating a context
/// is routine; de-provisioning a peer is not.
///
/// An unknown `n32fContextId` is 404 rather than a silent success — the peer
/// asked us to destroy keys, and letting it believe we did when we never held
/// them is exactly the wrong answer for a border function.
///
/// The answer has the id that the peer gave the context (#2957).
fn handle_n32f_terminate(body: &str, request: &HttpRequest) -> HttpResponse {
    let json: serde_json::Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(e) => {
            return send_error(
                400,
                "Bad Request",
                &format!("Malformed N32fContextInfo: {}", json_error(&e)),
                Some("MANDATORY_IE_INCORRECT"),
            )
        }
    };
    let Some(context_id) = json
        .get("n32fContextId")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    else {
        return send_error(
            400,
            "Bad Request",
            "n32fContextId is mandatory",
            Some("MANDATORY_IE_MISSING"),
        );
    };

    let ctx = sepp_self();
    let found = {
        // Guard scoped so it drops before node_update takes the write lock.
        let context = match ctx.read() {
            Ok(c) => c,
            Err(_) => {
                return send_error(
                    500,
                    "Internal Server Error",
                    "SEPP context lock poisoned",
                    None,
                )
            }
        };
        context.node_find_by_n32f_context_id(context_id)
    };
    // #2076: only the SEPP whose context it is tears it down, before its keys go.
    // #2096 (R30 on #2092): and another peer's context is answered exactly as an
    // unknown one, so the answer does not tell a peer which context ids exist.
    // #2112: through the same code, too. The binding check is the quiet
    // `peer_binding`: no refusal is built and nothing is logged at WARN, so the
    // two cases take the same path and leave the same log line, and a peer
    // cannot fill the log by asking about other peers' contexts.
    let Some(node) =
        found.filter(|node| peer_binding(request, &node.receiver) == PeerBinding::Bound)
    else {
        log::debug!(
            "n32f-terminate of {} answered 404: the calling SEPP has no N32-f \
             context with that id",
            logged_id(context_id)
        );
        return send_error(
            404,
            "Not Found",
            "Unknown n32fContextId",
            Some("CONTEXT_NOT_FOUND"),
        );
    };

    let peer_context_id = node
        .context_with_id(context_id)
        .map(|security| security.peer_context_id.clone());

    // The keys go, and with them the SEQ counters and replay windows (#2087). A
    // context that another exchange replaced meanwhile is gone already.
    if let Ok(context) = ctx.read() {
        context.node_delete_context(node.id, context_id);
    }
    HANDSHAKE_CHANGED.notify_waiters();
    log::info!("N32-f context {context_id} terminated: context and keys deleted");

    HttpResponse::ok()
        .with_json_body(&serde_json::json!({ "n32fContextId": peer_context_id }))
        .unwrap_or_else(|_| HttpResponse::internal_error())
}

/// The peer SEPP that sent a request over N32-f in TLS mode, or the refusal.
///
/// TS 33.501 §13.1.2 and TS 29.573 §5.3.3.2.1: the N32-f connection belongs to
/// the N32-c context whose peer FQDN the verified client certificate names. That
/// context must be established with TLS. `named` is the sender the message states
/// about itself, if any. It is no proof of anything: it only chooses between
/// several SEPPs that one certificate names (the NOTE of §5.3.3.2.1), and one
/// that the certificate does not name is refused.
///
/// With no verified client certificate the request is refused under the
/// `production` SBI profile; under `dev` (lab) `named` is taken, as #2076 does
/// for N32-c.
///
/// Reads nothing of the message but `named`, so every receive path can call it.
/// Every refusal is 403 `CONTEXT_NOT_FOUND` (Table 5.3.3.4-1) with one text; the
/// log has the reason.
fn n32f_tls_peer(
    request: &HttpRequest,
    named: Option<&str>,
) -> Result<SeppNode, Box<HttpResponse>> {
    find_n32f_tls_peer(request, named).map_err(|reason| {
        log::warn!(
            "[DROP] N32-f message in TLS mode: {reason} (stated sender [{}], certificate \
             names {:?})",
            named.map_or("none", logged_fqdn),
            request.peer_cert_dns_sans
        );
        Box::new(send_error(
            403,
            "Forbidden",
            "No established N32-c context with TLS for the sending SEPP",
            Some("CONTEXT_NOT_FOUND"),
        ))
    })
}

/// [`n32f_tls_peer`]'s decision; the error is the reason for the log.
fn find_n32f_tls_peer(
    request: &HttpRequest,
    named: Option<&str>,
) -> Result<SeppNode, &'static str> {
    let named = named
        .map(normalized_sepp_fqdn)
        .filter(|name| !name.is_empty());
    if let Some(name) = &named {
        match peer_binding_of(request, name) {
            PeerBinding::Bound => {}
            PeerBinding::NoCertificate => return Err("no verified peer SEPP certificate"),
            PeerBinding::OtherPeer => {
                return Err("the peer certificate does not name the stated sender")
            }
        }
    } else if !request.peer_cert_present {
        return Err("neither a verified peer SEPP certificate nor a stated sender");
    }
    let is_sender = |node: &SeppNode| {
        let receiver = normalized_sepp_fqdn(&node.receiver);
        match &named {
            Some(name) => receiver == *name,
            None => request.peer_cert_dns_sans.contains(&receiver),
        }
    };
    let mut contexts = sepp_self()
        .read()
        .map(|c| c.node_list())
        .unwrap_or_default()
        .into_iter()
        .filter(is_sender)
        .filter(|node| {
            node.handshake_state == crate::handshake_sm::HandshakeState::Established
                && node.negotiated_security_scheme == SecurityCapability::Tls
        });
    match (contexts.next(), contexts.next()) {
        (Some(node), None) => Ok(node),
        (None, _) => Err("no established N32-c context with TLS for this SEPP"),
        (Some(_), Some(_)) => {
            Err("the certificate names several SEPPs with a context, and no sender is stated")
        }
    }
}

/// Check that a received request is of a PLMN of `peer`, the SEPP that sent it,
/// before the target NF is contacted (TS 33.501 §5.9.3.2, §13.4.1.2.2): the
/// consumer PLMN of the access token and `3gpp-Sbi-Originating-Network-Id`,
/// which is added when it is missing and the peer has one PLMN ID. `Err` is the
/// 403. The same for every N32-f security mode.
///
/// A peer with no known PLMN ID (only under `dev`, without `--peer-plmn`) leaves
/// nothing to compare with.
fn check_originating_network(
    peer: &SeppNode,
    rec: &mut prins::ReconstructedRequest,
) -> Result<(), Box<HttpResponse>> {
    if peer.plmn_ids.is_empty() {
        log::debug!(
            "peer SEPP [{}] has no known PLMN ID: originating network not checked",
            peer.receiver
        );
        return Ok(());
    }
    let headers = rec.headers.iter().map(|(k, v)| (k.as_str(), v.as_str()));
    match network_id::check_received(headers, &peer.plmn_ids) {
        Ok(missing) => {
            rec.headers.extend(missing);
            Ok(())
        }
        Err(foreign) => {
            log::warn!(
                "[DROP] N32-f request from peer SEPP [{}], not forwarded: {}",
                peer.receiver,
                foreign.detail()
            );
            Err(Box::new(send_error(
                403,
                "Forbidden",
                foreign.detail(),
                Some(foreign.cause()),
            )))
        }
    }
}

/// The sending SEPP's part (TS 33.501 §5.9.3.2): `headers` state a serving PLMN
/// of this SEPP in `3gpp-Sbi-Originating-Network-Id`, or it is added. `Err` is
/// the answer to the NF.
fn state_originating_network(
    headers: &mut Vec<(String, String)>,
    production: bool,
) -> Result<(), Box<HttpResponse>> {
    let ctx = sepp_self();
    let Ok(context) = ctx.read() else {
        return Err(Box::new(HttpResponse::internal_error()));
    };
    let serving = &context.serving_plmn_ids;
    if serving.is_empty() && !production {
        log::debug!("no --serving-plmn: originating network not checked (dev SBI profile)");
        return Ok(());
    }
    let stated = network_id::check_sent(
        headers.iter().map(|(k, v)| (k.as_str(), v.as_str())),
        serving,
        context.originating_plmn.as_ref(),
        context.sender.as_deref(),
    );
    match stated {
        Ok(Originating::Stated) => Ok(()),
        Ok(Originating::Add(name, value)) => {
            headers.push((name, value));
            Ok(())
        }
        Ok(Originating::Unknown) if !production => {
            log::warn!(
                "sent without 3gpp-Sbi-Originating-Network-Id: several serving PLMNs and no \
                 --originating-plmn (dev SBI profile)"
            );
            Ok(())
        }
        Ok(Originating::Unknown) => {
            log::error!(
                "SBI request refused: it has no 3gpp-Sbi-Originating-Network-Id, and without \
                 one --serving-plmn or an --originating-plmn its PLMN is not known"
            );
            Err(Box::new(send_error(
                500,
                "Internal Server Error",
                "The originating PLMN of the request is not known",
                Some("SYSTEM_FAILURE"),
            )))
        }
        Err(foreign) => {
            log::warn!("SBI request refused, not forwarded: {}", foreign.detail());
            Err(Box::new(send_error(
                403,
                "Forbidden",
                foreign.detail(),
                Some(foreign.cause()),
            )))
        }
    }
}

/// A field of `metaData` in the (not yet authenticated) JWE AAD, as the
/// n32fContextId to locate the security context. Authenticity is established
/// later by AEAD decryption.
fn peek_meta_data(msg: &N32fReformattedMessage, field: &str) -> Option<String> {
    let aad = msg.reformatted_data.aad.as_ref()?;
    let bytes = crate::jose::b64url_decode(aad).ok()?;
    let block: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    block
        .get("metaData")?
        .get(field)?
        .as_str()
        .map(|s| s.to_string())
}

/// Report a message of `node` that failed verification to that SEPP
/// (TS 29.573 §5.2.5), in the background.
fn report_n32f_error(node: &SeppNode, error: &N32fUnprotectError) {
    // Not for this procedure (TS 29.573 Table 6.1.5.3.7-1, NOTE 1).
    if error.error_type == N32fErrorType::ContextNotFound {
        return;
    }
    // Issue #99: name the context the failure relates to, so a peer holding
    // several can tell which one broke: by the id that peer gave it (TS 29.573
    // §6.1.5.2.11).
    let report = error.to_error_info(
        node.n32f_security
            .as_ref()
            .map(|sec| sec.peer_context_id.as_str()),
    );
    let peer = node.receiver.clone();
    let Some(api_root) = node.peer_api_root.clone() else {
        log::warn!("No peer apiRoot for node [{peer}]; n32f-error not deliverable");
        return;
    };
    tokio::spawn(async move {
        if let Err(err) = send_n32f_error(&peer, &api_root, &report).await {
            log::warn!("n32f-error report to [{peer}] failed: {err}");
        }
    });
}

/// The request of a PRINS message, whose request line must name the target NF (TS
/// 29.573 Table 6.2.5.2.6-1). `3gpp-Sbi-Target-apiRoot` is not used between SEPPs
/// in PRINS mode (TS 29.500 §6.1.4.3.4), so it does not count.
fn with_target(
    node: &SeppNode,
    mut rec: prins::ReconstructedRequest,
) -> Result<prins::ReconstructedRequest, N32fUnprotectError> {
    let headers = rec.headers.len();
    rec.headers
        .retain(|name, _| !name.eq_ignore_ascii_case(TARGET_APIROOT));
    if let Some(target) = authority_from_url(&rec.url) {
        if is_this_sepp(&target) {
            rec.url = path_and_query_from_url(&rec.url);
        }
        return Ok(rec);
    }
    if rec.headers.len() < headers {
        log_older_form(node);
    }
    Err(N32fUnprotectError::new(
        N32fErrorType::MessageReconstructionFailed,
        Some(rec.message_id),
        "the request line has no scheme and authority of the target NF",
    ))
}

/// Say once per peer that it uses the PRINS messages of an older seppd: the target
/// NF in a header, and always a `modificationsBlock`.
fn log_older_form(node: &SeppNode) {
    let first = sepp_self()
        .read()
        .is_ok_and(|context| context.node_note_older_form(node.id));
    if first {
        log::error!(
            "Peer SEPP [{}] uses the older form of PRINS messages, which is refused: upgrade both \
             SEPPs",
            node.receiver
        );
    }
}

async fn handle_prins_message(msg: &N32fReformattedMessage) -> HttpResponse {
    // Locate the node by the context ID we allocated
    let context_id = peek_meta_data(msg, "n32fContextId");
    let find = || {
        let ctx = sepp_self();
        let context = ctx.read().ok()?;
        context.node_find_by_n32f_context_id(context_id.as_ref()?)
    };
    let node = once_handshakes_end(find).await;

    // One answer, whatever the reason: there is no PRINS context with this id
    // (TS 29.573 Table 6.2.4.2.2-2), so the peer negotiates again.
    let no_context = || {
        send_error(
            403,
            "Forbidden",
            "No established N32-f context with PRINS for this n32fContextId",
            Some("CONTEXT_NOT_FOUND"),
        )
    };
    let Some(node) = node else {
        log::error!(
            "N32-f PRINS message for unknown context [{}]",
            context_id.as_deref().map_or("none", logged_id)
        );
        return no_context();
    };

    // Enforce: the N32-c handshake with this peer must be Established and
    // PRINS must be the negotiated scheme (TS 29.573 / TS 33.501). Reject a
    // PRINS-shaped N32-f message on a peer that did not negotiate PRINS or
    // whose handshake never completed.
    if node.handshake_state != crate::handshake_sm::HandshakeState::Established {
        log::error!(
            "[DROP] N32-f PRINS message from peer [{}] with unestablished handshake ({:?})",
            node.receiver,
            node.handshake_state
        );
        return no_context();
    }
    if node.negotiated_security_scheme != SecurityCapability::Prins {
        log::error!(
            "[DROP] PRINS-shaped N32-f message from peer [{}] but negotiated scheme is {:?}",
            node.receiver,
            node.negotiated_security_scheme
        );
        return no_context();
    }

    let context_id = context_id.unwrap_or_default();
    let Some(prins_ctx) = crate::sbi_path::prins_context_with_id(node.id, &context_id) else {
        log::error!("peer [{}] has no N32-f security context", node.receiver);
        return no_context();
    };

    match prins::unprotect_message(&prins_ctx, msg).and_then(|rec| with_target(&node, rec)) {
        Ok(mut rec) => {
            if let Ok(context) = sepp_self().read() {
                context.node_confirm_context(node.id, &prins_ctx.kid);
            }
            renew_if_due(node.id, &prins_ctx);
            log::info!(
                "N32-f PRINS request verified: {} {} (peer [{}], msg_id={})",
                logged_method(&rec.method),
                logged_service(&rec.url),
                node.receiver,
                logged_id(&rec.message_id)
            );
            // The message itself is sound, so this is no N32-f error to report
            // (TS 29.573 §5.3.2.1 NOTE 1).
            if let Err(refused) = check_originating_network(&node, &mut rec) {
                return *refused;
            }
            // TS 29.573 §6.2.4.2: forward the reconstructed request to the
            // target NF, then reformat + PRINS-protect the NF's response as an
            // N32fReformattedRspMsg and return it over N32-f.
            forward_and_protect_response(node.id, &prins_ctx, rec).await
        }
        Err(e) => {
            log::error!("N32-f PRINS verification failed: {e}");
            report_n32f_error(&node, &e);

            // TS 29.573 Table 6.2.4.2.2-2: the type of the failure is in the
            // n32f-error report, not in this answer, but for a policy mismatch.
            let cause = match e.error_type {
                N32fErrorType::PolicyMismatch => "POLICY_MISMATCH",
                N32fErrorType::ContextNotFound => "CONTEXT_NOT_FOUND",
                _ => "UNSPECIFIED",
            };
            send_error(403, "Forbidden", &e.detail, Some(cause))
        }
    }
}

/// The receiving SEPP forwards the reconstructed SBI request to the target NF,
/// then reformats and PRINS-protects the NF's HTTP response as an
/// N32fReformattedRspMsg to return over N32-f (TS 29.573 §6.2.4.2). An
/// unresolvable/unreachable target yields a protected gateway-error response.
async fn forward_and_protect_response(
    peer: u64,
    prins_ctx: &prins::PrinsContext,
    rec: prins::ReconstructedRequest,
) -> HttpResponse {
    let (status, headers, body) = forward_to_target_nf(peer, &rec).await;
    let protect = |status, headers: &[(String, String)], body: Option<&[u8]>| {
        prins::protect_response_message(prins_ctx, &rec.message_id, status, headers, body)
    };
    let answer = match protect(status, &headers, body.as_deref()) {
        Err(JoseError::UnsupportedBody(reason)) => {
            log::warn!("N32-f: the answer ({status}) of the target NF is not relayed: {reason}");
            let (status, headers, body) = problem_response(
                502,
                &format!(
                    "The target NF processed the request; its answer is not relayed: {reason}"
                ),
            );
            protect(status, &headers, body.as_deref())
        }
        answer => answer,
    };
    match answer {
        Ok(reformatted) => HttpResponse::ok()
            .with_json_body(&reformatted)
            .unwrap_or_else(|_| HttpResponse::internal_error()),
        Err(e) => {
            log::error!("N32-f: failed to protect target-NF response: {e}");
            HttpResponse::internal_error()
        }
    }
}

// ============================================================================
// N32-f target policy (#1870)
// ============================================================================

/// Where the receiving SEPP may forward a reconstructed N32-f request, and how
/// (#1870, TS 33.501 §13.1.0 / §13.2, TS 29.573 §6.2).
///
/// The target apiRoot arrives from the PEER SEPP (in `3gpp-Sbi-Target-apiRoot`
/// or the request URL), so without a policy the SEPP dials whatever a foreign
/// network names: a server-side request forgery into the home PLMN, and a
/// cleartext copy of every header, the consumer's access token included.
///
/// Under [`SbiProfile::Production`] the target must be `https` and inside this
/// PLMN: a host under one of `home_domains` (the TS 23.003 §28.2 home network
/// domains of the serving PLMNs, `5gc.mnc<MNC>.mcc<MCC>.3gppnetwork.org`) or an
/// operator entry in `allowed_targets`. It is dialled with the profile CA and
/// this SEPP's SBI client certificate ([`TlsPaths`]), as every NF dials a peer.
/// Under [`SbiProfile::Dev`] any `http`/`https` target is dialled, as before.
#[derive(Debug, Clone)]
pub struct N32fForwardPolicy {
    /// The SBI security profile the forwarding follows.
    pub profile: SbiProfile,
    /// Home network domains a target host may sit under (lowercase, no dots at
    /// the ends). See [`home_network_domain`].
    pub home_domains: Vec<String>,
    /// Operator-declared targets inside this PLMN: `host`, `host:port`
    /// (`[v6]:port` for IPv6), or `.suffix` for every host under a domain.
    pub allowed_targets: Vec<String>,
    /// The TLS material for the SEPP-to-NF hop under production.
    pub tls: TlsPaths,
    /// The SBI ports a home-domain host, a bare-host entry or a `.suffix` entry
    /// is admitted on (#1870 review: not every port of a home host). A
    /// `host:port` entry names its own port. Default `[443]`, the https default
    /// port an apiRoot without a port uses (TS 29.501 §4.4.1).
    pub allowed_ports: Vec<u16>,
    /// The apiRoots of the SCPs of this PLMN, the preferred one first (`--scp`). See
    /// [`N32fForwardPolicy::hops`].
    scps: Vec<String>,
}

/// Default [`N32fForwardPolicy::allowed_ports`].
pub const DEFAULT_N32F_TARGET_PORTS: &[u16] = &[443];

impl N32fForwardPolicy {
    /// The policy for `profile` with this process's TLS paths and no targets
    /// beyond `home_domains`.
    pub fn new(
        profile: SbiProfile,
        home_domains: Vec<String>,
        allowed_targets: Vec<String>,
    ) -> Self {
        Self {
            profile,
            home_domains: home_domains
                .into_iter()
                .map(|d| d.trim_matches('.').to_ascii_lowercase())
                .filter(|d| !d.is_empty())
                .collect(),
            allowed_targets: allowed_targets
                .into_iter()
                .map(|t| t.trim().to_ascii_lowercase())
                .filter(|t| !t.is_empty())
                .collect(),
            tls: TlsPaths::from_env(),
            allowed_ports: DEFAULT_N32F_TARGET_PORTS.to_vec(),
            scps: Vec::new(),
        }
    }

    /// The same policy with the SCPs of this PLMN, which are admitted as targets. An error
    /// for one that is no apiRoot, or not https under production.
    pub fn with_scps(mut self, scps: &[String]) -> Result<Self, String> {
        for scp in scps {
            let refused = |why: &str| format!("--scp {}: {why}", target_origin(scp));
            let scp = scp.trim().trim_end_matches('/').to_string();
            let (origin, _) = split_api_root(&scp).ok_or_else(|| refused("is no apiRoot"))?;
            let (https, host, port) = parse_api_root(&origin).map_err(|e| refused(&e))?;
            self.allowed_targets
                .push(format!("{}:{port}", host.to_ascii_lowercase()));
            if self.profile.is_production() {
                self.check_target(https, &host, port)
                    .map_err(|e| refused(&e))?;
            }
            self.scps.push(scp);
        }
        Ok(self)
    }

    /// Where a request goes, one after the other until one can be reached (TS 29.500
    /// §6.10.12.3.4): the SCP that it names; the SCPs of this PLMN, if it has no target NF
    /// or has headers for an SCP to select another; the target NF itself.
    fn hops(&self, target: Option<&str>, headers: &HashMap<String, String>) -> Vec<Hop> {
        let named = indirect::named_scp(headers).map(|scp| scp.trim_end_matches('/'));
        let own = self.scps.iter().map(String::as_str);
        let own = own.filter(|_| target.is_none() || indirect::is_for_an_scp(headers));
        let mut scps: Vec<&str> = named.into_iter().collect();
        for scp in own {
            if !scps.contains(&scp) {
                scps.push(scp);
            }
        }
        let hop = |api_root: &str, is_scp| Hop {
            api_root: api_root.to_string(),
            is_scp,
        };
        let scps = scps.into_iter().map(|scp| hop(scp, true));
        scps.chain(target.map(|target| hop(target, false)))
            .collect()
    }

    /// The NF instance IDs of this SEPP: its own, and the one in the client certificate that
    /// the NFs of this PLMN see on its connections. The file is read each time, as it can be
    /// renewed.
    fn own_instance_ids(&self) -> Vec<String> {
        let of_certificate = || {
            let certs = nextgcore_sbi::tls::load_certs(self.tls.client_cert.as_deref()?).ok()?;
            nextgcore_sbi::peer_cert::nf_instance_id_from_der(certs.first()?)
        };
        let own = nextgcore_sbi::nf_instance_id::nf_instance_id(nextgcore_sbi::types::NfType::Sepp);
        let mut ids = vec![own.to_string()];
        ids.extend(of_certificate().filter(|_| self.profile.is_production()));
        // A certificate can have the URI of a service in the place of an ID.
        ids.retain(|id| !id.trim().is_empty() && !id.contains('/'));
        ids
    }

    /// Whether a target NF that an SCP is to reach is inside this PLMN. The next hop is
    /// checked by [`Self::client_for`].
    fn admits_behind_scp(&self, target: &str) -> Result<(), String> {
        if !self.profile.is_production() {
            return Ok(());
        }
        let (origin, _) = split_api_root(target).ok_or("is no apiRoot")?;
        let (https, host, port) = parse_api_root(&origin)?;
        self.check_target(https, &host, port)
    }

    /// The same policy admitting home and bare/suffix targets on `ports`
    /// instead of [`DEFAULT_N32F_TARGET_PORTS`]. An empty list keeps the default.
    pub fn with_allowed_ports(mut self, ports: Vec<u16>) -> Self {
        if !ports.is_empty() {
            self.allowed_ports = ports;
        }
        self
    }

    /// Under production, the TLS files the SEPP-to-NF hop needs must exist at
    /// startup (#1870 review), named when one does not, rather than failing on
    /// the first forward. Dev needs none.
    pub fn check_files(&self) -> Result<(), String> {
        if !self.profile.is_production() {
            return Ok(());
        }
        check_tls_files(
            "N32-f forwarding",
            &[
                ("CA (NEXTGCORE_SBI_TLS_CA)", Some(&self.tls.ca_cert)),
                (
                    "client certificate (NEXTGCORE_SBI_TLS_CLIENT_CERT)",
                    self.tls.client_cert.as_ref(),
                ),
                (
                    "client key (NEXTGCORE_SBI_TLS_CLIENT_KEY)",
                    self.tls.client_key.as_ref(),
                ),
            ],
        )
    }

    /// Whether `host:port` is a target this PLMN owns. Production only; dev
    /// admits every target.
    fn admits(&self, host: &str, port: u16) -> bool {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let under = |domain: &str| host == domain || host.ends_with(&format!(".{domain}"));
        // #1870 review: only the SBI port(s), not every port of a home host.
        let sbi_port = self.allowed_ports.contains(&port);
        if sbi_port && self.home_domains.iter().any(|d| under(d)) {
            return true;
        }
        self.allowed_targets.iter().any(|entry| {
            if let Some(suffix) = entry.strip_prefix('.') {
                return sbi_port && under(suffix.trim_end_matches('.'));
            }
            match entry.rsplit_once(':') {
                // `host:port` or `[v6]:port`; a bare IPv6 literal's last group
                // does not parse as a port unless it is bracketed.
                Some((h, p)) if (!h.contains(':') || h.ends_with(']')) => match p.parse::<u16>() {
                    Ok(p) => h == host && p == port,
                    Err(_) => sbi_port && *entry == host,
                },
                _ => sbi_port && *entry == host,
            }
        })
    }

    /// Check a peer-supplied target apiRoot and build the client for it, or say
    /// why it is refused.
    fn client_for(&self, api_root: &str) -> Result<Arc<SbiClient>, String> {
        if !self.profile.is_production() {
            // Dev: the target's own scheme and no TLS material, as before. Not
            // the peer-SEPP material `n32_client` falls back to: that is N32's.
            let config = n32_client_config(api_root, None, None)?;
            return Ok(client_pool::TARGETS.client(Key::new(&config, "dev"), || {
                n32_client_of(config).without_redirects()
            }));
        }
        let (https, host, port) = parse_api_root(api_root)?;
        self.check_target(https, &host, port)
            .map_err(|e| format!("target apiRoot {} {e}", target_origin(api_root)))?;
        let mut config = SbiClientConfig::new(&host, port)
            .with_connect_timeout(N32_CONNECT_TIMEOUT)
            .with_request_timeout(N32_REQUEST_TIMEOUT)
            .with_https();
        config.raw_body = true;
        config.ca_cert = Some(self.tls.ca_cert.clone());
        config.client_cert = self.tls.client_cert.clone();
        config.client_key = self.tls.client_key.clone();
        // The policy checks more than this target below, so it is part of the key.
        let rules = format!(
            "{:?} {:?} {:?}",
            self.home_domains, self.allowed_targets, self.allowed_ports
        );
        let key = Key::new(&config, &rules);
        Ok(client_pool::TARGETS.client(key, || self.target_client(config)))
    }

    fn target_client(&self, config: SbiClientConfig) -> SbiClient {
        // A 307/308 goes back to the consumer NF, which sends the request again
        // through its SEPP, and the new target is checked here like the first
        // one. #1915: any other target the client could choose, an alternate
        // among them, is checked against this same policy before it is dialled.
        let policy = self.clone();
        SbiClient::new(config)
            .with_target_policy(std::sync::Arc::new(
                move |t: &nextgcore_sbi::client::SbiTarget| {
                    // The client hands an IPv6 host unbracketed; admission and the
                    // allowlist use the bracketed authority form.
                    let host = if t.host.parse::<std::net::Ipv6Addr>().is_ok() {
                        format!("[{}]", t.host)
                    } else {
                        t.host.clone()
                    };
                    policy.check_target(
                        t.scheme == nextgcore_sbi::types::UriScheme::Https,
                        &host,
                        t.port,
                    )
                },
            ))
            .without_redirects()
            // As in `n32_client_of`.
            .without_overload_shedding()
    }

    /// The production admission rule for one target (#1870), shared by the
    /// first dial and every alternate (#1915): `https`, a DNS name or
    /// an IP literal, and inside this PLMN on an allowed port.
    fn check_target(&self, https: bool, host: &str, port: u16) -> Result<(), String> {
        if !https {
            return Err(
                "is not https; under the production SBI profile the SEPP forwards \
                        over TLS only (TS 33.501 §13.1.0)"
                    .to_string(),
            );
        }
        // Only a DNS name or an IP literal: userinfo, a fragment or any other
        // character is a way to make the authority mean something other than
        // the name the allowlist matched.
        let literal = host.starts_with('[') && host.ends_with(']');
        let legal = |c: char| c.is_ascii_alphanumeric() || c == '.' || c == '-';
        let well_formed = if literal {
            host[1..host.len() - 1]
                .parse::<std::net::Ipv6Addr>()
                .is_ok()
        } else {
            !host.is_empty() && host.chars().all(legal)
        };
        if !well_formed {
            return Err("has a malformed host".to_string());
        }
        if !self.admits(host, port) {
            return Err(format!(
                "is not inside this PLMN (home domains {:?}, allowed targets {:?}, ports {:?}); \
                 refusing to forward a peer-supplied target",
                self.home_domains, self.allowed_targets, self.allowed_ports
            ));
        }
        Ok(())
    }
}

/// The next hop of a request.
struct Hop {
    api_root: String,
    is_scp: bool,
}

/// `scheme://authority` and the prefix, which is empty or starts with `/`, of an apiRoot
/// (TS 29.501 §4.4.1).
fn split_api_root(api_root: &str) -> Option<(String, &str)> {
    let origin = authority_from_url(api_root)?;
    let prefix = api_root.get(origin.len()..)?.trim_end_matches('/');
    (!prefix.contains(['?', '#'])).then_some((origin, prefix))
}

/// Each `(label, path)` must be configured and an existing file (#1870 review).
fn check_tls_files(what: &str, files: &[(&str, Option<&String>)]) -> Result<(), String> {
    for (label, path) in files {
        match path {
            Some(p) if std::path::Path::new(p.as_str()).is_file() => {}
            Some(p) => {
                return Err(format!(
                    "the SBI profile is production and the {what} {label} {p} does not exist. \
                     {}",
                    nextgcore_sbi::security::LAB_PROFILE_HINT
                ))
            }
            None => {
                return Err(format!(
                    "the SBI profile is production and no {what} {label} is configured"
                ))
            }
        }
    }
    Ok(())
}

/// The TS 23.003 §28.2 home network domain of `plmn`:
/// `5gc.mnc<MNC>.mcc<MCC>.3gppnetwork.org`, a two-digit MNC padded to three.
pub fn home_network_domain(plmn: &PlmnId) -> String {
    format!("5gc.mnc{:03}.mcc{:03}.3gppnetwork.org", plmn.mnc, plmn.mcc)
}

static N32F_FORWARD_POLICY: std::sync::RwLock<Option<N32fForwardPolicy>> =
    std::sync::RwLock::new(None);

/// Install the N32-f target policy (called once from `main`).
pub fn set_n32f_forward_policy(policy: N32fForwardPolicy) {
    *N32F_FORWARD_POLICY
        .write()
        .unwrap_or_else(|e| e.into_inner()) = Some(policy);
}

/// The installed policy, or the resolved profile's with the serving PLMNs'
/// home domains when none was installed. Never "anything goes" by default.
fn n32f_forward_policy() -> N32fForwardPolicy {
    if let Some(p) = N32F_FORWARD_POLICY
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
    {
        return p;
    }
    let home_domains = sepp_self()
        .read()
        .map(|c| c.serving_plmn_ids.iter().map(home_network_domain).collect())
        .unwrap_or_default();
    N32fForwardPolicy::new(SbiProfile::resolve(), home_domains, Vec::new())
}

/// The fields of one connection (RFC 9110 §7.6.1), the client certificate that a
/// proxy saw on one, and the length, which is computed again. They are not relayed
/// in either direction.
fn is_connection_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "content-length"
            | "x-forwarded-client-cert"
    ) || name.starts_with(':')
}

/// Request headers that a SEPP does not copy onto the next hop (#1870): the
/// connection's own, the proxy credentials, and the SEPP routing header.
///
/// `Authorization` is deliberately NOT here. In roaming the consumer's access
/// token is minted by the home NRF for the home producer and carried through
/// both SEPPs to it (TS 33.501 §13.4.1.2), protected on N32-f (§13.2.4.4).
/// Stripping it would make the producer refuse every roaming request 401.
///
/// [`SENDER_SEPP`] is of older versions of seppd; `Via` has the name now.
fn is_n32f_hop_header(name: &str) -> bool {
    is_connection_header(name)
        || matches!(
            name.to_ascii_lowercase().as_str(),
            "proxy-authorization" | "proxy-authenticate" | "host" | TARGET_APIROOT | SENDER_SEPP
        )
}

/// Response headers that a SEPP does not copy onto the next hop: the
/// connection's own, the ones about a proxy, and `Alt-Svc`, which names another
/// address for the connection.
fn is_response_hop_header(name: &str) -> bool {
    is_connection_header(name)
        || matches!(
            name.to_ascii_lowercase().as_str(),
            "proxy-authenticate" | "proxy-authentication-info" | "alt-svc"
        )
}

/// `headers` without the ones `of_this_hop`, and without the fields that
/// `Connection` names (RFC 9110 §7.6.1).
fn end_to_end(
    headers: &std::collections::HashMap<String, String>,
    of_this_hop: fn(&str) -> bool,
) -> Vec<(String, String)> {
    let named: Vec<String> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("connection"))
        .flat_map(|(_, v)| v.split(',').map(|t| t.trim().to_ascii_lowercase()))
        .filter(|t| !t.is_empty())
        .collect();
    headers
        .iter()
        .filter(|(k, _)| !of_this_hop(k) && !named.contains(&k.to_ascii_lowercase()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

/// The headers of a response that this SEPP relays: every other one unchanged,
/// and this SEPP in `Via`, so that the consumer can tell a relayed error from
/// one of the SEPP (TS 29.500 §6.10.8.3).
///
/// `Location` stays as it is. The NFs here address another PLMN with
/// `3gpp-Sbi-Target-apiRoot` and not with a telescopic FQDN, so no URI of a
/// response has to be changed (TS 29.500 §6.1.4.3.3 NOTE 2).
fn relayed_response_headers(
    headers: &std::collections::HashMap<String, String>,
) -> Vec<(String, String)> {
    with_own_via(&end_to_end(headers, is_response_hop_header))
}

/// Resolve and reach the target NF for a reconstructed N32-f request, returning
/// (status, headers, body). Resolution prefers the `3gpp-Sbi-Target-apiRoot`
/// header, then the absolute URL authority. Unresolvable/unreachable targets
/// map to a synthesized problem+json response. `peer` is the node ID of the SEPP that sent it.
async fn forward_to_target_nf(
    peer: u64,
    rec: &prins::ReconstructedRequest,
) -> (u16, Vec<(String, String)>, Option<Vec<u8>>) {
    forward_to_target_nf_under(peer, rec, &n32f_forward_policy()).await
}

/// The `Via` of this SEPP on a request into its PLMN, also if it has no FQDN of its own.
fn via_into_plmn(own: Option<String>) -> String {
    own.unwrap_or_else(|| "2.0 SEPP".to_string())
}

/// [`forward_to_target_nf`] under an explicit policy (#1870), so a test can
/// drive the production path without a process-global.
async fn forward_to_target_nf_under(
    peer: u64,
    rec: &prins::ReconstructedRequest,
    policy: &N32fForwardPolicy,
) -> RelayedAnswer {
    forward_hidden(peer, rec, policy, topology_hiding().as_deref()).await
}

/// [`forward_to_target_nf_under`] with topology hiding, if there is any: the target NF
/// gets the names that it knows, and the peer the others.
async fn forward_hidden(
    peer: u64,
    rec: &prins::ReconstructedRequest,
    policy: &N32fForwardPolicy,
    hiding: Option<&topology::Hiding>,
) -> RelayedAnswer {
    let Some(hiding) = hiding else {
        return forward_as_it_is(peer, rec, policy).await;
    };
    let (headers, body) = hiding.restore_request(&rec.headers, rec.body.as_deref());
    let restored = prins::ReconstructedRequest {
        method: rec.method.clone(),
        url: hiding.restore_uri(&rec.url),
        headers,
        body,
        message_id: rec.message_id.clone(),
    };
    let target = restored.headers.iter();
    let mut target = target.filter(|(name, _)| name.eq_ignore_ascii_case(TARGET_APIROOT));
    if hiding.is_unknown(&restored.url) || target.any(|(_, to)| hiding.is_unknown(to)) {
        log::warn!("N32-f: refusing a request for a hidden name that no SEPP here made");
        return problem_response(400, "the name of the target NF is not known");
    }
    let (status, headers, body) = forward_as_it_is(peer, &restored, policy).await;
    match hiding.hide(&headers, body.as_deref()) {
        Ok((headers, body)) => (status, headers, body),
        Err(reason) => {
            log::warn!("N32-f: the answer ({status}) of the target NF is not relayed: {reason}");
            problem_response(
                502,
                &format!(
                    "The target NF processed the request; its answer is not relayed: {reason}"
                ),
            )
        }
    }
}

/// What of this PLMN is hidden from its peers, if anything is.
fn topology_hiding() -> Option<Arc<topology::Hiding>> {
    sepp_self().read().ok()?.topology.clone()
}

/// [`forward_hidden`] once the names in `rec` are those that the NFs here know.
async fn forward_as_it_is(
    peer: u64,
    rec: &prins::ReconstructedRequest,
    policy: &N32fForwardPolicy,
) -> RelayedAnswer {
    let target = rec
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(TARGET_APIROOT))
        .map(|(_, v)| v.clone())
        .or_else(|| authority_from_url(&rec.url));
    if !indirect::is_for_this_plmn(&rec.headers) {
        log::warn!("N32-f: refusing a request for another PLMN than this one");
        return problem_response(400, "the target PLMN is not this one");
    }
    if policy
        .own_instance_ids()
        .iter()
        .any(|own| names_as_sender(own, rec))
    {
        log::warn!("N32-f: refusing a request in the name of this SEPP");
        return problem_response(403, "the request is in the name of this SEPP");
    }
    let hops = policy.hops(target.as_deref(), &rec.headers);
    if hops.is_empty() {
        return problem_response(
            400,
            "the request names no target NF, and there is no SCP to select one",
        );
    }

    let path = path_and_query_from_url(&rec.url);
    let method = rec.method.to_ascii_uppercase();
    if !["GET", "POST", "PUT", "PATCH", "DELETE"].contains(&method.as_str()) {
        return problem_response(405, "unsupported method");
    }
    let mut request = HttpRequest::get("/");
    request.header.method = method;
    // #1870: hop-by-hop fields and the SEPP routing headers stay on this hop.
    for (k, v) in end_to_end(&rec.headers, is_n32f_hop_header) {
        if !k.eq_ignore_ascii_case(indirect::SCP_APIROOT) {
            request.http.set_header(k, v);
        }
    }
    // Always: an NF tells by it that the request is not one of this SEPP.
    request.http.append_header("Via", via_into_plmn(own_via()));
    let content_type = request.http.get_header("Content-Type").cloned();
    let rewritten = rec.body.as_deref().and_then(|body| {
        let writer = telescopic_writer(peer)?;
        writer.rewrite_body(content_type.as_deref()?, body, &is_foreign_host)
    });
    request.http.binary_content = match rewritten {
        Some((content_type, body)) => {
            request.http.set_header("Content-Type", content_type);
            Some(body.into())
        }
        None => rec.body.clone().map(Into::into),
    };

    let mut last = None;
    for hop in hops {
        match forward_to_hop(&hop, target.as_deref(), &path, &request, policy).await {
            Ok(answer) => return answer,
            Err(answer) => last = Some(answer),
        }
    }
    last.unwrap_or_else(|| problem_response(504, "target NF unreachable"))
}

/// Whether `rec` gives the NF instance `id` as its sender: as the requester of a discovery
/// by an SCP, in the URI, in an access token request (TS 29.510 §6.3.5.2.2) or as the
/// requester of a subscription at the NRF (§6.1.6.2.16).
fn names_as_sender(id: &str, rec: &prins::ReconstructedRequest) -> bool {
    use nextgcore_sbi::constants::discovery_header::REQUESTER_NF_INSTANCE_ID;
    use nextgcore_sbi::uri_encode::decode_form_value;
    let id = id.trim().to_ascii_lowercase();
    let names_it = |text: &str| decode_form_value(text).to_ascii_lowercase().contains(&id);
    let as_requester = rec.headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case(REQUESTER_NF_INSTANCE_ID) && names_it(value)
    });
    if as_requester || names_it(&rec.url) {
        return true;
    }
    let url = decode_form_value(&rec.url);
    let body = rec.body.as_deref().unwrap_or_default();
    // JSON is parsed first, as a character of it can be escaped.
    let json = || serde_json::from_slice::<serde_json::Value>(body).ok();
    if url.contains("/oauth2/token") {
        return names_it(&match json() {
            Some(json) => json.to_string(),
            None => String::from_utf8_lossy(body).into_owned(),
        });
    }
    url.contains("/nnrf-nfm/")
        && json().is_some_and(|json| json["reqNfInstanceId"].as_str().is_some_and(names_it))
}

/// Send `request` to `hop`. An error when it was not sent, so another one can have it.
async fn forward_to_hop(
    hop: &Hop,
    target: Option<&str>,
    path: &str,
    request: &HttpRequest,
    policy: &N32fForwardPolicy,
) -> Result<RelayedAnswer, RelayedAnswer> {
    let what = if hop.is_scp { "SCP" } else { "target NF" };
    // #1870: a peer-supplied target is checked before anything is dialled.
    let refused = |what: &str, of: &str, e: String| {
        log::warn!("N32-f: refusing {what} [{}]: {e}", target_origin(of));
        problem_response(400, &format!("bad target apiRoot: {e}"))
    };
    let mut request = request.clone();
    if let Some(target) = target.filter(|_| hop.is_scp) {
        policy
            .admits_behind_scp(target)
            .map_err(|e| refused("target NF", target, e))?;
        request.http.set_header(TARGET_APIROOT, target);
    }
    let (origin, prefix) =
        split_api_root(&hop.api_root).unwrap_or_else(|| (hop.api_root.clone(), ""));
    let client = policy
        .client_for(&origin)
        .map_err(|e| refused(what, &hop.api_root, e))?;
    request.header.uri = format!("{prefix}{path}");

    match client.send_request(request).await {
        Ok(resp) => {
            let headers = relayed_response_headers(&resp.http.headers);
            let body = body_of(&resp.http);
            Ok((resp.status, headers, body))
        }
        Err(e) => {
            log::warn!(
                "N32-f: forward to {what} [{}] failed: {e}",
                target_origin(&hop.api_root)
            );
            let answer = problem_response(504, &format!("{what} unreachable: {e}"));
            if never_sent(&e) {
                Err(answer)
            } else {
                Ok(answer)
            }
        }
    }
}

/// The status, headers and body of an answer.
type RelayedAnswer = (u16, Vec<(String, String)>, Option<Vec<u8>>);

/// For a message from the peer SEPP with the node ID `from_peer`. Set with
/// `--telescopic-fqdn`.
fn telescopic_writer(from_peer: u64) -> Option<telescopic::Writer> {
    let ctx = sepp_self();
    let context = ctx.read().ok()?;
    Some(telescopic::Writer {
        sepp: context.sender.clone()?,
        port: context.telescopic_port?,
        from_peer,
    })
}

/// Whether `host` is of another PLMN, and not itself a telescopic FQDN of this SEPP.
fn is_foreign_host(host: &str) -> bool {
    let host = normalized_sepp_fqdn(host);
    host.ends_with(".3gppnetwork.org") && crate::sbi_path::is_fqdn_in_vplmn(&host)
}

fn problem_response(status: u16, detail: &str) -> (u16, Vec<(String, String)>, Option<Vec<u8>>) {
    let body = serde_json::json!({ "status": status, "detail": detail });
    (
        status,
        vec![(
            "content-type".to_string(),
            "application/problem+json".to_string(),
        )],
        serde_json::to_vec(&body).ok(),
    )
}

/// Extract the `scheme://authority` prefix from an absolute URL, or `None` for
/// a relative path.
fn authority_from_url(url: &str) -> Option<String> {
    let (scheme, rest) = if let Some(r) = url.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = url.strip_prefix("http://") {
        ("http", r)
    } else {
        return None;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    (!authority.is_empty()).then(|| format!("{scheme}://{authority}"))
}

/// Extract the path (with query) from an absolute URL, or return a relative
/// path unchanged.
fn path_and_query_from_url(url: &str) -> String {
    match url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
    {
        Some(rest) => match rest.find(['/', '?']) {
            Some(idx) if rest[idx..].starts_with('?') => format!("/{}", &rest[idx..]),
            Some(idx) => rest[idx..].to_string(),
            None => "/".to_string(),
        },
        None => url.to_string(),
    }
}

// ============================================================================
// Client side (initiator)
// ============================================================================

/// Parse "http(s)://host:port" into (https, host, port)
fn parse_api_root(api_root: &str) -> Result<(bool, String, u16), String> {
    let (https, rest) = if let Some(r) = api_root.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = api_root.strip_prefix("http://") {
        (false, r)
    } else {
        return Err("Unsupported apiRoot scheme".to_string());
    };
    let rest = rest.trim_end_matches('/');
    let (host, port) = match rest.rsplit_once(':') {
        Some((h, p)) => (
            h.to_string(),
            p.parse::<u16>().map_err(|e| format!("bad port: {e}"))?,
        ),
        None => (rest.to_string(), if https { 443 } else { 80 }),
    };
    Ok((https, host, port))
}

static N32_CLIENT_TLS: std::sync::RwLock<Option<N32TlsConfig>> = std::sync::RwLock::new(None);

/// Install the TLS material this SEPP presents when it dials a PEER SEPP
/// (called once from `main` when `--tls` is set). A call site that has no
/// config of its own, the n32f-error report and the SBI-side forward among
/// them, then still presents the SEPP's client certificate on an `https` peer
/// instead of dialling without one (#1870).
pub fn set_n32_client_tls(tls: Option<N32TlsConfig>) {
    *N32_CLIENT_TLS.write().unwrap_or_else(|e| e.into_inner()) = tls;
}

/// A client for the PEER SEPP `peer_fqdn` at `api_root`, with `tls` or, when the
/// caller has none, the installed [`set_n32_client_tls`] material. Over `https`
/// the server certificate must name `peer_fqdn`, not only the host of
/// `api_root`: a SEPP is the FQDN its certificate names (TS 33.310 §6.1.4a).
fn n32_client(
    peer_fqdn: &str,
    api_root: &str,
    tls: Option<&N32TlsConfig>,
) -> Result<SbiClient, String> {
    peer_client_config(peer_fqdn, api_root, tls).map(n32_client_of)
}

/// The [`n32_client`] for the N32-f messages to a peer SEPP, kept for the next one
/// (TS 29.500 §6.1.4.3.4). In TLS mode a redirect is the consumer NF's to follow,
/// through this SEPP.
fn n32f_client(
    peer_fqdn: &str,
    api_root: &str,
    tls: Option<&N32TlsConfig>,
    mode: SecurityCapability,
) -> Result<Arc<SbiClient>, String> {
    let config = peer_client_config(peer_fqdn, api_root, tls)?;
    let key = Key::new(&config, &format!("{mode:?}"));
    Ok(client_pool::PEERS.client(key, || {
        let client = n32_client_of(config);
        if mode == SecurityCapability::Tls {
            client.without_redirects()
        } else {
            client
        }
    }))
}

fn peer_client_config(
    peer_fqdn: &str,
    api_root: &str,
    tls: Option<&N32TlsConfig>,
) -> Result<SbiClientConfig, String> {
    let installed;
    let tls = match tls {
        Some(t) => Some(t),
        None => {
            installed = N32_CLIENT_TLS
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            installed.as_ref()
        }
    };
    n32_client_config(api_root, tls, Some(peer_fqdn))
}

/// The settings of a client for `api_root` presenting exactly `tls` (none when `None`). The
/// server certificate is verified as `server_name`, else as the host.
fn n32_client_config(
    api_root: &str,
    tls: Option<&N32TlsConfig>,
    server_name: Option<&str>,
) -> Result<SbiClientConfig, String> {
    let (https, host, port) = parse_api_root(api_root)?;
    let mut config = SbiClientConfig::new(&host, port)
        .with_connect_timeout(N32_CONNECT_TIMEOUT)
        .with_request_timeout(N32_REQUEST_TIMEOUT);
    config.raw_body = true;
    if https {
        config = config.with_https();
        config.revocation = tls.map(|t| t.revocation.clone()).unwrap_or_default();
        if let Some(name) = server_name {
            config = config.with_tls_server_name(normalized_sepp_fqdn(name));
        }
        if let Some(tls_cfg) = tls {
            // mTLS: present our client certificate to the peer SEPP
            config.client_cert = tls_cfg.client_cert.clone();
            config.client_key = tls_cfg.client_key.clone();
            config.ca_cert = tls_cfg.ca_cert.clone();
        }
        // TS 33.501 §13.1.2: only the CA of this peer, when it has its own.
        if let Some(ca) = server_name.and_then(|name| peer_policy().ca_of(name).map(String::from)) {
            config.ca_cert = Some(ca);
        }
    }
    Ok(config)
}

/// The requests behind it are many consumers' to many producers: a 503 of one
/// producer must not hold back the others. The consumer abates itself (TS 29.500
/// §6.4), as it gets the answer.
fn n32_client_of(config: SbiClientConfig) -> SbiClient {
    SbiClient::new(config).without_overload_shedding()
}

async fn post_json(client: &SbiClient, path: &str, body: String) -> Result<(u16, String), String> {
    post_n32(client, path, body)
        .await
        .map_err(|e| format!("N32 request to {path} failed: {e}"))
}

async fn post_n32(client: &SbiClient, path: &str, body: String) -> Result<(u16, String), SbiError> {
    let response = send_n32(client, path, body).await?;
    Ok((response.status, response.http.content.unwrap_or_default()))
}

async fn send_n32(client: &SbiClient, path: &str, body: String) -> Result<HttpResponse, SbiError> {
    let mut request = HttpRequest::post(path);
    request.http.set_content(body);
    request.http.set_header("Content-Type", "application/json");
    client.send_request(request).await
}

/// Outcome of a completed N32-c handshake
#[derive(Debug, Clone)]
pub struct HandshakeOutcome {
    pub node_id: u64,
    pub security: SecurityCapability,
}

/// Register the consumer-facing N32-f forwarding client for a node whose
/// N32-c handshake just completed, so the SBI server can forward outbound
/// VPLMN requests to this peer SEPP. Idempotent.
fn register_n32f_client_for_node(node: &SeppNode, tls_enabled: bool) {
    let Some(api_root) = node.peer_api_root.as_deref() else {
        log::error!(
            "[{}] handshake complete, but no --peer-sepp gives the address of this peer SEPP: it \
             can send requests, this SEPP can send it none",
            node.receiver
        );
        return;
    };
    match parse_api_root(api_root) {
        Ok((https, host, port)) => {
            crate::sbi_path::register_n32f_client(
                node.id,
                &node.receiver,
                &host,
                port,
                https || tls_enabled,
                node.negotiated_security_scheme,
            );
        }
        Err(e) => log::warn!(
            "[{}] cannot register N32-f client (bad apiRoot [{}]): {e}",
            node.receiver,
            target_origin(api_root)
        ),
    }
}

/// Why a handshake that this SEPP started did not end in a context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandshakeError {
    /// One of the SEPPs does not allow it (`NEGOTIATION_NOT_ALLOWED`,
    /// `REQUESTED_PARAM_MISMATCH`), which only a change of its configuration or an
    /// upgrade can change.
    NotAllowed(String),
    Failed(String),
}

impl HandshakeError {
    /// The peer SEPP answered `exchange` with an error.
    fn rejected(exchange: &str, status: u16, body: &str) -> Self {
        let cause = stated_cause(body);
        let text = format!("{exchange} rejected by peer: HTTP {status}, cause {cause}");
        let refusal = [(403, NOT_ALLOWED), (409, PARAM_MISMATCH)];
        if refusal.contains(&(status, cause.as_str())) {
            Self::NotAllowed(text)
        } else {
            Self::Failed(text)
        }
    }
}

impl From<String> for HandshakeError {
    fn from(text: String) -> Self {
        Self::Failed(text)
    }
}

impl From<ExchangeParamsError> for HandshakeError {
    fn from(error: ExchangeParamsError) -> Self {
        match error {
            ExchangeParamsError::Mismatch(text) => Self::NotAllowed(text),
            other => Self::Failed(other.to_string()),
        }
    }
}

impl From<&str> for HandshakeError {
    fn from(text: &str) -> Self {
        Self::Failed(text.to_string())
    }
}

impl std::fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAllowed(text) | Self::Failed(text) => f.write_str(text),
        }
    }
}

/// Whether the peer SEPP refused an exchange because it goes on with its own.
fn refused_as_crossing(status: u16, body: &str) -> bool {
    status == 409 && [CAPABILITY_ONGOING, PARAMS_COLLISION].contains(&stated_cause(body).as_str())
}

/// The outcome of the handshake that the peer SEPP goes on with, the first one
/// after this SEPP's own, which began with the node as in `before`.
///
/// If the peer completed one shortly before that, it may be that one: the peer goes
/// on with it until it has read the answer. Then the wait for a later one is short.
async fn handshake_of_peer(before: &SeppNode) -> Result<HandshakeOutcome, HandshakeError> {
    let maybe_that_one = !before.needs_handshake()
        && before
            .completed_by_peer
            .is_some_and(|at| at.elapsed() < N32_REQUEST_TIMEOUT);
    let limit = if maybe_that_one {
        NEW_CONTEXT_WAIT
    } else {
        PEER_HANDSHAKE_WAIT
    };
    wait_for_node(before.id, limit, |node| node.handshakes > before.handshakes)
        .await
        .or_else(|| {
            let node = sepp_self().read().ok()?.node_find(before.id)?;
            (maybe_that_one && !node.needs_handshake()).then_some(node)
        })
        .map(|node| HandshakeOutcome {
            node_id: node.id,
            security: node.negotiated_security_scheme,
        })
        .ok_or_else(|| "the peer SEPP refused this handshake for its own, which did not end".into())
}

/// Drive the full N32-c handshake against a peer SEPP:
/// exchange-capability, then (when PRINS is selected) exchange-params with
/// N32-f context-ID exchange and session-key derivation. If the peer refuses it
/// because its own handshake goes on, the outcome is that of the peer's.
pub async fn initiate_n32c_handshake(
    peer_fqdn: &str,
    peer_api_root: &str,
    tls: Option<&N32TlsConfig>,
) -> Result<HandshakeOutcome, HandshakeError> {
    let node_id = configure_peer(peer_fqdn, peer_api_root)?.id;
    let (exchange, mut node) = OwnExchange::begin(node_id)
        .ok_or("the last N32-c exchange with this peer is not finished")?;
    let before = node.clone();

    // --- Phase 1: exchange-capability ---
    let req_data = build_security_capability_request(&mut node, false)
        .ok_or("Cannot build SecNegotiateReqData (sender configured?)")?;
    let req_json = serde_json::to_string(&SecurityCapabilityRequestJson::from(&req_data))
        .map_err(|e| e.to_string())?;

    let client = n32_client(peer_fqdn, peer_api_root, tls)?.with_tls_exporter_secret();
    let (status, body) =
        post_json(&client, "/n32c-handshake/v1/exchange-capability", req_json).await?;
    if refused_as_crossing(status, &body) {
        drop(exchange);
        return handshake_of_peer(&before).await;
    }
    if status != 200 {
        return Err(HandshakeError::rejected(
            "exchange-capability",
            status,
            &body,
        ));
    }

    let rsp_json: SecurityCapabilityResponseJson = serde_json::from_str(&body)
        .map_err(|e| format!("bad SecNegotiateRspData: {}", json_error(&e)))?;
    let mut rsp_data =
        rsp_data_from_json(&rsp_json).map_err(|e| format!("bad SecNegotiateRspData: {e}"))?;
    // TS 33.501 §5.9.3.2: the answering SEPP may represent the PLMN IDs it
    // lists, or the handshake fails and nothing of the answer is stored.
    let refused = |refusal: PeerRefusal| {
        format!("exchange-capability answer refused: {refusal} (configured with --peer-plmn)")
    };
    let not_stored = |e: NotStored| match e {
        NotStored::Plmn(refusal) => refused(refusal),
        e => format!("the result of the handshake is not stored: {e:?}"),
    };
    rsp_data.plmn_id_list =
        authorize_peer_plmns(peer_fqdn, &rsp_data.plmn_id_list).map_err(refused)?;
    n32c_handler::handle_security_capability_response(
        &mut node,
        &req_data.supported_sec_capability_list,
        &rsp_data,
    )?;

    match node.negotiated_security_scheme {
        SecurityCapability::Tls => {
            store_capabilities(&node, false).map_err(not_stored)?;
            register_n32f_client_for_node(&node, tls.is_some());
            log::info!("[{peer_fqdn}] N32-c handshake complete: TLS");
            Ok(HandshakeOutcome {
                node_id: node.id,
                security: SecurityCapability::Tls,
            })
        }
        SecurityCapability::Prins => {
            // --- Phase 2: exchange-params (key establishment) ---
            let local_sender = {
                let ctx = sepp_self();
                let context = ctx.read().map_err(|_| "context poisoned".to_string())?;
                context.sender.clone().ok_or("sender not configured")?
            };
            let own = n32c_handler::intermediaries_of(&node.receiver);
            let params_req = SecParamExchReqData {
                sender: Some(local_sender),
                n32f_context_id: prins::generate_n32f_context_id(),
                jwe_cipher_suite_list: n32c_handler::SUPPORTED_JWE_SUITES
                    .iter()
                    .map(|s| s.to_string())
                    .collect(),
                jws_cipher_suite_list: n32c_handler::SUPPORTED_JWS_SUITES
                    .iter()
                    .map(|s| s.to_string())
                    .collect(),
                // Advertise our protection policy so the responder can negotiate
                // the dataTypeEncPolicy (TS 29.573 §6.1.5.2.4).
                protection_policy_info: Some(crate::protection_policy::policy_with(own.as_deref())),
                sec_profiles: None,
                ipx_provider_sec_info_list: n32c_handler::nodes_of(own.as_deref()),
            };
            let params_body = serde_json::to_string(&params_req).map_err(|e| e.to_string())?;
            // The keys come from the TLS connection that carries this exchange
            // (TS 29.573 §5.3.2.1).
            let path = "/n32c-handshake/v1/exchange-params";
            let answer = send_n32(&client, path, params_body)
                .await
                .map_err(|e| format!("N32 request to {path} failed: {e}"))?;
            let secret = answer.tls_exporter_secret;
            let (status, body) = (answer.status, answer.http.content.unwrap_or_default());
            if refused_as_crossing(status, &body) {
                drop(exchange);
                return handshake_of_peer(&before).await;
            }
            if status != 200 {
                return Err(HandshakeError::rejected("exchange-params", status, &body));
            }
            let params_rsp: SecParamExchRspData = serde_json::from_str(&body)
                .map_err(|e| format!("bad SecParamExchRspData: {}", json_error(&e)))?;
            n32c_handler::handle_exchange_params_response(
                &mut node,
                &params_req,
                &params_rsp,
                secret.as_ref().map(|s| s.as_bytes()),
            )?;

            store_capabilities(&node, false).map_err(not_stored)?;
            store_context(&node, false).map_err(not_stored)?;
            register_n32f_client_for_node(&node, tls.is_some());
            log::info!("[{peer_fqdn}] N32-c handshake complete: PRINS (keys established)");
            Ok(HandshakeOutcome {
                node_id: node.id,
                security: SecurityCapability::Prins,
            })
        }
        other => Err(format!("Handshake ended without security: {other:?}").into()),
    }
}

/// Why [`forward_via_n32f`] has no answer of the target NF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardError {
    /// The request did not leave this SEPP.
    NotSent(String),
    /// Nor did this one: its body has no form in a PRINS message.
    UnsupportedBody(&'static str),
    /// Nor did this one: nor has its URI.
    UnsupportedUri(&'static str),
    /// Nor did this one: its N32-f message has this many bytes, more than a peer
    /// SEPP takes.
    TooLarge(usize),
    /// The peer SEPP itself refused it, before it read the request in it: it does
    /// not have the N32-f context.
    NoContext(String),
    /// The peer SEPP takes no more messages now (429), and has not forwarded this one.
    /// After so many seconds it may take it, if it said so.
    OverRate(Option<u32>),
    /// The request was sent, and there is no answer that can be trusted: the
    /// target NF may have processed it.
    OutcomeUnknown(String),
}

impl ForwardError {
    /// The request to the peer SEPP `node` ended with `error`.
    fn of(node: &SeppNode, error: &SbiError) -> Self {
        let text = format!("N32-f request to [{}] failed: {error}", node.receiver);
        if never_sent(error) {
            Self::NotSent(text)
        } else {
            Self::OutcomeUnknown(text)
        }
    }
}

impl From<String> for ForwardError {
    fn from(text: String) -> Self {
        Self::NotSent(text)
    }
}

impl From<&str> for ForwardError {
    fn from(text: &str) -> Self {
        Self::NotSent(text.to_string())
    }
}

impl std::fmt::Display for ForwardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotSent(text) | Self::NoContext(text) | Self::OutcomeUnknown(text) => {
                f.write_str(text)
            }
            Self::UnsupportedBody(text) | Self::UnsupportedUri(text) => f.write_str(text),
            Self::TooLarge(bytes) => write!(f, "the N32-f message has {bytes} bytes"),
            Self::OverRate(_) => f.write_str("the peer SEPP takes no more messages now (429)"),
        }
    }
}

/// Whether the client failed before it handed the request to the peer. Any
/// error that is not known to be one of these counts as sent.
fn never_sent(error: &SbiError) -> bool {
    error.is_undelivered()
        || matches!(
            error,
            SbiError::TlsError(_) | SbiError::InvalidUri(_) | SbiError::OverloadShed(_)
        )
}

/// The `Retry-After` of an answer, when it is a number of seconds (RFC 9110 §10.2.3).
fn retry_after_of(answer: &HttpResponse) -> Option<u32> {
    answer
        .http
        .get_header("Retry-After")
        .and_then(|value| value.trim().parse().ok())
}

/// The `cause` in an error answer of a peer SEPP, for a log line or an error
/// text. Only what has the form of a cause: nothing else of the body is quoted.
fn stated_cause(body: &str) -> String {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|b| b.get("cause")?.as_str().map(str::to_string))
        .filter(|cause| prins::is_enumeration_value(cause))
        .unwrap_or_else(|| "none".to_string())
}

/// The target NF's answer in the peer SEPP's answer to a PRINS request
/// (TS 29.573 §6.2.4.2). Integrity protection covers all attributes on N32-f
/// (TS 33.501 §5.9.3.3), so only a `200` with a valid protected message is an
/// answer of the target NF. Another status is an error of the peer SEPP or of an
/// intermediary. An invalid `200` is reported to the peer SEPP, by its message
/// ID or, when it has none, by the `request_id` it answers.
///
/// `prins_ctx` is the context the request was protected with, as the handshake
/// can be renewed meanwhile. Its replay window is shared by key ID, not a copy.
fn prins_answer(
    node: &SeppNode,
    prins_ctx: &prins::PrinsContext,
    (request_id, call): (String, Option<ApiCall>),
    status: u16,
    body: &str,
) -> Result<HttpResponse, ForwardError> {
    let unknown = |text: String| {
        ForwardError::OutcomeUnknown(format!("N32-f answer of [{}]: {text}", node.receiver))
    };
    if status != 200 {
        let cause = stated_cause(body);
        // The 403 of a target NF is in a protected message, in a 200.
        if status == 403 && cause == NO_CONTEXT {
            return Err(ForwardError::NoContext(format!(
                "the peer SEPP [{}] does not have the N32-f context",
                node.receiver
            )));
        }
        return Err(unknown(format!("HTTP {status}, cause {cause}")));
    }
    let answer = serde_json::from_str::<N32fReformattedMessage>(body)
        .map_err(|_| {
            N32fUnprotectError::new(
                N32fErrorType::IntegrityCheckFailed,
                None,
                "the answer is not a protected message",
            )
        })
        .and_then(|msg| {
            prins::unprotect_response_message(prins_ctx, &msg, &request_id, call.as_ref())
        });
    match answer {
        Ok(rec) => {
            let mut restored = HttpResponse::with_status(rec.status_code);
            for (name, value) in rec.headers {
                restored.http.set_header(name, value);
            }
            if let Some(body) = rec.body {
                restored.http.content = String::from_utf8(body.clone()).ok();
                restored.http.binary_content = Some(body.into());
            }
            Ok(restored)
        }
        Err(mut e) => {
            e.message_id = e.message_id.or(Some(request_id));
            report_n32f_error(node, &e);
            Err(unknown(e.to_string()))
        }
    }
}

/// This SEPP in a `Via` header (TS 29.500 Table 5.2.2.2-2).
fn own_via() -> Option<String> {
    let context = sepp_self();
    let context = context.read().ok()?;
    Some(format!("2.0 SEPP-{}", context.sender.as_deref()?))
}

/// `headers` with this SEPP added to `Via`.
fn with_own_via(headers: &[(String, String)]) -> Vec<(String, String)> {
    let mut headers = headers.to_vec();
    if let Some(own) = own_via() {
        match headers
            .iter_mut()
            .find(|(name, _)| name.eq_ignore_ascii_case("via"))
        {
            Some((_, via)) => *via = format!("{via}, {own}"),
            None => headers.push(("via".to_string(), own)),
        }
    }
    headers
}

/// The apiRoot of the target NF of a request to a peer SEPP, with its prefix.
fn target_of(url: &str, headers: &[(String, String)]) -> Result<String, ForwardError> {
    headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(TARGET_APIROOT))
        .map(|(_, value)| value.trim().trim_end_matches('/').to_string())
        .or_else(|| authority_from_url(url))
        .filter(|target| authority_from_url(target).is_some())
        .ok_or_else(|| "no apiRoot of the target NF".into())
}

/// The apiRoot of the peer SEPP by its FQDN, which stands in the request URI when the
/// request names no target NF (TS 29.500 §6.10.12.3.3).
fn api_root_of_peer(node: &SeppNode, dialled: &str) -> String {
    let fqdn = normalized_sepp_fqdn(&node.receiver);
    match parse_api_root(dialled) {
        Ok((true, _, 443)) | Err(_) => format!("https://{fqdn}"),
        Ok((https, _, port)) => format!("{}://{fqdn}:{port}", if https { "https" } else { "http" }),
    }
}

/// Whether a request names no target NF, and an SCP of the target PLMN selects it.
fn is_without_target(url: &str, headers: &[(String, String)]) -> bool {
    target_of(url, headers).is_err() && indirect::is_for_an_scp(&headers.iter().cloned().collect())
}

/// Send a request to the peer SEPP in TLS mode: the request itself, with the
/// apiRoot of that SEPP (TS 29.573 §5.3.3.1, TS 29.500 §6.1.4.3.4). Hop-by-hop
/// headers stay here.
async fn forward_in_tls_mode(
    node: &SeppNode,
    client: &SbiClient,
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
) -> Result<HttpResponse, ForwardError> {
    let without_target = is_without_target(url, headers);
    let target = if without_target {
        api_root_of_peer(node, node.peer_api_root.as_deref().unwrap_or_default())
    } else {
        target_of(url, headers)?
    };
    let path = path_and_query_from_url(url);
    // Without the header at both SEPPs the request URI names the target NF. The
    // connection is to the peer SEPP either way.
    let by_header = target_header_negotiated(node) && !without_target;
    let mut request = HttpRequest::get(if by_header {
        path
    } else {
        format!("{target}{path}")
    });
    request.header.method = method.to_string();
    for (name, value) in end_to_end(&headers.iter().cloned().collect(), is_n32f_hop_header) {
        request.http.set_header(name, value);
    }
    if by_header {
        request.http.set_header(TARGET_APIROOT, target);
    }
    request.http.binary_content = body.map(|body| body.to_vec().into());
    client
        .send_request(request)
        .await
        .map_err(|e| ForwardError::of(node, &e))
}

/// How long the consumer NF waits for the answer to a request that is sent once
/// more, counted from its arrival: its `3gpp-Sbi-Max-Rsp-Time` (TS 29.500
/// §5.2.3.3.3, in milliseconds), and at most this.
const SEND_AGAIN_WITHIN: Duration = Duration::from_secs(10);

fn send_again_within(headers: &[(String, String)]) -> Duration {
    headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(MAX_RSP_TIME))
        .and_then(|(_, value)| value.trim().parse().ok())
        .map(Duration::from_millis)
        .map_or(SEND_AGAIN_WITHIN, |limit| limit.min(SEND_AGAIN_WITHIN))
}

/// The peer SEPP answered that it does not have the context of `node`, or the
/// PRINS context `kid`: this SEPP negotiates again ([`crate::peer_link`]). Only
/// on the word of the peer itself: over `https` the client has checked that the
/// certificate names it. Without `https` nothing shows that, and only the `dev`
/// profile goes on, as for N32-c.
fn peer_has_no_context(node: &SeppNode, api_root: &str, kid: Option<&str>) {
    let verified = parse_api_root(api_root).is_ok_and(|(https, ..)| https);
    if !verified && SbiProfile::resolve().is_production() {
        return;
    }
    if let Ok(context) = sepp_self().read() {
        match kid {
            Some(kid) => context.node_refuse_context(node.id, kid),
            None => context.node_refuse_handshake(node.id, node.handshakes),
        }
    }
    HANDSHAKE_CHANGED.notify_waiters();
}

/// The node once it has another PRINS context to send with than `refused`, before
/// `deadline`. `None` at once if the next handshake starts only after that.
async fn with_new_context(node_id: u64, refused: &str, deadline: Instant) -> Option<SeppNode> {
    let now = sepp_self().read().ok()?.node_find(node_id)?;
    let renewed = |node: &SeppNode| node.sending_context().is_some_and(|s| s.kid != refused);
    if !renewed(&now) && now.next_handshake.is_some_and(|at| at >= deadline) {
        return None;
    }
    let left = deadline.saturating_duration_since(Instant::now());
    wait_for_node(node_id, left, renewed).await
}

/// Start an exchange of new keys if `prins_ctx` has used half of its SEQ values.
fn renew_if_due(node_id: u64, prins_ctx: &prins::PrinsContext) {
    if prins_ctx.seq.renewal_due() {
        renew_context(node_id, &prins_ctx.kid);
    }
}

/// Replace the PRINS context `kid` of a node by a new handshake
/// ([`crate::peer_link`]). It stays in use until then.
pub fn renew_context(node_id: u64, kid: &str) {
    if let Ok(context) = sepp_self().read() {
        context.node_renew_context(node_id, kid);
    }
    HANDSHAKE_CHANGED.notify_waiters();
}

/// An SBI request on its way to a peer SEPP.
struct Outgoing<'a> {
    method: &'a str,
    url: &'a str,
    headers: &'a [(String, String)],
    body: Option<&'a [u8]>,
}

/// Send a request to the peer SEPP in PRINS mode, once.
async fn forward_in_prins_mode(
    node: &SeppNode,
    prins_ctx: &prins::PrinsContext,
    api_root: &str,
    request: &Outgoing<'_>,
    tls: Option<&N32TlsConfig>,
) -> Result<HttpResponse, ForwardError> {
    renew_if_due(node.id, prins_ctx);
    let msg = prins::protect_message(
        prins_ctx,
        request.method,
        request.url,
        request.headers,
        request.body,
    )
    .map_err(|e| match e {
        JoseError::UnsupportedBody(reason) => ForwardError::UnsupportedBody(reason),
        JoseError::UnsupportedUri(reason) => ForwardError::UnsupportedUri(reason),
        e => format!("PRINS protection failed: {e}").into(),
    })?;
    let id = peek_meta_data(&msg, "messageId").ok_or("PRINS message without an ID")?;
    let call = prins::call_of(&msg);
    let message = serde_json::to_string(&msg).map_err(|e| e.to_string())?;
    // The peer would refuse it as well, but nothing protects that answer.
    if message.len() > DEFAULT_MAX_REQUEST_BODY_SIZE {
        return Err(ForwardError::TooLarge(message.len()));
    }
    let client = n32f_client(&node.receiver, api_root, tls, SecurityCapability::Prins)?;
    let answer = send_n32(&client, "/n32f-forward/v1/n32f-process", message)
        .await
        .map_err(|e| ForwardError::of(node, &e))?;
    if answer.status == 429 {
        return Err(ForwardError::OverRate(retry_after_of(&answer)));
    }
    let (status, answer) = (answer.status, answer.http.content.unwrap_or_default());
    let answer = prins_answer(node, prins_ctx, (id, call), status, &answer);
    if matches!(answer, Err(ForwardError::NoContext(_))) {
        peer_has_no_context(node, api_root, Some(&prins_ctx.kid));
    }
    answer
}

/// Forward an SBI request to the peer SEPP over N32-f in the negotiated
/// security mode: PRINS (JWE/JWS), or TLS. The answer has its headers as the
/// peer SEPP sent them.
///
/// In PRINS mode a request that the peer SEPP refused because it does not have
/// the context is sent once more, in PRINS mode only, when there is a new one.
/// In TLS mode the answer goes to the consumer: nothing in it tells the peer
/// SEPP's own refusal from an answer of the target NF.
///
/// With topology hiding the peer gets other names for the NFs of this PLMN
/// ([`crate::topology`]).
pub async fn forward_via_n32f(
    node_id: u64,
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
    tls: Option<&N32TlsConfig>,
) -> Result<HttpResponse, ForwardError> {
    let Some(hiding) = topology_hiding() else {
        return send_via_n32f(node_id, method, url, headers, body, tls).await;
    };
    let url = hiding.hide_uri(url);
    let (hidden, body) = hiding
        .hide(headers, body)
        .map_err(ForwardError::UnsupportedBody)?;
    let mut answer = send_via_n32f(node_id, method, &url, &hidden, body.as_deref(), tls).await?;
    let headers: Vec<(String, String)> = answer.http.headers.drain().collect();
    let (headers, body) = hiding.restore(&headers, body_of(&answer.http).as_deref());
    answer.http.headers = headers.into_iter().collect();
    answer.http.content = body.clone().and_then(|body| String::from_utf8(body).ok());
    answer.http.binary_content = body.map(Into::into);
    Ok(answer)
}

/// [`forward_via_n32f`] of a message as the peer gets it.
async fn send_via_n32f(
    node_id: u64,
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
    tls: Option<&N32TlsConfig>,
) -> Result<HttpResponse, ForwardError> {
    let deadline = Instant::now() + send_again_within(headers);
    let node = {
        let ctx = sepp_self();
        let context = ctx.read().map_err(|_| "context poisoned".to_string())?;
        context
            .node_find(node_id)
            .ok_or_else(|| format!("No SEPP node {node_id}"))?
    };
    let api_root = node
        .peer_api_root
        .clone()
        .ok_or("no --peer-sepp gives the address of this peer SEPP")?;
    let headers = end_to_end(&headers.iter().cloned().collect(), is_connection_header);
    let headers = with_own_via(&headers);

    match node.negotiated_security_scheme {
        SecurityCapability::Prins => {
            // The request line names the target NF, not the header (TS 29.500
            // §6.1.4.3.4, TS 33.501 §13.1.1.2).
            let target = if is_without_target(url, &headers) {
                api_root_of_peer(&node, &api_root)
            } else {
                target_of(url, &headers)?
            };
            let url = format!("{target}{}", path_and_query_from_url(url));
            let mut headers = headers;
            headers.retain(|(name, _)| !name.eq_ignore_ascii_case(TARGET_APIROOT));
            let request = Outgoing {
                method,
                url: &url,
                headers: &headers,
                body,
            };
            let first = crate::sbi_path::build_prins_context(node_id)
                .ok_or("PRINS negotiated but no N32-f security context")?;
            let sent = forward_in_prins_mode(&node, &first, &api_root, &request, tls);
            let refused = match sent.await {
                Err(ForwardError::NoContext(refused)) => refused,
                answer => return answer,
            };
            let node = with_new_context(node_id, &first.kid, deadline)
                .await
                .filter(|node| node.negotiated_security_scheme == SecurityCapability::Prins)
                .ok_or(ForwardError::NoContext(refused))?;
            let second = crate::sbi_path::build_prins_context(node_id)
                .ok_or("the new N32-f context is gone again")?;
            let again = forward_in_prins_mode(&node, &second, &api_root, &request, tls);
            tokio::time::timeout_at(deadline, again)
                .await
                .unwrap_or_else(|_| {
                    Err(ForwardError::OutcomeUnknown(format!(
                        "no N32-f answer of [{}] within the time of the consumer NF",
                        node.receiver
                    )))
                })
        }
        SecurityCapability::Tls => {
            let client = n32f_client(&node.receiver, &api_root, tls, SecurityCapability::Tls)?;
            let answer = forward_in_tls_mode(&node, &client, method, url, &headers, body).await?;
            if answer.status == 403 {
                let body = body_of(&answer.http).unwrap_or_default();
                if stated_cause(&String::from_utf8_lossy(&body)) == NO_CONTEXT {
                    peer_has_no_context(&node, &api_root, None);
                }
            }
            Ok(answer)
        }
        other => Err(format!("No N32-f security established ({other:?})").into()),
    }
}

// ============================================================================
// Consumer-facing SBI server (C8)
//
// NFs in the home PLMN send outbound roaming requests to this server. It
// runs the SEPP forwarding pipeline: detect the VPLMN from the
// 3gpp-sbi-target-apiroot, select the peer SEPP for that PLMN, apply the
// negotiated N32-f protection (PRINS JWE/JWS or TLS pass-through), POST to
// the peer's /n32f-process, and relay the response back to the NF.
// ============================================================================

/// #1795: the consumer-facing SBI listener's configuration under the SBI
/// security profile. Under `production`: TLS from `policy`'s certificate paths
/// (whatever `--tls` said) and the client certificate verified against its CA
/// (TS 33.501 §13.1.0, §13.3). No access token is required OF the SEPP: the
/// token a home NF sends with a roaming request is for the remote producer,
/// which verifies it (TS 33.501 §13.4.1.2), so a SEPP that demanded one for
/// itself would refuse every request. A missing certificate is an error naming
/// it, never cleartext. Under `dev` the SEPP's own `--tls` applies, as before.
pub fn sbi_server_config(
    host: &str,
    port: u16,
    tls: Option<&N32TlsConfig>,
    profile: nextgcore_sbi::security::SbiProfile,
    policy: &nextgcore_sbi::security::SbiSecurityPolicy,
) -> Result<SbiServerConfig, String> {
    let mut config = SbiServerConfig::with_host_port(host, port).map_err(|e| e.to_string())?;
    config = config.with_interface("sbi");
    if let Some(tls_cfg) = tls {
        match (&tls_cfg.key, &tls_cfg.cert) {
            (Some(key), Some(cert)) => config = config.with_tls(key.clone(), cert.clone()),
            // The certificate of the profile is used.
            _ if profile.is_production() => {}
            _ => return Err(TLS_WITHOUT_CERTIFICATE.to_string()),
        }
    }
    let policy = nextgcore_sbi::security::SbiSecurityPolicy {
        oauth2_required: false,
        ..policy.clone()
    };
    nextgcore_sbi::security::apply_sbi_security_policy(
        config,
        profile,
        &policy,
        nextgcore_sbi::types::NfType::Sepp,
        // Only read for a token requirement, which the SEPP does not have.
        "",
    )
    .map_err(|e| format!("SBI security profile: {e}"))
}

/// #1795: N32 is never cleartext under the `production` profile: N32-c is a
/// TLS connection between the SEPPs (TS 33.501 §13.2.1), so starting an N32
/// listener without `--tls` there is a startup error, not a cleartext N32.
pub fn check_n32_transport(
    profile: nextgcore_sbi::security::SbiProfile,
    tls: Option<&N32TlsConfig>,
) -> Result<(), String> {
    let has_tls = tls.is_some_and(|t| t.key.is_some() && t.cert.is_some());
    if profile.is_production() && !has_tls {
        return Err(
            "the SBI profile is production and N32 has no TLS: N32-c is TLS between the SEPPs \
             (TS 33.501 §13.2.1). Start with --tls, --tls-cert and --tls-key. "
                .to_string()
                + nextgcore_sbi::security::LAB_PROFILE_HINT,
        );
    }
    Ok(())
}

/// Start the consumer-facing SBI server on `host:port` with `config` from
/// [`sbi_server_config`]. Returns the handle the caller stops on shutdown.
pub async fn start_sbi_server(mut config: SbiServerConfig) -> Result<SbiServer, String> {
    config.raw_body = true;
    let (host, port) = (config.addr.ip(), config.addr.port());
    let server = SbiServer::new(config);
    server
        .start(sbi_consumer_handler)
        .await
        .map_err(|e| format!("SBI server start failed: {e}"))?;
    log::info!("SEPP consumer SBI server on {host}:{port}");
    Ok(server)
}

/// Resource path of the `Nsepp_Telescopic_FQDN_Mapping` mapping document
/// (`TS29573_SeppTelescopicFqdnMapping.yaml:22-24`).
const TELESCOPIC_MAPPING_PATH: &str = "/nsepp-telescopic/v1/mapping";

/// `GetTelescopicMapping` (`GET /nsepp-telescopic/v1/mapping`, TS 29.573 §5.4).
///
/// The two query parameters select the two procedures, and **exactly one** must be
/// present. Both are declared optional by the schema, but §5.4.2 and §5.4.3 are
/// distinct procedures each driven by one of them: a request with neither asks
/// nothing, and a request with both asks two contradictory questions — answering
/// one of them silently would return a mapping the consumer did not unambiguously
/// request.
fn handle_telescopic_mapping(request: &HttpRequest) -> HttpResponse {
    let param = |name| {
        let value = request.http.get_param(name).map(String::as_str);
        value.filter(|v| !v.is_empty())
    };
    let foreign_fqdn = param("foreign-fqdn");
    let telescopic_label = param("telescopic-label");

    match (foreign_fqdn, telescopic_label) {
        // §5.4.2: flatten a foreign FQDN into a label under our own domain.
        (Some(fqdn), None) => {
            let sepp_domain = sepp_self()
                .read()
                .ok()
                .and_then(|c| c.sender.clone())
                .filter(|s| !s.trim().is_empty());
            let Some(sepp_domain) = sepp_domain else {
                // Without our own FQDN the consumer cannot form
                // `<label>.<seppDomain>`, so a 200 carrying only the label would be
                // an answer it cannot use.
                log::error!(
                    "telescopic mapping requested but the local SEPP FQDN is unset;                      start with --sender"
                );
                return send_error(
                    500,
                    "Internal Server Error",
                    "Local SEPP FQDN not configured (--sender), so no telescopic FQDN can be                      formed",
                    Some("SYSTEM_FAILURE"),
                );
            };
            let mapping = crate::telescopic::map_foreign_fqdn(fqdn, &sepp_domain);
            log::info!(
                "telescopic mapping: label [{}]",
                mapping.telescopic_label.as_deref().unwrap_or("")
            );
            HttpResponse::ok()
                .with_json_body(&mapping)
                .unwrap_or_else(|_| HttpResponse::internal_error())
        }
        // §5.4.3: reverse a label a sibling SEPP does not recognise.
        (None, Some(label)) => match crate::telescopic::resolve_label(label) {
            Some(fqdn) => {
                let mapping = crate::telescopic::TelescopicMapping {
                    telescopic_label: Some(label.to_string()),
                    sepp_domain: sepp_self().read().ok().and_then(|c| c.sender.clone()),
                    foreign_fqdn: Some(fqdn),
                };
                HttpResponse::ok()
                    .with_json_body(&mapping)
                    .unwrap_or_else(|_| HttpResponse::internal_error())
            }
            None => send_error(
                404,
                "Not Found",
                "No telescopic mapping for this label",
                Some("DATA_NOT_FOUND"),
            ),
        },
        _ => send_error(
            400,
            "Bad Request",
            "Exactly one of foreign-fqdn or telescopic-label is required",
            Some("MANDATORY_IE_INCORRECT"),
        ),
    }
}

/// The path of a received request with its query, if it has one.
fn path_and_query(request: &HttpRequest) -> String {
    match &request.header.query {
        Some(query) => format!("{}?{query}", request.header.uri),
        None => request.header.uri.clone(),
    }
}

/// Nnrf_NFDiscovery, whose answers have the FQDNs of NFs.
const DISCOVERY_PATH: &str = "/nnrf-disc/";

/// With `--telescopic-fqdn`: the NFs that the NRF of the other PLMN found, by telescopic
/// FQDNs (TS 33.501 §13.1.1.1 a).
fn write_telescopic_names(answer: &mut HttpResponse, peer: u64) {
    let Some(writer) = telescopic_writer(peer).filter(|_| answer.status == 200) else {
        return;
    };
    let content_type = answer.http.get_header("Content-Type").cloned();
    let body = body_of(&answer.http);
    let new = content_type
        .zip(body)
        .and_then(|(kind, body)| writer.rewrite_body(&kind, &body, &is_foreign_host));
    if let Some((_, body)) = new {
        answer.http.content = None;
        answer.http.binary_content = Some(body.into());
    }
}

/// The answer to a request with `encBlockIndex` in it (TS 29.500 §6.10.8.2).
fn refuse_enc_block_index(param: String, own_fqdn: Option<&str>) -> HttpResponse {
    let mut problem = ProblemDetails::with_status(400)
        .with_title("Bad Request")
        .with_detail("encBlockIndex is a name of N32-f, which a request must not have")
        .with_cause("OPTIONAL_IE_INCORRECT");
    problem.invalid_params = Some(vec![InvalidParam {
        param,
        reason: None,
    }]);
    let server = own_fqdn.map_or("SEPP".to_string(), |fqdn| format!("SEPP-{fqdn}"));
    HttpResponse::with_status(400)
        .with_problem(&problem)
        .with_header("Server", server)
}

/// Consumer SBI handler: forward outbound VPLMN requests through the peer
/// SEPP via N32-f, relaying the peer's response.
async fn sbi_consumer_handler(request: HttpRequest) -> HttpResponse {
    let method = request.header.method.clone();
    let uri = request.header.uri.clone();

    // TS 29.573 §5.4: the telescopic-FQDN mapping service is served to NFs in THIS
    // PLMN, so it is answered locally and must be matched before the
    // target-apiRoot check below — a mapping GET carries no target-apiRoot and would
    // otherwise be refused 400 as "not a roaming request".
    if uri.trim_end_matches('/') == TELESCOPIC_MAPPING_PATH {
        if !method.eq_ignore_ascii_case("GET") {
            return send_error(
                405,
                "Method Not Allowed",
                &format!("Only GET is allowed for {TELESCOPIC_MAPPING_PATH}"),
                Some("MANDATORY_IE_INCORRECT"),
            );
        }
        return handle_telescopic_mapping(&request);
    }

    // Liveness/local endpoints are handled by nextgcore-sbi; everything else with a
    // target-apiroot is a forwarding request.
    let target_apiroot = request
        .http
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(TARGET_APIROOT))
        .map(|(_, v): (&String, &String)| v.clone());

    // TS 33.501 §13.1.1.1 step 3: a telescopic FQDN, in the header or as the authority of the
    // request, stands for the FQDN of the target NF.
    let own_fqdn = sepp_self().read().ok().and_then(|c| c.sender.clone());
    let resolve = |api_root: &str| match &own_fqdn {
        Some(own) => telescopic::resolve_target(api_root, own),
        None => telescopic::Target::Plain,
    };
    let resolved = match (&target_apiroot, &request.header.authority) {
        (Some(target), _) => resolve(target),
        // Its port is the one of this SEPP.
        (None, Some(authority)) => {
            let host = authority
                .rsplit_once(':')
                .map_or(&authority[..], |(h, _)| h);
            resolve(&format!("https://{host}"))
        }
        (None, None) => telescopic::Target::Plain,
    };
    let target_apiroot = match resolved {
        telescopic::Target::Original(original) => Some(original),
        telescopic::Target::Plain => target_apiroot,
        telescopic::Target::Unknown => {
            log::warn!("SBI forward: a telescopic FQDN with a label that is not known");
            return send_error(
                404,
                "Not Found",
                "No NF for this telescopic FQDN",
                Some("TARGET_NF_NOT_REACHABLE"),
            );
        }
    };

    // Select the peer SEPP by the VPLMN encoded in the target-apiRoot, else by what the
    // request has for an SCP of the target PLMN (TS 29.500 §6.10.12.3.3).
    let selected = match &target_apiroot {
        Some(target) => crate::sbi_path::select_peer_for_target(target).map_err(NoPeer::Unknown),
        None => indirect::peer_for(&request.http.headers.clone().into_iter().collect()),
    };
    let node = match selected {
        Ok(node) => node,
        Err(NoPeer::NotSaid) => {
            log::debug!(
                "SBI request without target-apiRoot refused: {}",
                logged_method(&method)
            );
            return send_error(
                400,
                "Bad Request",
                "Missing 3gpp-sbi-target-apiroot (not a roaming request)",
                Some("MANDATORY_IE_INCORRECT"),
            );
        }
        Err(NoPeer::Invalid(e)) => {
            log::warn!("SBI forward: {e}");
            return send_error(400, "Bad Request", &e, Some("OPTIONAL_IE_INCORRECT"));
        }
        Err(NoPeer::Unknown(e)) => {
            log::error!("SBI forward: {e}");
            return send_error(404, "Not Found", &e, Some("TARGET_NF_NOT_REACHABLE"));
        }
    };

    if node.handshake_state != crate::handshake_sm::HandshakeState::Established {
        return send_error(
            503,
            "Service Unavailable",
            &format!("N32-c to peer [{}] not established", node.receiver),
            Some("TARGET_NF_NOT_REACHABLE"),
        );
    }

    let mut headers: Vec<(String, String)> = request
        .http
        .headers
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    if let Some(target) = target_apiroot {
        headers.retain(|(name, _)| !name.eq_ignore_ascii_case(TARGET_APIROOT));
        headers.push((TARGET_APIROOT.to_string(), target));
    }
    let production = SbiProfile::resolve().is_production();
    if let Err(refused) = state_originating_network(&mut headers, production) {
        return *refused;
    }
    let body = body_of(&request.http);
    // Not logged: the query can have subscriber identifiers in it.
    let url = path_and_query(&request);
    if let Some(param) = enc_block_index::find(&url, &headers, body.as_deref()) {
        log::warn!(
            "SBI forward {} {} refused: the JSON of the request has a member encBlockIndex",
            logged_method(&method),
            logged_service(&url)
        );
        return refuse_enc_block_index(param, own_fqdn.as_deref());
    }

    match forward_via_n32f(node.id, &method, &url, &headers, body.as_deref(), None).await {
        Ok(mut answer) => {
            log::info!(
                "SBI forward {} {} -> peer [{}] status={}",
                logged_method(&method),
                logged_service(&url),
                node.receiver,
                answer.status
            );
            let headers = relayed_response_headers(&answer.http.headers);
            answer.http.headers = headers.into_iter().collect();
            if answer.http.binary_content.is_some() {
                answer.http.content = None;
            }
            if method.eq_ignore_ascii_case("GET") && uri.starts_with(DISCOVERY_PATH) {
                write_telescopic_names(&mut answer, node.id);
            }
            answer
        }
        Err(ForwardError::UnsupportedBody(reason)) => {
            send_error(415, "Unsupported Media Type", reason, None)
        }
        Err(ForwardError::UnsupportedUri(reason)) => send_error(400, "Bad Request", reason, None),
        Err(ForwardError::TooLarge(bytes)) => {
            log::warn!(
                "SBI forward {} {} to peer [{}] refused: the N32-f message has {bytes} bytes",
                logged_method(&method),
                logged_service(&url),
                node.receiver
            );
            send_error(
                413,
                "Content Too Large",
                "The request is too large for one N32-f message in PRINS mode; it was not sent",
                None,
            )
        }
        Err(ForwardError::OverRate(retry_after)) => {
            log::debug!(
                "SBI forward {} {} to peer [{}] refused: the peer SEPP answered 429",
                logged_method(&method),
                logged_service(&url),
                node.receiver
            );
            let answer = send_error(
                429,
                "Too Many Requests",
                "The peer SEPP takes no more messages now; the request was not forwarded",
                Some("NF_CONGESTION_RISK"),
            );
            answer.with_header("Retry-After", retry_after.unwrap_or(1).to_string())
        }
        Err(ForwardError::NotSent(e) | ForwardError::NoContext(e)) => {
            log::error!(
                "SBI forward {} {} to peer [{}] failed: {e}",
                logged_method(&method),
                logged_service(&url),
                node.receiver
            );
            send_error(502, "Bad Gateway", &e, Some("TARGET_NF_NOT_REACHABLE"))
        }
        // No cause: those of TS 29.500 §5.2.7.4 for a gateway say that the
        // request was not served, which would invite a repeat of a request that
        // is not idempotent (§5.2.8). This SEPP does not repeat it either.
        Err(ForwardError::OutcomeUnknown(e)) => {
            log::error!(
                "SBI forward {} {} to peer [{}]: outcome unknown: {e}",
                logged_method(&method),
                logged_service(&url),
                node.receiver
            );
            send_error(
                502,
                "Bad Gateway",
                "No valid answer from the peer SEPP; the request may have been processed",
                None,
            )
        }
    }
}

/// POST an N32fErrorInfo report to the peer SEPP (TS 29.573 sec 6.1.5.4)
pub async fn send_n32f_error(
    peer_fqdn: &str,
    peer_api_root: &str,
    info: &N32fErrorInfo,
) -> Result<(), String> {
    let body = serde_json::to_string(info).map_err(|e| e.to_string())?;
    let client = n32_client(peer_fqdn, peer_api_root, None)?;
    let (status, _) = post_json(&client, "/n32c-handshake/v1/n32f-error", body).await?;
    if status == 204 || status == 200 {
        Ok(())
    } else {
        Err(format!("n32f-error report rejected: HTTP {status}"))
    }
}

/// Tell each peer SEPP that its N32-f context in PRINS mode ends (TS 29.573 §5.2.4), and
/// delete the contexts here. A peer that has not answered after `limit` is not waited for.
pub(crate) async fn terminate_contexts(limit: Duration) {
    let ctx = sepp_self();
    let nodes = ctx.read().map(|context| context.node_list());
    let mut calls = tokio::task::JoinSet::new();
    for node in nodes.unwrap_or_default() {
        let Some(security) = node.n32f_security else {
            continue;
        };
        calls.spawn(async move {
            let call = send_n32f_terminate(
                &node.receiver,
                node.peer_api_root.as_deref(),
                &security.peer_context_id,
            );
            let told = tokio::time::timeout(limit, call).await;
            match told.unwrap_or_else(|_| Err("no answer in time".to_string())) {
                Ok(()) => log::info!("[{}] N32-f context terminated", node.receiver),
                Err(e) => log::warn!(
                    "[{}] the peer SEPP was not told that its N32-f context ends: {e}",
                    node.receiver
                ),
            }
            if let Ok(context) = sepp_self().read() {
                context.node_delete_context(node.id, &security.local_context_id);
            }
        });
    }
    while calls.join_next().await.is_some() {}
}

async fn send_n32f_terminate(
    peer_fqdn: &str,
    peer_api_root: Option<&str>,
    peer_context_id: &str,
) -> Result<(), String> {
    let api_root = peer_api_root.ok_or("no --peer-sepp gives its address")?;
    let body = serde_json::json!({ "n32fContextId": peer_context_id }).to_string();
    let client = n32_client(peer_fqdn, api_root, None)?;
    match post_json(&client, "/n32c-handshake/v1/n32f-terminate", body).await? {
        (200, _) => Ok(()),
        (status, _) => Err(format!("HTTP {status}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sbi_path::select_peer_for_target;

    /// A GET over a real connection: the server takes the URI apart.
    async fn get(uri: &str) -> HttpResponse {
        let (_server, addr) =
            nextgcore_sbi::test_support::sbi_server_on_free_port(sbi_consumer_handler).await;
        n32_client_config(&format!("http://{addr}"), None, None)
            .map(n32_client_of)
            .unwrap()
            .send_request(HttpRequest::get(uri))
            .await
            .unwrap()
    }

    /// #100: `GET /nsepp-telescopic/v1/mapping` is routed and answers both TS 29.573
    /// §5.4 procedures. The route did not exist — a mapping GET carries no
    /// `3gpp-Sbi-Target-apiRoot`, so before this it was refused 400 as "not a
    /// roaming request".
    // The guard is held across the awaits deliberately: the whole point is that no
    // other test rewrites `context.sender` or the mapping store mid-procedure.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn the_telescopic_mapping_route_answers_both_procedures() {
        let _g = crate::context::lock_global_test_state();
        crate::sepp_context_init(16, 16);
        crate::telescopic::clear_mappings();
        if let Ok(mut c) = sepp_self().write() {
            c.set_sender("sepp.local.example.com");
        }

        // §5.4.2: foreign FQDN -> label + our domain.
        let resp = get("/nsepp-telescopic/v1/mapping?foreign-fqdn=nrf.foreign.example.com").await;
        assert_eq!(
            resp.status, 200,
            "the mapping route must be served locally, not treated as a forwarding              request; got {:?}",
            resp.http.content
        );
        let mapping: crate::telescopic::TelescopicMapping =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let label = mapping.telescopic_label.clone().expect("telescopicLabel");
        assert_eq!(
            mapping.sepp_domain.as_deref(),
            Some("sepp.local.example.com"),
            "the consumer forms <label>.<seppDomain>, so seppDomain must be present"
        );
        assert!(
            !label.contains('.'),
            "the label must be flattened to one label; got {label}"
        );

        // §5.4.3: that same label reverses to the foreign FQDN.
        let resp = get(&format!(
            "/nsepp-telescopic/v1/mapping?telescopic-label={label}"
        ))
        .await;
        assert_eq!(resp.status, 200);
        let reversed: crate::telescopic::TelescopicMapping =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(
            reversed.foreign_fqdn.as_deref(),
            Some("nrf.foreign.example.com")
        );

        // An unissued label is the procedure's own "no existing mapping" -> 404.
        let resp =
            get("/nsepp-telescopic/v1/mapping?telescopic-label=tl00000000000000000000000000000000")
                .await;
        assert_eq!(resp.status, 404);

        // Exactly one parameter: neither and both are refused.
        assert_eq!(get("/nsepp-telescopic/v1/mapping").await.status, 400);
        assert_eq!(
            get(&format!(
                "/nsepp-telescopic/v1/mapping?foreign-fqdn=nrf.foreign.example.com\
                 &telescopic-label={label}"
            ))
            .await
            .status,
            400
        );

        // Wrong method on the right path is 405, not a forwarding attempt.
        let resp = sbi_consumer_handler(HttpRequest::post("/nsepp-telescopic/v1/mapping")).await;
        assert_eq!(resp.status, 405);

        crate::telescopic::clear_mappings();
    }

    /// Only what has the form of a cause is quoted from an answer.
    #[test]
    fn only_a_cause_is_quoted_from_an_answer() {
        for (body, cause) in [
            (r#"{"cause":"CONTEXT_NOT_FOUND"}"#, "CONTEXT_NOT_FOUND"),
            (r#"{"cause":"imsi-1"}"#, "none"),
            (r#"{"cause":"001019999999999"}"#, "none"),
            (r#"{"cause":"A\nB"}"#, "none"),
            (r#"{"detail":"imsi-1"}"#, "none"),
            ("imsi-1", "none"),
        ] {
            assert_eq!(stated_cause(body), cause, "{body}");
        }
    }

    /// #100: `sender` is optional in `SecParamExchReqData`
    /// (`yaml:422-455` lists `required: [n32fContextId]` only), so a body omitting
    /// it must deserialise, and the peer must be resolvable without it.
    #[test]
    fn exchange_params_without_a_sender_deserialises_and_resolves_the_peer() {
        // Deserialising is the half that used to fail outright: a bare `String`
        // field with no `serde(default)` errors on an absent member.
        let req: SecParamExchReqData =
            serde_json::from_str(r#"{"n32fContextId":"0123456789ABCDEF"}"#)
                .expect("an omitted sender must deserialise");
        assert!(req.sender.is_none());

        // Resolution 1: an explicit sender.
        let with_sender = SecParamExchReqData {
            sender: Some("sepp.explicit.example.com".to_string()),
            ..req.clone()
        };
        assert_eq!(
            resolve_exchange_params_peer(&with_sender).as_deref(),
            Some("sepp.explicit.example.com")
        );

        // Resolution 2: with one N32-c handshake in flight, attribute to it.
        let pending = |id, fqdn| {
            let mut node = crate::context::SeppNode::new(id, fqdn);
            node.handshake_state = crate::handshake_sm::HandshakeState::WillEstablish;
            node
        };
        let inflight = pending(1, "sepp.inflight.example.com");
        assert_eq!(
            single_pending_peer(std::slice::from_ref(&inflight)).as_deref(),
            Some("sepp.inflight.example.com"),
            "exchange-params arrives on an existing N32-c association"
        );

        // An ESTABLISHED association is not a candidate — it already completed
        // parameter exchange, so a further request is a new handshake, not this one.
        let mut established = crate::context::SeppNode::new(2, "sepp.done.example.com");
        established.handshake_state = crate::handshake_sm::HandshakeState::Established;
        assert_eq!(
            single_pending_peer(&[inflight.clone(), established.clone()]).as_deref(),
            Some("sepp.inflight.example.com")
        );

        // ...but NOT with two in flight, because guessing would derive keys against
        // the wrong exporter secret and yield a silently unusable N32-f context.
        let second = pending(3, "sepp.second.example.com");
        assert_eq!(
            single_pending_peer(&[inflight.clone(), second]),
            None,
            "two candidates must be unattributable, not a coin flip"
        );

        // A configured peer with which no handshake began is not a candidate.
        let configured = crate::context::SeppNode::new(4, "sepp.configured.example.com");
        assert_eq!(
            single_pending_peer(&[configured, inflight.clone()]).as_deref(),
            Some("sepp.inflight.example.com")
        );

        // And none at all is unattributable too.
        assert_eq!(single_pending_peer(&[established]), None);
    }

    #[test]
    fn test_parse_api_root() {
        assert_eq!(
            parse_api_root("http://127.0.0.1:8443").unwrap(),
            (false, "127.0.0.1".to_string(), 8443)
        );
        assert_eq!(
            parse_api_root("https://sepp.example.com:9090/").unwrap(),
            (true, "sepp.example.com".to_string(), 9090)
        );
        assert_eq!(
            parse_api_root("https://sepp.example.com").unwrap(),
            (true, "sepp.example.com".to_string(), 443)
        );
        assert!(parse_api_root("ftp://x").is_err());
    }

    #[tokio::test]
    async fn an_n32_listener_with_tls_needs_a_certificate_and_a_key_3689() {
        let (cert, key) = (Some("/n32.crt".to_string()), Some("/n32.key".to_string()));
        for (cert, key) in [(None, None), (cert, None), (None, key)] {
            let tls = N32TlsConfig {
                cert,
                key,
                allow_insecure_no_mtls: true,
                ..Default::default()
            };
            let started = start_n32_listener("127.0.0.1", 0, Some(&tls)).await;
            assert_eq!(started.err().as_deref(), Some(TLS_WITHOUT_CERTIFICATE));
        }
    }

    #[test]
    fn test_mtls_listener_config_mapping() {
        // Verify the TLS/mTLS knobs map through to the nextgcore-sbi config
        let tls = N32TlsConfig {
            cert: Some("/tls/server.crt".into()),
            key: Some("/tls/server.key".into()),
            verify_client_cacert: Some("/tls/ca.crt".into()),
            ..Default::default()
        };
        let mut config = SbiServerConfig::with_host_port("127.0.0.1", 0).unwrap();
        config = config.with_tls(tls.key.clone().unwrap(), tls.cert.clone().unwrap());
        config.verify_client = true;
        config.verify_client_cacert = tls.verify_client_cacert.clone();

        assert_eq!(config.scheme, nextgcore_sbi::types::UriScheme::Https);
        assert!(config.verify_client);
        assert_eq!(config.verify_client_cacert.as_deref(), Some("/tls/ca.crt"));
    }

    // --- C4: mTLS is mandatory on N32-c whenever TLS is configured ---

    #[test]
    fn test_effective_client_cacert_falls_back_to_ca_cert() {
        // mTLS CA defaults to verify_client_cacert, else the server CA bundle
        let tls = N32TlsConfig {
            ca_cert: Some("/tls/peer-ca.crt".into()),
            ..Default::default()
        };
        assert_eq!(tls.effective_client_cacert(), Some("/tls/peer-ca.crt"));
        let tls2 = N32TlsConfig {
            verify_client_cacert: Some("/tls/explicit-ca.crt".into()),
            ca_cert: Some("/tls/peer-ca.crt".into()),
            ..Default::default()
        };
        assert_eq!(tls2.effective_client_cacert(), Some("/tls/explicit-ca.crt"));
    }

    #[tokio::test]
    async fn test_n32_listener_requires_mtls_when_tls_configured() {
        // TLS configured, but NO client CA and not opted out => must refuse
        // to start (N32-c MUST be mutually authenticated, TS 33.501).
        let tls = N32TlsConfig {
            cert: Some("/tls/server.crt".into()),
            key: Some("/tls/server.key".into()),
            // no verify_client_cacert, no ca_cert, allow_insecure_no_mtls=false
            ..Default::default()
        };
        let res = start_n32_listener("127.0.0.1", 0, Some(&tls)).await;
        match res {
            Err(err) => assert!(
                err.contains("requires mTLS"),
                "expected mTLS-required error, got: {err}"
            ),
            Ok(server) => {
                let _ = server.stop().await;
                panic!("listener must refuse to start without mTLS");
            }
        }
    }

    #[tokio::test]
    async fn test_n32_listener_mtls_opt_out_allowed_for_lab() {
        // Same as above but explicitly opted out => allowed (loads will fail
        // later on the bogus cert path, but the mTLS gate must not block).
        let tls = N32TlsConfig {
            cert: Some("/tls/server.crt".into()),
            key: Some("/tls/server.key".into()),
            allow_insecure_no_mtls: true,
            ..Default::default()
        };
        let res = start_n32_listener("127.0.0.1", 0, Some(&tls)).await;
        // The mTLS gate does not reject; any failure must be a TLS-load error,
        // never the "requires mTLS" gate.
        if let Err(e) = res {
            assert!(!e.contains("requires mTLS"), "mTLS gate wrongly fired: {e}");
        }
    }

    // --- C5: /n32f-process enforcement ---

    /// Ensure the shared global context is initialized. Deliberately does NOT
    /// mutate the global sender/serving-PLMN list, which other (parallel)
    /// tests rely on; these enforcement tests don't depend on a specific
    /// sender FQDN.
    fn ensure_ctx_initialized() {
        let ctx = sepp_self();
        let mut c = ctx.write().unwrap();
        if !c.is_initialized() {
            c.init(64, 256);
        }
    }

    #[tokio::test]
    async fn test_n32f_process_rejects_unestablished_prins_peer() {
        ensure_ctx_initialized();
        // Add a peer node that negotiated PRINS but is NOT established, with a
        // security context so peek-by-context-id resolves it.
        let node_id;
        {
            let ctx = sepp_self();
            let c = ctx.read().unwrap();
            let mut node = c.node_add("sepp-unestab.example.com").unwrap();
            node.negotiated_security_scheme = SecurityCapability::Prins;
            node.handshake_state = crate::handshake_sm::HandshakeState::WillEstablish;
            node.n32f_security = Some(crate::context::N32fSecurityInfo {
                seq: Default::default(),
                local_context_id: "unestab-local-ctx".to_string(),
                peer_context_id: "unestab-peer-ctx".to_string(),
                key_material: crate::n32c_handler::derive_n32f_key_material(
                    &[0u8; 64],
                    "unestab-local-ctx-unestab-peer-ctx",
                ),
                role: crate::n32c_handler::N32fRole::Responder,
                kid: "unestab-kid".to_string(),
                jwe_cipher_suite: "A256GCM".to_string(),
                jws_cipher_suite: "ES256".to_string(),
                verifying_keys: Default::default(),
                modifiable: Default::default(),
            });
            c.node_update(&node);
            node_id = node.id;
        }
        assert!(node_id > 0);

        // Craft a PRINS-shaped message whose AAD names that local context id.
        let aad = serde_json::json!({
            "metaData": { "n32fContextId": "unestab-local-ctx" }
        });
        let msg = serde_json::json!({
            "reformattedData": {
                "protected": crate::jose::b64url_encode(br#"{"alg":"dir","enc":"A256GCM"}"#),
                "aad": crate::jose::b64url_encode(&serde_json::to_vec(&aad).unwrap()),
                "iv": crate::jose::b64url_encode(&[0u8; 12]),
                "ciphertext": crate::jose::b64url_encode(b"x"),
                "tag": crate::jose::b64url_encode(&[0u8; 16])
            }
        });
        let resp = handle_n32f_process(
            &serde_json::to_string(&msg).unwrap(),
            &HttpRequest::default(),
        )
        .await;
        // Rejected at the handshake-state gate (403), not processed.
        assert_eq!(resp.status, 403, "unestablished peer must be rejected");
    }

    /// The TLS-mode sender is the SEPP of the verified certificate with an
    /// established TLS context (TS 29.573 §5.3.3.2.1); every refusal is one
    /// answer. The stated sender only chooses between names of the certificate.
    #[test]
    fn the_n32f_tls_sender_is_the_sepp_of_the_certificate() {
        let (a, b) = ("n32f-tls-a.example.com", "n32f-tls-b.example.com");
        let (idle, prins) = ("n32f-tls-idle.example.com", "n32f-tls-prins.example.com");
        for peer in [a, b, idle, prins] {
            tls_peer_with_context(peer, &format!("ctx-{peer}"));
        }
        {
            let ctx = sepp_self();
            let c = ctx.read().unwrap();
            let mut node = c.node_find_by_receiver(idle).unwrap();
            node.handshake_state = crate::handshake_sm::HandshakeState::WillEstablish;
            c.node_update(&node);
            let mut node = c.node_find_by_receiver(prins).unwrap();
            node.negotiated_security_scheme = SecurityCapability::Prins;
            c.node_update(&node);
        }
        let from = |names: &[&str], stated: Option<&str>| {
            n32f_tls_peer(&from_sepp(HttpRequest::default(), names), stated)
        };
        for (names, stated) in [
            (&[a][..], None),
            (&[a], Some("N32F-TLS-A.example.com.")),
            (&[b, a], Some(a)),
            (&["other.example.com", a], None),
        ] {
            assert_eq!(from(names, stated).unwrap().receiver, a, "{names:?}");
        }
        let mut answers = Vec::new();
        for (names, stated) in [
            (&[b][..], Some(a)),
            (&[a, b], None),
            (&["other.example.com"], None),
            (&["other.example.com"], Some("other.example.com")),
            (&[idle], None),
            (&[prins], None),
            (&[], None),
            (&[], Some(a)),
        ] {
            let refused = from(names, stated).expect_err(&format!("{names:?} {stated:?}"));
            assert_eq!(refused.status, 403);
            answers.push(refused.http.content.unwrap());
        }
        // No certificate: refused in production, the default profile here.
        assert!(SbiProfile::resolve().is_production());
        for stated in [None, Some(a)] {
            let refused = n32f_tls_peer(&HttpRequest::default(), stated).unwrap_err();
            assert_eq!(refused.status, 403);
            answers.push(refused.http.content.unwrap());
        }
        assert!(answers[0].contains("CONTEXT_NOT_FOUND"), "{}", answers[0]);
        answers.dedup();
        assert_eq!(answers.len(), 1, "one answer for every reason");
    }

    // ── issue #99: N32-f forwarding and context termination ─────────────────

    /// Register a TLS-mode peer with an N32-f security context, and return its
    /// locally-allocated context id.
    /// #2076: a request from the SEPP whose verified certificate names `fqdns`.
    fn from_sepp(mut req: HttpRequest, fqdns: &[&str]) -> HttpRequest {
        req.peer_cert_present = true;
        req.peer_cert_dns_sans = fqdns.iter().map(|f| f.to_string()).collect();
        req
    }

    fn tls_peer_with_context(receiver: &str, context_id: &str) -> u64 {
        ensure_ctx_initialized();
        let ctx = sepp_self();
        let c = ctx.read().unwrap();
        let mut node = c.node_add(receiver).unwrap();
        node.negotiated_security_scheme = SecurityCapability::Tls;
        node.handshake_state = crate::handshake_sm::HandshakeState::Established;
        node.n32f_security = Some(crate::context::N32fSecurityInfo {
            seq: Default::default(),
            local_context_id: context_id.to_string(),
            peer_context_id: format!("peer-{context_id}"),
            key_material: crate::n32c_handler::derive_n32f_key_material(&[7u8; 64], context_id),
            role: crate::n32c_handler::N32fRole::Initiator,
            kid: context_id.to_string(),
            jwe_cipher_suite: "A256GCM".to_string(),
            jws_cipher_suite: "ES256".to_string(),
            verifying_keys: Default::default(),
            modifiable: Default::default(),
        });
        let id = node.id;
        c.node_update(&node);
        id
    }

    /// The context that a handshake of the peer replaces is there for a minute:
    /// this SEPP sends with it at first, and takes messages. The answer to a
    /// request under way goes on with its SEQ values, and after that minute
    /// nothing is sent with its keys.
    #[tokio::test(start_paused = true)]
    async fn a_replaced_context_ends_after_a_minute() {
        use crate::n32c_handler::N32fDirection::Response;
        let id = tls_peer_with_context("sepp-old.example.com", "ctx-old");
        let node = || sepp_self().read().unwrap().node_find(id).unwrap();
        let mut agreed = node();
        let new = agreed.n32f_security.as_mut().unwrap();
        new.local_context_id = "ctx-new".to_string();
        new.kid = "ctx-new".to_string();
        new.seq = Default::default();
        let under_way = crate::sbi_path::prins_context_with_id(id, "ctx-old").unwrap();
        assert_eq!(under_way.next_send_seq(Response).unwrap(), 0);

        store_context(&agreed, true).unwrap();
        let sends_with = || crate::sbi_path::build_prins_context(id).unwrap().kid;
        assert_eq!(sends_with(), "ctx-old");
        tokio::time::sleep(SEND_ON_OLD_CONTEXT).await;
        assert_eq!(sends_with(), "ctx-new");
        let late = crate::sbi_path::prins_context_with_id(id, "ctx-old").unwrap();
        assert_eq!(late.next_send_seq(Response).unwrap(), 1);
        assert_eq!(under_way.next_send_seq(Response).unwrap(), 2);

        assert_eq!(OLD_CONTEXT_TIME, Duration::from_secs(60));
        tokio::time::sleep(OLD_CONTEXT_TIME - SEND_ON_OLD_CONTEXT).await;
        assert!(node().context_with_id("ctx-old").is_none());
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(node().n32f_previous.is_none());
        assert!(under_way.next_send_seq(Response).is_err());
        assert!(node().context_with_id("ctx-new").is_some());
    }

    /// Half of the SEQ values used, by either side, makes a new exchange due. The
    /// context stays in use.
    #[tokio::test]
    async fn a_context_is_renewed_when_half_of_its_messages_are_sent() {
        for (peer, id, used) in [
            ("sepp-few.example.com", "ctx-few", (1 << 31) - 2),
            ("sepp-half.example.com", "ctx-half", 1 << 31),
        ] {
            let node_id = tls_peer_with_context(peer, id);
            let find = || sepp_self().read().unwrap().node_find(node_id).unwrap();
            let mut node = find();
            node.negotiated_security_scheme = SecurityCapability::Prins;
            let at = nextgcore_sbi::test_support::refused_port();
            node.peer_api_root = Some(format!("https://localhost:{at}"));
            let seq = std::sync::Arc::new(prins::SeqState::starting_at(used));
            node.n32f_security.as_mut().unwrap().seq = seq;
            assert!(sepp_self().read().unwrap().node_update(&node));
            let url = "https://nf.example/x";
            let sent = forward_via_n32f(node_id, "GET", url, &[], None, None).await;
            assert!(matches!(sent, Err(ForwardError::NotSent(_))), "{sent:?}");
            assert_eq!(find().renewal_due, used >= 1 << 31, "{peer}");
            assert!(!find().needs_handshake());
        }
    }

    /// Without a target NF the request ends here, and the answer does not have
    /// the request in it.
    #[tokio::test]
    async fn a_tls_mode_request_needs_a_target_nf() {
        let peer = "sepp-no-target.example.com";
        tls_peer_with_context(peer, "ctx-no-target");
        let request = HttpRequest::get("/nnrf-disc/v1/nf-instances");
        let answer = n32_request_handler(from_sepp(request, &[peer])).await;
        assert_eq!(answer.status, 400, "{answer:?}");
        let body = answer.http.content.unwrap();
        assert!(body.contains("MANDATORY_IE_MISSING"), "{body}");
        assert!(!body.contains("nnrf-disc"), "{body}");
    }

    /// What is of one connection is not relayed; everything else is.
    #[test]
    fn a_relayed_response_keeps_its_end_to_end_headers() {
        let kept = [
            "location",
            "etag",
            "retry-after",
            "content-type",
            "server",
            "www-authenticate",
            "3gpp-sbi-binding",
            "3gpp-sbi-oci",
            "3gpp-sbi-target-apiroot",
            "3gpp-sbi-producer-id",
        ];
        let dropped = [
            "keep-alive",
            "x-hop",
            "content-length",
            "transfer-encoding",
            "proxy-authenticate",
            "alt-svc",
            "x-forwarded-client-cert",
        ];
        let mut headers: std::collections::HashMap<String, String> = kept
            .iter()
            .chain(&dropped)
            .map(|name| (name.to_string(), format!("value of {name}")))
            .collect();
        headers.insert("connection".to_string(), "keep-alive, X-Hop".to_string());
        let relayed: std::collections::HashMap<String, String> =
            end_to_end(&headers, is_response_hop_header)
                .into_iter()
                .collect();
        assert_eq!(relayed.len(), kept.len(), "{relayed:?}");
        for name in kept {
            assert_eq!(relayed[name], format!("value of {name}"));
        }
    }

    /// The apiRoot of an absolute URI, which is logged, has no query in it.
    #[test]
    fn an_absolute_uri_is_its_api_root_and_its_path() {
        for (url, path) in [
            ("https://udm.example:8443/x?supi=a/b", "/x?supi=a/b"),
            ("https://udm.example:8443?supi=a/b", "/?supi=a/b"),
            ("https://udm.example:8443", "/"),
        ] {
            let api_root = authority_from_url(url);
            assert_eq!(api_root.as_deref(), Some("https://udm.example:8443"));
            assert_eq!(path_and_query_from_url(url), path);
        }
    }

    #[test]
    fn the_last_sepp_of_a_via_header_is_the_sender() {
        for (via, sepp) in [
            ("2.0 SEPP-a.example", Some("a.example")),
            ("HTTP/2.0 SEPP-a.example", Some("a.example")),
            (
                "2.0 SCP-s.example, 2.0 SEPP-a.example (x)",
                Some("a.example"),
            ),
            ("2.0 SEPP-b.example, 2.0 SEPP-a.example", Some("a.example")),
            ("2.0 SCP-s.example", None),
            ("SEPP-a.example", None),
            ("", None),
        ] {
            assert_eq!(last_sepp(via), sepp, "{via}");
        }
    }

    /// **Criterion 3.** `n32f-terminate` returns `N32fContextInfo`, and deletes
    /// the context AND its keys -- the key hierarchy lives inside
    /// `n32f_security`, so clearing it is the deletion.
    ///
    /// Also asserts the follow-on property: a later N32-f message on the
    /// terminated context is rejected, so a peer cannot ride a context whose keys
    /// are gone.
    #[tokio::test]
    async fn n32f_terminate_returns_context_info_and_deletes_the_keys() {
        let node_id = tls_peer_with_context("sepp-term.example.com", "ctx-to-terminate");

        let resp = handle_n32f_terminate(
            &serde_json::json!({ "n32fContextId": "ctx-to-terminate" }).to_string(),
            &from_sepp(HttpRequest::default(), &["sepp-term.example.com"]),
        );
        assert_eq!(resp.status, 200, "TS 29.573 5.2.4 mandates 200");
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(
            body["n32fContextId"], "peer-ctx-to-terminate",
            "the response body is an N32fContextInfo with the id of the initiating SEPP (#2957)"
        );

        // The context and its keys are gone...
        {
            let ctx = sepp_self();
            let c = ctx.read().unwrap();
            let node = c.node_find(node_id).expect("the PEER must survive");
            assert!(
                node.n32f_security.is_none(),
                "the N32-f context and its key material must be deleted"
            );
            assert_eq!(
                node.handshake_state,
                crate::handshake_sm::HandshakeState::Initial,
                "the handshake must be reset so the dead context cannot be ridden"
            );
        }
        // ...and the peer itself is NOT removed: its provisioning survives an
        // N32-f teardown (see handle_n32f_terminate's docs).
        assert!(
            c_node_exists(node_id),
            "terminating a context must not de-provision the peer"
        );
        // A later message on that context id no longer resolves.
        assert!(
            {
                let ctx = sepp_self();
                let c = ctx.read().unwrap();
                c.node_find_by_n32f_context_id("ctx-to-terminate").is_none()
            },
            "the terminated context must no longer resolve"
        );
    }

    /// #2957: a replaced context can be ended too, and the answer has the id that the peer
    /// gave that one.
    #[tokio::test]
    async fn a_replaced_context_is_answered_with_its_own_id_2957() {
        const PEER: &str = "sepp-2957.example.com";
        let id = tls_peer_with_context(PEER, "ctx-2957-old");
        let mut agreed = sepp_self().read().unwrap().node_find(id).unwrap();
        let new = agreed.n32f_security.as_mut().unwrap();
        new.local_context_id = "ctx-2957-new".to_string();
        new.peer_context_id = "peer-ctx-2957-new".to_string();
        new.kid = "ctx-2957-new".to_string();
        new.seq = Default::default();
        store_context(&agreed, true).unwrap();
        for name in ["ctx-2957-old", "ctx-2957-new"] {
            let answer = handle_n32f_terminate(
                &serde_json::json!({ "n32fContextId": name }).to_string(),
                &from_sepp(HttpRequest::default(), &[PEER]),
            );
            assert_eq!(answer.status, 200, "{name}");
            let body = answer.http.content.unwrap();
            let body: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(body["n32fContextId"], format!("peer-{name}"));
        }
    }

    fn c_node_exists(id: u64) -> bool {
        let ctx = sepp_self();
        let c = ctx.read().unwrap();
        c.node_find(id).is_some()
    }

    /// An unknown context is 404, not a silent success: the peer asked us to
    /// destroy keys, and claiming we did when we never held them is the wrong
    /// answer for a border function.
    #[test]
    fn n32f_terminate_unknown_context_is_404() {
        ensure_ctx_initialized();
        let peer = from_sepp(HttpRequest::default(), &["sepp-term.example.com"]);
        let resp = handle_n32f_terminate(
            &serde_json::json!({ "n32fContextId": "ctx-never-existed" }).to_string(),
            &peer,
        );
        assert_eq!(resp.status, 404);
        // And a missing mandatory IE is 400, not 404.
        let resp = handle_n32f_terminate("{}", &peer);
        assert_eq!(resp.status, 400);
    }

    /// The reports of `peer` in the store, drained for this peer only: the
    /// store is process-wide and other tests may use it.
    fn drain_reports_of(peer: &str) -> Vec<String> {
        RECEIVED_N32F_ERRORS
            .lock()
            .unwrap()
            .get_mut(peer)
            .map(|received| std::mem::take(&mut received.reports))
            .unwrap_or_default()
            .into_iter()
            .map(|info| info.n32f_message_id)
            .collect()
    }

    fn error_report(message_id: &str, context_id: Option<&str>) -> String {
        let mut report = serde_json::json!({
            "n32fMessageId": message_id,
            "n32fErrorType": "INTEGRITY_CHECK_FAILED",
        });
        if let Some(id) = context_id {
            report["n32fContextId"] = id.into();
        }
        report.to_string()
    }

    /// #2087 (R30's audit): received n32f-error reports are bounded: past
    /// `MAX_RECEIVED_N32F_ERRORS` the oldest are dropped. The bound is per peer
    /// SEPP, so one peer's reports do not displace another's.
    ///
    /// REVERT-VERIFIED: with the bound removed, all of them are kept and the
    /// length assertion fails.
    #[test]
    fn received_n32f_errors_are_bounded_2087() {
        let (many, one) = ("sepp-2087-many.example.com", "sepp-2087-one.example.com");
        tls_peer_with_context(many, "ctx-2087-many");
        tls_peer_with_context(one, "ctx-2087-one");
        let report = |peer: &str, message_id: &str, context_id: &str| {
            handle_n32f_error_report(
                &error_report(message_id, Some(context_id)),
                &from_sepp(HttpRequest::default(), &[peer]),
            )
            .status
        };
        assert_eq!(report(one, "m-one", "ctx-2087-one"), 204);
        let n = MAX_RECEIVED_N32F_ERRORS + 10;
        for i in 0..n {
            assert_eq!(report(many, &format!("m-{i}"), "ctx-2087-many"), 204);
        }
        {
            let store = RECEIVED_N32F_ERRORS.lock().unwrap();
            assert_eq!(store[many].unlogged, n as u64 - 1, "one line is logged");
        }
        let kept = drain_reports_of(many);
        assert_eq!(kept.len(), MAX_RECEIVED_N32F_ERRORS);
        assert_eq!(kept[0], "m-10", "the oldest are dropped");
        assert_eq!(drain_reports_of(one), ["m-one"]);
    }

    /// An n32f-error report is about a context of the SEPP that sends it, by
    /// either id of that context, or it is answered as an unknown one.
    #[test]
    fn an_n32f_error_report_is_about_the_callers_context() {
        let (a, b) = ("sepp-err-a.example.com", "sepp-err-b.example.com");
        tls_peer_with_context(a, "ctx-err-a");
        tls_peer_with_context(b, "ctx-err-b");
        let report = |names: &[&str], context_id: Option<&str>| {
            let answer = handle_n32f_error_report(
                &error_report("m", context_id),
                &from_sepp(HttpRequest::default(), names),
            );
            (answer.status, answer.http.content)
        };
        for id in [Some("ctx-err-a"), Some("peer-ctx-err-a"), None] {
            assert_eq!(report(&[a], id).0, 204, "{id:?}");
            assert_eq!(drain_reports_of(a), ["m"], "{id:?}");
        }
        let unknown = report(&[b], Some("ctx-err-none"));
        assert_eq!(unknown.0, 404);
        for (names, id) in [
            (&[b][..], Some("ctx-err-a")),
            (&[b], Some("peer-ctx-err-a")),
            (&["sepp-err-other.example.com"], None),
            (&["sepp-err-other.example.com"], Some("ctx-err-a")),
        ] {
            assert_eq!(report(names, id), unknown, "{names:?} {id:?}");
        }
        // No certificate: refused in production, the default profile here.
        assert!(SbiProfile::resolve().is_production());
        for id in [None, Some("ctx-err-a")] {
            let answer = handle_n32f_error_report(&error_report("m", id), &HttpRequest::default());
            assert_eq!(answer.status, 404, "{id:?}");
        }
        assert!(drain_reports_of(a).is_empty());
        assert!(drain_reports_of(b).is_empty());
    }

    /// **#2112** (R31 on #2110), **#2137** (R42 on #2135): a foreign
    /// `n32f-terminate` takes the unknown context's path, not just its answer:
    /// the same status, body and headers, and the same log lines at the same
    /// level -- every line naming the call's context id, its caller or SEPP A,
    /// compared positively -- whether the caller holds another SEPP's
    /// certificate or (production) none. Before, the foreign case built and
    /// discarded a 403 and logged a WARN naming both SEPPs.
    ///
    /// REVERT-VERIFIED: with the filter back on `refuse_unbound_peer`, the
    /// foreign call logs a WARN naming SEPP A and the `the same log lines`
    /// assertion fails, for the other-certificate case and the no-certificate
    /// case alike.
    #[test]
    fn a_foreign_n32f_terminate_is_answered_and_logged_as_an_unknown_context_2112() {
        nextgcore_core::test_log::init();
        assert!(
            nextgcore_sbi::security::SbiProfile::resolve().is_production(),
            "the no-certificate case needs the production profile (the default)"
        );
        let a = "sepp-a-2112.example.com";
        let node_id = tls_peer_with_context(a, "2112aaaaaaaaaaaa");
        let terminate = |id: &str, from: &HttpRequest| {
            handle_n32f_terminate(
                &serde_json::json!({ "n32fContextId": id }).to_string(),
                from,
            )
        };
        // One call, and every log line naming its context id, its caller or A,
        // with those replaced so two calls compare.
        let call = |id: &str, caller: Option<&str>| {
            let from = match caller {
                Some(c) => from_sepp(HttpRequest::default(), &[c]),
                None => HttpRequest::default(),
            };
            let watches: Vec<_> = [Some(id), caller, Some(a)]
                .into_iter()
                .flatten()
                .map(nextgcore_core::test_log::watch)
                .collect();
            let r = terminate(id, &from);
            let scrub = |t: &str| {
                let t = t.replace(id, "ID").replace(a, "A");
                caller.map_or(t.clone(), |c| t.replace(c, "CALLER"))
            };
            let mut lines: Vec<String> = watches
                .iter()
                .flat_map(|w| w.records())
                .map(|l| scrub(&l))
                .collect();
            lines.sort();
            lines.dedup();
            let mut headers: Vec<(String, String)> = r
                .http
                .headers
                .iter()
                .map(|(k, v)| (k.to_ascii_lowercase(), scrub(v)))
                .collect();
            headers.sort();
            (
                r.status,
                r.http.content.as_deref().map(scrub),
                headers,
                lines,
            )
        };
        let debug_line = "DEBUG nextgcore_seppd::n32_server: n32f-terminate of ID answered 404: \
                          the calling SEPP has no N32-f context with that id";

        for (case, foreign_from, unknown_from) in [
            (
                "another SEPP's certificate",
                Some("sepp-b-2112.example.com"),
                Some("sepp-c-2112.example.com"),
            ),
            ("no certificate", None, None),
        ] {
            let foreign = call("2112aaaaaaaaaaaa", foreign_from);
            let unknown = call(&format!("2112{:012x}", case.len()), unknown_from);
            assert_eq!(foreign.0, 404, "{case}");
            assert_eq!(
                (&foreign.0, &foreign.1, &foreign.2),
                (&unknown.0, &unknown.1, &unknown.2),
                "{case}: the same status, body and headers"
            );
            assert_eq!(unknown.3, [debug_line], "{case}: one DEBUG line");
            assert_eq!(foreign.3, unknown.3, "{case}: the same log lines");
        }

        let ctx = sepp_self();
        let c = ctx.read().unwrap();
        assert!(
            c.node_find(node_id).unwrap().n32f_security.is_some(),
            "A's context is untouched"
        );
    }

    /// #2076 (R32's audit): N32-c claims are bound to the SEPP on the other end
    /// (TS 29.573 §5.2, TS 33.310 §6.1.4a). The probe: SEPP B, holding a
    /// certificate for `sepp-b.example.com`, (1) renegotiates capability as
    /// `sepp-a.example.com`, (2) sends exchange-params as SEPP A, and (3)
    /// terminates SEPP A's N32-f context. (1) and (2) are 403, (3) is the 404
    /// of an unknown context (#2096), and none changes anything: A's
    /// node keeps its negotiated scheme and its context and keys. A request
    /// with no verified certificate is refused under production. SEPP A itself
    /// (its FQDN in another case, with a trailing dot) terminates its context.
    ///
    /// REVERT-VERIFIED: with `refuse_unbound_peer` returning `None`, B's
    /// terminate is 200 and A's keys are gone. #2096: B's terminate is
    /// answered as an unknown context; with the 403 back, the body differs.
    #[tokio::test]
    async fn an_n32c_request_is_bound_to_the_peer_certificate_2076() {
        let a = "sepp-a-2076.example.com";
        let node_id = tls_peer_with_context(a, "ctx-2076");
        let from_b = |r: HttpRequest| from_sepp(r, &["sepp-b-2076.example.com"]);
        let held = || {
            let ctx = sepp_self();
            let c = ctx.read().unwrap();
            let node = c.node_find(node_id).unwrap();
            (
                node.n32f_security.is_some(),
                node.negotiated_security_scheme,
            )
        };
        let before = held();
        assert!(before.0);
        // A request of the context is under way.
        let used = crate::sbi_path::prins_context_with_id(node_id, "ctx-2076").unwrap();
        let next = || used.next_send_seq(crate::n32c_handler::N32fDirection::Response);
        assert_eq!(next().unwrap(), 0);

        let capability = serde_json::json!({
            "sender": a, "supportedSecCapabilityList": ["PRINS"],
        })
        .to_string();
        let rsp =
            handle_exchange_capability(&capability, "cid", &from_b(HttpRequest::default())).await;
        assert_eq!(rsp.status, 403, "(1) {:?}", rsp.http.content);
        let params = serde_json::json!({ "sender": a, "n32fContextId": "evil" }).to_string();
        let rsp =
            handle_exchange_params(&params, None, "cid", &from_b(HttpRequest::default())).await;
        assert_eq!(rsp.status, 403, "(2) {:?}", rsp.http.content);
        let terminate = serde_json::json!({ "n32fContextId": "ctx-2076" }).to_string();
        let rsp = handle_n32f_terminate(&terminate, &from_b(HttpRequest::default()));
        // #2096: answered exactly as an unknown context, so it reveals nothing.
        let unknown = handle_n32f_terminate(
            &serde_json::json!({ "n32fContextId": "ctx-2076" })
                .to_string()
                .replace("ctx-2076", "ctx-2096-none"),
            &from_b(HttpRequest::default()),
        );
        assert_eq!(rsp.status, 404, "(3) {:?}", rsp.http.content);
        assert_eq!(unknown.status, 404);
        assert_eq!(
            rsp.http
                .content
                .as_deref()
                .map(|c| c.replace("ctx-2076", "ID")),
            unknown
                .http
                .content
                .as_deref()
                .map(|c| c.replace("ctx-2096-none", "ID")),
            "another peer's context is answered as an unknown one"
        );
        assert_eq!(held(), before, "nothing of A's changed");
        assert_eq!(next().unwrap(), 1);

        // No verified certificate at all: refused under production (as unknown).
        if nextgcore_sbi::security::SbiProfile::resolve().is_production() {
            let rsp = handle_n32f_terminate(&terminate, &HttpRequest::default());
            assert_eq!(rsp.status, 404, "{:?}", rsp.http.content);
        }
        assert!(
            refuse_unbound_peer(&HttpRequest::default(), a, "probe").is_some()
                || !nextgcore_sbi::security::SbiProfile::resolve().is_production()
        );

        let rsp = handle_n32f_terminate(
            &terminate,
            &from_sepp(HttpRequest::default(), &["other.example.com", a]),
        );
        assert_eq!(rsp.status, 200, "{:?}", rsp.http.content);
        assert!(!held().0, "A's own terminate deletes its context");
        assert!(next().is_err(), "nothing more is sent with it");
        assert!(refuse_unbound_peer(
            &from_sepp(HttpRequest::default(), &[a]),
            "SEPP-A-2076.example.com.",
            "probe"
        )
        .is_none());
    }

    #[test]
    fn test_select_peer_for_target() {
        ensure_ctx_initialized();
        {
            let ctx = sepp_self();
            let c = ctx.read().unwrap();
            let mut node = c.node_add("sepp-vplmn.example.com").unwrap();
            node.add_plmn_id(crate::context::PlmnId::new(310, 260, 3));
            c.node_update(&node);
        }
        // A VPLMN target resolves to the peer serving that PLMN.
        let node =
            select_peer_for_target("nrf.5gc.mnc260.mcc310.3gppnetwork.org").expect("peer found");
        assert_eq!(node.receiver, "sepp-vplmn.example.com");

        // A non-3gppnetwork target is not in a VPLMN.
        assert!(select_peer_for_target("nf.local.example.com").is_err());
        // A VPLMN with no peer SEPP errors.
        assert!(select_peer_for_target("nrf.5gc.mnc999.mcc999.3gppnetwork.org").is_err());
    }

    // ------------------------------------------------------------------
    // #1870: a peer-supplied N32-f target is https, in-PLMN, and TLS-dialled
    // ------------------------------------------------------------------

    const HOME: &str = "5gc.mnc070.mcc999.3gppnetwork.org";

    fn production_policy(allowed: &[&str]) -> N32fForwardPolicy {
        let mut policy = N32fForwardPolicy::new(
            SbiProfile::Production,
            vec![HOME.to_string()],
            allowed.iter().map(|s| s.to_string()).collect(),
        );
        policy.tls = TlsPaths {
            cert: "/tls/sepp/server.crt".to_string(),
            key: "/tls/sepp/server.key".to_string(),
            ca_cert: "/tls/ca/ca.crt".to_string(),
            client_cert: Some("/tls/sepp/client.crt".to_string()),
            client_key: Some("/tls/sepp/client.key".to_string()),
        };
        policy
    }

    fn reconstructed(target: &str, headers: &[(&str, &str)]) -> prins::ReconstructedRequest {
        let mut map: std::collections::HashMap<String, String> = headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        map.insert("3gpp-Sbi-Target-apiRoot".to_string(), target.to_string());
        prins::ReconstructedRequest {
            method: "GET".to_string(),
            url: "/nudm-sdm/v2/imsi-999700000000001/am-data".to_string(),
            headers: map,
            body: None,
            message_id: String::new(),
        }
    }

    /// Each request into this PLMN has the `Via` of this SEPP, whatever the peer sent (TS
    /// 29.500 Table 5.2.2.2-1), also when this SEPP has no FQDN of its own.
    #[tokio::test]
    async fn a_request_into_this_plmn_always_has_via() {
        assert_eq!(via_into_plmn(None), "2.0 SEPP");
        let named = "2.0 SEPP-sepp.home.example".to_string();
        assert_eq!(via_into_plmn(Some(named.clone())), named);

        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = seen.clone();
        let (nf, addr) = nextgcore_sbi::test_support::sbi_server_on_free_port(
            move |request: nextgcore_sbi::message::SbiRequest| {
                let via = request.http.get_header("via").cloned();
                sink.lock().unwrap().push(via.unwrap_or_default());
                async { nextgcore_sbi::message::SbiResponse::with_status(204) }
            },
        )
        .await;
        let policy = N32fForwardPolicy::new(SbiProfile::Dev, vec![], vec![]);
        for headers in [
            &[][..],
            &[("Via", "")],
            &[("via", "  ")],
            &[("Via", "2.0 SEPP-sepp.peer.example")],
            &[("VIA", ",;(")],
            &[("via", "\u{e9}\u{fffd}")],
            &[("via", "2.0 a"), ("Via", "2.0 b"), ("VIA", "")],
            &[("Connection", "Via"), ("Via", "2.0 a")],
            &[("connection", "close, via, x"), ("x", "1")],
            &[
                ("Proxy-Connection", "via"),
                ("TE", "via"),
                ("Trailer", "Via"),
            ],
        ] {
            let rec = reconstructed(&format!("http://{addr}"), headers);
            let (status, _, _) = forward_to_target_nf_under(1, &rec, &policy).await;
            assert_eq!(status, 204, "{headers:?}");
            let via = seen.lock().unwrap().pop().unwrap_or_default();
            // Other tests of this process set the FQDN of this SEPP.
            let own = via.rsplit(',').next().unwrap_or_default().trim();
            assert!(own.starts_with("2.0 SEPP"), "{headers:?}: {via:?}");
            assert_ne!(own, "2.0 SEPP-sepp.peer.example", "{headers:?}");
        }
        nf.stop().await.expect("stop");
    }

    /// #2954: a peer uses the names that it got: the request reaches the NF, which sees its
    /// own names, and the answer has none of them. A restored target is still checked.
    #[tokio::test]
    async fn a_hidden_nf_is_reached_by_its_name_and_stays_hidden_2954() {
        let hiding = topology::Hiding::new(
            &["core.example".to_string()],
            &["127.0.0.0/8".to_string()],
            &[7; 32],
            HOME,
            Some("sepp.home.example"),
        )
        .unwrap();
        let (_nf, addr) =
            nextgcore_sbi::test_support::sbi_server_on_free_port(|req: HttpRequest| async move {
                let seen = req.http.content.unwrap_or_default();
                let mut answer = HttpResponse::with_status(201).with_body(seen, "application/json");
                let to = "https://udm1.core.example:7777/nudm-sdm/v2/x/1";
                answer.http.set_header("Location", to);
                answer.http.set_header("Server", "UDM-1234");
                answer.http.set_header("Via", "2.0 SCP-scp1.core.example");
                answer
            })
            .await;
        let text = r#"{"callbackReference":"https://amf1.core.example/cb"}"#;
        let hidden = hiding.hide_uri(text);
        assert_ne!(hidden, text);
        let target = hiding.hide_uri(&format!("http://{addr}"));
        assert!(!target.contains("127.0.0.1"), "{target}");
        let mut rec = reconstructed(&target, &[("content-type", "application/json")]);
        rec.method = "POST".to_string();
        rec.body = Some(hidden.clone().into_bytes());

        let dev = N32fForwardPolicy::new(SbiProfile::Dev, vec![], vec![]);
        let (status, headers, body) = forward_hidden(1, &rec, &dev, Some(&hiding)).await;
        assert_eq!(status, 201);
        // The NF got its own name, which its answer had in it, and the peer the other one.
        let body = String::from_utf8(body.unwrap()).unwrap();
        assert_eq!(body, hidden);
        let header = |name: &str| {
            let found = headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name));
            found.map(|(_, value)| value.clone()).unwrap_or_default()
        };
        assert_eq!(header("server"), "UDM");
        let location = hiding.restore_uri(&header("location"));
        assert_eq!(location, "https://udm1.core.example:7777/nudm-sdm/v2/x/1");
        assert!(!format!("{headers:?}").contains("core.example"));
        assert!(!format!("{headers:?}").contains("SCP-"));

        // An NF that is not there: the text of the error does not name it.
        let gone = nextgcore_sbi::test_support::refused_port();
        let target = hiding.hide_uri(&format!("http://127.0.0.1:{gone}"));
        let rec = reconstructed(&target, &[]);
        let (status, _, body) = forward_hidden(1, &rec, &dev, Some(&hiding)).await;
        let body = String::from_utf8(body.unwrap()).unwrap();
        assert_eq!(status, 504, "{body}");
        assert!(!body.contains("127.0.0.1"), "{body}");

        // A name that no SEPP of this PLMN made, in the header and in the URL.
        let made_up = format!("https://abc.{}:7777", hiding.suffix());
        let mut in_url = reconstructed(&made_up, &[]);
        in_url.headers.clear();
        in_url.url = format!("{made_up}/nudm-sdm/v2/x");
        for rec in [reconstructed(&made_up, &[]), in_url] {
            let (status, _, body) = forward_hidden(1, &rec, &dev, Some(&hiding)).await;
            let body = String::from_utf8(body.unwrap()).unwrap();
            assert_eq!(status, 400, "{body}");
            assert!(body.contains("is not known"), "{body}");
        }

        // Production: only a target that is allowed.
        let target = hiding.hide_uri("https://udm1.core.example");
        let rec = reconstructed(&target, &[]);
        let refusing = production_policy(&[]);
        let (status, _, body) = forward_hidden(1, &rec, &refusing, Some(&hiding)).await;
        let body = String::from_utf8(body.unwrap()).unwrap();
        assert_eq!(status, 400, "{body}");
        assert!(!body.contains("core.example"), "{body}");
    }

    /// A loopback listener nobody accepts on: any dial leaves a connection in
    /// its backlog, so `accept` afterwards says whether one was made.
    fn bare_listener() -> (std::net::TcpListener, std::net::SocketAddr) {
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        listener.set_nonblocking(true).unwrap();
        (listener, addr)
    }

    fn was_dialled(listener: &std::net::TcpListener) -> bool {
        !matches!(
            listener.accept().map(|_| ()).map_err(|e| e.kind()),
            Err(std::io::ErrorKind::WouldBlock)
        )
    }

    /// #1870: under production an http target is refused 400 and never dialled,
    /// even when its host is allowlisted.
    #[tokio::test]
    async fn production_refuses_an_http_target_without_dialling_it_1870() {
        let (listener, addr) = bare_listener();
        let rec = reconstructed(
            &format!("http://{addr}"),
            &[("authorization", "Bearer roaming-token")],
        );
        let (status, _, body) =
            forward_to_target_nf_under(1, &rec, &production_policy(&["127.0.0.1"])).await;
        assert_eq!(status, 400);
        let text = String::from_utf8(body.unwrap()).unwrap();
        assert!(text.contains("not https"), "{text}");
        assert!(
            !was_dialled(&listener),
            "an http target must not be dialled"
        );
    }

    /// #1870: under production an https target outside this PLMN, or one whose
    /// authority hides another host, is refused 400 and never dialled.
    #[tokio::test]
    async fn production_refuses_a_target_outside_the_plmn_1870() {
        let (listener, addr) = bare_listener();
        let port = addr.port();
        for target in [
            format!("https://127.0.0.1:{port}"),
            format!("https://udm.{HOME}@127.0.0.1:{port}"),
        ] {
            let rec = reconstructed(&target, &[]);
            let (status, _, _) = forward_to_target_nf_under(1, &rec, &production_policy(&[])).await;
            assert_eq!(status, 400, "{target} must be refused");
        }
        assert!(
            !was_dialled(&listener),
            "an out-of-PLMN target must not be dialled"
        );
    }

    /// #1870: which hosts the production policy admits.
    #[test]
    fn the_production_policy_admits_only_this_plmn_1870() {
        let p = production_policy(&[
            "10.0.0.5",
            "udr.internal:8443",
            ".core.example",
            "[fd00::5]:443",
        ]);
        assert!(p.admits(&format!("udm.{HOME}"), 443));
        // #1870 review: a home host, a bare-host entry or a suffix entry only on
        // the SBI port(s), never on any port.
        assert!(
            !p.admits(&format!("udm.{HOME}"), 22),
            "a home host's non-SBI port"
        );
        assert!(
            !p.admits("10.0.0.5", 6379),
            "a bare-host entry's non-SBI port"
        );
        assert!(
            !p.admits("ausf.core.example", 8080),
            "a suffix entry's non-SBI port"
        );
        let wider = production_policy(&[]).with_allowed_ports(vec![443, 7777]);
        assert!(wider.admits(&format!("udm.{HOME}"), 7777));
        assert!(p.admits(&format!("UDM.{}.", HOME.to_uppercase()), 443));
        assert!(p.admits("10.0.0.5", 443));
        assert!(p.admits("udr.internal", 8443));
        assert!(
            !p.admits("udr.internal", 8444),
            "a host:port entry pins the port"
        );
        assert!(p.admits("ausf.core.example", 443));
        assert!(p.admits("[fd00::5]", 443));
        assert!(!p.admits("[fd00::5]", 444));
        assert!(
            !p.admits(&format!("evil{HOME}"), 443),
            "a suffix matches on a label boundary"
        );
        assert!(
            !p.admits("udm.5gc.mnc071.mcc999.3gppnetwork.org", 443),
            "another PLMN"
        );
        assert!(!p.admits("evilcore.example", 443));
        assert_eq!(home_network_domain(&PlmnId::new(999, 70, 2)), HOME);
        // A host that ENDS like a home NF but is not a DNS name is refused
        // before the suffix match can admit it.
        let hidden = format!("https://127.0.0.1#.udm.{HOME}:443");
        assert!(
            p.client_for(&hidden)
                .is_err_and(|e| e.contains("malformed")),
            "{hidden} must be refused as malformed"
        );
    }

    /// #1870: an admitted target is dialled over https with the profile CA and
    /// this SEPP's client certificate; dev keeps the target's scheme and no TLS
    /// material.
    #[test]
    fn production_dials_an_admitted_target_with_mutual_tls_1870() {
        let client = production_policy(&[])
            .client_for(&format!("https://udm.{HOME}"))
            .expect("admitted on the default SBI port");
        assert!(
            production_policy(&[])
                .client_for(&format!("https://udm.{HOME}:8443"))
                .is_err(),
            "a home host off the allowed SBI ports is refused"
        );
        let config = client.config();
        assert_eq!(config.scheme, nextgcore_sbi::types::UriScheme::Https);
        assert_eq!(config.ca_cert.as_deref(), Some("/tls/ca/ca.crt"));
        assert_eq!(config.client_cert.as_deref(), Some("/tls/sepp/client.crt"));
        assert_eq!(config.client_key.as_deref(), Some("/tls/sepp/client.key"));

        let dev = N32fForwardPolicy::new(SbiProfile::Dev, Vec::new(), Vec::new())
            .client_for("http://127.0.0.1:7777")
            .expect("dev dials anything");
        assert_eq!(dev.config().scheme, nextgcore_sbi::types::UriScheme::Http);
        assert_eq!(dev.config().client_cert, None);
    }

    /// #2922: the SEPP forwards every consumer's request, also to a producer or peer
    /// SEPP that answered 503 with a `Retry-After`: that answer is for the consumer it
    /// goes to, and others behind the same address may be served.
    #[tokio::test]
    async fn a_503_holds_back_no_forwarded_request_2922() {
        let served = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = served.clone();
        let (server, addr) = nextgcore_sbi::test_support::sbi_server_on_free_port(move |_req| {
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            async {
                nextgcore_sbi::message::SbiResponse::with_status(503)
                    .with_header("Retry-After", "5")
            }
        })
        .await;
        let api_root = format!("http://127.0.0.1:{}", addr.port());
        let to_producer = N32fForwardPolicy::new(SbiProfile::Dev, Vec::new(), Vec::new())
            .client_for(&api_root)
            .expect("dev dials anything");
        let to_peer =
            std::sync::Arc::new(n32_client("sepp.b.example", &api_root, None).expect("a client"));
        for client in [to_producer, to_peer] {
            for _ in 0..20 {
                let answer = client.get("/nudm-sdm/v2/x").await.expect("forwarded");
                assert_eq!(answer.status, 503);
            }
        }
        assert_eq!(served.load(std::sync::atomic::Ordering::SeqCst), 40);
        assert!(!production_policy(&[])
            .client_for(&format!("https://udm.{HOME}"))
            .expect("admitted")
            .overload_registry()
            .sheds());
        server.stop().await.expect("stop");
    }

    /// #1870: hop-by-hop fields, the ones `Connection` names, the N32 hop's
    /// proxy credentials and the routing header stay on this hop; the
    /// consumer's end-to-end `Authorization` reaches the producer
    /// (TS 33.501 §13.4.1.2).
    #[tokio::test]
    async fn hop_by_hop_headers_stay_on_the_n32_hop_1870() {
        let (_server, addr) =
            nextgcore_sbi::test_support::sbi_server_on_free_port(|req: HttpRequest| async move {
                let names: Vec<String> = req
                    .http
                    .headers
                    .keys()
                    .map(|k| k.to_ascii_lowercase())
                    .collect();
                HttpResponse::ok()
                    .with_body(serde_json::json!(names).to_string(), "application/json")
            })
            .await;
        let rec = reconstructed(
            &format!("http://{addr}"),
            &[
                ("authorization", "Bearer roaming-token"),
                ("connection", "x-hop-secret"),
                ("x-hop-secret", "n32-only"),
                ("proxy-authorization", "Basic c2VwcDpzZWNyZXQ="),
                ("keep-alive", "timeout=5"),
                ("3gpp-sbi-message-priority", "5"),
            ],
        );
        let dev = N32fForwardPolicy::new(SbiProfile::Dev, Vec::new(), Vec::new());
        let (status, _, body) = forward_to_target_nf_under(1, &rec, &dev).await;
        assert_eq!(status, 200);
        let names: Vec<String> = serde_json::from_slice(&body.unwrap()).unwrap();
        for kept in ["authorization", "3gpp-sbi-message-priority"] {
            assert!(
                names.contains(&kept.to_string()),
                "{kept} must reach the NF: {names:?}"
            );
        }
        for dropped in [
            "connection",
            "x-hop-secret",
            "proxy-authorization",
            "keep-alive",
            "3gpp-sbi-target-apiroot",
        ] {
            assert!(
                !names.contains(&dropped.to_string()),
                "{dropped} leaked: {names:?}"
            );
        }
    }

    /// #1870: a peer-SEPP client built with no TLS of its own (the n32f-error
    /// report, the SBI-side forward) presents the installed N32 client
    /// certificate on https.
    #[test]
    fn a_peer_sepp_call_without_its_own_tls_presents_the_installed_one_1870() {
        let _g = crate::context::lock_global_test_state();
        set_n32_client_tls(Some(N32TlsConfig {
            client_cert: Some("/tls/n32/client.crt".to_string()),
            client_key: Some("/tls/n32/client.key".to_string()),
            ca_cert: Some("/tls/n32/ca.crt".to_string()),
            ..Default::default()
        }));
        let client =
            n32_client("sepp.peer.example", "https://sepp.peer.example:443", None).unwrap();
        let config = client.config().clone();
        set_n32_client_tls(None);
        assert_eq!(config.client_cert.as_deref(), Some("/tls/n32/client.crt"));
        assert_eq!(config.ca_cert.as_deref(), Some("/tls/n32/ca.crt"));
    }

    /// The installed peer TLS for the two site tests: a client certificate that
    /// does not exist, so a dial that USES it fails naming it.
    fn install_missing_peer_cert() -> &'static str {
        const CERT: &str = "/nonexistent/h2-1870/peer-client.crt";
        set_n32_client_tls(Some(N32TlsConfig {
            client_cert: Some(CERT.to_string()),
            client_key: Some("/nonexistent/h2-1870/peer-client.key".to_string()),
            ca_cert: Some("/nonexistent/h2-1870/peer-ca.crt".to_string()),
            ..Default::default()
        }));
        CERT
    }

    /// #1870 / R26 MAJOR 2 on #1881: the N32-f error report to the peer SEPP is
    /// dialled with the SEPP's own client certificate.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // a std guard held to serialise globals, by design
    async fn the_n32f_error_report_presents_the_sepp_certificate_1870() {
        let _g = crate::context::lock_global_test_state();
        let cert = install_missing_peer_cert();
        let (_listener, addr) = bare_listener();
        let info = N32fErrorInfo {
            n32f_message_id: "m-1870".to_string(),
            n32f_error_type: N32fErrorType::IntegrityCheckFailed,
            failed_modification_list: Vec::new(),
            error_details_list: Vec::new(),
            n32f_context_id: None,
        };
        let err = send_n32f_error("sepp-1870.peer.example", &format!("https://{addr}"), &info)
            .await
            .unwrap_err();
        set_n32_client_tls(None);
        assert!(
            err.contains(cert),
            "the report must dial with the SEPP certificate: {err}"
        );
    }

    /// #1870 / R26 MAJOR 1 on #1881: forwarded roaming traffic (the SBI-side
    /// forward, which passes no TLS of its own) is dialled with the SEPP's own
    /// client certificate.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // a std guard held to serialise globals, by design
    async fn forwarded_roaming_traffic_presents_the_sepp_certificate_1870() {
        let _g = crate::context::lock_global_test_state();
        let cert = install_missing_peer_cert();
        let (_listener, addr) = bare_listener();
        let id = tls_peer_with_context("sepp-1870.peer.example", "ctx-1870");
        {
            let ctx = sepp_self();
            let c = ctx.read().unwrap();
            let mut node = c.node_find(id).unwrap();
            node.peer_api_root = Some(format!("https://{addr}"));
            c.node_update(&node);
        }
        let target = (TARGET_APIROOT.to_string(), format!("https://udm.{HOME}"));
        let err = forward_via_n32f(id, "GET", "/nudm-sdm/v2/x/am-data", &[target], None, None)
            .await
            .unwrap_err();
        set_n32_client_tls(None);
        assert!(
            err.to_string().contains(cert),
            "the forward must dial with the SEPP certificate: {err}"
        );
    }

    /// TS 29.500 §5.2.8: only a request that was not handed to the peer counts as
    /// not sent.
    #[test]
    fn a_request_without_an_answer_may_have_been_processed() {
        for (error, unsent) in [
            (SbiError::ConnectionError("refused".to_string()), true),
            (SbiError::TlsError("bad certificate".to_string()), true),
            (SbiError::Timeout, false),
            (SbiError::SentButFailed("reset".to_string()), false),
            (SbiError::HyperError("closed".to_string()), false),
            (SbiError::InvalidResponse("cut off".to_string()), false),
        ] {
            assert_eq!(never_sent(&error), unsent, "{error}");
        }
    }

    /// #1870 review: under production the forwarding TLS files must exist at
    /// startup, named when one does not; dev needs none. (The peer-SEPP files
    /// are #1881's `n32_peer_client_tls` check.)
    #[test]
    fn production_checks_the_tls_files_at_startup_1870() {
        let dir = crate::test_dir::test_dir("h2-1870");
        let file = |name: &str| {
            let p = dir.join(name);
            std::fs::write(&p, "pem").unwrap();
            p.to_string_lossy().into_owned()
        };
        let mut policy = production_policy(&[]);
        policy.tls.ca_cert = file("ca.crt");
        policy.tls.client_cert = Some(file("client.crt"));
        policy.tls.client_key = Some(file("client.key"));
        assert!(policy.check_files().is_ok());
        policy.tls.client_key = Some(dir.join("absent.key").to_string_lossy().into_owned());
        let err = policy.check_files().unwrap_err();
        assert!(err.contains("absent.key"), "{err}");
        let mut dev = policy.clone();
        dev.profile = SbiProfile::Dev;
        assert!(dev.check_files().is_ok());

        let _ = std::fs::remove_dir_all(&dir);
    }
    /// A self-signed `localhost` certificate written into `dir`, as
    /// `(key_path, cert_path)`; the cert is also the CA to trust it by.
    fn localhost_pem(dir: &std::path::Path) -> (String, String) {
        let key = rcgen::KeyPair::generate().expect("key");
        let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .expect("params")
            .self_signed(&key)
            .expect("cert");
        let key_path = dir.join("localhost.key");
        let cert_path = dir.join("localhost.crt");
        std::fs::write(&key_path, key.serialize_pem()).unwrap();
        std::fs::write(&cert_path, cert.pem()).unwrap();
        (
            key_path.to_string_lossy().into_owned(),
            cert_path.to_string_lossy().into_owned(),
        )
    }

    /// A TLS SbiServer on a free port answering every request with `respond`,
    /// and a counter of the requests it received.
    async fn tls_target<F>(
        pem: &(String, String),
        respond: F,
    ) -> (
        nextgcore_sbi::server::SbiServer,
        std::net::SocketAddr,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    )
    where
        F: Fn() -> HttpResponse + Send + Sync + Clone + 'static,
    {
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = hits.clone();
        let (key, cert) = pem.clone();
        let (server, addr) = nextgcore_sbi::test_support::sbi_server_on_free_port_with(
            |addr| SbiServerConfig::new(addr).with_tls(key, cert),
            move |_req: HttpRequest| {
                let respond = respond.clone();
                let seen = seen.clone();
                async move {
                    seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    respond()
                }
            },
        )
        .await;
        (server, addr, hits)
    }

    /// #1870 / #1915, #2940: a redirect of the target NF goes back to the
    /// consumer NF, which has to follow it (TS 29.500 §6.10.9.1). The SEPP itself
    /// dials none of the targets, admitted or not.
    #[tokio::test]
    async fn a_redirect_of_the_target_nf_is_relayed_and_not_followed_1870() {
        let dir = crate::test_dir::test_dir("h2-1870-redir");
        let pem = localhost_pem(&dir);
        let (off_plmn, off_addr) = bare_listener();
        let (cleartext, clear_addr) = bare_listener();
        let (_final, final_addr, final_hits) =
            tls_target(&pem, || HttpResponse::with_status(200)).await;

        for location in [
            // Off-PLMN: 127.0.0.1 is no home host and not allowlisted.
            format!("https://127.0.0.1:{}/nudm-sdm/v2/x", off_addr.port()),
            // Cleartext: http, whatever the host.
            format!("http://localhost:{}/nudm-sdm/v2/x", clear_addr.port()),
            // Another admitted https host.
            format!("https://localhost:{}/nudm-sdm/v2/x", final_addr.port()),
        ] {
            let loc = location.clone();
            let (_admitted, admitted_addr, admitted_hits) = tls_target(&pem, move || {
                HttpResponse::with_status(307).with_header("Location", loc.clone())
            })
            .await;
            let mut policy = production_policy(&[
                &format!("localhost:{}", admitted_addr.port()),
                &format!("localhost:{}", final_addr.port()),
            ]);
            policy.tls.ca_cert = pem.1.clone();
            policy.tls.client_cert = None;
            policy.tls.client_key = None;
            let rec = reconstructed(
                &format!("https://localhost:{}", admitted_addr.port()),
                &[("authorization", "Bearer roaming-token")],
            );
            let (status, headers, _) = forward_to_target_nf_under(1, &rec, &policy).await;
            assert_eq!(status, 307, "{location}");
            let relayed = headers.iter().find(|(name, _)| name == "location");
            assert_eq!(relayed.map(|(_, v)| v), Some(&location));
            assert_eq!(
                admitted_hits.load(std::sync::atomic::Ordering::SeqCst),
                1,
                "{location}: the admitted host was reached"
            );
        }
        assert_eq!(final_hits.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(
            !was_dialled(&off_plmn),
            "the off-PLMN host must not be dialled"
        );
        assert!(
            !was_dialled(&cleartext),
            "the cleartext host must not be dialled"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// #1795: the SEPP's listeners follow the SBI security profile.
#[cfg(test)]
mod sbi_profile_tests_1795 {
    use super::{check_n32_transport, sbi_server_config, N32TlsConfig};
    use nextgcore_sbi::security::{SbiProfile, SbiSecurityPolicy, TlsPaths};
    use nextgcore_sbi::types::UriScheme;

    fn own_tls() -> N32TlsConfig {
        N32TlsConfig {
            cert: Some("/own.crt".into()),
            key: Some("/own.key".into()),
            verify_client_cacert: None,
            client_cert: None,
            client_key: None,
            ca_cert: None,
            allow_insecure_no_mtls: false,
            revocation: Default::default(),
        }
    }

    /// REVERT-VERIFIED: with `sbi_server_config` not applying the profile, the
    /// production case serves cleartext and the first assertion fails.
    #[test]
    fn the_sbi_listener_follows_the_sbi_profile_1795() {
        let dir = crate::test_dir::test_dir("seppd-1795");
        let file = |n: &str| {
            let p = dir.join(n);
            std::fs::write(&p, "pem").unwrap();
            p.display().to_string()
        };
        let policy = SbiSecurityPolicy {
            tls_paths: TlsPaths {
                cert: file("sepp.crt"),
                key: file("sepp.key"),
                ca_cert: file("ca.crt"),
                client_cert: Some(file("client.crt")),
                client_key: Some(file("client.key")),
            },
            ..SbiSecurityPolicy::production()
        };
        let tls = own_tls();
        // #3689: `--tls` alone too, for the files are those of the profile.
        for given in [None, Some(&tls), Some(&N32TlsConfig::default())] {
            let prod = sbi_server_config("127.0.0.1", 7777, given, SbiProfile::Production, &policy)
                .expect("production applies");
            assert_eq!(prod.scheme, UriScheme::Https, "production serves TLS");
            assert_eq!(prod.cert.as_deref(), Some(policy.tls_paths.cert.as_str()));
            assert!(prod.verify_client, "and verifies the client certificate");
            assert_eq!(
                prod.verify_client_cacert.as_deref(),
                Some(policy.tls_paths.ca_cert.as_str())
            );
            assert!(
                !prod.require_oauth2,
                "a roaming request carries the remote producer's token, not one for the SEPP"
            );
        }

        let missing = SbiSecurityPolicy {
            tls_paths: TlsPaths {
                cert: dir.join("absent.crt").display().to_string(),
                ..policy.tls_paths.clone()
            },
            ..SbiSecurityPolicy::production()
        };
        let err = sbi_server_config("127.0.0.1", 7777, None, SbiProfile::Production, &missing)
            .expect_err("no cleartext fallback");
        assert!(err.contains("absent.crt"), "{err}");

        let dev = sbi_server_config("127.0.0.1", 7777, None, SbiProfile::Dev, &policy).unwrap();
        assert_eq!(dev.scheme, UriScheme::Http, "dev stays cleartext");
        let dev_tls =
            sbi_server_config("127.0.0.1", 7777, Some(&tls), SbiProfile::Dev, &policy).unwrap();
        assert_eq!(dev_tls.cert.as_deref(), Some("/own.crt"), "dev keeps --tls");
        assert!(!dev_tls.verify_client);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// REVERT-VERIFIED: with the production arm of `check_n32_transport`
    /// removed, a cleartext N32 is admitted under production and this fails.
    #[test]
    fn n32_is_never_cleartext_under_production_1795() {
        let err = check_n32_transport(SbiProfile::Production, None)
            .expect_err("a cleartext N32 is refused under production");
        assert!(err.contains("TS 33.501 §13.2.1"), "{err}");
        check_n32_transport(SbiProfile::Production, Some(&own_tls()))
            .expect("N32 with TLS is admitted");
        check_n32_transport(SbiProfile::Dev, None).expect("dev keeps its cleartext N32");
    }
}
