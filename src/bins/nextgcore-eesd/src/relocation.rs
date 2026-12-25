//! EEC context relocation, T-EES side (TS 29.558 §5.10; TS 24.558 §5.2.2.2
//! step 2).
//!
//! When an EEC registers at a **target** EES carrying `(eecCntxId, srcEesId)`,
//! the spec has the T-EES *"retrieve the EEC's context from the source EES
//! according to the procedures specified in clause 5.10 of 3GPP TS 29.558"*. The
//! wire form is the same query-form pull this EES already **serves** (see
//! `handle_eec_context_pull`): `GET
//! {apiRoot}/eees-eeccontextreloc/v1/eec-contexts?ees-id=…&eec-cntx-id=…` →
//! `200` with an [`EECContext`], or `404`.
//!
//! # Why a seam rather than a bare client call
//!
//! [`pull_eec_context`] normally builds an [`SbiClient`] and performs the GET. A
//! process-global hook ([`set_pull_hook`]) can replace that with a closure, which
//! is what lets a test observe *whether the pull was invoked and with what* — the
//! thing #105's acceptance criterion asks for — without standing up a second EES.
//! Same shape as [`crate::notifier`]'s notifier slot.
//!
//! # Which source EES
//!
//! `srcEesId` is `type: string` in `TS24558_Eees_EECRegistration.yaml:262-264`,
//! chosen by the EEC, with no companion member for an endpoint. It is therefore
//! only a **name**, looked up among the EESs the operator configured
//! ([`PeerEes`], `ees.peer_ees`): it matches a peer's `ees_id` or, spelled the
//! same, its `api_root`. The request goes to the configured address, with a token
//! for that one NF instance. Any other value is [`PullOutcome::UnknownSource`] and
//! no request is made. The registry of the ECS role is not a source: an
//! `EESProfile` names no NF instance to ask a token for.
//!
//! The same list says who may use `eees-eeccontextreloc` here: TS 29.558
//! §5.10.2.2.2 and §5.10.2.3.2 step 1 have the EES *"verify whether the service
//! consumer is authorized to relocate the EEC context"* ([`refuse_non_peer`]).

use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

use nextgcore_sbi::message::SbiResponse;
use nextgcore_sbi::owner_binding::same_nf_instance_id;
use nextgcore_sbi::security::{sbi_client_config_for_profile, SbiProfile};
use nextgcore_sbi::types::NfType;
use nextgcore_sbi::uri_encode::encode_query_value;
use nextgcore_sbi::{SbiClient, SbiClientConfig, SbiRequest, UriScheme};

use crate::services::{EECContext, EECContextPush};
use crate::types::EndPoint;

/// Fallback `ees-id` used when [`set_self_ees_id`] has not run (unit tests, and
/// any code path that reaches the pull before startup finished).
///
/// The pull's `ees-id` names the *requesting* EES (`yaml:81-92`) and is REQUIRED —
/// a conformant S-EES answers an empty one with `400 MANDATORY_IE_MISSING`, which
/// is exactly what this EES's own pull handler does — so it must never be blank.
pub const DEFAULT_EES_ID: &str = "nextgcore-eesd";

/// Resource path of the EEC-context collection, relative to the S-EES `apiRoot`.
const EEC_CONTEXTS_PATH: &str = "/eees-eeccontextreloc/v1/eec-contexts";

/// Wall-clock ceiling on one pull. The pull happens **inside** the registration
/// request, so an unreachable S-EES would otherwise hold the EEC's registration
/// open for the transport's own timeout; §5.2.2.2 does not make the retrieval a
/// precondition of the registration succeeding, so it must not be able to stall
/// it indefinitely.
pub const PULL_TIMEOUT: Duration = Duration::from_secs(3);

/// The config key, under `ees:`, of the EESs contexts are relocated with.
pub const PEER_EES_KEY: &str = "peer_ees";

/// One EES this EES exchanges EEC contexts with (an entry of `ees.peer_ees`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerEes {
    /// Its EES identifier, one of the two values an EEC may name it by.
    pub ees_id: String,
    /// Its `apiRoot`, the address contexts are pulled from.
    pub api_root: String,
    /// The NF instance it is registered as at the NRF (an AF, see
    /// [`crate::nrf_af`]): the audience of the token sent to it, and the subject
    /// of the tokens it presents here.
    pub nf_instance_id: String,
}

/// `ees.peer_ees` from the config root. Absent, null or empty: no peer, so no
/// context is relocated. An entry that is not exactly the three members, a value
/// that cannot be used, or two entries sharing one fails start-up.
pub fn peers_from_root(root: &serde_yaml::Value) -> Result<Vec<PeerEes>, String> {
    let Some(value) = root.get("ees").and_then(|ees| ees.get(PEER_EES_KEY)) else {
        return Ok(Vec::new());
    };
    let items = match value {
        serde_yaml::Value::Null => return Ok(Vec::new()),
        serde_yaml::Value::Sequence(items) => items,
        _ => return Err(format!("ees.{PEER_EES_KEY} must be a list")),
    };
    let mut peers: Vec<PeerEes> = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        let at = format!("ees.{PEER_EES_KEY}[{i}]");
        let map = item
            .as_mapping()
            .ok_or_else(|| format!("{at} must have ees_id, api_root and nf_instance_id"))?;
        const MEMBERS: [&str; 3] = ["ees_id", "api_root", "nf_instance_id"];
        if let Some(unknown) = map
            .keys()
            .find(|k| !k.as_str().is_some_and(|k| MEMBERS.contains(&k)))
        {
            return Err(format!("{at}: unknown member {unknown:?}"));
        }
        let member = |name: &str| {
            map.get(name)
                .and_then(serde_yaml::Value::as_str)
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_string)
                .ok_or_else(|| format!("{at}.{name} must be a non-empty string"))
        };
        let peer = PeerEes {
            ees_id: member("ees_id")?,
            api_root: member("api_root")?.trim_end_matches('/').to_string(),
            nf_instance_id: member("nf_instance_id")?,
        };
        if parse_api_root(&peer.api_root).is_none() {
            return Err(format!("{at}.api_root must be an absolute http(s) URI"));
        }
        if uuid::Uuid::parse_str(&peer.nf_instance_id).is_err() {
            return Err(format!("{at}.nf_instance_id must be a UUID"));
        }
        if let Some(other) = peers.iter().find(|p| {
            p.ees_id == peer.ees_id
                || p.api_root == peer.api_root
                || same_nf_instance_id(&p.nf_instance_id, &peer.nf_instance_id)
        }) {
            return Err(format!(
                "{at} shares its ees_id, api_root or nf_instance_id with {:?}",
                other.ees_id
            ));
        }
        peers.push(peer);
    }
    Ok(peers)
}

static PEERS: RwLock<Vec<PeerEes>> = RwLock::new(Vec::new());

/// Publish the configured peers. Called once at start-up.
pub fn set_peers(peers: Vec<PeerEes>) {
    *PEERS.write().unwrap_or_else(|e| e.into_inner()) = peers;
}

fn find_peer(wanted: impl Fn(&PeerEes) -> bool) -> Option<PeerEes> {
    PEERS
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .find(|p| wanted(p))
        .cloned()
}

/// The peer an EEC's `srcEesId` names, if it names one.
fn peer_named(src_ees_id: &str) -> Option<PeerEes> {
    let root = src_ees_id.trim_end_matches('/');
    find_peer(|p| p.ees_id == src_ees_id || p.api_root == root)
}

/// The peer named by `id`, else the one at `at`: its `api_root`, or the host of it.
pub fn peer_of(id: Option<&str>, at: Option<&EndPoint>) -> Option<PeerEes> {
    if let Some(id) = id {
        return peer_named(id);
    }
    let at = at?;
    if let Some(uri) = &at.uri {
        return peer_named(uri);
    }
    let hosts: Vec<&String> = (at.fqdn.iter())
        .chain(at.ipv4_addrs.iter().flatten())
        .chain(at.ipv6_addrs.iter().flatten())
        .collect();
    find_peer(|p| {
        parse_api_root(&p.api_root).is_some_and(|(_, host, _, _)| {
            let host = host.trim_start_matches('[').trim_end_matches(']');
            hosts.iter().any(|h| *h == host)
        })
    })
}

/// Push `push` to `peer` (TS 29.558 §5.11), within [`PULL_TIMEOUT`].
pub async fn push_eec_context(peer: &PeerEes, push: &EECContextPush) -> Result<(), String> {
    let (scheme, host, port, root) =
        parse_api_root(&peer.api_root).ok_or("the peer's api_root is not usable")?;
    let config = pull_client_config(scheme, &host, port);
    let body = serde_json::to_string(push).map_err(|e| e.to_string())?;
    let mut post =
        SbiRequest::post(format!("{root}{EEC_CONTEXTS_PATH}")).with_body(body, "application/json");
    if let Some(bearer) = bearer_for(peer, config.scheme).await? {
        post = post.with_header("authorization", bearer);
    }
    let client = SbiClient::new(config.with_request_timeout(PULL_TIMEOUT).with_pool_size(1));
    match client.send_request(post).await {
        Ok(resp) if resp.status == 200 || resp.status == 204 => Ok(()),
        Ok(resp) => Err(format!("the T-EES answered {}", resp.status)),
        Err(e) => Err(format!("transport error: {e}")),
    }
}

/// Whether the verified token of `request` was issued to a configured peer EES.
pub fn is_peer(request: &SbiRequest) -> bool {
    request
        .oauth2_subject
        .as_deref()
        .is_some_and(|sub| find_peer(|p| same_nf_instance_id(&p.nf_instance_id, sub)).is_some())
}

/// `None` when the caller of an `eees-eeccontextreloc` operation is a configured
/// peer EES, else the 403. The caller is the subject of the token the gate
/// verified; what the request says about itself (`ees-id`, `eesId`) is not used.
/// The scope alone does not show an EES: the NRF issues it to every AF, as which
/// EESs register too.
pub fn refuse_non_peer(request: &SbiRequest) -> Option<SbiResponse> {
    if is_peer(request) {
        return None;
    }
    let caller = request.oauth2_subject.as_deref();
    log::warn!(
        "{} EEC context relocation refused: the consumer {caller:?} is not one of ees.{PEER_EES_KEY}",
        request.header.method
    );
    Some(nextgcore_sbi::server::send_forbidden(
        "The consumer is not authorized to relocate EEC contexts",
        Some("UNAUTHORIZED"),
    ))
}

/// What this EES asks the source EES for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullRequest {
    /// `srcEesId` from the registration — the S-EES holding the context.
    pub src_ees_id: String,
    /// `eecCntxId` from the registration — the context to retrieve.
    pub eec_cntx_id: String,
    /// `eecId` of the registration: whose context it must be.
    pub eec_id: String,
    /// The `ees-id` query parameter: who is asking (this EES).
    pub self_ees_id: String,
}

/// Result of one attempted pull. Every variant is a distinct operator-visible
/// situation, which is why this is not `Option<EECContext>`: "the S-EES does not
/// have that context" and "we could not address the S-EES at all" call for
/// different action, and collapsing them would hide a misconfiguration behind a
/// message that reads like a stale context.
#[derive(Debug, Clone, PartialEq)]
pub enum PullOutcome {
    /// The S-EES returned `200` with a usable [`EECContext`].
    Retrieved(Box<EECContext>),
    /// `srcEesId` names no configured peer: nothing was asked of anyone.
    UnknownSource,
    /// The source answered with a context under another `cntxId`, or of another
    /// EEC, than the one asked for. It is dropped.
    Mismatch,
    /// The S-EES answered `404`: it holds no context under that `eecCntxId`.
    NotFound,
    /// Transport error, unexpected status, or an unparseable body.
    Failed(String),
}

/// A test/replacement pull implementation.
pub type PullHook = Arc<dyn Fn(&PullRequest) -> PullOutcome + Send + Sync>;

static HOOK: OnceLock<RwLock<Option<PullHook>>> = OnceLock::new();

fn hook_slot() -> &'static RwLock<Option<PullHook>> {
    HOOK.get_or_init(|| RwLock::new(None))
}

/// Install a pull implementation, replacing the real HTTP client. Process-global
/// and last-writer-wins, like [`crate::notifier::set_notifier`].
pub fn set_pull_hook(hook: PullHook) {
    if let Ok(mut g) = hook_slot().write() {
        *g = Some(hook);
    }
}

/// Remove any installed hook, restoring the real client.
pub fn clear_pull_hook() {
    if let Ok(mut g) = hook_slot().write() {
        *g = None;
    }
}

fn hook() -> Option<PullHook> {
    hook_slot().read().ok().and_then(|g| g.clone())
}

/// Serializes tests that install or clear the process-global pull hook.
///
/// The hook is process-global, so two tests running concurrently interleave
/// `set_pull_hook` / `clear_pull_hook` and each sees the other's state: one test's
/// `clear` lands between the other's `set` and its `pull_eec_context`, and the
/// pull falls through to a real DNS lookup. Every test that touches the slot —
/// here and in `main.rs` — must hold this.
#[cfg(test)]
pub static PULL_HOOK_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Take [`PULL_HOOK_LOCK`], ignoring poisoning: a panicking test must not turn
/// every later hook test into a spurious failure.
#[cfg(test)]
pub fn lock_pull_hook() -> std::sync::MutexGuard<'static, ()> {
    PULL_HOOK_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

static SELF_EES_ID: OnceLock<RwLock<String>> = OnceLock::new();

fn self_ees_id_slot() -> &'static RwLock<String> {
    SELF_EES_ID.get_or_init(|| RwLock::new(DEFAULT_EES_ID.to_string()))
}

/// Publish this EES's identity for use as the pull's `ees-id`. Called once at
/// startup with the resolved `--ees-id`, so the pull presents the same identifier
/// the EES registers with at the ECS rather than a second, invented one.
pub fn set_self_ees_id(id: String) {
    if id.trim().is_empty() {
        return;
    }
    if let Ok(mut g) = self_ees_id_slot().write() {
        *g = id;
    }
}

/// This EES's `ees-id` for the pull, or [`DEFAULT_EES_ID`] before startup set it.
pub fn self_ees_id() -> String {
    self_ees_id_slot()
        .read()
        .map(|g| g.clone())
        .unwrap_or_else(|e| e.into_inner().clone())
}

/// Retrieve an EEC context from the source EES (TS 29.558 §5.10).
///
/// `src_ees_id` must name a configured peer. The peer is asked through the
/// installed [`PullHook`] when there is one, else over HTTP ([`fetch`]). Only the
/// context asked for is returned: its `cntxId` is the requested one and its
/// `eecId` the registering EEC's.
pub async fn pull_eec_context(request: PullRequest) -> PullOutcome {
    let Some(peer) = peer_named(&request.src_ees_id) else {
        return PullOutcome::UnknownSource;
    };
    let outcome = match hook() {
        Some(hook) => hook(&request),
        None => match parse_api_root(&peer.api_root) {
            Some((scheme, host, port, root)) => {
                fetch(
                    &peer,
                    &request,
                    &root,
                    pull_client_config(scheme, &host, port),
                )
                .await
            }
            None => PullOutcome::Failed("the peer's api_root is not usable".to_string()),
        },
    };
    match outcome {
        PullOutcome::Retrieved(ctx)
            if ctx.cntx_id != request.eec_cntx_id || ctx.eec_id != request.eec_id =>
        {
            PullOutcome::Mismatch
        }
        other => other,
    }
}

/// The query-form `GET` to `peer`, bounded by [`PULL_TIMEOUT`].
async fn fetch(
    peer: &PeerEes,
    request: &PullRequest,
    root: &str,
    config: SbiClientConfig,
) -> PullOutcome {
    // The S-EES's own pull handler reads `sess-cntxs` as a JSON document; this
    // pull requests the WHOLE context (no narrowing), because a registering EEC
    // has not told us which application sessions it cares about.
    let uri = format!(
        "{root}{EEC_CONTEXTS_PATH}?ees-id={}&eec-cntx-id={}",
        encode_query_value(&request.self_ees_id),
        encode_query_value(&request.eec_cntx_id)
    );
    let mut get = SbiRequest::get(uri);
    match bearer_for(peer, config.scheme).await {
        Ok(Some(bearer)) => get = get.with_header("authorization", bearer),
        Ok(None) => {}
        Err(e) => return PullOutcome::Failed(format!("no access token: {e}")),
    }
    let client = SbiClient::new(config.with_request_timeout(PULL_TIMEOUT).with_pool_size(1));
    match client.send_request(get).await {
        Ok(resp) if resp.status == 200 => match resp.http.content.as_deref() {
            Some(body) => match serde_json::from_str::<EECContext>(body) {
                Ok(ctx) => PullOutcome::Retrieved(Box::new(ctx)),
                Err(e) => PullOutcome::Failed(format!("unparseable EECContext: {e}")),
            },
            None => PullOutcome::Failed("200 with an empty body".to_string()),
        },
        Ok(resp) if resp.status == 404 => PullOutcome::NotFound,
        Ok(resp) => PullOutcome::Failed(format!("S-EES answered {}", resp.status)),
        Err(e) => PullOutcome::Failed(format!("transport error: {e}")),
    }
}

/// The `Authorization` value for a pull from `peer` over `scheme`.
///
/// #1664, option 1: the S-EES gates this resource on a bearer
/// of scope `eees-eeccontextreloc` (TS 29558_Eees_EECContextRelocation
/// `oAuth2ClientCredentials`), so the pull presents an NRF-issued one when this
/// EES has an NRF. It is a token for the AF instance `peer` is, not for every AF,
/// so it is of no use at another EES. `None` without an NRF, and over cleartext,
/// where a token would be readable on the path.
async fn bearer_for(peer: &PeerEes, scheme: UriScheme) -> Result<Option<String>, String> {
    if scheme != UriScheme::Https {
        return Ok(None);
    }
    let Some(oauth2) = crate::nrf_af::oauth2_client() else {
        return Ok(None);
    };
    oauth2
        .get_token_for_instance(
            NfType::Af,
            &peer.nf_instance_id,
            crate::auth::SCOPE_EECCONTEXTRELOC,
        )
        .await
        .map(|token| Some(format!("Bearer {token}")))
        .map_err(|e| e.to_string())
}

/// The client configuration for the pull to `host:port`.
///
/// #1664: under the `production` SBI profile the pull is https with this EES's
/// client certificate (`sbi_peer_client_config`, TS 33.501 §13.1.0), whatever
/// scheme the peer's `api_root` has: the scheme follows the profile, as for every peer
/// client (configuration/overview.md, mixed deployments are not supported).
/// Under `dev` the scheme is the one of `api_root`.
pub(crate) fn pull_client_config(scheme: UriScheme, host: &str, port: u16) -> SbiClientConfig {
    pull_client_config_for(SbiProfile::resolve(), scheme, host, port)
}

/// [`pull_client_config`] for an explicit `profile` (testable without the
/// process-wide profile override).
fn pull_client_config_for(
    profile: SbiProfile,
    scheme: UriScheme,
    host: &str,
    port: u16,
) -> SbiClientConfig {
    match profile {
        SbiProfile::Production => sbi_client_config_for_profile(host, port, profile),
        SbiProfile::Dev => SbiClientConfig::new(host, port).with_scheme(scheme),
    }
}

/// Split an absolute `apiRoot` URI into `(scheme, host, port, root-path)`.
///
/// The trailing path is kept as the `apiRoot` prefix (TS 29.558 §7.5 allows a
/// deployment-specific prefix ahead of the service name), with any trailing `/`
/// removed so the joined URI never doubles the separator.
pub(crate) fn parse_api_root(uri: &str) -> Option<(UriScheme, String, u16, String)> {
    let (scheme, rest) = if let Some(r) = uri.strip_prefix("https://") {
        (UriScheme::Https, r)
    } else if let Some(r) = uri.strip_prefix("http://") {
        (UriScheme::Http, r)
    } else {
        return None;
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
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
    Some((scheme, host, port, path.trim_end_matches('/').to_string()))
}

/// The NF instance of the first of [`test_peers`].
#[cfg(test)]
pub const TEST_PEER_NF_ID: &str = "6b1d7e3c-0000-4000-8000-0000000004e5";

/// The peers the router tests configure.
#[cfg(test)]
pub fn test_peers() -> Vec<PeerEes> {
    vec![PeerEes {
        ees_id: "s-ees.example.com".into(),
        api_root: "http://s-ees.example.com:8080".into(),
        nf_instance_id: TEST_PEER_NF_ID.into(),
    }]
}

/// [`fetch`] from `peer`, trusting `ca_cert`, for a context nobody holds.
#[cfg(test)]
pub async fn fetch_for_test(peer: &PeerEes, ca_cert: Option<String>) -> PullOutcome {
    let (scheme, host, port, root) = parse_api_root(&peer.api_root).unwrap();
    let mut config = pull_client_config_for(SbiProfile::Dev, scheme, &host, port);
    config.ca_cert = ca_cert;
    let request = PullRequest {
        src_ees_id: peer.ees_id.clone(),
        eec_cntx_id: "cntx-unknown-1664".into(),
        eec_id: "eec-1664".into(),
        self_ees_id: "t-ees-1664".into(),
    };
    fetch(peer, &request, &root, config).await
}

/// [`bearer_for`] `peer` over TLS.
#[cfg(test)]
pub async fn bearer_for_test(peer: &PeerEes) -> Option<String> {
    bearer_for(peer, UriScheme::Https).await.unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #1664 review m2: under `production` the pull is https with this EES's
    /// client certificate even when `srcEesId` says http; under `dev` it keeps
    /// the URI's scheme and presents no certificate.
    #[test]
    fn the_pull_follows_the_sbi_profile() {
        let prod = pull_client_config_for(SbiProfile::Production, UriScheme::Http, "s-ees", 7777);
        assert_eq!(prod.scheme, UriScheme::Https);
        assert!(
            prod.client_cert.is_some(),
            "production presents the client certificate"
        );
        assert!(prod.ca_cert.is_some());
        let dev = pull_client_config_for(SbiProfile::Dev, UriScheme::Http, "s-ees", 7777);
        assert_eq!(dev.scheme, UriScheme::Http);
        assert!(dev.client_cert.is_none());
        let dev_https = pull_client_config_for(SbiProfile::Dev, UriScheme::Https, "s-ees", 7777);
        assert_eq!(dev_https.scheme, UriScheme::Https);
    }

    #[test]
    fn parse_api_root_accepts_absolute_uris_and_rejects_bare_identifiers() {
        assert_eq!(
            parse_api_root("http://s-ees.example.com:8080"),
            Some((
                UriScheme::Http,
                "s-ees.example.com".to_string(),
                8080,
                String::new()
            ))
        );
        // Default port per scheme, and an apiRoot prefix is preserved without a
        // trailing slash (otherwise the joined URI carries `//eees-...`).
        assert_eq!(
            parse_api_root("https://s-ees.example.com/edge/"),
            Some((
                UriScheme::Https,
                "s-ees.example.com".to_string(),
                443,
                "/edge".to_string()
            ))
        );
        // A bare EES identifier is NOT addressable — this is the case the module
        // note is about, and returning a default host for it would send the pull
        // somewhere the operator never configured.
        assert_eq!(parse_api_root("ees-1"), None);
        assert_eq!(parse_api_root("s-ees.example.com"), None);
        assert_eq!(parse_api_root("ftp://s-ees.example.com"), None);
        assert_eq!(parse_api_root("http://"), None);
    }

    fn peers(yaml: &str) -> Result<Vec<PeerEes>, String> {
        peers_from_root(&serde_yaml::from_str(yaml).unwrap())
    }

    #[test]
    fn peer_ees_is_empty_by_default_and_a_bad_entry_fails_start_up() {
        for none in ["{}", "ees: {}", "ees: {peer_ees: }", "ees: {peer_ees: []}"] {
            assert_eq!(peers(none), Ok(Vec::new()), "{none}");
        }
        let id = TEST_PEER_NF_ID;
        let good = format!("{{ees_id: a, api_root: 'https://a.example/x/', nf_instance_id: {id}}}");
        assert_eq!(
            peers(&format!("ees: {{peer_ees: [{good}]}}")),
            Ok(vec![PeerEes {
                ees_id: "a".into(),
                api_root: "https://a.example/x".into(),
                nf_instance_id: id.into(),
            }])
        );
        let other = "6b1d7e3c-0000-4000-8000-00000000beef";
        for bad in [
            "ees: {peer_ees: a}".to_string(),
            "ees: {peer_ees: [a]}".to_string(),
            format!("ees: {{peer_ees: [{{ees_id: a, nf_instance_id: {id}}}]}}"),
            format!("ees: {{peer_ees: [{{ees_id: '', api_root: 'https://a', nf_instance_id: {id}}}]}}"),
            format!("ees: {{peer_ees: [{{ees_id: a, api_root: a.example, nf_instance_id: {id}}}]}}"),
            "ees: {peer_ees: [{ees_id: a, api_root: 'https://a', nf_instance_id: a}]}".to_string(),
            format!("ees: {{peer_ees: [{{ees_id: a, api_root: 'https://a', nf_instance_id: {id}, x: 1}}]}}"),
            format!("ees: {{peer_ees: [{good}, {{ees_id: a, api_root: 'https://b', nf_instance_id: {other}}}]}}"),
            format!("ees: {{peer_ees: [{good}, {{ees_id: b, api_root: 'https://a.example/x', nf_instance_id: {other}}}]}}"),
            format!("ees: {{peer_ees: [{good}, {{ees_id: b, api_root: 'https://b', nf_instance_id: {}}}]}}", id.to_uppercase()),
        ] {
            assert!(peers(&bad).is_err(), "accepted: {bad}");
        }
    }

    /// The identifiers are query values, encoded: an `eecCntxId` cannot add a
    /// parameter or change the path of the request.
    #[tokio::test]
    async fn the_pull_encodes_its_query_values() {
        let seen = Arc::new(RwLock::new(Vec::new()));
        let sink = seen.clone();
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(addr),
            listener,
        );
        server
            .start(move |req: SbiRequest| {
                sink.write().unwrap().push(req.http.params.clone());
                async { nextgcore_sbi::message::SbiResponse::with_status(404) }
            })
            .await
            .unwrap();
        let cntx = "c&ees-id=x#y z/%41";
        let request = PullRequest {
            src_ees_id: "s".into(),
            eec_cntx_id: cntx.into(),
            eec_id: "eec".into(),
            self_ees_id: "t&ees".into(),
        };
        let peer = PeerEes {
            ees_id: "s".into(),
            api_root: format!("http://127.0.0.1:{}", addr.port()),
            nf_instance_id: TEST_PEER_NF_ID.into(),
        };
        let config =
            pull_client_config_for(SbiProfile::Dev, UriScheme::Http, "127.0.0.1", addr.port());
        assert_eq!(
            fetch(&peer, &request, "", config).await,
            PullOutcome::NotFound
        );
        let seen = seen.read().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].len(), 2, "{:?}", seen[0]);
        assert_eq!(seen[0].get("eec-cntx-id").map(String::as_str), Some(cntx));
        assert_eq!(seen[0].get("ees-id").map(String::as_str), Some("t&ees"));
    }
}
