//! Caller-owner binding for SBI resources a consumer creates and then manages
//! (#1865; the pattern of nrfd #1809).
//!
//! A resource (a subscription, a context, a registration) is bound at creation
//! to the **verified** identity of the NF that created it, and a later modify,
//! replace or delete is answered `403` unless the caller proves that same
//! identity. TS 33.501 §13.4.1: the producer authorizes on the identity it
//! authenticated, never on an ID the body or the path claims. Knowing a
//! resource's ID is not proof of having created it.
//!
//! # The identity rule
//!
//! The caller's identity is read only from what this process verified, in this
//! order:
//!
//! 1. the NF Instance ID in the URI SAN of the verified client certificate
//!    ([`SbiRequest::peer_cert_nf_instance_id`], TS 33.310 §6.1.3c), unless that
//!    certificate names relay types only ([`is_relay_certificate`]: an SCP or
//!    SEPP is not the consumer; one also naming a consumer type is, #2113), else
//! 2. the `sub` of the verified OAuth2 access token
//!    ([`SbiRequest::oauth2_subject`], TS 29.510 `AccessTokenClaims.sub`, the
//!    consumer's NF Instance ID), which survives an SCP hop (TS 33.501 §13.3).
//!
//! A relay is recognised only by the RFC 9310 NFTypes extension of its
//! certificate. #2065: a certificate that names NO NF type cannot be told from a
//! relay's, so under the `production` SBI profile it is not an identity at all:
//! with a token, the token's `sub` is the caller; without one, the caller is
//! refused (an untyped SCP certificate would otherwise own every resource
//! created through it, fail-open). Under `dev` an untyped certificate still
//! counts as the consumer, as before: it then disagrees with a consumer's token
//! behind an SCP and the request is refused (R32 on #1936).
//!
//! A binding is to one NF instance. There is no NF-set or AMF-set awareness
//! (TS 29.500 §6.5, TS 23.501 §5.21): a set member that takes over another's
//! resources gets 403 until the resource is re-created (#1937).
//!
//! When both are present they must name the same NF instance. A caller whose
//! certificate and token disagree is refused at create (nothing is stored) and
//! at every later operation.
//!
//! # Ownerless resources
//!
//! A resource created with no verified identity has no owner. Whether that is
//! allowed is the `required` flag, [`identity_required`] by default:
//!
//! - under the `dev` SBI profile (plaintext, nothing to verify) an anonymous
//!   caller may create, and an ownerless resource is managed by anyone, as
//!   before this binding existed;
//! - under `production` an anonymous create is refused, and an ownerless
//!   resource (one restored from a state file written before the binding) is
//!   **frozen**: no caller can prove it created it, so none may modify or
//!   delete it. It keeps working until it lapses or the NF drops it, and its
//!   consumer re-creates it, this time bound (the rule nrfd #1809 settled on).
//!
//! An NF that persists resources across a restart restores pre-binding ones
//! ownerless, so under production they are frozen; one whose resources carry a
//! lifetime must cap the restored lifetime (nrfd caps at 24 h, #1831), or a
//! frozen resource nobody may remove can outlive the upgrade indefinitely.
//!
//! This module reproduces the API of the per-NF copies written for #1860,
//! #1861 and #1862 (same names and signatures), so those move onto it by
//! replacing the copy with `use nextgcore_sbi::owner_binding;`; the one rule
//! they then gain is the production freeze above.
//!
//! # Use
//!
//! ```ignore
//! // create: before the body is stored
//! let owner = match owner_binding::owner_for_new_resource(&request, "Subscribe") {
//!     Ok(owner) => owner,
//!     Err(refused) => return *refused,
//! };
//! // modify / delete: straight after the lookup, before any side effect
//! if let Some(refused) = owner_binding::refuse_non_owner(sub.owner.as_deref(), &request, "Unsubscribe") {
//!     return refused;
//! }
//! ```
//!
//! An unknown ID stays `404`, checked first: a `403` for a missing resource
//! would tell a prober nothing it could not learn from the `404` anyway, but the
//! owner of a resource that is gone must still see it gone.

use crate::message::{SbiRequest, SbiResponse};
use crate::security::SbiProfile;
use crate::server::BearerRefusal;

/// Certificate NF types that identify a relay rather than the consumer.
pub const RELAY_NF_TYPES: &[&str] = &["SCP", "SEPP"];

/// #2113: whether a certificate naming `nf_types` (RFC 9310 NFTypes) is a
/// relay's: it names at least one type and every one is a relay type
/// ([`RELAY_NF_TYPES`]). A certificate that also names a consumer type -- say
/// `[SCP, PCF]` -- is that consumer's, not a relay's: its holder is identified
/// and typed by it, so it cannot borrow another NF's token by calling itself an
/// SCP. A certificate naming no types is not a relay's either (see the module
/// docs: it fails closed).
pub fn is_relay_certificate<S: AsRef<str>>(nf_types: &[S]) -> bool {
    !nf_types.is_empty()
        && nf_types.iter().all(|t| {
            RELAY_NF_TYPES
                .iter()
                .any(|r| r.eq_ignore_ascii_case(t.as_ref().trim()))
        })
}

/// #2210: whether the consumer's own typed client certificate (RFC 9310
/// NFTypes, not a relay's: [`is_relay_certificate`] is false) shows it to be an
/// `expected`. `Ok` when it does, else `Err` with why.
///
/// TS 33.310 §6.1.3c.3: an NF certificate's "nfTypes shall contain NF type for
/// the Network Function instance", and an NF instance has one type (TS 29.510
/// `NFProfile.nfType`). So, once the relay types are set aside (#2113: `[SCP,
/// PCF]` is the PCF's), the certificate must name exactly one NF type, and it
/// must be `expected`. A certificate naming two consumer types, `[EES, AMF]`
/// say, describes no single NF instance and is refused for both rather than
/// read as either. This is the certificate half of [`verified_nf_type`],
/// shared with gates whose token half is not an NRF lookup (eesd: the EES is
/// not an NRF `NFType`).
pub fn certificate_nf_type_refusal<S: AsRef<str>>(
    nf_types: &[S],
    expected: &str,
) -> Result<(), String> {
    let mut own: Vec<&str> = Vec::new();
    for t in nf_types.iter().map(|t| t.as_ref().trim()) {
        let relay = RELAY_NF_TYPES.iter().any(|r| r.eq_ignore_ascii_case(t));
        if !relay && !own.iter().any(|o| o.eq_ignore_ascii_case(t)) {
            own.push(t);
        }
    }
    let names: Vec<&str> = nf_types.iter().map(|t| t.as_ref()).collect();
    match own.as_slice() {
        [only] if only.eq_ignore_ascii_case(expected) => Ok(()),
        [_] | [] => Err(format!(
            "the requester's certificate names {names:?}, not {expected}"
        )),
        _ => Err(format!(
            "the requester's certificate names several NF types {names:?}; an NF instance's \
             certificate names its one NF type (TS 33.310 §6.1.3c.3), so it is not shown to \
             be an {expected}"
        )),
    }
}

/// NF Instance IDs are UUIDs (TS 29.571 `NfInstanceId`), compared without case.
pub fn same_nf_instance_id(a: &str, b: &str) -> bool {
    a.trim().eq_ignore_ascii_case(b.trim())
}

/// Whether a verified identity is required to create a resource and an
/// ownerless one is frozen: on under the `production` SBI profile, off under
/// `dev` (see the module docs).
pub fn identity_required() -> bool {
    SbiProfile::resolve().is_production()
}

/// The caller's verified NF Instance ID: `Ok(None)` when it proved none,
/// `Err(detail)` when its certificate and token name different NF instances,
/// or (#2065, under [`identity_required`]) when its only identity is a
/// certificate that names no NF type.
pub fn verified_consumer_id(request: &SbiRequest) -> Result<Option<String>, String> {
    verified_consumer_id_with(request, identity_required())
}

/// How often `warn_untyped_certificate` may log (R32 on #2089, #2082).
pub const UNTYPED_CERTIFICATE_WARN_INTERVAL: std::time::Duration =
    std::time::Duration::from_secs(60);

/// The most distinct certificate IDs `UntypedCertificateWarnings` remembers
/// per interval; past it the WARN says "at least" this many (#2210). Bounds the
/// memory a peer presenting fresh IDs can make it hold.
pub const UNTYPED_CERTIFICATE_DISTINCT_MAX: usize = 1024;

/// The rate limiter behind [`warn_untyped_certificate`] (R32 on #2089, #2210).
/// It counts distinct certificates, by NF instance ID, rather than lookups: one
/// request can look its caller up several times (owner check, type check), and
/// one certificate presented on every request is still one certificate.
#[derive(Debug, Default)]
struct UntypedCertificateWarnings {
    last: Option<std::time::Instant>,
    /// Distinct IDs seen since `last` was logged, other than the logged one.
    seen: std::collections::BTreeSet<String>,
    logged: String,
    overflowed: bool,
}

impl UntypedCertificateWarnings {
    const fn new() -> Self {
        Self {
            last: None,
            seen: std::collections::BTreeSet::new(),
            logged: String::new(),
            overflowed: false,
        }
    }

    /// Note `nf_instance_id` at `now`. `Some((n, at_least))` means log now, and
    /// that `n` other distinct certificates (`at_least`: the cap was reached)
    /// were seen since the previous WARN; `None` means it was only counted.
    fn note(&mut self, nf_instance_id: &str, now: std::time::Instant) -> Option<(usize, bool)> {
        let id = nf_instance_id.trim().to_ascii_lowercase();
        if self
            .last
            .is_some_and(|at| now.duration_since(at) < UNTYPED_CERTIFICATE_WARN_INTERVAL)
        {
            if id != self.logged && !self.seen.contains(&id) {
                if self.seen.len() < UNTYPED_CERTIFICATE_DISTINCT_MAX {
                    self.seen.insert(id);
                } else {
                    self.overflowed = true;
                }
            }
            return None;
        }
        self.seen.remove(&id);
        let others = (std::mem::take(&mut self.seen).len(), self.overflowed);
        self.overflowed = false;
        self.last = Some(now);
        self.logged = id;
        Some(others)
    }
}

/// R32 on #2089 (#2082): under production a client certificate without RFC 9310
/// NFTypes is no identity, so a consumer issued one is refused or treated as
/// its token alone with nothing in the logs. Say so at WARN, at most once per
/// [`UNTYPED_CERTIFICATE_WARN_INTERVAL`] process-wide, with how many other
/// distinct certificates were seen meanwhile (#2210: certificates, not
/// lookups), so an operator can find relays and consumers whose certificates
/// were issued without NFTypes. Rate-limited because a peer can present one on
/// every request. Returns whether it logged.
fn warn_untyped_certificate(nf_instance_id: &str) -> bool {
    static WARNINGS: std::sync::Mutex<UntypedCertificateWarnings> =
        std::sync::Mutex::new(UntypedCertificateWarnings::new());
    let noted = WARNINGS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .note(nf_instance_id, std::time::Instant::now());
    let Some((others, at_least)) = noted else {
        return false;
    };
    log::warn!(
        "a client certificate without RFC 9310 NFTypes (NF instance {nf_instance_id}) is no \
         identity under the production SBI profile: it cannot be told from a relay's. Reissue \
         it with the NF's type ({}{others} other distinct such certificates seen since the \
         previous warning, at most one warning per {}s)",
        if at_least { "at least " } else { "" },
        UNTYPED_CERTIFICATE_WARN_INTERVAL.as_secs()
    );
    true
}

/// [`verified_consumer_id`] with an explicit `required` (the production rule of
/// #2065 for an untyped certificate).
pub fn verified_consumer_id_with(
    request: &SbiRequest,
    required: bool,
) -> Result<Option<String>, String> {
    let untyped = request.peer_cert_nf_types.is_empty()
        && request
            .peer_cert_nf_instance_id
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
    if required && untyped {
        // #2065: an untyped certificate is not an identity under production.
        warn_untyped_certificate(request.peer_cert_nf_instance_id.as_deref().unwrap_or(""));
        return match request
            .oauth2_subject
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(sub) => Ok(Some(sub.to_string())),
            None => Err(
                "the requester's client certificate names no NF type (RFC 9310 \
                         NFTypes), so it cannot be told from a relay's, and it presented no \
                         access token"
                    .to_string(),
            ),
        };
    }
    let relay = is_relay_certificate(&request.peer_cert_nf_types);
    let cert = request
        .peer_cert_nf_instance_id
        .as_deref()
        .filter(|s| !relay && !s.trim().is_empty());
    let token = request
        .oauth2_subject
        .as_deref()
        .filter(|s| !s.trim().is_empty());
    match (cert, token) {
        (Some(c), Some(t)) if !same_nf_instance_id(c, t) => Err(format!(
            "the requester's client certificate ({c:?}) and access token subject ({t:?}) \
             name different NF instances"
        )),
        (Some(c), _) => Ok(Some(c.trim().to_string())),
        (None, Some(t)) => Ok(Some(t.trim().to_string())),
        (None, None) => Ok(None),
    }
}

/// Whether the verified access token of `sub` may be used on the connection `request` came
/// by (#2912). TS 33.501 §13.4.1.1.2: the producer "checks that the NF Instance ID in the
/// subject claim within the access token matches the NF Instance ID in the subjectAltName
/// in the NF Service Consumer's TLS client certificate".
///
/// The certificate's identity is read as in [`verified_consumer_id`]: a relay's is not the
/// consumer's, and nor, under `production`, is one that names no NF type. The token alone
/// decides then, as without a certificate.
pub fn check_token_holder(request: &SbiRequest, sub: &str) -> Result<(), BearerRefusal> {
    check_token_holder_with(request, sub, identity_required())
}

/// [`check_token_holder`] with an explicit `required` (the rule for an untyped certificate).
pub fn check_token_holder_with(
    request: &SbiRequest,
    sub: &str,
    required: bool,
) -> Result<(), BearerRefusal> {
    let types = &request.peer_cert_nf_types;
    let holder = request
        .peer_cert_nf_instance_id
        .as_deref()
        .filter(|id| !id.trim().is_empty())
        .filter(|_| !is_relay_certificate(types))
        .filter(|_| !(required && types.is_empty()));
    match holder {
        Some(holder) if !same_nf_instance_id(holder, sub) => Err(BearerRefusal::InvalidToken(
            "the access token was issued to another NF instance than the one the client \
             certificate names"
                .to_string(),
        )),
        _ => Ok(()),
    }
}

/// The owner to record for a resource `request` is creating, under
/// [`identity_required`]. `Err` is the `403` to send instead of creating.
pub fn owner_for_new_resource(
    request: &SbiRequest,
    operation: &str,
) -> Result<Option<String>, Box<SbiResponse>> {
    owner_for_new_resource_with(request, operation, identity_required())
}

/// [`owner_for_new_resource`] with an explicit `required`. `Ok(None)` only when
/// the caller proved no identity and none is `required`.
pub fn owner_for_new_resource_with(
    request: &SbiRequest,
    operation: &str,
    required: bool,
) -> Result<Option<String>, Box<SbiResponse>> {
    match verified_consumer_id_with(request, required) {
        Err(why) => Err(Box::new(forbidden(operation, &why))),
        Ok(None) if required => Err(Box::new(forbidden(
            operation,
            "the requester has no verified identity (client certificate or access token), \
             so the resource could not be bound to it",
        ))),
        Ok(owner) => Ok(owner),
    }
}

/// Why `request` may not act on a resource bound to `owner`, or `None` if it
/// may, under [`identity_required`].
pub fn non_owner_refusal(owner: Option<&str>, request: &SbiRequest) -> Option<String> {
    non_owner_refusal_with(owner, request, identity_required())
}

/// [`non_owner_refusal`] with an explicit `required`: an ownerless resource is
/// open when not `required` and frozen when it is.
pub fn non_owner_refusal_with(
    owner: Option<&str>,
    request: &SbiRequest,
    required: bool,
) -> Option<String> {
    let Some(owner) = owner else {
        return required.then(|| {
            "the resource has no verified owner (it predates owner binding), so no \
             requester can be shown to have created it"
                .to_string()
        });
    };
    match verified_consumer_id_with(request, required) {
        Err(why) => Some(why),
        Ok(None) => Some(format!(
            "the requester has no verified identity; the resource belongs to NF instance \
             {owner}"
        )),
        Ok(Some(caller)) if !same_nf_instance_id(&caller, owner) => Some(format!(
            "the resource belongs to NF instance {owner}, not the requester ({caller})"
        )),
        Ok(Some(_)) => None,
    }
}

/// [`non_owner_refusal`] as the `403` to send. `Some` means refuse and change
/// nothing.
pub fn refuse_non_owner(
    owner: Option<&str>,
    request: &SbiRequest,
    operation: &str,
) -> Option<SbiResponse> {
    refuse_non_owner_with(owner, request, operation, identity_required())
}

/// [`refuse_non_owner`] with an explicit `required`.
pub fn refuse_non_owner_with(
    owner: Option<&str>,
    request: &SbiRequest,
    operation: &str,
    required: bool,
) -> Option<SbiResponse> {
    let why = non_owner_refusal_with(owner, request, required)?;
    Some(forbidden(operation, &why))
}

/// A resource identifier nobody can guess: 122 random bits (UUID v4), so
/// knowing one ID tells a peer nothing about another, and IDs never repeat
/// across a restart.
pub fn unguessable_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

// ---------------------------------------------------------------------------
// #2099: the caller's verified NF type
// ---------------------------------------------------------------------------

/// How long an NRF answer about a caller's NF type is reused (#2099, the
/// ausfd #1964 figure).
pub const NF_TYPE_TTL: std::time::Duration = std::time::Duration::from_secs(60);

/// #2123 (R41): how long an NRF answer that a caller is NOT of a type is
/// reused. Short, so an NF the NRF has only just registered (its profile not
/// yet visible when first looked up) is refused for seconds rather than for
/// [`NF_TYPE_TTL`]. Not zero, because a refusal is free to provoke: a peer
/// replaying refused requests would otherwise cost one NRF query each.
pub const NF_TYPE_NEGATIVE_TTL: std::time::Duration = std::time::Duration::from_secs(5);

/// At most this many cached answers; a full cache drops the expired ones, then
/// everything, rather than grow.
const NF_TYPE_CACHE_MAX: usize = 1024;

/// (NRF URI, NF type, NF instance ID) -> (that NRF lists that instance with
/// that type, valid until). Both answers are cached; a lookup that fails is
/// never cached: it refuses, and the next call asks again.
///
/// The NRF URI is part of the key (#2120), so after the configured NRF changes
/// the old NRF's answers are never reused: the new NRF is asked. The type is
/// part of it too, so an instance's answer as one type is never its answer as
/// another.
type NfTypeCache = std::collections::HashMap<String, (bool, std::time::Instant)>;

fn nf_type_cache() -> std::sync::MutexGuard<'static, NfTypeCache> {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<NfTypeCache>> = std::sync::OnceLock::new();
    CACHE
        .get_or_init(|| std::sync::Mutex::new(NfTypeCache::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

fn nf_type_key(nrf_uri: &str, nf_type: &str, id: &str) -> String {
    // #2139: a space cannot occur in a URI or an NF type, so the first two
    // parts cannot run into anything. The id comes last: it can be a token
    // `sub`, which is not validated as a UUID and may itself hold a space, but
    // as the final field it cannot shift where the URI or the type ends, so two
    // different (URI, type, id) triples still cannot share a key.
    format!(
        "{} {} {}",
        nrf_uri.trim().trim_end_matches('/'),
        nf_type.to_ascii_uppercase(),
        id.trim().to_ascii_lowercase()
    )
}

/// The `seed_nf_type_for_test` answers: (NF type, NF instance ID) keys, valid
/// whichever NRF is configured, or none.
#[cfg(any(test, feature = "test-support"))]
fn seeded_nf_types() -> std::sync::MutexGuard<'static, std::collections::HashSet<String>> {
    static SEEDED: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> =
        std::sync::OnceLock::new();
    SEEDED
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// Tests (of this crate and, through the `test-support` feature, of the NFs):
/// record that the NRF lists `id` as an `nf_type`, for the whole test run and
/// whichever NRF is configured (none included), so a token-identified caller
/// needs no NRF. Only ever adds a positive answer for that one type, so tests
/// using their own ids cannot collide.
#[cfg(any(test, feature = "test-support"))]
pub fn seed_nf_type_for_test(id: &str, nf_type: crate::types::NfType) {
    seeded_nf_types().insert(nf_type_key("", nf_type.to_str(), id));
}

#[cfg(any(test, feature = "test-support"))]
fn seeded_nf_type(id: &str, nf_type: crate::types::NfType) -> bool {
    seeded_nf_types().contains(&nf_type_key("", nf_type.to_str(), id))
}

#[cfg(not(any(test, feature = "test-support")))]
fn seeded_nf_type(_id: &str, _nf_type: crate::types::NfType) -> bool {
    false
}

/// #2237: whether `id` is seeded as some NF type other than `nf_type`. An NF
/// instance has one `nfType` (TS 29.510 NFProfile), so the NRF would list it,
/// but not as `nf_type`: the lookup answers "not listed", and a test that
/// seeds a GMLC pins the type rule instead of the no-NRF refusal.
#[cfg(any(test, feature = "test-support"))]
fn seeded_as_another_nf_type(id: &str, nf_type: crate::types::NfType) -> bool {
    let own = nf_type_key("", nf_type.to_str(), id);
    let suffix = format!(" {}", id.trim().to_ascii_lowercase());
    seeded_nf_types()
        .iter()
        .any(|key| *key != own && key.ends_with(&suffix))
}

#[cfg(not(any(test, feature = "test-support")))]
fn seeded_as_another_nf_type(_id: &str, _nf_type: crate::types::NfType) -> bool {
    false
}

/// The one NRF client the lookups share, rebuilt only when the NRF URI changes.
pub(crate) fn nrf_client(nrf_uri: &str) -> Option<std::sync::Arc<crate::client::SbiClient>> {
    static CLIENT: std::sync::Mutex<Option<(String, std::sync::Arc<crate::client::SbiClient>)>> =
        std::sync::Mutex::new(None);
    let mut held = CLIENT.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((uri, client)) = held.as_ref() {
        if uri == nrf_uri {
            return Some(client.clone());
        }
    }
    // #1617: the NRF client TLS for an https NRF URI or the production profile.
    let config = crate::nrf_tls::nrf_client_config_for_uri(nrf_uri)?
        .with_connect_timeout(std::time::Duration::from_secs(2))
        .with_request_timeout(std::time::Duration::from_secs(3));
    let client = std::sync::Arc::new(crate::client::SbiClient::new(config));
    *held = Some((nrf_uri.to_string(), client.clone()));
    Some(client)
}

/// #2099: NFDiscovery at `nrf_uri` of instance `id` as an `nf_type` (TS 29.510
/// §6.2.3.2.3.1, `target-nf-instance-id`). `Ok(true)` only for a 200 that lists
/// `id` itself with that `nfType`, so an NRF that ignores the instance filter
/// cannot vouch for an unlisted caller. `Err` when the NRF does not answer
/// usably. Uncached; [`verified_nf_type`] caches.
pub async fn nrf_lists_nf_type_at(
    nrf_uri: &str,
    id: &str,
    nf_type: crate::types::NfType,
    requester: Option<crate::types::NfType>,
) -> Result<bool, String> {
    let client = nrf_client(nrf_uri).ok_or_else(|| format!("invalid NRF URI {nrf_uri:?}"))?;
    let mut request = SbiRequest::get("/nnrf-disc/v1/nf-instances");
    request.http.set_param("target-nf-type", nf_type.to_str());
    if let Some(requester) = requester {
        request
            .http
            .set_param("requester-nf-type", requester.to_str());
    }
    request.http.set_param("target-nf-instance-id", id);
    let resp = client
        .send_request(request)
        .await
        .map_err(|e| format!("the NRF lookup failed: {e}"))?;
    if resp.status != 200 {
        return Err(format!("the NRF lookup returned {}", resp.status));
    }
    let body: serde_json::Value = serde_json::from_str(resp.http.content.as_deref().unwrap_or(""))
        .map_err(|e| format!("the NRF lookup answer does not parse: {e}"))?;
    Ok(body["nfInstances"].as_array().is_some_and(|list| {
        list.iter().any(|i| {
            i["nfInstanceId"]
                .as_str()
                .is_some_and(|n| same_nf_instance_id(n, id))
                && i["nfType"]
                    .as_str()
                    .is_some_and(|t| t.eq_ignore_ascii_case(nf_type.to_str()))
        })
    }))
}

/// [`nrf_lists_nf_type_at`] at the configured NRF, through the cache.
async fn nrf_lists_nf_type(id: &str, nf_type: crate::types::NfType) -> Result<bool, String> {
    if seeded_nf_type(id, nf_type) {
        return Ok(true);
    }
    if seeded_as_another_nf_type(id, nf_type) {
        return Ok(false);
    }
    let ctx = crate::context::global_context();
    let nrf_uri = ctx
        .get_nrf_uri()
        .await
        .ok_or("no NRF is configured to look the caller up")?;
    let requester = requester_nf_type(
        ctx.get_self_instance().await.map(|i| i.nf_type),
        crate::nf_instance_id::own_nf_type(),
    );
    cached_nrf_lists_nf_type_at(&nrf_uri, id, nf_type, requester).await
}

/// #2123 (#2120 item 3): the `requester-nf-type` of the lookup, which TS 29.510
/// makes mandatory (nrfd answers 400 without it): this NF's self instance's
/// type, else the type it resolved its NF Instance ID as
/// ([`crate::nf_instance_id::own_nf_type`]), so an NF that never registers a
/// self instance (udrd before #2123) still names itself.
fn requester_nf_type(
    self_instance: Option<crate::types::NfType>,
    own: Option<crate::types::NfType>,
) -> Option<crate::types::NfType> {
    self_instance.or(own)
}

fn cached_nf_type(nrf_uri: &str, id: &str, nf_type: crate::types::NfType) -> Option<bool> {
    let (listed, until) = nf_type_cache()
        .get(&nf_type_key(nrf_uri, nf_type.to_str(), id))
        .copied()?;
    (std::time::Instant::now() < until).then_some(listed)
}

/// [`nrf_lists_nf_type_at`] through the cache: a positive answer is reused for
/// [`NF_TYPE_TTL`], a negative one for [`NF_TYPE_NEGATIVE_TTL`]; a failed
/// lookup is not cached.
async fn cached_nrf_lists_nf_type_at(
    nrf_uri: &str,
    id: &str,
    nf_type: crate::types::NfType,
    requester: Option<crate::types::NfType>,
) -> Result<bool, String> {
    if let Some(listed) = cached_nf_type(nrf_uri, id, nf_type) {
        return Ok(listed);
    }
    let key = nf_type_key(nrf_uri, nf_type.to_str(), id);
    let listed = nrf_lists_nf_type_at(nrf_uri, id, nf_type, requester).await?;
    let mut cache = nf_type_cache();
    if cache.len() >= NF_TYPE_CACHE_MAX {
        let now = std::time::Instant::now();
        cache.retain(|_, (_, until)| now < *until);
        if cache.len() >= NF_TYPE_CACHE_MAX {
            cache.clear();
        }
    }
    let ttl = if listed {
        NF_TYPE_TTL
    } else {
        NF_TYPE_NEGATIVE_TTL
    };
    cache.insert(key, (listed, std::time::Instant::now() + ttl));
    Ok(listed)
}

/// #2099 (CONVENTIONS: a caller's NF type is verified, never assumed): `Ok`
/// when the caller of `request` is shown to be an `expected`, else `Err` with
/// why. The one rule smfd's AMF-change gate (#2078) and lmfd's
/// LocationContextTransfer (#2077) apply:
///
/// - the caller's identity is [`verified_consumer_id`]'s; none, or a
///   certificate/token mismatch, refuses;
/// - the consumer's own client certificate naming NF types (RFC 9310, TS
///   33.310 §6.1.3c) must name `expected` as its one NF type
///   ([`certificate_nf_type_refusal`], #2210: `[EES, AMF]` is neither). A
///   relay's certificate (one naming relay types only,
///   [`is_relay_certificate`]) is not the consumer's; one naming a relay type
///   and a consumer type is (#2113);
/// - otherwise -- a token alone, a token through an SCP or SEPP, or a
///   certificate without NF types plus a token -- the NRF must list the
///   token's verified subject as an `expected` ([`nrf_lists_nf_type_at`],
///   cached for [`NF_TYPE_TTL`], a negative answer for
///   [`NF_TYPE_NEGATIVE_TTL`]), and a lookup that fails refuses. An access
///   token names no NF type of its consumer (TS 29.510 `AccessTokenClaims`), so
///   the NRF is the only verified source;
/// - a certificate without NF types and no token refuses: it cannot be told
///   apart from a relay's.
pub async fn verified_nf_type(
    request: &SbiRequest,
    expected: crate::types::NfType,
) -> Result<(), String> {
    verified_nf_type_with(request, expected, identity_required()).await
}

/// [`verified_nf_type`] with an explicit `required` (the production rule of
/// #2065, passed on to [`verified_consumer_id_with`]): under it a certificate
/// without NF types and no token is refused as no identity at all, before any
/// NF-type check.
pub async fn verified_nf_type_with(
    request: &SbiRequest,
    expected: crate::types::NfType,
    required: bool,
) -> Result<(), String> {
    let want = expected.to_str();
    match verified_consumer_id_with(request, required)? {
        Some(_) => {}
        None => return Err("the requester has no verified identity".to_string()),
    }
    let types = &request.peer_cert_nf_types;
    let relay = is_relay_certificate(types);
    let cert = request
        .peer_cert_nf_instance_id
        .as_deref()
        .is_some_and(|c| !c.trim().is_empty());
    if cert && !relay && !types.is_empty() {
        return certificate_nf_type_refusal(types, want);
    }
    let Some(sub) = request
        .oauth2_subject
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err(format!(
            "the requester's certificate names no NF types and it sent no access token, \
             so it cannot be shown to be an {want}"
        ));
    };
    match nrf_lists_nf_type(sub, expected).await {
        Ok(true) => Ok(()),
        Ok(false) => Err(format!("the NRF does not list {sub} as an {want}")),
        Err(e) => {
            log::warn!("{e}; refusing {sub}'s {want}-only request");
            Err(format!("the NRF does not list {sub} as an {want} ({e})"))
        }
    }
}

/// The verified identity of a caller whose access token was verified and that is shown to be
/// of another type than `nf_type`, by the rule of [`verified_nf_type`] (#3321). `Err` says
/// why not, also when the NRF does not answer. Without `production`, a caller without a
/// token can have a certificate that names its type.
pub async fn verified_as_other_than(
    request: &SbiRequest,
    nf_type: crate::types::NfType,
) -> Result<String, String> {
    let required = identity_required();
    let id = verified_consumer_id_with(request, required)?
        .ok_or("the requester has no verified identity")?;
    let types = &request.peer_cert_nf_types;
    let own_certificate = !types.is_empty() && !is_relay_certificate(types);
    if own_certificate
        && types
            .iter()
            .any(|t| t.trim().eq_ignore_ascii_case(nf_type.to_str()))
    {
        return Err(format!("the requester is an {}", nf_type.to_str()));
    }
    let token = request.oauth2_subject.as_deref().map(str::trim);
    match token.filter(|t| !t.is_empty()) {
        None if required => Err("the requester sent no access token".to_string()),
        None if own_certificate => Ok(id),
        None => Err("nothing shows the type of the requester".to_string()),
        Some(_) if own_certificate => Ok(id),
        Some(subject) => match nrf_lists_nf_type(subject, nf_type).await? {
            true => Err(format!("the requester is an {}", nf_type.to_str())),
            false => Ok(id),
        },
    }
}

/// The `403` for a caller that may not use `operation` because it is not a
/// verified `expected` NF, or `None` to go on (#2082): the gate an NF-type-only
/// route (Nudm_UEAU's AUSF, the NSACF's local-configs update) runs before it
/// reads or changes anything.
///
/// The rule is [`verified_nf_type_with`]'s: a typed non-relay certificate
/// decides by its own NF types; a token alone, a token through a relay, or an
/// untyped certificate with a token is the NRF's to vouch for; an untyped
/// certificate alone, a relay's certificate alone and an anonymous caller are
/// refused. Under `production` nothing else is admitted. Under dev a caller
/// that presents no typed certificate and no token (plaintext, nothing to
/// verify) is admitted as before; a typed certificate or a token is still
/// checked.
pub async fn nf_type_refusal_with(
    request: &SbiRequest,
    expected: crate::types::NfType,
    operation: &str,
    production: bool,
) -> Option<SbiResponse> {
    if let Err(why) = verified_consumer_id_with(request, production) {
        return Some(forbidden(operation, &why));
    }
    let types = &request.peer_cert_nf_types;
    let typed_certificate = !types.is_empty() && !is_relay_certificate(types);
    let token = request
        .oauth2_subject
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    if !production && !token && !typed_certificate {
        return None;
    }
    match verified_nf_type_with(request, expected, production).await {
        Ok(()) => None,
        Err(why) => Some(forbidden(operation, &why)),
    }
}

/// [`nf_type_refusal_with`] under the process's SBI profile.
pub async fn nf_type_refusal(
    request: &SbiRequest,
    expected: crate::types::NfType,
    operation: &str,
) -> Option<SbiResponse> {
    nf_type_refusal_with(request, expected, operation, identity_required()).await
}

fn forbidden(operation: &str, why: &str) -> SbiResponse {
    // debug, not warn: a peer can send these at will (#1620 review m7).
    log::debug!("{operation} refused: {why}");
    crate::server::send_forbidden(&format!("{operation}: {why}"), None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caller(cert: Option<&str>, token: Option<&str>, types: &[&str]) -> SbiRequest {
        let mut r = SbiRequest::post("/x");
        r.peer_cert_nf_instance_id = cert.map(str::to_string);
        r.oauth2_subject = token.map(str::to_string);
        r.peer_cert_nf_types = types.iter().map(|t| t.to_string()).collect();
        r
    }

    // ---- #2099: verified_nf_type ----

    use crate::types::NfType;

    /// #2912: who may use a token, by the certificate of the connection.
    #[test]
    fn a_token_is_for_the_nf_the_certificate_names_2912() {
        const HOLDER: &str = "6b1d7e3c-0000-4000-8000-000000000AF0";
        const OTHER: &str = "6b1d7e3c-0000-4000-8000-0000000005f0";
        let production = true;
        for (cert, types, sub, required, passes) in [
            // The consumer's own certificate; IDs are compared without case.
            (Some(HOLDER), &["AMF"][..], HOLDER, production, true),
            (
                Some(HOLDER),
                &["AMF"],
                &HOLDER.to_lowercase(),
                production,
                true,
            ),
            (Some(HOLDER), &["AMF"], OTHER, production, false),
            (Some(HOLDER), &["AMF"], OTHER, false, false),
            (Some(HOLDER), &["AMF"], "", production, false),
            // A relay's; one that names a consumer type too is not a relay's.
            (Some(HOLDER), &["SCP"], OTHER, production, true),
            (Some(HOLDER), &["sepp", "SCP"], OTHER, production, true),
            (Some(HOLDER), &["SCP", "PCF"], OTHER, production, false),
            // No NF type: no identity under production (#2065).
            (Some(HOLDER), &[], OTHER, production, true),
            (Some(HOLDER), &[], OTHER, false, false),
            // No certificate, or one that names no NF instance.
            (None, &[], OTHER, production, true),
            (Some(" "), &["AMF"], OTHER, production, true),
        ] {
            let mut request = SbiRequest::get("/nudm-sdm/v2/imsi-1/am-data");
            request.peer_cert_nf_instance_id = cert.map(str::to_string);
            request.peer_cert_nf_types = types.iter().map(|t| t.to_string()).collect();
            let checked = check_token_holder_with(&request, sub, required);
            assert_eq!(
                checked.is_ok(),
                passes,
                "{cert:?} {types:?} {sub} {required}"
            );
            if let Err(refusal) = checked {
                let answer = refusal.into_response();
                let challenge = answer.http.get_header("WWW-Authenticate").cloned();
                assert_eq!(answer.status, 401);
                assert!(challenge.is_some_and(|c| c.contains("error=\"invalid_token\"")));
                assert!(!answer.http.content.unwrap_or_default().contains(HOLDER));
            }
        }
    }

    /// #2237: an instance seeded as one NF type is listed as that type and as
    /// no other (an NF instance has one `nfType`, TS 29.510), with no NRF
    /// asked, so a test that seeds a GMLC pins the type rule.
    ///
    /// REVERT-VERIFIED: with `seeded_as_another_nf_type` answering false, the
    /// AMF lookup goes to the (absent) NRF and is an error, not `Ok(false)`.
    #[tokio::test]
    async fn a_seeded_instance_is_not_listed_as_another_type_2237() {
        const ID: &str = "dddddddd-2237-4000-8000-0000000000d1";
        seed_nf_type_for_test(ID, NfType::Gmlc);
        assert_eq!(nrf_lists_nf_type(ID, NfType::Gmlc).await, Ok(true));
        assert_eq!(nrf_lists_nf_type(ID, NfType::Amf).await, Ok(false));
    }

    /// A stand-in NRF: `listed` are AMFs, `smf` an SMF, `err` answers 500.
    /// Counts the lookups.
    async fn stand_in_nrf_2099(
        listed: &'static str,
        smf: &'static str,
        err: &'static str,
    ) -> (
        crate::server::SbiServer,
        String,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        crate::security::set_sbi_profile_override(crate::security::SbiProfile::Dev);
        let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let a = asked.clone();
        let (server, addr) =
            crate::test_support::sbi_server_on_free_port(move |req: SbiRequest| {
                let a = a.clone();
                async move {
                    a.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let id = req
                        .http
                        .params
                        .get("target-nf-instance-id")
                        .cloned()
                        .unwrap_or_default();
                    if id == err {
                        return SbiResponse::with_status(500);
                    }
                    let list = if id == listed {
                        vec![serde_json::json!({ "nfInstanceId": listed, "nfType": "AMF" })]
                    } else if id == smf {
                        vec![serde_json::json!({ "nfInstanceId": smf, "nfType": "SMF" })]
                    } else {
                        vec![]
                    };
                    SbiResponse::with_status(200)
                        .with_json_body(&serde_json::json!({ "nfInstances": list }))
                        .expect("json")
                }
            })
            .await;
        (server, format!("http://127.0.0.1:{}", addr.port()), asked)
    }

    /// **#2099**: the NRF lookup passes only a 200 listing the instance itself
    /// with that `nfType`. Another type, an unknown instance, an error and an
    /// NRF that does not answer refuse.
    ///
    /// REVERT-VERIFIED: with the `nfType` check dropped, "an SMF is not an AMF"
    /// fails.
    #[tokio::test]
    async fn the_nrf_lookup_of_a_type_fails_closed_2099() {
        const AMF: &str = "aaaaaaaa-2099-4000-8000-0000000000a1";
        const SMF: &str = "bbbbbbbb-2099-4000-8000-0000000000b1";
        const ERR: &str = "cccccccc-2099-4000-8000-0000000000c1";
        let (_nrf, nrf, _) = stand_in_nrf_2099(AMF, SMF, ERR).await;
        let at = |id: &'static str| nrf_lists_nf_type_at(&nrf, id, NfType::Amf, Some(NfType::Smf));
        assert_eq!(at(AMF).await, Ok(true), "a listed AMF is an AMF");
        assert_eq!(at(SMF).await, Ok(false), "an SMF is not an AMF");
        assert_eq!(at("dddddddd-2099-4000-8000-0000000000d1").await, Ok(false));
        assert!(at(ERR).await.is_err(), "an NRF error is a failed lookup");
        let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_port = dead.local_addr().unwrap().port();
        drop(dead);
        assert!(
            nrf_lists_nf_type_at(
                &format!("http://127.0.0.1:{dead_port}"),
                AMF,
                NfType::Amf,
                None
            )
            .await
            .is_err(),
            "an NRF that does not answer is a failed lookup"
        );
    }

    /// **#2123 (R41)**: a negative answer is reused only for
    /// [`NF_TYPE_NEGATIVE_TTL`], so an NF the NRF lists a moment later is
    /// admitted within seconds; a positive one for [`NF_TYPE_TTL`].
    ///
    /// REVERT-VERIFIED: with a negative answer cached for `NF_TYPE_TTL`, the
    /// `negative lifetime` assertion fails.
    #[tokio::test]
    async fn a_negative_answer_is_reused_for_seconds_only_2123() {
        const AMF: &str = "aaaaaaaa-2123-4000-8000-0000000000a2";
        const NOT: &str = "dddddddd-2123-4000-8000-0000000000d2";
        let (_nrf, nrf, asked) = stand_in_nrf_2099(AMF, "-", "-").await;
        let n = || asked.load(std::sync::atomic::Ordering::SeqCst);
        let until = |id: &str| {
            nf_type_cache()
                .get(&nf_type_key(&nrf, "AMF", id))
                .map(|(_, until)| *until)
                .expect("cached")
        };
        let before = std::time::Instant::now();
        assert_eq!(
            cached_nrf_lists_nf_type_at(&nrf, NOT, NfType::Amf, None).await,
            Ok(false)
        );
        assert_eq!(
            cached_nrf_lists_nf_type_at(&nrf, NOT, NfType::Amf, None).await,
            Ok(false)
        );
        assert_eq!(n(), 1, "a negative answer is reused at once");
        assert!(
            until(NOT) <= std::time::Instant::now() + NF_TYPE_NEGATIVE_TTL,
            "negative lifetime"
        );
        assert!(until(NOT) >= before + NF_TYPE_NEGATIVE_TTL);
        assert_eq!(
            cached_nrf_lists_nf_type_at(&nrf, AMF, NfType::Amf, None).await,
            Ok(true)
        );
        assert!(until(AMF) >= before + NF_TYPE_TTL, "positive lifetime");
        // Lapsed: asked again.
        nf_type_cache()
            .get_mut(&nf_type_key(&nrf, "AMF", NOT))
            .expect("cached")
            .1 = std::time::Instant::now();
        assert_eq!(
            cached_nrf_lists_nf_type_at(&nrf, NOT, NfType::Amf, None).await,
            Ok(false)
        );
        assert_eq!(n(), 3, "a lapsed negative answer is asked again");
    }

    /// **#2123 (#2120 item 3)**: the lookup's `requester-nf-type` is the self
    /// instance's type, else the type this process resolved its NF Instance ID
    /// as, so an NF that registers no self instance still names itself.
    ///
    /// REVERT-VERIFIED: with the fallback dropped (`self_instance` alone), the
    /// `no self instance` assertion fails.
    #[test]
    fn the_requester_falls_back_to_the_own_nf_type_2123() {
        assert_eq!(
            requester_nf_type(Some(NfType::Smf), Some(NfType::Udr)),
            Some(NfType::Smf)
        );
        assert_eq!(
            requester_nf_type(None, Some(NfType::Udr)),
            Some(NfType::Udr),
            "no self instance"
        );
        assert_eq!(requester_nf_type(None, None), None);
    }

    /// **#2099**: an NRF answer is reused within [`NF_TYPE_TTL`] (one lookup for
    /// two asks), and a failed lookup is never cached (asked again each time).
    ///
    /// REVERT-VERIFIED: with the cache bypassed, "the answer is reused" fails;
    /// with a failed lookup turned into a cached `false`, the failed lookup's
    /// `is_err` assertion fails.
    #[tokio::test]
    async fn answers_are_cached_and_failures_are_not_2099() {
        const AMF: &str = "aaaaaaaa-2099-4000-8000-0000000000a2";
        const ERR: &str = "cccccccc-2099-4000-8000-0000000000c2";
        let (_nrf, nrf, asked) = stand_in_nrf_2099(AMF, "-", ERR).await;
        let n = || asked.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            cached_nrf_lists_nf_type_at(&nrf, AMF, NfType::Amf, None).await,
            Ok(true)
        );
        assert_eq!(
            cached_nrf_lists_nf_type_at(&nrf, AMF, NfType::Amf, None).await,
            Ok(true)
        );
        assert_eq!(n(), 1, "the answer is reused");
        assert!(cached_nrf_lists_nf_type_at(&nrf, ERR, NfType::Amf, None)
            .await
            .is_err());
        assert!(cached_nrf_lists_nf_type_at(&nrf, ERR, NfType::Amf, None)
            .await
            .is_err());
        assert_eq!(n(), 3, "a failure is not cached");
    }

    /// A stand-in NRF for #2120 that lists `listed` as an AMF and records each
    /// lookup's `target-nf-type`.
    async fn recording_nrf_2120(
        listed: &'static str,
    ) -> (
        crate::server::SbiServer,
        String,
        std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    ) {
        crate::security::set_sbi_profile_override(crate::security::SbiProfile::Dev);
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let s = seen.clone();
        let (server, addr) =
            crate::test_support::sbi_server_on_free_port(move |req: SbiRequest| {
                let s = s.clone();
                async move {
                    let param = |k: &str| req.http.params.get(k).cloned().unwrap_or_default();
                    let target = param("target-nf-type");
                    s.lock().unwrap().push(target.clone());
                    let list = if param("target-nf-instance-id") == listed && target == "AMF" {
                        vec![serde_json::json!({ "nfInstanceId": listed, "nfType": "AMF" })]
                    } else {
                        vec![]
                    };
                    SbiResponse::with_status(200)
                        .with_json_body(&serde_json::json!({ "nfInstances": list }))
                        .expect("json")
                }
            })
            .await;
        (server, format!("http://127.0.0.1:{}", addr.port()), seen)
    }

    /// **#2120 (1)**: the cache keeps an instance's answer as one NF type apart
    /// from its answer as another. An AMF the NRF lists, cached as an AMF, is
    /// asked about again as an SMF, and is not one.
    ///
    /// REVERT-VERIFIED: with the type dropped from `nf_type_key`, the SMF ask is
    /// answered `Ok(true)` from the AMF's cached answer and "is not an SMF"
    /// fails.
    #[tokio::test]
    async fn the_cache_keeps_each_nf_type_apart_2120() {
        const AMF: &str = "aaaaaaaa-2120-4000-8000-0000000000a1";
        let (_nrf, nrf, seen) = recording_nrf_2120(AMF).await;
        let ask = |nf_type| cached_nrf_lists_nf_type_at(&nrf, AMF, nf_type, Some(NfType::Lmf));
        assert_eq!(ask(NfType::Amf).await, Ok(true), "a listed AMF is an AMF");
        assert_eq!(ask(NfType::Smf).await, Ok(false), "is not an SMF");
        assert_eq!(ask(NfType::Smf).await, Ok(false), "still not an SMF");
        assert_eq!(
            *seen.lock().unwrap(),
            ["AMF", "SMF"],
            "the SMF ask went to the NRF once, then was cached"
        );
    }

    /// **#2120 (2)**: the cache keeps each NRF's answers apart, so after the NRF
    /// URI changes the new NRF is asked rather than the old one's answer reused.
    /// The same NRF written with a trailing `/` is the same NRF.
    ///
    /// REVERT-VERIFIED: with the NRF URI dropped from `nf_type_key`, the new
    /// NRF is never asked: the old NRF's `Ok(true)` is returned and "the new
    /// NRF does not list it" fails.
    #[tokio::test]
    async fn the_cache_keeps_each_nrf_apart_2120() {
        const AMF: &str = "aaaaaaaa-2120-4000-8000-0000000000a2";
        let (_old, old_nrf, old_seen) = recording_nrf_2120(AMF).await;
        let (_new, new_nrf, new_seen) = recording_nrf_2120("-").await;
        let ask = |nrf: String| async move {
            cached_nrf_lists_nf_type_at(&nrf, AMF, NfType::Amf, Some(NfType::Lmf)).await
        };
        assert_eq!(ask(old_nrf.clone()).await, Ok(true), "the old NRF lists it");
        assert_eq!(ask(format!("{old_nrf}/")).await, Ok(true));
        assert_eq!(old_seen.lock().unwrap().len(), 1, "one ask of the old NRF");
        assert_eq!(
            ask(new_nrf.clone()).await,
            Ok(false),
            "the new NRF does not list it"
        );
        assert_eq!(new_seen.lock().unwrap().len(), 1, "the new NRF was asked");
    }

    /// **#2162** (R42 on #2173): the two rules that refuse a certificate naming
    /// no NF types with no token, each pinned by its exact sentence with the
    /// profile passed explicitly, so both run on every run whatever the
    /// process-wide profile: under production #2065's (no identity at all),
    /// under dev #2099's typeless check. The lmfd/smfd tests assert dev's
    /// through their handlers.
    ///
    /// REVERT-VERIFIED: with `verified_consumer_id_with`'s untyped rule applied
    /// under dev too (`if untyped` without `required`), the dev case yields
    /// production's sentence and the `dev` assertion fails.
    #[tokio::test]
    async fn a_typeless_certificate_is_refused_by_the_profiles_rule_2162() {
        let typeless = caller(Some(A), None, &[]);
        let production = verified_nf_type_with(&typeless, NfType::Lmf, true).await;
        let dev = verified_nf_type_with(&typeless, NfType::Lmf, false).await;
        assert_eq!(
            production,
            Err::<(), String>(
                "the requester's client certificate names no NF type (RFC 9310 NFTypes), so it \
                 cannot be told from a relay's, and it presented no access token"
                    .to_string()
            ),
            "production"
        );
        assert_eq!(
            dev,
            Err::<(), String>(
                "the requester's certificate names no NF types and it sent no access token, so it \
                 cannot be shown to be an LMF"
                    .to_string()
            ),
            "dev"
        );
    }

    /// **#2099**: the caller-side rule. A certificate of the consumer naming NF
    /// types decides alone (no NRF); a certificate without NF types and no
    /// token, an anonymous caller and a certificate/token mismatch refuse; a
    /// token (alone or through an SCP) is the NRF's to vouch for, here seeded.
    ///
    /// Both profiles are passed explicitly (`verified_nf_type_with`), so the
    /// test reads no process-global profile and passes run alone (#2089 R40:
    /// it used to depend on a sibling having set Dev). Under production
    /// (#2065) the typeless certificate is refused as no identity at all,
    /// before the NF-type check; under dev it reaches the NF-type check and is
    /// refused there.
    ///
    /// REVERT-VERIFIED: with "no NF types" counted as `expected` (the #1860
    /// rule), the dev typeless certificate is admitted and its `unwrap_err`
    /// panics; with #2065's untyped arm off, the production typeless
    /// certificate gets the NF-type message and "no identity" fails.
    #[tokio::test]
    async fn verified_nf_type_takes_the_certificate_else_the_nrf_2099() {
        const AMF: &str = "aaaaaaaa-2099-4000-8000-0000000000a3";
        const SCP: &str = "55555555-2099-4000-8000-000000000005";
        seed_nf_type_for_test(AMF, NfType::Amf);
        for production in [true, false] {
            let ok = |r: SbiRequest| async move {
                verified_nf_type_with(&r, NfType::Amf, production).await
            };
            assert_eq!(
                ok(caller(Some(B), None, &["AMF"])).await,
                Ok(()),
                "direct AMF (production={production})"
            );
            assert!(ok(caller(Some(B), None, &["SMF"]))
                .await
                .unwrap_err()
                .contains("not AMF"));
            assert!(ok(caller(None, None, &[])).await.is_err(), "anonymous");
            assert!(
                ok(caller(Some(A), Some(B), &["AMF"])).await.is_err(),
                "mismatch"
            );
            assert_eq!(
                ok(caller(None, Some(AMF), &[])).await,
                Ok(()),
                "seeded token (production={production})"
            );
            assert_eq!(
                ok(caller(Some(SCP), Some(AMF), &["SCP"])).await,
                Ok(()),
                "SCP + token (production={production})"
            );
            assert_eq!(
                ok(caller(Some(AMF), Some(AMF), &[])).await,
                Ok(()),
                "typeless certificate plus its token (production={production})"
            );
        }
        let production = verified_nf_type_with(&caller(Some(AMF), None, &[]), NfType::Amf, true)
            .await
            .unwrap_err();
        assert!(
            production.contains("names no NF type (RFC 9310 NFTypes)")
                && production.contains("presented no access token"),
            "under production a typeless certificate alone is no identity: {production}"
        );
        let dev = verified_nf_type_with(&caller(Some(AMF), None, &[]), NfType::Amf, false)
            .await
            .unwrap_err();
        assert!(
            dev.contains("names no NF types") && dev.contains("cannot be shown to be an AMF"),
            "under dev a typeless certificate alone fails the NF-type check: {dev}"
        );
    }

    /// **#2113**: a certificate naming a relay type AND a consumer type is the
    /// consumer's, not a relay's. `[SCP, PCF]` relaying an AMF's token (seeded
    /// in the NRF as an AMF) is refused: its own id disagrees with the token's,
    /// and carrying the AMF's own id it is still typed by its certificate, which
    /// names no AMF. A relay-only certificate (`[SCP]`, `[SCP, SEPP]`) still
    /// lets the token decide.
    ///
    /// REVERT-VERIFIED: with `is_relay_certificate` back to "any type is a
    /// relay type", the `[SCP, PCF]` cases resolve to the AMF's token and the
    /// `mixed certificate` assertions fail.
    #[tokio::test]
    async fn a_certificate_naming_a_relay_and_a_consumer_type_is_the_consumers_2113() {
        const AMF: &str = "aaaaaaaa-2113-4000-8000-0000000000a3";
        const MIXED: &str = "cccccccc-2113-4000-8000-0000000000c3";
        seed_nf_type_for_test(AMF, NfType::Amf);
        let ok = |r: SbiRequest| async move { verified_nf_type(&r, NfType::Amf).await };
        assert!(is_relay_certificate(&["SCP"]));
        assert!(is_relay_certificate(&["scp", "SEPP"]));
        assert!(!is_relay_certificate(&["SCP", "PCF"]));
        assert!(!is_relay_certificate::<&str>(&[]));
        assert_eq!(
            verified_consumer_id(&caller(Some(MIXED), None, &["SCP", "PCF"])),
            Ok(Some(MIXED.into())),
            "mixed certificate: its own id is the identity"
        );
        assert!(
            verified_consumer_id(&caller(Some(MIXED), Some(AMF), &["SCP", "PCF"])).is_err(),
            "mixed certificate: it cannot relay another NF's token"
        );
        let refused = ok(caller(Some(MIXED), Some(AMF), &["SCP", "PCF"])).await;
        assert!(
            refused.is_err(),
            "mixed certificate + AMF token: {refused:?}"
        );
        let refused = ok(caller(Some(AMF), Some(AMF), &["PCF", "SCP"]))
            .await
            .unwrap_err();
        assert!(
            refused.contains("not AMF"),
            "mixed certificate typed: {refused}"
        );
        assert_eq!(
            ok(caller(Some(MIXED), Some(AMF), &["SCP", "SEPP"])).await,
            Ok(()),
            "relay-only certificate: the token decides"
        );
        assert_eq!(
            ok(caller(Some(AMF), None, &["AMF", "SCP"])).await,
            Ok(()),
            "a mixed certificate naming AMF is an AMF"
        );
    }

    /// **#2210**: a certificate naming two consumer NF types describes no single
    /// NF instance (TS 33.310 §6.1.3c.3: "the NF type for the Network Function
    /// instance"), so it is refused as either, even with a token the NRF lists
    /// as the expected type: the typed certificate decides. Relay types are set
    /// aside first (#2113), a repeated type is one type, and case is ignored.
    ///
    /// REVERT-VERIFIED: with `certificate_nf_type_refusal` back to "names
    /// `expected` among others", `[AMF, SMF]` is admitted and "two consumer
    /// types" fails.
    #[tokio::test]
    async fn a_certificate_naming_two_consumer_types_is_neither_2210() {
        const AMF: &str = "aaaaaaaa-2210-4000-8000-0000000000a1";
        seed_nf_type_for_test(AMF, NfType::Amf);
        let ok = |r: SbiRequest| async move { verified_nf_type(&r, NfType::Amf).await };
        for types in [
            &["AMF", "SMF"][..],
            &["SMF", "amf"][..],
            &["AMF", "SCP", "PCF"][..],
        ] {
            let why = ok(caller(Some(AMF), None, types)).await.unwrap_err();
            assert!(
                why.contains("several NF types") && why.contains("6.1.3c.3"),
                "two consumer types {types:?}: {why}"
            );
            assert!(
                ok(caller(Some(AMF), Some(AMF), types)).await.is_err(),
                "two consumer types {types:?} + the AMF's own token"
            );
        }
        assert_eq!(certificate_nf_type_refusal(&["AMF", "amf"], "AMF"), Ok(()));
        assert_eq!(certificate_nf_type_refusal(&["SEPP", "AMF"], "AMF"), Ok(()));
        assert!(certificate_nf_type_refusal(&["SMF"], "AMF")
            .unwrap_err()
            .contains("not AMF"));
        assert_eq!(
            ok(caller(Some(AMF), None, &["AMF"])).await,
            Ok(()),
            "control: the AMF's own certificate"
        );
    }

    /// R32 on #2089 (#2082): an untyped certificate under production is logged
    /// at WARN at most once per interval; the ones in between are counted, not
    /// logged.
    ///
    /// REVERT-VERIFIED: with the interval check dropped, the second call logs
    /// and the `!` assertion fails.
    #[test]
    fn an_untyped_certificate_warns_at_most_once_per_interval_2082() {
        // The limiter is process-wide; another test may have just logged, so
        // the first call here is not asserted, only the one right after it.
        let _ = warn_untyped_certificate("aaaaaaaa-2082-4000-8000-0000000000f1");
        assert!(
            !warn_untyped_certificate("aaaaaaaa-2082-4000-8000-0000000000f2"),
            "a second untyped certificate within the interval is not logged again"
        );
    }

    /// **#2210**: the untyped-certificate WARN counts distinct certificates, not
    /// lookups. Within one interval, the same certificate looked up again and
    /// again is not counted, and neither is the one that was logged. Two other
    /// distinct ones are counted once each, case-insensitively, and the next
    /// interval's WARN reports exactly 2. Past the cap it says "at least". Own
    /// limiter instance and synthetic instants, so no process-global or clock
    /// is involved.
    ///
    /// REVERT-VERIFIED: with `note` counting every in-interval call (the
    /// pre-#2210 counter), the report is `(6, false)` and "distinct
    /// certificates, not lookups" fails.
    #[test]
    fn the_untyped_certificate_warn_counts_distinct_certificates_2210() {
        let t0 = std::time::Instant::now();
        let mut w = UntypedCertificateWarnings::new();
        assert_eq!(w.note("aaaa-1", t0), Some((0, false)), "the first one logs");
        let inside = t0 + std::time::Duration::from_secs(1);
        for id in ["aaaa-1", "aaaa-1", "bbbb-2", "BBBB-2", "bbbb-2", "cccc-3"] {
            assert_eq!(w.note(id, inside), None, "{id}: counted, not logged");
        }
        let next = t0 + UNTYPED_CERTIFICATE_WARN_INTERVAL;
        assert_eq!(
            w.note("dddd-4", next),
            Some((2, false)),
            "distinct certificates, not lookups"
        );
        let inside = next + std::time::Duration::from_secs(1);
        for i in 0..=UNTYPED_CERTIFICATE_DISTINCT_MAX {
            assert_eq!(w.note(&format!("id-{i}"), inside), None);
        }
        assert_eq!(
            w.note("eeee-5", next + UNTYPED_CERTIFICATE_WARN_INTERVAL),
            Some((UNTYPED_CERTIFICATE_DISTINCT_MAX, true)),
            "capped: at least the cap"
        );
    }

    /// **#2082**: the NF-type gate. Under production only a verified `expected`
    /// passes (its own typed certificate, or a token the NRF lists as one); an
    /// untyped certificate alone, a relay's alone, a wrong type, a token the NRF
    /// does not list and an anonymous caller are refused 403. Under dev an
    /// unidentified plaintext caller passes, but a typed certificate or a token
    /// is still checked.
    ///
    /// REVERT-VERIFIED: with the gate reduced to the pre-#2082 rule (an empty
    /// type list passes), the production untyped-certificate case passes and
    /// its `is_some` fails.
    #[tokio::test]
    async fn the_nf_type_gate_admits_only_a_verified_type_2082() {
        const AUSF: &str = "aaaaaaaa-2082-4000-8000-0000000000a1";
        const OTHER: &str = "bbbbbbbb-2082-4000-8000-0000000000b1";
        const SCP: &str = "55555555-2082-4000-8000-000000000005";
        seed_nf_type_for_test(AUSF, NfType::Ausf);
        let gate = |r: SbiRequest, production: bool| async move {
            nf_type_refusal_with(&r, NfType::Ausf, "Op", production)
                .await
                .map(|resp| resp.status)
        };
        for production in [true, false] {
            assert_eq!(
                gate(caller(Some(AUSF), None, &["AUSF"]), production).await,
                None
            );
            assert_eq!(
                gate(caller(None, Some(AUSF), &[]), production).await,
                None,
                "a token the NRF lists as an AUSF"
            );
            assert_eq!(
                gate(caller(Some(SCP), Some(AUSF), &["SCP"]), production).await,
                None,
                "an AUSF's token through an SCP"
            );
            assert_eq!(
                gate(caller(Some(OTHER), None, &["SMF"]), production).await,
                Some(403),
                "another type's certificate (production={production})"
            );
            assert_eq!(
                gate(caller(Some(SCP), Some(OTHER), &["SCP"]), production).await,
                Some(403),
                "a token the NRF does not list as an AUSF"
            );
            assert_eq!(
                gate(caller(Some(AUSF), Some(OTHER), &["AUSF"]), production).await,
                Some(403),
                "a certificate and token that disagree"
            );
        }
        // Production refuses what proves no AUSF at all.
        for (what, r) in [
            (
                "an untyped certificate alone",
                caller(Some(AUSF), None, &[]),
            ),
            (
                "a relay's certificate alone",
                caller(Some(SCP), None, &["SCP"]),
            ),
            ("an anonymous caller", caller(None, None, &[])),
        ] {
            assert_eq!(gate(r, true).await, Some(403), "production: {what}");
        }
        // Dev: an unidentified plaintext caller is admitted as before.
        assert_eq!(gate(caller(None, None, &[]), false).await, None);
        assert_eq!(gate(caller(Some(SCP), None, &["SCP"]), false).await, None);
    }

    const A: &str = "aaaaaaaa-1865-4000-8000-000000000001";
    const B: &str = "bbbbbbbb-1865-4000-8000-000000000002";

    /// REVERT-VERIFIED: with the mismatch arm removed the (A, B) caller
    /// resolves to A and the `is_err` assertion fails; with the relay filter
    /// removed the SCP-certificate cases resolve to B.
    #[test]
    fn the_identity_is_the_certificate_else_the_token_and_they_must_agree() {
        assert_eq!(
            verified_consumer_id_with(&caller(Some(A), None, &["AMF"]), false),
            Ok(Some(A.into()))
        );
        assert_eq!(
            verified_consumer_id_with(&caller(None, Some(A), &[]), false),
            Ok(Some(A.into()))
        );
        assert_eq!(
            verified_consumer_id_with(&caller(Some(A), Some(&A.to_uppercase()), &[]), false),
            Ok(Some(A.into()))
        );
        // Through an SCP: its certificate is not the consumer; the token is.
        assert_eq!(
            verified_consumer_id_with(&caller(Some(B), Some(A), &["SCP"]), false),
            Ok(Some(A.into()))
        );
        assert_eq!(
            verified_consumer_id_with(&caller(Some(B), None, &["sepp"]), false),
            Ok(None)
        );
        assert_eq!(
            verified_consumer_id_with(&caller(None, None, &[]), false),
            Ok(None)
        );
        assert!(verified_consumer_id_with(&caller(Some(A), Some(B), &["AMF"]), false).is_err());
    }

    /// #2065: under production a certificate naming no NF type is not an identity:
    /// alone it is refused (it cannot be told from an untyped relay's, which would
    /// own every resource created through it); with a token the token's `sub` is
    /// the caller. Typed certificates and dev are unchanged. REVERT-VERIFIED: with
    /// the untyped arm removed, the lone untyped certificate is accepted as A.
    #[test]
    fn an_untyped_certificate_is_no_identity_under_production_2065() {
        assert!(
            verified_consumer_id_with(&caller(Some(A), None, &[]), true).is_err(),
            "an untyped certificate alone must be refused"
        );
        assert_eq!(
            verified_consumer_id_with(&caller(Some(B), Some(A), &[]), true),
            Ok(Some(A.into())),
            "with a token, the token's sub is the caller"
        );
        assert_eq!(
            verified_consumer_id_with(&caller(Some(A), None, &["AMF"]), true),
            Ok(Some(A.into())),
            "a typed certificate is still an identity"
        );
        // Dev: as before.
        assert_eq!(
            verified_consumer_id_with(&caller(Some(A), None, &[]), false),
            Ok(Some(A.into()))
        );
        // Through the create and manage paths.
        assert!(owner_for_new_resource_with(&caller(Some(A), None, &[]), "Create", true).is_err());
        assert!(non_owner_refusal_with(Some(A), &caller(Some(A), None, &[]), true).is_some());
        assert_eq!(
            non_owner_refusal_with(Some(A), &caller(Some(B), Some(A), &[]), true),
            None
        );
    }

    /// (#2065: the certificates here are typed, an AMF's; an untyped one is no
    /// identity under `required`, see `an_untyped_certificate_is_no_identity_...`.)
    /// REVERT-VERIFIED: with the `required` arm removed the anonymous create
    /// under `required` returns `Ok(None)`; with the mismatch mapped to
    /// `Ok(None)` the mixed caller is not refused.
    #[test]
    fn create_refuses_a_mismatch_always_and_an_anonymous_caller_when_required() {
        let mixed = caller(Some(A), Some(B), &["AMF"]);
        for required in [false, true] {
            let refused = owner_for_new_resource_with(&mixed, "Subscribe", required)
                .expect_err("certificate and token disagree");
            assert_eq!(refused.status, 403);
            assert_eq!(
                owner_for_new_resource_with(&caller(None, Some(A), &[]), "Subscribe", required)
                    .ok(),
                Some(Some(A.into()))
            );
        }
        let anonymous = caller(None, None, &[]);
        assert_eq!(
            owner_for_new_resource_with(&anonymous, "Subscribe", false).ok(),
            Some(None)
        );
        let refused = owner_for_new_resource_with(&anonymous, "Subscribe", true)
            .expect_err("production refuses an anonymous create");
        assert_eq!(refused.status, 403);
    }

    /// REVERT-VERIFIED: with the caller comparison dropped (any verified caller
    /// passes) the foreign-certificate and foreign-token cases pass; with the
    /// frozen arm dropped the ownerless resource opens under `required`.
    #[test]
    fn only_the_owner_manages_a_bound_resource_and_an_ownerless_one_is_frozen_when_required() {
        for required in [false, true] {
            assert_eq!(
                non_owner_refusal_with(Some(A), &caller(Some(A), None, &["AMF"]), required),
                None
            );
            assert_eq!(
                non_owner_refusal_with(Some(A), &caller(None, Some(A), &[]), required),
                None
            );
            assert_eq!(
                non_owner_refusal_with(Some(A), &caller(Some(B), Some(A), &["SCP"]), required),
                None
            );
            for other in [
                caller(Some(B), None, &["AMF"]),
                caller(None, Some(B), &[]),
                caller(None, None, &[]),
                caller(Some(A), Some(B), &["AMF"]),
                caller(Some(A), None, &["SCP"]),
            ] {
                assert!(
                    non_owner_refusal_with(Some(A), &other, required).is_some(),
                    "{other:?} must not manage A's resource (required={required})"
                );
            }
        }
        // Ownerless: open under dev, frozen under production, for every caller.
        assert_eq!(
            non_owner_refusal_with(None, &caller(Some(B), None, &["AMF"]), false),
            None
        );
        for anyone in [caller(Some(B), None, &["AMF"]), caller(None, None, &[])] {
            let resp = refuse_non_owner_with(None, &anyone, "Unsubscribe", true)
                .expect("an ownerless resource is frozen under production");
            assert_eq!(resp.status, 403);
        }
        let resp = refuse_non_owner_with(Some(A), &caller(None, Some(B), &[]), "Op", false)
            .expect("a foreign caller is refused");
        assert_eq!(resp.status, 403);
    }

    #[test]
    fn ids_are_unguessable() {
        let (x, y) = (unguessable_id(), unguessable_id());
        assert_ne!(x, y);
        assert_eq!(x.len(), 32);
        assert!(x.chars().all(|c| c.is_ascii_hexdigit()), "{x}");
    }

    /// #3321: the caller is someone, and not a DCCF.
    #[tokio::test]
    async fn another_type_is_shown_by_the_certificate_or_the_nrf_3321() {
        const NWDAF: &str = "33213321-0000-4000-8000-0000000000a1";
        const DCCF: &str = "33213321-0000-4000-8000-0000000000d1";
        const UNKNOWN: &str = "33213321-0000-4000-8000-0000000000e1";
        seed_nf_type_for_test(NWDAF, NfType::Nwdaf);
        seed_nf_type_for_test(DCCF, NfType::Dccf);
        let call = |cert: Option<&str>, types: &[&str], token: Option<&str>| {
            let mut r = SbiRequest::get("/x");
            r.peer_cert_nf_instance_id = cert.map(str::to_string);
            r.peer_cert_nf_types = types.iter().map(|t| t.to_string()).collect();
            r.oauth2_subject = token.map(str::to_string);
            r
        };
        for (cert, types, token, want) in [
            (None, &[][..], Some(NWDAF), true),
            (Some(NWDAF), &["NWDAF"][..], Some(NWDAF), true),
            // Through an SCP the token decides.
            (Some(UNKNOWN), &["SCP"][..], Some(NWDAF), true),
            (Some(UNKNOWN), &["SCP"][..], Some(DCCF), false),
            (None, &[][..], Some(DCCF), false),
            (Some(DCCF), &["DCCF"][..], Some(DCCF), false),
            (Some(NWDAF), &["NWDAF", "dccf"][..], Some(NWDAF), false),
            // No NRF answers for this one.
            (None, &[][..], Some(UNKNOWN), false),
            (Some(NWDAF), &["NWDAF"][..], Some(DCCF), false),
            (None, &[][..], None, false),
        ] {
            let got = verified_as_other_than(&call(cert, types, token), NfType::Dccf).await;
            assert_eq!(got.is_ok(), want, "{cert:?} {types:?} {token:?}: {got:?}");
        }
        // No token: only outside production.
        let request = call(Some(NWDAF), &["NWDAF"], None);
        let got = verified_as_other_than(&request, NfType::Dccf).await;
        assert_eq!(got.is_ok(), !identity_required());
    }
}
