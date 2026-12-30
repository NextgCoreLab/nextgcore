//! Demo D445A (nextgsim#480): AF-facing UE ID retrieval, `POST
//! /3gpp-ueid/v1/retrieve`.
//!
//! # What it does
//!
//! An AF names a UE by the source address of its traffic and gets back the UE's
//! External Identifier (TS 23.502 §4.15.10, "AF specific UE ID retrieval"):
//!
//! 1. The request is a TS 29.522 `UeIdReq` `{afId, ueIpAddr: {ipv4Addr}}`.
//! 2. Steps 7-8: `Nbsf_Management_Discovery` by `ipv4Addr` (TS 29.521
//!    `GET /nbsf-management/v1/pcfBindings`) gives the UE's SUPI.
//! 3. Steps 9-10: `Nudm_SDM_Get` GetSupiOrGpsi (TS 29.503
//!    `GET /nudm-sdm/v2/{supi}/id-translation-result?requested-gpsi-type=EXT_ID`)
//!    gives the `extid-` GPSI.
//! 4. The answer is a TS 29.522 `UeIdInfo` `{externalId}`: the bare
//!    `username@realm`, with no `extid-` prefix. Without an External Identifier
//!    the answer is 404; an MSISDN is never handed out instead.
//!
//! The AF then names the UE by that `externalId` in a T8 monitoring request,
//! which the existing GPSI resolution ([`crate::resolve_gpsi_to_supi`]) turns back
//! into the SUPI through the same UDM operation.
//!
//! # Labelled deviations (why this is demo code)
//!
//! - **The External Identifier is per subscriber, not per AF.** udmd ignores
//!   `af-id` / `app-port-id`, so every AF gets the same identifier. §4.15.10's
//!   identifier is AF-specific.
//! - **NAT is not handled.** Steps 3-6 (`Nupf_GetUEPrivateIPaddrAndIdentifiers`)
//!   are skipped: the demo runs the UPF without NAT toward the AF's network.
//! - **The token scope `nnef-ueid` is nextgcore NRF policy**, not 3GPP surface:
//!   the 3GPP OpenAPI of this northbound API defines no scope (TS 23.222 and
//!   TS 33.122 put it behind CAPIF). `nnef-ueid` is the NF-facing Nnef_UEId
//!   service (TS 29.591 §5.6, #2271), offered to the GMLC and the LMF; while
//!   this route is served the NEF's NF profile offers it to AF consumers too
//!   (`admit_af`), so the NRF mints the scope for an AF-typed consumer (TS
//!   29.510 §6.1.6.2.3, `authorize_access_token`).
//! - **TS 29.522 is not vendored.** The shapes follow the Rel-18 OpenAPI
//!   `TS29522_UEId.yaml` (3gpp-ueid 1.1.1): `UeIdReq` has `afId` (required) and
//!   exactly one of `ueIpAddr` / `ueMacAddr`; `UeIdInfo` has `externalId`
//!   (required). Only `ueIpAddr.ipv4Addr` is served.
//!
//! # Gating and auth
//!
//! The route exists only in a build with the `demo-d445a-fl-t8` cargo feature,
//! and answers only while `demo.d445a-fl-t8` is active; otherwise it is the
//! router's ordinary 404. It checks its own bearer token whatever the listener
//! does, and fails closed: no or an invalid token is 401, a valid token without
//! the `nnef-ueid` scope is 403, and unavailable verification keys are 503. The
//! token's subject must then be an AF (#2271, R1 M1 on #2300): the scope also
//! belongs to Nnef_UEId's GMLC and LMF consumers, so it no longer implies an AF,
//! and any other subject is 403. No identity is returned in any of those cases.
//!
//! The listener-wide `NEXTGCORE_SBI_OAUTH2_REQUIRE` is NOT what protects this
//! route, and must stay off in the demo: nextgcore-sbi applies it to every route,
//! including the producer notification sink, and amfd and udmd send their
//! notifications without a token (TS 33.501 §13.4.1; nextgcore#1421). It would
//! also require the path's API name (`3gpp-ueid`) as the scope.

use nextgcore_sbi::server::BearerRefusal;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::{send_bad_request, send_method_not_allowed, send_not_found};

/// The demo key, as written under `demo:`.
pub const DEMO_KEY: &str = "d445a-fl-t8";

/// The D445A demo as nefd knows it. nefd behaves the same in both modes; the
/// modes are the AF's and the UE's.
pub const DEMO_SPEC: nextgcore_demo::DemoSpec = nextgcore_demo::DemoSpec {
    key: DEMO_KEY,
    modes: &["t8-exclusion", "poisoned-ue"],
    requires: &[],
};

/// The token scope the route requires, and the NF service name the NEF's
/// profile offers to AF-typed consumers (nextgcore NRF policy).
pub const SERVICE_NAME: &str = "nnef-ueid";

/// The northbound API name of TS 29.522 UE ID retrieval.
pub const API_NAME: &str = "3gpp-ueid";

/// Who the route asks, and what it verifies tokens with.
pub struct UeIdState {
    /// BSF API root (`--bsf-uri`).
    pub bsf_uri: String,
    /// UDM API root for Nudm_SDM (`--udm-sdm-uri`, else `--udm-uri`). Without one, that of the
    /// subscriber is looked for (#3548).
    pub udm_uri: Option<String>,
    /// The NRF's keys.
    pub jwks: nextgcore_sbi::oauth::JwksCache,
}

static STATE: OnceLock<Arc<UeIdState>> = OnceLock::new();

#[cfg(test)]
thread_local! {
    static TEST_STATE: std::cell::RefCell<Option<Arc<UeIdState>>> =
        const { std::cell::RefCell::new(None) };
}

/// Test-only: serve the route on this thread with `state` for the guard's
/// lifetime, without installing the process-wide state.
#[cfg(test)]
pub(crate) struct ServingOnThisThread;

#[cfg(test)]
impl ServingOnThisThread {
    pub(crate) fn new(state: Arc<UeIdState>) -> Self {
        TEST_STATE.with(|s| *s.borrow_mut() = Some(state));
        Self
    }
}

#[cfg(test)]
impl Drop for ServingOnThisThread {
    fn drop(&mut self) {
        TEST_STATE.with(|s| *s.borrow_mut() = None);
    }
}

fn current() -> Option<Arc<UeIdState>> {
    #[cfg(test)]
    if let Some(s) = TEST_STATE.with(|s| s.borrow().clone()) {
        return Some(s);
    }
    STATE.get().cloned()
}

/// Whether this process serves UE ID retrieval.
pub fn serving() -> bool {
    current().is_some()
}

/// Decide once at startup, before the NRF registration, from the demo's active
/// mode. With the demo active it needs a BSF and an NRF; a missing one is
/// a startup error rather than a route that can only answer 503.
pub fn install(
    mode: Option<&str>,
    bsf_uri: Option<String>,
    udm_uri: Option<String>,
    nrf_uri: &str,
) -> Result<bool, String> {
    let Some(mode) = mode else {
        return Ok(false);
    };
    let state = configure(bsf_uri, udm_uri, nrf_uri)?;
    nextgcore_demo::demo_log!(
        info,
        DEMO_KEY,
        "ueid: on (mode={mode}; POST /{API_NAME}/v1/retrieve, OAuth2 scope {SERVICE_NAME} \
         required, BSF {}, UDM {}, keys {})",
        state.bsf_uri,
        state.udm_uri.as_deref().unwrap_or("of the NRF"),
        state.jwks.jwks_uri()
    );
    let _ = STATE.set(Arc::new(state));
    Ok(true)
}

/// The route's state from the startup flags, or why it cannot be served.
fn configure(
    bsf_uri: Option<String>,
    udm_uri: Option<String>,
    nrf_uri: &str,
) -> Result<UeIdState, String> {
    let need = |what: &str, flag: &str, v: Option<String>| -> Result<String, String> {
        match v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
            Some(uri)
                if (uri.starts_with("http://") || uri.starts_with("https://"))
                    && crate::parse_host_port(&uri).is_some() =>
            {
                Ok(uri)
            }
            Some(uri) => Err(format!(
                "demo {DEMO_KEY}: {flag} {uri:?} is not an http(s)://host:port URI"
            )),
            None => Err(format!(
                "demo {DEMO_KEY}: UE ID retrieval needs the {what} ({flag})"
            )),
        }
    };
    let bsf_uri = need("BSF", "--bsf-uri", bsf_uri)?;
    let udm_uri = udm_uri
        .map(|uri| need("UDM", "--udm-sdm-uri or --udm-uri", Some(uri)))
        .transpose()?;
    let nrf = need(
        "NRF that issues AF tokens",
        "--nrf-uri",
        Some(nrf_uri.to_string()),
    )?;
    Ok(UeIdState {
        bsf_uri,
        udm_uri,
        jwks: nextgcore_sbi::oauth::JwksCache::for_nrf(&nrf),
    })
}

/// While the route is served, the NEF profile's `nnef-ueid` service (#2271:
/// Nnef_UEId, offered to the GMLC and the LMF by the shared
/// `nextgcore_sbi::nf_profiles::nef`) is offered to AF consumers too, so the NRF
/// mints the scope this route checks for an AF.
pub fn admit_af(profile: &mut serde_json::Value) {
    let Some(services) = profile["nfServices"].as_array_mut() else {
        return;
    };
    for svc in services
        .iter_mut()
        .filter(|s| s["serviceName"] == SERVICE_NAME)
    {
        if let Some(types) = svc["allowedNfTypes"].as_array_mut() {
            if !types.iter().any(|t| t == "AF") {
                types.push(serde_json::json!("AF"));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Outcomes, for /metrics.
// ---------------------------------------------------------------------------

static ANSWERED: AtomicU64 = AtomicU64::new(0);
static UNAUTHORIZED: AtomicU64 = AtomicU64::new(0);
static FORBIDDEN: AtomicU64 = AtomicU64::new(0);
static BAD_REQUEST: AtomicU64 = AtomicU64::new(0);
static NOT_FOUND: AtomicU64 = AtomicU64::new(0);
static UNAVAILABLE: AtomicU64 = AtomicU64::new(0);

const OUTCOMES: &[(&str, &AtomicU64)] = &[
    ("answered", &ANSWERED),
    ("unauthorized", &UNAUTHORIZED),
    ("forbidden", &FORBIDDEN),
    ("bad_request", &BAD_REQUEST),
    ("not_found", &NOT_FOUND),
    ("unavailable", &UNAVAILABLE),
];

/// Append `nef_ueid_requests_total{outcome}`.
pub fn render_metrics(out: &mut String) {
    use std::fmt::Write as _;
    let _ = writeln!(
        out,
        "# HELP nef_ueid_requests_total UE ID retrieval requests, by outcome (nextgsim#480)"
    );
    let _ = writeln!(out, "# TYPE nef_ueid_requests_total counter");
    for (outcome, n) in OUTCOMES {
        let _ = writeln!(
            out,
            "nef_ueid_requests_total{{outcome=\"{outcome}\"}} {}",
            n.load(Ordering::Relaxed)
        );
    }
}

// ---------------------------------------------------------------------------
// The route.
// ---------------------------------------------------------------------------

/// `/3gpp-ueid/v1/retrieve`, as dispatched by the router. With the demo off this
/// is the router's own 404, so the route does not exist.
pub async fn route(method: &str, path: &str, request: &SbiRequest) -> SbiResponse {
    let Some(state) = current() else {
        return send_not_found(&format!("Resource not found: {path}"), None);
    };
    if method != "POST" {
        return send_method_not_allowed(method, "retrieve");
    }
    retrieve(&state, request).await
}

/// Verify the bearer token: signature against the NRF's keys, audience NEF,
/// expiry, and scope [`SERVICE_NAME`]. Returns the token's `sub` (the AF's
/// nfInstanceId).
///
/// #1780: the decision and its answer are the shared server gate's
/// (`nextgcore_sbi::server::bearer_decision`, TS 29.500 §6.7.3): no token is 401
/// without `error`, an invalid one 401 `invalid_token`, another producer's
/// audience 403 ACCESS_TOKEN_CLAIM_MISMATCH, a missing scope 403
/// `insufficient_scope` naming it, unavailable keys 503.
pub async fn verify_token(
    jwks: &nextgcore_sbi::oauth::JwksCache,
    request: &SbiRequest,
) -> Result<String, BearerRefusal> {
    let header = request.http.get_header("authorization").map(|s| s.as_str());
    let claims = jwks.authorize_aud(header, None).await;
    nextgcore_sbi::server::bearer_decision(request, claims, Some("NEF"), Some(SERVICE_NAME))
}

fn problem(counter: &AtomicU64, response: SbiResponse) -> SbiResponse {
    counter.fetch_add(1, Ordering::Relaxed);
    response
}

/// A TS 29.522 `UeIdReq`, as far as this NEF serves it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UeIdReq {
    pub af_id: String,
    pub ipv4: std::net::Ipv4Addr,
}

/// Parse a `UeIdReq` body. `afId` is required, and exactly one of `ueIpAddr` /
/// `ueMacAddr`; only `ueIpAddr.ipv4Addr` is served.
pub fn parse_ue_id_req(body: Option<&str>) -> Result<UeIdReq, String> {
    let body = body.ok_or("missing request body")?;
    let v: serde_json::Value =
        serde_json::from_str(body).map_err(|e| format!("invalid JSON: {e}"))?;
    let af_id = match v.get("afId").and_then(|a| a.as_str()) {
        Some(a) if !a.is_empty() => a.to_string(),
        _ => return Err("afId is mandatory".into()),
    };
    match (v.get("ueIpAddr"), v.get("ueMacAddr")) {
        (Some(_), Some(_)) => Err("exactly one of ueIpAddr and ueMacAddr is allowed".into()),
        (None, None) => Err("one of ueIpAddr or ueMacAddr is mandatory".into()),
        (None, Some(_)) => Err("ueMacAddr is not supported by this NEF".into()),
        (Some(ip), None) => {
            let raw = ip
                .get("ipv4Addr")
                .and_then(|a| a.as_str())
                .ok_or("only ueIpAddr.ipv4Addr is supported by this NEF")?;
            let ipv4 = raw
                .parse()
                .map_err(|_| format!("ueIpAddr.ipv4Addr {raw:?} is not an IPv4 address"))?;
            Ok(UeIdReq { af_id, ipv4 })
        }
    }
}

/// Handle one retrieval against `state`.
pub async fn retrieve(state: &UeIdState, request: &SbiRequest) -> SbiResponse {
    let af = match verify_token(&state.jwks, request).await {
        Ok(sub) => sub,
        Err(refusal) => {
            nextgcore_demo::demo_log!(
                warn,
                DEMO_KEY,
                "ueid refused: {refusal:?}; no identity returned"
            );
            let response = crate::northbound_token::for_the_caller(refusal).into_response();
            let counter = match response.status {
                401 => &UNAUTHORIZED,
                403 => &FORBIDDEN,
                _ => &UNAVAILABLE,
            };
            return problem(counter, response);
        }
    };
    // #2271 (R1 M1 on #2300): the caller must be an AF. The `nnef-ueid` scope no
    // longer says so: it is Nnef_UEId's, which the NRF grants to the GMLC and
    // the LMF too. The token's verified subject is checked as an AF the way
    // every NF-type gate is (`owner_binding::verified_nf_type`), before the body
    // is read or any producer is asked.
    let mut caller = request.clone();
    caller.oauth2_subject = Some(af.clone());
    if let Err(why) =
        nextgcore_sbi::owner_binding::verified_nf_type(&caller, nextgcore_sbi::types::NfType::Af)
            .await
    {
        nextgcore_demo::demo_log!(
            warn,
            DEMO_KEY,
            "ueid refused: the caller {af} is not an AF ({why}); no identity returned"
        );
        return problem(
            &FORBIDDEN,
            nextgcore_sbi::server::send_forbidden(
                "UE ID retrieval is for an AF (TS 23.502 §4.15.10)",
                None,
            ),
        );
    }
    let req = match parse_ue_id_req(request.http.content.as_deref()) {
        Ok(r) => r,
        Err(why) => {
            return problem(
                &BAD_REQUEST,
                send_bad_request(&why, Some("MANDATORY_IE_INCORRECT")),
            )
        }
    };
    let supi = match bsf_supi(&state.bsf_uri, req.ipv4).await {
        Lookup::Found(supi) => supi,
        Lookup::NotFound(why) => {
            nextgcore_demo::demo_log!(
                info,
                DEMO_KEY,
                "ueid ipv4={} afId={} af={af}: no UE ({why})",
                req.ipv4,
                req.af_id
            );
            return problem(
                &NOT_FOUND,
                send_not_found("no UE is known at this address", Some("UE_NOT_FOUND")),
            );
        }
        Lookup::Unavailable(why) => {
            return problem(
                &UNAVAILABLE,
                crate::producer_unavailable("UE ID retrieval", &why),
            )
        }
    };
    let external_id = match udm_external_id(state.udm_uri.clone(), &supi).await {
        Lookup::Found(e) => e,
        Lookup::NotFound(why) => {
            nextgcore_demo::demo_log!(
                info,
                DEMO_KEY,
                "ueid ipv4={} afId={} af={af}: no External Identifier ({why})",
                req.ipv4,
                req.af_id
            );
            return problem(
                &NOT_FOUND,
                send_not_found(
                    "the UE at this address has no External Identifier",
                    Some("UE_NOT_FOUND"),
                ),
            );
        }
        Lookup::Unavailable(why) => {
            return problem(
                &UNAVAILABLE,
                crate::producer_unavailable("UE ID retrieval", &why),
            )
        }
    };
    let ue = nextgcore_sbi::log_redact::log_ue(&supi);
    nextgcore_demo::demo_log!(debug, DEMO_KEY, "ueid: {ue} is {supi}, {external_id}");
    nextgcore_demo::demo_log!(
        info,
        DEMO_KEY,
        "ueid ipv4={} afId={} af={af} ue={ue}",
        req.ipv4,
        req.af_id
    );
    ANSWERED.fetch_add(1, Ordering::Relaxed);
    SbiResponse::with_status(200)
        .with_json_body(&serde_json::json!({ "externalId": external_id }))
        .unwrap_or_else(|_| nextgcore_sbi::server::send_internal_error("serialize failed"))
}

/// The outcome of one southbound lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Lookup {
    Found(String),
    NotFound(String),
    Unavailable(String),
}

/// The client for a service request to the `target` producer at `uri`, carrying
/// the token when one is installed (#1661).
fn client_for(
    uri: &str,
    target: nextgcore_sbi::types::NfType,
) -> Result<nextgcore_sbi::client::SbiClient, String> {
    let (host, port) = crate::parse_host_port(uri).ok_or_else(|| format!("bad URI {uri}"))?;
    Ok(crate::service_client(&host, port, target))
}

/// §4.15.10 steps 7-8: the SUPI of the PDU session bound to `ipv4`.
async fn bsf_supi(bsf_uri: &str, ipv4: std::net::Ipv4Addr) -> Lookup {
    let client = match client_for(bsf_uri, nextgcore_sbi::types::NfType::Bsf) {
        Ok(c) => c,
        Err(e) => return Lookup::Unavailable(e),
    };
    let path = format!("/nbsf-management/v1/pcfBindings?ipv4Addr={ipv4}");
    match client.get(&path).await {
        Ok(r) if r.status == 200 => {
            let supi = r
                .http
                .content
                .as_deref()
                .and_then(|c| serde_json::from_str::<serde_json::Value>(c).ok())
                .and_then(|v| v.get("supi")?.as_str().map(str::to_string));
            match supi {
                Some(s) if s.starts_with("imsi-") && crate::valid_ue_identity(&s) => {
                    Lookup::Found(s)
                }
                Some(_) => Lookup::NotFound("the binding's supi is not usable".into()),
                None => Lookup::NotFound("the binding carries no supi".into()),
            }
        }
        // TS 29.521 §5.3.2.3.1: 204 is "no binding matches".
        Ok(r) if r.status == 204 || r.status == 404 => {
            Lookup::NotFound(format!("BSF discovery answered {}", r.status))
        }
        Ok(r) if r.status == 400 => {
            // MULTIPLE_BINDING_INFO_FOUND: the address is ambiguous, so no one UE.
            Lookup::NotFound("BSF discovery answered 400 (ambiguous address)".into())
        }
        Ok(r) => Lookup::Unavailable(format!("BSF discovery answered {}", r.status)),
        Err(e) => Lookup::Unavailable(format!("BSF discovery failed: {e}")),
    }
}

/// §4.15.10 steps 9-10: the UE's External Identifier, bare (`username@realm`).
async fn udm_external_id(udm_uri: Option<String>, supi: &str) -> Lookup {
    use crate::producer::{udm, Peer};
    let udm = match udm_uri {
        Some(uri) => Ok(Peer::At(uri)),
        None => udm(nextgcore_sbi::types::SbiServiceType::NudmSdm, supi).await,
    };
    let client = udm
        .map_err(|e| e.to_string())
        .and_then(|udm| udm.client(nextgcore_sbi::types::NfType::Udm));
    let client = match client {
        Ok(c) => c,
        Err(e) => return Lookup::Unavailable(e),
    };
    let path = format!("/nudm-sdm/v2/{supi}/id-translation-result?requested-gpsi-type=EXT_ID");
    match client.get(&path).await {
        Ok(r) if r.status == 200 => {
            let body = r.http.content.as_deref().unwrap_or("null");
            let result: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
            // #3883: `supi` is mandatory in an IdTranslationResult.
            if !result["supi"].is_string() {
                return Lookup::Unavailable("UDM id-translation-result carried no supi".into());
            }
            let gpsi = result["gpsi"].as_str().map(str::to_string);
            match gpsi.as_deref().map(external_id_of_gpsi) {
                Some(Some(e)) => Lookup::Found(e.to_string()),
                Some(None) => {
                    Lookup::NotFound("the UDM's gpsi is not an extid-username@realm".into())
                }
                None => Lookup::NotFound("the UDM returned no EXT_ID gpsi".into()),
            }
        }
        Ok(r) if r.status == 404 => Lookup::NotFound("the UDM answered 404".into()),
        Ok(r) => Lookup::Unavailable(format!("UDM id-translation-result answered {}", r.status)),
        Err(e) => Lookup::Unavailable(format!("UDM id-translation-result failed: {e}")),
    }
}

/// The External Identifier inside an `extid-<username@realm>` GPSI, or `None`
/// for anything else (an `msisdn-` GPSI in particular: never handed out here).
pub fn external_id_of_gpsi(gpsi: &str) -> Option<&str> {
    let e = gpsi.strip_prefix("extid-")?;
    let (user, realm) = e.split_once('@')?;
    (!user.is_empty() && !realm.is_empty() && crate::valid_ue_identity(e)).then_some(e)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
    use std::sync::Mutex;

    /// #1661: the BSF and UDM lookups carry the NRF-issued token, so they pass
    /// OAuth2-required producers (gated by nextgcore-sbi's own check), and are
    /// refused without it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_bsf_and_udm_lookups_pass_oauth2_required_producers_1661() {
        use nextgcore_sbi::test_support::oauth2 as stand_in;
        use nextgcore_sbi::types::NfType;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let sk = nextgcore_sbi::oauth::generate_es256_key();
        let (_nrf, nrf_port) = stand_in::token_nrf(sk.clone()).await;
        let (_bsf, bsf_port, bsf_seen) = stand_in::oauth2_producer(&sk, NfType::Bsf, |_| {
            SbiResponse::with_status(200)
                .with_json_body(&serde_json::json!({ "supi": "imsi-001010000001661" }))
                .expect("json")
        })
        .await;
        let (_udm, udm_port, udm_seen) = stand_in::oauth2_producer(&sk, NfType::Udm, |_| {
            SbiResponse::with_status(200)
                .with_json_body(&serde_json::json!({
                    "supi": "imsi-001010000001661", "gpsi": "extid-af1661@example.com"
                }))
                .expect("json")
        })
        .await;
        let bsf_uri = format!("http://127.0.0.1:{bsf_port}");
        let udm_uri = format!("http://127.0.0.1:{udm_port}");
        let ip: std::net::Ipv4Addr = IP.parse().expect("ip");

        let bare = bsf_supi(&bsf_uri, ip).await;
        let (bsf, udm) = crate::TEST_OAUTH2_CLIENT
            .scope(stand_in::oauth2_client_for(nrf_port, NfType::Nef), async {
                (
                    bsf_supi(&bsf_uri, ip).await,
                    udm_external_id(Some(udm_uri.clone()), "imsi-001010000001661").await,
                )
            })
            .await;

        assert!(
            !matches!(bare, Lookup::Found(_)),
            "refused without a token: {bare:?}"
        );
        assert_eq!(bsf, Lookup::Found("imsi-001010000001661".to_string()));
        assert!(matches!(udm, Lookup::Found(_)), "{udm:?}");
        assert_eq!(
            stand_in::bearer_requests(&bsf_seen, "GET", "/nbsf-management/v1/pcfBindings"),
            1
        );
        assert_eq!(
            stand_in::bearer_requests(&udm_seen, "GET", "/id-translation-result"),
            1
        );
    }

    const KID: &str = "nrf-es256";
    const IP: &str = "10.45.0.13";
    const SUPI: &str = "imsi-999700000000013";
    const EXT: &str = "ue013@fl.nextg";

    fn signing_key() -> p256::ecdsa::SigningKey {
        p256::ecdsa::SigningKey::from_slice(&[0x48; 32]).expect("key")
    }

    fn token(sk: &p256::ecdsa::SigningKey, aud: &str, scope: &str) -> String {
        token_for(sk, aud, scope, AF_SUB)
    }

    /// The AF the tests' tokens name, which the NRF (stand-in) lists as an AF.
    const AF_SUB: &str = "fl-af-1";

    /// A token for `sub`.
    fn token_for(sk: &p256::ecdsa::SigningKey, aud: &str, scope: &str, sub: &str) -> String {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        use p256::ecdsa::{signature::Signer, Signature};
        let exp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3600;
        let header = format!(r#"{{"alg":"ES256","typ":"JWT","kid":"{KID}"}}"#);
        let claims = serde_json::json!({
            "iss": "NRF", "sub": sub, "aud": aud, "scope": scope, "exp": exp, "iat": 0
        })
        .to_string();
        let h = URL_SAFE_NO_PAD.encode(header.as_bytes());
        let p = URL_SAFE_NO_PAD.encode(claims.as_bytes());
        let sig: Signature = sk.sign(format!("{h}.{p}").as_bytes());
        format!("{h}.{p}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
    }

    fn jwks(sk: &p256::ecdsa::SigningKey) -> serde_json::Value {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        let point = sk.verifying_key().to_encoded_point(false);
        serde_json::json!({"keys":[{
            "kty":"EC","crv":"P-256","use":"sig","alg":"ES256","kid":KID,
            "x": URL_SAFE_NO_PAD.encode(point.x().unwrap()),
            "y": URL_SAFE_NO_PAD.encode(point.y().unwrap()),
        }]})
    }

    /// Every request a stub producer saw: (path, query parameters).
    type Seen = Arc<Mutex<Vec<(String, std::collections::HashMap<String, String>)>>>;

    /// A loopback stub producer answering with `answer`.
    async fn stub(
        answer: fn(&str, &std::collections::HashMap<String, String>) -> SbiResponse,
    ) -> (SbiServer, String, Seen) {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let seen: Seen = Arc::default();
        let sink = Arc::clone(&seen);
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        server
            .start(move |req: SbiRequest| {
                let sink = Arc::clone(&sink);
                async move {
                    let path = req.header.uri.split('?').next().unwrap_or("").to_string();
                    let params: std::collections::HashMap<String, String> =
                        req.http.params.clone().into_iter().collect();
                    let resp = answer(&path, &params);
                    sink.lock().expect("seen").push((path, params));
                    resp
                }
            })
            .await
            .expect("stub starts");
        (server, format!("http://127.0.0.1:{}", addr.port()), seen)
    }

    /// The BSF: one binding, for [`IP`].
    fn bsf(_path: &str, q: &std::collections::HashMap<String, String>) -> SbiResponse {
        if q.get("ipv4Addr").map(String::as_str) == Some(IP) {
            SbiResponse::with_status(200)
                .with_json_body(&serde_json::json!({
                    "supi": SUPI, "ipv4Addr": IP, "dnn": "internet",
                    "pcfFqdn": "pcf", "snssai": {"sst": 1}
                }))
                .unwrap()
        } else {
            SbiResponse::with_status(204)
        }
    }

    /// udmd's GetSupiOrGpsi over a subscriber with an MSISDN and an External
    /// Identifier: `requested-gpsi-type` filters exactly as udmd does, and with
    /// no filter the MSISDN comes first.
    fn udm(path: &str, q: &std::collections::HashMap<String, String>) -> SbiResponse {
        if path != format!("/nudm-sdm/v2/{SUPI}/id-translation-result") {
            return SbiResponse::with_status(404);
        }
        let gpsi = match q.get("requested-gpsi-type").map(String::as_str) {
            Some("EXT_ID") => format!("extid-{EXT}"),
            _ => "msisdn-491721070013".to_string(),
        };
        SbiResponse::with_status(200)
            .with_json_body(&serde_json::json!({"supi": SUPI, "gpsi": gpsi}))
            .unwrap()
    }

    /// udmd for a subscriber with no External Identifier: EXT_ID filters every
    /// GPSI out, so the result carries the SUPI alone.
    fn udm_msisdn_only(_path: &str, q: &std::collections::HashMap<String, String>) -> SbiResponse {
        let body = match q.get("requested-gpsi-type").map(String::as_str) {
            Some("EXT_ID") => serde_json::json!({"supi": SUPI}),
            _ => serde_json::json!({"supi": SUPI, "gpsi": "msisdn-491721070013"}),
        };
        SbiResponse::with_status(200).with_json_body(&body).unwrap()
    }

    async fn state(bsf_uri: &str, udm_uri: &str) -> Arc<UeIdState> {
        nextgcore_sbi::owner_binding::seed_nf_type_for_test(
            AF_SUB,
            nextgcore_sbi::types::NfType::Af,
        );
        let jwks_cache = nextgcore_sbi::oauth::JwksCache::new("http://127.0.0.1:1/unused");
        jwks_cache.seed(jwks(&signing_key())).await;
        Arc::new(UeIdState {
            bsf_uri: bsf_uri.to_string(),
            udm_uri: Some(udm_uri.to_string()),
            jwks: jwks_cache,
        })
    }

    fn request(ip: &str, bearer: Option<&str>) -> SbiRequest {
        let mut r = SbiRequest::post("/3gpp-ueid/v1/retrieve")
            .with_json_body(&serde_json::json!({"afId": "fl-af", "ueIpAddr": {"ipv4Addr": ip}}))
            .unwrap();
        if let Some(t) = bearer {
            r = r.with_header("Authorization", format!("Bearer {t}"));
        }
        r
    }

    fn body(resp: &SbiResponse) -> serde_json::Value {
        resp.http
            .content
            .as_deref()
            .and_then(|c| serde_json::from_str(c).ok())
            .unwrap_or(serde_json::Value::Null)
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime")
    }

    /// The criterion's happy path, end to end over the wire: BSF by address,
    /// then the UDM asked for the EXT_ID GPSI, then the bare `externalId`.
    ///
    /// The UDM stub answers an MSISDN when not asked for `EXT_ID`, so dropping
    /// the query parameter fails here (404), and so does returning the GPSI
    /// with its `extid-` prefix.
    #[test]
    fn retrieval_answers_the_bare_external_identifier() {
        nextgcore_core::test_log::init();
        let ue = nextgcore_sbi::log_redact::log_ue(SUPI);
        let named = nextgcore_core::test_log::watch(format!("af={AF_SUB} ue={ue}"));
        let debug = nextgcore_core::test_log::watch(format!("ueid: {ue} is {SUPI}, {EXT}"));
        let external = nextgcore_core::test_log::watch(EXT);
        runtime().block_on(async {
            let (_b, bsf_uri, bsf_seen) = stub(bsf).await;
            let (_u, udm_uri, udm_seen) = stub(udm).await;
            let st = state(&bsf_uri, &udm_uri).await;
            let t = token(&signing_key(), "NEF", SERVICE_NAME);
            let resp = retrieve(&st, &request(IP, Some(&t))).await;
            assert_eq!(resp.status, 200, "{:?}", resp.http.content);
            assert_eq!(body(&resp), serde_json::json!({"externalId": EXT}));
            let bsf_seen = bsf_seen.lock().unwrap().clone();
            assert_eq!(bsf_seen.len(), 1);
            assert_eq!(bsf_seen[0].0, "/nbsf-management/v1/pcfBindings");
            let udm_seen = udm_seen.lock().unwrap().clone();
            assert_eq!(
                udm_seen[0].1.get("requested-gpsi-type").map(String::as_str),
                Some("EXT_ID")
            );
        });
        // #3882: the line names the UE with `log_ue`, and a debug line says who that is.
        assert!(!named.records().is_empty() && !debug.records().is_empty());
        for line in external.records() {
            assert!(
                ["DEBUG", "TRACE"].iter().any(|l| line.starts_with(l)),
                "{line}"
            );
        }
    }

    /// No External Identifier is a 404, and never the MSISDN instead. Neither is
    /// an address with no binding.
    #[test]
    fn no_external_identifier_or_no_ue_is_404_and_no_identity() {
        runtime().block_on(async {
            let (_b, bsf_uri, _) = stub(bsf).await;
            let (_u, udm_uri, _) = stub(udm_msisdn_only).await;
            let st = state(&bsf_uri, &udm_uri).await;
            let t = token(&signing_key(), "NEF", SERVICE_NAME);
            for ip in [IP, "10.45.0.99"] {
                let resp = retrieve(&st, &request(ip, Some(&t))).await;
                assert_eq!(resp.status, 404, "{ip}: {:?}", resp.http.content);
                let text = resp.http.content.clone().unwrap_or_default();
                assert!(
                    !text.contains("externalId")
                        && !text.contains("msisdn")
                        && !text.contains(SUPI),
                    "{ip}: a 404 names no identity: {text}"
                );
            }
        });
    }

    /// #3606: the BSF, the UDM or the NRF does not answer. The AF is told nothing about them.
    #[test]
    fn an_af_is_not_told_which_function_is_missing_3606() {
        runtime().block_on(async {
            let (_b, bsf_uri, _) = stub(bsf).await;
            let (_u, udm_uri, _) = stub(udm).await;
            let port = nextgcore_sbi::test_support::refused_port();
            let dead = format!("http://127.0.0.1:{port}");
            let t = token(&signing_key(), "NEF", SERVICE_NAME);
            // #3883: 200, and no IdTranslationResult.
            let (_n, no_result, _) = stub(|_, _| SbiResponse::with_status(200)).await;
            for (bsf_at, udm_at) in [(&dead, &udm_uri), (&bsf_uri, &dead), (&bsf_uri, &no_result)] {
                let st = state(bsf_at, udm_at).await;
                let refused = retrieve(&st, &request(IP, Some(&t))).await;
                assert_eq!(refused.status, 503, "BSF {bsf_at}, UDM {udm_at}");
                crate::assert_shows_nothing_internal(&refused);
            }
            let st = UeIdState {
                bsf_uri,
                udm_uri: Some(udm_uri),
                jwks: nextgcore_sbi::oauth::JwksCache::for_nrf(&dead),
            };
            let refused = retrieve(&st, &request(IP, Some(&t))).await;
            assert_eq!(refused.status, 503, "no keys");
            let says = body(&refused)["detail"].clone();
            assert_eq!(says, "the access token cannot be verified at present");
            crate::assert_shows_nothing_internal(&refused);
        });
    }

    /// **Auth criterion**: no token, a token for another NF type's audience, a
    /// forged signature, or a token without the `nnef-ueid` scope is 401/403,
    /// returns no identity, and reaches neither the BSF nor the UDM. (#2271: the
    /// scope is also Nnef_UEId's, granted to the GMLC and the LMF, so it does not
    /// make the caller an AF; the subject's type is checked too, see
    /// `a_non_af_holder_of_the_scope_gets_403_and_no_identity_2271`.)
    ///
    /// #1780, TS 29.500 §6.7.3 (the shared server gate's answers): no token is
    /// 401 with no `error`; garbage or a forged signature 401 `invalid_token`;
    /// another audience 403 ACCESS_TOKEN_CLAIM_MISMATCH; a missing scope 403
    /// `insufficient_scope` with `scope="nnef-ueid"`.
    ///
    /// REVERT-VERIFIED (#1780): with the local gate's old answers back (every 401
    /// `invalid_token`), "no token" fails ("challenge").
    #[test]
    fn an_unauthorised_caller_gets_401_or_403_and_no_identity() {
        runtime().block_on(async {
            let (_b, bsf_uri, bsf_seen) = stub(bsf).await;
            let (_u, udm_uri, udm_seen) = stub(udm).await;
            let st = state(&bsf_uri, &udm_uri).await;
            let other = p256::ecdsa::SigningKey::from_slice(&[0x11; 32]).unwrap();
            let invalid = "Bearer realm=\"5gc-sbi\", error=\"invalid_token\"";
            let scope = format!(
                "Bearer realm=\"5gc-sbi\", error=\"insufficient_scope\", scope=\"{SERVICE_NAME}\""
            );
            let cases: Vec<(&str, Option<String>, u16, String)> = vec![
                (
                    "no token",
                    None,
                    401,
                    "Bearer realm=\"5gc-sbi\"".to_string(),
                ),
                (
                    "garbage",
                    Some("not.a.jwt".to_string()),
                    401,
                    invalid.to_string(),
                ),
                (
                    "audience AMF",
                    Some(token(&signing_key(), "AMF", SERVICE_NAME)),
                    403,
                    invalid.to_string(),
                ),
                (
                    "forged",
                    Some(token(&other, "NEF", SERVICE_NAME)),
                    401,
                    invalid.to_string(),
                ),
                (
                    "T8 scope only",
                    Some(token(&signing_key(), "NEF", "nnef-eventexposure")),
                    403,
                    scope.clone(),
                ),
                (
                    "the API name, not the service",
                    Some(token(&signing_key(), "NEF", API_NAME)),
                    403,
                    scope.clone(),
                ),
            ];
            for (what, t, status, challenge) in cases {
                let resp = retrieve(&st, &request(IP, t.as_deref())).await;
                assert_eq!(resp.status, status, "{what}: {:?}", resp.http.content);
                let www = resp
                    .http
                    .get_header("www-authenticate")
                    .cloned()
                    .unwrap_or_default();
                assert!(www.starts_with(&challenge), "{what}: challenge {www:?}");
                if t.is_none() {
                    assert!(!www.contains("error="), "{what}: challenge has no error");
                }
                let text = resp.http.content.clone().unwrap_or_default();
                assert!(
                    !text.contains(EXT) && !text.contains(SUPI),
                    "{what}: {text}"
                );
                assert!(resp.http.get_header("www-authenticate").is_some(), "{what}");
            }
            assert!(bsf_seen.lock().unwrap().is_empty(), "no lookup before auth");
            assert!(udm_seen.lock().unwrap().is_empty(), "no lookup before auth");
        });
    }

    /// **#2271, R1 M1 on #2300.** The `nnef-ueid` scope is Nnef_UEId's too, and
    /// the NRF grants it to the GMLC and the LMF. A valid NEF-audience token with
    /// that scope whose subject is an LMF, or one the NRF lists as no AF, gets 403,
    /// returns no identity, and reaches neither the BSF nor the UDM. The AF's
    /// token still gets its answer.
    ///
    /// REVERT-VERIFIED: without the AF check, the LMF's token gets the 200 with
    /// the External Identifier.
    #[test]
    fn a_non_af_holder_of_the_scope_gets_403_and_no_identity_2271() {
        runtime().block_on(async {
            let (_b, bsf_uri, bsf_seen) = stub(bsf).await;
            let (_u, udm_uri, udm_seen) = stub(udm).await;
            let st = state(&bsf_uri, &udm_uri).await;
            let lmf = "aaaaaaaa-2271-4000-8000-0000000000a1";
            nextgcore_sbi::owner_binding::seed_nf_type_for_test(
                lmf,
                nextgcore_sbi::types::NfType::Lmf,
            );
            for sub in [lmf, "aaaaaaaa-2271-4000-8000-0000000000a2"] {
                let t = token_for(&signing_key(), "NEF", SERVICE_NAME, sub);
                let resp = retrieve(&st, &request(IP, Some(&t))).await;
                assert_eq!(resp.status, 403, "{sub}: {:?}", resp.http.content);
                let text = resp.http.content.clone().unwrap_or_default();
                assert!(!text.contains(EXT) && !text.contains(SUPI), "{sub}: {text}");
            }
            assert!(bsf_seen.lock().unwrap().is_empty(), "the BSF is not asked");
            assert!(udm_seen.lock().unwrap().is_empty(), "the UDM is not asked");

            let t = token(&signing_key(), "NEF", SERVICE_NAME);
            let resp = retrieve(&st, &request(IP, Some(&t))).await;
            assert_eq!(resp.status, 200, "the AF: {:?}", resp.http.content);
            assert_eq!(body(&resp), serde_json::json!({"externalId": EXT}));
        });
    }

    /// **Demo off**: the route is the router's own 404, the same answer as a
    /// path that does not exist. On, the router reaches it (401 without a
    /// token), and only POST is allowed.
    #[test]
    fn the_route_exists_only_while_the_demo_is_on() {
        let rt = runtime();
        let path = "/3gpp-ueid/v1/retrieve";
        let off = rt.block_on(crate::nef_sbi_request_handler(request(IP, None)));
        let unknown = rt.block_on(crate::nef_sbi_request_handler(SbiRequest::post(
            "/3gpp-ueid/v1/elsewhere",
        )));
        assert_eq!(off.status, 404);
        assert_eq!(unknown.status, 404);
        assert_eq!(
            body(&off)["detail"],
            serde_json::json!(format!("Resource not found: {path}"))
        );

        let st = rt.block_on(state("http://127.0.0.1:1", "http://127.0.0.1:1"));
        let _on = ServingOnThisThread::new(st);
        let on = rt.block_on(crate::nef_sbi_request_handler(request(IP, None)));
        assert_eq!(on.status, 401, "{:?}", on.http.content);
        let get = rt.block_on(crate::nef_sbi_request_handler(SbiRequest::get(path)));
        assert_eq!(get.status, 405);
    }

    /// The NRF policy half of "AF-typed": while the route is served the NEF
    /// profile offers `nnef-ueid` to AF consumers too, in the one `nnef-ueid`
    /// entry (#2271: Nnef_UEId, otherwise offered to the GMLC and the LMF only).
    ///
    /// REVERT-VERIFIED (#2271): with `admit_af` doing nothing, the AF is missing
    /// from the served list.
    #[test]
    fn the_profile_offers_nnef_ueid_to_af_only_while_serving() {
        let services = |p: &serde_json::Value| -> Vec<serde_json::Value> {
            p["nfServices"].as_array().cloned().unwrap_or_default()
        };
        let ueid = |p: &serde_json::Value| -> Vec<serde_json::Value> {
            services(p)
                .into_iter()
                .filter(|s| s["serviceName"] == SERVICE_NAME)
                .collect()
        };
        let off = crate::build_nf_profile(
            "nef-480",
            "10.0.0.9",
            7817,
            nextgcore_sbi::types::UriScheme::Http,
        );
        assert_eq!(
            ueid(&off).first().map(|s| s["allowedNfTypes"].clone()),
            Some(serde_json::json!(["GMLC", "LMF"])),
            "not served: Nnef_UEId's consumers only"
        );

        let rt = runtime();
        let st = rt.block_on(state("http://127.0.0.1:1", "http://127.0.0.1:1"));
        let _on = ServingOnThisThread::new(st);
        let on = crate::build_nf_profile(
            "nef-480",
            "10.0.0.9",
            7817,
            nextgcore_sbi::types::UriScheme::Http,
        );
        let entries = ueid(&on);
        assert_eq!(entries.len(), 1, "one nnef-ueid entry: {entries:?}");
        assert_eq!(
            entries[0]["allowedNfTypes"],
            serde_json::json!(["GMLC", "LMF", "AF"]),
            "served: the AF too"
        );
        assert!(services(&on)
            .iter()
            .any(|s| s["serviceName"] == "nnef-eventexposure"));
    }

    #[test]
    fn ue_id_req_shapes() {
        let ok = parse_ue_id_req(Some(r#"{"afId":"a","ueIpAddr":{"ipv4Addr":"10.45.0.2"}}"#));
        assert_eq!(
            ok,
            Ok(UeIdReq {
                af_id: "a".into(),
                ipv4: "10.45.0.2".parse().unwrap()
            })
        );
        for bad in [
            None,
            Some("{"),
            Some(r#"{"ueIpAddr":{"ipv4Addr":"10.45.0.2"}}"#),
            Some(r#"{"afId":"","ueIpAddr":{"ipv4Addr":"10.45.0.2"}}"#),
            Some(r#"{"afId":"a"}"#),
            Some(r#"{"afId":"a","ueMacAddr":"00-11-22-33-44-55"}"#),
            Some(
                r#"{"afId":"a","ueIpAddr":{"ipv4Addr":"10.45.0.2"},"ueMacAddr":"00-11-22-33-44-55"}"#,
            ),
            Some(r#"{"afId":"a","ueIpAddr":{"ipv6Addr":"2001:db8::1"}}"#),
            Some(r#"{"afId":"a","ueIpAddr":{"ipv4Addr":"10.45.0.300"}}"#),
        ] {
            assert!(parse_ue_id_req(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn only_an_extid_gpsi_yields_an_external_identifier() {
        assert_eq!(
            external_id_of_gpsi("extid-ue013@fl.nextg"),
            Some("ue013@fl.nextg")
        );
        for g in [
            "msisdn-491721070013",
            "ue013@fl.nextg",
            "extid-",
            "extid-noat",
            "extid-@realm",
            "extid-user@",
            "extid-a b@realm",
        ] {
            assert_eq!(external_id_of_gpsi(g), None, "{g}");
        }
    }

    /// Startup: the demo off needs nothing; on, it needs a BSF and a UDM. (Only
    /// `configure` is driven here: a successful `install` would set the
    /// process-wide state every other test reads.)
    #[test]
    fn startup_needs_a_bsf_and_a_udm_when_on() {
        assert_eq!(install(None, None, None, ""), Ok(false));
        let udm = || Some("http://udm:7777".to_string());
        let bsf = || Some("http://bsf:7777".to_string());
        let err = |r: Result<UeIdState, String>| r.err().expect("refused");
        assert!(err(configure(None, udm(), "http://nrf:7777")).contains("--bsf-uri"));
        // #3548: with no option the UDM is looked for.
        let ok = configure(bsf(), None, "http://nrf:7777").expect("configured");
        assert_eq!(ok.udm_uri, None);
        let bad = configure(bsf(), Some("udm".into()), "http://nrf:7777");
        assert!(err(bad).contains("--udm-sdm-uri"));
        assert!(
            err(configure(Some("bsf".into()), udm(), "http://nrf:7777")).contains("not an http")
        );
        assert!(err(configure(bsf(), udm(), "")).contains("--nrf-uri"));
        let ok = configure(bsf(), udm(), "http://nrf:7777").expect("configured");
        assert_eq!(ok.bsf_uri, "http://bsf:7777");
        assert!(ok.jwks.jwks_uri().starts_with("http://nrf:7777/"));
    }

    /// The toggle: this build knows the key and its two modes, rejects any
    /// other mode by name, and the kill switch turns it off.
    #[test]
    fn the_demo_block_is_checked_against_this_builds_registry() {
        let parse = |y: &str| {
            let root: serde_yaml::Value = serde_yaml::from_str(y).unwrap();
            nextgcore_demo::DemoConfig::from_root(&root)
                .and_then(|c| c.validate(&crate::demo_registry()))
        };
        for mode in ["t8-exclusion", "poisoned-ue"] {
            let a = parse(&format!(
                "demo: {{enabled: true, d445a-fl-t8: {{enabled: true, mode: {mode}}}}}"
            ))
            .unwrap();
            assert_eq!(a.mode(DEMO_KEY), Some(mode));
        }
        assert_eq!(
            parse("demo: {enabled: true, d445a-fl-t8: {enabled: true, mode: bogus}}"),
            Err(nextgcore_demo::DemoConfigError::UnknownMode {
                demo: DEMO_KEY.into(),
                mode: "bogus".into(),
                known: vec!["t8-exclusion", "poisoned-ue"],
            })
        );
        let killed =
            parse("demo: {enabled: false, d445a-fl-t8: {enabled: true, mode: t8-exclusion}}")
                .unwrap();
        assert!(killed.is_empty(), "the kill switch wins");
    }

    /// **Ordered chain, nefd's step**: while the demo is on, a delivered T8
    /// notification is logged at info with the demo prefix, the NEF
    /// subscription id and the reason, which is the line the EKS check orders
    /// between amfd's delivery and the AF's exclusion. Off, it stays at debug.
    #[test]
    fn a_delivered_t8_notification_is_an_info_demo_line_while_on() {
        nextgcore_core::test_log::init();
        let rt = runtime();
        let (_af, af_uri, _) = rt.block_on(stub(|_, _| SbiResponse::with_status(204)));
        let note = serde_json::json!({
            "subscription": "/3gpp-monitoring-event/v1/fl-af/subscriptions/sub-480-on",
            "monitoringEventReports": [{
                "monitoringType": "LOSS_OF_CONNECTIVITY",
                "lossOfConnectReason": 6,
                "externalId": EXT
            }]
        });
        let dest = format!("{af_uri}/fl-af/v1/t8-notify/cb");

        let off = nextgcore_core::test_log::watch("sub-480-off");
        rt.block_on(crate::forward_notification_to_af(
            "sub-480-off",
            crate::NorthboundApi::T8MonitoringEvent,
            dest.clone(),
            note.clone(),
        ));
        let off = off.records();
        assert!(
            off.iter()
                .all(|r| r.starts_with("DEBUG") && !r.contains("[demo:")),
            "{off:?}"
        );

        let st = rt.block_on(state("http://127.0.0.1:1", "http://127.0.0.1:1"));
        let _on = ServingOnThisThread::new(st);
        let on = nextgcore_core::test_log::watch("sub-480-on");
        rt.block_on(crate::forward_notification_to_af(
            "sub-480-on",
            crate::NorthboundApi::T8MonitoringEvent,
            dest,
            note,
        ));
        let on = on.records();
        assert_eq!(on.len(), 1, "{on:?}");
        assert!(on[0].starts_with("INFO"), "{on:?}");
        assert!(
            on[0].contains(
                "[demo:d445a-fl-t8] T8 delivery sub=sub-480-on \
                 monitoringType=LOSS_OF_CONNECTIVITY lossOfConnectReason=6 status=204"
            ),
            "{on:?}"
        );
    }

    /// The outcomes are named; `nextg_demo_enabled` is render_common's, present only
    /// once a demo is installed.
    #[test]
    fn metrics_render_the_outcomes() {
        let mut out = String::new();
        render_metrics(&mut out);
        for o in ["answered", "unauthorized", "forbidden", "not_found"] {
            assert!(
                out.contains(&format!("nef_ueid_requests_total{{outcome=\"{o}\"}}")),
                "{out}"
            );
        }
    }
}
