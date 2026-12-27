//! #2637: the access token an AF presents on the monitoring APIs, verified by
//! this NEF when its listener does not require one.
//!
//! With OAuth2 enforced on the listener, nextgcore-sbi verifies every token
//! before the handler runs and hands on its `sub`. Without enforcement (the `dev`
//! SBI profile) the token was ignored, so no AF had an identity, and an AF on
//! `nef.cell_location_afs` could never have the cell level it is listed for. A
//! token is still not required there. One that is presented is verified:
//!
//! - signature, against the keys of the configured NRF only. That is also the
//!   check of the issuer: TS 33.501 §13.4.1.1.2 has the producer verify the token
//!   with the NRF's public key, and a token of any other issuer fails it. The
//!   `iss` claim alone proves nothing;
//! - expiry;
//! - audience `NEF`;
//! - scope [`SCOPE`].
//!
//! Only then is `sub` an identity. A token that fails is refused, never read as
//! "no token": its sender believes it is identified, and an anonymous
//! subscription in its place would be one it does not own. The statuses are TS
//! 29.500 §6.7.3's, by the shared decision (`bearer_decision`). Keys that cannot
//! be had, or no NRF to have them from, are 503, as on an enforcing listener.
//!
//! Neither the answer nor the log says anything from the token. The shared
//! refusals quote its audience and scope, so their details are replaced here.

use std::sync::{Arc, OnceLock};

use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::oauth::JwksCache;
use nextgcore_sbi::server::{bearer_decision, bearer_presented, BearerRefusal};

/// The scope both monitoring APIs need: the service this NEF's profile offers to
/// AFs. TS 29.122 defines no scope for the T8 API, and the T8 API has no NRF
/// service of its own; both APIs reach the same subscriptions.
pub(crate) const SCOPE: &str = "nnef-eventexposure";

/// #2640: the scope an enforcing listener asks for on the AF-facing APIs of TS
/// 29.122 and TS 29.522. *"The NEF northbound APIs do not define any scopes for
/// OAuth2 authorization"* (TS 29.522 §7.2), so which one they need is this NEF's
/// own choice: [`SCOPE`], which the NRF grants to an AF because the NEF's profile
/// offers that service to it.
///
/// `None` leaves the apiName: the `nnef-*` services, whose scope it is, and every
/// path that is no route of this NEF. The scope says only that the caller may use
/// the NEF. What it may do there is each route's own check of its identity.
pub(crate) fn required_scope(uri: &str) -> Option<&'static str> {
    let path = uri.split('?').next().unwrap_or(uri);
    let mut parts = path.trim_start_matches('/').split('/');
    match (parts.next()?, parts.next()?, parts.next()?, parts.next()) {
        ("3gpp-monitoring-event", "v1", _, Some("subscriptions"))
        | ("3gpp-device-triggering", "v1", _, Some("transactions"))
        | (crate::af_qos::API, "v1", _, Some("subscriptions"))
        | ("3gpp-ueid", "v1", _, Some("pp")) => Some(SCOPE),
        // The route's own check asks for the same one (`ueid`).
        #[cfg(feature = "demo-d445a-fl-t8")]
        ("3gpp-ueid", "v1", "retrieve", None) => Some(crate::ueid::SERVICE_NAME),
        _ => None,
    }
}

/// The keys of the configured NRF, `None` with no NRF.
static KEYS: OnceLock<Option<Arc<JwksCache>>> = OnceLock::new();

#[cfg(test)]
tokio::task_local! {
    /// The keys [`keys`] returns inside `TEST_KEYS.scope(..)`.
    pub(crate) static TEST_KEYS: Option<Arc<JwksCache>>;
}

/// Set the NRF whose keys verify presented tokens, once at startup. An empty
/// `nrf_uri` is no NRF: every presented token is then refused.
pub(crate) fn install(nrf_uri: &str) {
    let _ = KEYS.set((!nrf_uri.is_empty()).then(|| Arc::new(JwksCache::for_nrf(nrf_uri))));
}

fn keys() -> Option<Arc<JwksCache>> {
    #[cfg(test)]
    if let Ok(keys) = TEST_KEYS.try_with(Clone::clone) {
        return keys;
    }
    KEYS.get().cloned().flatten()
}

/// The `sub` of the token `request` presents, verified; `None` when it presents
/// none; the refusal to answer with when it does not verify.
#[allow(clippy::result_large_err)] // answered at once, never propagated far
pub(crate) async fn presented_subject(
    operation: &str,
    request: &SbiRequest,
) -> Result<Option<String>, SbiResponse> {
    let header = request.http.get_header("authorization").map(String::as_str);
    if !bearer_presented(header) {
        return Ok(None);
    }
    let decision = match keys() {
        Some(keys) => {
            let claims = keys.authorize_aud(header, None).await;
            // A token naming nobody is no identity, and not "no token" either.
            match bearer_decision(request, claims, Some("NEF"), Some(SCOPE)) {
                Ok(sub) if sub.trim().is_empty() => {
                    Err(BearerRefusal::InvalidToken("no subject".to_string()))
                }
                decided => decided,
            }
        }
        None => Err(BearerRefusal::KeysUnavailable(
            "no NRF is configured (--nrf-uri)".to_string(),
        )),
    };
    decision.map(Some).map_err(|refusal| {
        match &refusal {
            // Why the keys are missing is about the NRF, not about the token.
            BearerRefusal::KeysUnavailable(why) => log::warn!(
                "{operation} refused: the presented access token cannot be verified, {why}"
            ),
            _ => refusal.note(request),
        }
        for_the_caller(refusal).into_response()
    })
}

/// `refusal` with a detail that quotes nothing of the token, and names no address of the NRF
/// (#3606).
pub(crate) fn for_the_caller(refusal: BearerRefusal) -> BearerRefusal {
    match refusal {
        BearerRefusal::Absent(_) => BearerRefusal::Absent("no access token".to_string()),
        BearerRefusal::InvalidToken(_) => {
            BearerRefusal::InvalidToken("the access token does not verify".to_string())
        }
        BearerRefusal::ClaimMismatch { claim, .. } => BearerRefusal::ClaimMismatch {
            claim,
            detail: "the access token is not for a NEF".to_string(),
        },
        // The scope named is the one needed, not the token's.
        BearerRefusal::InsufficientScope { scope, .. } => BearerRefusal::InsufficientScope {
            detail: format!("the access token does not grant {scope}"),
            scope,
        },
        BearerRefusal::KeysUnavailable(_) => BearerRefusal::KeysUnavailable(
            "the access token cannot be verified at present".to_string(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::{required_scope, SCOPE};

    /// #2640: the AF-facing routes, as the router reads them, and nothing else.
    #[test]
    fn the_af_facing_routes_need_the_event_exposure_scope_2640() {
        for uri in [
            "/3gpp-monitoring-event/v1/af/subscriptions",
            "/3gpp-monitoring-event/v1/af/subscriptions/s-1?x=/nnef-ueid/v1",
            "/3gpp-device-triggering/v1/af/transactions",
            "/3gpp-device-triggering/v1/af/transactions/t-1",
            "/3gpp-ueid/v1/af/pp",
            "/3gpp-ueid/v1/af/pp/p-1",
        ] {
            assert_eq!(required_scope(uri), Some(SCOPE), "{uri}");
        }
        for uri in [
            "/nnef-eventexposure/v1/subscriptions",
            "/nnef-ueid/v1/get-ueid-mapping",
            "/3gpp-ueid/v1/fetch",
            "/3gpp-monitoring-event/v2/af/subscriptions",
            "/3gpp-monitoring-event/v1/af",
            "/3gpp-chargeable-party/v1/af/transactions",
            "/",
            "",
        ] {
            assert_eq!(required_scope(uri), None, "{uri}");
        }
        let retrieve = cfg!(feature = "demo-d445a-fl-t8").then_some("nnef-ueid");
        assert_eq!(required_scope("/3gpp-ueid/v1/retrieve"), retrieve);
    }
}
