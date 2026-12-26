//! Indirect communication: the requests of this NF to its peers go through an SCP (TS
//! 23.501 Annex E, model C; TS 29.500 §6.10.2). The NF discovers and selects the producer
//! itself, and names it to the SCP in `3gpp-Sbi-Target-apiRoot`. For the producers that the
//! SCP finds see [`crate::delegated`].
//!
//! [`SCP_ENV`] switches it on, for each NF that builds its clients with
//! [`crate::security::sbi_peer_client_config`]. An NF talks to its NRF directly, and to an
//! AF or another host outside the SBA too: those clients have configurations of their own.

use std::fmt;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Instant;

use crate::client::{SbiClient, SbiClientConfig};
use crate::context::ENDPOINT_HOLD_DOWN;
use crate::error::SbiError;
use crate::message::{SbiRequest, SbiResponse};
use crate::overload::{Oci, SendDecision};
use crate::security::{sbi_client_config_for_profile, SbiProfile};
use crate::types::UriScheme;

/// The apiRoots of the SCPs of this NF, separated by commas, the preferred one first.
pub const SCP_ENV: &str = "NEXTGCORE_SBI_SCP";

/// One SCP.
pub(crate) struct Hop {
    /// Its connections, and what it said of its own overload.
    pub(crate) client: SbiClient,
    /// `scheme://host:port`, and the prefix of its apiRoot.
    pub(crate) origin: String,
    prefix: String,
    /// When it could not be connected to, if that was the last thing that happened.
    failed: Mutex<Option<Instant>>,
}

/// The SCPs that the requests of a client go through.
pub struct Scps {
    hops: Vec<Hop>,
}

impl fmt::Debug for Scps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.hops.iter().map(|hop| &hop.origin))
            .finish()
    }
}

impl Scps {
    /// The SCPs of `list`, as [`SCP_ENV`] has them. Empty is no SCP.
    pub fn parse(list: &str, profile: SbiProfile) -> Result<Option<Arc<Self>>, String> {
        let named = list.split(',').map(str::trim).filter(|uri| !uri.is_empty());
        let hops: Vec<Hop> = named
            .map(|uri| hop_of(uri, profile))
            .collect::<Result<_, _>>()?;
        Ok((!hops.is_empty()).then(|| Arc::new(Self::of(hops))))
    }

    fn of(hops: Vec<Hop>) -> Self {
        Self { hops }
    }

    /// The SCPs in the order to try them: those that do not report overload first, among them
    /// those that did not just fail ([`ENDPOINT_HOLD_DOWN`]), then as configured. An error when a request of `priority` is not
    /// to be sent at all, as every SCP asks for less traffic (TS 29.500 §6.4.3).
    pub(crate) fn in_order(&self, priority: u8, now: Instant) -> Result<Vec<&Hop>, SbiError> {
        if self.hops.is_empty() {
            return Err(SbiError::ScpUnreachable(format!(
                "{SCP_ENV} cannot be used"
            )));
        }
        let overloaded = |hop: &Hop| {
            let oci = hop.client.overload_registry();
            let oci = oci.effective_oci(&hop.origin, now);
            oci.is_some_and(|oci| oci.reduction_metric > 0)
        };
        let mut order: Vec<&Hop> = self.hops.iter().collect();
        order.sort_by_key(|hop| (overloaded(hop), hop.just_failed(now)));
        let best = order[0];
        if overloaded(best) {
            let registry = best.client.overload_registry();
            if let SendDecision::Shed(oci) = registry.decide_for(&best.origin, false, priority, now)
            {
                return Err(SbiError::OverloadShed(format!(
                    "the SCP {} requested {}% reduction",
                    best.origin, oci.reduction_metric
                )));
            }
        }
        Ok(order)
    }
}

impl Hop {
    /// Whether this SCP could be connected to.
    pub(crate) fn connected(&self, is: bool) {
        let mut failed = self.failed.lock().unwrap_or_else(PoisonError::into_inner);
        *failed = (!is).then(Instant::now);
    }

    fn just_failed(&self, now: Instant) -> bool {
        let failed = self.failed.lock().unwrap_or_else(PoisonError::into_inner);
        failed.is_some_and(|at| now.saturating_duration_since(at) < ENDPOINT_HOLD_DOWN)
    }

    /// `request` for the producer at `origin` as this SCP gets it (TS 29.500 §6.10.2.2). A
    /// target that the caller named stays. Without an origin the SCP finds the producer.
    pub(crate) fn relayed(&self, request: &SbiRequest, origin: Option<&str>) -> SbiRequest {
        let mut relayed = request.clone();
        let uri = &request.header.uri;
        let absolute = uri.find("://").map(|at| {
            let path = uri[at + 3..].find('/').map_or(uri.len(), |n| at + 3 + n);
            uri.split_at(path)
        });
        let (origin, path) = match absolute {
            Some((origin, path)) => (Some(origin), path),
            None => (origin, uri.as_str()),
        };
        if let (Some(origin), None) = (origin, relayed.http.target_apiroot()) {
            relayed.http.set_target_apiroot(origin);
        }
        relayed.header.uri = format!("{}{}{path}", self.origin, self.prefix);
        relayed
    }

    /// Keep what `response` says of the overload of this SCP.
    pub(crate) fn note_overload(&self, response: &SbiResponse, now: Instant) {
        let ocis = response
            .http
            .get_header_all(crate::constants::custom_header::OCI);
        let made_here = made_by_relay(response);
        let of_scp = |raw: &String| match Oci::parse(raw) {
            Some(oci) if oci.extra.is_empty() => made_here.then(|| raw.clone()),
            Some(mut oci) if oci.extra.iter().all(|(scope, _)| is_scp_scope(scope)) => {
                // All requests to this SCP (TS 29.500 Table 6.4.3.4.5.4-1).
                oci.extra.clear();
                Some(oci.to_header())
            }
            _ => None,
        };
        let ocis: Vec<String> = ocis.iter().filter_map(of_scp).collect();
        if !ocis.is_empty() {
            let registry = self.client.overload_registry();
            registry.record(&self.origin, &ocis, now);
        }
    }
}

fn is_scp_scope(scope: &str) -> bool {
    scope.eq_ignore_ascii_case("SCP-FQDN")
}

fn hop_of(uri: &str, profile: SbiProfile) -> Result<Hop, String> {
    let wrong = |why: &str| format!("{SCP_ENV}: {uri:?} {why}");
    let shape = "is not an apiRoot, http(s)://host[:port][/prefix]";
    let (scheme, rest) = match uri.split_once("://") {
        Some(("https", rest)) => (UriScheme::Https, rest),
        Some(("http", rest)) => (UriScheme::Http, rest),
        _ => return Err(wrong(shape)),
    };
    let config = |host: &str, port| sbi_client_config_for_profile(host, port, profile);
    let (authority, prefix) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let port_at = authority
        .rfind(':')
        .filter(|n| !authority[*n..].contains(']'));
    let (host, port) = match port_at {
        Some(n) => (&authority[..n], authority[n + 1..].parse().ok()),
        None => (authority, Some(scheme.default_port())),
    };
    let bare = host.strip_prefix('[').and_then(|h| h.strip_suffix(']'));
    let valid = match bare {
        Some(v6) => v6.parse::<std::net::Ipv6Addr>().is_ok(),
        None => {
            let of_name = |c: char| c.is_ascii_alphanumeric() || ".-_".contains(c);
            !host.is_empty() && host.chars().all(of_name)
        }
    };
    let port = port.filter(|p| *p != 0 && valid && !prefix.contains(['?', '#', ' ']));
    let config: SbiClientConfig = config(bare.unwrap_or(host), port.ok_or_else(|| wrong(shape))?);
    if config.scheme != scheme {
        let wanted = config.scheme;
        return Err(wrong(&format!("is not {wanted}, as the SBI profile is")));
    }
    Ok(Hop {
        origin: config.base_uri(),
        client: SbiClient::new(config),
        prefix: prefix.trim_end_matches('/').to_string(),
        failed: Mutex::new(None),
    })
}

/// Whether an SCP or a SEPP made this answer, and not the producer: its `Server` header has
/// the type of the NF that did (TS 29.500 §6.10.8.2).
pub fn made_by_relay(response: &SbiResponse) -> bool {
    let server = response.http.get_header("Server").map(|v| v.trim());
    let nf_type = server.and_then(|v| v.split(['-', ' ']).next());
    nf_type.is_some_and(|t| t.eq_ignore_ascii_case("SCP") || t.eq_ignore_ascii_case("SEPP"))
}

/// The `cause` of a `ProblemDetails`.
pub(crate) fn cause(response: &SbiResponse) -> Option<String> {
    let body = response.http.content.as_deref()?;
    let body: serde_json::Value = serde_json::from_str(body).ok()?;
    Some(body.get("cause")?.as_str()?.to_string())
}

/// What `response` of `scp` says of the way to the producer at `origin`. `None` is an answer
/// for the caller.
///
/// A gateway that got no answer (504) or a broken one (502) sent the request, so that is not
/// "not reached", whatever the 502 gives as its cause.
pub(crate) fn failure(response: &SbiResponse, scp: &str, origin: &str) -> Option<SbiError> {
    if !matches!(response.status, 502 | 504) || !made_by_relay(response) {
        return None;
    }
    let cause = cause(response);
    let what = || format!("{origin}, by the SCP {scp}");
    match (response.status, cause.as_deref()) {
        (504, Some("TARGET_NF_NOT_REACHABLE")) => Some(SbiError::TargetNotReached(what())),
        (504, None) => Some(SbiError::Timeout),
        (502, None | Some("TARGET_NF_NOT_REACHABLE")) => Some(SbiError::SentButFailed(what())),
        _ => None,
    }
}

fn from_env() -> &'static Result<Option<Arc<Scps>>, String> {
    static SCPS: OnceLock<Result<Option<Arc<Scps>>, String>> = OnceLock::new();
    SCPS.get_or_init(|| {
        let list = std::env::var(SCP_ENV).unwrap_or_default();
        let scps = Scps::parse(&list, SbiProfile::resolve());
        match &scps {
            Ok(Some(scps)) => log::info!("requests to other NFs go through the SCP {scps:?}"),
            Ok(None) => {}
            Err(why) => log::error!("{why}; no request is sent to another NF"),
        }
        scps
    })
}

/// The SCPs of [`SCP_ENV`]. With a value that cannot be used every request fails: none
/// goes past the SCP that the operator wanted.
pub fn configured() -> Option<Arc<Scps>> {
    static NONE_USABLE: OnceLock<Arc<Scps>> = OnceLock::new();
    match from_env() {
        Ok(scps) => scps.clone(),
        Err(_) => Some(
            NONE_USABLE
                .get_or_init(|| Arc::new(Scps::of(Vec::new())))
                .clone(),
        ),
    }
}

/// Why [`SCP_ENV`] cannot be used, for the start of an NF.
pub fn check_configured() -> Result<(), String> {
    from_env().as_ref().map(|_| ()).map_err(String::clone)
}

#[cfg(test)]
#[path = "scp_tests.rs"]
pub(crate) mod tests;
