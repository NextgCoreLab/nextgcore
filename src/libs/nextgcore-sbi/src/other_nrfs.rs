//! The other NRF instances that the NRF of this NF may redirect to (#3360), or that another
//! NF may name (#3619).
//!
//! An NRF may answer each of its operations with a redirect to another NRF service
//! instance (TS 29.510 §5.2.2.2.2 and the like). Discovery does not find an NRF, so
//! nothing says that the address in such a redirect is one. The operator lists the
//! instances in [`OTHER_NRFS_ENV`], and only a redirect to one of them is followed.
//!
//! The list has no NF instance IDs. That of an instance is known from a token that it gave
//! (`learn_id`), and with it which tokens are for that instance (#3950).

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, OnceLock};

use crate::client::{parse_connect_target, ConnectTarget};
use crate::types::UriScheme;

/// The other NRF instances: `https` URIs, with a comma between them.
pub const OTHER_NRFS_ENV: &str = "NEXTGCORE_NRF_OTHER_INSTANCES";

/// The most redirects of one token or key request that are followed.
pub(crate) const MAX_REDIRECTS: usize = 3;

/// The instances in `list`. Only `https` ones: a registration and an access token request
/// carry what this NF proves its identity with.
fn parse(list: &str) -> Result<Vec<ConnectTarget>, String> {
    let entries = list.split(',').map(str::trim).filter(|e| !e.is_empty());
    entries
        .map(|entry| match parse_connect_target(entry) {
            Ok(nrf) if nrf.scheme == UriScheme::Https => Ok(nrf),
            _ => Err(format!("{OTHER_NRFS_ENV}: {entry:?} is not an https URI")),
        })
        .collect()
}

fn from_env() -> &'static Result<Vec<ConnectTarget>, String> {
    static NRFS: OnceLock<Result<Vec<ConnectTarget>, String>> = OnceLock::new();
    NRFS.get_or_init(|| parse(&std::env::var(OTHER_NRFS_ENV).unwrap_or_default()))
}

/// Why [`OTHER_NRFS_ENV`] cannot be used, for the start of an NF.
pub fn check_configured() -> Result<(), String> {
    from_env().as_ref().map(drop).map_err(String::clone)
}

/// Whether this NF has a list of other NRF instances.
pub(crate) fn any() -> bool {
    from_env().as_ref().is_ok_and(|nrfs| !nrfs.is_empty())
}

/// Whether `target` is one of the other NRF instances.
pub(crate) fn is_one(target: &ConnectTarget) -> bool {
    from_env().as_ref().is_ok_and(|nrfs| has(nrfs, target))
}

fn has(nrfs: &[ConnectTarget], target: &ConnectTarget) -> bool {
    nrfs.iter()
        .any(|n| (n.scheme, &n.host, n.port) == (target.scheme, &target.host, target.port))
}

/// Where an answer of the NRF with `status` and `location` sends a token or key request:
/// the URI at another NRF instance, or `None` when that is not to be followed.
pub(crate) fn redirected_to(status: u16, location: Option<&str>) -> Option<&str> {
    let uri = location.filter(|_| matches!(status, 307 | 308))?.trim();
    let target = parse_connect_target(uri).ok()?;
    if is_one(&target) {
        return Some(uri);
    }
    log::info!(
        "not following a {status} redirect of the NRF to {}: it is not in {OTHER_NRFS_ENV}",
        target.base_uri()
    );
    None
}

/// The NF instance ID of the NRF at each address where a token request was redirected to,
/// by the base URI of that address.
fn ids() -> MutexGuard<'static, HashMap<String, String>> {
    static IDS: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
    let ids = IDS.get_or_init(Default::default);
    ids.lock().unwrap_or_else(|e| e.into_inner())
}

/// The NRF at `uri`, one of the other instances, gave `token`: its `iss` is the ID of that
/// NRF (TS 29.510 Table 6.3.5.2.4-1). Without an `iss` its ID is not known any more.
pub(crate) fn learn_id(uri: &str, token: &str) {
    let Some(nrf) = parse_connect_target(uri).ok().filter(is_one) else {
        return;
    };
    let issuer = crate::oauth::decode_jwt_parts(token)
        .ok()
        .and_then(|(_, claims, _)| serde_json::from_slice::<serde_json::Value>(&claims).ok())
        .and_then(|claims| claims["iss"].as_str().map(String::from))
        .filter(|iss| !iss.is_empty());
    match issuer {
        Some(iss) => ids().insert(nrf.base_uri(), iss),
        None => ids().remove(&nrf.base_uri()),
    };
}

/// The NF instance ID of the NRF at `target`, when it gave a token there.
pub(crate) fn id_at(target: &ConnectTarget) -> Option<String> {
    ids().get(&target.base_uri()).cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_list_has_https_uris_only_3360() {
        assert!(parse("").expect("empty").is_empty());
        let nrfs = parse(" https://nrf2.example , https://[fd00::2]:7777/ ,").expect("two");
        assert_eq!(nrfs.len(), 2);
        for (uri, listed) in [
            ("https://nrf2.example:443/nnrf-nfm/v1/nf-instances/x", true),
            ("https://NRF2.example/oauth2/token", true),
            ("https://[fd00::2]:7777/", true),
            ("https://[fd00::2]/", false),
            ("http://nrf2.example:443/", false),
            ("https://nrf3.example/", false),
        ] {
            let target = parse_connect_target(uri).expect(uri);
            assert_eq!(has(&nrfs, &target), listed, "{uri}");
        }
        for bad in [
            "http://nrf2.example",
            "nrf2.example:443",
            "https://a@b",
            "https://a,x",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    /// Of an address that is not in the list nothing is kept. The list of this process is empty,
    /// so the other half is in `tests/nrf_redirect_token_3950.rs`.
    #[test]
    fn no_id_is_learned_of_an_unlisted_nrf_3950() {
        let token = "e30.eyJpc3MiOiJucmYtMiJ9.c2ln"; // {"iss":"nrf-2"}
        learn_id("https://nrf2.example/oauth2/token", token);
        let target = parse_connect_target("https://nrf2.example/").expect("a URI");
        assert_eq!(id_at(&target), None);
    }
}
