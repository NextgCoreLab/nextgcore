//! The NRFs that the SCP asks: its own, and those that a consumer may name in
//! `3gpp-Sbi-Nrf-Uri` (TS 29.500 §5.2.3.2.12, §6.10.3.2).

use std::sync::Arc;

use nextgcore_sbi::constants::custom_header;
use nextgcore_sbi::log_redact::target_origin;
use nextgcore_sbi::message::SbiRequest;
use nextgcore_sbi::oauth::OAuth2Client;
use nextgcore_sbi::security::SbiProfile;
use nextgcore_sbi::types::{NfType, UriScheme};

use crate::next_hop::same_authority;
use crate::proxy::ApiRoot;

/// What follows the apiRoot in the URI of a service of the NRF. A consumer may also give
/// the apiRoot alone.
const DISCOVERY: [&str; 2] = ["/nnrf-disc/v1", ""];
const ACCESS_TOKEN: [&str; 3] = ["/oauth2", "/oauth2/token", ""];

/// An NRF. It has a token cache of its own, in `oauth2`.
pub struct Nrf {
    /// As configured. It is in the key of the discovery cache.
    pub uri: String,
    pub api_root: Result<ApiRoot, String>,
    pub oauth2: Arc<OAuth2Client>,
}

impl Nrf {
    fn is(&self, uri: &str, paths: &[&str]) -> bool {
        let (Ok(own), Ok(named)) = (&self.api_root, ApiRoot::parse(uri)) else {
            return false;
        };
        own.scheme == named.scheme
            && same_authority(own, &named)
            && paths
                .iter()
                .any(|path| named.prefix.strip_prefix(&own.prefix) == Some(*path))
    }
}

/// The NRFs to ask for one request.
#[derive(Clone, Copy)]
pub struct Asked<'a> {
    pub discovery: Option<&'a Nrf>,
    pub token: Option<&'a Nrf>,
}

/// The header cannot be read, or it names an NRF that is not configured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refused(pub &'static str);

/// Its own one first. Without that one there is no other.
pub struct Nrfs(Vec<Nrf>);

impl Nrfs {
    pub fn new(own: Option<&str>, others: &[String], nf_instance_id: &str) -> Self {
        let others = others.iter().map(String::as_str);
        let uris = own
            .into_iter()
            .flat_map(|own| [own].into_iter().chain(others.clone()));
        Self(
            uris.map(|uri| Nrf {
                uri: uri.to_string(),
                api_root: ApiRoot::parse(uri),
                oauth2: Arc::new(OAuth2Client::new(uri, nf_instance_id, NfType::Scp)),
            })
            .collect(),
        )
    }

    pub fn own(&self) -> Option<&Nrf> {
        self.0.first()
    }

    /// The NRFs that `request` names, each one that it does not name being the own one. The
    /// NRF of the discovery also gives the token, unless there is another for that.
    pub fn asked_by(&self, request: &SbiRequest) -> Result<Asked<'_>, Refused> {
        let own = Asked {
            discovery: self.own(),
            token: self.own(),
        };
        let (Some(header), Some(_)) = (request.http.get_header(custom_header::NRF_URI), own.token)
        else {
            return Ok(own);
        };
        let named = parameters(header).ok_or(Refused("it cannot be read"))?;
        let find = |name: &str, paths: &[&str]| {
            let Some((_, uri)) = named.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)) else {
                return Ok(None);
            };
            match self.0.iter().find(|nrf| nrf.is(uri, paths)) {
                Some(nrf) => Ok(Some(nrf)),
                None => {
                    log::warn!(
                        "SCP: a consumer names the NRF {:?} in {}, which is none of \
                         scp.sbi.client.nrf",
                        target_origin(uri),
                        custom_header::NRF_URI
                    );
                    Err(Refused("this SCP does not use that NRF"))
                }
            }
        };
        let discovery = find("nnrf-disc", &DISCOVERY)?;
        let token = find("nnrf-oauth2", &ACCESS_TOKEN)?;
        Ok(Asked {
            discovery: discovery.or(own.discovery),
            token: token.or(discovery).or(own.token),
        })
    }
}

/// The parameters of a `3gpp-Sbi-Nrf-Uri`, without the quotes of a URI. `None` when it has
/// another form.
fn parameters(header: &str) -> Option<Vec<(&str, &str)>> {
    let mut quoted = false;
    header
        .split(|c| {
            quoted ^= c == '"';
            c == ';' && !quoted
        })
        .map(|parameter| {
            let (name, value) = parameter.split_once(':')?;
            Some((name.trim(), value.trim().trim_matches('"')))
        })
        .collect()
}

/// Whether the SCP can ask `others`, the NRFs of the configuration after the first.
pub fn check_others(profile: SbiProfile, others: &[String]) -> Result<(), String> {
    for uri in others {
        let root = ApiRoot::parse(uri).map_err(|e| format!("scp.sbi.client.nrf: {e}"))?;
        if profile.is_production() && root.scheme == UriScheme::Http {
            return Err(format!(
                "scp.sbi.client.nrf: {uri} is not https, which the production SBI profile \
                 requires"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nrfs() -> Nrfs {
        let others = [
            "https://nrf2.example.org:7777".to_string(),
            "https://nrf.example.org/slice3".to_string(),
        ];
        Nrfs::new(Some("http://127.0.0.1:7777"), &others, "scp")
    }

    /// The NRFs of discovery and token with this header.
    fn asked(nrfs: &Nrfs, header: &str) -> Result<(String, String), Refused> {
        let request = SbiRequest::get("/x").with_header("3GPP-SBI-NRF-URI", header);
        let asked = nrfs.asked_by(&request)?;
        let uri = |nrf: Option<&Nrf>| nrf.map(|nrf| nrf.uri.clone()).unwrap_or_default();
        Ok((uri(asked.discovery), uri(asked.token)))
    }

    #[test]
    fn the_header_names_the_nrf_of_each_service_3079() {
        const OWN: &str = "http://127.0.0.1:7777";
        const SECOND: &str = "https://nrf2.example.org:7777";
        const THIRD: &str = "https://nrf.example.org/slice3";
        let nrfs = nrfs();
        for (header, discovery, token) in [
            // As in EXAMPLE 2 of §5.2.3.2.12.
            (
                r#"nnrf-disc: "https://nrf2.example.org:7777/nnrf-disc/v1"; nnrf-nfm: "https://nrf2.example.org:7777/nnrf-nfm/v1"; nnrf-oauth2: "https://nrf2.example.org:7777/oauth2"; oauth2-requested-services: nnrf-disc & nnrf-nfm"#,
                SECOND,
                SECOND,
            ),
            (
                r#"nnrf-disc: "https://NRF2.example.org:7777/nnrf-disc/v1""#,
                SECOND,
                SECOND,
            ),
            (
                r#"nnrf-disc:"https://nrf2.example.org:7777""#,
                SECOND,
                SECOND,
            ),
            (
                r#"nnrf-disc: "https://nrf.example.org:443/slice3/nnrf-disc/v1";nnrf-oauth2: "https://nrf2.example.org:7777/oauth2/token""#,
                THIRD,
                SECOND,
            ),
            (
                r#"NNRF-OAUTH2: "https://nrf.example.org/slice3/oauth2""#,
                OWN,
                THIRD,
            ),
            (
                r#"nnrf-disc: "http://127.0.0.1:7777/nnrf-disc/v1""#,
                OWN,
                OWN,
            ),
            // Neither discovery nor token.
            (r#"nnrf-nfm: "https://other/nnrf-nfm/v1""#, OWN, OWN),
            (r#"later: "https://other;x""#, OWN, OWN),
        ] {
            assert_eq!(
                asked(&nrfs, header),
                Ok((discovery.to_string(), token.to_string())),
                "{header}"
            );
        }
        let without = nrfs.asked_by(&SbiRequest::get("/x")).expect("no header");
        assert_eq!(without.discovery.map(|nrf| nrf.uri.as_str()), Some(OWN));
        assert_eq!(without.token.map(|nrf| nrf.uri.as_str()), Some(OWN));
    }

    #[test]
    fn an_nrf_that_is_not_configured_is_refused_3079() {
        let nrfs = nrfs();
        for uri in [
            "https://nrf3.example.org/nnrf-disc/v1",
            "https://nrf2.example.org/nnrf-disc/v1",
            "http://nrf2.example.org:7777/nnrf-disc/v1",
            "https://nrf2.example.org:7777/other",
            "https://nrf2.example.org:7777/oauth2x",
            "https://nrf.example.org/nnrf-disc/v1",
            "https://nrf.example.org/slice3x",
            "https://x@nrf2.example.org:7777/nnrf-disc/v1",
            "nrf2.example.org:7777",
        ] {
            for service in ["nnrf-disc", "nnrf-oauth2"] {
                let header = format!("{service}: \"{uri}\"");
                assert!(asked(&nrfs, &header).is_err(), "{header}");
            }
        }
        for header in ["", "nnrf-disc", "https", r#"nnrf-disc: "http://a"; x"#] {
            assert!(asked(&nrfs, header).is_err(), "{header}");
        }
    }

    /// Without an NRF of its own the SCP asks none, whatever the consumer names.
    #[test]
    fn without_an_nrf_there_is_none_3079() {
        let nrfs = Nrfs::new(None, &["https://nrf2".to_string()], "scp");
        assert!(nrfs.own().is_none());
        assert_eq!(
            asked(&nrfs, r#"nnrf-disc: "https://nrf2""#),
            Ok((String::new(), String::new()))
        );
    }

    #[test]
    fn a_further_nrf_that_cannot_be_asked_stops_the_start_3079() {
        let check = |profile, uri: &str| check_others(profile, &[uri.to_string()]);
        assert_eq!(check(SbiProfile::Dev, "http://nrf2:7777"), Ok(()));
        assert_eq!(check(SbiProfile::Production, "https://nrf2:7777"), Ok(()));
        assert!(check(SbiProfile::Production, "http://nrf2:7777").is_err());
        assert!(check(SbiProfile::Dev, "nrf2:7777").is_err());
    }
}
