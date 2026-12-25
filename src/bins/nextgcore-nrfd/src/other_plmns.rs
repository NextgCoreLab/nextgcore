//! The NRFs of other PLMNs, for access tokens of their producers (TS 33.501 §13.4.1.2).
//!
//! The NRF of the PLMN of the producer issues the token. This NRF verifies its consumer and
//! asks that NRF, through the SEPP or directly. It never issues such a token itself.

use std::collections::BTreeMap;
use std::time::Duration;

use nextgcore_sbi::client::{SbiClient, SbiClientConfig};
use nextgcore_sbi::constants::custom_header::ORIGINATING_NETWORK_ID;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::security::{sbi_client_config_for_profile, SbiProfile};
use nextgcore_sbi::types::UriScheme;
use nextgcore_sbi::uri_encode::encode_form_value;

use crate::access::Networks;

/// How long the other NRF has: less than the 10 s that an NF waits for this one.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const ANSWER_TIMEOUT: Duration = Duration::from_secs(8);

/// An apiRoot, `http(s)://host[:port][/prefix]`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ApiRoot {
    scheme: UriScheme,
    host: String,
    port: u16,
    prefix: String,
}

impl ApiRoot {
    fn parse(uri: &str, profile: SbiProfile) -> Result<Self, String> {
        let uri = uri.trim();
        let bad = || format!("{uri:?} is not an apiRoot, http(s)://host[:port][/prefix]");
        let (scheme, rest) = match uri.split_once("://") {
            Some(("https", rest)) => (UriScheme::Https, rest),
            Some(("http", rest)) => (UriScheme::Http, rest),
            _ => return Err(bad()),
        };
        if profile.is_production() && scheme != UriScheme::Https {
            return Err(format!(
                "{uri:?} is not https, which the production SBI profile requires"
            ));
        }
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
        let port = port.filter(|p| valid && *p != 0).ok_or_else(bad)?;
        if prefix.contains(['?', '#', ' ']) {
            return Err(bad());
        }
        Ok(Self {
            scheme,
            host: host.to_string(),
            port,
            prefix: prefix.trim_end_matches('/').to_string(),
        })
    }

    fn client(&self, profile: SbiProfile) -> SbiClient {
        let config = if profile.is_production() {
            sbi_client_config_for_profile(&self.host, self.port, profile)
        } else {
            SbiClientConfig::new(&self.host, self.port).with_scheme(self.scheme)
        };
        SbiClient::new(
            config
                .with_connect_timeout(CONNECT_TIMEOUT)
                .with_request_timeout(ANSWER_TIMEOUT),
        )
    }
}

impl std::fmt::Display for ApiRoot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let scheme = match self.scheme {
            UriScheme::Https => "https",
            UriScheme::Http => "http",
        };
        write!(f, "{scheme}://{}:{}{}", self.host, self.port, self.prefix)
    }
}

/// The settings `nrf.serving`, `nrf.sepp_uri` and `nrf.other_nrf`, checked.
#[derive(Debug, Clone, Default)]
pub struct OtherPlmns {
    own: Networks,
    sepp: Option<ApiRoot>,
    nrfs: BTreeMap<String, ApiRoot>,
    profile: Option<SbiProfile>,
}

impl OtherPlmns {
    /// `nrfs` are PLMNs, as [`Networks`] has them, with the apiRoot of their NRF.
    pub fn new(
        profile: SbiProfile,
        own: Networks,
        sepp: Option<&str>,
        nrfs: impl IntoIterator<Item = (String, String)>,
    ) -> Result<Self, String> {
        let sepp = sepp.map(|uri| ApiRoot::parse(uri, profile));
        let sepp = sepp.transpose().map_err(|e| format!("nrf.sepp_uri: {e}"))?;
        let mut others = BTreeMap::new();
        for (plmn, uri) in nrfs {
            let named = |e: String| format!("nrf.other_nrf: PLMN {plmn}: {e}");
            if own.contains(&plmn) {
                return Err(named("it is in nrf.serving".to_string()));
            }
            let root = ApiRoot::parse(&uri, profile).map_err(named)?;
            if others.insert(plmn.clone(), root).is_some() {
                return Err(named("two entries".to_string()));
            }
        }
        if own.is_empty() && (sepp.is_some() || !others.is_empty()) {
            return Err(
                "nrf.sepp_uri and nrf.other_nrf need nrf.serving, the PLMNs of this NRF"
                    .to_string(),
            );
        }
        Ok(Self {
            own,
            sepp,
            nrfs: others,
            profile: Some(profile),
        })
    }

    /// The PLMNs of this NRF.
    pub fn own(&self) -> &Networks {
        &self.own
    }

    /// The apiRoot of the NRF of `plmn`: the configured one, else, with a SEPP, the
    /// NRF FQDN of TS 23.003 §28.3.2.3.2.
    fn nrf_of(&self, plmn: &str) -> Option<ApiRoot> {
        if let Some(root) = self.nrfs.get(plmn) {
            return Some(root.clone());
        }
        self.sepp.as_ref()?;
        let (mcc, mnc) = plmn.split_once('-')?;
        Some(ApiRoot {
            scheme: UriScheme::Https,
            host: format!("nrf.5gc.mnc{mnc:0>3}.mcc{mcc}.3gppnetwork.org"),
            port: UriScheme::Https.default_port(),
            prefix: String::new(),
        })
    }

    /// The request for a token of the NRF of `target`, for a consumer in `requester`, or
    /// `None` when no way to that NRF is known. `form` are the members of the request.
    pub fn token_request(
        &self,
        target: &str,
        requester: &str,
        form: &[(String, String)],
    ) -> Option<TokenRequest> {
        let nrf = self.nrf_of(target)?;
        let pairs = form
            .iter()
            .map(|(name, value)| format!("{name}={}", encode_form_value(value)));
        let body = pairs.collect::<Vec<_>>().join("&");
        let mut request = SbiRequest::post(format!("{}/oauth2/token", nrf.prefix))
            .with_header("Accept", "application/json")
            .with_header(ORIGINATING_NETWORK_ID, requester)
            .with_body(body, "application/x-www-form-urlencoded");
        let next = match &self.sepp {
            Some(sepp) => {
                request.header.uri = format!("{}/oauth2/token", sepp.prefix);
                request.http.set_target_apiroot(nrf.to_string());
                sepp.clone()
            }
            None => nrf,
        };
        Some(TokenRequest {
            target: target.to_string(),
            next,
            profile: self.profile.unwrap_or(SbiProfile::Production),
            request,
        })
    }
}

/// An access token request for the NRF of another PLMN.
#[derive(Debug)]
pub struct TokenRequest {
    target: String,
    next: ApiRoot,
    profile: SbiProfile,
    request: SbiRequest,
}

impl TokenRequest {
    /// Send it. The answer is the other NRF's, a token or an error (TS 33.501 §13.4.1.2.2
    /// step 5), or a 504 or 502 of this NRF.
    pub async fn send(self) -> SbiResponse {
        let failed = |status: u16, title: &str, why: &str| {
            log::warn!(
                "no access token from the NRF of PLMN {} by {}: {why}",
                self.target,
                self.next
            );
            let body = serde_json::json!({
                "title": title, "status": status, "cause": "TARGET_NF_NOT_REACHABLE",
                "detail": format!("the NRF of PLMN {} gave no usable answer", self.target),
            });
            SbiResponse::with_status(status).with_body(body.to_string(), "application/problem+json")
        };
        let client = self.next.client(self.profile);
        let answer = match client.send_request(self.request).await {
            Ok(answer) => answer,
            Err(e) => return failed(504, "Gateway Timeout", &e.to_string()),
        };
        let body = answer.http.content.unwrap_or_default();
        let is_token = || {
            let json = serde_json::from_str::<serde_json::Value>(&body).ok();
            json.is_some_and(|b| b["access_token"].is_string() && b["token_type"].is_string())
        };
        match answer.status {
            200 if is_token() => {}
            200 => return failed(502, "Bad Gateway", "its 200 has no access token"),
            400..=599 => log::info!(
                "no access token from PLMN {}: the answer by {} is {}",
                self.target,
                self.next,
                answer.status
            ),
            status => return failed(502, "Bad Gateway", &format!("it answered {status}")),
        }
        let header = |name: &str| {
            answer
                .http
                .headers
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(name))
        };
        let mut response = SbiResponse::with_status(answer.status)
            .with_header("Cache-Control", "no-store")
            .with_header("Pragma", "no-cache");
        if let Some((_, value)) = header("retry-after") {
            response = response.with_header("Retry-After", value);
        }
        if body.is_empty() {
            return response;
        }
        let media = header("content-type").map_or("application/json", |(_, v)| v.as_str());
        response.with_body(body, media)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEV: SbiProfile = SbiProfile::Dev;
    const PRODUCTION: SbiProfile = SbiProfile::Production;

    fn own() -> Networks {
        Networks::from(["999-70".to_string()])
    }

    #[test]
    fn an_api_root_is_checked() {
        for (uri, want) in [
            ("https://nrf.example", Some("https://nrf.example:443")),
            (
                "https://nrf.example:7777/",
                Some("https://nrf.example:7777"),
            ),
            ("http://10.0.0.1/a/b/", Some("http://10.0.0.1:80/a/b")),
            ("https://[fd00::1]", Some("https://[fd00::1]:443")),
            ("https://[fd00::1]:8443", Some("https://[fd00::1]:8443")),
            ("nrf.example", None),
            ("ftp://nrf.example", None),
            ("https://", None),
            ("https://:443", None),
            ("https://nrf.example:0", None),
            ("https://nrf.example:x", None),
            ("https://user@nrf.example", None),
            ("https://nrf.example/a?b", None),
            ("https://fd00::1", None),
        ] {
            let root = ApiRoot::parse(uri, DEV).ok().map(|r| r.to_string());
            assert_eq!(root.as_deref(), want, "{uri}");
        }
        let refused = ApiRoot::parse("http://nrf.example", PRODUCTION).unwrap_err();
        assert!(refused.contains("not https"), "{refused}");
    }

    #[test]
    fn settings_that_cannot_work_are_refused() {
        let nrf = |plmn: &str| (plmn.to_string(), "https://nrf.example".to_string());
        let sepp = Some("https://sepp.example");
        let new = |own, sepp, nrfs: Vec<_>| OtherPlmns::new(PRODUCTION, own, sepp, nrfs);
        assert!(new(own(), sepp, vec![nrf("001-01"), nrf("001-02")]).is_ok());
        assert!(new(Networks::new(), None, vec![]).is_ok());
        for (own, sepp, nrfs, why) in [
            (own(), None, vec![nrf("999-70")], "nrf.serving"),
            (
                own(),
                None,
                vec![nrf("001-01"), nrf("001-01")],
                "two entries",
            ),
            (own(), Some("http://sepp.example"), vec![], "nrf.sepp_uri"),
            (Networks::new(), sepp, vec![], "need nrf.serving"),
            (
                Networks::new(),
                None,
                vec![nrf("001-01")],
                "need nrf.serving",
            ),
        ] {
            let error = new(own, sepp, nrfs).unwrap_err();
            assert!(error.contains(why), "{error}");
        }
    }

    /// Directly to the configured NRF, or to the SEPP with the NRF as the target.
    #[test]
    fn the_way_to_the_other_nrf() {
        let nrfs = || {
            [(
                "001-01".to_string(),
                "https://nrf.example:8443/x".to_string(),
            )]
        };
        let form = [("scope".to_string(), "nudm-sdm nudm-uecm".to_string())];
        let way = |sepp: Option<&str>, target: &str| {
            let others = OtherPlmns::new(PRODUCTION, own(), sepp, nrfs()).unwrap();
            let request = others.token_request(target, "999-70", &form)?;
            let http = &request.request.http;
            assert_eq!(http.get_header(ORIGINATING_NETWORK_ID).unwrap(), "999-70");
            assert_eq!(http.content.as_deref(), Some("scope=nudm-sdm+nudm-uecm"));
            let target = http.get_header("3gpp-Sbi-Target-apiRoot").cloned();
            let uri = request.request.header.uri.clone();
            Some((request.next.to_string(), uri, target.unwrap_or_default()))
        };
        let of = |next: &str, uri: &str, target: &str| {
            Some((next.to_string(), uri.to_string(), target.to_string()))
        };
        let sepp = Some("https://sepp.example");
        let direct = of("https://nrf.example:8443/x", "/x/oauth2/token", "");
        assert_eq!(way(None, "001-01"), direct);
        assert_eq!(way(None, "001-02"), None);
        let next = "https://sepp.example:443";
        let by_sepp = of(next, "/oauth2/token", "https://nrf.example:8443/x");
        assert_eq!(way(sepp, "001-01"), by_sepp);
        let name = "https://nrf.5gc.mnc002.mcc001.3gppnetwork.org:443";
        assert_eq!(way(sepp, "001-02"), of(next, "/oauth2/token", name));
    }
}
