//! #3360: a redirect of the NRF is followed to an NRF instance that the operator lists,
//! and to no other (TS 29.510 §5.2.2.2.2).
//!
//! An integration test (own process) because the list is read once in a process. So there
//! is one test, and it sets the list before anything else asks for it.

use std::path::Path;
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use nextgcore_sbi::client::SbiClient;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::nrf_tls::{
    nrf_client_tls, other_nrf_client_config, set_nrf_client_tls_override, NrfClientTls,
};
use nextgcore_sbi::oauth::{fetch_jwks, OAuth2Client};
use nextgcore_sbi::other_nrfs::OTHER_NRFS_ENV;
use nextgcore_sbi::security::{set_sbi_profile_override, SbiProfile};
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use nextgcore_sbi::test_support::sbi_server_on_free_port_with;
use nextgcore_sbi::types::NfType;

const AMF_ID: &str = "6b1d7e3c-0000-4000-8000-000000003360";

type Seen = Arc<Mutex<Vec<String>>>;

/// An NRF that answers each request, or redirects it to the origin in `leads_to`.
struct Nrf {
    _server: SbiServer,
    port: u16,
    seen: Seen,
    leads_to: Arc<Mutex<Option<String>>>,
}

impl Nrf {
    async fn start(pki: &Path, tls: bool) -> Self {
        let file = |name: &str| pki.join(name).to_string_lossy().into_owned();
        let (key, cert) = (file("nrf.key"), file("nrf.crt"));
        let (seen, leads_to) = (Seen::default(), Arc::<Mutex<Option<String>>>::default());
        let (log, to) = (seen.clone(), leads_to.clone());
        let (server, addr) = sbi_server_on_free_port_with(
            move |addr| match tls {
                true => SbiServerConfig::new(addr).with_tls(key, cert),
                false => SbiServerConfig::new(addr),
            },
            move |req: SbiRequest| {
                let uri = req.header.uri.clone();
                log.lock()
                    .unwrap()
                    .push(format!("{} {uri}", req.header.method));
                let answer = match to.lock().unwrap().clone() {
                    Some(origin) => SbiResponse::with_status(307)
                        .with_header("Location", format!("{origin}{uri}")),
                    None => answer(&req.header.method, &uri),
                };
                async move { answer }
            },
        )
        .await;
        Self {
            _server: server,
            port: addr.port(),
            seen,
            leads_to,
        }
    }

    fn origin(&self) -> String {
        format!("https://127.0.0.1:{}", self.port)
    }

    fn redirect(&self, origin: &str) {
        *self.leads_to.lock().unwrap() = Some(origin.to_string());
    }

    /// How many requests there were since the last call.
    fn asked(&self) -> usize {
        std::mem::take(&mut *self.seen.lock().unwrap()).len()
    }
}

fn answer(method: &str, uri: &str) -> SbiResponse {
    let json = "application/json";
    match (method, uri) {
        (_, "/oauth2/token") => SbiResponse::with_status(200).with_body(
            r#"{"access_token":"t","token_type":"Bearer","expires_in":60}"#,
            json,
        ),
        (_, "/nnrf-oauth2/v1/jwks") => {
            SbiResponse::with_status(200).with_body(r#"{"keys":[]}"#, json)
        }
        ("PUT", _) => SbiResponse::with_status(201).with_body("{}", json),
        ("PATCH" | "DELETE", _) => SbiResponse::with_status(204),
        _ => SbiResponse::with_status(200).with_body("{}", json),
    }
}

fn dev_pki(dir: &Path) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let ids = dir.join("ids.txt");
    let nrf = "6b1d7e3c-0000-4000-8000-0000000000f0";
    std::fs::write(&ids, format!("nrf NRF {nrf} 172.23.0.10\n")).unwrap();
    let out = std::process::Command::new("bash")
        .arg(root.join("docker/rust/certs/generate-dev-certs.sh"))
        .arg("--out")
        .arg(dir)
        .arg("--ids")
        .arg(&ids)
        .arg("--loopback")
        .output()
        .expect("run generate-dev-certs.sh");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[tokio::test]
async fn a_redirect_of_the_nrf_is_followed_to_a_listed_instance_only_3360() {
    let dir = tempfile::tempdir().expect("tempdir");
    dev_pki(dir.path());
    let other = Nrf::start(dir.path(), true).await;
    let unlisted = Nrf::start(dir.path(), true).await;
    std::env::set_var(OTHER_NRFS_ENV, other.origin());
    set_sbi_profile_override(SbiProfile::Dev);
    set_nrf_client_tls_override(Some(NrfClientTls {
        ca_cert: dir.path().join("ca.crt").to_string_lossy().into_owned(),
        client_cert: None,
        client_key: None,
        server_name: None,
        error: None,
    }));
    // #3619: a client for a listed one, and for no other. Its certificate is checked against its
    // own host, and it gets an access token as the NRF of this NF does.
    let tls = nrf_client_tls();
    set_nrf_client_tls_override(Some(NrfClientTls {
        server_name: Some("nrf.example".to_string()),
        ..tls.clone()
    }));
    let api = |origin: String| format!("{origin}/nnrf-disc/v1");
    let config = other_nrf_client_config(&api(other.origin())).expect("listed");
    assert_eq!(
        (config.host.as_str(), config.port),
        ("127.0.0.1", other.port)
    );
    assert!(config.nrf_oauth2 && config.ca_cert.is_some());
    assert_eq!(config.tls_server_name, None);
    let in_clear = other.origin().replace("https", "http");
    for uri in [api(unlisted.origin()), api(in_clear), "nrf".to_string()] {
        assert!(other_nrf_client_config(&uri).is_none(), "{uri}");
    }
    set_nrf_client_tls_override(Some(tls));

    let own = format!("/nnrf-nfm/v1/nf-instances/{AMF_ID}");
    let search = "/nnrf-disc/v1/nf-instances?target-nf-type=SMF&requester-nf-type=AMF";

    for tls in [true, false] {
        let first = Nrf::start(dir.path(), tls).await;
        let uri = match tls {
            true => first.origin(),
            false => format!("http://127.0.0.1:{}", first.port),
        };
        let client = || SbiClient::for_nrf_uri(&uri).expect("an NRF URI");
        let register = || SbiRequest::put(&own).with_body("{}", "application/json");
        let beat = || SbiRequest::patch(&own).with_body("[]", "application/json-patch+json");
        let token = || async {
            let oauth2 = OAuth2Client::new(uri.clone(), AMF_ID, NfType::Amf);
            oauth2.get_token(NfType::Smf, "nsmf-pdusession").await
        };
        let keys = || async { fetch_jwks(&format!("{uri}/nnrf-oauth2/v1/jwks")).await };

        // To an instance that is not in the list, and to a listed one in clear.
        let in_clear = other.origin().replace("https", "http");
        for origin in [unlisted.origin(), in_clear] {
            first.redirect(&origin);
            for request in [register(), beat(), SbiRequest::get(search)] {
                // The answer of the first one comes back.
                let sent = client().send_request(request).await.expect("an answer");
                assert_eq!(sent.status, 307, "{origin}");
            }
            assert!(token().await.is_err(), "{origin}");
            assert!(keys().await.is_err(), "{origin}");
        }
        assert_eq!((unlisted.asked(), other.asked()), (0, 0));
        first.asked();

        first.redirect(&other.origin());
        let sent = client().send_request(register()).await.expect("register");
        assert_eq!(sent.status, 201);
        assert_eq!((first.asked(), other.asked()), (1, 1));
        // Later requests about the registration go to the new instance.
        let sent = client().send_request(beat()).await.expect("heartbeat");
        assert_eq!(sent.status, 204);
        let sent = client().send_request(SbiRequest::delete(&own)).await;
        assert_eq!(sent.expect("deregister").status, 204);
        assert_eq!((first.asked(), other.asked()), (0, 2));

        let found = client().send_request(SbiRequest::get(search)).await;
        assert_eq!(found.expect("discovery").status, 200);
        assert_eq!((first.asked(), other.asked()), (1, 1));
        assert_eq!(token().await.expect("a token"), "t");
        assert_eq!(keys().await.expect("keys")["keys"], serde_json::json!([]));
        assert_eq!((first.asked(), other.asked()), (2, 2));

        // An access token goes only where it is for.
        for (audience, status) in [("SMF", 307), ("NRF", 200)] {
            let claims = URL_SAFE_NO_PAD.encode(format!(r#"{{"aud":"{audience}"}}"#));
            let bearer = format!("Bearer {}.{claims}.c2ln", URL_SAFE_NO_PAD.encode("{}"));
            let request = SbiRequest::get(search).with_header("Authorization", bearer);
            let sent = client().send_request(request).await.expect("an answer");
            assert_eq!(sent.status, status, "{audience}");
        }
        assert_eq!((first.asked(), other.asked()), (2, 1));

        // Each instance leads to itself again: an end is made of it.
        other.redirect(&other.origin());
        assert!(token().await.is_err());
        assert!(keys().await.is_err());
        assert_eq!((first.asked(), other.asked()), (2, 6));
        *other.leads_to.lock().unwrap() = None;
    }
}
