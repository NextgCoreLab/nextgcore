//! #3950: a request with an access token follows a redirect of the NRF to a listed instance
//! when that instance gave the token, or when the token is for the NF type NRF. The token of
//! one NRF does not get to another.
//!
//! An integration test (own process) because the list is read once in a process.

use std::path::Path;
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use nextgcore_sbi::client::SbiClient;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::nrf_tls::{set_nrf_client_tls_override, NrfClientTls};
use nextgcore_sbi::oauth::OAuth2Client;
use nextgcore_sbi::other_nrfs::OTHER_NRFS_ENV;
use nextgcore_sbi::security::{set_sbi_profile_override, SbiProfile};
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use nextgcore_sbi::test_support::sbi_server_on_free_port_with;
use nextgcore_sbi::types::NfType;

/// What an NRF does now, and the requests with a token that it got, as `PUT <token>`.
#[derive(Default)]
struct State {
    id: String,
    /// Where it sends a token request, and where every other request.
    tokens_to: Option<String>,
    rest_to: Option<String>,
    got: Vec<String>,
}

struct Nrf {
    _server: SbiServer,
    port: u16,
    state: Arc<Mutex<State>>,
}

fn token(iss: &str, aud: serde_json::Value) -> String {
    let claims = serde_json::json!({ "iss": iss, "aud": aud }).to_string();
    format!(
        "{}.{}.c2ln",
        URL_SAFE_NO_PAD.encode("{}"),
        URL_SAFE_NO_PAD.encode(claims)
    )
}

impl Nrf {
    async fn start(pki: &Path, id: &str) -> Self {
        let file = |name: &str| pki.join(name).to_string_lossy().into_owned();
        let (key, cert) = (file("nrf.key"), file("nrf.crt"));
        let state = Arc::new(Mutex::new(State {
            id: id.to_string(),
            ..State::default()
        }));
        let shared = state.clone();
        let (server, addr) = sbi_server_on_free_port_with(
            move |addr| SbiServerConfig::new(addr).with_tls(key, cert),
            move |req: SbiRequest| {
                let mut state = shared.lock().unwrap();
                let uri = req.header.uri.clone();
                let for_token = uri == "/oauth2/token";
                if let Some(value) = req.http.get_header("Authorization") {
                    let token = value.trim_start_matches("Bearer ");
                    state.got.push(format!("{} {token}", req.header.method));
                }
                let to = match for_token {
                    true => &state.tokens_to,
                    false => &state.rest_to,
                };
                let answer = match to {
                    Some(origin) => SbiResponse::with_status(307)
                        .with_header("Location", format!("{origin}{uri}")),
                    None if for_token => {
                        let token = token(&state.id, serde_json::json!([state.id]));
                        let body = serde_json::json!({
                            "access_token": token, "token_type": "Bearer", "expires_in": 60
                        });
                        SbiResponse::with_status(200)
                            .with_body(body.to_string(), "application/json")
                    }
                    None if req.header.method == "PUT" => {
                        SbiResponse::with_status(201).with_body("{}", "application/json")
                    }
                    None => SbiResponse::with_status(204),
                };
                async move { answer }
            },
        )
        .await;
        Self {
            _server: server,
            port: addr.port(),
            state,
        }
    }

    fn origin(&self) -> String {
        format!("https://127.0.0.1:{}", self.port)
    }

    /// It sends token requests to the first one, and the others to the second one.
    fn redirect(&self, tokens_to: Option<&Nrf>, rest_to: Option<&Nrf>) {
        let mut state = self.state.lock().unwrap();
        state.tokens_to = tokens_to.map(Nrf::origin);
        state.rest_to = rest_to.map(Nrf::origin);
    }

    /// The requests with a token since the last call.
    fn got(&self) -> Vec<String> {
        std::mem::take(&mut self.state.lock().unwrap().got)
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
async fn a_token_follows_a_redirect_only_to_the_nrf_that_gave_it_3950() {
    let dir = tempfile::tempdir().expect("tempdir");
    dev_pki(dir.path());
    let first = Nrf::start(dir.path(), "6b1d7e3c-0000-4000-8000-000000000001").await;
    let second = Nrf::start(dir.path(), "6b1d7e3c-0000-4000-8000-000000000002").await;
    let third = Nrf::start(dir.path(), "6b1d7e3c-0000-4000-8000-000000000003").await;
    let list = format!("{},{}", second.origin(), third.origin());
    std::env::set_var(OTHER_NRFS_ENV, list);
    set_sbi_profile_override(SbiProfile::Dev);
    set_nrf_client_tls_override(Some(NrfClientTls {
        ca_cert: dir.path().join("ca.crt").to_string_lossy().into_owned(),
        client_cert: None,
        client_key: None,
        server_name: None,
        error: None,
    }));
    let uri = first.origin();
    // A new client each time, as its cache would give the same token again.
    let new_token = || async {
        let oauth2 = OAuth2Client::new(
            uri.clone(),
            "6b1d7e3c-0000-4000-8000-0000000000af",
            NfType::Amf,
        );
        oauth2
            .get_token(NfType::Nrf, "nnrf-nfm")
            .await
            .expect("a token")
    };
    // The registration of the NF `nf`, or its heartbeat, with `token`: the status.
    let send = |method: &'static str, nf: u8, token: String| {
        let path = format!("/nnrf-nfm/v1/nf-instances/6b1d7e3c-0000-4000-8000-0000000039{nf:02}");
        let request = match method {
            "PUT" => SbiRequest::put(&path).with_body("{}", "application/json"),
            _ => SbiRequest::patch(&path).with_body("[]", "application/json-patch+json"),
        };
        let request = request.with_header("Authorization", format!("Bearer {token}"));
        let client = SbiClient::for_nrf_uri(&uri).expect("an NRF URI");
        async move {
            client
                .send_request(request)
                .await
                .expect("an answer")
                .status
        }
    };

    // A token for the type goes to each listed one, also when nothing is known of it.
    let for_all = token("6b1d7e3c-0000-4000-8000-000000000001", "NRF".into());
    for (nf, to) in [(1, &second), (2, &third)] {
        first.redirect(None, Some(to));
        assert_eq!(send("PUT", nf, for_all.clone()).await, 201);
        assert_eq!(to.got(), [format!("PUT {for_all}")]);
    }

    // Only the registration is redirected: the token is for the first one, and stays there.
    first.redirect(None, Some(&second));
    let of_first = new_token().await;
    first.got();
    assert_eq!(send("PUT", 3, of_first.clone()).await, 307);
    assert_eq!(first.got(), [format!("PUT {of_first}")]);
    assert!(second.got().is_empty());

    // Both are: the token is of the second one, and the registration and its heartbeat go there.
    first.redirect(Some(&second), Some(&second));
    let of_second = new_token().await;
    assert_eq!(send("PUT", 4, of_second.clone()).await, 201);
    assert_eq!(first.got().len(), 1);
    assert_eq!(send("PATCH", 4, of_second.clone()).await, 204);
    assert_eq!(
        second.got(),
        ["PUT", "PATCH"].map(|m| format!("{m} {of_second}"))
    );
    assert!(first.got().is_empty());
    // That of the first one still does not, now that the ID of the second one is known.
    assert_eq!(send("PUT", 5, of_first.clone()).await, 307);
    assert_eq!(send("PATCH", 4, of_first.clone()).await, 307);
    assert!(second.got().is_empty());

    // Nor does a token of one listed instance get to the other, in either direction.
    first.redirect(Some(&third), Some(&third));
    let of_third = new_token().await;
    assert_eq!(send("PUT", 6, of_second.clone()).await, 307);
    assert!(third.got().is_empty());
    assert_eq!(send("PUT", 6, of_third.clone()).await, 201);
    assert_eq!(third.got(), [format!("PUT {of_third}")]);
    first.redirect(Some(&second), Some(&second));
    assert_eq!(send("PUT", 7, of_third).await, 307);
    assert_eq!(second.got(), Vec::<String>::new());

    // Another NRF is at the address of the second one. As soon as it has given a token, the
    // token of the former one is not sent there, also not for what was registered with it.
    second.state.lock().unwrap().id = "6b1d7e3c-0000-4000-8000-000000000012".to_string();
    let of_new = new_token().await;
    assert_ne!(of_new, of_second);
    first.got();
    assert_eq!(send("PATCH", 4, of_second.clone()).await, 307);
    assert_eq!(send("PUT", 8, of_second).await, 307);
    assert!(second.got().is_empty());
    assert_eq!(first.got().len(), 2);
    assert_eq!(send("PATCH", 4, of_new.clone()).await, 204);
    assert_eq!(send("PUT", 8, of_new.clone()).await, 201);
    assert_eq!(
        second.got(),
        ["PATCH", "PUT"].map(|m| format!("{m} {of_new}"))
    );

    // A token without an issuer: the ID of the NRF there is not known any more.
    second.state.lock().unwrap().id = String::new();
    new_token().await;
    assert_eq!(send("PUT", 9, of_new).await, 307);
    assert!(second.got().is_empty());
}
