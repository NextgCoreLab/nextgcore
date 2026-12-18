//! senfd skeleton tests (nextgsim#469 C3a, #2438).

use super::*;
use nextgcore_sbi::client::{SbiClient, SbiClientConfig};
use nextgcore_sbi::test_support::oauth2::{es256_access_token, jwks_for, TEST_NRF_KID};

/// #1795: the listener `main` builds follows the SBI security profile, with
/// SENF as the token audience under `production`.
#[test]
fn the_listener_follows_the_sbi_profile_1795() {
    nextgcore_sbi::test_support::assert_listener_follows_sbi_profile(
        nextgcore_sbi::types::NfType::Senf,
        super::sbi_listener_config,
    );
}

/// #1665: the outbound OAuth2 client follows the SBI security profile, and names
/// this NF as a SENF consumer.
#[test]
fn the_outbound_oauth2_client_follows_the_profile() {
    use nextgcore_sbi::security::SbiProfile;
    const NRF: &str = "http://127.0.0.10:7777";
    let oauth2 = outbound_oauth2_client(SbiProfile::Production, false, Some(NRF))
        .expect("production: the client is installed");
    assert_eq!(
        oauth2.self_consumer().nf_type,
        nextgcore_sbi::types::NfType::Senf
    );
    assert!(outbound_oauth2_client(SbiProfile::Dev, true, Some(NRF)).is_some());
    assert!(outbound_oauth2_client(SbiProfile::Dev, false, Some(NRF)).is_none());
}

/// The OAuth2 knob is read from any section of the config root.
#[test]
fn the_oauth2_knob_is_read_from_the_config_root() {
    if std::env::var_os("NEXTGCORE_SBI_OAUTH2_REQUIRE").is_some() {
        return; // the env override wins; nothing to check under it
    }
    let root = |y: &str| serde_yaml::from_str::<serde_yaml::Value>(y).unwrap();
    assert!(oauth2_required(&root(
        "senf:\n  sbi:\n    oauth2:\n      require: true\n"
    )));
    assert!(!oauth2_required(&root(
        "senf:\n  sbi:\n    oauth2:\n      require: false\n"
    )));
    assert!(!oauth2_required(&serde_yaml::Value::Null));
}

/// A missing config file is an empty root; a broken one fails start-up.
#[test]
fn config_root_tolerates_a_missing_file_and_refuses_a_broken_one() {
    let dir = std::env::temp_dir().join(format!("senfd-c3a-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    assert_eq!(
        config_root(dir.join("absent.yaml").to_str().unwrap()).unwrap(),
        serde_yaml::Value::Null
    );
    let broken = dir.join("broken.yaml");
    std::fs::write(&broken, "senf: [unclosed\n").unwrap();
    let err = config_root(broken.to_str().unwrap()).unwrap_err();
    assert!(err.to_string().contains("does not parse"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A senfd listener on a fresh loopback port, built by `main`'s own functions
/// (`base_listener_config`, then `apply_oauth2_enforcement` when `jwks` is
/// given, with that JWKS inline instead of the NRF's), serving `main`'s handler.
async fn listener(jwks: Option<serde_json::Value>) -> (SbiServer, SbiClient) {
    let (tcp, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let mut cfg = base_listener_config(addr);
    if let Some(jwks) = jwks {
        cfg = apply_oauth2_enforcement(cfg, "");
        cfg.oauth2_jwks = Some(jwks);
    }
    let server = SbiServer::on_listener(cfg, tcp);
    server
        .start(senf_sbi_request_handler)
        .await
        .expect("senfd listener starts");
    let client = SbiClient::new(SbiClientConfig::new("127.0.0.1", addr.port()));
    (server, client)
}

fn post(path: &str, len: usize, bearer: Option<&str>) -> SbiRequest {
    let req = SbiRequest::post(path).with_body("a".repeat(len), "application/json");
    match bearer {
        Some(t) => req.with_header("Authorization", format!("Bearer {t}")),
        None => req,
    }
}

async fn send(client: &SbiClient, path: &str, bearer: Option<&str>) -> u16 {
    client
        .send_request(post(path, 2, bearer))
        .await
        .expect("answered")
        .status
}

/// The body cap: one byte over 64 KiB is refused 413 before any handler; a body
/// of exactly 64 KiB reaches the handler (404 here: no resource yet).
#[tokio::test]
async fn a_body_over_64_kib_is_refused_413() {
    let (server, client) = listener(None).await;
    let over = client
        .send_request(post(
            "/nsenf-sensing/v1/subscriptions",
            MAX_REQUEST_BODY + 1,
            None,
        ))
        .await
        .expect("answered");
    assert_eq!(over.status, 413);
    // TS 29.500 Table 5.2.7.2-1: 413's cause is MAX_JSON_SIZE_EXCEEDED (#2481).
    let problem: serde_json::Value =
        serde_json::from_str(over.http.content.as_deref().unwrap_or("")).expect("ProblemDetails");
    assert_eq!(problem["cause"], "MAX_JSON_SIZE_EXCEEDED", "{problem}");
    let at = client
        .send_request(post(
            "/nsenf-sensing/v1/subscriptions",
            MAX_REQUEST_BODY,
            None,
        ))
        .await
        .expect("answered");
    assert_eq!(at.status, 404, "the cap is inclusive");
    server.stop().await.unwrap();
}

/// Under OAuth2 enforcement, before any handler runs (TS 29.500 §6.7.3):
/// - no token: 401;
/// - a token minted for another producer: 403;
/// - a SENF token whose scope is another service: 403 (`insufficient_scope`);
///   so an Nsenf token cannot drive SEN2, nor a SEN2 token Nsenf;
/// - a SENF token for the path's own service passes (404 here: no resource yet).
///
/// Probed on the future Nsenf and SEN2 paths and on an unknown one, since the
/// gate is in front of every route.
#[tokio::test]
async fn under_oauth2_no_token_is_401_and_a_wrong_audience_or_scope_403_on_every_path() {
    let sk = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).expect("test key");
    let (server, client) = listener(Some(jwks_for(&sk, TEST_NRF_KID))).await;
    for (path, service, other) in [
        ("/nsenf-sensing/v1/subscriptions", "nsenf-sensing", "sen2"),
        ("/sen2/v0/setup", "sen2", "nsenf-sensing"),
        ("/sen2/v0/reports", "sen2", "nsenf-sensing"),
        ("/no/such/path", "no", "nsenf-sensing"),
    ] {
        let token = |aud: &str, scope: &str| es256_access_token(&sk, TEST_NRF_KID, aud, scope);
        assert_eq!(send(&client, path, None).await, 401, "{path}: no token");
        let oversize = client
            .send_request(post(path, MAX_REQUEST_BODY + 1, None))
            .await
            .expect("answered");
        assert_eq!(oversize.status, 413, "{path}: the body cap comes first");
        let amf = token("AMF", service);
        assert_eq!(
            send(&client, path, Some(&amf)).await,
            403,
            "{path}: aud AMF"
        );
        let wrong_scope = token("SENF", other);
        assert_eq!(
            send(&client, path, Some(&wrong_scope)).await,
            403,
            "{path}: scope {other}"
        );
        let right = token("SENF", service);
        assert_eq!(
            send(&client, path, Some(&right)).await,
            404,
            "{path}: through the gate"
        );
    }
    server.stop().await.unwrap();
}

/// Every path answers 404 with a problem body while no service is served.
#[tokio::test]
async fn the_skeleton_serves_no_resource_yet() {
    let resp = senf_sbi_request_handler(SbiRequest::get("/nsenf-sensing/v1/subscriptions")).await;
    assert_eq!(resp.status, 404);
}
