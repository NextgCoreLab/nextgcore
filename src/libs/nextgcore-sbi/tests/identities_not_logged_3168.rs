//! #3168: no log line of the SBI library shows the identity of a subscriber. The
//! client and the server name the request of a warning or an error by its path,
//! and a path such as `/nudm-sdm/v2/{supi}/am-data` has the SUPI in it.
//!
//! An integration test, so it runs in its own process and can install the one
//! global `log` logger.

use std::sync::Arc;
use std::time::Duration;

use nextgcore_core::test_log;
use nextgcore_sbi::client::{SbiClient, SbiClientConfig};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::oauth::OAuth2Client;
use nextgcore_sbi::security::{set_sbi_profile_override, SbiProfile};
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use nextgcore_sbi::types::NfType;

/// The digits of the identity: in no log line of the library, encoded or not.
const DIGITS: &str = "001010000003168";

/// Every record of the library so far.
fn library_lines() -> Vec<String> {
    test_log::captured("nextgcore_sbi::")
}

/// The one-line proof for one site: a line with `reason` names the resource,
/// hides the identity, and has `level`.
fn assert_hidden(level: &str, reason: &str, resource: &str) {
    let lines = library_lines();
    let found: Vec<&String> = lines.iter().filter(|l| l.contains(reason)).collect();
    assert!(!found.is_empty(), "no line with '{reason}': {lines:#?}");
    for line in found {
        assert!(line.starts_with(level), "{line}");
        assert!(
            line.contains(&format!("/<redacted>/{resource}")),
            "the resource stays readable: {line}"
        );
    }
}

fn client_with_token(nrf: std::net::SocketAddr, producer: std::net::SocketAddr) -> SbiClient {
    let oauth2 = Arc::new(OAuth2Client::new(
        format!("http://{nrf}"),
        "6b1d7e3c-0000-4000-8000-000000003168",
        NfType::Amf,
    ));
    SbiClient::new(
        SbiClientConfig::new(producer.ip().to_string(), producer.port())
            .with_connect_timeout(Duration::from_secs(5))
            .with_request_timeout(Duration::from_secs(5)),
    )
    .with_oauth2(oauth2, NfType::Udm)
}

/// POST `body` over HTTP/2; the answer is awaited and dropped.
async fn post(addr: std::net::SocketAddr, path: &str, kind: &str, body: &str) {
    let request = SbiRequest::post(path).with_body(body, kind);
    let sent = SbiClient::with_host_port("127.0.0.1", addr.port())
        .send_request(request)
        .await;
    assert!(sent.is_ok(), "{path}: {sent:?}");
}

/// POST the first half of a body and take the request back (RST_STREAM).
async fn post_half(addr: std::net::SocketAddr, path: &str) {
    let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let (client, conn) = h2::client::handshake(tcp).await.expect("h2 handshake");
    let driver = tokio::spawn(conn);
    let mut client = client.ready().await.expect("ready");
    let request = hyper::Request::post(format!("http://{addr}{path}"))
        .header("content-type", "application/json")
        .header("content-length", "40")
        .body(())
        .expect("request");
    let (answer, mut body) = client.send_request(request, false).expect("send");
    body.send_data(bytes::Bytes::from_static(b"{"), false)
        .expect("data");
    tokio::time::sleep(Duration::from_millis(200)).await;
    body.send_reset(h2::Reason::CANCEL);
    let _ = tokio::time::timeout(Duration::from_secs(2), answer).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    driver.abort();
}

#[tokio::test]
async fn the_library_logs_no_identity_3168() {
    assert!(test_log::init(), "the only logger");
    // Loopback cleartext peers: the dev profile.
    set_sbi_profile_override(SbiProfile::Dev);

    // An NRF that gives tokens and a producer that refuses each of them.
    let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let config = SbiServerConfig::new(addr).with_max_request_body_size(4096);
    let server = SbiServer::on_listener(config, listener);
    server
        .start(|request: SbiRequest| async move {
            if request.header.uri.starts_with("/oauth2/token") {
                return SbiResponse::with_status(200).with_body(
                    r#"{"access_token":"t","token_type":"Bearer","expires_in":3600}"#,
                    "application/json",
                );
            }
            SbiResponse::with_status(401)
                .with_header("www-authenticate", "Bearer error=\"invalid_token\"")
        })
        .await
        .expect("server starts");

    // The client: the token refused, and refused again within the back-off.
    let client = client_with_token(addr, addr);
    let am_data = format!("/nudm-sdm/v2/imsi-{DIGITS}/am-data");
    for _ in 0..2 {
        let answer = client.send_request(SbiRequest::get(&am_data)).await;
        assert_eq!(answer.expect("answered").status, 401);
    }
    assert_hidden("WARN", "refused our access token", "am-data");
    assert_hidden("DEBUG", "again within the refusal backoff", "am-data");

    // The client: no token at all. The identity has no prefix here.
    let refused = nextgcore_sbi::test_support::refused_addr();
    let sent = client_with_token(refused, addr)
        .send_request(SbiRequest::get(format!(
            "/nudm-uecm/v1/{DIGITS}/registrations"
        )))
        .await;
    assert!(sent.is_err(), "no token, no request");
    assert_hidden("ERROR", "OAuth2 token acquisition failed", "registrations");

    // The server: a body that is too large, too deep, cut off, or no multipart.
    let ue = format!("/nudm-ee/v1/msisdn%2D{DIGITS}");
    let json = "application/json";
    post(addr, &format!("{ue}/large"), json, &"x".repeat(5000)).await;
    assert_hidden("WARN", "reason=MAX_JSON_SIZE_EXCEEDED", "large");
    let deep = "[".repeat(200) + &"]".repeat(200);
    post(addr, &format!("{ue}/deep"), json, &deep).await;
    assert_hidden("WARN", "nests too deeply", "deep");
    post_half(addr, &format!("{ue}/half")).await;
    assert_hidden("WARN", "reason=BODY_READ_ERROR", "half");
    let multipart = "multipart/related";
    post(addr, &format!("{ue}/parts"), multipart, "none").await;
    assert_hidden("WARN", "Failed to decode multipart", "parts");
    // A path with an empty segment, and a request without a token.
    post(addr, &format!("{ue}/empty//x"), json, "{}").await;
    assert_hidden("DEBUG", "refused 400: malformed path", "empty//x");
    let (listener, strict_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let mut config = SbiServerConfig::new(strict_addr);
    config.require_oauth2 = true;
    config.oauth2_jwks = Some(serde_json::json!({ "keys": [] }));
    let strict = SbiServer::on_listener(config, listener);
    strict
        .start(|_: SbiRequest| async { SbiResponse::no_content() })
        .await
        .expect("server starts");
    post(strict_addr, &format!("{ue}/no-token"), json, "{}").await;
    assert_hidden("DEBUG", "refused 401 no_token", "no-token");
    strict.stop().await.expect("stop");

    server.stop().await.expect("stop");
    let leaked: Vec<String> = library_lines()
        .into_iter()
        .filter(|l| l.contains(DIGITS))
        .collect();
    assert!(leaked.is_empty(), "an identity was logged:\n{leaked:#?}");
}
