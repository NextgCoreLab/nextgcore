//! Each relayed request has the `Via` of this SCP, whatever the consumer sends (TS 29.500
//! Table 5.2.2.2-1, §6.10.10.3).

use std::sync::{Arc, Mutex};

use nextgcore_sbi::client::SbiClient;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::security::{set_sbi_profile_override, SbiProfile};
use nextgcore_sbi::server::SbiServer;
use nextgcore_sbi::test_support::sbi_server_on_free_port;

use crate::proxy::{ScpProxy, ScpProxyConfig};

const OWN: &str = "2.0 SCP-scp.5gc.local";

/// The `Via` of each request at the producer.
type Seen = Arc<Mutex<Vec<Option<String>>>>;

/// A producer. It sends a request for `/old` on to `/new`.
async fn producer() -> (SbiServer, String, Seen) {
    set_sbi_profile_override(SbiProfile::Dev);
    let seen = Seen::default();
    let sink = seen.clone();
    let own = Arc::new(Mutex::new(String::new()));
    let root = own.clone();
    let (server, addr) = sbi_server_on_free_port(move |request: SbiRequest| {
        let via = request.http.get_header("via").cloned();
        sink.lock().unwrap().push(via);
        let answer = match request.header.uri.as_str() {
            "/nudm-sdm/v2/old" => SbiResponse::with_status(307).with_header(
                "Location",
                format!("{}/nudm-sdm/v2/new", own.lock().unwrap()),
            ),
            _ => SbiResponse::with_status(204),
        };
        async move { answer }
    })
    .await;
    let api_root = format!("http://{addr}");
    *root.lock().unwrap() = api_root.clone();
    (server, api_root, seen)
}

fn proxy() -> Arc<ScpProxy> {
    Arc::new(ScpProxy::new(ScpProxyConfig {
        sbi_profile: SbiProfile::Dev,
        ..ScpProxyConfig::default()
    }))
}

fn request(path: &str, target: &str, headers: &[(&str, &str)]) -> SbiRequest {
    let mut request = SbiRequest::get(path);
    request.http.set_target_apiroot(target);
    for (name, value) in headers {
        // As they are: in this case, and more than one of a name.
        request
            .http
            .headers
            .insert(name.to_string(), value.to_string());
    }
    request
}

/// What a consumer can put into `Via`, and the fields that name it as one of the hop.
const CONSUMER_HEADERS: &[&[(&str, &str)]] = &[
    &[],
    &[("Via", "")],
    &[("via", "   ")],
    &[("Via", "2.0 SCP-other.5gc.local")],
    &[("VIA", ",;(")],
    &[("via", "\u{e9}\u{fffd}")],
    &[("via", "2.0 a"), ("Via", "2.0 b"), ("VIA", "")],
    &[("Connection", "Via"), ("Via", "2.0 a")],
    &[("connection", "close, via, x"), ("x", "1")],
    &[
        ("Proxy-Connection", "via"),
        ("TE", "via"),
        ("Trailer", "Via"),
    ],
];

/// In the process of the SCP, where also a header can come that HTTP/2 does not carry.
#[tokio::test]
async fn the_scp_is_in_via_whatever_the_consumer_sends() {
    let (server, root, seen) = producer().await;
    let proxy = proxy();
    for headers in CONSUMER_HEADERS {
        let answer = proxy
            .handle(request("/nudm-sdm/v2/x", &root, headers))
            .await;
        assert_eq!(answer.status, 204, "{headers:?}");
        let via = seen.lock().unwrap().pop().flatten();
        let via = via.unwrap_or_default();
        assert!(via.ends_with(OWN), "{headers:?}: {via:?}");
    }
    server.stop().await.expect("stop");
}

/// The same over HTTP/2 connections.
#[tokio::test]
async fn the_scp_is_in_via_over_http2() {
    let (server, root, seen) = producer().await;
    let proxy = proxy();
    let (scp, addr) = sbi_server_on_free_port(move |request| {
        let proxy = proxy.clone();
        async move { proxy.handle(request).await }
    })
    .await;
    let client = SbiClient::with_host_port("127.0.0.1", addr.port());
    for headers in CONSUMER_HEADERS {
        let of_the_connection = |name: &str| {
            ["connection", "proxy-connection", "te", "trailer"]
                .contains(&name.to_ascii_lowercase().as_str())
        };
        // A connection field makes an HTTP/2 request malformed (RFC 9113 §8.2.2).
        if headers.iter().any(|(name, _)| of_the_connection(name)) {
            continue;
        }
        let answer = client
            .send_request(request("/nudm-sdm/v2/x", &root, headers))
            .await
            .expect("an answer");
        assert_eq!(answer.status, 204, "{headers:?}");
        let via = seen.lock().unwrap().pop().flatten();
        let via = via.unwrap_or_default();
        assert!(via.ends_with(OWN), "{headers:?}: {via:?}");
    }
    scp.stop().await.expect("stop");
    server.stop().await.expect("stop");
}

/// A request that a producer redirects has it at the new place too, if this SCP follows.
#[tokio::test]
async fn a_redirected_request_keeps_via() {
    let (server, root, seen) = producer().await;
    let answer = proxy()
        .handle(request("/nudm-sdm/v2/old", &root, &[("Via", "")]))
        .await;
    assert!([204, 307].contains(&answer.status), "{}", answer.status);
    let seen = seen.lock().unwrap().clone();
    assert!(!seen.is_empty());
    for via in &seen {
        assert!(via.as_deref().is_some_and(|v| v.ends_with(OWN)), "{seen:?}");
    }
    server.stop().await.expect("stop");
}
