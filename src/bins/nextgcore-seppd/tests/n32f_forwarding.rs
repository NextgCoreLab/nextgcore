//! What reaches the other side of N32-f of an SBI request and its answer,
//! over real HTTP/2 connections (TS 29.573 §5.3.3.1, TS 29.500 §6.1.4.3.4).
//!
//! The test process is the home SEPP under the `dev` SBI profile, without TLS.
//! Who a peer is, and what is refused, is in `n32_peer_identity.rs`.

use std::sync::{Arc, Mutex};

use nextgcore_sbi::client::{SbiClient, SbiClientConfig};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::security::{set_sbi_profile_override, SbiProfile};
use nextgcore_sbi::server::{send_error, SbiServer, SbiServerConfig};
use nextgcore_sbi::test_support::{free_port, sbi_server_on_free_port};

use nextgcore_seppd::context::{sepp_self, PlmnId, SecurityCapability};
use nextgcore_seppd::handshake_sm::HandshakeState;
use nextgcore_seppd::n32_server::{forward_via_n32f, start_sbi_server};

const HOME: &str = "sepp.home.example";
const PEER: &str = "sepp.peer.example";
/// The apiRoot of an NF in the PLMN of [`PEER`].
const REMOTE_NF: &str = "https://udm.5gc.mnc001.mcc001.3gppnetwork.org";

/// The SEPP context is process-wide.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// This SEPP: 999-70, with an established context in TLS mode with [`PEER`]
/// (001-01) at `peer_api_root`.
fn reset_home(peer_api_root: &str) {
    set_sbi_profile_override(SbiProfile::Dev);
    let ctx = sepp_self();
    let mut c = ctx.write().unwrap();
    c.init(16, 16);
    c.node_remove_all();
    c.set_sender(HOME);
    c.set_serving_plmn_ids(vec![PlmnId::new(999, 70, 2)]);
    let mut node = c.node_add(PEER).unwrap();
    node.plmn_ids = vec![PlmnId::new(1, 1, 2)];
    node.handshake_state = HandshakeState::Established;
    node.negotiated_security_scheme = SecurityCapability::Tls;
    node.target_apiroot_supported = true;
    node.peer_api_root = Some(peer_api_root.to_string());
    assert!(c.node_update(&node));
}

/// The requests a server got, in order.
type Seen = Arc<Mutex<Vec<SbiRequest>>>;

/// A server that keeps every request and answers it with `answer`.
async fn recorder(answer: fn(&SbiRequest) -> SbiResponse) -> (SbiServer, String, Seen) {
    let seen = Seen::default();
    let keep = seen.clone();
    let (server, addr) = sbi_server_on_free_port(move |req: SbiRequest| {
        let response = answer(&req);
        keep.lock().unwrap().push(req);
        async move { response }
    })
    .await;
    (server, format!("http://{addr}"), seen)
}

/// The consumer-facing SBI server and a client of it, as an NF of this PLMN.
async fn consumer() -> (SbiServer, SbiClient) {
    for _ in 0..5 {
        let at = std::net::SocketAddr::from(([127, 0, 0, 1], free_port()));
        if let Ok(server) = start_sbi_server(SbiServerConfig::new(at)).await {
            let nf = SbiClient::new(SbiClientConfig::new("127.0.0.1", at.port()));
            return (server, nf);
        }
    }
    panic!("the consumer SBI server did not start");
}

/// In TLS mode the peer SEPP gets the request itself: method, path, query,
/// headers and body, with the target NF in `3gpp-Sbi-Target-apiRoot`. What is of
/// the hop from the NF to this SEPP stays here.
#[tokio::test(flavor = "multi_thread")]
async fn the_peer_sepp_gets_the_request_itself() {
    let _one = ONE_AT_A_TIME.lock().await;
    let (_peer, root, seen) = recorder(|_| {
        SbiResponse::with_status(200).with_body("{\"a\":1}".to_string(), "application/json")
    })
    .await;
    reset_home(&root);
    let (_sbi, nf) = consumer().await;

    let body = "{\"servingNetworkName\":\"5G:mnc070.mcc999.3gppnetwork.org\", \"x\": \"\u{e9}\"}";
    let mut request = SbiRequest::post("/nausf-auth/v1/ue-authentications");
    request.http.set_content(body);
    for (name, value) in [
        ("Content-Type", "application/json"),
        ("3gpp-Sbi-Target-apiRoot", REMOTE_NF),
        ("Authorization", "Bearer a.b.c"),
        ("3gpp-Sbi-Message-Priority", "5"),
        ("Via", "2.0 SCP-scp.home.example"),
        ("Proxy-Authorization", "Basic x"),
        ("X-Forwarded-Client-Cert", "Hash=1"),
        ("3gpp-sbi-sender-sepp", "sepp.other.example"),
    ] {
        request.http.set_header(name, value);
    }
    let answer = nf.send_request(request.clone()).await.unwrap();
    assert_eq!(answer.status, 200);
    assert_eq!(answer.http.content.as_deref(), Some("{\"a\":1}"));

    // A peer without `3gpp-Sbi-Target-apiRoot` gets the target in the URI.
    {
        let ctx = sepp_self();
        let c = ctx.read().unwrap();
        let mut node = c.node_find_by_receiver(PEER).unwrap();
        node.target_apiroot_supported = false;
        c.node_update(&node);
    }
    nf.send_request(request).await.unwrap();

    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    for got in seen.iter() {
        assert_eq!(got.header.method, "POST");
        assert_eq!(got.header.uri, "/nausf-auth/v1/ue-authentications");
        assert_eq!(got.http.content.as_deref(), Some(body));
        let header = |name| got.http.get_header(name).map(String::as_str);
        for (name, value) in [
            ("content-type", "application/json"),
            ("authorization", "Bearer a.b.c"),
            ("3gpp-sbi-message-priority", "5"),
            ("3gpp-sbi-originating-network-id", "999-70"),
            (
                "via",
                "2.0 SCP-scp.home.example, 2.0 SEPP-sepp.home.example",
            ),
        ] {
            assert_eq!(header(name), Some(value), "{name}");
        }
        assert_eq!(header("proxy-authorization"), None);
        assert_eq!(header("x-forwarded-client-cert"), None);
        assert_eq!(header("3gpp-sbi-sender-sepp"), None);
    }
    let target = |n: usize| {
        let got: &SbiRequest = &seen[n];
        let header = got.http.get_header("3gpp-Sbi-Target-apiRoot").cloned();
        (header, got.header.authority.clone().unwrap())
    };
    let (header, authority) = target(0);
    assert_eq!(header.as_deref(), Some(REMOTE_NF));
    assert_eq!(format!("http://{authority}"), root);
    assert_eq!(
        target(1),
        (
            None,
            REMOTE_NF.strip_prefix("https://").unwrap().to_string()
        )
    );
}

/// A peer SEPP of the version before this one serves only its own JSON form and
/// has no such resource: the NF gets its error.
#[tokio::test(flavor = "multi_thread")]
async fn an_older_peer_sepp_is_an_error_for_the_consumer() {
    let _one = ONE_AT_A_TIME.lock().await;
    let (_peer, root, seen) = recorder(|req| {
        assert_ne!(req.header.uri, "/n32f-forward/v1/n32f-process");
        send_error(
            404,
            "Not Found",
            "No such N32 resource",
            Some("RESOURCE_NOT_FOUND"),
        )
    })
    .await;
    reset_home(&root);
    let (_sbi, nf) = consumer().await;
    let mut request = SbiRequest::post("/nudm-uecm/v1/x/registrations");
    request.http.set_content("{}");
    request
        .http
        .set_header("3gpp-Sbi-Target-apiRoot", REMOTE_NF);
    let answer = nf.send_request(request).await.unwrap();
    assert_eq!(answer.status, 404);
    let body = answer.http.content.unwrap();
    assert!(body.contains("RESOURCE_NOT_FOUND"), "{body}");
    assert_eq!(seen.lock().unwrap().len(), 1);
}

/// The error of a request that does not reach the peer SEPP goes into the log and
/// to the consumer NF. It names neither the path nor the query, also when the
/// request URI is absolute.
#[tokio::test(flavor = "multi_thread")]
async fn an_error_of_the_peer_hop_does_not_name_the_request() {
    const PATH: &str = "/namf-callback/v1/imsi-001010000000001/dereg-notify/t0ken";
    let _one = ONE_AT_A_TIME.lock().await;
    let (_sbi, nf) = consumer().await;
    let (_peer, live, seen) = recorder(|_| SbiResponse::with_status(204)).await;
    for by_header in [true, false] {
        let peer_at = |root: &str| {
            reset_home(root);
            let ctx = sepp_self();
            let c = ctx.read().unwrap();
            let mut node = c.node_find_by_receiver(PEER).unwrap();
            node.target_apiroot_supported = by_header;
            c.node_update(&node);
            node.id
        };
        // Nothing listens there.
        let node_id = peer_at(&format!("http://127.0.0.1:{}", free_port()));
        let quiet = |text: &str| {
            for part in ["imsi", "00101", "dereg-notify", "t0ken", "supi"] {
                assert!(!text.contains(part), "{part} in {text}");
            }
        };
        let url = format!("{PATH}?supi=imsi-001010000000001");
        let mut request = SbiRequest::get(url.as_str());
        request
            .http
            .set_header("3gpp-Sbi-Target-apiRoot", REMOTE_NF);
        let answer = nf.send_request(request).await.unwrap();
        assert_eq!(answer.status, 502);
        quiet(&answer.http.content.unwrap());

        let headers = [("3gpp-Sbi-Target-apiRoot".to_string(), REMOTE_NF.to_string())];
        let error = forward_via_n32f(node_id, "GET", &url, &headers, None, None)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("onnect"), "{error}");
        quiet(&error);

        // A peer that answers, and a URI that is not valid.
        let node_id = peer_at(&live);
        let url = format!("{url} {{");
        let error = forward_via_n32f(node_id, "GET", &url, &headers, None, None)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("Invalid URI"), "{error}");
        quiet(&error);
    }
    assert!(seen.lock().unwrap().is_empty());
}

/// The query of a request leaves as the NF encoded it: order, repeated names,
/// a name without a value and reserved characters.
#[tokio::test(flavor = "multi_thread")]
async fn a_forwarded_request_keeps_its_query() {
    let _one = ONE_AT_A_TIME.lock().await;
    let (_peer, root, seen) = recorder(|_| SbiResponse::with_status(204)).await;
    reset_home(&root);
    let (_sbi, nf) = consumer().await;

    let url = "/nnrf-disc/v1/nf-instances?target-nf-type=AMF&snssais=%5B%7B%22sst%22%3A1%7D%5D\
               &dnn=b%20c&dnn=a&flag";
    let mut request = SbiRequest::get(url);
    request
        .http
        .set_header("3gpp-Sbi-Target-apiRoot", REMOTE_NF);
    nf.send_request(request).await.expect("SBI request");

    let seen = seen.lock().unwrap();
    let (path, query) = url.split_once('?').unwrap();
    assert_eq!(seen[0].header.uri, path);
    assert_eq!(seen[0].header.query.as_deref(), Some(query));
}

/// The consumer NF gets the answer that the peer SEPP sent, headers included,
/// with this SEPP in `Via`. A redirect is its own to follow.
#[tokio::test(flavor = "multi_thread")]
async fn the_consumer_gets_the_headers_of_the_answer() {
    let _one = ONE_AT_A_TIME.lock().await;
    let (_peer, root, seen) = recorder(|req| {
        let mut answer = match req.header.uri.as_str() {
            "/moved" => SbiResponse::with_status(307),
            "/gone" => SbiResponse::with_status(204),
            _ => SbiResponse::with_status(403)
                .with_body("{\"status\":403}", "application/problem+json"),
        };
        let to = req.http.get_header("x-to").unwrap();
        answer.http.set_header("Location", to);
        answer.http.set_header("Via", "2.0 SEPP-sepp.peer.example");
        answer.http.set_header("X-Forwarded-Client-Cert", "Hash=1");
        answer
    })
    .await;
    reset_home(&root);
    let (_sbi, nf) = consumer().await;
    let nf = nf.without_redirects();
    // On the peer SEPP itself: a client that follows redirects would go there.
    let elsewhere = format!("{root}/elsewhere");
    for (path, status, content_type) in [
        ("/moved", 307, None),
        ("/gone", 204, None),
        ("/refused", 403, Some("application/problem+json")),
    ] {
        let mut request = SbiRequest::get(path);
        request
            .http
            .set_header("3gpp-Sbi-Target-apiRoot", REMOTE_NF);
        request.http.set_header("X-To", &elsewhere);
        let answer = nf.send_request(request).await.unwrap();
        assert_eq!(answer.status, status);
        let header = |name| answer.http.get_header(name).map(String::as_str);
        assert_eq!(header("content-type"), content_type, "{path}");
        assert_eq!(header("x-forwarded-client-cert"), None, "{path}");
        assert_eq!(header("location"), Some(elsewhere.as_str()), "{path}");
        assert_eq!(
            header("via"),
            Some("2.0 SEPP-sepp.peer.example, 2.0 SEPP-sepp.home.example")
        );
    }
    assert_eq!(seen.lock().unwrap().len(), 3, "no redirect was followed");
}
