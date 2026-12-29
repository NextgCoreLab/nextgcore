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
use nextgcore_sbi::test_support::{free_port, refused_port, sbi_server_on_free_port_with};

use nextgcore_seppd::context::{sepp_self, N32fSecurityInfo, PlmnId, SecurityCapability};
use nextgcore_seppd::handshake_sm::HandshakeState;
use nextgcore_seppd::n32_server::{forward_via_n32f, start_n32_listener, start_sbi_server};
use nextgcore_seppd::n32c_handler::{derive_n32f_key_material, N32fRole};
use nextgcore_seppd::peer_link;
use nextgcore_seppd::prins::{self, PrinsContext};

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
    c.topology = None;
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

/// A `multipart/related` body with an N2 part that is not UTF-8, in a form that
/// no encoder here writes: preamble, other part headers, the JSON part last.
const MULTIPART: &str = "multipart/related; boundary=\"b 1\"; type=\"application/json\"";
const PARTS: &[u8] = b"preamble\r\n--b 1\r\nContent-Id: n2\r\nX-Other: 1\r\n\
    Content-Type: application/vnd.3gpp.ngap\r\n\r\n\x00\xff\xfe\r\n\x80\r\n--b 1\r\n\
    Content-Type: application/json\r\n\r\n{\"n2\":{\"contentId\":\"n2\"}}\r\n--b 1--\r\nend";

/// A server that keeps every request, with the bytes of its body, and answers it
/// with `answer`.
async fn recorder(answer: fn(&SbiRequest) -> SbiResponse) -> (SbiServer, String, Seen) {
    let seen = Seen::default();
    let keep = seen.clone();
    let raw = |addr| SbiServerConfig {
        raw_body: true,
        ..SbiServerConfig::new(addr)
    };
    let (server, addr) = sbi_server_on_free_port_with(raw, move |req: SbiRequest| {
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
            let mut config = SbiClientConfig::new("127.0.0.1", at.port());
            config.raw_body = true;
            return (server, SbiClient::new(config));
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
        let node_id = peer_at(&format!("http://127.0.0.1:{}", refused_port()));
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

/// Every body crosses byte for byte, in both directions: a multipart body as it
/// was written, one that is not UTF-8, and JSON with its spaces.
#[tokio::test(flavor = "multi_thread")]
async fn a_body_crosses_byte_for_byte() {
    let _one = ONE_AT_A_TIME.lock().await;
    let (_peer, root, seen) = recorder(|req| {
        let mut answer = SbiResponse::with_status(200);
        answer.http.binary_content = req.http.binary_content.clone();
        let content_type = req.http.get_header("content-type").unwrap();
        answer.http.set_header("Content-Type", content_type);
        answer
    })
    .await;
    reset_home(&root);
    let (_sbi, nf) = consumer().await;
    for (content_type, body) in [
        (MULTIPART, PARTS),
        ("application/octet-stream", &[0u8, 0xff, 0x80, b'\n'][..]),
        // Not what it says it is, which is for the NF to find.
        ("multipart/related", b"\xffno boundary"),
        ("application/json", b"{ \"b\" : 1.0,\n\"a\":[ ] }"),
    ] {
        let mut request = SbiRequest::post("/nsmf-pdusession/v1/pdu-sessions");
        request.http.binary_content = Some(body.to_vec().into());
        request.http.set_header("Content-Type", content_type);
        request
            .http
            .set_header("3gpp-Sbi-Target-apiRoot", REMOTE_NF);
        let answer = nf.send_request(request).await.unwrap();
        let sent = seen.lock().unwrap().pop().unwrap();
        for http in [&sent.http, &answer.http] {
            assert_eq!(http.binary_content.as_deref(), Some(body), "{content_type}");
            let got = http.get_header("content-type").map(String::as_str);
            assert_eq!(got, Some(content_type));
        }
    }
}

/// Hide `core.example` and `networks` from the peer SEPP.
fn hide(networks: &[&str]) -> Arc<nextgcore_seppd::topology::Hiding> {
    let networks: Vec<String> = networks.iter().map(|n| n.to_string()).collect();
    let hiding = nextgcore_seppd::topology::Hiding::new(
        &["core.example".to_string()],
        &networks,
        &[7; 32],
        "5gc.mnc070.mcc999.3gppnetwork.org",
        Some(HOME),
    );
    let hiding = Arc::new(hiding.unwrap());
    sepp_self().write().unwrap().topology = Some(hiding.clone());
    hiding
}

/// #2954: with topology hiding the peer SEPP gets no internal name or address of this
/// PLMN, and the consumer NF its own names back. What is of the other PLMN stays.
#[tokio::test(flavor = "multi_thread")]
async fn the_peer_sepp_gets_no_internal_name_2954() {
    let _one = ONE_AT_A_TIME.lock().await;
    let (_peer, root, seen) = recorder(|req| {
        let mut answer = SbiResponse::with_status(201);
        answer.http.binary_content = req.http.binary_content.clone();
        answer.http.set_header("Content-Type", "application/json");
        answer
            .http
            .set_header("Location", format!("{REMOTE_NF}/nudm-sdm/v2/x/1"));
        answer
    })
    .await;
    reset_home(&root);
    hide(&["10.0.0.0/8"]);
    let (_sbi, nf) = consumer().await;

    let body = format!(
        r#"{{"callbackReference":"https://amf1.core.example:7777/cb","other":"http://10.1.2.3/x","theirs":"{REMOTE_NF}/y"}}"#
    );
    let mut request = SbiRequest::post(
        "/nudm-sdm/v2/x/sdm-subscriptions?fqdn=amf1.core.example&u=http%3A%2F%2F10.1.2.3%2F",
    );
    request.http.binary_content = Some(body.clone().into_bytes().into());
    for (name, value) in [
        ("Content-Type", "application/json"),
        ("3gpp-Sbi-Target-apiRoot", REMOTE_NF),
        ("Via", "2.0 SCP-scp1.core.example"),
        ("User-Agent", "AMF-1234 amf1.core.example"),
        (
            "3gpp-Sbi-Binding",
            "bl=nf-instance; uriprefix=https://amf1.core.example/p",
        ),
    ] {
        request.http.set_header(name, value);
    }
    let answer = nf.send_request(request).await.unwrap();
    assert_eq!(answer.status, 201);
    assert_eq!(answer.http.binary_content.as_deref(), Some(body.as_bytes()));
    let location = answer.http.get_header("location").unwrap();
    assert_eq!(location, &format!("{REMOTE_NF}/nudm-sdm/v2/x/1"));

    let sent = seen.lock().unwrap().pop().expect("the peer SEPP got it");
    let text = String::from_utf8(sent.http.binary_content.clone().unwrap().to_vec()).unwrap();
    let query = sent.header.query.clone().unwrap();
    let all = format!("{:?} {query} {text}", sent.http.headers);
    for internal in ["core.example", "10.1.2.3", "SCP-", "1234"] {
        assert!(!all.contains(internal), "{internal} in {all}");
    }
    assert!(text.contains(&format!("{REMOTE_NF}/y")), "{text}");
    assert!(text.contains(":7777/cb"), "{text}");
    let header = |name| sent.http.get_header(name).map(String::as_str);
    assert_eq!(header("via"), Some("2.0 SEPP-sepp.home.example"));
    assert_eq!(header("3gpp-sbi-target-apiroot"), Some(REMOTE_NF));

    // A body that cannot be searched is not sent.
    let mut request = SbiRequest::post("/nudm-sdm/v2/x/sdm-subscriptions");
    request.http.binary_content = Some(vec![0x1f, 0x8b].into());
    request.http.set_header("Content-Encoding", "gzip");
    request
        .http
        .set_header("3gpp-Sbi-Target-apiRoot", REMOTE_NF);
    assert_eq!(nf.send_request(request).await.unwrap().status, 415);
    assert!(seen.lock().unwrap().is_empty(), "not sent");
}

/// A context in PRINS mode with the peer SEPP.
fn use_prins() {
    let ctx = sepp_self();
    let c = ctx.read().unwrap();
    let mut node = c.node_find_by_receiver(PEER).unwrap();
    node.negotiated_security_scheme = SecurityCapability::Prins;
    node.n32f_security = Some(N32fSecurityInfo {
        seq: Default::default(),
        local_context_id: "0a".to_string(),
        peer_context_id: "0b".to_string(),
        key_material: derive_n32f_key_material(&[1; 64], "0a0b"),
        role: N32fRole::Initiator,
        kid: "0a0b".to_string(),
        jwe_cipher_suite: "A256GCM".to_string(),
        jws_cipher_suite: "ES256".to_string(),
        verifying_keys: Default::default(),
        modifiable: Default::default(),
    });
    c.node_update(&node);
}

/// #2954: the peer SEPP is asked for an encoded answer only without topology hiding. With
/// it an answer that is encoded all the same gets to the consumer NF byte for byte.
#[tokio::test(flavor = "multi_thread")]
async fn topology_hiding_asks_for_no_encoded_answer_2954() {
    const ENCODED: &[u8] = b"\x1f\x8b\x08\x00\xff";
    let _one = ONE_AT_A_TIME.lock().await;
    let (_peer, root, seen) = recorder(|_| {
        let mut answer = SbiResponse::with_status(200);
        answer.http.binary_content = Some(ENCODED.to_vec().into());
        answer.http.set_header("Content-Type", "application/json");
        answer.http.set_header("Content-Encoding", "gzip");
        answer
    })
    .await;
    reset_home(&root);
    let (_sbi, nf) = consumer().await;
    for (hidden, asked) in [(false, Some("gzip")), (true, None)] {
        if hidden {
            hide(&[]);
        }
        let mut request = SbiRequest::get("/nudm-sdm/v2/shared-data");
        request.http.set_header("Accept-Encoding", "gzip");
        request
            .http
            .set_header("3gpp-Sbi-Target-apiRoot", REMOTE_NF);
        let answer = nf.send_request(request).await.unwrap();
        assert_eq!(answer.status, 200);
        assert_eq!(answer.http.binary_content.as_deref(), Some(ENCODED));
        let coding = answer.http.get_header("content-encoding");
        assert_eq!(coding.map(String::as_str), Some("gzip"));
        let sent = seen.lock().unwrap().pop().expect("the peer SEPP got it");
        let got = sent.http.get_header("accept-encoding").map(String::as_str);
        assert_eq!(got, asked, "hidden: {hidden}");
    }
}

/// The other end of the context of [`use_prins`].
fn peer_prins() -> PrinsContext {
    let keys = derive_n32f_key_material(&[1; 64], "0a0b");
    let mut peer = PrinsContext::new("0b", "0a", keys, N32fRole::Responder, "0a0b", PEER);
    peer.local_plmn_ids = vec![PlmnId::new(1, 1, 2)];
    peer
}

fn prins_message(http: &nextgcore_sbi::message::SbiHttpMessage) -> prins::N32fReformattedMessage {
    let body = http.binary_content.as_deref();
    let body = body.or(http.content.as_deref().map(str::as_bytes));
    serde_json::from_slice(body.expect("a body")).expect("a PRINS message")
}

/// #2954: topology hiding in PRINS mode, both ways: what the peer SEPP decrypts has no
/// internal name, the consumer NF gets its names back, and a request of the peer to such
/// a name reaches the NF, whose answer hides it again.
#[tokio::test(flavor = "multi_thread")]
async fn a_prins_peer_gets_no_internal_name_and_reaches_the_nf_2954() {
    let _one = ONE_AT_A_TIME.lock().await;
    // The peer answers with the body that it got.
    let (_peer, root, seen) = recorder(|req| {
        let peer = peer_prins();
        let got = prins::unprotect_message(&peer, &prins_message(&req.http)).unwrap();
        let headers = [("content-type".to_string(), "application/json".to_string())];
        let answer = prins::protect_response_message(
            &peer,
            &got.message_id,
            201,
            &headers,
            got.body.as_deref(),
        );
        SbiResponse::with_status(200)
            .with_json_body(&answer.unwrap())
            .unwrap()
    })
    .await;
    // The NF of this PLMN, at a hidden address, answers with what it got.
    let (_nf, nf_root, at_nf) = recorder(|req| {
        let mut answer = SbiResponse::with_status(200);
        answer.http.binary_content = req.http.binary_content.clone();
        answer.http.set_header("Content-Type", "application/json");
        answer
            .http
            .set_header("Location", "https://amf1.core.example/namf-callback/v1/7");
        answer
    })
    .await;
    reset_home(&root);
    use_prins();
    let hiding = hide(&["127.0.0.0/8"]);
    let (_sbi, nf) = consumer().await;

    // Out.
    let body = format!(r#"{{"callbackReference":"{nf_root}/cb","n":"amf1.core.example"}}"#);
    let mut request = SbiRequest::post("/nudm-sdm/v2/x/sdm-subscriptions?f=amf1.core.example");
    request.http.binary_content = Some(body.clone().into_bytes().into());
    for (name, value) in [
        ("Content-Type", "application/json"),
        ("3gpp-Sbi-Target-apiRoot", REMOTE_NF),
        ("User-Agent", "AMF-1234 amf1.core.example"),
    ] {
        request.http.set_header(name, value);
    }
    let answer = nf.send_request(request).await.unwrap();
    assert_eq!(answer.status, 201, "{:?}", answer.http.content);
    assert_eq!(answer.http.binary_content.as_deref(), Some(body.as_bytes()));
    let sent = seen.lock().unwrap().pop().expect("the peer SEPP got it");
    let got = prins::unprotect_message(&peer_prins(), &prins_message(&sent.http)).unwrap();
    let text = String::from_utf8(got.body.unwrap()).unwrap();
    let all = format!("{} {:?} {text}", got.url, got.headers);
    for internal in ["core.example", "127.0.0.1", "AMF-1234"] {
        assert!(!all.contains(internal), "{internal} in {all}");
    }
    assert!(got.url.starts_with(REMOTE_NF), "{}", got.url);

    // In: the callback, to the URI that the peer has.
    let callback: serde_json::Value = serde_json::from_str(&text).unwrap();
    let callback = callback["callbackReference"].as_str().unwrap();
    let mut n32 = None;
    for _ in 0..5 {
        let port = free_port();
        if let Ok(server) = start_n32_listener("127.0.0.1", port, None).await {
            n32 = Some((server, port));
            break;
        }
    }
    let (_n32, port) = n32.expect("the N32 listener started");
    let peer = peer_prins();
    let headers = [("content-type".to_string(), "application/json".to_string())];
    let message =
        prins::protect_message(&peer, "POST", callback, &headers, Some(text.as_bytes())).unwrap();
    let to_home = SbiClient::new(SbiClientConfig::new("127.0.0.1", port));
    let mut request = SbiRequest::post("/n32f-forward/v1/n32f-process");
    request.http.set_header("Content-Type", "application/json");
    request
        .http
        .set_content(serde_json::to_string(&message).unwrap());
    let answer = to_home.send_request(request).await.unwrap();
    assert_eq!(answer.status, 200, "{:?}", answer.http.content);

    let received = at_nf.lock().unwrap().pop().expect("the NF got it");
    assert_eq!(received.header.uri, "/cb");
    assert_eq!(
        received.http.binary_content.as_deref(),
        Some(body.as_bytes())
    );

    let answer = prins_message(&answer.http);
    let answer = prins::unprotect_response_message(&peer, &answer, &id_of(&message), None).unwrap();
    assert_eq!(answer.status_code, 200);
    assert_eq!(answer.body.as_deref(), Some(text.as_bytes()));
    let all = format!("{:?}", answer.headers);
    assert!(!all.contains("core.example"), "{all}");
    assert!(all.contains(hiding.suffix()), "{all}");
}

/// The `messageId` of a message that this test protected.
fn id_of(message: &prins::N32fReformattedMessage) -> String {
    let clear =
        nextgcore_seppd::jose::b64url_decode(message.reformatted_data.aad.as_deref().unwrap())
            .unwrap();
    let clear: serde_json::Value = serde_json::from_slice(&clear).unwrap();
    clear["metaData"]["messageId"].as_str().unwrap().to_string()
}

/// A request whose message in PRINS mode is more than the peer SEPP takes is not
/// sent, and the consumer NF is told so.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_too_large_for_a_prins_message_is_not_sent() {
    let _one = ONE_AT_A_TIME.lock().await;
    let (_peer, root, seen) = recorder(|_| SbiResponse::with_status(413)).await;
    reset_home(&root);
    use_prins();
    let (_sbi, nf) = consumer().await;
    let post = |kib: usize| {
        let mut request = SbiRequest::post("/nsmf-pdusession/v1/pdu-sessions");
        let mut body = b"--b 1\r\nContent-Type: application/json\r\n\r\n\
            {\"n2\":{\"contentId\":\"n2\"}}\r\n--b 1\r\nContent-Id: n2\r\n\
            Content-Type: application/vnd.3gpp.ngap\r\n\r\n"
            .to_vec();
        body.resize(body.len() + kib * 1024, 0xff);
        body.extend(b"\r\n--b 1--\r\n");
        request.http.binary_content = Some(body.into());
        request.http.set_header("Content-Type", MULTIPART);
        request
            .http
            .set_header("3gpp-Sbi-Target-apiRoot", REMOTE_NF);
        nf.send_request(request)
    };
    let answer = post(700).await.unwrap();
    assert_eq!(answer.status, 413, "{:?}", answer.http.content);
    let problem = String::from_utf8(answer.http.binary_content.unwrap().to_vec()).unwrap();
    assert!(problem.contains("it was not sent"), "{problem}");
    assert!(seen.lock().unwrap().is_empty(), "not sent");

    // A smaller one is sent. The 413 of the peer has no protection, so it is not
    // an answer.
    assert_eq!(post(500).await.unwrap().status, 502);
    assert_eq!(seen.lock().unwrap().len(), 1);
}

/// #2963: in PRINS mode the request line has the scheme, the authority and the path
/// of the target NF, with the prefix of its apiRoot, and there is no
/// `3gpp-Sbi-Target-apiRoot` (TS 29.573 Table 6.2.5.2.6-1, TS 29.500 §6.1.4.3.4).
#[tokio::test(flavor = "multi_thread")]
async fn the_request_line_of_a_prins_message_names_the_target_nf() {
    let _one = ONE_AT_A_TIME.lock().await;
    let (_peer, root, seen) = recorder(|_| SbiResponse::with_status(500)).await;
    reset_home(&root);
    use_prins();
    let (_sbi, nf) = consumer().await;
    for (prefix, port) in [("", ""), ("/a/b", ""), ("/a", ":8443"), ("/", "")] {
        let mut request = SbiRequest::get("/nudm-sdm/v2/shared-data?x=1");
        let target = format!("{REMOTE_NF}{port}{prefix}");
        request.http.set_header("3gpp-Sbi-Target-apiRoot", target);
        request.http.set_header("X-Other", "1");
        assert_eq!(nf.send_request(request).await.unwrap().status, 502);
        let sent = seen.lock().unwrap().pop().expect("the peer SEPP got it");
        assert!(sent.http.get_header("3gpp-sbi-target-apiroot").is_none());
        let body: serde_json::Value =
            serde_json::from_slice(&sent.http.binary_content.unwrap()).unwrap();
        let clear = body["reformattedData"]["aad"].as_str().unwrap();
        let clear = nextgcore_seppd::jose::b64url_decode(clear).unwrap();
        let clear: serde_json::Value = serde_json::from_slice(&clear).unwrap();
        let line = &clear["requestLine"];
        assert_eq!(line["scheme"], "https");
        let host = REMOTE_NF.strip_prefix("https://").unwrap();
        assert_eq!(line["authority"], format!("{host}{port}"));
        let prefix = prefix.trim_end_matches('/');
        assert_eq!(line["path"], format!("{prefix}/nudm-sdm/v2/shared-data"));
        let names: Vec<String> = clear["headers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| h["header"].as_str().unwrap().to_ascii_lowercase())
            .collect();
        assert!(names.contains(&"x-other".to_string()), "{names:?}");
        assert!(!names.contains(&"3gpp-sbi-target-apiroot".to_string()));
    }
}

/// In PRINS mode a multipart body is refused when a part cannot be named, and not
/// sent without it.
#[tokio::test(flavor = "multi_thread")]
async fn a_multipart_body_without_a_reference_is_refused_in_prins_mode() {
    let _one = ONE_AT_A_TIME.lock().await;
    let (_peer, root, seen) = recorder(|_| SbiResponse::with_status(204)).await;
    reset_home(&root);
    use_prins();
    let (_sbi, nf) = consumer().await;
    let text = String::from_utf8_lossy(PARTS);
    let unnamed = text.replace("\"contentId\":\"n2\"", "\"other\":\"n2\"");
    assert_ne!(text, unnamed);
    let form = MULTIPART.replace("related", "form-data");
    for (content_type, body) in [(MULTIPART, unnamed.as_bytes()), (&form, PARTS)] {
        let mut request = SbiRequest::post("/nsmf-pdusession/v1/pdu-sessions");
        request.http.binary_content = Some(body.to_vec().into());
        request.http.set_header("Content-Type", content_type);
        request
            .http
            .set_header("3gpp-Sbi-Target-apiRoot", REMOTE_NF);
        let answer = nf.send_request(request).await.unwrap();
        assert_eq!(answer.status, 415, "{:?}", answer.http.content);
    }
    assert!(seen.lock().unwrap().is_empty(), "not sent");
}

/// An NF of this PLMN reaches no NF of this PLMN through its SEPP, whatever network and
/// `Via` it states, and in no other PLMN as an NF of a third one. A target NF here that
/// gets a request of the SEPP can rely on what the SEPP states.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_from_inside_does_not_come_back_into_this_plmn() {
    let _one = ONE_AT_A_TIME.lock().await;
    let ok = |_: &SbiRequest| SbiResponse::with_status(200);
    let (_peer, peer_root, at_peer) = recorder(ok).await;
    let (_nrf, nrf_root, at_nrf) = recorder(ok).await;
    reset_home(&peer_root);
    let (_sbi, nf) = consumer().await;

    let own = "https://nrf.5gc.mnc070.mcc999.3gppnetwork.org";
    let own_upper = "https://NRF.5GC.MNC070.MCC999.3GPPNETWORK.ORG";
    let own_list = r#"[{"mcc":"999","mnc":"70"}]"#;
    let target = "3gpp-Sbi-Target-apiRoot";
    // The name for an NF in another PLMN is given for one of this PLMN too.
    let mapping = nf
        .send_request(SbiRequest::get(
            "/nsepp-telescopic/v1/mapping?foreign-fqdn=nrf.5gc.mnc070.mcc999.3gppnetwork.org",
        ))
        .await
        .unwrap();
    let mapping: serde_json::Value = mapping.json_body().unwrap_or_default();
    let label = mapping["telescopicLabel"].as_str().expect("a label");
    let telescopic = format!("https://{label}.{HOME}");

    let ways: [&[(&str, &str)]; 9] = [
        &[(target, own)],
        &[(target, own_upper)],
        &[(target, &nrf_root)],
        &[(target, &telescopic)],
        &[],
        &[("3gpp-Sbi-Scp-apiRoot", own)],
        &[("3gpp-Sbi-Scp-apiRoot", &nrf_root)],
        &[("3gpp-Sbi-Discovery-target-plmn-list", own_list)],
        &[
            ("3gpp-Sbi-Discovery-target-plmn-list", own_list),
            ("3gpp-Sbi-Scp-apiRoot", own),
        ],
    ];
    for way in ways {
        for stated in [None, Some("001-01"), Some("999-70")] {
            let mut request = SbiRequest::post("/oauth2/token");
            request.http.set_header(
                "Via",
                "2.0 SEPP-sepp.peer.example, 2.0 SEPP-sepp.home.example",
            );
            for (name, value) in way {
                request.http.set_header(*name, *value);
            }
            if let Some(network) = stated {
                request
                    .http
                    .set_header("3gpp-Sbi-Originating-Network-Id", network);
            }
            let status = nf.send_request(request).await.unwrap().status;
            assert!([400, 404].contains(&status), "{way:?} {stated:?}: {status}");
        }
    }
    // To the other PLMN: not as an NF of that one.
    for stated in ["001-01", "002-02", "999-70, 001-01"] {
        let mut request = SbiRequest::post("/oauth2/token");
        request.http.set_header(target, REMOTE_NF);
        request
            .http
            .set_header("3gpp-Sbi-Originating-Network-Id", stated);
        let status = nf.send_request(request).await.unwrap().status;
        assert_eq!(status, 403, "{stated}");
    }
    assert!(at_nrf.lock().unwrap().is_empty());
    assert!(at_peer.lock().unwrap().is_empty());
}

/// #2956: a request with a member `encBlockIndex` in its JSON is refused and not sent, in
/// TLS and in PRINS mode (TS 33.501 §5.9.3.2, TS 29.500 §6.10.8.2).
#[tokio::test(flavor = "multi_thread")]
async fn a_request_with_enc_block_index_is_not_sent_2956() {
    let _one = ONE_AT_A_TIME.lock().await;
    let (_peer, root, seen) = recorder(|_| SbiResponse::with_status(204)).await;
    reset_home(&root);
    let (_sbi, nf) = consumer().await;
    for prins in [false, true] {
        if prins {
            use_prins();
        }
        for (body, param) in [
            (r#"{"encBlockIndex":0}"#, "/encBlockIndex"),
            (r#"{"a":[{"encBlockIndex":0}]}"#, "/a/0/encBlockIndex"),
            (r#"{"a":{"\u0065ncBlockInde\u0078":0}}"#, "/a/encBlockIndex"),
        ] {
            let mut request = SbiRequest::post("/nausf-auth/v1/ue-authentications");
            request.http.set_content(body);
            request.http.set_header("Content-Type", "application/json");
            request
                .http
                .set_header("3gpp-Sbi-Target-apiRoot", REMOTE_NF);
            let answer = nf.send_request(request).await.unwrap();
            assert_eq!(answer.status, 400, "{body}");
            let server = answer.http.get_header("server").map(String::as_str);
            assert_eq!(server, Some("SEPP-sepp.home.example"));
            let problem = answer.http.content.as_deref().or(answer
                .http
                .binary_content
                .as_deref()
                .map(|b| std::str::from_utf8(b).unwrap()));
            let problem: serde_json::Value = serde_json::from_str(problem.unwrap()).unwrap();
            assert_eq!(problem["cause"], "OPTIONAL_IE_INCORRECT");
            assert_eq!(
                problem["invalidParams"],
                serde_json::json!([{ "param": param }])
            );
        }
        assert!(seen.lock().unwrap().is_empty(), "prins: {prins}");
    }
}

/// #2957: a SEPP that stops tells each peer in PRINS mode, by the id that the peer gave the
/// context (TS 29.573 §5.2.4). Its own N32 listener is closed before, or the peer would get a
/// new context at once. A peer that does not answer delays the end by 2 seconds at most.
#[tokio::test(flavor = "multi_thread")]
async fn a_sepp_that_stops_ends_its_contexts_2957() {
    let _one = ONE_AT_A_TIME.lock().await;
    let port = free_port();
    let listener = start_n32_listener("127.0.0.1", port, None).await.unwrap();
    // The task of a peer, which has to end first. It gets to an await only now and then.
    let running = Arc::new(());
    let held = running.clone();
    let link = tokio::spawn(async move {
        let _held = held;
        loop {
            std::thread::sleep(std::time::Duration::from_millis(300));
            tokio::task::yield_now().await;
        }
    });
    let seen = Arc::new(Mutex::new(Vec::new()));
    let keep = seen.clone();
    let (_peer, addr) = nextgcore_sbi::test_support::sbi_server_on_free_port(move |req| {
        let req: SbiRequest = req;
        let open = std::net::TcpStream::connect(("127.0.0.1", port)).is_ok();
        let body = req.http.content.unwrap_or_default();
        let ended = Arc::strong_count(&running) == 1;
        keep.lock()
            .unwrap()
            .push((req.header.uri, body, open, ended));
        async { SbiResponse::with_status(200) }
    })
    .await;
    // It takes the connection, and never answers.
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let silent_root = format!("http://{}", silent.local_addr().unwrap());

    reset_home(&format!("http://{addr}"));
    use_prins();
    {
        let ctx = sepp_self();
        let c = ctx.read().unwrap();
        let security = c.node_find_by_receiver(PEER).unwrap().n32f_security;
        for (name, root, prins) in [
            ("sepp.silent.example", Some(silent_root), true),
            ("sepp.unknown.example", None, true),
            ("sepp.tls.example", Some(format!("http://{addr}")), false),
        ] {
            let mut node = c.node_add(name).unwrap();
            node.handshake_state = HandshakeState::Established;
            node.peer_api_root = root;
            node.negotiated_security_scheme = SecurityCapability::Tls;
            if prins {
                node.negotiated_security_scheme = SecurityCapability::Prins;
                node.n32f_security = security.clone();
            }
            assert!(c.node_update(&node));
        }
    }
    let start = std::time::Instant::now();
    peer_link::end(vec![link], Some(listener)).await;
    let time = start.elapsed();
    assert!(time < std::time::Duration::from_secs(5), "{time:?}");

    let seen = seen.lock().unwrap();
    let path = "/n32c-handshake/v1/n32f-terminate".to_string();
    let body = r#"{"n32fContextId":"0b"}"#.to_string();
    assert_eq!(*seen, [(path, body, false, true)]);
    let ctx = sepp_self();
    let nodes = ctx.read().unwrap().node_list();
    assert_eq!(nodes.len(), 4);
    assert!(nodes.iter().all(|node| node.n32f_security.is_none()));
}
