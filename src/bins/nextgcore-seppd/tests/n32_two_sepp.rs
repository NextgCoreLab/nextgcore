//! HTTP-level two-SEPP N32 tests (TS 29.573).
//!
//! The test process acts as SEPP-A (home) using the library paths and an
//! in-process N32 listener (to receive n32f-error reports). Peer SEPPs
//! (B1: PRINS-capable, B2: TLS-only) run as real `nextgcore-seppd` child
//! processes on ephemeral ports, so the full handshake + forward round
//! trips cross real HTTP/2 connections between separate processes.
//!
//! Scenarios:
//! 1. N32-c handshake with PRINS selection + exchange-params key agreement
//! 2. N32-f PRINS-protected forward, reconstructed by the peer
//! 3. Tampered N32-f message: peer rejects (403) AND delivers an
//!    n32f-error report back to SEPP-A (produced and consumed)
//! 4. TLS preferred over PRINS/NONE when both sides support it + TLS-mode
//!    forward round trip
//! 5. Capability mismatch -> negotiation failure (HTTP 403,
//!    NEGOTIATION_NOT_ALLOWED)

use std::sync::{Arc, Mutex};
use std::time::Duration;

use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::SbiServerConfig;
use nextgcore_sbi::test_support::{
    sbi_server_on_free_port, sbi_server_on_free_port_with, NfProcess, NfSpawn,
};

use nextgcore_seppd::context::{sepp_self, PlmnId, SecurityCapability, SeppNode};
use nextgcore_seppd::jose::{b64url_decode, b64url_encode};
use nextgcore_seppd::n32_server::{
    forward_via_n32f, initiate_n32c_handshake, start_n32_listener, start_sbi_server,
    take_received_n32f_errors, ForwardError,
};
use nextgcore_seppd::peer_link::{keep_established, render_prometheus};
use nextgcore_seppd::prins::{protect_message, N32fErrorType};
use nextgcore_seppd::telescopic::{label_for, resolve_target, Target};

const STARTUP_TIMEOUT: Duration = Duration::from_secs(20);
const PHASE_TIMEOUT: Duration = Duration::from_secs(30);

/// A loopback port for a peer that binds it itself.
///
/// #313 replaced the probe-drop shape with a reservation everywhere the server
/// is an `SbiServer` this process starts. **The three callers here cannot take
/// one**, and the reasons are structural rather than effort:
///
/// - `ChildSepp::spawn_inner` passes its two ports to a real CHILD PROCESS on
///   the command line. A bound listener cannot travel that way without fd
///   inheritance, which nothing in this tree does.
/// - `n32_error_reports_are_delivered_to_the_peer` hands its port to
///   `start_n32_listener(host, port, tls)`, a PRODUCTION entry point whose
///   signature is a configured host and port. Threading a listener through it
///   would change production API for a test's benefit.
///
/// What this does fix is that the copy was raw: it had no in-process issued-port
/// set at all, so two threads in this binary could be handed the same port. It
/// now delegates to the shared helper, which has one.
fn free_port() -> u16 {
    nextgcore_sbi::test_support::free_port()
}

/// A peer SEPP running as a real child process; killed on drop.
///
/// #1521: spawned through the shared `NfSpawn`, which waits until the N32 port
/// accepts and respawns on fresh ports if the child loses either probed port to
/// another process (the #1497 race: a sibling's outbound connection can be
/// handed a probed port before the child binds it). Both binds are fatal for
/// seppd, so a lost one used to surface as "did not open its N32 port in time".
struct ChildSepp {
    nf: NfProcess,
}

impl ChildSepp {
    async fn spawn(sender: &str, prins: bool, plmn: &str) -> Self {
        Self::spawn_inner(sender, prins, plmn, &[]).await
    }

    /// Spawn a peer SEPP that itself initiates the N32-c handshake
    /// towards `peer` ("fqdn=apiroot") at startup.
    async fn spawn_with_peer(sender: &str, prins: bool, plmn: &str, peer: &str) -> Self {
        Self::spawn_inner(sender, prins, plmn, &["--peer-sepp", peer]).await
    }

    async fn spawn_inner(sender: &str, prins: bool, plmn: &str, more: &[&str]) -> Self {
        let nf = NfSpawn::new(env!("CARGO_BIN_EXE_nextgcore-seppd"), sender)
            .ready_when_accepting(std::net::Ipv4Addr::LOCALHOST.into())
            .within(STARTUP_TIMEOUT)
            .spawn_async(|cmd, n32_port, _| {
                let sbi_port = nextgcore_sbi::test_support::spawn_port();
                cmd.args([
                    "-c",
                    "/nonexistent/sepp.yaml",
                    "-e",
                    "warn",
                    "--sbi-addr",
                    "127.0.0.1",
                    "--sbi-port",
                    &sbi_port.to_string(),
                    "--n32-addr",
                    "127.0.0.1",
                    "--n32-port",
                    &n32_port.to_string(),
                    "--sender",
                    sender,
                    "--serving-plmn",
                    plmn,
                ]);
                if prins {
                    cmd.arg("--prins");
                }
                // sepp-10: these peer SEPPs run over plaintext HTTP (no N32-c TLS),
                // so permit the deterministic no-TLS N32-f key-derivation fallback.
                // In production this is off and exchange-params requires the TLS
                // exporter.
                cmd.arg("--allow-insecure-no-tls");
                // #1795: a cleartext SEPP is the dev profile; under the default
                // production profile seppd refuses to start without TLS. #1870:
                // and a peer-supplied http N32-f target is refused.
                cmd.env("NEXTGCORE_SBI_PROFILE", "dev");
                cmd.env("SEPP_METRICS_PORT", "0");
                cmd.args(more);
            })
            .await;
        Self { nf }
    }

    fn api_root(&self) -> String {
        format!("http://127.0.0.1:{}", self.nf.port())
    }
}

/// Configure the in-process SEPP-A identity and capabilities
fn configure_local_sepp(tls: bool, prins: bool) {
    // sepp-10: the in-process SEPP-A also runs over plaintext HTTP here, so
    // permit the no-TLS N32-f key-derivation fallback (off by default).
    nextgcore_seppd::n32c_handler::set_allow_insecure_no_tls(true);
    // #2076: and, like the spawned peers, under the dev profile (#1795): with no
    // client certificate on a cleartext N32-c, production refuses a peer's
    // claims because nothing binds them to the peer.
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let ctx = sepp_self();
    let mut context = ctx.write().expect("context lock");
    if !context.is_initialized() {
        context.init(32, 100);
    }
    context.set_sender("sepp-a.example.com");
    context.security_capability.tls = tls;
    context.security_capability.prins = prins;
}

/// Raw POST helper (for crafting tampered messages)
async fn raw_post(api_root: &str, path: &str, body: String) -> (u16, String) {
    let rest = api_root.strip_prefix("http://").expect("http api root");
    let (host, port) = rest.split_once(':').expect("host:port");
    let config = nextgcore_sbi::client::SbiClientConfig::new(host, port.parse().unwrap())
        .with_connect_timeout(Duration::from_secs(3))
        .with_request_timeout(Duration::from_secs(5));
    let client = nextgcore_sbi::client::SbiClient::new(config);
    let mut request = nextgcore_sbi::message::SbiRequest::post(path);
    request.http.set_content(body);
    request.http.set_header("Content-Type", "application/json");
    let response = client.send_request(request).await.expect("raw POST");
    (response.status, response.http.content.unwrap_or_default())
}

/// The node of `peer` once the PRINS handshake that it starts has a context.
async fn established_by(peer: &str) -> SeppNode {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let node = sepp_self().read().unwrap().node_find_by_receiver(peer);
        if let Some(node) = node.filter(|node| node.n32f_security.is_some()) {
            return node;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "peer-initiated handshake never established"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// The SEPP context is process-wide.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test(flavor = "multi_thread")]
async fn two_sepp_n32_handshake_and_forwarding() {
    let _one = ONE_AT_A_TIME.lock().await;
    let _ = env_logger::builder().is_test(true).try_init();

    tokio::time::timeout(PHASE_TIMEOUT * 3, async {
        // ------------------------------------------------------------------
        // SEPP-A: in-process listener (receives n32f-error reports)
        // ------------------------------------------------------------------
        configure_local_sepp(false, true); // PRINS-only for phase 1
                                           // #1521: a probed port can be taken by another process before the bind
                                           // (#1497); in-process, a lost bind is an Err, so draw another port.
        let (a_port, a_server) = {
            let mut attempt = 0;
            loop {
                attempt += 1;
                let port = free_port();
                match start_n32_listener("127.0.0.1", port, None).await {
                    Ok(server) => break (port, server),
                    Err(e) if attempt < 5 => {
                        eprintln!("SEPP-A N32 listener on {port} not started ({e}); another port");
                    }
                    Err(e) => panic!("start SEPP-A N32 listener: {e}"),
                }
            }
        };
        let a_root = format!("http://127.0.0.1:{a_port}");

        // ------------------------------------------------------------------
        // Phase 1: PRINS handshake against B1 (capability + exchange-params)
        // ------------------------------------------------------------------
        // B1 sends its error reports to the address of its --peer-sepp, and so
        // dials A at its start; A's own handshake comes after that one.
        let peer = format!("sepp-a.example.com={a_root}");
        let b1 = ChildSepp::spawn_with_peer("sepp-b1.example.com", true, "999:70", &peer).await;
        established_by("sepp-b1.example.com").await;

        let outcome = initiate_n32c_handshake("sepp-b1.example.com", &b1.api_root(), None)
            .await
            .expect("PRINS handshake should succeed");
        assert_eq!(outcome.security, SecurityCapability::Prins);

        // Session key + context IDs must be installed
        let node = {
            let ctx = sepp_self();
            let context = ctx.read().unwrap();
            context.node_find(outcome.node_id).unwrap()
        };
        let security = node.n32f_security.clone().expect("N32-f keys established");
        assert!(!security.local_context_id.is_empty());
        assert!(!security.peer_context_id.is_empty());
        assert_eq!(security.jwe_cipher_suite, "A256GCM");
        // For the modificationsBlock entries of intermediaries (TS 33.501
        // §13.2.4.6), not the symmetric session key.
        assert_eq!(security.jws_cipher_suite, "ES256");
        // Peer learned our serving PLMN list (sent in the handshake)
        // and we learned the peer's (configured as 999:70 on the child)
        assert!(node.has_plmn_id(999, 70), "peer serving PLMNs not learned");

        // ------------------------------------------------------------------
        // Phase 2: full PRINS request + response round trip (TS 29.573
        // §6.2.4.2). The receiving SEPP (B1) unprotects the request, forwards
        // it to the target NF, then PRINS-protects the NF's HTTP response as an
        // N32fReformattedRspMsg and returns it; forward_via_n32f unprotects it.
        // ------------------------------------------------------------------
        let seen = Arc::new(Mutex::new(Vec::<SbiRequest>::new()));
        let keep = seen.clone();
        let (_nf, nf) = sbi_server_on_free_port(move |req: SbiRequest| {
            keep.lock().unwrap().push(req);
            async { SbiResponse::with_status(201).with_body("{\"nf\":1}", "application/json") }
        })
        .await;
        let body = serde_json::json!({
            "supi": "imsi-999700000000001",
            "nssai": {"sst": 1}
        });
        let headers = vec![
            ("content-type".to_string(), "application/json".to_string()),
            (
                "3gpp-Sbi-Target-apiRoot".to_string(),
                format!("http://{nf}"),
            ),
        ];
        // Include a query string so the spec RequestLine (sepp-03,
        // scheme/authority/path/queryFragment) round-trips over real HTTP.
        let forward_url = "/nudm-sdm/v1/supi?supported-features=1&dnn=a%2Cb&dnn=c%20d&flag";
        let answer = forward_via_n32f(
            outcome.node_id,
            "POST",
            forward_url,
            &headers,
            Some(serde_json::to_vec(&body).unwrap().as_slice()),
            None,
        )
        .await
        .expect("N32-f forward round trip");
        assert_eq!(answer.status, 201);
        assert_eq!(answer.http.content.as_deref(), Some("{\"nf\":1}"));
        let arrived = |body: &serde_json::Value| {
            let got = seen.lock().unwrap().pop().expect("the NF got the request");
            assert_eq!(got.header.method, "POST");
            assert_eq!(got.header.uri, "/nudm-sdm/v1/supi");
            let query = forward_url.split_once('?').map(|(_, query)| query);
            assert_eq!(got.header.query.as_deref(), query);
            assert_eq!(got.http.content, Some(body.to_string()));
        };
        arrived(&body);

        // ------------------------------------------------------------------
        // Phase 3: tampered message -> 403 + n32f-error report back to A
        // ------------------------------------------------------------------
        let _ = take_received_n32f_errors(); // drain
        let prins_ctx = nextgcore_seppd::sbi_path::build_prins_context(outcome.node_id).unwrap();
        let mut msg = protect_message(
            &prins_ctx,
            "POST",
            "/nudm-sdm/v1/supi",
            &headers,
            Some(serde_json::to_vec(&body).unwrap().as_slice()),
        )
        .unwrap();
        let mut ct = b64url_decode(&msg.reformatted_data.ciphertext).unwrap();
        ct[0] ^= 0xff;
        msg.reformatted_data.ciphertext = b64url_encode(&ct);

        let (status, err_body) = raw_post(
            &b1.api_root(),
            "/n32f-forward/v1/n32f-process",
            serde_json::to_string(&msg).unwrap(),
        )
        .await;
        assert_eq!(status, 403, "tampered message must be rejected");
        assert!(
            err_body.contains("UNSPECIFIED"),
            "expected the cause of a reported error, got: {err_body}"
        );

        // B1 must deliver an n32f-error report to SEPP-A (produced there,
        // consumed here by our listener)
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let received = loop {
            let errors = take_received_n32f_errors();
            if !errors.is_empty() {
                break errors;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "n32f-error report never arrived"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        assert_eq!(
            received[0].1.n32f_error_type,
            N32fErrorType::IntegrityCheckFailed
        );
        assert!(!received[0].1.n32f_message_id.is_empty());
        // It names the context by the id this SEPP gave it.
        assert_eq!(received[0].0, "sepp-b1.example.com");
        assert_eq!(
            received[0].1.n32f_context_id.as_deref(),
            Some(prins_ctx.local_context_id.as_str())
        );

        // ------------------------------------------------------------------
        // Phase 4: TLS preferred when both sides support it + TLS forward
        // ------------------------------------------------------------------
        configure_local_sepp(true, true); // we offer TLS + PRINS
        let b2 = ChildSepp::spawn("sepp-b2.example.com", false, "999:71").await; // TLS only

        let outcome2 = initiate_n32c_handshake("sepp-b2.example.com", &b2.api_root(), None)
            .await
            .expect("TLS handshake should succeed");
        assert_eq!(
            outcome2.security,
            SecurityCapability::Tls,
            "TLS must be preferred"
        );

        let answer = forward_via_n32f(
            outcome2.node_id,
            "POST",
            forward_url,
            &headers,
            Some(body.to_string().as_bytes()),
            None,
        )
        .await
        .expect("TLS-mode N32-f forward");
        // The target NF got the request, and its answer came back (#99, #2938).
        assert_eq!(answer.status, 201);
        assert_eq!(answer.http.content.as_deref(), Some("{\"nf\":1}"));
        arrived(&body);

        // ------------------------------------------------------------------
        // Phase 5: capability mismatch -> negotiation failure
        // ------------------------------------------------------------------
        configure_local_sepp(false, true); // we offer PRINS only; B2 has no PRINS
        let err = initiate_n32c_handshake("sepp-b2-fail.example.com", &b2.api_root(), None)
            .await
            .expect_err("mismatched capabilities must fail the handshake");
        assert!(
            err.to_string().contains("403"),
            "expected HTTP 403 negotiation failure, got: {err}"
        );

        // ------------------------------------------------------------------
        // Phase 6: reverse direction - peer SEPP initiates the handshake
        // toward us (exercises our responder path over real HTTP)
        // ------------------------------------------------------------------
        // Local caps are PRINS-only (from phase 5); B3 offers TLS+PRINS,
        // so our responder must select PRINS and complete exchange-params.
        let b3 = ChildSepp::spawn_with_peer("sepp-b3.example.com", true, "999:72", &peer).await;

        let node_b3 = established_by("sepp-b3.example.com").await;
        assert_eq!(
            node_b3.negotiated_security_scheme,
            SecurityCapability::Prins
        );
        let sec_b3 = node_b3.n32f_security.unwrap();
        assert_eq!(sec_b3.jwe_cipher_suite, "A256GCM");
        assert_eq!(sec_b3.jws_cipher_suite, "ES256");

        let _ = a_server.stop().await;
        drop(b1);
        drop(b2);
        drop(b3);
    })
    .await
    .expect("two-SEPP N32 test timed out");
}

/// Two SEPPs that dial each other within the same moment, so that the handshakes
/// may cross, have one context, whichever FQDN comes first (TS 29.573 §5.2.2,
/// §5.2.3.2).
#[tokio::test(flavor = "multi_thread")]
async fn two_sepps_that_dial_each_other_have_one_context() {
    let _one = ONE_AT_A_TIME.lock().await;
    let (_nf, nf) = sbi_server_on_free_port(|_| async { SbiResponse::with_status(204) }).await;
    let headers = [(
        "3gpp-Sbi-Target-apiRoot".to_string(),
        format!("http://{nf}"),
    )];
    for round in 0..8 {
        let prins = round % 4 < 2;
        configure_local_sepp(!prins, prins);
        let (_server, a_root) = loop {
            let port = free_port();
            if let Ok(server) = start_n32_listener("127.0.0.1", port, None).await {
                break (server, format!("http://127.0.0.1:{port}"));
            }
        };
        // "sepp-0" comes before "sepp-a", "sepp-z" after it.
        let name = format!("sepp-{}-{round}.example.com", ["0", "z"][round % 2]);
        let peer = format!("sepp-a.example.com={a_root}");
        let plmn = format!("998:{}", 10 + round);
        let child = ChildSepp::spawn_with_peer(&name, prins, &plmn, &peer).await;
        let outcome = initiate_n32c_handshake(&name, &child.api_root(), None)
            .await
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        // Its own handshake at its start is over.
        tokio::time::sleep(Duration::from_millis(500)).await;
        for _ in 0..3 {
            let answer = forward_via_n32f(outcome.node_id, "GET", "/x", &headers, None, None).await;
            assert_eq!(answer.unwrap_or_else(|e| panic!("{name}: {e}")).status, 204);
        }
    }
}

/// #2940: the status, the headers and the body of the target NF's answer cross
/// N32-f in both security modes (TS 29.500 §6.10.8.3), a redirect included.
#[tokio::test(flavor = "multi_thread")]
async fn the_answer_of_the_target_nf_keeps_its_headers() {
    let _one = ONE_AT_A_TIME.lock().await;
    let (_nf, nf) = sbi_server_on_free_port(|req: SbiRequest| async move {
        let answer = |status, content_type: &str, headers: &[(&str, &str)]| {
            let body = format!("{{\"status\":{status}}}");
            let mut answer = SbiResponse::with_status(status).with_body(body, content_type);
            for (name, value) in headers {
                answer.http.set_header(*name, *value);
            }
            answer
        };
        match req.header.uri.as_str() {
            "/created" => answer(
                201,
                "application/json",
                &[
                    ("Location", "http://udm.example/nudm-sdm/v2/x/subs/1"),
                    ("ETag", "\"7\""),
                    ("3gpp-Sbi-Binding", "bl=nf-instance; nfinst=1"),
                ],
            ),
            "/moved" => {
                let to = req.http.get_header("x-to").unwrap();
                answer(307, "application/json", &[("Location", to)])
            }
            _ => answer(
                403,
                "application/problem+json",
                &[("Retry-After", "5"), ("Server", "UDM-1")],
            ),
        }
    })
    .await;
    // On the target NF itself: a client that follows redirects would go there.
    let moved_to = format!("http://{nf}/created");
    let headers = [
        (
            "3gpp-Sbi-Target-apiRoot".to_string(),
            format!("http://{nf}"),
        ),
        ("X-To".to_string(), moved_to.clone()),
    ];
    // A PLMN belongs to one peer, and the tests here share the SEPP context.
    for (name, prins, plmn) in [
        ("sepp-h1.example.com", false, "999:73"),
        ("sepp-h2.example.com", true, "999:74"),
    ] {
        configure_local_sepp(!prins, prins);
        let peer = ChildSepp::spawn(name, prins, plmn).await;
        let outcome = initiate_n32c_handshake(name, &peer.api_root(), None)
            .await
            .expect("handshake");
        for (path, status, wanted) in [
            (
                "/created",
                201,
                &[
                    ("content-type", "application/json"),
                    ("location", "http://udm.example/nudm-sdm/v2/x/subs/1"),
                    ("etag", "\"7\""),
                    ("3gpp-sbi-binding", "bl=nf-instance; nfinst=1"),
                ][..],
            ),
            ("/moved", 307, &[("location", moved_to.as_str())]),
            (
                "/refused",
                403,
                &[
                    ("content-type", "application/problem+json"),
                    ("retry-after", "5"),
                    ("server", "UDM-1"),
                ],
            ),
        ] {
            let answer = forward_via_n32f(outcome.node_id, "GET", path, &headers, None, None)
                .await
                .expect("N32-f");
            assert_eq!(answer.status, status, "{name} {path}");
            assert_eq!(
                answer.http.content,
                Some(format!("{{\"status\":{status}}}")),
                "{name} {path}"
            );
            let via = format!("2.0 SEPP-{name}");
            for (header, value) in wanted.iter().chain(&[("via", via.as_str())]) {
                assert_eq!(
                    answer.http.get_header(header).map(String::as_str),
                    Some(*value),
                    "{name} {path} {header}"
                );
            }
        }
        if prins {
            // The message that leaves this SEPP, at a server that keeps it.
            let sent = Arc::new(Mutex::new(String::new()));
            let keep = sent.clone();
            let (_peer, addr) = sbi_server_on_free_port(move |req: SbiRequest| {
                *keep.lock().unwrap() = req.http.content.unwrap_or_default();
                async { SbiResponse::with_status(503) }
            })
            .await;
            {
                let ctx = sepp_self();
                let context = ctx.read().unwrap();
                let mut node = context.node_find(outcome.node_id).unwrap();
                node.peer_api_root = Some(format!("http://{addr}"));
                assert!(context.node_update(&node));
            }
            let mut headers = headers.to_vec();
            headers.push(("X-Forwarded-Client-Cert".to_string(), "Hash=1".to_string()));
            let error = forward_via_n32f(outcome.node_id, "GET", "/x", &headers, None, None)
                .await
                .expect_err("not a protected answer");
            assert!(error.to_string().contains("HTTP 503"), "{error}");
            // The headers are in its integrity-protected part.
            let sent: serde_json::Value = serde_json::from_str(&sent.lock().unwrap()).unwrap();
            let aad = sent["reformattedData"]["aad"].as_str().unwrap();
            let sent = String::from_utf8(b64url_decode(aad).unwrap()).unwrap();
            let sent = sent.to_ascii_lowercase();
            assert!(sent.contains("x-to"), "{sent}");
            assert!(!sent.contains("x-forwarded-client-cert"), "{sent}");
        }
    }
}

/// #2941: the parts of a multipart body, not UTF-8, reach the target NF and come
/// back through two SEPPs: byte for byte in TLS mode, as the same parts in PRINS
/// mode. An answer that has no form in PRINS is an error for the consumer.
#[tokio::test(flavor = "multi_thread")]
async fn a_multipart_body_crosses_two_sepps() {
    const PARTS: &[u8] = b"--b\r\nContent-Type: application/json\r\n\r\n\
        {\"n2\":{\"contentId\":\"a\"}}\r\n\
        --b\r\nContent-Id: a\r\nContent-Type: application/vnd.3gpp.ngap\r\n\r\n\
        \x00\xff\x80\r\n--b--\r\n";
    let _one = ONE_AT_A_TIME.lock().await;
    let raw = |addr| SbiServerConfig {
        raw_body: true,
        ..SbiServerConfig::new(addr)
    };
    // It answers with the body it got.
    let (_nf, nf) = sbi_server_on_free_port_with(raw, |req: SbiRequest| async move {
        let mut answer = SbiResponse::with_status(200);
        let content_type = req.http.get_header("content-type").unwrap();
        answer.http.set_header("Content-Type", content_type);
        answer.http.set_header("X-Forwarded-Client-Cert", "Hash=1");
        answer.http.binary_content = req.http.binary_content;
        if req.header.uri == "/no-reference" {
            let body = nextgcore_sbi::multipart::encode(Some("{}"), &[a_part()], "b");
            answer.http.binary_content = Some(body.into());
            answer
                .http
                .set_header("Content-Type", "multipart/related; boundary=b");
        }
        answer
    })
    .await;
    let headers = [
        (
            "3gpp-Sbi-Target-apiRoot".to_string(),
            format!("http://{nf}"),
        ),
        (
            "content-type".to_string(),
            "multipart/related; boundary=b".to_string(),
        ),
    ];
    for (name, prins, plmn) in [
        ("sepp-m1.example.com", false, "999:75"),
        ("sepp-m2.example.com", true, "999:76"),
    ] {
        configure_local_sepp(!prins, prins);
        let peer = ChildSepp::spawn(name, prins, plmn).await;
        let outcome = initiate_n32c_handshake(name, &peer.api_root(), None)
            .await
            .expect("handshake");
        let send =
            |path| forward_via_n32f(outcome.node_id, "POST", path, &headers, Some(PARTS), None);
        let answer = send("/x").await.expect("N32-f");
        assert_eq!(answer.status, 200, "{name}");
        // The peer SEPP does not relay it, in either mode.
        assert_eq!(answer.http.get_header("x-forwarded-client-cert"), None);
        let body = answer.http.binary_content.as_deref().unwrap();
        if !prins {
            assert_eq!(body, PARTS);
            continue;
        }
        let content_type = answer.http.get_header("content-type").unwrap();
        let got = nextgcore_sbi::multipart::decode(content_type, body).unwrap();
        assert_eq!(got.json.as_deref(), Some("{\"n2\":{\"contentId\":\"a\"}}"));
        assert_eq!(got.parts.len(), 1);
        assert_eq!(got.parts[0].content_id, a_part().content_id);
        assert_eq!(got.parts[0].content_type, a_part().content_type);
        assert_eq!(got.parts[0].data, a_part().data);

        let answer = send("/no-reference").await.expect("N32-f");
        assert_eq!(answer.status, 502);
        let text = answer.http.content.unwrap();
        assert!(text.contains("processed the request"), "{text}");
    }
}

fn a_part() -> nextgcore_sbi::message::SbiPart {
    nextgcore_sbi::message::SbiPart {
        content_id: Some("a".to_string()),
        content_type: Some("application/vnd.3gpp.ngap".to_string()),
        data: b"\x00\xff\x80"[..].into(),
    }
}

/// A fixed address for a peer SEPP that is started and stopped behind it.
struct Address {
    port: u16,
    peer: Arc<Mutex<Option<u16>>>,
}

impl Address {
    async fn new() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let peer = Arc::new(Mutex::new(None));
        let to = peer.clone();
        tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                let Some(port) = *to.lock().unwrap() else {
                    continue;
                };
                tokio::spawn(async move {
                    let mut peer = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
                    tokio::io::copy_bidirectional(&mut client, &mut peer).await
                });
            }
        });
        Self { port, peer }
    }

    fn is_of(&self, peer: Option<&ChildSepp>) {
        *self.peer.lock().unwrap() = peer.map(|peer| peer.nf.port());
    }
}

/// A peer SEPP that starts later than this one, and that loses its contexts in a
/// restart, gets requests again without a restart of this SEPP. The request that
/// it refuses reaches the target NF once, with the new context. A refusal of the
/// target NF itself with the same cause is an answer like any other.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_that_starts_later_or_again_gets_requests() {
    const PEER: &str = "sepp-r1.example.com";
    let _one = ONE_AT_A_TIME.lock().await;
    configure_local_sepp(false, true);
    let hits = Arc::new(Mutex::new(Vec::new()));
    let seen = hits.clone();
    let (_nf, nf) = sbi_server_on_free_port(move |req: SbiRequest| {
        let uri = req.header.uri;
        let status = if uri == "/refused" { 403 } else { 201 };
        seen.lock().unwrap().push(uri);
        let body = serde_json::json!({ "cause": "CONTEXT_NOT_FOUND" });
        async move {
            SbiResponse::with_status(status)
                .with_json_body(&body)
                .unwrap()
        }
    })
    .await;
    let address = Address::new().await;
    let link = tokio::spawn(keep_established(
        PEER.to_string(),
        format!("http://127.0.0.1:{}", address.port),
        None,
    ));
    let node = || sepp_self().read().unwrap().node_find_by_receiver(PEER);
    let gauge = |value: u8| {
        let line = format!("sepp_n32_peer_established{{peer=\"{PEER}\"}} {value}\n");
        let metrics = render_prometheus();
        assert!(metrics.contains(&line), "{metrics}");
    };
    let failed_once = async {
        while node().is_none_or(|node| node.next_handshake.is_none()) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(PHASE_TIMEOUT, failed_once)
        .await
        .expect("a handshake that fails");
    gauge(0);

    let first = ChildSepp::spawn(PEER, true, "999:77").await;
    address.is_of(Some(&first));
    let id = established_by(PEER).await.id;
    gauge(1);
    let headers = |limit: &str| {
        [
            (
                "3gpp-Sbi-Target-apiRoot".to_string(),
                format!("http://{nf}"),
            ),
            ("3gpp-Sbi-Max-Rsp-Time".to_string(), limit.to_string()),
        ]
    };
    let send = |path: &'static str, limit: &str| {
        let headers = headers(limit);
        async move { forward_via_n32f(id, "POST", path, &headers, Some(b"{}"), None).await }
    };
    assert_eq!(send("/one", "9000").await.unwrap().status, 201);
    assert_eq!(send("/refused", "9000").await.unwrap().status, 403);
    assert!(!node().unwrap().needs_handshake());

    // It loses its state.
    address.is_of(None);
    drop(first);
    let second = ChildSepp::spawn(PEER, true, "999:77").await;
    address.is_of(Some(&second));
    assert_eq!(send("/two", "9000").await.unwrap().status, 201);
    assert_eq!(node().unwrap().handshakes, 2);
    gauge(1);

    // And again, with a consumer NF that does not wait for the next handshake.
    address.is_of(None);
    drop(second);
    let third = ChildSepp::spawn(PEER, true, "999:77").await;
    address.is_of(Some(&third));
    let error = send("/three", "1").await.unwrap_err();
    assert!(matches!(error, ForwardError::NoContext(_)), "{error}");
    assert_eq!(*hits.lock().unwrap(), ["/one", "/refused", "/two"]);
    link.abort();
}

const HOME_SEPP: &str = "sepp.5gc.mnc070.mcc999.3gppnetwork.org";
const VISITED_SEPP: &str = "sepp.5gc.mnc001.mcc001.3gppnetwork.org";
const VISITED_UDM: &str = "udm.5gc.mnc001.mcc001.3gppnetwork.org";
const HOME_AMF: &str = "amf.5gc.mnc070.mcc999.3gppnetwork.org";
const VISITED_LIST: &str = r#"[{"mcc":"001","mnc":"01"}]"#;

/// An SCP of the visited PLMN that keeps what it gets. As the way to the NRF it finds one
/// UDM, for anything else it answers 201.
async fn scp() -> (
    nextgcore_sbi::server::SbiServer,
    String,
    Arc<Mutex<Vec<SbiRequest>>>,
) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let keep = seen.clone();
    let (server, addr) = sbi_server_on_free_port(move |req: SbiRequest| {
        let found =
            serde_json::json!({ "nfInstances": [{ "nfType": "UDM", "fqdn": VISITED_UDM }] });
        let answer = if req.header.uri.starts_with("/nnrf-disc/") {
            SbiResponse::with_status(200)
                .with_json_body(&found)
                .unwrap()
        } else {
            SbiResponse::with_status(201)
        };
        keep.lock().unwrap().push(req);
        async move { answer }
    })
    .await;
    (server, format!("http://{addr}"), seen)
}

/// TS 29.500 §6.10.12.3: requests without a target NF go to an SCP of the target PLMN,
/// the one that they name or the one of the receiving SEPP. TS 33.501 §13.1.1.1: names of
/// the other PLMN are telescopic FQDNs in messages, and work as the target of a request.
#[tokio::test(flavor = "multi_thread")]
async fn requests_reach_an_scp_of_the_target_plmn_and_telescopic_names_work() {
    let _one = ONE_AT_A_TIME.lock().await;
    for prins in [false, true] {
        let (_own, own_scp, at_own) = scp().await;
        let (named, named_scp, at_named) = scp().await;
        configure_local_sepp(!prins, prins);
        {
            let ctx = sepp_self();
            let mut context = ctx.write().unwrap();
            context.node_remove_all();
            context.set_sender(HOME_SEPP);
            context.set_serving_plmn_ids(vec![PlmnId::new(999, 70, 2)]);
            context.telescopic_port = Some(7777);
        }
        let more = ["--scp", own_scp.as_str(), "--telescopic-fqdn"];
        let peer = ChildSepp::spawn_inner(VISITED_SEPP, prins, "001:01", &more).await;
        let node = initiate_n32c_handshake(VISITED_SEPP, &peer.api_root(), None)
            .await
            .expect("handshake")
            .node_id;
        // A probed port can be lost (#1497).
        let mut started = None;
        while started.is_none() {
            let at = std::net::SocketAddr::from(([127, 0, 0, 1], free_port()));
            let server = start_sbi_server(SbiServerConfig::new(at)).await;
            started = server.ok().map(|server| (server, at.port()));
        }
        let (_sbi, port) = started.unwrap();
        let nf = nextgcore_sbi::client::SbiClient::with_host_port("127.0.0.1", port);
        let send = |uri: &str, headers: &[(&str, &str)], body: Option<String>| {
            let mut request = SbiRequest::get(uri);
            if let Some(body) = body {
                request = SbiRequest::post(uri);
                request.http.set_content(body);
                request.http.set_header("Content-Type", "application/json");
            }
            for (name, value) in headers {
                request.http.set_header(*name, *value);
            }
            let nf = &nf;
            async move { nf.send_request(request).await.expect("an answer") }
        };
        let only = |seen: &Mutex<Vec<SbiRequest>>| {
            let mut seen = std::mem::take(&mut *seen.lock().unwrap());
            assert_eq!(seen.len(), 1, "prins {prins}");
            seen.remove(0)
        };
        let header = |req: &SbiRequest, name: &str| req.http.get_header(name).cloned();

        // Only the target PLMN: the SCP of the receiving SEPP.
        let by_plmn = ("3gpp-Sbi-Discovery-target-plmn-list", VISITED_LIST);
        let by_type = ("3gpp-Sbi-Discovery-target-nf-type", "UDM");
        let amf = format!("https://{HOME_AMF}/cb/1");
        let body = serde_json::json!({ "callbackReference": amf, "x": "y" }).to_string();
        let answer = send("/nudm-sdm/v2/x?a=b", &[by_plmn, by_type], Some(body)).await;
        assert_eq!(
            answer.status, 201,
            "prins {prins}: {:?}",
            answer.http.content
        );
        let got = only(&at_own);
        assert_eq!(got.header.uri, "/nudm-sdm/v2/x");
        assert_eq!(got.header.query.as_deref(), Some("a=b"));
        assert_eq!(header(&got, "3gpp-Sbi-Target-apiRoot"), None);
        assert_eq!(header(&got, by_type.0).as_deref(), Some("UDM"));
        let via = header(&got, "Via").unwrap();
        assert!(
            via.contains(HOME_SEPP) && via.contains(VISITED_SEPP),
            "{via}"
        );
        // Its callback URI is at the receiving SEPP, and stands for the AMF.
        let body: serde_json::Value = serde_json::from_str(&got.http.content.unwrap()).unwrap();
        assert_eq!(body["x"], "y");
        let callback = body["callbackReference"].as_str().unwrap();
        assert_eq!(
            resolve_target(callback, VISITED_SEPP),
            Target::Original(format!("https://{HOME_AMF}:443/cb/1"))
        );

        // The SCP that the request names, with a prefix; the target NF stays known.
        let prefixed = format!("{named_scp}/a/b/");
        let by_scp = ("3gpp-Sbi-Scp-apiRoot", prefixed.as_str());
        let udm = format!("https://{VISITED_UDM}:8443");
        let target = ("3gpp-Sbi-Target-apiRoot", udm.as_str());
        for (headers, want) in [
            (vec![by_plmn, by_scp], None),
            (vec![target, by_scp], Some(&udm)),
        ] {
            assert_eq!(send("/nudm-sdm/v2/x", &headers, None).await.status, 201);
            let got = only(&at_named);
            assert_eq!(got.header.uri, "/a/b/nudm-sdm/v2/x");
            assert_eq!(header(&got, "3gpp-Sbi-Scp-apiRoot"), None);
            assert_eq!(header(&got, "3gpp-Sbi-Target-apiRoot").as_ref(), want);
        }
        assert!(at_own.lock().unwrap().is_empty());

        // It cannot be reached: the other one.
        named.stop().await.unwrap();
        assert_eq!(send("/x/v1/y", &[by_plmn, by_scp], None).await.status, 201);
        only(&at_own);

        // A name from a discovery answer, as the authority of a request and in the header.
        let disc = "/nnrf-disc/v1/nf-instances?target-nf-type=UDM";
        let nrf = format!("https://nrf.{}", &VISITED_SEPP[5..]);
        let answer = send(disc, &[("3gpp-Sbi-Target-apiRoot", &nrf), by_type], None).await;
        only(&at_own);
        let found: serde_json::Value = serde_json::from_str(&answer.http.content.unwrap()).unwrap();
        let name = found["nfInstances"][0]["fqdn"].as_str().unwrap();
        assert_eq!(name, format!("{}.{HOME_SEPP}", label_for(VISITED_UDM)));
        let uri = format!("http://{name}:7777/nudm-sdm/v2/x");
        let in_header = format!("https://{name}:8443");
        let in_header = ("3gpp-Sbi-Target-apiRoot", in_header.as_str());
        for (uri, headers, want) in [
            (
                uri.as_str(),
                vec![by_type],
                format!("https://{VISITED_UDM}"),
            ),
            ("/nudm-sdm/v2/x", vec![in_header, by_type], udm.clone()),
        ] {
            assert_eq!(send(uri, &headers, None).await.status, 201, "{uri}");
            let got = only(&at_own);
            assert_eq!(got.header.uri, "/nudm-sdm/v2/x");
            assert_eq!(header(&got, "3gpp-Sbi-Target-apiRoot"), Some(want));
        }

        // What is refused, and reaches no SCP.
        let list = "3gpp-Sbi-Discovery-target-plmn-list";
        let unknown = format!("http://nobody.{HOME_SEPP}/x/v1/y");
        let far = (
            "3gpp-Sbi-Scp-apiRoot",
            "https://scp.5gc.mnc002.mcc002.3gppnetwork.org",
        );
        for (uri, headers, status) in [
            ("/x/v1/y", vec![by_type], 400),
            ("/x/v1/y", vec![(list, "001-01")], 400),
            (
                "/x/v1/y",
                vec![(list, r#"[{"mcc":"002","mnc":"02"}]"#)],
                404,
            ),
            ("/x/v1/y", vec![far], 404),
            (unknown.as_str(), vec![by_type], 404),
        ] {
            let answer = send(uri, &headers, None).await;
            assert_eq!(
                answer.status, status,
                "{headers:?}: {:?}",
                answer.http.content
            );
        }
        // For a third PLMN: the receiving SEPP is not the way there.
        let third = vec![(
            list.to_string(),
            r#"[{"mcc":"002","mnc":"02"}]"#.to_string(),
        )];
        let answer = forward_via_n32f(node, "GET", "/x/v1/y", &third, None, None).await;
        assert_eq!(answer.unwrap().status, 400);
        assert!(at_own.lock().unwrap().is_empty());
    }
    let ctx = sepp_self();
    let mut context = ctx.write().unwrap();
    context.telescopic_port = None;
    context.set_serving_plmn_ids(Vec::new());
    context.node_remove_all();
}
