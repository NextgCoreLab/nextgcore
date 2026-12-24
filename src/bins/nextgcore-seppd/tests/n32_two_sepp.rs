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

use std::time::Duration;

use nextgcore_sbi::test_support::{NfProcess, NfSpawn};

use nextgcore_seppd::context::{sepp_self, SecurityCapability};
use nextgcore_seppd::jose::{b64url_decode, b64url_encode};
use nextgcore_seppd::n32_server::{
    forward_via_n32f, initiate_n32c_handshake, start_n32_listener, take_received_n32f_errors,
};
use nextgcore_seppd::prins::{protect_message, N32fErrorType};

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
        Self::spawn_inner(sender, prins, plmn, None).await
    }

    /// Spawn a peer SEPP that itself initiates the N32-c handshake
    /// towards `peer` ("fqdn=apiroot") at startup.
    async fn spawn_with_peer(sender: &str, prins: bool, plmn: &str, peer: &str) -> Self {
        Self::spawn_inner(sender, prins, plmn, Some(peer)).await
    }

    async fn spawn_inner(sender: &str, prins: bool, plmn: &str, peer: Option<&str>) -> Self {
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
                if let Some(peer) = peer {
                    cmd.args(["--peer-sepp", peer]);
                }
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
        context.init(16, 100);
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

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReconstructedJson {
    method: String,
    url: String,
    body: Option<String>,
    message_id: Option<String>,
}

#[tokio::test(flavor = "multi_thread")]
async fn two_sepp_n32_handshake_and_forwarding() {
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
        let b1 = ChildSepp::spawn("sepp-b1.example.com", true, "999:70").await;

        let outcome =
            initiate_n32c_handshake("sepp-b1.example.com", &b1.api_root(), Some(&a_root), None)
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
        // modificationsBlock is signed with the asymmetric ES256 key
        // (TS 33.501 §13.2.4.6), not the symmetric session key.
        assert_eq!(security.jws_cipher_suite, "ES256");
        // Peer learned our serving PLMN list (sent in the handshake)
        // and we learned the peer's (configured as 999:70 on the child)
        assert!(node.has_plmn_id(999, 70), "peer serving PLMNs not learned");

        // ------------------------------------------------------------------
        // Phase 2: full PRINS request + response round trip (TS 29.573
        // §6.2.4.2). The receiving SEPP (B1) unprotects the request, forwards
        // it to the target NF — here routed back to B1's own HTTP server via
        // 3gpp-Sbi-Target-apiRoot — then PRINS-protects the NF's HTTP response
        // as an N32fReformattedRspMsg and returns it; forward_via_n32f
        // unprotects that response. B1 exposes no /nudm-sdm resource, so it
        // answers 404 RESOURCE_NOT_FOUND: end-to-end proof that the request
        // path was reconstructed + forwarded and the response was PRINS-
        // protected, returned, and unprotected.
        // ------------------------------------------------------------------
        let body = serde_json::json!({
            "supi": "imsi-999700000000001",
            "nssai": {"sst": 1}
        });
        let headers = vec![
            ("content-type".to_string(), "application/json".to_string()),
            // Route the reconstructed request back to B1's own HTTP server.
            ("3gpp-Sbi-Target-apiRoot".to_string(), b1.api_root()),
        ];
        // Include a query string so the spec RequestLine (sepp-03,
        // scheme/authority/path/queryFragment) round-trips over real HTTP.
        let forward_url = "/nudm-sdm/v1/supi?supported-features=1";
        let (status, rsp_body) = forward_via_n32f(
            outcome.node_id,
            "POST",
            forward_url,
            &headers,
            Some(serde_json::to_vec(&body).unwrap().as_slice()),
            None,
        )
        .await
        .expect("N32-f forward round trip");
        // The unprotected response is the target NF's (B1's) answer to the
        // forwarded request.
        assert_eq!(status, 404, "unexpected N32-f response status: {rsp_body}");
        assert!(
            rsp_body.contains("RESOURCE_NOT_FOUND"),
            "expected forwarded 404 from target NF, got: {rsp_body}"
        );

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

        let outcome2 =
            initiate_n32c_handshake("sepp-b2.example.com", &b2.api_root(), Some(&a_root), None)
                .await
                .expect("TLS handshake should succeed");
        assert_eq!(
            outcome2.security,
            SecurityCapability::Tls,
            "TLS must be preferred"
        );

        let (status, rsp_body) = forward_via_n32f(
            outcome2.node_id,
            "GET",
            "/nnrf-disc/v1/nf-instances",
            &headers,
            None,
            None,
        )
        .await
        .expect("TLS-mode N32-f forward");
        // Issue #99, criterion 2: the receiving SEPP must FORWARD to the target
        // NF, not echo the reconstructed request back to us.
        //
        // This block used to assert the echo -- `rec.method == "GET"` and
        // `rec.url == "/nnrf-disc/v1/nf-instances"` -- i.e. it pinned the defect
        // as the expected behaviour. In TLS security mode roaming SBI traffic
        // therefore never traversed the SEPP-to-NF hop and no service request was
        // ever fulfilled, while this test stayed green.
        //
        // No target NF is reachable here and the URL is relative with no
        // `3gpp-Sbi-Target-apiRoot`, so the SEPP cannot resolve a target and
        // answers 400. That is the honest outcome of an ATTEMPTED forward, and it
        // is what distinguishes forwarding from echoing.
        assert_ne!(
            status, 200,
            "a TLS-mode N32-f message with no resolvable target must not succeed; \
             a 200 here means the request was echoed rather than forwarded"
        );
        assert!(
            serde_json::from_str::<ReconstructedJson>(&rsp_body)
                .map(|rec| rec.url != "/nnrf-disc/v1/nf-instances")
                .unwrap_or(true),
            "the response must not be the inbound reconstructed request, got {rsp_body}"
        );

        // ------------------------------------------------------------------
        // Phase 5: capability mismatch -> negotiation failure
        // ------------------------------------------------------------------
        configure_local_sepp(false, true); // we offer PRINS only; B2 has no PRINS
        let err = initiate_n32c_handshake(
            "sepp-b2-fail.example.com",
            &b2.api_root(),
            Some(&a_root),
            None,
        )
        .await
        .expect_err("mismatched capabilities must fail the handshake");
        assert!(
            err.contains("403"),
            "expected HTTP 403 negotiation failure, got: {err}"
        );

        // ------------------------------------------------------------------
        // Phase 6: reverse direction - peer SEPP initiates the handshake
        // toward us (exercises our responder path over real HTTP)
        // ------------------------------------------------------------------
        // Local caps are PRINS-only (from phase 5); B3 offers TLS+PRINS,
        // so our responder must select PRINS and complete exchange-params.
        let b3 = ChildSepp::spawn_with_peer(
            "sepp-b3.example.com",
            true,
            "999:72",
            &format!("sepp-a.example.com={a_root}"),
        )
        .await;

        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        let node_b3 = loop {
            let node = {
                let ctx = sepp_self();
                let context = ctx.read().unwrap();
                context.node_find_by_receiver("sepp-b3.example.com")
            };
            if let Some(node) = node {
                if node.n32f_security.is_some() {
                    break node;
                }
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "peer-initiated handshake never established"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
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
