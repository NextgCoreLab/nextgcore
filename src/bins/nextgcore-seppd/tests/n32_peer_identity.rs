//! Who a peer SEPP is on N32, through the real N32 listener over mutual TLS.
//!
//! The test process is the home SEPP: `start_n32_listener` with client
//! certificate verification, under the production SBI profile. The peers are
//! HTTP/2 clients with a certificate each from one CA. A target NF in this PLMN
//! counts what reaches it.
//!
//! - TS 29.573 §5.3.3.2.1: an N32-f connection in TLS mode belongs to the N32-c
//!   context of the SEPP its certificate names.
//! - TS 33.501 §5.9.3.2, §13.1.2: a peer SEPP represents only the PLMN IDs that
//!   are configured for it, and a PLMN ID belongs to one peer.
//! - PRINS mode: a message belongs to the context whose keys protect it.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nextgcore_sbi::client::{SbiClient, SbiClientConfig};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::security::{set_sbi_profile_override, SbiProfile};
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use nextgcore_sbi::test_support::{free_port, sbi_server_on_free_port_with};
use serde_json::{json, Value};

use nextgcore_seppd::context::{sepp_self, PlmnId, SecurityCapability, SeppNode};
use nextgcore_seppd::handshake_sm::HandshakeState;
use nextgcore_seppd::n32_server::{
    initiate_n32c_handshake, set_n32f_forward_policy, start_n32_listener, N32TlsConfig,
    N32fForwardPolicy,
};
use nextgcore_seppd::n32c_build::build_n32f_tls_message;
use nextgcore_seppd::n32c_handler::{self, SecParamExchReqData, SecParamExchRspData};
use nextgcore_seppd::peer_policy::PeerPolicy;
use nextgcore_seppd::prins::{self, PrinsContext};
use nextgcore_seppd::sbi_path::select_peer_for_target;

const HOME: &str = "sepp.home.example";
const A: &str = "sepp.a.example";
const B: &str = "sepp.b.example";
/// Has a certificate of the accepted CA, but no `--peer-plmn`.
const STRANGER: &str = "sepp.stranger.example";

/// The SEPP context, the profile and the forward policy are process-wide.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The exporter secret of the last TLS connection a client opened.
static LAST_EXPORTER: Mutex<Option<Vec<u8>>> = Mutex::new(None);

fn keep_exporter(_host: &str, secret: Vec<u8>) {
    *LAST_EXPORTER.lock().unwrap() = Some(secret);
}

/// A CA and the certificates it issues, in a directory removed on drop.
struct Pki {
    dir: PathBuf,
    ca: rcgen::Certificate,
    ca_key: rcgen::KeyPair,
}

impl Pki {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "seppd-peer-identity-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = params.self_signed(&ca_key).unwrap();
        std::fs::write(dir.join("ca.crt"), ca.pem()).unwrap();
        Self { dir, ca, ca_key }
    }

    fn path(&self, file: &str) -> String {
        self.dir.join(file).to_string_lossy().into_owned()
    }

    /// `(certificate, key)` paths of a certificate with these DNS names.
    fn issue(&self, names: &[&str]) -> (String, String) {
        let file = names.join("+");
        let (cert, key) = (
            self.path(&format!("{file}.crt")),
            self.path(&format!("{file}.key")),
        );
        if !Path::new(&cert).exists() {
            let pair = rcgen::KeyPair::generate().unwrap();
            let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
            let issued = rcgen::CertificateParams::new(names)
                .unwrap()
                .signed_by(&pair, &self.ca, &self.ca_key)
                .unwrap();
            std::fs::write(&key, pair.serialize_pem()).unwrap();
            std::fs::write(&cert, issued.pem()).unwrap();
        }
        (cert, key)
    }
}

impl Drop for Pki {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn plmn(mcc: u16, mnc: u16) -> PlmnId {
    PlmnId::new(mcc, mnc, 2)
}

/// Reset this SEPP: 999-70, with peer A for 001-01 and 001-02 and B for 002-02.
fn reset_home(profile: SbiProfile, prins: bool) {
    set_sbi_profile_override(profile);
    let ctx = sepp_self();
    let mut c = ctx.write().unwrap();
    c.init(16, 16);
    c.node_remove_all();
    c.set_sender(HOME);
    c.set_serving_plmn_ids(vec![plmn(999, 70)]);
    c.security_capability.tls = !prins;
    c.security_capability.prins = prins;
    c.peer_policy = PeerPolicy::new(
        &[
            (A.to_string(), plmn(1, 1)),
            (A.to_string(), plmn(1, 2)),
            (B.to_string(), plmn(2, 2)),
        ],
        &[plmn(999, 70)],
    )
    .unwrap();
}

fn node(fqdn: &str) -> Option<SeppNode> {
    sepp_self().read().unwrap().node_find_by_receiver(fqdn)
}

/// The home SEPP's N32 listener and a target NF behind it.
struct Home {
    pki: Pki,
    port: u16,
    target: String,
    hits: Arc<AtomicUsize>,
    _n32: SbiServer,
    _target: SbiServer,
}

impl Home {
    /// Production, with mutual TLS on every hop.
    async fn start(prins: bool) -> Self {
        reset_home(SbiProfile::Production, prins);
        let pki = Pki::new();
        let (cert, key) = pki.issue(&["localhost", HOME]);
        let hits = Arc::new(AtomicUsize::new(0));
        let (target_server, addr) = {
            let (cert, key) = (cert.clone(), key.clone());
            let seen = hits.clone();
            sbi_server_on_free_port_with(
                |addr| SbiServerConfig::new(addr).with_tls(key, cert),
                move |_req: SbiRequest| {
                    let seen = seen.clone();
                    async move {
                        seen.fetch_add(1, Ordering::SeqCst);
                        SbiResponse::with_status(204)
                    }
                },
            )
            .await
        };
        let mut policy = N32fForwardPolicy::new(
            SbiProfile::Production,
            Vec::new(),
            vec![format!("localhost:{}", addr.port())],
        );
        policy.tls.ca_cert = pki.path("ca.crt");
        policy.tls.client_cert = None;
        policy.tls.client_key = None;
        set_n32f_forward_policy(policy);
        let tls = N32TlsConfig {
            cert: Some(cert),
            key: Some(key),
            verify_client_cacert: Some(pki.path("ca.crt")),
            ..Default::default()
        };
        let (port, n32) = listen(Some(&tls)).await;
        Self {
            target: format!("https://localhost:{}", addr.port()),
            pki,
            port,
            hits,
            _n32: n32,
            _target: target_server,
        }
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    /// A client of the N32 listener whose certificate has these names.
    fn peer(&self, names: &[&str]) -> Peer {
        let (cert, key) = self.pki.issue(names);
        let mut config = SbiClientConfig::new("localhost", self.port)
            .with_request_timeout(Duration::from_secs(10))
            .with_https();
        config.ca_cert = Some(self.pki.path("ca.crt"));
        config.client_cert = Some(cert);
        config.client_key = Some(key);
        config.pool_size = 1;
        Peer(SbiClient::new(config))
    }
}

/// The N32 listener on a free port (#1497: a probed port can be lost).
async fn listen(tls: Option<&N32TlsConfig>) -> (u16, SbiServer) {
    for _ in 0..5 {
        let port = free_port();
        if let Ok(server) = start_n32_listener("127.0.0.1", port, tls).await {
            return (port, server);
        }
    }
    panic!("the N32 listener did not start");
}

struct Peer(SbiClient);

impl Peer {
    async fn post(&self, path: &str, body: Value) -> (u16, Value) {
        let mut request = SbiRequest::post(path);
        request.http.set_content(body.to_string());
        request.http.set_header("Content-Type", "application/json");
        let response = self.0.send_request(request).await.expect("N32 request");
        let body = response.http.content.unwrap_or_default();
        (
            response.status,
            serde_json::from_str(&body).unwrap_or(Value::Null),
        )
    }

    /// N32-c exchange-capability as `sender`, claiming `plmns`.
    async fn negotiate(&self, sender: &str, plmns: Value) -> (u16, Value) {
        let mut body = json!({
            "sender": sender,
            "supportedSecCapabilityList": ["TLS", "PRINS"],
        });
        if !plmns.is_null() {
            body["plmnIdList"] = plmns;
        }
        self.post("/n32c-handshake/v1/exchange-capability", body)
            .await
    }

    /// An N32-f message in TLS mode for `target` that states `sender`.
    async fn send_tls(&self, target: &str, sender: Option<&str>) -> (u16, Value) {
        let mut headers = vec![("3gpp-Sbi-Target-apiRoot".to_string(), target.to_string())];
        if let Some(sender) = sender {
            headers.push(("3gpp-sbi-sender-sepp".to_string(), sender.to_string()));
        }
        let msg = build_n32f_tls_message("GET", "/nudm-sdm/v2/x/am-data", &headers, None);
        self.post(
            "/n32f-forward/v1/n32f-process",
            serde_json::to_value(msg).unwrap(),
        )
        .await
    }

    /// The whole PRINS handshake as `fqdn`; the peer's side of the context.
    async fn establish_prins(&self, fqdn: &str) -> PrinsContext {
        nextgcore_sbi::client::register_tls_exporter_hook(keep_exporter);
        let (status, body) = self.negotiate(fqdn, Value::Null).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["selectedSecCapability"], "PRINS");
        let secret = LAST_EXPORTER.lock().unwrap().take().expect("TLS exporter");
        let request = SecParamExchReqData {
            sender: Some(fqdn.to_string()),
            n32f_context_id: prins::generate_n32f_context_id(),
            jwe_cipher_suite_list: vec!["A256GCM".to_string()],
            jws_cipher_suite_list: vec!["ES256".to_string()],
            protection_policy_info: Some(n32c_handler::local_protection_policy()),
            sec_profiles: None,
            ipx_provider_sec_info_list: n32c_handler::local_ipx_provider_sec_info(fqdn),
            sender_api_root: None,
        };
        let (status, body) = self
            .post(
                "/n32c-handshake/v1/exchange-params",
                serde_json::to_value(&request).unwrap(),
            )
            .await;
        assert_eq!(status, 200, "{body}");
        let answer: SecParamExchRspData = serde_json::from_value(body).unwrap();
        // Derive the initiator's side of the keys from this connection.
        n32c_handler::set_n32c_tls_exporter_secret(HOME, secret);
        let mut home = SeppNode::new(0, HOME);
        n32c_handler::handle_exchange_params_response(&mut home, &request, &answer).unwrap();
        let security = home.n32f_security.unwrap();
        let mut ctx = PrinsContext::new(
            security.local_context_id,
            security.peer_context_id,
            security.key_material,
            security.role,
            security.kid,
            fqdn,
        );
        ctx.profiles = security.enc_profiles;
        ctx.local_signing_key = prins::local_signing_key();
        ctx
    }

    async fn send_prins(&self, ctx: &PrinsContext, target: &str) -> (u16, Value) {
        let headers = [("3gpp-Sbi-Target-apiRoot".to_string(), target.to_string())];
        let msg =
            prins::protect_message(ctx, "GET", "/nudm-sdm/v2/x/am-data", &headers, None).unwrap();
        self.post(
            "/n32f-forward/v1/n32f-process",
            serde_json::to_value(msg).unwrap(),
        )
        .await
    }
}

fn claim(plmns: &[(&str, &str)]) -> Value {
    plmns
        .iter()
        .map(|(mcc, mnc)| json!({"mcc": mcc, "mnc": mnc}))
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_n32f_message_in_tls_mode_comes_from_the_sepp_of_the_certificate() {
    let _one = ONE_AT_A_TIME.lock().await;
    let home = Home::start(false).await;
    let (a, b) = (home.peer(&[A]), home.peer(&[B]));

    // Before its handshake a peer has no context.
    let (status, body) = a.send_tls(&home.target, Some(A)).await;
    assert_eq!((status, &body["cause"]), (403, &json!("CONTEXT_NOT_FOUND")));

    // B connects first; it is a peer without ever being dialled.
    let (status, body) = b.negotiate(B, claim(&[("002", "02")])).await;
    assert_eq!(status, 200, "{body}");
    // A has a certificate and a configuration, but still no context: neither
    // its own name nor B's gets it one.
    for stated in [Some(A), Some(B), None] {
        let (status, body) = a.send_tls(&home.target, stated).await;
        assert_eq!(status, 403, "{stated:?}: {body}");
        assert_eq!(body["cause"], "CONTEXT_NOT_FOUND", "{stated:?}");
    }
    let (status, body) = a.negotiate(A, claim(&[("001", "01")])).await;
    assert_eq!(status, 200, "{body}");
    // With a context of its own, A is still not B.
    let (status, body) = a.send_tls(&home.target, Some(B)).await;
    assert_eq!((status, &body["cause"]), (403, &json!("CONTEXT_NOT_FOUND")));
    assert_eq!(home.hits(), 0, "nothing refused was forwarded");

    // As itself, stated or not, each one is served.
    for (peer, stated) in [(&a, Some(A)), (&a, None), (&b, Some(B))] {
        let (status, body) = peer.send_tls(&home.target, stated).await;
        assert_eq!(status, 204, "{stated:?}: {body}");
    }
    assert_eq!(home.hits(), 3);

    // One certificate for two SEPPs: the stated name chooses between them.
    let both = home.peer(&[A, B]);
    assert_eq!(both.send_tls(&home.target, None).await.0, 403);
    assert_eq!(both.send_tls(&home.target, Some(B)).await.0, 204);
    assert_eq!(home.hits(), 4);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_peer_sepp_represents_only_its_configured_plmns() {
    let _one = ONE_AT_A_TIME.lock().await;
    let home = Home::start(false).await;
    let (a, b) = (home.peer(&[A]), home.peer(&[B]));

    // Not configured: refused, and no peer entry is taken.
    let stranger = home.peer(&[STRANGER]);
    for plmns in [claim(&[("003", "03")]), Value::Null] {
        let (status, body) = stranger.negotiate(STRANGER, plmns).await;
        assert_eq!(status, 403, "{body}");
        assert_eq!(body["cause"], "NEGOTIATION_NOT_ALLOWED");
    }
    assert!(node(STRANGER).is_none());

    let (status, body) = a.negotiate(A, claim(&[("001", "01")])).await;
    assert_eq!(status, 200, "{body}");
    // A PLMN of B, of this SEPP, or of nobody: refused, and A keeps what it had.
    for other in [("002", "02"), ("999", "70"), ("003", "03"), ("001", "001")] {
        let (status, body) = a.negotiate(A, claim(&[("001", "01"), other])).await;
        assert_eq!(status, 403, "{other:?}: {body}");
        assert_eq!(body["cause"], "NEGOTIATION_NOT_ALLOWED");
        assert!(!body.to_string().contains(B), "does not name the holder");
    }
    let (status, body) = a.negotiate(A, claim(&[("1", "01")])).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["cause"], "OPTIONAL_IE_INCORRECT");
    let kept = node(A).unwrap();
    assert_eq!(kept.plmn_ids, [plmn(1, 1)]);
    assert_eq!(kept.handshake_state, HandshakeState::Established);

    // Without a claim the configured list is bound.
    let (status, body) = b.negotiate(B, Value::Null).await;
    assert_eq!(status, 200, "{body}");
    for (target, peer) in [
        ("udm.5gc.mnc001.mcc001.3gppnetwork.org", A),
        ("udm.5gc.mnc002.mcc002.3gppnetwork.org", B),
    ] {
        assert_eq!(select_peer_for_target(target).unwrap().receiver, peer);
    }
}

/// PRINS mode: B protects a message with its own keys and puts A's
/// n32fContextId in it. It is refused, and A's context still works.
#[tokio::test(flavor = "multi_thread")]
async fn a_prins_message_belongs_to_the_context_whose_keys_protect_it() {
    let _one = ONE_AT_A_TIME.lock().await;
    let home = Home::start(true).await;
    let (a, b) = (home.peer(&[A]), home.peer(&[B]));
    let a_ctx = a.establish_prins(A).await;
    let b_ctx = b.establish_prins(B).await;

    let (status, body) = a.send_prins(&a_ctx, &home.target).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(home.hits(), 1);

    let mut as_a = b_ctx.clone();
    as_a.peer_context_id = a_ctx.peer_context_id.clone();
    for _ in 0..3 {
        let (status, body) = b.send_prins(&as_a, &home.target).await;
        assert_eq!(status, 400, "{body}");
        assert_eq!(body["cause"], "INTEGRITY_CHECK_FAILED");
    }
    assert_eq!(home.hits(), 1, "nothing refused was forwarded");

    for (peer, ctx) in [(&a, &a_ctx), (&b, &b_ctx)] {
        let (status, body) = peer.send_prins(ctx, &home.target).await;
        assert_eq!(status, 200, "{body}");
    }
    assert_eq!(home.hits(), 3);
}

/// Dialling a peer: its certificate must name the configured SEPP, and its
/// answer may list only the configured PLMN IDs.
#[tokio::test(flavor = "multi_thread")]
async fn a_dialled_peer_is_the_configured_sepp_with_the_configured_plmns() {
    let _one = ONE_AT_A_TIME.lock().await;
    reset_home(SbiProfile::Production, false);
    let pki = Pki::new();
    let (client_cert, client_key) = pki.issue(&[HOME]);
    let tls = N32TlsConfig {
        client_cert: Some(client_cert),
        client_key: Some(client_key),
        ca_cert: Some(pki.path("ca.crt")),
        ..Default::default()
    };
    // Every case has a server that says it is A.
    for (names, plmns, wanted) in [
        (&["localhost", A][..], claim(&[("001", "02")]), None),
        (&[A], Value::Null, None),
        // Issued for the dialled host and for B, not for A.
        (&["localhost", B], claim(&[("001", "01")]), Some(vec![A, B])),
        (
            &[A],
            claim(&[("001", "01"), ("002", "02")]),
            Some(vec!["002-02", "--peer-plmn"]),
        ),
    ] {
        sepp_self().read().unwrap().node_remove_all();
        let (cert, key) = pki.issue(names);
        let mut answer = json!({ "sender": A, "selectedSecCapability": "TLS" });
        if !plmns.is_null() {
            answer["plmnIdList"] = plmns;
        }
        let (_server, addr) = sbi_server_on_free_port_with(
            |addr| SbiServerConfig::new(addr).with_tls(key, cert),
            move |_req: SbiRequest| {
                let answer = answer.clone();
                async move { SbiResponse::ok().with_json_body(&answer).unwrap() }
            },
        )
        .await;
        let root = format!("https://localhost:{}", addr.port());
        let outcome = initiate_n32c_handshake(A, &root, None, Some(&tls)).await;
        match wanted {
            None => {
                let outcome = outcome.expect("the configured peer");
                assert_eq!(outcome.security, SecurityCapability::Tls);
                assert!(!node(A).unwrap().plmn_ids.is_empty());
            }
            Some(texts) => {
                let err = outcome.expect_err("refused");
                for text in texts {
                    assert!(err.contains(text), "{names:?}: {text} in: {err}");
                }
                let kept = node(A).unwrap();
                assert_ne!(kept.handshake_state, HandshakeState::Established);
                assert!(kept.plmn_ids.is_empty(), "nothing of the answer is stored");
            }
        }
    }
}

/// The dev profile without certificates, as the lab stacks run it: a peer with
/// no `--peer-plmn` is taken by its word, but not for a PLMN ID that another
/// peer has, whether by configuration or by an earlier handshake.
#[tokio::test(flavor = "multi_thread")]
async fn dev_without_certificates_takes_a_peer_by_its_word() {
    let _one = ONE_AT_A_TIME.lock().await;
    reset_home(SbiProfile::Dev, false);
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = hits.clone();
    let (_target, addr) =
        sbi_server_on_free_port_with(SbiServerConfig::new, move |_req: SbiRequest| {
            let seen = seen.clone();
            async move {
                seen.fetch_add(1, Ordering::SeqCst);
                SbiResponse::with_status(204)
            }
        })
        .await;
    set_n32f_forward_policy(N32fForwardPolicy::new(
        SbiProfile::Dev,
        Vec::new(),
        Vec::new(),
    ));
    let (port, _n32) = listen(None).await;
    let lab = Peer(SbiClient::new(SbiClientConfig::new("127.0.0.1", port)));
    let target = format!("http://{addr}");

    let first = "sepp.lab-1.example";
    let (status, body) = lab.negotiate(first, claim(&[("003", "03")])).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(lab.send_tls(&target, Some(first)).await.0, 204);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    for (mcc, mnc) in [("003", "03"), ("003", "003"), ("001", "01"), ("999", "70")] {
        let second = "sepp.lab-2.example";
        let (status, body) = lab.negotiate(second, claim(&[(mcc, mnc)])).await;
        assert_eq!(status, 403, "{mcc}-{mnc}: {body}");
        assert_eq!(body["cause"], "NEGOTIATION_NOT_ALLOWED");
        assert_eq!(lab.send_tls(&target, Some(second)).await.0, 403);
    }
    // A configured peer is held to its list in dev too.
    assert_eq!(lab.negotiate(A, claim(&[("004", "04")])).await.0, 403);
    // No certificate and no name: nobody.
    assert_eq!(lab.send_tls(&target, None).await.0, 403);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    let owner = select_peer_for_target("udm.5gc.mnc003.mcc003.3gppnetwork.org").unwrap();
    assert_eq!(owner.receiver, first);
}
