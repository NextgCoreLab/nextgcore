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
//! - TS 33.501 §5.9.3.2, §13.4.1.2.2: a message is of a PLMN of the SEPP that
//!   sends it, by its access token and its `3gpp-Sbi-Originating-Network-Id`.
//! - TS 33.501 §5.9.3.2: an N32-f error report is about a context of its sender.
//! - PRINS mode: a message belongs to the context whose keys protect it, and only
//!   a protected message is an answer of the target NF (TS 33.501 §5.9.3.3).

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nextgcore_sbi::client::{SbiClient, SbiClientConfig};
use nextgcore_sbi::crl_fetch::CrlFetcher;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::revocation::Revocation;
use nextgcore_sbi::security::{set_sbi_profile_override, SbiProfile};
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use nextgcore_sbi::test_support::{free_port, refused_port, sbi_server_on_free_port_with};
use serde_json::{json, Value};

use nextgcore_seppd::context::{sepp_self, PlmnId, SecurityCapability, SeppNode};
use nextgcore_seppd::handshake_sm::HandshakeState;
use nextgcore_seppd::n32_server::{
    configure_peer, forward_via_n32f, initiate_n32c_handshake, renew_context, set_n32_client_tls,
    set_n32f_forward_policy, start_n32_listener, start_sbi_server, take_received_n32f_errors,
    HandshakeError, N32TlsConfig, N32fForwardPolicy,
};
use nextgcore_seppd::n32c_handler::{self, IeType, SecParamExchReqData, SecParamExchRspData};
use nextgcore_seppd::peer_link::keep_established;
use nextgcore_seppd::peer_policy::PeerPolicy;
use nextgcore_seppd::prins::{self, PrinsContext};
use nextgcore_seppd::protection_policy;
use nextgcore_seppd::rate_limit::{render_metrics, set_limits, Limits};
use nextgcore_seppd::sbi_path::{build_prins_context, select_peer_for_target};

const HOME: &str = "sepp.home.example";
const A: &str = "sepp.a.example";
const B: &str = "sepp.b.example";
/// Has a certificate of the accepted CA, but no `--peer-plmn`.
const STRANGER: &str = "sepp.stranger.example";

const NO_LIMIT: Limits = Limits { peer: 0, total: 0 };

/// The SEPP context, the profile and the forward policy are process-wide.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// A CA and the certificates it issues, in a directory removed on drop.
struct Pki {
    dir: PathBuf,
    ca: rcgen::Certificate,
    ca_key: rcgen::KeyPair,
    /// Where the certificates say that the list of this CA is.
    lists_at: Option<rcgen::CrlDistributionPoint>,
}

impl Pki {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let number = NEXT.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "seppd-peer-identity-{}-{number}",
            std::process::id(),
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, format!("test CA {number}"));
        let ca = params.self_signed(&ca_key).unwrap();
        std::fs::write(dir.join("ca.crt"), ca.pem()).unwrap();
        Self {
            dir,
            ca,
            ca_key,
            lists_at: None,
        }
    }

    /// A CA whose certificates have its list at `url`.
    fn with_lists_at(url: String) -> Self {
        let mut pki = Self::new();
        pki.lists_at = Some(rcgen::CrlDistributionPoint { uris: vec![url] });
        pki
    }

    fn path(&self, file: &str) -> String {
        self.dir.join(file).to_string_lossy().into_owned()
    }

    /// `(certificate, key)` paths of a certificate with these DNS names, and URNs.
    fn issue(&self, names: &[&str]) -> (String, String) {
        let file = names.join("+");
        let (cert, key) = (
            self.path(&format!("{file}.crt")),
            self.path(&format!("{file}.key")),
        );
        if !Path::new(&cert).exists() {
            let pair = rcgen::KeyPair::generate().unwrap();
            let number = serial(names);
            let (urns, names): (Vec<String>, Vec<String>) = names
                .iter()
                .map(|n| n.to_string())
                .partition(|n| n.starts_with("urn:"));
            let mut params = rcgen::CertificateParams::new(names).unwrap();
            for urn in urns {
                let urn = rcgen::SanType::URI(urn.try_into().unwrap());
                params.subject_alt_names.push(urn);
            }
            params.serial_number = Some(number);
            params.crl_distribution_points = self.lists_at.iter().cloned().collect();
            let issued = params.signed_by(&pair, &self.ca, &self.ca_key).unwrap();
            std::fs::write(&key, pair.serialize_pem()).unwrap();
            std::fs::write(&cert, issued.pem()).unwrap();
        }
        (cert, key)
    }
}

/// The serial number of the certificate with these names.
fn serial(names: &[&str]) -> rcgen::SerialNumber {
    let names = names.join("+");
    rcgen::SerialNumber::from_slice(&names.as_bytes()[..names.len().min(20)])
}

impl Pki {
    /// The revocation list of this CA, naming the certificate with `names`.
    fn revoke(&self, names: &[&str]) -> Revocation {
        self.revoke_all(&[names])
    }

    /// The same for several certificates.
    fn revoke_all(&self, certificates: &[&[&str]]) -> Revocation {
        let revoked = certificates.iter().map(|names| rcgen::RevokedCertParams {
            serial_number: serial(names),
            revocation_time: rcgen::date_time_ymd(2020, 1, 1),
            reason_code: None,
            invalidity_date: None,
        });
        let list = rcgen::CertificateRevocationListParams {
            this_update: rcgen::date_time_ymd(2020, 1, 1),
            next_update: rcgen::date_time_ymd(2090, 1, 1),
            crl_number: rcgen::SerialNumber::from(1),
            issuing_distribution_point: None,
            revoked_certs: revoked.collect(),
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        }
        .signed_by(&self.ca, &self.ca_key)
        .unwrap();
        let path = self.path("ca.crl");
        std::fs::write(&path, list.pem().unwrap()).unwrap();
        Revocation {
            path: Some(path),
            lenient: false,
            fetcher: None,
        }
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
    set_limits(NO_LIMIT, NO_LIMIT);
    set_sbi_profile_override(profile);
    let ctx = sepp_self();
    let mut c = ctx.write().unwrap();
    c.init(16, 16);
    c.node_remove_all();
    c.set_sender(HOME);
    c.set_serving_plmn_ids(vec![plmn(999, 70)]);
    c.originating_plmn = None;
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
    /// The headers of the last request the target NF got.
    last: Arc<Mutex<HashMap<String, String>>>,
    /// The connections its requests came on.
    connections: Arc<Mutex<HashSet<SocketAddr>>>,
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
        let last = Arc::new(Mutex::new(HashMap::new()));
        let connections = Arc::new(Mutex::new(HashSet::new()));
        let (target_server, addr) = {
            let (cert, key) = (cert.clone(), key.clone());
            let (seen, last) = (hits.clone(), last.clone());
            let connections = connections.clone();
            sbi_server_on_free_port_with(
                |addr| SbiServerConfig::new(addr).with_tls(key, cert),
                move |req: SbiRequest| {
                    let seen = seen.clone();
                    *last.lock().unwrap() = req.http.headers.clone().into_iter().collect();
                    connections.lock().unwrap().extend(req.peer_addr);
                    async move {
                        seen.fetch_add(1, Ordering::SeqCst);
                        let answer = match req.http.get_header("x-to") {
                            Some(to) => SbiResponse::with_status(307).with_header("Location", to),
                            None => SbiResponse::with_status(204),
                        };
                        answer.with_header(CLIENT_CERT, "Hash=1")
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
            last,
            connections,
            _n32: n32,
            _target: target_server,
        }
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    /// The originating network the target NF last saw.
    fn originating(&self) -> Option<String> {
        originating(&self.last.lock().unwrap())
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
        Peer(
            SbiClient::new(config)
                .without_redirects()
                .without_overload_shedding()
                .with_tls_exporter_secret(),
        )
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

/// The home SEPP's consumer SBI server, and an NF of this PLMN as its client.
async fn consumer() -> (SbiServer, SbiClient) {
    for _ in 0..5 {
        let at = std::net::SocketAddr::from(([127, 0, 0, 1], free_port()));
        if let Ok(server) = start_sbi_server(SbiServerConfig::new(at)).await {
            let nf = SbiClient::new(SbiClientConfig::new("127.0.0.1", at.port()));
            return (server, nf.without_overload_shedding());
        }
    }
    panic!("the consumer SBI server did not start");
}

struct Peer(SbiClient);

impl Peer {
    /// A client of the N32 listener on `port` with a certificate of `issuer`;
    /// the listener's own certificate is of `server_pki`.
    fn of(issuer: &Pki, names: &[&str], port: u16, server_pki: &Pki) -> Self {
        let (cert, key) = issuer.issue(names);
        let mut config = SbiClientConfig::new("localhost", port)
            .with_request_timeout(Duration::from_secs(10))
            .with_https();
        config.ca_cert = Some(server_pki.path("ca.crt"));
        config.client_cert = Some(cert);
        config.client_key = Some(key);
        Self(SbiClient::new(config))
    }

    /// The status of an exchange-capability, or `None` when TLS refuses it.
    async fn try_negotiate(&self, sender: &str) -> Option<u16> {
        let mut request = SbiRequest::post("/n32c-handshake/v1/exchange-capability");
        let body = json!({ "sender": sender, "supportedSecCapabilityList": ["TLS"] });
        request.http.set_content(body.to_string());
        request.http.set_header("Content-Type", "application/json");
        self.0.send_request(request).await.ok().map(|r| r.status)
    }

    async fn post(&self, path: &str, body: Value) -> (u16, Value) {
        let mut request = SbiRequest::post(path);
        request.http.set_content(body.to_string());
        request.http.set_header("Content-Type", "application/json");
        self.send(request).await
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

    /// An SBI request in TLS mode for `target`; `Via` names `sender`.
    async fn send_tls(&self, target: &str, sender: Option<&str>) -> (u16, Value) {
        self.send_tls_with(target, sender, &[]).await
    }

    async fn send_tls_with(
        &self,
        target: &str,
        sender: Option<&str>,
        extra: &[(String, String)],
    ) -> (u16, Value) {
        let mut request = SbiRequest::get("/nudm-sdm/v2/x/am-data");
        request.http.set_header("3gpp-Sbi-Target-apiRoot", target);
        if let Some(sender) = sender {
            let via = format!("2.0 SEPP-{sender}");
            request.http.set_header("Via", via);
        }
        for (name, value) in extra {
            request.http.append_header(name, value);
        }
        self.send(request).await
    }

    async fn send(&self, request: SbiRequest) -> (u16, Value) {
        let response = self.0.send_request(request).await.expect("N32 request");
        let body = response.http.content.unwrap_or_default();
        (
            response.status,
            serde_json::from_str(&body).unwrap_or(Value::Null),
        )
    }

    /// The whole PRINS handshake as `fqdn`; the peer's side of the context.
    async fn establish_prins(&self, fqdn: &str) -> PrinsContext {
        let policy = protection_policy::local_protection_policy();
        self.establish_prins_with(fqdn, Some(policy)).await
    }

    async fn establish_prins_with(
        &self,
        fqdn: &str,
        policy: Option<n32c_handler::ProtectionPolicy>,
    ) -> PrinsContext {
        let (status, body) = self.negotiate(fqdn, Value::Null).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["selectedSecCapability"], "PRINS");
        let request = SecParamExchReqData {
            sender: Some(fqdn.to_string()),
            n32f_context_id: prins::generate_n32f_context_id(),
            jwe_cipher_suite_list: vec!["A256GCM".to_string()],
            jws_cipher_suite_list: vec!["ES256".to_string()],
            protection_policy_info: policy,
            sec_profiles: None,
            ipx_provider_sec_info_list: None,
        };
        let mut http = SbiRequest::post("/n32c-handshake/v1/exchange-params");
        http.http
            .set_content(serde_json::to_string(&request).unwrap());
        http.http.set_header("Content-Type", "application/json");
        let answer = self.0.send_request(http).await.unwrap();
        assert_eq!(answer.status, 200, "{:?}", answer.http.content);
        // The initiator's side of the keys comes from this connection.
        let secret = answer.tls_exporter_secret.expect("TLS exporter");
        let answer: SecParamExchRspData =
            serde_json::from_str(&answer.http.content.unwrap()).unwrap();
        let mut home = SeppNode::new(0, HOME);
        n32c_handler::handle_exchange_params_response(
            &mut home,
            &request,
            &answer,
            Some(secret.as_bytes()),
        )
        .unwrap();
        let security = home.n32f_security.unwrap();
        let mut ctx = PrinsContext::new(
            security.local_context_id,
            security.peer_context_id,
            security.key_material,
            security.role,
            security.kid,
            fqdn,
        );
        ctx.peer_verifying_keys = security.verifying_keys;
        ctx
    }

    async fn send_prins(&self, ctx: &PrinsContext, target: &str) -> (u16, Value) {
        self.send_prins_with(ctx, target, &[]).await
    }

    async fn send_prins_with(
        &self,
        ctx: &PrinsContext,
        target: &str,
        extra: &[(String, String)],
    ) -> (u16, Value) {
        let url = format!("{target}/nudm-sdm/v2/x/am-data");
        let msg = prins::protect_message(ctx, "GET", &url, extra, None).unwrap();
        self.post(
            "/n32f-forward/v1/n32f-process",
            serde_json::to_value(msg).unwrap(),
        )
        .await
    }
}

const ORIGINATING: &str = "3gpp-Sbi-Originating-Network-Id";
const CLIENT_CERT: &str = "x-forwarded-client-cert";

fn originating(headers: &HashMap<String, String>) -> Option<String> {
    headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(ORIGINATING))
        .map(|(_, value)| value.clone())
}

fn header(name: &str, value: &str) -> Vec<(String, String)> {
    vec![(name.to_string(), value.to_string())]
}

/// An `Authorization` header whose token has these claims. The SEPP does not
/// verify the signature; the target NF does.
fn token(claims: Value) -> Vec<(String, String)> {
    let part = |v: &str| nextgcore_seppd::jose::b64url_encode(v.as_bytes());
    let jwt = format!(
        "{}.{}.{}",
        part(r#"{"alg":"ES256"}"#),
        part(&claims.to_string()),
        part("signature")
    );
    header("Authorization", &format!("Bearer {jwt}"))
}

/// Messages of peer B (002-02) with the cause each is refused with.
fn foreign_to_b() -> Vec<(Vec<(String, String)>, &'static str)> {
    let mut two_names = header(ORIGINATING, "002-02");
    two_names.extend(header("3GPP-SBI-ORIGINATING-NETWORK-ID", "001-01"));
    let twice = |one: &str, other: &str| {
        let both = [header(ORIGINATING, one), header(ORIGINATING, other)].concat();
        (both, "ORIGINATING_NETWORK_ID_MISMATCH")
    };
    vec![
        (
            token(json!({"consumerPlmnId": {"mcc": "001", "mnc": "01"}})),
            "PLMNID_MISMATCH",
        ),
        (
            token(json!({"consumerPlmnId": {"mcc": "999", "mnc": "70"}})),
            "PLMNID_MISMATCH",
        ),
        (
            token(json!({"consumerSnpnId": {"mcc": "002", "mnc": "02", "nid": "00000000001"}})),
            "SNPNID_MISMATCH",
        ),
        (header("authorization", "Bearer x"), "PLMNID_MISMATCH"),
        (
            header(ORIGINATING, "001-01"),
            "ORIGINATING_NETWORK_ID_MISMATCH",
        ),
        (
            header(ORIGINATING, "999-70"),
            "ORIGINATING_NETWORK_ID_MISMATCH",
        ),
        (
            header(ORIGINATING, "nowhere"),
            "ORIGINATING_NETWORK_ID_MISMATCH",
        ),
        (two_names, "ORIGINATING_NETWORK_ID_MISMATCH"),
        twice("001-01", "002-02"),
        twice("002-02", "001-01"),
        twice("002-02", "002-02"),
        (
            header(ORIGINATING, "002-02, 001-01"),
            "ORIGINATING_NETWORK_ID_MISMATCH",
        ),
        (
            header(ORIGINATING, "002-02-00000000001"),
            "ORIGINATING_NETWORK_ID_MISMATCH",
        ),
    ]
}

/// Messages that are B's own.
fn own_to_b() -> Vec<Vec<(String, String)>> {
    vec![
        token(json!({"consumerPlmnId": {"mcc": "002", "mnc": "02"}})),
        token(json!({"sub": "no consumer PLMN"})),
        header(ORIGINATING, "002-02"),
        header(ORIGINATING, "002-02; src: SEPP-sepp.b.example"),
        Vec::new(),
    ]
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

/// A message in the JSON form that seppd used in TLS mode before it sent the
/// request itself is refused, and reaches no NF.
#[tokio::test(flavor = "multi_thread")]
async fn a_wrapped_request_of_an_older_seppd_is_refused() {
    let _one = ONE_AT_A_TIME.lock().await;
    let home = Home::start(false).await;
    let (a, b) = (home.peer(&[A]), home.peer(&[B]));
    assert_eq!(a.negotiate(A, Value::Null).await.0, 200);
    let message = json!({
        "requestLine": {
            "method": "POST", "url": "/nudm-uecm/v1/x/registrations", "protocol": "HTTP/2",
        },
        "header": [
            { "name": "3gpp-Sbi-Target-apiRoot", "value": home.target },
            { "name": "3gpp-sbi-sender-sepp", "value": A },
        ],
        "payload": "e30",
    });
    let path = "/n32f-forward/v1/n32f-process";
    let (status, body) = a.post(path, message.clone()).await;
    assert_eq!(
        (status, &body["cause"]),
        (400, &json!("INVALID_MSG_FORMAT"))
    );
    assert!(
        body["detail"].as_str().unwrap().contains("upgraded"),
        "{body}"
    );
    // Without a context it gets the answer of any other message.
    let (status, body) = b.post(path, message).await;
    assert_eq!((status, &body["cause"]), (403, &json!("CONTEXT_NOT_FOUND")));
    assert_eq!(home.hits(), 0, "nothing was forwarded");
}

/// TLS mode: the target NF is one of this PLMN, whether the header or the
/// request URI names it. A PRINS context does not admit a request in TLS mode.
#[tokio::test(flavor = "multi_thread")]
async fn a_tls_message_goes_to_a_target_of_this_plmn() {
    let _one = ONE_AT_A_TIME.lock().await;
    let home = Home::start(false).await;
    let a = home.peer(&[A]);
    assert_eq!(a.negotiate(A, Value::Null).await.0, 200);
    for target in [
        "https://udm.5gc.mnc001.mcc001.3gppnetwork.org",
        "https://127.0.0.1:1",
        &home.target.replace("https", "http"),
        &format!("{0}, {0}", home.target),
    ] {
        let (status, body) = a.send_tls(target, None).await;
        assert_eq!(status, 400, "{target}: {body}");
    }
    // The peer did not say that it supports the header, so the authority of the
    // request URI counts when the header is missing.
    for (target, wanted) in [
        (home.target.as_str(), 204),
        ("https://udm.5gc.mnc001.mcc001.3gppnetwork.org", 400),
    ] {
        let request = SbiRequest::get(format!("{target}/nudm-sdm/v2/x/am-data"));
        let (status, body) = a.send(request).await;
        assert_eq!(status, wanted, "{target}: {body}");
    }
    assert_eq!(home.hits(), 1);
    let mut peer = node(A).unwrap();
    peer.target_apiroot_supported = true;
    sepp_self().read().unwrap().node_update(&peer);
    let request = SbiRequest::get(format!("{}/nudm-sdm/v2/x/am-data", home.target));
    let (status, body) = a.send(request).await;
    assert_eq!(
        (status, &body["cause"]),
        (400, &json!("MANDATORY_IE_MISSING"))
    );

    peer.negotiated_security_scheme = SecurityCapability::Prins;
    sepp_self().read().unwrap().node_update(&peer);
    let (status, body) = a.send_tls(&home.target, None).await;
    assert_eq!((status, &body["cause"]), (403, &json!("CONTEXT_NOT_FOUND")));
    assert_eq!(home.hits(), 1);
}

/// The certificate of a client on some connection of the peer does not reach the
/// target NF, and the one in an answer does not reach the peer.
#[tokio::test(flavor = "multi_thread")]
async fn the_client_certificate_of_another_connection_is_not_relayed() {
    let _one = ONE_AT_A_TIME.lock().await;
    let sent = [header(CLIENT_CERT, "Hash=1"), header("X-Other", "1")].concat();
    for prins in [false, true] {
        let home = Home::start(prins).await;
        let a = home.peer(&[A]);
        if prins {
            let ctx = a.establish_prins(A).await;
            let (status, body) = a.send_prins_with(&ctx, &home.target, &sent).await;
            assert_eq!(status, 200, "{body}");
        } else {
            assert_eq!(a.negotiate(A, Value::Null).await.0, 200);
            let mut request = SbiRequest::get("/nudm-sdm/v2/x/am-data");
            request
                .http
                .set_header("3gpp-Sbi-Target-apiRoot", &home.target);
            for (name, value) in &sent {
                request.http.set_header(name, value);
            }
            let answer = a.0.send_request(request).await.unwrap();
            assert_eq!(answer.status, 204);
            assert_eq!(answer.http.get_header(CLIENT_CERT), None);
        }
        let last = home.last.lock().unwrap();
        assert!(last.contains_key("x-other"), "{last:?}");
        assert!(!last.contains_key(CLIENT_CERT), "{last:?}");
    }
}

/// A redirect of the target NF goes back over N32-f. The request that the
/// consumer NF then sends to the new target is checked like any other.
#[tokio::test(flavor = "multi_thread")]
async fn the_target_of_a_redirect_is_checked_again() {
    let _one = ONE_AT_A_TIME.lock().await;
    let home = Home::start(false).await;
    let a = home.peer(&[A]);
    assert_eq!(a.negotiate(A, Value::Null).await.0, 200);
    let outside = "https://udm.5gc.mnc002.mcc002.3gppnetwork.org";
    let mut request = SbiRequest::get("/redirect");
    for (name, value) in [
        ("3gpp-Sbi-Target-apiRoot", home.target.as_str()),
        ("X-To", outside),
    ] {
        request.http.set_header(name, value);
    }
    let answer = a.0.send_request(request).await.unwrap();
    assert_eq!(answer.status, 307);
    let location = answer.http.get_header("location").unwrap();
    assert_eq!(location, outside);
    let (status, body) = a.send_tls(location, None).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(home.hits(), 1);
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

    // The answer has the message ID of its request (TS 33.501 §13.2.4.3.1.2).
    let url = format!("{}/nudm-sdm/v2/x", home.target);
    let msg = prins::protect_message(&a_ctx, "GET", &url, &[], None).unwrap();
    let msg = serde_json::to_value(msg).unwrap();
    let message_id = |msg: &Value| {
        let aad = msg["reformattedData"]["aad"].as_str().unwrap();
        let aad = nextgcore_seppd::jose::b64url_decode(aad).unwrap();
        let aad: Value = serde_json::from_slice(&aad).unwrap();
        aad["metaData"]["messageId"].as_str().unwrap().to_string()
    };
    let (status, answer) = a.post("/n32f-forward/v1/n32f-process", msg.clone()).await;
    assert_eq!((status, message_id(&answer)), (200, message_id(&msg)));
    assert_eq!(home.hits(), 2);

    let mut as_a = b_ctx.clone();
    as_a.peer_context_id = a_ctx.peer_context_id.clone();
    for _ in 0..3 {
        let (status, body) = b.send_prins(&as_a, &home.target).await;
        assert_eq!(status, 403, "{body}");
        assert_eq!(body["cause"], "UNSPECIFIED");
    }
    assert_eq!(home.hits(), 2, "nothing refused was forwarded");

    for (peer, ctx) in [(&a, &a_ctx), (&b, &b_ctx)] {
        let (status, body) = peer.send_prins(ctx, &home.target).await;
        assert_eq!(status, 200, "{body}");
    }
    assert_eq!(home.hits(), 4);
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
        let outcome = initiate_n32c_handshake(A, &root, Some(&tls)).await;
        match wanted {
            None => {
                let outcome = outcome.expect("the configured peer");
                assert_eq!(outcome.security, SecurityCapability::Tls);
                assert!(!node(A).unwrap().plmn_ids.is_empty());
            }
            Some(texts) => {
                let err = outcome.expect_err("refused");
                for text in texts {
                    assert!(
                        err.to_string().contains(text),
                        "{names:?}: {text} in: {err}"
                    );
                }
                let kept = node(A).unwrap();
                assert_ne!(kept.handshake_state, HandshakeState::Established);
                assert!(kept.plmn_ids.is_empty(), "nothing of the answer is stored");
            }
        }
    }
}

/// Both mechanisms on, and `security` as `--peer-security`.
fn set_peer_security(entries: &[(&str, SecurityCapability)]) {
    let entries: Vec<_> = entries
        .iter()
        .map(|(fqdn, security)| (fqdn.to_string(), *security))
        .collect();
    let ctx = sepp_self();
    let mut c = ctx.write().unwrap();
    c.security_capability.tls = true;
    c.security_capability.prins = true;
    let own = c.security_capability.clone();
    c.peer_policy = c.peer_policy.clone().with_security(&entries, &own).unwrap();
}

/// TS 33.501 §13.5: the responding SEPP selects by its local policy. A peer that
/// does not offer the configured mechanism is refused.
#[tokio::test(flavor = "multi_thread")]
async fn the_responder_selects_the_configured_mechanism() {
    let _one = ONE_AT_A_TIME.lock().await;
    use SecurityCapability::{Prins, Tls};
    for (configured, offer, wanted) in [
        (Some(Prins), json!(["TLS", "PRINS"]), Some("PRINS")),
        (Some(Prins), json!(["TLS"]), None),
        (Some(Prins), json!(["TLS", "NONE"]), None),
        (Some(Tls), json!(["TLS", "PRINS"]), Some("TLS")),
        (Some(Tls), json!(["PRINS"]), None),
        (None, json!(["TLS", "PRINS"]), Some("TLS")),
        (None, json!(["PRINS"]), Some("PRINS")),
    ] {
        let home = Home::start(true).await;
        let entries: Vec<_> = configured.iter().map(|c| (A, *c)).collect();
        set_peer_security(&entries);
        let what = format!("{configured:?} {offer}");
        let request = json!({ "sender": A, "supportedSecCapabilityList": offer });
        let path = "/n32c-handshake/v1/exchange-capability";
        let (status, body) = home.peer(&[A]).post(path, request).await;
        match wanted {
            Some(selected) => {
                assert_eq!(status, 200, "{what}: {body}");
                assert_eq!(body["selectedSecCapability"], selected, "{what}");
            }
            None => {
                assert_eq!(status, 403, "{what}: {body}");
                assert_eq!(body["cause"], "NEGOTIATION_NOT_ALLOWED", "{what}");
                let kept = node(A).map(|n| n.negotiated_security_scheme);
                assert!(!matches!(kept, Some(Tls | Prins)), "{what}: {kept:?}");
            }
        }
    }
}

/// The dialling SEPP offers the configured mechanism only, and an answer that
/// selects another one fails the handshake.
#[tokio::test(flavor = "multi_thread")]
async fn the_initiator_offers_the_configured_mechanism_only() {
    let _one = ONE_AT_A_TIME.lock().await;
    use SecurityCapability::{Prins, Tls};
    let pki = Pki::new();
    let (client_cert, client_key) = pki.issue(&[HOME]);
    let tls = N32TlsConfig {
        client_cert: Some(client_cert),
        client_key: Some(client_key),
        ca_cert: Some(pki.path("ca.crt")),
        ..Default::default()
    };
    for (configured, offer, answer, established) in [
        (Some(Prins), json!(["PRINS"]), "TLS", false),
        (Some(Tls), json!(["TLS"]), "PRINS", false),
        (Some(Tls), json!(["TLS"]), "TLS", true),
        (None, json!(["TLS", "PRINS"]), "TLS", true),
        (None, json!(["TLS", "PRINS"]), "NONE", false),
        (Some(Prins), json!(["PRINS"]), "NONE", false),
        (Some(Tls), json!(["TLS"]), "NONE", false),
    ] {
        reset_home(SbiProfile::Production, false);
        let entries: Vec<_> = configured.iter().map(|c| (A, *c)).collect();
        set_peer_security(&entries);
        let seen = Arc::new(Mutex::new(Vec::<Value>::new()));
        let keep = seen.clone();
        let (cert, key) = pki.issue(&["localhost", A]);
        let (_server, addr) = sbi_server_on_free_port_with(
            |addr| SbiServerConfig::new(addr).with_tls(key, cert),
            move |req: SbiRequest| {
                let body: Value = serde_json::from_str(&req.http.content.unwrap()).unwrap();
                keep.lock().unwrap().push(body);
                let answer = json!({ "sender": A, "selectedSecCapability": answer });
                async move { SbiResponse::ok().with_json_body(&answer).unwrap() }
            },
        )
        .await;
        let root = format!("https://localhost:{}", addr.port());
        let outcome = initiate_n32c_handshake(A, &root, Some(&tls)).await;
        let what = format!("{configured:?} {answer}: {outcome:?}");
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1, "{what}: only the capability exchange");
        assert_eq!(seen[0]["supportedSecCapabilityList"], offer, "{what}");
        assert_eq!(outcome.is_ok(), established, "{what}");
        if let Err(error) = outcome {
            assert!(error.to_string().contains("did not offer"), "{error}");
            let kept = node(A).unwrap();
            assert_ne!(kept.handshake_state, HandshakeState::Established);
            assert_eq!(kept.negotiated_security_scheme, SecurityCapability::Null);
        }
    }
}

/// The protection policies that a peer can send, and whether they give a context
/// without and with `--peer-encryption <peer>=OTHER`.
fn peer_policies() -> Vec<(&'static str, Value, bool, bool)> {
    let own = serde_json::to_value(protection_policy::local_protection_policy()).unwrap();
    let without = |kind: &str| {
        let mut policy = own.clone();
        let types = policy["dataTypeEncPolicy"].as_array_mut().unwrap();
        types.retain(|t| t != kind);
        policy
    };
    vec![
        ("LOCATION", without("LOCATION"), false, false),
        ("KEY_MATERIAL", without("KEY_MATERIAL"), false, false),
        ("OTHER", without("OTHER"), true, false),
        ("UEID", without("UEID"), true, true),
        ("no policy", Value::Null, true, false),
        ("all", own.clone(), true, true),
    ]
}

/// PRINS on, and OTHER demanded of peer A if `demand`.
fn demand_encryption(demand: bool) {
    let ctx = sepp_self();
    let mut c = ctx.write().unwrap();
    c.security_capability.prins = true;
    let own = c.security_capability.clone();
    let entries = [(A.to_string(), vec![IeType::Other])];
    let entries = &entries[..usize::from(demand)];
    c.peer_policy = c
        .peer_policy
        .clone()
        .with_encryption(entries, &own)
        .unwrap();
}

/// TS 33.501 §5.9.3.3, §13.2.3.6: a parameter exchange whose policy leaves out a
/// mandatory or a demanded type is answered 409, and so is one without a policy
/// when types are demanded. The context in use goes on.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_with_a_weaker_policy_gives_no_context() {
    let _one = ONE_AT_A_TIME.lock().await;
    for demand in [false, true] {
        let home = Home::start(true).await;
        demand_encryption(demand);
        let a = home.peer(&[A]);
        let ctx = a.establish_prins(A).await;
        for (what, policy, plain, demanded) in peer_policies() {
            let wanted = if demand { demanded } else { plain };
            let what = format!("{what}, demand {demand}");
            let before = node(A).unwrap().n32f_security.unwrap().kid;
            let mut request = json!({
                "sender": A,
                "n32fContextId": prins::generate_n32f_context_id(),
                "jweCipherSuiteList": ["A256GCM"],
                "jwsCipherSuiteList": ["ES256"],
            });
            if !policy.is_null() {
                request["protectionPolicyInfo"] = policy;
            }
            let path = "/n32c-handshake/v1/exchange-params";
            let (status, body) = a.post(path, request).await;
            let kept = node(A).unwrap();
            let after = kept.n32f_security.unwrap().kid;
            if wanted {
                assert_eq!(status, 200, "{what}: {body}");
                assert_ne!(after, before, "{what}");
                continue;
            }
            assert_eq!(status, 409, "{what}: {body}");
            assert_eq!(body["cause"], "REQUESTED_PARAM_MISMATCH", "{what}");
            assert_eq!(after, before, "{what}: the context in use");
            assert_eq!(kept.handshake_state, HandshakeState::Established, "{what}");
            if after == ctx.kid {
                let url = format!("{}/nudm-sdm/v2/x", home.target);
                let msg = prins::protect_message(&ctx, "GET", &url, &[], None);
                let msg = serde_json::to_value(msg.unwrap()).unwrap();
                let (status, body) = a.post("/n32f-forward/v1/n32f-process", msg).await;
                assert_eq!(status, 200, "{what}: {body}");
            }
        }
        assert!(home.hits() > 0, "messages with the context in use");
    }
}

/// #2950: cipher suites, protection policy and security information list in three
/// exchanges make one context (TS 29.573 §5.2.3.2 to §5.2.3.4). Each changes its own
/// part, and one that is refused changes nothing.
#[tokio::test(flavor = "multi_thread")]
async fn three_parameter_exchanges_make_one_context() {
    use p256::pkcs8::EncodePublicKey;
    const RI: &str = "ri.a.example";
    let _one = ONE_AT_A_TIME.lock().await;
    let home = Home::start(true).await;
    let (a, b) = (home.peer(&[A]), home.peer(&[B]));
    let ctx = a.establish_prins_with(A, None).await;
    b.establish_prins(B).await;
    let kid = || node(A).unwrap().n32f_security.unwrap().kid;
    let path = "/n32c-handshake/v1/exchange-params";
    // What the peer calls the context, as in the first exchange.
    let of = |mut part: Value| {
        part["n32fContextId"] = json!(ctx.local_context_id);
        part
    };
    let key = |seed: u8| p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap();
    let list = |pem: &str| json!({ "ipxProviderSecInfoList": [{ "ipxProviderId": RI, "rawPublicKeyList": [pem] }] });
    let pem = |seed: u8| {
        let public = *key(seed).verifying_key();
        public.to_public_key_pem(Default::default()).unwrap()
    };
    // A message that the intermediary has signed, without a change.
    let signed = |seed: u8| {
        let url = format!("{}/nudm-sdm/v2/x", home.target);
        let mut msg = prins::protect_message(&ctx, "GET", &url, &[], None).unwrap();
        let entry = json!({ "identity": RI, "operations": [], "tag": msg.reformatted_data.tag });
        let entry = entry.to_string();
        let entry =
            nextgcore_seppd::jose::jws_sign_es256(&key(seed), entry.as_bytes(), Some(RI)).unwrap();
        msg.modifications_block.push(entry);
        a.post(
            "/n32f-forward/v1/n32f-process",
            serde_json::to_value(msg).unwrap(),
        )
    };
    assert_eq!(a.send_prins(&ctx, &home.target).await.0, 200);
    assert_eq!(signed(1).await.0, 403, "no key yet");

    // The protection policy, with an entry of a callback and a type of its own.
    let mut policy = serde_json::to_value(protection_policy::local_protection_policy()).unwrap();
    policy["dataTypeEncPolicy"]
        .as_array_mut()
        .unwrap()
        .push(json!("OF_LATER"));
    policy["apiIeMappingList"] = json!([{
        "apiSignature": { "callbackType": "Nof_Later_Notify" },
        "apiMethod": "POST",
        "IeList": [{ "ieLoc": "BODY", "ieType": "OF_LATER", "reqIe": "/new" }],
    }]);
    let request = of(json!({ "sender": A, "protectionPolicyInfo": policy }));
    let (status, body) = a.post(path, request).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["n32fContextId"], ctx.peer_context_id);
    assert!(body.get("selectedJweCipherSuite").is_none(), "{body}");
    let types = body["selProtectionPolicyInfo"]["dataTypeEncPolicy"].as_array();
    assert!(types.unwrap().contains(&json!("OF_LATER")));

    // The security information list, without a sender: the ID says which peer.
    let (status, body) = a.post(path, of(list(&pem(1)))).await;
    assert_eq!(status, 200, "{body}");
    assert!(body.get("selProtectionPolicyInfo").is_none(), "{body}");
    assert_eq!(signed(1).await.0, 200);
    assert_eq!(kid(), ctx.kid, "the same context");
    assert_eq!(node(A).unwrap().handshakes, 1);

    // Refused: a bad key, a weak policy next to a good key, an unknown context, a
    // security profile, and the context of A from B.
    let mut weak = of(list(&pem(2)));
    weak["protectionPolicyInfo"] = json!({
        "apiIeMappingList": [], "dataTypeEncPolicy": ["UEID"],
    });
    let mut unknown = list(&pem(2));
    unknown["n32fContextId"] = json!("0000000000000000");
    unknown["sender"] = json!(A);
    let mut of_b = of(list(&pem(2)));
    of_b["sender"] = json!(B);
    for (what, from, request, status, cause) in [
        ("a key", &a, of(list("x")), 400, "OPTIONAL_IE_INCORRECT"),
        ("a policy", &a, weak, 409, "REQUESTED_PARAM_MISMATCH"),
        ("a context", &a, unknown, 404, "CONTEXT_NOT_FOUND"),
        (
            "a profile",
            &a,
            of(json!({ "secProfiles": ["x"] })),
            409,
            "REQUESTED_PARAM_MISMATCH",
        ),
        ("B", &b, of_b, 404, "CONTEXT_NOT_FOUND"),
    ] {
        let (got, body) = from.post(path, request).await;
        assert_eq!((got, &body["cause"]), (status, &json!(cause)), "{what}");
    }
    let (status, _) = b.post(path, of(list(&pem(2)))).await;
    assert_eq!(status, 403, "B without a sender");
    assert_eq!(signed(2).await.0, 403, "no refused key is used");
    assert_eq!(signed(1).await.0, 200);

    // Another list takes the place of the first.
    assert_eq!(a.post(path, of(list(&pem(2)))).await.0, 200);
    assert_eq!(signed(1).await.0, 403);
    assert_eq!(signed(2).await.0, 200);
}

/// #2947: the intermediary on the side of the peer changes a header that the policy of
/// the peer permits, and the target NF gets the change. The peer SEPP learns of the
/// intermediary on this side, and cannot take its name. After a policy without the
/// permission the same change is refused.
#[tokio::test(flavor = "multi_thread")]
async fn an_intermediary_changes_what_the_policy_permits() {
    use nextgcore_seppd::intermediary::Intermediaries;
    use p256::pkcs8::EncodePublicKey;
    const RI: &str = "node1.ri-a.example";
    const HOME_RI: &str = "node1.ri-h.example";
    let _one = ONE_AT_A_TIME.lock().await;
    let home = Home::start(true).await;
    let key = |seed: u8| p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap();
    let ri_node = |id: &str, seed: u8| {
        let public = *key(seed).verifying_key();
        let pem = public.to_public_key_pem(Default::default()).unwrap();
        json!({ "ipxProviderId": id, "rawPublicKeyList": [pem] })
    };
    let settings = |operator: &str, ri: Value, header: &str| {
        json!({
            "operator": operator,
            "nodes": [ri],
            "modifiable": [{
                "apiSignature": "{apiRoot}/nudm-sdm/v2/{supi}/am-data",
                "apiMethod": "GET",
                "IeList": [{ "ieLoc": "HEADER", "ieType": "NONSENSITIVE", "reqIe": header }],
            }],
        })
        .to_string()
    };
    {
        let ctx = sepp_self();
        let mut c = ctx.write().unwrap();
        c.security_capability.prins = true;
        let own = c.security_capability.clone();
        let text = settings("ri-h.example", ri_node(HOME_RI, 1), "X-Home");
        let entries = [(A.to_string(), text)];
        let policy = c.peer_policy.clone();
        c.peer_policy = policy.with_intermediaries(&entries, &own).unwrap();
    }
    let a = home.peer(&[A]);
    let mut ctx = a.establish_prins(A).await;
    let a_side = settings("ri-a.example", ri_node(RI, 2), "X-A");
    let a_side = Intermediaries::parse(HOME, &a_side).unwrap();
    let policy = protection_policy::policy_with(Some(&a_side));
    ctx.own_side = Some(Arc::new(a_side));

    let path = "/n32c-handshake/v1/exchange-params";
    // The peer also lists the node of this side, with a key of its own.
    let request = json!({
        "n32fContextId": ctx.local_context_id,
        "protectionPolicyInfo": policy,
        "ipxProviderSecInfoList": [ri_node(RI, 2), ri_node(HOME_RI, 3)],
    });
    let (status, body) = a.post(path, request).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["ipxProviderSecInfoList"], json!([ri_node(HOME_RI, 1)]));
    let selected = serde_json::from_value(body["selProtectionPolicyInfo"].clone()).unwrap();
    let flagged = nextgcore_seppd::intermediary::modifiable_ies(Some(&selected));
    let names: Vec<_> = flagged.iter().flat_map(|api| &api.ie_list).collect();
    assert_eq!(names.len(), 1);
    assert_eq!(names[0].req_ie.as_deref(), Some("X-Home"));

    // A request with both headers, whose header `name` the node `id` changes.
    let changed = |id: &str, seed: u8, name: &str| {
        let url = format!("{}/nudm-sdm/v2/imsi-001010000000001/am-data", home.target);
        let headers = ["X-A", "X-Home"].map(|name| (name.to_string(), "old".to_string()));
        let mut msg = prins::protect_message(&ctx, "GET", &url, &headers, None).unwrap();
        let clear = msg.reformatted_data.aad.as_ref().unwrap();
        let clear = nextgcore_seppd::jose::b64url_decode(clear).unwrap();
        let clear: Value = serde_json::from_slice(&clear).unwrap();
        assert_eq!(clear["metaData"]["authorizedIpxId"], "ri-a.example");
        let mut sent = clear["headers"].as_array().unwrap().iter();
        let at = sent.position(|h| h["header"] == name).unwrap();
        let entry = json!({
            "identity": id,
            "operations": [
                { "op": "replace", "path": format!("/headers/{at}/value"), "value": "new" },
            ],
            "tag": msg.reformatted_data.tag,
        });
        let entry = entry.to_string();
        let entry =
            nextgcore_seppd::jose::jws_sign_es256(&key(seed), entry.as_bytes(), Some(id)).unwrap();
        msg.modifications_block.push(entry);
        a.post(
            "/n32f-forward/v1/n32f-process",
            serde_json::to_value(msg).unwrap(),
        )
    };
    let last = |name: &str| {
        let last = home.last.lock().unwrap();
        let found = last.iter().find(|(n, _)| n.eq_ignore_ascii_case(name));
        found.map(|(_, value)| value.clone()).unwrap()
    };
    assert_eq!(changed(RI, 2, "X-A").await.0, 200);
    assert_eq!((last("X-A"), last("X-Home")), ("new".into(), "old".into()));
    assert_eq!(changed(HOME_RI, 1, "X-Home").await.0, 200);
    assert_eq!((last("X-A"), last("X-Home")), ("old".into(), "new".into()));
    let hits = home.hits();
    for (what, id, seed, name) in [
        ("another IE", RI, 2, "X-Home"),
        ("another IE, this side", HOME_RI, 1, "X-A"),
        ("the key of the peer for this side", HOME_RI, 3, "X-Home"),
    ] {
        assert_eq!(changed(id, seed, name).await.0, 403, "{what}");
    }

    let request = json!({
        "n32fContextId": ctx.local_context_id,
        "protectionPolicyInfo": protection_policy::local_protection_policy(),
    });
    assert_eq!(a.post(path, request).await.0, 200);
    assert_eq!(changed(RI, 2, "X-A").await.0, 403, "no permission any more");
    assert_eq!(home.hits(), hits);
}

/// The same for the policy that the peer SEPP selects, when this SEPP asked: it
/// stores nothing of the answer, and keeps the context in use.
#[tokio::test(flavor = "multi_thread")]
async fn an_answer_with_a_weaker_policy_gives_no_context() {
    let _one = ONE_AT_A_TIME.lock().await;
    let pki = Pki::new();
    let (client_cert, client_key) = pki.issue(&[HOME]);
    let tls = N32TlsConfig {
        client_cert: Some(client_cert),
        client_key: Some(client_key),
        ca_cert: Some(pki.path("ca.crt")),
        ..Default::default()
    };
    let selected = Arc::new(Mutex::new(None::<Value>));
    let select = selected.clone();
    let (cert, key) = pki.issue(&["localhost", A]);
    let (_server, addr) = sbi_server_on_free_port_with(
        |addr| SbiServerConfig::new(addr).with_tls(key, cert),
        move |req: SbiRequest| {
            let answer = if req.header.uri.ends_with("/exchange-capability") {
                json!({ "sender": A, "selectedSecCapability": "PRINS" })
            } else {
                let mut answer = json!({
                    "sender": A,
                    "n32fContextId": prins::generate_n32f_context_id(),
                    "selectedJweCipherSuite": "A256GCM",
                    "selectedJwsCipherSuite": "ES256",
                    "ipxProviderSecInfoList": [{
                        "ipxProviderId": "ri.a.example",
                        "rawPublicKeyList": ["not a key"],
                    }],
                });
                if let Some(policy) = select.lock().unwrap().clone() {
                    answer["selProtectionPolicyInfo"] = policy;
                    answer["ipxProviderSecInfoList"] = json!([]);
                }
                answer
            };
            async move { SbiResponse::ok().with_json_body(&answer).unwrap() }
        },
    )
    .await;
    let root = format!("https://localhost:{}", addr.port());
    let own = serde_json::to_value(protection_policy::local_protection_policy()).unwrap();
    for demand in [false, true] {
        for (what, policy, plain, demanded) in peer_policies() {
            // Without a policy the answer above has a bad key, too: for a peer
            // whose policy is refused no key is read.
            if policy.is_null() && !demand {
                continue;
            }
            let wanted = if demand { demanded } else { plain };
            let what = format!("{what}, demand {demand}");
            for in_use in [false, true] {
                reset_home(SbiProfile::Production, true);
                demand_encryption(demand);
                if in_use {
                    *selected.lock().unwrap() = Some(own.clone());
                    let made = initiate_n32c_handshake(A, &root, Some(&tls)).await;
                    made.expect("the context in use");
                }
                let before = node(A).and_then(|n| n.n32f_security).map(|s| s.kid);
                *selected.lock().unwrap() = (!policy.is_null()).then(|| policy.clone());
                let outcome = initiate_n32c_handshake(A, &root, Some(&tls)).await;
                let kept = node(A).unwrap();
                let after = kept.n32f_security.map(|s| s.kid);
                if wanted {
                    assert!(outcome.is_ok(), "{what}: {outcome:?}");
                    assert_ne!(after, before, "{what}");
                    continue;
                }
                // The next attempt comes after the longest delay.
                assert!(
                    matches!(outcome, Err(HandshakeError::NotAllowed(_))),
                    "{what}: {outcome:?}"
                );
                assert_eq!(after, before, "{what}: the context in use");
                let established = kept.handshake_state == HandshakeState::Established;
                assert_eq!(established, in_use, "{what}");
            }
        }
    }
}

/// TS 29.573 §5.3.2.1: the keys of a PRINS context come from the TLS connection
/// that carried the parameter exchange, however the peer SEPP is addressed.
#[tokio::test(flavor = "multi_thread")]
async fn a_prins_handshake_with_an_ip_address_as_api_root() {
    let _one = ONE_AT_A_TIME.lock().await;
    reset_home(SbiProfile::Production, true);
    let pki = Pki::new();
    let (client_cert, client_key) = pki.issue(&[HOME]);
    let tls = N32TlsConfig {
        client_cert: Some(client_cert),
        client_key: Some(client_key),
        ca_cert: Some(pki.path("ca.crt")),
        ..Default::default()
    };
    // Peer A, with its side of the context.
    let peer = Arc::new(Mutex::new(SeppNode::new(0, HOME)));
    let keep = peer.clone();
    let (cert, key) = pki.issue(&[A]);
    let (_server, addr) = sbi_server_on_free_port_with(
        |addr| SbiServerConfig::new(addr).with_tls(key, cert),
        move |req: SbiRequest| {
            let body = req.http.content.unwrap();
            let answer = if req.header.uri.ends_with("/exchange-capability") {
                json!({ "sender": A, "selectedSecCapability": "PRINS" })
            } else {
                let request = serde_json::from_str(&body).unwrap();
                let secret = req.tls_exporter_secret.as_ref().map(|s| s.as_bytes());
                let mut node = keep.lock().unwrap();
                node.negotiated_security_scheme = SecurityCapability::Prins;
                let mut answer =
                    n32c_handler::handle_exchange_params_request(&mut node, &request, secret)
                        .unwrap();
                answer.sender = Some(A.to_string());
                serde_json::to_value(answer).unwrap()
            };
            async move { SbiResponse::ok().with_json_body(&answer).unwrap() }
        },
    )
    .await;
    let root = format!("https://127.0.0.1:{}", addr.port());
    let outcome = initiate_n32c_handshake(A, &root, Some(&tls)).await;
    assert_eq!(outcome.unwrap().security, SecurityCapability::Prins);
    let ours = node(A).unwrap().n32f_security.unwrap();
    let theirs = peer.lock().unwrap().n32f_security.clone().unwrap();
    assert_eq!(ours.kid, theirs.kid);
    assert!(ours.key_material == theirs.key_material, "the same keys");
}

/// TS 33.501 §13.2.2.4.2: N32-f works in both directions, whoever made the
/// context. The address of a peer SEPP is the configured one: neither a failed
/// handshake nor the peer changes it.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_that_was_down_gets_requests_after_its_own_handshake() {
    let _one = ONE_AT_A_TIME.lock().await;
    let home = Home::start(false).await;
    sepp_self().write().unwrap().security_capability.prins = true;
    let (cert, key) = home.pki.issue(&[HOME]);
    let tls = N32TlsConfig {
        client_cert: Some(cert),
        client_key: Some(key),
        ca_cert: Some(home.pki.path("ca.crt")),
        ..Default::default()
    };
    set_n32_client_tls(Some(tls.clone()));
    // Peer A is configured, and down.
    let (server, root) = loop {
        let at = std::net::SocketAddr::from(([127, 0, 0, 1], free_port()));
        let root = format!("https://localhost:{}", at.port());
        configure_peer(A, &root).unwrap();
        assert!(initiate_n32c_handshake(A, &root, Some(&tls)).await.is_err());
        let (cert, key) = home.pki.issue(&[A]);
        let server = SbiServer::new(SbiServerConfig::new(at).with_tls(key, cert));
        let answer = |_| async { SbiResponse::with_status(204) };
        if server.start(answer).await.is_ok() {
            break (server, root);
        }
    };
    // It starts, and does the handshake.
    let peer = home.peer(&[A]);
    let plmns = claim(&[("001", "01")]);
    let (status, body) = peer.negotiate(A, plmns.clone()).await;
    assert_eq!(
        (status, &body["selectedSecCapability"]),
        (200, &json!("TLS"))
    );
    let request = [(
        "3gpp-Sbi-Target-apiRoot".to_string(),
        "https://udm.a.example".to_string(),
    )];
    let id = node(A).unwrap().id;
    let answer = forward_via_n32f(id, "GET", "/nudm-sdm/v2/x", &request, None, Some(&tls)).await;
    assert_eq!(answer.unwrap().status, 204);

    // An address in the parameter exchange is not taken.
    let (status, _) = peer
        .post(
            "/n32c-handshake/v1/exchange-capability",
            json!({ "sender": A, "supportedSecCapabilityList": ["PRINS"], "plmnIdList": plmns }),
        )
        .await;
    assert_eq!(status, 200);
    let params = json!({
        "sender": A,
        "n32fContextId": "0123456789ABCDEF",
        "jweCipherSuiteList": ["A256GCM"],
        "jwsCipherSuiteList": ["ES256"],
        "senderApiRoot": "https://sepp.elsewhere.example",
    });
    let (status, body) = peer
        .post("/n32c-handshake/v1/exchange-params", params)
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(node(A).unwrap().peer_api_root, Some(root));
    set_n32_client_tls(None);
    let _ = server.stop().await;
}

/// TS 29.573 §5.2.2, §5.2.3.2: when both SEPPs start a handshake, the one whose
/// FQDN comes first goes on and refuses the other's, which waits for it. The
/// peer here starts its own while it has this SEPP's request. The same when both
/// replace a context: it stays the previous one, of one new context.
#[tokio::test(flavor = "multi_thread")]
async fn of_two_crossing_handshakes_the_first_fqdn_goes_on() {
    let _one = ONE_AT_A_TIME.lock().await;
    for (peer_name, home_goes_on, renewal) in [
        (A, false, false),
        (STRANGER, true, false),
        (A, false, true),
        (STRANGER, true, true),
    ] {
        let home = Home::start(true).await;
        sepp_self().write().unwrap().peer_policy =
            PeerPolicy::new(&[(peer_name.to_string(), plmn(1, 1))], &[plmn(999, 70)]).unwrap();
        let (cert, key) = home.pki.issue(&[HOME]);
        let tls = N32TlsConfig {
            client_cert: Some(cert),
            client_key: Some(key),
            ca_cert: Some(home.pki.path("ca.crt")),
            ..Default::default()
        };
        let capability = json!({
            "sender": peer_name,
            "supportedSecCapabilityList": ["PRINS"],
            "plmnIdList": claim(&[("001", "01")]),
        });
        let params = json!({
            "sender": peer_name,
            "n32fContextId": "0123456789ABCDEF",
            "jweCipherSuiteList": ["A256GCM"],
            "jwsCipherSuiteList": ["ES256"],
        });
        let client = Arc::new(home.peer(&[peer_name]));
        let old = match renewal {
            true => Some(client.establish_prins(peer_name).await.kid),
            false => None,
        };
        // The peer's side of the context, if this SEPP makes it.
        let theirs = Arc::new(Mutex::new(SeppNode::new(0, HOME)));
        let own = Arc::new(Mutex::new(Vec::new()));
        let (cert, key) = home.pki.issue(&[peer_name]);
        let (keep, tasks) = (theirs.clone(), own.clone());
        let (_server, addr) = sbi_server_on_free_port_with(
            |addr| SbiServerConfig::new(addr).with_tls(key, cert),
            move |req: SbiRequest| {
                let body: Value = serde_json::from_str(&req.http.content.unwrap()).unwrap();
                let first = req.header.uri.ends_with("/exchange-capability");
                let mut answer = json!({ "sender": peer_name, "selectedSecCapability": "PRINS" });
                if !first {
                    let request = serde_json::from_value(body).unwrap();
                    let secret = req.tls_exporter_secret.as_ref().map(|s| s.as_bytes());
                    let mut node = keep.lock().unwrap();
                    node.negotiated_security_scheme = SecurityCapability::Prins;
                    let mut made =
                        n32c_handler::handle_exchange_params_request(&mut node, &request, secret)
                            .unwrap();
                    made.sender = Some(peer_name.to_string());
                    answer = serde_json::to_value(made).unwrap();
                }
                let (client, capability, params) =
                    (client.clone(), capability.clone(), params.clone());
                let tasks = tasks.clone();
                async move {
                    let exchange = async move {
                        let path = "/n32c-handshake/v1/exchange-";
                        let one = client.post(&format!("{path}capability"), capability).await;
                        let two = client.post(&format!("{path}params"), params).await;
                        [one, two].map(|(status, body)| (status, body["cause"].clone()))
                    };
                    if home_goes_on {
                        let refused = exchange.await;
                        tasks.lock().unwrap().push(tokio::spawn(async { refused }));
                        return SbiResponse::ok().with_json_body(&answer).unwrap();
                    }
                    tasks.lock().unwrap().push(tokio::spawn(exchange));
                    // It waits at this SEPP until this request has an answer.
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    assert!(node(peer_name).unwrap().own_exchange);
                    assert_eq!(node(peer_name).unwrap().handshakes, u64::from(renewal));
                    let refused = json!({ "cause": "N32C_EXCHANGE_CAPABILITY_ONGOING" });
                    SbiResponse::with_status(409)
                        .with_json_body(&refused)
                        .unwrap()
                }
            },
        )
        .await;
        let root = format!("https://localhost:{}", addr.port());
        let outcome = initiate_n32c_handshake(peer_name, &root, Some(&tls)).await;
        assert_eq!(outcome.unwrap().security, SecurityCapability::Prins);
        let mine = node(peer_name).unwrap();
        assert_eq!(mine.handshakes, 1 + u64::from(renewal));
        assert!(!mine.own_exchange);
        assert_eq!(mine.n32f_previous.map(|p| p.security.kid), old);
        let mine = mine.n32f_security.unwrap();
        let tasks = std::mem::take(&mut *own.lock().unwrap());
        for task in tasks {
            let answers = task.await.unwrap();
            let refused = [
                (409, json!("N32C_EXCHANGE_CAPABILITY_ONGOING")),
                (409, json!("SECURITY_PARAM_EXCHANGE_COLLISION")),
            ];
            let taken = [(200, Value::Null), (200, Value::Null)];
            assert_eq!(answers, if home_goes_on { refused } else { taken });
        }
        let theirs = theirs.lock().unwrap().n32f_security.clone();
        assert_eq!(theirs.is_some(), home_goes_on);
        match theirs {
            Some(theirs) => assert_eq!(mine.kid, theirs.kid),
            None => assert_eq!(mine.peer_context_id, "0123456789ABCDEF"),
        }
    }
}

/// The peer SEPP refuses this SEPP's handshake for one that is complete here and
/// not yet there, because the answer is on its way (TS 29.573 §5.2.2): that one is
/// the outcome. Not if the peer does not have its context any more.
#[tokio::test(flavor = "multi_thread")]
async fn a_handshake_that_the_peer_has_just_completed_is_the_outcome() {
    let _one = ONE_AT_A_TIME.lock().await;
    let home = Home::start(true).await;
    let made = home.peer(&[A]).establish_prins(A).await;
    let (cert, key) = home.pki.issue(&[A]);
    let (_server, addr) = sbi_server_on_free_port_with(
        |addr| SbiServerConfig::new(addr).with_tls(key, cert),
        |_| async {
            SbiResponse::with_status(409)
                .with_json_body(&json!({ "cause": "N32C_EXCHANGE_CAPABILITY_ONGOING" }))
                .unwrap()
        },
    )
    .await;
    let root = format!("https://localhost:{}", addr.port());
    let tls = home_client(&home.pki);
    let outcome = initiate_n32c_handshake(A, &root, Some(&tls)).await.unwrap();
    assert_eq!(outcome.security, SecurityCapability::Prins);
    let mine = node(A).unwrap();
    assert_eq!((mine.handshakes, mine.own_exchange), (1, false));
    assert_eq!(mine.n32f_security.unwrap().kid, made.kid);

    let context = sepp_self();
    context
        .read()
        .unwrap()
        .node_refuse_context(mine.id, &made.kid);
    assert!(initiate_n32c_handshake(A, &root, Some(&tls)).await.is_err());
}

/// Wait until `done` holds, at most five seconds.
async fn until(what: &str, done: impl Fn() -> bool) {
    for _ in 0..250 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("not within five seconds: {what}");
}

/// This SEPP as a client of peer SEPPs.
fn home_client(pki: &Pki) -> N32TlsConfig {
    let (cert, key) = pki.issue(&[HOME]);
    N32TlsConfig {
        client_cert: Some(cert),
        client_key: Some(key),
        ca_cert: Some(pki.path("ca.crt")),
        ..Default::default()
    }
}

/// A peer SEPP that completes every handshake and then says that it has no
/// context gets no more handshakes than the delays between them allow. In TLS
/// mode its answers go to the consumer, each request once. A server that is not
/// the peer starts no handshake.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_that_refuses_every_context_gets_few_handshakes() {
    let _one = ONE_AT_A_TIME.lock().await;
    let home = Home::start(false).await;
    let peer = Arc::new(home.peer(&[A]));
    let handshakes = Arc::new(AtomicUsize::new(0));
    let requests = Arc::new(AtomicUsize::new(0));
    let early = Arc::new(Mutex::new(None));
    let serve = |names: &[&str]| {
        let (cert, key) = home.pki.issue(names);
        let (handshakes, requests) = (handshakes.clone(), requests.clone());
        let (peer, early, target) = (peer.clone(), early.clone(), home.target.clone());
        sbi_server_on_free_port_with(
            |addr| SbiServerConfig::new(addr).with_tls(key, cert),
            move |req: SbiRequest| {
                let negotiation = req.header.uri.starts_with("/n32c-handshake/");
                let count = if negotiation { &handshakes } else { &requests };
                let before = count.fetch_add(1, Ordering::SeqCst);
                let (peer, early, target) = (peer.clone(), early.clone(), target.clone());
                async move {
                    if !negotiation {
                        let gone = json!({ "cause": "CONTEXT_NOT_FOUND" });
                        return SbiResponse::with_status(403).with_json_body(&gone).unwrap();
                    }
                    if before == 0 {
                        // The peer uses the context before this SEPP has the answer.
                        let send = async move { peer.send_tls(&target, None).await.0 };
                        *early.lock().unwrap() = Some(tokio::spawn(send));
                        tokio::time::sleep(Duration::from_millis(300)).await;
                    }
                    let answer = json!({ "sender": A, "selectedSecCapability": "TLS" });
                    SbiResponse::ok().with_json_body(&answer).unwrap()
                }
            },
        )
    };
    let (_a, a_addr) = serve(&["localhost", A]).await;
    let (_b, b_addr) = serve(&["localhost", B]).await;
    let root = |port: u16| format!("https://localhost:{port}");
    let tls = home_client(&home.pki);
    let link = tokio::spawn(keep_established(
        A.to_string(),
        root(a_addr.port()),
        Some(tls.clone()),
    ));
    until("a context", || node(A).is_some_and(|n| n.handshakes == 1)).await;
    let early = early.lock().unwrap().take().unwrap();
    assert_eq!(early.await.unwrap(), 204);

    let id = node(A).unwrap().id;
    let request = [(
        "3gpp-Sbi-Target-apiRoot".to_string(),
        "https://udm.a.example".to_string(),
    )];
    let send = || forward_via_n32f(id, "POST", "/x", &request, None, Some(&tls));
    let start = std::time::Instant::now();
    let mut sent = 0;
    while start.elapsed() < Duration::from_secs(4) {
        assert_eq!(send().await.unwrap().status, 403);
        sent += 1;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(requests.load(Ordering::SeqCst), sent);
    // The first one, and then after about 1 and 3 seconds.
    let count = handshakes.load(Ordering::SeqCst);
    assert!((2..=3).contains(&count), "{count}");
    link.abort();

    // The certificate of the server names another SEPP.
    let mut peer = node(A).unwrap();
    peer.peer_api_root = Some(root(b_addr.port()));
    peer.context_refused = false;
    sepp_self().read().unwrap().node_update(&peer);
    assert!(send().await.is_err());
    assert!(!node(A).unwrap().needs_handshake());
    assert_eq!(requests.load(Ordering::SeqCst), sent);
}

/// `n32f-terminate` of the peer starts a handshake. One that the peer does not
/// allow is tried again after about a minute, or once the peer has done one.
#[tokio::test(flavor = "multi_thread")]
async fn a_terminated_context_is_negotiated_again() {
    let _one = ONE_AT_A_TIME.lock().await;
    let home = Home::start(true).await;
    let peer = home.peer(&[A]);
    let handshakes = Arc::new(AtomicUsize::new(0));
    let (cert, key) = home.pki.issue(&["localhost", A]);
    let count = handshakes.clone();
    let (_a, addr) = sbi_server_on_free_port_with(
        |addr| SbiServerConfig::new(addr).with_tls(key, cert),
        move |_| {
            count.fetch_add(1, Ordering::SeqCst);
            let refused = json!({ "cause": "NEGOTIATION_NOT_ALLOWED" });
            let answer = SbiResponse::with_status(403).with_json_body(&refused);
            async move { answer.unwrap() }
        },
    )
    .await;
    let mut ctx = peer.establish_prins(A).await;
    let link = tokio::spawn(keep_established(
        A.to_string(),
        format!("https://localhost:{}", addr.port()),
        Some(home_client(&home.pki)),
    ));
    for round in 1..=2 {
        // The peer has made the context itself: nothing to do.
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(handshakes.load(Ordering::SeqCst), round - 1);
        let context = json!({ "n32fContextId": ctx.peer_context_id });
        let (status, body) = peer
            .post("/n32c-handshake/v1/n32f-terminate", context)
            .await;
        assert_eq!(status, 200, "{body}");
        until("a handshake", || handshakes.load(Ordering::SeqCst) == round).await;
        let later = tokio::time::Instant::now() + Duration::from_secs(40);
        until("the time of the next", || {
            node(A).unwrap().next_handshake.is_some_and(|at| at > later)
        })
        .await;
        assert!(node(A).unwrap().needs_handshake());
        ctx = peer.establish_prins(A).await;
    }
    link.abort();
}

/// No message is lost when a context is replaced. This SEPP sends with the old
/// one until the peer has used the new one, or says that it does not have the old
/// one, and takes messages with it for its time. Two exchanges on one connection
/// make different keys.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_context_takes_over_without_a_lost_message() {
    let _one = ONE_AT_A_TIME.lock().await;
    let home = Home::start(true).await;
    let peer = home.peer(&[A]);
    let handshakes = Arc::new(AtomicUsize::new(0));
    // The peer's side of the contexts that it has; the last one that was used.
    let has: Arc<Mutex<Vec<PrinsContext>>> = Arc::default();
    let used = Arc::new(Mutex::new(String::new()));
    let (cert, key) = home.pki.issue(&["localhost", A]);
    let (count, theirs, last) = (handshakes.clone(), has.clone(), used.clone());
    let (_a, addr) = sbi_server_on_free_port_with(
        |addr| SbiServerConfig::new(addr).with_tls(key, cert),
        move |req: SbiRequest| {
            let refuse = |cause: &str| {
                SbiResponse::with_status(403)
                    .with_json_body(&json!({ "cause": cause }))
                    .unwrap()
            };
            let answer = if req.header.uri.starts_with("/n32c-handshake/") {
                count.fetch_add(1, Ordering::SeqCst);
                refuse("NEGOTIATION_NOT_ALLOWED")
            } else {
                let msg = serde_json::from_str(&req.http.content.unwrap()).unwrap();
                let of = |ctx: &&PrinsContext| prins::unprotect_message(ctx, &msg).is_ok();
                match theirs.lock().unwrap().iter().find(of) {
                    Some(ctx) => {
                        *last.lock().unwrap() = ctx.kid.clone();
                        let aad = msg.reformatted_data.aad.as_ref().unwrap();
                        let aad = nextgcore_seppd::jose::b64url_decode(aad).unwrap();
                        let aad: Value = serde_json::from_slice(&aad).unwrap();
                        let id = aad["metaData"]["messageId"].as_str().unwrap();
                        let msg = prins::protect_response_message(ctx, id, 204, &[], None);
                        SbiResponse::ok().with_json_body(&msg.unwrap()).unwrap()
                    }
                    None => refuse("CONTEXT_NOT_FOUND"),
                }
            };
            async move { answer }
        },
    )
    .await;
    let root = format!("https://localhost:{}", addr.port());
    let tls = home_client(&home.pki);
    configure_peer(A, &root).unwrap();

    let first = peer.establish_prins(A).await;
    let second = peer.establish_prins(A).await;
    assert!(first.key_material != second.key_material);
    has.lock().unwrap().extend([first.clone(), second.clone()]);
    let id = node(A).unwrap().id;
    let request = [(
        "3gpp-Sbi-Target-apiRoot".to_string(),
        "https://udm.a.example".to_string(),
    )];
    let send = || forward_via_n32f(id, "GET", "/nudm-sdm/v2/x", &request, None, Some(&tls));
    let used = || used.lock().unwrap().clone();
    assert_eq!(send().await.unwrap().status, 204);
    assert_eq!(used(), first.kid);
    // A message of the peer that was under way, then its first one of the new context.
    assert_eq!(peer.send_prins(&first, &home.target).await.0, 200);
    assert_eq!(build_prins_context(id).unwrap().kid, first.kid);
    assert_eq!(peer.send_prins(&second, &home.target).await.0, 200);
    assert_eq!(send().await.unwrap().status, 204);
    assert_eq!(used(), second.kid);
    assert_eq!(peer.send_prins(&first, &home.target).await.0, 200);
    assert_eq!(home.hits(), 3);

    // The time of the first one is over.
    let mut peer_node = node(A).unwrap();
    peer_node.n32f_previous.as_mut().unwrap().until = tokio::time::Instant::now();
    sepp_self().read().unwrap().node_update(&peer_node);
    let (status, body) = peer.send_prins(&first, &home.target).await;
    assert_eq!((status, &body["cause"]), (403, &json!("CONTEXT_NOT_FOUND")));
    assert_eq!(home.hits(), 3);

    // The peer has lost the old one: the request goes out again with the new one.
    let third = peer.establish_prins(A).await;
    *has.lock().unwrap() = vec![third.clone()];
    assert_eq!(build_prins_context(id).unwrap().kid, second.kid);
    assert_eq!(send().await.unwrap().status, 204);
    assert_eq!(used(), third.kid);
    assert!(!node(A).unwrap().needs_handshake());

    // The answer to an exchange is lost, and the peer starts another one. Each side
    // sends once with a context that the other one does not have.
    peer.establish_prins(A).await;
    let last = peer.establish_prins(A).await;
    has.lock().unwrap().push(last.clone());
    assert_eq!(send().await.unwrap().status, 204);
    assert_eq!(used(), last.kid);
    let (status, body) = peer.send_prins(&third, &home.target).await;
    assert_eq!((status, &body["cause"]), (403, &json!("CONTEXT_NOT_FOUND")));
    assert_eq!(peer.send_prins(&last, &home.target).await.0, 200);
    assert!(!node(A).unwrap().needs_handshake());

    // A renewal is of the context in use only, which stays when it fails.
    let link = tokio::spawn(keep_established(A.to_string(), root, Some(tls.clone())));
    renew_context(id, &second.kid);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(handshakes.load(Ordering::SeqCst), 0);
    renew_context(id, &last.kid);
    until("a handshake", || handshakes.load(Ordering::SeqCst) == 1).await;
    assert_eq!(send().await.unwrap().status, 204);
    assert_eq!(used(), last.kid);
    link.abort();
}

/// A response has the exporter secret of its own connection, and only for a
/// client that asks for it.
#[tokio::test(flavor = "multi_thread")]
async fn a_response_has_the_exporter_secret_of_its_connection() {
    let pki = Pki::new();
    let seen = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let keep = seen.clone();
    let (cert, key) = pki.issue(&["localhost"]);
    let (_server, addr) = sbi_server_on_free_port_with(
        |addr| SbiServerConfig::new(addr).with_tls(key, cert),
        move |req: SbiRequest| {
            let shown = format!("{req:?}");
            let secret = req.tls_exporter_secret.unwrap().as_bytes().to_vec();
            assert!(!shown.contains(&format!("{secret:?}")), "in Debug");
            keep.lock().unwrap().push(secret);
            async { SbiResponse::with_status(204) }
        },
    )
    .await;
    let client = || {
        let mut config = SbiClientConfig::new("localhost", addr.port()).with_https();
        config.ca_cert = Some(pki.path("ca.crt"));
        config.pool_size = 2;
        SbiClient::new(config)
    };
    // Two connections of one client to one host, used in turn.
    let asks = client().with_tls_exporter_secret();
    for _ in 0..4 {
        let answer = asks.send_request(SbiRequest::get("/x")).await.unwrap();
        let secret = answer.tls_exporter_secret.clone().unwrap();
        assert_eq!(secret.as_bytes(), seen.lock().unwrap().last().unwrap());
        assert!(!format!("{answer:?}").contains(&format!("{:?}", secret.as_bytes())));
    }
    {
        let seen = seen.lock().unwrap();
        assert_ne!(seen[0], seen[1], "another connection");
        assert_eq!(seen[0], seen[2], "the first connection again");
    }
    let answer = client().send_request(SbiRequest::get("/x")).await.unwrap();
    assert!(answer.tls_exporter_secret.is_none());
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

/// TLS mode: a message is of a PLMN of the SEPP that sends it, or it does not
/// reach the target NF.
#[tokio::test(flavor = "multi_thread")]
async fn a_tls_message_is_of_a_plmn_of_its_sepp() {
    let _one = ONE_AT_A_TIME.lock().await;
    let home = Home::start(false).await;
    let (a, b) = (home.peer(&[A]), home.peer(&[B]));
    assert_eq!(a.negotiate(A, Value::Null).await.0, 200);
    assert_eq!(b.negotiate(B, Value::Null).await.0, 200);

    for (extra, cause) in foreign_to_b() {
        let (status, body) = b.send_tls_with(&home.target, None, &extra).await;
        assert_eq!((status, &body["cause"]), (403, &json!(cause)), "{body}");
    }
    assert_eq!(home.hits(), 0, "nothing refused was forwarded");
    for (sent, extra) in own_to_b().iter().enumerate() {
        let (status, body) = b.send_tls_with(&home.target, None, extra).await;
        assert_eq!(status, 204, "{extra:?}: {body}");
        assert_eq!(home.hits(), sent + 1);
        // Stated by the peer, or added: the target NF always sees it.
        assert!(home.originating().unwrap().starts_with("002-02"));
    }
    // A has two PLMN IDs: either is accepted, and none is added.
    assert_eq!(a.send_tls(&home.target, None).await.0, 204);
    assert_eq!(home.originating(), None);
    let second = header(ORIGINATING, "001-02");
    assert_eq!(
        a.send_tls_with(&home.target, None, &second).await.0,
        204,
        "the second PLMN of A"
    );
    assert_eq!(home.originating().as_deref(), Some("001-02"));
}

/// PRINS mode: the same, with a plain 403 and no N32-f error of the message.
#[tokio::test(flavor = "multi_thread")]
async fn a_prins_message_is_of_a_plmn_of_its_sepp() {
    let _one = ONE_AT_A_TIME.lock().await;
    let home = Home::start(true).await;
    let b = home.peer(&[B]);
    let ctx = b.establish_prins(B).await;
    for (extra, cause) in foreign_to_b() {
        let (status, body) = b.send_prins_with(&ctx, &home.target, &extra).await;
        assert_eq!((status, &body["cause"]), (403, &json!(cause)), "{body}");
    }
    assert_eq!(home.hits(), 0, "nothing refused was forwarded");
    for (sent, extra) in own_to_b().iter().enumerate() {
        let (status, body) = b.send_prins_with(&ctx, &home.target, extra).await;
        assert_eq!(status, 200, "{extra:?}: {body}");
        assert_eq!(home.hits(), sent + 1);
        assert!(home.originating().unwrap().starts_with("002-02"));
    }
    // A has two PLMN IDs: none is added.
    let a = home.peer(&[A]);
    let ctx = a.establish_prins(A).await;
    assert_eq!(a.send_prins(&ctx, &home.target).await.0, 200);
    assert_eq!(home.originating(), None);
    let of_b = header(ORIGINATING, "002-02");
    let (status, body) = a.send_prins_with(&ctx, &home.target, &of_b).await;
    assert_eq!(status, 403, "{body}");
}

/// The sending SEPP: an NF's request leaves with a serving PLMN of this SEPP as
/// its originating network, or not at all.
#[tokio::test(flavor = "multi_thread")]
async fn a_message_leaves_with_a_serving_plmn() {
    let _one = ONE_AT_A_TIME.lock().await;
    reset_home(SbiProfile::Production, false);
    let pki = Pki::new();
    let (cert, key) = pki.issue(&[A]);
    let sent = Arc::new(Mutex::new(Vec::<HashMap<String, String>>::new()));
    let seen = sent.clone();
    let (_peer, addr) = sbi_server_on_free_port_with(
        |addr| SbiServerConfig::new(addr).with_tls(key, cert),
        move |req: SbiRequest| {
            let answer = if req.header.uri.starts_with("/n32c-handshake/") {
                json!({ "sender": A, "selectedSecCapability": "TLS" })
            } else {
                seen.lock().unwrap().push(req.http.headers);
                json!({})
            };
            async move { SbiResponse::ok().with_json_body(&answer).unwrap() }
        },
    )
    .await;
    let (client_cert, client_key) = pki.issue(&[HOME]);
    let tls = N32TlsConfig {
        client_cert: Some(client_cert),
        client_key: Some(client_key),
        ca_cert: Some(pki.path("ca.crt")),
        ..Default::default()
    };
    let root = format!("https://localhost:{}", addr.port());
    initiate_n32c_handshake(A, &root, Some(&tls))
        .await
        .expect("handshake with A");
    set_n32_client_tls(Some(tls));

    let (_sbi, nf) = consumer().await;
    let send = |stated: Option<&str>| {
        let mut request = SbiRequest::get("/nudm-sdm/v2/x/am-data");
        request.http.set_header(
            "3gpp-Sbi-Target-apiRoot",
            "https://udm.5gc.mnc001.mcc001.3gppnetwork.org",
        );
        if let Some(value) = stated {
            request.http.set_header(ORIGINATING, value);
        }
        let nf = &nf;
        async move {
            let response = nf.send_request(request).await.expect("SBI request");
            (response.status, response.http.content.unwrap_or_default())
        }
    };
    let last = || originating(sent.lock().unwrap().last().unwrap());

    // One serving PLMN: checked when stated, added when not.
    let (status, body) = send(Some("001-01")).await;
    assert_eq!(status, 403, "{body}");
    assert!(body.contains("ORIGINATING_NETWORK_ID_MISMATCH"), "{body}");
    assert!(sent.lock().unwrap().is_empty(), "not sent");
    assert_eq!(send(Some("999-70")).await.0, 200);
    assert_eq!(last().as_deref(), Some("999-70"));
    assert_eq!(send(None).await.0, 200);
    assert_eq!(last().as_deref(), Some("999-70"));
    assert_eq!(sent.lock().unwrap().len(), 2);

    // Several: the configured one, marked as such; without it production
    // refuses and dev sends the message as it is.
    let set = |originating: Option<PlmnId>| {
        let ctx = sepp_self();
        let mut c = ctx.write().unwrap();
        c.set_serving_plmn_ids(vec![plmn(999, 70), plmn(999, 71)]);
        c.originating_plmn = originating;
    };
    set(Some(plmn(999, 71)));
    assert_eq!(send(None).await.0, 200);
    let configured = format!("999-71; src: SEPP-{HOME}");
    assert_eq!(last(), Some(configured));
    set(None);
    assert_eq!(send(None).await.0, 500);
    assert_eq!(sent.lock().unwrap().len(), 3);
    set_sbi_profile_override(SbiProfile::Dev);
    assert_eq!(send(None).await.0, 200);
    assert_eq!(last(), None);
    set_n32_client_tls(None);
}

/// An N32-f error report about another peer's context is not stored; one about
/// the caller's own is, under the name of its certificate.
#[tokio::test(flavor = "multi_thread")]
async fn an_n32f_error_report_is_about_a_context_of_its_sender() {
    let _one = ONE_AT_A_TIME.lock().await;
    let home = Home::start(true).await;
    let (a, b) = (home.peer(&[A]), home.peer(&[B]));
    let a_ctx = a.establish_prins(A).await;
    b.establish_prins(B).await;
    let _ = take_received_n32f_errors();
    let report = |context_id: Option<&str>| {
        let mut body = json!({
            "n32fMessageId": "m-1",
            "n32fErrorType": "INTEGRITY_CHECK_FAILED",
        });
        if let Some(id) = context_id {
            body["n32fContextId"] = json!(id);
        }
        body
    };
    let path = "/n32c-handshake/v1/n32f-error";
    let id_of_a = Some(a_ctx.peer_context_id.as_str());

    let (status, unknown) = b.post(path, report(Some("no-such-context"))).await;
    assert_eq!(status, 404, "{unknown}");
    assert_eq!(unknown["cause"], "CONTEXT_NOT_FOUND");
    let (status, body) = b.post(path, report(id_of_a)).await;
    assert_eq!((status, body), (404, unknown), "as an unknown context");
    let stranger = home.peer(&[STRANGER]);
    assert_eq!(stranger.post(path, report(None)).await.0, 404);
    assert!(take_received_n32f_errors().is_empty(), "nothing stored");

    assert_eq!(a.post(path, report(id_of_a)).await.0, 204);
    assert_eq!(b.post(path, report(None)).await.0, 204);
    let stored: Vec<String> = take_received_n32f_errors()
        .into_iter()
        .map(|(peer, _)| peer)
        .collect();
    assert_eq!(stored, [A, B]);
}

/// The status code and cause of each N32 failure (TS 29.573 Table 6.1.6.3-1 and
/// Table 6.2.4.2.2-2), so that a peer can tell which one to recover from.
#[tokio::test(flavor = "multi_thread")]
async fn n32_failures_have_the_codes_of_ts_29_573() {
    let _one = ONE_AT_A_TIME.lock().await;
    let home = Home::start(true).await;
    let a = home.peer(&[A]);
    let capability = "/n32c-handshake/v1/exchange-capability";
    let params = "/n32c-handshake/v1/exchange-params";
    let offer = |list: Value| json!({ "sender": A, "supportedSecCapabilityList": list });
    let exchange = |jws: &str| {
        json!({
            "sender": A, "n32fContextId": "0123456789abcdef",
            "jweCipherSuiteList": ["A256GCM"], "jwsCipherSuiteList": [jws],
        })
    };
    let mut bad_key = exchange("ES256");
    bad_key["ipxProviderSecInfoList"] =
        json!([{ "ipxProviderId": A, "rawPublicKeyList": ["no key"] }]);
    for (path, body, wanted, cause) in [
        // Before any negotiation, then with no common capability.
        (params, exchange("ES256"), 403, "NEGOTIATION_NOT_ALLOWED"),
        (capability, offer(json!([])), 400, "MANDATORY_IE_INCORRECT"),
        (
            capability,
            offer(json!(["TLS"])),
            403,
            "NEGOTIATION_NOT_ALLOWED",
        ),
        (capability, offer(json!(["PRINS"])), 200, ""),
        (params, exchange("HS256"), 409, "REQUESTED_PARAM_MISMATCH"),
        (params, bad_key, 400, "OPTIONAL_IE_INCORRECT"),
    ] {
        let (status, answer) = a.post(path, body).await;
        assert_eq!(status, wanted, "{cause}: {answer}");
        if status != 200 {
            assert_eq!(answer["cause"], cause, "{answer}");
        }
    }

    let ctx = a.establish_prins(A).await;
    let mut unknown = ctx.clone();
    unknown.peer_context_id = "fedcba9876543210".to_string();
    let (status, body) = a.send_prins(&unknown, &home.target).await;
    assert_eq!((status, &body["cause"]), (403, &json!("CONTEXT_NOT_FOUND")));

    // The peer states a PLMN in the metadata that is not one of its own.
    let mut foreign = ctx.clone();
    foreign.local_plmn_ids = vec![plmn(2, 2)];
    let (status, body) = a.send_prins(&foreign, &home.target).await;
    assert_eq!((status, &body["cause"]), (403, &json!("POLICY_MISMATCH")));

    // Sent twice: a failed verification.
    let url = format!("{}/nudm-sdm/v2/x", home.target);
    let msg = prins::protect_message(&ctx, "GET", &url, &[], None).unwrap();
    let msg = serde_json::to_value(msg).unwrap();
    let path = "/n32f-forward/v1/n32f-process";
    assert_eq!(a.post(path, msg.clone()).await.0, 200);
    let (status, body) = a.post(path, msg).await;
    assert_eq!((status, &body["cause"]), (403, &json!("UNSPECIFIED")));
    assert_eq!(home.hits(), 1);
}

/// #2963, #2946: a PRINS message must name the target NF in its request line. One of
/// an older seppd, with the target in a header, is refused, and so is this SEPP's
/// message by such a peer; the log says once what to do about it.
#[tokio::test(flavor = "multi_thread")]
async fn an_older_form_of_prins_messages_is_refused_and_named_in_the_log() {
    assert!(nextgcore_core::test_log::init(), "the capturing logger");
    let _one = ONE_AT_A_TIME.lock().await;
    let log = nextgcore_core::test_log::watch("upgrade both SEPPs");
    let by_header = |home: &Home| header("3gpp-Sbi-Target-apiRoot", &home.target);
    let process = "/n32f-forward/v1/n32f-process";

    let home = Home::start(true).await;
    let a = home.peer(&[A]);
    let ctx = a.establish_prins(A).await;
    let send = |url: &str, headers: &[(String, String)]| {
        let msg = prins::protect_message(&ctx, "GET", url, headers, None).unwrap();
        a.post(process, serde_json::to_value(msg).unwrap())
    };
    let refused = (403, json!("UNSPECIFIED"));
    // No target at all is a broken message, not an older one.
    let (status, body) = send("/nudm-sdm/v2/x", &[]).await;
    assert_eq!((status, body["cause"].clone()), refused);
    assert!(log.records().is_empty());
    for _ in 0..2 {
        let (status, body) = send("/nudm-sdm/v2/x", &by_header(&home)).await;
        assert_eq!((status, body["cause"].clone()), refused);
        assert_eq!(log.records().len(), 1, "{:?}", log.records());
    }
    assert!(log.records()[0].contains(A));
    assert_eq!(home.hits(), 0, "no NF got it");
    // With both, the request line counts.
    let other = header("3gpp-Sbi-Target-apiRoot", "https://127.0.0.1:1");
    let (status, body) = send(&format!("{}/nudm-sdm/v2/x", home.target), &other).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(home.hits(), 1);

    // The report of an older peer about a message without modificationsBlock.
    let home = Home::start(true).await;
    let a = home.peer(&[A]);
    let ctx = a.establish_prins(A).await;
    let report = json!({
        "n32fMessageId": "1",
        "n32fErrorType": "INTEGRITY_CHECK_ON_MODIFICATIONS_FAILED",
        "n32fContextId": ctx.peer_context_id,
    });
    let (status, body) = a.post("/n32c-handshake/v1/n32f-error", report).await;
    assert_eq!(status, 204, "{body}");
    assert_eq!(log.records().len(), 2);
}

/// Give peers a CA bundle of their own (`--peer-ca`).
fn set_peer_cas(entries: &[(&str, &Pki)]) {
    let entries: Vec<(String, String)> = entries
        .iter()
        .map(|(fqdn, pki)| (fqdn.to_string(), pki.path("ca.crt")))
        .collect();
    let ctx = sepp_self();
    let mut c = ctx.write().unwrap();
    c.peer_policy = c.peer_policy.clone().with_cas(&[], &entries).unwrap();
}

/// TS 33.501 §13.1.2 on the listener: a certificate that names a peer is of the
/// CA of that peer. Another partner's CA, and the common one, do not count.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_certificate_is_of_the_ca_of_the_peer_it_names() {
    let _one = ONE_AT_A_TIME.lock().await;
    let (common, ca_a, ca_b) = (Pki::new(), Pki::new(), Pki::new());
    let (cert, key) = common.issue(&["localhost", HOME]);
    let listener = |common_ca: bool| N32TlsConfig {
        cert: Some(cert.clone()),
        key: Some(key.clone()),
        verify_client_cacert: common_ca.then(|| common.path("ca.crt")),
        ..Default::default()
    };
    let (a, b) = (&[A][..], &[B][..]);

    // A and B with a CA each, and a common one for the others.
    reset_home(SbiProfile::Production, false);
    set_peer_cas(&[(A, &ca_a), (B, &ca_b)]);
    let (port, _n32) = listen(Some(&listener(true))).await;
    for (issuer, names, sender, wanted) in [
        (&ca_a, b, B, None),
        (&ca_b, a, A, None),
        (&common, a, A, None),
        (&common, b, B, None),
        // Names of two CAs in one certificate.
        (&ca_a, &[A, B], A, None),
        (&ca_a, &[B, A], A, None),
        // A partner's CA is not a common one.
        (&ca_a, &[STRANGER], STRANGER, None),
        (&common, &[STRANGER], STRANGER, Some(403)),
    ] {
        let got = Peer::of(issuer, names, port, &common)
            .try_negotiate(sender)
            .await;
        assert_eq!(got, wanted, "{names:?}");
        assert!(node(sender).is_none(), "{names:?}: nothing stored");
    }
    for (issuer, names, sender) in [(&ca_a, a, A), (&ca_b, b, B)] {
        let peer = Peer::of(issuer, names, port, &common);
        assert_eq!(peer.try_negotiate(sender).await, Some(200), "{sender}");
    }

    // B without its own CA stays with the common one, and A's does not count
    // for it, alone or beside A's name.
    reset_home(SbiProfile::Production, false);
    set_peer_cas(&[(A, &ca_a)]);
    let (port, _n32) = listen(Some(&listener(true))).await;
    for (issuer, names, sender, wanted) in [
        (&ca_a, b, B, None),
        (&ca_a, &[A, B][..], B, None),
        (&common, b, B, Some(200)),
        (&ca_a, a, A, Some(200)),
    ] {
        let got = Peer::of(issuer, names, port, &common)
            .try_negotiate(sender)
            .await;
        assert_eq!(got, wanted, "{names:?}");
    }

    // No common CA: only the peers with their own.
    reset_home(SbiProfile::Production, false);
    set_peer_cas(&[(A, &ca_a)]);
    let (port, _n32) = listen(Some(&listener(false))).await;
    let peer = Peer::of(&common, b, port, &common);
    assert_eq!(peer.try_negotiate(B).await, None);
    let peer = Peer::of(&ca_a, a, port, &common);
    assert_eq!(peer.try_negotiate(A).await, Some(200));
}

/// The same when dialling: the server certificate is of the CA of the peer.
#[tokio::test(flavor = "multi_thread")]
async fn a_dialled_peer_has_a_certificate_of_its_own_ca() {
    let _one = ONE_AT_A_TIME.lock().await;
    let (common, ca_a, ca_b) = (Pki::new(), Pki::new(), Pki::new());
    let (client_cert, client_key) = common.issue(&[HOME]);
    let tls = N32TlsConfig {
        client_cert: Some(client_cert),
        client_key: Some(client_key),
        ca_cert: Some(common.path("ca.crt")),
        ..Default::default()
    };
    for (own_ca_of_b, issuer, accepted) in [
        (true, &ca_a, false),
        (true, &common, false),
        (true, &ca_b, true),
        (false, &ca_a, false),
        (false, &common, true),
    ] {
        reset_home(SbiProfile::Production, false);
        set_peer_cas(&[(A, &ca_a)]);
        if own_ca_of_b {
            set_peer_cas(&[(B, &ca_b)]);
        }
        let (cert, key) = issuer.issue(&["localhost", B]);
        let (_server, addr) = sbi_server_on_free_port_with(
            |addr| SbiServerConfig::new(addr).with_tls(key, cert),
            move |_req: SbiRequest| async move {
                let answer = json!({ "sender": B, "selectedSecCapability": "TLS" });
                SbiResponse::ok().with_json_body(&answer).unwrap()
            },
        )
        .await;
        let root = format!("https://localhost:{}", addr.port());
        let outcome = initiate_n32c_handshake(B, &root, Some(&tls)).await;
        assert_eq!(
            outcome.is_ok(),
            accepted,
            "own CA {own_ca_of_b}: {outcome:?}"
        );
        if let Err(e) = outcome {
            assert!(e.to_string().contains("UnknownIssuer"), "{e}");
        }
    }
}

/// TS 33.501 §5.9.3.3: in PRINS mode only a valid protected message is an
/// answer of the target NF. Anything else is 502, says that the request may have
/// been processed, and does not carry the peer's text.
#[tokio::test(flavor = "multi_thread")]
async fn a_prins_answer_that_is_not_protected_is_refused() {
    let _one = ONE_AT_A_TIME.lock().await;
    let home = Home::start(true).await;
    let a_ctx = Arc::new(home.peer(&[A]).establish_prins(A).await);

    // Peer A's N32 server, which answers as `answer` says.
    let answer = Arc::new(Mutex::new("genuine"));
    let reports = Arc::new(Mutex::new(Vec::<Value>::new()));
    let requests = Arc::new(Mutex::new(Vec::<String>::new()));
    let earlier = Arc::new(Mutex::new(Value::Null));
    let (cert, key) = home.pki.issue(&["localhost", A]);
    let (_peer, addr) = {
        let (ctx, answer, reports) = (a_ctx.clone(), answer.clone(), reports.clone());
        let (requests, earlier) = (requests.clone(), earlier.clone());
        sbi_server_on_free_port_with(
            |addr| SbiServerConfig::new(addr).with_tls(key, cert),
            move |req: SbiRequest| {
                let body: Value = serde_json::from_str(&req.http.content.unwrap()).unwrap();
                let json = |status: u16, body: &Value| {
                    SbiResponse::with_status(status)
                        .with_json_body(body)
                        .unwrap()
                };
                let response = if req.header.uri.ends_with("/n32f-error") {
                    reports.lock().unwrap().push(body);
                    SbiResponse::with_status(204)
                } else {
                    let msg = serde_json::from_value(body).unwrap();
                    let request = prins::unprotect_message(&ctx, &msg).unwrap();
                    let answer = *answer.lock().unwrap();
                    let id = match answer {
                        "another request's" => prins::generate_n32f_context_id(),
                        _ => request.message_id.clone(),
                    };
                    requests.lock().unwrap().push(request.message_id);
                    let nf = br#"{"nf":"target"}"#;
                    let msg =
                        prins::protect_response_message(&ctx, &id, 201, &[], Some(nf)).unwrap();
                    let mut protected = serde_json::to_value(msg).unwrap();
                    let plain = json!({ "nf": "someone" });
                    match answer {
                        "another request's" => json(200, &protected),
                        "context gone" => {
                            let mut peer = node(A).unwrap();
                            peer.n32f_security = None;
                            sepp_self().read().unwrap().node_update(&peer);
                            json(200, &protected)
                        }
                        "genuine" => {
                            *earlier.lock().unwrap() = protected.clone();
                            json(200, &protected)
                        }
                        "repeated" => json(200, &earlier.lock().unwrap()),
                        "plain" => json(200, &plain),
                        "empty" => SbiResponse::with_status(204),
                        "altered" => {
                            let tag = &mut protected["reformattedData"]["tag"];
                            let first = if tag.as_str().unwrap().starts_with('A') {
                                "B"
                            } else {
                                "A"
                            };
                            *tag = json!(format!("{first}{}", &tag.as_str().unwrap()[1..]));
                            json(200, &protected)
                        }
                        "over its limit" => json(429, &plain).with_header("Retry-After", "7"),
                        "over some limit" => json(429, &plain).with_header("Retry-After", "a\"b"),
                        "refused" => json(403, &json!({ "cause": "POLICY_MISMATCH" })),
                        "created" => json(201, &plain),
                        other => panic!("{other}"),
                    }
                };
                async move { response }
            },
        )
        .await
    };
    let set_api_root = |root: String| {
        let mut peer = node(A).unwrap();
        peer.peer_api_root = Some(root);
        sepp_self().read().unwrap().node_update(&peer);
    };
    set_api_root(format!("https://localhost:{}", addr.port()));
    let (client_cert, client_key) = home.pki.issue(&[HOME]);
    set_n32_client_tls(Some(N32TlsConfig {
        client_cert: Some(client_cert),
        client_key: Some(client_key),
        ca_cert: Some(home.pki.path("ca.crt")),
        ..Default::default()
    }));
    let (_sbi, nf) = consumer().await;
    let to_peer_a = || {
        let mut request = SbiRequest::post("/nudm-uecm/v1/x/registrations");
        request.http.set_content("{}");
        request.http.set_header(
            "3gpp-Sbi-Target-apiRoot",
            "https://udm.5gc.mnc001.mcc001.3gppnetwork.org",
        );
        request
    };
    let send = || {
        let request = to_peer_a();
        let nf = &nf;
        async move {
            let response = nf.send_request(request).await.expect("SBI request");
            let body = response.http.content.unwrap_or_default();
            (
                response.status,
                serde_json::from_str::<Value>(&body).unwrap_or(Value::Null),
            )
        }
    };

    assert_eq!(send().await, (201, json!({ "nf": "target" })));
    for (kind, reported) in [
        ("plain", true),
        ("altered", true),
        ("repeated", true),
        ("another request's", true),
        ("empty", false),
        ("refused", false),
        ("created", false),
    ] {
        *answer.lock().unwrap() = kind;
        reports.lock().unwrap().clear();
        let before = requests.lock().unwrap().len();
        let (status, body) = send().await;
        assert_eq!(status, 502, "{kind}: {body}");
        assert!(body.get("cause").is_none(), "{kind}: {body}");
        let detail = body["detail"].as_str().unwrap();
        assert!(detail.contains("may have been processed"), "{kind}: {body}");
        assert!(!body.to_string().contains("someone"), "{kind}: {body}");
        assert_eq!(requests.lock().unwrap().len(), before + 1, "{kind}: once");

        for _ in 0..100 {
            if !reported || !reports.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let got = reports.lock().unwrap().clone();
        assert_eq!(got.len(), usize::from(reported), "{kind}: {got:?}");
        if let Some(report) = got.first() {
            assert_eq!(report["n32fErrorType"], "INTEGRITY_CHECK_FAILED", "{kind}");
            assert_eq!(report["n32fContextId"], a_ctx.local_context_id, "{kind}");
            if kind == "plain" {
                let request = requests.lock().unwrap().last().cloned().unwrap();
                assert_eq!(report["n32fMessageId"], request, "the request it answers");
            }
        }
    }
    // The peer SEPP takes no more messages: the consumer NF gets to know that and when
    // to come back, and nothing else that the peer wrote.
    for (kind, wait) in [("over its limit", "7"), ("over some limit", "1")] {
        *answer.lock().unwrap() = kind;
        let request = to_peer_a();
        let response = nf.send_request(request).await.expect("SBI request");
        assert_eq!(response.status, 429, "{kind}");
        let header = response.http.get_header("Retry-After");
        assert_eq!(header.map(String::as_str), Some(wait), "{kind}");
        let body = response.http.content.unwrap_or_default();
        assert!(body.contains("NF_CONGESTION_RISK"), "{kind}: {body}");
        assert!(!body.contains("someone"), "{kind}: {body}");
    }
    // The handshake is renewed while the request is under way: the answer is
    // verified with the context of the request.
    let security = node(A).unwrap().n32f_security;
    *answer.lock().unwrap() = "context gone";
    assert_eq!(send().await.0, 201);
    let mut peer = node(A).unwrap();
    assert!(peer.n32f_security.is_none());
    peer.n32f_security = security;
    sepp_self().read().unwrap().node_update(&peer);

    // Nothing listens there, so the request was not sent.
    set_api_root(format!("https://localhost:{}", refused_port()));
    let (status, body) = send().await;
    assert_eq!(status, 502, "{body}");
    assert_eq!(body["cause"], "TARGET_NF_NOT_REACHABLE");
    set_n32_client_tls(None);
}

/// In TLS mode too, `TARGET_NF_NOT_REACHABLE` means that the request was not
/// sent: the connection was refused or the TLS handshake failed. A request that
/// was sent and got no answer may have been processed.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_that_was_not_sent_is_told_from_one_without_an_answer() {
    let _one = ONE_AT_A_TIME.lock().await;
    reset_home(SbiProfile::Production, false);
    let pki = Pki::new();
    let hits = Arc::new(AtomicUsize::new(0));
    // A SEPP that never answers an N32-f request.
    let silent = |names: &'static [&'static str]| {
        let (cert, key) = pki.issue(names);
        let hits = hits.clone();
        sbi_server_on_free_port_with(
            |addr| SbiServerConfig::new(addr).with_tls(key, cert),
            move |req: SbiRequest| {
                let hits = hits.clone();
                async move {
                    if !req.header.uri.starts_with("/n32c-handshake/") {
                        hits.fetch_add(1, Ordering::SeqCst);
                        std::future::pending::<()>().await;
                    }
                    let answer = json!({ "sender": A, "selectedSecCapability": "TLS" });
                    SbiResponse::ok().with_json_body(&answer).unwrap()
                }
            },
        )
    };
    let (_a, a_addr) = silent(&["localhost", A]).await;
    let (_b, b_addr) = silent(&["localhost", B]).await;
    let (client_cert, client_key) = pki.issue(&[HOME]);
    let tls = N32TlsConfig {
        client_cert: Some(client_cert),
        client_key: Some(client_key),
        ca_cert: Some(pki.path("ca.crt")),
        ..Default::default()
    };
    let root = |port: u16| format!("https://localhost:{port}");
    initiate_n32c_handshake(A, &root(a_addr.port()), Some(&tls))
        .await
        .expect("handshake with A");
    set_n32_client_tls(Some(tls));
    let (_sbi, nf) = consumer().await;

    for (what, port, sent) in [
        ("connection refused", refused_port(), false),
        ("certificate of another SEPP", b_addr.port(), false),
        ("no answer", a_addr.port(), true),
    ] {
        let mut peer = node(A).unwrap();
        peer.peer_api_root = Some(root(port));
        sepp_self().read().unwrap().node_update(&peer);
        let mut request = SbiRequest::post("/nudm-uecm/v1/x/registrations");
        request.http.set_header(
            "3gpp-Sbi-Target-apiRoot",
            "https://udm.5gc.mnc001.mcc001.3gppnetwork.org",
        );
        let response = nf.send_request(request).await.expect("SBI request");
        let body: Value = serde_json::from_str(&response.http.content.unwrap()).unwrap();
        assert_eq!(response.status, 502, "{what}: {body}");
        let cause = (!sent).then(|| json!("TARGET_NF_NOT_REACHABLE"));
        assert_eq!(body.get("cause"), cause.as_ref(), "{what}: {body}");
        assert_eq!(hits.load(Ordering::SeqCst), usize::from(sent), "{what}");
    }
    set_n32_client_tls(None);
}

/// No log line of this SEPP, at any level, and no error answer has a part of a
/// message: not its path, query, header values, body, or the `Location` of its
/// answer. Checked with a subscriber identifier and a callback token in each of
/// them, in both directions, for messages that pass and for those that fail.
#[tokio::test(flavor = "multi_thread")]
async fn a_log_line_has_no_part_of_a_message() {
    const SUPI: &str = "imsi-001017766554433";
    const TOKEN: &str = "cb7f3a91d2e4";
    assert!(nextgcore_core::test_log::init(), "the capturing logger");
    let watches = [SUPI, TOKEN].map(nextgcore_core::test_log::watch);
    let all = nextgcore_core::test_log::watch("nextgcore_seppd");

    let _one = ONE_AT_A_TIME.lock().await;
    let home = Home::start(true).await;
    let a = home.peer(&[A]);
    let ctx = Arc::new(a.establish_prins(A).await);
    let url = format!("/namf-callback/v1/{SUPI}/sm-context-status/{TOKEN}?supi={SUPI}&t={TOKEN}");
    let marked = format!("https://nf/{SUPI}/{TOKEN}?supi={SUPI}");
    let body = json!({ SUPI: { "uri": marked } }).to_string();

    // From the peer: a request that passes, one whose target is refused, and
    // broken ones.
    let headers = header("3gpp-Sbi-Callback", &marked);
    let message = |target: &str| {
        let body = Some(body.as_bytes());
        prins::protect_message(&ctx, "POST", &format!("{target}{url}"), &headers, body).unwrap()
    };
    let process = "/n32f-forward/v1/n32f-process";
    let as_json = |msg| serde_json::to_value(msg).unwrap();
    assert_eq!(a.post(process, as_json(message(&home.target))).await.0, 200);
    assert_eq!(home.hits(), 1);
    let registration = format!(
        "{}/nudm-uecm/v1/{SUPI}/registrations/smf-registrations/1",
        home.target
    );
    let registering = prins::protect_message(&ctx, "PUT", &registration, &headers, None).unwrap();
    assert_eq!(a.post(process, as_json(registering)).await.0, 200);
    let mut altered = as_json(message(&home.target));
    altered["reformattedData"]["ciphertext"] = json!(SUPI);
    let mut unknown = json!({ "reformattedData": SUPI });
    unknown["modificationsBlock"] = json!(TOKEN);
    let plain = json!({ "requestLine": url, "headers": marked });
    // Headers and IDs that are read before the message is verified.
    let part = |v: Value| {
        json!(nextgcore_seppd::jose::b64url_encode(
            v.to_string().as_bytes()
        ))
    };
    let entry =
        |header: Value| json!([{ "protected": part(header), "payload": "", "signature": "" }]);
    let mut encryption = as_json(message(&home.target));
    encryption["reformattedData"]["protected"] = part(json!({ "alg": SUPI, "enc": SUPI }));
    let mut signature = as_json(message(&home.target));
    signature["modificationsBlock"] = entry(json!({ "alg": SUPI }));
    let mut signer = as_json(message(&home.target));
    signer["modificationsBlock"] = entry(json!({ "alg": "ES256", "kid": SUPI }));
    let mut context = as_json(message(&home.target));
    let meta = json!({ "n32fContextId": SUPI, "messageId": SUPI, "authorizedIpxId": SUPI });
    context["reformattedData"]["aad"] = part(json!({ "metaData": meta }));
    let to = format!("{}{url}", home.target);
    let method = prins::protect_message(&ctx, SUPI, &to, &headers, None).unwrap();
    for (what, sent) in [
        ("an encryption algorithm", encryption),
        ("a signature algorithm", signature),
        ("a signer", signer),
        ("a context", context),
        ("a method", as_json(method)),
        ("a refused target", as_json(message(&marked))),
        ("altered", altered),
        ("not a message", unknown),
        ("not protected", plain),
    ] {
        let (_, answer) = a.post(process, sent).await;
        let answer = answer.to_string();
        assert!(!answer.contains(SUPI), "{what}: {answer}");
        assert!(!answer.contains(TOKEN), "{what}: {answer}");
    }
    for path in [
        url.as_str(),
        "/n32c-handshake/v1/n32f-error",
        "/n32c-handshake/v1/n32f-terminate",
        "/n32c-handshake/v1/exchange-capability",
        "/n32c-handshake/v1/exchange-params",
    ] {
        let (status, answer) = a.post(path, json!(SUPI)).await;
        assert!((400..500).contains(&status), "{path}: {status}");
        assert!(!answer.to_string().contains(SUPI), "{path}: {answer}");
    }
    let unknown = json!({ "n32fContextId": SUPI });
    let (status, answer) = a.post("/n32c-handshake/v1/n32f-terminate", unknown).await;
    assert_eq!(status, 404, "{answer}");
    assert!(!answer.to_string().contains(SUPI), "{answer}");
    let report = json!({
        "n32fMessageId": SUPI,
        "n32fErrorType": "MESSAGE_RECONSTRUCTION_FAILED",
        "n32fContextId": ctx.peer_context_id,
        "errorDetailsList": [{ "attribute": url, "msgReconstructFailReason": SUPI }],
    });
    let (status, answer) = a.post("/n32c-handshake/v1/n32f-error", report).await;
    assert_eq!(status, 204, "{answer}");

    // To the peer: an answer with a Location, and errors with a text.
    let kind = Arc::new(Mutex::new("answer"));
    let (cert, key) = home.pki.issue(&["localhost", A]);
    let (_peer, addr) = {
        let (ctx, kind, marked) = (ctx.clone(), kind.clone(), marked.clone());
        sbi_server_on_free_port_with(
            |addr| SbiServerConfig::new(addr).with_tls(key, cert),
            move |req: SbiRequest| {
                let content = req.http.content.unwrap_or_default();
                let response = match *kind.lock().unwrap() {
                    "answer" => {
                        let msg = serde_json::from_str(&content).unwrap();
                        let id = prins::unprotect_message(&ctx, &msg).unwrap().message_id;
                        let headers = header("Location", &marked);
                        let body = Some(marked.as_bytes());
                        let msg = prins::protect_response_message(&ctx, &id, 201, &headers, body);
                        SbiResponse::with_status(200)
                            .with_json_body(&msg.unwrap())
                            .unwrap()
                    }
                    "refused" => SbiResponse::with_status(403)
                        .with_json_body(&json!({ "cause": SUPI, "detail": marked }))
                        .unwrap(),
                    _ => SbiResponse::with_status(200)
                        .with_json_body(&json!({ "reformattedData": marked }))
                        .unwrap(),
                };
                async move { response }
            },
        )
        .await
    };
    let mut peer = node(A).unwrap();
    peer.peer_api_root = Some(format!("https://localhost:{}", addr.port()));
    sepp_self().read().unwrap().node_update(&peer);
    let (client_cert, client_key) = home.pki.issue(&[HOME]);
    set_n32_client_tls(Some(N32TlsConfig {
        client_cert: Some(client_cert),
        client_key: Some(client_key),
        ca_cert: Some(home.pki.path("ca.crt")),
        ..Default::default()
    }));
    let (_sbi, nf) = consumer().await;
    let peer_nf = "https://amf.5gc.mnc001.mcc001.3gppnetwork.org";
    let reference = format!("/nudm-sdm/v2/{SUPI}/%7B%22encBlockIndex%22:0%7D?t={TOKEN}");
    for (what, target, status) in [
        ("answer", peer_nf, 201),
        ("reference", peer_nf, 400),
        ("refused", peer_nf, 502),
        ("not protected", peer_nf, 502),
        ("no peer", marked.as_str(), 404),
        ("no target", "", 400),
    ] {
        *kind.lock().unwrap() = what;
        let uri = match what {
            "answer" => &registration,
            "reference" => &reference,
            _ => &url,
        };
        let mut request = SbiRequest::post(uri.as_str());
        request.http.set_content(body.clone());
        request
            .http
            .set_header("3gpp-Sbi-Callback", marked.as_str());
        if !target.is_empty() {
            request.http.set_header("3gpp-Sbi-Target-apiRoot", target);
        }
        let answer = nf.send_request(request).await.expect("SBI request");
        let text = answer.http.content.unwrap_or_default();
        assert_eq!(answer.status, status, "{what}: {text}");
        if status >= 400 {
            assert!(!text.contains(SUPI), "{what}: {text}");
            assert!(!text.contains(TOKEN), "{what}: {text}");
        }
    }
    set_n32_client_tls(None);

    // The lines are there, so that the check is not empty.
    let seen = all.records();
    for line in [
        "PRINS protect: POST",
        "PRINS unprotect OK: POST",
        "N32 request: ",
        "N32-f: refusing target NF",
        "msg_id=malformed type=",
        "alg=unknown enc=unknown",
        "alg [unknown]",
        "signer has no registered key",
        "for unknown context [malformed]",
        "PRINS unprotect OK: unknown",
        "n32f-terminate of malformed",
        "N32-f PRINS request verified: POST unknown (peer",
        "N32-f PRINS request verified: PUT nudm-uecm (peer",
        "SBI forward POST nudm-uecm -> peer",
        "SBI forward POST unknown to peer",
        "outcome unknown",
    ] {
        assert!(seen.iter().any(|r| r.contains(line)), "no line {line:?}");
    }
    for watch in &watches {
        let found = own_lines(watch);
        assert!(found.is_empty(), "{found:#?}");
    }
}

/// The lines of seppd itself. The other crates write their own, some of them
/// below `info` with the frames of a connection.
fn own_lines(watch: &nextgcore_core::test_log::Watch) -> Vec<String> {
    let own = |line: &String| {
        let target = line.split(' ').nth(1);
        target.is_some_and(|t| t.starts_with("nextgcore_seppd"))
    };
    watch.records().into_iter().filter(own).collect()
}

/// The same for a request from the peer in TLS mode, which is the SBI request
/// itself.
#[tokio::test(flavor = "multi_thread")]
async fn a_log_line_has_no_part_of_a_request_in_tls_mode() {
    const SUPI: &str = "imsi-001017766554434";
    const TOKEN: &str = "cb7f3a91d2e5";
    assert!(nextgcore_core::test_log::init(), "the capturing logger");
    let watches = [SUPI, TOKEN].map(nextgcore_core::test_log::watch);
    let all = nextgcore_core::test_log::watch("nextgcore_seppd");

    let _one = ONE_AT_A_TIME.lock().await;
    let home = Home::start(false).await;
    let a = home.peer(&[A]);
    assert_eq!(a.negotiate(A, Value::Null).await.0, 200);
    let refused = format!("https://nf/{SUPI}/{TOKEN}");
    for (service, target, status) in [
        ("nudm-uecm", home.target.as_str(), 204),
        ("namf-callback", home.target.as_str(), 204),
        ("nudm-uecm", refused.as_str(), 400),
    ] {
        let mut request = SbiRequest::post(format!("/{service}/v1/{SUPI}/{TOKEN}?t={TOKEN}"));
        request.http.set_header("3gpp-Sbi-Target-apiRoot", target);
        request
            .http
            .set_header("3gpp-Sbi-Callback", refused.as_str());
        request
            .http
            .set_content(json!({ "supi": SUPI }).to_string());
        let (got, answer) = a.send(request).await;
        assert_eq!(got, status, "{answer}");
        assert!(!answer.to_string().contains(SUPI), "{answer}");
    }
    // Names that are not those of the certificate.
    for (status, answer) in [
        a.negotiate(SUPI, Value::Null).await,
        a.send_tls(&home.target, Some(SUPI)).await,
    ] {
        assert_eq!(status, 403, "{answer}");
        assert!(!answer.to_string().contains(SUPI), "{answer}");
    }
    let seen = all.records();
    for line in [
        "forwarding to the target NF: POST nudm-uecm",
        "forwarding to the target NF: POST unknown",
        "N32-f: refusing target NF",
        "it claims SEPP [malformed]",
        "stated sender [malformed]",
    ] {
        assert!(seen.iter().any(|r| r.contains(line)), "no line {line:?}");
    }
    for watch in &watches {
        let found = own_lines(watch);
        assert!(found.is_empty(), "{found:#?}");
    }
}

/// TS 33.310 §5.2.2.2 on the listener: a peer SEPP whose certificate is revoked,
/// or of a CA without a list, is refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_with_a_revoked_certificate_is_refused() {
    let _one = ONE_AT_A_TIME.lock().await;
    let (common, ca_a, ca_b) = (Pki::new(), Pki::new(), Pki::new());
    let (cert, key) = common.issue(&["localhost", HOME]);
    reset_home(SbiProfile::Production, false);
    set_peer_cas(&[(A, &ca_a), (B, &ca_b)]);
    // The second certificate of A replaced the first.
    let revocation = ca_a.revoke(&[A]);
    let tls = N32TlsConfig {
        cert: Some(cert),
        key: Some(key),
        revocation,
        ..Default::default()
    };
    let (port, _n32) = listen(Some(&tls)).await;
    for (issuer, names, sender, wanted) in [
        (&ca_a, &[A][..], A, None),
        (&ca_b, &[B][..], B, None),
        (&ca_a, &[A, "new.a.example"][..], A, Some(200)),
    ] {
        let got = Peer::of(issuer, names, port, &common)
            .try_negotiate(sender)
            .await;
        assert_eq!(got, wanted, "{names:?}");
    }
}

/// The same when dialling.
#[tokio::test(flavor = "multi_thread")]
async fn a_dialled_peer_with_a_revoked_certificate_is_refused() {
    let _one = ONE_AT_A_TIME.lock().await;
    let (pki, other) = (Pki::new(), Pki::new());
    let (client_cert, client_key) = pki.issue(&[HOME]);
    let (cert, key) = pki.issue(&["localhost", B]);
    let (_server, addr) = sbi_server_on_free_port_with(
        |addr| SbiServerConfig::new(addr).with_tls(key, cert),
        move |_req: SbiRequest| async move {
            let answer = json!({ "sender": B, "selectedSecCapability": "TLS" });
            SbiResponse::ok().with_json_body(&answer).unwrap()
        },
    )
    .await;
    let root = format!("https://localhost:{}", addr.port());
    for (revocation, accepted) in [
        (pki.revoke(&["localhost", B]), false),
        (other.revoke(&[B]), false),
        (Revocation::off(), true),
    ] {
        reset_home(SbiProfile::Production, false);
        let tls = N32TlsConfig {
            client_cert: Some(client_cert.clone()),
            client_key: Some(client_key.clone()),
            ca_cert: Some(pki.path("ca.crt")),
            revocation: revocation.clone(),
            ..Default::default()
        };
        let outcome = initiate_n32c_handshake(B, &root, Some(&tls)).await;
        assert_eq!(outcome.is_ok(), accepted, "{revocation:?}: {outcome:?}");
    }
}

/// #3456, TS 33.310 §6.1a: the list is fetched from where the certificate of the peer names
/// it, on both sides. The peer is refused until it is there.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_is_checked_with_the_list_that_its_certificate_names_3456() {
    let _one = ONE_AT_A_TIME.lock().await;
    let lists = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let host = lists.local_addr().unwrap().to_string();
    let common = Pki::new();
    let ca = Arc::new(Pki::with_lists_at(format!("http://{host}/ca.crl")));
    // It names both the client certificate and the server certificate of the peer.
    let (client, server) = ([A, "old.a.example"], ["localhost", "old.a.example", A]);
    let list = std::fs::read(ca.revoke_all(&[&client, &server]).path.unwrap()).unwrap();
    std::thread::spawn(move || {
        use std::io::{Read, Write};
        for mut stream in lists.incoming().flatten() {
            let _ = stream.read(&mut [0; 1024]);
            let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n", list.len());
            let _ = stream.write_all(&[head.as_bytes(), b"\r\n", &list].concat());
        }
    });
    let fetching = || Revocation {
        fetcher: Some(CrlFetcher::new(&[&host]).unwrap()),
        ..Revocation::off()
    };

    let (cert, key) = common.issue(&["localhost", HOME]);
    reset_home(SbiProfile::Production, false);
    set_peer_cas(&[(A, &ca)]);
    let tls = N32TlsConfig {
        cert: Some(cert),
        key: Some(key),
        revocation: fetching(),
        ..Default::default()
    };
    let (port, _n32) = listen(Some(&tls)).await;
    let peer = |names: &[&str]| Peer::of(&ca, names, port, &common);
    let mut answer = None;
    for _ in 0..100 {
        answer = peer(&[A]).try_negotiate(A).await;
        if answer.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(answer, Some(200));
    assert_eq!(peer(&client).try_negotiate(A).await, None);

    let (client_cert, client_key) = common.issue(&[HOME]);
    let tls = N32TlsConfig {
        client_cert: Some(client_cert),
        client_key: Some(client_key),
        ca_cert: Some(ca.path("ca.crt")),
        revocation: fetching(),
        ..Default::default()
    };
    for (names, accepted) in [(&["localhost", A][..], true), (&server[..], false)] {
        let (cert, key) = ca.issue(names);
        let (_server, addr) = sbi_server_on_free_port_with(
            |addr| SbiServerConfig::new(addr).with_tls(key, cert),
            move |_req: SbiRequest| async move {
                let answer = json!({ "sender": A, "selectedSecCapability": "TLS" });
                SbiResponse::ok().with_json_body(&answer).unwrap()
            },
        )
        .await;
        let root = format!("https://localhost:{}", addr.port());
        let mut outcome = false;
        // The list is there when the second one is dialled.
        for _ in 0..if accepted { 200 } else { 20 } {
            reset_home(SbiProfile::Production, false);
            outcome = initiate_n32c_handshake(A, &root, Some(&tls)).await.is_ok();
            if outcome {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(outcome, accepted, "{names:?}");
    }
}

/// The real program with `--n32-crl-host` asks for the list that the certificate of a peer
/// names, and does not say that nothing is checked. The option is enough for the lenient flag.
#[tokio::test(flavor = "multi_thread")]
async fn the_option_makes_seppd_fetch_the_lists_3456() {
    let lists = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = lists.local_addr().unwrap().to_string();
    let ca = Pki::with_lists_at(format!("http://{host}/ca.crl"));
    let (cert, key) = ca.issue(&["localhost", HOME]);
    let port = free_port();
    let log = ca.path("log");
    let mut seppd = tokio::process::Command::new(env!("CARGO_BIN_EXE_nextgcore-seppd"))
        .args(["-c", "/nonexistent/sepp.yaml", "--sbi-addr", "127.0.0.1"])
        .args(["--sbi-port", &free_port().to_string(), "--sender", HOME])
        .args(["--n32-addr", "127.0.0.1", "--n32-port", &port.to_string()])
        .args(["--tls", "--tls-cert", &cert, "--tls-key", &key])
        .args(["--n32-mtls-cacert", &ca.path("ca.crt")])
        .args(["--n32-crl-host", &host])
        .arg("--n32-allow-insecure-crl-failure")
        .env("NEXTGCORE_SBI_PROFILE", "dev")
        .env("SEPP_METRICS_PORT", "0")
        .stdout(std::process::Stdio::null())
        .stderr(std::fs::File::create(&log).unwrap())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let dial = async {
        loop {
            Peer::of(&ca, &[A], port, &ca).try_negotiate(A).await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    let asked = tokio::select! {
        _ = lists.accept() => true,
        () = dial => false,
        () = tokio::time::sleep(Duration::from_secs(30)) => false,
    };
    seppd.kill().await.unwrap();
    let log = std::fs::read_to_string(&log).unwrap();
    assert!(asked, "{log}");
    assert!(!log.contains("not checked for revocation"), "{log}");
}

/// The most connections that one client of the SBI library opens.
const POOLED: usize = 4;

/// TS 29.500 §6.1.4.3.4: messages go over connections that are there already, to the
/// target NF and, over N32-f, to the peer SEPP, in both security modes. A renewed
/// client certificate or another address of the peer counts for the next message.
#[tokio::test(flavor = "multi_thread")]
async fn a_hundred_messages_use_a_few_connections_on_each_hop() {
    let _one = ONE_AT_A_TIME.lock().await;
    for prins in [false, true] {
        let home = Home::start(prins).await;
        let a = home.peer(&[A]);
        let ctx = if prins {
            Some(a.establish_prins(A).await)
        } else {
            let (status, body) = a.negotiate(A, claim(&[("001", "01")])).await;
            assert_eq!(status, 200, "{body}");
            None
        };
        for _ in 0..100 {
            let (status, body) = match &ctx {
                Some(ctx) => a.send_prins(ctx, &home.target).await,
                None => a.send_tls(&home.target, None).await,
            };
            assert!((200..300).contains(&status), "{status} {body}");
        }
        assert_eq!(home.hits(), 100);
        let used = home.connections.lock().unwrap().len();
        assert!((1..=POOLED).contains(&used), "to the target NF: {used}");

        // The other direction. The peer SEPP answers 403 to every message, which is
        // enough to see the connection and its client certificate.
        let (cert, key) = home.pki.issue(&["localhost", A]);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let mut servers = Vec::new();
        for _ in 0..2 {
            let (cert, key, seen) = (cert.clone(), key.clone(), seen.clone());
            let ca = home.pki.path("ca.crt");
            let server = sbi_server_on_free_port_with(
                move |addr| {
                    let mut config = SbiServerConfig::new(addr).with_tls(key, cert);
                    config.verify_client = true;
                    config.verify_client_cacert = Some(ca);
                    config
                },
                move |req: SbiRequest| {
                    let from = (req.peer_addr.unwrap(), req.peer_cert_dns_sans.join(","));
                    seen.lock().unwrap().push(from);
                    async { SbiResponse::with_status(403) }
                },
            );
            servers.push(server.await);
        }
        let connections = |count: usize| -> (usize, String) {
            let seen = std::mem::take(&mut *seen.lock().unwrap());
            assert_eq!(seen.len(), count);
            let name = seen[0].1.clone();
            assert!(seen.iter().all(|(_, n)| *n == name), "{seen:?}");
            let from: HashSet<_> = seen.into_iter().map(|(addr, _)| addr).collect();
            (from.len(), name)
        };
        let tls = {
            let (cert, key) = home.pki.issue(&[HOME]);
            let (own_cert, own_key) = (home.pki.path("own.crt"), home.pki.path("own.key"));
            std::fs::copy(cert, &own_cert).unwrap();
            std::fs::copy(key, &own_key).unwrap();
            N32TlsConfig {
                client_cert: Some(own_cert),
                client_key: Some(own_key),
                ca_cert: Some(home.pki.path("ca.crt")),
                ..Default::default()
            }
        };
        let send = |count: usize| {
            let tls = tls.clone();
            async move {
                for _ in 0..count {
                    let id = node(A).unwrap().id;
                    let target = "https://udm.5gc.mnc001.mcc001.3gppnetwork.org";
                    let headers = header("3gpp-Sbi-Target-apiRoot", target);
                    let _ =
                        forward_via_n32f(id, "GET", "/x/v1/y", &headers, None, Some(&tls)).await;
                }
            }
        };
        let dial = |server: usize| {
            let mut peer = node(A).unwrap();
            let port = servers[server].1.port();
            peer.peer_api_root = Some(format!("https://localhost:{port}"));
            sepp_self().read().unwrap().node_update(&peer);
        };
        dial(0);
        send(100).await;
        let (used, name) = connections(100);
        assert!((1..=POOLED).contains(&used), "to the peer SEPP: {used}");
        assert_eq!(name, HOME);

        let (cert, key) = home.pki.issue(&[HOME, "renewed.example"]);
        std::fs::copy(cert, tls.client_cert.as_ref().unwrap()).unwrap();
        std::fs::copy(key, tls.client_key.as_ref().unwrap()).unwrap();
        send(1).await;
        let (_, name) = connections(1);
        assert!(name.contains("renewed.example"), "{name}");

        dial(1);
        let first = seen.clone();
        servers[0].0.stop().await.unwrap();
        send(1).await;
        assert_eq!(first.lock().unwrap().len(), 1, "at the new address");
    }
}

/// The value of a sample of `sepp_n32_rate_limited_total`.
fn limited(interface: &str, limit: &str) -> u64 {
    let mut text = String::new();
    render_metrics(&mut text);
    let labels = format!("{{interface=\"{interface}\",limit=\"{limit}\"}} ");
    let line = text.lines().find_map(|line| line.split_once(&labels));
    line.unwrap_or_else(|| panic!("{labels} in {text}"))
        .1
        .parse()
        .unwrap()
}

/// TS 33.501 §5.9.3.2: a peer SEPP above its limit gets 429, on N32-c and N32-f apart,
/// and its messages do not reach the target NF. Another peer is served meanwhile.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_over_its_limit_gets_429_and_another_is_served() {
    let _one = ONE_AT_A_TIME.lock().await;
    let home = Home::start(false).await;
    // Two certificates of A are one peer, whatever else they name.
    let a = home.peer(&[A]);
    let also_a = home.peer(&["a.first.example", A]);
    let b = home.peer(&[B]);
    for (peer, fqdn, mnc) in [(&a, A, ("001", "01")), (&b, B, ("002", "02"))] {
        let (status, body) = peer.negotiate(fqdn, claim(&[mnc])).await;
        assert_eq!(status, 200, "{body}");
    }

    // Two seconds of messages may come at once, and time goes on in the test: rather
    // few per second, and many more messages than that.
    let start = std::time::Instant::now();
    set_limits(NO_LIMIT, Limits { peer: 5, total: 0 });
    let before = limited("n32f", "peer");
    let mut refused = 0;
    for i in 0..100 {
        let peer = if i % 2 == 0 { &a } else { &also_a };
        let mut request = SbiRequest::get("/nudm-sdm/v2/x/am-data");
        request
            .http
            .set_header("3gpp-Sbi-Target-apiRoot", &home.target);
        let response = peer.0.send_request(request).await.unwrap();
        if response.status == 204 {
            continue;
        }
        refused += 1;
        assert_eq!(response.status, 429);
        let after = response.http.get_header("Retry-After");
        assert_eq!(after.map(String::as_str), Some("1"));
        let body: Value = serde_json::from_str(&response.http.content.unwrap()).unwrap();
        assert_eq!(body["cause"], "NF_CONGESTION_RISK");
    }
    let most = 10 + 5 * (start.elapsed().as_secs() as usize + 1);
    assert!(home.hits() >= 10 && home.hits() <= most, "{}", home.hits());
    assert_eq!(home.hits() + refused, 100);
    assert_eq!(limited("n32f", "peer") - before, refused as u64);
    let hits = home.hits();
    assert_eq!(b.send_tls(&home.target, None).await.0, 204, "B is served");
    assert_eq!(home.hits(), hits + 1);
    let (status, _) = a.negotiate(A, claim(&[("001", "01")])).await;
    assert_eq!(status, 200, "N32-c has a limit of its own");

    // All peers together, on N32-c.
    set_limits(Limits { peer: 0, total: 1 }, NO_LIMIT);
    let before = limited("n32c", "total");
    let mut taken = 0;
    for _ in 0..20 {
        for (peer, fqdn, mnc) in [(&a, A, ("001", "01")), (&b, B, ("002", "02"))] {
            match peer.negotiate(fqdn, claim(&[mnc])).await.0 {
                200 => taken += 1,
                429 => {}
                status => panic!("{status}"),
            }
        }
    }
    assert!(taken >= 2, "{taken}");
    assert_eq!(limited("n32c", "total") - before, 40 - taken);
    assert!(taken < 40);
    assert_eq!(a.send_tls(&home.target, None).await.0, 204, "N32-f goes on");
    set_limits(NO_LIMIT, NO_LIMIT);
}

/// A request of a peer SEPP is not in the name of the SEPP that receives it.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_in_the_name_of_the_receiving_sepp_is_refused() {
    const OWN: &str = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d";
    const OTHER: &str = "1a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d";
    let _one = ONE_AT_A_TIME.lock().await;
    let resolved =
        nextgcore_sbi::nf_instance_id::nf_instance_id(nextgcore_sbi::types::NfType::Sepp);
    for prins in [false, true] {
        let home = Home::start(prins).await;
        let urn = format!("urn:uuid:{OWN}");
        let (cert, key) = home.pki.issue(&[HOME, &urn]);
        let port = home.target.rsplit(':').next().unwrap();
        let mut policy = N32fForwardPolicy::new(
            SbiProfile::Production,
            Vec::new(),
            vec![format!("localhost:{port}")],
        );
        policy.tls.ca_cert = home.pki.path("ca.crt");
        policy.tls.client_cert = Some(cert);
        policy.tls.client_key = Some(key);
        set_n32f_forward_policy(policy);
        let a = home.peer(&[A]);
        let ctx = if prins {
            Some(a.establish_prins(A).await)
        } else {
            let (status, body) = a.negotiate(A, claim(&[("001", "01")])).await;
            assert_eq!(status, 200, "{body}");
            None
        };

        let requests = |id: &str| {
            let form = format!("grant_type=client_credentials&nfInstanceId={id}&nfType=SEPP");
            let json = json!({ "nfInstanceId": id }).to_string();
            let subscription = json!({ "reqNfInstanceId": id }).to_string();
            let nfm = "/nnrf-nfm/v1";
            let form_type = "application/x-www-form-urlencoded";
            let json_type = "application/json";
            [
                (
                    "GET",
                    "/nudm-sdm/v2/x".to_string(),
                    Some(id.to_string()),
                    None,
                ),
                ("DELETE", format!("{nfm}/nf-instances/{id}"), None, None),
                (
                    "DELETE",
                    format!("{nfm}/nf-instances/{}", id.replace('-', "%2D")),
                    None,
                    None,
                ),
                (
                    "POST",
                    "/oauth2/token".into(),
                    None,
                    Some((form_type, form.clone())),
                ),
                (
                    "POST",
                    "/oauth2/token".into(),
                    None,
                    Some((form_type, form.replace('-', "%2d"))),
                ),
                (
                    "POST",
                    "/oauth2/token".into(),
                    None,
                    Some((json_type, json)),
                ),
                (
                    "POST",
                    format!("{nfm}/subscriptions"),
                    None,
                    Some((json_type, subscription)),
                ),
            ]
        };
        for (id, expected) in [
            (OWN.to_string(), 403),
            (OWN.to_uppercase(), 403),
            (resolved.to_string(), 403),
            (OTHER.to_string(), 204),
        ] {
            for (method, path, requester, body) in requests(&id) {
                let before = home.hits();
                let mut headers = Vec::new();
                if let Some(id) = requester {
                    headers.push((
                        "3gpp-Sbi-Discovery-requester-nf-instance-id".to_string(),
                        id,
                    ));
                }
                if let Some((kind, _)) = &body {
                    headers.push(("content-type".to_string(), kind.to_string()));
                }
                let body = body.map(|(_, body)| body);
                if let Some(ctx) = &ctx {
                    let url = format!("{}{path}", home.target);
                    let bytes = body.as_deref().map(str::as_bytes);
                    let Ok(msg) = prins::protect_message(ctx, method, &url, &headers, bytes) else {
                        // PRINS carries JSON bodies only.
                        assert!(headers.iter().any(|(_, v)| v.contains("form")), "{path}");
                        continue;
                    };
                    let msg = serde_json::to_value(msg).unwrap();
                    a.post("/n32f-forward/v1/n32f-process", msg).await;
                } else {
                    let mut request = SbiRequest::get(&path);
                    request.header.method = method.to_string();
                    request
                        .http
                        .set_header("3gpp-Sbi-Target-apiRoot", &home.target);
                    for (name, value) in &headers {
                        request.http.set_header(name, value);
                    }
                    if let Some(body) = body {
                        request.http.set_content(body);
                    }
                    let (status, answer) = a.send(request).await;
                    assert_eq!(status, expected, "{method} {path}: {answer}");
                }
                let reached = home.hits() - before;
                assert_eq!(
                    reached,
                    usize::from(expected == 204),
                    "{prins} {method} {path}"
                );
            }
        }
    }
}

/// #1870 for SCPs: a peer SEPP names an SCP, and a target NF behind it, inside this PLMN
/// only.
#[tokio::test(flavor = "multi_thread")]
async fn an_scp_that_a_peer_names_is_in_this_plmn() {
    let _one = ONE_AT_A_TIME.lock().await;
    let home = Home::start(false).await;
    let a = home.peer(&[A]);
    let offer = json!({
        "sender": A,
        "supportedSecCapabilityList": ["TLS"],
        "plmnIdList": claim(&[("001", "01")]),
        "3GppSbiTargetApiRootSupported": true,
    });
    let (status, body) = a
        .post("/n32c-handshake/v1/exchange-capability", offer)
        .await;
    assert_eq!(status, 200, "{body}");
    let own = home.target.as_str();
    let cleartext = own.replace("https", "http");
    let outside = "https://scp.outside.example";
    for (scp, target, status) in [
        (own, None, 204),
        (own, Some(own), 204),
        (outside, None, 400),
        (&cleartext, None, 400),
        (own, Some(outside), 400),
        ("scp", None, 400),
    ] {
        let mut request = SbiRequest::get("/nudm-sdm/v2/x/am-data");
        request.http.set_header("3gpp-Sbi-Scp-apiRoot", scp);
        if let Some(target) = target {
            request.http.set_header("3gpp-Sbi-Target-apiRoot", target);
        }
        let before = home.hits();
        let (got, body) = a.send(request).await;
        assert_eq!(got, status, "{scp} {target:?}: {body}");
        let reached = home.hits() - before;
        assert_eq!(reached, usize::from(status == 204), "{scp} {target:?}");
    }
}
