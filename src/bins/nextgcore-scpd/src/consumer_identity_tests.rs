//! Whose access token a Model D request gets: a real SCP server with two
//! consumers, a stand-in NRF and a stand-in producer that record what they see.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nextgcore_sbi::client::{SbiClient, SbiClientConfig};
use nextgcore_sbi::constants::{custom_header, discovery_header};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::oauth::mint_cca;
use nextgcore_sbi::security::{SbiProfile, TlsPaths};
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use nextgcore_sbi::test_support::bound_listener;
use p256::ecdsa::SigningKey;

use crate::consumer_identity::{
    missing_trust_anchors_warning, Consumer, Policy, Proof, Refusal, Sender,
};
use crate::next_hop::{NextHops, Plmn};
use crate::proxy::{ScpProxy, ScpProxyConfig};

const AMF: &str = "0a000000-0000-4000-8000-000000000001";
const AMF_2: &str = "0a000000-0000-4000-8000-000000000004";
const SMF: &str = "0b000000-0000-4000-8000-000000000002";
const XFCC: &str = "x-forwarded-client-cert";
const OTHER_SCP: &str = "0c000000-0000-4000-8000-000000000003";

/// The PLMN of the SCP and another one, as the discovery headers have them.
const OWN_PLMN: &str = r#"[{"mcc":"999","mnc":"70"}]"#;
const PARTNER_PLMN: &str = r#"[{"mcc":"001","mnc":"01"}]"#;
const PARTNER_NETWORK: &str = "001-01; src: SEPP-sepp.partner.example";

/// The consumer to request a token for.
fn identify(request: &SbiRequest, policy: Policy<'_>, now: u64) -> Result<Consumer, Refusal> {
    let sender = Sender::of(request, policy, true, now).map_err(Refusal::NotShown)?;
    Ok(sender.consumer(request)?.expect("a token is requested"))
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A CA with its files: it issues TLS and assertion signing certificates.
struct Pki {
    dir: tempfile::TempDir,
    ca: rcgen::Certificate,
    ca_key: rcgen::KeyPair,
}

impl Pki {
    fn new() -> Self {
        let mut params = rcgen::CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "scpd test CA");
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca = params.self_signed(&ca_key).unwrap();
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("ca.crt"), ca.pem()).unwrap();
        Self { dir, ca, ca_key }
    }

    fn file(&self, name: &str) -> String {
        self.dir.path().join(name).display().to_string()
    }

    fn sign(&self, nf: Option<(&str, &[&str])>, key: &rcgen::KeyPair) -> rcgen::Certificate {
        let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        params
            .subject_alt_names
            .push(rcgen::SanType::IpAddress("127.0.0.1".parse().unwrap()));
        if let Some((id, nf_types)) = nf {
            params.subject_alt_names.push(rcgen::SanType::URI(
                format!("urn:uuid:{id}").as_str().try_into().unwrap(),
            ));
            if !nf_types.is_empty() {
                // NFTypes ::= SEQUENCE OF IA5String (TS 33.310 §6.1.3c.3)
                let mut body = Vec::new();
                for t in nf_types {
                    body.extend([0x16, t.len() as u8]);
                    body.extend_from_slice(t.as_bytes());
                }
                let mut der = vec![0x30, body.len() as u8];
                der.extend(body);
                params
                    .custom_extensions
                    .push(rcgen::CustomExtension::from_oid_content(
                        &[1, 3, 6, 1, 5, 5, 7, 1, 34],
                        der,
                    ));
            }
        }
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::hours(1);
        params.not_after = now + time::Duration::days(30);
        params.signed_by(key, &self.ca, &self.ca_key).unwrap()
    }

    /// Issue `<name>.crt` and `<name>.key`.
    fn issue(&self, name: &str, nf: Option<(&str, &[&str])>) {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = self.sign(nf, &key);
        std::fs::write(self.file(&format!("{name}.crt")), cert.pem()).unwrap();
        std::fs::write(self.file(&format!("{name}.key")), key.serialize_pem()).unwrap();
    }

    /// A CCA of `id`, signed with a key this CA certified for `id`.
    fn cca(&self, id: &str) -> String {
        self.cca_with(id, id, now(), 300)
    }

    fn cca_with(&self, subject: &str, certified: &str, iat: u64, lifetime: u64) -> String {
        let nf_type = if certified == SMF { "SMF" } else { "AMF" };
        self.cca_of_type(subject, (certified, &[nf_type]), iat, lifetime)
    }

    fn cca_of_type(
        &self,
        subject: &str,
        certified: (&str, &[&str]),
        iat: u64,
        lifetime: u64,
    ) -> String {
        self.cca_for("NRF", subject, certified, iat, lifetime)
    }

    fn cca_for(
        &self,
        audience: &str,
        subject: &str,
        certified: (&str, &[&str]),
        iat: u64,
        lifetime: u64,
    ) -> String {
        use p256::pkcs8::EncodePrivateKey;
        let key = SigningKey::from_slice(&[9u8; 32]).unwrap();
        let pkcs8 = key.to_pkcs8_der().unwrap();
        let certified_key = rcgen::KeyPair::try_from(pkcs8.as_bytes()).unwrap();
        let leaf = self.sign(Some(certified), &certified_key);
        mint_cca(
            &key,
            subject,
            audience,
            iat,
            lifetime,
            &[leaf.der().to_vec()],
        )
    }

    /// The `x-forwarded-client-cert` value for `<name>.crt`.
    fn xfcc(&self, name: &str) -> String {
        let certs = nextgcore_sbi::tls::load_certs(&self.file(&format!("{name}.crt"))).unwrap();
        let mut request = SbiRequest::get("/x");
        request.peer_cert_der = Some(Arc::new(certs[0].to_vec()));
        crate::proxy::forwarded_client_cert(&request).unwrap()
    }

    fn anchors(&self) -> Option<Vec<Vec<u8>>> {
        Some(vec![self.ca.der().to_vec()])
    }
}

/// What the stand-in NRF and producer saw, and how they answer.
#[derive(Default)]
struct Seen {
    discoveries: AtomicUsize,
    /// The parameters of each discovery.
    queries: Mutex<Vec<HashMap<String, String>>>,
    /// The token requests: body and `x-forwarded-client-cert`.
    tokens: Mutex<Vec<(String, Option<String>)>>,
    /// The `Authorization` of each request at the producer.
    producer: Mutex<Vec<Option<String>>>,
    /// The `x-forwarded-client-cert` of the last request at the producer.
    producer_xfcc: Mutex<Option<String>>,
    nrf_refuses: AtomicBool,
    producer_refuses: AtomicBool,
}

impl Seen {
    fn counts(&self) -> (usize, usize, usize) {
        (
            self.discoveries.load(Ordering::SeqCst),
            self.tokens.lock().unwrap().len(),
            self.producer.lock().unwrap().len(),
        )
    }
}

struct Net {
    pki: Pki,
    seen: Arc<Seen>,
    scp_port: u16,
    production: bool,
    _servers: Vec<SbiServer>,
}

impl Net {
    /// The production profile: the SCP requires a client certificate, and the
    /// producer is reached over TLS.
    async fn production(anchors: bool) -> Self {
        Self::start(true, anchors).await
    }

    /// The dev profile: cleartext, no client certificates.
    async fn dev(anchors: bool) -> Self {
        Self::start(false, anchors).await
    }

    async fn start(production: bool, anchors: bool) -> Self {
        Self::start_in(production, anchors, "scp.5gc.mnc070.mcc999.3gppnetwork.org").await
    }

    /// `name` tells the SCP its PLMN, if there is one in it.
    async fn start_in(production: bool, anchors: bool, name: &str) -> Self {
        let pki = Pki::new();
        pki.issue("server", None);
        pki.issue("scp", Some((OTHER_SCP, &["SCP"])));
        let seen = Arc::new(Seen::default());
        let tls = |config: SbiServerConfig| {
            if production {
                let mut config = config.with_tls(pki.file("server.key"), pki.file("server.crt"));
                config.verify_client = true;
                config.verify_client_cacert = Some(pki.file("ca.crt"));
                config
            } else {
                config
            }
        };

        let (listener, addr) = bound_listener().into_parts();
        let producer_port = addr.port();
        let producer = SbiServer::on_listener(tls(SbiServerConfig::new(addr)), listener);
        let state = seen.clone();
        producer
            .start(move |request: SbiRequest| {
                let state = state.clone();
                async move {
                    let bearer = request.http.get_header("Authorization").cloned();
                    state.producer.lock().unwrap().push(bearer.clone());
                    *state.producer_xfcc.lock().unwrap() = request.http.get_header(XFCC).cloned();
                    if state.producer_refuses.load(Ordering::SeqCst) {
                        return SbiResponse::with_status(401)
                            .with_header("WWW-Authenticate", "Bearer error=\"invalid_token\"");
                    }
                    SbiResponse::ok().with_body(bearer.unwrap_or_default(), "text/plain")
                }
            })
            .await
            .unwrap();

        let (listener, addr) = bound_listener().into_parts();
        let nrf_port = addr.port();
        let nrf = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        let state = seen.clone();
        nrf.start(move |request: SbiRequest| {
            let state = state.clone();
            async move {
                if request.header.uri == "/oauth2/token" {
                    let body = request.http.content.clone().unwrap_or_default();
                    let xfcc = request.http.get_header(XFCC).cloned();
                    let n = {
                        let mut tokens = state.tokens.lock().unwrap();
                        tokens.push((body, xfcc));
                        tokens.len()
                    };
                    if state.nrf_refuses.load(Ordering::SeqCst) {
                        return SbiResponse::with_status(400)
                            .with_body(r#"{"error":"invalid_client"}"#, "application/json");
                    }
                    return SbiResponse::ok().with_body(
                        serde_json::json!({
                            "access_token": format!("secret-token-{n}"),
                            "token_type": "Bearer",
                            "expires_in": 3600,
                        })
                        .to_string(),
                        "application/json",
                    );
                }
                state.discoveries.fetch_add(1, Ordering::SeqCst);
                let params = request.http.params.clone();
                state.queries.lock().unwrap().push(params);
                SbiResponse::ok().with_body(
                    serde_json::json!({
                        "validityPeriod": 3600,
                        "nfInstances": [{
                            "nfInstanceId": "udm-1",
                            "nfType": "UDM",
                            "nfStatus": "REGISTERED",
                            "ipv4Addresses": ["127.0.0.1"],
                            "nfServices": [{
                                "serviceInstanceId": "uecm",
                                "serviceName": "nudm-uecm",
                                "scheme": if production { "https" } else { "http" },
                                "ipEndPoints": [
                                    {"ipv4Address": "127.0.0.1", "port": producer_port}
                                ],
                            }],
                        }],
                    })
                    .to_string(),
                    "application/json",
                )
            }
        })
        .await
        .unwrap();

        let proxy = Arc::new(ScpProxy::new(ScpProxyConfig {
            nrf_uri: Some(format!("http://127.0.0.1:{nrf_port}")),
            nf_instance_id: Some("this-scp".into()),
            next_hops: NextHops::new(SbiProfile::Dev, Vec::new(), name, None, &[]).unwrap(),
            cca_trust_anchors: if anchors { pki.anchors() } else { None },
            sbi_profile: if production {
                SbiProfile::Production
            } else {
                SbiProfile::Dev
            },
            forward_tls: TlsPaths {
                cert: pki.file("server.crt"),
                key: pki.file("server.key"),
                ca_cert: pki.file("ca.crt"),
                client_cert: Some(pki.file("scp.crt")),
                client_key: Some(pki.file("scp.key")),
            },
            ..ScpProxyConfig::default()
        }));
        let (listener, addr) = bound_listener().into_parts();
        let scp = SbiServer::on_listener(tls(SbiServerConfig::new(addr)), listener);
        scp.start(move |request: SbiRequest| {
            let proxy = proxy.clone();
            async move { proxy.handle(request).await }
        })
        .await
        .unwrap();

        Self {
            pki,
            seen,
            scp_port: addr.port(),
            production,
            _servers: vec![producer, nrf, scp],
        }
    }

    /// Send `request` to the SCP, under production with the certificate `cert`.
    async fn send(&self, cert: &str, request: SbiRequest) -> SbiResponse {
        let mut config = SbiClientConfig::new("127.0.0.1", self.scp_port)
            .with_connect_timeout(Duration::from_secs(5))
            .with_request_timeout(Duration::from_secs(20));
        if self.production {
            config = config.with_https();
            config.ca_cert = Some(self.pki.file("ca.crt"));
            config.client_cert = Some(self.pki.file(&format!("{cert}.crt")));
            config.client_key = Some(self.pki.file(&format!("{cert}.key")));
        }
        SbiClient::new(config).send_request(request).await.unwrap()
    }

    /// Assert that `response` refuses the consumer and that neither the NRF nor
    /// the producer was asked anything since `before`.
    fn assert_refused(&self, response: &SbiResponse, before: (usize, usize, usize), why: &str) {
        assert_eq!(response.status, 403, "{why}");
        let problem: serde_json::Value = response.json_body().unwrap();
        assert_eq!(problem["cause"], "ACCESS_TOKEN_DENIED", "{why}");
        assert_eq!(
            response.http.get_header("Server").map(String::as_str),
            Some("SCP-scp.5gc.local"),
            "{why}"
        );
        assert_eq!(self.seen.counts(), before, "{why}: nobody may be asked");
    }

    /// Like [`Self::assert_refused`], for a request that needs no token.
    fn assert_no_discovery(
        &self,
        response: &SbiResponse,
        before: (usize, usize, usize),
        why: &str,
    ) -> String {
        assert_eq!(response.status, 400, "{why}: {:?}", response.http.content);
        let problem: serde_json::Value = response.json_body().unwrap();
        assert_eq!(problem["cause"], "INVALID_CLIENT", "{why}");
        let server = response.http.get_header("Server").map(String::as_str);
        assert_eq!(server, Some("SCP-scp.5gc.local"), "{why}");
        assert_eq!(self.seen.counts(), before, "{why}: nobody may be asked");
        let detail = problem["detail"].as_str().unwrap().to_string();
        for value in [AMF, AMF_2, SMF, "001", "999"] {
            assert!(!detail.contains(value), "{why}: {detail}");
        }
        detail
    }

    /// The parameters of the last discovery.
    fn last_query(&self) -> HashMap<String, String> {
        let queries = self.seen.queries.lock().unwrap();
        queries.last().cloned().expect("a discovery")
    }

    fn bearer(response: &SbiResponse) -> String {
        assert_eq!(response.status, 200, "{:?}", response.http.content);
        response.http.content.clone().unwrap_or_default()
    }

    fn token_body(&self, n: usize) -> String {
        self.seen.tokens.lock().unwrap()[n].0.clone()
    }
}

/// A Model D request that names `id` and `nf_type` as its consumer.
fn request(id: &str, nf_type: &str) -> SbiRequest {
    SbiRequest::post("/nudm-uecm/v1/registrations")
        .with_body("{}", "application/json")
        .with_header(discovery_header::TARGET_NF_TYPE, "UDM")
        .with_header(discovery_header::REQUESTER_NF_TYPE, nf_type)
        .with_header(discovery_header::REQUESTER_NF_INSTANCE_ID, id)
}

/// The request with an access token that serves, so that the SCP requests none.
fn with_own_token(request: SbiRequest) -> SbiRequest {
    use base64::Engine;
    let claims = serde_json::json!({
        "iss": "nrf", "sub": "any", "aud": "UDM", "scope": "nudm-uecm", "exp": now() + 300,
    });
    let part = |text: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(text);
    let token = format!(
        "Bearer {}.{}.c2ln",
        part(r#"{"alg":"ES256"}"#),
        part(&claims.to_string())
    );
    request.with_header("Authorization", token)
}

/// The ways to a discovery: with the discovery headers alone, with a routing binding, with
/// a target that is down, and for a default subscription. `needs_token`: without a token of
/// its own.
fn ways(request: &SbiRequest, needs_token: bool) -> Vec<(&'static str, SbiRequest)> {
    let request = if needs_token {
        request.clone()
    } else {
        with_own_token(request.clone())
    };
    let mut ways = vec![
        ("discovery", request.clone()),
        (
            "binding",
            request
                .clone()
                .with_header("3gpp-Sbi-Routing-Binding", "bl=nf-instance; nfinst=udm-1"),
        ),
        (
            "target",
            request
                .clone()
                .with_header(custom_header::TARGET_APIROOT, "https://127.0.0.1:1"),
        ),
    ];
    if !needs_token {
        let mut notification = request
            .with_header("3gpp-Sbi-Discovery-notification-type", "N1_MESSAGES")
            .with_header("3gpp-Sbi-Discovery-n1-msg-class", "5GMM");
        notification.header.uri = "/scp-default-sub-notify-uri".to_string();
        ways.push(("default subscription", notification));
    }
    ways
}

fn with_cca(request: SbiRequest, cca: &str) -> SbiRequest {
    request.with_header(custom_header::CLIENT_CREDENTIALS, cca)
}

/// Each consumer gets the token requested for it, and its certificate decides
/// which one that is: naming the other consumer is refused, also when a token of
/// that consumer is cached and also with an assertion.
#[tokio::test]
async fn a_client_certificate_decides_whose_token_is_used() {
    let net = Net::production(true).await;
    net.pki.issue("amf", Some((AMF, &["AMF"])));
    net.pki.issue("smf", Some((SMF, &["SMF"])));

    let amf = Net::bearer(&net.send("amf", request(AMF, "AMF")).await);
    let smf = Net::bearer(&net.send("smf", request(SMF, "SMF")).await);
    assert_ne!(amf, smf);
    assert!(net.token_body(0).contains(&format!("nfInstanceId={AMF}")));
    assert!(net.token_body(0).contains("nfType=AMF"));
    assert!(net.token_body(1).contains(&format!("nfInstanceId={SMF}")));

    // The AMF again, its ID in upper case: the cached token, no new request.
    let again = net.send("amf", request(&AMF.to_uppercase(), "AMF")).await;
    assert_eq!(Net::bearer(&again), amf);
    assert_eq!(net.seen.tokens.lock().unwrap().len(), 2);

    // Another instance of the same NF type gets its own token too.
    net.pki.issue("amf2", Some((AMF_2, &["AMF"])));
    let second_amf = Net::bearer(&net.send("amf2", request(AMF_2, "AMF")).await);
    assert_ne!(second_amf, amf);
    assert!(net.token_body(2).contains(&format!("nfInstanceId={AMF_2}")));

    let before = net.seen.counts();
    let response = net.send("smf", request(AMF, "AMF")).await;
    net.assert_refused(&response, before, "another consumer's ID");
    let valid = net.pki.cca(AMF);
    let response = net.send("smf", with_cca(request(AMF, "AMF"), &valid)).await;
    net.assert_refused(&response, before, "another consumer's ID and assertion");
    let response = net.send("smf", request(SMF, "AMF")).await;
    net.assert_refused(&response, before, "an NF type the certificate lacks");
    let response = net.send("smf", with_cca(request(SMF, "SMF"), &valid)).await;
    net.assert_refused(&response, before, "an assertion of somebody else");
    net.pki.issue("nobody", None);
    let response = net
        .send("nobody", with_cca(request(AMF, "AMF"), &valid))
        .await;
    net.assert_refused(&response, before, "a certificate of no NF");
}

/// #3286: a consumer of several PLMNs says for which one it asks, and its token names that one.
#[tokio::test]
async fn the_token_is_for_the_plmn_that_the_consumer_names() {
    let net = Net::dev(true).await;
    let plain = || with_cca(request(AMF, "AMF"), &net.pki.cca(AMF));
    let named = || plain().with_header(discovery_header::REQUESTER_PLMN_LIST, OWN_PLMN);
    let of_plmn = Net::bearer(&net.send("", named()).await);
    let of_none = Net::bearer(&net.send("", plain()).await);
    assert_ne!(of_plmn, of_none);
    assert_eq!(Net::bearer(&net.send("", named()).await), of_plmn);
    assert_eq!(net.seen.tokens.lock().unwrap().len(), 2);
    let plmn = nextgcore_sbi::uri_encode::encode_form_value(r#"{"mcc":"999","mnc":"70"}"#);
    assert!(net.token_body(0).contains(&format!("requesterPlmn={plmn}")));
    assert!(!net.token_body(0).contains("targetPlmn"));
    assert!(!net.token_body(1).contains("Plmn"));
}

/// A list of several does not say for which one, and the PLMN behind a SEPP is not one here.
#[test]
fn only_one_plmn_of_this_network_is_named_for_the_token() {
    let of =
        |list: &str| request(AMF, "AMF").with_header(discovery_header::REQUESTER_PLMN_LIST, list);
    let one = crate::consumer_identity::named_plmn(&of(OWN_PLMN)).expect("one PLMN");
    assert_eq!(serde_json::json!([one]).to_string(), OWN_PLMN);
    let both = r#"[{"mcc":"999","mnc":"70"},{"mcc":"999","mnc":"71"}]"#;
    for list in [both, "[]", "999-70", r#"[{"mcc":"9"}]"#] {
        assert_eq!(
            crate::consumer_identity::named_plmn(&of(list)),
            None,
            "{list}"
        );
    }
    let mut behind = of(PARTNER_PLMN);
    behind.peer_cert_present = true;
    behind.peer_cert_nf_types = vec!["SEPP".to_string()];
    assert_eq!(crate::consumer_identity::named_plmn(&behind), None);
}

/// A certificate with several NF types: the claimed one must be among them, and
/// the token is cached for the claimed one.
#[tokio::test]
async fn the_claimed_nf_type_is_one_of_the_certificates_and_keys_the_token() {
    let net = Net::production(false).await;
    net.pki.issue("both", Some((AMF, &["AMF", "SMF"])));

    let as_amf = Net::bearer(&net.send("both", request(AMF, "AMF")).await);
    let as_smf = Net::bearer(&net.send("both", request(AMF, "SMF")).await);
    assert_ne!(as_amf, as_smf, "a token is for one NF type");
    assert!(net.token_body(0).contains("nfType=AMF"));
    assert!(net.token_body(1).contains("nfType=SMF"));

    let before = net.seen.counts();
    let response = net.send("both", request(AMF, "PCF")).await;
    net.assert_refused(&response, before, "a type the certificate lacks");
}

/// A cached token does not outlive the proof: every request shows its consumer.
#[tokio::test]
async fn a_cached_token_needs_a_proof_on_every_request() {
    let net = Net::dev(true).await;
    let good = net.pki.cca(AMF);
    let token = Net::bearer(&net.send("", with_cca(request(AMF, "AMF"), &good)).await);
    // Cached for the consumer it was requested for.
    let again = net.send("", with_cca(request(AMF, "AMF"), &good)).await;
    assert_eq!(Net::bearer(&again), token);
    assert_eq!(net.seen.tokens.lock().unwrap().len(), 1);

    let before = net.seen.counts();
    let response = net.send("", request(AMF, "AMF")).await;
    net.assert_refused(&response, before, "no assertion");

    let (header, rest) = good.split_once('.').unwrap();
    let (payload, _) = rest.split_once('.').unwrap();
    // A well-formed ES256 signature, but over another assertion.
    let other = net.pki.cca(SMF);
    let (_, signature) = other.rsplit_once('.').unwrap();
    let forged = format!("{header}.{payload}.{signature}");
    let other_ca = Pki::new();
    for (why, cca) in [
        ("expired", net.pki.cca_with(AMF, AMF, now() - 600, 300)),
        (
            "not yet issued",
            net.pki.cca_with(AMF, AMF, now() + 600, 300),
        ),
        ("another subject", net.pki.cca(SMF)),
        (
            "another NF's certificate",
            net.pki.cca_with(AMF, SMF, now(), 300),
        ),
        ("another CA", other_ca.cca(AMF)),
        ("forged signature", forged),
        ("not an assertion", "x".to_string()),
    ] {
        let response = net.send("", with_cca(request(AMF, "AMF"), &cca)).await;
        net.assert_refused(&response, before, why);
    }
}

/// A request that does not say who the consumer is gets 400, naming the header
/// (TS 29.500 §6.10.11.2.2).
#[tokio::test]
async fn a_request_without_the_consumers_identity_is_400() {
    let net = Net::dev(false).await;
    let cca = net.pki.cca(AMF);
    for (header, request) in [
        (
            discovery_header::REQUESTER_NF_INSTANCE_ID,
            request("", "AMF"),
        ),
        (
            discovery_header::REQUESTER_NF_TYPE,
            request(AMF, "NONSENSE"),
        ),
    ] {
        for sent in [with_cca(request.clone(), &cca), request] {
            let response = net.send("", sent).await;
            assert_eq!(response.status, 400);
            let problem: serde_json::Value = response.json_body().unwrap();
            assert_eq!(problem["cause"], "MISSING_ACCESS_TOKEN_INFO");
            assert_eq!(problem["invalidParams"][0]["param"], header);
            assert_eq!(net.seen.counts(), (0, 0, 0));
        }
    }
}

/// Behind another SCP the connection shows only that SCP: the consumer is shown
/// by an assertion this SCP verified, and by nothing else.
#[tokio::test]
async fn a_request_relayed_by_another_scp_needs_a_verified_assertion() {
    let net = Net::production(true).await;
    let before = net.seen.counts();
    let response = net.send("scp", request(AMF, "AMF")).await;
    net.assert_refused(&response, before, "no assertion");
    let expired = net.pki.cca_with(AMF, AMF, now() - 600, 300);
    let response = net
        .send("scp", with_cca(request(AMF, "AMF"), &expired))
        .await;
    net.assert_refused(&response, before, "expired assertion");

    let good = with_cca(request(AMF, "AMF"), &net.pki.cca(AMF));
    let token = Net::bearer(&net.send("scp", good.clone()).await);
    assert!(net.token_body(0).contains(&format!("nfInstanceId={AMF}")));
    assert!(net.token_body(0).contains("cca="));
    // Verified, so the cache may serve it.
    assert_eq!(Net::bearer(&net.send("scp", good).await), token);
    assert_eq!(net.seen.tokens.lock().unwrap().len(), 1);

    let net = Net::production(false).await;
    let good = with_cca(request(AMF, "AMF"), &net.pki.cca(AMF));
    let response = net.send("scp", good).await;
    net.assert_refused(&response, (0, 0, 0), "nothing to verify it with");
}

/// A SEPP is a relay when the consumer of a request is established, as another SCP is:
/// also when the request is in its own name, and when its certificate has more NF types.
#[tokio::test]
async fn a_request_relayed_by_a_sepp_needs_a_verified_assertion() {
    let net = Net::production(true).await;
    for (cert, types) in [
        ("sepp", &["SEPP"][..]),
        ("mixed", &["SEPP", "AMF"]),
        ("other", &["AMF", "sepp"]),
        ("relay", &["SCP"]),
    ] {
        net.pki.issue(cert, Some((SMF, types)));
        let before = net.seen.counts();
        for (id, nf_type) in [(SMF, "SEPP"), (SMF, "AMF"), (SMF, "SCP"), (AMF, "AMF")] {
            let response = net.send(cert, request(id, nf_type)).await;
            net.assert_refused(&response, before, &format!("{types:?}, {id} as {nf_type}"));
        }
        let foreign = with_cca(request(SMF, "SEPP"), &Pki::new().cca(SMF));
        let response = net.send(cert, foreign).await;
        net.assert_refused(&response, before, "an assertion of another CA");
    }

    // The consumer's own assertion shows it, and the relay's certificate is not passed on.
    let good = with_cca(request(AMF, "AMF"), &net.pki.cca(AMF));
    Net::bearer(&net.send("sepp", good).await);
    let tokens = net.seen.tokens.lock().unwrap().clone();
    assert_eq!(tokens.len(), 1);
    assert!(tokens[0].0.contains(&format!("nfInstanceId={AMF}")));
    assert_eq!(tokens[0].1, None);

    // A token that the consumer sent and that serves goes on, and none is requested.
    let sent = with_own_token(request(SMF, "SEPP"))
        .with_header(custom_header::ORIGINATING_NETWORK_ID, PARTNER_NETWORK);
    let own = sent.http.get_header("Authorization").cloned().unwrap();
    assert_eq!(Net::bearer(&net.send("sepp", sent).await), own);
    assert_eq!(net.seen.tokens.lock().unwrap().len(), 1);
}

/// The certificate of a relay is no proof under the dev profile either.
#[test]
fn a_relays_certificate_is_no_proof_under_dev() {
    for relay in ["SEPP", "SCP"] {
        let mut request = request(SMF, relay);
        request.peer_cert_present = true;
        request.peer_cert_nf_instance_id = Some(SMF.to_string());
        request.peer_cert_nf_types = vec![relay.to_string()];
        let policy = Policy {
            production: false,
            cca_trust_anchors: None,
        };
        match Sender::of(&request, policy, true, now()) {
            Err(_) => assert_eq!(relay, "SCP"),
            Ok(sender) => {
                assert_eq!((relay, &sender), ("SEPP", &Sender::OtherPlmn));
                assert!(matches!(sender.consumer(&request), Ok(None)), "no token");
            }
        }
    }
}

/// The NRF gets the certificate this SCP verified on the consumer's connection.
/// An `x-forwarded-client-cert` in the consumer's request reaches nobody.
#[tokio::test]
async fn only_the_verified_certificate_is_passed_on() {
    let net = Net::production(true).await;
    net.pki.issue("amf", Some((AMF, &["AMF"])));
    net.pki.issue("smf", Some((SMF, &["SMF"])));
    let forged = net.pki.xfcc("smf");
    let last_xfcc = |net: &Net| net.seen.tokens.lock().unwrap().last().unwrap().1.clone();

    let sent = request(AMF, "AMF").with_header(XFCC, forged.as_str());
    Net::bearer(&net.send("amf", sent).await);
    let own = Some(net.pki.xfcc("amf"));
    assert_eq!(last_xfcc(&net), own, "the NRF");
    assert_eq!(*net.seen.producer_xfcc.lock().unwrap(), own, "the producer");

    // Behind another SCP the certificate is that SCP's: not the consumer's, so
    // the NRF gets none and goes by the assertion.
    let sent = with_cca(request(SMF, "SMF"), &net.pki.cca(SMF));
    let sent = sent.with_header(XFCC, forged.as_str());
    Net::bearer(&net.send("scp", sent).await);
    assert_eq!(last_xfcc(&net), None, "the NRF, request relayed");
    assert_eq!(
        *net.seen.producer_xfcc.lock().unwrap(),
        Some(net.pki.xfcc("scp")),
        "the producer, request relayed"
    );

    // No certificate on the connection: none is passed on.
    let net = Net::dev(true).await;
    let sent = with_cca(request(SMF, "SMF"), &net.pki.cca(SMF));
    Net::bearer(&net.send("", sent.with_header(XFCC, forged)).await);
    assert_eq!(last_xfcc(&net), None, "the NRF, no certificate");
    assert_eq!(*net.seen.producer_xfcc.lock().unwrap(), None);
}

/// Dev without trust anchors: the NRF decides on every request, and what it once
/// granted is not reused.
#[tokio::test]
async fn an_assertion_this_scp_cannot_verify_is_left_to_the_nrf_each_time() {
    let net = Net::dev(false).await;
    let sent = || with_cca(request(AMF, "AMF"), &net.pki.cca(AMF));
    let first = Net::bearer(&net.send("", sent()).await);
    let second = Net::bearer(&net.send("", sent()).await);
    assert_ne!(first, second, "no token is taken from a cache");

    net.seen.nrf_refuses.store(true, Ordering::SeqCst);
    let producer_calls = net.seen.counts().2;
    let response = net.send("", sent()).await;
    assert_eq!(response.status, 403);
    assert_eq!(net.seen.counts().1, 3, "the NRF was asked");
    assert_eq!(net.seen.counts().2, producer_calls, "nothing was forwarded");

    let before = net.seen.counts();
    let response = net
        .send("", with_cca(request(AMF, "AMF"), &net.pki.cca(SMF)))
        .await;
    net.assert_refused(&response, before, "an assertion of somebody else");
    let response = net.send("", request(AMF, "AMF")).await;
    net.assert_refused(&response, before, "no assertion");
}

/// When the producer refuses the token and no fresh one is to be had, its answer
/// is relayed. The request is not sent again without the consumer's token.
#[tokio::test]
async fn a_failed_token_refresh_does_not_send_the_request_again() {
    let net = Net::dev(true).await;
    let sent = || with_cca(request(AMF, "AMF"), &net.pki.cca(AMF));
    Net::bearer(&net.send("", sent()).await);

    net.seen.producer_refuses.store(true, Ordering::SeqCst);
    net.seen.nrf_refuses.store(true, Ordering::SeqCst);
    let response = net.send("", sent()).await;
    assert_eq!(response.status, 401);
    let producer = net.seen.producer.lock().unwrap().clone();
    assert_eq!(producer.len(), 2, "one request each: {producer:?}");
    let tokens = net.seen.tokens.lock().unwrap().clone();
    assert_eq!(tokens.len(), 2, "one token and one failed refresh");
    assert!(
        tokens.iter().all(|(body, _)| body.contains(AMF)),
        "no token was requested for the SCP: {tokens:?}"
    );
}

/// No log line of the SCP holds a token or any part of an assertion.
#[tokio::test]
async fn tokens_and_assertions_are_not_logged() {
    nextgcore_core::test_log::init();
    let net = Net::dev(true).await;
    // An ID of this test only, so its own lines are found in the shared capture.
    let id = "0d000000-0000-4000-8000-00000000106d";
    let good = net.pki.cca(id);
    let expired = net.pki.cca_with(id, id, now() - 600, 300);
    // Watches: the shared capture drops old lines when parallel tests log a lot.
    let mut secrets = vec!["secret-token-".to_string()];
    for cca in [&good, &expired] {
        secrets.extend(cca.split('.').skip(1).map(|part| part[..24].to_string()));
    }
    let watches: Vec<_> = secrets
        .iter()
        .map(|s| nextgcore_core::test_log::watch(s.as_str()))
        .collect();
    let refusals = nextgcore_core::test_log::watch("request refused, no access token requested");

    Net::bearer(&net.send("", with_cca(request(id, "AMF"), &good)).await);
    net.send("", with_cca(request(id, "AMF"), &expired)).await;
    net.seen.producer_refuses.store(true, Ordering::SeqCst);
    net.seen.nrf_refuses.store(true, Ordering::SeqCst);
    net.send("", with_cca(request(id, "AMF"), &good)).await;

    assert!(!refusals.records().is_empty(), "the capture works");
    for (secret, watch) in secrets.iter().zip(&watches) {
        // Not hyper and h2, whose trace lines the test's own peers write too.
        let own: Vec<String> = watch
            .records()
            .into_iter()
            .filter(|line| line.contains("nextgcore_"))
            .collect();
        assert!(own.is_empty(), "{secret}: {own:?}");
    }
}

/// The certificate rules that differ between the profiles.
#[test]
fn a_certificate_without_nf_types_is_accepted_only_under_dev() {
    let mut request = request(AMF, "AMF");
    request.peer_cert_present = true;
    request.peer_cert_nf_instance_id = Some(AMF.to_string());
    let policy = |production| Policy {
        production,
        cca_trust_anchors: None,
    };
    assert!(matches!(
        identify(&request, policy(true), now()),
        Err(Refusal::NotShown(_))
    ));
    let consumer = identify(&request, policy(false), now()).ok().unwrap();
    assert_eq!(consumer.proof, Proof::Certificate);

    // Production without any certificate: an assertion alone is not enough.
    let pki = Pki::new();
    let anchors = pki.anchors();
    let only_cca = with_cca(self::request(AMF, "AMF"), &pki.cca(AMF));
    let policy = Policy {
        production: true,
        cca_trust_anchors: anchors.as_deref(),
    };
    assert!(matches!(
        identify(&only_cca, policy, now()),
        Err(Refusal::NotShown(_))
    ));
}

#[test]
fn the_startup_warning_says_what_happens_without_trust_anchors() {
    assert_eq!(missing_trust_anchors_warning(true, true), None);
    assert_eq!(missing_trust_anchors_warning(false, true), None);
    let production = missing_trust_anchors_warning(true, false).unwrap();
    assert!(production.contains("will be refused"), "{production}");
    let dev = missing_trust_anchors_warning(false, false).unwrap();
    assert!(dev.contains("the NRF alone decides"), "{dev}");
}

/// Whatever the way to a discovery: the headers about the requester say what the client
/// certificate shows, or nobody is asked anything.
#[tokio::test]
async fn a_discovery_is_for_the_nf_that_sent_the_request_2931() {
    let net = Net::production(true).await;
    net.pki.issue("smf", Some((SMF, &["SMF"])));
    net.pki.issue("nobody", None);
    let good = request(SMF, "SMF").with_header(discovery_header::REQUESTER_PLMN_LIST, OWN_PLMN);
    for needs_token in [true, false] {
        for (way, sent) in ways(&good, needs_token) {
            let status = net.send("smf", sent).await.status;
            // The producer has no default subscription.
            let expected = if way == "default subscription" {
                400
            } else {
                200
            };
            assert_eq!(status, expected, "{way}");
        }
    }
    let queries = net.seen.queries.lock().unwrap().clone();
    assert_eq!(queries.len(), 3, "one each but for the target: {queries:?}");
    for query in queries {
        assert_eq!(query["requester-nf-instance-id"], SMF);
        assert_eq!(query["requester-nf-type"], "SMF");
        assert_eq!(query["requester-plmn-list"], OWN_PLMN);
    }

    let before = net.seen.counts();
    let both = r#"[{"mcc":"999","mnc":"70"},{"mcc":"001","mnc":"01"}]"#;
    let foreign_cca = net.pki.cca(AMF);
    let wrong = [
        ("smf", discovery_header::REQUESTER_NF_INSTANCE_ID, AMF),
        ("smf", discovery_header::REQUESTER_NF_TYPE, "AMF"),
        ("smf", discovery_header::REQUESTER_PLMN_LIST, PARTNER_PLMN),
        ("smf", discovery_header::REQUESTER_PLMN_LIST, both),
        ("smf", discovery_header::REQUESTER_PLMN_LIST, "[]"),
        ("smf", discovery_header::REQUESTER_PLMN_LIST, "999-70"),
        (
            "smf",
            discovery_header::REQUESTER_PLMN_LIST,
            r#"[{"mcc":"9"}]"#,
        ),
        ("smf", custom_header::CLIENT_CREDENTIALS, &foreign_cca),
        // These have a good request, over a connection that does not show the consumer.
        ("scp", "accept", "application/json"),
        ("nobody", "accept", "application/json"),
    ];
    for (cert, header, value) in wrong {
        let mut sent = good.clone();
        sent.http.set_header(header, value);
        for (way, sent) in ways(&sent, true) {
            let response = net.send(cert, sent).await;
            net.assert_refused(&response, before, &format!("{way}, {cert}, {header}"));
        }
        for (way, sent) in ways(&sent, false) {
            let response = net.send(cert, sent).await;
            let why = format!("{way}, {cert}, {header}");
            let detail = net.assert_no_discovery(&response, before, &why);
            assert!(
                !header.contains("requester") || detail.contains(header),
                "{why}"
            );
        }
    }
}

/// What the request does not say about its sender, the SCP adds.
#[tokio::test]
async fn the_nrf_learns_the_requester_that_is_not_named_2931() {
    let net = Net::production(true).await;
    net.pki.issue("both", Some((SMF, &["AMF", "SMF"])));
    let bare = with_own_token(SbiRequest::get("/nudm-uecm/v1/registrations"));
    let bound = bare
        .clone()
        .with_header("3gpp-Sbi-Routing-Binding", "bl=nf-instance; nfinst=udm-1");
    for (agent, nf_type) in [("SMF-1 x", "SMF"), ("PCF-1", "AMF"), ("curl/8", "AMF")] {
        let sent = bound.clone().with_header("User-Agent", agent);
        assert_eq!(net.send("both", sent).await.status, 200);
        let query = net.last_query();
        assert_eq!(query["requester-nf-instance-id"], SMF);
        assert_eq!(query["requester-nf-type"], nf_type, "{agent}");
        assert_eq!(query.get("requester-plmn-list"), None);
    }

    // An assertion behind another SCP does the same.
    let sent = with_cca(bound, &net.pki.cca(AMF));
    assert_eq!(net.send("scp", sent).await.status, 200);
    assert_eq!(net.last_query()["requester-nf-instance-id"], AMF);
    assert_eq!(net.last_query()["requester-nf-type"], "AMF");

    // The NF type is mandatory with delegated discovery (TS 29.500 §6.10.3.2).
    let before = net.seen.counts();
    let untyped = bare.with_header(discovery_header::TARGET_NF_TYPE, "UDM");
    let response = net.send("both", untyped).await;
    assert_eq!(response.status, 400);
    let problem: serde_json::Value = response.json_body().unwrap();
    assert_eq!(problem["cause"], "MANDATORY_IE_MISSING");
    assert_eq!(net.seen.counts(), before);
}

/// A discovery result that is cached for one NF serves no request that names it without
/// proof.
#[tokio::test]
async fn a_cached_discovery_needs_the_same_requester_2931() {
    let net = Net::production(true).await;
    net.pki.issue("amf", Some((AMF, &["AMF"])));
    net.pki.issue("smf", Some((SMF, &["SMF"])));
    net.pki.issue("sepp", Some((OTHER_SCP, &["SEPP"])));
    let sent = with_own_token(request(AMF, "AMF"));
    for _ in 0..2 {
        Net::bearer(&net.send("amf", sent.clone()).await);
        assert_eq!(net.seen.counts().0, 1, "one query for both");
    }
    let before = net.seen.counts();
    let response = net.send("smf", sent.clone()).await;
    net.assert_no_discovery(&response, before, "cached for the AMF");

    // An NF of another PLMN with the same instance ID and NF type: a query of its own, the
    // result of which serves none of the NFs here.
    let foreign = sent
        .clone()
        .with_header(custom_header::ORIGINATING_NETWORK_ID, PARTNER_NETWORK);
    for _ in 0..2 {
        Net::bearer(&net.send("sepp", foreign.clone()).await);
        assert_eq!(net.seen.counts().0, 2);
        assert_eq!(net.last_query()["requester-plmn-list"], PARTNER_PLMN);
    }
    Net::bearer(&net.send("amf", sent).await);
    assert_eq!(net.seen.counts().0, 2, "still its own result");
}

/// Behind a SEPP the other PLMN has authenticated the consumer (TS 33.501 §13.4.1.5.3.3):
/// the PLMN is checked, and no token is requested.
#[tokio::test]
async fn a_consumer_of_another_plmn_is_known_by_its_plmn_2931() {
    let net = Net::production(true).await;
    net.pki.issue("sepp", Some((OTHER_SCP, &["SEPP"])));
    net.pki.issue("mixed", Some((OTHER_SCP, &["SEPP", "SCP"])));
    let network = custom_header::ORIGINATING_NETWORK_ID;
    let plmns = discovery_header::REQUESTER_PLMN_LIST;
    let foreign = request(AMF, "AMF").with_header(network, PARTNER_NETWORK);

    for (own_token, sent) in [
        (false, foreign.clone()),
        (true, with_own_token(foreign.clone())),
    ] {
        let answer = Net::bearer(&net.send("sepp", sent).await);
        assert_eq!(answer.is_empty(), !own_token, "its own token goes on");
    }
    let query = net.last_query();
    assert_eq!(query["requester-nf-instance-id"], AMF);
    assert_eq!(query["requester-nf-type"], "AMF");
    assert_eq!(query["requester-plmn-list"], PARTNER_PLMN);
    let stated = foreign.clone().with_header(plmns, PARTNER_PLMN);
    Net::bearer(&net.send("sepp", stated).await);
    assert!(net.seen.tokens.lock().unwrap().is_empty(), "no token");

    let before = net.seen.counts();
    let expired = net.pki.cca_with(AMF, AMF, now() - 600, 300);
    for (cert, header, value) in [
        ("sepp", network, ""),
        ("sepp", network, "999-70"),
        ("sepp", network, "001-01, 999-70"),
        ("sepp", network, "001-01-00000000001"),
        ("sepp", network, "partner"),
        ("sepp", plmns, OWN_PLMN),
        ("sepp", custom_header::CLIENT_CREDENTIALS, &expired),
        // A certificate that also names an SCP is that of an SCP.
        ("mixed", "accept", "application/json"),
        ("scp", "accept", "application/json"),
    ] {
        let mut sent = foreign.clone();
        sent.http.set_header(header, value);
        for (way, sent) in ways(&sent, true) {
            let response = net.send(cert, sent).await;
            net.assert_refused(
                &response,
                before,
                &format!("{way}, {cert}, {header} {value}"),
            );
        }
        for (way, sent) in ways(&sent, false) {
            let response = net.send(cert, sent).await;
            let why = format!("{way}, {cert}, {header} {value}");
            net.assert_no_discovery(&response, before, &why);
        }
    }

    // With an assertion that verifies, the consumer gets a token, and its PLMN is still
    // that of the SEPP's header.
    let sent = with_cca(foreign.clone(), &net.pki.cca(AMF));
    let answer = Net::bearer(&net.send("sepp", sent.clone()).await);
    assert!(answer.contains("secret-token-"), "{answer}");
    let before = net.seen.counts();
    let response = net.send("sepp", sent.with_header(plmns, OWN_PLMN)).await;
    net.assert_refused(&response, before, "an assertion shows no PLMN");
}

/// Over a SEPP the other values that tell the network of a requester must fit it too.
#[tokio::test]
async fn a_consumer_behind_a_sepp_names_no_other_network_2931() {
    let net = Net::production(true).await;
    net.pki.issue("sepp", Some((OTHER_SCP, &["SEPP"])));
    net.pki.issue("amf", Some((AMF, &["AMF"])));
    let of = |factor: &str| format!("{}{factor}", discovery_header::PREFIX);
    let (fqdn, snpns) = (of("requester-nf-instance-fqdn"), of("requester-snpn-list"));
    let snpn = r#"[{"mcc":"999","mnc":"70","nid":"00000000001"}]"#;
    let own_name = "amf.5gc.mnc070.mcc999.3gppnetwork.org";
    let partner_name = "amf.5gc.mnc001.mcc001.3gppnetwork.org";
    let plain = with_own_token(request(AMF, "AMF"));
    let verified = with_cca(plain.clone(), &net.pki.cca(AMF));
    let network = |request: &SbiRequest| {
        request
            .clone()
            .with_header(custom_header::ORIGINATING_NETWORK_ID, PARTNER_NETWORK)
    };

    for sent in [network(&plain), network(&verified)] {
        for name in [
            partner_name,
            "amf.partner.example",
            "AMF.5GC.MNC001.MCC001.3gppnetwork.org.",
        ] {
            let response = net
                .send("sepp", sent.clone().with_header(&fqdn, name))
                .await;
            assert_eq!(response.status, 200, "{name}");
            // The second time the result is cached: the requester is the same.
            let queries = net.seen.queries.lock().unwrap();
            assert!(queries
                .iter()
                .any(|q| q["requester-nf-instance-fqdn"] == name));
        }
    }

    let before = net.seen.counts();
    for (sent, with_network) in [
        (network(&plain), true),
        (network(&verified), true),
        (verified.clone(), false),
    ] {
        let mut wrong = vec![
            (&snpns, snpn),
            (&fqdn, own_name),
            (&fqdn, "amf.mnc070.mcc999.pub.3gppnetwork.org"),
            // The SCP is scp.5gc.local.
            (&fqdn, "amf.5gc.local"),
            (&fqdn, "SCP.5gc.local."),
        ];
        if !with_network {
            wrong.push((&fqdn, partner_name));
        }
        for (header, value) in wrong {
            let response = net
                .send("sepp", sent.clone().with_header(header, value))
                .await;
            let detail = net.assert_no_discovery(&response, before, value);
            assert!(detail.contains(header.as_str()), "{detail}");
        }
    }

    // Those of an NF here go to the NRF as sent.
    let sent = plain
        .with_header(&fqdn, "amf.5gc.local")
        .with_header(&snpns, snpn);
    assert_eq!(net.send("amf", sent).await.status, 200);
    assert_eq!(net.last_query()["requester-snpn-list"], snpn);
}

/// An assertion can be for the producer alone. Next to the certificate of the consumer
/// it goes on, but it shows nobody to this SCP.
#[tokio::test]
async fn an_assertion_for_the_producer_is_no_proof_here_2931() {
    let net = Net::production(true).await;
    net.pki.issue("amf", Some((AMF, &["AMF"])));
    let cca = |of: &str| net.pki.cca_for("UDM", of, (of, &["AMF"]), now(), 300);
    let sent = with_cca(request(AMF, "AMF"), &cca(AMF));
    let response = net.send("amf", with_own_token(sent.clone())).await;
    assert_eq!(response.status, 200);
    assert_eq!(net.seen.counts(), (1, 0, 1));

    let before = net.seen.counts();
    let response = net.send("amf", sent.clone()).await;
    net.assert_refused(&response, before, "the NRF has to accept it for a token");
    let response = net.send("scp", with_own_token(sent)).await;
    net.assert_no_discovery(&response, before, "behind an SCP");
    let other = with_own_token(with_cca(request(AMF, "AMF"), &cca(AMF_2)));
    let response = net.send("amf", other).await;
    net.assert_no_discovery(&response, before, "of another NF");
}

/// Without its own PLMNs the SCP cannot check the one of a requester. Production refuses
/// and names the setting, dev goes on.
#[tokio::test]
async fn an_scp_without_its_plmn_checks_no_requester_plmn_2931() {
    for production in [true, false] {
        let net = Net::start_in(production, true, "scp").await;
        net.pki.issue("amf", Some((AMF, &["AMF"])));
        net.pki.issue("sepp", Some((OTHER_SCP, &["SEPP"])));
        let plain = with_cca(request(AMF, "AMF"), &net.pki.cca(AMF));
        Net::bearer(&net.send("amf", plain.clone()).await);
        let before = net.seen.counts();
        let listed =
            with_own_token(plain).with_header(discovery_header::REQUESTER_PLMN_LIST, PARTNER_PLMN);
        let relayed = with_own_token(request(AMF, "AMF"))
            .with_header(custom_header::ORIGINATING_NETWORK_ID, PARTNER_NETWORK);
        for (cert, sent) in [("amf", listed), ("sepp", relayed)] {
            let response = net.send(cert, sent).await;
            if production {
                let detail = net.assert_no_discovery(&response, before, cert);
                assert!(detail.contains("scp.plmn_ids (--plmn-id"), "{detail}");
            } else {
                assert_eq!(response.status, 200, "{cert}");
                assert_eq!(net.last_query()["requester-plmn-list"], PARTNER_PLMN);
            }
        }
    }
}

/// The NF type of a consumer behind another SCP is in the certificate that signed its
/// assertion, and the assertion may live as long as at the NRF.
#[tokio::test]
async fn an_assertion_shows_the_nf_type_and_is_short_lived_2931() {
    for production in [true, false] {
        let net = Net::start(production, true).await;
        let cca =
            |types: &[&str], lifetime| net.pki.cca_of_type(AMF, (AMF, types), now(), lifetime);
        let sent = |cca: String| with_own_token(with_cca(request(AMF, "AMF"), &cca));
        assert_eq!(net.send("scp", sent(cca(&["AMF"], 600))).await.status, 200);
        let before = net.seen.counts();
        for (why, cca) in [
            ("another NF type", cca(&["SMF"], 300)),
            ("over the lifetime", cca(&["AMF"], 601)),
        ] {
            let response = net.send("scp", sent(cca)).await;
            net.assert_no_discovery(&response, before, why);
        }
        let response = net.send("scp", sent(cca(&[], 300))).await;
        if production {
            net.assert_no_discovery(&response, before, "no NF type");
        } else {
            assert_eq!(response.status, 200, "dev");
        }
    }
}

/// Dev without any proof: the claims are used, also next to an assertion that this SCP
/// cannot verify, which must fit them.
#[tokio::test]
async fn dev_uses_the_claims_for_a_discovery_2931() {
    let net = Net::dev(false).await;
    let sent = with_own_token(request(AMF, "AMF"));
    Net::bearer(&net.send("", sent.clone()).await);
    assert_eq!(net.last_query()["requester-nf-instance-id"], AMF);
    Net::bearer(
        &net.send("", with_cca(sent.clone(), &net.pki.cca(AMF)))
            .await,
    );
    let relayed = sent
        .clone()
        .with_header(custom_header::ORIGINATING_NETWORK_ID, PARTNER_NETWORK);
    Net::bearer(&net.send("", relayed).await);
    assert_eq!(net.last_query()["requester-plmn-list"], PARTNER_PLMN);

    let before = net.seen.counts();
    let response = net.send("", with_cca(sent, &net.pki.cca(SMF))).await;
    net.assert_no_discovery(&response, before, "an assertion of somebody else");
}

/// A request that names its target and claims nothing gets there without any proof. When
/// the target is down, no other producer is asked for.
#[tokio::test]
async fn a_named_target_needs_no_identity_2931() {
    let net = Net::production(true).await;
    net.pki.issue("smf", Some((SMF, &["SMF"])));
    let down = with_own_token(SbiRequest::get("/nudm-uecm/v1/registrations"))
        .with_header(custom_header::TARGET_APIROOT, "https://127.0.0.1:1")
        .with_header("3gpp-Sbi-Routing-Binding", "bl=nf-instance; nfinst=udm-1");
    assert_eq!(net.send("scp", down.clone()).await.status, 504);
    assert_eq!(net.seen.counts(), (0, 0, 0));
    // A known consumer gets the producer of the binding.
    assert_eq!(net.send("smf", down.clone()).await.status, 200);
    assert_eq!(net.seen.counts(), (1, 0, 1));

    let claims = down.with_header(discovery_header::REQUESTER_NF_TYPE, "SMF");
    let response = net.send("scp", claims).await;
    net.assert_no_discovery(&response, (1, 0, 1), "a claim without proof");
}

#[test]
fn a_network_id_names_one_plmn_2931() {
    let own = Plmn::parse("001:01").unwrap();
    for (value, expected) in [
        ("001-01", Some("01")),
        (" 001-001 ;src: SEPP-a", Some("001")),
        ("001-01-00000000001", None),
        ("001-01,001-01", None),
        ("00101", None),
        ("", None),
    ] {
        let network = Plmn::of_network_id(value);
        assert_eq!(network.is_some(), expected.is_some(), "{value}");
        if let Some((plmn, id)) = network {
            assert_eq!(plmn, own);
            assert_eq!(id["mnc"], expected.unwrap(), "the digits as sent");
        }
    }
}
