//! A request with an expected peer, over real TLS. What is refused never reaches the server.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};

use hyper_util::rt::TokioIo;
use rcgen::{BasicConstraints, CertificateParams, CustomExtension, IsCa, KeyPair, SanType};
use tokio_rustls::TlsAcceptor;

use crate::client::{test_hooks, SbiClient, SbiClientConfig};
use crate::delegated::Wanted;
use crate::error::SbiError;
use crate::message::SbiRequest;
use crate::peer_cert::tests::nf_types_der;
use crate::types::{NfType, SbiServiceType};

const ID: &str = "3fa85f64-5717-4562-b3fc-2c9632839101";
const OTHER: &str = "3fa85f64-5717-4562-b3fc-2c9632839102";
const SECRET: &str = "the-key-in-the-body";

/// A CA, whose certificate is a file.
struct Ca {
    cert: rcgen::Certificate,
    key: KeyPair,
    dir: tempfile::TempDir,
}

impl Ca {
    fn new() -> Self {
        let mut params = CertificateParams::new(Vec::new()).expect("parameters");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let key = KeyPair::generate().expect("key");
        let cert = params.self_signed(&key).expect("CA");
        let dir = tempfile::tempdir().expect("a directory");
        std::fs::write(dir.path().join("ca.crt"), cert.pem()).expect("write");
        Self { cert, key, dir }
    }

    fn path(&self) -> String {
        let path = self.dir.path().join("ca.crt");
        path.to_string_lossy().into_owned()
    }

    /// The TLS of a server at 127.0.0.1 whose certificate names `uris` and `types`.
    fn tls(&self, uris: &[&str], types: &[&str]) -> TlsAcceptor {
        self.tls_at("127.0.0.1", uris, types)
    }

    fn tls_at(&self, host: &str, uris: &[&str], types: &[&str]) -> TlsAcceptor {
        let mut params = CertificateParams::new(vec![host.to_string()]).expect("parameters");
        let uris = uris.iter().map(|u| (*u).try_into().expect("a URI"));
        params.subject_alt_names.extend(uris.map(SanType::URI));
        if !types.is_empty() {
            // RFC 9310, id-pe-nftypes.
            let oid = [1, 3, 6, 1, 5, 5, 7, 1, 34];
            let types = CustomExtension::from_oid_content(&oid, nf_types_der(types));
            params.custom_extensions.push(types);
        }
        let key = KeyPair::generate().expect("key");
        let cert = params.signed_by(&key, &self.cert, &self.key);
        let chain = vec![cert.expect("certificate").der().clone()];
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der());
        let config = crate::tls::build_server_config(chain, key.into()).expect("TLS");
        TlsAcceptor::from(Arc::new(config))
    }
}

fn urn(id: &str) -> String {
    format!("urn:uuid:{id}")
}

/// An HTTP/2 server that counts its requests.
struct Peer {
    addr: SocketAddr,
    requests: Arc<AtomicUsize>,
    /// What the next connection gets.
    tls: Arc<Mutex<Option<TlsAcceptor>>>,
    connections: Arc<Mutex<Vec<tokio::task::AbortHandle>>>,
}

impl Peer {
    async fn start(tls: Option<TlsAcceptor>) -> Self {
        Self::answering(tls, 200, String::new()).await
    }

    async fn answering(tls: Option<TlsAcceptor>, status: u16, location: String) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = Self {
            addr: listener.local_addr().unwrap(),
            requests: Arc::default(),
            tls: Arc::new(Mutex::new(tls)),
            connections: Arc::default(),
        };
        let (requests, tls) = (Arc::clone(&peer.requests), Arc::clone(&peer.tls));
        let connections = Arc::clone(&peer.connections);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (requests, tls) = (Arc::clone(&requests), tls.lock().unwrap().clone());
                let location = location.clone();
                let service = hyper::service::service_fn(move |_| {
                    requests.fetch_add(1, Ordering::SeqCst);
                    let answer = hyper::Response::builder()
                        .status(status)
                        .header("location", &location)
                        .body(http_body_util::Full::new(bytes::Bytes::new()));
                    async move { answer }
                });
                let task = tokio::spawn(async move {
                    let executor = hyper_util::rt::TokioExecutor::new();
                    let http = hyper::server::conn::http2::Builder::new(executor);
                    if let Some(tls) = tls {
                        if let Ok(stream) = tls.accept(stream).await {
                            let _ = http.serve_connection(TokioIo::new(stream), service).await;
                        }
                    } else {
                        let _ = http.serve_connection(TokioIo::new(stream), service).await;
                    }
                });
                connections.lock().unwrap().push(task.abort_handle());
            }
        });
        peer
    }

    fn got(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }

    /// Its certificate from now on. The connections there are stay.
    fn becomes(&self, tls: TlsAcceptor) {
        *self.tls.lock().unwrap() = Some(tls);
    }

    fn drops_connections(&self) {
        let mut connections = self.connections.lock().unwrap();
        connections.drain(..).for_each(|c| c.abort());
    }

    fn config(&self, ca: &Ca) -> SbiClientConfig {
        let config = SbiClientConfig::new("127.0.0.1", self.addr.port()).with_https();
        let mut config = config.with_pool_size(1);
        config.ca_cert = Some(ca.path());
        config
    }

    /// A client that does not look at who the peer is.
    fn client(&self, ca: &Ca) -> SbiClient {
        SbiClient::new(self.config(ca))
    }
}

async fn send(client: &SbiClient) -> Result<u16, SbiError> {
    let body = serde_json::json!({ "key": SECRET });
    let answer = client.post_json("/namf-comm/v1/ue-contexts/x", &body).await;
    answer.map(|answer| answer.status)
}

fn is_unexpected(result: &Result<u16, SbiError>, what: &str) {
    let Err(error @ SbiError::UnexpectedPeer(text)) = result else {
        panic!("{what}: {result:?}");
    };
    assert!(text.contains(ID) && !text.contains(SECRET), "{what}");
    assert!(
        !error.is_undelivered() && !error.is_retryable_for("PUT"),
        "for nobody else"
    );
}

#[tokio::test]
async fn the_certificate_names_the_expected_instance_and_type_2839() {
    let ca = Ca::new();
    let (id, other) = (urn(ID), urn(OTHER));
    let upper = format!("URN:UUID:{}", ID.to_uppercase());
    let url = "https://amf.example/";
    let cases: [(&str, &[&str], &[&str], bool); 15] = [
        ("the instance", &[&id], &["AMF"], true),
        ("another case", &[&upper], &["AMF"], true),
        ("after its URL", &[url, &id], &["AMF"], true),
        ("twice", &[&id, &upper], &["AMF"], true),
        ("another instance", &[&other], &["AMF"], false),
        ("no name", &[], &["AMF"], false),
        ("a URL only", &[url], &["AMF"], false),
        ("the ID without its URN", &[ID], &["AMF"], false),
        ("two instances", &[&id, &other], &["AMF"], false),
        ("two, the other first", &[&other, &id], &["AMF"], false),
        ("no type", &[&id], &[], false),
        ("another type", &[&id], &["SMF"], false),
        ("two types", &[&id], &["AMF", "SMF"], false),
        ("an SCP", &[&id], &["SCP"], false),
        ("a SEPP", &[&id], &["SEPP"], false),
    ];
    for (what, uris, types, good) in cases {
        let peer = Peer::start(Some(ca.tls(uris, types))).await;
        let anyone = peer.client(&ca);
        let client = anyone.clone().with_expected_peer(ID, NfType::Amf);
        let sent = send(&client).await;
        if good {
            assert_eq!((sent.expect(what), peer.got()), (200, 1), "{what}");
            continue;
        }
        is_unexpected(&sent, what);
        assert_eq!(peer.got(), 0, "{what}");
        // Without the option it is a peer like any other.
        assert_eq!(send(&anyone).await.expect(what), 200);
    }
}

/// The name in the certificate does not stand in for the checks of every connection.
#[tokio::test]
async fn the_usual_checks_stay_2839() {
    let (ca, unknown) = (Ca::new(), Ca::new());
    let id = urn(ID);
    for tls in [
        unknown.tls(&[&id], &["AMF"]),
        ca.tls_at("192.0.2.1", &[&id], &["AMF"]),
    ] {
        let peer = Peer::start(Some(tls)).await;
        let client = peer.client(&ca).with_expected_peer(ID, NfType::Amf);
        let sent = send(&client).await;
        assert!(matches!(sent, Err(SbiError::TlsError(_))), "{sent:?}");
        assert_eq!(peer.got(), 0);
    }
}

/// A connection that was opened without the option is looked at before it is used.
#[tokio::test]
async fn a_shared_connection_is_looked_at_too_2839() {
    let ca = Ca::new();
    for (id, good) in [(ID, true), (OTHER, false)] {
        let peer = Peer::start(Some(ca.tls(&[&urn(id)], &["AMF"]))).await;
        let anyone = peer.client(&ca);
        send(&anyone).await.expect("sent");
        let sent = send(&anyone.clone().with_expected_peer(ID, NfType::Amf)).await;
        assert_eq!(peer.got(), 1 + usize::from(good));
        if good {
            sent.expect("sent");
            assert_eq!(peer.connections.lock().unwrap().len(), 1, "the same one");
        } else {
            is_unexpected(&sent, "a shared connection");
        }
    }
}

#[tokio::test]
async fn a_new_connection_is_looked_at_again_2839() {
    let ca = Ca::new();
    let (right, wrong) = (urn(ID), urn(OTHER));
    let peer = Peer::start(Some(ca.tls(&[&right], &["AMF"]))).await;
    let client = peer.client(&ca).with_expected_peer(ID, NfType::Amf);
    send(&client).await.expect("sent");
    peer.becomes(ca.tls(&[&wrong], &["AMF"]));
    peer.drops_connections();
    // The client sees the end of its connection at once, or with the next request.
    let mut sent = send(&client).await;
    if matches!(sent, Err(SbiError::HyperError(_))) {
        sent = send(&client).await;
    }
    is_unexpected(&sent, "another peer at the address");
    assert_eq!(peer.got(), 1);
    // The right one is back: the refused connection is not used again.
    peer.becomes(ca.tls(&[&right], &["AMF"]));
    send(&client).await.expect("sent");
    assert_eq!(peer.got(), 2);
}

/// The connection dies between its choice and the sending, and the request goes over a new one.
#[test]
fn a_connection_made_for_an_unsent_request_is_looked_at_2839() {
    let runtime = || {
        let mut builder = tokio::runtime::Builder::new_multi_thread();
        builder.worker_threads(1).enable_all().build().unwrap()
    };
    let ca = Ca::new();
    let of_peer = runtime();
    let peer = of_peer.block_on(Peer::start(Some(ca.tls(&[&urn(ID)], &["AMF"]))));
    let client = peer.client(&ca).with_expected_peer(ID, NfType::Amf);

    // The first connection is driven by a runtime that ends when it is told to.
    let (end, ends) = mpsc::channel::<()>();
    let (ended, has_ended) = mpsc::channel::<()>();
    let (opened, is_open) = mpsc::channel::<()>();
    let first = client.clone();
    let thread = std::thread::spawn(move || {
        let runtime = runtime();
        runtime.block_on(send(&first)).expect("sent");
        opened.send(()).unwrap();
        ends.recv().unwrap();
        drop(runtime);
        ended.send(()).unwrap();
    });
    is_open.recv().unwrap();
    peer.becomes(ca.tls(&[&urn(OTHER)], &["AMF"]));
    test_hooks::set_before_pooled_send(move || {
        end.send(()).unwrap();
        has_ended.recv().unwrap();
    });
    let mut here = tokio::runtime::Builder::new_current_thread();
    let sent = here.enable_all().build().unwrap().block_on(send(&client));
    thread.join().unwrap();
    is_unexpected(&sent, "a connection made anew");
    assert_eq!(peer.got(), 1);
}

/// `http`, an SCP and a certificate that nobody checks are errors, and nobody is dialled.
#[tokio::test]
async fn a_way_that_proves_nothing_is_an_error_2839() {
    let ca = Ca::new();
    let plain = Peer::start(None).await;
    let peer = Peer::start(Some(ca.tls(&[&urn(ID)], &["AMF"]))).await;

    let http = SbiClientConfig::new("127.0.0.1", plain.addr.port());
    let mut unverified = peer.config(&ca);
    unverified.insecure_skip_verify = true;
    let mut through_scp = peer.config(&ca);
    let scp = format!("http://{}", plain.addr);
    let scps = crate::scp::Scps::parse(&scp, crate::security::SbiProfile::Dev);
    through_scp.scps = scps.expect("an SCP");
    let wanted = Wanted::new(NfType::Amf, SbiServiceType::NamfComm);
    let delegated = SbiClient::delegated_with(peer.config(&ca), wanted);
    for (why, client) in [
        ("would be without TLS", SbiClient::new(http)),
        ("would not be verified", SbiClient::new(unverified)),
        ("would go through an SCP", SbiClient::new(through_scp)),
        ("would go through an SCP", delegated),
    ] {
        let sent = send(&client.with_expected_peer(ID, NfType::Amf)).await;
        is_unexpected(&sent, why);
        assert!(sent.unwrap_err().to_string().contains(why), "{why}");
        // Time for a connection to be seen.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let dialled = [&plain, &peer].map(|p| p.connections.lock().unwrap().len());
        assert_eq!((dialled, plain.got(), peer.got()), ([0, 0], 0, 0), "{why}");
    }
}

/// A redirect does not lead to another instance.
#[tokio::test]
async fn a_redirect_is_followed_to_the_expected_peer_only_2839() {
    let ca = Ca::new();
    for (id, good) in [(ID, true), (OTHER, false)] {
        let to = Peer::start(Some(ca.tls(&[&urn(id)], &["AMF"]))).await;
        let there = format!("https://{}/namf-comm/v1/ue-contexts/x", to.addr);
        let tls = ca.tls(&[&urn(ID)], &["AMF"]);
        let from = Peer::answering(Some(tls), 307, there).await;
        let client = from.client(&ca).with_target_policy(Arc::new(|_| Ok(())));
        let client = client.with_expected_peer(ID, NfType::Amf);
        let request = SbiRequest::post("/namf-comm/v1/ue-contexts/x");
        let sent = client.send_request(request).await.map(|a| a.status);
        assert_eq!((from.got(), to.got()), (1, usize::from(good)));
        match good {
            true => assert_eq!(sent.expect("sent"), 200),
            false => is_unexpected(&sent, "a redirect"),
        }
    }
}

/// The configured server name is for the configured port of the host. Another server there is
/// verified as itself, so a listed NRF on the host of this NF's own one can be used (#3955).
#[tokio::test]
async fn the_server_name_is_for_the_configured_port_only_3955() {
    let ca = Ca::new();
    for (names, good) in [("127.0.0.1", true), ("nrf", false)] {
        let to = Peer::start(Some(ca.tls_at(names, &[], &[]))).await;
        let there = format!("https://{}/namf-comm/v1/ue-contexts/x", to.addr);
        let from = Peer::answering(Some(ca.tls_at("nrf", &[], &[])), 307, there).await;
        let config = from.config(&ca).with_tls_server_name("nrf");
        let client = SbiClient::new(config).with_target_policy(Arc::new(|_| Ok(())));
        let sent = send(&client).await;
        assert_eq!((from.got(), to.got()), (1, usize::from(good)), "{names}");
        assert_eq!(sent.is_ok_and(|status| status == 200), good, "{names}");
    }
}
