//! The TLS files of a listener change while it runs (#2929).

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use nextgcore_sbi::client::{SbiClient, SbiClientConfig};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use rcgen::{BasicConstraints, Certificate, CertificateParams, DnType, IsCa, KeyPair};
use tokio_rustls::TlsConnector;

/// How often the servers of these tests look at their files.
const LOOK: Duration = Duration::from_millis(50);
/// Many looks: what has not happened by then does not happen.
const MANY_LOOKS: Duration = Duration::from_millis(600);

struct Ca {
    cert: Certificate,
    key: KeyPair,
}

impl Ca {
    fn new(name: &str) -> Self {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.distinguished_name.push(DnType::CommonName, name);
        let cert = params.self_signed(&key).unwrap();
        Self { cert, key }
    }

    /// A certificate for `localhost` that ends in `year`, and its key.
    fn issue(&self, year: i32) -> (String, String) {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        params.not_after = rcgen::date_time_ymd(year, 1, 1);
        let cert = params.signed_by(&key, &self.cert, &self.key).unwrap();
        (cert.pem(), key.serialize_pem())
    }
}

/// A directory with the files of one server and its clients.
struct Files(tempfile::TempDir);

impl Files {
    fn new() -> Self {
        Self(tempfile::tempdir().unwrap())
    }

    fn path(&self, name: &str) -> String {
        self.0.path().join(name).to_str().unwrap().to_string()
    }

    fn write(&self, name: &str, content: &str) {
        std::fs::write(self.path(name), content).unwrap();
    }

    /// Write `<name>.crt` and `<name>.key`.
    fn write_pair(&self, name: &str, (cert, key): &(String, String)) {
        self.write(&format!("{name}.crt"), cert);
        self.write(&format!("{name}.key"), key);
    }

    /// The configuration of a server with `server.crt`, `server.key` and, for
    /// its clients, `client-ca.crt` if there is one.
    fn server_config(&self) -> SbiServerConfig {
        let mut config =
            SbiServerConfig::default().with_tls(self.path("server.key"), self.path("server.crt"));
        if Path::new(&self.path("client-ca.crt")).exists() {
            config.verify_client = true;
            config.verify_client_cacert = Some(self.path("client-ca.crt"));
        }
        config.tls_reload_interval = Some(LOOK);
        config
    }

    /// A client that trusts `ca.crt` and presents `<name>.crt`, if named.
    fn client(&self, port: u16, name: Option<&str>) -> SbiClient {
        let mut config = SbiClientConfig::new("localhost", port).with_https();
        config.request_timeout = Duration::from_secs(5);
        config.pool_size = 1;
        config.ca_cert = Some(self.path("ca.crt"));
        config.client_cert = name.map(|n| self.path(&format!("{n}.crt")));
        config.client_key = name.map(|n| self.path(&format!("{n}.key")));
        SbiClient::new(config)
    }
}

async fn serve(config: SbiServerConfig) -> (SbiServer, u16) {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = SbiServer::on_listener(config, listener);
    server
        .start(|_request: SbiRequest| async { SbiResponse::with_status(204) })
        .await
        .unwrap();
    (server, port)
}

async fn answers(client: &SbiClient) -> bool {
    let request = SbiRequest::get("/nudm-sdm/v2/shared-data");
    client.send_request(request).await.is_ok()
}

/// The certificate the server on `port` shows to a new connection.
async fn shown(port: u16) -> Option<Vec<u8>> {
    let config = nextgcore_sbi::tls::build_client_config(None, true).unwrap();
    let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let name = "localhost".try_into().unwrap();
    let stream = TlsConnector::from(Arc::new(config))
        .connect(name, stream)
        .await
        .ok()?;
    let (_, session) = stream.get_ref();
    Some(session.peer_certificates()?.first()?.to_vec())
}

fn der(pem: &str) -> Vec<u8> {
    rustls_pemfile::certs(&mut pem.as_bytes())
        .next()
        .unwrap()
        .unwrap()
        .to_vec()
}

/// Wait until the server on `port` shows the certificate `pem`.
async fn wait_for(port: u16, pem: &str) {
    let want = Some(der(pem));
    for _ in 0..200 {
        if shown(port).await == want {
            return;
        }
        tokio::time::sleep(LOOK).await;
    }
    panic!("the renewed certificate is not served");
}

fn end_of_validity(port: u16) -> Option<u64> {
    nextgcore_metrics::nf::sbi_certificate_not_after(&format!("127.0.0.1:{port}"))
}

/// 1 January of 2040 and of 2050.
const Y2040: u64 = 2_208_988_800;
const Y2050: u64 = 2_524_608_000;

#[tokio::test(flavor = "multi_thread")]
async fn a_renewed_pair_is_served_and_open_connections_go_on() {
    let files = Files::new();
    let (old_ca, new_ca) = (Ca::new("old"), Ca::new("new"));
    files.write("ca.crt", &old_ca.cert.pem());
    let old = old_ca.issue(2040);
    files.write_pair("server", &old);
    let (server, port) = serve(files.server_config()).await;
    let open = files.client(port, None);
    assert!(answers(&open).await);
    assert_eq!(shown(port).await, Some(der(&old.0)));
    assert_eq!(end_of_validity(port), Some(Y2040));

    let new = new_ca.issue(2050);
    files.write_pair("server", &new);
    wait_for(port, &new.0).await;
    assert_eq!(end_of_validity(port), Some(Y2050));
    let mut rendered = String::new();
    nextgcore_metrics::nf::render_sbi(&mut rendered);
    let line = format!(
        "nextgcore_sbi_certificate_not_after_seconds{{listener=\"127.0.0.1:{port}\"}} {Y2050}"
    );
    assert!(rendered.contains(&line), "{rendered}");

    // The old CA only: a new connection would fail, so this is the open one.
    assert!(answers(&open).await);
    assert!(!answers(&files.client(port, None)).await);
    files.write("ca.crt", &new_ca.cert.pem());
    assert!(answers(&files.client(port, None)).await);

    server.stop().await.unwrap();
    for _ in 0..200 {
        if end_of_validity(port).is_none() {
            return;
        }
        tokio::time::sleep(LOOK).await;
    }
    panic!("a stopped listener still has a certificate in the metrics");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_changed_client_ca_is_used() {
    let files = Files::new();
    let (ca, old_ca, new_ca) = (Ca::new("servers"), Ca::new("old"), Ca::new("new"));
    files.write("ca.crt", &ca.cert.pem());
    files.write_pair("server", &ca.issue(2040));
    files.write("client-ca.crt", &old_ca.cert.pem());
    files.write_pair("old", &old_ca.issue(2040));
    files.write_pair("new", &new_ca.issue(2040));
    let (server, port) = serve(files.server_config()).await;
    let open = files.client(port, Some("old"));
    assert!(answers(&open).await);
    assert!(!answers(&files.client(port, Some("new"))).await);

    // A rollover: first both CAs, then the new one alone.
    let both = old_ca.cert.pem() + &new_ca.cert.pem();
    files.write("client-ca.crt", &both);
    tokio::time::sleep(MANY_LOOKS).await;
    assert!(answers(&files.client(port, Some("old"))).await);
    assert!(answers(&files.client(port, Some("new"))).await);
    files.write("client-ca.crt", &new_ca.cert.pem());
    tokio::time::sleep(MANY_LOOKS).await;
    assert!(!answers(&files.client(port, Some("old"))).await);
    assert!(answers(&files.client(port, Some("new"))).await);
    assert!(answers(&open).await);
    server.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn files_that_make_no_pair_change_nothing() {
    let files = Files::new();
    let ca = Ca::new("ca");
    let (old, new) = (ca.issue(2040), ca.issue(2050));
    files.write_pair("server", &old);
    let (server, port) = serve(files.server_config()).await;

    let half = &new.0[..new.0.len() / 2];
    for (cert, key) in [
        (Some(new.0.as_str()), Some(old.1.as_str())), // the key is not written yet
        (Some(half), Some(new.1.as_str())),
        (Some(""), Some(new.1.as_str())),
        (None, Some(new.1.as_str())),
        (Some(new.0.as_str()), None),
    ] {
        for (name, content) in [("server.crt", cert), ("server.key", key)] {
            match content {
                Some(content) => files.write(name, content),
                None => std::fs::remove_file(files.path(name)).unwrap(),
            }
        }
        tokio::time::sleep(MANY_LOOKS).await;
        assert_eq!(shown(port).await, Some(der(&old.0)));
        assert_eq!(end_of_validity(port), Some(Y2040));
    }
    // The pair is whole at last.
    files.write_pair("server", &new);
    wait_for(port, &new.0).await;
    server.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn without_an_interval_the_files_are_read_once() {
    let files = Files::new();
    let ca = Ca::new("ca");
    let old = ca.issue(2040);
    files.write_pair("server", &old);
    let mut config = files.server_config();
    config.tls_reload_interval = None;
    let (server, port) = serve(config).await;
    files.write_pair("server", &ca.issue(2050));
    tokio::time::sleep(MANY_LOOKS).await;
    assert_eq!(shown(port).await, Some(der(&old.0)));
    server.stop().await.unwrap();
}
