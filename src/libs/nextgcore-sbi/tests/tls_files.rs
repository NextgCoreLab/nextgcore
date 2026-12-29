//! The TLS files of a listener change while it runs (#2929), and certificate
//! revocation lists on both sides of a connection (#2928).

use std::future::Future;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use nextgcore_sbi::client::{SbiClient, SbiClientConfig};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::revocation::Revocation;
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use rcgen::{
    date_time_ymd, BasicConstraints, Certificate, CertificateParams, CertificateRevocationList,
    CertificateRevocationListParams, DnType, IsCa, KeyIdMethod, KeyPair, RevokedCertParams,
    SerialNumber,
};
use tokio_rustls::TlsConnector;
use x509_cert::der::Decode;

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
        params.not_after = date_time_ymd(year, 1, 1);
        let cert = params.signed_by(&key, &self.cert, &self.key).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    /// The list of this CA that names `revoked` and is replaced in `next_year`.
    fn list(&self, revoked: &[&(String, String)], next_year: i32) -> CertificateRevocationList {
        let revoked_certs = revoked.iter().map(|(cert, _)| {
            let cert = x509_cert::Certificate::from_der(&der(cert)).unwrap();
            RevokedCertParams {
                serial_number: SerialNumber::from_slice(
                    cert.tbs_certificate.serial_number.as_bytes(),
                ),
                revocation_time: date_time_ymd(2020, 1, 1),
                reason_code: None,
                invalidity_date: None,
            }
        });
        CertificateRevocationListParams {
            this_update: date_time_ymd(2020, 1, 1),
            next_update: date_time_ymd(next_year, 1, 1),
            crl_number: SerialNumber::from(1),
            issuing_distribution_point: None,
            revoked_certs: revoked_certs.collect(),
            key_identifier_method: KeyIdMethod::Sha256,
        }
        .signed_by(&self.cert, &self.key)
        .unwrap()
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
    let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let port = addr.port();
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

/// Wait until `state` gives `want`.
async fn becomes<T: PartialEq + std::fmt::Debug, F: Future<Output = T>>(
    state: impl Fn() -> F,
    want: T,
) {
    let mut last = state().await;
    for _ in 0..200 {
        if last == want {
            return;
        }
        tokio::time::sleep(LOOK).await;
        last = state().await;
    }
    assert_eq!(last, want);
}

/// Wait until the server on `port` shows the certificate `pem`.
async fn wait_for(port: u16, pem: &str) {
    becomes(|| shown(port), Some(der(pem))).await;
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
    becomes(|| async { end_of_validity(port) }, None).await;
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
    let served = || async {
        let old = answers(&files.client(port, Some("old"))).await;
        (old, answers(&files.client(port, Some("new"))).await)
    };
    becomes(served, (true, true)).await;
    files.write("client-ca.crt", &new_ca.cert.pem());
    becomes(served, (false, true)).await;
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

/// #3876: TLS files that cannot be used are found before the port is opened. The
/// port is taken here, so a server that opens it first fails for the port.
#[tokio::test(flavor = "multi_thread")]
async fn unusable_files_are_found_before_the_port_is_opened_3876() {
    let files = Files::new();
    let ca = Ca::new("ca");
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = taken.local_addr().unwrap();
    let error = |verify_client: bool| {
        let mut config = files.server_config();
        config.addr = addr;
        config.verify_client = verify_client;
        config.verify_client_cacert = verify_client.then(|| files.path("client-ca.crt"));
        async move {
            let server = SbiServer::new(config);
            let started = server.start(|_: SbiRequest| async { SbiResponse::with_status(204) });
            let error = started.await.expect_err("it cannot start").to_string();
            assert!(!server.is_running().await);
            error
        }
    };

    let missing = error(false).await;
    assert!(missing.contains("server.crt"), "{missing}");
    files.write_pair("server", &ca.issue(2040));
    files.write("server.key", "no key");
    let no_key = error(false).await;
    assert!(no_key.contains("server.key"), "{no_key}");
    files.write_pair("server", &ca.issue(2040));
    let no_client_ca = error(true).await;
    assert!(no_client_ca.contains("client-ca.crt"), "{no_client_ca}");

    // With usable files it is the port. A server that never had it reports no
    // certificate there.
    let port_taken = error(false).await;
    assert!(port_taken.contains("Failed to bind"), "{port_taken}");
    assert_eq!(end_of_validity(addr.port()), None);
}

/// #3876: a start that fails for the TLS files leaves the listener of the caller
/// with the server, for the next start.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_start_keeps_the_listener_of_the_caller_3876() {
    let files = Files::new();
    let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let server = SbiServer::on_listener(files.server_config(), listener);
    let start = || server.start(|_: SbiRequest| async { SbiResponse::with_status(204) });

    let error = start().await.expect_err("no certificate").to_string();
    assert!(error.contains("server.crt"), "{error}");
    let other = std::net::TcpListener::bind(addr).map_err(|e| e.kind());
    assert_eq!(other.err(), Some(std::io::ErrorKind::AddrInUse));

    let pair = Ca::new("ca").issue(2040);
    files.write_pair("server", &pair);
    start().await.unwrap();
    assert_eq!(shown(addr.port()).await, Some(der(&pair.0)));
    server.stop().await.unwrap();
}

/// One CA for the server and its clients `good` and `revoked`.
struct Revoking {
    files: Files,
    ca: Ca,
    server: (String, String),
    revoked: (String, String),
}

impl Revoking {
    fn new() -> Self {
        let (files, ca) = (Files::new(), Ca::new("ca"));
        files.write("ca.crt", &ca.cert.pem());
        files.write("client-ca.crt", &ca.cert.pem());
        let (server, revoked) = (ca.issue(2040), ca.issue(2040));
        files.write_pair("server", &server);
        files.write_pair("good", &ca.issue(2040));
        files.write_pair("revoked", &revoked);
        Self {
            files,
            ca,
            server,
            revoked,
        }
    }

    fn setting(&self, name: &str, lenient: bool) -> Revocation {
        Revocation {
            path: Some(self.files.path(name)),
            lenient,
            fetcher: None,
        }
    }

    fn server_config(&self, crl: &str, lenient: bool) -> SbiServerConfig {
        let mut config = self.files.server_config();
        config.revocation = self.setting(crl, lenient);
        config
    }

    /// Whether the clients `good` and `revoked` are served.
    async fn served(&self, port: u16) -> (bool, bool) {
        let good = answers(&self.files.client(port, Some("good"))).await;
        let revoked = answers(&self.files.client(port, Some("revoked"))).await;
        (good, revoked)
    }

    /// Whether a client that checks with the list `crl` takes the server.
    async fn dials(&self, port: u16, crl: &str, lenient: bool) -> bool {
        let mut config = self.files.client(port, Some("good")).config().clone();
        config.revocation = self.setting(crl, lenient);
        answers(&SbiClient::new(config)).await
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_client_is_refused_as_soon_as_the_list_names_it() {
    let r = Revoking::new();
    let list = |revoked: &[&_]| r.ca.list(revoked, 2090).pem().unwrap();
    r.files.write("ca.crl", &list(&[]));
    let (server, port) = serve(r.server_config("ca.crl", false)).await;
    assert_eq!(r.served(port).await, (true, true));

    r.files.write("ca.crl", &list(&[&r.revoked]));
    becomes(|| r.served(port), (true, false)).await;
    server.stop().await.unwrap();
}

/// A list that is gone or broken does not take away the one in use, in lenient
/// mode either.
#[tokio::test(flavor = "multi_thread")]
async fn a_listener_keeps_the_list_it_has() {
    for lenient in [false, true] {
        let r = Revoking::new();
        let list = r.ca.list(&[&r.revoked], 2090).pem().unwrap();
        r.files.write("ca.crl", &list);
        let (server, port) = serve(r.server_config("ca.crl", lenient)).await;
        r.files.write("ca.crl", &list[..list.len() / 2]);
        tokio::time::sleep(MANY_LOOKS).await;
        assert_eq!(r.served(port).await, (true, false));
        std::fs::remove_file(r.files.path("ca.crl")).unwrap();
        tokio::time::sleep(MANY_LOOKS).await;
        assert_eq!(r.served(port).await, (true, false));
        server.stop().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_server_is_refused() {
    let r = Revoking::new();
    let (server, port) = serve(r.files.server_config()).await;
    r.files
        .write("ca.crl", &r.ca.list(&[&r.revoked], 2090).pem().unwrap());
    assert!(r.dials(port, "ca.crl", false).await);
    r.files
        .write("ca.crl", &r.ca.list(&[&r.server], 2090).pem().unwrap());
    for lenient in [false, true] {
        assert!(!r.dials(port, "ca.crl", lenient).await);
    }
    server.stop().await.unwrap();
}

/// What the policy decides: a list past its `nextUpdate`, one of another CA, or
/// none at all. A certificate that an old list names stays revoked.
#[tokio::test(flavor = "multi_thread")]
async fn a_check_that_cannot_be_made_follows_the_policy() {
    let r = Revoking::new();
    let old = r.ca.list(&[&r.revoked], 2021);
    r.files.write("old.crl", &old.pem().unwrap());
    let other = Ca::new("other").list(&[], 2090);
    r.files.write("other.crl", &other.pem().unwrap());

    for (crl, revoked_served) in [("old.crl", false), ("other.crl", true)] {
        let (strict, port) = serve(r.server_config(crl, false)).await;
        assert_eq!(r.served(port).await, (false, false), "{crl}");
        strict.stop().await.unwrap();
        let (lenient, port) = serve(r.server_config(crl, true)).await;
        assert_eq!(r.served(port).await, (true, revoked_served), "{crl}");
        assert!(!r.dials(port, crl, false).await, "{crl}");
        assert!(r.dials(port, crl, true).await, "{crl}");
        lenient.stop().await.unwrap();
    }

    let config = r.server_config("missing.crl", false);
    let handler = |_request: SbiRequest| async { SbiResponse::with_status(204) };
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let server = SbiServer::on_listener(config, listener);
    let refused = server.start(handler).await.unwrap_err();
    assert!(refused.to_string().contains("missing.crl"), "{refused}");
    let (lenient, port) = serve(r.server_config("missing.crl", true)).await;
    assert_eq!(r.served(port).await, (true, true));
    assert!(!r.dials(port, "missing.crl", false).await);
    assert!(r.dials(port, "missing.crl", true).await);
    // The list arrives later.
    let list = r.ca.list(&[&r.revoked], 2090);
    r.files.write("missing.crl", &list.pem().unwrap());
    becomes(|| r.served(port), (true, false)).await;
    lenient.stop().await.unwrap();
}

/// A directory with the list of each CA, one PEM and one DER.
#[tokio::test(flavor = "multi_thread")]
async fn a_directory_holds_the_lists_of_several_cas() {
    let r = Revoking::new();
    let second = Ca::new("second");
    let both = r.ca.cert.pem() + &second.cert.pem();
    r.files.write("client-ca.crt", &both);
    let (good, revoked) = (second.issue(2040), second.issue(2040));
    r.files.write_pair("good2", &good);
    r.files.write_pair("revoked2", &revoked);
    std::fs::create_dir(r.files.path("crls")).unwrap();
    r.files.write("crls/.half-written", "not a list");
    r.files
        .write("crls/a.crl", &r.ca.list(&[&r.revoked], 2090).pem().unwrap());
    let (server, port) = serve(r.server_config("crls", false)).await;
    // No list of the second CA yet.
    let second_served = || async {
        let good = answers(&r.files.client(port, Some("good2"))).await;
        let revoked = answers(&r.files.client(port, Some("revoked2"))).await;
        (good, revoked)
    };
    assert_eq!(r.served(port).await, (true, false));
    assert_eq!(second_served().await, (false, false));

    let list = second.list(&[&revoked], 2090);
    std::fs::write(r.files.path("crls/b.crl"), list.der()).unwrap();
    becomes(second_served, (true, false)).await;
    assert_eq!(r.served(port).await, (true, false));
    server.stop().await.unwrap();
}
