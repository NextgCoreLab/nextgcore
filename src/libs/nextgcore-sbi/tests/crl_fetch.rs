//! The revocation lists that an NF fetches from the CRL distribution points of the
//! certificates of its peers (#3456), on both sides of a connection.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use base64::Engine;
use nextgcore_sbi::client::{SbiClient, SbiClientConfig};
use nextgcore_sbi::crl_fetch::CrlFetcher;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::revocation::Revocation;
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use rcgen::{
    date_time_ymd, BasicConstraints, Certificate, CertificateParams,
    CertificateRevocationListParams, CrlDistributionPoint, DnType, IsCa, KeyIdMethod, KeyPair,
    RevokedCertParams, SerialNumber,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const YEAR: u64 = 365 * 24 * 3600;

/// The end of a wait is for a program that is wrong. It is far longer than a fetch that gets no
/// answer and the next one take, on a slow machine too.
const PATIENCE: Duration = Duration::from_secs(120);

async fn until(what: &str, is_so: impl Fn() -> bool) {
    let end = Instant::now() + PATIENCE;
    while !is_so() {
        assert!(Instant::now() < end, "never: {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

struct Ca {
    cert: Certificate,
    key: KeyPair,
}

fn ca_params(name: &str) -> CertificateParams {
    let mut params = CertificateParams::new(Vec::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name.push(DnType::CommonName, name);
    params
}

fn at(urls: &[String]) -> Vec<CrlDistributionPoint> {
    let point = |url: &String| CrlDistributionPoint {
        uris: vec![url.clone()],
    };
    urls.iter().map(point).collect()
}

impl Ca {
    fn new(name: &str) -> Self {
        let key = KeyPair::generate().unwrap();
        let cert = ca_params(name).self_signed(&key).unwrap();
        Self { cert, key }
    }

    /// A CA below this one, with its list at `urls`.
    fn below(&self, name: &str, serial: u64, urls: &[String]) -> Self {
        let key = KeyPair::generate().unwrap();
        let mut params = ca_params(name);
        params.serial_number = Some(serial.into());
        params.crl_distribution_points = at(urls);
        let cert = params.signed_by(&key, &self.cert, &self.key).unwrap();
        Self { cert, key }
    }

    /// A certificate for `localhost`, with its list at `urls`, and its key.
    fn issue(&self, serial: u64, urls: &[String]) -> (String, String) {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        params.serial_number = Some(serial.into());
        params.crl_distribution_points = at(urls);
        let cert = params.signed_by(&key, &self.cert, &self.key).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    /// The list of this CA that names `revoked`, made `age` seconds ago and replaced in
    /// `next` seconds.
    fn list(&self, revoked: &[u64], age: u64, next: i64) -> Vec<u8> {
        let now = SystemTime::now();
        let next_update = match u64::try_from(next) {
            Ok(next) => now + Duration::from_secs(next),
            Err(_) => now - Duration::from_secs(next.unsigned_abs()),
        };
        let named = |serial: &u64| RevokedCertParams {
            serial_number: SerialNumber::from(*serial),
            revocation_time: date_time_ymd(2020, 1, 1),
            reason_code: None,
            invalidity_date: None,
        };
        CertificateRevocationListParams {
            this_update: (now - Duration::from_secs(age)).into(),
            next_update: next_update.into(),
            crl_number: SerialNumber::from(1),
            issuing_distribution_point: None,
            revoked_certs: revoked.iter().map(named).collect(),
            key_identifier_method: KeyIdMethod::Sha256,
        }
        .signed_by(&self.cert, &self.key)
        .unwrap()
        .der()
        .to_vec()
    }
}

/// Makes an answer when it is asked for.
type Answer = Arc<dyn Fn() -> Vec<u8> + Send + Sync>;

/// An HTTP server with lists: for each path the answer, and how often it was asked for.
#[derive(Clone, Default)]
struct Lists {
    port: u16,
    answers: Arc<Mutex<HashMap<String, Answer>>>,
    asked: Arc<Mutex<HashMap<String, usize>>>,
}

fn http(head: &str, body: &[u8]) -> Vec<u8> {
    let length = body.len();
    let head = format!("HTTP/1.1 {head}\r\ncontent-length: {length}\r\nconnection: close");
    [head.as_bytes(), b"\r\n\r\n", body].concat()
}

impl Lists {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let lists = Self {
            port: listener.local_addr().unwrap().port(),
            ..Self::default()
        };
        let served = lists.clone();
        tokio::spawn(async move {
            // One that asks for nothing does not keep the others from their answer.
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(served.clone().serve(stream));
            }
        });
        lists
    }

    async fn serve(self, mut stream: TcpStream) {
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            match stream.read_u8().await {
                Ok(byte) => request.push(byte),
                Err(_) => return,
            }
        }
        let request = String::from_utf8_lossy(&request);
        let path = request.split(' ').nth(1).unwrap_or_default().to_string();
        let answer = self.answers.lock().unwrap().get(&path).cloned();
        let missing = || b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n".to_vec();
        let answer = answer.map_or_else(missing, |make| make());
        *self.asked.lock().unwrap().entry(path).or_default() += 1;
        let _ = stream.write_all(&answer).await;
    }

    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }

    fn answer(&self, path: &str, head: &str, body: &[u8]) {
        let answer = http(head, body);
        self.make(path, move || answer.clone());
    }

    /// The answer for `path` is what `make` gives at the time of the request.
    fn make(&self, path: &str, make: impl Fn() -> Vec<u8> + Send + Sync + 'static) {
        let mut answers = self.answers.lock().unwrap();
        answers.insert(path.to_string(), Arc::new(make));
    }

    fn put(&self, path: &str, list: &[u8]) {
        self.answer(path, "200 OK", list);
    }

    fn asked(&self, path: &str) -> usize {
        self.asked.lock().unwrap().get(path).copied().unwrap_or(0)
    }

    fn fetcher(&self) -> CrlFetcher {
        CrlFetcher::new(&[format!("127.0.0.1:{}", self.port)]).unwrap()
    }

    /// Wait until `path` was asked for `times`.
    async fn wait_for(&self, path: &str, times: usize) {
        until(path, || self.asked(path) >= times).await;
    }
}

/// Wait until the lists of `fetcher` have changed `times`.
async fn changed(fetcher: &CrlFetcher, times: u64) {
    until("a change of the lists", || fetcher.changes() >= times).await;
}

fn checked_with(fetcher: &CrlFetcher) -> Revocation {
    Revocation {
        path: None,
        lenient: false,
        fetcher: Some(fetcher.clone()),
    }
}

/// A server whose clients are checked, and the files of both sides.
struct Rig {
    files: tempfile::TempDir,
    server: SbiServer,
    port: u16,
}

impl Rig {
    /// The server takes clients of `ca`, and checks them with `revocation`.
    async fn new(ca: &Ca, revocation: Revocation) -> Self {
        let files = tempfile::tempdir().unwrap();
        let path = |name: &str| files.path().join(name).to_str().unwrap().to_string();
        std::fs::write(path("ca.crt"), ca.cert.pem()).unwrap();
        let own = Ca::new("the CA of the server");
        std::fs::write(path("own.crt"), own.cert.pem()).unwrap();
        let (cert, key) = own.issue(1, &[]);
        std::fs::write(path("server.crt"), cert).unwrap();
        std::fs::write(path("server.key"), key).unwrap();
        let mut config =
            SbiServerConfig::default().with_tls(path("server.key"), path("server.crt"));
        config.verify_client = true;
        config.verify_client_cacert = Some(path("ca.crt"));
        config.revocation = revocation;
        let (server, port) = serve(config).await;
        Self {
            files,
            server,
            port,
        }
    }

    /// Whether the server takes a client with this certificate and key.
    async fn takes(&self, (cert, key): &(String, String)) -> bool {
        let path = |name: &str| self.files.path().join(name).to_str().unwrap().to_string();
        std::fs::write(path("client.crt"), cert).unwrap();
        std::fs::write(path("client.key"), key).unwrap();
        let mut config = SbiClientConfig::new("localhost", self.port).with_https();
        config.ca_cert = Some(path("own.crt"));
        config.client_cert = Some(path("client.crt"));
        config.client_key = Some(path("client.key"));
        answers(config).await
    }

    async fn becomes(&self, client: &(String, String), taken: bool) {
        let end = Instant::now() + PATIENCE;
        while self.takes(client).await != taken {
            assert!(Instant::now() < end, "never: the client is taken: {taken}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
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

async fn answers(mut config: SbiClientConfig) -> bool {
    config.request_timeout = Duration::from_secs(5);
    let request = SbiRequest::get("/nudm-sdm/v2/shared-data");
    SbiClient::new(config).send_request(request).await.is_ok()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_is_checked_with_the_list_that_its_certificate_names_3456() {
    let (lists, ca) = (Lists::start().await, Ca::new("ca"));
    let urls = [lists.url("/ca.crl")];
    let (good, revoked) = (ca.issue(10, &urls), ca.issue(11, &urls));
    let fetcher = lists.fetcher();
    let rig = Rig::new(&ca, checked_with(&fetcher)).await;

    // There is no list yet, and no answer: refused.
    assert!(!rig.takes(&good).await);
    lists.wait_for("/ca.crl", 1).await;
    assert!(!rig.takes(&good).await);
    assert_eq!(fetcher.changes(), 0);

    lists.put("/ca.crl", &ca.list(&[11], 60, YEAR as i64));
    rig.becomes(&good, true).await;
    assert_eq!(fetcher.changes(), 1);
    // Both have the same list, which is there now.
    let asked = lists.asked("/ca.crl");
    assert!(!rig.takes(&revoked).await);
    assert!(rig.takes(&good).await);
    assert_eq!(lists.asked("/ca.crl"), asked);
    rig.server.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_is_checked_with_the_list_that_its_certificate_names_3456() {
    let (lists, ca) = (Lists::start().await, Ca::new("ca"));
    let files = tempfile::tempdir().unwrap();
    let path = |name: &str| files.path().join(name).to_str().unwrap().to_string();
    std::fs::write(path("ca.crt"), ca.cert.pem()).unwrap();
    let fetcher = lists.fetcher();
    let mut asked = 0;
    for (serial, taken) in [(20, true), (21, false)] {
        let (cert, key) = ca.issue(serial, &[lists.url("/ca.crl")]);
        std::fs::write(path("server.crt"), cert).unwrap();
        std::fs::write(path("server.key"), key).unwrap();
        let config = SbiServerConfig::default().with_tls(path("server.key"), path("server.crt"));
        let (server, port) = serve(config).await;
        let dials = || {
            let mut config = SbiClientConfig::new("localhost", port).with_https();
            config.ca_cert = Some(path("ca.crt"));
            config.revocation = checked_with(&fetcher);
            answers(config)
        };
        if taken {
            assert!(!dials().await, "there is no list yet");
            lists.wait_for("/ca.crl", 1).await;
            lists.put("/ca.crl", &ca.list(&[21], 60, YEAR as i64));
            changed(&fetcher, 1).await;
            asked = lists.asked("/ca.crl");
        }
        assert_eq!(dials().await, taken, "{serial}");
        server.stop().await.unwrap();
    }
    assert_eq!(lists.asked("/ca.crl"), asked);
}

/// The list is asked for again before its `nextUpdate`, without a connection.
///
/// Every list is made when it is asked for, so however slow the machine is, a later one
/// comes: short ones until `last`, then one for a year.
#[tokio::test(flavor = "multi_thread")]
async fn a_list_is_renewed_before_it_ends_3456() {
    let (lists, ca) = (Lists::start().await, Arc::new(Ca::new("ca")));
    let client = ca.issue(10, &[lists.url("/ca.crl")]);
    let fetcher = lists.fetcher();
    // Somebody else has a connection to that port, and says nothing.
    let _silent = TcpStream::connect(("127.0.0.1", lists.port)).await.unwrap();
    let rig = Rig::new(&ca, checked_with(&fetcher)).await;
    let last = Arc::new(AtomicBool::new(false));
    let given = Arc::new(AtomicUsize::new(0));
    // The changes of the lists before the last one.
    let before = Arc::new(AtomicU64::new(0));
    let (issuer, is_last, count) = (ca.clone(), last.clone(), given.clone());
    let (lists_in_use, changes) = (fetcher.clone(), before.clone());
    lists.make("/ca.crl", move || {
        if !is_last.load(Ordering::SeqCst) {
            return http("200 OK", &issuer.list(&[], 60, 6));
        }
        if count.load(Ordering::SeqCst) == 0 {
            changes.store(lists_in_use.changes(), Ordering::SeqCst);
        }
        count.fetch_add(1, Ordering::SeqCst);
        http("200 OK", &issuer.list(&[10], 30, YEAR as i64))
    });
    rig.becomes(&client, true).await;
    last.store(true, Ordering::SeqCst);
    let is_given = || given.load(Ordering::SeqCst) > 0;
    until("it is asked for again", is_given).await;
    // Refused for the list that names it, and not because a short one has ended.
    changed(&fetcher, before.load(Ordering::SeqCst) + 1).await;
    assert!(!rig.takes(&client).await);
    // One that is not needed yet is not asked for.
    let times = given.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(given.load(Ordering::SeqCst), times);
    rig.server.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_list_that_does_not_count_is_not_used_3456() {
    let (lists, ca) = (Lists::start().await, Ca::new("ca"));
    let other = Ca::new("ca");
    let year = YEAR as i64;
    let good = ca.list(&[], 60, year);
    lists.put("/other-ca", &other.list(&[], 60, year));
    lists.put("/ended", &ca.list(&[], 60, -5));
    lists.put("/no-list", b"<html></html>");
    lists.put("/cut", &good[..good.len() - 1]);
    // What comes before a list in PEM is not part of it: it is only too large.
    let base64 = base64::engine::general_purpose::STANDARD.encode(&good);
    let pem = format!("-----BEGIN X509 CRL-----\n{base64}\n-----END X509 CRL-----\n");
    lists.put("/pem", pem.as_bytes());
    lists.put("/large", ("a line\n".repeat(1024 * 1024) + &pem).as_bytes());
    lists.put("/good", &good);
    let elsewhere = format!("302 Found\r\nlocation: {}", lists.url("/good"));
    lists.answer("/moved", &elsewhere, &good);
    lists.answer("/failed", "500 Internal Server Error", &good);
    for path in [
        "/other-ca",
        "/ended",
        "/no-list",
        "/cut",
        "/large",
        "/moved",
        "/failed",
    ] {
        let fetcher = lists.fetcher();
        let rig = Rig::new(&ca, checked_with(&fetcher)).await;
        let client = ca.issue(10, &[lists.url(path)]);
        assert!(!rig.takes(&client).await, "{path}");
        // The second one comes after the first was looked at.
        lists.wait_for(path, 2).await;
        assert!(!rig.takes(&client).await, "{path}");
        assert_eq!(fetcher.changes(), 0, "{path}");
        rig.server.stop().await.unwrap();
    }
    assert_eq!(lists.asked("/good"), 0);
    let rig = Rig::new(&ca, checked_with(&lists.fetcher())).await;
    rig.becomes(&ca.issue(10, &[lists.url("/pem")]), true).await;
    rig.server.stop().await.unwrap();
}

/// Only the certificates of a configured CA say where a list is, and only on a host that
/// the operator named.
#[tokio::test(flavor = "multi_thread")]
async fn a_list_is_fetched_from_a_named_host_for_a_configured_ca_only_3456() {
    let (lists, elsewhere) = (Lists::start().await, Lists::start().await);
    let (ca, unknown) = (Ca::new("ca"), Ca::new("ca"));
    for lists in [&lists, &elsewhere] {
        lists.put("/ca.crl", &ca.list(&[], 60, YEAR as i64));
    }
    let rig = Rig::new(&ca, checked_with(&lists.fetcher())).await;
    let https = lists.url("/ca.crl").replace("http:", "https:");
    for client in [
        unknown.issue(10, &[lists.url("/ca.crl")]),
        ca.issue(10, &[elsewhere.url("/ca.crl")]),
        ca.issue(10, &[https, "ldap://127.0.0.1/cn=ca".to_string()]),
        ca.issue(10, &[]),
    ] {
        assert!(!rig.takes(&client).await);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!rig.takes(&client).await);
    }
    assert_eq!((lists.asked("/ca.crl"), elsewhere.asked("/ca.crl")), (0, 0));

    // The usable one of several.
    let urls = [elsewhere.url("/ca.crl"), lists.url("/ca.crl")];
    rig.becomes(&ca.issue(10, &urls), true).await;
    assert_eq!(elsewhere.asked("/ca.crl"), 0);
    rig.server.stop().await.unwrap();
}

/// Each certificate up to the configured CA is checked, with the list of its own issuer.
#[tokio::test(flavor = "multi_thread")]
async fn a_ca_below_the_configured_one_is_checked_too_3456() {
    let (lists, root) = (Lists::start().await, Ca::new("root"));
    let year = YEAR as i64;
    lists.put("/root.crl", &root.list(&[31], 60, year));
    for (serial, taken) in [(30, true), (31, false)] {
        let path = format!("/{serial}.crl");
        let sub = root.below("sub", serial, &[lists.url("/root.crl")]);
        lists.put(&path, &sub.list(&[], 60, year));
        let (cert, key) = sub.issue(10, &[lists.url(&path)]);
        let client = (cert + &sub.cert.pem(), key);
        let fetcher = lists.fetcher();
        let rig = Rig::new(&root, checked_with(&fetcher)).await;
        // The client itself tries again when it is refused, and can find the lists then.
        rig.takes(&client).await;
        changed(&fetcher, 2).await;
        assert_eq!(rig.takes(&client).await, taken, "{serial}");
        rig.server.stop().await.unwrap();
    }
}

/// A list that has ended does not hide an older one that has not.
#[tokio::test(flavor = "multi_thread")]
async fn a_list_that_has_ended_comes_last_3456() {
    let ca = Ca::new("ca");
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.crl"), ca.list(&[], 60, -5)).unwrap();
    std::fs::write(dir.path().join("b.crl"), ca.list(&[], 90, YEAR as i64)).unwrap();
    let mut revocation = checked_with(&CrlFetcher::new(&["127.0.0.1:1"]).unwrap());
    revocation.path = Some(dir.path().to_str().unwrap().to_string());
    let rig = Rig::new(&ca, revocation).await;
    assert!(rig.takes(&ca.issue(10, &[])).await);
    rig.server.stop().await.unwrap();
}

/// A list of the operator does until the first fetch; then the later one counts.
#[tokio::test(flavor = "multi_thread")]
async fn of_a_given_and_a_fetched_list_the_later_counts_3456() {
    let (lists, ca) = (Lists::start().await, Ca::new("ca"));
    let client = ca.issue(10, &[lists.url("/ca.crl")]);
    let year = YEAR as i64;
    // (the given list names the client, made .. seconds ago), the same of the fetched one
    for (given, fetched) in [((false, 90), (true, 60)), ((true, 60), (false, 90))] {
        let list = |(names, age): (bool, u64)| {
            let named: &[u64] = if names { &[10] } else { &[] };
            ca.list(named, age, year)
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ca.crl");
        std::fs::write(&path, list(given)).unwrap();
        lists.put("/ca.crl", &list(fetched));
        let fetcher = lists.fetcher();
        let mut revocation = checked_with(&fetcher);
        revocation.path = Some(path.to_str().unwrap().to_string());
        let rig = Rig::new(&ca, revocation).await;
        assert_eq!(rig.takes(&client).await, !given.0);
        changed(&fetcher, 1).await;
        assert!(!rig.takes(&client).await);
        rig.server.stop().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_lenient_policy_takes_a_client_until_a_list_names_it_3456() {
    let (lists, ca) = (Lists::start().await, Ca::new("ca"));
    let client = ca.issue(10, &[lists.url("/ca.crl")]);
    let mut revocation = checked_with(&lists.fetcher());
    revocation.lenient = true;
    let rig = Rig::new(&ca, revocation).await;
    assert!(rig.takes(&client).await);
    lists.put("/ca.crl", &ca.list(&[10], 60, YEAR as i64));
    rig.becomes(&client, false).await;
    rig.server.stop().await.unwrap();

    // Also a list that has ended names it, and one of another CA says nothing about it.
    let another = ca.issue(11, &[lists.url("/none")]);
    let client = ca.issue(10, &[lists.url("/none")]);
    for (list, taken) in [
        (ca.list(&[10], 60, -5), false),
        (Ca::new("other").list(&[10], 60, YEAR as i64), true),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ca.crl");
        std::fs::write(&path, list).unwrap();
        let mut revocation = checked_with(&lists.fetcher());
        (revocation.lenient, revocation.path) = (true, Some(path.to_str().unwrap().to_string()));
        let rig = Rig::new(&ca, revocation).await;
        assert_eq!(rig.takes(&client).await, taken);
        assert!(rig.takes(&another).await);
        rig.server.stop().await.unwrap();
    }
}
