//! #1462: a real udrd whose subscriber store goes away answers each Nudr read
//! within the consumer's budget, with the shipped URI shape (no timeout options).
//!
//! Before #1462 every read against a store that had gone down waited the MongoDB
//! driver's 30 s server-selection default. One registration makes several UDR
//! reads (authentication subscription, am-data, SMF selection, ...), and the UE
//! gives the whole registration T3510 = 15 s (TS 24.501 Table 10.2.1), so a single
//! 30 s read already loses the UE; pcfd's consumer, the SMF, gives up after 3 s.
//!
//! The test runs a throwaway `mongo:6.0` container published on loopback only.
//! Without docker it is skipped with a note, except where
//! `NEXTGCORE_DOCKER_REQUIRED` is set (CI's Test job), where a missing docker fails
//! it instead. Containers are labelled with the test process id, and one whose
//! process is gone is removed by the next run.
//!
//! REVERT-VERIFIED: with `bound_store_timeouts` not called from
//! `nextgcore_mongoc_init`, `a_store_that_goes_down_answers_a_read_in_time` waits
//! about 30 s for its read, and the test client gives up on it with no answer.

use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nextgcore_dbi::mongodb::bson::doc;
use nextgcore_sbi::client::{SbiClient, SbiClientConfig};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use nextgcore_sbi::test_support::left_containers::remove_left_containers;
use nextgcore_sbi::test_support::{bound_listener, down_port, NfSpawn};

const DOCKER_REQUIRED_ENV: &str = "NEXTGCORE_DOCKER_REQUIRED";
const PID_LABEL: &str = "nextgcore-test-udrd-1462-pid";

/// A K no default could produce, so a 200 carrying it came from the store.
const K: &str = "14621462146214621462146214621462";

fn docker(args: &[&str]) -> std::process::Output {
    Command::new("docker").args(args).output().expect("docker")
}

/// A `mongo:6.0` container on a loopback-only ephemeral port, removed on drop.
struct Mongo {
    id: String,
    port: u16,
}

impl Drop for Mongo {
    fn drop(&mut self) {
        let _ = docker(&["rm", "-f", "-v", &self.id]);
    }
}

impl Mongo {
    /// `None` when docker is unavailable and not required.
    fn start() -> Option<Mongo> {
        Self::docker_available().then(|| Self::start_on("127.0.0.1::27017"))
    }

    fn docker_available() -> bool {
        let docker_ok = Command::new("docker")
            .arg("info")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !docker_ok {
            assert!(
                std::env::var_os(DOCKER_REQUIRED_ENV).is_none(),
                "{DOCKER_REQUIRED_ENV} is set but docker is not available"
            );
            eprintln!("skipped: docker is not available (set {DOCKER_REQUIRED_ENV} to require it)");
        }
        docker_ok
    }

    /// `publish`: docker's `-p`.
    fn start_on(publish: &str) -> Mongo {
        remove_left_containers(PID_LABEL);
        let label = format!("{PID_LABEL}={}", std::process::id());
        let out = docker(&[
            "run",
            "-d",
            "--rm",
            "--label",
            &label,
            "-p",
            publish,
            "mongo:6.0",
        ]);
        assert!(
            out.status.success(),
            "docker run mongo:6.0: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let id = String::from_utf8(out.stdout).unwrap().trim().to_string();
        let mut mongo = Mongo { id, port: 0 };
        let out = docker(&["port", &mongo.id, "27017/tcp"]);
        let mapping = String::from_utf8(out.stdout).unwrap();
        mongo.port = mapping
            .lines()
            .find_map(|l| l.trim().strip_prefix("127.0.0.1:"))
            .and_then(|p| p.parse().ok())
            .unwrap_or_else(|| panic!("a loopback port mapping: {mapping:?}"));
        mongo
    }

    /// The URI with no timeout options, as every shipped config writes it.
    fn uri(&self) -> String {
        format!("mongodb://127.0.0.1:{}/nextgcore", self.port)
    }

    fn provision(&self, document: nextgcore_dbi::mongodb::bson::Document) {
        let client = nextgcore_dbi::mongodb::sync::Client::with_uri_str(format!(
            "{}?serverSelectionTimeoutMS=1000",
            self.uri()
        ))
        .expect("mongo client");
        let db = client.database("nextgcore");
        let deadline = Instant::now() + Duration::from_secs(60);
        while db.run_command(doc! { "ping": 1 }, None).is_err() {
            assert!(Instant::now() < deadline, "mongo:6.0 never answered a ping");
            std::thread::sleep(Duration::from_millis(250));
        }
        db.collection("subscribers")
            .insert_one(document, None)
            .expect("provision the subscriber");
    }

    fn kill(&self) {
        let out = docker(&["kill", &self.id]);
        assert!(out.status.success(), "docker kill the store");
    }

    /// Freeze it (`pause`) or let it go on (`unpause`): it keeps its connections.
    fn freeze(&self, how: &str) {
        let out = docker(&[how, &self.id]);
        assert!(out.status.success(), "docker {how} the store");
    }
}

/// GET the authentication subscription; answers (status, encPermanentKey).
async fn get_auth(sbi: &SbiClient, supi: &str) -> (u16, String) {
    let resp = sbi
        .get(&format!(
            "/nudr-dr/v1/subscription-data/{supi}/authentication-data/authentication-subscription"
        ))
        .await
        .unwrap_or_else(|e| {
            panic!("no Nudr answer (the client gives up after its own 30 s): {e:?}")
        });
    let body: serde_json::Value =
        serde_json::from_str(resp.http.content.as_deref().unwrap_or("{}")).unwrap_or_default();
    (
        resp.status,
        body["encPermanentKey"].as_str().unwrap_or("").to_string(),
    )
}

/// GET the authentication subscription; answers (status, ProblemDetails cause).
async fn get_auth_cause(sbi: &SbiClient, supi: &str) -> (u16, String) {
    let resp = sbi
        .get(&format!(
            "/nudr-dr/v1/subscription-data/{supi}/authentication-data/authentication-subscription"
        ))
        .await
        .unwrap_or_else(|e| {
            panic!("no Nudr answer (the client gives up after its own 30 s): {e:?}")
        });
    let body: serde_json::Value =
        serde_json::from_str(resp.http.content.as_deref().unwrap_or("{}")).unwrap_or_default();
    (
        resp.status,
        body["cause"].as_str().unwrap_or("").to_string(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_store_that_goes_down_answers_a_read_in_time() {
    let Some(mongo) = Mongo::start() else {
        return;
    };
    let imsi = "001010000001462";
    mongo.provision(doc! {
        "imsi": imsi,
        "security": { "k": K, "opc": "e8ed289deba952e4283b54e88e6183ca", "amf": "8000", "sqn": 64_i64 },
    });

    // #1521: through the shared `NfSpawn`, which waits for the SBI listener and
    // respawns on a fresh port if udrd loses its probed one to another process
    // (the #1497 race; udrd's SBI bind is fatal).
    let db_uri = mongo.uri();
    let udrd = NfSpawn::new(env!("CARGO_BIN_EXE_nextgcore-udrd"), "udrd-1462")
        .ready_when_logged("SBI HTTP/2 server listening on")
        .within(Duration::from_secs(60))
        .spawn_async(|cmd, port, dir| {
            let config = dir.join("udr.yaml");
            std::fs::write(
                &config,
                format!(
                    "db_uri: {db_uri}\nudr:\n  sbi:\n    server:\n      - address: 127.0.0.1\n        port: {port}\n"
                ),
            )
            .unwrap();
            cmd.arg("-c")
                .arg(&config)
                .env("NEXTGCORE_SBI_PROFILE", "dev")
                .env("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
                .env_remove("NEXTGCORE_SBI_ADVERTISE")
                .env_remove("DB_URI")
                // #1575 review: not the fixed 9090 default, which anything on the
                // host may hold; /metrics is not under test here.
                .env("UDR_METRICS_PORT", "0");
        })
        .await;
    let port = udrd.port();
    let sbi = SbiClient::new(SbiClientConfig::new("127.0.0.1", port)).without_overload_shedding();
    let supi = format!("imsi-{imsi}");

    let (status, k) = get_auth(&sbi, &supi).await;
    assert_eq!(
        (status, k.as_str()),
        (200, K),
        "the store is live and was read"
    );
    // #1534: a subscriber the live store does not hold is the one 404, with the
    // TS 29.504 cause for it.
    let (status, cause) = get_auth_cause(&sbi, "imsi-001010000091462").await;
    assert_eq!((status, cause.as_str()), (404, "USER_NOT_FOUND"));

    // #2930: frozen, it keeps the connections and does not answer.
    mongo.freeze("pause");
    let started = Instant::now();
    let (status, cause) = get_auth_cause(&sbi, &supi).await;
    let took = started.elapsed();
    mongo.freeze("unpause");
    assert_eq!((status, cause.as_str()), (500, "SYSTEM_FAILURE"));
    assert!(took < Duration::from_secs(3), "answered in {took:?}");
    assert_eq!(get_auth(&sbi, &supi).await, (200, K.to_string()), "again");

    mongo.kill();
    let started = Instant::now();
    let (status, cause) = get_auth_cause(&sbi, &supi).await;
    let took = started.elapsed();
    // #1534: an outage, not an unknown user (TS 29.500 Table 5.2.7.2-1).
    assert_eq!(
        (status, cause.as_str()),
        (500, "SYSTEM_FAILURE"),
        "the store really was down, and that is a system failure"
    );
    assert!(
        took < Duration::from_secs(3),
        "answered in {took:?}: past the 3 s an SBI consumer here waits"
    );
}

/// #2930: the store takes every connection and stops answering. Each of 200 reads at the
/// same time and a write get an error in time, a request that needs no store is served
/// meanwhile, and udrd works again as soon as the store does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_store_that_hangs_answers_in_time_and_blocks_nothing_else_2930() {
    let store = nextgcore_dbi::fake_mongo::FakeMongo::start(|command| {
        let subscriber = doc! {
            "imsi": "001010000002930",
            "security": { "k": K, "opc": K, "amf": "8000", "sqn": 64_i64 },
        };
        command.contains_key("find").then(|| {
            doc! { "ok": 1, "cursor": {
            "id": 0_i64, "ns": "nextgcore.subscribers", "firstBatch": [subscriber] } }
        })
    });
    let db_uri = store.uri("");
    let udrd = NfSpawn::new(env!("CARGO_BIN_EXE_nextgcore-udrd"), "udrd-2930")
        .ready_when_logged("SBI HTTP/2 server listening on")
        .within(Duration::from_secs(60))
        .spawn_async(|cmd, port, dir| {
            let config = dir.join("udr.yaml");
            std::fs::write(
                &config,
                format!(
                    "db_uri: {db_uri}\nudr:\n  sbi:\n    server:\n      - address: 127.0.0.1\n        port: {port}\n"
                ),
            )
            .unwrap();
            cmd.arg("-c")
                .arg(&config)
                .env("NEXTGCORE_SBI_PROFILE", "dev")
                .env("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
                .env_remove("NEXTGCORE_SBI_ADVERTISE")
                .env_remove("DB_URI")
                .env("UDR_METRICS_PORT", "0");
        })
        .await;
    let config = SbiClientConfig::new("127.0.0.1", udrd.port());
    let sbi = Arc::new(SbiClient::new(config).without_overload_shedding());
    let supi = "imsi-001010000002930";
    assert_eq!(get_auth(&sbi, supi).await, (200, K.to_string()));

    store.be_silent(true);
    let started = Instant::now();
    let reads: Vec<_> = (0..200)
        .map(|_| {
            let sbi = Arc::clone(&sbi);
            tokio::spawn(async move { get_auth_cause(&sbi, supi).await })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let other = sbi.get("/nudr-dr/v2/application-data/pfds").await.unwrap();
    assert_eq!(other.status, 200);
    assert!(started.elapsed() < Duration::from_secs(1), "not held up");
    for read in reads {
        let (status, cause) = read.await.unwrap();
        assert_eq!((status, cause.as_str()), (500, "SYSTEM_FAILURE"));
    }
    let took = started.elapsed();
    assert!(took < Duration::from_secs(6), "answered in {took:?}");

    let patch = serde_json::json!([
        { "op": "replace", "path": "/sequenceNumber/sqn", "value": "000000000060" }
    ]);
    let path = format!(
        "/nudr-dr/v2/subscription-data/{supi}/authentication-data/authentication-subscription"
    );
    let write = sbi.patch_json(&path, &patch).await.unwrap();
    assert_eq!(write.status, 500);
    let detail = write.http.content.unwrap_or_default();
    assert!(detail.contains("may have been stored"), "{detail}");

    store.be_silent(false);
    assert_eq!(get_auth(&sbi, supi).await, (200, K.to_string()));
}

/// #3971: the am-data does not depend on what the UDR keeps about the slices. When that cannot
/// be read, as with a database user that may not, the am-data goes without a mark; the
/// acknowledgement is not taken for stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_am_data_goes_without_the_kept_slices_3971() {
    let store = nextgcore_dbi::fake_mongo::FakeMongo::start(|command| {
        if command.get_str("find") == Ok("given_slices") {
            return Some(doc! { "ok": 0, "code": 13, "errmsg": "not authorized" });
        }
        let slice = doc! { "sst": 1, "default_indicator": true };
        let subscriber = doc! { "imsi": "001010000003971", "slice": [slice] };
        command.contains_key("find").then(|| {
            doc! { "ok": 1, "cursor": {
            "id": 0_i64, "ns": "nextgcore.subscribers", "firstBatch": [subscriber] } }
        })
    });
    let db_uri = store.uri("");
    let udrd = NfSpawn::new(env!("CARGO_BIN_EXE_nextgcore-udrd"), "udrd-3971")
        .ready_when_logged("SBI HTTP/2 server listening on")
        .within(Duration::from_secs(60))
        .spawn_async(|cmd, port, dir| {
            let config = dir.join("udr.yaml");
            std::fs::write(
                &config,
                format!(
                    "db_uri: {db_uri}\nudr:\n  sbi:\n    server:\n      - address: 127.0.0.1\n        port: {port}\n"
                ),
            )
            .unwrap();
            cmd.arg("-c")
                .arg(&config)
                .env("NEXTGCORE_SBI_PROFILE", "dev")
                .env("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
                .env_remove("NEXTGCORE_SBI_ADVERTISE")
                .env_remove("DB_URI")
                .env("UDR_METRICS_PORT", "0");
        })
        .await;
    let config = SbiClientConfig::new("127.0.0.1", udrd.port());
    let sbi = SbiClient::new(config).without_overload_shedding();
    let of_ue = "/nudr-dr/v2/subscription-data/imsi-001010000003971";
    let am_data = format!("{of_ue}/00101/provisioned-data/am-data");
    let answer = sbi.get(&am_data).await.unwrap();
    assert_eq!(answer.status, 200);
    let body = answer.http.content.unwrap_or_default();
    let body: serde_json::Value = serde_json::from_str(&body).unwrap();
    let slices = serde_json::json!({ "defaultSingleNssais": [{ "sst": 1 }] });
    assert_eq!(body["nssai"], slices);
    let ack = serde_json::json!({
        "provisioningTime": "2026-12-30T10:00:00Z", "ueUpdateStatus": "ACK_RECEIVED"
    });
    let path = format!("{of_ue}/ue-update-confirmation-data/subscribed-snssais");
    assert_eq!(sbi.put_json(&path, &ack).await.unwrap().status, 500);

    store.be_silent(true);
    let started = Instant::now();
    assert_eq!(sbi.get(&am_data).await.unwrap().status, 500);
    let took = started.elapsed();
    assert!(took < Duration::from_secs(3), "answered in {took:?}");
}

/// #2964: a store that is down when udrd starts and comes up later is used without a
/// restart, and only then does udrd register with the NRF.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_store_that_comes_up_later_is_used_2964() {
    if !Mongo::docker_available() {
        return;
    }
    let registered = Arc::new(Mutex::new(Vec::new()));
    let (listener, nrf_addr) = bound_listener().into_parts();
    let nrf = SbiServer::on_listener(SbiServerConfig::new(nrf_addr), listener);
    let seen = Arc::clone(&registered);
    nrf.start(move |req: SbiRequest| {
        let line = format!("{} {}", req.header.method, req.header.uri);
        seen.lock().unwrap().push(line);
        async { SbiResponse::with_status(201) }
    })
    .await
    .expect("the NRF listens");

    let store = down_port();
    let store_port = store.port();
    let udrd = NfSpawn::new(env!("CARGO_BIN_EXE_nextgcore-udrd"), "udrd-2964")
        .ready_when_logged("SBI HTTP/2 server listening on")
        .within(Duration::from_secs(60))
        .spawn_async(|cmd, port, dir| {
            let config = dir.join("udr.yaml");
            std::fs::write(
                &config,
                format!(
                    "db_uri: mongodb://127.0.0.1:{store_port}/nextgcore\nudr:\n  sbi:\n    server:\n      - address: 127.0.0.1\n        port: {port}\n    client:\n      nrf:\n        - uri: http://{nrf_addr}\n"
                ),
            )
            .unwrap();
            cmd.arg("-c")
                .arg(&config)
                .env("NEXTGCORE_SBI_PROFILE", "dev")
                .env("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
                .env_remove("NEXTGCORE_SBI_ADVERTISE")
                .env_remove("DB_URI")
                .env("UDR_METRICS_PORT", "0");
        })
        .await;
    let sbi =
        SbiClient::new(SbiClientConfig::new("127.0.0.1", udrd.port())).without_overload_shedding();
    let imsi = "001010000002964";
    let supi = format!("imsi-{imsi}");
    assert_eq!(get_auth(&sbi, &supi).await.0, 503, "the store is not open");
    assert_eq!(*registered.lock().unwrap(), Vec::<String>::new());

    drop(store);
    let mongo = Mongo::start_on(&format!("127.0.0.1:{store_port}:27017"));
    mongo.provision(doc! {
        "imsi": imsi,
        "security": { "k": K, "opc": "e8ed289deba952e4283b54e88e6183ca", "amf": "8000", "sqn": 64_i64 },
    });
    let deadline = Instant::now() + Duration::from_secs(90);
    while !udrd.log().contains("UDR ready") {
        assert!(Instant::now() < deadline, "{}", udrd.log());
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let (status, k) = get_auth(&sbi, &supi).await;
    assert_eq!((status, k.as_str()), (200, K), "read without a restart");
    let registered = registered.lock().unwrap().clone();
    let first = registered.first().map(String::as_str).unwrap_or_default();
    assert!(
        first.starts_with("PUT ") && first.contains("/nf-instances/"),
        "{registered:?}"
    );
    nrf.stop().await.ok();
}
