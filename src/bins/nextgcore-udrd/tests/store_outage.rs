//! A real udrd whose subscriber store is not open answers every Nudr request 503
//! (#2964), and stays out of the NRF. A 404 or an empty list would tell a UDM that the
//! user, or the UE's registration, does not exist. The store here is a held loopback
//! port nothing listens on. A store that opens and then goes away is
//! `subscriber_store_bound.rs`, which needs docker.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use nextgcore_sbi::client::{SbiClient, SbiClientConfig};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use nextgcore_sbi::test_support::{bound_listener, down_port, NfProcess, NfSpawn};

/// An NRF that counts the requests it gets, and a udrd with `store` as the first lines
/// of its config file.
async fn udrd_with(name: &str, store: String) -> (SbiServer, Arc<AtomicUsize>, NfProcess) {
    let asked = Arc::new(AtomicUsize::new(0));
    let (listener, nrf_addr) = bound_listener().into_parts();
    let nrf = SbiServer::on_listener(SbiServerConfig::new(nrf_addr), listener);
    let count = Arc::clone(&asked);
    nrf.start(move |_: SbiRequest| {
        count.fetch_add(1, Ordering::SeqCst);
        async { SbiResponse::with_status(201) }
    })
    .await
    .expect("the NRF listens");
    let udrd = NfSpawn::new(env!("CARGO_BIN_EXE_nextgcore-udrd"), name)
        .ready_when_logged("SBI HTTP/2 server listening on")
        .within(Duration::from_secs(60))
        .spawn_async(|cmd, port, dir| {
            let config = dir.join("udr.yaml");
            std::fs::write(
                &config,
                format!(
                    "{store}udr:\n  sbi:\n    server:\n      - address: 127.0.0.1\n        port: {port}\n    client:\n      nrf:\n        - uri: http://{nrf_addr}\n"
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
    (nrf, asked, udrd)
}

async fn probe(udrd: &NfProcess, path: &str) -> u16 {
    let sbi = SbiClient::new(SbiClientConfig::new("127.0.0.1", udrd.port()));
    sbi.get(path).await.expect("a probe is answered").status
}

/// #2964: a UDR that was given no database does not wait for one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_udr_without_a_database_registers_2964() {
    let (nrf, asked, udrd) = udrd_with("udrd-2964-none", String::new()).await;
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while !udrd.log().contains("UDR ready") {
        assert!(std::time::Instant::now() < deadline, "{}", udrd.log());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(asked.load(Ordering::SeqCst) > 0, "it registers");
    assert_eq!(probe(&udrd, "/ready").await, 200);
    nrf.stop().await.ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_request_before_the_store_is_open_is_a_503_2964() {
    let store = down_port();
    let db_uri = format!("db_uri: mongodb://127.0.0.1:{}/nextgcore\n", store.port());
    let (nrf, asked, udrd) = udrd_with("udrd-1534", db_uri).await;
    // Every request is to reach the UDR, also after its first 503 (#2922).
    let sbi =
        SbiClient::new(SbiClientConfig::new("127.0.0.1", udrd.port())).without_overload_shedding();
    let supi = "imsi-001010000001534";
    for path in [
        format!(
            "/nudr-dr/v1/subscription-data/{supi}/authentication-data/authentication-subscription"
        ),
        format!(
            "/nudr-dr/v2/subscription-data/{supi}/authentication-data/authentication-subscription"
        ),
        format!("/nudr-dr/v2/subscription-data/{supi}/00101/provisioned-data/am-data"),
        format!("/nudr-dr/v2/subscription-data/{supi}/provisioned-data/sm-data"),
        format!("/nudr-dr/v2/subscription-data/{supi}/identity-data"),
        format!("/nudr-dr/v2/policy-data/ues/{supi}/sm-data"),
        format!("/nudr-dr/v2/policy-data/ues/{supi}/ue-policy-set"),
        // Held in memory: the UDR would answer 404 or an empty list.
        format!("/nudr-dr/v2/subscription-data/{supi}/context-data/amf-3gpp-access"),
        format!("/nudr-dr/v2/subscription-data/{supi}/context-data/smf-registrations"),
        format!("/nudr-dr/v2/subscription-data/{supi}/context-data/sdm-subscriptions"),
        "/nudr-dr/v2/application-data/pfds".to_string(),
    ] {
        let resp = sbi
            .get(&path)
            .await
            .unwrap_or_else(|e| panic!("{path}: no answer: {e:?}"));
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap_or("{}")).unwrap_or_default();
        assert_eq!(
            (resp.status, body["cause"].as_str()),
            (503, Some("SERVICE_UNAVAILABLE")),
            "{path}: {body}"
        );
        assert_eq!(
            resp.http.get_header("Retry-After").map(String::as_str),
            Some("5"),
            "{path}"
        );
    }
    // #2964: alive but not ready, still trying, and not registered.
    assert_eq!(probe(&udrd, "/ready").await, 503);
    assert_eq!(probe(&udrd, "/health").await, 200);
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while !udrd.log().contains("Subscriber store not open (attempt 3)") {
        assert!(std::time::Instant::now() < deadline, "{}", udrd.log());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(asked.load(Ordering::SeqCst), 0, "requests to the NRF");
    assert!(!udrd.log().contains("UDR ready"), "{}", udrd.log());
    drop(store);
    nrf.stop().await.ok();
}
