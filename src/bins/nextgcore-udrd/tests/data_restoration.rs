//! #2979: after a start that lost data, udrd tells the consumers that ask for it in their
//! NRF profile; after a normal restart it tells nobody.

use std::path::Path;
use std::time::Duration;

use nextgcore_sbi::security::{set_sbi_profile_override, SbiProfile};
use nextgcore_sbi::test_support::restoration_peers::{RestorationPeers, Subscribes, Told};
use nextgcore_sbi::test_support::{poll_until, NfSpawn};

/// What the consumers are told when udrd starts on `state`.
async fn told_after_a_start(state: Option<&Path>) -> Vec<Told> {
    let peers = RestorationPeers::start(&[
        ("UDM", "udm-1", Subscribes::InTheProfile),
        ("UDM", "udm-2", Subscribes::Not),
        ("NEF", "nef-1", Subscribes::InTheProfile),
    ])
    .await;
    let nrf = peers.uri.clone();
    let udrd = NfSpawn::new(env!("CARGO_BIN_EXE_nextgcore-udrd"), "udrd-2979")
        .ready_when_logged("SBI HTTP/2 server listening on")
        .within(Duration::from_secs(60))
        .spawn_async(|cmd, port, dir| {
            let config = dir.join("udr.yaml");
            let yaml = format!(
                "udr:\n  served_subscribers:\n    supi_ranges:\n      - start: '001010000000000'\n        \
                 end: '001010000000999'\n  sbi:\n    server:\n      - address: 127.0.0.1\n        \
                 port: {port}\n    client:\n      nrf:\n        - uri: {nrf}\n"
            );
            std::fs::write(&config, yaml).unwrap();
            cmd.arg("-c")
                .arg(&config)
                .env("NEXTGCORE_SBI_PROFILE", "dev")
                .env("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
                .env("UDR_METRICS_PORT", "0")
                .env_remove("NEXTGCORE_SBI_ADVERTISE")
                .env_remove("NEXTGCORE_UDR_STATE_FILE")
                .env_remove("DB_URI")
                .env_remove("RUST_LOG");
            if let Some(path) = state {
                cmd.env("NEXTGCORE_UDR_STATE_FILE", path);
            }
        })
        .await;
    let (budget, tick) = (Duration::from_secs(30), Duration::from_millis(20));
    let registered = poll_until(budget, tick, || async {
        (!peers.registered().is_empty()).then_some(())
    });
    registered.await.expect("udrd registers");
    let two = || async { (peers.told().len() >= 2).then_some(()) };
    let _ = poll_until(Duration::from_secs(3), tick, two).await;
    drop(udrd);
    peers.told()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_start_that_lost_data_is_told_to_the_consumers_2979() {
    set_sbi_profile_override(SbiProfile::Dev);
    let dir = std::env::temp_dir().join(format!("udrd-2979-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let state = dir.join("udr-state.json");
    let who = |told: &[Told]| {
        let mut who: Vec<String> = told.iter().map(|t| t.consumer.clone()).collect();
        who.sort();
        who
    };

    std::fs::write(&state, "{\"amf_3gpp\": {").unwrap();
    let told = told_after_a_start(Some(&state)).await;
    assert_eq!(who(&told), ["nef-1", "udm-1"], "each once");
    for one in &told {
        assert_eq!(one.body["supiRanges"][0]["start"], "001010000000000");
        // #4009: nothing of the store is left, however old it was.
        assert!(one.body["lastReplicationTime"].is_null(), "{one:?}");
        assert!(one.body["recoveryTime"].is_string(), "{one:?}");
    }

    std::fs::remove_file(&state).unwrap();
    let told = told_after_a_start(Some(&state)).await;
    assert_eq!(who(&told), ["nef-1", "udm-1"], "the file is gone");
    let told = told_after_a_start(Some(&state)).await;
    assert_eq!(who(&told), [""; 0], "a normal restart");
    let told = told_after_a_start(None).await;
    assert_eq!(who(&told), ["nef-1", "udm-1"], "no state file");
    let _ = std::fs::remove_dir_all(&dir);
}
