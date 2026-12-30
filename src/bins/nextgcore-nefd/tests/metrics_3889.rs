//! #3889: `/metrics` of nefd, in the build that runs without a demo too.

use nextgcore_metrics::nf::scrape_for_test;
use nextgcore_sbi::test_support::NfSpawn;

#[tokio::test]
async fn the_counters_of_the_nef_can_be_read_3889() {
    let nef = NfSpawn::new(env!("CARGO_BIN_EXE_nextgcore-nefd"), "nefd-3889")
        .ready_when_accepting([127, 0, 0, 1].into())
        .spawn_async(|cmd, port, dir| {
            let config = dir.join("nef.yaml");
            std::fs::write(&config, "nef: {}\n").unwrap();
            cmd.env("NEXTGCORE_SBI_PROFILE", "dev")
                .env("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
                .env("RUST_LOG", "info")
                .env("NEF_METRICS_PORT", "0")
                .env_remove("NEXTGCORE_METRICS_BIND")
                .env_remove("NEXTGCORE_SBI_ADVERTISE")
                .arg("-c")
                .arg(&config)
                .args(["--sbi-addr", "127.0.0.1", "--sbi-port", &port.to_string()])
                .args(["--nrf-uri", "http://127.0.0.1:1"]);
        })
        .await;
    let log = nef.log();
    let (_, line) = log
        .split_once("NEF metrics endpoint on http://")
        .unwrap_or_else(|| panic!("no metrics endpoint in\n{log}"));
    let (addr, _) = line.split_once("/metrics").unwrap();
    // Loopback without NEXTGCORE_METRICS_BIND.
    assert!(addr.starts_with("127.0.0.1:"), "{addr}");

    let metrics = scrape_for_test(addr.parse().unwrap()).await;
    for family in [
        "nextgcore_build_info",
        "nextgcore_nrf_registered",
        "nef_producer_reports_dropped_total",
        "nef_af_notifications_given_up_total",
        "nef_southbound_unsubscribes_pending",
        "nef_southbound_unsubscribes_parked_total",
        "nef_southbound_unsubscribes_reconciled_total",
        "nef_udm_restoration_waiting_subscriptions",
        "nef_udm_restoration_subscriptions_total",
        "nef_udr_restoration_waiting_mappings",
        "nef_udr_restoration_mappings_total",
    ] {
        let line = format!("# TYPE {family} ");
        assert!(metrics.contains(&line), "no {family} in\n{metrics}");
    }
    // Of the demo D445A, which is not active.
    for family in ["nef_ueid_requests_total", "nextg_demo_enabled"] {
        assert!(!metrics.contains(family), "{family} in\n{metrics}");
    }
}
