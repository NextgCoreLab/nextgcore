//! #3992: the NRF does not start with a PLMN of `nrf.serving` that it cannot read.

use std::process::Command;

#[test]
fn an_unquoted_plmn_of_the_nrf_stops_the_start_3992() {
    let dir = std::env::temp_dir().join(format!("nrfd-3992-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("directory");
    let config = dir.join("nrf.yaml");
    // As the configuration files of 0.1.0 have it.
    let text = "nrf:\n  serving:\n    - plmn_id:\n        mcc: 999\n        mnc: 70\n";
    std::fs::write(&config, text).expect("configuration");
    let out = Command::new(env!("CARGO_BIN_EXE_nextgcore-nrfd"))
        .arg("-c")
        .arg(&config)
        .env("NEXTGCORE_SBI_PROFILE", "production")
        .env_remove("RUST_LOG")
        .env_remove("NEXTGCORE_NRF_SERVER_TLS")
        .output()
        .expect("nrfd runs");
    let _ = std::fs::remove_dir_all(&dir);
    let log = String::from_utf8_lossy(&out.stdout) + String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{log}");
    assert!(log.contains("Loading configuration from"), "{log}");
    assert!(
        log.contains("nrf.serving[0].plmn_id.mcc=999 reached the configuration as a number"),
        "{log}"
    );
}
