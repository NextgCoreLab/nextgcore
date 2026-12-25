//! #3097: the callback URIs of smfd, and the Location of an SM context, have the scheme its
//! listener serves.

use nextgcore_sbi::test_support::assert_callback_base_follows_listener;

#[test]
fn the_callback_base_has_the_scheme_of_the_listener() {
    // Every other listener on an ephemeral loopback port.
    std::env::set_var("SMF_PFCP_ADDR", "127.0.0.1");
    std::env::set_var("SMF_PFCP_PORT", "0");
    std::env::set_var("SMF_METRICS_PORT", "0");
    std::env::remove_var("NEXTGCORE_METRICS_BIND");
    std::env::remove_var("SMF_SBI_ADVERTISE_URI");
    let dir = std::env::temp_dir().join(format!("smfd-3097-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    assert_callback_base_follows_listener(
        env!("CARGO_BIN_EXE_nextgcore-smfd"),
        |port| {
            let config = dir.join(format!("smf-{port}.yaml"));
            let text = format!(
                "smf:\n  sbi:\n    server:\n      - address: 127.0.0.1\n        port: {port}\n"
            );
            std::fs::write(&config, text).unwrap();
            vec!["-c".to_string(), config.display().to_string()]
        },
        None::<fn(&str, &str) -> Vec<String>>,
    );
    let _ = std::fs::remove_dir_all(&dir);
}
