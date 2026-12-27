//! #3685: the callback URI udmd gives the AMF and the UDR has the scheme its listener serves.

use nextgcore_sbi::test_support::assert_callback_base_follows_listener;

#[test]
fn the_callback_base_has_the_scheme_of_the_listener_3685() {
    std::env::set_var("UDM_METRICS_PORT", "0");
    assert_callback_base_follows_listener(
        env!("CARGO_BIN_EXE_nextgcore-udmd"),
        |port| {
            let args = ["-c", "/nonexistent/udm.yaml", "--sbi-addr", "127.0.0.1"];
            let port = ["--sbi-port".to_string(), port.to_string()];
            args.map(String::from).into_iter().chain(port).collect()
        },
        Some(|cert: &str, key: &str| {
            ["--tls", "--tls-cert", cert, "--tls-key", key]
                .map(String::from)
                .to_vec()
        }),
    );
}
