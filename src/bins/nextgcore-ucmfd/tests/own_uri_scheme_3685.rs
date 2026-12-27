//! #3685: the API root ucmfd puts in a `Location` has the scheme its listener serves.

use nextgcore_sbi::test_support::assert_callback_base_follows_listener;

#[test]
fn the_api_root_has_the_scheme_of_the_listener_3685() {
    std::env::set_var("UCMF_METRICS_ADDR", "127.0.0.1:0");
    assert_callback_base_follows_listener(
        env!("CARGO_BIN_EXE_nextgcore-ucmfd"),
        |port| {
            let args = ["-c", "/nonexistent/ucmf.yaml", "--sbi-addr", "127.0.0.1"];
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
