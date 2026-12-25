//! #3097: the callback URIs of lmfd have the scheme its listener serves.

use nextgcore_sbi::test_support::assert_callback_base_follows_listener;

#[test]
fn the_callback_base_has_the_scheme_of_the_listener() {
    assert_callback_base_follows_listener(
        env!("CARGO_BIN_EXE_nextgcore-lmfd"),
        |port| {
            let port = port.to_string();
            [
                "-c",
                "/nonexistent.yaml",
                "--sbi-addr",
                "127.0.0.1",
                "--sbi-port",
                &port,
                "--nrf-uri",
                "http://127.0.0.1:1",
            ]
            .map(String::from)
            .to_vec()
        },
        Some(|cert: &str, key: &str| {
            ["--tls", "--tls-cert", cert, "--tls-key", key]
                .map(String::from)
                .to_vec()
        }),
    );
}
