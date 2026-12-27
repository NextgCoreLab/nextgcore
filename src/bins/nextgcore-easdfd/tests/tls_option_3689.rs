//! #3689: `--tls` of easdfd under the `dev` SBI profile.

#[test]
fn the_tls_option_reaches_the_listener_or_stops_the_start_3689() {
    nextgcore_sbi::test_support::assert_tls_option_is_kept(
        env!("CARGO_BIN_EXE_nextgcore-easdfd"),
        |port| {
            let args = [
                "--enabled",
                "-c",
                "/nonexistent/nf.yaml",
                "--sbi-addr",
                "127.0.0.1",
            ];
            let port = ["--sbi-port".to_string(), port.to_string()];
            args.map(String::from).into_iter().chain(port).collect()
        },
    );
}
