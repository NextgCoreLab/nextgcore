//! The API root that smsfd puts in `Location` and in its callback URIs has the scheme that its
//! listener serves.

use nextgcore_sbi::test_support::assert_callback_base_follows_listener;

#[test]
fn the_api_root_has_the_scheme_of_the_listener() {
    assert_callback_base_follows_listener(
        env!("CARGO_BIN_EXE_nextgcore-smsfd"),
        |port| {
            let args = ["-c", "/nonexistent/smsf.yaml", "--sbi-addr", "127.0.0.1"];
            let port = ["--sbi-port".to_string(), port.to_string()];
            let centre = ["--service-centre", "+491700000000"].map(String::from);
            let args = args.map(String::from).into_iter();
            args.chain(port).chain(centre).collect()
        },
        Some(|cert: &str, key: &str| {
            ["--tls", "--tls-cert", cert, "--tls-key", key]
                .map(String::from)
                .to_vec()
        }),
    );
}
