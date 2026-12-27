//! #3689: `--tls` of easdfd under the `dev` SBI profile.

#[test]
fn the_tls_option_reaches_the_listener_or_stops_the_start_3689() {
    let own = "--enabled -c /nonexistent/nf.yaml --sbi-addr 127.0.0.1";
    // Port 53 needs a privilege. The TCP listener has the port of the UDP one.
    let dns = match cfg!(feature = "dns-udp") {
        true => " --dns-udp-addr 127.0.0.1 --dns-udp-port 0",
        false => "",
    };
    nextgcore_sbi::test_support::assert_tls_option_is_kept(
        env!("CARGO_BIN_EXE_nextgcore-easdfd"),
        |port| {
            let args = format!("{own}{dns} --sbi-port {port}");
            args.split(' ').map(String::from).collect()
        },
    );
}
