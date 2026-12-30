//! #3097: the base of the callback URIs an NF gives its peers has the scheme of its
//! listener, whatever set that.

use super::{DevPki, NfSpawn};
use crate::security::{TlsPaths, SBI_PROFILE_ENV};

/// Start the NF `program` on 127.0.0.1 under the `dev` and the `production` SBI profile,
/// and under `dev` with its own TLS, and assert the line `Callback base: <uri>` it logs.
/// `args` gives the arguments for a port, `tls` those that turn on its own TLS with a
/// certificate and a key, if it has them.
///
/// # Panics
///
/// When the NF does not start or logs another base.
pub fn assert_callback_base_follows_listener(
    program: &str,
    args: impl Fn(u16) -> Vec<String>,
    tls: Option<impl Fn(&str, &str) -> Vec<String>>,
) {
    let pki = DevPki::generate(
        "3097c0de-0000-4000-8000-000000000001",
        &[("nf", "AF", "3097c0de-0000-4000-8000-000000000002")],
    );
    let (cert, key) = (pki.file("nf.crt"), pki.file("nf.key"));
    let own_tls = tls.map(|tls| ("dev", "https", tls(&cert, &key)));
    let cases = [("dev", "http", vec![]), ("production", "https", vec![])];
    for (n, (profile, scheme, extra)) in cases.into_iter().chain(own_tls).enumerate() {
        let nf = NfSpawn::new(program, &format!("callback-base-{n}"))
            .ready_when_logged("Callback base: ")
            .ready_when_accepting([127, 0, 0, 1].into())
            .spawn(|cmd, port, _| {
                cmd.args(args(port))
                    .args(&extra)
                    .env(SBI_PROFILE_ENV, profile)
                    .env(TlsPaths::CERT_ENV, &cert)
                    .env(TlsPaths::KEY_ENV, &key)
                    .env(TlsPaths::CLIENT_CERT_ENV, &cert)
                    .env(TlsPaths::CLIENT_KEY_ENV, &key)
                    .env(TlsPaths::CA_ENV, pki.file("ca.crt"))
                    .env("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
                    .env_remove("NEXTGCORE_SBI_ADVERTISE");
                super::tls_option::any_metrics_port(cmd);
            });
        let wanted = format!("Callback base: {scheme}://127.0.0.1:{}", nf.port());
        let log = nf.log();
        assert!(
            log.contains(&wanted),
            "{profile} {extra:?}: no '{wanted}' in\n{log}"
        );
    }
}
