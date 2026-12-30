//! `--tls` of an NF under the `dev` SBI profile: its SBI listener serves TLS with the given
//! certificate, or the NF does not start (#3689).

use std::net::TcpStream;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::{DevPki, NfSpawn};
use crate::security::SBI_PROFILE_ENV;

/// Start the NF `program` with `--tls` on 127.0.0.1 under `dev`. `args` gives its other
/// arguments for a port.
///
/// # Panics
///
/// When its listener does not serve TLS with the certificate of `--tls-cert`, or when the
/// NF listens without `--tls-cert` and `--tls-key`.
pub fn assert_tls_option_is_kept(program: &str, args: impl Fn(u16) -> Vec<String>) {
    let ids = [("nf", "AF", "3689c0de-0000-4000-8000-000000000002")];
    let pki = DevPki::generate("3689c0de-0000-4000-8000-000000000001", &ids);
    let common = |cmd: &mut Command, port: u16| {
        cmd.args(args(port))
            .arg("--tls")
            .env(SBI_PROFILE_ENV, "dev")
            .env("NEXTGCORE_NRF_SERVER_TLS_CA", pki.file("ca.crt"))
            .env("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
            .env_remove("NEXTGCORE_SBI_ADVERTISE");
        any_metrics_port(cmd);
    };

    let nf = NfSpawn::new(program, "tls-option")
        .ready_when_accepting([127, 0, 0, 1].into())
        .spawn(|cmd, port, _| {
            common(cmd, port);
            cmd.args(["--tls-cert", &pki.file("nf.crt")]);
            cmd.args(["--tls-key", &pki.file("nf.key")]);
        });
    let served = handshake(nf.port(), &pki.file("ca.crt"));
    assert!(served.is_ok(), "no TLS with the certificate: {served:?}");
    drop(nf);

    let port = super::free_port();
    let mut cmd = Command::new(program);
    common(&mut cmd, port);
    cmd.stdout(Stdio::null()).stderr(Stdio::null());
    let mut child = cmd.spawn().expect("it runs");
    let end = Instant::now() + Duration::from_secs(20);
    let outcome = loop {
        if let Some(status) = child.try_wait().expect("its state") {
            break format!("exited, success: {}", status.success());
        }
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break "it listens".to_string();
        }
        if Instant::now() > end {
            break "it runs and does not listen".to_string();
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let _ = child.kill();
    let _ = child.wait();
    let wanted = "exited, success: false";
    assert_eq!(outcome, wanted, "--tls without a certificate and a key");
}

/// `/metrics` of the NF on a free port. Under `production` it does not start when another
/// program holds 9090, the default.
pub(super) fn any_metrics_port(cmd: &mut Command) {
    cmd.env("UCMF_METRICS_ADDR", "127.0.0.1:0");
    for nf in ["AUSF", "BSF", "EASDF", "EES", "MBSMF", "NEF", "NRF", "NSSF"] {
        cmd.env(format!("{nf}_METRICS_PORT"), "0");
    }
    for nf in ["NWDAF", "PCF", "SENF", "SEPP", "TSCTSF", "UDM", "UDR"] {
        cmd.env(format!("{nf}_METRICS_PORT"), "0");
    }
}

/// A TLS handshake with 127.0.0.1:`port`, whose certificate has to be of `nf` and from `ca`.
fn handshake(port: u16, ca: &str) -> Result<(), String> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in crate::tls::load_certs(ca).map_err(|e| e.to_string())? {
        roots.add(cert).map_err(|e| e.to_string())?;
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = "nf".try_into().expect("a DNS name");
    let mut tls =
        rustls::ClientConnection::new(Arc::new(config), name).map_err(|e| e.to_string())?;
    let mut tcp = TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    let wait = Some(Duration::from_secs(10));
    tcp.set_read_timeout(wait).map_err(|e| e.to_string())?;
    while tls.is_handshaking() {
        tls.complete_io(&mut tcp).map_err(|e| e.to_string())?;
    }
    Ok(())
}
