//! #3876: easdfd reads the certificate of DNS over TLS before it opens a port.
#![cfg(feature = "dns-udp")]

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The SBI port is taken, so an easdfd that opens it first stops for the port.
#[test]
fn an_unusable_dns_certificate_stops_the_start_before_the_sbi_port_3876() {
    let taken = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
    let port = taken.local_addr().expect("its address").port();
    let name = format!("easdfd-3876-{}", std::process::id());
    let dir = std::env::temp_dir().join(name);
    std::fs::create_dir_all(&dir).expect("a directory");
    let (config, errors) = (dir.join("easdf.yaml"), dir.join("stderr"));
    let yaml = "easdf:\n  dns:\n    tls:\n      cert: /nonexistent/dns.crt\n      key: /nonexistent/dns.key\n";
    std::fs::write(&config, yaml).expect("the configuration");

    let mut easdfd = Command::new(env!("CARGO_BIN_EXE_nextgcore-easdfd"))
        .args(["--enabled", "--sbi-addr", "127.0.0.1", "-c"])
        .arg(&config)
        .args(["--sbi-port", &port.to_string()])
        .args(["--dns-udp-addr", "127.0.0.1", "--dns-udp-port", "0"])
        .env("NEXTGCORE_SBI_PROFILE", "dev")
        .env("EASDF_METRICS_PORT", "0")
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(&errors).expect("a file"))
        .spawn()
        .expect("it runs");
    let end = Instant::now() + Duration::from_secs(20);
    let status = loop {
        match easdfd.try_wait().expect("its state") {
            None if Instant::now() < end => std::thread::sleep(Duration::from_millis(20)),
            status => break status,
        }
    };
    let _ = easdfd.kill();
    let _ = easdfd.wait();
    let errors = std::fs::read_to_string(&errors).expect("what it wrote");
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(status.map(|s| s.success()), Some(false), "{errors}");
    assert!(errors.contains("easdf.dns.tls: "), "{errors}");
    assert!(errors.contains("/nonexistent/dns.crt"), "{errors}");
}
