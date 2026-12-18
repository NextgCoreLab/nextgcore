//! nextgsim#469 C3a: the real senfd binary under the `demo:` toggle (#458).
//!
//! senfd is a platform NF (#2438), so it starts and serves in every case; the
//! toggle decides only whether demo behaviour is on. Off three ways (no block,
//! the kill switch off, the demo's own switch off) there is no banner. On (a
//! build with the feature) the banner names the mode. An unknown mode fails
//! start-up.

use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use nextgcore_sbi::test_support::{NfProcess, NfSpawn};

const BIN: &str = env!("CARGO_BIN_EXE_nextgcore-senfd");
const BANNER: &str = "DEMO MODE ACTIVE";
const READY: &str = "NextGCore SENF ready";

/// senfd started with `yaml` as its config, ready once it logs `READY`. No NRF
/// answers (port 1 refuses), the metrics port is the kernel's pick, and the
/// SBI profile is `dev`.
fn start(name: &str, yaml: &str) -> NfProcess {
    let yaml = yaml.to_string();
    NfSpawn::new(BIN, name)
        .ready_when_logged(READY)
        .within(Duration::from_secs(40))
        .spawn(move |cmd, port, dir| {
            let config = dir.join("senf.yaml");
            std::fs::write(&config, &yaml).unwrap();
            cmd.arg("-c")
                .arg(&config)
                .args(["--sbi-addr", "127.0.0.1", "--sbi-port", &port.to_string()])
                .args(["--nrf-uri", "http://127.0.0.1:1"])
                .env("NEXTGCORE_SBI_PROFILE", "dev")
                .env("SENF_METRICS_PORT", "0");
        })
}

#[test]
fn off_three_ways_senfd_runs_with_no_banner() {
    let mut offs = vec![("none", "senf: {}\n"), ("kill", "demo: {enabled: false}\n")];
    if cfg!(feature = "demo-d442a-senf-tracking") {
        offs.push((
            "own",
            "demo: {enabled: true, d442a-senf-tracking: {enabled: false, mode: honest}}\n",
        ));
    }
    for (name, yaml) in offs {
        let nf = start(&format!("senfd-off-{name}"), yaml);
        let log = nf.log();
        assert!(log.contains(READY), "{name}: {log}");
        assert!(!log.contains(BANNER), "{name}: {log}");
        assert!(!log.contains("[demo:"), "{name}: {log}");
    }
}

#[cfg(feature = "demo-d442a-senf-tracking")]
#[test]
fn on_senfd_logs_the_banner_with_its_mode() {
    let nf = start(
        "senfd-on",
        "demo: {enabled: true, d442a-senf-tracking: {enabled: true, mode: per-sene}}\n",
    );
    let log = nf.log();
    assert!(
        log.contains("DEMO MODE ACTIVE: d442a-senf-tracking=per-sene"),
        "{log}"
    );
}

/// The block names the demo in every build: a default build does not know the
/// key, a demo build does not know the mode. Either way start-up fails before
/// any listener, naming the reason.
#[test]
fn a_bogus_demo_block_fails_start_up() {
    let dir = std::env::temp_dir().join(format!("senfd-bogus-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let config = dir.join("senf.yaml");
    std::fs::write(
        &config,
        "demo: {enabled: true, d442a-senf-tracking: {enabled: true, mode: bogus}}\n",
    )
    .unwrap();
    // A regression that ignores the block would leave senfd running: wait at
    // most 30 s, then kill it and fail, rather than hang the test run.
    let mut child = Command::new(BIN)
        .arg("-c")
        .arg(&config)
        .args(["--sbi-addr", "127.0.0.1", "--sbi-port", "0"])
        .args(["--nrf-uri", "http://127.0.0.1:1"])
        .env("NEXTGCORE_SBI_PROFILE", "dev")
        .env("SENF_METRICS_PORT", "0")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("senfd runs");
    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            break Some(status);
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let mut stderr = String::new();
    if let Some(mut err) = child.stderr.take() {
        let _ = err.read_to_string(&mut stderr);
    }
    let _ = std::fs::remove_dir_all(&dir);
    let status = status.unwrap_or_else(|| panic!("senfd kept running:\n{stderr}"));
    assert!(!status.success(), "{stderr}");
    let why = if cfg!(feature = "demo-d442a-senf-tracking") {
        "UnknownMode"
    } else {
        "UnknownKey"
    };
    assert!(stderr.contains(why), "{stderr}");
    assert!(!stderr.contains(READY), "{stderr}");
}
