//! The real senfd binary, started for a test: ready, or failing start-up.

use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use nextgcore_sbi::test_support::{NfProcess, NfSpawn};

pub const BIN: &str = env!("CARGO_BIN_EXE_nextgcore-senfd");
pub const READY: &str = "NextGCore SENF ready";

/// senfd started with `yaml` as its config, ready once it logs `READY`. No NRF
/// answers (port 1 refuses), the metrics port is the kernel's pick, and the
/// SBI profile is `dev`.
pub fn start(name: &str, yaml: &str) -> NfProcess {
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

/// senfd started with `yaml`, expected to fail start-up: its stderr. A
/// regression that accepts the config would leave senfd running, so it is
/// killed after 30 s and the test fails rather than hangs.
pub fn start_fails(name: &str, yaml: &str) -> String {
    start_fails_under("dev", name, yaml)
}

/// [`start_fails`] under the SBI profile `profile`.
pub fn start_fails_under(profile: &str, name: &str, yaml: &str) -> String {
    let dir = std::env::temp_dir().join(format!("{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let config = dir.join("senf.yaml");
    std::fs::write(&config, yaml).unwrap();
    let mut child = Command::new(BIN)
        .arg("-c")
        .arg(&config)
        .args(["--sbi-addr", "127.0.0.1", "--sbi-port", "0"])
        .args(["--nrf-uri", "http://127.0.0.1:1"])
        .env("NEXTGCORE_SBI_PROFILE", profile)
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
    assert!(!stderr.contains(READY), "{stderr}");
    stderr
}
