//! #2323: `nef.cell_location_afs`, the AFs allowed cell-level location reports,
//! is checked at startup: a value that is not a list of non-empty strings fails
//! startup with the key named, before the SBI listener starts, so a typo cannot
//! grant or withhold cell level unnoticed.

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Run nefd on a config of `text` to its exit (killed after 20 s): (success,
/// stderr), or `None` if it was still running.
fn run(tag: &str, text: &str) -> Option<(bool, String)> {
    let path = std::env::temp_dir().join(format!("nefd-2323-{tag}-{}.yaml", std::process::id()));
    std::fs::write(&path, text).unwrap();
    // Port 1: were the check gone, nefd would go on and fail to bind it
    // (unprivileged), so it never serves; the stderr says which check refused.
    let mut child = Command::new(env!("CARGO_BIN_EXE_nextgcore-nefd"))
        .arg("-c")
        .arg(&path)
        .args(["--sbi-addr", "127.0.0.1", "--sbi-port", "1"])
        .args(["--nrf-uri", ""])
        .env("NEXTGCORE_SBI_PROFILE", "dev")
        .env("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
        .env("NEF_METRICS_PORT", "0")
        .env_remove("NEXTGCORE_SBI_ADVERTISE")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn nefd");
    let deadline = Instant::now() + Duration::from_secs(20);
    let out = loop {
        if child.try_wait().unwrap().is_some() {
            let out = child.wait_with_output().unwrap();
            break Some((
                out.status.success(),
                String::from_utf8_lossy(&out.stderr).into_owned(),
            ));
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let _ = std::fs::remove_file(&path);
    out
}

#[test]
fn a_malformed_cell_location_afs_fails_startup_2323() {
    for (tag, text, error) in [
        (
            "scalar",
            "nef:\n  cell_location_afs: af-1\n",
            "nef.cell_location_afs must be a list of AF identities",
        ),
        (
            "empty-entry",
            "nef:\n  cell_location_afs: [af-1, '']\n",
            "nef.cell_location_afs entries must be non-empty strings",
        ),
        (
            "af-policy",
            "nef:\n  af_policy:\n    - af: af-1\n      events: [LOCATION]\n",
            "nef.af_policy[0].events must be a list of monitoring types",
        ),
        (
            "user-consent",
            "nef:\n  user_consent:\n    required: maybe\n",
            "nef.user_consent.required must be true or false",
        ),
        (
            "user-consent-no-nrf",
            "nef:\n  user_consent:\n    required: true\n",
            "nef.user_consent.required needs --nrf-uri",
        ),
    ] {
        let (ok, err) = run(tag, text).expect("nefd exits on a malformed allow-list");
        assert!(!ok, "{tag}: {err}");
        assert!(err.contains(error), "{tag}: {err}");
    }
}
