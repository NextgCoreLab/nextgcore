//! #2331: smfd refuses to start when the nfInstanceId pinned for it is not a UUID
//! version 4 (TS 29.571 §5.3.2), and names the variable that pinned it. An AMF
//! trusts a 404 CONTEXT_NOT_FOUND on the producer ID smfd names (#2312), and that
//! `nfinst` must be a UUID (TS 29.500 §5.2.3.2.8).
//!
//! Each run is given a config that does not parse, so smfd always exits: the
//! instance ID is checked before the config is loaded, so a refused ID is reported
//! first, and a valid one lets the start reach the config (the control).

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// smfd's exit success and stderr, run with `pins` set and both instance-ID
/// variables otherwise unset.
fn smfd_with(case: &str, pins: &[(&str, &str)]) -> (bool, String) {
    let dir = std::env::temp_dir().join(format!("smfd-2331-{case}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let config = dir.join("smf.yaml");
    std::fs::write(&config, "smf:\n  sbi: [\n").unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_nextgcore-smfd"));
    cmd.arg("-c")
        .arg(&config)
        .env("NEXTGCORE_SBI_PROFILE", "dev")
        .env("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
        .env("RUST_LOG", "info")
        .env_remove("NEXTGCORE_NF_INSTANCE_ID")
        .env_remove("NEXTGCORE_SMF_INSTANCE_ID")
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    for (k, v) in pins {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("spawn smfd");
    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let out = child.wait_with_output().expect("smfd's stderr");
    let _ = std::fs::remove_dir_all(&dir);
    let status = status.unwrap_or_else(|| panic!("{case}: smfd did not exit"));
    (
        status.success(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn smfd_refuses_an_instance_id_that_is_not_a_uuid_2331() {
    let (ok, err) = smfd_with("name", &[("NEXTGCORE_SMF_INSTANCE_ID", "smf-1")]);
    assert!(!ok, "exits with a failure status");
    assert!(
        err.contains(
            "nfInstanceId \"smf-1\", pinned by NEXTGCORE_SMF_INSTANCE_ID, is not a UUID version 4"
        ),
        "names the value and the variable:\n{err}"
    );
    assert!(
        !err.contains("does not parse"),
        "refused before the config is read:\n{err}"
    );

    // NEXTGCORE_NF_INSTANCE_ID wins over the per-type variable (nf_instance_id.rs).
    let (ok, err) = smfd_with(
        "any",
        &[
            (
                "NEXTGCORE_NF_INSTANCE_ID",
                "6b1d7e3c-0000-1000-8000-0000000005f0",
            ),
            (
                "NEXTGCORE_SMF_INSTANCE_ID",
                "6b1d7e3c-0000-4000-8000-0000000005f0",
            ),
        ],
    );
    assert!(!ok, "exits with a failure status");
    assert!(
        err.contains(
            "nfInstanceId \"6b1d7e3c-0000-1000-8000-0000000005f0\", pinned by \
             NEXTGCORE_NF_INSTANCE_ID, is not a UUID version 4"
        ),
        "a version 1 UUID, named with its variable:\n{err}"
    );
}

/// The control: a UUID version 4 passes the check, and the start goes on to the
/// config, which stops it here.
#[test]
fn smfd_starts_with_a_uuid_version_4_instance_id_2331() {
    let (ok, err) = smfd_with(
        "uuid",
        &[(
            "NEXTGCORE_SMF_INSTANCE_ID",
            "6b1d7e3c-0000-4000-8000-0000000005f0",
        )],
    );
    assert!(!ok, "the config that does not parse still stops it");
    assert!(!err.contains("is not a UUID"), "{err}");
    assert!(
        err.contains("does not parse"),
        "the start reached the config:\n{err}"
    );
    assert!(
        err.contains("SMF nfInstanceId 6b1d7e3c-0000-4000-8000-0000000005f0"),
        "the pinned ID is the SMF's:\n{err}"
    );
}
