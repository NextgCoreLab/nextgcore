//! nextgsim#472: eesd does not start on a `demo.d443b-eas-lifecycle` block it
//! cannot run. In a build with the feature an unknown mode ends start-up with
//! the known modes named; in one without it, the key itself does.

use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Run eesd on the block with `mode` until it exits: its exit code and what it
/// printed. An eesd still running after 30 s is killed and fails the test.
fn run(mode: &str) -> (Option<i32>, String) {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"));
    let config = dir.join("d443b-bogus-mode-ees.yaml");
    let log = dir.join("d443b-bogus-mode.log");
    std::fs::write(
        &config,
        format!(
            "ees:\n  sbi:\n    server:\n      - address: 127.0.0.1\n        port: 0\n\
             demo:\n  enabled: true\n  d443b-eas-lifecycle:\n    enabled: true\n    mode: {mode}\n"
        ),
    )
    .unwrap();
    let out = std::fs::File::create(&log).unwrap();
    let mut eesd = Command::new(env!("CARGO_BIN_EXE_nextgcore-eesd"))
        .arg("-c")
        .arg(&config)
        .env("NEXTGCORE_SBI_PROFILE", "dev")
        .env("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
        .env("EES_METRICS_PORT", "0")
        .stdin(Stdio::null())
        .stdout(out.try_clone().unwrap())
        .stderr(out)
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(s) = eesd.try_wait().unwrap() {
            break Some(s);
        }
        if Instant::now() > deadline {
            eesd.kill().unwrap();
            eesd.wait().unwrap();
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let mut text = String::new();
    std::fs::File::open(&log)
        .unwrap()
        .read_to_string(&mut text)
        .unwrap();
    let status = status.unwrap_or_else(|| panic!("eesd started on mode {mode}: {text}"));
    (status.code(), text)
}

#[test]
fn eesd_does_not_start_on_a_bogus_d443b_mode_472() {
    let (code, text) = run("bogus");
    assert_eq!(code, Some(1), "{text}");
    #[cfg(feature = "demo-d443b-eas-lifecycle")]
    let want = "unknown mode \"bogus\" for demo \"d443b-eas-lifecycle\" \
                (known modes [\"lifecycle\", \"lifecycle-sub\", \"control\"])";
    #[cfg(not(feature = "demo-d443b-eas-lifecycle"))]
    let want = "unknown demo key \"d443b-eas-lifecycle\"";
    assert!(text.contains(want), "{text}");
}
