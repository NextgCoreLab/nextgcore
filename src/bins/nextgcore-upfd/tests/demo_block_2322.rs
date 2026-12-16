//! #2322 (nextgsim#458): the `demo:` block of upfd's config file, through the
//! real binary. upfd registers no demo, so a demo block naming one fails
//! start-up with the named error, and so does a file that is not YAML but has a
//! top-level `demo:` key. Both fail before upfd opens any socket or device.

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn config(tag: &str, text: &str) -> std::path::PathBuf {
    let path =
        std::env::temp_dir().join(format!("upfd-demo-2322-{tag}-{}.yaml", std::process::id()));
    std::fs::write(&path, text).unwrap();
    path
}

/// Run upfd on `config` to its exit: (success, stderr).
fn run_to_exit(config: &std::path::Path) -> (bool, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_nextgcore-upfd"))
        .arg("-c")
        .arg(config)
        .arg("--no-dataplane")
        .env("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
        .env("RUST_LOG", "info")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn upfd");
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("upfd did not exit on a bad demo block");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let out = child.wait_with_output().unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn an_unknown_demo_key_fails_startup_2322() {
    let path = config(
        "unknown",
        "upf:\n  pfcp:\n    server:\n      - address: 127.0.0.1\n\
         demo:\n  enabled: true\n  d441a-congestion-loop:\n    enabled: true\n    mode: tight\n",
    );
    let (ok, err) = run_to_exit(&path);
    let _ = std::fs::remove_file(&path);
    assert!(!ok, "upfd started with an unknown demo key:\n{err}");
    assert!(err.contains("unknown demo key"), "{err}");
    assert!(err.contains("d441a-congestion-loop"), "{err}");
    assert!(!err.contains("PFCP path context initialized"), "{err}");
}

#[test]
fn a_malformed_file_with_a_demo_key_fails_startup_2322() {
    let path = config("malformed", "upf: [unclosed\ndemo:\n  enabled: true\n");
    let (ok, err) = run_to_exit(&path);
    let _ = std::fs::remove_file(&path);
    assert!(!ok, "upfd started with an uncheckable demo block:\n{err}");
    assert!(err.contains("top-level demo: block"), "{err}");
}
