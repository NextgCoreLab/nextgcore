//! nextgsim#476 (demo d443f-compute-upf), through the real binary: what the
//! demo refuses fails start-up, with the named error, before upfd opens any
//! socket or device.
#![cfg(feature = "demo-d443f-compute-upf")]

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn config(tag: &str, text: &str) -> std::path::PathBuf {
    let path =
        std::env::temp_dir().join(format!("upfd-demo-476-{tag}-{}.yaml", std::process::id()));
    std::fs::write(&path, text).unwrap();
    path
}

/// Run upfd on `config` with `args` to its exit: (success, stderr).
fn run_to_exit(config: &std::path::Path, args: &[&str]) -> (bool, String) {
    run_to_exit_env(config, args, &[])
}

/// [`run_to_exit`] with `env` set (and `UPF_MAX_SESSIONS` unset unless `env` sets it).
fn run_to_exit_env(
    config: &std::path::Path,
    args: &[&str],
    env: &[(&str, &str)],
) -> (bool, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_nextgcore-upfd"))
        .env_remove("UPF_MAX_SESSIONS")
        .envs(env.iter().copied())
        .arg("-c")
        .arg(config)
        .arg("--no-dataplane")
        .args(args)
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
            panic!("upfd did not exit on a refused d443f configuration");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let out = child.wait_with_output().unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn refused(tag: &str, text: &str, args: &[&str], expect: &[&str]) {
    refused_env(tag, text, args, &[], expect);
}

fn refused_env(tag: &str, text: &str, args: &[&str], env: &[(&str, &str)], expect: &[&str]) {
    let path = config(tag, text);
    let (ok, err) = run_to_exit_env(&path, args, env);
    let _ = std::fs::remove_file(&path);
    assert!(!ok, "{tag}: upfd started:\n{err}");
    for e in expect {
        assert!(err.contains(e), "{tag}: no {e:?} in:\n{err}");
    }
    assert!(
        !err.contains("PFCP path context initialized"),
        "{tag}: refused only after opening PFCP:\n{err}"
    );
}

const ON: &str = "demo:\n  enabled: true\n  d443f-compute-upf:\n    enabled: true\n";

/// `colocated-eas` without a session ceiling: the occupancy would be a raw
/// count, not comparable with the EAS's busy percentage.
#[test]
fn colocated_eas_without_a_ceiling_fails_startup_476() {
    refused(
        "no-ceiling",
        &format!(
            "upf:\n  d443f:\n    eas_load_file: /run/d443f/eas-load\n{ON}    mode: colocated-eas\n"
        ),
        &["--max-sessions", "0"],
        &["needs a --max-sessions / UPF_MAX_SESSIONS ceiling"],
    );
}

/// The ceiling the demo checks is the resolved one: `UPF_MAX_SESSIONS` when the flag
/// is not given (the kind wrapper can't pass the flag; the d443f overlay sets the env).
#[test]
fn colocated_eas_checks_the_upf_max_sessions_ceiling_476() {
    let text = format!(
        "upf:\n  d443f:\n    eas_load_file: /run/d443f/eas-load\n{ON}    mode: colocated-eas\n"
    );
    refused_env(
        "env-no-ceiling",
        &text,
        &[],
        &[("UPF_MAX_SESSIONS", "0")],
        &["needs a --max-sessions / UPF_MAX_SESSIONS ceiling"],
    );
    // An explicit --max-sessions 0 wins over the environment.
    refused_env(
        "flag-0-env-10",
        &text,
        &["--max-sessions", "0"],
        &[("UPF_MAX_SESSIONS", "10")],
        &["needs a --max-sessions / UPF_MAX_SESSIONS ceiling"],
    );
    // A bad value is refused before the demo is looked at.
    refused_env(
        "env-bad",
        &text,
        &[],
        &[("UPF_MAX_SESSIONS", "ten")],
        &["UPF_MAX_SESSIONS=\"ten\" is not a session count"],
    );
}

/// The d443f overlay's case: `UPF_MAX_SESSIONS=10` and no flag satisfies colocated-eas's
/// ceiling check, and the same 10 is the UPF context's ceiling. Both lines are logged
/// before upfd opens any socket; the run is killed once both are seen.
#[test]
fn upf_max_sessions_10_satisfies_the_colocated_eas_ceiling_476() {
    let path = config(
        "env-10",
        &format!(
            "upf:\n  d443f:\n    eas_load_file: /run/d443f/eas-load\n{ON}    mode: colocated-eas\n"
        ),
    );
    let mut child = Command::new(env!("CARGO_BIN_EXE_nextgcore-upfd"))
        .env("UPF_MAX_SESSIONS", "10")
        .arg("-c")
        .arg(&path)
        .arg("--no-dataplane")
        .env("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
        .env("RUST_LOG", "info")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn upfd");
    let stderr = child.stderr.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let wanted = [
        "max(occupancy of 10,",
        "UPF context initialized (max_sessions=10, from UPF_MAX_SESSIONS)",
    ];
    let mut seen = [false; 2];
    let mut log = String::new();
    let deadline = Instant::now() + Duration::from_secs(30);
    while !seen.iter().all(|s| *s) && Instant::now() < deadline {
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(line) => {
                for (i, w) in wanted.iter().enumerate() {
                    seen[i] |= line.contains(w);
                }
                log.push_str(&line);
                log.push('\n');
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            // upfd exited (stderr closed) before both lines.
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_file(&path);
    for (w, s) in wanted.iter().zip(seen) {
        assert!(s, "no {w:?} in:\n{log}");
    }
    assert!(!log.contains("needs a --max-sessions"), "refused:\n{log}");
}

/// `colocated-eas` without the load file.
#[test]
fn colocated_eas_without_a_load_file_fails_startup_476() {
    refused(
        "no-file",
        &format!("{ON}    mode: colocated-eas\n"),
        &["--max-sessions", "10"],
        &["needs upf.d443f.eas_load_file"],
    );
}

/// `mode: bogus`.
#[test]
fn an_unknown_mode_fails_startup_476() {
    refused(
        "bogus",
        &format!("{ON}    mode: bogus\n"),
        &[],
        &["unknown mode \"bogus\"", "d443f-compute-upf"],
    );
}

/// `upf.d443f` is checked whenever the demo is built, even with it off.
#[test]
fn a_bad_d443f_block_fails_startup_with_the_demo_off_476() {
    refused(
        "bad-block",
        "upf:\n  d443f:\n    stale_after_s: 0\n",
        &[],
        &["upf.d443f.stale_after_s"],
    );
}
