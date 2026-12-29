//! Settings of the PCRF that are accepted and have no effect: one warning each at
//! the start, and none when they are not set (#3849).

use std::process::Command;

/// The log of a start with `args`. `--kill` ends the process after the logger
/// has started and before anything is bound.
fn start_log(args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_nextgcore-pcrfd"))
        .args(["--config", "/nonexistent/pcrf.yaml", "--kill"])
        .args(args)
        .env_remove("RUST_LOG")
        .env("RUST_LOG_STYLE", "always")
        .output()
        .expect("start");
    String::from_utf8(out.stderr).expect("UTF-8")
}

#[test]
fn each_flag_without_effect_gives_one_warning_3849() {
    let log = start_log(&[
        "--log-file",
        "/tmp/pcrf.log",
        "--diameter-config",
        "/tmp/pcrf.conf",
        "--db-name",
        "other",
    ]);
    for warning in [
        "--log-file is deprecated and has no effect: the log goes to stderr",
        "--diameter-config is deprecated and has no effect: name the file with pcrf.freeDiameter",
        "--db-name is deprecated and has no effect: the database is the one that --db-uri names",
    ] {
        assert_eq!(log.matches(warning).count(), 1, "{warning}\n{log}");
    }
}

#[test]
fn no_warning_without_the_flags_3849() {
    let log = start_log(&[]);
    assert!(log.contains("starting..."), "{log}");
    assert!(!log.contains("has no effect"), "{log}");
}

/// `--no-color` wins over `RUST_LOG_STYLE=always`.
#[test]
fn no_color_turns_the_colours_off_3849() {
    assert!(start_log(&[]).contains('\u{1b}'));
    let log = start_log(&["--no-color"]);
    assert!(log.contains("starting..."), "{log}");
    assert!(!log.contains('\u{1b}'), "{log:?}");
}
