//! nextgsim#469 C3a: the real senfd binary under the `demo:` toggle (#458).
//!
//! senfd is a platform NF (#2438), so it starts and serves in every case; the
//! toggle decides only whether demo behaviour is on. Off three ways (no block,
//! the kill switch off, the demo's own switch off) there is no banner. On (a
//! build with the feature) the banner names the mode. An unknown mode fails
//! start-up.

mod common;
use common::{start, start_fails, READY};

const BANNER: &str = "DEMO MODE ACTIVE";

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
    let stderr = start_fails(
        "senfd-bogus",
        "demo: {enabled: true, d442a-senf-tracking: {enabled: true, mode: bogus}}\n",
    );
    let why = if cfg!(feature = "demo-d442a-senf-tracking") {
        "UnknownMode"
    } else {
        "UnknownKey"
    };
    assert!(stderr.contains(why), "{stderr}");
}
