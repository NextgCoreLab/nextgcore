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

/// The tracking frame's origin, which the demo requires (nextgsim#469 C4b2).
#[cfg(feature = "demo-d442a-senf-tracking")]
const ORIGIN: &str = "  tracking:\n    origin: {lat: 37.5665, lon: 126.978}\n";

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
        &format!(
            "senf:\n{ORIGIN}demo: {{enabled: true, d442a-senf-tracking: {{enabled: true, mode: per-sene}}}}\n"
        ),
    );
    let log = nf.log();
    assert!(
        log.contains("DEMO MODE ACTIVE: d442a-senf-tracking=per-sene"),
        "{log}"
    );
    assert!(
        log.contains("Nsenf: reports carry tracked objects"),
        "{log}"
    );
    assert!(
        log.contains("Tracking: mode PerSene (a demo arm, not the story)"),
        "{log}"
    );
}

/// nextgsim#469 C4b3: each arm that changes the tracker says so at start-up;
/// the story and `static-selection` (selection's arm) track as the story.
#[cfg(feature = "demo-d442a-senf-tracking")]
#[test]
fn each_tracking_arm_is_announced_and_the_story_is_not() {
    for (mode, line) in [
        ("hold", Some("Tracking: mode Hold")),
        ("one-of-one", Some("Tracking: mode OneOfOne")),
        ("static-selection", None),
        ("honest", None),
    ] {
        let nf = start(
            &format!("senfd-arm-{mode}"),
            &format!(
                "senf:\n{ORIGIN}demo: {{enabled: true, d442a-senf-tracking: {{enabled: true, mode: {mode}}}}}\n"
            ),
        );
        let log = nf.log();
        assert!(
            log.contains(&format!("DEMO MODE ACTIVE: d442a-senf-tracking={mode}")),
            "{mode}: {log}"
        );
        match line {
            Some(l) => assert!(log.contains(l), "{mode}: {log}"),
            None => assert!(!log.contains("Tracking: mode"), "{mode}: {log}"),
        }
    }
}

/// nextgsim#469 C4b2: the demo's reports need objects, so without
/// `senf.tracking.origin` start-up fails, naming the key.
#[cfg(feature = "demo-d442a-senf-tracking")]
#[test]
fn on_without_an_origin_senfd_refuses_to_start() {
    let stderr = start_fails(
        "senfd-on-no-origin",
        "demo: {enabled: true, d442a-senf-tracking: {enabled: true, mode: honest}}\n",
    );
    assert!(
        stderr.contains("senf.tracking.origin is required while demo d442a-senf-tracking"),
        "{stderr}"
    );
}

/// The SEN2 capture (`senf.sen2.capture_path`) is the demo's: with the demo
/// off (three ways, or not built) the path is ignored with a WARN and no file
/// is made; with it on, start-up opens the file at mode 0600.
#[test]
fn the_sen2_capture_is_opened_only_for_the_active_demo() {
    let dir = std::env::temp_dir().join(format!("senfd-capture-toggle-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = |name: &str| dir.join(format!("{name}.jsonl"));
    let senf = |name: &str| {
        format!(
            "senf:\n  sen2:\n    capture_path: {}\n",
            path(name).display()
        )
    };
    let mut offs = vec![
        ("none", senf("none")),
        (
            "kill",
            format!("{}demo: {{enabled: false}}\n", senf("kill")),
        ),
    ];
    if cfg!(feature = "demo-d442a-senf-tracking") {
        offs.push((
            "own",
            format!(
                "{}demo: {{enabled: true, d442a-senf-tracking: {{enabled: false, mode: honest}}}}\n",
                senf("own")
            ),
        ));
    }
    for (name, yaml) in offs {
        let nf = start(&format!("senfd-capture-off-{name}"), &yaml);
        let log = nf.log();
        assert!(log.contains(READY), "{name}: {log}");
        assert!(log.contains("capture_path"), "{name}: the WARN: {log}");
        assert!(!path(name).exists(), "{name}: no capture file");
    }
    #[cfg(feature = "demo-d442a-senf-tracking")]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let yaml = format!(
            "{}{ORIGIN}demo: {{enabled: true, d442a-senf-tracking: {{enabled: true, mode: honest}}}}\n",
            senf("on")
        );
        let nf = start("senfd-capture-on", &yaml);
        let log = nf.log();
        assert!(log.contains("SEN2 capture to"), "{log}");
        let mode = std::fs::metadata(path("on")).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // A symlink at the path fails start-up; its target is untouched.
        let victim = dir.join("victim");
        std::fs::write(&victim, "do not touch\n").unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::os::unix::fs::symlink(&victim, path("link")).unwrap();
        let yaml = format!(
            "{}{ORIGIN}demo: {{enabled: true, d442a-senf-tracking: {{enabled: true, mode: honest}}}}\n",
            senf("link")
        );
        let stderr = start_fails("senfd-capture-link", &yaml);
        assert!(stderr.contains("cannot open the SEN2 capture"), "{stderr}");
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "do not touch\n");
        let mode = std::fs::metadata(&victim).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
    }
    let _ = std::fs::remove_dir_all(&dir);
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

/// Demo d442s (nextgsim#451): on, the banner names its mode next to d442a's;
/// its own switch off leaves d442a alone announced; without d442a active,
/// start-up fails naming the missing dependency.
#[cfg(feature = "demo-d442s-sense-to-connect")]
#[test]
fn d442s_is_announced_with_d442a_and_refused_without_it() {
    // C4b2: d442a needs the tracking origin.
    let on = format!(
        "senf:\n{ORIGIN}demo: {{enabled: true, d442a-senf-tracking: {{enabled: true, mode: honest}}, \
         d442s-sense-to-connect: {{enabled: true, mode: no-hints}}}}\n"
    );
    let log = start("senfd-d442s-on", &on).log();
    assert!(
        log.contains(
            "DEMO MODE ACTIVE: d442a-senf-tracking=honest,d442s-sense-to-connect=no-hints"
        ),
        "{log}"
    );
    let own_off = format!(
        "senf:\n{ORIGIN}demo: {{enabled: true, d442a-senf-tracking: {{enabled: true, mode: honest}}, \
         d442s-sense-to-connect: {{enabled: false, mode: hints}}}}\n"
    );
    let log = start("senfd-d442s-off", &own_off).log();
    assert!(log.contains(READY), "{log}");
    assert!(
        log.contains("DEMO MODE ACTIVE: d442a-senf-tracking=honest") && !log.contains("d442s"),
        "{log}"
    );
    let stderr = start_fails(
        "senfd-d442s-alone",
        "demo: {enabled: true, d442s-sense-to-connect: {enabled: true, mode: hints}}\n",
    );
    assert!(stderr.contains("MissingDependency"), "{stderr}");
}
