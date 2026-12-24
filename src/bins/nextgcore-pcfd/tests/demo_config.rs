//! nextgsim#458 / #465: the `demo:` block at pcfd start-up, through the real
//! binary. An unknown key or mode fails start-up with no fallback; an active
//! `d441a-congestion-loop` needs its `pcf.congestion_loop` block and an active
//! `d442f-geofence-policy` (nextgsim#798) its `pcf.geofence_policy` block; each logs
//! the banner and exports `nextg_demo_enabled`; the demo-off shapes leave pcfd
//! unchanged.

use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Killed(Child);
impl Drop for Killed {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

use nextgcore_sbi::test_support::{free_port, NfProcess, NfSpawn};

#[allow(dead_code)]
const LOOP_BLOCK: &str = "  congestion_loop:\n    cells:\n      - {mcc: '999', mnc: '70', nr_cell_id: '000000010'}\n    best_effort_supis: [imsi-999700000000002]\n";

fn config(tag: &str, pcf_extra: &str, demo: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "pcfd-demo-{tag}-{}-{}.yaml",
        std::process::id(),
        free_port()
    ));
    std::fs::write(
        &path,
        format!(
            "pcf:\n  sbi:\n    server:\n      - address: 127.0.0.1\n        port: {}\n{pcf_extra}{demo}",
            free_port()
        ),
    )
    .unwrap();
    path
}

fn spawn(config: &std::path::Path, metrics_port: u16) -> Killed {
    Killed(
        Command::new(env!("CARGO_BIN_EXE_nextgcore-pcfd"))
            .arg("-c")
            .arg(config)
            .env("NEXTGCORE_SBI_PROFILE", "dev")
            .env("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
            .env("RUST_LOG", "info")
            .env("PCF_METRICS_PORT", metrics_port.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn pcfd"),
    )
}

/// Run to exit (start-up failure), returning (success, stderr).
fn run_to_exit(config: &std::path::Path) -> (bool, String) {
    let mut child = spawn(config, free_port());
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            let mut err = String::new();
            child
                .0
                .stderr
                .take()
                .unwrap()
                .read_to_string(&mut err)
                .unwrap();
            return (status.success(), err);
        }
        assert!(Instant::now() < deadline, "pcfd did not exit");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[allow(dead_code)]
fn scrape(port: u16, within: Duration) -> Option<String> {
    use std::io::Write;
    let deadline = Instant::now() + within;
    while Instant::now() < deadline {
        if let Ok(mut s) = std::net::TcpStream::connect(("127.0.0.1", port)) {
            s.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .ok()?;
            let mut body = String::new();
            s.read_to_string(&mut body).ok()?;
            return Some(body);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    None
}

/// Start pcfd with this `demo:` shape and wait until its metrics endpoint is
/// up. Returns the process and its metrics port.
///
/// #1521: through the shared `NfSpawn`, which respawns on fresh ports when pcfd
/// loses a probed one to another process (the #1497 race). pcfd's metrics bind
/// is not fatal, so a lost one used to surface as "/metrics" timing out. The
/// start-up-failure tests use `run_to_exit` directly: pcfd validates its
/// `demo:` and `pcf` blocks before it binds anything, so they lose no bind.
#[allow(dead_code)]
fn running(tag: &str, pcf_extra: &str, demo: &str) -> (NfProcess, u16) {
    let mut metrics_port = 0;
    let nf = NfSpawn::new(env!("CARGO_BIN_EXE_nextgcore-pcfd"), &format!("pcfd-demo-{tag}"))
        .ready_when_logged("SBI HTTP/2 server listening on")
        .ready_when_logged("PCF metrics endpoint on http://")
        .spawn(|cmd, sbi_port, dir| {
            metrics_port = nextgcore_sbi::test_support::spawn_port();
            let config = dir.join("pcf.yaml");
            std::fs::write(
                &config,
                format!(
                    "pcf:\n  sbi:\n    server:\n      - address: 127.0.0.1\n        port: {sbi_port}\n{pcf_extra}{demo}"
                ),
            )
            .unwrap();
            cmd.arg("-c")
                .arg(&config)
                .env("NEXTGCORE_SBI_PROFILE", "dev")
                .env("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
                .env("PCF_METRICS_PORT", metrics_port.to_string());
        });
    (nf, metrics_port)
}

#[test]
fn an_unknown_demo_key_fails_startup() {
    let cfg = config(
        "unknown-key",
        "",
        "demo:\n  enabled: true\n  d999-nope:\n    enabled: true\n    mode: on\n",
    );
    let (ok, err) = run_to_exit(&cfg);
    assert!(!ok, "start-up must fail");
    assert!(err.contains("UnknownKey"), "{err}");
}

#[cfg(not(feature = "demo-d441a-congestion-loop"))]
#[test]
fn the_d441a_key_fails_startup_in_a_build_without_its_feature() {
    let cfg = config(
        "no-feature",
        "",
        "demo:\n  enabled: true\n  d441a-congestion-loop:\n    enabled: true\n    mode: statistics\n",
    );
    let (ok, err) = run_to_exit(&cfg);
    assert!(!ok, "start-up must fail");
    assert!(err.contains("UnknownKey"), "{err}");
}

/// Invalid-mode criterion: `mode: bogus` fails pcfd start-up with
/// `UnknownMode { demo: "d441a-congestion-loop", mode: "bogus" }`.
#[cfg(feature = "demo-d441a-congestion-loop")]
#[test]
fn mode_bogus_fails_startup_with_unknown_mode() {
    let cfg = config(
        "bogus",
        LOOP_BLOCK,
        "demo:\n  enabled: true\n  d441a-congestion-loop:\n    enabled: true\n    mode: bogus\n",
    );
    let (ok, err) = run_to_exit(&cfg);
    assert!(!ok, "no fallback: start-up must fail");
    assert!(
        err.contains(r#"UnknownMode { demo: "d441a-congestion-loop", mode: "bogus""#),
        "{err}"
    );
}

/// An active demo with no `pcf.congestion_loop` block has no area or guardrails
/// to throttle with: start-up fails rather than guessing.
#[cfg(feature = "demo-d441a-congestion-loop")]
#[test]
fn an_active_demo_without_its_block_fails_startup() {
    let cfg = config(
        "no-block",
        "",
        "demo:\n  enabled: true\n  d441a-congestion-loop:\n    enabled: true\n    mode: statistics\n",
    );
    let (ok, err) = run_to_exit(&cfg);
    assert!(!ok);
    assert!(err.contains("pcf.congestion_loop is absent"), "{err}");
}

/// Each mode: the banner, the controller's start line, the metric.
#[cfg(feature = "demo-d441a-congestion-loop")]
#[test]
fn each_mode_logs_the_banner_and_exports_the_metric() {
    for mode in ["statistics", "prediction", "no-loop"] {
        let (nf, port) = running(
            &format!("on-{mode}"),
            LOOP_BLOCK,
            &format!(
                "demo:\n  enabled: true\n  d441a-congestion-loop:\n    enabled: true\n    mode: {mode}\n"
            ),
        );
        let body = scrape(port, Duration::from_secs(20)).expect("/metrics");
        assert!(
            body.contains(&format!(
                r#"nextg_demo_enabled{{demo="d441a-congestion-loop",mode="{mode}"}} 1"#
            )),
            "{body}"
        );
        let err = nf.log();
        assert!(
            err.contains(&format!("DEMO MODE ACTIVE: d441a-congestion-loop={mode}")),
            "{err}"
        );
        assert!(
            err.contains(&format!(
                "[demo:d441a-congestion-loop] congestion-loop: on (mode={mode};"
            )),
            "{err}"
        );
    }
}

/// Demo-off criterion: no block, `demo.enabled: false`, and the kill switch off
/// with the key on. No banner, no `[demo:` line, no `nextg_demo_enabled`, no
/// controller (the block is ignored).
#[cfg(feature = "demo-d441a-congestion-loop")]
#[test]
fn the_demo_off_shapes_run_no_controller() {
    for (tag, demo) in [
        ("absent", ""),
        ("off", "demo:\n  enabled: false\n"),
        (
            "killswitch",
            "demo:\n  enabled: false\n  d441a-congestion-loop:\n    enabled: true\n    mode: statistics\n",
        ),
    ] {
        let (nf, port) = running(tag, LOOP_BLOCK, demo);
        let body = scrape(port, Duration::from_secs(20)).expect("/metrics");
        assert!(!body.contains("nextg_demo_enabled"), "{tag}: {body}");
        let err = nf.log();
        assert!(!err.contains("DEMO MODE ACTIVE"), "{tag}: {err}");
        assert!(!err.contains("[demo:"), "{tag}: {err}");
        assert!(!err.contains("congestion-loop"), "{tag}: {err}");
    }
}

#[allow(dead_code)]
const GEOFENCE_BLOCK: &str = "  geofence_policy:\n    af_app_id: d442f-no-fly\n    ambr_cap: {uplink: 1 Mbps, downlink: 1 Mbps}\n";

fn geofence_demo(mode: &str) -> String {
    format!(
        "demo:\n  enabled: true\n  d442f-geofence-policy:\n    enabled: true\n    mode: {mode}\n"
    )
}

#[cfg(not(feature = "demo-d442f-geofence-policy"))]
#[test]
fn the_d442f_key_fails_startup_in_a_build_without_its_feature_798() {
    let (ok, err) = run_to_exit(&config("d442f-no-feature", "", &geofence_demo("restrict")));
    assert!(!ok, "start-up must fail");
    assert!(err.contains("UnknownKey"), "{err}");
}

/// A bogus mode, no block, and a cap of 0 each fail start-up, naming the fault.
#[cfg(feature = "demo-d442f-geofence-policy")]
#[test]
fn a_bad_geofence_configuration_fails_startup_798() {
    for (tag, block, mode, names) in [
        (
            "d442f-bogus",
            GEOFENCE_BLOCK.to_string(),
            "bogus",
            r#"UnknownMode { demo: "d442f-geofence-policy", mode: "bogus""#,
        ),
        (
            "d442f-no-block",
            String::new(),
            "restrict",
            "pcf.geofence_policy is absent",
        ),
        (
            "d442f-cap-0",
            GEOFENCE_BLOCK.replace("uplink: 1 Mbps", "uplink: 0 bps"),
            "observe",
            "pcf.geofence_policy.ambr_cap.uplink",
        ),
    ] {
        let (ok, err) = run_to_exit(&config(tag, &block, &geofence_demo(mode)));
        assert!(!ok, "{tag}: no fallback, start-up must fail");
        assert!(err.contains(names), "{tag}: {err}");
    }
}

/// Each mode: the banner, the policy's start line, the metric. And the demo-off
/// shapes, with the block present: none of them.
#[cfg(feature = "demo-d442f-geofence-policy")]
#[test]
fn the_geofence_policy_runs_only_with_its_demo_on_798() {
    for mode in ["restrict", "observe"] {
        let (nf, port) = running(
            &format!("d442f-{mode}"),
            GEOFENCE_BLOCK,
            &geofence_demo(mode),
        );
        let body = scrape(port, Duration::from_secs(20)).expect("/metrics");
        assert!(
            body.contains(&format!(
                r#"nextg_demo_enabled{{demo="d442f-geofence-policy",mode="{mode}"}} 1"#
            )),
            "{body}"
        );
        let err = nf.log();
        assert!(
            err.contains(&format!("DEMO MODE ACTIVE: d442f-geofence-policy={mode}")),
            "{err}"
        );
        assert!(
            err.contains(&format!(
                "[demo:d442f-geofence-policy] geofence: on (mode={mode};"
            )),
            "{err}"
        );
    }
    let killed = geofence_demo("restrict").replacen("enabled: true", "enabled: false", 1);
    for (tag, demo) in [("d442f-absent", ""), ("d442f-killswitch", killed.as_str())] {
        let (nf, port) = running(tag, GEOFENCE_BLOCK, demo);
        let body = scrape(port, Duration::from_secs(20)).expect("/metrics");
        assert!(!body.contains("nextg_demo_enabled"), "{tag}: {body}");
        let err = nf.log();
        assert!(!err.contains("DEMO MODE ACTIVE"), "{tag}: {err}");
        assert!(!err.contains("geofence"), "{tag}: {err}");
    }
}

/// Both demos write the Session-AMBR override layer, so they are refused together.
#[cfg(all(
    feature = "demo-d441a-congestion-loop",
    feature = "demo-d442f-geofence-policy"
))]
#[test]
fn the_two_session_ambr_demos_are_refused_together_798() {
    let demo = format!(
        "{}  d441a-congestion-loop:\n    enabled: true\n    mode: statistics\n",
        geofence_demo("restrict")
    );
    let (ok, err) = run_to_exit(&config(
        "both",
        &format!("{LOOP_BLOCK}{GEOFENCE_BLOCK}"),
        &demo,
    ));
    assert!(!ok, "start-up must fail");
    assert!(err.contains("enable one"), "{err}");
}
