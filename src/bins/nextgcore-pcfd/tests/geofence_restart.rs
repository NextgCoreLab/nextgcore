//! nextgsim#798: the real pcfd binary, restarted on a durable state file written
//! while a drone's session was capped by an AF's geofence app session.
//!
//! - Demo still in `restrict`: the cap is sent again, and nothing else.
//! - Demo switched off in between: the subscribed rate is sent, tried again until
//!   the SMF confirms it, and only then is the record cleared.
//! - The AF changed the `afAppId` in between: the cap follows the last value.
#![cfg(feature = "demo-d442f-geofence-policy")]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nextgcore_pcfd::context::{DemoAmbrCap, PcfContext, SNssai, SessCreateRequest};
use nextgcore_pcfd::nudr_handler::SessionData;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::test_support::{NfProcess, NfSpawn};

type Seen = Arc<Mutex<Vec<(String, String)>>>;

const DEMO_ON: &str = "  geofence_policy:\n    af_app_id: d442f-no-fly\n    ambr_cap: {uplink: 1 Mbps, downlink: 1 Mbps}\ndemo:\n  enabled: true\n  d442f-geofence-policy: {enabled: true, mode: restrict}\n";

async fn start_pcfd(tag: &str, state: &Path, extra: &str) -> NfProcess {
    NfSpawn::new(env!("CARGO_BIN_EXE_nextgcore-pcfd"), tag)
        .ready_when_logged("SBI HTTP/2 server listening on")
        .spawn_async(|cmd, sbi_port, scratch| {
            let config = scratch.join("pcf.yaml");
            std::fs::write(
                &config,
                format!(
                    "pcf:\n  sbi:\n    server:\n      - address: 127.0.0.1\n        port: {sbi_port}\n{extra}"
                ),
            )
            .unwrap();
            cmd.arg("-c")
                .arg(&config)
                .arg("--state-file")
                .arg(state)
                .env("NEXTGCORE_SBI_PROFILE", "dev")
                .env("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
                .env("PCF_METRICS_PORT", "0");
        })
        .await
}

async fn wait_for(seen: &Seen, n: usize) -> Vec<(String, String)> {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let got = seen.lock().unwrap().clone();
        if got.len() >= n {
            return got;
        }
        assert!(Instant::now() < deadline, "{n} notifies, got {got:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Whether the snapshot still records a demo cap.
fn cap_recorded(state: &Path) -> bool {
    std::fs::read_to_string(state)
        .unwrap()
        .contains("\"d442f-geofence-policy\"")
}

fn ambr(ul: &str, dl: &str) -> (String, String) {
    (ul.to_string(), dl.to_string())
}

/// The stub SMF, its port, the Session-AMBR of each notify it got, and how many
/// of the next ones it refuses.
async fn stub_smf() -> (nextgcore_sbi::SbiServer, u16, Seen, Arc<Mutex<u32>>) {
    let seen: Seen = Arc::default();
    let failing = Arc::new(Mutex::new(0_u32));
    let (sink, fail) = (seen.clone(), failing.clone());
    let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let smf =
        nextgcore_sbi::SbiServer::on_listener(nextgcore_sbi::SbiServerConfig::new(addr), listener);
    smf.start(move |req: SbiRequest| {
        let (sink, fail) = (sink.clone(), fail.clone());
        async move {
            let body: serde_json::Value =
                serde_json::from_str(req.http.content.as_deref().unwrap_or("null")).unwrap();
            let rule = body["smPolicyDecision"]["sessRules"]
                .as_object()
                .and_then(|r| r.values().next().cloned())
                .unwrap_or_default();
            let rate = |d: &str| {
                rule["authSessAmbr"][d]
                    .as_str()
                    .unwrap_or("none")
                    .to_string()
            };
            sink.lock()
                .unwrap()
                .push((rate("uplink"), rate("downlink")));
            let mut left = fail.lock().unwrap();
            if *left > 0 {
                *left -= 1;
                return SbiResponse::with_status(503);
            }
            SbiResponse::with_status(204)
        }
    })
    .await
    .expect("stub SMF");
    (smf, addr.port(), seen, failing)
}

/// A state file with one session, capped at 1 Mbps or not, and an app session with
/// `af_app_id`; and the `appSessionId`.
fn snapshot(tag: &str, smf_port: u16, af_app_id: &str, capped: bool) -> (PathBuf, String) {
    let dir = std::env::temp_dir().join(format!("pcfd-798-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let state = dir.join("pcf-state.json");
    let _ = std::fs::remove_file(&state);
    let mut ctx = PcfContext::new();
    ctx.init(100, 200);
    ctx.set_state_file(state.clone()).expect("fresh state file");
    let mut sess = ctx
        .sess_create_for_supi(&SessCreateRequest {
            supi: "imsi-001010000798099",
            psi: 5,
            dnn: "internet",
            s_nssai: SNssai { sst: 1, sd: None },
            origination_ms: None,
        })
        .expect("session")
        .sess;
    sess.notification_uri = Some(format!(
        "http://127.0.0.1:{}/nsmf-callback/v1/sm-policy-notify/5",
        smf_port
    ));
    // No subscriber store in this test: the re-evaluation falls back to this.
    sess.authorised_session_data = Some(SessionData {
        qos_index: 9,
        arp_priority_level: 8,
        arp_preempt_cap: false,
        arp_preempt_vuln: true,
        ambr_uplink: 11_000_000,
        ambr_downlink: 22_000_000,
        pcc_rules: vec![],
    });
    sess.demo_ambr_cap = capped.then(|| DemoAmbrCap {
        writer: "d442f-geofence-policy".into(),
        uplink_bps: 1_000_000,
        downlink_bps: 1_000_000,
        generation: 1,
    });
    assert!(ctx.sess_update(&sess));
    let mut app = ctx.app_add(sess.id).expect("app session");
    app.af_app_id = Some(af_app_id.into());
    assert!(ctx.app_update(&app));
    (state, app.app_session_id)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restart_keeps_the_cap_and_switching_the_demo_off_lifts_it_798() {
    let (smf, smf_port, seen, failing) = stub_smf().await;
    let (state, _) = snapshot("restart", smf_port, "d442f-no-fly", true);
    assert!(cap_recorded(&state));

    // Restarted with the demo as it was: the cap, once.
    let pcfd = start_pcfd("pcfd-798-on", &state, DEMO_ON).await;
    assert_eq!(wait_for(&seen, 1).await, [ambr("1 Mbps", "1 Mbps")]);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        seen.lock().unwrap().len(),
        1,
        "the cap is not undone as well"
    );
    assert!(cap_recorded(&state));
    drop(pcfd);

    // Restarted with the demo off. The SMF refuses the first try.
    seen.lock().unwrap().clear();
    *failing.lock().unwrap() = 1;
    let _pcfd = start_pcfd("pcfd-798-off", &state, "").await;
    wait_for(&seen, 1).await;
    assert!(cap_recorded(&state), "not confirmed yet: still recorded");
    assert_eq!(
        wait_for(&seen, 2).await,
        [ambr("11 Mbps", "22 Mbps"), ambr("11 Mbps", "22 Mbps")]
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    while cap_recorded(&state) {
        assert!(
            Instant::now() < deadline,
            "confirmed: the record is cleared"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    smf.stop().await.ok();
}

/// A PATCH of the `afAppId` is in the state file: the next pcfd caps, or does not
/// cap, by the value the AF set last, not by the one it created the app session with.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restart_goes_by_the_patched_af_app_id_798() {
    let (smf, smf_port, seen, _) = stub_smf().await;
    let (state, app) = snapshot("patched", smf_port, "another-app", false);
    let patch = |port: u16, af_app_id: &'static str| {
        let path = format!("/npcf-policyauthorization/v1/app-sessions/{app}");
        async move {
            let body = serde_json::json!({ "ascReqData": { "afAppId": af_app_id } });
            let answer = nextgcore_sbi::client::SbiClient::with_host_port("127.0.0.1", port)
                .send_request(SbiRequest::patch(&path).with_json_body(&body).unwrap())
                .await
                .unwrap();
            assert_eq!(answer.status, 200, "{:?}", answer.http.content);
        }
    };
    let recorded = |want: bool| {
        let state = &state;
        async move {
            let deadline = Instant::now() + Duration::from_secs(10);
            while cap_recorded(state) != want {
                assert!(Instant::now() < deadline, "the cap's record: {want}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    };

    let pcfd = start_pcfd("pcfd-798-patch-1", &state, DEMO_ON).await;
    patch(pcfd.port(), "d442f-no-fly").await;
    assert_eq!(wait_for(&seen, 1).await, [ambr("1 Mbps", "1 Mbps")]);
    recorded(true).await;
    drop(pcfd);

    // Set to the configured value: capped again.
    seen.lock().unwrap().clear();
    let pcfd = start_pcfd("pcfd-798-patch-2", &state, DEMO_ON).await;
    assert_eq!(wait_for(&seen, 1).await, [ambr("1 Mbps", "1 Mbps")]);
    seen.lock().unwrap().clear();
    patch(pcfd.port(), "another-app").await;
    assert_eq!(wait_for(&seen, 1).await, [ambr("11 Mbps", "22 Mbps")]);
    recorded(false).await;
    drop(pcfd);

    // Set to another value: nothing to cap, and nothing to lift.
    seen.lock().unwrap().clear();
    let _pcfd = start_pcfd("pcfd-798-patch-3", &state, DEMO_ON).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(*seen.lock().unwrap(), []);
    assert!(!cap_recorded(&state));
    smf.stop().await.ok();
}
