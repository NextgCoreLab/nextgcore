//! The `nextgcore-smsfd` program against the `nextgcore-nrfd` program: it registers, an AMF
//! finds its service there, an activation without a UDM at the NRF answers 503 at the address
//! of the NRF, and a stop takes the registration away. The NRF advertises a name that does not
//! resolve, and so its `Location` has it (#4149): the heartbeat and the deregistration go to the
//! configured address.
//!
//! nrfd is next to this program in the target directory. `cargo test --workspace` builds it;
//! a run for this crate alone that never built it skips, and says so.

use nextgcore_sbi::client::{SbiClient, SbiClientConfig};
use nextgcore_sbi::message::SbiRequest;
use nextgcore_sbi::test_support::{DevPki, NfSpawn};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::time::{Duration, Instant};

const NRF_ID: &str = "38650000-0000-4000-8000-0000000000f0";
const SMSF_ID: &str = "38650000-0000-4000-8000-00000000535f";

fn child_env(cmd: &mut std::process::Command) {
    cmd.env("NEXTGCORE_SBI_PROFILE", "dev")
        .env("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
        .env("NRF_METRICS_PORT", "0")
        .env("SMSF_METRICS_PORT", "0");
}

/// The SMSF profiles that an AMF finds, once their number is `count`.
async fn found_by_an_amf(nrf: &SbiClient, count: usize) -> Vec<Value> {
    let deadline = Instant::now() + Duration::from_secs(20);
    let uri = "/nnrf-disc/v1/nf-instances?target-nf-type=SMSF&requester-nf-type=AMF";
    loop {
        if let Ok(r) = nrf.send_request(SbiRequest::get(uri)).await {
            let text = r.http.content.as_deref().unwrap_or_default();
            let body: Value = serde_json::from_str(text).unwrap_or_default();
            let found = body["nfInstances"].as_array().cloned().unwrap_or_default();
            if r.status == 200 && found.len() == count {
                return found;
            }
        }
        assert!(Instant::now() < deadline, "never {count} SMSF at the NRF");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

#[tokio::test]
async fn smsfd_registers_serves_and_deregisters() {
    let smsfd = PathBuf::from(env!("CARGO_BIN_EXE_nextgcore-smsfd"));
    let nrfd = smsfd.with_file_name("nextgcore-nrfd");
    if !nrfd.exists() {
        eprintln!("SKIPPED: nextgcore-nrfd is not built next to nextgcore-smsfd");
        return;
    }
    let pki = DevPki::generate(NRF_ID, &[("smsf", "SMSF", SMSF_ID)]);
    let nrfd = NfSpawn::new(&nrfd, "smsf-live-nrfd")
        .ready_when_logged("server listening on")
        .spawn_async(|cmd, port, dir| {
            child_env(cmd);
            pki.nrf_server_env(cmd);
            let server = format!("address: 127.0.0.1, port: {port}, advertise: nrf.invalid");
            let config = dir.join("nrf.yaml");
            let beat = "heartBeatTimer: 1, heartBeatTimerMin: 1, heartBeatTimerMax: 1";
            let yaml = format!("nrf: {{{beat}, sbi: {{server: [{{{server}}}]}}}}\n");
            std::fs::write(&config, yaml).expect("written");
            cmd.arg("-c").arg(&config);
        })
        .await;
    let nrf_uri = format!("https://127.0.0.1:{}", nrfd.port());
    let nrf = SbiClient::new(pki.nrf_client_config(nrfd.port()));
    let mut smsf = NfSpawn::new(&smsfd, "smsf-live-smsfd")
        .ready_when_logged("SBI server listening on")
        .spawn_async(|cmd, port, _| {
            child_env(cmd);
            pki.nrf_client_env(cmd, "smsf");
            cmd.env("NEXTGCORE_SMSF_INSTANCE_ID", SMSF_ID)
                .args(["--service-centre", "+491700000000"]);
            cmd.args(["-c", "/nonexistent/smsf.yaml", "--sbi-addr", "127.0.0.1"])
                .args(["--sbi-port", &port.to_string(), "--nrf-uri", &nrf_uri]);
        })
        .await;

    let profile = found_by_an_amf(&nrf, 1).await.remove(0);
    let service = &profile["nfServices"][0];
    assert_eq!(service["serviceName"], "nsmsf-sms");
    assert_eq!(service["ipEndPoints"][0]["port"], smsf.port());

    // The NRF suspends an NF that is silent for two of these seconds.
    tokio::time::sleep(Duration::from_secs(5)).await;
    found_by_an_amf(&nrf, 1).await;

    let client = SbiClient::new(SbiClientConfig::new("127.0.0.1", smsf.port()));
    let health = client.send_request(SbiRequest::get("/health")).await;
    assert_eq!(health.expect("health").status, 200);
    let supi = "imsi-999700000000001";
    let request = SbiRequest::put(format!("/nsmsf-sms/v2/ue-contexts/{supi}"))
        .with_json_body(&json!({"supi": supi, "amfId": "a", "accessType": "3GPP_ACCESS"}))
        .unwrap();
    let answer = client.send_request(request).await.expect("an answer");
    assert_eq!(answer.status, 503);

    let pid = smsf.child().id().to_string();
    let sent = std::process::Command::new("kill")
        .args(["-TERM", &pid])
        .status();
    assert!(sent.expect("kill").success());
    found_by_an_amf(&nrf, 0).await;
}
