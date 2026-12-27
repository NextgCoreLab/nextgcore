//! nrfd with `--state-file`: what a restart keeps, and when a change is in the file.

use nextgcore_sbi::client::{SbiClient, SbiClientConfig};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::test_support::{NfProcess, NfSpawn};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// A directory of its own, removed at the end.
struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("nrfd-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("a directory");
        Self(dir)
    }

    fn state(&self) -> PathBuf {
        self.0.join("nrf.json")
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn start(tag: &str, dir: &Path, extra: &[&str]) -> NfProcess {
    NfSpawn::new(env!("CARGO_BIN_EXE_nextgcore-nrfd"), tag)
        .ready_when_accepting("127.0.0.1".parse().expect("an address"))
        .within(Duration::from_secs(40))
        .spawn(|cmd, port, _| {
            cmd.arg("-c")
                .arg(dir.join("none.yaml"))
                .args(["--sbi-addr", "127.0.0.1", "--sbi-port", &port.to_string()])
                .arg("--signing-key-file")
                .arg(dir.join("key.pem"))
                .arg("--state-file")
                .arg(dir.join("nrf.json"))
                .args(extra)
                .env("NEXTGCORE_SBI_PROFILE", "dev")
                .env("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
                .env("NRF_METRICS_PORT", "0")
                .env("NEXTGCORE_METRICS_BIND", "127.0.0.1");
        })
}

async fn ask(nrf: &NfProcess, request: SbiRequest) -> SbiResponse {
    let client = SbiClient::new(SbiClientConfig::new("127.0.0.1", nrf.port()));
    client.send_request(request).await.expect("an answer")
}

/// #2702: also with an NF in the state file, `--nf-instance-id` is the ID of the NRF.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restart_with_an_nf_keeps_the_instance_id_of_the_flag_2702() {
    const ID: &str = "27020000-0000-4000-8000-000000000001";
    let dir = Dir::new("2702");
    let nf = json!({
        "nfInstanceId": "27020000-0000-4000-8000-000000000002", "nfType": "SMF",
        "nfStatus": "REGISTERED", "heartBeatTimer": 3600,
    });
    let state = json!({"version": 1, "profiles": [nf], "subscriptions": []});
    std::fs::write(dir.state(), state.to_string()).expect("written");
    let nrf = start("nrfd-2702", &dir.0, &["--nf-instance-id", ID]);
    let answer = ask(&nrf, SbiRequest::get("/bootstrapping")).await;
    let info: Value = serde_json::from_str(answer.http.content.as_deref().unwrap_or_default())
        .expect("BootstrappingInfo");
    assert_eq!(info["nrfInstanceId"], ID);
}

/// #2711: a change is in the state file before it is confirmed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_confirmed_change_is_in_the_state_file_2711() {
    let dir = Dir::new("2711");
    let nrf = start("nrfd-2711", &dir.0, &[]);
    let stored = |id: &str| {
        let text = std::fs::read_to_string(dir.state()).unwrap_or_default();
        text.contains(id)
    };
    for _ in 0..10 {
        let body = json!({
            "nfStatusNotificationUri": "http://192.0.2.1/callback",
            "subscrCond": {"nfType": "SMF"},
        });
        let subscribe = SbiRequest::post("/nnrf-nfm/v1/subscriptions")
            .with_body(body.to_string(), "application/json");
        let created = ask(&nrf, subscribe).await;
        assert_eq!(created.status, 201, "{:?}", created.http.content);
        let created: Value = created.json_body().expect("JSON");
        let id = created["subscriptionId"].as_str().expect("an ID");
        assert!(stored(id), "confirmed, and not in the file");
        let uri = format!("/nnrf-nfm/v1/subscriptions/{id}");
        assert_eq!(ask(&nrf, SbiRequest::delete(uri)).await.status, 204);
        assert!(!stored(id), "removed, and still in the file");
    }
}
