//! #3044: the real `nextgcore-eesd` gets the location of a UE from the real `nextgcore-nefd`.
//!
//! The UDM and the AMF are stand-ins: the UDM knows the MSISDN, and the AMF reports the cell
//! of the UE after it has answered the subscribe (TS 29.518 §5.3.1). nefd is a sibling of
//! eesd's binary in the target directory. A run without it skips with a message.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nextgcore_sbi::client::{SbiClient, SbiClientConfig};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use nextgcore_sbi::test_support::oauth2::{es256_access_token_for, jwks_for};
use nextgcore_sbi::test_support::{bound_listener, NfProcess, NfSpawn};
use p256::ecdsa::SigningKey;
use serde_json::{json, Value};

const EESD: &str = env!("CARGO_BIN_EXE_nextgcore-eesd");
const SUPI: &str = "imsi-001010000000001";
const UE: &str = "msisdn-491700000001";
const EAS: &str = "eas.3044.example.com";

fn child_env(cmd: &mut std::process::Command) {
    cmd.env("NEXTGCORE_SBI_PROFILE", "dev")
        .env("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
        .env("RUST_LOG", "info")
        .env("NEF_METRICS_PORT", "0")
        .env_remove("NEXTGCORE_SBI_OAUTH2_REQUIRE")
        .env_remove("NEXTGCORE_SBI_ADVERTISE");
}

type Requests = Arc<Mutex<Vec<(String, String)>>>;

/// The UDM and the AMF, at one address.
async fn core(log: Requests) -> (SbiServer, u16) {
    let (listener, addr) = bound_listener().into_parts();
    let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
    let answer = move |request: SbiRequest| {
        let log = log.clone();
        async move {
            let (method, path) = (request.header.method.clone(), request.header.uri.clone());
            log.lock().unwrap().push((method.clone(), path.clone()));
            if path.contains("/id-translation-result") {
                return SbiResponse::with_status(200)
                    .with_json_body(&json!({"supi": SUPI}))
                    .unwrap();
            }
            if method != "POST" || !path.contains("/namf-evts/") {
                return SbiResponse::with_status(204);
            }
            let body = request.http.content.as_deref().unwrap_or("null");
            let body: Value = serde_json::from_str(body).unwrap();
            tokio::spawn(report(body["subscription"].clone()));
            SbiResponse::with_status(201)
                .with_header(
                    "Location",
                    format!("http://{addr}/namf-evts/v1/subscriptions/1"),
                )
                .with_json_body(&json!({
                    "subscription": body["subscription"],
                    "subscriptionId": "1",
                }))
                .unwrap()
        }
    };
    server.start(answer).await.unwrap();
    (server, addr.port())
}

/// The first notification of the AMF: where the UE is.
async fn report(subscription: Value) {
    tokio::time::sleep(Duration::from_millis(100)).await;
    let uri = subscription["eventNotifyUri"].as_str().unwrap();
    let rest = uri.strip_prefix("http://127.0.0.1:").unwrap();
    let (port, path) = rest.split_once('/').unwrap();
    let plmn = json!({"mcc": "001", "mnc": "01"});
    let body = json!({
        "notifyCorrelationId": subscription["notifyCorrelationId"],
        "reportList": [{
            "type": "LOCATION_REPORT",
            "state": {"active": true},
            "timeStamp": "2026-12-25T00:00:00Z",
            "supi": SUPI,
            "location": {"nrLocation": {
                "tai": {"plmnId": plmn, "tac": "000001"},
                "ncgi": {"plmnId": plmn, "nrCellId": "000000010"},
            }},
        }],
    });
    let client = SbiClient::new(SbiClientConfig::new("127.0.0.1", port.parse().unwrap()));
    let answer = client.post_json(&format!("/{path}"), &body).await.unwrap();
    assert_eq!(answer.status, 204, "nefd takes the report");
}

async fn nefd(bin: &Path, core: u16) -> NfProcess {
    NfSpawn::new(bin, "eesd-3044-nefd")
        .ready_when_accepting([127, 0, 0, 1].into())
        .spawn_async(|cmd, port, dir| {
            child_env(cmd);
            let config = dir.join("nef.yaml");
            std::fs::write(&config, "nef: {}\n").unwrap();
            let core = format!("http://127.0.0.1:{core}");
            cmd.arg("-c").arg(&config);
            cmd.args(["--sbi-addr", "127.0.0.1", "--sbi-port", &port.to_string()]);
            cmd.args(["--amf-uri", &core, "--udm-uri", &core]);
        })
        .await
}

async fn eesd(nef: u16, key: &SigningKey) -> NfProcess {
    NfSpawn::new(EESD, "eesd-3044-eesd")
        .ready_when_logged("NextGCore EES ready")
        .spawn_async(|cmd, port, dir| {
            child_env(cmd);
            let (config, jwks) = (dir.join("ees.yaml"), dir.join("jwks.json"));
            let nef = format!("ees: {{ue_location: {{nef_uri: 'http://127.0.0.1:{nef}'}}}}\n");
            std::fs::write(&config, nef).unwrap();
            std::fs::write(&jwks, jwks_for(key, "k1").to_string()).unwrap();
            cmd.arg("-c").arg(&config);
            cmd.arg("--oauth2-jwks-file").arg(&jwks);
            cmd.args(["--sbi-addr", "127.0.0.1", "--sbi-port", &port.to_string()]);
        })
        .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_eas_gets_the_location_that_the_amf_reports_3044() {
    let nefd_bin = PathBuf::from(EESD).with_file_name("nextgcore-nefd");
    if !nefd_bin.exists() {
        eprintln!("SKIPPED: nextgcore-nefd is not built next to nextgcore-eesd");
        return;
    }
    let asked = Requests::default();
    let (_core, core_port) = core(asked.clone()).await;
    let nef = nefd(&nefd_bin, core_port).await;
    let key = SigningKey::from_slice(&[7; 32]).unwrap();
    let ees = eesd(nef.port(), &key).await;

    let client = SbiClient::new(SbiClientConfig::new("127.0.0.1", ees.port()));
    let post = async |who: &str, api: &str, operation: &str, body: Value| {
        let token = es256_access_token_for(&key, "k1", "EES", api, who);
        let request = SbiRequest::post(format!("/{api}/v1/{operation}"))
            .with_header("Authorization", format!("Bearer {token}"))
            .with_body(body.to_string(), "application/json");
        let answer = client.send_request(request).await.unwrap();
        let body = answer.http.content.as_deref().unwrap_or("null");
        (
            answer.status,
            serde_json::from_str(body).unwrap_or(Value::Null),
        )
    };
    let eas = json!({"easProf": {"easId": EAS, "endPt": {"fqdn": "eas"}}});
    let made = post("eas", "eees-easregistration", "registrations", eas).await;
    assert_eq!(made.0, 201, "{}", made.1);
    let fetch = json!({"ueId": UE});
    let early = post("eas", "eees-uelocation", "fetch", fetch.clone()).await;
    assert_eq!(early.0, 403, "it does not serve the UE yet");
    let eec = json!({
        "eecId": "eec-1",
        "ueId": UE,
        "acProfs": [{"acId": "ac-1", "eass": [{"easId": EAS}]}],
    });
    let made = post("eec", "eees-eecregistration", "registrations", eec).await;
    assert_eq!(made.0, 201, "{}", made.1);

    let logs = || format!("--- nefd\n{}\n--- eesd\n{}", nef.log(), ees.log());
    let (status, answer) = post("eas", "eees-uelocation", "fetch", fetch).await;
    assert_eq!(status, 200, "{answer}\n{}", logs());
    let place = answer["ueLocation"].to_string();
    assert!(place.contains("000001"), "the TAC: {place}");

    // Of two EASs, a discovery finds the one that serves the tracking area of the UE.
    const ROAD: &str = "road.3044.example.com";
    for (at, tac) in [("here", "000001"), ("there", "000002")] {
        let tai = json!({"plmnId": {"mcc": "001", "mnc": "01"}, "tac": tac});
        let area = json!({"topServAr": {"tais": [tai]}});
        let eas = json!({"easId": ROAD, "endPt": {"fqdn": at}, "svcArea": area});
        let eas = json!({"easProf": eas});
        let made = post("eas", "eees-easregistration", "registrations", eas).await;
        assert_eq!(made.0, 201, "{}", made.1);
    }
    let wanted = json!({
        "requestorId": {"eecId": "eec-1"},
        "ueId": UE,
        "easDiscoveryFilter": {"easChars": [{"easId": ROAD}]},
    });
    let operation = "eas-profiles/request-discovery";
    let (status, answer) = post("eec", "eees-easdiscovery", operation, wanted).await;
    assert_eq!(status, 200, "{answer}\n{}", logs());
    let found = answer["discoveredEas"].as_array().unwrap();
    assert_eq!(found.len(), 1, "{answer}");
    assert_eq!(found[0]["eas"]["endPt"]["fqdn"], "here");

    // Neither log has the number of the UE.
    assert!(!logs().contains("491700000001"), "{}", logs());
    let asked = asked.lock().unwrap().clone();
    let subscribes = asked
        .iter()
        .filter(|(m, p)| m == "POST" && p.contains("/namf-evts/"));
    assert_eq!(subscribes.count(), 2, "one for each question: {asked:?}");
}
