//! With `NEXTGCORE_SBI_SCP_DISCOVERY=scp` the SCP finds the UDM of a UE (TS 29.500 §6.10.3),
//! and smsfd ends the subscription at the UDM that made it, as the answer names it. The NRF is
//! not asked for a UDM.

use nextgcore_sbi::client::{SbiClient, SbiClientConfig};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::test_support::{poll_until, sbi_server_on_free_port, NfSpawn};
use serde_json::json;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const SUPI: &str = "imsi-999700000000001";
const UDM: &str = "http://udm-b.invalid:81";

/// The NRF, and the SCP with the UDM behind it.
fn answer(request: &SbiRequest) -> SbiResponse {
    let path = request.header.uri.split('?').next().unwrap();
    let ok = |body: serde_json::Value| SbiResponse::ok().with_json_body(&body).unwrap();
    let response = match (request.header.method.as_str(), path) {
        (_, path) if path.starts_with("/nnrf-nfm/") => return ok(json!({"heartBeatTimer": 10})),
        ("PUT", _) => SbiResponse::with_status(201),
        ("GET", _) => ok(json!({"moSmsSubscribed": true, "mtSmsSubscribed": true})),
        ("POST", _) => {
            SbiResponse::with_status(201).with_header("Location", format!("{UDM}{path}/8"))
        }
        _ => SbiResponse::with_status(204),
    };
    response.with_header("3gpp-Sbi-Target-apiRoot", UDM)
}

#[tokio::test]
async fn the_scp_finds_the_udm_and_the_subscription_ends_where_it_was_made() {
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let sink = seen.clone();
    let (_peer, addr) = sbi_server_on_free_port(move |request: SbiRequest| {
        let header = |name: &str| request.http.get_header(name).cloned();
        let to = header("3gpp-Sbi-Target-apiRoot");
        let wanted = header("3gpp-Sbi-Discovery-target-nf-type");
        let of = header("3gpp-Sbi-Discovery-supi");
        let path = request.header.uri.split('?').next().unwrap();
        if !path.starts_with("/nnrf-nfm/") {
            assert!(
                to.is_some() || of.as_deref() == Some(SUPI),
                "{path}: {of:?}"
            );
            let last = path.rsplit('/').next().unwrap();
            let to = to.or(wanted).unwrap_or_default();
            let line = format!("{} {last} {to}", request.header.method);
            sink.lock().unwrap().push(line);
        }
        let answer = answer(&request);
        async move { answer }
    })
    .await;
    let uri = format!("http://{addr}");
    let dir = tempfile::tempdir().expect("a directory");
    let smsf = NfSpawn::new(env!("CARGO_BIN_EXE_nextgcore-smsfd"), "smsf-scp")
        .ready_when_logged("SBI server listening on")
        .spawn_async(|cmd, port, _| {
            cmd.env("NEXTGCORE_SBI_PROFILE", "dev")
                .env("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
                .env("SMSF_METRICS_PORT", "0")
                .env("NEXTGCORE_SBI_SCP", &uri)
                .env("NEXTGCORE_SBI_SCP_DISCOVERY", "scp")
                // Made at the start: the SCP needs assertions signed with it.
                .env(
                    "NEXTGCORE_SBI_CCA_SIGNING_KEY_FILE",
                    dir.path().join("cca.key"),
                )
                .args(["-c", "/nonexistent/smsf.yaml", "--sbi-addr", "127.0.0.1"])
                .args(["--service-centre", "+491700000000", "--nrf-uri", &uri])
                .args(["--sbi-port", &port.to_string()]);
        })
        .await;
    let client = SbiClient::new(SbiClientConfig::new("127.0.0.1", smsf.port()));
    let context = format!("/nsmsf-sms/v2/ue-contexts/{SUPI}");
    let body = json!({"supi": SUPI, "amfId": "a", "accessType": "3GPP_ACCESS"});
    let put = SbiRequest::put(&context).with_json_body(&body).unwrap();
    let made = client.send_request(put).await.expect("an answer");
    assert_eq!(made.status, 201, "{}", smsf.log());
    let gone = client.send_request(SbiRequest::delete(&context)).await;
    assert_eq!(gone.expect("an answer").status, 204);
    let wanted = [
        "PUT smsf-3gpp-access UDM".to_string(),
        "POST sdm-subscriptions UDM".to_string(),
        "GET sms-mng-data UDM".to_string(),
        format!("DELETE 8 {UDM}"),
        "DELETE smsf-3gpp-access UDM".to_string(),
    ];
    let all = poll_until(
        Duration::from_secs(5),
        Duration::from_millis(20),
        || async { (seen.lock().unwrap().len() >= wanted.len()).then_some(()) },
    );
    all.await;
    assert_eq!(*seen.lock().unwrap(), wanted);
}
