//! #4149: the `Location` of the 201 to an NFRegister is the whole URI of the NF instance. The
//! NRF takes a registration only from a client with a certificate, so this is https.

use nextgcore_sbi::client::SbiClient;
use nextgcore_sbi::message::SbiRequest;
use nextgcore_sbi::test_support::{DevPki, NfSpawn};
use serde_json::json;

const NF: &str = "41490000-0000-4000-8000-000000000001";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registered_nf_is_named_by_its_uri_4149() {
    let pki = DevPki::generate("41490000-0000-4000-8000-0000000000f0", &[("af", "AF", NF)]);
    let path = format!("/nnrf-nfm/v1/nf-instances/{NF}");
    // An https Location has no IP address, so without an advertised name it is the path.
    for advertised in [None, Some("nrf.example.org")] {
        let nrfd = NfSpawn::new(env!("CARGO_BIN_EXE_nextgcore-nrfd"), "nrfd-4149")
            .ready_when_accepting([127, 0, 0, 1].into())
            .spawn_async(|cmd, port, dir| {
                let host = advertised.map(|host| format!(", advertise: {host}"));
                let host = host.unwrap_or_default();
                let server = format!("[{{address: 127.0.0.1, port: {port}{host}}}]");
                let config = dir.join("nrf.yaml");
                let yaml = format!("nrf: {{sbi: {{server: {server}}}}}\n");
                std::fs::write(&config, yaml).expect("written");
                pki.nrf_server_env(cmd);
                cmd.arg("-c")
                    .arg(&config)
                    .env("NEXTGCORE_SBI_PROFILE", "dev")
                    .env("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
                    .env("NRF_METRICS_PORT", "0");
            })
            .await;
        let mut config = pki.nrf_client_config(nrfd.port());
        config.client_cert = Some(pki.file("af.crt"));
        config.client_key = Some(pki.file("af.key"));
        let client = SbiClient::new(config);
        let profile = json!({ "nfInstanceId": NF, "nfType": "AF", "nfStatus": "REGISTERED",
            "ipv4Addresses": ["192.0.2.1"] });
        let request = SbiRequest::put(&path).with_body(profile.to_string(), "application/json");
        let answer = client.send_request(request).await.expect("an answer");
        assert_eq!(answer.status, 201, "{:?}", answer.http.content);
        let root = advertised.map(|host| format!("https://{host}:{}", nrfd.port()));
        let location = format!("{}{path}", root.unwrap_or_default());
        assert_eq!(answer.http.get_header("Location"), Some(&location));
    }
}
