//! #2637: the daemon itself, under the `dev` SBI profile, verifies the access
//! token an AF presents against the keys of the NRF it is configured with
//! (`--nrf-uri`), and grants the AF on `nef.cell_location_afs` cell level by it.
//! The unit tests hand the route its keys; this one shows that startup does.

use std::net::{IpAddr, Ipv4Addr};

use nextgcore_sbi::client::SbiClient;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::oauth::{generate_es256_key, JwksCache};
use nextgcore_sbi::test_support::oauth2::{es256_access_token_for, jwks_for, TEST_NRF_KID};
use nextgcore_sbi::test_support::sbi_server_on_free_port;
use nextgcore_sbi::test_support::NfSpawn;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nefd_verifies_a_presented_token_with_its_nrfs_keys_2637() {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let sk = generate_es256_key();
    let jwks = jwks_for(&sk, TEST_NRF_KID);
    // An NRF that serves its keys and nothing else.
    let (_nrf, nrf) = sbi_server_on_free_port(move |req: SbiRequest| {
        let jwks = jwks.clone();
        async move {
            let path = req.header.uri.split('?').next().unwrap_or_default();
            if path == JwksCache::NRF_JWKS_PATH {
                SbiResponse::with_status(200).with_json_body(&jwks).unwrap()
            } else {
                SbiResponse::with_status(404)
            }
        }
    })
    .await;
    let nefd = tokio::task::spawn_blocking(move || {
        NfSpawn::new(env!("CARGO_BIN_EXE_nextgcore-nefd"), "nefd-2637")
            .ready_when_accepting(IpAddr::V4(Ipv4Addr::LOCALHOST))
            .spawn(|cmd, port, dir| {
                let config = dir.join("nef.yaml");
                std::fs::write(&config, "nef:\n  cell_location_afs: [af-cell]\n").unwrap();
                cmd.arg("-c")
                    .arg(config)
                    .args(["--sbi-addr", "127.0.0.1", "--sbi-port", &port.to_string()])
                    .args(["--nrf-uri", &format!("http://{nrf}")])
                    .env("NEXTGCORE_SBI_PROFILE", "dev")
                    .env("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
                    .env("NEF_METRICS_PORT", "0")
                    .env_remove("NEXTGCORE_SBI_OAUTH2_REQUIRE")
                    .env_remove("NEXTGCORE_SBI_ADVERTISE");
            })
    })
    .await
    .unwrap();

    let create = |bearer: Option<String>| {
        let client = SbiClient::with_host_port("127.0.0.1", nefd.port());
        let mut request = SbiRequest::post("/3gpp-monitoring-event/v1/af1/subscriptions")
            .with_json_body(&serde_json::json!({
                "monitoringType": "LOCATION_REPORTING", "monitorExpireTime": "2099-01-01T00:00:00Z",
                "notificationDestination": "http://127.0.0.1:9/n",
                "supi": "imsi-001010000000001",
                "accuracy": "CGI_ECGI",
            }))
            .unwrap();
        if let Some(bearer) = bearer {
            request = request.with_header("Authorization", format!("Bearer {bearer}"));
        }
        async move {
            let answer = client.send_request(request).await.expect("an answer");
            let body: serde_json::Value =
                serde_json::from_str(answer.http.content.as_deref().unwrap_or("null")).unwrap();
            (answer.status, body["accuracy"].clone())
        }
    };
    let token =
        |sk, sub| es256_access_token_for(sk, TEST_NRF_KID, "NEF", "nnef-eventexposure", sub);
    // No producer is configured, so a create is accepted with its leg deferred.
    assert_eq!(
        create(Some(token(&sk, "af-cell"))).await,
        (201, "CGI_ECGI".into())
    );
    assert_eq!(
        create(Some(token(&sk, "af-other"))).await,
        (201, "TA_RA".into())
    );
    assert_eq!(create(None).await, (201, "TA_RA".into()));
    let forged = token(&generate_es256_key(), "af-cell");
    assert_eq!(create(Some(forged)).await.0, 401);
}
