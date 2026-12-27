//! #3528: at a UDR that requires access tokens the NRF asks for the group of a subscriber
//! with one of its own, and its log names no subscriber.
//!
//! An integration test: the token client and the `log` logger are the process's.

use std::sync::Mutex;

use nextgcore_nrfd::{nf_manager, sbi_path, subscriber_groups, DiscoveryQuery, NfProfile};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::oauth::generate_es256_key;
use nextgcore_sbi::security::{set_sbi_profile_override, SbiProfile};
use nextgcore_sbi::test_support::oauth2::{
    bearer_requests, oauth2_client_for, oauth2_producer, token_nrf,
};
use nextgcore_sbi::types::NfType;
use serde_json::json;

static LINES: Mutex<Vec<String>> = Mutex::new(Vec::new());

struct Capture;

impl log::Log for Capture {
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }
    fn log(&self, record: &log::Record) {
        let line = format!("{} {} {}", record.level(), record.target(), record.args());
        LINES.lock().unwrap().push(line);
    }
    fn flush(&self) {}
}

#[tokio::test]
async fn the_nrf_asks_with_its_token_and_logs_no_subscriber_3528() {
    log::set_logger(&Capture).unwrap();
    log::set_max_level(log::LevelFilter::Info);
    set_sbi_profile_override(SbiProfile::Dev);
    let key = generate_es256_key();
    let (_nrf, port) = token_nrf(key.clone()).await;
    sbi_path::set_oauth2_client(oauth2_client_for(port, NfType::Nrf));
    let udr = |request: &SbiRequest| match request.http.params["subscriberId"].as_str() {
        "imsi-999350000000001" => SbiResponse::with_status(200)
            .with_body(json!({"UDM": "a"}).to_string(), "application/json"),
        _ => SbiResponse::with_status(500),
    };
    let (_udr, port, seen) = oauth2_producer(&key, NfType::Udr, udr).await;
    let profile = json!({"nfInstanceId": "udr", "nfType": "UDR", "nfStatus": "REGISTERED",
        "nfServices": [{"serviceInstanceId": "1", "serviceName": "nudr-group-id-map",
            "scheme": "http", "nfServiceStatus": "REGISTERED",
            "versions": [{"apiVersionInUri": "v1", "apiFullVersion": "1.0.0"}],
            "ipEndPoints": [{"ipv4Address": "127.0.0.1", "port": port}]}]});
    let profile = NfProfile::from_json(&profile).unwrap();
    nf_manager().register(profile).unwrap();

    let found = [json!({"nfType": "UDM", "udmInfo": {"groupId": "b"}})];
    let ask = async |supi: &str| {
        let mut query = DiscoveryQuery {
            target_nf_type: "UDM".into(),
            supi: Some(supi.into()),
            ..Default::default()
        };
        subscriber_groups::add_to(&mut query, &found).await;
        query.supi_group
    };
    assert_eq!(ask("imsi-999350000000001").await.as_deref(), Some("a"));
    assert_eq!(ask("imsi-999350000000002").await, None);
    assert_eq!(bearer_requests(&seen, "GET", "/nf-group-ids"), 2);

    let lines = LINES.lock().unwrap();
    let warned = lines
        .iter()
        .any(|l| l.starts_with("WARN") && l.contains("answered 500"));
    assert!(warned, "{lines:?}");
    let named = lines.iter().find(|line| line.contains("99935"));
    assert_eq!(named, None);
}
