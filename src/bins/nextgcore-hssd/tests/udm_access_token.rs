//! #3787: with access tokens the HSS presents one of the NRF to the UDM, for its Nudm_UECM.
//!
//! An integration test: the token client is the process's.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use nextgcore_hssd::udm_client::{self, Settings};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::oauth::{generate_es256_key, OAuth2Client};
use nextgcore_sbi::security::{set_sbi_profile_override, SbiProfile};
use nextgcore_sbi::test_support::oauth2::{
    bearer_requests, es256_access_token_for, oauth2_producer, TEST_NRF_KID,
};
use nextgcore_sbi::test_support::{poll_until, sbi_server_on_free_port};
use nextgcore_sbi::types::NfType;
use serde_json::json;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_hss_presents_an_access_token_3787() {
    set_sbi_profile_override(SbiProfile::Dev);
    let key = generate_es256_key();
    let answer = |_: &SbiRequest| SbiResponse::with_status(204);
    let (_udm, udm, seen) = oauth2_producer(&key, NfType::Udm, answer).await;
    let asked = Arc::<Mutex<Vec<String>>>::default();
    let kept = asked.clone();
    let nrf = move |request: SbiRequest| {
        let path = request.header.uri.clone();
        let form = request.http.content.clone().unwrap_or_default();
        let answer = if [
            OAuth2Client::TOKEN_PATH_BESPOKE,
            OAuth2Client::TOKEN_PATH_STANDARD,
        ]
        .contains(&path.as_str())
        {
            kept.lock().unwrap().push(form.clone());
            let of_udm = form.contains("targetNfType=UDM");
            let (aud, scope) = if of_udm {
                ("UDM", "nudm-uecm")
            } else {
                ("NRF", "nnrf-nfm nnrf-disc")
            };
            let token = es256_access_token_for(&key, TEST_NRF_KID, aud, scope, "hss");
            json!({ "access_token": token, "token_type": "Bearer", "expires_in": 3600 })
        } else {
            let service = json!({ "serviceName": "nudm-uecm", "nfServiceStatus": "REGISTERED",
                "ipEndPoints": [{ "ipv4Address": "127.0.0.1", "port": udm }] });
            json!({ "nfInstances": [{ "nfInstanceId": "udm", "nfType": "UDM",
                "nfStatus": "REGISTERED", "nfServices": [service] }] })
        };
        async move { SbiResponse::ok().with_json_body(&answer).expect("JSON") }
    };
    let (_nrf, nrf) = sbi_server_on_free_port(nrf).await;
    let client = udm_client::start(Settings {
        nrf_uri: format!("http://{nrf}"),
        require_oauth2: true,
        fqdn: "hss.example.org".to_string(),
    })
    .expect("the client");

    udm_client::registered_in_eps("001010000378702");
    let got = poll_until(
        Duration::from_secs(4),
        Duration::from_millis(10),
        || async {
            let path = "/registrations/amf-3gpp-access/dereg-amf";
            let bearers = bearer_requests(&seen, "POST", path);
            (bearers == 1).then_some(())
        },
    );
    got.await.expect("a request with a token");
    let asked = asked.lock().unwrap().clone();
    let of_udm: Vec<_> = asked
        .iter()
        .filter(|form| form.contains("targetNfType=UDM"))
        .collect();
    let [form] = of_udm[..] else {
        panic!("{asked:?}");
    };
    assert!(form.contains("nfType=HSS"), "{form}");
    assert!(form.contains("scope=nudm-uecm"), "{form}");
    tokio::task::spawn_blocking(|| client.stop()).await.unwrap();
}
