//! #3666: the callback URI of a consumer. Its scheme decides on TLS, and under the production
//! profile a subscription with an `http` one is refused.

use super::*;
use nextgcore_sbi::test_support::{
    run_in_production, the_profile_decides_on_http, the_scheme_decides_on_tls,
};
use serde_json::json;

#[tokio::test]
async fn the_scheme_of_the_callback_uri_decides_on_tls_3666() {
    the_scheme_decides_on_tls(|uri| async {
        let resource = data_mgmt::DataManagementSubsc {
            notif_uri: uri,
            ..Default::default()
        };
        let sub = context::DccfSubscription {
            id: "sub".to_string(),
            scope: Default::default(),
            resource,
            owner: None,
            transferred_by: None,
            consent: Default::default(),
        };
        send_to_consumer(sub, json!({}));
    })
    .await;
}

/// The text of the refusal of a subscription with `uri`.
fn refusal(uri: &str) -> Option<String> {
    let body = json!({
        "anaNotifCorrId": "c",
        "anaNotifUri": uri,
        "anaSub": { "eventSubscriptions": [{ "event": "NF_LOAD" }] },
    });
    let request = SbiRequest::post("/").with_body(body.to_string(), "application/json");
    let refused = parse_subsc(Collection::Analytics, &request).err()?;
    refused.http.content
}

#[test]
fn a_callback_uri_in_clear_is_admitted_in_dev_3666() {
    nextgcore_sbi::test_support::use_dev_profile();
    the_profile_decides_on_http(refusal);
}

#[test]
fn a_callback_uri_in_clear_is_refused_in_production_3666() {
    run_in_production("callback_uri_tests::in_production_3666");
}

#[test]
#[ignore = "a_callback_uri_in_clear_is_refused_in_production_3666 runs it"]
fn in_production_3666() {
    the_profile_decides_on_http(refusal);
}
