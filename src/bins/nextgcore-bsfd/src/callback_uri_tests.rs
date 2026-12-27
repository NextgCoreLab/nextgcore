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
        let sub = context::BsfSubscription {
            notif_uri: uri,
            ..Default::default()
        };
        send_notification(&sub, Vec::new()).await;
    })
    .await;
    the_scheme_decides_on_tls(|uri| {
        stale::ask(stale::Batch {
            kind: stale::Kind::PduSession,
            uri,
            ids: vec!["1".to_string()],
        })
    })
    .await;
}

/// The text of the refusal of a subscription with `uri`.
fn refusal(uri: &str) -> Option<String> {
    let body = json!({
        "events": ["PCF_PDU_SESSION_BINDING_REGISTRATION"],
        "notifUri": uri,
        "notifCorreId": "c",
        "supi": "imsi-001010000003666",
        "snssaiDnnPairs": { "dnn": "internet", "snssai": { "sst": 1 } },
    });
    let refused = parse_bsf_subscription("sub", &body.to_string()).err()?;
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

/// It is no subscription, so the binding is kept, and its PCF is not asked.
#[test]
fn a_clean_up_callback_in_clear_does_not_refuse_the_binding_3666() {
    assert!(refuse_clean_up_callback("http://pcf.example/cb").is_none());
    assert!(refuse_clean_up_callback("https://pcf.example/cb").is_none());
    assert!(refuse_clean_up_callback("pcf.example/cb").is_some());
}
