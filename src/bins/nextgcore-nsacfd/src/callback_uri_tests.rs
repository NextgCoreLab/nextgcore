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
        let kind = nextgcore_sbi::callback::Callback::NNSACF_EAC;
        assert!(!deliver_notification(kind, uri, json!({})).await);
    })
    .await;
}

/// The text of the refusal of a subscription with `uri`.
fn refusal(uri: &str) -> Option<String> {
    let body = json!({
        "eventNotifyUri": uri,
        "nfId": "amf",
        "event": { "eventType": "NUM_OF_REGD_UES", "eventFilter": [{ "sst": 1 }] },
    });
    validate_subscription_doc(&body).err()?.http.content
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

/// The UEs of the request are counted, but the callback is not kept.
#[test]
fn an_eac_callback_in_clear_is_not_kept_in_production_3666() {
    run_in_production("callback_uri_tests::eac_in_production_3666");
}

#[tokio::test]
#[ignore = "an_eac_callback_in_clear_is_not_kept_in_production_3666 runs it"]
async fn eac_in_production_3666() {
    nsacf_context_init(64);
    let slice = context::SNssai::new(1, None);
    with_nsacf_context(|c| c.quota_add(slice, 10, 10));
    let amf = "aaaaaaaa-3666-4000-8000-000000000002";
    for (scheme, kept) in [("http", false), ("https", true)] {
        let body = json!({
            "nfId": amf,
            "eacNotificationUri": format!("{scheme}://amf.example/cb"),
            "ueACRequestInfo": [{
                "supi": "imsi-001010000003666",
                "anType": "3GPP_ACCESS",
                "acuOperationList": [{ "updateFlag": "INCREASE", "snssai": { "sst": 1 } }],
            }],
        });
        let mut request = SbiRequest::post("/nnsacf-nsac/v1/slices/ues")
            .with_body(body.to_string(), "application/json");
        request.oauth2_subject = Some(amf.to_string());
        assert_eq!(handle_ue_ac_update(&request).await.status, 204);
        let held = with_nsacf_context(|c| c.eac_subscription_exists(amf));
        assert_eq!(held, Some(kept), "{scheme}");
    }
}
