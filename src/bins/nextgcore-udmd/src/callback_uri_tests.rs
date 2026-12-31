//! #3265: the callback URI of a consumer. Its scheme decides on TLS, and under the production
//! profile a subscription with an `http` one is refused.

use super::*;
use nextgcore_sbi::test_support::{run_in_production, FirstOctet};
use serde_json::{json, Value};

#[tokio::test]
async fn the_scheme_of_the_callback_uri_decides_on_tls_3265() {
    nextgcore_sbi::test_support::use_dev_profile();
    for (scheme, tls) in [("https", true), ("http", false)] {
        let consumer = FirstOctet::listen().await;
        let kind = nextgcore_sbi::callback::Callback::NUDM_SDM;
        let to = consumer.uri(scheme);
        let sent =
            crate::sbi_path::udm_sbi_send_callback_notification(kind, &to, None, &json!({})).await;
        assert!(sent.is_err(), "the consumer hangs up");
        assert_eq!(consumer.was_tls().await, tls, "{scheme}");
    }
}

#[test]
fn a_callback_uri_in_clear_is_refused_in_production_3265() {
    run_in_production("app::callback_uri_tests::in_production_3265");
}

#[tokio::test]
#[ignore = "a_callback_uri_in_clear_is_refused_in_production_3265 runs it"]
async fn in_production_3265() {
    udm_context_init(64, 64);
    let supi = "imsi-001010000003265";
    let with = |body: &Value| {
        let mut request = SbiRequest::post("/");
        request.http.content = Some(body.to_string());
        as_test_consumer(&request)
    };
    let refused_for_the_uri = |answer: SbiResponse| {
        let content = answer.http.content.unwrap_or_default();
        answer.status == 400
            && content.contains("MANDATORY_IE_INCORRECT")
            && content.contains("callbackReference is not an https URI")
    };
    let sdm = |uri: &str| {
        with(&json!({
            "nfInstanceId": "nf-1", "callbackReference": uri,
            "monitoredResourceUris": [format!("/nudm-sdm/v2/{supi}/am-data")],
        }))
    };
    let http = handle_sdm_subscribe(supi, &sdm("http://nf/cb")).await;
    assert!(refused_for_the_uri(http));
    let https = handle_sdm_subscribe(supi, &sdm("https://nf/cb")).await;
    assert!(!refused_for_the_uri(https));

    let events = json!({ "1": { "eventType": "LOSS_OF_CONNECTIVITY" } });
    let ee = |uri: &str| json!({ "callbackReference": uri, "monitoringConfigurations": events });
    let http = handle_ee_subscribe(supi, &with(&ee("http://nf/cb"))).await;
    assert!(refused_for_the_uri(http));
    let https = handle_ee_subscribe(supi, &with(&ee("https://nf/cb"))).await;
    assert!(!refused_for_the_uri(https));

    let raw = ee("https://nf/cb").to_string();
    let mut sub = UdmEeSubscription::for_ue(supi, "https://nf/cb", raw);
    sub.owner = Some(TEST_CONSUMER_1865.to_string());
    let id = sub.id.clone();
    let stored = |id: &str| {
        let ctx = udm_self();
        let found = ctx.read().unwrap().ee_subscription_find_by_id(id);
        found.expect("stored").callback_reference
    };
    udm_self().read().unwrap().ee_subscription_insert(sub);
    let to =
        |uri: &str| with(&json!([{ "op": "replace", "path": "/callbackReference", "value": uri }]));
    let http = handle_ee_modify(supi, &id, &to("http://nf/other")).await;
    assert!(refused_for_the_uri(http));
    assert_eq!(stored(&id), "https://nf/cb");
    let https = handle_ee_modify(supi, &id, &to("https://nf/other")).await;
    assert_eq!(https.status, 204);
    assert_eq!(stored(&id), "https://nf/other");
}
