//! #3666: the callback URI of a consumer. Its scheme decides on TLS, and under the production
//! profile a subscription with an `http` one is refused.

use super::*;
use nextgcore_sbi::test_support::{
    run_in_production, the_profile_decides_on_http, the_scheme_decides_on_tls,
};
use serde_json::json;

#[tokio::test]
async fn the_scheme_of_the_callback_uri_decides_on_tls_3666() {
    the_scheme_decides_on_tls(|uri| async move {
        dns_report::send(&uri, "context", json!({})).await;
    })
    .await;
}

/// The text of the refusal of a subscription with `uri`.
fn refusal(uri: &str) -> Option<String> {
    let body = json!({
        "ueIpv4Addr": "10.45.0.2",
        "dnn": "internet",
        "sNssai": { "sst": 1 },
        "notifyUri": uri,
        "dnsRules": { "r": {
            "dnsRuleId": "1",
            "precedence": 1,
            "dnsQueryMdtList": { "m": { "mdtId": "m", "fqdnPatternList": [{
                "stringMatchingRule": { "stringMatchingConditions": [
                    { "matchingOperator": "MATCH_ALL" }] },
            }] } },
            "actionList": { "a": { "applyAction": "DISCARD" } },
        } },
    });
    let refused = dns_rules::read_context(&body).err()?;
    assert!(refused.detail.contains("notifyUri"), "{}", refused.detail);
    Some(refused.detail)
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
