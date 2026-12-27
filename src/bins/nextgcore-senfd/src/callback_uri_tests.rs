//! #3666: the callback URI of a consumer. Its scheme decides on TLS, and under the production
//! profile a subscription with an `http` one is refused.

use super::*;
use nextgcore_sbi::test_support::{
    run_in_production, the_profile_decides_on_http, the_scheme_decides_on_tls,
};

#[tokio::test]
async fn the_scheme_of_the_callback_uri_decides_on_tls_3666() {
    let transport = notify::sbi_transport();
    the_scheme_decides_on_tls(|uri| {
        let sent = transport(uri, serde_json::json!({}));
        async { assert!(sent.await.is_err(), "the consumer hangs up") }
    })
    .await;
}

/// The text of the refusal of a subscription with `uri`.
fn refusal(uri: &str) -> Option<String> {
    let mut body = subscription::tests::s_p();
    body["notificationTargetAddress"] = uri.into();
    let refused = subscription::parse(&body, subscription::tests::NOW_S).err()?;
    assert_eq!(refused.pointer, "/notificationTargetAddress");
    Some(refused.reason)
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
