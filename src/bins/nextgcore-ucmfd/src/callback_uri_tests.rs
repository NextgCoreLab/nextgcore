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
        dispatch(Notification {
            uris: vec![uri],
            body: json!({}),
        });
    })
    .await;
}

/// The text of the refusal of a subscription with `uri`.
fn refusal(uri: &str) -> Option<String> {
    let mut ucmf = Ucmf::new(5, ModeOfOperation::B);
    let mut request = SbiRequest::post("/nucmf-uecm/v1/subscriptions");
    request.oauth2_subject = Some("aaaaaaaa-3666-4000-8000-000000000001".to_string());
    let request = request.with_body(
        json!({ "ucmfNotificationUri": uri }).to_string(),
        "application/json",
    );
    let answer = create_subscription(&mut ucmf, &request, Utc::now());
    answer.err()?.http.content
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
