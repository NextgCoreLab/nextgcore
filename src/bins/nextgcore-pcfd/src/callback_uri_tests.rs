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
        let kind = nextgcore_sbi::callback::Callback::NPCF_AM_POLICY_UPDATE;
        let sent = sbi_path::send_notification_post(kind, &uri, "/update", &json!({})).await;
        assert!(sent.is_err(), "the consumer hangs up");
    })
    .await;
}

/// The text of the refusal of a subscription with `uri`.
fn refusal(uri: &str) -> Option<String> {
    let own = json!({ "events": [{ "event": "ACCESS_TYPE_CHANGE" }], "notifUri": uri });
    let of_the_app = app::refuse_events_subsc(&own).and_then(|r| r.http.content);
    let body = json!({ "eventSubs": ["AC_TY_CH"], "notifUri": uri, "notifId": "n" });
    let subscribed = npcf_eventexposure::parse_subsc(&body.to_string());
    let refused = subscribed.err().and_then(|r| r.http.content);
    let reason = |text: &Option<String>| text.as_ref().map(|t| t.contains("notifUri is not"));
    assert_eq!(reason(&of_the_app), reason(&refused));
    refused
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
