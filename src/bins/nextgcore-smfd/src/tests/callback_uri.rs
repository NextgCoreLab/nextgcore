//! #3265: the callback URI of a consumer. Its scheme decides on TLS, and under the production
//! profile a subscription with an `http` one is refused.

use nextgcore_sbi::test_support::{run_in_production, FirstOctet};

use super::*;

#[tokio::test]
async fn the_scheme_of_the_callback_uri_decides_on_tls_3265() {
    let state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&state);
    nextgcore_sbi::test_support::use_dev_profile();
    for (scheme, tls) in [("https", true), ("http", false)] {
        let consumer = FirstOctet::listen().await;
        let sent = event_exposure::post(&consumer.uri(scheme), "{}").await;
        assert!(sent.is_err(), "the consumer hangs up");
        assert_eq!(consumer.was_tls().await, tls, "event to {scheme}");

        let amf = FirstOctet::listen().await;
        send_sm_context_status_notification(Some(&amf.uri(scheme)), "RELEASED", None).await;
        assert_eq!(amf.was_tls().await, tls, "status to {scheme}");
    }
}

#[test]
fn a_callback_uri_in_clear_is_refused_in_production_3265() {
    run_in_production("tests::callback_uri::in_production_3265");
}

#[test]
#[ignore = "a_callback_uri_in_clear_is_refused_in_production_3265 runs it"]
fn in_production_3265() {
    let with = |uri: &str| {
        let body = serde_json::json!({
            "notifId": "n", "notifUri": uri, "anyUeInd": true,
            "eventSubs": [{ "event": "PDU_SES_REL" }],
        });
        event_exposure::parse_subscription(&body, "s".to_string())
    };
    assert!(with("https://nf/cb").is_ok());
    let refused = with("http://nf/cb").unwrap_err();
    assert_eq!(refused.cause(), "MANDATORY_IE_INCORRECT");
    assert!(refused.detail().contains("https"), "{}", refused.detail());
}
