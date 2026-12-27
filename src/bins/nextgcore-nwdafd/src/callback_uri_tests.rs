//! #3265: the callback URI of a consumer. Its scheme decides on TLS, and under the production
//! profile a subscription with an `http` one is refused.

use nextgcore_sbi::callback::{Callback, CallbackUri};
use nextgcore_sbi::test_support::{run_in_production, FirstOctet};
use serde_json::json;

/// A sender takes a [`CallbackUri`] and nothing else, so this holds for each of them.
#[tokio::test]
async fn the_scheme_of_the_callback_uri_decides_on_tls_3265() {
    nextgcore_sbi::test_support::use_dev_profile();
    for (scheme, tls) in [("https", true), ("http", false)] {
        let consumer = FirstOctet::listen().await;
        let to = CallbackUri::new(&consumer.uri(scheme)).expect("a callback URI");
        let client = crate::notification_dispatcher::callback_client(&to);
        let sent = client
            .notify_json(Callback::NNWDAF_EVENTS, to.path(), &json!({}))
            .await;
        assert!(sent.is_err(), "the consumer hangs up");
        assert_eq!(consumer.was_tls().await, tls, "{scheme}");
    }
}

#[test]
fn a_callback_uri_in_clear_is_refused_in_production_3265() {
    run_in_production("callback_uri_tests::in_production_3265");
    #[cfg(feature = "hfl")]
    run_in_production("fl::client::tests::a_notif_uri_in_clear_is_refused_in_production_3265");
}

#[test]
#[ignore = "a_callback_uri_in_clear_is_refused_in_production_3265 runs it"]
fn in_production_3265() {
    let events = |uri: &str| {
        let body = json!({ "notificationURI": uri, "eventSubscriptions": [{
            "event": "NF_LOAD", "notificationMethod": "PERIODIC", "repetitionPeriod": 5 }] });
        let request = nextgcore_sbi::SbiRequest::post("/").with_json_body(&body);
        let id = "s".to_string();
        crate::sbi_handler::parse_events_subscription(&request.unwrap(), id).map(|_| ())
    };
    events("https://nf/cb").expect("accepted");
    let (detail, cause) = events("http://nf/cb").unwrap_err();
    assert_eq!(cause, "MANDATORY_IE_INCORRECT");
    assert!(detail.contains("https"), "{detail}");

    let model = |uri: &str| {
        let body = json!({ "notifUri": uri, "mLEventSubscs": [{ "mLEvent": "NF_LOAD" }] });
        crate::ml_service::parse_ml_model_prov_subsc(&body).map(|_| ())
    };
    model("https://nf/cb").expect("accepted");
    assert!(model("http://nf/cb").unwrap_err().contains("https"));

    #[cfg(feature = "demo-d441e-model-retrain")]
    {
        let monitor = |uri: &str| {
            let body = json!({ "modelIds": [1], "notificationUri": uri, "notifCorrId": "c" });
            crate::model_monitor::parse_subscription(&body).map(|_| ())
        };
        monitor("https://nf/cb").expect("accepted");
        assert!(monitor("http://nf/cb").unwrap_err().contains("https"));
    }
}
