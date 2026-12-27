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
        let sent = post_event_notify(&uri, &Default::default()).await;
        assert!(sent.is_err(), "the consumer hangs up");
    })
    .await;
}

/// The text of the refusal of a subscription with `uri`.
fn refusal(uri: &str) -> Option<String> {
    let input = json!({
        "supi": "imsi-001010000003666",
        "ldrType": nlmf::ldr_type::MOTION,
        "ldrReference": "0a",
        "hgmlcCallBackURI": uri,
        "motionEventInfo": { "linearDistance": 10 },
    });
    let input = serde_json::from_value(input).expect("InputData");
    let refused = event_ldr::plan(&input, nlmf::ldr_type::MOTION).err()?;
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

/// A periodic location, asked for or taken over from another LMF.
#[test]
fn a_periodic_location_with_a_callback_in_clear_is_refused_in_production_3666() {
    run_in_production("callback_uri_tests::periodic_in_production_3666");
}

#[tokio::test]
#[ignore = "a_periodic_location_with_a_callback_in_clear_is_refused_in_production_3666 runs it"]
async fn periodic_in_production_3666() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    lmf_context_init(16);
    for (scheme, refused) in [("http", true), ("https", false)] {
        let body = json!({
            "amfId": "amf",
            "supi": "imsi-001010000003666",
            "ldrType": nlmf::ldr_type::PERIODIC,
            "ldrReference": "0b",
            "hgmlcCallBackURI": format!("{scheme}://gmlc.example/cb"),
            "periodicEventInfo": { "reportingAmount": 5, "reportingInterval": 60 },
            "eventReportMessage": {
                "eventClass": "SUPPLEMENTARY_SERVICES",
                "eventContent": {},
            },
        });
        let mut request = SbiRequest::post("/").with_body(body.to_string(), "application/json");
        request.peer_cert_nf_instance_id = Some("aaaaaaaa-3666-4000-8000-000000000003".into());
        request.peer_cert_nf_types = vec!["AMF".into()];
        let asked = handle_determine_location(&request).await;
        let taken_over = handle_location_context_transfer(&request).await;
        for answer in [asked, taken_over] {
            let text = answer.http.content.unwrap_or_default();
            let named = text.contains("hgmlcCallBackURI is not an https URI");
            assert_eq!(answer.status == 400 && named, refused, "{scheme}: {text}");
        }
    }
}
