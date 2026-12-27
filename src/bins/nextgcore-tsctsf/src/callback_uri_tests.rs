//! #3666: the callback URI of a consumer. Its scheme decides on TLS, and under the production
//! profile a subscription with an `http` one is refused.

use super::*;
use crate::context as ctx;
use nextgcore_sbi::test_support::{
    run_in_production, the_profile_decides_on_http, the_scheme_decides_on_tls,
};

#[tokio::test]
async fn the_scheme_of_the_callback_uri_decides_on_tls_3666() {
    the_scheme_decides_on_tls(|uri| async move {
        let kind = nextgcore_sbi::callback::Callback::NTSCTSF_ASTI;
        assert!(!post_notification(&uri, kind, "test", &serde_json::json!({})).await);
    })
    .await;
}

/// The text of the refusal of a subscription with `uri`.
fn refusal(uri: &str) -> Option<String> {
    let of = |checked: Result<(), ctx::IeError>| checked.err().map(|e| e.detail());
    let addr = uri.to_string();
    let config = ctx::TimeSyncExposureConfig {
        notification_target_addr: addr.clone(),
        up_node_id: "1".to_string(),
        ..Default::default()
    };
    let caps = ctx::CapsSubscription {
        notification_target_addr: addr.clone(),
        af_service_id: Some("af".to_string()),
        ..Default::default()
    };
    let asti = ctx::AstiConfig {
        af_id: "af".to_string(),
        supi: Some("imsi-001010000003666".to_string()),
        notification_target_addr: Some(addr.clone()),
        ..Default::default()
    };
    let session = ctx::QosTscSession {
        af_id: "af".to_string(),
        ue_ipv4: Some("10.45.0.2".to_string()),
        ext_app_id: Some("app".to_string()),
        qos_reference: Some("q".to_string()),
        notification_target_addr: Some(addr.clone()),
        ..Default::default()
    };
    let events = ctx::QosTscSubscription {
        notification_target_addr: addr,
        ..Default::default()
    };
    let config = of(config.validate());
    for other in [
        of(caps.validate()),
        of(asti.validate()),
        of(session.validate()),
        of(events.validate()),
    ] {
        assert_eq!(other, config, "all five are checked in the same way");
    }
    config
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
