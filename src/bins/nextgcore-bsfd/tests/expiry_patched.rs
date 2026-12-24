//! #3009: a binding goes at the `expiry` its PCF gave last. The event loop runs as in
//! the daemon, on a context of this test's own process.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use nextgcore_bsfd::context::{bsf_self, now_epoch};
use nextgcore_sbi::message::SbiRequest;

async fn register(ipv4: &str, expiry: &str) -> String {
    let body = serde_json::json!({
        "dnn": "internet", "snssai": {"sst": 1}, "ipv4Addr": ipv4,
        "pcfFqdn": "pcf.example.com", "expiry": expiry
    });
    let req = SbiRequest::post("/nbsf-management/v1/pcfBindings")
        .with_json_body(&body)
        .expect("body");
    let resp = nextgcore_bsfd::bsf_sbi_request_handler(req).await;
    assert_eq!(resp.status, 201, "{:?}", resp.http.content);
    let location = resp.http.get_header("location").expect("Location");
    location.rsplit('/').next().unwrap().to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_binding_goes_at_the_expiry_given_last_3009() {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    nextgcore_bsfd::test_support::init_context(16);
    let shutdown = Arc::new(AtomicBool::new(false));
    let loop_ = tokio::spawn(nextgcore_bsfd::test_support::run_event_loop(Arc::clone(
        &shutdown,
    )));

    let soon = nextgcore_sbi::datetime::epoch_to_rfc3339((now_epoch() + 2) as u64);
    let moved = register("10.30.9.31", &soon).await;
    let left = register("10.30.9.32", &soon).await;
    let mut req = SbiRequest::patch(format!("/nbsf-management/v1/pcfBindings/{moved}"));
    req.http
        .set_content(r#"{"expiry":"2099-01-01T00:00:00Z"}"#.to_string());
    let resp = nextgcore_bsfd::bsf_sbi_request_handler(req).await;
    assert_eq!(resp.status, 200, "{:?}", resp.http.content);

    let held = |id: &str| {
        let ctx = bsf_self();
        let ctx = ctx.read().unwrap();
        ctx.sess_find_by_binding_id(id).is_some()
    };
    assert!(held(&moved) && held(&left));
    for _ in 0..100 {
        if !held(&left) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(!held(&left), "its expiry has passed");
    // Well past the first expiry of the other one.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(held(&moved), "its expiry was moved to 2099");
    shutdown.store(true, Ordering::SeqCst);
    let _ = tokio::time::timeout(Duration::from_secs(5), loop_).await;
}
