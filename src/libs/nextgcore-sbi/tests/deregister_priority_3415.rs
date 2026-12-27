//! #3415: an NF that stops deregisters although the NRF asked for a pause: the request has a
//! priority above the default (TS 29.500 §6.4.2.1, §6.8). In its own binary, because the NRF
//! URI is process-wide.

use std::sync::{Arc, Mutex};

use nextgcore_sbi::client::SbiClient;
use nextgcore_sbi::error::SbiError;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::message_priority::{stated_priority, DEFAULT_PRIORITY};
use nextgcore_sbi::test_support::sbi_server_on_free_port;

const ID: &str = "5e9b1c0a-3415-4f6a-8888-0123456789ab";

#[tokio::test]
async fn a_retry_after_does_not_hold_back_the_deregistration() {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = seen.clone();
    let (server, addr) = sbi_server_on_free_port(move |req: SbiRequest| {
        let method = req.header.method.clone();
        let response = match method.as_str() {
            "DELETE" => SbiResponse::with_status(204),
            _ => SbiResponse::with_status(503).with_header("Retry-After", "10"),
        };
        let priority = stated_priority(&req.http);
        sink.lock()
            .expect("seen")
            .push((method, req.header.uri.clone(), priority));
        async move { response }
    })
    .await;
    let path = format!("/nnrf-nfm/v1/nf-instances/{ID}");
    let get = || async {
        SbiClient::with_host_port("127.0.0.1", addr.port())
            .send_request(SbiRequest::get(&path))
            .await
    };
    assert_eq!(get().await.expect("an answer").status, 503);
    let held_back = get().await;
    assert!(
        matches!(held_back, Err(SbiError::OverloadShed(_))),
        "a request of the default priority waits: {held_back:?}"
    );

    nextgcore_sbi::context::global_context()
        .set_nrf_uri(format!("http://{addr}"))
        .await;
    nextgcore_sbi::heartbeat::deregister_nf(ID)
        .await
        .expect("deregistered");
    let seen = seen.lock().expect("seen").clone();
    let (method, uri, priority) = seen.last().expect("requests");
    assert_eq!((method.as_str(), uri), ("DELETE", &path));
    assert!(priority.is_some_and(|p| p < DEFAULT_PRIORITY), "{seen:?}");
    server.stop().await.expect("stop");
}
