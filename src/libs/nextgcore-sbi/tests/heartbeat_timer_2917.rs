//! #2917: the NRF sets the time between two heartbeats, in its answer to the
//! registration and in any later one (TS 29.510 §5.2.2.3.2). In its own binary,
//! because the NRF URI is process-wide.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nextgcore_sbi::client::SbiClient;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::test_support::{poll_until, sbi_server_on_free_port};

const ID: &str = "5e9b1c0a-2917-4f6a-8888-0123456789ab";

/// The NRF returns 1 s at the registration, and 3 s with the third heartbeat. The
/// worker's own interval is 30 s, so only the NRF's values explain the pace.
#[tokio::test]
async fn heartbeats_follow_the_time_the_nrf_returns() {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let beats = Arc::new(Mutex::new(Vec::new()));
    let record = beats.clone();
    let (server, addr) = sbi_server_on_free_port(move |req: SbiRequest| {
        let answer = |timer: u64| {
            SbiResponse::with_status(200)
                .with_json_body(&serde_json::json!({ "heartBeatTimer": timer }))
                .expect("JSON")
        };
        let response = if req.header.method == "PUT" {
            answer(1)
        } else {
            let mut beats = record.lock().expect("beats");
            beats.push(Instant::now());
            match beats.len() {
                3 => answer(3),
                _ => SbiResponse::with_status(204),
            }
        };
        async { response }
    })
    .await;

    // As a daemon registers: with a client of its own.
    SbiClient::with_host_port("127.0.0.1", addr.port())
        .put_json(
            &format!("/nnrf-nfm/v1/nf-instances/{ID}"),
            &serde_json::json!({ "nfInstanceId": ID, "heartBeatTimer": 10 }),
        )
        .await
        .expect("registered");
    nextgcore_sbi::context::global_context()
        .set_nrf_uri(format!("http://{addr}"))
        .await;
    nextgcore_sbi::heartbeat::spawn_heartbeat_worker(ID.to_string(), 30);

    let seen = beats.clone();
    poll_until(Duration::from_secs(15), Duration::from_millis(20), || {
        let seen = seen.clone();
        async move { (seen.lock().expect("beats").len() >= 5).then_some(()) }
    })
    .await
    .expect("five heartbeats");
    let beats = beats.lock().expect("beats").clone();
    let gap = |i: usize| (beats[i + 1] - beats[i]).as_secs_f64();
    assert!((0.7..1.5).contains(&gap(0)), "{}", gap(0));
    assert!((0.7..1.5).contains(&gap(1)), "{}", gap(1));
    assert!((2.5..3.6).contains(&gap(2)), "{}", gap(2));
    assert!((2.5..3.6).contains(&gap(3)), "{}", gap(3));
    server.stop().await.expect("stop");
}
