//! #2910: the heartbeat worker is one loop. An NRF that starts an answer and then
//! goes quiet used to end all later heartbeats, so the NRF suspended a healthy NF.
//! In its own binary, because the NRF URI is process-wide.

use std::sync::atomic::Ordering;
use std::time::Duration;

#[tokio::test]
async fn the_worker_goes_on_after_a_stalled_answer() {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let (nrf, seen) = nextgcore_sbi::test_support::stalling_peer(200, b"{").await;
    nextgcore_sbi::context::global_context()
        .set_nrf_uri(format!("http://{nrf}"))
        .await;
    nextgcore_sbi::heartbeat::spawn_heartbeat_worker(
        "5e9b1c0a-2910-4f6a-8888-0123456789ab".to_string(),
        1,
    );
    let second = nextgcore_sbi::test_support::poll_until(
        Duration::from_secs(25),
        Duration::from_millis(50),
        || {
            let seen = seen.clone();
            async move { (seen.load(Ordering::SeqCst) >= 2).then_some(()) }
        },
    )
    .await;
    assert!(second.is_some(), "no heartbeat after the stalled one");
}
