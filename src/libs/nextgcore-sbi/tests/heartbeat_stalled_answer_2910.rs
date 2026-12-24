//! #2910: the heartbeat worker is one loop. An NRF that starts an answer and then
//! goes quiet used to end all later heartbeats, so the NRF suspended a healthy NF.
//! In its own binary, because the NRF URI is process-wide.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nextgcore_sbi::test_support::{poll_until, sbi_server_on_free_port, stalling_peer};

/// The first connection is never read from (a deleted NRF pod), the second one gets
/// half an answer, the later ones reach an NRF that works.
#[tokio::test]
async fn the_worker_goes_on_after_lost_answers_and_sends_no_burst() {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let beats = Arc::new(Mutex::new(Vec::new()));
    let record = beats.clone();
    let (server, working) = sbi_server_on_free_port(move |_req| {
        record.lock().expect("beats").push(Instant::now());
        async { nextgcore_sbi::message::SbiResponse::with_status(204) }
    })
    .await;
    let (stalling, _) = stalling_peer(200, b"{").await;

    let front = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let nrf = front.local_addr().expect("address");
    tokio::spawn(async move {
        let mut silent = None;
        let mut taken = 0;
        while let Ok((mut stream, _)) = front.accept().await {
            taken += 1;
            if taken == 1 {
                silent = Some(stream);
                continue;
            }
            let next = if taken == 2 { stalling } else { working };
            tokio::spawn(async move {
                let mut to = tokio::net::TcpStream::connect(next).await.expect("dial");
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut to).await;
            });
        }
        drop(silent);
    });

    nextgcore_sbi::context::global_context()
        .set_nrf_uri(format!("http://{nrf}"))
        .await;
    nextgcore_sbi::heartbeat::spawn_heartbeat_worker(
        "5e9b1c0a-2910-4f6a-8888-0123456789ab".to_string(),
        1,
    );
    let seen = beats.clone();
    let three = poll_until(Duration::from_secs(40), Duration::from_millis(50), || {
        let seen = seen.clone();
        async move { (seen.lock().expect("beats").len() >= 3).then_some(()) }
    })
    .await;
    assert!(three.is_some(), "no heartbeats after the two lost ones");

    // About ten intervals were missed: they are not sent at once now. The first
    // beat after them is due at once, the others keep the interval.
    let beats = beats.lock().expect("beats").clone();
    let gap = beats[2] - beats[1];
    assert!(gap > Duration::from_millis(500), "a burst: {gap:?}");
    server.stop().await.expect("stop");
}
