use super::*;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use std::sync::Arc;

fn notification(port: u16, n: usize) -> Notification {
    Notification {
        callback_uri: format!("http://127.0.0.1:{port}/n"),
        body: n.to_string(),
        event: "PDU_SES_EST",
    }
}

/// A consumer that answers `status` to its first `bad` requests and 204 afterwards.
async fn consumer(
    status: u16,
    bad: usize,
) -> (
    nextgcore_sbi::server::SbiServer,
    u16,
    Arc<Mutex<Vec<String>>>,
) {
    let seen: Arc<Mutex<Vec<String>>> = Default::default();
    let sink = seen.clone();
    let (srv, addr) =
        nextgcore_sbi::test_support::sbi_server_on_free_port(move |req: SbiRequest| {
            let sink = sink.clone();
            async move {
                let mut seen = sink.lock().unwrap();
                seen.push(req.http.content.unwrap_or_default());
                SbiResponse::with_status(if seen.len() <= bad { status } else { 204 })
            }
        })
        .await;
    (srv, addr.port(), seen)
}

/// The wait doubles and has a limit.
#[test]
fn the_wait_after_failures_grows_to_a_limit_2720() {
    assert_eq!(backoff(1), Duration::from_millis(20));
    assert_eq!(backoff(2), Duration::from_millis(40));
    assert_eq!(backoff(40), MAX_BACKOFF);
}

/// A failed notification is sent again before the next one, so the order holds. One the
/// consumer refuses is not sent again.
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn a_failed_notification_is_repeated_in_its_place_2720() {
    let _g = crate::event_exposure::lock_store();
    crate::event_exposure::clear_for_test();
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);

    let (srv, port, seen) = consumer(503, 2).await;
    for n in 0..3 {
        enqueue("s", notification(port, n), false);
    }
    settled().await;
    assert_eq!(*seen.lock().unwrap(), ["0", "0", "0", "1", "2"]);
    srv.stop().await.ok();

    let (srv, port, seen) = consumer(404, 1).await;
    for n in 0..2 {
        enqueue("s", notification(port, n), true);
    }
    settled().await;
    assert_eq!(*seen.lock().unwrap(), ["0", "1"]);
    assert!(
        with_queue("s", |_| ()).is_none(),
        "the last report was sent"
    );
    srv.stop().await.ok();
    crate::event_exposure::clear_for_test();
}

/// A notification is given up after its attempts, and the failures are remembered for
/// the next one. The number of waiting ones is limited, and a removed subscription has
/// none.
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn a_dead_consumer_has_a_bounded_queue_2720() {
    let _g = crate::event_exposure::lock_store();
    crate::event_exposure::clear_for_test();
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let (srv, port, seen) = consumer(500, usize::MAX).await;

    enqueue("s", notification(port, 0), false);
    settled().await;
    assert_eq!(seen.lock().unwrap().len(), MAX_ATTEMPTS as usize);
    assert_eq!(with_queue("s", |q| q.failures), Some(MAX_ATTEMPTS));

    for n in 1..=MAX_WAITING + 10 {
        enqueue("s", notification(port, n), false);
    }
    let waiting = with_queue("s", |q| {
        let first = q.waiting.front().map(|n| n.body.clone());
        (q.waiting.len(), first)
    });
    assert_eq!(waiting, Some((MAX_WAITING, Some("11".to_string()))));

    discard("s");
    let sent = seen.lock().unwrap().len();
    tokio::time::sleep(backoff(MAX_ATTEMPTS) * 2).await;
    assert!(
        seen.lock().unwrap().len() <= sent + 1,
        "nothing after the removal"
    );
    assert!(with_queue("s", |_| ()).is_none());
    srv.stop().await.ok();
    crate::event_exposure::clear_for_test();
}

/// Consumers that accept a connection and never answer do not hold up a healthy one:
/// neither one with many subscriptions, nor many whose attempts failed before.
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn silent_consumers_do_not_delay_a_healthy_one_2720() {
    let _g = crate::event_exposure::lock_store();
    crate::event_exposure::clear_for_test();
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    // The system accepts the connections; nothing reads them.
    let silent: Vec<_> = (0..10)
        .map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let port = |n: usize| silent[n].local_addr().unwrap().port();
    let (srv, healthy, seen) = consumer(204, 0).await;

    for (case, failed) in [("one consumer", false), ("failed before", true)] {
        for n in 0..100 {
            let sub = format!("silent-{n}");
            let target = if failed { port(n % 10) } else { port(0) };
            enqueue(&sub, notification(target, n), false);
            if failed {
                with_queue(&sub, |q| q.failures = 1);
            }
        }
        // The silent ones take their places first.
        tokio::time::sleep(Duration::from_millis(200)).await;
        seen.lock().unwrap().clear();
        enqueue("healthy", notification(healthy, 0), false);
        let start = std::time::Instant::now();
        while seen.lock().unwrap().is_empty() {
            assert!(
                start.elapsed() < Duration::from_secs(1),
                "{case}: the healthy consumer waits"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        for n in 0..100 {
            discard(&format!("silent-{n}"));
        }
        // What was in flight ends at the request timeout; the rest is not sent.
        let start = std::time::Instant::now();
        while TARGETS
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|t| !t.is_empty())
        {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "{case}: places still taken"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    srv.stop().await.ok();
    crate::event_exposure::clear_for_test();
}
