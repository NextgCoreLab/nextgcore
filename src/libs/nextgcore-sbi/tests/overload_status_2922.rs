//! Overload control on status codes and message priority over real connections
//! (#2922, #2923).

use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nextgcore_sbi::client::SbiClient;
use nextgcore_sbi::error::SbiError;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::security::{set_sbi_profile_override, SbiProfile};
use nextgcore_sbi::test_support::sbi_server_on_free_port;

const PRIORITY: &str = "3gpp-Sbi-Message-Priority";

/// A producer that answers with `status`, and with `Retry-After` when given one.
async fn producer(
    status: Arc<AtomicU16>,
    retry_after: Option<&'static str>,
) -> (nextgcore_sbi::server::SbiServer, u16, Arc<AtomicUsize>) {
    set_sbi_profile_override(SbiProfile::Dev);
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = hits.clone();
    let (server, addr) = sbi_server_on_free_port(move |_req| {
        seen.fetch_add(1, Ordering::SeqCst);
        let status = status.load(Ordering::SeqCst);
        async move {
            let response = SbiResponse::with_status(status);
            match retry_after {
                Some(v) if status >= 400 => response.with_header("Retry-After", v),
                _ => response,
            }
        }
    })
    .await;
    (server, addr.port(), hits)
}

/// One request on a client of its own, as most NFs send them.
async fn ask(port: u16, priority: Option<&str>) -> Result<u16, SbiError> {
    let mut request = SbiRequest::get("/nudm-sdm/v2/shared-data");
    if let Some(p) = priority {
        request = request.with_header(PRIORITY, p);
    }
    SbiClient::with_host_port("127.0.0.1", port)
        .send_request(request)
        .await
        .map(|r| r.status)
}

#[tokio::test]
async fn a_producer_that_answers_503_gets_less_traffic_until_it_recovers() {
    let status = Arc::new(AtomicU16::new(503));
    let (server, port, hits) = producer(status.clone(), None).await;
    let mut refused = 0;
    for _ in 0..100 {
        match ask(port, None).await {
            Ok(answer) => assert_eq!(answer, 503),
            Err(SbiError::OverloadShed(_)) => refused += 1,
            Err(e) => panic!("{e}"),
        }
    }
    assert!(refused > 40, "only {refused} of 100 held back");
    assert_eq!(hits.load(Ordering::SeqCst), 100 - refused);

    status.store(204, Ordering::SeqCst);
    tokio::time::timeout(Duration::from_secs(60), async {
        let mut in_a_row = 0;
        while in_a_row < 50 {
            match ask(port, None).await {
                Ok(_) => in_a_row += 1,
                Err(_) => in_a_row = 0,
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the traffic comes back after the recovery");
    server.stop().await.expect("stop");
}

#[tokio::test]
async fn a_retry_after_is_kept_by_the_next_requests() {
    let status = Arc::new(AtomicU16::new(503));
    let (server, port, hits) = producer(status.clone(), Some("2")).await;
    assert_eq!(ask(port, None).await.expect("sent"), 503);
    status.store(200, Ordering::SeqCst);
    assert!(matches!(
        ask(port, None).await,
        Err(SbiError::OverloadShed(_))
    ));
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    // A priority request is not kept waiting, one with an invalid priority is.
    assert_eq!(ask(port, Some("8")).await.expect("sent"), 200);
    assert!(ask(port, Some("32")).await.is_err());
    // The operator's switch and another service are not affected.
    let other = SbiClient::with_host_port("127.0.0.1", port);
    let uecm = SbiRequest::get("/nudm-uecm/v1/x");
    assert_eq!(other.send_request(uecm).await.expect("sent").status, 200);
    let never = SbiClient::with_host_port("127.0.0.1", port).without_overload_shedding();
    let sdm = SbiRequest::get("/nudm-sdm/v2/shared-data");
    assert_eq!(never.send_request(sdm).await.expect("sent").status, 200);
    tokio::time::sleep(Duration::from_millis(2050)).await;
    assert_eq!(ask(port, None).await.expect("sent"), 200);
    server.stop().await.expect("stop");
}

#[tokio::test]
async fn an_alternate_is_preferred_to_holding_a_request_back() {
    let (busy, busy_port, busy_hits) = producer(Arc::new(AtomicU16::new(429)), Some("20")).await;
    let (free, free_port, free_hits) = producer(Arc::new(AtomicU16::new(200)), None).await;
    let client = SbiClient::with_host_port("127.0.0.1", busy_port)
        .with_alternate_targets([("127.0.0.1", free_port)]);
    let ask = || client.send_request(SbiRequest::get("/nudm-sdm/v2/shared-data"));
    assert_eq!(ask().await.expect("sent").status, 429);
    assert_eq!(ask().await.expect("sent").status, 200);
    assert_eq!(busy_hits.load(Ordering::SeqCst), 1);
    assert_eq!(free_hits.load(Ordering::SeqCst), 1);
    busy.stop().await.expect("stop");
    free.stop().await.expect("stop");
}

/// The priority of a request goes on to the requests its handler sends, unless the
/// handler states another one; an absent or invalid one is not invented.
#[tokio::test]
async fn a_caused_request_carries_the_priority_of_its_cause() {
    set_sbi_profile_override(SbiProfile::Dev);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let record = seen.clone();
    let (last, last_addr) = sbi_server_on_free_port(move |req: SbiRequest| {
        let priority = req.http.get_header(PRIORITY).cloned();
        record.lock().expect("seen").push(priority);
        async { SbiResponse::with_status(204) }
    })
    .await;
    let (middle, middle_addr) = sbi_server_on_free_port(move |_req| async move {
        let client = SbiClient::with_host_port("127.0.0.1", last_addr.port());
        for request in [
            SbiRequest::get("/nudr-dr/v2/x"),
            SbiRequest::get("/nudr-dr/v2/x").with_header(PRIORITY, "12"),
        ] {
            client.send_request(request).await.expect("sent");
        }
        SbiResponse::with_status(204)
    })
    .await;
    for stated in [Some("5"), None, Some("99")] {
        ask(middle_addr.port(), stated).await.expect("sent");
    }
    let of = |v: Option<&str>| v.map(str::to_string);
    assert_eq!(
        *seen.lock().expect("seen"),
        [
            of(Some("5")),
            of(Some("12")),
            None,
            of(Some("12")),
            None,
            of(Some("12"))
        ]
    );
    middle.stop().await.expect("stop");
    last.stop().await.expect("stop");
}
