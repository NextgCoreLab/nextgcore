//! #2911 on the wire: what an [`SbiServer`] does with peers that stay quiet, are
//! slow, or hold too many connections.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::ConnectionLimits;
use crate::client::{SbiClient, SbiClientConfig};
use crate::message::{SbiRequest, SbiResponse};
use crate::server::{SbiServer, SbiServerConfig};

/// Longer than any limit set here, for waits that must end by themselves.
const PATIENCE: Duration = Duration::from_secs(20);
const SHORT: Duration = Duration::from_millis(300);
/// The client preface and an empty SETTINGS frame (RFC 9113 §3.4, §6.5).
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";

/// Limits that do nothing within a test, to shorten one at a time.
fn limits() -> ConnectionLimits {
    ConnectionLimits {
        handshake_timeout: Duration::from_secs(3600),
        request_body_timeout: Duration::from_secs(3600),
        ping_interval: Duration::from_secs(3600),
        ping_timeout: Duration::from_secs(3600),
        idle_timeout: None,
        max_connections: 100,
        max_connections_per_peer: None,
    }
}

/// A server with `limits` that answers 200 after `pause`, its address, and the
/// number of requests its handler has seen.
async fn server(
    limits: ConnectionLimits,
    tls: Option<(String, String)>,
    pause: Duration,
) -> (SbiServer, SocketAddr, Arc<AtomicUsize>) {
    let handled = Arc::new(AtomicUsize::new(0));
    let count = handled.clone();
    let (server, addr) = crate::test_support::sbi_server_on_free_port_with(
        |addr| {
            let mut config = SbiServerConfig::new(addr);
            if let Some((key, cert)) = tls {
                config = config.with_tls(key, cert);
            }
            config.connection_limits = limits;
            config
        },
        move |_req: SbiRequest| {
            count.fetch_add(1, Ordering::SeqCst);
            async move {
                tokio::time::sleep(pause).await;
                SbiResponse::with_status(200)
            }
        },
    )
    .await;
    (server, addr, handled)
}

fn self_signed() -> (tempfile::TempDir, (String, String)) {
    let key = rcgen::KeyPair::generate().expect("key");
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
        .expect("params")
        .self_signed(&key)
        .expect("certificate");
    let dir = tempfile::tempdir().expect("temp dir");
    let write = |name: &str, pem: String| {
        let path = dir.path().join(name);
        std::fs::write(&path, pem).expect("write");
        path.to_string_lossy().into_owned()
    };
    let files = (
        write("key.pem", key.serialize_pem()),
        write("cert.pem", cert.pem()),
    );
    (dir, files)
}

/// Connect, send `first`, and return what the server sends until it closes the
/// connection, which it must do by itself.
async fn until_closed(addr: SocketAddr, first: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream.write_all(first).await.expect("send");
    let mut got = Vec::new();
    let end = tokio::time::timeout(PATIENCE, stream.read_to_end(&mut got)).await;
    // A reset ends the connection as well as an EOF does.
    let _ = end.expect("the server closes the connection");
    got
}

/// A peer that opens a connection and stays quiet, or stops in the preface, does
/// not keep it, with or without TLS.
#[tokio::test]
async fn a_peer_that_never_opens_http2_is_dropped() {
    let mut limits = limits();
    limits.handshake_timeout = SHORT;
    let (_dir, files) = self_signed();
    for tls in [None, Some(files)] {
        let (server, addr, _) = server(limits, tls, Duration::ZERO).await;
        until_closed(addr, b"").await;
        until_closed(addr, &PREFACE[..10]).await;
        server.stop().await.expect("stop");
    }
}

/// Opening HTTP/2 in time is enough: the time-out is not one for the connection.
#[tokio::test]
async fn an_open_connection_outlives_the_handshake_time_out() {
    let mut limits = limits();
    limits.handshake_timeout = SHORT;
    let (server, addr, _) = server(limits, None, SHORT * 4).await;
    let mut sender = connect(addr).await.0;
    let answer = sender.send_request(request(addr, Full::default())).await;
    assert_eq!(answer.expect("answer").status(), 200);
    server.stop().await.expect("stop");
}

type Connection<B> = hyper::client::conn::http2::Connection<TokioIo<TcpStream>, B, TokioExecutor>;

async fn open<B>(addr: SocketAddr) -> (hyper::client::conn::http2::SendRequest<B>, Connection<B>)
where
    B: hyper::body::Body + Send + Unpin + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let stream = TcpStream::connect(addr).await.expect("connect");
    hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
        .await
        .expect("HTTP/2")
}

/// A client connection and the task that drives it.
async fn connect(
    addr: SocketAddr,
) -> (
    hyper::client::conn::http2::SendRequest<Full<Bytes>>,
    tokio::task::JoinHandle<Result<(), hyper::Error>>,
) {
    let (sender, conn) = open(addr).await;
    (sender, tokio::spawn(conn))
}

fn request<B>(addr: SocketAddr, body: B) -> hyper::Request<B> {
    hyper::Request::post(format!("http://{addr}/ntest/v1/x"))
        .header("content-type", "application/json")
        .body(body)
        .expect("request")
}

/// A connection without a request is closed with a GOAWAY that carries no error,
/// and dropped if the peer does not react to that.
#[tokio::test]
async fn an_idle_connection_is_closed() {
    let mut limits = limits();
    limits.idle_timeout = Some(SHORT);
    let (server, addr, _) = server(limits, None, Duration::ZERO).await;

    let (_sender, driver) = connect(addr).await;
    let ended = tokio::time::timeout(PATIENCE, driver).await;
    ended
        .expect("the server closes it")
        .expect("task")
        .expect("in order, without an error");

    let sent = until_closed(addr, PREFACE).await;
    let goaway = sent.windows(5).any(|w| w == [8, 7, 0, 0, 0]);
    assert!(goaway, "a GOAWAY of 8 bytes: {sent:?}");
    server.stop().await.expect("stop");
}

/// A request that takes longer than the idle time-out is answered.
#[tokio::test]
async fn a_long_request_is_not_idle() {
    let mut limits = limits();
    limits.idle_timeout = Some(SHORT);
    let (server, addr, _) = server(limits, None, SHORT * 5).await;
    let mut sender = connect(addr).await.0;
    let answer = sender.send_request(request(addr, Full::default())).await;
    assert_eq!(answer.expect("answer").status(), 200);
    server.stop().await.expect("stop");
}

/// The time-out for the body does not count the time the handler takes.
#[tokio::test]
async fn a_slow_handler_is_not_answered_408() {
    let mut limits = limits();
    limits.request_body_timeout = SHORT;
    let (server, addr, handled) = server(limits, None, SHORT * 5).await;
    let mut sender = connect(addr).await.0;
    let body = Full::new(Bytes::from_static(b"{}"));
    let answer = sender.send_request(request(addr, body)).await;
    assert_eq!(answer.expect("answer").status(), 200);
    assert_eq!(handled.load(Ordering::SeqCst), 1);
    server.stop().await.expect("stop");
}

/// Requests sent just when the server closes the idle connection are answered, each
/// handled once.
#[tokio::test]
async fn a_request_at_the_moment_of_the_idle_close_is_answered() {
    let mut limits = limits();
    limits.idle_timeout = Some(Duration::from_millis(30));
    let (server, addr, handled) = server(limits, None, Duration::ZERO).await;
    let client = SbiClient::new(SbiClientConfig::new("127.0.0.1", addr.port()).with_pool_size(1));
    for i in 0..150u64 {
        let answer = client
            .send_request(SbiRequest::patch("/ntest/v1/x").with_body("{}", "application/json"))
            .await
            .map(|r| r.status);
        assert!(matches!(answer, Ok(200)), "request {i}: {answer:?}");
        tokio::time::sleep(Duration::from_millis(25 + i % 11)).await;
    }
    assert_eq!(handled.load(Ordering::SeqCst), 150);
    server.stop().await.expect("stop");
}

/// A full listener still completes a TCP connection, which is all a `tcpSocket`
/// probe asks for, and closes it at once instead of leaving it unserved.
#[tokio::test]
async fn a_probe_succeeds_on_a_full_listener() {
    let mut limits = limits();
    limits.max_connections = 1;
    let (server, addr, _) = server(limits, None, Duration::ZERO).await;
    let (mut first, _driver) = connect(addr).await;
    let answer = first.send_request(request(addr, Full::default())).await;
    assert_eq!(answer.expect("answer").status(), 200);
    let started = std::time::Instant::now();
    assert!(until_closed(addr, b"").await.is_empty());
    assert!(started.elapsed() < Duration::from_secs(2), "closed at once");
    server.stop().await.expect("stop");
}

/// The SBI client goes on with a new connection after the server closed its idle
/// one.
#[tokio::test]
async fn a_pooled_client_goes_on_after_the_idle_close() {
    let mut limits = limits();
    limits.idle_timeout = Some(SHORT);
    let (server, addr, handled) = server(limits, None, Duration::ZERO).await;
    let client = SbiClient::new(SbiClientConfig::new("127.0.0.1", addr.port()).with_pool_size(1));
    for _ in 0..3 {
        let answer = client.get("/ntest/v1/x").await.expect("answer");
        assert_eq!(answer.status, 200);
        tokio::time::sleep(SHORT * 2).await;
    }
    assert_eq!(handled.load(Ordering::SeqCst), 3);
    server.stop().await.expect("stop");
}

/// A peer that opened HTTP/2 and then vanished does not answer the PING.
#[tokio::test]
async fn a_peer_that_does_not_answer_a_ping_is_dropped() {
    let mut limits = limits();
    limits.ping_interval = SHORT;
    limits.ping_timeout = SHORT;
    let (server, addr, _) = server(limits, None, Duration::ZERO).await;
    let sent = until_closed(addr, PREFACE).await;
    let ping = sent.windows(5).any(|w| w == [8, 6, 0, 0, 0]);
    assert!(ping, "a PING of 8 bytes: {sent:?}");

    // One that answers stays.
    let (mut sender, driver) = connect(addr).await;
    tokio::time::sleep(SHORT * 5).await;
    assert!(!driver.is_finished());
    let answer = sender.send_request(request(addr, Full::default())).await;
    assert_eq!(answer.expect("answer").status(), 200);
    server.stop().await.expect("stop");
}

/// A body that starts and does not go on.
struct Endless(Option<Bytes>);

impl hyper::body::Body for Endless {
    type Data = Bytes;
    type Error = std::convert::Infallible;
    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
        match self.0.take() {
            Some(b) => std::task::Poll::Ready(Some(Ok(hyper::body::Frame::data(b)))),
            None => std::task::Poll::Pending,
        }
    }
}

/// A request body that does not arrive in time is answered 408 and never reaches
/// the handler.
#[tokio::test]
async fn a_stalled_request_body_is_answered_408() {
    let mut limits = limits();
    limits.request_body_timeout = SHORT;
    let (server, addr, handled) = server(limits, None, Duration::ZERO).await;
    let (mut sender, conn) = open(addr).await;
    tokio::spawn(conn);
    let sent = sender.send_request(request(addr, Endless(Some(Bytes::from_static(b"{")))));
    let answer = tokio::time::timeout(PATIENCE, sent)
        .await
        .expect("answered in time")
        .expect("answer");
    assert_eq!(answer.status(), 408);
    assert_eq!(answer.headers()["content-type"], "application/problem+json");
    let body = answer.into_body().collect().await.expect("body").to_bytes();
    let problem: serde_json::Value = serde_json::from_slice(&body).expect("JSON");
    assert_eq!(problem["status"], 408);
    assert_eq!(handled.load(Ordering::SeqCst), 0);
    server.stop().await.expect("stop");
}

/// A connection over the limit for one address is closed, and counted; its place
/// comes free when one of the others ends.
#[tokio::test]
async fn a_connection_over_the_limit_is_closed() {
    use nextgcore_metrics::nf::{sbi_connection_refusals, SbiConnectionRefusal::Peer};

    let mut limits = limits();
    limits.max_connections = 2;
    let (server, addr, _) = server(limits, None, Duration::ZERO).await;
    let (mut first, driver) = connect(addr).await;
    let answer = first.send_request(request(addr, Full::default())).await;
    assert_eq!(answer.expect("answer").status(), 200);

    let before = sbi_connection_refusals(Peer);
    assert!(until_closed(addr, b"").await.is_empty(), "closed unserved");
    assert!(sbi_connection_refusals(Peer) > before);

    drop(first);
    let _ = driver.await;
    let served = crate::test_support::poll_until(PATIENCE, SHORT, || async {
        let client = SbiClient::with_host_port("127.0.0.1", addr.port());
        client.get("/ntest/v1/x").await.ok()
    })
    .await;
    assert_eq!(served.expect("the place came free").status, 200);
    server.stop().await.expect("stop");
}

/// `stop()` does not wait for peers that have not opened HTTP/2.
#[tokio::test]
async fn stop_does_not_wait_for_quiet_peers() {
    let (_dir, files) = self_signed();
    for tls in [None, Some(files)] {
        let (server, addr, _) = server(limits(), tls, Duration::ZERO).await;
        let quiet = TcpStream::connect(addr).await.expect("connect");
        // Accepted before the stop: the server serves connections in order.
        let _later = TcpStream::connect(addr).await.expect("connect");
        tokio::time::sleep(SHORT).await;
        let started = std::time::Instant::now();
        server.stop().await.expect("stop");
        assert!(started.elapsed() < Duration::from_secs(4), "{started:?}");
        drop(quiet);
    }
}
