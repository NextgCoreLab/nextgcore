//! A server shows the application every `Via` that a client sends: it says that a request
//! was relayed (TS 29.500 Table 5.2.2.2-1).

use std::sync::{Arc, Mutex};

use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::test_support::sbi_server_on_free_port;

#[tokio::test]
async fn via_is_kept_whatever_bytes_it_has() {
    let seen = Arc::new(Mutex::new(None));
    let sink = seen.clone();
    let (server, addr) = sbi_server_on_free_port(move |request: SbiRequest| {
        *sink.lock().unwrap() = request.http.get_header("via").cloned();
        async { SbiResponse::with_status(204) }
    })
    .await;
    let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let (mut client, connection) = h2::client::handshake(tcp).await.expect("HTTP/2");
    tokio::spawn(connection);
    for (lines, want) in [
        (&[][..], None),
        (&[&b""[..]], Some("")),
        (&[b"2.0 a"], Some("2.0 a")),
        (&[b"2.0 a", b"", b"2.0 b"], Some("2.0 a, , 2.0 b")),
        (&[b"2.0 \xc3\xa9, 2.0 b"], Some("2.0 \u{e9}, 2.0 b")),
        (&[b"2.0 \xff", b"2.0 b"], Some("2.0 \u{fffd}, 2.0 b")),
    ] {
        let mut request =
            hyper::http::Request::get(format!("http://{addr}/nnrf-disc/v1/nf-instances"));
        for line in lines {
            let value = hyper::http::HeaderValue::from_bytes(line).expect("a header value");
            request = request.header("via", value);
        }
        client = client.ready().await.expect("ready");
        let (response, _) = client
            .send_request(request.body(()).expect("a request"), true)
            .expect("sent");
        assert_eq!(response.await.expect("an answer").status(), 204);
        assert_eq!(seen.lock().unwrap().take().as_deref(), want, "{lines:?}");
    }
    server.stop().await.expect("stop");
}
