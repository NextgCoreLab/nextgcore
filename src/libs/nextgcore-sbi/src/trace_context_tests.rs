//! Tests of [`super`], over real connections where a server or client takes part.

use super::*;
use crate::client::SbiClient;
use crate::message::{SbiRequest, SbiResponse};
use crate::message_priority::{served_priority, with_priority};
use crate::server::SbiServer;
use crate::test_support::sbi_server_on_free_port;
use std::sync::{Arc, Mutex};

const ID: &str = "0af7651916cd43dd8448eb211c80319c";
const SPAN: &str = "b7ad6b7169203331";

type Seen = Arc<Mutex<Vec<(String, String)>>>;

/// An NF that notes the path and the `traceparent` of each request.
async fn noting_nf() -> (SbiServer, u16, Seen) {
    let seen = Seen::default();
    let notes = seen.clone();
    let (server, addr) = sbi_server_on_free_port(move |request: SbiRequest| {
        let traceparent = request.http.get_header(TRACEPARENT).cloned();
        notes
            .lock()
            .unwrap()
            .push((request.header.uri, traceparent.unwrap_or_default()));
        async { SbiResponse::with_status(204) }
    })
    .await;
    (server, addr.port(), seen)
}

async fn get(port: u16, path: &str) {
    let answer = SbiClient::with_host_port("127.0.0.1", port)
        .send_request(SbiRequest::get(path))
        .await
        .expect("answer");
    assert_eq!(answer.status, 204);
}

async fn get_in_trace(port: u16, path: &str, traceparent: &str) {
    let answer = SbiClient::with_host_port("127.0.0.1", port)
        .send_request(SbiRequest::get(path).with_header(TRACEPARENT, traceparent))
        .await
        .expect("answer");
    assert_eq!(answer.status, 204);
}

/// The trace ID, span ID and flags of what `seen` has for `path`.
fn fields(seen: &Seen, path: &str) -> [String; 3] {
    let seen = seen.lock().unwrap();
    let (_, value) = seen
        .iter()
        .find(|(uri, _)| uri.ends_with(path))
        .unwrap_or_else(|| panic!("no {path} in {seen:?}"));
    assert!(Trace::parse(value).is_some(), "{path}: {value:?}");
    let f: Vec<_> = value.split('-').collect();
    [f[1].into(), f[2].into(), f[3].into()]
}

#[test]
fn a_traceparent_is_read_as_w3c_says() {
    let sampled = |v: &str| Trace::parse(v).map(|t| (hex::encode(t.id), t.sampled));
    let id = ID.to_string();
    assert_eq!(
        sampled(&format!("00-{ID}-{SPAN}-01")),
        Some((id.clone(), true))
    );
    assert_eq!(
        sampled(&format!(" 00-{ID}-{SPAN}-02 ")),
        Some((id.clone(), false))
    );
    // A later version can have more after the four fields.
    assert_eq!(sampled(&format!("cc-{ID}-{SPAN}-01-x")), Some((id, true)));
    let zero = "0".repeat(32);
    let upper = ID.to_uppercase();
    for bad in [
        String::new(),
        "no".into(),
        format!("00-{ID}-{SPAN}"),
        format!("00-{ID}-{SPAN}-01-x"),
        format!("ff-{ID}-{SPAN}-01"),
        format!("0-{ID}-{SPAN}-01"),
        format!("00-{zero}-{SPAN}-01"),
        format!("00-{upper}-{SPAN}-01"),
        format!("00-{ID}-0000000000000000-01"),
        format!("00-{}-{SPAN}-01", &ID[1..]),
        format!("00-{ID}-{SPAN}-0g"),
        // Two headers, as the server joins them.
        format!("00-{ID}-{SPAN}-01, 00-{ID}-{SPAN}-01"),
    ] {
        assert_eq!(sampled(&bad), None, "{bad:?}");
    }
}

/// #2932: two NFs in a row, each sending more than one request.
#[tokio::test]
async fn a_procedure_over_two_nfs_has_one_trace_id_2932() {
    let (last, last_port, seen) = noting_nf().await;
    let (middle, middle_addr) = sbi_server_on_free_port(move |_| async move {
        get(last_port, "/udr/1").await;
        get(last_port, "/udr/2").await;
        SbiResponse::with_status(204)
    })
    .await;
    let (first, first_addr) = sbi_server_on_free_port(move |_| async move {
        get(last_port, "/direct").await;
        get(middle_addr.port(), "/middle").await;
        SbiResponse::with_status(204)
    })
    .await;
    get_in_trace(first_addr.port(), "/a", &format!("00-{ID}-{SPAN}-00")).await;

    let all = ["/direct", "/udr/1", "/udr/2"].map(|p| fields(&seen, p));
    let mut spans = vec![SPAN.to_string()];
    for [id, span, flags] in all {
        assert_eq!((id.as_str(), flags.as_str()), (ID, "00"));
        assert!(!spans.contains(&span), "a span ID is used once");
        spans.push(span);
    }
    for server in [first, middle, last] {
        server.stop().await.expect("stop");
    }
}

/// A request without a valid `traceparent` starts one trace, not one for each request it causes.
#[tokio::test]
async fn a_request_without_a_trace_starts_one_2932() {
    let (last, port, seen) = noting_nf().await;
    let (nf, addr) = sbi_server_on_free_port(move |request: SbiRequest| async move {
        let path = request.header.uri.trim_start_matches('/').to_string();
        get(port, &format!("/{path}/1")).await;
        get(port, &format!("/{path}/2")).await;
        SbiResponse::with_status(204)
    })
    .await;
    get_in_trace(addr.port(), "/bad", "00-nonsense").await;
    get_in_trace(
        addr.port(),
        "/zero",
        &format!("00-{ID}-0000000000000000-01"),
    )
    .await;
    let ids = ["/bad", "/zero"].map(|p| {
        let one = fields(&seen, &format!("{p}/1"))[0].clone();
        assert_eq!(one, fields(&seen, &format!("{p}/2"))[0]);
        assert_ne!(one, ID);
        one
    });
    assert_ne!(ids[0], ids[1]);
    for server in [nf, last] {
        server.stop().await.expect("stop");
    }
}

/// #2932: a task that is handed the work goes on with its trace; any other has its own.
#[tokio::test]
async fn a_spawned_task_goes_on_when_it_is_handed_the_work_2932() {
    let (last, port, seen) = noting_nf().await;
    let (nf, addr) = sbi_server_on_free_port(move |_| async move {
        let handed = tokio::spawn(with_priority(served_priority(), async move {
            get(port, "/handed").await;
        }));
        let own = tokio::spawn(async move { get(port, "/own").await });
        handed.await.expect("handed");
        own.await.expect("own");
        SbiResponse::with_status(204)
    })
    .await;
    get_in_trace(addr.port(), "/a", &format!("00-{ID}-{SPAN}-01")).await;
    assert_eq!(fields(&seen, "/handed")[0], ID);
    assert_ne!(fields(&seen, "/own")[0], ID);
    for server in [nf, last] {
        server.stop().await.expect("stop");
    }
}

/// #2932: two requests served at the same time, on one connection, do not mix.
#[tokio::test]
async fn two_requests_at_the_same_time_do_not_mix_2932() {
    let (last, port, seen) = noting_nf().await;
    let both = Arc::new(tokio::sync::Barrier::new(2));
    let (nf, addr) = sbi_server_on_free_port(move |request: SbiRequest| {
        let both = both.clone();
        async move {
            let path = request.header.uri;
            // Neither sends before both are being served, and again between the two.
            both.wait().await;
            get(port, &format!("{path}/1")).await;
            both.wait().await;
            get(port, &format!("{path}/2")).await;
            SbiResponse::with_status(204)
        }
    })
    .await;
    let other = ID.replace('0', "1");
    let client = SbiClient::with_host_port("127.0.0.1", addr.port());
    let ask = |path: &str, id: &str| {
        client.send_request(
            SbiRequest::get(path).with_header(TRACEPARENT, format!("00-{id}-{SPAN}-01")),
        )
    };
    let (x, y) = tokio::time::timeout(std::time::Duration::from_secs(30), async {
        tokio::join!(ask("/x", ID), ask("/y", &other))
    })
    .await
    .expect("both are served at the same time");
    assert_eq!((x.unwrap().status, y.unwrap().status), (204, 204));
    for (path, id) in [
        ("/x/1", ID),
        ("/x/2", ID),
        ("/y/1", other.as_str()),
        ("/y/2", other.as_str()),
    ] {
        assert_eq!(fields(&seen, path)[0], id, "{path}");
    }
    for server in [nf, last] {
        server.stop().await.expect("stop");
    }
}

/// A procedure that the NF starts itself has one trace ID, work outside of any has a new one
/// for each request, and one that the caller set stays.
#[tokio::test]
async fn work_that_no_request_caused_2932() {
    let (last, port, seen) = noting_nf().await;
    with_priority(None, async {
        get(port, "/p/1").await;
        with_priority(Some(3), get(port, "/p/2")).await;
    })
    .await;
    get(port, "/q/1").await;
    get(port, "/q/2").await;
    let set = format!("00-{ID}-{SPAN}-01");
    with_priority(None, get_in_trace(port, "/set", &set)).await;

    let id = |path| fields(&seen, path)[0].clone();
    assert_eq!(id("/p/1"), id("/p/2"));
    assert_ne!(id("/q/1"), id("/q/2"));
    assert_ne!(id("/p/1"), id("/q/1"));
    assert_eq!(
        fields(&seen, "/set"),
        [ID, SPAN, "01"].map(str::to_string),
        "a caller's own value is left as it is"
    );
    last.stop().await.expect("stop");
}
