//! What a consumer is told about its MBS session: every request goes through
//! `mbsmf_sbi_request_handler`, every notification is read at the consumer's own
//! SBI server.

use super::*;
use nextgcore_sbi::test_support::sbi_server_on_free_port;
use serde_json::{json, Value};
use tokio::sync::mpsc;

const SESSIONS: &str = "/nmbsmf-mbssession/v1/mbs-sessions";

/// A consumer's callback server: its `notifyUri` base and what it was sent, as
/// (path, body).
struct Consumer {
    _server: SbiServer,
    base: String,
    received: mpsc::UnboundedReceiver<(String, Value)>,
}

impl Consumer {
    async fn start() -> Self {
        let (tx, received) = mpsc::unbounded_channel();
        let (server, addr) = sbi_server_on_free_port(move |r: SbiRequest| {
            let tx = tx.clone();
            async move {
                let body = r.http.content.as_deref().unwrap_or("null");
                let _ = tx.send((
                    r.header.uri.clone(),
                    serde_json::from_str(body).unwrap_or_default(),
                ));
                SbiResponse::with_status(204)
            }
        })
        .await;
        Self {
            _server: server,
            base: format!("http://{addr}"),
            received,
        }
    }

    async fn next(&mut self) -> (String, Value) {
        tokio::time::timeout(Duration::from_secs(10), self.received.recv())
            .await
            .expect("a notification within 10 s")
            .expect("the callback server runs")
    }
}

fn tmgi(service: &str) -> Value {
    json!({ "mbsServiceId": service, "plmnId": { "mcc": "001", "mnc": "01" } })
}

async fn send(request: SbiRequest) -> SbiResponse {
    mbsmf_sbi_request_handler(as_test_consumer(request)).await
}

async fn post(path: &str, body: Value) -> SbiResponse {
    send(SbiRequest::post(path).with_body(body.to_string(), "application/json")).await
}

fn body_of(response: &SbiResponse) -> Value {
    serde_json::from_str(response.http.content.as_deref().unwrap_or("null")).expect("JSON")
}

fn location(response: &SbiResponse) -> String {
    response
        .http
        .get_header("location")
        .cloned()
        .expect("Location")
}

/// Create an MBS session and return its resource path.
async fn create_session(service: &str, service_type: &str) -> String {
    let rsp = post(
        SESSIONS,
        json!({ "mbsSession": { "mbsSessionId": { "tmgi": tmgi(service) },
                                "serviceType": service_type } }),
    )
    .await;
    assert_eq!(rsp.status, 201, "{:?}", rsp.http.content);
    location(&rsp)
}

/// #3111: the release of one broadcast session is told to the subscriber of that
/// session only.
#[tokio::test]
async fn a_release_is_reported_to_the_subscriber_of_that_session_only_3111() {
    mbsmf_context_init(256);
    let mut consumer = Consumer::start().await;
    let mut sessions = Vec::new();
    for service in ["31110a", "31110b"] {
        sessions.push(create_session(service, "BROADCAST").await);
        let rsp = post(
            &format!("{SESSIONS}/subscriptions"),
            json!({ "subscription": {
                // The other letter case names the same TMGI.
                "mbsSessionId": { "tmgi": tmgi(&service.to_uppercase()) },
                "eventList": [{ "eventType": "BROADCAST_DELIVERY_STATUS" }],
                "notifyUri": format!("{}/{service}", consumer.base),
                "notifyCorrelationId": service,
            } }),
        )
        .await;
        assert_eq!(rsp.status, 201, "{:?}", rsp.http.content);
    }

    // The second session goes first: anything sent to the first subscriber for
    // it would arrive before the notification of the first session's release.
    for (path, service) in [(&sessions[1], "31110b"), (&sessions[0], "31110a")] {
        assert_eq!(send(SbiRequest::delete(path.clone())).await.status, 204);
        let (uri, body) = consumer.next().await;
        assert_eq!(uri, format!("/{service}"));
        assert_eq!(body["eventList"]["notifyCorrelationId"], service);
        assert_eq!(
            body["eventList"]["eventReportList"][0]["broadcastDelStatus"],
            "TERMINATED"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(300), consumer.received.recv())
                .await
                .is_err(),
            "one release, one notification"
        );
    }
}

/// #3111: a subscription names its session (TS 29.571 Table 5.9.4.7-1).
#[tokio::test]
async fn a_subscription_without_a_session_is_refused_3111() {
    mbsmf_context_init(256);
    for (collection, event) in [
        ("subscriptions", "BROADCAST_DELIVERY_STATUS"),
        ("contexts/subscriptions", "SESSION_RELEASE"),
    ] {
        let mut subscription = json!({
            "nfcInstanceId": "aaaaaaaa-3111-4000-8000-000000000001",
            "mbsSessionId": {},
            "eventList": [{ "eventType": event }],
            "notifyUri": "http://127.0.0.1:1/never",
        });
        let path = format!("{SESSIONS}/{collection}");
        let rsp = post(&path, json!({ "subscription": subscription })).await;
        assert_eq!(rsp.status, 400, "{collection}, an empty mbsSessionId");
        subscription.as_object_mut().unwrap().remove("mbsSessionId");
        let rsp = post(&path, json!({ "subscription": subscription })).await;
        assert_eq!(rsp.status, 400, "{collection}, no mbsSessionId");
    }
}
