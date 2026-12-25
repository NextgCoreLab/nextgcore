//! The SBI client of an NF that sends its requests through this SCP (`NEXTGCORE_SBI_SCP`,
//! #2931), against the real router. The producers are on the loopback.

use std::time::Duration;

use nextgcore_sbi::client::{SbiClient, SbiClientConfig};
use nextgcore_sbi::error::SbiError;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::scp::Scps;
use nextgcore_sbi::security::SbiProfile;
use nextgcore_sbi::test_support::down_port;

use crate::next_hop_tests::{scp, Peer};

const CONTEXTS: &str = "/nsmf-pdusession/v1/sm-contexts";

/// The client of an NF for the producer on `port`.
fn nf_client(scps: &str, port: u16) -> SbiClient {
    let mut config = SbiClientConfig::new("127.0.0.1", port)
        .with_connect_timeout(Duration::from_secs(2))
        .with_request_timeout(Duration::from_secs(5));
    config.scps = Scps::parse(scps, SbiProfile::Dev).expect("SCPs");
    SbiClient::new(config)
}

fn via(request: &SbiRequest) -> Option<&str> {
    request.http.get_header("Via").map(String::as_str)
}

#[tokio::test]
async fn a_service_request_reaches_its_producer_2931() {
    let created = SbiResponse::with_status(201)
        .with_header("Location", format!("{CONTEXTS}/7"))
        .with_body("{\"a\":1}".to_string(), "application/json");
    let producer = Peer::start(created).await;
    let scp = scp("scp1", None, &[], None).await;
    let client = nf_client(&scp.uri(), producer.port);
    let request = SbiRequest::post(CONTEXTS)
        .with_param("x", "a b")
        .with_header("Authorization", "Bearer consumer")
        .with_body("{}".to_string(), "application/json");
    let answer = client.send_request(request).await.expect("an answer");
    assert_eq!(answer.status, 201);
    assert_eq!(answer.http.content.as_deref(), Some("{\"a\":1}"));

    let got = producer.one();
    assert_eq!(via(&got), Some("2.0 SCP-scp1"));
    assert_eq!(got.header.uri, CONTEXTS);
    assert_eq!(got.http.get_param("x").map(String::as_str), Some("a b"));
    assert_eq!(
        got.http.get_header("Authorization").map(String::as_str),
        Some("Bearer consumer"),
        "the token of the NF, for the producer"
    );
    assert!(got.http.target_apiroot().is_none());
}

#[tokio::test]
async fn a_notification_reaches_the_address_the_consumer_gave_2931() {
    let consumer = Peer::start(SbiResponse::with_status(204)).await;
    let scp = scp("scp1", None, &[], None).await;
    let client = nf_client(&scp.uri(), consumer.port);
    let notification = SbiRequest::post("/namf-callback/v1/sm-context-status/5")
        .with_header("3gpp-Sbi-Callback", "Nsmf_PDUSession_StatusNotify");
    let answer = client.send_request(notification).await.expect("an answer");
    assert_eq!(answer.status, 204);
    let got = consumer.one();
    assert_eq!(got.header.uri, "/namf-callback/v1/sm-context-status/5");
    assert!(got.http.callback().is_some());
}

/// The NF understands the answer of the SCP for a producer that is gone as one that it
/// could not connect to, on which it selects another one (`scp_tests` in the library).
#[tokio::test]
async fn a_producer_that_is_gone_behind_the_scp_is_noticed_2931() {
    let gone = down_port();
    let scp = scp("scp1", None, &[], None).await;
    let client = nf_client(&scp.uri(), gone.port());
    let error = client.send_request(SbiRequest::post(CONTEXTS)).await;
    let error = error.expect_err("not reached");
    assert!(matches!(error, SbiError::ConnectionError(_)), "{error}");
    assert!(error.to_string().contains(&scp.uri()), "{error}");
}

/// The first SCP is gone: the other one takes the requests.
#[tokio::test]
async fn the_loss_of_an_scp_is_survived_2931() {
    let producer = Peer::ok().await;
    let gone = down_port();
    let scp = scp("scp2", None, &[], None).await;
    let scps = format!("http://127.0.0.1:{},{}", gone.port(), scp.uri());
    let client = nf_client(&scps, producer.port);
    for _ in 0..3 {
        let answer = client.send_request(SbiRequest::post(CONTEXTS)).await;
        assert_eq!(answer.expect("an answer").status, 200);
    }
    let got = producer.take();
    assert_eq!(got.len(), 3, "each once");
    assert!(got.iter().all(|r| via(r) == Some("2.0 SCP-scp2")));
}
