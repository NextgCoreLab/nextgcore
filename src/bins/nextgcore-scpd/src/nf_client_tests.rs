//! The SBI client of an NF that sends its requests through this SCP (`NEXTGCORE_SBI_SCP`,
//! #2931), against the real router. The producers are on the loopback.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use nextgcore_sbi::client::{SbiClient, SbiClientConfig};
use nextgcore_sbi::context::{global_context, NfInstance, NfService};
use nextgcore_sbi::error::SbiError;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::scp::Scps;
use nextgcore_sbi::security::SbiProfile;
use nextgcore_sbi::test_support::down_port;
use nextgcore_sbi::types::{NfType, SbiServiceType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::next_hop_tests::{scp, Peer};
use crate::proxy::{ScpProxy, ScpProxyConfig};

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

/// What the first producer does with a request.
#[derive(Clone, Copy, Debug, PartialEq)]
enum First {
    /// It is not there.
    Gone,
    /// It takes the request and never answers.
    Silent,
    /// It takes the request and closes the connection.
    Resets,
}

/// Takes a request with its header, and closes the connection. The number of requests.
async fn resetting_peer() -> (u16, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let took = Arc::new(AtomicUsize::new(0));
    let counted = took.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            // An empty SETTINGS frame, then whatever comes up to a HEADERS frame.
            let _ = stream.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await;
            let mut preface = [0; 24];
            let _ = stream.read_exact(&mut preface).await;
            let mut head = [0; 9];
            while stream.read_exact(&mut head).await.is_ok() {
                let length = u32::from_be_bytes([0, head[0], head[1], head[2]]);
                let mut payload = vec![0; length as usize];
                let _ = stream.read_exact(&mut payload).await;
                if head[3] == 1 {
                    counted.fetch_add(1, Ordering::SeqCst);
                    break;
                }
            }
        }
    });
    (port, took)
}

/// Two discovered producers. When the first one can have the request, nobody else gets it.
/// When it cannot be connected to, a GET goes to the second one, and a POST does not: this
/// answer of an SCP does not say that nothing was sent.
#[tokio::test]
async fn a_request_is_carried_out_once_2931() {
    for (first, method, resent) in [
        (First::Gone, "GET", true),
        (First::Gone, "POST", false),
        (First::Silent, "POST", false),
        (First::Silent, "GET", false),
        (First::Resets, "POST", false),
    ] {
        let case = format!("{first:?} {method}");
        let gone = down_port();
        let took = Arc::new(AtomicUsize::new(0));
        let counted = took.clone();
        let silent = crate::next_hop_tests::serve(move |_| {
            counted.fetch_add(1, Ordering::SeqCst);
            std::future::pending::<SbiResponse>()
        })
        .await;
        let (resetting, reset) = resetting_peer().await;
        let port = match first {
            First::Gone => gone.port(),
            First::Silent => silent.1,
            First::Resets => resetting,
        };
        let other = Peer::ok().await;

        // The SCP and the NF are two processes with a discovery cache each. Here they share
        // one, so it has the producers only while the NF looks.
        let found = vec![instance("first", port), instance("other", other.port)];
        let proxy = Arc::new(ScpProxy::new(ScpProxyConfig {
            own_fqdn: "scp1".to_string(),
            sbi_profile: SbiProfile::Dev,
            request_timeout: Duration::from_millis(300),
            ..ScpProxyConfig::default()
        }));
        let scp = crate::next_hop_tests::serve(move |request| {
            let (proxy, found) = (proxy.clone(), found.clone());
            async move {
                discovered(Vec::new()).await;
                let answer = proxy.handle(request).await;
                discovered(found).await;
                answer
            }
        })
        .await;

        let client = nf_client(&format!("http://127.0.0.1:{}", scp.1), port);
        let answer = client.send_request(of_method(method, CONTEXTS)).await;
        let times = took.load(Ordering::SeqCst) + reset.load(Ordering::SeqCst);
        assert_eq!(times, usize::from(first != First::Gone), "{case}");
        assert_eq!(other.take().len(), usize::from(resent), "{case}");
        let as_expected = match (&answer, first) {
            (Ok(answer), First::Gone) => resent && answer.status == 200,
            (Err(SbiError::TargetNotReached(_)), First::Gone) => !resent,
            (Err(SbiError::Timeout), First::Silent) => true,
            (Err(SbiError::SentButFailed(_)), First::Resets) => true,
            _ => false,
        };
        assert!(as_expected, "{case}: {answer:?}");
        discovered(Vec::new()).await;
    }
}

/// The SMFs that discovery found.
async fn discovered(found: Vec<NfInstance>) {
    global_context()
        .replace_nf_instances(NfType::Smf, found, Duration::from_secs(60))
        .await;
}

fn instance(id: &str, port: u16) -> NfInstance {
    let mut service = NfService::new("nsmf-pdusession", SbiServiceType::NsmfPdusession);
    service.ip_addresses = vec!["127.0.0.1".to_string()];
    service.port = port;
    let mut instance = NfInstance::new(id, NfType::Smf);
    instance.ipv4_addresses = vec!["127.0.0.1".to_string()];
    instance.services = vec![service];
    instance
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

fn of_method(method: &str, uri: &str) -> SbiRequest {
    let mut request = SbiRequest::get(uri);
    request.header.method = method.to_string();
    request
}
