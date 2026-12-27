//! The SBI client of an NF that sends its requests through this SCP (`NEXTGCORE_SBI_SCP`,
//! #2931), against the real router, with and without `NEXTGCORE_SBI_SCP_DISCOVERY`. The
//! producers are on the loopback.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use nextgcore_sbi::client::{SbiClient, SbiClientConfig};
use nextgcore_sbi::context::{global_context, NfInstance, NfService};
use nextgcore_sbi::delegated::{Factor, Producer, Wanted};
use nextgcore_sbi::error::SbiError;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::oauth::OAuth2Client;
use nextgcore_sbi::scp::Scps;
use nextgcore_sbi::security::SbiProfile;
use nextgcore_sbi::test_support::down_port;
use nextgcore_sbi::types::{NfType, SbiServiceType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::next_hop_tests::{scp, udm, Peer};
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

// ----------------------------------------------------------------------------
// Delegated discovery
// ----------------------------------------------------------------------------

const AMF: &str = "0a000000-0000-4000-8000-000000000001";
const REGISTRATIONS: &str = "/nudm-uecm/v1/registrations";

/// The requests that an NRF got, and the SCP that asks it.
struct Net {
    scp: (nextgcore_sbi::server::SbiServer, u16),
    _nrf: nextgcore_sbi::server::SbiServer,
    at_nrf: Arc<std::sync::Mutex<Vec<SbiRequest>>>,
}

impl Net {
    /// The NRF knows the UDMs on these ports, and gives a token.
    async fn with_udms(ports: &[u16]) -> Self {
        let profile = |(n, port): (usize, &u16)| {
            let more = serde_json::json!({"nfInstanceId": format!("udm-{n}"), "priority": n});
            udm(*port, more)
        };
        let udms: Vec<_> = ports.iter().enumerate().map(profile).collect();
        let found = serde_json::json!({"validityPeriod": 60, "nfInstances": udms}).to_string();
        let token = serde_json::json!({
            "access_token": "for-the-amf", "token_type": "Bearer", "expires_in": 300
        })
        .to_string();
        let at_nrf = Arc::new(std::sync::Mutex::new(Vec::new()));
        let kept = at_nrf.clone();
        let (nrf, port) = crate::next_hop_tests::serve(move |request: SbiRequest| {
            let body = match request.header.uri.as_str() {
                "/oauth2/token" => &token,
                _ => &found,
            };
            let answer = SbiResponse::ok().with_body(body.clone(), "application/json");
            kept.lock().unwrap().push(request);
            async move { answer }
        })
        .await;
        let proxy = Arc::new(ScpProxy::new(ScpProxyConfig {
            nrf_uri: Some(format!("http://127.0.0.1:{port}")),
            own_fqdn: "scp1".to_string(),
            sbi_profile: SbiProfile::Dev,
            ..ScpProxyConfig::default()
        }));
        let scp = crate::next_hop_tests::serve(move |request| {
            let proxy = proxy.clone();
            async move { proxy.handle(request).await }
        })
        .await;
        Self {
            scp,
            _nrf: nrf,
            at_nrf,
        }
    }

    /// The AMF, which leaves the discovery of a UDM to this SCP.
    fn amf(&self) -> SbiClient {
        let mut config = SbiClientConfig::new("producer.invalid", 0)
            .with_request_timeout(Duration::from_secs(5));
        let scp = format!("http://127.0.0.1:{}", self.scp.1);
        config.scps = Scps::parse(&scp, SbiProfile::Dev).expect("SCPs");
        let wanted = Wanted::new(NfType::Udm, SbiServiceType::NudmUecm)
            .with(Factor::Supi, "imsi-999700000000001");
        let key = p256::ecdsa::SigningKey::from_slice(&[9; 32]).unwrap();
        // Its own NRF is not there: only the SCP asks one.
        let oauth2 = OAuth2Client::new("http://127.0.0.1:1", AMF, NfType::Amf)
            .with_cca_signing_key(Arc::new(key));
        SbiClient::delegated_with(config, wanted).with_oauth2(Arc::new(oauth2), NfType::Udm)
    }
}

/// The whole way: the SCP discovers by what the NF said, requests the token with the NF's
/// assertion, and names the producer. The producer gets the token, not the assertion or the factors.
#[tokio::test]
async fn the_scp_finds_the_producer_and_the_token_2931() {
    let udm = Peer::ok().await;
    let net = Net::with_udms(&[down_port().port(), udm.port]).await;
    let answer = net
        .amf()
        .send_request(SbiRequest::post(REGISTRATIONS))
        .await;
    let answer = answer.expect("the UDM that is there answers");
    assert_eq!(answer.status, 200);
    let authority = format!("127.0.0.1:{}", udm.port);
    assert_eq!(answer.header.authority, Some(authority));

    let got = udm.one();
    let token = got.http.get_header("Authorization").map(String::as_str);
    assert_eq!(token, Some("Bearer for-the-amf"));
    for name in got
        .http
        .headers
        .keys()
        .map(|name| name.to_ascii_lowercase())
    {
        assert!(!name.starts_with("3gpp-sbi-discovery-"), "{name}");
    }
    // #3073: the assertion of the AMF is for the UDM too.
    assert!(got.http.get_header("3gpp-Sbi-Client-Credentials").is_some());

    let at_nrf = net.at_nrf.lock().unwrap();
    let at = |path: &str| at_nrf.iter().find(|r| r.header.uri.starts_with(path));
    let discovery = at("/nnrf-disc/").expect("a discovery");
    for (name, value) in [
        ("target-nf-type", "UDM"),
        ("service-names", "nudm-uecm"),
        ("requester-nf-type", "AMF"),
        ("requester-nf-instance-id", AMF),
        ("supi", "imsi-999700000000001"),
    ] {
        let asked = discovery.http.get_param(name).map(String::as_str);
        assert_eq!(asked, Some(value), "{name}");
    }
    let token = at("/oauth2/token").expect("a token request");
    let body = token.http.content.as_deref().unwrap_or_default();
    assert!(body.contains(&format!("nfInstanceId={AMF}")), "{body}");
    assert!(body.contains("&cca=ey"), "the assertion of the AMF: {body}");
}

/// The NF learns from each answer that makes a resource where that is, also when the first
/// producer is not there. An NF that is not told has made a resource that it cannot reach.
#[tokio::test]
async fn the_nf_is_told_where_its_resource_is_2931() {
    let made = SbiResponse::with_status(201);
    let elsewhere = "http://udm.example.org:8080/nudm-uecm/v1/registrations/7";
    for (location, host) in [
        (None, "127.0.0.1"),
        (Some("/nudm-uecm/v1/registrations/7"), "127.0.0.1"),
        // The producer says itself where it is.
        (Some(elsewhere), "udm.example.org"),
    ] {
        let mut answer = made.clone();
        if let Some(location) = location {
            answer = answer.with_header("Location", location);
        }
        let udm = Peer::start(answer).await;
        let port = if host == "127.0.0.1" { udm.port } else { 8080 };
        let net = Net::with_udms(&[down_port().port(), udm.port]).await;
        let request = SbiRequest::post(REGISTRATIONS);
        let answer = net.amf().send_request(request).await.expect("an answer");
        let wanted = Wanted::new(NfType::Udm, SbiServiceType::NudmUecm);
        let there = Producer::Delegated(wanted).of_answer(&answer);
        assert_eq!(there, Producer::At(host.to_string(), port), "{location:?}");
        let id = answer.http.producer_nf_instance_id();
        assert_eq!(id.as_deref(), Some("udm-1"), "{location:?}");
    }
}

/// No producer, and none that can be reached: each its own error, and no missing resource.
#[tokio::test]
async fn without_a_producer_the_nf_is_told_which_it_is_2931() {
    let request = || SbiRequest::post(REGISTRATIONS);
    let none = Net::with_udms(&[]).await;
    let error = none.amf().send_request(request()).await.expect_err("none");
    assert!(matches!(error, SbiError::NoProducer(_)), "{error}");

    let gone = Net::with_udms(&[down_port().port()]).await;
    let error = gone.amf().send_request(request()).await.expect_err("gone");
    assert!(matches!(error, SbiError::TargetNotReached(_)), "{error}");

    let udm = Peer::start(SbiResponse::with_status(404)).await;
    let there = Net::with_udms(&[udm.port]).await;
    let answer = there.amf().send_request(request()).await.expect("its own");
    assert_eq!(answer.status, 404);
}

/// A producer that asks for a pause gets one, and the NF learns that nothing was sent.
#[tokio::test]
async fn the_scp_holds_back_for_the_nf_2931() {
    let busy = SbiResponse::with_status(503).with_header("Retry-After", "7");
    let udm = Peer::start(busy).await;
    let net = Net::with_udms(&[udm.port]).await;
    let amf = net.amf();
    let first = amf.send_request(SbiRequest::post(REGISTRATIONS)).await;
    assert_eq!(first.expect("its own answer").status, 503);
    let second = amf.send_request(SbiRequest::post(REGISTRATIONS)).await;
    let error = second.expect_err("held back");
    assert!(matches!(error, SbiError::ServiceUnavailable(_)), "{error}");
    assert_eq!(udm.take().len(), 1);
}
