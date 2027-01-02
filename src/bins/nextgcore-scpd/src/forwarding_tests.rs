//! What the SCP passes on to the next hop, and what it says of its attempts (#3071, #3073,
//! #3078), and which NRF it asks (#3079).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use nextgcore_sbi::client::{SbiClient, SbiClientConfig};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::security::SbiProfile;
use nextgcore_sbi::server::SbiServer;
use nextgcore_sbi::test_support::{down_port, SilentAddress};

use crate::next_hop::{NextHopScpYaml, NextHops, Plmn};
use crate::next_hop_tests::{all_through, cause, discovery, serve, udm, Peer};
use crate::proxy::{ScpProxy, ScpProxyConfig};

const TARGET: &str = "3gpp-Sbi-Target-apiRoot";
const TARGET_TYPE: &str = "3gpp-Sbi-Discovery-target-nf-type";
const CCA: &str = "3gpp-Sbi-Client-Credentials";
const HOPS: &str = "3gpp-Sbi-Max-Forward-Hops";
const RETRY_INFO: &str = "3gpp-Sbi-Retry-Info";
const RESPONSE_INFO: &str = "3gpp-Sbi-Response-Info";
const PRODUCER_ID: &str = "3gpp-Sbi-Producer-Id";
const NRF_URI: &str = "3gpp-Sbi-Nrf-Uri";
const PATH: &str = "/nudm-uecm/v1/registrations";
const FOREIGN: &str = "http://udm.5gc.mnc001.mcc001.3gppnetwork.org:8080";

const CONSUMER: &str = "a3c5a3a4-0000-4000-8000-000000003079";

fn proxy(config: ScpProxyConfig) -> ScpProxy {
    ScpProxy::new(ScpProxyConfig {
        sbi_profile: SbiProfile::Dev,
        connect_timeout: Duration::from_secs(2),
        request_timeout: Duration::from_secs(5),
        ..config
    })
}

fn with_hops(nrf: Option<&Peer>, sepp: Option<&Peer>, scps: &[NextHopScpYaml]) -> ScpProxy {
    let plmn = Plmn::parse("999:70").expect("a PLMN");
    let sepp = sepp.map(Peer::uri);
    let next_hops = NextHops::new(SbiProfile::Dev, vec![plmn], "scp", sepp.as_deref(), scps);
    proxy(ScpProxyConfig {
        nrf_uri: nrf.map(Peer::uri),
        next_hops: next_hops.expect("next hops"),
        ..ScpProxyConfig::default()
    })
}

fn with_nrf(nrf: &Peer) -> ScpProxy {
    with_hops(Some(nrf), None, &[])
}

/// An NRF with the UDMs `udm-0`, `udm-1`, … at these ports, to be tried in this order.
async fn nrf_with(ports: &[u16]) -> Peer {
    let profile = |(i, port): (usize, &u16)| {
        udm(
            *port,
            serde_json::json!({"nfInstanceId": format!("udm-{i}"), "priority": i + 1}),
        )
    };
    let profiles: Vec<_> = ports.iter().enumerate().map(profile).collect();
    Peer::nrf(profiles.into()).await
}

fn header<'a>(response: &'a SbiResponse, name: &str) -> Option<&'a str> {
    response.http.get_header(name).map(String::as_str)
}

fn received(request: &SbiRequest, name: &str) -> Option<String> {
    request.http.get_header(name).cloned()
}

fn cca(audience: serde_json::Value) -> String {
    cca_of("amf-1", audience)
}

fn cca_of(consumer: &str, audience: serde_json::Value) -> String {
    let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
    crate::access_token::test_token(&serde_json::json!({
        "sub": consumer, "iss": consumer, "aud": audience, "iat": now, "exp": now + 60
    }))
}

// ----------------------------------------------------------------------------
// #3073: the client credentials assertion
// ----------------------------------------------------------------------------

#[tokio::test]
async fn the_assertion_gets_to_the_producer_that_it_is_for_3073() {
    let producer = Peer::ok().await;
    let nrf = nrf_with(&[producer.port]).await;
    let scp = with_nrf(&nrf);
    for (audience, for_a_udm, for_any) in [
        (serde_json::json!(["NRF", "UDM"]), true, true),
        (serde_json::json!("udm"), true, true),
        (serde_json::json!("NRF"), false, false),
        (serde_json::json!(["NRF"]), false, false),
        (serde_json::json!(["NRF", "SMF"]), false, true),
        (serde_json::json!(null), false, false),
    ] {
        let cca = cca(audience.clone());
        let selected = discovery("UDM").with_header(CCA, &cca);
        let named = SbiRequest::post(PATH)
            .with_header(CCA, &cca)
            .with_header(TARGET, producer.uri());
        let named_with_type = named.clone().with_header(TARGET_TYPE, "UDM");
        for (request, expected) in [
            (selected, for_a_udm),
            (named_with_type, for_a_udm),
            // The SCP does not know what the producer is.
            (named, for_any),
        ] {
            // Such an assertion is not good enough for a discovery.
            let without_the_nrf = audience.is_null() || audience == "udm";
            if without_the_nrf && request.http.get_header(TARGET_TYPE).is_some() {
                continue;
            }
            let response = scp.handle(request).await;
            assert_eq!(response.status, 200, "{audience}");
            let got = received(&producer.one(), CCA);
            assert_eq!(got, expected.then(|| cca.clone()), "{audience}");
        }
    }
}

/// The way to the producer can be another SCP. A producer in another PLMN cannot verify the
/// assertion.
#[tokio::test]
async fn the_assertion_passes_an_scp_and_no_sepp_3073() {
    let (sepp, next) = (Peer::ok().await, Peer::ok().await);
    let nrf = nrf_with(&[9]).await;
    let for_both = cca(serde_json::json!(["NRF", "UDM"]));
    let for_the_nrf = cca(serde_json::json!("NRF"));

    let to_sepp = with_hops(None, Some(&sepp), &[]);
    let request = SbiRequest::post(PATH)
        .with_header(CCA, &for_both)
        .with_header(TARGET, FOREIGN);
    assert_eq!(to_sepp.handle(request).await.status, 200);
    assert_eq!(received(&sepp.one(), CCA), None);

    let to_scp = with_hops(Some(&nrf), None, &[all_through(next.uri(), false)]);
    for (cca, passes) in [(&for_both, true), (&for_the_nrf, false)] {
        let request = discovery("UDM").with_header(CCA, cca);
        assert_eq!(to_scp.handle(request).await.status, 200);
        assert_eq!(received(&next.one(), CCA), passes.then(|| cca.clone()));
    }
}

// ----------------------------------------------------------------------------
// #3078: sending again
// ----------------------------------------------------------------------------

#[tokio::test]
async fn a_request_without_retries_is_sent_once_3078() {
    let producer = Peer::ok().await;
    let down = down_port();
    let nrf = nrf_with(&[down.port(), producer.port]).await;
    let scp = with_nrf(&nrf);

    let once = || discovery("UDM").with_header(RETRY_INFO, "no-retries");
    let response = scp.handle(once()).await;
    assert_eq!(response.status, 504);
    assert_eq!(cause(&response), "TARGET_NF_NOT_REACHABLE");
    assert_eq!(
        header(&response, PRODUCER_ID),
        Some("nfinst=udm-0; nfservinst=s")
    );
    assert_eq!(header(&response, RESPONSE_INFO), None);
    assert!(producer.take().is_empty());

    // The target of the consumer is down: no other is looked for.
    nrf.take();
    let named = once().with_header(TARGET, format!("http://127.0.0.1:{}", down.port()));
    let response = with_nrf(&nrf).handle(named).await;
    assert_eq!(response.status, 504);
    assert_eq!(header(&response, PRODUCER_ID), None);
    assert!(nrf.take().is_empty() && producer.take().is_empty());

    // Without the header the next one gets it.
    assert_eq!(scp.handle(discovery("UDM")).await.status, 200);
    producer.one();
}

/// Nothing was sent to a producer whose circuit is open, so the next one has its one try.
#[tokio::test]
async fn an_open_circuit_is_no_attempt_3078() {
    let producer = Peer::ok().await;
    let down = down_port();
    let nrf = nrf_with(&[down.port(), producer.port]).await;
    let scp = proxy(ScpProxyConfig {
        nrf_uri: Some(nrf.uri()),
        circuit_failure_threshold: 1,
        ..ScpProxyConfig::default()
    });
    let once = || discovery("UDM").with_header(RETRY_INFO, "no-retries");
    assert_eq!(scp.handle(once()).await.status, 504);
    let response = scp.handle(once()).await;
    assert_eq!(response.status, 200);
    producer.one();
}

/// An SCP with a server, and a consumer that waits half a second for it.
async fn with_impatient_consumer(config: ScpProxyConfig) -> (SbiServer, SbiClient) {
    let scp = Arc::new(ScpProxy::new(ScpProxyConfig {
        sbi_profile: SbiProfile::Dev,
        connect_timeout: Duration::from_secs(1),
        ..config
    }));
    let (server, port) = serve(move |request| {
        let scp = scp.clone();
        async move { scp.handle(request).await }
    })
    .await;
    let config = SbiClientConfig::new("127.0.0.1", port);
    let consumer = SbiClient::new(config.with_request_timeout(Duration::from_millis(500)));
    (server, consumer)
}

/// #4135: a consumer that gives up before the SCP does. The SCP still finds out that the
/// producer cannot be reached, and the next request goes to another one.
#[tokio::test]
async fn a_dead_producer_is_noted_although_the_consumer_gave_up_4135() {
    let (silent, producer) = (SilentAddress::start().await, Peer::ok().await);
    let nrf = nrf_with(&[silent.port, producer.port]).await;
    let (_server, consumer) = with_impatient_consumer(ScpProxyConfig {
        nrf_uri: Some(nrf.uri()),
        circuit_failure_threshold: 2,
        ..ScpProxyConfig::default()
    })
    .await;
    let mut given_up = 0;
    while consumer.send_request(discovery("UDM")).await.is_err() {
        given_up += 1;
        assert!(given_up < 8, "the SCP does not learn of the dead producer");
        assert!(producer.take().is_empty());
        // Longer than the SCP takes to find out.
        tokio::time::sleep(Duration::from_millis(1500)).await;
    }
    assert_eq!(given_up, 2);
    producer.one();
}

/// #4135: a producer that can be reached and takes longer than the consumer waits is not down,
/// and it gets each request once.
#[tokio::test]
async fn a_slow_producer_is_not_noted_when_the_consumer_gave_up_4135() {
    let got = Arc::new(Mutex::new(0));
    let count = got.clone();
    let (_slow, slow) = serve(move |_| {
        *count.lock().unwrap() += 1;
        async {
            tokio::time::sleep(Duration::from_secs(3)).await;
            SbiResponse::ok()
        }
    })
    .await;
    let other = Peer::ok().await;
    let nrf = nrf_with(&[slow, other.port]).await;
    let (_server, consumer) = with_impatient_consumer(ScpProxyConfig {
        nrf_uri: Some(nrf.uri()),
        circuit_failure_threshold: 1,
        ..ScpProxyConfig::default()
    })
    .await;
    for n in 1..=3 {
        assert!(consumer.send_request(discovery("UDM")).await.is_err());
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(*got.lock().unwrap(), n);
    }
    assert!(other.take().is_empty());
}

/// #3647: a consumer that wants no retries learns which producer it was, also when the SCP
/// sends nothing: the circuit is open, or the producer asked for a pause.
#[tokio::test]
async fn a_producer_that_the_scp_holds_back_from_is_named_3647() {
    let once = || discovery("UDM").with_header(RETRY_INFO, "no-retries");
    let down = down_port();
    let busy = SbiResponse::with_status(503).with_header("Retry-After", "7");
    let busy = Peer::start(busy).await;
    for (port, sent) in [(down.port(), 0), (busy.port, 1)] {
        let nrf = nrf_with(&[port]).await;
        let scp = proxy(ScpProxyConfig {
            nrf_uri: Some(nrf.uri()),
            circuit_failure_threshold: if sent == 0 { 1 } else { 100 },
            ..ScpProxyConfig::default()
        });
        for _ in 0..2 {
            let response = scp.handle(once()).await;
            assert!(response.status >= 503, "{}", response.status);
            assert_eq!(
                header(&response, PRODUCER_ID),
                Some("nfinst=udm-0; nfservinst=s")
            );
        }
        let response = scp.handle(discovery("UDM")).await;
        assert_eq!(response.status, 503);
        assert_eq!(header(&response, PRODUCER_ID), None);
        assert_eq!(busy.take().len(), sent);
    }
}

/// #3647: the producer that the answer names is the one that the answer is about.
#[tokio::test]
async fn the_answer_and_the_name_are_of_one_producer_3647() {
    let once = || discovery("UDM").with_header(RETRY_INFO, "no-retries");
    let down = down_port();
    let busy = SbiResponse::with_status(503).with_header("Retry-After", "70");
    let busy = Peer::start(busy).await;
    let nrf = nrf_with(&[busy.port, down.port()]).await;
    let scp = proxy(ScpProxyConfig {
        nrf_uri: Some(nrf.uri()),
        circuit_failure_threshold: 1,
        ..ScpProxyConfig::default()
    });
    // The first asks for a pause, the second cannot be reached, and then none gets a request.
    for (status, udm, waits) in [(503, 0, true), (504, 1, false), (503, 0, true)] {
        let response = scp.handle(once()).await;
        assert_eq!(response.status, status);
        let id = format!("nfinst=udm-{udm}; nfservinst=s");
        assert_eq!(header(&response, PRODUCER_ID), Some(id.as_str()));
        assert_eq!(header(&response, "Retry-After").is_some(), waits);
    }
    assert_eq!(busy.take().len(), 1);
}

#[tokio::test]
async fn an_error_names_the_producers_that_were_tried_3078() {
    let (down, other) = (down_port(), down_port());
    let tried = "request-retransmitted=true; nfinst=udm-0; nfinst=udm-1";

    // None is there.
    let nrf = nrf_with(&[down.port(), other.port()]).await;
    let response = with_nrf(&nrf).handle(discovery("UDM")).await;
    assert_eq!(response.status, 504);
    assert_eq!(header(&response, RESPONSE_INFO), Some(tried));
    assert_eq!(header(&response, PRODUCER_ID), None);

    // One is, with an error or without.
    for (status, expected) in [(404, Some(tried)), (200, None)] {
        let producer = Peer::start(SbiResponse::with_status(status)).await;
        let nrf = nrf_with(&[down.port(), producer.port]).await;
        let response = with_nrf(&nrf).handle(discovery("UDM")).await;
        assert_eq!(response.status, status);
        assert_eq!(header(&response, RESPONSE_INFO), expected);

        // After the one that the consumer named.
        let nrf = nrf_with(&[producer.port]).await;
        let named =
            discovery("UDM").with_header(TARGET, format!("http://127.0.0.1:{}", down.port()));
        let response = with_nrf(&nrf).handle(named).await;
        assert_eq!(response.status, status);
        let expected = expected.map(|_| "request-retransmitted=true; nfinst=udm-0");
        assert_eq!(header(&response, RESPONSE_INFO), expected);
    }
}

/// An error of a producer that has the context now names that producer (§6.10.3.4).
#[tokio::test]
async fn an_error_with_a_transferred_context_names_the_producer_3078() {
    for (status, info, expected) in [
        (
            404,
            "context-transferred=true",
            Some("nfinst=udm-0; nfservinst=s"),
        ),
        (404, "context-transferred=false", None),
        (304, "context-transferred=true", None),
    ] {
        let answer = SbiResponse::with_status(status).with_header(RESPONSE_INFO, info);
        let producer = Peer::start(answer).await;
        let nrf = nrf_with(&[producer.port]).await;
        let response = with_nrf(&nrf).handle(discovery("UDM")).await;
        assert_eq!(header(&response, PRODUCER_ID), expected);
        assert_eq!(header(&response, RESPONSE_INFO), Some(info));
    }
}

/// An NRF that finds the UDM at `producer`, whose tokens are `<name>-1`, `<name>-2`, … .
struct TokenNrf {
    _server: SbiServer,
    uri: String,
    got: Arc<Mutex<Vec<String>>>,
}

impl TokenNrf {
    async fn start(name: &'static str, producer: u16) -> Self {
        let got = Arc::new(Mutex::new(Vec::<String>::new()));
        let kept = got.clone();
        let handler = move |request: SbiRequest| {
            let path = request.header.uri.clone();
            let mut kept = kept.lock().unwrap();
            kept.push(path.clone());
            let answer = if path == "/oauth2/token" {
                let count = kept.iter().filter(|p| **p == path).count();
                serde_json::json!({
                    "access_token": format!("{name}-{count}"), "token_type": "Bearer",
                    "expires_in": 3600
                })
            } else {
                serde_json::json!({
                    "validityPeriod": 60, "nfInstances": [udm(producer, serde_json::json!({}))]
                })
            };
            drop(kept);
            async move { SbiResponse::ok().with_body(answer.to_string(), "application/json") }
        };
        let (server, port) = serve(handler).await;
        Self {
            _server: server,
            uri: format!("http://127.0.0.1:{port}"),
            got,
        }
    }

    /// The paths asked since the last look.
    fn take(&self) -> Vec<String> {
        std::mem::take(&mut self.got.lock().unwrap())
    }
}

/// A request of an AMF that its certificate names, for which the SCP requests the token.
fn without_token() -> SbiRequest {
    let mut request =
        discovery("UDM").with_header("3gpp-Sbi-Discovery-requester-nf-instance-id", CONSUMER);
    let headers = &mut request.http.headers;
    headers.retain(|name, _| !name.eq_ignore_ascii_case("Authorization"));
    request.peer_cert_nf_instance_id = Some(CONSUMER.to_string());
    request.peer_cert_nf_types = vec!["AMF".to_string()];
    request
}

/// This SCP requests the token, so the next one needs no assertion for it.
#[tokio::test]
async fn an_scp_that_selects_gets_the_token_or_the_assertion_3073() {
    let next = Peer::ok().await;
    let nrf = TokenNrf::start("t", 9).await;
    let scp = proxy(ScpProxyConfig {
        nrf_uri: Some(nrf.uri.clone()),
        next_hops: NextHops::new(
            SbiProfile::Dev,
            Vec::new(),
            "scp",
            None,
            &[all_through(next.uri(), true)],
        )
        .expect("next hops"),
        ..ScpProxyConfig::default()
    });
    for (audience, passes) in [("NRF", false), ("UDM", true)] {
        let assertion = cca_of(CONSUMER, serde_json::json!(["NRF", audience]));
        let request = without_token().with_header(CCA, &assertion);
        assert_eq!(scp.handle(request).await.status, 200);
        let got = next.one();
        assert_eq!(received(&got, CCA), passes.then_some(assertion));
        let token = received(&got, "Authorization");
        assert_eq!(token.as_deref(), Some("Bearer t-1"));
    }
}

/// After a refused token the request is sent again with a new one, unless the consumer or
/// the producer wants none. The refused token is not used again in any case.
#[tokio::test]
async fn a_refused_token_is_no_reason_to_send_again_3078() {
    for (retry_info, response_info, sent) in [
        (None, None, 2),
        (Some("no-retries"), None, 1),
        (None, Some("no-retry=true"), 1),
        (None, Some("no-retry=false"), 2),
    ] {
        let mut answer = SbiResponse::with_status(401).with_header("WWW-Authenticate", "Bearer");
        if let Some(info) = response_info {
            answer = answer.with_header(RESPONSE_INFO, info);
        }
        let producer = Peer::start(answer).await;
        let nrf = TokenNrf::start("t", producer.port).await;
        let scp = proxy(ScpProxyConfig {
            nrf_uri: Some(nrf.uri.clone()),
            ..ScpProxyConfig::default()
        });
        let mut request = without_token();
        if let Some(info) = retry_info {
            request = request.with_header(RETRY_INFO, info);
        }
        let case = format!("{retry_info:?} {response_info:?}");
        assert_eq!(scp.handle(request.clone()).await.status, 401, "{case}");
        let tokens = |requests: Vec<SbiRequest>| -> Vec<_> {
            let token = |r: &SbiRequest| received(r, "Authorization").unwrap_or_default();
            requests.iter().map(token).collect()
        };
        let expected: Vec<_> = (1..=sent).map(|i| format!("Bearer t-{i}")).collect();
        assert_eq!(tokens(producer.take()), expected, "{case}");
        let asked = nrf.got.lock().unwrap().len();
        assert_eq!(asked, 1 + sent, "{case}: a discovery and the tokens");

        if sent == 1 {
            scp.handle(request).await;
            assert_eq!(tokens(producer.take()), ["Bearer t-2"], "{case}");
        }
    }
}

// ----------------------------------------------------------------------------
// #3079: the NRF that the consumer names
// ----------------------------------------------------------------------------

#[tokio::test]
async fn the_named_nrf_gives_the_producer_and_the_token_3079() {
    let (first, second) = (Peer::ok().await, Peer::ok().await);
    let own = TokenNrf::start("own", first.port).await;
    let other = TokenNrf::start("other", second.port).await;
    let scp = proxy(ScpProxyConfig {
        nrf_uri: Some(own.uri.clone()),
        other_nrf_uris: vec![other.uri.clone()],
        ..ScpProxyConfig::default()
    });
    let both = format!(
        r#"nnrf-disc: "{0}/nnrf-disc/v1"; nnrf-oauth2: "{0}/oauth2""#,
        other.uri
    );
    let asked = ["/nnrf-disc/v1/nf-instances", "/oauth2/token"];
    let token = |peer: &Peer| received(&peer.one(), "Authorization");

    let named = || without_token().with_header(NRF_URI, &both);
    assert_eq!(scp.handle(named()).await.status, 200);
    assert_eq!(token(&second).as_deref(), Some("Bearer other-1"));
    assert_eq!(other.take(), asked);
    assert!(own.take().is_empty());

    // What the one NRF said is not used for the other.
    assert_eq!(scp.handle(without_token()).await.status, 200);
    assert_eq!(token(&first).as_deref(), Some("Bearer own-1"));
    assert_eq!(own.take(), asked);

    // But again for the same one.
    assert_eq!(scp.handle(named()).await.status, 200);
    assert_eq!(token(&second).as_deref(), Some("Bearer other-1"));
    assert_eq!(scp.handle(without_token()).await.status, 200);
    assert_eq!(token(&first).as_deref(), Some("Bearer own-1"));
    assert!(own.take().is_empty() && other.take().is_empty());

    // The notification to a default subscription is also for the NRF that is named.
    let notification = SbiRequest::post("/scp-default-sub-notify-uri")
        .with_header(TARGET_TYPE, "AMF")
        .with_header("3gpp-Sbi-Discovery-requester-nf-type", "UDM")
        .with_header("3gpp-Sbi-Callback", "Nudm_SDM_Notification")
        .with_header(
            "3gpp-Sbi-Discovery-notification-type",
            "DATA_CHANGE_NOTIFICATION",
        )
        .with_header(NRF_URI, &both);
    scp.handle(notification).await;
    assert_eq!(other.take(), asked[..1]);
    assert!(own.take().is_empty());
}

#[tokio::test]
async fn an_nrf_that_is_not_configured_is_not_asked_3079() {
    let producer = Peer::ok().await;
    let nrf = TokenNrf::start("own", producer.port).await;
    let stranger = TokenNrf::start("stranger", producer.port).await;
    let next = Peer::ok().await;
    let unknown = format!(r#"nnrf-disc: "{}/nnrf-disc/v1""#, stranger.uri);
    let config = |scps: &[NextHopScpYaml]| ScpProxyConfig {
        nrf_uri: Some(nrf.uri.clone()),
        next_hops: NextHops::new(SbiProfile::Dev, Vec::new(), "scp", None, scps).expect("hops"),
        ..ScpProxyConfig::default()
    };
    let direct = proxy(config(&[]));
    let through = proxy(config(&[all_through(next.uri(), true)]));
    let named = |request: SbiRequest| request.with_header(TARGET, producer.uri());
    let notification = SbiRequest::post("/scp-default-sub-notify-uri")
        .with_header(TARGET_TYPE, "UDM")
        .with_header("3gpp-Sbi-Discovery-requester-nf-type", "UDM");
    for (scp, request) in [
        (&direct, discovery("UDM")),
        (&direct, without_token()),
        (&direct, named(discovery("UDM"))),
        (&direct, notification),
        (&through, without_token()),
        (&through, named(without_token())),
    ] {
        let response = scp.handle(request.with_header(NRF_URI, &unknown)).await;
        assert_eq!(response.status, 400);
        assert_eq!(cause(&response), "OPTIONAL_IE_INCORRECT");
        let body: serde_json::Value = response.json_body().expect("a problem");
        assert_eq!(body["invalidParams"][0]["param"], NRF_URI);
        let server = header(&response, "Server");
        assert!(server.is_some_and(|server| server.starts_with("SCP-")));
    }
    assert!(producer.take().is_empty() && next.take().is_empty());

    // It does not matter where this SCP asks no NRF.
    let plain = SbiRequest::post(PATH).with_header(NRF_URI, &unknown);
    assert_eq!(direct.handle(named(plain)).await.status, 200);
    producer.one();
    let delegated = discovery("UDM").with_header(NRF_URI, &unknown);
    assert_eq!(through.handle(delegated).await.status, 200);
    assert_eq!(received(&next.one(), NRF_URI), Some(unknown));

    assert!(nrf.take().is_empty() && stranger.take().is_empty());
}

/// The home NRF is for the NRF to ask (TS 29.510 Table 6.2.3.2.3.1-1).
#[tokio::test]
async fn the_nrf_gets_the_home_nrf_3079() {
    let producer = Peer::ok().await;
    let nrf = nrf_with(&[producer.port]).await;
    const HOME: &str = "https://nrf.5gc.mnc001.mcc001.3gppnetwork.org/nnrf-disc/v1";
    let request = discovery("UDM").with_header("3gpp-Sbi-Discovery-hnrf-uri", HOME);
    assert_eq!(with_nrf(&nrf).handle(request).await.status, 200);
    let asked = nrf.one();
    assert_eq!(
        asked.http.params.get("hnrf-uri").map(String::as_str),
        Some(HOME)
    );
}

// ----------------------------------------------------------------------------
// #3071: the maximum number of SCPs
// ----------------------------------------------------------------------------

#[tokio::test]
async fn the_number_of_hops_is_for_scps_only_3071() {
    let (producer, sepp, next) = (Peer::ok().await, Peer::ok().await, Peer::ok().await);
    let direct = with_hops(None, Some(&sepp), &[]);
    let selecting = with_hops(None, None, &[all_through(next.uri(), false)]);
    let delegating = with_hops(None, None, &[all_through(next.uri(), true)]);
    for (hops, to_scp) in [
        ("0; nodetype=scp", None),
        ("0", None),
        ("1; nodetype=scp", Some("0; nodetype=scp")),
        ("5;NodeType=SCP", Some("4; nodetype=scp")),
        ("0; nodetype=sepp", Some("0; nodetype=sepp")),
        ("many", Some("many")),
    ] {
        let to = |target: String| {
            SbiRequest::post(PATH)
                .with_header(HOPS, hops)
                .with_header(TARGET, target)
        };
        // The producer and the SEPP are no SCP.
        assert_eq!(
            direct.handle(to(producer.uri())).await.status,
            200,
            "{hops}"
        );
        assert_eq!(received(&producer.one(), HOPS).as_deref(), Some(hops));
        assert_eq!(
            direct.handle(to(FOREIGN.into())).await.status,
            200,
            "{hops}"
        );
        assert_eq!(received(&sepp.one(), HOPS).as_deref(), Some(hops));

        let delegated = discovery("UDM").with_header(HOPS, hops);
        for (scp, request) in [(&selecting, to(producer.uri())), (&delegating, delegated)] {
            let response = scp.handle(request).await;
            let got = next.take();
            match to_scp {
                Some(left) => {
                    assert_eq!(response.status, 200, "{hops}");
                    assert_eq!(received(&got[0], HOPS).as_deref(), Some(left));
                }
                None => {
                    assert_eq!(response.status, 502, "{hops}");
                    assert_eq!(cause(&response), "MAX_SCP_HOPS_REACHED");
                    let server = header(&response, "Server");
                    assert!(server.is_some_and(|server| server.starts_with("SCP-")));
                    assert!(got.is_empty(), "{hops}");
                }
            }
        }
    }
    assert!(producer.take().is_empty());
}
