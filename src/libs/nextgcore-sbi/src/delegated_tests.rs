use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use p256::ecdsa::SigningKey;

use super::*;
use crate::client::SbiClientConfig;
use crate::oauth::OAuth2Client;
use crate::scp::tests::{header, of_scp, problem, Relay};
use crate::scp::Scps;
use crate::security::SbiProfile;
use crate::test_support::down_port;

const AMF: &str = "0a000000-0000-4000-8000-000000000001";
const PATH: &str = "/nudm-uecm/v1/imsi-999700000000001/registrations";
const TARGET: &str = "3gpp-Sbi-Target-apiRoot";
const CCA: &str = "3gpp-Sbi-Client-Credentials";
const SCOPE: &str = "3gpp-Sbi-Access-Scope";

fn a_udm() -> Wanted {
    Wanted::new(NfType::Udm, SbiServiceType::NudmUecm)
}

fn client(scps: &str, wanted: Wanted) -> SbiClient {
    let mut config = SbiClientConfig::new("producer.invalid", 0)
        .with_connect_timeout(Duration::from_secs(2))
        .with_request_timeout(Duration::from_secs(3));
    config.scps = Scps::parse(scps, SbiProfile::Dev).expect("SCPs");
    SbiClient::delegated_with(config, wanted)
}

/// The AMF with an OAuth2 client for the NRF at `nrf`.
fn amf(nrf: &str) -> OAuth2Client {
    let key = SigningKey::from_slice(&[9; 32]).unwrap();
    OAuth2Client::new(nrf, AMF, NfType::Amf).with_cca_signing_key(Arc::new(key))
}

/// Exactly what a delegated request says, and that the NRF is not asked for a token.
#[tokio::test]
async fn the_scp_gets_what_it_needs_and_no_more_2931() {
    let nrf = Relay::start(vec![SbiResponse::ok()]).await;
    let relay = Relay::start(vec![SbiResponse::with_status(201)]).await;
    let snssais = r#"[{"sst":1,"sd":"000001"}]"#;
    let wanted = a_udm()
        .with(Factor::Supi, "imsi-999700000000001")
        .with(Factor::Snssais, snssais)
        .with(Factor::Dnn, "")
        .with(Factor::RequesterPlmnList, r#"[{"mcc":"999","mnc":"70"}]"#);
    let client = client(&format!("{}/pre", relay.uri()), wanted)
        .with_oauth2(Arc::new(amf(&nrf.uri())), NfType::Udm);
    let request = SbiRequest::put(PATH).with_body("{}".to_string(), "application/json");
    assert_eq!(client.send_request(request).await.unwrap().status, 201);

    assert!(nrf.got().is_empty(), "the SCP asks for the token");
    let got = relay.got();
    assert_eq!(got.len(), 1);
    let got = &got[0];
    assert_eq!(got.header.uri, format!("/pre{PATH}"));
    let mut names: Vec<_> = got
        .http
        .headers
        .keys()
        .map(|name| name.to_ascii_lowercase())
        .filter(|name| name.starts_with("3gpp-") || name == "authorization")
        .collect();
    names.sort();
    assert_eq!(
        names,
        [
            "3gpp-sbi-access-scope",
            "3gpp-sbi-client-credentials",
            "3gpp-sbi-discovery-requester-nf-instance-id",
            "3gpp-sbi-discovery-requester-nf-type",
            "3gpp-sbi-discovery-requester-plmn-list",
            "3gpp-sbi-discovery-service-names",
            "3gpp-sbi-discovery-snssais",
            "3gpp-sbi-discovery-supi",
            "3gpp-sbi-discovery-target-nf-type",
        ]
    );
    let discovery = |name: &str| header(got, &format!("{}{name}", discovery_header::PREFIX));
    assert_eq!(discovery("target-nf-type").as_deref(), Some("UDM"));
    assert_eq!(discovery("service-names").as_deref(), Some("nudm-uecm"));
    assert_eq!(discovery("requester-nf-type").as_deref(), Some("AMF"));
    assert_eq!(discovery("requester-nf-instance-id").as_deref(), Some(AMF));
    assert_eq!(discovery("snssais").as_deref(), Some(snssais));
    assert_eq!(discovery("supi").as_deref(), Some("imsi-999700000000001"));
    let scope = header(got, SCOPE).unwrap();
    assert_eq!(scope.split(' ').next(), Some("nudm-uecm"));
}

/// TS 33.501 §13.4.1.3.2: for the NRF and for the type of the producer. Each request gets
/// one of its own, as it is good for a short time only.
#[tokio::test]
async fn the_assertion_is_for_the_nrf_and_the_producer_2931() {
    let relay = Relay::start(vec![SbiResponse::ok()]).await;
    let client =
        client(&relay.uri(), a_udm()).with_oauth2(Arc::new(amf("http://nrf")), NfType::Udm);
    client.send_request(SbiRequest::get(PATH)).await.unwrap();

    let cca = header(&relay.got()[0], CCA).expect("an assertion");
    let claims = URL_SAFE_NO_PAD
        .decode(cca.split('.').nth(1).unwrap())
        .unwrap();
    let claims: serde_json::Value = serde_json::from_slice(&claims).unwrap();
    assert_eq!(claims["aud"], serde_json::json!(["NRF", "UDM"]));
    assert_eq!((&claims["sub"], &claims["iss"]), (&AMF.into(), &AMF.into()));
    let (iat, exp) = (
        claims["iat"].as_u64().unwrap(),
        claims["exp"].as_u64().unwrap(),
    );
    assert_eq!(exp - iat, 60);
    for audience in ["NRF", "UDM"] {
        crate::cca_x5c::check_cca_claims(&cca, AMF, audience, iat).expect(audience);
    }
    assert!(crate::cca_x5c::check_cca_claims(&cca, AMF, "SMF", iat).is_err());
}

#[tokio::test]
async fn a_token_of_the_caller_stays_and_a_key_is_needed_to_assert_2931() {
    let relay = Relay::start(vec![SbiResponse::ok()]).await;
    let amf = amf("http://nrf").without_cca();
    let client = client(&relay.uri(), a_udm()).with_oauth2(Arc::new(amf), NfType::Udm);
    let request = SbiRequest::get(PATH).with_header("Authorization", "Bearer mine");
    client.send_request(request).await.unwrap();
    client.send_request(SbiRequest::get(PATH)).await.unwrap();

    let got = relay.got();
    assert_eq!(
        header(&got[0], "Authorization").as_deref(),
        Some("Bearer mine")
    );
    assert_eq!(header(&got[0], SCOPE), None);
    assert!(header(&got[1], SCOPE).is_some());
    assert!(got.iter().all(|request| header(request, CCA).is_none()));
}

/// An NF without OAuth2 says who it is too. The service of the request is the first one, and
/// a request with an address of its own is none for the SCP to find a producer for.
#[tokio::test]
async fn the_request_decides_on_the_service_2931() {
    let relay = Relay::start(vec![SbiResponse::ok()]).await;
    let client = client(&relay.uri(), a_udm()).with_client_identity(NfType::Smf, "smf-1");
    for path in ["/nudm-sdm/v2/x", PATH, "/unknown/v1/x"] {
        client.send_request(SbiRequest::get(path)).await.unwrap();
    }
    let got = relay.got();
    let services: Vec<_> = got
        .iter()
        .map(|request| header(request, discovery_header::SERVICE_NAMES).unwrap())
        .collect();
    assert_eq!(services, ["nudm-sdm,nudm-uecm", "nudm-uecm", "nudm-uecm"]);
    let requester = |name| header(&got[0], name);
    assert_eq!(
        requester(discovery_header::REQUESTER_NF_TYPE).as_deref(),
        Some("SMF")
    );
    assert_eq!(
        requester(discovery_header::REQUESTER_NF_INSTANCE_ID).as_deref(),
        Some("smf-1")
    );

    let absolute = SbiRequest::get(format!("http://udm1{PATH}"));
    let error = client.send_request(absolute).await.expect_err("refused");
    assert!(matches!(error, SbiError::InvalidUri(_)), "{error}");
    assert!(!error.to_string().contains("imsi-"), "{error}");
    assert_eq!(relay.got().len(), 3);
}

/// What the SCP answers for itself is an error, and none of them a missing resource. An
/// answer of a producer stays one. In each case there is one request: the SCP reselects.
#[tokio::test]
async fn an_error_of_the_scp_is_not_one_of_the_producer_2931() {
    let bare = SbiResponse::with_status;
    for (answer, wanted) in [
        (of_scp(problem(400, "NF_DISCOVERY_FAILURE")), "no producer"),
        (of_scp(problem(404, "NF_DISCOVERY_FAILURE")), "no producer"),
        (of_scp(problem(502, "NF_DISCOVERY_ERROR")), "discovery"),
        (of_scp(problem(504, "NRF_NOT_REACHABLE")), "discovery"),
        (of_scp(bare(500)), "discovery"),
        (of_scp(problem(504, "TARGET_NF_NOT_REACHABLE")), "target"),
        (of_scp(bare(504)), "timeout"),
        (of_scp(bare(502)), "sent"),
        (of_scp(bare(503)), "busy"),
        (of_scp(problem(429, "NF_CONGESTION_RISK")), "busy"),
        (of_scp(problem(403, "ACCESS_TOKEN_DENIED")), "refused"),
        (of_scp(problem(400, "MISSING_ACCESS_TOKEN_INFO")), "refused"),
        (of_scp(problem(400, "MSG_LOOP_DETECTED")), "client"),
        (of_scp(bare(404)), "client"),
        (of_scp(SbiResponse::ok()), "200"),
        (problem(404, "USER_NOT_FOUND"), "404"),
        (problem(400, "NF_DISCOVERY_FAILURE"), "400"),
        (bare(503).with_header("Server", "UDM-1"), "503"),
        (bare(504), "504"),
    ] {
        let case = format!("{} {:?}", answer.status, answer.http.content);
        let relay = Relay::start(vec![answer]).await;
        let retry = crate::client::RetryPolicy {
            max_attempts: 3,
            ..Default::default()
        };
        let client = client(&relay.uri(), a_udm())
            .with_client_identity(NfType::Amf, AMF)
            .with_retry_policy(retry)
            .with_alternate_targets([("udm2.invalid", 80)]);
        let got = match client.send_request(SbiRequest::get(PATH)).await {
            Ok(answer) => answer.status.to_string(),
            Err(error) => {
                assert_ne!(error.status_code(), Some(404), "{case}");
                match error {
                    SbiError::NoProducer(_) => "no producer",
                    SbiError::DiscoveryFailed(_) => "discovery",
                    SbiError::TargetNotReached(_) => "target",
                    SbiError::Timeout => "timeout",
                    SbiError::SentButFailed(_) => "sent",
                    SbiError::ServiceUnavailable(_) => "busy",
                    SbiError::AuthorizationFailed(_) => "refused",
                    SbiError::ClientError(_) => "client",
                    other => panic!("{case}: {other}"),
                }
                .to_string()
            }
        };
        assert_eq!(got, wanted, "{case}");
        assert_eq!(relay.got().len(), 1, "{case}");
    }
}

/// The next SCP gets the same request. Without any the request is not sent.
#[tokio::test]
async fn the_next_scp_finds_the_producer_too_2931() {
    let (gone, relay) = (down_port(), Relay::start(vec![SbiResponse::ok()]).await);
    let gone = format!("http://127.0.0.1:{}", gone.port());
    let own = || Arc::new(amf("http://nrf"));
    let both = client(&format!("{gone},{}", relay.uri()), a_udm()).with_oauth2(own(), NfType::Udm);
    let answer = both.send_request(SbiRequest::post(PATH)).await.unwrap();
    assert_eq!(answer.status, 200);
    let got = relay.got();
    assert_eq!(
        header(&got[0], discovery_header::TARGET_NF_TYPE).as_deref(),
        Some("UDM")
    );
    assert!(header(&got[0], CCA).is_some());
    assert_eq!(header(&got[0], TARGET), None);

    for scps in [gone.as_str(), ""] {
        let client = client(scps, a_udm()).with_oauth2(own(), NfType::Udm);
        let error = client.send_request(SbiRequest::post(PATH)).await;
        let error = error.expect_err("no SCP");
        assert!(matches!(error, SbiError::ScpUnreachable(_)), "{error}");
    }
}

/// The answer names the producer, for what the NF sends it later.
#[tokio::test]
async fn the_answer_names_the_producer_2931() {
    let created = |location: &str| SbiResponse::with_status(201).with_header("Location", location);
    for (answer, named) in [
        (
            created("/x/1").with_header(TARGET, "http://udm1.invalid:81/p"),
            Some("udm1.invalid:81"),
        ),
        (
            created("http://udm2.invalid:82/x/1"),
            Some("udm2.invalid:82"),
        ),
        (created("/x/1"), None),
    ] {
        let relay = Relay::start(vec![answer]).await;
        let client = client(&relay.uri(), a_udm()).with_client_identity(NfType::Amf, AMF);
        let answer = client.send_request(SbiRequest::post(PATH)).await.unwrap();
        assert_eq!(answer.header.authority.as_deref(), named);
    }
}

/// What the answer tells of is at the producer that gave it, whoever found that one (#3532). One
/// that the answer does not name is the one that was asked.
#[test]
fn a_resource_is_at_the_producer_that_answered_2931() {
    let delegated = Producer::Delegated(a_udm());
    let found = Producer::At("udm0.invalid".to_string(), 80);
    for (named, at) in [
        (Some("udm1.invalid:81"), Some(("udm1.invalid", 81))),
        (Some("[2001:db8::1]:82"), Some(("2001:db8::1", 82))),
        (Some("not an authority:x"), None),
        (None, None),
    ] {
        let mut answer = SbiResponse::with_status(201);
        answer.header.authority = named.map(str::to_string);
        let at = at.map(|(host, port)| Producer::At(host.to_string(), port));
        for asked in [&delegated, &found] {
            assert_eq!(
                asked.of_answer(&answer),
                at.clone().unwrap_or(asked.clone())
            );
        }
    }
}

#[test]
fn the_setting_is_scp_with_an_scp_or_nothing_2931() {
    for scp_is_set in [false, true] {
        assert_eq!(parse("", scp_is_set), Ok(false));
        assert_eq!(parse("  ", scp_is_set), Ok(false));
    }
    assert_eq!(parse(" scp ", true), Ok(true));
    for (value, scp_is_set) in [("scp", false), ("1", true), ("SCP", true), ("nf", true)] {
        let why = parse(value, scp_is_set).expect_err(value);
        assert!(why.contains(SCP_DISCOVERY_ENV), "{why}");
    }
}

#[test]
fn a_subscriber_is_not_in_the_debug_output_2931() {
    let wanted = a_udm().with(Factor::Supi, "imsi-999700000000001");
    let shown = format!("{:?}", Producer::Delegated(wanted));
    assert!(shown.contains("supi") && !shown.contains("imsi"), "{shown}");
}

/// #3647: the requests of [`sent_once`] ask for one attempt, and the producer is known also when
/// the answer of the SCP is an error for the caller.
#[tokio::test]
async fn the_producer_of_a_request_that_is_sent_once_is_known_3647() {
    let named = |response: SbiResponse| response.with_header("3gpp-Sbi-Producer-Id", "nfinst=A-1");
    let not_reached = || of_scp(problem(504, "TARGET_NF_NOT_REACHABLE"));
    let retry_info = |request: &SbiRequest| header(request, "3gpp-Sbi-Retry-Info");
    for (answer, is_answer, expected) in [
        (named(not_reached()), false, Some("a-1")),
        (not_reached(), false, None),
        (named(SbiResponse::with_status(503)), true, Some("a-1")),
        (named(SbiResponse::with_status(201)), true, Some("a-1")),
    ] {
        let relay = Relay::start(vec![answer]).await;
        let client =
            client(&relay.uri(), a_udm()).with_oauth2(Arc::new(amf("http://nrf")), NfType::Udm);
        let send = || client.send_request(SbiRequest::get(PATH));
        let (result, producer) = sent_once(send()).await;
        assert_eq!(result.is_ok(), is_answer, "{result:?}");
        assert_eq!(producer.as_deref(), expected);
        assert_eq!(retry_info(&relay.got()[0]).as_deref(), Some("no-retries"));

        let _ = send().await;
        assert_eq!(retry_info(&relay.got()[1]), None);
    }
}

/// A request without an answer does not have the producer of the one before.
#[tokio::test]
async fn the_producer_is_that_of_the_last_request_3647() {
    let named = SbiResponse::ok().with_header("3gpp-Sbi-Producer-Id", "nfinst=a-1");
    let relay = Relay::start(vec![named]).await;
    let down = down_port();
    let of = |scp: &str| client(scp, a_udm()).with_oauth2(Arc::new(amf("http://nrf")), NfType::Udm);
    let (up, gone) = (
        of(&relay.uri()),
        of(&format!("http://127.0.0.1:{}", down.port())),
    );
    let requests = async {
        up.send_request(SbiRequest::get(PATH))
            .await
            .expect("an answer");
        gone.send_request(SbiRequest::get(PATH)).await
    };
    let (last, producer) = sent_once(requests).await;
    assert!(matches!(last, Err(SbiError::ScpUnreachable(_))), "{last:?}");
    assert_eq!(producer, None);
}
