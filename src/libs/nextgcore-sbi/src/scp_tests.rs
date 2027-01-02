use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::*;
use crate::message::{ProblemDetails, SbiRequest, SbiResponse};
use crate::server::{SbiServer, SbiServerConfig};
use crate::test_support::{bound_listener, down_port};
use crate::throttle::{producer_key, status_throttle};

const TARGET: &str = "3gpp-Sbi-Target-apiRoot";
const BINDING: &str = "3gpp-Sbi-Binding";
const ROUTING_BINDING: &str = "3gpp-Sbi-Routing-Binding";
const CONTEXTS: &str = "/nsmf-pdusession/v1/sm-contexts";

/// An SCP that gives its answers in turn, the last one again and again.
pub(crate) struct Relay {
    _server: SbiServer,
    port: u16,
    got: Arc<Mutex<Vec<SbiRequest>>>,
}

impl Relay {
    pub(crate) async fn start(answers: Vec<SbiResponse>) -> Self {
        let (listener, addr) = bound_listener().into_parts();
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        let got = Arc::new(Mutex::new(Vec::new()));
        let kept = got.clone();
        server
            .start(move |request: SbiRequest| {
                let mut kept = kept.lock().unwrap();
                let answer = answers[kept.len().min(answers.len() - 1)].clone();
                kept.push(request);
                async move { answer }
            })
            .await
            .expect("start");
        Self {
            _server: server,
            port: addr.port(),
            got,
        }
    }

    pub(crate) fn uri(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    pub(crate) fn got(&self) -> Vec<SbiRequest> {
        self.got.lock().unwrap().clone()
    }
}

/// A client for the producer `host:80` through the SCPs of `list`.
fn through(list: &str, host: &str) -> SbiClient {
    let mut config = SbiClientConfig::new(host, 80)
        .with_connect_timeout(Duration::from_secs(2))
        .with_request_timeout(Duration::from_secs(3));
    config.scps = Scps::parse(list, SbiProfile::Dev).expect("SCPs");
    SbiClient::new(config)
}

pub(crate) fn header(request: &SbiRequest, name: &str) -> Option<String> {
    request.http.get_header(name).cloned()
}

pub(crate) fn problem(status: u16, cause: &str) -> SbiResponse {
    let problem = ProblemDetails::with_status(status.into()).with_cause(cause);
    SbiResponse::with_status(status).with_problem(&problem)
}

pub(crate) fn of_scp(response: SbiResponse) -> SbiResponse {
    response.with_header("Server", "SCP-scp1.5gc.local")
}

#[test]
fn the_setting_is_a_list_of_api_roots_2931() {
    let parse = |list: &str, profile| {
        let scps = Scps::parse(list, profile)?;
        let origin = |hop: &Hop| format!("{}{}", hop.origin, hop.prefix);
        let hops = scps.map(|s| s.hops.iter().map(origin).collect::<Vec<_>>());
        Ok::<_, String>(hops.unwrap_or_default())
    };
    let dev = |list: &str| parse(list, SbiProfile::Dev);
    assert_eq!(dev(""), Ok(vec![]));
    assert_eq!(dev(" , "), Ok(vec![]));
    assert_eq!(
        dev("http://scp1:7777, http://[::1]:80/pre/,http://scp-2.5gc_x.local"),
        Ok(vec![
            "http://scp1:7777".to_string(),
            "http://[::1]:80/pre".to_string(),
            "http://scp-2.5gc_x.local:80".to_string(),
        ])
    );
    for wrong in [
        "scp1:7777",
        "ftp://scp1",
        "http://",
        "http://:80",
        "http://scp1:0",
        "http://scp1:70000",
        "http://scp1:",
        "http://a@scp1",
        "http://[::1",
        "http://[scp1]:80",
        "http://scp1/a?b",
        "http://scp1,nonsense",
    ] {
        let why = dev(wrong).expect_err(wrong);
        assert!(why.contains(SCP_ENV), "{why}");
    }
    // Under each profile only its own scheme.
    assert!(dev("https://scp1").is_err());
    let production = |list: &str| parse(list, SbiProfile::Production);
    assert!(production("http://scp1:7777").is_err());
    assert_eq!(
        production("https://scp1"),
        Ok(vec!["https://scp1:443".to_string()])
    );
}

/// The producer never sees a connection: its name does not even resolve here.
#[tokio::test]
async fn a_request_goes_to_the_scp_with_the_target_named_2931() {
    let relay = Relay::start(vec![SbiResponse::ok()]).await;
    let client = through(&format!("{}/pre", relay.uri()), "smf1.invalid");
    let request = SbiRequest::post(CONTEXTS)
        .with_param("a", "1")
        .with_header("Authorization", "Bearer consumer")
        .with_body("{}".to_string(), "application/json");
    assert_eq!(client.send_request(request).await.unwrap().status, 200);

    // An absolute URI, such as the one of a callback, names its own target.
    let absolute = SbiRequest::post("http://amf1.invalid:81/n1/7");
    assert_eq!(client.send_request(absolute).await.unwrap().status, 200);
    // One that the caller named stays.
    let named = SbiRequest::get("/x").with_header(TARGET, "http://other.invalid/p");
    assert_eq!(client.send_request(named).await.unwrap().status, 200);

    let got = relay.got();
    assert_eq!(got[0].header.uri, format!("/pre{CONTEXTS}"));
    assert_eq!(got[0].http.get_param("a").map(String::as_str), Some("1"));
    assert_eq!(got[0].http.content.as_deref(), Some("{}"));
    assert_eq!(
        header(&got[0], "Authorization").as_deref(),
        Some("Bearer consumer")
    );
    assert_eq!(
        header(&got[0], TARGET).as_deref(),
        Some("http://smf1.invalid:80")
    );
    assert_eq!(got[1].header.uri, "/pre/n1/7");
    assert_eq!(
        header(&got[1], TARGET).as_deref(),
        Some("http://amf1.invalid:81")
    );
    assert_eq!(
        header(&got[2], TARGET).as_deref(),
        Some("http://other.invalid/p")
    );
}

#[tokio::test]
async fn with_no_usable_scp_nothing_is_sent_2931() {
    let producer = Relay::start(vec![SbiResponse::ok()]).await;
    let mut config = SbiClientConfig::new("127.0.0.1", producer.port);
    config.scps = Some(Arc::new(Scps::of(Vec::new())));
    let error = SbiClient::new(config)
        .send_request(SbiRequest::get("/x"))
        .await
        .expect_err("fails");
    assert!(matches!(error, SbiError::ScpUnreachable(_)), "{error}");
    assert!(producer.got().is_empty());
}

/// Another SCP takes over, and nothing is held against the producer.
#[tokio::test]
async fn the_loss_of_an_scp_is_not_one_of_the_producer_2931() {
    let (dead, alive) = (down_port(), Relay::start(vec![SbiResponse::ok()]).await);
    let dead = format!("http://127.0.0.1:{}", dead.port());
    let client = through(&format!("{dead},{}", alive.uri()), "smf2.invalid");
    for _ in 0..2 {
        let answer = client.send_request(SbiRequest::post(CONTEXTS)).await;
        assert_eq!(answer.unwrap().status, 200);
    }
    assert_eq!(alive.got().len(), 2);
    // Not tried again at once, and first again after the hold-down.
    let scps = client.config().scps.clone().unwrap();
    let first = |at| scps.in_order(24, at).unwrap()[0].origin.clone();
    let now = Instant::now();
    assert_eq!(first(now), alive.uri());
    assert_eq!(first(now + ENDPOINT_HOLD_DOWN), dead);

    let client = through(&dead, "smf2.invalid");
    let error = client.send_request(SbiRequest::post(CONTEXTS)).await;
    let error = error.expect_err("no SCP");
    assert!(matches!(error, SbiError::ScpUnreachable(_)), "{error}");
    assert!(error.is_undelivered());
    let context = crate::context::global_context();
    assert!(!context.endpoint_held_down("smf2.invalid", 80));
}

/// 503 of the SCP is not one of the producer (TS 29.500 §6.10.8.1); one that it relayed is.
#[tokio::test]
async fn an_error_of_the_scp_is_not_counted_for_the_producer_2931() {
    let reduced = |host: &str| status_throttle().reduces(host, 80, Instant::now());
    let busy = || problem(503, "NF_CONGESTION").with_header("Retry-After", "30");
    for (host, answer, counted) in [
        ("smf3.invalid", of_scp(busy()), false),
        (
            "smf4.invalid",
            busy().with_header("Server", "SMF-1b2c"),
            true,
        ),
        ("smf5.invalid", busy(), true),
        // A time-out can be the SCP's own.
        (
            "smf15.invalid",
            of_scp(SbiResponse::with_status(504)),
            false,
        ),
    ] {
        let relay = Relay::start(vec![answer]).await;
        let client = through(&relay.uri(), host);
        for _ in 0..10 {
            let _ = client.send_request(SbiRequest::post(CONTEXTS)).await;
        }
        assert_eq!(reduced(host), counted, "{host}");
    }
    let key = producer_key(&SbiRequest::post(CONTEXTS), "smf3.invalid", 80);
    assert!(status_throttle()
        .held_back(&key, 24, Instant::now())
        .is_none());
}

/// Only an answer of the producer ends its hold-down.
#[tokio::test]
async fn an_answer_of_the_scp_does_not_show_that_the_producer_is_back_2931() {
    let context = crate::context::global_context();
    let busy = || problem(503, "NF_CONGESTION");
    for (host, answer, held) in [
        ("smf16.invalid", of_scp(busy()), true),
        ("smf17.invalid", busy(), false),
    ] {
        context.note_endpoint_failure(host, 80, true);
        let relay = Relay::start(vec![answer]).await;
        let client = through(&relay.uri(), host);
        let answer = client.send_request(SbiRequest::post(CONTEXTS)).await;
        assert_eq!(answer.unwrap().status, 503);
        assert_eq!(context.endpoint_held_down(host, 80), held, "{host}");
    }
}

/// What an SCP says of the way to the producer: not reached, or sent and not answered. The
/// same from anybody else, or another cause, is an answer.
#[tokio::test]
async fn an_answer_about_the_way_to_the_producer_is_an_error_2931() {
    let context = crate::context::global_context();
    let gone = |status| problem(status, "TARGET_NF_NOT_REACHABLE");
    let bare = SbiResponse::with_status;
    // The answer, the error it stands for, and whether the producer is held down.
    for (n, (answer, wanted, held)) in [
        (of_scp(gone(504)), "not reached", true),
        (of_scp(bare(504)), "timeout", false),
        (of_scp(bare(502)), "sent", false),
        (of_scp(gone(502)), "sent", false),
        (of_scp(problem(504, "NRF_NOT_REACHABLE")), "504", false),
        (of_scp(gone(503)), "503", false),
        (gone(504), "504", false),
        (bare(502), "502", false),
    ]
    .into_iter()
    .enumerate()
    {
        let relay = Relay::start(vec![answer]).await;
        let host = format!("smf6-{n}.invalid");
        let client = through(&relay.uri(), &host);
        let got = client.send_request(SbiRequest::post(CONTEXTS)).await;
        let got = match got {
            Ok(answer) => answer.status.to_string(),
            Err(SbiError::TargetNotReached(_)) => "not reached".to_string(),
            Err(SbiError::Timeout) => "timeout".to_string(),
            Err(SbiError::SentButFailed(_)) => "sent".to_string(),
            Err(e) => panic!("{n}: {e}"),
        };
        assert_eq!(got, wanted, "{n}");
        assert_eq!(context.endpoint_held_down(&host, 80), held, "{n}");
        assert_eq!(relay.got().len(), 1, "{n}");
    }
}

/// An overload report applies to the party that it names.
#[tokio::test]
async fn overload_of_the_scp_is_not_that_of_the_producer_2931() {
    let oci = |scope: &str| {
        let oci = "Timestamp: \"Fri, 25 Dec 2026 08:49:37 GMT\"; Period-of-Validity: 600s; \
             Overload-Reduction-Metric: 100%";
        SbiResponse::ok().with_header("3gpp-Sbi-Oci", format!("{oci}{scope}"))
    };
    let of_producer = "; NF-Instance: 54804518-4191-46b3-955c-ac631f953ed8";
    let of_an_scp = "; SCP-FQDN: scp1.5gc.local";

    let relay = Relay::start(vec![oci(of_producer)]).await;
    let client = through(&relay.uri(), "smf8.invalid");
    client.send_request(SbiRequest::get("/x")).await.unwrap();
    let shed = client.send_request(SbiRequest::get("/x")).await;
    assert!(matches!(shed, Err(SbiError::OverloadShed(ref why)) if why.contains("smf8")));
    let scps = client.config().scps.clone().unwrap();
    assert_eq!(scps.in_order(24, Instant::now()).unwrap().len(), 1);

    // The next request takes the other SCP, to the same producer.
    let busy = Relay::start(vec![oci(of_an_scp)]).await;
    let idle = Relay::start(vec![SbiResponse::ok()]).await;
    let client = through(&format!("{},{}", busy.uri(), idle.uri()), "smf9.invalid");
    for _ in 0..3 {
        client.send_request(SbiRequest::get("/x")).await.unwrap();
    }
    assert_eq!((busy.got().len(), idle.got().len()), (1, 2));

    // With no other SCP the request is not sent. One without a scope is of the sender.
    for answer in [oci(of_an_scp), of_scp(oci(""))] {
        let busy = Relay::start(vec![answer]).await;
        let client = through(&busy.uri(), "smf10.invalid");
        client.send_request(SbiRequest::get("/x")).await.unwrap();
        let shed = client.send_request(SbiRequest::get("/x")).await;
        assert!(matches!(shed, Err(SbiError::OverloadShed(ref why)) if why.contains("SCP")));
        assert_eq!(busy.got().len(), 1);
    }
}

/// A binding goes along with requests for its resource and what is under it only (TS
/// 29.500 §6.12.1).
#[tokio::test]
async fn a_binding_is_for_the_resource_it_came_with_2931() {
    let created = |id: &str| {
        SbiResponse::with_status(201)
            .with_header("Location", format!("http://smf11.invalid{CONTEXTS}/{id}"))
            .with_header(BINDING, format!("bl=nf-instance; nfinst=smf-{id}"))
    };
    let relay = Relay::start(vec![
        created("1"),
        created("2"),
        SbiResponse::with_status(204),
    ])
    .await;
    let client = through(&relay.uri(), "smf11.invalid");
    let requests = [
        SbiRequest::post(CONTEXTS),
        SbiRequest::post(CONTEXTS),
        SbiRequest::post(format!("{CONTEXTS}/1/modify")),
        SbiRequest::get(format!("{CONTEXTS}/2")),
        SbiRequest::get(format!("{CONTEXTS}/12")),
        SbiRequest::delete(format!("{CONTEXTS}/2")),
        SbiRequest::get(format!("{CONTEXTS}/2")),
    ];
    for request in requests {
        client.send_request(request).await.unwrap();
    }
    let sent: Vec<_> = relay
        .got()
        .iter()
        .map(|r| header(r, ROUTING_BINDING))
        .collect();
    let to = |id: &str| Some(format!("bl=nf-instance; nfinst=smf-{id}"));
    assert_eq!(
        sent,
        [None, None, to("1"), to("2"), None, to("2"), None],
        "the last one after the resource was deleted"
    );
}

/// The producer that the SCP chose instead is named to the caller.
#[tokio::test]
async fn another_producer_that_the_scp_chose_is_named_2931() {
    let relay = Relay::start(vec![
        SbiResponse::ok().with_header(TARGET, "http://smf13.invalid:81"),
        SbiResponse::ok().with_header(TARGET, "http://SMF12.invalid"),
    ])
    .await;
    let client = through(&relay.uri(), "smf12.invalid");
    let other = client.send_request(SbiRequest::get("/x")).await.unwrap();
    assert_eq!(other.header.authority.as_deref(), Some("smf13.invalid:81"));
    let same = client.send_request(SbiRequest::get("/x")).await.unwrap();
    assert_eq!(same.header.authority, None);
}

/// An SCP adds no apiRoot to an absolute `Location` of the producer that it chose. So that one
/// is where the resource is. A path says nothing, and only a 201 makes a resource.
#[tokio::test]
async fn the_location_names_another_producer_that_the_scp_chose_4145() {
    let at =
        |status, location: &str| SbiResponse::with_status(status).with_header("Location", location);
    let cases = [
        (
            at(201, "http://smf13.invalid:81/x/1"),
            Some("smf13.invalid:81"),
        ),
        (at(201, "http://[fd00::13]:81/x/1"), Some("[fd00::13]:81")),
        (at(201, "http://SMF12.invalid/x/1"), None),
        (at(201, "/x/1"), None),
        (at(200, "http://smf13.invalid:81/x/1"), None),
        // What the SCP says itself is first.
        (
            at(201, "http://smf13.invalid:81/x/1").with_header(TARGET, "http://smf14.invalid:82"),
            Some("smf14.invalid:82"),
        ),
    ];
    let relay = Relay::start(cases.iter().map(|(answer, _)| answer.clone()).collect()).await;
    let client = through(&relay.uri(), "smf12.invalid");
    for (answer, named) in cases {
        let got = client.send_request(SbiRequest::post("/x")).await.unwrap();
        let said = answer.http.get_header("Location");
        assert_eq!(got.header.authority.as_deref(), named, "{said:?}");
    }
}

/// The producer selected first is gone, and the SCP says so. A request with an idempotent
/// method goes to the other one that the NF discovered, through the SCP again. A POST fails,
/// as the first producer may have it, and the next one goes to the other producer.
#[tokio::test]
async fn the_loss_of_a_producer_behind_the_scp_is_survived_2931() {
    use crate::context::{global_context, NfInstance, NfService, GLOBAL_FAILOVER_TEST_LOCK};
    use crate::types::{NfType, SbiServiceType};
    let _guard = GLOBAL_FAILOVER_TEST_LOCK.lock().await;
    let instance = |id: &str, host: &str| {
        let mut service = NfService::new("nsmf-pdusession", SbiServiceType::NsmfPdusession);
        service.ip_addresses = vec![host.to_string()];
        service.port = 80;
        let mut instance = NfInstance::new(id, NfType::Smf);
        instance.ipv4_addresses = vec![host.to_string()];
        instance.services = vec![service];
        instance
    };
    let context = global_context();
    let target = |host: &str| Some(format!("http://{host}:80"));
    for (method, first, resent) in [("PUT", "192.0.2.1", true), ("POST", "192.0.2.3", false)] {
        let found = vec![
            instance("smf-2931-gone", first),
            instance("smf-2931-other", "192.0.2.2"),
        ];
        context
            .replace_nf_instances(NfType::Smf, found, Duration::from_secs(60))
            .await;
        let gone = of_scp(problem(504, "TARGET_NF_NOT_REACHABLE"));
        let relay = Relay::start(vec![gone, SbiResponse::with_status(201)]).await;
        let client = through(&relay.uri(), first);
        let answer = client.send_request(of_method(method, CONTEXTS)).await;
        let targets: Vec<_> = relay.got().iter().map(|r| header(r, TARGET)).collect();
        if resent {
            let answer = answer.expect("resent");
            assert_eq!(answer.status, 201);
            assert_eq!(answer.header.authority.as_deref(), Some("192.0.2.2:80"));
            assert_eq!(targets, [target(first), target("192.0.2.2")]);
        } else {
            assert!(matches!(answer, Err(SbiError::TargetNotReached(_))));
            assert_eq!(targets, [target(first)]);
        }
        assert!(context.endpoint_held_down(first, 80));
        let left = context
            .find_nf_instances_by_service(SbiServiceType::NsmfPdusession)
            .await;
        assert_eq!(left.len(), 1, "the next request selects the other one");
        assert_eq!(left[0].id, "smf-2931-other");
        context.remove_nf_instance("smf-2931-other").await;
    }
}

fn of_method(method: &str, uri: &str) -> SbiRequest {
    let mut request = SbiRequest::get(uri);
    request.header.method = method.to_string();
    request
}
