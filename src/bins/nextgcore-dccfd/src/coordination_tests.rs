//! Coordination from the consumer's request to the data source and back, through
//! the request handler, against a stand-in network over real HTTP.

use super::*;
use crate::context::GLOBAL_TEST_LOCK;
use serde_json::{json, Value};
use std::sync::Mutex;

#[path = "consent_tests.rs"]
mod consent_tests;
#[path = "state_tests.rs"]
mod state_tests;

const CONSUMER: &str = "c0c0c0c0-2897-4000-8000-0000000000c0";
const DCCF: &str = "6b1d7e3c-0000-4000-8000-00000000dccf";

/// How the stand-in sources answer a subscribe request.
#[derive(Clone, Copy, PartialEq)]
enum Answer {
    RelativeLocation,
    AbsoluteLocation,
    NoLocation,
    Refuse,
}

struct State {
    /// The NFs the NRF knows: instance ID and type.
    nfs: Vec<(String, &'static str)>,
    answer: Answer,
    /// How many DELETEs are answered 503.
    failing_deletes: usize,
    /// Wait before a subscribe request is answered.
    delay: Duration,
    /// Requests at the sources: method, path, body.
    seen: Vec<(String, String, Value)>,
    created: usize,
    /// The body of the answer to a subscribe request.
    reports: Value,
}

/// One server that is the NRF and every data source it knows.
#[derive(Clone)]
struct Network {
    state: Arc<Mutex<State>>,
    port: u16,
}

fn service_of(nf_type: &str) -> &'static str {
    match nf_type {
        "AMF" => "namf-evts",
        "SMF" => "nsmf-event-exposure",
        _ => "nnwdaf-eventssubscription",
    }
}

impl Network {
    async fn start(nfs: &[(&str, &'static str)]) -> (Self, SbiServer) {
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let network = Self {
            state: Arc::new(Mutex::new(State {
                nfs: nfs.iter().map(|(id, t)| (id.to_string(), *t)).collect(),
                answer: Answer::RelativeLocation,
                failing_deletes: 0,
                delay: Duration::ZERO,
                seen: Vec::new(),
                created: 0,
                reports: Value::Null,
            })),
            port: addr.port(),
        };
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        let serving = network.clone();
        server
            .start(move |req: SbiRequest| {
                let network = serving.clone();
                async move { network.serve(req).await }
            })
            .await
            .expect("network starts");
        (network, server)
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn profile(&self, id: &str, nf_type: &str) -> Value {
        json!({
            "nfInstanceId": id, "nfType": nf_type, "nfStatus": "REGISTERED",
            "nfServices": [{
                "serviceInstanceId": "s", "serviceName": service_of(nf_type), "scheme": "http",
                "ipEndPoints": [{"ipv4Address": "127.0.0.1", "port": self.port}]
            }]
        })
    }

    async fn serve(&self, req: SbiRequest) -> SbiResponse {
        let (method, uri) = (req.header.method.clone(), req.header.uri.clone());
        let ok = |body: Value| SbiResponse::ok().with_json_body(&body).unwrap();
        let path = uri.split('?').next().unwrap_or_default().to_string();
        if let Some(id) = path.strip_prefix("/nnrf-nfm/v1/nf-instances/") {
            let nf = self.state().nfs.iter().find(|(nf, _)| nf == id).cloned();
            return match nf {
                Some((id, nf_type)) => ok(self.profile(&id, nf_type)),
                None => send_not_found("no such NF", None),
            };
        }
        if path == "/nnrf-disc/v1/nf-instances" {
            // The server hands the query over apart from the path.
            let param = |name: &str| {
                req.http.params.get(name).cloned().or_else(|| {
                    uri.split(['?', '&'])
                        .find_map(|p| p.strip_prefix(&format!("{name}=")))
                        .map(str::to_string)
                })
            };
            let wanted = param("target-nf-type").unwrap_or_default();
            let found: Vec<Value> = self
                .state()
                .nfs
                .clone()
                .into_iter()
                .filter(|(_, t)| *t == wanted)
                .map(|(id, t)| self.profile(&id, t))
                .collect();
            return ok(json!({"validityPeriod": 10, "nfInstances": found}));
        }
        let body = req
            .http
            .content
            .as_deref()
            .and_then(|c| serde_json::from_str(c).ok())
            .unwrap_or_default();
        self.state().seen.push((method.clone(), path.clone(), body));
        if method == "DELETE" {
            let mut state = self.state();
            if state.failing_deletes > 0 {
                state.failing_deletes -= 1;
                return SbiResponse::with_status(503);
            }
            return SbiResponse::no_content();
        }
        let delay = self.state().delay;
        tokio::time::sleep(delay).await;
        let mut state = self.state();
        state.created += 1;
        let resource = format!("{path}/{}", state.created);
        let created = SbiResponse::created()
            .with_json_body(&state.reports)
            .unwrap();
        match state.answer {
            Answer::RelativeLocation => created.with_header("Location", resource),
            Answer::AbsoluteLocation => created.with_header(
                "Location",
                format!("http://127.0.0.1:{}{resource}", self.port),
            ),
            Answer::NoLocation => created,
            Answer::Refuse => SbiResponse::with_status(403),
        }
    }

    /// The bodies of the subscribe requests the sources got.
    fn subscribed(&self) -> Vec<Value> {
        self.of("POST").into_iter().map(|(_, body)| body).collect()
    }

    /// The resources that were deleted at the sources.
    fn deleted(&self) -> Vec<String> {
        self.of("DELETE")
            .into_iter()
            .map(|(path, _)| path)
            .collect()
    }

    fn of(&self, method: &str) -> Vec<(String, Value)> {
        self.state()
            .seen
            .iter()
            .filter(|(m, _, _)| m == method)
            .map(|(_, path, body)| (path.clone(), body.clone()))
            .collect()
    }
}

/// Run `test` with coordination on, over a network of `nfs`.
fn with_network<F, Fut>(nfs: &[(&str, &'static str)], test: F)
where
    F: FnOnce(Network) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let _guard = GLOBAL_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    dccf_context_init(256);
    let clear = || {
        for id in dccf_context_subscription_ids() {
            dccf_context_remove_subscription(&id);
            dccf_context_release_producer_subs(&id);
        }
        profiles::clear();
        crate::consent::forget();
    };
    clear();
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let (network, server) = Network::start(nfs).await;
            coordination::set_coordination_for_test(Some(coordination::CoordinationConfig {
                nrf_uri: format!("http://127.0.0.1:{}", network.port),
                own_api_root: "http://dccf".to_string(),
                nf_instance_id: DCCF.to_string(),
            }));
            test(network).await;
            server.stop().await.ok();
        });
    clear();
    coordination::set_coordination_for_test(None);
}

async fn call(req: SbiRequest, body: Option<Value>) -> SbiResponse {
    call_as(CONSUMER, req, body).await
}

/// A request whose verified consumer is `nf`.
async fn call_as(nf: &str, mut req: SbiRequest, body: Option<Value>) -> SbiResponse {
    if let Some(body) = body {
        req = req.with_body(body.to_string(), "application/json");
    }
    req.oauth2_subject = Some(nf.to_string());
    dccf_request_handler(req).await
}

/// Subscribe in the collection the body is for.
async fn subscribe(body: Value) -> SbiResponse {
    let collection = match body.get("dataSub") {
        Some(_) => Collection::Data,
        None => Collection::Analytics,
    };
    call(SbiRequest::post(collection.path()), Some(body)).await
}

/// Subscribe with success; the resource of the subscription.
async fn subscribed(body: Value) -> String {
    let resp = subscribe(body).await;
    assert_eq!(resp.status, 201, "{:?}", resp.http.content);
    resp.http.get_header("location").expect("Location").clone()
}

fn cause(resp: &SbiResponse) -> Option<String> {
    let problem: Value = serde_json::from_str(resp.http.content.as_deref()?).ok()?;
    Some(problem["cause"].as_str()?.to_string())
}

fn request(corr: &str, ana_sub: Value) -> Value {
    json!({
        "anaNotifCorrId": corr, "anaNotifUri": format!("http://127.0.0.1:9/{corr}"),
        "targetNfId": "nwdaf-1", "anaSub": ana_sub,
    })
}

fn mobility_of(supi: &str) -> Value {
    json!({"eventSubscriptions": [{"event": "UE_MOBILITY", "tgtUe": {"supis": [supi]}}]})
}

async fn eventually(mut cond: impl FnMut() -> bool) -> bool {
    for _ in 0..300 {
        if cond() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    false
}

/// A consumer that keeps the notifications it gets.
async fn consumer() -> (SbiServer, String, Arc<Mutex<Vec<Value>>>) {
    let got: Arc<Mutex<Vec<Value>>> = Arc::default();
    let sink = got.clone();
    let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
    server
        .start(move |req: SbiRequest| {
            let sink = sink.clone();
            async move {
                let body = serde_json::from_str(req.http.content.as_deref().unwrap_or("null"));
                sink.lock().unwrap().push(body.unwrap());
                SbiResponse::no_content()
            }
        })
        .await
        .expect("consumer starts");
    (server, format!("http://127.0.0.1:{}/cb", addr.port()), got)
}

/// Send `body` to the callback `uri` a source was given.
async fn notify(uri: &Value, body: Value) -> u16 {
    let path = uri
        .as_str()
        .and_then(|uri| uri.strip_prefix("http://dccf"))
        .expect("a callback under the DCCF's apiRoot")
        .to_string();
    call(SbiRequest::post(path), Some(body)).await.status
}

/// #2897: started with `--coordination`, a subscription reaches the source, with a
/// callback under the address this DCCF advertises.
#[test]
fn a_dccf_started_with_coordination_subscribes_at_the_source() {
    with_network(&[("nwdaf-1", "NWDAF")], |network| async move {
        let args = Args::parse_from([
            "nextgcore-dccfd",
            "--coordination",
            "--sbi-addr",
            "0.0.0.0",
            "--sbi-advertise",
            "10.0.0.9",
            "--nrf-uri",
            &format!("http://127.0.0.1:{}", network.port),
        ]);
        let sbi = nextgcore_core::sockaddr::SbiEndpoint::resolve_from_file(
            args.sbi_addr.as_deref(),
            args.sbi_port,
            args.sbi_advertise.as_deref(),
            "/nonexistent/dccf.yaml",
            "dccf",
            7816,
        )
        .unwrap();
        let config = coordination_config(
            &args,
            None,
            &serde_yaml::Value::Null,
            &sbi,
            nextgcore_sbi::types::UriScheme::Http,
            DCCF,
        )
        .unwrap()
        .expect("on");
        coordination::set_coordination_for_test(Some(config));

        subscribed(request("a", mobility_of("imsi-1"))).await;
        let sent = network.subscribed();
        assert_eq!(sent.len(), 1);
        let uri = sent[0]["notificationURI"].as_str().unwrap();
        assert!(
            uri.starts_with(&format!(
                "http://10.0.0.9:7816{}/",
                coordination::PRODUCER_NOTIFY_PREFIX
            )),
            "the callback is at the advertised address"
        );
    });
}

/// #2897: the flag, then the environment, then the file; an unclear value is an
/// error, and so is coordination without an address a source can reach.
#[test]
fn the_coordination_switch_is_read_from_flag_environment_and_file() {
    let file = |text: &str| serde_yaml::from_str::<serde_yaml::Value>(text).unwrap();
    let on = file("dccf: {coordination: true}");
    let none = serde_yaml::Value::Null;
    assert_eq!(coordination_requested(false, None, &none), Ok(false));
    assert_eq!(coordination_requested(true, Some("0"), &none), Ok(true));
    assert_eq!(coordination_requested(false, Some("1"), &none), Ok(true));
    assert_eq!(coordination_requested(false, Some("0"), &on), Ok(false));
    assert_eq!(coordination_requested(false, Some(""), &on), Ok(true));
    assert_eq!(coordination_requested(false, None, &on), Ok(true));
    assert!(coordination_requested(false, Some("maybe"), &on).is_err());
    assert!(coordination_requested(false, None, &file("dccf: {coordination: 3}")).is_err());

    let config = |arguments: &[&str]| {
        let args = Args::parse_from([&["nextgcore-dccfd", "--coordination"], arguments].concat());
        let sbi = nextgcore_core::sockaddr::SbiEndpoint::resolve_from_file(
            args.sbi_addr.as_deref(),
            None,
            args.sbi_advertise.as_deref(),
            "/nonexistent/dccf.yaml",
            "dccf",
            7816,
        )
        .unwrap();
        coordination_config(
            &args,
            None,
            &none,
            &sbi,
            nextgcore_sbi::types::UriScheme::Https,
            DCCF,
        )
    };
    let v6 = config(&["--sbi-addr", "2001:db8::9"]).unwrap().unwrap();
    assert_eq!(v6.own_api_root, "https://[2001:db8::9]:7816");
    assert!(config(&["--nrf-uri", ""]).is_err(), "no NRF");
}

/// #2898: two UEs are two subscriptions at the source, and each consumer gets the
/// data of its own UE only.
#[test]
fn consumers_of_different_ues_do_not_get_each_others_data() {
    with_network(&[("nwdaf-1", "NWDAF")], |network| async move {
        let (server_a, uri_a, got_a) = consumer().await;
        let (server_b, uri_b, got_b) = consumer().await;
        for (corr, supi, uri) in [("a", "imsi-1", &uri_a), ("b", "imsi-2", &uri_b)] {
            let mut body = request(corr, mobility_of(supi));
            body["anaNotifUri"] = json!(uri);
            subscribed(body).await;
        }
        let sent = network.subscribed();
        assert_eq!(sent.len(), 2, "one for each UE");

        let analytics = json!({"eventNotifications": [{"event": "UE_MOBILITY", "ueMobs": [1]}]});
        assert_eq!(
            notify(&sent[0]["notificationURI"], analytics.clone()).await,
            204
        );
        assert!(eventually(|| !got_a.lock().unwrap().is_empty()).await);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(got_b.lock().unwrap().is_empty(), "not the data of b's UE");
        let got = got_a.lock().unwrap().clone();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0]["anaNotifCorrId"], "a");
        assert_eq!(got[0]["anaNotifications"], json!([analytics]));
        server_a.stop().await.ok();
        server_b.stop().await.ok();
    });
}

/// #2898: shared only when the whole data specification is equal, whatever the
/// order of its attributes and whoever asks.
#[test]
fn only_equal_requests_share_a_producer_subscription() {
    let load = |threshold: u32, period: u32| {
        json!({
            "eventSubscriptions": [{"event": "NF_LOAD", "nfLoadLvlThds": [{"nfLoadLevel": threshold}]}],
            "evtReq": {"notifMethod": "PERIODIC", "repPeriod": period}
        })
    };
    with_network(&[("nwdaf-1", "NWDAF")], |network| async move {
        let mut first = load(80, 10);
        first["notifCorrId"] = json!("mine");
        first["notificationURI"] = json!("http://consumer/direct");
        subscribed(request("a", first)).await;
        let reordered = r#"{"evtReq": {"repPeriod": 10, "notifMethod": "PERIODIC"},
            "eventSubscriptions": [{"nfLoadLvlThds": [{"nfLoadLevel": 80}], "event": "NF_LOAD"}]}"#;
        subscribed(request("b", serde_json::from_str(reordered).unwrap())).await;
        assert_eq!(network.subscribed().len(), 1, "equal requests share");

        subscribed(request("c", load(90, 10))).await;
        assert_eq!(network.subscribed().len(), 2, "another threshold");
        subscribed(request("d", load(80, 20))).await;
        assert_eq!(network.subscribed().len(), 3, "another period");
    });
}

/// #2900: the AMF gets an `AmfCreateEventSubscription` (TS 29.518) with the DCCF's
/// callback, and the consumer gets the AMF's report as `amfEventNotifs`.
#[test]
fn data_of_an_amf_is_collected_in_its_own_form() {
    with_network(&[("amf-1", "AMF")], |network| async move {
        let (server, uri, got) = consumer().await;
        subscribed(json!({
            "dataNotifCorrId": "a", "dataNotifUri": uri, "targetNfId": "amf-1",
            "dataSub": {"amfDataSub": {
                "eventList": [{"type": "LOCATION_REPORT"}], "supi": "imsi-1",
                "eventNotifyUri": "http://consumer/direct", "notifyCorrelationId": "x",
                "nfId": CONSUMER, "subsChangeNotifyUri": "http://consumer/changes"
            }}
        }))
        .await;
        let (path, body) = network.of("POST").remove(0);
        assert_eq!(path, "/namf-evts/v1/subscriptions");
        let sent = &body["subscription"];
        assert_eq!(sent["eventList"], json!([{"type": "LOCATION_REPORT"}]));
        assert_eq!(sent["supi"], "imsi-1");
        assert_eq!(sent["nfId"], DCCF);
        assert!(sent["notifyCorrelationId"]
            .as_str()
            .unwrap()
            .starts_with("dccf-"));
        assert_eq!(sent.get("subsChangeNotifyUri"), None);

        let report = json!({
            "notifyCorrelationId": sent["notifyCorrelationId"],
            "reportList": [{"type": "LOCATION_REPORT", "supi": "imsi-1"}]
        });
        assert_eq!(notify(&sent["eventNotifyUri"], report.clone()).await, 204);
        assert!(eventually(|| !got.lock().unwrap().is_empty()).await);
        let got = got.lock().unwrap().clone();
        assert_eq!(got[0]["dataNotif"], json!({"amfEventNotifs": [report]}));
        assert_eq!(got[0]["dataNotifCorrId"], "a");
        assert!(got[0]["timeStamp"].is_string());
        assert_eq!(got[0].as_object().unwrap().len(), 3);
        server.stop().await.ok();
    });
}

/// #2900: `nsmf-event-exposure` is found, and the SMF gets an `NsmfEventExposure`
/// (TS 29.508).
#[test]
fn data_of_an_smf_is_collected_in_its_own_form() {
    with_network(&[("smf-1", "SMF")], |network| async move {
        let (server, uri, got) = consumer().await;
        subscribed(json!({
            "dataNotifCorrId": "a", "dataNotifUri": uri, "targetNfId": "smf-1",
            "dataSub": {"smfDataSub": {
                "eventSubs": [{"event": "PDU_SES_EST"}], "anyUeInd": true,
                "notifUri": "http://consumer/direct", "notifId": "x",
                "altNotifFqdns": ["consumer.example"]
            }}
        }))
        .await;
        let (path, sent) = network.of("POST").remove(0);
        assert_eq!(path, "/nsmf-event-exposure/v1/subscriptions");
        assert_eq!(sent["eventSubs"], json!([{"event": "PDU_SES_EST"}]));
        assert!(sent["notifId"].as_str().unwrap().starts_with("dccf-"));
        assert_eq!(sent.get("altNotifFqdns"), None);

        let report = json!({
            "notifId": sent["notifId"], "eventNotifs": [{"event": "PDU_SES_EST"}]
        });
        assert_eq!(notify(&sent["notifUri"], report.clone()).await, 204);
        assert!(eventually(|| !got.lock().unwrap().is_empty()).await);
        let got = got.lock().unwrap().clone();
        assert_eq!(got[0]["dataNotif"], json!({"smfEventNotifs": [report]}));
        server.stop().await.ok();
    });
}

/// #2900: a source this DCCF cannot collect from is refused, and nobody is asked.
#[test]
fn an_unsupported_source_is_refused() {
    with_network(&[("udm-1", "UDM")], |network| async move {
        for (data, status) in [
            (json!({"udmDataSub": {}}), 501),
            (json!({}), 400),
            (json!({"amfDataSub": 1}), 400),
            (json!({"amfDataSub": {}}), 400),
            (json!({"amfDataSub": {}, "smfDataSub": {}}), 400),
        ] {
            let resp = subscribe(json!({
                "dataNotifCorrId": "a", "dataNotifUri": "http://c/cb", "targetNfId": "udm-1",
                "dataSub": data
            }))
            .await;
            assert_eq!(resp.status, status, "{data}");
            if status == 400 {
                assert_eq!(
                    cause(&resp).as_deref(),
                    Some("SUBSCRIPTION_CANNOT_BE_SERVED")
                );
            }
        }
        assert_eq!(dccf_context_subscription_count(), 0);
        assert!(network.state().seen.is_empty());
    });
}

/// #2901: the producer subscription is deleted at the right resource, whichever form
/// its `Location` has.
#[test]
fn a_producer_subscription_is_deleted_at_its_own_resource() {
    with_network(&[("nwdaf-1", "NWDAF")], |network| async move {
        for (n, answer) in [Answer::RelativeLocation, Answer::AbsoluteLocation]
            .into_iter()
            .enumerate()
        {
            network.state().answer = answer;
            let resource = subscribed(request("a", mobility_of("imsi-1"))).await;
            assert_eq!(call(SbiRequest::delete(resource), None).await.status, 204);
            assert_eq!(network.deleted().len(), n + 1);
            assert_eq!(
                network.deleted()[n],
                format!("/nnwdaf-eventssubscription/v1/subscriptions/{}", n + 1)
            );
        }
        network.state().answer = Answer::NoLocation;
        let resp = subscribe(request("a", mobility_of("imsi-1"))).await;
        assert_eq!(resp.status, 502, "nothing could delete that one");
        assert_eq!(network.deleted().len(), 2, "no DELETE of the collection");
        assert_eq!(dccf_context_subscription_count(), 0);
    });
}

/// #2901: a DELETE the producer cannot serve for the moment is sent again.
#[test]
fn a_failed_delete_is_tried_again() {
    with_network(&[("nwdaf-1", "NWDAF")], |network| async move {
        network.state().failing_deletes = 1;
        let resource = subscribed(request("a", mobility_of("imsi-1"))).await;
        assert_eq!(call(SbiRequest::delete(resource), None).await.status, 204);
        assert_eq!(network.deleted().len(), 1);
        assert!(eventually(|| network.deleted().len() == 2).await);
        assert_eq!(network.deleted()[0], network.deleted()[1]);
    });
}

/// #2899: every way in which no data can come is an error, and the subscription is
/// not kept.
#[test]
fn a_subscription_no_source_serves_is_refused() {
    with_network(
        &[("nwdaf-1", "NWDAF"), ("amf-1", "AMF")],
        |network| async move {
            let to = |target: &str| {
                let mut body = request("a", mobility_of("imsi-1"));
                body["targetNfId"] = json!(target);
                body
            };
            for (target, why) in [
                ("nwdaf-9", "not registered"),
                ("amf-1", "offers no analytics"),
                ("x/../y", "not an NF instance ID"),
            ] {
                let resp = subscribe(to(target)).await;
                assert_eq!(resp.status, 400, "{why}");
                assert_eq!(
                    cause(&resp).as_deref(),
                    Some("SUBSCRIPTION_CANNOT_BE_SERVED")
                );
            }
            assert!(network.state().seen.is_empty());
            network.state().answer = Answer::Refuse;
            assert_eq!(subscribe(to("nwdaf-1")).await.status, 502);
            assert_eq!(dccf_context_subscription_count(), 0);
            assert_eq!(dccf_context_producer_sub_count(), 0);
        },
    );
}

/// #2899: a consumer that joins a create in flight gets the outcome of it.
#[test]
fn a_consumer_that_joined_a_failed_create_is_refused_too() {
    with_network(&[("nwdaf-1", "NWDAF")], |network| async move {
        network.state().answer = Answer::Refuse;
        network.state().delay = Duration::from_millis(300);
        let first = tokio::spawn(subscribe(request("a", mobility_of("imsi-1"))));
        assert!(eventually(|| network.subscribed().len() == 1).await);
        let second = tokio::spawn(subscribe(request("b", mobility_of("imsi-1"))));
        assert_eq!(first.await.unwrap().status, 502);
        assert_eq!(second.await.unwrap().status, 502);
        assert_eq!(network.subscribed().len(), 1, "it joined");
        assert_eq!(dccf_context_subscription_count(), 0);
    });
}

/// #2899: without `targetNfId` the source is the only NF of its type; with more than
/// one the consumer has to say which, or name their set.
#[test]
fn a_source_that_is_not_named_is_found_at_the_nrf() {
    with_network(&[("nwdaf-1", "NWDAF")], |network| async move {
        let mut body = request("a", mobility_of("imsi-1"));
        body.as_object_mut().unwrap().remove("targetNfId");
        subscribed(body.clone()).await;
        subscribed(request("b", mobility_of("imsi-1"))).await;
        assert_eq!(network.subscribed().len(), 1, "the same source: shared");

        network.state().nfs.push(("nwdaf-2".to_string(), "NWDAF"));
        body["anaSub"] = mobility_of("imsi-2");
        let resp = subscribe(body.clone()).await;
        assert_eq!(resp.status, 400);
        assert_eq!(
            cause(&resp).as_deref(),
            Some("SUBSCRIPTION_CANNOT_BE_SERVED")
        );
        body["targetNfSetId"] = json!("set1.nwdafset.5gc.mnc001.mcc001");
        subscribed(body.clone()).await;

        body.as_object_mut().unwrap().remove("targetNfSetId");
        network.state().nfs.clear();
        let resp = subscribe(body).await;
        assert_eq!(
            cause(&resp).as_deref(),
            Some("SUBSCRIPTION_CANNOT_BE_SERVED")
        );
    });
}

/// #2904: the analytics an NWDAF registered are collected from that NWDAF; other
/// analytics are not, and an update changes what is registered.
#[test]
fn a_registered_collection_profile_names_the_source() {
    let nfs = &[("nwdaf-1", "NWDAF"), ("nwdaf-2", "NWDAF")];
    with_network(nfs, |network| async move {
        let profile = |supi: &str| json!({"nwdafId": "nwdaf-2", "anaSub": mobility_of(supi)});
        let resp = call_as(
            "nwdaf-2",
            SbiRequest::post(profiles::PROFILES_PATH),
            Some(profile("imsi-1")),
        )
        .await;
        assert_eq!(resp.status, 201);
        let resource = resp.http.get_header("location").expect("Location").clone();
        assert!(resource.starts_with(profiles::PROFILES_PATH));

        let unnamed = |supi: &str| {
            let mut body = request("a", mobility_of(supi));
            body.as_object_mut().unwrap().remove("targetNfId");
            body
        };
        let id = subscribed(unnamed("imsi-1")).await;
        let id = id.rsplit('/').next().unwrap();
        let scope = dccf_context_get_subscription(id).unwrap().scope;
        assert_eq!(scope.target.as_deref(), Some("nwdaf-2"));
        assert_eq!(network.subscribed().len(), 1);
        assert_eq!(subscribe(unnamed("imsi-2")).await.status, 400);

        let put = SbiRequest::put(resource);
        let put = call_as("nwdaf-2", put, Some(profile("imsi-2"))).await;
        assert_eq!(put.status, 200);
        subscribed(unnamed("imsi-2")).await;
        assert_eq!(subscribe(unnamed("imsi-1")).await.status, 400);
    });
}

/// #2904: a profile that does not say what is held, or by whom, is refused.
#[test]
fn an_incomplete_collection_profile_is_refused() {
    with_network(&[], |_network| async move {
        let ana = mobility_of("imsi-1");
        for (body, cause_wanted) in [
            (json!([]), "INVALID_MSG_FORMAT"),
            (json!({"nwdafId": "n"}), "MANDATORY_IE_MISSING"),
            (json!({"anaSub": ana}), "MANDATORY_IE_MISSING"),
            (
                json!({"nwdafId": "n", "anaSub": {}}),
                "MANDATORY_IE_MISSING",
            ),
            (
                json!({"adrfId": "n", "dataSub": {}}),
                "MANDATORY_IE_MISSING",
            ),
            (
                json!({"nwdafId": "n", "adrfId": "a", "anaSub": ana}),
                "MANDATORY_IE_INCORRECT",
            ),
            (
                json!({"nwdafId": "n", "anaSub": ana, "dataSub": {"a": 1}}),
                "MANDATORY_IE_INCORRECT",
            ),
            (
                json!({"nwdafId": "../n", "anaSub": ana}),
                "MANDATORY_IE_INCORRECT",
            ),
        ] {
            let resp = call(
                SbiRequest::post(profiles::PROFILES_PATH),
                Some(body.clone()),
            )
            .await;
            assert_eq!(resp.status, 400, "{body}");
            assert_eq!(cause(&resp).as_deref(), Some(cause_wanted), "{body}");
        }
        assert!(profiles::registered_nfs().is_empty());
        let get = call(SbiRequest::get(profiles::PROFILES_PATH), None).await;
        assert_eq!(get.status, 405);
    });
}

/// #2909: the profiles of an NF that has left the network go; those of an NF the NRF
/// knows, or cannot be asked about, stay.
#[test]
fn the_profiles_of_a_departed_nf_are_dropped() {
    let nfs = &[("nwdaf-1", "NWDAF"), ("nwdaf-2", "NWDAF")];
    with_network(nfs, |network| async move {
        for nf in ["nwdaf-1", "nwdaf-2"] {
            let body = json!({"nwdafId": nf, "anaSub": mobility_of("imsi-1")});
            let post = SbiRequest::post(profiles::PROFILES_PATH);
            assert_eq!(call_as(nf, post, Some(body)).await.status, 201);
        }
        coordination::sweep_profiles().await;
        assert_eq!(profiles::registered_nfs().len(), 2);
        network.state().nfs.remove(0);
        coordination::sweep_profiles().await;
        assert_eq!(
            profiles::registered_nfs().into_iter().collect::<Vec<_>>(),
            ["nwdaf-2"]
        );
    });
}

/// #2902: a PUT for other data moves the consumer to a new producer subscription; one
/// for the same data asks the source nothing; one that is refused changes nothing.
#[test]
fn an_update_moves_the_producer_subscription() {
    with_network(&[("nwdaf-1", "NWDAF")], |network| async move {
        let resource = subscribed(request("a", mobility_of("imsi-1"))).await;
        let put = |body: Value| call(SbiRequest::put(resource.clone()), Some(body));

        assert_eq!(put(request("b", mobility_of("imsi-1"))).await.status, 200);
        assert_eq!(network.state().seen.len(), 1, "the same data");

        assert_eq!(put(request("b", mobility_of("imsi-2"))).await.status, 200);
        assert_eq!(network.subscribed().len(), 2);
        assert!(eventually(|| network.deleted().len() == 1).await);
        assert!(network.deleted()[0].ends_with("/1"), "the old one");
        assert_eq!(dccf_context_producer_sub_count(), 1);

        network.state().answer = Answer::Refuse;
        assert_eq!(put(request("c", mobility_of("imsi-3"))).await.status, 502);
        let stored = dccf_context_get_subscription(resource.rsplit('/').next().unwrap());
        assert_eq!(stored.unwrap().resource.notif_corr_id, "b", "as before");
        assert_eq!(dccf_context_producer_sub_count(), 1);
        assert_eq!(network.deleted().len(), 1, "its data still comes");
        let live = &network.subscribed()[1]["notificationURI"];
        assert_eq!(notify(live, json!({})).await, 204);
    });
}

/// #2908: a subscription deleted while its PUT runs stays deleted; the PUT is
/// answered 404 and the producer subscription made for it is deleted.
#[test]
fn an_update_does_not_bring_a_deleted_subscription_back() {
    with_network(&[("nwdaf-1", "NWDAF")], |network| async move {
        let resource = subscribed(request("a", mobility_of("imsi-1"))).await;
        network.state().delay = Duration::from_millis(300);
        let put = tokio::spawn(call(
            SbiRequest::put(resource.clone()),
            Some(request("a", mobility_of("imsi-2"))),
        ));
        assert!(eventually(|| network.subscribed().len() == 2).await);
        assert_eq!(call(SbiRequest::delete(resource), None).await.status, 204);
        assert_eq!(put.await.unwrap().status, 404);
        assert_eq!(dccf_context_subscription_count(), 0);
        assert_eq!(dccf_context_producer_sub_count(), 0);
        assert!(eventually(|| network.deleted().len() == 2).await);
    });
}

/// #2908: of two updates that run together the later one to finish is refused, and
/// the claim it made is released.
#[test]
fn an_update_that_lost_against_another_is_refused() {
    with_network(&[("nwdaf-1", "NWDAF")], |network| async move {
        let resource = subscribed(request("a", mobility_of("imsi-1"))).await;
        network.state().delay = Duration::from_millis(300);
        let slow = tokio::spawn(call(
            SbiRequest::put(resource.clone()),
            Some(request("slow", mobility_of("imsi-2"))),
        ));
        assert!(eventually(|| network.subscribed().len() == 2).await);
        network.state().delay = Duration::ZERO;
        let quick = call(
            SbiRequest::put(resource),
            Some(request("quick", mobility_of("imsi-3"))),
        )
        .await;
        assert_eq!(quick.status, 200);
        assert_eq!(slow.await.unwrap().status, 409);
        assert_eq!(dccf_context_producer_sub_count(), 1);
        assert!(eventually(|| network.deleted().len() == 2).await);
    });
}

/// #3280: a request that ends by itself has a producer subscription of its own, so the
/// second of two equal ones gets its report too; those without an end still share.
#[test]
fn requests_with_an_end_do_not_share_a_producer_subscription_3280() {
    let ends = [
        json!({"maxReportNbr": 1}),
        json!({"notifMethod": "ONE_TIME"}),
        json!({"monDur": "2050-01-01T00:00:00Z"}),
    ];
    for evt_req in ends {
        with_network(&[("nwdaf-1", "NWDAF")], |network| async move {
            let (server, uri, got) = consumer().await;
            let mut spec = mobility_of("imsi-1");
            spec["evtReq"] = evt_req;
            for (n, corr) in ["first", "second"].into_iter().enumerate() {
                let mut body = request(corr, spec.clone());
                body["anaNotifUri"] = json!(uri);
                subscribed(body).await;
                let sent = network.subscribed();
                assert_eq!(sent.len(), n + 1, "one for each request");
                let report = json!({"eventNotifications": [{"event": "UE_MOBILITY"}]});
                assert_eq!(notify(&sent[n]["notificationURI"], report).await, 204);
                assert!(eventually(|| got.lock().unwrap().len() == n + 1).await);
                assert_eq!(got.lock().unwrap()[n]["anaNotifCorrId"], corr);
            }
            server.stop().await.ok();
        });
    }
    with_network(&[("nwdaf-1", "NWDAF")], |network| async move {
        subscribed(request("a", mobility_of("imsi-1"))).await;
        subscribed(request("b", mobility_of("imsi-1"))).await;
        assert_eq!(network.subscribed().len(), 1, "no end: shared");
    });
}

#[test]
fn the_end_of_a_subscription_is_found_for_each_source_3280() {
    use data_mgmt::ends_by_itself;
    for spec in [
        json!({"eventList": [{"type": "LOCATION_REPORT", "maxReports": 2}]}),
        json!({"options": {"trigger": "ONE_TIME"}}),
        json!({"options": {"trigger": "CONTINUOUS", "expiry": "2050-01-01T00:00:00Z"}}),
        json!({"eventSubs": [{"event": "UP_PATH_CH"}], "notifMethod": "ONE_TIME"}),
        json!({"expiry": "2050-01-01T00:00:00Z"}),
    ] {
        assert!(ends_by_itself(&spec), "{spec}");
    }
    for spec in [
        json!({"options": {"trigger": "CONTINUOUS"}}),
        json!({"evtReq": {"notifMethod": "PERIODIC", "repPeriod": 10, "monDur": null}}),
        json!({"eventSubs": [{"event": "ONE_TIME"}]}),
    ] {
        assert!(!ends_by_itself(&spec), "{spec}");
    }
}

/// #3320: the reports in the answer of the source reach the consumer, with the answer to its
/// POST or PUT, and each of two equal requests has its own.
#[test]
fn the_immediate_reports_reach_the_consumer_3320() {
    with_network(&[("nwdaf-1", "NWDAF")], |network| async move {
        let reports = json!([{"event": "UE_MOBILITY", "ueMobs": [{"ts": "now"}]}]);
        network.state().reports = json!({ "eventNotifications": reports });
        let mut spec = mobility_of("imsi-1");
        spec["evtReq"] = json!({"immRep": true});
        let mut resource = String::new();
        for corr in ["a", "b"] {
            let resp = subscribe(request(corr, spec.clone())).await;
            assert_eq!(resp.status, 201);
            let body: Value = serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
            assert_eq!(body["anaSub"]["eventNotifications"], reports);
            resource = resp.http.get_header("location").unwrap().clone();
        }
        assert_eq!(network.subscribed().len(), 2);
        // An update that asks again gets one again; without a report nothing is added.
        spec["eventSubscriptions"][0]["tgtUe"]["supis"] = json!(["imsi-2"]);
        let update = |spec: &Value| {
            let body = request("b", spec.clone());
            call(SbiRequest::put(&resource), Some(body))
        };
        let resp = update(&spec).await;
        let body: Value = serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["anaSub"]["eventNotifications"], reports);
        network.state().reports = json!({ "eventNotifications": [] });
        let resp = update(&spec).await;
        let body: Value = serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body, request("b", spec));
    });
}

/// #3320: an SMF's reports have a place in its subscription. An AMF's have none, so they
/// come as a notification.
#[test]
fn the_immediate_reports_of_nf_events_reach_the_consumer_3320() {
    with_network(
        &[("amf-1", "AMF"), ("smf-1", "SMF")],
        |network| async move {
            let (server, uri, got) = consumer().await;
            let data = |corr: &str, spec: Value| json!({"dataNotifCorrId": corr, "dataNotifUri": uri, "dataSub": spec});
            let answer = |resp: SbiResponse| -> Value {
                assert_eq!(resp.status, 201);
                serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap()
            };
            let reports = json!([{"event": "PDU_SES_EST", "timeStamp": "now"}]);
            network.state().reports = json!({ "eventNotifs": reports });
            let spec = json!({"smfDataSub": {
                "eventSubs": [{"event": "PDU_SES_EST"}], "ImmeRep": true,
            }});
            let body = answer(subscribe(data("s", spec)).await);
            assert_eq!(body["dataSub"]["smfDataSub"]["eventNotifs"], reports);

            let reports = json!([{"type": "LOCATION_REPORT", "supi": "imsi-1"}]);
            network.state().reports = json!({ "reportList": reports });
            let spec = json!({"amfDataSub": {
                "eventList": [{"type": "LOCATION_REPORT", "immediateFlag": true}], "supi": "imsi-1",
            }});
            let body = answer(subscribe(data("a", spec.clone())).await);
            assert_eq!(body["dataSub"], spec);
            assert!(eventually(|| !got.lock().unwrap().is_empty()).await);
            let told = got.lock().unwrap().clone();
            assert_eq!(told.len(), 1);
            assert_eq!(told[0]["dataNotifCorrId"], "a");
            assert_eq!(
                told[0]["dataNotif"],
                json!({"amfEventNotifs": [{ "reportList": reports }]})
            );

            // Not yet asked for: the window starts later.
            let mut later = data("l", spec);
            later["timePeriod"] = window(60, 120);
            answer(subscribe(later).await);
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(got.lock().unwrap().len(), 1);
            server.stop().await.ok();
        },
    );
}

/// #2905: what this DCCF does not do is refused by name, on POST and PUT, and nothing is
/// asked of a producer.
#[test]
fn attributes_without_effect_are_refused_2905() {
    with_network(&[("nwdaf-1", "NWDAF")], |network| async move {
        let resource = subscribed(request("a", mobility_of("imsi-1"))).await;
        for name in [
            "formatInstruct",
            "procInstructs",
            "notifEndpoints",
            "adrfId",
            "ardfSetId",
            "storeInd",
            "storeHandl",
        ] {
            let mut body = request("b", mobility_of("imsi-2"));
            body[name] = json!("x");
            let put = call(SbiRequest::put(&resource), Some(body.clone())).await;
            for resp in [subscribe(body).await, put] {
                assert_eq!(resp.status, 501, "{name}");
                assert!(resp.http.content.unwrap().contains(name), "{name}");
            }
        }
        assert_eq!(network.subscribed().len(), 1);
    });
}

fn window(from: i64, until: i64) -> Value {
    let at = |secs: i64| nextgcore_sbi::datetime::epoch_to_rfc3339_signed(epoch_now() + secs);
    json!({"startTime": at(from), "stopTime": at(until)})
}

#[test]
fn a_time_window_that_cannot_be_served_is_refused_2905() {
    with_network(&[("nwdaf-1", "NWDAF")], |network| async move {
        for (period, status) in [
            (window(-3600, -60), 501),
            (window(-3600, 60), 501),
            (window(60, 60), 400),
            (json!({"startTime": "now"}), 400),
            (json!("today"), 400),
        ] {
            let mut body = request("a", mobility_of("imsi-1"));
            body["timePeriod"] = period.clone();
            let resp = subscribe(body).await;
            assert_eq!(resp.status, status, "{period}");
            if status == 400 {
                assert_eq!(cause(&resp).as_deref(), Some("OPTIONAL_IE_INCORRECT"));
            }
        }
        assert!(network.subscribed().is_empty());
    });
}

/// A PUT late in its own window is no request for old data. One that moves the start back
/// is, and one after the end is refused.
#[test]
fn an_update_late_in_its_window_is_accepted_2905() {
    with_network(&[("nwdaf-1", "NWDAF")], |network| async move {
        let mut body = request("a", mobility_of("imsi-1"));
        body["timePeriod"] = window(-30, 3600);
        let resource = subscribed(body.clone()).await;
        // As if the subscription were an hour old.
        let id = resource.rsplit('/').next().unwrap();
        let mut stored = dccf_context_get_subscription(id).unwrap();
        let old = window(-3600, 3600);
        stored.resource.time_period = Some(old.clone());
        assert!(dccf_context_store_subscription(stored));

        let put = |body: &Value| call(SbiRequest::put(&resource), Some(body.clone()));
        body["timePeriod"] = old.clone();
        assert_eq!(put(&body).await.status, 200, "the same window");
        body["timePeriod"]["stopTime"] = window(0, 7200)["stopTime"].clone();
        assert_eq!(put(&body).await.status, 200, "a later end");
        body["timePeriod"] = window(-7200, 3600);
        assert_eq!(put(&body).await.status, 501, "an earlier start");
        body["timePeriod"] = old;
        body["timePeriod"]["stopTime"] = window(0, -60)["stopTime"].clone();
        assert_eq!(put(&body).await.status, 501, "an end in the past");
        assert_eq!(network.subscribed().len(), 1);
    });
}

/// A window that ends while the producer has not answered yet leaves no producer
/// subscription, for a POST and for a PUT that asks for other data.
#[test]
fn a_window_that_ends_during_the_create_leaves_no_producer_subscription() {
    with_network(&[("nwdaf-1", "NWDAF")], |network| async move {
        network.state().delay = Duration::from_millis(300);
        let mut body = request("a", mobility_of("imsi-1"));
        body["timePeriod"] = window(-1, 100);
        let post = tokio::spawn(subscribe(body.clone()));
        assert!(eventually(|| network.subscribed().len() == 1).await);
        end_windows(epoch_now() + 200);
        assert_eq!(post.await.unwrap().status, 500);
        assert_eq!(dccf_context_subscription_count(), 0);
        assert_eq!(dccf_context_producer_sub_count(), 0);
        assert!(eventually(|| network.deleted().len() == 1).await);

        let resource = subscribed(body.clone()).await;
        body["anaSub"] = request("a", mobility_of("imsi-2"))["anaSub"].clone();
        let put = tokio::spawn(call(SbiRequest::put(resource), Some(body)));
        assert!(eventually(|| network.subscribed().len() == 3).await);
        end_windows(epoch_now() + 200);
        assert_eq!(put.await.unwrap().status, 404);
        assert_eq!(dccf_context_producer_sub_count(), 0);
        assert!(eventually(|| network.deleted().len() == 3).await);
    });
}

/// The window can also end between the storing of the subscription and the claim.
#[test]
fn a_claim_without_its_subscription_is_released() {
    with_network(&[("nwdaf-1", "NWDAF")], |network| async move {
        let body = request("a", mobility_of("imsi-1"));
        let sub =
            data_mgmt::DataManagementSubsc::parse(data_mgmt::Collection::Analytics, &body).unwrap();
        let scope = coordination::resolve_scope(&sub).await.unwrap();
        let claim = UnusedClaim::of("gone", &scope);
        coordination::ensure_producer_subscription("gone", &scope, &sub)
            .await
            .unwrap();
        assert_eq!(dccf_context_producer_sub_count(), 1);
        drop(claim);
        assert_eq!(dccf_context_producer_sub_count(), 0);
        assert!(eventually(|| network.deleted().len() == 1).await);
    });
}

/// #2905: data is sent inside the window only. At its end the consumer is told, and the
/// producer subscription goes unless another consumer uses it.
#[test]
fn a_subscription_ends_with_its_time_window_2905() {
    with_network(&[("nwdaf-1", "NWDAF")], |network| async move {
        let (server, uri, got) = consumer().await;
        let ask = |corr: &str, supi: &str, period: Value| {
            let mut body = request(corr, mobility_of(supi));
            body["anaNotifUri"] = json!(uri);
            body["timePeriod"] = period;
            body
        };
        // Two equal requests, one without a window, and one whose window is not open yet.
        let ending = subscribed(ask("ending", "imsi-1", window(-1, 100))).await;
        let staying = subscribed(ask("staying", "imsi-1", Value::Null)).await;
        let later = subscribed(ask("later", "imsi-2", window(50, 100))).await;
        let sent = network.subscribed();
        assert_eq!(sent.len(), 2);
        let report = json!({"eventNotifications": [{"event": "UE_MOBILITY"}]});
        for n in [0, 1] {
            assert_eq!(
                notify(&sent[n]["notificationURI"], report.clone()).await,
                204
            );
        }
        let corr_ids = || -> Vec<String> {
            let got = got.lock().unwrap();
            let mut all: Vec<_> = got
                .iter()
                .map(|n| n["anaNotifCorrId"].as_str().unwrap().to_string())
                .collect();
            all.sort();
            all
        };
        assert!(eventually(|| corr_ids() == ["ending", "staying"]).await);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(corr_ids(), ["ending", "staying"], "not before the window");

        end_windows(epoch_now() + 60);
        assert_eq!(got.lock().unwrap().len(), 2, "no window is over yet");
        got.lock().unwrap().clear();
        end_windows(epoch_now() + 200);
        assert!(eventually(|| corr_ids() == ["ending", "later"]).await);
        for told in got.lock().unwrap().iter() {
            assert_eq!(told["terminationReq"], true);
            assert!(told.get("anaNotifications").is_none());
        }
        assert!(eventually(|| network.deleted().len() == 1).await);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(network.deleted().len(), 1, "the shared one is still in use");
        let exists = |resource: &str| {
            let id = resource.rsplit('/').next().unwrap().to_string();
            dccf_context_get_subscription(&id).is_some()
        };
        assert!(!exists(&ending) && !exists(&later));
        assert!(exists(&staying));
        server.stop().await.ok();
    });
}

/// #3279: both collections with their own names, for create, update and delete. A
/// subscription is in its own collection only, and is not read back (TS 29.574
/// Table 5.1.3.1-1).
#[test]
fn both_collections_are_managed_by_their_own_names_3279() {
    with_network(
        &[("nwdaf-1", "NWDAF"), ("amf-1", "AMF")],
        |network| async move {
            let data = |supi: &str| {
                json!({
                    "dataNotifCorrId": "c", "dataNotifUri": "http://127.0.0.1:9/cb",
                    "suppFeat": "F", "dataSub": {"amfDataSub": {
                        "eventList": [{"type": "LOCATION_REPORT"}], "supi": supi
                    }}
                })
            };
            let ana = |supi: &str| request("c", mobility_of(supi));
            let bodies = [
                (Collection::Analytics, ana("imsi-1"), ana("imsi-2")),
                (Collection::Data, data("imsi-1"), data("imsi-2")),
            ];
            for (n, (collection, first, second)) in bodies.into_iter().enumerate() {
                let resource = subscribed(first).await;
                let id = resource
                    .strip_prefix(&format!("{}/", collection.path()))
                    .expect("in its own collection");
                let other = match collection {
                    Collection::Analytics => Collection::Data,
                    Collection::Data => Collection::Analytics,
                };
                let elsewhere = format!("{}/{id}", other.path());
                let get = call(SbiRequest::get(&resource), None).await;
                assert_eq!(get.status, 405);
                let delete = call(SbiRequest::delete(&elsewhere), None).await;
                assert_eq!(delete.status, 404);
                let put = call(SbiRequest::put(&elsewhere), Some(second.clone())).await;
                assert_eq!(put.status, 404);

                let put = call(SbiRequest::put(&resource), Some(second.clone())).await;
                assert_eq!(put.status, 200);
                let updated: Value =
                    serde_json::from_str(put.http.content.as_deref().unwrap()).unwrap();
                let mut want = second;
                if collection == Collection::Data {
                    want["suppFeat"] = json!("9");
                }
                assert_eq!(updated, want);
                let deleted = |n: usize| network.deleted().len() == n;
                assert!(eventually(|| deleted(2 * n + 1)).await);
                let delete = call(SbiRequest::delete(&resource), None).await;
                assert_eq!(delete.status, 204);
                assert!(deleted(2 * n + 2));
            }
            // The paths of before.
            let old = "/ndccf-datamanagement/v1/subscriptions";
            let post = call(SbiRequest::post(old), Some(ana("imsi-1"))).await;
            assert_eq!(post.status, 404);
            let transfer = "/ndccf-datamanagement/v1/transfer-data-sub";
            let post = call(SbiRequest::post(transfer), Some(json!({}))).await;
            assert_eq!(post.status, 501);
        },
    );
}

/// #3279: this DCCF stores no notifications, so it refuses to mute them (TS 29.574
/// clause 4.2.2.2.4), wherever the source has the flag.
#[test]
fn muting_is_refused_3279() {
    with_network(
        &[("nwdaf-1", "NWDAF"), ("amf-1", "AMF"), ("smf-1", "SMF")],
        |network| async move {
            let data = |sub: Value| json!({"dataNotifCorrId": "c", "dataNotifUri": "http://c/cb", "dataSub": sub});
            let bodies = |flag: &str| {
                let mut ana = mobility_of("imsi-1");
                ana["evtReq"] = json!({"notifFlag": flag});
                [
                    request("c", ana),
                    data(json!({"amfDataSub": {
                        "eventList": [{"type": "LOCATION_REPORT"}],
                        "options": {"trigger": "CONTINUOUS", "notifFlag": flag}
                    }})),
                    data(json!({"smfDataSub": {
                        "eventSubs": [{"event": "PDU_SES_EST"}], "notifFlag": flag
                    }})),
                ]
            };
            for body in bodies("DEACTIVATE") {
                let resp = subscribe(body).await;
                assert_eq!(resp.status, 403);
                assert_eq!(cause(&resp).as_deref(), Some("MUTING_INSTR_NOT_ACCEPTED"));
            }
            assert!(network.subscribed().is_empty());
            for body in bodies("ACTIVATE") {
                subscribed(body).await;
            }
        },
    );
}
