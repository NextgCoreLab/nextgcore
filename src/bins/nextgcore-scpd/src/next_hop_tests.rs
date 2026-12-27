//! Requests through the SCP to a SEPP, to a further SCP and to a default notification
//! subscription (#3068, #3069, #3070). Every peer is on the loopback and keeps what it got.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use nextgcore_sbi::client::{SbiClient, SbiClientConfig};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::security::SbiProfile;
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use nextgcore_sbi::test_support::bound_listener;

use crate::next_hop::{NextHopScpYaml, NextHops, Plmn};
use crate::proxy::{unread_request_bodies, ScpProxy, ScpProxyConfig};

const TARGET: &str = "3gpp-Sbi-Target-apiRoot";
const BINDING: &str = "3gpp-Sbi-Routing-Binding";
const CCA: &str = "3gpp-Sbi-Client-Credentials";
const FOREIGN_LIST: &str = r#"[{"mcc":"001","mnc":"01"}]"#;
const FOREIGN: &str = "http://udm.5gc.mnc001.mcc001.3gppnetwork.org:8080/pre";
const PATH: &str = "/nudm-uecm/v1/registrations";

/// A peer that keeps the requests and gives each the same answer.
pub(crate) struct Peer {
    server: SbiServer,
    pub(crate) port: u16,
    got: Arc<Mutex<Vec<SbiRequest>>>,
}

impl Peer {
    pub(crate) async fn start(answer: SbiResponse) -> Self {
        let (listener, addr) = bound_listener().into_parts();
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        let got = Arc::new(Mutex::new(Vec::new()));
        let kept = got.clone();
        server
            .start(move |request: SbiRequest| {
                kept.lock().unwrap().push(request);
                let answer = answer.clone();
                async move { answer }
            })
            .await
            .expect("peer start");
        Self {
            server,
            port: addr.port(),
            got,
        }
    }

    pub(crate) async fn ok() -> Self {
        Self::start(SbiResponse::ok()).await
    }

    /// An NRF that finds these profiles, whatever it is asked.
    pub(crate) async fn nrf(profiles: serde_json::Value) -> Self {
        let found = serde_json::json!({"validityPeriod": 60, "nfInstances": profiles});
        Self::start(SbiResponse::ok().with_body(found.to_string(), "application/json")).await
    }

    pub(crate) fn uri(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    pub(crate) fn take(&self) -> Vec<SbiRequest> {
        std::mem::take(&mut self.got.lock().unwrap())
    }

    /// The one request that came since the last look.
    pub(crate) fn one(&self) -> SbiRequest {
        let mut got = self.take();
        assert_eq!(got.len(), 1, "requests");
        got.remove(0)
    }
}

/// A server for `handler`, and its port.
pub(crate) async fn serve<F, A>(handler: F) -> (SbiServer, u16)
where
    F: Fn(SbiRequest) -> A + Send + Sync + 'static,
    A: std::future::Future<Output = SbiResponse> + Send + 'static,
{
    let (listener, addr) = bound_listener().into_parts();
    let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
    server.start(handler).await.expect("start");
    (server, addr.port())
}

/// An SCP in PLMN 999-70.
pub(crate) async fn scp(
    name: &str,
    sepp: Option<&Peer>,
    scps: &[NextHopScpYaml],
    nrf: Option<&Peer>,
) -> Scp {
    let next_hops = NextHops::new(
        SbiProfile::Dev,
        vec![Plmn::parse("999:70").expect("a PLMN")],
        name,
        sepp.map(Peer::uri).as_deref(),
        scps,
    )
    .expect("next hops");
    let proxy = Arc::new(ScpProxy::new(ScpProxyConfig {
        nrf_uri: nrf.map(Peer::uri),
        own_fqdn: name.to_string(),
        next_hops,
        sbi_profile: SbiProfile::Dev,
        ..ScpProxyConfig::default()
    }));
    let (listener, addr) = bound_listener().into_parts();
    let config = unread_request_bodies(SbiServerConfig::new(addr));
    let server = SbiServer::on_listener(config, listener);
    server
        .start(move |request: SbiRequest| {
            let proxy = proxy.clone();
            async move { proxy.handle(request).await }
        })
        .await
        .expect("SCP start");
    Scp {
        _server: server,
        port: addr.port(),
    }
}

pub(crate) struct Scp {
    _server: SbiServer,
    port: u16,
}

impl Scp {
    pub(crate) fn uri(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    pub(crate) async fn send(&self, request: SbiRequest) -> SbiResponse {
        let mut config = SbiClientConfig::new("127.0.0.1", self.port)
            .with_connect_timeout(Duration::from_secs(2))
            .with_request_timeout(Duration::from_secs(5));
        config.sends_learned_binding = false;
        SbiClient::new(config)
            // Every request gets to the SCP.
            .without_overload_shedding()
            .send_request(request)
            .await
            .expect("an answer")
    }
}

/// All targets through the SCP at `uri`.
pub(crate) fn all_through(uri: String, delegate_discovery: bool) -> NextHopScpYaml {
    NextHopScpYaml {
        uri,
        domains: None,
        delegate_discovery,
    }
}

fn header(request: &SbiRequest, name: &str) -> Option<String> {
    request.http.get_header(name).cloned()
}

pub(crate) fn cause(response: &SbiResponse) -> String {
    let body: serde_json::Value =
        serde_json::from_str(response.http.content.as_deref().unwrap_or("null")).expect("JSON");
    body["cause"].as_str().unwrap_or_default().to_string()
}

/// A discovery request without what a token needs.
pub(crate) fn discovery(target: &str) -> SbiRequest {
    SbiRequest::post(PATH)
        .with_header("3gpp-Sbi-Discovery-target-nf-type", target)
        .with_header("3gpp-Sbi-Discovery-requester-nf-type", "AMF")
        .with_header("3gpp-Sbi-Discovery-service-names", "nudm-uecm")
        // So the SCP requests none.
        .with_header("Authorization", "Bearer consumer")
}

pub(crate) fn udm(port: u16, more: serde_json::Value) -> serde_json::Value {
    let mut profile = serde_json::json!({
        "nfInstanceId": "udm-1", "nfType": "UDM", "nfStatus": "REGISTERED",
        "ipv4Addresses": ["127.0.0.1"],
        "nfServices": [{"serviceInstanceId": "s", "serviceName": "nudm-uecm",
            "ipEndPoints": [{"ipv4Address": "127.0.0.1", "port": port}]}]
    });
    profile
        .as_object_mut()
        .unwrap()
        .extend(more.as_object().unwrap().clone());
    profile
}

// ----------------------------------------------------------------------------
// #3068: another PLMN
// ----------------------------------------------------------------------------

/// Model C, a notification and Model D: each goes to the SEPP with the target kept.
#[tokio::test]
async fn a_request_for_another_plmn_goes_to_the_sepp_3068() {
    let sepp = Peer::ok().await;
    let producer = Peer::ok().await;
    let foreign_udm = udm(
        producer.port,
        serde_json::json!({"plmnList": [{"mcc": "001", "mnc": "01"}]}),
    );
    let nrf = Peer::nrf(serde_json::json!([foreign_udm])).await;
    let scp = scp("scp1", Some(&sepp), &[], Some(&nrf)).await;

    let model_c = SbiRequest::post(PATH)
        .with_header(TARGET, FOREIGN)
        .with_header(BINDING, "bl=nf-instance; nfinst=udm-1")
        .with_param("ck", "7");
    assert_eq!(scp.send(model_c).await.status, 200);
    let got = sepp.one();
    assert_eq!(got.header.uri, PATH, "without the prefix of the target");
    assert_eq!(header(&got, TARGET).as_deref(), Some(FOREIGN));
    assert!(header(&got, BINDING).is_some());
    assert!(got.http.get_param("ck").is_none());
    assert!(header(&got, "Via").unwrap().contains("SCP-scp1"));

    let notification = SbiRequest::post("/cb/1")
        .with_header("3gpp-Sbi-Callback", "Nudm_UECM_DeregistrationNotification")
        .with_header(TARGET, FOREIGN);
    assert_eq!(scp.send(notification).await.status, 200);
    let got = sepp.one();
    assert_eq!(got.header.uri, "/cb/1");
    assert_eq!(header(&got, TARGET).as_deref(), Some(FOREIGN));

    // The profile has only an address, so its PLMN list decides.
    let model_d = discovery("UDM").with_header("3gpp-Sbi-Discovery-target-plmn-list", FOREIGN_LIST);
    let response = scp.send(model_d).await;
    assert_eq!(response.status, 200);
    let got = sepp.one();
    assert_eq!(header(&got, TARGET), Some(producer.uri()));
    assert!(
        header(&got, "3gpp-Sbi-Discovery-target-nf-type").is_none(),
        "the producer is selected"
    );
    assert_eq!(
        response.http.get_header(TARGET),
        Some(&producer.uri()),
        "the consumer learns the producer, not the SEPP"
    );
    assert!(producer.take().is_empty(), "nothing goes past the SEPP");
}

/// A producer at a live address is not connected to when its PLMN is another one and no
/// SEPP is known. One in the own PLMN is.
#[tokio::test]
async fn without_a_sepp_the_answer_is_504_3068() {
    let producer = Peer::ok().await;
    for (more, foreign) in [
        // Without a PLMN list, what was asked for counts.
        (serde_json::json!({}), true),
        (
            serde_json::json!({"plmnList": [{"mcc": "001", "mnc": "01"}]}),
            true,
        ),
        (
            serde_json::json!({"plmnList": [{"mcc": "999", "mnc": "70"}]}),
            false,
        ),
    ] {
        let nrf = Peer::nrf(serde_json::json!([udm(producer.port, more.clone())])).await;
        let scp = scp("scp1", None, &[], Some(&nrf)).await;
        let asked =
            || discovery("UDM").with_header("3gpp-Sbi-Discovery-target-plmn-list", FOREIGN_LIST);
        let response = scp.send(asked()).await;
        if foreign {
            assert_eq!(response.status, 504, "{more}");
            assert_eq!(cause(&response), "TARGET_NF_NOT_REACHABLE");
            assert!(producer.take().is_empty(), "{more}");
        } else {
            assert_eq!(response.status, 200, "{more}");
            producer.one();
        }

        let named = scp.send(asked().with_header(TARGET, producer.uri())).await;
        assert_eq!(named.status, 504);
        let callback = SbiRequest::post("/cb")
            .with_header("3gpp-Sbi-Callback", "Nudm_SDM_Notification")
            .with_header(TARGET, FOREIGN);
        assert_eq!(scp.send(callback).await.status, 504);
        producer.take();
    }
}

/// One producer that is overloaded does not close the way to all the others behind the
/// SEPP.
#[tokio::test]
async fn an_overloaded_producer_does_not_block_the_sepp_3068() {
    let sepp = Peer::start(SbiResponse::with_status(503)).await;
    let scp = scp("scp1", Some(&sepp), &[], None).await;
    for _ in 0..8 {
        let request = SbiRequest::get(PATH).with_header(TARGET, FOREIGN);
        assert_eq!(scp.send(request).await.status, 503);
    }
    assert_eq!(sepp.take().len(), 8);
}

// ----------------------------------------------------------------------------
// #3069: a further SCP
// ----------------------------------------------------------------------------

/// The request passes both SCPs, and the producer gets it from the second.
#[tokio::test]
async fn a_request_passes_two_scps_3069() {
    let producer = Peer::ok().await;
    let nrf = Peer::nrf(serde_json::json!([udm(
        producer.port,
        serde_json::json!({})
    )]))
    .await;
    let second = scp("scp2", None, &[], None).await;
    let first = scp(
        "scp1",
        None,
        &[all_through(second.uri(), false)],
        Some(&nrf),
    )
    .await;

    let model_c = SbiRequest::post(PATH)
        .with_header(TARGET, format!("{}/pre", producer.uri()))
        .with_header(BINDING, "bl=nf-instance; nfinst=udm-1");
    assert_eq!(first.send(model_c).await.status, 200);
    let got = producer.one();
    assert_eq!(got.header.uri, format!("/pre{PATH}"));
    assert_eq!(
        header(&got, "Via").as_deref(),
        Some("2.0 SCP-scp1, 2.0 SCP-scp2")
    );
    assert!(header(&got, TARGET).is_none());
    assert!(header(&got, BINDING).is_none());

    assert_eq!(first.send(discovery("UDM")).await.status, 200);
    let got = producer.one();
    assert_eq!(
        header(&got, "Via").as_deref(),
        Some("2.0 SCP-scp1, 2.0 SCP-scp2")
    );
}

/// What the next SCP gets: the target that the first one selected, and the binding. The
/// discovery headers and the assertion only when it is to select itself.
#[tokio::test]
async fn the_next_scp_gets_what_it_needs_3069() {
    let next = Peer::ok().await;
    let nrf = Peer::nrf(serde_json::json!([udm(9, serde_json::json!({}))])).await;
    let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
    let key = p256::ecdsa::SigningKey::from_slice(&[9u8; 32]).unwrap();
    let cca = nextgcore_sbi::oauth::mint_cca(&key, "smf-1", "NRF", now, 60, &[]);
    let request = || {
        discovery("UDM")
            .with_header(BINDING, "bl=nf-instance; nfinst=udm-1")
            .with_header(CCA, &cca)
    };

    let selecting = scp("scp1", None, &[all_through(next.uri(), false)], Some(&nrf)).await;
    assert_eq!(selecting.send(request()).await.status, 200);
    let got = next.one();
    assert_eq!(header(&got, TARGET).as_deref(), Some("http://127.0.0.1:9"));
    assert!(header(&got, BINDING).is_some());
    assert!(header(&got, "3gpp-Sbi-Discovery-target-nf-type").is_none());
    assert!(header(&got, CCA).is_none());

    nrf.take();
    let delegating = scp("scp1", None, &[all_through(next.uri(), true)], Some(&nrf)).await;
    assert_eq!(delegating.send(request()).await.status, 200);
    let got = next.one();
    assert!(header(&got, TARGET).is_none());
    assert!(header(&got, BINDING).is_some());
    assert_eq!(
        header(&got, "3gpp-Sbi-Discovery-target-nf-type").as_deref(),
        Some("UDM")
    );
    assert_eq!(header(&got, CCA).as_deref(), Some(cca.as_str()));
    assert!(nrf.take().is_empty(), "the next SCP does the discovery");

    // With a target it can still select again.
    let named = request().with_header(TARGET, "http://127.0.0.1:9");
    assert_eq!(delegating.send(named).await.status, 200);
    let got = next.one();
    assert_eq!(header(&got, TARGET).as_deref(), Some("http://127.0.0.1:9"));
    assert!(header(&got, "3gpp-Sbi-Discovery-target-nf-type").is_some());
}

/// The first SCP has no NRF, the second selects, also for a default subscription.
#[tokio::test]
async fn the_second_scp_selects_for_the_first_3069() {
    let producer = Peer::ok().await;
    let mut profile = udm(producer.port, serde_json::json!({}));
    profile["defaultNotificationSubscriptions"] = serde_json::json!([{
        "notificationType": "DATA_CHANGE_NOTIFICATION",
        "callbackUri": format!("{}/changed", producer.uri())
    }]);
    let nrf = Peer::nrf(serde_json::json!([profile])).await;
    let second = scp("scp2", None, &[], Some(&nrf)).await;
    let first = scp("scp1", None, &[all_through(second.uri(), true)], None).await;

    let response = first.send(discovery("UDM")).await;
    assert_eq!(response.status, 200);
    assert_eq!(response.http.get_header(TARGET), Some(&producer.uri()));
    assert_eq!(producer.one().header.uri, PATH);

    let response = first.send(notification("DATA_CHANGE_NOTIFICATION")).await;
    assert_eq!(response.status, 200);
    assert_eq!(producer.one().header.uri, "/changed");
}

#[tokio::test]
async fn a_next_scp_that_is_down_is_504_3069() {
    let producer = Peer::ok().await;
    for delegate in [false, true] {
        let down = all_through("http://127.0.0.1:9".to_string(), delegate);
        let scp = scp("scp1", None, &[down], None).await;
        let named = SbiRequest::get(PATH).with_header(TARGET, producer.uri());
        let mut requests = vec![named];
        if delegate {
            requests.push(discovery("UDM"));
        }
        for request in requests {
            let response = scp.send(request).await;
            assert_eq!(response.status, 504);
            assert_eq!(cause(&response), "TARGET_NF_NOT_REACHABLE");
        }
    }
    assert!(producer.take().is_empty(), "not past the next SCP");
}

// ----------------------------------------------------------------------------
// #3070: default notification subscriptions
// ----------------------------------------------------------------------------

/// A notification to a default subscription of this type.
fn notification(kind: &str) -> SbiRequest {
    SbiRequest::post("/scp-default-sub-notify-uri")
        .with_body("{}", "application/json")
        .with_header("3gpp-Sbi-Callback", "Namf_Communication_N1MessageNotify")
        .with_header("3gpp-Sbi-Discovery-target-nf-type", "AMF")
        .with_header("3gpp-Sbi-Discovery-requester-nf-type", "AMF")
        .with_header("3gpp-Sbi-Discovery-notification-type", kind)
}

fn n1(class: &str) -> SbiRequest {
    notification("N1_MESSAGES").with_header("3gpp-Sbi-Discovery-n1-msg-class", class)
}

fn n2(class: &str) -> SbiRequest {
    notification("N2_INFORMATION").with_header("3gpp-Sbi-Discovery-n2-info-class", class)
}

/// An AMF with these default subscriptions.
fn amf(subscriptions: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "nfInstanceId": "amf-1", "nfType": "AMF", "nfStatus": "REGISTERED",
        "defaultNotificationSubscriptions": subscriptions
    })
}

/// Each class gets to its own URI, with no token and without the discovery headers.
#[tokio::test]
async fn each_class_reaches_its_own_callback_uri_3070() {
    let consumer = Peer::ok().await;
    let to = |path: &str| format!("{}{path}", consumer.uri());
    let nrf = Peer::nrf(serde_json::json!([amf(serde_json::json!([
        {"notificationType": "N1_MESSAGES", "n1MessageClass": "5GMM",
         "callbackUri": to("/a/b/5gmm?x=1")},
        {"notificationType": "N1_MESSAGES", "n1MessageClass": "LPP", "callbackUri": to("/lpp")},
        {"notificationType": "N2_INFORMATION", "n2InformationClass": "RAN",
         "callbackUri": to("/ran")},
        // No class: not a subscription that anything can be sent to.
        {"notificationType": "N1_MESSAGES", "callbackUri": to("/none")}
    ]))]))
    .await;
    let scp = scp("scp1", None, &[], Some(&nrf)).await;

    for (request, path) in [
        (n1("5GMM"), "/a/b/5gmm"),
        (n1("LPP"), "/lpp"),
        (n2("RAN"), "/ran"),
    ] {
        let response = scp.send(request).await;
        assert_eq!(response.status, 200);
        assert_eq!(
            response.http.producer_id().map(String::as_str),
            Some("nfinst=amf-1")
        );
        let got = consumer.one();
        assert_eq!(got.header.uri, path);
        assert_eq!(
            got.http.get_param("x").map(String::as_str),
            (path == "/a/b/5gmm").then_some("1")
        );
        assert_eq!(got.http.content.as_deref(), Some("{}"));
        assert!(header(&got, "3gpp-Sbi-Callback").is_some());
        assert!(header(&got, "Authorization").is_none());
        assert!(header(&got, "3gpp-Sbi-Discovery-notification-type").is_none());
    }
    let asked = nrf.take();
    assert_eq!(asked.len(), 3, "a query for each, and none for a token");
    assert_eq!(
        asked[0]
            .http
            .get_param("notification-type")
            .map(String::as_str),
        Some("N1_MESSAGES")
    );
    assert_eq!(
        asked[0].http.get_param("n1-msg-class").map(String::as_str),
        Some("5GMM")
    );
}

/// Without a subscription, or without the headers that say which one, nothing is sent.
#[tokio::test]
async fn a_notification_without_a_subscription_is_refused_3070() {
    let consumer = Peer::ok().await;
    let nrf = Peer::nrf(serde_json::json!([amf(serde_json::json!([
        {"notificationType": "N1_MESSAGES", "n1MessageClass": "5GMM", "versions": ["v1"],
         "callbackUri": consumer.uri()},
        {"notificationType": "N1_MESSAGES", "n1MessageClass": "SMS", "callbackUri": "/relative"}
    ]))]))
    .await;
    let scp = scp("scp1", None, &[], Some(&nrf)).await;
    let v2 = n1("5GMM").with_header(
        "3gpp-Sbi-Callback",
        "Namf_Communication_N1MessageNotify; apiversion=2",
    );
    let no_type = SbiRequest::post("/scp-default-sub-notify-uri")
        .with_header("3gpp-Sbi-Discovery-target-nf-type", "AMF")
        .with_header("3gpp-Sbi-Discovery-requester-nf-type", "AMF");
    for (request, want) in [
        (n1("LPP"), "NF_DISCOVERY_FAILURE"),
        (n1("SMS"), "NF_DISCOVERY_FAILURE"),
        (n2("RAN"), "NF_DISCOVERY_FAILURE"),
        (v2, "NF_DISCOVERY_FAILURE"),
        (notification("N1_MESSAGES"), "MANDATORY_IE_MISSING"),
        (no_type, "MANDATORY_IE_MISSING"),
    ] {
        let response = scp.send(request).await;
        assert_eq!((response.status, cause(&response).as_str()), (400, want));
        assert_eq!(
            response.http.get_header("Server").map(String::as_str),
            Some("SCP-scp1")
        );
    }
    assert!(consumer.take().is_empty());
    assert_eq!(scp.send(n1("5GMM")).await.status, 200, "v1 is there");
    assert_eq!(consumer.one().header.uri, "/");
}

/// The subscription of a service comes before that of its NF, and the next NF is tried
/// when the first is down.
#[tokio::test]
async fn the_subscription_of_a_service_and_another_nf_are_used_3070() {
    let consumer = Peer::ok().await;
    let subscription = |uri: String| serde_json::json!([{"notificationType": "LOCATION_NOTIFICATION", "callbackUri": uri}]);
    let mut down = amf(subscription("http://127.0.0.1:9/down".to_string()));
    down["priority"] = 1.into();
    let mut with_service = amf(subscription(format!("{}/nf", consumer.uri())));
    with_service["nfInstanceId"] = "amf-2".into();
    with_service["priority"] = 2.into();
    with_service["nfServices"] = serde_json::json!([
        {"serviceInstanceId": "s1", "serviceName": "namf-loc", "nfServiceStatus": "SUSPENDED",
         "defaultNotificationSubscriptions": subscription(format!("{}/out", consumer.uri()))},
        {"serviceInstanceId": "s2", "serviceName": "namf-loc", "nfServiceStatus": "REGISTERED",
         "defaultNotificationSubscriptions": subscription(format!("{}/service", consumer.uri()))}
    ]);
    let nrf = Peer::nrf(serde_json::json!([with_service, down])).await;
    let scp = scp("scp1", None, &[], Some(&nrf)).await;
    let response = scp.send(notification("LOCATION_NOTIFICATION")).await;
    assert_eq!(response.status, 200);
    assert_eq!(consumer.one().header.uri, "/service");
}

/// The callback URI for a sender in another PLMN is used, and the SEPP is the way there.
#[tokio::test]
async fn a_default_subscription_in_another_plmn_is_reached_through_the_sepp_3070() {
    let sepp = Peer::ok().await;
    let consumer = Peer::ok().await;
    let mut profile = amf(serde_json::json!([{
        "notificationType": "LOCATION_NOTIFICATION",
        "callbackUri": format!("{}/inside", consumer.uri()),
        "interPlmnCallbackUri": "http://amf.5gc.mnc001.mcc001.3gppnetwork.org/outside"
    }]));
    for (plmn, outside) in [(["001", "01"], true), (["999", "70"], false)] {
        profile["plmnList"] = serde_json::json!([{"mcc": plmn[0], "mnc": plmn[1]}]);
        let nrf = Peer::nrf(serde_json::json!([profile.clone()])).await;
        let scp = scp("scp1", Some(&sepp), &[], Some(&nrf)).await;
        let response = scp.send(notification("LOCATION_NOTIFICATION")).await;
        assert_eq!(response.status, 200);
        if outside {
            let got = sepp.one();
            assert_eq!(got.header.uri, "/outside");
            assert_eq!(
                header(&got, TARGET).as_deref(),
                Some("http://amf.5gc.mnc001.mcc001.3gppnetwork.org:80")
            );
            assert!(consumer.take().is_empty());
        } else {
            assert_eq!(consumer.one().header.uri, "/inside");
            assert!(sepp.take().is_empty());
        }
    }
}
