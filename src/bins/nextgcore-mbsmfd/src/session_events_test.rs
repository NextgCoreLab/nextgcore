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
pub(crate) struct Consumer {
    _server: SbiServer,
    pub base: String,
    received: mpsc::UnboundedReceiver<(String, Value)>,
}

impl Consumer {
    pub async fn start() -> Self {
        // The consumer is plaintext, whichever test runs first.
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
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

    pub async fn next(&mut self) -> (String, Value) {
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
async fn an_ended_session_is_reported_to_its_own_subscriber_only_3111() {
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

fn n2_setup_request(service: [u8; 3]) -> Vec<u8> {
    n2_mbs_transfer::golden::setup_request_minimal_octets(([0x00, 0xf1, 0x10], service))
}

/// The QoS flows an NG-RAN is given when it sets up `service`: (QFI, 5QI,
/// guaranteed and maximum downlink rate).
async fn flows_at_the_ran(service: &str) -> Vec<(u8, u8, Option<(u64, u64)>)> {
    use nextgcore_ngap_gen::generated as g;
    let bytes = hex::decode(service).unwrap().try_into().unwrap();
    let rsp = send(
        SbiRequest::post(format!("{SESSIONS}/contexts/update"))
            .with_body(
                json!({
                    "nfcInstanceId": TEST_CONSUMER_1863,
                    "mbsSessionId": { "tmgi": tmgi(service) },
                    "ranNodeId": { "plmnId": { "mcc": "001", "mnc": "01" },
                                   "gNbId": { "bitLength": 24, "gNBValue": "000001" } },
                    "n2MbsSmInfo": { "ngapIeType": "MBS_DIS_SETUP_REQ",
                                     "ngapData": { "contentId": "n2" } },
                })
                .to_string(),
                "application/json",
            )
            .with_part(nextgcore_sbi::message::SbiPart::with_content(
                "n2",
                nextgcore_sbi::constants::content_type::APPLICATION_NGAP,
                bytes::Bytes::from(n2_setup_request(bytes)),
            )),
    )
    .await;
    assert_eq!(rsp.status, 200, "{:?}", rsp.http.content);
    nextgcore_ngap_gen::decode_contained::<g::MBS_DistributionSetupResponseTransfer>(
        &rsp.http.parts[0].data,
    )
    .expect("a Distribution Setup Response Transfer")
    .mbs_qo_s_flows_to_be_setup_list
    .0
    .iter()
    .map(|f| {
        let qos = &f.mb_sqos_flow_level_qos_parameters;
        let g::QosCharacteristics::NonDynamic5QI(five_qi) = &qos.qos_characteristics else {
            panic!("a 5QI");
        };
        (
            f.mb_sqos_flow_identifier.0,
            five_qi.five_qi.0,
            qos.gbr_qos_information.as_ref().map(|r| {
                (
                    r.guaranteed_flow_bit_rate_dl.0,
                    r.maximum_flow_bit_rate_dl.0,
                )
            }),
        )
    })
    .collect()
}

/// #3110: the NG-RAN gets the QoS the AF asked for, at create and after a PATCH;
/// a replaced service area is answered with 204.
#[tokio::test]
async fn the_ran_gets_the_qos_the_af_asked_for_3110() {
    mbsmf_context_init(256);
    let tai = json!({ "plmnId": { "mcc": "001", "mnc": "01" }, "tac": "000001" });
    let rsp = post(
        SESSIONS,
        json!({ "mbsSession": {
            "mbsSessionId": { "tmgi": tmgi("311001") },
            "serviceType": "MULTICAST",
            "mbsServiceArea": { "taiList": [tai] },
            "mbsServInfo": { "mbsMediaComps": {
                "1": { "mbsMedCompNum": 1, "mbsQoSReq": {
                    "5qi": 2, "guarBitRate": "3 Mbps", "maxBitRate": "5 Mbps" } },
                "2": { "mbsMedCompNum": 2, "mbsQoSReq": { "5qi": 7 } },
            } },
        } }),
    )
    .await;
    assert_eq!(rsp.status, 201, "{:?}", rsp.http.content);
    let session = location(&rsp);
    assert_eq!(
        flows_at_the_ran("311001").await,
        [(1, 2, Some((3_000_000, 5_000_000))), (2, 7, None)]
    );

    let patch = |ops: Value| {
        send(
            SbiRequest::patch(session.clone())
                .with_body(ops.to_string(), "application/json-patch+json"),
        )
    };
    let area = json!({ "taiList": [{ "plmnId": { "mcc": "001", "mnc": "01" }, "tac": "000002" }] });
    let rsp = patch(json!([
        { "op": "replace", "path": "/mbsServiceArea", "value": area },
        { "op": "replace", "path": "/mbsServInfo/mbsMediaComps/2/mbsQoSReq/5qi", "value": 6 },
    ]))
    .await;
    assert_eq!(rsp.status, 204, "{:?}", rsp.http.content);
    assert_eq!(
        flows_at_the_ran("311001").await,
        [(1, 2, Some((3_000_000, 5_000_000))), (2, 6, None)]
    );
    let id = parse_session_id(session.rsplit('/').next().unwrap()).unwrap();
    let stored = mbsmf_self().read().unwrap().session_find_by_id(id).unwrap();
    assert_eq!(stored.service_area, Some(area));

    let rsp = patch(json!([
        { "op": "replace", "path": "/mbsServInfo/mbsMediaComps/2/mbsQoSReq/5qi", "value": 263 },
    ]))
    .await;
    assert_eq!(rsp.status, 400);
    assert_eq!(body_of(&rsp)["cause"], "INVALID_MBS_SERVICE_INFO");
    assert_eq!(flows_at_the_ran("311001").await[1], (2, 6, None));
}

/// #3110: a create whose service information or area cannot be used is refused,
/// and takes no TMGI.
#[tokio::test]
async fn a_create_with_unusable_service_information_is_refused_3110() {
    mbsmf_context_init(256);
    for (member, value) in [
        ("mbsServInfo", json!({ "mbsQoSReq": { "5qi": 7 } })),
        ("mbsServiceArea", json!([1, 2, 3])),
    ] {
        let rsp = post(
            SESSIONS,
            json!({ "mbsSession": { "mbsSessionId": { "tmgi": tmgi("311002") },
                                    "serviceType": "MULTICAST", member: value } }),
        )
        .await;
        assert_eq!(rsp.status, 400, "{member}");
        let named: types::Tmgi = serde_json::from_value(tmgi("311002")).unwrap();
        let held = mbsmf_self()
            .read()
            .unwrap()
            .tmgi_allocation(&context_tmgi_from(Some(&named)));
        assert_eq!(held, None, "{member}");
    }
}

/// Subscribe to the context of `service` as an SMF.
async fn subscribe_context(service: &str, notify_uri: &str, events: Value) -> SbiResponse {
    post(
        &format!("{SESSIONS}/contexts/subscriptions"),
        json!({ "subscription": {
            "nfcInstanceId": TEST_CONSUMER_1863,
            "mbsSessionId": { "tmgi": tmgi(service) },
            "eventList": events,
            "notifyUri": notify_uri,
        } }),
    )
    .await
}

/// #3112: the immediate report has the QoS flows, the state and the area of the
/// session; later changes are notified, except for an event reported one time.
#[tokio::test]
async fn an_smf_gets_the_present_state_and_then_the_changes_3112() {
    mbsmf_context_init(256);
    let mut smf = Consumer::start().await;
    let area = json!({ "taiList": [{ "plmnId": { "mcc": "001", "mnc": "01" }, "tac": "000001" }] });
    let rsp = post(
        SESSIONS,
        json!({ "mbsSession": {
            "mbsSessionId": { "tmgi": tmgi("311201") },
            "serviceType": "MULTICAST",
            "activityStatus": "INACTIVE",
            "mbsServiceArea": area,
            "mbsServInfo": { "mbsMediaComps": {
                "1": { "mbsMedCompNum": 1, "mbsQoSReq": {
                    "5qi": 2, "guarBitRate": "3 Mbps", "maxBitRate": "5 Mbps" } },
                "2": { "mbsMedCompNum": 2, "mbsQoSReq": { "5qi": 7 } },
            } },
        } }),
    )
    .await;
    assert_eq!(rsp.status, 201, "{:?}", rsp.http.content);
    let session = location(&rsp);

    let rsp = subscribe_context(
        "311201",
        &format!("{}/smf", smf.base),
        json!([
            { "eventType": "QOS_INFO", "immediateReportInd": true },
            { "eventType": "STATUS_INFO", "immediateReportInd": true },
            { "eventType": "SERVICE_AREA_INFO", "immediateReportInd": true,
              "reportingMode": "ONE_TIME" },
            { "eventType": "SESSION_RELEASE", "immediateReportInd": true },
            { "eventType": "NOT_AN_EVENT" },
        ]),
    )
    .await;
    assert_eq!(rsp.status, 201, "{:?}", rsp.http.content);
    let body = body_of(&rsp);
    let accepted: Vec<_> = body["subscription"]["eventList"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["eventType"].as_str().unwrap())
        .collect();
    assert_eq!(
        accepted,
        [
            "QOS_INFO",
            "STATUS_INFO",
            "SERVICE_AREA_INFO",
            "SESSION_RELEASE"
        ]
    );
    assert!(body["subscription"]["expiryTime"].is_string());
    assert_eq!(body["mbsContextInfo"]["mbsServiceArea"], area);
    let reports = body["reportList"].as_array().expect("immediate reports");
    assert_eq!(reports.len(), 3, "{reports:?}");
    let flows = &reports[0]["qosInfo"]["qosFlowsAddModRequestList"];
    assert_eq!(flows[0]["qosFlowProfile"]["5qi"], 2);
    assert_eq!(
        flows[0]["qosFlowProfile"]["gbrQosFlowInfo"],
        json!({ "maxFbrDl": "5000000 bps", "guaFbrDl": "3000000 bps" })
    );
    assert_eq!(
        (&flows[1]["qfi"], &flows[1]["qosFlowProfile"]["5qi"]),
        (&json!(2), &json!(7))
    );
    assert_eq!(reports[1]["statusInfo"], "INACTIVE");
    assert_eq!(reports[2]["mbsServiceArea"], area);

    // One PATCH that changes all three: the area was reported its one time.
    let rsp = send(
        SbiRequest::patch(session.clone()).with_body(
            json!([
                { "op": "replace", "path": "/activityStatus", "value": "ACTIVE" },
                { "op": "replace", "path": "/mbsServiceArea/taiList/0/tac", "value": "000002" },
                { "op": "remove", "path": "/mbsServInfo/mbsMediaComps/2" },
                { "op": "replace", "path": "/mbsServInfo/mbsMediaComps/1/mbsQoSReq/5qi", "value": 4 },
            ])
            .to_string(),
            "application/json-patch+json",
        ),
    )
    .await;
    assert_eq!(rsp.status, 204, "{:?}", rsp.http.content);
    let mut changes = Vec::new();
    for _ in 0..2 {
        changes.push(smf.next().await.1["reportList"][0].take());
    }
    changes.sort_by_key(|c| c["eventType"].to_string());
    assert_eq!(changes[0]["eventType"], "QOS_INFO");
    let qos = &changes[0]["qosInfo"];
    assert_eq!(
        qos["qosFlowsAddModRequestList"].as_array().unwrap().len(),
        1
    );
    assert_eq!(
        qos["qosFlowsAddModRequestList"][0]["qosFlowProfile"]["5qi"],
        4
    );
    assert_eq!(qos["qosFlowsRelRequestList"], json!([2]));
    assert_eq!(changes[1]["statusInfo"], "ACTIVE");

    // The release is the next thing the SMF hears, and ends its subscription.
    assert_eq!(send(SbiRequest::delete(session)).await.status, 204);
    let (_, last) = smf.next().await;
    assert_eq!(last["reportList"][0]["eventType"], "SESSION_RELEASE");
    let named: types::MbsSessionId =
        serde_json::from_value(json!({ "tmgi": tmgi("311201") })).unwrap();
    let left = mbsmf_self().read().unwrap().subs_to_notify(
        subscription::Family::ContextStatus,
        "SESSION_RELEASE",
        &named,
    );
    assert!(left.is_empty());
}

/// #3112: an MBS session that does not exist cannot be subscribed to.
#[tokio::test]
async fn an_unknown_session_cannot_be_subscribed_to_3112() {
    nextgcore_sbi::test_support::use_dev_profile();
    mbsmf_context_init(256);
    let events = json!([{ "eventType": "SESSION_RELEASE" }]);
    let rsp = subscribe_context("3112ff", "http://127.0.0.1:1/never", events).await;
    assert_eq!(rsp.status, 404);
    assert_eq!(body_of(&rsp)["cause"], "UNKNOWN_MBS_SESSION");
}

/// #3112: the subscription inside a session create is stored for that session
/// and returned with its URI.
#[tokio::test]
async fn the_subscription_of_a_session_create_is_served_3112() {
    mbsmf_context_init(256);
    let mut af = Consumer::start().await;
    let create = |service: &str, events: Value| {
        post(
            SESSIONS,
            json!({ "mbsSession": {
                "mbsSessionId": { "tmgi": tmgi(service) },
                "serviceType": "BROADCAST",
                "mbsSessionSubsc": {
                    "eventList": events,
                    "notifyUri": format!("{}/af", af.base),
                    "notifyCorrelationId": service,
                },
            } }),
        )
    };
    let refused = create("311202", json!([])).await;
    assert_eq!(refused.status, 400, "a subscription without events");

    let rsp = create(
        "311202",
        json!([{ "eventType": "BROADCAST_DELIVERY_STATUS" },
               { "eventType": "NOT_AN_EVENT" }]),
    )
    .await;
    assert_eq!(rsp.status, 201, "{:?}", rsp.http.content);
    let subscription = &body_of(&rsp)["mbsSession"]["mbsSessionSubsc"];
    assert_eq!(
        subscription["eventList"],
        json!([{ "eventType": "BROADCAST_DELIVERY_STATUS" }])
    );
    assert_eq!(subscription["mbsSessionId"]["tmgi"], tmgi("311202"));
    let uri = subscription["mbsSessionSubscUri"]
        .as_str()
        .expect("its URI");
    let rsp_patch = send(
        SbiRequest::patch(uri).with_body(
            json!([{ "op": "replace", "path": "/notifyCorrelationId", "value": "changed" }])
                .to_string(),
            "application/json-patch+json",
        ),
    )
    .await;
    assert_eq!(rsp_patch.status, 200, "{:?}", rsp_patch.http.content);

    assert_eq!(send(SbiRequest::delete(location(&rsp))).await.status, 204);
    let (_, body) = af.next().await;
    assert_eq!(body["eventList"]["notifyCorrelationId"], "changed");
}
