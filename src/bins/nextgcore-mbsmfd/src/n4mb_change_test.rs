//! #3118, #3119, #3109: an MBS session that changes, and NG-RAN nodes that take it by
//! unicast, through the SBI handler, against a stand-in MB-UPF and a stand-in AMF.

use crate::n2_mbs_transfer::golden::setup_request_area_tunnel_octets;
use crate::n4mb::test_upf::TestUpf;
use crate::n4mb_restore::pass;
use crate::n4mb_restore_test::{created, subscribe, wait, with_mb_upf};
use crate::n4mb_session_test::{body, create, send, tmgi, NEF, SESSIONS};
use crate::session_events_test::Consumer;
use crate::{apply_n4mb_reports, mbsmf_self, namf_client, APPLICATION_NGAP};
use nextgcore_pfcp::message::SessionModificationRequest;
use nextgcore_pfcp::types::{ApplyAction, Bitrate, OuterHeaderCreation, PfcpCause};
use nextgcore_sbi::message::{SbiPart, SbiRequest, SbiResponse};
use nextgcore_sbi::server::SbiServer;
use nextgcore_sbi::test_support::sbi_server_on_free_port;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::future::Future;
use std::sync::{Arc, Mutex};

const AMF: &str = "cccccccc-3109-4000-8000-0000000000c3";

fn node(gnb: &str) -> Value {
    json!({ "plmnId": { "mcc": "001", "mnc": "01" },
            "gNbId": { "bitLength": 24, "gNBValue": gnb } })
}

fn area(tac: &str) -> Value {
    json!({ "taiList": [{ "plmnId": { "mcc": "001", "mnc": "01" }, "tac": tac }] })
}

/// `MBSSessionSetupOrModResponseTransfer` by hand (TS 38.413, X.691): `0`, the tunnel is
/// there `1`, no extensions `0`; location independent `00`, a GTP tunnel `0`, `00`; an
/// address of 32 bits `0 00011111`, padded; the address; the TEID.
fn response_transfer(host: u8, teid: u8) -> Vec<u8> {
    vec![0x40, 0x0f, 0x80, 10, 0, 0, host, 0, 0, 0, teid]
}

/// `BroadcastTransportRequestTransfer` by hand, for the TMGI 001/01 + `service_id`.
fn transport_request(service_id: [u8; 3], host: u8, teid: u8) -> Vec<u8> {
    let [a, b, c] = service_id;
    let head = [0x00, 0x00, 0xf1, 0x10, a, b, c, 0x00, 0x7c];
    [&head[..], &[10, 0, 0, host, 0, 0, 0, teid]].concat()
}

fn tunnel(host: u8, teid: u8) -> OuterHeaderCreation {
    OuterHeaderCreation::new_gtpu_ipv4(teid.into(), [10, 0, 0, host])
}

/// An `n2MbsSmInfoList` with one entry for each node, its container and the parts.
fn containers(entries: &[(&str, &str, Vec<u8>)]) -> (Value, Vec<SbiPart>) {
    let mut list = Vec::new();
    let mut parts = Vec::new();
    for (i, (kind, gnb, data)) in entries.iter().enumerate() {
        let id = format!("n2-{i}");
        list.push(json!({ "ngapIeType": kind, "ngapData": { "contentId": id },
                          "ranId": node(gnb) }));
        let data = bytes::Bytes::from(data.clone());
        parts.push(SbiPart::with_content(id, APPLICATION_NGAP, data));
    }
    (json!(list), parts)
}

/// An NRF and an AMF in one: it is discovered, and creates and updates the contexts of
/// broadcast sessions. The first NG-RAN node answers the create with `first`.
struct Amf {
    _server: SbiServer,
    uri: String,
    received: Arc<Mutex<Vec<SbiRequest>>>,
}

impl Amf {
    async fn start(first: Vec<u8>) -> Self {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let received: Arc<Mutex<Vec<SbiRequest>>> = Arc::default();
        let log = received.clone();
        let port = Arc::new(Mutex::new(0));
        let own_port = port.clone();
        let (server, addr) = sbi_server_on_free_port(move |r: SbiRequest| {
            let uri = r.header.uri.clone();
            log.lock().unwrap().push(r);
            let service = |name: &str| {
                json!({ "serviceName": name, "ipEndPoints": [
                    { "ipv4Address": "127.0.0.1", "port": *own_port.lock().unwrap() }] })
            };
            let (status, answer, parts) = if uri.starts_with("/nnrf-disc/") {
                let services = [service("namf-mbs-bc"), service("namf-mbs-comm")];
                let amf = json!({ "nfInstanceId": AMF, "nfServices": services });
                (200, json!({ "nfInstances": [amf] }), vec![])
            } else if uri.ends_with("/mbs-contexts") {
                let (list, parts) = containers(&[("MBS_SES_RSP", "000001", first.clone())]);
                let answer = json!({ "mbsContextRef": "ctx-1", "n2MbsSmInfoList": list });
                (201, answer, parts)
            } else if uri.ends_with("/transfer") {
                (
                    200,
                    json!({ "result": "N2_INFO_TRANSFER_INITIATED" }),
                    vec![],
                )
            } else {
                (204, Value::Null, vec![])
            };
            async move {
                let mut rsp = SbiResponse::with_status(status);
                if status != 204 {
                    rsp = rsp.with_json_body(&answer).unwrap();
                }
                parts.into_iter().fold(rsp, SbiResponse::with_part)
            }
        })
        .await;
        *port.lock().unwrap() = addr.port();
        Self {
            _server: server,
            uri: format!("http://{addr}"),
            received,
        }
    }

    /// The requests with a path that ends with `end`, once there are `count`.
    async fn requests(&self, end: &str, count: usize) -> Vec<SbiRequest> {
        let found = || {
            let received = self.received.lock().unwrap();
            let matching = received.iter().filter(|r| r.header.uri.ends_with(end));
            matching.cloned().collect::<Vec<_>>()
        };
        wait(|| found().len() >= count).await;
        found()
    }

    /// Run `test` with this NRF.
    async fn scope<F: Future>(&self, test: F) -> F::Output {
        mbsmf_self()
            .read()
            .unwrap()
            .set_amf_notify_base("http://127.0.0.1:1");
        let uri = self.uri.clone();
        namf_client::TEST_NRF_URI.scope(uri, test).await
    }
}

fn json_of(request: &SbiRequest) -> Value {
    serde_json::from_str(request.http.content.as_deref().unwrap()).unwrap()
}

/// The token of the notifications about the only session with an AMF context.
fn notify_token() -> String {
    let ctx = mbsmf_self();
    let ctx = ctx.read().unwrap();
    let sessions = ctx.all_sessions();
    let mut contexts = sessions.iter().flat_map(|s| ctx.amf_contexts_of(s.id));
    contexts.next().expect("an AMF context").notify_token
}

/// A ContextStatusNotify of the AMF with these containers.
async fn notify(entries: &[(&str, &str, Vec<u8>)]) -> SbiResponse {
    let (list, parts) = containers(entries);
    notify_with(
        json!({ "mbsSessionId": {}, "n2MbsSmInfoList": list }),
        parts,
    )
    .await
}

async fn notify_with(body: Value, parts: Vec<SbiPart>) -> SbiResponse {
    let uri = format!("{}/{}", namf_client::AMF_NOTIFY_PREFIX, notify_token());
    let request = SbiRequest::post(uri).with_json_body(&body).unwrap();
    crate::mbsmf_sbi_request_handler(parts.into_iter().fold(request, SbiRequest::with_part)).await
}

async fn node_event(indication: &str, gnb: &str) {
    let failure = json!({ "ngranId": node(gnb), "ngranFailureIndication": indication });
    let events = json!([{ "opEventType": "NG_RAN_EVENT", "ngranFailureEventList": [failure] }]);
    let body = json!({ "mbsSessionId": {}, "operationEvents": events });
    assert_eq!(notify_with(body, vec![]).await.status, 204);
}

async fn patch(session: &str, operations: Value) -> SbiResponse {
    let request =
        SbiRequest::patch(session).with_body(operations.to_string(), "application/json-patch+json");
    send(request, NEF).await
}

async fn set_activity(session: &str, status: &str) {
    let operations = json!([{ "op": "replace", "path": "/activityStatus", "value": status }]);
    let rsp = patch(session, operations).await;
    assert_eq!(rsp.status, 204, "{:?}", rsp.http.content);
}

/// The tunnels that the first FAR sends to, and its last Apply Action, after what the
/// MB-UPF was asked last to establish and all the modifications since.
fn at_mb_upf(upf: &TestUpf) -> (Vec<OuterHeaderCreation>, ApplyAction) {
    let established = upf.establishments();
    let far = &established.last().expect("an establishment").create_fars[0];
    let mut action = far.apply_action;
    let mut tunnels: Vec<_> = far.mbs_unicast.clone();
    for change in upf.modifications() {
        for far in change.update_fars.iter().filter(|f| f.far_id == far.far_id) {
            tunnels.retain(|t| !far.remove_mbs_unicast.contains(&t.id));
            tunnels.extend(far.add_mbs_unicast.iter().cloned());
            action = far.apply_action.unwrap_or(action);
        }
    }
    let ids: BTreeSet<u16> = tunnels.iter().map(|t| t.id).collect();
    assert_eq!(ids.len(), tunnels.len(), "each tunnel has its own ID");
    let peers = tunnels.into_iter().map(|t| t.outer_header_creation);
    (peers.collect(), action)
}

async fn has_tunnels(upf: &TestUpf, expected: &[OuterHeaderCreation]) {
    let there = || {
        let (tunnels, _) = at_mb_upf(upf);
        tunnels.len() == expected.len() && expected.iter().all(|t| tunnels.contains(t))
    };
    wait(there).await;
}

fn to_unicast() -> ApplyAction {
    ApplyAction {
        mbsu: true,
        ..Default::default()
    }
}

/// #3118: the tunnel of the first node comes with the AMF's answer to the create, that of
/// the next ones by notification. Each is one more destination of the MB-UPF.
#[tokio::test]
async fn the_mb_upf_sends_to_the_tunnel_of_each_ng_ran_node() {
    let amf = Amf::start(response_transfer(1, 11)).await;
    with_mb_upf(|upf, pfcp| async move {
        amf.scope(async {
            let more = json!({ "mbsServiceArea": area("000001") });
            let rsp = create("311801", "BROADCAST", more).await;
            assert_eq!(rsp.status, 201, "{:?}", rsp.http.content);
            let created = &upf.establishments()[0].create_fars[0];
            assert_eq!(created.apply_action, ApplyAction::drop(), "nobody yet");
            has_tunnels(&upf, &[tunnel(1, 11)]).await;
            assert_eq!(at_mb_upf(&upf).1, to_unicast());

            // One more, one that takes no tunnel, one that refuses, and one that cannot
            // be read.
            let rsp = notify(&[
                ("MBS_SES_RSP", "000005", vec![0x40, 0x0f]),
                ("MBS_SES_RSP", "000002", response_transfer(2, 22)),
                ("MBS_SES_RSP", "000003", vec![0x00]),
                ("MBS_SES_FAIL", "000001", vec![0x00]),
            ])
            .await;
            assert_eq!(rsp.status, 204);
            has_tunnels(&upf, &[tunnel(1, 11), tunnel(2, 22)]).await;

            // Two nodes with one tunnel (TS 23.247 §7.3.3 step 6a): it stays until both
            // have left.
            let count = upf.modifications().len();
            notify(&[("MBS_SES_RSP", "000004", response_transfer(2, 22))]).await;
            notify(&[("MBS_SES_REL_RSP", "000002", vec![])]).await;
            pass(&pfcp).await;
            assert_eq!(upf.modifications().len(), count, "nothing changes there");
            notify(&[("MBS_SES_REL_RSP", "000004", vec![])]).await;
            has_tunnels(&upf, &[tunnel(1, 11)]).await;

            // A restarted MB-UPF gets the tunnels with the session.
            pass(&pfcp).await;
            upf.restart();
            pass(&pfcp).await;
            let again = upf.establishments().pop().unwrap();
            let peers = &again.create_fars[0].mbs_unicast;
            assert_eq!(peers.len(), 1);
            assert_eq!(peers[0].outer_header_creation, tunnel(1, 11));
            assert_eq!(again.create_fars[0].apply_action, to_unicast());
        })
        .await;
    })
    .await;
}

/// #3118: a node that has lost the session, for whichever reason, gets no more data. The
/// last one gone, the media is dropped.
#[tokio::test]
async fn a_lost_ng_ran_node_is_taken_out() {
    for (service_id, event) in [
        ("311811", "NG_RAN_FAILURE_WITHOUT_RESTART"),
        ("311812", "NG_RAN_NOT_REACHABLE"),
        ("311813", "NG_RAN_REQUIRED_RELEASE"),
        ("311814", "NG_RAN_RESTART_OR_START"),
        ("311815", "releasedInd"),
    ] {
        let amf = Amf::start(response_transfer(1, 11)).await;
        with_mb_upf(|upf, _| async move {
            amf.scope(async {
                let more = json!({ "mbsServiceArea": area("000001") });
                create(service_id, "BROADCAST", more).await;
                has_tunnels(&upf, &[tunnel(1, 11)]).await;
                if event == "releasedInd" {
                    let body = json!({ "mbsSessionId": {}, "releasedInd": true });
                    assert_eq!(notify_with(body, vec![]).await.status, 204);
                } else {
                    node_event(event, "000001").await;
                }
                has_tunnels(&upf, &[]).await;
                assert_eq!(at_mb_upf(&upf).1, ApplyAction::drop(), "{event}");
            })
            .await;
        })
        .await;
    }
}

/// #3119: a node that asks for the transport gets a Response when the MB-UPF sends to its
/// tunnel, and a Failure when it does not. The Failure leaves nothing behind.
#[tokio::test]
async fn a_transport_request_is_answered_by_what_the_mb_upf_says() {
    let amf = Amf::start(vec![0x00]).await;
    with_mb_upf(|upf, pfcp| async move {
        amf.scope(async {
            let more = json!({ "mbsServiceArea": area("000001") });
            create("311821", "BROADCAST", more).await;
            let id = [0x31, 0x18, 0x21];
            let ask = |gnb, host| {
                let request = transport_request(id, host, host);
                async move { notify(&[("BC_TRA_REQ", gnb, request)]).await }
            };
            let rsp = ask("000001", 1).await;
            assert_eq!(rsp.status, 200, "{:?}", rsp.http.content);
            assert_eq!(body(&rsp)["n2MbsSmInfoList"][0]["ngapIeType"], "BC_TRA_RSP");
            // The BroadcastTransportResponseTransfer: preambles and the TMGI.
            let response = [0x00, 0x00, 0xf1, 0x10, 0x31, 0x18, 0x21];
            assert_eq!(rsp.http.parts[0].data[..], response);
            has_tunnels(&upf, &[tunnel(1, 1)]).await;

            *upf.modification.lock().unwrap() = Some(PfcpCause::NoResourcesAvailable);
            let rsp = ask("000002", 2).await;
            assert_eq!(rsp.status, 200);
            assert_eq!(
                body(&rsp)["n2MbsSmInfoList"][0]["ngapIeType"],
                "BC_TRA_FAIL"
            );
            *upf.modification.lock().unwrap() = Some(PfcpCause::RequestAccepted);
            let count = upf.modifications().len();
            pass(&pfcp).await;
            assert_eq!(upf.modifications().len(), count, "it is not tried later");
        })
        .await;
    })
    .await;
}

/// #3109: an inactive session is dropped at the MB-UPF until its consumer activates it;
/// one created inactive waits there for the first media.
#[tokio::test]
async fn the_activity_of_a_session_is_applied_at_the_mb_upf() {
    with_mb_upf(|upf, pfcp| async move {
        let session = created("310901", "MULTICAST").await;
        set_activity(&session, "INACTIVE").await;
        assert_eq!(at_mb_upf(&upf).1, ApplyAction::drop());
        let seid = |i: usize| upf.establishments()[i].cp_f_seid.seid;
        pfcp.queue_downlink_data(seid(0));
        assert_eq!(apply_n4mb_reports().await, [0; 0], "its consumer decides");
        set_activity(&session, "ACTIVE").await;
        assert_eq!(at_mb_upf(&upf).1, ApplyAction::forward_to_ll_ssm());
        assert_eq!(upf.modifications().len(), 2);
        // A change that is none is not sent.
        set_activity(&session, "ACTIVE").await;
        assert_eq!(upf.modifications().len(), 2);

        let more = json!({ "activityStatus": "INACTIVE" });
        assert_eq!(create("310902", "MULTICAST", more).await.status, 201);
        let waiting = upf.establishments()[1].create_fars[0].apply_action;
        assert!(waiting.buff && waiting.nocp && !waiting.fssm, "{waiting:?}");
        pfcp.queue_downlink_data(seid(1));
        assert_eq!(apply_n4mb_reports().await.len(), 1);
        wait(|| upf.modifications().len() == 3).await;
        let activated = &upf.modifications()[2].update_fars[0];
        assert_eq!(
            activated.apply_action,
            Some(ApplyAction::forward_to_ll_ssm())
        );
    })
    .await;
}

fn service(five_qi: u8, maximum: &str) -> Value {
    let component = |number: u8, qos: Value| {
        json!({ "mbsMedCompNum": number, "mbsMediaInfo": { "mbsMedType": "VIDEO" },
                "mbsQoSReq": qos })
    };
    let gbr = json!({ "5qi": five_qi, "guarBitRate": "3 Mbps", "maxBitRate": maximum });
    json!({ "mbsMediaComps": { "1": component(1, gbr) } })
}

/// #3109: other QoS flows are other rules at the MB-UPF, with the same IDs for what stays.
/// The answer waits for the MB-UPF: when that refuses, nothing is changed.
#[tokio::test]
async fn the_qos_of_a_session_is_applied_at_the_mb_upf_or_refused() {
    with_mb_upf(|upf, pfcp| async move {
        let more = json!({ "mbsServInfo": service(2, "5 Mbps") });
        let rsp = create("310911", "MULTICAST", more).await;
        assert_eq!(rsp.status, 201, "{:?}", rsp.http.content);
        let session = rsp.http.get_header("location").unwrap().to_string();
        let to = |maximum| {
            json!([{ "op": "replace", "path": "/mbsServInfo", "value": service(2, maximum) }])
        };
        let rsp = patch(&session, to("8 Mbps")).await;
        assert_eq!(rsp.status, 204, "{:?}", rsp.http.content);
        let [change] = &upf.modifications()[..] else {
            panic!("one modification")
        };
        assert_eq!(change.update_qers.len(), 1);
        assert_eq!(
            change.update_qers[0].maximum_bitrate,
            Some(Bitrate::new(0, 8_000_000))
        );
        let mut rest = change.clone();
        rest.update_qers.clear();
        assert_eq!(rest, SessionModificationRequest::new());

        *upf.modification.lock().unwrap() = Some(PfcpCause::NoResourcesAvailable);
        let rsp = patch(&session, to("9 Mbps")).await;
        assert_eq!(rsp.status, 500, "{:?}", rsp.http.content);
        let stored = || mbsmf_self().read().unwrap().all_sessions()[0].clone();
        let maximum = || stored().qos_flows[0].gbr.unwrap().maximum;
        assert_eq!(maximum(), 8_000_000);

        // No answer: the MB-UPF may have changed it or not. It gets the session anew.
        *upf.modification.lock().unwrap() = None;
        let rsp = patch(&session, to("9 Mbps")).await;
        assert_eq!(rsp.status, 504, "{:?}", rsp.http.content);
        assert_eq!(maximum(), 8_000_000);
        pass(&pfcp).await;
        let again = upf.establishments().pop().unwrap();
        assert_eq!(upf.establishments().len(), 2);
        assert_eq!(
            again.create_qers[0].maximum_bitrate,
            Some(Bitrate::new(0, 8_000_000))
        );
        assert_eq!(upf.deletions().len(), 1, "the one before is not kept");
    })
    .await;
}

/// #3109: the NG-RAN of a broadcast session is told of its new flows and its new area by a
/// ContextUpdate. Its activity is no matter of theirs.
#[tokio::test]
async fn a_changed_broadcast_session_is_updated_at_the_amf() {
    let amf = Amf::start(response_transfer(1, 11)).await;
    with_mb_upf(|upf, _| async move {
        amf.scope(async {
            let more = json!({ "mbsServiceArea": area("000001"), "snssai": { "sst": 3 } });
            let rsp = create("310921", "BROADCAST", more).await;
            let session = rsp.http.get_header("location").unwrap().to_string();
            has_tunnels(&upf, &[tunnel(1, 11)]).await;
            set_activity(&session, "INACTIVE").await;
            set_activity(&session, "ACTIVE").await;

            let to_area =
                json!([{ "op": "replace", "path": "/mbsServiceArea", "value": area("000002") }]);
            assert_eq!(patch(&session, to_area).await.status, 204);
            let updates = amf.requests("/ctx-1/update", 1).await;
            assert_eq!(updates.len(), 1);
            let update = json_of(&updates[0]);
            assert_eq!(update["mbsServiceArea"], area("000002"));
            assert_eq!(update["n2MbsInfoChangeInd"], false);
            assert_eq!(update["n2MbsSmInfo"]["ngapIeType"], "MBS_SES_REQ");
            assert_eq!(update["ranIdList"], Value::Null, "for all nodes");

            let to_qos =
                json!([{ "op": "add", "path": "/mbsServInfo", "value": service(2, "5 Mbps") }]);
            assert_eq!(patch(&session, to_qos).await.status, 204);
            let updates = amf.requests("/ctx-1/update", 2).await;
            let update = json_of(&updates[1]);
            assert_eq!(update["mbsServiceArea"], Value::Null);
            assert_eq!(update["n2MbsInfoChangeInd"], true);
            let flows = mbsmf_self().read().unwrap().all_sessions()[0]
                .qos_flows
                .clone();
            let transfer = crate::n2_mbs_transfer::setup_or_mod_request_transfer(&flows).unwrap();
            assert_eq!(updates[1].http.parts[0].data[..], transfer[..]);
        })
        .await;
    })
    .await;
}

/// #3109: a broadcast session that gets its service area later goes to the AMF then, with
/// the S-NSSAI of its create.
#[tokio::test]
async fn a_broadcast_session_goes_to_the_amf_once_it_has_an_area() {
    let amf = Amf::start(response_transfer(1, 11)).await;
    with_mb_upf(|upf, _| async move {
        amf.scope(async {
            let rsp = create("310931", "BROADCAST", json!({ "snssai": { "sst": 3 } })).await;
            let session = rsp.http.get_header("location").unwrap().to_string();
            let to_area =
                json!([{ "op": "add", "path": "/mbsServiceArea", "value": area("000002") }]);
            assert_eq!(patch(&session, to_area).await.status, 204);
            let creates = amf.requests("/mbs-contexts", 1).await;
            let create = json_of(&creates[0]);
            assert_eq!(create["mbsServiceArea"], area("000002"));
            assert_eq!(create["snssai"], json!({ "sst": 3 }));
            has_tunnels(&upf, &[tunnel(1, 11)]).await;
        })
        .await;
    })
    .await;
}

/// An MBS Distribution Setup or Release of a node with shared delivery.
async fn distribution(kind: &str, service_id: &str, gnb: &str, data: Vec<u8>) -> SbiResponse {
    let update = json!({
        "nfcInstanceId": AMF,
        "mbsSessionId": { "tmgi": tmgi(service_id) },
        "ranNodeId": node(gnb),
        "n2MbsSmInfo": { "ngapIeType": kind, "ngapData": { "contentId": "n2" } },
    });
    let data = bytes::Bytes::from(data);
    let request = SbiRequest::post(format!("{SESSIONS}/contexts/update"))
        .with_body(update.to_string(), "application/json")
        .with_part(SbiPart::with_content("n2", APPLICATION_NGAP, data));
    send(request, AMF).await
}

/// #3118: a node may take a multicast session by a tunnel of its own (TS 23.247 §7.2.1.4).
/// #3109: the nodes with shared delivery are told when the session changes.
#[tokio::test]
async fn ng_ran_nodes_with_shared_delivery_are_served_and_told() {
    use crate::n2_mbs_transfer::golden::decode_setup_response;
    let amf = Amf::start(vec![0x00]).await;
    with_mb_upf(|upf, _| async move {
        amf.scope(async {
            let session = created("310941", "MULTICAST").await;
            let id = ([0x00, 0xf1, 0x10], [0x31, 0x09, 0x41]);
            let ask = setup_request_area_tunnel_octets(id, 1, [10, 0, 0, 1], 11);
            let kind = |rsp: &SbiResponse| body(rsp)["n2MbsSmInfo"]["ngapIeType"].clone();

            let rsp = distribution("MBS_DIS_SETUP_REQ", "310941", "000001", ask.clone()).await;
            assert_eq!(rsp.status, 200, "{:?}", rsp.http.content);
            assert_eq!(kind(&rsp), "MBS_DIS_SETUP_RSP");
            let answer = decode_setup_response(&rsp.http.parts[0].data).unwrap();
            assert!(answer.activated && answer.tunnel.is_none(), "{answer:?}");
            has_tunnels(&upf, &[tunnel(1, 11)]).await;
            let action = at_mb_upf(&upf).1;
            assert!(action.fssm && action.mbsu, "{action:?}");

            set_activity(&session, "INACTIVE").await;
            let told = amf.requests("/n2-messages/transfer", 1).await;
            // The TMGI after the preambles, in all three transfers.
            let transfer = [0x00, 0x00, 0xf1, 0x10, 0x31, 0x09, 0x41];
            assert_eq!(
                json_of(&told[0]),
                json!({
                    "mbsSessionId": { "tmgi": tmgi("310941") },
                    "n2MbsSmInfo": { "ngapIeType": "MBS_SES_DEACT_REQ",
                                     "ngapData": { "contentId": "n2MbsSmInfo" } },
                    "ranNodeIdList": [node("000001")],
                })
            );
            assert_eq!(told[0].http.parts[0].data[..], transfer);
            set_activity(&session, "ACTIVE").await;
            let told = amf.requests("/n2-messages/transfer", 2).await;
            assert_eq!(
                json_of(&told[1])["n2MbsSmInfo"]["ngapIeType"],
                "MBS_SES_ACT_REQ"
            );
            assert_eq!(told[1].http.parts[0].data[..], transfer);

            let to_area =
                json!([{ "op": "add", "path": "/mbsServiceArea", "value": area("000002") }]);
            assert_eq!(patch(&session, to_area).await.status, 204);
            let told = amf.requests("/n2-messages/transfer", 3).await;
            assert_eq!(
                json_of(&told[2])["n2MbsSmInfo"]["ngapIeType"],
                "MBS_SES_UPD_REQ"
            );
            let discovery = amf.requests("/nnrf-disc/v1/nf-instances", 3).await;
            let param = |name| discovery[0].http.get_param(name).cloned().unwrap();
            assert_eq!(param("target-nf-instance-id"), AMF);
            assert_eq!(param("service-names"), "namf-mbs-comm");

            // It leaves: the MB-UPF goes on with the multicast transport.
            let release = [&[0x00][..], &transfer[1..], &[0x40]].concat();
            let rsp = distribution("MBS_DIS_REL_REQ", "310941", "000001", release).await;
            assert!((200..300).contains(&rsp.status), "{:?}", rsp.http.content);
            has_tunnels(&upf, &[]).await;
            assert_eq!(at_mb_upf(&upf).1, ApplyAction::forward_to_ll_ssm());

            // One that the MB-UPF does not send to does not hold the session.
            *upf.modification.lock().unwrap() = Some(PfcpCause::NoResourcesAvailable);
            let rsp = distribution("MBS_DIS_SETUP_REQ", "310941", "000009", ask).await;
            assert_eq!(kind(&rsp), "MBS_DIS_SETUP_FAIL");
            let stored = mbsmf_self().read().unwrap().all_sessions()[0].clone();
            assert!(stored.ran_nodes.is_empty() && stored.ran_tunnels.is_empty());
        })
        .await;
    })
    .await;
}

/// #3109: an SMF that subscribed to it gets a changed security context.
#[tokio::test]
async fn a_changed_security_context_is_reported() {
    let mut consumer = Consumer::start().await;
    let base = consumer.base.clone();
    let consumer = &mut consumer;
    with_mb_upf(|upf, _| async move {
        let session = created("310951", "MULTICAST").await;
        let smf = json!({
            "nfcInstanceId": NEF, "mbsSessionId": { "tmgi": tmgi("310951") },
            "notifyUri": format!("{base}/smf"),
            "eventList": [{ "eventType": "SECURITY_INFO" }, { "eventType": "STATUS_INFO" }],
        });
        subscribe("contexts/subscriptions", smf).await;
        let context = json!({ "keyList": { "1": { "keyDomainId": "AAAA", "mskId": "AAE=" } } });
        let to_context = json!([{ "op": "add", "path": "/mbsSecurityContext", "value": context }]);
        assert_eq!(patch(&session, to_context).await.status, 204);
        let (_, told) = consumer.next().await;
        let [report] = &told["reportList"].as_array().unwrap()[..] else {
            panic!("only the security context has changed: {told}")
        };
        assert_eq!(report["eventType"], "SECURITY_INFO");
        assert_eq!(report["mbsSecurityContext"], context);
        assert_eq!(upf.modifications(), [], "no matter of the MB-UPF");
    })
    .await;
}
