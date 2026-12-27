//! #3118, #3119, #3109: an MBS session that changes, and NG-RAN nodes that take it by
//! unicast, through the SBI handler, against a stand-in MB-UPF and a stand-in AMF.

use crate::amf_events::AtNode;
use crate::n2_mbs_transfer::golden::setup_request_area_tunnel_octets;
use crate::n4mb::test_upf::TestUpf;
use crate::n4mb_restore::pass;
use crate::n4mb_restore_test::{created, wait, with_mb_upf};
use crate::n4mb_session_test::{body, create, send, tmgi, NEF, SESSIONS};
use crate::session_events_test::Consumer;
use crate::{apply_n4mb_reports, mbsmf_self, namf_client, APPLICATION_NGAP};
use nextgcore_pfcp::message::SessionModificationRequest;
use nextgcore_pfcp::types::{ApplyAction, Bitrate, OuterHeaderCreation, PfcpCause};
use nextgcore_sbi::message::{SbiPart, SbiRequest, SbiResponse};
use nextgcore_sbi::owner_binding::seed_nf_type_for_test;
use nextgcore_sbi::server::SbiServer;
use nextgcore_sbi::test_support::sbi_server_on_free_port;
use nextgcore_sbi::types::NfType;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::future::Future;
use std::sync::{Arc, Mutex};

const AMF: &str = "cccccccc-3109-4000-8000-0000000000c3";

pub(crate) fn node(gnb: &str) -> Value {
    json!({ "plmnId": { "mcc": "001", "mnc": "01" },
            "gNbId": { "bitLength": 24, "gNBValue": gnb } })
}

pub(crate) fn area(tac: &str) -> Value {
    json!({ "taiList": [{ "plmnId": { "mcc": "001", "mnc": "01" }, "tac": tac }] })
}

/// `MBSSessionSetupOrModResponseTransfer` by hand (TS 38.413, X.691): `0`, the tunnel is
/// there `1`, no extensions `0`; location independent `00`, a GTP tunnel `0`, `00`; an
/// address of 32 bits `0 00011111`, padded; the address; the TEID.
pub(crate) fn response_transfer(host: u8, teid: u8) -> Vec<u8> {
    vec![0x40, 0x0f, 0x80, 10, 0, 0, host, 0, 0, 0, teid]
}

/// `BroadcastTransportRequestTransfer` by hand, for the TMGI 001/01 + `service_id`.
fn transport_request(service_id: [u8; 3], host: u8, teid: u8) -> Vec<u8> {
    let [a, b, c] = service_id;
    let head = [0x00, a, b, c, 0x00, 0xf1, 0x10, 0x00, 0x7c];
    [&head[..], &[10, 0, 0, host, 0, 0, 0, teid]].concat()
}

pub(crate) fn tunnel(host: u8, teid: u8) -> OuterHeaderCreation {
    OuterHeaderCreation::new_gtpu_ipv4(teid.into(), [10, 0, 0, host])
}

/// An `n2MbsSmInfoList` with one entry for each node, its container and the parts.
pub(crate) fn containers(entries: &[(&str, &str, Vec<u8>)]) -> (Value, Vec<SbiPart>) {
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
    /// Held, it answers no ContextCreate.
    creates: Arc<tokio::sync::Mutex<()>>,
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
        let creates = Arc::new(tokio::sync::Mutex::new(()));
        let may_create = creates.clone();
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
            let may_create = may_create.clone();
            async move {
                if status == 201 {
                    drop(may_create.lock().await);
                }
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
            creates,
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

pub(crate) fn json_of(request: &SbiRequest) -> Value {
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

pub(crate) async fn patch(session: &str, operations: Value) -> SbiResponse {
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
pub(crate) fn at_mb_upf(upf: &TestUpf) -> (Vec<OuterHeaderCreation>, ApplyAction) {
    let established = upf.establishments();
    let far = &established.last().expect("an establishment").create_fars[0];
    let mut action = far.apply_action;
    let mut tunnels: Vec<_> = far.mbs_unicast.clone();
    for change in upf.modifications_taken() {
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

pub(crate) async fn has_tunnels(upf: &TestUpf, expected: &[OuterHeaderCreation]) {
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

/// #3118: a tunnel that the MB-UPF refuses is its node's loss only. The other nodes get
/// data, the session can be changed, and the MB-UPF is not asked again.
#[tokio::test]
async fn a_refused_tunnel_does_not_keep_the_other_nodes_from_the_session() {
    let amf = Amf::start(response_transfer(9, 99)).await;
    with_mb_upf(|upf, pfcp| async move {
        amf.scope(async {
            *upf.refused_tunnel.lock().unwrap() = Some(tunnel(9, 99));
            let more = json!({ "mbsServiceArea": area("000001") });
            let rsp = create("311831", "BROADCAST", more).await;
            let session = rsp.http.get_header("location").unwrap().to_string();
            let nodes = || {
                let stored = mbsmf_self().read().unwrap().all_sessions()[0].clone();
                stored.ran_tunnels.len()
            };
            wait(|| !upf.modifications().is_empty() && nodes() == 0).await;

            // Alone, or in one notification with others.
            notify(&[
                ("MBS_SES_RSP", "000001", response_transfer(9, 99)),
                ("MBS_SES_RSP", "000002", response_transfer(2, 22)),
                ("MBS_SES_RSP", "000003", response_transfer(3, 33)),
                ("MBS_SES_RSP", "000004", response_transfer(9, 99)),
            ])
            .await;
            has_tunnels(&upf, &[tunnel(2, 22), tunnel(3, 33)]).await;
            wait(|| nodes() == 2).await;

            let to_qos =
                json!([{ "op": "add", "path": "/mbsServInfo", "value": service(2, "5 Mbps") }]);
            let rsp = patch(&session, to_qos).await;
            assert_eq!(rsp.status, 204, "{:?}", rsp.http.content);
            let count = upf.modifications().len();
            pass(&pfcp).await;
            assert_eq!(upf.modifications().len(), count, "it is not tried again");
        })
        .await;
    })
    .await;
}

/// #3109, #3118: a change does not fail for a tunnel that is stored and that the MB-UPF has
/// not been asked for yet.
#[tokio::test]
async fn a_change_is_not_refused_for_a_tunnel_that_waits() {
    with_mb_upf(|upf, pfcp| async move {
        let session = created("311832", "BROADCAST").await;
        *upf.refused_tunnel.lock().unwrap() = Some(tunnel(9, 99));
        let id = mbsmf_self().read().unwrap().all_sessions()[0].id;
        let waiting = |host, teid| crate::n4mb_rules::Tunnel {
            addr: [10, 0, 0, host].into(),
            teid,
        };
        let nodes = [("a", waiting(9, 99)), ("b", waiting(2, 22))];
        crate::n4mb_apply::store_tunnels(
            id,
            "token",
            &nodes.map(|(n, t)| (n.to_string(), AtNode::By(t))),
        );
        let to_qos =
            json!([{ "op": "add", "path": "/mbsServInfo", "value": service(2, "5 Mbps") }]);
        let rsp = patch(&session, to_qos).await;
        assert_eq!(rsp.status, 204, "{:?}", rsp.http.content);
        assert_eq!(at_mb_upf(&upf).0, [], "they still wait");
        pass(&pfcp).await;
        has_tunnels(&upf, &[tunnel(2, 22)]).await;
    })
    .await;
}

/// #3118: an MB-UPF that restarts, and then does not take the tunnel of one node, gets the
/// session with the others.
#[tokio::test]
async fn a_session_is_restored_without_a_refused_tunnel() {
    let amf = Amf::start(response_transfer(1, 11)).await;
    with_mb_upf(|upf, pfcp| async move {
        amf.scope(async {
            let more = json!({ "mbsServiceArea": area("000001") });
            create("311833", "BROADCAST", more).await;
            notify(&[("MBS_SES_RSP", "000002", response_transfer(2, 22))]).await;
            has_tunnels(&upf, &[tunnel(1, 11), tunnel(2, 22)]).await;
            pass(&pfcp).await;
            upf.restart();
            *upf.refused_tunnel.lock().unwrap() = Some(tunnel(1, 11));
            let before = upf.modifications_taken().len();
            pass(&pfcp).await;
            assert_eq!(
                upf.establishments().len(),
                3,
                "one refused, one without tunnels"
            );
            let after = &upf.modifications_taken()[before..];
            let added: Vec<_> = after.iter().flat_map(|m| &m.update_fars).collect();
            let [far] = &added[..] else {
                panic!("one change: {after:?}")
            };
            assert_eq!(far.add_mbs_unicast[0].outer_header_creation, tunnel(2, 22));
            assert_eq!(far.apply_action, Some(to_unicast()));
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
            let response = [0x00, 0x31, 0x18, 0x21, 0x00, 0xf1, 0x10];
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

/// #3115: what happens to a session while a PATCH waits for the MB-UPF stays: an SMF that
/// starts and one that leaves, a tunnel, and the N4mb session.
#[tokio::test]
async fn a_change_keeps_what_happened_to_the_session_meanwhile_3115() {
    with_mb_upf(|upf, _| async move {
        let session = created("311501", "MULTICAST").await;
        let stored = || mbsmf_self().read().unwrap().all_sessions()[0].clone();
        let id = stored().id;
        let (stays, leaves) = ("stays", "leaves");
        let ctx = mbsmf_self();
        ctx.read().unwrap().session_modify(id, |s| {
            s.consumers.insert(leaves.to_string());
        });
        let seid = stored().n4mb_session.unwrap().remote_seid;
        *upf.delay.lock().unwrap() = std::time::Duration::from_millis(200);
        let to_qos =
            json!([{ "op": "add", "path": "/mbsServInfo", "value": service(2, "5 Mbps") }]);
        let meanwhile = async {
            wait(|| !upf.modifications().is_empty()).await;
            assert_eq!(stored().serv_info, None, "the PATCH still waits");
            ctx.read().unwrap().session_modify(id, |s| {
                s.consumers.insert(stays.to_string());
                s.consumers.remove(leaves);
            });
            let tunnel = crate::n4mb_rules::Tunnel {
                addr: [10, 0, 0, 2].into(),
                teid: 22,
            };
            crate::n4mb_apply::store_tunnels(
                id,
                "token",
                &[("node".to_string(), AtNode::By(tunnel))],
            );
        };
        let (rsp, ()) = tokio::join!(patch(&session, to_qos), meanwhile);
        assert_eq!(rsp.status, 204, "{:?}", rsp.http.content);
        let after = stored();
        assert_eq!(after.serv_info, Some(service(2, "5 Mbps")));
        assert_eq!(after.consumers, [stays.to_string()].into());
        assert_eq!(after.ran_tunnels.len(), 1);
        assert_eq!(after.n4mb_session.unwrap().remote_seid, seid);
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

/// #3109: a session that changes while the AMF is still to answer the ContextCreate is
/// updated there afterwards. There is one create only.
#[tokio::test]
async fn a_change_during_the_context_create_reaches_the_amf() {
    let amf = Amf::start(response_transfer(1, 11)).await;
    with_mb_upf(|upf, _| async move {
        amf.scope(async {
            let session = created("310932", "BROADCAST").await;
            let to_area =
                |tac| json!([{ "op": "add", "path": "/mbsServiceArea", "value": area(tac) }]);
            let held = amf.creates.lock().await;
            assert_eq!(patch(&session, to_area("000001")).await.status, 204);
            let creates = amf.requests("/mbs-contexts", 1).await;
            assert_eq!(json_of(&creates[0])["mbsServiceArea"], area("000001"));
            assert_eq!(patch(&session, to_area("000002")).await.status, 204);
            let to_qos =
                json!([{ "op": "add", "path": "/mbsServInfo", "value": service(2, "5 Mbps") }]);
            assert_eq!(patch(&session, to_qos).await.status, 204);
            drop(held);

            let updates = amf.requests("/ctx-1/update", 1).await;
            let update = json_of(&updates[0]);
            assert_eq!(update["mbsServiceArea"], area("000002"));
            assert_eq!(update["n2MbsInfoChangeInd"], true);
            has_tunnels(&upf, &[tunnel(1, 11)]).await;
            assert_eq!(amf.requests("/mbs-contexts", 1).await.len(), 1);
            assert_eq!(amf.requests("/ctx-1/update", 1).await.len(), 1);

            // Later changes go to the context as before.
            assert_eq!(patch(&session, to_area("000003")).await.status, 204);
            let updates = amf.requests("/ctx-1/update", 2).await;
            assert_eq!(json_of(&updates[1])["mbsServiceArea"], area("000003"));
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
            let transfer = [0x00, 0x31, 0x09, 0x41, 0x00, 0xf1, 0x10];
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

/// The event types that the ContextStatus subscription `subscription` was accepted with, and
/// the reports in the answer.
async fn accepted(request: SbiRequest) -> (u16, Vec<String>, Value) {
    let rsp = crate::mbsmf_sbi_request_handler(request).await;
    let answer = body(&rsp);
    let document = answer.get("subscription").unwrap_or(&answer);
    let events = document["eventList"].as_array().cloned();
    let events = events.unwrap_or_default().into_iter();
    let types = events.map(|e| e["eventType"].as_str().unwrap().to_string());
    (rsp.status, types.collect(), answer["reportList"].clone())
}

/// #3109: SECURITY_INFO is an event for an SMF, by its certificate or by the NRF. For
/// another consumer it is an event that this MB-SMF does not report.
#[tokio::test]
async fn the_security_context_is_an_event_for_an_smf() {
    nextgcore_sbi::test_support::use_dev_profile();
    const SMF: &str = "aaaaaaaa-3109-4000-8000-0000000000a2";
    const AF: &str = "aaaaaaaa-3109-4000-8000-0000000000a3";
    const UNKNOWN: &str = "aaaaaaaa-3109-4000-8000-0000000000a4";
    seed_nf_type_for_test(SMF, NfType::Smf);
    seed_nf_type_for_test(AF, NfType::Af);
    with_mb_upf(|_, _| async move {
        let context = json!({ "keyList": { "1": { "keyDomainId": "AAAA", "mskId": "AAE=" } } });
        let more = json!({ "mbsSecurityContext": context });
        assert_eq!(create("310952", "MULTICAST", more).await.status, 201);
        let request = |events: &[&str]| {
            let list = events
                .iter()
                .map(|e| json!({ "eventType": e, "immediateReportInd": true }));
            let subscription = json!({
                "nfcInstanceId": SMF, "mbsSessionId": { "tmgi": tmgi("310952") },
                "notifyUri": "http://127.0.0.1:1/smf", "eventList": list.collect::<Vec<_>>(),
            });
            SbiRequest::post(format!("{SESSIONS}/contexts/subscriptions"))
                .with_json_body(&json!({ "subscription": subscription }))
                .unwrap()
        };
        let token = |mut r: SbiRequest, id: &str| {
            r.oauth2_subject = Some(id.to_string());
            r
        };
        let certificate = |mut r: SbiRequest, id: &str, types: &[&str]| {
            r.peer_cert_nf_instance_id = Some(id.to_string());
            r.peer_cert_nf_types = types.iter().map(|t| t.to_string()).collect();
            r
        };
        let scp = "aaaaaaaa-3109-4000-8000-0000000000a5";
        let both = || request(&["SECURITY_INFO", "STATUS_INFO"]);
        for (what, request, given) in [
            ("an SMF's token", token(both(), SMF), true),
            (
                "an SMF's certificate",
                certificate(both(), UNKNOWN, &["SMF"]),
                true,
            ),
            (
                "an SMF by an SCP",
                certificate(token(both(), SMF), scp, &["SCP"]),
                true,
            ),
            ("an AF's token", token(both(), AF), false),
            (
                "an AF's certificate",
                certificate(both(), UNKNOWN, &["AF"]),
                false,
            ),
            (
                "an AF by an SCP",
                certificate(token(both(), AF), scp, &["SCP"]),
                false,
            ),
            (
                "a token that the NRF does not know",
                token(both(), UNKNOWN),
                false,
            ),
            (
                "a certificate without a type",
                certificate(both(), UNKNOWN, &[]),
                false,
            ),
            ("no identity", both(), false),
        ] {
            let (status, events, reports) = accepted(request).await;
            assert_eq!(status, 201, "{what}");
            let has = |v: &[String]| v.iter().any(|e| e == "SECURITY_INFO");
            assert_eq!(has(&events), given, "{what}: {events:?}");
            assert!(events.iter().any(|e| e == "STATUS_INFO"), "{what}");
            let reported = reports.to_string().contains("keyList");
            assert_eq!(reported, given, "{what}: {reports}");
        }
        let alone = token(request(&["SECURITY_INFO"]), AF);
        assert_eq!(accepted(alone).await.0, 400);

        // Nor by a change of the subscription. An SMF may add it.
        for (id, given) in [(AF, false), (SMF, true)] {
            let rsp = send(request(&["STATUS_INFO"]), id).await;
            let uri = rsp.http.get_header("location").unwrap().to_string();
            let add = |event: &str| {
                let value = json!({ "eventType": event });
                let operations = json!([{ "op": "add", "path": "/eventList/-", "value": value }]);
                let request = SbiRequest::patch(&uri)
                    .with_body(operations.to_string(), "application/json-patch+json");
                token(request, id)
            };
            let (status, events, _) = accepted(add("SECURITY_INFO")).await;
            assert_eq!(status, 200);
            assert_eq!(events.len(), 1 + usize::from(given), "{id}: {events:?}");
            // It keeps it when another change follows.
            let (_, events, _) = accepted(add("QOS_INFO")).await;
            assert_eq!(events.len(), 2 + usize::from(given), "{id}: {events:?}");
        }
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
        // Its consumer is an SMF here.
        const SMF: &str = "aaaaaaaa-3109-4000-8000-0000000000a1";
        seed_nf_type_for_test(SMF, NfType::Smf);
        let smf = json!({
            "nfcInstanceId": SMF, "mbsSessionId": { "tmgi": tmgi("310951") },
            "notifyUri": format!("{base}/smf"),
            "eventList": [{ "eventType": "SECURITY_INFO" }, { "eventType": "STATUS_INFO" }],
        });
        let request = SbiRequest::post(format!("{SESSIONS}/contexts/subscriptions"))
            .with_json_body(&json!({ "subscription": smf }))
            .unwrap();
        assert_eq!(send(request, SMF).await.status, 201);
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
