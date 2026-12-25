//! The delivery of UE policy sections over several registrations, updates and
//! failures (#2840, #2855 to #2861), against one stub that is the NRF, the UDR, the
//! serving AMF and the consumer's notification endpoint. Every request goes through
//! pcfd's own router, and the commands are read back with the NAS codec.

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use nextgcore_nas::common::types::PlmnId;
use nextgcore_nas::fiveg::ue_policy as nas;
use nextgcore_pcfd::pcf_sbi_request_handler;
use nextgcore_pcfd::ue_policy::{ue_policy_find, DeliveryState, UePolicyCallback};
use nextgcore_sbi::message::{SbiRequest as Req, SbiResponse as Resp};

/// What the stub answers, and what it got.
struct State {
    port: u16,
    /// The `urspRules` of the UDR; `None`: the UDR answers 500.
    rules: Option<serde_json::Value>,
    udr_reads: usize,
    /// The status of an N1N2MessageTransfer.
    transfer: u16,
    /// The status of a Namf_EventExposure_Subscribe.
    subscribe: u16,
    commands: Vec<nas::ManageUePolicyCommand>,
    /// `(path, body)` of each request to the consumer's notification URI.
    notified: Vec<(String, serde_json::Value)>,
}

#[derive(Clone)]
struct Stub(Arc<Mutex<State>>);

impl Stub {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn commands(&self) -> usize {
        self.state().commands.len()
    }

    async fn start() -> (nextgcore_sbi::server::SbiServer, Stub) {
        let stub = Stub(Arc::new(Mutex::new(State {
            port: 0,
            rules: Some(rule("internet")),
            udr_reads: 0,
            transfer: 202,
            subscribe: 201,
            commands: Vec::new(),
            notified: Vec::new(),
        })));
        let handler = stub.clone();
        let (server, addr) =
            nextgcore_sbi::test_support::sbi_server_on_free_port(move |req: Req| {
                let stub = handler.clone();
                async move { stub.answer(&req) }
            })
            .await;
        stub.state().port = addr.port();
        (server, stub)
    }

    fn answer(&self, req: &Req) -> Resp {
        let json = |status: u16, body: serde_json::Value| {
            Resp::with_status(status)
                .with_json_body(&body)
                .unwrap_or_else(|_| Resp::with_status(500))
        };
        let mut s = self.state();
        let path = req.header.uri.split('?').next().unwrap_or("").to_string();
        if path == "/nnrf-disc/v1/nf-instances" {
            let kind = req.http.params.get("target-nf-type").cloned();
            let kind = kind.unwrap_or_default();
            let service = if kind == "UDR" {
                "nudr-dr"
            } else {
                "namf-comm"
            };
            return json(
                200,
                serde_json::json!({ "nfInstances": [{
                    "nfInstanceId": format!("{kind}-2840"),
                    "nfType": kind,
                    "ipv4Addresses": ["127.0.0.1"],
                    "nfServices": [{
                        "serviceName": service,
                        "scheme": "http",
                        "ipEndPoints": [{ "ipv4Address": "127.0.0.1", "port": s.port }]
                    }]
                }]}),
            );
        }
        if path.ends_with("/ue-policy-set") {
            s.udr_reads += 1;
            return match &s.rules {
                Some(rules) => json(200, serde_json::json!({ "urspRules": rules })),
                None => Resp::with_status(500),
            };
        }
        if path.ends_with("/n1-n2-messages/subscriptions") {
            return json(201, serde_json::json!({ "n1n2NotifySubscriptionId": "n1" }));
        }
        if path.ends_with("/n1-n2-messages") {
            let pdu = &req.http.parts[0].data;
            s.commands
                .push(nas::ManageUePolicyCommand::decode(pdu).expect("a command"));
            return Resp::with_status(s.transfer);
        }
        if path == "/namf-evts/v1/subscriptions" {
            return json(s.subscribe, serde_json::json!({ "subscriptionId": "evt" }));
        }
        if path.starts_with("/consumer") {
            let body = req.http.content.as_deref().unwrap_or("null");
            let body = serde_json::from_str(body).unwrap_or_default();
            s.notified.push((path, body));
        }
        Resp::with_status(204)
    }
}

fn rule(dnn: &str) -> serde_json::Value {
    serde_json::json!([{
        "precedence": 10,
        "trafficDescriptor": { "dnn": dnn },
        "routeSelectionDescriptors": [{
            "precedence": 10, "sscMode": 1, "snssai": { "sst": 1 },
            "dnn": dnn, "pduSessionType": "ipv4v6"
        }]
    }])
}

fn post(path: &str, body: serde_json::Value) -> Req {
    Req::post(path).with_json_body(&body).expect("json body")
}

/// A UE STATE INDICATION that reports `upscs` of 001-01, as `uePolReq` carries it.
fn state_indication(upscs: &[u16]) -> String {
    use base64::Engine as _;
    let sublists = if upscs.is_empty() {
        Vec::new()
    } else {
        vec![nas::UpsiSublist {
            plmn_id: PlmnId::new([0, 0, 1], [0, 1, 0xF], 2),
            upscs: upscs.to_vec(),
        }]
    };
    let indication = nas::UeStateIndication {
        pti: 0,
        upsi_list: nas::UpsiList { sublists },
        classmark: Default::default(),
        os_ids: Vec::new(),
    };
    base64::engine::general_purpose::STANDARD.encode(indication.encode().expect("encodes"))
}

/// Create an association of `supi`, a UE that roams in 262-01.
async fn create(stub: &Stub, supi: &str, held: Option<&[u16]>, supp_feat: &str) -> String {
    let port = stub.state().port;
    let mut body = serde_json::json!({
        "notificationUri": format!("http://127.0.0.1:{port}/consumer"),
        "supi": supi,
        "suppFeat": supp_feat,
        "servingPlmn": { "mcc": "262", "mnc": "01" },
        "guami": { "plmnId": { "mcc": "262", "mnc": "01" }, "amfId": "020040" },
    });
    if let Some(held) = held {
        body["uePolReq"] = state_indication(held).into();
    }
    let resp = pcf_sbi_request_handler(post("/npcf-ue-policy-control/v1/policies", body)).await;
    assert_eq!(resp.status, 201);
    let location = resp.http.get_header("location").expect("Location").clone();
    location.rsplit('/').next().unwrap().to_string()
}

async fn update(id: &str, body: serde_json::Value) -> serde_json::Value {
    let path = format!("/npcf-ue-policy-control/v1/policies/{id}/update");
    let resp = pcf_sbi_request_handler(post(&path, body)).await;
    assert_eq!(resp.status, 200);
    serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap()
}

async fn delete(id: &str) {
    let path = format!("/npcf-ue-policy-control/v1/policies/{id}");
    assert_eq!(
        pcf_sbi_request_handler(Req::delete(&path)).await.status,
        204
    );
}

fn callback(id: &str, which: UePolicyCallback) -> String {
    nextgcore_pcfd::sbi_path::ue_policy_callback_path(id, which).expect("association")
}

/// The UE's MANAGE UE POLICY COMPLETE for the last command, through the AMF.
async fn complete(stub: &Stub, id: &str) {
    let pti = stub.state().commands.last().expect("a command").pti;
    let pdu = nas::ManageUePolicyComplete { pti }.encode().unwrap();
    let request = post(
        &callback(id, UePolicyCallback::N1MessageNotify),
        serde_json::json!({ "n1MessageContainer": {
            "n1MessageClass": "UPDP", "n1MessageContent": { "contentId": "n1" }
        }}),
    )
    .with_part(nextgcore_sbi::message::SbiPart::with_content(
        "n1",
        "application/vnd.3gpp.5gnas",
        bytes::Bytes::from(pdu),
    ));
    assert_eq!(pcf_sbi_request_handler(request).await.status, 204);
    assert_eq!(delivery(id), DeliveryState::Delivered);
}

/// The AMF reports the UE back in CM-CONNECTED.
async fn connected(id: &str) {
    let request = post(
        &callback(id, UePolicyCallback::ConnectivityState),
        serde_json::json!({ "reportList": [{
            "type": "CONNECTIVITY_STATE_REPORT",
            "cmInfoList": [{ "cmState": "CONNECTED", "accessType": "3GPP_ACCESS" }]
        }]}),
    );
    assert_eq!(pcf_sbi_request_handler(request).await.status, 204);
}

fn delivery(id: &str) -> DeliveryState {
    ue_policy_find(id).expect("association").delivery_state
}

/// Wait for `cond`; the ceiling only stops a broken build from hanging.
async fn until(what: &str, cond: impl Fn() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(40);
    while !cond() {
        assert!(tokio::time::Instant::now() < deadline, "{what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Longer than T3501 here: nothing more was sent if nothing came by then.
async fn past_t3501() {
    tokio::time::sleep(Duration::from_millis(1600)).await;
}

/// The process-wide state these tests share; T3501 is one second, and so is the first
/// of the retry delays.
#[allow(clippy::await_holding_lock)] // the guard serialises the process-global PCF context
async fn world() -> (impl Sized, nextgcore_sbi::server::SbiServer, Stub) {
    let guard = nextgcore_pcfd::test_support::CONTEXT_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let delivery = nextgcore_pcfd::test_support::ue_policy_delivery(true);
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    std::env::set_var("PCF_T3501_SECS", "1");
    nextgcore_pcfd::test_support::init_context();
    nextgcore_pcfd::pcf_self_info_set(nextgcore_pcfd::PcfSelfInfo {
        sbi_addr: "127.0.0.1".into(),
        sbi_port: 17_777,
        fqdn: None,
        nf_instance_id: "pcf-2840".into(),
    });
    let (server, stub) = Stub::start().await;
    let nrf = format!("http://127.0.0.1:{}", stub.state().port);
    nextgcore_pcfd::test_support::point_nrf_at(nrf).await;
    ((delivery, guard), server, stub)
}

/// #2840, #2855: rules changed between two registrations are sent, unchanged ones are
/// not, a section the policy no longer has is deleted. The sections are the home
/// network's although the UE roams.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registration_brings_the_ue_up_to_date_2840() {
    let (_world, _server, stub) = world().await;
    let supi = "imsi-001010000028402";

    let id = create(&stub, supi, Some(&[]), "").await;
    until("the first delivery", || stub.commands() == 1).await;
    {
        let s = stub.state();
        let [sublist] = &s.commands[0].list.sublists[..] else {
            panic!("one PLMN")
        };
        assert_eq!(sublist.plmn_id, PlmnId::new([0, 0, 1], [0, 1, 0], 2));
        assert_eq!(sublist.instructions.len(), 1);
        assert_eq!(sublist.instructions[0].upsc, 1);
    }
    complete(&stub, &id).await;
    delete(&id).await;

    // Changed while the UE was away, which reports the old section.
    stub.state().rules = Some(rule("ims"));
    let id = create(&stub, supi, Some(&[1]), "").await;
    until("the changed rules", || stub.commands() == 2).await;
    {
        let s = stub.state();
        let [old, new] = &s.commands[..] else {
            panic!("two commands")
        };
        let [old, new] = [old, new].map(|c| &c.list.sublists[0].instructions[0]);
        assert_eq!((old.upsc, new.upsc), (1, 1));
        assert_ne!(old.parts, new.parts);
    }
    complete(&stub, &id).await;
    delete(&id).await;

    // Unchanged: the UE has it.
    let id = create(&stub, supi, Some(&[1]), "").await;
    until("known to be there", || {
        delivery(&id) == DeliveryState::Delivered
    })
    .await;
    assert_eq!(stub.commands(), 2);
    delete(&id).await;

    // A section 2 that is not in the policy any more.
    let id = create(&stub, supi, Some(&[1, 2]), "").await;
    until("the deletion", || stub.commands() == 3).await;
    {
        let s = stub.state();
        let gone = &s.commands[2].list.sublists[0].instructions;
        assert_eq!(gone.len(), 1);
        assert_eq!((gone[0].upsc, gone[0].parts.len()), (2, 0));
    }
    complete(&stub, &id).await;
    delete(&id).await;
}

/// #2857, #2858, #2859: what an update of the consumer starts, and what it does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_update_does_what_it_says_2857() {
    let (_world, _server, stub) = world().await;
    let port = stub.state().port;
    // UEPolAssCh, feature 30.
    let id = create(&stub, "imsi-001010000028571", None, "20000000").await;
    until("the first delivery", || stub.commands() == 1).await;
    complete(&stub, &id).await;

    // Another AMF takes the UE over; and a reject the AMF passes on.
    let uri = format!("http://127.0.0.1:{port}/consumer2");
    let takeover = serde_json::json!({
        "notificationUri": uri,
        "guami": { "plmnId": { "mcc": "262", "mnc": "01" }, "amfId": "020080" },
        "servingNfId": "00000000-0000-4000-8000-000000002857",
    });
    let reject = nas::ManageUePolicyCommandReject {
        pti: stub.state().commands[0].pti,
        result: nas::UePolicySectionManagementResult {
            subresults: vec![nas::UePolicySectionManagementSubresult {
                plmn_id: PlmnId::new([0, 0, 1], [0, 1, 0xF], 2),
                results: vec![nas::UePolicyResult {
                    upsc: 1,
                    failed_instruction_order: 1,
                    cause: nas::UE_POLICY_CAUSE_PROTOCOL_ERROR_UNSPECIFIED,
                }],
            }],
        },
    };
    use base64::Engine as _;
    let reject =
        base64::engine::general_purpose::STANDARD.encode(reject.encode().expect("encodes"));
    for body in [
        takeover,
        serde_json::json!({ "uePolDelResult": reject.clone() }),
        serde_json::json!({ "triggers": ["UE_POLICY"], "uePolDelResult": reject }),
        serde_json::json!({ "triggers": ["LOC_CH"] }),
    ] {
        let answer = update(&id, body.clone()).await;
        assert_eq!(
            answer["triggers"],
            serde_json::json!(["UE_POLICY"]),
            "what the PCF subscribes to: {body}"
        );
    }
    assert!(matches!(delivery(&id), DeliveryState::Failed(_)));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(stub.commands(), 1, "none of them asks for a delivery");

    update(&id, serde_json::json!({ "triggers": ["UE_POLICY"] })).await;
    until("a delivery for the trigger", || stub.commands() == 2).await;
    complete(&stub, &id).await;
    // The UE says that it has nothing.
    let empty = state_indication(&[]);
    update(&id, serde_json::json!({ "uePolReq": empty })).await;
    until("a delivery for the report", || stub.commands() == 3).await;
    complete(&stub, &id).await;
    assert!(stub.state().notified.is_empty(), "the 200 is the answer");

    // The AMF asks the PCF to end the association.
    let end = serde_json::json!({ "triggers": ["REQ_UE_POL_ASS_TERM"] });
    let answer = update(&id, end).await;
    until("the TerminationNotification", || {
        !stub.state().notified.is_empty()
    })
    .await;
    let (path, body) = stub.state().notified.remove(0);
    assert_eq!(path, "/consumer2/terminate");
    assert_eq!(
        body,
        serde_json::json!({
            "resourceUri": answer["resourceUri"], "cause": "UE_SUBSCRIPTION"
        })
    );
    delete(&id).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(stub.state().notified.is_empty(), "nothing for its Delete");
}

/// #2860: a UE that is away and an AMF that takes no subscription. The command is
/// tried on a timer, and T3501 runs once the AMF takes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_parked_command_is_tried_again_and_watched_2860() {
    let (_world, _server, stub) = world().await;
    (stub.state().transfer, stub.state().subscribe) = (504, 403);
    let id = create(&stub, "imsi-001010000028601", None, "").await;
    until("the first try", || stub.commands() == 1).await;
    until("a second one", || stub.commands() == 2).await;
    assert_eq!(delivery(&id), DeliveryState::Pending);
    // Reachable now, but the command is lost: T3501 sends it four times more.
    stub.state().transfer = 202;
    until("the end", || delivery(&id) != DeliveryState::Pending).await;
    assert!(matches!(delivery(&id), DeliveryState::Failed(_)));
    let s = stub.state();
    assert_eq!(s.commands.len(), 2 + 1 + 4);
    assert!(s.commands.iter().all(|c| c == &s.commands[0]), "one PTI");
}

/// #2860: a UDR that is down at the create and back later.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delivery_waits_for_the_udr_2860() {
    let (_world, _server, stub) = world().await;
    let rules = stub.state().rules.take();
    let id = create(&stub, "imsi-001010000028602", None, "").await;
    until("a second read", || stub.state().udr_reads == 2).await;
    assert_eq!(stub.commands(), 0);
    stub.state().rules = rules;
    until("the delivery", || stub.commands() == 1).await;
    complete(&stub, &id).await;
    delete(&id).await;
}

/// #2861: the AMF takes the transfer, pages the UE and does not find it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_page_waits_for_the_ue_2861() {
    let (_world, _server, stub) = world().await;
    let id = create(&stub, "imsi-001010000028611", None, "").await;
    until("the first delivery", || stub.commands() == 1).await;
    let failure = |cause: &str| {
        post(
            &callback(&id, UePolicyCallback::N1n2Failure),
            serde_json::json!({ "cause": cause, "n1n2MsgDataUri": "http://amf/x" }),
        )
    };
    let resp = pcf_sbi_request_handler(failure("UE_NOT_RESPONDING")).await;
    assert_eq!(resp.status, 204);
    past_t3501().await;
    assert_eq!(stub.commands(), 1, "T3501 has stopped");
    assert_eq!(delivery(&id), DeliveryState::Pending);

    connected(&id).await;
    assert_eq!(stub.commands(), 2);
    complete(&stub, &id).await;
    // Late reports change nothing.
    pcf_sbi_request_handler(failure("UE_NOT_RESPONDING")).await;
    connected(&id).await;
    past_t3501().await;
    assert_eq!(stub.commands(), 2);
    assert_eq!(delivery(&id), DeliveryState::Delivered);
    delete(&id).await;
}
