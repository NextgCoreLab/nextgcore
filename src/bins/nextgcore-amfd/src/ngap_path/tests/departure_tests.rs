//! #2839: a handover to another AMF, from the HANDOVER REQUIRED of the gNB here to the
//! N2InfoNotify of that AMF. The gNB's side is real NGAP; the NRF, the other AMF and the SMF are
//! one HTTP server.

use super::handler_tests::{
    decode_sent, dl_nas_message_type, forget_amf_sessions, hold_session, secured_registered_ue,
    settle_establishments, transfer_for, ue_protect, ul_nas_transport_2041, uplink_nas_transport,
    Sent, ASSOC, SLICE,
};
use super::integrity_failure_tests::{
    initial_ue_message, local_guti_registration_request, service_request_for,
};
use super::slice_selection_tests::Serves;
use super::*;
use crate::namf_server::handover_to_amf::ANSWER_WAIT;
use crate::namf_server::inter_amf_handover::create_ue_context_in;
use crate::ngap_types::CauseRadioNetwork;
use crate::peer_amf::amf_of_tai_at;
use nextgcore_ngap_gen::generated as g;
use nextgcore_sbi::message::{SbiPart, SbiRequest, SbiResponse};
use serde_json::{json, Value};

const OWN_AMF: &str = "3fa85f64-5717-4562-b3fc-2c9632839021";
const TARGET_AMF: &str = "3fa85f64-5717-4562-b3fc-2c9632839022";
const OTHER_AMF: &str = "3fa85f64-5717-4562-b3fc-2c9632839023";
const RAN_UE: u32 = 39;
const TARGET_GNB: u32 = 0x2_8391;
const KAMF: [u8; 32] = [0xC1; 32];
const NH: [u8; 32] = [0xD2; 32];
/// The longest an AMF that does not answer is waited for here.
const SHORT: Duration = Duration::from_millis(400);

const UNKNOWN_TARGET: u8 = CauseRadioNetwork::UnknownTargetId as u8;
const IN_TARGET: u8 = CauseRadioNetwork::HoFailureInTarget5gcNgranNodeOrTargetSystem as u8;
const OTHER_PROCEDURE: u8 = CauseRadioNetwork::InteractionWithOtherProcedure as u8;
const NOT_ALLOWED: u8 = CauseRadioNetwork::HoTargetNotAllowed as u8;

/// What the other AMF does with a CreateUEContext.
#[derive(Clone)]
enum Does {
    /// Takes these PDU sessions, and not those.
    Takes(Vec<u8>, Vec<u8>),
    Answers(Box<SbiResponse>),
    Nothing,
}

struct Peers {
    /// The profiles that the NRF gives, or its status.
    nrf: Result<Vec<Value>, u16>,
    amf: Does,
    /// The other AMF answers when it can take one.
    may_answer: Arc<tokio::sync::Semaphore>,
    got: Vec<SbiRequest>,
}

type Shared = Arc<std::sync::Mutex<Peers>>;

fn part_of(id: &str) -> Value {
    json!({ "ngapIeType": "X", "ngapData": { "contentId": id } })
}

fn takes(sessions: &[u8], failed: &[u8]) -> SbiResponse {
    let list = |psis: &[u8]| -> Vec<Value> {
        let of = |psi: &u8| json!({ "pduSessionId": psi, "n2InfoContent": part_of(&format!("sm{psi}")) });
        psis.iter().map(of).collect()
    };
    let body = json!({
        "ueContext": {},
        "targetToSourceData": part_of("container"),
        "pduSessionList": list(sessions),
        "failedSessionList": list(failed),
    });
    let kind = nextgcore_sbi::constants::content_type::APPLICATION_NGAP;
    let part = |id: String, data: Vec<u8>| SbiPart::with_content(id, kind, data.into());
    let answer = SbiResponse::with_status(201)
        .with_json_body(&body)
        .expect("json")
        .with_part(part("container".into(), vec![0xC0, 0xFE]));
    let sessions = sessions.iter().chain(failed);
    sessions.fold(answer, |answer, psi| {
        answer.with_part(part(format!("sm{psi}"), vec![0x50, *psi]))
    })
}

/// The profile of an AMF at `port`.
fn amf(id: &str, port: u16) -> Value {
    json!({
        "nfInstanceId": id, "nfType": "AMF", "nfStatus": "REGISTERED",
        "ipv4Addresses": ["127.0.0.1"],
        "amfInfo": { "taiList": [{ "plmnId": { "mcc": "001", "mnc": "01" }, "tac": "000001" }] },
        "nfServices": [{
            "serviceInstanceId": "1", "serviceName": "namf-comm",
            "ipEndPoints": [{ "ipv4Address": "127.0.0.1", "port": port }],
        }],
    })
}

/// The answer of the SMF to a CreateSMContext, with the messages for the UE and the gNB.
fn created_at_smf(create: &Value) -> SbiResponse {
    use base64::Engine as _;
    let psi = create["pduSessionId"].as_u64().expect("a PSI") as u8;
    let sm_ref = format!("own-{psi}");
    let base64 = |octets: &[u8]| base64::engine::general_purpose::STANDARD.encode(octets);
    let body = json!({
        "smContextRef": sm_ref,
        "n1SmMsg": base64(&[0x2E, psi, 0x01, 0xC2]),
        "n2SmInfo": base64(&transfer_for(&sm_ref)),
    });
    let created = SbiResponse::with_status(201);
    created.with_json_body(&body).expect("json")
}

async fn answer(peers: Shared, request: SbiRequest) -> SbiResponse {
    let path = request
        .header
        .uri
        .split('?')
        .next()
        .unwrap_or("")
        .to_string();
    let method = request.header.method.clone();
    if method == "POST" && path.ends_with("/nsmf-pdusession/v1/sm-contexts") {
        let created = created_at_smf(&body_of(&request));
        peers.lock().expect("peers").got.push(request);
        return created;
    }
    let (nrf, amf, may_answer) = {
        let mut peers = peers.lock().expect("peers");
        peers.got.push(request);
        (
            peers.nrf.clone(),
            peers.amf.clone(),
            Arc::clone(&peers.may_answer),
        )
    };
    if path.starts_with("/nnrf-disc") {
        return match nrf {
            Ok(found) => SbiResponse::ok()
                .with_json_body(&json!({ "validityPeriod": 60, "nfInstances": found }))
                .expect("json"),
            Err(status) => SbiResponse::with_status(status),
        };
    }
    if method != "PUT" {
        return SbiResponse::no_content();
    }
    if let Does::Nothing = amf {
        tokio::time::sleep(Duration::from_secs(20)).await;
    }
    may_answer.acquire().await.expect("open").forget();
    match amf {
        Does::Takes(sessions, failed) => takes(&sessions, &failed),
        Does::Answers(answer) => *answer,
        Does::Nothing => SbiResponse::with_status(500),
    }
}

struct Rig {
    server: NgapServer,
    port: u16,
    peers: Shared,
    tais: Vec<crate::context::ServedTai>,
    _peers: nextgcore_sbi::server::SbiServer,
    _guamis: ServedGuamiGuard,
    _queue: tokio::sync::MutexGuard<'static, ()>,
    _env: super::SmfEnvGuard,
    _downlinks: tokio::sync::MutexGuard<'static, ()>,
    _ctx: tokio::sync::MutexGuard<'static, ()>,
}

impl Drop for Rig {
    fn drop(&mut self) {
        let ctx = crate::context::amf_self();
        let mut ctx = ctx.write().unwrap_or_else(|e| e.into_inner());
        ctx.served_tai = std::mem::take(&mut self.tais);
        ctx.inter_amf_handover = true;
        ctx.horizontal_derivation_at_handover = false;
    }
}

fn derive_kamf(on: bool) {
    let ctx = crate::context::amf_self();
    let mut ctx = ctx.write().unwrap_or_else(|e| e.into_inner());
    ctx.horizontal_derivation_at_handover = on;
}

fn hex(key: &[u8]) -> String {
    key.iter().map(|o| format!("{o:02x}")).collect()
}

/// A gNB, and an AMF that takes PDU session 1.
async fn rig() -> Rig {
    let ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let downlinks = crate::test_support::CONNECTED_DOWNLINK_LOCK.lock().await;
    crate::context::amf_context_init(64, 1024, 4096);
    let peers: Shared = Arc::new(std::sync::Mutex::new(Peers {
        nrf: Ok(Vec::new()),
        amf: Does::Takes(vec![1], Vec::new()),
        may_answer: Arc::new(tokio::sync::Semaphore::new(100)),
        got: Vec::new(),
    }));
    let shared = Arc::clone(&peers);
    let handler = move |request: SbiRequest| answer(Arc::clone(&shared), request);
    let (at, addr) = nextgcore_sbi::test_support::sbi_server_on_free_port(handler).await;
    let port = addr.port();
    peers.lock().expect("peers").nrf = Ok(vec![amf(TARGET_AMF, port)]);
    let env = super::SmfEnvGuard::acquire(port).await;
    let queue = crate::context::DEREG_QUEUE_TEST_LOCK.lock().await;
    let served = crate::context::ServedTai {
        list0: crate::context::Tai0List {
            plmn_id: PlmnId::new("001", "01"),
            tac: vec![1],
        },
        ..Default::default()
    };
    let tais = {
        let ctx = crate::context::amf_self();
        let mut ctx = ctx.write().unwrap_or_else(|e| e.into_inner());
        std::mem::replace(&mut ctx.served_tai, vec![served])
    };
    let mut server = capturing_ngap_server().await;
    server.nrf_override = Some(format!("http://127.0.0.1:{port}"));
    server.departure_answer_wait = Duration::from_secs(5);
    seed_gnb_session_with_id(&server, ASSOC, 0x2_8390).await;
    Rig {
        server,
        port,
        peers,
        tais,
        _peers: at,
        _guamis: serve_only_local_guami(),
        _queue: queue,
        _env: env,
        _downlinks: downlinks,
        _ctx: ctx,
    }
}

/// PDU session `psi` of the UE, at the SMF at `port`.
fn session(server: &mut NgapServer, ue: u64, psi: u8, port: u16) {
    let sm_ref = format!("away-{ue}-{psi}");
    hold_session(server, ue, psi, &sm_ref, port);
    let ctx = crate::context::amf_self();
    let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
    let mut session = ctx.sess_find_by_psi(ue, psi).expect("the session");
    session.dnn = Some("internet".to_string());
    let uri = format!("http://127.0.0.1:{port}/nsmf-pdusession/v1/sm-contexts/{sm_ref}");
    session.sm_context_resource_uri = Some(uri);
    ctx.sess_update(&session);
}

fn supi(ue: u64) -> String {
    format!("imsi-00101{ue:010}")
}

fn required(ue: u64, psis: &[u8]) -> Vec<u8> {
    let plmn = PlmnId::new("001", "01");
    handover_required_pdu_full(ue, RAN_UE, &plmn, TARGET_GNB, 22, psis)
}

fn ue_of(server: &NgapServer, ue: u64) -> AmfUe {
    server.ue_auth_state.get(ue).expect("the UE").amf_ue.clone()
}

impl Rig {
    /// A registered UE with the PDU sessions `psis`.
    fn ue(&mut self, ue: u64, psis: &[u8]) {
        secured_registered_ue(&mut self.server, ue, RAN_UE);
        self.server.ue_auth_state.with_mut(ue, |s| {
            let ue_id = ue;
            let ue = &mut s.amf_ue;
            ue.id = ue_id;
            ue.supi = Some(supi(ue_id));
            ue.nr_tai.plmn_id = PlmnId::new("001", "01");
            ue.nr_tai.tac = 1;
            let (sst, sd) = SLICE;
            ue.allowed_nssai = vec![SNssai { sst, sd }];
            ue.ue_security_capability = crate::context::UeSecurityCapability {
                // NEA0 alone, which it uses.
                ea: 0x80,
                ia: 0xE0,
                ..Default::default()
            };
            (ue.kamf, ue.nh, ue.nhcc) = (KAMF, NH, 2);
            (ue.nas_ksi, ue.dl_count, ue.ul_count) = (4, 9, 6);
            ue.ue_radio_capability = vec![0x0A, 0x0B];
        });
        for psi in psis {
            session(&mut self.server, ue, *psi, self.port);
        }
    }

    fn set(&self, amf: Does) {
        self.peers.lock().expect("peers").amf = amf;
    }

    fn set_nrf(&self, nrf: Result<Vec<Value>, u16>) {
        self.peers.lock().expect("peers").nrf = nrf;
    }

    /// The other AMF does not answer until [`Self::let_answer`].
    fn hold_answers(&self) {
        self.peers.lock().expect("peers").may_answer = Arc::new(tokio::sync::Semaphore::new(0));
    }

    fn let_answer(&self) {
        let peers = self.peers.lock().expect("peers");
        peers.may_answer.add_permits(1);
    }

    /// The requests with this method whose path ends with `end`.
    fn got(&self, method: &str, end: &str) -> Vec<SbiRequest> {
        let peers = self.peers.lock().expect("peers");
        let is_it = |r: &&SbiRequest| {
            let path = r.header.uri.split('?').next().unwrap_or("");
            r.header.method == method && path.ends_with(end)
        };
        peers.got.iter().filter(is_it).cloned().collect()
    }

    fn created(&self, ue: u64) -> Vec<SbiRequest> {
        self.got("PUT", &format!("/namf-comm/v1/ue-contexts/{}", supi(ue)))
    }

    /// The ReleaseUEContexts for UE `ue`.
    fn released(&self, ue: u64) -> usize {
        self.got("POST", &format!("/ue-contexts/{}/release", supi(ue)))
            .len()
    }

    async fn sends(&mut self, pdu: &[u8]) {
        let handled = self.server.handle_handover_required(ASSOC, pdu).await;
        handled.expect("handled");
    }

    async fn turn(&mut self) {
        drive_sbi(&mut self.server).await;
        self.server.process_departures().await;
        drive_sbi(&mut self.server).await;
    }

    /// The HANDOVER REQUIRED `pdu`, and what the gNB gets.
    async fn asks(&mut self, pdu: &[u8]) -> Vec<Vec<u8>> {
        self.sends(pdu).await;
        self.turn().await;
        self.at_gnb()
    }

    fn at_gnb(&mut self) -> Vec<Vec<u8>> {
        let sent = take_sent_ngap(&mut self.server);
        let of = |(assoc, pdu)| {
            assert_eq!(assoc, ASSOC);
            pdu
        };
        sent.into_iter().map(of).collect()
    }

    /// Turns until the other AMF has the CreateUEContext for `ue`.
    async fn until_asked(&mut self, ue: u64) {
        for _ in 0..500 {
            self.server.process_sbi_outcomes().await;
            if !self.created(ue).is_empty() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("no CreateUEContext");
    }

    /// UE `ue` with PDU session 1 is sent to the other AMF.
    async fn commanded(&mut self, ue: u64) {
        self.ue(ue, &[1]);
        let sent = self.asks(&required(ue, &[1])).await;
        assert!(is_command(&sent), "{sent:?}");
    }

    /// The N2InfoNotify `body` of `amf` to the URI that the other AMF has.
    async fn notify(&self, ue: u64, amf: Option<&str>, body: &Value) -> (u16, String) {
        let created = body_of(&self.created(ue)[0]);
        let uri = created["n2NotifyUri"].as_str().expect("a URI");
        let path = &uri[uri.find("/namf-callback").expect("a callback")..];
        post(path, amf, body).await
    }

    async fn cancels(&mut self, ue: u64) {
        let cancel = crate::gnb_pdus::handover_cancel(&crate::ngap_types::HandoverCancel {
            amf_ue_ngap_id: ue,
            ran_ue_ngap_id: RAN_UE,
            cause: crate::ngap_types::Cause::RadioNetwork(CauseRadioNetwork::HandoverCancelled),
        });
        let handled = self.server.handle_handover_cancel(ASSOC, &cancel).await;
        handled.expect("handled");
    }

    /// The UE is served here, and nothing of a handover is left.
    fn is_here(&self, ue: u64, what: &str) {
        let held = ue_of(&self.server, ue);
        assert!(held.handover_away.is_none(), "{what}");
        assert!(held.moving_away.is_none(), "{what}");
        assert!(held.handed_over_event_subscriptions.is_empty(), "{what}");
        assert!(!self.server.handover_runs(ue), "{what}");
        assert!(self.server.sm_context_refs.contains_key(&(ue, 1)), "{what}");
    }

    fn end(&mut self, ue: u64) {
        self.server.forget_ue(ue);
        forget_amf_sessions(ue);
    }
}

fn completed(ue: u64) -> Value {
    json!({ "n2NotifySubscriptionId": supi(ue), "notifyReason": "HANDOVER_COMPLETED" })
}

/// `body` to `path` of this AMF, from `amf`: status and cause.
async fn post(path: &str, amf: Option<&str>, body: &Value) -> (u16, String) {
    let mut request = SbiRequest::post(path).with_json_body(body).expect("json");
    request.oauth2_subject = amf.map(str::to_string);
    let answer = crate::namf_server::namf_request_handler(request).await;
    let body = answer.http.content.as_deref().unwrap_or("null");
    let body: Value = serde_json::from_str(body).expect("json");
    let cause = body["cause"].as_str().or(body["error"]["cause"].as_str());
    (answer.status, cause.unwrap_or("").to_string())
}

fn body_of(request: &SbiRequest) -> Value {
    let body = request.http.content.as_deref().expect("a body");
    serde_json::from_str(body).expect("json")
}

/// The binary part that `content` names.
fn data_of(request: &SbiRequest, content: &Value) -> Vec<u8> {
    let id = content["ngapData"]["contentId"].as_str().expect("an ID");
    let mut parts = request.http.parts.iter();
    let part = parts.find(|p| p.content_id.as_deref() == Some(id));
    part.expect("the part").data.to_vec()
}

fn is_command(sent: &[Vec<u8>]) -> bool {
    sent.len() == 1 && decoded_handover_command_lists(&sent[0]).is_some()
}

/// The radio network cause of the only message in `sent`, a HANDOVER PREPARATION FAILURE.
fn failure(sent: &[Vec<u8>], what: &str) -> u8 {
    assert_eq!(sent.len(), 1, "{what}");
    let Ok(g::NGAP_PDU::UnsuccessfulOutcome(o)) = nextgcore_ngap_gen::decode(&sent[0]) else {
        panic!("{what}: no failure");
    };
    let g::UnsuccessfulOutcomeValue::Id_HandoverPreparation(failure) = o.value else {
        panic!("{what}: another failure");
    };
    use g::HandoverPreparationFailureProtocolIEs_EntryValue as Ie;
    let cause = failure
        .protocol_i_es
        .0
        .into_iter()
        .find_map(|ie| match ie.value {
            Ie::Id_Cause(g::Cause::RadioNetwork(cause)) => Some(cause.0),
            _ => None,
        });
    cause.expect("a radio network cause")
}

/// The Target to Source Failure Transparent Container of a HANDOVER PREPARATION FAILURE.
fn failure_container(pdu: &[u8]) -> Option<Vec<u8>> {
    let Ok(g::NGAP_PDU::UnsuccessfulOutcome(o)) = nextgcore_ngap_gen::decode(pdu) else {
        panic!("no failure");
    };
    let g::UnsuccessfulOutcomeValue::Id_HandoverPreparation(failure) = o.value else {
        panic!("another failure");
    };
    use g::HandoverPreparationFailureProtocolIEs_EntryValue as Ie;
    let mut ies = failure.protocol_i_es.0.into_iter();
    ies.find_map(|ie| match ie.value {
        Ie::Id_TargettoSource_Failure_TransparentContainer(container) => Some(container.0),
        _ => None,
    })
}

fn refusal(status: u16, body: &Value) -> Does {
    let answer = SbiResponse::with_status(status).with_json_body(body);
    Does::Answers(Box::new(answer.expect("json")))
}

/// The whole way. The other AMF gets the context with the K_AMF in use and a fresh {NH, NCC},
/// the gNB a HANDOVER COMMAND with what that AMF answers, and the UE is dropped when it is there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_goes_to_another_amf_2839() {
    let mut rig = rig().await;
    let ue = 28_391_001;
    rig.ue(ue, &[1, 2, 3]);
    let subscription = json!({ "subscription": {
        "eventList": [{ "type": "LOCATION_REPORT" }],
        "eventNotifyUri": "http://127.0.0.1:9/notify/28391",
        "notifyCorrelationId": "corr-28391",
        "nfId": "3fa85f64-5717-4562-b3fc-2c9632839099",
        "supi": supi(ue),
    }});
    assert_eq!(
        post("/namf-evts/v1/subscriptions", None, &subscription)
            .await
            .0,
        201
    );
    let subscriptions = || {
        let ctx = crate::context::amf_self();
        let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
        let supi = supi(ue);
        let of = crate::event_targets::EventUe::by_supi(Some(&supi));
        ctx.event_subscriptions_targeting_ue(of).len()
    };
    let mut fresh = ue_of(&rig.server, ue);
    fresh.advance_next_hop();
    assert_ne!(fresh.nh, NH);

    rig.set(Does::Takes(vec![1], vec![2]));
    // PDU session 4 is not there.
    let sent = rig.asks(&required(ue, &[1, 2, 4])).await;
    assert_eq!(sent.len(), 1);
    let (handed, released) = decoded_handover_command_lists(&sent[0]).expect("HANDOVER COMMAND");
    assert_eq!(handed, [(1, vec![0x50, 1])]);
    assert_eq!(released[0], (2, vec![0x50, 2]), "as the other AMF gave it");
    let own = crate::ngap_asn1::handover_preparation_unsuccessful_transfer(
        crate::namf_server::handover_to_amf::IN_TARGET,
    );
    assert_eq!(released[1..], [(4, own.expect("encodes"))]);
    assert!(sent[0].windows(2).any(|o| o == [0xC0, 0xFE]));

    let query = rig.got("GET", "/nnrf-disc/v1/nf-instances");
    assert_eq!(query.len(), 1);
    let param = |name: &str| query[0].http.params.get(name).map(String::as_str);
    assert_eq!(param("target-nf-type"), Some("AMF"));
    assert_eq!(param("service-names"), Some("namf-comm"));
    let tai: Value = serde_json::from_str(param("tai").expect("a TAI")).expect("json");
    let plmn = json!({ "mcc": "001", "mnc": "01" });
    assert_eq!(tai, json!({ "plmnId": plmn, "tac": "000001" }));

    let created = rig.created(ue);
    assert_eq!(created.len(), 1);
    let (request, body) = (&created[0], body_of(&created[0]));
    assert_eq!(
        body["ueContext"]["seafData"],
        json!({
            "ngKsi": { "tsc": "NATIVE", "ksi": 4 },
            "keyAmf": { "keyType": "KAMF", "keyVal": hex(&KAMF) },
            "nh": hex(&fresh.nh),
            "ncc": 3,
        })
    );
    let context = &body["ueContext"]["mmContextList"][0];
    assert_eq!(context["nasDownlinkCount"], 9);
    assert_eq!(context["nasUplinkCount"], 6);
    let list = |list: &Value| -> Vec<u64> {
        let list = list.as_array().expect("a list").iter();
        list.map(|s| s["pduSessionId"].as_u64().expect("a PSI"))
            .collect()
    };
    let mut known = list(&body["ueContext"]["sessionContextList"]);
    known.sort();
    assert_eq!(known, [1, 2, 3], "all of them");
    assert_eq!(list(&body["pduSessionList"]), [1, 2], "those of the gNB");
    for session in body["pduSessionList"].as_array().expect("a list") {
        assert_eq!(session["n2InfoContent"]["ngapIeType"], "HANDOVER_REQUIRED");
        assert!(!data_of(request, &session["n2InfoContent"]).is_empty());
    }
    let events = body["ueContext"]["eventSubscriptionList"].as_array();
    assert_eq!(events.map(Vec::len), Some(1));
    assert_eq!(body["targetId"]["tai"], tai);
    let gnb = json!({ "bitLength": 22, "gNBValue": format!("{TARGET_GNB:06x}") });
    assert_eq!(body["targetId"]["ranNodeId"]["gNbId"], gnb);
    assert_eq!(body["servingNetwork"], plmn);
    assert_eq!(body["ngapCause"]["group"], 0);
    assert_eq!(data_of(request, &body["ueRadioCapability"]), [0x0A, 0x0B]);
    let uri = body["n2NotifyUri"].as_str().expect("a URI");
    assert!(!uri.contains(&supi(ue)[5..]), "no subscriber: {uri}");

    let held = ue_of(&rig.server, ue);
    assert_eq!((held.nhcc, held.nh, held.dl_count), (3, fresh.nh, 10));
    assert_eq!(held.kamf, KAMF);
    assert_eq!(subscriptions(), 1);

    // Nothing for the UE until it is there or stays.
    let path = |what: &str| format!("/namf-comm/v1/ue-contexts/{}/{what}", supi(ue));
    let ongoing = (409, "TEMPORARY_REJECT_HANDOVER_ONGOING".to_string());
    let n1n2 = json!({ "n1MessageContainer": {
        "n1MessageClass": "SM", "n1MessageContent": { "contentId": "x" } } });
    let ebi = json!({ "pduSessionId": 1 });
    assert_eq!(post(&path("n1-n2-messages"), None, &n1n2).await, ongoing);
    assert_eq!(post(&path("assign-ebi"), None, &ebi).await, ongoing);
    // Who sends a malformed one learns that.
    assert_eq!(post(&path("n1-n2-messages"), None, &json!({})).await.0, 400);

    // Only the other AMF says that the UE is there, and says so in full.
    let done = completed(ue);
    let told = |amf, body: Value| (amf, body);
    for ((amf, body), status) in [
        (told(None, done.clone()), 403),
        (told(Some(OTHER_AMF), done.clone()), 403),
        (
            told(
                Some(TARGET_AMF),
                json!({ "notifyReason": "HANDOVER_COMPLETED" }),
            ),
            400,
        ),
        (
            told(Some(TARGET_AMF), json!({ "n2NotifySubscriptionId": "x" })),
            400,
        ),
        (
            told(
                Some(TARGET_AMF),
                json!({ "n2NotifySubscriptionId": "x", "notifyReason": "ANOTHER" }),
            ),
            400,
        ),
        (
            told(
                Some(TARGET_AMF),
                json!({ "n2NotifySubscriptionId": "x", "notifyReason": "HANDOVER_COMPLETED",
                        "toReleaseSessionList": [] }),
            ),
            400,
        ),
    ] {
        assert_eq!(rig.notify(ue, amf, &body).await.0, status, "{amf:?} {body}");
    }
    for path in [
        format!("/namf-callback/v1/{ue}/n2-info-notify/{}", "0".repeat(32)),
        format!("/namf-callback/v1/x/n2-info-notify/{}", "0".repeat(32)),
    ] {
        assert_eq!(post(&path, Some(TARGET_AMF), &done).await.0, 404);
    }
    rig.server.process_network_deregs().await;
    assert!(rig.server.ue_auth_state.contains(ue));

    let mut done = done;
    done["toReleaseSessionList"] = json!([2]);
    rig.server.handover_source_hold = Duration::from_millis(300);
    assert_eq!(rig.notify(ue, Some(TARGET_AMF), &done).await.0, 204);
    assert_eq!(
        rig.notify(ue, Some(TARGET_AMF), &done).await.0,
        204,
        "again"
    );
    // The gNB gives the handover up too late, or asks for another one.
    rig.cancels(ue).await;
    assert_eq!(rig.at_gnb().len(), 1, "HANDOVER CANCEL ACKNOWLEDGE");
    let sent = rig.asks(&required(ue, &[1])).await;
    assert_eq!(failure(&sent, "it is away"), OTHER_PROCEDURE);
    assert_eq!(rig.created(ue).len(), 1);
    assert_eq!(subscriptions(), 0);
    rig.server.process_network_deregs().await;
    rig.turn().await;
    assert!(!rig.server.ue_auth_state.contains(ue));
    assert!(rig.server.departures.is_empty());
    assert_eq!(rig.released(ue), 0, "the other AMF has the UE");
    let at_smf = |psi: u8| rig.got("POST", &format!("away-{ue}-{psi}/release")).len();
    assert_eq!([at_smf(1), at_smf(2), at_smf(3)], [0, 1, 0]);
    let policies = rig.got("DELETE", "");
    assert!(policies.is_empty());
    let unknown = (404, "CONTEXT_NOT_FOUND".to_string());
    assert_eq!(post(&path("n1-n2-messages"), None, &n1n2).await, unknown);
    assert_eq!(rig.notify(ue, Some(TARGET_AMF), &done).await, unknown);

    // The gNB can forward for a while.
    rig.server.process_pending_source_releases().await;
    assert!(rig.at_gnb().is_empty());
    tokio::time::sleep(Duration::from_millis(350)).await;
    rig.server.process_pending_source_releases().await;
    let sent = rig.at_gnb();
    assert_eq!(sent.len(), 1);
    let release = decoded_release_command(&sent[0]).expect("a release");
    let cause = CauseRadioNetwork::SuccessfulHandover as u8;
    assert_eq!(release, (ue, Some(RAN_UE), Some(cause)));
    rig.end(ue);
}

/// #3973, #3980: the PDU sessions that the UE has set up itself go along, one with the DNN that
/// it named and one with the only DNN that it is subscribed to.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_goes_with_the_sessions_that_it_has_set_up_3973() {
    let mut rig = rig().await;
    let ue = 28_391_002;
    rig.ue(ue, &[]);
    rig.server.ue_auth_state.with_mut(ue, |s| {
        s.initial_context_setup_response_received = true;
        s.amf_ue.allowed_nssai = vec![SNssai { sst: 1, sd: None }];
        let infos = json!([{ "dnn": "internet" }]);
        let data = json!({ "subscribedSnssaiInfos": { "1": { "dnnInfos": infos } } });
        s.amf_ue.smf_select_data = Some(Box::new(data));
    });
    for (count, psi, dnn) in [(7, 1, Some("internet")), (8, 2, None)] {
        let request = [0x2E, psi, 0x01, 0xC1, 0xFF, 0xFF];
        let nas = ul_nas_transport_2041(&request, 1, Some(1), dnn, count);
        let nas = uplink_nas_transport(ue, RAN_UE, &nas);
        let handled = rig.server.handle_uplink_nas_transport(ASSOC, &nas).await;
        handled.expect("handled");
        settle_establishments(&mut rig.server).await;
        let sent = rig.at_gnb();
        let is_setup = |pdu: &&Vec<u8>| matches!(decode_sent(pdu), Sent::SetupRequest { .. });
        let setups = sent.iter().filter(is_setup).count();
        assert_eq!(setups, 1, "PSI {psi}: the setup at the gNB: {sent:02x?}");
        let item = crate::ngap_types::PduSessionResourceSetupResponseItem {
            pdu_session_id: psi,
            transfer: vec![0xA1, psi],
        };
        let set_up = crate::ngap_types::PduSessionResourceSetupResponse {
            amf_ue_ngap_id: ue,
            ran_ue_ngap_id: RAN_UE,
            setup_list: vec![item],
            failed_list: Vec::new(),
        };
        let set_up = crate::gnb_pdus::pdu_session_resource_setup_response(&set_up);
        let server = &mut rig.server;
        let handled = server.handle_pdu_session_resource_setup_response(ASSOC, &set_up);
        handled.await.expect("handled");
        rig.turn().await;
        assert_eq!(rig.got("POST", &format!("/own-{psi}/modify")).len(), 1);
    }

    rig.set(Does::Takes(vec![1, 2], Vec::new()));
    let sent = rig.asks(&required(ue, &[1, 2])).await;
    assert_eq!(sent.len(), 1);
    let (handed, released) = decoded_handover_command_lists(&sent[0]).expect("HANDOVER COMMAND");
    assert_eq!(handed, [(1, vec![0x50, 1]), (2, vec![0x50, 2])]);
    assert!(released.is_empty());
    let created = rig.created(ue);
    let body = body_of(&created[0]);
    let mut sessions: Vec<(u64, &str, &str)> = body["ueContext"]["sessionContextList"]
        .as_array()
        .expect("sessions")
        .iter()
        .map(|s| {
            let sm_ref = s["smContextRef"].as_str().expect("a reference");
            let sm_ref = sm_ref.rsplit('/').next().expect("a name");
            (
                s["pduSessionId"].as_u64().expect("a PSI"),
                s["dnn"].as_str().expect("a DNN"),
                sm_ref,
            )
        })
        .collect();
    sessions.sort_unstable();
    assert_eq!(
        sessions,
        [(1, "internet", "own-1"), (2, "internet", "own-2")]
    );
    rig.end(ue);
}

/// What this AMF sends is what the target side of this software takes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_target_side_takes_the_request_2839() {
    target_side_takes(28_391_010, false).await;
}

/// #3578: the same with the horizontal derivation of K_AMF.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_target_side_takes_a_derived_kamf_3578() {
    target_side_takes(28_391_011, true).await;
}

async fn target_side_takes(ue: u64, derived: bool) {
    nextgcore_core::test_log::init();
    let mut rig = rig().await;
    derive_kamf(derived);
    rig.commanded(ue).await;
    let ncc = ue_of(&rig.server, ue).nhcc;
    let request = rig.created(ue).remove(0);
    let gone = rig.notify(ue, Some(TARGET_AMF), &completed(ue)).await;
    assert_eq!(gone.0, 204);
    rig.server.handover_source_hold = Duration::ZERO;
    rig.server.process_network_deregs().await;
    rig.turn().await;
    rig.at_gnb();

    // This AMF as the other one.
    let (sst, sd) = SLICE;
    let _slices = Serves::set(&[SNssai { sst, sd }]);
    let (smf, smf_port, _steps) = handover_smf().await;
    let context = body_of(&request);
    let mut request = request;
    let text = context.to_string();
    let at = |port: u16| format!("http://127.0.0.1:{port}/nsmf-pdusession");
    request.http.content = Some(text.replace(&at(rig.port), &at(smf_port)));
    request.oauth2_subject = Some(OWN_AMF.to_string());
    rig.set_nrf(Ok(vec![amf(OWN_AMF, 9)]));
    let target = 28_391;
    seed_gnb_session_with_id(&rig.server, target, TARGET_GNB).await;
    let _ = crate::namf_server::inter_amf_handover::take_asked();
    let nrf = rig.server.nrf_override.clone();
    let asked = tokio::spawn(async move {
        create_ue_context_in(&supi(ue), &request, nrf.as_deref(), false).await
    });
    for _ in 0..500 {
        rig.server.process_peer_handovers().await;
        drive_sbi(&mut rig.server).await;
        let sent = take_sent_ngap(&mut rig.server);
        if asked.is_finished() {
            let answer = asked.await.expect("answered");
            panic!("{}: {:?}", answer.status, answer.http.content);
        }
        if let Some((at, pdu)) = sent.first() {
            assert_eq!(*at, target);
            assert!(decoded_handover_request_transfers(pdu).is_some());
            let (id, there) = rig
                .server
                .peer_handovers
                .keys()
                .next()
                .map(|id| (*id, ue_of(&rig.server, *id)))
                .expect("prepared");
            if derived {
                let kamf = nextgcore_crypt::kdf::nextgcore_kdf_kamf_prime(&KAMF, 1, 9);
                assert_eq!((there.kamf, there.nhcc), (kamf, 0));
                assert_eq!((there.dl_count, there.ul_count), (1, 0));
            } else {
                assert_eq!((there.kamf, there.nhcc), (KAMF, ncc));
                assert_eq!((there.dl_count, there.ul_count), (9, 6));
            }
            assert_eq!(there.nas_ksi, 4);
            assert_eq!(there.ue_radio_capability, [0x0A, 0x0B]);
            asked.abort();
            rig.end(id);
            smf.stop().await.expect("stop");
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no HANDOVER REQUEST");
}

/// Whatever goes wrong, the gNB learns it with a cause, and the UE stays. The other AMF is told
/// to release the UE only when it may have it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_handover_that_is_not_prepared_2839() {
    let mut rig = rig().await;
    rig.server.departure_answer_wait = SHORT;
    let port = rig.port;
    let good = || Ok(vec![amf(TARGET_AMF, port)]);
    let ready = || Does::Takes(vec![1], Vec::new());
    let mut no_container = takes(&[1], &[]);
    no_container
        .http
        .parts
        .retain(|p| p.content_id.as_deref() != Some("container"));
    let down = nextgcore_sbi::test_support::down_port();
    let cause = |group: u8, value: u8| json!({ "ngapCause": { "group": group, "value": value } });
    let redirect = SbiResponse::with_status(307).with_header(
        "Location",
        format!("http://127.0.0.1:{port}/namf-comm/v1/ue-contexts/other"),
    );
    // What, the NRF, the other AMF, the cause, whether it is asked, whether it is told.
    let cases = [
        (
            "no AMF",
            Ok(Vec::new()),
            ready(),
            UNKNOWN_TARGET,
            false,
            false,
        ),
        (
            "the NRF is broken",
            Err(500),
            ready(),
            IN_TARGET,
            false,
            false,
        ),
        (
            "not reachable",
            Ok(vec![amf(TARGET_AMF, down.port())]),
            ready(),
            IN_TARGET,
            false,
            false,
        ),
        (
            "refused",
            good(),
            refusal(403, &cause(0, NOT_ALLOWED)),
            NOT_ALLOWED,
            true,
            false,
        ),
        (
            "refused without a cause",
            good(),
            refusal(403, &json!({})),
            IN_TARGET,
            true,
            false,
        ),
        (
            "a cause that is none",
            good(),
            refusal(403, &cause(9, 200)),
            IN_TARGET,
            true,
            false,
        ),
        (
            "a redirect",
            good(),
            Does::Answers(Box::new(redirect)),
            IN_TARGET,
            true,
            false,
        ),
        (
            "an error",
            good(),
            refusal(500, &json!({})),
            IN_TARGET,
            true,
            true,
        ),
        ("no answer", good(), Does::Nothing, IN_TARGET, true, true),
        (
            "no container",
            good(),
            Does::Answers(Box::new(no_container)),
            IN_TARGET,
            true,
            true,
        ),
        (
            "no session",
            good(),
            Does::Takes(Vec::new(), vec![1]),
            IN_TARGET,
            true,
            true,
        ),
        (
            "another session",
            good(),
            Does::Takes(vec![7], Vec::new()),
            IN_TARGET,
            true,
            true,
        ),
    ];
    for (ue, (what, nrf, amf, cause, is_asked, is_told)) in (28_391_100u64..).zip(cases) {
        rig.set_nrf(nrf);
        rig.set(amf);
        rig.ue(ue, &[1]);
        let sent = rig.asks(&required(ue, &[1])).await;
        assert_eq!(failure(&sent, what), cause, "{what}");
        assert_eq!(rig.created(ue).len(), usize::from(is_asked), "{what}: once");
        assert_eq!(rig.released(ue), usize::from(is_told), "{what}");
        rig.is_here(ue, what);
        // TS 33.501 §6.9.2.3.3: a pair that was given is not used again.
        let held = ue_of(&rig.server, ue);
        let used = what != "no AMF" && what != "the NRF is broken";
        let wanted = if used { (3, 10) } else { (2, 9) };
        assert_eq!((held.nhcc, held.dl_count), wanted, "{what}");
        rig.end(ue);
    }
    let elsewhere = rig.got("PUT", "/ue-contexts/other");
    assert!(elsewhere.is_empty(), "the keys follow no redirect");

    // The next attempt has another token.
    let ue = 28_391_150;
    rig.set_nrf(good());
    rig.set(refusal(403, &json!({})));
    rig.ue(ue, &[1]);
    rig.asks(&required(ue, &[1])).await;
    rig.set(ready());
    let sent = rig.asks(&required(ue, &[1])).await;
    assert!(is_command(&sent));
    let created: Vec<Value> = rig.created(ue).iter().map(body_of).collect();
    assert_ne!(created[0]["n2NotifyUri"], created[1]["n2NotifyUri"]);
    assert_eq!(created[1]["ueContext"]["seafData"]["ncc"], 4);
    assert_eq!(
        rig.notify(ue, Some(TARGET_AMF), &completed(ue)).await.0,
        404
    );
    rig.end(ue);
}

/// What the target gNB has for the source gNB in its refusal gets there as it came, and nothing
/// when the other AMF names a part that is not there or has no octets (#2692).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_container_of_a_refusal_reaches_the_source_gnb_2692() {
    let mut rig = rig().await;
    let port = rig.port;
    let refused = |part: Option<&[u8]>, is_named: bool| {
        let mut body = json!({ "ngapCause": { "group": 0, "value": NOT_ALLOWED } });
        if is_named {
            let mut content = part_of("container");
            content["ngapIeType"] = json!("TAR_TO_SRC_FAIL_CONTAINER");
            body["targetToSourceFailureData"] = content;
        }
        let answer = SbiResponse::with_status(403).with_json_body(&body);
        let mut answer = answer.expect("json");
        if let Some(octets) = part {
            let kind = nextgcore_sbi::constants::content_type::APPLICATION_NGAP;
            let octets = octets.to_vec().into();
            answer = answer.with_part(SbiPart::with_content("container", kind, octets));
        }
        Does::Answers(Box::new(answer))
    };
    let octets = [0xC1u8, 0, 0xFE];
    let cases = [
        ("a container", refused(Some(&octets), true), Some(&octets)),
        ("not named", refused(Some(&octets), false), None),
        ("no part", refused(None, true), None),
        ("no octets", refused(Some(&[]), true), None),
        ("none", refused(None, false), None),
    ];
    for (ue, (what, amf_does, wanted)) in (28_391_170u64..).zip(cases) {
        rig.set_nrf(Ok(vec![amf(TARGET_AMF, port)]));
        rig.set(amf_does);
        rig.ue(ue, &[1]);
        let sent = rig.asks(&required(ue, &[1])).await;
        assert_eq!(failure(&sent, what), NOT_ALLOWED, "{what}");
        let got = failure_container(&sent[0]);
        assert_eq!(got.as_deref(), wanted.map(|w| &w[..]), "{what}");
        rig.is_here(ue, what);
        rig.end(ue);
    }
}

/// The same between two gNBs of this AMF (TS 38.413 §8.4.1.3, #2692).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_container_of_a_target_gnb_reaches_the_source_gnb_2692() {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let mut server = capturing_ngap_server().await;
    let (source, target, ran) = (28_391_190u64, 28_391_191u64, 42u32);
    let gnb = 0x7_2692u32;
    seed_gnb_session_with_id(&server, source, 0x7_2691).await;
    seed_gnb_session_with_id(&server, target, gnb).await;
    let (_smf, port, _seen) = handover_smf().await;
    for (ue, container) in (28_391_192u64..).zip([Some(vec![0xC1u8, 0, 0xFE]), None]) {
        let mut state = UeNasContext::new(ue, ran, source, false);
        state.registered = true;
        state.amf_ue.allowed_nssai = vec![SNssai { sst: 1, sd: None }];
        server.ue_auth_state.insert(ue, state);
        let sm_ref = format!("ref-{ue}");
        server.sm_context_refs.insert((ue, 1), sm_ref);
        let smf = ("127.0.0.1".to_string(), port).into();
        server.sm_context_smfs.insert((ue, 1), smf);
        let required = handover_required_pdu(ue, ran, gnb, &[1]);
        let handled = server.handle_handover_required(source, &required).await;
        handled.expect("handled");
        drive_sbi(&mut server).await;
        let sent = take_sent_ngap(&mut server);
        assert_eq!((sent.len(), sent[0].0), (1, target), "the HANDOVER REQUEST");

        let refused = crate::gnb_pdus::handover_failure(&crate::ngap_types::HandoverFailure {
            amf_ue_ngap_id: ue,
            cause: crate::ngap_types::Cause::RadioNetwork(CauseRadioNetwork::CellNotAvailable),
            failure_container: container.clone(),
            criticality_diagnostics: None,
        });
        let handled = server.handle_handover_failure(target, &refused).await;
        handled.expect("handled");
        let sent = take_sent_ngap(&mut server);
        assert_eq!((sent.len(), sent[0].0), (1, source));
        let cause = failure(std::slice::from_ref(&sent[0].1), "the same AMF");
        assert_eq!(cause, CauseRadioNetwork::CellNotAvailable as u8);
        assert_eq!(failure_container(&sent[0].1), container);
        drive_sbi(&mut server).await;
        server.forget_ue(ue);
    }
}

/// The source waits longer than the other AMF takes.
#[test]
fn the_answer_has_time_2839() {
    assert!(ANSWER_WAIT > Duration::from_secs(6));
}

/// A UE that cannot go: the NRF and the other AMF are not asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_that_cannot_go_2839() {
    let mut rig = rig().await;
    type Change = fn(&mut UeNasContext);
    let cases: [(&str, Change, u8); 6] = [
        ("no SUPI", |s| s.amf_ue.supi = None, NOT_ALLOWED),
        (
            "no NAS security context",
            |s| s.amf_ue.security_context_available = false,
            NOT_ALLOWED,
        ),
        ("not registered", |s| s.registered = false, NOT_ALLOWED),
        (
            "a K_AMF without a key for the next gNB",
            |s| s.amf_ue.as_kamf = Some([7; 32]),
            OTHER_PROCEDURE,
        ),
        (
            "a NAS procedure",
            |s| s.procedure.step = Some(1),
            OTHER_PROCEDURE,
        ),
        (
            "another AMF has the context",
            |s| s.amf_ue.moving_away = Some(Default::default()),
            OTHER_PROCEDURE,
        ),
    ];
    for (ue, (what, change, cause)) in (28_391_200u64..).zip(cases) {
        rig.ue(ue, &[1]);
        rig.server.ue_auth_state.with_mut(ue, change);
        let sent = rig.asks(&required(ue, &[1])).await;
        assert_eq!(failure(&sent, what), cause, "{what}");
        let held = ue_of(&rig.server, ue);
        assert_eq!((held.nhcc, held.dl_count), (2, 9), "{what}");
        rig.end(ue);
    }
    assert!(rig.peers.lock().expect("peers").got.is_empty());

    let ue = 28_391_220;
    rig.ue(ue, &[1]);
    let plmn = PlmnId::new("001", "01");
    let wrong_ran_id = handover_required_pdu_full(ue, RAN_UE + 1, &plmn, TARGET_GNB, 22, &[1]);
    let sent = rig.asks(&wrong_ran_id).await;
    let inconsistent = CauseRadioNetwork::InconsistentRemoteUeNgapId as u8;
    assert_eq!(failure(&sent, "the ID of another UE"), inconsistent);
    let sent = rig.asks(&required(28_391_221, &[1])).await;
    assert_eq!(failure(&sent, "no such UE"), inconsistent);
    set_switch(false);
    let sent = rig.asks(&required(ue, &[1])).await;
    set_switch(true);
    assert_eq!(failure(&sent, "off"), UNKNOWN_TARGET);
    // The answer to it can be a NAS message for the UE.
    let done = open_at_smf(&mut rig.server, ue);
    rig.sends(&required(ue, &[1])).await;
    assert_eq!(failure(&rig.at_gnb(), "an SMF"), OTHER_PROCEDURE);
    done.notify_one();
    rig.turn().await;
    assert!(rig.peers.lock().expect("peers").got.is_empty());

    let sent = rig.asks(&required(ue, &[5])).await;
    assert_eq!(failure(&sent, "no such session"), IN_TARGET);
    assert!(rig.created(ue).is_empty());
    rig.is_here(ue, "no such session");
    rig.end(ue);
}

fn set_switch(on: bool) {
    let ctx = crate::context::amf_self();
    let mut ctx = ctx.write().unwrap_or_else(|e| e.into_inner());
    ctx.inter_amf_handover = on;
}

/// An exchange with an SMF for the UE, until it is told to end.
fn open_at_smf(server: &mut NgapServer, ue: u64) -> Arc<tokio::sync::Notify> {
    let done = Arc::new(tokio::sync::Notify::new());
    let end = Arc::clone(&done);
    server.sbi_offload.spawn_keyed((ue, 1), move || async move {
        end.notified().await;
        None
    });
    done
}

/// A gNB that does not serve the UE ends nothing, whatever target it names.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wrong_gnb_ends_no_handover_2839() {
    let mut rig = rig().await;
    let ue = 28_391_230;
    rig.commanded(ue).await;
    let plmn = PlmnId::new("001", "01");
    let wrong = handover_required_pdu_full(ue, RAN_UE + 1, &plmn, TARGET_GNB, 22, &[1]);
    set_switch(false);
    let sent = rig.asks(&wrong).await;
    set_switch(true);
    let inconsistent = CauseRadioNetwork::InconsistentRemoteUeNgapId as u8;
    assert_eq!(failure(&sent, "another gNB"), inconsistent);
    assert!(rig.server.handover_runs(ue));
    assert_eq!(rig.released(ue), 0);
    rig.end(ue);
}

/// An SMF is asked something while the other AMF prepares the handover.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_command_while_an_smf_is_asked_2839() {
    let mut rig = rig().await;
    let ue = 28_391_231;
    rig.hold_answers();
    rig.ue(ue, &[1]);
    rig.sends(&required(ue, &[1])).await;
    rig.until_asked(ue).await;
    let done = open_at_smf(&mut rig.server, ue);
    rig.let_answer();
    let mut sent = Vec::new();
    for _ in 0..500 {
        rig.server.process_sbi_outcomes().await;
        sent = rig.at_gnb();
        if !sent.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(failure(&sent, "an SMF"), OTHER_PROCEDURE);
    done.notify_one();
    rig.turn().await;
    assert_eq!(rig.released(ue), 1);
    rig.is_here(ue, "an SMF");
    rig.end(ue);
}

/// What makes this AMF send a NAS message.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Wants {
    /// The UDM ends the registration.
    Deregistration,
    /// The UDM changes the service area.
    ServiceArea,
    /// The UDM steers the UE.
    Steering,
    /// The UE has sent a message for a PDU session that it does not have.
    Uplink,
    /// An SMF's message that was taken before.
    Session,
    /// An LMF's message that was taken before.
    Positioning,
    /// The UE Radio Capability ID is withdrawn.
    Capability,
}

impl Rig {
    async fn wants(&mut self, ue: u64, what: Wants) {
        let supi = supi(ue);
        let am_data = |change: Value| {
            json!({ "notifyItems": [{
                "resourceId": format!("/nudm-sdm/v2/{supi}/am-data"), "changes": [change] }]})
        };
        let sdm = format!("/namf-callback/v1/{supi}/sdmsubscription-notify/sdm-2839");
        let ctx = crate::context::amf_self();
        match what {
            Wants::Deregistration => {
                let body = json!({ "deregReason": "SUBSCRIPTION_WITHDRAWN",
                                   "accessType": "3GPP_ACCESS" });
                let at = format!("/namf-callback/v1/{supi}/dereg-notify/dereg-2839");
                assert_eq!(post(&at, None, &body).await.0, 204);
            }
            Wants::ServiceArea => {
                let body = am_data(json!({ "op": "ADD", "path": "/serviceAreaRestriction",
                    "newValue": { "restrictionType": "ALLOWED_AREAS",
                                  "areas": [{ "tacs": ["000001"] }] } }));
                assert_eq!(post(&sdm, None, &body).await, (204, String::new()));
            }
            Wants::Steering => {
                let body = am_data(json!({ "op": "ADD", "path": "/upuInfo", "newValue": {
                    "upuDataList": [{ "defaultConfNssai": [{ "sst": 1 }] }],
                    "upuRegInd": false, "upuAckInd": false,
                    "upuMacIausf": "00112233445566778899AABBCCDDEEFF", "counterUpu": "0001",
                    "provisioningTime": "2026-12-26T12:00:00Z" } }));
                assert_eq!(post(&sdm, None, &body).await, (204, String::new()));
            }
            Wants::Uplink => {
                // A PDU SESSION RELEASE REQUEST for PDU session 9.
                let sm = [0x2E, 9, 1, 0xD1];
                let mut nas = vec![0x7E, 0, 0x67, 1, 0, 4];
                nas.extend_from_slice(&sm);
                nas.extend_from_slice(&[0x12, 9]);
                let pdu = uplink_nas_transport(ue, RAN_UE, &ue_protect(&nas, 7));
                let handled = self.server.handle_uplink_nas_transport(ASSOC, &pdu).await;
                handled.expect("handled");
            }
            Wants::Session => {
                let item = crate::context::PendingConnectedDownlink {
                    amf_ue_ngap_id: ue,
                    pdu_session_id: 1,
                    n1: Some(vec![0x2E, 1, 0, 0xD6, 26]),
                    n2: crate::context::ConnectedN2::None,
                    failure_notify_uri: None,
                    n1_only: true,
                };
                let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
                ctx.connected_downlink_add(item);
            }
            Wants::Positioning => {
                let kind = crate::context::PositioningDlKind::LppToUe {
                    lpp_pdu: vec![1, 2, 3],
                    lcs_correlation_id: Some("01".to_string()),
                };
                let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
                ctx.positioning_dl_add(crate::context::PendingPositioningDl {
                    amf_ue_ngap_id: ue,
                    kind,
                });
            }
            Wants::Capability => {
                self.server.ue_auth_state.with_mut(ue, |s| {
                    let ue = &mut s.amf_ue;
                    ue.racs_supported = true;
                    ue.ue_radio_capability_id = Some(vec![0x21, 0x43]);
                    ue.ue_radio_capability_id_known_to_ue = false;
                });
                self.server.request_racs_deletion([ue]).await;
            }
        }
    }

    /// The part of [`NgapServer::poll`] that sends NAS messages by itself. The types of those.
    async fn polls(&mut self) -> Vec<u8> {
        self.server.process_ue_associated_handoffs().await;
        self.server.process_departures().await;
        self.server.process_ue_associated_handoffs().await;
        let sent = self.at_gnb();
        let nas = sent.iter().filter_map(|pdu| match decode_sent(pdu) {
            Sent::DownlinkNas { nas_pdu, .. } => dl_nas_message_type(&nas_pdu),
            _ => None,
        });
        nas.collect()
    }
}

/// After the HANDOVER COMMAND the UE gets no NAS message from here: the other AMF goes on with
/// the downlink NAS COUNT (TS 33.501 §6.4.3.1). What was due is sent when the UE stays, and not
/// when it has arrived there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_that_is_sent_away_gets_no_nas_message_2839() {
    let mut rig = rig().await;
    let _positioning = crate::test_support::POSITIONING_DL_LOCK.lock().await;
    let _ambr = crate::test_support::UE_AMBR_MODIFICATION_LOCK.lock().await;
    use Wants::*;
    let dl_nas = message_type::DL_NAS_TRANSPORT;
    let update = message_type::CONFIGURATION_UPDATE_COMMAND;
    let cases = [
        (Deregistration, message_type::DEREGISTRATION_REQUEST_TO_UE),
        (ServiceArea, update),
        (Steering, dl_nas),
        (Uplink, dl_nas),
        (Session, dl_nas),
        (Positioning, dl_nas),
        (Capability, update),
    ];
    let mut ue = 28_391_600;
    for (wants, message) in cases {
        for stays in [true, false] {
            ue += 1;
            let what = format!("{wants:?}, stays: {stays}");
            rig.commanded(ue).await;
            rig.server.ue_auth_state.with_mut(ue, |s| {
                s.initial_context_setup_request_sent = true;
                s.initial_context_setup_response_received = true;
                s.secure_exchange = true;
                s.amf_ue.uecm_dereg_token = Some("dereg-2839".to_string());
                s.amf_ue.sdm_notify_token = Some("sdm-2839".to_string());
                s.amf_ue.am_data = Some(json!({}));
            });
            let counts = |rig: &Rig| {
                let ue = ue_of(&rig.server, ue);
                (ue.dl_count, ue.ul_count)
            };
            let before = counts(&rig);
            rig.wants(ue, wants).await;
            for _ in 0..3 {
                assert_eq!(rig.polls().await, [0u8; 0], "{what}: can be there");
            }
            assert_eq!(counts(&rig), before, "{what}");
            let plain = [0x7E, 0, message_type::GMM_STATUS, 0x6F];
            assert_eq!(rig.server.protect_nas(ue, &plain), None, "{what}");
            assert_eq!(counts(&rig), before, "{what}");

            if stays {
                rig.cancels(ue).await;
                let mut sent = rig.polls().await;
                drive_sbi(&mut rig.server).await;
                sent.extend(rig.polls().await);
                assert_eq!(sent, [message], "{what}: once");
                assert_eq!(counts(&rig).0, before.0 + 1, "{what}");
            } else {
                let told = rig.notify(ue, Some(TARGET_AMF), &completed(ue)).await;
                assert_eq!(told.0, 204, "{what}");
                assert_eq!(rig.polls().await, [0u8; 0], "{what}: is there");
                drive_sbi(&mut rig.server).await;
                assert_eq!(rig.polls().await, [0u8; 0], "{what}: is there");
                assert!(!rig.server.ue_auth_state.contains(ue), "{what}");
                assert!(rig.server.given_back.is_empty(), "{what}");
            }
            assert!(rig.server.held_positioning.is_empty(), "{what}");
            rig.end(ue);
        }
    }
}

/// The UE sends more than is kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_some_uplinks_wait_2839() {
    let mut rig = rig().await;
    let ue = 28_391_640;
    rig.commanded(ue).await;
    // One with the IDs of another connection is not of this handover.
    let other = uplink_nas_transport(ue, RAN_UE + 1, &[0x7E, 0, 0x64, 0x6F]);
    let _ = rig.server.handle_uplink_nas_transport(ASSOC, &other).await;
    assert_eq!(rig.server.departures[&ue].held(), 0);
    for _ in 0..40 {
        rig.wants(ue, Wants::Uplink).await;
    }
    assert_eq!(rig.server.departures[&ue].held(), 16);
    for _ in 0..3 {
        rig.wants(ue, Wants::Capability).await;
        assert_eq!(rig.server.departures[&ue].held(), 17, "one update for all");
    }
    rig.end(ue);
}

/// Before the HANDOVER COMMAND a message goes at once, and ends the handover.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_waits_for_the_other_amf_2839() {
    let mut rig = rig().await;
    let ue = 28_391_641;
    rig.hold_answers();
    rig.ue(ue, &[1]);
    rig.sends(&required(ue, &[1])).await;
    rig.until_asked(ue).await;
    rig.wants(ue, Wants::Uplink).await;
    assert_eq!(rig.at_gnb().len(), 1, "the answer to the UE");
    rig.let_answer();
    rig.turn().await;
    assert_eq!(failure(&rig.at_gnb(), "used"), OTHER_PROCEDURE);
    assert_eq!(rig.released(ue), 1);
    rig.is_here(ue, "used");
    rig.end(ue);
}

/// The UE comes back on a new connection while it is awaited there: it is answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_that_comes_back_is_answered_2839() {
    let mut rig = rig().await;
    let ue = 28_391_650;
    let tmsi = 0x2839_1650;
    rig.commanded(ue).await;
    rig.wants(ue, Wants::Uplink).await;
    rig.idle_with(ue, tmsi);
    let request = ue_protect(&service_request_for(tmsi, &[]), 7);
    let pdu = initial_ue_message(RAN_UE + 7, request);
    let handled = rig.server.handle_initial_ue_message(ASSOC, &pdu).await;
    handled.expect("handled");
    let back = rig.server.ue_id_now(ue);
    assert_ne!(back, ue);
    let held = ue_of(&rig.server, back);
    assert!(held.handover_away.is_none() && held.moving_away.is_none());
    assert_eq!(held.dl_count, 11, "the answer has the next COUNT");
    assert_eq!(rig.at_gnb().len(), 1, "the answer");
    rig.turn().await;
    assert_eq!(rig.released(ue), 1);
    assert!(rig.at_gnb().is_empty(), "nothing to the old message");
    assert_eq!(ue_of(&rig.server, back).dl_count, 11);
    rig.end(back);
}

/// One whose REGISTRATION REQUEST fails the integrity check is authenticated on a connection of
/// its own. That is no part of the handover, which goes on until the UE has authenticated.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_to_authenticate_is_not_away_2839() {
    let mut rig = rig().await;
    let ue = 28_391_651;
    let tmsi = 0x2839_1651;
    rig.commanded(ue).await;
    rig.idle_with(ue, tmsi);
    let request = ue_protect(&local_guti_registration_request(3, tmsi), 7);
    let pdu = initial_ue_message(RAN_UE + 7, request);
    let crate::ngap_asn1::NasTransportDecode::Proceed { message, .. } =
        crate::ngap_asn1::decode_initial_ue_message_asn1(&pdu)
    else {
        panic!("an INITIAL UE MESSAGE");
    };
    let state = rig.server.ue_auth_state.get(ue).expect("the UE");
    let new = ue + 50;
    rig.server
        .hold_provisional_idle_context(ue, state, ASSOC, new, &message);
    let copy = ue_of(&rig.server, new);
    assert!(copy.handover_away.is_none() && copy.moving_away.is_none());
    assert!(ue_of(&rig.server, ue).handover_away.is_some());
    assert!(rig.server.handover_runs(ue));
    rig.end(new);
    rig.end(ue);
}

impl Rig {
    /// The UE is idle, with a 5G-GUTI of this AMF.
    fn idle_with(&mut self, ue: u64, tmsi: u32) {
        self.server.ue_auth_state.with_mut(ue, |s| {
            s.cm_idle = true;
            let guami = super::local_guami();
            let guti = &mut s.amf_ue.current_guti;
            guti.plmn_id = guami.plmn_id;
            guti.amf_region_id = guami.amf_id.region;
            guti.amf_set_id = guami.amf_id.set;
            guti.amf_pointer = guami.amf_id.pointer;
            guti.tmsi = tmsi;
        });
    }
}

/// What happens to the UE while the other AMF prepares the handover.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_ue_changes_during_the_preparation_2839() {
    let mut rig = rig().await;
    type Change = fn(&mut UeNasContext);
    let cases: [(&str, Change); 5] = [
        ("a NAS message was sent", |s| s.amf_ue.dl_count += 1),
        ("the next hop was used", |s| {
            s.amf_ue.advance_next_hop();
        }),
        ("a new K_AMF", |s| s.amf_ue.as_kamf = Some([7; 32])),
        ("a NAS procedure", |s| s.procedure.step = Some(1)),
        ("another AMF has the context", |s| {
            s.amf_ue.moving_away = Some(Default::default())
        }),
    ];
    for (ue, (what, change)) in (28_391_300u64..).zip(cases) {
        rig.hold_answers();
        rig.ue(ue, &[1]);
        rig.sends(&required(ue, &[1])).await;
        rig.until_asked(ue).await;
        rig.server.ue_auth_state.with_mut(ue, change);
        rig.let_answer();
        rig.turn().await;
        let sent = rig.at_gnb();
        assert_eq!(failure(&sent, what), OTHER_PROCEDURE, "{what}");
        assert_eq!(rig.released(ue), 1, "{what}");
        assert!(ue_of(&rig.server, ue).handover_away.is_none(), "{what}");
        rig.end(ue);
    }
}

/// How a handover is given up.
#[derive(Debug, Clone, Copy, PartialEq)]
enum End {
    Cancel,
    /// The UE's connection ends.
    Idle,
    /// The UE is on another connection.
    Elsewhere,
    /// The same, with another AMF UE NGAP ID.
    Back,
    /// The UE's record ends.
    Gone,
    /// The gNB asks for a target that is not allowed.
    Another,
    /// The UE does not arrive.
    Late,
}

/// The other AMF is told once that it has to release the UE, and not before it has read the
/// CreateUEContext.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_handover_is_given_up_2839() {
    let mut rig = rig().await;
    use End::*;
    let mut ue = 28_391_400;
    for (is_answered, ends) in [
        (false, &[Cancel, Idle, Elsewhere, Back, Gone, Another][..]),
        (
            true,
            &[Cancel, Idle, Elsewhere, Back, Gone, Another, Late][..],
        ),
    ] {
        for end in ends {
            ue += 1;
            let what = format!("{end:?}, answered: {is_answered}");
            rig.hold_answers();
            rig.ue(ue, &[1]);
            rig.sends(&required(ue, &[1])).await;
            rig.until_asked(ue).await;
            assert!(rig.server.handover_runs(ue), "{what}");
            if is_answered {
                rig.let_answer();
                rig.turn().await;
                assert!(is_command(&rig.at_gnb()), "{what}");
                assert!(ue_of(&rig.server, ue).moving_away.is_some());
            }
            let change = |s: &mut UeNasContext| match end {
                Idle => s.cm_idle = true,
                Elsewhere => s.ran_ue_ngap_id += 1,
                _ => {}
            };
            rig.server.ue_auth_state.with_mut(ue, change);
            match end {
                Cancel => rig.cancels(ue).await,
                Gone => rig.server.forget_ue(ue),
                Back => {
                    let mut back = rig.server.ue_auth_state.get(ue).expect("the UE");
                    back.amf_ue.id = ue + 50;
                    back.ran_ue_ngap_id += 1;
                    rig.server.ue_auth_state.remove(ue);
                    rig.server.ue_auth_state.insert(ue + 50, back);
                    rig.server.rekey_ue_sessions(ue, ue + 50);
                    // Its request is answered next.
                    let back = ue_of(&rig.server, ue + 50);
                    assert!(back.handover_away.is_none(), "{what}");
                    rig.server.forget_ue(ue);
                }
                Another => {
                    let plmn = PlmnId::new("001", "01");
                    let unknown = handover_required_pdu_full(ue, RAN_UE, &plmn, 1, 22, &[5]);
                    rig.sends(&unknown).await;
                }
                Late => {
                    let departure = rig.server.departures.get_mut(&ue).expect("runs");
                    departure.expire();
                }
                _ => {}
            }
            rig.server.process_departures().await;
            if !is_answered {
                tokio::time::sleep(Duration::from_millis(50)).await;
                assert_eq!(rig.released(ue), 0, "{what}: not answered yet");
                rig.let_answer();
            }
            rig.turn().await;
            assert_eq!(rig.released(ue), 1, "{what}");
            let sent = rig.at_gnb();
            assert!(!is_command(&sent), "{what}");
            assert_eq!(
                sent.len(),
                usize::from([Cancel, Another].contains(end)),
                "{what}"
            );
            if *end == Back {
                rig.is_here(ue + 50, &what);
                rig.end(ue + 50);
            } else if *end != Gone {
                rig.is_here(ue, &what);
                let late = rig.notify(ue, Some(TARGET_AMF), &completed(ue)).await;
                assert_eq!(late.0, 404, "{what}");
            }
            rig.end(ue);
        }
    }
}

/// The N2InfoNotify can come after the UDM's notification: the UE is kept for it, and not given
/// back to this AMF by a late HANDOVER CANCEL.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_udm_is_faster_2839() {
    let mut rig = rig().await;
    let dereg = json!({ "deregReason": "UE_INITIAL_REGISTRATION", "accessType": "3GPP_ACCESS" });
    for (ue, first) in [
        (28_391_501, "the UDM"),
        (28_391_502, "the other AMF"),
        (28_391_503, ""),
    ] {
        rig.commanded(ue).await;
        let token = "d".repeat(32);
        rig.server.ue_auth_state.with_mut(ue, |s| {
            s.amf_ue.uecm_dereg_token = Some(token.clone());
        });
        let at = format!("/namf-callback/v1/{}/dereg-notify/{token}", supi(ue));
        let done = completed(ue);
        if first == "the other AMF" {
            assert_eq!(rig.notify(ue, Some(TARGET_AMF), &done).await.0, 204);
        }
        assert_eq!(post(&at, None, &dereg).await.0, 204, "{first}");
        rig.cancels(ue).await;
        assert!(rig.server.ue_auth_state.contains(ue), "{first}");
        if first == "the UDM" {
            assert_eq!(rig.notify(ue, Some(TARGET_AMF), &done).await.0, 204);
        }
        if first.is_empty() {
            // The other AMF never says it. Here the UE is kept for 400 ms.
            tokio::time::sleep(Duration::from_millis(600)).await;
            rig.cancels(ue).await;
            rig.turn().await;
            assert!(ue_of(&rig.server, ue).handover_away.is_some());
        }
        let ctx = crate::context::amf_self();
        let queued = ctx
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .network_dereg_drain();
        let of_ue = queued.into_iter().filter(|p| p.amf_ue_ngap_id == ue);
        let moved: Vec<_> = of_ue.map(|p| p.moved.expect("moved")).collect();
        let wanted = crate::context::MovedAway {
            taken_over: vec![1],
            by_handover: true,
            ..Default::default()
        };
        assert_eq!(moved, std::slice::from_ref(&wanted), "{first}");
        rig.server.drop_moved_ue(ue, wanted).await;
        rig.turn().await;
        assert!(!rig.server.ue_auth_state.contains(ue), "{first}");
        assert_eq!(rig.released(ue), 0, "{first}");
        rig.at_gnb();
        rig.end(ue);
    }
}

/// The record of a UE that has arrived elsewhere ends here: the other AMF keeps the UE.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_that_has_arrived_is_not_released_there_2839() {
    let mut rig = rig().await;
    for (ue, by_the_udm) in [(28_391_521, false), (28_391_522, true)] {
        rig.commanded(ue).await;
        if by_the_udm {
            rig.server.ue_auth_state.with_mut(ue, |s| {
                let moving = s.amf_ue.moving_away.as_mut().expect("it moves");
                moving.other_amf_registered = Some(Instant::now());
            });
        } else {
            let done = completed(ue);
            assert_eq!(rig.notify(ue, Some(TARGET_AMF), &done).await.0, 204);
        }
        rig.server.forget_ue(ue);
        rig.turn().await;
        assert_eq!(rig.released(ue), 0, "by the UDM: {by_the_udm}");
        rig.end(ue);
    }
}

/// The source gNB keeps the UE for a time after a handover, and not after another move.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_a_handover_holds_the_source_gnb_2839() {
    let mut rig = rig().await;
    rig.server.handover_source_hold = Duration::from_secs(60);
    for (ue, by_handover) in [(28_391_531, true), (28_391_532, false)] {
        rig.commanded(ue).await;
        let moved = crate::context::MovedAway {
            taken_over: vec![1],
            by_handover,
            ..Default::default()
        };
        rig.server.drop_moved_ue(ue, moved).await;
        let held = &rig.server.pending_source_releases;
        assert_eq!(held.iter().any(|r| r.amf_ue_ngap_id == ue), by_handover);
        rig.end(ue);
    }
}

/// Without an access token only the other AMF itself is let in, by its certificate.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn who_gets_in_without_a_token_2839() {
    use nextgcore_sbi::callback_auth::{admits_without_bearer_from, VerifiedPeer};
    let mut rig = rig().await;
    let ue = 28_391_550;
    rig.commanded(ue).await;
    let away = ue_of(&rig.server, ue).handover_away.clone().expect("runs");
    let exemptions = crate::namf_server::oauth2_callback_exemptions();
    let wrong = "0".repeat(32);
    let upper = TARGET_AMF.to_uppercase();
    for (id, kind, token, is_in) in [
        (TARGET_AMF, "AMF", &away.token, true),
        (upper.as_str(), "AMF", &away.token, true),
        (OTHER_AMF, "AMF", &away.token, false),
        (TARGET_AMF, "SCP", &away.token, false),
        (TARGET_AMF, "AMF", &wrong, false),
    ] {
        let peer = VerifiedPeer {
            nf_instance_id: id.to_string(),
            nf_types: vec![kind.to_string()],
        };
        let path = format!("/namf-callback/v1/{ue}/n2-info-notify/{token}");
        let admitted = admits_without_bearer_from(&exemptions, "POST", &path, Some(&peer)).await;
        assert_eq!(admitted, is_in, "{id} {kind}");
        assert!(!admits_without_bearer_from(&exemptions, "POST", &path, None).await);
    }
    rig.end(ue);
}

/// The RAN status goes to the other AMF as it is, when the UE is on its way.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_ran_status_goes_to_the_other_amf_2839() {
    let mut rig = rig().await;
    let container = super::peer_handover_tests::ran_status();
    let status = |ue: u64| {
        crate::gnb_pdus::uplink_ran_status_transfer(&crate::ngap_types::RanStatusTransfer {
            amf_ue_ngap_id: ue,
            ran_ue_ngap_id: RAN_UE,
            container: container.clone(),
        })
    };
    let ue = 28_391_600;
    rig.ue(ue, &[1]);
    let path = format!("/ue-contexts/{}/n1-n2-messages", supi(ue));
    for (assoc, is_away, count) in [(ASSOC, false, 0), (ASSOC + 1, true, 0), (ASSOC, true, 1)] {
        if is_away && !rig.server.departures.contains_key(&ue) {
            assert!(is_command(&rig.asks(&required(ue, &[1])).await));
        }
        let status = status(ue);
        let handled = rig.server.handle_uplink_ran_status_transfer(assoc, &status);
        assert_eq!(handled.await.expect("handled"), None);
        rig.turn().await;
        assert_eq!(rig.got("POST", &path).len(), count);
    }
    let request = rig.got("POST", &path).remove(0);
    let info = body_of(&request)["n2InfoContainer"].take();
    assert_eq!(info["n2InformationClass"], "RAN");
    let content = &info["ranInfo"]["n2InfoContent"];
    assert_eq!(content["ngapIeType"], "RAN_STATUS_TRANS_CONTAINER");
    assert_eq!(data_of(&request, content), container);
    assert!(rig.at_gnb().is_empty());
    rig.end(ue);
}

/// Which of the AMFs that the NRF names gets the keys.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_amf_of_the_target_cell_2839() {
    let rig = rig().await;
    let nrf = format!("http://127.0.0.1:{}", rig.port);
    let ours = [PlmnId::new("001", "01")];
    let tai = |mnc: &str| crate::context::Tai5gs {
        plmn_id: PlmnId::new("001", mnc),
        tac: 1,
    };
    let with = |id: &str, name: &str, value: Value| {
        let mut profile = amf(id, 81);
        profile[name] = value;
        profile
    };
    let plmns = |mnc: &str| json!([{ "mcc": "001", "mnc": mnc }]);
    let cases = [
        ("this one", vec![amf(&OWN_AMF.to_uppercase(), 80)], None),
        (
            "after this one",
            vec![amf(OWN_AMF, 80), amf(TARGET_AMF, 81)],
            Some(TARGET_AMF),
        ),
        (
            "not registered",
            vec![with(OTHER_AMF, "nfStatus", json!("SUSPENDED"))],
            None,
        ),
        (
            "no AMF",
            vec![with(OTHER_AMF, "nfType", json!("SMF"))],
            None,
        ),
        (
            "of another PLMN",
            vec![with(OTHER_AMF, "plmnList", plmns("02"))],
            None,
        ),
        (
            "of this PLMN",
            vec![with(OTHER_AMF, "plmnList", plmns("01"))],
            Some(OTHER_AMF),
        ),
        (
            "without namf-comm",
            vec![with(OTHER_AMF, "nfServices", json!([]))],
            None,
        ),
        (
            "one for any tracking area",
            vec![with(OTHER_AMF, "amfInfo", json!({})), amf(TARGET_AMF, 81)],
            Some(TARGET_AMF),
        ),
        (
            "by priority",
            vec![
                with(OTHER_AMF, "priority", json!(2)),
                with(TARGET_AMF, "priority", json!(1)),
            ],
            Some(TARGET_AMF),
        ),
    ];
    for (what, found, wanted) in cases {
        rig.set_nrf(Ok(found));
        let amf = amf_of_tai_at(&nrf, &tai("01"), &ours, Some(OWN_AMF)).await;
        let amf = amf.expect("answered").map(|amf| amf.nf_instance_id);
        assert_eq!(amf.as_deref(), wanted, "{what}");
    }
    let asked = rig.got("GET", "/nf-instances").len();
    let elsewhere = amf_of_tai_at(&nrf, &tai("02"), &ours, None).await;
    assert_eq!(elsewhere, Ok(None), "a cell of another PLMN");
    assert_eq!(rig.got("GET", "/nf-instances").len(), asked);
}

/// No key, no token and no subscriber in what is logged or printed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_secret_is_logged_2839() {
    let mut rig = rig().await;
    rig.server.departure_answer_wait = SHORT;
    nextgcore_core::test_log::init();
    let hex = |key: &[u8]| key.iter().map(|o| format!("{o:02x}")).collect::<String>();
    for (ue, amf) in (28_391_701u64..).zip([
        Does::Takes(vec![1], Vec::new()),
        refusal(403, &json!({})),
        refusal(500, &json!({})),
        Does::Nothing,
    ]) {
        let mut watches = vec![nextgcore_core::test_log::watch(supi(ue))];
        rig.set(amf);
        rig.hold_answers();
        rig.ue(ue, &[1]);
        rig.server.ue_auth_state.with_mut(ue, |s| {
            s.amf_ue.kamf[..8].copy_from_slice(&ue.to_be_bytes())
        });
        let kamf = ue_of(&rig.server, ue).kamf;
        let secrets = nextgcore_core::test_log::watch(hex(&kamf));
        rig.sends(&required(ue, &[1])).await;
        rig.until_asked(ue).await;
        let body = body_of(&rig.created(ue)[0]);
        let uri = body["n2NotifyUri"].as_str().expect("a URI");
        let token = uri.rsplit('/').next().expect("a token").to_string();
        let away = ue_of(&rig.server, ue).handover_away.clone().expect("runs");
        assert_eq!(away.token, token);
        assert!(!format!("{away:?}").contains(&token));
        let of_token = nextgcore_core::test_log::watch(token.clone());
        rig.let_answer();
        rig.turn().await;
        if rig.server.departures.contains_key(&ue) {
            rig.notify(ue, Some(OTHER_AMF), &completed(ue)).await;
            rig.notify(ue, Some(TARGET_AMF), &completed(ue)).await;
            rig.server.process_network_deregs().await;
            rig.turn().await;
        }
        assert_eq!(secrets.records(), Vec::<String>::new());
        assert_eq!(of_token.records(), Vec::<String>::new());
        let named = watches.remove(0).records();
        let is_shown = |line: &&String| ["INFO", "WARN", "ERROR"].iter().any(|l| line.contains(l));
        let shown: Vec<&String> = named.iter().filter(is_shown).collect();
        assert!(shown.is_empty(), "{shown:?}");
        take_sent_ngap(&mut rig.server);
        rig.end(ue);
    }
}

/// A certificate of `ca` for 127.0.0.1 that names an NF instance and its type.
fn certificate(
    ca: &rcgen::Issuer<'_, rcgen::KeyPair>,
    dir: &std::path::Path,
    name: &str,
    id: &str,
    nf_type: &str,
) {
    let mut params =
        rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()]).expect("parameters");
    let uri = format!("urn:uuid:{id}").try_into().expect("a URI");
    params.subject_alt_names.push(rcgen::SanType::URI(uri));
    // RFC 9310, id-pe-nftypes: a SEQUENCE of IA5String.
    let mut types = vec![0x30, nf_type.len() as u8 + 2, 0x16, nf_type.len() as u8];
    types.extend_from_slice(nf_type.as_bytes());
    let oid = [1, 3, 6, 1, 5, 5, 7, 1, 34];
    let types = rcgen::CustomExtension::from_oid_content(&oid, types);
    params.custom_extensions.push(types);
    let key = rcgen::KeyPair::generate().expect("a key");
    let cert = params.signed_by(&key, ca).expect("signed");
    std::fs::write(dir.join(format!("{name}.crt")), cert.pem()).expect("write");
    std::fs::write(dir.join(format!("{name}.key")), key.serialize_pem()).expect("write");
}

/// In the `production` profile the request goes over TLS to the instance that the NRF names, and
/// not through the SCP.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_keys_go_to_the_right_amf_only_2839() {
    let dir = std::env::temp_dir().join(format!("nextgcore-2839-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("a directory");
    let mut params = rcgen::CertificateParams::new(Vec::new()).expect("parameters");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let key = rcgen::KeyPair::generate().expect("a key");
    let cert = params.self_signed(&key).expect("a CA");
    std::fs::write(dir.join("ca.crt"), cert.pem()).expect("write");
    let other_ca = rcgen::KeyPair::generate().expect("a key");
    let other_ca = rcgen::Issuer::new(params.clone(), other_ca);
    let ca = rcgen::Issuer::new(params, key);
    certificate(&other_ca, &dir, "other-ca", TARGET_AMF, "AMF");
    certificate(&ca, &dir, "own", OWN_AMF, "AMF");
    certificate(&ca, &dir, "right", TARGET_AMF, "AMF");
    certificate(&ca, &dir, "wrong", OTHER_AMF, "AMF");
    certificate(&ca, &dir, "scp", TARGET_AMF, "SCP");
    let of_scp = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = Arc::clone(&of_scp);
    let handler = move |_: SbiRequest| {
        count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        async { SbiResponse::with_status(500) }
    };
    let (_scp, addr) = nextgcore_sbi::test_support::sbi_server_on_free_port(handler).await;
    let at = dir.clone();
    let run = tokio::task::spawn_blocking(move || {
        use nextgcore_sbi::security::TlsPaths;
        let test = "ngap_path::tests::departure_tests::in_production_2839";
        let file = |name: &str| at.join(name);
        std::process::Command::new(std::env::current_exe().expect("this program"))
            .args(["--exact", test, "--ignored", "--nocapture"])
            .env("NEXTGCORE_SBI_PROFILE", "production")
            .env(
                "NEXTGCORE_SBI_SCP",
                format!("http://127.0.0.1:{}", addr.port()),
            )
            .env("CERTIFICATES_2839", &at)
            .env(TlsPaths::CA_ENV, file("ca.crt"))
            .env(TlsPaths::CLIENT_CERT_ENV, file("own.crt"))
            .env(TlsPaths::CLIENT_KEY_ENV, file("own.key"))
            .output()
            .expect("it runs")
    });
    let run = run.await.expect("run");
    let _ = std::fs::remove_dir_all(&dir);
    let out = String::from_utf8_lossy(&run.stdout);
    let err = String::from_utf8_lossy(&run.stderr);
    assert!(run.status.success(), "{out}{err}");
    assert!(out.contains("1 passed"), "{out}");
    assert_eq!(of_scp.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "the_keys_go_to_the_right_amf_only_2839 runs it"]
async fn in_production_2839() {
    use crate::namf_server::handover_to_amf::{
        HandedKeys, HandoverAway, NotPrepared, Offer, TargetAmf,
    };
    let dir = std::path::PathBuf::from(std::env::var("CERTIFICATES_2839").expect("the directory"));
    let file = |name: &str| dir.join(name).to_string_lossy().into_owned();
    let mut server = capturing_ngap_server().await;
    let ue = 28_391_801;
    secured_registered_ue(&mut server, ue, RAN_UE);
    server.ue_auth_state.with_mut(ue, |s| {
        (s.amf_ue.id, s.amf_ue.supi) = (ue, Some(supi(ue)));
    });
    session(&mut server, ue, 1, 9);
    let required = match crate::ngap_asn1::decode_handover_required_asn1(&required(ue, &[1])) {
        crate::ngap_asn1::NasTransportDecode::Proceed { message, .. } => message,
        _ => panic!("no HANDOVER REQUIRED"),
    };
    for (name, is_right) in [
        ("right", true),
        ("wrong", false),
        ("scp", false),
        ("other-ca", false),
    ] {
        let got: Arc<std::sync::Mutex<Vec<SbiRequest>>> = Arc::default();
        let sink = Arc::clone(&got);
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let config = nextgcore_sbi::server::SbiServerConfig::new(addr)
            .with_tls(file(&format!("{name}.key")), file(&format!("{name}.crt")));
        let config = nextgcore_sbi::server::SbiServerConfig {
            verify_client: true,
            verify_client_cacert: Some(file("ca.crt")),
            ..config
        };
        let there = nextgcore_sbi::server::SbiServer::on_listener(config, listener);
        let handler = move |request: SbiRequest| {
            sink.lock().expect("sink").push(request);
            async { takes(&[1], &[]) }
        };
        there.start(handler).await.expect("it starts");

        let amf = TargetAmf {
            nf_instance_id: TARGET_AMF.to_string(),
            host: "127.0.0.1".to_string(),
            port: addr.port(),
        };
        let away = HandoverAway::to(&amf);
        let offer = Offer::new(
            &ue_of(&server, ue),
            &HandedKeys::InUse,
            &away,
            &required,
            json!({}),
        )
        .expect("an offer");
        let answer = amf.create(offer, Duration::from_secs(5)).await;
        amf.release(&supi(ue)).await;
        let got = got.lock().expect("got");
        if is_right {
            assert_eq!(answer.expect("prepared").sessions, [(1, vec![0x50, 1])]);
            assert_eq!(got.len(), 2);
            let by = got.iter().map(|r| r.peer_cert_nf_instance_id.as_deref());
            assert!(by.into_iter().all(|id| id == Some(OWN_AMF)));
            continue;
        }
        let Err(NotPrepared::NotSent(why)) = answer else {
            panic!("{name}: {answer:?}");
        };
        assert!(!why.contains(&supi(ue)[5..]), "{why}");
        assert!(got.is_empty(), "{name}");
    }

    let down = nextgcore_sbi::test_support::down_port();
    let amf = TargetAmf {
        nf_instance_id: TARGET_AMF.to_string(),
        host: "127.0.0.1".to_string(),
        port: down.port(),
    };
    let away = HandoverAway::to(&amf);
    let offer = Offer::new(
        &ue_of(&server, ue),
        &HandedKeys::InUse,
        &away,
        &required,
        json!({}),
    )
    .expect("an offer");
    let answer = amf.create(offer, Duration::from_secs(5)).await;
    assert!(matches!(answer, Err(NotPrepared::NotSent(_))), "{answer:?}");
    super::reallocation_tests::passes_on_in_production(&dir, TARGET_AMF).await;
}

/// #3578: with the horizontal derivation the other AMF gets K_AMF' and a K_gNB of it, and never
/// the K_AMF in use. The UE and this AMF go on with that one when the handover ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_derived_kamf_goes_to_the_other_amf_3578() {
    use nextgcore_crypt::kdf;
    let mut rig = rig().await;
    derive_kamf(true);
    type Change = fn(&mut UeNasContext);
    let cases: [(&str, Change); 2] = [
        ("a UE", |_| {}),
        // The derived key goes to the gNB in any case.
        ("a gNB without a key of the K_AMF", |s| {
            s.amf_ue.as_kamf = Some([7; 32])
        }),
    ];
    for (ue, (what, change)) in (28_391_600u64..).zip(cases) {
        rig.ue(ue, &[1]);
        rig.server.ue_auth_state.with_mut(ue, change);
        let before = ue_of(&rig.server, ue);
        // Each attempt has another COUNT, and so another K_AMF'.
        for (attempt, count) in [(0, 9), (1, 10)] {
            let sent = rig.asks(&required(ue, &[1])).await;
            assert!(is_command(&sent), "{what}: {sent:?}");
            let body = body_of(&rig.created(ue)[attempt]);
            let kamf = kdf::nextgcore_kdf_kamf_prime(&KAMF, 1, count);
            let kgnb = kdf::nextgcore_kdf_kgnb_and_kn3iwf(&kamf, u32::MAX, 1);
            assert_eq!(
                body["ueContext"]["seafData"],
                json!({
                    "ngKsi": { "tsc": "NATIVE", "ksi": 4 },
                    "keyAmf": { "keyType": "KAMF", "keyVal": hex(&kamf) },
                    "nh": hex(&kgnb),
                    "ncc": 0,
                    "keyAmfChangeInd": true,
                    "keyAmfHDerivationInd": true,
                }),
                "{what}"
            );
            assert!(!body.to_string().contains(&hex(&KAMF)), "{what}");
            assert_eq!(
                body["ueContext"]["mmContextList"][0]["nasDownlinkCount"],
                count
            );
            rig.cancels(ue).await;
            rig.turn().await;
            rig.at_gnb();
            rig.is_here(ue, what);
            let held = ue_of(&rig.server, ue);
            assert_eq!((held.kamf, held.as_kamf), (KAMF, before.as_kamf), "{what}");
            assert_eq!(
                (held.nhcc, held.nh, held.dl_count),
                (2, NH, count + 1),
                "{what}"
            );
        }
        rig.end(ue);
    }
}

/// #3578: the gNB of the UE has no key of the K_AMF in use. The other AMF gets a K_gNB of it,
/// and after a handover that failed the gNB here still gets its key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_kamf_goes_with_a_new_as_key_3578() {
    let mut rig = rig().await;
    let ue = 28_391_610;
    let old = Some([7; 32]);
    let refused = refusal(403, &json!({ "error": { "cause": "HANDOVER_FAILURE" } }));
    for (what, amf) in [
        ("refused", refused),
        ("prepared", Does::Takes(vec![1], vec![])),
    ] {
        rig.peers.lock().expect("peers").got.clear();
        rig.set(amf);
        rig.ue(ue, &[1]);
        rig.server.ue_auth_state.with_mut(ue, |s| {
            s.amf_ue.as_kamf = old;
            s.as_rekeying.due = Some(5);
        });
        let sent = rig.asks(&required(ue, &[1])).await;
        assert_eq!(is_command(&sent), what == "prepared", "{sent:?}");
        let body = body_of(&rig.created(ue)[0]);
        let kgnb = nextgcore_crypt::kdf::nextgcore_kdf_kgnb_and_kn3iwf(&KAMF, 5, 1);
        assert_eq!(
            body["ueContext"]["seafData"],
            json!({
                "ngKsi": { "tsc": "NATIVE", "ksi": 4 },
                "keyAmf": { "keyType": "KAMF", "keyVal": hex(&KAMF) },
                "nh": hex(&kgnb),
                "ncc": 0,
                "keyAmfChangeInd": true,
            }),
            "{what}"
        );
        if what == "refused" {
            rig.is_here(ue, what);
            let state = rig.server.ue_auth_state.get(ue).expect("the UE");
            assert_eq!(state.as_rekeying.due, Some(5));
            let held = &state.amf_ue;
            assert_eq!((held.kamf, held.as_kamf), (KAMF, old));
            assert_eq!((held.nhcc, held.nh, held.dl_count), (2, NH, 10));
        }
        rig.end(ue);
    }
}
