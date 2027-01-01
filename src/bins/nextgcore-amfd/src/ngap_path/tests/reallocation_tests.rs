//! #3274: a registration that goes on at another AMF (TS 23.502 §4.2.2.2.3). The UDM, the NSSF,
//! the NRF and the other AMF are one HTTP server. The other side takes the request that the first
//! one sent, octet for octet.

use super::context_transfer_tests::session as held_session;
use super::handler_tests::{
    decode_ics, decode_sent, registration_accept_of, secured_registered_ue, uplink_nas_transport,
    Sent, SentIcs,
};
use super::integrity_failure_tests::PcfEnv;
use super::slice_selection_tests::{NssfEnv, Serves};
use super::unconfirmed_identity_tests::as_itself;
use super::*;
use crate::gmm_build::registration_type::MOBILITY_UPDATING;
use crate::namf_server::amf_reallocation::{self, notified_in};
use nextgcore_ngap_gen::generated as g;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use serde_json::{json, Value};

const FIRST_AMF: &str = "3fa85f64-5717-4562-b3fc-2c9632743001";
const OTHER_AMF: &str = "3fa85f64-5717-4562-b3fc-2c9632743002";
/// Of no other test: the UEs of all tests are in one store.
const ASSOC: u64 = 32_740;
const GNB: u32 = 0x3_2740;
const RAN: u32 = 61;
const KAMF: [u8; 32] = [0xC7; 32];
const CALLBACK: &str = "/namf-callback/v1/n1-message-notify/t0k";
const PEI: &str = "imeisv-3520990017614823";
const S1: SNssai = SNssai { sst: 1, sd: None };
const S3: SNssai = SNssai { sst: 3, sd: None };

/// What the other AMF does with the registration.
#[derive(Clone, Copy, PartialEq)]
enum Does {
    Answers(u16),
    /// It has the request, and is silent.
    Nothing,
}

/// The requests whose path ends with this get no answer while the lock is held.
type Held = (&'static str, Arc<tokio::sync::Mutex<()>>);

/// How long a test waits for what it needs next.
const WAIT: Duration = Duration::from_secs(10);
const SLICE_SELECTION: &str = "/network-slice-information";

struct Peers {
    nrf: Result<Vec<Value>, u16>,
    nssf: Option<Value>,
    amf: Does,
    held: Vec<Held>,
    got: Vec<SbiRequest>,
}

type Shared = Arc<std::sync::Mutex<Peers>>;

fn slice(sst: u8) -> Value {
    json!({ "sst": sst })
}

/// The answer of the NSSF: `sst` are allowed, and `more`.
fn selection(ssts: &[u8], more: Value) -> Value {
    let allowed = ssts
        .iter()
        .map(|sst| json!({ "allowedSnssai": slice(*sst) }));
    let mut answer = json!({
        "allowedNssaiList": [{
            "allowedSnssaiList": allowed.collect::<Vec<_>>(),
            "accessType": "3GPP_ACCESS",
        }],
        "configuredNssai": [{ "configuredSnssai": slice(3) }],
    });
    for (name, value) in more.as_object().expect("an object") {
        answer[name] = value.clone();
    }
    answer
}

fn names(ids: &[&str]) -> Value {
    json!({ "candidateAmfList": ids })
}

fn subscription_of(port: u16) -> Value {
    json!([{
        "notificationType": "N1_MESSAGES", "n1MessageClass": "5GMM",
        "callbackUri": format!("http://127.0.0.1:{port}{CALLBACK}"),
    }])
}

/// The profile of an AMF at `port` that serves SST 1 and SST 3.
fn amf(id: &str, port: u16) -> Value {
    json!({
        "nfInstanceId": id, "nfType": "AMF", "nfStatus": "REGISTERED",
        "ipv4Addresses": ["127.0.0.1"],
        "plmnList": [{ "mcc": "001", "mnc": "01" }],
        "perPlmnSnssaiList": [{
            "plmnId": { "mcc": "001", "mnc": "01" },
            "sNssaiList": [slice(1), slice(3)],
        }],
        "amfInfo": {
            "amfRegionId": "2a", "amfSetId": "0c2",
            "taiList": [{ "plmnId": { "mcc": "001", "mnc": "01" }, "tac": "000001" }],
        },
        "defaultNotificationSubscriptions": subscription_of(port),
    })
}

async fn answer(peers: Shared, request: SbiRequest) -> SbiResponse {
    let path = request.header.uri.split('?').next().unwrap_or("");
    let (path, method) = (path.to_string(), request.header.method.clone());
    let wanted = request.http.params.get("target-nf-instance-id").cloned();
    let (nrf, nssf, does, held) = {
        let mut peers = peers.lock().expect("peers");
        peers.got.push(request);
        // The last one: a test can hold the same requests again.
        let held = peers.held.iter().rfind(|(end, _)| path.ends_with(end));
        let held = held.cloned();
        (peers.nrf.clone(), peers.nssf.clone(), peers.amf, held)
    };
    if let Some((_, gate)) = held {
        drop(gate.lock().await);
    }
    let ok = |body: Value| SbiResponse::ok().with_json_body(&body).expect("json");
    let nssai = json!({
        "defaultSingleNssais": [slice(1)], "singleNssais": [slice(3)],
    });
    if path.starts_with("/nnrf-disc") {
        return match nrf {
            Ok(mut found) => {
                found.retain(|p| {
                    wanted.is_none() || p["nfInstanceId"].as_str() == wanted.as_deref()
                });
                ok(json!({ "validityPeriod": 60, "nfInstances": found }))
            }
            Err(status) => SbiResponse::with_status(status),
        };
    }
    if path.starts_with("/nnssf-nsselection") {
        return nssf.map_or_else(|| SbiResponse::with_status(503), ok);
    }
    if path == CALLBACK {
        return match does {
            Does::Answers(status) => SbiResponse::with_status(status),
            Does::Nothing => {
                tokio::time::sleep(Duration::from_secs(20)).await;
                SbiResponse::no_content()
            }
        };
    }
    match (method.as_str(), path.rsplit('/').next().unwrap_or("")) {
        (_, "nssai") => ok(nssai),
        (_, "am-data") => ok(json!({ "nssai": nssai })),
        (_, "smf-select-data") => SbiResponse::with_status(503),
        (_, "transfer-update") => ok(json!({ "regStatusTransferComplete": true })),
        ("PUT", _) => SbiResponse::with_status(201),
        ("POST", _) => SbiResponse::with_status(201).with_header("Location", format!("{path}/n")),
        _ => SbiResponse::no_content(),
    }
}

struct Rig {
    server: NgapServer,
    port: u16,
    peers: Shared,
    tais: Vec<crate::context::ServedTai>,
    _peers: nextgcore_sbi::server::SbiServer,
    slices: Option<Serves>,
    _guamis: ServedGuamiGuard,
    _nf: (PcfEnv, NssfEnv),
    _env: super::SmfEnvGuard,
    _ctx: tokio::sync::MutexGuard<'static, ()>,
}

impl Drop for Rig {
    fn drop(&mut self) {
        // The guard puts back what was there before the last one.
        self.slices.take();
        let ctx = crate::context::amf_self();
        let mut ctx = ctx.write().unwrap_or_else(|e| e.into_inner());
        ctx.served_tai = std::mem::take(&mut self.tais);
        ctx.inter_amf_handover = true;
    }
}

/// An AMF that serves SST 1, and one that serves SST 1 and 3 and that the NSSF names.
async fn rig() -> Rig {
    let ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    crate::context::amf_context_init(64, 1024, 4096);
    let _ = amf_reallocation::take_asked();
    let peers: Shared = Arc::new(std::sync::Mutex::new(Peers {
        nrf: Ok(Vec::new()),
        nssf: Some(selection(&[1, 3], names(&[OTHER_AMF]))),
        amf: Does::Answers(204),
        held: Vec::new(),
        got: Vec::new(),
    }));
    let shared = Arc::clone(&peers);
    let handler = move |request: SbiRequest| answer(Arc::clone(&shared), request);
    let (at, addr) = nextgcore_sbi::test_support::sbi_server_on_free_port(handler).await;
    let port = addr.port();
    peers.lock().expect("peers").nrf = Ok(vec![amf(OTHER_AMF, port), amf(FIRST_AMF, port)]);
    let env = super::SmfEnvGuard::acquire(port).await;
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
    server.udm_override = Some(("127.0.0.1".to_string(), port));
    server.nrf_override = Some(format!("http://127.0.0.1:{port}"));
    seed_gnb_session_with_id(&server, ASSOC, GNB).await;
    Rig {
        server,
        port,
        peers,
        tais,
        _peers: at,
        slices: Some(Serves::set(&[S1])),
        _guamis: serve_only_local_guami(),
        _nf: (PcfEnv::set(port), NssfEnv::set(port)),
        _env: env,
        _ctx: ctx,
    }
}

fn supi(ue: u64) -> String {
    format!("imsi-00101{ue:010}")
}

/// A complete REGISTRATION REQUEST for SST 1 and SST 3, with a SUCI.
fn initial() -> Vec<u8> {
    let mut nas = as_itself(74);
    nas.extend_from_slice(&[0x2F, 0x04, 0x01, 1, 0x01, 3]);
    nas
}

/// The same with the 5G-GUTI of another AMF, as a mobility update.
fn update(tmsi: u32) -> Vec<u8> {
    let mut nas = guti_registration_request(MOBILITY_UPDATING, tmsi);
    nas.extend_from_slice(&[0x2F, 0x04, 0x01, 1, 0x01, 3]);
    nas
}

fn knas_int() -> [u8; 16] {
    nextgcore_crypt::kdf::nextgcore_kdf_nas_5gs(2, 2, &KAMF)
}

impl Rig {
    /// A UE of which the SECURITY MODE COMPLETE is awaited, with NAS COUNTs 9 and 6.
    fn ue(&mut self, ue: u64, request: &[u8]) {
        let parsed = parse_registration_request_pdu(request).expect("a request");
        secured_registered_ue(&mut self.server, ue, RAN);
        self.server.ue_auth_state.with_mut(ue, |s| {
            s.association_id = ASSOC;
            s.registered = false;
            s.procedure = RegistrationProcedure {
                started: Some(Instant::now()),
                request: request.to_vec(),
                ..Default::default()
            };
            let id = ue;
            let ue = &mut s.amf_ue;
            ue.id = id;
            ue.supi = Some(supi(id));
            ue.pei = Some(PEI.to_string());
            ue.registration_type = parsed.registration_type;
            ue.nr_tai.plmn_id = PlmnId::new("001", "01");
            ue.nr_tai.tac = 1;
            ue.nr_cgi.plmn_id = PlmnId::new("001", "01");
            ue.nr_cgi.cell_id = 0x12345;
            ue.ue_security_capability = parsed.sec_cap.clone().unwrap_or(UeSecurityCapability {
                ea: 0xE0,
                ia: 0xE0,
                ..Default::default()
            });
            ue.knas_int = knas_int();
            (ue.kamf, ue.nas_ksi, ue.dl_count, ue.ul_count) = (KAMF, 4, 9, 6);
            set_establishment_cause(ue, 3);
        });
    }

    /// The SECURITY MODE COMPLETE with `request`.
    async fn completes_security(&mut self, ue: u64, request: &[u8]) {
        let mut nas = vec![0x7E, 0, message_type::SECURITY_MODE_COMPLETE, 0x71];
        nas.extend_from_slice(&(request.len() as u16).to_be_bytes());
        nas.extend_from_slice(request);
        let done = self
            .server
            .handle_security_mode_complete_nas(ASSOC, ue, RAN, &nas)
            .await;
        done.expect("handled");
    }

    /// The registration of `ue` until nothing runs any more.
    async fn registers(&mut self, ue: u64, request: &[u8]) -> Vec<Vec<u8>> {
        self.ue(ue, request);
        self.completes_security(ue, request).await;
        self.server.settle_steps().await;
        self.at_gnb()
    }

    fn at_gnb(&mut self) -> Vec<Vec<u8>> {
        let sent = take_sent_ngap(&mut self.server).into_iter();
        sent.map(|(_, pdu)| pdu).collect()
    }

    fn peers(&self) -> std::sync::MutexGuard<'_, Peers> {
        self.peers.lock().expect("peers")
    }

    /// The requests whose path ends with `end`.
    fn got(&self, end: &str) -> Vec<SbiRequest> {
        let is_it = |r: &&SbiRequest| {
            let path = r.header.uri.split('?').next().unwrap_or("");
            path.ends_with(end)
        };
        self.peers().got.iter().filter(is_it).cloned().collect()
    }

    /// The requests to `end` that come from now on are answered when the guard is dropped.
    fn holds(&self, end: &'static str) -> tokio::sync::OwnedMutexGuard<()> {
        let gate = Arc::new(tokio::sync::Mutex::new(()));
        self.peers().held.push((end, Arc::clone(&gate)));
        gate.try_lock_owned().expect("it is new")
    }

    /// The answers are handled until `n` requests to `end` have come.
    async fn asked(&mut self, end: &str, n: usize) {
        let started = Instant::now();
        while self.got(end).len() < n {
            assert!(started.elapsed() < WAIT, "{end} is not asked");
            self.server.process_registration_answers().await;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    fn passed_on(&self) -> Vec<SbiRequest> {
        self.got(CALLBACK)
    }

    /// The registrations at the UDM.
    fn at_udm(&self) -> usize {
        self.got("/registrations/amf-3gpp-access").len()
    }

    /// The old AMF is told these outcomes, which run on their own.
    async fn told_old_amf(&self) -> Vec<Value> {
        let started = Instant::now();
        while self.got("/transfer-update").is_empty() && started.elapsed() < WAIT {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let of = |r: &SbiRequest| body_of(r)["transferStatus"].clone();
        self.got("/transfer-update").iter().map(of).collect()
    }

    /// This AMF serves SST 1 and 3 now: it is the other one.
    fn is_the_other(&mut self) {
        self.slices.take();
        self.slices = Some(Serves::set(&[S1, S3]));
    }

    /// The other AMF gets `request`, from the first one.
    async fn takes(&mut self, request: &SbiRequest) -> SbiResponse {
        let mut request = request.clone();
        request.oauth2_subject = Some(FIRST_AMF.to_string());
        self.gets(&request).await
    }

    async fn gets(&mut self, request: &SbiRequest) -> SbiResponse {
        let nrf = format!("http://127.0.0.1:{}", self.port);
        let answer = notified_in(request, Some(&nrf), false, false);
        tokio::pin!(answer);
        let answer = loop {
            tokio::select! {
                answer = &mut answer => break answer,
                () = tokio::time::sleep(Duration::from_millis(5)) => {
                    self.server.process_reallocations().await;
                }
            }
        };
        self.server.settle_steps().await;
        answer
    }

    fn ues_of(&self, supi: &str) -> Vec<u64> {
        let found = self.server.ue_auth_state.find_all_by_supi(supi);
        found.into_iter().map(|(id, _)| id).collect()
    }

    /// The request of the first AMF for a UE, which has left it.
    async fn a_request(&mut self, ue: u64, nas: &[u8]) -> SbiRequest {
        let sent = self.registers(ue, nas).await;
        assert!(sent.is_empty(), "{sent:02x?}");
        self.passed_on().pop().expect("passed on")
    }

    fn forget(&mut self, ues: &[u64]) {
        self.at_gnb();
        for ue in ues {
            self.server.forget_ue(*ue);
            super::handler_tests::forget_amf_sessions(*ue);
        }
    }
}

fn body_of(request: &SbiRequest) -> Value {
    let body = request.http.content.as_deref().unwrap_or_default();
    serde_json::from_str(body).unwrap_or_default()
}

/// `request` with another body.
fn with_body(request: &SbiRequest, change: impl FnOnce(&mut Value)) -> SbiRequest {
    let mut body = body_of(request);
    change(&mut body);
    let mut request = request.clone();
    request.http.content = Some(body.to_string());
    request
}

fn ics_of(sent: &[Vec<u8>]) -> SentIcs {
    let mut found = sent.iter().filter_map(|pdu| decode_ics(pdu));
    found.next().expect("an INITIAL CONTEXT SETUP REQUEST")
}

/// The Old AMF IE of a message, with its place and criticality.
fn old_amf_of(pdu: &[u8]) -> Option<(usize, u8, String)> {
    let Ok(g::NGAP_PDU::InitiatingMessage(m)) = nextgcore_ngap_gen::decode(pdu) else {
        return None;
    };
    use g::DownlinkNASTransportProtocolIEs_EntryValue as Dl;
    use g::InitialContextSetupRequestProtocolIEs_EntryValue as Ics;
    match m.value {
        g::InitiatingMessageValue::Id_InitialContextSetup(m) => {
            let ies = m.protocol_i_es.0.into_iter().enumerate();
            let mut ies = ies.filter_map(|(at, ie)| match ie.value {
                Ics::Id_OldAMF(name) => Some((at, ie.criticality.0, name.0)),
                _ => None,
            });
            ies.next()
        }
        g::InitiatingMessageValue::Id_DownlinkNASTransport(m) => {
            let ies = m.protocol_i_es.0.into_iter().enumerate();
            let mut ies = ies.filter_map(|(at, ie)| match ie.value {
                Dl::Id_OldAMF(name) => Some((at, ie.criticality.0, name.0)),
                _ => None,
            });
            ies.next()
        }
        _ => None,
    }
}

/// **#3274.** The slices of the UE are at another AMF: the registration goes there with its
/// whole request and the keys, before anything of it is at the UDM, and nothing of the UE is
/// left here. The gNB is told nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registration_goes_to_the_amf_of_its_slices_3274() {
    let ue = 3_274_001;
    let mut rig = rig().await;
    let nas = initial();
    let sent = rig.registers(ue, &nas).await;
    assert!(sent.is_empty(), "{sent:02x?}");
    assert!(!rig.server.ue_auth_state.contains(ue));
    assert_eq!(rig.at_udm(), 0);
    assert!(rig.server.passed_on.is_empty());

    // #3913: a UDM gives the slice groups only to an AMF that knows them.
    let [question] = &rig.got("/nssai")[..] else {
        panic!("one question for the subscribed slices");
    };
    let features = question.http.params.get("supported-features");
    assert_eq!(features.map(String::as_str), Some("400"));

    let [request] = &rig.passed_on()[..] else {
        panic!("one N1MessageNotify");
    };
    let callback = request.http.headers.iter();
    let mut callback = callback.filter(|(name, _)| name.eq_ignore_ascii_case("3gpp-sbi-callback"));
    let (_, callback) = callback.next().expect("a callback type");
    assert!(callback.starts_with("Namf_Communication_onN1MessageNotify"));
    let part = &request.http.parts[0];
    assert_eq!(part.data[..], nas[..]);
    let body = body_of(request);
    let id = part.content_id.as_deref();
    assert_eq!(body["n1MessageContainer"]["n1MessageClass"], "5GMM");
    assert_eq!(
        body["n1MessageContainer"]["n1MessageContent"]["contentId"].as_str(),
        id
    );
    let mut container = body["registrationCtxtContainer"].clone();
    let context = container["ueContext"].take();
    assert_eq!(context["supi"], json!(supi(ue)));
    assert_eq!(context["pei"], PEI);
    assert_eq!(
        context["seafData"],
        json!({
            "ngKsi": { "tsc": "NATIVE", "ksi": 4 },
            "keyAmf": { "keyType": "KAMF", "keyVal": "c7".repeat(32) },
        })
    );
    let mm = &context["mmContextList"][0];
    assert_eq!(
        (&mm["nasDownlinkCount"], &mm["nasUplinkCount"]),
        (&json!(9), &json!(6))
    );
    let location = container["userLocation"]["nrLocation"].take();
    assert_eq!(location["tai"]["tac"], "000001");
    assert_eq!(location["ncgi"]["nrCellId"], "000012345");
    container["userLocation"] = Value::Null;
    container["ranNodeId"]["gNbId"]["gNBValue"]
        .as_str()
        .expect("the gNB");
    container["ranNodeId"] = Value::Null;
    assert_eq!(
        container,
        json!({
            "ueContext": null, "userLocation": null, "ranNodeId": null,
            "anType": "3GPP_ACCESS",
            "anN2ApId": RAN,
            "initialAmfName": "AMF",
            "initialAmfN2ApId": ue,
            "rrcEstCause": "03",
            "ueContextRequest": false,
            "authenticatedInd": true,
            "allowedNssai": {
                "allowedSnssaiList": [
                    { "allowedSnssai": slice(1) }, { "allowedSnssai": slice(3) },
                ],
                "accessType": "3GPP_ACCESS",
            },
            "configuredNssai": [{ "configuredSnssai": slice(3) }],
        })
    );
}

/// The other AMF goes on with the security context: its first message has the next downlink NAS
/// COUNT and the K_gNB that the first AMF would have used, and names the first AMF to the gNB.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_other_amf_goes_on_with_the_registration_3274() {
    let ue = 3_274_002;
    let mut rig = rig().await;
    // What the first AMF sends when it goes on itself.
    rig.peers().amf = Does::Answers(403);
    let here = rig.registers(ue, &initial()).await;
    let here = ics_of(&here);
    rig.forget(&[ue]);
    let request = rig.passed_on().pop().expect("passed on");
    let asked = rig.got("/network-slice-information").len();

    rig.is_the_other();
    let answer = rig.takes(&request).await;
    assert_eq!(answer.status, 204, "{answer:?}");
    let [id] = rig.ues_of(&supi(ue))[..] else {
        panic!("one record");
    };
    let sent = rig.at_gnb();
    let ics = ics_of(&sent);
    assert_eq!((ics.amf_ue_ngap_id, ics.ran_ue_ngap_id), (id, RAN));
    assert_eq!(ics.allowed_nssai, vec![(1, None), (3, None)]);
    assert_eq!(ics.security_key, here.security_key);
    let nas = ics.nas_pdu.expect("the Accept");
    let of_first = here.nas_pdu.expect("the Accept");
    assert_eq!(nas[6], of_first[6], "the downlink NAS COUNT");
    let mac = nas_security::nas_mac_calculate(
        2,
        &knas_int(),
        u32::from(nas[6]),
        ACCESS_TYPE_3GPP,
        nas_security::direction::DOWNLINK,
        &nas[6..],
    );
    assert_eq!(nas[2..6], mac[..]);
    let accept = registration_accept_of(&nas);
    assert!(accept.configured_nssai.is_some(), "of the NSSF's answer");
    let named: Vec<_> = sent.iter().filter_map(|pdu| old_amf_of(pdu)).collect();
    assert_eq!(named, vec![(2, 0, "AMF".to_string())], "criticality reject");
    assert_eq!(
        sent.iter().position(|pdu| old_amf_of(pdu).is_some()),
        Some(0)
    );

    // The answer of the NSSF came along.
    assert_eq!(rig.got("/network-slice-information").len(), asked);
    let state = rig.server.ue_auth_state.get(id).expect("the UE");
    assert_eq!(state.amf_ue.pei.as_deref(), Some(PEI));
    assert_eq!(state.amf_ue.imeisv.as_deref(), Some("3520990017614823"));
    assert_eq!(state.amf_ue.nr_cgi.cell_id, 0x12345);
    assert_eq!(state.amf_ue.rrc_establishment_cause, Some(3));
    assert!(state.first_amf.is_none());
    assert_eq!(rig.passed_on().len(), 1, "it is not passed on again");
    rig.forget(&[id]);
}

/// **#3393.** The message between the AMFs has no place for the slice groups. The other AMF asks
/// the NSSF for them when `amf.ask_nssf` is `always`. The slices are the ones that came along,
/// and stay so without an answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_other_amf_asks_for_the_slice_groups_3393() {
    let groups = |id: u8| json!([{ "nsagIds": [id], "snssaiList": [slice(3)] }]);
    // #3619: the instances of the slices come along when the first AMF got them.
    let with_nsi = |mut answer: Value, id: &str| {
        for one in answer["allowedNssaiList"][0]["allowedSnssaiList"]
            .as_array_mut()
            .expect("a list")
        {
            one["nsiInformationList"] = json!([{ "nrfId": "http://192.0.2.1", "nsiId": id }]);
        }
        answer
    };
    for (n, always, answers, first, instance) in [
        (0, false, true, true, &["first"][..]),
        (1, true, true, true, &["first"]),
        (2, true, false, true, &["first"]),
        (3, true, true, false, &["second"]),
        (4, false, true, false, &[]),
    ] {
        let ue = 3_393_001 + n;
        let mut rig = rig().await;
        rig.peers().amf = Does::Answers(403);
        if first {
            let answer = rig.peers().nssf.clone().expect("an answer");
            rig.peers().nssf = Some(with_nsi(answer, "first"));
        }
        let mut request = initial();
        request.extend_from_slice(&[0x10, 5, 0, 0, 0, 0, 0x20]);
        rig.registers(ue, &request).await;
        rig.forget(&[ue]);
        let request = rig.passed_on().pop().expect("passed on");
        let asked = rig.got("/network-slice-information").len();

        rig.is_the_other();
        crate::context::amf_self()
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .always_ask_nssf = always;
        // SST 3 alone is allowed by this answer.
        let second = selection(&[3], json!({ "nsagInfos": groups(7) }));
        rig.peers().nssf = answers.then(|| with_nsi(second, "second"));
        let answer = rig.takes(&request).await;
        assert_eq!(answer.status, 204, "case {n}: {answer:?}");
        let id = rig.ues_of(&supi(ue))[0];
        let asked_here = rig.got("/network-slice-information").len() - asked;
        assert_eq!(asked_here, usize::from(always), "case {n}");
        let ics = ics_of(&rig.at_gnb());
        assert_eq!(ics.allowed_nssai, vec![(1, None), (3, None)], "case {n}");
        let state = rig.server.ue_auth_state.get(id).expect("the UE");
        let has_groups = crate::slice_information::has_groups(&state.amf_ue);
        assert_eq!(has_groups, always && answers, "case {n}");
        let slice_3 = SNssai { sst: 3, sd: None };
        let ids = crate::slice_information::instance_ids(&state.amf_ue, &slice_3);
        assert_eq!(ids, instance, "case {n}");
        rig.forget(&[id]);
    }
}

/// The first AMF keeps the registration when the other one refuses, does not listen, is older or
/// is not found. It goes on with the NAS COUNT it had, and the UE gets the slices served here.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registration_that_is_not_taken_goes_on_here_3274() {
    let mut rig = rig().await;
    let port = rig.port;
    let down = nextgcore_sbi::test_support::down_port().port();
    let mut older = amf(OTHER_AMF, port);
    older
        .as_object_mut()
        .expect("an object")
        .remove("defaultNotificationSubscriptions");
    let ours = || selection(&[1, 3], names(&[OTHER_AMF]));
    let known = || Ok(vec![amf(OTHER_AMF, port)]);
    let cases: Vec<(&str, Does, Result<Vec<Value>, u16>, Option<Value>, usize)> = vec![
        ("403", Does::Answers(403), known(), Some(ours()), 1),
        ("404", Does::Answers(404), known(), Some(ours()), 1),
        ("307", Does::Answers(307), known(), Some(ours()), 1),
        (
            "no listener",
            Does::Answers(204),
            Ok(vec![amf(OTHER_AMF, down)]),
            Some(ours()),
            0,
        ),
        (
            "an older AMF",
            Does::Answers(204),
            Ok(vec![older]),
            Some(ours()),
            0,
        ),
        (
            "unknown at the NRF",
            Does::Answers(204),
            Ok(vec![]),
            Some(ours()),
            0,
        ),
        (
            "an NRF error",
            Does::Answers(204),
            Err(500),
            Some(ours()),
            0,
        ),
        ("no NSSF", Does::Answers(204), known(), None, 0),
        (
            "nothing named",
            Does::Answers(204),
            known(),
            Some(selection(&[1, 3], json!({}))),
            0,
        ),
        (
            "the allowed ones are served here",
            Does::Answers(204),
            known(),
            Some(selection(&[1], names(&[OTHER_AMF]))),
            0,
        ),
    ];
    for (n, (what, does, nrf, nssf, passed)) in cases.into_iter().enumerate() {
        let ue = 3_274_010 + n as u64;
        {
            let mut peers = rig.peers();
            (peers.amf, peers.nrf, peers.nssf) = (does, nrf, nssf);
            peers.got.clear();
        }
        let sent = rig.registers(ue, &initial()).await;
        assert_eq!(rig.passed_on().len(), passed, "{what}");
        let ics = ics_of(&sent);
        assert_eq!(ics.amf_ue_ngap_id, ue, "{what}");
        assert_eq!(ics.allowed_nssai, vec![(1, None)], "{what}");
        assert_eq!(ics.nas_pdu.expect("the Accept")[6], 9, "{what}");
        assert!(sent.iter().all(|pdu| old_amf_of(pdu).is_none()), "{what}");
        assert_eq!(rig.at_udm(), 1, "{what}");
        let state = rig.server.ue_auth_state.get(ue).expect("the UE");
        assert!(state.amf_ue.handover_away.is_none(), "{what}");
        rig.forget(&[ue]);
    }
}

/// Nobody knows whether the other AMF has the UE: it can have used the next NAS COUNT. So the UE
/// gets no NAS message from here, its connection is released, and its keys are gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registration_without_an_answer_ends_here_3274() {
    let mut rig = rig().await;
    for (n, does) in [Does::Nothing, Does::Answers(500), Does::Answers(504)]
        .into_iter()
        .enumerate()
    {
        let ue = 3_274_030 + n as u64;
        rig.peers().amf = does;
        rig.peers().got.clear();
        rig.server.silent_amfs = Default::default();
        let started = Instant::now();
        let sent = rig.registers(ue, &initial()).await;
        assert!(started.elapsed() < Duration::from_secs(8));
        assert_eq!(rig.passed_on().len(), 1, "it is sent once");
        let [release] = &sent[..] else {
            panic!("one message: {sent:02x?}");
        };
        let (id, ran, cause) = decoded_release(release);
        assert_eq!((id, ran), (ue, RAN));
        assert!(matches!(cause, g::Cause::Nas(c) if c.0 == 3));
        assert!(!rig.server.ue_auth_state.contains(ue));
        assert_eq!(rig.at_udm(), 0);
    }
}

/// An AMF that left a registration without an answer gets none for a time: a UE that registers
/// again is not released again. It goes on here, or at another candidate. An answer ends that.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_amf_that_does_not_answer_is_not_asked_again_3274() {
    use super::super::reallocation::SILENT_FOR;
    const THIRD_AMF: &str = "3fa85f64-5717-4562-b3fc-2c9632743003";
    let mut rig = rig().await;
    let port = rig.port;
    let (is_left, stays) = (true, false);
    let steps = [
        // The answer, how much time passes before, how many requests, and the outcome.
        (Does::Answers(500), Duration::ZERO, 1, is_left),
        (Does::Answers(204), Duration::ZERO, 0, stays),
        (Does::Answers(204), SILENT_FOR - SILENT_FOR / 10, 0, stays),
        // The pause is over, and starts again.
        (Does::Answers(503), SILENT_FOR / 10, 1, is_left),
        (Does::Answers(204), Duration::ZERO, 0, stays),
        // Over again: a refusal leads to no pause.
        (Does::Answers(403), SILENT_FOR, 1, stays),
        (Does::Answers(204), Duration::ZERO, 1, is_left),
    ];
    for (n, (does, passes, asked, outcome)) in (0u64..).zip(steps) {
        let ue = 3_274_090 + n;
        rig.server.silent_amfs.time_passes(passes);
        rig.peers().amf = does;
        rig.peers().got.clear();
        let sent = rig.registers(ue, &initial()).await;
        assert_eq!(rig.passed_on().len(), asked, "step {n}");
        assert_eq!(rig.server.ue_auth_state.contains(ue), !outcome, "step {n}");
        if outcome == stays {
            let ics = ics_of(&sent);
            assert_eq!(ics.allowed_nssai, vec![(1, None)], "step {n}");
            rig.forget(&[ue]);
        }
    }

    // Another candidate is taken meanwhile.
    rig.peers().amf = Does::Answers(500);
    rig.registers(3_274_100, &initial()).await;
    {
        let mut peers = rig.peers();
        peers.amf = Does::Answers(204);
        peers.got.clear();
        peers.nssf = Some(selection(&[1, 3], names(&[OTHER_AMF, THIRD_AMF])));
        peers.nrf = Ok(vec![amf(OTHER_AMF, port), amf(THIRD_AMF, port)]);
    }
    rig.registers(3_274_101, &initial()).await;
    assert_eq!(rig.passed_on().len(), 1);
    let asked_for = rig.got("/nf-instances").into_iter();
    let asked_for: Vec<_> = asked_for
        .filter_map(|r| r.http.params.get("target-nf-instance-id").cloned())
        .collect();
    assert_eq!(asked_for, [THIRD_AMF]);
}

/// The pause starts for a registration that was on its way too, and for one whose UE is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pause_holds_for_a_registration_that_is_being_placed_3274() {
    let mut rig = rig().await;
    rig.peers().amf = Does::Answers(500);
    let (first, second) = (3_274_105, 3_274_106);
    let outcome = rig.holds(CALLBACK);
    rig.ue(first, &initial());
    rig.completes_security(first, &initial()).await;
    rig.asked(CALLBACK, 1).await;
    // The question for the second one is asked before the outcome of the first is known, and
    // answered after that.
    let selection = rig.holds(SLICE_SELECTION);
    rig.ue(second, &initial());
    rig.completes_security(second, &initial()).await;
    assert!(rig.server.silent_amfs.at(Instant::now()).is_empty());
    rig.server.forget_ue(first);
    drop(outcome);
    let started = Instant::now();
    while rig.server.silent_amfs.at(Instant::now()).is_empty() {
        assert!(started.elapsed() < WAIT, "no pause");
        rig.server.process_registration_answers().await;
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    drop(selection);
    rig.server.settle_steps().await;
    assert!(rig.server.ue_auth_state.contains(second));
    assert_eq!(rig.passed_on().len(), 1);
    rig.forget(&[second]);
}

/// What is remembered of the AMFs is limited: the oldest is forgotten, not the last.
#[test]
fn the_silent_amfs_are_limited_3274() {
    use super::super::reallocation::{SilentAmfs, SILENT_FOR};
    use crate::namf_server::amf_reallocation::PassedOn;
    let now = Instant::now();
    let mut silent = SilentAmfs::default();
    let unknown = PassedOn::Unknown(String::new());
    for n in 0..100 {
        silent.note(&format!("amf-{n}"), &unknown, now);
        silent.note("AMF-99", &unknown, now);
    }
    let paused = silent.at(now);
    assert_eq!(paused.len(), 64);
    assert!(paused.contains(&"AMF-99".to_string()) && paused.contains(&"amf-98".to_string()));
    silent.note("amf-98", &PassedOn::NotSent(String::new()), now);
    assert_eq!(silent.at(now).len(), 64, "nothing is known of it");
    silent.note("amf-98", &PassedOn::Taken, now);
    silent.note("amf-97", &PassedOn::Refused(String::new()), now);
    assert_eq!(silent.at(now).len(), 62);
    assert!(silent.at(now + SILENT_FOR).is_empty());
}

fn decoded_release(pdu: &[u8]) -> (u64, u32, g::Cause) {
    use g::UEContextReleaseCommandProtocolIEs_EntryValue as V;
    let Ok(g::NGAP_PDU::InitiatingMessage(m)) = nextgcore_ngap_gen::decode(pdu) else {
        panic!("no initiating message");
    };
    let g::InitiatingMessageValue::Id_UEContextRelease(command) = m.value else {
        panic!("no UE CONTEXT RELEASE COMMAND");
    };
    let (mut ids, mut cause) = (None, None);
    for ie in command.protocol_i_es.0 {
        match ie.value {
            V::Id_UE_NGAP_IDs(g::UE_NGAP_IDs::UE_NGAP_ID_pair(p)) => {
                ids = Some((p.amf_ue_ngap_id.0, p.ran_ue_ngap_id.0));
            }
            V::Id_Cause(c) => cause = Some(c),
            _ => {}
        }
    }
    let (id, ran) = ids.expect("both IDs");
    (id, ran, cause.expect("a cause"))
}

/// While the other AMF has the request, a message of the UE is not handled. When the UE is gone
/// meanwhile, the outcome changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_on_its_way_is_not_served_here_3274() {
    let mut rig = rig().await;
    for (ue, is_lost) in [(3_274_040, false), (3_274_041, true)] {
        rig.peers().got.clear();
        let answer = rig.holds(CALLBACK);
        rig.ue(ue, &initial());
        rig.completes_security(ue, &initial()).await;
        rig.asked(CALLBACK, 1).await;
        assert!(rig.server.is_passed_on(ue));
        // An IDENTITY REQUEST would be the answer to a request that is not understood.
        let nas = as_itself(74);
        let handled = rig
            .server
            .handle_uplink_nas(ASSOC, &uplink_nas_transport(ue, RAN, &nas))
            .await;
        handled.expect("handled");
        let state = rig.server.ue_auth_state.get(ue).expect("the UE");
        assert_eq!(state.amf_ue.ul_count, 6);
        assert!(state.procedure.step.is_some(), "still on its way");
        // The UDM does not know it from here, so there is nothing to restore (#3567).
        use super::super::udm_restoration::{turn_of, Turn};
        assert_eq!(turn_of(&state), Turn::Never);
        // Nor is one sent to it.
        assert!(rig.server.protect_nas(ue, &[0x7E, 0, 0x54]).is_none());
        if is_lost {
            rig.server.forget_ue(ue);
        }
        drop(answer);
        rig.server.settle_steps().await;
        assert!(rig.at_gnb().is_empty());
        assert!(!rig.server.ue_auth_state.contains(ue));
        assert!(rig.server.passed_on.is_empty());
    }
}

/// The question that is out of time, and the one to the other AMF that never started, leave the
/// registration here.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_overdue_question_leaves_the_registration_here_3274() {
    let ue = 3_274_045;
    let mut rig = rig().await;
    let selection = rig.holds(SLICE_SELECTION);
    rig.ue(ue, &initial());
    rig.completes_security(ue, &initial()).await;
    let left = rig.server.step_deadline(ue).expect("a step") - Instant::now();
    assert!(left <= Duration::from_secs(3), "{left:?}");
    rig.server.steps_are_overdue();
    rig.server.process_registration_answers().await;
    drop(selection);
    rig.server.settle_steps().await;
    assert!(rig.passed_on().is_empty());
    let ics = ics_of(&rig.at_gnb());
    assert_eq!(ics.allowed_nssai, vec![(1, None)]);
    rig.forget(&[ue]);
}

/// The other AMF has the request and the answer is overdue: the UE is released.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_overdue_answer_ends_the_registration_3274() {
    let ue = 3_274_046;
    let mut rig = rig().await;
    rig.peers().amf = Does::Nothing;
    rig.ue(ue, &initial());
    rig.completes_security(ue, &initial()).await;
    rig.asked(CALLBACK, 1).await;
    rig.server.steps_are_overdue();
    rig.server.process_registration_answers().await;
    let sent = rig.at_gnb();
    assert_eq!(sent.len(), 1);
    assert_eq!(decoded_release(&sent[0]).0, ue);
    assert!(!rig.server.ue_auth_state.contains(ue));
    assert!(rig.server.passed_on.is_empty());
}

/// Which registrations are not asked about: they go on here with one question less.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn some_registrations_stay_without_a_question_3274() {
    let mut rig = rig().await;
    type Change = fn(&mut UeNasContext);
    let cases: [(&str, Change); 8] = [
        ("late", |s| {
            s.procedure.started = Instant::now().checked_sub(Duration::from_secs(4));
        }),
        ("registered", |s| s.registered = true),
        ("an update of the periodic timer", |s| {
            s.amf_ue.registration_type = crate::gmm_build::registration_type::PERIODIC_UPDATING;
        }),
        ("an SNPN", |s| {
            s.amf_ue.snpn_nid = Some("00000000001".into())
        }),
        ("RedCap", |s| s.amf_ue.redcap_indication = true),
        ("no integrity", |s| s.amf_ue.selected_int_algorithm = 0),
        ("a context setup", |s| {
            s.initial_context_setup_request_sent = true
        }),
        ("a message after the SMC", |s| s.amf_ue.ul_count += 1),
    ];
    for (n, (what, change)) in cases.into_iter().enumerate() {
        let ue = 3_274_050 + n as u64;
        rig.ue(ue, &initial());
        let asked = |rig: &mut Rig| {
            let mut state = rig.server.ue_auth_state.get(ue).expect("the UE");
            state.smc_complete_ul_count = Some(6);
            state.amf_ue.requested_nssai = vec![S1, S3];
            state.procedure.placement = Some(super::super::reallocation::Placement::of(initial()));
            state
        };
        let mut state = asked(&mut rig);
        change(&mut state);
        let told = nextgcore_core::test_log::watch(format!("UE {ue}: its registration stays here"));
        assert!(!rig.server.begin_placement(ue, &supi(ue), &state), "{what}");
        let told = told.records();
        assert_eq!(told.len(), usize::from(what == "late"), "{what}");
        assert!(
            told.iter().all(|line| line.starts_with("INFO ")),
            "{told:?}"
        );
        let state = asked(&mut rig);
        assert!(rig.server.begin_placement(ue, &supi(ue), &state), "{what}");
        rig.forget(&[ue]);
        rig.server.settle_steps().await;
    }

    // Its slices are here.
    let ue = 3_274_060;
    let mut one = as_itself(74);
    one.extend_from_slice(&[0x2F, 0x02, 0x01, 1]);
    rig.peers().got.clear();
    let sent = rig.registers(ue, &one).await;
    assert_eq!(ics_of(&sent).allowed_nssai, vec![(1, None)]);
    assert!(rig.got("/nssai").is_empty());
    rig.forget(&[ue]);
    // Another record of the subscriber.
    let (ue, other) = (3_274_061, 3_274_062);
    rig.ue(other, &initial());
    rig.server
        .ue_auth_state
        .with_mut(other, |s| s.amf_ue.supi = Some(supi(ue)));
    rig.registers(ue, &initial()).await;
    assert!(rig.passed_on().is_empty());
    rig.forget(&[ue, other]);
    // The switch is off.
    crate::context::amf_self()
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .inter_amf_handover = false;
    let ue = 3_274_063;
    rig.registers(ue, &initial()).await;
    assert!(rig.passed_on().is_empty());
    rig.forget(&[ue]);
}

fn pending(port: u16, ue: u64, tmsi: u32) -> PendingContextTransfer {
    let guti = parse_registration_request_pdu(&update(tmsi)).and_then(|r| r.guti);
    PendingContextTransfer {
        peer_host: "127.0.0.1".to_string(),
        peer_port: port,
        presented: guti.expect("a 5G-GUTI"),
        supi: supi(ue),
        ue_context: json!({
            "supi": supi(ue),
            "seafData": { "keyAmf": { "keyType": "KAMF", "keyVal": "0f".repeat(32) } },
            "sessionContextList": [held_session(port, 5, "passed-5", 1)],
        }),
        to_release: Vec::new(),
        own_updates: Arc::default(),
    }
}

impl Rig {
    /// A mobility update of `ue`, whose old AMF gave its context.
    async fn moves(&mut self, ue: u64) -> Vec<Vec<u8>> {
        let nas = update(ue as u32);
        self.ue(ue, &nas);
        let old = pending(self.port, ue, ue as u32);
        self.server
            .ue_auth_state
            .with_mut(ue, |s| s.pending_context_transfer = Some(Box::new(old)));
        self.completes_security(ue, &nas).await;
        self.server.settle_steps().await;
        self.at_gnb()
    }
}

/// The context of the old AMF goes along without its keys. The old AMF hears of the outcome once,
/// from the AMF that knows it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_old_amf_is_told_the_outcome_once_3274() {
    let mut rig = rig().await;
    std::env::set_var("AMF_PEER_SBI_ADDR", "127.0.0.1");
    std::env::set_var("AMF_PEER_SBI_PORT", rig.port.to_string());
    // Taken: the other AMF tells it.
    let ue = 3_274_070;
    assert!(rig.moves(ue).await.is_empty());
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(rig.got("/transfer-update").is_empty());
    let request = rig.passed_on().pop().expect("passed on");
    let body = body_of(&request);
    let context = &body["registrationCtxtContainer"]["ueContext"];
    assert_eq!(context["seafData"]["keyAmf"]["keyVal"], "c7".repeat(32));
    assert_eq!(context["sessionContextList"][0]["pduSessionId"], 5);

    rig.is_the_other();
    rig.peers().got.clear();
    assert_eq!(rig.takes(&request).await.status, 204);
    assert_eq!(rig.told_old_amf().await, vec![json!("TRANSFERRED")]);
    let [id] = rig.ues_of(&supi(ue))[..] else {
        panic!("one record");
    };
    let moved = rig.got("/passed-5/modify");
    assert_eq!(moved.len(), 1, "the SMF is told of the AMF");
    rig.forget(&[id]);

    // The old AMF is not found: not taken, for nobody would tell it.
    std::env::remove_var("AMF_PEER_SBI_ADDR");
    std::env::remove_var("AMF_PEER_SBI_PORT");
    assert_eq!(rig.takes(&request).await.status, 403);
    assert!(rig.ues_of(&supi(ue)).is_empty());

    // Refused: the first AMF finishes it, and tells the old one that.
    rig.slices.take();
    rig.slices = Some(Serves::set(&[S1]));
    rig.peers().amf = Does::Answers(403);
    rig.peers().got.clear();
    let ue = 3_274_071;
    let sent = rig.moves(ue).await;
    assert_eq!(ics_of(&sent).amf_ue_ngap_id, ue);
    assert_eq!(rig.told_old_amf().await, vec![json!("TRANSFERRED")]);
    rig.forget(&[ue]);

    // Unknown: the old AMF keeps the UE.
    rig.peers().amf = Does::Answers(500);
    rig.peers().got.clear();
    rig.moves(3_274_072).await;
    assert_eq!(rig.told_old_amf().await, vec![json!("NOT_TRANSFERRED")]);

    // The UE is lost on the way, and the other AMF does not have it.
    rig.server.silent_amfs = Default::default();
    rig.peers().amf = Does::Answers(403);
    rig.peers().got.clear();
    let answer = rig.holds(CALLBACK);
    let ue = 3_274_073;
    let nas = update(ue as u32);
    rig.ue(ue, &nas);
    let old = pending(rig.port, ue, ue as u32);
    rig.server
        .ue_auth_state
        .with_mut(ue, |s| s.pending_context_transfer = Some(Box::new(old)));
    rig.completes_security(ue, &nas).await;
    rig.asked(CALLBACK, 1).await;
    assert!(rig.server.is_passed_on(ue));
    rig.server.forget_ue(ue);
    drop(answer);
    rig.server.settle_steps().await;
    assert_eq!(rig.told_old_amf().await, vec![json!("NOT_TRANSFERRED")]);
}

/// Who may give this AMF a UE with its keys. The body is not looked at for anybody else.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registration_is_taken_from_an_amf_of_the_plmn_only_3274() {
    let ue = 3_274_080;
    let mut rig = rig().await;
    let request = rig.a_request(ue, &initial()).await;
    rig.is_the_other();
    let from = |cert: Option<(&str, &str)>, token: Option<&str>| {
        let mut r = request.clone();
        if let Some((id, kind)) = cert {
            r.peer_cert_present = true;
            r.peer_cert_nf_instance_id = Some(id.to_string());
            r.peer_cert_nf_types = vec![kind.to_string()];
        }
        r.oauth2_subject = token.map(str::to_string);
        // What is not read.
        r.http.content = Some("{".to_string());
        r
    };
    let nrf = format!("http://127.0.0.1:{}", rig.port);
    let down = nextgcore_sbi::test_support::down_port().port();
    let down = format!("http://127.0.0.1:{down}");
    for (what, r, nrf, tls, accept_any, status) in [
        ("nobody", from(None, None), Some(&nrf), false, false, 403),
        (
            "an SMF",
            from(Some((FIRST_AMF, "SMF")), None),
            Some(&nrf),
            true,
            false,
            403,
        ),
        (
            "an SCP",
            from(Some((FIRST_AMF, "SCP")), Some(FIRST_AMF)),
            Some(&nrf),
            false,
            false,
            403,
        ),
        (
            "a token alone",
            from(None, Some(FIRST_AMF)),
            Some(&nrf),
            true,
            false,
            403,
        ),
        (
            "NRF down",
            from(Some((FIRST_AMF, "AMF")), None),
            Some(&down),
            true,
            false,
            403,
        ),
        (
            "no NRF",
            from(Some((FIRST_AMF, "AMF")), None),
            None,
            true,
            false,
            403,
        ),
        (
            "an AMF",
            from(Some((FIRST_AMF, "AMF")), None),
            Some(&nrf),
            true,
            false,
            400,
        ),
        ("the switch", from(None, None), None, false, true, 400),
    ] {
        let nrf = nrf.map(String::as_str);
        let answer = notified_in(&r, nrf, tls, accept_any).await;
        assert_eq!(answer.status, status, "{what}");
    }
    assert!(amf_reallocation::take_asked().is_empty());
}

/// A congested AMF goes on with the registration of another AMF only when congestion control
/// does not apply to the UE.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_congested_amf_takes_an_exempt_ue_2809() {
    let _posture = crate::congestion::congestion_test_guard().await;
    let ue = 3_274_091;
    let mut rig = rig().await;
    let request = rig.a_request(ue, &initial()).await;
    rig.is_the_other();
    crate::congestion::set_forced(true);
    let with_cause = |cause: Option<&str>| {
        with_body(&request, |body| {
            let container = body["registrationCtxtContainer"].as_object_mut();
            let container = container.expect("an object");
            container.remove("rrcEstCause");
            container.extend(cause.map(|cause| ("rrcEstCause".to_string(), json!(cause))));
        })
    };
    for cause in [None, Some("03")] {
        let answer = rig.takes(&with_cause(cause)).await;
        assert_eq!(answer.status, 403, "{cause:?}");
    }
    assert!(rig.ues_of(&supi(ue)).is_empty());
    assert_eq!(rig.takes(&with_cause(Some("08"))).await.status, 204);
    let ues = rig.ues_of(&supi(ue));
    assert_eq!(ues.len(), 1);
    rig.forget(&ues);
}

/// A request that this AMF cannot go on with is refused before the UE gets anything.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unusable_registration_is_refused_3274() {
    let ue = 3_274_081;
    let mut rig = rig().await;
    let request = rig.a_request(ue, &initial()).await;
    rig.is_the_other();
    let of = "/registrationCtxtContainer";
    let tai =
        body_of(&request)["registrationCtxtContainer"]["userLocation"]["nrLocation"]["tai"].take();
    let mut cases: Vec<(String, Value, u16)> = vec![
        (
            "/n1MessageContainer/n1MessageClass".into(),
            json!("LPP"),
            403,
        ),
        (
            "/n1MessageContainer/n1MessageContent/contentId".into(),
            json!("x"),
            400,
        ),
    ];
    for (member, value, status) in [
        ("/anType", json!("NON_3GPP_ACCESS"), 403),
        ("/anN2ApId", json!(0x1_0000_0000u64), 400),
        ("/ranNodeId", json!({}), 400),
        ("/initialAmfName", json!(""), 400),
        ("/initialAmfName", json!("a".repeat(151)), 400),
        ("/rrcEstCause", json!("x"), 400),
        ("/userLocation/nrLocation", Value::Null, 403),
        ("/userLocation/nrLocation/ncgi/nrCellId", json!("1"), 400),
        ("/userLocation/nrLocation/tai/tac", json!("000002"), 403),
        (
            "/userLocation",
            json!({ "eutraLocation": { "tai": tai, "ecgi": { "eutraCellId": "12" } } }),
            400,
        ),
        ("/ueContext/supi", Value::Null, 403),
        ("/ueContext/seafData/keyAmfHDerivationInd", json!(true), 403),
        ("/ueContext/seafData/keyAmf/keyVal", json!("c7"), 403),
        (
            "/ueContext/mmContextList/0/nasDownlinkCount",
            Value::Null,
            403,
        ),
        (
            "/ueContext/mmContextList/0/nasSecurityMode/integrityAlgorithm",
            json!("NIA0"),
            403,
        ),
    ] {
        cases.push((format!("{of}{member}"), value, status));
    }
    for (member, value, status) in cases {
        let (parent, name) = member.rsplit_once('/').expect("a pointer");
        let changed = with_body(&request, |body| {
            body.pointer_mut(parent).expect("there")[name] = value.clone();
        });
        let answer = rig.takes(&changed).await;
        assert_eq!(answer.status, status, "{member} = {value}");
    }
    for member in [
        "ueContext",
        "anType",
        "anN2ApId",
        "ranNodeId",
        "initialAmfName",
        "userLocation",
    ] {
        let changed = with_body(&request, |body| {
            let container = body["registrationCtxtContainer"].as_object_mut();
            container.expect("an object").remove(member);
        });
        let answer = rig.takes(&changed).await;
        assert_eq!(answer.status, 400, "{member}");
        let why = answer.http.content.unwrap_or_default();
        assert!(why.contains(member), "{why}");
    }
    let mut other_message = request.clone();
    other_message.http.parts[0].data = vec![0x7E, 0, 0x43].into();
    assert_eq!(rig.takes(&other_message).await.status, 403);
    let mut periodic = request.clone();
    let nas = guti_registration_request(crate::gmm_build::registration_type::PERIODIC_UPDATING, 7);
    periodic.http.parts[0].data = nas.into();
    assert_eq!(rig.takes(&periodic).await.status, 403);
    // Another gNB.
    seed_gnb_session_with_id(&rig.server, ASSOC, GNB + 1).await;
    assert_eq!(rig.takes(&request).await.status, 403);
    seed_gnb_session_with_id(&rig.server, ASSOC, GNB).await;
    // The switch is off.
    let switch = |on: bool| {
        let ctx = crate::context::amf_self();
        ctx.write()
            .unwrap_or_else(|e| e.into_inner())
            .inter_amf_handover = on;
    };
    switch(false);
    assert_eq!(rig.takes(&request).await.status, 403);
    switch(true);

    // The RAN UE NGAP ID belongs to another UE.
    let other = 3_274_082;
    rig.ue(other, &initial());
    assert_eq!(rig.takes(&request).await.status, 403);
    // The UE goes away itself.
    rig.server.ue_auth_state.with_mut(other, |s| {
        s.ran_ue_ngap_id = RAN + 1;
        s.amf_ue.supi = Some(supi(ue));
        let amf = crate::namf_server::handover_to_amf::TargetAmf {
            nf_instance_id: FIRST_AMF.into(),
            host: "127.0.0.1".into(),
            port: 1,
        };
        let away = crate::namf_server::handover_to_amf::HandoverAway::to(&amf);
        s.amf_ue.handover_away = Some(Box::new(away));
    });
    assert_eq!(rig.takes(&request).await.status, 403);
    assert_eq!(rig.ues_of(&supi(ue)), vec![other]);
    rig.forget(&[other]);
    assert!(rig.at_gnb().is_empty(), "the gNB got nothing");

    // It was good before the changes, also with an E-UTRA cell (#2690). An earlier registration of the UE here ends.
    rig.ue(other, &initial());
    rig.server.ue_auth_state.with_mut(other, |s| {
        s.ran_ue_ngap_id = RAN + 1;
        s.registered = true;
        s.amf_ue.supi = Some(supi(ue));
    });
    let in_eutra = with_body(&request, |body| {
        let cell = json!({ "plmnId": tai["plmnId"], "eutraCellId": "0000012" });
        body["registrationCtxtContainer"]["userLocation"] =
            json!({ "eutraLocation": { "tai": tai, "ecgi": cell } });
    });
    assert_eq!(rig.takes(&in_eutra).await.status, 204);
    let ids = rig.ues_of(&supi(ue));
    assert!(ids.len() == 1 && ids[0] != other, "{ids:?}");
    let cell = rig.server.ue_auth_state.get(ids[0]).expect("the UE");
    let cell = &cell.amf_ue.nr_cgi;
    assert!(cell.eutra && cell.cell_id == 0x12, "{cell:?}");
    rig.forget(&ids);
}

/// A mobility update of a UE that is registered here stays at the first AMF: the sessions of the
/// record here are not in what the first one has.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_update_of_a_ue_registered_here_is_refused_3274() {
    let (ue, held) = (3_274_083, 3_274_084);
    let mut rig = rig().await;
    let request = rig.a_request(ue, &update(ue as u32)).await;
    rig.is_the_other();
    rig.ue(held, &initial());
    rig.server.ue_auth_state.with_mut(held, |s| {
        s.ran_ue_ngap_id = RAN + 1;
        s.registered = true;
        s.amf_ue.supi = Some(supi(ue));
    });
    assert_eq!(rig.takes(&request).await.status, 403);
    assert_eq!(rig.ues_of(&supi(ue)), vec![held]);
    rig.forget(&[held]);
}

/// The NGAP task is too late: the answer says no, and the UE is not taken afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_ngap_task_takes_no_ue_3274() {
    let ue = 3_274_085;
    let mut rig = rig().await;
    let mut request = rig.a_request(ue, &initial()).await;
    rig.is_the_other();
    request.oauth2_subject = Some(FIRST_AMF.to_string());
    let nrf = format!("http://127.0.0.1:{}", rig.port);
    let started = Instant::now();
    let answer = notified_in(&request, Some(&nrf), false, false).await;
    assert_eq!(answer.status, 403);
    assert!(started.elapsed() < Duration::from_secs(3));
    rig.server.process_reallocations().await;
    assert!(rig.ues_of(&supi(ue)).is_empty());
    assert!(rig.at_gnb().is_empty());
}

/// The keys of the UE are not kept with its context.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_context_is_kept_without_the_keys_3274() {
    let ue = 3_274_088;
    let mut rig = rig().await;
    let mut request = rig.a_request(ue, &initial()).await;
    rig.is_the_other();
    request.oauth2_subject = Some(FIRST_AMF.to_string());
    let nrf = format!("http://127.0.0.1:{}", rig.port);
    let taken = async {
        let started = Instant::now();
        loop {
            assert!(started.elapsed() < WAIT, "the NGAP task is not asked");
            if let Some((received, _)) = amf_reallocation::take_asked().pop() {
                return received.ue_context;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let (answer, context) = tokio::join!(notified_in(&request, Some(&nrf), false, false), taken);
    // The NGAP task has dropped the question.
    assert_eq!(answer.status, 403);
    assert_eq!(context["supi"], json!(supi(ue)));
    assert_eq!(context.get("seafData"), None);
}

/// A registration that the other AMF refuses to the UE: the first message is a DOWNLINK NAS
/// TRANSPORT then, and has the name of the first AMF too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reject_of_the_other_amf_names_the_first_one_3274() {
    let ue = 3_274_086;
    let mut rig = rig().await;
    let request = rig.a_request(ue, &initial()).await;
    // Neither SST 1 nor SST 3, and the NSSF's answer is not in the container.
    rig.slices.take();
    rig.slices = Some(Serves::set(&[SNssai { sst: 9, sd: None }]));
    rig.peers().nssf = None;
    let request = with_body(&request, |body| {
        let container = body["registrationCtxtContainer"].as_object_mut();
        container.expect("an object").remove("allowedNssai");
    });
    assert_eq!(rig.takes(&request).await.status, 204);
    let sent = rig.at_gnb();
    let Sent::DownlinkNas { nas_pdu, .. } = decode_sent(&sent[0]) else {
        panic!("a DOWNLINK NAS TRANSPORT: {sent:02x?}");
    };
    assert_eq!(nas_pdu[9], message_type::REGISTRATION_REJECT);
    assert_eq!(old_amf_of(&sent[0]), Some((2, 0, "AMF".to_string())));
    assert!(sent[1..].iter().all(|pdu| old_amf_of(pdu).is_none()));
    assert!(rig.passed_on().len() == 1, "it is not passed on again");
    let ids = rig.ues_of(&supi(ue));
    rig.forget(&ids);
}

/// Neither the keys nor the SUPI are in the log at info or above.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reallocation_logs_no_key_3274() {
    nextgcore_core::test_log::init();
    let ue = 3_274_087;
    let mut rig = rig().await;
    let keys = nextgcore_core::test_log::watch("c7".repeat(32));
    let named = nextgcore_core::test_log::watch(supi(ue));
    let request = rig.a_request(ue, &initial()).await;
    rig.is_the_other();
    let broken = with_body(&request, |body| {
        body["registrationCtxtContainer"]["ueContext"]["mmContextList"] = json!([]);
    });
    assert_eq!(rig.takes(&broken).await.status, 403);
    assert_eq!(rig.takes(&request).await.status, 204);
    assert_eq!(keys.records(), Vec::<String>::new());
    let is_of_this = |line: &String| line.contains("reallocation");
    let shown: Vec<String> = named.records().into_iter().filter(is_of_this).collect();
    assert_eq!(shown, Vec::<String>::new());
    let ids = rig.ues_of(&supi(ue));
    rig.forget(&ids);

    // Nor is the token of the `callbackUri`, whatever goes wrong.
    let token = CALLBACK.rsplit('/').next().expect("a token");
    let of_token = nextgcore_core::test_log::watch(format!("/{token}"));
    let warned = nextgcore_core::test_log::watch("leaves open what became");
    let down = nextgcore_sbi::test_support::down_port().port();
    let port = rig.port;
    rig.slices.take();
    rig.slices = Some(Serves::set(&[S1]));
    for (n, (does, port)) in (1u64..).zip([
        (Does::Answers(403), port),
        (Does::Answers(204), down),
        (Does::Answers(500), port),
        (Does::Nothing, port),
    ]) {
        rig.server.silent_amfs = Default::default();
        rig.peers().amf = does;
        rig.peers().nrf = Ok(vec![amf(OTHER_AMF, port)]);
        rig.registers(ue + 20 + n, &initial()).await;
        rig.forget(&[ue + 20 + n]);
    }
    assert!(warned.records().len() >= 2);
    let shown = |line: &String| ["INFO", "WARN", "ERROR"].iter().any(|l| line.contains(l));
    let shown: Vec<String> = of_token.records().into_iter().filter(shown).collect();
    assert_eq!(shown, Vec::<String>::new());
}

/// The two other notifications of an AMF with a token client (#4086).
async fn notifies_without_a_token(port: u16) {
    let uri = |path: &str| format!("https://127.0.0.1:{port}/namf-callback/v1/{path}");
    let done = uri("1/x");
    let done = crate::namf_server::inter_amf_handover::notify_completed(&done, "1", &[2]).await;
    assert_eq!(done, Ok(()));
    {
        let ctx = crate::context::amf_self();
        let mut ctx = ctx.write().expect("the context");
        ctx.served_guami = vec![Default::default()];
        assert!(
            ctx.amf_status_subscription_add(crate::context::AmfStatusSubscription {
                subscription_id: "4086".to_string(),
                amf_status_uri: uri("status"),
                guami_list: Vec::new(),
                owner: None,
            })
        );
    }
    // This one takes an SCP, and the one of this test is there to see that nothing else does.
    std::env::remove_var("NEXTGCORE_SBI_SCP");
    crate::sbi_path::notify_amf_status_change("AMF_UNAVAILABLE").await;
}

/// In the `production` profile: over TLS to the instance `id`, whose certificate is `right` in
/// `dir`, and without an access token, which no NRF issues for a callback. `departure_tests`
/// runs it with its certificates.
pub(super) async fn passes_on_in_production(dir: &std::path::Path, id: &str) {
    use crate::namf_server::amf_reallocation::{Passed, PassedOn, PassedWith};
    let nrf = nextgcore_sbi::test_support::down_port();
    let nrf = format!("https://127.0.0.1:{}", nrf.port());
    assert!(crate::OAUTH2_CLIENT
        .set(Some(crate::amf_oauth2_client(&nrf)))
        .is_ok());
    let file = |name: String| dir.join(name).to_string_lossy().into_owned();
    let mut ue = AmfUe::new(1, 1);
    ue.supi = Some(supi(1));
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
            .with_tls(file(format!("{name}.key")), file(format!("{name}.crt")));
        let config = nextgcore_sbi::server::SbiServerConfig {
            verify_client: true,
            verify_client_cacert: Some(file("ca.crt".into())),
            ..config
        };
        let there = nextgcore_sbi::server::SbiServer::on_listener(config, listener);
        let handler = move |request: SbiRequest| {
            sink.lock().expect("sink").push(request);
            async { SbiResponse::no_content() }
        };
        there.start(handler).await.expect("it starts");
        let amf = crate::namf_server::handover_to_amf::TargetAmf {
            nf_instance_id: id.to_string(),
            host: "127.0.0.1".to_string(),
            port: addr.port(),
        };
        let with = PassedWith {
            registration_request: &initial(),
            ran_ue_ngap_id: RAN,
            ran_node: json!({}),
            nssf: &Default::default(),
            from_old_amf: None,
        };
        let passed = Passed::new(amf, CALLBACK, &ue, &with).expect("a request");
        let outcome = passed.send().await;
        if is_right {
            notifies_without_a_token(addr.port()).await;
        }
        let got = got.lock().expect("got");
        if is_right {
            assert_eq!(got.len(), 3);
            for request in &*got {
                assert_eq!(request.http.get_header("Authorization"), None);
            }
            assert_eq!(outcome, PassedOn::Taken);
            assert!(got[0].peer_cert_nf_instance_id.is_some());
        } else {
            assert!(
                matches!(outcome, PassedOn::NotSent(_)),
                "{name}: {outcome:?}"
            );
            assert!(got.is_empty(), "{name}");
        }
    }
}
