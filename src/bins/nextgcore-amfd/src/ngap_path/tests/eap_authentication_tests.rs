//! #2816: EAP-AKA' (TS 33.501 §6.1.3.1). The AMF passes the EAP packets between the UE
//! and the AUSF on, and takes the KSEAF of the result.
//!
//! `the_real_ausf` tests run against the request handler of nextgcore-ausfd. The UE's side
//! is written here from RFC 9048 and TS 33.501 Annex A, not taken from the AUSF. The other
//! tests have a stand-in AUSF that answers what a test tells it to.

use super::connection_end_tests::{end, peers, rig, uplink, ASSOC};
use super::handler_tests::Sent;
use super::integrity_failure_tests::protect_uplink;
use super::no_security_context_tests::{identity_response, IMEISV};
use super::plain_5gmm_gate_tests::{authentication_response as res_star, security_mode_complete};
use super::unconfirmed_identity_tests::{as_itself, naming, Rig};
use super::*;
use crate::ngap_path::eap_authentication::MAX_EAP_REQUESTS;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use nextgcore_nas::fiveg::message::{
    parse_5gmm_message, AuthenticationReject, AuthenticationRequest, FiveGmmMessage,
    SecurityModeCommand,
};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU16, Ordering};

pub(super) type Requests = Arc<std::sync::Mutex<Vec<(String, Value)>>>;

/// Serve `answer` at a port of its own.
pub(super) async fn serve<F, A>(answer: F) -> (SbiServer, u16)
where
    F: Fn(SbiRequest) -> A + Send + Sync + 'static,
    A: std::future::Future<Output = SbiResponse> + Send + 'static,
{
    let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
    server.start(answer).await.expect("stand-in starts");
    for _ in 0..200 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    (server, addr.port())
}

fn body_of(request: &SbiRequest) -> Value {
    let content = request.http.content.as_deref().unwrap_or("");
    serde_json::from_str(content).unwrap_or(Value::Null)
}

// ---------------------------------------------------------------------------
// The stand-in AUSF
// ---------------------------------------------------------------------------

/// Of each 5G AKA authentication it starts.
const AKA_LOCATION: &str = "http://127.0.0.1/nausf-auth/v1/ue-authentications/aka-1";

pub(super) struct Ausf {
    /// The URI and the body of each request.
    asked: Requests,
    answers: Arc<std::sync::Mutex<VecDeque<(u16, Value)>>>,
    /// The URI of each DELETE, which `removal` is the answer to.
    removed: Arc<std::sync::Mutex<Vec<String>>>,
    pub(super) removal: Arc<AtomicU16>,
    /// It answers while nobody holds this.
    pub(super) gate: Arc<tokio::sync::Mutex<()>>,
    port: u16,
    _server: SbiServer,
}

impl Ausf {
    /// The AUSF of `rig` from now on, which gives `answers` in their order.
    pub(super) async fn of(_rig: &Rig, answers: Vec<(u16, Value)>) -> Self {
        let asked = Requests::default();
        let answers = Arc::new(std::sync::Mutex::new(VecDeque::from(answers)));
        let gate = Arc::new(tokio::sync::Mutex::new(()));
        let held = Arc::clone(&gate);
        let (sink, queue) = (Arc::clone(&asked), Arc::clone(&answers));
        let removed = Arc::<std::sync::Mutex<Vec<String>>>::default();
        let removal = Arc::new(AtomicU16::new(204));
        let (removals, status) = (Arc::clone(&removed), Arc::clone(&removal));
        let (server, port) = serve(move |request| {
            let answer = if request.header.method == "DELETE" {
                assert_eq!(request.http.content.as_deref().unwrap_or(""), "");
                let uri = request.header.uri.clone();
                removals.lock().expect("removals").push(uri);
                Some((status.load(Ordering::SeqCst), Value::Null))
            } else {
                let asked = (request.header.uri.clone(), body_of(&request));
                sink.lock().expect("sink").push(asked);
                queue.lock().expect("queue").pop_front()
            };
            let gate = Arc::clone(&held);
            async move {
                let (status, body) = answer.unwrap_or((500, Value::Null));
                drop(gate.lock().await);
                let answer = SbiResponse::with_status(status);
                let answer = match body["authType"].as_str() {
                    Some("5G_AKA") => answer.with_header("Location", AKA_LOCATION),
                    _ => answer,
                };
                answer.with_body(body.to_string(), "application/json")
            }
        })
        .await;
        // `Rig` holds the lock of this variable, and removes it.
        std::env::set_var("AUSF_SBI_PORT", port.to_string());
        Self {
            asked,
            answers,
            removed,
            removal,
            gate,
            port,
            _server: server,
        }
    }

    pub(super) fn then(&self, answers: Vec<(u16, Value)>) {
        self.answers.lock().expect("queue").extend(answers);
    }

    pub(super) fn asked(&self) -> Vec<(String, Value)> {
        std::mem::take(&mut *self.asked.lock().expect("asked"))
    }

    /// The authentication results removed since the last call: `n`, or more.
    pub(super) async fn removed(&self, n: usize) -> Vec<String> {
        for _ in 0..500 {
            if self.removed.lock().expect("removed").len() >= n {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // A window for one too many.
        tokio::time::sleep(Duration::from_millis(100)).await;
        std::mem::take(&mut *self.removed.lock().expect("removed"))
    }
}

pub(super) fn eap(code: u8, identifier: u8, data: &[u8]) -> Vec<u8> {
    let mut packet = vec![code, identifier];
    packet.extend_from_slice(&(4 + data.len() as u16).to_be_bytes());
    packet.extend_from_slice(data);
    packet
}

/// Octets that look like the IEIs of a RES* and of an EAP message.
pub(super) const DATA: [u8; 20] = [
    0x32, 0x01, 0x2D, 0x10, 0x78, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14,
];

fn eap_link(id: &str) -> Value {
    json!({ "eap-session": { "href": format!("/nausf-auth/v1/ue-authentications/{id}/eap-session") } })
}

/// The answer that starts an EAP session with EAP-Request `identifier`.
pub(super) fn starts(identifier: u8) -> (u16, Value) {
    let context = json!({
        "authType": "EAP_AKA_PRIME",
        "5gAuthData": STANDARD.encode(eap(1, identifier, &DATA)),
        "_links": eap_link("ctx-1"),
        "servingNetworkName": SNN,
    });
    (201, context)
}

pub(super) fn goes_on(identifier: u8) -> (u16, Value) {
    let payload = STANDARD.encode(eap(1, identifier, &DATA));
    (
        200,
        json!({ "eapPayload": payload, "_links": eap_link("ctx-1") }),
    )
}

pub(super) fn succeeds(identifier: u8) -> (u16, Value) {
    let answer = json!({
        "authResult": "AUTHENTICATION_SUCCESS",
        "eapPayload": STANDARD.encode(eap(3, identifier, &[])),
        "kSeaf": "77".repeat(32),
    });
    (200, answer)
}

pub(super) fn fails(identifier: u8) -> (u16, Value) {
    let answer = json!({
        "authResult": "AUTHENTICATION_FAILURE",
        "eapPayload": STANDARD.encode(eap(4, identifier, &[])),
    });
    (200, answer)
}

/// `answer` with `changes` to its members; null takes one away.
pub(super) fn with(answer: (u16, Value), changes: Value) -> (u16, Value) {
    let (status, mut body) = answer;
    let members = body.as_object_mut().expect("an object");
    for (name, value) in changes.as_object().expect("changes") {
        members.remove(name);
        if !value.is_null() {
            members.insert(name.clone(), value.clone());
        }
    }
    (status, body)
}

// ---------------------------------------------------------------------------
// The NAS messages
// ---------------------------------------------------------------------------

/// An AUTHENTICATION RESPONSE with `packet` in the EAP message IE (TLV-E, IEI 0x78).
pub(super) fn eap_answer(packet: &[u8]) -> Vec<u8> {
    let mut nas = vec![0x7E, 0x00, message_type::AUTHENTICATION_RESPONSE, 0x78];
    nas.extend_from_slice(&(packet.len() as u16).to_be_bytes());
    nas.extend_from_slice(packet);
    nas
}

pub(super) fn authentication_failure(cause: u8) -> Vec<u8> {
    vec![0x7E, 0x00, message_type::AUTHENTICATION_FAILURE, cause]
}

fn parsed(nas: &[u8]) -> FiveGmmMessage {
    parse_5gmm_message(&mut bytes::Bytes::copy_from_slice(nas)).expect("a 5GMM message")
}

/// The NAS messages sent since the last call.
fn downlinks(rig: &mut Rig) -> Vec<Vec<u8>> {
    let nas = |s| match s {
        Sent::DownlinkNas { nas_pdu, .. } => Some(nas_pdu),
        _ => None,
    };
    rig.sent().into_iter().filter_map(nas).collect()
}

fn the_downlink(rig: &mut Rig, what: &str) -> Vec<u8> {
    let sent = downlinks(rig);
    assert_eq!(sent.len(), 1, "{what}: one message: {sent:02x?}");
    sent.into_iter().next().unwrap_or_default()
}

fn the_request(rig: &mut Rig, what: &str) -> AuthenticationRequest {
    match parsed(&the_downlink(rig, what)) {
        FiveGmmMessage::AuthenticationRequest(request) => request,
        other => panic!("{what}: an AUTHENTICATION REQUEST: {other:?}"),
    }
}

/// The SECURITY MODE COMMAND sent, and it as it was protected.
fn the_command(rig: &mut Rig, what: &str) -> (SecurityModeCommand, Vec<u8>) {
    let nas = the_downlink(rig, what);
    assert_eq!(
        nas[1],
        security_header::INTEGRITY_PROTECTED_WITH_NEW_5G_NAS_SECURITY_CONTEXT,
        "{what}: {nas:02x?}"
    );
    match parsed(&nas[7..]) {
        FiveGmmMessage::SecurityModeCommand(command) => (command, nas),
        other => panic!("{what}: a SECURITY MODE COMMAND: {other:?}"),
    }
}

fn t3560_runs(rig: &Rig, id: u64) -> bool {
    rig.server
        .ue_auth_state
        .get(id)
        .and_then(|s| s.retx.as_ref().map(|r| r.timer))
        == Some(NasProcTimer::T3560)
}

/// The cause of the REGISTRATION REJECT that is all that was sent.
fn the_reject_cause(rig: &mut Rig, what: &str) -> u8 {
    let nas = the_downlink(rig, what);
    assert_eq!(nas[..3], [0x7E, 0x00, message_type::REGISTRATION_REJECT]);
    nas[3]
}

// ---------------------------------------------------------------------------
// The UE's side of EAP-AKA'
// ---------------------------------------------------------------------------

const K: [u8; 16] = [0x46; 16];
const OPC: [u8; 16] = [0xE8; 16];
/// Of the PLMN of the cell.
const SNN: &str = "5G:mnc001.mcc001.3gppnetwork.org";

fn hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    use hmac::{Hmac, Mac};
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(key).expect("any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// The KDF of TS 33.220 §B.2.0.
fn kdf(key: &[u8], fc: u8, parameters: &[&[u8]]) -> [u8; 32] {
    let mut s = vec![fc];
    for p in parameters {
        s.extend_from_slice(p);
        s.extend_from_slice(&(p.len() as u16).to_be_bytes());
    }
    hmac(key, &s)
}

/// What a UE has derived from a challenge.
struct UeKeys {
    res: [u8; 8],
    k_aut: Vec<u8>,
    emsk: Vec<u8>,
}

/// Attribute `kind` of an EAP-AKA' packet, without its type and length.
fn attribute(packet: &[u8], kind: u8) -> &[u8] {
    let mut rest = &packet[8..];
    while let [t, words, ..] = *rest {
        let length = usize::from(words) * 4;
        if t == kind {
            return &rest[2..length];
        }
        rest = &rest[length..];
    }
    panic!("no attribute {kind}: {packet:02x?}")
}

const AT_RAND: u8 = 1;
const AT_AUTN: u8 = 2;
const AT_RES: u8 = 3;
const AT_AUTS: u8 = 4;
const AT_MAC: u8 = 11;

/// The UE gets the EAP-Request/AKA'-Challenge: its keys, with the AT_MAC of the network
/// verified (RFC 9048 §3.3, §3.4).
fn ue_keys(challenge: &[u8], imsi: &str) -> UeKeys {
    assert_eq!(
        challenge[4..6],
        [50, 1],
        "EAP-AKA', Challenge: {challenge:02x?}"
    );
    let rand: [u8; 16] = attribute(challenge, AT_RAND)[2..].try_into().expect("RAND");
    let autn = &attribute(challenge, AT_AUTN)[2..];
    let (res, ck, ik, ..) =
        nextgcore_crypt::milenage::milenage_f2345(&OPC, &K, &rand).expect("Milenage");
    let ck_ik = kdf(&[ck, ik].concat(), 0x20, &[SNN.as_bytes(), &autn[..6]]);
    let (ck_prime, ik_prime) = ck_ik.split_at(16);
    // MK = PRF'(IK'|CK', "EAP-AKA'"|Identity): K_encr 16, K_aut 32, K_re 32, MSK 64, EMSK 64.
    let key = [ik_prime, ck_prime].concat();
    let s = format!("EAP-AKA'{imsi}").into_bytes();
    let (mut mk, mut t) = (Vec::new(), Vec::new());
    for n in 1u8..=7 {
        t = hmac(&key, &[t.as_slice(), &s, &[n]].concat()).to_vec();
        mk.extend_from_slice(&t);
    }
    let keys = UeKeys {
        res,
        k_aut: mk[16..48].to_vec(),
        emsk: mk[144..208].to_vec(),
    };
    let received = &attribute(challenge, AT_MAC)[2..];
    let mut zeroed = challenge.to_vec();
    let at = zeroed
        .windows(16)
        .position(|w| w == received)
        .expect("the MAC");
    zeroed[at..at + 16].fill(0);
    assert_eq!(&hmac(&keys.k_aut, &zeroed)[..16], received, "AT_MAC");
    keys
}

/// The EAP-Response/AKA'-Challenge with `res`.
fn challenge_response(identifier: u8, keys: &UeKeys, res: &[u8; 8]) -> Vec<u8> {
    let mut data = vec![50, 1, 0, 0, AT_RES, 3, 0, 64];
    data.extend_from_slice(res);
    data.extend_from_slice(&[AT_MAC, 5, 0, 0]);
    data.extend_from_slice(&[0; 16]);
    let mut packet = eap(2, identifier, &data);
    let mac = hmac(&keys.k_aut, &packet);
    let at = packet.len() - 16;
    packet[at..].copy_from_slice(&mac[..16]);
    packet
}

/// The 5G NAS security context of the UE after the SECURITY MODE COMMAND `command`: its
/// own keys, which verify the MAC of the command (TS 33.501 Annex A.2 to A.8).
fn ue_context(keys: &UeKeys, imsi: &str, command: &[u8]) -> AmfUe {
    let kseaf = kdf(&keys.emsk[..32], 0x6C, &[SNN.as_bytes()]);
    let kamf = kdf(&kseaf, 0x6D, &[imsi.as_bytes(), &[0, 0]]);
    let algorithms = command[10];
    let nas_key = |kind: u8, algorithm: u8| -> [u8; 16] {
        kdf(&kamf, 0x69, &[&[kind], &[algorithm]])[16..]
            .try_into()
            .expect("16 octets")
    };
    let mut ue = UeNasContext::new(0, 0, ASSOC, false).amf_ue;
    ue.access_type = ACCESS_TYPE_3GPP;
    ue.selected_enc_algorithm = algorithms >> 4;
    ue.selected_int_algorithm = algorithms & 0x0F;
    ue.knas_enc = nas_key(1, algorithms >> 4);
    ue.knas_int = nas_key(2, algorithms & 0x0F);
    let mac = nas_security::nas_mac_calculate(
        ue.selected_int_algorithm,
        &ue.knas_int,
        0,
        ue.access_type,
        nas_security::direction::DOWNLINK,
        &command[6..],
    );
    assert_eq!(
        mac,
        command[2..6],
        "the UE accepts the SECURITY MODE COMMAND"
    );
    ue
}

// ---------------------------------------------------------------------------
// With the real AUSF
// ---------------------------------------------------------------------------

/// The UDM of the AUSF: EAP-AKA' vectors of [`K`] for the subscriber `imsi`.
async fn udm(imsi: String) -> (SbiServer, u16, Requests) {
    let asked = Requests::default();
    let sink = Arc::clone(&asked);
    let (server, port) = serve(move |request| {
        let (uri, body) = (request.header.uri.clone(), body_of(&request));
        let imsi = imsi.clone();
        let mut seen = sink.lock().expect("sink");
        seen.push((uri.clone(), body.clone()));
        let sqn = [0, 0, 0, 0, seen.len() as u8, 0x20];
        async move {
            if uri.ends_with("/auth-events") {
                return SbiResponse::with_status(201).with_header("Location", format!("{uri}/e1"));
            }
            if !uri.contains("generate-auth-data") {
                return SbiResponse::with_status(204);
            }
            let mut rand = [0x3C; 16];
            rand[0] = sqn[4];
            let (autn, ik, ck, _, res) =
                nextgcore_crypt::milenage::milenage_generate(&OPC, &[0x80, 0], &K, &sqn, &rand)
                    .expect("Milenage");
            let snn = body["servingNetworkName"].as_str().unwrap_or("");
            let keys = kdf(&[ck, ik].concat(), 0x20, &[snn.as_bytes(), &autn[..6]]);
            let answer = json!({
                "authType": "EAP_AKA_PRIME",
                "authenticationVector": {
                    "avType": "EAP_AKA_PRIME",
                    "rand": hex::encode(rand),
                    "autn": hex::encode(autn),
                    "xres": hex::encode(res),
                    "ckPrime": hex::encode(&keys[..16]),
                    "ikPrime": hex::encode(&keys[16..]),
                },
                "supi": format!("imsi-{imsi}"),
            });
            SbiResponse::with_status(200).with_body(answer.to_string(), "application/json")
        }
    })
    .await;
    (server, port, asked)
}

/// The IMSI digits of [`as_itself`]`(n)`.
fn imsi_of(n: u8) -> String {
    format!("9997000002373{n:02}")
}

/// A UE registers by EAP-AKA' with the AUSF of this project. Its SQN is not in range at
/// first, so the first answer is a synchronisation failure, inside EAP. The keys the UE
/// derives itself protect the rest of the registration.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_registers_with_the_real_ausf() {
    let mut rig = rig().await;
    let n = 61;
    let imsi = imsi_of(n);
    let (_udm, udm_port, asked) = udm(imsi.clone()).await;
    std::env::set_var("UDM_SBI_PORT", udm_port.to_string());
    nextgcore_ausfd::ausf_context_init(64);
    let (_ausf, port) = serve(nextgcore_ausfd::app::ausf_sbi_request_handler).await;
    std::env::set_var("AUSF_SBI_PORT", port.to_string());

    let (id, ran) = rig.connect(ASSOC, 2816, as_itself(n)).await;
    let first = the_request(&mut rig, "the REGISTRATION REQUEST");
    let challenge = first.eap_message.clone().expect("an EAP-Request").data;
    ue_keys(&challenge, &imsi);

    // EAP-Response/AKA'-Synchronization-Failure with AT_AUTS.
    let auts = [0xA5u8; 14];
    let failure = [&[50, 4, 0, 0, AT_AUTS, 4][..], &auts].concat();
    let failure = eap(2, challenge[1], &failure);
    uplink(&mut rig.server, id, ran, &eap_answer(&failure)).await;
    let second = the_request(&mut rig, "the synchronisation failure");
    assert_eq!((&second.ngksi, &second.abba), (&first.ngksi, &first.abba));
    let again = second.eap_message.expect("an EAP-Request").data;
    assert_ne!(
        attribute(&again, AT_RAND),
        attribute(&challenge, AT_RAND),
        "a new challenge"
    );
    let resynchronised = asked.lock().expect("asked").iter().any(|(uri, body)| {
        uri.contains("generate-auth-data")
            && body["resynchronizationInfo"]["auts"] == json!(hex::encode(auts))
    });
    assert!(resynchronised, "the UDM got the AUTS of the UE");

    let keys = ue_keys(&again, &imsi);
    let answer = challenge_response(again[1], &keys, &keys.res);
    uplink(&mut rig.server, id, ran, &eap_answer(&answer)).await;
    let (command, nas) = the_command(&mut rig, "the right RES");
    let success = command.eap_message.expect("the EAP-Success").data;
    assert_eq!(success, eap(3, again[1], &[]));
    assert_eq!(command.abba.expect("ABBA").contents, vec![0, 0]);
    assert_eq!(command.ngksi, first.ngksi);
    let ue = ue_context(&keys, &imsi, &nas);
    let (_nf, _, _) = peers(&mut rig, "nothing").await;

    uplink(&mut rig.server, id, ran, &security_mode_complete(&ue)).await;
    let imeisv = protect_uplink(
        &ue,
        &identity_response(&IMEISV),
        security_header::INTEGRITY_PROTECTED_AND_CIPHERED,
        1,
    );
    uplink(&mut rig.server, id, ran, &imeisv).await;
    let s = rig.server.ue_auth_state.get(id).expect("the UE");
    assert!(s.registration_accept_sent, "REGISTRATION ACCEPT");
    assert_eq!(s.amf_ue.supi, Some(format!("imsi-{imsi}")));

    // The AUSF has the UDM remove the result when the UE has deregistered (#3162).
    let removals = || {
        let asked = asked.lock().expect("asked");
        let removal = |body: &Value| body["authRemovalInd"] == json!(true);
        asked.iter().filter(|(_, body)| removal(body)).count()
    };
    assert_eq!(removals(), 0);
    let request = protect_uplink(
        &ue,
        &super::handler_tests::switch_off_deregistration_request(),
        security_header::INTEGRITY_PROTECTED_AND_CIPHERED,
        2,
    );
    uplink(&mut rig.server, id, ran, &request).await;
    assert!(!rig.server.ue_auth_state.contains(id));
    let started = Instant::now();
    while removals() == 0 {
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the UDM is told"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// A wrong RES: the AUSF's EAP-Failure in an AUTHENTICATION REJECT, and the UE is released.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wrong_res_fails_at_the_real_ausf() {
    let mut rig = rig().await;
    let n = 62;
    let imsi = imsi_of(n);
    let (_udm, udm_port, _) = udm(imsi.clone()).await;
    std::env::set_var("UDM_SBI_PORT", udm_port.to_string());
    nextgcore_ausfd::ausf_context_init(64);
    let (_ausf, port) = serve(nextgcore_ausfd::app::ausf_sbi_request_handler).await;
    std::env::set_var("AUSF_SBI_PORT", port.to_string());

    let (id, ran) = rig.connect(ASSOC, 2817, as_itself(n)).await;
    let request = the_request(&mut rig, "the REGISTRATION REQUEST");
    let challenge = request.eap_message.expect("an EAP-Request").data;
    let keys = ue_keys(&challenge, &imsi);
    let answer = challenge_response(challenge[1], &keys, &[0xFF; 8]);
    uplink(&mut rig.server, id, ran, &eap_answer(&answer)).await;
    let nas = the_downlink(&mut rig, "the wrong RES");
    let FiveGmmMessage::AuthenticationReject(AuthenticationReject { eap_message }) = parsed(&nas)
    else {
        panic!("an AUTHENTICATION REJECT: {nas:02x?}");
    };
    assert_eq!(
        eap_message.expect("the EAP-Failure").data,
        eap(4, challenge[1], &[])
    );
    assert!(!rig.server.ue_auth_state.contains(id));
}

// ---------------------------------------------------------------------------
// With the stand-in AUSF
// ---------------------------------------------------------------------------

/// Each EAP packet goes on as it is, to the AUSF that has the session, whatever authority
/// its links name. All requests of one authentication have one ngKSI and one ABBA, and run
/// under T3560.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_eap_packets_pass_unchanged() {
    let mut rig = rig().await;
    let other = Ausf::of(&rig, vec![]).await;
    let foreign = |id: &str| {
        let port = other.port;
        let href =
            format!("http://127.0.0.1:{port}/nausf-auth/v1/ue-authentications/{id}/eap-session");
        json!({ "eap-session": [{ "href": href }] })
    };
    let second = with(goes_on(8), json!({ "_links": foreign("ctx-2") }));
    let answers = vec![
        with(starts(7), json!({ "_links": foreign("ctx-1") })),
        second,
        succeeds(8),
    ];
    let ausf = Ausf::of(&rig, answers).await;

    let (id, ran) = rig.connect(ASSOC, 2820, as_itself(63)).await;
    let first = the_request(&mut rig, "the REGISTRATION REQUEST");
    assert_eq!(
        first.eap_message.expect("an EAP-Request").data,
        eap(1, 7, &DATA)
    );
    assert_eq!((first.rand, first.autn), (None, None), "5G-AKA only");
    assert_eq!(first.abba.contents, vec![0, 0]);
    assert!(t3560_runs(&rig, id));
    // Another AUSF is found from now on: the session is not there.
    std::env::set_var("AUSF_SBI_PORT", other.port.to_string());

    // With padding after the length of the packet (RFC 3748 §4.1).
    let answer = [eap(2, 7, &DATA), vec![0; 3]].concat();
    uplink(&mut rig.server, id, ran, &eap_answer(&answer)).await;
    let next = the_request(&mut rig, "the first EAP-Response");
    assert_eq!(
        next.eap_message.expect("an EAP-Request").data,
        eap(1, 8, &DATA)
    );
    assert_eq!((next.ngksi, next.abba), (first.ngksi, first.abba));
    assert!(t3560_runs(&rig, id));

    uplink(&mut rig.server, id, ran, &eap_answer(&eap(2, 8, &DATA))).await;
    let (command, _) = the_command(&mut rig, "the second EAP-Response");
    let success = command.eap_message.expect("the EAP-Success").data;
    assert_eq!(success, eap(3, 8, &[]));
    assert_eq!(command.ngksi, first.ngksi);

    let asked = ausf.asked();
    let path = |id: &str| format!("/nausf-auth/v1/ue-authentications/{id}/eap-session");
    assert!(
        asked[1].0.ends_with(&path("ctx-1")) && asked[2].0.ends_with(&path("ctx-2")),
        "{asked:?}"
    );
    assert_eq!(asked[1].1, json!({ "eapPayload": STANDARD.encode(answer) }));
    assert_eq!(asked.len(), 3);
    assert!(other.asked().is_empty(), "nothing goes to another AUSF");

    // The authentication is over: another answer changes nothing.
    for late in [eap_answer(&eap(2, 8, &DATA)), res_star()] {
        uplink(&mut rig.server, id, ran, &late).await;
    }
    uplink(&mut rig.server, id, ran, &authentication_failure(71)).await;
    assert_eq!(rig.sent(), vec![]);
    assert!(ausf.asked().is_empty() && t3560_runs(&rig, id));
    rig.server.forget_ue(id);
}

/// What does not answer the outstanding EAP-Request is discarded, and T3560 goes on. The
/// UE's own answer counts after it. One without any EAP message goes to the AUSF as such.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_answers_no_eap_request_is_discarded() {
    let mut rig = rig().await;
    let ausf = Ausf::of(&rig, vec![starts(7)]).await;
    let (id, ran) = rig.connect(ASSOC, 2821, as_itself(64)).await;
    the_request(&mut rig, "the REGISTRATION REQUEST");
    ausf.asked();
    let mut both = res_star();
    both.extend_from_slice(&eap_answer(&eap(2, 7, &DATA))[3..]);
    let mut longer = eap(2, 7, &DATA);
    longer[3] += 1;
    let cases = [
        ("another identifier", eap_answer(&eap(2, 6, &DATA))),
        ("an EAP-Request", eap_answer(&eap(1, 7, &DATA))),
        ("an EAP-Success", eap_answer(&eap(3, 7, &[]))),
        ("a length beyond its end", eap_answer(&longer)),
        ("no whole header", eap_answer(&[2, 7, 0])),
        ("too long", eap_answer(&eap(2, 7, &[0; 1497]))),
        ("a RES*", res_star()),
        ("a RES* and an EAP message", both),
        ("a MAC failure", authentication_failure(20)),
        ("a synch failure", authentication_failure(21)),
    ];
    for (what, nas) in cases {
        uplink(&mut rig.server, id, ran, &nas).await;
        assert_eq!(rig.sent(), vec![], "{what}");
        assert!(ausf.asked().is_empty(), "{what}");
        assert!(t3560_runs(&rig, id), "{what}");
        let s = rig.server.ue_auth_state.get(id).expect("the UE");
        assert_eq!(s.procedure.failures, 0, "{what}");
    }

    ausf.then(vec![fails(7)]);
    let empty = [0x7E, 0x00, message_type::AUTHENTICATION_RESPONSE];
    uplink(&mut rig.server, id, ran, &empty).await;
    let asked = ausf.asked();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].1, json!({ "eapPayload": null }));
    let nas = the_downlink(&mut rig, "no EAP message");
    assert_eq!(nas[2], message_type::AUTHENTICATION_REJECT);
}

/// An EAP message answers nothing in 5G-AKA, and no RES* is read from its octets.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_eap_message_in_5g_aka_is_discarded() {
    let mut rig = rig().await;
    let (id, ran) = rig.connect(ASSOC, 2822, as_itself(65)).await;
    let request = the_request(&mut rig, "the REGISTRATION REQUEST");
    assert!(request.rand.is_some() && request.eap_message.is_none());
    let mut data = vec![0x32, 0x01, 0x2D, 0x10];
    data.extend_from_slice(&[0xFF; 16]);
    let alone = eap_answer(&eap(2, 7, &data));
    let mut with_res_star = res_star();
    with_res_star[5] ^= 0xFF;
    with_res_star.extend_from_slice(&alone[3..]);
    for nas in [alone, with_res_star] {
        uplink(&mut rig.server, id, ran, &nas).await;
        assert_eq!(rig.sent(), vec![]);
        assert!(t3560_runs(&rig, id));
    }
    uplink(&mut rig.server, id, ran, &res_star()).await;
    let (command, _) = the_command(&mut rig, "the RES*");
    assert_eq!((command.eap_message, command.abba), (None, None));
    rig.server.forget_ue(id);
}

/// An answer of the AUSF that says neither that the UE is genuine nor that it failed ends
/// the registration with a REGISTRATION REJECT, never with an AUTHENTICATION REJECT or a
/// SECURITY MODE COMMAND.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unusable_answer_rejects_the_registration() {
    let mut rig = rig().await;
    let packet = |code| STANDARD.encode(eap(code, 7, &[]));
    let link = |href: &str| json!({ "_links": { "eap-session": { "href": href } } });
    let first = [
        (
            "no authType of ours",
            with(starts(7), json!({ "authType": "EAP_TLS" })),
        ),
        (
            "no EAP packet",
            with(starts(7), json!({ "5gAuthData": "!" })),
        ),
        (
            "an EAP-Success",
            with(starts(7), json!({ "5gAuthData": packet(3) })),
        ),
        ("no link", with(starts(7), json!({ "_links": null }))),
        ("a link elsewhere", with(starts(7), link("/nudm-ueau/v1/x"))),
        (
            "a link to the authentication",
            with(starts(7), link("/nausf-auth/v1/ue-authentications/ctx-1")),
        ),
        (
            "a link with a query",
            with(
                starts(7),
                link("/nausf-auth/v1/ue-authentications/a?b/eap-session"),
            ),
        ),
        (
            "a link upwards",
            with(
                starts(7),
                link("/nausf-auth/v1/ue-authentications/../eap-session"),
            ),
        ),
    ];
    let then = [
        ("no KSEAF", with(succeeds(7), json!({ "kSeaf": null }))),
        ("a short KSEAF", with(succeeds(7), json!({ "kSeaf": "77" }))),
        (
            "success and EAP-Failure",
            with(succeeds(7), json!({ "eapPayload": packet(4) })),
        ),
        (
            "success without EAP",
            with(succeeds(7), json!({ "eapPayload": null })),
        ),
        (
            "failure and EAP-Success",
            with(fails(7), json!({ "eapPayload": packet(3) })),
        ),
        (
            "an unknown result",
            with(succeeds(7), json!({ "authResult": "MAYBE" })),
        ),
        (
            "no result and no request",
            with(succeeds(7), json!({ "authResult": null })),
        ),
        ("no JSON object", (200, Value::Null)),
        ("an error", (500, Value::Null)),
    ];
    let cases = first
        .into_iter()
        .map(|(what, answer)| (what, vec![answer]))
        .chain(then.into_iter().map(|(what, a)| (what, vec![starts(7), a])));
    for (n, (what, answers)) in (0u32..).zip(cases) {
        let rounds = answers.len();
        let _ausf = Ausf::of(&rig, answers).await;
        let (id, ran) = rig.connect(ASSOC, 2830 + n, as_itself(66)).await;
        if rounds > 1 {
            the_request(&mut rig, what);
            uplink(&mut rig.server, id, ran, &eap_answer(&eap(2, 7, &DATA))).await;
        }
        assert_eq!(the_reject_cause(&mut rig, what), 90, "{what}");
        assert!(!rig.server.ue_auth_state.contains(id), "{what}");
    }
}

/// An AUSF that always has another EAP-Request does not keep the UE for ever.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_number_of_eap_requests_is_limited() {
    let mut rig = rig().await;
    let answers = std::iter::once(starts(1)).chain((2..=MAX_EAP_REQUESTS + 1).map(goes_on));
    let ausf = Ausf::of(&rig, answers.collect()).await;
    let (id, ran) = rig.connect(ASSOC, 2850, as_itself(67)).await;
    for identifier in 1..=MAX_EAP_REQUESTS {
        let request = the_request(&mut rig, "within the limit");
        assert_eq!(request.eap_message.expect("EAP").data[1], identifier);
        let answer = eap_answer(&eap(2, identifier, &DATA));
        uplink(&mut rig.server, id, ran, &answer).await;
    }
    assert_eq!(the_reject_cause(&mut rig, "one more"), 90);
    assert_eq!(ausf.asked().len(), usize::from(MAX_EAP_REQUESTS) + 1);
}

/// The ngKSI is in use at the UE (5GMM cause #71): one new authentication with another one,
/// and no third (TS 24.501 §5.4.1.2.4.5 a)).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ngksi_in_use_is_replaced_once() {
    let mut rig = rig().await;
    let _ausf = Ausf::of(&rig, vec![starts(7), starts(9)]).await;
    let (id, ran) = rig.connect(ASSOC, 2851, as_itself(68)).await;
    let first = the_request(&mut rig, "the REGISTRATION REQUEST");
    uplink(&mut rig.server, id, ran, &authentication_failure(71)).await;
    let second = the_request(&mut rig, "the ngKSI in use");
    assert_eq!(second.eap_message.expect("EAP").data, eap(1, 9, &DATA));
    assert_ne!(second.ngksi, first.ngksi);
    // An answer to the first request is late.
    uplink(&mut rig.server, id, ran, &eap_answer(&eap(2, 7, &DATA))).await;
    assert_eq!(rig.sent(), vec![]);
    uplink(&mut rig.server, id, ran, &authentication_failure(71)).await;
    let nas = the_downlink(&mut rig, "in use again");
    assert_eq!(nas[2], message_type::AUTHENTICATION_REJECT);
}

/// The same in 5G-AKA: the next ngKSI is neither the UE's own nor the refused one, and the
/// UE registers with it (#2800).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_5g_aka_ngksi_in_use_is_replaced() {
    let mut rig = rig().await;
    let mut registration = as_itself(71);
    // The UE has a key set, with ngKSI 2.
    registration[3] = (registration[3] & 0x0F) | (2 << 4);
    let (id, ran) = rig.connect(ASSOC, 2852, registration).await;
    let ue = |rig: &Rig| rig.server.ue_auth_state.get(id).expect("the UE").amf_ue;
    the_request(&mut rig, "the REGISTRATION REQUEST");
    let (own, refused) = (ue(&rig).nas_ue_ksi, ue(&rig).nas_ksi);
    assert_eq!(own, 2);
    uplink(&mut rig.server, id, ran, &authentication_failure(71)).await;
    let request = the_request(&mut rig, "the ngKSI in use");
    assert!(request.rand.is_some());
    let ksi = request.ngksi.value;
    assert!(
        ksi < 7 && ksi != own && ksi != refused,
        "{ksi}, not {own}, {refused}"
    );

    uplink(&mut rig.server, id, ran, &res_star()).await;
    let (command, _) = the_command(&mut rig, "the RES*");
    assert_eq!(command.ngksi.value, ksi);
    let (_nf, _, _) = peers(&mut rig, "nothing").await;
    let keys = ue(&rig);
    uplink(&mut rig.server, id, ran, &security_mode_complete(&keys)).await;
    let imeisv = protect_uplink(
        &keys,
        &identity_response(&IMEISV),
        security_header::INTEGRITY_PROTECTED_AND_CIPHERED,
        1,
    );
    uplink(&mut rig.server, id, ran, &imeisv).await;
    let s = rig.server.ue_auth_state.get(id).expect("the UE");
    assert!(s.registration_accept_sent, "REGISTRATION ACCEPT");
    rig.server.forget_ue(id);
}

/// The answer of the `eap-session` finds nothing when the exchange has ended: by a new
/// REGISTRATION REQUEST, by T3560 or by the end of the connection. An AUSF without an
/// answer is given up in time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_answer_finds_no_exchange() {
    let mut rig = rig().await;
    for (n, how) in (0u32..).zip(["registration", "connection", "T3560", "timeout"]) {
        let ausf = Ausf::of(&rig, vec![starts(7), succeeds(7)]).await;
        let (id, ran) = rig.connect(ASSOC, 2860 + n, as_itself(69)).await;
        the_request(&mut rig, how);
        ausf.asked();
        rig.server.steps_run_free = true;
        let gate = Arc::clone(&ausf.gate);
        let held = gate.lock().await;
        if how != "T3560" {
            uplink(&mut rig.server, id, ran, &eap_answer(&eap(2, 7, &DATA))).await;
            assert!(rig.server.step_runs(id), "{how}");
            let started = Instant::now();
            while ausf.asked().is_empty() {
                assert!(started.elapsed() < Duration::from_secs(5), "{how}");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
        match how {
            "registration" => {
                ausf.then(vec![starts(9)]);
                uplink(&mut rig.server, id, ran, &as_itself(70)).await;
            }
            "connection" => end(&mut rig.server, "complete", id, ran).await,
            "T3560" => {
                rig.server.ue_auth_state.with_mut(id, |s| {
                    let retx = s.retx.as_mut().expect("T3560 runs");
                    retx.retries = 100;
                    retx.deadline = Instant::now() - Duration::from_secs(1);
                });
                rig.server.process_nas_timers().await.expect("timers");
                super::handler_tests::keep_sent_to(&mut rig.server, id);
                uplink(&mut rig.server, id, ran, &eap_answer(&eap(2, 7, &DATA))).await;
                assert!(ausf.asked().is_empty(), "{how}");
            }
            _ => {
                rig.server.steps_are_overdue();
                rig.server.process_registration_answers().await;
            }
        }
        drop(held);
        rig.server.steps_run_free = false;
        rig.server.settle_steps().await;
        let sent: Vec<u8> = downlinks(&mut rig).iter().map(|nas| nas[2]).collect();
        let expected = match how {
            "registration" => vec![message_type::AUTHENTICATION_REQUEST],
            "timeout" => vec![message_type::REGISTRATION_REJECT],
            _ => vec![],
        };
        assert_eq!(sent, expected, "{how}");
        if how == "registration" {
            let s = rig.server.ue_auth_state.get(id).expect("the UE");
            assert_eq!(s.outstanding_eap_request(), Some(9));
            assert_eq!(s.amf_ue.supi, None, "nobody has been authenticated");
            rig.server.forget_ue(id);
        }
        assert!(!rig.server.ue_auth_state.contains(id), "{how}");
    }
}

/// A registered UE, known by its 5G-GUTI, is authenticated again. When that fails, or the
/// AUSF names another subscriber, the UE keeps its registration and its keys. When it
/// succeeds as the same subscriber the new keys are taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registered_ue_stays_who_it_is() {
    // Its 5G-GUTI is looked up in the store of the AMF.
    let mut rig = Rig::new().await;
    let supi = "imsi-999700000028160";
    for (n, how) in (0u32..).zip(["wrong RES", "another subscriber", "right"]) {
        let answer = match how {
            "wrong RES" => fails(7),
            "right" => with(succeeds(7), json!({ "supi": supi })),
            _ => with(succeeds(7), json!({ "supi": "imsi-999700000028169" })),
        };
        let _ausf = Ausf::of(&rig, vec![starts(7), answer]).await;
        let (id, ran, tmsi) = (28_160_000 + u64::from(n), 2_816_000 + n, 0x2816_0000 + n);
        let mut s = UeNasContext::new(id, ran, ASSOC, false);
        s.registered = true;
        s.suci = "suci-0-999-70-0-0-0-0000028160".to_string();
        let ue = &mut s.amf_ue;
        ue.supi = Some(supi.to_string());
        ue.suci = Some(s.suci.clone());
        ue.current_guti = super::guti_from(&super::local_guami(), tmsi);
        ue.next_guti = ue.current_guti.clone();
        ue.current_m_tmsi = Some(tmsi);
        ue.access_type = ACCESS_TYPE_3GPP;
        ue.security_context_available = true;
        ue.selected_int_algorithm = 2;
        ue.selected_enc_algorithm = 2;
        ue.kamf = [0x28; 32];
        ue.knas_int = [0x11; 16];
        ue.knas_enc = [0x22; 16];
        ue.ue_security_capability = UeSecurityCapability {
            ea: 0xF0,
            ia: 0xF0,
            eea: 0,
            eia: 0,
        };
        rig.server.ue_auth_state.insert(id, s);
        rig.sent();

        // A periodic update that is not protected.
        let update = registration_request_with_guti(
            &super::guti_from(&super::local_guami(), tmsi),
            crate::gmm_build::registration_type::PERIODIC_UPDATING,
        );
        uplink(&mut rig.server, id, ran, &update).await;
        the_request(&mut rig, how);
        uplink(&mut rig.server, id, ran, &eap_answer(&eap(2, 7, &DATA))).await;
        let after = rig.server.ue_auth_state.get(id).expect("kept");
        assert!(after.registered, "{how}");
        assert_eq!(after.amf_ue.supi.as_deref(), Some(supi), "{how}");
        let sent = downlinks(&mut rig);
        assert_eq!(sent.len(), 1, "{how}: {sent:02x?}");
        match how {
            "right" => assert_ne!(after.amf_ue.kamf, [0x28; 32], "{how}"),
            _ => {
                let expected = match how {
                    "wrong RES" => message_type::AUTHENTICATION_REJECT,
                    _ => message_type::REGISTRATION_REJECT,
                };
                assert_eq!(sent[0][2], expected, "{how}");
                assert_eq!(after.amf_ue.kamf, [0x28; 32], "{how}");
                assert_eq!(after.amf_ue.knas_int, [0x11; 16], "{how}");
                assert!(after.retx.is_none(), "{how}");
            }
        }
        rig.server.forget_ue(id);
    }
}

/// A new connection names a registered UE by its 5G-GUTI. When the AUSF says it is another
/// subscriber, the registration is refused and the registered UE is as it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_claimed_identity_is_not_exchanged_for_another() {
    let mut rig = Rig::new().await;
    let (owner, tmsi) = (28_161_000, 0x2816_1000);
    let supi = "imsi-999700000028161";
    let mut s = UeNasContext::new(owner, 2_816_100, ASSOC, false);
    s.registered = true;
    s.cm_idle = true;
    s.amf_ue.supi = Some(supi.to_string());
    s.amf_ue.current_guti = super::guti_from(&super::local_guami(), tmsi);
    s.amf_ue.next_guti = s.amf_ue.current_guti.clone();
    s.amf_ue.current_m_tmsi = Some(tmsi);
    s.amf_ue.kamf = [0x28; 32];
    rig.server.ue_auth_state.insert(owner, s);

    let other = with(succeeds(7), json!({ "supi": "imsi-999700000028169" }));
    let _ausf = Ausf::of(&rig, vec![starts(7), other]).await;
    let (id, ran) = rig.connect(ASSOC, 2870, naming(tmsi)).await;
    the_request(&mut rig, "the 5G-GUTI");
    uplink(&mut rig.server, id, ran, &eap_answer(&eap(2, 7, &DATA))).await;
    assert_eq!(the_reject_cause(&mut rig, "another subscriber"), 90);
    assert!(!rig.server.ue_auth_state.contains(id));
    let kept = rig.server.ue_auth_state.get(owner).expect("kept");
    assert!(kept.registered && kept.amf_ue.kamf == [0x28; 32]);

    let same = with(succeeds(7), json!({ "supi": supi }));
    let _ausf = Ausf::of(&rig, vec![starts(7), same]).await;
    let (id, ran) = rig.connect(ASSOC, 2871, naming(tmsi)).await;
    the_request(&mut rig, "the 5G-GUTI again");
    uplink(&mut rig.server, id, ran, &eap_answer(&eap(2, 7, &DATA))).await;
    the_command(&mut rig, "the same subscriber");
    let s = rig.server.ue_auth_state.get(id).expect("the UE");
    assert_eq!(s.amf_ue.supi.as_deref(), Some(supi));
    rig.server.forget_ue(id);
    rig.server.forget_ue(owner);
}

/// Nothing of the KSEAF or of an EAP packet is in the text of an error.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_error_quotes_nothing_of_the_answer() {
    let rig = rig().await;
    let secret = "7f".repeat(31);
    let answer = with(succeeds(7), json!({ "kSeaf": secret }));
    let ausf = Ausf::of(&rig, vec![answer]).await;
    let refused = crate::sbi_path::call_ausf_eap_session(
        ("127.0.0.1", ausf.port),
        &PlmnId::new("001", "01"),
        "ctx-1",
        None,
    )
    .await;
    let error = refused.err().expect("no valid KSEAF").to_string();
    assert!(!error.contains("7f7f"), "{error}");
}
