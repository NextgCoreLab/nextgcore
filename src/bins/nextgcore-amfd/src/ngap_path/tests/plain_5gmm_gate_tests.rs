//! #2373: a 5GMM message sent without integrity protection on an existing NAS
//! signalling connection (TS 24.501 §4.4.4.3).
//!
//! Until the secure exchange of NAS messages is established for the connection, the AMF
//! processes a plain message only if §4.4.4.3 names it (REGISTRATION REQUEST, IDENTITY
//! RESPONSE with the SUCI, AUTHENTICATION RESPONSE, AUTHENTICATION FAILURE, SECURITY
//! MODE REJECT, DEREGISTRATION REQUEST, DEREGISTRATION ACCEPT); once it is established,
//! no plain message is processed at all ("the NAS shall discard this message").
//!
//! Each UE here is taken through the real handlers on real NAS octets: an INITIAL UE
//! MESSAGE with a plain REGISTRATION REQUEST (the AMF authenticates), a plain
//! AUTHENTICATION RESPONSE (the AMF starts the security mode control procedure), and a
//! SECURITY MODE COMPLETE protected under the new context as a UE protects it (the
//! secure exchange is established; the AMF asks for the IMEISV). Before #2373 a plain
//! REGISTRATION COMPLETE at any of those stages marked the UE registered.

use super::handler_tests::{activating_smf, decode_sent, uplink_nas_transport, Sent, ASSOC};
use super::initial_registration_tests::AusfEnvGuard;
use super::no_security_context_tests::{awaiting_identity, identity_response, IMEISV, SUCI};
use super::*;

/// The RES* every UE here answers with.
const RES_STAR: [u8; 16] = [0x5A; 16];

/// The RAND of the stand-in AUSF's vector.
pub(super) const RAND: [u8; 16] = [0x3C; 16];

/// HXRES* for [`RAND`] and [`RES_STAR`] (TS 33.501 Annex A.5: the 128 low-order bits
/// of SHA-256(RAND || XRES*)), so the AMF's check of the UE's RES* passes.
pub(super) fn hxres_star() -> [u8; 16] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(RAND);
    hasher.update(RES_STAR);
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[16..32]);
    out
}

/// The authentications of a stand-in AUSF. Each has its own `authCtxId`, by which the
/// confirmation finds the SUPI it is to name (TS 29.509 Table 6.1.6.2.8-1).
#[derive(Clone, Default)]
pub(super) struct Authentications(Arc<std::sync::Mutex<Vec<String>>>);

impl Authentications {
    /// The `Location` of the authentication that `request` starts.
    pub(super) fn start(&self, request: &nextgcore_sbi::message::SbiRequest) -> String {
        let asked = request
            .http
            .content
            .as_deref()
            .and_then(|c| serde_json::from_str::<serde_json::Value>(c).ok())
            .and_then(|b| b["supiOrSuci"].as_str().map(str::to_string))
            .expect("supiOrSuci");
        let mut all = self.0.lock().expect("authentications");
        all.push(supi_from_suci(&asked).unwrap_or(asked));
        format!(
            "http://127.0.0.1/nausf-auth/v1/ue-authentications/ctx-{}",
            all.len()
        )
    }

    /// The answer to the confirmation sent to `uri`.
    pub(super) fn confirm(&self, uri: &str) -> String {
        let supi = uri
            .strip_suffix("/5g-aka-confirmation")
            .and_then(|u| u.rsplit("/ctx-").next())
            .and_then(|n| n.parse::<usize>().ok())
            .and_then(|n| self.0.lock().expect("authentications").get(n - 1).cloned())
            .expect("an authentication of this AUSF");
        serde_json::json!({
            "authResult": "AUTHENTICATION_SUCCESS",
            "supi": supi,
            "kseaf": hex::encode([0x77u8; 32]),
        })
        .to_string()
    }
}

/// A stand-in AUSF that runs 5G-AKA for every UE: a vector for each authentication,
/// and AUTHENTICATION_SUCCESS with its SUPI for each confirmation. Keep the server alive.
pub(super) async fn authenticating_ausf() -> (nextgcore_sbi::server::SbiServer, u16) {
    use nextgcore_sbi::message::{SbiRequest as SReq, SbiResponse as SResp};
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let vector = serde_json::json!({
        "authType": "5G_AKA",
        "5gAuthData": {
            "rand": hex::encode(RAND),
            "autn": hex::encode([0x11u8; 16]),
            "hxresStar": hex::encode(hxres_star()),
        },
    })
    .to_string();
    let authentications = Authentications::default();
    let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let server = nextgcore_sbi::server::SbiServer::on_listener(
        nextgcore_sbi::server::SbiServerConfig::new(addr),
        listener,
    );
    server
        .start(move |req: SReq| {
            let (vector, authentications) = (vector.clone(), authentications.clone());
            async move {
                if req.header.uri.ends_with("/5g-aka-confirmation") {
                    SResp::with_status(200)
                        .with_body(authentications.confirm(&req.header.uri), "application/json")
                } else if req.header.uri.ends_with("/ue-authentications") {
                    SResp::with_status(201)
                        .with_body(vector, "application/json")
                        .with_header("location", authentications.start(&req))
                } else {
                    SResp::with_status(404)
                }
            }
        })
        .await
        .expect("stand-in AUSF starts");
    for _ in 0..200 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    (server, addr.port())
}

/// How far the UE has got when the plain message arrives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// The REGISTRATION REQUEST is in and the AUTHENTICATION REQUEST out: no context.
    BeforeAuthentication,
    /// The AUTHENTICATION RESPONSE is in and the SECURITY MODE COMMAND out: a context
    /// exists, the secure exchange is not established.
    AfterAuthentication,
    /// The protected SECURITY MODE COMPLETE is in (and the IDENTITY REQUEST for the
    /// IMEISV out): the secure exchange of NAS messages is established.
    AfterSecurityModeControl,
}

const STAGES: [Stage; 3] = [
    Stage::BeforeAuthentication,
    Stage::AfterAuthentication,
    Stage::AfterSecurityModeControl,
];

/// The UE's SUCI (TS 24.501 §9.11.3.4): IMSI format, PLMN 999/70, routing indicator 0,
/// null protection scheme, MSIN 00002373 followed by the two digits of `n`, so each UE
/// has an identity (and a SUPI) of its own.
fn suci(n: u8) -> [u8; 13] {
    assert!(n < 100);
    [
        0x01,
        0x99,
        0xF9,
        0x07,
        0xF0,
        0xFF,
        0x00,
        0x00,
        0x00,
        0x00,
        0x32,
        0x37,
        ((n % 10) << 4) | (n / 10),
    ]
}

/// A plain initial REGISTRATION REQUEST (TS 24.501 §8.2.6) identified by [`suci`]`(n)`:
/// 5GS registration type "initial registration" with follow-on request, ngKSI 7 (no
/// key available), the UE security capability 5G-EA0..3 / 5G-IA0..3.
pub(super) fn registration_request(n: u8) -> Vec<u8> {
    let mut nas = vec![
        0x7E,
        security_header::PLAIN_NAS_MESSAGE,
        message_type::REGISTRATION_REQUEST,
        0x79,
    ];
    let suci = suci(n);
    nas.extend_from_slice(&(suci.len() as u16).to_be_bytes());
    nas.extend_from_slice(&suci);
    nas.extend_from_slice(&[0x2E, 0x02, 0xF0, 0xF0]);
    nas
}

/// The INITIAL UE MESSAGE carrying `nas` on `ran_ue_ngap_id`.
fn initial_ue_message(ran_ue_ngap_id: u32, nas: Vec<u8>) -> Vec<u8> {
    crate::gnb_pdus::initial_ue_message(&crate::ngap_types::InitialUeMessage {
        ran_ue_ngap_id,
        nas_pdu: nas,
        user_location_info: test_user_location(0x74, 0x0005_1200),
        rrc_establishment_cause: crate::ngap_types::RrcEstablishmentCause::MoSignalling,
        ue_context_request: None,
        allowed_nssai: Vec::new(),
    })
}

/// The AUTHENTICATION RESPONSE carrying [`RES_STAR`] (IEI 0x2D, TLV).
pub(super) fn authentication_response() -> Vec<u8> {
    let mut nas = vec![
        0x7E,
        security_header::PLAIN_NAS_MESSAGE,
        message_type::AUTHENTICATION_RESPONSE,
        0x2D,
        16,
    ];
    nas.extend_from_slice(&RES_STAR);
    nas
}

/// What the UE sends once it has taken the new 5G NAS security context into use
/// (TS 24.501 §5.4.2.3): a SECURITY MODE COMPLETE, ciphered and integrity protected under
/// the algorithms and keys of `ue`, security header type 4 (§9.3), uplink NAS COUNT 0.
pub(super) fn security_mode_complete(ue: &AmfUe) -> Vec<u8> {
    let mut body = vec![
        0x7E,
        security_header::PLAIN_NAS_MESSAGE,
        message_type::SECURITY_MODE_COMPLETE,
    ];
    nas_security::nas_encrypt(
        ue.selected_enc_algorithm,
        &ue.knas_enc,
        0,
        ue.access_type,
        nas_security::direction::UPLINK,
        &mut body,
    );
    let mut mac_input = vec![0u8];
    mac_input.extend_from_slice(&body);
    let mac = nas_security::nas_mac_calculate(
        ue.selected_int_algorithm,
        &ue.knas_int,
        0,
        ue.access_type,
        nas_security::direction::UPLINK,
        &mac_input,
    );
    let mut nas = vec![
        0x7E,
        security_header::INTEGRITY_PROTECTED_AND_CIPHERED_WITH_NEW_5G_NAS_SECURITY_CONTEXT,
    ];
    nas.extend_from_slice(&mac);
    nas.push(0);
    nas.extend_from_slice(&body);
    nas
}

/// The plain 5GMM message in a downlink NAS message, read as the UE reads it under the
/// keys of `ue` (TS 24.501 §9.1.1): after the 7-octet security header, deciphered when
/// the header says so, with the sequence number as the downlink NAS COUNT.
fn ue_reads(ue: &AmfUe, nas: &[u8]) -> Vec<u8> {
    match nas[1] {
        security_header::PLAIN_NAS_MESSAGE => nas.to_vec(),
        security_header::INTEGRITY_PROTECTED
        | security_header::INTEGRITY_PROTECTED_WITH_NEW_5G_NAS_SECURITY_CONTEXT => {
            nas[7..].to_vec()
        }
        _ => {
            let mut body = nas[7..].to_vec();
            nas_security::nas_encrypt(
                ue.selected_enc_algorithm,
                &ue.knas_enc,
                u32::from(nas[6]),
                ue.access_type,
                nas_security::direction::DOWNLINK,
                &mut body,
            );
            body
        }
    }
}

/// Every NGAP PDU the AMF sent since the last call, decoded.
fn sent(server: &mut NgapServer) -> Vec<Sent> {
    take_sent_ngap(server)
        .iter()
        .map(|(_, pdu)| decode_sent(pdu))
        .collect()
}

/// The NAS-PDU of the one DOWNLINK NAS TRANSPORT in `sent`.
fn the_downlink_nas(sent: &[Sent], what: &str) -> Vec<u8> {
    let [Sent::DownlinkNas { nas_pdu, .. }] = sent else {
        panic!("{what}: one DOWNLINK NAS TRANSPORT and nothing else: {sent:?}");
    };
    nas_pdu.clone()
}

/// The timer the UE's running NAS procedure is under, if any.
fn running_timer(server: &NgapServer, amf_ue_ngap_id: u64) -> Option<NasProcTimer> {
    server
        .ue_auth_state
        .with_mut(amf_ue_ngap_id, |s| s.retx.as_ref().map(|r| r.timer))
        .flatten()
}

/// Whether the secure exchange of NAS messages is established for the UE's connection.
fn secure_exchange(server: &NgapServer, amf_ue_ngap_id: u64) -> bool {
    server
        .ue_auth_state
        .with_mut(amf_ue_ngap_id, |s| s.secure_exchange)
        .expect("the UE")
}

/// Takes the UE `n` (AMF UE NGAP ID `id`, RAN UE NGAP ID `ran`) through the real
/// handlers to `stage`, asserting what the AMF sends at each step. Returns with nothing
/// left to take from the capture.
async fn ue_at(server: &mut NgapServer, n: u8, id: u64, ran: u32, stage: Stage) {
    crate::context::amf_context_init(64, 1024, 4096);
    server.forced_amf_ue_ngap_id = Some(id);
    server
        .handle_initial_ue_message(ASSOC, &initial_ue_message(ran, registration_request(n)))
        .await
        .expect("INITIAL UE MESSAGE handled");
    server.forced_amf_ue_ngap_id = None;
    let request = the_downlink_nas(&sent(server), "the plain REGISTRATION REQUEST");
    assert_eq!(
        &request[..3],
        &[
            0x7E,
            security_header::PLAIN_NAS_MESSAGE,
            message_type::AUTHENTICATION_REQUEST
        ],
        "the plain REGISTRATION REQUEST is processed: the AMF authenticates the UE"
    );
    assert_eq!(running_timer(server, id), Some(NasProcTimer::T3560));
    assert!(!secure_exchange(server, id));
    if stage == Stage::BeforeAuthentication {
        return;
    }

    server
        .handle_uplink_nas_transport(
            ASSOC,
            &uplink_nas_transport(id, ran, &authentication_response()),
        )
        .await
        .expect("AUTHENTICATION RESPONSE handled");
    let command = the_downlink_nas(&sent(server), "the plain AUTHENTICATION RESPONSE");
    assert_eq!(
        command[1],
        security_header::INTEGRITY_PROTECTED_WITH_NEW_5G_NAS_SECURITY_CONTEXT,
        "{command:02x?}"
    );
    assert_eq!(
        &command[7..10],
        &[
            0x7E,
            security_header::PLAIN_NAS_MESSAGE,
            message_type::SECURITY_MODE_COMMAND
        ],
        "the plain AUTHENTICATION RESPONSE is processed: the AMF starts the security mode \
         control procedure"
    );
    let ue = server.ue_auth_state.get(id).expect("the UE").amf_ue;
    assert!(
        ue.security_context_available,
        "a 5G NAS security context exists"
    );
    assert!(
        !secure_exchange(server, id),
        "and the secure exchange is not established yet"
    );
    if stage == Stage::AfterAuthentication {
        return;
    }

    server
        .handle_uplink_nas_transport(
            ASSOC,
            &uplink_nas_transport(id, ran, &security_mode_complete(&ue)),
        )
        .await
        .expect("SECURITY MODE COMPLETE handled");
    let identity_request = the_downlink_nas(&sent(server), "the SECURITY MODE COMPLETE");
    assert_ne!(
        identity_request[1],
        security_header::PLAIN_NAS_MESSAGE,
        "from the SECURITY MODE COMPLETE on, the AMF protects every message (§5.4.2.4)"
    );
    assert_eq!(
        &ue_reads(&ue, &identity_request)[..4],
        &[
            0x7E,
            security_header::PLAIN_NAS_MESSAGE,
            message_type::IDENTITY_REQUEST,
            mobile_identity_type::IMEISV
        ],
        "the SECURITY MODE COMPLETE is processed: the AMF asks for the IMEISV"
    );
    assert_eq!(running_timer(server, id), Some(NasProcTimer::T3570));
    assert!(
        secure_exchange(server, id),
        "the SECURITY MODE COMPLETE established the secure exchange of NAS messages"
    );
}

/// Feed `nas` to the AMF as the UE `id` sends it, in an UPLINK NAS TRANSPORT.
async fn uplink(server: &mut NgapServer, id: u64, ran: u32, nas: &[u8]) {
    server
        .handle_uplink_nas_transport(ASSOC, &uplink_nas_transport(id, ran, nas))
        .await
        .expect("UPLINK NAS TRANSPORT handled");
}

/// The IDs of the `case`-th UE of the test numbered `test`: no two UEs in this file
/// share an AMF UE NGAP ID, a RAN UE NGAP ID or a SUCI.
fn ids(test: u8, case: u8) -> (u8, u64, u32) {
    let n = test * 10 + case;
    (n, 23_730_000 + u64::from(n), 2_373_000 + u32::from(n))
}

/// A plain REGISTRATION COMPLETE, the issue's message, is never processed on its own: not
/// before authentication, not between authentication and the SECURITY MODE COMPLETE, not
/// after. The UE is not registered, nothing is sent, and the procedure the AMF is running
/// goes on under its timer.
///
/// Before #2373 it marked the UE registered at every stage, with no authentication or
/// security mode control behind it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_plain_registration_complete_is_discarded_at_every_stage() {
    let (_ausf, ausf_port) = authenticating_ausf().await;
    let _env = AusfEnvGuard::acquire(ausf_port).await;
    let mut server = capturing_ngap_server().await;
    for (case, stage) in STAGES.into_iter().enumerate() {
        let (n, id, ran) = ids(1, case as u8);
        ue_at(&mut server, n, id, ran, stage).await;
        let timer = running_timer(&server, id);

        uplink(
            &mut server,
            id,
            ran,
            &[
                0x7E,
                security_header::PLAIN_NAS_MESSAGE,
                message_type::REGISTRATION_COMPLETE,
            ],
        )
        .await;

        assert_eq!(sent(&mut server), Vec::new(), "{stage:?}: nothing is sent");
        let ue = server.ue_auth_state.get(id).expect("the UE is kept");
        assert!(!ue.registered, "{stage:?}: the UE is not registered");
        assert_eq!(
            running_timer(&server, id),
            timer,
            "{stage:?}: the running procedure is untouched"
        );
        server.ue_auth_state.remove(id);
    }
}

/// A plain UL NAS TRANSPORT is never processed, so its 5GSM message is not forwarded
/// (TS 24.501 §4.4.4.3: "no NAS signalling messages shall be processed ... or forwarded
/// to the 5GSM entity"). Here it carries a PDU SESSION ESTABLISHMENT REQUEST for PSI 5:
/// no SMF hears of it, the AMF records no pending 5GSM message, nothing is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_plain_ul_nas_transport_is_discarded_at_every_stage() {
    let (_smf, smf_port, smf_calls) = activating_smf().await;
    let _smf_env = super::SmfEnvGuard::acquire(smf_port).await;
    let (_ausf, ausf_port) = authenticating_ausf().await;
    let _env = AusfEnvGuard::acquire(ausf_port).await;
    let mut server = capturing_ngap_server().await;
    // TS 24.501 §8.2.10: payload container type N1 SM information, the container (a
    // PDU SESSION ESTABLISHMENT REQUEST, §8.3.1: PSI 5, PTI 1, type 0xC1, integrity
    // protection maximum data rate 0xFFFF), PDU session ID 5 (IEI 0x12), request type
    // "initial request" (IEI 8-).
    let ul_nas_transport = [
        0x7E,
        security_header::PLAIN_NAS_MESSAGE,
        message_type::UL_NAS_TRANSPORT,
        0x01,
        0x00,
        0x06,
        0x2E,
        0x05,
        0x01,
        0xC1,
        0xFF,
        0xFF,
        0x12,
        0x05,
        0x81,
    ];
    for (case, stage) in STAGES.into_iter().enumerate() {
        let (n, id, ran) = ids(2, case as u8);
        ue_at(&mut server, n, id, ran, stage).await;

        uplink(&mut server, id, ran, &ul_nas_transport).await;
        settle_offloaded_sbi(&mut server).await;

        assert_eq!(sent(&mut server), Vec::new(), "{stage:?}: nothing is sent");
        let ue = server.ue_auth_state.get(id).expect("the UE is kept");
        assert_eq!(
            (ue.amf_ue.pending_psi, ue.amf_ue.pending_n1_sm_msg.clone()),
            (None, None),
            "{stage:?}: no 5GSM message is taken from it"
        );
        assert_eq!(
            smf_calls.lock().expect("calls").clone(),
            Vec::new(),
            "{stage:?}: no SMF hears of it"
        );
        server.forget_ue_sessions(id);
        server.ue_auth_state.remove(id);
    }
}

/// A plain CONFIGURATION UPDATE COMPLETE is never processed: with a CONFIGURATION UPDATE
/// COMMAND pending under T3555 and a new 5G-GUTI in it, T3555 keeps running and the new
/// 5G-GUTI is not committed. A processed one would make a GUTI the UE never acknowledged
/// under integrity protection its current one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_plain_configuration_update_complete_is_discarded_at_every_stage() {
    let (_ausf, ausf_port) = authenticating_ausf().await;
    let _env = AusfEnvGuard::acquire(ausf_port).await;
    let mut server = capturing_ngap_server().await;
    for (case, stage) in STAGES.into_iter().enumerate() {
        let (n, id, ran) = ids(3, case as u8);
        ue_at(&mut server, n, id, ran, stage).await;
        server.ue_auth_state.with_mut(id, |s| {
            s.amf_ue.current_guti.tmsi = 0x2373_0001;
            s.amf_ue.next_guti.tmsi = 0x2373_0002;
        });
        server.arm_retx(id, NasProcTimer::T3555, Vec::new(), RetxNas::Plain);

        uplink(
            &mut server,
            id,
            ran,
            &[
                0x7E,
                security_header::PLAIN_NAS_MESSAGE,
                message_type::CONFIGURATION_UPDATE_COMPLETE,
            ],
        )
        .await;

        assert_eq!(sent(&mut server), Vec::new(), "{stage:?}: nothing is sent");
        assert_eq!(
            running_timer(&server, id),
            Some(NasProcTimer::T3555),
            "{stage:?}: T3555 still runs"
        );
        let ue = server.ue_auth_state.get(id).expect("the UE is kept");
        assert_eq!(
            ue.amf_ue.current_guti.tmsi, 0x2373_0001,
            "{stage:?}: the new 5G-GUTI is not committed"
        );
        server.ue_auth_state.remove(id);
    }
}

/// A plain DEREGISTRATION REQUEST is on §4.4.4.3's list (f), NOTE 2: a UE whose
/// registration is cancelled before the secure exchange sends it plain), so it is
/// processed before the SECURITY MODE COMPLETE: the AMF answers DEREGISTRATION ACCEPT and
/// releases the UE. After it, the secure exchange is established and the plain request is
/// discarded: nothing is sent and the UE's registration goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_plain_deregistration_request_is_processed_only_until_the_secure_exchange() {
    let (_ausf, ausf_port) = authenticating_ausf().await;
    let _env = AusfEnvGuard::acquire(ausf_port).await;
    let mut server = capturing_ngap_server().await;
    for (case, stage) in STAGES.into_iter().enumerate() {
        let (n, id, ran) = ids(4, case as u8);
        ue_at(&mut server, n, id, ran, stage).await;
        let ue = server.ue_auth_state.get(id).expect("the UE").amf_ue;

        uplink(&mut server, id, ran, &deregistration_request(n)).await;
        settle_offloaded_sbi(&mut server).await;

        let sent = sent(&mut server);
        if stage == Stage::AfterSecurityModeControl {
            assert_eq!(sent, Vec::new(), "{stage:?}: nothing is sent");
            assert!(
                server.ue_auth_state.contains(id),
                "{stage:?}: the UE is kept"
            );
            assert_eq!(running_timer(&server, id), Some(NasProcTimer::T3570));
            server.ue_auth_state.remove(id);
            continue;
        }
        assert_deregistered(&ue, &sent, &format!("{stage:?}"));
        server.ue_auth_state.remove(id);
    }
}

/// A plain DEREGISTRATION REQUEST (TS 24.501 §8.2.12) from the UE `n`: de-registration
/// type "normal de-registration", 3GPP access, ngKSI 7, and its SUCI as its 5GS mobile
/// identity.
fn deregistration_request(n: u8) -> Vec<u8> {
    let mut dereg = vec![
        0x7E,
        security_header::PLAIN_NAS_MESSAGE,
        message_type::DEREGISTRATION_REQUEST_FROM_UE,
        0x71,
    ];
    let suci = suci(n);
    dereg.extend_from_slice(&(suci.len() as u16).to_be_bytes());
    dereg.extend_from_slice(&suci);
    dereg
}

/// `sent` is the AMF processing a DEREGISTRATION REQUEST from the UE whose keys `ue`
/// holds: a DEREGISTRATION ACCEPT, then the UE's release (UE CONTEXT RELEASE COMMAND).
fn assert_deregistered(ue: &AmfUe, sent: &[Sent], what: &str) {
    let Some(Sent::DownlinkNas { nas_pdu, .. }) = sent.first() else {
        panic!("{what}: a DEREGISTRATION ACCEPT first: {sent:?}");
    };
    assert_eq!(
        &ue_reads(ue, nas_pdu)[..3],
        &[
            0x7E,
            security_header::PLAIN_NAS_MESSAGE,
            message_type::DEREGISTRATION_ACCEPT_FROM_UE
        ],
        "{what}: the request is processed"
    );
    assert!(
        sent[1..]
            .iter()
            .any(|s| matches!(s, Sent::Other(Some(code)) if *code == 41)),
        "{what}: and the UE released (UE CONTEXT RELEASE COMMAND): {sent:?}"
    );
}

/// Only an uplink that passes the integrity check establishes the secure exchange
/// (TS 24.501 §4.4.2.5). A SECURITY MODE COMPLETE whose MAC does not verify is
/// discarded and establishes nothing: the SECURITY MODE COMMAND is still unanswered,
/// and a plain DEREGISTRATION REQUEST is processed as it is before the SECURITY MODE
/// COMPLETE.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_security_mode_complete_failing_the_integrity_check_establishes_nothing() {
    let (_ausf, ausf_port) = authenticating_ausf().await;
    let _env = AusfEnvGuard::acquire(ausf_port).await;
    let mut server = capturing_ngap_server().await;
    let (n, id, ran) = ids(7, 0);
    ue_at(&mut server, n, id, ran, Stage::AfterAuthentication).await;
    let ue = server.ue_auth_state.get(id).expect("the UE").amf_ue;
    let mut complete = security_mode_complete(&ue);
    complete[2] ^= 0xFF; // the first MAC octet

    uplink(&mut server, id, ran, &complete).await;

    assert_eq!(
        sent(&mut server),
        Vec::new(),
        "the SECURITY MODE COMPLETE is discarded"
    );
    assert!(!secure_exchange(&server, id));
    assert_eq!(running_timer(&server, id), Some(NasProcTimer::T3560));

    uplink(&mut server, id, ran, &deregistration_request(n)).await;
    settle_offloaded_sbi(&mut server).await;
    assert_deregistered(
        &ue,
        &sent(&mut server),
        "after the failed SECURITY MODE COMPLETE",
    );
    server.ue_auth_state.remove(id);
}

/// The plain messages §4.4.4.3 lets through before the secure exchange still work, and
/// are discarded after it like any other plain message: a REGISTRATION REQUEST resent
/// before authentication restarts it, and a SECURITY MODE REJECT between the
/// authentication and the SECURITY MODE COMPLETE aborts the procedure and releases the
/// UE (§5.4.2.5). (The plain REGISTRATION REQUEST in the INITIAL UE MESSAGE and the plain
/// AUTHENTICATION RESPONSE are what [`ue_at`] takes every UE here through.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_plain_messages_4_4_4_3_names_are_processed_until_the_secure_exchange() {
    let (_ausf, ausf_port) = authenticating_ausf().await;
    let _env = AusfEnvGuard::acquire(ausf_port).await;
    let mut server = capturing_ngap_server().await;
    let security_mode_reject = [
        0x7E,
        security_header::PLAIN_NAS_MESSAGE,
        message_type::SECURITY_MODE_REJECT,
        // 5GMM cause #24 "security mode rejected, unspecified".
        24,
    ];

    // A REGISTRATION REQUEST resent before the authentication completes.
    let (n, id, ran) = ids(5, 0);
    ue_at(&mut server, n, id, ran, Stage::BeforeAuthentication).await;
    uplink(&mut server, id, ran, &registration_request(n)).await;
    let request = the_downlink_nas(&sent(&mut server), "a resent REGISTRATION REQUEST");
    assert_eq!(request[2], message_type::AUTHENTICATION_REQUEST);
    assert_eq!(running_timer(&server, id), Some(NasProcTimer::T3560));
    server.ue_auth_state.remove(id);

    // A SECURITY MODE REJECT answering the SECURITY MODE COMMAND.
    let (n, id, ran) = ids(5, 1);
    ue_at(&mut server, n, id, ran, Stage::AfterAuthentication).await;
    uplink(&mut server, id, ran, &security_mode_reject).await;
    let sent_after_reject = sent(&mut server);
    assert!(
        sent_after_reject
            .iter()
            .any(|s| matches!(s, Sent::Other(Some(code)) if *code == 41)),
        "the procedure is aborted and the UE released (UE CONTEXT RELEASE COMMAND): \
         {sent_after_reject:?}"
    );
    server.ue_auth_state.remove(id);

    // After the SECURITY MODE COMPLETE, the same plain messages are discarded, and so is
    // the IMEISV the AMF asked for when the UE sends it plain.
    let (n, id, ran) = ids(5, 2);
    ue_at(&mut server, n, id, ran, Stage::AfterSecurityModeControl).await;
    for (what, nas) in [
        ("REGISTRATION REQUEST", registration_request(n)),
        ("AUTHENTICATION RESPONSE", authentication_response()),
        ("SECURITY MODE REJECT", security_mode_reject.to_vec()),
        (
            "IDENTITY RESPONSE with the SUCI",
            identity_response(&suci(n)),
        ),
        (
            "IDENTITY RESPONSE with the IMEISV",
            identity_response(&IMEISV),
        ),
    ] {
        uplink(&mut server, id, ran, &nas).await;
        assert_eq!(sent(&mut server), Vec::new(), "{what}: nothing is sent");
        let ue = server.ue_auth_state.get(id).expect("the UE is kept");
        assert_eq!(ue.amf_ue.pei, None, "{what}: no IMEISV is taken from it");
        assert_eq!(
            running_timer(&server, id),
            Some(NasProcTimer::T3570),
            "{what}: the IDENTITY REQUEST is still unanswered"
        );
        assert!(ue.amf_ue.security_context_available, "{what}");
    }
    server.ue_auth_state.remove(id);
}

/// An IDENTITY RESPONSE with the SUCI the AMF asked for is processed plain (§4.4.4.3 b)):
/// T3570 stops and the AMF authenticates the UE it has now identified.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_plain_identity_response_with_the_suci_is_processed() {
    let (_ausf, ausf_port) = authenticating_ausf().await;
    let _env = AusfEnvGuard::acquire(ausf_port).await;
    let mut server = capturing_ngap_server().await;
    let (_, id, ran) = ids(6, 0);
    awaiting_identity(&mut server, id, ran, false);

    uplink(&mut server, id, ran, &identity_response(&SUCI)).await;

    let request = the_downlink_nas(&sent(&mut server), "the IDENTITY RESPONSE");
    assert_eq!(request[2], message_type::AUTHENTICATION_REQUEST);
    assert_eq!(running_timer(&server, id), Some(NasProcTimer::T3560));
    server.ue_auth_state.remove(id);
}

/// A UE back from 5GMM-IDLE with its current 5G NAS security context: its SERVICE
/// REQUEST passes the integrity check, which establishes the secure exchange for the new
/// connection (TS 24.501 §4.4.2.5, last paragraphs, a)). A plain DEREGISTRATION REQUEST
/// on that connection, which §4.4.4.3 would process before the secure exchange, is
/// discarded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_verified_service_request_from_idle_establishes_the_secure_exchange() {
    crate::context::amf_context_init(64, 1024, 4096);
    let mut server = capturing_ngap_server().await;
    let (old_id, new_id, tmsi) = (23_730_701u64, 23_730_702u64, 0x2373_0701u32);
    let stored = idle_ue_with_security(old_id, tmsi);
    // TS 24.501 §8.2.16: service type "signalling" (0), ngKSI 0, the 5G-S-TMSI; integrity
    // protected under the UE's context at uplink NAS COUNT 5.
    let mut service_request = vec![
        0x7E,
        security_header::PLAIN_NAS_MESSAGE,
        message_type::SERVICE_REQUEST,
        0x00,
        0x00,
        0x07,
        0xF4,
        0x55,
        0x6A,
    ];
    service_request.extend_from_slice(&tmsi.to_be_bytes());
    let nas = protected_initial_message(&stored.amf_ue, &service_request, 5);
    server.ue_auth_state.insert(old_id, stored);
    server.forced_amf_ue_ngap_id = Some(new_id);
    server
        .handle_initial_ue_message(ASSOC, &initial_ue_message(512, nas))
        .await
        .expect("INITIAL UE MESSAGE handled");
    server.forced_amf_ue_ngap_id = None;
    let _ = sent(&mut server);
    assert!(
        server.ue_auth_state.get(new_id).is_some_and(|s| !s.cm_idle),
        "precondition: the SERVICE REQUEST was verified and the UE left CM-IDLE"
    );
    assert!(secure_exchange(&server, new_id));

    uplink(
        &mut server,
        new_id,
        512,
        &super::handler_tests::switch_off_deregistration_request(),
    )
    .await;

    assert_eq!(sent(&mut server), Vec::new(), "nothing is sent");
    let ue = server.ue_auth_state.get(new_id).expect("the UE is kept");
    assert!(ue.registered, "and stays registered");
    server.ue_auth_state.remove(new_id);
}

/// The same for a UE back from 5GMM-IDLE with a periodic registration update (TS 24.501
/// §4.4.6: integrity protected, the full request ciphered in the NAS message container):
/// the verified request establishes the secure exchange, and a plain DEREGISTRATION
/// REQUEST on the new connection is discarded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_verified_registration_request_from_idle_establishes_the_secure_exchange() {
    // The Registration Accept resolves the PCF for the UE policy create (#1933).
    let down = nextgcore_sbi::test_support::down_port();
    let _pcf = super::SmfEnvGuard::acquire(down.port()).await;
    crate::context::amf_context_init(64, 1024, 4096);
    let mut server = capturing_ngap_server().await;
    let (old_id, new_id, tmsi) = (23_730_801u64, 23_730_802u64, 0x2373_0801u32);
    let stored = idle_ue_with_security(old_id, tmsi);
    let rr =
        guti_registration_request(crate::gmm_build::registration_type::PERIODIC_UPDATING, tmsi);
    let nas = protected_initial_registration(&stored.amf_ue, &rr, &rr, 5);
    server.ue_auth_state.insert(old_id, stored);
    server.forced_amf_ue_ngap_id = Some(new_id);
    let _ = server
        .handle_initial_ue_message(ASSOC, &initial_ue_message(513, nas))
        .await;
    server.forced_amf_ue_ngap_id = None;
    settle_offloaded_sbi(&mut server).await;
    let _ = sent(&mut server);
    assert!(
        server.ue_auth_state.get(new_id).is_some_and(|s| !s.cm_idle),
        "precondition: the request was verified and the UE's context resumed"
    );
    assert!(secure_exchange(&server, new_id));

    uplink(
        &mut server,
        new_id,
        513,
        &super::handler_tests::switch_off_deregistration_request(),
    )
    .await;
    settle_offloaded_sbi(&mut server).await;

    assert_eq!(sent(&mut server), Vec::new(), "nothing is sent");
    let ue = server.ue_auth_state.get(new_id).expect("the UE is kept");
    assert!(ue.registered, "and stays registered");
    server.ue_auth_state.remove(new_id);
}

/// `plain`, integrity protected (security header type 1) under the keys of `ue` at
/// uplink NAS COUNT `count`, as a UE sends an initial NAS message from 5GMM-IDLE.
fn protected_initial_message(ue: &AmfUe, plain: &[u8], count: u32) -> Vec<u8> {
    let sqn = (count & 0xFF) as u8;
    let mut mac_input = vec![sqn];
    mac_input.extend_from_slice(plain);
    let mac = nas_security::nas_mac_calculate(
        ue.selected_int_algorithm,
        &ue.knas_int,
        count,
        ue.access_type,
        nas_security::direction::UPLINK,
        &mac_input,
    );
    let mut nas = vec![0x7E, security_header::INTEGRITY_PROTECTED];
    nas.extend_from_slice(&mac);
    nas.push(sqn);
    nas.extend_from_slice(plain);
    nas
}

/// §4.4.4.3's first list, over every 5GMM message type an AMF can receive or not
/// (TS 24.501 Table 9.7.1, values written out by hand): only REGISTRATION REQUEST,
/// IDENTITY RESPONSE with the SUCI, AUTHENTICATION RESPONSE, AUTHENTICATION FAILURE,
/// SECURITY MODE REJECT, DEREGISTRATION REQUEST (UE originating) and DEREGISTRATION
/// ACCEPT (UE terminated) are processed before the secure exchange.
#[test]
fn only_the_first_list_of_4_4_4_3_is_processed_before_the_secure_exchange() {
    let named = [0x41u8, 0x45, 0x48, 0x57, 0x59, 0x5F];
    for message_type in 0x40u8..=0x6F {
        if message_type == 0x5C {
            continue;
        }
        assert_eq!(
            processed_before_secure_exchange(&[0x7E, 0x00, message_type]),
            named.contains(&message_type),
            "message type 0x{message_type:02x}"
        );
    }
    // IDENTITY RESPONSE (0x5C): by the type of identity it carries (§9.11.3.4).
    assert!(processed_before_secure_exchange(&identity_response(&SUCI)));
    assert!(!processed_before_secure_exchange(&identity_response(
        &IMEISV
    )));
    let guti = [
        0xF2, 0x00, 0xF1, 0x10, 0x02, 0x00, 0x40, 0x11, 0x22, 0x33, 0x44,
    ];
    assert!(!processed_before_secure_exchange(&identity_response(&guti)));
    assert!(!processed_before_secure_exchange(&identity_response(&[])));
    assert!(!processed_before_secure_exchange(&[0x7E, 0x00, 0x5C]));
    assert!(!processed_before_secure_exchange(&[0x7E, 0x00]));
    // SERVICE REQUEST (0x4C) and CONTROL PLANE SERVICE REQUEST (0x4F) are on the second
    // list only: processed when the MAC fails or cannot be verified, never plain.
    assert!(!processed_before_secure_exchange(&[0x7E, 0x00, 0x4C]));
    assert!(!processed_before_secure_exchange(&[0x7E, 0x00, 0x4F]));
}

/// `plain` as the UE `ue` sends it at uplink NAS COUNT `count` under its current
/// context: integrity protected and ciphered (security header type 2).
fn ue_sends_protected(ue: &AmfUe, plain: &[u8], count: u8) -> Vec<u8> {
    let mut body = plain.to_vec();
    nas_security::nas_encrypt(
        ue.selected_enc_algorithm,
        &ue.knas_enc,
        u32::from(count),
        ue.access_type,
        nas_security::direction::UPLINK,
        &mut body,
    );
    let mut mac_input = vec![count];
    mac_input.extend_from_slice(&body);
    let mac = nas_security::nas_mac_calculate(
        ue.selected_int_algorithm,
        &ue.knas_int,
        u32::from(count),
        ue.access_type,
        nas_security::direction::UPLINK,
        &mac_input,
    );
    let mut nas = vec![0x7E, security_header::INTEGRITY_PROTECTED_AND_CIPHERED];
    nas.extend_from_slice(&mac);
    nas.push(count);
    nas.extend_from_slice(&body);
    nas
}

/// **#2397 item 1.** On the UPLINK NAS TRANSPORT path the first uplink that passes the
/// integrity check establishes the secure exchange, whichever message it is
/// (TS 24.501 §4.4.2.5; the case of an EPS->5GS handover's protected REGISTRATION
/// REQUEST and of an inter-AMF target's first uplink). Here a protected 5GMM STATUS
/// between the AUTHENTICATION RESPONSE and the SECURITY MODE COMPLETE: after it, a
/// plain DEREGISTRATION REQUEST, which §4.4.4.3 processes before the secure exchange, is
/// discarded.
///
/// A mutation that sets the flag only for a verified SECURITY MODE COMPLETE passed every
/// #2373 test; this one fails under it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_verified_uplink_other_than_the_security_mode_complete_establishes_the_exchange() {
    let (_ausf, ausf_port) = authenticating_ausf().await;
    let _env = AusfEnvGuard::acquire(ausf_port).await;
    let mut server = capturing_ngap_server().await;
    let (n, id, ran) = ids(8, 0);
    ue_at(&mut server, n, id, ran, Stage::AfterAuthentication).await;
    let ue = server.ue_auth_state.get(id).expect("the UE").amf_ue;

    // 5GMM STATUS, 5GMM cause #111 "protocol error, unspecified" (TS 24.501 §8.2.29).
    let status = [0x7E, 0x00, message_type::GMM_STATUS, 111];
    uplink(&mut server, id, ran, &ue_sends_protected(&ue, &status, 0)).await;
    assert!(
        secure_exchange(&server, id),
        "the verified 5GMM STATUS established the secure exchange"
    );
    let _ = sent(&mut server);

    uplink(&mut server, id, ran, &deregistration_request(n)).await;
    settle_offloaded_sbi(&mut server).await;
    assert_eq!(
        sent(&mut server),
        Vec::new(),
        "the plain request is discarded"
    );
    assert!(server.ue_auth_state.contains(id), "the UE is kept");
    assert_eq!(running_timer(&server, id), Some(NasProcTimer::T3560));
    server.ue_auth_state.remove(id);
}

/// **#2397 item 2**, TS 24.501 §4.4.4.3 b), §5.4.3.4: an IDENTITY RESPONSE is processed
/// only as the answer to the IDENTITY REQUEST that T3570 supervises, for the identity it
/// asked for.
/// - Before the authentication, with no IDENTITY REQUEST sent (T3560 runs for the
///   AUTHENTICATION REQUEST), a plain response naming another subscriber's SUCI is
///   discarded: the UE's SUCI stays, nothing is sent, no authentication restarts.
///   Before #2397 it replaced the SUCI and restarted the authentication.
/// - After the SMC, with T3570 running for the IMEISV, a protected response carrying a
///   SUCI is discarded the same way, and the IMEISV that was asked for is then taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_identity_response_for_no_outstanding_request_is_discarded() {
    let (_ausf, ausf_port) = authenticating_ausf().await;
    let _env = AusfEnvGuard::acquire(ausf_port).await;
    let mut server = capturing_ngap_server().await;
    let mut other = SUCI;
    other[12] = 0x99;

    let (n, id, ran) = ids(9, 0);
    ue_at(&mut server, n, id, ran, Stage::BeforeAuthentication).await;
    let suci = server.ue_auth_state.get(id).expect("the UE").suci;
    uplink(&mut server, id, ran, &identity_response(&other)).await;
    settle_offloaded_sbi(&mut server).await;
    assert_eq!(
        sent(&mut server),
        Vec::new(),
        "unsolicited: nothing is sent"
    );
    assert_eq!(server.ue_auth_state.get(id).expect("the UE").suci, suci);
    assert_eq!(running_timer(&server, id), Some(NasProcTimer::T3560));
    server.ue_auth_state.remove(id);

    let (n, id, ran) = ids(9, 1);
    ue_at(&mut server, n, id, ran, Stage::AfterSecurityModeControl).await;
    let ue = server.ue_auth_state.get(id).expect("the UE").amf_ue;
    let suci = server.ue_auth_state.get(id).expect("the UE").suci;
    let carried_suci = identity_response(&other);
    uplink(
        &mut server,
        id,
        ran,
        &ue_sends_protected(&ue, &carried_suci, 1),
    )
    .await;
    settle_offloaded_sbi(&mut server).await;
    assert_eq!(
        sent(&mut server),
        Vec::new(),
        "a SUCI for an IMEISV request"
    );
    let state = server.ue_auth_state.get(id).expect("the UE");
    assert_eq!(state.suci, suci, "the SUCI is not replaced");
    assert_eq!(state.amf_ue.pei, None);
    assert_eq!(running_timer(&server, id), Some(NasProcTimer::T3570));

    uplink(
        &mut server,
        id,
        ran,
        &ue_sends_protected(&ue, &identity_response(&IMEISV), 2),
    )
    .await;
    settle_offloaded_sbi(&mut server).await;
    // The registration goes on to its completion (no UDM here, so it ends there).
    assert_ne!(
        running_timer(&server, id),
        Some(NasProcTimer::T3570),
        "the IMEISV asked for answers the request: T3570 stops"
    );
    assert_ne!(sent(&mut server), Vec::new(), "the AMF acts on it");
    server.ue_auth_state.remove(id);
}

/// **#2397 item 3**, TS 24.501 §4.4.2.5: during an N1 mode to N1 mode handover the
/// secure exchange of NAS messages is established by the NAS security parameters the
/// target AMF sends in the AS signalling. A context an inter-AMF target received comes
/// without the flag; the HANDOVER NOTIFY, the UE arrived with those parameters, sets
/// it. Before #2397 plain first-list messages were processed there until the UE's
/// first protected uplink.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_handover_notify_establishes_the_secure_exchange_on_the_target() {
    let mut server = capturing_ngap_server().await;
    let (source, target) = (23_970_101u64, 23_970_102u64);
    super::seed_gnb_session(&server, source).await;
    super::seed_gnb_session(&server, target).await;
    let ue = 23_970_001u64;
    let mut state = UeNasContext::new(ue, 23_971, source, false);
    state.registered = true;
    state.amf_ue.security_context_available = true;
    server.ue_auth_state.insert(ue, state);
    server.handover_target_assoc.insert(ue, (target, 23_972));
    assert!(
        !secure_exchange(&server, ue),
        "as an inter-AMF target receives it"
    );

    server
        .handle_handover_notify(target, &super::handover_notify_pdu(ue, 23_972))
        .await
        .expect("HANDOVER NOTIFY handled");
    assert!(secure_exchange(&server, ue));
    server.forget_ue(ue);
}

/// #2397 item 3: the HANDOVER NOTIFY of an N1 mode to N1 mode handover establishes the
/// secure exchange for a UE with a NAS security context; that of an EPS->5GS handover
/// does not (its protected REGISTRATION REQUEST does, §4.4.2.5 b)).
#[test]
fn only_an_n1_mode_handover_notify_establishes_the_secure_exchange() {
    assert!(notify_establishes_secure_exchange(true, true));
    assert!(!notify_establishes_secure_exchange(false, true));
    assert!(!notify_establishes_secure_exchange(true, false));
}

/// #3201: the AUSF refuses the authentication. The 5GMM cause of the REGISTRATION REJECT is
/// chosen from the `cause` of its ProblemDetails. The UE (home PLMN 999/70) visits 001/01.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registration_reject_has_the_cause_of_the_ausfs_refusal() {
    use nextgcore_sbi::message::{SbiRequest as SReq, SbiResponse as SResp};
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    crate::context::amf_context_init(64, 1024, 4096);
    for (n, status, cause, gmm_cause) in [
        (60, 403, "AUTHENTICATION_REJECTED", 7),
        (61, 403, "INVALID_HN_PUBLIC_KEY_IDENTIFIER", 90),
        (62, 403, "INVALID_SCHEME_OUTPUT", 90),
        (63, 501, "UNSUPPORTED_PROTECTION_SCHEME", 90),
        (64, 403, "SERVING_NETWORK_NOT_AUTHORIZED", 73),
        (65, 404, "USER_NOT_FOUND", 9),
        (66, 403, "", 90),
    ] {
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let ausf = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(addr),
            listener,
        );
        ausf.start(move |_: SReq| async move {
            let mut problem = serde_json::json!({ "status": status });
            if !cause.is_empty() {
                problem["cause"] = cause.into();
            }
            SResp::with_status(status).with_body(problem.to_string(), "application/problem+json")
        })
        .await
        .expect("stand-in AUSF starts");
        let _env = AusfEnvGuard::acquire(addr.port()).await;
        let mut server = capturing_ngap_server().await;
        let (id, ran) = (3_201_000 + u64::from(n), 3_201_000 + u32::from(n));
        server.forced_amf_ue_ngap_id = Some(id);
        server
            .handle_initial_ue_message(ASSOC, &initial_ue_message(ran, registration_request(n)))
            .await
            .expect("INITIAL UE MESSAGE handled");
        let reject = sent(&mut server)
            .into_iter()
            .find_map(|s| match s {
                Sent::DownlinkNas { nas_pdu, .. } => Some(nas_pdu),
                _ => None,
            })
            .expect("a NAS message");
        assert_eq!(
            reject[..4],
            [
                0x7E,
                security_header::PLAIN_NAS_MESSAGE,
                message_type::REGISTRATION_REJECT,
                gmm_cause
            ],
            "{status} {cause}"
        );
        ausf.stop().await.ok();
    }
}
