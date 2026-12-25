//! #2340: a security-protected uplink NAS message from a UE the AMF holds no 5G NAS
//! security context for.
//!
//! The issue's case: amfd restarts and loses its UE contexts. The UE, which still holds
//! its 5G NAS security context, registers again; the AMF does not know its 5G-GUTI and
//! asks for its SUCI in a plain IDENTITY REQUEST, and the UE answers with an IDENTITY
//! RESPONSE integrity protected under the context the AMF no longer has (security
//! header type 1). Each test drives the real Uplink NAS Transport handler with APER
//! NGAP and NAS octets and asserts what the AMF sends and keeps.
//!
//! TS 24.501 §9.1.1: the plain 5GS NAS message follows the 7-octet security header.
//! §4.4.4.3: with no context the MAC cannot be verified, and only the messages that
//! clause names are processed; every other one is discarded.

use super::handler_tests::{decode_sent, ue_protect, uplink_nas_transport, Sent, ASSOC};
use super::initial_registration_tests::AusfEnvGuard;
use super::*;

/// The UE's SUCI (TS 24.501 §9.11.3.4): IMSI format, PLMN 999/70, routing indicator 0,
/// null protection scheme, MSIN 0000000001.
pub(super) const SUCI: [u8; 13] = [
    0x01, 0x99, 0xF9, 0x07, 0xF0, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

/// [`SUCI`] as the AMF records it.
const SUCI_STRING: &str = "suci-0-999-70-0-0-0-0000000001";

/// An IMEISV (TS 24.501 §9.11.3.4, type 5): an identity this AMF requests only once it
/// has a security context.
pub(super) const IMEISV: [u8; 9] = [0x35, 0x21, 0x43, 0x65, 0x87, 0x09, 0x21, 0x43, 0xF5];

/// A plain IDENTITY RESPONSE (TS 24.501 §8.2.22) carrying `identity`, the 5GS mobile
/// identity (LV-E).
pub(super) fn identity_response(identity: &[u8]) -> Vec<u8> {
    let mut nas = vec![
        0x7E,
        security_header::PLAIN_NAS_MESSAGE,
        message_type::IDENTITY_RESPONSE,
    ];
    nas.extend_from_slice(&(identity.len() as u16).to_be_bytes());
    nas.extend_from_slice(identity);
    nas
}

/// The UE `amf_ue_ngap_id` as a restarted AMF holds it once it has asked for the SUCI:
/// the INITIAL UE MESSAGE created its NAS context with no 5G NAS security context
/// (`handle_initial_ue_message_with`), and the IDENTITY REQUEST is out under T3570.
/// `canary` selects the nextgcore-nas-backed decoder.
pub(super) fn awaiting_identity(
    server: &mut NgapServer,
    amf_ue_ngap_id: u64,
    ran: u32,
    canary: bool,
) {
    crate::context::amf_context_init(64, 1024, 4096);
    let mut ue = UeNasContext::new(amf_ue_ngap_id, ran, ASSOC, canary);
    ue.amf_ue.access_type = ACCESS_TYPE_3GPP;
    ue.amf_ue.registration_type = crate::gmm_build::registration_type::MOBILITY_UPDATING;
    assert!(!ue.amf_ue.security_context_available);
    // #2397: the IDENTITY REQUEST T3570 supervises asked for the SUCI.
    ue.identity_requested = Some(mobile_identity_type::SUCI);
    server.ue_auth_state.insert(amf_ue_ngap_id, ue);
    // No PDU to resend: no test here lets T3570 expire.
    server.arm_retx(
        amf_ue_ngap_id,
        NasProcTimer::T3570,
        Vec::new(),
        RetxNas::Plain,
    );
}

/// A stand-in AUSF that answers every UE authentication with a 5G-AKA vector, under
/// the authentication context `ctx-2340`. Keep the server alive.
async fn challenging_ausf() -> (nextgcore_sbi::server::SbiServer, u16) {
    use nextgcore_sbi::message::{SbiRequest as SReq, SbiResponse as SResp};
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let vector = serde_json::json!({
        "authType": "5G_AKA",
        "5gAuthData": {
            "rand": hex::encode([0x3Cu8; 16]),
            "autn": hex::encode([0x11u8; 16]),
            "hxresStar": hex::encode([0x22u8; 16]),
        },
    })
    .to_string();
    let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let server = nextgcore_sbi::server::SbiServer::on_listener(
        nextgcore_sbi::server::SbiServerConfig::new(addr),
        listener,
    );
    server
        .start(move |req: SReq| {
            let vector = vector.clone();
            async move {
                if req.header.uri.ends_with("/ue-authentications") {
                    SResp::with_status(201)
                        .with_body(vector, "application/json")
                        .with_header(
                            "location",
                            "http://127.0.0.1/nausf-auth/v1/ue-authentications/ctx-2340",
                        )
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

/// The NAS-PDU of every DOWNLINK NAS TRANSPORT sent since the last call.
fn downlink_nas(server: &mut NgapServer) -> Vec<Vec<u8>> {
    take_sent_ngap(server)
        .iter()
        .filter_map(|(_, pdu)| match decode_sent(pdu) {
            Sent::DownlinkNas { nas_pdu, .. } => Some(nas_pdu),
            _ => None,
        })
        .collect()
}

/// The issue's case: the IDENTITY RESPONSE with the SUCI, integrity protected under the
/// context the restarted AMF lost, is read from after its security header and processed
/// (TS 24.501 §4.4.4.3 b)): T3570 stops, the SUCI is recorded, and the AMF goes on to
/// authenticate the UE. On both decode paths, and the plain response as before.
///
/// Before #2340 the protected one's message type was read from MAC octet 1 and it was
/// dropped as an unhandled message type, so the registration never recovered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_identity_response_protected_under_a_lost_context_starts_authentication() {
    let (_ausf, ausf_port) = challenging_ausf().await;
    let _env = AusfEnvGuard::acquire(ausf_port).await;
    let mut server = capturing_ngap_server().await;
    let response = identity_response(&SUCI);
    // The UE's uplink NAS COUNT goes on from its old context.
    let protected = ue_protect(&response, 3);
    assert_eq!(protected[1], security_header::INTEGRITY_PROTECTED);
    assert_eq!(&protected[7..], &response[..]);

    for (what, canary, amf_ue_ngap_id, ran, nas) in [
        ("protected", false, 23_400_001u64, 41u32, &protected),
        (
            "protected, canary decoder",
            true,
            23_400_002,
            42,
            &protected,
        ),
        ("plain", false, 23_400_003, 43, &response),
    ] {
        awaiting_identity(&mut server, amf_ue_ngap_id, ran, canary);
        server
            .handle_uplink_nas_transport(ASSOC, &uplink_nas_transport(amf_ue_ngap_id, ran, nas))
            .await
            .expect("Uplink NAS Transport handled");

        let sent = downlink_nas(&mut server);
        assert_eq!(sent.len(), 1, "{what}: one answer: {sent:02x?}");
        assert_eq!(
            &sent[0][..3],
            &[
                0x7E,
                security_header::PLAIN_NAS_MESSAGE,
                message_type::AUTHENTICATION_REQUEST
            ],
            "{what}: the AMF authenticates the UE it has now identified"
        );
        let ue = server.ue_auth_state.get(amf_ue_ngap_id).expect("the UE");
        assert_eq!(ue.suci, SUCI_STRING, "{what}");
        assert_eq!(ue.amf_ue.suci.as_deref(), Some(SUCI_STRING), "{what}");
        assert_eq!(
            ue.procedure
                .authentication
                .as_ref()
                .map(|a| a.auth_ctx_id.as_str()),
            Some("ctx-2340"),
            "{what}: the AUSF's answer"
        );
        assert!(
            matches!(
                ue.retx,
                Some(NasRetx {
                    timer: NasProcTimer::T3560,
                    ..
                })
            ),
            "{what}: T3570 stopped, the Authentication Request under T3560"
        );
        assert!(
            !ue.amf_ue.security_context_available,
            "{what}: nothing was verified, so no security context is assumed"
        );
        server.ue_auth_state.remove(amf_ue_ngap_id);
    }
}

/// A protected uplink message with no context that §4.4.4.3 does not let through, or
/// that cannot be read without the context, is discarded: nothing is sent, the UE is not
/// registered, T3570 still runs and no identity is taken from it.
///
/// MAC octet 1 of every frame here is 0x43, REGISTRATION COMPLETE's message type, and a
/// ciphered body reads like a REGISTRATION COMPLETE too. Before #2340 each frame was
/// dispatched on that MAC octet and marked the UE registered; a fix that read past the
/// header but skipped the §4.4.4.3 gate, or read a ciphered body, would act on them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_protected_uplink_with_no_security_context_is_discarded_unless_4_4_4_3_names_it() {
    let mut server = capturing_ngap_server().await;
    let frame = |header_type: u8, body: &[u8]| {
        let mut nas = vec![0x7E, header_type, 0x43, 0x5A, 0xC3, 0x0F, 0x04];
        nas.extend_from_slice(body);
        nas
    };
    let registration_complete = [0x7E, 0x00, message_type::REGISTRATION_COMPLETE];
    let cases = [
        (
            "REGISTRATION COMPLETE",
            frame(security_header::INTEGRITY_PROTECTED, &registration_complete),
        ),
        (
            "UL NAS TRANSPORT",
            frame(
                security_header::INTEGRITY_PROTECTED,
                &[0x7E, 0x00, message_type::UL_NAS_TRANSPORT, 0x01, 0x00, 0x00],
            ),
        ),
        (
            "DEREGISTRATION REQUEST (switch off), which the AMF may ignore",
            frame(
                security_header::INTEGRITY_PROTECTED,
                &super::handler_tests::switch_off_deregistration_request(),
            ),
        ),
        (
            "IDENTITY RESPONSE with an IMEISV, not a SUCI",
            frame(
                security_header::INTEGRITY_PROTECTED,
                &identity_response(&IMEISV),
            ),
        ),
        (
            "ciphered",
            frame(
                security_header::INTEGRITY_PROTECTED_AND_CIPHERED,
                &registration_complete,
            ),
        ),
        (
            "ciphered with a new security context",
            frame(
                security_header::INTEGRITY_PROTECTED_AND_CIPHERED_WITH_NEW_5G_NAS_SECURITY_CONTEXT,
                &registration_complete,
            ),
        ),
    ];

    let mut amf_ue_ngap_id = 23_400_100u64;
    for canary in [false, true] {
        for (what, nas) in &cases {
            amf_ue_ngap_id += 1;
            awaiting_identity(&mut server, amf_ue_ngap_id, 50, canary);
            server
                .handle_uplink_nas_transport(ASSOC, &uplink_nas_transport(amf_ue_ngap_id, 50, nas))
                .await
                .expect("discarding is not an error");

            let what = format!("{what} (canary decoder: {canary})");
            assert_eq!(
                take_sent_ngap(&mut server),
                Vec::<(u64, Vec<u8>)>::new(),
                "{what}: nothing is sent"
            );
            let ue = server
                .ue_auth_state
                .get(amf_ue_ngap_id)
                .unwrap_or_else(|| panic!("{what}: the UE context is kept"));
            assert!(!ue.registered, "{what}: the UE is not registered");
            assert!(
                matches!(
                    ue.retx,
                    Some(NasRetx {
                        timer: NasProcTimer::T3570,
                        ..
                    })
                ),
                "{what}: T3570 still runs"
            );
            assert_eq!(ue.suci, "", "{what}");
            assert_eq!(ue.amf_ue.pei, None, "{what}");
            server.ue_auth_state.remove(amf_ue_ngap_id);
        }
    }
}

/// A protected REGISTRATION REQUEST with no context is processed, as an unprotected one
/// (§4.4.4.3 a)): nothing in it was verified, so the §4.4.6 cleartext-IE gate applies,
/// and this request's Requested NSSAI, a non-cleartext IE, has it rejected with #95.
/// Taken as integrity protected it would pass the gate and go on to the AUSF, which a
/// down port here answers with a different REGISTRATION REJECT.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_protected_registration_request_with_no_security_context_is_taken_as_unprotected() {
    let ausf = nextgcore_sbi::test_support::down_port();
    let _env = AusfEnvGuard::acquire(ausf.port()).await;
    let mut server = capturing_ngap_server().await;
    let request = super::sample_registration_request();

    for (canary, amf_ue_ngap_id) in [(false, 23_400_201u64), (true, 23_400_202)] {
        awaiting_identity(&mut server, amf_ue_ngap_id, 60, canary);
        let nas = ue_protect(&request, 4);
        server
            .handle_uplink_nas_transport(ASSOC, &uplink_nas_transport(amf_ue_ngap_id, 60, &nas))
            .await
            .expect("Uplink NAS Transport handled");

        let sent = downlink_nas(&mut server);
        assert_eq!(sent.len(), 1, "canary={canary}: {sent:02x?}");
        assert_eq!(
            &sent[0][..4],
            &[
                0x7E,
                security_header::PLAIN_NAS_MESSAGE,
                message_type::REGISTRATION_REJECT,
                GmmCause::SemanticallyIncorrectMessage as u8,
            ],
            "canary={canary}: REGISTRATION REJECT #95"
        );
        server.ue_auth_state.remove(amf_ue_ngap_id);
    }
}

/// The same defect under a security context with 5G-IA0 and 5G-EA0, the unauthenticated
/// emergency registration's (TS 33.501 §10.2.2.2,
/// `continue_unauthenticated_emergency_registration`): nothing is verified or
/// deciphered, the message is still regarded as
/// integrity protected (TS 24.501 §4.4.4.1), and it is the plain message after the
/// header. The SECURITY MODE COMPLETE (security header type 4, an all-zero MAC) is
/// handled: T3560 stops, and with no IMEISV in it the AMF asks for one.
///
/// Before #2340 its message type was read from the zero MAC octet: "unhandled 5GMM
/// message type 0x00", and the emergency registration stopped there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_security_mode_complete_under_ia0_and_ea0_is_handled() {
    let mut server = capturing_ngap_server().await;
    let complete = [0x7E, 0x04, 0, 0, 0, 0, 0x00, 0x7E, 0x00, 0x5E];
    for (canary, amf_ue_ngap_id) in [(false, 23_400_301u64), (true, 23_400_302)] {
        crate::context::amf_context_init(64, 1024, 4096);
        let mut ue = UeNasContext::new(amf_ue_ngap_id, 70, ASSOC, canary);
        ue.amf_ue.access_type = ACCESS_TYPE_3GPP;
        ue.amf_ue.registration_type = crate::gmm_build::registration_type::EMERGENCY;
        ue.amf_ue.unauthenticated_emergency = true;
        ue.amf_ue.selected_int_algorithm = 0;
        ue.amf_ue.selected_enc_algorithm = 0;
        // The SECURITY MODE COMMAND's encode took the context into use.
        ue.amf_ue.security_context_available = true;
        server.ue_auth_state.insert(amf_ue_ngap_id, ue);
        server.arm_retx(
            amf_ue_ngap_id,
            NasProcTimer::T3560,
            Vec::new(),
            RetxNas::Plain,
        );

        server
            .handle_uplink_nas_transport(
                ASSOC,
                &uplink_nas_transport(amf_ue_ngap_id, 70, &complete),
            )
            .await
            .expect("Uplink NAS Transport handled");

        let sent = downlink_nas(&mut server);
        assert_eq!(sent.len(), 1, "canary={canary}: {sent:02x?}");
        assert_eq!(
            sent[0].get(7..),
            Some(&crate::gmm_build::build_identity_request(mobile_identity_type::IMEISV)[..]),
            "canary={canary}: the IDENTITY REQUEST for the IMEISV, under the null algorithms"
        );
        let ue = server.ue_auth_state.get(amf_ue_ngap_id).expect("the UE");
        assert!(
            matches!(
                ue.retx,
                Some(NasRetx {
                    timer: NasProcTimer::T3570,
                    ..
                })
            ),
            "canary={canary}: T3560 stopped, T3570 runs"
        );
        assert!(ue.pei_requested, "canary={canary}");
        server.ue_auth_state.remove(amf_ue_ngap_id);
    }
}

/// #2340 review m2: the issue's registration goes on past the AUTHENTICATION REQUEST. The
/// UE's AUTHENTICATION RESPONSE is protected under the lost context too (security header
/// type 1, a MAC under a key the AMF does not have); §4.4.4.3 c) processes it unverified,
/// as the MAC "cannot be verified, as the 5G NAS security context is not available",
/// the AUSF confirms, and the AMF sends the SECURITY MODE COMMAND that takes a new context
/// into use. On both decode paths.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_authentication_response_protected_under_a_lost_context_reaches_the_smc() {
    use super::initial_registration_tests::{
        authenticating_ue, authentication_response, confirming_ausf,
    };
    let supi = "imsi-999700000002340";
    let (_ausf, ausf_port) = confirming_ausf("AUTHENTICATION_SUCCESS", supi).await;
    let _env = AusfEnvGuard::acquire(ausf_port).await;
    let mut server = capturing_ngap_server().await;
    let protected = ue_protect(&authentication_response(), 5);
    assert_eq!(protected[1], security_header::INTEGRITY_PROTECTED);

    for (canary, amf_ue_ngap_id, ran) in [(false, 23_400_501u64, 91u32), (true, 23_400_502, 92)] {
        authenticating_ue(
            &mut server,
            amf_ue_ngap_id,
            ran,
            crate::gmm_build::registration_type::INITIAL,
        );
        server.ue_auth_state.with_mut(amf_ue_ngap_id, |s| {
            assert!(!s.amf_ue.security_context_available);
            s.amf_ue.use_nextgcore_nas_security = canary;
        });
        server
            .handle_uplink_nas_transport(
                ASSOC,
                &uplink_nas_transport(amf_ue_ngap_id, ran, &protected),
            )
            .await
            .expect("Uplink NAS Transport handled");

        let sent = downlink_nas(&mut server);
        assert_eq!(sent.len(), 1, "canary={canary}: one answer: {sent:02x?}");
        assert_eq!(
            sent[0][1],
            security_header::INTEGRITY_PROTECTED_WITH_NEW_5G_NAS_SECURITY_CONTEXT,
            "canary={canary}"
        );
        assert_eq!(
            sent[0].get(7..10),
            Some(&[0x7E, 0x00, message_type::SECURITY_MODE_COMMAND][..]),
            "canary={canary}: the SECURITY MODE COMMAND"
        );
        let ue = server.ue_auth_state.get(amf_ue_ngap_id).expect("the UE");
        assert_eq!(ue.amf_ue.supi.as_deref(), Some(supi), "canary={canary}");
        take_sent_ngap(&mut server);
        server.forget_ue(amf_ue_ngap_id);
    }
}

/// #2340 review m1: a protected SERVICE REQUEST from a REGISTERED UE the AMF holds no
/// security context for, with a MAC nobody can verify, is answered SERVICE REJECT #9 "UE
/// identity cannot be derived by the network" (TS 24.501 §5.6.1.5), and the UE is kept.
///
/// From CM-IDLE, in an INITIAL UE MESSAGE: the UE is found by its 5G-S-TMSI and stays
/// where it was, CM-IDLE under its old NGAP ID. Before #2340 the decoder accepted any MAC
/// as verified here (the fixture's algorithms are 5G-IA0, a UE's defaults), and the UE
/// moved to the new connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_protected_service_request_from_cm_idle_with_no_security_context_is_rejected() {
    // The CM-IDLE Service Request consumes the process-global paging map.
    let _pages = crate::context::PAGING_MAP_TEST_LOCK.lock().await;
    crate::context::amf_context_init(64, 1024, 4096);
    let mut server = capturing_ngap_server().await;
    for (canary, old_id, new_id) in [
        (false, 23_400_601u64, 23_400_602u64),
        (true, 23_400_603, 23_400_604),
    ] {
        let mut ue = super::idle_registered_ue(old_id);
        ue.amf_ue.security_context_available = false;
        ue.amf_ue.use_nextgcore_nas_security = canary;
        server.ue_auth_state.insert(old_id, ue);
        server.forced_amf_ue_ngap_id = Some(new_id);
        let request = super::protected_service_request([0x43, 1, 2, 3], old_id as u32);

        server
            .handle_initial_ue_message(ASSOC, &super::service_request_initial_ue(request))
            .await
            .expect("Initial UE Message handled");

        assert_eq!(
            downlink_nas(&mut server),
            vec![vec![
                0x7E,
                security_header::PLAIN_NAS_MESSAGE,
                message_type::SERVICE_REJECT,
                GmmCause::UeIdentityCannotBeDerivedByTheNetwork as u8,
            ]],
            "canary={canary}: SERVICE REJECT #9"
        );
        let kept = server
            .ue_auth_state
            .get(old_id)
            .unwrap_or_else(|| panic!("canary={canary}: the UE is kept under its old ID"));
        assert!(kept.is_cm_idle(), "canary={canary}: still CM-IDLE");
        assert!(
            server.ue_auth_state.get(new_id).is_none(),
            "canary={canary}: nothing moved to the new connection"
        );
        server.forced_amf_ue_ngap_id = None;
        server.ue_auth_state.remove(old_id);
    }
}

/// #2340 review m1, the same on the UE's NG connection: a protected SERVICE REQUEST in an
/// UPLINK NAS TRANSPORT from a registered CM-CONNECTED UE with no security context is
/// processed unverified (§4.4.4.3, second list, h)) and answered SERVICE REJECT #9. A gate that
/// discarded it would leave the UE with no answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_protected_service_request_on_the_connection_with_no_security_context_is_rejected() {
    let mut server = capturing_ngap_server().await;
    for (canary, amf_ue_ngap_id, ran) in [(false, 23_400_701u64, 93u32), (true, 23_400_702, 94)] {
        crate::context::amf_context_init(64, 1024, 4096);
        let mut ue = UeNasContext::new(amf_ue_ngap_id, ran, ASSOC, canary);
        ue.amf_ue.access_type = ACCESS_TYPE_3GPP;
        ue.registered = true;
        assert!(!ue.amf_ue.security_context_available);
        server.ue_auth_state.insert(amf_ue_ngap_id, ue);
        let request = super::protected_service_request([0x43, 1, 2, 3], amf_ue_ngap_id as u32);

        server
            .handle_uplink_nas_transport(
                ASSOC,
                &uplink_nas_transport(amf_ue_ngap_id, ran, &request),
            )
            .await
            .expect("Uplink NAS Transport handled");

        assert_eq!(
            downlink_nas(&mut server),
            vec![vec![
                0x7E,
                security_header::PLAIN_NAS_MESSAGE,
                message_type::SERVICE_REJECT,
                GmmCause::UeIdentityCannotBeDerivedByTheNetwork as u8,
            ]],
            "canary={canary}: SERVICE REJECT #9"
        );
        assert!(
            server.ue_auth_state.contains(amf_ue_ngap_id),
            "canary={canary}: the UE is kept"
        );
        take_sent_ngap(&mut server);
        server.ue_auth_state.remove(amf_ue_ngap_id);
    }
}

/// The §4.4.4.3 mapping over its domain: the messages the clause names, IDENTITY
/// RESPONSE only with a SUCI, DEREGISTRATION REQUEST ignored, and nothing else.
#[test]
fn the_messages_processed_without_a_security_context_are_the_ones_4_4_4_3_names() {
    let plain = |message_type: u8| vec![0x7E, 0x00, message_type, 0x00];
    for named in [
        message_type::REGISTRATION_REQUEST,
        message_type::AUTHENTICATION_RESPONSE,
        message_type::AUTHENTICATION_FAILURE,
        message_type::SECURITY_MODE_REJECT,
        message_type::DEREGISTRATION_ACCEPT_TO_UE,
        message_type::SERVICE_REQUEST,
    ] {
        assert!(
            processed_without_security_context(&plain(named)),
            "0x{named:02x} is named by §4.4.4.3"
        );
    }
    assert!(processed_without_security_context(&identity_response(
        &SUCI
    )));
    for not_processed in [
        identity_response(&IMEISV),
        identity_response(&[]),
        vec![0x7E, 0x00, message_type::IDENTITY_RESPONSE],
        plain(message_type::DEREGISTRATION_REQUEST_FROM_UE),
        plain(message_type::REGISTRATION_COMPLETE),
        plain(message_type::UL_NAS_TRANSPORT),
        plain(message_type::SECURITY_MODE_COMPLETE),
        plain(message_type::CONFIGURATION_UPDATE_COMPLETE),
        plain(message_type::GMM_STATUS),
        plain(message_type::NOTIFICATION_RESPONSE),
        plain(message_type::UAV_TRACKING_REPORT),
        vec![0x7E, 0x00],
    ] {
        assert!(
            !processed_without_security_context(&not_processed),
            "{not_processed:02x?} is not processed unverified"
        );
    }
}
