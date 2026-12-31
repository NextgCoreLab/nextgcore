//! #2370: TS 24.501 §4.4.4.3 handling of security-protected uplink NAS messages
//! whose integrity check fails (bad MAC or replayed/old COUNT).
//!
//! - Until `UeNasContext::secure_exchange` is established on the NAS signalling
//!   connection (`!secure_exchange`), `handle_uplink_nas_transport` routes a
//!   `MacVerificationFailed` decode through `handle_integrity_check_failure`:
//!   - `REGISTRATION REQUEST` (initial, mobility, periodic update, emergency) re-runs
//!     authentication rather than accepting or discarding, on the UE's own context
//!     from CM-IDLE too, and a failed authentication leaves that context unchanged;
//!   - `SERVICE REQUEST` answers with plain `SERVICE REJECT` #9, except from a UE with
//!     an emergency PDU session: authentication, security mode control with RINMR, and
//!     the request served from the SECURITY MODE COMPLETE with every non-emergency PDU
//!     session released locally, on the connection and from CM-IDLE;
//!   - `IDENTITY RESPONSE` (SUCI), `AUTHENTICATION RESPONSE`, `AUTHENTICATION
//!     FAILURE`, `SECURITY MODE REJECT` and `DEREGISTRATION ACCEPT` are processed
//!     unverified, so the re-authentication of a desynchronised UE completes;
//!   - every other message (`DEREGISTRATION REQUEST`, `UL NAS TRANSPORT`,
//!     `SECURITY MODE COMPLETE`, `REGISTRATION COMPLETE`,
//!     `CONFIGURATION UPDATE COMPLETE`) is discarded.
//! - Once `secure_exchange` is established (`secure_exchange == true`, e.g. after
//!   a verified `SECURITY MODE COMPLETE` or verified idle resume), EVERY uplink
//!   message that fails the integrity check is discarded unconditionally.

use super::handler_tests::{
    activating_smf, decode_sent, switch_off_deregistration_request, uplink_nas_transport, Sent,
    ASSOC,
};
use super::initial_registration_tests::AusfEnvGuard;
use super::*;

const RES_STAR: [u8; 16] = [0x5A; 16];
const RAND: [u8; 16] = [0x3C; 16];

fn hxres_star() -> [u8; 16] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(RAND);
    hasher.update(RES_STAR);
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[16..32]);
    out
}

pub(super) async fn authenticating_ausf() -> (nextgcore_sbi::server::SbiServer, u16) {
    let (server, port, _) = recording_ausf().await;
    (server, port)
}

/// [`authenticating_ausf`], which also records the body of every UE authentication
/// request it is sent.
async fn recording_ausf() -> (
    nextgcore_sbi::server::SbiServer,
    u16,
    Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
) {
    use nextgcore_sbi::message::{SbiRequest as SReq, SbiResponse as SResp};
    let seen: Arc<std::sync::Mutex<Vec<serde_json::Value>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = Arc::clone(&seen);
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
    let authentications = super::plain_5gmm_gate_tests::Authentications::default();
    let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let server = nextgcore_sbi::server::SbiServer::on_listener(
        nextgcore_sbi::server::SbiServerConfig::new(addr),
        listener,
    );
    server
        .start(move |req: SReq| {
            let (vector, authentications) = (vector.clone(), authentications.clone());
            let sink = Arc::clone(&sink);
            async move {
                if req.header.uri.ends_with("/ue-authentications") {
                    let body: serde_json::Value = req
                        .http
                        .content
                        .as_deref()
                        .and_then(|c| serde_json::from_str(c).ok())
                        .unwrap_or_default();
                    sink.lock().expect("sink").push(body);
                }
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
    (server, addr.port(), seen)
}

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
        0x23,
        0x70,
        ((n % 10) << 4) | (n / 10),
    ]
}

fn suci_string(n: u8) -> String {
    let d1 = n / 10;
    let d0 = n % 10;
    format!("suci-0-999-70-0-0-0-00003207{d1}{d0}")
}

fn initial_registration_request(n: u8) -> Vec<u8> {
    let mut nas = vec![
        0x7E,
        security_header::PLAIN_NAS_MESSAGE,
        message_type::REGISTRATION_REQUEST,
        0x79,
    ];
    let s = suci(n);
    nas.extend_from_slice(&(s.len() as u16).to_be_bytes());
    nas.extend_from_slice(&s);
    nas.extend_from_slice(&[0x2E, 0x02, 0xF0, 0xF0]);
    nas
}

pub(super) fn initial_ue_message(ran_ue_ngap_id: u32, nas: Vec<u8>) -> Vec<u8> {
    crate::gnb_pdus::initial_ue_message(&crate::ngap_types::InitialUeMessage {
        ran_ue_ngap_id,
        nas_pdu: nas,
        user_location_info: test_user_location(0x74, 0x0005_1200),
        rrc_establishment_cause: crate::ngap_types::RrcEstablishmentCause::MoSignalling,
        ue_context_request: None,
        allowed_nssai: Vec::new(),
    })
}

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

pub(super) fn protect_uplink(ue: &AmfUe, plain: &[u8], sht: u8, count: u32) -> Vec<u8> {
    let ciphered = matches!(
        sht,
        security_header::INTEGRITY_PROTECTED_AND_CIPHERED
            | security_header::INTEGRITY_PROTECTED_AND_CIPHERED_WITH_NEW_5G_NAS_SECURITY_CONTEXT
    );
    let mut payload = plain.to_vec();
    if ciphered && ue.selected_enc_algorithm != 0 {
        nas_security::nas_encrypt(
            ue.selected_enc_algorithm,
            &ue.knas_enc,
            count,
            ue.access_type,
            nas_security::direction::UPLINK,
            &mut payload,
        );
    }
    let sqn = (count & 0xFF) as u8;
    let mut mac_input = vec![sqn];
    mac_input.extend_from_slice(&payload);
    let mac = nas_security::nas_mac_calculate(
        ue.selected_int_algorithm,
        &ue.knas_int,
        count,
        ue.access_type,
        nas_security::direction::UPLINK,
        &mac_input,
    );
    let mut out = vec![0x7E, sht];
    out.extend_from_slice(&mac);
    out.push(sqn);
    out.extend_from_slice(&payload);
    out
}

pub(super) fn ue_reads(ue: &AmfUe, nas: &[u8]) -> Vec<u8> {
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

fn sent(server: &mut NgapServer) -> Vec<Sent> {
    take_sent_ngap(server)
        .iter()
        .map(|(_, pdu)| decode_sent(pdu))
        .collect()
}

pub(super) fn downlink_nas(server: &mut NgapServer) -> Vec<Vec<u8>> {
    sent(server)
        .into_iter()
        .filter_map(|s| match s {
            Sent::DownlinkNas { nas_pdu, .. } => Some(nas_pdu),
            _ => None,
        })
        .collect()
}

pub(super) async fn uplink(server: &mut NgapServer, id: u64, ran: u32, nas: &[u8]) {
    server
        .handle_uplink_nas_transport(ASSOC, &uplink_nas_transport(id, ran, nas))
        .await
        .expect("UPLINK NAS TRANSPORT handled");
}

fn running_timer(server: &NgapServer, id: u64) -> Option<NasProcTimer> {
    server
        .ue_auth_state
        .with_mut(id, |s| s.retx.as_ref().map(|r| r.timer))
        .flatten()
}

fn secure_exchange(server: &NgapServer, id: u64) -> bool {
    server
        .ue_auth_state
        .with_mut(id, |s| s.secure_exchange)
        .expect("UE context exists")
}

/// Build a plain GUTI REGISTRATION REQUEST matching `super::local_guami()`.
pub(super) fn local_guti_registration_request(reg_type: u8, tmsi: u32) -> Vec<u8> {
    let g = super::local_guami();
    let set_hi = (g.amf_id.set >> 2) as u8;
    let set_lo_ptr = (((g.amf_id.set & 0x03) as u8) << 6) | (g.amf_id.pointer & 0x3F);
    let mut rr = vec![
        0x7E,
        security_header::PLAIN_NAS_MESSAGE,
        message_type::REGISTRATION_REQUEST,
        0x10 | reg_type,
        0x00,
        0x0B,
        0xF2,
        0x00,
        0xF1,
        0x10,
        g.amf_id.region,
        set_hi,
        set_lo_ptr,
    ];
    rr.extend_from_slice(&tmsi.to_be_bytes());
    rr
}

/// Seed a registered UE with a real 5G NAS security context (NIA2/NEA2) whose
/// `secure_exchange` flag is `established`, and whose `current_guti` matches
/// `local_guti_registration_request(_, tmsi)`.
pub(super) fn seed_secured_ue(
    server: &mut NgapServer,
    id: u64,
    ran: u32,
    tmsi: u32,
    n: u8,
    canary: bool,
    established: bool,
) {
    let mut ctx = UeNasContext::new(id, ran, ASSOC, canary);
    let guti = super::guti_from(&super::local_guami(), tmsi);
    ctx.registered = true;
    ctx.secure_exchange = established;
    ctx.suci = suci_string(n);
    ctx.amf_ue.suci = Some(ctx.suci.clone());
    ctx.amf_ue.supi = Some(format!("imsi-9997000003207{n:02}"));
    ctx.amf_ue.current_guti = guti.clone();
    ctx.amf_ue.next_guti = guti;
    ctx.amf_ue.current_m_tmsi = Some(tmsi);
    ctx.amf_ue.access_type = ACCESS_TYPE_3GPP;
    ctx.amf_ue.security_context_available = true;
    ctx.amf_ue.selected_int_algorithm = 2;
    ctx.amf_ue.selected_enc_algorithm = 2;
    ctx.amf_ue.knas_int = [0x11; 16];
    ctx.amf_ue.knas_enc = [0x22; 16];
    ctx.amf_ue.ue_security_capability = UeSecurityCapability {
        ea: 0xF0,
        ia: 0xF0,
        eea: 0,
        eia: 0,
    };
    ctx.amf_ue.ul_count = 4;
    ctx.amf_ue.ul_count_established = true;
    server.ue_auth_state.insert(id, ctx);
}

/// Take UE `n` through INITIAL UE MESSAGE -> AUTHENTICATION RESPONSE -> SECURITY MODE
/// COMMAND (stopping before SECURITY MODE COMPLETE, so `security_context_available` is
/// true and `secure_exchange` is false), or all the way through SECURITY MODE COMPLETE
/// (`establish_secure_exchange = true`).
async fn drive_to_smc(
    server: &mut NgapServer,
    n: u8,
    id: u64,
    ran: u32,
    canary: bool,
    establish_secure_exchange: bool,
) {
    crate::context::amf_context_init(64, 1024, 4096);
    server.forced_amf_ue_ngap_id = Some(id);
    server
        .handle_initial_ue_message(
            ASSOC,
            &initial_ue_message(ran, initial_registration_request(n)),
        )
        .await
        .expect("INITIAL UE MESSAGE handled");
    server.forced_amf_ue_ngap_id = None;
    server.ue_auth_state.with_mut(id, |s| {
        s.amf_ue.use_nextgcore_nas_security = canary;
    });
    let auth_req = downlink_nas(server);
    assert_eq!(auth_req.len(), 1);
    assert_eq!(auth_req[0][2], message_type::AUTHENTICATION_REQUEST);

    uplink(server, id, ran, &authentication_response()).await;
    let smc = downlink_nas(server);
    assert_eq!(smc.len(), 1);
    assert_eq!(
        smc[0][1],
        security_header::INTEGRITY_PROTECTED_WITH_NEW_5G_NAS_SECURITY_CONTEXT
    );
    assert_eq!(smc[0][9], message_type::SECURITY_MODE_COMMAND);
    assert!(!secure_exchange(server, id));

    if establish_secure_exchange {
        let ue = server.ue_auth_state.get(id).expect("UE").amf_ue;
        let complete = protect_uplink(
            &ue,
            &[
                0x7E,
                security_header::PLAIN_NAS_MESSAGE,
                message_type::SECURITY_MODE_COMPLETE,
            ],
            security_header::INTEGRITY_PROTECTED_AND_CIPHERED_WITH_NEW_5G_NAS_SECURITY_CONTEXT,
            0,
        );
        uplink(server, id, ran, &complete).await;
        let id_req = downlink_nas(server);
        assert_eq!(id_req.len(), 1);
        assert_eq!(ue_reads(&ue, &id_req[0])[2], message_type::IDENTITY_REQUEST);
        assert!(secure_exchange(server, id));
    }
}

/// Before `secure_exchange` is established, a MAC-failed (or replayed-COUNT)
/// REGISTRATION REQUEST (mobility update, periodic update, or §4.4.6 initial format
/// with a NAS message container) arriving in UPLINK NAS TRANSPORT reaches
/// `handle_integrity_check_failure` and triggers fresh authentication on both decoders.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mac_failed_registration_request_before_secure_exchange_reauthenticates() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_ausf, ausf_port) = authenticating_ausf().await;
    let _env = AusfEnvGuard::acquire(ausf_port).await;
    crate::context::amf_context_init(64, 1024, 4096);
    let _guamis = super::serve_only_local_guami();
    let mut server = capturing_ngap_server().await;

    let mut idx = 0u64;
    for canary in [false, true] {
        for (label, reg_type, sht, with_container, replay) in [
            (
                "mobility SHT1 bad MAC",
                crate::gmm_build::registration_type::MOBILITY_UPDATING,
                security_header::INTEGRITY_PROTECTED,
                false,
                false,
            ),
            (
                "mobility SHT1 with 0x71 container bad MAC",
                crate::gmm_build::registration_type::MOBILITY_UPDATING,
                security_header::INTEGRITY_PROTECTED,
                true,
                false,
            ),
            (
                "mobility SHT2 bad MAC",
                crate::gmm_build::registration_type::MOBILITY_UPDATING,
                security_header::INTEGRITY_PROTECTED_AND_CIPHERED,
                false,
                false,
            ),
            (
                "periodic SHT1 bad MAC",
                crate::gmm_build::registration_type::PERIODIC_UPDATING,
                security_header::INTEGRITY_PROTECTED,
                false,
                false,
            ),
            (
                "periodic SHT2 bad MAC",
                crate::gmm_build::registration_type::PERIODIC_UPDATING,
                security_header::INTEGRITY_PROTECTED_AND_CIPHERED,
                false,
                false,
            ),
            (
                "mobility SHT1 replayed COUNT",
                crate::gmm_build::registration_type::MOBILITY_UPDATING,
                security_header::INTEGRITY_PROTECTED,
                false,
                true,
            ),
            // §4.4.4.3 defers an emergency registration to §5.5.1.2.3, where skipping
            // the authentication is an AMF configuration ("may"); this AMF does not
            // skip it (#2370 review m5).
            (
                "emergency SHT1 bad MAC",
                crate::gmm_build::registration_type::EMERGENCY,
                security_header::INTEGRITY_PROTECTED,
                false,
                false,
            ),
        ] {
            idx += 1;
            let id = 23_700_100 + idx;
            let ran = 2_370_100 + idx as u32;
            let tmsi = 0x2370_0100 + idx as u32;
            let n = idx as u8;
            seed_secured_ue(&mut server, id, ran, tmsi, n, canary, false);
            let ue = server.ue_auth_state.get(id).expect("UE").amf_ue;

            let rr = local_guti_registration_request(reg_type, tmsi);
            let mut nas = if with_container {
                protected_initial_registration(&ue, &rr, &rr, 5)
            } else {
                protect_uplink(&ue, &rr, sht, if replay { 4 } else { 5 })
            };
            if !replay {
                nas[2] ^= 0xFF;
            }

            uplink(&mut server, id, ran, &nas).await;

            let sent = downlink_nas(&mut server);
            assert_eq!(
                sent.len(),
                1,
                "canary={canary} {label}: expected AUTHENTICATION REQUEST, got {sent:02x?}"
            );
            assert_eq!(
                &sent[0][..3],
                &[
                    0x7E,
                    security_header::PLAIN_NAS_MESSAGE,
                    message_type::AUTHENTICATION_REQUEST
                ],
                "canary={canary} {label}: must re-authenticate rather than accept or discard"
            );
            assert_eq!(running_timer(&server, id), Some(NasProcTimer::T3560));
            assert!(!secure_exchange(&server, id));
            let after = server.ue_auth_state.get(id).expect("UE kept");
            assert_eq!(
                after.amf_ue.ul_count, 4,
                "canary={canary} {label}: UL COUNT must not advance on failed MAC"
            );
            server.ue_auth_state.remove(id);
        }
    }
}

/// Before `secure_exchange` is established, a MAC-failed (or replayed-COUNT)
/// SERVICE REQUEST arriving in UPLINK NAS TRANSPORT is answered with plain SERVICE REJECT
/// #9, leaves `secure_exchange` false, and allows a subsequent plain REGISTRATION REQUEST
/// on the same connection to re-authenticate.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mac_failed_service_request_before_secure_exchange_returns_reject_9_and_recovers() {
    let (_ausf, ausf_port) = authenticating_ausf().await;
    let _env = AusfEnvGuard::acquire(ausf_port).await;
    crate::context::amf_context_init(64, 1024, 4096);
    let mut server = capturing_ngap_server().await;

    let mut idx = 0u64;
    for canary in [false, true] {
        for (label, sht, replay) in [
            ("SHT1 bad MAC", security_header::INTEGRITY_PROTECTED, false),
            (
                "SHT2 bad MAC",
                security_header::INTEGRITY_PROTECTED_AND_CIPHERED,
                false,
            ),
            (
                "SHT1 replayed COUNT",
                security_header::INTEGRITY_PROTECTED,
                true,
            ),
        ] {
            idx += 1;
            let id = 23_700_200 + idx;
            let ran = 2_370_200 + idx as u32;
            let tmsi = 0x2370_0200 + idx as u32;
            let n = (20 + idx) as u8;
            seed_secured_ue(&mut server, id, ran, tmsi, n, canary, false);
            let ue = server.ue_auth_state.get(id).expect("UE").amf_ue;

            let mut sr = vec![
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
            sr.extend_from_slice(&tmsi.to_be_bytes());
            let mut nas = protect_uplink(&ue, &sr, sht, if replay { 4 } else { 5 });
            if !replay {
                nas[2] ^= 0xFF;
            }

            uplink(&mut server, id, ran, &nas).await;

            assert_eq!(
                downlink_nas(&mut server),
                vec![vec![
                    0x7E,
                    security_header::PLAIN_NAS_MESSAGE,
                    message_type::SERVICE_REJECT,
                    GmmCause::UeIdentityCannotBeDerivedByTheNetwork as u8,
                ]],
                "canary={canary} {label}: must send plain SERVICE REJECT #9"
            );
            assert!(!secure_exchange(&server, id));
            assert_eq!(
                server.ue_auth_state.get(id).expect("UE").amf_ue.ul_count,
                4,
                "canary={canary} {label}: UL COUNT unchanged"
            );

            // Follow-up plain REGISTRATION REQUEST on the same connection (as nextgsim
            // sends on #9): since secure_exchange is still false, the AMF processes it.
            uplink(&mut server, id, ran, &initial_registration_request(n)).await;
            let auth = downlink_nas(&mut server);
            assert_eq!(
                auth.len(),
                1,
                "canary={canary} {label}: follow-up plain REGISTRATION REQUEST must trigger auth"
            );
            assert_eq!(auth[0][2], message_type::AUTHENTICATION_REQUEST);
            server.ue_auth_state.remove(id);
        }
    }
}

/// #2373 review S2 + established-connection discard: once `secure_exchange` is true
/// (after a verified SECURITY MODE COMPLETE), EVERY MAC-failed or replayed uplink --
/// including SERVICE REQUEST and REGISTRATION REQUEST -- is discarded unconditionally, and
/// a subsequent plain REGISTRATION REQUEST is also discarded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mac_failed_messages_after_secure_exchange_are_discarded_including_s2_sequence() {
    let (_ausf, ausf_port) = authenticating_ausf().await;
    let _env = AusfEnvGuard::acquire(ausf_port).await;
    let mut server = capturing_ngap_server().await;

    for (idx, canary) in [false, true].into_iter().enumerate() {
        let n = (30 + idx) as u8;
        let id = 23_700_300 + idx as u64;
        let ran = 2_370_300 + idx as u32;
        drive_to_smc(&mut server, n, id, ran, canary, true).await;
        assert_eq!(running_timer(&server, id), Some(NasProcTimer::T3570));
        let ue = server.ue_auth_state.get(id).expect("UE").amf_ue;
        assert_eq!(ue.ul_count, 0);

        // S2 step 1: MAC-failed SERVICE REQUEST (both SHT1 and SHT2) -> discarded, no #9.
        let sr = [
            0x7E,
            security_header::PLAIN_NAS_MESSAGE,
            message_type::SERVICE_REQUEST,
            0x00,
            0x00,
            0x07,
            0xF4,
            0x55,
            0x6A,
            0x01,
            0x02,
            0x03,
            0x04,
        ];
        for sht in [
            security_header::INTEGRITY_PROTECTED,
            security_header::INTEGRITY_PROTECTED_AND_CIPHERED,
        ] {
            let mut bad_sr = protect_uplink(&ue, &sr, sht, 1);
            bad_sr[2] ^= 0xFF;
            uplink(&mut server, id, ran, &bad_sr).await;
            assert_eq!(
                sent(&mut server),
                Vec::new(),
                "canary={canary} SHT={sht}: MAC-failed SERVICE REQUEST after secure_exchange must be discarded"
            );
        }

        // S2 step 2: plain REGISTRATION REQUEST on the established connection -> discarded.
        uplink(&mut server, id, ran, &initial_registration_request(n)).await;
        assert_eq!(
            sent(&mut server),
            Vec::new(),
            "canary={canary}: plain REGISTRATION REQUEST after secure_exchange must be discarded"
        );

        // MAC-failed mobility & periodic REGISTRATION REQUEST -> discarded.
        for reg_type in [
            crate::gmm_build::registration_type::MOBILITY_UPDATING,
            crate::gmm_build::registration_type::PERIODIC_UPDATING,
        ] {
            let rr = guti_registration_request(reg_type, 0x2370_0300);
            for sht in [
                security_header::INTEGRITY_PROTECTED,
                security_header::INTEGRITY_PROTECTED_AND_CIPHERED,
            ] {
                let mut bad_rr = protect_uplink(&ue, &rr, sht, 1);
                bad_rr[2] ^= 0xFF;
                uplink(&mut server, id, ran, &bad_rr).await;
                assert_eq!(
                    sent(&mut server),
                    Vec::new(),
                    "canary={canary} reg_type={reg_type} SHT={sht}: MAC-failed REGISTRATION REQUEST after secure_exchange must be discarded"
                );
            }
        }

        // Replayed COUNT (valid MAC at COUNT 0, which already established baseline) -> discarded.
        let replay_rr = protect_uplink(
            &ue,
            &guti_registration_request(
                crate::gmm_build::registration_type::MOBILITY_UPDATING,
                0x2370_0300,
            ),
            security_header::INTEGRITY_PROTECTED,
            0,
        );
        uplink(&mut server, id, ran, &replay_rr).await;
        assert_eq!(
            sent(&mut server),
            Vec::new(),
            "canary={canary}: replayed REGISTRATION REQUEST after secure_exchange must be discarded"
        );

        assert_eq!(running_timer(&server, id), Some(NasProcTimer::T3570));
        assert!(secure_exchange(&server, id));
        assert_eq!(server.ue_auth_state.get(id).expect("UE").amf_ue.ul_count, 0);
        server.ue_auth_state.remove(id);
    }
}

/// Non-allow-listed messages (DEREGISTRATION REQUEST, UL NAS TRANSPORT, REGISTRATION
/// COMPLETE, CONFIGURATION UPDATE COMPLETE) whose MAC fails are discarded even while
/// `!secure_exchange` on both decoders.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn non_allow_listed_mac_failed_messages_are_discarded_before_secure_exchange() {
    let (_smf, smf_port, smf_calls) = activating_smf().await;
    let _smf_env = super::SmfEnvGuard::acquire(smf_port).await;
    crate::context::amf_context_init(64, 1024, 4096);
    let mut server = capturing_ngap_server().await;

    let ul_nas_5gsm = [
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
    let reg_complete = [
        0x7E,
        security_header::PLAIN_NAS_MESSAGE,
        message_type::REGISTRATION_COMPLETE,
    ];
    let cfg_complete = [
        0x7E,
        security_header::PLAIN_NAS_MESSAGE,
        message_type::CONFIGURATION_UPDATE_COMPLETE,
    ];
    let dereg = switch_off_deregistration_request();

    for (idx, canary) in [false, true].into_iter().enumerate() {
        let id = 23_700_400 + idx as u64;
        let ran = 2_370_400 + idx as u32;
        let tmsi = 0x2370_0400 + idx as u32;
        seed_secured_ue(&mut server, id, ran, tmsi, (40 + idx) as u8, canary, false);
        server.arm_retx(id, NasProcTimer::T3555, Vec::new(), RetxNas::Plain);
        let ue = server.ue_auth_state.get(id).expect("UE").amf_ue;

        for (name, plain) in [
            ("DEREGISTRATION REQUEST", dereg.as_slice()),
            ("UL NAS TRANSPORT", ul_nas_5gsm.as_slice()),
            ("REGISTRATION COMPLETE", reg_complete.as_slice()),
            ("CONFIGURATION UPDATE COMPLETE", cfg_complete.as_slice()),
        ] {
            for sht in [
                security_header::INTEGRITY_PROTECTED,
                security_header::INTEGRITY_PROTECTED_AND_CIPHERED,
            ] {
                let mut nas = protect_uplink(&ue, plain, sht, 5);
                nas[2] ^= 0xFF;
                uplink(&mut server, id, ran, &nas).await;
                settle_offloaded_sbi(&mut server).await;
                assert_eq!(
                    sent(&mut server),
                    Vec::new(),
                    "canary={canary} {name} SHT={sht}: must be discarded"
                );
            }
        }
        assert!(
            smf_calls.lock().expect("smf_calls").is_empty(),
            "canary={canary}: discarded UL NAS TRANSPORT must not call SMF"
        );
        assert_eq!(running_timer(&server, id), Some(NasProcTimer::T3555));
        assert!(!secure_exchange(&server, id));
        assert_eq!(server.ue_auth_state.get(id).expect("UE").amf_ue.ul_count, 4);
        server.ue_auth_state.remove(id);
    }
}

/// SECURITY MODE COMMAND / COMPLETE bad-MAC and recovery cases on both decoders:
/// 1. After SMC is sent (`security_context_available == true`, `secure_exchange == false`),
///    a bad-MAC SECURITY MODE COMPLETE is discarded, T3560 stays running, and a valid
///    SECURITY MODE COMPLETE subsequently succeeds and establishes `secure_exchange`.
/// 2. If instead the UE sends a MAC-failed REGISTRATION REQUEST after SMC (stale context),
///    the AMF re-authenticates, sends a new SMC, and a valid SECURITY MODE COMPLETE
///    recovers the session and establishes `secure_exchange`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn smc_bad_mac_discarded_and_registration_request_recovers_through_new_smc() {
    let (_ausf, ausf_port) = authenticating_ausf().await;
    let _env = AusfEnvGuard::acquire(ausf_port).await;
    let mut server = capturing_ngap_server().await;

    for (idx, canary) in [false, true].into_iter().enumerate() {
        // Part 1: bad-MAC SMC Complete is discarded; valid SMC Complete succeeds.
        let n1 = (50 + idx * 2) as u8;
        let id1 = 23_700_500 + (idx * 2) as u64;
        let ran1 = 2_370_500 + (idx * 2) as u32;
        drive_to_smc(&mut server, n1, id1, ran1, canary, false).await;
        let ue1 = server.ue_auth_state.get(id1).expect("UE1").amf_ue;
        let smc_plain = [
            0x7E,
            security_header::PLAIN_NAS_MESSAGE,
            message_type::SECURITY_MODE_COMPLETE,
        ];
        let valid_complete1 = protect_uplink(
            &ue1,
            &smc_plain,
            security_header::INTEGRITY_PROTECTED_AND_CIPHERED_WITH_NEW_5G_NAS_SECURITY_CONTEXT,
            0,
        );
        let mut bad_complete1 = valid_complete1.clone();
        bad_complete1[2] ^= 0xFF;

        uplink(&mut server, id1, ran1, &bad_complete1).await;
        assert_eq!(
            sent(&mut server),
            Vec::new(),
            "canary={canary}: bad-MAC SMC Complete must be discarded"
        );
        assert!(!secure_exchange(&server, id1));
        assert_eq!(running_timer(&server, id1), Some(NasProcTimer::T3560));

        uplink(&mut server, id1, ran1, &valid_complete1).await;
        let id_req1 = downlink_nas(&mut server);
        assert_eq!(id_req1.len(), 1);
        assert_eq!(
            ue_reads(&ue1, &id_req1[0])[2],
            message_type::IDENTITY_REQUEST
        );
        assert!(secure_exchange(&server, id1));
        server.ue_auth_state.remove(id1);

        // Part 2: after SMC, UE sends a MAC-failed REGISTRATION REQUEST -> AMF re-runs
        // authentication and SMC, then valid SMC Complete establishes secure_exchange.
        let n2 = (51 + idx * 2) as u8;
        let id2 = 23_700_501 + (idx * 2) as u64;
        let ran2 = 2_370_501 + (idx * 2) as u32;
        drive_to_smc(&mut server, n2, id2, ran2, canary, false).await;
        let stale_ue = server.ue_auth_state.get(id2).expect("UE2").amf_ue;
        let mut bad_rr = protect_uplink(
            &stale_ue,
            &initial_registration_request(n2),
            security_header::INTEGRITY_PROTECTED,
            0,
        );
        bad_rr[2] ^= 0xFF;

        uplink(&mut server, id2, ran2, &bad_rr).await;
        let auth_req = downlink_nas(&mut server);
        assert_eq!(
            auth_req.len(),
            1,
            "canary={canary}: MAC-failed REGISTRATION REQUEST after SMC must re-authenticate"
        );
        assert_eq!(auth_req[0][2], message_type::AUTHENTICATION_REQUEST);
        assert!(!secure_exchange(&server, id2));

        uplink(&mut server, id2, ran2, &authentication_response()).await;
        let new_smc = downlink_nas(&mut server);
        assert_eq!(new_smc.len(), 1);
        assert_eq!(new_smc[0][9], message_type::SECURITY_MODE_COMMAND);

        let ue2 = server.ue_auth_state.get(id2).expect("UE2 new ctx").amf_ue;
        let valid_complete2 = protect_uplink(
            &ue2,
            &smc_plain,
            security_header::INTEGRITY_PROTECTED_AND_CIPHERED_WITH_NEW_5G_NAS_SECURITY_CONTEXT,
            0,
        );
        uplink(&mut server, id2, ran2, &valid_complete2).await;
        let id_req2 = downlink_nas(&mut server);
        assert_eq!(id_req2.len(), 1);
        assert_eq!(
            ue_reads(&ue2, &id_req2[0])[2],
            message_type::IDENTITY_REQUEST
        );
        assert!(secure_exchange(&server, id2));
        server.ue_auth_state.remove(id2);
    }
}

/// #2370 review (pre-existing, CM-IDLE): a periodic REGISTRATION REQUEST from 5GMM-IDLE
/// whose MAC fails under the context that holds its 5G-GUTI is authenticated (TS 24.501
/// §4.4.4.3: "the AMF shall initiate a primary authentication and key agreement
/// procedure"), on the UE's own context, rather than rejected with 5GMM cause #9.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idle_mac_failed_periodic_registration_is_authenticated_not_rejected() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_ausf, ausf_port) = authenticating_ausf().await;
    let _env = AusfEnvGuard::acquire(ausf_port).await;
    let _pages = crate::context::PAGING_MAP_TEST_LOCK.lock().await;
    crate::context::amf_context_init(64, 1024, 4096);
    let _guamis = super::serve_only_local_guami();
    let mut server = capturing_ngap_server().await;

    for (idx, canary) in [false, true].into_iter().enumerate() {
        let old_id = 23_700_700 + idx as u64;
        let new_id = 23_700_710 + idx as u64;
        let (old_ran, new_ran) = (2_370_700 + idx as u32, 2_370_710 + idx as u32);
        let tmsi = 0x2370_0700 + idx as u32;
        // R2 M1: a stored REGISTERED context had a secure exchange on its last
        // connection; the new connection must not inherit it.
        seed_secured_ue(
            &mut server,
            old_id,
            old_ran,
            tmsi,
            (70 + idx) as u8,
            canary,
            true,
        );
        server.ue_auth_state.with_mut(old_id, |s| {
            s.cm_idle = true;
            // #686: a context taken over from another AMF completes the takeover when it
            // resumes, on this path as on the verified one.
            s.taken_over = canary;
        });
        let ue = server.ue_auth_state.get(old_id).expect("UE").amf_ue;
        // A page runs for the stored context (#1102): only the UE that answers it,
        // authenticated and secured, marks it answered.
        crate::context::amf_self()
            .read()
            .expect("ctx")
            .paging_add(crate::context::PagingContext {
                amf_ue_ngap_id: old_id,
                tmsi: ue.current_guti.tmsi,
                amf_set_id: ue.current_guti.amf_set_id,
                amf_pointer: ue.current_guti.amf_pointer,
                ..Default::default()
            });
        let page_answered_by = || {
            crate::context::amf_self()
                .read()
                .expect("ctx")
                .paging_find(old_id)
                .and_then(|p| p.answered_by)
        };
        let rr = local_guti_registration_request(
            crate::gmm_build::registration_type::PERIODIC_UPDATING,
            tmsi,
        );
        let mut nas = protected_initial_registration(&ue, &rr, &rr, 5);
        nas[2] ^= 0xFF;

        server.forced_amf_ue_ngap_id = Some(new_id);
        server
            .handle_initial_ue_message(ASSOC, &initial_ue_message(new_ran, nas))
            .await
            .expect("INITIAL UE MESSAGE handled");
        server.forced_amf_ue_ngap_id = None;

        let auth = downlink_nas(&mut server);
        assert_eq!(auth.len(), 1, "canary={canary}: {auth:02x?}");
        assert_eq!(
            &auth[0][..3],
            &[
                0x7E,
                security_header::PLAIN_NAS_MESSAGE,
                message_type::AUTHENTICATION_REQUEST
            ],
            "canary={canary}: a MAC-failed periodic update from CM-IDLE must be \
             authenticated, not rejected #9: {auth:02x?}"
        );
        // R2 B1: the stored context is not touched before the UE authenticates.
        assert!(
            server
                .ue_auth_state
                .get(old_id)
                .is_some_and(|s| s.is_cm_idle() && s.ran_ue_ngap_id == old_ran),
            "canary={canary}"
        );
        assert!(!secure_exchange(&server, new_id), "canary={canary}: R2 M1");
        // R2 M1: the real UE's plain AUTHENTICATION RESPONSE is processed, and the
        // procedure goes on to the SECURITY MODE COMMAND.
        authenticate_to_rinmr_smc(&mut server, new_id, new_ran, &format!("canary={canary}")).await;
        // R2 B1: authenticated, not yet secured: still nothing moves.
        assert!(server.ue_auth_state.contains(old_id), "canary={canary}");
        assert_eq!(
            server
                .ue_auth_state
                .get(new_id)
                .and_then(|s| s.pending_idle_move),
            Some(old_id),
            "canary={canary}"
        );
        assert_eq!(
            page_answered_by(),
            None,
            "canary={canary}: not answered yet"
        );
        // The SECURITY MODE COMPLETE commits it: the context is the UE's, here.
        let secured = server.ue_auth_state.get(new_id).expect("UE").amf_ue;
        uplink(
            &mut server,
            new_id,
            new_ran,
            &security_mode_complete_with(&secured, &rr),
        )
        .await;
        let _ = sent(&mut server);
        assert!(!server.ue_auth_state.contains(old_id), "canary={canary}");
        assert_eq!(
            server
                .ue_auth_state
                .get(new_id)
                .map(|s| (s.registered, s.pending_idle_move)),
            Some((true, None)),
            "canary={canary}"
        );
        assert!(
            !server.ue_auth_state.get(new_id).expect("UE").taken_over,
            "canary={canary}: the takeover completes at the commit"
        );
        // #2390: the copy's SECURITY MODE COMPLETE COUNT moves with its connection, for
        // the K_gNB of the Accept.
        assert_eq!(
            server
                .ue_auth_state
                .get(new_id)
                .and_then(|s| s.smc_complete_ul_count),
            Some(0),
            "canary={canary}"
        );
        assert_eq!(
            page_answered_by(),
            Some(new_id),
            "canary={canary}: the page is answered by the new connection"
        );
        crate::context::amf_self()
            .read()
            .expect("ctx")
            .paging_remove(old_id);
        server.ue_auth_state.remove(old_id);
        server.ue_auth_state.remove(new_id);
    }
}

/// Like [`authentication_response`], with RES* `res_star`.
fn authentication_response_with(res_star: [u8; 16]) -> Vec<u8> {
    let mut nas = authentication_response();
    nas[5..21].copy_from_slice(&res_star);
    nas
}

/// The UE's side of a context the AMF no longer matches: the AMF's own context for the
/// UE, with a different K_NASint (a lost or diverged security mode control).
fn desynchronised_ue_side(server: &NgapServer, id: u64) -> AmfUe {
    let mut ue_side = server.ue_auth_state.get(id).expect("UE").amf_ue;
    ue_side.knas_int = [0x33; 16];
    ue_side
}

/// #2370 review M1 (S1): a UE whose context differs from the AMF's protects every
/// message with it until a new one is taken into use. Its MAC-failed mobility
/// REGISTRATION REQUEST starts a re-authentication, and its AUTHENTICATION RESPONSE,
/// protected with the same context (security header type 1, not ciphered before the
/// secure exchange, TS 24.501 §4.4.5), fails the integrity check too. §4.4.4.3 second
/// list c): the AMF processes it, so the re-authentication completes with a SECURITY
/// MODE COMMAND under the new context. The old one is kept until the UE answers that.
/// Before, the response was discarded and T3560 ran out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn desynchronised_ue_completes_reauthentication_through_to_smc() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_ausf, ausf_port) = authenticating_ausf().await;
    let _env = AusfEnvGuard::acquire(ausf_port).await;
    crate::context::amf_context_init(64, 1024, 4096);
    let _guamis = super::serve_only_local_guami();
    let mut server = capturing_ngap_server().await;

    for (idx, canary) in [false, true].into_iter().enumerate() {
        let id = 23_700_801 + idx as u64;
        let ran = 2_370_801 + idx as u32;
        let tmsi = 0x2370_0801 + idx as u32;
        seed_secured_ue(&mut server, id, ran, tmsi, (80 + idx) as u8, canary, false);
        let ue_side = desynchronised_ue_side(&server, id);
        let rr = local_guti_registration_request(
            crate::gmm_build::registration_type::MOBILITY_UPDATING,
            tmsi,
        );
        let nas = protect_uplink(&ue_side, &rr, security_header::INTEGRITY_PROTECTED, 5);
        uplink(&mut server, id, ran, &nas).await;
        let auth = downlink_nas(&mut server);
        assert_eq!(auth.len(), 1, "canary={canary}: {auth:02x?}");
        assert_eq!(auth[0][2], message_type::AUTHENTICATION_REQUEST);
        assert!(
            server
                .ue_auth_state
                .with_mut(id, |s| s.reauth_rollback.is_some())
                .expect("UE"),
            "canary={canary}: the registered context is kept while authenticating"
        );

        let resp = protect_uplink(
            &ue_side,
            &authentication_response(),
            security_header::INTEGRITY_PROTECTED,
            6,
        );
        uplink(&mut server, id, ran, &resp).await;
        let smc = downlink_nas(&mut server);
        assert_eq!(
            smc.len(),
            1,
            "canary={canary}: the AUTHENTICATION RESPONSE protected under the failing \
             context must be processed: {smc:02x?}"
        );
        assert_eq!(
            smc[0][1],
            security_header::INTEGRITY_PROTECTED_WITH_NEW_5G_NAS_SECURITY_CONTEXT
        );
        assert_eq!(smc[0][9], message_type::SECURITY_MODE_COMMAND);
        let after = server.ue_auth_state.get(id).expect("UE");
        assert!(
            after.reauth_rollback.is_some_and(|r| r.authenticated),
            "canary={canary}: the old context is kept for the security mode control"
        );
        assert_ne!(
            after.amf_ue.knas_int, [0x11; 16],
            "canary={canary}: new keys"
        );
        assert_eq!(running_timer(&server, id), Some(NasProcTimer::T3560));
        server.ue_auth_state.remove(id);
    }
}

/// #2370 review M1, the rest of §4.4.4.3's second list: IDENTITY RESPONSE (SUCI),
/// AUTHENTICATION FAILURE, SECURITY MODE REJECT and DEREGISTRATION ACCEPT that fail the
/// integrity check before the secure exchange are processed, on both decoders, as their
/// plain counterparts are (#2373).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn second_list_answers_that_fail_the_integrity_check_are_processed() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_ausf, ausf_port) = authenticating_ausf().await;
    let _env = AusfEnvGuard::acquire(ausf_port).await;
    crate::context::amf_context_init(64, 1024, 4096);
    let _guamis = super::serve_only_local_guami();
    let mut server = capturing_ngap_server().await;
    let sht1 = security_header::INTEGRITY_PROTECTED;
    let mobility = crate::gmm_build::registration_type::MOBILITY_UPDATING;

    for (idx, canary) in [false, true].into_iter().enumerate() {
        let base = 23_700_900 + 10 * idx as u64;
        let tmsi_base = 0x2370_0900 + 0x10 * idx as u32;
        let n_base = (85 + 4 * idx) as u8;

        // d) AUTHENTICATION FAILURE (synch failure, with AUTS): a new authentication.
        let (id, ran, tmsi) = (base, base as u32, tmsi_base);
        seed_secured_ue(&mut server, id, ran, tmsi, n_base, canary, false);
        let ue_side = desynchronised_ue_side(&server, id);
        let rr = local_guti_registration_request(mobility, tmsi);
        uplink(
            &mut server,
            id,
            ran,
            &protect_uplink(&ue_side, &rr, sht1, 5),
        )
        .await;
        assert_eq!(
            downlink_nas(&mut server)[0][2],
            message_type::AUTHENTICATION_REQUEST
        );
        let mut failure = vec![
            0x7E,
            security_header::PLAIN_NAS_MESSAGE,
            message_type::AUTHENTICATION_FAILURE,
            21,
            0x30,
            14,
        ];
        failure.extend_from_slice(&[0x44; 14]);
        uplink(
            &mut server,
            id,
            ran,
            &protect_uplink(&ue_side, &failure, sht1, 6),
        )
        .await;
        let again = downlink_nas(&mut server);
        assert_eq!(
            again.len(),
            1,
            "canary={canary} AUTHENTICATION FAILURE: {again:02x?}"
        );
        assert_eq!(again[0][2], message_type::AUTHENTICATION_REQUEST);
        server.ue_auth_state.remove(id);

        // b) IDENTITY RESPONSE carrying a SUCI: authentication follows.
        let (id, ran, tmsi) = (base + 1, base as u32 + 1, tmsi_base + 1);
        seed_secured_ue(&mut server, id, ran, tmsi, n_base + 1, canary, false);
        let ue_side = desynchronised_ue_side(&server, id);
        // A 5G-GUTI of this AMF that no context holds: the AMF asks for the SUCI.
        let rr = local_guti_registration_request(mobility, tmsi + 0x8000);
        uplink(
            &mut server,
            id,
            ran,
            &protect_uplink(&ue_side, &rr, sht1, 5),
        )
        .await;
        let id_req = downlink_nas(&mut server);
        assert_eq!(id_req.len(), 1, "canary={canary}: {id_req:02x?}");
        assert_eq!(id_req[0][2], message_type::IDENTITY_REQUEST);
        let s = suci(n_base + 1);
        let mut id_resp = vec![
            0x7E,
            security_header::PLAIN_NAS_MESSAGE,
            message_type::IDENTITY_RESPONSE,
        ];
        id_resp.extend_from_slice(&(s.len() as u16).to_be_bytes());
        id_resp.extend_from_slice(&s);
        uplink(
            &mut server,
            id,
            ran,
            &protect_uplink(&ue_side, &id_resp, sht1, 6),
        )
        .await;
        let auth = downlink_nas(&mut server);
        assert_eq!(
            auth.len(),
            1,
            "canary={canary} IDENTITY RESPONSE: {auth:02x?}"
        );
        assert_eq!(auth[0][2], message_type::AUTHENTICATION_REQUEST);
        server.ue_auth_state.remove(id);

        // e) SECURITY MODE REJECT, protected with the context the UE still has: the
        // security mode control procedure is aborted and the connection released. The
        // registration stays, on the old context (§5.4.2.5).
        let (id, ran, tmsi) = (base + 2, base as u32 + 2, tmsi_base + 2);
        seed_secured_ue(&mut server, id, ran, tmsi, n_base + 2, canary, false);
        let ue_side = desynchronised_ue_side(&server, id);
        let rr = local_guti_registration_request(mobility, tmsi);
        uplink(
            &mut server,
            id,
            ran,
            &protect_uplink(&ue_side, &rr, sht1, 5),
        )
        .await;
        assert_eq!(
            downlink_nas(&mut server)[0][2],
            message_type::AUTHENTICATION_REQUEST
        );
        uplink(&mut server, id, ran, &authentication_response()).await;
        assert_eq!(
            downlink_nas(&mut server)[0][9],
            message_type::SECURITY_MODE_COMMAND
        );
        let reject = [
            0x7E,
            security_header::PLAIN_NAS_MESSAGE,
            message_type::SECURITY_MODE_REJECT,
            GmmCause::SecurityModeRejectedUnspecified as u8,
        ];
        uplink(
            &mut server,
            id,
            ran,
            &protect_uplink(&ue_side, &reject, sht1, 6),
        )
        .await;
        assert_eq!(
            sent(&mut server),
            vec![Sent::Other(Some(41))],
            "canary={canary} SECURITY MODE REJECT: UE Context Release Command"
        );
        let kept = server.ue_auth_state.remove(id).expect("kept");
        assert!(kept.registered && kept.amf_ue.knas_int == [0x11; 16]);

        // g) DEREGISTRATION ACCEPT: the network-initiated deregistration completes.
        let (id, ran, tmsi) = (base + 3, base as u32 + 3, tmsi_base + 3);
        seed_secured_ue(&mut server, id, ran, tmsi, n_base + 3, canary, false);
        let ue_side = desynchronised_ue_side(&server, id);
        server
            .send_network_initiated_deregistration(id, false, None)
            .await
            .expect("DEREGISTRATION REQUEST sent");
        let _ = sent(&mut server);
        let accept = [
            0x7E,
            security_header::PLAIN_NAS_MESSAGE,
            message_type::DEREGISTRATION_ACCEPT_TO_UE,
        ];
        uplink(
            &mut server,
            id,
            ran,
            &protect_uplink(&ue_side, &accept, sht1, 5),
        )
        .await;
        assert_eq!(
            sent(&mut server),
            vec![Sent::Other(Some(41))],
            "canary={canary} DEREGISTRATION ACCEPT: UE Context Release Command"
        );
        assert!(server.ue_auth_state.get(id).is_none());
    }
}

/// A registered UE whose REGISTRATION REQUEST failed the integrity check is authenticated
/// again, and meanwhile its context stays in use: the AMF sends two protected messages and
/// accepts one, the PCF ends a policy association, the SMF has an EPS bearer identity
/// assigned, the UCMF a UE radio capability ID, and a handover moves the connection's keys.
/// The authentication does not succeed. What the request wrote is gone. All the rest stays,
/// and no NAS COUNT is used again (TS 33.501 §6.4.3.1, TS 24.501 §4.4.3.2).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_reauthentication_takes_back_only_its_own_changes() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_ausf, ausf_port) = authenticating_ausf().await;
    let _env = AusfEnvGuard::acquire(ausf_port).await;
    let _strategy = crate::test_support::PAGING_STRATEGY_LOCK.lock().await;
    crate::context::amf_context_init(64, 1024, 4096);
    let _guamis = super::serve_only_local_guami();
    let mut server = capturing_ngap_server().await;
    const TARGET: u64 = 26_002;
    let plain = [0x7E, 0x00, message_type::GMM_STATUS, 0x6F];
    let sqn = |server: &mut NgapServer, id: u64| {
        let pdu = server.protect_nas(id, &plain).expect("protected");
        pdu[6]
    };

    for (n, (how, canary)) in [
        ("wrong RES*", false),
        ("wrong RES*", true),
        ("connection released", false),
        ("connection released", true),
    ]
    .into_iter()
    .enumerate()
    {
        let what = format!("{how}, canary={canary}");
        let (id, ran) = (26_000_001 + n as u64, 2_600_001 + n as u32);
        let (tmsi, target_ran) = (0x2600_0001 + n as u32, 2_600_101 + n as u32);
        seed_secured_ue(&mut server, id, ran, tmsi, (60 + n) as u8, canary, false);
        server.ue_auth_state.with_mut(id, |s| {
            s.policy_association_id = Some("am-26".to_string());
            s.amf_ue.ue_radio_capability_id = Some(vec![0x01]);
        });
        let before = server.ue_auth_state.get(id).expect("UE");
        let mut used = vec![sqn(&mut server, id)];

        // With a UE radio capability ID of its own (IEI 0x67).
        let mut rr = local_guti_registration_request(
            crate::gmm_build::registration_type::PERIODIC_UPDATING,
            tmsi,
        );
        rr.extend_from_slice(&[0x67, 0x01, 0x02]);
        let mut nas = protect_uplink(&before.amf_ue, &rr, security_header::INTEGRITY_PROTECTED, 5);
        nas[2] ^= 0xFF;
        uplink(&mut server, id, ran, &nas).await;
        assert_eq!(
            downlink_nas(&mut server)[0][2],
            message_type::AUTHENTICATION_REQUEST,
            "{what}"
        );
        let running = server.ue_auth_state.get(id).expect("UE");
        assert_ne!(running.amf_ue.rand, before.amf_ue.rand, "{what}");
        assert_eq!(
            running.amf_ue.ue_radio_capability_id,
            Some(vec![0x02]),
            "{what}: precondition"
        );

        used.push(sqn(&mut server, id));
        used.push(sqn(&mut server, id));
        let sht = security_header::INTEGRITY_PROTECTED_AND_CIPHERED;
        let accepted = protect_uplink(&before.amf_ue, &plain, sht, 5);
        uplink(&mut server, id, ran, &accepted).await;
        let assigned = n % 2 == 1;
        server.ue_auth_state.with_mut(id, |s| {
            assert_eq!(s.amf_ue.ul_count, 5, "{what}: accepted");
            s.policy_association_id = None;
            s.amf_ue.assigned_ebis.push(crate::context::AssignedEbi {
                revocation: None,
                ebi: 6,
                pdu_session_id: 5,
                arp: crate::context::EbiArp {
                    priority_level: 8,
                    preempt_cap: "NOT_PREEMPT".to_string(),
                    preempt_vuln: "PREEMPTABLE".to_string(),
                },
            });
            // The handover: another gNB, its RAN UE NGAP ID and the next NH.
            s.association_id = TARGET;
            s.ran_ue_ngap_id = target_ran;
            s.amf_ue.nhcc = 3;
            s.amf_ue.nh = [0x26; 32];
            if assigned {
                s.amf_ue.ue_radio_capability_id = Some(vec![0x03]);
            }
        });

        if how == "wrong RES*" {
            // Protected: the message accepted above established the secure exchange.
            let answer = authentication_response_with([0xA5; 16]);
            let nas = protect_uplink(&before.amf_ue, &answer, sht, 6);
            server
                .handle_uplink_nas_transport(TARGET, &uplink_nas_transport(id, target_ran, &nas))
                .await
                .expect("handled");
        } else {
            server
                .apply_release_complete(TARGET, Some(id), Some(target_ran), None)
                .await
                .expect("release complete handled");
        }
        sent(&mut server);
        let after = server.ue_auth_state.get(id).expect("kept");
        assert!(
            after.registered && after.reauth_rollback.is_none(),
            "{what}"
        );
        assert_eq!(after.amf_ue.rand, before.amf_ue.rand, "{what}");
        assert_eq!(after.amf_ue.nas_ksi, before.amf_ue.nas_ksi, "{what}");
        assert_eq!(after.policy_association_id, None, "{what}");
        assert_eq!(after.amf_ue.assigned_ebis.len(), 1, "{what}");
        assert_eq!(
            (after.association_id, after.ran_ue_ngap_id),
            (TARGET, target_ran),
            "{what}: the handover stays completed"
        );
        assert_eq!((after.amf_ue.nhcc, after.amf_ue.nh), (3, [0x26; 32]));
        let id_held = if assigned { 0x03 } else { 0x01 };
        assert_eq!(
            after.amf_ue.ue_radio_capability_id,
            Some(vec![id_held]),
            "{what}"
        );
        let last = if how == "wrong RES*" { 6 } else { 5 };
        assert_eq!(after.amf_ue.ul_count, last, "{what}: uplink COUNT");
        assert!(after.amf_ue.ul_count_established, "{what}");
        used.push(sqn(&mut server, id));
        assert!(
            used.windows(2).all(|w| w[0] < w[1]),
            "{what}: downlink COUNT {used:?}"
        );
        server.ue_auth_state.remove(id);
    }
}

/// A registered UE's mobility registration update fails the integrity check, and the UE
/// authenticates. The security mode control then does not succeed: the UE rejects the
/// command, plain or protected with the old context, or does not answer, or its connection
/// is released. TS 24.501 §5.4.2.5: "Both the UE and the AMF shall apply the 5G NAS security
/// context in use before the initiation of the security mode control procedure". So the
/// registration, the session and the old keys stay, and the COUNTs go on after the last
/// ones used with the old keys. After the loss of the connection a SERVICE REQUEST under the
/// old keys is accepted. After an initial registration there is no old 5GMM context
/// (§5.5.1.2.8 f)), so nothing is kept once the UE is authenticated.
///
/// The same when the request passes the integrity check and is authenticated nevertheless, as
/// an initial registration is, here with the 5G-GUTI of an unfinished reallocation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_security_mode_control_keeps_the_old_context() {
    let _sweep = crate::context::REACHABILITY_SWEEP_TEST_LOCK.lock().await;
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_ausf, ausf_port) = authenticating_ausf().await;
    let _env = AusfEnvGuard::acquire(ausf_port).await;
    let _strategy = crate::test_support::PAGING_STRATEGY_LOCK.lock().await;
    crate::context::amf_context_init(64, 1024, 4096);
    let _guamis = super::serve_only_local_guami();
    let mut server = capturing_ngap_server().await;
    let status = [0x7E, 0x00, message_type::GMM_STATUS, 0x6F];
    let reject = [0x7E, 0x00, message_type::SECURITY_MODE_REJECT, 0x18];
    let mobility = crate::gmm_build::registration_type::MOBILITY_UPDATING;
    let initial = crate::gmm_build::registration_type::INITIAL;

    let cases = ["plain reject", "protected reject", "T3560", "released"]
        .into_iter()
        .flat_map(|how| [(how, false, mobility, false), (how, true, mobility, false)])
        .chain([
            ("plain reject", false, initial, false),
            ("wrong RES*", false, initial, true),
        ]);
    for (n, (how, canary, kind, verified)) in cases.enumerate() {
        let what = format!("{how}, canary={canary}, type {kind}, verified={verified}");
        let (id, ran) = (26_100_001 + n as u64, 2_610_001 + n as u32);
        let tmsi = 0x2610_0001 + n as u32;
        seed_secured_ue(&mut server, id, ran, tmsi, (40 + n) as u8, canary, false);
        server.ue_auth_state.with_mut(id, |s| {
            s.amf_ue.kamf = [0x33; 32];
            s.amf_ue.nas_ksi = 3;
            // The Initial Context Setup after the SERVICE REQUEST carries it.
            s.amf_ue.allowed_nssai = vec![crate::context::SNssai { sst: 1, sd: None }];
            if verified {
                // The request names the new 5G-GUTI; the AMF still has the old one too.
                s.amf_ue.current_guti.tmsi = tmsi + 0x1000;
            }
        });
        super::handler_tests::hold_session(&mut server, id, 5, "sm-26", 1);
        let old = server.ue_auth_state.get(id).expect("UE").amf_ue;

        let rr = local_guti_registration_request(kind, tmsi);
        let mut nas = protect_uplink(&old, &rr, security_header::INTEGRITY_PROTECTED, 5);
        if !verified {
            nas[2] ^= 0xFF;
        }
        uplink(&mut server, id, ran, &nas).await;
        // Under the old keys, after the snapshot was taken. The AUTHENTICATION REQUEST on a
        // secured connection had COUNT 0.
        for count in 0..2 {
            let pdu = server.protect_nas(id, &status).expect("protected");
            assert_eq!(pdu[6], count + u8::from(verified), "{what}");
        }
        sent(&mut server);
        // It answers no command yet.
        uplink(&mut server, id, ran, &reject).await;
        assert_eq!(sent(&mut server), vec![], "{what}");
        assert_eq!(
            running_timer(&server, id),
            Some(NasProcTimer::T3560),
            "{what}"
        );
        // The last uplink COUNT accepted under the old keys. A verified request establishes
        // the secure exchange, so the response is protected.
        let mut ul_count = 4;
        let mut response = if how == "wrong RES*" {
            authentication_response_with([0xA5; 16])
        } else {
            authentication_response()
        };
        if verified {
            ul_count = 6;
            response = protect_uplink(&old, &response, security_header::INTEGRITY_PROTECTED, 6);
        }
        uplink(&mut server, id, ran, &response).await;
        if how != "wrong RES*" {
            assert_eq!(
                downlink_nas(&mut server)[0][9],
                message_type::SECURITY_MODE_COMMAND,
                "{what}"
            );
            let new = server.ue_auth_state.get(id).expect("UE").amf_ue;
            assert!(new.kamf != old.kamf && new.knas_int != old.knas_int);
        }

        match how {
            "plain reject" => uplink(&mut server, id, ran, &reject).await,
            "protected reject" => {
                let nas = protect_uplink(&old, &reject, security_header::INTEGRITY_PROTECTED, 6);
                uplink(&mut server, id, ran, &nas).await;
            }
            "T3560" => exhaust_t3560(&mut server, id).await,
            "wrong RES*" => {}
            _ => server
                .apply_release_complete(ASSOC, Some(id), Some(ran), None)
                .await
                .expect("release complete handled"),
        }
        assert_eq!(
            sent(&mut server).contains(&Sent::Other(Some(41))),
            how != "released",
            "{what}: the connection is released"
        );
        if kind == initial && !verified {
            assert!(!server.ue_auth_state.contains(id), "{what}");
            continue;
        }
        let after = server.ue_auth_state.get(id).expect(&what);
        assert!(after.registered && after.retx.is_none(), "{what}");
        assert!(after.reauth_rollback.is_none(), "{what}");
        let u = &after.amf_ue;
        assert_eq!(
            (u.kamf, u.knas_int, u.knas_enc, u.nas_ksi),
            (old.kamf, old.knas_int, old.knas_enc, 3),
            "{what}"
        );
        assert_eq!(
            (u.ul_count, u.ul_count_established, u.current_guti.tmsi),
            (ul_count, true, old.current_guti.tmsi),
            "{what}"
        );
        assert!(server.sm_context_refs.contains_key(&(id, 5)), "{what}");
        let next = server.protect_nas(id, &status).expect("protected");
        // The AUTHENTICATION REQUEST and REJECT on a secured connection took one each.
        let count = if verified { 4 } else { 2 };
        assert_eq!(next[6], count, "{what}: the next COUNT of the old keys");
        assert!(
            downlink_mac_verifies(&old, &next, u32::from(count)),
            "{what}"
        );
        if how != "released" {
            server.forget_ue(id);
            continue;
        }
        // The UE comes back on the old context.
        let service = service_request_for(old.current_guti.tmsi, &STATUS_PSI_5_6);
        let sht = security_header::INTEGRITY_PROTECTED;
        let nas = protect_uplink(&old, &service, sht, ul_count + 1);
        let new_id = id + 500;
        server.forced_amf_ue_ngap_id = Some(new_id);
        server
            .handle_initial_ue_message(ASSOC, &initial_ue_message(ran + 500, nas))
            .await
            .expect("INITIAL UE MESSAGE handled");
        server.forced_amf_ue_ngap_id = None;
        drive_sbi(&mut server).await;
        assert!(
            take_sent_ngap(&mut server).iter().any(|(_, pdu)| {
                super::handler_tests::decode_ics(pdu).is_some_and(|i| i.amf_ue_ngap_id == new_id)
            }),
            "{what}: the SERVICE REQUEST under the old keys is accepted"
        );
        let back = server.ue_auth_state.get(new_id).expect("moved");
        assert_eq!(back.amf_ue.knas_int, old.knas_int, "{what}");
        server.forget_ue(new_id);
    }
}

/// #2370 review M1 / m3: TS 24.501 §4.4.4.3, "If authentication procedure is not
/// successful the AMF shall maintain, if any, the 5GMM-context and 5G NAS security
/// context unchanged". A registered UE's MAC-failed periodic update starts a
/// re-authentication that fails (a wrong RES*): the AMF sends AUTHENTICATION REJECT and
/// releases the NAS signalling connection, and the UE's context -- registration, keys,
/// ngKSI, UE security capability, registration type, the IEs the unverified request
/// carried, its PDU session -- is what it was before. Before, the context was forgotten
/// and the session released at its SMF.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_reauthentication_keeps_the_context_unchanged() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_ausf, ausf_port) = authenticating_ausf().await;
    let _env = AusfEnvGuard::acquire(ausf_port).await;
    // The UE Context Release Complete reads the paging strategy (#1588).
    let _strategy = crate::test_support::PAGING_STRATEGY_LOCK.lock().await;
    crate::context::amf_context_init(64, 1024, 4096);
    let _guamis = super::serve_only_local_guami();
    let mut server = capturing_ngap_server().await;

    for (idx, canary) in [false, true].into_iter().enumerate() {
        let id = 23_700_951 + idx as u64;
        let ran = 2_370_951 + idx as u32;
        let tmsi = 0x2370_0951 + idx as u32;
        seed_secured_ue(&mut server, id, ran, tmsi, (93 + idx) as u8, canary, false);
        server.ue_auth_state.with_mut(id, |s| {
            s.amf_ue.nas_ksi = 3;
            s.amf_ue.nas_ue_ksi = 3;
            s.amf_ue.registration_type = crate::gmm_build::registration_type::INITIAL;
            s.registration_follow_on = false;
        });
        super::handler_tests::hold_session(&mut server, id, 5, "rb2370-5", 1);
        let before = server.ue_auth_state.get(id).expect("UE");

        // A periodic update with a UE security capability IE of its own and a
        // different ngKSI, follow-on set: IEs the failed procedure must not leave.
        let mut rr = local_guti_registration_request(
            crate::gmm_build::registration_type::PERIODIC_UPDATING,
            tmsi,
        );
        // ngKSI 1, follow-on request pending, periodic registration updating.
        rr[3] = 0x10 | 0x08 | crate::gmm_build::registration_type::PERIODIC_UPDATING;
        rr.extend_from_slice(&[0x2E, 0x02, 0x80, 0x80]);
        let mut nas = protect_uplink(&before.amf_ue, &rr, security_header::INTEGRITY_PROTECTED, 5);
        nas[2] ^= 0xFF;
        uplink(&mut server, id, ran, &nas).await;
        let auth = downlink_nas(&mut server);
        assert_eq!(auth.len(), 1, "canary={canary}: {auth:02x?}");
        assert_eq!(auth[0][2], message_type::AUTHENTICATION_REQUEST);

        uplink(
            &mut server,
            id,
            ran,
            &authentication_response_with([0xA5; 16]),
        )
        .await;
        let out = sent(&mut server);
        assert_eq!(
            out,
            vec![
                Sent::DownlinkNas {
                    amf_ue_ngap_id: id,
                    nas_pdu: gmm_build::build_authentication_reject(),
                },
                Sent::Other(Some(41)),
            ],
            "canary={canary}: AUTHENTICATION REJECT, then the connection is released"
        );

        let after = server
            .ue_auth_state
            .get(id)
            .unwrap_or_else(|| panic!("canary={canary}: the UE context must be kept"));
        assert!(after.registered, "canary={canary}: still registered");
        assert!(after.amf_ue.security_context_available);
        assert_eq!(after.amf_ue.knas_int, before.amf_ue.knas_int);
        assert_eq!(after.amf_ue.knas_enc, before.amf_ue.knas_enc);
        assert_eq!(after.amf_ue.nas_ksi, 3, "canary={canary}: ngKSI unchanged");
        assert_eq!(after.amf_ue.nas_ue_ksi, 3);
        assert_eq!(after.amf_ue.rand, before.amf_ue.rand);
        assert_eq!(after.amf_ue.ul_count, before.amf_ue.ul_count);
        assert_eq!(
            after.amf_ue.ue_security_capability, before.amf_ue.ue_security_capability,
            "canary={canary}: the unverified request's UE security capability is not kept"
        );
        assert_eq!(
            after.amf_ue.registration_type,
            crate::gmm_build::registration_type::INITIAL
        );
        assert!(!after.registration_follow_on);
        assert!(after.reauth_rollback.is_none());
        assert!(after.retx.is_none());
        // Nothing else differs, but for the location the messages came from.
        let mut expected = before.clone();
        expected.amf_ue.nr_tai = after.amf_ue.nr_tai.clone();
        expected.amf_ue.nr_cgi = after.amf_ue.nr_cgi.clone();
        expected.amf_ue.ue_location_timestamp = after.amf_ue.ue_location_timestamp;
        assert_eq!(format!("{after:#?}"), format!("{expected:#?}"));
        assert_eq!(
            server.sm_context_refs.get(&(id, 5)).map(String::as_str),
            Some("rb2370-5"),
            "canary={canary}: the PDU session is not released"
        );
        server.ue_auth_state.remove(id);
        server.sm_context_refs.remove(&(id, 5));
        server.sm_context_smfs.remove(&(id, 5));

        // The same when the NG connection is released while the AMF waits for the
        // AUTHENTICATION RESPONSE: the authentication did not succeed, and the UE goes
        // to CM-IDLE on the context it had.
        let id = 23_700_961 + idx as u64;
        let ran = 2_370_961 + idx as u32;
        let tmsi = 0x2370_0961 + idx as u32;
        seed_secured_ue(&mut server, id, ran, tmsi, (95 + idx) as u8, canary, false);
        let before = server.ue_auth_state.get(id).expect("UE");
        let rr = local_guti_registration_request(
            crate::gmm_build::registration_type::PERIODIC_UPDATING,
            tmsi,
        );
        let mut nas = protect_uplink(&before.amf_ue, &rr, security_header::INTEGRITY_PROTECTED, 5);
        nas[2] ^= 0xFF;
        uplink(&mut server, id, ran, &nas).await;
        assert_eq!(
            downlink_nas(&mut server)[0][2],
            message_type::AUTHENTICATION_REQUEST
        );
        server
            .apply_release_complete(ASSOC, Some(id), Some(ran), None)
            .await
            .expect("release complete handled");
        let after = server
            .ue_auth_state
            .get(id)
            .unwrap_or_else(|| panic!("canary={canary}: the UE context must be kept"));
        assert!(after.registered && after.is_cm_idle(), "canary={canary}");
        assert_eq!(after.amf_ue.nas_ksi, before.amf_ue.nas_ksi);
        assert_eq!(after.amf_ue.rand, before.amf_ue.rand);
        assert_eq!(
            after.amf_ue.ue_security_capability,
            before.amf_ue.ue_security_capability
        );
        assert!(after.reauth_rollback.is_none() && after.retx.is_none());
        server.ue_auth_state.remove(id);

        // And when the request is refused without a procedure (an identity type the
        // AMF does not take, #96): nothing is waited for, so the context is put back
        // at once and nothing is left to restore later.
        let id = 23_700_971 + idx as u64;
        let ran = 2_370_971 + idx as u32;
        let tmsi = 0x2370_0971 + idx as u32;
        seed_secured_ue(&mut server, id, ran, tmsi, (91 + idx) as u8, canary, false);
        server.ue_auth_state.with_mut(id, |s| {
            s.amf_ue.registration_type = crate::gmm_build::registration_type::INITIAL;
        });
        let before = server.ue_auth_state.get(id).expect("UE");
        let mut imei = local_guti_registration_request(
            crate::gmm_build::registration_type::MOBILITY_UPDATING,
            tmsi,
        );
        imei[6] = 0xF3; // 5GS mobile identity type IMEI
        let mut nas = protect_uplink(
            &before.amf_ue,
            &imei,
            security_header::INTEGRITY_PROTECTED,
            5,
        );
        nas[2] ^= 0xFF;
        uplink(&mut server, id, ran, &nas).await;
        let reject = downlink_nas(&mut server);
        assert_eq!(reject.len(), 1, "canary={canary}: {reject:02x?}");
        assert_eq!(reject[0][2], message_type::REGISTRATION_REJECT);
        let after = server.ue_auth_state.get(id).expect("UE kept");
        assert!(
            after.reauth_rollback.is_none(),
            "canary={canary}: no snapshot is left behind"
        );
        assert!(after.registered);
        assert_eq!(
            after.amf_ue.registration_type,
            crate::gmm_build::registration_type::INITIAL
        );
        server.ue_auth_state.remove(id);
    }
}

/// #2370 review M2 (S2): a periodic update may leave out the UE security capability
/// (TS 24.501 §8.2.6). When one that failed the integrity check does, the
/// re-authentication still reaches a SECURITY MODE COMMAND, which replays the capability
/// the context holds. Before, the handler replaced it with "5G-EA0/5G-IA0 only" and the
/// AMF refused the SMC, as no non-null integrity algorithm was left.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn periodic_update_without_security_capability_reaches_smc() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_ausf, ausf_port) = authenticating_ausf().await;
    let _env = AusfEnvGuard::acquire(ausf_port).await;
    crate::context::amf_context_init(64, 1024, 4096);
    let _guamis = super::serve_only_local_guami();
    let mut server = capturing_ngap_server().await;

    for (idx, canary) in [false, true].into_iter().enumerate() {
        for (sidx, sht) in [
            security_header::INTEGRITY_PROTECTED,
            security_header::INTEGRITY_PROTECTED_AND_CIPHERED,
        ]
        .into_iter()
        .enumerate()
        {
            let k = (2 * idx + sidx) as u64;
            let id = 23_701_001 + k;
            let ran = 2_370_001 + k as u32;
            let tmsi = 0x2370_1001 + k as u32;
            seed_secured_ue(&mut server, id, ran, tmsi, 60 + k as u8, canary, false);
            let ue = server.ue_auth_state.get(id).expect("UE").amf_ue;
            let rr = local_guti_registration_request(
                crate::gmm_build::registration_type::PERIODIC_UPDATING,
                tmsi,
            );
            let mut nas = protect_uplink(&ue, &rr, sht, 5);
            nas[2] ^= 0xFF;
            uplink(&mut server, id, ran, &nas).await;
            let auth = downlink_nas(&mut server);
            assert_eq!(auth.len(), 1, "canary={canary} SHT={sht}: {auth:02x?}");
            assert_eq!(auth[0][2], message_type::AUTHENTICATION_REQUEST);

            uplink(&mut server, id, ran, &authentication_response()).await;
            let smc = downlink_nas(&mut server);
            assert_eq!(smc.len(), 1, "canary={canary} SHT={sht}: {smc:02x?}");
            assert_eq!(
                smc[0][9],
                message_type::SECURITY_MODE_COMMAND,
                "canary={canary} SHT={sht}: {smc:02x?}"
            );
            let after = server.ue_auth_state.get(id).expect("UE");
            assert_eq!(
                (
                    after.amf_ue.ue_security_capability.ea,
                    after.amf_ue.ue_security_capability.ia
                ),
                (0xF0, 0xF0),
                "canary={canary} SHT={sht}: the stored capability is kept"
            );
            assert_eq!(after.amf_ue.selected_int_algorithm, 2);
            server.ue_auth_state.remove(id);
        }
    }
}

/// #2370 review m1: the re-authentication of a UE whose context holds no SUCI (one
/// identified by its 5G-GUTI, `state.suci` empty) asks the AUSF to authenticate its
/// SUPI (TS 29.509 §6.1.6.2.2 `supiOrSuci`), not an empty identity.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reauthentication_without_a_suci_authenticates_the_supi() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_ausf, ausf_port, seen) = recording_ausf().await;
    let _env = AusfEnvGuard::acquire(ausf_port).await;
    crate::context::amf_context_init(64, 1024, 4096);
    let _guamis = super::serve_only_local_guami();
    let mut server = capturing_ngap_server().await;

    for (idx, canary) in [false, true].into_iter().enumerate() {
        let id = 23_701_101 + idx as u64;
        let ran = 2_370_101 + idx as u32;
        let tmsi = 0x2370_1101 + idx as u32;
        let n = (97 + idx) as u8;
        seed_secured_ue(&mut server, id, ran, tmsi, n, canary, false);
        server.ue_auth_state.with_mut(id, |s| {
            s.suci.clear();
            s.amf_ue.suci = None;
        });
        seen.lock().expect("seen").clear();
        let ue = server.ue_auth_state.get(id).expect("UE").amf_ue;
        let rr = local_guti_registration_request(
            crate::gmm_build::registration_type::MOBILITY_UPDATING,
            tmsi,
        );
        let mut nas = protect_uplink(&ue, &rr, security_header::INTEGRITY_PROTECTED, 5);
        nas[2] ^= 0xFF;
        uplink(&mut server, id, ran, &nas).await;
        assert_eq!(
            downlink_nas(&mut server)[0][2],
            message_type::AUTHENTICATION_REQUEST
        );
        let bodies = seen.lock().expect("seen").clone();
        assert_eq!(bodies.len(), 1, "canary={canary}: {bodies:?}");
        assert_eq!(
            bodies[0]["supiOrSuci"],
            format!("imsi-9997000003207{n:02}"),
            "canary={canary}: {bodies:?}"
        );
        server.ue_auth_state.remove(id);
    }
}

/// The plain SERVICE REQUEST of UE `tmsi` (TS 24.501 §8.2.16): service type "data" (1),
/// ngKSI 0, its 5G-S-TMSI under `super::local_guami()`, then `ies`.
pub(super) fn service_request_for(tmsi: u32, ies: &[u8]) -> Vec<u8> {
    let g = super::local_guami();
    let set_hi = (g.amf_id.set >> 2) as u8;
    let set_lo_ptr = (((g.amf_id.set & 0x03) as u8) << 6) | (g.amf_id.pointer & 0x3F);
    let mut sr = vec![
        0x7E,
        security_header::PLAIN_NAS_MESSAGE,
        message_type::SERVICE_REQUEST,
        0x10,
        0x00,
        0x07,
        0xF4,
        set_hi,
        set_lo_ptr,
    ];
    sr.extend_from_slice(&tmsi.to_be_bytes());
    sr.extend_from_slice(ies);
    sr
}

/// PDU session status (TS 24.501 §9.11.3.44): PSIs 5 and 6 active.
const STATUS_PSI_5_6: [u8; 4] = [0x50, 0x02, 0x60, 0x00];

/// A SECURITY MODE COMPLETE whose NAS message container holds `initial` (RINMR, TS 24.501
/// §5.4.2.3), protected under the context the SECURITY MODE COMMAND took into use.
pub(super) fn security_mode_complete_with(ue: &AmfUe, initial: &[u8]) -> Vec<u8> {
    let mut plain = vec![
        0x7E,
        security_header::PLAIN_NAS_MESSAGE,
        message_type::SECURITY_MODE_COMPLETE,
        0x71,
    ];
    plain.extend_from_slice(&(initial.len() as u16).to_be_bytes());
    plain.extend_from_slice(initial);
    protect_uplink(
        ue,
        &plain,
        security_header::INTEGRITY_PROTECTED_AND_CIPHERED_WITH_NEW_5G_NAS_SECURITY_CONTEXT,
        0,
    )
}

/// UE `id` holds emergency PDU session 5 and an ordinary PDU session 6.
fn hold_emergency_and_ordinary_sessions(server: &mut NgapServer, id: u64, tag: &str) {
    server.emergency.handle_emergency_registration(id, true);
    super::handler_tests::hold_session(server, id, 5, &format!("{tag}-5"), 1);
    super::handler_tests::hold_session(server, id, 6, &format!("{tag}-6"), 1);
    assert!(server.emergency.assign_emergency_pdu_session(id, 5));
}

/// UE `id` was sent a new 5G-GUTI that it has not acknowledged: its 5G-TMSI.
fn with_a_new_guti(server: &NgapServer, id: u64) -> u32 {
    let sent = server.ue_auth_state.with_mut(id, |s| {
        s.amf_ue.next_guti.tmsi += 0x1000;
        s.amf_ue.next_guti.tmsi
    });
    sent.expect("the UE")
}

fn held_psis(server: &NgapServer, id: u64) -> Vec<u8> {
    let ctx = crate::context::amf_self();
    let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
    let mut psis: Vec<u8> = [5u8, 6]
        .into_iter()
        .filter(|psi| guard.sess_find_by_psi(id, *psi).is_some())
        .collect();
    psis.retain(|psi| server.sm_context_refs.contains_key(&(id, *psi)));
    psis
}

fn forget_ue(server: &mut NgapServer, id: u64) {
    for psi in [5u8, 6] {
        server.forget_session(id, psi);
    }
    server.emergency.release_emergency(id);
    server.ue_auth_state.remove(id);
}

/// Answer the AUTHENTICATION REQUEST and return the SECURITY MODE COMMAND, checking it
/// takes a new context into use and asks for the initial NAS message again (RINMR,
/// TS 24.501 §4.4.4.3, Additional 5G security information `36 01 02`, #2404).
async fn authenticate_to_rinmr_smc(server: &mut NgapServer, id: u64, ran: u32, label: &str) {
    uplink(server, id, ran, &authentication_response()).await;
    let smc = downlink_nas(server);
    assert_eq!(smc.len(), 1, "{label}: {smc:02x?}");
    assert_eq!(
        smc[0][1],
        security_header::INTEGRITY_PROTECTED_WITH_NEW_5G_NAS_SECURITY_CONTEXT,
        "{label}"
    );
    assert_eq!(smc[0][9], message_type::SECURITY_MODE_COMMAND, "{label}");
    assert!(
        smc[0].windows(3).any(|w| w == [0x36, 0x01, 0x02]),
        "{label}: the SECURITY MODE COMMAND requests RINMR: {:02x?}",
        smc[0]
    );
}

/// #2370 review m5, TS 24.501 §4.4.4.3: a SERVICE REQUEST that fails the integrity check
/// from a UE with an emergency PDU session is not rejected #9. The AMF authenticates,
/// runs security mode control with RINMR, takes the request back from the SECURITY MODE
/// COMPLETE, serves it, and releases every non-emergency PDU session locally: its
/// Service Accept tells the UE only the emergency one is left (§5.6.1.4.1). Both
/// decoders. Then the failure: an authentication that does not succeed keeps the
/// context, both sessions and the emergency context as they were.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mac_failed_emergency_service_request_is_secured_and_served() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_ausf, ausf_port) = authenticating_ausf().await;
    let _env = AusfEnvGuard::acquire(ausf_port).await;
    // The UE Context Release Complete reads the paging strategy (#1588).
    let _strategy = crate::test_support::PAGING_STRATEGY_LOCK.lock().await;
    crate::context::amf_context_init(64, 1024, 4096);
    let _guamis = super::serve_only_local_guami();
    let mut server = capturing_ngap_server().await;

    for (idx, canary) in [false, true].into_iter().enumerate() {
        let id = 23_701_101 + idx as u64;
        let ran = 2_371_101 + idx as u32;
        let tmsi = 0x2370_1101 + idx as u32;
        seed_secured_ue(&mut server, id, ran, tmsi, (110 + idx) as u8, canary, false);
        hold_emergency_and_ordinary_sessions(&mut server, id, "em2370");
        let new_tmsi = with_a_new_guti(&server, id);
        let ue = server.ue_auth_state.get(id).expect("UE").amf_ue;
        let sr = service_request_for(new_tmsi, &STATUS_PSI_5_6);
        let mut nas = protect_uplink(&ue, &sr, security_header::INTEGRITY_PROTECTED, 5);
        nas[2] ^= 0xFF;
        uplink(&mut server, id, ran, &nas).await;

        let auth = downlink_nas(&mut server);
        assert_eq!(
            auth.len(),
            1,
            "canary={canary}: one message, and no SERVICE REJECT: {auth:02x?}"
        );
        assert_eq!(auth[0][2], message_type::AUTHENTICATION_REQUEST);
        let pending = server.ue_auth_state.get(id).expect("UE");
        assert_eq!(
            pending.emergency_service_request,
            Some(EmergencyServiceRequest {
                emergency_psi: 5,
                idle_old_id: None
            })
        );
        assert!(pending.reauth_rollback.is_some(), "canary={canary}");

        authenticate_to_rinmr_smc(&mut server, id, ran, &format!("canary={canary}")).await;
        let ue = server.ue_auth_state.get(id).expect("UE").amf_ue;
        uplink(&mut server, id, ran, &security_mode_complete_with(&ue, &sr)).await;

        let accept = downlink_nas(&mut server);
        assert_eq!(accept.len(), 1, "canary={canary}: {accept:02x?}");
        assert_eq!(
            ue_reads(&ue, &accept[0]),
            vec![
                0x7E,
                security_header::PLAIN_NAS_MESSAGE,
                message_type::SERVICE_ACCEPT,
                0x50,
                0x02,
                0x20,
                0x00
            ],
            "canary={canary}: a protected Service Accept whose PDU session status holds \
             the emergency PDU session only"
        );
        assert_eq!(
            held_psis(&server, id),
            vec![5],
            "canary={canary}: PSI 6 is released locally, emergency PSI 5 is not"
        );
        let after = server.ue_auth_state.get(id).expect("UE");
        assert_eq!(after.emergency_service_request, None);
        assert!(after.reauth_rollback.is_none());
        assert!(after.secure_exchange, "canary={canary}");
        assert!(after.retx.is_none(), "canary={canary}: T3560 stopped");
        // #2801: the request is verified now, and named the new 5G-GUTI.
        assert_eq!(after.amf_ue.current_guti.tmsi, new_tmsi);
        forget_ue(&mut server, id);

        // An authentication that fails keeps everything as it was.
        let id = 23_701_111 + idx as u64;
        let ran = 2_371_111 + idx as u32;
        let tmsi = 0x2370_1111 + idx as u32;
        seed_secured_ue(&mut server, id, ran, tmsi, (112 + idx) as u8, canary, false);
        hold_emergency_and_ordinary_sessions(&mut server, id, "em2370f");
        let before = server.ue_auth_state.get(id).expect("UE").amf_ue;
        let mut nas = protect_uplink(
            &before,
            &service_request_for(tmsi, &[]),
            security_header::INTEGRITY_PROTECTED,
            5,
        );
        nas[2] ^= 0xFF;
        uplink(&mut server, id, ran, &nas).await;
        assert_eq!(
            downlink_nas(&mut server)[0][2],
            message_type::AUTHENTICATION_REQUEST
        );
        uplink(
            &mut server,
            id,
            ran,
            &authentication_response_with([0xA5; 16]),
        )
        .await;
        assert_eq!(
            sent(&mut server),
            vec![
                Sent::DownlinkNas {
                    amf_ue_ngap_id: id,
                    nas_pdu: gmm_build::build_authentication_reject(),
                },
                Sent::Other(Some(41)),
            ],
            "canary={canary}"
        );
        let after = server
            .ue_auth_state
            .get(id)
            .expect("the UE context is kept");
        assert!(after.registered);
        assert_eq!(after.amf_ue.knas_int, before.knas_int, "canary={canary}");
        assert_eq!(after.amf_ue.ul_count, before.ul_count);
        assert_eq!(after.emergency_service_request, None);
        assert_eq!(held_psis(&server, id), vec![5, 6], "canary={canary}");
        assert_eq!(
            server
                .emergency
                .emergency_context(id)
                .and_then(|c| c.pdu_session_id),
            Some(5),
            "canary={canary}: the emergency context stays"
        );
        forget_ue(&mut server, id);

        // A REGISTRATION REQUEST the UE sends instead, before the SECURITY MODE
        // COMPLETE, is the one that SECURITY MODE COMPLETE finishes: not served as the
        // SERVICE REQUEST.
        let (n, id, ran) = (
            64 + idx as u8,
            23_701_121 + idx as u64,
            2_371_121 + idx as u32,
        );
        drive_to_smc(&mut server, n, id, ran, canary, false).await;
        server.ue_auth_state.with_mut(id, |s| {
            s.emergency_service_request = Some(EmergencyServiceRequest {
                emergency_psi: 5,
                idle_old_id: None,
            });
        });
        let ue = server.ue_auth_state.get(id).expect("UE").amf_ue;
        uplink(
            &mut server,
            id,
            ran,
            &security_mode_complete_with(&ue, &initial_registration_request(n)),
        )
        .await;
        let next = downlink_nas(&mut server);
        assert_eq!(next.len(), 1, "canary={canary}: {next:02x?}");
        assert_eq!(
            ue_reads(&ue, &next[0])[2],
            message_type::IDENTITY_REQUEST,
            "canary={canary}: the registration goes on (IMEISV), no Service Accept"
        );
        assert_eq!(
            server
                .ue_auth_state
                .get(id)
                .expect("UE")
                .emergency_service_request,
            None
        );
        server.ue_auth_state.remove(id);
    }
}

/// #2370 review m5 from CM-IDLE: the SERVICE REQUEST in an INITIAL UE MESSAGE that fails
/// the integrity check, from a UE with an emergency PDU session, moves the UE's context
/// (and its emergency context) to the new connection for the authentication and the
/// security mode control. The request from the SECURITY MODE COMPLETE is then served as
/// one from CM-IDLE is: an INITIAL CONTEXT SETUP, with K_gNB from the uplink NAS COUNT of
/// that SECURITY MODE COMPLETE (TS 33.501 §6.8.1.2.2), and the non-emergency PDU
/// session released. Before, the request was rejected #9.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idle_mac_failed_emergency_service_request_is_secured_and_served() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_ausf, ausf_port) = authenticating_ausf().await;
    let _env = AusfEnvGuard::acquire(ausf_port).await;
    let _pages = crate::context::PAGING_MAP_TEST_LOCK.lock().await;
    let _strategy = crate::test_support::PAGING_STRATEGY_LOCK.lock().await;
    crate::context::amf_context_init(64, 1024, 4096);
    let _guamis = super::serve_only_local_guami();
    let mut server = capturing_ngap_server().await;

    for (idx, canary) in [false, true].into_iter().enumerate() {
        let old_id = 23_701_201 + idx as u64;
        let new_id = 23_701_211 + idx as u64;
        let (old_ran, new_ran) = (2_371_201 + idx as u32, 2_371_211 + idx as u32);
        let tmsi = 0x2370_1201 + idx as u32;
        seed_secured_ue(
            &mut server,
            old_id,
            old_ran,
            tmsi,
            (120 + idx) as u8,
            canary,
            true,
        );
        server.ue_auth_state.with_mut(old_id, |s| {
            s.cm_idle = true;
            // The INITIAL CONTEXT SETUP REQUEST's Allowed NSSAI (TS 38.413 §9.2.2.1).
            s.amf_ue.allowed_nssai = vec![crate::context::SNssai { sst: 1, sd: None }];
        });
        hold_emergency_and_ordinary_sessions(&mut server, old_id, "emi2370");
        let new_tmsi = with_a_new_guti(&server, old_id);
        let ue = server.ue_auth_state.get(old_id).expect("UE").amf_ue;
        // A page runs for the stored context: the UE reachable again on the new
        // connection ends it there, and not before it is secured.
        crate::context::amf_self()
            .read()
            .expect("ctx")
            .paging_add(crate::context::PagingContext {
                amf_ue_ngap_id: old_id,
                tmsi: ue.current_guti.tmsi,
                amf_set_id: ue.current_guti.amf_set_id,
                amf_pointer: ue.current_guti.amf_pointer,
                ..Default::default()
            });
        let page = || {
            crate::context::amf_self()
                .read()
                .expect("ctx")
                .paging_find(old_id)
        };
        let sr = service_request_for(new_tmsi, &[]);
        let mut nas = protect_uplink(&ue, &sr, security_header::INTEGRITY_PROTECTED, 5);
        nas[2] ^= 0xFF;
        server.forced_amf_ue_ngap_id = Some(new_id);
        server
            .handle_initial_ue_message(ASSOC, &initial_ue_message(new_ran, nas))
            .await
            .expect("INITIAL UE MESSAGE handled");
        server.forced_amf_ue_ngap_id = None;

        let auth = downlink_nas(&mut server);
        assert_eq!(
            auth.len(),
            1,
            "canary={canary}: no SERVICE REJECT: {auth:02x?}"
        );
        assert_eq!(auth[0][2], message_type::AUTHENTICATION_REQUEST);
        // R2 B1: nothing of the stored context moves before the UE authenticates.
        assert!(
            server
                .ue_auth_state
                .get(old_id)
                .is_some_and(|s| s.is_cm_idle() && s.ran_ue_ngap_id == old_ran),
            "canary={canary}: the stored context stays"
        );
        assert_eq!(held_psis(&server, old_id), vec![5, 6], "canary={canary}");
        assert!(held_psis(&server, new_id).is_empty(), "canary={canary}");
        assert!(server.emergency.emergency_context(new_id).is_none());
        let copy = server
            .ue_auth_state
            .get(new_id)
            .expect("a provisional copy");
        assert_eq!(copy.pending_idle_move, Some(old_id));
        assert!(!copy.secure_exchange, "canary={canary}: R2 M1");
        assert_eq!(
            copy.emergency_service_request,
            Some(EmergencyServiceRequest {
                emergency_psi: 5,
                idle_old_id: Some(old_id)
            })
        );

        authenticate_to_rinmr_smc(&mut server, new_id, new_ran, &format!("canary={canary}")).await;
        // Authenticated, not yet secured: still nothing moves, and the page runs on.
        assert!(
            page().is_some_and(|p| p.answered_by.is_none()),
            "canary={canary}"
        );
        assert_eq!(held_psis(&server, old_id), vec![5, 6], "canary={canary}");
        assert!(server.emergency.emergency_context(new_id).is_none());
        let ue = server.ue_auth_state.get(new_id).expect("UE").amf_ue;
        assert_eq!(
            ue.current_guti.tmsi, tmsi,
            "canary={canary}: not verified yet"
        );
        let sr_full = service_request_for(new_tmsi, &STATUS_PSI_5_6);
        uplink(
            &mut server,
            new_id,
            new_ran,
            &security_mode_complete_with(&ue, &sr_full),
        )
        .await;
        // Secured as the stored context's subscriber: the context, its sessions and its
        // emergency context are the UE's, and moved to this connection.
        assert!(!server.ue_auth_state.contains(old_id), "canary={canary}");
        assert_eq!(
            server
                .emergency
                .emergency_context(new_id)
                .and_then(|c| c.pdu_session_id),
            Some(5),
            "canary={canary}: the emergency context follows the UE"
        );
        assert!(server.emergency.emergency_context(old_id).is_none());
        assert!(
            page().is_none(),
            "canary={canary}: the page ends with the SERVICE REQUEST that answered it"
        );

        assert_eq!(
            sent(&mut server),
            vec![Sent::Other(Some(14))],
            "canary={canary}: the Service Accept rides an INITIAL CONTEXT SETUP REQUEST"
        );
        assert_eq!(held_psis(&server, new_id), vec![5], "canary={canary}");
        let after = server.ue_auth_state.get(new_id).expect("UE");
        assert_eq!(after.amf_ue.current_guti.tmsi, new_tmsi, "canary={canary}");
        assert_eq!(after.emergency_service_request, None);
        assert!(after.initial_context_setup_request_sent);
        assert_eq!(after.amf_ue.ul_count, 0);
        assert_eq!(
            after.amf_ue.kgnb,
            nextgcore_crypt::kdf::nextgcore_kdf_kgnb_and_kn3iwf(
                &after.amf_ue.kamf,
                0,
                ACCESS_TYPE_3GPP
            ),
            "canary={canary}: K_gNB from the SECURITY MODE COMPLETE's uplink NAS COUNT"
        );
        forget_ue(&mut server, new_id);
    }
}

/// #2370 review m5: the local release as session IEs.
#[test]
fn emergency_only_session_ies_keep_the_emergency_session_at_most() {
    let ies = |u: Option<u16>, p: Option<u16>| ServiceRequestSessionIes {
        uplink_data_status: u,
        pdu_session_status: p,
    };
    // No IEs of the UE's own: the status still goes out, with the emergency session.
    assert_eq!(
        emergency_only_session_ies(ies(None, None), Some(5)),
        ies(None, Some(1 << 5))
    );
    assert_eq!(
        emergency_only_session_ies(ies(Some(0b110_0000), Some(0b110_0000)), Some(5)),
        ies(Some(1 << 5), Some(1 << 5))
    );
    // An emergency session the UE reports inactive is not kept.
    assert_eq!(
        emergency_only_session_ies(ies(None, Some(1 << 6)), Some(5)),
        ies(None, Some(0))
    );
    // Without an emergency session none is kept.
    assert_eq!(
        emergency_only_session_ies(ies(Some(1 << 6), Some(1 << 6)), None),
        ies(Some(0), Some(0))
    );
    // And the plan releases every other held session.
    let plan = plan_service_request_sessions(
        &[5, 6, 7],
        emergency_only_session_ies(ies(Some(1 << 6), None), Some(5)),
        &[],
    );
    assert_eq!(plan.release, vec![6, 7]);
    assert!(plan.activate.is_empty());
}

/// A stand-in UDM and PCF in one (#2370 review): it answers what a registration asks of
/// them -- the UECM registration, the am-data (one S-NSSAI), an SDM subscription
/// `sub-new`, an AM policy association `am-new` and a UE policy association `ue-new` --
/// and records `METHOD URI` of every request in arrival order.
pub(super) async fn registering_udm_and_pcf() -> (
    nextgcore_sbi::server::SbiServer,
    u16,
    Arc<std::sync::Mutex<Vec<String>>>,
) {
    registering_udm_and_pcf_refusing("").await
}

/// [`registering_udm_and_pcf`] answering 500 to one create: `"sdm"` (the SDM
/// subscription), `"am"` (the AM policy association) or `"ue"` (the UE policy
/// association); `""` refuses nothing. With `"late purge"` it answers a purge after 2 s,
/// and notes that as `"purged <uri>"`. With `"late put"` it answers a UECM registration
/// after 400 ms, with `"silent put"` never, and with `"one silent put"` not the first one,
/// and the second with 503. For the latter and `"am"` it notes the callback URI of each
/// registration as `"registered <uri>"`. With `"one sdm"` it refuses the first SDM
/// subscription only, with `"silent sdm"` it answers none, and with `"late sdm"` each after
/// 3 s.
pub(super) async fn registering_udm_and_pcf_refusing(
    refuse: &'static str,
) -> (
    nextgcore_sbi::server::SbiServer,
    u16,
    Arc<std::sync::Mutex<Vec<String>>>,
) {
    use nextgcore_sbi::message::{SbiRequest as SReq, SbiResponse as SResp};
    use nextgcore_sbi::server::{SbiServer as NSbiServer, SbiServerConfig as NSbiCfg};
    let seen: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
    let sink = Arc::clone(&seen);
    let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let server = NSbiServer::on_listener(NSbiCfg::new(addr), listener);
    server
        .start(move |req: SReq| {
            let sink = Arc::clone(&sink);
            async move {
                let (method, uri) = (req.header.method.to_string(), req.header.uri.clone());
                sink.lock().expect("sink").push(format!("{method} {uri}"));
                let created =
                    |location: String| SResp::with_status(201).with_header("Location", location);
                let refused = match (method.as_str(), uri.as_str()) {
                    ("POST", u) if u.ends_with("/sdm-subscriptions") => {
                        let nth = |r: &&String| r.ends_with("/sdm-subscriptions");
                        let nth = sink.lock().expect("sink").iter().filter(nth).count();
                        if refuse == "silent sdm" {
                            tokio::time::sleep(Duration::from_secs(60)).await;
                        }
                        if refuse == "late sdm" {
                            tokio::time::sleep(Duration::from_secs(3)).await;
                        }
                        refuse == "sdm" || (refuse == "one sdm" && nth == 1)
                    }
                    ("POST", "/npcf-am-policy-control/v1/policies") => refuse == "am",
                    ("POST", "/npcf-ue-policy-control/v1/policies") => refuse == "ue",
                    _ => false,
                };
                if refused {
                    return SResp::with_status(500);
                }
                match (method.as_str(), uri.as_str()) {
                    ("GET", u) if u.ends_with("/am-data") => SResp::with_status(200)
                        .with_json_body(&serde_json::json!({
                            "nssai": { "defaultSingleNssais": [{ "sst": 1 }] }
                        }))
                        .expect("json"),
                    ("POST", u) if u.ends_with("/sdm-subscriptions") => {
                        created(format!("{u}/sub-new"))
                    }
                    ("POST", "/npcf-am-policy-control/v1/policies") => {
                        created("/npcf-am-policy-control/v1/policies/am-new".to_string())
                    }
                    ("POST", "/npcf-ue-policy-control/v1/policies") => {
                        created("/npcf-ue-policy-control/v1/policies/ue-new".to_string())
                    }
                    ("PUT", _) => {
                        let nth = sink
                            .lock()
                            .expect("sink")
                            .iter()
                            .filter(|r| r.starts_with("PUT "))
                            .count();
                        let wait = match (refuse, nth) {
                            ("late put", _) => 400,
                            ("silent put", _) | ("one silent put", 1) => 60_000,
                            _ => 0,
                        };
                        tokio::time::sleep(Duration::from_millis(wait)).await;
                        if refuse == "one silent put" && nth == 2 {
                            return SResp::with_status(503);
                        }
                        if matches!(refuse, "one silent put" | "am") {
                            let body: serde_json::Value = req
                                .http
                                .content
                                .as_deref()
                                .and_then(|c| serde_json::from_str(c).ok())
                                .expect("json");
                            let uri = body["deregCallbackUri"].as_str().expect("uri").to_string();
                            sink.lock().expect("sink").push(format!("registered {uri}"));
                        }
                        SResp::with_status(201)
                    }
                    ("PATCH", _) if refuse == "late purge" => {
                        tokio::time::sleep(Duration::from_secs(2)).await;
                        sink.lock().expect("sink").push(format!("purged {uri}"));
                        SResp::no_content()
                    }
                    _ => SResp::no_content(),
                }
            }
        })
        .await
        .expect("stand-in starts");
    for _ in 0..200 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    (server, addr.port(), seen)
}

/// Points the AMF's PCF calls at a stand-in while held. The variables are
/// `SMF_ENV_LOCK`'s (#1933), so it is taken under `SmfEnvGuard`.
pub(super) struct PcfEnv;

impl PcfEnv {
    pub(super) fn set(port: u16) -> Self {
        std::env::set_var("PCF_SBI_ADDR", "127.0.0.1");
        std::env::set_var("PCF_SBI_PORT", port.to_string());
        Self
    }
}

impl Drop for PcfEnv {
    fn drop(&mut self) {
        std::env::remove_var("PCF_SBI_ADDR");
        std::env::remove_var("PCF_SBI_PORT");
    }
}

/// **#2370 review, TS 23.502 §4.2.2.2.2 steps 14 / 16 / 21b, §4.16.11.1.** A UE that
/// registers again holds the AM policy association, SDM subscription and UE policy
/// association of its previous registration. That includes the registration this change
/// lets a UE complete after its REGISTRATION REQUEST failed the integrity check.
/// `complete_registration` used to make a new AM policy association and SDM subscription
/// and overwrite the ids, so the old ones stayed at the PCF and the UDM with nothing
/// left to end them. The UE policy association was created again at every Accept,
/// periodic updates included.
///
/// Now the new AM policy association and SDM subscription replace the old ones. Each
/// old one is ended once its replacement is in place: Npcf_AMPolicyControl_Delete
/// (TS 29.507 §4.2.4) and Nudm_SDM_Unsubscribe (TS 29.503 §5.2.2.4.2). A held UE
/// policy association is kept. A UE holding none of the three gets all three, and
/// nothing is deleted. Checked on the SBI requests a stand-in UDM/PCF receives.
///
/// REVERT-VERIFIED: with the SDM unsubscribe, the AM policy delete or the "already held"
/// guard removed, the held case's count of that request fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registration_replaces_the_previous_am_policy_and_sdm_subscription() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_nf, port, seen) = registering_udm_and_pcf().await;
    let _env = super::SmfEnvGuard::acquire(port).await;
    let _pcf = PcfEnv::set(port);
    crate::context::amf_context_init(64, 1024, 4096);
    let _guamis = super::serve_only_local_guami();
    let mut server = capturing_ngap_server().await;
    server.udm_override = Some(("127.0.0.1".to_string(), port));

    for (idx, held) in [true, false].into_iter().enumerate() {
        let id = 23_702_101 + idx as u64;
        let ran = 2_372_101 + idx as u32;
        let tmsi = 0x2370_2101 + idx as u32;
        seed_secured_ue(&mut server, id, ran, tmsi, (130 + idx) as u8, false, true);
        let supi = server
            .ue_auth_state
            .get(id)
            .and_then(|s| s.amf_ue.supi.clone())
            .expect("SUPI");
        if held {
            server.ue_auth_state.with_mut(id, |s| {
                s.policy_association_id = Some("am-old".to_string());
                s.amf_ue.policy_association.id = Some("am-old".to_string());
                s.amf_ue.policy_association.notify_token = Some("am-old-token".to_string());
                s.sdm_subscription_id = Some("sub-old".to_string());
                s.amf_ue.sdm_notify_token = Some("sdm-old-token".to_string());
                s.ue_policy_association_id = Some("ue-old".to_string());
                s.amf_ue.ue_policy_association.id = Some("ue-old".to_string());
                s.amf_ue.ue_policy_association.notify_token = Some("ue-old-token".to_string());
            });
        }
        seen.lock().expect("seen").clear();

        let _ = server.complete_registration(ASSOC, id, ran).await;
        server.settle_steps().await;

        let state = server.ue_auth_state.get(id).expect("the UE is registered");
        assert!(
            state.registration_accept_sent,
            "held={held}: the Accept went out"
        );
        assert_eq!(state.policy_association_id.as_deref(), Some("am-new"));
        assert_eq!(
            state.amf_ue.policy_association.id.as_deref(),
            Some("am-new")
        );
        assert_eq!(state.sdm_subscription_id.as_deref(), Some("sub-new"));
        let ue_policy = if held { "ue-old" } else { "ue-new" };
        assert_eq!(
            state.ue_policy_association_id.as_deref(),
            Some(ue_policy),
            "held={held}"
        );
        assert_eq!(
            state.amf_ue.ue_policy_association.id.as_deref(),
            Some(ue_policy),
            "held={held}"
        );

        let calls = seen.lock().expect("seen").clone();
        let at = |call: &str| calls.iter().position(|c| c == call);
        let count = |call: &str| calls.iter().filter(|c| *c == call).count();
        let subscribe = format!("POST /nudm-sdm/v2/{supi}/sdm-subscriptions");
        let unsubscribe = format!("DELETE /nudm-sdm/v2/{supi}/sdm-subscriptions/sub-old");
        let am_create = "POST /npcf-am-policy-control/v1/policies";
        let am_delete = "DELETE /npcf-am-policy-control/v1/policies/am-old";
        let ue_create = "POST /npcf-ue-policy-control/v1/policies";
        let deleted = usize::from(held);
        assert_eq!(count(&subscribe), 1, "held={held}: {calls:?}");
        assert_eq!(count(am_create), 1, "held={held}: {calls:?}");
        assert_eq!(
            count(&unsubscribe),
            deleted,
            "held={held}: the replaced SDM subscription is ended: {calls:?}"
        );
        assert_eq!(
            count(am_delete),
            deleted,
            "held={held}: the replaced AM policy association is deleted: {calls:?}"
        );
        assert_eq!(
            count(ue_create),
            1 - deleted,
            "held={held}: a held UE policy association is kept: {calls:?}"
        );
        assert!(
            !calls
                .iter()
                .any(|c| c.starts_with("DELETE /npcf-ue-policy-control")),
            "held={held}: {calls:?}"
        );
        if held {
            assert!(
                at(&subscribe) < at(&unsubscribe) && at(am_create) < at(am_delete),
                "each old one is ended after its replacement is in place: {calls:?}"
            );
        }
        forget_ue(&mut server, id);
    }
}

/// Where UE `id`'s context is: its connection, CM state, location and NAS state, its
/// sessions and its emergency context. `None` when the store holds nothing for it.
fn whereabouts(server: &NgapServer, id: u64) -> Option<String> {
    let s = server.ue_auth_state.get(id)?;
    Some(format!(
        "assoc={} ran={} amf_ue.id={} cm_idle={} registered={} secure_exchange={} \
         tai={:?} ul_count={} sessions={:?} emergency={:?}",
        s.association_id,
        s.ran_ue_ngap_id,
        s.amf_ue.id,
        s.cm_idle,
        s.registered,
        s.secure_exchange,
        s.amf_ue.nr_tai,
        s.amf_ue.ul_count,
        held_psis(server, id),
        server
            .emergency
            .emergency_context(id)
            .map(|c| c.pdu_session_id),
    ))
}

/// **#2370 review R2 B1 (reviewer scratch test H1).** The 5G-GUTI and 5G-S-TMSI are
/// sent in clear, so anyone can name a registered UE's context in an initial NAS message
/// protected under keys they made up. A REGISTRATION REQUEST, or a SERVICE REQUEST of a
/// UE with an emergency PDU session, that fails the integrity check starts an
/// authentication (TS 24.501 §4.4.4.3). That authentication must not touch the context
/// the message names until the UE has authenticated as its subscriber: not its id,
/// connection, location, CM state, sessions or emergency context. When it fails, the
/// context is as it was ("the AMF shall maintain ... unchanged"). Checked for a
/// CM-CONNECTED and a CM-IDLE victim.
///
/// REVERT-VERIFIED: with the context moved to the new connection when the message
/// arrives (the round-1 `move_idle_context`), the victim is gone from its id after the
/// AUTHENTICATION REQUEST and "restored" onto the attacker's connection after the
/// AUTHENTICATION REJECT.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mac_failed_initial_message_naming_another_ues_context_leaves_it_alone() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_ausf, ausf_port) = authenticating_ausf().await;
    let _env = AusfEnvGuard::acquire(ausf_port).await;
    let _strategy = crate::test_support::PAGING_STRATEGY_LOCK.lock().await;
    crate::context::amf_context_init(64, 1024, 4096);
    let _guamis = super::serve_only_local_guami();
    let mut server = capturing_ngap_server().await;

    let mut k = 0u64;
    for service_request in [false, true] {
        for victim_idle in [false, true] {
            let label = format!("service_request={service_request} victim_idle={victim_idle}");
            let victim = 23_703_101 + k;
            let attacker = 23_703_121 + k;
            let (victim_ran, attacker_ran) = (2_373_101 + k as u32, 2_373_121 + k as u32);
            let tmsi = 0x2370_3101 + k as u32;
            seed_secured_ue(
                &mut server,
                victim,
                victim_ran,
                tmsi,
                (140 + k) as u8,
                false,
                true,
            );
            server.ue_auth_state.with_mut(victim, |s| {
                s.cm_idle = victim_idle;
                s.secure_exchange = !victim_idle;
            });
            hold_emergency_and_ordinary_sessions(&mut server, victim, &format!("b1-{k}"));
            let before = whereabouts(&server, victim).expect("victim");
            let supi = server
                .ue_auth_state
                .get(victim)
                .and_then(|s| s.amf_ue.supi.clone())
                .expect("SUPI");

            // Protected under keys the victim's context does not hold.
            let mut forged = server.ue_auth_state.get(victim).expect("victim").amf_ue;
            forged.knas_int = [0x77; 16];
            forged.knas_enc = [0x78; 16];
            let nas = if service_request {
                protect_uplink(
                    &forged,
                    &service_request_for(tmsi, &[]),
                    security_header::INTEGRITY_PROTECTED,
                    5,
                )
            } else {
                let rr = local_guti_registration_request(
                    crate::gmm_build::registration_type::MOBILITY_UPDATING,
                    tmsi,
                );
                protected_initial_registration(&forged, &rr, &rr, 5)
            };
            server.forced_amf_ue_ngap_id = Some(attacker);
            server
                .handle_initial_ue_message(ASSOC, &initial_ue_message(attacker_ran, nas))
                .await
                .expect("INITIAL UE MESSAGE handled");
            server.forced_amf_ue_ngap_id = None;

            let auth = downlink_nas(&mut server);
            assert_eq!(auth.len(), 1, "{label}: {auth:02x?}");
            assert_eq!(auth[0][2], message_type::AUTHENTICATION_REQUEST, "{label}");
            assert_eq!(
                whereabouts(&server, victim).as_ref(),
                Some(&before),
                "{label}: the victim's context is untouched while the attacker authenticates"
            );
            assert_eq!(
                server.ue_auth_state.find_by_supi(&supi).map(|(id, _)| id),
                Some(victim),
                "{label}: the victim's SUPI still resolves to the victim"
            );

            // Nothing but the authentication's answer is processed on the attacker's
            // connection: a DEREGISTRATION REQUEST there would end the victim's
            // associations (the copy carries their ids).
            uplink(
                &mut server,
                attacker,
                attacker_ran,
                &super::handler_tests::switch_off_deregistration_request(),
            )
            .await;
            assert!(
                sent(&mut server).is_empty(),
                "{label}: the DEREGISTRATION REQUEST is discarded"
            );
            assert!(
                server
                    .ue_auth_state
                    .get(attacker)
                    .is_some_and(|s| s.is_provisional()),
                "{label}"
            );

            // The attacker cannot answer the challenge.
            uplink(
                &mut server,
                attacker,
                attacker_ran,
                &authentication_response_with([0xA5; 16]),
            )
            .await;
            if !service_request {
                // It names itself, on a record of its own, and fails again.
                let asked = downlink_nas(&mut server);
                assert_eq!(asked[0][2], message_type::IDENTITY_REQUEST, "{label}");
                assert_eq!(whereabouts(&server, victim).as_ref(), Some(&before));
                let suci = initial_registration_request(49)[6..19].to_vec();
                let response = super::no_security_context_tests::identity_response(&suci);
                uplink(&mut server, attacker, attacker_ran, &response).await;
                let auth = downlink_nas(&mut server);
                assert_eq!(auth[0][2], message_type::AUTHENTICATION_REQUEST, "{label}");
                uplink(
                    &mut server,
                    attacker,
                    attacker_ran,
                    &authentication_response_with([0xA5; 16]),
                )
                .await;
            }
            let out = sent(&mut server);
            assert!(
                matches!(out.first(), Some(Sent::DownlinkNas { nas_pdu, .. })
                    if nas_pdu.get(2) == Some(&message_type::AUTHENTICATION_REJECT))
                    && out.contains(&Sent::Other(Some(41))),
                "{label}: AUTHENTICATION REJECT, and the attacker's connection is released: \
                 {out:?}"
            );
            assert_eq!(
                whereabouts(&server, victim).as_ref(),
                Some(&before),
                "{label}: the victim's context is unchanged after the failed authentication"
            );
            assert!(
                !server.ue_auth_state.contains(attacker),
                "{label}: nothing is kept for the attacker's connection"
            );
            assert!(
                server.emergency.emergency_context(attacker).is_none(),
                "{label}"
            );
            forget_ue(&mut server, victim);
            server
                .contextless_ue_ids
                .retain(|c| c.amf_ue_ngap_id != attacker);
            k += 1;
        }
    }
}

/// **#2370 review R2 M2, TS 23.502 §4.16.11.1 / §4.2.2.2.2 step 16.** The PCF and the
/// UDM that hold a UE's associations and SDM subscription need not be the ones selected
/// when it registers again (a PCF replaced in the NRF, say). The AM policy association
/// and SDM subscription the new ones replace are ended where they are held, not at the
/// newly selected NF. The UE policy association is created at the new PCF, as the PCF
/// change requires, and the old one is then deleted at the old PCF. Checked on what two
/// stand-in NFs receive: the old holder (A) and the one selected now (B).
///
/// REVERT-VERIFIED: with the old AM policy association, SDM subscription or UE policy
/// association ended at the selected NF, or the UE policy association kept whatever PCF
/// is selected, A's or B's requests differ from the ones asserted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pcf_change_ends_the_replaced_associations_where_they_are_held() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_old_nf, old_port, old_seen) = registering_udm_and_pcf().await;
    let (_new_nf, new_port, new_seen) = registering_udm_and_pcf().await;
    let _env = super::SmfEnvGuard::acquire(new_port).await;
    let _pcf = PcfEnv::set(new_port);
    crate::context::amf_context_init(64, 1024, 4096);
    let _guamis = super::serve_only_local_guami();
    let mut server = capturing_ngap_server().await;
    server.udm_override = Some(("127.0.0.1".to_string(), new_port));

    let (id, ran, tmsi) = (23_702_201u64, 2_372_201u32, 0x2370_2201u32);
    seed_secured_ue(&mut server, id, ran, tmsi, 135, false, true);
    let supi = server
        .ue_auth_state
        .get(id)
        .and_then(|s| s.amf_ue.supi.clone())
        .expect("SUPI");
    let old_nf = ("127.0.0.1".to_string(), old_port);
    let new_nf = ("127.0.0.1".to_string(), new_port);
    server.ue_auth_state.with_mut(id, |s| {
        s.policy_association_id = Some("am-old".to_string());
        s.amf_ue.policy_association.id = Some("am-old".to_string());
        s.amf_ue.policy_association.pcf = Some(old_nf.clone());
        s.sdm_subscription_id = Some("sub-old".to_string());
        s.sdm_subscription_udm = Some(old_nf.clone());
        s.ue_policy_association_id = Some("ue-old".to_string());
        s.amf_ue.ue_policy_association.id = Some("ue-old".to_string());
        s.amf_ue.ue_policy_association.pcf = Some(old_nf.clone());
    });

    let _ = server.complete_registration(ASSOC, id, ran).await;
    server.settle_steps().await;

    let state = server.ue_auth_state.get(id).expect("the UE is registered");
    assert!(state.registration_accept_sent, "the Accept went out");
    assert_eq!(state.policy_association_id.as_deref(), Some("am-new"));
    assert_eq!(state.amf_ue.policy_association.pcf.as_ref(), Some(&new_nf));
    assert_eq!(state.sdm_subscription_id.as_deref(), Some("sub-new"));
    assert_eq!(state.sdm_subscription_udm.as_ref(), Some(&new_nf));
    assert_eq!(state.ue_policy_association_id.as_deref(), Some("ue-new"));
    assert_eq!(
        state.amf_ue.ue_policy_association.id.as_deref(),
        Some("ue-new")
    );
    assert_eq!(
        state.amf_ue.ue_policy_association.pcf.as_ref(),
        Some(&new_nf)
    );

    let mut at_old = old_seen.lock().expect("seen").clone();
    at_old.sort();
    let mut expected_at_old = vec![
        "DELETE /npcf-am-policy-control/v1/policies/am-old".to_string(),
        "DELETE /npcf-ue-policy-control/v1/policies/ue-old".to_string(),
        format!("DELETE /nudm-sdm/v2/{supi}/sdm-subscriptions/sub-old"),
    ];
    expected_at_old.sort();
    assert_eq!(
        at_old, expected_at_old,
        "each replaced one is ended at the NF that holds it, and nothing else goes there"
    );
    let at_new = new_seen.lock().expect("seen").clone();
    assert!(
        !at_new.iter().any(|c| c.starts_with("DELETE ")),
        "nothing is deleted at the selected NF: {at_new:?}"
    );
    assert_eq!(
        at_new
            .iter()
            .filter(|c| *c == "POST /npcf-ue-policy-control/v1/policies")
            .count(),
        1,
        "the new PCF gets a UE policy association: {at_new:?}"
    );
    forget_ue(&mut server, id);
}

/// **#2370 review R2 M1, TS 24.501 §4.4.4.3.** A secure exchange is established "for
/// the NAS signalling connection", so it ends with the connection. A UE that goes to
/// CM-IDLE keeps its context but not the secure exchange; otherwise the next connection
/// inherits it, and the UE's plain AUTHENTICATION RESPONSE there (the §4.4.4.3 list) is
/// discarded as if a secure exchange had been established on it.
///
/// REVERT-VERIFIED: without the reset on the UE Context Release Complete the flag
/// survives into CM-IDLE.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_secure_exchange_ends_with_the_connection() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let _strategy = crate::test_support::PAGING_STRATEGY_LOCK.lock().await;
    crate::context::amf_context_init(64, 1024, 4096);
    let mut server = capturing_ngap_server().await;
    let (id, ran, tmsi) = (23_704_101u64, 2_374_101u32, 0x2370_4101u32);
    seed_secured_ue(&mut server, id, ran, tmsi, 150, false, true);
    assert!(secure_exchange(&server, id));
    server
        .apply_release_complete(ASSOC, Some(id), Some(ran), None)
        .await
        .expect("release complete handled");
    let after = server.ue_auth_state.get(id).expect("the context is kept");
    assert!(after.registered && after.is_cm_idle());
    assert!(
        !after.secure_exchange,
        "the secure exchange ended with the connection"
    );
    server.ue_auth_state.remove(id);
}

/// **#2370 review R2 B1.** The stored context a provisional copy stood in for can go
/// while the UE authenticates and secures the connection (a deregistration on another
/// connection, or another connection's copy committed first). Then there
/// is nothing to resume: the UE is rejected with #9, "UE identity cannot be derived by
/// the network" (TS 24.501 §5.5.1.2.5), so it registers afresh, and the copy is
/// discarded rather than becoming a context of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_context_gone_while_the_ue_authenticates_is_not_resumed() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_ausf, ausf_port) = authenticating_ausf().await;
    let _env = AusfEnvGuard::acquire(ausf_port).await;
    let _strategy = crate::test_support::PAGING_STRATEGY_LOCK.lock().await;
    crate::context::amf_context_init(64, 1024, 4096);
    let _guamis = super::serve_only_local_guami();
    let mut server = capturing_ngap_server().await;
    let (old_id, new_id) = (23_705_101u64, 23_705_102u64);
    let (old_ran, new_ran, tmsi) = (2_375_101u32, 2_375_102u32, 0x2370_5101u32);
    seed_secured_ue(&mut server, old_id, old_ran, tmsi, 155, false, true);
    server.ue_auth_state.with_mut(old_id, |s| s.cm_idle = true);
    let stored = server.ue_auth_state.get(old_id).expect("UE");
    let rr = local_guti_registration_request(
        crate::gmm_build::registration_type::PERIODIC_UPDATING,
        tmsi,
    );
    let mut nas = protected_initial_registration(&stored.amf_ue, &rr, &rr, 5);
    nas[2] ^= 0xFF;
    server.forced_amf_ue_ngap_id = Some(new_id);
    server
        .handle_initial_ue_message(ASSOC, &initial_ue_message(new_ran, nas))
        .await
        .expect("INITIAL UE MESSAGE handled");
    server.forced_amf_ue_ngap_id = None;
    assert_eq!(
        downlink_nas(&mut server)[0][2],
        message_type::AUTHENTICATION_REQUEST
    );

    authenticate_to_rinmr_smc(&mut server, new_id, new_ran, "gone").await;
    server.ue_auth_state.remove(old_id);
    let secured = server.ue_auth_state.get(new_id).expect("UE").amf_ue;
    uplink(
        &mut server,
        new_id,
        new_ran,
        &security_mode_complete_with(&secured, &rr),
    )
    .await;

    let nas = downlink_nas(&mut server);
    assert_eq!(nas.len(), 1, "{nas:02x?}");
    assert_eq!(
        ue_reads(&secured, &nas[0]),
        gmm_build::build_registration_reject(GmmCause::UeIdentityCannotBeDerivedByTheNetwork)
    );
    assert!(
        !server.ue_auth_state.contains(new_id),
        "the provisional copy does not become a context of its own"
    );
    server
        .contextless_ue_ids
        .retain(|c| c.amf_ue_ngap_id != new_id);
}

/// **#2370 review R2 B1.** A provisional copy ends with its connection. When an NG Reset
/// (or an NG Setup) ends the connection, the copy is dropped rather than taken to
/// CM-IDLE as a UE: as a UE it would be supervised for reachability, and its implicit
/// deregistration would end the associations it shares with the context it stood in
/// for. And an EMERGENCY registration that fails its integrity check is not continued
/// unauthenticated on the copy when no AUSF answers (TS 33.501 §10.2.2.2 is for a UE the
/// AMF "cannot identify"; the copy carries another context's identity). It is rejected,
/// and the UE can register for emergency services afresh.
///
/// REVERT-VERIFIED: without the NG Reset branch the copy stays on the new id, idle and
/// registered; without the `!is_provisional()` guard the copy is answered with a
/// SECURITY MODE COMMAND under the null algorithms.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_provisional_context_ends_with_its_connection_and_is_never_unauthenticated() {
    let _policy = crate::emergency::emergency_policy_test_guard().await;
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    // Held with no AUSF set: "cannot obtain authentication vector".
    let _ausf = crate::test_support::AUSF_ENV_LOCK.lock().await;
    let _strategy = crate::test_support::PAGING_STRATEGY_LOCK.lock().await;
    crate::context::amf_context_init(64, 1024, 4096);
    let _guamis = super::serve_only_local_guami();
    let mut server = capturing_ngap_server().await;
    server
        .emergency
        .set_policy(crate::emergency::allow_unauthenticated_emergency());

    for (k, ng_reset) in [(0u64, false), (1, true)] {
        let label = format!("ng_reset={ng_reset}");
        let (victim, attacker) = (23_706_101 + k, 23_706_121 + k);
        let (victim_ran, attacker_ran) = (2_376_101 + k as u32, 2_376_121 + k as u32);
        let tmsi = 0x2370_6101 + k as u32;
        seed_secured_ue(
            &mut server,
            victim,
            victim_ran,
            tmsi,
            (160 + k) as u8,
            false,
            true,
        );
        server.ue_auth_state.with_mut(victim, |s| {
            s.cm_idle = true;
            s.secure_exchange = false;
        });
        let before = whereabouts(&server, victim).expect("victim");
        let mut forged = server.ue_auth_state.get(victim).expect("victim").amf_ue;
        forged.knas_int = [0x79; 16];
        let reg_type = if ng_reset {
            crate::gmm_build::registration_type::MOBILITY_UPDATING
        } else {
            crate::gmm_build::registration_type::EMERGENCY
        };
        let rr = local_guti_registration_request(reg_type, tmsi);
        let nas = protected_initial_registration(&forged, &rr, &rr, 5);
        server.forced_amf_ue_ngap_id = Some(attacker);
        server
            .handle_initial_ue_message(ASSOC, &initial_ue_message(attacker_ran, nas))
            .await
            .expect("INITIAL UE MESSAGE handled");
        server.forced_amf_ue_ngap_id = None;

        if ng_reset {
            // No AUSF: the request is rejected and the copy discarded at once, so
            // put one in place by hand to see what the NG Reset does with it.
            let _ = sent(&mut server);
            let mut copy = server.ue_auth_state.get(victim).expect("victim");
            copy.amf_ue.id = attacker;
            copy.ran_ue_ngap_id = attacker_ran;
            copy.cm_idle = false;
            copy.pending_idle_move = Some(victim);
            server.ue_auth_state.insert(attacker, copy);
            let _ = server.release_ng_connections(vec![attacker]).await;
            assert!(
                !server.ue_auth_state.contains(attacker),
                "{label}: the copy is dropped, not taken to CM-IDLE"
            );
        } else {
            let out = sent(&mut server);
            assert!(
                out.iter()
                    .any(|s| matches!(s, Sent::DownlinkNas { nas_pdu, .. }
                    if nas_pdu.get(2) == Some(&message_type::REGISTRATION_REJECT))),
                "{label}: rejected, not continued unauthenticated: {out:?}"
            );
            assert!(
                !out.iter()
                    .any(|s| matches!(s, Sent::DownlinkNas { nas_pdu, .. }
                    if nas_pdu.get(9) == Some(&message_type::SECURITY_MODE_COMMAND))),
                "{label}: no SECURITY MODE COMMAND: {out:?}"
            );
            assert!(!server.ue_auth_state.contains(attacker), "{label}");
            assert!(
                server.emergency.emergency_context(attacker).is_none(),
                "{label}"
            );
        }
        assert_eq!(
            whereabouts(&server, victim).as_ref(),
            Some(&before),
            "{label}: the victim's context is unchanged"
        );
        forget_ue(&mut server, victim);
        server
            .contextless_ue_ids
            .retain(|c| c.amf_ue_ngap_id != attacker);
    }
}

/// T3560 on `id` has run out of retransmissions; the next timer pass aborts. What it sent to
/// UEs of other tests is dropped.
async fn exhaust_t3560(server: &mut NgapServer, id: u64) {
    server.ue_auth_state.with_mut(id, |s| {
        let retx = s.retx.as_mut().expect("a NAS timer runs");
        assert_eq!(retx.timer, NasProcTimer::T3560);
        retx.retries = 100;
        retx.deadline = Instant::now() - Duration::from_secs(1);
    });
    server.process_nas_timers().await.expect("timers");
    super::handler_tests::keep_sent_to(server, id);
}

/// The genuine UE's initial message from 5GMM-IDLE, failing its integrity check: a
/// REGISTRATION REQUEST (periodic) or a SERVICE REQUEST, under `ue`'s keys with the MAC
/// corrupted. Also the plain message, for the SECURITY MODE COMPLETE's container.
fn mac_failed_initial(ue: &AmfUe, tmsi: u32, service_request: bool) -> (Vec<u8>, Vec<u8>) {
    if service_request {
        let sr = service_request_for(tmsi, &STATUS_PSI_5_6);
        let mut nas = protect_uplink(ue, &sr, security_header::INTEGRITY_PROTECTED, 5);
        nas[2] ^= 0xFF;
        (nas, sr)
    } else {
        let rr = local_guti_registration_request(
            crate::gmm_build::registration_type::PERIODIC_UPDATING,
            tmsi,
        );
        let mut nas = protected_initial_registration(ue, &rr, &rr, 5);
        nas[2] ^= 0xFF;
        (nas, rr)
    }
}

/// **#2370 review R2 B1, the commit point.** The stored context moves only once the
/// UE has authenticated AND completed the security mode control on the new connection
/// (TS 33.501 §6.4.6, TS 24.501 §4.4.4.3): authentication alone leaves a window in
/// which the SMC can still fail. Every way the procedure ends short of a SECURITY MODE
/// COMPLETE that passes the integrity check leaves the stored context exactly as it
/// was and discards the provisional copy, the connection released:
/// - T3560 running out on the AUTHENTICATION REQUEST;
/// - a SECURITY MODE REJECT;
/// - a SECURITY MODE COMPLETE that fails the integrity check (discarded, T3560 keeps
///   running), then T3560 running out on the SECURITY MODE COMMAND.
///
/// For a REGISTRATION REQUEST and for the emergency SERVICE REQUEST.
///
/// REVERT-VERIFIED: committed at the AUSF confirmation instead, the stored context is
/// gone after a SECURITY MODE REJECT or the SMC's T3560.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_context_moves_only_when_the_security_mode_control_completes() {
    // #1974: the NAS-timer sweep walks the whole process-global UE store; its lock is
    // taken before CONTEXT_GUARD, as the other sweeping tests take it.
    let _sweep = crate::context::REACHABILITY_SWEEP_TEST_LOCK.lock().await;
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_ausf, ausf_port) = authenticating_ausf().await;
    let _env = AusfEnvGuard::acquire(ausf_port).await;
    let _strategy = crate::test_support::PAGING_STRATEGY_LOCK.lock().await;
    crate::context::amf_context_init(64, 1024, 4096);
    let _guamis = super::serve_only_local_guami();
    let mut server = capturing_ngap_server().await;

    let mut k = 0u64;
    for service_request in [false, true] {
        for ending in ["auth_timeout", "smc_reject", "smc_bad_mac_then_timeout"] {
            let label = format!("service_request={service_request} {ending}");
            let (old_id, new_id) = (23_707_101 + k, 23_707_151 + k);
            let (old_ran, new_ran) = (2_377_101 + k as u32, 2_377_151 + k as u32);
            let tmsi = 0x2370_7101 + k as u32;
            seed_secured_ue(
                &mut server,
                old_id,
                old_ran,
                tmsi,
                (170 + k) as u8,
                false,
                true,
            );
            server.ue_auth_state.with_mut(old_id, |s| {
                s.cm_idle = true;
                s.secure_exchange = false;
            });
            hold_emergency_and_ordinary_sessions(&mut server, old_id, &format!("smc-{k}"));
            let before = whereabouts(&server, old_id).expect("stored");
            let ue = server.ue_auth_state.get(old_id).expect("stored").amf_ue;
            let (nas, plain) = mac_failed_initial(&ue, tmsi, service_request);
            server.forced_amf_ue_ngap_id = Some(new_id);
            server
                .handle_initial_ue_message(ASSOC, &initial_ue_message(new_ran, nas))
                .await
                .expect("INITIAL UE MESSAGE handled");
            server.forced_amf_ue_ngap_id = None;
            let auth = downlink_nas(&mut server);
            assert_eq!(auth[0][2], message_type::AUTHENTICATION_REQUEST, "{label}");

            if ending == "auth_timeout" {
                exhaust_t3560(&mut server, new_id).await;
            } else {
                authenticate_to_rinmr_smc(&mut server, new_id, new_ran, &label).await;
                assert_eq!(
                    whereabouts(&server, old_id).as_ref(),
                    Some(&before),
                    "{label}: authenticated, not yet secured: nothing moved"
                );
                if ending == "smc_reject" {
                    uplink(
                        &mut server,
                        new_id,
                        new_ran,
                        &[0x7E, 0x00, message_type::SECURITY_MODE_REJECT, 0x18],
                    )
                    .await;
                } else {
                    let secured = server.ue_auth_state.get(new_id).expect("copy").amf_ue;
                    let mut complete = security_mode_complete_with(&secured, &plain);
                    complete[2] ^= 0xFF;
                    uplink(&mut server, new_id, new_ran, &complete).await;
                    assert!(
                        sent(&mut server).is_empty(),
                        "{label}: a SECURITY MODE COMPLETE failing its check is discarded"
                    );
                    assert_eq!(
                        running_timer(&server, new_id),
                        Some(NasProcTimer::T3560),
                        "{label}"
                    );
                    exhaust_t3560(&mut server, new_id).await;
                }
            }
            assert!(
                sent(&mut server).contains(&Sent::Other(Some(41))),
                "{label}: the new connection is released"
            );
            assert!(
                !server.ue_auth_state.contains(new_id),
                "{label}: the copy is discarded"
            );
            assert_eq!(
                whereabouts(&server, old_id).as_ref(),
                Some(&before),
                "{label}: the stored context is exactly as it was"
            );
            forget_ue(&mut server, old_id);
            server
                .contextless_ue_ids
                .retain(|c| c.amf_ue_ngap_id != new_id);
            server
                .outstanding_releases
                .retain(|(_, ue), _| *ue != new_id);
            k += 1;
        }
    }
}

/// **#2370 review R2 B1.** The UE comes back on a new connection while its context is
/// still CM-CONNECTED on the old one (a radio link failure the gNB has not reported
/// yet, say). The old connection is released when the context moves, at the SECURITY
/// MODE COMPLETE, and not before: until then the old connection keeps serving
/// (TS 38.413 §8.3.3.1). The old connection's UE Context Release Complete then finds
/// nothing of the UE there, and the moved context is untouched by it.
///
/// REVERT-VERIFIED: without the release at commit no UE Context Release Command goes
/// to the old connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connected_ues_old_connection_is_released_when_its_context_moves() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_ausf, ausf_port) = authenticating_ausf().await;
    let _env = AusfEnvGuard::acquire(ausf_port).await;
    let _strategy = crate::test_support::PAGING_STRATEGY_LOCK.lock().await;
    crate::context::amf_context_init(64, 1024, 4096);
    let _guamis = super::serve_only_local_guami();
    let mut server = capturing_ngap_server().await;

    let (old_id, new_id) = (23_708_101u64, 23_708_102u64);
    let (old_ran, new_ran, tmsi) = (2_378_101u32, 2_378_102u32, 0x2370_8101u32);
    seed_secured_ue(&mut server, old_id, old_ran, tmsi, 180, false, true);
    let ue = server.ue_auth_state.get(old_id).expect("UE").amf_ue;
    let (nas, rr) = mac_failed_initial(&ue, tmsi, false);
    server.forced_amf_ue_ngap_id = Some(new_id);
    server
        .handle_initial_ue_message(ASSOC, &initial_ue_message(new_ran, nas))
        .await
        .expect("INITIAL UE MESSAGE handled");
    server.forced_amf_ue_ngap_id = None;
    let _ = sent(&mut server);
    authenticate_to_rinmr_smc(&mut server, new_id, new_ran, "connected").await;
    assert!(
        !server.outstanding_releases.contains_key(&(ASSOC, old_id)),
        "the old connection is not released before the commit"
    );
    assert!(server
        .ue_auth_state
        .get(old_id)
        .is_some_and(|s| !s.cm_idle && s.ran_ue_ngap_id == old_ran));

    let secured = server.ue_auth_state.get(new_id).expect("copy").amf_ue;
    uplink(
        &mut server,
        new_id,
        new_ran,
        &security_mode_complete_with(&secured, &rr),
    )
    .await;
    let out = sent(&mut server);
    assert!(out.contains(&Sent::Other(Some(41))), "{out:?}");
    assert_eq!(
        server
            .outstanding_releases
            .get(&(ASSOC, old_id))
            .map(|r| r.ran_ue_ngap_id),
        Some(old_ran),
        "the UE Context Release Command went to the old connection"
    );
    assert!(!server.ue_auth_state.contains(old_id));

    server
        .apply_release_complete(ASSOC, Some(old_id), Some(old_ran), None)
        .await
        .expect("release complete handled");
    let moved = server.ue_auth_state.get(new_id).expect("the moved context");
    assert!(moved.registered && !moved.cm_idle && !moved.is_provisional());
    assert_eq!(moved.ran_ue_ngap_id, new_ran);
    assert!(!server.ue_auth_state.contains(old_id));
    server.ue_auth_state.remove(new_id);
    server
        .outstanding_releases
        .retain(|(_, ue), _| *ue != old_id);
}

/// **#4033, TS 24.501 §4.4.6.** That the UE uses the default configured NSSAI counts from the
/// request in the SECURITY MODE COMPLETE, and not from the one that nothing protected.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_default_configured_nssai_counts_when_protected_4033() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_ausf, ausf_port) = authenticating_ausf().await;
    let _env = AusfEnvGuard::acquire(ausf_port).await;
    let _strategy = crate::test_support::PAGING_STRATEGY_LOCK.lock().await;
    crate::context::amf_context_init(64, 1024, 4096);
    let _guamis = super::serve_only_local_guami();
    for (n, in_clear, is_protected) in [
        (0, true, Some(false)),
        (1, false, Some(true)),
        // The SECURITY MODE COMPLETE has no request.
        (2, true, None),
    ] {
        let mut server = capturing_ngap_server().await;
        let (old_id, new_id) = (40_330_101 + n, 40_330_201 + n);
        let (old_ran, new_ran) = (4_033_101 + n as u32, 4_033_201 + n as u32);
        let tmsi = 0x4033_0101 + n as u32;
        seed_secured_ue(&mut server, old_id, old_ran, tmsi, 180, false, true);
        let ue = server.ue_auth_state.get(old_id).expect("UE").amf_ue;
        let (nas, mut rr) = mac_failed_initial(&ue, tmsi, false);
        server.forced_amf_ue_ngap_id = Some(new_id);
        server
            .handle_initial_ue_message(ASSOC, &initial_ue_message(new_ran, nas))
            .await
            .expect("INITIAL UE MESSAGE handled");
        server.forced_amf_ue_ngap_id = None;
        let _ = sent(&mut server);
        authenticate_to_rinmr_smc(&mut server, new_id, new_ran, "default NSSAI").await;
        // On the copy of this connection, and on the record that it goes to.
        for id in [old_id, new_id] {
            server
                .ue_auth_state
                .with_mut(id, |s| s.amf_ue.nssai_from_default = in_clear);
        }
        let secured = server.ue_auth_state.get(new_id).expect("copy").amf_ue;
        let complete = match is_protected {
            Some(is_set) => {
                rr.extend_from_slice(&[0x2F, 2, 1, 1, if is_set { 0x92 } else { 0x90 }]);
                security_mode_complete_with(&secured, &rr)
            }
            None => super::plain_5gmm_gate_tests::security_mode_complete(&secured),
        };
        // The registration waits at its first step.
        server.steps_run_free = true;
        uplink(&mut server, new_id, new_ran, &complete).await;
        let ue = server.ue_auth_state.get(new_id).expect("UE").amf_ue;
        let requested = usize::from(is_protected.is_some());
        assert_eq!(ue.requested_nssai.len(), requested, "case {n}");
        assert_eq!(
            ue.nssai_from_default,
            is_protected == Some(true),
            "case {n}"
        );
        server.forget_ue(new_id);
        server.forget_ue(old_id);
    }
}

/// **#2370 review R2 B1, two connections name one 5G-GUTI.** Each request gets its own
/// provisional copy, and neither touches the stored context. An attacker's copy on one
/// connection fails while the genuine UE's on the other completes; the context moves
/// to the genuine UE's connection. When two copies both complete (the UE retried on a
/// second connection), the first SECURITY MODE COMPLETE takes the context, and the
/// second finds it gone: rejected #9 and discarded, the first untouched.
///
/// REVERT-VERIFIED: without the check that the stored context is still held at commit,
/// the second copy becomes a second context of the subscriber.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_connections_naming_one_guti_move_the_context_at_most_once() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_ausf, ausf_port) = authenticating_ausf().await;
    let _env = AusfEnvGuard::acquire(ausf_port).await;
    let _strategy = crate::test_support::PAGING_STRATEGY_LOCK.lock().await;
    crate::context::amf_context_init(64, 1024, 4096);
    let _guamis = super::serve_only_local_guami();
    let mut server = capturing_ngap_server().await;

    for (k, both_genuine) in [(0u64, false), (1, true)] {
        let label = format!("both_genuine={both_genuine}");
        let old_id = 23_709_101 + k;
        let (first, second) = (23_709_111 + k, 23_709_121 + k);
        let (old_ran, first_ran, second_ran) = (
            2_379_101 + k as u32,
            2_379_111 + k as u32,
            2_379_121 + k as u32,
        );
        let tmsi = 0x2370_9101 + k as u32;
        seed_secured_ue(
            &mut server,
            old_id,
            old_ran,
            tmsi,
            (190 + k) as u8,
            false,
            true,
        );
        server.ue_auth_state.with_mut(old_id, |s| {
            s.cm_idle = true;
            s.secure_exchange = false;
        });
        hold_emergency_and_ordinary_sessions(&mut server, old_id, &format!("two-{k}"));
        let before = whereabouts(&server, old_id).expect("stored");
        let ue = server.ue_auth_state.get(old_id).expect("stored").amf_ue;
        let (genuine_nas, rr) = mac_failed_initial(&ue, tmsi, false);
        let second_nas = if both_genuine {
            genuine_nas.clone()
        } else {
            let mut forged = ue.clone();
            forged.knas_int = [0x7A; 16];
            protected_initial_registration(&forged, &rr, &rr, 5)
        };
        for (id, ran, nas) in [
            (first, first_ran, genuine_nas),
            (second, second_ran, second_nas),
        ] {
            server.forced_amf_ue_ngap_id = Some(id);
            server
                .handle_initial_ue_message(ASSOC, &initial_ue_message(ran, nas))
                .await
                .expect("INITIAL UE MESSAGE handled");
            server.forced_amf_ue_ngap_id = None;
            let auth = downlink_nas(&mut server);
            assert_eq!(auth[0][2], message_type::AUTHENTICATION_REQUEST, "{label}");
        }
        assert_eq!(
            whereabouts(&server, old_id).as_ref(),
            Some(&before),
            "{label}"
        );

        authenticate_to_rinmr_smc(&mut server, first, first_ran, &label).await;
        if both_genuine {
            authenticate_to_rinmr_smc(&mut server, second, second_ran, &label).await;
        } else {
            uplink(
                &mut server,
                second,
                second_ran,
                &authentication_response_with([0xA5; 16]),
            )
            .await;
            let _ = sent(&mut server);
            assert!(!server.ue_auth_state.contains(second), "{label}");
            assert_eq!(
                whereabouts(&server, old_id).as_ref(),
                Some(&before),
                "{label}"
            );
        }

        let secured = server.ue_auth_state.get(first).expect("first").amf_ue;
        uplink(
            &mut server,
            first,
            first_ran,
            &security_mode_complete_with(&secured, &rr),
        )
        .await;
        let _ = sent(&mut server);
        assert!(!server.ue_auth_state.contains(old_id), "{label}: moved");
        assert_eq!(held_psis(&server, first), vec![5, 6], "{label}");
        let committed = whereabouts(&server, first).expect("first");

        if both_genuine {
            let secured = server.ue_auth_state.get(second).expect("second").amf_ue;
            uplink(
                &mut server,
                second,
                second_ran,
                &security_mode_complete_with(&secured, &rr),
            )
            .await;
            let nas = downlink_nas(&mut server);
            assert_eq!(nas.len(), 1, "{label}: {nas:02x?}");
            let cause = GmmCause::UeIdentityCannotBeDerivedByTheNetwork;
            assert_eq!(
                ue_reads(&secured, &nas[0]),
                gmm_build::build_registration_reject(cause),
                "{label}: the second is rejected"
            );
            assert!(!server.ue_auth_state.contains(second), "{label}");
            assert_eq!(
                whereabouts(&server, first).as_ref(),
                Some(&committed),
                "{label}: the first is untouched"
            );
        }
        forget_ue(&mut server, first);
        for id in [first, second] {
            server.contextless_ue_ids.retain(|c| c.amf_ue_ngap_id != id);
            server.outstanding_releases.retain(|(_, ue), _| *ue != id);
        }
    }
}

/// #2370: the old SDM subscription, AM policy association or UE policy association is
/// ended once its replacement exists (TS 23.502 §4.16.11.1: the old association is deleted
/// "after the new is created").
/// Checked with the old holder A and a selected NF B that refuses one create:
/// - B refuses the SDM subscription: the registration goes on, and the UE keeps the one it
///   had (#3398). Both policy associations are replaced.
/// - B refuses the AM policy association: the registration fails, and the UE keeps all it
///   had (#2797). Only what this registration made is ended, and nothing is purged. (Which
///   PCF is asked is #2835.)
/// - B refuses the UE policy association: AM policy and SDM are replaced, and ue-old is
///   kept, still recorded at A.
///
/// REVERT-VERIFIED: with the old UE policy association deleted before (or whatever
/// the outcome of) the create, A sees `DELETE .../ue-old` in the third case.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replacement_that_fails_leaves_what_the_ue_had() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_old_nf, old_port, old_seen) = registering_udm_and_pcf().await;
    let old_nf = ("127.0.0.1".to_string(), old_port);

    for (k, refuse) in [(0u64, "sdm"), (1, "am"), (2, "ue")] {
        let (_new_nf, new_port, new_seen) = registering_udm_and_pcf_refusing(refuse).await;
        let _env = super::SmfEnvGuard::acquire(new_port).await;
        let _pcf = PcfEnv::set(new_port);
        // Last, after SmfEnvGuard (`PAGING_STRATEGY_LOCK`'s rule): taken before it, this
        // test and one holding SmfEnvGuard that then waits for the strategy hung.
        let _strategy = crate::test_support::PAGING_STRATEGY_LOCK.lock().await;
        crate::context::amf_context_init(64, 1024, 4096);
        let _guamis = super::serve_only_local_guami();
        let mut server = capturing_ngap_server().await;
        server.udm_override = Some(("127.0.0.1".to_string(), new_port));
        old_seen.lock().expect("seen").clear();

        let (id, ran, tmsi) = (23_702_301 + k, 2_372_301 + k as u32, 0x2370_2301 + k as u32);
        seed_secured_ue(&mut server, id, ran, tmsi, (200 + k) as u8, false, true);
        server.ue_auth_state.with_mut(id, |s| {
            s.policy_association_id = Some("am-old".to_string());
            s.amf_ue.policy_association.id = Some("am-old".to_string());
            s.amf_ue.policy_association.pcf = Some(old_nf.clone());
            s.sdm_subscription_id = Some("sub-old".to_string());
            s.sdm_subscription_udm = Some(old_nf.clone());
            s.ue_policy_association_id = Some("ue-old".to_string());
            s.amf_ue.ue_policy_association.id = Some("ue-old".to_string());
            s.amf_ue.ue_policy_association.pcf = Some(old_nf.clone());
        });

        let _ = server.complete_registration(ASSOC, id, ran).await;
        server.settle_steps().await;

        let old = "sdm-subscriptions/sub-old";
        let (am, ue) = (
            "am-policy-control/v1/policies",
            "ue-policy-control/v1/policies",
        );
        let mut expected: Vec<String> = match refuse {
            "sdm" => vec![format!("{am}/am-old"), format!("{ue}/ue-old")],
            "am" => vec!["sdm-subscriptions/sub-new".into()],
            _ => vec![old.into(), format!("{am}/am-old")],
        };
        expected.sort();
        // (what was deleted, at A only), and the purges at the UDM.
        let ended = || {
            let at = |seen: &std::sync::Mutex<Vec<String>>, method: &str| -> Vec<String> {
                let seen = seen.lock().expect("seen");
                let of_method = seen.iter().filter(|c| c.starts_with(method));
                of_method
                    .map(|c| {
                        ["sdm-subscriptions", am, ue]
                            .iter()
                            .find_map(|what| c.find(what))
                            .map_or(c.clone(), |from| c[from..].to_string())
                    })
                    .collect()
            };
            let at_old = at(&old_seen, "DELETE ");
            let mut all = at_old.clone();
            all.extend(at(&new_seen, "DELETE "));
            all.sort();
            (all, at_old, at(&new_seen, "PATCH ").len())
        };
        // The calls run in the background. Those not expected get time to show up too.
        let purges = 0;
        for _ in 0..100 {
            let (all, _, purged) = ended();
            if all.len() >= expected.len() && purged >= purges {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        let (all, at_old, purged) = ended();
        assert_eq!(all, expected, "refuse={refuse}");
        assert_eq!(purged, purges, "refuse={refuse}");
        let state = server.ue_auth_state.get(id).expect("kept");
        assert!(state.registered, "refuse={refuse}");
        if refuse == "sdm" {
            assert!(state.registration_accept_sent, "the Accept went out");
            assert_eq!(state.sdm_subscription_id.as_deref(), Some("sub-old"));
            assert_eq!(state.sdm_subscription_udm.as_ref(), Some(&old_nf));
            assert!(!state.sdm_subscription_due, "the one it had stands");
            assert_eq!(state.policy_association_id.as_deref(), Some("am-new"));
            assert_eq!(state.ue_policy_association_id.as_deref(), Some("ue-new"));
        }
        if refuse == "am" {
            assert!(at_old.is_empty(), "refuse={refuse}: {at_old:?}");
            assert_eq!(state.sdm_subscription_id.as_deref(), Some("sub-old"));
            assert_eq!(state.policy_association_id.as_deref(), Some("am-old"));
            assert_eq!(state.ue_policy_association_id.as_deref(), Some("ue-old"));
        }
        if refuse == "ue" {
            assert_eq!(at_old.len(), 2, "both ended where they were: {at_old:?}");
            let state = server.ue_auth_state.get(id).expect("registered");
            assert!(state.registration_accept_sent, "the Accept went out");
            assert_eq!(state.ue_policy_association_id.as_deref(), Some("ue-old"));
            assert_eq!(
                state.amf_ue.ue_policy_association.pcf.as_ref(),
                Some(&old_nf),
                "the UE keeps the UE policy association it had, where it is"
            );
        }
        let _ = sent(&mut server);
        forget_ue(&mut server, id);
        server.outstanding_releases.retain(|(_, ue), _| *ue != id);
    }
}

/// **#2370 review R2 B1 with #774.** An INITIAL registration naming a stored context by
/// its 5G-GUTI that fails the integrity check: once the genuine UE has authenticated and
/// secured the connection, the stored context's PDU sessions are released, as for a
/// verified initial registration (TS 24.501 §5.5.1.2.8 f), TS 23.502 §4.2.2.2.2 step
/// 14d). Not before: authentication alone does not supersede anything, so a UE that then
/// fails the security mode control costs the subscriber nothing.
///
/// REVERT-VERIFIED: with the supersede left at the AUSF confirmation for a provisional
/// copy, the stored context is gone before the SECURITY MODE COMPLETE; without it at the
/// commit, the sessions are still held after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_initial_registration_supersedes_only_once_secured() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_ausf, ausf_port) = authenticating_ausf().await;
    let _env = AusfEnvGuard::acquire(ausf_port).await;
    let _strategy = crate::test_support::PAGING_STRATEGY_LOCK.lock().await;
    crate::context::amf_context_init(64, 1024, 4096);
    let _guamis = super::serve_only_local_guami();
    let mut server = capturing_ngap_server().await;

    let (old_id, new_id) = (23_710_101u64, 23_710_102u64);
    let (old_ran, new_ran, tmsi) = (2_380_101u32, 2_380_102u32, 0x2371_0101u32);
    seed_secured_ue(&mut server, old_id, old_ran, tmsi, 210, false, true);
    server.ue_auth_state.with_mut(old_id, |s| {
        s.cm_idle = true;
        s.secure_exchange = false;
    });
    super::handler_tests::hold_session(&mut server, old_id, 5, "sup-5", 1);
    super::handler_tests::hold_session(&mut server, old_id, 6, "sup-6", 1);
    let ue = server.ue_auth_state.get(old_id).expect("UE").amf_ue;
    let rr = local_guti_registration_request(crate::gmm_build::registration_type::INITIAL, tmsi);
    let mut nas = protected_initial_registration(&ue, &rr, &rr, 5);
    nas[2] ^= 0xFF;
    server.forced_amf_ue_ngap_id = Some(new_id);
    server
        .handle_initial_ue_message(ASSOC, &initial_ue_message(new_ran, nas))
        .await
        .expect("INITIAL UE MESSAGE handled");
    server.forced_amf_ue_ngap_id = None;
    let _ = sent(&mut server);
    authenticate_to_rinmr_smc(&mut server, new_id, new_ran, "initial").await;
    assert!(
        server.ue_auth_state.contains(old_id),
        "authenticated, not yet secured: nothing superseded"
    );
    assert_eq!(held_psis(&server, old_id), vec![5, 6]);

    let secured = server.ue_auth_state.get(new_id).expect("copy").amf_ue;
    uplink(
        &mut server,
        new_id,
        new_ran,
        &security_mode_complete_with(&secured, &rr),
    )
    .await;
    let _ = sent(&mut server);
    assert!(!server.ue_auth_state.contains(old_id));
    assert!(
        held_psis(&server, new_id).is_empty() && held_psis(&server, old_id).is_empty(),
        "the initial registration released the sessions it carried"
    );
    forget_ue(&mut server, new_id);
}

/// **#2370 coordinator round 3: the commit keeps the live context.** While the UE
/// authenticates on its provisional copy, the stored context goes on living: here a
/// UDM data change notification replaces its GPSI (Nudm_SDM, TS 29.503 §5.2.2.5.2) and
/// the PCF terminates its UE policy association (TS 29.525 §4.2.4.3), each through the
/// real callback route. The copy was taken before both. At the commit the stored
/// context keeps both changes and takes from the copy only the new connection and the
/// new NAS security context: the new GPSI, no UE policy association, and the
/// connection, keys and algorithms of the procedure that just ran.
///
/// REVERT-VERIFIED: with the copy adopted whole, the old GPSI and the terminated UE
/// policy association come back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn updates_to_the_stored_context_during_the_authentication_are_kept() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    // The documented order: SmfEnvGuard, then the AUSF lock, then the paging
    // strategy last.
    let (_pcf_nf, pcf_port, pcf_seen) = registering_udm_and_pcf().await;
    let _smf = super::SmfEnvGuard::acquire(pcf_port).await;
    let _pcf = PcfEnv::set(pcf_port);
    let (_ausf, ausf_port) = authenticating_ausf().await;
    let _env = AusfEnvGuard::acquire(ausf_port).await;
    let _strategy = crate::test_support::PAGING_STRATEGY_LOCK.lock().await;
    crate::context::amf_context_init(64, 1024, 4096);
    let _guamis = super::serve_only_local_guami();
    let mut server = capturing_ngap_server().await;

    let (old_id, new_id) = (23_711_101u64, 23_711_102u64);
    let (old_ran, new_ran, tmsi) = (2_381_101u32, 2_381_102u32, 0x2371_1101u32);
    seed_secured_ue(&mut server, old_id, old_ran, tmsi, 220, false, true);
    let supi = server
        .ue_auth_state
        .get(old_id)
        .and_then(|s| s.amf_ue.supi.clone())
        .expect("SUPI");
    server.ue_auth_state.with_mut(old_id, |s| {
        s.cm_idle = true;
        s.secure_exchange = false;
        s.sdm_subscription_id = Some("sub-mid".to_string());
        s.amf_ue.sdm_notify_token = Some("tok-sdm-2370".to_string());
        s.amf_ue.gpsi = Some("msisdn-491237010000".to_string());
        s.amf_ue.am_data = Some(serde_json::json!({ "gpsis": ["msisdn-491237010000"] }));
        s.ue_policy_association_id = Some("ue-mid".to_string());
        s.amf_ue.ue_policy_association.id = Some("ue-mid".to_string());
        s.amf_ue.ue_policy_association.notify_token = Some("tok-ue-2370".to_string());
    });
    let ue = server.ue_auth_state.get(old_id).expect("UE").amf_ue;
    let (nas, rr) = mac_failed_initial(&ue, tmsi, false);
    server.forced_amf_ue_ngap_id = Some(new_id);
    server
        .handle_initial_ue_message(ASSOC, &initial_ue_message(new_ran, nas))
        .await
        .expect("INITIAL UE MESSAGE handled");
    server.forced_amf_ue_ngap_id = None;
    let _ = sent(&mut server);
    authenticate_to_rinmr_smc(&mut server, new_id, new_ran, "mid").await;

    // Mid-procedure: the UDM changes the GPSI, the PCF ends the UE policy association.
    let sdm = crate::namf_server::test_namf_request_handler(
        nextgcore_sbi::message::SbiRequest::post(format!(
            "/namf-callback/v1/{supi}/sdmsubscription-notify/tok-sdm-2370"
        ))
        .with_json_body(&serde_json::json!({
            "notifyItems": [{
                "resourceId": format!("http://udm.example.org/nudm-sdm/v2/{supi}/am-data"),
                "changes": [
                    {"op": "REPLACE", "path": "/gpsis", "newValue": ["msisdn-491237023700"]}
                ],
            }],
        }))
        .expect("json"),
    )
    .await;
    assert_eq!(sdm.status, 204, "{:?}", sdm.http.content);
    let pcf = crate::namf_server::test_namf_request_handler(
        nextgcore_sbi::message::SbiRequest::post(format!(
            "/namf-callback/v1/{supi}/ue-policy-notify/tok-ue-2370/terminate"
        ))
        .with_json_body(&serde_json::json!({
            "resourceUri": "http://pcf.example.org/npcf-ue-policy-control/v1/policies/ue-mid",
            "cause": "UE_SUBSCRIPTION",
        }))
        .expect("json"),
    )
    .await;
    assert_eq!(pcf.status, 204, "{:?}", pcf.http.content);
    let stored = server.ue_auth_state.get(old_id).expect("stored");
    assert_eq!(stored.amf_ue.gpsi.as_deref(), Some("msisdn-491237023700"));
    assert_eq!(stored.ue_policy_association_id, None);
    let copy = server.ue_auth_state.get(new_id).expect("copy");
    assert_eq!(
        copy.amf_ue.gpsi.as_deref(),
        Some("msisdn-491237010000"),
        "the copy is older"
    );
    let new_kamf = copy.amf_ue.kamf;

    let secured = copy.amf_ue;
    uplink(
        &mut server,
        new_id,
        new_ran,
        &security_mode_complete_with(&secured, &rr),
    )
    .await;
    let _ = sent(&mut server);

    let moved = server.ue_auth_state.get(new_id).expect("the UE's context");
    assert!(!server.ue_auth_state.contains(old_id));
    assert_eq!(
        moved.amf_ue.gpsi.as_deref(),
        Some("msisdn-491237023700"),
        "the UDM's change"
    );
    assert_eq!(
        moved.ue_policy_association_id, None,
        "the PCF's termination"
    );
    assert_eq!(moved.amf_ue.ue_policy_association.id, None);
    assert_eq!(moved.amf_ue.kamf, new_kamf, "the new NAS security context");
    assert_eq!(
        (moved.association_id, moved.ran_ue_ngap_id, moved.amf_ue.id),
        (ASSOC, new_ran, new_id),
        "the new connection"
    );
    assert!(!moved.cm_idle && !moved.is_provisional() && moved.reauth_rollback.is_none());
    // The termination's Delete is spawned off the callback (#1247); it arrives.
    let deleted = || {
        pcf_seen
            .lock()
            .expect("seen")
            .iter()
            .any(|c| c == "DELETE /npcf-ue-policy-control/v1/policies/ue-mid")
    };
    for _ in 0..200 {
        if deleted() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(
        deleted(),
        "the terminated association was deleted at the PCF"
    );
    server.ue_auth_state.remove(new_id);
}

// ---------------------------------------------------------------------------
// #2390: the uplink NAS COUNT of the initial K_gNB
// ---------------------------------------------------------------------------

/// The K_gNB of TS 33.501 Annex A.9 for 3GPP access: KDF(K_AMF, uplink NAS COUNT).
pub(super) fn kgnb_from(kamf: &[u8; 32], ul_count: u32) -> [u8; 32] {
    nextgcore_crypt::kdf::nextgcore_kdf_kgnb_and_kn3iwf(kamf, ul_count, ACCESS_TYPE_3GPP)
}

/// The security key of the one INITIAL CONTEXT SETUP REQUEST in `sent`.
fn ics_security_key(sent: &[(u64, Vec<u8>)], what: &str) -> Vec<u8> {
    let ics: Vec<_> = sent
        .iter()
        .filter_map(|(_, pdu)| super::handler_tests::decode_ics(pdu))
        .collect();
    let [ics] = ics.as_slice() else {
        let all: Vec<Sent> = sent.iter().map(|(_, p)| decode_sent(p)).collect();
        panic!("{what}: one INITIAL CONTEXT SETUP REQUEST: {all:?}");
    };
    ics.security_key.clone()
}

/// **#2390, TS 33.501 §6.8.1.1.2.3, Annex A.9.** The initial registration's NAS SMC
/// completes with a SECURITY MODE COMPLETE at uplink NAS COUNT 0 and no IMEISV, so the
/// AMF asks for it; the IDENTITY RESPONSE comes at COUNT 1, and the Registration Accept
/// goes in the Initial Context Setup. The K_gNB in it is derived from COUNT 0, the most
/// recent SECURITY MODE COMPLETE's, as the UE derives it. Before, it was derived from the
/// current COUNT, 1: the gNB got a K_gNB the UE did not have and AS security failed.
///
/// The COUNT belongs to the connection: a UE CONTEXT RELEASE COMPLETE clears it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_k_gnb_comes_from_the_security_mode_completes_uplink_count() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    // The documented order: SmfEnvGuard, then the AUSF lock, then the paging
    // strategy last.
    let (_nf, nf_port, _seen) = registering_udm_and_pcf().await;
    let _env = super::SmfEnvGuard::acquire(nf_port).await;
    let _pcf = PcfEnv::set(nf_port);
    let (_ausf, ausf_port) = authenticating_ausf().await;
    let _ausf_env = AusfEnvGuard::acquire(ausf_port).await;
    let _strategy = crate::test_support::PAGING_STRATEGY_LOCK.lock().await;
    crate::context::amf_context_init(64, 1024, 4096);
    let _guamis = super::serve_only_local_guami();
    let mut server = capturing_ngap_server().await;
    server.udm_override = Some(("127.0.0.1".to_string(), nf_port));

    for (idx, canary) in [false, true].into_iter().enumerate() {
        let (id, ran) = (23_902_001 + idx as u64, 2_390_201 + idx as u32);
        drive_to_smc(&mut server, (80 + idx) as u8, id, ran, canary, true).await;
        let ue = server.ue_auth_state.get(id).expect("UE").amf_ue;
        assert_eq!(
            server
                .ue_auth_state
                .get(id)
                .and_then(|s| s.smc_complete_ul_count),
            Some(0),
            "canary={canary}: the SECURITY MODE COMPLETE's COUNT is recorded"
        );

        let response = protect_uplink(
            &ue,
            &super::no_security_context_tests::identity_response(
                &super::no_security_context_tests::IMEISV,
            ),
            security_header::INTEGRITY_PROTECTED_AND_CIPHERED,
            1,
        );
        uplink(&mut server, id, ran, &response).await;
        let state = server.ue_auth_state.get(id).expect("UE");
        assert_eq!(
            state.amf_ue.ul_count, 1,
            "canary={canary}: the response moved it"
        );
        assert!(state.registration_accept_sent, "canary={canary}");
        let key = ics_security_key(&take_sent_ngap(&mut server), &format!("canary={canary}"));
        assert_ne!(kgnb_from(&ue.kamf, 0), kgnb_from(&ue.kamf, 1));
        assert_eq!(
            key,
            kgnb_from(&ue.kamf, 0).to_vec(),
            "canary={canary}: the K_gNB of the SECURITY MODE COMPLETE's COUNT"
        );
        assert_eq!(state.amf_ue.kgnb, kgnb_from(&ue.kamf, 0), "canary={canary}");

        server
            .handle_ue_context_release_complete(ASSOC, &super::release_complete_pdu(id, Some(ran)))
            .await
            .expect("handled");
        assert_eq!(
            server
                .ue_auth_state
                .get(id)
                .map(|s| s.smc_complete_ul_count),
            Some(None),
            "canary={canary}: the released connection's COUNT goes with it"
        );
        forget_ue(&mut server, id);
        let _ = take_sent_ngap(&mut server);
    }
}

/// **#2390, TS 33.501 §6.8.1.1.2.2.** A UE in CM-IDLE whose context still records the
/// SECURITY MODE COMPLETE COUNT of an earlier connection sends a protected periodic
/// REGISTRATION REQUEST, with a follow-on request, at COUNT 5 on a new connection. No NAS
/// SMC runs there, so the
/// K_gNB of the Initial Context Setup comes from the request's COUNT: a new connection
/// starts with none recorded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_connection_without_an_smc_takes_the_k_gnb_from_its_request() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    // The documented order: SmfEnvGuard, then the paging map, then the paging
    // strategy last.
    let (_nf, nf_port, _seen) = registering_udm_and_pcf().await;
    let _env = super::SmfEnvGuard::acquire(nf_port).await;
    let _pcf = PcfEnv::set(nf_port);
    let _pages = crate::context::PAGING_MAP_TEST_LOCK.lock().await;
    let _strategy = crate::test_support::PAGING_STRATEGY_LOCK.lock().await;
    crate::context::amf_context_init(64, 1024, 4096);
    let _guamis = super::serve_only_local_guami();
    let mut server = capturing_ngap_server().await;
    server.udm_override = Some(("127.0.0.1".to_string(), nf_port));

    let (old_id, new_id) = (23_902_101u64, 23_902_111u64);
    let (old_ran, new_ran) = (2_390_301u32, 2_390_311u32);
    let tmsi = 0x2390_2101;
    seed_secured_ue(&mut server, old_id, old_ran, tmsi, 85, false, true);
    server.ue_auth_state.with_mut(old_id, |s| {
        s.cm_idle = true;
        s.smc_complete_ul_count = Some(0);
        // The Initial Context Setup's mandatory Allowed NSSAI (TS 38.413 §9.2.2.1).
        s.amf_ue.allowed_nssai = vec![crate::context::SNssai { sst: 1, sd: None }];
    });
    let ue = server.ue_auth_state.get(old_id).expect("UE").amf_ue;
    let mut rr = local_guti_registration_request(
        crate::gmm_build::registration_type::PERIODIC_UPDATING,
        tmsi,
    );
    // Follow-on request pending (TS 24.501 §9.11.3.7), so the Accept goes in an Initial
    // Context Setup (#653).
    rr[3] |= 0x08;
    server.forced_amf_ue_ngap_id = Some(new_id);
    server
        .handle_initial_ue_message(
            ASSOC,
            &initial_ue_message(new_ran, protected_initial_registration(&ue, &rr, &rr, 5)),
        )
        .await
        .expect("INITIAL UE MESSAGE handled");
    server.forced_amf_ue_ngap_id = None;
    let sent = take_sent_ngap(&mut server);
    let key = ics_security_key(&sent, "the update's Accept");
    assert_eq!(key, kgnb_from(&ue.kamf, 5).to_vec(), "the request's COUNT");
    assert_eq!(
        server
            .ue_auth_state
            .get(new_id)
            .map(|s| s.smc_complete_ul_count),
        Some(None),
        "the new connection has had no SECURITY MODE COMPLETE"
    );
    forget_ue(&mut server, new_id);
    server.ue_auth_state.remove(old_id);
}

/// Expire the NAS timer running for `id` and return the NGAP PDUs the timer pass sent for
/// that UE. The pass covers every UE in the store, other tests' too.
async fn expire_nas_timer(server: &mut NgapServer, id: u64, timer: NasProcTimer) -> Vec<Vec<u8>> {
    let _ = take_sent_ngap(server);
    server.ue_auth_state.with_mut(id, |s| {
        let retx = s.retx.as_mut().expect("a NAS timer runs");
        assert_eq!(retx.timer, timer);
        retx.deadline = Instant::now() - Duration::from_secs(1);
    });
    server.process_nas_timers().await.expect("timers");
    take_sent_ngap(server)
        .into_iter()
        .map(|(_, pdu)| pdu)
        .filter(|pdu| match decode_sent(pdu) {
            Sent::DownlinkNas { amf_ue_ngap_id, .. } => amf_ue_ngap_id == id,
            // Not one amfd builds: another test's stored placeholder.
            Sent::Other(None) => false,
            _ => super::handler_tests::decode_ics(pdu).is_none_or(|i| i.amf_ue_ngap_id == id),
        })
        .collect()
}

/// Whether `nas`, a downlink NAS message, carries the MAC the UE computes over its
/// sequence number and message at downlink NAS COUNT `count` (TS 24.501 §4.4.3.3).
pub(super) fn downlink_mac_verifies(ue: &AmfUe, nas: &[u8], count: u32) -> bool {
    let mac = nas_security::nas_mac_calculate(
        ue.selected_int_algorithm,
        &ue.knas_int,
        count,
        ue.access_type,
        nas_security::direction::DOWNLINK,
        &nas[6..],
    );
    nas[2..6] == mac[..]
}

/// The NAS-PDU of the Downlink NAS Transport `pdu`.
fn downlink_nas_pdu(pdu: &[u8]) -> Vec<u8> {
    match decode_sent(pdu) {
        Sent::DownlinkNas { nas_pdu, .. } => nas_pdu,
        other => panic!("a Downlink NAS Transport: {other:?}"),
    }
}

/// **#2405, TS 24.501 §4.4.3.1.** "After each new or retransmitted outbound SECURITY
/// PROTECTED 5GS NAS MESSAGE message, the sender shall increase the NAS COUNT number by
/// one." A T3560 expiry re-sends the SECURITY MODE COMMAND at downlink COUNT 1, then 2,
/// each with the "new 5G NAS security context" header, a MAC that verifies at that
/// COUNT, and the same message. The counts are not reset again: the UE's SECURITY MODE
/// COMPLETE is accepted, and the next downlink message goes at COUNT 3.
///
/// Before #2405 the stored PDU went again byte for byte, at COUNT 0, which a UE enforcing
/// replay protection (§4.4.3.2) rejects.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retransmitted_security_mode_command_goes_at_the_next_downlink_count() {
    let _sweep = crate::context::REACHABILITY_SWEEP_TEST_LOCK.lock().await;
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_ausf, ausf_port) = authenticating_ausf().await;
    let _ausf_env = AusfEnvGuard::acquire(ausf_port).await;
    let mut server = capturing_ngap_server().await;

    for (idx, canary) in [false, true].into_iter().enumerate() {
        let (id, ran) = (24_050_001 + idx as u64, 2_405_001 + idx as u32);
        drive_to_smc(&mut server, (90 + idx) as u8, id, ran, canary, false).await;
        let state = server.ue_auth_state.get(id).expect("UE");
        let ue = state.amf_ue;
        let first = downlink_nas_pdu(&state.retx.as_ref().expect("T3560").ngap_pdu);
        assert_eq!(first[6], 0, "canary={canary}: the first copy at COUNT 0");

        for count in [1u32, 2] {
            let sent = expire_nas_timer(&mut server, id, NasProcTimer::T3560).await;
            let [pdu] = sent.as_slice() else {
                panic!("canary={canary}: one retransmission: {sent:02x?}");
            };
            let smc = downlink_nas_pdu(pdu);
            assert_eq!(
                smc[1],
                security_header::INTEGRITY_PROTECTED_WITH_NEW_5G_NAS_SECURITY_CONTEXT,
                "canary={canary}"
            );
            assert_eq!(
                smc[6], count as u8,
                "canary={canary}: SQN {count}: {smc:02x?}"
            );
            assert!(
                downlink_mac_verifies(&ue, &smc, count),
                "canary={canary}: the MAC of COUNT {count}"
            );
            assert_eq!(smc[7..], first[7..], "canary={canary}: the same message");
        }

        let complete = protect_uplink(
            &ue,
            &[
                0x7E,
                security_header::PLAIN_NAS_MESSAGE,
                message_type::SECURITY_MODE_COMPLETE,
            ],
            security_header::INTEGRITY_PROTECTED_AND_CIPHERED_WITH_NEW_5G_NAS_SECURITY_CONTEXT,
            0,
        );
        uplink(&mut server, id, ran, &complete).await;
        assert!(secure_exchange(&server, id), "canary={canary}");
        let id_req = downlink_nas(&mut server);
        let [id_req] = id_req.as_slice() else {
            panic!("canary={canary}: the IDENTITY REQUEST: {id_req:02x?}");
        };
        assert_eq!(id_req[6], 3, "canary={canary}: the next downlink COUNT");
        assert!(downlink_mac_verifies(&ue, id_req, 3), "canary={canary}");
        assert_eq!(ue_reads(&ue, id_req)[2], message_type::IDENTITY_REQUEST);
        forget_ue(&mut server, id);
        let _ = take_sent_ngap(&mut server);
    }
}

/// **#2405.** A T3550 expiry re-sends the Registration Accept that rode the Initial
/// Context Setup Request in a new Initial Context Setup Request: every other IE as it
/// was (the K_gNB, the Allowed NSSAI), the Accept protected and ciphered afresh at the
/// next downlink COUNT, and the same Accept once the UE deciphers it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retransmitted_registration_accept_goes_at_the_next_downlink_count() {
    let _sweep = crate::context::REACHABILITY_SWEEP_TEST_LOCK.lock().await;
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    // The documented order: SmfEnvGuard, then the AUSF lock, then the paging
    // strategy last.
    let (_nf, nf_port, _seen) = registering_udm_and_pcf().await;
    let _env = super::SmfEnvGuard::acquire(nf_port).await;
    let _pcf = PcfEnv::set(nf_port);
    let (_ausf, ausf_port) = authenticating_ausf().await;
    let _ausf_env = AusfEnvGuard::acquire(ausf_port).await;
    let _strategy = crate::test_support::PAGING_STRATEGY_LOCK.lock().await;
    crate::context::amf_context_init(64, 1024, 4096);
    let _guamis = super::serve_only_local_guami();
    let mut server = capturing_ngap_server().await;
    server.udm_override = Some(("127.0.0.1".to_string(), nf_port));

    for (idx, canary) in [false, true].into_iter().enumerate() {
        let (id, ran) = (24_050_101 + idx as u64, 2_405_101 + idx as u32);
        drive_to_smc(&mut server, (92 + idx) as u8, id, ran, canary, true).await;
        // NEA2: the Accept is ciphered, so a stale copy would also reuse a keystream.
        server.ue_auth_state.with_mut(id, |s| {
            s.amf_ue.selected_enc_algorithm = 2;
        });
        let ue = server.ue_auth_state.get(id).expect("UE").amf_ue;
        let response = protect_uplink(
            &ue,
            &super::no_security_context_tests::identity_response(
                &super::no_security_context_tests::IMEISV,
            ),
            security_header::INTEGRITY_PROTECTED_AND_CIPHERED,
            1,
        );
        uplink(&mut server, id, ran, &response).await;
        let sent = take_sent_ngap(&mut server);
        let first: Vec<_> = sent
            .iter()
            .filter_map(|(_, pdu)| super::handler_tests::decode_ics(pdu))
            .collect();
        let [first] = first.as_slice() else {
            panic!("canary={canary}: the Accept in an Initial Context Setup: {sent:02x?}");
        };
        let first_nas = first.nas_pdu.clone().expect("the Accept");
        let first_count = u32::from(first_nas[6]);
        let accept = ue_reads(&ue, &first_nas);
        assert_eq!(
            accept[2],
            message_type::REGISTRATION_ACCEPT,
            "canary={canary}"
        );

        for retry in 1..=2u32 {
            let sent = expire_nas_timer(&mut server, id, NasProcTimer::T3550).await;
            let again: Vec<_> = sent
                .iter()
                .filter_map(|pdu| super::handler_tests::decode_ics(pdu))
                .collect();
            let [again] = again.as_slice() else {
                panic!("canary={canary}: one Initial Context Setup: {sent:02x?}");
            };
            let nas = again.nas_pdu.clone().expect("the Accept");
            let count = first_count + retry;
            assert_eq!(nas[1], security_header::INTEGRITY_PROTECTED_AND_CIPHERED);
            assert_eq!(u32::from(nas[6]), count, "canary={canary}: {nas:02x?}");
            assert!(downlink_mac_verifies(&ue, &nas, count), "canary={canary}");
            assert_ne!(
                nas[7..],
                first_nas[7..],
                "canary={canary}: a fresh keystream"
            );
            assert_eq!(
                ue_reads(&ue, &nas),
                accept,
                "canary={canary}: the same Accept"
            );
            assert_eq!(
                (&again.security_key, &again.allowed_nssai),
                (&first.security_key, &first.allowed_nssai),
                "canary={canary}: the other IEs as they were"
            );
        }
        forget_ue(&mut server, id);
        let _ = take_sent_ngap(&mut server);
    }
}

/// **#2405.** The Downlink NAS Transport case, ciphered: a T3522 expiry re-sends the
/// network-initiated DEREGISTRATION REQUEST at the next downlink COUNT. A plain message
/// (the AUTHENTICATION REQUEST under T3560) carries no COUNT and goes again as it was.
/// And when the NAS security context is gone by the expiry, nothing is re-sent and no
/// COUNT is spent: the stale copy would be a replay.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retransmitted_downlink_nas_transport_goes_at_the_next_downlink_count() {
    let _sweep = crate::context::REACHABILITY_SWEEP_TEST_LOCK.lock().await;
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_ausf, ausf_port) = authenticating_ausf().await;
    let _ausf_env = AusfEnvGuard::acquire(ausf_port).await;
    let mut server = capturing_ngap_server().await;

    for (idx, canary) in [false, true].into_iter().enumerate() {
        let (id, ran) = (24_050_201 + idx as u64, 2_405_201 + idx as u32);
        super::handler_tests::secured_registered_ue(&mut server, id, ran);
        server.ue_auth_state.with_mut(id, |s| {
            s.amf_ue.use_nextgcore_nas_security = canary;
            s.amf_ue.selected_enc_algorithm = 2;
            s.amf_ue.knas_enc = [0x5A; 16];
            s.amf_ue.dl_count = 0x1FE;
        });
        let ue = server.ue_auth_state.get(id).expect("UE").amf_ue;
        server
            .send_network_initiated_deregistration(id, false, None)
            .await
            .expect("sent");
        let first = downlink_nas(&mut server);
        let [first] = first.as_slice() else {
            panic!("canary={canary}: the DEREGISTRATION REQUEST: {first:02x?}");
        };
        assert_eq!(first[6], 0xFE, "canary={canary}");
        assert!(downlink_mac_verifies(&ue, first, 0x1FE), "canary={canary}");
        let deciphered = |nas: &[u8], count: u32| {
            let mut body = nas[7..].to_vec();
            nas_security::nas_encrypt(
                2,
                &ue.knas_enc,
                count,
                ue.access_type,
                nas_security::direction::DOWNLINK,
                &mut body,
            );
            body
        };
        let request = deciphered(first, 0x1FE);
        assert_eq!(
            request[2],
            message_type::DEREGISTRATION_REQUEST_TO_UE,
            "canary={canary}"
        );

        // COUNT 0x1FF, then 0x200: across the overflow, the SQN wraps to 0.
        for count in [0x1FFu32, 0x200] {
            let sent = expire_nas_timer(&mut server, id, NasProcTimer::T3522).await;
            let [pdu] = sent.as_slice() else {
                panic!("canary={canary}: one retransmission: {sent:02x?}");
            };
            let nas = downlink_nas_pdu(pdu);
            assert_eq!(nas[6], (count & 0xFF) as u8, "canary={canary}: {nas:02x?}");
            assert!(downlink_mac_verifies(&ue, &nas, count), "canary={canary}");
            assert_eq!(
                deciphered(&nas, count),
                request,
                "canary={canary}: the same request"
            );
        }

        // The context goes (a local release, say) before the next expiry.
        server.ue_auth_state.with_mut(id, |s| {
            s.amf_ue.security_context_available = false;
        });
        let sent = expire_nas_timer(&mut server, id, NasProcTimer::T3522).await;
        assert!(
            sent.is_empty(),
            "canary={canary}: nothing re-sent: {sent:02x?}"
        );
        assert_eq!(
            server.ue_auth_state.get(id).map(|s| s.amf_ue.dl_count),
            Some(0x201),
            "canary={canary}: no COUNT spent"
        );
        forget_ue(&mut server, id);
    }

    // The plain AUTHENTICATION REQUEST: the same bytes again.
    let (id, ran) = (24_050_211u64, 2_405_211u32);
    crate::context::amf_context_init(64, 1024, 4096);
    server.forced_amf_ue_ngap_id = Some(id);
    server
        .handle_initial_ue_message(
            ASSOC,
            &initial_ue_message(ran, initial_registration_request(94)),
        )
        .await
        .expect("INITIAL UE MESSAGE handled");
    server.forced_amf_ue_ngap_id = None;
    let first = downlink_nas(&mut server);
    let [first] = first.as_slice() else {
        panic!("the AUTHENTICATION REQUEST: {first:02x?}");
    };
    assert_eq!(first[2], message_type::AUTHENTICATION_REQUEST);
    let sent = expire_nas_timer(&mut server, id, NasProcTimer::T3560).await;
    let [pdu] = sent.as_slice() else {
        panic!("one retransmission: {sent:02x?}");
    };
    assert_eq!(
        &downlink_nas_pdu(pdu),
        first,
        "a plain message goes again as it was"
    );
    forget_ue(&mut server, id);
}

/// A stand-in AUSF that gives every UE a vector and answers each confirmation with `status`
/// and `body`.
async fn ausf_confirming_with(status: u16, body: &str) -> (nextgcore_sbi::server::SbiServer, u16) {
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
    let body = body.to_string();
    let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let server = nextgcore_sbi::server::SbiServer::on_listener(
        nextgcore_sbi::server::SbiServerConfig::new(addr),
        listener,
    );
    server
        .start(move |req: SReq| {
            let (vector, body) = (vector.clone(), body.clone());
            async move {
                if req.header.uri.ends_with("/5g-aka-confirmation") {
                    SResp::with_status(status).with_body(body, "application/json")
                } else {
                    SResp::with_status(201)
                        .with_body(vector, "application/json")
                        .with_header(
                            "location",
                            "http://127.0.0.1/nausf-auth/v1/ue-authentications/ctx-2798",
                        )
                }
            }
        })
        .await
        .expect("stand-in AUSF starts");
    (server, addr.port())
}

/// #2798: the UE's RES* is right and the AUSF's confirmation fails. Only an
/// AUTHENTICATION_FAILURE gives an AUTHENTICATION REJECT. Anything else rejects the procedure
/// that runs, with #90, after which the UE may come back (TS 24.501 §5.4.1.3.5):
/// - an initial registration: REGISTRATION REJECT, and nothing is kept;
/// - a registered UE that is authenticated again: the same, and it stays registered under
///   the context it had, with its sessions;
/// - its SERVICE REQUEST: SERVICE REJECT, and the same is kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_an_authentication_failure_gives_an_authentication_reject() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let _env = AusfEnvGuard::acquire(1).await;
    let _strategy = crate::test_support::PAGING_STRATEGY_LOCK.lock().await;
    crate::context::amf_context_init(64, 1024, 4096);
    let _guamis = super::serve_only_local_guami();
    let mut server = capturing_ngap_server().await;

    let no_kseaf = r#"{"authResult":"AUTHENTICATION_SUCCESS"}"#;
    let short_kseaf = r#"{"authResult":"AUTHENTICATION_SUCCESS","kseaf":"77"}"#;
    let long_kseaf = serde_json::json!({
        "authResult": "AUTHENTICATION_SUCCESS", "kseaf": "77".repeat(33),
    })
    .to_string();
    let lost = r#"{"status":404,"cause":"CONTEXT_NOT_FOUND"}"#;
    let failure = r#"{"authResult":"AUTHENTICATION_FAILURE"}"#;
    for (n, (what, status, body, ue_failed)) in [
        ("503", 503, "{}", false),
        ("context lost", 404, lost, false),
        ("no JSON", 200, "{", false),
        ("no result", 200, "{}", false),
        ("no KSEAF", 200, no_kseaf, false),
        ("short KSEAF", 200, short_kseaf, false),
        ("long KSEAF", 200, &long_kseaf, false),
        ("no peer", 0, "", false),
        ("the UE failed", 200, failure, true),
    ]
    .into_iter()
    .enumerate()
    {
        let (ausf, port) = ausf_confirming_with(status.max(200), body).await;
        for (m, procedure) in ["initial", "update", "service request"].iter().enumerate() {
            let what = format!("{what}, {procedure}");
            let k = 10 * n + m;
            let (id, ran) = (27_980_001 + k as u64, 2_798_001 + k as u32);
            let tmsi = 0x2798_0001 + k as u32;
            std::env::set_var("AUSF_SBI_PORT", port.to_string());
            let held = if *procedure == "initial" {
                server.forced_amf_ue_ngap_id = Some(id);
                server
                    .handle_initial_ue_message(
                        ASSOC,
                        &initial_ue_message(ran, initial_registration_request(k as u8)),
                    )
                    .await
                    .expect("INITIAL UE MESSAGE handled");
                server.forced_amf_ue_ngap_id = None;
                None
            } else {
                seed_secured_ue(&mut server, id, ran, tmsi, k as u8, false, false);
                hold_emergency_and_ordinary_sessions(&mut server, id, &format!("cf{k}"));
                let ue = server.ue_auth_state.get(id).expect("UE").amf_ue;
                let request = if *procedure == "update" {
                    local_guti_registration_request(
                        crate::gmm_build::registration_type::PERIODIC_UPDATING,
                        tmsi,
                    )
                } else {
                    service_request_for(tmsi, &[])
                };
                let mut nas =
                    protect_uplink(&ue, &request, security_header::INTEGRITY_PROTECTED, 5);
                nas[2] ^= 0xFF;
                uplink(&mut server, id, ran, &nas).await;
                Some(ue)
            };
            assert_eq!(
                downlink_nas(&mut server)[0][2],
                message_type::AUTHENTICATION_REQUEST,
                "{what}"
            );
            if status == 0 {
                // A port nothing listens on.
                std::env::set_var("AUSF_SBI_PORT", "1");
            }
            uplink(&mut server, id, ran, &authentication_response()).await;

            let cause = GmmCause::PayloadWasNotForwarded;
            let reject = if ue_failed {
                gmm_build::build_authentication_reject()
            } else if *procedure == "service request" {
                gmm_build::build_service_reject(cause, None)
            } else {
                gmm_build::build_registration_reject(cause)
            };
            assert_eq!(
                sent(&mut server),
                vec![
                    Sent::DownlinkNas {
                        amf_ue_ngap_id: id,
                        nas_pdu: reject,
                    },
                    Sent::Other(Some(41)),
                ],
                "{what}: the reject and the UE CONTEXT RELEASE COMMAND"
            );
            let after = server.ue_auth_state.get(id);
            let Some(held) = held else {
                assert!(after.is_none(), "{what}: nothing is kept");
                continue;
            };
            let after = after.expect("the UE context is kept");
            assert!(
                after.registered && after.reauth_rollback.is_none(),
                "{what}"
            );
            assert_eq!(after.amf_ue.kamf, held.kamf, "{what}");
            assert_eq!(after.amf_ue.knas_int, held.knas_int, "{what}");
            assert_eq!(after.emergency_service_request, None, "{what}");
            assert_eq!(held_psis(&server, id), vec![5, 6], "{what}");
            forget_ue(&mut server, id);
        }
        ausf.stop().await.ok();
    }
}

/// #2798: the confirmation of an emergency registration fails. Where the policy permits it,
/// the registration goes on unauthenticated, with 5G-IA0 and 5G-EA0 (TS 33.501 §10.2.2.2),
/// as after a failed first call. Where it does not, REGISTRATION REJECT.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_emergency_registration_outlasts_a_failed_confirmation() {
    let _policy = crate::emergency::emergency_policy_test_guard().await;
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_ausf, port) = ausf_confirming_with(503, "{}").await;
    let _env = AusfEnvGuard::acquire(port).await;
    crate::context::amf_context_init(64, 1024, 4096);
    for (n, allow_unauthenticated) in [true, false].into_iter().enumerate() {
        let mut server = capturing_ngap_server().await;
        server
            .emergency
            .set_policy(crate::emergency::EmergencyPolicy {
                allow_unauthenticated,
            });
        let (id, ran) = (27_981_001 + n as u64, 2_798_101 + n as u32);
        let mut request = initial_registration_request(98 + n as u8);
        request[3] = 0x70 | crate::gmm_build::registration_type::EMERGENCY;
        server.forced_amf_ue_ngap_id = Some(id);
        server
            .handle_initial_ue_message(ASSOC, &initial_ue_message(ran, request))
            .await
            .expect("INITIAL UE MESSAGE handled");
        assert_eq!(
            downlink_nas(&mut server)[0][2],
            message_type::AUTHENTICATION_REQUEST
        );
        uplink(&mut server, id, ran, &authentication_response()).await;
        let answer = downlink_nas(&mut server);
        if allow_unauthenticated {
            assert_eq!(answer[0][9], message_type::SECURITY_MODE_COMMAND);
            assert_eq!(answer[0][10], 0, "5G-EA0 and 5G-IA0");
            assert!(server.emergency.is_unauthenticated_emergency(id));
        } else {
            let cause = GmmCause::PayloadWasNotForwarded;
            assert_eq!(answer, vec![gmm_build::build_registration_reject(cause)]);
            assert!(!server.ue_auth_state.contains(id));
        }
    }
}
