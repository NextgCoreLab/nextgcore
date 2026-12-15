//! #2380: the 5G-IA0 emergency registration, end to end through the real handlers.
//!
//! - The unauthenticated emergency registration (TS 33.501 §10.2.2.2) runs under 5G-IA0
//!   and 5G-EA0, and its uplink NAS COUNT still follows the UE's (TS 33.501 §10.2.2.1:
//!   "Uplink and downlink NAS COUNT are incremented for NAS message that use NIA0, as for
//!   any other NAS messages").
//! - An AUTHENTICATED emergency registration is not given 5G-IA0 (TS 33.501 §5.2.3,
//!   §10.2.2.2 NOTE; TS 24.501 §4.4.4.1 a)).

use super::handler_tests::{decode_sent, uplink_nas_transport, Sent, ServeOneGuami, ASSOC};
use super::initial_registration_tests::{
    authenticating_ue, authentication_response, confirming_ausf, AusfEnvGuard,
};
use super::*;

/// An IMEISV (TS 24.501 §9.11.3.4, type 5), as a UE answers the SECURITY MODE COMMAND's
/// IMEISV request with.
const IMEISV: [u8; 9] = [0x35, 0x21, 0x43, 0x65, 0x87, 0x09, 0x21, 0x43, 0xF5];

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

/// `plain` as a UE under 5G-IA0 and 5G-EA0 sends it: security header type `sht`, the
/// all-zero MAC of 5G-IA0, sequence number `sqn`, and the message unciphered.
fn under_ia0(sht: u8, sqn: u8, plain: &[u8]) -> Vec<u8> {
    let mut nas = vec![0x7E, sht, 0, 0, 0, 0, sqn];
    nas.extend_from_slice(plain);
    nas
}

/// The issue's test: an unauthenticated emergency registration through the SECURITY MODE
/// COMMAND and two later uplink messages, with the uplink NAS COUNT asserted after each.
///
/// No AUSF answers, so the registration continues unauthenticated under 5G-IA0 and
/// 5G-EA0 (`continue_unauthenticated_emergency_registration`). The UE then sends, as
/// nextgsim's does (`protect_uplink`: the SQN is its uplink COUNT, which it increments
/// for every message):
/// - the SECURITY MODE COMPLETE with the IMEISV, SQN 0, under the new security context;
/// - the REGISTRATION COMPLETE, SQN 1;
/// - a 5GMM STATUS, SQN 2.
///
/// On both decode paths. Before #2380 the COUNT stayed 0 after every message, as the
/// 5G-IA0 decode returned before the COUNT was estimated.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unauthenticated_emergency_registration_advances_the_uplink_count() {
    let _policy = crate::emergency::emergency_policy_test_guard().await;
    // The Accept assigns a 5G-GUTI from the served GUAMI, which is process-wide.
    let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
    crate::context::amf_context_init(64, 1024, 4096);
    let _guami = ServeOneGuami::install();
    // The AUSF endpoint is process-global (#1974). Held with none set, it resolves to
    // nothing: "cannot obtain authentication vector" (TS 33.501 §10.2.2.2), as for
    // `an_emergency_registration_reaches_the_emergency_handler`. (A down port does too,
    // but the AUSF call to it took 5 s per registration.)
    let _ausf = crate::test_support::AUSF_ENV_LOCK.lock().await;
    let mut server = capturing_ngap_server().await;
    server
        .emergency
        .set_policy(crate::emergency::allow_unauthenticated_emergency());

    // A REGISTRATION REQUEST of type EMERGENCY (4) with a null-scheme SUCI.
    let mut request = vec![
        0x7E,
        0x00,
        message_type::REGISTRATION_REQUEST,
        crate::gmm_build::registration_type::EMERGENCY,
    ];
    let suci = [
        0x01, 0x99, 0xF9, 0x07, 0xF0, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x23,
    ];
    request.extend_from_slice(&(suci.len() as u16).to_be_bytes());
    request.extend_from_slice(&suci);

    let mut complete = vec![0x7E, 0x00, message_type::SECURITY_MODE_COMPLETE, 0x77];
    complete.extend_from_slice(&(IMEISV.len() as u16).to_be_bytes());
    complete.extend_from_slice(&IMEISV);

    for (canary, id, ran) in [(false, 23_800_001u64, 81u32), (true, 23_800_002, 82)] {
        let mut ue = UeNasContext::new(id, ran, ASSOC, canary);
        ue.amf_ue.access_type = ACCESS_TYPE_3GPP;
        server.ue_auth_state.insert(id, ue);
        server
            .handle_registration_request_nas(ASSOC, id, ran, &request, false)
            .await
            .expect("Registration Request handled");

        let sent = downlink_nas(&mut server);
        assert_eq!(sent.len(), 1, "canary={canary}: the SMC: {sent:02x?}");
        assert_eq!(
            sent[0].get(7..11),
            Some(
                &[
                    0x7E,
                    0x00,
                    message_type::SECURITY_MODE_COMMAND,
                    0x00 // 5G-EA0 and 5G-IA0
                ][..]
            ),
            "canary={canary}: the SECURITY MODE COMMAND with the null algorithms"
        );
        assert!(
            server
                .ue_auth_state
                .get(id)
                .is_some_and(|s| s.amf_ue.unauthenticated_emergency),
            "canary={canary}: precondition, the unauthenticated emergency path"
        );

        let count_after = |server: &NgapServer| {
            server
                .ue_auth_state
                .get(id)
                .map(|s| (s.amf_ue.ul_count, s.amf_ue.ul_count_established))
        };
        for (step, nas, expected) in [
            (
                "SECURITY MODE COMPLETE",
                under_ia0(
                    security_header::INTEGRITY_PROTECTED_AND_CIPHERED_WITH_NEW_5G_NAS_SECURITY_CONTEXT,
                    0,
                    &complete,
                ),
                0u32,
            ),
            (
                "REGISTRATION COMPLETE",
                under_ia0(
                    security_header::INTEGRITY_PROTECTED_AND_CIPHERED,
                    1,
                    &[0x7E, 0x00, message_type::REGISTRATION_COMPLETE],
                ),
                1,
            ),
            (
                "5GMM STATUS",
                under_ia0(
                    security_header::INTEGRITY_PROTECTED_AND_CIPHERED,
                    2,
                    // Cause #111, protocol error, unspecified.
                    &[0x7E, 0x00, message_type::GMM_STATUS, 0x6F],
                ),
                2,
            ),
        ] {
            server
                .handle_uplink_nas_transport(ASSOC, &uplink_nas_transport(id, ran, &nas))
                .await
                .unwrap_or_else(|e| panic!("canary={canary} {step}: {e:?}"));
            assert_eq!(
                count_after(&server),
                Some((expected, false)),
                "canary={canary}: the uplink NAS COUNT after the {step}, with no replay \
                 baseline under 5G-IA0 (TS 24.501 §4.4.3.2)"
            );
            if step == "SECURITY MODE COMPLETE" {
                let ue = server.ue_auth_state.get(id).expect("the UE");
                assert!(
                    ue.amf_ue.pei.is_some(),
                    "canary={canary}: the IMEISV was read from the SECURITY MODE COMPLETE"
                );
                assert!(
                    matches!(
                        ue.retx,
                        Some(NasRetx {
                            timer: NasProcTimer::T3550,
                            ..
                        })
                    ),
                    "canary={canary}: the REGISTRATION ACCEPT is out under T3550"
                );
            }
            if step == "REGISTRATION COMPLETE" {
                assert!(
                    server.ue_auth_state.get(id).is_some_and(|s| s.registered),
                    "canary={canary}: the UE is registered"
                );
            }
        }
        take_sent_ngap(&mut server);
        server.forget_ue(id);
    }
}

/// The AMF's configured NAS integrity algorithm order, replaced for a test and put back
/// on drop. It is process-wide: hold `CONTEXT_GUARD`.
struct IntegrityOrder(Vec<u8>);

impl IntegrityOrder {
    #[track_caller]
    fn set(order: &[u8]) -> Self {
        crate::test_support::assert_context_guard_held("IntegrityOrder::set");
        let ctx = crate::context::amf_self();
        let mut c = ctx.write().unwrap_or_else(|e| e.into_inner());
        let saved = std::mem::replace(&mut c.integrity_order, order.to_vec());
        c.num_of_integrity_order = order.len();
        Self(saved)
    }
}

impl Drop for IntegrityOrder {
    fn drop(&mut self) {
        let ctx = crate::context::amf_self();
        let mut c = ctx.write().unwrap_or_else(|e| e.into_inner());
        c.num_of_integrity_order = self.0.len();
        c.integrity_order = std::mem::take(&mut self.0);
    }
}

/// An AUTHENTICATED emergency registration is not run under 5G-IA0, even when NIA0 is the
/// only integrity algorithm the UE and the AMF have in common: TS 33.501 §5.2.3 allows
/// NIA0 "only for unauthenticated emergency session", and §10.2.2.2 NOTE: "In case of
/// authentication success the AMF will send a NAS SMC selecting algorithms with a non-NULL
/// integrity algorithm". The registration is rejected (#24) instead, as any other
/// registration that would get NIA0.
///
/// The operator lists NIA0 last in `integrity_order` (NIA1-3 as by default, plus NIA0), so
/// the selector returns NIA0 for a UE that advertises only 5G-IA0. The control, a UE that
/// also advertises 128-5G-IA2, gets NIA2 as before.
///
/// Before #2380 `nia0_permitted` read the registration type alone, and the first UE was
/// sent a SECURITY MODE COMMAND selecting 5G-IA0.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_authenticated_emergency_registration_is_not_given_ia0() {
    let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
    let _order = IntegrityOrder::set(&[2, 1, 3, 0]);
    let supi = "imsi-999700000002380";
    let (_ausf, ausf_port) = confirming_ausf("AUTHENTICATION_SUCCESS", supi).await;
    let _env = AusfEnvGuard::acquire(ausf_port).await;
    let mut server = capturing_ngap_server().await;

    for (what, id, ran, ue_ia, smc_algorithms) in [
        ("a UE with 5G-IA0 only", 23_800_101u64, 83u32, 0x80u8, None),
        (
            "control, a UE with 5G-IA0 and 128-5G-IA2",
            23_800_102,
            84,
            0xA0,
            Some(0x02u8), // 5G-EA0 / 128-5G-IA2
        ),
    ] {
        authenticating_ue(
            &mut server,
            id,
            ran,
            crate::gmm_build::registration_type::EMERGENCY,
        );
        server.ue_auth_state.with_mut(id, |s| {
            s.amf_ue.ue_security_capability.ea = 0x80; // 5G-EA0
            s.amf_ue.ue_security_capability.ia = ue_ia;
        });
        // As `handle_registration_request_nas` records an emergency registration: not
        // authenticated until the AUSF confirms.
        server.emergency.handle_emergency_registration(id, false);

        server
            .handle_authentication_response_nas(ASSOC, id, ran, &authentication_response())
            .await
            .expect("authentication response handled");
        assert!(
            !server.emergency.is_unauthenticated_emergency(id),
            "{what}: precondition, the AUSF confirmed: an AUTHENTICATED emergency registration"
        );

        let sent = downlink_nas(&mut server);
        assert_eq!(sent.len(), 1, "{what}: one answer: {sent:02x?}");
        match smc_algorithms {
            None => assert_eq!(
                sent[0],
                vec![
                    0x7E,
                    security_header::PLAIN_NAS_MESSAGE,
                    message_type::REGISTRATION_REJECT,
                    GmmCause::SecurityModeRejectedUnspecified as u8,
                ],
                "{what}: REGISTRATION REJECT #24, not a SECURITY MODE COMMAND selecting \
                 5G-IA0"
            ),
            Some(algorithms) => assert_eq!(
                sent[0].get(7..11),
                Some(&[0x7E, 0x00, message_type::SECURITY_MODE_COMMAND, algorithms][..]),
                "{what}: the SECURITY MODE COMMAND selects 128-5G-IA2"
            ),
        }
        take_sent_ngap(&mut server);
        server.forget_ue(id);
    }
}
