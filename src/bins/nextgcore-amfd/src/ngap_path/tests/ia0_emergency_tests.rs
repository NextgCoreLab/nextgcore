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
pub(super) fn under_ia0(sht: u8, sqn: u8, plain: &[u8]) -> Vec<u8> {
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
    // #3985: the null algorithms, also when none of them is configured.
    let _orders = AlgorithmOrders::set(&[2, 1], &[2, 1]);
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
        server.settle_steps().await;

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

/// The configured NAS integrity and ciphering algorithm orders of the AMF, replaced for a test
/// and put back on drop. They are process-wide: hold `CONTEXT_GUARD`.
struct AlgorithmOrders(Vec<u8>, Vec<u8>);

impl AlgorithmOrders {
    #[track_caller]
    fn set(integrity: &[u8], ciphering: &[u8]) -> Self {
        crate::test_support::assert_context_guard_held("AlgorithmOrders::set");
        let mut orders = Self(integrity.to_vec(), ciphering.to_vec());
        orders.swap();
        orders
    }

    fn swap(&mut self) {
        let ctx = crate::context::amf_self();
        let mut c = ctx.write().unwrap_or_else(|e| e.into_inner());
        std::mem::swap(&mut c.integrity_order, &mut self.0);
        std::mem::swap(&mut c.ciphering_order, &mut self.1);
        c.num_of_integrity_order = c.integrity_order.len();
        c.num_of_ciphering_order = c.ciphering_order.len();
    }
}

impl Drop for AlgorithmOrders {
    fn drop(&mut self) {
        self.swap();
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
///
/// #2410: the REGISTRATION REJECT #24 is also what a UE with no integrity algorithm in
/// common with the AMF gets, so the test first pins that NIA0 IS the common algorithm
/// here: without the order above the first UE would be rejected for an empty
/// intersection, and the authenticated-session guard would go untested.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_authenticated_emergency_registration_is_not_given_ia0() {
    let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
    let _order = AlgorithmOrders::set(&[2, 1, 3, 0], &[]);
    // The order of the AMF, read as the SECURITY MODE COMMAND path reads it.
    let integrity_order = {
        let ctx = crate::context::amf_self();
        let c = ctx.read().unwrap_or_else(|e| e.into_inner());
        super::super::allowed_nas_algorithms(&c).0
    };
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
        assert_eq!(
            nas_security::select_integrity_algorithm(
                super::super::wire_caps_to_mask(ue_ia),
                &integrity_order
            ),
            Some(smc_algorithms.map_or(0, |a| a & 0x0F)),
            "{what}: precondition, the integrity algorithm the AMF's selector picks"
        );
        // As `handle_registration_request_nas` records an emergency registration: not
        // authenticated until the AUSF confirms.
        server.emergency.handle_emergency_registration(id, false);

        server
            .handle_authentication_response_nas(ASSOC, id, ran, &authentication_response())
            .await
            .expect("authentication response handled");
        server.settle_steps().await;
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

/// #3985, TS 33.501 §6.7.1.1: the SECURITY MODE COMMAND names the algorithms that come first in
/// the order of the AMF, of those that the UE has. The same UE gets others with another order.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_configured_order_decides_the_nas_algorithms_3985() {
    let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
    let supi = "imsi-999700000003985";
    let (_ausf, ausf_port) = confirming_ausf("AUTHENTICATION_SUCCESS", supi).await;
    let _env = AusfEnvGuard::acquire(ausf_port).await;
    let mut server = capturing_ngap_server().await;
    // 5G-EA0 to EA2, and 5G-EA0 alone.
    let (all, null) = (0xE0, 0x80);
    let orders: [(u8, &[u8], &[u8], u8); 6] = [
        (all, &[2, 1, 0], &[2, 1, 0], 0x22),
        (all, &[1, 2], &[1, 2, 0], 0x11),
        // The null algorithms come last at every place.
        (all, &[0, 3, 1, 2], &[0, 1, 2], 0x11),
        (null, &[2, 1, 0], &[0, 1, 2], 0x02),
        // No ciphering.
        (all, &[2, 1, 0], &[0], 0x02),
        // None configured.
        (all, &[], &[], 0x22),
    ];
    for (id, (ea, integrity, ciphering, wanted)) in (39_850u64..).zip(orders) {
        let _order = AlgorithmOrders::set(integrity, ciphering);
        let initial = crate::gmm_build::registration_type::INITIAL;
        authenticating_ue(&mut server, id, 85, initial);
        server.ue_auth_state.with_mut(id, |s| {
            s.amf_ue.ue_security_capability.ea = ea;
            s.amf_ue.ue_security_capability.ia = 0xE0;
        });
        server
            .handle_authentication_response_nas(ASSOC, id, 85, &authentication_response())
            .await
            .expect("authentication response handled");
        server.settle_steps().await;
        let sent = downlink_nas(&mut server);
        assert_eq!(
            sent[0].get(7..11),
            Some(&[0x7E, 0x00, message_type::SECURITY_MODE_COMMAND, wanted][..]),
            "{ea:#04x} {integrity:?} {ciphering:?}"
        );
        take_sent_ngap(&mut server);
        server.forget_ue(id);
    }
}

/// The 5GMM message type of the downlink NAS message `nas`, plain or under 5G-EA0.
fn downlink_type(nas: &[u8]) -> u8 {
    if nas[1] == security_header::PLAIN_NAS_MESSAGE {
        nas[2]
    } else {
        nas[9]
    }
}

/// **#2391.** A UE whose emergency registration went on unauthenticated (TS 33.501
/// §10.2.2.2) later authenticates on the same NAS context: it registers for normal
/// services on its connection, with its SUCI, and the AMF runs 5G-AKA, which succeeds now
/// that the AUSF answers. That context is no longer an
/// unauthenticated emergency one, so nothing keyed on `AmfUe::unauthenticated_emergency`
/// applies to it: the SECURITY MODE COMMAND selects a non-null integrity algorithm, the
/// registration goes to the UDM and the PCF, and the Registration Accept's Initial Context
/// Setup carries an Allowed NSSAI.
///
/// Before #2391 the flag was set by the unauthenticated registration and never cleared,
/// so this registration skipped the UDM, the PCF and the NSACF and got no Allowed NSSAI.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_emergency_context_that_authenticates_is_no_longer_unauthenticated() {
    let _policy = crate::emergency::emergency_policy_test_guard().await;
    let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
    crate::context::amf_context_init(64, 1024, 4096);
    let _guami = ServeOneGuami::install();
    // SmfEnvGuard before the AUSF lock, the documented order.
    let (_nf, nf_port, seen) = super::integrity_failure_tests::registering_udm_and_pcf().await;
    let _env = super::SmfEnvGuard::acquire(nf_port).await;
    let _pcf = super::integrity_failure_tests::PcfEnv::set(nf_port);
    // Held with no AUSF set first: "cannot obtain authentication vector".
    let _ausf_lock = crate::test_support::AUSF_ENV_LOCK.lock().await;
    let (_ausf, ausf_port) = super::plain_5gmm_gate_tests::authenticating_ausf().await;
    let mut server = capturing_ngap_server().await;
    server
        .emergency
        .set_policy(crate::emergency::allow_unauthenticated_emergency());
    server.udm_override = Some(("127.0.0.1".to_string(), nf_port));

    let (id, ran) = (23_910_001u64, 2_391_001u32);
    // Phase 1: the unauthenticated emergency registration, as in the test above.
    let mut request = vec![
        0x7E,
        0x00,
        message_type::REGISTRATION_REQUEST,
        crate::gmm_build::registration_type::EMERGENCY,
    ];
    let suci = [
        0x01, 0x99, 0xF9, 0x07, 0xF0, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x23, 0x91,
    ];
    request.extend_from_slice(&(suci.len() as u16).to_be_bytes());
    request.extend_from_slice(&suci);
    let mut ue = UeNasContext::new(id, ran, ASSOC, false);
    ue.amf_ue.access_type = ACCESS_TYPE_3GPP;
    server.ue_auth_state.insert(id, ue);
    server
        .handle_registration_request_nas(ASSOC, id, ran, &request, false)
        .await
        .expect("Registration Request handled");
    server.settle_steps().await;
    let mut complete = vec![0x7E, 0x00, message_type::SECURITY_MODE_COMPLETE, 0x77];
    complete.extend_from_slice(&(IMEISV.len() as u16).to_be_bytes());
    complete.extend_from_slice(&IMEISV);
    for nas in [
        under_ia0(
            security_header::INTEGRITY_PROTECTED_AND_CIPHERED_WITH_NEW_5G_NAS_SECURITY_CONTEXT,
            0,
            &complete,
        ),
        under_ia0(
            security_header::INTEGRITY_PROTECTED_AND_CIPHERED,
            1,
            &[0x7E, 0x00, message_type::REGISTRATION_COMPLETE],
        ),
    ] {
        server
            .handle_uplink_nas_transport(ASSOC, &uplink_nas_transport(id, ran, &nas))
            .await
            .expect("handled");
    }
    let state = server.ue_auth_state.get(id).expect("the UE");
    assert!(
        state.registered && state.amf_ue.unauthenticated_emergency,
        "precondition: registered for emergency services, unauthenticated"
    );
    assert!(server.emergency.is_unauthenticated_emergency(id));
    let set_up = crate::ngap_asn1::tests::ics_response_pdu(id, ran);
    server
        .handle_initial_context_setup_response(ASSOC, &set_up)
        .await
        .expect("handled");
    take_sent_ngap(&mut server);
    seen.lock().expect("seen").clear();

    // Phase 2: the AUSF answers now. The UE registers for normal services on its
    // connection, under its current (5G-IA0) context.
    std::env::set_var("AUSF_SBI_ADDR", "127.0.0.1");
    std::env::set_var("AUSF_SBI_PORT", ausf_port.to_string());
    let initial = super::plain_5gmm_gate_tests::registration_request(91);
    server
        .handle_uplink_nas_transport(
            ASSOC,
            &uplink_nas_transport(
                id,
                ran,
                &under_ia0(
                    security_header::INTEGRITY_PROTECTED_AND_CIPHERED,
                    2,
                    &initial,
                ),
            ),
        )
        .await
        .expect("handled");
    let sent = downlink_nas(&mut server);
    assert_eq!(
        sent.iter().map(|n| downlink_type(n)).collect::<Vec<_>>(),
        vec![message_type::AUTHENTICATION_REQUEST],
        "the AMF authenticates the UE: {sent:02x?}"
    );
    server
        .handle_uplink_nas_transport(
            ASSOC,
            &uplink_nas_transport(
                id,
                ran,
                &under_ia0(
                    security_header::INTEGRITY_PROTECTED_AND_CIPHERED,
                    3,
                    &super::plain_5gmm_gate_tests::authentication_response(),
                ),
            ),
        )
        .await
        .expect("handled");
    let sent = downlink_nas(&mut server);
    let [smc] = sent.as_slice() else {
        panic!("one SECURITY MODE COMMAND: {sent:02x?}");
    };
    assert_eq!(downlink_type(smc), message_type::SECURITY_MODE_COMMAND);
    assert_ne!(
        smc[10] & 0x0F,
        0,
        "a non-null integrity algorithm: {smc:02x?}"
    );
    let state = server.ue_auth_state.get(id).expect("the UE");
    assert!(
        !state.amf_ue.unauthenticated_emergency,
        "5G-AKA succeeded: the context is authenticated"
    );
    assert!(!server.emergency.is_unauthenticated_emergency(id));

    let secured = state.amf_ue;
    server
        .handle_uplink_nas_transport(
            ASSOC,
            &uplink_nas_transport(
                id,
                ran,
                &super::integrity_failure_tests::protect_uplink(
                    &secured,
                    &complete,
                    security_header::INTEGRITY_PROTECTED_AND_CIPHERED_WITH_NEW_5G_NAS_SECURITY_CONTEXT,
                    0,
                ),
            ),
        )
        .await
        .expect("handled");
    let calls = seen.lock().expect("seen").clone();
    for step in [
        "/nudm-uecm/",
        "/nudm-sdm/",
        "POST /npcf-am-policy-control/v1/policies",
    ] {
        assert!(
            calls.iter().any(|c| c.contains(step)),
            "the registration reaches {step}: {calls:?}"
        );
    }
    // The gNB holds the UE's context from the emergency registration, so the Accept
    // goes in a Downlink NAS Transport; in an Initial Context Setup otherwise.
    let accepts: Vec<Vec<u8>> = take_sent_ngap(&mut server)
        .iter()
        .filter_map(|(_, pdu)| match decode_sent(pdu) {
            Sent::DownlinkNas { nas_pdu, .. } => Some(nas_pdu),
            _ => super::handler_tests::decode_ics(pdu).and_then(|ics| ics.nas_pdu),
        })
        .collect();
    let [accept] = accepts.as_slice() else {
        panic!("one Registration Accept: {accepts:02x?}");
    };
    let plain = super::integrity_failure_tests::ue_reads(&secured, accept);
    assert_eq!(plain[2], message_type::REGISTRATION_ACCEPT, "{plain:02x?}");
    assert!(
        super::handler_tests::registration_accept_of_plain(&plain)
            .allowed_nssai
            .is_some(),
        "the Registration Accept carries the Allowed NSSAI: {plain:02x?}"
    );
    std::env::remove_var("AUSF_SBI_ADDR");
    std::env::remove_var("AUSF_SBI_PORT");
    server.forget_ue(id);
}

/// **#2406.** The SECURITY MODE COMMAND of an unauthenticated emergency registration
/// names its locally generated context with ngKSI "000" (TS 24.501 §5.4.2.2: "The AMF
/// shall create a locally generated K_AMF and send the SECURITY MODE COMMAND message
/// including an ngKSI value in the ngKSI IE set to "000" and 5G-IA0 and 5G-EA0 as the
/// selected NAS security algorithms"), whatever ngKSI the UE's REGISTRATION REQUEST
/// carried, and the AMF names the context the same way afterwards.
///
/// Before #2406 it took the ngKSI the authenticated path takes, one past the UE's
/// (`select_ngksi`): "001" for a UE that sent "000", "100" for one that sent "011". Only
/// "no key is available" ("111") happened to give "000".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_unauthenticated_emergency_context_is_named_by_ngksi_000() {
    let _policy = crate::emergency::emergency_policy_test_guard().await;
    let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
    crate::context::amf_context_init(64, 1024, 4096);
    let _guami = ServeOneGuami::install();
    let _ausf = crate::test_support::AUSF_ENV_LOCK.lock().await;
    let mut server = capturing_ngap_server().await;
    server
        .emergency
        .set_policy(crate::emergency::allow_unauthenticated_emergency());
    let suci = [
        0x01, 0x99, 0xF9, 0x07, 0xF0, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x24, 0x06,
    ];

    // The ngKSI half-octet of the request (TS 24.501 §9.11.3.32): TSC 0 with KSI 0, 3
    // and 6, a mapped context's KSI 2, and "no key is available".
    for (n, ue_ngksi) in [0x0u8, 0x3, 0x6, 0xA, 0x7].into_iter().enumerate() {
        let (id, ran) = (24_060_001 + n as u64, 2_406_001 + n as u32);
        let mut request = vec![
            0x7E,
            0x00,
            message_type::REGISTRATION_REQUEST,
            (ue_ngksi << 4) | crate::gmm_build::registration_type::EMERGENCY,
        ];
        request.extend_from_slice(&(suci.len() as u16).to_be_bytes());
        request.extend_from_slice(&suci);
        let mut ue = UeNasContext::new(id, ran, ASSOC, false);
        ue.amf_ue.access_type = ACCESS_TYPE_3GPP;
        server.ue_auth_state.insert(id, ue);
        server
            .handle_registration_request_nas(ASSOC, id, ran, &request, false)
            .await
            .expect("Registration Request handled");
        server.settle_steps().await;

        let sent = downlink_nas(&mut server);
        let [smc] = sent.as_slice() else {
            panic!("ngKSI {ue_ngksi:#x}: one SECURITY MODE COMMAND: {sent:02x?}");
        };
        assert_eq!(
            smc.get(7..11),
            Some(&[0x7E, 0x00, message_type::SECURITY_MODE_COMMAND, 0x00][..]),
            "ngKSI {ue_ngksi:#x}: the SMC with the null algorithms"
        );
        assert_eq!(
            smc[11] & 0x0F,
            0,
            "ngKSI {ue_ngksi:#x}: the SMC's ngKSI is \"000\", native: {smc:02x?}"
        );
        let state = server.ue_auth_state.get(id).expect("the UE");
        assert!(state.amf_ue.unauthenticated_emergency, "precondition");
        assert_eq!(
            (state.amf_ue.nas_tsc, state.amf_ue.nas_ksi),
            (0, 0),
            "ngKSI {ue_ngksi:#x}: the AMF names the context as the SMC did"
        );

        // The UE takes the context into use: its SECURITY MODE COMPLETE is accepted.
        let mut complete = vec![0x7E, 0x00, message_type::SECURITY_MODE_COMPLETE, 0x77];
        complete.extend_from_slice(&(IMEISV.len() as u16).to_be_bytes());
        complete.extend_from_slice(&IMEISV);
        server
            .handle_uplink_nas_transport(
                ASSOC,
                &uplink_nas_transport(
                    id,
                    ran,
                    &under_ia0(
                        security_header::INTEGRITY_PROTECTED_AND_CIPHERED_WITH_NEW_5G_NAS_SECURITY_CONTEXT,
                        0,
                        &complete,
                    ),
                ),
            )
            .await
            .expect("handled");
        let state = server.ue_auth_state.get(id).expect("the UE");
        assert!(
            state.amf_ue.security_context_available && state.amf_ue.nas_ksi == 0,
            "ngKSI {ue_ngksi:#x}: the context named \"000\" is in use"
        );
        take_sent_ngap(&mut server);
        server.forget_ue(id);
    }
}
