//! A reject, and a request of the authentication or the identification, on a connection with
//! the secure exchange of NAS messages established, as the UE reads it: "no NAS signalling messages shall be processed" there that are not protected
//! (#3473, #3486, TS 24.501 §4.4.4.2). The NAS messages are ciphered, with 5G-EA2.

use super::authenticated_supi_tests::{
    answers, as_suci, as_x, registered, At, Method, Subscriber, X, Y,
};
use super::connection_end_tests::{refused, rig, uplink};
use super::eap_authentication_tests::{eap, eap_answer, fails, goes_on, Ausf, DATA};
use super::integrity_failure_tests::{
    authentication_response, downlink_mac_verifies, protect_uplink, security_mode_complete_with,
    ue_reads,
};
use super::unconfirmed_identity_tests::{as_itself, naming, Rig};
use super::*;
use crate::gmm_build::registration_type::{EMERGENCY, INITIAL, MOBILITY_UPDATING};

const ASSOC: u64 = super::connection_end_tests::ASSOC;

/// What the UE with the 5G NAS security context of `ue` reads in `nas`, sent with downlink NAS
/// COUNT `count`.
fn ue_opens(ue: &AmfUe, nas: &[u8], count: u8, what: &str) -> Vec<u8> {
    let secured = security_header::INTEGRITY_PROTECTED_AND_CIPHERED;
    assert_eq!((nas[1], nas[6]), (secured, count), "{what}: {nas:02x?}");
    let is_genuine = downlink_mac_verifies(ue, nas, u32::from(count));
    assert!(is_genuine, "{what}: the MAC");
    ue_reads(ue, nas)
}

/// `request` offers 5G-IA0 alone.
fn only_ia0(request: &mut [u8]) {
    let capabilities = request.windows(2).position(|w| w == [0x2E, 0x02]);
    request[capabilities.expect("capabilities") + 3] = 0x80;
}

/// The one NAS message sent since the last call, and whether the connection is released.
fn answer(rig: &mut Rig, what: &str) -> (Vec<u8>, bool) {
    let (mut nas, released) = answers(rig);
    assert_eq!(nas.len(), 1, "{what}: {nas:02x?}");
    (nas.remove(0), released)
}

/// A registered UE with 5G-EA2, whose next downlink NAS COUNT is 7.
fn ciphering(rig: &mut Rig, n: u32, at: At) -> Subscriber {
    let mut x = registered(rig, n, at, &[], 1);
    x.keys.selected_enc_algorithm = 2;
    x.keys.knas_enc = [0x22; 16];
    rig.server.ue_auth_state.with_mut(x.id, |s| {
        s.amf_ue.selected_enc_algorithm = 2;
        s.amf_ue.knas_enc = [0x22; 16];
    });
    x
}

/// `nas` from X with uplink NAS COUNT `count`.
async fn from_x(rig: &mut Rig, x: &Subscriber, nas: &[u8], count: u32) {
    let secured = security_header::INTEGRITY_PROTECTED_AND_CIPHERED;
    let nas = protect_uplink(&x.keys, nas, secured, count);
    uplink(&mut rig.server, x.id, x.ran, &nas).await;
    rig.server.settle_steps().await;
}

/// The first registration of a UE, refused after its SECURITY MODE COMPLETE: that one names
/// other security capabilities than the request did, or the UDM cannot be reached.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_first_registration_is_rejected_under_the_new_context_3473() {
    let mut rig = rig().await;
    let no_udm = nextgcore_sbi::test_support::down_port();
    std::env::set_var("UDM_SBI_PORT", no_udm.port().to_string());
    let cases = [
        (
            "other capabilities",
            GmmCause::UeSecurityCapabilitiesMismatch,
        ),
        ("no UDM", GmmCause::PayloadWasNotForwarded),
    ];
    for (n, (what, cause)) in (3470u32..).zip(cases) {
        let answers_of = vec![Method::Aka.starts(), Method::Aka.confirms(None)];
        let _ausf = Ausf::of(&rig, answers_of).await;
        let mut request = as_itself(Y);
        let (id, ran) = rig.connect(ASSOC, n, request.clone()).await;
        answer(&mut rig, what);
        uplink(&mut rig.server, id, ran, &authentication_response()).await;
        rig.server.settle_steps().await;
        answer(&mut rig, what);
        // The PEI is known, so nothing else is asked.
        let keys = rig.server.ue_auth_state.with_mut(id, |s| {
            s.amf_ue.pei = Some("imeisv-0000000000003473".to_string());
            s.amf_ue.clone()
        });
        let keys = keys.expect("goes on");
        assert_ne!(keys.selected_enc_algorithm, 0, "{what}");
        if what == "other capabilities" {
            only_ia0(&mut request);
        }
        let complete = security_mode_complete_with(&keys, &request);
        uplink(&mut rig.server, id, ran, &complete).await;
        rig.server.settle_steps().await;
        let (nas, released) = answer(&mut rig, what);
        // The SECURITY MODE COMMAND had COUNT 0.
        let reject = gmm_build::build_registration_reject(cause);
        assert_eq!(ue_opens(&keys, &nas, 1, what), reject, "{what}");
        assert!(released && !rig.server.ue_auth_state.contains(id), "{what}");
    }
}

/// A request that a registered UE sends on its connection is refused at once: for its content,
/// for congestion, and because its network is not served.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_update_is_rejected_under_the_current_context_3473() {
    let _posture = crate::congestion::congestion_test_guard().await;
    let mut rig = rig().await;
    let (_, malformed, _) = refused().remove(0);
    for (n, what) in (3480u32..).zip(["malformed", "congestion", "not served"]) {
        let x = ciphering(&mut rig, n, At::Connected);
        let request = match what {
            "malformed" => malformed.clone(),
            _ => as_x(&x, MOBILITY_UPDATING),
        };
        crate::congestion::set_forced(what == "congestion");
        if what == "not served" {
            rig.server.served_nids = vec!["00000000001".to_string()];
        }
        from_x(&mut rig, &x, &request, 5).await;
        crate::congestion::set_forced(false);
        let (nas, _) = answer(&mut rig, what);
        let cause = match what {
            "malformed" => GmmCause::InvalidMandatoryInformation,
            "congestion" => GmmCause::Congestion,
            _ => GmmCause::NoSuitableCellsInTrackingArea,
        };
        let opened = ue_opens(&x.keys, &nas, 7, what);
        let reject = [0x7E, 0, message_type::REGISTRATION_REJECT, cause as u8];
        assert_eq!(opened[..4], reject, "{what}");
        let stays = rig.server.ue_auth_state.get(x.id).map(|s| s.registered);
        assert_eq!(stays, (what != "not served").then_some(true), "{what}");
    }
}

/// Until the SECURITY MODE COMPLETE the UE is on the context of before, also when the
/// authentication has succeeded (TS 24.501 §5.4.2.5). A UE that offers no usable integrity
/// algorithm is refused then, and one with a wrong RES* before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_authentication_is_rejected_under_the_old_context_3473() {
    let mut rig = rig().await;
    let cases = [
        ("no algorithm", MOBILITY_UPDATING),
        ("no algorithm", INITIAL),
        ("wrong RES*", MOBILITY_UPDATING),
    ];
    for (n, (how, kind)) in (3490u32..).zip(cases) {
        let what = format!("{how}, type {kind}");
        let x = ciphering(&mut rig, n, At::Connected);
        let supi = super::authenticated_supi_tests::X;
        let answers_of = vec![Method::Aka.starts(), Method::Aka.confirms(Some(supi))];
        let _ausf = Ausf::of(&rig, answers_of).await;
        // A UE that names itself by its SUCI is authenticated again.
        let mut request = as_suci(Y, kind);
        let mut response = authentication_response();
        if how == "no algorithm" {
            only_ia0(&mut request);
        } else {
            *response.last_mut().expect("RES*") ^= 0xFF;
        }
        from_x(&mut rig, &x, &request, 5).await;
        answer(&mut rig, &what);
        from_x(&mut rig, &x, &response, 6).await;
        let (nas, released) = answer(&mut rig, &what);
        let reject = if how == "no algorithm" {
            gmm_build::build_registration_reject(GmmCause::SecurityModeRejectedUnspecified)
        } else {
            gmm_build::build_authentication_reject()
        };
        assert_eq!(ue_opens(&x.keys, &nas, 8, &what), reject, "{what}");
        assert!(released, "{what}");
        // The COUNTs are used, for the UE that stays registered.
        let after = rig.server.ue_auth_state.get(x.id).map(|s| s.amf_ue);
        let after = after.map(|ue| (ue.knas_enc, ue.dl_count));
        let stays = (kind != INITIAL).then_some((x.keys.knas_enc, 9));
        assert_eq!(after, stays, "{what}");
    }
}

/// With no message verified on the connection the reject is plain, whatever the AMF has of the
/// UE: this one does not show that it has the keys.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reject_before_the_secure_exchange_is_plain_3473() {
    let mut rig = rig().await;
    let (_, malformed, cause) = refused().remove(0);
    let reject = gmm_build::build_registration_reject(cause);
    let (id, _) = rig.connect(ASSOC, 3500, malformed.clone()).await;
    assert_eq!(answer(&mut rig, "a new UE"), (reject.clone(), true));
    assert!(!rig.server.ue_auth_state.contains(id));

    let x = ciphering(&mut rig, 3501, At::FromEps);
    uplink(&mut rig.server, x.id, x.ran, &malformed).await;
    rig.server.settle_steps().await;
    assert_eq!(answer(&mut rig, "from the EPS"), (reject, false));
    let count = rig
        .server
        .ue_auth_state
        .get(x.id)
        .map(|s| s.amf_ue.dl_count);
    assert_eq!(count, Some(7), "no COUNT is used");
}

/// The timer of the message that X has not answered runs out once.
async fn sent_again(rig: &mut Rig, x: &Subscriber) {
    rig.server.ue_auth_state.with_mut(x.id, |s| {
        let retx = s.retx.as_mut().expect("a timer runs");
        retx.deadline = Instant::now() - Duration::from_secs(1);
    });
    rig.server.process_nas_timers().await.expect("timers");
    super::handler_tests::keep_sent_to(&mut rig.server, x.id);
}

/// The AUTHENTICATION REQUESTs of both methods, the second one of EAP-AKA' too, and the
/// AUTHENTICATION REJECT at the end. Each transmission has a NAS COUNT of its own (TS 24.501
/// §4.4.3.1), and the UE, still registered, is reached with the next one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_authentication_is_under_the_current_context_3486() {
    let mut rig = rig().await;
    for (n, method) in (3510u32..).zip([Method::Aka, Method::Eap]) {
        let what = format!("{method:?}");
        let x = ciphering(&mut rig, n, At::Connected);
        let _ausf = Ausf::of(&rig, vec![method.starts(), goes_on(8), fails(8)]).await;
        from_x(&mut rig, &x, &as_suci(Y, MOBILITY_UPDATING), 5).await;
        let (nas, _) = answer(&mut rig, &what);
        let request = ue_opens(&x.keys, &nas, 7, &what);
        assert_eq!(request[2], message_type::AUTHENTICATION_REQUEST, "{what}");
        sent_again(&mut rig, &x).await;
        let (nas, _) = answer(&mut rig, &what);
        assert_eq!(ue_opens(&x.keys, &nas, 8, &what), request, "{what}");

        let mut count = 9;
        let last = if matches!(method, Method::Eap) {
            from_x(&mut rig, &x, &method.response(), 6).await;
            let (nas, _) = answer(&mut rig, &what);
            let second = ue_opens(&x.keys, &nas, 9, &what);
            assert_eq!(second[2], message_type::AUTHENTICATION_REQUEST, "{what}");
            assert_ne!(second, request, "{what}");
            sent_again(&mut rig, &x).await;
            let (nas, _) = answer(&mut rig, &what);
            assert_eq!(ue_opens(&x.keys, &nas, 10, &what), second, "{what}");
            count = 11;
            eap_answer(&eap(2, 8, &DATA))
        } else {
            let mut wrong = authentication_response();
            *wrong.last_mut().expect("RES*") ^= 0xFF;
            wrong
        };
        from_x(&mut rig, &x, &last, 7).await;
        let (nas, _) = answer(&mut rig, &what);
        let reject = ue_opens(&x.keys, &nas, count, &what);
        assert_eq!(reject[2], message_type::AUTHENTICATION_REJECT, "{what}");
        let after = rig
            .server
            .ue_auth_state
            .get(x.id)
            .map(|s| s.amf_ue.dl_count);
        assert_eq!(after, Some(u32::from(count) + 1), "{what}");
    }
}

/// The IDENTITY REQUEST for the SUCI, when the 5G-GUTI of the request is not known.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_identification_is_under_the_current_context_3486() {
    let mut rig = rig().await;
    let x = ciphering(&mut rig, 3520, At::Connected);
    from_x(&mut rig, &x, &naming(0x3486_0000), 5).await;
    let request = [0x7E, 0, message_type::IDENTITY_REQUEST, 1];
    let (nas, _) = answer(&mut rig, "first");
    assert_eq!(ue_opens(&x.keys, &nas, 7, "first"), request);
    sent_again(&mut rig, &x).await;
    let (nas, _) = answer(&mut rig, "again");
    assert_eq!(ue_opens(&x.keys, &nas, 8, "again"), request);
}

/// The AUTHENTICATION RESULT with the EAP-Failure, before an emergency registration goes on
/// under the current context.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_authentication_result_is_under_the_current_context_3486() {
    let _policy = crate::emergency::emergency_policy_test_guard().await;
    let mut rig = Rig::new().await;
    let allowed = crate::emergency::allow_unauthenticated_emergency();
    rig.server.emergency.set_policy(allowed);
    let x = ciphering(&mut rig, 3521, At::Connected);
    let _ausf = Ausf::of(&rig, vec![Method::Eap.starts(), fails(7)]).await;
    from_x(&mut rig, &x, &as_x(&x, EMERGENCY), 5).await;
    answer(&mut rig, "the challenge");
    from_x(&mut rig, &x, &Method::Eap.response(), 6).await;
    let (nas, released) = answers(&mut rig);
    assert!(!released);
    let kinds: Vec<u8> = (8u8..)
        .zip(&nas)
        .map(|(count, nas)| ue_opens(&x.keys, nas, count, "in order")[2])
        .collect();
    let expected = [
        message_type::AUTHENTICATION_RESULT,
        message_type::REGISTRATION_ACCEPT,
    ];
    assert_eq!(kinds, expected);
    let result = ue_opens(&x.keys, &nas[0], 8, "the result");
    assert_eq!(result[6..], eap(4, 7, &[]), "the EAP-Failure");
}

/// With no message verified on the connection they are plain, also when sent again, and use no
/// NAS COUNT.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_before_the_secure_exchange_is_plain_3486() {
    let mut rig = rig().await;
    let cases = [
        (as_suci(Y, INITIAL), message_type::AUTHENTICATION_REQUEST),
        (naming(0x3486_0001), message_type::IDENTITY_REQUEST),
    ];
    for (n, (request, kind)) in (3530u32..).zip(cases) {
        let x = ciphering(&mut rig, n, At::FromEps);
        let _ausf = Ausf::of(&rig, vec![Method::Aka.starts()]).await;
        uplink(&mut rig.server, x.id, x.ran, &request).await;
        rig.server.settle_steps().await;
        let (first, _) = answer(&mut rig, "plain");
        assert_eq!(first[..3], [0x7E, 0, kind]);
        sent_again(&mut rig, &x).await;
        assert_eq!(answer(&mut rig, "again").0, first);
        let count = rig
            .server
            .ue_auth_state
            .get(x.id)
            .map(|s| s.amf_ue.dl_count);
        assert_eq!(count, Some(7), "no COUNT is used");
    }
}

/// After the authentication of an initial registration a message under the keys of before is
/// discarded until the SECURITY MODE COMPLETE, with no answer, if it is no SECURITY MODE
/// REJECT, and the SECURITY MODE COMMAND is still the one that is sent again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_under_the_old_keys_before_the_complete_is_discarded_3486() {
    let mut rig = rig().await;
    let x = ciphering(&mut rig, 3540, At::Connected);
    let answers_of = vec![Method::Aka.starts(), Method::Aka.confirms(Some(X))];
    let _ausf = Ausf::of(&rig, answers_of).await;
    from_x(&mut rig, &x, &as_suci(Y, INITIAL), 5).await;
    answer(&mut rig, "the challenge");
    from_x(&mut rig, &x, &authentication_response(), 6).await;
    let new_context = security_header::INTEGRITY_PROTECTED_WITH_NEW_5G_NAS_SECURITY_CONTEXT;
    let (command, _) = answer(&mut rig, "the command");
    assert_eq!((command[1], command[6]), (new_context, 0));
    for (count, request) in [(7, as_suci(Y, INITIAL)), (8, as_x(&x, MOBILITY_UPDATING))] {
        from_x(&mut rig, &x, &request, count).await;
        assert_eq!(answers(&mut rig), (vec![], false), "COUNT {count}");
    }
    let s = rig.server.ue_auth_state.get(x.id).expect("goes on");
    assert!(s.awaits_security_mode_complete());
    sent_again(&mut rig, &x).await;
    let (again, _) = answer(&mut rig, "the command again");
    assert_eq!((again[1], again[6]), (new_context, 1));
    assert!(downlink_mac_verifies(&s.amf_ue, &again, 1));
}

/// A UE that refuses the SECURITY MODE COMMAND says so under the keys that it had before
/// (TS 24.501 §5.4.2.5). That ends the procedure at once, in every kind of registration. A
/// SECURITY MODE REJECT that nothing verifies, or that was not asked for, changes nothing
/// (#3504).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_security_mode_reject_under_the_keys_of_before_ends_the_procedure_3504() {
    let mut rig = rig().await;
    let secured = security_header::INTEGRITY_PROTECTED_AND_CIPHERED;
    let new_context =
        security_header::INTEGRITY_PROTECTED_AND_CIPHERED_WITH_NEW_5G_NAS_SECURITY_CONTEXT;
    let reject = [0x7E, 0x00, message_type::SECURITY_MODE_REJECT, 23];
    for (n, kind) in (3560..).zip([INITIAL, MOBILITY_UPDATING, EMERGENCY]) {
        let x = ciphering(&mut rig, n, At::Connected);
        let answers_of = vec![Method::Aka.starts(), Method::Aka.confirms(Some(X))];
        let _ausf = Ausf::of(&rig, answers_of).await;
        // A UE that names itself by its SUCI is authenticated again.
        from_x(&mut rig, &x, &as_suci(Y, kind), 5).await;
        answer(&mut rig, "the challenge");
        // Under the keys in use, but there is no command yet.
        from_x(&mut rig, &x, &reject, 6).await;
        assert_eq!(answers(&mut rig), (vec![], false), "type {kind}: too early");
        from_x(&mut rig, &x, &authentication_response(), 7).await;
        answer(&mut rig, "the command");

        let mut forged = protect_uplink(&x.keys, &reject, secured, 8);
        forged[3] ^= 0xFF;
        let replayed = protect_uplink(&x.keys, &reject, secured, 7);
        // The header is for the keys that the UE refuses.
        let new = protect_uplink(&x.keys, &reject, new_context, 8);
        for (what, nas) in [("forged", forged), ("replayed", replayed), ("new", new)] {
            uplink(&mut rig.server, x.id, x.ran, &nas).await;
            rig.server.settle_steps().await;
            assert_eq!(answers(&mut rig), (vec![], false), "type {kind}: {what}");
            let s = rig.server.ue_auth_state.get(x.id).expect("goes on");
            assert!(s.awaits_security_mode_complete(), "type {kind}: {what}");
        }

        from_x(&mut rig, &x, &reject, 8).await;
        let (nas, released) = answers(&mut rig);
        assert!(released, "type {kind}: {nas:02x?}");
        let left = rig.server.ue_auth_state.get(x.id);
        assert!(left.is_none_or(|s| s.retx.is_none()), "type {kind}: T3560");
        rig.server.forget_ue(x.id);
    }
}

/// The keys of before are gone with the SECURITY MODE COMPLETE, and with the connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_keys_of_before_do_not_outlive_the_control_3504() {
    let mut rig = rig().await;
    for (n, completes) in [(3570, true), (3571, false)] {
        let x = ciphering(&mut rig, n, At::Connected);
        let answers_of = vec![Method::Aka.starts(), Method::Aka.confirms(Some(X))];
        let _ausf = Ausf::of(&rig, answers_of).await;
        let request = as_suci(Y, INITIAL);
        from_x(&mut rig, &x, &request, 5).await;
        answer(&mut rig, "the challenge");
        from_x(&mut rig, &x, &authentication_response(), 6).await;
        answer(&mut rig, "the command");
        let s = rig.server.ue_auth_state.get(x.id).expect("X");
        assert_eq!(s.keys_before.expect("kept").knas_int, x.keys.knas_int);
        if completes {
            let complete = security_mode_complete_with(&s.amf_ue, &request);
            uplink(&mut rig.server, x.id, x.ran, &complete).await;
        } else {
            rig.server
                .ue_auth_state
                .with_mut(x.id, |s| end_ng_connection(x.id, s, Vec::new()));
        }
        let left = rig.server.ue_auth_state.get(x.id);
        assert!(left.is_none_or(|s| s.keys_before.is_none()), "{completes}");
        rig.server.forget_ue(x.id);
        take_sent_ngap(&mut rig.server);
    }
}

/// Claimed keys are of the UE that a 5G-GUTI names, and protect nothing for the UE on this
/// connection until it shows that it has them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn claimed_keys_protect_nothing_3486() {
    let mut rig = rig().await;
    let x = ciphering(&mut rig, 3550, At::Connected);
    let request = gmm_build::build_identity_request(mobile_identity_type::SUCI);
    rig.server.ue_auth_state.with_mut(x.id, |s| {
        s.claimed_identity = Some(Box::new(ClaimedIdentity {
            supi: X.to_string(),
            suci: None,
            pei: None,
            guti: s.amf_ue.current_guti.clone(),
            issued_here: true,
            keys_of: Some(x.id + 1),
        }));
    });
    assert_eq!(rig.server.protect_when_secure(x.id, &request), request);
    let state = rig.server.ue_auth_state.get(x.id).expect("X");
    assert_eq!(state.amf_ue.dl_count, 7, "no COUNT is used");
}
