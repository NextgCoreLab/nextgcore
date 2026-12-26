//! A reject on a connection with the secure exchange of NAS messages established, as the UE
//! reads it: "no NAS signalling messages shall be processed" there that are not protected
//! (#3473, TS 24.501 §4.4.4.2). The NAS messages are ciphered, with 5G-EA2.

use super::authenticated_supi_tests::{
    answers, as_suci, as_x, registered, At, Method, Subscriber, Y,
};
use super::connection_end_tests::{refused, rig, uplink};
use super::eap_authentication_tests::Ausf;
use super::integrity_failure_tests::{
    authentication_response, downlink_mac_verifies, protect_uplink, security_mode_complete_with,
    ue_reads,
};
use super::unconfirmed_identity_tests::{as_itself, Rig};
use super::*;
use crate::gmm_build::registration_type::{INITIAL, MOBILITY_UPDATING};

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
        assert_eq!(ue_opens(&x.keys, &nas, 7, &what), reject, "{what}");
        assert!(released, "{what}");
        // The COUNT is used, for the UE that stays registered.
        let after = rig.server.ue_auth_state.get(x.id).map(|s| s.amf_ue);
        let after = after.map(|ue| (ue.knas_enc, ue.dl_count));
        let stays = (kind != INITIAL).then_some((x.keys.knas_enc, 8));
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
