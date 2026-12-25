//! What follows when the authentication of a UE fails (TS 24.501 §5.4.1.3.5, §5.4.1.3.7,
//! §5.4.1.2.2.10, TS 33.501 §10.2.2.2): the SUCI of a UE that a 5G-GUTI identified, an
//! emergency registration without authentication, or AUTHENTICATION REJECT.
//!
//! X is a registered UE, Y another subscription, as in `authenticated_supi_tests`.

use super::authenticated_supi_tests::{
    answers, as_suci, as_x, assert_served, held, kind, protected, registered, supi_of,
    the_challenge, with_a_wrong_mac, At, Method, X, Y,
};
use super::connection_end_tests::{uplink, ASSOC};
use super::eap_authentication_tests::{authentication_failure, eap, fails, Ausf};
use super::no_security_context_tests::identity_response;
use super::unconfirmed_identity_tests::Rig;
use super::*;
use crate::emergency::EmergencyPolicy;
use crate::gmm_build::registration_type::{EMERGENCY, INITIAL, PERIODIC_UPDATING};
use serde_json::{json, Value};
use Failure::{AkaAtTheAusf, EapAtTheAusf, MacFailure, NoAuts, WrongResStar};
use Method::{Aka, Eap};

#[derive(Clone, Copy, Debug, PartialEq)]
enum Failure {
    /// The AMF sees that RES* is wrong.
    WrongResStar,
    /// The AUSF says it.
    AkaAtTheAusf,
    EapAtTheAusf,
    /// The UE does not accept the network.
    MacFailure,
    /// A synch failure without the parameter to resynchronise with.
    NoAuts,
}

const FAILURES: [Failure; 5] = [WrongResStar, AkaAtTheAusf, EapAtTheAusf, MacFailure, NoAuts];

impl Failure {
    fn method(self) -> Method {
        if self == EapAtTheAusf {
            Eap
        } else {
            Aka
        }
    }

    /// The answers of the AUSF to an authentication by SUCI that fails so. After the first
    /// MAC failure there is another vector.
    fn at_the_ausf_by_suci(self) -> Vec<(u16, Value)> {
        let mut answers = self.at_the_ausf();
        if self == MacFailure {
            answers.push(Aka.starts());
        }
        answers
    }

    /// The answers of the AUSF to an authentication that fails so.
    fn at_the_ausf(self) -> Vec<(u16, Value)> {
        let mut answers = vec![self.method().starts()];
        match self {
            AkaAtTheAusf => answers.push((200, json!({"authResult": "AUTHENTICATION_FAILURE"}))),
            EapAtTheAusf => answers.push(fails(7)),
            _ => {}
        }
        answers
    }

    /// What the UE sends.
    fn of_the_ue(self) -> Vec<u8> {
        match self {
            WrongResStar => {
                let mut nas = Aka.response();
                nas[5] ^= 0xFF;
                nas
            }
            AkaAtTheAusf | EapAtTheAusf => self.method().response(),
            MacFailure => authentication_failure(20),
            NoAuts => authentication_failure(21),
        }
    }

    /// The AUTHENTICATION RESULT before the procedure goes on: with EAP only.
    fn result(self) -> Vec<Vec<u8>> {
        // ngKSI 0 or another one, and the EAP-Failure (LV-E).
        let failure = eap(4, 7, &[]);
        let mut nas = vec![0x7E, 0x00, message_type::AUTHENTICATION_RESULT, 0, 0, 4];
        nas.extend_from_slice(&failure);
        (self == EapAtTheAusf).then_some(nas).into_iter().collect()
    }
}

/// `sent` begins with the AUTHENTICATION RESULT that `failure` needs; the others.
fn after_the_result(sent: Vec<Vec<u8>>, failure: Failure, what: &str) -> Vec<Vec<u8>> {
    let mut sent = sent;
    for mut result in failure.result() {
        assert!(!sent.is_empty(), "{what}");
        result[3] = sent[0][3];
        assert!(result[3] < 7, "{what}: a native ngKSI");
        assert_eq!(sent.remove(0), result, "{what}: the AUTHENTICATION RESULT");
    }
    sent
}

/// The UE `id` is asked for its SUCI and gives that of Y.
async fn identified_as_y(rig: &mut Rig, id: u64, ran: u32, failure: Failure, what: &str) {
    let (nas, released) = answers(rig);
    let nas = after_the_result(nas, failure, what);
    let request = [0x7E, 0x00, message_type::IDENTITY_REQUEST, 0x01];
    assert_eq!(nas, [request], "{what}: the SUCI is asked for");
    assert!(!released, "{what}");
    let s = rig.server.ue_auth_state.get(id).expect(what);
    assert!(
        s.amf_ue.supi.is_none() && s.claimed_identity.is_none() && !s.is_provisional(),
        "{what}: nothing of the subscriber of the 5G-GUTI is left"
    );
    // A failure that answers nothing: the UE is being identified.
    uplink(&mut rig.server, id, ran, &authentication_failure(20)).await;
    assert_eq!(rig.sent(), vec![], "{what}");
    let suci = as_suci(Y, INITIAL)[6..19].to_vec();
    uplink(&mut rig.server, id, ran, &identity_response(&suci)).await;
    the_challenge(rig, what);
}

/// The UE, identified by a SUCI, fails its authentication.
async fn fail_by_suci(rig: &mut Rig, id: u64, ran: u32, failure: Failure, what: &str) {
    uplink(&mut rig.server, id, ran, &failure.of_the_ue()).await;
    if failure == MacFailure {
        the_challenge(rig, what);
        uplink(&mut rig.server, id, ran, &failure.of_the_ue()).await;
    }
}

/// The UE is rejected with AUTHENTICATION REJECT, and its connection released.
fn assert_rejected(rig: &mut Rig, id: u64, failure: Failure, what: &str) {
    let mut reject = vec![0x7E, 0x00, message_type::AUTHENTICATION_REJECT];
    if failure == EapAtTheAusf {
        reject.extend_from_slice(&[0x78, 0, 4]);
        reject.extend_from_slice(&eap(4, 7, &[]));
    }
    assert_eq!(answers(rig), (vec![reject], true), "{what}");
    assert!(!rig.server.ue_auth_state.contains(id), "{what}");
}

/// The registration goes on with 5G-EA0 and 5G-IA0 on a record without a SUPI.
fn assert_unauthenticated(rig: &mut Rig, id: u64, failure: Failure, what: &str) {
    let (nas, released) = answers(rig);
    let nas = after_the_result(nas, failure, what);
    assert_eq!(nas.len(), 1, "{what}: {nas:02x?}");
    assert_eq!(kind(&nas[0]), message_type::SECURITY_MODE_COMMAND, "{what}");
    assert_eq!(nas[0][10], 0, "{what}: 5G-EA0 and 5G-IA0");
    assert!(!released, "{what}");
    assert!(rig.server.emergency.is_unauthenticated_emergency(id));
    let s = rig.server.ue_auth_state.get(id).expect(what);
    assert!(
        s.amf_ue.supi.is_none() && s.claimed_identity.is_none(),
        "{what}"
    );
}

/// #3218: a UE that a 5G-GUTI identified fails: it is asked for its SUCI, once, and
/// authenticated with that. The subscriber of the 5G-GUTI stays registered. `copy`: its
/// request had a MAC, which was wrong, so it ran on a copy of X's record.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_with_the_5g_guti_of_another_registers_with_its_suci_3218() {
    let mut rig = Rig::new().await;
    let x = registered(&mut rig, 1001, At::Idle, &[5], 1);
    let y = supi_of(Y);
    let mut n = 4000;
    for failure in FAILURES {
        for copy in [false, true] {
            for registers in [true, false] {
                n += 1;
                let what = format!("{failure:?}, copy={copy}, registers={registers}");
                let method = failure.method();
                let ausf = Ausf::of(&rig, failure.at_the_ausf()).await;
                let request = as_x(&x, INITIAL);
                let request = if copy {
                    with_a_wrong_mac(&x, &request)
                } else {
                    request
                };
                let (id, ran) = rig.connect(ASSOC, n, request).await;
                the_challenge(&mut rig, &what);
                let s = rig.server.ue_auth_state.get(id).expect("the UE");
                assert_eq!(s.is_provisional(), copy, "{what}: precondition");
                uplink(&mut rig.server, id, ran, &failure.of_the_ue()).await;
                ausf.asked();
                ausf.then(if registers {
                    vec![method.starts(), method.confirms(Some(&y))]
                } else {
                    failure.at_the_ausf_by_suci()
                });
                identified_as_y(&mut rig, id, ran, failure, &what).await;
                let asked = ausf.asked();
                assert_eq!(asked.len(), 1, "{what}");
                let identity = asked[0].1["supiOrSuci"].as_str().expect("an identity");
                assert_eq!(supi_from_suci(identity).as_ref(), Some(&y), "{what}");
                assert_eq!(held(&rig, x.id), x.before, "{what}: X");

                if registers {
                    uplink(&mut rig.server, id, ran, &method.response()).await;
                    let (nas, _) = answers(&mut rig);
                    assert_eq!(nas.len(), 1, "{what}: {nas:02x?}");
                    assert_eq!(kind(&nas[0]), message_type::SECURITY_MODE_COMMAND, "{what}");
                    let s = rig.server.ue_auth_state.get(id).expect("Y");
                    assert_eq!(s.amf_ue.supi.as_ref(), Some(&y), "{what}");
                    assert_eq!(s.amf_ue.ue_security_capability.ia, 0xF0, "{what}");
                    assert!(!s.identify_by_suci, "{what}: its next 5G-GUTI counts");
                    rig.server.forget_ue(id);
                } else {
                    fail_by_suci(&mut rig, id, ran, failure, &what).await;
                    assert_rejected(&mut rig, id, failure, &what);
                }
                assert_eq!(held(&rig, x.id), x.before, "{what}: X");
            }
        }
    }
    assert_served(&mut rig, &x, 4900, 8, "X after all").await;
}

/// #2804: where the operator allows it, an emergency registration goes on when the
/// authentication fails, as TS 33.501 §10.2.2.2 has it. Where not, and for any other
/// registration, the UE is rejected.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_emergency_registration_outlasts_a_failed_authentication_2804() {
    let _policy = crate::emergency::emergency_policy_test_guard().await;
    let mut rig = Rig::new().await;
    let mut n = 4100;
    for failure in FAILURES {
        for (allowed, reg) in [(true, EMERGENCY), (false, EMERGENCY), (true, INITIAL)] {
            n += 1;
            let what = format!("{failure:?}, allowed={allowed}, type {reg}");
            rig.server.emergency.set_policy(EmergencyPolicy {
                allow_unauthenticated: allowed,
            });
            let _ausf = Ausf::of(&rig, failure.at_the_ausf_by_suci()).await;
            let (id, ran) = rig.connect(ASSOC, n, as_suci(Y, reg)).await;
            the_challenge(&mut rig, &what);
            fail_by_suci(&mut rig, id, ran, failure, &what).await;
            if allowed && reg == EMERGENCY {
                assert_unauthenticated(&mut rig, id, failure, &what);
                rig.server.forget_ue(id);
            } else {
                assert_rejected(&mut rig, id, failure, &what);
                assert!(!rig.server.emergency.is_unauthenticated_emergency(id));
            }
        }
    }
}

/// #2804, of a UE that names X by its 5G-GUTI: X keeps what it has.
/// - A plain request goes on unauthenticated.
/// - One with a wrong MAC ran on a copy of X's record. 5G-IA0 is not for a record of a
///   subscriber, so the UE gets one of its own: it is asked for its SUCI, and when that fails
///   too the registration goes on unauthenticated.
/// - X's own request, verified: it goes on under the security context that X has.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_emergency_registration_by_5g_guti_leaves_the_subscriber_alone_2804() {
    let _policy = crate::emergency::emergency_policy_test_guard().await;
    let mut rig = Rig::new().await;
    rig.server
        .emergency
        .set_policy(crate::emergency::allow_unauthenticated_emergency());
    let x = registered(&mut rig, 1101, At::Idle, &[5], 1);
    let request = as_x(&x, EMERGENCY);
    let mut n = 4200;
    for failure in FAILURES {
        n += 1;
        let what = format!("{failure:?}, plain");
        let _ausf = Ausf::of(&rig, failure.at_the_ausf()).await;
        let (id, ran) = rig.connect(ASSOC, n, request.clone()).await;
        the_challenge(&mut rig, &what);
        uplink(&mut rig.server, id, ran, &failure.of_the_ue()).await;
        assert_unauthenticated(&mut rig, id, failure, &what);
        assert_eq!(held(&rig, x.id), x.before, "{what}");
        rig.server.forget_ue(id);

        n += 1;
        let what = format!("{failure:?}, wrong MAC");
        let ausf = Ausf::of(&rig, failure.at_the_ausf()).await;
        let forged = with_a_wrong_mac(&x, &request);
        let (id, ran) = rig.connect(ASSOC, n, forged).await;
        the_challenge(&mut rig, &what);
        uplink(&mut rig.server, id, ran, &failure.of_the_ue()).await;
        ausf.then(failure.at_the_ausf_by_suci());
        identified_as_y(&mut rig, id, ran, failure, &what).await;
        fail_by_suci(&mut rig, id, ran, failure, &what).await;
        assert_unauthenticated(&mut rig, id, failure, &what);
        assert_eq!(held(&rig, x.id), x.before, "{what}");
        rig.server.forget_ue(id);
    }
    rig.server.forget_ue(x.id);

    for (n, failure) in (1102u32..).zip([WrongResStar, AkaAtTheAusf, EapAtTheAusf]) {
        let what = format!("{failure:?}, verified");
        let x = registered(&mut rig, n, At::Connected, &[], 1);
        let _ausf = Ausf::of(&rig, failure.at_the_ausf()).await;
        let request = protected(&x, &as_x(&x, EMERGENCY), 5);
        uplink(&mut rig.server, x.id, x.ran, &request).await;
        the_challenge(&mut rig, &what);
        let answer = protected(&x, &failure.of_the_ue(), 6);
        uplink(&mut rig.server, x.id, x.ran, &answer).await;
        rig.server.settle_steps().await;
        let (nas, released) = answers(&mut rig);
        let kinds: Vec<u8> = nas.iter().map(|n| kind(n)).collect();
        assert!(
            kinds.contains(&message_type::REGISTRATION_ACCEPT) && !released,
            "{what}: {kinds:02x?}"
        );
        let s = rig.server.ue_auth_state.get(x.id).expect("X");
        assert_eq!(s.amf_ue.supi.as_deref(), Some(X), "{what}");
        assert_eq!(s.amf_ue.kamf, x.keys.kamf, "{what}: the context it has");
        assert!(!s.amf_ue.unauthenticated_emergency, "{what}");
        rig.server.forget_ue(x.id);
    }
}

/// #2799: a failure counts for the authentication it answers. After a resynchronisation that
/// worked, the next registration of the UE can resynchronise again. The second failure of
/// one authentication ends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_authentication_can_be_resynchronised_2799() {
    let mut rig = Rig::new().await;
    let y = supi_of(Y);
    let mut resync = authentication_failure(21);
    resync.extend_from_slice(&[0x30, 14]);
    resync.extend_from_slice(&[0x5A; 14]);
    let ausf = Ausf::of(&rig, vec![]).await;
    ausf.then(vec![Aka.starts(), Aka.starts(), Aka.confirms(Some(&y))]);
    let (id, ran) = rig.connect(ASSOC, 4301, as_suci(Y, INITIAL)).await;
    the_challenge(&mut rig, "first");
    uplink(&mut rig.server, id, ran, &resync).await;
    the_challenge(&mut rig, "first, resynchronised");
    // The AUTHENTICATION REQUEST is answered, and the AUSF is asked: no failure is due.
    rig.server.steps_run_free = true;
    uplink(&mut rig.server, id, ran, &Aka.response()).await;
    assert!(rig.server.step_runs(id), "precondition");
    uplink(&mut rig.server, id, ran, &authentication_failure(20)).await;
    assert!(rig.server.step_runs(id), "the AUSF is still asked");
    rig.server.steps_run_free = false;
    rig.server.settle_steps().await;
    assert_eq!(
        kind(&answers(&mut rig).0[0]),
        message_type::SECURITY_MODE_COMMAND
    );
    // Nothing waits for it any more.
    uplink(&mut rig.server, id, ran, &resync).await;
    assert_eq!(rig.sent(), vec![], "after the authentication");

    // The UE did not take the new security context into use, and registers again.
    ausf.then(vec![Aka.starts(), Aka.starts()]);
    let mut again = as_suci(Y, INITIAL);
    again[3] ^= 0x10;
    uplink(&mut rig.server, id, ran, &again).await;
    the_challenge(&mut rig, "second");
    uplink(&mut rig.server, id, ran, &resync).await;
    the_challenge(&mut rig, "second, resynchronised");
    let asked = ausf.asked();
    let resynchronised = |n: usize| asked[n].1.get("resynchronizationInfo").is_some();
    assert_eq!(asked.len(), 5, "{asked:?}");
    assert!(resynchronised(1) && !resynchronised(3) && resynchronised(4));
    uplink(&mut rig.server, id, ran, &resync).await;
    assert_rejected(&mut rig, id, NoAuts, "the second failure in a row");
}

/// A periodic update that ran on a copy of X's record: nobody is known by it then, and the
/// UE is told to register (5GMM cause #9, TS 24.501 §5.5.1.3.5).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_periodic_update_that_fails_is_told_to_register_3218() {
    let mut rig = Rig::new().await;
    let x = registered(&mut rig, 1201, At::Idle, &[5], 1);
    let _ausf = Ausf::of(&rig, WrongResStar.at_the_ausf()).await;
    let forged = with_a_wrong_mac(&x, &as_x(&x, PERIODIC_UPDATING));
    let (id, ran) = rig.connect(ASSOC, 4401, forged).await;
    the_challenge(&mut rig, "periodic");
    uplink(&mut rig.server, id, ran, &WrongResStar.of_the_ue()).await;
    let reject =
        gmm_build::build_registration_reject(GmmCause::UeIdentityCannotBeDerivedByTheNetwork);
    assert_eq!(answers(&mut rig), (vec![reject], true));
    assert!(!rig.server.ue_auth_state.contains(id));
    assert_eq!(held(&rig, x.id), x.before);
    assert_served(&mut rig, &x, 4402, 8, "X").await;
}
