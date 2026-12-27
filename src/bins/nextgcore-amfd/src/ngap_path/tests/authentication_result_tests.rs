//! #3162: the result of an authentication is removed at the AUSF that made it when the NAS
//! security mode control after it fails, and when the UE is purged (TS 29.509 §5.2.2.2.5 and
//! §5.2.2.2.6). The AUSF here is a stand-in, the UEs are those of `authenticated_supi_tests`.

use super::authenticated_supi_tests::{
    answers, as_x, kind, registered, the_challenge, with_a_wrong_mac, At, Method, X,
};
use super::connection_end_tests::{end, peers, rig, uplink, ASSOC, ENDS};
use super::eap_authentication_tests::{fails, Ausf};
use super::handler_tests::switch_off_deregistration_request;
use super::integrity_failure_tests::protect_uplink;
use super::no_security_context_tests::{identity_response, IMEISV};
use super::plain_5gmm_gate_tests::security_mode_complete;
use super::unconfirmed_identity_tests::{as_itself, Rig};
use super::*;
use crate::gmm_build::registration_type::MOBILITY_UPDATING;
use std::sync::atomic::Ordering;
use Method::{Aka, Eap};

/// The result of [`Ausf`]'s authentication by `method`.
fn the_result(method: Method) -> String {
    let resource = match method {
        Aka => "aka-1/5g-aka-confirmation",
        Eap => "ctx-1/eap-session",
    };
    format!("/nausf-auth/v1/ue-authentications/{resource}")
}

fn result_of(rig: &Rig, id: u64) -> Option<AuthenticationResult> {
    let s = rig.server.ue_auth_state.get(id).expect("the UE");
    s.authentication_result.map(|result| *result)
}

/// The UE (`id`, `ran`) answers the challenge, and is given a SECURITY MODE COMMAND. The
/// keys of it.
pub(super) async fn is_authenticated(
    rig: &mut Rig,
    (id, ran): (u64, u32),
    method: Method,
) -> AmfUe {
    the_challenge(rig, "the request");
    uplink(&mut rig.server, id, ran, &method.response()).await;
    let (nas, _) = answers(rig);
    assert_eq!(nas.len(), 1, "{nas:02x?}");
    assert_eq!(kind(&nas[0]), message_type::SECURITY_MODE_COMMAND);
    rig.server.ue_auth_state.get(id).expect("the UE").amf_ue
}

async fn rejects_the_command(rig: &mut Rig, (id, ran): (u64, u32)) {
    let reject = [0x7E, 0x00, message_type::SECURITY_MODE_REJECT, 24];
    uplink(&mut rig.server, id, ran, &reject).await;
}

/// A SECURITY MODE COMPLETE with the UE's REGISTRATION REQUEST `replayed`.
pub(super) fn complete_with(ue: &AmfUe, replayed: &[u8]) -> Vec<u8> {
    let mut nas = vec![0x7E, 0x00, message_type::SECURITY_MODE_COMPLETE, 0x71];
    nas.extend_from_slice(&(replayed.len() as u16).to_be_bytes());
    nas.extend_from_slice(replayed);
    let sht = security_header::INTEGRITY_PROTECTED_AND_CIPHERED_WITH_NEW_5G_NAS_SECURITY_CONTEXT;
    protect_uplink(ue, &nas, sht, 0)
}

/// Whatever ends the security mode control. The UE is released also when the AUSF refuses.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_security_mode_control_removes_the_result_3162() {
    let mut rig = rig().await;
    let mut n = 0;
    for method in [Aka, Eap] {
        let hows = ["reject", "T3560", "bidding down", "no algorithm"];
        for how in hows.into_iter().chain(ENDS) {
            let what = format!("{how}, {method:?}");
            n += 1;
            let mut request = as_itself(n);
            let ia = request.len() - 1;
            if how == "no algorithm" {
                // The UE has 5G-IA0 only.
                request[ia] = 0x80;
            }
            let ausf = Ausf::of(&rig, vec![method.starts(), method.confirms(None)]).await;
            // A 404 is as good as a 204. After a 500 it is asked again (#3699).
            let tries = crate::sbi_path::PEER_UPDATE_ATTEMPTS as usize;
            let (status, asked) = [(204, 1), (404, 1), (500, tries)][usize::from(n) % 3];
            ausf.removal.store(status, Ordering::SeqCst);
            let ue = rig
                .connect(ASSOC, 3162 + u32::from(n), request.clone())
                .await;
            if how == "no algorithm" {
                the_challenge(&mut rig, &what);
                uplink(&mut rig.server, ue.0, ue.1, &method.response()).await;
            } else {
                let keys = is_authenticated(&mut rig, ue, method).await;
                match how {
                    "reject" => rejects_the_command(&mut rig, ue).await,
                    "T3560" => {
                        rig.server.ue_auth_state.with_mut(ue.0, |s| {
                            let retx = s.retx.as_mut().expect("T3560 runs");
                            retx.retries = 100;
                            retx.deadline = Instant::now() - Duration::from_secs(1);
                        });
                        rig.server.process_nas_timers().await.expect("timers");
                    }
                    "bidding down" => {
                        request[ia] = 0xE0;
                        let complete = complete_with(&keys, &request);
                        uplink(&mut rig.server, ue.0, ue.1, &complete).await;
                    }
                    _ => end(&mut rig.server, how, ue.0, ue.1).await,
                }
            }
            assert!(!rig.server.ue_auth_state.contains(ue.0), "{what}");
            super::repeated_request_tests::all_ended(&rig.server.udm_purge_permits).await;
            let expected = vec![the_result(method); asked];
            assert_eq!(ausf.removed(asked).await, expected, "{what}");
        }
    }
}

/// The result stays with the registration, and goes with it: when the UE deregisters, and
/// when its registration is undone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_purge_removes_the_result_3162() {
    let mut rig = rig().await;
    let mut n = 40;
    for method in [Aka, Eap] {
        for how in ["deregistration", "undone"] {
            let what = format!("{how}, {method:?}");
            n += 1;
            let ausf = Ausf::of(&rig, vec![method.starts(), method.confirms(None)]).await;
            let (id, ran) = rig.connect(ASSOC, 3162 + u32::from(n), as_itself(n)).await;
            let keys = is_authenticated(&mut rig, (id, ran), method).await;
            let (_nf, _, _) = peers(&mut rig, "nothing").await;
            uplink(&mut rig.server, id, ran, &security_mode_complete(&keys)).await;
            let ciphered = security_header::INTEGRITY_PROTECTED_AND_CIPHERED;
            let imeisv = protect_uplink(&keys, &identity_response(&IMEISV), ciphered, 1);
            uplink(&mut rig.server, id, ran, &imeisv).await;
            rig.server.settle_steps().await;
            let s = rig.server.ue_auth_state.get(id).expect("the UE");
            assert!(s.registration_accept_sent, "{what}");
            assert!(result_of(&rig, id).expect("a result").secured, "{what}");
            assert_eq!(ausf.removed(0).await, [""; 0], "{what}");

            if how == "undone" {
                rig.server
                    .abort_release_ue(ASSOC, id, ran, 1)
                    .await
                    .expect("released");
            } else {
                let request = switch_off_deregistration_request();
                let request = protect_uplink(&keys, &request, ciphered, 2);
                uplink(&mut rig.server, id, ran, &request).await;
            }
            assert!(!rig.server.ue_auth_state.contains(id), "{what}");
            assert_eq!(ausf.removed(1).await, [the_result(method)], "{what}");
            rig.server.udm_override = None;
        }
    }
}

/// No result, nothing to remove: the authentication failed, or did not end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_a_success_nothing_is_removed_3162() {
    let mut rig = rig().await;
    let failure = |method| match method {
        Aka => (
            200,
            serde_json::json!({ "authResult": "AUTHENTICATION_FAILURE" }),
        ),
        Eap => fails(7),
    };
    let mut n = 60;
    for method in [Aka, Eap] {
        for how in ["fails", "no answer of the AUSF", "no answer of the UE"] {
            let answer = match how {
                "fails" => failure(method),
                _ => (504, serde_json::Value::Null),
            };
            n += 1;
            let ausf = Ausf::of(&rig, vec![method.starts(), answer]).await;
            let (id, ran) = rig.connect(ASSOC, 3162 + u32::from(n), as_itself(n)).await;
            the_challenge(&mut rig, how);
            if how == "no answer of the UE" {
                end(&mut rig.server, "complete", id, ran).await;
            } else {
                uplink(&mut rig.server, id, ran, &method.response()).await;
            }
            assert!(!rig.server.ue_auth_state.contains(id), "{how}, {method:?}");
            assert_eq!(ausf.removed(0).await, [""; 0], "{how}, {method:?}");
        }
    }
}

/// A registered UE is authenticated again, on its connection or on a new one. When the
/// security mode control fails, only the new result goes; the UE keeps its registration, and
/// the result it was made with. When it completes, the new result takes its place.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_authentication_has_its_own_result_3162() {
    let mut rig = Rig::new().await;
    let mut n = 1600;
    for method in [Aka, Eap] {
        for at in [At::Connected, At::Idle] {
            for how in ["reject", "association loss", "complete"] {
                let what = format!("{method:?}, idle {}, {how}", at == At::Idle);
                n += 1;
                let x = registered(&mut rig, n, at, &[], 1);
                let first = AuthenticationResult {
                    ausf: ("127.0.0.1".to_string(), 1),
                    auth_ctx_id: "first".to_string(),
                    eap: false,
                    secured: true,
                };
                rig.server.ue_auth_state.with_mut(x.id, |s| {
                    s.authentication_result = Some(Box::new(first.clone()));
                    // Nothing verified has come on this connection yet.
                    s.secure_exchange = false;
                });
                let confirmed = method.confirms(Some(X));
                let ausf = Ausf::of(&rig, vec![method.starts(), confirmed]).await;
                let (_nf, _, _) = peers(&mut rig, "").await;
                let request = with_a_wrong_mac(&x, &as_x(&x, MOBILITY_UPDATING));
                let ue = if at == At::Idle {
                    rig.connect(ASSOC, n, request).await
                } else {
                    uplink(&mut rig.server, x.id, x.ran, &request).await;
                    (x.id, x.ran)
                };
                let keys = is_authenticated(&mut rig, ue, method).await;
                assert!(!result_of(&rig, ue.0).expect("a result").secured, "{what}");
                if how == "complete" {
                    let complete = security_mode_complete(&keys);
                    uplink(&mut rig.server, ue.0, ue.1, &complete).await;
                    rig.server.settle_steps().await;
                    let result = result_of(&rig, ue.0).expect("a result");
                    assert!(result.secured && result.auth_ctx_id != "first", "{what}");
                    assert_eq!(ausf.removed(0).await, [""; 0], "{what}");
                    rig.server.forget_ue(ue.0);
                    assert_eq!(ausf.removed(0).await, [""; 0], "{what}: no purge");
                } else {
                    match how {
                        "reject" => rejects_the_command(&mut rig, ue).await,
                        _ => end(&mut rig.server, how, ue.0, ue.1).await,
                    }
                    assert_eq!(ausf.removed(1).await, [the_result(method)], "{what}");
                    assert_eq!(result_of(&rig, x.id), Some(first), "{what}");
                }
                rig.server.udm_override = None;
                rig.server.forget_ue(x.id);
            }
        }
    }
}
