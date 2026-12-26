//! An authentication is of the subscriber whose record it runs on: the SUPI the AUSF
//! confirms is compared before anything of the record changes (TS 33.501 §6.1.3). And a
//! record of a subscriber is not put on 5G-IA0, nor moved by a message under it
//! (TS 24.501 §4.4.4.1, TS 33.501 §10.2.2.2).
//!
//! X is a registered UE of [`X`]. Y is another subscription, known by the SUCI [`Y`].

use super::connection_end_tests::{end, peers, uplink, ASSOC};
use super::eap_authentication_tests::{
    authentication_failure, eap, eap_answer, goes_on, starts, succeeds, with, Ausf, DATA,
};
use super::handler_tests::{hold_session, registration_accept_of, Sent};
use super::ia0_emergency_tests::under_ia0;
use super::integrity_failure_tests::{downlink_mac_verifies, protect_uplink, service_request_for};
use super::no_security_context_tests::identity_response;
use super::plain_5gmm_gate_tests::{authentication_response, hxres_star, RAND};
use super::unconfirmed_identity_tests::{as_itself, Rig};
use super::*;
use crate::emergency::EmergencyPolicy;
use crate::gmm_build::registration_type::{
    EMERGENCY, INITIAL, MOBILITY_UPDATING, PERIODIC_UPDATING,
};
use serde_json::{json, Value};

pub(super) const X: &str = "imsi-999700000030001";
pub(super) const Y: u8 = 77;

/// The two methods the AMF authenticates a UE with.
#[derive(Clone, Copy, Debug)]
pub(super) enum Method {
    Aka,
    Eap,
}
use Method::{Aka, Eap};

impl Method {
    /// The AUSF starts an authentication.
    pub(super) fn starts(self) -> (u16, Value) {
        match self {
            Eap => starts(7),
            Aka => (
                201,
                json!({
                    "authType": "5G_AKA",
                    "5gAuthData": {
                        "rand": hex::encode(RAND),
                        "autn": hex::encode([0x11u8; 16]),
                        "hxresStar": hex::encode(hxres_star()),
                    },
                }),
            ),
        }
    }

    /// The AUSF confirms it, as `supi` when it names one.
    pub(super) fn confirms(self, supi: Option<&str>) -> (u16, Value) {
        let answer = match self {
            Eap => succeeds(7),
            Aka => (
                200,
                json!({
                    "authResult": "AUTHENTICATION_SUCCESS",
                    "kseaf": "77".repeat(32),
                }),
            ),
        };
        with(answer, json!({ "supi": supi }))
    }

    /// The UE's answer.
    pub(super) fn response(self) -> Vec<u8> {
        match self {
            Eap => eap_answer(&eap(2, 7, &DATA)),
            Aka => authentication_response(),
        }
    }
}

/// How X is there when the test starts.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum At {
    Connected,
    /// Handed over from the EPS, and nothing verified has come from it yet.
    FromEps,
    Idle,
}

pub(super) struct Subscriber {
    pub(super) id: u64,
    pub(super) ran: u32,
    pub(super) tmsi: u32,
    pub(super) keys: AmfUe,
    pub(super) before: String,
}

/// The SUPI of the subscription `n` of [`as_itself`].
pub(super) fn supi_of(n: u8) -> String {
    let request = parse_registration_request_pdu(&as_itself(n)).expect("a request");
    supi_from_suci(&request.suci.expect("a SUCI")).expect("null scheme")
}

/// X, registered with 128-5G-IA2, its PDU sessions `psis` at the SMF on `smf`.
pub(super) fn registered(rig: &mut Rig, n: u32, at: At, psis: &[u8], smf: u16) -> Subscriber {
    let (id, ran, tmsi) = (30_000_000 + u64::from(n), 3_000_000 + n, 0x3000_0000 + n);
    let mut s = UeNasContext::new(id, ran, ASSOC, false);
    s.registered = true;
    s.cm_idle = at == At::Idle;
    s.arrived_from_eps = at == At::FromEps;
    s.secure_exchange = at == At::Connected;
    s.initial_context_setup_request_sent = at != At::Idle;
    s.initial_context_setup_response_received = at != At::Idle;
    s.suci = "suci-0-999-70-0-0-0-0000030001".to_string();
    s.policy_association_id = Some("am-x".to_string());
    s.ue_policy_association_id = Some("ue-x".to_string());
    s.sdm_subscription_id = Some("sub-x".to_string());
    let ue = &mut s.amf_ue;
    ue.id = id;
    ue.supi = Some(X.to_string());
    ue.suci = Some(s.suci.clone());
    ue.current_guti = super::guti_from(&super::local_guami(), tmsi);
    ue.next_guti = ue.current_guti.clone();
    ue.current_m_tmsi = Some(tmsi);
    ue.registration_type = INITIAL;
    ue.access_type = ACCESS_TYPE_3GPP;
    ue.security_context_available = true;
    ue.selected_int_algorithm = 2;
    ue.selected_enc_algorithm = 0;
    ue.kamf = [0x28; 32];
    ue.knas_int = [0x11; 16];
    ue.ul_count = 4;
    ue.ul_count_established = true;
    ue.dl_count = 7;
    ue.nas_ksi = 3;
    ue.ue_security_capability = UeSecurityCapability {
        ea: 0xF0,
        ia: 0xF0,
        eea: 0,
        eia: 0,
    };
    let keys = s.amf_ue.clone();
    rig.server.ue_auth_state.insert(id, s);
    for psi in psis {
        hold_session(&mut rig.server, id, *psi, &format!("sm-x-{psi}"), smf);
    }
    rig.sent();
    Subscriber {
        id,
        ran,
        tmsi,
        keys,
        before: held(rig, id),
    }
}

/// What is kept of the UE `id` through a refused procedure. The NAS COUNTs of verified
/// messages, the NG connection and its timers are not in it.
pub(super) fn held(rig: &Rig, id: u64) -> String {
    let Some(s) = rig.server.ue_auth_state.get(id) else {
        return "nothing".to_string();
    };
    let u = &s.amf_ue;
    let mut sessions: Vec<_> = rig
        .server
        .sm_context_refs
        .iter()
        .filter(|((ue, _), _)| *ue == id)
        .collect();
    sessions.sort();
    format!(
        "registered={} type={} supi={:?} suci={:?}/{:?} guti={:?}/{:?} kamf={:02x?} \
         int={}/{:02x?} enc={}/{:02x?} ksi={} dl={} ia0={} am={:?} ue={:?} sdm={:?} \
         retx={} claim={} kept={} sessions={sessions:?} emergency={:?}",
        s.registered,
        u.registration_type,
        u.supi,
        u.suci,
        s.suci,
        u.current_guti,
        u.next_guti,
        u.kamf,
        u.selected_int_algorithm,
        u.knas_int,
        u.selected_enc_algorithm,
        u.knas_enc,
        u.nas_ksi,
        u.dl_count,
        u.unauthenticated_emergency,
        s.policy_association_id,
        s.ue_policy_association_id,
        s.sdm_subscription_id,
        s.retx.is_some(),
        s.claimed_identity.is_some(),
        s.reauth_rollback.is_some(),
        rig.server
            .emergency
            .emergency_context(id)
            .map(|e| (e.authenticated, e.pdu_session_id)),
    )
}

/// A REGISTRATION REQUEST of `kind` with X's 5G-GUTI.
pub(super) fn as_x(x: &Subscriber, kind: u8) -> Vec<u8> {
    let guti = super::guti_from(&super::local_guami(), x.tmsi);
    let mut nas = registration_request_with_guti(&guti, kind);
    nas.extend_from_slice(&[0x2E, 0x02, 0xF0, 0xF0]);
    nas
}

/// A REGISTRATION REQUEST of `kind` with the SUCI of subscription `n`.
pub(super) fn as_suci(n: u8, kind: u8) -> Vec<u8> {
    let mut nas = as_itself(n);
    nas[3] = 0x70 | kind;
    nas
}

/// `nas` as X sends it with uplink NAS COUNT `count`.
pub(super) fn protected(x: &Subscriber, nas: &[u8], count: u32) -> Vec<u8> {
    protect_uplink(&x.keys, nas, security_header::INTEGRITY_PROTECTED, count)
}

/// `nas`, whose MAC is wrong.
pub(super) fn with_a_wrong_mac(x: &Subscriber, nas: &[u8]) -> Vec<u8> {
    let mut nas = protected(x, nas, 5);
    nas[2] ^= 0xFF;
    nas
}

/// The NAS messages sent since the last call, and whether a UE CONTEXT RELEASE COMMAND was.
pub(super) fn answers(rig: &mut Rig) -> (Vec<Vec<u8>>, bool) {
    let (mut nas, mut released) = (Vec::new(), false);
    for sent in rig.sent() {
        match sent {
            Sent::DownlinkNas { nas_pdu, .. } => nas.push(nas_pdu),
            Sent::Other(Some(41)) => released = true,
            _ => {}
        }
    }
    (nas, released)
}

/// The type of a NAS message, protected or not (5G-EA0).
pub(super) fn kind(nas: &[u8]) -> u8 {
    match nas[1] {
        security_header::PLAIN_NAS_MESSAGE => nas[2],
        _ => nas[9],
    }
}

pub(super) fn the_challenge(rig: &mut Rig, what: &str) {
    let (nas, _) = answers(rig);
    let kinds: Vec<u8> = nas.iter().map(|n| kind(n)).collect();
    assert_eq!(kinds, [message_type::AUTHENTICATION_REQUEST], "{what}");
}

/// The procedure on X's own connection was refused with #90, and X is as it was: still
/// connected when `stays`, else released and in CM-IDLE. The reject is protected with downlink
/// NAS COUNT `count`, or plain: when no request was verified.
async fn assert_refused(rig: &mut Rig, x: &Subscriber, stays: bool, count: Option<u8>, what: &str) {
    let (nas, released) = answers(rig);
    let reject = [0x7E, 0x00, message_type::REGISTRATION_REJECT, 90];
    assert_eq!(nas.len(), 1, "{what}: {nas:02x?}");
    let mut before = x.before.clone();
    if let Some(count) = count {
        let secured = [security_header::INTEGRITY_PROTECTED_AND_CIPHERED, count];
        assert_eq!([nas[0][1], nas[0][6]], secured, "{what}");
        assert_eq!(nas[0][7..], reject, "{what}");
        let count = u32::from(count);
        assert!(downlink_mac_verifies(&x.keys, &nas[0], count), "{what}");
        before = before.replace(" dl=7 ", &format!(" dl={} ", count + 1));
    } else {
        assert_eq!(nas[0], reject, "{what}");
    }
    assert_eq!(released, !stays, "{what}: the connection");
    if !stays {
        end(&mut rig.server, "complete", x.id, x.ran).await;
    }
    let s = rig.server.ue_auth_state.get(x.id).expect("X is kept");
    assert_eq!(s.is_cm_idle(), !stays, "{what}");
    assert_eq!(held(rig, x.id), before, "{what}");
    assert_eq!(
        *rig.seen.lock().expect("seen"),
        Vec::<String>::new(),
        "{what}: nothing is asked of the UDM, the PCF or an SMF"
    );
}

/// X comes back from CM-IDLE with a SERVICE REQUEST of COUNT `count`, and is served.
pub(super) async fn assert_served(rig: &mut Rig, x: &Subscriber, n: u32, count: u32, what: &str) {
    let request = protected(x, &service_request_for(x.tmsi, &[]), count);
    let (id, _) = rig.connect(ASSOC, n, request).await;
    rig.server.settle_steps().await;
    let s = rig.server.ue_auth_state.get(id).expect(what);
    assert!(s.registered && !s.is_cm_idle(), "{what}");
    assert_eq!(s.amf_ue.supi.as_deref(), Some(X), "{what}");
    assert!(!rig.server.ue_auth_state.contains(x.id), "{what}: it moved");
    rig.server.forget_ue(id);
}

/// A1 to A3: a registered UE is not registered as another subscriber, whichever identity
/// its request has and whether or not the request is protected. A4 a): nor without a SUPI
/// in the answer, when a SUCI was asked about. A5: it is as itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_stays_with_its_subscriber() {
    let mut rig = Rig::new().await;
    let y = supi_of(Y);
    let mut n = 0;
    for method in [Aka, Eap] {
        for (what, identity, reg, verified, named, accepted) in [
            ("A1", 'Y', INITIAL, true, Some(y.as_str()), false),
            ("A2", 'Y', MOBILITY_UPDATING, true, Some(y.as_str()), false),
            ("A3 initial", 'X', INITIAL, true, Some(y.as_str()), false),
            (
                "A3 mobility",
                'X',
                MOBILITY_UPDATING,
                false,
                Some(y.as_str()),
                false,
            ),
            ("A4 a", 'Y', INITIAL, true, None, false),
            ("A5 SUCI", 'Y', INITIAL, true, Some(X), true),
            ("A5 5G-GUTI", 'X', INITIAL, true, Some(X), true),
        ] {
            let what = format!("{what}, {method:?}");
            n += 1;
            let smf = rig.nsacf_port;
            let x = registered(&mut rig, n, At::Connected, &[5], smf);
            let answers_of = vec![method.starts(), method.confirms(named)];
            let _ausf = Ausf::of(&rig, answers_of).await;
            let plain = match identity {
                'Y' => as_suci(Y, reg),
                _ => as_x(&x, reg),
            };
            let request = if verified {
                protected(&x, &plain, 5)
            } else {
                rig.server
                    .ue_auth_state
                    .with_mut(x.id, |s| s.secure_exchange = false);
                plain
            };
            uplink(&mut rig.server, x.id, x.ran, &request).await;
            the_challenge(&mut rig, &what);
            // A plain message is processed before the secure exchange only.
            let response = if verified {
                protected(&x, &method.response(), 6)
            } else {
                method.response()
            };
            uplink(&mut rig.server, x.id, x.ran, &response).await;
            if accepted {
                let (nas, _) = answers(&mut rig);
                assert_eq!(nas.len(), 1, "{what}: {nas:02x?}");
                assert_eq!(kind(&nas[0]), message_type::SECURITY_MODE_COMMAND, "{what}");
                let s = rig.server.ue_auth_state.get(x.id).expect("X");
                assert_eq!(s.amf_ue.supi.as_deref(), Some(X), "{what}");
                assert_ne!(s.amf_ue.kamf, [0x28; 32], "{what}: the new keys");
                rig.server.forget_ue(x.id);
            } else {
                assert_refused(&mut rig, &x, false, verified.then_some(8), &what).await;
                assert_served(&mut rig, &x, 3000 + n, 7, &what).await;
            }
        }
    }
}

/// A4 b): the AUSF need not name the SUPI it was asked about. A4 c): a new UE with a
/// null-scheme SUCI is who the SUCI says. A6: with a SUPI too. A7: the UE a new connection
/// names by its 5G-GUTI stays as it is when another one authenticates.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_connection_is_who_the_ausf_confirms() {
    let mut rig = Rig::new().await;
    let y = supi_of(Y);
    let mut n = 100;
    for method in [Aka, Eap] {
        for (what, names_x, named, supi) in [
            ("A4 b", true, None, Some(X.to_string())),
            ("A4 c", false, None, Some(y.clone())),
            ("A6", false, Some(y.as_str()), Some(y.clone())),
            ("A7", true, Some(y.as_str()), None),
        ] {
            let what = format!("{what}, {method:?}");
            n += 1;
            let smf = rig.nsacf_port;
            let x = registered(&mut rig, n, At::Idle, &[5], smf);
            // No SUCI is known of X, so the AUSF is asked by SUPI.
            rig.server.ue_auth_state.with_mut(x.id, |s| {
                s.suci.clear();
                s.amf_ue.suci = None;
            });
            let before = held(&rig, x.id);
            let ausf = Ausf::of(&rig, vec![method.starts(), method.confirms(named)]).await;
            let request = if names_x {
                as_x(&x, INITIAL)
            } else {
                as_itself(Y)
            };
            let (id, ran) = rig.connect(ASSOC, 3100 + n, request).await;
            the_challenge(&mut rig, &what);
            let asked = ausf.asked()[0].1["supiOrSuci"].clone();
            assert_eq!(asked == json!(X), names_x, "{what}: {asked}");
            uplink(&mut rig.server, id, ran, &method.response()).await;
            let (nas, released) = answers(&mut rig);
            assert_eq!(nas.len(), 1, "{what}: {nas:02x?}");
            match supi {
                Some(supi) => {
                    assert_eq!(kind(&nas[0]), message_type::SECURITY_MODE_COMMAND, "{what}");
                    let s = rig.server.ue_auth_state.get(id).expect("the UE");
                    assert_eq!(s.amf_ue.supi, Some(supi), "{what}");
                    rig.server.forget_ue(id);
                }
                None => {
                    assert_eq!(nas[0][2..4], [message_type::REGISTRATION_REJECT, 90]);
                    assert!(released && !rig.server.ue_auth_state.contains(id), "{what}");
                }
            }
            // X itself is on the new connection in A4 b).
            if what.starts_with("A4 b") {
                assert_eq!(held(&rig, x.id), "nothing", "{what}");
            } else {
                assert_eq!(held(&rig, x.id), before, "{what}");
                rig.server.forget_ue(x.id);
            }
        }
    }
}

/// The rule itself, with A4 b2) and d): the record is another subscriber's when the answer
/// comes, or the SUCI does not show its SUPI.
#[test]
fn the_subscriber_is_the_one_of_the_request() {
    let null_scheme = parse_registration_request_pdu(&as_itself(Y))
        .and_then(|r| r.suci)
        .expect("a SUCI");
    let y = supi_of(Y);
    let concealed = "suci-0-999-70-0-1-1-0a0b0c0d";
    let another = Err(NotAuthenticated::AnotherSubscriber);
    let (x_, y_) = (Some(X), Some(y.as_str()));
    for (what, asked, then, now, named, expected) in [
        ("confirmed", X, x_, x_, x_, Ok(X)),
        ("asked by SUPI", X, x_, x_, None, Ok(X)),
        ("another confirmed", X, x_, x_, y_, another),
        ("changed since", X, x_, y_, None, another),
        ("changed to the confirmed", X, x_, y_, y_, another),
        ("an identity since", &null_scheme, None, x_, x_, another),
        ("no identity since", X, x_, None, x_, another),
        ("SUCI, a subscriber", &null_scheme, y_, y_, None, another),
        ("SUCI, a new UE", &null_scheme, None, None, None, Ok(&*y)),
        ("SUCI, named", concealed, None, None, x_, Ok(X)),
        (
            "SUCI not of the null scheme",
            concealed,
            None,
            None,
            None,
            Err(NotAuthenticated::NoSupi),
        ),
        (
            "nothing asked",
            "",
            None,
            None,
            None,
            Err(NotAuthenticated::NoSupi),
        ),
    ] {
        let mut s = UeNasContext::new(1, 1, ASSOC, false);
        s.amf_ue.supi = now.map(str::to_string);
        s.procedure.authentication = Some(RunningAuthentication {
            asked: asked.to_string(),
            subscriber: then.map(str::to_string),
            ausf: ("127.0.0.1".to_string(), 1),
            auth_ctx_id: "1".to_string(),
        });
        let expected = expected.map(str::to_string);
        assert_eq!(s.authenticated_supi(named), expected, "{what}");
        s.procedure.authentication = None;
        assert!(s.authenticated_supi(named).is_err(), "{what}: none runs");
    }
}

/// A4 b2) on the wire: a second registration on the connection changes who it is while the
/// AUSF confirms the first. The late answer finds nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_confirmation_is_not_of_the_second_registration() {
    let mut rig = Rig::new().await;
    for (n, method) in (200u32..).zip([Aka, Eap]) {
        let x = registered(&mut rig, n, At::Idle, &[], 1);
        let ausf = Ausf::of(&rig, vec![method.starts(), method.confirms(None)]).await;
        let (id, ran) = rig.connect(ASSOC, 3200 + n, as_x(&x, INITIAL)).await;
        the_challenge(&mut rig, "the first");
        ausf.asked();
        rig.server.steps_run_free = true;
        let gate = Arc::clone(&ausf.gate);
        let closed = gate.lock().await;
        uplink(&mut rig.server, id, ran, &method.response()).await;
        let started = Instant::now();
        while ausf.asked().is_empty() {
            assert!(started.elapsed() < Duration::from_secs(5));
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        ausf.then(vec![method.starts()]);
        uplink(&mut rig.server, id, ran, &as_itself(Y)).await;
        drop(closed);
        rig.server.steps_run_free = false;
        rig.server.settle_steps().await;
        the_challenge(&mut rig, "the second");
        let s = rig.server.ue_auth_state.get(id).expect("the UE");
        assert_eq!(s.amf_ue.supi, None, "{method:?}: nobody has authenticated");
        assert_eq!(held(&rig, x.id), x.before, "{method:?}");
        rig.server.forget_ue(id);
        rig.server.forget_ue(x.id);
    }
}

/// B1, B2, B4, B5: after a handover from the EPS a request that nothing verifies is
/// refused, and the UE keeps its connection and its context. Its own update is accepted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_from_the_eps_keeps_its_connection() {
    let _policy = crate::emergency::emergency_policy_test_guard().await;
    let mut rig = Rig::new().await;
    let y = supi_of(Y);
    let mut n = 300;
    for method in [Aka, Eap] {
        for (what, reg, confirmed) in [
            ("B1", INITIAL, true),
            ("B4", EMERGENCY, false),
            ("B5", EMERGENCY, true),
        ] {
            let what = format!("{what}, {method:?}");
            n += 1;
            let x = registered(&mut rig, n, At::FromEps, &[5], 1);
            let answers_of = if confirmed {
                vec![method.starts(), method.confirms(Some(&y))]
            } else {
                vec![]
            };
            let _ausf = Ausf::of(&rig, answers_of).await;
            uplink(&mut rig.server, x.id, x.ran, &as_suci(Y, reg)).await;
            if confirmed {
                the_challenge(&mut rig, &what);
                uplink(&mut rig.server, x.id, x.ran, &method.response()).await;
            }
            assert_refused(&mut rig, &x, true, None, &what).await;

            // B2
            let (_nf, _, seen) = peers(&mut rig, "").await;
            let update = protected(&x, &as_x(&x, MOBILITY_UPDATING), 5);
            uplink(&mut rig.server, x.id, x.ran, &update).await;
            rig.server.settle_steps().await;
            let (nas, _) = answers(&mut rig);
            let kinds: Vec<u8> = nas.iter().map(|n| kind(n)).collect();
            assert_eq!(kinds, [message_type::REGISTRATION_ACCEPT], "{what}, B2");
            let asked = seen.lock().expect("seen").clone();
            assert!(!asked.iter().any(|r| r.contains(&y)), "{what}: {asked:?}");
            rig.server.udm_override = None;
            rig.server.forget_ue(x.id);
        }
    }
}

/// B3: the first verified message of the UE ends what an unverified one began, and is
/// processed with nothing of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_verified_update_replaces_an_unverified_request() {
    let mut rig = Rig::new().await;
    for (n, (method, reg)) in (320u32..).zip([
        (Aka, INITIAL),
        (Eap, INITIAL),
        (Aka, EMERGENCY),
        (Eap, EMERGENCY),
    ]) {
        let x = registered(&mut rig, n, At::FromEps, &[5], 1);
        let y = supi_of(Y);
        let ausf = Ausf::of(&rig, vec![method.starts(), method.confirms(Some(&y))]).await;
        uplink(&mut rig.server, x.id, x.ran, &as_suci(Y, reg)).await;
        the_challenge(&mut rig, "the unverified one");
        ausf.asked();
        let (_nf, _, _) = peers(&mut rig, "").await;
        let update = protected(&x, &as_x(&x, MOBILITY_UPDATING), 5);
        uplink(&mut rig.server, x.id, x.ran, &update).await;
        rig.server.settle_steps().await;
        let (nas, _) = answers(&mut rig);
        let kinds: Vec<u8> = nas.iter().map(|n| kind(n)).collect();
        assert_eq!(kinds, [message_type::REGISTRATION_ACCEPT]);
        uplink(&mut rig.server, x.id, x.ran, &method.response()).await;
        assert_eq!(rig.sent(), vec![], "the plain response is discarded");
        assert!(ausf.asked().is_empty());
        let s = rig.server.ue_auth_state.get(x.id).expect("X");
        assert_eq!(s.amf_ue.supi.as_deref(), Some(X));
        assert_eq!(s.amf_ue.suci, x.keys.suci, "no identity of another request");
        assert_eq!(s.suci, x.keys.suci.clone().unwrap_or_default());
        assert_eq!(s.amf_ue.kamf, [0x28; 32]);
        assert_eq!(s.amf_ue.registration_type, MOBILITY_UPDATING);
        assert!(rig.server.emergency.emergency_context(x.id).is_none());
        rig.server.udm_override = None;
        rig.server.forget_ue(x.id);
    }
}

/// An emergency registration of `x`, PSI 6 its emergency session.
fn has_an_emergency_session(rig: &mut Rig, x: &mut Subscriber) {
    rig.server
        .emergency
        .handle_emergency_registration(x.id, true);
    rig.server.emergency.assign_emergency_pdu_session(x.id, 6);
    x.before = held(rig, x.id);
}

/// C1 to C3, C7: a verified emergency registration that the AUSF gives no result for goes
/// on under the security context the UE has, with its emergency session at most.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_verified_emergency_registration_goes_on_under_the_current_context() {
    let _policy = crate::emergency::emergency_policy_test_guard().await;
    let mut rig = Rig::new().await;
    for (n, (what, at_confirmation, emergency_session)) in (400u32..).zip([
        ("C1", false, false),
        ("C2", true, false),
        ("C3", false, true),
        ("C3 at the confirmation", true, true),
    ]) {
        let (_nf, port, seen) = peers(&mut rig, "").await;
        let mut x = registered(&mut rig, n, At::Connected, &[5, 6], port);
        if emergency_session {
            has_an_emergency_session(&mut rig, &mut x);
        }
        let first = if at_confirmation {
            vec![Aka.starts()]
        } else {
            vec![]
        };
        let _ausf = Ausf::of(&rig, first).await;
        let request = protected(&x, &as_x(&x, EMERGENCY), 5);
        uplink(&mut rig.server, x.id, x.ran, &request).await;
        if at_confirmation {
            the_challenge(&mut rig, what);
            let response = protected(&x, &Aka.response(), 6);
            uplink(&mut rig.server, x.id, x.ran, &response).await;
        }
        rig.server.settle_steps().await;
        super::settle_offloaded_sbi(&mut rig.server).await;

        let (nas, released) = answers(&mut rig);
        let accepts: Vec<_> = nas
            .iter()
            .filter(|n| kind(n) == message_type::REGISTRATION_ACCEPT)
            .collect();
        assert_eq!(accepts.len(), 1, "{what}: {nas:02x?}");
        assert!(!released, "{what}");
        assert!(
            !nas.iter()
                .any(|n| kind(n) == message_type::SECURITY_MODE_COMMAND),
            "{what}"
        );
        let accept = registration_accept_of(accepts[0]);
        assert!(accept.registration_result.emergency_registered, "{what}");
        let s = rig.server.ue_auth_state.get(x.id).expect("X");
        let u = &s.amf_ue;
        assert!(s.registered && !u.unauthenticated_emergency, "{what}");
        assert_eq!(u.supi.as_deref(), Some(X), "{what}");
        assert_eq!(
            (u.kamf, u.knas_int, u.selected_int_algorithm, u.nas_ksi),
            ([0x28; 32], [0x11; 16], 2, 3),
            "{what}: the context the UE has"
        );
        assert_eq!(u.registration_type, EMERGENCY, "{what}");
        let emergency = rig.server.emergency.emergency_context(x.id).expect(what);
        assert!(emergency.authenticated, "{what}");
        let kept = emergency_session.then_some(6);
        assert_eq!(emergency.pdu_session_id, kept, "{what}");

        // The other sessions end at their SMF.
        let released_at_smf: Vec<String> = seen
            .lock()
            .expect("seen")
            .iter()
            .filter(|r| r.ends_with("/release"))
            .cloned()
            .collect();
        let ends = |psi| format!("POST /nsmf-pdusession/v1/sm-contexts/sm-x-{psi}/release");
        assert!(released_at_smf.contains(&ends(5)), "{what}");
        assert_eq!(
            released_at_smf.contains(&ends(6)),
            !emergency_session,
            "{what}"
        );
        for psi in [5, 6] {
            let stays = kept == Some(psi);
            let there = rig.server.sm_context_refs.contains_key(&(x.id, psi));
            assert_eq!(there, stays, "{what}: PSI {psi}");
        }

        // C7: a message that somebody else sends with its 5G-GUTI does not take the record.
        end(&mut rig.server, "complete", x.id, x.ran).await;
        rig.sent();
        let idle = held(&rig, x.id);
        let forged = with_a_wrong_mac(&x, &as_x(&x, INITIAL));
        let (other, _) = rig.connect(ASSOC, 3400 + n, forged).await;
        rig.server.settle_steps().await;
        assert_eq!(held(&rig, x.id), idle, "{what}, C7");
        rig.server.forget_ue(other);
        assert_served(&mut rig, &x, 3450 + n, 8, what).await;
        rig.server.udm_override = None;
    }
}

/// C4 to C6, C8: what does not prove that the emergency registration is the UE's, another
/// subscriber or an operator without unauthenticated service refuses it, and the UE keeps
/// what it had. It still gets emergency service on a record of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_emergency_registration_changes_nothing() {
    let _policy = crate::emergency::emergency_policy_test_guard().await;
    let mut rig = Rig::new().await;
    let y = supi_of(Y);
    let mut n = 500;
    for emergency_session in [false, true] {
        for what in ["C4", "C5 wrong MAC", "C5 EPS container", "C5 plain", "C6"] {
            n += 1;
            let mut x = registered(&mut rig, n, At::Connected, &[5, 6], 1);
            if emergency_session {
                has_an_emergency_session(&mut rig, &mut x);
            }
            let answers_of = match what {
                "C4" => vec![Aka.starts(), Aka.confirms(Some(&y))],
                _ => vec![],
            };
            let _ausf = Ausf::of(&rig, answers_of).await;
            if what.starts_with("C5") {
                rig.server
                    .ue_auth_state
                    .with_mut(x.id, |s| s.secure_exchange = false);
            }
            if what == "C6" {
                rig.server.emergency.set_policy(EmergencyPolicy {
                    allow_unauthenticated: false,
                });
            }
            let mut plain = as_x(&x, EMERGENCY);
            if what == "C5 EPS container" {
                plain.extend_from_slice(&[0x70, 0x00, 0x03, 0x07, 0x41, 0x71]);
            }
            let request = match what {
                "C4" | "C6" => protected(&x, &plain, 5),
                "C5 plain" => plain,
                _ => with_a_wrong_mac(&x, &plain),
            };
            uplink(&mut rig.server, x.id, x.ran, &request).await;
            if what == "C5 EPS container" {
                // Its 5G-GUTI is taken as mapped from the EPS, so the AMF asks who it is.
                let (nas, _) = answers(&mut rig);
                assert_eq!(kind(&nas[0]), message_type::IDENTITY_REQUEST);
                let suci = as_itself(Y)[6..19].to_vec();
                uplink(&mut rig.server, x.id, x.ran, &identity_response(&suci)).await;
            }
            if what == "C4" {
                the_challenge(&mut rig, what);
                let response = protected(&x, &Aka.response(), 6);
                uplink(&mut rig.server, x.id, x.ran, &response).await;
            }
            // In C4 the AUTHENTICATION REQUEST had the COUNT before.
            let count = match what {
                "C4" => Some(8),
                "C6" => Some(7),
                _ => None,
            };
            assert_refused(&mut rig, &x, false, count, what).await;
            rig.server
                .emergency
                .set_policy(crate::emergency::allow_unauthenticated_emergency());

            // C8
            assert_emergency_service(&mut rig, &x, 3500 + n, as_suci(Y, EMERGENCY), what).await;
            assert_served(&mut rig, &x, 3600 + n, 8, what).await;
        }
    }
}

/// Without an AUSF, the emergency registration `request` on a new connection is served on a
/// record of its own, and X is as it was.
async fn assert_emergency_service(
    rig: &mut Rig,
    x: &Subscriber,
    n: u32,
    request: Vec<u8>,
    what: &str,
) {
    let _ausf = Ausf::of(rig, vec![]).await;
    let before = held(rig, x.id);
    let (id, _) = rig.connect(ASSOC, n, request).await;
    rig.server.settle_steps().await;
    let (nas, _) = answers(rig);
    assert_eq!(nas.len(), 1, "{what}: {nas:02x?}");
    assert_eq!(kind(&nas[0]), message_type::SECURITY_MODE_COMMAND, "{what}");
    assert_eq!(nas[0][10], 0x00, "{what}: 5G-EA0 and 5G-IA0");
    let s = rig.server.ue_auth_state.get(id).expect("the caller");
    assert!(s.amf_ue.unauthenticated_emergency, "{what}");
    assert_eq!(s.amf_ue.supi, None, "{what}");
    assert_ne!(s.amf_ue.kamf, [0x28; 32], "{what}");
    assert!(!rig.server.sm_context_refs.keys().any(|(ue, _)| *ue == id));
    assert_eq!(held(rig, x.id), before, "{what}");
    rig.server.forget_ue(id);
}

/// D: an emergency registration on a new connection, without N26.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_emergency_registration_on_a_new_connection_has_its_own_record() {
    let _policy = crate::emergency::emergency_policy_test_guard().await;
    let mut rig = Rig::new().await;
    let x = registered(&mut rig, 601, At::Idle, &[5], 1);
    let d1 = as_x(&x, EMERGENCY);
    assert_emergency_service(&mut rig, &x, 3601, d1.clone(), "D1").await;
    assert_emergency_service(&mut rig, &x, 3604, as_suci(Y, EMERGENCY), "D4").await;

    for (n, method) in (3610u32..).zip([Aka, Eap]) {
        let y = supi_of(Y);
        let _ausf = Ausf::of(&rig, vec![method.starts(), method.confirms(Some(&y))]).await;
        let (id, ran) = rig.connect(ASSOC, n, d1.clone()).await;
        the_challenge(&mut rig, "D2");
        uplink(&mut rig.server, id, ran, &method.response()).await;
        let (nas, _) = answers(&mut rig);
        assert_eq!(nas[0][2..4], [message_type::REGISTRATION_REJECT, 90], "D2");
        assert!(!rig.server.ue_auth_state.contains(id), "D2");
        assert_eq!(held(&rig, x.id), x.before, "D2");
    }

    let _ausf = Ausf::of(&rig, vec![]).await;
    let (id, _) = rig.connect(ASSOC, 3620, with_a_wrong_mac(&x, &d1)).await;
    rig.server.settle_steps().await;
    let (nas, _) = answers(&mut rig);
    assert_eq!(nas[0][2..4], [message_type::REGISTRATION_REJECT, 90], "D3");
    assert!(!rig.server.ue_auth_state.contains(id), "D3");
    assert_eq!(held(&rig, x.id), x.before, "D3");
    assert_served(&mut rig, &x, 3630, 5, "after all").await;
}

/// Put the record of `x` on 5G-IA0.
fn on_ia0(rig: &mut Rig, x: &mut Subscriber) {
    rig.server.ue_auth_state.with_mut(x.id, |s| {
        s.amf_ue.selected_int_algorithm = 0;
        s.amf_ue.knas_int = [0; 16];
    });
    x.before = held(rig, x.id);
}

/// E1 to E4: under 5G-IA0 every message passes the check, so none of them moves the record
/// of a subscriber. The UE is made to register anew, and gets emergency service.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_under_ia0_does_not_move_a_subscribers_record() {
    let _policy = crate::emergency::emergency_policy_test_guard().await;
    let mut rig = Rig::new().await;
    let mut x = registered(&mut rig, 701, At::Idle, &[5], 1);
    on_ia0(&mut rig, &mut x);
    let ia0 = |nas: &[u8]| under_ia0(security_header::INTEGRITY_PROTECTED, 5, nas);

    for (n, reg) in (3701u32..).zip([INITIAL, MOBILITY_UPDATING]) {
        let _ausf = Ausf::of(&rig, vec![Aka.starts()]).await;
        let (id, _) = rig.connect(ASSOC, n, ia0(&as_x(&x, reg))).await;
        the_challenge(&mut rig, "E1");
        let s = rig.server.ue_auth_state.get(id).expect("its own record");
        assert!(s.amf_ue.supi.is_none() && !s.registered, "E1");
        assert_eq!(held(&rig, x.id), x.before, "E1");
        rig.server.forget_ue(id);
    }

    // A periodic update is for a UE the AMF knows: #9, and the UE registers anew.
    let periodic = ia0(&as_x(&x, PERIODIC_UPDATING));
    let (id, _) = rig.connect(ASSOC, 3710, periodic).await;
    let (nas, _) = answers(&mut rig);
    assert_eq!(nas[0][2..4], [message_type::REGISTRATION_REJECT, 9], "E1");
    assert!(!rig.server.ue_auth_state.contains(id), "E1");
    assert_eq!(held(&rig, x.id), x.before, "E1");

    let emergency = ia0(&as_x(&x, EMERGENCY));
    assert_emergency_service(&mut rig, &x, 3711, emergency.clone(), "E2").await;

    let (id, _) = rig
        .connect(ASSOC, 3712, ia0(&service_request_for(x.tmsi, &[])))
        .await;
    let (nas, _) = answers(&mut rig);
    assert_eq!(nas.len(), 1, "E3: {nas:02x?}");
    assert_eq!(nas[0][..4], [0x7E, 0, message_type::SERVICE_REJECT, 9]);
    assert!(!rig.server.ue_auth_state.contains(id), "E3");
    assert_eq!(held(&rig, x.id), x.before, "E3");
    assert_emergency_service(&mut rig, &x, 3713, emergency, "E3").await;

    // A switch-off, 3GPP access, with the 5G-GUTI of X.
    let guti = as_x(&x, INITIAL)[4..17].to_vec();
    let mut deregistration = vec![0x7E, 0, message_type::DEREGISTRATION_REQUEST_FROM_UE, 0x09];
    deregistration.extend_from_slice(&guti);
    assert!(deregistration_request_guti(&deregistration).is_some());
    let (id, _) = rig.connect(ASSOC, 3714, ia0(&deregistration)).await;
    assert!(!rig.server.ue_auth_state.contains(id), "E4");
    assert_eq!(held(&rig, x.id), x.before, "E4");
    assert_eq!(*rig.seen.lock().expect("seen"), Vec::<String>::new());
    rig.server.forget_ue(x.id);
}

/// E6: a UE registered for emergency services without an identity is known by nothing but
/// this context, and comes back under it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_without_an_identity_comes_back_under_ia0() {
    let mut rig = Rig::new().await;
    for (n, request) in (720u32..).zip(["registration", "service"]) {
        let mut x = registered(&mut rig, n, At::Idle, &[], 1);
        rig.server.ue_auth_state.with_mut(x.id, |s| {
            s.amf_ue.supi = None;
            s.amf_ue.unauthenticated_emergency = true;
            s.amf_ue.registration_type = EMERGENCY;
        });
        on_ia0(&mut rig, &mut x);
        let plain = match request {
            "service" => service_request_for(x.tmsi, &[]),
            _ => as_x(&x, MOBILITY_UPDATING),
        };
        let nas = under_ia0(security_header::INTEGRITY_PROTECTED, 5, &plain);
        let (id, _) = rig.connect(ASSOC, 3720 + n, nas).await;
        rig.server.settle_steps().await;
        assert!(!rig.server.ue_auth_state.contains(x.id), "{request}");
        let s = rig.server.ue_auth_state.get(id).expect(request);
        assert!(s.registered && !s.is_cm_idle(), "{request}");
        rig.server.forget_ue(id);
    }
}

/// F: an authentication ends at the AUSF where it began, also when another one is found by
/// then, or none (#3219).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_confirmation_goes_to_the_ausf_of_the_challenge() {
    let mut rig = Rig::new().await;
    let y = supi_of(Y);
    let mut n = 3800;
    for method in [Aka, Eap] {
        for what in ["F1", "F2", "F3"] {
            n += 1;
            let confirms = match what {
                "F3" => (500, Value::Null),
                _ => method.confirms(Some(&y)),
            };
            let first = Ausf::of(&rig, vec![method.starts(), confirms]).await;
            let (id, ran) = rig.connect(ASSOC, n, as_itself(Y)).await;
            the_challenge(&mut rig, what);
            assert_eq!(first.asked().len(), 1);
            let second = Ausf::of(&rig, vec![method.confirms(Some(&y))]).await;
            if what == "F2" {
                let nobody = super::unconfirmed_identity_tests::dead_port();
                std::env::set_var("AUSF_SBI_PORT", nobody.to_string());
            }
            uplink(&mut rig.server, id, ran, &method.response()).await;
            assert_eq!(first.asked().len(), 1, "{what}, {method:?}");
            assert_eq!(second.asked().len(), 0, "{what}, {method:?}");
            let (nas, _) = answers(&mut rig);
            assert_eq!(nas.len(), 1, "{what}, {method:?}: {nas:02x?}");
            let expected = match what {
                "F3" => message_type::REGISTRATION_REJECT,
                _ => message_type::SECURITY_MODE_COMMAND,
            };
            assert_eq!(kind(&nas[0]), expected, "{what}, {method:?}");
            rig.server.forget_ue(id);
        }
    }

    // F4: each round of EAP.
    let first = Ausf::of(&rig, vec![Eap.starts(), goes_on(8)]).await;
    let (id, ran) = rig.connect(ASSOC, 3810, as_itself(Y)).await;
    let second = Ausf::of(&rig, vec![]).await;
    uplink(&mut rig.server, id, ran, &Eap.response()).await;
    first.then(vec![Eap.confirms(Some(&y))]);
    uplink(&mut rig.server, id, ran, &eap_answer(&eap(2, 8, &DATA))).await;
    assert_eq!((first.asked().len(), second.asked().len()), (3, 0), "F4");
    rig.server.forget_ue(id);

    // F5: a resynchronisation is a new authentication.
    let first = Ausf::of(&rig, vec![Aka.starts()]).await;
    let (id, ran) = rig.connect(ASSOC, 3811, as_itself(Y)).await;
    let second = Ausf::of(&rig, vec![Aka.starts(), Aka.confirms(Some(&y))]).await;
    let mut resync = authentication_failure(21);
    resync.extend_from_slice(&[0x30, 14]);
    resync.extend_from_slice(&[0x5A; 14]);
    uplink(&mut rig.server, id, ran, &resync).await;
    let third = Ausf::of(&rig, vec![]).await;
    uplink(&mut rig.server, id, ran, &Aka.response()).await;
    let asked = [&first, &second, &third].map(|a| a.asked().len());
    assert_eq!(asked, [1, 2, 0], "F5");
    rig.server.forget_ue(id);
}

/// An AUTHENTICATION RESPONSE that no authentication waits for is discarded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_response_without_an_authentication_is_discarded() {
    let mut rig = Rig::new().await;
    let x = registered(&mut rig, 901, At::Connected, &[], 1);
    for method in [Aka, Eap] {
        let ausf = Ausf::of(&rig, vec![method.confirms(Some(X))]).await;
        let response = protected(&x, &method.response(), 5 + method as u32);
        uplink(&mut rig.server, x.id, x.ran, &response).await;
        assert_eq!(rig.sent(), vec![], "{method:?}");
        assert!(ausf.asked().is_empty(), "{method:?}");
        assert_eq!(held(&rig, x.id), x.before, "{method:?}");
    }
    rig.server.forget_ue(x.id);
}
