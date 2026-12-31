//! #4034: a UE that the AMF has as CM-CONNECTED comes back on a new NG connection. Its context
//! moves there, and the old connection is released (TS 23.501 §5.3.3.3.2, TS 38.413 §8.3.3.1).

use super::handler_tests::*;
use super::integrity_failure_tests::initial_ue_message;
use super::*;
use crate::gmm_build::registration_type::{
    EMERGENCY, INITIAL, MOBILITY_UPDATING, PERIODIC_UPDATING,
};
use crate::namf_server::{connected_reports_on_this_thread, idle_reports_on_this_thread};

const OLD_GNB: u64 = 40_341;
const OTHER_GNB: u64 = 40_342;
const OLD_RAN: u32 = 51;
const NEW_RAN: u32 = 61;
/// PSI 5 is asked for, PSI 6 is not, and both are active at the UE.
const SESSIONS: [u8; 8] = [0x40, 0x02, 1 << 5, 0x00, 0x50, 0x02, 3 << 5, 0x00];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Asks {
    Registration(u8),
    Service,
    Deregistration { switch_off: bool },
}

/// What the AMF sent, by association.
#[derive(Debug, Default)]
struct Out {
    /// UE CONTEXT RELEASE COMMANDs: association, AMF and RAN UE NGAP ID.
    releases: Vec<(u64, u64, Option<u32>)>,
    /// 5GMM message types of the DOWNLINK NAS TRANSPORTs, with association and AMF UE NGAP ID.
    nas: Vec<(u64, u64, u8)>,
    /// The PDU sessions of the INITIAL CONTEXT SETUP REQUESTs.
    set_up: Vec<u8>,
}

/// One AMF with a UE of its own at [`OLD_GNB`] that has PDU sessions 5 and 6.
struct Rig {
    server: NgapServer,
    calls: Arc<std::sync::Mutex<Vec<SmfCall>>>,
    _smf: nextgcore_sbi::server::SbiServer,
    port: u16,
    next: u64,
    /// AMF UE NGAP IDs, and the 5G-TMSI.
    old: u64,
    new: u64,
    tmsi: u32,
}

impl Rig {
    async fn start() -> Self {
        crate::context::amf_context_init(64, 1024, 4096);
        let (smf, port, calls) = activating_smf().await;
        let mut server = capturing_ngap_server().await;
        server.ue_auth_state = Arc::new(crate::ue_store::UeStore::new());
        for gnb in [OLD_GNB, OTHER_GNB] {
            super::seed_gnb_session(&server, gnb).await;
        }
        let (old, new, tmsi) = (0, 0, 0);
        Self {
            server,
            calls,
            _smf: smf,
            port,
            next: 4_034_000,
            old,
            new,
            tmsi,
        }
    }

    /// The next UE, CM-CONNECTED or CM-IDLE.
    fn ue(&mut self, is_idle: bool) {
        self.forget();
        self.next += 10;
        (self.old, self.new) = (self.next, self.next + 1);
        self.tmsi = self.next as u32;
        let mut ue = idle_ue_for_update(self.old, self.tmsi);
        (ue.association_id, ue.ran_ue_ngap_id) = (OLD_GNB, OLD_RAN);
        if !is_idle {
            ue.cm_idle = false;
            ue.reachability = None;
        }
        self.server.ue_auth_state.insert(self.old, ue);
        for psi in [5, 6] {
            hold_session(
                &mut self.server,
                self.old,
                psi,
                &format!("s-{psi}"),
                self.port,
            );
            if !is_idle {
                self.server.mark_up_active(self.old, psi);
            }
        }
        self.calls.lock().unwrap().clear();
    }

    fn forget(&mut self) {
        for ue in [self.old, self.new] {
            self.server.forget_ue(ue);
            forget_amf_sessions(ue);
        }
        self.server.outstanding_releases.clear();
        take_sent_ngap(&mut self.server);
    }

    /// The message of the UE, integrity protected under its context.
    fn message(&self, asks: Asks) -> Vec<u8> {
        let ue = self.server.ue_auth_state.get(self.old).expect("UE").amf_ue;
        let cleartext = match asks {
            Asks::Registration(which) => super::guti_registration_request(which, self.tmsi),
            Asks::Service => {
                let mut request = vec![0x7E, 0x00, 0x4C, 0x11, 0x00, 0x07, 0xF4, 0x55, 0x6A];
                request.extend_from_slice(&self.tmsi.to_be_bytes());
                request
            }
            Asks::Deregistration { switch_off } => {
                return protected_idle_deregistration(&ue, self.tmsi, switch_off, 5);
            }
        };
        let full = [&cleartext[..], &SESSIONS].concat();
        super::protected_initial_registration(&ue, &cleartext, &full, 5)
    }

    /// `nas` comes in an INITIAL UE MESSAGE of `gnb`.
    async fn comes(&mut self, gnb: u64, ran: u32, nas: Vec<u8>) {
        self.server.forced_amf_ue_ngap_id = Some(self.new);
        self.server
            .handle_initial_ue_message(gnb, &initial_ue_message(ran, nas))
            .await
            .expect("handled");
        self.server.forced_amf_ue_ngap_id = None;
        drive_sbi(&mut self.server).await;
    }

    fn sent(&mut self) -> Out {
        let mut out = Out::default();
        for (gnb, pdu) in take_sent_ngap(&mut self.server) {
            if let Some((ue, ran, _)) = decoded_release_command(&pdu) {
                out.releases.push((gnb, ue, ran));
            } else if let Some(setup) = decode_ics(&pdu) {
                assert_eq!(setup.amf_ue_ngap_id, self.new);
                out.set_up.extend(setup.items.iter().map(|item| item.psi));
            } else if let Sent::DownlinkNas {
                amf_ue_ngap_id: ue,
                nas_pdu,
                ..
            } = decode_sent(&pdu)
            {
                out.nas.push((gnb, ue, self.message_type(&nas_pdu)));
            }
        }
        out
    }

    /// The type of a 5GMM message to the UE.
    fn message_type(&self, nas: &[u8]) -> u8 {
        if nas[1] == security_header::PLAIN_NAS_MESSAGE {
            return nas[2];
        }
        let ue = super::idle_ue_with_security(self.old, self.tmsi).amf_ue;
        let mut plain = nas[7..].to_vec();
        nas_security::nas_encrypt(
            ue.selected_enc_algorithm,
            &ue.knas_enc,
            u32::from(nas[6]),
            ue.access_type,
            nas_security::direction::DOWNLINK,
            &mut plain,
        );
        plain[2]
    }

    /// What the SMF was told of session `psi`, in order.
    fn told(&self, psi: u8) -> Vec<String> {
        let calls = self.calls.lock().unwrap();
        let of_session = calls.iter().filter_map(|(uri, body)| {
            let what = uri.split(&format!("/sm-contexts/s-{psi}/")).nth(1)?;
            let state = body["upCnxState"].as_str();
            Some(state.unwrap_or(what).to_string())
        });
        of_session.collect()
    }

    /// A DEREGISTRATION REQUEST of the network with this 5GMM cause is unanswered.
    async fn is_being_deregistered(&mut self, cause: Option<GmmCause>) {
        self.server
            .send_network_initiated_deregistration(self.old, false, cause)
            .await
            .expect("sent");
        self.server.ue_auth_state.with_mut(self.old, |s| {
            s.retx.as_mut().expect("T3522 runs").retries = 2;
        });
        assert_eq!(self.sent().nas, [(OLD_GNB, self.old, 0x47)]);
    }

    fn timer(&self) -> Option<(NasProcTimer, u32)> {
        let state = self.server.ue_auth_state.get(self.new)?;
        state.retx.as_ref().map(|r| (r.timer, r.retries))
    }

    fn is_released(&self) -> [(u64, u64, Option<u32>); 1] {
        [(OLD_GNB, self.old, Some(OLD_RAN))]
    }
}

/// The locks of the global state that these tests change, and the GUAMI of the fixture.
macro_rules! alone {
    () => {
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        let _pcf = crate::test_support::SMF_ENV_LOCK.lock().await;
        let _paging_map = crate::context::PAGING_MAP_TEST_LOCK.lock().await;
        let _strategy = crate::test_support::PAGING_STRATEGY_LOCK.lock().await;
        crate::context::amf_context_init(64, 1024, 4096);
        let _guami = ServeFixtureGuami::install();
    };
}

/// The old connection is released where it was, and only if there is one. The sessions that the
/// UE does not ask for are deactivated. A late answer of the old gNB changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn the_old_connection_is_released_4034() {
    alone!();
    let mut rig = Rig::start().await;
    for asks in [
        Asks::Registration(MOBILITY_UPDATING),
        Asks::Registration(PERIODIC_UPDATING),
        Asks::Service,
    ] {
        for (is_idle, gnb, ran, is_released) in [
            (false, OLD_GNB, NEW_RAN, true),
            (false, OTHER_GNB, NEW_RAN, true),
            (false, OTHER_GNB, OLD_RAN, true),
            // The gNB has given the ID to the new connection: the old one is gone there.
            (false, OLD_GNB, OLD_RAN, false),
            (true, OLD_GNB, NEW_RAN, false),
            (true, OTHER_GNB, NEW_RAN, false),
        ] {
            let case = format!("{asks:?}, idle {is_idle}, {gnb}, {ran}");
            rig.ue(is_idle);
            let nas = rig.message(asks);
            let reports = || {
                (
                    idle_reports_on_this_thread(),
                    connected_reports_on_this_thread(),
                )
            };
            let (idle, connected) = reports();
            rig.comes(gnb, ran, nas).await;
            // A UE that was connected has not changed its CM state.
            assert_eq!(reports(), (idle, connected + u64::from(is_idle)), "{case}");
            let out = rig.sent();
            let releases: &[_] = if is_released { &rig.is_released() } else { &[] };
            assert_eq!(out.releases, releases, "{case}");
            assert_eq!(out.set_up, [5], "{case}");
            assert_eq!(rig.told(5).last().unwrap(), "ACTIVATING", "{case}");
            let left: &[&str] = if is_idle { &[] } else { &["DEACTIVATED"] };
            assert_eq!(rig.told(6), left, "{case}");
            let active = |psi| rig.server.up_active.contains(&(rig.new, psi));
            assert_eq!((active(5), active(6)), (true, false), "{case}");

            if is_released {
                let complete = release_complete_pdu(rig.old, Some(OLD_RAN));
                rig.server
                    .handle_ue_context_release_complete(OLD_GNB, &complete)
                    .await
                    .expect("handled");
                drive_sbi(&mut rig.server).await;
                assert_eq!(rig.told(5).last().unwrap(), "ACTIVATING", "{case}");
            }
            assert!(rig.server.outstanding_releases.is_empty(), "{case}");
            assert!(!rig.server.ue_auth_state.contains(rig.old), "{case}");
            let state = rig.server.ue_auth_state.get(rig.new).expect("the UE");
            assert!(state.registered && !state.cm_idle, "{case}");
            assert!(state.reachability.is_none(), "{case}");
            assert_eq!((state.association_id, state.ran_ue_ngap_id), (gnb, ran));
            assert_eq!(state.amf_ue.ul_count, 5, "{case}");
        }
    }
    rig.forget();
}

/// The old gNB is gone, or does not answer: the UE is served all the same, and stays connected
/// when the AMF has waited long enough for the answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn a_gnb_that_is_gone_does_not_hold_the_ue_4034() {
    alone!();
    let mut rig = Rig::start().await;
    for is_gone in [true, false] {
        for asks in [Asks::Registration(MOBILITY_UPDATING), Asks::Service] {
            rig.ue(false);
            if is_gone {
                rig.server.sessions.write().await.remove(&OLD_GNB);
            } else {
                super::seed_gnb_session(&rig.server, OLD_GNB).await;
            }
            let nas = rig.message(asks);
            rig.comes(OTHER_GNB, NEW_RAN, nas).await;
            assert_eq!(rig.sent().set_up, [5], "{asks:?}");
            for release in rig.server.outstanding_releases.values_mut() {
                release.deadline = Instant::now();
            }
            rig.server.process_release_guards().await;
            drive_sbi(&mut rig.server).await;
            assert!(rig.server.outstanding_releases.is_empty());
            let state = rig.server.ue_auth_state.get(rig.new).expect("the UE");
            assert!(state.registered && !state.cm_idle && state.reachability.is_none());
            assert_eq!(rig.told(5).last().unwrap(), "ACTIVATING", "{asks:?}");
        }
    }
    rig.forget();
}

/// A message that fails the integrity check changes nothing of the UE and its connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn an_unverified_message_leaves_the_connection_4034() {
    alone!();
    let mut rig = Rig::start().await;
    for asks in [
        Asks::Registration(MOBILITY_UPDATING),
        Asks::Service,
        Asks::Deregistration { switch_off: true },
    ] {
        rig.ue(false);
        let mut nas = rig.message(asks);
        nas[2] ^= 0xFF;
        rig.comes(OTHER_GNB, NEW_RAN, nas).await;
        let state = rig.server.ue_auth_state.get(rig.old).expect("the UE");
        assert!(state.registered && !state.cm_idle, "{asks:?}");
        assert_eq!(state.amf_ue.ul_count, 4, "{asks:?}");
        assert!(rig.server.up_active.contains(&(rig.old, 5)), "{asks:?}");
        assert!(rig.told(5).is_empty() && rig.told(6).is_empty(), "{asks:?}");
        let old = (OLD_GNB, rig.old);
        let releases = rig.sent().releases;
        assert!(releases.iter().all(|r| (r.0, r.1) != old), "{asks:?}");
    }
    rig.forget();
}

/// What ran on the old connection ends with it: a handover in preparation, a procedure that
/// waits for the UE, and an establishment that waits for the SMF.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn what_ran_on_the_old_connection_ends_4034() {
    alone!();
    let mut rig = Rig::start().await;
    for asks in [Asks::Registration(MOBILITY_UPDATING), Asks::Service] {
        rig.ue(false);
        rig.server
            .handover_target_assoc
            .insert(rig.old, (OTHER_GNB, 77));
        rig.server.ue_auth_state.with_mut(rig.old, |s| {
            s.retx = super::connection_end_tests::retransmitting(NasProcTimer::T3555);
        });
        rig.server.ul_request_types.insert((rig.old, 7), 1);
        let nas = rig.message(asks);
        rig.comes(OLD_GNB, NEW_RAN, nas).await;
        let target = (OTHER_GNB, rig.old, Some(77));
        let [old] = rig.is_released();
        assert_eq!(rig.sent().releases, [target, old], "{asks:?}");
        assert!(rig.server.handover_target_assoc.is_empty(), "{asks:?}");
        assert!(rig.server.ul_request_types.is_empty(), "{asks:?}");
        assert_ne!(rig.timer().map(|t| t.0), Some(NasProcTimer::T3555));
    }
    rig.forget();
}

/// TS 24.501 §5.5.2.3.5 e), f): a de-registration by the network goes on when the UE asks for
/// service, or for an update and was not sent away for this place only. The UE gets the request
/// on its new connection, and the schedule of T3522 stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn a_deregistration_goes_on_on_the_new_connection_4034() {
    alone!();
    let mut rig = Rig::start().await;
    for (asks, cause) in [
        (Asks::Service, None),
        (Asks::Service, Some(GmmCause::PlmnNotAllowed)),
        (Asks::Registration(MOBILITY_UPDATING), None),
        (Asks::Registration(PERIODIC_UPDATING), None),
        (
            Asks::Registration(MOBILITY_UPDATING),
            Some(GmmCause::IllegalUe),
        ),
    ] {
        let case = format!("{asks:?}, {cause:?}");
        rig.ue(false);
        rig.is_being_deregistered(cause).await;
        let deadline = |rig: &Rig, ue| {
            let state = rig.server.ue_auth_state.get(ue).expect("UE");
            state.retx.as_ref().expect("T3522").deadline
        };
        let ends = deadline(&rig, rig.old);
        let nas = rig.message(asks);
        rig.comes(OTHER_GNB, NEW_RAN, nas).await;
        let out = rig.sent();
        assert_eq!(out.releases, rig.is_released(), "{case}");
        assert_eq!(out.nas, [(OTHER_GNB, rig.new, 0x47)], "{case}");
        assert!(out.set_up.is_empty(), "{case}: it is not served");
        assert_eq!(rig.timer(), Some((NasProcTimer::T3522, 2)), "{case}");
        assert_eq!(deadline(&rig, rig.new), ends, "{case}");

        // Its DEREGISTRATION ACCEPT, or none at the last expiry, ends it.
        let pending = |s: &mut UeNasContext| s.network_deregistration_pending;
        assert_eq!(
            rig.server.ue_auth_state.with_mut(rig.new, pending),
            Some(true)
        );
        let ue = rig.new;
        rig.server
            .finish_deregistration(OTHER_GNB, ue, NEW_RAN)
            .await
            .expect("ended");
        drive_sbi(&mut rig.server).await;
        assert_eq!(rig.told(5).last().unwrap(), "release", "{case}");
        assert!(!rig.server.ue_auth_state.contains(rig.new), "{case}");
    }
    rig.forget();
}

/// TS 24.501 §5.5.2.3.5 e): after a cause that is for this place only, the update is served.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn an_update_ends_a_deregistration_for_this_place_4034() {
    alone!();
    let mut rig = Rig::start().await;
    rig.ue(false);
    rig.is_being_deregistered(Some(GmmCause::PlmnNotAllowed))
        .await;
    let nas = rig.message(Asks::Registration(MOBILITY_UPDATING));
    rig.comes(OTHER_GNB, NEW_RAN, nas).await;
    let out = rig.sent();
    assert_eq!(out.releases, rig.is_released());
    assert_eq!((out.nas, out.set_up), (vec![], vec![5]));
    assert_ne!(rig.timer().map(|t| t.0), Some(NasProcTimer::T3522));
    let state = rig.server.ue_auth_state.get(rig.new).expect("the UE");
    assert!(state.registered && !state.network_deregistration_pending);
    drop(state);

    let repeats = |cause: Option<u8>| {
        let mut plain = vec![0x7E, 0x00, 0x47, 0x01];
        plain.extend(cause.into_iter().flat_map(|cause| [0x58, cause]));
        let sht = security_header::INTEGRITY_PROTECTED_AND_CIPHERED;
        let mut retx = super::connection_end_tests::retransmitting(NasProcTimer::T3522).unwrap();
        retx.nas = RetxNas::Protected { plain, sht };
        retx
    };
    let update = InitialAsks::Registration(MOBILITY_UPDATING);
    let ends: Vec<u8> = (0..=255)
        .filter(|cause| !deregistration_goes_on(&repeats(Some(*cause)), update))
        .collect();
    assert_eq!(ends, [11, 12, 13, 15, 62, 74, 75, 78]);
    assert!(deregistration_goes_on(&repeats(None), update));
    rig.forget();
}

/// TS 24.501 §5.5.2.3.5 d): an initial or emergency registration ends the de-registration. The
/// sessions are released first, and the UE is not turned away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn an_initial_registration_ends_a_deregistration_4034() {
    alone!();
    let mut rig = Rig::start().await;
    for which in [INITIAL, EMERGENCY] {
        rig.ue(false);
        rig.is_being_deregistered(None).await;
        let nas = rig.message(Asks::Registration(which));
        rig.comes(OTHER_GNB, NEW_RAN, nas).await;
        let out = rig.sent();
        assert_eq!(out.releases, rig.is_released(), "{which}");
        for refused in [0x47, message_type::REGISTRATION_REJECT] {
            assert!(!out.nas.iter().any(|m| m.2 == refused), "{which}: {out:?}");
        }
        for psi in [5, 6] {
            assert_eq!(rig.told(psi).last().unwrap(), "release", "{which}");
        }
        assert_eq!(rig.server.held_session_count(rig.new), 0, "{which}");
        assert_ne!(rig.timer().map(|t| t.0), Some(NasProcTimer::T3522));
        let state = rig.server.ue_auth_state.get(rig.new).expect("the UE");
        assert!(!state.network_deregistration_pending, "{which}");
    }
    rig.forget();
}

/// TS 24.501 §5.5.2.3.5 c), and without a de-registration by the network: the UE is
/// de-registered, gets the ACCEPT on its new connection, and both connections are released.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn a_deregistration_of_the_ue_releases_both_connections_4034() {
    alone!();
    let mut rig = Rig::start().await;
    for (is_idle, both) in [(false, false), (false, true), (true, false)] {
        for switch_off in [false, true] {
            let case = format!("idle {is_idle}, both {both}, switch-off {switch_off}");
            rig.ue(is_idle);
            if both {
                rig.is_being_deregistered(None).await;
            }
            let nas = rig.message(Asks::Deregistration { switch_off });
            rig.comes(OTHER_GNB, NEW_RAN, nas).await;
            let out = rig.sent();
            let new = (OTHER_GNB, rig.new, Some(NEW_RAN));
            let [old] = rig.is_released();
            let released = if is_idle { vec![new] } else { vec![old, new] };
            assert_eq!(out.releases, released, "{case}");
            let accept = (
                OTHER_GNB,
                rig.new,
                message_type::DEREGISTRATION_ACCEPT_FROM_UE,
            );
            let accepts = if switch_off { vec![] } else { vec![accept] };
            assert_eq!(out.nas, accepts, "{case}");
            for ue in [rig.old, rig.new] {
                assert!(!rig.server.ue_auth_state.contains(ue), "{case}");
            }
            assert_eq!(rig.told(5).last().unwrap(), "release", "{case}");
        }
    }
    rig.forget();
}

/// An authentication that runs on the old connection ends with it, and the context of before is
/// back. When that has other keys, as the authentication had succeeded, the message is not
/// verified any more: the UE is CM-IDLE, and supervised as such.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn an_authentication_on_the_old_connection_is_undone_4034() {
    alone!();
    let mut rig = Rig::start().await;
    for asks in [Asks::Registration(MOBILITY_UPDATING), Asks::Service] {
        for has_other_keys in [false, true] {
            let case = format!("{asks:?}, other keys {has_other_keys}");
            rig.ue(false);
            rig.server.ue_auth_state.with_mut(rig.old, |s| {
                let mut context = s.clone();
                if has_other_keys {
                    context.amf_ue.kamf = [0x34; 32];
                }
                s.reauth_rollback = Some(Box::new(ReauthRollback {
                    context,
                    emergency: None,
                    requested_capability_id: None,
                    authenticated: has_other_keys,
                }));
            });
            let nas = rig.message(asks);
            rig.comes(OTHER_GNB, NEW_RAN, nas).await;
            let out = rig.sent();
            assert_eq!(out.releases[0], rig.is_released()[0], "{case}");
            if has_other_keys {
                assert!(out.set_up.is_empty(), "{case}");
                let state = rig.server.ue_auth_state.get(rig.old).expect("the UE");
                assert!(state.cm_idle, "{case}: idle");
                assert!(state.reachability.is_some(), "{case}: supervised");
            } else {
                assert_eq!(out.set_up, [5], "{case}");
                let state = rig.server.ue_auth_state.get(rig.new).expect("the UE");
                assert_eq!(state.amf_ue.ul_count, 5, "{case}");
                assert!(state.reauth_rollback.is_none(), "{case}");
            }
        }
    }
    rig.forget();
}
