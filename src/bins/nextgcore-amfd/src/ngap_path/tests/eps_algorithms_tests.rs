//! #3717, TS 33.501 §6.7.2, TS 24.501 §5.4.2.4: with N26 a UE with S1 mode gets its EPS NAS
//! algorithms, and the MME gets the same ones.

use super::as_rekeying_tests::{connected_ue, rig, sent_keys, Rig};
use super::handler_tests::ASSOC;
use super::integrity_failure_tests::{
    authentication_response, downlink_nas, kgnb_from, local_guti_registration_request,
    protect_uplink, uplink,
};
use super::*;
use crate::context::EpsNasAlgorithms;
use crate::gmm_build::registration_type::{INITIAL, MOBILITY_UPDATING, PERIODIC_UPDATING};
use nextgcore_nas::fiveg::message::{parse_5gmm_message, FiveGmmMessage, SecurityModeCommand};
use security_header::{
    INTEGRITY_PROTECTED, INTEGRITY_PROTECTED_AND_CIPHERED,
    INTEGRITY_PROTECTED_AND_CIPHERED_WITH_NEW_5G_NAS_SECURITY_CONTEXT as COMPLETE_TYPE,
    INTEGRITY_PROTECTED_WITH_NEW_5G_NAS_SECURITY_CONTEXT as COMMAND_TYPE,
};

/// S1 mode, and EEA0 to EEA2 with EIA1 and EIA2.
const S1_IES: &[u8] = &[0x10, 0x01, 0x01, 0x17, 0x02, 0xE0, 0x60];
const EIA2_EEA2: Option<EpsNasAlgorithms> = Some(EpsNasAlgorithms {
    integrity: 2,
    ciphering: 2,
});

struct N26;

impl N26 {
    fn on() -> Self {
        crate::n26_path::set_for_test(true);
        Self
    }
}

impl Drop for N26 {
    fn drop(&mut self) {
        crate::n26_path::set_for_test(false);
    }
}

struct Ue {
    id: u64,
    ran: u32,
    tmsi: u32,
}

impl Ue {
    fn state(&self, rig: &Rig) -> UeNasContext {
        rig.server.ue_auth_state.get(self.id).expect("UE")
    }

    async fn sends(&self, rig: &mut Rig, plain: &[u8], sht: u8, count: u32) {
        let nas = protect_uplink(&self.state(rig).amf_ue, plain, sht, count);
        uplink(&mut rig.server, self.id, self.ran, &nas).await;
    }

    fn request(&self, kind: u8, ies: &[u8]) -> Vec<u8> {
        [&local_guti_registration_request(kind, self.tmsi)[..], ies].concat()
    }

    /// It registers with these IEs in the clear and is authenticated: the command for that.
    async fn authenticates(&self, rig: &mut Rig, ies: &[u8]) -> SecurityModeCommand {
        let first = self.state(rig).amf_ue.ul_count + 1;
        let request = self.request(INITIAL, ies);
        self.sends(rig, &request, INTEGRITY_PROTECTED, first).await;
        assert_eq!(downlink_nas(&mut rig.server).len(), 1);
        let response = authentication_response();
        self.sends(rig, &response, INTEGRITY_PROTECTED, first + 1)
            .await;
        self.command(rig, 0)
    }

    /// The only message sent: a SECURITY MODE COMMAND at this downlink NAS COUNT.
    fn command(&self, rig: &mut Rig, count: u32) -> SecurityModeCommand {
        let sent = downlink_nas(&mut rig.server);
        let [nas] = &sent[..] else {
            panic!("one message: {sent:02x?}");
        };
        let ue = self.state(rig).amf_ue;
        assert_eq!((nas[1], u32::from(nas[6])), (COMMAND_TYPE, count & 0xFF));
        let mac = nas_security::nas_mac_calculate(
            ue.selected_int_algorithm,
            &ue.knas_int,
            count,
            ue.access_type,
            nas_security::direction::DOWNLINK,
            &nas[6..],
        );
        assert_eq!(nas[2..6], mac, "of COUNT {count}");
        let message = parse_5gmm_message(&mut bytes::Bytes::copy_from_slice(&nas[7..]));
        match message.expect("readable") {
            FiveGmmMessage::SecurityModeCommand(command) => command,
            other => panic!("{other:?}"),
        }
    }

    /// A SECURITY MODE COMPLETE with the whole registration request, or without any IE.
    async fn completes(&self, rig: &mut Rig, count: u32, request: Option<&[u8]>) {
        let mut plain = vec![0x7E, 0x00, message_type::SECURITY_MODE_COMPLETE];
        if let Some(ies) = request {
            let request = self.request(INITIAL, ies);
            plain.extend([0x71, 0, request.len() as u8]);
            plain.extend(request);
        }
        self.sends(rig, &plain, COMPLETE_TYPE, count).await;
    }

    fn algorithms(&self, rig: &Rig) -> Option<EpsNasAlgorithms> {
        self.state(rig).amf_ue.eps_nas_algorithms
    }

    fn waits(&self, rig: &Rig) -> bool {
        self.state(rig).eps_algorithms.second_runs()
    }
}

fn has_eps_ies(command: &SecurityModeCommand) -> bool {
    let algorithms = command.selected_eps_nas_security_algorithms.is_some();
    let capability = command.replayed_s1_ue_security_capabilities.is_some();
    assert_eq!(algorithms, capability, "TS 24.501 §8.2.25.8");
    algorithms
}

fn is_for_eia2_eea2(command: &SecurityModeCommand) {
    let algorithms = command.selected_eps_nas_security_algorithms.as_ref();
    let algorithms = algorithms.expect("EPS algorithms");
    assert_eq!((algorithms.integrity, algorithms.ciphering), (2, 2));
    let capability = command.replayed_s1_ue_security_capabilities.as_deref();
    assert_eq!(capability, Some(&S1_IES[5..]), "as the UE sent it");
}

fn ue_on(rig: &mut Rig, n: u32) -> Ue {
    let ue = Ue {
        id: 37_170_000 + u64::from(n),
        ran: 3_717_000 + n,
        tmsi: 0x3717_0000 + n,
    };
    connected_ue(&mut rig.server, ue.id, ue.ran, ue.tmsi);
    ue
}

/// The UE says in the SECURITY MODE COMPLETE that it has S1 mode, so another control follows, under
/// the same keys: its COUNTs go on. The gNB gets one key only, of the second COMPLETE.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_with_s1_mode_gets_its_eps_algorithms_in_a_second_control_3717() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (mut rig, _n26) = (rig().await, N26::on());
    let _guamis = super::serve_only_local_guami();
    let ue = ue_on(&mut rig, 1);

    let first = ue.authenticates(&mut rig, &[]).await;
    assert!(!has_eps_ies(&first), "not known yet");
    ue.completes(&mut rig, 0, Some(S1_IES)).await;
    let second = ue.command(&mut rig, 1);
    is_for_eia2_eea2(&second);
    assert_eq!(second.ngksi, first.ngksi);
    assert_eq!(second.imeisv_request, None);
    assert_eq!(second.additional_5g_security_information, None);
    assert!(ue.waits(&rig) && ue.algorithms(&rig).is_none(), "no answer");

    ue.completes(&mut rig, 1, None).await;
    assert_eq!(ue.algorithms(&rig), EIA2_EEA2);
    let state = ue.state(&rig);
    assert_eq!(state.smc_complete_ul_count, Some(1));
    let key = kgnb_from(&state.amf_ue.kamf, 1).to_vec();
    assert_eq!(
        sent_keys(&mut rig.server, ue.id),
        [(ASSOC, Some(key), true)]
    );
}

/// A copy of the first command that the UE answers late, and a replay, do not count as the answer
/// to the second one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_to_the_first_command_does_not_end_the_second_control_3717() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (mut rig, _n26) = (rig().await, N26::on());
    let _guamis = super::serve_only_local_guami();
    let ue = ue_on(&mut rig, 2);

    ue.authenticates(&mut rig, &[]).await;
    rig.server.ue_auth_state.with_mut(ue.id, |s| {
        s.retx.as_mut().expect("T3560").retries = 1;
    });
    ue.completes(&mut rig, 0, Some(S1_IES)).await;
    ue.command(&mut rig, 1);
    ue.completes(&mut rig, 0, None).await;
    assert!(ue.waits(&rig), "a replay");
    ue.completes(&mut rig, 1, Some(S1_IES)).await;
    assert!(ue.waits(&rig) && ue.algorithms(&rig).is_none(), "late");
    assert!(sent_keys(&mut rig.server, ue.id).is_empty());

    // Only one copy was sent, so the next one answers the second command, whatever it has.
    ue.completes(&mut rig, 2, Some(S1_IES)).await;
    assert_eq!(ue.algorithms(&rig), EIA2_EEA2);
    let key = kgnb_from(&ue.state(&rig).amf_ue.kamf, 2).to_vec();
    assert_eq!(
        sent_keys(&mut rig.server, ue.id),
        [(ASSOC, Some(key), true)]
    );

    // One more has nothing to answer.
    let before = ue.state(&rig).smc_complete_ul_count;
    ue.completes(&mut rig, 3, None).await;
    assert_eq!(ue.state(&rig).smc_complete_ul_count, before);
}

/// The request before the command was read whole under a security context: one command is enough.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_command_is_enough_when_the_request_was_protected_3717() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (mut rig, _n26) = (rig().await, N26::on());
    let _guamis = super::serve_only_local_guami();
    let ue = ue_on(&mut rig, 3);

    let command = ue.authenticates(&mut rig, S1_IES).await;
    is_for_eia2_eea2(&command);
    assert_eq!(command.imeisv_request, Some(1));
    assert_eq!(ue.algorithms(&rig), None, "no answer yet");
    ue.completes(&mut rig, 0, Some(S1_IES)).await;
    assert_eq!(ue.algorithms(&rig), EIA2_EEA2);
    assert!(!ue.waits(&rig));
    let key = kgnb_from(&ue.state(&rig).amf_ue.kamf, 0).to_vec();
    assert_eq!(
        sent_keys(&mut rig.server, ue.id),
        [(ASSOC, Some(key), true)]
    );
}

/// What a request says that fails its check does not count: the UE says it again under the new
/// security context.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unverified_request_proves_no_capability_3717() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (mut rig, _n26) = (rig().await, N26::on());
    let _guamis = super::serve_only_local_guami();
    let ue = ue_on(&mut rig, 4);
    rig.server.ue_auth_state.with_mut(ue.id, |s| {
        s.secure_exchange = false;
    });
    let request = ue.request(MOBILITY_UPDATING, S1_IES);
    let count = ue.state(&rig).amf_ue.ul_count + 1;
    let mut nas = protect_uplink(&ue.state(&rig).amf_ue, &request, INTEGRITY_PROTECTED, count);
    nas[2] ^= 1;
    uplink(&mut rig.server, ue.id, ue.ran, &nas).await;
    assert_eq!(downlink_nas(&mut rig.server).len(), 1);
    let response = authentication_response();
    ue.sends(&mut rig, &response, INTEGRITY_PROTECTED, count + 1)
        .await;
    assert!(!has_eps_ies(&ue.command(&mut rig, 0)));
    ue.completes(&mut rig, 0, Some(S1_IES)).await;
    is_for_eia2_eea2(&ue.command(&mut rig, 1));
}

/// Without N26, without S1 mode, without the S1 capability or an EIA in common there is no second
/// control, and the registration goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_that_needs_no_eps_algorithms_gets_one_control_3717() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let mut rig = rig().await;
    let _guamis = super::serve_only_local_guami();
    let cases: [(bool, &[u8]); 4] = [
        (false, S1_IES),
        (true, &[0x10, 0x01, 0x00, 0x17, 0x02, 0xE0, 0x60]),
        (true, &[0x10, 0x01, 0x01]),
        (true, &[0x10, 0x01, 0x01, 0x17, 0x02, 0xE0, 0x80]),
    ];
    for (n, (n26, ies)) in (10..).zip(cases) {
        let _n26 = n26.then(N26::on);
        let ue = ue_on(&mut rig, n);
        assert!(!has_eps_ies(&ue.authenticates(&mut rig, &[]).await));
        ue.completes(&mut rig, 0, Some(ies)).await;
        assert!(!ue.waits(&rig), "case {n}");
        assert_eq!(ue.algorithms(&rig), None, "case {n}");
        assert_eq!(sent_keys(&mut rig.server, ue.id).len(), 1, "case {n}");
    }
}

/// T3560 of the UE runs out: the command goes again, or the control is over (`last`).
async fn t3560_runs_out(rig: &mut Rig, ue: &Ue, last: bool) {
    rig.server.ue_auth_state.with_mut(ue.id, |s| {
        let retx = s.retx.as_mut().expect("a timer");
        assert_eq!(retx.timer, NasProcTimer::T3560);
        if last {
            retx.retries = 100;
        }
        retx.deadline = Instant::now() - Duration::from_secs(1);
    });
    rig.server.process_nas_timers().await.expect("timers");
    super::handler_tests::keep_sent_to(&mut rig.server, ue.id);
}

const REJECT: [u8; 4] = [0x7E, 0x00, message_type::SECURITY_MODE_REJECT, 24];

/// How the second control ends without the answer.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Fails {
    Rejected,
    Silent,
    /// T3510 of the UE runs out before the last command, and it registers again.
    RegistersAgain,
}

/// TS 24.501 §5.4.2.5, §5.4.2.7 b): the UE rejects the second command, or never answers it. The
/// UE stays registered with the security context in use, nothing counts as given, and the next
/// registration has no second control. The command that is due anyway has the algorithms, and an
/// answer to it ends the pause.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_control_that_fails_is_not_repeated_3717() {
    let _sweep = crate::context::REACHABILITY_SWEEP_TEST_LOCK.lock().await;
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let _n26 = N26::on();
    let _guamis = super::serve_only_local_guami();
    for (n, how) in (20..).zip([Fails::Rejected, Fails::Silent, Fails::RegistersAgain]) {
        // The AUSF names one subscriber for all UEs, and the AMF remembers it.
        let mut rig = rig().await;
        let ue = ue_on(&mut rig, n);
        ue.authenticates(&mut rig, &[]).await;
        ue.completes(&mut rig, 0, Some(S1_IES)).await;
        ue.command(&mut rig, 1);
        let kamf = ue.state(&rig).amf_ue.kamf;
        match how {
            Fails::Rejected => {
                let sht = INTEGRITY_PROTECTED_AND_CIPHERED;
                ue.sends(&mut rig, &REJECT, sht, 1).await;
            }
            Fails::Silent | Fails::RegistersAgain => {
                t3560_runs_out(&mut rig, &ue, false).await;
                ue.command(&mut rig, 2);
                if how == Fails::Silent {
                    t3560_runs_out(&mut rig, &ue, true).await;
                }
            }
        }
        if how != Fails::RegistersAgain {
            let state = ue.state(&rig);
            assert!(state.registered && state.amf_ue.security_context_available);
            assert_eq!(state.amf_ue.kamf, kamf, "{how:?}");
            assert!(state.amf_ue.dl_count >= 2, "the COUNTs go on");
            assert!(state.amf_ue.eps_nas_algorithms.is_none() && state.retx.is_none());
            assert!(!ue.waits(&rig));
            assert!(sent_keys(&mut rig.server, ue.id).is_empty());
            connected_ue(&mut rig.server, ue.id, ue.ran, ue.tmsi);
        }

        // Nothing is known when the command is sent, and no other one follows.
        assert!(!has_eps_ies(&ue.authenticates(&mut rig, &[]).await));
        ue.completes(&mut rig, 0, Some(S1_IES)).await;
        assert!(!ue.waits(&rig), "{how:?}");
        assert_eq!(ue.algorithms(&rig), None);
        assert_eq!(sent_keys(&mut rig.server, ue.id).len(), 1);

        connected_ue(&mut rig.server, ue.id, ue.ran, ue.tmsi);
        is_for_eia2_eea2(&ue.authenticates(&mut rig, S1_IES).await);
        ue.completes(&mut rig, 0, Some(S1_IES)).await;
        assert_eq!(ue.algorithms(&rig), EIA2_EEA2, "{how:?}");
        sent_keys(&mut rig.server, ue.id);
        connected_ue(&mut rig.server, ue.id, ue.ran, ue.tmsi);
        ue.authenticates(&mut rig, &[]).await;
        ue.completes(&mut rig, 0, Some(S1_IES)).await;
        assert!(ue.waits(&rig), "the pause is over");
    }
}

/// A UE that rejects the command for its 5G NAS security context with the algorithms in it gets
/// the next one without. One that only does not answer it, once, does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rejected_first_command_is_sent_without_the_algorithms_3717() {
    let _sweep = crate::context::REACHABILITY_SWEEP_TEST_LOCK.lock().await;
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (mut rig, _n26) = (rig().await, N26::on());
    let _guamis = super::serve_only_local_guami();
    let ue = ue_on(&mut rig, 25);
    is_for_eia2_eea2(&ue.authenticates(&mut rig, S1_IES).await);
    t3560_runs_out(&mut rig, &ue, false).await;
    is_for_eia2_eea2(&ue.command(&mut rig, 1));
    connected_ue(&mut rig.server, ue.id, ue.ran, ue.tmsi);
    let before = ue.state(&rig).amf_ue;
    is_for_eia2_eea2(&ue.authenticates(&mut rig, S1_IES).await);

    // §5.4.2.5: under the security context of before.
    let count = before.ul_count + 3;
    let reject = protect_uplink(&before, &REJECT, INTEGRITY_PROTECTED_AND_CIPHERED, count);
    uplink(&mut rig.server, ue.id, ue.ran, &reject).await;
    // The initial registration ended the 5GMM context of before (§5.5.1.2.8 f)).
    assert!(rig.server.ue_auth_state.get(ue.id).is_none());
    connected_ue(&mut rig.server, ue.id, ue.ran, ue.tmsi);
    assert!(!has_eps_ies(&ue.authenticates(&mut rig, S1_IES).await));
    ue.completes(&mut rig, 0, Some(S1_IES)).await;
    assert!(!ue.waits(&rig) && ue.algorithms(&rig).is_none());
}

/// The first command is lost on the way. The next one is the same message, and the answer to it is
/// as good: the UE has the algorithms, and there is no pause.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_to_a_retransmission_ends_the_pause_3717() {
    let _sweep = crate::context::REACHABILITY_SWEEP_TEST_LOCK.lock().await;
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (mut rig, _n26) = (rig().await, N26::on());
    let _guamis = super::serve_only_local_guami();
    let ue = ue_on(&mut rig, 27);
    ue.authenticates(&mut rig, &[]).await;
    ue.completes(&mut rig, 0, Some(S1_IES)).await;
    let sent = ue.command(&mut rig, 1);
    for count in [2, 3] {
        t3560_runs_out(&mut rig, &ue, false).await;
        assert_eq!(ue.command(&mut rig, count), sent, "the same message");
    }
    assert_eq!(rig.server.eps_algorithms_refused.len(), 1);
    ue.completes(&mut rig, 1, None).await;
    assert_eq!(ue.algorithms(&rig), EIA2_EEA2);
    assert_eq!(rig.server.eps_algorithms_refused.len(), 0);
    assert_eq!(sent_keys(&mut rig.server, ue.id).len(), 1);
}

/// A UE that was not registered and does not answer the second command is forgotten with its
/// registration (TS 24.501 §5.4.2.7 b)). It registers at the next attempt.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_ue_that_does_not_answer_registers_at_the_next_attempt_3717() {
    let _sweep = crate::context::REACHABILITY_SWEEP_TEST_LOCK.lock().await;
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (mut rig, _n26) = (rig().await, N26::on());
    let _guamis = super::serve_only_local_guami();
    let ue = ue_on(&mut rig, 28);
    let not_registered = |s: &mut UeNasContext| s.registered = false;
    rig.server.ue_auth_state.with_mut(ue.id, not_registered);
    ue.authenticates(&mut rig, &[]).await;
    ue.completes(&mut rig, 0, Some(S1_IES)).await;
    assert!(ue.waits(&rig));
    t3560_runs_out(&mut rig, &ue, false).await;
    t3560_runs_out(&mut rig, &ue, true).await;
    assert!(rig.server.ue_auth_state.get(ue.id).is_none());
    take_sent_ngap(&mut rig.server);

    connected_ue(&mut rig.server, ue.id, ue.ran, ue.tmsi);
    rig.server.ue_auth_state.with_mut(ue.id, not_registered);
    ue.authenticates(&mut rig, &[]).await;
    ue.completes(&mut rig, 0, Some(S1_IES)).await;
    assert!(!ue.waits(&rig));
    let timer = ue.state(&rig).retx.map(|retx| retx.timer);
    assert_ne!(timer, Some(NasProcTimer::T3560));
    assert_eq!(sent_keys(&mut rig.server, ue.id).len(), 1, "it goes on");
}

/// A second command that waits for an N2 procedure until its time runs out was not sent: the UE
/// did not refuse anything.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_command_that_was_never_sent_sets_no_pause_3717() {
    let _sweep = crate::context::REACHABILITY_SWEEP_TEST_LOCK.lock().await;
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (mut rig, _n26) = (rig().await, N26::on());
    let _guamis = super::serve_only_local_guami();
    let ue = ue_on(&mut rig, 29);
    ue.authenticates(&mut rig, &[]).await;
    rig.server.ue_auth_state.with_mut(ue.id, |s| {
        s.initial_context_setup_request_sent = true;
        s.initial_context_setup_response_received = false;
    });
    ue.completes(&mut rig, 0, Some(S1_IES)).await;
    let state = ue.state(&rig);
    assert!(state.eps_algorithms.second_runs());
    assert!(state.retx.expect("a timer").ngap_pdu.is_empty(), "it waits");
    t3560_runs_out(&mut rig, &ue, false).await;
    assert_eq!(rig.server.eps_algorithms_refused.len(), 0);
}

/// An unauthenticated emergency registration sets no pause for the subscriber that it names.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_an_authenticated_ue_sets_the_pause_3717() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (mut rig, _n26) = (rig().await, N26::on());
    let _guamis = super::serve_only_local_guami();
    let ue = ue_on(&mut rig, 26);
    ue.authenticates(&mut rig, &[]).await;
    ue.completes(&mut rig, 0, Some(S1_IES)).await;
    let mut state = ue.state(&rig);
    assert!(state.eps_algorithms.second_runs());
    state.amf_ue.unauthenticated_emergency = true;
    rig.server.eps_algorithms_not_taken(&state, false);
    assert_eq!(rig.server.eps_algorithms_refused.len(), 0);
    state.amf_ue.unauthenticated_emergency = false;
    rig.server.eps_algorithms_not_taken(&state, false);
    assert_eq!(rig.server.eps_algorithms_refused.len(), 1);
}

/// TS 24.501 §5.4.2.2: an update under the current security context of a UE that was not told yet,
/// such as one of a record from before. The next one goes without. The gNB keeps its key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_update_under_the_current_context_tells_the_ue_once_3717() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let _env = super::SmfEnvGuard::acquire(1).await;
    let (mut rig, _n26) = (rig().await, N26::on());
    let _guamis = super::serve_only_local_guami();
    for (n, kind) in [(30, MOBILITY_UPDATING), (31, PERIODIC_UPDATING)] {
        let ue = ue_on(&mut rig, n);
        rig.server.ue_auth_state.with_mut(ue.id, |s| {
            s.amf_ue.ul_count = 0x0305;
            s.amf_ue.ul_count_established = true;
            s.amf_ue.dl_count = 0x0207;
            if kind == PERIODIC_UPDATING {
                s.amf_ue.gmm_capability.s1_mode = true;
                s.amf_ue.ue_network_capability.eea = S1_IES[5];
                s.amf_ue.ue_network_capability.eia = S1_IES[6];
            }
        });
        let ies = if kind == MOBILITY_UPDATING {
            S1_IES
        } else {
            &[]
        };
        let request = ue.request(kind, ies);
        ue.sends(&mut rig, &request, INTEGRITY_PROTECTED, 0x0306)
            .await;
        is_for_eia2_eea2(&ue.command(&mut rig, 0x0207));
        ue.completes(&mut rig, 0x0307, None).await;
        assert_eq!(ue.algorithms(&rig), EIA2_EEA2, "type {kind}");
        let state = ue.state(&rig);
        assert_eq!(state.amf_ue.ul_count, 0x0307);
        assert!(state.reauth_rollback.is_none() && state.registered);
        let sent = downlink_nas(&mut rig.server);
        assert_eq!(sent.len(), 1, "the REGISTRATION ACCEPT: {sent:02x?}");
        assert!(sent_keys(&mut rig.server, ue.id).is_empty());

        rig.server.ue_auth_state.with_mut(ue.id, |s| s.retx = None);
        ue.sends(&mut rig, &request, INTEGRITY_PROTECTED, 0x0308)
            .await;
        assert!(!ue.waits(&rig), "told already");
        assert_eq!(downlink_nas(&mut rig.server).len(), 1, "accepted at once");
    }
}

/// TS 24.501 §5.4.2.2: an update for disaster roaming starts no control. Otherwise the same UE gets
/// one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_update_for_disaster_roaming_starts_no_control_3717() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let _env = super::SmfEnvGuard::acquire(1).await;
    let (mut rig, _n26) = (rig().await, N26::on());
    let _guamis = super::serve_only_local_guami();
    const DISASTER_UPDATING: u8 = 6;
    for (n, kind) in [(35, DISASTER_UPDATING), (36, MOBILITY_UPDATING)] {
        let ue = ue_on(&mut rig, n);
        let count = ue.state(&rig).amf_ue.ul_count + 1;
        let request = ue.request(kind, S1_IES);
        ue.sends(&mut rig, &request, INTEGRITY_PROTECTED, count)
            .await;
        assert_eq!(ue.waits(&rig), kind == MOBILITY_UPDATING, "type {kind}");
        assert_eq!(downlink_nas(&mut rig.server).len(), 1);
    }
}

/// TS 24.501 §5.4.2.2: an emergency registration without authentication gets EIA0 and EEA0, though
/// the UE has others. Its context is under 5G-IA0, where the UE can start its COUNTs again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unauthenticated_emergency_ue_gets_the_null_algorithms_3717() {
    use super::ia0_emergency_tests::under_ia0;
    let _policy = crate::emergency::emergency_policy_test_guard().await;
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    crate::context::amf_context_init(64, 1024, 4096);
    let _guamis = super::serve_only_local_guami();
    // No AUSF: "cannot obtain authentication vector" (TS 33.501 §10.2.2.2).
    let _ausf = crate::test_support::AUSF_ENV_LOCK.lock().await;
    let _n26 = N26::on();
    let mut server = capturing_ngap_server().await;
    server
        .emergency
        .set_policy(crate::emergency::allow_unauthenticated_emergency());
    let suci = [
        0x01, 0x99, 0xF9, 0x07, 0xF0, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x23,
    ];
    let mut request = vec![
        0x7E,
        0x00,
        message_type::REGISTRATION_REQUEST,
        crate::gmm_build::registration_type::EMERGENCY,
        0,
        suci.len() as u8,
    ];
    request.extend(suci);
    let whole = [&request[..], S1_IES].concat();
    let mut complete = vec![0x7E, 0x00, message_type::SECURITY_MODE_COMPLETE];
    complete.extend([0x71, 0, whole.len() as u8]);
    complete.extend(whole);

    for (id, ran, last) in [(37_170_060, 3_717_060, 1), (37_170_061, 3_717_061, 0)] {
        let mut state = UeNasContext::new(id, ran, ASSOC, false);
        state.amf_ue.access_type = ACCESS_TYPE_3GPP;
        server.ue_auth_state.insert(id, state);
        server
            .handle_registration_request_nas(ASSOC, id, ran, &request, false)
            .await
            .expect("handled");
        server.settle_steps().await;
        assert_eq!(downlink_nas(&mut server).len(), 1);
        uplink(
            &mut server,
            id,
            ran,
            &under_ia0(COMPLETE_TYPE, 0, &complete),
        )
        .await;
        let sent = downlink_nas(&mut server);
        assert_eq!(sent.len(), 1, "{sent:02x?}");
        let message = parse_5gmm_message(&mut bytes::Bytes::copy_from_slice(&sent[0][7..]));
        let Ok(FiveGmmMessage::SecurityModeCommand(command)) = message else {
            panic!("{message:?}");
        };
        let eps = command.selected_eps_nas_security_algorithms.as_ref();
        assert_eq!(eps.map(|a| (a.integrity, a.ciphering)), Some((0, 0)));
        assert!(has_eps_ies(&command));

        let plain = [0x7E, 0x00, message_type::SECURITY_MODE_COMPLETE];
        uplink(
            &mut server,
            id,
            ran,
            &under_ia0(COMPLETE_TYPE, last, &plain),
        )
        .await;
        let state = server.ue_auth_state.get(id).expect("the UE");
        let null = EpsNasAlgorithms {
            integrity: 0,
            ciphering: 0,
        };
        assert_eq!(state.amf_ue.eps_nas_algorithms, Some(null), "SQN {last}");
        assert!(!state.eps_algorithms.second_runs());
        take_sent_ngap(&mut server);
    }
}

/// TS 24.501 §5.4.2.7 c): a registration request during the second control ends it, and the UE is
/// told in the control of the new request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_request_ends_the_second_control_3717() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (mut rig, _n26) = (rig().await, N26::on());
    let _guamis = super::serve_only_local_guami();
    let ue = ue_on(&mut rig, 40);
    ue.authenticates(&mut rig, &[]).await;
    ue.completes(&mut rig, 0, Some(S1_IES)).await;
    ue.command(&mut rig, 1);
    let command = ue.authenticates(&mut rig, S1_IES).await;
    is_for_eia2_eea2(&command);
    assert!(!ue.waits(&rig));
    ue.completes(&mut rig, 0, Some(S1_IES)).await;
    assert_eq!(ue.algorithms(&rig), EIA2_EEA2);
}

/// The answer to a command whose control a service request ended. It is checked as any message under
/// the security context in use, and its only effect is that the pause ends. No other message comes
/// with its security header type.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_answer_only_ends_the_pause_3717() {
    let _sweep = crate::context::REACHABILITY_SWEEP_TEST_LOCK.lock().await;
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (mut rig, _n26) = (rig().await, N26::on());
    let _guamis = super::serve_only_local_guami();
    let ue = ue_on(&mut rig, 43);
    ue.authenticates(&mut rig, &[]).await;
    ue.completes(&mut rig, 0, Some(S1_IES)).await;
    t3560_runs_out(&mut rig, &ue, false).await;
    let status = [0x7E, 0x00, message_type::GMM_STATUS, 0x6F];
    ue.sends(&mut rig, &status, COMPLETE_TYPE, 1).await;
    assert!(ue.waits(&rig), "nor while the control runs");
    rig.server.end_second_control(ue.id).await;
    take_sent_ngap(&mut rig.server);
    let paused = |rig: &Rig| rig.server.eps_algorithms_refused.len() == 1;
    let of = |rig: &Rig| {
        let state = ue.state(rig);
        let ue = &state.amf_ue;
        let keys = (ue.kamf, ue.knas_int, ue.knas_enc, ue.kgnb, ue.nh, ue.nhcc);
        let kept = (state.reauth_rollback.is_some(), state.keys_before.is_some());
        let timer = state.retx.as_ref().map(|retx| retx.timer);
        let counts = (ue.dl_count, state.smc_complete_ul_count);
        (
            keys,
            kept,
            timer,
            counts,
            ue.eps_nas_algorithms,
            ue.pei.clone(),
        )
    };
    let before = of(&rig);

    // Another message, which would end the registration.
    let deregistration = message_type::DEREGISTRATION_REQUEST_FROM_UE;
    let deregistration = [0x7E, 0x00, deregistration, 0x09, 0x00, 0x01, 0x01];
    ue.sends(&mut rig, &deregistration, COMPLETE_TYPE, 2).await;
    assert!(ue.state(&rig).registered && paused(&rig));
    // A wrong MAC, and a COUNT of before.
    let complete = [0x7E, 0x00, message_type::SECURITY_MODE_COMPLETE];
    let mut nas = protect_uplink(&ue.state(&rig).amf_ue, &complete, COMPLETE_TYPE, 3);
    nas[2] ^= 1;
    uplink(&mut rig.server, ue.id, ue.ran, &nas).await;
    ue.sends(&mut rig, &complete, COMPLETE_TYPE, 1).await;
    assert!(paused(&rig));
    assert_eq!(ue.state(&rig).amf_ue.ul_count, 2);
    // One with a registration request and an IMEISV, which is for the command before.
    let request = ue.request(INITIAL, S1_IES);
    let mut whole = [&complete[..], &[0x77, 0, 9, 0x35], &[0x21; 8]].concat();
    whole.extend([0x71, 0, request.len() as u8]);
    whole.extend(request);
    ue.sends(&mut rig, &whole, COMPLETE_TYPE, 3).await;
    assert!(paused(&rig));
    assert_eq!(of(&rig), before);

    ue.sends(&mut rig, &complete, COMPLETE_TYPE, 4).await;
    assert!(!paused(&rig));
    assert_eq!(of(&rig), before);
    assert_eq!(ue.state(&rig).amf_ue.ul_count, 4, "the COUNT goes on");
    // After it the header type is refused as before.
    ue.sends(&mut rig, &complete, COMPLETE_TYPE, 5).await;
    assert_eq!(ue.state(&rig).amf_ue.ul_count, 4);
    assert!(take_sent_ngap(&mut rig.server).is_empty());
}

/// A command and an update of the UE cross. The UE answers the command, and then the one of the new
/// control, whose answer counts for the K_gNB.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_command_that_crosses_an_update_is_answered_first_3717() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let _env = super::SmfEnvGuard::acquire(1).await;
    let (mut rig, _n26) = (rig().await, N26::on());
    let _guamis = super::serve_only_local_guami();
    let ue = ue_on(&mut rig, 44);
    let first = ue.state(&rig).amf_ue.ul_count + 1;
    let request = ue.request(MOBILITY_UPDATING, S1_IES);
    for count in [first, first + 1] {
        ue.sends(&mut rig, &request, INTEGRITY_PROTECTED, count)
            .await;
        assert!(ue.waits(&rig));
    }
    ue.completes(&mut rig, first + 2, None).await;
    assert!(ue.waits(&rig) && ue.algorithms(&rig).is_none());
    ue.completes(&mut rig, first + 3, None).await;
    assert_eq!(ue.algorithms(&rig), EIA2_EEA2);
    assert_eq!(ue.state(&rig).smc_complete_ul_count, Some(first + 3));
}

/// The same for an update under the security context in use, which is accepted. After a command that
/// was not answered there is no other control in it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_update_ends_the_second_control_3717() {
    let _sweep = crate::context::REACHABILITY_SWEEP_TEST_LOCK.lock().await;
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let _env = super::SmfEnvGuard::acquire(1).await;
    let (mut rig, _n26) = (rig().await, N26::on());
    let _guamis = super::serve_only_local_guami();
    let ue = ue_on(&mut rig, 42);
    let count = ue.state(&rig).amf_ue.ul_count + 1;
    let request = ue.request(MOBILITY_UPDATING, S1_IES);
    ue.sends(&mut rig, &request, INTEGRITY_PROTECTED, count)
        .await;
    t3560_runs_out(&mut rig, &ue, false).await;
    assert!(ue.waits(&rig));
    downlink_nas(&mut rig.server);
    ue.sends(&mut rig, &request, INTEGRITY_PROTECTED, count + 1)
        .await;
    assert!(!ue.waits(&rig));
    assert_eq!(downlink_nas(&mut rig.server).len(), 1, "it is accepted");
    assert_eq!(ue.algorithms(&rig), None);
}

/// The same for a service request, which is served under the security context in use. The gNB gets
/// the key of the SECURITY MODE COMPLETE that came.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_service_request_ends_the_second_control_3717() {
    let _sweep = crate::context::REACHABILITY_SWEEP_TEST_LOCK.lock().await;
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (mut rig, _n26) = (rig().await, N26::on());
    let _guamis = super::serve_only_local_guami();
    let ue = ue_on(&mut rig, 41);
    ue.authenticates(&mut rig, &[]).await;
    ue.completes(&mut rig, 0, Some(S1_IES)).await;
    ue.command(&mut rig, 1);
    t3560_runs_out(&mut rig, &ue, false).await;
    ue.command(&mut rig, 2);
    let mut service = vec![0x7E, 0x00, message_type::SERVICE_REQUEST, 0x00, 0x00, 0x07];
    service.extend([0xF4, 0x00, 0x41]);
    service.extend(ue.tmsi.to_be_bytes());
    ue.sends(&mut rig, &service, INTEGRITY_PROTECTED_AND_CIPHERED, 1)
        .await;
    let state = ue.state(&rig);
    assert!(state.registered && state.retx.is_none() && !ue.waits(&rig));
    assert_eq!(state.amf_ue.ul_count, 1);
    assert_eq!(state.amf_ue.eps_nas_algorithms, None);
    // The late answer has no control to answer. It ends the pause.
    assert_eq!(rig.server.eps_algorithms_refused.len(), 1);
    ue.completes(&mut rig, 2, None).await;
    assert_eq!(rig.server.eps_algorithms_refused.len(), 0);
    assert_eq!(ue.algorithms(&rig), None);
    let key = kgnb_from(&state.amf_ue.kamf, 0).to_vec();
    assert_eq!(
        sent_keys(&mut rig.server, ue.id),
        [(ASSOC, Some(key), true)]
    );
}

/// TS 33.501 §8.5.2, §8.6.1: the MME gets what the UE was given, in the idle move and in the
/// handover, and the capability of the UE. A UE that was not told: as before.
#[test]
fn the_mme_gets_the_algorithms_of_the_ue_3717() {
    let mut ue = crate::context::AmfUe::new(1, 1);
    ue.selected_int_algorithm = 2;
    ue.selected_enc_algorithm = 2;
    ue.ue_network_capability = crate::context::UeNetworkCapability::read(&S1_IES[5..]).unwrap();
    for (given, expected) in [
        (None, (2, 2)),
        (
            Some(EpsNasAlgorithms {
                integrity: 1,
                ciphering: 3,
            }),
            (1, 3),
        ),
    ] {
        ue.eps_nas_algorithms = given;
        let idle = crate::n26_path::build_mm_context(&ue);
        let handover = crate::n26_build::build_handover_mm_context(&ue, 0);
        for context in [idle, handover] {
            let sent = (
                context.used_nas_integrity_algorithm,
                context.used_nas_cipher,
            );
            assert_eq!(sent, expected);
            assert_eq!(context.ue_network_capability, S1_IES[5..]);
        }
    }
}

/// The record of a UE keeps its algorithms over a restart. One from before #3717 is of a UE that was
/// not told yet.
#[test]
fn a_stored_ue_keeps_its_algorithms_3717() {
    let mut state = UeNasContext::new(37_170_050, 1, ASSOC, false);
    state.registered = true;
    let ue = &mut state.amf_ue;
    ue.supi = Some("imsi-001010000037170".into());
    ue.security_context_available = true;
    ue.eps_nas_algorithms = EIA2_EEA2;
    ue.ue_network_capability = crate::context::UeNetworkCapability::read(&S1_IES[5..]).unwrap();
    let record = NgapServer::stored_ue_context(&state, Vec::new(), "amf").expect("stable");
    let json = serde_json::to_value(&record).expect("written");
    let restored = |json: serde_json::Value| {
        let record = serde_json::from_value(json).expect("readable");
        let state = super::super::ue_context_store::restored_ue_for_tests(1, &record);
        let ue = state.expect("restored").amf_ue;
        (ue.eps_nas_algorithms, ue.ue_network_capability.clone())
    };
    let capability = state.amf_ue.ue_network_capability.clone();
    assert_eq!(restored(json.clone()), (EIA2_EEA2, capability.clone()));
    let mut old = json;
    let security = old["security"].as_object_mut().expect("security");
    assert!(security.remove("eps_nas_algorithms").is_some());
    let octets = old["ue_network_capability"].as_object_mut().expect("it");
    assert!(octets.remove("uea").is_some() && octets.remove("uia").is_some());
    assert_eq!(restored(old), (None, capability));
}
