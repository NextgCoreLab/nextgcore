//! #2797: the SBI calls of a registration run off the NGAP task.
//!
//! Each test sets `steps_run_free`: the handlers return without the answers, as they do
//! in production, and the test applies them the way `poll` does.

use super::connection_end_tests::*;
use super::handler_tests::{hanging_smf, hold_session, secured_registered_ue, Sent};
use super::plain_5gmm_gate_tests::authentication_response;
use super::unconfirmed_identity_tests::{as_itself, naming, Rig};
use super::*;
use crate::ngap_path::registration_steps::REGISTRATION_LIMIT;

/// What a handler takes at most when it waits for no peer.
const AT_ONCE: Duration = Duration::from_millis(500);

/// Points the NSACF calls, and those to a peer AMF, at a stand-in while held. The rig
/// holds the locks under which registrations run.
struct NsacfAndPeerEnv;

impl NsacfAndPeerEnv {
    fn set(nsacf: u16, peer: u16) -> Self {
        for (name, port) in [("NSACF", nsacf), ("AMF_PEER", peer)] {
            std::env::set_var(format!("{name}_SBI_ADDR"), "127.0.0.1");
            std::env::set_var(format!("{name}_SBI_PORT"), port.to_string());
        }
        Self
    }
}

impl Drop for NsacfAndPeerEnv {
    fn drop(&mut self) {
        for name in ["NSACF", "AMF_PEER"] {
            std::env::remove_var(format!("{name}_SBI_ADDR"));
            std::env::remove_var(format!("{name}_SBI_PORT"));
        }
    }
}

/// [`rig`] with steps that run free.
async fn free_rig() -> Rig {
    let mut rig = rig().await;
    rig.server.steps_run_free = true;
    rig
}

/// Apply answers as `poll` does until `done`, at most for `limit`.
async fn apply_until(
    server: &mut NgapServer,
    limit: Duration,
    done: impl Fn(&NgapServer) -> bool,
) -> Duration {
    let started = Instant::now();
    loop {
        server.process_sbi_outcomes().await;
        if done(server) {
            return started.elapsed();
        }
        assert!(started.elapsed() < limit, "not done after {limit:?}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

const SOON: Duration = Duration::from_secs(5);

fn no_step(server: &NgapServer) -> bool {
    server.registration_steps.is_empty()
}

/// A UE that has passed the security mode procedure and is not registered yet.
fn secured(rig: &mut Rig, id: u64, ran: u32, supi: &str) {
    let mut s = UeNasContext::new(id, ran, ASSOC, false);
    s.amf_ue.supi = Some(supi.to_string());
    s.amf_ue.access_type = ACCESS_TYPE_3GPP;
    rig.server.ue_auth_state.insert(id, s);
}

/// It is registered already, with the token, subscription and association `old`.
fn registered_before(id: u64, ran: u32, udm: u16) -> UeNasContext {
    let mut s = registered_at_peers(id, ran);
    s.registered = true;
    s.amf_ue.uecm_dereg_token = Some("token-old".to_string());
    s.sdm_subscription_id = Some("sub-old".to_string());
    s.sdm_subscription_udm = Some(("127.0.0.1".to_string(), udm));
    s.policy_association_id = Some("am-old".to_string());
    s.amf_ue.policy_association.id = Some("am-old".to_string());
    s
}

/// #3451: the completion does not have all its calls on the stack.
#[test]
fn the_futures_of_a_completion_are_small_3451() {
    let ue = Box::new(registered_at_peers(1, 1));
    let (all, calls) = crate::ngap_path::registration_steps::completion_sizes(ue);
    assert!(all < 2_000 && calls < 3_000, "{all} {calls}");
}

async fn complete(rig: &mut Rig, id: u64, ran: u32) {
    rig.server
        .complete_registration(ASSOC, id, ran)
        .await
        .expect("handled");
}

type Seen = Arc<std::sync::Mutex<Vec<String>>>;

fn count(seen: &Seen, method: &str) -> usize {
    let seen = seen.lock().expect("seen");
    seen.iter().filter(|r| r.starts_with(method)).count()
}

/// Wait until the UDM has the UECM registration of a completion. One that ends before its
/// step has started makes no call.
async fn udm_is_asked(seen: &Seen) {
    for _ in 0..500 {
        if count(seen, "PUT ") == 1 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no UECM registration within 5 s");
}

/// The 5GMM causes of the REGISTRATION REJECTs sent to `id`.
fn rejects(sent: &[Sent], id: u64) -> Vec<u8> {
    sent.iter()
        .filter_map(|s| match s {
            Sent::DownlinkNas {
                amf_ue_ngap_id,
                nas_pdu,
            } if *amf_ue_ngap_id == id
                && nas_pdu[..3] == [0x7E, 0x00, message_type::REGISTRATION_REJECT] =>
            {
                Some(nas_pdu[3])
            }
            _ => None,
        })
        .collect()
}

/// Another UE is served at once: it names a 5G-GUTI nobody holds, and is asked for its
/// identity.
async fn serves_another_ue(rig: &mut Rig, n: u32, case: &str) {
    // Until the silent peer is the one that is waited for.
    for _ in 0..30 {
        rig.server.process_sbi_outcomes().await;
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    rig.sent();
    let started = Instant::now();
    rig.server.process_sbi_outcomes().await;
    let (other, _) = rig.connect(ASSOC, 600 + n, naming(0x0BAD_2797)).await;
    let asked = rig.sent().into_iter().any(|s| {
        matches!(s, Sent::DownlinkNas { amf_ue_ngap_id, nas_pdu }
            if amf_ue_ngap_id == other && nas_pdu[2] == message_type::IDENTITY_REQUEST)
    });
    assert!(asked, "{case}: the other UE is asked for its identity");
    assert!(
        started.elapsed() < AT_ONCE,
        "{case}: {:?}",
        started.elapsed()
    );
}

/// An old AMF or an AUSF that never answers holds up only the registration that asks it.
/// When the time is over the UE is asked for its SUCI, or gets a REGISTRATION REJECT #90.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_ausf_or_old_amf_holds_up_no_other_ue() {
    let mut rig = free_rig().await;
    let (_held, silent) = hanging_smf();
    let _env = NsacfAndPeerEnv::set(rig.nsacf_port, silent);
    for (n, peer) in (0u32..).zip(["old AMF", "AUSF"]) {
        let nas = if peer == "old AMF" {
            let mut old = super::guti_from(&super::local_guami(), 0x2797_0001);
            old.amf_set_id ^= 1;
            let initial = crate::gmm_build::registration_type::INITIAL;
            let mut nas = registration_request_with_guti(&old, initial);
            nas.extend_from_slice(&[0x2E, 0x02, 0xF0, 0xF0]);
            nas
        } else {
            std::env::set_var("AUSF_SBI_PORT", silent.to_string());
            as_itself(n as u8)
        };
        let started = Instant::now();
        let (id, _) = rig.connect(ASSOC, 500 + n, nas).await;
        assert!(started.elapsed() < AT_ONCE, "{peer}");
        serves_another_ue(&mut rig, n, peer).await;
        assert!(rig.server.step_runs(id), "{peer}: it still waits");

        rig.server.steps_are_overdue();
        rig.server.process_sbi_outcomes().await;
        let sent = rig.sent();
        if peer == "AUSF" {
            assert_eq!(rejects(&sent, id), vec![90]);
        } else {
            let asked = sent.iter().any(|s| {
                matches!(s, Sent::DownlinkNas { amf_ue_ngap_id, nas_pdu }
                    if *amf_ue_ngap_id == id && nas_pdu[2] == message_type::IDENTITY_REQUEST)
            });
            assert!(asked, "the SUCI identifies it: {sent:?}");
        }
        assert!(no_step(&rig.server), "{peer}");
    }
}

/// The connection ends, or the UE deregisters, while the AUSF is asked: the answer changes
/// nothing and sends nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_answer_of_the_ausf_is_not_used() {
    let mut rig = free_rig().await;
    for (n, how) in (0u32..).zip(ENDS.into_iter().chain(["deregistration"])) {
        // A vector from the AUSF.
        let (id, ran) = rig.connect(ASSOC, 700 + n, as_itself(n as u8)).await;
        assert!(rig.server.step_runs(id));
        finish(&mut rig, how, id, ran).await;
        rig.sent();
        apply_until(&mut rig.server, SOON, no_step).await;
        assert_eq!(rig.sent(), vec![], "{how}: no AUTHENTICATION REQUEST");

        // The confirmation.
        let (id, ran) = rig.connect(ASSOC, 750 + n, as_itself(n as u8)).await;
        apply_until(&mut rig.server, SOON, no_step).await;
        let answer = authentication_response();
        uplink(&mut rig.server, id, ran, &answer).await;
        assert!(rig.server.step_runs(id));
        finish(&mut rig, how, id, ran).await;
        rig.sent();
        apply_until(&mut rig.server, SOON, no_step).await;
        assert_eq!(rig.sent(), vec![], "{how}: no SECURITY MODE COMMAND");
    }
}

/// End the connection of `id`, or deregister it.
async fn finish(rig: &mut Rig, how: &str, id: u64, ran: u32) {
    if how == "deregistration" {
        rig.server
            .handle_deregistration_request_nas(ASSOC, id, ran, &[0x7E, 0x00, 0x45, 0x09])
            .await
            .expect("handled");
        rig.server.forget_ue(id);
    } else {
        end(&mut rig.server, how, id, ran).await;
    }
    assert_eq!(rig.server.ue_auth_state.len(), 0, "{how}");
}

/// The authentication within a SERVICE REQUEST for emergency services fallback ends before
/// its T3517 of 5 s, that within any other before 15 s (TS 24.501 Table 10.2.1).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_limit_follows_the_timer_of_the_ue() {
    let mut rig = free_rig().await;
    for (n, (service_type, t3517)) in (0u32..).zip([(4u8, 5), (3, 15)]) {
        let (id, ran) = (29_095_000 + u64::from(n), 2_909_500 + n);
        secured(&mut rig, id, ran, SUPI);
        let pending = EmergencyServiceRequest {
            emergency_psi: 5,
            idle_old_id: None,
        };
        let request = [0x7E, 0x00, message_type::SERVICE_REQUEST, service_type << 4];
        rig.server
            .secure_emergency_service_request(id, pending, &request);
        let deadline = rig.server.step_deadline(id).expect("the AUSF is asked");
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(
            left < Duration::from_secs(t3517),
            "{service_type}: {left:?}"
        );
        assert!(
            left > Duration::from_secs(t3517 / 2),
            "{service_type}: {left:?}"
        );
    }
}

/// A handover during a step: the answer goes to the connection the UE has now.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_follows_a_handover() {
    let mut rig = free_rig().await;
    let (id, _) = rig.connect(ASSOC, 800, as_itself(40)).await;
    take_sent_ngap(&mut rig.server);
    rig.server.ue_auth_state.with_mut(id, |s| {
        s.association_id = ASSOC + 1;
        s.ran_ue_ngap_id = 77;
    });
    apply_until(&mut rig.server, SOON, no_step).await;
    let to: Vec<u64> = take_sent_ngap(&mut rig.server)
        .into_iter()
        .map(|(association, _)| association)
        .collect();
    assert_eq!(to, [ASSOC + 1]);
}

/// The UE repeats its REGISTRATION REQUEST while the AUSF is asked: the procedure goes on.
/// A different one replaces it, and the answer to the first is not used (TS 24.501
/// §5.5.1.2.8 d), e)).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_repeated_registration_request_starts_nothing() {
    let mut rig = free_rig().await;
    let request = as_itself(41);
    let (id, ran) = rig.connect(ASSOC, 801, request.clone()).await;
    let step = rig.server.next_registration_step;
    uplink(&mut rig.server, id, ran, &request).await;
    assert_eq!(rig.server.next_registration_step, step, "the same one");
    uplink(&mut rig.server, id, ran, &as_itself(42)).await;
    assert_eq!(rig.server.next_registration_step, step + 1, "a new one");
    rig.sent();
    apply_until(&mut rig.server, SOON, no_step).await;
    let requests = rig
        .sent()
        .iter()
        .filter(|s| {
            matches!(s, Sent::DownlinkNas { nas_pdu, .. }
                if nas_pdu[2] == message_type::AUTHENTICATION_REQUEST)
        })
        .count();
    assert_eq!(requests, 1);
}

/// So does a UDM, PCF or NSACF.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_udm_pcf_or_nsacf_holds_up_no_other_ue() {
    let mut rig = free_rig().await;
    let (held, silent) = hanging_smf();
    let (nf, port, _seen) = peers(&mut rig, "").await;
    for (n, peer) in (2u32..).zip(["UDM", "PCF", "NSACF"]) {
        let at = |name: &str, usual: u16| if peer == name { silent } else { usual };
        let _env = NsacfAndPeerEnv::set(at("NSACF", rig.nsacf_port), silent);
        std::env::set_var("PCF_SBI_PORT", at("PCF", port).to_string());
        rig.server.udm_override = Some(("127.0.0.1".to_string(), at("UDM", port)));
        let (id, ran) = (29_000_000 + u64::from(n), 2_900_000 + n);
        secured(&mut rig, id, ran, &format!("imsi-99970000279700{n}"));
        let started = Instant::now();
        complete(&mut rig, id, ran).await;
        assert!(started.elapsed() < AT_ONCE, "{peer}");
        serves_another_ue(&mut rig, n, peer).await;
        assert!(rig.server.step_runs(id), "{peer}: it still waits");
    }
    // The steps end before the lock of the rig: what they park at the NSACF is not for the
    // tests of `nsac`.
    drop(held);
    apply_until(&mut rig.server, SOON, no_step).await;
    crate::nsac::end_for_test().await;
    nf.stop().await.expect("stop");
}

/// The registrations have their own permits: with all of them taken, an exchange with an
/// SMF goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn waiting_registrations_do_not_hold_up_pdu_sessions() {
    let mut rig = free_rig().await;
    let (_held, silent) = hanging_smf();
    rig.server.udm_override = Some(("127.0.0.1".to_string(), silent));
    for n in 0..MAX_REGISTRATION_STEPS as u32 + 1 {
        let (id, ran) = (29_010_000 + u64::from(n), 2_901_000 + n);
        secured(&mut rig, id, ran, &format!("imsi-9997000027{n:05}"));
        complete(&mut rig, id, ran).await;
    }
    let (_smf, port, calls) = super::handler_tests::activating_smf().await;
    let (ue, ran) = (29_019_000u64, 2_901_900u32);
    secured_registered_ue(&mut rig.server, ue, ran);
    hold_session(&mut rig.server, ue, 5, "mod-2797", port);
    rig.server
        .handle_5gsm_message(ASSOC, ue, ran, &[0x2E, 0x05, 0x07, 0xC9], None)
        .await
        .expect("handled");
    apply_until(&mut rig.server, Duration::from_secs(2), |_| {
        let calls = calls.lock().expect("calls");
        calls.iter().any(|(u, _)| u.ends_with("/mod-2797/modify"))
    })
    .await;
    assert_eq!(
        rig.server.registration_steps.len(),
        MAX_REGISTRATION_STEPS + 1
    );
    rig.server.forget_ue(ue);
}

/// All steps of a registration end within 12 s of its REGISTRATION REQUEST, before the UE's
/// T3510 of 15 s, whichever peer is silent: REGISTRATION REJECT #90. What the peers did is
/// undone, also the UECM registration the UDM did not answer. Without the NSACF the
/// registration succeeds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registration_ends_before_the_ue_gives_up() {
    let mut rig = free_rig().await;
    let (_held, silent) = hanging_smf();
    for (n, peer) in (0u32..).zip(["UDM", "PCF", "NSACF"]) {
        let refuse = if peer == "UDM" { "silent put" } else { "" };
        let (nf, port, seen) = peers(&mut rig, refuse).await;
        let at = |name: &str, usual: u16| if peer == name { silent } else { usual };
        std::env::set_var("PCF_SBI_PORT", at("PCF", port).to_string());
        let _env = NsacfAndPeerEnv::set(at("NSACF", rig.nsacf_port), silent);
        let (id, ran) = (29_020_000 + u64::from(n), 2_902_000 + n);

        // A new registration has the whole time.
        secured(&mut rig, id + 100, ran + 100, "imsi-999700002797001");
        complete(&mut rig, id + 100, ran + 100).await;
        let deadline = rig.server.step_deadline(id + 100).expect("runs");
        assert!(deadline <= Instant::now() + REGISTRATION_LIMIT);
        assert!(deadline > Instant::now() + Duration::from_secs(9));

        // This one's authentication took most of it.
        secured(&mut rig, id, ran, SUPI);
        let begun = Instant::now().checked_sub(Duration::from_millis(8_500));
        rig.server
            .ue_auth_state
            .with_mut(id, |s| s.procedure.started = begun);
        complete(&mut rig, id, ran).await;
        rig.sent();
        let took = apply_until(&mut rig.server, SOON, |s| !s.step_runs(id)).await;
        assert!(took > Duration::from_secs(3), "{peer}: {took:?}");

        let sent = rig.sent();
        if peer == "NSACF" {
            assert_eq!(rejects(&sent, id), Vec::<u8>::new());
            let ue = rig.server.ue_auth_state.get(id).expect("kept");
            assert!(ue.registration_accept_sent, "{peer}");
        } else {
            assert_eq!(rejects(&sent, id), vec![90], "{peer}: {sent:?}");
            assert!(!rig.server.ue_auth_state.contains(id), "{peer}");
            let undone = if peer == "UDM" {
                vec![PURGE]
            } else {
                vec![UNSUBSCRIBE, PURGE]
            };
            assert_eq!(ended(&seen, undone.len()).await, undone, "{peer}");
        }
        rig.server.registration_offload = crate::sbi_offload::SbiOffload::new(8);
        rig.server.registration_steps.clear();
        rig.server.completions.clear();
        rig.server.udm_purges.clear();
        nf.stop().await.expect("stop");
    }
}

/// A registration that got no permit before its time was over makes no call. One whose
/// answer is lost ends too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registration_out_of_time_makes_no_call() {
    let mut rig = free_rig().await;
    let (nf, _, seen) = peers(&mut rig, "silent put").await;
    rig.server.registration_offload = crate::sbi_offload::SbiOffload::new(1);
    let ues = [
        (29_030_000u64, 2_903_000u32, "imsi-999700002797030"),
        (29_030_001, 2_903_001, "imsi-999700002797031"),
    ];
    for (id, ran, supi) in ues {
        secured(&mut rig, id, ran, supi);
        complete(&mut rig, id, ran).await;
        // The first one takes the permit.
        for _ in 0..100 {
            if count(&seen, "PUT ") == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    rig.sent();
    rig.server.steps_are_overdue();
    rig.server.process_sbi_outcomes().await;
    let sent = rig.sent();
    for (id, _, supi) in ues {
        assert_eq!(rejects(&sent, id), vec![90], "{supi}");
        assert!(!rig.server.ue_auth_state.contains(id), "{supi}");
    }
    assert!(no_step(&rig.server) && rig.server.completions.is_empty());
    rig.server.registration_offload = crate::sbi_offload::SbiOffload::new(1);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(count(&seen, "PUT "), 1, "only the first one asked the UDM");
    nf.stop().await.expect("stop");
}

/// A registered UE registers again and its connection is lost during the completion. It
/// stays registered with what it had; the UDM has its last registration, whose token the
/// record gets.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registration_cut_off_keeps_the_earlier_one() {
    let mut rig = free_rig().await;
    let (nf, port, seen) = peers(&mut rig, "late put").await;
    let (id, ran) = (29_050_000u64, 2_905_000u32);
    rig.server
        .ue_auth_state
        .insert(id, registered_before(id, ran, port));
    complete(&mut rig, id, ran).await;
    udm_is_asked(&seen).await;
    end(&mut rig.server, "association loss", id, ran).await;
    apply_until(&mut rig.server, SOON, no_step).await;

    let s = rig.server.ue_auth_state.get(id).expect("kept");
    assert!(s.registered);
    assert_eq!(s.sdm_subscription_id.as_deref(), Some("sub-old"));
    assert_eq!(s.policy_association_id.as_deref(), Some("am-old"));
    let token = s.amf_ue.uecm_dereg_token.clone().expect("a token");
    assert_ne!(token, "token-old");
    assert!(s.amf_ue.udm_synchronization.at.is_some());
    assert!(!s.amf_ue.uecm_registration_running);
    assert_eq!(
        ended(&seen, 2).await,
        [END_AM_POLICY, UNSUBSCRIBE],
        "the new ones, and no purge"
    );
    nf.stop().await.expect("stop");
}

/// A registration of a registered UE fails for want of an answer or at the PCF. The UE keeps
/// what it had, and gets a REGISTRATION REJECT #90. The UDM ends with one registration, with
/// the token of the UE's record: the earlier one is made again, also when that takes a
/// second attempt, or the record gets the new token. On which record the UE registered
/// again makes no difference.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_registration_leaves_a_registered_ue_as_it_was() {
    let mut rig = free_rig().await;
    let mut n = 0;
    for refuse in ["one silent put", "am"] {
        for other_connection in [false, true] {
            n += 1;
            let case = format!("{refuse}, other connection: {other_connection}");
            let (nf, port, seen) = peers(&mut rig, refuse).await;
            let (id, ran) = (29_055_000 + n, 2_905_500 + n as u32);
            rig.server
                .ue_auth_state
                .insert(id, registered_before(id, ran, port));
            let (new, new_ran) = if other_connection {
                secured(&mut rig, id + 10, ran + 10, SUPI);
                (id + 10, ran + 10)
            } else {
                (id, ran)
            };
            let begun = Instant::now().checked_sub(REGISTRATION_LIMIT);
            rig.server
                .ue_auth_state
                .with_mut(new, |s| s.procedure.started = begun);
            complete(&mut rig, new, new_ran).await;
            rig.sent();
            apply_until(&mut rig.server, SOON * 2, |s| {
                no_step(s) && s.udm_purges.is_empty()
            })
            .await;

            let sent = rig.sent();
            assert_eq!(rejects(&sent, new), vec![90], "{case}: {sent:?}");
            assert_eq!(rig.server.ue_auth_state.contains(new), !other_connection);
            let s = rig.server.ue_auth_state.get(id).expect("kept");
            assert!(
                s.registered && !s.amf_ue.uecm_registration_running,
                "{case}"
            );
            assert_eq!(s.sdm_subscription_id.as_deref(), Some("sub-old"), "{case}");
            assert_eq!(s.policy_association_id.as_deref(), Some("am-old"), "{case}");
            let token = s.amf_ue.uecm_dereg_token.clone().expect("a token");
            assert_eq!(token == "token-old", refuse == "one silent put", "{case}");
            let synchronized = s.amf_ue.udm_synchronization.at;
            assert_eq!(synchronized.is_some(), token != "token-old", "{case}");
            let at_udm = seen
                .lock()
                .expect("seen")
                .iter()
                .rfind(|r| r.starts_with("registered "))
                .cloned();
            let at_udm = at_udm.expect("registered at the UDM");
            assert!(at_udm.ends_with(&format!("/{token}")), "{case}: {at_udm}");
            let undone = if refuse == "am" {
                vec![UNSUBSCRIBE]
            } else {
                vec![]
            };
            assert_eq!(ended(&seen, undone.len()).await, undone, "{case}");
            rig.server.ue_auth_state = Arc::new(crate::ue_store::UeStore::new());
            nf.stop().await.expect("stop");
        }
    }
}

/// The AMF stops while a registration is being completed: it waits for the end of that, but
/// not longer than the limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_shutdown_waits_for_a_completion() {
    let mut rig = free_rig().await;
    let (id, ran) = (29_090_000u64, 2_909_000u32);
    for (refuse, limit) in [("late put", SOON), ("silent put", AT_ONCE)] {
        let (nf, _, _seen) = peers(&mut rig, refuse).await;
        secured(&mut rig, id, ran, SUPI);
        complete(&mut rig, id, ran).await;
        let started = Instant::now();
        rig.server.finish_registrations(limit).await;
        assert!(started.elapsed() < limit + AT_ONCE, "{refuse}");
        let s = rig.server.ue_auth_state.get(id).expect("kept");
        let done = refuse == "late put";
        assert_eq!(s.registration_accept_sent, done, "{refuse}");
        assert_eq!(s.ue_policy_association_id.is_some(), done, "{refuse}");
        nf.stop().await.expect("stop");
    }
}

/// The subscriber registers on another connection while a registration of it is being
/// completed: the UDM gets registration, purge, registration in this order.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn completions_of_one_subscriber_follow_each_other() {
    let mut rig = free_rig().await;
    let (nf, _, seen) = peers(&mut rig, "late put").await;
    let (first, second) = ((29_060_000u64, 2_906_000u32), (29_060_001, 2_906_001));
    secured(&mut rig, first.0, first.1, SUPI);
    complete(&mut rig, first.0, first.1).await;
    udm_is_asked(&seen).await;
    secured(&mut rig, second.0, second.1, SUPI);
    complete(&mut rig, second.0, second.1).await;
    let waits = rig.server.ue_auth_state.get(second.0).expect("second");
    assert!(waits.waits_for_udm_purge && !rig.server.step_runs(second.0));

    end(&mut rig.server, "complete", first.0, first.1).await;
    apply_until(&mut rig.server, SOON, |s| {
        s.ue_auth_state
            .get(second.0)
            .is_some_and(|s| s.registration_accept_sent)
    })
    .await;
    let uecm: Vec<String> = seen
        .lock()
        .expect("seen")
        .iter()
        .filter_map(|r| r.split_once(" /nudm-uecm/").map(|(m, _)| m.to_string()))
        .collect();
    assert_eq!(uecm, ["PUT", "PATCH", "PUT"]);
    let s = rig.server.ue_auth_state.get(second.0).expect("second");
    assert!(s.amf_ue.uecm_dereg_token.is_some());
    assert!(s.amf_ue.udm_synchronization.at.is_some());
    nf.stop().await.expect("stop");
}

/// While a new UECM registration is on its way, a notification with the token of the
/// earlier one tears down nothing. When the new one comes to nothing, that token acts again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_earlier_dereg_token_rests_during_a_new_registration() {
    // The callback looks the UE up in the store of the process, so no rig. Lock order: the
    // SMF environment, then the queue.
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (nf, port, _seen) =
        super::integrity_failure_tests::registering_udm_and_pcf_refusing("late put").await;
    let _env = super::SmfEnvGuard::acquire(port).await;
    let _queue = crate::context::DEREG_QUEUE_TEST_LOCK.lock().await;
    crate::context::amf_context_init(64, 1024, 4096);
    let mut server = capturing_ngap_server().await;
    server.steps_run_free = true;
    server.udm_override = Some(("127.0.0.1".to_string(), port));
    let (id, ran) = (29_070_000u64, 2_907_000u32);
    server
        .ue_auth_state
        .insert(id, registered_before(id, ran, port));
    let notify = || async {
        let body = serde_json::json!({
            "deregReason": "SUBSCRIPTION_WITHDRAWN", "accessType": "3GPP_ACCESS" });
        let answer = crate::namf_server::namf_request_handler(
            nextgcore_sbi::message::SbiRequest::post(format!(
                "/namf-callback/v1/{SUPI}/dereg-notify/token-old"
            ))
            .with_json_body(&body)
            .expect("json"),
        )
        .await;
        assert_eq!(answer.status, 204);
        let ctx = crate::context::amf_self();
        let pending = ctx.read().expect("ctx").network_dereg_drain();
        pending.iter().filter(|p| p.amf_ue_ngap_id == id).count()
    };
    server
        .complete_registration(ASSOC, id, ran)
        .await
        .expect("handled");
    assert_eq!(notify().await, 0, "during the registration");
    // The connection is lost, and the UDM was not asked in time.
    end(&mut server, "association loss", id, ran).await;
    server.registration_offload = crate::sbi_offload::SbiOffload::new(1);
    server.steps_are_overdue();
    server.process_sbi_outcomes().await;
    let s = server.ue_auth_state.get(id).expect("still registered");
    assert_eq!(s.amf_ue.uecm_dereg_token.as_deref(), Some("token-old"));
    assert_eq!(notify().await, 1, "after it");
    server.forget_ue(id);
    nf.stop().await.expect("stop");
}

/// The UDM has registered the UE when the new registration comes to nothing: the UE has that
/// registration from now on, also when it was in the EPS before (#3753).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registration_at_the_udm_that_is_left_over_is_the_ues_3753() {
    let mut rig = free_rig().await;
    let (nf, port, seen) = peers(&mut rig, "late put").await;
    let (id, ran) = (29_071_000u64, 2_907_100u32);
    let mut ue = registered_before(id, ran, port);
    ue.amf_ue.eps_stay = crate::n26_moved::EpsStay::There;
    rig.server.ue_auth_state.insert(id, ue);
    complete(&mut rig, id, ran).await;
    udm_is_asked(&seen).await;
    end(&mut rig.server, "association loss", id, ran).await;
    apply_until(&mut rig.server, SOON, no_step).await;
    let ue = rig.server.ue_auth_state.get(id).expect("still registered");
    assert_ne!(ue.amf_ue.uecm_dereg_token.as_deref(), Some("token-old"));
    assert_eq!(ue.amf_ue.eps_stay, Default::default());
    nf.stop().await.expect("stop");
}

/// The same while a registration is being completed: what the peers did for it is undone
/// once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_completion_is_undone() {
    let mut rig = free_rig().await;
    let _env = NsacfAndPeerEnv::set(rig.nsacf_port, 1);
    for (n, how) in (0u32..).zip(ENDS.into_iter().chain(["deregistration"])) {
        let (nf, _, seen) = peers(&mut rig, "late put").await;
        // The completion.
        let (id, ran) = (29_040_000 + u64::from(n), 2_904_000 + n);
        secured(&mut rig, id, ran, SUPI);
        complete(&mut rig, id, ran).await;
        udm_is_asked(&seen).await;
        finish(&mut rig, how, id, ran).await;
        rig.sent();
        apply_until(&mut rig.server, SOON, no_step).await;
        assert_eq!(rig.sent(), vec![], "{how}: no REGISTRATION ACCEPT");
        assert_eq!(rig.server.ue_auth_state.len(), 0, "{how}");
        assert!(rig.server.completions.is_empty(), "{how}");
        // The answer of the UDM comes after the end, and is what there is to purge.
        let expected = [END_AM_POLICY, UNSUBSCRIBE, PURGE];
        assert_eq!(ended(&seen, expected.len()).await, expected, "{how}");
        assert!(
            !crate::nsac::is_admitted(SUPI, "3GPP_ACCESS", &crate::nsac::tests::snssai(1)),
            "{how}: counted out at the NSACF"
        );
        apply_until(&mut rig.server, SOON, |s| s.udm_purges.is_empty()).await;
        nf.stop().await.expect("stop");
    }
}

/// Nor does anyone wait for a PCF that creates a UE policy association, or for a UDM that
/// purges a deregistered UE.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_policy_create_and_a_purge_hold_up_no_other_ue() {
    let mut rig = free_rig().await;
    let (_held, silent) = hanging_smf();
    std::env::set_var("PCF_SBI_PORT", silent.to_string());
    rig.server.udm_override = Some(("127.0.0.1".to_string(), silent));
    let (id, ran) = (29_000_010u64, 2_900_010u32);
    let mut s = registered_at_peers(id, ran);
    s.registration_accept_sent = true;
    s.ue_policy_association_id = None;
    rig.server.ue_auth_state.insert(id, s);
    let _ = rig.server.create_ue_policy_association(id);
    serves_another_ue(&mut rig, 10, "UE policy").await;
    assert_eq!(rig.server.ue_policy_creates.len(), 1);

    let started = Instant::now();
    rig.server
        .handle_deregistration_request_nas(ASSOC, id, ran, &[0x7E, 0x00, 0x45, 0x09])
        .await
        .expect("handled");
    assert!(started.elapsed() < AT_ONCE);
    serves_another_ue(&mut rig, 11, "purge").await;
    assert!(rig.server.udm_purges.contains_key(SUPI));
}

/// The PCF creates the UE policy association after the UE left: it is deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_policy_association_of_a_ue_that_left_is_deleted() {
    let mut rig = free_rig().await;
    let (nf, _, seen) = peers(&mut rig, "").await;
    let (id, ran) = (29_080_000u64, 2_908_000u32);
    let mut s = registered_at_peers(id, ran);
    s.registration_accept_sent = true;
    s.ue_policy_association_id = None;
    rig.server.ue_auth_state.insert(id, s);
    for expected in [
        UePolicyCreate::Attempted,
        UePolicyCreate::Skipped("UE policy association being created"),
    ] {
        let done = rig.server.create_ue_policy_association(id);
        assert_eq!(format!("{done:?}"), format!("{expected:?}"));
    }
    rig.server.ue_auth_state.remove(id);
    apply_until(&mut rig.server, SOON, |s| s.ue_policy_creates.is_empty()).await;
    assert_eq!(ended(&seen, 1).await, [END_UE_POLICY]);
    nf.stop().await.expect("stop");
}
