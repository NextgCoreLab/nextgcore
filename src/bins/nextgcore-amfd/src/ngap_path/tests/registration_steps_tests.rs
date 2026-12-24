//! #2797: the SBI calls of a registration run off the NGAP task.
//!
//! Each test sets `steps_run_free`: the handlers return without the answers, as they do
//! in production, and the test applies them the way `poll` does.

use super::connection_end_tests::*;
use super::handler_tests::{hanging_smf, Sent};
use super::plain_5gmm_gate_tests::authentication_response;
use super::unconfirmed_identity_tests::{as_itself, naming, Rig};
use super::*;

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
