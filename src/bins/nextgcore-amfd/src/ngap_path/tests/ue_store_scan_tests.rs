//! #2808: how many UE contexts the NGAP task copies does not depend on how many it holds.
//!
//! Each test gives the server a UE store of its own.

use super::connection_end_tests::{rig, ASSOC};
use super::handler_tests::{secured_registered_ue, service_request, ue_protect};
use super::unconfirmed_identity_tests::naming;
use super::*;
use crate::test_support::clones_on_this_thread;

const OTHERS: u64 = 50;

/// `n` registered UEs, idle, whose timers run for another hour.
fn add_others(server: &NgapServer, n: u64) {
    let deadline = Instant::now() + Duration::from_secs(3600);
    for id in 1..=n {
        let mut ue = UeNasContext::new(id, id as u32, ASSOC, false);
        ue.registered = true;
        ue.cm_idle = true;
        ue.amf_ue.security_context_available = true;
        ue.amf_ue.current_guti = guti_from(&local_guami(), 0x2808_0000 + id as u32);
        ue.reachability = Some(Reachability {
            phase: ReachabilityPhase::MobileReachable,
            deadline,
        });
        ue.retx = Some(retransmitted_at(deadline));
        server.ue_auth_state.insert(id, ue);
    }
}

fn retransmitted_at(deadline: Instant) -> NasRetx {
    NasRetx {
        timer: NasProcTimer::T3550,
        deadline,
        retries: 0,
        ngap_pdu: vec![0x00],
        nas: RetxNas::Plain,
    }
}

/// A turn of the NGAP task with no timer due copies no UE context. The timers are looked at
/// once in an interval, not on every turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sweep_with_nothing_due_copies_nothing() {
    let mut rig = rig().await;
    add_others(&rig.server, OTHERS);
    let before = clones_on_this_thread();
    rig.server.process_local_timers().await.expect("timers");
    assert_eq!(clones_on_this_thread() - before, 0);

    let retries = |server: &NgapServer| {
        let ue = server.ue_auth_state.get(1).expect("held");
        ue.retx.expect("runs").retries
    };
    rig.server.ue_auth_state.with_mut(1, |ue| {
        ue.retx = Some(retransmitted_at(Instant::now()));
    });
    rig.server.process_local_timers().await.expect("timers");
    assert_eq!(retries(&rig.server), 0, "within the interval");
    rig.server.last_ue_timer_sweep = Instant::now().checked_sub(UE_TIMER_SWEEP_INTERVAL);
    rig.server.process_local_timers().await.expect("timers");
    assert_eq!(retries(&rig.server), 1, "after it");
}

/// The lookup of the UE that comes back from CM-IDLE copies that UE's context only.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_idle_ue_is_found_without_a_copy_of_the_others() {
    let mut rig = rig().await;
    let tmsi = 0x2808_FFFF;
    let registration = naming(tmsi);
    let mut deregistration = registration.clone();
    deregistration[2] = message_type::DEREGISTRATION_REQUEST_FROM_UE;
    deregistration[3] = 0x09; // switch off, 3GPP access, ngKSI 0
    let by_guti = guti_from(&local_guami(), tmsi);
    let mut by_s_tmsi = by_guti.clone();
    // The 5G-S-TMSI of `service_request`.
    by_s_tmsi.amf_set_id = 4;
    by_s_tmsi.amf_pointer = 1;
    by_s_tmsi.tmsi = 0x1122_3344;

    let messages = [
        ("registration", registration, by_guti.clone()),
        ("deregistration", deregistration, by_guti),
        ("service request", service_request(None), by_s_tmsi),
    ];
    let mut n = 800;
    for (what, message, guti) in messages {
        let mut copies = Vec::new();
        for others in [0, OTHERS] {
            rig.server.ue_auth_state.clear();
            let idle = 28_080_000 + u64::from(n);
            secured_registered_ue(&mut rig.server, idle, n);
            rig.server.ue_auth_state.with_mut(idle, |ue| {
                ue.cm_idle = true;
                ue.amf_ue.current_guti = guti.clone();
            });
            add_others(&rig.server, others);
            n += 1;
            let before = clones_on_this_thread();
            rig.connect(ASSOC, n, ue_protect(&message, 1)).await;
            copies.push(clones_on_this_thread() - before);
            assert!(
                !rig.server.ue_auth_state.contains(idle),
                "{what}: the UE was found and is on its new connection"
            );
        }
        assert!(copies[0] > 0, "{what}: the copies are counted");
        assert_eq!(copies[0], copies[1], "{what}: with {OTHERS} other UEs");
    }

    let store = &rig.server.ue_auth_state;
    let before = clones_on_this_thread();
    let found = store.find_matching(|ue| ue.amf_ue.current_guti.tmsi == 0x2808_0007);
    assert_eq!(found.map(|(id, _)| id), Some(7));
    assert_eq!(clones_on_this_thread() - before, 1);
}
