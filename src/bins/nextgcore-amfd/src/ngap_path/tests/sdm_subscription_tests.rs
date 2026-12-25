//! A registration whose Nudm_SDM_Subscribe fails goes on, and the AMF subscribes later.

use super::connection_end_tests::{ended, peers, rig};
use super::integrity_failure_tests::seed_secured_ue;
use super::unconfirmed_identity_tests::Rig;
use super::*;

const ASSOC: u64 = 28_001;

/// The SDM subscriptions the UDM was asked for.
fn asked(seen: &Arc<std::sync::Mutex<Vec<String>>>) -> usize {
    let seen = seen.lock().expect("seen");
    let subscribe = |r: &&String| r.starts_with("POST ") && r.ends_with("/sdm-subscriptions");
    seen.iter().filter(subscribe).count()
}

fn seed(rig: &mut Rig, n: u32) -> (u64, u32) {
    let (id, ran) = (33_980_000 + u64::from(n), 3_398_000 + n);
    let tmsi = 0x3398_0000 + n;
    seed_secured_ue(&mut rig.server, id, ran, tmsi, 30 + n as u8, false, true);
    rig.server.ue_auth_state.with_mut(id, |s| {
        s.sdm_subscription_id = None;
        s.sdm_subscription_udm = None;
    });
    (id, ran)
}

/// The UE's registration, up to the REGISTRATION ACCEPT, and the calls after it.
async fn register(rig: &mut Rig, id: u64, ran: u32) {
    rig.server
        .complete_registration(ASSOC, id, ran)
        .await
        .expect("handled");
    rig.server.settle_steps().await;
}

async fn settle_late(rig: &mut Rig) {
    rig.server.sbi_offload.settle().await;
    rig.server.process_sbi_outcomes().await;
}

/// The UDM refuses the first subscription: the UE is accepted, and has one right after.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_registered_without_a_subscription_gets_one_later_3398() {
    let mut rig = rig().await;
    let (_nf, port, seen) = peers(&mut rig, "one sdm").await;
    let (id, ran) = seed(&mut rig, 1);
    register(&mut rig, id, ran).await;
    let ue = rig.server.ue_auth_state.get(id).expect("kept");
    assert!(ue.registration_accept_sent, "accepted");
    settle_late(&mut rig).await;
    let ue = rig.server.ue_auth_state.get(id).expect("kept");
    assert_eq!(asked(&seen), 2);
    assert_eq!(ue.sdm_subscription_id.as_deref(), Some("sub-new"));
    assert_eq!(
        ue.sdm_subscription_udm,
        Some(("127.0.0.1".to_string(), port))
    );
    assert!(ue.amf_ue.sdm_notify_token.is_some());
    assert!(!ue.sdm_subscription_due);

    // It has one now: the next Accept asks for none.
    let _ = rig.server.send_registration_accept(ASSOC, id, ran).await;
    settle_late(&mut rig).await;
    assert_eq!(asked(&seen), 2);
}

/// A UDM that refuses every one is asked again with each Accept, and nothing is undone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_udm_that_refuses_is_asked_again_with_the_next_accept_3398() {
    let mut rig = rig().await;
    let (_nf, _, seen) = peers(&mut rig, "sdm").await;
    let (id, ran) = seed(&mut rig, 2);
    register(&mut rig, id, ran).await;
    settle_late(&mut rig).await;
    assert_eq!(asked(&seen), 2);
    let ue = rig.server.ue_auth_state.get(id).expect("kept");
    assert!(ue.registration_accept_sent && ue.sdm_subscription_due);
    assert_eq!(ue.sdm_subscription_id, None);

    let _ = rig.server.send_registration_accept(ASSOC, id, ran).await;
    settle_late(&mut rig).await;
    assert_eq!(asked(&seen), 3);
    assert_eq!(ended(&seen, 0).await, Vec::<String>::new());
}

/// A UDM that takes the 3 s it has for its UDR: its subscription is the UE's, and there is
/// no second one that would report each change again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_answer_of_the_udm_leaves_one_subscription_3398() {
    let mut rig = rig().await;
    let (_nf, _, seen) = peers(&mut rig, "late sdm").await;
    let (id, ran) = seed(&mut rig, 14);
    register(&mut rig, id, ran).await;
    settle_late(&mut rig).await;
    let ue = rig.server.ue_auth_state.get(id).expect("kept");
    assert!(ue.registration_accept_sent && !ue.sdm_subscription_due);
    assert_eq!(ue.sdm_subscription_id.as_deref(), Some("sub-new"));
    assert_eq!(asked(&seen), 1);
    assert_eq!(ended(&seen, 0).await, Vec::<String>::new());
}

/// A UDM that does not answer holds the Accept up for a short time only, and a few of the
/// later calls at once, so the other exchanges of the AMF go on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_udm_does_not_hold_up_the_registration_3398() {
    let mut rig = rig().await;
    let (_nf, _, seen) = peers(&mut rig, "silent sdm").await;
    let (id, ran) = seed(&mut rig, 3);
    let begun = std::time::Instant::now();
    register(&mut rig, id, ran).await;
    let took = begun.elapsed();
    let ue = rig.server.ue_auth_state.get(id).expect("kept");
    assert!(ue.registration_accept_sent, "accepted");
    assert!(took < Duration::from_secs(6), "{took:?}");

    for n in 4..12 {
        let (id, _) = seed(&mut rig, n);
        rig.server.ue_auth_state.with_mut(id, |s| {
            s.amf_ue.supi = Some(format!("imsi-0010100033980{n:02}"));
            s.sdm_subscription_due = true;
        });
        rig.server.subscribe_late(id);
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    // The one of the registration, and a quarter of the 16 permits.
    assert_eq!(asked(&seen), 1 + 4);
    // Each answer, or its limit, lets the next one start.
    settle_late(&mut rig).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(asked(&seen), 1 + 8);
}

/// The answer comes when the UE is gone, or has a subscription: the new one is ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_subscription_nobody_needs_is_ended_3398() {
    let mut rig = rig().await;
    for (n, gone) in [(12, true), (13, false)] {
        let (nf, _, seen) = peers(&mut rig, "one sdm").await;
        let (id, ran) = seed(&mut rig, n);
        register(&mut rig, id, ran).await;
        rig.server.sbi_offload.settle().await;
        if gone {
            rig.server.ue_auth_state.remove(id);
        } else {
            rig.server.ue_auth_state.with_mut(id, |s| {
                s.sdm_subscription_id = Some("sub-own".to_string());
            });
        }
        rig.server.process_sbi_outcomes().await;
        assert_eq!(ended(&seen, 1).await.len(), 1, "gone={gone}");
        assert!(ended(&seen, 1).await[0].ends_with("/sdm-subscriptions/sub-new"));
        if let Some(ue) = rig.server.ue_auth_state.get(id) {
            assert_eq!(ue.sdm_subscription_id.as_deref(), Some("sub-own"));
        }
        nf.stop().await.expect("stop");
    }
}

/// What is logged of an answer has neither the token nor the SUPI.
#[test]
fn a_late_subscription_prints_no_token_3398() {
    let answer = sdm_subscription::LateSdmSubscription::of_test("imsi-001010000003398", "s3cret");
    let text = format!("{answer:?}");
    assert!(!text.contains("s3cret") && !text.contains("3398"), "{text}");
}
