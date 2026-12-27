//! Extended buffering for a UE that cannot be paged for a while (#3241): what the AMF, the
//! UPF and the SMF tell each other.

use super::session_release::until;
use super::*;
use crate::pfcp_path::find_ie;
use crate::pfcp_path::stand_in::{associated_upf_with_features, StandInUpf};
use crate::ue_reachability::{UpfPolicy, TEST_OVERRIDES};
use n4_build::pfcp_ie as ie;
use serde_json::json;
use std::time::Duration;

/// What a message told the UPF: a BAR for FAR 2, the octet of a DL Buffering Duration, or what
/// a FAR does. Other rules of the session are left out.
#[derive(Debug, PartialEq)]
enum Told {
    Bar,
    Time(u8),
    Action(u16),
    Else,
}

fn told(upf: &StandInUpf) -> Vec<Told> {
    let read = |body: &Vec<u8>| {
        let far = find_ie(body, ie::UPDATE_FAR)?;
        let of_bar = find_ie(far, ie::BAR_ID) == Some(&[1])
            && find_ie(far, ie::FAR_ID) == Some(&[0, 0, 0, 2])
            && find_ie(far, ie::APPLY_ACTION).is_none();
        let created = find_ie(body, ie::CREATE_BAR).map(|bar| find_ie(bar, ie::BAR_ID));
        let updated = find_ie(body, ie::UPDATE_BAR_REQUEST);
        let time = updated.and_then(|bar| find_ie(bar, ie::DL_BUFFERING_DURATION));
        let action = find_ie(far, ie::APPLY_ACTION).map(n4_build::decode_apply_action);
        Some(match (created, time) {
            (Some(Some([1])), None) if of_bar => Told::Bar,
            (None, Some([octet])) if of_bar => Told::Time(*octet),
            (None, None) => action.map_or(Told::Else, Told::Action),
            _ => Told::Else,
        })
    };
    upf.modification_bodies().iter().filter_map(read).collect()
}

/// Ends the test's policy and hold.
struct Overrides;

impl Drop for Overrides {
    fn drop(&mut self) {
        *TEST_OVERRIDES.lock().unwrap() = (None, None);
    }
}

async fn upf_with(dbdm: bool) -> StandInUpf {
    associated_upf_with_features(nextgcore_pfcp::types::UpFunctionFeatures {
        ftup: true,
        dbdm,
        ..Default::default()
    })
    .await
}

/// A session without user plane, and its CP F-SEID. The UPF has been told nothing.
async fn idle_session(upf: &StandInUpf, supi: &str, amf_port: u16) -> (String, u64) {
    let reference = qos_mon_another_session_1390(upf, supi, 5, amf_port).await;
    mark_up_cnx_state(&reference, context::UpCnxState::Deactivated);
    if let Ok(ctx) = smf_self().read() {
        let mut bindings = ctx.policy_bindings.write().unwrap();
        bindings.get_mut(&reference).unwrap().callback_tokens = true;
    }
    upf.modification_bodies.lock().unwrap().clear();
    let seid = smf_n4_seid_for(&reference);
    (reference, seid)
}

async fn report(upf: &StandInUpf, seid: u64) {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    handle_pfcp_session_report(&socket, &dldr_report_packet(seid, 9), upf.client.peer()).await;
}

fn transfer(seen: &AmfSeen1707, n: usize) -> serde_json::Value {
    requests_1707(seen, "POST", "/n1-n2-messages")[n].1.clone()
}

/// The time comes in the AMF's refusal, or in its notification after a paging that failed.
/// The UPF gets it, and is told to stop when the UE is reachable or the time is over.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_upf_buffers_for_the_time_that_the_amf_says_3241() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _seeded = crate::context::SeededState::track();
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let sleeping = json!({
        "error": { "status": 504, "cause": "UE_NOT_REACHABLE" },
        "errInfo": { "maxWaitingTime": 600 },
    });
    let answers = vec![(504, sleeping), attempting_1631()];
    let (amf, port, seen) = reachability_amf_1707(answers).await;
    let upf = upf_with(true).await;
    let (reference, seid) = idle_session(&upf, "imsi-001010000324101", port).await;

    report(&upf, seid).await;
    assert_eq!(transfer(&seen, 0)["extBufSupport"], true);
    until("the time", || told(&upf).len() >= 2).await;
    // 610 seconds, in minutes.
    assert_eq!(told(&upf), [Told::Bar, Told::Time(0x2b)]);
    assert!(ue_reachability::ue_unreachable_holds(&reference));
    await_requests_1707(&seen, "POST", "/namf-evts/v1/subscriptions", 1).await;
    let (_, sub) = requests_1707(&seen, "POST", "/namf-evts/v1/subscriptions")[0].clone();
    let token = reachability_token_1707(&sub, &reference);
    let reachable = notify_reachability_1707(&reference, &token, "REACHABLE").await;
    assert_eq!(reachable, 204);
    until("the end", || told(&upf).len() >= 3).await;
    assert_eq!(told(&upf)[2], Told::Time(0));

    // The UPF reports what it holds: the UE is paged, and does not answer.
    report(&upf, seid).await;
    assert_eq!(transfers_1707(&seen), 2);
    let _clear = Overrides;
    *TEST_OVERRIDES.lock().unwrap() = (None, Some(Duration::from_secs(2)));
    let failed = json!({
        "cause": "UE_NOT_RESPONDING",
        "n1n2MsgDataUri": "http://amf/namf-comm/v1/ue-contexts/x/n1-n2-messages/1",
        "maxWaitingTime": 60,
    });
    let token = failure_token_1631(&transfer(&seen, 1), &reference);
    assert_eq!(notify_failure_1631(&reference, &token, failed).await, 204);
    until("the time again", || told(&upf).len() >= 4).await;
    // Not longer than the hold of the record. The BAR is there already.
    assert_eq!(told(&upf)[3], Told::Time(6));
    assert!(ue_reachability::ue_unreachable_holds(&reference));
    until("the end of the time", || told(&upf).len() >= 5).await;
    assert_eq!(told(&upf)[4], Told::Time(0));
    assert!(!ue_reachability::ue_unreachable_holds(&reference));

    drop_session_for_retry(&reference);
    amf.stop().await.expect("stop");
}

/// Without the feature at the UPF, with the policy `discard`, and without a time from the
/// AMF, everything is as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_changes_without_the_feature_or_the_time_3241() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _seeded = crate::context::SeededState::track();
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let hold = Some(Duration::from_secs(30));
    let _clear = Overrides;
    let drop = vec![Told::Action(n4_build::apply_action::DROP)];
    for (n, dbdm, policy, wait, asked, expected) in [
        (1, false, UpfPolicy::Refrain, true, false, vec![]),
        (2, true, UpfPolicy::Discard, true, false, drop),
        (3, true, UpfPolicy::Refrain, false, true, vec![]),
    ] {
        *TEST_OVERRIDES.lock().unwrap() = (Some(policy), hold);
        let mut answer = not_reachable_1707();
        if wait {
            answer.1["errInfo"] = json!({ "maxWaitingTime": 600 });
        }
        let (amf, port, seen) = reachability_amf_1707(vec![answer]).await;
        let upf = upf_with(dbdm).await;
        let supi = format!("imsi-00101000032411{n}");
        let (reference, seid) = idle_session(&upf, &supi, port).await;
        report(&upf, seid).await;
        // The subscription comes after the UPF was told.
        await_requests_1707(&seen, "POST", "/namf-evts/v1/subscriptions", 1).await;
        let body = transfer(&seen, 0);
        assert_eq!(body.get("extBufSupport").is_some(), asked, "{n}");
        assert_eq!(told(&upf), expected, "{n}");
        // No BAR, and with it nothing of what a BAR can have.
        for body in upf.modification_bodies() {
            for bar in [ie::CREATE_BAR, ie::UPDATE_BAR_REQUEST] {
                assert!(find_ie(&body, bar).is_none(), "{n}");
            }
        }
        drop_session_for_retry(&reference);
        amf.stop().await.expect("stop");
    }
}
