//! #3786: the HSS is asked for the subscription of a UE that came from 5GS in idle mode. The
//! handover is in `handover_from_5gs_tests`.

use super::*;
use crate::fd_path::DiameterError;
use crate::gtp_path::lock_s11;
use crate::idle_mode_tests::{is_release_command, recv, wait_pdu};
use crate::moved_ue::tests::{
    answer, connection as pdn, creates, downlink_nas, installed, lbi, nothing_more, oi, setup,
    start_now, wait_accept, Moved,
};
use nextgcore_diameter::s6a::{ApnConfiguration, SubscriptionData};
use std::net::UdpSocket;

const CREATE: u8 = 32;
const DELETE: u8 = 36;
const SUCCESS: u32 = 2001;

/// The numbers of the requests to the stand-in HSS, for each UE that has one.
pub(crate) fn hss() -> MutexGuard<'static, HashMap<u64, Vec<u64>>> {
    static HSS: OnceLock<Mutex<HashMap<u64, Vec<u64>>>> = OnceLock::new();
    HSS.get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// The requests for `mme_ue_id` until now.
pub(crate) fn asked(mme_ue_id: u64) -> Vec<u64> {
    hss().get(&mme_ue_id).cloned().unwrap_or_default()
}

pub(crate) fn accepts(apns: &[&str]) -> UlaMessage {
    let apn = |name: &&str| ApnConfiguration {
        service_selection: name.to_string(),
        pdn_type: 1,
        qci: 5,
        arp_priority_level: 2,
        ..Default::default()
    };
    UlaMessage {
        result_code: SUCCESS,
        experimental_result_code: None,
        error_diagnostic: None,
        ula_flags: 0,
        subscription_data: SubscriptionData {
            ambr_uplink: 30_000_000,
            ambr_downlink: 60_000_000,
            apn_configs: apns.iter().map(apn).collect(),
            ..Default::default()
        },
    }
}

/// An answer with the Result-Code `result` or the Experimental-Result-Code `experimental`.
pub(crate) fn fails(result: u32, experimental: Option<u32>) -> UlaMessage {
    UlaMessage {
        result_code: result,
        experimental_result_code: experimental,
        ..accepts(&[])
    }
}

fn age(mme_ue_id: u64, by: Duration) {
    questions().get_mut(&mme_ue_id).unwrap().asked -= by;
}

/// The UE `n` came with EBI 5 and 6, the Serving GW has both, and the HSS is asked.
fn moved(sgw: &UdpSocket, n: u32) -> (Moved, MovedTau, u64) {
    let ue = installed(n, vec![pdn(&[5], 0xA5), pdn(&[6], 0xA6)]);
    hss().insert(ue.mme_ue_id, Vec::new());
    let tau = start_now(&ue);
    for request in creates(sgw, 2) {
        assert!(asked(ue.mme_ue_id).is_empty(), "the Serving GW is first");
        answer(sgw, &request, 16, &[lbi(&request.0)]);
    }
    crate::moved_ue::tests::wait_until("the question", || asked(ue.mme_ue_id).len() == 1);
    assert!(crate::moved_ue::waits(ue.mme_ue_id));
    assert!(ue.nas().is_empty(), "the TAU ACCEPT waits for the HSS");
    let number = asked(ue.mme_ue_id)[0];
    (ue, tau, number)
}

/// What the moved PDN connections and their bearers are.
fn state(ue: &Moved) -> String {
    let ctx = mme_self();
    let sessions = ue.ue().unwrap().sess_list;
    let sessions = sessions.iter().map(|id| ctx.sess_find_by_id(*id).unwrap());
    let all = sessions.map(|s| {
        let bearers = s.bearer_list.iter().map(|id| ctx.bearer_find_by_id(*id));
        format!("{s:?} {:?}", bearers.collect::<Vec<_>>())
    });
    all.collect()
}

fn subscribed(ue: &Moved) -> Vec<String> {
    let names = ue.ue().unwrap().session.into_iter().map(|s| s.name);
    names.collect()
}

/// The UE asks for a PDN connection for `apn` with PTI `pti`.
fn wants(ue: &Moved, pti: u8, apn: &str) {
    let ctx = mme_self();
    let mme_ue = ue.ue().unwrap();
    let enb_ue = ctx.enb_ue_find_by_id(mme_ue.enb_ue_id).unwrap();
    let mut esm = vec![0x02, pti, 0xd0, 0x11, 0x28];
    esm.extend([apn.len() as u8 + 1, apn.len() as u8]);
    esm.extend(apn.as_bytes());
    crate::nas_dispatch::handle_esm_message(ctx, &enb_ue, &mme_ue, &esm);
}

/// The EBI in the Create Session Request for a further PDN connection.
fn further_ebi(sgw: &UdpSocket) -> u8 {
    let (request, _) = recv(sgw, CREATE);
    let bearers = crate::moved_ue::tests::bearers(&request);
    assert_eq!(bearers.len(), 1);
    bearers[0].ebi().unwrap()
}

/// The issue: the subscription is here with the TAU ACCEPT, and a further PDN connection can be
/// set up. The moved ones stay as they are, also when their APNs are not subscribed.
#[test]
fn the_subscription_comes_before_the_tau_accept_3786() {
    let _guard = lock_s11();
    let (sgw, _route) = setup();
    crate::pdn_connection::clear_for_test();
    let (ue, _, number) = moved(&sgw, 40);
    let before = state(&ue);
    let ctx = mme_self();
    // Another request of the UE has another number.
    on_answer(ctx, ue.mme_ue_id, number + 1, Ok(accepts(&["other"])));
    assert!(ue.nas().is_empty() && subscribed(&ue).is_empty());

    let ula = accepts(&["corp", "ims"]);
    on_answer(ctx, ue.mme_ue_id, number, Ok(ula));
    assert_eq!(wait_accept(&ue), 1 << 5 | 1 << 6);
    assert!(!crate::moved_ue::waits(ue.mme_ue_id));
    assert_eq!(subscribed(&ue), ["corp", "ims"]);
    assert_eq!(state(&ue), before);
    let ambr = ue.ue().unwrap().ambr;
    assert_eq!((ambr.uplink, ambr.downlink), (30_000_000, 60_000_000));
    nothing_more(&sgw);

    wants(&ue, 3, "corp");
    assert_eq!(further_ebi(&sgw), 7);
    assert_eq!(ue.connections(), [5, 6, 7]);
    assert_eq!(asked(ue.mme_ue_id).len(), 1);
    crate::pdn_connection::clear_for_test();
}

/// TS 29.272 Table A.1: the UE is told, and the connections go at the Serving GW. The PDN GW does
/// not hear of it.
#[test]
fn a_subscriber_that_the_hss_refuses_gets_a_tau_reject_3786() {
    let _guard = lock_s11();
    let (sgw, _route) = setup();
    for (n, code, cause) in [
        (41, 5001, 8),
        (42, 5004, 11),
        (43, 5420, 15),
        (44, 5421, 15),
    ] {
        let (ue, _, number) = moved(&sgw, n);
        on_answer(mme_self(), ue.mme_ue_id, number, Ok(fails(0, Some(code))));
        let mut pdus = crate::s1ap_path::take_tapped_for_test(ue.enb_id)
            .into_iter()
            .map(|pdu| nextgcore_s1ap_gen::decode(&pdu).unwrap());
        let nas = pdus.next().as_ref().and_then(downlink_nas);
        assert_eq!(nas, Some(vec![0x07, 0x4b, cause]), "{code}");
        assert!(pdus.next().as_ref().and_then(is_release_command).is_some());
        let mut deleted: Vec<_> = (0..2)
            .map(|_| recv(&sgw, DELETE).0)
            .map(|delete| (lbi(&delete), oi(&delete)))
            .collect();
        deleted.sort_unstable();
        assert_eq!(deleted, [(5, false), (6, false)]);
        assert!(ue.connections().is_empty());
        assert!(!waits(ue.mme_ue_id));
    }
}

/// What says nothing about the subscriber does not end the connections of the UE. The HSS is asked
/// again, but not at once.
#[test]
fn without_a_decision_of_the_hss_the_ue_stays_3786() {
    let _guard = lock_s11();
    let (sgw, _route) = setup();
    crate::pdn_connection::clear_for_test();
    let ctx = mme_self();
    let answers = [
        Err(DiameterError::BuildFailed),
        Ok(fails(3002, None)),
        Ok(fails(3004, None)),
        Ok(fails(5003, None)),
        Ok(fails(5012, None)),
        Ok(fails(0, Some(4181))),
        // Without an APN: nothing of it is kept.
        Ok(accepts(&[])),
    ];
    for (n, answer) in (50..).zip(answers) {
        let (ue, _, number) = moved(&sgw, n);
        let ambr = ue.ue().unwrap().ambr;
        on_answer(ctx, ue.mme_ue_id, number, answer);
        assert_eq!(wait_accept(&ue), 1 << 5 | 1 << 6);
        let now = ue.ue().unwrap();
        assert!(now.session.is_empty());
        let rates = (now.ambr.uplink, now.ambr.downlink);
        assert_eq!(rates, (ambr.uplink, ambr.downlink));

        // A PDN CONNECTIVITY REQUEST is refused with #34, and asks again after a while.
        wants(&ue, 3, "corp");
        let reject = wait_pdu(ue.enb_id, downlink_nas);
        assert_eq!(reject[6..], [0x02, 3, 0xd1, 34]);
        assert_eq!(asked(ue.mme_ue_id), [number]);
        age(ue.mme_ue_id, ASK_AGAIN);
        wants(&ue, 4, "corp");
        assert_eq!(asked(ue.mme_ue_id), [number, number + 1]);
        assert!(!waits(ue.mme_ue_id));
        on_answer(ctx, ue.mme_ue_id, number + 1, Ok(accepts(&["corp"])));
        wants(&ue, 5, "corp");
        assert_eq!(further_ebi(&sgw), 7);
        crate::pdn_connection::clear_for_test();
    }
}

/// The UE does not wait longer than [`LIMIT`]. A late answer is for this UE and this question, and
/// a late refusal ends nothing.
#[test]
fn a_silent_hss_does_not_hold_the_tau_accept_3786() {
    let _guard = lock_s11();
    let (sgw, _route) = setup();
    let ctx = mme_self();
    for (n, late) in [
        (60, accepts(&["corp"])),
        (61, fails(0, Some(5001))),
        (62, accepts(&["corp"])),
    ] {
        let (ue, tau, number) = moved(&sgw, n);
        let id = ue.mme_ue_id;
        crate::moved_ue::expire(ctx, tau.received + LIMIT - Duration::from_millis(1));
        assert!(ue.nas().is_empty());
        crate::moved_ue::expire(ctx, tau.received + LIMIT);
        assert_eq!(wait_accept(&ue), 1 << 5 | 1 << 6);
        // One open question for each UE.
        age(id, ASK_AGAIN);
        assert!(!ask(ctx, id, None));
        assert_eq!(asked(id), [number]);

        if n == 62 {
            // The connections of the UE went before the answer.
            crate::moved_ue::stop(ctx, id);
            on_answer(ctx, id, number, Ok(late));
            assert!(subscribed(&ue).is_empty());
            continue;
        }
        let accepted = late.result_code == SUCCESS;
        on_answer(ctx, id, number, Ok(late));
        assert_eq!(subscribed(&ue).len(), usize::from(accepted));
        assert_eq!(ue.connections(), [5, 6]);
        assert!(ue.nas().is_empty());
        nothing_more(&sgw);
        // Refused: the next request asks again.
        ask(ctx, id, None);
        assert_eq!(asked(id).len(), if accepted { 1 } else { 2 });
    }
}

/// The S1 connection of the TAU REQUEST goes while the HSS is asked: the UE does not know that it
/// is here, so its connections end.
#[test]
fn a_ue_that_is_gone_before_the_answer_leaves_nothing_3786() {
    let _guard = lock_s11();
    let (sgw, _route) = setup();
    for (n, ula) in [(63, accepts(&["corp"])), (64, fails(0, Some(5001)))] {
        let (ue, _, number) = moved(&sgw, n);
        mme_self().enb_ue_remove(ue.enb_ue_id);
        on_answer(mme_self(), ue.mme_ue_id, number, Ok(ula));
        assert!(ue.is_gone());
        for _ in 0..2 {
            assert!(oi(&recv(&sgw, DELETE).0));
        }
    }
}
