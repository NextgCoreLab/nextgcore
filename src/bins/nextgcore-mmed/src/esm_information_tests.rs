//! #3826: the ESM information request procedure of an attach (TS 24.301 §6.6.1.2).

use super::*;
use crate::esm_information::{sweep, T3489_DURATION};

const PTI: u8 = 8;
const REQUEST: [u8; 3] = [0x02, PTI, 0xd9];
/// ATTACH REJECT #19 with a PDN CONNECTIVITY REJECT #53.
const REJECTED: [u8; 10] = [0x07, 0x44, 19, 0x78, 0, 4, 0x02, PTI, 0xd1, 53];

/// A UE in its attach with the subscription there and the ESM information transfer flag set, and
/// it was asked once.
fn asked_for_information(tac: u16) -> Ue {
    let ue = attached_ue(tac);
    let ctx = mme_self();
    subscribed_sessions_have(&ue, 0);
    // Nothing is at the Serving GW yet.
    for b in ctx.bearer_pool.write().unwrap().values_mut() {
        if b.mme_ue_id == ue.mme_ue_id {
            (b.sgw_s1u_teid, b.enb_s1u_teid) = (0, 0);
        }
    }
    if let Some(sgw_ue) = ctx.sgw_ue_pool.write().unwrap().get_mut(&ue.sgw_ue_id) {
        sgw_ue.sgw_s11_teid = 0;
    }
    change(&ue, |mme_ue| {
        mme_ue.attach_completed = false;
        mme_ue.imsi_authenticated = true;
    });
    from_ue(&ue, &[0x02, PTI, 0xd0, 0x11, 0xd1]);
    assert_eq!(nas(&ue), [REQUEST]);
    assert!(waits(&ue));
    ue
}

/// The PTI of the subscribed sessions. They have 0 until the UE asks for one.
fn subscribed_sessions_have(ue: &Ue, pti: u8) {
    let mut pool = mme_self().sess_pool.write().unwrap();
    let of_ue = pool.values_mut().filter(|s| s.mme_ue_id == ue.mme_ue_id);
    for sess in of_ue.filter(|s| s.session.is_some()) {
        sess.pti = pti;
    }
}

fn change(ue: &Ue, f: impl FnOnce(&mut crate::context::MmeUe)) {
    let mut pool = mme_self().mme_ue_pool.write().unwrap();
    f(pool.get_mut(&ue.mme_ue_id).unwrap());
}

/// ESM INFORMATION RESPONSE with an APN.
fn response(pti: u8, apn: &str) -> Vec<u8> {
    let mut m = vec![0x02, pti, 0xda, 0x28, apn.len() as u8 + 1, apn.len() as u8];
    m.extend_from_slice(apn.as_bytes());
    m
}

/// What the eNB got since the last call.
fn tapped(ue: &Ue) -> Vec<Vec<u8>> {
    crate::s1ap_path::take_tapped_for_test(ue.enb_id)
}

/// The ESM messages to the UE since the last look at the eNB.
fn nas(ue: &Ue) -> Vec<Vec<u8>> {
    let pdus = tapped(ue);
    let pdus = pdus.iter().map(|p| nextgcore_s1ap_gen::decode(p).unwrap());
    pdus.filter_map(|p| dl_nas(&p)).collect()
}

fn t3489_expires() {
    sweep(mme_self(), Instant::now() + T3489_DURATION);
}

fn timers(ue: &Ue) -> usize {
    let pool = mme_self().bearer_pool.read().unwrap();
    let of_ue = pool.values().filter(|b| b.mme_ue_id == ue.mme_ue_id);
    of_ue.filter(|b| b.t3489.is_running()).count()
}

fn waits(ue: &Ue) -> bool {
    timers(ue) == 1
}

/// No session is left of the UE's request, and nothing asks for its answer.
fn over(ue: &Ue) {
    assert_eq!(timers(ue), 0);
    assert_eq!(mme_self().sess_find_by_pti(ue.mme_ue_id, PTI), None);
}

/// The answer to the repeated request: one session is asked for, with its APN. The second answer
/// changes nothing.
#[test]
fn a_late_answer_starts_one_session_3826() {
    let (_guard, sgw, _route, first) = setup(0x3826);
    release(&first);
    let ue = asked_for_information(0x3827);
    let ctx = mme_self();
    sweep(ctx, Instant::now());
    assert!(nas(&ue).is_empty(), "T3489 still runs");
    t3489_expires();
    assert_eq!(nas(&ue), [REQUEST]);
    crate::nas_dispatch::activate_attach_pdn(ctx, ue.mme_ue_id);
    assert!(quiet(&sgw), "the answer is not there");

    from_ue(&ue, &response(PTI, "ims"));
    let (create, ebi, _) = create_request(&sgw);
    assert_eq!(ebi, 6);
    let apn = create.get_ie(Gtp2IeType::Apn as u8, 0).unwrap();
    assert_eq!(&apn.value[..], b"\x03ims");
    let of_request = ctx.sess_find_by_pti(ue.mme_ue_id, PTI).unwrap();
    let before = sessions(&ue);

    from_ue(&ue, &response(PTI, "internet"));
    from_ue(&ue, &[0x02, PTI, 0xd0, 0x11, 0xd1]);
    assert!(quiet(&sgw), "no second session");
    t3489_expires();
    assert!(tapped(&ue).is_empty(), "no answer and no further request");
    assert_eq!(sessions(&ue), before);
    assert_eq!(
        ctx.sess_find_by_pti(ue.mme_ue_id, PTI),
        Some(of_request),
        "the attach goes on"
    );
    assert_eq!(ctx.sess_find_by_id(of_request).unwrap().apn, "ims");
    release(&ue);
}

/// §6.6.1.2.6 a: again on the first and the second expiry, the refusal on the third.
#[test]
fn a_ue_that_never_answers_is_rejected_3826() {
    let (_guard, sgw, _route, first) = setup(0x3828);
    release(&first);
    let ue = asked_for_information(0x3829);
    let ctx = mme_self();
    for _ in 0..2 {
        t3489_expires();
        assert_eq!(nas(&ue), [REQUEST]);
        assert!(waits(&ue));
    }
    t3489_expires();
    let sent = tapped(&ue);
    assert_eq!(sent.len(), 2);
    assert!(
        sent[0].windows(REJECTED.len()).any(|w| w == REJECTED),
        "{:02x?}",
        sent[0]
    );
    let release_command = nextgcore_s1ap_gen::decode(&sent[1]).unwrap();
    assert!(crate::idle_mode_tests::is_release_command(&release_command).is_some());
    over(&ue);

    // Too late, and so is the subscription.
    from_ue(&ue, &response(PTI, "ims"));
    crate::nas_dispatch::activate_attach_pdn(ctx, ue.mme_ue_id);
    t3489_expires();
    assert!(tapped(&ue).is_empty());
    assert!(quiet(&sgw));
    release(&ue);
}

/// The types of the messages that the Serving GW got.
fn asked_of_the_sgw(sgw: &UdpSocket) -> Vec<u8> {
    let wait = Some(Duration::from_millis(300));
    sgw.set_read_timeout(wait).unwrap();
    let mut buf = [0u8; 4096];
    std::iter::from_fn(|| sgw.recv_from(&mut buf).ok().map(|_| buf[1])).collect()
}

/// The timer ends with the attach, however that ends.
#[test]
fn nothing_is_sent_after_the_end_of_the_attach_3826() {
    let (_guard, sgw, _route, first) = setup(0x382a);
    release(&first);
    let ctx = mme_self();
    let of_ue = |ue: &Ue| ctx.mme_ue_find_by_id(ue.mme_ue_id).unwrap();

    // At once with the connection or the context.
    type End = fn(&Ue);
    let ends: [End; 3] = [
        |ue| crate::s1ap_handler::leave_s1_connection(mme_self(), ue.enb_ue_id, ue.mme_ue_id),
        |ue| assert!(mme_self().mme_ue_remove(ue.mme_ue_id)),
        |ue| {
            let old = mme_self().mme_ue_find_by_id(ue.mme_ue_id).unwrap();
            crate::nas_dispatch::end_context(mme_self(), &old);
        },
    ];
    for (tac, end) in (0x382b..).zip(ends) {
        let ue = asked_for_information(tac);
        end(&ue);
        over(&ue);
        t3489_expires();
        assert!(nas(&ue).is_empty());
        release(&ue);
    }

    // The UE has begun a detach, or the attach was refused already: the next expiry ends it, and
    // an answer starts nothing.
    let ue = asked_for_information(0x382e);
    change(&ue, |mme_ue| {
        mme_ue.nas_eps.type_ = MmeEpsType::DetachRequestFromUe
    });
    from_ue(&ue, &response(PTI, "ims"));
    t3489_expires();
    assert!(tapped(&ue).is_empty());
    over(&ue);
    release(&ue);

    let ue = asked_for_information(0x382f);
    let enb_ue = ctx.enb_ue_find_by_id(ue.enb_ue_id).unwrap();
    let cause = crate::emm_build::EmmCause::NetworkFailure;
    crate::nas_path::nas_eps_send_attach_reject(ctx, &enb_ue, &of_ue(&ue), cause, None).unwrap();
    assert_eq!(tapped(&ue).len(), 2);
    from_ue(&ue, &response(PTI, "ims"));
    t3489_expires();
    assert!(tapped(&ue).is_empty(), "one refusal");
    over(&ue);
    release(&ue);
    assert_eq!(asked_of_the_sgw(&sgw), [0u8; 0]);
}

/// §7.3.1 e: an answer that names another procedure does not count.
#[test]
fn an_answer_with_another_pti_is_not_taken_3826() {
    let (_guard, sgw, _route, first) = setup(0x3830);
    release(&first);
    let ue = asked_for_information(0x3831);
    // No session has PTI 0, as before the subscription comes: it is refused for its value.
    subscribed_sessions_have(&ue, 5);
    for pti in [0, 255] {
        from_ue(&ue, &response(pti, "ims"));
        assert!(tapped(&ue).is_empty());
    }
    subscribed_sessions_have(&ue, 0);
    from_ue(&ue, &response(77, "ims"));
    assert_eq!(nas(&ue), [[0x02, 77, 0xe8, 81]]);
    assert!(waits(&ue));
    assert!(quiet(&sgw));
    from_ue(&ue, &response(PTI, "ims"));
    assert_eq!(create_request(&sgw).1, 6);
    release(&ue);
}

/// A PDN CONNECTIVITY REQUEST that comes again is answered, and the count goes on.
#[test]
fn a_repeated_request_does_not_begin_the_count_again_3826() {
    let (_guard, _sgw, _route, first) = setup(0x3832);
    release(&first);
    let ue = asked_for_information(0x3833);
    for _ in 0..2 {
        t3489_expires();
        from_ue(&ue, &[0x02, PTI, 0xd0, 0x11, 0xd1]);
        assert_eq!(nas(&ue), [REQUEST, REQUEST]);
    }
    t3489_expires();
    assert_eq!(tapped(&ue).len(), 2, "the refusal and the release");
    over(&ue);
    release(&ue);
}

/// §7.3.1 a: the UE ignores a refusal without its PTI. An APN outside the subscription.
#[test]
fn the_refusal_of_an_apn_has_the_pti_of_the_ue_3826() {
    let (_guard, _sgw, _route, first) = setup(0x3834);
    release(&first);
    let ue = asked_for_information(0x3835);
    from_ue(&ue, &response(PTI, "other"));
    let sent = tapped(&ue);
    let refused = [0x07, 0x44, 19, 0x78, 0, 4, 0x02, PTI, 0xd1, 27];
    assert!(sent[0].windows(refused.len()).any(|w| w == refused));
    release(&ue);
}
