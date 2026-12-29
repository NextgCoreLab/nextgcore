//! #3778: a further PDN connection of an attached UE (TS 23.401 §5.10.2, TS 24.301 §6.5.1),
//! on a real S11 socket with a stand-in Serving GW, the eNB side read through `s1ap_path`'s tap.

use crate::context::{mme_self, Bitrate, MmeEpsType, SessionData};
use crate::gtp_path::lock_s11;
use crate::idle_mode_tests::{
    attached, cbr_for, dl_nas, erab_setup, is_erab_release_command, quiet, recv, release, sgw,
    tau_accept_status, tau_request_with, wait_pdu, Ue, SGW_S11_TEID,
};
use nextgcore_gtp::v2::xact::Gtp2XactConfig;
use nextgcore_gtp::v2::{Gtp2BearerContextIe, Gtp2CauseIe, Gtp2FTeidIe, Gtp2IeType, Gtp2Message};
use nextgcore_s1ap::CauseRadioNetwork;
use std::net::{SocketAddr, UdpSocket};
use std::sync::MutexGuard;
use std::time::{Duration, Instant};

#[path = "esm_information_tests.rs"]
mod esm_information_tests;
#[path = "without_n26_tests.rs"]
mod without_n26_tests;

const CREATE_SESSION_REQUEST: u8 = 32;
const MODIFY_BEARER_REQUEST: u8 = 34;
const DELETE_SESSION_REQUEST: u8 = 36;
const CREATE_BEARER_RESPONSE: u8 = 96;
const RELEASE_ACCESS_BEARERS_REQUEST: u8 = 170;
const SGW_S1U_IMS: u32 = 0x3778_0006;

fn subscribed(name: &str, qci: u8) -> SessionData {
    let mut s = SessionData {
        name: name.to_string(),
        ambr: Bitrate {
            uplink: 5_000_000,
            downlink: 10_000_000,
        },
        ..Default::default()
    };
    s.qos.qci = qci;
    s.qos.arp.priority_level = 4;
    s
}

/// A UE that attached with `internet` on EBI 5 and has `ims` in its subscription too, as the
/// attach leaves it.
fn attached_ue(tac: u16) -> Ue {
    let ue = attached(tac);
    let ctx = mme_self();
    let internet = subscribed("internet", 9);
    {
        let mut pool = ctx.sess_pool.write().unwrap();
        let sess = pool.get_mut(&ue.sess_id).unwrap();
        sess.apn = internet.name.clone();
        sess.ambr = internet.ambr.clone();
        sess.session = Some(internet.clone());
        sess.pti = 1;
    }
    let ims = subscribed("ims", 5);
    let ims_sess = ctx.sess_add(ue.mme_ue_id, 0);
    let ims_bearer = ctx.bearer_add(ims_sess, ue.mme_ue_id);
    {
        let mut pool = ctx.bearer_pool.write().unwrap();
        let bearer = pool.get_mut(&ims_bearer).unwrap();
        bearer.ebi = 6;
        bearer.qos = ims.qos.clone();
    }
    {
        let mut pool = ctx.sess_pool.write().unwrap();
        let sess = pool.get_mut(&ims_sess).unwrap();
        sess.apn = ims.name.clone();
        sess.ambr = ims.ambr.clone();
        sess.session = Some(ims.clone());
        sess.bearer_list.push(ims_bearer);
    }
    let mut pool = ctx.mme_ue_pool.write().unwrap();
    let mme_ue = pool.get_mut(&ue.mme_ue_id).unwrap();
    mme_ue.nas_eps.type_ = MmeEpsType::AttachRequest;
    mme_ue.session = vec![internet, ims];
    mme_ue.num_of_session = 2;
    mme_ue.sess_list.push(ims_sess);
    drop(pool);
    crate::s1ap_path::tap_enb_for_test(ue.enb_id);
    ue
}

fn from_ue(ue: &Ue, esm: &[u8]) {
    let ctx = mme_self();
    let mme_ue = ctx.mme_ue_find_by_id(ue.mme_ue_id).unwrap();
    let enb_ue = ctx.enb_ue_find_by_id(mme_ue.enb_ue_id).unwrap();
    crate::nas_dispatch::handle_esm_message(ctx, &enb_ue, &mme_ue, esm);
}

/// PDN CONNECTIVITY REQUEST, initial request for IPv4, with `apn`.
fn pdn_request(pti: u8, apn: &str) -> Vec<u8> {
    let mut m = vec![0x02, pti, 0xd0, 0x11];
    if !apn.is_empty() {
        m.extend_from_slice(&[0x28, apn.len() as u8 + 1, apn.len() as u8]);
        m.extend_from_slice(apn.as_bytes());
    }
    m
}

fn create_request(sgw: &UdpSocket) -> (Gtp2Message, u8, SocketAddr) {
    let (msg, from) = recv(sgw, CREATE_SESSION_REQUEST);
    let bc = msg.get_ie(Gtp2IeType::BearerContext as u8, 0).unwrap();
    let ebi = Gtp2BearerContextIe::decode(&bc.value)
        .unwrap()
        .ebi()
        .unwrap();
    (msg, ebi, from)
}

/// The Serving GW accepts the Create Session Request `seq` for `ebi`: 10.45.0.7.
fn create_accepted(ue: &Ue, seq: u32, ebi: u8) -> Vec<u8> {
    let mut m = Gtp2Message::new(nextgcore_gtp::v2::Gtp2Header::new(33, ue.local_teid, seq));
    m.add_ie(Gtp2CauseIe::new(16).to_ie(0));
    m.add_ie(Gtp2FTeidIe::new_ipv4(11, SGW_S11_TEID, [127, 0, 0, 1]).to_ie(0));
    m.add_ie(nextgcore_gtp::v2::Gtp2PaaIe::ipv4([10, 45, 0, 7]).to_ie(0));
    let mut bc = Gtp2BearerContextIe::new();
    bc.set_ebi(ebi);
    bc.set_cause(&Gtp2CauseIe::new(16));
    bc.set_fteid(0, &Gtp2FTeidIe::new_ipv4(1, SGW_S1U_IMS, [10, 0, 0, 2]));
    m.add_bearer_context(0, &bc);
    m.encode().to_vec()
}

/// The next NAS message to the UE in a DOWNLINK NAS TRANSPORT.
fn to_ue(ue: &Ue) -> Vec<u8> {
    wait_pdu(ue.enb_id, dl_nas)
}

/// The eNB's answer for E-RAB 6.
fn erab_answer(ue: &Ue, failed: Option<CauseRadioNetwork>) {
    let ctx = mme_self();
    let enb_ue_id = ctx.mme_ue_find_by_id(ue.mme_ue_id).unwrap().enb_ue_id;
    let enb_ue = ctx.enb_ue_find_by_id(enb_ue_id).unwrap();
    let set_up = nextgcore_s1ap::ErabSetupItem {
        erab_id: 6,
        transport_layer_address: vec![10, 0, 0, 9],
        gtp_teid: 0x9906,
    };
    let refused = failed.map(|cause| nextgcore_s1ap::ErabFailedItem {
        erab_id: 6,
        cause: nextgcore_s1ap::Cause::RadioNetwork(cause),
    });
    crate::s1ap_handler::handle_erab_setup_response(
        ctx,
        enb_ue.enb_id,
        enb_ue.mme_ue_s1ap_id,
        enb_ue.enb_ue_s1ap_id,
        &match refused {
            None => vec![set_up],
            Some(_) => vec![],
        },
        &refused.into_iter().collect::<Vec<_>>(),
    );
}

const ACCEPT: [u8; 3] = [0x62, 0, 0xc2];
const REJECT: [u8; 5] = [0x62, 0, 0xc3, 0x58, 31];

fn setup(
    tac: u16,
) -> (
    MutexGuard<'static, ()>,
    UdpSocket,
    crate::gtp_path::S11TestRoute,
    Ue,
) {
    let guard = lock_s11();
    crate::pdn_connection::clear_for_test();
    crate::bearer_activation::clear_for_test();
    crate::gtp_path::clear_pending_creates_for_test();
    let (sgw, route) = sgw(Gtp2XactConfig::default());
    (guard, sgw, route, attached_ue(tac))
}

/// `ims` is asked for with PTI 2, and the E-RAB SETUP REQUEST for EBI 6 is out.
fn asked(ue: &Ue, sgw: &UdpSocket) -> SocketAddr {
    from_ue(ue, &pdn_request(2, "ims"));
    let (create, ebi, mme) = create_request(sgw);
    assert_eq!(ebi, 6);
    sgw.send_to(&create_accepted(ue, create.header.sequence_number, 6), mme)
        .unwrap();
    wait_pdu(ue.enb_id, erab_setup);
    mme
}

/// The Serving GW is asked to delete the session of EBI 6, and nothing is left here.
fn deleted(ue: &Ue, sgw: &UdpSocket) {
    let (delete, _) = recv(sgw, DELETE_SESSION_REQUEST);
    assert_eq!(delete.header.teid, Some(SGW_S11_TEID));
    let lbi = delete.get_ie(Gtp2IeType::Ebi as u8, 0).unwrap();
    assert_eq!(lbi.value[0] & 0x0f, 6);
    gone(ue);
}

/// Of the connection with EBI 6 nothing is left. The S11 thread sends the Delete Session Request
/// before it removes the session, so this waits for it.
fn gone(ue: &Ue) {
    let ctx = mme_self();
    let limit = Instant::now() + Duration::from_secs(5);
    while Instant::now() < limit
        && (sessions(ue) != [ue.sess_id]
            || ctx.bearer_find_by_ebi(ue.mme_ue_id, 6).is_some()
            || crate::pdn_connection::in_progress(ue.mme_ue_id, 6))
    {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(ctx.bearer_find_by_ebi(ue.mme_ue_id, 6).is_none());
    assert_eq!(sessions(ue), [ue.sess_id], "the first connection stays");
    let first = ctx.sess_find_by_id(ue.sess_id).unwrap();
    assert_eq!(
        (first.apn.as_str(), first.bearer_list.len()),
        ("internet", 1)
    );
    let bearer = ctx.bearer_find_by_id(first.bearer_list[0]).unwrap();
    assert_eq!((bearer.ebi, bearer.qos.qci), (5, 9));
    assert_ne!(bearer.sgw_s1u_teid, 0);
    let connected = ctx.mme_ue_find_by_id(ue.mme_ue_id).unwrap().enb_ue_id == ue.enb_ue_id;
    assert_eq!(bearer.enb_s1u_teid, if connected { 0x1005 } else { 0 });
    assert!(!crate::pdn_connection::in_progress(ue.mme_ue_id, 6));
}

fn t3485_expires(ue: &Ue) {
    crate::pdn_connection::age_for_test(ue.mme_ue_id, Duration::from_secs(8));
    crate::pdn_connection::sweep(mme_self(), Instant::now());
}

/// TS 23.401 §5.10.2 steps 1 to 13: an attached UE asks for `ims`.
#[test]
fn an_attached_ue_gets_a_further_pdn_connection_3778() {
    for (tac, last) in [
        (0x3778, MmeEpsType::AttachRequest),
        (0x3779, MmeEpsType::TauRequest),
        (0x377a, MmeEpsType::ServiceRequest),
    ] {
        let (_guard, sgw, _route, ue) = setup(tac);
        let ctx = mme_self();
        if let Some(mme_ue) = ctx.mme_ue_pool.write().unwrap().get_mut(&ue.mme_ue_id) {
            mme_ue.nas_eps.type_ = last;
        }
        from_ue(&ue, &pdn_request(2, "IMS"));
        let (create, ebi, mme) = create_request(&sgw);
        assert_eq!(create.header.teid, Some(SGW_S11_TEID));
        assert_eq!(ebi, 6, "a bearer identity of its own");
        let apn = create.get_ie(Gtp2IeType::Apn as u8, 0).unwrap();
        assert_eq!(&apn.value[..], b"\x03ims", "as subscribed");
        let bc = create.get_ie(Gtp2IeType::BearerContext as u8, 0).unwrap();
        let bc = Gtp2BearerContextIe::decode(&bc.value).unwrap();
        let qos = bc.get_ie(Gtp2IeType::BearerQos as u8, 0).unwrap();
        assert_eq!(qos.value[1], 5, "the subscribed QCI");
        let seq = create.header.sequence_number;
        sgw.send_to(&create_accepted(&ue, seq, ebi), mme).unwrap();

        let items = wait_pdu(ue.enb_id, erab_setup);
        let (erab, teid, nas) = &items[0];
        assert_eq!((*erab, *teid), (6, SGW_S1U_IMS));
        // EBI 6, the UE's PTI, ACTIVATE DEFAULT EPS BEARER CONTEXT REQUEST, QCI 5, the APN and
        // the address.
        assert_eq!(&nas[6..9], &[0x62, 2, 0xc1]);
        assert_eq!(nas[10], 5);
        let rest = &nas[10 + usize::from(nas[9])..];
        assert_eq!(rest[..5], [4, 3, b'i', b'm', b's']);
        assert_eq!(rest[5..11], [5, 1, 10, 45, 0, 7]);

        erab_answer(&ue, None);
        assert!(quiet(&sgw), "the UE has not accepted yet");
        from_ue(&ue, &ACCEPT);
        let (modify, _) = recv(&sgw, MODIFY_BEARER_REQUEST);
        let bearers = modify.get_ies(Gtp2IeType::BearerContext as u8);
        assert_eq!(bearers.len(), 1, "the other connection is as it was");
        let bc = Gtp2BearerContextIe::decode(&bearers[0].value).unwrap();
        let enb = bc.fteid(0).unwrap().unwrap();
        assert_eq!((bc.ebi().unwrap(), enb.teid), (6, 0x9906));
        assert!(!crate::pdn_connection::in_progress(ue.mme_ue_id, 6));
        t3485_expires(&ue);
        assert!(ctx.bearer_find_by_ebi(ue.mme_ue_id, 6).is_some());
        release(&ue);
    }
}

/// #3775: the options of the UE are in the Create Session Request of the further connection, and
/// those of the PDN GW reach the UE; a request without any gets nothing of the one before.
#[test]
fn the_options_of_a_further_pdn_connection_go_both_ways_3775() {
    const ASKED: &[u8] = &[0x80, 0x00, 0x0d, 0x00];
    const GIVEN: &[u8] = &[0x80, 0x00, 0x0d, 4, 9, 9, 9, 9];
    const EXTENDED: &[u8] = &[0x80, 0x00, 0x10, 0x02, 0x05, 0x78];
    let kinds = [Gtp2IeType::Pco as u8, Gtp2IeType::Epco as u8];
    for (tac, last, supports) in [
        (0x377b, MmeEpsType::AttachRequest, false),
        (0x377c, MmeEpsType::TauRequest, true),
    ] {
        let (_guard, sgw, _route, ue) = setup(tac);
        if let Some(mme_ue) = mme_self()
            .mme_ue_pool
            .write()
            .unwrap()
            .get_mut(&ue.mme_ue_id)
        {
            mme_ue.nas_eps.type_ = last;
            mme_ue.ue_network_capability.epco = supports;
        }
        let given = if supports { EXTENDED } else { GIVEN };
        let ie = match supports {
            true => [&[0x7b, 0, 6], EXTENDED].concat(),
            false => [&[0x27, 8], GIVEN].concat(),
        };
        let mut request = pdn_request(2, "ims");
        request.extend([0x27, 4]);
        request.extend(ASKED);
        from_ue(&ue, &request);
        let (create, ebi, mme) = create_request(&sgw);
        assert_eq!(create.get_ie(kinds[0], 0).unwrap().value, ASKED);
        let accepted = create_accepted(&ue, create.header.sequence_number, ebi);
        let mut answer = Gtp2Message::decode(&mut accepted.into()).unwrap();
        let kind = kinds[usize::from(supports)];
        answer.add_ie(nextgcore_gtp::v2::ie::Gtp2Ie::from_slice(kind, 0, given));
        sgw.send_to(&answer.encode(), mme).unwrap();
        let nas = &wait_pdu(ue.enb_id, erab_setup)[0].2;
        assert!(nas.ends_with(&ie), "{nas:02x?}");

        from_ue(&ue, &REJECT);
        deleted(&ue, &sgw);
        from_ue(&ue, &pdn_request(3, "ims"));
        let (create, ..) = create_request(&sgw);
        assert!(kinds.iter().all(|k| create.get_ie(*k, 0).is_none()));
        release(&ue);
    }
}

/// The UE can answer before the eNB does.
#[test]
fn the_answers_of_the_ue_and_the_enb_come_in_either_order_3778() {
    let (_guard, sgw, _route, ue) = setup(0x377b);
    asked(&ue, &sgw);
    from_ue(&ue, &ACCEPT);
    assert!(quiet(&sgw));
    erab_answer(&ue, None);
    recv(&sgw, MODIFY_BEARER_REQUEST);
    release(&ue);
}

/// TS 24.301 §6.5.1.4, §6.5.1.6, §7.3.1 a: what is refused, with the PTI of the UE. The Serving
/// GW does not hear of it.
#[test]
fn a_request_that_cannot_be_granted_is_refused_3778() {
    let (_guard, sgw, _route, ue) = setup(0x377c);
    let ctx = mme_self();
    let refused = |request: &[u8], cause: u8| {
        from_ue(&ue, request);
        assert_eq!(to_ue(&ue), [0x02, request[1], 0xd1, cause], "{request:x?}");
    };
    refused(&pdn_request(3, "corp"), 27);
    refused(&pdn_request(4, "internet"), 55);
    refused(&pdn_request(4, ""), 55);
    refused(&pdn_request(255, "ims"), 81);
    refused(&[0x02, 5, 0xd0, 0x14], 32);
    refused(&[0x02, 5, 0xd0, 0x16], 54);
    refused(&[0x02, 5, 0xd0], 96);
    from_ue(&ue, &pdn_request(0, "ims"));
    let mut subscription = Vec::new();
    let change = |f: &mut dyn FnMut(&mut crate::context::MmeUe)| {
        f(ctx
            .mme_ue_pool
            .write()
            .unwrap()
            .get_mut(&ue.mme_ue_id)
            .unwrap());
    };
    change(&mut |u| subscription = std::mem::take(&mut u.session));
    refused(&pdn_request(6, "ims"), 34);
    change(&mut |u| {
        u.session = std::mem::take(&mut subscription);
        u.emergency_attach = true;
    });
    refused(&pdn_request(6, "ims"), 31);
    assert!(quiet(&sgw));
    assert!(crate::s1ap_path::take_tapped_for_test(ue.enb_id).is_empty());
    release(&ue);
}

/// TS 24.301 §6.5.1.4: EBIs 5 to 15 are all used.
#[test]
fn a_ue_has_at_most_eleven_bearers_3778() {
    let (_guard, sgw, _route, ue) = setup(0x378d);
    let ctx = mme_self();
    if let Some(mme_ue) = ctx.mme_ue_pool.write().unwrap().get_mut(&ue.mme_ue_id) {
        mme_ue.session.push(subscribed("corp", 8));
    }
    let mut last = 0;
    for ebi in 7..=15 {
        last = ctx.bearer_add(ue.sess_id, ue.mme_ue_id);
        ctx.bearer_pool.write().unwrap().get_mut(&last).unwrap().ebi = ebi;
    }
    from_ue(&ue, &pdn_request(2, "corp"));
    assert_eq!(to_ue(&ue), [0x02, 2, 0xd1, 65]);
    assert!(quiet(&sgw));
    ctx.bearer_remove(last);
    from_ue(&ue, &pdn_request(3, "corp"));
    assert_eq!(create_request(&sgw).1, 15);
    release(&ue);
}

/// The PDN GW deletes the connection while it is activated (TS 23.401 §5.4.4.1): that ends the
/// activation, and the UE's late ACCEPT changes nothing.
#[test]
fn a_release_by_the_network_ends_the_activation_3778() {
    let (_guard, sgw, _route, ue) = setup(0x378e);
    crate::bearer_deactivation::clear_for_test();
    let mme = asked(&ue, &sgw);
    erab_answer(&ue, None);
    let mut m = Gtp2Message::new(nextgcore_gtp::v2::Gtp2Header::new(
        99,
        ue.local_teid,
        0x378e,
    ));
    m.add_ie(nextgcore_gtp::v2::Gtp2EbiIe::new(6).to_ie(0));
    sgw.send_to(&m.encode(), mme).unwrap();
    wait_pdu(ue.enb_id, is_erab_release_command);
    assert!(!crate::pdn_connection::in_progress(ue.mme_ue_id, 6));
    from_ue(&ue, &ACCEPT);
    t3485_expires(&ue);
    assert!(
        quiet(&sgw),
        "neither a Modify Bearer nor a Delete Session Request"
    );
    // DEACTIVATE EPS BEARER CONTEXT ACCEPT
    from_ue(&ue, &[0x62, 0, 0xce]);
    let (answer, _) = recv(&sgw, 100);
    assert_eq!(answer.header.sequence_number, 0x378e);
    gone(&ue);
    release(&ue);
}

/// The PTI of the attach is free again. The first connection keeps its session.
#[test]
fn a_pti_is_used_again_3778() {
    let (_guard, sgw, _route, ue) = setup(0x377d);
    from_ue(&ue, &pdn_request(1, "ims"));
    let (_, ebi, _) = create_request(&sgw);
    assert_eq!(ebi, 6);
    let first = mme_self().sess_find_by_id(ue.sess_id).unwrap();
    assert_eq!((first.apn.as_str(), first.pti), ("internet", 0));
    release(&ue);
}

/// TS 24.301 §6.5.1.6 a: a repeated request (T3482) does not start a second procedure.
#[test]
fn a_repeated_request_goes_on_3778() {
    let (_guard, sgw, _route, ue) = setup(0x377e);
    from_ue(&ue, &pdn_request(2, "ims"));
    let (create, _, mme) = create_request(&sgw);
    from_ue(&ue, &pdn_request(2, "ims"));
    assert!(quiet(&sgw), "one Create Session Request");
    let seq = create.header.sequence_number;
    sgw.send_to(&create_accepted(&ue, seq, 6), mme).unwrap();
    wait_pdu(ue.enb_id, erab_setup);
    from_ue(&ue, &pdn_request(2, "ims"));
    assert_eq!(to_ue(&ue)[..3], [0x62, 2, 0xc1]);
    assert!(quiet(&sgw));
    release(&ue);
}

/// The Serving GW refuses, or gives no S1-U endpoint.
#[test]
fn a_session_that_the_serving_gw_does_not_give_3778() {
    let (_guard, sgw, _route, ue) = setup(0x377f);
    from_ue(&ue, &pdn_request(2, "ims"));
    let (create, _, mme) = create_request(&sgw);
    let seq = create.header.sequence_number;
    let mut m = Gtp2Message::new(nextgcore_gtp::v2::Gtp2Header::new(33, ue.local_teid, seq));
    m.add_ie(Gtp2CauseIe::new(78).to_ie(0));
    sgw.send_to(&m.encode(), mme).unwrap();
    assert_eq!(to_ue(&ue), [0x02, 2, 0xd1, 27]);
    assert!(quiet(&sgw), "there is nothing to delete");
    gone(&ue);

    // The EBI of the failed one is not given again at once.
    from_ue(&ue, &pdn_request(3, "ims"));
    let (create, ebi, _) = create_request(&sgw);
    assert_eq!(ebi, 7);
    let seq = create.header.sequence_number;
    let mut m = Gtp2Message::new(nextgcore_gtp::v2::Gtp2Header::new(33, ue.local_teid, seq));
    m.add_ie(Gtp2CauseIe::new(16).to_ie(0));
    m.add_ie(Gtp2FTeidIe::new_ipv4(11, SGW_S11_TEID, [127, 0, 0, 1]).to_ie(0));
    let mut bc = Gtp2BearerContextIe::new();
    bc.set_ebi(7);
    bc.set_cause(&Gtp2CauseIe::new(16));
    m.add_bearer_context(0, &bc);
    sgw.send_to(&m.encode(), mme).unwrap();
    assert_eq!(to_ue(&ue), [0x02, 3, 0xd1, 38]);
    recv(&sgw, DELETE_SESSION_REQUEST);
    release(&ue);
}

/// A Serving GW that is silent (N3 is spent).
#[test]
fn a_silent_serving_gw_ends_the_request_3778() {
    let (_guard, sgw, _route, ue) = setup(0x3780);
    from_ue(&ue, &pdn_request(2, "ims"));
    let (create, _, _) = create_request(&sgw);
    let seq = create.header.sequence_number;
    let pending = crate::gtp_path::take_pending_further(seq).unwrap();
    crate::pdn_connection::answered(mme_self(), 0, pending.sess_id, None);
    assert_eq!(to_ue(&ue), [0x02, 2, 0xd1, 38]);
    gone(&ue);
    release(&ue);
}

/// TS 24.301 §6.4.1.4: the UE refuses the bearer.
#[test]
fn a_bearer_that_the_ue_refuses_is_deleted_3778() {
    let (_guard, sgw, _route, ue) = setup(0x3781);
    asked(&ue, &sgw);
    erab_answer(&ue, None);
    from_ue(&ue, &REJECT);
    wait_pdu(ue.enb_id, is_erab_release_command);
    deleted(&ue, &sgw);
    release(&ue);
}

/// The eNB has no radio resources. An ACCEPT that comes after all is answered with a
/// deactivation, and does not count for another bearer.
#[test]
fn an_e_rab_that_the_enb_refuses_ends_the_request_3778() {
    let (_guard, sgw, _route, ue) = setup(0x3782);
    asked(&ue, &sgw);
    erab_answer(&ue, Some(CauseRadioNetwork::RadioResourcesNotAvailable));
    assert_eq!(to_ue(&ue), [0x02, 2, 0xd1, 38]);
    deleted(&ue, &sgw);
    from_ue(&ue, &ACCEPT);
    assert_eq!(to_ue(&ue), [0x62, 0, 0xcd, 36]);
    release(&ue);

    // The UE was first.
    let ue = attached_ue(0x3783);
    asked(&ue, &sgw);
    from_ue(&ue, &ACCEPT);
    erab_answer(&ue, Some(CauseRadioNetwork::RadioResourcesNotAvailable));
    assert_eq!(to_ue(&ue), [0x62, 0, 0xcd, 36]);
    deleted(&ue, &sgw);
    release(&ue);
}

/// TS 24.301 §6.4.1.6 a: T3485 sends the request again four times.
#[test]
fn t3485_ends_the_activation_at_its_fifth_expiry_3778() {
    let (_guard, sgw, _route, ue) = setup(0x3784);
    asked(&ue, &sgw);
    erab_answer(&ue, None);
    crate::pdn_connection::sweep(mme_self(), Instant::now());
    assert!(crate::s1ap_path::take_tapped_for_test(ue.enb_id).is_empty());
    for _ in 0..4 {
        t3485_expires(&ue);
        assert_eq!(to_ue(&ue)[..3], [0x62, 2, 0xc1]);
    }
    assert!(quiet(&sgw));
    t3485_expires(&ue);
    wait_pdu(ue.enb_id, is_erab_release_command);
    deleted(&ue, &sgw);
    release(&ue);
}

/// The UE has accepted, and the eNB says nothing.
#[test]
fn an_enb_that_does_not_answer_ends_the_request_3778() {
    let (_guard, sgw, _route, ue) = setup(0x3785);
    asked(&ue, &sgw);
    from_ue(&ue, &ACCEPT);
    t3485_expires(&ue);
    assert!(quiet(&sgw));
    crate::pdn_connection::age_for_test(ue.mme_ue_id, Duration::from_secs(50));
    crate::pdn_connection::sweep(mme_self(), Instant::now());
    assert_eq!(to_ue(&ue), [0x62, 0, 0xcd, 36]);
    deleted(&ue, &sgw);
    release(&ue);
}

/// The S1 connection goes during the activation: the session is deleted, and a later request of
/// the UE starts again.
#[test]
fn a_ue_that_goes_idle_loses_the_activation_3778() {
    let (_guard, sgw, _route, ue) = setup(0x3786);
    asked(&ue, &sgw);
    let ctx = mme_self();
    crate::s1ap_handler::leave_s1_connection(ctx, ue.enb_ue_id, ue.mme_ue_id);
    deleted(&ue, &sgw);

    // It goes while the Serving GW is asked.
    ctx.enb_ue_associate_mme_ue(ue.enb_ue_id, ue.mme_ue_id);
    from_ue(&ue, &pdn_request(3, "ims"));
    let (create, ebi, mme) = create_request(&sgw);
    crate::s1ap_handler::leave_s1_connection(ctx, ue.enb_ue_id, ue.mme_ue_id);
    let seq = create.header.sequence_number;
    sgw.send_to(&create_accepted(&ue, seq, ebi), mme).unwrap();
    recv(&sgw, DELETE_SESSION_REQUEST);
    gone(&ue);
    release(&ue);
}

/// The session is gone when the Serving GW gives it, as after a detach.
#[test]
fn a_session_that_nobody_waits_for_is_deleted_3778() {
    let (_guard, sgw, _route, ue) = setup(0x3787);
    let ctx = mme_self();
    from_ue(&ue, &pdn_request(2, "ims"));
    let (create, ebi, mme) = create_request(&sgw);
    let sess_id = ctx.sess_find_by_pti(ue.mme_ue_id, 2).unwrap();
    crate::bearer_deactivation::delete_now(ctx, ue.mme_ue_id, &[6], Some(sess_id));
    let seq = create.header.sequence_number;
    sgw.send_to(&create_accepted(&ue, seq, ebi), mme).unwrap();
    deleted(&ue, &sgw);
    assert!(crate::s1ap_path::take_tapped_for_test(ue.enb_id).is_empty());
    release(&ue);
}

/// TS 23.401 §5.5.1.2.2: no E-RAB SETUP REQUEST during an S1 handover.
#[test]
fn the_activation_waits_for_the_end_of_a_handover_3778() {
    let (_guard, sgw, _route, ue) = setup(0x3788);
    let ctx = mme_self();
    let target = ctx.enb_ue_add(ue.enb_id, 3778);
    let handover = |on: bool| {
        let mut pool = ctx.enb_ue_pool.write().unwrap();
        pool.get_mut(&ue.enb_ue_id).unwrap().target_ue_id = match on {
            true => target,
            false => crate::context::NEXTGCORE_INVALID_POOL_ID,
        };
    };
    let sweep = || crate::pdn_connection::sweep(ctx, Instant::now());
    let tapped = || crate::s1ap_path::take_tapped_for_test(ue.enb_id);
    handover(true);
    from_ue(&ue, &pdn_request(2, "ims"));
    let (create, ebi, mme) = create_request(&sgw);
    let seq = create.header.sequence_number;
    sgw.send_to(&create_accepted(&ue, seq, ebi), mme).unwrap();
    assert!(quiet(&sgw));
    sweep();
    assert!(tapped().is_empty());
    handover(false);
    sweep();
    wait_pdu(ue.enb_id, erab_setup);

    // The eNB knows of the handover first.
    erab_answer(&ue, Some(CauseRadioNetwork::X2HandoverTriggered));
    sweep();
    assert!(tapped().is_empty());
    crate::pdn_connection::age_for_test(ue.mme_ue_id, Duration::from_secs(8));
    sweep();
    wait_pdu(ue.enb_id, erab_setup);
    erab_answer(&ue, None);
    from_ue(&ue, &ACCEPT);
    recv(&sgw, MODIFY_BEARER_REQUEST);
    release(&ue);
}

/// TS 23.401 Annex F: a dedicated bearer of the new connection waits until it is active, and it
/// is refused when that fails.
#[test]
fn a_dedicated_bearer_waits_for_its_pdn_connection_3778() {
    let (_guard, sgw, _route, ue) = setup(0x3789);
    let mme = asked(&ue, &sgw);
    sgw.send_to(&cbr_for(ue.local_teid, 0x3789, 6), mme)
        .unwrap();
    assert!(quiet(&sgw));
    crate::bearer_activation::sweep(mme_self(), Instant::now());
    assert!(crate::s1ap_path::take_tapped_for_test(ue.enb_id).is_empty());
    erab_answer(&ue, None);
    from_ue(&ue, &ACCEPT);
    recv(&sgw, MODIFY_BEARER_REQUEST);
    let items = wait_pdu(ue.enb_id, erab_setup);
    assert_eq!(items[0].0, 7);
    assert_eq!(items[0].2[6..10], [0x72, 0, 0xc5, 6], "linked to EBI 6");
    crate::bearer_activation::clear_for_test();
    release(&ue);

    let ue = attached_ue(0x378a);
    asked(&ue, &sgw);
    sgw.send_to(&cbr_for(ue.local_teid, 0x378a, 6), mme)
        .unwrap();
    assert!(quiet(&sgw));
    from_ue(&ue, &REJECT);
    recv(&sgw, CREATE_BEARER_RESPONSE);
    deleted(&ue, &sgw);
    release(&ue);
}

/// TS 23.401 §5.3.2.1 step 23: the Modify Bearer Request of the attach does not wait for an APN
/// of the subscription that the UE does not use.
#[test]
fn an_apn_that_is_not_used_does_not_hold_the_attach_up_3778() {
    let (_guard, sgw, _route, ue) = setup(0x378b);
    crate::nas_dispatch::modify_bearer_after_attach(mme_self(), ue.enb_ue_id, ue.mme_ue_id);
    let (modify, _) = recv(&sgw, MODIFY_BEARER_REQUEST);
    let bearers = modify.get_ies(Gtp2IeType::BearerContext as u8);
    assert_eq!(bearers.len(), 1);
    let bc = Gtp2BearerContextIe::decode(&bearers[0].value).unwrap();
    assert_eq!(bc.ebi().unwrap(), 5);
    release(&ue);
}

/// TS 24.301 §6.6.1.2.2, §7.3.1 e: the ESM INFORMATION REQUEST has the PTI of the UE's request.
#[test]
fn the_esm_information_request_has_the_pti_of_the_ue_3778() {
    let (_guard, _sgw, _route, ue) = setup(0x378c);
    let ctx = mme_self();
    if let Some(mme_ue) = ctx.mme_ue_pool.write().unwrap().get_mut(&ue.mme_ue_id) {
        mme_ue.attach_completed = false;
    }
    // Initial request for IPv4, with the ESM information transfer flag.
    from_ue(&ue, &[0x02, 8, 0xd0, 0x11, 0xd1]);
    assert_eq!(to_ue(&ue), [0x02, 8, 0xd9]);
    release(&ue);
}

/// Another eNB with the ID `enb`.
fn another_enb(enb: u32) -> u64 {
    let ctx = mme_self();
    let id = ctx.enb_add("127.0.0.8:36412".parse().unwrap());
    let plmn = crate::context::PlmnId::new("999", "70").to_ran_octets();
    ctx.enb_set_s1_connected_for_test(id, &plmn, nextgcore_s1ap::EnbId::Macro(enb));
    crate::s1ap_path::tap_enb_for_test(id);
    id
}

/// The eNB of `ue` asks for a handover to the eNB `enb`. What that one is asked for.
fn handover_required(ue: &Ue, enb: u32) -> nextgcore_s1ap::HandoverRequest {
    let ctx = mme_self();
    let source = ctx.enb_ue_find_by_id(ue.enb_ue_id).unwrap();
    let plmn_identity = crate::context::PlmnId::new("999", "70").to_ran_octets();
    let sent = crate::s1ap_handler::handle_handover_required(
        ctx,
        ue.enb_id,
        &nextgcore_s1ap::HandoverRequired {
            mme_ue_s1ap_id: source.mme_ue_s1ap_id,
            enb_ue_s1ap_id: source.enb_ue_s1ap_id,
            handover_type: nextgcore_s1ap::HandoverType::IntraLte,
            cause: nextgcore_s1ap::Cause::RadioNetwork(
                CauseRadioNetwork::HandoverDesirableForRadioReason,
            ),
            target_id: nextgcore_s1ap::TargetId::TargetEnbId {
                global_enb_id: nextgcore_s1ap::GlobalEnbId {
                    plmn_identity,
                    enb_id: nextgcore_s1ap::EnbId::Macro(enb),
                },
                selected_tai: nextgcore_s1ap::Tai {
                    plmn_identity,
                    tac: 1,
                },
            },
            direct_forwarding_path_availability: None,
            source_to_target_container: vec![1],
        },
    );
    match crate::s1ap_gen::test_codec::decode_s1ap_pdu(&sent[0].pdu).unwrap() {
        nextgcore_s1ap::S1apMessage::HandoverRequest(request) => request,
        other => panic!("HANDOVER REQUEST expected, got {other:?}"),
    }
}

fn erabs(request: &nextgcore_s1ap::HandoverRequest) -> Vec<u8> {
    request.erab_list.iter().map(|e| e.erab_id).collect()
}

/// TS 36.413 §8.4.2: the target eNB is asked for the E-RABs of the UE, not for an APN of the
/// subscription that the UE does not use.
#[test]
fn a_handover_moves_only_the_connections_in_use_3778() {
    let (_guard, _sgw, _route, ue) = setup(0x378f);
    let target = another_enb(0x378f);
    let request = handover_required(&ue, 0x378f);
    assert_eq!(erabs(&request), [5]);
    assert_ne!(request.erab_list[0].gtp_teid, 0);

    // From 5GS there is no source eNB: the endpoint at the Serving GW is enough.
    let ctx = mme_self();
    let first = ctx.bearer_find_by_ebi(ue.mme_ue_id, 5).unwrap();
    let mut pool = ctx.bearer_pool.write().unwrap();
    pool.get_mut(&first).unwrap().enb_s1u_teid = 0;
    drop(pool);
    let sent = crate::s1ap_handler::handover_request_from_5gs(ctx, ue.mme_ue_id, vec![1]);
    match crate::s1ap_gen::test_codec::decode_s1ap_pdu(&sent.unwrap().pdu).unwrap() {
        nextgcore_s1ap::S1apMessage::HandoverRequest(request) => assert_eq!(erabs(&request), [5]),
        other => panic!("HANDOVER REQUEST expected, got {other:?}"),
    }
    ctx.enb_remove(target);
    release(&ue);
}

/// A handover starts before the eNB has answered the E-RAB SETUP REQUEST (TS 36.413 §8.2.1.4):
/// the target gets the E-RAB after it, with the NAS message. The source refuses, or is silent.
#[test]
fn an_activation_goes_on_at_the_target_of_a_handover_3778() {
    for (enb, answer) in [
        (
            0x3790,
            Some(CauseRadioNetwork::S1IntraSystemHandoverTriggered),
        ),
        (0x3791, None),
    ] {
        let (_guard, sgw, _route, ue) = setup(enb as u16);
        let ctx = mme_self();
        let target = another_enb(enb);
        asked(&ue, &sgw);
        let request = handover_required(&ue, enb);
        assert_eq!(erabs(&request), [5], "EBI 6 has no E-RAB yet");
        if answer.is_some() {
            erab_answer(&ue, answer);
        }
        let sweep = || crate::pdn_connection::sweep(ctx, Instant::now());
        sweep();
        let mme_ue_s1ap_id = request.mme_ue_s1ap_id;
        let command = crate::s1ap_handler::handle_handover_request_acknowledge(
            ctx,
            target,
            &nextgcore_s1ap::HandoverRequestAcknowledge {
                mme_ue_s1ap_id,
                enb_ue_s1ap_id: 300,
                erab_admitted_list: vec![nextgcore_s1ap::ErabAdmittedItem {
                    erab_id: 5,
                    transport_layer_address: vec![10, 0, 0, 8],
                    gtp_teid: 0x7705,
                    dl_transport_layer_address: None,
                    dl_gtp_teid: None,
                    ul_transport_layer_address: None,
                    ul_gtp_teid: None,
                }],
                erab_failed_list: vec![],
                target_to_source_container: vec![2],
            },
        );
        assert_eq!(command.len(), 1);
        crate::s1ap_handler::handle_handover_notify_at(ctx, target, mme_ue_s1ap_id, 300, None);
        let (modify, mme) = recv(&sgw, MODIFY_BEARER_REQUEST);
        assert_eq!(modify.get_ies(Gtp2IeType::BearerContext as u8).len(), 1);
        sweep();
        let seq = modify.header.sequence_number;
        let mut m = Gtp2Message::new(nextgcore_gtp::v2::Gtp2Header::new(35, ue.local_teid, seq));
        m.add_ie(Gtp2CauseIe::new(16).to_ie(0));
        let mut bc = Gtp2BearerContextIe::new();
        bc.set_ebi(5);
        bc.set_cause(&Gtp2CauseIe::new(16));
        m.add_bearer_context(0, &bc);
        sgw.send_to(&m.encode(), mme).unwrap();
        let limit = Instant::now() + Duration::from_secs(3);
        while crate::gtp_path::handover_modification_pending(ue.mme_ue_id) {
            assert!(Instant::now() < limit);
            std::thread::sleep(Duration::from_millis(5));
        }

        sweep();
        let items = wait_pdu(target, erab_setup);
        assert_eq!(items.len(), 1);
        assert_eq!((items[0].0, items[0].1), (6, SGW_S1U_IMS));
        assert_eq!(&items[0].2[6..9], &[0x62, 2, 0xc1]);
        sweep();
        assert!(crate::s1ap_path::take_tapped_for_test(target).is_empty());
        erab_answer(&ue, None);
        from_ue(&ue, &ACCEPT);
        let (modify, _) = recv(&sgw, MODIFY_BEARER_REQUEST);
        let bearers = modify.get_ies(Gtp2IeType::BearerContext as u8);
        assert_eq!(bearers.len(), 1);
        let bc = Gtp2BearerContextIe::decode(&bearers[0].value).unwrap();
        assert_eq!(bc.ebi().unwrap(), 6);
        assert!(!crate::pdn_connection::in_progress(ue.mme_ue_id, 6));
        let first = ctx.bearer_find_by_ebi(ue.mme_ue_id, 5).unwrap();
        assert_eq!(ctx.bearer_find_by_id(first).unwrap().enb_s1u_teid, 0x7705);
        let enb_ue_id = ctx.mme_ue_find_by_id(ue.mme_ue_id).unwrap().enb_ue_id;
        ctx.enb_ue_remove(enb_ue_id);
        ctx.enb_remove(target);
        release(&ue);
    }
}

/// TS 23.502 §4.11.1.2.2: the AMF is given the connections in use, and the source eNB is told to
/// release E-RABs that it has. What the AMF was not given ends at the PDN GW too.
#[test]
fn a_handover_to_5gs_gives_the_connections_in_use_3778() {
    let given = |ue: &Ue| {
        let mme_ue = mme_self().mme_ue_find_by_id(ue.mme_ue_id).unwrap();
        let (list, ebis) = crate::s1ap_handler::pdn_connections_for_5gs(mme_self(), &mme_ue);
        (list.len(), ebis)
    };
    for (tac, activating) in [(0x3792, false), (0x3793, true)] {
        let (_guard, sgw, _route, ue) = setup(tac);
        let ctx = mme_self();
        if activating {
            asked(&ue, &sgw);
        }
        assert_eq!(given(&ue), (1, 1 << 5));
        let record = crate::n26_path::EpsTo5gsRelocation {
            mme_ue_id: ue.mme_ue_id,
            source_enb_ue_id: ue.enb_ue_id,
            sequence: 1,
            amf_peer: "127.0.0.1:2123".parse().unwrap(),
            amf_teid: None,
            given_ebis: 1 << 5,
        };
        let response = crate::n26_build::EpsTo5gsRelocationResponse {
            cause: 16,
            amf_teid: Some(1),
            set_up_ebis: Some(vec![5]),
            target_to_source_container: Some(vec![2]),
        };
        let command = crate::s1ap_handler::eps_to_5gs_handover_command(ctx, &record, &response);
        match crate::s1ap_gen::test_codec::decode_s1ap_pdu(&command[0].pdu).unwrap() {
            nextgcore_s1ap::S1apMessage::HandoverCommand(command) => {
                assert!(command.erab_to_release_list.is_empty());
            }
            other => panic!("HANDOVER COMMAND expected, got {other:?}"),
        }

        crate::s1ap_handler::release_after_eps_to_5gs(ctx, &record);
        // (Linked EBI, Operation Indication): the PDN GW deletes the session too.
        let deleted = || {
            let (delete, _) = recv(&sgw, DELETE_SESSION_REQUEST);
            let ebi = delete.get_ie(Gtp2IeType::Ebi as u8, 0).unwrap().value[0] & 0x0f;
            let flags = delete.get_ie(Gtp2IeType::Indication as u8, 0).unwrap();
            (ebi, flags.value[0] & 0x08 != 0)
        };
        assert_eq!(deleted(), (5, false));
        if activating {
            assert_eq!(deleted(), (6, true));
        }
        assert!(quiet(&sgw));
        release(&ue);
    }

    let (_guard, sgw, _route, ue) = setup(0x3794);
    asked(&ue, &sgw);
    erab_answer(&ue, None);
    from_ue(&ue, &ACCEPT);
    assert_eq!(given(&ue), (2, 1 << 5 | 1 << 6));
    release(&ue);
}

/// The UE sends its TAU REQUEST number `count` with the EPS bearer context status `status`. The
/// status in the TAU ACCEPT.
fn tau(ue: &Ue, count: u8, status: u16) -> u16 {
    let ctx = mme_self();
    if let Some(e) = ctx.enb_ue_pool.write().unwrap().get_mut(&ue.enb_ue_id) {
        e.saved.tai = ue.tai.clone();
    }
    let [low, high] = status.to_le_bytes();
    let nas_pdu = tau_request_with(count, count.into(), &[0x57, 2, low, high]);
    let uplink = crate::nas_dispatch::UplinkNas {
        enb_ue_id: ue.enb_ue_id,
        nas_pdu: &nas_pdu,
        s_tmsi: None,
    };
    crate::nas_dispatch::nas_eps_handle_uplink(ctx, uplink);
    wait_pdu(ue.enb_id, tau_accept_status).expect("an EPS bearer context status")
}

fn sessions(ue: &Ue) -> Vec<u64> {
    let ue = mme_self().mme_ue_find_by_id(ue.mme_ue_id).unwrap();
    ue.sess_list
}

/// TS 24.301 §5.5.3.2.4: a UE that uses one of two subscribed APNs has one active bearer, and both
/// sides say so. The other APN can be used afterwards. A bearer whose activation is under way is
/// not lost either.
#[test]
fn a_tau_leaves_the_apn_that_is_not_used_3790() {
    let (_guard, sgw, _route, ue) = setup(0x3795);
    let both = sessions(&ue);
    assert_eq!(tau(&ue, 0, 1 << 5), 1 << 5);
    // The last connection stays also when the UE does not name it, in any order of the list.
    let change = |list: Vec<u64>| {
        let mut pool = mme_self().mme_ue_pool.write().unwrap();
        pool.get_mut(&ue.mme_ue_id).unwrap().sess_list = list;
    };
    change(both.iter().rev().copied().collect());
    assert_eq!(tau(&ue, 1, 0), 1 << 5);
    change(both.clone());
    assert!(quiet(&sgw), "nothing is lost");
    assert_eq!(sessions(&ue), both);

    let mme = asked(&ue, &sgw);
    tau(&ue, 2, 1 << 5);
    assert!(quiet(&sgw), "the UE has not accepted EBI 6 yet");
    assert_eq!(sessions(&ue), both);
    erab_answer(&ue, None);
    from_ue(&ue, &ACCEPT);
    let (modify, _) = recv(&sgw, MODIFY_BEARER_REQUEST);
    let bc = modify.get_ie(Gtp2IeType::BearerContext as u8, 0).unwrap();
    let bc = Gtp2BearerContextIe::decode(&bc.value).unwrap();
    assert_eq!(bc.ebi().unwrap(), 6);
    assert_eq!(tau(&ue, 3, 1 << 5 | 1 << 6), 1 << 5 | 1 << 6);

    // A dedicated bearer, before the UE has it.
    sgw.send_to(&cbr_for(ue.local_teid, 0x3795, 5), mme)
        .unwrap();
    assert_eq!(wait_pdu(ue.enb_id, erab_setup)[0].0, 7);
    tau(&ue, 4, 1 << 5 | 1 << 6);
    assert!(quiet(&sgw));
    crate::bearer_activation::clear_for_test();

    // An active connection that the UE does not have is lost.
    assert_eq!(tau(&ue, 5, 1 << 5), 1 << 5);
    deleted_ebis(&sgw, &[6]);
    assert_eq!(sessions(&ue), [ue.sess_id]);
    release(&ue);
}

/// The Serving GW gets Delete Session Requests for the default bearers `ebis`, and nothing more.
fn deleted_ebis(sgw: &UdpSocket, ebis: &[u8]) {
    for ebi in ebis {
        let (delete, _) = recv(sgw, DELETE_SESSION_REQUEST);
        let lbi = delete.get_ie(Gtp2IeType::Ebi as u8, 0).unwrap();
        assert_eq!(lbi.value[0] & 0x0f, *ebi);
    }
    assert!(quiet(sgw));
}

/// A detach deletes what the Serving GW has, or will have when it answers.
#[test]
fn a_detach_deletes_no_apn_that_is_not_used_3790() {
    let (_guard, sgw, _route, ue) = setup(0x3796);
    let detach = |ue: &Ue| {
        let action = crate::s11_build::GtpDeleteAction::NoAction;
        crate::gtp_path::send_delete_all_sessions(mme_self(), None, ue.mme_ue_id, action).unwrap()
    };
    assert_eq!(detach(&ue).len(), 1);
    deleted_ebis(&sgw, &[5]);
    release(&ue);

    let ue = attached_ue(0x3797);
    from_ue(&ue, &pdn_request(2, "ims"));
    create_request(&sgw);
    assert_eq!(detach(&ue).len(), 2);
    deleted_ebis(&sgw, &[5, 6]);
    release(&ue);
}

/// TS 23.401 §5.3.4.3: downlink data for a UE whose S1-U the Serving GW released, in a
/// notification without an EBI: the S1 release begins.
#[test]
fn a_notification_is_not_about_an_apn_that_is_not_used_3790() {
    let (_guard, sgw, _route, ue) = setup(0x3798);
    let ctx = mme_self();
    let first = ctx.bearer_find_by_ebi(ue.mme_ue_id, 5).unwrap();
    let notify = || {
        let notify = crate::s11_handler::downlink_data_notification_for_bearer;
        notify(ctx, ue.local_teid, None).1
    };
    assert_eq!(notify(), crate::s11_build::GtpCause::RequestAccepted);
    assert!(quiet(&sgw), "the Serving GW does not have the endpoint yet");
    if let Some(b) = ctx.bearer_pool.write().unwrap().get_mut(&first) {
        b.enb_s1u_at_sgw = Some((b.enb_s1u_teid, b.enb_s1u_ip.clone()));
    }
    assert_eq!(notify(), crate::s11_build::GtpCause::RequestAccepted);
    recv(&sgw, RELEASE_ACCESS_BEARERS_REQUEST);
    release(&ue);
}
