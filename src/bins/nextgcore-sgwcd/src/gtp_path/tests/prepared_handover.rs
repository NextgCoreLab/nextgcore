//! #3706: a PDN connection moves to this SGW-C with a handover (TS 23.401 §5.5.1.2.2). Until the
//! MME's Modify Bearer Request the UE uses it elsewhere, so its PGW hears nothing.

use std::sync::atomic::Ordering::SeqCst;

use nextgcore_gtp::v2::{Gtp2EbiIe, Gtp2Header, Gtp2IndicationIe};

use super::moved_session::*;
use super::*;
use crate::sxa_handler::pfcp_cause;

const MODIFICATION: u8 = 52;
const ULI: [u8; 6] = [0x10, 0x13, 0x00, 0x62, 0x00, 0x07];

/// The MME's request at the preparation: that of a TAU without the Operation Indication.
fn prepares(seq: u32, imsi: &[u8], pgw_c_teid: u32) -> Gtp2Message {
    let mut msg = moves_here(seq, imsi, pgw_c_teid);
    msg.ies
        .retain(|ie| ie.ie_type != Gtp2IeType::Indication as u8);
    msg
}

fn to_sgw(kind: Gtp2MessageType, created: &Gtp2Message, seq: u32) -> Gtp2Message {
    let sgw = f_teid(created, 0).unwrap().teid;
    Gtp2Message::new(Gtp2Header::new(kind as u8, sgw, seq))
}

/// The MME's request after the HANDOVER NOTIFY, with the eNB's F-TEIDs.
fn ue_is_here(created: &Gtp2Message, seq: u32) -> Gtp2Message {
    let mut msg = to_sgw(Gtp2MessageType::ModifyBearerRequest, created, seq);
    msg.add_ie(Gtp2Ie::from_slice(Gtp2IeType::Uli as u8, 0, &ULI));
    for ebi in EBIS {
        let mut bearer = Gtp2BearerContextIe::new();
        bearer.set_ebi(ebi);
        let enb = Gtp2FTeidIe::new_ipv4(0, 0x0E00 + u32::from(ebi), [10, 8, 8, 8]);
        bearer.set_fteid(0, &enb);
        msg.add_bearer_context(0, &bearer);
    }
    msg
}

fn ends(created: &Gtp2Message, seq: u32, oi: bool) -> Gtp2Message {
    let mut msg = to_sgw(Gtp2MessageType::DeleteSessionRequest, created, seq);
    msg.add_ie(Gtp2EbiIe::new(EBIS[0]).to_ie(0));
    let indication = Gtp2IndicationIe {
        oi,
        ..Default::default()
    };
    msg.add_ie(indication.to_ie(0));
    msg
}

/// A connection that is prepared here, and the answer that the MME got.
async fn prepared(setup: &Setup, seq: u32, imsi: &[u8]) -> Gtp2Message {
    let created = setup.ask(&prepares(seq, imsi, PGW_C_TEID)).await;
    assert_eq!(cause_of(&created), gtp_cause::REQUEST_ACCEPTED);
    created
}

async fn answer(setup: &Setup, request: &Gtp2Message) -> Gtp2Message {
    setup.send(request);
    recv_s11(&setup.mme).await.expect("the MME is answered")
}

fn pgw_heard_nothing(setup: &Setup) -> bool {
    setup.pgw.msgs.lock().unwrap().is_empty()
}

/// The preparation is between the MME and here. The PGW is told when the UE is here, once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_pgw_is_told_when_the_ue_is_here_3706() {
    let setup = Setup::new(pfcp_cause::REQUEST_ACCEPTED).await;
    let imsi = imsi(0x91);
    let created = prepared(&setup, 0x200, &imsi).await;
    assert_eq!(setup.sgwu.received(ESTABLISHMENT), 1);
    for (ebi, bearer) in bearers(&created) {
        assert!(EBIS.contains(&ebi));
        assert_ne!(bearer.fteid(0).unwrap().unwrap().teid, 0, "S1-U of {ebi}");
    }
    assert_eq!(bearers(&created).len(), 2);
    assert!(pgw_heard_nothing(&setup));

    let modified = answer(&setup, &ue_is_here(&created, 0x201)).await;
    assert_eq!(cause_of(&modified), gtp_cause::REQUEST_ACCEPTED);
    let given: Vec<u8> = bearers(&modified).iter().map(|b| b.0).collect();
    assert_eq!(given, EBIS);
    assert_eq!(setup.sgwu.received(MODIFICATION), 1);
    let told = setup.pgw_got(Gtp2MessageType::ModifyBearerRequest);
    assert_eq!(told.len(), 1);
    assert_eq!(told[0].header.teid, Some(PGW_C_TEID));
    let place = told[0].get_ie(Gtp2IeType::Uli as u8, 0).unwrap();
    assert_eq!(place.value.to_vec(), ULI, "where the UE is now");
    let ue = sgwc_self().ue_find_by_imsi(&imsi).unwrap();
    let sess = sgwc_self().sess_find_by_id(ue.sess_ids[0]).unwrap();
    assert_eq!(f_teid(&told[0], 0).unwrap().teid, sess.sgw_s5c_teid);
    assert_eq!(bearers(&told[0]).len(), 2);

    // From here on it is a connection like the others.
    let modified = answer(&setup, &ue_is_here(&created, 0x202)).await;
    assert_eq!(cause_of(&modified), gtp_cause::REQUEST_ACCEPTED);
    assert_eq!(setup.pgw.msgs.lock().unwrap().len(), 1);
    setup.close();
}

/// The UE stays where it is: the connection goes here only.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_end_of_a_preparation_leaves_the_connection_3706() {
    // The MME cancels.
    let setup = Setup::new(pfcp_cause::REQUEST_ACCEPTED).await;
    let mine = imsi(0x81);
    let created = prepared(&setup, 0x210, &mine).await;
    let ended = answer(&setup, &ends(&created, 0x211, false)).await;
    assert_eq!(cause_of(&ended), gtp_cause::REQUEST_ACCEPTED);
    assert_eq!(setup.sgwu.received(DELETION), 1);
    assert!(sgwc_self()
        .ue_find_by_imsi(&mine)
        .is_none_or(|ue| ue.sess_ids.is_empty()));

    // Another preparation takes the place of the first: for the same connection (the MME lost the
    // first), then for another one.
    let first = prepared(&setup, 0x212, &mine).await;
    let second = prepared(&setup, 0x217, &mine).await;
    until(|| setup.sgwu.received(DELETION) == 2).await;
    let s1u = |msg: &Gtp2Message| bearers(msg)[0].1.fteid(0).unwrap().unwrap().teid;
    assert_ne!(s1u(&first), s1u(&second));
    let ue = sgwc_self().ue_find_by_imsi(&mine).unwrap();
    assert_eq!(ue.sess_ids.len(), 1);
    let again = setup.ask(&prepares(0x218, &mine, PGW_C_TEID + 1)).await;
    assert_eq!(cause_of(&again), gtp_cause::REQUEST_ACCEPTED);
    until(|| setup.sgwu.received(DELETION) == 3).await;
    assert!(pgw_heard_nothing(&setup));

    // The MME asks for the end at the PGW as well.
    let ended = answer(&setup, &ends(&again, 0x214, true)).await;
    assert_eq!(cause_of(&ended), gtp_cause::REQUEST_ACCEPTED);
    let deletes = pgw_deletes(&setup.pgw, 1).await;
    assert_eq!(deletes, [(Some(PGW_C_TEID + 1), Some(EBIS[0]), true)]);
    setup.close();

    // The SGW-U refuses.
    let setup = Setup::new(pfcp_cause::REQUEST_REJECTED).await;
    let refused = setup.ask(&prepares(0x215, &mine, PGW_C_TEID)).await;
    assert_ne!(cause_of(&refused), gtp_cause::REQUEST_ACCEPTED);
    assert!(sgwc_self().ue_find_by_imsi(&mine).is_none());
    assert!(pgw_heard_nothing(&setup));

    // There is no SGW-U.
    crate::pfcp_path::sxa_node()
        .unwrap()
        .drop_association_for_test(setup.sgwu.addr())
        .await;
    let refused = setup.ask(&prepares(0x216, &mine, PGW_C_TEID)).await;
    assert_eq!(cause_of(&refused), gtp_cause::NO_RESOURCES_AVAILABLE);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(pgw_heard_nothing(&setup));
    setup.close();
}

/// The UE is here and its PGW does not send its packets here: the MME hears that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_mme_hears_what_the_pgw_did_not_take_3706() {
    let refused = gtp_cause::SYSTEM_FAILURE;
    let partly = gtp_cause::REQUEST_ACCEPTED_PARTIALLY;
    let silent = gtp_cause::REMOTE_PEER_NOT_RESPONDING;
    let default_refused = gtp_cause::REQUEST_REJECTED_REASON_NOT_SPECIFIED;
    for (i, (cause, ebi, expected)) in [
        (refused, 0, refused),
        (0, 0, silent),
        (partly, EBIS[0], default_refused),
        (partly, EBIS[1], partly),
    ]
    .into_iter()
    .enumerate()
    {
        let setup = Setup::new(pfcp_cause::REQUEST_ACCEPTED).await;
        setup.pgw.modify_cause.store(cause, SeqCst);
        setup.pgw.refused_ebi.store(ebi, SeqCst);
        let imsi = imsi(0x70 + i as u8);
        let created = prepared(&setup, 0x220, &imsi).await;
        let modified = answer(&setup, &ue_is_here(&created, 0x221)).await;
        assert_eq!(cause_of(&modified), expected);
        let accepted = |b: &(u8, Gtp2BearerContextIe)| {
            let cause = b.1.cause().unwrap().map(|c| c.cause);
            cause == Some(gtp_cause::REQUEST_ACCEPTED)
        };
        let taken = bearers(&modified).iter().filter(|b| accepted(b)).count();
        assert_eq!(taken, usize::from(expected == partly));

        // Nothing was settled, so the next request tells the PGW again.
        setup
            .pgw
            .modify_cause
            .store(gtp_cause::REQUEST_ACCEPTED, SeqCst);
        setup.pgw.refused_ebi.store(0, SeqCst);
        answer(&setup, &ue_is_here(&created, 0x222)).await;
        let told = setup.pgw_got(Gtp2MessageType::ModifyBearerRequest);
        let numbers: std::collections::HashSet<_> =
            told.iter().map(|m| m.header.sequence_number).collect();
        assert_eq!(numbers.len(), if expected == partly { 1 } else { 2 });
        setup.close();
    }
}

/// Table 7.2.1-1: the MME names the PGW of a new connection too, with TEID 0.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_connection_names_its_pgw_without_a_teid_3706() {
    let setup = Setup::new(pfcp_cause::REQUEST_ACCEPTED).await;
    let mut request = csr(0x230, &imsi(0x61));
    request.add_ie(Gtp2FTeidIe::new_ipv4(7, 0, [127, 0, 0, 1]).to_ie(1));
    let created = setup.ask(&request).await;
    assert_eq!(cause_of(&created), gtp_cause::REQUEST_ACCEPTED);
    let asked = setup.pgw_got(Gtp2MessageType::CreateSessionRequest);
    assert_eq!(asked.len(), 1);
    assert!(setup
        .pgw_got(Gtp2MessageType::ModifyBearerRequest)
        .is_empty());
    setup.close();
}

/// An MME that restarted sends neither request: the preparation ends here by itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_preparation_that_nobody_ends_has_a_limit_3706() {
    use crate::moved_session::{end_late_preparations, PREPARATION_LIMIT};
    let setup = Setup::new(pfcp_cause::REQUEST_ACCEPTED).await;
    let (stays, comes) = (imsi(0x51), imsi(0x52));
    prepared(&setup, 0x240, &stays).await;
    end_late_preparations(Instant::now() + PREPARATION_LIMIT - Duration::from_secs(10));
    assert!(sgwc_self().ue_find_by_imsi(&stays).is_some());
    assert_eq!(setup.sgwu.received(DELETION), 0);

    // One whose UE has come has no limit.
    let created = prepared(&setup, 0x241, &comes).await;
    answer(&setup, &ue_is_here(&created, 0x242)).await;
    end_late_preparations(Instant::now() + PREPARATION_LIMIT);
    until(|| setup.sgwu.received(DELETION) == 1).await;
    assert!(sgwc_self().ue_find_by_imsi(&stays).is_none());
    assert!(sgwc_self().ue_find_by_imsi(&comes).is_some());
    let modify = Gtp2MessageType::ModifyBearerRequest;
    assert_eq!(setup.pgw_got(modify).len(), 1);
    assert_eq!(setup.pgw.msgs.lock().unwrap().len(), 1, "no deletion");

    // A Modify Bearer Request that comes late, and is still at the PGW, starts the time again.
    let late = imsi(0x53);
    let created = prepared(&setup, 0x243, &late).await;
    let ue = sgwc_self().ue_find_by_imsi(&late).unwrap();
    let since = Instant::now().checked_sub(PREPARATION_LIMIT / 2);
    sgwc_self().sess_modify(ue.sess_ids[0], |s| s.handover_prepared = since);
    setup.pgw.modify_cause.store(0, SeqCst);
    setup.send(&ue_is_here(&created, 0x244));
    until(|| setup.pgw_got(modify).len() == 2).await;
    end_late_preparations(Instant::now() + PREPARATION_LIMIT / 2);
    assert!(sgwc_self().ue_find_by_imsi(&late).is_some());
    setup.close();
}

/// The MME deletes the connection here while the PGW still thinks: both requests get an answer,
/// and the PGW's own, when it comes, changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deletion_overtakes_the_answer_of_the_pgw_3706() {
    let setup = Setup::new(pfcp_cause::REQUEST_ACCEPTED).await;
    setup.pgw.modify_cause.store(0, SeqCst);
    let mine = imsi(0x41);
    let created = prepared(&setup, 0x250, &mine).await;
    setup.send(&ue_is_here(&created, 0x251));
    let modify = Gtp2MessageType::ModifyBearerRequest;
    until(|| setup.pgw_got(modify).len() == 1).await;

    let ended = answer(&setup, &ends(&created, 0x252, false)).await;
    let deleted = Gtp2MessageType::DeleteSessionResponse as u8;
    assert_eq!(ended.header.message_type, deleted);
    assert_eq!(cause_of(&ended), gtp_cause::REQUEST_ACCEPTED);
    assert_eq!(setup.sgwu.received(DELETION), 1);

    let told = setup.pgw_got(modify).remove(0);
    let late = moved_session::modify_response(&told, gtp_cause::REQUEST_ACCEPTED, 0);
    let to = setup.server.local_addr();
    setup.pgw.sock.send_to(&late.encode(), to).await.unwrap();
    let modified = recv_s11(&setup.mme).await.expect("the MME is answered");
    assert_eq!(modified.header.sequence_number, 0x251);
    assert_eq!(cause_of(&modified), gtp_cause::CONTEXT_NOT_FOUND);
    let left = sgwc_self().ue_find_by_imsi(&mine);
    assert!(left.is_none_or(|ue| ue.sess_ids.is_empty()));
    assert!(setup.pgw.deletes.lock().unwrap().is_empty());
    setup.close();
}
