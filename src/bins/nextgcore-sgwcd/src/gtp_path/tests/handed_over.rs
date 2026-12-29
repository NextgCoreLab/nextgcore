//! #3707: a UE takes a PDU session from 5GS to EPS without N26 (TS 23.502 §4.11.2.2). The PGW hears
//! of the handover in the Create Session Request, and sends the downlink here after the Modify
//! Bearer Request (TS 23.401 §5.3.2.1 steps 13 and 23a).

use std::sync::atomic::Ordering::SeqCst;

use nextgcore_gtp::v2::{Gtp2Header, Gtp2IndicationIe};

use super::moved_session::{bearers, f_teid, imsi, until, Setup, DELETION};
use super::*;
use crate::sxa_handler::pfcp_cause;

/// Of the stand-in PGW, for its first session.
const PGW_TEID: u32 = 0x0BEE_F001;

fn flags(msg: &Gtp2Message) -> Gtp2IndicationIe {
    msg.get_ie(Gtp2IeType::Indication as u8, 0)
        .map(|ie| Gtp2IndicationIe::decode(&ie.value).unwrap())
        .unwrap_or_default()
}

fn with(mut msg: Gtp2Message, hi: bool, uimsi: bool) -> Gtp2Message {
    let indication = Gtp2IndicationIe {
        hi,
        uimsi,
        crsi: true,
        ..Default::default()
    };
    msg.add_ie(indication.to_ie(0));
    msg
}

/// The MME's Modify Bearer Request with the eNB's F-TEID.
fn ue_is_here(created: &Gtp2Message, seq: u32, hi: bool) -> Gtp2Message {
    let sgw = f_teid(created, 0).unwrap().teid;
    let kind = Gtp2MessageType::ModifyBearerRequest as u8;
    let mut msg = Gtp2Message::new(Gtp2Header::new(kind, sgw, seq));
    let mut bearer = Gtp2BearerContextIe::new();
    bearer.set_ebi(5);
    bearer.set_fteid(0, &Gtp2FTeidIe::new_ipv4(0, 0x0E05, [10, 8, 8, 8]));
    msg.add_bearer_context(0, &bearer);
    with(msg, hi, false)
}

async fn answer(setup: &Setup, request: &Gtp2Message) -> Gtp2Message {
    setup.send(request);
    recv_s11(&setup.mme).await.expect("the MME is answered")
}

/// Both requests go to the PGW, the second one once, and the MME waits for its answer. Without
/// the indication the PGW gets the first one only.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_pgw_hears_of_a_handover_from_5gs_3707() {
    for (last, hi, uimsi) in [
        (0x21, true, false),
        (0x22, false, false),
        (0x23, true, true),
    ] {
        let setup = Setup::new(pfcp_cause::REQUEST_ACCEPTED).await;
        let imsi = imsi(last);
        let created = setup.ask(&with(csr(0x300, &imsi), hi, uimsi)).await;
        assert_eq!(cause_of(&created), gtp_cause::REQUEST_ACCEPTED);
        let asked = setup.pgw_got(Gtp2MessageType::CreateSessionRequest);
        assert_eq!(asked.len(), 1);
        assert_eq!((flags(&asked[0]).hi, flags(&asked[0]).uimsi), (hi, uimsi));
        let told = || setup.pgw_got(Gtp2MessageType::ModifyBearerRequest);
        assert!(told().is_empty(), "the UE has no bearer yet");

        // It is reached where the first request went, whatever address it gives itself.
        let ue = sgwc_self().ue_find_by_imsi(&imsi).unwrap();
        sgwc_self().sess_modify(ue.sess_ids[0], |s| {
            s.pgw_addr = Some([192, 0, 2, 9].into());
        });
        let modified = answer(&setup, &ue_is_here(&created, 0x301, hi)).await;
        assert_eq!(cause_of(&modified), gtp_cause::REQUEST_ACCEPTED);
        assert_eq!(told().len(), usize::from(hi));
        if let Some(told) = told().first() {
            assert!(flags(told).hi && !flags(told).epcosi);
            assert_eq!(told.header.teid, Some(PGW_TEID));
            let endpoint = f_teid(told, 0).unwrap();
            let before = f_teid(&asked[0], 0).unwrap();
            assert_eq!(endpoint.teid, before.teid);
            let given: Vec<u8> = bearers(told).iter().map(|b| b.0).collect();
            assert_eq!(given, [5]);
        }

        // A SERVICE REQUEST later.
        let modified = answer(&setup, &ue_is_here(&created, 0x302, false)).await;
        assert_eq!(cause_of(&modified), gtp_cause::REQUEST_ACCEPTED);
        assert_eq!(told().len(), usize::from(hi));
        setup.close();
    }
}

/// The PGW refuses, or is silent: the MME hears it, and its deletion reaches the PGW.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_mme_hears_that_the_pgw_keeps_the_downlink_3707() {
    for (last, cause, expected) in [
        (
            0x24,
            gtp_cause::CONTEXT_NOT_FOUND,
            gtp_cause::CONTEXT_NOT_FOUND,
        ),
        (0x25, 0, gtp_cause::REMOTE_PEER_NOT_RESPONDING),
    ] {
        let setup = Setup::new(pfcp_cause::REQUEST_ACCEPTED).await;
        setup.pgw.modify_cause.store(cause, SeqCst);
        let imsi = imsi(last);
        let created = setup.ask(&with(csr(0x310, &imsi), true, false)).await;
        let modified = answer(&setup, &ue_is_here(&created, 0x311, true)).await;
        assert_eq!(cause_of(&modified), expected);

        let sgw = f_teid(&created, 0).unwrap().teid;
        let kind = Gtp2MessageType::DeleteSessionRequest as u8;
        let mut delete = Gtp2Message::new(Gtp2Header::new(kind, sgw, 0x312));
        delete.add_ie(nextgcore_gtp::v2::Gtp2EbiIe::new(5).to_ie(0));
        let oi = Gtp2IndicationIe {
            oi: true,
            ..Default::default()
        };
        delete.add_ie(oi.to_ie(0));
        let ended = answer(&setup, &delete).await;
        assert_eq!(cause_of(&ended), gtp_cause::REQUEST_ACCEPTED);
        let deletes = pgw_deletes(&setup.pgw, 1).await;
        assert_eq!(deletes, [(Some(PGW_TEID), Some(5), true)]);
        until(|| setup.sgwu.received(DELETION) == 1).await;
        setup.close();
    }
}

/// The refusal of the PGW reaches the MME with its cause: "Context not found" is what tells the
/// UE that there is no such session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_mme_hears_that_there_is_no_session_3707() {
    let setup = Setup::new(pfcp_cause::REQUEST_ACCEPTED).await;
    let refused = gtp_cause::CONTEXT_NOT_FOUND;
    setup.pgw.create_cause.store(refused, SeqCst);
    let imsi = imsi(0x26);
    let answer = setup.ask(&with(csr(0x320, &imsi), true, false)).await;
    assert_eq!(cause_of(&answer), refused);
    assert!(sgwc_self().ue_find_by_imsi(&imsi).is_none());
    setup.close();
}
