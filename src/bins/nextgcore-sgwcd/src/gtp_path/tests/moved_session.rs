//! #3703: a PDN connection that exists already moves to this SGW-C, over real sockets with a
//! stand-in for the MME, the PGW and the SGW-U.

use std::sync::atomic::Ordering::SeqCst;

use nextgcore_gtp::v2::{Gtp2CauseIe, Gtp2EbiIe, Gtp2Header, Gtp2IndicationIe};
use nextgcore_pfcp::message::SessionEstablishmentRequest;

use std::net::Ipv6Addr;

use super::*;
use crate::pfcp_path::ProcessStateGuard;
use crate::sxa_handler::pfcp_cause;

pub(super) const PGW_C_TEID: u32 = 0x0BEE_0001;
pub(super) const ESTABLISHMENT: u8 = 50;
pub(super) const DELETION: u8 = 54;
/// Of the PDN connection: the default bearer, and a dedicated one.
pub(super) const EBIS: [u8; 2] = [6, 7];

/// The answer of the stand-in PGW: `cause`, and `refused` as a bearer it did not modify.
pub(super) fn modify_response(request: &Gtp2Message, cause: u8, refused: u8) -> Gtp2Message {
    let sgw = f_teid(request, 0).map(|f| f.teid).unwrap_or(0);
    let seq = request.header.sequence_number;
    let kind = Gtp2MessageType::ModifyBearerResponse as u8;
    let mut msg = Gtp2Message::new(Gtp2Header::new(kind, sgw, seq));
    msg.add_ie(Gtp2CauseIe::new(cause).to_ie(0));
    for (ebi, _) in bearers(request) {
        let cause = if ebi == refused {
            gtp_cause::NO_RESOURCES_AVAILABLE
        } else {
            gtp_cause::REQUEST_ACCEPTED
        };
        let mut bearer = Gtp2BearerContextIe::new();
        bearer.set_ebi(ebi);
        bearer.set_cause(&Gtp2CauseIe::new(cause));
        msg.add_bearer_context(0, &bearer);
    }
    msg
}

pub(super) fn f_teid(msg: &Gtp2Message, instance: u8) -> Option<Gtp2FTeidIe> {
    let ie = msg.get_ie(Gtp2IeType::FTeid as u8, instance)?;
    Gtp2FTeidIe::decode(&ie.value).ok()
}

pub(super) fn bearers(msg: &Gtp2Message) -> Vec<(u8, Gtp2BearerContextIe)> {
    msg.get_ies(Gtp2IeType::BearerContext as u8)
        .into_iter()
        .map(|ie| Gtp2BearerContextIe::decode(&ie.value).unwrap())
        .map(|bearer| (bearer.ebi().unwrap(), bearer))
        .collect()
}

fn pgw_u_teid(ebi: u8) -> u32 {
    0x0BEE_1000 + u32::from(ebi)
}

/// The MME's request for a UE that comes with a TAU. The dedicated bearer stands first, so only
/// the Linked EPS Bearer ID tells which one is the default.
pub(super) fn moves_here(seq: u32, imsi: &[u8], pgw_c_teid: u32) -> Gtp2Message {
    let mut msg = csr(seq, imsi);
    msg.ies.retain(|ie| {
        ie.ie_type != Gtp2IeType::BearerContext as u8 && ie.ie_type != Gtp2IeType::Paa as u8
    });
    let indication = Gtp2IndicationIe {
        oi: true,
        epcosi: true,
        ..Default::default()
    };
    msg.add_ie(indication.to_ie(0));
    msg.add_ie(Gtp2FTeidIe::new_ipv4(7, pgw_c_teid, [127, 0, 0, 1]).to_ie(1));
    msg.add_ie(Gtp2PaaIe::ipv4([10, 45, 0, 9]).to_ie(0));
    msg.add_ie(Gtp2EbiIe::new(EBIS[0]).to_ie(0));
    for ebi in EBIS.into_iter().rev() {
        let mut bearer = Gtp2BearerContextIe::new();
        bearer.set_ebi(ebi);
        bearer.set_bearer_qos(&Gtp2BearerQosIe::new(ebi, 0, 0, 0, 0));
        let pgw_u = Gtp2FTeidIe::new_ipv4(5, pgw_u_teid(ebi), [10, 9, 9, ebi]);
        bearer.set_fteid(3, &pgw_u);
        msg.add_bearer_context(0, &bearer);
    }
    msg
}

pub(super) struct Setup {
    ambient: ProcessStateGuard,
    pub(super) sgwu: StandInSgwu,
    pub(super) pgw: StandInPgw,
    pub(super) server: GtpcServer,
    pub(super) mme: UdpSocket,
}

impl Setup {
    pub(super) async fn new(sgwu_cause: u8) -> Self {
        let ambient = crate::pfcp_path::process_state_test_guard().await;
        let sgwu = stand_in_sgwu(&ambient, sgwu_cause, Duration::ZERO).await;
        let pgw = with_stand_in_pgw().await;
        let server = test_server(&ambient, 200, 1);
        set_s11_server(server.clone());
        Self {
            ambient,
            sgwu,
            pgw,
            server,
            mme: client(),
        }
    }

    pub(super) fn send(&self, msg: &Gtp2Message) {
        let to = self.server.local_addr();
        self.mme.send_to(&msg.encode(), to).unwrap();
    }

    pub(super) async fn ask(&self, msg: &Gtp2Message) -> Gtp2Message {
        self.send(msg);
        let answer = recv_s11(&self.mme).await.expect("the MME is answered");
        let kind = Gtp2MessageType::CreateSessionResponse as u8;
        assert_eq!(answer.header.message_type, kind);
        assert_eq!(answer.header.sequence_number, msg.header.sequence_number);
        assert_eq!(answer.header.teid, Some(0xAA01));
        answer
    }

    pub(super) fn pgw_got(&self, kind: Gtp2MessageType) -> Vec<Gtp2Message> {
        pgw_got(&self.pgw, kind)
    }

    /// The PGW is told to delete the connection `teid`, and nothing of `imsi` is left here.
    async fn ended(&self, imsi: &[u8], teid: u32) {
        let deletes = pgw_deletes(&self.pgw, 1).await;
        assert_eq!(deletes[0], (Some(teid), Some(EBIS[0]), true));
        assert!(sgwc_self().ue_find_by_imsi(imsi).is_none());
    }

    pub(super) fn close(self) {
        sgwc_self().set_pgw_s5c_peer(None);
        self.server.close();
        drop(self.ambient);
    }
}

pub(super) fn imsi(last: u8) -> [u8; 7] {
    [0x31, 0x31, 0x31, 0x31, 0x37, 0x03, last]
}

/// The PGW gets a Modify Bearer Request and no Create Session Request, for all bearers, once
/// the SGW-U has their rules.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_that_exists_is_modified_at_its_pgw_3703() {
    let setup = Setup::new(pfcp_cause::REQUEST_ACCEPTED).await;
    let imsi = imsi(0xf1);
    let request = moves_here(0x3703, &imsi, PGW_C_TEID);
    let answer = setup.ask(&request).await;
    assert_eq!(cause_of(&answer), gtp_cause::REQUEST_ACCEPTED);

    assert!(setup
        .pgw_got(Gtp2MessageType::CreateSessionRequest)
        .is_empty());
    let modify = setup.pgw_got(Gtp2MessageType::ModifyBearerRequest);
    assert_eq!(modify.len(), 1);
    let modify = &modify[0];
    assert_eq!(modify.header.teid, Some(PGW_C_TEID));
    // #3811: that the extended PCO is supported.
    let flags = modify.get_ie(Gtp2IeType::Indication as u8, 0).unwrap();
    let flags = Gtp2IndicationIe::decode(&flags.value).unwrap();
    assert_eq!((flags.epcosi, flags.hi), (true, false));
    let ue = sgwc_self().ue_find_by_imsi(&imsi).unwrap();
    let sess = sgwc_self().sess_find_by_id(ue.sess_ids[0]).unwrap();
    assert_eq!(f_teid(modify, 0).unwrap().teid, sess.sgw_s5c_teid);
    for kind in [Gtp2IeType::Uli, Gtp2IeType::ServingNetwork] {
        let of = |msg: &Gtp2Message| msg.get_ie(kind as u8, 0).unwrap().value.to_vec();
        assert_eq!(of(modify), of(&request));
    }

    // Both ends of every tunnel: the SGW-U's own on S5/S8 goes to the PGW, that on S1-U to the
    // MME, and the PGW-U's into the uplink rules.
    let rules = setup.sgwu.requests(ESTABLISHMENT);
    assert_eq!(rules.len(), 1);
    let rules = SessionEstablishmentRequest::decode(&mut Bytes::from(rules[0].clone())).unwrap();
    let own: Vec<u32> = rules
        .create_pdrs
        .iter()
        .filter_map(|p| p.pdi.local_f_teid.as_ref().map(|f| f.teid))
        .collect();
    let uplinks: Vec<_> = rules
        .create_fars
        .iter()
        .filter_map(|f| {
            f.forwarding_parameters
                .as_ref()?
                .outer_header_creation
                .as_ref()
        })
        .map(|o| (o.teid.unwrap(), o.ipv4_addr.unwrap()))
        .collect();
    assert_eq!(uplinks, EBIS.map(|e| (pgw_u_teid(e), [10, 9, 9, e])));
    assert_eq!(own.len(), 4);
    let (to_pgw, to_mme) = (bearers(modify), bearers(&answer));
    for (i, ebi) in EBIS.into_iter().enumerate() {
        assert_eq!((to_pgw[i].0, to_mme[i].0), (ebi, ebi));
        let s5 = to_pgw[i].1.fteid(1).unwrap().unwrap().teid;
        let s1 = to_mme[i].1.fteid(0).unwrap().unwrap().teid;
        assert!(own.contains(&s5) && own.contains(&s1) && s5 != s1);
    }
    assert_eq!(to_mme.len(), 2);
    assert!(pgw_got(&setup.pgw, Gtp2MessageType::DeleteSessionRequest).is_empty());
    setup.close();
}

/// Whoever stops the move, the MME hears of it and the PDN connection ends everywhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_move_that_fails_ends_the_connection_at_the_pgw_3703() {
    let refused = gtp_cause::SYSTEM_FAILURE;
    let silent = gtp_cause::REMOTE_PEER_NOT_RESPONDING;
    // The PGW refuses, does not answer, or refuses the default bearer.
    for (i, (cause, ebi, expected)) in [
        (refused, 0, refused),
        (0, 0, silent),
        (
            gtp_cause::REQUEST_ACCEPTED_PARTIALLY,
            EBIS[0],
            gtp_cause::REQUEST_REJECTED_REASON_NOT_SPECIFIED,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let setup = Setup::new(pfcp_cause::REQUEST_ACCEPTED).await;
        setup.pgw.modify_cause.store(cause, SeqCst);
        setup.pgw.refused_ebi.store(ebi, SeqCst);
        let imsi = imsi(0xe0 + i as u8);
        let answer = setup.ask(&moves_here(0x100, &imsi, PGW_C_TEID)).await;
        assert_eq!(cause_of(&answer), expected);
        setup.ended(&imsi, PGW_C_TEID).await;
        until(|| setup.sgwu.received(DELETION) == 1).await;
        setup.close();
    }

    // The SGW-U refuses: the PGW is not asked to send anything here.
    let setup = Setup::new(pfcp_cause::REQUEST_REJECTED).await;
    let imsi = imsi(0xef);
    let answer = setup.ask(&moves_here(0x101, &imsi, PGW_C_TEID)).await;
    assert_ne!(cause_of(&answer), gtp_cause::REQUEST_ACCEPTED);
    setup.ended(&imsi, PGW_C_TEID).await;
    let modify = setup.pgw_got(Gtp2MessageType::ModifyBearerRequest);
    assert!(modify.is_empty());
    setup.close();
}

pub(super) async fn until(done: impl Fn() -> bool) {
    for _ in 0..300 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("it did not happen in time");
}

/// Without an SGW-U the request is refused before there is a session here.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_move_without_an_sgwu_ends_the_connection_at_the_pgw_3703() {
    let setup = Setup::new(pfcp_cause::REQUEST_ACCEPTED).await;
    crate::pfcp_path::sxa_node()
        .unwrap()
        .drop_association_for_test(setup.sgwu.addr())
        .await;
    let imsi = imsi(0xd1);
    let answer = setup.ask(&moves_here(0x110, &imsi, PGW_C_TEID)).await;
    assert_eq!(cause_of(&answer), gtp_cause::NO_RESOURCES_AVAILABLE);
    setup.ended(&imsi, PGW_C_TEID).await;
    setup.close();
}

/// A dedicated bearer that the PGW does not take goes alone, and the MME does not get it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dedicated_bearer_the_pgw_refuses_goes_alone_3703() {
    let setup = Setup::new(pfcp_cause::REQUEST_ACCEPTED).await;
    let partly = gtp_cause::REQUEST_ACCEPTED_PARTIALLY;
    setup.pgw.modify_cause.store(partly, SeqCst);
    setup.pgw.refused_ebi.store(EBIS[1], SeqCst);
    let imsi = imsi(0xc1);
    let answer = setup.ask(&moves_here(0x120, &imsi, PGW_C_TEID)).await;
    assert_eq!(cause_of(&answer), gtp_cause::REQUEST_ACCEPTED);
    let given: Vec<u8> = bearers(&answer).iter().map(|b| b.0).collect();
    assert_eq!(given, [EBIS[0]]);
    until(|| !setup.sgwu.requests(52).is_empty()).await;
    let body = setup.sgwu.requests(52).remove(0);
    let change =
        nextgcore_pfcp::message::SessionModificationRequest::decode(&mut Bytes::from(body));
    let change = change.unwrap();
    assert_eq!((change.remove_pdrs.len(), change.remove_fars.len()), (2, 2));
    assert!(pgw_got(&setup.pgw, Gtp2MessageType::DeleteSessionRequest).is_empty());
    setup.close();
}

/// The PGW is not guessed, and neither are its tunnels or the default bearer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_move_without_the_pgws_tunnels_is_refused_3703() {
    let setup = Setup::new(pfcp_cause::REQUEST_ACCEPTED).await;
    let imsi = imsi(0xb1);
    let whole = moves_here(0x130, &imsi, PGW_C_TEID);
    let without = |n: u32, kind: Gtp2IeType, instance: u8| {
        let mut msg = whole.clone();
        msg.header.sequence_number += n;
        msg.ies
            .retain(|ie| (ie.ie_type, ie.instance) != (kind as u8, instance));
        msg
    };
    let mut no_tunnel = without(1, Gtp2IeType::BearerContext, 0);
    let mut bearer = Gtp2BearerContextIe::new();
    bearer.set_ebi(EBIS[0]);
    bearer.set_bearer_qos(&Gtp2BearerQosIe::new(9, 0, 0, 0, 0));
    no_tunnel.add_bearer_context(0, &bearer);
    let requests = [
        no_tunnel,
        without(2, Gtp2IeType::FTeid, 1),
        without(3, Gtp2IeType::Ebi, 0),
        {
            let mut zero = moves_here(0x134, &imsi, 0);
            zero.header.sequence_number = 0x134;
            zero
        },
    ];
    for request in requests {
        setup.send(&request);
        let answer = recv_s11(&setup.mme).await.unwrap();
        assert_eq!(cause_of(&answer), gtp_cause::CONDITIONAL_IE_MISSING);
    }
    assert!(setup.pgw.msgs.lock().unwrap().is_empty());
    assert!(sgwc_self().ue_find_by_imsi(&imsi).is_none());
    setup.close();
}

/// A repeated request during the wait starts nothing. A later one for the same connection
/// replaces it here and leaves it at the PGW; one for another connection ends the old one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_repeated_move_keeps_the_connection_and_a_new_one_ends_the_old_3703() {
    let setup = Setup::new(pfcp_cause::REQUEST_ACCEPTED).await;
    let imsi = imsi(0xa1);
    let first = moves_here(0x140, &imsi, PGW_C_TEID);
    setup.send(&first);
    setup.send(&first);
    recv_s11(&setup.mme).await.expect("an answer");
    let modified = || setup.pgw_got(Gtp2MessageType::ModifyBearerRequest).len();
    assert_eq!(modified(), 1);
    while recv_s11(&setup.mme).await.is_some() {}

    let again = setup.ask(&moves_here(0x141, &imsi, PGW_C_TEID)).await;
    assert_eq!(cause_of(&again), gtp_cause::REQUEST_ACCEPTED);
    assert_eq!(modified(), 2);
    assert!(pgw_got(&setup.pgw, Gtp2MessageType::DeleteSessionRequest).is_empty());

    let other = setup.ask(&moves_here(0x142, &imsi, PGW_C_TEID + 1)).await;
    assert_eq!(cause_of(&other), gtp_cause::REQUEST_ACCEPTED);
    let deletes = pgw_deletes(&setup.pgw, 1).await;
    assert_eq!(deletes, [(Some(PGW_C_TEID), Some(EBIS[0]), true)]);
    let ue = sgwc_self().ue_find_by_imsi(&imsi).unwrap();
    assert_eq!(ue.sess_ids.len(), 1);
    setup.close();
}

/// The configured peer counts only when it is the PGW that the MME names.
#[test]
fn the_pgw_is_the_one_the_mme_names_3703() {
    let _ambient = crate::pfcp_path::process_state_test_guard_blocking();
    let at = |v4: Option<[u8; 4]>, v6: Option<Ipv6Addr>| {
        let pgw = crate::moved_session::pgw_at(v4.map(Ipv4Addr::from), v6);
        pgw.map(|p| p.to_string())
    };
    let v6: Ipv6Addr = "2001:db8::7".parse().unwrap();
    sgwc_self().set_pgw_s5c_peer(Some("192.0.2.7:9999".parse().unwrap()));
    let configured = Some("192.0.2.7:9999".to_string());
    assert_eq!(at(Some([192, 0, 2, 7]), Some(v6)), configured);
    let other = Some("192.0.2.8:2123".to_string());
    assert_eq!(at(Some([192, 0, 2, 8]), None), other);
    assert_eq!(at(None, Some(v6)), Some("[2001:db8::7]:2123".to_string()));
    assert_eq!(at(None, None), None);

    // Only a connection that moved here has a PDN GW of its own.
    let mut sess = crate::context::SgwcSess {
        pgw_addr: Some([192, 0, 2, 8].into()),
        ..Default::default()
    };
    let peer = |sess: &_| sgwc_self().pgw_peer_of(sess).map(|p| p.to_string());
    assert_eq!(peer(&sess), configured);
    sess.moved_here = true;
    assert_eq!(peer(&sess), other);
    sgwc_self().set_pgw_s5c_peer(None);
}
