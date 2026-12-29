//! #3707: a UE takes a PDU session from 5GS to EPS without N26 (TS 23.502 §4.11.2.2): the MME
//! sets the Handover Indication in both requests, and does not leave a connection behind that was
//! not handed over.

use super::*;
use nextgcore_gtp::v2::{Gtp2IndicationIe, ProtocolOptions};
use nextgcore_s1ap_gen::generated as g;

/// PCO with the PDU session ID 5 (container 001AH, TS 24.008 §10.5.6.3).
const SESSION_5: &[u8] = &[0x80, 0x00, 0x1a, 1, 5];
const INITIAL: u8 = 1;
const HANDOVER: u8 = 2;
const CREATE_SESSION_RESPONSE: u8 = 33;
const MODIFY_BEARER_RESPONSE: u8 = 35;
const CONTEXT_NOT_FOUND: u8 = 64;

/// PDN CONNECTIVITY REQUEST for `ims` over IPv4, with the request type `kind`.
fn request(pti: u8, kind: u8) -> Vec<u8> {
    let mut msg = pdn_request(pti, "ims");
    msg[3] = 0x10 | kind;
    msg.extend([0x27, SESSION_5.len() as u8]);
    msg.extend(SESSION_5);
    msg
}

/// The Handover Indication of `msg`, octet 5 bit 6 of the IE (TS 29.274 §8.12).
fn indicated(msg: &Gtp2Message) -> bool {
    let ie = msg.get_ie(Gtp2IeType::Indication as u8, 0);
    ie.is_some_and(|ie| {
        let hi = ie.value[0] & 0x20 != 0;
        assert_eq!(Gtp2IndicationIe::decode(&ie.value).unwrap().hi, hi);
        hi
    })
}

/// An answer of the Serving GW of type `kind` with `cause`; and for the bearer `ebi` a cause of
/// its own, as one to be removed when `instance` is 1.
fn answer(ue: &Ue, kind: u8, seq: u32, cause: u8, own: Option<(u8, u8, u8)>) -> Vec<u8> {
    let header = nextgcore_gtp::v2::Gtp2Header::new(kind, ue.local_teid, seq);
    let mut msg = Gtp2Message::new(header);
    msg.add_ie(Gtp2CauseIe::new(cause).to_ie(0));
    if let Some((instance, ebi, cause)) = own {
        let mut bearer = Gtp2BearerContextIe::new();
        bearer.set_ebi(ebi);
        bearer.set_cause(&Gtp2CauseIe::new(cause));
        msg.add_bearer_context(instance, &bearer);
    }
    msg.encode().to_vec()
}

/// The NAS message of a DOWNLINK NAS TRANSPORT that has no security header.
fn plain_nas(pdu: &g::S1AP_PDU) -> Option<Vec<u8>> {
    let g::S1AP_PDU::InitiatingMessage(g::InitiatingMessage {
        value: g::InitiatingMessageValue::Id_downlinkNASTransport(dl),
        ..
    }) = pdu
    else {
        return None;
    };
    dl.protocol_i_es.0.iter().find_map(|ie| match &ie.value {
        g::DownlinkNASTransportProtocolIEs_EntryValue::Id_NAS_PDU(nas) => Some(nas.0.to_vec()),
        _ => None,
    })
}

/// The UE asks for `ims` with the request type `kind` and accepts the bearer. The Modify Bearer
/// Request that follows.
fn active(ue: &Ue, sgw: &UdpSocket, kind: u8) -> (Gtp2Message, SocketAddr) {
    from_ue(ue, &request(2, kind));
    let (create, ebi, mme) = create_request(sgw);
    assert_eq!(indicated(&create), kind == HANDOVER, "at the creation");
    assert_eq!(
        ProtocolOptions::of(&create),
        ProtocolOptions::new(false, SESSION_5),
        "the PGW finds the session by its ID"
    );
    let accepted = create_accepted(ue, create.header.sequence_number, ebi);
    sgw.send_to(&accepted, mme).unwrap();
    wait_pdu(ue.enb_id, erab_setup);
    erab_answer(ue, None);
    from_ue(ue, &ACCEPT);
    let (modify, mme) = recv(sgw, MODIFY_BEARER_REQUEST);
    (modify, mme)
}

/// TS 23.401 §5.10.2 steps 2 and 13. The later request of a SERVICE REQUEST has no indication.
#[test]
fn a_further_connection_is_handed_over_3707() {
    for (tac, kind) in [(0x3707, HANDOVER), (0x3708, INITIAL)] {
        let (_guard, sgw, _route, ue) = setup(tac);
        let (modify, mme) = active(&ue, &sgw, kind);
        assert_eq!(indicated(&modify), kind == HANDOVER);
        let seq = modify.header.sequence_number;
        let own = Some((0, 6, 16));
        let accepted = answer(&ue, MODIFY_BEARER_RESPONSE, seq, 16, own);
        sgw.send_to(&accepted, mme).unwrap();
        assert!(quiet(&sgw), "nothing is deleted");
        let ctx = mme_self();
        let bearer = ctx.bearer_find_by_ebi(ue.mme_ue_id, 6).unwrap();
        let bearer = ctx.bearer_find_by_id(bearer).unwrap();
        assert!(bearer.enb_s1u_at_sgw.is_some());

        let send = crate::gtp_path::send_modify_bearer_request_for_service_request;
        send(ctx, ue.mme_ue_id).unwrap();
        assert!(!indicated(&recv(&sgw, MODIFY_BEARER_REQUEST).0));
        release(&ue);
    }
}

/// The downlink stayed in 5GS: the connection ends, and the other one of the UE does not. One
/// that is new is left as it is.
#[test]
fn a_further_connection_that_is_not_handed_over_ends_3707() {
    for (tac, cause, own) in [
        (0x3709, CONTEXT_NOT_FOUND, None),
        (0x370a, 17, Some((0, 6, 73))),
        (0x370b, 17, Some((1, 6, CONTEXT_NOT_FOUND))),
    ] {
        let (_guard, sgw, _route, ue) = setup(tac);
        let (modify, mme) = active(&ue, &sgw, HANDOVER);
        let seq = modify.header.sequence_number;
        let refused = answer(&ue, MODIFY_BEARER_RESPONSE, seq, cause, own);
        sgw.send_to(&refused, mme).unwrap();
        // The E-RAB goes first; both can come at once.
        let mut released = false;
        let to_ue = wait_pdu(ue.enb_id, |pdu| {
            released |= is_erab_release_command(pdu).is_some();
            dl_nas(pdu)
        });
        assert!(released);
        assert_eq!(to_ue, [0x62, 0, 0xcd, 36]);
        deleted(&ue, &sgw);
        release(&ue);
    }

    let (_guard, sgw, _route, ue) = setup(0x370c);
    let (modify, mme) = active(&ue, &sgw, INITIAL);
    let seq = modify.header.sequence_number;
    let refused = answer(&ue, MODIFY_BEARER_RESPONSE, seq, CONTEXT_NOT_FOUND, None);
    sgw.send_to(&refused, mme).unwrap();
    assert!(quiet(&sgw));
    release(&ue);
}

/// TS 24.301 §6.5.1.6 b: #54 says that there is no such session, and only to a UE that asked for a
/// handover. The other causes are those of TS 29.274 Table C.1, for a new connection and for one
/// that is handed over (#3841).
#[test]
fn a_ue_hears_why_its_connection_is_refused_3707_3841() {
    let cases = [
        (0x370d, HANDOVER, CONTEXT_NOT_FOUND, 54),
        (0x370e, INITIAL, CONTEXT_NOT_FOUND, 30),
        (0x370f, HANDOVER, 73, 26),
        (0x3841, INITIAL, 83, 32),
        (0x3842, INITIAL, 84, 26),
        (0x3843, INITIAL, 91, 34),
        (0x3844, INITIAL, 92, 29),
        (0x3845, INITIAL, 93, 33),
        (0x3846, INITIAL, 113, 26),
        (0x3847, INITIAL, 120, 26),
        (0x3848, INITIAL, 116, 55),
        (0x3849, HANDOVER, 68, 32),
        (0x384a, INITIAL, 89, 30),
        (0x384b, INITIAL, 104, 112),
        // No cause of TS 29.274.
        (0x384c, INITIAL, 255, 30),
    ];
    for (tac, kind, cause, esm_cause) in cases {
        let (_guard, sgw, _route, ue) = setup(tac);
        from_ue(&ue, &request(2, kind));
        let (create, _, mme) = create_request(&sgw);
        let seq = create.header.sequence_number;
        let refused = answer(&ue, CREATE_SESSION_RESPONSE, seq, cause, None);
        sgw.send_to(&refused, mme).unwrap();
        assert_eq!(to_ue(&ue), [0x02, 2, 0xd1, esm_cause]);
        gone(&ue);

        // The same in an attach: ATTACH REJECT, EMM cause #19 "ESM failure".
        let ctx = mme_self();
        if let Some(sess) = ctx.sess_pool.write().unwrap().get_mut(&ue.sess_id) {
            sess.ue_request_type = kind;
        }
        let mme_ue = ctx.mme_ue_find_by_id(ue.mme_ue_id).unwrap();
        let action = crate::esm_build::CreateAction::InAttachRequest;
        let sent = crate::nas_dispatch::send_s11_create_session(
            ctx,
            ue.enb_ue_id,
            ue.sess_id,
            action,
            &mme_ue,
        );
        assert!(sent);
        let (create, _, mme) = create_request(&sgw);
        assert_eq!(indicated(&create), kind == HANDOVER);
        let seq = create.header.sequence_number;
        let refused = answer(&ue, CREATE_SESSION_RESPONSE, seq, cause, None);
        sgw.send_to(&refused, mme).unwrap();
        let reject = wait_pdu(ue.enb_id, plain_nas);
        assert_eq!(reject[..3], [0x07, 0x44, 19]);
        assert_eq!(reject[3..6], [0x78, 0, 4], "the ESM message container");
        assert_eq!((reject[6], reject[8], reject[9]), (0x02, 0xd1, esm_cause));
        release(&ue);
    }
}

/// TS 23.401 §5.3.2.1 step 23, for the connection of an attach. When it is refused the UE has
/// none, and is to attach again; a new connection is left as it is.
#[test]
fn an_attach_is_handed_over_or_ends_3707() {
    for (tac, kind, cause) in [
        (0x3710, HANDOVER, 16),
        (0x3711, HANDOVER, CONTEXT_NOT_FOUND),
        (0x3712, INITIAL, CONTEXT_NOT_FOUND),
    ] {
        let (_guard, sgw, _route, ue) = setup(tac);
        let ctx = mme_self();
        if let Some(sess) = ctx.sess_pool.write().unwrap().get_mut(&ue.sess_id) {
            sess.ue_request_type = kind;
        }
        crate::nas_dispatch::modify_bearer_after_attach(ctx, ue.enb_ue_id, ue.mme_ue_id);
        let (modify, mme) = recv(&sgw, MODIFY_BEARER_REQUEST);
        assert_eq!(indicated(&modify), kind == HANDOVER);
        let seq = modify.header.sequence_number;
        let response = answer(&ue, MODIFY_BEARER_RESPONSE, seq, cause, None);
        sgw.send_to(&response, mme).unwrap();
        if kind == HANDOVER && cause != 16 {
            let (delete, _) = recv(&sgw, DELETE_SESSION_REQUEST);
            let lbi = delete.get_ie(Gtp2IeType::Ebi as u8, 0).unwrap();
            assert_eq!(lbi.value[0] & 0x0f, 5);
            // DETACH REQUEST, re-attach required.
            assert_eq!(to_ue(&ue)[..3], [0x07, 0x45, 1]);
        } else {
            assert!(quiet(&sgw));
            assert!(ctx.sess_find_by_id(ue.sess_id).is_some());
        }
        release(&ue);
    }
}

/// A connection that moves here with a TAU or an N26 handover is not one that the UE asks for,
/// whatever its request was at the time.
#[test]
fn only_an_answer_to_the_ue_has_the_indication_3707() {
    use crate::s11_build::GtpCreateAction::*;
    let asked = |ue_request_type| crate::context::MmeSess {
        ue_request_type,
        ..Default::default()
    };
    let indicated = crate::without_n26::indicated_at_create;
    for action in [AttachRequest, UplinkNasTransport] {
        assert!(indicated(&asked(HANDOVER), action));
        assert!(!indicated(&asked(INITIAL), action));
    }
    for action in [TrackingAreaUpdate, HandoverFrom5gs, PathSwitchRequest] {
        assert!(!indicated(&asked(HANDOVER), action));
    }
}
