//! #2691: NG Removal (TS 38.413 §8.7.9). A gNB ends the NG interface, and the AMF has nothing
//! of it any more.

use super::ng_interface_tests::{associated, receive, setup_request, OnePlmn, TwoGuamis};
use super::*;
use crate::ngap_types::{GlobalRanNodeId, NgEnbId};
use nextgcore_ngap_gen::generated as g;
use nextgcore_ngap_gen::ng_removal::{decode, Message};

const GNB: u32 = 0x2691;
const TAC: u32 = 0x2691;

fn gnb(gnb_id: u32) -> GlobalRanNodeId {
    GlobalRanNodeId::GlobalGnbId {
        plmn_identity: [0x00, 0xF1, 0x10],
        gnb_id,
        gnb_id_len: 32,
    }
}

/// The request of a node, with more IEs (ID, criticality, value).
fn request(node: Option<&GlobalRanNodeId>, more: &[(u16, u8, Vec<u8>)]) -> Vec<u8> {
    crate::gnb_pdus::ng_removal_request(node, more)
}

/// `None` for an NG REMOVAL RESPONSE, else the cause of the FAILURE; and the IEs that the
/// Criticality Diagnostics report.
fn answer(sent: &[(u64, Vec<u8>)]) -> (Option<u8>, Vec<u16>) {
    let [(_, pdu)] = sent else {
        panic!("one answer: {sent:?}");
    };
    let (message, _) = decode(pdu).expect("decodes").expect("NG Removal");
    let reported = |d: g::CriticalityDiagnostics| {
        let ies = d.i_es_criticality_diagnostics.map_or(Vec::new(), |l| l.0);
        ies.iter().map(|ie| ie.ie_id.0).collect::<Vec<u16>>()
    };
    let (mut cause, mut ies) = (None, Vec::new());
    match message {
        Message::Request(_) => panic!("a request"),
        Message::Response(m) => {
            use g::NGRemovalResponseProtocolIEs_EntryValue as Ie;
            let mut name = None;
            for ie in m.protocol_i_es.0 {
                match ie.value {
                    Ie::Id_AMFName(n) => name = Some(n.0),
                    Ie::Id_CriticalityDiagnostics(d) => ies = reported(d),
                    Ie::Id_Extended_AMFName(_) => {}
                }
            }
            assert!(name.is_some(), "mandatory");
        }
        Message::Failure(m) => {
            use g::NGRemovalFailureProtocolIEs_EntryValue as Ie;
            for ie in m.protocol_i_es.0 {
                match ie.value {
                    Ie::Id_Cause(g::Cause::Protocol(c)) => cause = Some(c.0),
                    Ie::Id_Cause(other) => panic!("{other:?}"),
                    Ie::Id_CriticalityDiagnostics(d) => ies = reported(d),
                }
            }
            assert!(cause.is_some(), "mandatory");
        }
    }
    (cause, ies)
}

async fn is_set_up(server: &NgapServer, association_id: u64) -> bool {
    let sessions = server.sessions.read().await;
    sessions[&association_id].gnb.state.ng_setup_success
}

/// The UEs of the gNB become CM-IDLE as at an NG Reset, and it gets no page, handover or
/// message any more. Another gNB and its UE stay as they are.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removed_gnb_is_gone_and_its_ues_are_idle_2691() {
    let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_smf, smf_port, seen) = handover_smf().await;
    let mut server = capturing_ngap_server().await;
    let (id, other) = (25_411, 25_412);
    let nr = crate::context::RatType::Nr;
    let tas = [("001", "01", TAC)];
    associated(&server, id).await;
    insert_pws_test_gnb(&server, id, GNB, nr, &tas).await;
    associated(&server, other).await;
    insert_pws_test_gnb(&server, other, GNB + 1, nr, &tas).await;
    let (ue, new_ue, bystander) = (26_910_001, 26_910_002, 26_910_003);
    connected_ue_on(&mut server, id, ue, 3, "removal2691", smf_port);
    connected_ue_on(&mut server, id, new_ue, 4, "removal2691-new", smf_port);
    server
        .ue_auth_state
        .with_mut(new_ue, |s| s.registered = false);
    connected_ue_on(
        &mut server,
        other,
        bystander,
        3,
        "removal2691-other",
        smf_port,
    );
    let plmn = PlmnId::new("001", "01");
    let area = [(plmn.clone(), TAC)];
    let bytes = handover_required_pdu_to(1, 1, &plmn, GNB, 32);
    let ngap_asn1::NasTransportDecode::Proceed {
        message: handover, ..
    } = ngap_asn1::decode_handover_required_asn1(&bytes)
    else {
        panic!("decodes");
    };
    assert_eq!(server.paging_target_associations(&area).await.len(), 2);
    let target = server.find_association_for_target(&handover.target_id);
    assert_eq!(target.await, Some(id));

    // An IE that a later release added is reported.
    let unknown = [(0xFFF0, 2, vec![0])];
    receive(&mut server, id, &request(Some(&gnb(GNB)), &unknown)).await;
    let sent = take_sent_ngap(&mut server);
    assert_eq!(sent[0].0, id);
    assert_eq!(answer(&sent), (None, vec![0xFFF0]));
    drive_sbi(&mut server).await;
    let steps: Vec<HoStep> = std::mem::take(&mut *seen.lock().expect("sink"));
    assert_released_as_by_ng_reset(&server, &steps, ue, "removal2691", "NG Removal");
    assert!(server.ue_auth_state.get(new_ue).is_none(), "not registered");
    let state = server.ue_auth_state.get(bystander).expect("the other UE");
    assert!(!state.is_cm_idle());
    assert_eq!(server.paging_target_associations(&area).await, [other]);
    let target = server.find_association_for_target(&handover.target_id);
    assert_eq!(target.await, None);
    assert!(is_set_up(&server, other).await);

    // It is an association without NG Setup now, also for a repetition of the request.
    let initial = super::integrity_failure_tests::initial_ue_message(5, vec![0x7E, 0, 0x41]);
    receive(&mut server, id, &initial).await;
    let sent = take_sent_ngap(&mut server);
    assert_eq!(sent[0].1[..2], [0x00, g::ID_ERROR_INDICATION]);
    receive(&mut server, id, &request(Some(&gnb(GNB)), &[])).await;
    let not_compatible = g::CauseProtocol::MESSAGE_NOT_COMPATIBLE_WITH_RECEIVER_STATE;
    let sent = take_sent_ngap(&mut server);
    assert_eq!(answer(&sent), (Some(not_compatible), vec![]));
    for ue in [ue, bystander] {
        server.forget_ue(ue);
    }
}

/// A request that is not carried out changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_removal_changes_nothing_2691() {
    let mut server = capturing_ngap_server().await;
    let id = 25_413;
    let nr = crate::context::RatType::Nr;
    let tas = [("001", "01", TAC)];
    associated(&server, id).await;
    insert_pws_test_gnb(&server, id, GNB, nr, &tas).await;
    let ue = 26_910_004;
    server
        .ue_auth_state
        .insert(ue, UeNasContext::new(ue, 3, id, false));
    let of_other_length = GlobalRanNodeId::GlobalGnbId {
        plmn_identity: [0x00, 0xF1, 0x10],
        gnb_id: GNB,
        gnb_id_len: 24,
    };
    let of_other_plmn = GlobalRanNodeId::GlobalGnbId {
        plmn_identity: [0x99, 0xF9, 0x07],
        gnb_id: GNB,
        gnb_id_len: 32,
    };
    let ng_enb = GlobalRanNodeId::GlobalNgEnbId {
        plmn_identity: [0x00, 0xF1, 0x10],
        ng_enb_id: NgEnbId::Macro(GNB),
    };
    let reject = g::CauseProtocol::ABSTRACT_SYNTAX_ERROR_REJECT;
    let semantic = g::CauseProtocol::SEMANTIC_ERROR;
    let unknown = [(0xFFF0, 0, vec![0])];
    for (what, pdu, expected) in [
        (
            "an unknown IE marked reject",
            request(Some(&gnb(GNB)), &unknown),
            (Some(reject), vec![0xFFF0]),
        ),
        ("no node", request(None, &[]), (Some(reject), vec![27])),
        (
            "another gNB",
            request(Some(&gnb(GNB + 1)), &[]),
            (Some(semantic), vec![]),
        ),
        (
            "a gNB ID of another length",
            request(Some(&of_other_length), &[]),
            (Some(semantic), vec![]),
        ),
        (
            "a gNB of another PLMN",
            request(Some(&of_other_plmn), &[]),
            (Some(semantic), vec![]),
        ),
        (
            "an ng-eNB",
            request(Some(&ng_enb), &[]),
            (Some(semantic), vec![]),
        ),
    ] {
        receive(&mut server, id, &pdu).await;
        assert_eq!(answer(&take_sent_ngap(&mut server)), expected, "{what}");
        assert!(is_set_up(&server, id).await, "{what}");
        assert!(server.ue_auth_state.get(ue).is_some(), "{what}");
    }
    // One that is cut off is a transfer syntax error. An answer is for a gNB, not from one.
    let mut cut_off = request(Some(&gnb(GNB)), &[]);
    cut_off.pop();
    let an_answer = ngap_asn1::ng_removal::build_ng_removal_response("AMF", &[]);
    for (pdu, expected) in [
        (cut_off, g::CauseProtocol::TRANSFER_SYNTAX_ERROR),
        (an_answer.expect("encodes"), reject),
    ] {
        receive(&mut server, id, &pdu).await;
        let expected = ngap_asn1::build_error_indication_generated(
            None,
            None,
            g::Cause::Protocol(g::CauseProtocol(expected)),
        );
        let sent = take_sent_ngap(&mut server);
        assert_eq!(sent, [(id, expected.expect("encodes"))]);
    }
    assert!(is_set_up(&server, id).await);
    server.ue_auth_state.remove(ue);
}

/// An ng-eNB can remove its interface as well. An association that stays open after that may
/// do NG Setup again, and is shut down when it does not in time.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removed_interface_can_be_set_up_again_2691() {
    let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
    serve_tai_999_70_tac_1();
    let _served = (TwoGuamis::serve(), OnePlmn::support());
    let mut server = capturing_ngap_server().await;
    let id = 25_414;
    let mut now = Instant::now();
    server.clock_override = Some(now);
    associated(&server, id).await;
    let ng_enb = NgEnbId::Macro(0x12);
    {
        let mut sessions = server.sessions.write().await;
        let gnb = &mut sessions.get_mut(&id).expect("session").gnb;
        gnb.ng_enb_id = Some(ng_enb);
        gnb.plmn_id = PlmnId::new("001", "01");
        gnb.state.ng_setup_success = true;
    }
    now += server.ng_setup_timeout * 2;
    server.clock_override = Some(now);
    let node = GlobalRanNodeId::GlobalNgEnbId {
        plmn_identity: [0x00, 0xF1, 0x10],
        ng_enb_id: ng_enb,
    };
    receive(&mut server, id, &request(Some(&node), &[])).await;
    assert_eq!(answer(&take_sent_ngap(&mut server)), (None, vec![]));
    // The time for a new NG Setup began with the removal, not with the association.
    let shut_down = |server: &NgapServer| {
        let sessions = server.sessions.blocking_read();
        sessions[&id].shutdown_since.is_some()
    };
    server
        .end_associations_without_ng_setup()
        .await
        .expect("ok");
    assert!(!tokio::task::block_in_place(|| shut_down(&server)));

    receive(&mut server, id, &setup_request(1)).await;
    let sent = take_sent_ngap(&mut server);
    assert_eq!(sent[0].1[..2], [0x20, 21], "NG SETUP RESPONSE");
    assert!(is_set_up(&server, id).await);
    {
        let sessions = server.sessions.read().await;
        let gnb = &sessions[&id].gnb;
        assert_eq!((gnb.gnb_id, gnb.ng_enb_id), (1, None), "a gNB now");
    }

    let removal = GlobalRanNodeId::GlobalGnbId {
        plmn_identity: [0x99, 0xF9, 0x07],
        gnb_id: 1,
        gnb_id_len: 32,
    };
    receive(&mut server, id, &request(Some(&removal), &[])).await;
    assert_eq!(answer(&take_sent_ngap(&mut server)), (None, vec![]));
    now += server.ng_setup_timeout * 2;
    server.clock_override = Some(now);
    server
        .end_associations_without_ng_setup()
        .await
        .expect("ok");
    assert!(tokio::task::block_in_place(|| shut_down(&server)));
}
