//! #3738: a network with an MNC of 3 digits. The octets are written by hand: 310/410 is
//! `13 40 01` in NGAP (TS 38.413 §9.3.3.5), and `13 00 14` in GTP-C (TS 29.274 §8.51).

use super::*;
use crate::context::{NgranCgi, PlmnSupport, ServedTai, Tai0List, Tai5gs};
use crate::ngap_types::{EutraCgi, NgEnbId, UserLocationInformation};

const NGAP: [u8; 3] = [0x13, 0x40, 0x01];
const GTP_C: [u8; 3] = [0x13, 0x00, 0x14];

fn plmn() -> PlmnId {
    PlmnId::new("310", "410")
}

fn count(pdu: &[u8], octets: [u8; 3]) -> usize {
    pdu.windows(3).filter(|w| *w == octets).count()
}

/// The NG SETUP REQUEST of a gNB of `octets`, with a tracking area of the same.
fn setup_request_of(octets: [u8; 3]) -> Vec<u8> {
    let mut ies = ngap_asn1::tests::baseline_request_ies();
    ies.global_ran_node_id = crate::ngap_types::GlobalRanNodeId::GlobalGnbId {
        plmn_identity: octets,
        gnb_id: 3_738,
        gnb_id_len: 24,
    };
    ies.supported_ta_list[0].broadcast_plmn_list[0].plmn_identity = octets;
    crate::gnb_pdus::ng_setup_request(&ies)
}

/// A gNB with the octets of the specification is set up, and the answer has them in the GUAMI
/// and in the PLMN support. One with the order of NAS is of 310/104, which is not served.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_gnb_of_a_3_digit_mnc_is_set_up_3738() {
    let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
    let saved = {
        let context = crate::context::amf_self();
        let mut c = context.write().unwrap_or_else(|e| e.into_inner());
        let saved = (
            (c.served_tai.clone(), c.num_of_served_tai),
            (c.plmn_support.clone(), c.num_of_plmn_support),
            (c.served_guami.clone(), c.num_of_served_guami),
        );
        c.served_tai = vec![ServedTai {
            list0: Tai0List {
                plmn_id: plmn(),
                tac: vec![1],
            },
            ..Default::default()
        }];
        c.num_of_served_tai = 1;
        c.plmn_support = vec![PlmnSupport {
            plmn_id: plmn(),
            num_of_s_nssai: 1,
            s_nssai: vec![crate::context::SNssai { sst: 1, sd: None }],
        }];
        c.num_of_plmn_support = 1;
        c.served_guami = vec![crate::context::Guami {
            plmn_id: plmn(),
            ..Default::default()
        }];
        c.num_of_served_guami = 1;
        saved
    };
    let mut server = capturing_ngap_server().await;
    let mut seen = Vec::new();
    for (id, octets) in [(37_381, NGAP), (37_382, GTP_C)] {
        super::ng_interface_tests::associated(&server, id).await;
        let request = setup_request_of(octets);
        super::ng_interface_tests::receive(&mut server, id, &request).await;
        let gnb = server.sessions.read().await[&id].gnb.clone();
        seen.push((gnb, take_sent_ngap(&mut server)));
    }
    {
        let context = crate::context::amf_self();
        let mut c = context.write().unwrap_or_else(|e| e.into_inner());
        (
            (c.served_tai, c.num_of_served_tai),
            (c.plmn_support, c.num_of_plmn_support),
            (c.served_guami, c.num_of_served_guami),
        ) = saved;
    }

    let (gnb, sent) = &seen[0];
    assert!(gnb.state.ng_setup_success);
    assert_eq!(gnb.plmn_id, plmn());
    assert_eq!(gnb.supported_ta_list[0].bplmn_list[0].plmn_id, plmn());
    let [(_, response)] = &sent[..] else {
        panic!("one answer: {sent:?}");
    };
    // successfulOutcome of procedure 21, with the GUAMI and the PLMN support.
    assert_eq!(response[..2], [0x20, 0x15]);
    assert_eq!((count(response, NGAP), count(response, GTP_C)), (2, 0));

    let (gnb, sent) = &seen[1];
    assert!(!gnb.state.ng_setup_success);
    // unsuccessfulOutcome.
    assert_eq!(sent[0].1[..2], [0x40, 0x15]);
}

/// The cell and the tracking area of the user location, of a gNB and of an ng-eNB. The two have
/// different PLMNs, so that none is taken for the other.
#[test]
fn a_user_location_has_the_order_of_ngap_3738() {
    let nr = UserLocationInformation::Nr {
        nr_cgi_plmn: NGAP,
        nr_cell_identity: 7,
        tai_plmn: [0x13, 0x20, 0x06],
        tai_tac: [0, 0, 9],
        nid: None,
    };
    let eutra = UserLocationInformation::Eutra {
        cgi: EutraCgi {
            plmn_identity: NGAP,
            eutra_cell_identity: 7,
        },
        tai_plmn: [0x13, 0x20, 0x06],
        tai_tac: [0, 0, 9],
    };
    for (location, eutra) in [(nr, false), (eutra, true)] {
        let mut ue = AmfUe::default();
        apply_user_location(&mut ue, &location);
        let cell = NgranCgi {
            plmn_id: plmn(),
            cell_id: 7,
            eutra,
        };
        assert_eq!(ue.nr_cgi, cell);
        let tai = Tai5gs {
            plmn_id: PlmnId::new("310", "260"),
            tac: 9,
        };
        assert_eq!(ue.nr_tai, tai);
    }
}

#[test]
fn the_paging_tai_and_the_guami_have_the_order_of_ngap_3738() {
    let paging =
        ngap_asn1::build_paging_asn1(1, 0, 0xCAFE_BABE, &plmn(), 0x00_0102).expect("built");
    // TAI, TS 38.413 §9.3.3.11: the PLMN and then the TAC.
    let tai = [0x13, 0x40, 0x01, 0x00, 0x01, 0x02];
    assert!(paging.windows(6).any(|w| w == tai), "{paging:02x?}");
    assert_eq!(count(&paging, GTP_C), 0);

    let mut context = ngap_asn1::tests::create_test_context();
    context.served_guami[0].plmn_id = plmn();
    let request = ngap_asn1::build_initial_context_setup_request_asn1(
        &context,
        1,
        1,
        &[crate::context::SNssai { sst: 1, sd: None }],
        &Default::default(),
        &[0; 32],
        None,
    );
    let request = request.expect("built");
    assert_eq!((count(&request, NGAP), count(&request, GTP_C)), (1, 0));
}

/// A handover to EPS: the PLMN of the eNB comes in a TargetID and goes out in a Target
/// Identification. One that is no PLMN is refused.
#[test]
fn a_target_enb_changes_the_order_on_its_way_to_the_mme_3738() {
    let target = |octets| {
        crate::n26_build::encode_enb_target_identification(
            &octets,
            NgEnbId::Macro(0x1_2345),
            [0x12, 0x34],
        )
    };
    let expected = [1, 0x13, 0x00, 0x14, 0x01, 0x23, 0x45, 0x12, 0x34];
    assert_eq!(target(NGAP).expect("built").as_ref(), expected);
    assert!(target([0x13, 0xA0, 0x01]).is_err());
}

/// A handover from EPS finds the gNB that was set up with the octets of NGAP.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_target_gnb_of_the_mme_is_found_3738() {
    let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
    let server = capturing_ngap_server().await;
    let id = 37_383;
    super::ng_interface_tests::associated(&server, id).await;
    let mut sessions = server.sessions.write().await;
    let gnb = &mut sessions.get_mut(&id).expect("session").gnb;
    gnb.gnb_id = 3_738;
    gnb.gnb_id_len = 24;
    gnb.gnb_id_presence = true;
    gnb.plmn_id = PlmnId::from_ran_octets(NGAP);
    gnb.state.ng_setup_success = true;
    for (plmn_bcd, found) in [(GTP_C, Some(id)), (NGAP, None)] {
        let target = crate::n26_eps_to_5gs::TargetGnb {
            plmn_bcd,
            gnb_id: 3_738,
            gnb_id_len: 24,
            tac: 1,
        };
        assert_eq!(eps_handover_target_association(&sessions, &target), found);
    }
}

/// What the AMF tells other NFs and the gNBs of a target gNB, both ways.
#[test]
fn a_target_gnb_is_the_same_one_in_json_and_in_ngap_3738() {
    use crate::ngap_types::{GlobalRanNodeId, TargetId};
    let node = |octets| GlobalRanNodeId::GlobalGnbId {
        plmn_identity: octets,
        gnb_id: 3_738,
        gnb_id_len: 24,
    };
    let digits = serde_json::json!({ "mcc": "310", "mnc": "410" });
    let target = crate::namf_server::inter_amf_handover::target_id(
        node(NGAP),
        &PlmnId::new("310", "260"),
        9,
    );
    let TargetId::TargetRanNodeId { selected_tai, .. } = &target else {
        panic!("a gNB");
    };
    assert_eq!(selected_tai.tai_plmn, [0x13, 0x20, 0x06]);
    let json = handover_target_id_json(&target).expect("a gNB");
    assert_eq!(json["ranNodeId"]["plmnId"], digits);
    let tai_plmn = serde_json::json!({ "mcc": "310", "mnc": "260" });
    assert_eq!(json["tai"]["plmnId"], tai_plmn);
    let ng_enb = GlobalRanNodeId::GlobalNgEnbId {
        plmn_identity: NGAP,
        ng_enb_id: NgEnbId::Macro(1),
    };
    assert_eq!(global_ran_node_json(&ng_enb)["plmnId"], digits);
    assert_eq!(ngap_guami(&plmn(), 1, 1, 1).plmn_identity, NGAP);

    let mut required = ngap_asn1::decode_handover_required_asn1(&handover_required_pdu_to(
        1,
        1,
        &plmn(),
        3_738,
        24,
    ));
    let ngap_asn1::NasTransportDecode::Proceed { message, .. } = &mut required else {
        panic!("decodes");
    };
    message.target_id = target;
    let (_, tai) = departure::target_of(message).expect("a target");
    assert_eq!(tai.plmn_id, PlmnId::new("310", "260"));
}

/// The gNB of a SON Configuration Transfer, by its ID and by a cell.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_son_target_is_found_3738() {
    use crate::ngap_asn1::SonTransferTarget;
    use crate::ngap_types::GlobalRanNodeId;
    let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
    let server = capturing_ngap_server().await;
    let id = 37_384;
    super::ng_interface_tests::associated(&server, id).await;
    {
        let mut sessions = server.sessions.write().await;
        let gnb = &mut sessions.get_mut(&id).expect("session").gnb;
        gnb.gnb_id = 3_738;
        gnb.gnb_id_len = 24;
        gnb.gnb_id_presence = true;
        gnb.plmn_id = plmn();
        gnb.state.ng_setup_success = true;
    }
    for (octets, found) in [(NGAP, Some(id)), (GTP_C, None)] {
        let node = SonTransferTarget::Node(GlobalRanNodeId::GlobalGnbId {
            plmn_identity: octets,
            gnb_id: 3_738,
            gnb_id_len: 24,
        });
        let cell = SonTransferTarget::NrCell {
            plmn: octets,
            nci: 3_738 << 12 | 1,
        };
        for target in [node, cell] {
            assert_eq!(server.association_of_son_target(&target).await, found);
        }
    }
}

/// An area of interest goes to a gNB with the octets of NGAP.
#[test]
fn an_area_of_interest_has_the_order_of_ngap_3738() {
    use crate::location_reporting::Area;
    let cells = crate::context::EventArea {
        cells: vec![NgranCgi {
            plmn_id: plmn(),
            cell_id: 7,
            eutra: false,
        }],
        ..Default::default()
    };
    let tais = crate::context::EventArea {
        tracking_area_list: vec![Tai5gs {
            plmn_id: plmn(),
            tac: 9,
        }],
        ..Default::default()
    };
    let Some(Area::Cells(cells)) = Area::of(&cells) else {
        panic!("cells");
    };
    assert_eq!(cells[0].plmn, NGAP);
    assert!(matches!(Area::of(&tais), Some(Area::Tais(tais)) if tais == [(NGAP, 9)]));
}

/// What the UE and the MME read keeps the order of NAS and GTP-C.
#[test]
fn nas_and_gtp_c_keep_their_order_3738() {
    use crate::mobility_restrictions::{all_areas_allowed, Restrictions};
    let tai = Tai5gs {
        plmn_id: plmn(),
        tac: 9,
    };
    let mut ue = AmfUe::default();
    ue.nr_tai = tai.clone();
    assert_eq!(all_areas_allowed(&ue), [0x60, 0x13, 0x00, 0x14]);
    let area = serde_json::json!({ "serviceAreaRestriction": {
        "restrictionType": "ALLOWED_AREAS",
        "areas": [{ "tacs": ["000009"] }],
    } });
    let restrictions = Restrictions::of(Some(&area));
    let list = restrictions.service_area_list(&tai).expect("a list");
    assert_eq!(list, [0x00, 0x13, 0x00, 0x14, 0, 0, 9]);
    assert_eq!(crate::gmm_build::encode_tai_list(&tai)[1..4], GTP_C);

    let guami = crate::context::Guami {
        plmn_id: PlmnId::new("310", "260"),
        ..Default::default()
    };
    assert_eq!(
        crate::n26_build::selected_plmn(&[guami], &tai),
        [0x13, 0x00, 0x62]
    );
    assert_eq!(crate::n26_build::selected_plmn(&[], &tai), GTP_C);

    // The PLMN with disaster condition (TS 24.501 §9.11.3.85).
    assert_eq!(serving_network::plmn_of_nas_ie(&GTP_C), Some(plmn()));
    // SUCI (type 1) and 5G-GUTI (type 2) of TS 24.501 §9.11.3.4.
    let suci = [0x01, 0x13, 0x00, 0x14, 0xF0, 0xFF, 0x00, 0x00, 0x21, 0x43];
    assert_eq!(parse_suci_identity(&suci).expect("a SUCI").1, plmn());
    assert_eq!(
        crate::gmm_handler::parse_suci(&suci).expect("a SUCI").1,
        plmn()
    );
    let guti = [0xF2, 0x13, 0x00, 0x14, 1, 0, 0x41, 1, 2, 3, 4];
    let guti = crate::gmm_handler::parse_guti(&guti).expect("a 5G-GUTI");
    assert_eq!(guti.plmn_id, plmn());
}
