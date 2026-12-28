//! #3738: a PLMN has one digit order in S1AP and another one in NAS, GTP-C and Diameter. The
//! octets here are written by hand: 310/410 is `13 40 01` in TS 36.413 §9.2.3.8 and `13 00 14`
//! in TS 24.301 §9.9.3.12, TS 29.274 §8.18 and TS 29.272 §7.3.9.

use super::test_codec::{builder, decode_s1ap_pdu};
use super::*;
use crate::context::{
    ECgi, EpsGuti, EpsTai, EpsTai0List, MmeContext, MmeUe, PlmnId, ServedGummei, ServedTai,
};
use crate::s1ap_handler::{handle_pws_failure, handle_pws_restart, handle_s1ap_message};
use nextgcore_s1ap::{EnbConfigurationUpdate, EnbId, S1SetupRequest, S1apMessage, SupportedTaItem};

const S1AP: [u8; 3] = [0x13, 0x40, 0x01];
const NAS: [u8; 3] = [0x13, 0x00, 0x14];

fn plmn() -> PlmnId {
    PlmnId::new("310", "410")
}

fn tai(tac: u16) -> EpsTai {
    EpsTai {
        plmn_id: plmn(),
        tac,
    }
}

fn a_ue() -> MmeUe {
    let mut ue = MmeUe {
        tai: tai(7),
        e_cgi: ECgi {
            plmn_id: PlmnId::new("310", "260"),
            cell_id: 0x0123_4567,
        },
        ..Default::default()
    };
    ue.next.m_tmsi = Some(5);
    ue.next.guti = EpsGuti {
        plmn_id: plmn(),
        mme_gid: 2,
        mme_code: 1,
        m_tmsi: 5,
    };
    ue
}

/// Whether `octets` have `wanted` in them.
fn has(octets: &[u8], wanted: &[u8]) -> bool {
    octets.windows(wanted.len()).any(|w| w == wanted)
}

/// S1 Setup, eNB Configuration Update and the PWS indications of an eNB of 310/410. An eNB that
/// writes the order of NAS is one of 310/014, which the MME does not serve.
#[test]
fn an_enb_of_a_3_digit_mnc_is_set_up_3738() {
    let mut ctx = MmeContext::new();
    ctx.init();
    ctx.served_gummei = vec![ServedGummei {
        num_of_plmn_id: 1,
        plmn_id: vec![plmn()],
        num_of_mme_gid: 1,
        mme_gid: vec![2],
        num_of_mme_code: 1,
        mme_code: vec![1],
    }];
    ctx.num_of_served_gummei = 1;
    let mut served = ServedTai::default();
    served.list0 = EpsTai0List {
        num: 2,
        plmn_id: plmn(),
        tac: vec![1, 8],
        ..Default::default()
    };
    ctx.served_tai = vec![served];
    ctx.num_of_served_tai = 1;
    let setup = |octets| {
        builder::build_s1_setup_request(&S1SetupRequest {
            global_enb_id: GlobalEnbId {
                plmn_identity: octets,
                enb_id: EnbId::Macro(0x3738),
            },
            enb_name: None,
            supported_tas: vec![SupportedTaItem {
                tac: 1,
                broadcast_plmns: vec![octets],
            }],
            default_paging_drx: nextgcore_s1ap::PagingDrx::V64,
        })
        .expect("encodes")
    };
    let id = ctx.enb_add("127.0.0.1:36412".parse().unwrap());
    let out = handle_s1ap_message(&ctx, id, &setup(NAS));
    let answer = decode_s1ap_pdu(&out[0].pdu).expect("decodes");
    assert!(matches!(answer, S1apMessage::S1SetupFailure(_)));

    let out = handle_s1ap_message(&ctx, id, &setup(S1AP));
    let S1apMessage::S1SetupResponse(answer) = decode_s1ap_pdu(&out[0].pdu).expect("decodes")
    else {
        panic!("an S1 SETUP RESPONSE");
    };
    assert_eq!(answer.served_gummeis[0].served_plmns, [S1AP]);
    let enb = ctx.enb_find_by_id(id).expect("the eNB");
    assert_eq!(enb.plmn_id, plmn());
    assert_eq!(enb.supported_ta_list, [tai(1)]);

    let update = |octets| {
        builder::build_enb_configuration_update(&EnbConfigurationUpdate {
            enb_name: None,
            supported_tas: Some(vec![SupportedTaItem {
                tac: 8,
                broadcast_plmns: vec![octets],
            }]),
            default_paging_drx: None,
        })
        .expect("encodes")
    };
    for (octets, held) in [(NAS, tai(1)), (S1AP, tai(8))] {
        handle_s1ap_message(&ctx, id, &update(octets));
        let enb = ctx.enb_find_by_id(id).expect("the eNB");
        assert_eq!(enb.supported_ta_list, [held]);
    }

    for (octets, own) in [(NAS, false), (S1AP, true)] {
        let global_enb_id = GlobalEnbId {
            plmn_identity: octets,
            enb_id: EnbId::Macro(0x3738),
        };
        let restart = PwsRestartIndication {
            global_enb_id: global_enb_id.clone(),
            ecgi_list: vec![],
            tai_list: vec![],
            emergency_area_ids: vec![],
        };
        assert_eq!(handle_pws_restart(&ctx, id, &restart), own);
        let failure = PwsFailureIndication {
            global_enb_id,
            failed_ecgi_list: vec![],
        };
        assert_eq!(handle_pws_failure(&ctx, id, &failure), own);
    }
}

/// The location of a UE, and the tracking areas of its paging.
#[test]
fn a_location_has_the_order_of_s1ap_3738() {
    use crate::s1ap_build::{ecgi_from_s1ap, ecgi_to_s1ap, tai_from_s1ap, tai_to_s1ap};
    let wire = tai_to_s1ap(&tai(7));
    assert_eq!(wire.plmn_identity, S1AP);
    assert_eq!(tai_from_s1ap(&wire), tai(7));
    let cell = a_ue().e_cgi;
    let wire = ecgi_to_s1ap(&cell);
    assert_eq!(wire.plmn_identity, [0x13, 0x20, 0x06]);
    assert_eq!(ecgi_from_s1ap(&wire).plmn_id, cell.plmn_id);
}

/// A gNB in a HANDOVER REQUIRED goes to the AMF in a Target Identification (TS 29.274 §8.51),
/// and an eNB comes from it in one.
#[test]
fn a_handover_target_changes_the_order_on_n26_3738() {
    let target = |octets: [u8; 3]| {
        gnb_target_from(&g::TargetNgRanNode_ID {
            global_ran_node_id: g::Global_RAN_NODE_ID::GNB(g::GNB {
                global_g_nb_id: g::Global_GNB_ID {
                    plmn_identity: g::TBCD_STRING(octets.to_vec()),
                    gnb_id: g::GNB_Identity::GNB_ID(g::GNB_ID(u32_to_bits(0x3738, 24))),
                    ie_extensions: None,
                },
                ie_extensions: None,
            }),
            selected_tai: g::FiveGSTAI {
                plm_nidentity: g::TBCD_STRING(octets.to_vec()),
                five_gstac: g::FiveGSTAC(vec![0, 0, 1]),
                ie_extensions: None,
            },
            ie_extensions: None,
        })
        .expect("a gNB")
    };
    let gnb = target(S1AP).expect("well formed");
    let ie = crate::n26_build::encode_gnb_target_identification(&gnb);
    let expected = [5, 0x13, 0x00, 0x14, 24, 0, 0, 0x37, 0x38, 0, 0, 1];
    assert_eq!(ie.value[..], expected);
    // The filler as the third digit of the MNC: no PLMN, and not 310/41.
    assert_eq!(target([0x13, 0x40, 0xF1]), None);

    let enb = [1, 0x13, 0x00, 0x14, 0, 0x37, 0x38, 0, 1];
    let enb = crate::n26_build::parse_enb_target_identification(&enb).expect("an eNB");
    assert_eq!(enb.plmn_id, plmn());
}

/// What goes to the UE, the SGW, the AMF and the HSS keeps its order.
#[test]
fn nas_gtp_c_and_diameter_keep_their_order_3738() {
    use crate::{emm_build, emm_handler, fd_path, n26_build, s11_build};
    let ue = a_ue();
    let guti = [0xF6, 0x13, 0x00, 0x14, 0, 2, 1, 0, 0, 0, 5];
    for message in [
        emm_build::build_attach_accept(&ue, &[], 0, &[]).expect("builds"),
        emm_build::build_tau_accept(&ue, 0, &[], 0),
        emm_build::build_guti_reallocation_command(&ue, &[]),
    ] {
        assert!(has(&message, &guti), "{message:02x?}");
    }
    let one = emm_build::encode_tai_list(&[tai(7), tai(9)]);
    assert_eq!(one, [0x01, 0x13, 0x00, 0x14, 0, 7, 0, 9]);
    let other = EpsTai {
        plmn_id: PlmnId::new("310", "260"),
        tac: 9,
    };
    let two = emm_build::encode_tai_list(&[tai(7), other]);
    let expected = [0x41, 0x13, 0x00, 0x14, 0, 7, 0x13, 0x00, 0x62, 0, 9];
    assert_eq!(two, expected);
    let (_, held) = emm_handler::parse_mobile_identity(&guti).expect("a GUTI");
    assert_eq!(held.expect("a GUTI").plmn_id, plmn());
    assert_eq!(emm_handler::parse_tai(&[0x13, 0x00, 0x14, 0, 7]), tai(7));

    let ie = n26_build::encode_guti_ie(&ue.next.guti, 0);
    assert_eq!(ie.value[..3], NAS);
    let held = n26_build::parse_guti_ie(&ie.value).expect("a GUTI");
    assert_eq!(held.plmn_id, plmn());
    let uli = s11_build::uli_ie(&ue).expect("a ULI");
    let expected = [
        0x18, 0x13, 0x00, 0x14, 0, 7, 0x13, 0x00, 0x62, 0x01, 0x23, 0x45, 0x67,
    ];
    assert_eq!(uli.value[..], expected);
    assert_eq!(s11_build::serving_network_ie(&ue).value[..], NAS);
    assert_eq!(fd_path::visited_plmn_id(&ue), NAS);
}
