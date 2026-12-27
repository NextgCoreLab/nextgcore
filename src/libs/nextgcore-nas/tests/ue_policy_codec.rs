//! Wave-6 E2 — golden byte-vector tests for the UPDP codec
//! (`nextgcore_nas::fiveg::ue_policy`) against the hand-derived E1 vectors in
//! `tests/ue_policy_golden_vectors/data.rs` (TS 24.526 V18.5.0 §5.2 +
//! TS 24.501 V19.6.2 Annex D — see the provenance header of that file).
//!
//! Acceptance per the WS-E spec: encoding the catch-all `UrspRule` model must
//! produce the exact E1 (a)+(e)+(f) bytes — byte-exact match, not
//! roundtrip-only — plus strict-decode rejection of malformed mutations.

use nextgcore_nas::common::types::PlmnId;
use nextgcore_nas::fiveg::ie::{PduSessionType, SscMode};
use nextgcore_nas::fiveg::ue_policy::{
    decode_ursp_rules, encode_ursp_rules, Instruction, ManageUePolicyCommand,
    ManageUePolicyCommandReject, ManageUePolicyComplete, PlmnSublist, PreferredAccessType,
    RouteSelectionDescriptor, RouteSelectionDescriptorComponent, TrafficDescriptorComponent,
    UePolicyClassmark, UePolicyPart, UePolicyPartType, UePolicyResult,
    UePolicySectionManagementList, UePolicySectionManagementResult,
    UePolicySectionManagementSubresult, UeStateIndication, UpsiList, UpsiSublist,
    UE_POLICY_CAUSE_PROTOCOL_ERROR_UNSPECIFIED,
};

include!("ue_policy_golden_vectors/data.rs");

// All tests live in a `ue_policy_*` module so the WS-E gate command
// `cargo test -p nextgcore-nas ue_policy` selects them by name.
mod ue_policy_golden {
    use super::*;

    // =========================================================================
    // Model builders mirroring the E1 vector descriptions
    // =========================================================================

    fn plmn_001_01() -> PlmnId {
        PlmnId::new([0, 0, 1], [0, 1, 0], 2)
    }

    /// Vector (a): catch-all rule — precedence 255, match-all TD, one RSD
    /// {precedence 255, SSC mode 1, S-NSSAI SST=1, DNN "internet", PDU type
    /// IPv4v6} (matches nextgcore-pcfd `UrspRule::catch_all()`).
    fn catch_all_rule() -> nextgcore_nas::fiveg::ue_policy::UrspRule {
        nextgcore_nas::fiveg::ue_policy::UrspRule {
            precedence: 255,
            traffic_descriptor: vec![TrafficDescriptorComponent::MatchAll],
            route_selection_descriptors: vec![RouteSelectionDescriptor {
                precedence: 255,
                components: vec![
                    RouteSelectionDescriptorComponent::SscMode(SscMode::SscMode1),
                    RouteSelectionDescriptorComponent::SNssai { sst: 1, sd: None },
                    RouteSelectionDescriptorComponent::Dnn("internet".into()),
                    RouteSelectionDescriptorComponent::PduSessionType(PduSessionType::Ipv4v6),
                ],
            }],
            ureri: None,
        }
    }

    /// Vector (b): IMS rule — precedence 10, TD = DNN(ims), one RSD {precedence
    /// 10, SSC 1, S-NSSAI SST=1, DNN "ims", IPv4v6, preferred access 3GPP}
    /// (matches nextgcore-pcfd `UrspRule::ims_rule()`).
    fn ims_rule() -> nextgcore_nas::fiveg::ue_policy::UrspRule {
        nextgcore_nas::fiveg::ue_policy::UrspRule {
            precedence: 10,
            traffic_descriptor: vec![TrafficDescriptorComponent::Dnn("ims".into())],
            route_selection_descriptors: vec![RouteSelectionDescriptor {
                precedence: 10,
                components: vec![
                    RouteSelectionDescriptorComponent::SscMode(SscMode::SscMode1),
                    RouteSelectionDescriptorComponent::SNssai { sst: 1, sd: None },
                    RouteSelectionDescriptorComponent::Dnn("ims".into()),
                    RouteSelectionDescriptorComponent::PduSessionType(PduSessionType::Ipv4v6),
                    RouteSelectionDescriptorComponent::PreferredAccessType(
                        PreferredAccessType::ThreeGpp,
                    ),
                ],
            }],
            ureri: None,
        }
    }

    /// Vector (c): OS Id + OS App Id rule — precedence 100, TD = OS Id UUID
    /// 00112233-4455-6677-8899-AABBCCDDEEFF + App Id "app1", RSD as (a) with
    /// precedence 1.
    fn os_app_id_rule() -> nextgcore_nas::fiveg::ue_policy::UrspRule {
        nextgcore_nas::fiveg::ue_policy::UrspRule {
            precedence: 100,
            traffic_descriptor: vec![TrafficDescriptorComponent::OsIdOsAppId {
                os_id: [
                    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC,
                    0xDD, 0xEE, 0xFF,
                ],
                os_app_id: b"app1".to_vec(),
            }],
            route_selection_descriptors: vec![RouteSelectionDescriptor {
                precedence: 1,
                components: vec![
                    RouteSelectionDescriptorComponent::SscMode(SscMode::SscMode1),
                    RouteSelectionDescriptorComponent::SNssai { sst: 1, sd: None },
                    RouteSelectionDescriptorComponent::Dnn("internet".into()),
                    RouteSelectionDescriptorComponent::PduSessionType(PduSessionType::Ipv4v6),
                ],
            }],
            ureri: None,
        }
    }

    /// Vector (d): one rule, two RSDs with distinct precedences 10 and 20.
    fn two_rsds_rule() -> nextgcore_nas::fiveg::ue_policy::UrspRule {
        nextgcore_nas::fiveg::ue_policy::UrspRule {
            precedence: 50,
            traffic_descriptor: vec![TrafficDescriptorComponent::Dnn("internet".into())],
            route_selection_descriptors: vec![
                RouteSelectionDescriptor {
                    precedence: 10,
                    components: vec![
                        RouteSelectionDescriptorComponent::SscMode(SscMode::SscMode1),
                        RouteSelectionDescriptorComponent::SNssai { sst: 1, sd: None },
                        RouteSelectionDescriptorComponent::PduSessionType(PduSessionType::Ipv4v6),
                        RouteSelectionDescriptorComponent::PreferredAccessType(
                            PreferredAccessType::ThreeGpp,
                        ),
                    ],
                },
                RouteSelectionDescriptor {
                    precedence: 20,
                    components: vec![
                        RouteSelectionDescriptorComponent::SscMode(SscMode::SscMode1),
                        RouteSelectionDescriptorComponent::PduSessionType(PduSessionType::Ipv4v6),
                        RouteSelectionDescriptorComponent::PreferredAccessType(
                            PreferredAccessType::NonThreeGpp,
                        ),
                    ],
                },
            ],
            ureri: None,
        }
    }

    /// Vector (e): one PLMN sublist (MCC=001, MNC=01), one instruction
    /// (UPSC=0x0001), one URSP part whose contents are vector (a).
    fn vec_e_list() -> UePolicySectionManagementList {
        UePolicySectionManagementList {
            sublists: vec![PlmnSublist {
                plmn_id: plmn_001_01(),
                instructions: vec![Instruction {
                    upsc: 0x0001,
                    parts: vec![UePolicyPart::ursp(&[catch_all_rule()]).unwrap()],
                }],
            }],
        }
    }

    // =========================================================================
    // Golden encode: model -> E1 bytes (byte-exact, the E2 acceptance gate)
    // =========================================================================

    #[test]
    fn encode_catch_all_rule_matches_vec_a() {
        assert_eq!(
            encode_ursp_rules(&[catch_all_rule()]).unwrap(),
            VEC_A_URSP_RULE_CATCH_ALL
        );
    }

    #[test]
    fn encode_ims_rule_matches_vec_b() {
        assert_eq!(
            encode_ursp_rules(&[ims_rule()]).unwrap(),
            VEC_B_URSP_RULE_DNN_IMS
        );
    }

    #[test]
    fn encode_os_app_id_rule_matches_vec_c() {
        assert_eq!(
            encode_ursp_rules(&[os_app_id_rule()]).unwrap(),
            VEC_C_URSP_RULE_OS_APP_ID
        );
    }

    #[test]
    fn encode_two_rsds_rule_matches_vec_d() {
        assert_eq!(
            encode_ursp_rules(&[two_rsds_rule()]).unwrap(),
            VEC_D_URSP_RULE_TWO_RSDS
        );
    }

    #[test]
    fn encode_section_list_matches_vec_e() {
        assert_eq!(
            vec_e_list().encode_lv_e().unwrap(),
            VEC_E_SECTION_MGMT_LIST_LVE
        );
    }

    #[test]
    fn encode_manage_ue_policy_command_matches_vec_f() {
        let cmd = ManageUePolicyCommand {
            pti: 0x80,
            list: vec_e_list(),
        };
        assert_eq!(cmd.encode().unwrap(), VEC_F_MANAGE_UE_POLICY_COMMAND);
    }

    // =========================================================================
    // Golden decode: E1 bytes -> model (field-level asserts)
    // =========================================================================

    #[test]
    fn decode_vec_f_yields_the_full_model() {
        let cmd = ManageUePolicyCommand::decode(VEC_F_MANAGE_UE_POLICY_COMMAND).unwrap();
        assert_eq!(cmd.pti, 0x80);
        assert_eq!(cmd.list.sublists.len(), 1);
        let sublist = &cmd.list.sublists[0];
        assert_eq!(sublist.plmn_id, plmn_001_01());
        assert_eq!(sublist.instructions.len(), 1);
        let instr = &sublist.instructions[0];
        assert_eq!(instr.upsc, 0x0001);
        assert_eq!(instr.parts.len(), 1);
        assert_eq!(instr.parts[0].part_type, UePolicyPartType::Ursp);
        assert_eq!(instr.parts[0].contents, VEC_A_URSP_RULE_CATCH_ALL);
        let rules = instr.parts[0].decode_ursp().unwrap();
        assert_eq!(rules, vec![catch_all_rule()]);
    }

    #[test]
    fn decode_ursp_vectors_yield_the_models() {
        assert_eq!(
            decode_ursp_rules(VEC_A_URSP_RULE_CATCH_ALL).unwrap(),
            vec![catch_all_rule()]
        );
        assert_eq!(
            decode_ursp_rules(VEC_B_URSP_RULE_DNN_IMS).unwrap(),
            vec![ims_rule()]
        );
        assert_eq!(
            decode_ursp_rules(VEC_C_URSP_RULE_OS_APP_ID).unwrap(),
            vec![os_app_id_rule()]
        );
        assert_eq!(
            decode_ursp_rules(VEC_D_URSP_RULE_TWO_RSDS).unwrap(),
            vec![two_rsds_rule()]
        );
    }

    // =========================================================================
    // Round-trip property: encode(decode(v)) == v for ALL E1 vectors
    // =========================================================================

    #[test]
    fn roundtrip_all_golden_vectors() {
        for v in [
            VEC_A_URSP_RULE_CATCH_ALL,
            VEC_B_URSP_RULE_DNN_IMS,
            VEC_C_URSP_RULE_OS_APP_ID,
            VEC_D_URSP_RULE_TWO_RSDS,
        ] {
            let decoded = decode_ursp_rules(v).unwrap();
            assert_eq!(
                encode_ursp_rules(&decoded).unwrap(),
                v,
                "URSP rule roundtrip"
            );
        }
        let list = UePolicySectionManagementList::decode_lv_e(VEC_E_SECTION_MGMT_LIST_LVE).unwrap();
        assert_eq!(list.encode_lv_e().unwrap(), VEC_E_SECTION_MGMT_LIST_LVE);
        let cmd = ManageUePolicyCommand::decode(VEC_F_MANAGE_UE_POLICY_COMMAND).unwrap();
        assert_eq!(cmd.encode().unwrap(), VEC_F_MANAGE_UE_POLICY_COMMAND);
    }

    // =========================================================================
    // Malformed-decode rejection (>= 8 mutations of the golden vectors)
    // =========================================================================

    #[test]
    fn mutation_1_truncated_command_rejected() {
        let v = &VEC_F_MANAGE_UE_POLICY_COMMAND[..VEC_F_MANAGE_UE_POLICY_COMMAND.len() - 1];
        assert!(ManageUePolicyCommand::decode(v).is_err());
    }

    #[test]
    fn mutation_2_lv_e_length_inflated_rejected() {
        let mut v = VEC_F_MANAGE_UE_POLICY_COMMAND.to_vec();
        v[3] += 1; // LV-E length now runs past the end of the buffer
        assert!(ManageUePolicyCommand::decode(&v).is_err());
    }

    #[test]
    fn mutation_3_lv_e_length_deflated_rejected() {
        let mut v = VEC_F_MANAGE_UE_POLICY_COMMAND.to_vec();
        v[3] -= 1; // one trailing octet left outside every scope
        assert!(ManageUePolicyCommand::decode(&v).is_err());
    }

    #[test]
    fn mutation_4_wrong_message_type_rejected() {
        let mut v = VEC_F_MANAGE_UE_POLICY_COMMAND.to_vec();
        v[1] = 0x05; // not MANAGE UE POLICY COMMAND (Table D.6.1.1)
        assert!(ManageUePolicyCommand::decode(&v).is_err());
    }

    #[test]
    fn mutation_5_pti_outside_pcf_range_rejected() {
        let mut v = VEC_F_MANAGE_UE_POLICY_COMMAND.to_vec();
        v[0] = 0x10; // outside 80H-FEH (TS 24.501 D.1.2)
        assert!(ManageUePolicyCommand::decode(&v).is_err());
    }

    #[test]
    fn mutation_6_part_type_spare_bits_are_ignored() {
        let mut v = VEC_E_SECTION_MGMT_LIST_LVE.to_vec();
        assert_eq!(v[13], 0x01); // part-type octet (URSP)
        v[13] = 0xF1; // bits 8..5 are spare (Table D.6.2.1)
        let list = UePolicySectionManagementList::decode_lv_e(&v).unwrap();
        assert_eq!(list.encode_lv_e().unwrap(), VEC_E_SECTION_MGMT_LIST_LVE);
    }

    #[test]
    fn mutation_7_reserved_part_type_zero_rejected() {
        let mut v = VEC_E_SECTION_MGMT_LIST_LVE.to_vec();
        v[13] = 0x00; // 0000 = Reserved (Table D.6.2.1)
        assert!(UePolicySectionManagementList::decode_lv_e(&v).is_err());
    }

    #[test]
    fn mutation_8_reserved_part_type_seven_rejected() {
        let mut v = VEC_E_SECTION_MGMT_LIST_LVE.to_vec();
        v[13] = 0x07; // 0111 is reserved (Table D.6.2.1 lists only 0001..0110)
        assert!(UePolicySectionManagementList::decode_lv_e(&v).is_err());
    }

    #[test]
    fn mutation_9_sublist_length_corrupted_rejected() {
        for delta in [1i16, -1] {
            let mut v = VEC_E_SECTION_MGMT_LIST_LVE.to_vec();
            let len = u16::from_be_bytes([v[2], v[3]]);
            let bad = (len as i16 + delta) as u16;
            v[2..4].copy_from_slice(&bad.to_be_bytes());
            assert!(
                UePolicySectionManagementList::decode_lv_e(&v).is_err(),
                "sublist length {bad} accepted"
            );
        }
    }

    #[test]
    fn mutation_10_ssc_mode_spare_bits_are_ignored() {
        let mut v = VEC_A_URSP_RULE_CATCH_ALL.to_vec();
        assert_eq!(v[14], 0x01); // SSC mode value octet
        v[14] = 0xF9; // bits 8..4 are spare (TS 24.526 :2709-2711)
        let rules = decode_ursp_rules(&v).unwrap();
        assert_eq!(
            encode_ursp_rules(&rules).unwrap(),
            VEC_A_URSP_RULE_CATCH_ALL
        );
        v[14] = 0xF8; // the value itself is not one of Table 9.11.4.16.1
        assert!(decode_ursp_rules(&v).is_err());
    }

    /// Values that are not assigned (TS 24.501 Tables 9.11.4.16.1, 9.11.4.11.1 and
    /// 9.11.2.1A.1). An unused PDU session type is IPv4v6 for the UE and the network. The
    /// unused SSC modes have a meaning for the network alone, and a URSP rule goes to the UE.
    #[test]
    fn the_unassigned_values_of_a_route_selection_component() {
        use RouteSelectionDescriptorComponent::{
            PduSessionType as Pdu, PreferredAccessType as Access, SscMode as Ssc,
        };
        let of_value = |component: &RouteSelectionDescriptorComponent, value: u8| {
            let mut rules = decode_ursp_rules(VEC_A_URSP_RULE_CATCH_ALL).unwrap();
            rules[0].route_selection_descriptors[0].components = vec![component.clone()];
            let mut octets = encode_ursp_rules(&rules).unwrap();
            *octets.last_mut().unwrap() = value;
            decode_ursp_rules(&octets)
                .map(|mut r| r[0].route_selection_descriptors[0].components.remove(0))
        };
        let pdu = Pdu(PduSessionType::Ipv4);
        for unused in [0, 6] {
            let read = of_value(&pdu, unused).unwrap();
            assert_eq!(read, Pdu(PduSessionType::Ipv4v6), "{unused}");
        }
        assert!(of_value(&pdu, 7).is_err());
        for reserved in [0, 4, 5, 6, 7] {
            let read = of_value(&Ssc(SscMode::SscMode1), reserved);
            assert!(read.is_err(), "{reserved}");
        }
        for reserved in [0, 3] {
            let read = of_value(&Access(PreferredAccessType::ThreeGpp), reserved);
            assert!(read.is_err(), "{reserved}");
        }
    }

    /// Bits 8..4 of a PDU session type and 8..3 of a preferred access type are spare
    /// (TS 24.526 Table 5.2.1).
    #[test]
    fn the_spare_bits_of_a_route_selection_component_are_ignored() {
        for (component, octet) in [
            (
                RouteSelectionDescriptorComponent::PduSessionType(PduSessionType::Ipv4v6),
                0xF8,
            ),
            (
                RouteSelectionDescriptorComponent::PreferredAccessType(
                    PreferredAccessType::NonThreeGpp,
                ),
                0xFC,
            ),
        ] {
            let mut rules = decode_ursp_rules(VEC_A_URSP_RULE_CATCH_ALL).unwrap();
            rules[0].route_selection_descriptors[0].components = vec![component];
            let sent = encode_ursp_rules(&rules).unwrap();
            let mut received = sent.clone();
            *received.last_mut().unwrap() |= octet;
            assert_ne!(received, sent);
            assert_eq!(decode_ursp_rules(&received).unwrap(), rules);
        }
    }

    #[test]
    fn mutation_11_truncated_ursp_rule_rejected() {
        let v = &VEC_A_URSP_RULE_CATCH_ALL[..VEC_A_URSP_RULE_CATCH_ALL.len() - 1];
        assert!(decode_ursp_rules(v).is_err());
    }

    #[test]
    fn mutation_12_ursp_rule_length_corrupted_rejected() {
        for delta in [1i16, -1] {
            let mut v = VEC_A_URSP_RULE_CATCH_ALL.to_vec();
            let len = u16::from_be_bytes([v[0], v[1]]);
            let bad = (len as i16 + delta) as u16;
            v[0..2].copy_from_slice(&bad.to_be_bytes());
            assert!(decode_ursp_rules(&v).is_err(), "rule length {bad} accepted");
        }
    }

    #[test]
    fn mutation_13_trailing_optional_ies_follow_d_8_6() {
        // TS 24.501 D.8.6 (#763): the unsupported optional IEs 0x42 (TLV) and
        // 0x70 (TLV-E) of Table D.5.1.1.1, and an unknown IE that is not
        // comprehension required, are skipped by their length.
        let golden = ManageUePolicyCommand::decode(VEC_F_MANAGE_UE_POLICY_COMMAND).unwrap();
        let mut v = VEC_F_MANAGE_UE_POLICY_COMMAND.to_vec();
        v.extend_from_slice(&[0x42, 0x01, 0x00]);
        v.extend_from_slice(&[0x70, 0x00, 0x02, 0xaa, 0xbb]);
        v.extend_from_slice(&[0x5e, 0x01, 0x01, 0xa1]);
        assert_eq!(ManageUePolicyCommand::decode(&v).unwrap(), golden);

        // An unknown comprehension-required IEI (bits 8-5 = 0000) is an error
        // (D.8.5.1), and so is a trailing IE running past the message.
        let mut cr = VEC_F_MANAGE_UE_POLICY_COMMAND.to_vec();
        cr.extend_from_slice(&[0x05, 0x01, 0x00]);
        assert!(ManageUePolicyCommand::decode(&cr).is_err());
        let mut short = VEC_F_MANAGE_UE_POLICY_COMMAND.to_vec();
        short.extend_from_slice(&[0x42, 0x02, 0x00]);
        assert!(ManageUePolicyCommand::decode(&short).is_err());
    }

    #[test]
    fn ue_state_indication_keeps_the_first_well_formed_os_id_and_refuses_a_cr_ie() {
        // #835 review: D.8.7.1 with D.8.6.3. A malformed first UE OS Id
        // (length 15) is not present, so the well-formed second one is the
        // first instance and is kept.
        let mut usi = VEC_UE_STATE_INDICATION.to_vec();
        usi.extend_from_slice(&[0x41, 15]);
        usi.extend_from_slice(&[0x11; 15]);
        usi.extend_from_slice(&[0x41, 16]);
        usi.extend_from_slice(&[0x22; 16]);
        assert_eq!(
            UeStateIndication::decode(&usi).unwrap().os_ids,
            vec![[0x22; 16]]
        );

        // An unknown comprehension-required IE (bits 8-5 = 0000) at message
        // level is an error (D.8.5.1).
        let mut cr = VEC_UE_STATE_INDICATION.to_vec();
        cr.extend_from_slice(&[0x0e, 0x01, 0x00]);
        assert!(UeStateIndication::decode(&cr).is_err());
    }

    #[test]
    fn upds_network_side_messages_ignore_unknown_trailing_ies() {
        // D.8.6.1 (#763): MANAGE UE POLICY COMPLETE / COMMAND REJECT and
        // UE STATE INDICATION as received by the PCF.
        let complete = [0x81, 0x02, 0x5e, 0x01, 0x01];
        assert_eq!(ManageUePolicyComplete::decode(&complete).unwrap().pti, 0x81);
        assert!(ManageUePolicyComplete::decode(&[0x81, 0x02, 0x0e, 0x00]).is_err());

        let mut reject = VEC_REJECT.to_vec();
        reject.extend_from_slice(&[0x7e, 0x00, 0x00]);
        assert_eq!(
            ManageUePolicyCommandReject::decode(&reject).unwrap(),
            ManageUePolicyCommandReject::decode(VEC_REJECT).unwrap()
        );

        let mut usi = VEC_UE_STATE_INDICATION.to_vec();
        usi.extend_from_slice(&[0x5e, 0x01, 0x01]);
        let mut os_id = vec![0x41, 16];
        os_id.extend_from_slice(&[0x11; 16]);
        usi.extend_from_slice(&os_id);
        // A repetition is ignored (D.8.6.3): the first OS Id wins.
        let mut second = vec![0x41, 16];
        second.extend_from_slice(&[0x22; 16]);
        usi.extend_from_slice(&second);
        let decoded = UeStateIndication::decode(&usi).unwrap();
        assert_eq!(decoded.os_ids, vec![[0x11; 16]]);
    }

    #[test]
    fn mutation_14_a_rule_with_an_unknown_td_component_is_skipped() {
        let mut v = VEC_A_URSP_RULE_CATCH_ALL.to_vec();
        assert_eq!(v[5], 0x01); // match-all TD component identifier
        v[5] = 0x02; // spare TD identifier (TS 24.526 Table 5.2.1)
        assert_eq!(decode_ursp_rules(&v).unwrap(), []); // TS 24.526 §4.2.3
        v.extend(VEC_A_URSP_RULE_CATCH_ALL);
        assert_eq!(decode_ursp_rules(&v).unwrap(), [catch_all_rule()]);
    }

    // =========================================================================
    // Hand-derived golden vectors for the UE->PCF messages (D.5.2/D.5.3/D.5.4)
    // =========================================================================

    /// MANAGE UE POLICY COMPLETE (TS 24.501 Table D.5.2.1.1): PTI echoing the
    /// command (D.1.2 response rule) + message type 0x02 (Table D.6.1.1).
    const VEC_COMPLETE: &[u8] = &[
        0x81, // PTI = 0x81 (echo of a PCF PTI in 80H-FEH)
        0x02, // MANAGE UE POLICY COMPLETE (Table D.6.1.1)
    ];

    /// MANAGE UE POLICY COMMAND REJECT (Table D.5.3.1.1) with one D.6.3
    /// subresult: PLMN 001/01, one result {UPSC 0x0001, failed instruction
    /// order 1, cause "Protocol error, unspecified"}.
    const VEC_REJECT: &[u8] = &[
        0x80, // PTI (echo)
        0x03, // MANAGE UE POLICY COMMAND REJECT (Table D.6.1.1)
        0x00, 0x09, // LV-E: length of result contents = 9
        0x01, // Number of results = 1 (Figure D.6.3.3, octet d)
        0x00, 0xF1, 0x10, // PLMN 001/01 BCD (octets d+1..d+3; MNC digit 3 = 1111)
        0x00, 0x01, // UPSC = 0x0001 (Figure D.6.3.5, octets f..f+1)
        0x00, 0x01, // Failed instruction order = 1 (1-based, Table D.6.3.1)
        0x6F, // Cause = protocol error, unspecified (0110 1111, Table D.6.3.1)
    ];

    /// UE STATE INDICATION (Table D.5.4.1.1): PTI 0 ("no procedure transaction
    /// identity assigned", D.1.2) + UPSI list with one sublist {PLMN 001/01,
    /// UPSC 0x0001} + 1-octet classmark {SupportANDSP}.
    const VEC_UE_STATE_INDICATION: &[u8] = &[
        0x00, // PTI = no procedure transaction identity assigned
        0x04, // UE STATE INDICATION (Table D.6.1.1)
        0x00, 0x07, // LV-E: length of UPSI list contents = 7
        0x00, 0x05, // Length of UPSI sublist = 5 (PLMN 3 + one UPSC 2, Fig. D.6.4.2)
        0x00, 0xF1, 0x10, // PLMN 001/01 BCD (octets d+2..d+4)
        0x00, 0x01, // UPSC 1 = 0x0001 (octets d+5..d+6)
        0x01, // LV: length of UE policy classmark contents = 1
        0x01, // octet 3: SupportANDSP (bit 1); bits 8..6 spare (Figure D.6.5.1)
    ];

    #[test]
    fn complete_golden_encode_and_decode() {
        let complete = ManageUePolicyComplete { pti: 0x81 };
        assert_eq!(complete.encode().unwrap(), VEC_COMPLETE);
        assert_eq!(
            ManageUePolicyComplete::decode(VEC_COMPLETE).unwrap(),
            complete
        );
    }

    #[test]
    fn reject_golden_encode_and_decode() {
        let reject = ManageUePolicyCommandReject {
            pti: 0x80,
            result: UePolicySectionManagementResult {
                subresults: vec![UePolicySectionManagementSubresult {
                    plmn_id: plmn_001_01(),
                    results: vec![UePolicyResult {
                        upsc: 0x0001,
                        failed_instruction_order: 1,
                        cause: UE_POLICY_CAUSE_PROTOCOL_ERROR_UNSPECIFIED,
                    }],
                }],
            },
        };
        assert_eq!(reject.encode().unwrap(), VEC_REJECT);
        assert_eq!(
            ManageUePolicyCommandReject::decode(VEC_REJECT).unwrap(),
            reject
        );
    }

    #[test]
    fn ue_state_indication_golden_encode_and_decode() {
        let usi = UeStateIndication {
            pti: 0x00,
            upsi_list: UpsiList {
                sublists: vec![UpsiSublist {
                    plmn_id: plmn_001_01(),
                    upscs: vec![0x0001],
                }],
            },
            classmark: UePolicyClassmark {
                andsp_supported: true,
                eps_ursp_supported: false,
                vps_ursp_supported: false,
                rure_supported: false,
                extended_802_1q_supported: false,
            },
            os_ids: vec![],
        };
        assert_eq!(usi.encode().unwrap(), VEC_UE_STATE_INDICATION);
        assert_eq!(
            UeStateIndication::decode(VEC_UE_STATE_INDICATION).unwrap(),
            usi
        );
    }

    #[test]
    fn reject_truncated_result_rejected() {
        let v = &VEC_REJECT[..VEC_REJECT.len() - 1];
        assert!(ManageUePolicyCommandReject::decode(v).is_err());
    }

    #[test]
    fn a_ue_state_indication_with_the_e802cstag_bit_keeps_its_upsi_list() {
        let mut v = VEC_UE_STATE_INDICATION.to_vec();
        *v.last_mut().unwrap() = 0x11; // SupportANDSP and E802CSTAG (Figure D.6.5.1)
        let usi = UeStateIndication::decode(&v).unwrap();
        assert_eq!(usi.upsi_list.sublists[0].upscs, [0x0001]);
        assert!(usi.classmark.andsp_supported && usi.classmark.extended_802_1q_supported);
        assert!(!usi.classmark.rure_supported);
        assert_eq!(usi.encode().unwrap(), v);
    }

    /// Bits 8..6 of octet 3 and the octets 4 and 5 are spare (Table D.6.5.1): ignored on
    /// receipt, and sent as zero or not at all.
    #[test]
    fn ue_state_indication_classmark_spare_bits_are_ignored() {
        let mut v = VEC_UE_STATE_INDICATION.to_vec();
        let without = UeStateIndication::decode(&v).unwrap();
        let length_at = v.len() - 2;
        v[length_at + 1] = 0xE1;
        for length in 1..=3 {
            v[length_at] = length;
            let usi = UeStateIndication::decode(&v).unwrap();
            assert_eq!(usi, without, "{length} octets");
            assert_eq!(usi.encode().unwrap(), VEC_UE_STATE_INDICATION);
            v.push(0xFF);
        }
        v[length_at] = 4; // D.6.5: at most 5 octets with the IEI and the length
        assert!(UeStateIndication::decode(&v).is_err());
    }
} // mod ue_policy_golden
