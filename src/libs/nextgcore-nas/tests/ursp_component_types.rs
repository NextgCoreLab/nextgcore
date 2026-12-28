//! The component types of TS 24.526 V18.5.0 Table 5.2.1, against octets
//! written down from the table and its figures.

use nextgcore_nas::common::types::{PlmnId, Tai};
use nextgcore_nas::fiveg::ie::SscMode;
use nextgcore_nas::fiveg::types::TaiListElement;
use nextgcore_nas::fiveg::ue_policy::{
    decode_ursp_rules, encode_ursp_rules, ConnectionCapability, EutraCellId, GlobalGnbId, Ip3Tuple,
    LocationArea, NrCellId, PcpDei, PreferredAccessType, RemoteAddress, RemotePort,
    RouteSelectionDescriptor, RouteSelectionDescriptorComponent as Rsd, TimeWindow,
    TrafficDescriptorComponent as Td, UrspRule, UrspTimestamp,
};

fn u16_len(n: usize) -> [u8; 2] {
    u16::try_from(n).unwrap().to_be_bytes()
}

/// One rule (Figure 5.2.2) with one route selection descriptor (Figure 5.2.4).
fn rule_octets(td: &[u8], rsd: &[u8]) -> Vec<u8> {
    let mut descriptor = u16_len(3 + rsd.len()).to_vec();
    descriptor.push(1); // precedence
    descriptor.extend(u16_len(rsd.len()));
    descriptor.extend(rsd);
    let mut rule = vec![9]; // precedence
    rule.extend(u16_len(td.len()));
    rule.extend(td);
    rule.extend(u16_len(descriptor.len()));
    rule.extend(descriptor);
    let mut out = u16_len(rule.len()).to_vec();
    out.extend(rule);
    out
}

fn rule(td: Vec<Td>, rsd: Vec<Rsd>) -> UrspRule {
    UrspRule {
        precedence: 9,
        traffic_descriptor: td,
        route_selection_descriptors: vec![RouteSelectionDescriptor {
            precedence: 1,
            components: rsd,
        }],
        ureri: None,
    }
}

const SSC_MODE_1: [u8; 2] = [0x01, 0x01];
const MATCH_ALL: [u8; 1] = [0x01];

fn td_rule(td: Vec<Td>) -> UrspRule {
    rule(td, vec![Rsd::SscMode(SscMode::SscMode1)])
}

fn rsd_rule(rsd: Vec<Rsd>) -> UrspRule {
    rule(vec![Td::MatchAll], rsd)
}

fn encodes(rule: &UrspRule) -> bool {
    encode_ursp_rules(std::slice::from_ref(rule)).is_ok()
}

/// `None` when the receiver leaves out the rule.
fn decode_td(td: &[u8]) -> Result<Option<UrspRule>, String> {
    decode_ursp_rules(&rule_octets(td, &SSC_MODE_1))
        .map(|mut rules| rules.pop())
        .map_err(|e| e.to_string())
}

fn decode_rsd(rsd: &[u8]) -> Result<Option<UrspRule>, String> {
    decode_ursp_rules(&rule_octets(&MATCH_ALL, rsd))
        .map(|mut rules| rules.pop())
        .map_err(|e| e.to_string())
}

fn td_is_ignored(td: &[u8]) -> bool {
    decode_td(td) == Ok(None)
}

fn rsd_is_ignored(rsd: &[u8]) -> bool {
    decode_rsd(rsd) == Ok(None)
}

/// Both directions, and each shorter or longer value is refused.
fn assert_td(component: Td, octets: &[u8]) {
    let model = td_rule(vec![component]);
    let wire = rule_octets(octets, &SSC_MODE_1);
    assert_eq!(
        encode_ursp_rules(std::slice::from_ref(&model)).unwrap(),
        wire,
        "{model:?}"
    );
    assert_eq!(decode_td(octets).unwrap(), Some(model));
    for len in 1..octets.len() {
        assert!(decode_td(&octets[..len]).is_err(), "{len} of {octets:02x?}");
    }
    let mut longer = octets.to_vec();
    longer.push(0x00); // 0x00 is no component type
    assert!(td_is_ignored(&longer), "{longer:02x?}");
}

fn assert_rsd(component: Rsd, octets: &[u8]) {
    let model = rsd_rule(vec![component]);
    let wire = rule_octets(&MATCH_ALL, octets);
    assert_eq!(
        encode_ursp_rules(std::slice::from_ref(&model)).unwrap(),
        wire,
        "{model:?}"
    );
    assert_eq!(decode_rsd(octets).unwrap(), Some(model));
    for len in 1..octets.len() {
        assert!(
            decode_rsd(&octets[..len]).is_err(),
            "{len} of {octets:02x?}"
        );
    }
    let mut longer = octets.to_vec();
    longer.push(0x00);
    assert!(rsd_is_ignored(&longer), "{longer:02x?}");
}

const V6: [u8; 16] = [0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const MAC_1: [u8; 6] = [0x02, 0, 0, 0, 0, 1];
const MAC_9: [u8; 6] = [0x02, 0, 0, 0, 0, 9];

#[test]
fn an_ip_3_tuple_has_a_bitmap_and_the_fields_it_names_3106() {
    assert_td(
        Td::Ip3Tuple(Ip3Tuple {
            remote: Some(RemoteAddress::Ipv4 {
                addr: [192, 0, 2, 0],
                mask: [255, 255, 255, 0],
            }),
            protocol: Some(6),
            port: Some(RemotePort::Single(443)),
        }),
        &[
            0x52, 0b0_1101, 192, 0, 2, 0, 255, 255, 255, 0, 6, 0x01, 0xBB,
        ],
    );
    let mut v6 = vec![0x52, 0b1_0010];
    v6.extend(V6);
    v6.extend([64, 0x00, 80, 0x00, 90]);
    assert_td(
        Td::Ip3Tuple(Ip3Tuple {
            remote: Some(RemoteAddress::Ipv6 {
                addr: V6,
                prefix_len: 64,
            }),
            protocol: None,
            port: Some(RemotePort::Range { low: 80, high: 90 }),
        }),
        &v6,
    );
}

#[test]
fn an_ip_3_tuple_that_the_receiver_ignores_is_refused_3106() {
    // No field at all.
    assert!(!encodes(&td_rule(vec![Td::Ip3Tuple(Ip3Tuple::default())])));
    assert!(td_is_ignored(&[0x52, 0]));
    // Both address families. Read as one of them, the rest of the 25 octets
    // would be further components.
    let mut both = vec![0x52, 0b0011];
    both.extend([0; 8]);
    both.extend([0x87, 8, 0].repeat(5));
    both.extend([0x30, 6]);
    assert!(td_is_ignored(&both));
    // A single port and a range.
    assert!(td_is_ignored(&[0x52, 0b1_1000, 0, 80, 0x30, 6, 0x30, 17]));
    // A prefix of more than 128 bits, a range that is upside down.
    for tuple in [
        Ip3Tuple {
            remote: Some(RemoteAddress::Ipv6 {
                addr: V6,
                prefix_len: 129,
            }),
            ..Ip3Tuple::default()
        },
        Ip3Tuple {
            port: Some(RemotePort::Range { low: 90, high: 80 }),
            ..Ip3Tuple::default()
        },
    ] {
        assert!(!encodes(&td_rule(vec![Td::Ip3Tuple(tuple)])), "{tuple:?}");
    }
    assert!(td_is_ignored(&[0x52, 0b1_0000, 0, 90, 0, 80]));
}

#[test]
fn the_ip_and_ethernet_descriptors_have_the_octets_of_the_table_3106() {
    assert_td(Td::SecurityParameterIndex(0x0102_0304), &[0x60, 1, 2, 3, 4]);
    assert_td(
        Td::TypeOfService {
            value: 0xB8,
            mask: 0xFC,
        },
        &[0x70, 0xB8, 0xFC],
    );
    assert_td(Td::FlowLabel(0xA_BCDE), &[0x80, 0x0A, 0xBC, 0xDE]);
    assert_td(Td::DestinationMac(MAC_1), &[0x81, 0x02, 0, 0, 0, 0, 1]);
    assert_td(Td::CTagVid(0x123), &[0x83, 0x01, 0x23]);
    assert_td(Td::STagVid(0x456), &[0x84, 0x04, 0x56]);
    assert_td(
        Td::CTagPcpDei(PcpDei { pcp: 5, dei: true }),
        &[0x85, 0b1011],
    );
    assert_td(
        Td::STagPcpDei(PcpDei { pcp: 6, dei: false }),
        &[0x86, 0b1100],
    );
    assert_td(Td::Ethertype(0x88F7), &[0x87, 0x88, 0xF7]);
    assert_td(
        Td::DestinationMacRange {
            low: MAC_1,
            high: MAC_9,
        },
        &[0xA1, 0x02, 0, 0, 0, 0, 1, 0x02, 0, 0, 0, 0, 9],
    );
}

#[test]
fn values_wider_than_their_field_are_refused_and_spare_bits_ignored_3106() {
    for component in [
        Td::FlowLabel(0x10_0000),
        Td::CTagVid(0x1000),
        Td::STagVid(0x1000),
        Td::CTagPcpDei(PcpDei { pcp: 8, dei: false }),
        Td::STagPcpDei(PcpDei { pcp: 8, dei: false }),
        Td::DestinationMacRange {
            low: MAC_9,
            high: MAC_1,
        },
    ] {
        let model = td_rule(vec![component]);
        assert!(!encodes(&model), "{model:?}");
    }
    for (octets, component) in [
        (&[0x80, 0xFA, 0xBC, 0xDE][..], Td::FlowLabel(0xA_BCDE)),
        (&[0x83, 0xF1, 0x23], Td::CTagVid(0x123)),
        (&[0x84, 0xF1, 0x23], Td::STagVid(0x123)),
        (&[0x85, 0xFB], Td::CTagPcpDei(PcpDei { pcp: 5, dei: true })),
        (&[0x86, 0xFB], Td::STagPcpDei(PcpDei { pcp: 5, dei: true })),
        (
            &[0x52, 0b1110_0100, 17],
            Td::Ip3Tuple(Ip3Tuple {
                protocol: Some(17),
                ..Ip3Tuple::default()
            }),
        ),
    ] {
        assert_eq!(decode_td(octets).unwrap(), Some(td_rule(vec![component])));
    }
}

#[test]
fn connection_capabilities_have_a_count_and_their_identifiers_3106() {
    assert_td(
        Td::ConnectionCapabilities(vec![
            ConnectionCapability::IMS,
            ConnectionCapability(0x20),
            ConnectionCapability::REAL_TIME_INTERACTIVE,
        ]),
        &[0x90, 3, 0x01, 0x20, 0xA6],
    );
    let assigned: Vec<u8> = (0..=255)
        .filter(|id| ConnectionCapability(*id).is_assigned())
        .collect();
    let mut table = vec![0x01, 0x02, 0x04, 0x08, 0x10];
    table.extend(0x20..=0xAB);
    assert_eq!(assigned, table);
    assert!(!encodes(&td_rule(vec![Td::ConnectionCapabilities(vec![])])));
    // A spare identifier is "unknown" to a receiver and is never sent.
    let spare = td_rule(vec![Td::ConnectionCapabilities(vec![
        ConnectionCapability::IMS,
        ConnectionCapability(0x03),
    ])]);
    assert!(!encodes(&spare));
    assert_eq!(decode_td(&[0x90, 2, 0x01, 0x03]).unwrap(), Some(spare));
}

#[test]
fn the_named_connection_capabilities_have_the_values_of_the_table_3106() {
    use ConnectionCapability as C;
    for (capability, value) in [
        (C::IMS, 0b0000_0001),
        (C::MMS, 0b0000_0010),
        (C::SUPL, 0b0000_0100),
        (C::INTERNET, 0b0000_1000),
        (C::LCS_USER_PLANE_POSITIONING, 0b0001_0000),
        (C::OPERATOR_SPECIFIC_MIN, 0b0010_0000),
        (C::OPERATOR_SPECIFIC_MAX, 0b1010_0000),
        (C::IOT_DELAY_TOLERANT, 0b1010_0001),
        (C::IOT_NON_DELAY_TOLERANT, 0b1010_0010),
        (C::DOWNLINK_STREAMING, 0b1010_0011),
        (C::UPLINK_STREAMING, 0b1010_0100),
        (C::VEHICULAR_COMMUNICATIONS, 0b1010_0101),
        (C::REAL_TIME_INTERACTIVE, 0b1010_0110),
        (C::UNIFIED_COMMUNICATIONS, 0b1010_0111),
        (C::BACKGROUND, 0b1010_1000),
        (C::MISSION_CRITICAL_COMMUNICATIONS, 0b1010_1001),
        (C::TIME_CRITICAL_COMMUNICATIONS, 0b1010_1010),
        (C::LOW_LATENCY_LOSS_TOLERANT, 0b1010_1011),
    ] {
        assert_eq!(capability.0, value);
    }
}

#[test]
fn the_components_with_a_length_octet_3106() {
    assert_td(
        Td::RegularExpression("a.b".into()),
        &[0x92, 3, b'a', b'.', b'b'],
    );
    assert_td(Td::OsAppId(b"app".to_vec()), &[0xA0, 3, b'a', b'p', b'p']);
    assert_td(Td::PinId(b"pin-1".to_vec()), b"\xA2\x05pin-1");
    assert_td(Td::ConnectivityGroupId(vec![7, 8]), &[0xA3, 2, 7, 8]);
    for id in [0x92, 0xA0, 0xA2, 0xA3] {
        assert!(decode_td(&[id, 0]).is_err(), "{id:#x} without a value");
    }
    assert!(decode_td(&[0x92, 1, 0xFF]).is_err(), "not text");
    for value in [vec![], vec![b'x'; 256]] {
        let text = String::from_utf8(value.clone()).unwrap();
        for component in [
            Td::RegularExpression(text),
            Td::OsAppId(value.clone()),
            Td::PinId(value.clone()),
            Td::ConnectivityGroupId(value.clone()),
        ] {
            assert!(
                !encodes(&td_rule(vec![component])),
                "{} octets",
                value.len()
            );
        }
    }
}

#[test]
fn traffic_descriptor_components_that_exclude_each_other_3106() {
    let mac = || Td::DestinationMac(MAC_1);
    let group = || Td::ConnectivityGroupId(vec![7]);
    let app = || Td::OsAppId(vec![7]);
    for refused in [
        vec![Td::CTagVid(1), Td::CTagVid(2)],
        vec![Td::STagVid(1), Td::STagVid(2)],
        vec![
            Td::CTagPcpDei(PcpDei { pcp: 1, dei: false }),
            Td::CTagPcpDei(PcpDei { pcp: 2, dei: false }),
        ],
        vec![
            Td::STagPcpDei(PcpDei { pcp: 1, dei: false }),
            Td::STagPcpDei(PcpDei { pcp: 2, dei: false }),
        ],
        vec![
            mac(),
            Td::DestinationMacRange {
                low: MAC_1,
                high: MAC_9,
            },
        ],
        vec![
            Td::SingleRemotePort(80),
            Td::RemotePortRange { low: 80, high: 90 },
        ],
        vec![Td::PinId(vec![1]), mac()],
        vec![group(), app()],
    ] {
        assert!(!encodes(&td_rule(refused.clone())), "{refused:?}");
    }
    for accepted in [
        vec![Td::CTagVid(1), Td::STagVid(2)],
        vec![mac(), app()],
        vec![
            group(),
            mac(),
            Td::Ethertype(0x0800),
            Td::CTagVid(1),
            Td::ProtocolIdentifier(6),
            Td::SecurityParameterIndex(1),
        ],
    ] {
        assert!(encodes(&td_rule(accepted.clone())), "{accepted:?}");
    }
    // The decoder has the same rules.
    assert!(td_is_ignored(&[0x83, 0, 1, 0x83, 0, 2]));
}

#[test]
fn a_rule_enforcement_report_needs_connection_capabilities_3106() {
    let ims = Td::ConnectionCapabilities(vec![ConnectionCapability::IMS]);
    for (td, accepted) in [(ims, true), (Td::MatchAll, false)] {
        let mut model = td_rule(vec![td]);
        model.ureri = Some(true);
        assert_eq!(encodes(&model), accepted, "{model:?}");
    }
}

#[test]
fn the_route_selection_components_without_a_value_3106() {
    for (component, id) in [
        (Rsd::MultiAccessPreference, 0x11),
        (Rsd::NonSeamlessNon3gppOffload, 0x20),
        (Rsd::ProseLayer3RelayOffload, 0x81),
        (Rsd::ProseMultiPathPreference, 0x84),
    ] {
        assert_rsd(component.clone(), &[id]);
        let twice = rsd_rule(vec![component.clone(), component]);
        assert!(!encodes(&twice), "{twice:?}");
        assert!(decode_rsd(&[id, id]).is_err());
    }
}

#[test]
fn a_time_window_is_two_timestamps_of_64_bits_3106() {
    let start = UrspTimestamp {
        seconds: 0x6770_0000,
        fraction: 0x8000_0000,
    };
    let stop = UrspTimestamp {
        seconds: 0x6770_0E10,
        fraction: 0,
    };
    assert_rsd(
        Rsd::TimeWindow(TimeWindow { start, stop }),
        &[
            0x80, 0x67, 0x70, 0, 0, 0x80, 0, 0, 0, 0x67, 0x70, 0x0E, 0x10, 0, 0, 0, 0,
        ],
    );
    for (start, stop) in [(stop, start), (start, start)] {
        let window = rsd_rule(vec![Rsd::TimeWindow(TimeWindow { start, stop })]);
        assert!(!encodes(&window));
    }
}

#[test]
fn the_pair_id_and_the_rsn_have_the_values_of_ts_24501_3106() {
    assert_rsd(Rsd::PduSessionPairId(6), &[0x82, 6]);
    assert_rsd(Rsd::Rsn(1), &[0x83, 1]);
    assert!(!encodes(&rsd_rule(vec![Rsd::PduSessionPairId(7)])));
    assert!(!encodes(&rsd_rule(vec![Rsd::Rsn(2)])));
    // A receiver keeps a value that it does not know (TS 24.526 §4.2.3).
    assert_eq!(
        decode_rsd(&[0x82, 7]).unwrap(),
        Some(rsd_rule(vec![Rsd::PduSessionPairId(7)]))
    );
}

#[test]
fn route_selection_components_that_exclude_each_other_3106() {
    let access = Rsd::PreferredAccessType;
    let ssc = || Rsd::SscMode(SscMode::SscMode1);
    for refused in [
        vec![Rsd::NonSeamlessNon3gppOffload, ssc()],
        vec![Rsd::ProseLayer3RelayOffload, ssc()],
        vec![Rsd::ProseLayer3RelayOffload, Rsd::ProseMultiPathPreference],
        vec![
            access(PreferredAccessType::ThreeGpp),
            Rsd::MultiAccessPreference,
        ],
        vec![access(PreferredAccessType::NonThreeGpp), Rsd::Rsn(0)],
        vec![Rsd::PduSessionPairId(0), Rsd::MultiAccessPreference],
    ] {
        assert!(!encodes(&rsd_rule(refused.clone())), "{refused:?}");
    }
    for accepted in [
        vec![
            access(PreferredAccessType::ThreeGpp),
            Rsd::Rsn(0),
            Rsd::PduSessionPairId(0),
        ],
        vec![ssc(), Rsd::MultiAccessPreference],
        vec![ssc(), Rsd::ProseMultiPathPreference],
    ] {
        assert!(encodes(&rsd_rule(accepted.clone())), "{accepted:?}");
    }
}

fn plmn_001_01() -> PlmnId {
    PlmnId::new([0, 0, 1], [0, 1, 0], 2)
}

fn plmn_310_410() -> PlmnId {
    PlmnId::new([3, 1, 0], [4, 1, 0], 3)
}

/// A cell or gNB has its PLMN in the order of TS 38.413 §9.3.3.5, a tracking
/// area has the one of TS 24.501. They differ for an MNC of three digits.
#[test]
fn location_criteria_have_the_areas_of_table_5_2_2_3106() {
    assert_rsd(
        Rsd::LocationCriteria(vec![
            LocationArea::EutraCells(vec![EutraCellId {
                plmn_id: plmn_001_01(),
                cell: 0x123_4567,
            }]),
            LocationArea::NrCells(vec![
                NrCellId {
                    plmn_id: plmn_001_01(),
                    cell: 0x1_2345_6789,
                },
                NrCellId {
                    plmn_id: plmn_310_410(),
                    cell: 0xF_FFFF_FFFF,
                },
            ]),
            LocationArea::GlobalRanNodes(vec![GlobalGnbId {
                plmn_id: plmn_310_410(),
                gnb_id: 0x12_3456,
            }]),
            LocationArea::Tais(vec![TaiListElement::PartialTaiList0 {
                plmn_id: plmn_310_410(),
                tacs: vec![[0, 0, 1], [0, 0, 5]],
            }]),
        ]),
        &[
            0x40, 48, // length: 9 + 18 + 9 + 12
            1, 1, 0x00, 0xF1, 0x10, 0x12, 0x34, 0x56, 0x70, // E-UTRA cell
            2, 2, 0x00, 0xF1, 0x10, 0x12, 0x34, 0x56, 0x78, 0x90, // NR cells
            0x13, 0x40, 0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xF0, //
            3, 1, 0x13, 0x40, 0x01, 0x00, 0x12, 0x34, 0x56, // gNB
            4, 10, 0x01, 0x13, 0x00, 0x14, 0, 0, 1, 0, 0, 5, // TAI list
        ],
    );
}

#[test]
fn location_criteria_that_are_empty_or_too_large_are_refused_3106() {
    let tacs = |n: u8| TaiListElement::PartialTaiList0 {
        plmn_id: plmn_001_01(),
        tacs: (0..n).map(|i| [0, 0, i]).collect(),
    };
    let consecutive = |count| TaiListElement::PartialTaiList1 {
        plmn_id: plmn_001_01(),
        tac: [0, 0, 1],
        count,
    };
    let nr = |n: usize, cell| {
        LocationArea::NrCells(vec![
            NrCellId {
                plmn_id: plmn_001_01(),
                cell,
            };
            n
        ])
    };
    let bad_plmn = PlmnId::new([0xA, 0, 1], [0, 1, 0], 2);
    for refused in [
        vec![],
        vec![LocationArea::EutraCells(vec![])],
        vec![nr(0, 1)],
        vec![LocationArea::GlobalRanNodes(vec![])],
        vec![LocationArea::Tais(vec![])],
        vec![LocationArea::Tais(vec![tacs(0), tacs(1)])],
        vec![LocationArea::Tais(vec![consecutive(0), tacs(1)])],
        vec![LocationArea::Tais(vec![consecutive(16), tacs(1)])],
        vec![LocationArea::Tais(vec![TaiListElement::PartialTaiList2 {
            tais: vec![Tai::new(bad_plmn, [0, 0, 1])],
        }])],
        vec![nr(32, 1)], // 258 octets
        vec![nr(1, 1 << 36)],
        vec![LocationArea::EutraCells(vec![EutraCellId {
            plmn_id: plmn_001_01(),
            cell: 1 << 28,
        }])],
        vec![LocationArea::GlobalRanNodes(vec![GlobalGnbId {
            plmn_id: bad_plmn,
            gnb_id: 1,
        }])],
    ] {
        let model = rsd_rule(vec![Rsd::LocationCriteria(refused)]);
        assert!(!encodes(&model), "{model:?}");
    }
    for accepted in [
        nr(31, 1), // 250 octets
        LocationArea::Tais(vec![consecutive(15), tacs(1)]),
    ] {
        let model = rsd_rule(vec![Rsd::LocationCriteria(vec![accepted])]);
        let wire = encode_ursp_rules(std::slice::from_ref(&model)).unwrap();
        assert_eq!(decode_ursp_rules(&wire).unwrap(), [model]);
    }
    for octets in [&[0x40, 0][..], &[0x40, 2, 1, 0], &[0x40, 2, 4, 0]] {
        assert!(decode_rsd(octets).is_err(), "{octets:02x?}");
    }
    assert!(rsd_is_ignored(&[0x40, 1, 5]), "spare type of location area");
}

/// TS 24.526 §4.2.3 and the notes of Table 5.2.1: what a receiver does not
/// know or cannot use goes alone.
#[test]
fn a_receiver_keeps_what_it_can_use_3106() {
    let good = td_rule(vec![Td::Ethertype(0x0800)]);
    let good_octets = rule_octets(&[0x87, 0x08, 0x00], &SSC_MODE_1);
    for ignored in [
        &[0x50, 0, 80, 0x51, 0, 80, 0, 90][..], // NOTE 6
        &[0x02, 1, 2, 3],                       // spare identifier
        &[0x87, 0x08, 0x00, 0x02],              // beside a known one
        &[0x52, 0],                             // tuple without a field
        &[
            0x81, 2, 0, 0, 0, 0, 1, 0xA1, 2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 9,
        ], // NOTE 7
    ] {
        let mut both = rule_octets(ignored, &SSC_MODE_1);
        both.extend(&good_octets);
        assert_eq!(
            decode_ursp_rules(&both).unwrap(),
            std::slice::from_ref(&good),
            "{ignored:02x?}"
        );
    }
    // NOTE 8 and NOTE 13: the other component is ignored, the rule stays.
    assert_eq!(
        decode_td(&[0x87, 8, 0, 0xA2, 1, 7]).unwrap(),
        Some(td_rule(vec![Td::PinId(vec![7])]))
    );
    assert_eq!(
        decode_td(&[0xA0, 1, 9, 0xA3, 1, 7, 0x87, 8, 0, 0x30, 6]).unwrap(),
        Some(td_rule(vec![
            Td::ConnectivityGroupId(vec![7]),
            Td::Ethertype(0x0800),
            Td::ProtocolIdentifier(6),
        ]))
    );
    // NOTE 2: the multi-access preference stays.
    assert_eq!(
        decode_rsd(&[0x10, 0x01, 0x11]).unwrap(),
        Some(rsd_rule(vec![Rsd::MultiAccessPreference]))
    );
    // NOTE 5: the descriptor is ignored.
    assert!(rsd_is_ignored(&[0x10, 0x02, 0x83, 0]));
}

#[test]
fn a_rule_stays_with_the_route_selection_descriptors_that_are_known_3106() {
    let descriptor = |precedence, contents: &[u8]| {
        let mut out = vec![0, 3 + contents.len() as u8, precedence, 0];
        out.push(contents.len() as u8);
        out.extend(contents);
        out
    };
    let mut list = descriptor(1, &[0x01, 0x01, 0x7F]); // 0x7F is spare
    list.extend(descriptor(2, &SSC_MODE_1));
    let mut octets = vec![0, 6 + list.len() as u8, 9, 0, 1, 0x01, 0, list.len() as u8];
    octets.extend(list);
    let mut expected = rsd_rule(vec![Rsd::SscMode(SscMode::SscMode1)]);
    expected.route_selection_descriptors[0].precedence = 2;
    assert_eq!(decode_ursp_rules(&octets).unwrap(), [expected]);
}
