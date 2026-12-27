use super::*;
use crate::ue_policy::{
    apply_ue_policy_ul_container, build_policy_delta, default_wire_rules, ingest_ue_policy_request,
    map_pcfd_rule_to_wire, parse_ursp_rules_value, resolve_ursp_rules, ue_policy_add,
    ue_policy_find, unknown_members, Policy, UePolicyAssociation,
};
use nas_updp::{RouteSelectionDescriptorComponent as R, TrafficDescriptorComponent as T};
use serde_json::{json, Value};

fn rule(td: Value, rsd: Value) -> Value {
    let mut descriptor = json!({"precedence": 1});
    descriptor
        .as_object_mut()
        .unwrap()
        .extend(rsd.as_object().unwrap().clone());
    json!({"precedence": 9, "trafficDescriptor": td, "routeSelectionDescriptors": [descriptor]})
}

fn wire(rule: Value) -> Result<nas_updp::UrspRule, String> {
    let rules = parse_ursp_rules_value(&json!([rule]))?;
    map_pcfd_rule_to_wire(&rules[0])
}

/// Each member that a rule could have before #3106 gives the octets it gave then.
#[test]
fn the_rules_of_a_network_have_the_same_octets_as_before_3106() {
    let rules = parse_ursp_rules_value(&json!([
        {
            "precedence": 5,
            "trafficDescriptor": {
                "dnn": "ims", "fqdn": "a.example",
                "osAppId": {"osId": "00112233-4455-6677-8899-aabbccddeeff", "appId": "app"},
                "ipv4RemoteAddress": {"addr": "192.0.2.0", "mask": "255.255.255.0"},
                "ipv6RemoteAddress": {"addr": "2001:db8::", "prefixLength": 32},
                "protocol": 17, "remotePort": 5060
            },
            "routeSelectionDescriptors": [
                {"precedence": 1, "sscMode": 2, "snssai": {"sst": 1, "sd": 66051}, "dnn": "ims",
                 "pduSessionType": "ipv4", "preferredAccess": "non-3gpp"},
                {"precedence": 2}
            ]
        },
        {
            "precedence": 6,
            "trafficDescriptor": {"remotePortRange": {"low": 80, "high": 90}},
            "routeSelectionDescriptors": [{"precedence": 1, "pduSessionType": "ethernet"}]
        },
        {
            "precedence": 255,
            "trafficDescriptor": {"matchAll": true},
            "routeSelectionDescriptors": [{"precedence": 1, "pduSessionType": "ipv6"}]
        }
    ]))
    .unwrap();
    let wire: Vec<_> = rules
        .iter()
        .map(|rule| map_pcfd_rule_to_wire(rule).unwrap())
        .collect();
    #[rustfmt::skip]
    let before = [
        0, 108, 5, 0, 71, // rule 1
        0x88, 4, 3, b'i', b'm', b's',
        0x91, 10, 1, b'a', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e',
        0x08, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 3, b'a', b'p', b'p',
        0x10, 192, 0, 2, 0, 255, 255, 255, 0,
        0x21, 0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 32,
        0x30, 17,
        0x50, 0x13, 0xC4,
        0, 32,
        0, 21, 1, 0, 18, 1, 2, 2, 4, 1, 1, 2, 3, 4, 4, 3, b'i', b'm', b's', 8, 1, 0x10, 2,
        0, 7, 2, 0, 4, 1, 1, 8, 3,
        0, 19, 6, 0, 5, 0x51, 0, 80, 0, 90, // rule 2
        0, 9, 0, 7, 1, 0, 4, 1, 1, 8, 5,
        0, 15, 255, 0, 1, 1, // rule 3
        0, 9, 0, 7, 1, 0, 4, 1, 1, 8, 2,
    ];
    assert_eq!(nas_updp::encode_ursp_rules(&wire).unwrap(), before);
}

#[test]
fn each_traffic_member_gives_its_component_3106() {
    let mac = |last| [2, 0, 0, 0, 0, last];
    for (td, component) in [
        (
            json!({"connectionCapabilities": ["ims", "realTimeInteractive", 32]}),
            T::ConnectionCapabilities(vec![
                ConnectionCapability::IMS,
                ConnectionCapability::REAL_TIME_INTERACTIVE,
                ConnectionCapability(32),
            ]),
        ),
        (
            json!({"ip3Tuple": {"ipv4RemoteAddress": {"addr": "192.0.2.0", "mask": "255.255.255.0"},
                                "protocol": 6, "remotePort": 443}}),
            T::Ip3Tuple(nas_updp::Ip3Tuple {
                remote: Some(nas_updp::RemoteAddress::Ipv4 {
                    addr: [192, 0, 2, 0],
                    mask: [255, 255, 255, 0],
                }),
                protocol: Some(6),
                port: Some(nas_updp::RemotePort::Single(443)),
            }),
        ),
        (
            json!({"ip3Tuple": {"ipv6RemoteAddress": {"addr": "::1", "prefixLength": 128},
                                "remotePortRange": {"low": 1, "high": 2}}}),
            T::Ip3Tuple(nas_updp::Ip3Tuple {
                remote: Some(nas_updp::RemoteAddress::Ipv6 {
                    addr: std::net::Ipv6Addr::LOCALHOST.octets(),
                    prefix_len: 128,
                }),
                protocol: None,
                port: Some(nas_updp::RemotePort::Range { low: 1, high: 2 }),
            }),
        ),
        (
            json!({"securityParameterIndex": 7}),
            T::SecurityParameterIndex(7),
        ),
        (
            json!({"typeOfService": {"value": 184, "mask": 252}}),
            T::TypeOfService {
                value: 184,
                mask: 252,
            },
        ),
        (json!({"flowLabel": 5}), T::FlowLabel(5)),
        (
            json!({"destinationMac": "02-00-00-00-00-01"}),
            T::DestinationMac(mac(1)),
        ),
        (
            json!({"destinationMacRange": {"low": "02:00:00:00:00:01", "high": "02:00:00:00:00:09"}}),
            T::DestinationMacRange {
                low: mac(1),
                high: mac(9),
            },
        ),
        (json!({"cTagVid": 10}), T::CTagVid(10)),
        (json!({"sTagVid": 11}), T::STagVid(11)),
        (
            json!({"cTagPcpDei": {"pcp": 5, "dei": true}}),
            T::CTagPcpDei(nas_updp::PcpDei { pcp: 5, dei: true }),
        ),
        (
            json!({"sTagPcpDei": {"pcp": 6, "dei": false}}),
            T::STagPcpDei(nas_updp::PcpDei { pcp: 6, dei: false }),
        ),
        (json!({"ethertype": 2048}), T::Ethertype(2048)),
        (
            json!({"regularExpression": ".*\\.example"}),
            T::RegularExpression(".*\\.example".into()),
        ),
        (json!({"appId": "app"}), T::OsAppId(b"app".to_vec())),
        (json!({"pinId": "pin"}), T::PinId(b"pin".to_vec())),
        (
            json!({"connectivityGroupId": "g"}),
            T::ConnectivityGroupId(b"g".to_vec()),
        ),
    ] {
        let wire = wire(rule(td.clone(), json!({}))).unwrap_or_else(|e| panic!("{td}: {e}"));
        assert_eq!(wire.traffic_descriptor, [component], "{td}");
    }
    // Beside a member of before.
    let both = wire(rule(json!({"cTagVid": 10, "protocol": 6}), json!({}))).unwrap();
    assert_eq!(
        both.traffic_descriptor,
        [T::ProtocolIdentifier(6), T::CTagVid(10)]
    );
}

#[test]
fn each_connection_capability_has_a_name_3106() {
    let operator = ConnectionCapability::OPERATOR_SPECIFIC_MIN.0
        ..=ConnectionCapability::OPERATOR_SPECIFIC_MAX.0;
    let mut named: Vec<u8> = CAPABILITY_NAMES.iter().map(|(_, c)| c.0).collect();
    named.sort_unstable();
    let expected: Vec<u8> = (0..=255)
        .filter(|id| ConnectionCapability(*id).is_assigned() && !operator.contains(id))
        .collect();
    assert_eq!(named, expected);
}

#[test]
fn each_route_member_gives_its_component_3106() {
    let plmn = json!({"mcc": "001", "mnc": "01"});
    let plmn_id = PlmnId::new([0, 0, 1], [0, 1, 0], 2);
    for (rsd, component) in [
        (
            json!({"locationCriteria": {
                "ecgis": [{"plmnId": plmn, "eutraCellId": "1234567"}],
                "ncgis": [{"plmnId": plmn, "nrCellId": "123456789"}],
                "gRanNodeIds": [{"plmnId": plmn, "gNBValue": "00000a"}],
                "tais": [{"plmnId": plmn, "tac": "000102"}],
            }}),
            R::LocationCriteria(vec![
                nas_updp::LocationArea::EutraCells(vec![nas_updp::EutraCellId {
                    plmn_id,
                    cell: 0x123_4567,
                }]),
                nas_updp::LocationArea::NrCells(vec![nas_updp::NrCellId {
                    plmn_id,
                    cell: 0x1_2345_6789,
                }]),
                nas_updp::LocationArea::GlobalRanNodes(vec![nas_updp::GlobalGnbId {
                    plmn_id,
                    gnb_id: 10,
                }]),
                nas_updp::LocationArea::Tais(vec![TaiListElement::PartialTaiList2 {
                    tais: vec![Tai::new(plmn_id, [0, 1, 2])],
                }]),
            ]),
        ),
        (
            json!({"timeWindow": {"startTime": "2027-01-01T00:00:00Z",
                                  "stopTime": "2027-01-01T02:00:00+01:00"}}),
            R::TimeWindow(nas_updp::TimeWindow {
                start: UrspTimestamp {
                    seconds: 1_798_761_600,
                    fraction: 0,
                },
                stop: UrspTimestamp {
                    seconds: 1_798_765_200,
                    fraction: 0,
                },
            }),
        ),
        (
            json!({"multiAccessPreference": true}),
            R::MultiAccessPreference,
        ),
        (json!({"pduSessionPairId": 3}), R::PduSessionPairId(3)),
        (json!({"rsn": 1}), R::Rsn(1)),
        (
            json!({"proseMultiPathPreference": true}),
            R::ProseMultiPathPreference,
        ),
    ] {
        let wire =
            wire(rule(json!({"dnn": "ims"}), rsd.clone())).unwrap_or_else(|e| panic!("{rsd}: {e}"));
        let components = &wire.route_selection_descriptors[0].components;
        assert_eq!(components.len(), 3, "SSC mode, PDU session type, {rsd}");
        assert_eq!(components[2], component);
    }
    // An offload indication is alone.
    for (rsd, component) in [
        (
            json!({"nonSeamlessNon3gppOffload": true}),
            R::NonSeamlessNon3gppOffload,
        ),
        (
            json!({"proseLayer3RelayOffload": true}),
            R::ProseLayer3RelayOffload,
        ),
    ] {
        let wire = wire(rule(json!({"dnn": "ims"}), rsd)).unwrap();
        assert_eq!(wire.route_selection_descriptors[0].components, [component]);
    }
}

#[test]
fn more_than_16_tracking_areas_are_several_lists_3106() {
    let tais: Vec<_> = (0..17)
        .map(|n| json!({"plmnId": {"mcc": "001", "mnc": "01"}, "tac": format!("{n:06x}")}))
        .collect();
    let rsd = json!({"locationCriteria": {"tais": tais}});
    let wire = wire(rule(json!({"dnn": "ims"}), rsd)).unwrap();
    let R::LocationCriteria(areas) = &wire.route_selection_descriptors[0].components[2] else {
        panic!("{wire:?}");
    };
    assert_eq!(areas.len(), 2);
}

/// A wrong value refuses the rules, with the number of the rule that has it.
#[test]
fn a_wrong_value_names_its_rule_3106() {
    let dnn = json!({"dnn": "ims"});
    let window = |start, stop| json!({"timeWindow": {"startTime": start, "stopTime": stop}});
    let plmn = json!({"mcc": "001", "mnc": "01"});
    for (td, rsd) in [
        (json!({"connectionCapabilities": ["imz"]}), json!({})),
        (json!({"connectionCapabilities": [31]}), json!({})),
        (json!({"connectionCapabilities": [161]}), json!({})),
        (json!({"connectionCapabilities": []}), json!({})),
        (json!({"connectionCapabilities": "ims"}), json!({})),
        (json!({"cTagVid": 4096}), json!({})),
        (json!({"destinationMac": "02-00-00-00-00"}), json!({})),
        (json!({"destinationMac": "2-00-00-00-00-01"}), json!({})),
        (json!({"destinationMac": "-00-00-00-00-01"}), json!({})),
        (json!({"destinationMac": "0200-00-00-00-00-01"}), json!({})),
        (json!({"ip3Tuple": {}}), json!({})),
        (json!({"ip3Tuple": {"protocol": 6, "port": 1}}), json!({})),
        (
            json!({"ip3Tuple": {"protocol": 6, "remotePort": 1, "remotePortRange": {"low": 1, "high": 2}}}),
            json!({}),
        ),
        (
            json!({"ip3Tuple": {"protocol": 6, "ipv4RemoteAddress": {"addr": "192.0.2.1", "mask": "255.255.255.255"},
                                "ipv6RemoteAddress": {"addr": "::1", "prefixLength": 128}}}),
            json!({}),
        ),
        (json!({"pinId": "pin", "dnn": "ims"}), json!({})),
        (json!({"matchAll": true, "cTagVid": 1}), json!({})),
        (
            dnn.clone(),
            window("2027-01-01T01:00:00Z", "2027-01-01T00:00:00Z"),
        ),
        (dnn.clone(), window("tomorrow", "2027-01-01T00:00:00Z")),
        (dnn.clone(), json!({"rsn": 2})),
        (dnn.clone(), json!({"locationCriteria": {}})),
        (
            dnn.clone(),
            json!({"locationCriteria": {"ncgis": [{"plmnId": plmn, "nrCellId": "12345678"}]}}),
        ),
        (
            dnn.clone(),
            json!({"multiAccessPreference": true, "preferredAccess": "3gpp"}),
        ),
        (
            dnn.clone(),
            json!({"nonSeamlessNon3gppOffload": true, "dnn": "ims"}),
        ),
        (
            dnn.clone(),
            json!({"nonSeamlessNon3gppOffload": true, "rsn": 1}),
        ),
        (
            dnn.clone(),
            json!({"nonSeamlessNon3gppOffload": true, "proseLayer3RelayOffload": true}),
        ),
    ] {
        let mut good = rule(json!({"dnn": "internet"}), json!({}));
        good["precedence"] = json!(1);
        let rules = json!([good, rule(td.clone(), rsd.clone())]);
        let error = parse_ursp_rules_value(&rules).expect_err(&format!("{td} {rsd}"));
        assert!(error.starts_with("rule[1]: "), "{td} {rsd}: {error}");
    }
}

#[test]
fn a_member_that_no_rule_has_is_found_3106() {
    let td = json!({"dnn": "ims", "cTagVid": 1, "connectionCapabilites": ["ims"]});
    let known: [&[&str]; 2] = [&["dnn"], &TrafficComponents::MEMBERS];
    assert_eq!(unknown_members(&td, &known), ["connectionCapabilites"]);
}

/// The UE ignores a rule with a port and a port range (TS 24.526 NOTE 6).
#[test]
fn a_rule_with_a_port_and_a_port_range_is_left_out_3106() {
    let ports = rule(
        json!({"remotePort": 1, "remotePortRange": {"low": 1, "high": 2}}),
        json!({}),
    );
    let mut good = rule(json!({"dnn": "internet"}), json!({}));
    good["precedence"] = json!(1);
    let left = parse_ursp_rules_value(&json!([ports, good])).unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].precedence, 1);
    assert_eq!(
        resolve_ursp_rules(Some(&json!({"urspRules": [ports]}))),
        default_wire_rules()
    );
}

fn reporting_rule() -> Value {
    let mut rule = rule(json!({"connectionCapabilities": ["ims"]}), json!({}));
    rule["reportEnforcement"] = json!(true);
    rule
}

#[test]
fn the_report_indication_goes_to_a_ue_that_reports_3106() {
    let policy = Policy::of_rules(parse_ursp_rules_value(&json!([reporting_rule()])).unwrap());
    for (reports, expected) in [(true, Some(true)), (false, None)] {
        let policy = policy.clone().for_ue(reports);
        let (pdu, _) = build_policy_delta(0x80, "001", "01", &policy, &Default::default())
            .unwrap()
            .unwrap();
        let command = nas_updp::ManageUePolicyCommand::decode(&pdu).unwrap();
        let part = &command.list.sublists[0].instructions[0].parts[0];
        assert_eq!(part.decode_ursp().unwrap()[0].ureri, expected);
    }
    // Only with connection capabilities, and only true or false.
    let mut rule = rule(json!({"dnn": "ims"}), json!({}));
    for value in [json!(true), json!("yes")] {
        rule["reportEnforcement"] = value;
        assert!(parse_ursp_rules_value(&json!([rule])).is_err());
    }
    // Not asked for: nobody gets it.
    rule["reportEnforcement"] = json!(false);
    let wire = wire(rule).unwrap();
    assert_eq!(wire.ureri, None);
}

fn indication(rure_supported: bool) -> Vec<u8> {
    nas_updp::UeStateIndication {
        pti: 0,
        upsi_list: Default::default(),
        classmark: nas_updp::UePolicyClassmark {
            rure_supported,
            ..Default::default()
        },
        os_ids: Vec::new(),
    }
    .encode()
    .unwrap()
}

#[test]
fn the_classmark_says_whether_the_ue_reports_3106() {
    use base64::Engine as _;
    let base64 = |octets| base64::engine::general_purpose::STANDARD.encode(octets);
    let id = ue_policy_add("imsi-001010000031061", "http://127.0.0.1:9/notify", "").pol_asso_id;
    let reports = || ue_policy_find(&id).unwrap().reports_enforcement;
    assert!(!reports(), "it has not said so");
    ingest_ue_policy_request(&id, &base64(indication(true)));
    assert!(reports());
    ingest_ue_policy_request(&id, &base64(indication(false)));
    assert!(!reports());
    apply_ue_policy_ul_container(&id, &indication(true));
    assert!(reports());
}

/// The state file of a PCF from before #3106, and one with the new members.
#[test]
fn kept_rules_are_read_again_3106() {
    let mut association = ue_policy_add("imsi-001010000031062", "http://127.0.0.1:9/notify", "");
    let mut full = reporting_rule();
    full["routeSelectionDescriptors"][0]["timeWindow"] =
        json!({"startTime": "2027-01-01T00:00:00Z", "stopTime": "2027-01-01T01:00:00Z"});
    association.rules = parse_ursp_rules_value(&json!([full])).unwrap();
    let kept = serde_json::to_value(&association).unwrap();
    let read: UePolicyAssociation = serde_json::from_value(kept).unwrap();
    assert_eq!(read.rules, association.rules);

    association.rules = default_wire_rules();
    let mut old = serde_json::to_value(&association).unwrap();
    let removed = [
        old.as_object_mut().unwrap().remove("reports_enforcement"),
        old["rules"][0]
            .as_object_mut()
            .unwrap()
            .remove("report_enforcement"),
        old["rules"][0]["traffic_descriptors"][0]
            .as_object_mut()
            .unwrap()
            .remove("more"),
        old["rules"][0]["route_selection_descriptors"][0]
            .as_object_mut()
            .unwrap()
            .remove("more"),
    ];
    assert!(removed.iter().all(Option::is_some));
    let read: UePolicyAssociation = serde_json::from_value(old).unwrap();
    assert_eq!(read.rules, default_wire_rules());
}
