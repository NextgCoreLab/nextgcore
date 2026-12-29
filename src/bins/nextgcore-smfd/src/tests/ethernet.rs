use super::*;

const A: Mac = Mac([2, 0, 0, 0, 0, 0xA]);
const B: Mac = Mac([2, 0, 0, 0, 0, 0xB]);
const HOST: Mac = Mac([2, 0, 0, 0, 1, 1]);

fn tlv(t: u16, v: &[u8]) -> Vec<u8> {
    [&t.to_be_bytes()[..], &(v.len() as u16).to_be_bytes(), v].concat()
}

/// A MAC address IE with DEST: the address of the UE (TS 29.244 §8.2.93).
fn of_ue(mac: Mac) -> Vec<u8> {
    tlv(133, &[&[2][..], &mac.0].concat())
}

fn session(macs: &[Mac], vlans: &[u16], tag_type: TagType) -> Session {
    Session {
        macs: macs.to_vec(),
        vlans: vlans.iter().map(|v| Tag::vid(*v)).collect(),
        tag_type,
        reports: Some(Reports {
            inactivity_secs: 300,
            ..Default::default()
        }),
        arp_proxy: false,
        nd_proxy: false,
    }
}

#[test]
fn a_mac_address_is_read_and_not_printed_3509() {
    let read = |text: &str| Mac::try_from(text.to_string()).ok();
    assert_eq!(read("02-00-00-00-00-0a"), Some(A));
    assert_eq!(String::from(A), "02-00-00-00-00-0A");
    for wrong in [
        "",
        "02-00-00-00-00",
        "02-00-00-00-00-0a-00",
        "02:00:00:00:00:0a",
        "2-0-0-0-0-a",
        "02-00-00-00-00-+a",
        "02-00-00-00-00-0é",
    ] {
        assert_eq!(read(wrong), None, "{wrong}");
    }
    let printed = format!("{:?}", session(&[A], &[], TagType::CTag));
    assert!(
        printed.contains("Mac(..)") && !printed.contains("10"),
        "{printed}"
    );
}

/// TS 29.244 Figure 8.2.94-1: the flags PCP, DEI and VID; the high bits of the VID, DEI, PCP;
/// the low bits of the VID.
#[test]
fn a_vlan_tag_in_each_form_3509() {
    let tag = |value| Tag::subscribed(&value).map(Tag::pfcp);
    for (value, want) in [
        (json!({ "vlanTagValue": "B123" }), Some([7, 0x1D, 0x23])),
        (
            json!({ "vlanTagValue": "B123", "vid": "123" }),
            Some([4, 0x10, 0x23]),
        ),
        (
            json!({ "vlanTagValue": "B123", "pcp": "5" }),
            Some([1, 5, 0]),
        ),
        (
            json!({ "vlanTagValue": "B123", "dei": "1" }),
            Some([2, 8, 0]),
        ),
        (json!({ "vlanTagValue": "B12" }), None),
        (json!({ "vid": "123" }), None),
        (json!({ "vlanTagValue": "B123", "vid": 291 }), None),
        (json!({ "vlanTagValue": "B123", "pcp": "8" }), None),
        (json!({ "vlanTagValue": "B123", "dei": "2" }), None),
    ] {
        assert_eq!(tag(value.clone()), want, "{value}");
    }
    assert_eq!(Tag::vid_of(&[7, 0x1D, 0x23]), Some(0x123));
    assert_eq!(Tag::vid_of(&[1, 5, 0]), None);
}

#[test]
fn the_settings_are_checked_3509() {
    let parsed = |yaml: &str| parse(serde_yaml::from_str(yaml).map_err(|e| e.to_string())?);
    let all = parsed(
        "[{dnn: factory, allowed_vlan_tags: [7, 4094], vlan_tag_type: S_TAG}, \
          {mac_inactivity_time: 60, arp_proxy: true, nd_proxy: true}]",
    )
    .unwrap();
    let of = |n: usize| all[n].settings.clone();
    assert_eq!(
        (of(0).vlans, of(0).tag_type),
        (vec![7, 4094], TagType::STag)
    );
    assert_eq!(of(0).mac_inactivity_secs, 300);
    assert_eq!((of(1).vlans, of(1).tag_type), (vec![], TagType::CTag));
    assert_eq!(of(1).mac_inactivity_secs, 60);
    assert_eq!([0, 1].map(|n| of(n).arp_proxy), [false, true]);
    assert_eq!([0, 1].map(|n| of(n).nd_proxy), [false, true]);
    let many = format!("[{{allowed_vlan_tags: {:?}}}]", Vec::from_iter(1..=17));
    for (wrong, why) in [
        ("[{allowed_vlan_tags: [0]}]", "VLAN ID"),
        ("[{allowed_vlan_tags: [4095]}]", "VLAN ID"),
        (&many, "more than 16"),
        ("[{mac_inactivity_time: 0}]", "mac_inactivity_time"),
        ("[{dnn: ''}]", "DNN is empty"),
        ("[{dnn: a}, {dnn: a}]", "same DNN"),
        ("[{vlan_tag_type: Q}]", "Q"),
        ("[{allowed_macs: []}]", "allowed_macs"),
    ] {
        let e = parsed(wrong).unwrap_err();
        assert!(e.contains(why), "{wrong}: {e}");
    }
}

/// A limit that cannot be read or kept is no session without it.
#[test]
fn the_limits_of_a_subscription_3509() {
    let of = |v: Value| Subscribed::of(&v);
    assert_eq!(of(json!({})), Some(Subscribed::default()));
    let both = json!({
        "allowedMacAddresses": ["02-00-00-00-00-0A"],
        "vlanTagAllowed": [{ "vlanTagValue": "0007", "vid": "007" }],
    });
    let want = Subscribed {
        macs: vec![A],
        vlans: vec![Tag::vid(7)],
    };
    assert_eq!(of(both), Some(want.clone()));
    let macs = |n: u8| Vec::from_iter((0..n).map(|i| format!("02-00-00-00-00-{i:02X}")));
    assert!(of(json!({ "allowedMacAddresses": macs(16) })).is_some());
    for wrong in [
        json!({ "allowedMacAddresses": macs(17) }),
        json!({ "allowedMacAddresses": ["02-00"] }),
        json!({ "allowedMacAddresses": ["FF-FF-FF-FF-FF-FF"] }),
        json!({ "allowedMacAddresses": "02-00-00-00-00-0A" }),
        json!({ "vlanTagAllowed": [{ "vid": "007" }] }),
        json!({ "vlanTagHandlingInfo": { "7": {} } }),
    ] {
        assert_eq!(of(wrong.clone()), None, "{wrong}");
    }
    // The subscription's tags come before the configured ones.
    let own = || Settings {
        vlans: vec![9],
        ..Default::default()
    };
    let new = |s| Session::new(own(), s, true).vlans;
    assert_eq!(new(Some(want)), [Tag::vid(7)]);
    assert_eq!(new(Some(Subscribed::default())), [Tag::vid(9)]);
    assert_eq!(new(None), [Tag::vid(9)]);
    assert!(Session::new(own(), None, false).urr().is_none());
}

/// A flow that the PCF describes, with every condition.
fn whole() -> Value {
    json!({
        "destMacAddr": "02-00-00-00-00-0A", "sourceMacAddr": "02-00-00-00-01-01",
        "ethType": "0800", "vlanTags": ["B007", "0009"], "fDir": "DOWNLINK",
        "fDesc": "permit out 17 from 192.0.2.1 5004 to assigned",
    })
}

/// It goes to the UPF as the UE's address in DEST and the other in SOUR for both directions
/// (TS 29.244 §5.13.3A), and to the UE as its own frames have it (TS 24.501 Table
/// 9.11.4.13.1).
#[test]
fn a_flow_of_the_pcf_for_the_upf_and_the_ue_3509() {
    let flow = Flow::from_pcf(&whole()).unwrap();
    assert_eq!(Flow::held(&flow.text()), flow);
    let sdf = "permit out 17 from 192.0.2.1 5004 to assigned";
    let sdf = [&[1, 0, 0, sdf.len() as u8][..], sdf.as_bytes()].concat();
    let filter = [
        tlv(133, &[&[3][..], &HOST.0, &A.0].concat()),
        tlv(136, &[8, 0]),
        tlv(134, &[7, 0x0D, 7]),
        tlv(135, &[7, 0, 9]),
        tlv(23, &sdf),
    ];
    let limited = session(&[], &[], TagType::CTag);
    for uplink in [false, true] {
        assert_eq!(limited.filters(&flow, uplink), [filter.concat()]);
    }
    let components = |downlink_only| {
        let content = Flow::packet_filter(&flow.text(), downlink_only).unwrap();
        let all = content.components.into_iter();
        Vec::from_iter(all.map(|c| (c.component_type, c.data)))
    };
    let rest = [
        (0x83, vec![0, 7]),
        (0x85, vec![0b1011]),
        (0x84, vec![0, 9]),
        (0x86, vec![0]),
        (0x87, vec![8, 0]),
        (0x10, vec![192, 0, 2, 1, 255, 255, 255, 255]),
        (0x30, vec![17]),
        (0x50, vec![0x13, 0x8C]),
    ];
    let macs = |to: Mac, from: Mac| vec![(0x81, to.0.to_vec()), (0x82, from.0.to_vec())];
    assert_eq!(components(false), [macs(HOST, A), rest.to_vec()].concat());
    assert_eq!(components(true), [macs(A, HOST), rest.to_vec()].concat());
    // Every frame is no filter beside the default one, and what is no flow matches nothing.
    assert!(Flow::packet_filter("{}", false).is_none());
    assert_eq!(Flow::held("{").ethertype, Some(0xFFFF));
}

#[test]
fn a_flow_that_cannot_be_enforced_is_refused_3509() {
    let limited = session(&[A], &[7], TagType::CTag);
    let judged = |flow: Value| limited.flow_of(&json!({ "ethFlowDescription": flow }));
    let is_ok = |flow: Value| judged(flow).unwrap().is_ok();
    assert!(is_ok(json!({ "ethType": "88B5" })));
    assert!(is_ok(json!({ "ethType": "88B5", "vlanTags": ["0007"] })));
    let six = "permit out ip from 2001:db8::1 to assigned";
    assert!(is_ok(json!({ "ethType": "86DD", "fDesc": six })));
    for (name, value) in [
        ("ethType", json!(null)),
        ("ethType", json!("800")),
        ("fDir", json!("UPLINK")),
        ("fDesc", json!(six)),
        ("fDesc", json!("permit")),
        ("destMacAddr", json!("02-00-00-00-00-0B")),
        ("destMacAddr", json!(7)),
        ("sourceMacAddr", json!("x")),
        ("srcMacAddrEnd", json!("02-00-00-00-01-09")),
        ("destMacAddrEnd", json!("02-00-00-00-00-0A")),
        ("vlanTags", json!([])),
        ("vlanTags", json!(["0007", "0008", "0009"])),
        ("vlanTags", json!(["7"])),
        // Outside the allowed tags: another, and an S-TAG before an allowed one.
        ("vlanTags", json!(["0008"])),
        ("vlanTags", json!(["0007", "0009"])),
        ("vlanTags", json!(["", "0007"])),
    ] {
        let mut flow = json!({ "ethType": "0800" });
        flow[name] = value.clone();
        assert!(!is_ok(flow), "{name} {value}");
    }
    let ip = |text: &str| limited.flow_of(&json!({ "flowDescription": text }));
    let every = ip("permit out ip from any to assigned").unwrap().unwrap();
    assert!(every.is_every_frame());
    assert!(ip("permit out ip from 192.0.2.1 to assigned")
        .unwrap()
        .is_err());
    assert!(limited.flow_of(&json!({})).is_none());
    // Where the allowed tags are S-TAGs, a C-TAG is inside and free.
    let s_tags = session(&[], &[7], TagType::STag);
    let flow = |tags: Value| {
        let flow = json!({ "ethType": "0800", "vlanTags": tags });
        s_tags
            .flow_of(&json!({ "ethFlowDescription": flow }))
            .unwrap()
    };
    assert!(flow(json!(["0009", "0007"])).is_ok());
    let alone = flow(json!(["", "0007"])).unwrap();
    let ethertype = tlv(136, &[8, 0]);
    let filter = [ethertype, tlv(135, &[7, 0, 7])].concat();
    assert_eq!(s_tags.filters(&alone, false), [filter]);
    assert!(flow(json!(["0009", "0008"])).is_err());
}

/// The allowed MAC addresses are in the filters of the uplink PDRs, the VLAN tags in those of
/// all, one filter for each (TS 29.244 §5.13.7, §5.13.8).
#[test]
fn the_pdrs_of_a_session_3509() {
    let c_tag = |vid| tlv(134, &[4, 0, vid]);
    let of = |s: &Session, interface, flows: &[Flow]| {
        let mut pdr = PdrParams {
            source_interface: interface,
            sdf_filters: flows.iter().map(Flow::text).collect(),
            urr_ids: vec![1],
            ..Default::default()
        };
        s.complete(&mut pdr, "factory");
        assert!(pdr.sdf_filters.is_empty());
        pdr
    };
    let free = session(&[], &[], TagType::CTag);
    let up = of(&free, 0, &[]);
    assert!(up.ethernet_filters.is_empty() && !up.ethernet_session);
    assert_eq!((up.network_instance, up.urr_ids), (None, vec![1, 2]));
    let down = of(&free, 1, &[]);
    assert!(down.ethernet_filters.is_empty() && down.ethernet_session);
    let instance = Some("factory".to_string());
    assert_eq!((down.network_instance, down.urr_ids), (instance, vec![1]));

    let limited = session(&[A, B], &[7, 8], TagType::CTag);
    let macs = [of_ue(A), of_ue(B)].concat();
    let up = |vid| [macs.clone(), c_tag(vid)].concat();
    assert_eq!(of(&limited, 0, &[]).ethernet_filters, [up(7), up(8)]);
    assert_eq!(of(&limited, 1, &[]).ethernet_filters, [c_tag(7), c_tag(8)]);
    // A rule for one of the addresses, and one for every frame beside it.
    let to_b = Flow {
        ue: Some(B),
        c_tag: Some(Tag::vid(8)),
        ..Default::default()
    };
    let only_b = [of_ue(B), c_tag(8)].concat();
    let flows = [to_b.clone()];
    for interface in [0, 1] {
        let filters = of(&limited, interface, &flows).ethernet_filters;
        assert_eq!(filters, std::slice::from_ref(&only_b));
    }
    let both = [to_b, Flow::default()];
    assert!(of(&free, 1, &both).ethernet_filters.is_empty());

    // A C-TAG filter also takes a frame with an S-TAG before it, so those are dropped first.
    let first = PdrParams {
        pdr_id: 1,
        precedence: 65535,
        f_teid_choose: Some(5),
        ..of(&limited, 0, &[])
    };
    let ([up, down], far) = limited.drop_rules(&first, "factory").unwrap();
    let s_tag = |dei: u8| tlv(135, &[2, dei << 3, 0]);
    let either = |macs: &[u8]| [0, 1].map(|dei| [macs, &s_tag(dei)[..]].concat());
    assert_eq!(up.ethernet_filters, either(&macs));
    assert_eq!(down.ethernet_filters, either(&[]));
    assert_eq!((up.f_teid_choose, down.source_interface), (Some(5), 1));
    for pdr in [&up, &down] {
        assert_eq!((pdr.precedence, pdr.far_id), (0, Some(far.far_id)));
        assert!(pdr.urr_ids.is_empty() && pdr.qer_id.is_none());
    }
    assert_eq!(far.apply_action, apply_action::DROP);
    assert!(free.drop_rules(&first, "factory").is_none());
    let s_tags = session(&[], &[7], TagType::STag);
    assert!(s_tags.drop_rules(&first, "factory").is_none());
    assert_eq!(of(&s_tags, 1, &[]).ethernet_filters, [tlv(135, &[4, 0, 7])]);
}

#[test]
fn the_filters_of_a_session_have_a_limit_3509() {
    let macs = Vec::from_iter((0..16).map(|n| Mac([2, 0, 0, 0, 0, n])));
    let vlans = Vec::from_iter(1..=16);
    let limited = session(&macs, &vlans, TagType::CTag);
    let flows = |n: usize| vec![Flow::default().text(); n];
    // An uplink flow has 16 filters of 16 addresses and a tag.
    let one = 16 * (4 + 16 * 11 + 7);
    let most = MOST_FILTER_OCTETS / one;
    let fits = |n| limited.fits([].iter(), flows(n).iter());
    assert!(fits(most) && !fits(most + 1), "{most}");
    assert!(limited.fits(flows(most * 3).iter(), [].iter()));

    // The rules that find no room are refused, the others hold.
    let mut held = crate::policy::PccDecisions::default();
    // With an Ethertype of 6 octets, and in the downlink with it and the tag alone.
    let most = MOST_FILTER_OCTETS / (one + 16 * (6 + 4 + 7 + 6));
    let ids = Vec::from_iter((0..=most).map(|n| format!("r{n:02}")));
    let rules = ids.iter().map(|id| {
        let flow = json!({ "ethFlowDescription": { "ethType": "88B5" } });
        let rule = json!({
            "pccRuleId": id, "precedence": 100, "refQosData": ["q"], "flowInfos": [flow],
        });
        (id.clone(), rule)
    });
    let rules = serde_json::Map::from_iter(rules);
    let qos = json!({ "qosId": "q", "defQosFlowIndication": true, "maxbrDl": "5 Mbps" });
    held.apply(&json!({ "pccRules": rules, "qosDecs": { "q": qos } }));
    let plan = |ethernet| {
        let flow = crate::pcc_sdf::DefaultFlow {
            of_bearers: &[],
            address: Default::default(),
            qfi: 9,
            five_qi: 9,
            arp: None,
            ambr_ul_bps: 0,
            ambr_dl_bps: 0,
            uplink: true,
            ethernet: Some(ethernet),
        };
        let plan = crate::pcc_sdf::plan(&held, &flow, "ref");
        let refused = plan.not_enforced.into_iter();
        let refused = refused.map(|r| (r.rule_id, r.failure_code));
        (plan.rules.len(), Vec::from_iter(refused))
    };
    assert_eq!(plan(&limited), (most, vec![(ids[most].clone(), "RES_LIM")]));
    let free = session(&[], &[], TagType::CTag);
    assert_eq!(plan(&free), (most + 1, vec![]));
}

#[test]
fn the_mtu_of_a_frame_s_payload_3509() {
    assert_eq!(payload_mtu(1400), Some(1378));
    assert_eq!([22, 0].map(payload_mtu), [None, None]);
    let epco = crate::gsm_build::build_ethernet_epco(Some(1400));
    assert_eq!(epco, [0x80, 0, 0x20, 2, 5, 0x62]);
    assert!(crate::gsm_build::build_ethernet_epco(None).is_empty());
}

/// MAC Addresses Detected (144) or Removed (145), without tags or in the C-VLAN `vid`.
pub(crate) fn reported(ie: u16, macs: &[Mac], vid: Option<u8>) -> Vec<u8> {
    let tag = vid.map_or(vec![0], |v| vec![3, 4, 0, v]);
    let macs = macs.iter().flat_map(|m| m.0);
    let head = [vec![(macs.clone().count() / 6) as u8], macs.collect()].concat();
    tlv(ie, &[head, tag, vec![0]].concat())
}

/// An address is known to the PCF once, also when it is in two VLANs, and until it is in none.
#[test]
fn the_reports_of_the_upf_are_counted_by_vlan_3509() {
    let mut r = Reports::default();
    let change = |new, gone| Some(Change { new, gone });
    assert!(r.seen(&reported(144, &[A], None)));
    assert!(r.seen(&reported(144, &[A], Some(7))));
    assert_eq!(r.next(), change(Some(A), None));
    r.settled(&r.next().unwrap());
    assert_eq!(r.next(), None);
    r.seen(&reported(145, &[A], None));
    assert_eq!(r.next(), None, "still in VLAN 7");
    r.seen(&[reported(145, &[A], Some(7)), reported(144, &[B], None)].concat());
    assert_eq!(r.next(), change(Some(B), Some(A)));
    r.settled(&r.next().unwrap());
    assert_eq!((r.next(), r.told.len()), (None, 1));
    // One that cannot be read changes nothing.
    r.seen(&tlv(144, &[9, 1, 2]));
    r.seen(&tlv(144, &[]));
    assert_eq!(r.next(), None);

    let mut full = Reports::default();
    let of = |n: usize| Mac([2, 0, 0, 0, (n >> 8) as u8, n as u8]);
    for n in 0..MOST_REPORTED {
        assert!(full.seen(&reported(144, &[of(n)], None)));
    }
    assert!(full.seen(&reported(144, &[of(3)], None)), "known");
    assert!(!full.seen(&reported(144, &[of(MOST_REPORTED)], None)));
    assert_eq!(full.in_use.len(), MOST_REPORTED);
}

/// The PDRs for ARP packets and Neighbour Solicitations (TS 29.244 §5.13.3): just before PDRs 1
/// and 2, with their limits.
#[test]
fn the_pdrs_for_requests_3554() {
    let without = session(&[A], &[7, 8], TagType::CTag);
    let with = Session {
        arp_proxy: true,
        nd_proxy: true,
        ..without.clone()
    };
    let pdr = |pdr_id, source_interface| {
        let mut pdr = PdrParams {
            pdr_id,
            precedence: crate::n4_build::MATCH_ALL_PDR_PRECEDENCE,
            source_interface,
            far_id: Some(pdr_id.into()),
            qer_id: Some(1),
            urr_ids: vec![1],
            ..Default::default()
        };
        with.complete(&mut pdr, "factory");
        pdr
    };
    let of = |vid| [tlv(136, &[8, 6]), tlv(134, &[4, 0, vid])].concat();
    for (id, interface, macs, urrs) in [(1, 0, of_ue(A), vec![1, 2]), (2, 1, vec![], vec![1])] {
        let beside = pdr(id, interface);
        assert!(without.proxy_rules(&beside).is_empty());
        let [arp, nd] = with.proxy_rules(&beside).try_into().unwrap();
        // This one has the filters of the other, and the application.
        assert_eq!((nd.pdr_id, nd.far_id), (id + 7, Some(id.into())));
        assert_eq!(nd.precedence, beside.precedence - 1);
        assert_eq!(nd.ethernet_filters, beside.ethernet_filters);
        assert_eq!(nd.application_id, Some("ipv6-neighbour-solicitation"));
        assert_eq!((nd.qer_id, &nd.urr_ids), (Some(1), &urrs));
        assert_eq!((arp.application_id, beside.application_id), (None, None));
        assert_eq!((arp.pdr_id, arp.far_id), (id + 5, Some(id.into())));
        assert_eq!(arp.precedence, beside.precedence - 1);
        assert_eq!((arp.qer_id, arp.urr_ids), (Some(1), urrs));
        assert_eq!(arp.network_instance, beside.network_instance);
        assert_eq!(arp.ethernet_session, beside.ethernet_session);
        let filters = [7, 8].map(|vid| [&macs[..], &of(vid)].concat());
        assert_eq!(arp.ethernet_filters, filters);
    }
    let changed = |session: &Session| {
        let mut pdrs = vec![(1, vec![1, 9]), (2, vec![9]), (0x200, vec![3])];
        session.change_proxy_rules(&mut pdrs);
        pdrs.split_off(3)
    };
    let (up, down) = (vec![1, 9], vec![9]);
    let both = [
        (6, up.clone()),
        (8, up.clone()),
        (7, down.clone()),
        (9, down),
    ];
    assert_eq!(changed(&with), both);
    let of = |arp_proxy, nd_proxy| Session {
        arp_proxy,
        nd_proxy,
        ..without.clone()
    };
    for (one, id, flags) in [(of(true, false), 6, 1), (of(false, true), 8, 2)] {
        assert_eq!(changed(&one)[0], (id, up.clone()));
        assert_eq!((changed(&one).len(), one.proxying()), (2, flags));
    }
    assert_eq!((with.proxying(), without.proxying()), (3, 0));
    assert_eq!(changed(&without), []);
    // A session of a state file from before has none.
    let mut old = serde_json::to_value(&with).unwrap();
    assert!(old.as_object_mut().unwrap().remove("arpProxy").is_some());
    assert!(old.as_object_mut().unwrap().remove("ndProxy").is_some());
    let old: Session = serde_json::from_value(old).unwrap();
    assert_eq!(old, without);
}
