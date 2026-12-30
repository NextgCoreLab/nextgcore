//! The slice groups (NSAG) as the NSSF gives them and as the UE gets them.

use super::*;
use crate::configured_nssai::ConfiguredNssai;
use crate::slice_selection::Subscription;
use crate::smf_selection::SessionToServe;
use serde_json::json;

fn s(sst: u8) -> SNssai {
    SNssai { sst, sd: None }
}

fn tai(tac: u32) -> Tai5gs {
    Tai5gs {
        plmn_id: PlmnId::new("001", "01"),
        tac,
    }
}

/// A UE in TAC 1 that supports the groups.
fn ue() -> AmfUe {
    let mut ue = AmfUe::default();
    ue.gmm_capability.nsag = true;
    ue.access_type = 1;
    ue.nr_tai = tai(1);
    ue.registration_type = crate::gmm_build::registration_type::MOBILITY_UPDATING;
    ue
}

fn plmn() -> Value {
    json!({ "mcc": "001", "mnc": "01" })
}

fn group(id: u8, slices: &[u8], tais: &[u32]) -> SliceGroup {
    SliceGroup {
        id,
        slices: slices.iter().copied().map(s).collect(),
        tais: tais.iter().copied().map(tai).collect(),
    }
}

/// TS 24.501 §9.11.3.87, octet by octet: a group of two slices, one with an SD, and a group
/// with tracking areas. A lower number is a higher priority and goes first.
#[test]
fn the_ie_is_as_figure_9_11_3_87() {
    let mut first = group(5, &[1], &[]);
    let sd = Some(0x00_000A);
    first.slices.push(SNssai { sst: 2, sd });
    let second = group(9, &[3], &[1, 0x01_0203]);
    let value = nsag_information(&[second, first], &Priorities::from([(5, 7)]));
    let wanted = [
        // Length, NSAG ID, S-NSSAI list with its length, priority.
        &[10, 5, 7, 1, 1, 4, 2, 0, 0, 0xA, 7][..],
        // The last part is the TAI list: its length, two TACs of one PLMN.
        &[
            16, 9, 2, 1, 3, 255, 10, 1, 0x00, 0xF1, 0x10, 0, 0, 1, 1, 2, 3,
        ],
    ]
    .concat();
    assert_eq!(value, wanted, "{value:02x?}");
}

/// TAIs of two PLMNs are two partial lists.
#[test]
fn the_tracking_areas_of_two_plmns_are_told() {
    let mut own = group(1, &[1], &[1]);
    own.tais.push(Tai5gs {
        plmn_id: PlmnId::new("002", "02"),
        tac: 2,
    });
    let value = nsag_information(&[own], &Priorities::new());
    let tais = [
        &[14][..],
        &[0, 0x00, 0xF1, 0x10, 0, 0, 1],
        &[0, 0x00, 0xF2, 0x20, 0, 0, 2],
    ]
    .concat();
    assert!(value.ends_with(&tais), "{value:02x?}");
}

/// The groups of a value of the IE: the ID, the priority, and whether it has a TAI list.
fn entries(mut value: &[u8]) -> Vec<(u8, u8, bool)> {
    let mut out = Vec::new();
    while let [length, rest @ ..] = value {
        let (entry, more) = rest.split_at(usize::from(*length));
        let after_slices = 2 + usize::from(entry[1]);
        let has_tais = entry.len() > after_slices + 1;
        out.push((entry[0], entry[after_slices], has_tais));
        value = more;
    }
    out
}

/// 32 groups at most, and 4 with tracking areas. The ones with the lowest priority are left
/// out, wherever they are in the list.
#[test]
fn the_groups_of_the_lowest_priority_are_left_out() {
    let mut groups: Vec<SliceGroup> = (0..34).map(|id| group(id, &[1], &[])).collect();
    // The last one is the most important, and the second one the least.
    let mut priorities: Priorities = (0..34).map(|id| (id, 100)).collect();
    priorities.insert(33, 0);
    priorities.insert(1, 200);
    priorities.insert(2, 150);
    let told = entries(&nsag_information(&groups, &priorities));
    assert_eq!(told.len(), 32);
    assert_eq!(told[0], (33, 0, false));
    assert!(!told.iter().any(|(id, ..)| [1, 2].contains(id)), "{told:?}");
    groups.truncate(32);
    assert_eq!(entries(&nsag_information(&groups, &priorities)).len(), 32);

    let mut groups: Vec<SliceGroup> = (0..5).map(|id| group(id, &[1], &[1])).collect();
    groups.push(group(9, &[1], &[]));
    let priorities = Priorities::from([(0, 90), (1, 80), (2, 70), (3, 60), (4, 50)]);
    let told = entries(&nsag_information(&groups, &priorities));
    let ids: Vec<u8> = told.iter().map(|(id, ..)| *id).collect();
    assert_eq!(ids, [4, 3, 2, 1, 9], "{told:?}");
}

/// What of an `NsagInfo` the UE is told.
#[test]
fn an_nsag_info_is_read() {
    let read = |info: Value| {
        SliceInformation::of(&ue(), &[info], &[s(1), s(2)])
            .groups
            .clone()
    };
    let slices = json!([{ "sst": 1 }]);
    let with = |member: &str, value: Value| {
        let mut info = json!({ "nsagIds": [7], "snssaiList": slices });
        info[member] = value;
        info
    };
    let in_tac = |tac: &str| json!({ "plmnId": plmn(), "tac": tac });
    let range = |start: &str, end: &str| json!([{ "plmnId": plmn(), "tacRangeList": [{ "start": start, "end": end }] }]);
    for (info, wanted) in [
        (with("other", json!(1)), vec![group(7, &[1], &[])]),
        // One group for each ID.
        (
            with("nsagIds", json!([7, 8])),
            vec![group(7, &[1], &[]), group(8, &[1], &[])],
        ),
        // Slices that are not configured, or are named twice.
        (
            with("snssaiList", json!([{"sst": 2}, {"sst": 9}, {"sst": 2}])),
            vec![group(7, &[2], &[])],
        ),
        (with("snssaiList", json!([{"sst": 9}])), vec![]),
        // Tracking areas: the one of the UE first.
        (
            with("taiList", json!([in_tac("000002"), in_tac("000001")])),
            vec![group(7, &[1], &[1, 2])],
        ),
        (with("taiList", json!([in_tac("000002")])), vec![]),
        // A range is told as the tracking area of the UE.
        (
            with("taiRangeList", range("000000", "0000ff")),
            vec![group(7, &[1], &[1])],
        ),
        (with("taiRangeList", range("000002", "0000ff")), vec![]),
        // Malformed.
        (with("nsagIds", json!([256, "7", -1])), vec![]),
        (with("nsagIds", Value::Null), vec![]),
        (with("snssaiList", json!("1")), vec![]),
        (
            with(
                "taiList",
                json!([in_tac("000001"), {"plmnId": {"mcc": "x", "mnc": "01"}, "tac": "000002"}]),
            ),
            vec![group(7, &[1], &[1])],
        ),
    ] {
        assert_eq!(read(info.clone()), wanted, "{info}");
    }
    let many: Vec<Value> = (0..40).map(|tac| in_tac(&format!("{tac:06x}"))).collect();
    assert_eq!(read(with("taiList", json!(many)))[0].tais.len(), 16);
    let info = with("other", json!(1));
    let twice = SliceInformation::of(&ue(), &[info.clone(), info.clone()], &[s(1)]);
    assert_eq!(twice.groups.len(), 1);

    // Nothing for a UE that does not support them, or over non-3GPP access.
    for change in [
        |ue: &mut AmfUe| ue.gmm_capability.nsag = false,
        |ue: &mut AmfUe| ue.access_type = 2,
    ] {
        let mut ue = ue();
        change(&mut ue);
        assert!(!SliceInformation::of(&ue, std::slice::from_ref(&info), &[s(1)]).has_groups());
    }
}

/// The UE is told groups that it does not have, and in an initial registration in any case. An
/// NSSF that does not answer takes none away.
#[test]
fn the_ue_is_told_when_its_groups_change() {
    let none = Priorities::new();
    let of = |ue: &AmfUe, id: u8| {
        let info = json!({ "nsagIds": [id], "snssaiList": [{ "sst": 1 }] });
        Some(SliceInformation::of(ue, &[info], &[s(1)]))
    };
    let mut ue = ue();
    assert!(is_in_a_new_area(&ue) && accept_ie(&ue, &none).is_none());
    let new = of(&ue, 7);
    put(&mut ue, new);
    let ie = [0x7C, 0, 6, 5, 7, 2, 1, 1, 255];
    assert_eq!(accept_ie(&ue, &none).as_deref(), Some(&ie[..]));
    assert!(!is_in_a_new_area(&ue));
    told(&mut ue);
    assert_eq!(accept_ie(&ue, &none), None);

    // The same groups again, and no answer.
    let same = of(&ue, 7);
    for new in [same, None] {
        put(&mut ue, new);
        assert!(has_groups(&ue));
        assert_eq!(accept_ie(&ue, &none), None);
    }
    // Groups that no ACCEPT has had yet stay due.
    let new = of(&ue, 8);
    put(&mut ue, new);
    let same = of(&ue, 8);
    put(&mut ue, same);
    assert_eq!(accept_ie(&ue, &none).map(|ie| ie[4]), Some(8));
    told(&mut ue);

    ue.registration_type = crate::gmm_build::registration_type::INITIAL;
    put(&mut ue, None);
    assert_eq!(accept_ie(&ue, &none).map(|ie| ie[4]), Some(8));
    ue.gmm_capability.nsag = false;
    assert_eq!(accept_ie(&ue, &none), None);

    ue.nr_tai = tai(2);
    assert!(is_in_a_new_area(&ue));
}

/// A new Configured NSSAI without the groups would delete them: they go with it, for the slices
/// that it has.
#[test]
fn a_new_configured_nssai_has_the_groups_with_it() {
    let mut ue = ue();
    let infos = [
        json!({ "nsagIds": [7], "snssaiList": [{ "sst": 1 }, { "sst": 2 }] }),
        json!({ "nsagIds": [8], "snssaiList": [{ "sst": 2 }] }),
    ];
    ue.slice_information = Some(SliceInformation::of(&ue, &infos, &[s(1), s(2)]));
    assert_eq!(accept_ie(&ue, &Priorities::new()), None);
    let subscription = Subscription::from_json(&json!({ "defaultSingleNssais": [{ "sst": 1 }] }));
    ue.configured_nssai = ConfiguredNssai::of_subscription(&subscription, false);
    let ie = [0x7C, 0, 6, 5, 7, 2, 1, 1, 255];
    assert_eq!(accept_ie(&ue, &Priorities::new()).as_deref(), Some(&ie[..]));
}

fn instance(sst: u8, id: Option<&str>, nrf: Option<&str>) -> SliceInstance {
    SliceInstance {
        s_nssai: s(sst),
        id: id.map(str::to_string),
        nrf: nrf.map(str::to_string),
    }
}

/// **#3619, TS 29.531 §6.1.6.2.5, §6.1.6.2.7.** The instances of an allowed S-NSSAI.
#[test]
fn the_instances_of_an_allowed_slice_are_read() {
    let nrf = "http://192.0.2.1:7777/nnrf-disc/v1";
    let of = |list: Value| {
        let entry = json!({ "allowedSnssai": { "sst": 1 }, "nsiInformationList": list });
        SliceInstance::of_allowed(&entry)
    };
    let both = json!({ "nrfId": nrf, "nsiId": "a" });
    let got = of(json!([both, { "nrfId": nrf }]));
    assert_eq!(
        got,
        [
            instance(1, Some("a"), Some(nrf)),
            instance(1, None, Some(nrf))
        ]
    );
    let json: Vec<_> = got.iter().map(SliceInstance::to_json).collect();
    assert_eq!(json, [Some(both), Some(json!({ "nrfId": nrf }))]);
    // Without the NRF, which is mandatory, the ID is still of use.
    let got = of(json!([{ "nsiId": "a" }]));
    assert_eq!(got, [instance(1, Some("a"), None)]);
    assert_eq!(got[0].to_json(), None);
    for nothing in [
        json!(null),
        json!([]),
        json!("a"),
        json!([{}, "a", { "nsiId": "", "nrfId": 1 }]),
    ] {
        assert_eq!(of(nothing.clone()), [], "{nothing}");
    }
    let no_slice = json!({ "nsiInformationList": [{ "nrfId": nrf, "nsiId": "a" }] });
    assert_eq!(SliceInstance::of_allowed(&no_slice), []);
}

/// **#3619.** The IDs of one slice, each once.
#[test]
fn the_instances_are_found_by_their_slice() {
    let mut ue = ue();
    assert_eq!(instance_ids(&ue, &s(1)), [""; 0]);
    let list = [
        instance(1, Some("a"), None),
        instance(2, Some("b"), None),
        instance(1, None, Some("http://192.0.2.1")),
        instance(1, Some("c"), None),
        instance(1, Some("a"), None),
    ];
    ue.slice_information = Some(SliceInformation::as_held(&ue).with_instances(&list));
    assert_eq!(instance_ids(&ue, &s(1)), ["a", "c"]);
    assert_eq!(instance_nrfs(&ue, &s(1)), ["http://192.0.2.1"]);
    assert_eq!(instance_nrfs(&ue, &s(2)), [""; 0]);
    // So the session asks there, but not an emergency session.
    let session = |emergency| SessionToServe::of(&ue, &s(1), None, emergency);
    let normal = session(false);
    assert_eq!(normal.instances, instance_ids(&ue, &s(1)));
    assert_eq!(normal.nrfs, ["http://192.0.2.1"]);
    let emergency = session(true);
    assert!(emergency.instances.is_empty() && emergency.nrfs.is_empty());
    // "ffffff" is no SD.
    let no_sd = SNssai {
        sst: 2,
        sd: Some(0x00FF_FFFF),
    };
    assert_eq!(instance_ids(&ue, &no_sd), ["b"]);
    let sd = SNssai {
        sst: 2,
        sd: Some(1),
    };
    assert_eq!(instance_ids(&ue, &sd), [""; 0]);
}

/// **#3619, TS 29.518 Table 6.1.6.2.34-1.** The UE context has a list without the slices. The
/// next AMF uses it when there is one slice only. It asks the NSSF as if it had no answer.
#[test]
fn the_instances_go_to_another_amf() {
    let mut from = ue();
    let list = [
        instance(1, Some("a"), None),
        instance(1, Some("b"), None),
        instance(2, Some("a"), None),
        instance(3, Some("c"), None),
    ];
    from.slice_information = Some(SliceInformation::as_held(&from).with_instances(&list));
    assert_eq!(for_another_amf(&from), [""; 0]);
    from.allowed_nssai = vec![s(1), s(2)];
    assert_eq!(for_another_amf(&from), ["a", "b"]);

    let one = json!([{ "sst": 1 }]);
    for (allowed, ids, taken) in [
        (one.clone(), json!(["a", "b"]), &["a", "b"][..]),
        (one.clone(), json!(["", 1, "b"]), &["b"]),
        (one.clone(), json!([]), &[]),
        (one, json!(null), &[]),
        (json!([{ "sst": 1 }, { "sst": 2 }]), json!(["a"]), &[]),
        (json!([{}]), json!(["a"]), &[]),
        (json!(null), json!(["a"]), &[]),
    ] {
        let mut to = ue();
        take_over(
            &mut to,
            &json!({ "allowedNssai": allowed, "nsInstanceList": ids }),
        );
        assert_eq!(instance_ids(&to, &s(1)), taken, "{allowed} {ids}");
        assert_eq!(to.slice_information.is_some(), !taken.is_empty());
        assert!(is_in_a_new_area(&to), "{allowed} {ids}");
    }
}

/// #3716: the groups of a registered UE are compared with the ones it has, in any order. New
/// ones stay to be told, also when another answer repeats them.
#[test]
fn a_registered_ue_has_other_groups_or_not() {
    let with = |groups: &[SliceGroup]| {
        Box::new(SliceInformation {
            asked_in: tai(1),
            groups: groups.to_vec(),
            ..Default::default()
        })
    };
    let (a, b) = (group(1, &[1], &[]), group(2, &[1], &[1]));
    let mut ue = ue();
    assert!(!renew(&mut ue, with(&[])));
    let steps: [(&[SliceGroup], bool); 6] = [
        (&[a.clone(), b.clone()], true),
        (&[b.clone(), a.clone()], false),
        (std::slice::from_ref(&a), true),
        (&[a.clone(), b.clone()], true),
        (&[], true),
        (&[], false),
    ];
    for (n, (groups, is_new)) in steps.into_iter().enumerate() {
        assert_eq!(renew(&mut ue, with(groups)), is_new, "step {n}");
        let held = ue.slice_information.as_ref().expect("held");
        assert_eq!((&held.groups[..], held.due), (groups, true), "step {n}");
    }
    told(&mut ue);
    assert!(!renew(&mut ue, with(&[])));
    assert!(!ue.slice_information.as_ref().expect("held").due);
}

/// TS 24.501 Table 8.2.19.1.1: the IE has another IEI in a CONFIGURATION UPDATE COMMAND.
#[test]
fn the_ie_of_a_configuration_update_command() {
    let priorities = Priorities::from([(7, 3)]);
    let mut ue = ue();
    assert_eq!(update_ie(&ue, None, &priorities), None);
    ue.slice_information = Some(Box::new(SliceInformation {
        groups: vec![group(7, &[1], &[])],
        ..Default::default()
    }));
    let wanted = vec![0x73, 0, 6, 5, 7, 2, 1, 1, 3];
    assert_eq!(update_ie(&ue, None, &priorities), Some(wanted));
    ue.gmm_capability.nsag = false;
    assert_eq!(update_ie(&ue, None, &priorities), None);
}
