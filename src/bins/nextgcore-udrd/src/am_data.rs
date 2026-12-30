//! The members of the am-data that a subscriber record has in their own format (#3884): the
//! `am_data` of the record, an `AccessAndMobilitySubscriptionData` (TS 29.503 §6.1.6.2.4) with
//! the members of `MEMBERS`. The other members come from other fields of the record.

use nextgcore_dbi::types::{NextgcoreSliceData, NextgcoreSubscriptionData};
use serde_json::{json, Map, Value};

/// A member and what is right in a value of it, `None` when nothing is.
type Member = (&'static str, fn(&Value) -> Option<Value>);

const MEMBERS: [Member; 14] = [
    ("forbiddenAreas", areas),
    ("serviceAreaRestriction", service_area),
    (RATS, names),
    ("primaryRatRestrictions", names),
    ("secondaryRatRestrictions", names),
    ("coreNetworkTypeRestrictions", names),
    ("rfspIndex", rfsp_index),
    ("subsRegTimer", uint),
    ("activeTime", uint),
    ("micoAllowed", flag),
    ("edrxParametersList", |list| {
        entries(list, |entry| {
            has_name(entry, "ratType") && has_bits(entry, "edrxValue", 4)
        })
    }),
    ("ptwParametersList", |list| {
        entries(list, |entry| {
            has_name(entry, "operationMode")
                && has_bits(entry, "ptwValue", 4)
                && (entry.get("extendedPtwValue").is_none()
                    || has_bits(entry, "extendedPtwValue", 8))
        })
    }),
    ("mpsPriority", flag),
    ("mcsPriority", flag),
];

const RATS: &str = "ratRestrictions";
/// The lists that take the place of [`RATS`] at who knows them (TS 29.503 Table 6.1.6.2.4-1,
/// NOTE 2).
const RATS_BY_ROLE: [&str; 2] = ["primaryRatRestrictions", "secondaryRatRestrictions"];

/// The members in the `am_data` of a record, and the names of those of which a part or all is
/// left out because it does not have the right format.
pub fn provisioned(text: &str) -> (Map<String, Value>, Vec<String>) {
    let Ok(Value::Object(mut given)) = serde_json::from_str(text) else {
        return (Map::new(), vec!["am_data".to_string()]);
    };
    let mut served = Map::new();
    let mut left_out = Vec::new();
    for (name, read) in MEMBERS {
        let Some(value) = given.remove(name) else {
            continue;
        };
        let value = with_integers(value);
        let right = read(&value);
        if right.as_ref() != Some(&value) {
            left_out.push(name.to_string());
        }
        served.extend(right.map(|right| (name.to_string(), right)));
    }
    left_out.extend(given.into_iter().map(|(name, _)| name));
    (served, left_out)
}

/// The slices of the subscriber, a TS 29.503 `Nssai` (§6.1.6.2.2), `None` without any. With
/// them the groups that are provisioned (#3909, NSSRG, TS 23.501 §5.15.12).
///
/// When the record has slices and none can be read (#3974), it is one with no default slice:
/// without the `nssai` the AMF gives the UE the slices of the PLMN.
pub fn nssai(data: &NextgcoreSubscriptionData) -> Option<Value> {
    if data.num_of_slice == 0 {
        let has_some = !data.slice_remarks.is_empty();
        return has_some.then(|| json!({ "defaultSingleNssais": [] }));
    }
    let mut nssai = Map::new();
    let of_kind = |default: bool| -> Vec<Value> {
        let slices = data.slice.iter().filter(|s| s.default_indicator == default);
        slices.map(snssai).collect()
    };
    for (member, slices) in [
        ("defaultSingleNssais", of_kind(true)),
        ("singleNssais", of_kind(false)),
    ] {
        if !slices.is_empty() {
            nssai.insert(member.to_string(), slices.into());
        }
    }
    let mut more = Map::new();
    for slice in data.slice.iter().filter(|s| !s.nssrg.is_empty()) {
        more.entry(snssai_key(slice))
            .or_insert_with(|| json!({ "subscribedNsSrgList": slice.nssrg }));
    }
    if !more.is_empty() {
        nssai.insert("additionalSnssaiData".to_string(), more.into());
    }
    if let Some(suppress) = data.suppress_nssrg {
        nssai.insert("suppressNssrgInd".to_string(), suppress.into());
    }
    Some(nssai.into())
}

/// What is wrong with the slice groups of the subscriber, if there are any. They are served all
/// the same: without them the UE could use slices together that the operator keeps apart.
pub fn wrong_groups(data: &NextgcoreSubscriptionData) -> Option<&'static str> {
    if data.slice.iter().all(|s| s.nssrg.is_empty()) {
        return None;
    }
    if data.slice.iter().any(|s| s.nssrg.is_empty()) {
        return Some("a slice has none and others have one, so the UE is not allowed to use it");
    }
    let groups = |s: &NextgcoreSliceData| {
        let mut groups = s.nssrg.clone();
        groups.sort_unstable();
        groups
    };
    let mut defaults = data.slice.iter().filter(|s| s.default_indicator);
    let Some(first) = defaults.next().map(groups) else {
        return Some("no slice is a default one");
    };
    let differ = defaults.any(|s| groups(s) != first);
    differ.then_some("the default slices do not have the same ones")
}

fn snssai(slice: &NextgcoreSliceData) -> Value {
    let mut snssai = json!({ "sst": slice.s_nssai.sst });
    if slice.s_nssai.has_sd() {
        snssai["sd"] = format!("{:06x}", slice.s_nssai.sd.v).into();
    }
    snssai
}

/// The slice as the key of a map.
pub fn snssai_key(slice: &NextgcoreSliceData) -> String {
    let s_nssai = &slice.s_nssai;
    let sd = s_nssai.has_sd().then_some(s_nssai.sd.v);
    nextgcore_sbi::snssai_key::key(s_nssai.sst, sd)
}

/// A subscriber with SST 1 as default in group 1, and SST 128 with an SD in groups 1 and 2.
#[cfg(test)]
pub(crate) fn with_groups_for_test() -> NextgcoreSubscriptionData {
    let slice = |sst, sd, default_indicator, groups: &[&str]| NextgcoreSliceData {
        s_nssai: nextgcore_dbi::types::NextgcoreSNssai::new(sst, sd),
        default_indicator,
        nssrg: groups.iter().map(|g| g.to_string()).collect(),
        ..Default::default()
    };
    NextgcoreSubscriptionData {
        slice: vec![
            slice(1, None, true, &["1"]),
            slice(128, Some(0x0a), false, &["1", "2"]),
        ],
        num_of_slice: 2,
        ..Default::default()
    }
}

/// Restrict `rat` in `am`, for each role that has a list of its own too.
pub fn restrict_rat(am: &mut Map<String, Value>, rat: &str) {
    for name in [RATS, RATS_BY_ROLE[0], RATS_BY_ROLE[1]] {
        if name != RATS && !am.contains_key(name) {
            continue;
        }
        let list = am.entry(name).or_insert_with(|| json!([]));
        if let Some(list) = list.as_array_mut() {
            if !list.iter().any(|r| r == rat) {
                list.push(rat.into());
            }
        }
    }
}

/// `value` with each whole number as an integer: a database client may write 3 as 3.0.
fn with_integers(value: Value) -> Value {
    match value {
        Value::Number(n) => match n.as_f64() {
            Some(f)
                if n.is_f64() && f.fract() == 0.0 && (0.0..=f64::from(u32::MAX)).contains(&f) =>
            {
                json!(f as u64)
            }
            _ => Value::Number(n),
        },
        Value::Array(list) => list.into_iter().map(with_integers).collect(),
        Value::Object(members) => members
            .into_iter()
            .map(|(name, value)| (name, with_integers(value)))
            .collect(),
        other => other,
    }
}

fn uint(value: &Value) -> Option<Value> {
    value.as_u64().map(Value::from)
}

fn flag(value: &Value) -> Option<Value> {
    value.as_bool().map(Value::from)
}

/// TS 29.571 `RfspIndex`.
fn rfsp_index(value: &Value) -> Option<Value> {
    uint(value).filter(|_| matches!(value.as_u64(), Some(1..=256)))
}

/// The entries of `list` that are right, each once.
fn entries(list: &Value, is_right: impl Fn(&Value) -> bool) -> Option<Value> {
    let mut right: Vec<Value> = Vec::new();
    for entry in list.as_array()? {
        if is_right(entry) && !right.contains(entry) {
            right.push(entry.clone());
        }
    }
    Some(right.into())
}

fn is_name(value: &Value) -> bool {
    value.as_str().is_some_and(|name| !name.is_empty())
}

fn has_name(entry: &Value, member: &str) -> bool {
    is_name(&entry[member])
}

fn has_bits(entry: &Value, member: &str, count: usize) -> bool {
    let bits = entry[member].as_str().unwrap_or_default();
    bits.len() == count && bits.bytes().all(|b| matches!(b, b'0' | b'1'))
}

/// A list of an enumeration that may get more values: any name.
fn names(list: &Value) -> Option<Value> {
    entries(list, is_name)
}

/// TS 29.571 `Tac`.
fn is_tac(value: &Value) -> bool {
    let tac = value.as_str().unwrap_or_default();
    matches!(tac.len(), 4 | 6) && tac.bytes().all(|b| b.is_ascii_hexdigit())
}

/// A list of TS 29.571 `Area`. An area keeps the tracking areas that are right.
fn areas(list: &Value) -> Option<Value> {
    let area = |area: &Value| match (area.get("tacs"), area.get("areaCode")) {
        (Some(tacs), None) => entries(tacs, is_tac)
            .filter(|tacs| *tacs != json!([]))
            .map(|tacs| json!({ "tacs": tacs })),
        (None, Some(code)) => is_name(code).then(|| json!({ "areaCode": code })),
        _ => None,
    };
    Some(list.as_array()?.iter().filter_map(area).collect())
}

/// A TS 29.571 `ServiceAreaRestriction`: the type is there if and only if the areas are, and a
/// limit is for one type.
fn service_area(value: &Value) -> Option<Value> {
    let given = value.as_object()?;
    let mut right = Map::new();
    let kind = match (given.get("restrictionType"), given.get("areas")) {
        (None, None) => None,
        (Some(kind), Some(list)) => {
            let kind = kind
                .as_str()
                .filter(|kind| matches!(*kind, "ALLOWED_AREAS" | "NOT_ALLOWED_AREAS"))?;
            right.insert("restrictionType".to_string(), kind.into());
            right.insert("areas".to_string(), areas(list)?);
            Some(kind)
        }
        _ => return None,
    };
    for (limit, of) in [
        ("maxNumOfTAs", "ALLOWED_AREAS"),
        ("maxNumOfTAsForNotAllowedAreas", "NOT_ALLOWED_AREAS"),
    ] {
        if kind.is_none_or(|kind| kind == of) {
            let value = given.get(limit).and_then(uint);
            right.extend(value.map(|value| (limit.to_string(), value)));
        }
    }
    (!right.is_empty()).then(|| right.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What is served of `given`, and the names of what is left out.
    fn read(given: Value) -> (Value, Vec<String>) {
        let (served, left_out) = provisioned(&given.to_string());
        (served.into(), left_out)
    }

    #[test]
    fn the_slices_have_their_groups_3909() {
        let mut data = with_groups_for_test();
        let mut expected = json!({
            "defaultSingleNssais": [{ "sst": 1 }],
            "singleNssais": [{ "sst": 128, "sd": "00000a" }],
            "additionalSnssaiData": {
                "1": { "subscribedNsSrgList": ["1"] },
                "128-00000a": { "subscribedNsSrgList": ["1", "2"] },
            },
        });
        assert_eq!(nssai(&data), Some(expected.clone()));
        for suppress in [true, false] {
            data.suppress_nssrg = Some(suppress);
            expected["suppressNssrgInd"] = suppress.into();
            assert_eq!(nssai(&data), Some(expected.clone()));
        }
        // Without groups the members are absent, as an empty map or list may not be sent.
        data.suppress_nssrg = None;
        data.slice.iter_mut().for_each(|s| s.nssrg.clear());
        let plain = json!({ "defaultSingleNssais": [{ "sst": 1 }],
            "singleNssais": [{ "sst": 128, "sd": "00000a" }] });
        assert_eq!(nssai(&data), Some(plain));
        data.slice.remove(0);
        let only = json!({ "singleNssais": [{ "sst": 128, "sd": "00000a" }] });
        assert_eq!(nssai(&data), Some(only));
        assert_eq!(nssai(&NextgcoreSubscriptionData::default()), None);
    }

    /// TS 29.503 §6.1.6.2.2, NOTE 2 and NOTE 3.
    #[test]
    fn groups_that_do_not_fit_together_are_named_3909() {
        let of = |slices: &[(bool, &[&str])]| {
            let slice = |(default_indicator, groups): &(bool, &[&str])| NextgcoreSliceData {
                default_indicator: *default_indicator,
                nssrg: groups.iter().map(|g| g.to_string()).collect(),
                ..Default::default()
            };
            let slice = slices.iter().map(slice).collect();
            wrong_groups(&NextgcoreSubscriptionData {
                slice,
                ..Default::default()
            })
        };
        for right in [
            &[][..],
            &[(true, &[][..]), (false, &[])],
            &[(true, &["1"]), (false, &["2"])],
            &[(true, &["1", "2"]), (true, &["2", "1"])],
        ] {
            assert_eq!(of(right), None, "{right:?}");
        }
        for (wrong, why) in [
            (&[(true, &["1"][..]), (false, &[])][..], "has none"),
            (&[(true, &["1"]), (true, &["1", "2"])], "the same ones"),
            (&[(false, &["1"])], "default one"),
        ] {
            let named = of(wrong).unwrap_or_default();
            assert!(named.contains(why), "{wrong:?}: {named}");
        }
    }

    #[test]
    fn right_members_are_served_as_they_are_3884() {
        let all = json!({
            "forbiddenAreas": [{ "tacs": ["000002", "00aF"] }, { "areaCode": "a" }],
            "serviceAreaRestriction": { "restrictionType": "ALLOWED_AREAS",
                "areas": [{ "tacs": ["000001"] }], "maxNumOfTAs": 3 },
            "ratRestrictions": ["EUTRA"],
            "primaryRatRestrictions": [],
            "secondaryRatRestrictions": ["NR"],
            "coreNetworkTypeRestrictions": ["EPC"],
            "rfspIndex": 256,
            "subsRegTimer": 3600,
            "activeTime": 0,
            "micoAllowed": false,
            "edrxParametersList": [{ "ratType": "NR", "edrxValue": "0110" }],
            "ptwParametersList": [
                { "operationMode": "NR_N1", "ptwValue": "0000", "extendedPtwValue": "00000111" },
                { "operationMode": "WB_N1", "ptwValue": "0001" },
            ],
            "mpsPriority": true,
            "mcsPriority": true,
        });
        assert_eq!(all.as_object().unwrap().len(), MEMBERS.len());
        assert_eq!(read(all.clone()), (all, vec![]));
        for area in [
            json!({ "maxNumOfTAs": 0 }),
            json!({ "maxNumOfTAs": 1, "maxNumOfTAsForNotAllowedAreas": 2 }),
            json!({ "restrictionType": "ALLOWED_AREAS", "areas": [] }),
            json!({ "restrictionType": "NOT_ALLOWED_AREAS", "areas": [{ "tacs": ["000001"] }],
                "maxNumOfTAsForNotAllowedAreas": 1 }),
        ] {
            let given = json!({ "serviceAreaRestriction": area });
            assert_eq!(read(given.clone()), (given, vec![]));
        }
        assert_eq!(read(json!({})), (json!({}), vec![]));
    }

    /// A database client may write a whole number as a floating point number.
    #[test]
    fn a_whole_number_is_an_integer_3884() {
        let given = json!({ "rfspIndex": 3.0, "serviceAreaRestriction": { "maxNumOfTAs": 2.0 } });
        let served = json!({ "rfspIndex": 3, "serviceAreaRestriction": { "maxNumOfTAs": 2 } });
        assert_eq!(read(given), (served, vec![]));
    }

    #[test]
    fn a_member_of_another_format_is_left_out_3884() {
        for (name, values) in [
            (
                "rfspIndex",
                vec![json!(0), json!(257), json!(1.5), json!("1"), json!(null)],
            ),
            ("subsRegTimer", vec![json!(-1), json!("60"), json!(null)]),
            ("activeTime", vec![json!(-1), json!(true)]),
            ("micoAllowed", vec![json!(1), json!("true"), json!(null)]),
            ("mpsPriority", vec![json!("yes")]),
            ("mcsPriority", vec![json!(1)]),
            ("forbiddenAreas", vec![json!({}), json!("000001")]),
            ("ratRestrictions", vec![json!("NR")]),
            (
                "serviceAreaRestriction",
                vec![
                    json!({}),
                    json!([]),
                    json!({ "restrictionType": "ALLOWED_AREAS" }),
                    json!({ "areas": [] }),
                    json!({ "restrictionType": "X", "areas": [] }),
                    json!({ "restrictionType": "ALLOWED_AREAS", "areas": {} }),
                    json!({ "maxNumOfTAs": -1 }),
                ],
            ),
            // Those that come from other fields of the record, or that nobody acts on.
            ("nssai", vec![json!({})]),
            ("odbPacketServices", vec![json!("ALL_PACKET_SERVICES")]),
        ] {
            for value in values {
                let given = json!({ name: value, "splmnRatUsageControl": [] });
                let names = [name, "splmnRatUsageControl"].map(String::from);
                assert_eq!(read(given), (json!({}), names.to_vec()), "{name}: {value}");
            }
        }
        for text in ["", "[]", "3", "{"] {
            assert_eq!(provisioned(text), (Map::new(), vec!["am_data".to_string()]));
        }
    }

    /// A wrong entry of a list does not take the right ones with it: they restrict.
    #[test]
    fn the_right_entries_of_a_list_are_served_3884() {
        for (name, given, right) in [
            (
                "forbiddenAreas",
                json!([{ "tacs": ["000001", "1", 2, "000001", "00000g"] }, { "tacs": [] },
                    { "tacs": ["000003"], "areaCode": "a" }, { "areaCode": "" }, {}, 5]),
                json!([{ "tacs": ["000001"] }]),
            ),
            (
                "serviceAreaRestriction",
                json!({ "restrictionType": "ALLOWED_AREAS", "areas": [{ "tacs": ["1"] }],
                    "maxNumOfTAsForNotAllowedAreas": 1, "other": 1 }),
                json!({ "restrictionType": "ALLOWED_AREAS", "areas": [] }),
            ),
            (
                "serviceAreaRestriction",
                json!({ "restrictionType": "NOT_ALLOWED_AREAS",
                    "areas": [{ "tacs": ["000001"] }], "maxNumOfTAs": 1 }),
                json!({ "restrictionType": "NOT_ALLOWED_AREAS",
                    "areas": [{ "tacs": ["000001"] }] }),
            ),
            (
                "ratRestrictions",
                json!(["NR", 7, "", "NR", "NR_LEO"]),
                json!(["NR", "NR_LEO"]),
            ),
            (
                "edrxParametersList",
                json!([{ "ratType": "NR", "edrxValue": "0110" }, { "ratType": "NR" },
                    { "edrxValue": "0110" }, { "ratType": "NR", "edrxValue": "012" }]),
                json!([{ "ratType": "NR", "edrxValue": "0110" }]),
            ),
            (
                "ptwParametersList",
                json!([{ "operationMode": "NR_N1", "ptwValue": "0000" },
                    { "operationMode": "NR_N1", "extendedPtwValue": "00000111" },
                    { "operationMode": "NR_N1", "ptwValue": "0000", "extendedPtwValue": "1" }]),
                json!([{ "operationMode": "NR_N1", "ptwValue": "0000" }]),
            ),
        ] {
            let expected = (json!({ name: right }), vec![name.to_string()]);
            assert_eq!(read(json!({ name: given })), expected);
        }
    }

    #[test]
    fn a_restricted_rat_is_in_each_list_that_is_used_3884() {
        for (given, expected) in [
            (json!({}), json!({ "ratRestrictions": ["NR"] })),
            (
                json!({ "ratRestrictions": ["NR"] }),
                json!({ "ratRestrictions": ["NR"] }),
            ),
            (
                json!({ "ratRestrictions": ["EUTRA"], "primaryRatRestrictions": ["EUTRA"] }),
                json!({ "ratRestrictions": ["EUTRA", "NR"],
                    "primaryRatRestrictions": ["EUTRA", "NR"] }),
            ),
            (
                json!({ "secondaryRatRestrictions": [] }),
                json!({ "ratRestrictions": ["NR"], "secondaryRatRestrictions": ["NR"] }),
            ),
        ] {
            let mut am = given.as_object().unwrap().clone();
            restrict_rat(&mut am, "NR");
            assert_eq!(Value::from(am), expected);
        }
    }
}
