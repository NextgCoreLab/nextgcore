//! #3913, TS 23.501 §5.15.12.1, TS 29.503 §6.1.8 feature 11.

use super::*;

/// The default slices and the others, each as its key and its groups.
fn nssai(defaults: &[(&str, &[&str])], others: &[(&str, &[&str])]) -> Value {
    let list = |slices: &[(&str, &[&str])]| -> Vec<Value> {
        let one = |(key, _): &(&str, &[&str])| match key.split_once('-') {
            Some((sst, sd)) => json!({"sst": sst.parse::<u8>().unwrap(), "sd": sd}),
            None => json!({"sst": key.parse::<u8>().unwrap()}),
        };
        slices.iter().map(one).collect()
    };
    let mut nssai = json!({});
    for (member, slices) in [("defaultSingleNssais", defaults), ("singleNssais", others)] {
        if !slices.is_empty() {
            nssai[member] = list(slices).into();
        }
    }
    for (key, groups) in defaults.iter().chain(others) {
        if !groups.is_empty() {
            nssai[MORE][*key][GROUPS] = json!(groups);
        }
    }
    nssai
}

#[test]
fn only_slices_with_all_groups_of_the_default_ones_are_told_3913() {
    let given = nssai(
        &[("1", &["1", "2"])],
        &[
            ("2", &["1"]),
            ("128-00000A", &["2", "3", "1"]),
            ("3", &["3"]),
            ("4", &[]),
        ],
    );
    let told = nssai(&[("1", &[])], &[("128-00000A", &[])]);
    assert_eq!(nssai_for(None, &given), told);
    // One that knows them gets all.
    assert_eq!(nssai_for(Some("400"), &given), given);
    for features in ["", "0", "3ff", "200", "800", "nothing"] {
        assert_eq!(nssai_for(Some(features), &given), told, "{features:?}");
    }
}

#[test]
fn slices_without_groups_are_told_as_before_3913() {
    let given = nssai(&[("1", &[])], &[("2", &[]), ("128-000001", &[])]);
    assert_eq!(nssai_for(None, &given), given);
    // Also with another member for a slice, and what cannot be read as a slice.
    let mut given = given;
    given[MORE] = json!({"1": {"requiredAuthnAuthz": true}, "x": {}, "2": {}});
    given["singleNssais"][0] = json!({"sst": "two"});
    assert_eq!(nssai_for(None, &given), given);
    let text = format!("{{ \"gpsis\": [],  \"nssai\": {given} }}");
    assert_eq!(am_data_for(None, text.clone()), text);
    for text in ["", "no JSON", "[]", "{}", "{\"nssai\": null}"] {
        assert_eq!(am_data_for(None, text.to_string()), text);
    }
    // An empty list is no group.
    given[MORE]["2"][GROUPS] = json!([]);
    let told = nssai_for(None, &given);
    assert_eq!(told["singleNssais"], given["singleNssais"]);
    assert_eq!(
        told[MORE],
        json!({"1": {"requiredAuthnAuthz": true}, "x": {}})
    );
}

#[test]
fn what_else_is_said_of_a_slice_stays_3913() {
    let mut given = nssai(
        &[("1", &["1"])],
        &[("2", &["1"]), ("3", &["2"]), ("4", &["1"])],
    );
    given[SUPPRESS] = true.into();
    given["provisioningTime"] = "2026-01-01T10:00:00Z".into();
    given[MORE]["2"]["deregInactTimer"] = 60.into();
    given[MORE]["3"]["deregInactTimer"] = 70.into();
    let mut told = nssai(&[("1", &[])], &[("2", &[]), ("4", &[])]);
    told["provisioningTime"] = "2026-01-01T10:00:00Z".into();
    told[MORE] = json!({"2": {"deregInactTimer": 60}});
    assert_eq!(nssai_for(None, &given), told);
}

#[test]
fn a_key_is_the_slice_whatever_its_spelling_3913() {
    let mut given = nssai(&[("1-00000a", &[])], &[("2", &[]), ("3", &[])]);
    given[MORE] = json!({
        "1-00000A": {GROUPS: ["1"]},
        "2-ffffff": {GROUPS: ["1"]},
        "3": {GROUPS: ["2"]},
    });
    let told = nssai(&[("1-00000a", &[])], &[("2", &[])]);
    assert_eq!(nssai_for(None, &given), told);
}

/// Subscriptions that break the rules of TS 23.501 §5.15.12.1: what is told can be used
/// together all the same, and a UE has at least one slice.
#[test]
fn wrong_groups_never_let_slices_be_used_together_3913() {
    type Slices<'a> = &'a [(&'a str, &'a [&'a str])];
    let cases: [(Slices, Slices, Slices, Slices); 5] = [
        // Default slices with some groups in common: the others need all of them.
        (
            &[("1", &["1"]), ("2", &["1", "2"])],
            &[("3", &["1"]), ("4", &["1", "2"])],
            &[("1", &[]), ("2", &[])],
            &[("4", &[])],
        ),
        // With none in common.
        (
            &[("1", &["1"]), ("2", &["2"]), ("5", &["1"])],
            &[("3", &["2"]), ("4", &["1"])],
            &[("1", &[]), ("5", &[])],
            &[("4", &[])],
        ),
        // A default slice without a group beside one that has one.
        (
            &[("1", &[]), ("2", &["1"])],
            &[("3", &["1"]), ("4", &["2"])],
            &[("2", &[])],
            &[("3", &[])],
        ),
        // No default slice with a group.
        (
            &[("1", &[]), ("2", &[])],
            &[("3", &["1"])],
            &[("1", &[])],
            &[],
        ),
        // No default slice.
        (&[], &[("3", &["1"]), ("4", &["1"])], &[], &[("3", &[])]),
    ];
    for (defaults, others, told_defaults, told_others) in cases {
        let given = nssai(defaults, others);
        let told = nssai(told_defaults, told_others);
        assert_eq!(nssai_for(None, &given), told, "{given}");
    }
}

#[test]
fn a_change_is_told_as_the_consumer_sees_it_3913() {
    let old = nssai(&[("1", &["1"])], &[("2", &["1"]), ("3", &["2"])]);
    let new = nssai(&[("1", &["1"])], &[("2", &["2"]), ("3", &["2"])]);
    let told = |slices: &[&str]| {
        let slices: Vec<(&str, &[&str])> = slices.iter().map(|s| (*s, &[][..])).collect();
        nssai(&[("1", &[])], &slices)
    };
    let replace = |path: &str, old: &Value, new: &Value| json!({"op": "REPLACE", "path": path, "origValue": old, "newValue": new});
    let one = |change: Value| changes_without_groups(vec![change]);
    assert_eq!(
        one(replace("/nssai", &old, &new)),
        [replace("/nssai", &told(&["2"]), &told(&[]))]
    );
    let whole = |nssai: &Value| json!({"gpsis": ["msisdn-1"], "nssai": nssai});
    assert_eq!(
        one(replace("", &whole(&old), &whole(&new))),
        [replace("", &whole(&told(&["2"])), &whole(&told(&[])))]
    );
    // Only a slice that it does not get, or only the groups, changed: nothing for it.
    let other = nssai(&[("1", &["1"])], &[("2", &["1", "3"])]);
    assert!(one(replace("/nssai", &old, &other)).is_empty());
    assert!(one(replace("", &whole(&old), &whole(&other))).is_empty());
    // The first and the last value.
    let add = |v: &Value| json!({"op": "ADD", "path": "/nssai", "newValue": v});
    let remove = |v: &Value| json!({"op": "REMOVE", "path": "/nssai", "origValue": v});
    assert_eq!(one(add(&old)), [add(&told(&["2"]))]);
    assert_eq!(one(remove(&old)), [remove(&told(&["2"]))]);
    // A part of the slices is not told, and another member is as it is.
    let part = json!({"op": "ADD", "path": "/nssai/singleNssais/1", "newValue": {"sst": 9}});
    assert!(one(part).is_empty());
    let gpsis = replace("/gpsis", &json!(["a"]), &json!(["b"]));
    assert_eq!(one(gpsis.clone()), [gpsis]);
}
