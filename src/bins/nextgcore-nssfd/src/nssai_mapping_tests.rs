//! #4032: the registration of a UE of another PLMN with `nssf.nssai_mapping[]`.

use serde_json::{json, Value};

use crate::context::{self, nssf_self, PlmnId, SNssai, Tai};
use crate::nssai_mapping::{set, Entry};
use crate::{handle_ns_selection_registration, NsSelectionScenario};

/// The home PLMN of the roamer, and the one that serves it.
const HOME: (&str, &str) = ("001", "01");
const SERVING: (&str, &str) = ("999", "70");

fn plmn(of: (&str, &str)) -> PlmnId {
    PlmnId::new(of.0, of.1)
}

fn entry(home_plmn: Option<(&str, &str)>, serving: u8, home: u8) -> Entry {
    Entry {
        home_plmn: home_plmn.map(plmn),
        serving: SNssai::new(serving, None),
        home: SNssai::new(home, None),
    }
}

/// The answer to `scenario` for a UE of `home`, without a `home-plmn-id` for `None`.
fn ask(scenario: NsSelectionScenario, home: Option<(&str, &str)>, info: &Value) -> (u16, Value) {
    let tai = Tai {
        plmn_id: plmn(SERVING),
        tac: 1,
    };
    let home = home.map(plmn);
    let resp = match scenario {
        NsSelectionScenario::Registration => {
            handle_ns_selection_registration("amf", info, Some(&tai), home.as_ref(), scenario)
        }
        NsSelectionScenario::UeConfigurationUpdate => {
            crate::handle_ns_selection_ue_cu("amf", info, Some(&tai), home.as_ref())
        }
    };
    let body = serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
    (resp.status, body)
}

fn register(home: Option<(&str, &str)>, info: &Value) -> Value {
    let (status, body) = ask(NsSelectionScenario::Registration, home, info);
    assert_eq!(status, 200, "{body}");
    body
}

/// `[SST here, SST at home]` of each slice of a list, 0 for no mapping.
fn slices(list: &Value, name: &str) -> Vec<[u64; 2]> {
    let list = list.as_array().into_iter().flatten();
    list.map(|s| [&s[name], &s["mappedHomeSnssai"]].map(|s| s["sst"].as_u64().unwrap_or(0)))
        .collect()
}

fn allowed(body: &Value) -> Vec<[u64; 2]> {
    let list = &body["allowedNssaiList"][0]["allowedSnssaiList"];
    slices(list, "allowedSnssai")
}

fn configured(body: &Value) -> Vec<[u64; 2]> {
    slices(&body["configuredNssai"], "configuredSnssai")
}

/// The default slice 1 and slice 2 at home, and `more`.
fn subscribed(more: Value) -> Value {
    let mut info = json!({ "subscribedNssai": [
        { "subscribedSnssai": { "sst": 1 }, "defaultIndication": true },
        { "subscribedSnssai": { "sst": 2 }, "defaultIndication": false },
    ] });
    for (name, value) in more.as_object().unwrap() {
        info[name] = value.clone();
    }
    info
}

fn mapping(serving: u8, home: u8) -> Value {
    json!([{ "servingSnssai": { "sst": serving }, "homeSnssai": { "sst": home } }])
}

/// Requested or not, the slices are the ones of this PLMN, with those of the home PLMN.
#[test]
fn a_roamer_gets_its_slices_by_the_configured_mapping_4032() {
    let _guard = context::nssf_test_guard(512);
    set(vec![entry(None, 11, 1), entry(None, 12, 2)]);

    let body = register(Some(HOME), &subscribed(json!({})));
    assert_eq!(allowed(&body), [[11, 1]], "the default one");
    assert_eq!(configured(&body), [[11, 1], [12, 2]]);

    let requested = json!({ "requestedNssai": [{ "sst": 12 }, { "sst": 13 }] });
    let body = register(Some(HOME), &subscribed(requested));
    assert_eq!(allowed(&body), [[12, 2]]);
    assert_eq!(body["rejectedNssaiInPlmn"], json!([{ "sst": 13 }]));

    // Nothing that it requests is subscribed: the default one.
    let requested = json!({ "requestedNssai": [{ "sst": 13 }] });
    let body = register(Some(HOME), &subscribed(requested));
    assert_eq!(allowed(&body), [[11, 1]]);

    let (status, body) = ask(
        NsSelectionScenario::UeConfigurationUpdate,
        Some(HOME),
        &subscribed(json!({})),
    );
    assert_eq!(status, 200);
    assert_eq!(configured(&body), [[11, 1], [12, 2]]);
    assert!(allowed(&body).is_empty());
    set(Vec::new());
}

/// The operator's mapping goes before the one of the request, which counts for the other
/// slices. An S-NSSAI that stands for another slice is not allowed for its own value.
#[test]
fn the_configured_mapping_goes_before_the_one_of_the_request_4032() {
    let _guard = context::nssf_test_guard(512);
    set(vec![entry(None, 11, 3), entry(None, 2, 4)]);

    let ask_for = |sst: u8, home: u8| {
        subscribed(json!({
            "requestedNssai": [{ "sst": sst }], "mappingOfNssai": mapping(sst, home)
        }))
    };
    let body = register(Some(HOME), &ask_for(11, 1));
    assert_eq!(body["rejectedNssaiInPlmn"], json!([{ "sst": 11 }]));
    assert_eq!(allowed(&body), [[1, 0]], "11 is the slice 3 of its home");
    assert_eq!(configured(&body), [[1, 0]], "2 is the slice 4");

    let (_, body) = ask(
        NsSelectionScenario::Registration,
        Some(HOME),
        &subscribed(json!({ "requestedNssai": [{ "sst": 2 }] })),
    );
    assert_eq!(body["rejectedNssaiInPlmn"], json!([{ "sst": 2 }]));

    let body = register(Some(HOME), &ask_for(12, 1));
    assert_eq!(allowed(&body), [[12, 1]], "the operator says nothing of 12");
    assert_eq!(configured(&body), [[12, 1]]);
    set(Vec::new());
}

/// An entry for a home PLMN is for its UEs only, and goes before one for any.
#[test]
fn an_entry_can_be_for_one_home_plmn_4032() {
    let _guard = context::nssf_test_guard(512);
    set(vec![
        entry(None, 11, 1),
        entry(Some(HOME), 21, 1),
        entry(Some(HOME), 11, 5),
    ]);
    let info = subscribed(json!({}));
    assert_eq!(allowed(&register(Some(HOME), &info)), [[21, 1]]);
    assert_eq!(allowed(&register(Some(("001", "02")), &info)), [[11, 1]]);

    // The other two scenarios that read the table.
    let of = |home: Option<(&str, &str)>| {
        let home = home.map(plmn);
        let raw = r#"[{"sst":11}]"#;
        let resp = crate::handle_ns_selection_pdn_connection("smf", raw, home.as_ref());
        let body: Value = serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        body["mappingOfNssai"][0]["homeSnssai"]["sst"].clone()
    };
    assert_eq!((of(Some(HOME)), of(None)), (json!(5), json!(1)));
    let retrieval = json!({ "requestMapping": true, "sNssaiForMapping": [{ "sst": 1 }] });
    assert_eq!(allowed(&register(Some(HOME), &retrieval)), [[21, 1]]);
    assert_eq!(allowed(&register(None, &retrieval)), [[11, 1]]);
    set(Vec::new());
}

/// Nothing changes for a UE at home, and without a mapping.
#[test]
fn a_ue_at_home_is_not_mapped_4032() {
    let _guard = context::nssf_test_guard(512);
    let info = subscribed(json!({ "requestedNssai": [{ "sst": 2 }] }));
    set(vec![entry(None, 11, 1), entry(None, 2, 7)]);
    let at_home = [None, Some(SERVING)].map(|home| register(home, &info));
    set(Vec::new());
    for body in at_home.iter().chain([&register(Some(HOME), &info)]) {
        assert_eq!(allowed(body), [[2, 0]]);
        assert_eq!(configured(body), [[1, 0], [2, 0]]);
    }
}

/// What is closed for the home PLMN, or not of this PLMN, is so by its S-NSSAI here. The
/// groups are those of the subscription.
#[test]
fn restrictions_and_groups_of_a_mapped_slice_4032() {
    let _guard = context::nssf_test_guard(512);
    set(vec![
        entry(None, 11, 1),
        entry(None, 12, 2),
        entry(None, 1, 2),
    ]);
    let mut info = subscribed(json!({}));
    info["subscribedNssai"][0]["subscribedNsSrgList"] = json!(["a"]);
    info["subscribedNssai"][1]["subscribedNsSrgList"] = json!(["b"]);
    let body = register(Some(HOME), &info);
    assert_eq!(allowed(&body), [[11, 1]]);
    assert_eq!(configured(&body), [[11, 1]], "2 is in another group");

    let info = subscribed(json!({ "requestedNssai": [{ "sst": 11 }, { "sst": 12 }] }));
    let restrict = |list: Vec<SNssai>| {
        let ctx = nssf_self();
        let ctx = ctx.read().unwrap();
        ctx.set_plmn_snssai_restrictions(&plmn(HOME), list);
    };
    restrict(vec![SNssai::new(11, None)]);
    let body = register(Some(HOME), &info);
    assert_eq!(allowed(&body), [[12, 2]]);
    assert_eq!(configured(&body), [[12, 2], [1, 2]]);
    restrict(Vec::new());
    set(Vec::new());
}

/// The table of the configuration file. A `home_plmn` that is none fails the start.
#[test]
fn the_home_plmn_of_an_entry_is_read_4032() {
    let read = |yaml: &str| {
        let list: Vec<crate::NssaiMappingYaml> = serde_yaml::from_str(yaml).unwrap();
        crate::nssai_mapping_from_yaml(&list)
    };
    let yaml = r#"[{serving: {sst: 11}, home: {sst: 1}},
        {home_plmn: {mcc: "001", mnc: "01"}, serving: {sst: 21}, home: {sst: 1}}]"#;
    assert_eq!(
        read(yaml).unwrap(),
        [entry(None, 11, 1), entry(Some(HOME), 21, 1)]
    );
    let error = read("[{home_plmn: {mcc: 1, mnc: 1}, serving: {sst: 1}, home: {sst: 1}}]");
    assert!(error
        .unwrap_err()
        .contains("nssf.nssai_mapping[0].home_plmn.mcc"));
}
