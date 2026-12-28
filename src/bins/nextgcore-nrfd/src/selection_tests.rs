//! Which profiles a discovery finds, and what of them it answers.

use super::*;
use crate::nnrf_handler::{discovery_answer, range_pattern_violation, NfProfile};
use crate::DiscoveryQuery;

fn query(nf_type: &str) -> DiscoveryQuery {
    DiscoveryQuery {
        target_nf_type: nf_type.to_string(),
        requester_nf_type: "AMF".to_string(),
        ..Default::default()
    }
}

fn nf(nf_type: &str, extra: Value) -> Value {
    let mut profile = json!({"nfInstanceId": "1", "nfType": nf_type, "nfStatus": "REGISTERED"});
    crate::nnrf_handler::json_merge_patch(&mut profile, &extra);
    profile
}

fn answer(profile: &Value, query: &DiscoveryQuery) -> Option<Value> {
    discovery_answer(profile, "REGISTERED", query)
}

fn found(profile: &Value, query: &DiscoveryQuery) -> bool {
    answer(profile, query).is_some()
}

/// The service instances in an answer, sorted.
fn ids(answer: Option<Value>) -> Vec<String> {
    let answer = answer.expect("found");
    let services = nextgcore_sbi::service_list::services_of(&answer);
    let id = |s: &&Value| s["serviceInstanceId"].as_str().map(str::to_string);
    let mut ids: Vec<String> = services.iter().filter_map(id).collect();
    ids.sort_unstable();
    ids
}

fn service(id: &str, name: &str, extra: Value) -> Value {
    let mut service = json!({"serviceInstanceId": id, "serviceName": name});
    crate::nnrf_handler::json_merge_patch(&mut service, &extra);
    service
}

// #2707 --------------------------------------------------------------------

#[test]
fn a_profile_with_only_the_service_map_is_found_and_authorised() {
    let service = service("s1", "nsmf-pdusession", json!({"allowedNfTypes": ["AMF"]}));
    let profile = nf("SMF", json!({"nfServiceList": {"s1": service}}));
    let mut named = query("SMF");
    named.service_names = vec!["nsmf-pdusession".to_string()];
    assert_eq!(ids(answer(&profile, &named)), ["s1"]);
    named.requester_nf_type = "PCF".to_string();
    assert!(!found(&profile, &named));

    let parsed = NfProfile::from_json(&profile).expect("valid");
    assert_eq!(parsed.service_names(), ["nsmf-pdusession"]);
    let scope = |nf_type: &str| parsed.authorizes_scope(nf_type, "c", "nsmf-pdusession");
    assert_eq!(scope("AMF"), (true, true));
    assert_eq!(scope("PCF"), (true, false));
}

#[test]
fn the_services_come_in_the_form_the_consumer_supports() {
    let s = service("s1", "a", json!({}));
    for registered in [
        json!({"nfServices": [s]}),
        json!({"nfServiceList": {"s1": s}}),
    ] {
        let profile = nf("SMF", registered);
        let mut query = query("SMF");
        let array = answer(&profile, &query).expect("found");
        assert_eq!(array["nfServices"], json!([s]));
        assert!(array.get("nfServiceList").is_none());
        query.service_map = true;
        let map = answer(&profile, &query).expect("found");
        assert_eq!(map["nfServiceList"], json!({"s1": s}));
        assert!(map.get("nfServices").is_none());
    }
}

// #2714 --------------------------------------------------------------------

#[test]
fn only_services_the_requester_may_use_are_answered() {
    let services = json!([
        service("a1", "a", json!({"allowedNfTypes": ["AMF"]})),
        service("a2", "a", json!({"allowedNfTypes": ["NEF"]})),
        service("b1", "b", json!({"allowedNfTypes": ["NEF"]})),
        service("c1", "c", json!({})),
    ]);
    let listed = nf(
        "SMF",
        json!({"allowedNfTypes": ["AMF", "NEF"], "nfServices": services}),
    );
    let mut asked = query("SMF");
    assert_eq!(ids(answer(&listed, &asked)), ["a1", "c1"]);
    asked.service_names = vec!["a".to_string(), "b".to_string()];
    assert_eq!(ids(answer(&listed, &asked)), ["a1"]);
    asked.service_names = vec!["b".to_string()];
    assert!(!found(&listed, &asked));

    // An NF whose services are all closed to the requester is still found by itself.
    let closed = json!({"nfServices": [service("b1", "b", json!({"allowedNfTypes": ["NEF"]}))]});
    let alone = answer(&nf("SMF", closed), &query("SMF")).expect("found");
    assert!(alone.get("nfServices").is_none(), "{alone}");

    let open = json!({"nfServices": [
        service("a", "a", json!({})), service("b", "b", json!({}))
    ]});
    assert_eq!(ids(answer(&nf("SMF", open), &query("SMF"))), ["a", "b"]);
}

// #3619 --------------------------------------------------------------------

#[test]
fn a_network_slice_instance_is_matched_with_the_nsi_list() {
    let asking = |nsis: &[&str]| DiscoveryQuery {
        nsi_list: nsis.iter().map(ToString::to_string).collect(),
        ..query("SMF")
    };
    let of = |list: Value| nf("SMF", json!({ "nsiList": list }));
    let two = of(json!(["nsi-1", "nsi-2"]));
    for (nsis, expected) in [
        (&["nsi-2"][..], true),
        // One of those asked for is enough.
        (&["nsi-9", "nsi-1"], true),
        (&["nsi-9"], false),
        (&["NSI-1"], false),
        (&["nsi"], false),
        // Not asked for.
        (&[], true),
    ] {
        assert_eq!(found(&two, &asking(nsis)), expected, "{nsis:?}");
    }
    // An NF that names none serves any.
    assert!(found(&nf("SMF", json!({})), &asking(&["nsi-9"])));
    assert!(found(&of(json!([])), &asking(&["nsi-9"])));
    // The slice counts beside it.
    let sliced = nf(
        "SMF",
        json!({"nsiList": ["nsi-1"], "sNssais": [{"sst": 1}]}),
    );
    assert!(found(
        &sliced,
        &slices(asking(&["nsi-1"]), json!([{"sst": 1}]))
    ));
    assert!(!found(
        &sliced,
        &slices(asking(&["nsi-1"]), json!([{"sst": 2}]))
    ));
}

// #3008 --------------------------------------------------------------------

/// The five profiles of TS 29.510 §6.1.6.2.81, and one of an NSACF without data.
#[test]
fn an_nsacf_is_found_by_its_nsac_service_area_3008() {
    let [one, two, three] = ["19CDE1", "19CDE2", "19CDE3"].map(|sd| json!({"sst": 255, "sd": sd}));
    let other = json!({"sst": 1});
    let of = |info: Value| json!({"sNssais": [one, two, three], "nsacfInfo": info});
    let areas = json!(["AREA A", "AREA B"]);
    let independent = of(json!({"nsacSaiList": areas}));
    let central = of(json!({"nsacSaiList": ["ENTIRE_PLMN"]}));
    let primary = of(json!({
        "nsacSaiList": ["ENTIRE_PLMN"], "snssaiListForEntirePlmn": [one, two, three],
    }));
    let both = of(json!({"nsacSaiList": areas, "snssaiListForEntirePlmn": [one, two]}));
    let unnamed = of(json!({}));
    let without = json!({});
    // The area, the slices, and which of the NSACFs are found.
    for (area, slices_of_query, expected) in [
        (None, json!([]), [true; 6]),
        (
            Some("AREA A"),
            json!([]),
            [true, false, false, true, true, true],
        ),
        (
            Some("AREA B"),
            json!([three]),
            [true, false, false, true, true, true],
        ),
        (
            Some("AREA C"),
            json!([]),
            [false, false, false, false, true, true],
        ),
        (
            Some("area a"),
            json!([]),
            [false, false, false, false, true, true],
        ),
        (
            Some("AREA A"),
            json!([other]),
            [false, false, false, false, false, true],
        ),
        (
            Some("ENTIRE_PLMN"),
            json!([]),
            [false, true, true, true, false, false],
        ),
        (
            Some("ENTIRE_PLMN"),
            json!([two]),
            [false, true, true, true, false, false],
        ),
        // The fourth is a distributed NSACF for this one.
        (
            Some("ENTIRE_PLMN"),
            json!([three]),
            [false, true, true, false, false, false],
        ),
        (
            Some("ENTIRE_PLMN"),
            json!([three, one]),
            [false, true, true, true, false, false],
        ),
        (Some("ENTIRE_PLMN"), json!([other]), [false; 6]),
    ] {
        let asked = DiscoveryQuery {
            nsac_sai: area.map(String::from),
            ..slices(query("NSACF"), slices_of_query.clone())
        };
        let profiles = [&independent, &central, &primary, &both, &unnamed, &without];
        let answers = profiles.map(|more| found(&nf("NSACF", more.clone()), &asked));
        assert_eq!(answers, expected, "{area:?} {slices_of_query}");
    }

    // A primary NSACF that takes any SD, and one that is primary only for a slice it no longer serves.
    let any_sd =
        json!({"nsacfInfo": {"snssaiListForEntirePlmn": [{"sst": 255, "wildcardSd": true}]}});
    let gone = json!({"sNssais": [one], "nsacfInfo": {"snssaiListForEntirePlmn": [two]}});
    let asked = DiscoveryQuery {
        nsac_sai: Some("ENTIRE_PLMN".to_string()),
        ..slices(query("NSACF"), json!([one, two]))
    };
    assert!(found(&nf("NSACF", any_sd), &asked));
    assert!(!found(&nf("NSACF", gone), &asked));
}

/// One of the `nsacfInfo` objects has to serve the area and the TAI. The parameter is for an NSACF.
#[test]
fn one_nsacf_info_serves_the_area_and_the_tai_3008() {
    let tai = |tac: &str| json!({"plmnId": {"mcc": "001", "mnc": "01"}, "tac": tac});
    let two = nf(
        "NSACF",
        json!({"nsacfInfoList": {
            "1": {"nsacSaiList": ["north"], "taiList": [tai("000001")]},
            "2": {"nsacSaiList": ["south"], "taiList": [tai("000002")]},
        }}),
    );
    let asking = |nf_type: &str, area: &str, tac: Option<&str>| DiscoveryQuery {
        nsac_sai: Some(area.to_string()),
        tai: tac.map(tai),
        ..query(nf_type)
    };
    for (area, tac, expected) in [
        ("south", None, true),
        ("south", Some("000002"), true),
        ("south", Some("000001"), false),
        ("west", None, false),
        ("ENTIRE_PLMN", None, false),
    ] {
        assert_eq!(
            found(&two, &asking("NSACF", area, tac)),
            expected,
            "{area} {tac:?}"
        );
    }
    let smf = nf("SMF", json!({"smfInfo": {}}));
    assert!(found(&smf, &asking("SMF", "ENTIRE_PLMN", None)));
}

// #2708 --------------------------------------------------------------------

fn slices(mut query: DiscoveryQuery, snssais: Value) -> DiscoveryQuery {
    query.snssais = snssais.as_array().expect("a list").clone();
    query
}

#[test]
fn the_slices_of_a_profile_are_matched_per_plmn() {
    let home = json!({"mcc": "001", "mnc": "01"});
    let other = json!({"mcc": "002", "mnc": "02"});
    let profile = nf(
        "SMF",
        json!({
            "sNssais": [{"sst": 9}],
            "perPlmnSnssaiList": [
                {"plmnId": home, "sNssaiList": [{"sst": 1}, {"sst": 2}]},
                {"plmnId": other, "sNssaiList": [{"sst": 3}]},
                {"plmnId": home, "nid": "00000000001", "sNssaiList": [{"sst": 4}]},
            ],
        }),
    );
    let asks = |sst: u64| slices(query("SMF"), json!([{"sst": sst}]));
    assert!(found(&profile, &asks(1)) && found(&profile, &asks(3)));
    assert!(
        !found(&profile, &asks(9)),
        "perPlmnSnssaiList overrides sNssais"
    );
    let at_home = |sst: u64| {
        let mut query = asks(sst);
        query.target_plmn_list = vec![home.clone()];
        query
    };
    assert!(found(&profile, &at_home(1)));
    assert!(!found(&profile, &at_home(3)), "of the other PLMN");
    assert!(!found(&profile, &at_home(4)), "of the SNPN");

    let answered = answer(&profile, &asks(1)).expect("found");
    assert_eq!(
        answered["perPlmnSnssaiList"],
        json!([{"plmnId": home, "sNssaiList": [{"sst": 1}]}])
    );
    assert!(answered.get("sNssais").is_none(), "{answered}");
}

#[test]
fn an_answer_has_only_the_slices_asked_for() {
    let info = json!({"sNssaiSmfInfoList": [
        {"sNssai": {"sst": 1}, "dnnSmfInfoList": [{"dnn": "a"}]},
        {"sNssai": {"sst": 2}, "dnnSmfInfoList": [{"dnn": "a"}]},
    ]});
    let profile = nf(
        "SMF",
        json!({
            "sNssais": [{"sst": 1}, {"sst": 2, "sd": "00000A"}, {"sst": 3}],
            "smfInfo": info,
            "nfServices": [
                service("all", "a", json!({})),
                service("first", "a", json!({"sNssais": [{"sst": 1}]})),
                service("third", "a", json!({"sNssais": [{"sst": 3}, {"sst": 1}]})),
            ],
        }),
    );
    let asked = json!([{"sst": 2, "sd": "00000a"}, {"sst": 3}, {"sst": 7}]);
    let answered = answer(&profile, &slices(query("SMF"), asked)).expect("found");
    assert_eq!(
        answered["sNssais"],
        json!([{"sst": 2, "sd": "00000a"}, {"sst": 3}])
    );
    assert_eq!(answered["smfInfo"], info, "stays whole");
    assert_eq!(answered["nfServices"][1]["sNssais"], json!([{"sst": 3}]));
    assert_eq!(ids(Some(answered)), ["all", "third"]);

    // Only the service lists slices.
    let by_service = nf(
        "SMF",
        json!({"nfServices": [service("s", "a", json!({"sNssais": [{"sst": 1}]}))]}),
    );
    assert!(found(
        &by_service,
        &slices(query("SMF"), json!([{"sst": 1}]))
    ));
    assert!(!found(
        &by_service,
        &slices(query("SMF"), json!([{"sst": 2}]))
    ));
    // A profile without any list serves every slice.
    let any = nf("SMF", json!({}));
    assert_eq!(
        answer(&any, &slices(query("SMF"), json!([{"sst": 2}]))),
        Some(any)
    );
}

#[test]
fn an_sd_range_or_wildcard_covers_an_s_nssai() {
    let range = json!({"sst": 1, "sd": "000010",
                       "sdRanges": [{"start": "000010", "end": "00001F"}]});
    let wildcard = json!({"sst": 1, "sd": "000010", "wildcardSd": true});
    let s = |sst: u64, sd: &str| json!({"sst": sst, "sd": sd});
    assert!(covers(&range, &s(1, "00001a")));
    assert!(!covers(&range, &s(1, "000020")) && !covers(&range, &s(2, "00001a")));
    assert!(!covers(&range, &json!({"sst": 1})));
    assert!(covers(&wildcard, &s(1, "ABCDEF")) && !covers(&wildcard, &s(2, "ABCDEF")));
    assert!(covers(&json!({"sst": 1}), &s(1, "FFFFFF")), "no SD");
    assert!(!covers(&json!({}), &json!({})));

    let profile = nf("SMF", json!({"sNssais": [range]}));
    let answered = answer(&profile, &slices(query("SMF"), json!([s(1, "00001a")])));
    assert_eq!(answered.expect("found")["sNssais"], json!([s(1, "00001a")]));
}

// #2717 --------------------------------------------------------------------

#[test]
fn a_dnn_must_be_served_in_the_slice_asked_for() {
    let item = |sst: u64, dnns: &[&str]| {
        let dnns: Vec<Value> = dnns.iter().map(|d| json!({"dnn": d})).collect();
        json!({"sNssai": {"sst": sst}, "dnnSmfInfoList": dnns})
    };
    let info =
        json!({"sNssaiSmfInfoList": [item(1, &["internet", "ims"]), item(2, &["internet"])]});
    let wild = json!({"sNssaiSmfInfoList": [item(2, &["*"])]});
    let asks = |dnn: Option<&str>, sst: Option<u64>| {
        let mut query = query("SMF");
        query.dnn = dnn.map(String::from);
        query.snssais = sst.map(|sst| json!({"sst": sst})).into_iter().collect();
        query
    };
    for extra in [
        json!({"smfInfo": info}),
        json!({"smfInfoList": {"k": info}}),
    ] {
        let smf = nf("SMF", extra);
        for (dnn, sst, want) in [
            (Some("ims"), Some(1), true),
            (Some("ims"), Some(2), false),
            (Some("internet"), Some(2), true),
            (Some("internet"), Some(3), false),
            (Some("ims"), None, true),
            (Some("other"), None, false),
            (None, Some(2), true),
        ] {
            assert_eq!(found(&smf, &asks(dnn, sst)), want, "{dnn:?} {sst:?} {smf}");
        }
    }
    let both = nf("SMF", json!({"smfInfo": info, "smfInfoList": {"k": wild}}));
    assert!(found(&both, &asks(Some("ims"), Some(2))));
    assert!(found(&nf("SMF", json!({})), &asks(Some("ims"), Some(2))));

    // The profile's own slices count too: this SMF has not slice 1.
    let narrowed = nf("SMF", json!({"sNssais": [{"sst": 2}], "smfInfo": info}));
    let mut either = asks(Some("ims"), None);
    either.snssais = vec![json!({"sst": 1}), json!({"sst": 2})];
    assert!(!found(&narrowed, &either));

    // An entry that names the DNN list of another one.
    let shared = json!({"smfInfo": {"sNssaiSmfInfoList": [
        {"sNssai": {"sst": 1}, "dnnSmfInfoList": [{"dnn": "ims"}], "dnnSmfInfoListId": 5},
        {"sNssai": {"sst": 2}, "dnnSmfInfoListId": 5},
    ]}});
    let shared = nf("SMF", shared);
    assert!(found(&shared, &asks(Some("ims"), Some(2))));
    assert!(!found(&shared, &asks(Some("internet"), Some(2))));
    // The list may be in another entry of the map, before or after.
    let shared = json!({"smfInfoList": {
        "a": {"sNssaiSmfInfoList": [{"sNssai": {"sst": 1}, "dnnSmfInfoListId": 5}]},
        "b": {"sNssaiSmfInfoList": [
            {"sNssai": {"sst": 2}, "dnnSmfInfoList": [{"dnn": "ims"}], "dnnSmfInfoListId": 5},
            {"sNssai": {"sst": 3}, "dnnSmfInfoList": [{"dnn": "iot"}], "dnnSmfInfoListId": 6},
            {"sNssai": {"sst": 4}, "dnnSmfInfoListId": 6},
        ]},
    }});
    let shared = nf("SMF", shared);
    assert!(found(&shared, &asks(Some("ims"), Some(1))));
    assert!(!found(&shared, &asks(Some("iot"), Some(1))));
    assert!(found(&shared, &asks(Some("iot"), Some(4))));
    assert!(!found(&shared, &asks(Some("ims"), Some(4))));

    let upf = json!({"sNssaiUpfInfoList": [
        {"sNssai": {"sst": 1}, "dnnUpfInfoList": [{"dnn": "ims"}]},
    ]});
    let upf = nf("UPF", json!({"upfInfoList": {"k": upf}}));
    let mut query = asks(Some("ims"), Some(1));
    query.target_nf_type = "UPF".to_string();
    assert!(found(&upf, &query));
    query.dnn = Some("internet".to_string());
    assert!(!found(&upf, &query));
}

#[test]
fn the_dnn_list_of_a_bsf_or_pcf_counts_in_each_form() {
    for (nf_type, name) in [("BSF", "bsfInfo"), ("PCF", "pcfInfo")] {
        let info = json!({"dnnList": ["ims"]});
        for extra in [
            json!({name: info}),
            json!({format!("{name}List"): {"k": info}}),
        ] {
            let profile = nf(nf_type, extra);
            let mut query = query(nf_type);
            query.dnn = Some("ims".to_string());
            assert!(found(&profile, &query), "{profile}");
            query.dnn = Some("internet".to_string());
            assert!(!found(&profile, &query), "{profile}");
        }
        let mut query = query(nf_type);
        query.dnn = Some("ims".to_string());
        assert!(found(&nf(nf_type, json!({name: {"groupId": "1"}})), &query));
    }
}

// #2710 --------------------------------------------------------------------

#[test]
fn the_subscriber_data_is_read_for_each_nf_type_and_in_each_form() {
    let range = |start: &str, end: &str| json!([{"start": start, "end": end}]);
    for (nf_type, name, supi, gpsi) in [
        ("UDM", "udmInfo", "supiRanges", "gpsiRanges"),
        ("PCF", "pcfInfo", "supiRanges", "gpsiRanges"),
        ("BSF", "bsfInfo", "supiRanges", "gpsiRanges"),
        ("CHF", "chfInfo", "supiRangeList", "gpsiRangeList"),
    ] {
        let info = json!({
            supi: range("001010000000000", "001010000000999"),
            gpsi: range("14155550100", "14155550199"),
            "groupId": "g1",
        });
        for extra in [
            json!({name: info}),
            json!({format!("{name}List"): {"k": info}}),
        ] {
            let profile = nf(nf_type, extra);
            let asks = |supi: Option<&str>, gpsi: Option<&str>, groups: &[&str]| {
                let mut query = query(nf_type);
                query.supi = supi.map(String::from);
                query.gpsi = gpsi.map(String::from);
                query.group_id_list = groups.iter().map(|g| g.to_string()).collect();
                found(&profile, &query)
            };
            assert!(asks(Some("imsi-001010000000005"), None, &[]), "{profile}");
            assert!(!asks(Some("imsi-001010000001005"), None, &[]), "{profile}");
            assert!(asks(None, Some("msisdn-14155550150"), &[]), "{profile}");
            assert!(!asks(None, Some("msisdn-14155550200"), &[]), "{profile}");
            assert!(asks(None, None, &["g0", "g1"]), "{profile}");
            assert!(!asks(None, None, &["g2"]), "{profile}");
        }
        let mut query = query(nf_type);
        query.supi = Some("imsi-001010000001005".to_string());
        assert!(found(&nf(nf_type, json!({name: {}})), &query), "no ranges");
        assert!(found(&nf(nf_type, json!({})), &query), "no data");
    }
}

#[test]
fn one_entry_must_cover_all_that_is_asked_for() {
    let entry = |supi: &str, group: &str| json!({"supiRanges": [{"start": supi, "end": supi}], "groupId": group});
    let profile = nf(
        "UDM",
        json!({"udmInfoList": {"a": entry("1", "g1"), "b": entry("2", "g2")}}),
    );
    let mut query = query("UDM");
    query.supi = Some("imsi-1".to_string());
    query.group_id_list = vec!["g1".to_string()];
    assert!(found(&profile, &query));
    query.group_id_list = vec!["g2".to_string()];
    assert!(!found(&profile, &query));
}

#[test]
fn the_pattern_limit_holds_over_all_entries() {
    let ranges = |n: usize| json!(vec![json!({"pattern": "^imsi-0"}); n]);
    let with = |b: usize| {
        nf(
            "CHF",
            json!({"chfInfoList": {
                "a/b": {"supiRangeList": ranges(40)},
                "c": {"gpsiRangeList": ranges(b)},
            }}),
        )
    };
    assert_eq!(range_pattern_violation(&with(24)), None);
    let (at, _) = range_pattern_violation(&with(25)).expect("65 patterns");
    assert_eq!(at, "/chfInfoList/c/gpsiRangeList/24/pattern");
    let mut query = query("CHF");
    query.supi = Some("imsi-1".to_string());
    assert!(!found(&with(25), &query), "restored from before the limit");
    let long = nf(
        "CHF",
        json!({"chfInfoList": {"a/b": {"supiRangeList": [
            {"pattern": "0".repeat(1000)}
        ]}}}),
    );
    let (at, _) = range_pattern_violation(&long).expect("a long pattern");
    assert_eq!(at, "/chfInfoList/a~1b/supiRangeList/0/pattern");
}

/// #3599: `data-set`. One that does not say what it has, has everything.
#[test]
fn a_udr_is_found_by_its_data_sets_3599() {
    let udr = |info: Value| nf("UDR", json!({ "udrInfo": info }));
    let subscriptions = udr(json!({"supportedDataSets": ["SUBSCRIPTION"]}));
    let policies = udr(json!({"supportedDataSets": ["POLICY"]}));
    let of_one = udr(json!({"supportedDataSets": ["P_UE"],
        "supiRanges": [{"start": "1", "end": "1"}]}));
    let (group_only, nothing) = (udr(json!({"groupId": "g1"})), nf("UDR", json!({})));
    let all = [subscriptions, policies, of_one, group_only, nothing];
    for (data_set, supi, expected) in [
        (Some("P_UE"), None, [false, true, true, true, true]),
        (
            Some("P_UE"),
            Some("imsi-1"),
            [false, true, true, true, true],
        ),
        (
            Some("P_UE"),
            Some("imsi-2"),
            [false, true, false, true, true],
        ),
        (Some("SUBSCRIPTION"), None, [true, false, false, true, true]),
        (Some("EXPOSURE"), None, [false, false, false, true, true]),
        // As an older consumer asks.
        (None, None, [true; 5]),
    ] {
        let mut query = query("UDR");
        query.data_set = data_set.map(str::to_string);
        query.supi = supi.map(str::to_string);
        let got = all.each_ref().map(|profile| found(profile, &query));
        assert_eq!(got, expected, "{data_set:?} {supi:?}");
    }
    // It says nothing about another NF type.
    let mut udm = query("UDM");
    udm.data_set = Some("P_UE".to_string());
    assert!(found(
        &nf("UDM", json!({"udmInfo": {"groupId": "g1"}})),
        &udm
    ));
}

/// #3511: `served_subscribers` set at one of several UDMs.
#[test]
fn a_udm_without_ranges_serves_everybody_next_to_one_with_ranges_3511() {
    let range = json!([{"start": "001010000000000", "end": "001010000000999"}]);
    let with = nf(
        "UDM",
        json!({"udmInfo": {"supiRanges": range, "routingIndicators": ["12"]}}),
    );
    let without = nf("UDM", json!({}));
    let group_only = nf("UDM", json!({"udmInfo": {"groupId": "g1"}}));
    for (supi, routing_indicator, expected) in [
        (None, None, true),
        (Some("imsi-001010000000999"), None, true),
        (Some("imsi-001010000001000"), None, false),
        (None, Some("12"), true),
        (None, Some("0"), false),
    ] {
        let mut query = query("UDM");
        query.supi = supi.map(str::to_string);
        query.routing_indicator = routing_indicator.map(str::to_string);
        assert_eq!(
            found(&with, &query),
            expected,
            "{supi:?} {routing_indicator:?}"
        );
        assert!(found(&without, &query), "{supi:?} {routing_indicator:?}");
        assert!(found(&group_only, &query), "{supi:?} {routing_indicator:?}");
    }
}
