//! Which NFs serve a tracking area (#3514).

use super::*;
use crate::nnrf_handler::{discovery_answer, range_pattern_violation, NfProfile, SubscrCond};
use crate::DiscoveryQuery;
use serde_json::json;

fn plmn() -> Value {
    json!({"mcc": "001", "mnc": "01"})
}

fn tai(tac: &str) -> Value {
    json!({"plmnId": plmn(), "tac": tac})
}

fn range(tacs: Value) -> Value {
    json!({"plmnId": plmn(), "tacRangeList": [tacs]})
}

fn nf(nf_type: &str, extra: Value) -> Value {
    let mut profile = json!({"nfInstanceId": "1", "nfType": nf_type, "nfStatus": "REGISTERED"});
    crate::nnrf_handler::json_merge_patch(&mut profile, &extra);
    profile
}

fn query(nf_type: &str, tai: Value) -> DiscoveryQuery {
    DiscoveryQuery {
        target_nf_type: nf_type.to_string(),
        requester_nf_type: "AMF".to_string(),
        tai: Some(tai),
        ..Default::default()
    }
}

fn found(profile: &Value, query: &DiscoveryQuery) -> bool {
    discovery_answer(profile, "REGISTERED", query).is_some()
}

/// Every type of TS 29.510 §6.1.6.2 whose info has the served TAIs, by its attribute, which
/// can be a map as well.
#[test]
fn a_discovery_finds_only_nfs_that_serve_the_tai() {
    for (nf_type, info) in [
        ("AMF", "amfInfo"),
        ("SMF", "smfInfo"),
        ("UPF", "upfInfo"),
        ("LMF", "lmfInfo"),
        ("NEF", "nefInfo"),
        ("NWDAF", "nwdafInfo"),
        ("MFAF", "mfafInfo"),
        ("DCCF", "dccfInfo"),
        ("NSACF", "nsacfInfo"),
        ("MB_SMF", "mbSmfInfo"),
        ("MB_UPF", "mbUpfInfo"),
        ("AF", "trustAfInfo"),
        ("SMS_IWMSC", "iwmscInfo"),
    ] {
        let of_tac = |tac: &str| query(nf_type, tai(tac));
        let ranges = json!([range(json!({"start": "000001", "end": "000002"}))]);
        let area = json!({"taiRangeList": ranges});
        for extra in [
            json!({info: area}),
            json!({format!("{info}List"): {"a": area}}),
        ] {
            let profile = nf(nf_type, extra);
            assert!(found(&profile, &of_tac("000002")), "{profile}");
            assert!(!found(&profile, &of_tac("000003")), "{profile}");
        }
        for anywhere in [
            json!({}),
            json!({info: {}}),
            json!({info: {"taiList": [], "taiRangeList": []}}),
        ] {
            let profile = nf(nf_type, anywhere);
            assert!(found(&profile, &of_tac("000003")), "{profile}");
        }
    }
    // A type without served TAIs is found for each.
    let pcf = nf("PCF", json!({"pcfInfo": {"taiList": [tai("000001")]}}));
    assert!(found(&pcf, &query("PCF", tai("000002"))));
    // Where an SMF can offload as an I-SMF is not where it serves.
    let smf = nf("SMF", json!({"smfInfo": {"lomTaiList": [tai("000001")]}}));
    assert!(found(&smf, &query("SMF", tai("000002"))));
}

#[test]
fn the_list_and_the_ranges_are_one_area() {
    let info = json!({
        "taiList": [tai("000001")],
        "taiRangeList": [
            {"plmnId": plmn(), "tacRangeList": [
                {"start": "000010", "end": "00001F"},
                {"pattern": "^54E[0-9a-fA-F]{3}$"},
                {"pattern": "^00a[bc]$"},
            ]},
            {"plmnId": {"mcc": "001", "mnc": "02"},
             "tacRangeList": [{"start": "000100", "end": "000100"}]},
        ],
    });
    for tac in [
        "000001", "0001", "000010", "00001f", "0015", "54E000", "54efff", "00AB", "0000ac",
    ] {
        assert!(serves_tai(&info, &tai(tac)), "{tac}");
    }
    for tac in [
        "000002", "00000F", "000020", "54D000", "54F000", "00AD", "000100",
    ] {
        assert!(!serves_tai(&info, &tai(tac)), "{tac}");
    }
}

/// A TAC range that names nothing, or that cannot be read, is no licence to serve.
#[test]
fn a_range_that_cannot_be_evaluated_serves_no_tai() {
    for tacs in [
        json!({}),
        json!({"start": "000001"}),
        json!({"start": "000009", "end": "000001"}),
        json!({"start": "1", "end": "9"}),
        json!({"start": 1, "end": 9}),
        json!({"pattern": "0000"}),
        json!({"pattern": "(?!x)00000."}),
        json!({"pattern": "000001)|(?:"}),
        json!({"pattern": 5}),
    ] {
        let info = json!({"taiRangeList": [range(tacs.clone())]});
        assert!(!serves_tai(&info, &tai("000005")), "{tacs}");
    }
}

#[test]
fn an_snpn_is_not_the_plmn_with_the_same_id() {
    let with_nid = |mut v: Value, nid: &str| {
        v["nid"] = json!(nid);
        v
    };
    let tacs = || range(json!({"start": "000001", "end": "000001"}));
    let (nid, other) = ("0000000000a", "0000000000b");
    for area in [
        json!({"taiList": [with_nid(tai("000001"), nid)]}),
        json!({"taiRangeList": [with_nid(tacs(), nid)]}),
    ] {
        assert!(serves_tai(&area, &with_nid(tai("000001"), "0000000000A")));
        assert!(!serves_tai(&area, &with_nid(tai("000001"), other)));
        assert!(!serves_tai(&area, &tai("000001")));
    }
    for area in [
        json!({"taiList": [tai("000001")]}),
        json!({"taiRangeList": [tacs()]}),
    ] {
        assert!(serves_tai(&area, &tai("000001")));
        assert!(!serves_tai(&area, &with_nid(tai("000001"), nid)));
    }
}

/// The first example of TS 29.510 Table 6.1.6.2.2-1 NOTE 26: "The SMF may be selected for
/// any TAI for DNN Z, but only for TAI List 1 for DNN X and only for TAI List 2 for DNN Y."
#[test]
fn slice_dnn_and_tai_hold_for_the_same_info_object() {
    let info = |sst: u8, dnn: &str| {
        json!({"sNssaiSmfInfoList": [
            {"sNssai": {"sst": sst}, "dnnSmfInfoList": [{"dnn": dnn}]}
        ]})
    };
    let (mut x, mut y, z) = (info(1, "x"), info(2, "y"), info(3, "z"));
    x["taiList"] = json!([tai("000001")]);
    y["taiList"] = json!([tai("000002")]);
    let smf = nf("SMF", json!({"smfInfoList": {"1": x, "2": y, "3": z}}));

    for (sst, dnn, tac, serves) in [
        (None, Some("x"), "000001", true),
        (None, Some("x"), "000002", false),
        (None, Some("y"), "000001", false),
        (None, Some("y"), "000002", true),
        (None, Some("z"), "000009", true),
        (Some(1), None, "000001", true),
        (Some(1), None, "000002", false),
        (Some(3), None, "000002", true),
        (Some(2), Some("y"), "000002", true),
        (Some(1), Some("y"), "000002", false),
        (None, None, "000009", true),
    ] {
        let mut query = query("SMF", tai(tac));
        query.dnn = dnn.map(String::from);
        query.snssais = sst.map(|sst: u8| json!({"sst": sst})).into_iter().collect();
        assert_eq!(found(&smf, &query), serves, "{sst:?} {dnn:?} {tac}");
    }
}

/// An entry can name the DNN list of an entry in another `smfInfo`, one of another area too.
#[test]
fn a_shared_dnn_list_is_read_from_an_info_of_another_area() {
    let smf = nf(
        "SMF",
        json!({"smfInfoList": {
            "1": {"taiList": [tai("000001")], "sNssaiSmfInfoList": [
                {"sNssai": {"sst": 1}, "dnnSmfInfoList": [{"dnn": "ims"}], "dnnSmfInfoListId": 5}
            ]},
            "2": {"taiList": [tai("000002")], "sNssaiSmfInfoList": [
                {"sNssai": {"sst": 1}, "dnnSmfInfoListId": 5}
            ]},
        }}),
    );
    let mut query = query("SMF", tai("000002"));
    query.dnn = Some("ims".to_string());
    assert!(found(&smf, &query));
    query.dnn = Some("internet".to_string());
    assert!(!found(&smf, &query));
}

#[test]
fn the_ml_analytics_are_of_the_info_that_serves_the_tai() {
    let info = |tac: &str, id: &str| json!({"taiList": [tai(tac)], "mlAnalyticsList": [{"mlAnalyticsIds": [id]}]});
    let nwdaf = nf(
        "NWDAF",
        json!({"nwdafInfoList": {
            "a": info("000001", "NF_LOAD"),
            "b": info("000002", "UE_MOBILITY"),
        }}),
    );
    let mut query = query("NWDAF", tai("000001"));
    query.ml_analytics_info_list = vec![json!({"mlAnalyticsIds": ["NF_LOAD"]})];
    assert!(found(&nwdaf, &query));
    query.ml_analytics_info_list = vec![json!({"mlAnalyticsIds": ["UE_MOBILITY"]})];
    assert!(!found(&nwdaf, &query));
}

/// The limit of patterns in a profile holds for the TAC ranges.
#[test]
fn too_many_tac_patterns_are_refused_and_not_evaluated() {
    let with = |n: usize, pattern: &str| {
        let ranges = vec![json!({"pattern": pattern}); n];
        let ranges = json!([{"plmnId": plmn(), "tacRangeList": ranges}]);
        nf(
            "SMF",
            json!({"smfInfoList": {"a/b": {"taiRangeList": ranges}}}),
        )
    };
    let any = "^[0-9a-f]{6}$";
    assert_eq!(range_pattern_violation(&with(64, any)), None);
    assert!(found(&with(64, any), &query("SMF", tai("000001"))));
    let (at, _) = range_pattern_violation(&with(65, any)).expect("65 patterns");
    assert_eq!(
        at,
        "/smfInfoList/a~1b/taiRangeList/0/tacRangeList/64/pattern"
    );
    assert!(!found(&with(65, any), &query("SMF", tai("000001"))));
    let (at, _) = range_pattern_violation(&with(1, &"0".repeat(1000))).expect("a long pattern");
    assert_eq!(
        at,
        "/smfInfoList/a~1b/taiRangeList/0/tacRangeList/0/pattern"
    );
}

#[test]
fn a_tai_has_a_plmn_and_a_tac() {
    let with = |name: &str, value: Value| {
        let mut tai = tai("0000aF");
        tai[name] = value;
        tai
    };
    assert!(is_tai(&tai("0000aF")) && is_tai(&tai("00aF")));
    assert!(is_tai(&with("nid", json!("0000000000a"))));
    assert!(is_tai(&with("plmnId", json!({"mcc": "310", "mnc": "410"}))));
    for wrong in [
        json!(null),
        json!([]),
        json!("000001"),
        json!({"tac": "000001"}),
        json!({"plmnId": plmn()}),
        with("tac", json!("00001")),
        with("tac", json!("00000g")),
        with("tac", json!(1)),
        with("nid", json!("a")),
        with("nid", json!(null)),
        with("plmnId", json!({"mcc": "01", "mnc": "01"})),
        with("plmnId", json!({"mcc": "001", "mnc": "1"})),
        with("plmnId", json!({"mcc": "001"})),
    ] {
        assert!(!is_tai(&wrong), "{wrong}");
    }
}

/// A status subscription for an area finds the NFs that a discovery finds for it.
#[test]
fn a_subscription_condition_reads_the_area_as_a_discovery_does() {
    let area = |tacs: Value| json!({"taiRangeList": [range(tacs)]});
    for (nf_type, condition, info) in [
        ("UPF", "UPF_COND", "upfInfo"),
        ("NWDAF", "NWDAF_COND", "nwdafInfo"),
        ("NEF", "NEF_COND", "nefInfo"),
        ("DCCF", "DCCF_COND", "dccfInfo"),
    ] {
        let wanted = |profile: &Value, area: Value| {
            let mut condition = json!({"conditionType": condition});
            crate::nnrf_handler::json_merge_patch(&mut condition, &area);
            let condition = SubscrCond::from_json(&condition).expect("a condition");
            assert_eq!(condition.unsupported_criterion(), None);
            let profile = NfProfile::from_json(profile).expect("a profile");
            crate::sbi_path::subscr_cond_matches(&condition, &profile)
        };
        let tais = |tac: &str| json!({"taiList": [tai(tac)]});
        let span = |start: &str, end: &str| area(json!({"start": start, "end": end}));

        let by_pattern = nf(
            nf_type,
            json!({info: area(json!({"pattern": "^00000[12]$"}))}),
        );
        assert!(wanted(&by_pattern, tais("000002")));
        assert!(!wanted(&by_pattern, tais("000003")));

        let by_list = nf(nf_type, json!({info: tais("000005")}));
        assert!(wanted(&by_list, span("000001", "000009")));
        assert!(!wanted(&by_list, span("000006", "000009")));

        let by_range = nf(nf_type, json!({info: span("000005", "000007")}));
        assert!(wanted(&by_range, span("000001", "000005")));
        assert!(!wanted(&by_range, span("000008", "000009")));

        let anywhere = nf(nf_type, json!({info: {}}));
        assert!(wanted(&anywhere, tais("000001")));
        assert!(wanted(&anywhere, span("000001", "000002")));
    }
}

/// A condition that would never match is refused, not accepted and then silent.
#[test]
fn a_condition_with_a_tac_pattern_is_not_supported() {
    let bounds = json!({"start": "000001", "end": "000002"});
    for (tacs, criterion) in [
        (json!([bounds]), None),
        (json!([{"pattern": "^00000[12]$"}]), Some("taiRangeList")),
        (
            json!([bounds, {"pattern": "^00000[12]$"}]),
            Some("taiRangeList"),
        ),
        (json!([{"start": "000001"}]), Some("taiRangeList")),
    ] {
        for kind in ["UPF_COND", "NWDAF_COND", "NEF_COND", "DCCF_COND"] {
            let condition = json!({
                "conditionType": kind,
                "taiRangeList": [{"plmnId": plmn(), "tacRangeList": tacs}],
            });
            let condition = SubscrCond::from_json(&condition).expect("a condition");
            let unsupported = condition.unsupported_criterion();
            assert_eq!(unsupported.map(|u| u.criterion), criterion, "{kind} {tacs}");
        }
    }
}

/// #2931: `access-type`. One `SmfInfo` has to support it, with the slice, the DNN and the area.
#[test]
fn a_discovery_finds_only_smfs_that_support_the_access_type_2931() {
    let info = |access: Value, dnn: &str, tac: &str| {
        json!({
            "accessType": access,
            "taiList": [tai(tac)],
            "sNssaiSmfInfoList": [{"sNssai": {"sst": 1}, "dnnSmfInfoList": [{"dnn": dnn}]}],
        })
    };
    let (gpp, non_3gpp) = ("3GPP_ACCESS", "NON_3GPP_ACCESS");
    let asked = |access: &str, dnn: Option<&str>, tac: Option<&str>| DiscoveryQuery {
        target_nf_type: "SMF".to_string(),
        requester_nf_type: "AMF".to_string(),
        access_type: Some(access.to_string()),
        dnn: dnn.map(str::to_string),
        tai: tac.map(tai),
        ..Default::default()
    };
    for (held, serves) in [
        (json!([gpp]), [true, false]),
        (json!([non_3gpp]), [false, true]),
        (json!([gpp, non_3gpp]), [true, true]),
        (json!([]), [true, true]),
        (Value::Null, [true, true]),
    ] {
        let mut info = info(held, "a", "000001");
        if info["accessType"].is_null() {
            info.as_object_mut().unwrap().remove("accessType");
        }
        for extra in [
            json!({"smfInfo": info}),
            json!({"smfInfoList": {"1": info}}),
        ] {
            let smf = nf("SMF", extra);
            let found = [gpp, non_3gpp].map(|a| found(&smf, &asked(a, None, None)));
            assert_eq!(found, serves, "{smf}");
        }
    }
    // An SMF that says nothing of itself, and a type without access types.
    for nf_type in ["SMF", "PCF"] {
        let mut query = asked(non_3gpp, Some("a"), Some("000001"));
        query.target_nf_type = nf_type.to_string();
        assert!(found(&nf(nf_type, json!({})), &query), "{nf_type}");
    }
    let smf = nf(
        "SMF",
        json!({"smfInfoList": {
            "1": info(json!([gpp]), "a", "000001"),
            "2": info(json!([non_3gpp]), "b", "000002"),
        }}),
    );
    for (access, dnn, tac, serves) in [
        (gpp, Some("a"), Some("000001"), true),
        (non_3gpp, Some("b"), Some("000002"), true),
        (gpp, Some("b"), None, false),
        (non_3gpp, Some("a"), None, false),
        (gpp, None, Some("000002"), false),
        (non_3gpp, None, Some("000001"), false),
    ] {
        let query = asked(access, dnn, tac);
        assert_eq!(found(&smf, &query), serves, "{access} {dnn:?} {tac:?}");
    }
}
