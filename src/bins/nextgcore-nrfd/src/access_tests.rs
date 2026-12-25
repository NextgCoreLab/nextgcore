use super::*;
use serde_json::json;

fn networks(keys: &[&str]) -> Networks {
    keys.iter().map(|k| k.to_string()).collect()
}

fn plmn(mcc: &str, mnc: &str) -> Value {
    json!({"mcc": mcc, "mnc": mnc})
}

fn snpn(nid: &str) -> Value {
    json!({"mcc": "999", "mnc": "70", "nid": nid})
}

/// The NRF of these tests is of the PLMN 999-70.
fn sees(profile: &Value, consumer: &Consumer) -> bool {
    Access::known_to(&networks(&["999-70"]), profile, "AMF", consumer).to_profile()
}

fn claimed(claims: Claims) -> Consumer {
    Consumer::known_to(&networks(&["999-70"]), None, &claims)
}

fn of_plmn(mcc: &str, mnc: &str) -> Consumer {
    let plmns = vec![plmn(mcc, mnc)];
    claimed(Claims {
        plmns,
        ..Default::default()
    })
}

fn of_snpn(nid: &str) -> Consumer {
    let snpns = vec![snpn(nid)];
    claimed(Claims {
        snpns,
        ..Default::default()
    })
}

fn of_slice(slice: Value) -> Consumer {
    let slices = vec![slice];
    claimed(Claims {
        slices,
        ..Default::default()
    })
}

fn of_fqdn(fqdn: &str) -> Consumer {
    let fqdn = Some(fqdn.to_string());
    claimed(Claims {
        fqdn,
        ..Default::default()
    })
}

/// #2709, per attribute: allowed, not allowed, not known, and no list.
#[test]
fn each_list_admits_whom_it_names() {
    let slice = |sd: &str| of_slice(json!({"sst": 1, "sd": sd}));
    let cases = [
        (
            json!({"allowedPlmns": [plmn("001", "01")]}),
            of_plmn("001", "01"),
            of_plmn("001", "02"),
        ),
        (
            json!({"allowedNssais": [{"sst": 1, "sd": "00000A"}]}),
            slice("00000a"),
            slice("00000b"),
        ),
        (
            json!({"allowedNfDomains": ["core\\.example\\.org"]}),
            of_fqdn("amf1.CORE.example.org"),
            of_fqdn("amf1.core.example.org.example.com"),
        ),
    ];
    for (profile, allowed, other) in cases {
        assert!(sees(&profile, &allowed), "{profile}");
        assert!(!sees(&profile, &other), "{profile}");
        assert!(
            !sees(&profile, &Consumer::default()),
            "not known: {profile}"
        );
        for consumer in [&allowed, &other, &Consumer::default()] {
            assert!(sees(&json!({}), consumer), "no list: {consumer:?}");
        }
    }
    // An empty list is none (`minItems: 1`), and what is no list allows nobody.
    for (list, open) in [(json!([]), true), (json!(null), true), (json!("x"), false)] {
        let profile = json!({"allowedNssais": list});
        assert_eq!(sees(&profile, &slice("00000a")), open, "{profile}");
    }
}

/// #2709: the list of the service prevails, for each attribute on its own.
#[test]
fn the_list_of_a_service_prevails_over_that_of_the_profile() {
    let (one, two) = (json!([{"sst": 1}]), json!([{"sst": 2}]));
    let profile = json!({"allowedNssais": one, "allowedNfTypes": ["AMF"]});
    let nrf = Networks::new();
    let consumer = of_slice(json!({"sst": 2}));
    let access = Access::known_to(&nrf, &profile, "AMF", &consumer);
    assert!(!access.to_profile());
    assert!(!access.to_service(&json!({})));
    assert!(access.to_service(&json!({"allowedNssais": two})));
    assert!(!access.to_service(&json!({"allowedNssais": two, "allowedNfTypes": ["SMF"]})));
    let smf = Access::known_to(&nrf, &profile, "SMF", &consumer);
    assert!(!smf.to_service(&json!({"allowedNssais": two})));
}

/// #2709: the producer's own PLMNs are allowed beside `allowedPlmns`; without `plmnList`
/// and `snpnList` its own PLMN is that of the NRF.
#[test]
fn the_plmns_of_the_producer_itself_are_allowed() {
    let allowed = json!([plmn("001", "01")]);
    let own = json!({"plmnList": [plmn("999", "71")], "allowedPlmns": allowed});
    assert!(sees(&own, &of_plmn("999", "71")));
    assert!(!sees(&own, &of_plmn("999", "70")));
    let assumed = json!({"allowedPlmns": allowed});
    assert!(sees(&assumed, &of_plmn("999", "70")));
    let unknown =
        Access::known_to(&Networks::new(), &assumed, "AMF", &of_plmn("999", "70")).to_profile();
    assert!(!unknown, "the PLMN of the NRF is not configured");
}

/// #2709: without `allowedSnpns` an SNPN's consumer sees the producers of its SNPN only.
#[test]
fn an_snpn_is_admitted_by_name_or_as_the_producers_own() {
    let consumer = of_snpn("00000abcdef");
    assert!(!sees(&json!({}), &consumer));
    assert!(!sees(
        &json!({"allowedPlmns": [plmn("999", "70")]}),
        &consumer
    ));
    assert!(sees(&json!({"snpnList": [snpn("00000ABCDEF")]}), &consumer));
    assert!(!sees(
        &json!({"snpnList": [snpn("00000abcde0")]}),
        &consumer
    ));
    let listed = json!({
        "snpnList": [snpn("00000abcdef")], "allowedSnpns": [snpn("00000abcde1")]
    });
    assert!(
        sees(&listed, &consumer),
        "its own is allowed beside the list"
    );
    assert!(sees(&listed, &of_snpn("00000abcde1")));
    assert!(!sees(&listed, &of_snpn("00000abcde2")));
    // The list does not concern a consumer of a PLMN.
    assert!(sees(&listed, &of_plmn("999", "70")));
}

/// #2709: ranges and wildcards of both sides, over the edges of a range.
#[test]
fn slices_are_compared_as_ranges() {
    let range = |start: &str, end: &str| json!({"sst": 1, "sd": start, "sdRanges": [{"start": start, "end": end}]});
    let sd = |sd: &str| json!({"sst": 1, "sd": sd});
    let any = json!({"sst": 1, "sd": "000001", "wildcardSd": true});
    let cases = [
        (range("000010", "000020"), sd("000010"), true),
        (range("000010", "000020"), sd("000020"), true),
        (range("000010", "000020"), sd("00000f"), false),
        (range("000010", "000020"), sd("000021"), false),
        (range("000010", "000020"), range("000020", "000030"), true),
        (range("000010", "000020"), range("000021", "000030"), false),
        (any.clone(), sd("123456"), true),
        (any, json!({"sst": 2}), false),
        (json!({"sst": 1}), sd("FFFFFF"), true),
        (json!({"sst": 1}), sd("000001"), false),
        (sd("zz"), json!({"sst": 1}), false),
    ];
    for (a, b, common) in cases {
        for (allowed, held) in [(&a, &b), (&b, &a)] {
            let profile = json!({"allowedNssais": [{"sst": 9}, allowed]});
            let slices = vec![
                json!({"sst": 7}),
                json!({"sst": 8, "sd": "aaaaaa"}),
                held.clone(),
            ];
            let consumer = claimed(Claims {
                slices,
                ..Default::default()
            });
            assert_eq!(sees(&profile, &consumer), common, "{allowed} for {held}");
        }
    }
    let merged = Slices::of(&[range("000010", "000020"), range("000018", "000030")]);
    assert_eq!(merged.0[&1], vec![(0x10, 0x30)]);
}

/// #2709: what the request says beyond the registered profile does not count.
#[test]
fn a_registered_value_bounds_what_the_request_says() {
    let nrf = networks(&["999-70"]);
    let registered = json!({
        "plmnList": [plmn("999", "70"), plmn("999", "71")],
        "sNssais": [{"sst": 1}, {"sst": 2}],
        "fqdn": "amf1.core.example.org",
    });
    let known = |claims: Claims| Consumer::known_to(&nrf, Some(&registered), &claims);
    let full = known(Claims::default());
    assert_eq!(full.plmns, networks(&["999-70", "999-71"]));
    assert_eq!(full.fqdn.as_deref(), Some("amf1.core.example.org"));

    let narrowed = known(Claims {
        plmns: vec![plmn("999", "71"), plmn("001", "01")],
        slices: vec![json!({"sst": 2}), json!({"sst": 3})],
        fqdn: Some("AMF1.core.example.org".into()),
        ..Default::default()
    });
    assert_eq!(narrowed.plmns, networks(&["999-71"]));
    assert_eq!(narrowed.slices, Slices::of(&[json!({"sst": 2})]));

    let beyond = known(Claims {
        plmns: vec![plmn("001", "01")],
        slices: vec![json!({"sst": 3})],
        fqdn: Some("nef.example.com".into()),
        ..Default::default()
    });
    assert_eq!(beyond, Consumer::default(), "nothing is left");

    // A profile without PLMN is of the PLMN of the NRF; one without slices says nothing
    // of them, so the request counts.
    let bare = json!({});
    let claims = Claims {
        plmns: vec![plmn("001", "01")],
        slices: vec![json!({"sst": 3})],
        ..Default::default()
    };
    let consumer = Consumer::known_to(&nrf, Some(&bare), &claims);
    assert!(consumer.plmns.is_empty());
    assert_eq!(consumer.slices, Slices::of(&[json!({"sst": 3})]));
}

/// #2709: the patterns are for the domains of the NRF's PLMN, match whole names, and are
/// held to the limits of the range patterns.
#[test]
fn domain_patterns_match_whole_names_of_the_nrf_s_plmn() {
    let with = |pattern: &str| json!({"allowedNfDomains": [pattern]});
    let consumer = of_fqdn("amf1.core.example.org");
    for (pattern, matches) in [
        ("^core\\.example\\.org$", true),
        (".+\\.core\\.example\\.org", true),
        ("example\\.org", false),
        ("core", false),
        ("(core", false),
    ] {
        assert_eq!(sees(&with(pattern), &consumer), matches, "{pattern}");
    }
    let foreign = claimed(Claims {
        plmns: vec![plmn("001", "01")],
        fqdn: Some("amf1.core.example.org".into()),
        ..Default::default()
    });
    assert!(!sees(&with(".*"), &foreign));

    let cap = MAX_RANGE_PATTERNS_PER_PROFILE;
    let many = |n: usize| {
        let service = |i: usize| {
            json!({"serviceInstanceId": i.to_string(),
                                        "allowedNfDomains": [".*"]})
        };
        json!({"nfServices": (1..n).map(service).collect::<Vec<_>>(),
               "allowedNfDomains": [".*"]})
    };
    assert!(sees(&many(cap), &consumer));
    assert!(!sees(&many(cap + 1), &consumer));
    for n in [1, cap] {
        assert_eq!(
            domain_pattern_count(&many(n)),
            domain_patterns(&many(n)).len()
        );
    }
    let mapped = json!({"nfServiceList": {"a": with(".*"), "b": with(".*")},
                        "allowedNfDomains": [".*", 5]});
    assert_eq!(domain_pattern_count(&mapped), 3);
    assert_eq!(domain_patterns(&mapped).len(), 3);
    let violation = crate::nnrf_handler::range_pattern_violation;
    assert_eq!(violation(&many(cap)), None);
    let (at, _) = violation(&many(cap + 1)).expect("too many");
    assert_eq!(at, format!("/nfServices/{}/allowedNfDomains/0", cap - 1));
}

/// The consumer of a subscription is stored with it.
#[test]
fn a_consumer_is_the_same_after_a_restart() {
    let consumer = claimed(Claims {
        plmns: vec![plmn("999", "70")],
        snpns: vec![snpn("00000abcdef")],
        slices: vec![json!({"sst": 1, "sd": "000001", "wildcardSd": true})],
        fqdn: Some("amf1.core.example.org".into()),
    });
    let stored = serde_json::to_string(&consumer).unwrap();
    assert_eq!(serde_json::from_str::<Consumer>(&stored).unwrap(), consumer);
}

/// #2709: a token request names networks of the registered profile only, and a profile
/// with neither list is of the PLMN of the NRF.
#[test]
fn a_token_request_cannot_name_another_network() {
    let nrf = networks(&["999-70"]);
    let listed = json!({"plmnList": [plmn("999", "70"), plmn("001", "01")],
                        "snpnList": [snpn("00000abcdef")]});
    let says = |plmns: &[Value], snpns: &[Value]| Claims {
        plmns: plmns.to_vec(),
        snpns: snpns.to_vec(),
        ..Default::default()
    };
    let (own, second, foreign) = (plmn("999", "70"), plmn("001", "01"), plmn("002", "02"));
    let of = |nrf: &Networks, profile: &Value, c: Claims| is_of_networks_with(nrf, profile, &c);
    for (plmns, snpns, holds) in [
        (vec![], vec![], true),
        (vec![own.clone(), second.clone()], vec![], true),
        (vec![own.clone(), foreign.clone()], vec![], false),
        (vec![json!({"mcc": "999"})], vec![], false),
        (vec![], vec![snpn("00000ABCDEF")], true),
        (vec![own.clone()], vec![snpn("00000000001")], false),
    ] {
        let case = format!("{plmns:?} {snpns:?}");
        assert_eq!(of(&nrf, &listed, says(&plmns, &snpns)), holds, "{case}");
    }
    let bare = json!({});
    assert!(of(&nrf, &bare, says(std::slice::from_ref(&own), &[])));
    assert!(!of(&nrf, &bare, says(&[second], &[])));
    // Nothing to verify it against.
    let unknown = Networks::new();
    assert!(!of(&unknown, &bare, says(&[own], &[])));
    assert!(of(&unknown, &bare, says(&[], &[])));
}
