//! Which MB-SMF has an MBS session (#3629).

use super::*;
use crate::nnrf_handler::{discovery_answer, DiscoveryQuery};
use serde_json::json;

fn tmgi(service: &str) -> Value {
    json!({ "tmgi": { "mbsServiceId": service, "plmnId": { "mcc": "001", "mnc": "01" } } })
}

fn ssm(source: &str, destination: &str) -> Value {
    let address = |a: &str| match a.contains(':') {
        true => json!({ "ipv6Addr": a }),
        false => json!({ "ipv4Addr": a }),
    };
    json!({ "ssm": { "sourceIpAddr": address(source), "destIpAddr": address(destination) } })
}

fn tai(tac: &str) -> Value {
    json!({ "plmnId": { "mcc": "001", "mnc": "01" }, "tac": tac })
}

fn asked(sessions: Value, area: Option<&str>) -> MbsQuery {
    let sessions = sessions.to_string();
    let query = MbsQuery::of(|name| match name {
        "mbs-session-id-list" => Some(&sessions),
        "area-session-id" => area,
        _ => None,
    });
    query.expect("valid parameters")
}

fn found(nf_type: &str, more: Value, mbs: MbsQuery, tai: Option<Value>) -> bool {
    let mut profile = json!({ "nfInstanceId": "1", "nfType": nf_type, "nfStatus": "REGISTERED" });
    crate::nnrf_handler::json_merge_patch(&mut profile, &more);
    let query = DiscoveryQuery {
        target_nf_type: nf_type.to_string(),
        requester_nf_type: "SMF".to_string(),
        tai,
        mbs,
        ..Default::default()
    };
    discovery_answer(&profile, "REGISTERED", &query).is_some()
}

/// An MB-SMF in TAC 1 with a TMGI range and four listed sessions: one without an area, one
/// with one in TAC 1 or 2, one by its cells, and one by its SSM.
fn info() -> Value {
    let mut both = tmgi("0000a4");
    both["ssm"] = ssm("192.0.2.1", "232.0.0.1")["ssm"].clone();
    let cells = json!({ "ncgiList": [{ "tai": tai("000003"), "cellList": [] }] });
    json!({
        "taiList": [tai("000001")],
        "tmgiRangeList": { "1": {
            "mbsServiceIdStart": "000010", "mbsServiceIdEnd": "00001F",
            "plmnId": { "mcc": "001", "mnc": "01" },
        } },
        "mbsSessionList": {
            "a": { "mbsSessionId": tmgi("0000a1") },
            "b": { "mbsSessionId": tmgi("0000A2"), "mbsAreaSessions": {
                "1": { "areaSessionId": 1, "mbsServiceArea": { "taiList": [tai("000001")] } },
                "2": { "areaSessionId": 2, "mbsServiceArea": { "taiList": [tai("000002")] } },
            } },
            "c": { "mbsSessionId": tmgi("0000a3"), "mbsAreaSessions": {
                "7": { "areaSessionId": 7, "mbsServiceArea": cells },
            } },
            "d": { "mbsSessionId": both },
        },
    })
}

#[test]
fn an_mb_smf_is_found_by_its_ranges_and_its_sessions_3629() {
    let mut in_snpn = tmgi("000010");
    in_snpn["nid"] = "00000000001".into();
    let mut other_plmn = tmgi("000010");
    other_plmn["tmgi"]["plmnId"]["mnc"] = "02".into();
    let mut other_ssm = tmgi("0000a4");
    other_ssm["ssm"] = ssm("192.0.2.9", "232.0.0.1")["ssm"].clone();
    // The session, and in which of the TACs 1, 2 and 3 it is served.
    for (id, served) in [
        (tmgi("000010"), [true, false, false]),
        (tmgi("00001f"), [true, false, false]),
        (tmgi("00000f"), [false; 3]),
        (tmgi("000020"), [false; 3]),
        (in_snpn, [false; 3]),
        (other_plmn, [false; 3]),
        (tmgi("0000A1"), [true, false, false]),
        // In its own area, whatever the MB-SMF serves beside it.
        (tmgi("0000a2"), [true, true, false]),
        (tmgi("0000a3"), [false, false, true]),
        (ssm("192.0.2.1", "232.0.0.1"), [true, false, false]),
        (other_ssm, [true, false, false]),
        (ssm("232.0.0.1", "192.0.2.1"), [false; 3]),
        (ssm("2001:db8::1", "ff3e::1"), [false; 3]),
    ] {
        for more in [
            json!({ "mbSmfInfo": info() }),
            json!({ "mbSmfInfoList": { "1": {}, "2": info() } }),
        ] {
            let of = |tai| found("MB_SMF", more.clone(), asked(json!([id]), None), tai);
            assert_eq!(of(None), served.contains(&true), "{id}");
            let tacs = ["000001", "000002", "000003"];
            assert_eq!(tacs.map(|tac| of(Some(tai(tac)))), served, "{id}");
        }
    }
    let of = |ids: Value| {
        found(
            "MB_SMF",
            json!({ "mbSmfInfo": info() }),
            asked(ids, None),
            None,
        )
    };
    assert!(of(json!([tmgi("ffffff"), tmgi("000010")])), "one of them");
    // Without data it has no session. Other types have none to have.
    let ids = || asked(json!([tmgi("000010")]), None);
    assert!(!found("MB_SMF", json!({}), ids(), None));
    assert!(!found("MB_SMF", json!({ "mbSmfInfo": {} }), ids(), None));
    assert!(found("MB_SMF", json!({}), MbsQuery::default(), None));
    assert!(found("SMF", json!({}), ids(), None));
}

#[test]
fn an_area_session_is_one_of_a_listed_session_3629() {
    for (service, area, served) in [
        ("0000a2", "1", [true, true, false]),
        ("0000a2", "2", [true, false, true]),
        ("0000a2", "3", [false; 3]),
        // No area sessions, and a session that is only in the range.
        ("0000a1", "1", [false; 3]),
        ("000010", "1", [false; 3]),
    ] {
        let of = |tai| {
            let mbs = asked(json!([tmgi(service)]), Some(area));
            found("MB_SMF", json!({ "mbSmfInfo": info() }), mbs, tai)
        };
        let answers = [None, Some(tai("000001")), Some(tai("000002"))].map(of);
        assert_eq!(answers, served, "{service} {area}");
    }
}

#[test]
fn an_mb_upf_is_found_by_the_area_of_the_mb_smf_3629() {
    let of = |nf_type, more: Value| {
        let mbs = MbsQuery::of(|name| (name == "mbsmf-serving-area").then_some("north"));
        found(nf_type, more, mbs.unwrap(), None)
    };
    let serving = |areas: &[&str]| json!({ "mbUpfInfo": { "mbSmfServingArea": areas } });
    assert!(of("MB_UPF", serving(&["south", "north"])));
    assert!(!of("MB_UPF", serving(&["south"])));
    assert!(of("MB_UPF", json!({ "mbUpfInfo": {} })));
    assert!(of("MB_UPF", json!({})));
    assert!(of("MB_SMF", json!({})));
}

#[test]
fn parameters_that_are_not_valid_are_refused_3629() {
    let mut bad_nid = tmgi("000010");
    bad_nid["nid"] = "1".into();
    let mut with_bad_ssm = tmgi("000010");
    with_bad_ssm["ssm"] = json!({ "sourceIpAddr": { "ipv4Addr": "192.0.2.1" } });
    for sessions in [
        json!([]),
        json!({}),
        json!([{}]),
        json!(["000010"]),
        tmgi("000010"),
        json!([tmgi("000010"), tmgi("10")]),
        json!([tmgi("00001g")]),
        json!([{ "tmgi": { "mbsServiceId": "000010" } }]),
        json!([bad_nid]),
        json!([with_bad_ssm]),
        json!([ssm("192.0.2.1", "multicast")]),
    ] {
        let raw = sessions.to_string();
        let read = MbsQuery::of(|name| (name == "mbs-session-id-list").then_some(&raw));
        assert!(read.is_err(), "{raw}");
    }
    let one = json!([tmgi("000010")]).to_string();
    let two = json!([tmgi("000010"), tmgi("000011")]).to_string();
    for (sessions, area, is_valid) in [
        (Some(&one), "0", true),
        (Some(&one), "65535", true),
        (Some(&one), "65536", false),
        (Some(&one), "", false),
        (Some(&two), "1", false),
        (None, "1", false),
    ] {
        let read = MbsQuery::of(|name| match name {
            "mbs-session-id-list" => sessions.map(String::as_str),
            "area-session-id" => Some(area),
            _ => None,
        });
        assert_eq!(read.is_ok(), is_valid, "{sessions:?} {area}");
    }
}
