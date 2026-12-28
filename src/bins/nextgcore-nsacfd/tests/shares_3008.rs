//! #3008: several NSACF processes share the limit of a slice (TS 23.502 §4.2.11.2a and
//! §4.2.11.4a). Between a distributed one and its primary there is a [`Link`], which records the
//! messages and can hold back an answer.

#[path = "shares_3008/peers.rs"]
mod peers;

use std::time::{Duration, Instant};

use peers::{discovery_nrf, failed_start, slice, Link, Nsacf, NOWHERE};
use serde_json::{json, Value};

const A: &str = "aaaaaaaa-3008-4000-8000-00000000000a";
const B: &str = "aaaaaaaa-3008-4000-8000-00000000000b";
const P: &str = "aaaaaaaa-3008-4000-8000-0000000000f0";
const ADMITTED: u16 = 204;
const REFUSED: u16 = 403;

fn primary(ues: u64, sessions: u64, step: u64) -> String {
    slice(&format!(
        "role: primary, max_ues: {ues}, max_pdu_sessions: {sessions}, grant_step: {step}, \
         reserved_ues: 0"
    ))
}

fn distributed(link: &Link) -> String {
    slice(&format!(
        "role: distributed, primary_uri: 'http://127.0.0.1:{}'",
        link.port()
    ))
}

/// How many of the UEs `from..` are admitted until the first refusal.
async fn fill(nsacf: &Nsacf, name: &str, from: usize) -> usize {
    for n in from..from + 100 {
        if nsacf.ue("INCREASE", &format!("{name}{n}")).await.0 == REFUSED {
            return n - from;
        }
    }
    panic!("no limit");
}

fn limits(link: &Link) -> Vec<Value> {
    let of = |answer: Value| answer["ueAdmissionList"][0]["maxNumUes"].clone();
    link.answers().into_iter().map(of).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn two_areas_and_the_primary_keep_the_total_3008() {
    let p = Nsacf::start("total-p", P, &primary(10, 0, 3)).await;
    let (link_a, link_b) = (Link::to(&p).await, Link::to(&p).await);
    let a = Nsacf::start("total-a", A, &distributed(&link_a)).await;
    let b = Nsacf::start("total-b", B, &distributed(&link_b)).await;
    assert!(link_a.requests().is_empty(), "nothing before the first UE");

    assert_eq!(p.ue("INCREASE", "p1").await.0, ADMITTED);
    for n in 0..3 {
        assert_eq!(a.ue("INCREASE", &format!("a{n}")).await.0, ADMITTED);
    }
    assert_eq!(limits(&link_a), [3], "one request for three UEs");
    assert_eq!(b.ue("INCREASE", "b0").await.0, ADMITTED);
    // Of ten there are one, three and three given: a gets the last three.
    assert_eq!(fill(&a, "more", 0).await, 3);
    assert_eq!(limits(&link_a)[..2], [json!(3), json!(6)]);
    assert_eq!(fill(&b, "more", 0).await, 2, "the share of b is its own");
    let (status, body) = p.ue("INCREASE", "p2").await;
    assert_eq!(
        (status, &body["cause"]),
        (REFUSED, &json!("ALL_SLICE_FAILED"))
    );

    // A UE that is here already, or leaves, needs no primary NSACF.
    let asked = link_a.requests().len();
    assert_eq!(a.ue("INCREASE", "a0").await.0, ADMITTED);
    assert_eq!(a.ue("DECREASE", "a0").await.0, ADMITTED);
    assert_eq!(a.ue("INCREASE", "another").await.0, ADMITTED);
    assert_eq!(link_a.requests().len(), asked);
    // And at the primary the UE that leaves makes room for one step more.
    assert_eq!(p.ue("DECREASE", "p1").await.0, ADMITTED);
    assert_eq!(fill(&b, "last", 0).await, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn ues_that_come_together_keep_the_total_and_ask_once_3008() {
    let p = Nsacf::start("burst-p", P, &primary(30, 0, 20)).await;
    let (link_a, link_b) = (Link::to(&p).await, Link::to(&p).await);
    let a = Nsacf::start("burst-a", A, &distributed(&link_a)).await;
    let b = Nsacf::start("burst-b", B, &distributed(&link_b)).await;
    let burst = |nsacf: &Nsacf, name: &str| {
        let ues: Vec<_> = (0..40)
            .map(|n| tokio::spawn(nsacf.request("INCREASE", &format!("{name}{n}"))))
            .collect();
        async move {
            let mut admitted = 0;
            for ue in ues {
                admitted += usize::from(ue.await.unwrap().0 == ADMITTED);
            }
            admitted
        }
    };
    let (of_a, of_b, of_p) = tokio::join!(burst(&a, "a"), burst(&b, "b"), burst(&p, "p"));
    assert!(of_a + of_b + of_p <= 30, "{of_a} + {of_b} + {of_p}");
    let left = fill(&a, "a-", 0).await + fill(&b, "b-", 0).await + fill(&p, "p-", 0).await;
    assert_eq!(of_a + of_b + of_p + left, 30);
    for link in [&link_a, &link_b] {
        let asked = link.requests().len();
        assert!(asked < 20, "{asked} requests for 40 UEs");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn without_the_primary_the_share_stays_3008() {
    let p = Nsacf::start("away-p", P, &primary(10, 0, 3)).await;
    let link = Link::to(&p).await;
    let a = Nsacf::start("away-a", A, &distributed(&link)).await;
    assert_eq!(a.ue("INCREASE", "a0").await.0, ADMITTED);
    // It takes the request and never answers.
    link.hold(Duration::from_secs(60));
    let started = Instant::now();
    assert_eq!(a.ue("INCREASE", "a1").await.0, ADMITTED);
    assert_eq!(a.ue("INCREASE", "a2").await.0, ADMITTED);
    assert_eq!(link.requests().len(), 1, "below the limit nobody waits");
    let below = started.elapsed();

    let started = Instant::now();
    let refused: Vec<_> = (0..20)
        .map(|n| tokio::spawn(a.request("INCREASE", &format!("late{n}"))))
        .collect();
    for ue in refused {
        assert_eq!(ue.await.unwrap().0, REFUSED);
    }
    let waited = started.elapsed();
    assert!(waited >= Duration::from_millis(900), "{waited:?}");
    // All together, and not one after the other.
    assert!(
        waited < Duration::from_secs(8),
        "{waited:?}, below the limit {below:?}"
    );

    // The last of them asked for itself when the first request was lost. That is over after a
    // second too, and must not see the link as it is from here.
    tokio::time::sleep(Duration::from_millis(1200)).await;
    // Each of these is a request of its own.
    link.hold(Duration::ZERO);
    link.lead_to_nothing();
    assert_eq!(a.ue("INCREASE", "a3").await.0, REFUSED);
    assert_eq!(a.ue("INCREASE", "a3").await.0, REFUSED);
    link.lead_to(&p);
    assert_eq!(a.ue("INCREASE", "a3").await.0, ADMITTED, "it is back");
    let log = a.log();
    for (line, times) in [("No help from the primary", 1), ("answers again", 1)] {
        assert_eq!(log.matches(line).count(), times, "{line} in {log}");
    }
}

/// After a restart it would be given again: so the answer waits for the file.
#[tokio::test(flavor = "multi_thread")]
async fn no_share_that_is_not_in_the_state_file_is_answered_3008() {
    let p = Nsacf::start("file-p", P, &primary(10, 0, 5)).await;
    let link = Link::to(&p).await;
    let a = Nsacf::start("file-a", A, &distributed(&link)).await;
    p.without_directory(async {
        assert_eq!(a.ue("INCREASE", "a0").await.0, REFUSED);
        assert_eq!(link.answers()[0]["cause"], "SYSTEM_FAILURE");
    })
    .await;
    assert_eq!(a.ue("INCREASE", "a0").await.0, ADMITTED);
    assert_eq!(limits(&link)[1..], [json!(5)], "and it is given once");
}

/// The first answer is lost, and the next request is of another UE.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_after_a_lost_answer_counts_once_3008() {
    let p = Nsacf::start("lost-p", P, &primary(10, 0, 5)).await;
    let (link_a, link_b) = (Link::to(&p).await, Link::to(&p).await);
    let a = Nsacf::start("lost-a", A, &distributed(&link_a)).await;
    let b = Nsacf::start("lost-b", B, &distributed(&link_b)).await;
    link_a.hold(Duration::from_secs(60));
    assert_eq!(a.ue("INCREASE", "a0").await.0, REFUSED);
    link_a.hold(Duration::ZERO);
    assert_eq!(a.ue("INCREASE", "a1").await.0, ADMITTED);
    assert_eq!(limits(&link_a), [5, 5], "the primary NSACF gave it once");
    assert_eq!(fill(&b, "b", 0).await, 5, "the rest is there for others");
    assert_eq!(fill(&a, "a-", 0).await, 4);
}

/// It came while the request of another UE waited for an answer that is lost.
#[tokio::test(flavor = "multi_thread")]
async fn a_ue_asks_itself_when_the_request_before_is_lost_3008() {
    let p = Nsacf::start("joined-p", P, &primary(10, 0, 5)).await;
    let link = Link::to(&p).await;
    let a = Nsacf::start("joined-a", A, &distributed(&link)).await;
    link.hold(Duration::from_secs(60));
    let first = tokio::spawn(a.request("INCREASE", "a0"));
    link.answered(1).await;
    link.hold(Duration::ZERO);
    // The first request has a second for its answer, and this UE half of its own after that.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(a.ue("INCREASE", "a1").await.0, ADMITTED);
    assert_eq!(first.await.unwrap().0, REFUSED);
    assert_eq!(limits(&link), [5, 5]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_distributed_nsacf_without_its_state_gets_its_share_again_3008() {
    let p = Nsacf::start("again-p", P, &primary(10, 0, 2)).await;
    let (link_a, link_b) = (Link::to(&p).await, Link::to(&p).await);
    let a = Nsacf::start("again-a", A, &distributed(&link_a)).await;
    let b = Nsacf::start("again-b", B, &distributed(&link_b)).await;
    for n in 0..5 {
        assert_eq!(a.ue("INCREASE", &format!("a{n}")).await.0, ADMITTED);
    }
    let a = a.restart_without_state().await;
    assert_eq!(a.ue("INCREASE", "new").await.0, ADMITTED);
    assert_eq!(
        limits(&link_a),
        [2, 4, 6, 6],
        "all of it, and nothing on top"
    );
    assert_eq!(fill(&b, "b", 0).await, 4);
    assert_eq!(fill(&a, "a-", 0).await, 5);
}

#[tokio::test(flavor = "multi_thread")]
async fn both_keep_the_shares_over_a_restart_3008() {
    let p = Nsacf::start("restart-p", P, &primary(10, 0, 5)).await;
    let (link_a, link_b) = (Link::to(&p).await, Link::to(&p).await);
    let a = Nsacf::start("restart-a", A, &distributed(&link_a)).await;
    let b = Nsacf::start("restart-b", B, &distributed(&link_b)).await;
    assert_eq!(fill(&a, "a", 0).await, 10);
    // Killed right after the answer: the ledger was in the file before.
    let p = p.restart().await;
    link_a.lead_to(&p);
    link_b.lead_to(&p);
    assert_eq!(b.ue("INCREASE", "b0").await.0, REFUSED, "a has it all");

    a.written("a9").await;
    let a = a.restart().await;
    link_a.hold(Duration::from_secs(60));
    assert_eq!(a.ue("DECREASE", "a3").await.0, ADMITTED);
    assert_eq!(
        a.ue("INCREASE", "new").await.0,
        ADMITTED,
        "from its own state"
    );
    assert_eq!(a.ue("INCREASE", "one-more").await.0, REFUSED);
}

#[tokio::test(flavor = "multi_thread")]
async fn pdu_sessions_have_shares_of_their_own_3008() {
    let p = Nsacf::start("pdu-p", P, &primary(1, 3, 2)).await;
    let link = Link::to(&p).await;
    let a = Nsacf::start("pdu-a", A, &distributed(&link)).await;
    assert_eq!(a.ue("INCREASE", "a0").await.0, ADMITTED);
    let mut admitted = 0;
    while a.session("INCREASE", "a0", admitted + 1).await.0 == ADMITTED {
        admitted += 1;
    }
    assert_eq!(admitted, 3);
    let (path, _, body) = link.requests()[1].clone();
    assert_eq!(path, "/nnsacf-nsac/v1/slices/pdus");
    let expected = json!({
        "nfId": A,
        "supportedFeatures": "1",
        "pduACRequestInfo": [{
            "supi": "a0",
            "anType": "3GPP_ACCESS",
            "pduSessionId": 1,
            "acuOperationList": [
                { "updateFlag": "INCREASE", "snssai": { "sst": 1 }, "localMaxNumber": 0 }
            ],
        }],
    });
    assert_eq!(body, expected);
    let expected = json!({
        "supportedFeatures": "1",
        "pduAdmissionList": [{ "snssai": { "sst": 1 }, "maxNumPdus": 2 }],
    });
    assert_eq!(link.answers()[1], expected);
}

/// Only 3GPP access is counted: a move to it is an admission (#3004).
#[tokio::test(flavor = "multi_thread")]
async fn an_update_that_is_an_admission_asks_too_3008() {
    let p = Nsacf::start("update-p", P, &primary(1, 1, 1)).await;
    let link = Link::to(&p).await;
    let access = distributed(&link).replace(" }", ", access_types: [3GPP_ACCESS] }");
    let a = Nsacf::start("update-a", A, &access).await;
    assert_eq!(a.ue("UPDATE", "a0").await.0, ADMITTED);
    assert_eq!(a.ue("UPDATE", "a1").await.0, REFUSED);
    assert_eq!(a.session("UPDATE", "a0", 1).await.0, ADMITTED);
    assert_eq!(a.session("UPDATE", "a0", 2).await.0, REFUSED);
    assert_eq!(link.requests().len(), 4);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_request_has_the_ue_and_not_what_is_of_the_amf_3008() {
    let p = Nsacf::start("bytes-p", P, &primary(9, 0, 2)).await;
    let link = Link::to(&p).await;
    let a = Nsacf::start("bytes-a", A, &distributed(&link)).await;
    let body = json!({
        "nfId": "aaaaaaaa-3008-4000-8000-0000000000a1",
        "eacNotificationUri": NOWHERE,
        "ueACRequestInfo": [{
            "supi": "imsi-1",
            "anType": "3GPP_ACCESS",
            "additionalAnType": "NON_3GPP_ACCESS",
            "plmnId": { "mcc": "001", "mnc": "01" },
            "acuOperationList": [
                { "updateFlag": "INCREASE", "snssai": { "sst": 7 } },
                {
                    "updateFlag": "INCREASE",
                    "snssai": { "sst": 1, "sd": "00000a" },
                    // Prohibited (TS 29.536 Table 6.1.6.2.5-1), and not passed on.
                    "ueRegInd": false,
                },
            ],
        }],
    });
    let (status, answer) = a.post("/nnsacf-nsac/v1/slices/ues", &body).await;
    assert_eq!(status, 200, "one of the two slices is not known");
    let failure = json!({ "snssai": { "sst": 7 }, "reason": "SLICE_NOT_FOUND" });
    assert_eq!(answer["acuFailureList"], json!({ "imsi-1": [failure] }));

    let (path, agent, body) = link.requests()[0].clone();
    assert_eq!(path, "/nnsacf-nsac/v1/slices/ues");
    assert_eq!(agent, format!("NSACF-{A}"));
    let expected = json!({
        "nfId": A,
        "supportedFeatures": "1",
        "ueACRequestInfo": [{
            "supi": "imsi-1",
            "anType": "3GPP_ACCESS",
            "additionalAnType": "NON_3GPP_ACCESS",
            "plmnId": { "mcc": "001", "mnc": "01" },
            // The S-NSSAI of the limit, not the one with the SD.
            "acuOperationList": [
                { "updateFlag": "INCREASE", "snssai": { "sst": 1 }, "localMaxNumber": 0 }
            ],
        }],
    });
    assert_eq!(body, expected);
    let expected = json!({
        "supportedFeatures": "1",
        "ueAdmissionList": [{ "snssai": { "sst": 1 }, "maxNumUes": 2 }],
    });
    assert_eq!(link.answers()[0], expected);
}

/// The NRF of this test knows no `nsac-sai`: it names every NSACF, the asking one too.
#[tokio::test(flavor = "multi_thread")]
async fn the_nrf_names_the_primary_3008() {
    let nrf = discovery_nrf().await;
    let with_nrf = |slices: String| format!("{slices}  nrf:\n    uri: {}\n", nrf.uri());
    let p = Nsacf::start("nrf-p", P, &with_nrf(primary(4, 0, 2))).await;
    let areas = "  nsac_service_areas: [north]\n";
    let role = slice("role: distributed") + areas;
    let a = Nsacf::start("nrf-a", A, &with_nrf(role)).await;
    nrf.has_profiles(2).await;
    assert_eq!(fill(&a, "a", 0).await, 4);

    let queries = nrf.queries();
    assert_eq!(
        queries.len(),
        1,
        "it asks again when the answer is old: {queries:?}"
    );
    for part in [
        "target-nf-type=NSACF",
        "requester-nf-type=NSACF",
        "nsac-sai=ENTIRE_PLMN",
    ] {
        assert!(queries[0].contains(part), "{part} in {queries:?}");
    }
    let slices = json!([{ "sst": 1 }, { "sst": 1, "wildcardSd": true }]);
    let capability = json!({ "supportUeSAC": true, "supportPduSAC": true });
    let profile = nrf.profile(P);
    assert_eq!(profile["sNssais"], slices);
    let expected = json!({
        "nsacfCapability": capability,
        "nsacSaiList": ["ENTIRE_PLMN"],
        "snssaiListForEntirePlmn": slices,
    });
    assert_eq!(profile["nsacfInfo"], expected);
    let profile = nrf.profile(A);
    assert_eq!(profile["sNssais"], slices);
    let expected = json!({ "nsacfCapability": capability, "nsacSaiList": ["north"] });
    assert_eq!(profile["nsacfInfo"], expected);
    assert_eq!(profile["nfServices"][0]["supportedFeatures"], "1");
    assert_eq!(
        profile["nfServices"][1]["supportedFeatures"], "0",
        "of another API"
    );
    drop(p);
}

/// Without a role everything is as before: the profile, the answers, the state file, and that
/// it asks nobody.
#[tokio::test(flavor = "multi_thread")]
async fn an_independent_nsacf_does_what_it_did_3008() {
    for role in ["", ", role: independent"] {
        let nrf = discovery_nrf().await;
        let slices = slice(&format!("max_ues: 1, max_pdu_sessions: 1{role}"));
        let config = format!("{slices}  nrf:\n    uri: {}\n", nrf.uri());
        let a = Nsacf::start("independent", A, &config).await;
        nrf.has_profiles(1).await;
        assert_eq!(a.ue("INCREASE", "a0").await, (ADMITTED, Value::Null));
        let (status, body) = a.ue("INCREASE", "a1").await;
        assert_eq!(
            (status, &body["cause"]),
            (REFUSED, &json!("ALL_SLICE_FAILED"))
        );
        let two = json!([
            { "updateFlag": "INCREASE", "snssai": { "sst": 1 } },
            { "updateFlag": "DECREASE", "snssai": { "sst": 1 } },
        ]);
        let body = json!({
            "nfId": B,
            "ueACRequestInfo": [{ "supi": "a1", "acuOperationList": two }],
        });
        let failure = json!({ "snssai": { "sst": 1 }, "reason": "EXCEED_MAX_UE_NUM" });
        let expected = json!({
            "acuFailureList": { "a1": [failure] },
            "supportedFeatures": "0",
        });
        // Also for an NSACF, which is a consumer as any other.
        for agent in [None, Some("NSACF-x")] {
            let answer = a.post_as(agent, "/nnsacf-nsac/v1/slices/ues", &body).await;
            assert_eq!(answer, (200, expected.clone()));
        }
        assert!(nrf.queries().is_empty());
        let profile = nrf.profile(A);
        for member in ["nsacfInfo", "sNssais"] {
            assert_eq!(profile.get(member), None, "{member}");
        }
        assert_eq!(profile["nfServices"][0]["supportedFeatures"], "0");
        a.written("a0").await;
        let state = a.state();
        for member in ["role", "givenUes", "givenPduSessions"] {
            assert_eq!(state["quotas"][0].get(member), None, "{member}");
        }
    }
}

#[test]
fn a_start_without_what_a_role_needs_names_the_setting_3008() {
    let distributed = slice("role: distributed");
    let primary = slice("role: primary, max_ues: 5");
    let cases: &[(&str, &str, &str, &[&str])] = &[
        (
            &distributed,
            "",
            "state",
            &["NEXTGCORE_NSACF_INSTANCE_ID", "role distributed"],
        ),
        (
            &distributed,
            "  ",
            "state",
            &["NEXTGCORE_NSACF_INSTANCE_ID", "role distributed"],
        ),
        (&primary, P, "", &["--state-file", "role primary"]),
        (
            &primary,
            P,
            "unreadable",
            &["--state-file", "cannot be read"],
        ),
    ];
    for (config, id, state, expected) in cases {
        let log = failed_start(config, id, state);
        for text in *expected {
            assert!(log.contains(text), "{text} in {log}");
        }
    }
    for (settings, expected) in [
        ("role: boss", "\"boss\""),
        ("role: distributed, max_ues: 5", "max_ues"),
        ("role: distributed, max_pdu_sessions: 5", "max_pdu_sessions"),
        ("role: distributed, primary_uri: 'ftp://x'", "primary_uri"),
        ("role: primary, primary_uri: 'http://x'", "primary_uri"),
        ("max_ues: 5, primary_uri: 'http://x'", "primary_uri"),
        ("role: primary, max_ues: 5, max_ues_3gpp: 3", "access type"),
        ("role: primary, max_ues: 5, grant_step: 0", "grant_step"),
        ("max_ues: 5, grant_step: 2", "grant_step"),
        ("max_ues: 5, reserved_ues: 2", "reserved_ues"),
        ("role: primary, max_ues: 5, reserved_ues: 6", "reserved_ues"),
        ("role: primary }\n    - { sst: 2, max_ues: 5", "every slice"),
    ] {
        let log = failed_start(&slice(settings), P, "state");
        assert!(
            log.contains(expected) && log.contains("nsacf.slice_quotas"),
            "{log}"
        );
    }
    let areas = "  nsac_service_areas: [ENTIRE_PLMN]\n";
    let log = failed_start(&(distributed + areas), P, "state");
    assert!(log.contains("nsacf.nsac_service_areas"), "{log}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_address_that_is_not_the_primary_is_logged_3008() {
    let distributed_too = slice("role: distributed, primary_uri: 'http://127.0.0.1:1'");
    for other in [distributed_too, slice("max_ues: 5")] {
        let b = Nsacf::start("wrong-b", B, &other).await;
        let link = Link::to(&b).await;
        let a = Nsacf::start("wrong-a", A, &distributed(&link)).await;
        assert_eq!(a.ue("INCREASE", "a0").await.0, REFUSED);
        assert_eq!(a.ue("INCREASE", "a1").await.0, REFUSED);
        assert_eq!(link.answers()[0]["cause"], "SLICE_NOT_FOUND");
        let warned = "not the primary NSACF of S-NSSAI[1]";
        assert_eq!(a.log().matches(warned).count(), 1, "{}", a.log());
    }
}

/// The slice is not in the configuration any more, but in the state file.
#[tokio::test(flavor = "multi_thread")]
async fn a_slice_that_is_only_in_the_state_file_has_no_part_in_a_hierarchy_3008() {
    let p = Nsacf::start("gone-p", P, &primary(4, 0, 2)).await;
    let link = Link::to(&p).await;
    let a = Nsacf::start("gone-a", A, &distributed(&link)).await;
    assert_eq!(a.ue("INCREASE", "a0").await.0, ADMITTED);
    a.written("a0").await;

    let other = |role: &str| format!("nsacf:\n  slice_quotas:\n    - {{ sst: 2, {role} }}\n");
    let nrf = discovery_nrf().await;
    let config = other("max_ues: 1") + &format!("  nrf:\n    uri: {}\n", nrf.uri());
    let p = p.restart_with(&config).await;
    link.lead_to(&p);
    nrf.has_profiles(1).await;
    assert_eq!(nrf.profile(P).get("nsacfInfo"), None);
    assert_eq!(fill(&a, "a-", 0).await, 1, "no share any more");
    // What it gave stays given.
    assert_eq!(fill(&p, "p", 0).await, 2);
    p.written("p1").await;
    let p = p.restart_with(&primary(4, 0, 2)).await;
    link.lead_to(&p);
    assert_eq!(p.ue("DECREASE", "p0").await.0, ADMITTED);
    assert_eq!(p.ue("INCREASE", "p2").await.0, ADMITTED);
    assert_eq!(p.ue("INCREASE", "p3").await.0, REFUSED);

    // A distributed one goes on with the share that it has, and asks nobody.
    let asked = link.requests().len();
    let a = a.restart_with(&other("max_ues: 1")).await;
    assert_eq!(fill(&a, "new", 0).await, 0);
    assert_eq!(link.requests().len(), asked);
}
