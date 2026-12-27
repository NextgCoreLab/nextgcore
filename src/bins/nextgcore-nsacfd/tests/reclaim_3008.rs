//! #3008: shares that are not used come back to the primary NSACF when another one needs them
//! (TS 23.502 §4.2.11.6). The primary reaches the others through a [`Link`] too.

#[path = "shares_3008/peers.rs"]
#[allow(dead_code)]
mod peers;

use std::time::Duration;

use peers::{discovery_nrf, slice, Link, Nrf, Nsacf};
use serde_json::{json, Value};

const A: &str = "aaaaaaaa-3008-4000-8000-00000000000a";
const B: &str = "aaaaaaaa-3008-4000-8000-00000000000b";
const P: &str = "aaaaaaaa-3008-4000-8000-0000000000f0";
const ADMITTED: u16 = 204;
const REFUSED: u16 = 403;
const COUNT: &str = "/nnsacf-slice-ee/v1/subscriptions";
const UPDATE: &str = "/nnsacf-nsac/v1/slices/local-configs/update";

/// A primary NSACF with ten UEs and ten sessions, which gives all of them at once, and two
/// others. `to_a` and `to_b` are the way from the primary to them.
struct Network {
    p: Nsacf,
    a: Nsacf,
    b: Nsacf,
    to_a: Link,
    to_b: Link,
    nrf: Nrf,
}

impl Network {
    async fn start(tag: &str) -> Self {
        let nrf = discovery_nrf().await;
        let config =
            |settings: &str| slice(settings) + &format!("  nrf:\n    uri: {}\n", nrf.uri());
        let primary = "role: primary, max_ues: 10, max_pdu_sessions: 10, grant_step: 10, \
                       reserved_ues: 0";
        let p = Nsacf::start(&format!("{tag}-p"), P, &config(primary)).await;
        nrf.has_profiles(1).await;
        let distributed = config("role: distributed");
        let a = Nsacf::start(&format!("{tag}-a"), A, &distributed).await;
        let b = Nsacf::start(&format!("{tag}-b"), B, &distributed).await;
        nrf.has_profiles(3).await;
        let (to_a, to_b) = (Link::to(&a).await, Link::to(&b).await);
        nrf.lead_to(A, &to_a);
        nrf.lead_to(B, &to_b);
        Self {
            p,
            a,
            b,
            to_a,
            to_b,
            nrf,
        }
    }
}

/// How many UEs are admitted until the first refusal.
async fn fill(nsacf: &Nsacf, name: &str) -> usize {
    for n in 0..100 {
        if nsacf.ue("INCREASE", &format!("{name}{n}")).await.0 == REFUSED {
            return n;
        }
    }
    panic!("no limit");
}

fn paths(link: &Link) -> Vec<String> {
    link.requests().into_iter().map(|(path, ..)| path).collect()
}

/// The limits that the primary set.
fn limits(link: &Link) -> Vec<Value> {
    let updates = link.requests().into_iter();
    let updates = updates.filter(|(path, ..)| path == UPDATE);
    updates.map(|(.., body)| body).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn what_one_area_does_not_use_goes_to_the_other_3008() {
    let net = Network::start("back").await;
    assert_eq!(net.a.ue("INCREASE", "a0").await.0, ADMITTED);
    assert!(net.to_a.requests().is_empty(), "nobody needs more yet");

    assert_eq!(net.b.ue("INCREASE", "b0").await.0, ADMITTED);
    assert_eq!(paths(&net.to_a), [COUNT, UPDATE, COUNT]);
    let expected = json!({ "snssai": { "sst": 1 }, "maxUesNumber": 5 });
    assert_eq!(limits(&net.to_a), [expected]);
    let (_, agent, count) = net.to_a.requests().remove(0);
    assert_eq!(agent, format!("NSACF-{P}"));
    assert_eq!(
        (&count["nfId"], &count["maxReports"]),
        (&json!(P), &json!(1))
    );
    let uri = count["eventNotifyUri"].as_str().unwrap();
    assert!(uri.starts_with("http://127.0.0.1:"), "{uri}");
    assert!(count["expiry"].is_string());
    let event = json!({
        "eventType": "NUM_OF_REGD_UES",
        "eventFilter": [{ "sst": 1 }],
        "immediateFlag": true,
    });
    assert_eq!(count["event"], event);
    let named = format!("target-nf-instance-id={A}&");
    assert!(net.nrf.queries().iter().any(|query| query.contains(&named)));

    // Until all ten are used: one is at a, and one more at b already.
    assert_eq!(fill(&net.b, "more").await, 8);
    assert_eq!(fill(&net.a, "more").await, 0);
    // The UEs of a find room again when those of b leave. The primary looks after a pause.
    for n in 0..4 {
        let left = net.b.ue("DECREASE", &format!("more{n}")).await.0;
        assert_eq!(left, ADMITTED);
    }
    tokio::time::sleep(Duration::from_millis(5100)).await;
    let of_a = limits(&net.to_a).len();
    assert_eq!(fill(&net.a, "again").await, 4);
    assert!(!limits(&net.to_b).is_empty());
    assert_eq!(limits(&net.to_a).len(), of_a, "it asks");
}

#[tokio::test(flavor = "multi_thread")]
async fn ues_that_come_while_a_share_is_lowered_keep_the_total_3008() {
    let net = Network::start("race").await;
    assert_eq!(net.a.ue("INCREASE", "a0").await.0, ADMITTED);
    net.to_a.slow(COUNT, Duration::from_millis(250), None);
    let of_b = tokio::spawn(net.b.request("INCREASE", "b0"));
    // The primary will hear of one UE, and there are nine by then.
    net.to_a.answered(1).await;
    for n in 1..9 {
        assert_eq!(net.a.ue("INCREASE", &format!("a{n}")).await.0, ADMITTED);
    }
    net.to_a.answered(3).await;
    assert_eq!(limits(&net.to_a)[0]["maxUesNumber"], 5);
    let of_b = usize::from(of_b.await.unwrap().0 == ADMITTED);
    let more = fill(&net.b, "b-").await + fill(&net.a, "a-").await + fill(&net.p, "p").await;
    assert_eq!(9 + of_b + more, 10);
}

/// The NSACF is counted for the second time, and then the primary confirms its old share.
#[tokio::test(flavor = "multi_thread")]
async fn a_share_that_is_confirmed_while_it_is_lowered_stays_given_3008() {
    let net = Network::start("confirmed").await;
    assert_eq!(net.a.ue("INCREASE", "a0").await.0, ADMITTED);
    net.to_a.slow(COUNT, Duration::from_millis(300), None);
    let of_b = tokio::spawn(net.b.request("INCREASE", "b0"));
    net.to_a.answered(3).await;
    assert_eq!(limits(&net.to_a)[0]["maxUesNumber"], 5);
    let of_a = 1 + fill(&net.a, "a-").await;
    let of_b = usize::from(of_b.await.unwrap().0 == ADMITTED);
    // The primary has the second number by now.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let more = fill(&net.b, "b-").await + fill(&net.p, "p").await;
    assert_eq!((of_a, of_a + of_b + more), (10, 10));
}

#[tokio::test(flavor = "multi_thread")]
async fn without_the_answer_the_share_is_not_given_again_3008() {
    let net = Network::start("lost").await;
    assert_eq!(net.a.ue("INCREASE", "a0").await.0, ADMITTED);
    // The limit of a is 5 now, and the primary does not know it.
    net.to_a.slow(UPDATE, Duration::ZERO, Some(500));
    assert_eq!(net.b.ue("INCREASE", "b0").await.0, REFUSED);
    assert_eq!(net.b.ue("INCREASE", "b1").await.0, REFUSED);
    // Also when the primary looks for unused shares again.
    tokio::time::sleep(Duration::from_millis(5100)).await;
    assert_eq!(net.p.ue("INCREASE", "p0").await.0, REFUSED);
    assert_eq!(paths(&net.to_a), [COUNT, UPDATE], "left alone after that");
    let kept = format!("NSACF {A} keeps its 10");
    assert_eq!(net.p.log().matches(&kept).count(), 1, "{}", net.p.log());
    // It is its share still.
    assert_eq!(fill(&net.a, "more").await, 9);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_area_that_does_not_answer_keeps_its_share_3008() {
    let net = Network::start("silent").await;
    assert_eq!(net.a.ue("INCREASE", "a0").await.0, ADMITTED);
    net.to_a.lead_to_nothing();
    assert_eq!(net.b.ue("INCREASE", "b0").await.0, REFUSED);
    assert_eq!(fill(&net.a, "more").await, 9);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_primary_uses_what_comes_back_itself_3008() {
    let net = Network::start("own").await;
    assert_eq!(net.a.ue("INCREASE", "a0").await.0, ADMITTED);
    assert_eq!(net.p.ue("INCREASE", "p0").await.0, ADMITTED);
    assert_eq!(fill(&net.p, "more").await, 8);
    assert_eq!(fill(&net.a, "more").await, 0);

    let net = Network::start("own-moved").await;
    assert_eq!(net.a.ue("INCREASE", "a0").await.0, ADMITTED);
    let moved = net.p.moved(B, "INCREASE", "m0", "3GPP_ACCESS").await;
    assert_eq!(moved, ADMITTED);
}

/// What came back for the first of them is enough for all.
#[tokio::test(flavor = "multi_thread")]
async fn ues_that_wait_together_take_back_once_3008() {
    let net = Network::start("once").await;
    assert_eq!(net.a.ue("INCREASE", "a0").await.0, ADMITTED);
    net.to_a.slow(COUNT, Duration::from_millis(150), None);
    let ues: Vec<_> = (0..5)
        .map(|n| tokio::spawn(net.p.request("INCREASE", &format!("p{n}"))))
        .collect();
    for ue in ues {
        assert_eq!(ue.await.unwrap().0, ADMITTED);
    }
    assert_eq!(limits(&net.to_a).len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn unused_pdu_sessions_come_back_too_3008() {
    let net = Network::start("pdu").await;
    assert_eq!(net.a.ue("INCREASE", "a0").await.0, ADMITTED);
    assert_eq!(net.a.session("INCREASE", "a0", 1).await.0, ADMITTED);
    assert_eq!(net.a.session("INCREASE", "a0", 2).await.0, ADMITTED);
    assert_eq!(net.b.session("INCREASE", "b0", 1).await.0, ADMITTED);
    let expected = json!({ "snssai": { "sst": 1 }, "maxPdusNumber": 6 });
    assert_eq!(limits(&net.to_a), [expected]);
    let (.., count) = net.to_a.requests().remove(0);
    assert_eq!(count["event"]["eventType"], "NUM_OF_ESTD_PDU_SESSIONS");
    // Its UEs are not touched.
    assert_eq!(fill(&net.a, "more").await, 9);
}

/// Each refused UE would ask all NSACFs otherwise.
#[tokio::test(flavor = "multi_thread")]
async fn a_full_network_is_not_asked_for_each_ue_3008() {
    let net = Network::start("full").await;
    assert_eq!(fill(&net.a, "a").await, 10);
    let asked = net.to_a.requests().len();
    assert_eq!(asked, 0, "nobody else has a share");
    let ues: Vec<_> = (0..30)
        .map(|n| tokio::spawn(net.b.request("INCREASE", &format!("b{n}"))))
        .collect();
    for ue in ues {
        assert_eq!(ue.await.unwrap().0, REFUSED);
    }
    assert_eq!(net.b.ue("INCREASE", "last").await.0, REFUSED);
    assert_eq!(paths(&net.to_a), [COUNT]);
    assert!(net.to_b.requests().is_empty(), "it asks, so it uses all");
}

/// After a restart it would have the old limit again, and the primary gave it away.
#[tokio::test(flavor = "multi_thread")]
async fn a_lower_limit_is_in_the_state_file_before_the_answer_3008() {
    let net = Network::start("state").await;
    assert_eq!(net.a.ue("INCREASE", "a0").await.0, ADMITTED);
    let body = json!({ "snssai": { "sst": 1 }, "maxUesNumber": 4 });
    let agent = format!("NSACF-{P}");
    net.a
        .without_directory(async {
            let (status, answer) = net.a.post_as(Some(&agent), UPDATE, &body).await;
            assert_eq!((status, &answer["cause"]), (500, &json!("SYSTEM_FAILURE")));
        })
        .await;
    let (status, _) = net.a.post_as(Some(&agent), UPDATE, &body).await;
    assert_eq!(status, 204);
    // Killed at once.
    let a = net.a.restart().await;
    net.to_a.lead_to(&a);
    drop(net.p);
    assert_eq!(fill(&a, "more").await, 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_nrf_lets_a_primary_ask_for_the_numbers_3008() {
    let net = Network::start("profile").await;
    let profile = net.nrf.profile(A);
    let services = profile["nfServices"].as_array().unwrap();
    let service = services
        .iter()
        .find(|s| s["serviceName"] == "nnsacf-slice-ee");
    let allowed = service.unwrap()["allowedNfTypes"].as_array().unwrap();
    assert!(allowed.contains(&json!("NSACF")), "{allowed:?}");
}
