use nextgcore_sbi::message::SbiResponse;

use super::*;
use crate::next_hop_tests::{scp, udm, Peer as Udm, Scp};

const PATH: &str = "/nudm-uecm/v1/registrations";
const TARGET: &str = "3gpp-Sbi-Target-apiRoot";
const PRIORITY: &str = "3gpp-Sbi-Message-Priority";

const SET: &str = "set1.udmset.5gc.mnc070.mcc999";

fn oci(reduction: u8) -> String {
    let scope = "NF-Instance: 54804518-4191-46b3-955c-ac631f953ed8";
    scoped(reduction, scope)
}

fn scoped(reduction: u8, scope: &str) -> String {
    format!(
        "Timestamp: \"Fri, 25 Dec 2026 08:49:37 GMT\"; Period-of-Validity: 600s; \
         Overload-Reduction-Metric: {reduction}%; {scope}"
    )
}

/// The SCP is to find the UDM.
fn delegated() -> SbiRequest {
    SbiRequest::post(PATH)
        .with_header("3gpp-Sbi-Discovery-target-nf-type", "UDM")
        .with_header("3gpp-Sbi-Discovery-requester-nf-type", "AMF")
        .with_header("3gpp-Sbi-Discovery-service-names", "nudm-uecm")
        // So the SCP requests none.
        .with_header("Authorization", "Bearer consumer")
}

/// An SCP whose NRF knows these UDMs, in this order.
async fn scp_with(udms: &[&Udm]) -> (Scp, Udm) {
    let udms: Vec<_> = udms.iter().map(|udm| (*udm, "")).collect();
    scp_with_sets(&udms).await
}

/// [`scp_with`], each UDM with its NF set.
async fn scp_with_sets(udms: &[(&Udm, &str)]) -> (Scp, Udm) {
    let profile = |(n, (peer, set)): (usize, &(&Udm, &str))| {
        let mut more = serde_json::json!({"nfInstanceId": format!("udm-{n}"), "priority": n});
        if !set.is_empty() {
            more["nfSetIdList"] = serde_json::json!([set]);
        }
        udm(peer.port, more)
    };
    let found: Vec<_> = udms.iter().enumerate().map(profile).collect();
    let nrf = Udm::nrf(found.into()).await;
    (scp("scp1", None, &[], Some(&nrf)).await, nrf)
}

fn of_the_scp(response: &SbiResponse) -> bool {
    let server = response.http.get_header("Server");
    server.is_some_and(|server| server.starts_with("SCP-"))
}

/// The producer that reported overload gets nothing more while another one is there. A
/// consumer that names it still gets there: it knows the report itself.
#[tokio::test]
async fn another_producer_takes_over_from_an_overloaded_one_2931() {
    let busy = Udm::start(SbiResponse::ok().with_header("3gpp-Sbi-Oci", oci(100))).await;
    let idle = Udm::ok().await;
    let (scp, _nrf) = scp_with(&[&busy, &idle]).await;
    for _ in 0..4 {
        assert_eq!(scp.send(delegated()).await.status, 200);
    }
    assert_eq!((busy.take().len(), idle.take().len()), (1, 3));

    let named = SbiRequest::post(PATH).with_header(TARGET, busy.uri());
    assert_eq!(scp.send(named).await.status, 200);
    assert_eq!(busy.take().len(), 1);
}

/// Only the share that it asked for goes to the other one (TS 29.500 §6.4.3.5.2).
#[tokio::test]
async fn a_small_reduction_moves_a_small_share_2931() {
    let busy = Udm::start(SbiResponse::ok().with_header("3gpp-Sbi-Oci", oci(20))).await;
    let idle = Udm::ok().await;
    let (scp, _nrf) = scp_with(&[&busy, &idle]).await;
    for _ in 0..300 {
        assert_eq!(scp.send(delegated()).await.status, 200);
    }
    let (first, second) = (busy.take().len(), idle.take().len());
    assert_eq!(first + second, 300);
    // 60 are expected there, with a deviation of 7.
    assert!((15..=120).contains(&second), "{second}");
}

/// A report about an NF set is for all its members: no other one gets the request instead,
/// and one of another set does (TS 29.500 §6.4.3.5.1).
#[tokio::test]
async fn a_report_about_a_set_covers_its_members_2931() {
    let of_set = || {
        let report = scoped(100, &format!("NF-Set: {SET}"));
        SbiResponse::ok().with_header("3gpp-Sbi-Oci", report)
    };
    for (other_set, status) in [
        (SET, 503),
        ("set2.udmset.5gc.mnc070.mcc999", 200),
        ("", 200),
    ] {
        let (busy, other) = (Udm::start(of_set()).await, Udm::ok().await);
        let (scp, _nrf) = scp_with_sets(&[(&busy, SET), (&other, other_set)]).await;
        assert_eq!(scp.send(delegated()).await.status, 200);
        assert_eq!(scp.send(delegated()).await.status, status, "{other_set:?}");
        let sent_there = usize::from(status == 200);
        assert_eq!((busy.take().len(), other.take().len()), (1, sent_there));
    }
}

/// What a consumer that named the producer brought to light counts for the others too.
#[tokio::test]
async fn without_another_producer_the_request_is_not_sent_2931() {
    let busy = Udm::start(SbiResponse::ok().with_header("3gpp-Sbi-Oci", oci(100))).await;
    let (scp, _nrf) = scp_with(&[&busy]).await;
    let named = SbiRequest::post(PATH).with_header(TARGET, busy.uri());
    assert_eq!(scp.send(named).await.status, 200);
    busy.one();

    let held_back = scp.send(delegated()).await;
    assert_eq!(held_back.status, 503);
    assert!(of_the_scp(&held_back), "the producer did not answer");
    assert!(busy.take().is_empty());
}

/// 429 and 503 count without a report too, and `Retry-After` is for the consumer as well.
/// A request of high priority is sent (TS 29.500 §6.4.2.1).
#[tokio::test]
async fn a_retry_after_is_waited_for_2931() {
    for status in [429, 503] {
        let busy = SbiResponse::with_status(status).with_header("Retry-After", "7");
        let busy = Udm::start(busy).await;
        let (scp, _nrf) = scp_with(&[&busy]).await;
        let first = scp.send(delegated()).await;
        assert_eq!(first.status, status);
        assert!(!of_the_scp(&first), "the producer's own answer");

        let second = scp.send(delegated()).await;
        assert_eq!(second.status, 503, "{status}");
        assert!(of_the_scp(&second));
        let wait = second.http.get_header("Retry-After").map(String::as_str);
        assert!(matches!(wait, Some("6" | "7")), "{wait:?}");
        assert_eq!(busy.take().len(), 1, "{status}");

        let urgent = delegated().with_header(PRIORITY, "1");
        assert_eq!(scp.send(urgent).await.status, status);
        assert_eq!(busy.take().len(), 1, "{status}");
    }
}

fn target(host: &str) -> ApiRoot {
    ApiRoot::parse(&format!("http://{host}:80")).unwrap()
}

/// The share of a set is taken once for a request, however many members come up.
#[test]
fn a_request_is_held_back_from_a_whole_set_or_not_at_all_2931() {
    let overload = ProducerOverload::new(ShedPolicy::BoundedOnly);
    let sets = [SET.to_string()];
    let targets = [target("udm-f.invalid"), target("udm-g.invalid")];
    let member = |n: usize| Peer {
        target: &targets[n],
        sets: &sets,
    };
    // The case of a name does not matter.
    let scope = format!("NF-Set: {}", SET.to_ascii_uppercase());
    let report = SbiResponse::ok().with_header("3gpp-Sbi-Oci", scoped(50, &scope));
    let request = SbiRequest::post(PATH);
    overload.note(&request, member(0), Some(&report), true);

    let now = Instant::now();
    let mut held = 0;
    for _ in 0..400 {
        let mut decided = SetDecisions::new();
        let mut of = |n| {
            let reason = overload.holds_back(&request, member(n), &mut decided, now);
            reason.is_some()
        };
        let first = of(0);
        assert_eq!(of(1), first);
        held += usize::from(first);
    }
    assert!((100..=300).contains(&held), "{held}");

    // The finer report of a member counts more than that of its set.
    let well = SbiResponse::ok().with_header("3gpp-Sbi-Oci", oci(0));
    overload.note(&request, member(1), Some(&well), true);
    let mut free = SetDecisions::new();
    assert!((0..100).all(|_| {
        let reason = overload.holds_back(&request, member(1), &mut free, now);
        reason.is_none()
    }));
}

/// A producer speaks for the sets in its profile only.
#[test]
fn a_report_about_a_foreign_set_stays_with_its_sender_2931() {
    let overload = ProducerOverload::new(ShedPolicy::BoundedOnly);
    let (sender, member) = (target("udm-h.invalid"), target("udm-i.invalid"));
    let sets = [SET.to_string()];
    let scope = format!("NF-Set: {SET}");
    let report = SbiResponse::ok().with_header("3gpp-Sbi-Oci", scoped(100, &scope));
    let request = SbiRequest::post(PATH);
    let held = |target: &ApiRoot, sets: &[String]| {
        let peer = Peer { target, sets };
        let mut decided = SetDecisions::new();
        let reason = overload.holds_back(&request, peer, &mut decided, Instant::now());
        reason.is_some()
    };
    let of_no_set = Peer {
        target: &sender,
        sets: &[],
    };
    overload.note(&request, of_no_set, Some(&report), false);
    assert!(!held(&sender, &[]), "of a target that a consumer named");
    overload.note(&request, of_no_set, Some(&report), true);
    assert!(held(&sender, &[]));
    assert!(!held(&member, &sets));
}

#[test]
fn a_report_holds_until_it_ends_or_is_withdrawn_2931() {
    let overload = ProducerOverload::new(ShedPolicy::BoundedOnly);
    let (udm, other) = (target("udm-a.invalid"), target("udm-b.invalid"));
    // Each is newer than the last one.
    let second = std::cell::Cell::new(10);
    let reports = |metric| {
        second.set(second.get() + 1);
        let time = format!(":{} GMT", second.get());
        SbiResponse::ok().with_header("3gpp-Sbi-Oci", oci(metric).replace(":37 GMT", &time))
    };
    let request = SbiRequest::post(PATH);
    let note = |report: &SbiResponse| overload.note(&request, alone(&udm), Some(report), true);
    let held = |udm, at| {
        let reason = overload.holds_back(&request, alone(udm), &mut SetDecisions::new(), at);
        reason.is_some()
    };
    let now = Instant::now();

    note(&reports(100));
    assert!(held(&udm, now));
    assert!(!held(&other, now));
    assert!(!held(&udm, now + Duration::from_secs(601)));

    note(&reports(100));
    note(&reports(0));
    assert!(!held(&udm, now));

    // An SCP or a SEPP behind this one does not speak for the producer.
    note(&reports(100).with_header("Server", "SCP-scp2"));
    assert!(!held(&udm, now));
}

/// Time-outs of a producer that the SCP selected count, and those of one that the consumer
/// named do not. The setting that switches it off for an NF does for the SCP.
#[test]
fn timeouts_count_and_the_setting_applies_2931() {
    let request = SbiRequest::post(PATH);
    let held = |policy, host: &str, selected| {
        let (overload, udm) = (ProducerOverload::new(policy), target(host));
        for _ in 0..200 {
            overload.note(&request, alone(&udm), None, selected);
        }
        let now = Instant::now();
        (0..200).any(|_| {
            let mut decided = SetDecisions::new();
            let reason = overload.holds_back(&request, alone(&udm), &mut decided, now);
            reason.is_some()
        })
    };
    assert!(held(ShedPolicy::BoundedOnly, "udm-c.invalid", true));
    assert!(!held(ShedPolicy::BoundedOnly, "udm-d.invalid", false));
    assert!(!held(ShedPolicy::Never, "udm-e.invalid", true));
}

fn alone(target: &ApiRoot) -> Peer<'_> {
    Peer { target, sets: &[] }
}
