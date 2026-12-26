use nextgcore_sbi::message::SbiResponse;

use super::*;
use crate::next_hop_tests::{scp, udm, Peer, Scp};

const PATH: &str = "/nudm-uecm/v1/registrations";
const TARGET: &str = "3gpp-Sbi-Target-apiRoot";
const PRIORITY: &str = "3gpp-Sbi-Message-Priority";

fn oci(reduction: u8) -> String {
    format!(
        "Timestamp: \"Fri, 25 Dec 2026 08:49:37 GMT\"; Period-of-Validity: 600s; \
         Overload-Reduction-Metric: {reduction}%; \
         NF-Instance: 54804518-4191-46b3-955c-ac631f953ed8"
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
async fn scp_with(udms: &[&Peer]) -> (Scp, Peer) {
    let profile = |(n, peer): (usize, &&Peer)| {
        let more = serde_json::json!({"nfInstanceId": format!("udm-{n}"), "priority": n});
        udm(peer.port, more)
    };
    let found: Vec<_> = udms.iter().enumerate().map(profile).collect();
    let nrf = Peer::nrf(found.into()).await;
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
    let busy = Peer::start(SbiResponse::ok().with_header("3gpp-Sbi-Oci", oci(100))).await;
    let idle = Peer::ok().await;
    let (scp, _nrf) = scp_with(&[&busy, &idle]).await;
    for _ in 0..4 {
        assert_eq!(scp.send(delegated()).await.status, 200);
    }
    assert_eq!((busy.take().len(), idle.take().len()), (1, 3));

    let named = SbiRequest::post(PATH).with_header(TARGET, busy.uri());
    assert_eq!(scp.send(named).await.status, 200);
    assert_eq!(busy.take().len(), 1);
}

/// What a consumer that named the producer brought to light counts for the others too.
#[tokio::test]
async fn without_another_producer_the_request_is_not_sent_2931() {
    let busy = Peer::start(SbiResponse::ok().with_header("3gpp-Sbi-Oci", oci(100))).await;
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
        let busy = Peer::start(busy).await;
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

#[test]
fn a_report_holds_until_it_ends_or_is_withdrawn_2931() {
    let overload = ProducerOverload::new(ShedPolicy::BoundedOnly);
    let (udm, other) = (target("udm-a.invalid"), target("udm-b.invalid"));
    let reports = |metric| SbiResponse::ok().with_header("3gpp-Sbi-Oci", oci(metric));
    let request = SbiRequest::post(PATH);
    let now = Instant::now();

    overload.note(&request, &udm, Some(&reports(100)), true);
    assert!(overload.is_reported_by(&udm, now));
    assert!(overload.holds_back(&request, &udm, now).is_some());
    assert!(overload.holds_back(&request, &other, now).is_none());
    let later = now + Duration::from_secs(601);
    assert!(overload.holds_back(&request, &udm, later).is_none());

    overload.note(&request, &udm, Some(&reports(100)), true);
    overload.note(&request, &udm, Some(&reports(0)), true);
    assert!(!overload.is_reported_by(&udm, now));
    assert!(overload.holds_back(&request, &udm, now).is_none());

    // An SCP or a SEPP behind this one does not speak for the producer.
    let of_scp = reports(100).with_header("Server", "SCP-scp2");
    overload.note(&request, &udm, Some(&of_scp), true);
    assert!(!overload.is_reported_by(&udm, now));
}

/// Time-outs of a producer that the SCP selected count, and those of one that the consumer
/// named do not. The setting that switches it off for an NF does for the SCP.
#[test]
fn timeouts_count_and_the_setting_applies_2931() {
    let request = SbiRequest::post(PATH);
    let held = |policy, host: &str, selected| {
        let (overload, udm) = (ProducerOverload::new(policy), target(host));
        for _ in 0..200 {
            overload.note(&request, &udm, None, selected);
        }
        let now = Instant::now();
        (0..200).any(|_| overload.holds_back(&request, &udm, now).is_some())
    };
    assert!(held(ShedPolicy::BoundedOnly, "udm-c.invalid", true));
    assert!(!held(ShedPolicy::BoundedOnly, "udm-d.invalid", false));
    assert!(!held(ShedPolicy::Never, "udm-e.invalid", true));
}
