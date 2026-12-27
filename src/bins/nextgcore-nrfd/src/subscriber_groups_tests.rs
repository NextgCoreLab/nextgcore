use super::*;
use nextgcore_sbi::message::SbiResponse;
use nextgcore_sbi::security::set_sbi_profile_override;
use nextgcore_sbi::server::SbiServer;
use nextgcore_sbi::test_support::{poll_until, refused_port, sbi_server_on_free_port};
use serde_json::json;
use std::sync::Arc;
use std::time::Instant as Clock;

type Asked = Arc<Mutex<Vec<(String, String)>>>;

/// A UDR that has the subscribers of the PLMN 001 01 in a group, those of 001 03 after
/// `late`, and gives no answer for those of 001 09.
async fn udr(late: Duration) -> (SbiServer, Value, Asked) {
    set_sbi_profile_override(SbiProfile::Dev);
    let asked = Asked::default();
    let seen = asked.clone();
    let handler = move |request: SbiRequest| {
        let seen = seen.clone();
        async move {
            let param = |name: &str| request.http.params.get(name).cloned().unwrap_or_default();
            let (nf_type, id) = (param("nf-type"), param("subscriberId"));
            let path = request.header.uri.split('?').next();
            assert_eq!(path, Some("/nudr-group-id-map/v1/nf-group-ids"));
            seen.lock().unwrap().push((nf_type.clone(), id.clone()));
            match id.get(..10) {
                Some("imsi-00101") => {}
                Some("imsi-00103") => tokio::time::sleep(late).await,
                Some("imsi-00104") => return SbiResponse::with_status(503),
                Some("imsi-00105") => {
                    return SbiResponse::with_status(200).with_body("[]", "application/json")
                }
                Some("imsi-00109") => std::future::pending().await,
                _ => return SbiResponse::with_status(404),
            }
            let group = format!("{}-g1", nf_type.to_lowercase());
            let body = json!({ nf_type: group, "PCF": "of-another-type" });
            SbiResponse::with_status(200).with_body(body.to_string(), "application/json")
        }
    };
    let (server, addr) = sbi_server_on_free_port(handler).await;
    (server, profile(addr.port()), asked)
}

fn profile(port: u16) -> Value {
    json!({"nfInstanceId": "u", "nfType": "UDR", "nfServices": [{
        "serviceName": SERVICE, "scheme": "http",
        "ipEndPoints": [{"ipv4Address": "127.0.0.1", "port": port}]}]})
}

fn groups(change: impl FnOnce(&mut Limits)) -> &'static Groups {
    let mut limits = Limits {
        wait: Duration::from_secs(10),
        ask: Duration::from_secs(20),
        ..LIMITS
    };
    change(&mut limits);
    Box::leak(Box::new(Groups::new(limits)))
}

fn count(asked: &Asked) -> usize {
    asked.lock().unwrap().len()
}

const G1: Option<&str> = Some("udm-g1");

/// Discoveries that ask for one subscriber at the same time share one lookup, and the next
/// ones have its answer, also the one that there is no group.
#[tokio::test]
async fn one_lookup_is_shared_and_kept_3528() {
    let (_server, udr, asked) = udr(Duration::from_millis(200)).await;
    let groups = groups(|_| {});
    let of = async |nf_type: &str, id: &str| {
        let udrs = || vec![udr.clone()];
        groups.group_of(nf_type, id, udrs).await
    };
    let id = "imsi-001030000000001";
    let (a, b, c) = tokio::join!(of("UDM", id), of("udm", id), of("UDM", id));
    assert_eq!([&a, &b, &c].map(|g| g.as_deref()), [G1; 3]);
    assert_eq!(of("UDM", id).await.as_deref(), G1);
    assert_eq!(*asked.lock().unwrap(), [("UDM".into(), id.into())]);

    assert_eq!(of("AUSF", id).await.as_deref(), Some("ausf-g1"));
    for _ in 0..2 {
        assert_eq!(of("UDM", "imsi-001020000000001").await, None, "no group");
        assert_eq!(of("UDM", &"imsi-00101".repeat(31)).await, None, "too long");
    }
    assert_eq!(count(&asked), 3);
    assert!(groups.state().paused_until.is_none(), "it did answer");
}

#[tokio::test]
async fn an_answer_is_kept_for_its_time_3528() {
    let (_server, udr, asked) = udr(Duration::ZERO).await;
    let brief = Duration::from_millis(1);
    let groups = groups(|limits| limits.known = brief);
    for n in 1..=2 {
        let of = groups.group_of("UDM", "imsi-001010000000001", || vec![udr.clone()]);
        assert_eq!(of.await.as_deref(), G1);
        assert_eq!(count(&asked), n);
        tokio::time::sleep(5 * brief).await;
    }
}

/// A UDR that gives no answer holds up a discovery for `wait` once, and none after it.
#[tokio::test]
async fn a_silent_udr_is_left_alone_for_a_while_3528() {
    let (_server, udr, asked) = udr(Duration::ZERO).await;
    let groups = groups(|limits| {
        limits.wait = Duration::from_millis(100);
        limits.pause = Duration::from_secs(3600);
    });
    let of = async |id: &str| groups.group_of("UDM", id, || vec![udr.clone()]).await;
    let begin = Clock::now();
    assert_eq!(of("imsi-001090000000001").await, None);
    assert!(begin.elapsed() < Duration::from_secs(10));
    assert_eq!(of("imsi-001010000000001").await, None);
    let known = count(&asked);
    assert!(known <= 1, "the second one was asked for");
    // The pause ends.
    groups.state().paused_until = Some(Instant::now());
    let found = poll_until(Duration::from_secs(20), Duration::ZERO, || async {
        // On a slow machine the wait can end before the answer is there.
        groups.state().paused_until = None;
        of("imsi-001010000000001").await
    });
    assert_eq!(found.await.as_deref(), G1);
}

/// An answer that comes too late for one discovery is there for the next, and ends the pause.
#[tokio::test]
async fn a_late_answer_counts_for_the_next_discovery_3528() {
    let (_server, udr, asked) = udr(Duration::from_millis(500)).await;
    let groups = groups(|limits| {
        limits.wait = Duration::from_millis(50);
        limits.pause = Duration::from_secs(3600);
    });
    let of = async || {
        let udrs = || vec![udr.clone()];
        let id = "imsi-001030000000001";
        groups.group_of("UDM", id, udrs).await
    };
    assert_eq!(of().await, None);
    assert!(groups.state().paused_until.is_some());
    let found = poll_until(Duration::from_secs(20), Duration::from_millis(20), of);
    assert_eq!(found.await.as_deref(), G1);
    assert!(groups.state().paused_until.is_none());
    assert_eq!(count(&asked), 1);
}

/// What is no answer: nothing is kept of it, and the next UDR is asked.
#[tokio::test]
async fn another_udr_is_asked_when_one_fails_3528() {
    let (_server, udr, asked) = udr(Duration::ZERO).await;
    let down = profile(refused_port());
    for (id, udrs, group) in [
        ("imsi-001010000000001", vec![down.clone(), udr.clone()], G1),
        ("imsi-001040000000001", vec![udr.clone()], None),
        ("imsi-001050000000001", vec![udr.clone()], None),
        ("imsi-001010000000001", vec![json!({"nfType": "UDR"})], None),
        ("imsi-001010000000001", vec![down], None),
    ] {
        let groups = groups(|_| {});
        let got = groups.group_of("UDM", id, || udrs).await;
        assert_eq!(got.as_deref(), group, "{id}");
        let state = groups.state();
        assert_eq!(state.lookups.len(), usize::from(group.is_some()), "{id}");
        assert_eq!(state.paused_until.is_some(), group.is_none(), "{id}");
    }
    assert_eq!(count(&asked), 3);
    let none = groups(|_| {});
    assert_eq!(none.group_of("UDM", "imsi-1", Vec::new).await, None);
    assert!(none.state().paused_until.is_none(), "there is no UDR");
}

#[tokio::test]
async fn the_kept_answers_have_a_limit_3528() {
    let (_server, udr, asked) = udr(Duration::ZERO).await;
    let groups = groups(|limits| limits.entries = 3);
    let of = async |id: &str| groups.group_of("UDM", id, || vec![udr.clone()]).await;
    for n in 0..10 {
        let id = format!("imsi-00101000000000{n}");
        assert_eq!(of(&id).await.as_deref(), G1);
        assert!(groups.state().lookups.len() <= 3);
    }
    // Lookups that go on are not given up for another one.
    groups.state().lookups.clear();
    let udrs = || vec![udr.clone()];
    let going_on =
        [1, 2, 3].map(|n| groups.lookup("UDM", &format!("imsi-00109000000000{n}"), udrs));
    assert!(going_on.iter().all(Option::is_some));
    let before = count(&asked);
    assert_eq!(of("imsi-001010000000001").await, None);
    assert!(count(&asked) <= before + 3);
    assert_eq!(groups.state().lookups.len(), 3);
}
