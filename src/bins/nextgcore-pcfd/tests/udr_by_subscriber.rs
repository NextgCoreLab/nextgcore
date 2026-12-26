//! #3511: the PCF asks a UDR that serves the subscriber. The producers are known to the whole
//! process, so this is the only test here.

use std::time::Duration;

use nextgcore_pcfd::sbi_path::{
    forget_udr, pcf_udr_am_policy_data, pcf_udr_change_ue_policy_set, pcf_udr_get_sm_policy_data,
    pcf_udr_get_ue_policy_set, pcf_udr_sm_policy, DocumentChange, UdrError,
};
use nextgcore_pcfd::{
    handle_am_policy_create, handle_policy_data_change_notify, test_support, udr_required,
};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::test_support::divided::{supis, Nrf, Peer};
use serde_json::json;

const OF_A: &str = "imsi-001010000000001";
const OF_B: &str = "imsi-001010000000501";
const OF_NOBODY: &str = "imsi-001010000000901";

async fn udr() -> Peer {
    Peer::start(|request| match request.header.method.as_str() {
        "GET" => SbiResponse::ok().with_body("{}", "application/json"),
        _ => SbiResponse::with_status(204),
    })
    .await
}

fn of(ue_id: &str, method: &str, resource: &str) -> String {
    format!("{method} /nudr-dr/v2/policy-data/ues/{ue_id}/{resource}")
}

fn is_unavailable<T>(read: Result<T, UdrError>) -> bool {
    matches!(read, Err(UdrError::Unavailable(why)) if !why.contains("imsi"))
}

async fn each_read_is_at_the_udr_of_the_subscriber(a: &Peer, b: &Peer) {
    for (supi, asked, other) in [(OF_A, a, b), (OF_B, b, a)] {
        let am = pcf_udr_am_policy_data(supi).await;
        assert_eq!(am, Ok(Some(json!({}))));
        assert_eq!(asked.got(), [of(supi, "GET", "am-data")]);
        let set = pcf_udr_get_ue_policy_set(supi).await;
        assert_eq!(set, Ok(Some(json!({}))));
        let put = |_: Option<&_>| Some(DocumentChange::Put(json!({ "upsis": [] })));
        assert_eq!(pcf_udr_change_ue_policy_set(supi, put).await, Ok(()));
        let get = of(supi, "GET", "ue-policy-set");
        assert_eq!(
            asked.got(),
            [get.clone(), get, of(supi, "PUT", "ue-policy-set")]
        );
        for read in [
            pcf_udr_sm_policy(supi, 1, None, "internet").await,
            pcf_udr_get_sm_policy_data(supi, 1, None, "internet").await,
        ] {
            assert_eq!(read, Ok(Some(json!({}))));
        }
        let got = asked.got();
        assert_eq!(got.len(), 2);
        let sm_data = of(supi, "GET", "sm-data?");
        assert!(got.iter().all(|line| line.starts_with(&sm_data)), "{got:?}");
        assert_eq!(other.got(), [""; 0], "{supi}");
    }
}

async fn the_udr_that_serves_the_subscriber_is_asked() {
    std::env::set_var("NEXTGCORE_SBI_PROFILE", "dev");
    test_support::init_context();
    let nrf = Nrf::start().await;
    let (a, b) = (udr().await, udr().await);
    let profile = |udr: &Peer, id: &str, start: &str, end: &str| {
        let info = json!({ "supiRanges": supis(start, end) });
        udr.profile(id, "UDR", "nudr-dr", json!({ "udrInfo": info }))
    };
    let first = profile(&a, "a", "001010000000000", "001010000000499");
    let second = profile(&b, "b", "001010000000500", "001010000000899");
    nrf.lists(vec![first.clone(), second]);
    each_read_is_at_the_udr_of_the_subscriber(&a, &b).await;

    // One notification for two subscribers: each policy is read at its UDR.
    for supi in [OF_A, OF_B] {
        let create = json!({"supi": supi, "notificationUri": "http://127.0.0.1:9/am",
                            "suppFeat": "0"});
        let create = SbiRequest::post("/npcf-am-policy-control/v1/policies")
            .with_json_body(&create)
            .unwrap();
        assert_eq!(handle_am_policy_create(&create).await.status, 201);
    }
    nrf.searches();
    a.got();
    b.got();
    let changed = |supi: &str| json!({"ueId": supi, "amPolicyData": {}});
    let both = json!([changed(OF_A), changed(OF_B)]);
    let both = SbiRequest::post("/").with_json_body(&both).unwrap();
    assert_eq!(handle_policy_data_change_notify(&both).await.status, 204);
    assert_eq!(a.got(), [of(OF_A, "GET", "am-data")]);
    assert_eq!(b.got(), [of(OF_B, "GET", "am-data")]);
    assert_eq!(nrf.searches(), 1, "one for both");

    // Nobody serves it. That is not a network without a UDR, whatever the setting says.
    for required in [false, true] {
        udr_required::set(required);
        assert!(is_unavailable(pcf_udr_am_policy_data(OF_NOBODY).await));
        assert!(is_unavailable(pcf_udr_get_ue_policy_set(OF_NOBODY).await));
    }

    // The NRF is down: what it listed last holds, for each its own.
    nrf.fails();
    for (supi, asked, other) in [(OF_A, &a, &b), (OF_B, &b, &a)] {
        assert_eq!(pcf_udr_am_policy_data(supi).await, Ok(Some(json!({}))));
        assert_eq!(asked.got(), [of(supi, "GET", "am-data")]);
        assert_eq!(other.got(), [""; 0], "{supi}");
    }
    udr_required::set(false);
    assert!(is_unavailable(pcf_udr_am_policy_data(OF_NOBODY).await));

    // A UDR that lists its data and has no policy data of UEs is as if not listed (#3599).
    let with = |udr: &Peer, id: &str, sets: &[&str]| {
        let info = json!({ "supportedDataSets": sets });
        udr.profile(id, "UDR", "nudr-dr", json!({ "udrInfo": info }))
    };
    let other_data = with(&a, "a", &["SUBSCRIPTION"]);
    for of_b in [
        with(&b, "b", &["SUBSCRIPTION", "P_UE"]),
        b.profile("b", "UDR", "nudr-dr", json!({})),
    ] {
        nrf.lists(vec![other_data.clone(), of_b]);
        assert_eq!(pcf_udr_am_policy_data(OF_A).await, Ok(Some(json!({}))));
        let sm = pcf_udr_get_sm_policy_data(OF_A, 1, None, "internet").await;
        assert_eq!(sm, Ok(Some(json!({}))));
        nrf.fails();
        assert_eq!(pcf_udr_am_policy_data(OF_A).await, Ok(Some(json!({}))));
        assert_eq!(b.got().len(), 3);
    }
    // Only the other one is listed, and the UDR with the policies is down: that is not a
    // subscriber without a policy.
    nrf.lists(vec![other_data.clone()]);
    assert_eq!(pcf_udr_am_policy_data(OF_A).await, Ok(Some(json!({}))));
    assert_eq!(b.got().len(), 1);
    b.stop().await;
    for listed in [true, false] {
        for required in [true, false] {
            udr_required::set(required);
            let read = pcf_udr_am_policy_data(OF_A).await;
            assert!(
                matches!(read, Err(UdrError::NoAnswer(_))),
                "{listed} {read:?}"
            );
        }
        nrf.fails();
    }
    assert_eq!(a.got(), [""; 0]);
    forget_udr();
    nrf.lists(vec![other_data]);
    for required in [true, false] {
        udr_required::set(required);
        assert_eq!(pcf_udr_am_policy_data(OF_A).await, Ok(None));
        let sm = pcf_udr_get_sm_policy_data(OF_A, 1, None, "internet").await;
        assert_eq!(sm, Ok(None), "no UDR for this PCF");
    }
    assert_eq!((a.got(), b.got()), (vec![], vec![]));

    // A new list replaces the former one.
    nrf.lists(vec![first]);
    assert!(is_unavailable(pcf_udr_am_policy_data(OF_B).await));
    nrf.fails();
    assert!(is_unavailable(pcf_udr_am_policy_data(OF_B).await));
    forget_udr();
    nrf.lists(vec![]);
    assert_eq!(
        pcf_udr_am_policy_data(OF_B).await,
        Ok(None),
        "no UDR at all"
    );
    assert_eq!((a.got(), b.got()), (vec![], vec![]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_udr_that_serves_the_subscriber_is_asked_3511() {
    let test = Box::pin(the_udr_that_serves_the_subscriber_is_asked());
    tokio::time::timeout(Duration::from_secs(60), test)
        .await
        .expect("no hang");
}
