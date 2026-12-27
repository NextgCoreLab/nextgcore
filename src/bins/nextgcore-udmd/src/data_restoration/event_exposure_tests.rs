use nextgcore_sbi::context::global_context;
use nextgcore_sbi::message::SbiRequest;
use nextgcore_sbi::test_support::restoration_peers::{RestorationPeers, Subscribes, Told};

use super::*;
use crate::context::UdmEeSubscription;
use crate::uecm::{process_amf_registration, MockUdr, UdrClient, UecmAccess};

/// With events at this UDM; the last one is not in the range that was lost.
const UES: [&str; 3] = [
    "imsi-001010000036281",
    "imsi-001010000036282",
    "imsi-001010000099999",
];

fn lost() -> Value {
    json!({"supiRanges": [{"start": "001010000036200", "end": "001010000036299"}],
        "lastReplicationTime": "2026-12-26T00:00:00Z"})
}

fn notify(body: &Value) -> u16 {
    let request = SbiRequest::post("/").with_json_body(body).expect("json");
    super::super::handle(super::super::TOKEN.as_str(), &request).status
}

/// What `consumer` was told, once there are `n`.
async fn told(peers: &RestorationPeers, consumer: &str, n: usize) -> Vec<Told> {
    let all = || {
        let told = peers.told().into_iter();
        told.filter(|told| told.consumer == consumer)
            .collect::<Vec<_>>()
    };
    for _ in 0..1000 {
        if all().len() >= n {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(all().len(), n, "{consumer}");
    all()
}

async fn register(supi: &str, restored: bool) {
    let mut body = json!({
        "amfInstanceId": "amf-1",
        "deregCallbackUri": "http://amf.example.org/dereg",
        "guami": {"plmnId": {"mcc": "001", "mnc": "01"}, "amfId": "cafe00"},
        "ratType": "NR",
    });
    if restored {
        body["udrRestartInd"] = true.into();
    }
    let udr = UdrClient::Mock(Arc::new(MockUdr::new()));
    let answer = process_amf_registration(supi, &body, &udr, UecmAccess::ThreeGpp).await;
    assert!(answer.is_success(), "{}", answer.status);
}

/// The NEF is told of a UE when its AMF is registered again, and at the end of all UEs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
async fn the_nef_is_told_after_the_amf_3628() {
    let _udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let guard = crate::test_support::CONTEXT_GUARD.lock();
    let _guard = guard.unwrap_or_else(PoisonError::into_inner);
    crate::context::udm_context_init(64, 64);
    let mut ids = Vec::new();
    for supi in UES.into_iter().chain(["anyUE"]) {
        let events = json!({"monitoringConfigurations": {}}).to_string();
        let sub = UdmEeSubscription::for_ue(supi, "http://127.0.0.1:1/cb", events);
        ids.push(sub.id.clone());
        assert!(crate::udm_self()
            .read()
            .unwrap()
            .ee_subscription_insert(sub));
    }
    let peers = RestorationPeers::start(&[
        ("AMF", "amf-1", Subscribes::InTheProfile),
        ("NEF", "nef-1", Subscribes::InTheProfile),
    ])
    .await;
    global_context().set_nrf_uri(peers.uri.clone()).await;

    assert_eq!(notify(&lost()), 204);
    assert_eq!(told(&peers, "amf-1", 1).await[0].body, lost());
    // Neither a UE that is not affected nor one without events of its own.
    register(UES[2], true).await;
    register("imsi-001010000036283", true).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    told(&peers, "nef-1", 0).await;
    // One that registers by itself is the turn of the NEF as well. Each once.
    for (n, restored) in [(0, true), (0, true), (1, false)] {
        register(UES[n], restored).await;
        let of_one = told(&peers, "nef-1", n + 1).await.remove(n);
        assert_eq!(of_one.callback, "Nudm_UECM_dataRestorationNotification");
        let mut body = of_one.body;
        let by = body
            .as_object_mut()
            .unwrap()
            .remove("resynchronizationTime");
        assert!(by.is_some_and(|by| by.is_string()));
        let digits = &UES[n][5..];
        let expected = json!({"supiRanges": [{"start": digits, "end": digits}],
            "dataToResync": ["UDM_EE_SUBSCRIBE"],
            "lastReplicationTime": "2026-12-26T00:00:00Z"});
        assert_eq!(body, expected);
    }
    assert_eq!(told(&peers, "nef-1", 3).await[2].body, lost(), "all UEs");
    super::super::settled().await;
    register(UES[0], true).await;
    told(&peers, "nef-1", 3).await;
    told(&peers, "amf-1", 1).await;

    // Nothing to keep in order: both at once.
    for (n, data) in ["UDM_EE_SUBSCRIBE", "UDM_UECM_REGISTRATION"]
        .iter()
        .enumerate()
    {
        let mut body = lost();
        body["udmDataToResync"] = json!([data]);
        assert_eq!(notify(&body), 204);
        told(&peers, "nef-1", 4 + n).await;
        assert!(!is_held());
        super::super::settled().await;
    }

    global_context().clear_nrf_uri().await;
    let udm = crate::udm_self();
    let udm = udm.read().unwrap();
    ids.iter()
        .for_each(|id| drop(udm.ee_subscription_remove(id)));
}

#[test]
fn no_more_than_some_losses_wait_3628() {
    let guard = crate::test_support::CONTEXT_GUARD.lock();
    let _guard = guard.unwrap_or_else(PoisonError::into_inner);
    let held = (0..MAX_HOLDS).filter_map(|_| hold(&lost())).count();
    assert_eq!(held, MAX_HOLDS);
    assert!(hold(&lost()).is_none(), "the NEF is told at once");
    lock(&HOLDS).clear();
}

#[test]
fn the_wait_ends_in_time_3628() {
    let guard = crate::test_support::CONTEXT_GUARD.lock();
    let _guard = guard.unwrap_or_else(PoisonError::into_inner);
    let hold = hold(&lost()).expect("room");
    lock(&HOLDS).clear();
    let now = Instant::now();
    assert!(matches!(hold.next(now), Some(Err(end)) if end > now));
    let long_ago = now.checked_sub(LONGEST).expect("a time");
    assert!(hold.next(long_ago).is_none(), "registrations do not go on");
}
