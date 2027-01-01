//! A UDM that starts without the state it had says so.

use std::sync::PoisonError;

use nextgcore_sbi::context::global_context;
use nextgcore_sbi::test_support::restoration_peers::{RestorationPeers, Subscribes};

use super::*;
use crate::sdm_udr::{init_state, started_anew};

/// Also when the test fails.
struct Forget;

impl Drop for Forget {
    fn drop(&mut self) {
        *LOST.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }
}

fn profile() -> Value {
    let http = nextgcore_sbi::types::UriScheme::Http;
    crate::app::build_udm_nf_profile("id", "10.0.0.1", 7777, http)
}

/// The consumers of SDM and event exposure subscriptions are told, each until it answers, and
/// the profile has the time. A UDM with its state says nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
async fn a_udm_without_its_state_tells_its_consumers_4048() {
    let _udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let guard = crate::test_support::CONTEXT_GUARD.lock();
    let _guard = guard.unwrap_or_else(PoisonError::into_inner);
    let _forget = Forget;
    let peers = RestorationPeers::start(&[
        ("AMF", "amf-1", Subscribes::InTheProfile),
        ("SMF", "smf-1", Subscribes::InTheProfile),
        ("NEF", "nef-1", Subscribes::InTheProfile),
        ("AUSF", "ausf-1", Subscribes::InTheProfile),
        ("SMF", "smf-2", Subscribes::Not),
    ])
    .await;
    global_context().set_nrf_uri(peers.uri.clone()).await;

    tell_of_the_lost_state().await;
    assert_eq!(peers.discoveries(), 0, "nothing is lost");
    assert_eq!(profile().get("recoveryTime"), None);

    state_is_lost(1_700_000_000);
    let at = "2023-11-14T22:13:20Z";
    assert_eq!(profile()["recoveryTime"], at);
    peers.answers("smf-1", 503);
    let later = async {
        for _ in 0..1000 {
            if peers.told().len() >= 5 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        peers.answers("smf-1", 204);
    };
    tokio::join!(tell_of_the_lost_state(), later);
    global_context().clear_nrf_uri().await;
    let told = peers.told();
    for told in &told {
        let data = json!(["UDM_SDM_SUBSCRIBE", "UDM_EE_SUBSCRIBE"]);
        assert_eq!(told.body, json!({"dataToResync": data, "recoveryTime": at}));
        nextgcore_sbi::data_loss::DataLoss::of(told.body.clone()).expect("a valid notification");
    }
    let of = |id: &str| told.iter().filter(|told| told.consumer == id).count();
    assert_eq!((of("amf-1"), of("nef-1")), (1, 1), "{told:?}");
    assert!((4..=5).contains(&of("smf-1")), "until it answers: {told:?}");
    assert_eq!(told.len(), 2 + of("smf-1"), "nobody else");
}

/// No file and an empty one are a loss. A file with something in it is none, and one that
/// cannot be read stops the start and stays as it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
async fn a_file_that_cannot_be_read_is_not_a_loss_4048() {
    let _udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
    let guard = crate::test_support::CONTEXT_GUARD.lock();
    let _guard = guard.unwrap_or_else(PoisonError::into_inner);
    crate::context::udm_context_init(64, 64);
    let dir = std::env::temp_dir().join(format!("udm-lost-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("a directory");
    let path = dir.join("state.json");

    init_state(None).await.expect("memory only");
    assert!(started_anew());
    init_state(Some(path.clone())).await.expect("no file");
    assert!(started_anew());

    let sub = crate::context::UdmEeSubscription::for_ue("anyUE", "http://127.0.0.1:1/cb", "{}");
    let id = sub.id.clone();
    assert!(crate::ee_state::store(sub, None).await.is_ok());
    init_state(Some(path.clone())).await.expect("restored");
    assert!(!started_anew());

    let mut damaged = std::fs::read_to_string(&path).expect("the file");
    damaged = damaged.replacen("anyUE", "anyXX", 1) + &damaged;
    std::fs::write(&path, &damaged).expect("written");
    assert!(init_state(Some(path.clone())).await.is_err());
    assert_eq!(
        std::fs::read_to_string(&path).expect("still there"),
        damaged
    );

    let _ = crate::ee_state::remove(&id).await;
    init_state(None).await.expect("memory only");
    let _ = std::fs::remove_dir_all(dir);
}

/// The pauses double up to the longest one, with up to a quarter more.
#[test]
fn the_pauses_grow_4048() {
    for (n, times) in [(1, 1), (2, 2), (3, 4), (4, 4), (99, 4)] {
        let least = PAUSE * times;
        assert!((least..=least * 5 / 4).contains(&pause(n)), "{n}");
    }
}
