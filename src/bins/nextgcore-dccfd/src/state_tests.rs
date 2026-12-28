//! #2903: the subscriptions over a restart, with and without a state file.

use super::*;
use crate::state;
use std::path::PathBuf;

/// A path for a state file, in a directory of its own.
pub(super) fn new_file() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("dccfd-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&dir).unwrap();
    dir.join("state.json")
}

/// This process is gone, without a word, and another one starts with the file. Returned is
/// what that one has to end.
pub(super) fn restarted_with(path: &std::path::Path) -> context::Held {
    state::detach();
    dccf_context_take_all();
    profiles::clear();
    state::attach(path.to_path_buf()).expect("the file is read")
}

pub(super) fn remove(path: &std::path::Path) {
    state::detach();
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

fn analytics() -> Value {
    json!({"eventNotifications": [{"event": "UE_MOBILITY", "ueMobs": [1]}]})
}

fn request_to(uri: &str, corr: &str, supi: &str) -> Value {
    let mut body = request(corr, mobility_of(supi));
    body["anaNotifUri"] = json!(uri);
    body
}

#[test]
fn a_subscription_goes_on_after_a_restart_2903() {
    with_network(&[("nwdaf-1", "NWDAF")], |network| async move {
        let path = new_file();
        state::attach(path.clone()).unwrap();
        let (server, uri, got) = consumer().await;
        let first = subscribed(request_to(&uri, "a", "imsi-1")).await;
        let second = subscribed(request_to(&uri, "b", "imsi-1")).await;
        let profile = json!({"nwdafId": CONSUMER, "anaSub": mobility_of("imsi-7")});
        let resp = call(
            SbiRequest::post(profiles::PROFILES_PATH),
            Some(profile.clone()),
        )
        .await;
        assert_eq!(resp.status, 201);

        let lost = restarted_with(&path);
        assert!(lost.subscriptions.is_empty() && lost.producers.is_empty());
        let callback = network.subscribed()[0]["notificationURI"].clone();
        assert_eq!(notify(&callback, analytics()).await, 204);
        assert!(eventually(|| got.lock().unwrap().len() == 2).await);
        let spec = data_mgmt::analytics_specification(&profile["anaSub"]);
        assert_eq!(profiles::collector_of(&spec).as_deref(), Some(CONSUMER));

        // It is still the consumer's own, and an equal request still shares it.
        let other = call_as("someone-else", SbiRequest::delete(&first), None).await;
        assert_eq!(other.status, 403);
        let third = subscribed(request_to(&uri, "c", "imsi-1")).await;
        assert_eq!(network.subscribed().len(), 1);

        // The last one that leaves ends it at the producer, after another restart too.
        assert_eq!(call(SbiRequest::delete(&first), None).await.status, 204);
        assert_eq!(call(SbiRequest::delete(&second), None).await.status, 204);
        restarted_with(&path);
        assert_eq!(call(SbiRequest::delete(&second), None).await.status, 404);
        assert!(network.deleted().is_empty());
        assert_eq!(call(SbiRequest::delete(&third), None).await.status, 204);
        assert_eq!(network.deleted().len(), 1);
        restarted_with(&path);
        assert_eq!(dccf_context_producer_sub_count(), 0);
        remove(&path);
        server.stop().await.ok();
    });
}

#[test]
fn a_shutdown_without_a_file_ends_the_subscriptions_2903() {
    with_network(&[("nwdaf-1", "NWDAF")], |network| async move {
        let (server, uri, got) = consumer().await;
        subscribed(request_to(&uri, "a", "imsi-1")).await;
        subscribed(request_to(&uri, "b", "imsi-2")).await;
        state::shut_down().await;
        // All of it is done when the shutdown goes on.
        assert_eq!(network.deleted().len(), 2);
        let mut told = got.lock().unwrap().clone();
        told.sort_by_key(|n| n["anaNotifCorrId"].to_string());
        assert_eq!(told.len(), 2);
        for (notif, corr) in told.iter().zip(["a", "b"]) {
            assert_eq!(notif["anaNotifCorrId"], corr);
            assert_eq!(notif["terminationReq"], true);
        }
        assert_eq!(dccf_context_subscription_count(), 0);
        let late = subscribe(request_to(&uri, "c", "imsi-3")).await;
        assert_eq!(late.status, 501);
        server.stop().await.ok();
    });
}

#[test]
fn a_silent_consumer_does_not_hold_up_the_shutdown_2903() {
    with_network(&[("nwdaf-1", "NWDAF")], |network| async move {
        // It takes the connection and says nothing.
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let uri = format!("http://{}/cb", silent.local_addr().unwrap());
        subscribed(request_to(&uri, "a", "imsi-1")).await;
        let start = std::time::Instant::now();
        state::shut_down().await;
        assert!(start.elapsed() < Duration::from_secs(8));
        assert_eq!(network.deleted().len(), 1);
    });
}

#[test]
fn a_shutdown_with_a_file_ends_nothing_2903() {
    with_network(&[("nwdaf-1", "NWDAF")], |network| async move {
        let path = new_file();
        state::attach(path.clone()).unwrap();
        let (server, uri, got) = consumer().await;
        subscribed(request_to(&uri, "a", "imsi-1")).await;
        let leaving = subscribed(request_to(&uri, "b", "imsi-2")).await;
        let config = coordination::CoordinationConfig {
            nrf_uri: format!("http://127.0.0.1:{}", network.port),
            own_api_root: "http://dccf".to_string(),
            nf_instance_id: DCCF.to_string(),
        };
        state::shut_down().await;
        // A change that is still written must not change the address.
        assert_eq!(call(SbiRequest::delete(&leaving), None).await.status, 204);
        assert!(got.lock().unwrap().is_empty());
        assert_eq!(network.deleted().len(), 1);

        coordination::set_coordination_for_test(Some(config));
        assert!(restarted_with(&path).subscriptions.is_empty());
        assert_eq!(dccf_context_subscription_count(), 1);
        remove(&path);
        server.stop().await.ok();
    });
}

/// The producers send to the address they were given, so at another one nothing comes.
#[test]
fn the_subscriptions_end_when_the_address_changed_2903() {
    with_network(&[("nwdaf-1", "NWDAF")], |network| async move {
        let path = new_file();
        state::attach(path.clone()).unwrap();
        let (server, uri, got) = consumer().await;
        subscribed(request_to(&uri, "a", "imsi-1")).await;
        coordination::set_coordination_for_test(Some(coordination::CoordinationConfig {
            nrf_uri: format!("http://127.0.0.1:{}", network.port),
            own_api_root: "http://dccf-moved".to_string(),
            nf_instance_id: DCCF.to_string(),
        }));
        let lost = restarted_with(&path);
        assert_eq!(dccf_context_subscription_count(), 0);
        state::end(lost).await;
        assert_eq!(network.deleted().len(), 1);
        assert_eq!(got.lock().unwrap()[0]["terminationReq"], true);
        // Not again with the next start.
        assert!(restarted_with(&path).producers.is_empty());
        remove(&path);
        server.stop().await.ok();
    });
}

/// The process ends while an update has made the new producer subscription and not yet
/// changed the consumer's, and while another consumer waits for its 201.
#[test]
fn what_was_cut_off_is_not_restored_2903() {
    with_network(&[("nwdaf-1", "NWDAF")], |network| async move {
        let path = new_file();
        state::attach(path.clone()).unwrap();
        let resource = subscribed(request("a", mobility_of("imsi-1"))).await;
        let id = resource.rsplit('/').next().unwrap();
        let sub = data_mgmt::DataManagementSubsc::parse(
            Collection::Analytics,
            &request("a", mobility_of("imsi-2")),
        )
        .unwrap();
        let scope = coordination::resolve_scope(&sub).await.unwrap();
        coordination::ensure_producer_subscription(id, &scope, &sub)
            .await
            .unwrap();
        network.state().delay = Duration::from_millis(300);
        let waiting = tokio::spawn(subscribe(request("b", mobility_of("imsi-3"))));
        assert!(eventually(|| dccf_context_subscription_count() == 2).await);

        let lost = restarted_with(&path);
        assert_eq!(lost.producers.len(), 1);
        assert!(lost.producers[0].scope == scope);
        assert_eq!(dccf_context_subscription_count(), 1);
        assert_eq!(dccf_context_producer_sub_count(), 1);
        waiting.await.unwrap();
        remove(&path);
    });
}

#[test]
fn a_file_that_cannot_be_read_is_left_alone_2903() {
    let _guard = GLOBAL_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    dccf_context_init(256);
    let path = new_file();
    for text in ["{", r#"{"version": 2}"#, r#"{"version": 1, "held": 5}"#] {
        std::fs::write(&path, text).unwrap();
        assert!(state::attach(path.clone()).is_err(), "{text}");
        assert!(!state::kept());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
    }
    remove(&path);
}

#[test]
fn a_failed_write_is_tried_again_2903() {
    let _guard = GLOBAL_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    dccf_context_init(256);
    let path = new_file();
    let dir = path.parent().unwrap().to_path_buf();
    state::attach(path.clone()).unwrap();
    // A file is in the place of the directory.
    std::fs::remove_dir_all(&dir).unwrap();
    std::fs::write(&dir, "").unwrap();
    state::changed();
    std::fs::remove_file(&dir).unwrap();
    std::fs::create_dir(&dir).unwrap();
    state::retry();
    assert!(path.exists());
    // Only after a failure.
    std::fs::remove_file(&path).unwrap();
    state::retry();
    assert!(!path.exists());
    remove(&path);
}

#[test]
fn the_state_file_is_the_flags_then_the_environments_2903() {
    let path = |flag, env| resolve_state_file(flag, env);
    assert_eq!(path(None, None), None);
    assert_eq!(path(Some("/a"), Some("/b")), Some(PathBuf::from("/a")));
    assert_eq!(path(None, Some(" /b ")), Some(PathBuf::from("/b")));
    assert_eq!(path(Some(" "), Some("/b")), Some(PathBuf::from("/b")));
    assert_eq!(path(None, Some("")), None);
}
