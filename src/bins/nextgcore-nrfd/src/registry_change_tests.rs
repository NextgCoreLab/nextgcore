//! Changes of the registry through the handlers: one at a time, and told in order.

use super::*;
use serde_json::{json, Value};
use std::sync::Mutex as StdMutex;

fn from_nf(id: &str, mut request: SbiRequest) -> SbiRequest {
    request.peer_cert_nf_instance_id = Some(id.to_string());
    request.peer_cert_nf_types = vec!["AF".to_string()];
    request
}

async fn register(id: &str, extra: Value) {
    let mut profile = json!({
        "nfInstanceId": id, "nfType": "AF", "nfStatus": "REGISTERED",
        "ipv4Addresses": ["192.0.2.1"],
    });
    json_merge_patch(&mut profile, &extra);
    let request = SbiRequest::put(format!("/nnrf-nfm/v1/nf-instances/{id}"))
        .with_body(profile.to_string(), "application/json");
    let response = handle_nf_register(id, &from_nf(id, request)).await;
    assert_eq!(response.status, 201, "{:?}", response.http.content);
}

async fn patch(id: &str, operations: Value) -> SbiResponse {
    let request = SbiRequest::patch(format!("/nnrf-nfm/v1/nf-instances/{id}"))
        .with_body(operations.to_string(), "application/json-patch+json");
    handle_nf_update(id, &from_nf(id, request)).await
}

async fn deregister(id: &str) -> u16 {
    let request = SbiRequest::delete(format!("/nnrf-nfm/v1/nf-instances/{id}"));
    handle_nf_deregister(id, &from_nf(id, request)).await.status
}

/// #2705: with the read and the write apart, some of the attributes are lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_updates_all_survive() {
    let id = "27050000-0000-4000-8000-000000000001";
    register(id, json!({})).await;
    let updates: Vec<_> = (0..100)
        .map(|i| {
            tokio::spawn(async move {
                let path = format!("/custom{i}");
                patch(id, json!([{"op": "add", "path": path, "value": i}])).await
            })
        })
        .collect();
    for update in updates {
        assert_eq!(update.await.expect("no panic").status, 200);
    }
    let stored = nf_manager().get(id).expect("registered").to_json();
    let missing: Vec<usize> = (0..100)
        .filter(|i| stored[format!("custom{i}")] != json!(i))
        .collect();
    assert!(missing.is_empty(), "lost: {missing:?}");
    assert_eq!(deregister(id).await, 204);
}

/// #2705: a DELETE that comes while an update is worked on waits for it, and an update
/// after it finds no NF. In no order does the NF come back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_update_never_brings_a_deregistered_nf_back() {
    let id = "27050000-0000-4000-8000-000000000002";
    for _ in 0..50 {
        register(id, json!({})).await;
        let update = tokio::spawn(patch(
            id,
            json!([{"op": "replace", "path": "/nfStatus", "value": "REGISTERED"}]),
        ));
        let gone = tokio::spawn(deregister(id));
        assert_eq!(gone.await.expect("no panic"), 204);
        assert!(matches!(update.await.expect("no panic").status, 200 | 404));
        assert!(nf_manager().get(id).is_none(), "the NF came back");
        assert!(!HEARTBEAT_TIMERS.lock().expect("lock").contains_key(id));
    }
    assert_eq!(patch(id, json!([])).await.status, 404);
}

/// A restore lists the NFs and then arms their timers. One that is removed in between
/// gets none.
#[tokio::test]
async fn a_restore_arms_no_timer_of_a_removed_nf() {
    let id = "27050000-0000-4000-8000-000000000003";
    let armed = || HEARTBEAT_TIMERS.lock().expect("lock").contains_key(id);
    register(id, json!({})).await;
    disarm_heartbeat_timer(id);
    assert!(rearm_restored_heartbeat(id) && armed());
    assert_eq!(deregister(id).await, 204);
    assert!(!rearm_restored_heartbeat(id) && !armed());
}

/// #2707: discovery, profile retrieval and a subscription each take the consumer's
/// features, and the NRF names its own.
#[tokio::test]
async fn the_service_map_feature_is_taken_from_the_request() {
    let id = "27070000-0000-4000-8000-000000000001";
    let service = json!({"serviceInstanceId": "s", "serviceName": "svc-2707"});
    register(id, json!({"nfServiceList": {"s": service}})).await;
    let discovered = |features: &'static str| async move {
        let mut request = SbiRequest::get("/nnrf-disc/v1/nf-instances");
        for (name, value) in [
            ("target-nf-type", "AF"),
            ("requester-nf-type", "NEF"),
            ("service-names", "svc-2707"),
            ("requester-features", features),
        ] {
            request.http.set_param(name, value);
        }
        let body: Value = handle_nf_discover(&request)
            .await
            .json_body()
            .expect("JSON");
        assert_eq!(body["nrfSupportedFeatures"], "40000008020");
        body["nfInstances"][0].clone()
    };
    let retrieved = |features: &'static str| async move {
        let mut request = SbiRequest::get(format!("/nnrf-nfm/v1/nf-instances/{id}"));
        request.http.set_param("requester-features", features);
        let answer = handle_nf_profile_retrieval(id, &request).await;
        answer.json_body::<Value>().expect("JSON")
    };
    // The feature has another number in each service: 6 and 1.
    for (profile, as_map) in [
        (discovered("20").await, true),
        (discovered("1").await, false),
        (discovered("").await, false),
        (retrieved("1").await, true),
        (retrieved("20").await, false),
    ] {
        if as_map {
            assert_eq!(profile["nfServiceList"], json!({"s": service}));
            assert!(profile.get("nfServices").is_none());
        } else {
            assert_eq!(profile["nfServices"], json!([service]));
            assert!(profile.get("nfServiceList").is_none());
        }
    }
    assert_eq!(deregister(id).await, 204);
}

/// #2712: silence, a heartbeat, silence for good. One event for each step, in order.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_steps_of_a_silent_nf_are_told_in_order() {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let id = "27120000-0000-4000-8000-000000000001";
    let got: Arc<StdMutex<Vec<(Value, Value)>>> = Arc::default();
    let sink = Arc::clone(&got);
    let (_server, addr) =
        nextgcore_sbi::test_support::sbi_server_on_free_port(move |request: SbiRequest| {
            let body: Value =
                serde_json::from_str(request.http.content.as_deref().unwrap_or_default())
                    .expect("JSON");
            sink.lock()
                .expect("lock")
                .push((body["event"].clone(), body["nfProfile"]["nfStatus"].clone()));
            async { SbiResponse::with_status(204) }
        })
        .await;
    nf_manager().add_subscription(nextgcore_nrfd::SubscriptionData {
        id: "2712-steps".to_string(),
        req_nf_type: None,
        req_nf_instance_id: None,
        notification_uri: format!("http://{addr}/callback"),
        subscr_cond: Some(nextgcore_nrfd::nnrf_handler::SubscrCond::nf_instance_id(id)),
        validity_duration: 3600,
        req_notif_events: None,
        service_map: false,
        consumer: Default::default(),
        notif_condition: None,
        owner: None,
    });

    register(id, json!({})).await;
    on_missed_heartbeat(id);
    let beat = patch(id, json!([{"op": "add", "path": "/load", "value": 5}])).await;
    let answered: Value = beat.json_body().expect("the profile");
    assert_eq!(answered["nfStatus"], "REGISTERED");
    on_missed_heartbeat(id);
    on_missed_heartbeat(id);
    on_missed_heartbeat(id); // gone already
    assert!(nf_manager().get(id).is_none());

    for _ in 0..200 {
        if got.lock().expect("lock").len() >= 5 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let changed = |status: &str| (json!("NF_PROFILE_CHANGED"), json!(status));
    assert_eq!(
        *got.lock().expect("lock"),
        [
            (json!("NF_REGISTERED"), json!("REGISTERED")),
            changed("SUSPENDED"),
            changed("REGISTERED"),
            changed("SUSPENDED"),
            (json!("NF_DEREGISTERED"), Value::Null),
        ]
    );
    nf_manager().remove_subscription("2712-steps");
}

/// #2699: a subscription to one NF that does not allow the subscriber is refused.
#[tokio::test]
async fn a_subscription_to_a_hidden_nf_is_refused() {
    let id = "26990000-0000-4000-8000-000000000001";
    register(id, json!({"allowedNfTypes": ["AMF"]})).await;
    let subscribe = |nf_type: &str, target: &str| {
        let request = SbiRequest::post("/nnrf-nfm/v1/subscriptions").with_body(
            json!({
                "nfStatusNotificationUri": "https://consumer.invalid/notify",
                "reqNfType": nf_type,
                "subscrCond": { "nfInstanceId": target },
            })
            .to_string(),
            "application/json",
        );
        let request = from_nf("26990000-0000-4000-8000-00000000000a", request);
        async move { handle_subscription_create(&request).await }
    };
    let refused = subscribe("PCF", id).await;
    assert_eq!(refused.status, 403, "{:?}", refused.http.content);
    let problem: Value = refused.json_body().expect("ProblemDetails");
    assert_eq!(problem["cause"], "SUBSCRIPTION_NOT_ALLOWED");
    assert_eq!(subscribe("AMF", id).await.status, 201);
    // An NF that is not registered is not disclosed by it: that is accepted.
    let unknown = "26990000-0000-4000-8000-000000000002";
    assert_eq!(subscribe("PCF", unknown).await.status, 201);
    assert_eq!(deregister(id).await, 204);
}

/// #2700: discovery shows no authorization attribute; the stored ones still decide.
#[tokio::test]
async fn discovery_shows_no_authorization_attribute() {
    let id = "27000000-0000-4000-8000-000000000001";
    let service = json!({
        "serviceInstanceId": "s", "serviceName": "naf-eventexposure",
        "allowedNfTypes": ["NEF"], "allowedOperationsPerNfType": {"NEF": ["naf-eventexposure"]},
    });
    let extra = json!({"allowedNfTypes": ["NEF", "NWDAF"], "nfServices": [service]});
    register(id, extra).await;
    let found = |requester: &str, services: &[&str]| {
        let query = DiscoveryQuery {
            target_nf_type: "AF".to_string(),
            requester_nf_type: requester.to_string(),
            target_nf_instance_id: Some(id.to_string()),
            service_names: services.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        };
        discover_profiles(&query)
    };
    let profiles = found("NEF", &["naf-eventexposure"]);
    assert_eq!(profiles.len(), 1);
    assert!(
        !json!(profiles).to_string().contains("allowed"),
        "{profiles:?}"
    );
    assert_eq!(profiles[0]["nfServices"][0]["serviceInstanceId"], "s");
    assert_eq!(found("NWDAF", &[]).len(), 1);
    assert!(found("NWDAF", &["naf-eventexposure"]).is_empty());
    let stored = nf_manager().get(id).expect("registered");
    for (nf_type, allowed) in [("NEF", true), ("PCF", false)] {
        let answer = {
            let consumer = Default::default();
            let access = Access::new(&stored.attributes, nf_type, &consumer);
            stored.allows_service(&access, "naf-eventexposure")
        };
        assert_eq!(answer, (true, allowed), "{nf_type}");
    }
    assert_eq!(deregister(id).await, 204);
}

/// #2699: a profile our NFs register shows the NF to the NWDAF, which gets its status,
/// and no token for a service that does not list it.
#[test]
fn a_shipped_profile_shows_the_nf_to_the_nwdaf_and_opens_no_service() {
    let nef = nextgcore_sbi::nf_profiles::visible_to_nwdaf(nextgcore_sbi::nf_profiles::nef(
        "26990000-0000-4000-8000-0000000000fe",
        "192.0.2.1",
        7777,
        nextgcore_sbi::types::UriScheme::Http,
    ));
    let nwdaf = nextgcore_nrfd::SubscriptionData {
        id: "2699-nwdaf".to_string(),
        req_nf_type: Some("NWDAF".to_string()),
        req_nf_instance_id: None,
        notification_uri: "http://192.0.2.9/callback".to_string(),
        subscr_cond: None,
        validity_duration: 3600,
        req_notif_events: None,
        service_map: false,
        consumer: Default::default(),
        notif_condition: None,
        owner: None,
    };
    assert!(nextgcore_nrfd::notify::subscriber_may_see(&nwdaf, &nef));
    let profile = NfProfile::from_json(&nef).expect("a valid profile");
    let services = profile.service_names();
    assert_eq!(services.len(), 2);
    let consumer = Default::default();
    let access = Access::new(&profile.attributes, "NWDAF", &consumer);
    for service in services {
        assert_eq!(
            profile.allows_service(&access, &service),
            (true, false),
            "{service}"
        );
    }
}

/// #2705, #2711: a heartbeat that changes nothing, or only the load, does not write the
/// state file; one that ends a suspension does, and it writes the load too.
#[tokio::test]
async fn a_profile_with_only_another_load_is_not_written_again() {
    let id = "27050000-0000-4000-8000-00000000000a";
    let path = std::env::temp_dir().join(format!("nrfd-2705-{}.json", std::process::id()));
    let manager = nextgcore_nrfd::NfInstanceManager::with_state_path(&path);
    let store = |status: &str, load: u32| {
        let doc = json!({
            "nfInstanceId": id, "nfType": "SMF", "nfStatus": status, "load": load,
            "loadTimeStamp": format!("2026-12-26T00:00:{load}Z"),
            "nfServices": [{"serviceInstanceId": "s", "load": load}],
            "nfServiceList": {"m": {"serviceInstanceId": "m", "load": load}},
        });
        let profile = NfProfile::from_json(&doc).expect("a valid profile");
        let _ = manager.change(
            id,
            |_| Ok::<_, std::convert::Infallible>(Some(profile)),
            |_, _| {},
        );
        manager.saved()
    };
    store("SUSPENDED", 10).await;
    std::fs::remove_file(&path).expect("the state file was written");
    store("SUSPENDED", 10).await;
    store("SUSPENDED", 20).await;
    assert_eq!(manager.get(id).expect("stored").to_json()["load"], 20);
    store("REGISTERED", 20).await;
    let text = std::fs::read_to_string(&path).expect("the status changed");
    let state: Value = serde_json::from_str(&text).expect("JSON");
    assert_eq!(state["profiles"][0]["load"], 20);
    std::fs::remove_file(&path).expect("written");
    store("REGISTERED", 30).await;
    drop(manager);
    assert!(!path.exists(), "nothing has to survive a restart");
}
