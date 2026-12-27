//! #3567: what the subscribers see when an NF restores its data at the UDR.

use super::*;
use crate::uecm::{
    process_amf_registration, process_smf_registration, MockUdr, UdrClient, UecmAccess,
};

/// A consumer with everything it was told.
async fn consumer() -> (SbiServer, String, Arc<Mutex<Vec<Value>>>) {
    let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
    let told = Arc::new(Mutex::new(Vec::new()));
    let seen = told.clone();
    let answer = move |request: SbiRequest| {
        let body = request.http.content.as_deref().unwrap_or("null");
        let body = serde_json::from_str(body).expect("JSON");
        seen.lock().expect("told").push(body);
        async { SbiResponse::with_status(204) }
    };
    server.start(answer).await.expect("it listens");
    (server, format!("http://{addr}/cb"), told)
}

async fn subscribe(supi: &str, callback: &str, sets: &[&str], more: Value) -> (u16, Value) {
    let uri = |set: &&str| format!("/nudm-sdm/v2/{supi}/{set}");
    let mut body = json!({
        "nfInstanceId": "nf-1",
        "callbackReference": callback,
        "monitoredResourceUris": sets.iter().map(uri).collect::<Vec<_>>(),
    });
    for (member, value) in more.as_object().expect("members") {
        body[member] = value.clone();
    }
    let mut request = SbiRequest::post(format!("/nudm-sdm/v2/{supi}/sdm-subscriptions"));
    request.http.content = Some(body.to_string());
    let answer =
        crate::app::handle_sdm_subscribe(supi, &crate::app::as_test_consumer(&request)).await;
    let body = answer.http.content.as_deref().unwrap_or("null");
    (answer.status, serde_json::from_str(body).expect("JSON"))
}

/// A registration that is only restored is no change of the UE's context.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
async fn a_restored_registration_is_no_change_3567() {
    let _locks = setup("http://127.0.0.1:1").await;
    let supi = "imsi-001010000035677";
    let (_consumer, callback, told) = consumer().await;
    let sets = ["ue-context-in-amf-data", "ue-context-in-smf-data"];
    assert_eq!(subscribe(supi, &callback, &sets, json!({})).await.0, 201);
    let udr = Arc::new(MockUdr::new());
    let count = || told.lock().expect("told").len();
    for (nf, reason, changes) in [
        ("nf-1", json!({}), 2),
        (
            "nf-1",
            json!({"udrRestartInd": true, "lastSynchronizationTime": "2026-01-01T10:00:00Z"}),
            2,
        ),
        ("nf-1", json!({"udrRestartInd": true}), 2),
        ("nf-2", json!({"udrRestartInd": true}), 4),
    ] {
        let plmn = json!({"mcc": "001", "mnc": "01"});
        let mut body = json!({
            "amfInstanceId": nf, "deregCallbackUri": "http://127.0.0.1:9/dereg", "ratType": "NR",
            "guami": {"plmnId": plmn, "amfId": "cafe00"}, "plmnId": plmn,
            "smfInstanceId": nf, "pduSessionId": 5, "singleNssai": {"sst": 1}, "dnn": "internet",
        });
        for (member, value) in reason.as_object().expect("members") {
            body[member] = value.clone();
        }
        let udr = UdrClient::Mock(udr.clone());
        let access = UecmAccess::ThreeGpp;
        let answer = process_amf_registration(supi, &body, &udr, access).await;
        assert!(answer.is_success(), "{nf} {reason}");
        let answer = process_smf_registration(supi, "5", &body, &udr).await;
        assert!(answer.is_success(), "{nf} {reason}");
        for _ in 0..300 {
            if count() >= changes {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        wait_idle().await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(count(), changes, "{nf} {reason}");
    }
}

/// The UDM has its subscriptions still when the UDR lost data. The one that a consumer makes
/// again takes the place of the first one, so that it is told each change once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
async fn a_subscription_made_again_replaces_the_first_3567() {
    let _locks = setup("http://127.0.0.1:1").await;
    let path = temp_state_path("3567");
    init_state(Some(path.clone())).await.expect("state file");
    let supi = "imsi-001010000035678";
    let held = || {
        let ctx = udm_self();
        let ctx = ctx.read().expect("ctx");
        let mut ids: Vec<String> = ctx
            .sdm_subscriptions_for_supi(supi)
            .into_iter()
            .map(|sub| sub.id)
            .collect();
        ids.sort();
        ids
    };
    let (amf, smf) = ("ue-context-in-amf-data", "ue-context-in-smf-data");
    let again = || json!({"udrRestartInd": true});
    let (one, two) = ("http://127.0.0.1:9/1", "http://127.0.0.1:9/2");
    let made = |(status, body): (u16, Value)| {
        assert_eq!(status, 201);
        assert_eq!(body.get("udrRestartInd"), None);
        body["subscriptionId"].as_str().expect("an ID").to_string()
    };
    let sorted = |ids: &[&String]| {
        let mut ids: Vec<String> = ids.iter().map(|id| id.to_string()).collect();
        ids.sort();
        ids
    };
    let first = made(subscribe(supi, one, &[amf], json!({})).await);
    let other_callback = made(subscribe(supi, two, &[amf], json!({})).await);
    let more = made(subscribe(supi, one, &[amf, smf], json!({})).await);
    assert_eq!(held(), sorted(&[&first, &other_callback, &more]));

    let second = made(subscribe(supi, one, &[amf], again()).await);
    assert_eq!(held(), sorted(&[&second, &other_callback, &more]));
    let third = made(subscribe(supi, one, &[smf, amf], again()).await);
    assert_eq!(held(), sorted(&[&third, &other_callback]));

    // Nor does a restart bring them back.
    wait_idle().await;
    udm_self().read().expect("ctx").ue_remove_all();
    init_state(Some(path.clone())).await.expect("state file");
    assert_eq!(held(), sorted(&[&third, &other_callback]));

    let (status, problem) = subscribe(supi, one, &[amf], json!({"udrRestartInd": 1})).await;
    assert_eq!(status, 400);
    assert_eq!(problem["cause"], "OPTIONAL_IE_INCORRECT");
    init_state(None).await.expect("memory-only");
    let _ = std::fs::remove_file(path);
}
