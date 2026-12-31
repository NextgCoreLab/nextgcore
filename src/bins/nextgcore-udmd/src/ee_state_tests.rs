use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use nextgcore_sbi::context::{NfInstance, NfService};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::types::{NfType, SbiServiceType};
use serde_json::{json, Value};

use super::*;
use crate::app::{as_test_consumer, handle_ee_modify, handle_ee_subscribe, handle_ee_unsubscribe};
use crate::context::now_unix_secs;
use crate::sdm_udr::init_state;

const CALLBACK: &str = "http://nef.example.org/notify";

/// The state file of a test, and the only use of the UDM's state meanwhile.
struct State {
    path: PathBuf,
    _udr_env: tokio::sync::MutexGuard<'static, ()>,
    _context: std::sync::MutexGuard<'static, ()>,
}

impl State {
    async fn new(name: &str) -> Self {
        let udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
        let context = crate::test_support::CONTEXT_GUARD.lock();
        nextgcore_sbi::test_support::use_dev_profile();
        crate::context::udm_context_init(64, 64);
        let dir = std::env::temp_dir().join(format!("udm-ee-{name}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("a directory");
        let state = Self {
            path: dir.join("state.json"),
            _udr_env: udr_env,
            _context: context.unwrap_or_else(|e| e.into_inner()),
        };
        state.restart().await;
        state
    }

    /// Nothing is left but the file.
    async fn restart(&self) {
        crate::ee_amf::wait_idle().await;
        forget_all();
        init_state(Some(self.path.clone())).await.expect("restored");
    }

    async fn end(self) {
        crate::ee_amf::wait_idle().await;
        forget_all();
        init_state(None).await.expect("memory only");
    }
}

/// Also when a test fails.
impl Drop for State {
    fn drop(&mut self) {
        forget_all();
        let _ = std::fs::remove_dir_all(self.path.parent().expect("a directory"));
    }
}

fn forget_all() {
    for id in ids() {
        on_context(|udm| udm.ee_subscription_remove(&id));
    }
}

fn request(body: &Value) -> SbiRequest {
    as_test_consumer(&SbiRequest::post("/").with_json_body(body).expect("JSON"))
}

async fn subscribe(supi: &str, event: &str) -> SbiResponse {
    let body = json!({
        "callbackReference": CALLBACK,
        "monitoringConfigurations": { "1": { "eventType": event } },
    });
    handle_ee_subscribe(supi, &request(&body)).await
}

async fn subscribed(supi: &str, event: &str) -> String {
    let answer = subscribe(supi, event).await;
    assert_eq!(answer.status, 201);
    let body: Value = serde_json::from_str(answer.http.content.as_deref().unwrap()).unwrap();
    let id = &body["eeSubscription"]["subscriptionId"];
    id.as_str().expect("an ID").to_string()
}

async fn unsubscribe(supi: &str, id: &str) -> u16 {
    handle_ee_unsubscribe(supi, id, &request(&json!({})))
        .await
        .status
}

async fn change(supi: &str, id: &str, path: &str, value: Value) -> u16 {
    let patch = json!([{ "op": "add", "path": path, "value": value }]);
    handle_ee_modify(supi, id, &request(&patch)).await.status
}

fn leg(subscription_uri: String) -> AmfEeLeg {
    AmfEeLeg {
        subscription_uri,
        change_token: "0123456789abcdef".to_string(),
        amf_instance_id: Some("amf-1".to_string()),
        notify_uri: CALLBACK.to_string(),
        events: vec![json!({ "type": "LOSS_OF_CONNECTIVITY" })],
        expiry: None,
        amf_expiry: Some(now_unix_secs() + 600),
    }
}

/// A restarted UDM has the subscriptions as they were: whose they are, what they ask for, where
/// they are reported and what the AMF has for them. One that ended does not come back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
async fn the_event_subscriptions_outlive_a_restart_4044() {
    let state = State::new("restart").await;
    let supi = "imsi-001010000040500";
    let event = "PDN_CONNECTIVITY_STATUS";
    let kept = subscribed(supi, event).await;
    let changed = subscribed(supi, event).await;
    let ended = subscribed(supi, event).await;
    let lapsed = subscribed(supi, event).await;
    crate::ee_amf::wait_idle().await;
    assert!(set_leg(&kept, Some(leg("http://amf.example.org/s/1".into()))).await);
    let elsewhere = json!("http://elsewhere.example.org/notify");
    let status = change(supi, &changed, "/callbackReference", elsewhere.clone()).await;
    assert_eq!(status, 204);
    assert_eq!(unsubscribe(supi, &ended).await, 204);
    let soon = nextgcore_sbi::datetime::epoch_to_rfc3339(now_unix_secs() + 1);
    let options = json!({ "expiry": soon });
    let status = change(supi, &lapsed, "/reportingOptions", options).await;
    assert_eq!(status, 204);
    crate::ee_amf::wait_idle().await;
    let as_text = |id: &str| find(id).map(|sub| format!("{sub:?}"));
    let before = [&kept, &changed, &lapsed].map(|id| as_text(id).expect("held"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&state.path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    state.restart().await;
    let after = [&kept, &changed, &lapsed].map(|id| as_text(id).expect("restored"));
    assert_eq!(after, before);
    assert_eq!(ids().len(), 3, "not the one that ended");
    assert_eq!(find(&changed).unwrap().callback_reference, elsewhere);
    assert!(crate::ee_amf::token_matches(&kept, "0123456789abcdef"));

    // The one that lapsed meanwhile is told nothing and goes, from the file as well.
    tokio::time::sleep(std::time::Duration::from_millis(2_100)).await;
    state.restart().await;
    let reported = on_context(|udm| udm.ee_subscriptions_for_supi(supi)).unwrap();
    assert!(reported.len() == 2 && reported.iter().all(|sub| sub.id != lapsed));
    assert_eq!(
        crate::app::sweep_expired_ee_subscriptions(now_unix_secs()).await,
        1
    );
    state.restart().await;
    assert!(ids().len() == 2 && find(&lapsed).is_none());

    // Still of its consumer only.
    let other = SbiRequest::delete("/");
    assert_ne!(
        handle_ee_unsubscribe(supi, &changed, &other).await.status,
        204
    );
    assert_eq!(unsubscribe(supi, &changed).await, 204);
    assert!(set_leg(&kept, None).await);
    state.restart().await;
    assert_eq!(ids(), std::slice::from_ref(&kept));
    assert!(find(&kept).unwrap().amf_leg.is_none());
    state.end().await;
}

/// A change that cannot be written is not made, and the consumer is told.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
async fn a_change_that_is_not_written_is_not_made_4044() {
    let state = State::new("not-written").await;
    let supi = "imsi-001010000040501";
    let event = "PDN_CONNECTIVITY_STATUS";
    let id = subscribed(supi, event).await;
    let dir = state.path.parent().unwrap();
    let away = dir.with_extension("away");
    std::fs::rename(dir, &away).expect("moved");
    std::fs::write(dir, "").expect("a file in its place");

    let refused = subscribe(supi, event).await.status;
    let held = ids();
    let elsewhere = json!("http://elsewhere.example.org/notify");
    let not_changed = change(supi, &id, "/callbackReference", elsewhere).await;
    let not_ended = unsubscribe(supi, &id).await;
    let sub = find(&id);
    std::fs::remove_file(dir).expect("removed");
    std::fs::rename(&away, dir).expect("moved back");
    assert_eq!((refused, not_changed, not_ended), (500, 500, 500));
    assert_eq!(held, std::slice::from_ref(&id));
    assert_eq!(sub.expect("still there").callback_reference, CALLBACK);

    // The next try is written.
    assert_eq!(unsubscribe(supi, &id).await, 204);
    state.restart().await;
    assert!(ids().is_empty());
    state.end().await;
}

/// A UDM that ended before it had asked the AMF asks after its restart, and once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
async fn a_restarted_udm_asks_the_amf_for_what_is_missing_4044() {
    let state = State::new("resume").await;
    let supi = "imsi-001010000040502";
    let id = subscribed(supi, "LOSS_OF_CONNECTIVITY").await;
    crate::ee_amf::wait_idle().await;
    assert!(find(&id).unwrap().amf_leg.is_none(), "not registered yet");

    let asked = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&asked);
    let (amf, addr) = nextgcore_sbi::test_support::sbi_server_on_free_port(move |_| {
        count.fetch_add(1, Ordering::SeqCst);
        async {
            SbiResponse::with_status(201)
                .with_header("Location", "/namf-evts/v1/subscriptions/s-4050")
        }
    })
    .await;
    let mut instance = NfInstance::new("amf-4050", NfType::Amf);
    instance.ipv4_addresses.push("127.0.0.1".to_string());
    let mut service = NfService::new("namf-evts", SbiServiceType::NamfEvts);
    service.ip_addresses.push("127.0.0.1".to_string());
    service.port = addr.port();
    instance.add_service(service);
    crate::test_support::cache_nf_instance_for_test(instance).await;

    // The UE registers, and the UDM ends before the subscription at the AMF. The next try of
    // the first UDM is over by then.
    forget_all();
    tokio::time::sleep(crate::ee_amf::LEG_RETRY_BASE * 2).await;
    let registration = json!({
        "amfInstanceId": "amf-4050",
        "deregCallbackUri": "http://amf.example.org/dereg",
        "guami": { "plmnId": { "mcc": "001", "mnc": "01" }, "amfId": "cafe00" },
        "ratType": "NR",
    });
    let udr = crate::uecm::UdrClient::Mock(Arc::new(crate::uecm::MockUdr::new()));
    let access = crate::uecm::UecmAccess::ThreeGpp;
    let answer = crate::uecm::process_amf_registration(supi, &registration, &udr, access).await;
    assert!(answer.is_success());
    assert_eq!(asked.load(Ordering::SeqCst), 0);
    for restart in ["first", "second"] {
        state.restart().await;
        resume();
        for _ in 0..400 {
            if find(&id).is_some_and(|sub| sub.amf_leg.is_some()) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let leg = find(&id).expect("restored").amf_leg.expect(restart);
        assert_eq!(leg.amf_instance_id.as_deref(), Some("amf-4050"));
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert_eq!(asked.load(Ordering::SeqCst), 1, "{restart}");
    }
    state.end().await;
    amf.stop().await.ok();
}

/// What is wrong with a record is not said with its content.
#[test]
fn a_saved_subscription_does_not_show_its_token_4044() {
    let mut sub = UdmEeSubscription::for_ue("anyUE", CALLBACK, "{}");
    sub.amf_leg = Some(leg("http://amf.example.org/s/1".into()));
    let text = format!("{:?}", Saved::from(sub));
    assert!(!text.contains("0123456789abcdef") && !text.contains("nef.example.org"));
}
