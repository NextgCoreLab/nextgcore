//! #3628: the AUSF gives a UDM its results again after a data loss at the UDR.

use std::sync::atomic::{AtomicU16, AtomicU64, Ordering::SeqCst};
use std::sync::Mutex;
use std::time::Duration;

use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use serde_json::json;

use super::*;
use crate::app::TEST_MUTEX;
use crate::context::{AusfLimits, AuthResult};

const NETWORK: &str = "5G:mnc001.mcc001.3gppnetwork.org";
static STATUS: AtomicU16 = AtomicU16::new(201);
static DELAY_MS: AtomicU64 = AtomicU64::new(0);
static SEEN: Mutex<Vec<(String, Value)>> = Mutex::new(Vec::new());

fn supi(n: u32) -> String {
    format!("imsi-0010100036281{n:02}")
}

/// What the UDM was asked since the last call.
fn took() -> Vec<(String, Value)> {
    std::mem::take(&mut *SEEN.lock().unwrap())
}

async fn udm() -> SbiServer {
    let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
    let answer = |request: SbiRequest| async move {
        let body = request.http.content.as_deref().unwrap_or("null");
        let body = serde_json::from_str(body).unwrap();
        let path = request.header.uri.clone();
        let what = format!("{} {path}", request.header.method);
        SEEN.lock().unwrap().push((what, body));
        tokio::time::sleep(Duration::from_millis(DELAY_MS.load(SeqCst))).await;
        match STATUS.load(SeqCst) {
            201 => SbiResponse::with_status(201).with_header("Location", format!("{path}/event")),
            403 => SbiResponse::with_status(403)
                .with_json_body(&json!({"status": 403, "cause": "MODIFICATION_NOT_ALLOWED"}))
                .unwrap(),
            status => SbiResponse::with_status(status),
        }
    };
    server.start(answer).await.expect("the UDM of the test");
    std::env::set_var("UDM_SBI_ADDR", "127.0.0.1");
    std::env::set_var("UDM_SBI_PORT", addr.port().to_string());
    server
}

/// UE `n` was authenticated, and the UDM told. Its authentication context.
async fn authenticated(n: u32) -> String {
    let ausf = crate::ausf_self();
    let id = {
        let ausf = ausf.read().unwrap();
        let mut ue = ausf.ue_add(&supi(n)).expect("room");
        ue.supi = Some(supi(n));
        ue.serving_network_name = Some(NETWORK.to_string());
        ue.auth_result = AuthResult::AuthenticationSuccess;
        assert!(ausf.ue_finish(&ue).is_some_and(|done| done.first));
        ue.ctx_id.clone()
    };
    let report = kept_report(&supi(n)).expect("a result");
    udm_report::tell(report);
    settled().await;
    id
}

async fn tell_at(method: &str, token: &str, body: &str) -> u16 {
    let mut request =
        SbiRequest::post(format!("{CALLBACK_PATH}/{token}")).with_body(body, "application/json");
    request.header.method = method.to_string();
    crate::app::ausf_sbi_request_handler(request).await.status
}

async fn tell(body: Value) -> u16 {
    tell_at("POST", TOKEN.as_str(), &body.to_string()).await
}

/// Of the UEs `from` to `to`.
fn lost(from: u32, to: u32) -> Value {
    let digits = |n| supi(n)[5..].to_string();
    json!({ "supiRanges": [{ "start": digits(from), "end": digits(to) }] })
}

async fn settled() {
    tokio::time::sleep(Duration::from_millis(150)).await;
    for _ in 0..1500 {
        if RUN.counts().waiting == 0 {
            tokio::time::sleep(Duration::from_millis(150)).await;
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the restoration did not end");
}

/// The UDM gets the results of the named UEs again, and no others: each once, as it was, and
/// not one that is gone or that another AUSF has replaced.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global AUSF state
async fn the_affected_results_are_given_again_3628() {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let _guard = crate::test_support::lock_context();
    let _lock = TEST_MUTEX.lock().await;
    let _ = PACE.set(Pace {
        starts_within: Duration::ZERO,
        ..Pace::default()
    });
    *crate::ausf_self().write().unwrap() = crate::AusfContext::new();
    crate::ausf_context_init_with(AusfLimits::default());
    let udm = udm().await;
    let id = authenticated(1).await;
    authenticated(5).await;
    let first = took();
    assert_eq!(first.len(), 2, "{first:?}");
    let events = |n| format!("POST /nudm-ueau/v1/{}/auth-events", supi(n));

    // Refused, or not about the AUSF: nothing is done.
    assert_eq!(tell_at("POST", "other", "{}").await, 404);
    assert_eq!(tell_at("GET", TOKEN.as_str(), "{}").await, 405);
    assert_eq!(tell_at("POST", TOKEN.as_str(), "").await, 400);
    assert_eq!(tell(json!([])).await, 400);
    let others = json!({ "dataToResync": ["UDM_UECM_REGISTRATION", "UDM_EE_SUBSCRIBE"] });
    assert_eq!(tell(others).await, 204);
    settled().await;
    assert!(took().is_empty());

    let before = RUN.counts();
    assert_eq!(tell(lost(0, 4)).await, 204);
    settled().await;
    let again = took();
    assert_eq!(again.len(), 1, "{again:?}");
    let (at, mut event) = again[0].clone();
    assert_eq!(at, events(1));
    let members = event.as_object_mut().unwrap();
    assert_eq!(members.remove("udrRestartInd"), Some(true.into()));
    let since = members.remove("lastSynchronizationTime");
    assert!(since.is_some_and(|since| since.is_string()));
    assert_eq!((at, event), first[0], "the result as it was");
    assert_eq!(RUN.counts().restored, before.restored + 1);

    // Another AUSF has authenticated the UE since: no further try.
    STATUS.store(403, SeqCst);
    assert_eq!(tell(lost(1, 1)).await, 204);
    settled().await;
    assert_eq!(took().len(), 1);
    assert_eq!(RUN.counts().outdated, before.outdated + 1);

    // The UDM cannot serve: it is tried again.
    STATUS.store(503, SeqCst);
    assert_eq!(tell(lost(1, 1)).await, 204);
    tokio::time::sleep(Duration::from_millis(300)).await;
    STATUS.store(201, SeqCst);
    settled().await;
    assert_eq!(took().len(), 2);

    // The AMF deletes the authentication while its result is on its way: the removal is the
    // last word, and there is nothing to restore later.
    DELAY_MS.store(300, SeqCst);
    assert_eq!(tell(lost(1, 1)).await, 204);
    tokio::time::sleep(Duration::from_millis(150)).await;
    let deleted = crate::ausf_self().read().unwrap().auth_delete(&id);
    udm_report::withdraw(deleted.and_then(|d| d.report).expect("a result"));
    tokio::time::sleep(Duration::from_millis(500)).await;
    DELAY_MS.store(0, SeqCst);
    settled().await;
    let verbs: Vec<String> = took().into_iter().map(|(what, _)| what).collect();
    assert_eq!(verbs, [events(1), format!("PUT {}/event", &events(1)[5..])]);
    assert_eq!(tell(lost(1, 1)).await, 204);
    settled().await;
    assert!(took().is_empty());

    udm.stop().await.ok();
    *crate::ausf_self().write().unwrap() = crate::AusfContext::new();
}

#[test]
fn the_profile_asks_for_the_notification_3628() {
    let profile = subscribed(json!({}), "https://ausf.example:7777");
    let entry = &profile["defaultNotificationSubscriptions"][0];
    assert_eq!(entry["notificationType"], "DATA_RESTORATION_NOTIFICATION");
    let uri = format!(
        "https://ausf.example:7777{CALLBACK_PATH}/{}",
        TOKEN.as_str()
    );
    assert_eq!(entry["callbackUri"], uri);
    let wrong = Pace {
        at_once: 0,
        ..Pace::default()
    };
    assert!(configure(wrong).is_err());
}

#[test]
fn the_metrics_name_each_result_3628() {
    let mut out = String::new();
    let counts = Counts {
        waiting: 2,
        restored: 3,
        outdated: 4,
        given_up: 1,
    };
    render_counts(&mut out, &counts);
    let total = "ausf_udm_restoration_ues_total";
    for line in [
        "ausf_udm_restoration_waiting_ues 2".to_string(),
        format!("{total}{{result=\"restored\"}} 3"),
        format!("{total}{{result=\"authenticated_elsewhere\"}} 4"),
        format!("{total}{{result=\"given_up\"}} 1"),
    ] {
        assert!(out.lines().any(|l| l == line), "{line}\n{out}");
    }
}
