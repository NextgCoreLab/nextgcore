//! Notifications to consumers' callbacks, sent apart from the operation that caused
//! them (#2776).
//!
//! An operation queues its notifications after the UDR took its write, and answers. A
//! queue is one UE's notifications to one callback, sent in order by one task, so a
//! consumer that does not answer holds up nobody else. The queues are in memory: a
//! restart of the UDM loses what is in them.

use crate::uecm::UecmAccess;
use nextgcore_sbi::moved_consumer::Consumer;
use serde_json::Value;
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::Duration;
use tokio::sync::oneshot;

/// How long one attempt may take, connection included, also when the consumer moved.
pub(crate) const SEND_TIMEOUT: Duration = Duration::from_secs(5);
/// The most notifications waiting for one UE and callback.
const MAX_PER_CALLBACK: usize = 32;
/// The most notifications waiting for one host.
const MAX_PER_HOST: usize = 4096;
/// How often a notification that is retried is tried: about two minutes, with the
/// waits of [`crate::sdm_udr::retry_backoff`].
const TRIES: u32 = 8;

/// Under which condition a notification is still sent when its turn comes.
#[derive(Debug, Clone)]
pub(crate) enum Wanted {
    /// The SDM subscription of this ID is held.
    SdmSubscription(String),
    /// The EE subscription of this ID is held.
    EeSubscription(String),
    /// The AMF does not serve the UE over this access. It may have come back since: a
    /// late deregistration would end the new registration. Tried again when it fails.
    NotServedBy(String, UecmAccess),
    /// The registration for this PDU session has another `deregCallbackUri`: the one told
    /// has not registered it again. Tried again when it fails.
    SessionNotRegisteredHere(String),
}

#[derive(Debug)]
pub(crate) struct Notification {
    pub kind: nextgcore_sbi::callback::Callback,
    pub supi: String,
    pub callback: String,
    /// The NF whose callback it is, if it is known.
    pub consumer: Option<Consumer>,
    pub body: Value,
    /// What it is, for the log.
    pub what: String,
    pub wanted: Wanted,
}

type Key = (String, String);

/// The notifications that wait. A key is there exactly while its task runs.
#[derive(Default)]
struct Queues {
    waiting: HashMap<Key, VecDeque<(Notification, oneshot::Sender<bool>)>>,
    per_host: HashMap<String, usize>,
}

static QUEUES: Mutex<Option<Queues>> = Mutex::new(None);

fn host_of(callback: &str) -> String {
    callback.split('/').nth(2).unwrap_or_default().to_string()
}

fn with_queues<T>(f: impl FnOnce(&mut Queues) -> T) -> T {
    let mut queues = QUEUES.lock().unwrap_or_else(|e| e.into_inner());
    f(queues.get_or_insert_with(Queues::default))
}

/// Queue `notification`. The receiver gets whether the consumer answered it; it fails
/// when the notification was dropped, because too many wait.
pub(crate) fn send(notification: Notification) -> oneshot::Receiver<bool> {
    let (done, answered) = oneshot::channel();
    let key = (notification.supi.clone(), notification.callback.clone());
    let host = host_of(&notification.callback);
    let target = nextgcore_sbi::log_redact::redact_last_segment(&notification.callback);
    let what = notification.what.clone();
    let start = with_queues(|queues| {
        let of_host = queues.per_host.get(&host).copied().unwrap_or(0);
        let waiting = queues.waiting.get(&key).map_or(0, VecDeque::len);
        if of_host >= MAX_PER_HOST || waiting >= MAX_PER_CALLBACK {
            return None;
        }
        *queues.per_host.entry(host).or_default() += 1;
        let start = !queues.waiting.contains_key(&key);
        let queue = queues.waiting.entry(key.clone()).or_default();
        queue.push_back((notification, done));
        Some(start)
    });
    match start {
        Some(true) => {
            tokio::spawn(send_in_order(key));
        }
        Some(false) => {}
        None => log::warn!("{what} to {target} dropped: too many notifications wait for it"),
    }
    answered
}

/// Take the next notification of `key`, or end its queue.
fn next(key: &Key) -> Option<(Notification, oneshot::Sender<bool>)> {
    with_queues(|queues| {
        let taken = queues.waiting.get_mut(key).and_then(VecDeque::pop_front);
        if taken.is_none() {
            queues.waiting.remove(key);
            return None;
        }
        let host = host_of(&key.1);
        if let Some(waiting) = queues.per_host.get_mut(&host) {
            *waiting -= 1;
            if *waiting == 0 {
                queues.per_host.remove(&host);
            }
        }
        taken
    })
}

/// Send what waits for `key`, one after the other, until nothing does.
async fn send_in_order(key: Key) {
    while let Some((notification, done)) = next(&key) {
        // In a task of its own, so that a panic does not end the queue.
        let sent = tokio::spawn(async move { deliver(&notification).await }).await;
        let _ = done.send(sent.unwrap_or(false));
    }
}

/// One attempt: the status of the answer. The error does not name the callback whole.
async fn post(n: &Notification) -> Result<u16, String> {
    let sent = crate::sbi_path::udm_sbi_send_callback_notification(
        n.kind,
        &n.callback,
        n.consumer.as_ref(),
        &n.body,
    );
    match tokio::time::timeout(SEND_TIMEOUT, sent).await {
        Ok(answer) => answer.map(|resp| resp.status),
        Err(_) => Err(format!("no answer in {} s", SEND_TIMEOUT.as_secs())),
    }
}

/// Send `n` for as long as it is wanted. Whether the consumer answered.
async fn deliver(n: &Notification) -> bool {
    let what = &n.what;
    let target = nextgcore_sbi::log_redact::redact_last_segment(&n.callback);
    // #3638: no later try can reach it either.
    if !crate::sbi_path::is_callback_uri(&n.callback) {
        log::warn!("{what} not sent: the callback {target:?} is not an absolute http(s) URI");
        return false;
    }
    let tries = match n.wanted {
        Wanted::NotServedBy(..) | Wanted::SessionNotRegisteredHere(_) => TRIES,
        _ => 1,
    };
    for attempt in 1..=tries {
        if attempt > 1 {
            tokio::time::sleep(crate::sdm_udr::retry_backoff(attempt - 1)).await;
        }
        let problem = match is_wanted(n, attempt).await {
            Some(true) => match post(n).await {
                Ok(status) if !matches!(status, 408 | 429) && status < 500 => {
                    log::info!("{what} to {target}: status={status}");
                    return true;
                }
                Ok(status) => format!("status={status}"),
                Err(e) => e,
            },
            Some(false) => {
                log::info!("{what} to {target} is not wanted any more: not sent");
                return false;
            }
            None => "the UDR does not say who serves the UE".to_string(),
        };
        log::warn!("{what} to {target} failed (try {attempt} of {tries}): {problem}");
    }
    false
}

/// Whether `n` is still to be sent; `None` when it is not known.
async fn is_wanted(n: &Notification, attempt: u32) -> Option<bool> {
    match &n.wanted {
        Wanted::SdmSubscription(id) => Some(crate::sdm_udr::is_held(id)),
        Wanted::EeSubscription(id) => {
            let context = crate::context::udm_self();
            let held = context
                .read()
                .ok()?
                .ee_subscription_find_by_id(id)
                .is_some();
            Some(held)
        }
        Wanted::NotServedBy(amf, access) => {
            // The registration that caused it was stored just now. Later another UDM
            // may have stored one, so the UDR is asked.
            let serving = crate::uecm::registered_amf(&n.supi, *access, attempt > 1).await;
            Some(serving.ok()?.as_deref() != Some(amf.as_str()))
        }
        Wanted::SessionNotRegisteredHere(pdu_session_id) => {
            let serving = crate::uecm::session_callback(&n.supi, pdu_session_id).await;
            Some(serving.ok()?.as_ref() != Some(&n.callback))
        }
    }
}

/// Tests: wait until nothing is queued or being sent for `supi`, for at most 30 s. A test
/// that waits longer has a notification that is tried again and again.
#[cfg(test)]
pub(crate) async fn wait_idle(supi: &str) {
    let end = std::time::Instant::now() + Duration::from_secs(30);
    while with_queues(|q| q.waiting.keys().any(|(of, _)| of == supi)) {
        assert!(
            std::time::Instant::now() < end,
            "after 30 s there is still a notification for the UE"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::{udm_context_init, udm_self, UdmEeSubscription, UdmSdmSubscription};
    use nextgcore_sbi::message::{SbiRequest, SbiResponse};
    use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
    use serde_json::json;
    use std::sync::atomic::{AtomicU16, Ordering};
    use std::sync::Arc;

    type Seen = Arc<Mutex<Vec<(String, Value)>>>;

    /// A consumer that answers `status`, or never when it is 0. The server must be held.
    async fn consumer(status: u16) -> (SbiServer, String, Seen, Arc<AtomicU16>) {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let (seen, status) = (Seen::default(), Arc::new(AtomicU16::new(status)));
        let (sink, answer) = (Arc::clone(&seen), Arc::clone(&status));
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        server
            .start(move |req: SbiRequest| {
                let body = req.http.content.as_deref().unwrap_or("null");
                let body = serde_json::from_str(body).unwrap_or_default();
                sink.lock().unwrap().push((req.header.uri, body));
                let status = answer.load(Ordering::SeqCst);
                async move {
                    if status == 0 {
                        std::future::pending::<()>().await;
                    }
                    SbiResponse::with_status(status)
                }
            })
            .await
            .expect("consumer starts");
        (
            server,
            format!("http://127.0.0.1:{}", addr.port()),
            seen,
            status,
        )
    }

    fn hold_sdm(supi: &str) -> String {
        let sub = UdmSdmSubscription::for_supi(supi, None, None, Vec::new());
        let id = sub.id.clone();
        assert!(udm_self().read().unwrap().sdm_subscription_insert(sub));
        id
    }

    fn to(supi: &str, callback: &str, n: usize, wanted: Wanted) -> Notification {
        Notification {
            kind: nextgcore_sbi::callback::Callback::NUDM_SDM,
            supi: supi.to_string(),
            callback: callback.to_string(),
            consumer: None,
            body: json!({ "n": n }),
            what: "test".to_string(),
            wanted,
        }
    }

    async fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
        for _ in 0..500 {
            if done() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("{what}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // serializes the global UDM state
    async fn a_consumer_that_does_not_answer_holds_up_no_other_2776() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        udm_context_init(64, 64);
        let supi = "imsi-001010000027761";
        let held = Wanted::SdmSubscription(hold_sdm(supi));
        let (_dead, dead, dead_seen, _) = consumer(0).await;
        let (_well, well, well_seen, _) = consumer(204).await;
        let began = std::time::Instant::now();
        let mut unanswered = send(to(supi, &dead, 0, held.clone()));
        let answered: Vec<_> = (0..20)
            .map(|n| send(to(supi, &well, n, held.clone())))
            .collect();
        for answer in answered {
            assert_eq!(answer.await, Ok(true));
        }
        assert!(began.elapsed() < SEND_TIMEOUT, "{:?}", began.elapsed());
        let order: Vec<_> = well_seen
            .lock()
            .unwrap()
            .iter()
            .map(|s| s.1["n"].clone())
            .collect();
        assert_eq!(order, (0..20).map(|n| json!(n)).collect::<Vec<_>>());
        // The one it holds up gives up too, after one try.
        assert!(unanswered.try_recv().is_err());
        assert_eq!(unanswered.await, Ok(false));
        assert_eq!(dead_seen.lock().unwrap().len(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // serializes the global UDM state
    async fn what_waits_is_bounded_and_a_consumer_s_backlog_is_its_own_2776() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        udm_context_init(64, 64);
        let supi = "imsi-001010000027762";
        let id = hold_sdm(supi);
        let held = Wanted::SdmSubscription(id.clone());
        let (_dead, dead, dead_seen, _) = consumer(0).await;
        let first = send(to(supi, &dead, 0, held.clone()));
        wait_until("the first one is sent", || {
            !dead_seen.lock().unwrap().is_empty()
        })
        .await;
        let mut waiting: Vec<_> = (0..MAX_PER_CALLBACK + 1)
            .map(|n| send(to(supi, &dead, n, held.clone())))
            .collect();
        assert!(
            waiting.pop().unwrap().await.is_err(),
            "one too many is dropped"
        );
        let host = host_of(&dead);
        let count = |host: &String| with_queues(|q| q.per_host.get(host).copied());
        assert_eq!(count(&host), Some(MAX_PER_CALLBACK));
        // The subscription ends: what waited for it is not sent.
        udm_self().read().unwrap().sdm_subscription_remove(&id);
        assert_eq!(first.await, Ok(false));
        for answer in waiting {
            assert_eq!(answer.await, Ok(false));
        }
        assert_eq!(dead_seen.lock().unwrap().len(), 1);
        wait_until("the queue ends", || {
            count(&host).is_none()
                && with_queues(|q| !q.waiting.contains_key(&(supi.to_string(), dead.clone())))
        })
        .await;
        with_queues(|q| q.per_host.insert(host.clone(), MAX_PER_HOST));
        let ended = Wanted::EeSubscription("none".to_string());
        assert!(send(to(supi, &dead, 0, ended.clone())).await.is_err());
        with_queues(|q| q.per_host.remove(&host));
        assert_eq!(send(to(supi, &dead, 0, ended)).await, Ok(false));
    }

    /// An old AMF that comes back is told; one that serves the UE again is not.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // serializes the global UDM state
    async fn a_deregistration_is_retried_until_the_old_amf_answers_2776() {
        let _udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        udm_context_init(64, 64);
        let supi = "imsi-001010000027763";
        let serving = Arc::new(Mutex::new("amf-new"));
        let (udr_listener, udr_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let udr = SbiServer::on_listener(SbiServerConfig::new(udr_addr), udr_listener);
        let stored = Arc::clone(&serving);
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        udr.start(move |_req: SbiRequest| {
            let doc = json!({ "amfInstanceId": *stored.lock().unwrap() });
            async move {
                SbiResponse::with_status(200).with_body(doc.to_string(), "application/json")
            }
        })
        .await
        .expect("UDR starts");
        std::env::set_var("UDR_SBI_ADDR", "127.0.0.1");
        std::env::set_var("UDR_SBI_PORT", udr_addr.port().to_string());
        let _short = crate::sdm_udr::RetryBaseForTest::set(200);

        let (_amf, amf_uri, seen, status) = consumer(503).await;
        let old_amf = format!("{amf_uri}/dereg-notify/tok-2776-do-not-log");
        nextgcore_core::test_log::init();
        let gone = Wanted::NotServedBy("amf-old".to_string(), UecmAccess::ThreeGpp);
        let told = send(to(supi, &old_amf, 1, gone.clone()));
        wait_until("a second try", || seen.lock().unwrap().len() >= 2).await;
        status.store(204, Ordering::SeqCst);
        assert_eq!(told.await, Ok(true));

        status.store(503, Ordering::SeqCst);
        seen.lock().unwrap().clear();
        let told = send(to(supi, &old_amf, 2, gone));
        wait_until("a first try", || !seen.lock().unwrap().is_empty()).await;
        *serving.lock().unwrap() = "amf-old";
        assert_eq!(told.await, Ok(false), "it serves the UE again");
        // #789: the callback URI carries the AMF's token.
        let logged = nextgcore_core::test_log::captured(&host_of(&amf_uri));
        assert!(logged
            .iter()
            .any(|l| l.contains("/dereg-notify/<redacted>")));
        assert_eq!(nextgcore_core::test_log::captured("tok-2776").len(), 0);
        std::env::remove_var("UDR_SBI_ADDR");
        std::env::remove_var("UDR_SBI_PORT");
    }

    /// #3638: it is given up at once, before the UDR is asked.
    #[tokio::test]
    async fn a_callback_that_cannot_be_used_is_not_tried_again_3638() {
        let supi = "imsi-001010000027766";
        let limit = Duration::from_secs(5);
        for callback in [
            "",
            "/dereg",
            "ftp://smf.example.org/x",
            "http:///x",
            "http://h:x/",
        ] {
            for gone in [
                Wanted::SessionNotRegisteredHere("5".to_string()),
                Wanted::NotServedBy("amf-old".to_string(), UecmAccess::ThreeGpp),
            ] {
                let told = send(to(supi, callback, 1, gone));
                let told = tokio::time::timeout(limit, told).await;
                assert_eq!(told, Ok(Ok(false)), "{callback:?}");
            }
        }
    }

    /// #2777: an SMF that is busy is told again, unless it registered the session again
    /// with the same callback.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // serializes the global UDM state
    async fn the_old_smf_is_told_until_it_answers_2777() {
        let _udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        udm_context_init(64, 64);
        let supi = "imsi-001010000027765";
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let stored = Arc::new(Mutex::new("http://127.0.0.1:9/new".to_string()));
        let serving = Arc::clone(&stored);
        let (udr, udr_addr) =
            nextgcore_sbi::test_support::sbi_server_on_free_port(move |req: SbiRequest| {
                assert!(req.header.uri.ends_with("/smf-registrations/5"));
                let doc = json!({ "deregCallbackUri": *serving.lock().unwrap() });
                async move {
                    SbiResponse::with_status(200).with_body(doc.to_string(), "application/json")
                }
            })
            .await;
        std::env::set_var("UDR_SBI_ADDR", "127.0.0.1");
        std::env::set_var("UDR_SBI_PORT", udr_addr.port().to_string());
        let _short = crate::sdm_udr::RetryBaseForTest::set(200);
        let (_smf, uri, seen, status) = consumer(503).await;
        let gone = Wanted::SessionNotRegisteredHere("5".to_string());
        let told = send(to(supi, &uri, 1, gone.clone()));
        wait_until("a second try", || seen.lock().unwrap().len() >= 2).await;
        status.store(204, Ordering::SeqCst);
        assert_eq!(told.await, Ok(true));

        status.store(503, Ordering::SeqCst);
        seen.lock().unwrap().clear();
        let told = send(to(supi, &uri, 2, gone));
        wait_until("a first try", || !seen.lock().unwrap().is_empty()).await;
        *stored.lock().unwrap() = uri.clone();
        assert_eq!(told.await, Ok(false), "it has the session again");
        assert_eq!(seen.lock().unwrap().len(), 1);
        std::env::remove_var("UDR_SBI_ADDR");
        std::env::remove_var("UDR_SBI_PORT");
        udr.stop().await.expect("stop");
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // serializes the global UDM state
    async fn a_report_goes_only_to_an_ee_subscription_that_is_held_2776() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        udm_context_init(64, 64);
        let supi = "imsi-001010000027764";
        let (_consumer, uri, seen, _) = consumer(204).await;
        let sub = UdmEeSubscription::for_ue(supi, uri.clone(), "{}".to_string());
        let id = sub.id.clone();
        assert!(udm_self().read().unwrap().ee_subscription_insert(sub));
        let held = Wanted::EeSubscription(id.clone());
        assert_eq!(send(to(supi, &uri, 1, held.clone())).await, Ok(true));
        udm_self().read().unwrap().ee_subscription_remove(&id);
        assert_eq!(send(to(supi, &uri, 2, held)).await, Ok(false));
        assert_eq!(seen.lock().unwrap().len(), 1);
    }
}
