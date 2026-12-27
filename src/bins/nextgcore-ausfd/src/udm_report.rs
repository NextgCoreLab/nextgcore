//! What the UDM is told about an authentication: its result
//! (Nudm_UEAuthentication_ResultConfirmation, TS 29.503 §5.4.2.3.2) and, when
//! the AMF deletes it, that the result no longer counts (§5.4.2.3.3).
//!
//! The UDM keeps one result per SUPI and serving network, so what it is told
//! about one of these goes out in order, one request at a time. A request that
//! fails for a passing reason is sent again after each of `PAUSES`, unless a
//! newer result makes it pointless (#2649).
//!
//! The UDM may have stored a result whose answer was lost. To remove one, the
//! AUSF then sends the result again: the answer says where it is (#3293).
//!
//! After a data loss at the UDR a result is given again (#3628), in the same order
//! with the others.

use crate::context::{AusfUe, AuthResult, AuthType};
use nextgcore_sbi::data_loss::mark_as_restoration;
use nextgcore_sbi::delegated::Producer;
use nextgcore_sbi::error::SbiResult;
use nextgcore_sbi::message::SbiResponse;
use nextgcore_sbi::restoration_run::Outcome;
use nextgcore_sbi::subscriber::Subscriber;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::sync::{oneshot, Notify};

/// The pause before each new try. The numbers are this implementation's choice.
#[cfg(not(test))]
const PAUSES: [Duration; 5] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(8),
    Duration::from_secs(16),
];
#[cfg(test)]
pub(crate) const PAUSES: [Duration; 3] = [
    Duration::from_millis(100),
    Duration::from_millis(200),
    Duration::from_millis(400),
];

#[cfg(test)]
const ANSWER_LIMIT: Duration = Duration::from_secs(2);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The result of one authentication, as the UDM is told it.
pub struct AuthReport {
    ctx_id: String,
    supi: String,
    routing_indicator: Option<String>,
    serving_network_name: String,
    method: &'static str,
    success: bool,
    /// When the authentication ended, not when the report goes out
    time_stamp: String,
    stored: Mutex<Stored>,
    /// When a UDM took the result last, in UNIX seconds
    told_at: Mutex<Option<i64>>,
}

/// The subscriber is not in it.
impl std::fmt::Debug for AuthReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthReport")
            .field("ctx_id", &self.ctx_id)
            .field("method", &self.method)
            .field("success", &self.success)
            .finish_non_exhaustive()
    }
}

/// What is known of the result at the UDM.
#[derive(Clone)]
enum Stored {
    /// No UDM has it.
    No,
    /// A UDM may have it: it did not answer, or not with a usable path (#3293).
    Maybe,
    /// The UDM that answered, and the path it gave
    At(Producer, String),
}

impl AuthReport {
    pub(crate) fn supi(&self) -> &str {
        &self.supi
    }

    /// When a UDM took the result last, in UNIX seconds.
    pub(crate) fn told_at(&self) -> Option<i64> {
        *lock(&self.told_at)
    }

    pub(crate) fn subscriber(&self) -> Subscriber<'_> {
        Subscriber {
            routing_indicator: self.routing_indicator.as_deref(),
            ..Subscriber::named(&self.supi)
        }
    }

    /// The report of the result in `ue`. `None` if the subscriber or the
    /// serving network is not known.
    pub(crate) fn of(ue: &AusfUe) -> Option<Arc<Self>> {
        Some(Arc::new(Self {
            ctx_id: ue.ctx_id.clone(),
            supi: ue.supi.clone()?,
            routing_indicator: ue.routing_indicator.clone(),
            serving_network_name: ue.serving_network_name.clone()?,
            method: match ue.auth_type {
                AuthType::FiveGAka => "5G_AKA",
                AuthType::EapAkaPrime => "EAP_AKA_PRIME",
                AuthType::EapTls => "EAP_TLS",
            },
            success: ue.auth_result == AuthResult::AuthenticationSuccess,
            time_stamp: crate::nudm_build::get_current_timestamp(),
            stored: Mutex::new(Stored::No),
            told_at: Mutex::default(),
        }))
    }

    /// `udm` took the result with this answer.
    fn is_told(&self, udm: &Producer, response: &SbiResponse) {
        *lock(&self.stored) = event_path(response).map_or(Stored::Maybe, |path| {
            Stored::At(udm.of_answer(response), path)
        });
        let now = nextgcore_sbi::datetime::now_epoch_secs();
        *lock(&self.told_at) = i64::try_from(now).ok();
    }

    /// A request with the result has no answer: the UDM may have it. A path that
    /// is known stays known.
    fn may_be_stored(&self) {
        let mut stored = lock(&self.stored);
        if matches!(*stored, Stored::No) {
            *stored = Stored::Maybe;
        }
    }

    /// The `AuthEvent` (TS 29.503 §6.3.6.2.7).
    async fn event(&self) -> serde_json::Value {
        serde_json::json!({
            "nfInstanceId": crate::app::own_instance_id().await,
            "success": self.success,
            "authType": self.method,
            "timeStamp": self.time_stamp,
            "servingNetworkName": self.serving_network_name,
        })
    }
}

/// Something to tell the UDM.
enum Step {
    /// The result
    Tell(Arc<AuthReport>),
    /// That it no longer counts
    Withdraw(Arc<AuthReport>),
    /// The result again, once, to this UDM ([`restore`])
    Restore(Arc<AuthReport>, Producer, oneshot::Sender<Outcome>),
}

impl Step {
    fn report(&self) -> &Arc<AuthReport> {
        match self {
            Self::Tell(report) | Self::Withdraw(report) | Self::Restore(report, ..) => report,
        }
    }

    fn name(&self) -> &'static str {
        match self {
            Self::Tell(_) => "result",
            Self::Withdraw(_) => "removal",
            Self::Restore(..) => "restored result",
        }
    }

    /// Whether `later` makes another try of this one pointless: a newer result
    /// replaces this one at the UDM, and a result that is withdrawn before the
    /// UDM has it need not be told ([`send_removal`] does it when the UDM may
    /// have it).
    fn replaced_by(&self, later: &Step) -> bool {
        match (self, later) {
            (_, Self::Tell(_)) => true,
            (Self::Tell(told) | Self::Restore(told, ..), Self::Withdraw(withdrawn)) => {
                Arc::ptr_eq(told, withdrawn)
            }
            (Self::Withdraw(_), Self::Withdraw(_)) => false,
            // It does not come while anything waits.
            (_, Self::Restore(..)) => false,
        }
    }
}

/// SUPI and serving network name
type Key = (String, String);

/// What waits for one [`Key`]. It exists as long as a task works on it.
struct Queue {
    steps: VecDeque<Step>,
    /// Told of every new step
    added: Arc<Notify>,
}

static QUEUES: LazyLock<Mutex<HashMap<Key, Queue>>> = LazyLock::new(Mutex::default);

/// Tell the UDM the result, in the background. An older one of the same SUPI
/// and serving network that still waits is dropped.
pub(crate) fn tell(report: Arc<AuthReport>) {
    add(Step::Tell(report));
}

/// Tell the UDM that the result no longer counts, in the background. This also
/// holds if the UDM has not answered [`tell`] yet.
pub(crate) fn withdraw(report: Arc<AuthReport>) {
    add(Step::Withdraw(report));
}

/// Give `udm` the result again after a data loss, once. [`Outcome::Later`] while something else
/// is told about the same subscriber, [`Outcome::Nothing`] when that made it pointless.
pub(crate) async fn restore(report: Arc<AuthReport>, udm: Producer) -> Outcome {
    let key = (report.supi.clone(), report.serving_network_name.clone());
    if lock(&QUEUES).contains_key(&key) {
        return Outcome::Later;
    }
    let (done, outcome) = oneshot::channel();
    add(Step::Restore(report, udm, done));
    outcome.await.unwrap_or(Outcome::Nothing)
}

fn add(step: Step) {
    let report = step.report();
    let key = (report.supi.clone(), report.serving_network_name.clone());
    let mut queues = lock(&QUEUES);
    if let Some(queue) = queues.get_mut(&key) {
        queue.steps.retain(|waiting| !waiting.replaced_by(&step));
        queue.steps.push_back(step);
        queue.added.notify_one();
        return;
    }
    let added = Arc::new(Notify::new());
    let queue = Queue {
        steps: VecDeque::from([step]),
        added: added.clone(),
    };
    queues.insert(key.clone(), queue);
    tokio::spawn(work(Worker { key, added }));
}

/// The task of one queue. When it ends, however it ends, its queue goes.
struct Worker {
    key: Key,
    added: Arc<Notify>,
}

impl Worker {
    /// The next step. `None`: there is none, and the queue is gone.
    fn next(&self) -> Option<Step> {
        let mut queues = lock(&QUEUES);
        let step = queues.get_mut(&self.key)?.steps.pop_front();
        if step.is_none() {
            queues.remove(&self.key);
        }
        step
    }

    fn is_replaced(&self, step: &Step) -> bool {
        lock(&QUEUES)
            .get(&self.key)
            .is_some_and(|queue| queue.steps.iter().any(|later| step.replaced_by(later)))
    }

    /// Wait `pause`, or until `step` is replaced; whether it was.
    async fn replaced_within(&self, pause: Duration, step: &Step) -> bool {
        let replaced = async {
            while !self.is_replaced(step) {
                self.added.notified().await;
            }
        };
        tokio::time::timeout(pause, replaced).await.is_ok()
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        let mut queues = lock(&QUEUES);
        // Not the queue of a later worker
        if queues
            .get(&self.key)
            .is_some_and(|queue| Arc::ptr_eq(&queue.added, &self.added))
        {
            queues.remove(&self.key);
        }
    }
}

async fn work(worker: Worker) {
    while let Some(step) = worker.next() {
        let step = match step {
            Step::Restore(report, udm, done) => {
                let _ = done.send(send_again(&report, &udm).await);
                continue;
            }
            step => step,
        };
        let (what, ctx_id) = (step.name(), &step.report().ctx_id);
        let mut pauses = PAUSES.into_iter();
        let mut first = true;
        while let Err(failure) = send(&step, first).await {
            first = false;
            let pause = pauses.next().filter(|_| failure.may_pass);
            let Some(pause) = pause else {
                log::warn!(
                    "[{ctx_id}] UDM not told the {what}, given up: {}",
                    failure.why
                );
                crate::metrics::udm_report_given_up(what);
                break;
            };
            log::info!(
                "[{ctx_id}] UDM not told the {what}, next try in {pause:?}: {}",
                failure.why
            );
            if worker.replaced_within(pause, &step).await {
                log::info!("[{ctx_id}] The {what} is out of date, not sent again");
                break;
            }
        }
    }
}

struct Failure {
    why: String,
    /// Whether the same request may succeed later
    may_pass: bool,
}

impl Failure {
    fn passing(why: impl ToString) -> Self {
        Self {
            why: why.to_string(),
            may_pass: true,
        }
    }

    fn of_status(status: u16) -> Self {
        Self {
            why: format!("status {status}"),
            may_pass: status >= 500 || matches!(status, 408 | 429),
        }
    }
}

async fn send(step: &Step, first: bool) -> Result<(), Failure> {
    match step {
        Step::Tell(report) => send_result(report).await,
        Step::Withdraw(report) => send_removal(report, first).await,
        // It is sent by `work`, and not tried again here.
        Step::Restore(..) => Ok(()),
    }
}

/// The result of an authentication for a UDM that may have lost it (TS 23.527 §6.7.2).
async fn send_again(report: &AuthReport, udm: &Producer) -> Outcome {
    let client = crate::app::udm_client(udm, report.subscriber()).await;
    let mut event = report.event().await;
    mark_as_restoration(&mut event, report.told_at());
    let path = format!("/nudm-ueau/v1/{}/auth-events", report.supi);
    let result = answer(client.post_json(&path, &event)).await;
    let outcome = Outcome::of_answer(&result);
    match result {
        Ok(response) if outcome == Outcome::Done => report.is_told(udm, &response),
        // Another AUSF has authenticated the UE since.
        Ok(response) if is_outdated(&response) => return Outcome::Outdated,
        _ => {}
    }
    outcome
}

/// TS 29.503 names no cause for this; it is one of TS 29.500 Table 5.2.7.2-1.
fn is_outdated(response: &SbiResponse) -> bool {
    let body = response.http.content.as_deref().unwrap_or_default();
    let problem: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
    response.status == 403 && problem["cause"] == "MODIFICATION_NOT_ALLOWED"
}

/// `POST {supi}/auth-events`. The `Location` of the answer is kept.
async fn send_result(report: &AuthReport) -> Result<(), Failure> {
    let subscriber = report.subscriber();
    let udm = crate::app::choose_udm(subscriber).await;
    let udm = udm.map_err(Failure::passing)?;
    let client = crate::app::udm_client(&udm, subscriber).await;
    let path = format!("/nudm-ueau/v1/{}/auth-events", report.supi);
    log::debug!("Sending UDM auth result: POST {path}");
    let event = report.event().await;
    let response = match answer(client.post_json(&path, &event)).await {
        Ok(response) => response,
        Err(e) => {
            if !e.is_undelivered() {
                report.may_be_stored();
            }
            return Err(Failure::passing(e));
        }
    };
    if !response.is_success() {
        // 504: a proxy got no answer from the UDM.
        if response.status == 504 {
            report.may_be_stored();
        }
        return Err(Failure::of_status(response.status));
    }
    report.is_told(&udm, &response);
    Ok(())
}

/// The answer to `request`. A test waits less long for it than the client does.
async fn answer(
    request: impl std::future::Future<Output = SbiResult<SbiResponse>>,
) -> SbiResult<SbiResponse> {
    #[cfg(test)]
    let request = async {
        let answer = tokio::time::timeout(ANSWER_LIMIT, request).await;
        answer.unwrap_or(Err(nextgcore_sbi::error::SbiError::Timeout))
    };
    request.await
}

/// `PUT {supi}/auth-events/{authEventId}` with `authRemovalInd`, first to the
/// UDM that stored the result, then to any. Nothing to do if none did. If one
/// may have, the result is sent again before, for its path (#3293).
async fn send_removal(report: &AuthReport, first: bool) -> Result<(), Failure> {
    let path_unknown = matches!(*lock(&report.stored), Stored::Maybe);
    if path_unknown {
        send_result(report).await?;
    }
    let (stored_at, path) = match lock(&report.stored).clone() {
        Stored::At(udm, path) => (udm, path),
        Stored::No => {
            log::debug!("[{}] The UDM holds no result to remove", report.ctx_id);
            return Ok(());
        }
        Stored::Maybe => {
            return Err(Failure {
                why: "the UDM does not say where the result is".to_string(),
                may_pass: false,
            })
        }
    };
    let udm = if first {
        stored_at
    } else {
        let other = crate::app::choose_udm(report.subscriber()).await;
        other.map_err(Failure::passing)?
    };
    let client = crate::app::udm_client(&udm, report.subscriber()).await;
    let mut event = report.event().await;
    event["authRemovalInd"] = true.into();
    log::debug!("Removing UDM auth result: PUT {path}");
    let response = client
        .put_json(&path, &event)
        .await
        .map_err(Failure::passing)?;
    match response.status {
        // 404: a newer result replaced it, or the UDM lost it
        404 => Ok(()),
        _ if response.is_success() => Ok(()),
        status => Err(Failure::of_status(status)),
    }
}

/// The path of the result's resource in the `Location` of the UDM's answer,
/// an absolute URI or a path. A host in it is not followed: the UDM that
/// answered is the one that is asked.
fn event_path(response: &SbiResponse) -> Option<String> {
    let location = response.http.get_header("Location")?.trim();
    let path = match location.split_once("://") {
        Some((_, rest)) => &rest[rest.find('/')?..],
        None => location,
    };
    let (_, id) = path.rsplit_once("/auth-events/")?;
    let usable = path.starts_with('/')
        && !id.is_empty()
        && !id.contains(['/', '?', '#'])
        && path.bytes().all(|b| b.is_ascii_graphic());
    if !usable {
        log::warn!("The Location the UDM gave for an authentication result is not usable");
    }
    usable.then(|| path.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_event_path_is_taken_from_the_location() {
        const PATH: &str = "/nudm-ueau/v1/imsi-1/auth-events/e1";
        for (location, path) in [
            (PATH.to_string(), Some(PATH)),
            (format!("http://other.example:80{PATH}"), Some(PATH)),
            (String::new(), None),
            ("http://other.example".to_string(), None),
            ("e1".to_string(), None),
            ("/nudm-ueau/v1/imsi-1/auth-events/".to_string(), None),
            ("/nudm-ueau/v1/imsi-1/auth-events/e1/x".to_string(), None),
            (format!("{PATH}?a=b"), None),
            (format!("{PATH} x"), None),
        ] {
            let answer = SbiResponse::with_status(201).with_header("Location", location.clone());
            assert_eq!(event_path(&answer).as_deref(), path, "{location:?}");
        }
        assert!(event_path(&SbiResponse::with_status(201)).is_none());
    }

    #[test]
    fn a_debug_text_names_no_subscriber() {
        let mut ue = AusfUe::new("suci-1");
        ue.supi = Some("imsi-001010000002645".to_string());
        ue.serving_network_name = Some("5G:mnc001.mcc001.3gppnetwork.org".to_string());
        let text = format!("{:?}", AuthReport::of(&ue).unwrap());
        assert!(
            text.contains(&ue.ctx_id) && !text.contains("0000002645"),
            "{text}"
        );
    }
}
