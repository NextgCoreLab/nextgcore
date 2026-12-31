//! The subscription at the NSSF to the slices of the tracking areas this AMF serves (TS 29.531
//! §5.3.2.3), for the Network Slice AS Groups of a registered UE (TS 23.501 §5.15.14, #3716).
//!
//! The NSSF gives a UE its groups with the slice selection of a registration. When it changes
//! them later, only a notification says so. The AMF compares what the NSSF tells of each area
//! with what it told last. For the areas with other groups the NGAP task then asks it again
//! about the UEs in them (`ngap_path::slice_group_updates`): a notification has the groups of
//! an area, and not what a UE gets of them.
//!
//! There is one subscription at a time. A new one takes its place before it expires, and when a
//! gNB brings an area that is not in it. An NSSF that lost it says nothing, so its lifetime is
//! short: the answer to the new one tells what was missed.

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use nextgcore_sbi::datetime::{epoch_to_rfc3339, now_epoch_secs, rfc3339_to_epoch};
use nextgcore_sbi::delegated::Producer;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::types::NfType;
use serde_json::{json, Value};

use crate::context::{ServedArea, Tai5gs};
use crate::nssf_availability;
use crate::sbi_path::{SbiError, SbiResult, SbiServiceType};

/// Where the NSSF sends its notifications, followed by `/{token}`.
pub const NOTIFY_PATH: &str = "/namf-callback/v1/nssai-availability-notify";

const SUBSCRIPTIONS_PATH: &str = "/nnssf-nssaiavailability/v1/nssai-availability/subscriptions";

const EVENT: &str = "SNSSAI_STATUS_CHANGE_REPORT";

/// ONSSAI and EANAN (TS 29.531 Table 6.2.8-1): an entry can be of several areas, and an empty
/// list says that no area has a slice.
pub(crate) const SUPPORTED_FEATURES: &str = "5";

/// The lifetime that is asked for. The NSSF can make it shorter.
const LIFETIME: Duration = Duration::from_secs(3600);

/// The new subscription is made at least this long before the old one expires.
const LEAST_LEAD: Duration = Duration::from_secs(60);

const PASS_INTERVAL: Duration = Duration::from_secs(10);

const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// The wait after a failure. It doubles with each further one, up to [`LONGEST_WAIT`].
const FIRST_WAIT: Duration = Duration::from_secs(30);
const LONGEST_WAIT: Duration = Duration::from_secs(600);

/// The wait after an answer of an NSSF that does not have the service.
const WAIT_WITHOUT_SERVICE: Duration = Duration::from_secs(3600);

/// The PLMN and the TAC.
type AreaKey = (String, String, u32);

fn key(area: &Tai5gs) -> AreaKey {
    (area.plmn_id.mcc(), area.plmn_id.mnc(), area.tac)
}

/// What the NSSF told last.
#[derive(Debug, Default)]
struct Told {
    /// The areas subscribed to.
    areas: Vec<Tai5gs>,
    /// The `nsagInfos` of an area, in an order of their own. An area that is not here has none.
    groups: HashMap<AreaKey, Vec<String>>,
}

impl Told {
    /// Take over the `authorizedNssaiAvailabilityData`, which is of every area subscribed to
    /// (TS 29.531 Table 6.2.6.2.10-1). The areas that have other groups than before.
    fn update(&mut self, data: &[Value]) -> Vec<Tai5gs> {
        let mut changed = Vec::new();
        for area in &self.areas {
            let now = groups_in(data, area);
            let before = self.groups.insert(key(area), now.clone());
            if before.unwrap_or_default() != now {
                changed.push(area.clone());
            }
        }
        changed
    }
}

/// The `nsagInfos` of the entries for `area`, sorted.
fn groups_in(data: &[Value], area: &Tai5gs) -> Vec<String> {
    let (mcc, mnc) = (area.plmn_id.mcc(), area.plmn_id.mnc());
    let is_for = |list: Value| crate::sbi_path::info_serves_tai(&list, (&mcc, &mnc), area.tac);
    let has_more = |entry: &Value| {
        ["taiList", "taiRangeList"]
            .iter()
            .any(|n| !entry[n].is_null())
    };
    let mut groups: Vec<String> = data
        .iter()
        .filter(|entry| {
            is_for(json!({ "taiList": [entry["tai"]] }))
                || (has_more(entry) && is_for((*entry).clone()))
        })
        .filter_map(|entry| entry["nsagInfos"].as_array())
        .flatten()
        .map(Value::to_string)
        .collect();
    groups.sort_unstable();
    groups.dedup();
    groups
}

type Shared = Arc<Mutex<Told>>;

/// The tokens of the notification URIs in use. There can be two for a moment.
fn tokens() -> std::sync::MutexGuard<'static, HashMap<String, Shared>> {
    static TOKENS: OnceLock<Mutex<HashMap<String, Shared>>> = OnceLock::new();
    let tokens = TOKENS.get_or_init(Default::default).lock();
    tokens.unwrap_or_else(|e| e.into_inner())
}

/// Whether a notification can come with `token`.
pub(crate) fn holds_token(token: &str) -> bool {
    tokens().contains_key(token)
}

/// A token in use, until it is dropped.
#[derive(Debug)]
struct Token(String);

impl Token {
    fn new(told: &Shared) -> Self {
        let token = uuid::Uuid::new_v4().simple().to_string();
        tokens().insert(token.clone(), Arc::clone(told));
        Self(token)
    }
}

impl Drop for Token {
    fn drop(&mut self) {
        tokens().remove(&self.0);
    }
}

/// Take over the notification that came with `token`. The areas whose groups changed, `None`
/// when the token is not in use.
pub(crate) fn notified(token: &str, body: &Value) -> Option<Vec<Tai5gs>> {
    let told = Arc::clone(tokens().get(token)?);
    // Without the member it is of another event.
    let data = body["authorizedNssaiAvailabilityData"].as_array();
    let changed = data.map(|data| lock(&told).update(data));
    Some(changed.unwrap_or_default())
}

fn lock(told: &Shared) -> std::sync::MutexGuard<'_, Told> {
    told.lock().unwrap_or_else(|e| e.into_inner())
}

/// Whether the verified certificate of `request` may send a notification: the one of an NSSF, or
/// of an SCP that passes it on.
pub(crate) fn is_from_an_nssf(request: &SbiRequest) -> bool {
    let types = &request.peer_cert_nf_types;
    let is = |t: &String, nf: &str| t.trim().eq_ignore_ascii_case(nf);
    let is_nssf = !types.is_empty() && types.iter().all(|t| is(t, "NSSF"));
    let is_scp = nextgcore_sbi::owner_binding::is_relay_certificate(types)
        && types.iter().any(|t| is(t, "SCP"));
    is_nssf || is_scp
}

/// Why the NSSF did not do what it was asked.
#[derive(Debug)]
pub(crate) enum Failure {
    /// No NSSF is configured or known.
    NoNssf,
    /// The NSSF answered 404 or 501: it does not have the service.
    NoService(u16),
    Other(String),
}

/// When the NSSF is asked again after a failure.
#[derive(Debug, Default)]
pub(crate) struct Attempts {
    failures: u32,
    /// Not to be tried before.
    next_try: Option<Instant>,
    /// The failure that the log has already.
    logged: Option<std::mem::Discriminant<Failure>>,
}

impl Attempts {
    pub(crate) fn are_due(&self, now: Instant) -> bool {
        self.next_try.is_none_or(|at| now >= at)
    }

    /// `what` failed, with this effect.
    pub(crate) fn failed(&mut self, what: &str, failure: &Failure, now: Instant) {
        let doubled = FIRST_WAIT.saturating_mul(1 << self.failures.min(8));
        self.failures += 1;
        let wait = match failure {
            Failure::NoService(_) => WAIT_WITHOUT_SERVICE,
            _ => doubled.min(LONGEST_WAIT),
        };
        self.next_try = Some(now + wait);
        let kind = std::mem::discriminant(failure);
        let is_new = self.logged.replace(kind) != Some(kind);
        let level = match failure {
            Failure::Other(_) | Failure::NoService(_) if is_new => log::Level::Warn,
            _ => log::Level::Debug,
        };
        let why = match failure {
            Failure::NoNssf => "no NSSF is configured or known".to_string(),
            Failure::NoService(status) => format!("the NSSF has no such service ({status})"),
            Failure::Other(why) => why.clone(),
        };
        log::log!(
            level,
            "{what}: {why}. The next attempt is in {}s, and is not logged when it fails in the \
             same way",
            wait.as_secs()
        );
    }
}

/// The subscription that the NSSF has.
#[derive(Debug)]
struct Held {
    id: String,
    /// The NSSF that has it. `None` when the SCP chose one and did not name it.
    at: Option<Producer>,
    renew_at: Instant,
    expires_at: Instant,
    areas: Vec<Tai5gs>,
    _token: Token,
}

/// The subscription of this AMF, and when it is to be made again.
#[derive(Debug, Default)]
pub(crate) struct NssfSubscription {
    held: Option<Held>,
    told: Shared,
    attempts: Attempts,
    /// This AMF ends: nothing is made any more.
    is_over: bool,
}

impl NssfSubscription {
    /// Subscribe to `areas` at the NSSF that `find` gives, if it is time to. The areas whose
    /// groups changed since the NSSF told of them last.
    async fn maintain<F: Future<Output = SbiResult<Producer>>>(
        &mut self,
        areas: Vec<Tai5gs>,
        own: (&str, &str),
        now: Instant,
        find: impl FnOnce() -> F,
    ) -> Vec<Tai5gs> {
        // An area that is served no more stays in it until it is made again.
        let is_enough = self.held.as_ref().is_some_and(|held| {
            now < held.renew_at && areas.iter().all(|area| held.areas.contains(area))
        });
        if is_enough {
            return Vec::new();
        }
        if areas.is_empty() {
            self.end().await;
            return Vec::new();
        }
        if !self.attempts.are_due(now) {
            self.drop_expired(now);
            return Vec::new();
        }
        lock(&self.told).areas.clone_from(&areas);
        let made = match find().await {
            Ok(nssf) => subscribe(&nssf, areas, own, now, &self.told).await,
            Err(SbiError::NfInstanceNotFound) => Err(Failure::NoNssf),
            Err(e) => Err(Failure::Other(e.to_string())),
        };
        match made {
            Ok((held, data)) => {
                self.end().await;
                log::info!(
                    "Subscribed at the NSSF to the slices of {} tracking areas",
                    held.areas.len()
                );
                self.held = Some(held);
                self.attempts = Attempts::default();
                lock(&self.told).update(&data)
            }
            Err(failure) => {
                self.attempts.failed(
                    "No subscription to the slices of the tracking areas, so registered UEs do \
                     not hear of changed slice groups",
                    &failure,
                    now,
                );
                self.drop_expired(now);
                Vec::new()
            }
        }
    }

    /// Make a new subscription, for its answer.
    fn make_again(&mut self, now: Instant) {
        if let Some(held) = &mut self.held {
            held.renew_at = now;
        }
    }

    fn drop_expired(&mut self, now: Instant) {
        self.held.take_if(|held| held.expires_at <= now);
    }

    /// End the subscription at the NSSF, if there is one.
    async fn end(&mut self) {
        let Some(held) = self.held.take() else {
            return;
        };
        let Some(at) = &held.at else {
            return;
        };
        let id = nextgcore_sbi::uri_encode::encode_query_value(&held.id);
        let request = SbiRequest::delete(format!("{SUBSCRIPTIONS_PATH}/{id}"));
        match send(at, request).await {
            Ok(response) if response.is_success() || response.status == 404 => {}
            Ok(response) => log::debug!("The NSSF does not end the subscription: {response:?}"),
            Err(_) => log::debug!("The NSSF was not told of the end of the subscription"),
        }
    }
}

pub(crate) async fn send(nssf: &Producer, request: SbiRequest) -> Result<SbiResponse, Failure> {
    let client = crate::sbi_path::producer_client(nssf, NfType::Nssf);
    match tokio::time::timeout(REQUEST_TIMEOUT, client.send_request(request)).await {
        Ok(Ok(response)) => Ok(response),
        Ok(Err(nextgcore_sbi::error::SbiError::NoProducer(_))) => Err(Failure::NoNssf),
        Ok(Err(e)) => Err(Failure::Other(e.to_string())),
        Err(_) => Err(Failure::Other(format!(
            "no answer in {}s",
            REQUEST_TIMEOUT.as_secs()
        ))),
    }
}

/// The NSSF answered `status`.
pub(crate) fn refused(status: u16) -> Failure {
    match status {
        404 | 501 => Failure::NoService(status),
        _ => Failure::Other(format!("the NSSF answered {status}")),
    }
}

/// Subscribe to `areas` at `nssf`. The subscription, and what the NSSF tells of the areas now.
/// `own` are the NF instance ID and the notification URI without its token.
async fn subscribe(
    nssf: &Producer,
    areas: Vec<Tai5gs>,
    (nf_id, notify_base): (&str, &str),
    now: Instant,
    told: &Shared,
) -> Result<(Held, Vec<Value>), Failure> {
    // A notification can come before the answer.
    let token = Token::new(told);
    let body = json!({
        "nfNssaiAvailabilityUri": format!("{notify_base}/{}", token.0),
        "taiList": areas.iter().map(crate::namf_server::tai_json).collect::<Vec<_>>(),
        "event": EVENT,
        "expiry": epoch_to_rfc3339(now_epoch_secs() + LIFETIME.as_secs()),
        "amfId": nf_id,
        "supportedFeatures": SUPPORTED_FEATURES,
    });
    let request = SbiRequest::post(SUBSCRIPTIONS_PATH)
        .with_json_body(&body)
        .map_err(|e| Failure::Other(e.to_string()))?;
    let response = send(nssf, request).await?;
    if response.status != 201 {
        return Err(refused(response.status));
    }
    let content = response.http.content.as_deref().unwrap_or_default();
    let mut created: Value = serde_json::from_str(content).unwrap_or_default();
    let Some(id) = created["subscriptionId"].as_str().map(str::to_string) else {
        return Err(Failure::Other("a 201 without subscriptionId".to_string()));
    };
    let expiry = created["expiry"].as_str().and_then(rfc3339_to_epoch);
    let lifetime = expiry.map_or(LIFETIME, |at| {
        Duration::from_secs(at.saturating_sub(now_epoch_secs()))
    });
    let lead = (lifetime / 4).max(LEAST_LEAD);
    let service = nextgcore_sbi::types::SbiServiceType::NnssfNssaiavailability;
    let at = crate::sbi_path::made_at(nssf, &response, NfType::Nssf, service).await;
    let held = Held {
        id,
        at: at.ok().map(|(host, port)| Producer::At(host, port)),
        renew_at: now + lifetime.saturating_sub(lead),
        expires_at: now + lifetime,
        areas,
        _token: token,
    };
    let data = match created["authorizedNssaiAvailabilityData"].take() {
        Value::Array(data) => data,
        _ => Vec::new(),
    };
    Ok((held, data))
}

/// Hand the areas with other groups to the NGAP task.
pub(crate) fn groups_changed_in(areas: Vec<Tai5gs>) {
    if areas.is_empty() {
        return;
    }
    let ctx = crate::context::amf_self();
    let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
    ctx.slice_groups_changed_add(areas);
}

fn of_this_amf() -> &'static tokio::sync::Mutex<NssfSubscription> {
    static OURS: OnceLock<tokio::sync::Mutex<NssfSubscription>> = OnceLock::new();
    OURS.get_or_init(Default::default)
}

static NSSF_HAS_CHANGED: AtomicBool = AtomicBool::new(false);

/// The NRF told of a change of an NSSF. It can have been started again, without what it knew.
pub(crate) fn nssf_has_changed() {
    NSSF_HAS_CHANGED.store(true, Ordering::Relaxed);
}

/// Bring the report, if there is to be one, and the subscription up to date. The areas whose
/// groups changed.
async fn pass<F: Future<Output = SbiResult<Producer>>>(
    ours: &mut NssfSubscription,
    report: Option<&mut nssf_availability::Report>,
    served: Vec<ServedArea>,
    nssf_has_changed: bool,
    own: (&str, &str),
    now: Instant,
    find: impl Fn() -> F,
) -> Vec<Tai5gs> {
    if ours.is_over {
        return Vec::new();
    }
    if nssf_has_changed {
        ours.make_again(now);
    }
    if let Some(report) = report {
        if nssf_has_changed {
            report.make_again(now);
        }
        // The NSSF does not notify an AMF of its own change (TS 29.531 §5.3.2.3.1).
        if report.maintain(&served, own.0, now, &find).await {
            ours.make_again(now);
        }
    }
    let areas = served.into_iter().map(|one| one.area).collect();
    ours.maintain(areas, own, now, &find).await
}

/// Keep the report of the slices served here and the subscription, on a task of its own.
pub fn spawn_maintainer() {
    tokio::spawn(async {
        let nf_id = nextgcore_sbi::nf_instance_id::nf_instance_id(NfType::Amf).to_string();
        let notify_base = format!("{}{NOTIFY_PATH}", crate::sbi_path::advertised_sbi_base());
        let mut tick = tokio::time::interval(PASS_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let find = || crate::sbi_path::producer(SbiServiceType::NnssfNssaiavailability);
            let own = (nf_id.as_str(), notify_base.as_str());
            let (served, reports) = {
                let ctx = crate::context::amf_self();
                let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
                (ctx.served_areas(), ctx.report_slices)
            };
            let mut ours = of_this_amf().lock().await;
            let mut report = nssf_availability::of_this_amf().lock().await;
            let report = reports.then_some(&mut *report);
            let has_changed = NSSF_HAS_CHANGED.swap(false, Ordering::Relaxed);
            let now = Instant::now();
            let changed = pass(&mut ours, report, served, has_changed, own, now, find).await;
            groups_changed_in(changed);
        }
    });
}

/// End both. The maintainer goes on until the process is gone, and makes them no more.
async fn end_for_good(ours: &mut NssfSubscription, report: &mut nssf_availability::Report) {
    ours.is_over = true;
    ours.end().await;
    report.end().await;
}

/// End the subscription and the report when this AMF ends.
pub async fn shutdown() {
    let end = async {
        let mut ours = of_this_amf().lock().await;
        let mut report = nssf_availability::of_this_amf().lock().await;
        end_for_good(&mut ours, &mut report).await;
    };
    if tokio::time::timeout(REQUEST_TIMEOUT, end).await.is_err() {
        log::warn!("The NSSF was not told that this AMF ends");
    }
}

#[cfg(test)]
#[path = "nssf_subscription_tests.rs"]
mod tests;
