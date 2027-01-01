//! SMS over NAS at the AMF (TS 23.502 §4.13.3, TS 24.501 §5.5.1.2.4, TS 29.540, #3865): which
//! SMSF serves a UE, and the requests to it.
//!
//! The AMF passes the messages on and does not read them. Neither they nor the numbers in
//! them are for the log, at any level.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use nextgcore_sbi::client::SbiClient;
use nextgcore_sbi::constants::{content_type, custom_header::SENDER_TIMESTAMP};
use nextgcore_sbi::context::{global_context, NfInstance};
use nextgcore_sbi::datetime::now_origination_timestamp;
use nextgcore_sbi::delegated::Producer;
use nextgcore_sbi::log_redact::log_ue;
use nextgcore_sbi::message::{SbiPart, SbiRequest, SbiResponse};
use nextgcore_sbi::message_priority::with_priority;
use nextgcore_sbi::owner_binding::{
    identity_required, is_relay_certificate, same_nf_instance_id, unguessable_id,
    verified_consumer_id,
};
use nextgcore_sbi::search_again::SearchAgain;
use nextgcore_sbi::types::{NfType, SbiServiceType};
use nextgcore_sbi::uri_encode::uri_authority;
use serde_json::{json, Value};
use tokio::sync::{oneshot, Semaphore};

use crate::context::{AmfUe, PendingPositioningDl, PositioningDlKind};
use crate::gmm_handler::payload_container_type;
use crate::sbi_path::{
    amf_nrf_discover, call_udm_sdm_get, peer_client_within, peer_status, SbiError, SbiResult,
};

/// The longest a registration waits for the activation. A UE gets its Registration Accept
/// without SMS after that.
pub(crate) const ACTIVATION_WAIT: Duration = Duration::from_secs(3);
/// The time limit of one request to the SMSF.
const REQUEST_LIMIT: Duration = Duration::from_secs(10);
/// The time limit for an SMS of a UE, which repeats its CP-DATA after that (TS 24.011 §10).
const UPLINK_LIMIT: Duration = Duration::from_secs(5);
/// The time limit to connect to the SMSF. What was not delivered goes once to its new address
/// (#4132). That and the question to the NRF have to fit into [`UPLINK_LIMIT`] and, after the
/// `sms-data`, into [`ACTIVATION_WAIT`]. A first SYN that is lost is repeated after 1 s.
const CONNECT_LIMIT: Duration = Duration::from_millis(1_500);
/// How many SMS of one UE wait for their turn.
const MAX_WAITING: usize = 16;

/// The N1 message class of an SMS (TS 29.518 §6.1.6.3.6).
pub(crate) const N1_MESSAGE_CLASS: &str = "SMS";

/// What the AMF knows of a UE for SMS over NAS.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SmsOverNas {
    /// The SMSF that has confirmed an activation of this AMF, or of the one before it.
    pub smsf: Option<Box<Smsf>>,
    /// The NF instance ID of an SMSF at which SMS has still to be activated: another AMF named
    /// it, or it did not answer. The UE is allowed SMS, and its next one activates it.
    pub named: Option<String>,
    /// The last REGISTRATION REQUEST asked for SMS.
    pub is_wanted: bool,
    /// What a Configuration Update Command has to tell the UE: whether SMS is available.
    pub owed: Option<bool>,
    /// The subscription ended after the last registration began.
    pub is_withdrawn: bool,
}

impl SmsOverNas {
    /// Whether the UE takes SMS as allowed.
    pub(crate) fn is_allowed(&self) -> bool {
        self.smsf.is_some() || self.named.is_some()
    }

    /// The SMSF, unless it has still to be told of the UE.
    pub(crate) fn active(&self) -> Option<&Smsf> {
        self.smsf.as_deref().filter(|_| self.named.is_none())
    }

    /// `smsf` has activated SMS. Of two activations at one SMSF the last one counts.
    pub(crate) fn take_up(&mut self, mut smsf: Smsf) {
        if let Some(held) = self
            .smsf
            .take()
            .filter(|held| held.instance == smsf.instance)
        {
            smsf.activation = smsf.activation.max(held.activation);
        }
        self.smsf = Some(Box::new(smsf));
        self.named = None;
    }
}

/// An SMSF that serves a UE.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Smsf {
    pub instance: String,
    host: String,
    port: u16,
    /// Which activation made the context at the SMSF. 0 for one from before a restart.
    #[serde(skip)]
    activation: u64,
}

impl Smsf {
    fn of(nf: &NfInstance) -> Option<Self> {
        let (host, port) = nf.endpoint_for(SbiServiceType::NsmsfSms)?;
        Some(Self {
            instance: nf.id.clone(),
            host,
            port,
            activation: 0,
        })
    }

    /// The same context, now at `it` if there is one.
    fn moved_to(&self, it: Option<Self>) -> Self {
        let mut now = it.unwrap_or_else(|| self.clone());
        now.activation = self.activation;
        now
    }

    #[cfg(test)]
    pub(crate) fn port(&self) -> u16 {
        self.port
    }

    #[cfg(test)]
    pub(crate) fn of_test(instance: &str, port: u16) -> Self {
        Self {
            instance: instance.to_string(),
            host: "127.0.0.1".to_string(),
            port,
            activation: 0,
        }
    }
}

/// An SMS, as the UE or the SMSF gave it: a CP message (TS 24.011). Its `Debug` does not show
/// it.
#[derive(Clone, PartialEq, Eq)]
pub struct Message(pub Vec<u8>);

impl std::fmt::Debug for Message {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} octets", self.0.len())
    }
}

// ---------------------------------------------------------------------------
// Which activation is the last one
// ---------------------------------------------------------------------------

/// The last activation of each subscriber that has one. A deactivation belongs to an
/// activation, and is not sent any more when a newer one has begun.
static ACTIVATIONS: Mutex<BTreeMap<String, u64>> = Mutex::new(BTreeMap::new());
static NEXT_ACTIVATION: AtomicU64 = AtomicU64::new(1);

fn activations() -> MutexGuard<'static, BTreeMap<String, u64>> {
    ACTIVATIONS.lock().unwrap_or_else(|e| e.into_inner())
}

/// Begin an activation: its number, and the `3gpp-Sbi-Sender-Timestamp` of its request (TS
/// 29.500 §6.11.2.2), by which the SMSF tells which request is the later one.
fn begin(supi: &str) -> (u64, String) {
    let mut all = activations();
    let activation = NEXT_ACTIVATION.fetch_add(1, Ordering::Relaxed);
    all.insert(supi.to_string(), activation);
    (activation, now_origination_timestamp())
}

/// The timestamp for the end of `activation`. `None` when a newer one has begun.
fn end_of(supi: &str, activation: u64) -> Option<String> {
    let all = activations();
    let is_last = all.get(supi).is_none_or(|last| *last == activation);
    is_last.then(now_origination_timestamp)
}

/// The context at `smsf` is no longer this AMF's to end.
pub(crate) fn leave(supi: &str, smsf: &Smsf) {
    forget(supi, smsf.activation);
}

fn forget(supi: &str, activation: u64) {
    let mut all = activations();
    if all.get(supi) == Some(&activation) {
        all.remove(supi);
    }
}

// ---------------------------------------------------------------------------
// Activation
// ---------------------------------------------------------------------------

/// What an activation needs to know of a UE.
pub(crate) struct Request {
    pub(crate) supi: String,
    pub(crate) udm: Producer,
    /// The SMSF with a context of this AMF for the UE. It stays, without a request to it, unless
    /// the NRF lists only others.
    pub(crate) active: Option<Smsf>,
    /// The SMSF that is taken if the NRF lists it.
    pub(crate) preferred: Option<String>,
    /// `UeSmsContextData` (TS 29.540 §6.1.6.2.2).
    pub(crate) context: Value,
    pub(crate) priority: Option<u8>,
}

/// How the activation for a registration ended.
pub(crate) enum Outcome {
    /// The network does not allow the UE SMS: it has no subscription, or the SMSF refuses it.
    NotAllowed,
    /// No SMSF, no confirmation in time, or another failure that can pass.
    Failed,
    /// The SMSF has the UE already.
    Active(Smsf),
    Activated(Activation),
}

/// A context at the SMSF that is on no UE record yet. When nobody takes it, it is ended.
pub(crate) struct Activation {
    supi: String,
    smsf: Smsf,
    priority: Option<u8>,
    /// The SMSF has answered: otherwise it is asked once only.
    is_confirmed: bool,
    is_owed: bool,
}

impl Activation {
    pub(crate) fn take(mut self) -> Smsf {
        self.is_owed = false;
        self.smsf.clone()
    }
}

impl Drop for Activation {
    fn drop(&mut self) {
        if self.is_owed {
            let (supi, smsf) = (self.supi.clone(), self.smsf.clone());
            spawn_end(supi, smsf, self.priority, self.is_confirmed);
        }
    }
}

/// Activate SMS for a UE that asks for it. The answer comes within `wait`; the request to the
/// SMSF goes on without it, and ends what it has made when nobody waits any more.
pub(crate) async fn activate(request: Request, wait: Duration) -> Outcome {
    let (answer, answered) = oneshot::channel();
    let priority = request.priority;
    let shown = log_ue(&request.supi).to_string();
    let active = request.active.clone();
    tokio::spawn(with_priority(priority, async move {
        // One that nobody takes is dropped, and so ended.
        let _ = answer.send(activate_at_smsf(request).await);
    }));
    match tokio::time::timeout(wait, answered).await {
        Ok(Ok(outcome)) => outcome,
        _ if active.is_some() => active.map_or(Outcome::Failed, Outcome::Active),
        _ => {
            log::warn!("[{shown}] SMS is not activated within {wait:?}: no answer yet");
            Outcome::Failed
        }
    }
}

async fn activate_at_smsf(request: Request) -> Outcome {
    let shown = log_ue(&request.supi).to_string();
    // TS 24.501 §5.5.1.3.4: the UE of an active SMSF is allowed SMS.
    if let Some(active) = &request.active {
        match select(&request).await {
            None => return Outcome::Active(active.clone()),
            Some(smsf) if same_nf_instance_id(&active.instance, &smsf.instance) => {
                // It can have another address.
                let activation = active.activation;
                return Outcome::Active(Smsf { activation, ..smsf });
            }
            Some(_) => log::info!("[{shown}] the SMSF of the UE is gone: another one takes it"),
        }
    }
    let data = call_udm_sdm_get(&request.udm, &request.supi, "sms-data").await;
    match data {
        Ok(data) if data["smsSubscribed"] == true => {}
        Ok(_) => {
            log::info!("[{shown}] asks for SMS and is not subscribed to it");
            return Outcome::NotAllowed;
        }
        Err(e) => {
            log::warn!("[{shown}] no SMS without its subscription data: {e}");
            return Outcome::Failed;
        }
    }
    let Some(smsf) = select(&request).await else {
        log::info!("[{shown}] asks for SMS, and the NRF knows no SMSF");
        return Outcome::Failed;
    };
    match put(&request.supi, smsf, &request.context, request.priority).await {
        Ok(activation) => Outcome::Activated(activation),
        Err(e) => {
            log::warn!("[{shown}] the SMSF has not activated SMS: {e}");
            match is_refusal(&e) {
                true => Outcome::NotAllowed,
                false => Outcome::Failed,
            }
        }
    }
}

/// Whether the SMSF does not take this UE (TS 29.540 §6.1.3.3.3.1): SERVICE_NOT_ALLOWED, or
/// USER_NOT_FOUND.
fn is_refusal(e: &SbiError) -> bool {
    match e {
        SbiError::PeerStatus { status: 403, .. } => true,
        SbiError::PeerStatus {
            status: 404, cause, ..
        } => cause.as_deref() == Some("USER_NOT_FOUND"),
        _ => false,
    }
}

/// The SMSF for the UE, of those that the NRF lists (TS 23.501 §6.3.10, TS 23.502 §4.13.3.1
/// steps 2 and 3).
async fn select(request: &Request) -> Option<Smsf> {
    static SEARCHES: SearchAgain = SearchAgain::new();
    let active = request.active.as_ref().map(|smsf| &smsf.instance);
    let wanted = active.or(request.preferred.as_ref()).cloned();
    let is_wanted = |nf: &NfInstance, id: &str| same_nf_instance_id(&nf.id, id);
    let sbi = global_context();
    let among = nextgcore_sbi::selection::Among::ByCapacity;
    let known = || sbi.find_nf_instances_by_service_among(SbiServiceType::NsmsfSms, among);
    let usable = |nf: &NfInstance| {
        Smsf::of(nf).is_some() && wanted.as_ref().is_none_or(|id| is_wanted(nf, id))
    };
    let search = || async {
        if let Err(e) = amf_nrf_discover("SMSF", "nsmsf-sms").await {
            log::debug!("SMSF discovery failed: {e}");
        }
    };
    let found = SEARCHES.unless_served(known, usable, search).await;
    let wanted = wanted.filter(|id| found.iter().any(|nf| is_wanted(nf, id)));
    let wanted = match wanted {
        // The UDM knows which one has the UE. With one SMSF there is nothing to ask.
        None if found.len() > 1 => {
            let data = "ue-context-in-smsf-data";
            let held = call_udm_sdm_get(&request.udm, &request.supi, data).await;
            let held = held.unwrap_or_default();
            let id = held["smsfInfo3GppAccess"]["smsfInstanceId"].as_str();
            id.map(str::to_string)
        }
        wanted => wanted,
    };
    let of_ue = wanted.and_then(|id| {
        let it = found.iter().find(|nf| is_wanted(nf, &id));
        it.and_then(Smsf::of)
    });
    of_ue.or_else(|| found.iter().find_map(Smsf::of))
}

fn client_of(smsf: &Smsf) -> SbiClient {
    peer_client_within(NfType::Smsf, &smsf.host, smsf.port, CONNECT_LIMIT)
}

/// The SMSF that gave `answer` to a request for `smsf`. The client has sent it elsewhere when it
/// could not be delivered, and names the address then.
async fn answered_by(smsf: &Smsf, answer: &SbiResponse) -> Smsf {
    let Some(authority) = &answer.header.authority else {
        return smsf.clone();
    };
    let known = global_context()
        .find_nf_instances_by_service(SbiServiceType::NsmsfSms)
        .await;
    let mut known = known.iter().filter_map(Smsf::of);
    let it = known.find(|nf| uri_authority(&nf.host, nf.port) == *authority);
    smsf.moved_to(it)
}

/// `smsf` at the address that the NRF gave last, for another UE perhaps.
async fn at_last_address(smsf: &Smsf) -> Smsf {
    let known = global_context().get_nf_instance(&smsf.instance).await;
    smsf.moved_to(known.and_then(|nf| Smsf::of(&nf)))
}

fn path_of(supi: &str) -> String {
    format!("/nsmsf-sms/v2/ue-contexts/{supi}")
}

/// Nsmsf_SMService_Activate (TS 29.540 §5.2.2.2).
async fn put(
    supi: &str,
    smsf: Smsf,
    context: &Value,
    priority: Option<u8>,
) -> SbiResult<Activation> {
    let (activation, stamp) = begin(supi);
    let client = client_of(&smsf);
    let request = SbiRequest::put(path_of(supi))
        .with_body(context.to_string(), content_type::APPLICATION_JSON)
        .with_header(SENDER_TIMESTAMP, stamp);
    // From here on the SMSF can have a context.
    let mut made = Activation {
        supi: supi.to_string(),
        smsf: Smsf { activation, ..smsf },
        priority,
        is_confirmed: false,
        is_owed: true,
    };
    let failed = |e: String| SbiError::RequestFailed(format!("SMS activation failed: {e}"));
    let answer = tokio::time::timeout(REQUEST_LIMIT, client.send_request(request))
        .await
        .map_err(|_| SbiError::Timeout)?
        .map_err(|e| failed(e.to_string()))?;
    if answer.is_success() {
        made.is_confirmed = true;
        made.smsf = answered_by(&made.smsf, &answer).await;
        return Ok(made);
    }
    // 502 and 504 can be of a proxy, which does not know what the SMSF has done.
    if !matches!(answer.status, 502 | 504) {
        made.is_owed = false;
        forget(supi, activation);
    }
    Err(peer_status("SMS activation", &answer))
}

// ---------------------------------------------------------------------------
// Deactivation
// ---------------------------------------------------------------------------

/// How many deactivations wait for an answer at once.
const MAX_ENDS: usize = 64;
static ENDS: Semaphore = Semaphore::const_new(MAX_ENDS);

/// The UE is deregistered, or asks for SMS no more: end its context at the SMSF (TS 23.502
/// §4.13.3.2), unless a newer activation has begun. Nobody waits for it.
pub(crate) fn deactivate(supi: &str, smsf: Smsf, priority: Option<u8>) {
    spawn_end(supi.to_string(), smsf, priority, true);
}

fn spawn_end(supi: String, smsf: Smsf, priority: Option<u8>, again: bool) {
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    handle.spawn(with_priority(priority, async move {
        let what = format!("the deactivation of SMS for {}", log_ue(&supi));
        if again {
            let end = || delete(&supi, &smsf);
            crate::peer_end::end_at_peer(&what, &ENDS, end).await;
        } else if let Err(e) = delete(&supi, &smsf).await {
            log::warn!("{what} failed: {e}");
        }
        forget(&supi, smsf.activation);
    }));
}

/// One try of Nsmsf_SMService_Deactivate (TS 29.540 §5.2.2.3). A context that is not there (404)
/// is ended.
async fn delete(supi: &str, smsf: &Smsf) -> SbiResult<()> {
    let Some(stamp) = end_of(supi, smsf.activation) else {
        return Ok(());
    };
    let client = client_of(smsf);
    let request = SbiRequest::delete(path_of(supi)).with_header(SENDER_TIMESTAMP, stamp);
    let failed = |e: String| SbiError::RequestFailed(format!("SMS deactivation failed: {e}"));
    let answer = tokio::time::timeout(REQUEST_LIMIT, client.send_request(request))
        .await
        .map_err(|_| SbiError::Timeout)?
        .map_err(|e| failed(e.to_string()))?;
    match answer.is_success() || answer.status == 404 {
        true => Ok(()),
        false => Err(peer_status("SMS deactivation", &answer)),
    }
}

// ---------------------------------------------------------------------------
// From the UE
// ---------------------------------------------------------------------------

/// An SMS of a UE on its way to the SMSF, or the activation alone.
pub(crate) struct Uplink {
    pub(crate) amf_ue_ngap_id: u64,
    pub(crate) supi: String,
    /// `None`: the SMSF has to get to know the UE, and nothing else.
    pub(crate) message: Option<Message>,
    /// As `NgapServer::pinned_udm` gives it.
    pub(crate) pinned_udm: Option<(String, u16)>,
    /// As in [`Request`].
    pub(crate) context: Value,
    pub(crate) priority: Option<u8>,
}

/// What waits for each subscriber, whose task runs as long as there is an entry.
static UPLINKS: Mutex<BTreeMap<String, VecDeque<Uplink>>> = Mutex::new(BTreeMap::new());

fn uplinks() -> MutexGuard<'static, BTreeMap<String, VecDeque<Uplink>>> {
    UPLINKS.lock().unwrap_or_else(|e| e.into_inner())
}

/// Send an SMS of a UE to its SMSF, after those that the UE sent before it. The UE gets one
/// back that the SMSF does not take.
pub(crate) fn send(uplink: Uplink) {
    let supi = uplink.supi.clone();
    let mut all = uplinks();
    match all.get_mut(&supi) {
        Some(waiting) if waiting.len() >= MAX_WAITING => {
            drop(all);
            log::warn!("[{}] too many SMS wait for the SMSF", log_ue(&supi));
            return_to_ue(uplink);
        }
        Some(waiting) => waiting.push_back(uplink),
        None => {
            all.insert(supi.clone(), VecDeque::from([uplink]));
            drop(all);
            tokio::spawn(send_waiting(supi));
        }
    }
}

async fn send_waiting(supi: String) {
    let next = || {
        let mut all = uplinks();
        let next = all.get_mut(&supi)?.pop_front();
        if next.is_none() {
            all.remove(&supi);
        }
        next
    };
    while let Some(uplink) = next() {
        let sent = with_priority(uplink.priority, uplink_sms(&uplink)).await;
        if let Err(e) = sent {
            log::warn!("[{}] the SMSF has not taken an SMS: {e}", log_ue(&supi));
            return_to_ue(uplink);
        }
    }
}

/// "Payload was not forwarded", 5GMM cause #90 (TS 24.501 §5.4.5.3.1).
fn return_to_ue(uplink: Uplink) {
    let Some(message) = uplink.message else {
        return;
    };
    let ctx = crate::context::amf_self();
    let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
    ctx.positioning_dl_add(PendingPositioningDl {
        amf_ue_ngap_id: uplink.amf_ue_ngap_id,
        kind: PositioningDlKind::PayloadNotForwarded {
            payload_container_type: payload_container_type::SMS,
            payload: message.0,
        },
    });
}

/// Give the SMSF an SMS, or only see to it that it has the UE. One that has lost the context of
/// the UE gets it again, once for each SMS.
async fn uplink_sms(uplink: &Uplink) -> SbiResult<()> {
    let lost = |e: &SbiError| {
        matches!(e, SbiError::PeerStatus { status: 404, cause, .. }
            if cause.as_deref() == Some("CONTEXT_NOT_FOUND"))
    };
    // As it is now, and not as when the SMS came: another one was before it.
    if let Some(smsf) = sms_of(&uplink.supi).active() {
        match post(uplink, &at_last_address(smsf).await).await {
            Err(e) if lost(&e) => log::info!(
                "[{}] the SMSF has no context of the UE any more: SMS is activated again",
                log_ue(&uplink.supi)
            ),
            other => return other.map(|by| keep_address(&uplink.supi, smsf, by)),
        }
    }
    let smsf = activate_again(uplink).await?;
    post(uplink, &smsf).await.map(drop)
}

/// The next SMS goes to `now`, which has taken one in the place of `before`.
fn keep_address(supi: &str, before: &Smsf, now: Smsf) {
    if now == *before {
        return;
    }
    let ctx = crate::context::amf_self();
    let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
    for (id, _) in ctx.ue_store().find_all_by_supi(supi) {
        ctx.ue_store().with_mut(id, |state| {
            let sms = state.sms_mut();
            if sms.smsf.as_deref() == Some(before) {
                sms.smsf = Some(Box::new(now.clone()));
            }
        });
    }
}

/// What the AMF has of SMS for the subscriber.
fn sms_of(supi: &str) -> SmsOverNas {
    let ctx = crate::context::amf_self();
    let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
    let all = ctx.ue_store().find_all_by_supi(supi);
    let mut all = all.into_iter().map(|(_, state)| state.amf_ue.sms.clone());
    all.find(SmsOverNas::is_allowed).unwrap_or_default()
}

/// Activate SMS for a UE that is allowed SMS and whose SMSF does not have it, outside a
/// registration.
async fn activate_again(uplink: &Uplink) -> SbiResult<Smsf> {
    let supi = &uplink.supi;
    let before = sms_of(supi);
    let held = before.smsf.as_ref().map(|smsf| smsf.instance.clone());
    let Some(preferred) = before.named.clone().or(held) else {
        return Err(SbiError::RequestFailed("the UE has no SMS any more".into()));
    };
    let until = tokio::time::Instant::now() + REQUEST_LIMIT;
    let request = Request {
        udm: crate::ngap_path::sms_over_nas::udm_for_sms(until, uplink.pinned_udm.clone(), supi)
            .await,
        supi: supi.clone(),
        active: None,
        preferred: Some(preferred.clone()),
        context: uplink.context.clone(),
        priority: uplink.priority,
    };
    let outcome = activate(request, until - tokio::time::Instant::now()).await;
    settle(supi, &before, outcome, &preferred)
        .ok_or_else(|| SbiError::RequestFailed("SMS is not activated".to_string()))
}

/// Put `outcome` on the record of the UE, if that is as `before`, or has the same SMSF. Only a
/// refusal takes SMS away from the UE, which is told. After any other failure the UE is still
/// allowed SMS, and its next one activates it. An activation that no record takes is ended.
fn settle(supi: &str, before: &SmsOverNas, outcome: Outcome, preferred: &str) -> Option<Smsf> {
    let is_refused = matches!(outcome, Outcome::NotAllowed);
    let mut made = match outcome {
        Outcome::Activated(made) => Some(made),
        _ => None,
    };
    let mut new: Option<Smsf> = None;
    let ctx = crate::context::amf_self();
    let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
    for (id, _) in ctx.ue_store().find_all_by_supi(supi) {
        let is_told = ctx.ue_store().with_mut(id, |state| {
            let sms = state.sms_mut();
            let now = new.as_ref().or(made.as_ref().map(|made| &made.smsf));
            let is_same =
                sms.is_allowed() && (&sms.smsf, &sms.named) == (&before.smsf, &before.named);
            let has_it = now
                .zip(sms.active())
                .is_some_and(|(a, b)| a.instance == b.instance);
            if !is_same && !has_it {
                return false;
            }
            if let Some(made) = made.take() {
                new = Some(made.take());
            }
            if let Some(smsf) = &new {
                sms.take_up(smsf.clone());
            } else if is_refused {
                (sms.smsf, sms.named, sms.owed) = (None, None, Some(false));
                return true;
            } else {
                sms.named = Some(preferred.to_string());
            }
            false
        });
        if is_told == Some(true) {
            ctx.sms_update_add(id);
        }
    }
    new
}

/// Nsmsf_SMService_UplinkSMS (TS 29.540 §5.2.2.4): the SMSF that has taken the SMS.
async fn post(uplink: &Uplink, smsf: &Smsf) -> SbiResult<Smsf> {
    const PART: &str = "sms";
    let Some(message) = &uplink.message else {
        return Ok(smsf.clone());
    };
    let mut record = json!({
        "smsRecordId": unguessable_id(),
        "smsPayload": { "contentId": PART },
    });
    for member in ["accessType", "gpsi", "pei", "ueLocation"] {
        if let Some(value) = uplink.context.get(member) {
            record[member] = value.clone();
        }
    }
    let message = bytes::Bytes::copy_from_slice(&message.0);
    let request = SbiRequest::post(format!("{}/sendsms", path_of(&uplink.supi)))
        .with_body(record.to_string(), content_type::APPLICATION_JSON)
        .with_part(SbiPart::with_content(
            PART,
            "application/vnd.3gpp.sms",
            message,
        ));
    let client = client_of(smsf);
    let failed = |e: String| SbiError::RequestFailed(format!("UplinkSMS failed: {e}"));
    let answer = tokio::time::timeout(UPLINK_LIMIT, client.send_request(request))
        .await
        .map_err(|_| SbiError::Timeout)?
        .map_err(|e| failed(e.to_string()))?;
    match answer.is_success() {
        true => Ok(answered_by(smsf, &answer).await),
        false => Err(peer_status("UplinkSMS", &answer)),
    }
}

/// The `UeSmsContextData` of a UE that `guami` serves.
pub(crate) fn context_data(ue: &AmfUe, amf_id: &str, guami: Value) -> Value {
    let mut data = json!({
        "supi": ue.supi,
        "amfId": amf_id,
        "guamis": [guami],
        "accessType": "3GPP_ACCESS",
        "ratType": ue.rat_type(),
    });
    for (member, value) in [("gpsi", &ue.gpsi), ("pei", &ue.pei)] {
        if let Some(value) = value {
            data[member] = json!(value);
        }
    }
    if ue.nr_cgi.cell_id != 0 {
        data["ueLocation"] = crate::namf_server::user_location_json(ue);
    }
    data
}

// ---------------------------------------------------------------------------
// From the SMSF
// ---------------------------------------------------------------------------

/// Why the sender of `request` may not send the UE an SMS: only its own SMSF may.
pub(crate) fn refusal(ue: &AmfUe, request: &SbiRequest) -> Option<String> {
    let held = ue.sms.smsf.as_ref().map(|smsf| &smsf.instance);
    let Some(smsf) = held.or(ue.sms.named.as_ref()) else {
        return Some("no SMSF serves the UE".to_string());
    };
    match verified_consumer_id(request) {
        Err(why) => Some(why),
        Ok(None) => identity_required().then(|| "the requester has no verified identity".into()),
        Ok(Some(id)) => (!same_nf_instance_id(&id, smsf))
            .then(|| "the requester is not the SMSF of the UE".to_string()),
    }
}

/// Whether an SMSF sent `request`: by its certificate, or by what the NRF said of the instance
/// that its token names.
pub(crate) async fn is_from_smsf(request: &SbiRequest) -> bool {
    let types = &request.peer_cert_nf_types;
    if !types.is_empty() && !is_relay_certificate(types) {
        return types.iter().any(|t| t.trim().eq_ignore_ascii_case("SMSF"));
    }
    let Ok(Some(id)) = verified_consumer_id(request) else {
        return false;
    };
    let known = global_context()
        .find_nf_instances_by_type(NfType::Smsf)
        .await;
    known.iter().any(|nf| same_nf_instance_id(&nf.id, &id))
}
