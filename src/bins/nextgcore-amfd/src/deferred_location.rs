//! The AMF's part of a deferred location request (#3386): TS 23.273 §6.3.1 steps 5 to 19
//! and §6.3.3.
//!
//! The GMLC's request is accepted at once with 204. The AMF waits until the UE is
//! connected, asks an LMF, and tells the GMLC the outcome with an EventNotify (TS 29.518
//! §5.5.2.3). After that it holds nothing: the LMF reports the events itself. A
//! cancellation goes to the LMF and to the UE.

use crate::context::{amf_self, AmfUe, PendingPositioningDl, PositioningDlKind};
use crate::namf_server::{
    find_ue_by_context_id, mandatory_ie_incorrect, mandatory_ie_missing, notify_client,
    parse_http_uri, ue_can_wait_for_page, ue_ng_connected,
};
use crate::sbi_path::LmfAnswer;
use nextgcore_sbi::callback::CallbackUri;
use nextgcore_sbi::log_redact::{redact_callback_uri, SendFailure};
use nextgcore_sbi::message::SbiResponse;
use nextgcore_sbi::server::send_error;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::Instant;

/// The most requests of one UE that wait at a time.
const MAX_PENDING: usize = 16;

const UE_AVAILABLE: &str = "UE_AVAILABLE";

/// How long a request waits for its UE.
#[derive(Clone, Copy)]
struct Limits {
    /// "The AMF may decide to cancel the location request before the UE becomes
    /// reachable" (TS 23.273 §6.3.1, NOTE 4).
    unreachable: Duration,
    /// A UE without a context here has left, unless it is just registering again.
    gone: Duration,
    /// How often it is looked at when nothing is heard of it.
    look: Duration,
}

const LIMITS: Limits = Limits {
    unreachable: Duration::from_secs(24 * 3600),
    gone: Duration::from_secs(60),
    look: Duration::from_secs(30),
};

/// The requests that wait for their UE or for the LMF, by SUPI.
#[derive(Default)]
pub(crate) struct Pending(Mutex<HashMap<String, Vec<Entry>>>);

struct Entry {
    key: Key,
    /// The UE connected, or the request was cancelled.
    changed: Arc<Notify>,
}

/// A request is known by its LDR reference and the H-GMLC that gave it.
#[derive(Clone, PartialEq, Eq)]
struct Key {
    reference: String,
    hgmlc: String,
}

impl Pending {
    fn map(&self) -> std::sync::MutexGuard<'_, HashMap<String, Vec<Entry>>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// `Ok(None)`: the request is waiting already. `Err`: too many are.
    fn add(&self, supi: &str, key: Key) -> Result<Option<Arc<Notify>>, ()> {
        let mut map = self.map();
        let entries = map.entry(supi.to_string()).or_default();
        if entries.iter().any(|e| e.key == key) {
            return Ok(None);
        }
        if entries.len() >= MAX_PENDING {
            return Err(());
        }
        let changed = Arc::new(Notify::new());
        entries.push(Entry {
            key,
            changed: changed.clone(),
        });
        Ok(Some(changed))
    }

    /// Whether the request of the task with `changed` still waits.
    fn holds(&self, supi: &str, changed: &Arc<Notify>) -> bool {
        let map = self.map();
        map.get(supi)
            .is_some_and(|entries| entries.iter().any(|e| Arc::ptr_eq(&e.changed, changed)))
    }

    fn take(&self, supi: &str, wanted: impl Fn(&Entry) -> bool) -> Option<Entry> {
        let mut map = self.map();
        let entries = map.get_mut(supi)?;
        let i = entries.iter().position(wanted)?;
        let entry = entries.swap_remove(i);
        if entries.is_empty() {
            map.remove(supi);
        }
        Some(entry)
    }

    /// End the request of the task with `changed`. `false`: it was cancelled.
    fn end(&self, supi: &str, changed: &Arc<Notify>) -> bool {
        self.take(supi, |e| Arc::ptr_eq(&e.changed, changed))
            .is_some()
    }

    fn wake(&self, supi: &str) {
        for entry in self.map().get(supi).into_iter().flatten() {
            entry.changed.notify_one();
        }
    }
}

fn with_pending<T>(f: impl FnOnce(&Pending) -> T) -> T {
    let ctx = amf_self();
    let context = ctx.read().unwrap_or_else(|e| e.into_inner());
    f(&context.deferred_locations)
}

/// The UE went to CM-CONNECTED.
pub(crate) fn ue_connected(ue: &AmfUe) {
    if let Some(supi) = ue.supi.as_deref() {
        with_pending(|p| p.wake(supi));
    }
}

/// Whether a `RequestPosInfo` asks for a deferred location.
pub(crate) fn is_deferred(body: &Value) -> bool {
    body.get("lcsLocation").and_then(Value::as_str) == Some("DEFERRED_LOCATION")
}

struct Request {
    supi: String,
    key: Key,
    ldr_type: String,
    /// `locationNotificationUri`: where the GMLC wants the outcome, if it does.
    notify_uri: Option<String>,
    /// The `RequestPosInfo`.
    body: Value,
}

/// Check the members that a deferred request needs (TS 29.518 Table 6.4.6.2.2-1).
fn parse(ue: &AmfUe, body: &Value) -> Result<Request, Box<SbiResponse>> {
    let text = |member: &str| body.get(member).and_then(Value::as_str);
    let needed = |member: &str| text(member).ok_or_else(|| Box::new(mandatory_ie_missing(member)));
    let uri = |member: &str, uri: &str| match parse_http_uri(uri) {
        Some(_) => Ok(uri.to_string()),
        None => Err(Box::new(mandatory_ie_incorrect(
            member,
            "not a valid HTTP URI",
        ))),
    };
    let ldr_type = needed("ldrType")?;
    let hgmlc = uri("hgmlcCallBackURI", needed("hgmlcCallBackURI")?)?;
    let reference = needed("ldrReference")?;
    if reference_octets(reference).is_none() {
        return Err(Box::new(mandatory_ie_incorrect(
            "ldrReference",
            "its length",
        )));
    }
    let info = match ldr_type {
        UE_AVAILABLE => None,
        "PERIODIC" => Some("periodicEventInfo"),
        "ENTERING_INTO_AREA" | "LEAVING_FROM_AREA" | "BEING_INSIDE_AREA" => Some("areaEventInfo"),
        "MOTION" => Some("motionEventInfo"),
        _ => return Err(Box::new(mandatory_ie_incorrect("ldrType", "unknown value"))),
    };
    if let Some(info) = info.filter(|info| !body.get(*info).is_some_and(Value::is_object)) {
        return Err(Box::new(mandatory_ie_missing(info)));
    }
    let notify_uri = text("locationNotificationUri")
        .map(|value| match CallbackUri::new(value) {
            Ok(_) => Ok(value.to_string()),
            Err(why) => Err(Box::new(mandatory_ie_incorrect(
                "locationNotificationUri",
                why.reason(),
            ))),
        })
        .transpose()?;
    let supi = ue
        .supi
        .clone()
        .ok_or_else(|| Box::new(refused("The UE has no SUPI")))?;
    Ok(Request {
        supi,
        key: Key {
            reference: reference.to_string(),
            hgmlc,
        },
        ldr_type: ldr_type.to_string(),
        notify_uri,
        body: body.clone(),
    })
}

fn refused(detail: &str) -> SbiResponse {
    send_error(403, "Forbidden", detail, Some("UNSPECIFIED"))
}

/// A ProvidePositioningInfo for a deferred location: 204 when it is accepted (TS 29.518
/// §5.5.2.2.1 step 2b), and the rest goes on without the GMLC.
pub(crate) fn request(ue: &AmfUe, body: &Value) -> SbiResponse {
    let request = match parse(ue, body) {
        Ok(request) => request,
        Err(refused) => return *refused,
    };
    if !crate::sbi_path::namf_loc_lmf_enabled() {
        return refused("This AMF uses no LMF, so it supports no deferred location");
    }
    match with_pending(|p| p.add(&request.supi, request.key.clone())) {
        Err(()) => refused("Too many deferred location requests of this UE are waiting"),
        // The same request again.
        Ok(None) => SbiResponse::no_content(),
        Ok(Some(changed)) => {
            log::info!(
                "UE {}: deferred location request {} accepted",
                ue.id,
                request.ldr_type
            );
            tokio::spawn(run(request, changed, LIMITS));
            SbiResponse::no_content()
        }
    }
}

/// Cancel a request that is not active yet. `false`: there is none.
pub(crate) fn cancel(supi: &str, reference: &str, hgmlc: &str) -> bool {
    let key = Key {
        reference: reference.to_string(),
        hgmlc: hgmlc.to_string(),
    };
    let entry = with_pending(|p| p.take(supi, |e| e.key == key));
    if let Some(entry) = &entry {
        entry.changed.notify_one();
    }
    entry.is_some()
}

/// How the wait for the UE ended.
enum Waited {
    Connected(Box<AmfUe>),
    Cancelled,
    /// The UE left, or did not come in time.
    TooLong,
}

/// TS 23.273 §6.3.1 steps 9 and 10. An idle UE is paged once, if it may notice. One that
/// does not answer, or that cannot be paged, is waited for.
async fn wait_for_ue(request: &Request, changed: &Arc<Notify>, limits: Limits) -> Waited {
    let unaware = request.body.get("ueUnawareInd").and_then(Value::as_bool) == Some(true);
    let started = Instant::now();
    let mut seen = started;
    let mut page = None;
    while with_pending(|p| p.holds(&request.supi, changed)) {
        if let Some(ue) = find_ue_by_context_id(&request.supi) {
            if ue_ng_connected(&ue) {
                return Waited::Connected(Box::new(ue));
            }
            seen = Instant::now();
            if page.is_none() && !unaware && ue_can_wait_for_page(&ue) {
                page = Some(crate::namf_handler::page_idle_ue_and_watch(&ue));
            }
        }
        if seen.elapsed() >= limits.gone || started.elapsed() >= limits.unreachable {
            return Waited::TooLong;
        }
        let _ = tokio::time::timeout(limits.look, changed.notified()).await;
    }
    Waited::Cancelled
}

async fn run(request: Request, changed: Arc<Notify>, limits: Limits) {
    let ue = match wait_for_ue(&request, &changed, limits).await {
        Waited::Connected(ue) => ue,
        Waited::Cancelled => return,
        Waited::TooLong => {
            if with_pending(|p| p.end(&request.supi, &changed)) {
                log::info!("A deferred location request ends: its UE did not become reachable");
                notify(&request, None, Outcome::NotActive).await;
            }
            return;
        }
    };

    // Step 14: "For a request for the UE available location event, the (H)GMLC contact
    // address and LDR reference number are not included".
    let available = request.ldr_type == UE_AVAILABLE;
    let mut asked = request.body.clone();
    if let Some(members) = asked.as_object_mut().filter(|_| available) {
        members.remove("ldrReference");
        members.remove("hgmlcCallBackURI");
    }
    let answer = crate::sbi_path::ask_lmf(&ue, &asked).await;
    let active = answer.as_ref().is_ok_and(|a| a.response.is_success());
    if !with_pending(|p| p.end(&request.supi, &changed)) {
        // Cancelled while the LMF was asked, so neither it nor the UE knows.
        if let Some(answer) = answer.ok().filter(|_| active && !available) {
            cancel_at_lmf(&request, &answer).await;
            cancel_in_ue(&ue, &request.key.reference, &request.key.hgmlc);
        }
        return;
    }
    match &answer {
        Ok(a) => log::info!(
            "UE {}: deferred location request {}: the LMF answered {}",
            ue.id,
            request.ldr_type,
            a.response.status
        ),
        Err(e) => log::warn!("UE {}: deferred location request: {e}", ue.id),
    }
    let outcome = match &answer {
        // The UE is available, which is what was asked for, wherever it is.
        _ if available => Outcome::Available(answer.as_ref().ok()),
        Ok(answer) if active => Outcome::Active(answer),
        _ => Outcome::NotActive,
    };
    // The cell where it is by now.
    let ue = find_ue_by_context_id(&request.supi).unwrap_or(*ue);
    notify(&request, Some(&ue), outcome).await;
}

async fn cancel_at_lmf(request: &Request, answer: &LmfAnswer) {
    let (host, port) = &answer.endpoint;
    let Key { reference, hgmlc } = &request.key;
    if let Err(e) = crate::sbi_path::call_lmf_cancel_location(
        (host, *port),
        &request.supi,
        reference,
        hgmlc,
        None,
    )
    .await
    {
        log::warn!("A deferred location request was not cancelled at its LMF: {e}");
    }
}

enum Outcome<'a> {
    /// The LMF, and the UE where it has a part, took the request.
    Active(&'a LmfAnswer),
    /// The UE became available, with what the LMF answered.
    Available(Option<&'a LmfAnswer>),
    NotActive,
}

/// The members of a `LocationData` that a `NotifiedPosInfo` has as well.
const LOCATION_MEMBERS: [&str; 10] = [
    "locationEstimate",
    "localLocationEstimate",
    "ageOfLocationEstimate",
    "timestampOfLocationEstimate",
    "velocityEstimate",
    "positioningDataList",
    "gnssPositioningDataList",
    "civicAddress",
    "barometricPressure",
    "altitude",
];

/// The `NotifiedPosInfo` of `outcome` (TS 29.518 Table 6.4.6.2.4-1).
fn notified_pos_info(request: &Request, ue: Option<&AmfUe>, outcome: &Outcome) -> Value {
    let (event, answer, ended) = match outcome {
        Outcome::Active(answer) => ("ACTIVATION_OF_DEFERRED_LOCATION", Some(*answer), None),
        // §5.5.2.3.1: the "completion of a deferred location for the UE available event".
        // `LocationEvent` has no value of its own for it.
        Outcome::Available(answer) => (
            "ACTIVATION_OF_DEFERRED_LOCATION",
            *answer,
            Some("NORMAL_TERMINATION"),
        ),
        Outcome::NotActive => (
            "CANCELLATION_OF_DEFERRED_LOCATION",
            None,
            Some("TERMINATION_BY_NETWORK"),
        ),
    };
    let mut info = json!({
        "locationEvent": event,
        "supi": request.supi,
        "ldrReference": request.key.reference,
        "hgmlcCallBackURI": request.key.hgmlc,
    });
    if let Some(ended) = ended {
        info["terminationCause"] = json!(ended);
    }
    if let Some(ue) = ue {
        info[ue.nr_cgi.member()] = ue.nr_cgi.to_json();
        for (member, value) in [("gpsi", &ue.gpsi), ("pei", &ue.pei)] {
            if let Some(value) = value {
                info[member] = json!(value);
            }
        }
    }
    let Some(answer) = answer else {
        return info;
    };
    let location: Option<Value> = (answer.response.status == 200)
        .then(|| serde_json::from_str(answer.response.http.content.as_deref()?).ok())
        .flatten();
    if let Some(location) = location.filter(|l| l.get("locationEstimate").is_some()) {
        for member in LOCATION_MEMBERS {
            if let Some(value) = location.get(member) {
                info[member] = value.clone();
            }
        }
    }
    if let (Outcome::Active(_), Some(lmf)) = (outcome, &answer.lmf_id) {
        info["servingLMFIdentification"] = json!(lmf);
    }
    info
}

/// Step 19: the EventNotify, tried twice.
async fn notify(request: &Request, ue: Option<&AmfUe>, outcome: Outcome<'_>) {
    let Some(uri) = &request.notify_uri else {
        return;
    };
    let logged_uri = redact_callback_uri(uri);
    let callback = match CallbackUri::new(uri) {
        Ok(callback) => callback,
        Err(why) => {
            log::warn!("Location EventNotify to {logged_uri} is not sent: {why}");
            return;
        }
    };
    let body = notified_pos_info(request, ue, &outcome);
    for again in [true, false] {
        let kind = nextgcore_sbi::callback::Callback::NAMF_LOCATION;
        let client = notify_client(&callback);
        let answer = client.notify_json(kind, callback.path(), &body).await;
        let failure = match answer {
            Ok(response) if response.is_success() => return,
            Ok(response) => SendFailure::Status(response.status),
            Err(e) => SendFailure::of(&e),
        };
        log::warn!("Location EventNotify to {logged_uri} failed: {failure}");
        if again {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
}

// ---------------------------------------------------------------------------
// The cancellation in the UE (TS 24.571 §5.2.1.4, TS 24.080 §3.4 and §4.4.3.76)
// ---------------------------------------------------------------------------

/// Tell the UE that it no longer needs to watch for the events of a request (TS 23.273
/// §6.3.3 steps 6 to 8). An idle UE is paged. One that cannot be paged is not told: the
/// LMF refuses its next report.
pub(crate) fn cancel_in_ue(ue: &AmfUe, reference: &str, hgmlc: &str) {
    static TRANSACTION: AtomicU8 = AtomicU8::new(0);
    let transaction = TRANSACTION.fetch_add(1, Ordering::Relaxed) % 7;
    let Some(message) = cancel_message(transaction, reference, hgmlc) else {
        log::warn!("UE {}: the cancellation is too long for a message", ue.id);
        return;
    };
    if !ue_ng_connected(ue) {
        if !ue_can_wait_for_page(ue) {
            log::info!("UE {}: not reachable, so not told of a cancellation", ue.id);
            return;
        }
        let _ = crate::namf_handler::page_idle_ue_and_watch(ue);
    }
    let ctx = amf_self();
    let context = ctx.read().unwrap_or_else(|e| e.into_inner());
    context.positioning_dl_add(PendingPositioningDl {
        amf_ue_ngap_id: ue.id,
        kind: PositioningDlKind::LcsOfAmfToUe { message },
    });
}

/// The octets of an `LdrReference`, which is written in hexadecimal digits (TS 29.572
/// §6.1.6.3.2). Another text is taken as it is.
fn reference_octets(reference: &str) -> Option<Vec<u8>> {
    let hex = reference.len().is_multiple_of(2) && reference.bytes().all(|b| b.is_ascii_hexdigit());
    let octets = match hex {
        true => (0..reference.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&reference[i..i + 2], 16).ok())
            .collect::<Option<Vec<u8>>>()?,
        false => reference.as_bytes().to_vec(),
    };
    (1..=255).contains(&octets.len()).then_some(octets)
}

/// A BER value of at most 255 octets.
fn tlv(tag: u8, value: &[u8]) -> Option<Vec<u8>> {
    let len = u8::try_from(value.len()).ok()?;
    let mut out = vec![tag];
    if len > 127 {
        out.push(0x81);
    }
    out.push(len);
    out.extend_from_slice(value);
    Some(out)
}

/// The REGISTER message with the lcs-CancelDeferredLocation invoke. `None` if it does not
/// fit in the Facility IE.
fn cancel_message(transaction: u8, reference: &str, hgmlc: &str) -> Option<Vec<u8>> {
    let argument = [
        tlv(0x80, &reference_octets(reference)?)?,
        tlv(0x82, hgmlc.as_bytes())?,
    ]
    .concat();
    // Invoke ID 1, operation 106.
    let invoke = [vec![2, 1, 1, 2, 1, 106], tlv(0x30, &argument)?].concat();
    let component = tlv(0xA1, &invoke)?;
    let mut message = vec![transaction << 4 | 0x0B, 0x3B, 0x1C];
    message.push(u8::try_from(component.len()).ok()?);
    message.extend(component);
    Some(message)
}

/// What the UE answered to a cancellation: a RELEASE COMPLETE in a transaction of the
/// network. `None` for any other message.
pub(crate) fn answer_of_ue(message: &[u8]) -> Option<&'static str> {
    let [first, kind, rest @ ..] = message else {
        return None;
    };
    if first & 0x8F != 0x8B || kind & 0x3F != 0x2A {
        return None;
    }
    // The Facility IE may come after a Cause IE.
    let facility = match rest {
        [0x08, len, rest @ ..] => rest.get(usize::from(*len)..).unwrap_or_default(),
        rest => rest,
    };
    Some(match facility {
        [0x1C, _, 0xA3, ..] => "answered with an error",
        [0x1C, _, 0xA4, ..] => "rejected",
        _ => "acknowledged",
    })
}

#[cfg(test)]
#[path = "deferred_location_tests.rs"]
mod tests;
