//! First the AMF, then event exposure (TS 23.527 §6.7.2 step 4, #3628).
//!
//! After a data loss both the AMF and the NEF give the UDM the data of a UE again. The UDM
//! subscribes events of the UE at the AMF that serves it, so it wants to know that AMF
//! first. It tells the NEF of the data loss later than the others:
//!
//! - of a UE with events that this UDM knows as soon as its AMF is registered again;
//! - of all UEs when no AMF has restored a registration for a while. A NEF leaves out what it
//!   has restored since the recovery.

use std::collections::HashSet;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use nextgcore_sbi::data_loss::{Affected, Data, DataLoss};
use serde_json::{json, Value};
use tokio::sync::Notify;
use tokio::time::Instant;

/// The registrations are over when none was restored for this long. An AMF starts at a random
/// time within 10 s, after up to three attempts to tell it.
const QUIET: Duration = Duration::from_millis(if cfg!(test) { 1500 } else { 45_000 });

/// The NEF does not wait longer: its subscriptions can be restored in any order.
const LONGEST: Duration = Duration::from_secs(if cfg!(test) { 5 } else { 600 });

/// UEs whose AMF registers within this time are in one notification, up to [`MAX_UES`].
const TOGETHER: Duration = Duration::from_millis(if cfg!(test) { 50 } else { 1000 });
const MAX_UES: usize = 100;

/// The time that the NEF gets for the UEs of one notification, in seconds. The specification
/// wants single UEs to be restored at once.
const AT_ONCE_SECS: u64 = 10;

/// The most data losses at the same time for which the order is kept.
const MAX_HOLDS: usize = 16;

/// The NEF waits after a data loss.
pub(super) struct Hold {
    loss: DataLoss,
    ues: Mutex<Ues>,
    changed: Notify,
}

struct Ues {
    /// Their AMF is registered, and the NEF is to be told.
    due: Vec<String>,
    /// Those that are or were due.
    known: HashSet<String>,
    /// When the last registration was restored.
    last: Instant,
}

static HOLDS: Mutex<Vec<Arc<Hold>>> = Mutex::new(Vec::new());

fn lock<T>(of: &Mutex<T>) -> MutexGuard<'_, T> {
    of.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Tests: whether a NEF waits.
#[cfg(test)]
pub(super) fn is_held() -> bool {
    !lock(&HOLDS).is_empty()
}

/// Hold back the notification `body` for the NEF. `None` when there is no order to keep: only
/// one of the two has data to restore.
pub(super) fn hold(body: &Value) -> Option<Arc<Hold>> {
    let loss = DataLoss::of(body.clone()).ok()?;
    if !loss.wants(Data::UecmRegistration) || !loss.wants(Data::EeSubscribe) {
        return None;
    }
    let hold = Arc::new(Hold {
        loss,
        ues: Mutex::new(Ues {
            due: Vec::new(),
            known: HashSet::new(),
            last: Instant::now(),
        }),
        changed: Notify::new(),
    });
    let mut holds = lock(&HOLDS);
    if holds.len() >= MAX_HOLDS {
        return None;
    }
    holds.push(Arc::clone(&hold));
    Some(hold)
}

/// An AMF is registered for `supi`. `restored`: after a data loss.
pub(crate) fn amf_registered(supi: &str, restored: bool) {
    let holds = lock(&HOLDS).clone();
    if holds.is_empty() {
        return;
    }
    let ue = Affected {
        supi,
        ..Default::default()
    };
    // A range has numbers only. The UEs with another SUPI are among all UEs at the end.
    let due = digits(supi).is_some() && has_events(supi);
    for hold in holds.iter().filter(|hold| hold.loss.affects(&ue)) {
        let mut ues = lock(&hold.ues);
        if restored {
            ues.last = Instant::now();
        }
        if due && ues.known.insert(supi.to_string()) {
            ues.due.push(supi.to_string());
            hold.changed.notify_one();
        }
    }
}

fn digits(supi: &str) -> Option<&str> {
    let digits = supi.strip_prefix("imsi-")?;
    digits.bytes().all(|b| b.is_ascii_digit()).then_some(digits)
}

/// Whether events of this UE, and not of any UE, are subscribed here.
fn has_events(supi: &str) -> bool {
    let udm = crate::context::udm_self();
    let udm = udm.read().unwrap_or_else(PoisonError::into_inner);
    let subscriptions = udm.ee_subscriptions_for_supi(supi);
    subscriptions
        .iter()
        .any(|s| s.supi.as_deref() == Some(supi))
}

/// `body` for these UEs only.
fn of_ues(body: &Value, supis: &[String]) -> Value {
    let mut body = body.clone();
    if let Some(members) = body.as_object_mut() {
        members.remove("gpsiRanges");
        members.remove("anyUeInd");
    }
    let ranges = supis.iter().filter_map(|supi| digits(supi));
    let ranges = ranges.map(|of| json!({"start": of, "end": of}));
    body["supiRanges"] = ranges.collect();
    body["dataToResync"] = json!(["UDM_EE_SUBSCRIBE"]);
    let by = nextgcore_sbi::datetime::now_epoch_secs() + AT_ONCE_SECS;
    body["resynchronizationTime"] = nextgcore_sbi::datetime::epoch_to_rfc3339(by).into();
    body
}

impl Hold {
    /// The UEs that are due now, or the time to wait for one; `None` when the wait is over.
    fn next(&self, started: Instant) -> Option<Result<Vec<String>, Instant>> {
        let mut ues = lock(&self.ues);
        if !ues.due.is_empty() {
            let n = ues.due.len().min(MAX_UES);
            return Some(Ok(ues.due.drain(..n).collect()));
        }
        let end = (ues.last + QUIET).min(started + LONGEST);
        (Instant::now() < end).then_some(Err(end))
    }

    /// Tell the NEF of single UEs as they are due, until the registrations are over.
    async fn single_ues(&self, nrf_uri: &str, body: &Value) {
        let started = Instant::now();
        while let Some(next) = self.next(started) {
            match next {
                Ok(supis) => {
                    // One that is not told now is among all UEs at the end.
                    let body = of_ues(body, &supis);
                    super::tell(nrf_uri, super::EVENT_EXPOSURE, body, 1).await;
                    tokio::time::sleep(TOGETHER).await;
                }
                Err(until) => {
                    let _ = tokio::time::timeout_at(until, self.changed.notified()).await;
                }
            }
        }
    }
}

/// Tell the NEF of the data loss of `hold`, whose notification is `body`.
pub(super) async fn tell_later(hold: Arc<Hold>, nrf_uri: String, body: Value) {
    hold.single_ues(&nrf_uri, &body).await;
    super::tell(&nrf_uri, super::EVENT_EXPOSURE, body, super::TRIES).await;
    lock(&HOLDS).retain(|other| !Arc::ptr_eq(other, &hold));
}

#[cfg(test)]
#[path = "event_exposure_tests.rs"]
mod tests;
