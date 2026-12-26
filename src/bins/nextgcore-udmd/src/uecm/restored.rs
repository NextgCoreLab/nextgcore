//! Registrations that an NF sends again after a data loss at the UDR (TS 23.527 §6.7.2
//! step 7, #3567).
//!
//! Two NFs can do so for one UE: the one that serves it, and one that did before and was
//! not told that it no longer does. The one with the later synchronization stays.
//!
//! A registration of another NF without a time, as an older UDM stored it, counts as the later
//! one. If that is wrong, the refused NF registers as soon as the UE is active there. If an
//! outdated NF were taken instead, the NF that serves the UE would be told to release it. The
//! same NF is always taken: it only gives its own registration back.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex, MutexGuard};

use nextgcore_sbi::datetime::{now_epoch_secs, rfc3339_to_epoch_signed};
use nextgcore_sbi::message::SbiResponse;
use nextgcore_sbi::owner_binding::same_nf_instance_id;
use serde_json::Value;

use super::{guami_matches, nf_of, ProblemDetails};

/// Members of a request on Nudm only: they are not stored at the UDR.
pub(super) const REQUEST_ONLY: [&str; 2] = ["udrRestartInd", "lastSynchronizationTime"];

/// The most restored registrations that are remembered, and for how long.
const MAX: usize = if cfg!(test) { 4 } else { 65_536 };
const KEPT_SECS: u64 = 24 * 60 * 60;

/// Whose registration it is: the SUPI and the `context-data` resource, which names the access
/// type or the PDU session.
type Key = (String, String);

/// A restored registration. Its registration time is that of the restoration, so another NF
/// is compared with the time that this one was restored with.
struct Restored {
    nf: String,
    registered: String,
    synchronized: i64,
    since: u64,
}

/// In memory only: `lastSynchronizationTime` "shall not be used on the Nudr API".
static RESTORED: LazyLock<Mutex<HashMap<Key, Restored>>> = LazyLock::new(Default::default);

fn restored() -> MutexGuard<'static, HashMap<Key, Restored>> {
    RESTORED.lock().unwrap_or_else(|e| e.into_inner())
}

fn key(supi: &str, resource: &str) -> Key {
    (supi.to_string(), resource.to_string())
}

/// Why an NF registers.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Reason {
    /// The UE, or its PDU session, came to the NF.
    New,
    /// The UDR lost data, and the NF knows that it serves the UE: the UE is active there.
    Active,
    /// The UDR lost data. The NF was synchronized at this time, in UNIX seconds.
    Synchronized(i64),
}

impl Reason {
    pub(super) fn of(body: &Value) -> Result<Self, ProblemDetails> {
        let incorrect = |member: &str| ProblemDetails {
            status: 400,
            cause: "OPTIONAL_IE_INCORRECT".to_string(),
            detail: format!("{member} is not valid"),
        };
        match body.get("udrRestartInd") {
            // The time has a meaning with the indication only.
            None | Some(Value::Bool(false)) => return Ok(Self::New),
            Some(Value::Bool(true)) => {}
            Some(_) => return Err(incorrect("udrRestartInd")),
        }
        let Some(time) = body.get("lastSynchronizationTime") else {
            return Ok(Self::Active);
        };
        let time = time.as_str().and_then(rfc3339_to_epoch_signed);
        let time = time.ok_or_else(|| incorrect("lastSynchronizationTime"))?;
        Ok(Self::Synchronized(time))
    }

    /// Whether the registration `prior` stays, because its NF (in `member`) is another one
    /// than in `body` and registered later.
    pub(super) fn is_outdated(
        self,
        supi: &str,
        resource: &str,
        prior: Option<&Value>,
        body: &Value,
        member: &str,
    ) -> bool {
        let (Self::Synchronized(synchronized), Some(prior)) = (self, prior) else {
            return false;
        };
        let (Some(holder), Some(nf)) = (nf_of(prior, member), nf_of(body, member)) else {
            return false;
        };
        // An AMF is the registered one with its whole GUAMI. The cache does not know it.
        let same_guami = match (prior.get("guami"), body.get("guami")) {
            (Some(holder), Some(sent)) => guami_matches(holder, sent, true),
            _ => true,
        };
        if same_nf_instance_id(&holder, &nf) && same_guami {
            return false;
        }
        let registered = nf_of(prior, "registrationTime");
        let since = restored()
            .get(&key(supi, resource))
            .filter(|entry| same_nf_instance_id(&entry.nf, &holder))
            .filter(|entry| Some(&entry.registered) == registered.as_ref())
            .map(|entry| entry.synchronized)
            .or_else(|| rfc3339_to_epoch_signed(registered.as_deref()?));
        since.is_none_or(|since| synchronized < since)
    }

    /// The registration `stored` is at the UDR now.
    pub(super) fn note(self, supi: &str, resource: &str, stored: &Value, member: &str) {
        let key = key(supi, resource);
        let mut all = restored();
        all.remove(&key);
        let (Self::Synchronized(synchronized), Some(nf), Some(registered)) = (
            self,
            nf_of(stored, member),
            nf_of(stored, "registrationTime"),
        ) else {
            return;
        };
        let now = now_epoch_secs();
        if all.len() >= MAX {
            all.retain(|_, entry| now.saturating_sub(entry.since) < KEPT_SECS);
        }
        if all.len() >= MAX {
            log::debug!("no room to remember another restored registration");
            return;
        }
        let entry = Restored {
            nf,
            registered,
            synchronized,
            since: now,
        };
        all.insert(key, entry);
    }
}

/// `body` as it is stored: with the time of this registration, which TS 29.503 §6.2.6.2 asks
/// for on Nudr, and without the members of a request.
pub(super) fn to_store(body: &Value) -> Value {
    let mut stored = body.clone();
    if let Some(stored) = stored.as_object_mut() {
        stored.retain(|member, _| !REQUEST_ONLY.contains(&member.as_str()));
        let now = nextgcore_sbi::datetime::epoch_to_rfc3339(now_epoch_secs());
        stored.insert("registrationTime".to_string(), now.into());
    }
    stored
}

/// The answer to an NF whose registration is the older one. TS 29.503 Table 6.2.7.3-1 has
/// `INVALID_GUAMI` for an AMF that "is not the registered AMF".
pub(super) fn refused_amf() -> SbiResponse {
    refused("INVALID_GUAMI", "another AMF registered later")
}

/// The same for an SMF or SMSF. TS 29.503 names no cause for it, so it is the general one
/// of TS 29.500 Table 5.2.7.2-1.
pub(super) fn refused_nf() -> SbiResponse {
    refused("MODIFICATION_NOT_ALLOWED", "another NF registered later")
}

fn refused(cause: &str, detail: &str) -> SbiResponse {
    let problem = ProblemDetails {
        status: 403,
        cause: cause.to_string(),
        detail: detail.to_string(),
    };
    problem.into_response()
}

/// Tests: as after a restart of the UDM.
#[cfg(test)]
pub(super) fn forget() {
    restored().clear();
}

#[cfg(test)]
pub(super) fn remembered() -> usize {
    restored().len()
}
