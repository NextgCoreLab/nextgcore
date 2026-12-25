//! `Ndccf_ContextManagement` (TS 29.574, TS 23.288 §8.3): the data collection
//! profiles in which an NWDAF or an ADRF says which data or analytics it already
//! has. A consumer's request for the same analytics that names no source is
//! collected from that NWDAF (`coordination::resolve_scope`).

use crate::coordination::is_nf_instance_id;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::owner_binding::{owner_for_new_resource, refuse_non_owner};
use nextgcore_sbi::server::{send_bad_request, send_error, send_not_found};
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::sync::{LazyLock, Mutex, MutexGuard};

/// The resource collection of the service.
pub const PROFILES_PATH: &str = "/ndccf-contextmanagement/v1/data-collection-profiles";

/// Most profiles held at once, and most of one consumer (#2909).
const MAX_PROFILES: usize = 4096;
const MAX_PROFILES_PER_CONSUMER: usize = 256;

/// The members naming who holds the data: exactly one is present.
const HOLDERS: [&str; 4] = ["nwdafId", "adrfId", "nwdafSetId", "adrfSetId"];

struct StoredProfile {
    /// The verified consumer that registered it (#1909), `None` when it had none
    /// (`dev`).
    owner: Option<String>,
    /// The resource as received.
    resource: Value,
    /// The canonical data specification of its `anaSub`.
    analytics: Option<String>,
}

impl StoredProfile {
    fn new(owner: Option<String>, resource: Value) -> Self {
        let analytics = resource
            .get("anaSub")
            .map(crate::data_mgmt::analytics_specification);
        Self {
            owner,
            resource,
            analytics,
        }
    }

    /// The NF instance the profile is of, when it is not of an NF set.
    fn nf_instance(&self) -> Option<&str> {
        ["nwdafId", "adrfId"]
            .iter()
            .find_map(|key| self.resource.get(key)?.as_str())
    }
}

#[derive(Default)]
struct ProfileStore {
    profiles: HashMap<String, StoredProfile>,
}

impl ProfileStore {
    /// `false` when there is no place left, in total or for this consumer.
    fn insert(&mut self, id: &str, profile: StoredProfile) -> bool {
        let of_consumer = self
            .profiles
            .values()
            .filter(|p| p.owner == profile.owner)
            .count();
        if self.profiles.len() >= MAX_PROFILES || of_consumer >= MAX_PROFILES_PER_CONSUMER {
            return false;
        }
        self.profiles.insert(id.to_string(), profile);
        true
    }
}

static STORE: LazyLock<Mutex<ProfileStore>> = LazyLock::new(Mutex::default);

fn store() -> MutexGuard<'static, ProfileStore> {
    STORE.lock().unwrap_or_else(|e| e.into_inner())
}

/// The NWDAF that registered the analytics `spec`. The lowest id of several, so that
/// equal requests go to the same one and share its subscription.
pub fn collector_of(spec: &str) -> Option<String> {
    store()
        .profiles
        .values()
        .filter(|p| p.analytics.as_deref() == Some(spec))
        .filter_map(|p| p.resource.get("nwdafId")?.as_str())
        .min()
        .map(str::to_string)
}

/// The NF instances that have a profile here.
pub fn registered_nfs() -> BTreeSet<String> {
    store()
        .profiles
        .values()
        .filter_map(|p| p.nf_instance().map(str::to_string))
        .collect()
}

/// The profiles for the state file: ID, owner, resource.
pub fn stored() -> Vec<(String, Option<String>, Value)> {
    store()
        .profiles
        .iter()
        .map(|(id, p)| (id.clone(), p.owner.clone(), p.resource.clone()))
        .collect()
}

/// Take back what [`stored`] gave before a restart.
pub fn restore(stored: Vec<(String, Option<String>, Value)>) {
    let read = |(id, owner, resource)| (id, StoredProfile::new(owner, resource));
    store().profiles.extend(stored.into_iter().map(read));
}

/// Drop the profiles of the NF instance `nf`; returns how many.
pub fn drop_of(nf: &str) -> usize {
    let mut store = store();
    let before = store.profiles.len();
    store.profiles.retain(|_, p| p.nf_instance() != Some(nf));
    let dropped = before - store.profiles.len();
    drop(store);
    if dropped > 0 {
        crate::state::changed();
    }
    dropped
}

/// Read and check an `NdccfDataCollectionProfile`.
fn parse(req: &SbiRequest) -> Result<Value, Box<SbiResponse>> {
    let bad = |detail: &str, cause: &str| Err(Box::new(send_bad_request(detail, Some(cause))));
    let body = req.http.content.as_deref().unwrap_or_default();
    let profile: Value = match serde_json::from_str(body) {
        Ok(profile @ Value::Object(_)) => profile,
        _ => return bad("NdccfDataCollectionProfile expected", "INVALID_MSG_FORMAT"),
    };
    let present = |keys: &[&str]| keys.iter().filter(|k| profile.get(**k).is_some()).count();
    for keys in [&["anaSub", "dataSub"][..], &HOLDERS[..]] {
        match present(keys) {
            1 => {}
            0 => {
                return bad(
                    &format!("one of {} is needed", keys.join(", ")),
                    "MANDATORY_IE_MISSING",
                )
            }
            _ => {
                return bad(
                    &format!("only one of {} is allowed", keys.join(", ")),
                    "MANDATORY_IE_INCORRECT",
                )
            }
        }
    }
    let holder_is_named = HOLDERS.iter().all(|key| match profile.get(*key) {
        None => true,
        Some(id) if key.ends_with("SetId") => id.as_str().is_some_and(|id| !id.is_empty()),
        Some(id) => id.as_str().is_some_and(is_nf_instance_id),
    });
    if !holder_is_named {
        return bad(
            "the NF of the profile is not an identifier",
            "MANDATORY_IE_INCORRECT",
        );
    }
    let specified = match (profile.get("anaSub"), profile.get("dataSub")) {
        (Some(ana), _) => ana["eventSubscriptions"]
            .as_array()
            .is_some_and(|events| !events.is_empty()),
        (_, data) => data
            .and_then(Value::as_object)
            .is_some_and(|data| !data.is_empty()),
    };
    if !specified {
        return bad(
            "anaSub.eventSubscriptions or the content of dataSub is missing",
            "MANDATORY_IE_MISSING",
        );
    }
    Ok(profile)
}

/// Refuse a profile of another NF instance than the verified consumer `owner`. The
/// `nwdafId` or `adrfId` is the NF "which registers data collection profile" (TS 23.288
/// §6.2.6.3.6). A set is not compared: the DCCF collects nothing from a set.
fn refuse_other_holder(
    owner: Option<&str>,
    profile: &StoredProfile,
    req: &SbiRequest,
    what: &str,
) -> Option<SbiResponse> {
    owner?;
    refuse_non_owner(Some(profile.nf_instance()?), req, what)
}

/// `POST /data-collection-profiles`: Ndccf_ContextManagement_Register.
pub fn handle_register(req: &SbiRequest) -> SbiResponse {
    let owner = match owner_for_new_resource(req, "data collection profile register") {
        Ok(owner) => owner,
        Err(refused) => return *refused,
    };
    let profile = match parse(req) {
        Ok(profile) => profile,
        Err(refused) => return *refused,
    };
    let id = uuid::Uuid::new_v4().to_string();
    let stored = StoredProfile::new(owner.clone(), profile.clone());
    let what = "data collection profile register";
    if let Some(refused) = refuse_other_holder(owner.as_deref(), &stored, req, what) {
        return refused;
    }
    if !store().insert(&id, stored) {
        log::warn!("[DCCF] no place for another data collection profile");
        return send_error(
            507,
            "Insufficient Storage",
            "No place for another data collection profile",
            Some("INSUFFICIENT_RESOURCES"),
        );
    }
    crate::state::changed();
    log::info!("[DCCF] data collection profile {id} registered");
    SbiResponse::created()
        .with_header("Location", format!("{PROFILES_PATH}/{id}"))
        .with_json_body(&profile)
        .unwrap_or_else(|_| SbiResponse::created())
}

/// Refuse a request for a profile that does not exist or is another consumer's.
fn refuse(store: &ProfileStore, id: &str, req: &SbiRequest, what: &str) -> Option<SbiResponse> {
    match store.profiles.get(id) {
        Some(stored) => refuse_non_owner(stored.owner.as_deref(), req, what),
        None => Some(send_not_found("data collection profile not found", None)),
    }
}

/// `PUT /data-collection-profiles/{profileId}`: Ndccf_ContextManagement_Update.
pub fn handle_update(id: &str, req: &SbiRequest) -> SbiResponse {
    let mut store = store();
    if let Some(refused) = refuse(&store, id, req, "data collection profile update") {
        return refused;
    }
    let profile = match parse(req) {
        Ok(profile) => profile,
        Err(refused) => return *refused,
    };
    if let Some(stored) = store.profiles.get_mut(id) {
        let new = StoredProfile::new(stored.owner.clone(), profile.clone());
        let what = "data collection profile update";
        if let Some(refused) = refuse_other_holder(new.owner.as_deref(), &new, req, what) {
            return refused;
        }
        *stored = new;
    }
    drop(store);
    crate::state::changed();
    SbiResponse::ok()
        .with_json_body(&profile)
        .unwrap_or_else(|_| SbiResponse::ok())
}

/// `DELETE /data-collection-profiles/{profileId}`: Ndccf_ContextManagement_Deregister.
pub fn handle_deregister(id: &str, req: &SbiRequest) -> SbiResponse {
    let mut store = store();
    if let Some(refused) = refuse(&store, id, req, "data collection profile deregister") {
        return refused;
    }
    store.profiles.remove(id);
    drop(store);
    crate::state::changed();
    log::info!("[DCCF] data collection profile {id} deregistered");
    SbiResponse::no_content()
}

/// Test-only: forget every profile. The caller holds `context::GLOBAL_TEST_LOCK`.
#[cfg(test)]
pub fn clear() {
    store().profiles.clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(owner: &str) -> StoredProfile {
        StoredProfile::new(
            Some(owner.to_string()),
            serde_json::json!({"nwdafId": owner, "anaSub": {"eventSubscriptions": [{}]}}),
        )
    }

    /// #2909: one consumer cannot use the places of the others, and a place that is
    /// given back can be used again.
    #[test]
    fn places_are_limited_per_consumer() {
        let mut store = ProfileStore::default();
        for n in 0..MAX_PROFILES_PER_CONSUMER {
            assert!(store.insert(&format!("a-{n}"), of("a")));
        }
        assert!(!store.insert("a-more", of("a")), "a has its share");
        assert!(store.insert("b-0", of("b")), "b is not affected");
        store.profiles.remove("a-0");
        assert!(store.insert("a-more", of("a")));
    }

    #[test]
    fn places_are_limited_in_total() {
        let mut store = ProfileStore::default();
        for n in 0..MAX_PROFILES {
            let owner = format!("nf-{}", n / MAX_PROFILES_PER_CONSUMER);
            assert!(store.insert(&n.to_string(), of(&owner)));
        }
        assert!(!store.insert("more", of("another")));
        store.profiles.remove("0");
        assert!(store.insert("more", of("another")));
    }
}
