//! Which consumer may register an EEC for which UE: `ees.eec_policy`.
//!
//! TS 24.558 §5.2.2.2 has the EES *"verify if the EEC is authorized to register
//! itself at EES"* and leaves open how. The `ueId` of an EEC registration decides
//! for whom its owner acts ([`crate::served`]), so the operator's list says which
//! UEs a consumer may name. It proves that the operator assigned the UE to the
//! consumer, not that the request comes from that device.
//!
//! Checked on create, PUT and PATCH against the registration that would be stored.
//! `ueId` is optional: a registration without one is admitted, and gives no right
//! for any UE. The list is read at start-up only and registrations are held in
//! memory only, so none outlives the list it was checked against.
//!
//! An EEC with a token of its ECS ([`crate::eec_token`]) needs no entry: the token names
//! its UE.
//!
//! Without a list, the `production` SBI profile refuses every registration that
//! names a UE and `dev` admits them all.

use std::sync::{Arc, RwLock};

use nextgcore_sbi::owner_binding::same_nf_instance_id;
use serde_yaml::Value;

use crate::eas_policy::{pair_warnings, Entry};

/// The config key, under the `ees:` block.
pub const EEC_POLICY_KEY: &str = "eec_policy";

/// The UEs of one consumer (an entry of `ees.eec_policy`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct EecPolicy {
    /// The identity this EES verifies.
    nf_instance_id: String,
    ue_ids: Vec<String>,
}

/// `ees.eec_policy` as this EES applies it. The default refuses every `ueId`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EecPolicies {
    /// `None`: not configured.
    list: Option<Vec<EecPolicy>>,
    /// Whether an unconfigured list admits every `ueId`: the `dev` profile.
    open_without_list: bool,
}

impl EecPolicies {
    /// From the config root. Absent or null: not configured. Anything malformed
    /// fails start-up.
    pub fn from_root(root: &Value, production: bool) -> Result<Self, String> {
        let list = match root.get("ees").and_then(|ees| ees.get(EEC_POLICY_KEY)) {
            None | Some(Value::Null) => None,
            Some(Value::Sequence(items)) => Some(entries(items)?),
            Some(_) => return Err(format!("ees.{EEC_POLICY_KEY} must be a list")),
        };
        Ok(Self {
            list,
            open_without_list: !production,
        })
    }

    /// Whether `caller`, the verified identity, may hold a registration of `ue_id`.
    /// `Err` with what is not covered, for the log only.
    pub fn check(&self, caller: Option<&str>, ue_id: Option<&str>) -> Result<(), &'static str> {
        let Some(ue_id) = ue_id else { return Ok(()) };
        // The gate has compared the UE with the one in the token of the EEC.
        if caller.is_some_and(crate::eec_token::is_eec) {
            return Ok(());
        }
        if self.list.is_none() && self.open_without_list {
            return Ok(());
        }
        let policy = caller
            .and_then(|id| {
                let mut list = self.list.iter().flatten();
                list.find(|p| same_nf_instance_id(&p.nf_instance_id, id))
            })
            .ok_or("consumer")?;
        let covered = policy.ue_ids.iter().any(|id| id == ue_id);
        covered.then_some(()).ok_or("ueId")
    }

    /// What the operator should know at start-up, one line each.
    pub fn startup_warnings(&self) -> Vec<String> {
        let key = EEC_POLICY_KEY;
        match &self.list {
            None if self.open_without_list => vec![format!(
                "ees.{key} is not set: any consumer may register an EEC for any UE. The production \
                 SBI profile refuses EEC registrations with a ueId until it is set (TS 24.558 \
                 §5.2.2.2)"
            )],
            None => vec![format!(
                "ees.{key} is not set: every EEC registration with a ueId will be refused with \
                 403, unless it comes with a token of an ECS in ees.{}. List the consumers \
                 with their UEs",
                crate::eec_token::KEY
            )],
            Some(list) => pair_warnings(
                key,
                list,
                |a, b| a.ue_ids.iter().any(|id| b.ue_ids.contains(id)),
                "a ueId in common: both consumers may act for that UE",
            ),
        }
    }
}

fn entries(items: &[Value]) -> Result<Vec<EecPolicy>, String> {
    let mut policies: Vec<EecPolicy> = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        let entry = Entry::parse(EEC_POLICY_KEY, i, item, &["nf_instance_id", "ue_ids"])?;
        let nf_instance_id = entry.nf_instance_id()?;
        let same = |p: &EecPolicy| same_nf_instance_id(&p.nf_instance_id, &nf_instance_id);
        if policies.iter().any(same) {
            return Err(entry.second(&nf_instance_id));
        }
        let ue_ids = entry.identifiers("ue_ids")?;
        policies.push(EecPolicy {
            nf_instance_id,
            ue_ids,
        });
    }
    Ok(policies)
}

/// `None` until [`set_policies`].
static POLICIES: RwLock<Option<Arc<EecPolicies>>> = RwLock::new(None);

/// Publish the configured policy. Called once at start-up.
pub fn set_policies(policies: EecPolicies) {
    *POLICIES.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(policies));
}

/// The policy in force. Unset it refuses every `ueId`, but in unit tests, which
/// register EECs of their own, it admits them all.
pub fn policies() -> Arc<EecPolicies> {
    let set = POLICIES.read().unwrap_or_else(|e| e.into_inner()).clone();
    set.unwrap_or_else(|| {
        Arc::new(EecPolicies {
            list: None,
            open_without_list: cfg!(test),
        })
    })
}

#[cfg(test)]
pub fn unset_policies() {
    *POLICIES.write().unwrap_or_else(|e| e.into_inner()) = None;
}

#[cfg(test)]
#[path = "eec_policy_tests.rs"]
mod tests;
