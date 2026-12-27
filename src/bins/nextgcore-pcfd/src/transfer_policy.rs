//! #2874: the transfer policy of a background data transfer that an AF names with `bdtRefId`
//! (TS 29.514 §4.2.2.4 and §4.2.3.4, TS 29.512 §4.2.6.2.15).
//!
//! It is read from the UDR when the AF names it. In its time window the traffic of the app
//! session is charged with its charging key. Outside, and when it is not known, the PCF decides
//! without it, and `servAuthInfo` says so. Its aggregated bitrate is not enforced in the network
//! (TS 23.503 §6.1.2.4 NOTE 4).

use serde_json::Value;

use crate::context::{pcf_self, PcfApp};
use crate::sbi_path;

/// What the PCF knows of the transfer policy that an app session names.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Named {
    policy: Option<TransferPolicy>,
    /// The rules of the app session are charged by it.
    applied: bool,
}

/// `TransferPolicy` (TS 29.554), the members that are used. Its times are Unix seconds.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
struct TransferPolicy {
    rating_group: u32,
    start: u64,
    stop: u64,
}

impl TransferPolicy {
    /// That of a `BdtData` (TS 29.519 §5.4.2.9). `None` when it cannot be used: it says not when
    /// or at which charging key, or it waits to be negotiated again.
    fn read(data: &Value) -> Option<Self> {
        if data["bdtpStatus"] == "INVALID" {
            return None;
        }
        let policy = &data["transPolicy"];
        let time = |name: &str| {
            let time = policy["recTimeInt"][name].as_str()?;
            nextgcore_sbi::datetime::rfc3339_to_epoch(time)
        };
        Some(Self {
            rating_group: u32::try_from(policy["ratingGroup"].as_u64()?).ok()?,
            start: time("startTime")?,
            stop: time("stopTime")?,
        })
    }
}

impl Named {
    /// Read the transfer policy `reference`, the `bdtRefId` of an AF for the UE `supi`.
    pub(crate) async fn find(supi: Option<&str>, reference: &Value) -> Self {
        let data = match (supi, reference.as_str().filter(|r| !r.is_empty())) {
            (Some(supi), Some(reference)) => sbi_path::pcf_udr_get_bdt_data(supi, reference).await,
            _ => Ok(None),
        };
        let data = data.unwrap_or_else(|e| {
            log::warn!("The transfer policy that an AF names cannot be read: {e}");
            None
        });
        let policy = data.as_ref().and_then(TransferPolicy::read);
        if data.is_some() && policy.is_none() {
            log::warn!("The transfer policy that an AF names cannot be used");
        }
        Self {
            policy,
            applied: false,
        }
    }

    fn valid(&self, now: u64) -> Option<&TransferPolicy> {
        let policy = self.policy.as_ref();
        policy.filter(|p| (p.start..p.stop).contains(&now))
    }

    /// The `ServAuthInfo` of an answer to the AF; `None` when the transfer policy is valid.
    pub(crate) fn serv_auth_info(&self) -> Option<&'static str> {
        let now = nextgcore_sbi::datetime::now_epoch_secs();
        match &self.policy {
            None => Some("TP_NOT_KNOWN"),
            Some(p) if now >= p.stop => Some("TP_EXPIRED"),
            // As the enumeration spells it.
            Some(p) if now < p.start => Some("TP_NOT_YET_OCURRED"),
            Some(_) => None,
        }
    }

    /// The charging key of the rules that are derived now.
    pub(crate) fn apply(&mut self) -> Option<u32> {
        let now = nextgcore_sbi::datetime::now_epoch_secs();
        let key = self.valid(now).map(|p| p.rating_group);
        self.applied = key.is_some();
        key
    }

    fn is_due(&self) -> bool {
        let now = nextgcore_sbi::datetime::now_epoch_secs();
        self.valid(now).is_some() != self.applied
    }
}

/// Change the rules of the app sessions whose transfer policy has begun or ended.
pub(crate) fn round() {
    let due = |app: &PcfApp| (app.transfer_policy.as_ref()).is_some_and(Named::is_due);
    let sessions: std::collections::BTreeSet<u64> = {
        let pcf = pcf_self();
        let Ok(context) = pcf.read() else { return };
        let apps = context.app_ids(due).into_iter();
        let changed = apps.filter_map(|id| {
            context.app_sess_modify(id, |app, sess| {
                crate::app::charge_by_transfer_policy(app, sess);
                sess.id
            })
        });
        changed.collect()
    };
    for id in sessions {
        sbi_path::pcf_sbi_send_af_smpolicycontrol_update_notify(id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// #2874: a `BdtData` without what the PCF needs is as one that is not there.
    #[test]
    fn a_transfer_policy_without_times_or_charging_key_is_not_used_2874() {
        let whole = json!({ "aspId": "a", "bdtRefId": "b", "transPolicy": {
            "transPolicyId": 1, "ratingGroup": 7,
            "recTimeInt": { "startTime": "2026-01-01T00:00:00Z", "stopTime": "2026-01-01T01:00:00Z" },
        }});
        let read = TransferPolicy::read(&whole).unwrap();
        assert_eq!((read.rating_group, read.stop - read.start), (7, 3600));
        for (at, value) in [
            ("/bdtpStatus", json!("INVALID")),
            ("/transPolicy", Value::Null),
            ("/transPolicy/ratingGroup", json!("7")),
            ("/transPolicy/ratingGroup", json!(1u64 << 32)),
            ("/transPolicy/recTimeInt/startTime", json!("soon")),
            ("/transPolicy/recTimeInt/stopTime", Value::Null),
        ] {
            let mut data = whole.clone();
            data["bdtpStatus"] = json!("VALID");
            assert!(TransferPolicy::read(&data).is_some());
            *data.pointer_mut(at).unwrap() = value;
            assert_eq!(TransferPolicy::read(&data), None, "{at}");
        }
    }
}
