//! What a UDM or a UDR says about a data loss (`DataRestorationNotification`, TS 29.503
//! Table 6.2.6.2.25-1, #3567), and which UEs of an NF it is about.
//!
//! The identifiers of a notification apply together: a UE is affected when it matches each of
//! them. One that the NF does not know of the UE matches. The restoration of a UE that lost
//! nothing costs a request, and one that is left out stays unreachable.

use std::time::Duration;

use serde_json::Value;

use crate::datetime::rfc3339_to_epoch_signed;
use crate::subscriber::{
    list, only_numbers_for, Subscriber, GPSI_RANGES, MAX_RANGE_PATTERNS_PER_PROFILE, SUPI_RANGES,
};

/// `UdmDataToResynchronize`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Data {
    UecmRegistration,
    SdmSubscribe,
    EeSubscribe,
}

impl Data {
    fn name(self) -> &'static str {
        match self {
            Self::UecmRegistration => "UDM_UECM_REGISTRATION",
            Self::SdmSubscribe => "UDM_SDM_SUBSCRIBE",
            Self::EeSubscribe => "UDM_EE_SUBSCRIBE",
        }
    }
}

/// Say in the `body` for a UDM that it gives again what the UDM may have lost (TS 23.527
/// §6.7.2 step 6). `since`: when the UDM got it last, in UNIX seconds; `None` for a UE or a
/// session that is active here.
pub fn mark_as_restoration(body: &mut Value, since: Option<i64>) {
    body["udrRestartInd"] = true.into();
    if let Some(since) = since {
        let since = crate::datetime::epoch_to_rfc3339_signed(since);
        body["lastSynchronizationTime"] = since.into();
    }
}

/// What an NF knows of a UE, or of one of its PDU sessions. `None` and an empty list: not
/// known.
///
/// Not `Debug`: a subscriber's identity goes into no log.
#[derive(Clone, Default)]
pub struct Affected<'a> {
    pub supi: &'a str,
    pub gpsis: Vec<&'a str>,
    /// `Snssai` objects.
    pub slices: Vec<Value>,
    /// `*` is every DNN.
    pub dnns: Vec<&'a str>,
    /// When the NF gave the UDM the data last, in UNIX seconds.
    pub synchronized: Option<i64>,
}

/// A notification that was checked.
#[derive(Clone)]
pub struct DataLoss {
    body: Value,
    consistent_until: Option<i64>,
    consistent_since: Option<i64>,
    finished_by: Option<i64>,
}

/// The identifiers that no NF of this core keeps with a UE.
const NOT_KEPT: [&str; 3] = ["resetIds", "udmGroupId", "anyUeInd"];

impl DataLoss {
    /// The error names the member that is not valid.
    pub fn of(body: Value) -> Result<Self, String> {
        if !body.is_object() {
            return Err("the body is not an object".to_string());
        }
        for name in [
            "rediscoveryInd",
            "ausfRediscoveryInd",
            "noResynchronizationRequired",
            "anyUeInd",
        ] {
            check(&body, name, Value::is_boolean)?;
        }
        check(&body, "udmGroupId", Value::is_string)?;
        let is_text = |v: &Value| v.is_string();
        for name in ["resetIds", "dnnList", "dataToResync"] {
            check(&body, name, |v| all(v, is_text))?;
        }
        let is_slice = |v: &Value| v["sst"].is_u64() && v.get("sd").is_none_or(Value::is_string);
        check(&body, "sNssaiList", |v| all(v, is_slice))?;
        let is_plmn = |v: &Value| v["mcc"].is_string() && v["mnc"].is_string();
        check(&body, "plmnId", is_plmn)?;
        let mut patterns = 0;
        for name in ["supiRanges", "gpsiRanges"] {
            check(&body, name, |v| all(v, Value::is_object))?;
            let ranges = list(&body, name).into_iter().flatten();
            patterns += ranges.filter(|r| r.get("pattern").is_some()).count();
        }
        if patterns > MAX_RANGE_PATTERNS_PER_PROFILE {
            return Err("supiRanges and gpsiRanges have too many patterns".to_string());
        }
        let time = |name: &str| match body.get(name) {
            None => Ok(None),
            Some(v) => match v.as_str().and_then(rfc3339_to_epoch_signed) {
                Some(time) => Ok(Some(time)),
                None => Err(format!("{name} is not valid")),
            },
        };
        Ok(Self {
            consistent_until: time("lastReplicationTime")?,
            // "not applicable when rediscoveryInd is present with value true"
            consistent_since: time("recoveryTime")?.filter(|_| body["rediscoveryInd"] != true),
            finished_by: time("resynchronizationTime")?,
            body,
        })
    }

    /// The UEs have to be served by another UDM group.
    pub fn moves_udm(&self) -> bool {
        self.body["rediscoveryInd"] == true
    }

    /// The UEs have to be served by another AUSF group.
    pub fn moves_ausf(&self) -> bool {
        self.body["ausfRediscoveryInd"] == true
    }

    /// Whether `data` is to be given again.
    pub fn wants(&self, data: Data) -> bool {
        // It "shall only be present when rediscoveryInd is present and set to true".
        if self.moves_udm() && self.body["noResynchronizationRequired"] == true {
            return false;
        }
        list(&self.body, "dataToResync").is_none_or(|l| l.iter().any(|v| v == data.name()))
    }

    /// The time left at `now` until all has to be done, if the sender named one.
    pub fn within(&self, now: i64) -> Option<Duration> {
        let left = self.finished_by?.saturating_sub(now);
        Some(Duration::from_secs(u64::try_from(left).unwrap_or(0)))
    }

    /// The identifiers of the notification that are not compared, for the log.
    pub fn not_compared(&self) -> Vec<&'static str> {
        let named = |name: &&str| self.body.get(*name).is_some_and(|v| *v != false);
        NOT_KEPT.into_iter().filter(named).collect()
    }

    /// Whether the data of `ue` may be lost.
    pub fn affects(&self, ue: &Affected) -> bool {
        if let Some(at) = ue.synchronized {
            // What was stored before or after the impacted period is consistent.
            if self.consistent_until.is_some_and(|until| at < until)
                || self.consistent_since.is_some_and(|since| at > since)
            {
                return false;
            }
        }
        // Of a NAI or an External Identifier the NF does not know the number that ranges of
        // numbers are about.
        let is_at = |subscriber: Subscriber, id: &str, ranges| {
            only_numbers_for(&self.body, id, ranges) || subscriber.is_in(&self.body)
        };
        let gpsi_matches = |gpsi: &&str| {
            let subscriber = Subscriber {
                gpsi: Some(gpsi),
                ..Default::default()
            };
            is_at(subscriber, gpsi, GPSI_RANGES)
        };
        let subscriber = Subscriber {
            supi: Some(ue.supi),
            ..Default::default()
        };
        is_at(subscriber, ue.supi, SUPI_RANGES)
            && (ue.gpsis.is_empty() || ue.gpsis.iter().any(gpsi_matches))
            && self.is_plmn_of(ue.supi)
            && self.names_one("sNssaiList", &ue.slices, |a, b| slice(a) == slice(b))
            && self.names_one("dnnList", &ue.dnns, |named, dnn| {
                let named = named.as_str().map(network_identifier);
                *dnn == "*" || named == Some(network_identifier(dnn))
            })
    }

    /// Whether the list `name` has one of `known`, or one of the two is not there.
    fn names_one<T>(&self, name: &str, known: &[T], same: impl Fn(&Value, &T) -> bool) -> bool {
        let Some(named) = list(&self.body, name).filter(|_| !known.is_empty()) else {
            return true;
        };
        known.iter().any(|k| named.iter().any(|n| same(n, k)))
    }

    /// The PLMN is that of the UDM, so the home PLMN of its UEs. An `imsi-` SUPI starts with it.
    fn is_plmn_of(&self, supi: &str) -> bool {
        let plmn = &self.body["plmnId"];
        match (supi.strip_prefix("imsi-"), &plmn["mcc"], &plmn["mnc"]) {
            (Some(imsi), Value::String(mcc), Value::String(mnc)) => imsi
                .strip_prefix(mcc.as_str())
                .is_some_and(|rest| rest.starts_with(mnc.as_str())),
            _ => true,
        }
    }
}

fn check(body: &Value, name: &str, valid: impl Fn(&Value) -> bool) -> Result<(), String> {
    match body.get(name) {
        Some(v) if !valid(v) => Err(format!("{name} is not valid")),
        _ => Ok(()),
    }
}

fn all(v: &Value, valid: impl Fn(&Value) -> bool) -> bool {
    v.as_array().is_some_and(|l| l.iter().all(valid))
}

/// SST and SD. The SD "FFFFFF" is that of a slice without one (TS 23.003 §28.4.2).
fn slice(v: &Value) -> (Option<u64>, Option<String>) {
    let sd = v["sd"].as_str().map(str::to_ascii_lowercase);
    (v["sst"].as_u64(), sd.filter(|sd| sd != "ffffff"))
}

/// The DNN without the operator identifier (TS 23.003 §9A), in lower case.
fn network_identifier(dnn: &str) -> String {
    let dnn = dnn.to_ascii_lowercase();
    match dnn.rfind(".mnc").filter(|_| dnn.ends_with(".gprs")) {
        Some(at) => dnn[..at].to_string(),
        None => dnn,
    }
}

#[cfg(test)]
#[path = "data_loss_tests.rs"]
mod tests;
