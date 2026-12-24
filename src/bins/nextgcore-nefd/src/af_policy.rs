//! Which AF may monitor which subscriber, for which events: `nef.af_policy`.
//!
//! TS 33.501 §12.4: after the authentication *"NEF determines whether the AF is
//! authorized to send requests"*. TS 29.122 §4.4.2.2.1 has the same check before
//! the parameters are looked at. Authentication says who the AF is; this list, set
//! by the operator, says what it may ask for.
//!
//! It applies to the monitoring create on both northbound APIs (T8 and
//! `Nnef_EventExposure`), after the identity check and before any UDM or AMF call,
//! so a refusal says nothing about whether a subscriber exists. It applies again at
//! start-up to the subscriptions restored from the state file.
//!
//! - With a list, a request needs a verified identity that has an entry, and the
//!   entry must cover the `scsAsId` (T8), the event and every UE identity given.
//! - Without one, the `production` SBI profile refuses every request and `dev`
//!   admits them all.

use nextgcore_sbi::owner_binding::same_nf_instance_id;
use serde_json::Value;
use serde_yaml::Value as Yaml;

use crate::context::NefMonitoringSubscription;
use crate::NorthboundApi;

/// The config key, under the `nef:` block.
pub(crate) const AF_POLICY_KEY: &str = "af_policy";

/// What one AF may ask for (an entry of `nef.af_policy`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AfPolicy {
    /// The identity this NEF verifies: the token's `sub`, or the certificate's NF
    /// instance.
    af: String,
    /// The `{scsAsId}` values it may use on T8.
    scs_as_ids: Vec<String>,
    /// The TS 29.122 monitoring types.
    events: Vec<String>,
    /// The domains whose external identifiers (`<local>@<domain>`) it may name.
    external_id_domains: Vec<String>,
    external_ids: Vec<String>,
    msisdns: Vec<String>,
    /// Whether it may name a UE by its SUPI, any one: an extension for an AF inside
    /// the operator's network.
    allow_supi: bool,
}

/// A monitoring request, as the policy sees it.
pub(crate) struct Asked<'a> {
    pub api: NorthboundApi,
    pub scs_as_id: &'a str,
    pub monitoring_type: &'a str,
    /// The request body, for the UE identities.
    pub body: &'a Value,
}

impl AfPolicy {
    /// The part of `asked` this entry does not cover.
    fn missing(&self, asked: &Asked) -> Option<&'static str> {
        // `Nnef_EventExposure` has no scsAsId: what stands in its place is the
        // consumer's own correlation ID.
        if asked.api == NorthboundApi::T8MonitoringEvent
            && !self.scs_as_ids.iter().any(|id| id == asked.scs_as_id)
        {
            return Some("scsAsId");
        }
        if !self.events.iter().any(|e| e == asked.monitoring_type) {
            return Some("event");
        }
        // Every identity given, not only the one that will be used.
        let covered = |member: &str, covers: &dyn Fn(&str) -> bool| match asked.body.get(member) {
            None | Some(Value::Null) => true,
            Some(value) => value.as_str().is_some_and(covers),
        };
        let one_of = |list: &[String], id: &str| list.iter().any(|l| l == id);
        let covers_all = covered("supi", &|_| self.allow_supi)
            && covered("msisdn", &|id| one_of(&self.msisdns, id))
            && covered("externalId", &|id| {
                one_of(&self.external_ids, id)
                    || id.split_once('@').is_some_and(|(_, domain)| {
                        let same = |d: &String| d.eq_ignore_ascii_case(domain);
                        self.external_id_domains.iter().any(same)
                    })
            });
        (!covers_all).then_some("subscriber")
    }
}

/// `nef.af_policy` as this NEF applies it. The default refuses everything.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct AfPolicies {
    /// `None`: not configured.
    list: Option<Vec<AfPolicy>>,
    /// Whether an unconfigured list admits every request: the `dev` profile.
    open_without_list: bool,
}

impl AfPolicies {
    /// From the config root. Absent or null: not configured. Anything malformed
    /// fails start-up, so that a typo neither grants nor withholds.
    pub(crate) fn from_root(root: &Yaml, production: bool) -> Result<Self, String> {
        let list = match root.get("nef").and_then(|nef| nef.get(AF_POLICY_KEY)) {
            None | Some(Yaml::Null) => None,
            Some(Yaml::Sequence(items)) => Some(entries(items)?),
            Some(_) => return Err(format!("nef.{AF_POLICY_KEY} must be a list")),
        };
        Ok(Self {
            list,
            open_without_list: !production,
        })
    }

    /// Every request is admitted: `dev` without a list.
    #[cfg(test)]
    pub(crate) fn open() -> Self {
        Self {
            list: None,
            open_without_list: true,
        }
    }

    fn entry(&self, af: &str) -> Option<&AfPolicy> {
        let mut entries = self.list.iter().flatten();
        entries.find(|p| same_nf_instance_id(&p.af, af))
    }

    /// `Err` with what is not covered, for the log only: `caller` is the verified
    /// identity, `None` for a caller without one.
    pub(crate) fn check(&self, caller: Option<&str>, asked: &Asked) -> Result<(), &'static str> {
        if self.list.is_none() && self.open_without_list {
            return Ok(());
        }
        let entry = caller.and_then(|af| self.entry(af));
        match entry.ok_or("AF")?.missing(asked) {
            Some(what) => Err(what),
            None => Ok(()),
        }
    }

    /// [`Self::check`] for a stored subscription.
    pub(crate) fn still_covers(&self, sub: &NefMonitoringSubscription) -> Result<(), &'static str> {
        let body = serde_json::from_str(&sub.raw).unwrap_or_default();
        let asked = Asked {
            api: sub.northbound_api,
            scs_as_id: &sub.scs_as_id,
            monitoring_type: &sub.monitoring_type,
            body: &body,
        };
        self.check(sub.owner_id.as_deref(), &asked)
    }

    /// What the operator should know at start-up, one line each.
    pub(crate) fn startup_warnings(&self, cell_location_afs: &[String]) -> Vec<String> {
        let mut warnings = Vec::new();
        match &self.list {
            None if self.open_without_list => {
                warnings.push(format!(
                    "nef.{AF_POLICY_KEY} is not set: any AF may monitor any subscriber. The \
                     production SBI profile refuses every AF until it is set (TS 33.501 §12.4)"
                ));
                return warnings;
            }
            None => warnings.push(format!(
                "nef.{AF_POLICY_KEY} is not set: every monitoring request of every AF will be \
                 refused with 403. List the AFs and what each may monitor"
            )),
            Some(_) => {}
        }
        for af in cell_location_afs
            .iter()
            .filter(|af| self.entry(af).is_none())
        {
            warnings.push(format!(
                "nef.cell_location_afs names {af:?}, which has no entry in nef.{AF_POLICY_KEY}: \
                 its monitoring requests are refused"
            ));
        }
        warnings
    }
}

fn entries(items: &[Yaml]) -> Result<Vec<AfPolicy>, String> {
    const MEMBERS: [&str; 7] = [
        "af",
        "scs_as_ids",
        "events",
        "external_id_domains",
        "external_ids",
        "msisdns",
        "allow_supi",
    ];
    let mut policies: Vec<AfPolicy> = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        let at = format!("nef.{AF_POLICY_KEY}[{i}]");
        let map = item
            .as_mapping()
            .ok_or_else(|| format!("{at} must be a mapping with the members {MEMBERS:?}"))?;
        let known = |k: &&Yaml| k.as_str().is_some_and(|k| MEMBERS.contains(&k));
        if let Some(unknown) = map.keys().find(|k| !known(k)) {
            return Err(format!("{at}: unknown member {unknown:?}"));
        }
        // Absent is empty. Every value must have the form `valid` accepts: one that
        // no request can match is a mistake.
        let strings = |name: &str, valid: &dyn Fn(&str) -> bool, form: &str| {
            let wrong = || format!("{at}.{name} must be a list of {form}");
            match map.get(name) {
                None => Ok(Vec::new()),
                Some(Yaml::Sequence(values)) => values
                    .iter()
                    .map(|v| v.as_str().filter(|v| valid(v)).map(str::to_string))
                    .collect::<Option<Vec<_>>>()
                    .ok_or_else(wrong),
                Some(_) => Err(wrong()),
            }
        };
        let identity = |v: &str| crate::valid_ue_identity(v);
        let policy = AfPolicy {
            af: map
                .get("af")
                .and_then(Yaml::as_str)
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .ok_or_else(|| format!("{at}.af must be a non-empty string"))?
                .to_string(),
            scs_as_ids: strings(
                "scs_as_ids",
                &|v| !v.is_empty() && !v.contains('/') && v.trim() == v,
                "scsAsId strings",
            )?,
            events: strings(
                "events",
                &|v| crate::SUPPORTED_MONITORING_TYPES.contains(&v),
                &format!("monitoring types ({:?})", crate::SUPPORTED_MONITORING_TYPES),
            )?,
            external_id_domains: strings(
                "external_id_domains",
                &|v| identity(v) && !v.contains('@'),
                "domains, without '@'",
            )?,
            external_ids: strings(
                "external_ids",
                &|v| identity(v) && v.matches('@').count() == 1,
                "external identifiers (<local>@<domain>)",
            )?,
            msisdns: strings(
                "msisdns",
                &|v| (5..=15).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_digit()),
                "MSISDNs: quoted strings of 5 to 15 digits, without '+'",
            )?,
            allow_supi: match map.get("allow_supi") {
                None => false,
                Some(v) => v
                    .as_bool()
                    .ok_or_else(|| format!("{at}.allow_supi must be true or false"))?,
            },
        };
        if policies
            .iter()
            .any(|p| same_nf_instance_id(&p.af, &policy.af))
        {
            return Err(format!("{at}: a second entry for the AF {:?}", policy.af));
        }
        if policy.events.is_empty() {
            return Err(format!(
                "{at}.events must name at least one monitoring type"
            ));
        }
        policies.push(policy);
    }
    Ok(policies)
}

#[cfg(test)]
#[path = "af_policy_tests.rs"]
mod tests;
