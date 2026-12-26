//! What the PCF decides on charging (`chgDecs`, TS 29.512 §5.6.2.11), and the settings
//! (`smf.charging`). [`crate::charging_session`] charges a session at the CHF.
//!
//! Without a CHF the traffic of a charged PCC rule is carried, and nobody hears of its usage.
//! That is logged once for each PCF and DNN, and each such rule is counted.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

use serde_json::Value;

use crate::pcc_sdf::SdfRule;
use crate::policy::PccDecisions;

/// `smf.charging`. The limits say when a session's usage is reported at the latest (TS 32.255
/// Table 5.2.1.4.1, "Limit per PDU session"); 0 is none.
#[derive(Debug, Clone, PartialEq, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    /// The apiRoot of the CHF. Without it the NRF is asked for one.
    pub chf: Option<String>,
    pub time_limit_seconds: u32,
    pub volume_limit_bytes: u64,
    pub max_condition_changes: u32,
    /// The rating group of the traffic that has none from the PCF. Without it, that traffic is
    /// not charged.
    pub default_rating_group: Option<u32>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            chf: None,
            default_rating_group: None,
            time_limit_seconds: 1800,
            volume_limit_bytes: 1_000_000_000,
            max_condition_changes: 20,
        }
    }
}

static SETTINGS: Mutex<Option<Settings>> = Mutex::new(None);

/// Whether `settings` can be used.
pub fn check(settings: &Settings) -> Result<(), String> {
    match settings.chf.as_deref() {
        Some(uri) if crate::chf::api_root(uri).is_none() => {
            Err(format!("chf {uri:?} is not an http or https URI"))
        }
        _ => Ok(()),
    }
}

pub fn configure(settings: Settings) {
    crate::chf::configure(settings.chf.as_deref().and_then(crate::chf::api_root));
    *SETTINGS.lock().unwrap_or_else(PoisonError::into_inner) = Some(settings);
}

pub fn settings() -> Settings {
    let settings = SETTINGS.lock().unwrap_or_else(PoisonError::into_inner);
    settings.clone().unwrap_or_default()
}

/// What traffic is charged by: its rating group, and its service where the PCF wants that
/// (`SER_ID_LEVEL`). Traffic with the same key is counted together.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "camelCase")]
pub struct Key {
    pub rating_group: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service_id: Option<u32>,
    /// What is counted (`meteringMethod`).
    pub time: bool,
    pub volume: bool,
}

/// Whether `decision`, a `ChargingData`, has its traffic charged. If it leaves the method open,
/// the session's default applies (Table 5.6.2.11-1 NOTE 1), and without one, it is charged.
fn charges(decisions: &PccDecisions, decision: &Value) -> bool {
    let flag = |name: &str| decision[name].as_bool();
    match (flag("offline"), flag("online")) {
        (Some(false), Some(false)) => false,
        (Some(true), _) | (_, Some(true)) => true,
        _ => (decisions.offline, decisions.online) != (Some(false), Some(false)),
    }
}

/// The charging decisions that PCC rule `id` names.
fn decisions_of<'a>(decisions: &'a PccDecisions, id: &str) -> impl Iterator<Item = &'a Value> {
    let rule = decisions.pcc_rules.get(id);
    let named = rule.and_then(|r| r["refChgData"].as_array());
    let named = named.into_iter().flatten().filter_map(Value::as_str);
    named.filter_map(|id| decisions.chg_decs.get(id))
}

/// The key of the traffic of PCC rule `id`; `None` when it is not charged.
pub fn key_of(decisions: &PccDecisions, id: &str) -> Option<Key> {
    let Some(decision) = decisions_of(decisions, id).next() else {
        return default_key();
    };
    if !charges(decisions, decision) {
        return None;
    }
    let number = |name: &str| u32::try_from(decision[name].as_u64()?).ok();
    let method = decision["meteringMethod"].as_str().unwrap_or("VOLUME");
    let time = matches!(method, "DURATION" | "DURATION_VOLUME");
    Some(Key {
        rating_group: number("ratingGroup").or(settings().default_rating_group)?,
        service_id: number("serviceId").filter(|_| decision["reportingLevel"] == "SER_ID_LEVEL"),
        time,
        // A number of events is not known; the volume says something.
        volume: method != "DURATION",
    })
}

fn default_key() -> Option<Key> {
    Some(Key {
        rating_group: settings().default_rating_group?,
        service_id: None,
        time: false,
        volume: true,
    })
}

/// The key of the default flow's PDRs, when `rules` have PDRs of their own. Without PDRs for
/// the others, it is the one of the rule that comes last.
pub fn key_of_default_flow(decisions: &PccDecisions, rules: &[SdfRule]) -> Option<Key> {
    let here = decisions.pcc_rules.iter();
    let here = here.filter(|(id, _)| !rules.iter().any(|r| r.rule_id == **id));
    let last = here.max_by_key(|(_, rule)| rule["precedence"].as_u64().unwrap_or(0));
    last.map_or_else(default_key, |(id, _)| key_of(decisions, id))
}

/// Whether PCC rule `id` needs PDRs of its own to be counted right: the rules of the session
/// are not all charged alike.
pub fn needs_pdrs(decisions: &PccDecisions, id: &str) -> bool {
    if !decisions.counted_for_chf {
        return false;
    }
    let own = key_of(decisions, id);
    (decisions.pcc_rules.keys()).any(|other| key_of(decisions, other) != own)
}

/// The pairs of PCF and DNN there was a warning about.
static WARNED: Mutex<BTreeSet<(String, String)>> = Mutex::new(BTreeSet::new());
/// How many: after that, the rules are only counted.
const WARNED_MAX: usize = 256;
static RULES: AtomicU64 = AtomicU64::new(0);

/// The PCC rules that are charged, by ID.
fn charged(decisions: &PccDecisions) -> BTreeSet<&str> {
    (decisions.pcc_rules.keys())
        .filter(|id| decisions_of(decisions, id).any(|d| charges(decisions, d)))
        .map(String::as_str)
        .collect()
}

/// A decision of the PCF is in force for the session. `before` is what it had until then: a rule
/// that was charged already is not counted again.
pub(crate) fn decided(sm_context_ref: &str, before: &PccDecisions) {
    crate::charging_session::begin(sm_context_ref);
    let Some(binding) = crate::lookup_policy_binding(sm_context_ref) else {
        return;
    };
    let now = &binding.pcc_decisions;
    let before = charged(before);
    let new = charged(now);
    let new = new.difference(&before);
    let is_counted = binding.usage.charging.is_some();
    let new = new
        .filter(|id| !is_counted || key_of(now, id).is_none())
        .count();
    if new == 0 {
        return;
    }
    RULES.fetch_add(new as u64, Ordering::Relaxed);
    let pcf = (binding.sm_policy_pcf.nf_instance_id).unwrap_or_else(|| "at PCF_URI".into());
    if first_for(&pcf, &binding.dnn) {
        let why = match is_counted {
            true => "gives no rating group for it (smf.charging.default_rating_group)",
            false => "there is no CHF for the session",
        };
        log::warn!(
            "PCF {pcf} has traffic of DNN {} charged, and {why}: the traffic is carried and its \
             usage goes to no CHF. This is logged once for a PCF and DNN; \
             smf_pcc_rules_not_charged_total counts the rules.",
            binding.dnn
        );
    }
}

fn first_for(pcf: &str, dnn: &str) -> bool {
    let mut warned = WARNED.lock().unwrap_or_else(PoisonError::into_inner);
    warned.len() < WARNED_MAX && warned.insert((pcf.into(), dnn.to_ascii_lowercase()))
}

pub(crate) fn render(out: &mut String) {
    nextgcore_metrics::nf::write_metric(
        out,
        "smf_pcc_rules_not_charged_total",
        "counter",
        "PCC rules that the PCF has charged and whose usage goes to no CHF: there is none, or the rule has no rating group",
        RULES.load(Ordering::Relaxed),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_pcf_and_dnn_is_named_once_2737() {
        assert!(first_for("pcf-2737-a", "internet"));
        assert!(!first_for("pcf-2737-a", "Internet"));
        assert!(first_for("pcf-2737-a", "ims"));
        assert!(first_for("pcf-2737-b", "internet"));
        // Not without end, whatever DNNs there are.
        let named = (0..2 * WARNED_MAX).filter(|n| first_for("pcf-2737-c", &n.to_string()));
        assert!(named.count() < WARNED_MAX);
        assert_eq!(WARNED.lock().unwrap().len(), WARNED_MAX);
    }

    /// A decision that leaves the method open has the default one of the session, which the PCF
    /// gives once, as it does the address of the CHF.
    #[test]
    fn the_default_method_and_the_chf_are_given_once_2737() {
        let mut held = PccDecisions::default();
        let decision = |more: Value| {
            let mut decision = serde_json::json!({
                "pccRules": { "r": { "pccRuleId": "r", "refChgData": ["c"] } },
                "chgDecs": { "c": { "chgId": "c", "ratingGroup": 7 } },
            });
            crate::policy::merge_patch(&mut decision, &more);
            decision
        };
        held.apply(&decision(serde_json::json!({})));
        let key = key_of(&held, "r").expect("without a default it is charged");
        assert_eq!((key.rating_group, key.time, key.volume), (7, false, true));
        let first = serde_json::json!({
            "offline": false, "online": false,
            "chargingInfo": { "primaryChfAddress": "http://192.0.2.1" },
        });
        held.apply(&decision(first));
        assert_eq!(key_of(&held, "r"), None);
        let later = serde_json::json!({
            "offline": true,
            "chargingInfo": { "primaryChfAddress": "http://192.0.2.2" },
        });
        held.apply(&decision(later));
        assert_eq!(key_of(&held, "r"), None);
        assert_eq!(held.chf_address.as_deref(), Some("http://192.0.2.1"));
        let own = serde_json::json!({ "chgDecs": { "c": { "offline": true } } });
        held.apply(&decision(own));
        assert!(key_of(&held, "r").is_some(), "its own method counts");
    }
}
