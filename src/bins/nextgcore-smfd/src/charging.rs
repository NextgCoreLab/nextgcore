//! What the PCF decides on charging (`chgDecs`, TS 29.512 §5.6.2.11), and the settings
//! (`smf.charging`). [`crate::charging_session`] charges a session at the CHF.
//!
//! Without a CHF the traffic of a charged PCC rule is carried, and nobody hears of its usage.
//! That is logged once for each PCF and DNN, and each such rule is counted.

use std::collections::{BTreeMap, BTreeSet};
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
    /// `false` turns charging off, whatever CHF there is.
    pub enabled: bool,
    /// The apiRoot of the CHF. Without it the NRF is asked for one.
    pub chf: Option<String>,
    pub time_limit_seconds: u32,
    pub volume_limit_bytes: u64,
    pub max_condition_changes: u32,
    /// The rating group of the traffic that has none from the PCF. Without it, that traffic is
    /// not charged.
    pub default_rating_group: Option<u32>,
    /// What happens to a PDU session whose requests no CHF answers, until its CHF says it.
    pub failure_handling: FailureHandling,
    /// How often a request is sent to a CHF before that applies.
    pub attempts: u32,
    /// How many ended PDU sessions are kept whose last usage no CHF has taken, and how long.
    pub keep_sessions: usize,
    pub keep_hours: u32,
    /// What happens to online traffic for which the CHF gives no quota, and does not say what
    /// follows (the Default Termination Action of TS 32.255 §5.2.1.8).
    pub without_quota: WithoutQuota,
    /// A quota is given back after this time without traffic, when the CHF does not say one; 0
    /// is never.
    pub quota_holding_seconds: u32,
    /// The filter rules that a `filterId` of the CHF names: what stays accessible after the last
    /// quota (#3626).
    pub filter_lists: BTreeMap<String, Vec<String>>,
    /// The addresses and prefixes of the redirect servers that the CHF names by their host name.
    pub redirect_addresses: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WithoutQuota {
    /// The UPF drops it.
    #[default]
    Stop,
    /// It goes on, and its usage is reported.
    Pass,
}

impl WithoutQuota {
    pub fn stops(self) -> bool {
        self == Self::Stop
    }
}

/// `FailureHandling` (TS 32.291 Table 6.1.6.3.11-1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureHandling {
    /// The PDU session is released.
    Terminate,
    /// It goes on, and its usage is kept.
    #[default]
    Continue,
    /// It is released if no other CHF answers either.
    RetryAndTerminate,
}

impl FailureHandling {
    /// By its name in the API; one of a later release is not known.
    pub fn named(name: &str) -> Option<Self> {
        match name {
            "TERMINATE" => Some(Self::Terminate),
            "CONTINUE" => Some(Self::Continue),
            "RETRY_AND_TERMINATE" => Some(Self::RetryAndTerminate),
            _ => None,
        }
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enabled: true,
            chf: None,
            default_rating_group: None,
            time_limit_seconds: 1800,
            volume_limit_bytes: 1_000_000_000,
            max_condition_changes: 20,
            failure_handling: FailureHandling::Continue,
            attempts: 4,
            keep_sessions: 10_000,
            keep_hours: 24,
            without_quota: WithoutQuota::Stop,
            quota_holding_seconds: 0,
            filter_lists: BTreeMap::new(),
            redirect_addresses: Vec::new(),
        }
    }
}

static SETTINGS: Mutex<Option<Settings>> = Mutex::new(None);

/// Whether `settings` can be used.
pub fn check(settings: &Settings) -> Result<(), String> {
    for (id, rules) in &settings.filter_lists {
        let not_read = |r: &&String| crate::final_unit::flow_description(r).is_none();
        if let Some(rule) = rules.iter().find(not_read) {
            return Err(format!(
                "filter_lists: {rule:?} of {id:?} is not a filter rule such as \"permit out 6 from \
                 192.0.2.1 443 to assigned\""
            ));
        }
    }
    let addresses = &settings.redirect_addresses;
    if let Some(a) = (addresses.iter()).find(|a| crate::final_unit::all_of(a).is_none()) {
        return Err(format!(
            "redirect_addresses: {a:?} is not an IP address or a prefix"
        ));
    }
    match settings.chf.as_deref() {
        Some(uri) if crate::chf::api_root(uri).is_none() => {
            Err(format!("chf {uri:?} is not an http or https URI"))
        }
        _ if settings.attempts == 0 || settings.keep_sessions == 0 || settings.keep_hours == 0 => {
            Err("attempts, keep_sessions and keep_hours are 1 or more".into())
        }
        _ => Ok(()),
    }
}

pub fn configure(settings: Settings) {
    let chf = settings.chf.as_deref().and_then(crate::chf::api_root);
    crate::chf::configure(settings.enabled, chf);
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
    /// Under the control of a quota ([`crate::quota`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub online: bool,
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

/// Whether the PCF wants a quota for the traffic of PCC rule `id`.
fn wants_quota(decisions: &PccDecisions, id: &str) -> bool {
    let decision = decisions_of(decisions, id).next();
    decision.is_some_and(|d| match (d["offline"].as_bool(), d["online"].as_bool()) {
        (_, Some(online)) => online,
        (Some(true), None) => false,
        _ => decisions.online == Some(true),
    })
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
        online: wants_quota(decisions, id),
    })
}

fn default_key() -> Option<Key> {
    Some(Key {
        rating_group: settings().default_rating_group?,
        service_id: None,
        time: false,
        volume: true,
        online: false,
    })
}

/// Whether the online traffic of `rating_group` may start before the CHF has answered: each of
/// its rules says so (`sdfHandl`).
pub fn may_start(decisions: &PccDecisions, rating_group: u32) -> bool {
    let of_group = |id: &&String| {
        let key = key_of(decisions, id).filter(|k| k.online);
        key.is_some_and(|k| k.rating_group == rating_group)
    };
    let mut rules = decisions.pcc_rules.keys().filter(of_group);
    rules.all(|id| {
        decisions_of(decisions, id)
            .next()
            .is_some_and(|d| d["sdfHandl"] == true)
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

/// What there was a warning about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum About {
    NotCharged,
    /// Why the final unit action is not done, in place of the PCF.
    Action,
}

/// A `finalUnitAction` of the CHF is not done, or not all of it.
pub(crate) fn action_not_done(why: &str, dnn: &str) {
    if first_for(About::Action, why, dnn) {
        log::warn!(
            "The final unit action of the CHF for traffic of DNN {dnn} without a quota: {why}. \
             This is logged once for a DNN."
        );
    }
}

/// The warnings there were, each with the PCF and the DNN.
static WARNED: Mutex<BTreeSet<(About, String, String)>> = Mutex::new(BTreeSet::new());
/// How many: after that, there are none.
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
    let new = new.difference(&before).copied();
    let is_counted = binding.usage.charging.is_some();
    let uncounted: Vec<&str> = new
        .filter(|id| !is_counted || key_of(now, id).is_none())
        .collect();
    let pcf = (binding.sm_policy_pcf.nf_instance_id).unwrap_or_else(|| "at PCF_URI".into());
    if uncounted.is_empty() {
        return;
    }
    RULES.fetch_add(uncounted.len() as u64, Ordering::Relaxed);
    if first_for(About::NotCharged, &pcf, &binding.dnn) {
        let why = match (is_counted, settings().enabled) {
            (true, _) => "gives no rating group for it (smf.charging.default_rating_group)",
            (false, true) => "there is no CHF for the session",
            (false, false) => "smf.charging.enabled is false",
        };
        log::warn!(
            "PCF {pcf} has traffic of DNN {} charged, and {why}: the traffic is carried and its \
             usage goes to no CHF. This is logged once for a PCF and DNN; \
             smf_pcc_rules_not_charged_total counts the rules.",
            binding.dnn
        );
    }
}

fn first_for(about: About, pcf: &str, dnn: &str) -> bool {
    let mut warned = WARNED.lock().unwrap_or_else(PoisonError::into_inner);
    warned.len() < WARNED_MAX && warned.insert((about, pcf.into(), dnn.to_ascii_lowercase()))
}

pub(crate) fn render(out: &mut String) {
    nextgcore_metrics::nf::write_metric(
        out,
        "smf_pcc_rules_not_charged_total",
        "counter",
        "PCC rules that the PCF has charged and whose usage goes to no CHF: there is none, charging is off, or the rule has no rating group",
        RULES.load(Ordering::Relaxed),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn each_pcf_and_dnn_is_named_once_2737() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        WARNED.lock().unwrap().clear();
        let first_for = |pcf: &str, dnn: &str| first_for(About::NotCharged, pcf, dnn);
        assert!(super::first_for(About::Action, "pcf-2737-a", "internet"));
        assert!(first_for("pcf-2737-a", "internet"));
        assert!(!first_for("pcf-2737-a", "Internet"));
        assert!(first_for("pcf-2737-a", "ims"));
        assert!(first_for("pcf-2737-b", "internet"));
        // Not without end, whatever DNNs there are.
        let named = (0..2 * WARNED_MAX).filter(|n| first_for("pcf-2737-c", &n.to_string()));
        assert!(named.count() < WARNED_MAX);
        assert_eq!(WARNED.lock().unwrap().len(), WARNED_MAX);
        WARNED.lock().unwrap().clear();
    }

    /// A quota is wanted by a rule with `online`, or by the session's default for a rule that
    /// leaves the method open.
    #[test]
    fn a_rule_wants_a_quota_2737() {
        let wants = |of_session: Value, of_rule: Value| {
            let mut decision = serde_json::json!({
                "pccRules": { "r": { "pccRuleId": "r", "refChgData": ["c"] } },
                "chgDecs": { "c": { "chgId": "c", "ratingGroup": 7 } },
            });
            crate::policy::merge_patch(&mut decision, &of_session);
            crate::policy::merge_patch(&mut decision["chgDecs"]["c"], &of_rule);
            let mut held = PccDecisions::default();
            held.apply(&decision);
            assert!(key_of(&held, "r").is_some(), "it is reported in each case");
            wants_quota(&held, "r")
        };
        let (on, off) = (serde_json::json!(true), serde_json::json!(false));
        let online = |v: &Value| serde_json::json!({ "online": v });
        let offline = serde_json::json!({ "offline": on });
        let open = serde_json::json!({});
        assert!(wants(open.clone(), online(&on)));
        assert!(wants(online(&on), open.clone()));
        assert!(!wants(online(&on), offline.clone()));
        assert!(!wants(online(&on), online(&off)));
        assert!(!wants(open.clone(), open.clone()));
        assert!(!wants(offline, open));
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
