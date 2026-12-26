//! Charging decisions of the PCF (`chgDecs`, TS 29.512 §5.6.2.11). This SMF has no interface to
//! a CHF (N40, #2737): the traffic of a charged PCC rule is carried, and nobody hears of its
//! usage. The operator is told, once for each PCF and DNN, and each such rule is counted.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

use serde_json::Value;

use crate::policy::PccDecisions;

/// The pairs of PCF and DNN there was a warning about.
static WARNED: Mutex<BTreeSet<(String, String)>> = Mutex::new(BTreeSet::new());
/// How many: after that, the rules are only counted.
const WARNED_MAX: usize = 256;
static RULES: AtomicU64 = AtomicU64::new(0);

/// The PCC rules that are charged, by ID. A rule is not if it names no charging decision, or one
/// that rules out both methods. If the decision leaves the method open, the session's default
/// applies (Table 5.6.2.11-1 NOTE 1), so the rule is charged.
fn charged(decisions: &PccDecisions) -> BTreeSet<&str> {
    let charges = |id: &Value| {
        let decision = id.as_str().and_then(|id| decisions.chg_decs.get(id));
        decision.is_some_and(|d| d["offline"] != false || d["online"] != false)
    };
    (decisions.pcc_rules.iter())
        .filter(|(_, rule)| {
            rule["refChgData"]
                .as_array()
                .is_some_and(|r| r.iter().any(charges))
        })
        .map(|(id, _)| id.as_str())
        .collect()
}

/// A decision of the PCF is in force for the session. `before` is what it had until then: a rule
/// that was charged already is not counted again.
pub(crate) fn decided(sm_context_ref: &str, before: &PccDecisions) {
    let Some(binding) = crate::lookup_policy_binding(sm_context_ref) else {
        return;
    };
    let new = (charged(&binding.pcc_decisions).difference(&charged(before))).count();
    if new == 0 {
        return;
    }
    RULES.fetch_add(new as u64, Ordering::Relaxed);
    let pcf = (binding.sm_policy_pcf.nf_instance_id).unwrap_or_else(|| "at PCF_URI".into());
    if first_for(&pcf, &binding.dnn) {
        log::warn!(
            "PCF {pcf} has traffic of DNN {} charged, and this SMF does not support charging: \
             the traffic is carried and its usage goes to no CHF. This is logged once for a PCF \
             and DNN; smf_pcc_rules_not_charged_total counts the rules.",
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
        "PCC rules that the PCF has charged and whose usage goes to no CHF, as the SMF does not support charging",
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
}
