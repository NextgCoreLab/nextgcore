//! AF influence on traffic routing (#2739, TS 23.501 §5.6.7).
//!
//! A PCC rule can refer to a traffic control decision with `routeToLocs`: the DNAIs its
//! traffic is to be routed to. This SMF steers no traffic to a DNAI, and does not offer the
//! PCF the feature TSC that this belongs to. A PCF that sends it all the same is told: the
//! rule is reported with `DNAI_STEERING_ERROR` (TS 29.512 §4.2.6.2.6.2), and `ACTIVE`, since
//! its QoS and its gate are enforced on the path the session has. INACTIVE is for a rule that
//! is removed (Table 5.6.3.8-1). A modification that brings the locations is applied
//! but for them, unlike one that is refused, which leaves the rule as it was (§4.2.4.15).

use std::collections::BTreeSet;

use serde_json::Value;

use crate::pcc_sdf::{not_enforced_reports, NotEnforcedRule};
use crate::policy::PccDecisions;

/// The locations the traffic of rule `id` is to be routed to, if there are any.
fn locations<'a>(id: &str, decisions: &'a PccDecisions) -> Option<&'a Vec<Value>> {
    let control = decisions.pcc_rules.get(id)?["refTcData"].get(0)?.as_str()?;
    let locations = decisions.traff_cont_decs.get(control)?.get("routeToLocs")?;
    locations.as_array().filter(|l| !l.is_empty())
}

/// The `RuleReport`s of the rules `held` whose locations are not those they had `before`, but
/// for the rules in `reported`, which the same message reports for something else.
pub(crate) fn not_steered(
    sm_context_ref: &str,
    held: &PccDecisions,
    before: &PccDecisions,
    reported: &[Value],
) -> Vec<Value> {
    let reported: BTreeSet<&str> = reported
        .iter()
        .filter_map(|r| r["pccRuleIds"].as_array())
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let rules: Vec<NotEnforcedRule> = held
        .pcc_rules
        .keys()
        .filter(|id| !reported.contains(id.as_str()))
        .filter(|id| {
            let now = locations(id, held);
            now.is_some() && now != locations(id, before)
        })
        .map(|id| NotEnforcedRule {
            rule_id: id.clone(),
            failure_code: "DNAI_STEERING_ERROR",
        })
        .collect();
    for rule in &rules {
        log::warn!(
            "PCC rule {} on ref={sm_context_ref}: its traffic stays on the path of the session, \
             since steering to a DNAI is not supported",
            rule.rule_id
        );
    }
    not_enforced_reports(&[], &rules)
}
