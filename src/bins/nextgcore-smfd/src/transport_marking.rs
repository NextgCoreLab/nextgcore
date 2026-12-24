//! #2757: transport level marking (TS 29.244 §5.4.13, TS 23.501 §5.7.1.1).
//!
//! The SMF chooses the DSCP of a QoS flow's GTP-U packets "based on the mapping from the
//! 5QI, the Priority Level (if explicitly signalled) and optionally the ARP priority
//! level configured at the SMF" and gives it to the UPF in the Transport Level Marking of
//! the downlink FAR. The UPF cannot choose it: a QFI is only a label.
//!
//! The rules of `smf.policy.transport_marking` come first, in their order, then
//! [`standard`]. For a 5QI in neither, no marking is sent, and the UPF marks by its own
//! configuration.
//!
//! FAR 2 carries the default QoS flow, and any dedicated EPS bearer's flow that came with
//! a handover from EPS while it has no FAR of its own: those share the default flow's
//! marking.

use std::sync::RwLock;

use serde::Deserialize;

use crate::context::{self, PolicyBinding};

/// One rule of `smf.policy.transport_marking`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub five_qi: u8,
    /// Only for flows with this ARP priority level or a higher priority (1 is the
    /// highest, 15 the lowest). Any when absent.
    #[serde(default)]
    pub arp_priority_level_max: Option<u8>,
    /// 0 to 63.
    pub dscp: u8,
}

static RULES: RwLock<Vec<Rule>> = RwLock::new(Vec::new());

/// Refuse a rule that cannot be applied.
pub fn checked(rules: Vec<Rule>) -> anyhow::Result<Vec<Rule>> {
    for r in &rules {
        anyhow::ensure!(
            r.five_qi != 0
                && r.dscp <= 63
                && r.arp_priority_level_max
                    .is_none_or(|p| (1..=15).contains(&p)),
            "smf.policy.transport_marking: five_qi is 1 to 255, dscp 0 to 63 and \
             arp_priority_level_max 1 to 15, not {r:?}"
        );
    }
    Ok(rules)
}

pub fn configure(rules: Vec<Rule>) {
    *RULES.write().unwrap_or_else(|e| e.into_inner()) = rules;
}

/// The DSCP of the 5QIs of TS 23.501 Table 5.7.4-1 that have one here.
fn standard(five_qi: u8) -> Option<u8> {
    Some(match five_qi {
        1 | 65 | 82 | 83 | 85 => 46, // EF: voice, mission critical voice, XR
        2 | 84 => 34,                // AF41: video, XR split rendering
        3 | 66 => 26,                // AF31: real-time gaming, push to talk
        4 => 24,                     // CS3: buffered video
        6 => 18,                     // AF21
        7 => 10,                     // AF11
        5 | 8 | 9 => 0,              // best effort
        _ => return None,
    })
}

fn choose(rules: &[Rule], five_qi: u8, arp_priority_level: u8) -> Option<u8> {
    rules
        .iter()
        .find(|r| {
            r.five_qi == five_qi
                && r.arp_priority_level_max
                    .is_none_or(|max| arp_priority_level <= max)
        })
        .map(|r| r.dscp)
        .or_else(|| standard(five_qi))
}

/// The DSCP of a QoS flow, `None` when this SMF has none for its 5QI.
pub fn dscp(five_qi: u8, arp_priority_level: u8) -> Option<u8> {
    let rules = RULES.read().unwrap_or_else(|e| e.into_inner());
    choose(&rules, five_qi, arp_priority_level)
}

/// The 5QI of the flow that FAR 2 carries when the default 5QI is `default_five_qi`: an
/// XR flow (QER 2) is on its own 5QI, which is its QFI's low six bits.
fn flow_five_qi(binding: &PolicyBinding, default_five_qi: u8) -> u8 {
    match binding.pcc_sdf_flow {
        Some(flow) if flow.qer_id == 2 => flow.qfi | 0x40,
        _ => default_five_qi,
    }
}

/// What the default flow's marking becomes when its 5QI and ARP priority level do:
/// `None` when it stays, `Some(None)` when it is to be removed.
pub fn changed(binding: &PolicyBinding, five_qi: u8, arp_priority_level: u8) -> Option<Option<u8>> {
    let of = |five_qi, arp| dscp(flow_five_qi(binding, five_qi), arp);
    let new = of(five_qi, arp_priority_level);
    (new != of(binding.five_qi, binding.arp_priority_level)).then_some(new)
}

/// The DSCP of the default QoS flow of the SM context `sm_context_ref`.
pub fn of_session(sm_context_ref: &str) -> Option<u8> {
    let ctx = context::smf_self();
    let ctx = ctx.read().ok()?;
    let bindings = ctx.policy_bindings.read().ok()?;
    let binding = bindings.get(sm_context_ref)?;
    dscp(
        flow_five_qi(binding, binding.five_qi),
        binding.arp_priority_level,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_configured_rules_come_before_the_standard_ones_2757() {
        let rule = |five_qi, arp_priority_level_max, dscp| Rule {
            five_qi,
            arp_priority_level_max,
            dscp,
        };
        let rules = [rule(9, Some(3), 26), rule(9, None, 8), rule(200, None, 40)];
        assert_eq!(choose(&[], 1, 8), Some(46));
        assert_eq!(choose(&[], 9, 8), Some(0));
        assert_eq!(choose(&[], 200, 8), None, "the UPF's configuration");
        assert_eq!(choose(&rules, 9, 3), Some(26), "a high priority");
        assert_eq!(choose(&rules, 9, 4), Some(8));
        assert_eq!(choose(&rules, 200, 15), Some(40));
        assert_eq!(choose(&rules, 1, 1), Some(46));
    }

    #[test]
    fn a_rule_that_cannot_be_applied_is_refused_2757() {
        let parse = |yaml: &str| checked(serde_yaml::from_str(yaml)?);
        let ok = "[{five_qi: 9, dscp: 63}, {five_qi: 1, arp_priority_level_max: 15, dscp: 0}]";
        assert_eq!(parse(ok).unwrap().len(), 2);
        for bad in [
            "[{five_qi: 9, dscp: 64}]",
            "[{five_qi: 0, dscp: 1}]",
            "[{five_qi: 9, arp_priority_level_max: 0, dscp: 1}]",
            "[{five_qi: 9, arp_priority_level_max: 16, dscp: 1}]",
            "[{five_qi: 9, dcsp: 1}]",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_marking_follows_the_flow_s_5qi_2757() {
        let mut b = PolicyBinding::snapshot_default();
        (b.five_qi, b.arp_priority_level) = (9, 8);
        assert_eq!(changed(&b, 9, 1), None);
        assert_eq!(changed(&b, 8, 8), None, "another 5QI, the same DSCP");
        assert_eq!(changed(&b, 1, 8), Some(Some(46)));
        assert_eq!(changed(&b, 200, 8), Some(None));
        // The XR flow of 5QI 84 (QFI 20) keeps its own.
        b.pcc_sdf_flow = Some(crate::pcc_sdf::FlowRefs { qer_id: 2, qfi: 20 });
        assert_eq!(dscp(flow_five_qi(&b, 9), 8), Some(34));
        assert_eq!(changed(&b, 1, 8), None);
    }
}
