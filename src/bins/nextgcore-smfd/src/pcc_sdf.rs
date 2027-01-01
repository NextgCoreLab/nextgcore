//! #2315: the PCF's PCC rules enforced at the UPF.
//!
//! TS 23.501 §5.7.1.5: for each PCC rule bound to a QoS flow the SMF gives the UPF a
//! DL PDR with the DL part of the SDF template and an UL PDR with the UL part, both
//! at the rule's precedence, with the QoS information, an MBR for the SDF among it.
//! For a Non-GBR QoS flow that MBR is optional and enforced in the UPF (§5.7.1.8).
//! Before #2315 smfd parsed the rules and enforced none.
//!
//! This is the first slice, behind `smf.policy.pcc_sdf_enforcement` (on by default
//! since #2507): the rules of the PCF's create answer, put in
//! the PFCP Session Establishment. A rule is enforced when:
//! - it is bound to a QoS flow besides the default one ([`crate::qos_flow`], #2665);
//! - it is bound to the default flow and has an MBR (`maxbrUl`, `maxbrDl`), or stands
//!   before a rule that is enforced, whose PDRs would take its packets otherwise.
//!
//! A rule whose QoS decision is not held or names no flow is not: WARN.
//!
//! A gate that `flowStatus` closes (DISABLED, ENABLED-UPLINK, ENABLED-DOWNLINK) needs
//! neither: the rule's QER has that gate closed and the UPF drops the packets (#2877,
//! TS 29.512 §4.2.6.2.2). When the other direction can be bound to no QoS flow, the
//! rule is reported INACTIVE (`NO_QOS_FLOW_BOUND`), and its closed gate is still held.
//!
//! What it gets: for each flow description a PDR at the rule's precedence in each
//! direction `flowDirection` names (both for BIDIRECTIONAL, UNSPECIFIED or none), the
//! description as received (TS 29.244 §5.2.1A.2A), through the rule's own QER (its MBR
//! and gates) and the flow's QER (the Session-AMBR, or a GBR flow's MFBR), counted by the
//! session's URR:
//! - downlink: Source Interface Core, toward FAR 2;
//! - uplink (#2665): Source Interface Access on the F-TEID of PDR 1 ([`Uplink`]), with
//!   its QFI, toward FAR 1. On a flow of its own the PDR takes the default flow's QFI too:
//!   a packet of the rule has its gate and MBR also when the UE has yet to apply, or does
//!   not get, the QoS rule.
//!
//! One PDR per description: upfd reads every SDF Filter of a PDI since #2419, but a PDR
//! of its own keeps each description's replacement or refusal to that PDR. A rule that
//! is match-all only, open and within the Session-AMBR is the default flow, which PDRs
//! 1 and 2 already are, so it gets none, whatever its precedence.
//!
//! The second slice: UpdateNotify / UpdateSMContext / SDM rule diff and failure
//! handling. The rules of the merged decision (#2313) are planned again and diffed
//! against those the UPF enforces (`binding.pcc_sdf`, [`update`]), and the difference
//! goes in one PFCP Session Modification: a new rule's QER and DL PDRs created, a
//! changed MBR an Update QER, changed flow descriptions or precedence new DL PDRs for
//! the old ones, a rule gone its PDRs and QER removed.
//!
//! Failure handling (#2315, TS 29.512 §4.2.3.2, §4.2.3.16, §4.2.4.15):
//! - on a PFCP Session Modification reject or timeout, the installed state
//!   (`binding.pcc_sdf`) stays unchanged. Each affected rule is WARNed with `ref` and
//!   `SEID`, and `smf_pcc_sdf_rule_failures_total` increments. The rules the UPF did
//!   not take are held as they were before the decision: a new rule not at all
//!   (`INACTIVE`), a modified one unmodified (`ACTIVE`); a removed rule stays removed,
//!   and the next modification removes it at the UPF ("the removal of a PCC rule
//!   shall never fail"). The `ruleReports` (`NF_MAL` or `RES_LIM`; no removed rule)
//!   go in a `200 OK` with an array of one `PartialSuccessReport` (`PCC_RULE_EVENT`)
//!   on `UpdateNotify`, or in an `Npcf_SMPolicyControl_Update` on `UpdateSMContext`
//!   and `SDM`, whose answer (§4.2.4.2) is applied as an UpdateNotify is;
//! - on a PFCP Session Establishment rejected with cause 73 (Rule creation or
//!   modification failure) or 75 (No resources available) while carrying SDF rules,
//!   the establishment is retried once without them, so the PDU session establishes
//!   with `pcc_sdf` empty; `smf_pcc_sdf_rule_failures_total` increments, and the
//!   rules are reported `INACTIVE` in an `Npcf_SMPolicyControl_Update`. Another cause
//!   says nothing about the rules and fails the establishment as before.
//!
//! The Npcf_SMPolicyControl_Update reports are sent off the request path, so the
//! AMF's answer does not wait on the PCF.
//!
//! A rule this SMF does not enforce ([`plan`]'s `not_enforced`, each with a TS 29.512
//! `FailureCode`: `NO_QOS_FLOW_BOUND` for one that can be bound to no QoS flow,
//! `UNSUCC_QOS_VAL` for a GBR one without a guaranteed bit rate, `MISS_FLOW_INFO`,
//! `UNKNOWN_REF_ID`, `INCOR_FLOW_INFO`, `RES_LIM` past 16 rules, `NF_MAL` otherwise) is reported too (#2315 review R2 m6, §4.2.4.15), at the
//! establishment and on every decision after it: a new one `INACTIVE` and not held; a
//! rule held before whose new decision is not enforced is kept as it was and reported
//! `ACTIVE` when that is still enforced, else ("can no longer be enforced") `INACTIVE`
//! and no longer held. With the knob off, or on a session whose default flow QER is
//! not known (moved from EPS, where a bearer may carry the rule), nothing is reported.
//!
//! A modification that timed out may have been applied: the PDR and QER IDs it was to
//! create are held as unconfirmed ([`Unconfirmed`], R2 m7), given to no rule, and
//! removed with the next modification.
//!
//! Not in these slices:
//! - the uplink of a session whose uplink F-TEID is not known (restored from an old
//!   snapshot): WARN, and with a closed uplink gate the rule is reported `INACTIVE`;
//! - a session rebuilt at another UPF, or moved from EPS, gets no SDF rule (on a UPF
//!   restart, this SMF releases the affected sessions).

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::{Map, Value};

use crate::charging;
use crate::eps_rules::RuleOfUe;
use crate::ethernet;
use crate::n4_build::{PdrParams, QerParams, SessionModificationParams};
use crate::policy::{parse_bitrate, Arp, PccDecisions};
use crate::qos_flow::{self, FlowRates, QosFlow, UeFilter, UeRule};
use crate::session_address::SessionAddress;
use crate::usage_mon;

/// Set at start-up from the configuration ([`set_enabled`]).
static ENABLED: AtomicBool = AtomicBool::new(false);

/// `smf_pcc_sdf_rule_failures_total{op,reason}`: PCC rule SDF enforcement
/// failures at the UPF (`op` is `establish` or `modify`; `reason` is `rejected`,
/// `timeout` or `other`).
pub static RULE_FAILURES: nextgcore_metrics::nf::CounterFamily =
    nextgcore_metrics::nf::CounterFamily::new(
        "smf_pcc_sdf_rule_failures_total",
        "PCC rule SDF enforcement failures at the UPF",
        &["op", "reason"],
    );

/// Render PCC SDF metrics for `/metrics`.
pub(crate) fn render_metrics(out: &mut String) {
    RULE_FAILURES.render(out);
}

/// Classify a PFCP error for `RULE_FAILURES` (`reason` label) and TS 29.512
/// `RuleReport.failureCode` (`RES_LIM` for PFCP cause 75 No Resources Available,
/// `NF_MAL` otherwise).
pub(crate) fn classify_pfcp_failure(err: &anyhow::Error) -> (&'static str, &'static str) {
    match err.downcast_ref::<crate::pfcp_path::PfcpRequestError>() {
        Some(crate::pfcp_path::PfcpRequestError::Timeout { .. }) => ("timeout", "NF_MAL"),
        Some(crate::pfcp_path::PfcpRequestError::Rejected { cause, .. }) => {
            let code = if *cause == 75 { "RES_LIM" } else { "NF_MAL" };
            ("rejected", code)
        }
        _ => ("other", "NF_MAL"),
    }
}

/// Whether a failed PFCP Session Establishment may have failed for its PCC rules'
/// PDRs and QERs, so a retry without them can succeed (#2315 review R2 m5): a
/// rejection with cause 73 (Rule creation/modification Failure) or 75 (No resources
/// available), TS 29.244 Table 8.2.1-1. Not a timeout, a lost association (72) or
/// congestion (74), which would fail the retry too and say nothing of the rules.
pub(crate) fn rules_may_be_the_cause(err: &anyhow::Error) -> bool {
    matches!(
        err.downcast_ref::<crate::pfcp_path::PfcpRequestError>(),
        Some(crate::pfcp_path::PfcpRequestError::Rejected { cause: 73 | 75, .. })
    )
}

/// Build TS 29.512 §4.2.3.16 `RuleReport` entries for `inactive_ids` (new rules
/// that failed to install) and `active_ids` (installed rules whose modification
/// failed, which stay active as they were).
pub(crate) fn build_rule_reports(
    inactive_ids: &[String],
    active_ids: &[String],
    failure_code: &str,
) -> Vec<Value> {
    let mut reports = Vec::new();
    if !inactive_ids.is_empty() {
        reports.push(serde_json::json!({
            "pccRuleIds": inactive_ids,
            "ruleStatus": "INACTIVE",
            "failureCode": failure_code,
        }));
    }
    if !active_ids.is_empty() {
        reports.push(serde_json::json!({
            "pccRuleIds": active_ids,
            "ruleStatus": "ACTIVE",
            "failureCode": failure_code,
        }));
    }
    reports
}

/// `smf.policy.pcc_sdf_enforcement`.
pub(crate) fn set_enabled(on: bool) {
    ENABLED.store(on, Ordering::SeqCst);
}

pub(crate) fn enabled() -> bool {
    ENABLED.load(Ordering::SeqCst)
}

/// For a test: the knob on until dropped. Hold `PROCESS_STATE_TEST_LOCK` with it.
#[cfg(test)]
pub(crate) struct EnforcementForTest;

#[cfg(test)]
impl EnforcementForTest {
    pub(crate) fn on() -> Self {
        set_enabled(true);
        Self
    }
}

#[cfg(test)]
impl Drop for EnforcementForTest {
    fn drop(&mut self) {
        set_enabled(false);
    }
}

/// The first PDR ID and QER ID of the enforced rules: above every ID another path of
/// this SMF puts on a session (PDRs 1-3, EPS→5GS 0x10-0x5F, EPC bearers 0x60-0xFF;
/// QERs 1, 2 for a GBR default flow, 0x10 + EBI).
pub(crate) const SDF_ID_BASE: u16 = 0x200;
/// The first ID of their uplink PDRs, above every downlink one.
pub(crate) const SDF_UL_PDR_BASE: u16 = 0x400;
/// At most this many PCC rules enforced on a session; past it, WARN.
pub(crate) const MAX_RULES: usize = 16;
/// At most this many flow descriptions enforced per rule and direction; past it, WARN.
pub(crate) const MAX_FLOWS_PER_RULE: usize = 8;

/// The session's default QoS flow as the PCF authorized it (`authDefQos`), and its
/// Session-AMBR.
pub(crate) struct DefaultFlow<'a> {
    pub qfi: u8,
    pub five_qi: u8,
    pub arp: Option<&'a Arp>,
    pub ambr_ul_bps: u64,
    pub ambr_dl_bps: u64,
    /// Whether the uplink F-TEID is known, on which the uplink PDRs detect.
    pub uplink: bool,
    /// The UE's, of an IP session.
    pub address: SessionAddress,
    /// #3509: of an Ethernet session, whose flow descriptions are those of frames.
    pub ethernet: Option<&'a ethernet::Session>,
    /// #3811: the QoS rules that the UE has for the dedicated EPS bearers of the session.
    pub of_bearers: &'a [RuleOfUe],
}

/// The F-TEID of the session's uplink PDRs at its PSA (TS 29.244 §5.5.3: PDRs of one
/// session may share it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FTeid {
    /// The UPF chooses one for all PDRs with this CHOOSE ID (at the establishment).
    Choose(u8),
    Known(u32, [u8; 4]),
}

/// Where the uplink packets of the session come in at its PSA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Uplink {
    pub f_teid: FTeid,
    /// N9 behind an I-UPF.
    pub source_interface_type: Option<u8>,
}

/// The CHOOSE ID of PDR 1 and the uplink PDRs of the PCC rules in an establishment.
pub(crate) const UPLINK_CHOOSE_ID: u8 = 1;

/// A PCC rule the UPF enforces, and the rules it was given for it. Held on the
/// policy binding once the UPF accepted them.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SdfRule {
    pub rule_id: String,
    pub precedence: u32,
    /// One DL PDR per downlink flow description, in `dl_flows` order.
    pub dl_pdr_ids: Vec<u16>,
    pub dl_flows: Vec<String>,
    pub qer_id: u32,
    pub mbr_ul_bps: u64,
    pub mbr_dl_bps: u64,
    /// The downlink gate is closed: the UPF drops the packets (#2877).
    #[serde(default)]
    pub dl_closed: bool,
    /// One UL PDR per uplink flow description, in `ul_flows` order (#2665).
    #[serde(default)]
    pub ul_pdr_ids: Vec<u16>,
    #[serde(default)]
    pub ul_flows: Vec<String>,
    #[serde(default)]
    pub ul_closed: bool,
    /// The TS 29.512 `FailureCode` of a rule enforced only in part, as reported.
    #[serde(default)]
    pub partly: Option<String>,
    /// The QoS flow it is bound to (#2665); `None` for the default one.
    #[serde(default)]
    pub flow: Option<FlowRefs>,
    /// The QoS rule the UE has for it.
    #[serde(default)]
    pub ue: Option<UeRule>,
}

impl SdfRule {
    /// The QER and QFI of its flow, on a session with the default flow `default`.
    fn on(&self, default: FlowRefs) -> FlowRefs {
        self.flow.unwrap_or(default)
    }

    /// The precedence of its QoS rule, if the UE has one.
    pub(crate) fn precedence_at_ue(&self) -> Option<u8> {
        let ue = self.ue.as_ref()?;
        ue.precedence.or_else(|| u8::try_from(self.precedence).ok())
    }
}

/// The INFO line for `rule` at the UPF: `verb` is `Requesting` (before the PFCP
/// request), `Installed` or `Changed` (after the UPF accepted it). `upf_seid` is the
/// UPF's SEID in upfd's own `{:#x}` form, so that this line and upfd's `Installed N
/// QERs for SEID=…` name one session alike (#2508); `None` before an establishment,
/// when the UPF has not given it yet.
pub(crate) fn rule_line(
    verb: &str,
    rule: &SdfRule,
    sm_context_ref: &str,
    upf_seid: Option<u64>,
) -> String {
    let seid = upf_seid.map_or_else(String::new, |s| format!(" (SEID={s:#x})"));
    format!(
        "{verb} PCF PCC rule {} on ref={sm_context_ref}{seid}: DL SDF PDRs {:?} at \
         precedence {}, QER {} MBR UL/DL={}/{} bps{}{}{}{}",
        rule.rule_id,
        rule.dl_pdr_ids,
        rule.precedence,
        rule.qer_id,
        rule.mbr_ul_bps,
        rule.mbr_dl_bps,
        if rule.dl_closed {
            ", downlink gate closed"
        } else {
            ""
        },
        if rule.ul_pdr_ids.is_empty() {
            String::new()
        } else {
            format!(", UL SDF PDRs {:?}", rule.ul_pdr_ids)
        },
        if rule.ul_closed {
            ", uplink gate closed"
        } else {
            ""
        },
        rule.flow
            .map_or_else(String::new, |f| format!(", QFI {}", f.qfi))
    )
}

/// The INFO line for a rule the UPF removed, after it accepted the removal (#2508).
pub(crate) fn removed_line(rule_id: &str, sm_context_ref: &str, upf_seid: u64) -> String {
    format!("Removed PCF PCC rule {rule_id} on ref={sm_context_ref} (SEID={upf_seid:#x})")
}

/// A PCC rule of the decision this SMF does not enforce, and the TS 29.512
/// `FailureCode` it is reported with (#2315 review R2 m6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NotEnforcedRule {
    pub rule_id: String,
    pub failure_code: &'static str,
}

/// What [`plan`] gives: the rules the UPF is to enforce, their QoS flows besides the
/// default one, and the rules it is not to enforce.
#[derive(Debug, Default, Clone, PartialEq)]
pub(crate) struct Plan {
    pub rules: Vec<SdfRule>,
    pub flows: Vec<QosFlow>,
    pub default_qfi: u8,
    pub not_enforced: Vec<NotEnforcedRule>,
}

impl Plan {
    /// The ids of [`Plan::not_enforced`].
    pub(crate) fn not_enforced_ids(&self) -> Vec<String> {
        self.not_enforced
            .iter()
            .map(|n| n.rule_id.clone())
            .collect()
    }
}

/// The PCC rules of `decisions` the UPF is to enforce, in rule-id order, their PDR and QER
/// IDs allocated, with their QoS flows, and those it is not, each logged with why. A rule
/// of the default flow with nothing for the UPF beyond what the default flow has (no MBR,
/// or a match-all within the Session-AMBR) is neither: the default flow enforces it. If
/// it names flows and an enforced rule comes after it in precedence, it gets its PDRs
/// all the same: that rule's PDRs must not take its packets (TS 23.501 §5.7.1.9).
pub(crate) fn plan(decisions: &PccDecisions, flow: &DefaultFlow, sm_context_ref: &str) -> Plan {
    let mut ids: Vec<&String> = decisions.pcc_rules.keys().collect();
    ids.sort();
    let mut not_enforced: Vec<NotEnforcedRule> = Vec::new();
    let mut refuse = |id: &String, failure_code: &'static str| {
        not_enforced.push(NotEnforcedRule {
            rule_id: id.clone(),
            failure_code,
        })
    };
    // Each rule that may get PDRs, and whether it needs them for itself.
    let mut judged: Vec<(&String, Enforced, bool)> = Vec::new();
    for id in ids {
        let Some(rule) = decisions.pcc_rules.get(id).and_then(Value::as_object) else {
            log::warn!("PCC rule {id} on ref={sm_context_ref} not enforced: not an object");
            refuse(id, "NF_MAL");
            continue;
        };
        match judge(id, sm_context_ref, rule, decisions, flow) {
            Verdict::Enforce(enforced) => judged.push((id, enforced, true)),
            // #3157: PDRs of its own, whose usage is counted.
            Verdict::Nothing(_, Some(enforced))
                if usage_mon::needs_pdrs(decisions, id) || charging::needs_pdrs(decisions, id) =>
            {
                judged.push((id, enforced, true));
            }
            Verdict::Nothing(why, flows) => {
                log::debug!("PCC rule {id} on ref={sm_context_ref}: nothing to enforce: {why}");
                judged.extend(flows.map(|enforced| (id, enforced, false)));
            }
            Verdict::NotEnforced(failure_code, why) => {
                log::warn!(
                    "PCC rule {id} on ref={sm_context_ref} not enforced ({failure_code}): {why}"
                );
                refuse(id, failure_code);
            }
        }
    }
    let last = judged
        .iter()
        .filter(|(_, _, needed)| *needed)
        .map(|(_, e, _)| e.precedence)
        .max();
    judged.retain(|(_, e, needed)| *needed || last.is_some_and(|last| e.precedence <= last));
    let mut out: Vec<SdfRule> = Vec::new();
    let mut flows: Vec<QosFlow> = Vec::new();
    let (mut next_dl, mut next_ul) = (SDF_ID_BASE, SDF_UL_PDR_BASE);
    for (id, enforced, needed) in judged {
        if out.len() == MAX_RULES {
            log::warn!(
                "PCC rule {id} on ref={sm_context_ref} not enforced (RES_LIM): {MAX_RULES} \
                 rules are already enforced on the session"
            );
            if needed {
                refuse(id, "RES_LIM");
            }
            continue;
        }
        if !flow.ethernet.is_none_or(|e| {
            let dl = out.iter().flat_map(|r| &r.dl_flows);
            let ul = out.iter().flat_map(|r| &r.ul_flows);
            e.fits(dl.chain(&enforced.dl_flows), ul.chain(&enforced.ul_flows))
        }) {
            log::warn!(
                "PCC rule {id} on ref={sm_context_ref} not enforced (RES_LIM): the Ethernet \
                 packet filters of the session take too much room"
            );
            if needed {
                refuse(id, "RES_LIM");
            }
            continue;
        }
        let Enforced {
            precedence,
            mbr: (mbr_ul_bps, mbr_dl_bps),
            dl_flows,
            ul_flows,
            dl_closed,
            ul_closed,
            partly,
            own,
        } = enforced;
        if let Some(other) = out.iter().find(|r| r.precedence == precedence) {
            log::warn!(
                "PCC rules {} and {id} on ref={sm_context_ref} share precedence {precedence}; \
                 their order at the UPF is undefined (TS 23.501 §5.7.1.9)",
                other.rule_id
            );
        }
        let (mut on, mut ue) = (None, None);
        if let Some(OwnFlow {
            binding,
            rates,
            ue_filters,
        }) = own
        {
            let i = match flows.iter().position(|f| f.binding == binding) {
                Some(i) => {
                    if let (Some(all), Some(more)) = (flows[i].rates.as_mut(), rates) {
                        all.add(more);
                    }
                    i
                }
                None => {
                    flows.push(QosFlow {
                        // Until `assign`: any that no other flow of this plan has.
                        qfi: flows.len() as u8 + 1,
                        binding,
                        rates,
                        ebi: None,
                        has_own_far: false,
                    });
                    flows.len() - 1
                }
            };
            on = Some(flows[i].refs());
            let held = |r: &SdfRule| r.ue.as_ref().map_or(0, |u| u.filters.len());
            let of_bearers = flow.of_bearers.iter().map(|r| r.filters);
            let in_use: usize = out.iter().map(held).chain(of_bearers).sum();
            ue = ue_filters
                .and_then(|filters| {
                    if in_use + filters.len() > qos_flow::MAX_UE_FILTERS {
                        return Err("the UE has no packet filters left".to_string());
                    }
                    match out
                        .iter()
                        .find(|r| r.ue.is_some() && r.precedence == precedence)
                    {
                        Some(o) => Err(format!("it has the precedence of {}", o.rule_id)),
                        None => Ok(UeRule {
                            qri: 0,
                            filters,
                            precedence: None,
                        }),
                    }
                })
                .map_err(|why| {
                    if !ul_flows.is_empty() {
                        log::warn!(
                            "PCC rule {id} on ref={sm_context_ref}: no QoS rule for the UE, \
                             its uplink stays on the default flow: {why}"
                        );
                    }
                })
                .ok();
        }
        let (dl_end, ul_end) = (
            next_dl + dl_flows.len() as u16,
            next_ul + ul_flows.len() as u16,
        );
        out.push(SdfRule {
            rule_id: id.clone(),
            precedence,
            dl_pdr_ids: (next_dl..dl_end).collect(),
            dl_flows,
            qer_id: u32::from(SDF_ID_BASE) + out.len() as u32,
            mbr_ul_bps,
            mbr_dl_bps,
            dl_closed,
            ul_pdr_ids: (next_ul..ul_end).collect(),
            ul_flows,
            ul_closed,
            partly: partly.map(str::to_string),
            flow: on,
            ue,
        });
        (next_dl, next_ul) = (dl_end, ul_end);
    }
    let of_bearers: Vec<u8> = flow.of_bearers.iter().map(|r| r.precedence).collect();
    qos_flow::make_way(&mut out, &of_bearers);
    let none = Unconfirmed::default();
    qos_flow::assign(&mut out, &mut flows, &[], &[], &none, flow.qfi);
    Plan {
        rules: out,
        flows,
        default_qfi: flow.qfi,
        not_enforced,
    }
}

/// The rules of `rules` enforced only in part, to report; not those `installed` says
/// have been reported so already.
pub(crate) fn partly_enforced(rules: &[SdfRule], installed: &[SdfRule]) -> Vec<NotEnforcedRule> {
    rules
        .iter()
        .filter(|r| {
            !installed
                .iter()
                .any(|i| i.rule_id == r.rule_id && i.partly == r.partly)
        })
        .filter_map(|r| {
            let failure_code = match r.partly.as_deref()? {
                "RES_LIM" => "RES_LIM",
                "INCOR_FLOW_INFO" => "INCOR_FLOW_INFO",
                "NO_QOS_FLOW_BOUND" => "NO_QOS_FLOW_BOUND",
                "UNSUCC_QOS_VAL" => "UNSUCC_QOS_VAL",
                "UNKNOWN_REF_ID" => "UNKNOWN_REF_ID",
                _ => "NF_MAL",
            };
            Some(NotEnforcedRule {
                rule_id: r.rule_id.clone(),
                failure_code,
            })
        })
        .collect()
}

/// TS 29.512 `RuleReport` entries for rules this SMF does not enforce (#2315 review
/// R2 m6, §4.2.3.16, §4.2.4.15): `inactive`, INACTIVE (a new rule not installed, or
/// one that "can no longer be enforced"), and `retained`, ACTIVE (a modification not
/// taken, the rule "retained as active without any modification"), one report per
/// status and failure code, in the order given. A rule in force but for the steering it asks
/// for is ACTIVE too, with the rest of its modification applied
/// ([`crate::traffic_influence`]).
pub(crate) fn not_enforced_reports(
    inactive: &[NotEnforcedRule],
    retained: &[NotEnforcedRule],
) -> Vec<Value> {
    let mut reports: Vec<Value> = Vec::new();
    for (status, rules) in [("INACTIVE", inactive), ("ACTIVE", retained)] {
        let mut codes: Vec<&'static str> = Vec::new();
        for r in rules {
            if !codes.contains(&r.failure_code) {
                codes.push(r.failure_code);
            }
        }
        for code in codes {
            let ids: Vec<&str> = rules
                .iter()
                .filter(|r| r.failure_code == code)
                .map(|r| r.rule_id.as_str())
                .collect();
            reports.push(serde_json::json!({
                "pccRuleIds": ids,
                "ruleStatus": status,
                "failureCode": code,
            }));
        }
    }
    reports
}

/// The Create (or Update) QERs of `rules`: each rule's MBR and gates, packets marked
/// with the QFI of its flow, `qfi` on the default one.
pub(crate) fn create_qers(rules: &[SdfRule], qfi: u8) -> Vec<QerParams> {
    rules
        .iter()
        .map(|r| QerParams {
            qer_id: r.qer_id,
            gate_status: (u8::from(r.dl_closed), u8::from(r.ul_closed)),
            mbr: Some((r.mbr_ul_bps, r.mbr_dl_bps)),
            gbr: None,
            averaging_window: None,
            qfi: Some(r.flow.map_or(qfi, |f| f.qfi)),
        })
        .collect()
}

/// A PDR of `rule` for one of its flow descriptions, through its QER and the flow's,
/// counted by `urr_id`. Its own QER is first: the Session-AMBR's, which flows share, has
/// the default flow's QFI, and the UPF marks with the first one.
fn sdf_pdr(rule: &SdfRule, pdr_id: u16, flow: &str, flow_qer_id: u32, urr_id: u32) -> PdrParams {
    PdrParams {
        pdr_id,
        precedence: rule.precedence,
        sdf_filters: vec![flow.to_string()],
        qer_id: Some(rule.qer_id),
        extra_qer_ids: vec![flow_qer_id],
        urr_ids: vec![urr_id],
        ..Default::default()
    }
}

/// The Create DL PDRs of `rules`: one per flow description toward FAR 2 and the UE's
/// addresses.
pub(crate) fn create_dl_pdrs(
    rules: &[SdfRule],
    ue: SessionAddress,
    flow: FlowRefs,
    urr_id: u32,
) -> Vec<PdrParams> {
    rules
        .iter()
        .flat_map(|r| {
            r.dl_pdr_ids
                .iter()
                .zip(&r.dl_flows)
                .map(move |(pdr_id, desc)| PdrParams {
                    source_interface: 1, // Core
                    ue_ip_address: ue.pdi(false),
                    far_id: Some(2),
                    ..sdf_pdr(r, *pdr_id, desc, r.on(flow).qer_id, urr_id)
                })
        })
        .collect()
}

/// The Create UL PDRs of `rules` (#2665): one per flow description, as PDR 1 is (the
/// F-TEID, the flow's QFI, the UE's addresses, toward FAR 1).
pub(crate) fn create_ul_pdrs(
    rules: &[SdfRule],
    ue: SessionAddress,
    flow: FlowRefs,
    urr_id: u32,
    uplink: Uplink,
) -> Vec<PdrParams> {
    rules
        .iter()
        .flat_map(|r| {
            r.ul_pdr_ids
                .iter()
                .zip(&r.ul_flows)
                .map(move |(pdr_id, desc)| PdrParams {
                    source_interface: 0, // Access
                    f_teid: match uplink.f_teid {
                        FTeid::Choose(_) => None,
                        FTeid::Known(teid, addr) => Some((teid, Some(addr), None)),
                    },
                    f_teid_choose: match uplink.f_teid {
                        FTeid::Choose(id) => Some(id),
                        FTeid::Known(..) => None,
                    },
                    source_interface_type: uplink.source_interface_type,
                    ue_ip_address: ue.pdi(true),
                    outer_header_removal: Some(0),
                    qfi: Some(r.on(flow).qfi),
                    extra_qfis: r.flow.map(|_| flow.qfi).into_iter().collect(),
                    far_id: Some(1),
                    ..sdf_pdr(r, *pdr_id, desc, r.on(flow).qer_id, urr_id)
                })
        })
        .collect()
}

/// The default QoS flow's QER and QFI at the UPF, which each enforced rule's PDRs
/// and QER name: QER 1, or that of a GBR default flow ([`mod@crate::default_flow`]). Held on
/// the policy binding from the establishment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FlowRefs {
    pub qer_id: u32,
    pub qfi: u8,
}

/// What the UPF is to change so that it enforces the rules [`plan`] gave for a new
/// decision, and the rules it enforces once it has ([`update`]).
#[derive(Debug, Default, PartialEq)]
pub(crate) struct SdfUpdate {
    /// The rules enforced once the UPF accepted the change, in rule-id order, with
    /// the PDR and QER IDs they have at the UPF.
    pub rules: Vec<SdfRule>,
    /// The rules whose QER is created: those not enforced before.
    pub create_qers: Vec<SdfRule>,
    /// The rules whose QER is updated: their MBR or gate changed.
    pub update_qers: Vec<SdfRule>,
    /// The rules whose DL PDRs are created: those not enforced before, and those
    /// whose precedence or flow descriptions changed.
    pub create_dl_pdrs: Vec<SdfRule>,
    /// The same for their UL PDRs (#2665).
    pub create_ul_pdrs: Vec<SdfRule>,
    /// The PDRs of the rules gone, and the old ones of the rules whose precedence or
    /// flow descriptions changed.
    pub remove_pdr_ids: Vec<u16>,
    /// The QERs of the rules gone.
    pub remove_qer_ids: Vec<u32>,
    /// The ids of the rules gone.
    pub removed: Vec<String>,
    /// The QoS flows besides the default one once the UPF accepted the change (#2665).
    pub flows: Vec<QosFlow>,
    /// Those whose QER is created, and those whose QER is updated.
    pub create_flow_qers: Vec<QosFlow>,
    pub update_flow_qers: Vec<QosFlow>,
}

impl SdfUpdate {
    /// Nothing to change at the UPF.
    pub(crate) fn is_empty(&self) -> bool {
        self.create_qers.is_empty()
            && self.update_qers.is_empty()
            && self.create_dl_pdrs.is_empty()
            && self.create_ul_pdrs.is_empty()
            && self.remove_pdr_ids.is_empty()
            && self.remove_qer_ids.is_empty()
            && self.create_flow_qers.is_empty()
            && self.update_flow_qers.is_empty()
    }

    /// The Session Modification that makes the change, with the PDRs of the
    /// establishment ([`create_dl_pdrs`], [`create_ul_pdrs`]). Without an `uplink` no
    /// rule has an uplink part ([`DefaultFlow::uplink`]).
    pub(crate) fn modification(
        &self,
        ue: SessionAddress,
        flow: FlowRefs,
        urr_id: u32,
        uplink: Option<Uplink>,
    ) -> SessionModificationParams {
        let mut pdrs = create_dl_pdrs(&self.create_dl_pdrs, ue, flow, urr_id);
        if let Some(uplink) = uplink {
            let ul = create_ul_pdrs(&self.create_ul_pdrs, ue, flow, urr_id, uplink);
            pdrs.extend(ul);
        }
        let with_flows = |flows: &[QosFlow], rules: &[SdfRule]| -> Vec<QerParams> {
            let mut qers: Vec<QerParams> = flows.iter().filter_map(QosFlow::qer).collect();
            qers.extend(create_qers(rules, flow.qfi));
            qers
        };
        SessionModificationParams {
            create_pdrs: pdrs,
            remove_pdr_ids: self.remove_pdr_ids.clone(),
            create_qers: with_flows(&self.create_flow_qers, &self.create_qers),
            update_qers: with_flows(&self.update_flow_qers, &self.update_qers),
            remove_qer_ids: self.remove_qer_ids.clone(),
            ..Default::default()
        }
    }

    /// The rules named in an Update QER or a Create PDR, some of them more than once.
    fn modified(&self) -> impl Iterator<Item = &SdfRule> {
        self.update_qers
            .iter()
            .chain(&self.create_dl_pdrs)
            .chain(&self.create_ul_pdrs)
    }

    /// The rules enforced before whose MBR, flow descriptions or precedence change:
    /// those [`Self::rules`] holds that are neither new (a Create QER) nor untouched.
    pub(crate) fn changed(&self) -> Vec<&SdfRule> {
        self.rules
            .iter()
            .filter(|r| !self.create_qers.iter().any(|c| c.rule_id == r.rule_id))
            .filter(|r| self.modified().any(|m| m.rule_id == r.rule_id))
            .collect()
    }

    /// The INFO lines of this update on the session of `upf_seid` (#2508): those
    /// logged before the PFCP Session Modification is sent (`Requesting`, one per rule
    /// to install or change), and those logged once the UPF accepted it (`Installed`,
    /// `Changed`, `Removed`).
    pub(crate) fn log_lines(
        &self,
        sm_context_ref: &str,
        upf_seid: u64,
    ) -> (Vec<String>, Vec<String>) {
        let changed = self.changed();
        let seid = Some(upf_seid);
        let before = self
            .create_qers
            .iter()
            .chain(changed.iter().copied())
            .map(|r| rule_line("Requesting", r, sm_context_ref, seid))
            .collect();
        let after = self
            .create_qers
            .iter()
            .map(|r| rule_line("Installed", r, sm_context_ref, seid))
            .chain(
                changed
                    .iter()
                    .map(|r| rule_line("Changed", r, sm_context_ref, seid)),
            )
            .chain(
                self.removed
                    .iter()
                    .map(|id| removed_line(id, sm_context_ref, upf_seid)),
            )
            .collect();
        (before, after)
    }

    /// The rules the UPF was to install (not enforced before: a Create QER), and those
    /// it was to modify (enforced, with a changed MBR, flow or precedence), each once
    /// and in rule-id order. Not the removed ones: a removal never fails (TS 29.512
    /// §4.2.3.16, §4.2.4.15).
    fn not_installed_and_not_modified(&self) -> (Vec<String>, Vec<String>) {
        let not_installed: Vec<String> =
            self.create_qers.iter().map(|r| r.rule_id.clone()).collect();
        let not_modified: BTreeSet<String> = self
            .modified()
            .map(|r| r.rule_id.clone())
            .filter(|id| !not_installed.contains(id))
            .collect();
        (not_installed, not_modified.into_iter().collect())
    }

    /// The rules whose new decision the UPF did not take when the modification
    /// failed: those it was to install and those it was to modify. The SMF holds
    /// them as they were before the decision (TS 29.512 §4.2.4.15: a new rule is
    /// INACTIVE, a modified one is retained "as active without any modification";
    /// [`crate::policy::PccDecisions::keep_rules_as_before`]).
    pub(crate) fn failed_rule_ids(&self) -> Vec<String> {
        let (mut ids, not_modified) = self.not_installed_and_not_modified();
        ids.extend(not_modified);
        ids
    }

    /// Log a WARN per affected rule (`ref` and `SEID`) and return TS 29.512
    /// `RuleReport` objects when the UPF refuses or drops the modification:
    /// `INACTIVE` for the rules it was to install, `ACTIVE` for those it was to
    /// modify, which stay as they were (§4.2.3.16, §4.2.4.15).
    ///
    /// A removal is not reported (#2315 review R2 m2): "the removal of a PCC rule
    /// shall never fail" (§4.2.3.16, §4.2.4.15), so it is not reported ACTIVE. The
    /// SMF keeps the removal: the rule stays in `binding.pcc_sdf` and out of the
    /// held decision, so the next modification removes it at the UPF.
    pub(crate) fn on_failure(
        &self,
        sm_context_ref: &str,
        upf_seid: u64,
        err: &anyhow::Error,
    ) -> Vec<Value> {
        let (not_installed, not_modified) = self.not_installed_and_not_modified();
        for id in &not_installed {
            log::warn!(
                "PCF PCC rule {id} not installed on ref={sm_context_ref} (SEID={upf_seid:#x}): \
                 {err}"
            );
        }
        for id in &not_modified {
            log::warn!(
                "PCF PCC rule {id} not modified on ref={sm_context_ref} (SEID={upf_seid:#x}), \
                 kept as it was: {err}"
            );
        }
        for id in &self.removed {
            log::warn!(
                "PCF PCC rule {id} not yet removed at the UPF on ref={sm_context_ref} \
                 (SEID={upf_seid:#x}), removed with the next modification: {err}"
            );
        }
        let (_, failure_code) = classify_pfcp_failure(err);
        build_rule_reports(&not_installed, &not_modified, failure_code)
    }
}

/// #2315 review R2 m7: the PDR and QER IDs a Session Modification that timed out was
/// to create. The UPF may have applied it (its answer lost after the N1
/// retransmissions) or not, so they are neither held as installed nor given to
/// another rule: the next modification removes them ([`update`]). A UPF that never
/// created them takes the removal as done; the retry of a timed-out removal (the
/// installed state is the one before it) relies on the same (upfd: a Remove names a
/// well-formed rule ID, whether held or not).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Unconfirmed {
    pub pdr_ids: Vec<u16>,
    pub qer_ids: Vec<u32>,
}

impl Unconfirmed {
    /// These, and the IDs `update` was to create, each once and in order.
    pub(crate) fn and_created_by(&self, update: &SdfUpdate) -> Self {
        let pdr_ids: BTreeSet<u16> = self
            .pdr_ids
            .iter()
            .copied()
            .chain(
                update
                    .create_dl_pdrs
                    .iter()
                    .flat_map(|r| r.dl_pdr_ids.iter().copied()),
            )
            .chain(
                update
                    .create_ul_pdrs
                    .iter()
                    .flat_map(|r| r.ul_pdr_ids.iter().copied()),
            )
            .collect();
        let qer_ids: BTreeSet<u32> = self
            .qer_ids
            .iter()
            .copied()
            .chain(update.create_qers.iter().map(|r| r.qer_id))
            .chain(update.create_flow_qers.iter().map(|f| f.refs().qer_id))
            .collect();
        Self {
            pdr_ids: pdr_ids.into_iter().collect(),
            qer_ids: qer_ids.into_iter().collect(),
        }
    }
}

/// The rules of `planned` ([`plan`] for a new decision) against those `installed` at
/// the UPF, matched by PCC rule id:
/// - a rule installed keeps its QER; an Update QER when its MBR, gate or QoS flow changed;
/// - it keeps its PDRs of a direction while its precedence, its QoS flow and that
///   direction's flow descriptions are the same; otherwise they are removed and new ones created (one
///   Update PDR could not change their number);
/// - a rule not installed gets a QER and PDRs;
/// - a rule installed and not planned has its PDRs and QER removed;
/// - the `unconfirmed` IDs (R2 m7) are removed;
/// - the QoS flows are matched by [`qos_flow::assign`], and a GBR one has a QER.
///
/// A new PDR or QER takes the lowest ID from its base ([`SDF_ID_BASE`],
/// [`SDF_UL_PDR_BASE`]) no rule installed holds and no `unconfirmed` one is, so a Create
/// never reuses an ID a Remove of the same message frees, and the IDs stay below the
/// base + 2 x [`MAX_RULES`] x [`MAX_FLOWS_PER_RULE`] however many notifies a session
/// sees. With nothing installed the IDs are [`plan`]'s own.
pub(crate) fn update(
    (installed, installed_flows): (&[SdfRule], &[QosFlow]),
    unconfirmed: &Unconfirmed,
    plan: Plan,
) -> SdfUpdate {
    let Plan {
        rules: mut planned,
        mut flows,
        default_qfi,
        ..
    } = plan;
    qos_flow::assign(
        &mut planned,
        &mut flows,
        installed,
        installed_flows,
        unconfirmed,
        default_qfi,
    );
    let mut pdrs_taken: BTreeSet<u16> = installed
        .iter()
        .flat_map(|r| r.dl_pdr_ids.iter().chain(&r.ul_pdr_ids).copied())
        .chain(unconfirmed.pdr_ids.iter().copied())
        .collect();
    let mut qers_taken: BTreeSet<u32> = installed
        .iter()
        .map(|r| r.qer_id)
        .chain(unconfirmed.qer_ids.iter().copied())
        .collect();
    let mut out = SdfUpdate::default();
    for mut rule in planned {
        let old = installed.iter().find(|r| r.rule_id == rule.rule_id);
        rule.qer_id = match old {
            Some(o) => o.qer_id,
            None => take_lowest(&mut qers_taken, u32::from(SDF_ID_BASE)),
        };
        let same_place = old.filter(|o| (o.precedence, o.flow) == (rule.precedence, rule.flow));
        match same_place.filter(|o| o.dl_flows == rule.dl_flows) {
            Some(o) => rule.dl_pdr_ids = o.dl_pdr_ids.clone(),
            None => {
                out.remove_pdr_ids
                    .extend(old.iter().flat_map(|o| &o.dl_pdr_ids));
                rule.dl_pdr_ids = rule
                    .dl_flows
                    .iter()
                    .map(|_| take_lowest(&mut pdrs_taken, SDF_ID_BASE))
                    .collect();
            }
        }
        let kept_dl =
            rule.dl_flows.is_empty() || old.is_some_and(|o| o.dl_pdr_ids == rule.dl_pdr_ids);
        match same_place.filter(|o| o.ul_flows == rule.ul_flows) {
            Some(o) => rule.ul_pdr_ids = o.ul_pdr_ids.clone(),
            None => {
                out.remove_pdr_ids
                    .extend(old.iter().flat_map(|o| &o.ul_pdr_ids));
                rule.ul_pdr_ids = rule
                    .ul_flows
                    .iter()
                    .map(|_| take_lowest(&mut pdrs_taken, SDF_UL_PDR_BASE))
                    .collect();
            }
        }
        let kept_ul =
            rule.ul_flows.is_empty() || old.is_some_and(|o| o.ul_pdr_ids == rule.ul_pdr_ids);
        if !kept_dl {
            out.create_dl_pdrs.push(rule.clone());
        }
        if !kept_ul {
            out.create_ul_pdrs.push(rule.clone());
        }
        let qer = |r: &SdfRule| {
            let gates = (r.dl_closed, r.ul_closed);
            (r.mbr_ul_bps, r.mbr_dl_bps, gates, r.flow.map(|f| f.qfi))
        };
        match old {
            None => out.create_qers.push(rule.clone()),
            Some(o) if qer(o) != qer(&rule) => out.update_qers.push(rule.clone()),
            Some(_) => {}
        }
        out.rules.push(rule);
    }
    for gone in installed
        .iter()
        .filter(|o| !out.rules.iter().any(|r| r.rule_id == o.rule_id))
    {
        out.remove_pdr_ids.extend(&gone.dl_pdr_ids);
        out.remove_pdr_ids.extend(&gone.ul_pdr_ids);
        out.remove_qer_ids.push(gone.qer_id);
        out.removed.push(gone.rule_id.clone());
    }
    let of = |flows: &[QosFlow], qfi: u8| flows.iter().find(|f| f.qfi == qfi).cloned();
    for f in flows.iter().filter(|f| f.rates.is_some()) {
        match of(installed_flows, f.qfi).filter(|i| i.rates.is_some()) {
            None => out.create_flow_qers.push(f.clone()),
            Some(i) if i.rates != f.rates => out.update_flow_qers.push(f.clone()),
            Some(_) => {}
        }
    }
    for gone in installed_flows.iter().filter(|i| i.rates.is_some()) {
        if of(&flows, gone.qfi).is_none_or(|f| f.rates.is_none()) {
            out.remove_qer_ids.push(gone.refs().qer_id);
        }
    }
    out.flows = flows;
    out.remove_pdr_ids.extend(&unconfirmed.pdr_ids);
    out.remove_qer_ids.extend(&unconfirmed.qer_ids);
    out
}

/// The lowest ID from `base` that `taken` does not hold, then held. `taken` is
/// finite, so the search ends.
pub(crate) fn take_lowest<T: Ord + Copy + std::ops::AddAssign + From<u8>>(
    taken: &mut BTreeSet<T>,
    base: T,
) -> T {
    let mut id = base;
    while taken.contains(&id) {
        id += T::from(1);
    }
    taken.insert(id);
    id
}

/// What the UPF is to enforce of a PCC rule.
#[derive(Debug, PartialEq)]
struct Enforced {
    precedence: u32,
    /// Uplink and downlink.
    mbr: (u64, u64),
    dl_flows: Vec<String>,
    ul_flows: Vec<String>,
    dl_closed: bool,
    ul_closed: bool,
    /// The `FailureCode` of what of it is not enforced ([`SdfRule::partly`]).
    partly: Option<&'static str>,
    /// The QoS flow it needs besides the default one.
    own: Option<OwnFlow>,
}

/// What a rule brings to a QoS flow besides the default one.
#[derive(Debug, PartialEq)]
struct OwnFlow {
    binding: qos_flow::Binding,
    /// Its bit rates, on a GBR flow.
    rates: Option<FlowRates>,
    /// The packet filters of its QoS rule, or why the UE gets none.
    ue_filters: Result<Vec<UeFilter>, String>,
}

#[derive(Debug, PartialEq)]
enum Verdict {
    Enforce(Enforced),
    /// Nothing for the UPF beyond what the default flow has; and the PDRs it gets when
    /// an enforced rule comes after it, unless it is the whole default flow.
    Nothing(String, Option<Enforced>),
    /// The PCF asks for something this SMF does not enforce, with the TS 29.512
    /// `FailureCode` the rule is reported with (#2315 review R2 m6).
    NotEnforced(&'static str, String),
}

/// The first id of a rule's reference list (`refQosData`, `refTcData`).
fn first_ref<'a>(rule: &'a Map<String, Value>, member: &str) -> Option<&'a str> {
    rule.get(member)?.as_array()?.first()?.as_str()
}

/// Whether `rule`'s `flowStatus` closes its uplink and its downlink gate; `Err` for a
/// status that says neither (`REMOVED` is not applicable to this service, TS 29.512
/// Table 5.6.1-2). A rule without a traffic control decision is enabled (§4.2.6.2.4).
fn closed_gates(
    rule: &Map<String, Value>,
    decisions: &PccDecisions,
) -> Result<(bool, bool), String> {
    let status = first_ref(rule, "refTcData")
        .and_then(|tc| decisions.traff_cont_decs.get(tc))
        .and_then(|t| t.get("flowStatus"))
        .and_then(Value::as_str)
        .unwrap_or("ENABLED");
    match status {
        "ENABLED" => Ok((false, false)),
        "ENABLED-UPLINK" => Ok((false, true)),
        "ENABLED-DOWNLINK" => Ok((true, false)),
        "DISABLED" => Ok((true, true)),
        other => Err(format!("flowStatus {other}")),
    }
}

/// Whether rule `id`, whose new decision is not enforced, is taken out instead of kept
/// as it was (TS 29.512 §4.2.4.15): its flows are removed, or its gate is to open and
/// keeping it would go on dropping packets the PCF lets pass (#2877).
pub(crate) fn not_to_be_kept(id: &str, decisions: &PccDecisions, installed: &[SdfRule]) -> bool {
    let Some(rule) = decisions.pcc_rules.get(id).and_then(Value::as_object) else {
        return false;
    };
    match closed_gates(rule, decisions) {
        Err(_) => true,
        Ok((ul_closed, dl_closed)) => installed.iter().any(|r| {
            r.rule_id == id && ((r.dl_closed && !dl_closed) || (r.ul_closed && !ul_closed))
        }),
    }
}

/// One direction of a rule.
struct Direction {
    name: &'static str,
    closed: bool,
    mbr: Option<u64>,
    ambr: u64,
    flows: Vec<String>,
    /// One of its flow descriptions matches every packet.
    match_all: bool,
    /// The `FailureCode` of the first flow description that is not enforced.
    left_out: Option<&'static str>,
}

impl Direction {
    /// Whether the UPF is to do more with its packets than the default flow does.
    fn needed(&self) -> bool {
        !self.flows.is_empty() && (self.closed || self.mbr.is_some_and(|m| !self.is_default(m)))
    }

    /// Its flows are the whole default flow, and `mbr` bounds nothing.
    fn is_default(&self, mbr: u64) -> bool {
        self.match_all && self.flows.len() == 1 && mbr >= self.ambr
    }

    fn rate(&self) -> u64 {
        self.mbr.unwrap_or(self.ambr)
    }

    /// Take in a flow description of rule `rule_id`, which the log shows as `shown`.
    fn add(&mut self, flow: &Checked, shown: &str, rule_id: &str, sm_context_ref: &str) {
        let (code, why) = match flow {
            Ok(_) if self.flows.len() == MAX_FLOWS_PER_RULE => {
                (Some("RES_LIM"), format!("{MAX_FLOWS_PER_RULE} per rule"))
            }
            Ok((flow, every_packet)) => {
                self.match_all |= every_packet;
                self.flows.push(flow.clone());
                return;
            }
            Err((code, why)) => (*code, why.clone()),
        };
        log::warn!(
            "PCC rule {rule_id} on ref={sm_context_ref}: {} flow description {shown:?} not \
             enforced: {why}",
            self.name
        );
        self.left_out = self.left_out.or(code);
    }

    /// Its flows are not enforced.
    fn drop_flows(&mut self) {
        self.flows.clear();
        self.closed = false;
    }
}

/// A flow description as it is held on the rule, and whether every packet matches it. Else the
/// `FailureCode` and why it is not enforced.
type Checked = Result<(String, bool), (Option<&'static str>, String)>;

fn checked_ip(desc: &str, address: SessionAddress) -> Checked {
    match nextgcore_ipfw::compile_rule(desc) {
        Ok(r) if !address.can_match(&r) => Err((
            None,
            "it is for an IP version that the session does not have".to_string(),
        )),
        Ok(r) => Ok((desc.to_string(), is_match_all(&r))),
        // Never sent: a UPF that cannot read it could take the PDR as a match-all.
        Err(e) => Err((Some("INCOR_FLOW_INFO"), e.to_string())),
    }
}

/// #3509: the same for a flow of an Ethernet session.
fn checked_frames(flow: Result<ethernet::Flow, String>) -> Checked {
    let checked = flow.map(|f| (f.text(), f.is_every_frame()));
    checked.map_err(|why| (Some("INCOR_FLOW_INFO"), why))
}

fn judge(
    rule_id: &str,
    sm_context_ref: &str,
    rule: &Map<String, Value>,
    decisions: &PccDecisions,
    flow: &DefaultFlow,
) -> Verdict {
    use Verdict::*;
    let Some(precedence) = rule
        .get("precedence")
        .and_then(Value::as_u64)
        .and_then(|p| u32::try_from(p).ok())
    else {
        return NotEnforced("NF_MAL", "no precedence".into());
    };
    let (ul_closed, dl_closed) = match closed_gates(rule, decisions) {
        Ok(closed) => closed,
        Err(why) => return NotEnforced("NF_MAL", why),
    };
    let infos = rule
        .get("flowInfos")
        .and_then(Value::as_array)
        .filter(|f| !f.is_empty());
    // TS 29.512 §5.6.3.3: UNSPECIFIED applies both ways; none is taken as both.
    let direction = |info: &Value| match info.get("flowDirection").and_then(Value::as_str) {
        Some("DOWNLINK") => (false, true),
        Some("UPLINK") => (true, false),
        _ => (true, true),
    };
    let has = |which: fn((bool, bool)) -> bool| {
        infos.is_none_or(|i| i.iter().any(|info| which(direction(info))))
    };
    let (has_ul, has_dl) = (has(|d| d.0), has(|d| d.1));
    let qos_id = first_ref(rule, "refQosData");
    let qos = qos_id
        .and_then(|q| decisions.qos_decs.get(q))
        .and_then(Value::as_object);
    let rate = |member: &str| {
        qos.and_then(|q| q.get(member))
            .and_then(Value::as_str)
            .and_then(parse_bitrate)
    };
    let guaranteed = (rate("gbrUl").unwrap_or(0), rate("gbrDl").unwrap_or(0));
    let open_without_rate = |flows: bool, closed: bool, guaranteed: u64, maximum| {
        flows && !closed && guaranteed.max(rate(maximum).unwrap_or(0)) == 0
    };
    let unbounded = if open_without_rate(has_ul, ul_closed, guaranteed.0, "maxbrUl") {
        Some("uplink")
    } else if open_without_rate(has_dl, dl_closed, guaranteed.1, "maxbrDl") {
        Some("downlink")
    } else {
        None
    };
    // The packets of a closed gate are dropped: they need no QoS flow.
    let mut unbound = None;
    let mut binding = None;
    if (has_ul && !ul_closed) || (has_dl && !dl_closed) {
        let bound = match (qos_id, qos) {
            (None, _) => Err((
                "NO_QOS_FLOW_BOUND",
                "no QoS decision (refQosData)".to_string(),
            )),
            (Some(id), None) => Err((
                "UNKNOWN_REF_ID",
                format!("its QoS decision {id} is not held"),
            )),
            (_, Some(qos)) => qos_flow::bind(rule_id, rule, qos, flow),
        };
        match bound {
            Ok(Some(b)) if qos_flow::is_gbr(b.five_qi) == Some(true) && guaranteed == (0, 0) => {
                let why = format!("no guaranteed bit rate for the GBR 5QI {}", b.five_qi);
                unbound = Some(("UNSUCC_QOS_VAL", why));
            }
            // The PCF gives the rates of the uplink "and/or" of the downlink (TS 29.512
            // §4.2.6.6.2). Without one, nothing bounds the packets of that direction: an MBR of
            // 0 is no limit at the UPF, and the Session-AMBR is not for GBR flows.
            Ok(Some(b)) if qos_flow::is_gbr(b.five_qi) == Some(true) && unbounded.is_some() => {
                let why = format!(
                    "no bit rate for the {} of the GBR 5QI {}",
                    unbounded.unwrap_or_default(),
                    b.five_qi
                );
                unbound = Some(("UNSUCC_QOS_VAL", why));
            }
            Ok(b) => binding = b,
            Err(why) => unbound = Some(why),
        }
    }
    let gbr = binding
        .as_ref()
        .is_some_and(|b| qos_flow::is_gbr(b.five_qi) == Some(true));
    if let Some((code, why)) = &unbound {
        if !((has_ul && ul_closed) || (has_dl && dl_closed)) {
            return NotEnforced(code, why.clone());
        }
        log::warn!(
            "PCC rule {rule_id} on ref={sm_context_ref}: only its closed gate is enforced \
             ({code}): {why}"
        );
    }
    let of = |name, closed, mbr: Option<u64>, guaranteed: u64, ambr| Direction {
        name,
        closed,
        // A GBR flow is not under the Session-AMBR; its maximum is at least its guarantee.
        mbr: match gbr {
            true => Some(mbr.unwrap_or(0).max(guaranteed)),
            false => mbr,
        },
        ambr,
        flows: Vec::new(),
        match_all: false,
        left_out: None,
    };
    let mut ul = of(
        "uplink",
        ul_closed,
        rate("maxbrUl"),
        guaranteed.0,
        flow.ambr_ul_bps,
    );
    let mut dl = of(
        "downlink",
        dl_closed,
        rate("maxbrDl"),
        guaranteed.1,
        flow.ambr_dl_bps,
    );
    let Some(infos) = infos else {
        return if ul.closed
            || dl.closed
            || ul.mbr.is_some()
            || dl.mbr.is_some()
            || binding.is_some()
        {
            NotEnforced("MISS_FLOW_INFO", "no flow information (flowInfos)".into())
        } else {
            Nothing("no MBR, and no flow information".into(), None)
        };
    };
    let mut for_ue = Vec::new();
    for info in infos {
        let (shown, checked) = match flow.ethernet {
            None => match info.get("flowDescription").and_then(Value::as_str) {
                Some(desc) => (desc, checked_ip(desc, flow.address)),
                None => continue,
            },
            // Without its MAC addresses in the log.
            Some(session) => match session.flow_of(info) {
                Some(flow) => ("of frames", checked_frames(flow)),
                None => continue,
            },
        };
        let (uplink, downlink) = direction(info);
        let filter = UeFilter {
            flow: checked.as_ref().map_or(shown, |(f, _)| f).to_string(),
            uplink,
            downlink,
        };
        let usage = info.get("packetFilterUsage").and_then(Value::as_bool);
        for_ue.push((filter, usage));
        for (applies, d) in [(uplink, &mut ul), (downlink, &mut dl)] {
            if applies {
                d.add(&checked, shown, rule_id, sm_context_ref);
            }
        }
    }
    let mut partly = unbound.map(|(code, _)| code);
    if partly.is_some() {
        for d in [&mut ul, &mut dl] {
            if !d.closed {
                d.drop_flows();
            }
        }
    }
    if !flow.uplink && !ul.flows.is_empty() {
        log::warn!(
            "PCC rule {rule_id} on ref={sm_context_ref}: its uplink is not enforced: the \
             uplink F-TEID of the session is not known"
        );
        // What a closed gate would let pass, unlike an MBR's, is reported.
        if ul.closed {
            partly.get_or_insert("NF_MAL");
        }
        ul.drop_flows();
    }
    for d in [&ul, &dl] {
        if d.closed {
            partly = partly.or(d.left_out);
        }
    }
    if ul.flows.is_empty() && dl.flows.is_empty() {
        return NotEnforced(
            partly.unwrap_or("INCOR_FLOW_INFO"),
            "no flow description it can enforce".into(),
        );
    }
    // Only what the UPF enforces: not a description it cannot, nor an uplink that has no PDR.
    for_ue.retain(|(f, _)| {
        (!f.uplink || ul.flows.contains(&f.flow)) && (!f.downlink || dl.flows.contains(&f.flow))
    });
    let own = binding.map(|binding| OwnFlow {
        rates: gbr.then(|| FlowRates {
            gfbr_ul: guaranteed.0,
            gfbr_dl: guaranteed.1,
            mfbr_ul: ul.rate(),
            mfbr_dl: dl.rate(),
        }),
        ue_filters: qos_flow::ue_filters(for_ue, precedence),
        binding,
    });
    let (needed, is_default) = (
        own.is_some() || ul.needed() || dl.needed(),
        [&ul, &dl]
            .iter()
            .all(|d| d.flows.is_empty() || d.is_default(d.rate())),
    );
    let enforced = Enforced {
        precedence,
        mbr: (ul.rate(), dl.rate()),
        dl_closed: dl.closed && !dl.flows.is_empty(),
        ul_closed: ul.closed && !ul.flows.is_empty(),
        dl_flows: dl.flows,
        ul_flows: ul.flows,
        partly,
        own,
    };
    if needed {
        Enforce(enforced)
    } else if is_default {
        Nothing("it is the default flow (PDRs 1 and 2)".into(), None)
    } else {
        Nothing("no MBR".into(), Some(enforced))
    }
}

/// A filter every packet of the session matches: any protocol, address and port.
pub(crate) fn is_match_all(r: &nextgcore_ipfw::IpfwRule) -> bool {
    r.proto == 0
        && !(r.ipv4_src || r.ipv4_dst || r.ipv6_src || r.ipv6_dst)
        && r.port.src.is_empty()
        && r.port.dst.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// [`update`] with rules of the default flow only.
    fn update_rules(
        installed: &[SdfRule],
        unconfirmed: &Unconfirmed,
        rules: Vec<SdfRule>,
    ) -> SdfUpdate {
        let plan = Plan {
            rules,
            default_qfi: 5,
            ..Default::default()
        };
        update((installed, &[]), unconfirmed, plan)
    }

    fn arp() -> Arp {
        Arp {
            priority_level: 8,
            preempt_cap: "NOT_PREEMPT".into(),
            preempt_vuln: "PREEMPTABLE".into(),
        }
    }

    /// The default flow of these tests: 5QI 9, ARP 8, Session-AMBR 30/70 Mbps.
    fn with_flow<T>(f: impl FnOnce(&DefaultFlow) -> T) -> T {
        let arp = arp();
        f(&DefaultFlow {
            of_bearers: &[],
            address: [10, 45, 0, 2].into(),
            ethernet: None,
            qfi: 5,
            five_qi: 9,
            arp: Some(&arp),
            ambr_ul_bps: 30_000_000,
            ambr_dl_bps: 70_000_000,
            uplink: true,
        })
    }

    /// A rule `id` at `precedence` over `flows` (description, direction), its QoS
    /// decision `qos` (merged onto 5QI 9, ARP 8, MBR DL 10 Mbps).
    fn decisions(rules: &[(&str, u32, &[(&str, &str)], Value)]) -> PccDecisions {
        let mut d = PccDecisions::default();
        for (id, precedence, flows, qos) in rules {
            let flows: Vec<Value> = flows
                .iter()
                .map(|(desc, dir)| json!({ "flowDescription": desc, "flowDirection": dir }))
                .collect();
            let mut q = json!({
                "qosId": format!("q-{id}"),
                "5qi": 9,
                "arp": { "priorityLevel": 8, "preemptCap": "NOT_PREEMPT", "preemptVuln": "PREEMPTABLE" },
                "maxbrDl": "10 Mbps",
            });
            crate::policy::merge_patch(&mut q, qos);
            d.apply(&json!({
                "pccRules": { *id: {
                    "pccRuleId": id, "precedence": precedence, "flowInfos": flows,
                    "refQosData": [format!("q-{id}")],
                }},
                "qosDecs": { format!("q-{id}"): q },
            }));
        }
        d
    }

    const AF: &str = "permit out ip from 192.0.2.1 to assigned";

    fn verdict(qos: Value, flows: &[(&str, &str)]) -> Verdict {
        let d = decisions(&[("A", 101, flows, qos)]);
        with_flow(|f| judge("A", "ref", d.pcc_rules["A"].as_object().unwrap(), &d, f))
    }

    fn enforced(dl_flows: &[&str], ul_flows: &[&str]) -> Verdict {
        let owned = |f: &[&str]| f.iter().map(|s| s.to_string()).collect();
        Verdict::Enforce(Enforced {
            precedence: 101,
            mbr: (30_000_000, 10_000_000),
            dl_flows: owned(dl_flows),
            ul_flows: owned(ul_flows),
            dl_closed: false,
            ul_closed: false,
            partly: None,
            own: None,
        })
    }

    /// TS 23.503 §6.1.3.2.4: the default 5QI and ARP bind to the default flow, and so does
    /// `defQosFlowIndication` whatever the rest says (TS 29.512 §4.2.6.2.10). Other binding
    /// parameters need a flow of its own (#2665), and without a 5QI and an ARP there is none.
    #[test]
    fn a_rule_binds_to_a_flow_by_its_parameters_or_the_indication_2315() {
        let dl = [(AF, "DOWNLINK")];
        assert_eq!(verdict(json!({}), &dl), enforced(&[AF], &[]));
        assert_eq!(verdict(json!({ "qnc": false }), &dl), enforced(&[AF], &[]));
        for qos in [
            json!({ "5qi": 7 }),
            json!({ "arp": { "priorityLevel": 9 } }),
            json!({ "priorityLevel": 20 }),
            json!({ "averWindow": 2000 }),
            json!({ "maxDataBurstVol": 1000 }),
            json!({ "qnc": true }),
        ] {
            match verdict(qos.clone(), &dl) {
                Verdict::Enforce(e) => assert!(e.own.is_some(), "{qos}: {e:?}"),
                v => panic!("{qos}: {v:?}"),
            }
        }
        for (qos, why) in [
            (json!({ "arp": null }), "no ARP"),
            (json!({ "arp": { "preemptCap": null } }), "is not an ARP"),
            (json!({ "arp": { "priorityLevel": 16 } }), "is not an ARP"),
            (json!({ "5qi": null }), "no 5QI"),
            (json!({ "5qi": 300 }), "5qi is out of range"),
            (json!({ "5qi": 130 }), "is not a standardised one"),
            (
                json!({ "priorityLevel": 128 }),
                "priorityLevel is out of range",
            ),
            (json!({ "averWindow": 0 }), "averWindow is out of range"),
            (json!({ "maxDataBurstVol": "x" }), "is not a number"),
        ] {
            match verdict(qos.clone(), &dl) {
                Verdict::NotEnforced("NO_QOS_FLOW_BOUND", w) => {
                    assert!(w.contains(why), "{qos}: {w}")
                }
                v => panic!("{qos}: {v:?}"),
            }
        }
        assert_eq!(
            verdict(
                json!({ "5qi": 7, "arp": null, "priorityLevel": 20, "defQosFlowIndication": true }),
                &dl
            ),
            enforced(&[AF], &[])
        );
    }

    /// With no authorized default ARP known, only `defQosFlowIndication` binds a rule to
    /// the default flow: one with its 5QI and an ARP gets a flow of its own.
    #[test]
    fn without_the_default_arp_only_the_indication_binds_2315() {
        let mut d = decisions(&[("A", 101, &[(AF, "DOWNLINK")], json!({}))]);
        let flow = DefaultFlow {
            of_bearers: &[],
            address: [10, 45, 0, 2].into(),
            ethernet: None,
            qfi: 5,
            five_qi: 9,
            arp: None,
            ambr_ul_bps: 30_000_000,
            ambr_dl_bps: 70_000_000,
            uplink: true,
        };
        let own = |d: &PccDecisions| {
            let rule = d.pcc_rules["A"].as_object().unwrap();
            match judge("A", "ref", rule, d, &flow) {
                Verdict::Enforce(e) => e.own.is_some(),
                v => panic!("{v:?}"),
            }
        };
        assert!(own(&d));
        d.apply(&json!({ "qosDecs": { "q-A": { "defQosFlowIndication": true } } }));
        assert!(!own(&d));
    }

    /// The direction of each flow decides its PDRs (TS 29.244 §5.2.1A.2A NOTE 1, #2665):
    /// DOWNLINK a DL PDR, UPLINK a UL PDR, BIDIRECTIONAL, UNSPECIFIED and none both. The
    /// description is the same for both: always "permit out", the remote end as source and
    /// the UE as destination (TS 29.512 §5.6.3.2, TS 29.212 §5.4.2).
    #[test]
    fn each_flow_gets_a_pdr_in_each_of_its_directions_2665() {
        let b = "permit out 17 from 192.0.2.2 to assigned";
        let c = "permit out 6 from 192.0.2.3 to assigned 443";
        assert_eq!(
            verdict(
                json!({}),
                &[(AF, "DOWNLINK"), (b, "BIDIRECTIONAL"), (c, "UNSPECIFIED")]
            ),
            enforced(&[AF, b, c], &[b, c])
        );
        let d = decisions(&[("A", 101, &[], json!({}))]);
        let mut rule = d.pcc_rules["A"].as_object().unwrap().clone();
        rule["flowInfos"] = json!([{ "flowDescription": AF }]);
        assert_eq!(
            with_flow(|f| judge("A", "ref", &rule, &d, f)),
            enforced(&[AF], &[AF]),
            "no flowDirection is taken as both"
        );
        let up = "permit out 17 from 192.0.2.9 to assigned";
        assert_eq!(
            verdict(json!({}), &[(AF, "DOWNLINK"), (up, "UPLINK")]),
            enforced(&[AF], &[up])
        );
        // An uplink MBR alone is enforced, at the downlink's Session-AMBR.
        match verdict(
            json!({ "maxbrUl": "3 Mbps", "maxbrDl": null }),
            &[(up, "UPLINK")],
        ) {
            Verdict::Enforce(e) => assert_eq!(
                (e.mbr, e.ul_flows, e.dl_flows.len()),
                ((3_000_000, 70_000_000), vec![up.to_string()], 0)
            ),
            v => panic!("{v:?}"),
        }
    }

    /// pcfd's default rule, a match-all at the Session-AMBR, adds nothing: PDRs 1 and 2
    /// are it. A match-all below the Session-AMBR in either direction gets its PDRs, and
    /// so does one beside a narrower flow.
    #[test]
    fn a_match_all_flow_within_the_ambr_is_the_default_flow_s_own_2315() {
        let any = "permit out ip from any to assigned";
        assert!(matches!(
            verdict(json!({ "maxbrDl": "70 Mbps" }), &[(any, "BIDIRECTIONAL")]),
            Verdict::Nothing(_, None)
        ));
        for (qos, mbr) in [
            (json!({ "maxbrDl": "5 Mbps" }), (30_000_000, 5_000_000)),
            (
                json!({ "maxbrDl": null, "maxbrUl": "5 Mbps" }),
                (5_000_000, 70_000_000),
            ),
        ] {
            match verdict(qos, &[(any, "BIDIRECTIONAL")]) {
                Verdict::Enforce(e) => {
                    assert_eq!(e.mbr, mbr);
                    assert_eq!((e.dl_flows.len(), e.ul_flows.len()), (1, 1));
                }
                v => panic!("{v:?}"),
            }
        }
        assert_eq!(
            verdict(json!({}), &[(any, "DOWNLINK"), (AF, "DOWNLINK")]),
            enforced(&[any, AF], &[])
        );
    }

    /// A direction of a GBR rule that has flows and no rate is not enforced: the UPF would not
    /// limit it. With a closed gate, or without flows, it needs none.
    #[test]
    fn a_gbr_rule_has_a_rate_for_each_direction_with_flows_2665() {
        const VOICE_UL: (&str, &str) = (AF, "UPLINK");
        let one_way = |rates: Value, flows: &[(&str, &str)]| {
            let mut qos = json!({ "5qi": 1, "maxbrDl": null });
            crate::policy::merge_patch(&mut qos, &rates);
            verdict(qos, flows)
        };
        let dl = json!({ "gbrDl": "1 Mbps", "maxbrDl": "2 Mbps" });
        let ul = json!({ "gbrUl": "1 Mbps", "maxbrUl": "2 Mbps" });
        let zero = json!({ "gbrUl": "0 bps", "maxbrUl": "0 bps", "gbrDl": "1 Mbps" });
        let unreadable = json!({ "gbrUl": "fast", "gbrDl": "1 Mbps" });
        for (rates, flows) in [
            (&dl, &[(AF, "BIDIRECTIONAL")][..]),
            (&dl, &[(AF, "DOWNLINK"), VOICE_UL][..]),
            (&ul, &[(AF, "BIDIRECTIONAL")][..]),
            (&zero, &[(AF, "BIDIRECTIONAL")][..]),
            (&unreadable, &[(AF, "BIDIRECTIONAL")][..]),
        ] {
            let got = one_way(rates.clone(), flows);
            assert!(
                matches!(got, Verdict::NotEnforced("UNSUCC_QOS_VAL", _)),
                "{rates} {flows:?}: {got:?}"
            );
        }
        let mbr = |rates: Value, flows: &[(&str, &str)]| match one_way(rates, flows) {
            Verdict::Enforce(e) => e.mbr,
            other => panic!("{other:?}"),
        };
        assert_eq!(mbr(dl.clone(), &[(AF, "DOWNLINK")]), (0, 2_000_000));
        assert_eq!(mbr(ul, &[VOICE_UL]), (2_000_000, 0));
        // A maximum alone bounds it.
        let mut maximum = dl;
        maximum["maxbrUl"] = json!("500 bps");
        assert_eq!(mbr(maximum, &[(AF, "BIDIRECTIONAL")]), (500, 2_000_000));
    }

    /// No MBR, nothing to enforce; a flow description the SMF cannot read is never sent.
    #[test]
    fn a_rule_needs_an_mbr_and_a_readable_filter_2315() {
        assert!(matches!(
            verdict(json!({ "maxbrDl": null }), &[(AF, "DOWNLINK")]),
            Verdict::Nothing(w, Some(_)) if w == "no MBR"
        ));
        assert!(matches!(
            verdict(
                json!({}),
                &[("permit out ip from 300.1.1.1 to assigned", "DOWNLINK")]
            ),
            Verdict::NotEnforced("INCOR_FLOW_INFO", _)
        ));
    }

    /// TS 23.501 §5.7.1.9: a rule with no MBR before an enforced one keeps its packets from
    /// that rule's PDRs; one after every enforced rule needs no PDR, and the default flow's
    /// match-all never gets one.
    #[test]
    fn a_rule_with_nothing_to_enforce_gets_pdrs_before_an_enforced_one_2665() {
        let none = json!({ "maxbrDl": null });
        let any = "permit out ip from any to assigned";
        let d = decisions(&[
            ("before", 50, &[(AF, "DOWNLINK")], none.clone()),
            ("slow", 60, &[(any, "DOWNLINK")], json!({})),
            ("after", 70, &[(AF, "DOWNLINK")], none.clone()),
            ("whole", 40, &[(any, "BIDIRECTIONAL")], none.clone()),
        ]);
        let p = with_flow(|f| plan(&d, f, "ref"));
        let got: Vec<(&str, u64)> = p
            .rules
            .iter()
            .map(|r| (r.rule_id.as_str(), r.mbr_dl_bps))
            .collect();
        assert_eq!(got, [("before", 70_000_000), ("slow", 10_000_000)]);
        assert!(p.not_enforced.is_empty());
        let alone = decisions(&[("before", 50, &[(AF, "DOWNLINK")], none)]);
        assert!(with_flow(|f| plan(&alone, f, "ref")).rules.is_empty());
    }

    /// Without the uplink F-TEID (a session restored from an old snapshot) the downlink is
    /// enforced alone, and a closed uplink gate is reported.
    #[test]
    fn without_the_uplink_f_teid_only_the_downlink_is_enforced_2665() {
        let judged = |status: &str, dir: &str| {
            let mut d = decisions(&[("A", 101, &[(AF, dir)], json!({}))]);
            d.apply(&json!({
                "pccRules": { "A": { "refTcData": ["tc"] } },
                "traffContDecs": { "tc": { "tcId": "tc", "flowStatus": status } },
            }));
            with_flow(|f| {
                let f = DefaultFlow {
                    of_bearers: &[],
                    address: [10, 45, 0, 2].into(),
                    ethernet: None,
                    qfi: 5,
                    uplink: false,
                    five_qi: f.five_qi,
                    arp: f.arp,
                    ambr_ul_bps: f.ambr_ul_bps,
                    ambr_dl_bps: f.ambr_dl_bps,
                };
                judge("A", "ref", d.pcc_rules["A"].as_object().unwrap(), &d, &f)
            })
        };
        assert_eq!(judged("ENABLED", "BIDIRECTIONAL"), enforced(&[AF], &[]));
        match judged("DISABLED", "BIDIRECTIONAL") {
            Verdict::Enforce(e) => assert_eq!(
                (e.dl_closed, e.ul_closed, e.ul_flows.len(), e.partly),
                (true, false, 0, Some("NF_MAL"))
            ),
            v => panic!("{v:?}"),
        }
        assert!(matches!(
            judged("DISABLED", "UPLINK"),
            Verdict::NotEnforced("NF_MAL", _)
        ));
    }

    /// #2877: what each `flowStatus` makes of a rule: the gates closed and the flows at the
    /// UPF, each (uplink, downlink), and the code of what is not enforced; or the code of a
    /// rule not enforced at all.
    #[test]
    fn a_flow_status_closes_the_gates_of_a_rule_2877() {
        const ALL: &str = "permit out ip from any to assigned";
        type Got = ((bool, bool), (usize, usize), Option<&'static str>);
        let got = |status: &str, flows: &[(&str, &str)], qos: Value| {
            let mut d = decisions(&[("A", 101, flows, qos)]);
            d.apply(&json!({
                "pccRules": { "A": { "refTcData": ["tc"] } },
                "traffContDecs": { "tc": { "tcId": "tc", "flowStatus": status } },
            }));
            let verdict =
                with_flow(|f| judge("A", "ref", d.pcc_rules["A"].as_object().unwrap(), &d, f));
            match verdict {
                Verdict::Enforce(e) => Some(Ok((
                    (e.ul_closed, e.dl_closed),
                    (e.ul_flows.len(), e.dl_flows.len()),
                    e.partly,
                ))),
                Verdict::NotEnforced(code, _) => Some(Err::<Got, _>(code)),
                Verdict::Nothing(..) => None,
            }
        };
        let (down, both, up) = (
            [(AF, "DOWNLINK")],
            [(AF, "BIDIRECTIONAL")],
            [(AF, "UPLINK")],
        );
        for (status, ul, dl) in [
            ("ENABLED", false, false),
            ("ENABLED-UPLINK", false, true),
            ("ENABLED-DOWNLINK", true, false),
            ("DISABLED", true, true),
        ] {
            let on = |flows| got(status, flows, json!({ "maxbrUl": "1 Mbps" }));
            assert_eq!(on(&down), Some(Ok(((false, dl), (0, 1), None))), "{status}");
            assert_eq!(on(&both), Some(Ok(((ul, dl), (1, 1), None))), "{status}");
            assert_eq!(on(&up), Some(Ok(((ul, false), (1, 0), None))), "{status}");
        }
        assert_eq!(got("REMOVED", &both, json!({})), Some(Err("NF_MAL")));
        // A closed gate needs no MBR and no QoS flow, and takes a match-all rule too.
        let all = [(ALL, "BIDIRECTIONAL")];
        for qos in [json!({ "maxbrDl": null }), json!({ "5qi": 130 })] {
            for flows in [&both, &all] {
                assert_eq!(
                    got("DISABLED", flows, qos.clone()),
                    Some(Ok(((true, true), (1, 1), None)))
                );
            }
        }
        let fast = json!({ "maxbrDl": "1 Gbps" });
        assert_eq!(got("ENABLED", &all, fast.clone()), None, "the default flow");
        assert_eq!(
            got("ENABLED-DOWNLINK", &all, fast),
            Some(Ok(((true, false), (1, 1), None)))
        );
        // The open direction of a rule that can be bound to no QoS flow is reported.
        for (status, gates, flows) in [
            ("ENABLED-DOWNLINK", (true, false), (1, 0)),
            ("ENABLED-UPLINK", (false, true), (0, 1)),
        ] {
            assert_eq!(
                got(status, &both, json!({ "5qi": 130 })),
                Some(Ok((gates, flows, Some("NO_QOS_FLOW_BOUND")))),
                "{status}"
            );
        }
        // What a closed gate would let pass is reported.
        assert_eq!(
            got("DISABLED", &[(AF, "UPLINK"); 9], json!({})),
            Some(Ok((
                (true, false),
                (MAX_FLOWS_PER_RULE, 0),
                Some("RES_LIM")
            )))
        );
    }

    /// #2877: a gate that closes or opens is an Update QER of the rule, nothing else.
    #[test]
    fn a_gate_change_updates_the_qer_of_the_rule_2877() {
        let open = rule("A", 101, &[AF], (30, 10), &[0x200], 0x200);
        let closed = |ul_closed, dl_closed| SdfRule {
            dl_closed,
            ul_closed,
            ..open.clone()
        };
        for (from, to, gate) in [
            (closed(false, false), closed(false, true), (1, 0)),
            (closed(false, true), closed(true, false), (0, 1)),
            (closed(true, false), closed(false, false), (0, 0)),
        ] {
            let u = update_rules(&[from], &Unconfirmed::default(), vec![to]);
            assert_eq!(create_qers(&u.update_qers, 5)[0].gate_status, gate);
            assert!(u.create_dl_pdrs.is_empty() && u.create_ul_pdrs.is_empty());
            assert!(u.remove_pdr_ids.is_empty());
        }
    }

    /// A flow description of an IP version that the session does not have is not enforced, alone
    /// or beside one of a version that it has.
    #[test]
    fn a_flow_of_another_ip_version_is_not_enforced_2315() {
        let v6 = "permit out ip from 2001:db8::1 to assigned";
        let prefix = "2001:db8:45::".parse().ok();
        let (four, six) = ([10, 45, 0, 2], [0; 4]);
        for (address, enforced) in [
            (SessionAddress::of(four, None), vec![AF]),
            (SessionAddress::of(six, prefix), vec![v6]),
            (SessionAddress::of(four, prefix), vec![v6, AF]),
        ] {
            let got = |flows: &[(&str, &str)]| {
                let d = decisions(&[("A", 101, flows, json!({}))]);
                let rule = d.pcc_rules["A"].as_object().unwrap();
                with_flow(|f| judge("A", "ref", rule, &d, &DefaultFlow { address, ..*f }))
            };
            match got(&[(v6, "DOWNLINK"), (AF, "DOWNLINK")]) {
                Verdict::Enforce(e) => assert_eq!(e.dl_flows, enforced),
                other => panic!("{other:?}"),
            }
            for one in [v6, AF] {
                match got(&[(one, "DOWNLINK")]) {
                    Verdict::Enforce(e) => assert_eq!(e.dl_flows, [one]),
                    Verdict::NotEnforced(code, _) => {
                        assert!(!enforced.contains(&one), "{one}");
                        assert_eq!(code, "INCOR_FLOW_INFO");
                    }
                    other => panic!("{other:?}"),
                }
            }
        }
    }

    /// #2315 review m1: a single rule enforces at most `MAX_FLOWS_PER_RULE` (8)
    /// downlink flow descriptions; a 9th is dropped.
    #[test]
    fn a_rule_stops_at_eight_downlink_flows_2315() {
        let descs: Vec<String> = (1..=9)
            .map(|n| format!("permit out ip from 192.0.2.{n} to assigned"))
            .collect();
        let flows: Vec<(&str, &str)> = descs.iter().map(|s| (s.as_str(), "DOWNLINK")).collect();
        let d = decisions(&[("A", 101, &flows, json!({}))]);
        let planned = with_flow(|f| plan(&d, f, "ref")).rules;
        assert_eq!(planned.len(), 1);
        assert_eq!(planned[0].dl_flows.len(), MAX_FLOWS_PER_RULE);
        assert_eq!(planned[0].dl_pdr_ids.len(), MAX_FLOWS_PER_RULE);
        assert_eq!(planned[0].dl_flows, descs[..MAX_FLOWS_PER_RULE]);
    }

    /// The plan: the rules in rule-id order, PDR IDs from 0x200 one per flow, a QER
    /// each from 0x200, MBR UL the Session-AMBR's when the rule gives none; rules not
    /// enforced take no ID; past 16 rules, none more. Each rule not enforced is
    /// listed with its failure code (#2315 review R2 m6): C can be bound to no QoS flow
    /// (NO_QOS_FLOW_BOUND), r16-r19 are past 16 (RES_LIM).
    ///
    /// REVERT-VERIFIED (m6): without `refuse` in the NotEnforced arm, or in the
    /// MAX_RULES arm, the `not_enforced` assertions fail.
    #[test]
    fn the_plan_allocates_ids_in_rule_order_and_stops_at_sixteen_rules_2315() {
        let b = "permit out 17 from 192.0.2.2 to assigned";
        let d = decisions(&[
            ("B", 102, &[(b, "DOWNLINK")], json!({ "maxbrUl": "2 Mbps" })),
            ("A", 101, &[(AF, "DOWNLINK"), (b, "DOWNLINK")], json!({})),
            ("C", 103, &[(AF, "DOWNLINK")], json!({ "5qi": 130 })),
        ]);
        let plan_ = with_flow(|f| plan(&d, f, "ref"));
        assert_eq!(
            plan_.not_enforced,
            vec![NotEnforcedRule {
                rule_id: "C".into(),
                failure_code: "NO_QOS_FLOW_BOUND",
            }]
        );
        let planned = plan_.rules;
        assert_eq!(
            planned,
            vec![
                SdfRule {
                    rule_id: "A".into(),
                    precedence: 101,
                    dl_pdr_ids: vec![0x200, 0x201],
                    dl_flows: vec![AF.into(), b.into()],
                    qer_id: 0x200,
                    mbr_ul_bps: 30_000_000,
                    mbr_dl_bps: 10_000_000,
                    dl_closed: false,
                    ul_pdr_ids: Vec::new(),
                    ul_flows: Vec::new(),
                    ul_closed: false,
                    partly: None,
                    flow: None,
                    ue: None,
                },
                SdfRule {
                    rule_id: "B".into(),
                    precedence: 102,
                    dl_pdr_ids: vec![0x202],
                    dl_flows: vec![b.into()],
                    qer_id: 0x201,
                    mbr_ul_bps: 2_000_000,
                    mbr_dl_bps: 10_000_000,
                    dl_closed: false,
                    ul_pdr_ids: Vec::new(),
                    ul_flows: Vec::new(),
                    ul_closed: false,
                    partly: None,
                    flow: None,
                    ue: None,
                },
            ]
        );
        let ids: Vec<String> = (0..20).map(|n| format!("r{n:02}")).collect();
        let many: Vec<(&str, u32, &[(&str, &str)], Value)> = ids
            .iter()
            .map(|id| (id.as_str(), 101, &[(AF, "DOWNLINK")][..], json!({})))
            .collect();
        let plan_ = with_flow(|f| plan(&decisions(&many), f, "ref"));
        assert_eq!(
            plan_.not_enforced_ids(),
            ["r16", "r17", "r18", "r19"],
            "past 16"
        );
        assert!(plan_
            .not_enforced
            .iter()
            .all(|n| n.failure_code == "RES_LIM"));
        let planned = plan_.rules;
        assert_eq!(planned.len(), MAX_RULES);
        assert_eq!(planned.last().unwrap().rule_id, "r15");
        assert_eq!(planned.last().unwrap().qer_id, 0x20f);
    }

    /// #2665: the UE has 16 packet filters for a session and no two QoS rules with one
    /// precedence. A rule past that has its flow, without a QoS rule for the UE.
    #[test]
    fn the_ue_gets_the_qos_rules_it_can_hold_2665() {
        let on_own = || json!({ "5qi": 7 });
        let hosts: Vec<String> = (1..=8)
            .map(|n| format!("permit out ip from 192.0.2.{n} to assigned"))
            .collect();
        let eight: Vec<(&str, &str)> = hosts
            .iter()
            .map(|f| (f.as_str(), "BIDIRECTIONAL"))
            .collect();
        let d = decisions(&[
            ("A", 101, &eight, on_own()),
            ("B", 102, &eight, on_own()),
            ("C", 101, &[(AF, "BIDIRECTIONAL")], on_own()),
            ("D", 103, &eight[..7], on_own()),
        ]);
        let planned = with_flow(|f| plan(&d, f, "ref"));
        assert_eq!(planned.flows.len(), 1);
        assert!(planned.not_enforced.is_empty());
        let filters = |r: &SdfRule| r.ue.as_ref().map(|u| u.filters.len());
        let ue: Vec<_> = planned.rules.iter().map(filters).collect();
        assert_eq!(ue, [Some(8), None, None, Some(7)]);
        let on = planned.flows[0].refs();
        assert!(planned.rules.iter().all(|r| r.flow == Some(on)));
    }

    /// #2315 review R2 m6 (TS 29.512 §4.2.4.15, FailureCode in §5.6.3.9): each rule
    /// not enforced, with the code it is reported with: no flow information
    /// MISS_FLOW_INFO, a QoS decision not held UNKNOWN_REF_ID, traffic not enabled
    /// NF_MAL, an unreadable flow description INCOR_FLOW_INFO, a 5QI that is no standardised
    /// one NO_QOS_FLOW_BOUND, a GBR one without a guaranteed rate UNSUCC_QOS_VAL. A rule the default flow enforces (no MBR) is not listed. The reports:
    /// one per status and code.
    ///
    /// REVERT-VERIFIED: with every `NotEnforced` arm giving NF_MAL, the code
    /// assertion fails; without `refuse` in the NotEnforced arm, the list is empty.
    #[test]
    fn each_rule_not_enforced_is_listed_with_its_failure_code_2315() {
        let mut d = decisions(&[
            ("A", 101, &[(AF, "DOWNLINK")], json!({ "5qi": 130 })),
            ("B", 102, &[("permit in", "UPLINK")], json!({})),
            ("C", 103, &[(AF, "DOWNLINK")], json!({})),
            ("D", 104, &[(AF, "DOWNLINK")], json!({})),
            ("E", 105, &[], json!({})),
            ("F", 106, &[(AF, "DOWNLINK")], json!({ "maxbrDl": null })),
            ("G", 107, &[(AF, "DOWNLINK")], json!({ "5qi": 1 })),
        ]);
        d.apply(&json!({
            "pccRules": {
                "C": { "refQosData": ["q-none"] },
                "D": { "refTcData": ["tc-D"] },
            },
            "traffContDecs": { "tc-D": { "tcId": "tc-D", "flowStatus": "REMOVED" } },
        }));
        let p = with_flow(|f| plan(&d, f, "ref"));
        assert!(p.rules.is_empty(), "{:?}", p.rules);
        let got: Vec<(&str, &str)> = p
            .not_enforced
            .iter()
            .map(|n| (n.rule_id.as_str(), n.failure_code))
            .collect();
        assert_eq!(
            got,
            [
                ("A", "NO_QOS_FLOW_BOUND"),
                ("B", "INCOR_FLOW_INFO"),
                ("C", "UNKNOWN_REF_ID"),
                ("D", "NF_MAL"),
                ("E", "MISS_FLOW_INFO"),
                ("G", "UNSUCC_QOS_VAL"),
            ]
        );
        let n = |id: &str, code: &'static str| NotEnforcedRule {
            rule_id: id.into(),
            failure_code: code,
        };
        assert_eq!(
            not_enforced_reports(
                &[
                    n("A", "NO_QOS_FLOW_BOUND"),
                    n("E", "MISS_FLOW_INFO"),
                    n("G", "NO_QOS_FLOW_BOUND")
                ],
                &[n("H", "NO_QOS_FLOW_BOUND")],
            ),
            vec![
                json!({ "pccRuleIds": ["A", "G"], "ruleStatus": "INACTIVE",
                        "failureCode": "NO_QOS_FLOW_BOUND" }),
                json!({ "pccRuleIds": ["E"], "ruleStatus": "INACTIVE",
                        "failureCode": "MISS_FLOW_INFO" }),
                json!({ "pccRuleIds": ["H"], "ruleStatus": "ACTIVE",
                        "failureCode": "NO_QOS_FLOW_BOUND" }),
            ]
        );
        assert!(not_enforced_reports(&[], &[]).is_empty());
    }

    /// The N4 rules of a plan: the QER with the rule's MBR and the flow's QFI, and a
    /// DL PDR per flow at the rule's precedence, Core, one SDF Filter, FAR 2, the
    /// rule's QER then the flow's, the session's URR. #2665: a UL PDR per uplink flow as PDR
    /// 1 is: Access, the session's F-TEID and QFI, the UE's address as source, the outer
    /// header removed, FAR 1.
    #[test]
    fn a_planned_rule_becomes_a_qer_and_its_pdrs_2315() {
        let rule = SdfRule {
            rule_id: "A".into(),
            precedence: 101,
            dl_pdr_ids: vec![0x200, 0x201],
            dl_flows: vec![AF.into(), "permit out 17 from 192.0.2.2 to assigned".into()],
            qer_id: 0x200,
            mbr_ul_bps: 30_000_000,
            mbr_dl_bps: 10_000_000,
            dl_closed: false,
            ul_pdr_ids: vec![0x400],
            ul_flows: vec![AF.into()],
            ul_closed: true,
            partly: None,
            flow: None,
            ue: None,
        };
        let qers = create_qers(std::slice::from_ref(&rule), 5);
        assert_eq!(
            (
                qers.len(),
                qers[0].qer_id,
                qers[0].mbr,
                qers[0].qfi,
                qers[0].gate_status
            ),
            (1, 0x200, Some((30_000_000, 10_000_000)), Some(5), (0, 1))
        );
        let (ue_ip, flow) = ([10, 45, 0, 7], FlowRefs { qer_id: 1, qfi: 5 });
        for (f_teid, choose, known) in [
            (FTeid::Choose(1), Some(1), None),
            (
                FTeid::Known(0x77, [10, 0, 0, 9]),
                None,
                Some((0x77, Some([10, 0, 0, 9]), None)),
            ),
        ] {
            let uplink = Uplink {
                f_teid,
                source_interface_type: Some(15),
            };
            let ul = create_ul_pdrs(std::slice::from_ref(&rule), ue_ip.into(), flow, 1, uplink);
            assert_eq!(ul.len(), 1);
            let p = &ul[0];
            assert_eq!(
                (p.pdr_id, p.precedence, p.source_interface),
                (0x400, 101, 0)
            );
            assert_eq!((p.f_teid_choose, p.f_teid), (choose, known));
            assert_eq!(p.source_interface_type, Some(15));
            assert_eq!(p.ue_ip_address, Some((Some(ue_ip), None, true)));
            assert_eq!((p.outer_header_removal, p.far_id), (Some(0), Some(1)));
            assert_eq!((p.qfi, p.sdf_filters.clone()), (Some(5), vec![AF.into()]));
            assert_eq!((p.qer_id, p.extra_qer_ids.clone()), (Some(0x200), vec![1]));
            assert_eq!(p.urr_ids, vec![1]);
        }
        let pdrs = create_dl_pdrs(&[rule], ue_ip.into(), flow, 1);
        assert_eq!(pdrs.len(), 2);
        for (p, (id, flow)) in pdrs.iter().zip([
            (0x200, AF),
            (0x201, "permit out 17 from 192.0.2.2 to assigned"),
        ]) {
            assert_eq!(
                (
                    p.pdr_id,
                    p.precedence,
                    p.source_interface,
                    p.sdf_filters.clone(),
                    p.far_id,
                    p.qer_id,
                    p.extra_qer_ids.clone(),
                    p.urr_ids.clone(),
                    p.ue_ip_address,
                ),
                (
                    id,
                    101,
                    1,
                    vec![flow.to_string()],
                    Some(2),
                    Some(0x200),
                    vec![1],
                    vec![1],
                    Some((Some([10, 45, 0, 7]), None, false)),
                )
            );
        }
    }

    // ---- the second slice: an UpdateNotify's rules against those installed ----

    const B: &str = "permit out 17 from 192.0.2.2 to assigned";
    const C: &str = "permit out 6 from 192.0.2.3 to assigned 443";

    /// A planned or installed rule: `id` at `precedence` over `flows`, MBR UL/DL
    /// `mbr` Mbps, with `pdrs` and `qer` (what [`update`] overwrites in a plan).
    fn rule(
        id: &str,
        precedence: u32,
        flows: &[&str],
        mbr: (u64, u64),
        pdrs: &[u16],
        qer: u32,
    ) -> SdfRule {
        SdfRule {
            rule_id: id.into(),
            precedence,
            dl_pdr_ids: pdrs.to_vec(),
            dl_flows: flows.iter().map(|f| f.to_string()).collect(),
            qer_id: qer,
            mbr_ul_bps: mbr.0 * 1_000_000,
            mbr_dl_bps: mbr.1 * 1_000_000,
            dl_closed: false,
            ul_pdr_ids: Vec::new(),
            ul_flows: Vec::new(),
            ul_closed: false,
            partly: None,
            flow: None,
            ue: None,
        }
    }

    /// With nothing installed (the establishment's case), every planned rule is
    /// created with the IDs [`plan`] gave it.
    #[test]
    fn with_nothing_installed_each_planned_rule_is_created_with_the_plan_s_ids_2315() {
        let d = decisions(&[
            ("B", 102, &[(B, "DOWNLINK")], json!({ "maxbrUl": "2 Mbps" })),
            ("A", 101, &[(AF, "DOWNLINK"), (B, "DOWNLINK")], json!({})),
        ]);
        let planned = with_flow(|f| plan(&d, f, "ref")).rules;
        let u = update_rules(&[], &Unconfirmed::default(), planned.clone());
        assert_eq!(u.rules, planned);
        assert_eq!(u.create_qers, planned);
        assert_eq!(u.create_dl_pdrs, planned);
        assert!(u.create_ul_pdrs.is_empty());
        assert!(u.update_qers.is_empty() && u.remove_pdr_ids.is_empty());
        assert!(u.remove_qer_ids.is_empty() && u.removed.is_empty());
        assert!(!u.is_empty());
    }

    /// The same rules again: nothing to change, the IDs installed kept, even when the
    /// plan numbered them otherwise.
    #[test]
    fn the_rules_installed_planned_again_change_nothing_2315() {
        let installed = vec![
            rule("A", 101, &[AF], (1, 10), &[0x203], 0x205),
            rule("B", 102, &[B, C], (1, 20), &[0x200, 0x207], 0x200),
        ];
        let planned = vec![
            rule("A", 101, &[AF], (1, 10), &[0x200], 0x200),
            rule("B", 102, &[B, C], (1, 20), &[0x201, 0x202], 0x201),
        ];
        let u = update_rules(&installed, &Unconfirmed::default(), planned);
        assert!(u.is_empty(), "{u:?}");
        assert_eq!(u.rules, installed);
    }

    /// Each kind of change, in one decision: A's MBR changes (an Update QER, its PDR
    /// kept), B's flows change (its PDRs replaced under new IDs, its QER kept), C's
    /// precedence changes (the same), D is gone (its PDRs and QER removed), E is new
    /// (a QER and a PDR). New IDs are the lowest no installed rule holds, so none is
    /// one a Remove of the same message frees.
    #[test]
    fn a_changed_mbr_flow_or_precedence_a_gone_rule_and_a_new_one_2315() {
        let installed = vec![
            rule("A", 101, &[AF], (1, 10), &[0x200], 0x200),
            rule("B", 102, &[B], (1, 20), &[0x201], 0x201),
            rule("C", 103, &[C], (1, 30), &[0x202], 0x202),
            rule("D", 104, &[AF, B], (1, 40), &[0x203, 0x204], 0x203),
        ];
        let planned = vec![
            rule("A", 101, &[AF], (1, 5), &[], 0),
            rule("B", 102, &[B, C], (1, 20), &[], 0),
            rule("C", 110, &[C], (1, 30), &[], 0),
            rule("E", 105, &[AF], (2, 50), &[], 0),
        ];
        let u = update_rules(&installed, &Unconfirmed::default(), planned);
        let after = vec![
            rule("A", 101, &[AF], (1, 5), &[0x200], 0x200),
            rule("B", 102, &[B, C], (1, 20), &[0x205, 0x206], 0x201),
            rule("C", 110, &[C], (1, 30), &[0x207], 0x202),
            rule("E", 105, &[AF], (2, 50), &[0x208], 0x204),
        ];
        assert_eq!(u.rules, after);
        assert_eq!(u.update_qers, vec![after[0].clone()]);
        assert_eq!(u.create_dl_pdrs, after[1..].to_vec());
        assert_eq!(u.create_qers, vec![after[3].clone()]);
        assert_eq!(u.remove_pdr_ids, vec![0x201, 0x202, 0x203, 0x204]);
        assert_eq!(u.remove_qer_ids, vec![0x203]);
        assert_eq!(u.removed, vec!["D".to_string()]);
    }

    /// #2665: the PDRs of the two directions are kept and replaced apart: a new uplink flow
    /// leaves the downlink PDR, a new precedence replaces both, and a rule gone removes both.
    /// The new ones are in the modification, on the session's F-TEID, and among the IDs a
    /// timeout leaves unconfirmed.
    #[test]
    fn each_direction_s_pdrs_are_replaced_on_their_own_2665() {
        let both = |precedence, ul: &[&str], ul_ids: &[u16]| SdfRule {
            ul_flows: ul.iter().map(|f| f.to_string()).collect(),
            ul_pdr_ids: ul_ids.to_vec(),
            ..rule("A", precedence, &[AF], (1, 10), &[0x200], 0x200)
        };
        let installed = [both(101, &[AF], &[0x400])];
        let none = Unconfirmed::default();
        let u = update_rules(&installed, &none, vec![both(101, &[AF, B], &[])]);
        assert_eq!(u.rules, [both(101, &[AF, B], &[0x401, 0x402])]);
        assert!(u.create_dl_pdrs.is_empty() && u.create_qers.is_empty());
        assert_eq!(u.remove_pdr_ids, vec![0x400]);
        assert_eq!(u.failed_rule_ids(), ["A"]);
        assert_eq!(none.and_created_by(&u).pdr_ids, vec![0x401, 0x402]);
        let uplink = Uplink {
            f_teid: FTeid::Known(0x77, [10, 0, 0, 9]),
            source_interface_type: None,
        };
        let flow = FlowRefs { qer_id: 1, qfi: 1 };
        let m = u.modification([10, 45, 0, 7].into(), flow, 1, Some(uplink));
        let got: Vec<_> = m.create_pdrs.iter().map(|p| (p.pdr_id, p.f_teid)).collect();
        let f_teid = Some((0x77, Some([10, 0, 0, 9]), None));
        assert_eq!(got, [(0x401, f_teid), (0x402, f_teid)]);

        let u = update_rules(&installed, &none, vec![both(90, &[AF], &[])]);
        assert_eq!(u.remove_pdr_ids, vec![0x200, 0x400]);
        assert_eq!((u.create_dl_pdrs.len(), u.create_ul_pdrs.len()), (1, 1));
        assert_eq!(
            update_rules(&installed, &none, vec![]).remove_pdr_ids,
            [0x200, 0x400]
        );
        // A rule from before #2665 gets its uplink PDRs with the next decision.
        let u = update_rules(&[both(101, &[], &[])], &none, vec![both(101, &[AF], &[])]);
        assert_eq!(u.create_ul_pdrs[0].ul_pdr_ids, vec![0x400]);
        assert!(u.remove_pdr_ids.is_empty() && u.create_dl_pdrs.is_empty());
    }

    /// #2508: the rules an update changes are the held ones with a new MBR, flow
    /// descriptions or precedence; not a new rule, a gone one or an untouched one.
    #[test]
    fn the_changed_rules_are_the_held_ones_with_a_new_mbr_flow_or_precedence_2508() {
        let installed = vec![
            rule("A", 101, &[AF], (1, 10), &[0x200], 0x200),
            rule("B", 102, &[B], (1, 20), &[0x201], 0x201),
            rule("C", 103, &[C], (1, 30), &[0x202], 0x202),
            rule("D", 104, &[AF], (1, 40), &[0x203], 0x203),
            rule("F", 106, &[C], (1, 60), &[0x204], 0x204),
        ];
        let planned = vec![
            rule("A", 101, &[AF], (1, 5), &[], 0),
            rule("B", 102, &[B, C], (1, 20), &[], 0),
            rule("C", 110, &[C], (1, 30), &[], 0),
            rule("E", 105, &[AF], (2, 50), &[], 0),
            rule("F", 106, &[C], (1, 60), &[], 0),
        ];
        let u = update_rules(&installed, &Unconfirmed::default(), planned);
        let changed: Vec<&str> = u.changed().iter().map(|r| r.rule_id.as_str()).collect();
        assert_eq!(changed, ["A", "B", "C"]);
        let created: Vec<&str> = u.create_qers.iter().map(|r| r.rule_id.as_str()).collect();
        assert_eq!(created, ["E"]);

        // Before the send, one Requesting line per rule to install or change; once
        // the UPF accepted it, Installed, Changed and Removed: all on its SEID.
        let (before, after) = u.log_lines("9", 0x2);
        let head = |l: &String| l.split(':').next().unwrap_or_default().to_string();
        assert_eq!(
            before.iter().map(head).collect::<Vec<_>>(),
            [
                "Requesting PCF PCC rule E on ref=9 (SEID=0x2)",
                "Requesting PCF PCC rule A on ref=9 (SEID=0x2)",
                "Requesting PCF PCC rule B on ref=9 (SEID=0x2)",
                "Requesting PCF PCC rule C on ref=9 (SEID=0x2)",
            ]
        );
        assert_eq!(
            after.iter().map(head).collect::<Vec<_>>(),
            [
                "Installed PCF PCC rule E on ref=9 (SEID=0x2)",
                "Changed PCF PCC rule A on ref=9 (SEID=0x2)",
                "Changed PCF PCC rule B on ref=9 (SEID=0x2)",
                "Changed PCF PCC rule C on ref=9 (SEID=0x2)",
                "Removed PCF PCC rule D on ref=9 (SEID=0x2)",
            ]
        );
        assert_eq!(
            after[0],
            "Installed PCF PCC rule E on ref=9 (SEID=0x2): DL SDF PDRs [520] at precedence \
             105, QER 517 MBR UL/DL=2000000/50000000 bps"
        );
    }

    /// #2508: the PCC rule lines name the UPF's SEID in upfd's `{:#x}` form, so the
    /// SEID of smfd's line is the one in upfd's `Installed N QERs for SEID=…`.
    #[test]
    fn the_rule_lines_name_the_upf_seid_as_upfd_does_2508() {
        let r = rule("PccRule-af-1-7-1", 101, &[AF], (0, 1), &[0x200], 0x200);
        let upfd = format!("Installed 1 QERs for SEID={:#x}", 0x2u64);
        assert_eq!(
            rule_line("Installed", &r, "7", Some(2)),
            "Installed PCF PCC rule PccRule-af-1-7-1 on ref=7 (SEID=0x2): DL SDF PDRs [512] \
             at precedence 101, QER 512 MBR UL/DL=0/1000000 bps"
        );
        assert!(upfd.ends_with("SEID=0x2"));
        assert_eq!(
            rule_line("Requesting", &r, "7", Some(0x1_0000_0000_0002)),
            "Requesting PCF PCC rule PccRule-af-1-7-1 on ref=7 (SEID=0x1000000000002): DL SDF \
             PDRs [512] at precedence 101, QER 512 MBR UL/DL=0/1000000 bps"
        );
        // Before an establishment the UPF has given no SEID: none is named.
        assert_eq!(
            rule_line("Requesting", &r, "7", None),
            "Requesting PCF PCC rule PccRule-af-1-7-1 on ref=7: DL SDF PDRs [512] at \
             precedence 101, QER 512 MBR UL/DL=0/1000000 bps"
        );
        assert_eq!(
            removed_line("PccRule-af-1-7-1", "7", 2),
            "Removed PCF PCC rule PccRule-af-1-7-1 on ref=7 (SEID=0x2)"
        );
    }

    /// #2508: no smfd log prints a SEID zero-padded (`0x0000000000000002`), which
    /// never matches upfd's `0x2` for the same session.
    #[test]
    fn no_smfd_source_formats_a_zero_padded_seid_2508() {
        let needle = concat!(":01", "6x}");
        let mut hits = Vec::new();
        let mut dirs = vec![std::path::PathBuf::from(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src"
        ))];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(&dir).expect("read src") {
                let path = entry.expect("entry").path();
                if path.is_dir() {
                    dirs.push(path);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    let text = std::fs::read_to_string(&path).expect("read source");
                    for (n, line) in text.lines().enumerate() {
                        if line.contains(needle) {
                            hits.push(format!("{}:{}", path.display(), n + 1));
                        }
                    }
                }
            }
        }
        assert!(hits.is_empty(), "zero-padded SEID formats: {hits:?}");
    }

    /// The IDs a removal freed are taken again by a later decision, so they stay
    /// bounded whatever the number of notifies: a rule replaced by another a
    /// thousand times never takes an ID above 0x201.
    #[test]
    fn the_ids_a_removal_freed_are_taken_again_by_a_later_decision_2315() {
        let mut installed = vec![rule("A", 101, &[AF], (1, 10), &[0x200], 0x200)];
        for n in 0..1000 {
            let id = format!("R{}", n % 2);
            let u = update_rules(
                &installed,
                &Unconfirmed::default(),
                vec![rule(&id, 101, &[AF], (1, 10), &[], 0)],
            );
            assert_eq!(u.removed.len(), 1, "{n}");
            assert!(
                u.rules[0].dl_pdr_ids[0] <= 0x201 && u.rules[0].qer_id <= 0x201,
                "{n}: {u:?}"
            );
            installed = u.rules;
        }
        let u = update_rules(&installed, &Unconfirmed::default(), Vec::new());
        assert_eq!(u.rules, Vec::new());
        assert_eq!(u.removed.len(), 1);
    }

    /// #2315 review R2 m7: the IDs a timed-out modification was to create are given
    /// to no new rule and removed with the next modification; `and_created_by` adds a
    /// failed update's creations to them.
    ///
    /// REVERT-VERIFIED: without the unconfirmed PDR IDs in the taken set, B takes PDR
    /// 0x201; without their removal, `remove_pdr_ids` is empty.
    #[test]
    fn unconfirmed_ids_are_not_reused_and_are_removed_next_2315() {
        let installed = vec![rule("A", 101, &[AF], (1, 10), &[0x200], 0x200)];
        let unconfirmed = Unconfirmed {
            pdr_ids: vec![0x201],
            qer_ids: vec![0x201],
        };
        let u = update_rules(
            &installed,
            &unconfirmed,
            vec![
                rule("A", 101, &[AF], (1, 10), &[], 0),
                rule("B", 102, &[B], (1, 20), &[], 0),
            ],
        );
        assert_eq!(u.create_qers.len(), 1);
        assert_eq!(
            (
                u.create_qers[0].qer_id,
                u.create_dl_pdrs[0].dl_pdr_ids.clone()
            ),
            (0x202, vec![0x202]),
            "past the unconfirmed IDs"
        );
        assert_eq!(u.remove_pdr_ids, vec![0x201]);
        assert_eq!(u.remove_qer_ids, vec![0x201]);
        assert!(u.removed.is_empty(), "no rule removed");
        assert_eq!(
            unconfirmed.and_created_by(&u),
            Unconfirmed {
                pdr_ids: vec![0x201, 0x202],
                qer_ids: vec![0x201, 0x202],
            }
        );
        let nothing = update_rules(
            &installed,
            &Unconfirmed::default(),
            vec![installed[0].clone()],
        );
        assert!(nothing.is_empty());
        let only_cleanup = update_rules(&installed, &unconfirmed, vec![installed[0].clone()]);
        assert!(
            !only_cleanup.is_empty(),
            "the removal alone is a modification"
        );
    }

    /// The Session Modification of an update: Create QERs and Update QERs at the
    /// flow's QFI, Create PDRs through the flow's QER, and the Removes.
    #[test]
    fn an_update_becomes_one_session_modification_2315() {
        let installed = vec![
            rule("A", 101, &[AF], (1, 10), &[0x200], 0x200),
            rule("D", 104, &[B], (1, 40), &[0x201], 0x201),
        ];
        let u = update_rules(
            &installed,
            &Unconfirmed::default(),
            vec![
                rule("A", 101, &[AF], (1, 5), &[], 0),
                rule("E", 105, &[C], (2, 50), &[], 0),
            ],
        );
        let m = u.modification(
            [10, 45, 0, 7].into(),
            FlowRefs { qer_id: 2, qfi: 9 },
            1,
            None,
        );
        let qers = |q: &[QerParams]| -> Vec<(u32, Option<(u64, u64)>, Option<u8>)> {
            q.iter().map(|q| (q.qer_id, q.mbr, q.qfi)).collect()
        };
        assert_eq!(
            qers(&m.create_qers),
            vec![(0x202, Some((2_000_000, 50_000_000)), Some(9))]
        );
        assert_eq!(
            qers(&m.update_qers),
            vec![(0x200, Some((1_000_000, 5_000_000)), Some(9))]
        );
        assert_eq!(m.remove_qer_ids, vec![0x201]);
        assert_eq!(m.remove_pdr_ids, vec![0x201]);
        assert_eq!(
            m.create_pdrs
                .iter()
                .map(|p| (
                    p.pdr_id,
                    p.precedence,
                    p.sdf_filters.clone(),
                    p.qer_id,
                    p.extra_qer_ids.clone()
                ))
                .collect::<Vec<_>>(),
            vec![(0x202, 105, vec![C.to_string()], Some(0x202), vec![2])]
        );
        assert!(m.update_pdrs.is_empty() && m.replace_pdrs.is_empty() && m.create_fars.is_empty());
    }

    /// #2315: a failed modification reports new installs as `INACTIVE` and modified
    /// rules as `ACTIVE` (TS 29.512 §4.2.3.16), mapping PFCP cause 75 to `RES_LIM`
    /// and other errors to `NF_MAL`; a removed rule is not reported (R2 m2: "the
    /// removal of a PCC rule shall never fail").
    #[test]
    fn failed_modification_builds_inactive_and_active_rule_reports_2315() {
        let installed = vec![
            rule("A", 101, &[AF], (1, 10), &[0x200], 0x200),
            rule("D", 104, &[B], (1, 40), &[0x201], 0x201),
        ];
        let u = update_rules(
            &installed,
            &Unconfirmed::default(),
            vec![
                rule("A", 101, &[AF], (1, 5), &[], 0),
                rule("E", 105, &[C], (2, 50), &[], 0),
            ],
        );
        let res_lim = anyhow::Error::new(crate::pfcp_path::PfcpRequestError::Rejected {
            cause: 75,
            offending_ie: None,
        });
        // #2315 review R2 m2: D, removed, is in no report (a removal never fails).
        assert_eq!(
            u.on_failure("ref-1", 0x10, &res_lim),
            vec![
                json!({
                    "pccRuleIds": ["E"],
                    "ruleStatus": "INACTIVE",
                    "failureCode": "RES_LIM",
                }),
                json!({
                    "pccRuleIds": ["A"],
                    "ruleStatus": "ACTIVE",
                    "failureCode": "RES_LIM",
                }),
            ]
        );
        // m3: the rules held as before are those reported, not D.
        assert_eq!(u.failed_rule_ids(), vec!["E".to_string(), "A".to_string()]);
        // A rule removed alone: nothing to report.
        let only_removed = update_rules(&installed[..1], &Unconfirmed::default(), Vec::new());
        assert_eq!(only_removed.removed, vec!["A".to_string()]);
        assert!(only_removed.on_failure("ref-1", 0x10, &res_lim).is_empty());
        assert!(only_removed.failed_rule_ids().is_empty());
        let timeout =
            anyhow::Error::new(crate::pfcp_path::PfcpRequestError::Timeout { attempts: 3 });
        assert_eq!(
            u.on_failure("ref-1", 0x10, &timeout)[0]["failureCode"],
            "NF_MAL"
        );
    }
}
