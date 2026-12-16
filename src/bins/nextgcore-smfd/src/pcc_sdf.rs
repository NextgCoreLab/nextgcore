//! #2315: the PCF's PCC rules enforced at the UPF.
//!
//! TS 23.501 §5.7.1.5: for each PCC rule bound to a QoS flow the SMF gives the UPF a
//! DL PDR with the DL part of the SDF template and an UL PDR with the UL part, both
//! at the rule's precedence, with the QoS information, an MBR for the SDF among it.
//! For a Non-GBR QoS flow that MBR is optional and enforced in the UPF (§5.7.1.8).
//! Before #2315 smfd parsed the rules and enforced none.
//!
//! This is the first slice, behind `smf.policy.pcc_sdf_enforcement` (off by default
//! for 0.2.0, DECISIONS.md 2026-12-08): the rules of the PCF's create answer, put in
//! the PFCP Session Establishment. A rule is enforced when:
//! - it is bound to the session's default QoS flow (TS 23.503 §6.1.3.2.4): its QoS
//!   decision carries `defQosFlowIndication: true` (TS 29.512 §4.2.6.2.10), or the
//!   authorized default 5QI and ARP and none of QNC, Priority Level, Averaging Window
//!   and Maximum Data Burst Volume. Any other rule needs a QoS flow of its own, which
//!   this SMF does not set up: WARN, not enforced;
//! - its traffic is enabled (`flowStatus` ENABLED or ENABLED-DOWNLINK, or no traffic
//!   control decision; DISABLED, ENABLED-UPLINK and REMOVED leave the rule's
//!   downlink un-policed and QER gates stay open);
//! - it has a downlink MBR (`maxbrDl`).
//!
//! What it gets: for each downlink flow description (`flowDirection` DOWNLINK,
//! BIDIRECTIONAL, UNSPECIFIED or none), a DL PDR at the rule's precedence, Source
//! Interface Core, the description as received (TS 29.244 §5.2.1A.2A), toward FAR 2,
//! through the rule's own QER (its MBR) and the flow's QER (the Session-AMBR),
//! counted by the session's URR. One PDR per description, because upfd reads one SDF
//! Filter per PDI. A match-all description is the default flow's whole downlink,
//! which PDR 2 already is, so it gets no PDR of its own.
//!
//! Not in this slice:
//! - the UL PDRs. They need PDR 1's F-TEID (a shared CHOOSE ID at the establishment),
//!   and upfd does not swap source and destination for Source Interface Access as
//!   §5.2.1A.2A asks, so an uplink filter would not match there. A rule with an
//!   uplink part is WARNed;
//! - the rules of an UpdateNotify: the diff against what is installed, the PFCP
//!   failure path and its retry.

use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::{Map, Value};

use crate::n4_build::{PdrParams, QerParams};
use crate::policy::{parse_bitrate, Arp, PccDecisions};

static ENABLED: AtomicBool = AtomicBool::new(false);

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
/// QERs 1, 2 for XR, 0x10 + EBI).
pub(crate) const SDF_ID_BASE: u16 = 0x200;
/// At most this many PCC rules enforced on a session; past it, WARN.
pub(crate) const MAX_RULES: usize = 16;
/// At most this many downlink flow descriptions enforced per rule; past it, WARN.
pub(crate) const MAX_FLOWS_PER_RULE: usize = 8;

/// The session's default QoS flow as the PCF authorized it (`authDefQos`), and its
/// Session-AMBR.
pub(crate) struct DefaultFlow<'a> {
    pub five_qi: u8,
    pub arp: Option<&'a Arp>,
    pub ambr_ul_bps: u64,
    pub ambr_dl_bps: u64,
}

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
}

/// The PCC rules of `decisions` the UPF is to enforce on the default flow, in
/// rule-id order, their PDR and QER IDs allocated. Each rule not enforced is logged
/// with why.
pub(crate) fn plan(
    decisions: &PccDecisions,
    flow: &DefaultFlow,
    sm_context_ref: &str,
) -> Vec<SdfRule> {
    let mut ids: Vec<&String> = decisions.pcc_rules.keys().collect();
    ids.sort();
    let mut out: Vec<SdfRule> = Vec::new();
    let mut next_pdr = SDF_ID_BASE;
    for id in ids {
        let Some(rule) = decisions.pcc_rules.get(id).and_then(Value::as_object) else {
            continue;
        };
        let (precedence, (mbr_ul_bps, mbr_dl_bps), dl_flows, uplink) =
            match judge(id, sm_context_ref, rule, decisions, flow) {
                Verdict::Enforce {
                    precedence,
                    mbr,
                    dl_flows,
                    uplink,
                } => (precedence, mbr, dl_flows, uplink),
                Verdict::Nothing(why) => {
                    log::debug!("PCC rule {id} on ref={sm_context_ref}: nothing to enforce: {why}");
                    continue;
                }
                Verdict::NotEnforced(why) => {
                    log::warn!("PCC rule {id} on ref={sm_context_ref} not enforced: {why}");
                    continue;
                }
            };
        if out.len() == MAX_RULES {
            log::warn!(
                "PCC rule {id} on ref={sm_context_ref} not enforced: {MAX_RULES} rules are \
                 already enforced on the session"
            );
            continue;
        }
        if uplink {
            log::warn!(
                "PCC rule {id} on ref={sm_context_ref}: only its downlink is enforced \
                 (uplink SDF PDRs are not installed yet)"
            );
        }
        if let Some(other) = out.iter().find(|r| r.precedence == precedence) {
            log::warn!(
                "PCC rules {} and {id} on ref={sm_context_ref} share precedence {precedence}; \
                 their order at the UPF is undefined (TS 23.501 §5.7.1.9)",
                other.rule_id
            );
        }
        let count = dl_flows.len() as u16;
        let qer_id = u32::from(SDF_ID_BASE) + out.len() as u32;
        out.push(SdfRule {
            rule_id: id.clone(),
            precedence,
            dl_pdr_ids: (next_pdr..next_pdr + count).collect(),
            dl_flows,
            qer_id,
            mbr_ul_bps,
            mbr_dl_bps,
        });
        next_pdr += count;
    }
    out
}

/// The Create QERs of `rules`: each rule's MBR, packets marked with `qfi`, gates
/// open.
pub(crate) fn create_qers(rules: &[SdfRule], qfi: u8) -> Vec<QerParams> {
    rules
        .iter()
        .map(|r| QerParams {
            qer_id: r.qer_id,
            gate_status: (0, 0),
            mbr: Some((r.mbr_ul_bps, r.mbr_dl_bps)),
            gbr: None,
            qfi: Some(qfi),
        })
        .collect()
}

/// The Create PDRs of `rules`: a DL PDR per flow description toward FAR 2 and the
/// UE's `ue_ip`, through the rule's QER and the flow's `flow_qer_id`, counted by
/// `urr_id`.
pub(crate) fn create_pdrs(
    rules: &[SdfRule],
    ue_ip: [u8; 4],
    flow_qer_id: u32,
    urr_id: u32,
) -> Vec<PdrParams> {
    rules
        .iter()
        .flat_map(|r| {
            r.dl_pdr_ids
                .iter()
                .zip(&r.dl_flows)
                .map(move |(pdr_id, flow)| PdrParams {
                    pdr_id: *pdr_id,
                    precedence: r.precedence,
                    source_interface: 1, // Core
                    ue_ip_address: Some((Some(ue_ip), None, false)),
                    sdf_filters: vec![flow.clone()],
                    far_id: Some(2),
                    qer_id: Some(r.qer_id),
                    extra_qer_ids: vec![flow_qer_id],
                    urr_ids: vec![urr_id],
                    ..Default::default()
                })
        })
        .collect()
}

#[derive(Debug, PartialEq)]
enum Verdict {
    Enforce {
        precedence: u32,
        mbr: (u64, u64),
        dl_flows: Vec<String>,
        uplink: bool,
    },
    /// Nothing for the UPF beyond what the default flow has.
    Nothing(String),
    /// The PCF asks for something this SMF does not enforce.
    NotEnforced(String),
}

/// The first id of a rule's reference list (`refQosData`, `refTcData`).
fn first_ref<'a>(rule: &'a Map<String, Value>, member: &str) -> Option<&'a str> {
    rule.get(member)?.as_array()?.first()?.as_str()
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
        return NotEnforced("no precedence".into());
    };
    let Some(qos_id) = first_ref(rule, "refQosData") else {
        return NotEnforced("no QoS decision (refQosData)".into());
    };
    let Some(qos) = decisions.qos_decs.get(qos_id).and_then(Value::as_object) else {
        return NotEnforced(format!("its QoS decision {qos_id} is not held"));
    };
    // A rule without a traffic control decision is enabled (TS 29.512 §4.2.6.2.4).
    if let Some(tc_id) = first_ref(rule, "refTcData") {
        let status = decisions
            .traff_cont_decs
            .get(tc_id)
            .and_then(|t| t.get("flowStatus"))
            .and_then(Value::as_str)
            .unwrap_or("ENABLED");
        if !matches!(status, "ENABLED" | "ENABLED-DOWNLINK") {
            return NotEnforced(format!("flowStatus {status}"));
        }
    }
    if let Err(why) = binds_to_default_flow(qos, flow) {
        return NotEnforced(format!("needs a dedicated QoS flow: {why}"));
    }
    let rate = |member: &str| {
        qos.get(member)
            .and_then(Value::as_str)
            .and_then(parse_bitrate)
    };
    let Some(mbr_dl) = rate("maxbrDl") else {
        return Nothing("no downlink MBR".into());
    };
    let mbr_ul = rate("maxbrUl").unwrap_or(flow.ambr_ul_bps);
    let Some(infos) = rule
        .get("flowInfos")
        .and_then(Value::as_array)
        .filter(|f| !f.is_empty())
    else {
        return NotEnforced("no flow information (flowInfos)".into());
    };
    let mut dl_flows = Vec::new();
    let mut uplink = false;
    let mut match_all = false;
    for info in infos {
        // TS 29.512 §5.6.3.3: UNSPECIFIED applies both ways; none is taken as both.
        let direction = info
            .get("flowDirection")
            .and_then(Value::as_str)
            .unwrap_or("BIDIRECTIONAL");
        uplink |= direction != "DOWNLINK";
        if direction == "UPLINK" {
            continue;
        }
        let Some(desc) = info.get("flowDescription").and_then(Value::as_str) else {
            continue;
        };
        match nextgcore_ipfw::compile_rule(desc) {
            Ok(r) if is_match_all(&r) => match_all = true,
            // #2315 review MAJOR 1: upfd's PacketTuple::matches_rule compares IPv4 only,
            // so an IPv6 filter would match every IPv4 packet at the UPF, and this
            // session serves IPv4 only.
            Ok(r) if r.ipv6_src || r.ipv6_dst => log::warn!(
                "PCC rule {rule_id} on ref={sm_context_ref}: flow description {desc:?} not \
                 enforced: an IPv6 filter is not matched at the UPF yet"
            ),
            Ok(_) if dl_flows.len() < MAX_FLOWS_PER_RULE => dl_flows.push(desc.to_string()),
            Ok(_) => log::warn!(
                "PCC rule {rule_id} on ref={sm_context_ref}: flow description {desc:?} not \
                 enforced: {MAX_FLOWS_PER_RULE} per rule"
            ),
            // Never sent: a UPF that cannot read it could take the PDR as a match-all.
            Err(e) => log::warn!(
                "PCC rule {rule_id} on ref={sm_context_ref}: flow description {desc:?} not \
                 enforced: {e}"
            ),
        }
    }
    if dl_flows.is_empty() {
        return if match_all && mbr_dl < flow.ambr_dl_bps {
            NotEnforced(format!(
                "its downlink is the default flow's whole downlink (PDR 2), and its MBR DL \
                 {mbr_dl} bps is below the Session-AMBR's {} bps",
                flow.ambr_dl_bps
            ))
        } else if match_all {
            Nothing("its downlink is the default flow's whole downlink (PDR 2)".into())
        } else if uplink {
            NotEnforced("no downlink flow (uplink SDF PDRs are not installed yet)".into())
        } else {
            NotEnforced("no downlink flow description it can enforce".into())
        };
    }
    Enforce {
        precedence,
        mbr: (mbr_ul, mbr_dl),
        dl_flows,
        uplink,
    }
}

/// TS 23.503 §6.1.3.2.4: a PCC rule is bound to the QoS flow of the default QoS rule
/// when its QoS decision says so (`defQosFlowIndication`, TS 29.512 §4.2.6.2.10), or
/// when its binding parameters are the authorized default 5QI and ARP and it carries
/// none of the optional ones (QNC, Priority Level, Averaging Window, MDBV), for
/// which the default flow has no value of its own.
fn binds_to_default_flow(qos: &Map<String, Value>, flow: &DefaultFlow) -> Result<(), String> {
    if qos.get("defQosFlowIndication").and_then(Value::as_bool) == Some(true) {
        return Ok(());
    }
    let five_qi = qos.get("5qi").and_then(Value::as_u64);
    if five_qi != Some(u64::from(flow.five_qi)) {
        return Err(format!(
            "5QI {five_qi:?}, the default flow's {}",
            flow.five_qi
        ));
    }
    // TS 29.571 §5.5.4.1: an ARP is its three members; one missing is no ARP to
    // compare, and neither is an authorized default ARP the PCF did not give.
    let Some(default_arp) = flow.arp else {
        return Err("the authorized default ARP (authDefQos.arp) is not known".into());
    };
    let arp = match qos.get("arp").filter(|a| !a.is_null()) {
        None => return Err("no ARP".into()),
        Some(a) => serde_json::from_value::<Arp>(a.clone())
            .map_err(|_| format!("ARP {a} is not an ARP"))?,
    };
    if &arp != default_arp {
        return Err(format!("ARP {arp:?}, the default flow's {default_arp:?}"));
    }
    if let Some(p) = ["qnc", "priorityLevel", "averWindow", "maxDataBurstVol"]
        .into_iter()
        .find(|p| qos.get(*p).is_some_and(|v| !v.is_null()))
    {
        return Err(format!("{p} given"));
    }
    Ok(())
}

/// A filter every packet of the session matches: any protocol, address and port.
fn is_match_all(r: &nextgcore_ipfw::IpfwRule) -> bool {
    r.proto == 0
        && !(r.ipv4_src || r.ipv4_dst || r.ipv6_src || r.ipv6_dst)
        && r.port.src.is_empty()
        && r.port.dst.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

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
            five_qi: 9,
            arp: Some(&arp),
            ambr_ul_bps: 30_000_000,
            ambr_dl_bps: 70_000_000,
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

    fn enforced(dl_flows: &[&str], uplink: bool) -> Verdict {
        Verdict::Enforce {
            precedence: 101,
            mbr: (30_000_000, 10_000_000),
            dl_flows: dl_flows.iter().map(|s| s.to_string()).collect(),
            uplink,
        }
    }

    /// TS 23.503 §6.1.3.2.4: the default 5QI and ARP bind; another 5QI, another ARP,
    /// or an ARP missing (pcfd's AF QoS decision today) do not; any of QNC, Priority
    /// Level, Averaging Window or MDBV does not; `defQosFlowIndication` binds whatever
    /// the rest says (TS 29.512 §4.2.6.2.10).
    #[test]
    fn a_rule_binds_to_the_default_flow_by_5qi_and_arp_or_the_indication_2315() {
        let dl = [(AF, "DOWNLINK")];
        assert_eq!(verdict(json!({}), &dl), enforced(&[AF], false));
        for (qos, why) in [
            (json!({ "5qi": 7 }), "5QI Some(7)"),
            (
                json!({ "arp": { "priorityLevel": 9 } }),
                "ARP Arp { priority_level: 9",
            ),
            (json!({ "arp": null }), "no ARP"),
            (json!({ "arp": { "preemptCap": null } }), "is not an ARP"),
            (json!({ "priorityLevel": 20 }), "priorityLevel given"),
            (json!({ "averWindow": 2000 }), "averWindow given"),
            (json!({ "maxDataBurstVol": 1000 }), "maxDataBurstVol given"),
            (json!({ "qnc": true }), "qnc given"),
        ] {
            match verdict(qos.clone(), &dl) {
                Verdict::NotEnforced(w) => assert!(
                    w.starts_with("needs a dedicated QoS flow") && w.contains(why),
                    "{qos}: {w}"
                ),
                v => panic!("{qos}: {v:?}"),
            }
        }
        assert_eq!(
            verdict(
                json!({ "5qi": 7, "arp": null, "priorityLevel": 20, "defQosFlowIndication": true }),
                &dl
            ),
            enforced(&[AF], false)
        );
    }

    /// With no authorized default ARP known (none in `authDefQos`, or not all three
    /// members), no rule binds by 5QI and ARP, even one whose ARP is as partial:
    /// only `defQosFlowIndication` binds it.
    #[test]
    fn without_the_default_arp_only_the_indication_binds_2315() {
        let d = decisions(&[(
            "A",
            101,
            &[(AF, "DOWNLINK")],
            json!({ "arp": { "priorityLevel": 8, "preemptCap": null, "preemptVuln": null } }),
        )]);
        let flow = DefaultFlow {
            five_qi: 9,
            arp: None,
            ambr_ul_bps: 30_000_000,
            ambr_dl_bps: 70_000_000,
        };
        let rule = d.pcc_rules["A"].as_object().unwrap();
        assert!(matches!(
            judge("A", "ref", rule, &d, &flow),
            Verdict::NotEnforced(w) if w.contains("authorized default ARP")
        ));
        let mut d = d.clone();
        d.apply(&json!({ "qosDecs": { "q-A": { "defQosFlowIndication": true } } }));
        assert!(matches!(
            judge("A", "ref", rule, &d, &flow),
            Verdict::Enforce { .. }
        ));
    }

    /// The direction of each flow decides its PDR (TS 29.244 §5.2.1A.2A NOTE 1):
    /// DOWNLINK, BIDIRECTIONAL, UNSPECIFIED and none give a DL PDR each, the last
    /// three and UPLINK mark the rule as having an uplink part, and a rule with only
    /// UPLINK flows is not enforced in this slice.
    #[test]
    fn each_downlink_flow_gets_a_pdr_and_an_uplink_one_is_warned_2315() {
        let b = "permit out 17 from 192.0.2.2 to assigned";
        let c = "permit out 6 from 192.0.2.3 to assigned 443";
        assert_eq!(
            verdict(
                json!({}),
                &[(AF, "DOWNLINK"), (b, "BIDIRECTIONAL"), (c, "UNSPECIFIED")]
            ),
            enforced(&[AF, b, c], true)
        );
        let d = decisions(&[("A", 101, &[], json!({}))]);
        let mut rule = d.pcc_rules["A"].as_object().unwrap().clone();
        rule["flowInfos"] = json!([{ "flowDescription": AF }]);
        assert_eq!(
            with_flow(|f| judge("A", "ref", &rule, &d, f)),
            enforced(&[AF], true),
            "no flowDirection is taken as both"
        );
        // A flow description is always "permit out", the remote end as source and the
        // UE as destination, applied in its flowDirection (TS 29.512 §5.6.3.2, TS
        // 29.212 §5.4.2): an UPLINK one is not a DL PDR.
        let up = "permit out 17 from 192.0.2.9 to assigned";
        assert_eq!(
            verdict(json!({}), &[(AF, "DOWNLINK"), (up, "UPLINK")]),
            enforced(&[AF], true)
        );
        assert!(matches!(
            verdict(json!({}), &[(up, "UPLINK")]),
            Verdict::NotEnforced(w) if w.contains("uplink SDF PDRs are not installed")
        ));
    }

    /// pcfd's default rule, a match-all at the Session-AMBR, adds nothing: PDR 2 is
    /// it. A match-all below the Session-AMBR is not enforced, and says so. A
    /// match-all beside a narrower flow leaves the narrower one alone.
    #[test]
    fn a_match_all_flow_is_the_default_flow_s_own_2315() {
        let any = "permit out ip from any to assigned";
        assert!(matches!(
            verdict(json!({ "maxbrDl": "70 Mbps" }), &[(any, "BIDIRECTIONAL")]),
            Verdict::Nothing(_)
        ));
        assert!(matches!(
            verdict(json!({ "maxbrDl": "5 Mbps" }), &[(any, "BIDIRECTIONAL")]),
            Verdict::NotEnforced(w) if w.contains("below the Session-AMBR")
        ));
        assert_eq!(
            verdict(json!({}), &[(any, "DOWNLINK"), (AF, "DOWNLINK")]),
            enforced(&[AF], false)
        );
    }

    /// No downlink MBR, nothing to enforce; a disabled rule, not enforced; an
    /// enabled one, enforced; a flow description the SMF cannot read is never sent.
    #[test]
    fn a_rule_needs_an_mbr_enabled_traffic_and_a_readable_filter_2315() {
        assert!(matches!(
            verdict(json!({ "maxbrDl": null }), &[(AF, "DOWNLINK")]),
            Verdict::Nothing(w) if w == "no downlink MBR"
        ));
        assert!(matches!(
            verdict(json!({}), &[("permit out ip from 300.1.1.1 to assigned", "DOWNLINK")]),
            Verdict::NotEnforced(w) if w.contains("no downlink flow description")
        ));
        for (status, on) in [
            ("DISABLED", false),
            ("ENABLED-UPLINK", false),
            ("REMOVED", false),
            ("ENABLED-DOWNLINK", true),
            ("ENABLED", true),
        ] {
            let mut d = decisions(&[("A", 101, &[(AF, "DOWNLINK")], json!({}))]);
            d.apply(&json!({
                "pccRules": { "A": { "refTcData": ["tc"] } },
                "traffContDecs": { "tc": { "tcId": "tc", "flowStatus": status } },
            }));
            let v = with_flow(|f| judge("A", "ref", d.pcc_rules["A"].as_object().unwrap(), &d, f));
            assert_eq!(matches!(v, Verdict::Enforce { .. }), on, "{status}: {v:?}");
        }
    }

    /// #2315 review MAJOR 1: an IPv6 flow description is excluded (never sent to the
    /// IPv4-only UPF matcher), alone or beside an IPv4 flow of a dual-stack service.
    #[test]
    fn an_ipv6_flow_description_is_not_enforced_2315() {
        let v6 = "permit out ip from 2001:db8::1 to assigned";
        assert!(matches!(
            verdict(json!({}), &[(v6, "DOWNLINK")]),
            Verdict::NotEnforced(w) if w.contains("no downlink flow description")
        ));
        assert_eq!(
            verdict(json!({}), &[(v6, "DOWNLINK"), (AF, "DOWNLINK")]),
            enforced(&[AF], false)
        );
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
        let planned = with_flow(|f| plan(&d, f, "ref"));
        assert_eq!(planned.len(), 1);
        assert_eq!(planned[0].dl_flows.len(), MAX_FLOWS_PER_RULE);
        assert_eq!(planned[0].dl_pdr_ids.len(), MAX_FLOWS_PER_RULE);
        assert_eq!(planned[0].dl_flows, descs[..MAX_FLOWS_PER_RULE]);
    }

    /// The plan: the rules in rule-id order, PDR IDs from 0x200 one per flow, a QER
    /// each from 0x200, MBR UL the Session-AMBR's when the rule gives none; rules not
    /// enforced take no ID; past 16 rules, none more.
    #[test]
    fn the_plan_allocates_ids_in_rule_order_and_stops_at_sixteen_rules_2315() {
        let b = "permit out 17 from 192.0.2.2 to assigned";
        let d = decisions(&[
            ("B", 102, &[(b, "DOWNLINK")], json!({ "maxbrUl": "2 Mbps" })),
            ("A", 101, &[(AF, "DOWNLINK"), (b, "DOWNLINK")], json!({})),
            ("C", 103, &[(AF, "DOWNLINK")], json!({ "5qi": 7 })),
        ]);
        let planned = with_flow(|f| plan(&d, f, "ref"));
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
                },
                SdfRule {
                    rule_id: "B".into(),
                    precedence: 102,
                    dl_pdr_ids: vec![0x202],
                    dl_flows: vec![b.into()],
                    qer_id: 0x201,
                    mbr_ul_bps: 2_000_000,
                    mbr_dl_bps: 10_000_000,
                },
            ]
        );
        let ids: Vec<String> = (0..20).map(|n| format!("r{n:02}")).collect();
        let many: Vec<(&str, u32, &[(&str, &str)], Value)> = ids
            .iter()
            .map(|id| (id.as_str(), 101, &[(AF, "DOWNLINK")][..], json!({})))
            .collect();
        let planned = with_flow(|f| plan(&decisions(&many), f, "ref"));
        assert_eq!(planned.len(), MAX_RULES);
        assert_eq!(planned.last().unwrap().rule_id, "r15");
        assert_eq!(planned.last().unwrap().qer_id, 0x20f);
    }

    /// The N4 rules of a plan: the QER with the rule's MBR and the flow's QFI, and a
    /// DL PDR per flow at the rule's precedence, Core, one SDF Filter, FAR 2, the
    /// rule's QER then the flow's, the session's URR.
    #[test]
    fn a_planned_rule_becomes_a_qer_and_its_dl_pdrs_2315() {
        let rule = SdfRule {
            rule_id: "A".into(),
            precedence: 101,
            dl_pdr_ids: vec![0x200, 0x201],
            dl_flows: vec![AF.into(), "permit out 17 from 192.0.2.2 to assigned".into()],
            qer_id: 0x200,
            mbr_ul_bps: 30_000_000,
            mbr_dl_bps: 10_000_000,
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
            (1, 0x200, Some((30_000_000, 10_000_000)), Some(5), (0, 0))
        );
        let pdrs = create_pdrs(&[rule], [10, 45, 0, 7], 1, 1);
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
}
