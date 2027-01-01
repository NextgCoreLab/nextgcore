//! #2665: the QoS flows of a PDU session besides the one of the default QoS rule.
//!
//! TS 23.503 §6.1.3.2.4: a PCC rule is bound to a QoS flow by its 5QI and ARP and, when
//! it gives them, its QNC, Priority Level, Averaging Window and Maximum Data Burst
//! Volume. Rules with the same ones share a flow; the last rule gone takes the flow with
//! it. [`bind`] gives a rule's [`Binding`], [`assign`] the QFI and the QoS rule identifier.
//!
//! TS 23.501 §5.7.1.5, what each side is told of a flow:
//! - the UPF: the rules' PDRs and QERs mark with its QFI, and a GBR flow has a QER of its
//!   own with its GFBR and MFBR ([`QosFlow::qer`]). A Non-GBR one is under the
//!   Session-AMBR (§5.7.1.8), QER 1;
//! - the NG-RAN: its QoS profile ([`QosFlow::setup`]);
//! - the UE: its description, and for a rule with an uplink part a QoS rule
//!   ([`ue_rule`]). A rule that cannot be signalled leaves its uplink on the default flow
//!   (§5.7.1.5 NOTE 1).
//!
//! [`Unsynced`] is what the UE and the NG-RAN are yet to confirm. A command repeats it
//! whole: a "create" of what exists and a "delete" of what does not are no errors (TS
//! 24.501 §6.3.2.4 a) cases 7, 11, 12 and 14).

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

use crate::ethernet::Flow;
use crate::gsm_build::{
    delete_mapped_eps_bearer_context, encode_bitrate, encode_qos_flow_descriptions,
    encode_qos_rules, pf_component_type, pf_direction, qos_flow_description_code,
    qos_flow_param_id, qos_rule_code, PacketFilterComponent, PacketFilterContent,
    QosFlowDescription, QosFlowParam, QosRule, QosRulePacketFilter,
};
use crate::n2_transfer;
use crate::n4_build::QerParams;
use crate::pcc_sdf::{take_lowest, DefaultFlow, FlowRefs, SdfRule, Unconfirmed};
use crate::policy::Arp;

/// The QER of a GBR flow is this and its QFI: above those of the PCC rules.
const FLOW_QER_BASE: u32 = 0x300;
/// The Session-AMBR's QER, which Non-GBR flows share.
const SESSION_AMBR_QER_ID: u32 = 1;
/// The highest QFI (TS 24.501 §9.11.4.12).
const MAX_QFI: u8 = 63;
/// The packet filters of a session a UE supports when it does not say (TS 24.501
/// §9.11.4.9), less the default QoS rule's match-all.
pub(crate) const MAX_UE_FILTERS: usize = 15;
/// TS 24.501 §9.11.4.13: a reserved QoS rule precedence, and the default QoS rule's.
const RESERVED_PRECEDENCE: u32 = 80;
const DEFAULT_RULE_PRECEDENCE: u32 = 255;

/// What binds a PCC rule to a QoS flow.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Binding {
    pub five_qi: u8,
    pub arp: Arp,
    pub qnc: bool,
    pub priority_level: Option<u8>,
    pub aver_window: Option<u16>,
    pub max_data_burst_vol: Option<u32>,
    /// The rules that may share the flow, when not all of the same parameters may: one
    /// rule, or those of a multi-modal service.
    pub group: Option<String>,
}

/// The guaranteed and maximum bit rates of a GBR flow, in bit/s.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FlowRates {
    pub gfbr_ul: u64,
    pub gfbr_dl: u64,
    pub mfbr_ul: u64,
    pub mfbr_dl: u64,
}

impl FlowRates {
    pub(crate) fn add(&mut self, other: Self) {
        self.gfbr_ul = self.gfbr_ul.saturating_add(other.gfbr_ul);
        self.gfbr_dl = self.gfbr_dl.saturating_add(other.gfbr_dl);
        self.mfbr_ul = self.mfbr_ul.saturating_add(other.mfbr_ul);
        self.mfbr_dl = self.mfbr_dl.saturating_add(other.mfbr_dl);
    }
}

/// A QoS flow of the session. Held on the policy binding once the UPF has its rules.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QosFlow {
    pub qfi: u8,
    pub binding: Binding,
    /// The sums over its PCC rules, for a GBR 5QI.
    pub rates: Option<FlowRates>,
    /// The identity of its EPS bearer ([`crate::eps_flows`]).
    #[serde(default)]
    pub ebi: Option<u8>,
    /// It is in EPS, and its downlink goes through the FAR of that bearer.
    #[serde(default)]
    pub has_own_far: bool,
}

/// A packet filter of a QoS rule: a flow description of the PCC rule and its directions.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UeFilter {
    pub flow: String,
    pub uplink: bool,
    pub downlink: bool,
}

/// The QoS rule the UE has for a PCC rule.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UeRule {
    /// The QoS rule identifier. The default QoS rule's is its QFI.
    pub qri: u8,
    pub filters: Vec<UeFilter>,
    /// Its precedence, when a dedicated EPS bearer's rule has that of the PCC rule (#3811).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub precedence: Option<u8>,
}

impl From<FlowRates> for n2_transfer::Gbr {
    fn from(r: FlowRates) -> Self {
        Self {
            mfbr_dl: r.mfbr_dl,
            mfbr_ul: r.mfbr_ul,
            gfbr_dl: r.gfbr_dl,
            gfbr_ul: r.gfbr_ul,
        }
    }
}

impl From<n2_transfer::Gbr> for FlowRates {
    fn from(g: n2_transfer::Gbr) -> Self {
        Self {
            gfbr_ul: g.gfbr_ul,
            gfbr_dl: g.gfbr_dl,
            mfbr_ul: g.mfbr_ul,
            mfbr_dl: g.mfbr_dl,
        }
    }
}

/// The parameters of a QoS flow description for a flow's 5QI and, for a GBR flow, its rates,
/// all four of which it needs (TS 24.501 §6.3.2.4 a) case 8, §6.4.1.3).
pub(crate) fn description_params(five_qi: u8, rates: Option<FlowRates>) -> Vec<QosFlowParam> {
    use qos_flow_param_id as id;
    let mut params = vec![QosFlowParam {
        identifier: id::FIVE_QI,
        data: vec![five_qi],
    }];
    if let Some(r) = rates {
        for (identifier, bps) in [
            (id::GFBR_UPLINK, r.gfbr_ul),
            (id::GFBR_DOWNLINK, r.gfbr_dl),
            (id::MFBR_UPLINK, r.mfbr_ul),
            (id::MFBR_DOWNLINK, r.mfbr_dl),
        ] {
            params.push(QosFlowParam {
                identifier,
                data: encode_bitrate(bps),
            });
        }
    }
    params
}

/// The EPS bearer `ebi` that a QoS flow is mapped to, as a parameter of its description for the
/// UE. Without it the UE deletes the mapped EPS bearer context (TS 24.501 §6.4.1.3, #3483).
pub(crate) fn ebi_param(ebi: u8) -> QosFlowParam {
    QosFlowParam {
        identifier: qos_flow_param_id::EPS_BEARER_IDENTITY,
        data: vec![ebi << 4],
    }
}

/// Whether a standardised 5QI is of a GBR or delay-critical GBR resource type (TS 23.501
/// Table 5.7.4-1); `None` for another one.
pub(crate) fn is_gbr(five_qi: u8) -> Option<bool> {
    match five_qi {
        1..=4 | 65..=67 | 71..=76 | 82..=90 => Some(true),
        5..=10 | 69 | 70 | 79 | 80 => Some(false),
        _ => None,
    }
}

/// The QoS flow PCC rule `rule_id` with the QoS decision `qos` is bound to: `None` for the
/// default one, which its indication (`defQosFlowIndication`, TS 29.512 §4.2.6.2.10) or
/// the authorized default 5QI and ARP name. `Err` has the TS 29.512 `FailureCode`.
pub(crate) fn bind(
    rule_id: &str,
    rule: &Map<String, Value>,
    qos: &Map<String, Value>,
    default: &DefaultFlow,
) -> Result<Option<Binding>, (&'static str, String)> {
    const NOT_BOUND: &str = "NO_QOS_FLOW_BOUND";
    if qos.get("defQosFlowIndication").and_then(Value::as_bool) == Some(true) {
        return Ok(None);
    }
    let number = |member: &str| -> Result<Option<u64>, (&'static str, String)> {
        match qos.get(member).filter(|v| !v.is_null()) {
            None => Ok(None),
            Some(v) => v
                .as_u64()
                .map(Some)
                .ok_or_else(|| (NOT_BOUND, format!("{member} {v} is not a number"))),
        }
    };
    let out_of_range = |member: &str| (NOT_BOUND, format!("{member} is out of range"));
    let five_qi = number("5qi")?.ok_or((NOT_BOUND, "no 5QI".to_string()))?;
    let five_qi = u8::try_from(five_qi).map_err(|_| out_of_range("5qi"))?;
    // TS 29.571 §5.5.4.1: an ARP is its three members.
    let arp = match qos.get("arp").filter(|a| !a.is_null()) {
        None => return Err((NOT_BOUND, "no ARP".into())),
        Some(a) => serde_json::from_value::<Arp>(a.clone())
            .ok()
            .filter(|a| (1..=15).contains(&a.priority_level))
            .ok_or_else(|| (NOT_BOUND, format!("ARP {a} is not an ARP")))?,
    };
    let given = |member: &str| match rule.get(member) {
        None | Some(Value::Null) => false,
        Some(Value::Array(a)) => !a.is_empty(),
        Some(_) => true,
    };
    let mut binding = Binding {
        five_qi,
        arp,
        qnc: qos.get("qnc").and_then(Value::as_bool) == Some(true),
        // TS 29.571: 5QiPriorityLevel 1..127, AverWindow 1..4095, MaxDataBurstVol 1..4095.
        priority_level: number("priorityLevel")?
            .map(|p| u8::try_from(p).ok().filter(|p| (1..=127).contains(p)))
            .map(|p| p.ok_or_else(|| out_of_range("priorityLevel")))
            .transpose()?,
        aver_window: number("averWindow")?
            .map(|w| u16::try_from(w).ok().filter(|w| (1..=4095).contains(w)))
            .map(|w| w.ok_or_else(|| out_of_range("averWindow")))
            .transpose()?,
        max_data_burst_vol: number("maxDataBurstVol")?
            .map(|v| u32::try_from(v).ok().filter(|v| (1..=4095).contains(v)))
            .map(|v| v.ok_or_else(|| out_of_range("maxDataBurstVol")))
            .transpose()?,
        group: ["tscaiInputUl", "tscaiInputDl", "refAltQosParams"]
            .into_iter()
            .any(given)
            .then(|| rule_id.to_string()),
    };
    let of_default = Binding {
        five_qi: default.five_qi,
        arp: default.arp.cloned().unwrap_or_else(|| binding.arp.clone()),
        qnc: false,
        priority_level: None,
        aver_window: None,
        max_data_burst_vol: None,
        group: None,
    };
    if default.arp.is_some() && binding == of_default {
        return Ok(None);
    }
    let service = rule.get("multiModalId").and_then(Value::as_str);
    if [
        "refQosMon",
        "traffParaData",
        "protoDescDl",
        "protoDescUl",
        "ulBrRecInd",
    ]
    .into_iter()
    .any(given)
    {
        binding.group = Some(rule_id.to_string());
    } else if let (None, Some(service)) = (&binding.group, service) {
        binding.group = Some(format!("multi-modal service {service}"));
    }
    if is_gbr(five_qi).is_none() {
        // The NG-RAN and the UE would need its characteristics (a dynamic 5QI).
        return Err((
            NOT_BOUND,
            format!("5QI {five_qi} is not a standardised one"),
        ));
    }
    Ok(Some(binding))
}

/// The packet filters the UE gets for a PCC rule on a flow of its own: `infos` are its flow
/// descriptions with their directions and `packetFilterUsage` (TS 29.512 §4.2.6.2.1: not
/// signalled when `false`). `None`, with why, when it has none to signal.
pub(crate) fn ue_filters(
    infos: Vec<(UeFilter, Option<bool>)>,
    precedence: u32,
) -> Result<Vec<UeFilter>, String> {
    if precedence == RESERVED_PRECEDENCE || precedence >= DEFAULT_RULE_PRECEDENCE {
        return Err(format!(
            "a QoS rule cannot have the precedence {precedence}"
        ));
    }
    let filters: Vec<UeFilter> = infos
        .into_iter()
        .filter(|(_, usage)| *usage != Some(false))
        .map(|(f, _)| f)
        .collect();
    if !filters.iter().any(|f| f.uplink) {
        return Err("no uplink packet filter for the UE".into());
    }
    if let Some(f) = filters.iter().find(|f| packet_filter(f).is_none()) {
        return Err(match Flow::is_text(&f.flow) {
            true => "an Ethernet flow is no packet filter of a QoS rule".to_string(),
            false => format!("{:?} is no packet filter of a QoS rule", f.flow),
        });
    }
    Ok(filters)
}

/// `filter` as packet filter contents (TS 24.501 Table 9.11.4.13.1). A flow description names
/// the remote end first, in both directions (TS 29.512 §5.6.3.2). `None` for one that
/// matches every packet, which only the default QoS rule may have (§6.3.2.4 a) case 18).
fn packet_filter(filter: &UeFilter) -> Option<PacketFilterContent> {
    if Flow::is_text(&filter.flow) {
        return Flow::packet_filter(&filter.flow, !filter.uplink);
    }
    let r = nextgcore_ipfw::compile_rule(&filter.flow).ok()?;
    let components = ip_components(&r);
    (!components.is_empty()).then_some(PacketFilterContent { components })
}

/// The components for the IP flow `r`.
pub(crate) fn ip_components(r: &nextgcore_ipfw::IpfwRule) -> Vec<PacketFilterComponent> {
    use pf_component_type as t;
    let mut components = Vec::new();
    let mut add = |component_type, data| {
        components.push(PacketFilterComponent {
            component_type,
            data,
        })
    };
    let address = |a: &nextgcore_ipfw::IpAddrMask| {
        let mut data = a.addr[0].to_be_bytes().to_vec();
        data.extend_from_slice(&a.mask[0].to_be_bytes());
        data
    };
    if r.ipv4_src {
        add(t::IPV4_REMOTE_ADDRESS, address(&r.ip.src));
    }
    if r.ipv4_dst {
        add(t::IPV4_LOCAL_ADDRESS, address(&r.ip.dst));
    }
    // With a prefix length for the mask.
    let prefix = |a: &nextgcore_ipfw::IpAddrMask| {
        let mut data: Vec<u8> = a.addr.iter().flat_map(|w| w.to_be_bytes()).collect();
        data.push(a.mask.iter().map(|w| w.count_ones() as u8).sum());
        data
    };
    if r.ipv6_src {
        add(t::IPV6_REMOTE_ADDRESS, prefix(&r.ip.src));
    }
    if r.ipv6_dst {
        add(t::IPV6_LOCAL_ADDRESS, prefix(&r.ip.dst));
    }
    if r.proto != 0 {
        add(t::PROTOCOL_IDENTIFIER, vec![r.proto]);
    }
    for (range, single, several) in [
        (&r.port.dst, t::SINGLE_LOCAL_PORT, t::LOCAL_PORT_RANGE),
        (&r.port.src, t::SINGLE_REMOTE_PORT, t::REMOTE_PORT_RANGE),
    ] {
        if range.is_empty() {
            continue;
        }
        if range.low == range.high {
            add(single, range.low.to_be_bytes().to_vec());
        } else {
            let mut data = range.low.to_be_bytes().to_vec();
            data.extend_from_slice(&range.high.to_be_bytes());
            add(several, data);
        }
    }
    components
}

impl QosFlow {
    /// The QER and QFI its rules' PDRs name.
    pub(crate) fn refs(&self) -> FlowRefs {
        FlowRefs {
            qer_id: match self.rates {
                Some(_) => FLOW_QER_BASE + u32::from(self.qfi),
                None => SESSION_AMBR_QER_ID,
            },
            qfi: self.qfi,
        }
    }

    /// The QER of a GBR flow: its GFBR, and its MFBR, which the UPF enforces (TS 23.501
    /// §5.7.1.8).
    pub(crate) fn qer(&self) -> Option<QerParams> {
        self.rates.map(|r| QerParams {
            qer_id: self.refs().qer_id,
            gate_status: (0, 0),
            mbr: Some((r.mfbr_ul, r.mfbr_dl)),
            gbr: Some((r.gfbr_ul, r.gfbr_dl)),
            averaging_window: self.binding.aver_window.map(u32::from),
            qfi: Some(self.qfi),
        })
    }

    /// The flow with its QoS profile, for the NG-RAN (TS 38.413 §9.3.1.12).
    pub(crate) fn setup(&self) -> n2_transfer::QosFlowSetup {
        let b = &self.binding;
        n2_transfer::QosFlowSetup {
            qfi: self.qfi,
            five_qi: u16::from(b.five_qi),
            arp: n2_transfer::Arp {
                priority_level: b.arp.priority_level,
                may_trigger_pre_emption: b.arp.preempt_cap == "MAY_PREEMPT",
                pre_emptable: b.arp.preempt_vuln == "PREEMPTABLE",
            },
            gbr: self.rates.map(Into::into),
            e_rab_id: self.ebi,
            qos_monitoring: None,
            optional: n2_transfer::OptionalQos {
                priority_level: b.priority_level,
                averaging_window: b.aver_window,
                maximum_data_burst_volume: b.max_data_burst_vol,
                notification_control: b.qnc,
            },
        }
    }

    /// The flow for the UE (TS 24.501 §9.11.4.12).
    pub(crate) fn description(&self) -> QosFlowDescription {
        use qos_flow_param_id as id;
        let mut params = description_params(self.binding.five_qi, self.rates);
        if let Some(w) = self.binding.aver_window {
            params.push(QosFlowParam {
                identifier: id::AVERAGING_WINDOW,
                data: w.to_be_bytes().to_vec(),
            });
        }
        params.extend(self.ebi.map(ebi_param));
        QosFlowDescription {
            identifier: self.qfi,
            code: qos_flow_description_code::CREATE_NEW_QOS_FLOW_DESCRIPTION,
            e_bit: true,
            params,
        }
    }
}

/// The QoS rule of `rule` for the UE, if it gets one.
fn ue_rule(rule: &SdfRule) -> Option<QosRule> {
    let (ue, flow) = (rule.ue.as_ref()?, rule.flow?);
    qos_rule(ue.qri, flow.qfi, rule.precedence_at_ue()?, &ue.filters)
}

/// A new QoS rule `qri` on the flow `qfi`. `None` when a filter is no packet filter of a rule.
pub(crate) fn qos_rule(qri: u8, qfi: u8, precedence: u8, filters: &[UeFilter]) -> Option<QosRule> {
    let packet_filters = (1u8..)
        .zip(filters)
        .map(|(identifier, f)| {
            Some(QosRulePacketFilter {
                direction: match (f.uplink, f.downlink) {
                    (true, true) => pf_direction::BIDIRECTIONAL,
                    (true, false) => pf_direction::UPLINK_ONLY,
                    _ => pf_direction::DOWNLINK_ONLY,
                },
                identifier,
                content: packet_filter(f)?,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    Some(QosRule {
        identifier: qri,
        code: qos_rule_code::CREATE_NEW_QOS_RULE,
        dqr_bit: false,
        packet_filters,
        precedence,
        segregation: false,
        qfi,
    })
}

/// The deletion of the QoS rule `qri`.
pub(crate) fn deleted_rule(qri: u8) -> QosRule {
    QosRule {
        identifier: qri,
        code: qos_rule_code::DELETE_EXISTING_QOS_RULE,
        ..Default::default()
    }
}

/// No QoS rule of a session has the precedence of another one (TS 24.501 §9.11.4.13), and those of
/// its dedicated EPS bearers have `taken`: the rules that would be there come later, in the order of
/// their PCC rules (#3811). One past the last precedence is not for the UE.
pub(crate) fn make_way(rules: &mut [SdfRule], taken: &[u8]) {
    let mut of_ue: Vec<&mut SdfRule> = rules.iter_mut().filter(|r| r.ue.is_some()).collect();
    of_ue.sort_by_key(|r| r.precedence);
    let mut first = 0;
    for rule in of_ue {
        let mut free = (rule.precedence.max(first)..DEFAULT_RULE_PRECEDENCE)
            .filter(|p| *p != RESERVED_PRECEDENCE)
            .filter_map(|p| u8::try_from(p).ok())
            .filter(|p| !taken.contains(p));
        let Some(at_ue) = free.next() else {
            log::warn!(
                "PCC rule {}: no QoS rule for the UE, no precedence is left for it",
                rule.rule_id
            );
            rule.ue = None;
            continue;
        };
        first = u32::from(at_ue) + 1;
        if let Some(ue) = rule.ue.as_mut() {
            ue.precedence = (u32::from(at_ue) != rule.precedence).then_some(at_ue);
        }
    }
}

/// Give each of `flows`, whose QFIs only tie them to `rules`, the QFI it has at the UE and
/// the NG-RAN, and each QoS rule its identifier. A flow of `installed_flows` keeps its QFI:
/// - when its binding is the same;
/// - when all its rules left are on one new flow: "if the PCF requests the same change of
///   the binding parameter value(s) for all PCC rules that are bound to the same QoS Flow,
///   the SMF should ... modify the QoS parameter value(s) of the QoS Flow" (TS 23.503
///   §6.1.3.2.4).
///
/// Another one gets the lowest QFI that is free, also in the UPF's `unconfirmed` QERs.
pub(crate) fn assign(
    rules: &mut [SdfRule],
    flows: &mut [QosFlow],
    installed_rules: &[SdfRule],
    installed_flows: &[QosFlow],
    unconfirmed: &Unconfirmed,
    default_qfi: u8,
) {
    let mut kept: BTreeMap<u8, u8> = BTreeMap::new();
    for f in flows.iter() {
        if let Some(i) = installed_flows.iter().find(|i| i.binding == f.binding) {
            kept.insert(f.qfi, i.qfi);
        }
    }
    let on = |rules: &[SdfRule], qfi: u8| -> BTreeSet<String> {
        rules
            .iter()
            .filter(|r| r.flow.is_some_and(|f| f.qfi == qfi))
            .map(|r| r.rule_id.clone())
            .collect()
    };
    let planned: BTreeSet<String> = rules.iter().map(|r| r.rule_id.clone()).collect();
    for f in flows.iter() {
        if kept.contains_key(&f.qfi) {
            continue;
        }
        let members = on(rules, f.qfi);
        let changed = installed_flows.iter().find(|i| {
            let left: BTreeSet<String> = on(installed_rules, i.qfi)
                .intersection(&planned)
                .cloned()
                .collect();
            !kept.values().any(|q| *q == i.qfi) && !left.is_empty() && left.is_subset(&members)
        });
        if let Some(i) = changed {
            kept.insert(f.qfi, i.qfi);
        }
    }
    let mut taken: BTreeSet<u8> = installed_flows
        .iter()
        .map(|f| f.qfi)
        .chain([default_qfi])
        .chain(unconfirmed.qer_ids.iter().filter_map(|id| {
            let qfi = u8::try_from(id.checked_sub(FLOW_QER_BASE)?).ok()?;
            (1..=MAX_QFI).contains(&qfi).then_some(qfi)
        }))
        .collect();
    for f in flows.iter_mut() {
        let of_rules = f.qfi;
        f.qfi = match kept.get(&of_rules) {
            Some(qfi) => *qfi,
            None => take_lowest(&mut taken, 1),
        };
        kept.insert(of_rules, f.qfi);
        // It keeps its EPS bearer too.
        if let Some(i) = installed_flows.iter().find(|i| i.qfi == f.qfi) {
            (f.ebi, f.has_own_far) = (i.ebi, i.has_own_far);
        }
    }
    let refs: BTreeMap<u8, FlowRefs> = flows.iter().map(|f| (f.qfi, f.refs())).collect();
    let mut qris: BTreeSet<u8> = installed_rules
        .iter()
        .filter_map(|r| r.ue.as_ref())
        .map(|u| u.qri)
        .chain([default_qfi])
        .collect();
    for r in rules {
        let Some(flow) = r.flow.as_mut() else {
            continue;
        };
        if let Some(now) = kept.get(&flow.qfi).and_then(|qfi| refs.get(qfi)) {
            *flow = *now;
        }
        if let Some(ue) = r.ue.as_mut() {
            let before = installed_rules
                .iter()
                .find(|i| i.rule_id == r.rule_id)
                .and_then(|i| i.ue.as_ref());
            ue.qri = match before {
                Some(b) => b.qri,
                None => take_lowest(&mut qris, 1),
            };
        }
    }
}

/// What the UE and the NG-RAN have not confirmed: they may have it as it is now, as it was
/// before, or not at all.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Unsynced {
    /// QoS rule identifiers, at the UE.
    pub ue_rules: BTreeSet<u8>,
    /// QFIs, at the UE.
    pub ue_flows: BTreeSet<u8>,
    /// QFIs, at the NG-RAN.
    pub ran_flows: BTreeSet<u8>,
    /// #3658: the default flow and its mapped EPS bearer context, at the UE.
    pub ue_default_flow: bool,
    /// The identities of mapped EPS bearer contexts besides that one, at the UE.
    pub ue_ebis: BTreeSet<u8>,
}

impl Unsynced {
    pub(crate) fn is_empty(&self) -> bool {
        !self.ue_default_flow && !self.has_own_flows()
    }

    /// Whether there is something besides the default flow.
    pub(crate) fn has_own_flows(&self) -> bool {
        !(self.ue_rules.is_empty()
            && self.ue_flows.is_empty()
            && self.ran_flows.is_empty()
            && self.ue_ebis.is_empty())
    }

    /// Add what differs between the rules and flows `before` and `after`.
    pub(crate) fn note(
        &mut self,
        before: (&[SdfRule], &[QosFlow]),
        after: (&[SdfRule], &[QosFlow]),
    ) {
        fn rules(all: &[SdfRule]) -> BTreeMap<u8, (&[UeFilter], Option<u8>, u8)> {
            all.iter()
                .filter_map(|r| {
                    let (ue, flow) = (r.ue.as_ref()?, r.flow?);
                    Some((ue.qri, (&ue.filters[..], r.precedence_at_ue(), flow.qfi)))
                })
                .collect()
        }
        let (old, new) = (rules(before.0), rules(after.0));
        self.ue_rules.extend(
            old.keys()
                .chain(new.keys())
                .filter(|qri| old.get(qri) != new.get(qri)),
        );
        let by_qfi = |all: &[QosFlow]| -> BTreeMap<u8, QosFlow> {
            all.iter().map(|f| (f.qfi, f.clone())).collect()
        };
        let (old, new) = (by_qfi(before.1), by_qfi(after.1));
        for qfi in old.keys().chain(new.keys()) {
            if old.get(qfi) != new.get(qfi) {
                self.ue_flows.insert(*qfi);
                self.ran_flows.insert(*qfi);
            }
        }
        // A rule can change the packet filters of another flow's bearer too: no two have the
        // same precedence.
        let contexts = |(rules, flows)| crate::eps_flows::contexts(rules, flows);
        let (old, new) = (contexts(before), contexts(after));
        let differs = |ebi: &&u8| old.get(ebi) != new.get(ebi);
        (self.ue_ebis).extend(old.keys().chain(new.keys()).filter(differs));
    }
}

/// The Authorized QoS rules and QoS flow descriptions of a 5GSM message, besides the
/// default rule's and the default flow's.
#[derive(Debug, Clone, Default)]
pub struct AuthorizedQos {
    pub rules: Vec<QosRule>,
    pub descriptions: Vec<QosFlowDescription>,
    /// The mapped EPS bearer contexts, encoded, without that of the default flow.
    pub mapped: Vec<u8>,
}

/// The QoS rules and QoS flow descriptions in a PDU SESSION MODIFICATION COMMAND, encoded, by
/// their identifiers.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct InCommand {
    pub rules: BTreeMap<u8, Vec<u8>>,
    pub flows: BTreeMap<u8, Vec<u8>>,
    /// The mapped EPS bearer contexts.
    pub mapped: BTreeMap<u8, Vec<u8>>,
}

impl InCommand {
    pub(crate) fn of(command: &[u8]) -> Self {
        let (rules, flows) = crate::ue_request::qos_ies(command);
        Self::read(rules, flows, crate::ue_request::mapped_contexts(command))
    }

    pub(crate) fn with(qos: &AuthorizedQos) -> Self {
        Self::read(
            &encode_qos_rules(&qos.rules),
            &encode_qos_flow_descriptions(&qos.descriptions),
            &qos.mapped,
        )
    }

    /// TS 24.501 Figures 9.11.4.13.1, 9.11.4.12.2 and 9.11.4.8.2.
    fn read(mut rules: &[u8], mut flows: &[u8], mut mapped: &[u8]) -> Self {
        let mut all = Self::default();
        while let [id, high, low, ..] = *rules {
            let len = 3 + usize::from(u16::from_be_bytes([high, low]));
            let Some((rule, rest)) = rules.split_at_checked(len) else {
                break;
            };
            all.rules.insert(id, rule.to_vec());
            rules = rest;
        }
        while let [id, _, parameters, ..] = *flows {
            let len = (0..parameters & 0x3F).try_fold(3, |at: usize, _| {
                flows.get(at + 1).map(|len| at + 2 + usize::from(*len))
            });
            let Some((flow, rest)) = len.and_then(|len| flows.split_at_checked(len)) else {
                break;
            };
            all.flows.insert(id & 0x3F, flow.to_vec());
            flows = rest;
        }
        while let [id, high, low, ..] = *mapped {
            let len = 3 + usize::from(u16::from_be_bytes([high, low]));
            let Some((context, rest)) = mapped.split_at_checked(len) else {
                break;
            };
            all.mapped.insert(id >> 4, context.to_vec());
            mapped = rest;
        }
        all
    }
}

/// All of a session's, for its PDU SESSION ESTABLISHMENT ACCEPT.
pub(crate) fn all_for_ue(rules: &[SdfRule], flows: &[QosFlow]) -> AuthorizedQos {
    AuthorizedQos {
        rules: rules.iter().filter_map(ue_rule).collect(),
        descriptions: flows.iter().map(QosFlow::description).collect(),
        mapped: crate::eps_flows::contexts(rules, flows)
            .into_values()
            .flatten()
            .collect(),
    }
}

/// The encoded QoS rules of the flow `qfi`, by their identifiers.
pub(crate) fn rules_on(rules: &[SdfRule], qfi: u8) -> BTreeMap<u8, Vec<u8>> {
    let of_ue = rules.iter().filter_map(ue_rule).filter(|r| r.qfi == qfi);
    let encoded = |r: QosRule| (r.identifier, encode_qos_rules(&[r]));
    of_ue.map(encoded).collect()
}

/// Those `unsynced` names, for a PDU SESSION MODIFICATION COMMAND: created as they are
/// now, or deleted. The UE processes them in order, so the deletions come first: a new
/// rule may have the precedence of one that is gone.
pub(crate) fn changes_for_ue(
    unsynced: &Unsynced,
    rules: &[SdfRule],
    flows: &[QosFlow],
) -> AuthorizedQos {
    let now = all_for_ue(rules, flows);
    let gone = |identifier: &u8| deleted_rule(*identifier);
    let gone_flow = |identifier: &u8| QosFlowDescription {
        identifier: *identifier,
        code: qos_flow_description_code::DELETE_NEW_QOS_FLOW_DESCRIPTION,
        ..Default::default()
    };
    let mut out = AuthorizedQos {
        rules: unsynced
            .ue_rules
            .iter()
            .filter(|id| !now.rules.iter().any(|r| r.identifier == **id))
            .map(gone)
            .collect(),
        descriptions: unsynced
            .ue_flows
            .iter()
            .filter(|id| !now.descriptions.iter().any(|d| d.identifier == **id))
            .map(gone_flow)
            .collect(),
        mapped: Vec::new(),
    };
    let contexts = crate::eps_flows::contexts(rules, flows);
    let is_there = |ebi: &&u8| contexts.contains_key(*ebi);
    let (set_up, ended): (Vec<&u8>, Vec<&u8>) = unsynced.ue_ebis.iter().partition(is_there);
    let ended = ended
        .into_iter()
        .map(|ebi| delete_mapped_eps_bearer_context(*ebi));
    out.mapped = ended.flatten().collect();
    let set_up = set_up.into_iter().filter_map(|ebi| contexts.get(ebi));
    out.mapped.extend(set_up.flatten());
    out.rules.extend(
        now.rules
            .into_iter()
            .filter(|r| unsynced.ue_rules.contains(&r.identifier)),
    );
    out.descriptions.extend(
        now.descriptions
            .into_iter()
            .filter(|d| unsynced.ue_flows.contains(&d.identifier)),
    );
    out
}

/// The flows the NG-RAN is to set up or modify, and the QFIs it is to release.
pub(crate) fn changes_for_ran(
    unsynced: &Unsynced,
    flows: &[QosFlow],
) -> (Vec<n2_transfer::QosFlowSetup>, Vec<u8>) {
    let changed = flows
        .iter()
        .filter(|f| unsynced.ran_flows.contains(&f.qfi))
        .map(QosFlow::setup)
        .collect();
    let gone = unsynced
        .ran_flows
        .iter()
        .copied()
        .filter(|qfi| !flows.iter().any(|f| f.qfi == *qfi))
        .collect();
    (changed, gone)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const AF: &str = "permit out 17 from 192.0.2.0/24 5000-5010 to assigned 6000";

    fn arp(priority_level: u8) -> Arp {
        let a = json!({ "priorityLevel": priority_level, "preemptCap": "NOT_PREEMPT",
            "preemptVuln": "PREEMPTABLE" });
        serde_json::from_value(a).unwrap()
    }

    /// The binding of rule `id` with the members `rule` and the 5QI 7 decision `qos`, on a
    /// session with the default 5QI 9 and ARP 8.
    fn bound(id: &str, rule: Value, qos: Value) -> Result<Option<Binding>, &'static str> {
        let arp_ = arp(8);
        let default = DefaultFlow {
            of_bearers: &[],
            address: Default::default(),
            ethernet: None,
            qfi: 1,
            five_qi: 9,
            arp: Some(&arp_),
            ambr_ul_bps: 0,
            ambr_dl_bps: 0,
            uplink: true,
        };
        let mut all = json!({ "5qi": 7, "arp": arp_ });
        crate::policy::merge_patch(&mut all, &qos);
        let (rule, qos) = (rule.as_object().unwrap(), all.as_object().unwrap());
        bind(id, rule, qos, &default).map_err(|(code, _)| code)
    }

    /// TS 23.503 §6.1.3.2.4: which rules share a flow, and which need one for themselves.
    #[test]
    fn rules_with_the_same_parameters_share_a_flow_2665() {
        let of = |id: &str, rule: Value, qos: Value| bound(id, rule, qos).unwrap();
        let plain = of("A", json!({}), json!({}));
        assert!(plain.is_some());
        assert_eq!(plain, of("B", json!({}), json!({ "qnc": false })));
        for qos in [
            json!({ "5qi": 5 }),
            json!({ "arp": { "priorityLevel": 7 } }),
            json!({ "arp": { "preemptCap": "MAY_PREEMPT" } }),
            json!({ "qnc": true }),
            json!({ "priorityLevel": 1 }),
            json!({ "averWindow": 1 }),
            json!({ "maxDataBurstVol": 1 }),
        ] {
            assert_ne!(plain, of("B", json!({}), qos.clone()), "{qos}");
        }
        for alone in [
            json!({ "tscaiInputUl": {} }),
            json!({ "refAltQosParams": ["a"] }),
            json!({ "refQosMon": ["m"] }),
            json!({ "traffParaData": {} }),
        ] {
            let a = of("A", alone.clone(), json!({}));
            assert_ne!(a, plain, "{alone}");
            assert_ne!(a, of("B", alone.clone(), json!({})), "{alone}");
        }
        assert_eq!(plain, of("A", json!({ "refQosMon": [] }), json!({})));
        let service = |id: &str| json!({ "multiModalId": id });
        let one = of("A", service("s1"), json!({}));
        assert_eq!(one, of("B", service("s1"), json!({})));
        assert_ne!(one, of("B", service("s2"), json!({})));
        assert_ne!(one, plain);

        // Of the default flow's 5QI and ARP: alone only with what the default has not.
        let like_default = json!({ "5qi": 9 });
        let watched = json!({ "refQosMon": ["m"] });
        assert_eq!(of("A", watched, like_default.clone()), None);
        let alternatives = json!({ "refAltQosParams": ["a"] });
        assert!(of("A", alternatives, like_default).is_some());
        let not_standardised = json!({ "5qi": 200 });
        let refused = bound("A", json!({}), not_standardised);
        assert_eq!(refused, Err("NO_QOS_FLOW_BOUND"));
    }

    /// TS 24.501 Table 9.11.4.13.1: remote address and mask, protocol, single local port,
    /// remote port range. IPv6 addresses have a prefix length. A filter with no component is none.
    #[test]
    fn a_flow_description_is_a_packet_filter_2665() {
        let encoded = |flow: &str| {
            let filter = UeFilter {
                flow: flow.to_string(),
                uplink: true,
                downlink: true,
            };
            packet_filter(&filter).map(|c| -> Vec<(u8, Vec<u8>)> {
                let components = c.components.into_iter();
                components.map(|c| (c.component_type, c.data)).collect()
            })
        };
        assert_eq!(
            encoded(AF),
            Some(vec![
                (0x10, vec![192, 0, 2, 0, 255, 255, 255, 0]),
                (0x30, vec![17]),
                (0x40, 6000u16.to_be_bytes().to_vec()),
                (
                    0x51,
                    [5000u16.to_be_bytes(), 5010u16.to_be_bytes()].concat()
                ),
            ])
        );
        let address = |last: u8, length: u8| {
            let mut data = vec![0x20, 1, 0x0d, 0xb8];
            data.resize(15, 0);
            data.extend([last, length]);
            data
        };
        assert_eq!(
            encoded("permit out ip from 2001:db8::/33 to 2001:db8::7"),
            Some(vec![(0x21, address(0, 33)), (0x23, address(7, 128))])
        );
        for none in ["permit out ip from any to assigned", "nonsense"] {
            assert_eq!(encoded(none), None, "{none}");
        }
    }

    /// Which rules the UE can be told of.
    #[test]
    fn a_rule_the_ue_cannot_have_is_not_signalled_2665() {
        let f = |flow: &str, uplink: bool| UeFilter {
            flow: flow.into(),
            uplink,
            downlink: !uplink,
        };
        let filters = |infos: Vec<(UeFilter, Option<bool>)>, precedence| {
            ue_filters(infos, precedence).map(|f| f.len()).ok()
        };
        let both = || vec![(f(AF, true), None), (f(AF, false), Some(true))];
        assert_eq!(filters(both(), 1), Some(2));
        assert_eq!(filters(both(), 254), Some(2));
        for reserved in [80, 255, 256, 1000] {
            assert_eq!(filters(both(), reserved), None, "{reserved}");
        }
        let hidden = vec![(f(AF, true), Some(false)), (f(AF, false), None)];
        assert_eq!(filters(hidden, 1), None, "no uplink filter is left");
        assert_eq!(filters(vec![(f(AF, false), None)], 1), None);
        let all = "permit out ip from any to assigned";
        assert_eq!(filters(vec![(f(all, true), None)], 1), None);
        assert_eq!(filters(Vec::new(), 1), None);
    }

    fn flow(qfi: u8, five_qi: u8, mbps: Option<u64>) -> QosFlow {
        QosFlow {
            qfi,
            binding: Binding {
                five_qi,
                arp: arp(3),
                qnc: false,
                priority_level: None,
                aver_window: None,
                max_data_burst_vol: None,
                group: None,
            },
            rates: mbps.map(|m| FlowRates {
                gfbr_dl: m * 1_000_000,
                ..Default::default()
            }),
            ebi: None,
            has_own_far: false,
        }
    }

    /// nextgcore#4095 (TS 29.244 §8.2.115): the averaging window that the PCF
    /// gives a GBR flow goes to the UPF with its rates; without one the UPF has its default.
    #[test]
    fn the_upf_gets_the_averaging_window_4095() {
        let window = [0, 157, 0, 4, 0, 0, 0x01, 0xF4];
        let mut gbr = flow(2, 1, Some(1));
        for (aver_window, sent) in [(Some(500), true), (None, false)] {
            gbr.binding.aver_window = aver_window;
            let qer = crate::n4_build::build_create_qer(&gbr.qer().unwrap());
            assert_eq!(qer.windows(8).any(|w| w == window), sent);
            assert_eq!(qer.windows(4).any(|w| w == &window[..4]), sent);
        }
    }

    fn rule(id: &str, on: &QosFlow, qri: u8) -> SdfRule {
        let rule = json!({ "ruleId": id, "precedence": 10, "dlPdrIds": [], "dlFlows": [],
            "qerId": 0x200, "mbrUlBps": 0, "mbrDlBps": 0 });
        SdfRule {
            flow: Some(on.refs()),
            ue: Some(UeRule {
                precedence: None,
                qri,
                filters: vec![UeFilter {
                    flow: AF.into(),
                    uplink: true,
                    downlink: true,
                }],
            }),
            ..serde_json::from_value(rule).expect("a rule")
        }
    }

    /// The rules of the UE keep the order of their PCC rules, and none has a precedence of `taken`,
    /// 80 or 255.
    #[test]
    fn the_rules_make_way_for_those_of_the_bearers_3811() {
        let on = flow(2, 1, None);
        let placed = |precedences: &[u32], taken: &[u8]| -> Vec<Option<u8>> {
            let of = |p: &u32| SdfRule {
                precedence: *p,
                ..rule("r", &on, 1)
            };
            let mut rules: Vec<SdfRule> = precedences.iter().map(of).collect();
            make_way(&mut rules, taken);
            rules.iter().map(SdfRule::precedence_at_ue).collect()
        };
        assert_eq!(placed(&[12, 10, 11], &[]), [12, 10, 11].map(Some));
        assert_eq!(placed(&[12, 10, 14], &[10]), [12, 11, 14].map(Some));
        assert_eq!(placed(&[11, 10, 20], &[10, 13]), [12, 11, 20].map(Some));
        assert_eq!(placed(&[11, 10], &[10, 11]), [13, 12].map(Some));
        assert_eq!(placed(&[79], &[79]), [Some(81)]);
        assert_eq!(placed(&[254, 253], &[253]), [None, Some(254)]);
        // The PCC rule has its own at the UPF, and a rule without one at the UE stays so.
        let mut rules = [rule("r", &on, 1), rule("s", &on, 2)];
        rules[1].ue = None;
        make_way(&mut rules, &[10]);
        assert_eq!(rules.each_ref().map(|r| r.precedence), [10, 10]);
        assert_eq!(rules.map(|r| r.precedence_at_ue()), [Some(11), None]);
    }

    /// A flow keeps its QFI while its parameters are the same, and when they change for all its
    /// rules. Another one gets a free one, also not one the UPF may still have a QER for.
    #[test]
    fn a_flow_keeps_its_qfi_2665() {
        let (two, three) = (flow(2, 7, None), flow(3, 1, Some(1)));
        let installed = [rule("A", &two, 2), rule("B", &three, 3)];
        let flows = [two.clone(), three.clone()];
        let run = |mut rules: Vec<SdfRule>, mut planned: Vec<QosFlow>, stale: Vec<u32>| {
            let unconfirmed = Unconfirmed {
                qer_ids: stale,
                ..Default::default()
            };
            assign(
                &mut rules,
                &mut planned,
                &installed,
                &flows,
                &unconfirmed,
                1,
            );
            let of = |r: &SdfRule| {
                let on = r.flow.unwrap();
                assert!(planned.iter().any(|f| f.refs() == on), "{on:?}");
                (r.rule_id.clone(), on.qfi, r.ue.as_ref().unwrap().qri)
            };
            rules.iter().map(of).collect::<Vec<_>>()
        };
        let is = |id: &str, qfi, qri| (id.to_string(), qfi, qri);
        // B and A in the plan's order, the 5QI of B's flow changed.
        let (one, other) = (flow(1, 2, Some(1)), flow(2, 7, None));
        let rules = vec![rule("B", &one, 0), rule("A", &other, 0)];
        assert_eq!(
            run(rules, vec![one, other], vec![]),
            [is("B", 3, 3), is("A", 2, 2)]
        );
        // A leaves for a flow of its own; C is new, on A's old one.
        let (old, new) = (flow(1, 7, None), flow(2, 5, None));
        let rules = vec![rule("A", &new, 0), rule("C", &old, 0)];
        assert_eq!(
            run(rules, vec![old, new], vec![FLOW_QER_BASE + 4, 0x200]),
            [is("A", 5, 2), is("C", 2, 4)]
        );
    }

    /// What is told: the deletions first, then what is new or changed, and nothing that is as
    /// the UE and the NG-RAN know it.
    #[test]
    fn only_what_changed_is_told_2665() {
        let (two, three) = (flow(2, 7, None), flow(3, 1, Some(1)));
        let before = (
            [rule("A", &two, 2), rule("B", &three, 3)],
            [two.clone(), three.clone()],
        );
        let mut unsynced = Unsynced::default();
        unsynced.note((&before.0, &before.1), (&before.0, &before.1));
        assert!(unsynced.is_empty());

        let four = flow(4, 5, None);
        let after = (
            [rule("B", &three, 3), rule("C", &four, 4)],
            [three.clone(), four.clone()],
        );
        unsynced.note((&before.0, &before.1), (&after.0, &after.1));
        let own = changes_for_ue(&unsynced, &after.0, &after.1);
        let rules: Vec<_> = own.rules.iter().map(|r| (r.identifier, r.code)).collect();
        let (delete, create) = (
            qos_rule_code::DELETE_EXISTING_QOS_RULE,
            qos_rule_code::CREATE_NEW_QOS_RULE,
        );
        assert_eq!(rules, [(2, delete), (4, create)]);
        let flows: Vec<_> = own
            .descriptions
            .iter()
            .map(|d| (d.identifier, d.code))
            .collect();
        let (delete, create) = (
            qos_flow_description_code::DELETE_NEW_QOS_FLOW_DESCRIPTION,
            qos_flow_description_code::CREATE_NEW_QOS_FLOW_DESCRIPTION,
        );
        assert_eq!(flows, [(2, delete), (4, create)]);
        let (set_up, released) = changes_for_ran(&unsynced, &after.1);
        assert_eq!(set_up.iter().map(|f| f.qfi).collect::<Vec<_>>(), [4]);
        assert_eq!(released, [2]);

        // Another precedence at the UE, for the same PCC rule (#3811).
        let mut moved = after.0.clone();
        make_way(&mut moved[..1], &[10]);
        let mut only_moved = Unsynced::default();
        only_moved.note((&after.0, &after.1), (&moved, &after.1));
        assert_eq!(only_moved.ue_rules, BTreeSet::from([3]));
        let own = changes_for_ue(&only_moved, &moved, &after.1);
        let rules: Vec<_> = own
            .rules
            .iter()
            .map(|r| (r.identifier, r.precedence))
            .collect();
        assert_eq!(rules, [(3, 11)]);

        // Back again before anyone confirmed: all of it is told, as it is now.
        unsynced.note((&after.0, &after.1), (&before.0, &before.1));
        let (set_up, released) = changes_for_ran(&unsynced, &before.1);
        assert_eq!((set_up[0].qfi, released), (2, vec![4]));

        let stored = serde_json::to_value(&unsynced).unwrap();
        assert_eq!(
            serde_json::from_value::<Unsynced>(stored).unwrap(),
            unsynced
        );
        assert!(serde_json::from_value::<Unsynced>(json!({}))
            .unwrap()
            .is_empty());
    }
}
