//! #2740: the QoS a UE asks for in a PDU SESSION MODIFICATION REQUEST (TS 24.501 §6.4.2).
//!
//! [`read`] checks the Requested QoS rules and QoS flow descriptions and makes the PCF's
//! `ueInitResReq` of them (TS 29.512 §4.2.4.17). The PCF answers with a PCC rule, which gets
//! its QoS flow and QoS rule as any other ([`crate::qos_flow`]); [`Asked::outcome`] says
//! whether the UE has what it asked for. If not, the request is rejected.
//!
//! One `ueInitResReq` is one operation on one PCC rule, so a request with more is rejected
//! with #32, as is a packet filter that no flow description can carry here (IPsec SPI, type
//! of service, flow label, Ethernet, RTP).

use std::net::{Ipv4Addr, Ipv6Addr};

use serde_json::{json, Value};

use crate::context::PolicyBinding;
use crate::gsm_build::{
    pf_component_type as component, pf_direction, qos_flow_description_code as flow_op,
    qos_flow_param_id as param, qos_rule_code as rule_op,
};
use crate::pcc_sdf::SdfRule;
use crate::policy::{format_bitrate, gsm_cause, parse_bitrate};
use crate::qos_flow::{is_gbr, ue_filters, UeFilter};

const IEI_REQUESTED_QOS_RULES: u8 = 0x7A;
const IEI_REQUESTED_QOS_FLOW_DESCRIPTIONS: u8 = 0x79;
const IEI_5GSM_CAUSE: u8 = 0x59;

/// The 5GSM causes of a UE that found an error in what the network gave it (TS 24.501
/// §6.4.2.6 a)).
const ERRORS_OF_THE_NETWORK: [u8; 7] = [41, 42, 44, 45, 83, 84, 85];

/// What a PDU SESSION MODIFICATION REQUEST asks for.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Asked {
    /// Nothing about QoS.
    Nothing,
    /// An operation for the PCF to authorize.
    Pcf {
        request: Value,
        /// The PCC rule it modifies or deletes; `None` for a new one.
        rule: Option<String>,
    },
    /// The UE does without these PCC rules' QoS rules or flows, which have an error.
    Drop(Vec<String>),
}

#[derive(Debug, Clone, PartialEq)]
struct Rule {
    qri: u8,
    op: u8,
    filters: Vec<Filter>,
    precedence: Option<u8>,
    qfi: Option<u8>,
}

#[derive(Debug, Clone, PartialEq)]
enum Filter {
    New {
        direction: u8,
        contents: Vec<(u8, Vec<u8>)>,
    },
    /// The identifier of one to delete.
    Existing(u8),
}

#[derive(Debug, Clone, Default, PartialEq)]
struct Flow {
    qfi: u8,
    op: u8,
    five_qi: Option<u8>,
    gfbr_ul: Option<u64>,
    gfbr_dl: Option<u64>,
}

/// The octets of `v`, taken from its front. `None` when it has fewer.
struct Octets<'a>(&'a [u8]);

impl<'a> Octets<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n)?;
        self.0 = tail;
        Some(head)
    }

    fn octet(&mut self) -> Option<u8> {
        self.take(1).map(|o| o[0])
    }

    fn length(&mut self) -> Option<usize> {
        let o = self.take(2)?;
        Some(usize::from(u16::from_be_bytes([o[0], o[1]])))
    }
}

/// The value of the optional IE `iei` of a PDU SESSION MODIFICATION REQUEST (TS 24.501
/// §8.3.7); `Err` when it does not end within the message.
fn optional_ie(n1: &[u8], iei: u8) -> Result<Option<&[u8]>, ()> {
    crate::gsm_ies::modification(n1).value_of(iei)
}

/// The QoS rules and the QoS flow descriptions IE of a PDU SESSION MODIFICATION COMMAND, which
/// have the IEIs of the request's (TS 24.501 §8.3.9); empty without.
pub(crate) fn qos_ies(command: &[u8]) -> (&[u8], &[u8]) {
    let ie = |iei| optional_ie(command, iei).ok().flatten().unwrap_or_default();
    (
        ie(IEI_REQUESTED_QOS_RULES),
        ie(IEI_REQUESTED_QOS_FLOW_DESCRIPTIONS),
    )
}

/// The Mapped EPS bearer contexts IE of a PDU SESSION MODIFICATION COMMAND; empty without.
pub(crate) fn mapped_contexts(command: &[u8]) -> &[u8] {
    let ie = optional_ie(command, crate::gsm_build::IEI_MAPPED_EPS_BEARER_CONTEXTS);
    ie.ok().flatten().unwrap_or_default()
}

/// The Requested QoS rules (TS 24.501 §9.11.4.13), or the 5GSM cause of the error.
fn rules(value: &[u8]) -> Result<Vec<Rule>, u8> {
    const SYNTAX: u8 = gsm_cause::SYNTACTICAL_ERROR_IN_QOS_OPERATION;
    let mut all = Octets(value);
    let mut out = Vec::new();
    while let Some(qri) = all.octet() {
        let body = all.length().and_then(|len| all.take(len)).ok_or(SYNTAX)?;
        let mut body = Octets(body);
        let head = body.octet().ok_or(SYNTAX)?;
        let (op, default, count) = (head >> 5, head & 0x10 != 0, head & 0x0F);
        let filters = (0..count)
            .map(|_| match op {
                rule_op::MODIFY_EXISTING_QOS_RULE_AND_DELETE_PACKET_FILTERS => {
                    body.octet().map(|o| Ok(Filter::Existing(o & 0x0F)))
                }
                _ => {
                    let direction = body.octet()? >> 4 & 0b11;
                    let len = body.octet()?;
                    let contents = components(body.take(usize::from(len))?);
                    Some(match contents {
                        Ok(_) if direction == 0 => {
                            Err(gsm_cause::SYNTACTICAL_ERROR_IN_PACKET_FILTER)
                        }
                        Ok(contents) => Ok(Filter::New {
                            direction,
                            contents,
                        }),
                        Err(cause) => Err(cause),
                    })
                }
            })
            .collect::<Option<Result<Vec<_>, u8>>>()
            .ok_or(SYNTAX)??;
        let precedence = body.octet();
        let qfi = body.octet().map(|o| o & 0x3F);
        let complete = match op {
            rule_op::CREATE_NEW_QOS_RULE => count > 0 && qfi.is_some(),
            rule_op::DELETE_EXISTING_QOS_RULE => count == 0 && precedence.is_none(),
            rule_op::MODIFY_EXISTING_QOS_RULE_WITHOUT_MODIFYING_PACKET_FILTERS => count == 0,
            3..=5 => count > 0,
            _ => false,
        };
        if !complete || !body.0.is_empty() {
            return Err(SYNTAX);
        }
        if op == rule_op::CREATE_NEW_QOS_RULE && default {
            return Err(gsm_cause::SEMANTIC_ERROR_IN_QOS_OPERATION);
        }
        out.push(Rule {
            qri,
            op,
            filters,
            precedence,
            qfi,
        });
    }
    Ok(out)
}

/// The components of one packet filter, each type once and those that go together.
fn components(contents: &[u8]) -> Result<Vec<(u8, Vec<u8>)>, u8> {
    const SYNTAX: u8 = gsm_cause::SYNTACTICAL_ERROR_IN_PACKET_FILTER;
    let mut rest = Octets(contents);
    let mut out: Vec<(u8, Vec<u8>)> = Vec::new();
    while let Some(kind) = rest.octet() {
        let len = match kind {
            component::MATCH_ALL => 0,
            component::PROTOCOL_IDENTIFIER | 0x85 | 0x86 | 0x8A | 0x8B => 1,
            component::SINGLE_LOCAL_PORT
            | component::SINGLE_REMOTE_PORT
            | component::TYPE_OF_SERVICE
            | component::EIGHT02_1Q_C_TAG_VID
            | component::EIGHT02_1Q_S_TAG_VID
            | component::ETHERTYPE => 2,
            component::FLOW_LABEL => 3,
            component::LOCAL_PORT_RANGE
            | component::REMOTE_PORT_RANGE
            | component::SECURITY_PARAMETER_INDEX => 4,
            component::DESTINATION_MAC_ADDRESS | component::SOURCE_MAC_ADDRESS => 6,
            component::IPV4_REMOTE_ADDRESS | component::IPV4_LOCAL_ADDRESS => 8,
            0x88 | 0x89 => 12,
            component::IPV6_REMOTE_ADDRESS | component::IPV6_LOCAL_ADDRESS => 17,
            // RTP multiplexed media: it says itself how long it is, which is not read.
            0x91 => rest.0.len(),
            _ => return Err(SYNTAX),
        };
        let value = rest.take(len).ok_or(SYNTAX)?;
        out.push((kind, value.to_vec()));
    }
    // One of each group in a filter.
    let group = |kind: u8| match kind {
        component::IPV6_REMOTE_ADDRESS => component::IPV4_REMOTE_ADDRESS,
        component::IPV6_LOCAL_ADDRESS => component::IPV4_LOCAL_ADDRESS,
        component::LOCAL_PORT_RANGE => component::SINGLE_LOCAL_PORT,
        component::REMOTE_PORT_RANGE => component::SINGLE_REMOTE_PORT,
        0x88 => component::DESTINATION_MAC_ADDRESS,
        0x89 => component::SOURCE_MAC_ADDRESS,
        other => other,
    };
    let mut groups: Vec<u8> = out.iter().map(|(kind, _)| group(*kind)).collect();
    groups.sort_unstable();
    let once = groups.windows(2).all(|two| two[0] != two[1]);
    let match_all = groups.first() == Some(&component::MATCH_ALL);
    if out.is_empty() || !once || (match_all && out.len() > 1) {
        return Err(SYNTAX);
    }
    Ok(out)
}

/// A packet filter as an IPFilterRule from the remote end to the UE (TS 29.212 §5.3.54).
fn flow_description(contents: &[(u8, Vec<u8>)]) -> Result<String, u8> {
    let (mut remote, mut local) = (
        ("any".to_string(), String::new()),
        ("assigned".to_string(), String::new()),
    );
    let mut protocol = None;
    for (kind, v) in contents {
        let port = |at: usize| u16::from_be_bytes([v[at], v[at + 1]]);
        match *kind {
            component::MATCH_ALL => return Err(gsm_cause::SEMANTIC_ERROR_IN_QOS_OPERATION),
            component::IPV4_REMOTE_ADDRESS => remote.0 = network(v)?,
            component::IPV4_LOCAL_ADDRESS => local.0 = network(v)?,
            component::IPV6_REMOTE_ADDRESS => remote.0 = network_v6(v)?,
            component::IPV6_LOCAL_ADDRESS => local.0 = network_v6(v)?,
            component::PROTOCOL_IDENTIFIER => protocol = Some(v[0]),
            component::SINGLE_LOCAL_PORT => local.1 = format!(" {}", port(0)),
            component::SINGLE_REMOTE_PORT => remote.1 = format!(" {}", port(0)),
            component::LOCAL_PORT_RANGE | component::REMOTE_PORT_RANGE => {
                if port(0) > port(2) {
                    return Err(gsm_cause::SEMANTIC_ERROR_IN_PACKET_FILTER);
                }
                let range = format!(" {}-{}", port(0), port(2));
                match *kind {
                    component::LOCAL_PORT_RANGE => local.1 = range,
                    _ => remote.1 = range,
                }
            }
            _ => return Err(gsm_cause::SERVICE_OPTION_NOT_SUPPORTED),
        }
    }
    let has = |kinds: [u8; 2]| contents.iter().any(|(kind, _)| kinds.contains(kind));
    if has([
        component::IPV4_REMOTE_ADDRESS,
        component::IPV4_LOCAL_ADDRESS,
    ]) && has([
        component::IPV6_REMOTE_ADDRESS,
        component::IPV6_LOCAL_ADDRESS,
    ]) {
        // No packet has addresses of both versions.
        return Err(gsm_cause::SYNTACTICAL_ERROR_IN_PACKET_FILTER);
    }
    // TCP, UDP, DCCP, SCTP, UDP-Lite: the others have no ports.
    let has_ports = !local.1.is_empty() || !remote.1.is_empty();
    if has_ports && protocol.is_some_and(|p| ![6, 17, 33, 132, 136].contains(&p)) {
        return Err(gsm_cause::SEMANTIC_ERROR_IN_PACKET_FILTER);
    }
    let protocol = protocol.map_or("ip".to_string(), |p| p.to_string());
    Ok(format!(
        "permit out {protocol} from {}{} to {}{}",
        remote.0, remote.1, local.0, local.1
    ))
}

/// An IPv6 address and its prefix length as `address/length`.
fn network_v6(v: &[u8]) -> Result<String, u8> {
    const SYNTAX: u8 = gsm_cause::SYNTACTICAL_ERROR_IN_PACKET_FILTER;
    let (address, length) = v.split_first_chunk::<16>().ok_or(SYNTAX)?;
    let address = u128::from_be_bytes(*address);
    Ok(match length {
        [0] => "any".to_string(),
        [128] => Ipv6Addr::from(address).to_string(),
        [length @ 1..=127] => {
            let mask = u128::MAX << (128 - length);
            format!("{}/{length}", Ipv6Addr::from(address & mask))
        }
        _ => return Err(SYNTAX),
    })
}

/// An IPv4 address and mask as `address/length`.
fn network(v: &[u8]) -> Result<String, u8> {
    let word = |at: usize| u32::from_be_bytes([v[at], v[at + 1], v[at + 2], v[at + 3]]);
    let (address, mask) = (word(0), word(4));
    if mask.leading_ones() != mask.count_ones() {
        return Err(gsm_cause::SERVICE_OPTION_NOT_SUPPORTED);
    }
    Ok(match mask.count_ones() {
        0 => "any".to_string(),
        32 => Ipv4Addr::from(address).to_string(),
        length => format!("{}/{length}", Ipv4Addr::from(address & mask)),
    })
}

/// The Requested QoS flow descriptions (TS 24.501 §9.11.4.12), or the 5GSM cause.
fn flows(value: &[u8]) -> Result<Vec<Flow>, u8> {
    let mut all = Octets(value);
    let mut out = Vec::new();
    while !all.0.is_empty() {
        out.push(flow(&mut all).ok_or(gsm_cause::SYNTACTICAL_ERROR_IN_QOS_OPERATION)?);
    }
    Ok(out)
}

fn flow(all: &mut Octets<'_>) -> Option<Flow> {
    let mut f = Flow {
        qfi: all.octet()? & 0x3F,
        op: all.octet()? >> 5,
        ..Default::default()
    };
    for _ in 0..all.octet()? & 0x3F {
        let (id, len) = (all.octet()?, all.octet()?);
        let v = all.take(usize::from(len))?;
        match id {
            param::FIVE_QI => f.five_qi = Some(*v.first().filter(|_| len == 1)?),
            param::GFBR_UPLINK => f.gfbr_ul = Some(bit_rate(v)?),
            param::GFBR_DOWNLINK => f.gfbr_dl = Some(bit_rate(v)?),
            _ => {}
        }
    }
    let complete = match f.op {
        flow_op::CREATE_NEW_QOS_FLOW_DESCRIPTION => f.five_qi.is_some(),
        flow_op::DELETE_NEW_QOS_FLOW_DESCRIPTION | flow_op::MODIFY_NEW_QOS_FLOW_DESCRIPTION => {
            f.qfi != 0
        }
        _ => false,
    };
    complete.then_some(f)
}

/// A bit rate parameter: 1, 4, 16, 64 and 256 of Kbps, then of Mbps, and so on.
fn bit_rate(v: &[u8]) -> Option<u64> {
    let [unit, high, low] = *v else {
        return None;
    };
    let step = u32::from(unit.min(25).checked_sub(1)?);
    let scale = 1000u64.pow(step / 5 + 1) * 4u64.pow(step % 5);
    Some(u64::from(u16::from_be_bytes([high, low])).saturating_mul(scale))
}

/// What the request `n1` asks of the session with `b`, or the 5GSM cause to reject it with.
pub(crate) fn read(n1: &[u8], b: &PolicyBinding) -> Result<Asked, u8> {
    const SYNTAX: u8 = gsm_cause::SYNTACTICAL_ERROR_IN_QOS_OPERATION;
    let ie = |iei: u8| optional_ie(n1, iei).map_err(|()| SYNTAX);
    let asked_rules = rules(ie(IEI_REQUESTED_QOS_RULES)?.unwrap_or_default())?;
    let asked_flows = flows(ie(IEI_REQUESTED_QOS_FLOW_DESCRIPTIONS)?.unwrap_or_default())?;
    if asked_rules.is_empty() && asked_flows.is_empty() {
        return Ok(Asked::Nothing);
    }
    let cause = ie(IEI_5GSM_CAUSE)?.map(|c| c[0]);
    if cause.is_some_and(|c| ERRORS_OF_THE_NETWORK.contains(&c)) {
        let bad = |r: &&SdfRule| {
            let named = |a: &Rule| {
                a.op == rule_op::DELETE_EXISTING_QOS_RULE
                    && r.ue.as_ref().is_some_and(|u| u.qri == a.qri)
            };
            let on = |f: &Flow| {
                f.op == flow_op::DELETE_NEW_QOS_FLOW_DESCRIPTION
                    && r.flow.is_some_and(|flow| flow.qfi == f.qfi)
            };
            asked_rules.iter().any(named) || asked_flows.iter().any(on)
        };
        let ids = b.pcc_sdf.iter().filter(bad).map(|r| r.rule_id.clone());
        return Ok(Asked::Drop(ids.collect()));
    }
    if b.emergency {
        return Err(gsm_cause::REQUEST_REJECTED_UNSPECIFIED);
    }
    if asked_rules.len() > 1 || asked_flows.len() > 1 {
        return Err(gsm_cause::SERVICE_OPTION_NOT_SUPPORTED);
    }
    operation(asked_rules.first(), asked_flows.first(), b)
}

/// The one operation on one PCC rule.
fn operation(rule: Option<&Rule>, flow: Option<&Flow>, b: &PolicyBinding) -> Result<Asked, u8> {
    // #3509: the PCF is asked with IP flows alone.
    if b.ethernet.is_some() {
        return Err(gsm_cause::SERVICE_OPTION_NOT_SUPPORTED);
    }
    const UNKNOWN: u8 = gsm_cause::SEMANTIC_ERROR_IN_QOS_OPERATION;
    let op = match (rule, flow) {
        (Some(r), _) => r.op,
        (None, Some(f)) if f.op == flow_op::DELETE_NEW_QOS_FLOW_DESCRIPTION => {
            rule_op::DELETE_EXISTING_QOS_RULE
        }
        _ => rule_op::MODIFY_EXISTING_QOS_RULE_WITHOUT_MODIFYING_PACKET_FILTERS,
    };
    let known = |qfi: u8| b.qos_flows.iter().find(|f| f.qfi == qfi);
    let target = match rule {
        Some(r) if op == rule_op::CREATE_NEW_QOS_RULE => {
            let in_use = r.qri == b.qfi && r.qri != 0;
            if in_use || b.pcc_sdf.iter().any(|s| qri(s) == Some(r.qri)) {
                return Err(UNKNOWN);
            }
            None
        }
        Some(r) if r.qri == b.qfi => return Err(gsm_cause::SEMANTIC_ERROR_IN_PACKET_FILTER),
        Some(r) => Some(
            b.pcc_sdf
                .iter()
                .find(|s| qri(s) == Some(r.qri))
                .ok_or(UNKNOWN)?,
        ),
        None => {
            let qfi = flow.map_or(0, |f| f.qfi);
            known(qfi).ok_or(UNKNOWN)?;
            let on_it = |s: &&SdfRule| s.flow.is_some_and(|f| f.qfi == qfi);
            let mut on_it = b.pcc_sdf.iter().filter(on_it);
            let one = on_it.next().ok_or(UNKNOWN)?;
            if on_it.next().is_some() {
                return Err(gsm_cause::SERVICE_OPTION_NOT_SUPPORTED);
            }
            Some(one)
        }
    };
    // "to modify or delete the packet filter(s) which were created by the network" (§6.4.2.4.1).
    if target.is_some_and(|t| !b.ue_created_rules.contains(&t.rule_id)) {
        return Err(gsm_cause::SEMANTIC_ERROR_IN_PACKET_FILTER);
    }
    let on = target.and_then(|t| t.flow).map(|f| f.qfi);
    // The rule's flow and the described one are the same one.
    let qfi = rule.and_then(|r| r.qfi).or(on).unwrap_or_default();
    if flow.is_some_and(|f| f.qfi != qfi) || (on.is_some() && on != Some(qfi)) {
        return Err(gsm_cause::SERVICE_OPTION_NOT_SUPPORTED);
    }

    let mut request = json!({});
    let filters = rule.map_or(&[][..], |r| &r.filters);
    let (name, filters) = match op {
        rule_op::CREATE_NEW_QOS_RULE => ("CREATE_PCC_RULE", new_filters(filters)?),
        rule_op::MODIFY_EXISTING_QOS_RULE_AND_ADD_PACKET_FILTERS => (
            "MODIFY_PCC_RULE_AND_ADD_PACKET_FILTERS",
            new_filters(filters)?,
        ),
        rule_op::MODIFY_EXISTING_QOS_RULE_AND_REPLACE_PACKET_FILTERS => (
            "MODIFY_PCC_RULE_AND_REPLACE_PACKET_FILTERS",
            new_filters(filters)?,
        ),
        other => {
            let held = target.map(|t| held_filters(b, t)).unwrap_or_default();
            let named: Vec<usize> = match other {
                rule_op::MODIFY_EXISTING_QOS_RULE_AND_DELETE_PACKET_FILTERS => filters
                    .iter()
                    .map(|f| match f {
                        Filter::Existing(id) => usize::from(*id),
                        Filter::New { .. } => 0,
                    })
                    .collect(),
                _ => vec![1],
            };
            let ids: Option<Vec<Value>> = named
                .iter()
                .map(|id| Some(json!({ "packFiltId": held.get(id.checked_sub(1)?)? })))
                .collect();
            let ids = ids.ok_or(gsm_cause::SYNTACTICAL_ERROR_IN_PACKET_FILTER)?;
            let name = match other {
                rule_op::DELETE_EXISTING_QOS_RULE => "DELETE_PCC_RULE",
                rule_op::MODIFY_EXISTING_QOS_RULE_AND_DELETE_PACKET_FILTERS => {
                    "MODIFY_PCC_RULE_AND_DELETE_PACKET_FILTERS"
                }
                _ => "MODIFY_PCC_RULE_WITHOUT_MODIFY_PACKET_FILTERS",
            };
            (name, ids)
        }
    };
    request["ruleOp"] = json!(name);
    request["packFiltInfo"] = json!(filters);
    if let Some(t) = target {
        request["pccRuleId"] = json!(t.rule_id);
    }
    if let Some(precedence) = rule.and_then(|r| r.precedence) {
        // The UE does not know that its rule has another precedence than the PCC rule (#3811).
        let same = target.filter(|t| t.precedence_at_ue() == Some(precedence));
        request["precedence"] = json!(same.map_or(u32::from(precedence), |t| t.precedence));
    }
    if op != rule_op::DELETE_EXISTING_QOS_RULE {
        // A new rule on the default flow, or on one that is there, asks for that one's QoS.
        let five_qi = flow
            .and_then(|f| f.five_qi)
            .or_else(|| known(qfi).map(|f| f.binding.five_qi))
            .or_else(|| (qfi == b.qfi).then_some(b.five_qi));
        let asks = flow.is_some() || op == rule_op::CREATE_NEW_QOS_RULE;
        if let Some(five_qi) = five_qi.filter(|_| asks) {
            request["reqQos"] = requested_qos(five_qi, flow, target, b)?;
        } else if op == rule_op::CREATE_NEW_QOS_RULE && qfi != 0 {
            return Err(UNKNOWN);
        }
    }
    let rule = target.map(|t| t.rule_id.clone());
    Ok(Asked::Pcf { request, rule })
}

fn qri(rule: &SdfRule) -> Option<u8> {
    rule.ue.as_ref().map(|u| u.qri)
}

/// Packet filters of the UE as `PacketFilterInfo`s.
fn new_filters(filters: &[Filter]) -> Result<Vec<Value>, u8> {
    filters
        .iter()
        .map(|f| {
            let Filter::New {
                direction,
                contents,
            } = f
            else {
                return Err(gsm_cause::SYNTACTICAL_ERROR_IN_PACKET_FILTER);
            };
            let flow = flow_description(contents)?;
            // As the UE is to have it back.
            let same = UeFilter {
                flow: flow.clone(),
                uplink: true,
                downlink: true,
            };
            ue_filters(vec![(same, None)], 1)
                .map_err(|_| gsm_cause::SERVICE_OPTION_NOT_SUPPORTED)?;
            let direction = match *direction {
                pf_direction::DOWNLINK_ONLY => "DOWNLINK",
                pf_direction::UPLINK_ONLY => "UPLINK",
                _ => "BIDIRECTIONAL",
            };
            Ok(json!({ "packFiltCont": flow, "flowDirection": direction }))
        })
        .collect()
}

/// The PCF's identifiers of the packet filters of the QoS rule of `rule`, in their order: the
/// UE's are 1, 2, ...
fn held_filters(b: &PolicyBinding, rule: &SdfRule) -> Vec<String> {
    let held = b.pcc_decisions.pcc_rules.get(&rule.rule_id);
    let infos = held.and_then(|r| r["flowInfos"].as_array());
    infos
        .into_iter()
        .flatten()
        .filter(|i| i["flowDescription"].is_string() && i["packetFilterUsage"] != json!(false))
        .map_while(|i| i["packFiltId"].as_str().map(str::to_string))
        .collect()
}

/// The `RequestedQos` of the PCC rule `target`, or of a new one.
fn requested_qos(
    five_qi: u8,
    flow: Option<&Flow>,
    target: Option<&SdfRule>,
    b: &PolicyBinding,
) -> Result<Value, u8> {
    let mut qos = json!({ "5qi": five_qi });
    if !is_gbr(five_qi).ok_or(gsm_cause::UNSUPPORTED_5QI_VALUE)? {
        return Ok(qos);
    }
    let Some(flow) = flow else {
        return Ok(qos);
    };
    let creates = flow.op == flow_op::CREATE_NEW_QOS_FLOW_DESCRIPTION;
    if creates && (flow.gfbr_ul.is_none() || flow.gfbr_dl.is_none()) {
        return Err(gsm_cause::SYNTACTICAL_ERROR_IN_QOS_OPERATION);
    }
    // "the sum of the previously authorized GBR for the affected PCC rule ... adjusted with the
    // difference between the requested GBR for the QoS flow and previously negotiated GBR for
    // the QoS flow" (TS 29.512 §4.2.4.17).
    let before = b.qos_flows.iter().find(|f| f.qfi == flow.qfi);
    let before = before.and_then(|f| f.rates).unwrap_or_default();
    let of_rule = |member: &str| {
        let rule = b.pcc_decisions.pcc_rules.get(&target?.rule_id)?;
        let decision = b
            .pcc_decisions
            .qos_decs
            .get(rule["refQosData"][0].as_str()?)?;
        parse_bitrate(decision[member].as_str()?)
    };
    for (member, asked, negotiated) in [
        ("gbrUl", flow.gfbr_ul, before.gfbr_ul),
        ("gbrDl", flow.gfbr_dl, before.gfbr_dl),
    ] {
        let of_rule = of_rule(member).unwrap_or_default();
        let sum = of_rule.saturating_add(asked.unwrap_or(negotiated));
        qos[member] = json!(format_bitrate(sum.saturating_sub(negotiated)));
    }
    Ok(qos)
}

impl Asked {
    /// The `ueInitResReq` for the PCF.
    pub(crate) fn request(&self) -> Option<Value> {
        match self {
            Asked::Pcf { request, .. } => Some(request.clone()),
            _ => None,
        }
    }

    /// Whether the session went from `before` to `after` as the UE asked, with the new PCC
    /// rules. `Err` has those that give the UE nothing.
    pub(crate) fn outcome(
        &self,
        before: &PolicyBinding,
        after: &PolicyBinding,
    ) -> Result<Vec<String>, Vec<String>> {
        let Asked::Pcf { request, rule } = self else {
            return Ok(Vec::new());
        };
        let held = |b: &PolicyBinding, id: &String| {
            let rule = b.pcc_sdf.iter().find(|r| r.rule_id == *id)?.clone();
            let flow = b
                .qos_flows
                .iter()
                .find(|f| rule.flow.is_some_and(|on| on.qfi == f.qfi));
            rule.ue.is_some().then(|| (rule.clone(), flow.cloned()))
        };
        let Some(id) = rule else {
            let old = &before.pcc_decisions.pcc_rules;
            let new = after.pcc_decisions.pcc_rules.keys();
            let new: Vec<String> = new.filter(|id| !old.contains_key(*id)).cloned().collect();
            return match new.iter().any(|id| held(after, id).is_some()) {
                true => Ok(new),
                false => Err(new),
            };
        };
        let now = held(after, id);
        let done = match request["ruleOp"].as_str() {
            Some("DELETE_PCC_RULE") => now.is_none(),
            _ => now.is_some() && now != held(before, id),
        };
        done.then(Vec::new).ok_or_else(Vec::new)
    }
}

/// How a request that the PCF did not grant is answered: the status and the application
/// error for the AMF and the 5GSM cause, or `None` for one to be ignored (TS 29.512
/// §4.2.4.17). Cause #38 is not one of those of a modification reject (TS 24.501
/// §6.4.2.4.1).
pub(crate) fn refusal(why: &crate::policy::PolicyError) -> Option<(u16, &'static str, u8)> {
    use crate::policy::PolicyError;
    if let PolicyError::Rejected { detail, .. } = why {
        let problem: Value = serde_json::from_str(detail).unwrap_or_default();
        match problem["cause"].as_str() {
            Some("ERROR_CONFLICTING_REQUEST") => return None,
            Some("ERROR_TRAFFIC_MAPPING_INFO_REJECTED") => {
                return Some((403, "N1_SM_ERROR", gsm_cause::QOS_NOT_ACCEPTED));
            }
            _ => {}
        }
    }
    if let Some((_, gsm)) = why.refusal() {
        return Some((403, "N1_SM_ERROR", gsm));
    }
    let (status, cause, gsm) = why.of_create();
    let gsm = match gsm {
        gsm_cause::INSUFFICIENT_RESOURCES => gsm,
        _ => gsm_cause::REQUEST_REJECTED_UNSPECIFIED,
    };
    Some((status, cause, gsm))
}

#[cfg(test)]
mod tests {
    use super::*;

    const REMOTE: [u8; 9] = [0x10, 192, 0, 2, 1, 255, 255, 255, 255];

    fn filter(contents: &[u8]) -> Result<Vec<Value>, u8> {
        let contents = components(contents)?;
        let direction = pf_direction::UPLINK_ONLY;
        new_filters(&[Filter::New {
            direction,
            contents,
        }])
    }

    /// TS 24.501 Table 9.11.4.13.1: each filter as the PCF gets it, or the cause.
    #[test]
    fn a_packet_filter_becomes_a_flow_description_2740() {
        let flow = |parts: &[&[u8]]| {
            filter(&parts.concat()).map(|f| f[0]["packFiltCont"].as_str().unwrap().to_string())
        };
        let ok = |s: &str| Ok(s.to_string());
        let net = [0x10, 10, 1, 2, 3, 255, 255, 0, 0];
        let ports = [0x41, 0, 80, 0, 90];
        let all = flow(&[&net, &[0x30, 6], &ports, &[0x50, 1, 0]]);
        assert_eq!(
            all,
            ok("permit out 6 from 10.1.0.0/16 256 to assigned 80-90")
        );
        assert_eq!(
            flow(&[&REMOTE]),
            ok("permit out ip from 192.0.2.1 to assigned")
        );
        for (contents, cause) in [
            (&[][..], 45),
            (&[0x77], 45),
            (&REMOTE[..8], 45),
            (&[0x30, 6, 0x30, 17], 45),
            (&[0x40, 0, 1, 0x41, 0, 1, 0, 2], 45),
            (&[1, 0x30, 6], 45),
            (&[1], 83),
            (&[0x30, 17, 0x41, 0, 9, 0, 8], 44),
            (&[0x30, 1, 0x40, 0, 9], 44),
            (&[0x60, 0, 0, 0, 1], 32),
            (&[0x70, 0xB8, 0xFC], 32),
            (&[0x10, 192, 0, 2, 1, 255, 0, 255, 0], 32),
            (&[0x10, 0, 0, 0, 0, 0, 0, 0, 0], 32),
        ] {
            assert_eq!(filter(contents), Err(cause), "{contents:02x?}");
        }
    }

    #[test]
    fn malformed_rules_and_flows_have_their_cause_2740() {
        let one = |op: u8, tail: &[u8]| {
            let body = [&[op][..], tail].concat();
            rules(&[&[1, 0, body.len() as u8][..], &body].concat())
        };
        let create = [&[0x20, 9][..], &REMOTE, &[80, 5]].concat();
        let rule = &one(0x21, &create).unwrap()[0];
        assert_eq!(
            (rule.qri, rule.precedence, rule.qfi),
            (1, Some(80), Some(5))
        );
        assert_eq!(one(0x31, &create), Err(83), "a second default rule");
        assert_eq!(one(0x22, &create), Err(84), "one filter fewer than it says");
        assert_eq!(one(0x20, &[80, 5]), Err(84), "no filter");
        assert_eq!(one(0x21, &create[..12]), Err(84), "no QFI");
        assert_eq!(one(0x40, &[80]), Err(84));
        assert_eq!(one(0xE0, &[]), Err(84), "a reserved operation");
        assert_eq!(one(0x21, &[&[0][..], &create[1..]].concat()), Err(45));
        assert_eq!(rules(&[1, 0, 9, 0x40]), Err(84));
        assert_eq!(rules(&[1, 0, 0]), Err(84));

        for bad in [
            &[5][..],
            &[5, 0x20, 0x40],
            &[5, 0x20, 0x41, 1, 2, 9, 9],
            &[5, 0x60, 0x41, 2, 2, 6, 0],
            &[5, 0x60, 0x41, 2, 3, 0, 0, 1],
            &[0, 0x40, 0],
            &[5, 0x80, 0],
        ] {
            assert_eq!(flows(bad), Err(84), "{bad:02x?}");
        }
        assert_eq!(bit_rate(&[7, 0, 3]), Some(12_000_000));
        assert_eq!(bit_rate(&[1, 0, 3]), Some(3_000));
    }

    #[test]
    fn an_ipv6_filter_becomes_a_flow_description_3783() {
        let address = |kind: u8, length: u8| {
            let address: Ipv6Addr = "2001:db8:99:ffff::1".parse().unwrap();
            [&[kind][..], &address.octets(), &[length]].concat()
        };
        let flow = |contents: &[u8]| flow_description(&components(contents)?);
        for (remote, local, expected) in [
            (128, 64, "2001:db8:99:ffff::1 to 2001:db8:99:ffff::/64"),
            (49, 0, "2001:db8:99:8000::/49 to any"),
        ] {
            let contents = [address(0x21, remote), address(0x23, local)].concat();
            assert_eq!(
                flow(&contents),
                Ok(format!("permit out ip from {expected}"))
            );
        }
        assert_eq!(flow(&address(0x21, 129)), Err(45));
        assert_eq!(flow(&address(0x21, 64)[..17]), Err(45));
        // One remote address, of one version.
        let two = [
            &address(0x21, 64)[..],
            &[0x10, 192, 0, 2, 1, 255, 255, 255, 255],
        ]
        .concat();
        assert_eq!(flow(&two), Err(45));
        // An IPv4 address at one end and an IPv6 address at the other, in both directions.
        let v4 = |kind: u8| [&[kind][..], &[10, 45, 0, 2], &[255; 4]].concat();
        for (four, six) in [(0x10, 0x23), (0x11, 0x21)] {
            let mixed = [v4(four), address(six, 64)].concat();
            assert_eq!(flow(&mixed), Err(45), "{four:#x} {six:#x}");
        }
    }

    /// The PCF gets the precedence of its PCC rule back, unless the UE asks for another one.
    #[test]
    fn the_pcf_knows_only_the_precedence_of_its_rule_3811() {
        let mut b = PolicyBinding::snapshot_default();
        b.ue_created_rules = ["r".to_string()].into_iter().collect();
        b.pcc_sdf = vec![serde_json::from_value(json!({
            "ruleId": "r", "precedence": 10, "dlPdrIds": [], "dlFlows": [], "qerId": 1,
            "mbrUlBps": 0, "mbrDlBps": 0, "flow": { "qerId": 0x302, "qfi": 2 },
            "ue": { "qri": 1, "filters": [], "precedence": 11 },
        }))
        .unwrap()];
        for (asked, expected) in [(11, 10), (12, 12), (10, 10)] {
            let rule = [&[0x61, 0x11, 9][..], &REMOTE, &[asked, 2]].concat();
            let head = [0x2E, 5, 1, 0xC9, 0x7A, 0, 3 + rule.len() as u8, 1, 0];
            let n1 = [&head[..], &[rule.len() as u8], &rule].concat();
            match read(&n1, &b) {
                Ok(Asked::Pcf { request, .. }) => assert_eq!(request["precedence"], expected),
                other => panic!("{:?}", other.err()),
            }
        }
    }

    #[test]
    fn an_ie_is_found_behind_the_others_2740() {
        let head = [0x2E, 5, 1, 0xC9];
        let others = [
            0x28, 1, 0, 0x59, 9, 0x55, 1, 2, 0xB1, 0x13, 1, 2, 0x7B, 0, 1, 7,
        ];
        let n1 = |tail: &[u8]| [&head[..], &others, tail].concat();
        assert_eq!(optional_ie(&n1(&[0x7A, 0, 1, 3]), 0x7A), Ok(Some(&[3][..])));
        assert_eq!(optional_ie(&n1(&[0x7A, 0, 2, 3]), 0x7A), Err(()));
        assert_eq!(optional_ie(&n1(&[0x66, 9]), 0x7A), Ok(None));
        assert_eq!(optional_ie(&head[..3], 0x7A), Ok(None));
    }
}
