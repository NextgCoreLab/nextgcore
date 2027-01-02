//! #2848: the PCC rules a UE asks for (TS 29.512 §4.2.4.17, `ueInitResReq`).
//!
//! Each `CREATE_PCC_RULE` gives a rule of its own, kept with the session; the other
//! operations change or delete the one that `pccRuleId` names, and only such a rule.
//!
//! What a UE may have is the operator's to say ("the PCF shall check whether the user is
//! allowed to request resources for services not known to the PCF"):
//! - its 5QI has to be in `pcf.policy.ue_requested_5qis`, which is empty by default;
//! - the guaranteed rates of the session, with those of its AF rules, stay within the
//!   subscriber's `gbrUl` and `gbrDl` (`SmPolicyDnnData`, TS 29.519). Without them there is no
//!   guaranteed rate for a UE;
//! - its rules come after the network's, so it cannot take its traffic out of one.

use std::sync::RwLock;

use nextgcore_sbi::message::SbiResponse;
use nextgcore_sbi::server::send_error;
use serde_json::Value;

use crate::context::PcfSess;
use crate::npcf_handler::{
    authorised_default_arp, is_gbr_5qi, AfPccRule, FlowInfo, FlowStatus, QosData,
};
use crate::sm_policy_build::{format_bitrate, parse_bitrate};

/// The precedence of a rule whose request has none.
const PRECEDENCE: u32 = 100;
/// A QoS rule cannot have 80, and 255 is the default QoS rule's (TS 24.501 §9.11.4.13).
const RESERVED_PRECEDENCE: u32 = 80;
const DEFAULT_RULE_PRECEDENCE: u32 = 255;
/// The packet filters of a session a UE has to support, less the default QoS rule's (TS
/// 24.501 §9.11.4.9).
const MAX_FILTERS: usize = 15;

/// The rules of a session that its UE asked for.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct UeRules {
    rules: Vec<AfPccRule>,
    /// How many rules and packet filters there have been: an identifier is used once.
    named: u32,
}

/// The 5QIs in force. Written once at start-up ([`set`]).
static ALLOWED_5QIS: RwLock<Vec<u8>> = RwLock::new(Vec::new());

/// Put `five_qis` in force.
pub fn set(five_qis: Vec<u8>) {
    *ALLOWED_5QIS.write().unwrap_or_else(|e| e.into_inner()) = five_qis;
}

fn allowed(five_qi: u8) -> bool {
    let list = ALLOWED_5QIS.read().unwrap_or_else(|e| e.into_inner());
    list.contains(&five_qi)
}

/// `pcf.policy.ue_requested_5qis` of a config root, empty when absent. Anything but a list of
/// 5QIs is an error, and start-up fails on it.
pub fn from_config_root(root: &serde_yaml::Value) -> Result<Vec<u8>, String> {
    let policy = root.get("pcf").and_then(|p| p.get("policy"));
    let Some(v) = policy.and_then(|p| p.get("ue_requested_5qis")) else {
        return Ok(Vec::new());
    };
    let five_qi = |v: &serde_yaml::Value| {
        let n = v.as_u64().and_then(|n| u8::try_from(n).ok());
        n.filter(|n| *n > 0)
    };
    let list = v.as_sequence().map(|l| l.iter().map(five_qi).collect());
    list.flatten()
        .ok_or_else(|| format!("pcf.policy.ue_requested_5qis: {v:?} is not a list of 5QIs"))
}

/// Why a request is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// The user is not allowed to.
    Denied(String),
    /// Its packet filters are not accepted.
    Filters(String),
    /// It is not an `UeInitiatedResourceRequest`.
    Malformed(&'static str),
}

impl Refusal {
    pub(crate) fn response(&self) -> SbiResponse {
        let (status, title, detail, cause) = match self {
            Refusal::Denied(why) => (403, "Forbidden", why.as_str(), "POLICY_CONTEXT_DENIED"),
            Refusal::Filters(why) => {
                let cause = "ERROR_TRAFFIC_MAPPING_INFO_REJECTED";
                (403, "Forbidden", why.as_str(), cause)
            }
            Refusal::Malformed(ie) => (400, "Bad Request", *ie, "MANDATORY_IE_INCORRECT"),
        };
        send_error(status, title, detail, Some(cause))
    }
}

impl UeRules {
    /// The SMF does not enforce these rules any more. Returns those that were the UE's.
    pub(crate) fn forget(&mut self, failed: &[String]) -> Vec<String> {
        let of_ue = |r: &AfPccRule| failed.contains(&r.pcc_rule_id);
        let gone = self.rules.iter().filter(|r| of_ue(r));
        let gone = gone.map(|r| r.pcc_rule_id.clone()).collect();
        self.rules.retain(|r| !of_ue(r));
        gone
    }

    /// Add them to `decision`.
    pub(crate) fn state_in(&self, decision: &mut Value) {
        for rule in &self.rules {
            decision["pccRules"][&rule.pcc_rule_id] = rule.to_json();
            decision["qosDecs"][&rule.qos_data.qos_id] = rule.qos_data.to_json();
        }
    }

    fn name(&mut self, kind: &str, sm_policy_id: &str) -> String {
        self.named += 1;
        format!("{kind}-ue-{}-{sm_policy_id}", self.named)
    }
}

/// Do what `request` asks of `sess`: the members of its `pccRules` and `qosDecs` that change.
/// Nothing is changed when it is refused.
pub(crate) fn authorize(
    sess: &mut PcfSess,
    request: &Value,
) -> Result<[(String, Value); 2], Refusal> {
    let mut ue = sess.ue_rules.clone();
    let op = request["ruleOp"].as_str().unwrap_or_default();
    let infos = request["packFiltInfo"].as_array().filter(|i| !i.is_empty());
    let infos = infos.ok_or(Refusal::Malformed("ueInitResReq.packFiltInfo"))?;
    let creates = op == "CREATE_PCC_RULE";
    let at = match request["pccRuleId"].as_str() {
        _ if creates => ue.rules.len(),
        Some(id) => (ue.rules.iter().position(|r| r.pcc_rule_id == id))
            .ok_or_else(|| Refusal::Denied(format!("{id} is not a PCC rule the UE asked for")))?,
        None => return Err(Refusal::Malformed("ueInitResReq.pccRuleId")),
    };
    if op == "DELETE_PCC_RULE" {
        let gone = ue.rules.remove(at);
        sess.ue_rules = ue;
        return Ok([
            (gone.pcc_rule_id, Value::Null),
            (gone.qos_data.qos_id, Value::Null),
        ]);
    }
    let mut rule = match ue.rules.get(at) {
        Some(rule) => rule.clone(),
        None => AfPccRule {
            pcc_rule_id: ue.name("PccRule", &sess.sm_policy_id),
            precedence: 0,
            flow_infos: Vec::new(),
            qos_data: QosData {
                qos_id: ue.name("QosDec", &sess.sm_policy_id),
                five_qi: 0,
                maxbr_ul: None,
                maxbr_dl: None,
                gbr_ul: None,
                gbr_dl: None,
                arp: Some(authorised_default_arp(sess)),
                qnc: None,
            },
            flow_status: FlowStatus::Enabled,
            rating_group: None,
            signalling: false,
        },
    };

    match op {
        "CREATE_PCC_RULE"
        | "MODIFY_PCC_RULE_AND_ADD_PACKET_FILTERS"
        | "MODIFY_PCC_RULE_AND_REPLACE_PACKET_FILTERS" => {
            if op == "MODIFY_PCC_RULE_AND_REPLACE_PACKET_FILTERS" {
                rule.flow_infos.clear();
            }
            for info in infos {
                let (flow_description, flow_direction) = packet_filter(info)?;
                rule.flow_infos.push(FlowInfo {
                    flow_description,
                    eth_flow_description: None,
                    flow_direction,
                    pack_filt_id: ue.name("pf", &sess.sm_policy_id),
                });
            }
        }
        "MODIFY_PCC_RULE_AND_DELETE_PACKET_FILTERS" => {
            for info in infos {
                let id = info["packFiltId"].as_str().unwrap_or_default();
                let before = rule.flow_infos.len();
                rule.flow_infos.retain(|f| f.pack_filt_id != id);
                if rule.flow_infos.len() == before {
                    let why = format!("{} has no packet filter {id:?}", rule.pcc_rule_id);
                    return Err(Refusal::Filters(why));
                }
            }
            if rule.flow_infos.is_empty() {
                return Err(Refusal::Filters("no packet filter would be left".into()));
            }
        }
        "MODIFY_PCC_RULE_WITHOUT_MODIFY_PACKET_FILTERS" => {}
        _ => return Err(Refusal::Malformed("ueInitResReq.ruleOp")),
    }
    let others = ue
        .rules
        .iter()
        .filter(|r| r.pcc_rule_id != rule.pcc_rule_id);
    let filters: usize = others.map(|r| r.flow_infos.len()).sum();
    if filters + rule.flow_infos.len() > MAX_FILTERS {
        return Err(Refusal::Filters(
            "more packet filters than a UE has to support".into(),
        ));
    }

    // One added filter does not change the precedence, a value the UE names does.
    if creates || !request["precedence"].is_null() {
        rule.precedence = precedence(sess, &ue, &rule.pcc_rule_id, request)?;
    }
    if creates || !request["reqQos"].is_null() {
        qos(sess, &ue, &mut rule, &request["reqQos"])?;
    }

    let mut decision = rule.qos_data.to_json();
    if !creates {
        // The SMF merges it into the one it holds.
        for rate in ["maxbrUl", "maxbrDl", "gbrUl", "gbrDl"] {
            if decision[rate].is_null() {
                decision[rate] = Value::Null;
            }
        }
    }
    let changed = [
        (rule.pcc_rule_id.clone(), rule.to_json()),
        (rule.qos_data.qos_id.clone(), decision),
    ];
    match ue.rules.get_mut(at) {
        Some(held) => *held = rule,
        None => ue.rules.push(rule),
    }
    sess.ue_rules = ue;
    Ok(changed)
}

/// A `PacketFilterInfo` as flow description and direction.
fn packet_filter(info: &Value) -> Result<(String, String), Refusal> {
    for other in ["tosTrafficClass", "spi", "flowLabel"] {
        if !info[other].is_null() {
            return Err(Refusal::Filters(format!("{other} is not supported")));
        }
    }
    let flow = info["packFiltCont"].as_str().unwrap_or_default();
    // TS 29.212 §5.3.54: an IPFilterRule from the remote end to the UE.
    let valid = flow.starts_with("permit out ") && nextgcore_ipfw::compile_rule(flow).is_ok();
    if !valid {
        return Err(Refusal::Filters(format!("{flow:?} is not a packet filter")));
    }
    let direction = match info["flowDirection"].as_str() {
        None | Some("BIDIRECTIONAL") => "BIDIRECTIONAL",
        Some(one @ ("UPLINK" | "DOWNLINK")) => one,
        Some(_) => {
            return Err(Refusal::Malformed(
                "ueInitResReq.packFiltInfo.flowDirection",
            ))
        }
    };
    Ok((flow.to_string(), direction.to_string()))
}

/// The precedence asked for, or the next free one after the network's rules.
fn precedence(
    sess: &PcfSess,
    ue: &UeRules,
    rule_id: &str,
    request: &Value,
) -> Result<u32, Refusal> {
    let asked = match &request["precedence"] {
        Value::Null => PRECEDENCE,
        p => (p.as_u64().and_then(|p| u32::try_from(p).ok()))
            .ok_or(Refusal::Malformed("ueInitResReq.precedence"))?,
    };
    let subscribed = sess.authorised_session_data.iter();
    let subscribed = subscribed.flat_map(|sd| sd.pcc_rules.iter().map(|r| r.precedence));
    let network = (sess.af_pcc_rules.iter().map(|r| r.precedence)).chain(subscribed);
    let last = network.filter(|p| *p < DEFAULT_RULE_PRECEDENCE).max();
    let mut p = asked.max(last.map_or(0, |p| p + 1));
    let others = |p: u32| {
        let mut others = ue.rules.iter().filter(|r| r.pcc_rule_id != rule_id);
        others.any(|r| r.precedence == p)
    };
    while p == RESERVED_PRECEDENCE || others(p) {
        p += 1;
    }
    if p >= DEFAULT_RULE_PRECEDENCE {
        return Err(Refusal::Denied("no precedence is left for the rule".into()));
    }
    Ok(p)
}

/// Authorize the `RequestedQos` `asked` for `rule`.
fn qos(sess: &PcfSess, ue: &UeRules, rule: &mut AfPccRule, asked: &Value) -> Result<(), Refusal> {
    let default = sess.authorised_session_data.as_ref();
    let five_qi = match &asked["5qi"] {
        Value::Null if asked.is_null() => default.map_or(9, |sd| sd.qos_index),
        n => (n.as_u64().and_then(|n| u8::try_from(n).ok()))
            .ok_or(Refusal::Malformed("ueInitResReq.reqQos.5qi"))?,
    };
    if !allowed(five_qi) {
        let why = format!("a UE may not ask for 5QI {five_qi} (pcf.policy.ue_requested_5qis)");
        return Err(Refusal::Denied(why));
    }
    let qos = &mut rule.qos_data;
    qos.five_qi = five_qi;
    [qos.gbr_ul, qos.gbr_dl, qos.maxbr_ul, qos.maxbr_dl] = [None, None, None, None];
    if !is_gbr_5qi(five_qi) {
        return Ok(());
    }
    let rate = |member: &str| {
        let rate = asked[member].as_str().and_then(parse_bitrate);
        rate.ok_or(Refusal::Malformed("ueInitResReq.reqQos"))
    };
    let (ul, dl) = (rate("gbrUl")?, rate("gbrDl")?);
    if ul == 0 && dl == 0 {
        return Err(Refusal::Malformed("ueInitResReq.reqQos"));
    }
    let others = ue
        .rules
        .iter()
        .filter(|r| r.pcc_rule_id != rule.pcc_rule_id);
    let others: Vec<&AfPccRule> = others.chain(&sess.af_pcc_rules).collect();
    for (member, asked, of) in [
        (
            "gbrUl",
            ul,
            (|q| &q.gbr_ul) as fn(&QosData) -> &Option<String>,
        ),
        ("gbrDl", dl, |q| &q.gbr_dl),
    ] {
        let limit = sess.policy_dnn_data.as_ref();
        let limit = limit.and_then(|d| parse_bitrate(d[member].as_str()?));
        let limit = limit.unwrap_or_default();
        let rates = others
            .iter()
            .filter_map(|r| parse_bitrate(of(&r.qos_data).as_ref()?));
        let used = rates.fold(asked, u64::saturating_add);
        if asked > 0 && used > limit {
            let why = format!("{member}: {used} bps in all, the subscriber may have {limit} bps");
            return Err(Refusal::Denied(why));
        }
    }
    let qos = &mut rule.qos_data;
    let (ul, dl) = (Some(format_bitrate(ul)), Some(format_bitrate(dl)));
    (qos.maxbr_ul, qos.maxbr_dl) = (ul.clone(), dl.clone());
    (qos.gbr_ul, qos.gbr_dl) = (ul, dl);
    Ok(())
}
