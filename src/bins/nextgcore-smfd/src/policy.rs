//! Npcf_SMPolicyControl client + N1 SM container codec (TS 29.512 / TS 24.501)
//!
//! This module gives the SMF a real N7 interface:
//! - `sm_policy_create` / `sm_policy_update` / `sm_policy_delete` drive the
//!   PCF SM-policy association lifecycle over HTTP (TS 29.512 §4.2.2-4.2.5)
//!   with bounded timeouts.
//! - `parse_sm_policy_decision` extracts the authorized session AMBR, default
//!   QoS (5QI/ARP) and PCC rules (incl. chgDecs / traffContDecs references)
//!   from the SmPolicyDecision so they can be applied to N1 NAS messages and
//!   PFCP QERs/PDRs.
//! - N1 SM container codec: decode PDU Session Establishment/Modification
//!   Request (PTI, requested PDU session type, SSC mode — TS 24.501 §8.3) and
//!   build Accept/Reject/Modification Command messages with policy-derived
//!   QoS instead of hardcoded values.
//!
//! Config-default fallback (documented per remediation DoD): when no PCF is
//! configured (no `PCF_URI` env and no NRF) the SMF applies
//! [`PolicyDecision::config_default`] (5QI=9, AMBR 100/100 Mbps) and logs a
//! warning. When a PCF *is* configured, a rejection or transport failure is a
//! hard failure for the PDU session (no silent fallback).

use crate::session_address::SessionAddress;
use crate::sm_policy_association::{RequestInfo, SmPolicyAssociation};
use crate::{always_on, gsm_ies, secondary_auth, sm_policy_renewal};
use nextgcore_sbi::client::SbiClient;
use std::time::Duration;

// ---------------------------------------------------------------------------
// 5GSM cause values (TS 24.501 §9.11.4.2)
// ---------------------------------------------------------------------------
pub mod gsm_cause {
    /// #8 (TS 24.501 §9.11.4.2).
    pub const OPERATOR_DETERMINED_BARRING: u8 = 8;
    pub const INSUFFICIENT_RESOURCES: u8 = 26;
    pub const MISSING_OR_UNKNOWN_DNN: u8 = 27;
    /// #70 Missing or unknown DNN in a slice (TS 24.501 §9.11.4.2): the DNN is not
    /// subscribed on the requested S-NSSAI (#1878).
    pub const MISSING_OR_UNKNOWN_DNN_IN_A_SLICE: u8 = 70;
    pub const UNKNOWN_PDU_SESSION_TYPE: u8 = 28;
    pub const USER_AUTHENTICATION_OR_AUTHORIZATION_FAILED: u8 = 29;
    #[allow(dead_code)]
    pub const REQUEST_REJECTED_UNSPECIFIED: u8 = 31;
    /// #36 Regular deactivation (TS 24.501 §9.11.4.2): the network releases the
    /// session in the ordinary course -- here, because the NG-RAN released it (#582).
    pub const REGULAR_DEACTIVATION: u8 = 36;
    /// #33 Requested service option not subscribed (TS 24.501 §9.11.4.2).
    pub const REQUESTED_SERVICE_OPTION_NOT_SUBSCRIBED: u8 = 33;
    pub const NETWORK_FAILURE: u8 = 38;
    /// #39 Reactivation requested (TS 24.501 §9.11.4.2): the network releases the
    /// session and asks the UE to establish it again -- here, because the UPF that
    /// anchored it restarted and holds none of its state (#667, TS 23.527 §4.2).
    pub const REACTIVATION_REQUESTED: u8 = 39;
    pub const PDU_SESSION_TYPE_IPV4_ONLY_ALLOWED: u8 = 50;
    pub const PDU_SESSION_TYPE_IPV6_ONLY_ALLOWED: u8 = 51;
    /// #82 Maximum data rate per UE for user-plane integrity protection is too low.
    pub const INTEGRITY_PROTECTION_DATA_RATE_TOO_LOW: u8 = 82;
    /// #69 Insufficient resources for specific slice (TS 24.501 §9.11.4.2).
    /// Used when the NSACF declines a PDU-session admission for the S-NSSAI
    /// (slice PDU-session quota exhausted: NSACF 403, or 200 acuFailureList):
    /// TS 24.501 §4.6.3.1 rejects it with S-NSSAI based congestion control
    /// (§6.2.8, §6.4.1.4.2), which is #69. It was 67, "insufficient resources for
    /// specific slice and DNN", the S-NSSAI+DNN cause (#1144 review round 4).
    pub const INSUFFICIENT_RESOURCES_FOR_SPECIFIC_SLICE: u8 = 69;
    /// #68 Not supported SSC mode (TS 24.501 §9.11.4.2). Paired with the Allowed
    /// SSC mode IE so the UE knows what to request instead.
    pub const NOT_SUPPORTED_SSC_MODE: u8 = 68;
    /// #2740 (TS 24.501 §9.11.4.2): the causes for the QoS a UE asks for.
    pub const SERVICE_OPTION_NOT_SUPPORTED: u8 = 32;
    pub const QOS_NOT_ACCEPTED: u8 = 37;
    pub const SEMANTIC_ERROR_IN_PACKET_FILTER: u8 = 44;
    pub const SYNTACTICAL_ERROR_IN_PACKET_FILTER: u8 = 45;
    pub const UNSUPPORTED_5QI_VALUE: u8 = 59;
    pub const SEMANTIC_ERROR_IN_QOS_OPERATION: u8 = 83;
    pub const SYNTACTICAL_ERROR_IN_QOS_OPERATION: u8 = 84;
    /// #47 PTI mismatch (TS 24.501 §9.11.4.2, §7.3.1 a)).
    pub const PTI_MISMATCH: u8 = 47;
    /// #54 PDU session does not exist (TS 24.501 §9.11.4.2).
    pub const PDU_SESSION_DOES_NOT_EXIST: u8 = 54;
    /// #81 Invalid PTI value (TS 24.501 §9.11.4.2, §7.3.1 b)).
    pub const INVALID_PTI_VALUE: u8 = 81;
    /// #96 (TS 24.501 §9.11.4.2, §7.5.1).
    pub const INVALID_MANDATORY_INFORMATION: u8 = 96;
    /// #98 (TS 24.501 §9.11.4.2, §7.4).
    pub const MESSAGE_TYPE_NOT_COMPATIBLE_WITH_STATE: u8 = 98;
    /// #97 Message type non-existent or not implemented (TS 24.501 §9.11.4.2, §7.4).
    pub const MESSAGE_TYPE_NON_EXISTENT_OR_NOT_IMPLEMENTED: u8 = 97;
}

/// PDU session type values (TS 24.501 §9.11.4.11)
pub mod pdu_session_type {
    pub const IPV4: u8 = 1;
    pub const IPV6: u8 = 2;
    pub const IPV4V6: u8 = 3;
    pub const UNSTRUCTURED: u8 = 4;
    pub const ETHERNET: u8 = 5;
}

// ---------------------------------------------------------------------------
// Policy decision model (subset of TS 29.512 SmPolicyDecision)
// ---------------------------------------------------------------------------

/// An Allocation and Retention Priority as TS 29.571 §5.5.4.1 `Arp` gives it, for
/// QoS flow binding (#2315, TS 23.503 §6.1.3.2.4): equal when all three are.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Arp {
    pub priority_level: u8,
    pub preempt_cap: String,
    pub preempt_vuln: String,
}

/// A PCC rule extracted from the SmPolicyDecision (TS 29.512 §5.6.2.6)
#[derive(Debug, Clone, Default)]
pub struct PccRule {
    pub id: String,
    pub precedence: u32,
    /// 5QI from the referenced QoS decision (refQosData)
    pub five_qi: u8,
    pub mbr_ul_bps: Option<u64>,
    pub mbr_dl_bps: Option<u64>,
    pub gbr_ul_bps: Option<u64>,
    pub gbr_dl_bps: Option<u64>,
    pub flow_descriptions: Vec<String>,
    /// FlowStatus from the referenced traffic-control decision (refTcData)
    pub flow_enabled: bool,
    /// Charging decision reference present (refChgData)
    pub has_charging: bool,
}

/// The PCC-rule part of the PCF's decisions for one session, as the PCF wrote it
/// (#2313): the `pccRules` map and the decision maps a PCC rule references, each
/// entry merged decision by decision.
///
/// TS 29.512 §4.2.6.1: the create answer carries "a full description of all policy
/// decision(s)"; an UpdateNotify or an Update answer carries only "the changes ...
/// with respect to the last provided policy decision(s)". In a map attribute:
/// - a new id adds an entry "with the complete content";
/// - an existing id modifies its entry with what changed (bullets 1 to 6: an
///   attribute left out keeps its value, `null` deletes it, an array is replaced);
/// - `null` as the value deletes the entry;
/// - an unmodified entry is not provided at all.
///
/// And a PCC rule's `qosDecs` entry is provided only "if it has not been previously
/// provided" (§4.2.6.2.1), so a rule is resolved against the QoS decisions held, not
/// those of one decision. The rules a session enforces are therefore this state,
/// never one decision on its own. Before #2313 a `null` entry was skipped, a
/// modified rule was pushed a second time, and the binding held no rules at all, so
/// each notify started from none.
///
/// Held on the session's policy binding and persisted with it (#191), so a later
/// decision, also after a restart, merges onto what is in force.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct PccDecisions {
    /// `pccRules`, by PCC rule id.
    pub pcc_rules: serde_json::Map<String, serde_json::Value>,
    /// `qosDecs`, by QoS decision id (a rule's `refQosData`).
    pub qos_decs: serde_json::Map<String, serde_json::Value>,
    /// `traffContDecs`, by traffic control decision id (a rule's `refTcData`).
    pub traff_cont_decs: serde_json::Map<String, serde_json::Value>,
    /// `chgDecs`, by charging decision id (a rule's `refChgData`).
    pub chg_decs: serde_json::Map<String, serde_json::Value>,
    /// `umDecs`, by usage monitoring id (a rule's `refUmData`), #3157.
    pub um_decs: serde_json::Map<String, serde_json::Value>,
    /// The session rule in force and its `refUmData`.
    pub sess_rule: Option<(String, Option<String>)>,
    /// `lastReqUsageData` until it is asked of the UPF.
    pub last_req_usage_data: Option<serde_json::Value>,
    /// `policyCtrlReqTriggers`: the triggers in force. A decision that carries the
    /// attribute replaces them (an array, bullet 3).
    pub policy_ctrl_req_triggers: Vec<String>,
    /// `lastReqRuleData`: the rule data the PCF asked for last (§4.1.6), less what
    /// was answered or can no longer be ([`Self::take_allocated`]).
    pub last_req_rule_data: Vec<serde_json::Value>,
    /// `revalidationTime` (#2727), while the trigger `RE_TIMEOUT` is in force and until
    /// the policy was asked for (§4.2.3.4).
    pub revalidation_time: Option<String>,
    /// #2737: the default charging method of the session (`offline`, `online`, §4.2.2.3.2)
    /// and the CHF (`primaryChfAddress` of `chargingInfo`, §4.2.2.3.1).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offline: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub online: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chf_address: Option<String>,
    /// `secondaryChfAddress`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub second_chf_address: Option<String>,
    /// #2737: there was a CHF for the session when it was established, so its traffic is
    /// counted by charging key.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub counted_for_chf: bool,
}

/// See [`PccDecisions::asked_usage`].
pub struct AskedUsage<'a> {
    all: bool,
    ids: Vec<&'a str>,
}

impl AskedUsage<'_> {
    pub fn includes(&self, um_id: &str) -> bool {
        self.all || self.ids.contains(&um_id)
    }
}

impl PccDecisions {
    /// Merge the members decision `json` carries onto this state (TS 29.512
    /// §4.2.6.1); a member it leaves out leaves its map as it is.
    pub fn apply(&mut self, json: &serde_json::Value) {
        for (name, map) in [
            ("pccRules", &mut self.pcc_rules),
            ("qosDecs", &mut self.qos_decs),
            ("traffContDecs", &mut self.traff_cont_decs),
            ("chgDecs", &mut self.chg_decs),
            ("umDecs", &mut self.um_decs),
        ] {
            match json.get(name) {
                // Bullet 5: the attribute itself is deleted (`pccRules` and `chgDecs`
                // are nullable), so every entry goes.
                Some(serde_json::Value::Null) => map.clear(),
                Some(serde_json::Value::Object(delta)) => {
                    for (id, entry) in delta {
                        if entry.is_null() {
                            map.remove(id);
                        } else {
                            merge_patch(
                                map.entry(id.clone()).or_insert(serde_json::Value::Null),
                                entry,
                            );
                        }
                    }
                }
                _ => {}
            }
        }
        match json.get("policyCtrlReqTriggers") {
            Some(serde_json::Value::Null) => self.policy_ctrl_req_triggers.clear(),
            Some(serde_json::Value::Array(t)) => {
                self.policy_ctrl_req_triggers = t
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            }
            _ => {}
        }
        match json.get("lastReqRuleData") {
            Some(serde_json::Value::Null) => self.last_req_rule_data.clear(),
            Some(serde_json::Value::Array(r)) => self.last_req_rule_data = r.clone(),
            _ => {}
        }
        if let Some(asked) = json.get("lastReqUsageData") {
            self.last_req_usage_data = (!asked.is_null()).then(|| asked.clone());
        }
        self.apply_session_rule(json);
        if let Some(time) = json.get("revalidationTime") {
            self.revalidation_time = time.as_str().map(str::to_string);
        }
        // The PCF gives these once, with its first decision, and cannot change them.
        let flag = |name: &str| json.get(name).and_then(|v| v.as_bool());
        self.offline = self.offline.or(flag("offline"));
        self.online = self.online.or(flag("online"));
        if self.chf_address.is_none() {
            let address = |name: &str| {
                let address = json["chargingInfo"][name].as_str();
                address.filter(|a| !a.is_empty()).map(str::to_string)
            };
            self.chf_address = address("primaryChfAddress");
            self.second_chf_address = address("secondaryChfAddress");
        }
        let mut triggers = self.policy_ctrl_req_triggers.iter();
        if !triggers.any(|t| t == "RE_TIMEOUT") {
            self.revalidation_time = None;
        }
    }

    /// Which usage monitoring the session rule names (`refUmData`), merged like the rest.
    fn apply_session_rule(&mut self, json: &serde_json::Value) {
        let Some(rules) = json.get("sessRules").and_then(|v| v.as_object()) else {
            return;
        };
        if let Some((held, _)) = &self.sess_rule {
            if rules.get(held).is_some_and(|r| r.is_null()) {
                self.sess_rule = None;
            }
        }
        let Some((id, rule)) = rules.iter().find(|(_, r)| !r.is_null()) else {
            return;
        };
        let before = self.sess_rule.take().filter(|(held, _)| held == id);
        let um_id = match rule.get("refUmData") {
            Some(um_id) => um_id.as_str().map(str::to_string),
            None => before.and_then(|(_, um_id)| um_id),
        };
        self.sess_rule = Some((id.clone(), um_id));
    }

    /// The usage monitoring of the whole session.
    pub fn session_um_id(&self) -> Option<&str> {
        self.sess_rule.as_ref()?.1.as_deref()
    }

    /// The usage the PCF asked for (`RequestedUsageData`, TS 29.512 §4.2.6.5.3.3).
    pub fn asked_usage(&self) -> AskedUsage<'_> {
        let asked = self.last_req_usage_data.as_ref();
        let ids = asked.and_then(|a| a.get("refUmIds")?.as_array());
        AskedUsage {
            all: asked.and_then(|a| a.get("allUmIds")?.as_bool()) == Some(true),
            ids: (ids.into_iter().flatten())
                .filter_map(|id| id.as_str())
                .collect(),
        }
    }

    /// #3155, TS 29.512 §4.2.4.14: the rules held for which the PCF asked to be told
    /// that their resources are allocated, to report now. Each is reported once: its
    /// request is taken out, as is that of a rule in `failed`, which is reported as
    /// failed instead. A request for a rule not held yet stays.
    pub fn take_allocated(&mut self, failed: &[String]) -> Vec<String> {
        const TRIGGER: &str = "SUCC_RES_ALLO";
        let set = self.policy_ctrl_req_triggers.iter().any(|t| t == TRIGGER);
        let mut allocated = std::collections::BTreeSet::new();
        let mut kept = Vec::new();
        for request in std::mem::take(&mut self.last_req_rule_data) {
            let strings = |member: &str| -> Vec<String> {
                let list = request.get(member).and_then(|v| v.as_array());
                list.into_iter()
                    .flatten()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            };
            let (rules, mut data) = (strings("refPccRuleIds"), strings("reqData"));
            if !set || !data.iter().any(|d| d == TRIGGER) {
                kept.push(request);
                continue;
            }
            data.retain(|d| d != TRIGGER);
            if !data.is_empty() {
                kept.push(serde_json::json!({ "refPccRuleIds": rules, "reqData": data }));
            }
            let mut waiting = Vec::new();
            for id in rules {
                if failed.contains(&id) {
                    continue;
                }
                if self.pcc_rules.contains_key(&id) {
                    allocated.insert(id);
                } else {
                    waiting.push(id);
                }
            }
            if !waiting.is_empty() {
                kept.push(serde_json::json!({ "refPccRuleIds": waiting, "reqData": [TRIGGER] }));
            }
        }
        self.last_req_rule_data = kept;
        allocated.into_iter().collect()
    }

    /// #2315 review R2 m3: the rules `ids`, whose new decision the UPF did not take,
    /// put back as `before` held them (TS 29.512 §4.2.4.15, §4.2.3.16): a rule new to
    /// `before` is dropped, since it was not installed and is reported INACTIVE; a
    /// rule `before` held gets its entry back, since the SMF "shall retain the
    /// existing PCC rule as active without any modification". The QoS, traffic
    /// control and charging decisions those rules referenced in `before` are put
    /// back too, unless a rule not in `ids` references the same decision id now: that
    /// rule's decision was taken and stays.
    pub fn keep_rules_as_before(&mut self, before: &PccDecisions, ids: &[String]) {
        fn refs(rule: &serde_json::Value, member: &str) -> Vec<String> {
            rule.get(member)
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default()
        }
        if ids.is_empty() {
            return;
        }
        for id in ids {
            match before.pcc_rules.get(id) {
                Some(rule) => {
                    self.pcc_rules.insert(id.clone(), rule.clone());
                }
                None => {
                    self.pcc_rules.remove(id);
                }
            }
        }
        for member in ["refQosData", "refTcData", "refChgData"] {
            let restore: std::collections::BTreeSet<String> = ids
                .iter()
                .filter_map(|id| before.pcc_rules.get(id))
                .flat_map(|rule| refs(rule, member))
                .collect();
            let taken: std::collections::BTreeSet<String> = self
                .pcc_rules
                .iter()
                .filter(|(id, _)| !ids.contains(*id))
                .flat_map(|(_, rule)| refs(rule, member))
                .collect();
            let (now, then) = match member {
                "refQosData" => (&mut self.qos_decs, &before.qos_decs),
                "refTcData" => (&mut self.traff_cont_decs, &before.traff_cont_decs),
                _ => (&mut self.chg_decs, &before.chg_decs),
            };
            for dec_id in restore.difference(&taken) {
                match then.get(dec_id) {
                    Some(dec) => {
                        now.insert(dec_id.clone(), dec.clone());
                    }
                    None => {
                        now.remove(dec_id);
                    }
                }
            }
        }
    }

    /// The PCC rules in force, each resolved against the decisions it references,
    /// in rule-id order whatever order the decisions named them in. `def_five_qi` is
    /// the 5QI of a rule whose QoS decision is not held.
    pub fn rules(&self, def_five_qi: u8) -> Vec<PccRule> {
        let mut rules: Vec<PccRule> = self
            .pcc_rules
            .iter()
            .map(|(id, rule)| self.resolve(id, rule, def_five_qi))
            .collect();
        rules.sort_by(|a, b| a.id.cmp(&b.id));
        rules
    }

    fn resolve(&self, id: &str, rule: &serde_json::Value, def_five_qi: u8) -> PccRule {
        let first_ref = |member: &str| {
            rule.get(member)
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_str())
        };
        let mut r = PccRule {
            id: id.to_string(),
            precedence: rule
                .get("precedence")
                .and_then(|v| v.as_u64())
                .unwrap_or(255) as u32,
            five_qi: def_five_qi,
            flow_enabled: true,
            ..Default::default()
        };
        for fi in rule
            .get("flowInfos")
            .and_then(|v| v.as_array())
            .map(|a| a.as_slice())
            .unwrap_or(&[])
        {
            if let Some(d) = fi.get("flowDescription").and_then(|v| v.as_str()) {
                r.flow_descriptions.push(d.to_string());
            }
        }
        if let Some(q) = first_ref("refQosData").and_then(|q| self.qos_decs.get(q)) {
            if let Some(v) = q.get("5qi").and_then(|v| v.as_u64()) {
                r.five_qi = v as u8;
            }
            let rate = |member: &str| {
                q.get(member)
                    .and_then(|v| v.as_str())
                    .and_then(parse_bitrate)
            };
            r.mbr_ul_bps = rate("maxbrUl");
            r.mbr_dl_bps = rate("maxbrDl");
            r.gbr_ul_bps = rate("gbrUl");
            r.gbr_dl_bps = rate("gbrDl");
        }
        if let Some(tc) = first_ref("refTcData").and_then(|t| self.traff_cont_decs.get(t)) {
            r.flow_enabled = tc
                .get("flowStatus")
                .and_then(|v| v.as_str())
                .map(|s| s != "DISABLED" && s != "REMOVED")
                .unwrap_or(true);
        }
        r.has_charging = first_ref("refChgData").is_some_and(|c| self.chg_decs.contains_key(c));
        r
    }
}

/// RFC 7396 merge patch of `patch` onto `target`: an object is merged member by
/// member, a `null` member deletes, anything else replaces. It is TS 29.512
/// §4.2.6.1's bullets 1 to 6 for one map entry.
pub(crate) fn merge_patch(target: &mut serde_json::Value, patch: &serde_json::Value) {
    let serde_json::Value::Object(p) = patch else {
        *target = patch.clone();
        return;
    };
    if !target.is_object() {
        *target = serde_json::Value::Object(Default::default());
    }
    let t = target.as_object_mut().expect("an object");
    for (k, v) in p {
        if v.is_null() {
            t.remove(k);
        } else {
            merge_patch(t.entry(k.clone()).or_insert(serde_json::Value::Null), v);
        }
    }
}

/// Parsed SM policy decision applied to N1 (NAS) and N4 (PFCP QER/PDR)
#[derive(Debug, Clone)]
pub struct PolicyDecision {
    pub sm_policy_id: String,
    /// The association's absolute resource URI (#2724), from the create's answer only.
    pub sm_policy_uri: Option<String>,
    pub sess_ambr_ul_bps: u64,
    pub sess_ambr_dl_bps: u64,
    pub def_five_qi: u8,
    pub arp_priority_level: u8,
    /// #2315: the authorized default ARP whole (`authDefQos.arp`), which a PCC rule's
    /// QoS decision is compared with to bind it to the default QoS flow. `None` when
    /// the PCF gave none, or the decision is rebuilt from a binding.
    pub def_arp: Option<Arp>,
    /// #2741: the bit rates that go with a GBR default 5QI.
    pub def_rates: crate::default_flow::DefaultRates,
    /// The PCC rules in force: [`PccDecisions::rules`] of `pcc_decisions`.
    pub pcc_rules: Vec<PccRule>,
    /// #2313: the PCF's PCC-rule decisions in force for the session, merged.
    pub pcc_decisions: PccDecisions,
    /// True when this decision is the documented config-default fallback
    /// (no PCF configured), not an authorized PCF decision.
    pub is_config_default: bool,
    /// TSC management containers the PCF authorised for this session (#321,
    /// TS 29.512 `SmPolicyDecision.tsnBridgeManCont` / `tsnPortManContDstt` /
    /// `tsnPortManContNwtts`), decoded from base64 ready for N4.
    pub tsc: TscContainers,
    /// #2208: the QoS monitoring part of the decision (TS 29.512 §4.2.3.25), as
    /// the delta it is: `qosMonDecs`, the PCC rules' `refQosMon`, and whether
    /// `policyCtrlReqTriggers` carries QOS_MONITORING. Applied per session by
    /// `pcc_qos_mon::apply`.
    pub qos_mon: QosMonDelta,
}

/// The QoS monitoring members of one `SmPolicyDecision` (#2208, TS 29.512
/// §4.2.3.25), kept as the delta TS 29.512 §4.2.6.1 makes them: a map entry
/// carries only what was added, modified or removed, and `null` removes it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct QosMonDelta {
    /// `qosMonDecs` entries in the decision: `Some(object)` added or modified
    /// (merged as an RFC 7396 patch onto the stored instance), `None` removed.
    pub decs: Vec<(String, Option<serde_json::Value>)>,
    /// `qosMonDecs: null`: every QoS monitoring decision of the session is removed.
    pub decs_cleared: bool,
    /// The PCC rules in the decision and what each says about `refQosMon`.
    pub rules: Vec<(String, RuleQosMon)>,
    /// `Some(true)` when the decision carries `policyCtrlReqTriggers` with
    /// QOS_MONITORING, `Some(false)` when it carries the list without it, `None`
    /// when it carries no list (the trigger set is unchanged).
    pub qos_monitoring_trigger: Option<bool>,
    /// From the PCF's `suppFeat` (the create answer): whether it negotiated
    /// PacketDelayFailureReport (TS 29.512 Table 5.8-1 feature 73), so a
    /// measurement failure may be reported as `pdmf`.
    pub packet_delay_failure_report: Option<bool>,
}

impl QosMonDelta {
    /// Whether the decision says anything about QoS monitoring.
    pub fn is_empty(&self) -> bool {
        self.decs.is_empty()
            && !self.decs_cleared
            && self.rules.is_empty()
            && self.qos_monitoring_trigger.is_none()
            && self.packet_delay_failure_report.is_none()
    }
}

/// What one PCC rule entry of a decision says about its QoS monitoring.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleQosMon {
    /// The PCC rule is removed (`null` entry).
    Removed,
    /// `refQosMon` names these QoS Monitoring Data IDs.
    Refs(Vec<String>),
    /// `refQosMon: null`: QoS monitoring of the rule is disabled (§4.2.3.25.1).
    RefsRemoved,
    /// The rule is in the decision without `refQosMon`: a new rule with no QoS
    /// monitoring, or a modified one whose references are unchanged.
    Unchanged,
}

/// The QoS monitoring members of `json` (#2208).
pub fn parse_qos_mon_delta(json: &serde_json::Value) -> QosMonDelta {
    let mut d = QosMonDelta::default();
    match json.get("qosMonDecs") {
        Some(serde_json::Value::Null) => d.decs_cleared = true,
        Some(serde_json::Value::Object(m)) => {
            for (id, v) in m {
                d.decs.push((id.clone(), (!v.is_null()).then(|| v.clone())));
            }
        }
        _ => {}
    }
    if let Some(pcc) = json.get("pccRules").and_then(|v| v.as_object()) {
        for (id, rule) in pcc {
            let what = if rule.is_null() {
                RuleQosMon::Removed
            } else {
                match rule.get("refQosMon") {
                    None => RuleQosMon::Unchanged,
                    Some(serde_json::Value::Null) => RuleQosMon::RefsRemoved,
                    Some(v) => RuleQosMon::Refs(
                        v.as_array()
                            .map(|a| {
                                a.iter()
                                    .filter_map(|r| r.as_str().map(str::to_string))
                                    .collect()
                            })
                            .unwrap_or_default(),
                    ),
                }
            };
            d.rules.push((id.clone(), what));
        }
    }
    if let Some(t) = json.get("policyCtrlReqTriggers").and_then(|v| v.as_array()) {
        d.qos_monitoring_trigger = Some(t.iter().any(|v| v.as_str() == Some("QOS_MONITORING")));
    }
    if let Some(f) = json.get("suppFeat").and_then(|v| v.as_str()) {
        d.packet_delay_failure_report =
            Some(supports_feature(f, FEATURE_PACKET_DELAY_FAILURE_REPORT));
    }
    d
}

/// Whether the TS 29.571 §5.2.2 `SupportedFeatures` hex string `s` sets feature
/// `n` (1-based: feature 1 is the least significant bit of the last character).
pub fn supports_feature(s: &str, n: u32) -> bool {
    let Some(bit) = n.checked_sub(1) else {
        return false;
    };
    let pos = (bit / 4) as usize;
    s.len() > pos
        && (s.as_bytes()[s.len() - 1 - pos] as char)
            .to_digit(16)
            .is_some_and(|nibble| nibble & (1 << (bit % 4)) != 0)
}

/// The TSC management containers a PCF decision carries, decoded (#321).
///
/// Base64 on the SBI (TS 29.571 `Bytes`), raw octets on N4 (TS 29.244 §8.2.144 and
/// §8.2.182), so the decode happens exactly once, here, at the boundary between
/// the two — rather than in the N4 builder where a decode failure would be
/// discovered with a half-built message in hand.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TscContainers {
    /// The UMIC — bridge-level, no port identity.
    pub bridge_man_cont: Option<Vec<u8>>,
    /// The DS-TT port's PMIC, with its port number.
    pub port_man_cont_dstt: Option<(Vec<u8>, u32)>,
    /// One PMIC per NW-TT port, with its port number.
    pub port_man_cont_nwtts: Vec<(Vec<u8>, u32)>,
}

impl TscContainers {
    /// Whether the decision authorised any TSC configuration at all.
    pub fn is_empty(&self) -> bool {
        self.bridge_man_cont.is_none()
            && self.port_man_cont_dstt.is_none()
            && self.port_man_cont_nwtts.is_empty()
    }

    /// The TSC Management Information IEs these containers become on N4.
    ///
    /// One IE per NW-TT port carrying its PMIC and port number, plus one carrying
    /// the UMIC alone — which is the split TS 29.244 §7.5.4.18's own note
    /// prescribes ("several instances ... containing a Port Management Information
    /// Container together with a NW-TT Port Number, and only one instance ...
    /// containing a User Plane Node Management Information Container").
    ///
    /// The DS-TT container is deliberately NOT sent: §7.5.4.18 gives the TSC
    /// Management Information IE an NW-TT Port Number and no DS-TT one, because the
    /// device-side port's configuration travels to the DS-TT over NAS
    /// (TS 24.501 §5.4.5), not over N4. Sending it here with an NW-TT port number
    /// would tell the UPF to apply device-side configuration to a network-side port.
    pub fn to_n4_ies(&self) -> Vec<nextgcore_pfcp::types::TscManagementInformation> {
        use nextgcore_pfcp::types::TscManagementInformation;
        let mut out = Vec::new();
        for (cont, port) in &self.port_man_cont_nwtts {
            out.push(TscManagementInformation::port(cont.clone(), *port));
        }
        if let Some(umic) = &self.bridge_man_cont {
            out.push(TscManagementInformation::user_plane_node(umic.clone()));
        }
        out
    }
}

/// Decode a TS 29.571 `Bytes` (base64) member, or `None` when absent or malformed.
///
/// A malformed container is dropped WITH A WARNING rather than passed through: the
/// N4 IE is an octet string, so anything would encode, and a UPF would then apply
/// (or reject) configuration the PCF never sent. Logging it is what makes the gap
/// attributable to the PCF rather than to the UPF.
fn decode_container(v: Option<&serde_json::Value>, what: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    let s = v?.as_str()?;
    match base64::engine::general_purpose::STANDARD.decode(s) {
        Ok(bytes) => Some(bytes),
        Err(e) => {
            log::warn!("SmPolicyDecision {what} is not valid base64, ignoring: {e}");
            None
        }
    }
}

/// Parse one TS 29.512 `PortManagementContainer`. Both members are required by the
/// schema, so a value missing either is dropped rather than defaulted — a `portNum`
/// defaulted to 0 would name the NW-TT port the TSCTSF's derivation reserves.
fn parse_port_container(v: &serde_json::Value) -> Option<(Vec<u8>, u32)> {
    let cont = decode_container(v.get("portManCont"), "portManCont")?;
    let num = v.get("portNum")?.as_u64()?;
    Some((cont, num as u32))
}

/// Parse the TSC containers out of an `SmPolicyDecision` (#321).
pub fn parse_tsc_containers(json: &serde_json::Value) -> TscContainers {
    TscContainers {
        bridge_man_cont: decode_container(
            json.get("tsnBridgeManCont")
                .and_then(|v| v.get("bridgeManCont")),
            "tsnBridgeManCont.bridgeManCont",
        ),
        port_man_cont_dstt: json
            .get("tsnPortManContDstt")
            .and_then(parse_port_container),
        port_man_cont_nwtts: json
            .get("tsnPortManContNwtts")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(parse_port_container).collect())
            .unwrap_or_default(),
    }
}

impl PolicyDecision {
    /// Overlay the subscribed SM data onto a config-default decision (#79).
    ///
    /// Each member is applied ONLY when the subscription states it, so a
    /// subscription that carries a session-AMBR and no 5QI leaves the configured
    /// 5QI in place rather than zeroing it. That per-member granularity is the
    /// point: the criterion is "subscribed values win over config where present,
    /// config is the fallback", and a whole-struct replacement would make an absent
    /// member silently mean 0.
    ///
    /// Applied to the config-default arm only. With a PCF configured its decision
    /// is authoritative (TS 29.512 §4.2.2.5 / §4.2.2.6 have the PCF take the
    /// subscribed values as input and answer with authorised ones), so overlaying the
    /// subscription on
    /// top of a PCF answer would override the authorisation with its own input.
    pub fn apply_subscribed_baseline(&mut self, sub: &crate::udm::SubscribedSmData) {
        if let Some(ul) = sub.sess_ambr_ul_bps {
            self.sess_ambr_ul_bps = ul;
        }
        if let Some(dl) = sub.sess_ambr_dl_bps {
            self.sess_ambr_dl_bps = dl;
        }
        // TS 23.501 §5.7.2.7: it "shall be a Non-GBR 5QI", and no bit rates come with it.
        match sub.default_5qi {
            Some(five_qi) if crate::qos_flow::is_gbr(five_qi) == Some(true) => log::warn!(
                "the subscribed default 5QI {five_qi} is a GBR one; 5QI {} is used",
                self.def_five_qi
            ),
            Some(five_qi) => self.def_five_qi = five_qi,
            None => {}
        }
        if let Some(arp) = sub.arp_priority_level {
            self.arp_priority_level = arp;
        }
    }

    /// Documented config-default fallback used ONLY when no PCF is configured
    /// (see module docs). 5QI=9 non-GBR default bearer, 100 Mbps AMBR.
    pub fn config_default() -> Self {
        Self {
            sm_policy_id: String::new(),
            sm_policy_uri: None,
            sess_ambr_ul_bps: 100_000_000,
            sess_ambr_dl_bps: 100_000_000,
            def_five_qi: 9,
            arp_priority_level: 8,
            def_arp: None,
            def_rates: Default::default(),
            pcc_rules: Vec::new(),
            pcc_decisions: PccDecisions::default(),
            is_config_default: true,
            // No PCF means no TSC authorisation. There is deliberately no local
            // default here: TSC configuration comes from a TSN AF via the PCF, and
            // inventing one would have the SMF configure a bridge nobody asked for.
            tsc: TscContainers::default(),
            qos_mon: QosMonDelta::default(),
        }
    }

    /// Default QFI: for the default non-GBR rule the QFI equals the 5QI
    /// (standardized 5QI-to-QFI mapping used for the default flow).
    pub fn default_qfi(&self) -> u8 {
        self.def_five_qi & 0x3F
    }
}

/// Why an Npcf_SMPolicyControl operation has no decision.
#[derive(Debug)]
pub enum PolicyError {
    /// There is no PCF to ask (#2726).
    NoPcf(crate::pcf_selection::NoPcf),
    /// The PCF answered with an error.
    Rejected { status: u16, detail: String },
    /// The PCF does not take this SMF's access token (#2728): 401, or 403 with a
    /// challenge.
    Unauthorized { status: u16 },
    /// The request did not reach the PCF.
    Unreachable(String),
    /// No answer, or none that can be read.
    Transport(String),
    /// The PCF is overloaded (TS 29.500 §5.2.7.2: 429, or 503): the
    /// request may be retried, after `retry_after` when the PCF said (#874).
    Overloaded {
        status: u16,
        retry_after: Option<Duration>,
    },
}

impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PolicyError::NoPcf(why) => write!(f, "{why}"),
            PolicyError::Rejected { status, detail } => {
                write!(f, "PCF rejected SM policy: status={status} ({detail})")
            }
            PolicyError::Unauthorized { status } => write!(
                f,
                "the PCF does not accept the access token of this SMF (status={status}): \
                 check the OAuth2 configuration of both"
            ),
            PolicyError::Unreachable(e) => write!(f, "PCF not reached: {e}"),
            PolicyError::Transport(e) => write!(f, "PCF transport failure: {e}"),
            PolicyError::Overloaded {
                status,
                retry_after,
            } => write!(
                f,
                "PCF overloaded: status={status}, Retry-After {retry_after:?}"
            ),
        }
    }
}

/// How long the SMF waits before it asks the same PCF once more, without a `Retry-After`.
const PCF_RETRY_PAUSE: Duration = Duration::from_millis(500);
/// The longest `Retry-After` that is waited for: a UE waits 16 s for the answer to its
/// request (T3580, T3581; TS 24.501 Table 10.3.1).
const PCF_LONGEST_PAUSE: Duration = Duration::from_secs(5);

impl PolicyError {
    pub(crate) fn of_sending(e: &nextgcore_sbi::error::SbiError) -> Self {
        use nextgcore_sbi::error::SbiError;
        match e {
            // Not sent, as this PCF is overloaded (TS 29.500 §6.4.2).
            SbiError::OverloadShed(_) => Self::Overloaded {
                status: 503,
                retry_after: None,
            },
            e if e.may_go_elsewhere("POST") => Self::Unreachable(e.to_string()),
            e => Self::Transport(e.to_string()),
        }
    }

    /// The error that the answer `response` stands for.
    fn of_answer(response: &nextgcore_sbi::message::SbiResponse) -> Self {
        let status = response.status;
        let header = |name: &str| response.http.get_header(name);
        match status {
            429 | 503 => Self::Overloaded {
                status,
                retry_after: header("Retry-After")
                    .and_then(|v| v.trim().parse().ok())
                    .map(Duration::from_secs),
            },
            401 => Self::Unauthorized { status },
            403 if header("WWW-Authenticate").is_some() => Self::Unauthorized { status },
            _ => Self::Rejected {
                status,
                detail: response.http.content.clone().unwrap_or_default(),
            },
        }
    }

    /// Whether the PCF does not have the association that a request was about
    /// ([`SmPolicyAssociation::post`]).
    fn is_lost_association(&self) -> bool {
        matches!(self, Self::Rejected { status: 404, .. })
    }

    /// Whether the same request may do better a little later, or at another PCF (#2728).
    fn may_pass(&self) -> bool {
        matches!(self, Self::Overloaded { .. } | Self::Unreachable(_))
            || matches!(self, Self::Rejected { status, .. } if *status >= 500)
    }

    /// How long to wait before the same PCF is asked again. `None` when that is of no
    /// use, or longer than the UE waits.
    fn pause(&self) -> Option<Duration> {
        let pause = match self {
            Self::Overloaded {
                retry_after: Some(wait),
                ..
            } => *wait,
            Self::Unreachable(_) => return None,
            _ => PCF_RETRY_PAUSE,
        };
        (pause <= PCF_LONGEST_PAUSE).then_some(pause)
    }

    /// The application error and the 5GSM cause for a request that the PCF refuses by its
    /// policy (TS 29.512 Table 5.7.3-1, TS 29.502 Table 6.1.7.3-1). `None` for a failure,
    /// which says nothing about the subscriber (#2728).
    pub fn refusal(&self) -> Option<(&'static str, u8)> {
        let Self::Rejected { status, detail } = self else {
            return None;
        };
        let problem: serde_json::Value = serde_json::from_str(detail).unwrap_or_default();
        let by_subscription = (
            "SUBSCRIPTION_DENIED",
            gsm_cause::USER_AUTHENTICATION_OR_AUTHORIZATION_FAILED,
        );
        let no_resources = gsm_cause::INSUFFICIENT_RESOURCES_FOR_SPECIFIC_SLICE;
        match (status, problem["cause"].as_str()) {
            (403, Some("EXCEEDED_UE_SLICE_DATA_RATE")) => {
                Some(("EXCEEDED_UE_SLICE_DATA_RATE", no_resources))
            }
            (403, Some("EXCEEDED_SLICE_DATA_RATE")) => {
                Some(("EXCEEDED_SLICE_DATA_RATE", no_resources))
            }
            (403, Some("LATE_OVERLAPPING_REQUEST")) => Some((
                "LATE_OVERLAPPING_REQUEST",
                gsm_cause::REQUEST_REJECTED_UNSPECIFIED,
            )),
            (403, _) => Some(by_subscription),
            (400, Some("USER_UNKNOWN" | "ERROR_INITIAL_PARAMETERS" | "ERROR_TRIGGER_EVENT")) => {
                Some(by_subscription)
            }
            _ => None,
        }
    }

    /// The status and application error for the AMF, and the 5GSM cause for the UE, of a
    /// session that is not established.
    ///
    /// 504 also for an overloaded PCF: a 503 would say that this SMF is overloaded, and
    /// the AMF would hold back its other requests too (TS 29.500 §6.4.2).
    pub fn of_create(&self) -> (u16, &'static str, u8) {
        if let Some((cause, gsm)) = self.refusal() {
            return (403, cause, gsm);
        }
        match self {
            Self::NoPcf(_) | Self::Unreachable(_) | Self::Transport(_) => {
                (504, "PEER_NOT_RESPONDING", gsm_cause::NETWORK_FAILURE)
            }
            Self::Overloaded { .. } => (504, "NETWORK_FAILURE", gsm_cause::INSUFFICIENT_RESOURCES),
            Self::Rejected { .. } | Self::Unauthorized { .. } => {
                (504, "NETWORK_FAILURE", gsm_cause::NETWORK_FAILURE)
            }
        }
    }
}

/// Resolved PCF endpoint
#[derive(Debug, Clone, Default)]
pub struct PcfEndpoint {
    pub host: String,
    pub port: u16,
    /// The discovered PCF's `nfInstanceId` (TS 29.510 §6.1.6.2.2), `None` when the
    /// PCF was configured by `PCF_URI` rather than discovered (#1518).
    pub nf_instance_id: Option<String>,
    /// The discovered PCF's `nfSetIdList` (TS 29.510 §6.1.6.2.2), empty when it
    /// names none or the PCF was configured by `PCF_URI` (#1518).
    pub nf_set_ids: Vec<String>,
}

impl PcfEndpoint {
    /// The client for the Npcf_SMPolicyControl requests to this PCF, kept across them
    /// (#3266), with an NRF-issued Bearer token when OAuth2 enforcement is on.
    pub(crate) fn client(&self) -> std::sync::Arc<SbiClient> {
        crate::kept_client::kept_client(
            nextgcore_sbi::security::sbi_peer_client_config(&self.host, self.port),
            Some(nextgcore_sbi::types::NfType::Pcf),
        )
    }
}

/// The PCF an SM policy association was created at (#1518): what the
/// sm-policy-notify admission checks a notifying PCF against.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PcfIdentity {
    /// Its `nfInstanceId`. `None` when it was configured by `PCF_URI`.
    pub nf_instance_id: Option<String>,
    /// Its `nfSetIdList`.
    pub nf_set_ids: Vec<String>,
}

impl PcfEndpoint {
    /// The identity to record on the session bound to this PCF.
    pub fn identity(&self) -> PcfIdentity {
        PcfIdentity {
            nf_instance_id: self.nf_instance_id.clone(),
            nf_set_ids: self.nf_set_ids.clone(),
        }
    }
}

/// `id` without a `urn:uuid:` prefix, lower case: a certificate's URI SAN names the
/// instance as `urn:uuid:<uuid>` (TS 33.310 §6.1.3c), the NRF profile as the bare
/// UUID (TS 29.571 `NfInstanceId`), and a UUID compares case-insensitively (RFC 4122).
pub fn normalized_instance_id(id: &str) -> String {
    let bare = id
        .get(..9)
        .filter(|p| p.eq_ignore_ascii_case("urn:uuid:"))
        .map_or(id, |_| &id[9..]);
    bare.to_ascii_lowercase()
}

/// Whether the verified PCF `peer_instance_id` may notify for a session bound to
/// `bound` (#1518, TS 29.512 §4.2.3, TS 23.501 §5.21.3.2):
/// - with no recorded instance (a `PCF_URI` PCF, or a session from before this
///   change), any PCF: the NF type is all there is to check;
/// - the recorded instance itself;
/// - another instance only when the session recorded a set and the NRF profile this
///   SMF last discovered for that instance (still valid) lists one of those sets.
pub async fn pcf_may_notify_for(bound: &PcfIdentity, peer_instance_id: &str) -> bool {
    let Some(recorded) = bound.nf_instance_id.as_deref() else {
        return true;
    };
    let peer = normalized_instance_id(peer_instance_id);
    if peer == normalized_instance_id(recorded) {
        return true;
    }
    if bound.nf_set_ids.is_empty() || peer.is_empty() {
        return false;
    }
    nextgcore_sbi::context::global_context()
        .get_nf_instance(&peer)
        .await
        .is_some_and(|i| {
            i.nf_type == nextgcore_sbi::types::NfType::Pcf && i.in_any_set(&bound.nf_set_ids)
        })
}

pub(crate) fn split_host_port(uri: &str) -> Option<(String, u16)> {
    let stripped = uri
        .strip_prefix("https://")
        .or_else(|| uri.strip_prefix("http://"))
        .unwrap_or(uri);
    let host_port = stripped.split('/').next().unwrap_or(stripped);
    if let Some((host, port)) = host_port.rsplit_once(':') {
        Some((host.to_string(), port.parse().ok()?))
    } else {
        let default = if uri.starts_with("https://") { 443 } else { 80 };
        Some((host_port.to_string(), default))
    }
}

// ---------------------------------------------------------------------------
// Nnsacf_NSAC PDU-session admission (TS 29.536 §5.3 / §6.1.3.2)
// ---------------------------------------------------------------------------

/// Resolved NSACF endpoint. Serialisable: the NSACF that admitted a PDU session is
/// recorded on its policy binding, and the durable snapshot (#1164 follow-up).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NsacfEndpoint {
    pub host: String,
    pub port: u16,
}

impl NsacfEndpoint {
    /// The client for the Nnsacf_NSAC requests to this NSACF, kept across them
    /// (#3266), with an NRF-issued Bearer token when OAuth2 enforcement is on.
    fn client(&self) -> std::sync::Arc<SbiClient> {
        crate::kept_client::kept_client(
            nextgcore_sbi::security::sbi_peer_client_config(&self.host, self.port),
            Some(nextgcore_sbi::types::NfType::Nsacf),
        )
    }
}

/// Resolve the NSACF serving S-NSSAI `(sst, sd)`: the `NSACF_URI` env var first, then
/// NRF discovery (GET /nnrf-disc/v1/nf-instances?target-nf-type=NSACF&
/// requester-nf-type=SMF&snssais=[{sst, sd}]). Returns `None` when no NSACF is
/// configured/discoverable, so the caller can treat slice admission control as not
/// deployed (skip the check).
///
/// #1164: an NSACF serves specific S-NSSAIs (TS 23.501 §5.15.11), so the discovery
/// names the session's (TS 29.510 §6.2.3.2.3.1 `snssais`) and the instance taken is
/// one whose profile serves it. TS 29.510 §6.1.6.2.2 NFProfile `sNssais`: "If not
/// provided, the NF can serve any S-NSSAI". The first instance was taken before,
/// whatever slice the INCREASE or DECREASE was for.
///
/// #1164 follow-up:
/// - `plmn` is the serving PLMN `(mcc, mnc)`: a profile's `perPlmnSnssaiList` counts
///   only that PLMN's entry (TS 29.510 §6.1.6.2.2). `None` (not known) reads every one.
/// - The `nnsacf-nsac` service's own `sNssais` / `perPlmnSnssaiList` narrow the
///   profile's (TS 29.510 §6.1.6.2.3 NFService).
/// - An instance whose endpoint cannot be read is skipped for the next one, rather
///   than ending the resolution.
/// - An SD that is not 6 hex digits (TS 29.571 §5.4.4.2 Snssai `sd`) is neither asked
///   for nor cached.
///
/// #3008: with `smf.nsac_service_area` the NRF is asked for the NSACFs of that area.
pub async fn resolve_nsacf_endpoint(
    sst: u8,
    sd: Option<&str>,
    plmn: Option<(&str, &str)>,
) -> Option<NsacfEndpoint> {
    if let Some(sd) = sd.filter(|sd| !valid_sd(sd)) {
        log::warn!("NSACF resolution: S-NSSAI SD {sd:?} is not 6 hex digits; not resolved");
        return None;
    }
    if let Ok(uri) = std::env::var("NSACF_URI") {
        if let Some((host, port)) = split_host_port(&uri) {
            return Some(NsacfEndpoint { host, port });
        }
        log::warn!("NSACF_URI '{uri}' is not a valid URI — ignoring");
    }

    // NRF discovery, answered from the cache while the last result is valid (#1075,
    // #1072 round 2 m5): a releasing shutdown sends N DECREASEs, and each one used
    // to run its own discovery. Keyed by the S-NSSAI too (#1164).
    let nrf_uri = nextgcore_sbi::context::global_context()
        .get_nrf_uri()
        .await?;
    if let Some(area) = crate::nsac_area::own() {
        return crate::nsac_area::nsacf_of(area, &nrf_uri, sst, sd, plmn).await;
    }
    let key = nsacf_cache_key(&nrf_uri, sst, sd, plmn);
    if let Some(cached) = cached_nsacf(&key) {
        return Some(cached);
    }
    // #1617: the NRF client TLS for an https NRF URI or the production profile.
    let client = crate::kept_client::kept_client(
        nextgcore_sbi::nrf_tls::nrf_client_config_for_uri(&nrf_uri)?,
        None,
    );
    let mut snssai = serde_json::json!({ "sst": sst });
    if let Some(sd) = sd {
        snssai["sd"] = serde_json::json!(sd);
    }
    let mut request = nextgcore_sbi::message::SbiRequest::get("/nnrf-disc/v1/nf-instances");
    request.http.set_param("target-nf-type", "NSACF");
    request.http.set_param("requester-nf-type", "SMF");
    request
        .http
        .set_param("snssais", serde_json::json!([snssai]).to_string());
    let resp = client.send_request(request).await.ok()?;
    if resp.status != 200 {
        log::debug!("NRF NSACF discovery returned status {}", resp.status);
        return None;
    }
    let body: serde_json::Value = serde_json::from_str(resp.http.content.as_deref()?).ok()?;
    // #2919: every SMF takes the same one, whose counts are over all of them.
    let Some(endpoint) = nextgcore_sbi::selection::order_profiles(
        body.get("nfInstances")?.as_array()?,
        "nnsacf-nsac",
        nextgcore_sbi::selection::Among::Fixed,
    )
    .into_iter()
    .find_map(|inst| nsacf_serving(inst, plmn, sst, sd)) else {
        log::warn!(
            "NRF named no reachable NSACF serving S-NSSAI[SST:{sst} SD:{sd:?}]; slice \
             admission control is skipped for it"
        );
        return None;
    };
    // TS 29.510 §6.2.6.2.2 SearchResult.validityPeriod, in seconds; without one, a
    // short default rather than for ever.
    let validity = body
        .get("validityPeriod")
        .and_then(|v| v.as_u64())
        .map(Duration::from_secs)
        .unwrap_or(NSACF_DISCOVERY_DEFAULT_VALIDITY)
        .min(NSACF_DISCOVERY_MAX_VALIDITY);
    cache_nsacf(&key, &endpoint, validity);
    Some(endpoint)
}

/// The discovery cache key (#1164): the NRF, the S-NSSAI (SD lower-cased, and
/// validated before it gets here) and the serving PLMN.
fn nsacf_cache_key(nrf_uri: &str, sst: u8, sd: Option<&str>, plmn: Option<(&str, &str)>) -> String {
    format!(
        "{nrf_uri}|{sst}|{}|{}",
        sd.map(str::to_ascii_lowercase).unwrap_or_default(),
        plmn.map(|(mcc, mnc)| format!("{mcc}-{mnc}"))
            .unwrap_or_default()
    )
}

/// An owned `(mcc, mnc)` as the borrowed pair the NSACF resolution takes.
pub fn plmn_ref(plmn: &Option<(String, String)>) -> Option<(&str, &str)> {
    plmn.as_ref().map(|(mcc, mnc)| (mcc.as_str(), mnc.as_str()))
}

/// TS 29.571 §5.4.4.2 Snssai `sd`: `^[A-Fa-f0-9]{6}$` (#1164 follow-up).
pub fn valid_sd(sd: &str) -> bool {
    sd.len() == 6 && sd.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The endpoint of an NSACF instance from the NRF, when it serves S-NSSAI `(sst, sd)`
/// in `plmn` and its endpoint can be read (#1164 follow-up): its profile serves the
/// slice, and so does its `nnsacf-nsac` service when that lists slices of its own (TS
/// 29.510 §6.1.6.2.3). The host is the service's `ipEndPoints` IPv4 address, then the
/// profile's `ipv4Addresses`, then the service's or the profile's `fqdn`; the port the
/// service's, 7813 by default.
fn nsacf_serving(
    inst: &serde_json::Value,
    plmn: Option<(&str, &str)>,
    sst: u8,
    sd: Option<&str>,
) -> Option<NsacfEndpoint> {
    if !profile_serves_snssai(inst, plmn, sst, sd) {
        return None;
    }
    let service = inst
        .get("nfServices")
        .and_then(|s| s.as_array())
        .and_then(|svcs| {
            svcs.iter()
                .find(|s| s.get("serviceName").and_then(|n| n.as_str()) == Some("nnsacf-nsac"))
        });
    if service.is_some_and(|svc| !profile_serves_snssai(svc, plmn, sst, sd)) {
        return None;
    }
    let ip_endpoint = service
        .and_then(|s| s.get("ipEndPoints"))
        .and_then(|e| e.as_array())
        .and_then(|e| e.first());
    // #1324: the endpoint's IPv4 or IPv6 address, else the service's or the
    // NSACF's (IPv4, IPv6, FQDN).
    let host = nextgcore_sbi::nf_addressing::service_host(inst, service);
    let Some(host) = host else {
        log::debug!(
            "NSACF instance {:?} names no address or FQDN; trying the next",
            inst.get("nfInstanceId")
        );
        return None;
    };
    let port = ip_endpoint
        .and_then(|e| e.get("port"))
        .and_then(|p| p.as_u64())
        .and_then(|p| u16::try_from(p).ok())
        .unwrap_or(7813);
    Some(NsacfEndpoint { host, port })
}

/// Whether an NF profile, or an NF service (TS 29.510 §6.1.6.2.2, §6.1.6.2.3), serves
/// S-NSSAI `(sst, sd)`. Its `perPlmnSnssaiList`, when present, overrides `sNssais`:
/// only the serving PLMN's entry counts (#1164 follow-up), every one when `plmn` is
/// not known. With neither, "the NF can serve any S-NSSAI". An ExtSnssai entry (TS
/// 29.571 §5.4.5.1) serves it with the same SST and the same SD (none with none), or
/// any SD when `wildcardSd` is set, or an SD inside one of its `sdRanges`.
pub(crate) fn profile_serves_snssai(
    profile: &serde_json::Value,
    plmn: Option<(&str, &str)>,
    sst: u8,
    sd: Option<&str>,
) -> bool {
    let in_plmn = |p: &serde_json::Value| {
        plmn.is_none_or(|(mcc, mnc)| {
            p["plmnId"]["mcc"].as_str() == Some(mcc) && p["plmnId"]["mnc"].as_str() == Some(mnc)
        })
    };
    let per_plmn: Option<Vec<&serde_json::Value>> = profile
        .get("perPlmnSnssaiList")
        .and_then(|v| v.as_array())
        .map(|plmns| {
            plmns
                .iter()
                .filter(|p| in_plmn(p))
                .filter_map(|p| p.get("sNssaiList").and_then(|l| l.as_array()))
                .flatten()
                .collect()
        });
    let list: Vec<&serde_json::Value> = match per_plmn {
        Some(list) => list,
        None => match profile.get("sNssais").and_then(|v| v.as_array()) {
            Some(list) => list.iter().collect(),
            None => return true,
        },
    };
    let sd = sd.map(str::to_ascii_lowercase);
    list.iter().any(|e| {
        if e.get("sst").and_then(|v| v.as_u64()) != Some(u64::from(sst)) {
            return false;
        }
        if e.get("wildcardSd").and_then(|v| v.as_bool()) == Some(true) {
            return true;
        }
        let entry_sd = e
            .get("sd")
            .and_then(|v| v.as_str())
            .map(str::to_ascii_lowercase);
        if entry_sd == sd {
            return true;
        }
        let (Some(sd), Some(ranges)) =
            (sd.as_deref(), e.get("sdRanges").and_then(|v| v.as_array()))
        else {
            return false;
        };
        let Ok(value) = u32::from_str_radix(sd, 16) else {
            return false;
        };
        ranges.iter().any(|r| {
            let bound = |k: &str| {
                r.get(k)
                    .and_then(|v| v.as_str())
                    .and_then(|s| u32::from_str_radix(s, 16).ok())
            };
            matches!((bound("start"), bound("end")), (Some(a), Some(b)) if a <= value && value <= b)
        })
    })
}

/// The NSACF discovered through each NRF for each S-NSSAI, until its result's
/// validity ends (#1075, #1164). Keyed by the NRF URI and the S-NSSAI
/// ([`nsacf_cache_key`]), so a different NRF, or another slice, is asked afresh. Process-
/// global: a test that sets an NRF and resolves through it holds
/// `PROCESS_STATE_TEST_LOCK` (#1150 review round 2 n1).
static NSACF_DISCOVERY_CACHE: std::sync::Mutex<
    Option<std::collections::HashMap<String, (NsacfEndpoint, std::time::Instant)>>,
> = std::sync::Mutex::new(None);

/// How long a discovery result without a `validityPeriod` is reused.
const NSACF_DISCOVERY_DEFAULT_VALIDITY: Duration = Duration::from_secs(60);
/// The longest a discovered NSACF is reused, whatever the NRF says.
const NSACF_DISCOVERY_MAX_VALIDITY: Duration = Duration::from_secs(3600);

fn cached_nsacf(key: &str) -> Option<NsacfEndpoint> {
    let mut cache = NSACF_DISCOVERY_CACHE
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let map = cache.as_mut()?;
    match map.get(key) {
        Some((endpoint, until)) if std::time::Instant::now() < *until => Some(endpoint.clone()),
        Some(_) => {
            map.remove(key);
            None
        }
        None => None,
    }
}

/// Drop every cached discovery that named `endpoint` (#1150 review M1): it failed a
/// transaction, so the next resolution asks the NRF again -- after an NSACF failover
/// the NRF names the new one.
fn forget_cached_nsacf(endpoint: &NsacfEndpoint) {
    nextgcore_sbi::nsacf_selection::did_not_answer(&endpoint.host, endpoint.port);
    if let Some(map) = NSACF_DISCOVERY_CACHE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_mut()
    {
        map.retain(|_, (cached, _)| cached.host != endpoint.host || cached.port != endpoint.port);
    }
}

fn cache_nsacf(key: &str, endpoint: &NsacfEndpoint, validity: Duration) {
    NSACF_DISCOVERY_CACHE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get_or_insert_with(std::collections::HashMap::new)
        .insert(
            key.to_string(),
            (endpoint.clone(), std::time::Instant::now() + validity),
        );
}

/// Outcome of an Nnsacf_NSAC PDU-session admission query (TS 29.536).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NsacAdmission {
    /// PDU session admitted (HTTP 204) — proceed with establishment.
    Admitted,
    /// PDU session rejected (HTTP 403, or 200 with this SUPI in acuFailureList)
    /// — reject with 5GSM cause #69.
    Rejected,
    /// #4020: admitted. The NSACF has no maximum for the S-NSSAI of the home PLMN, and does not
    /// count the session for it.
    NotLimitedAtHome,
    /// #4020: refused for the S-NSSAI of one PLMN. The other one is counted, to give back: that of
    /// the home PLMN in `counted`, or else that of the serving PLMN.
    PartlyRejected {
        counted: Option<crate::nsac_home::HomeCount>,
    },
    /// NSACF returned an unexpected status, or the request provably never left
    /// (no connection). The caller decides the fail-open vs fail-closed policy.
    Unavailable,
    /// No answer came (#1072 review m2): the NSACF may still have applied the
    /// INCREASE. Fail-open as [`NsacAdmission::Unavailable`], and reconciled with a
    /// precautionary DECREASE.
    NoAnswer,
}

/// The outcome of an admission request that got no answer. One that provably never left (the
/// connection or the TLS handshake failed) changed no count. Anything later may have reached
/// the NSACF and been applied, and so may one that an SCP says did not reach it (#2931).
fn admission_unanswered(error: &nextgcore_sbi::SbiError) -> NsacAdmission {
    use nextgcore_sbi::SbiError;
    match error {
        SbiError::ConnectionError(_)
        | SbiError::ScpUnreachable(_)
        | SbiError::TlsError(_)
        | SbiError::InvalidUri(_)
        | SbiError::SerializationError(_) => NsacAdmission::Unavailable,
        _ => NsacAdmission::NoAnswer,
    }
}

/// Query the NSACF whether a new PDU session may be established on `s_nssai`
/// for `psi` (TS 29.536 §6.1.3.3, POST /nnsacf-nsac/v1/slices/pdus).
///
/// Sends a nested `PduACRequestData` (§6.1.6.2.7): `pduACRequestInfo[]` each
/// with `supi`, `anType`, `pduSessionId` and an `acuOperationList[]` of
/// `{updateFlag, snssai}`. The decision is the HTTP status (§6.1.3.3.3.1):
/// **204** admitted, **200** with an `acuFailureList` keyed by SUPI when this
/// SUPI's session failed → [`NsacAdmission::Rejected`], **403** ProblemDetails
/// (total failure) → [`NsacAdmission::Rejected`]. A transport error or an
/// unexpected status is [`NsacAdmission::Unavailable`] so the caller can
/// degrade-open. `nf_id` is this SMF's NF instance id (the request's `nfId`).
pub async fn nsac_pdu_session_admit(
    nsacf: &NsacfEndpoint,
    nf_id: &str,
    supi: &str,
    psi: u8,
    sst: u8,
    sd: Option<&str>,
    home: Option<&crate::nsac_home::HomeCount>,
) -> NsacAdmission {
    let body = crate::nsac_area::request("INCREASE", nf_id, supi, psi, sst, sd, home);
    let client = nsacf.client();
    let resp = match client.post_json("/nnsacf-nsac/v1/slices/pdus", &body).await {
        Ok(r) => r,
        Err(e) => {
            log::warn!("NSACF PDU-session admission query failed: {e}");
            client.close().await;
            // #1150 review M1: a discovered NSACF that does not answer is
            // discovered again next time, not reused for its whole validity.
            if !e.is_untried() {
                forget_cached_nsacf(nsacf);
            }
            return admission_unanswered(&e);
        }
    };
    client.close().await;
    if resp.status >= 500 {
        forget_cached_nsacf(nsacf);
    }

    match resp.status {
        // All requested S-NSSAIs for this PDU session admitted.
        204 => NsacAdmission::Admitted,
        // #1766: the NSACF's OAuth2 gate refusing our token is not an admission
        // decision; the NSACF is as good as unavailable.
        401 | 403 if resp.is_bearer_refusal() => {
            log::warn!(
                "NSACF refused the SMF's access token (HTTP {}); treating it as unavailable",
                resp.status
            );
            NsacAdmission::Unavailable
        }
        // Total failure (ProblemDetails) -> reject with 5GSM cause #69.
        403 => {
            log::info!(
                "NSACF rejected PDU session for S-NSSAI[SST:{sst} SD:{sd:?}] (403 total failure)"
            );
            NsacAdmission::Rejected
        }
        // Partial failure: UeACResponseData.acuFailureList keyed by SUPI. Our
        // SUPI appearing means this PDU session's S-NSSAI failed.
        200 => {
            let body = resp.http.content.as_deref();
            let body = body.and_then(|c| serde_json::from_str::<serde_json::Value>(c).ok());
            let failures = body.map(|body| body["acuFailureList"][supi].clone());
            let verdict = crate::nsac_home::verdict(&failures.unwrap_or_default(), (sst, sd), home);
            if !matches!(
                verdict,
                NsacAdmission::Admitted | NsacAdmission::NotLimitedAtHome
            ) {
                log::info!(
                    "NSACF rejected PDU session for S-NSSAI[SST:{sst} SD:{sd:?}] (acuFailureList)"
                );
            }
            verdict
        }
        other => {
            log::warn!("NSACF PDU-session admission returned HTTP {other} (expected 204/200/403)");
            NsacAdmission::Unavailable
        }
    }
}

/// NSACF DECREASEs that failed (#1072 review M3): a transport error, or an answer
/// that is not 2xx. Each one leaves a PDU session counted at the NSACF.
/// Exported as `smf_nsac_decrease_failures_total`.
pub static NSAC_DECREASE_FAILURES: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Count a PDU session out at the NSACF: Nnsacf_NSAC_NumOfPDUsUpdate with DECREASE
/// (TS 29.536 §5.2.2.2, TS 23.502 §4.2.11.4), at a release or a create rollback.
/// Best-effort; returns whether the NSACF accepted it. A failure is logged and
/// counted (#1072 review M3), unless `precautionary` (a DECREASE for an INCREASE
/// whose answer never came, #1072 review m2, which the NSACF treats as a no-op
/// when it never applied the INCREASE).
pub async fn nsac_pdu_session_release(
    nsacf: &NsacfEndpoint,
    nf_id: &str,
    supi: &str,
    psi: u8,
    sst: u8,
    sd: Option<&str>,
    home: Option<&crate::nsac_home::HomeCount>,
) -> bool {
    nsac_decrease(nsacf, nf_id, supi, psi, sst, sd, home, false).await
}

/// [`nsac_pdu_session_release`] with failures logged at debug and not counted.
pub async fn nsac_pdu_session_release_precautionary(
    nsacf: &NsacfEndpoint,
    nf_id: &str,
    supi: &str,
    psi: u8,
    sst: u8,
    sd: Option<&str>,
    home: Option<&crate::nsac_home::HomeCount>,
) -> bool {
    nsac_decrease(nsacf, nf_id, supi, psi, sst, sd, home, true).await
}

#[allow(clippy::too_many_arguments)]
async fn nsac_decrease(
    nsacf: &NsacfEndpoint,
    nf_id: &str,
    supi: &str,
    psi: u8,
    sst: u8,
    sd: Option<&str>,
    home: Option<&crate::nsac_home::HomeCount>,
    precautionary: bool,
) -> bool {
    let body = crate::nsac_area::request("DECREASE", nf_id, supi, psi, sst, sd, home);
    let client = nsacf.client();
    let result = client.post_json("/nnsacf-nsac/v1/slices/pdus", &body).await;
    client.close().await;
    // #1150 review M1: an NSACF that does not answer, or answers 5xx, is not
    // reused from the discovery cache.
    let of_no_use = match &result {
        Ok(resp) => resp.status >= 500,
        Err(e) => !e.is_untried(),
    };
    if of_no_use {
        forget_cached_nsacf(nsacf);
    }
    let failure = match result {
        Ok(resp) if (200..300).contains(&resp.status) => return true,
        Ok(resp) => format!(
            "HTTP {} {}",
            resp.status,
            resp.http.content.clone().unwrap_or_default()
        ),
        Err(e) => e.to_string(),
    };
    if precautionary {
        log::debug!(
            "[{supi}] precautionary NSACF DECREASE for PSI {psi} S-NSSAI[SST:{sst} SD:{sd:?}] \
             failed: {failure}"
        );
    } else {
        NSAC_DECREASE_FAILURES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        log::warn!(
            "[{supi}] NSACF DECREASE for PSI {psi} S-NSSAI[SST:{sst} SD:{sd:?}] failed: \
             {failure}; the session stays counted at the NSACF",
            supi = crate::context::log_ue(&supi)
        );
    }
    false
}

// ---------------------------------------------------------------------------
// Npcf_SMPolicyControl operations (TS 29.512)
// ---------------------------------------------------------------------------

/// Context for the SM Policy Create request (TS 29.512 §5.6.2.3
/// SmPolicyContextData mandatory attributes).
#[derive(Default)]
pub struct SmPolicyCreateContext<'a> {
    /// The UE, as in [`crate::context::PolicyBinding::supi`].
    pub supi: &'a str,
    pub psi: u8,
    pub pdu_session_type: u8,
    pub dnn: &'a str,
    pub sst: u8,
    pub sd: Option<&'a str>,
    /// Its IPv4 address and its IPv6 prefix, as far as it has them.
    pub ue: SessionAddress,
    /// The networks behind it (#3563).
    pub framed_routes: Option<&'a crate::framed_routes::FramedRoutes>,
    pub notification_uri: &'a str,
    /// The subscribed session-AMBR from the UDM's session-management subscription
    /// data, when the UDM leg supplied one (#310).
    ///
    /// The SMF is the only NF that holds this datum — `SmPolicyDnnData`, the UDR's
    /// policy-data resource, does not carry it (TS 29.519 §5.6.2) — so
    /// `SmPolicyContextData.subsSessAmbr` (TS 29.512 §5.6.2.3) is the PCF's ONLY
    /// input for it, and it is this leg that supplies it. Omitting it, as this
    /// request did before #310, left the PCF unable to bound its authorisation by
    /// the subscription at all.
    ///
    /// `subsDefQos` comes from it too (#2723): the PCF gets it always, except for an
    /// emergency session (§4.2.2.6), which has no subscription here.
    pub subscribed: Option<&'a crate::udm::SubscribedSmData>,
    /// `3gpp-Sbi-Origination-Timestamp` for the create (TS 29.512 §4.2.2.2,
    /// §4.2.7), forwarded from the CreateSMContext request; see
    /// [`origination_timestamp_for_create`]. `None` sends no header.
    pub origination_timestamp: Option<&'a str>,
    /// What the AMF gave of these (#2721, #2722).
    pub gpsi: Option<&'a str>,
    pub pei: Option<&'a str>,
    pub access: Option<&'a crate::ue_access::UeAccess>,
}

/// TS 29.502 §6.1.2.3.2 custom header.
pub const ORIGINATION_TIMESTAMP_HEADER: &str = "3gpp-Sbi-Origination-Timestamp";

/// The `3gpp-Sbi-Origination-Timestamp` the SMF forwards on
/// `Npcf_SMPolicyControl_Create` (#980 review): the CreateSMContext request's,
/// when it carried a readable one, and nothing otherwise.
///
/// TS 29.512 §4.2.2.2: when the CreateSMContext request includes the header, the
/// SMF shall forward it. The SMF is not the originating entity
/// (TS 29.502 §6.1.2.3.2; the AMF is) and never stamps its own. Without the
/// header, the PCF accepts a colliding create as more recent (§4.2.7). An AMF
/// retransmission carries the AMF's unchanged stamp, so forwarding it lets the
/// PCF reuse the association. An unreadable value is not forwarded, because the
/// PCF would refuse it with 400; it is logged.
pub fn origination_timestamp_for_create(incoming: Option<&str>) -> Option<String> {
    let v = incoming?;
    if nextgcore_sbi::datetime::origination_timestamp_to_epoch_ms(v).is_some() {
        Some(v.trim_matches([' ', '\t']).to_string())
    } else {
        log::warn!(
            "CreateSMContext {ORIGINATION_TIMESTAMP_HEADER} {v:?} is not a TS 29.502 \
             timestamp; not forwarded to the PCF"
        );
        None
    }
}

/// The TS 29.571 `Ambr` object for a subscribed session-AMBR, or `None` when the
/// subscription stated neither direction (#310).
///
/// Each direction is emitted only when the subscription states it: TS 29.571 makes
/// both `uplink` and `downlink` required in `Ambr`, so a half-stated subscription
/// cannot be expressed and is reported as nothing rather than as a zero — a
/// `subsSessAmbr` of "0 bps" would have the PCF bound the authorisation to nothing
/// and police the subscriber's traffic to a standstill.
fn subs_sess_ambr_json(sub: &crate::udm::SubscribedSmData) -> Option<serde_json::Value> {
    let (ul, dl) = (sub.sess_ambr_ul_bps?, sub.sess_ambr_dl_bps?);
    Some(serde_json::json!({
        "uplink": format_bitrate(ul),
        "downlink": format_bitrate(dl),
    }))
}

/// Format a bit rate as TS 29.571's `BitRate` states it, the inverse of
/// [`parse_bitrate`] (#310).
///
/// The largest unit that divides the value exactly, so a value that round-trips
/// through the PCF comes back as the same integer rather than accumulating a
/// floating-point remainder.
pub fn format_bitrate(bps: u64) -> String {
    if bps >= 1_000_000_000 && bps.is_multiple_of(1_000_000_000) {
        format!("{} Gbps", bps / 1_000_000_000)
    } else if bps >= 1_000_000 && bps.is_multiple_of(1_000_000) {
        format!("{} Mbps", bps / 1_000_000)
    } else if bps >= 1_000 && bps.is_multiple_of(1_000) {
        format!("{} Kbps", bps / 1_000)
    } else {
        format!("{bps} bps")
    }
}

pub(crate) fn pdu_session_type_name(t: u8) -> &'static str {
    match t {
        pdu_session_type::IPV6 => "IPV6",
        pdu_session_type::IPV4V6 => "IPV4V6",
        pdu_session_type::UNSTRUCTURED => "UNSTRUCTURED",
        pdu_session_type::ETHERNET => "ETHERNET",
        _ => "IPV4",
    }
}

/// The Npcf_SMPolicyControl features this SMF supports (TS 29.512 §5.8, TS 29.571
/// §5.2.2 SupportedFeatures) by default: feature 5, UMC (#3157), feature 9,
/// PCSCF-Restoration-Enhancement (#1398), and feature 27, DN-Authorization (#3682).
pub const SMF_SM_POLICY_SUPPORTED_FEATURES: &str = "4000110";

/// [`SMF_SM_POLICY_SUPPORTED_FEATURES`] with the PCF's QoS monitoring policy
/// enabled (#2208, `smf.qos_monitoring.pcc: true`): also feature 24, QosMonitoring
/// (`qosMonDecs`, `refQosMon` and the QOS_MONITORING report, §4.2.3.25 and
/// §4.2.4.24), and feature 73, PacketDelayFailureReport (`pdmf`, which requires
/// QosMonitoring).
pub const SMF_SM_POLICY_SUPPORTED_FEATURES_QOS_MON: &str = "1000000000004800110";

/// The features this SMF offers in an SM policy create.
pub fn sm_policy_supported_features() -> &'static str {
    if crate::pcc_qos_mon::enabled() {
        SMF_SM_POLICY_SUPPORTED_FEATURES_QOS_MON
    } else {
        SMF_SM_POLICY_SUPPORTED_FEATURES
    }
}

/// TS 29.512 Table 5.8-1 feature 24, QosMonitoring.
pub const FEATURE_QOS_MONITORING: u32 = 24;
/// TS 29.512 Table 5.8-1 feature 73, PacketDelayFailureReport.
pub const FEATURE_PACKET_DELAY_FAILURE_REPORT: u32 = 73;

/// Create the SM policy association at one of `pcfs`, the first if it can: the decision and
/// the PCF that has the association (#2728).
///
/// A PCF that is overloaded, fails or cannot be reached is asked once more, or another one
/// is asked if there is one. After a 502 or 504 that is not done at another PCF: they come
/// from a proxy, and the PCF behind it may have created the association, which a repeat
/// there replaces (TS 29.512 §4.2.7).
pub async fn sm_policy_create_at_one_of(
    pcfs: &[PcfEndpoint],
    ctx: &SmPolicyCreateContext<'_>,
) -> Result<(PolicyDecision, PcfIdentity), PolicyError> {
    let Some(first) = pcfs.first() else {
        return Err(PolicyError::NoPcf(crate::pcf_selection::NoPcf::NoneListed));
    };
    let e = match create_at(first, ctx).await {
        Err(e) if e.may_pass() => e,
        done => return done,
    };
    let by_a_proxy = matches!(&e, PolicyError::Rejected { status, .. }
        if matches!(status, 502 | 504));
    let next = match pcfs.get(1).filter(|_| !by_a_proxy) {
        Some(other) => other,
        None => {
            let Some(pause) = e.pause() else {
                return Err(e);
            };
            tokio::time::sleep(pause).await;
            first
        }
    };
    log::warn!(
        "SM policy create at the PCF {}: {e}; sent to {}",
        nextgcore_sbi::uri_encode::uri_authority(&first.host, first.port),
        nextgcore_sbi::uri_encode::uri_authority(&next.host, next.port),
    );
    create_at(next, ctx).await
}

/// Npcf_SMPolicyControl_Create (POST /npcf-smpolicycontrol/v1/sm-policies)
#[cfg(test)]
pub async fn sm_policy_create(
    pcf: &PcfEndpoint,
    ctx: &SmPolicyCreateContext<'_>,
) -> Result<PolicyDecision, PolicyError> {
    create_at(pcf, ctx).await.map(|(decision, _)| decision)
}

/// Npcf_SMPolicyControl_Create (POST /npcf-smpolicycontrol/v1/sm-policies) at `pcf`, or
/// where it redirects to.
async fn create_at(
    pcf: &PcfEndpoint,
    ctx: &SmPolicyCreateContext<'_>,
) -> Result<(PolicyDecision, PcfIdentity), PolicyError> {
    let mut slice_info = serde_json::json!({ "sst": ctx.sst });
    if let Some(sd) = ctx.sd {
        slice_info["sd"] = serde_json::json!(sd);
    }
    let mut body = serde_json::json!({
        "supi": ctx.supi,
        "pduSessionId": ctx.psi,
        "pduSessionType": pdu_session_type_name(ctx.pdu_session_type),
        "dnn": ctx.dnn,
        "notificationUri": ctx.notification_uri,
        // #4016: whom the PCF looks for when nobody is at the address of the URI any more.
        "smfId": nextgcore_sbi::nf_instance_id::nf_instance_id(nextgcore_sbi::types::NfType::Smf),
        "sliceInfo": slice_info,
        "suppFeat": sm_policy_supported_features(),
    });
    if let Some(ip) = ctx.ue.v4 {
        body["ipv4Address"] = serde_json::json!(ip);
    }
    if let Some(prefix) = ctx.ue.v6 {
        body["ipv6AddressPrefix"] = format!("{prefix}/64").into();
    }
    // #3563, TS 29.512 §4.2.2.2.
    for (name, ipv4) in [("ipv4FrameRouteList", true), ("ipv6FrameRouteList", false)] {
        let routes = ctx.framed_routes.map(|r| r.of_family(ipv4));
        if let Some(routes) = routes.filter(|r| !r.is_empty()) {
            body[name] = routes.into();
        }
    }
    // #2721, #2722, TS 29.512 §4.2.2.2: "if available".
    for (name, value) in ctx.access.map(|a| a.attributes()).unwrap_or_default() {
        body[name] = value;
    }
    for (name, value) in [("gpsi", ctx.gpsi), ("pei", ctx.pei)] {
        if let Some(value) = value {
            body[name] = value.into();
        }
    }
    // #2730, TS 29.512 §4.2.2.9: "supi" is mandatory, so it has the PEI here too, and
    // "invalidSupi" says that it is none.
    if crate::context::is_pei(ctx.supi) {
        body["invalidSupi"] = true.into();
        body["pei"] = ctx.supi.into();
    }
    // #310: the subscribed session-AMBR, the input the PCF authorises the
    // Session-AMBR from (TS 29.512 §4.2.2.5). Absent when the UDM leg is off or the
    // subscription states no AMBR, in which case the PCF bounds by nothing — the
    // pre-#310 behaviour, now the documented fallback rather than the only case.
    if let Some(ambr) = ctx.subscribed.and_then(subs_sess_ambr_json) {
        body["subsSessAmbr"] = ambr;
    }
    // #3682: of a DN-AAA server.
    if let Some(profile) = ctx.subscribed.and_then(|s| s.auth_profile.as_deref()) {
        body["authProfIndex"] = profile.into();
    }
    if let Some(qos) = ctx.subscribed.and_then(|s| s.default_qos.as_ref()) {
        body["subsDefQos"] = serde_json::json!(qos);
    }

    let header = ctx
        .origination_timestamp
        .map(|ts| (ORIGINATION_TIMESTAMP_HEADER, ts.to_string()));
    let path = crate::sm_policy_association::SM_POLICIES_PATH;
    let answered = crate::sm_policy_association::send(pcf, path, &body, header).await;
    let (resp, moved) = answered.map_err(|failed| failed.why)?;
    // The PCF that has the association now.
    let pcf = moved.map_or_else(|| pcf.clone(), |(to, _)| to);

    if resp.status != 201 && resp.status != 200 {
        return Err(PolicyError::of_answer(&resp));
    }

    let json: serde_json::Value = resp
        .http
        .content
        .as_deref()
        .and_then(|c| serde_json::from_str(c).ok())
        .ok_or_else(|| PolicyError::Transport("empty/invalid SmPolicyDecision body".into()))?;

    // The association's ID: the last segment of its resource URI, else the body's.
    let location = resp.http.get_header("location").map(String::as_str);
    let sm_policy_id = location
        .and_then(|l| l.split(['?', '#']).next())
        .and_then(|l| l.trim().trim_end_matches('/').rsplit('/').next())
        .filter(|id| !id.is_empty())
        .or_else(|| json["smPolicyId"].as_str().filter(|id| !id.is_empty()))
        .ok_or_else(|| {
            PolicyError::Transport(
                "SmPolicyControl Create response missing Location/smPolicyId".into(),
            )
        })?;
    // #2724: where its later requests go. The client names the PCF that answered when it
    // had to send the request to another one than `pcf`.
    let answered_by = resp
        .header
        .authority
        .as_deref()
        .and_then(split_host_port)
        .unwrap_or_else(|| (pcf.host.clone(), pcf.port));
    let uri = crate::sm_policy_association::resource_uri(
        location,
        sm_policy_id,
        (&answered_by.0, answered_by.1),
    );
    let decision = PolicyDecision {
        sm_policy_uri: Some(uri),
        ..parse_sm_policy_decision(sm_policy_id, &json)
    };
    // #2741: no such flow can be set up, and another 5QI is not what the PCF authorised.
    if decision.default_flow_lacks_rates() {
        if let Some(unused) = SmPolicyAssociation::created(&decision, &pcf.identity()) {
            crate::delete_unused_sm_policy(unused).await;
        }
        return Err(PolicyError::Transport(format!(
            "the GBR 5QI {} for the default QoS flow without its bit rates",
            decision.def_five_qi
        )));
    }
    Ok((decision, pcf.identity()))
}

/// Npcf_SMPolicyControl_Update
/// (POST /npcf-smpolicycontrol/v1/sm-policies/{id}/update)
///
/// `subscribed` carries the NEW subscribed session-AMBR alongside an
/// `SE_AMBR_CH` trigger (#310, TS 29.512 §5.6.2.5 `SmPolicyUpdateContextData`).
/// Reporting the trigger without the value would tell the PCF that the datum it
/// cannot read changed, and nothing more — which is why the pre-#310 arm on the PCF
/// side re-derived it from the DB and answered with the value it already held.
///
/// #1399: returns the answer's `SmPolicyDecision` as it stands, not a decision. TS
/// 29.512 §4.2.6.1: for the Update service operation it "shall contain a description
/// of the changes to the policy decision(s) with respect to the last provided policy
/// decision(s)", so it is a delta, and the caller applies it with
/// [`merge_sm_policy_decision`] onto what the session enforces at the time it applies
/// it. Before, it was parsed by [`parse_sm_policy_decision`] from the config default,
/// so an answer with no `sessRules` (the PCF changed nothing session-level) reset the
/// Session-AMBR and the default 5QI to the config defaults.
pub async fn sm_policy_update(
    association: &SmPolicyAssociation,
    triggers: &[&str],
    ue_init_res_req: Option<serde_json::Value>,
    subscribed: Option<&crate::udm::SubscribedSmData>,
) -> Result<serde_json::Value, PolicyError> {
    let mut body = serde_json::json!({
        "repPolicyCtrlReqTriggers": triggers,
    });
    if let Some(req) = ue_init_res_req {
        body["ueInitResReq"] = req;
    }
    let reports = |trigger| triggers.contains(&trigger);
    let ambr = subscribed.filter(|_| reports("SE_AMBR_CH"));
    if let Some(ambr) = ambr.and_then(subs_sess_ambr_json) {
        body["subsSessAmbr"] = ambr;
    }
    // #2723, TS 29.512 §4.2.4.5.
    let qos = subscribed.filter(|_| reports("DEF_QOS_CH"));
    if let Some(qos) = qos.and_then(|s| s.default_qos.as_ref()) {
        body["subsDefQos"] = serde_json::json!(qos);
    }
    // #2728: once more, as the create. Another PCF of its set was asked already.
    let e = match post_sm_policy_update(association, &body).await {
        Err(e) if e.may_pass() => e,
        done => return done,
    };
    let Some(pause) = e.pause() else {
        return Err(e);
    };
    log::warn!(
        "SM policy {}: update not taken: {e}; sent again in {pause:?}",
        association.sm_policy_id
    );
    tokio::time::sleep(pause).await;
    post_sm_policy_update(association, &body).await
}

/// Npcf_SMPolicyControl_Update reporting QoS monitoring results (#2208, TS 29.512
/// §4.2.4.24): QOS_MONITORING in `repPolicyCtrlReqTriggers` and the reports in
/// `qosMonReports`, each naming its PCC rules in `refPccRuleIds`. Returns the
/// answer's `SmPolicyDecision`, a delta like [`sm_policy_update`]'s.
pub async fn sm_policy_update_qos_mon_reports(
    association: &SmPolicyAssociation,
    reports: Vec<serde_json::Value>,
) -> Result<serde_json::Value, PolicyError> {
    let body = serde_json::json!({
        "repPolicyCtrlReqTriggers": ["QOS_MONITORING"],
        "qosMonReports": reports,
    });
    post_sm_policy_update(association, &body).await
}

/// The `SmPolicyUpdateContextData` that reports PCC rules in `ruleReports`: `failures`
/// (#2315, TS 29.512 §4.2.3.16 / §4.2.4.2), and the `allocated` rules, ACTIVE with
/// SUCC_RES_ALLO in `repPolicyCtrlReqTriggers` (#3155, §4.2.4.14).
pub fn rule_report(failures: &[serde_json::Value], allocated: &[String]) -> serde_json::Value {
    let mut body = serde_json::json!({ "ruleReports": failures });
    if !allocated.is_empty() {
        body["repPolicyCtrlReqTriggers"] = serde_json::json!(["SUCC_RES_ALLO"]);
        body["ruleReports"]
            .as_array_mut()
            .expect("an array")
            .push(serde_json::json!({ "pccRuleIds": allocated, "ruleStatus": "ACTIVE" }));
    }
    body
}

/// POST an `SmPolicyUpdateContextData` and return the answer's decision. When the PCF does not
/// have the association any more, the session gets a new one and `body` goes to that (#4027). So
/// the caller holds no policy lock.
pub async fn post_sm_policy_update(
    association: &SmPolicyAssociation,
    body: &serde_json::Value,
) -> Result<serde_json::Value, PolicyError> {
    let e = match post_update(association, body).await {
        Err(e) if e.is_lost_association() => e,
        done => return done,
    };
    // #4027. A report about PCC rules is one about those of the lost association.
    match sm_policy_renewal::instead_of(association).await {
        Some(new) if body.get("ruleReports").is_none() => post_update(&new, body).await,
        _ => Err(e),
    }
}

async fn post_update(
    association: &SmPolicyAssociation,
    body: &serde_json::Value,
) -> Result<serde_json::Value, PolicyError> {
    let resp = association.post("update", body).await?;
    if resp.status != 200 {
        return Err(PolicyError::of_answer(&resp));
    }
    let json: serde_json::Value = resp
        .http
        .content
        .as_deref()
        .and_then(|c| serde_json::from_str(c).ok())
        .ok_or_else(|| PolicyError::Transport("empty/invalid SmPolicyDecision body".into()))?;
    Ok(json)
}

/// An update with a usage report (#3157, TS 29.512 §4.2.4.10). `info` says afterwards whether
/// the PCF may have processed it although this fails; then only the same request may be sent
/// again.
pub async fn post_usage_report(
    association: &SmPolicyAssociation,
    body: &serde_json::Value,
    info: &mut RequestInfo<'_>,
) -> Result<serde_json::Value, PolicyError> {
    let resp = association
        .post_with("update", body, Some(&mut *info))
        .await?;
    // #4027: the session gets a new association, whose usage starts anew.
    if resp.status == 404 {
        sm_policy_renewal::instead_of(association).await;
    }
    if resp.status != 200 {
        // Those of a proxy that got no answer.
        info.sent |= matches!(resp.status, 502 | 504);
        return Err(PolicyError::Rejected {
            status: resp.status,
            detail: resp.http.content.clone().unwrap_or_default(),
        });
    }
    let decision = resp.http.content.as_deref().unwrap_or("{}");
    Ok(serde_json::from_str(decision).unwrap_or_else(|e| {
        log::warn!("the PCF took a usage report, and its answer cannot be read: {e}");
        serde_json::json!({})
    }))
}

/// Npcf_SMPolicyControl_Delete
/// (POST /npcf-smpolicycontrol/v1/sm-policies/{id}/delete — TS 29.512 §4.2.5)
pub async fn sm_policy_delete(association: &SmPolicyAssociation) -> Result<(), PolicyError> {
    let mut body = serde_json::json!({});
    if !association.usage.is_empty() {
        body["accuUsageReports"] = crate::usage_mon::accumulated(&association.usage).into();
    }
    let resp = association.post("delete", &body).await?;
    // #874: TS 29.500 §5.2.7.2 makes 429, and 503 with Retry-After, an overload the
    // consumer may retry; Retry-After (RFC 9110 §10.2.3) is honoured when it is
    // delta-seconds.
    let retry_after = resp
        .http
        .get_header("retry-after")
        .or_else(|| resp.http.get_header("Retry-After"))
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(Duration::from_secs);
    match resp.status {
        204 | 200 => Ok(()),
        429 => Err(PolicyError::Overloaded {
            status: 429,
            retry_after,
        }),
        503 if retry_after.is_some() => Err(PolicyError::Overloaded {
            status: 503,
            retry_after,
        }),
        s => Err(PolicyError::Rejected {
            status: s,
            detail: resp.http.content.clone().unwrap_or_default(),
        }),
    }
}

/// Parse an SmPolicyDecision JSON body into a [`PolicyDecision`].
///
/// For a decision that is the session's FIRST (the create response, TS 29.512
/// §4.2.2.2, "a full description of all policy decision(s)", §4.2.6.1), so an
/// attribute it omits takes the config default. A PCF-initiated UpdateNotify (#1387)
/// and an Update response (#1399) are deltas over what the session already enforces
/// and go through [`merge_sm_policy_decision`] instead.
pub fn parse_sm_policy_decision(sm_policy_id: &str, json: &serde_json::Value) -> PolicyDecision {
    let mut dec = PolicyDecision {
        sm_policy_id: sm_policy_id.to_string(),
        ..PolicyDecision::config_default()
    };
    apply_sm_policy_decision(&mut dec, json);
    dec
}

/// Apply a PCF-initiated `SmPolicyDecision` (TS 29.512 §4.2.3.2 UpdateNotify), or the
/// one in an Npcf_SMPolicyControl_Update response (§4.2.4, #1399), to the decision the
/// session `current`ly enforces, as the delta it is (#1387).
///
/// TS 29.512 §4.2.6.1: an UpdateNotify, and an Update response, carry only what
/// changed. A map attribute
/// (`sessRules`, `pccRules`, ...) carries only the entries added, modified or deleted,
/// an unmodified entry "no entry needs to be provided", and "attributes that are not
/// added, modified or deleted do not need to be provided" (bullet 6). §4.2.6.3.1: in
/// a modified session rule "previously supplied attributes not supplied ... shall
/// remain valid", and a `null` entry removes the rule.
///
/// So an attribute the notify omits keeps the session's current value. Before #1387
/// the notify went through [`parse_sm_policy_decision`], which starts from
/// [`PolicyDecision::config_default`], so a conformant notify carrying only PCC
/// rules (an AF or TSC decision) reset the live Session-AMBR and default 5QI to the
/// config defaults.
///
/// The SESSION-RULE members (Session-AMBR, default 5QI, ARP) and, since #2313, the PCC
/// rules with the decisions they reference ([`PccDecisions`]) are merged: they are
/// the members a session holds between notifies (on its policy binding). The TSC
/// containers are taken from the notify as they stand -- the binding does not store
/// them, so there is nothing to merge them onto; they are acted on only when the
/// notify carries some, which makes "as they stand" the delta.
///
/// A `null` session rule is removed, never read as one. With no replacement in the
/// same notify, the session keeps enforcing the values it has: a PDU session always
/// has a Session-AMBR (TS 23.501 §5.7.2.6), and §4.2.6.3.1 requires the PCF to keep
/// exactly one session rule enforced, so no value is better than the last one
/// authorised.
pub fn merge_sm_policy_decision(
    current: PolicyDecision,
    json: &serde_json::Value,
) -> PolicyDecision {
    let mut dec = current;
    apply_sm_policy_decision(&mut dec, json);
    dec
}

/// Apply the members `json` carries onto `dec`; members it omits leave `dec` as is.
fn apply_sm_policy_decision(dec: &mut PolicyDecision, json: &serde_json::Value) {
    dec.is_config_default = false;
    // Replaced, not merged, also for a notify (#1387 review m2): the TSC containers are
    // not held between decisions, and the notify path sends them to N4 only when this
    // decision carries some, so an absent member here is "no TSC change" as it should be.
    dec.tsc = parse_tsc_containers(json);
    // #2208: replaced, like the TSC containers: the delta is applied per session by
    // `pcc_qos_mon::apply`, which holds what the earlier decisions installed.
    dec.qos_mon = parse_qos_mon_delta(json);

    // Session rules: authorized session AMBR + default QoS. The first rule that is NOT
    // a removal (`null`, TS 29.512 §4.2.6.3.1): a removal carries no values, and
    // reading one as a rule found nothing and left the config default in place (#1387).
    if let Some(rules) = json.get("sessRules").and_then(|v| v.as_object()) {
        if let Some(rule) = rules.values().find(|r| !r.is_null()) {
            if let Some(ambr) = rule.get("authSessAmbr") {
                if let Some(ul) = ambr.get("uplink").and_then(|v| v.as_str()) {
                    dec.sess_ambr_ul_bps = parse_bitrate(ul).unwrap_or(dec.sess_ambr_ul_bps);
                }
                if let Some(dl) = ambr.get("downlink").and_then(|v| v.as_str()) {
                    dec.sess_ambr_dl_bps = parse_bitrate(dl).unwrap_or(dec.sess_ambr_dl_bps);
                }
            }
            if let Some(qos) = rule.get("authDefQos") {
                dec.def_rates.merge(qos);
                if let Some(q) = qos.get("5qi").and_then(|v| v.as_u64()) {
                    dec.def_five_qi = q as u8;
                }
                if let Some(p) = qos
                    .get("arp")
                    .and_then(|a| a.get("priorityLevel"))
                    .and_then(|v| v.as_u64())
                {
                    dec.arp_priority_level = p as u8;
                }
                // #2315 review R2 m4: a merge patch onto the ARP held (TS 29.512
                // §4.2.6.1 bullet 2), so a delta naming only `priorityLevel` keeps the
                // pre-emption members; deserialized whole, it failed and dropped the ARP,
                // and every rule bound by 5QI and ARP with it. A `null` removes it.
                if let Some(arp) = qos.get("arp") {
                    let mut merged = dec
                        .def_arp
                        .as_ref()
                        .and_then(|held| serde_json::to_value(held).ok())
                        .unwrap_or(serde_json::Value::Null);
                    merge_patch(&mut merged, arp);
                    dec.def_arp = serde_json::from_value(merged).ok();
                }
            }
        }
    }

    // #2313: the PCC rules and the decisions they reference, merged by id onto what
    // the session holds (TS 29.512 §4.2.6.1), then resolved. Re-derived whole, so a
    // rule is in the set once, a removed one is gone and an omitted one stays.
    dec.pcc_decisions.apply(json);
    dec.pcc_rules = dec.pcc_decisions.rules(dec.def_five_qi);
}

/// Parse a TS 29.571 BitRate string ("100 Mbps", "1 Gbps", "500 Kbps").
pub fn parse_bitrate(s: &str) -> Option<u64> {
    let s = s.trim();
    let (num, unit) = s.split_once(' ')?;
    let value: f64 = num.parse().ok()?;
    let mult: u64 = match unit {
        "bps" => 1,
        "Kbps" => 1_000,
        "Mbps" => 1_000_000,
        "Gbps" => 1_000_000_000,
        "Tbps" => 1_000_000_000_000,
        _ => return None,
    };
    Some((value * mult as f64) as u64)
}

// ---------------------------------------------------------------------------
// N1 SM container codec (TS 24.501 §8.3)
// ---------------------------------------------------------------------------

/// 5GSM message types (TS 24.501 Table 9.7.2)
pub mod gsm_message_type {
    pub const ESTABLISHMENT_REQUEST: u8 = 0xC1;
    pub const ESTABLISHMENT_ACCEPT: u8 = 0xC2;
    pub const ESTABLISHMENT_REJECT: u8 = 0xC3;
    pub const MODIFICATION_REQUEST: u8 = 0xC9;
    pub const MODIFICATION_REJECT: u8 = 0xCA;
    pub const MODIFICATION_COMMAND: u8 = 0xCB;
    #[allow(dead_code)]
    pub const RELEASE_REQUEST: u8 = 0xD1;
    pub const RELEASE_COMMAND: u8 = 0xD3;
}

/// Common 5GSM header (EPD + PSI + PTI + message type)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct N1SmHeader {
    pub psi: u8,
    pub pti: u8,
    pub message_type: u8,
}

/// Parse the 4-byte 5GSM header. Returns None unless EPD == 0x2E (5GSM).
pub fn parse_n1_sm_header(buf: &[u8]) -> Option<N1SmHeader> {
    if buf.len() < 4 || buf[0] != 0x2E {
        return None;
    }
    Some(N1SmHeader {
        psi: buf[1],
        pti: buf[2],
        message_type: buf[3],
    })
}

/// Decoded PDU Session Establishment Request (TS 24.501 §8.3.1)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EstablishmentRequest {
    pub psi: u8,
    pub pti: u8,
    /// Integrity protection maximum data rate (UL, DL) — mandatory IE
    pub integrity_max_rate: (u8, u8),
    /// Requested PDU session type (IEI 0x9-, TS 24.501 §9.11.4.11)
    pub requested_pdu_session_type: Option<u8>,
    /// Requested SSC mode (IEI 0xA-, TS 24.501 §9.11.4.16)
    pub requested_ssc_mode: Option<u8>,
    /// Always-on PDU session requested (IEI 0xB-, TS 24.501 §9.11.4.4)
    pub always_on_requested: Option<bool>,
    /// What it takes of the EASDF's DNS security information (#3423).
    pub dns_security: crate::dns_security::Support,
    /// The P-CSCF addresses that it asks for (#3866).
    pub p_cscf: crate::p_cscf::Asked,
}

/// Parse a PDU Session Establishment Request N1 SM container.
pub fn parse_establishment_request(buf: &[u8]) -> Option<EstablishmentRequest> {
    let hdr = parse_n1_sm_header(buf)?;
    if hdr.message_type != gsm_message_type::ESTABLISHMENT_REQUEST {
        return None;
    }
    // Mandatory: Integrity protection maximum data rate (2 octets)
    if buf.len() < 6 {
        return None;
    }
    let ies = gsm_ies::establishment_request(buf);
    let options = ies.clone().value_of(0x7B).ok().flatten();
    // A reserved value is as no IE (§7.7.1); the unused ones have a meaning for the network
    // (Tables 9.11.4.11.1 and 9.11.4.16.1).
    let session_type = ies.clone().half_octet(0x90).map(|value| value & 0x07);
    let ssc_mode = ies.clone().half_octet(0xA0).map(|value| value & 0x07);
    Some(EstablishmentRequest {
        psi: hdr.psi,
        pti: hdr.pti,
        integrity_max_rate: (buf[4], buf[5]),
        requested_pdu_session_type: match session_type {
            Some(0 | 6) => Some(pdu_session_type::IPV4V6),
            Some(7) => None,
            other => other,
        },
        requested_ssc_mode: match ssc_mode {
            Some(unused @ 4..=6) => Some(unused - 3),
            Some(0 | 7) => None,
            other => other,
        },
        always_on_requested: always_on::requested(ies.clone()),
        dns_security: crate::dns_security::Support::of(options),
        p_cscf: crate::p_cscf::Asked::of(options),
    })
}

/// The Integrity protection maximum data rate (UL, DL) of a PDU SESSION MODIFICATION
/// REQUEST (TS 24.501 §8.3.7, IEI 13).
pub fn modification_integrity_rate(buf: &[u8]) -> Option<(u8, u8)> {
    match gsm_ies::modification(buf).value_of(0x13) {
        Ok(Some(&[ul, dl])) => Some((ul, dl)),
        _ => None,
    }
}

/// Encode a Session-AMBR component (unit + 2-octet value, TS 24.501
/// §9.11.4.14 Table 9.11.4.14.1). Prefers the canonical decimal units
/// (1 Gbps > 1 Mbps > 1 Kbps) when they represent the rate exactly — this
/// matches the wire encoding the E2E peers already exchange — and falls
/// back to the smallest unit that fits (rounded up) otherwise.
pub fn encode_ambr_component(bps: u64) -> (u8, u16) {
    const CANONICAL: &[(u8, u64)] = &[
        (0x0B, 1_000_000_000), // 1 Gbps
        (0x06, 1_000_000),     // 1 Mbps
        (0x01, 1_000),         // 1 Kbps
    ];
    for &(unit, step) in CANONICAL {
        if bps >= step && bps.is_multiple_of(step) && bps / step <= u16::MAX as u64 {
            return (unit, (bps / step) as u16);
        }
    }
    const UNITS: &[(u8, u64)] = &[
        (0x01, 1_000),         // 1 Kbps
        (0x02, 4_000),         // 4 Kbps
        (0x03, 16_000),        // 16 Kbps
        (0x04, 64_000),        // 64 Kbps
        (0x05, 256_000),       // 256 Kbps
        (0x06, 1_000_000),     // 1 Mbps
        (0x07, 4_000_000),     // 4 Mbps
        (0x08, 16_000_000),    // 16 Mbps
        (0x09, 64_000_000),    // 64 Mbps
        (0x0A, 256_000_000),   // 256 Mbps
        (0x0B, 1_000_000_000), // 1 Gbps
    ];
    for &(unit, step) in UNITS {
        let v = bps.div_ceil(step);
        if v <= u16::MAX as u64 {
            return (unit, v as u16);
        }
    }
    (0x0B, u16::MAX)
}

/// Build a PDU Session Establishment Accept with policy-derived QoS,
/// wire-conformant per TS 24.501 §8.3.2 Table 8.3.2.1.1.
///
/// Octet layout (after the 4-octet SM header EPD/PSI/PTI/message-type):
/// - octet 5: selected SSC mode (bits 5-7) packed with selected PDU
///   session type (bits 1-3) in a SINGLE octet;
/// - Authorized QoS rules: LV-E (2-octet length) carrying the rules
///   produced by [`crate::gsm_build::encode_qos_rules`]
///   (QoS-rule-id / 2-octet rule length / rule-operation+flags / packet
///   filters / precedence / QFI);
/// - Session-AMBR: LV (1-octet length = 6) with DL unit+value and UL
///   unit+value.
///
/// Values are policy-derived (not hardcoded).
/// `five_qi` drives the conditional Authorized QoS flow descriptions IE (0x79,
/// TS 24.501 §6.4.1.3): it is included when the QFI differs from the 5QI (the
/// 5QI above 63, say), or the default flow is a GBR one.
/// `sst`/`sd` populate the S-NSSAI IE (0x22, §8.3.2.5), always present in the
/// normal 5G SA case where the AMF supplied an S-NSSAI. `ipv6_iid` is the IPv6
/// interface identifier used only when `selected_pdu_session_type` is IPv4v6.
///
/// IMPORTANT (matched-sim preservation): the mandatory IE layout — octet-5
/// (SSC|type), Authorized QoS rules LV-E, Session-AMBR LV and the IPv4 PDU
/// address — is byte-identical to the legacy encoding. The S-NSSAI (0x22) and
/// conditional QoS flow descriptions (0x79) are appended as additional
/// spec-ordered optional IEs (after the PDU address, before the DNN) without
/// disturbing the existing bytes (golden-tested).
#[allow(clippy::too_many_arguments)]
pub fn build_establishment_accept(
    psi: u8,
    pti: u8,
    selected_pdu_session_type: u8,
    selected_ssc_mode: u8,
    qfi: u8,
    five_qi: u8,
    ambr_dl_bps: u64,
    ambr_ul_bps: u64,
    ue_ip: [u8; 4],
    ipv6_iid: [u8; 8],
    sst: u8,
    sd: Option<u32>,
    dnn: &str,
    cause_5gsm: Option<u8>,
    dns_servers: &[std::net::IpAddr],
    mtu: Option<u16>,
    mapped_eps_bearer_id: Option<u8>,
) -> Vec<u8> {
    build_establishment_accept_with(
        psi,
        pti,
        selected_pdu_session_type,
        selected_ssc_mode,
        qfi,
        five_qi,
        ambr_dl_bps,
        ambr_ul_bps,
        ue_ip,
        ipv6_iid,
        sst,
        sd,
        None,
        dnn,
        cause_5gsm,
        dns_servers,
        &[],
        mtu,
        mapped_eps_bearer_id,
        None,
        Default::default(),
        None,
        None,
    )
}

/// [`build_establishment_accept`] with the QoS rules and flow descriptions `own` of the
/// flows besides the default one (#2665).
#[allow(clippy::too_many_arguments)]
pub fn build_establishment_accept_with(
    psi: u8,
    pti: u8,
    selected_pdu_session_type: u8,
    selected_ssc_mode: u8,
    qfi: u8,
    five_qi: u8,
    ambr_dl_bps: u64,
    ambr_ul_bps: u64,
    ue_ip: [u8; 4],
    ipv6_iid: [u8; 8],
    sst: u8,
    sd: Option<u32>,
    // #4011: of the home PLMN of a roamer.
    home: Option<&crate::home_slice::HomeSlice>,
    dnn: &str,
    cause_5gsm: Option<u8>,
    // `dns_servers`: DNS servers for the ePCO IE (TS 24.501 §6.6.1); empty omits
    // the IE. `mtu`: IPv4 link MTU for the same IE; `None` omits it.
    dns_servers: &[std::net::IpAddr],
    // The containers of [`crate::dns_security::for_ue`] and [`crate::p_cscf::for_ue`].
    more_containers: &[u8],
    mtu: Option<u16>,
    // `mapped_eps_bearer_id`: the EBI the AMF assigned this session's default
    // flow, when EPS interworking is enabled and an assignment succeeded (#117).
    // `None` omits the Mapped EPS bearer contexts IE, which is the whole
    // behaviour of an interworking-disabled deployment.
    mapped_eps_bearer_id: Option<u8>,
    // The bit rates of a GBR default flow (#2741).
    default_rates: Option<crate::qos_flow::FlowRates>,
    own: crate::qos_flow::AuthorizedQos,
    // #2664.
    always_on: Option<always_on::Indication>,
    // #2670: what the DN-AAA server sent for the UE.
    eap_success: Option<secondary_auth::EapResult>,
) -> Vec<u8> {
    use crate::gsm_build::{
        encode_qos_flow_descriptions, encode_qos_rules, pf_component_type, pf_direction,
        qos_flow_description_code, qos_rule_code, PacketFilterComponent, PacketFilterContent,
        QosFlowDescription, QosRule, QosRulePacketFilter,
    };

    let mut msg = Vec::with_capacity(32 + dnn.len());
    msg.push(0x2E); // EPD: 5GSM
    msg.push(psi);
    msg.push(pti); // echo the UE's PTI (TS 24.501 §6.3.1.3)
    msg.push(gsm_message_type::ESTABLISHMENT_ACCEPT);

    // Octet 5: SSC mode (bits 5-7, high nibble) | PDU session type
    // (bits 1-3, low nibble) — single packed octet per Table 8.3.2.1.1.
    msg.push(((selected_ssc_mode & 0x07) << 4) | (selected_pdu_session_type & 0x07));

    // Authorized QoS rules (mandatory, LV-E): a default CREATE rule with a
    // match-all bidirectional packet filter, lowest precedence and the
    // policy-derived QFI. Encoded by the conformant QoS-rule encoder.
    let default_rule = QosRule {
        identifier: qfi & 0x3F,
        code: qos_rule_code::CREATE_NEW_QOS_RULE,
        dqr_bit: true,
        packet_filters: vec![QosRulePacketFilter {
            direction: pf_direction::BIDIRECTIONAL,
            identifier: 1,
            content: PacketFilterContent {
                components: vec![PacketFilterComponent {
                    component_type: pf_component_type::MATCH_ALL,
                    data: vec![],
                }],
            },
        }],
        precedence: 255,
        segregation: false,
        qfi: qfi & 0x3F,
    };
    let mut rules = vec![default_rule];
    rules.extend(own.rules);
    let qos_rules = encode_qos_rules(&rules);
    msg.extend_from_slice(&(qos_rules.len() as u16).to_be_bytes());
    msg.extend_from_slice(&qos_rules);

    // Session-AMBR (mandatory, LV; length 6: DL unit+value, UL unit+value)
    let (dl_unit, dl_val) = encode_ambr_component(ambr_dl_bps);
    let (ul_unit, ul_val) = encode_ambr_component(ambr_ul_bps);
    msg.push(0x06);
    msg.push(dl_unit);
    msg.extend_from_slice(&dl_val.to_be_bytes());
    msg.push(ul_unit);
    msg.extend_from_slice(&ul_val.to_be_bytes());

    // 5GSM cause (IEI 0x59, TV, 2 octets) per TS 24.501 Table 8.3.2.1.1 /
    // clause 8.3.2.2: included when the selected PDU session type differs from
    // the type requested by the UE (IPv4v6 requested, only the IPv4 leg
    // granted -> #50). Sits after Session-AMBR, before the PDU address IE.
    if let Some(cause) = cause_5gsm {
        msg.push(0x59);
        msg.push(cause);
    }

    // PDU address (IEI 0x29) — encoded per the selected PDU session type
    // (TS 24.501 §9.11.4.10). The IPv4 form is byte-identical to the legacy
    // 5-octet layout; IPv4v6 emits the 13-octet value (type + 8-byte IPv6
    // interface identifier + 4-byte IPv4) — smfd-05.
    match selected_pdu_session_type {
        pdu_session_type::IPV4V6 => {
            msg.push(0x29);
            msg.push(0x0D); // 1 (type) + 8 (IID) + 4 (IPv4)
            msg.push(pdu_session_type::IPV4V6);
            msg.extend_from_slice(&ipv6_iid);
            msg.extend_from_slice(&ue_ip);
        }
        pdu_session_type::IPV6 => {
            msg.push(0x29);
            msg.push(0x09); // 1 (type) + 8 (IID)
            msg.push(pdu_session_type::IPV6);
            msg.extend_from_slice(&ipv6_iid);
        }
        // #3509: it has no address (TS 23.501 §5.6.10.2).
        pdu_session_type::ETHERNET => {}
        _ => {
            // IPv4 (and the IPv4 leg granted for any other selected type):
            // legacy byte-identical 5-octet form.
            msg.push(0x29);
            msg.push(0x05);
            msg.push(pdu_session_type::IPV4);
            msg.extend_from_slice(&ue_ip);
        }
    }

    // S-NSSAI (IEI 0x22, TLV) — included whenever the AMF supplied an S-NSSAI,
    // i.e. the normal 5G SA case (TS 24.501 §8.3.2.5). smfd-04.
    let snssai = crate::home_slice::nas_value(sst, sd, home);
    msg.push(0x22);
    msg.push(snssai.len() as u8);
    msg.extend_from_slice(&snssai);
    msg.extend(always_on.map(|indication| indication as u8));

    // Mapped EPS bearer contexts (IEI 0x75, TLV-E), TS 24.501 §9.11.4.8 — #117.
    //
    // This is the LIVE accept path, and it is the one that matters: the three
    // `gsm_build` builders the issue names have no production caller (they belong
    // to the `SmfSess`-based model #223 is about), so emitting the IE only there
    // would have been a correct encoder no UE would ever receive. Both paths call
    // the same `encode_mapped_eps_bearer_context`, so they cannot drift.
    // It comes before the flow descriptions (Table 8.3.2.1.1): the UE ignores an IE that is
    // out of sequence (§7.6.2).
    // A flow whose 5QI has no QCI has none.
    let mut mapped = mapped_eps_bearer_id
        .and_then(|ebi| crate::gsm_build::encode_mapped_eps_bearer_context(ebi, five_qi))
        .unwrap_or_default();
    mapped.extend(&own.mapped);
    if !mapped.is_empty() {
        push_mapped_eps_bearer_contexts(&mut msg, &mapped);
    }
    msg.extend(eap_success.into_iter().flat_map(secondary_auth::eap_ie));

    // Authorized QoS flow descriptions (IEI 0x79, TLV-E), TS 24.501 §6.4.1.3: of the default
    // flow when its QFI is not its 5QI, or it is a GBR one, whose bit rates the UE needs, or
    // it is mapped to an EPS bearer.
    let mut descriptions = own.descriptions;
    if qfi != five_qi || default_rates.is_some() || mapped_eps_bearer_id.is_some() {
        let mut params = crate::qos_flow::description_params(five_qi, default_rates);
        params.extend(mapped_eps_bearer_id.map(crate::qos_flow::ebi_param));
        let desc = QosFlowDescription {
            identifier: qfi & 0x3F,
            code: qos_flow_description_code::CREATE_NEW_QOS_FLOW_DESCRIPTION,
            e_bit: true,
            params,
        };
        descriptions.insert(0, desc);
    }
    if !descriptions.is_empty() {
        let qos_desc_bytes = encode_qos_flow_descriptions(&descriptions);
        msg.push(0x79);
        msg.extend_from_slice(&(qos_desc_bytes.len() as u16).to_be_bytes());
        msg.extend_from_slice(&qos_desc_bytes);
    }

    // Extended Protocol Configuration Options (IEI 0x7B, TLV-E) carrying the
    // configured DNS server(s) and link MTU (TS 24.501 §6.6.1, §9.11.4.6).
    //
    // The live accept emitted no ePCO at all, so a UE received **no DNS
    // configuration** — while `smf.dns` has been present in the shipped docker
    // config all along and `SmfContext.dns` was declared and never read. The
    // working encoder existed too, reachable only from the `SmfSess`-based
    // builder that nothing on the live path calls.
    if !dns_servers.is_empty() || !more_containers.is_empty() || mtu.is_some() {
        let epco = match selected_pdu_session_type {
            pdu_session_type::ETHERNET => crate::gsm_build::build_ethernet_epco(mtu),
            _ => crate::gsm_build::build_epco(dns_servers, more_containers, mtu),
        };
        if !epco.is_empty() {
            msg.push(0x7B);
            // TLV-E: two-octet length (TS 24.007 §11.2.5).
            msg.extend_from_slice(&(epco.len() as u16).to_be_bytes());
            msg.extend_from_slice(&epco);
        }
    }

    // DNN (IEI 0x25)
    let dnn_labels = encode_dnn_labels(dnn);
    msg.push(0x25);
    msg.push(dnn_labels.len() as u8);
    msg.extend_from_slice(&dnn_labels);
    msg
}

/// The Mapped EPS bearer contexts IE (IEI 0x75, TLV-E, TS 24.501 §9.11.4.8).
fn push_mapped_eps_bearer_contexts(msg: &mut Vec<u8>, contents: &[u8]) {
    msg.push(crate::gsm_build::IEI_MAPPED_EPS_BEARER_CONTEXTS);
    msg.extend_from_slice(&(contents.len() as u16).to_be_bytes());
    msg.extend_from_slice(contents);
}

/// Encode a DNN into the labelled-name form used on the wire: each dot-separated
/// label prefixed by its own length octet (TS 24.501 §9.11.2.1B, TS 23.003 §9.1).
///
/// This used to emit one label whose length octet was the length of the WHOLE
/// string, dots included. A single-label DNN (`internet`) encodes identically
/// either way, which is why the bug survived: it only corrupts the multi-label
/// operator and roaming names (`internet.mnc001.mcc001.gprs`), where a UE reads
/// the first length octet, walks past the end of the intended first label, and
/// misparses the rest.
///
/// Deliberately the same construction as `n4_build::add_apn_dnn`, which already
/// did this correctly for the N4 APN/DNN IE — the two must agree, since they name
/// the same DNN to the UPF and to the UE.
pub(crate) fn encode_dnn_labels(dnn: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(dnn.len() + 4);
    for label in dnn.split('.') {
        // An empty label (leading, trailing or doubled dot) would encode a zero
        // length octet, which terminates the name early. Skipped rather than
        // emitted, so a sloppily configured DNN degrades to the labels it does
        // have instead of truncating at the first empty one.
        if label.is_empty() {
            continue;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out
}

/// Encode a GPRS timer 3 octet (TS 24.008 §10.5.7.4a) for `minutes` with the
/// "1 minute" unit (bits 6-8 = 101). Used for the 5GSM back-off timer (T3396).
fn gprs_timer3_minutes(minutes: u8) -> u8 {
    (0b101 << 5) | (minutes & 0x1F)
}

/// Default 5GSM back-off timer applied to congestion rejections (10 minutes).
const DEFAULT_BACK_OFF_MINUTES: u8 = 10;

/// The back-off timer with #38 "network failure", a GPRS timer 3: 10 s (unit 2 s, value 5).
/// #38 stands for a fault that passes, of the UDM, the PCF or this SMF. The UE bars nothing
/// after it without a timer, but it is not told to ask again either (TS 24.501 §6.2.12,
/// §6.4.1.4.3 c)), and one that does not would stay without the session (#3518).
const NETWORK_FAILURE_BACK_OFF: u8 = (0b011 << 5) | 5;

/// The reject for a session whose IP version is not there now (#2668): #26 with a back-off
/// timer of 30 to 62 s. It holds the UE back from the whole DNN (TS 24.501 §6.4.1.4.2), also
/// from a session with the other IP version, so it is short; and it is not the same for all, so
/// that they do not come back at once.
pub fn build_shortage_reject(psi: u8, pti: u8, to: RejectTo) -> Vec<u8> {
    let steps = 15 + uuid::Uuid::new_v4().as_bytes()[0] % 17;
    let timer = (0b011 << 5) | steps; // GPRS timer 3, unit 2 s
    let cause = gsm_cause::INSUFFICIENT_RESOURCES;
    establishment_reject(psi, pti, cause, None, Some(timer), to)
}

/// The back-off timer, a GPRS timer 3, for a PCF that is overloaded (#3535): from its
/// `Retry-After` within 10 s to 5 min, or 30 s without one, and up to as much again (32 s at
/// least) by `random`, so that the UEs refused together do not come back together.
pub(crate) fn overload_back_off(retry_after: Option<Duration>, random: u16) -> u8 {
    let lowest = retry_after.map_or(30, |wait| wait.as_secs().clamp(10, 300));
    let seconds = lowest + u64::from(random) % lowest.max(32);
    match seconds {
        ..=62 => (0b011 << 5) | seconds.div_ceil(2) as u8, // unit 2 s
        _ => (0b100 << 5) | seconds.div_ceil(30) as u8,    // unit 30 s, 20 at most
    }
}

/// The reject for a session that an overloaded PCF did not decide on (#3535): #26 with a
/// timer of [`overload_back_off`], as an overload is often over within seconds.
pub(crate) fn build_overload_reject(
    psi: u8,
    pti: u8,
    retry_after: Option<Duration>,
    to: RejectTo,
) -> Vec<u8> {
    let [a, b, ..] = *uuid::Uuid::new_v4().as_bytes();
    let timer = overload_back_off(retry_after, u16::from_be_bytes([a, b]));
    let cause = gsm_cause::INSUFFICIENT_RESOURCES;
    establishment_reject(psi, pti, cause, None, Some(timer), to)
}

/// Build a PDU Session Establishment Reject with a 5GSM cause
/// (TS 24.501 §8.3.3 Table 8.3.3.1.1).
///
/// For congestion-related causes (#26 insufficient resources, #27 missing/
/// unknown DNN, #69 insufficient resources for specific slice) a Back-off timer
/// value (T3396, GPRS timer 3, IEI 0x37) is appended so the UE applies the
/// mandated back-off (TS 24.501 §6.2.8). smfd-08.
pub fn build_establishment_reject(psi: u8, pti: u8, cause_5gsm: u8) -> Vec<u8> {
    build_establishment_reject_ext(psi, pti, cause_5gsm, None, RejectTo::default())
}

/// Who a PDU SESSION ESTABLISHMENT REJECT goes to, as far as the Back-off timer is
/// concerned (#1188, TS 24.501 §6.4.1.4.1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RejectTo {
    /// The request type was "initial emergency request" or "existing emergency PDU
    /// session" (TS 29.502 `requestType` INITIAL_EMERGENCY_REQUEST /
    /// EXISTING_EMERGENCY_PDU_SESSION).
    pub emergency: bool,
    /// The UE is configured for high priority access in the selected PLMN (access
    /// identities 1, 2, 11-15): the AMF's request carries a `3gpp-Sbi-Message-Priority`
    /// of higher priority than the default (#1188 follow-up, #1222).
    pub high_priority_access: bool,
}

/// TS 29.500 §6.8.4: "Requests without the "3gpp-Sbi-Message-Priority" header shall be
/// assigned the default priority value of "24"". 0 is the highest (§5.2.3.2.2).
pub const DEFAULT_SBI_MESSAGE_PRIORITY: u8 = 24;

impl RejectTo {
    /// From an SM Context Create: its `3gpp-Sbi-Message-Priority` (`message_priority`,
    /// `None` when absent or malformed) and its SmContextCreateData (TS 29.502
    /// §6.1.6.2.2).
    ///
    /// #1188 follow-up, #1222. High priority access is the Message Priority header: TS
    /// 23.502 §4.3.2.2.1 step 3, "the AMF includes a Message Priority header to indicate
    /// priority information. The SMF uses the Message Priority header to determine if the
    /// UE request is subject to exemption from NAS level congestion control" (TS 29.500
    /// §6.8.4). The AMF sets it from an RRC establishment cause of mps-PriorityAccess,
    /// mcs-PriorityAccess or highPriorityAccess, or an MPS/MCX subscription. A value of
    /// higher priority (lower) than the default 24 exempts the UE.
    ///
    /// `priorityUserInd` is a secondary signal only: TS 29.502 has the AMF set it when it
    /// "determines that the subscriber is a priority user" (an MPS/MCX subscription, access
    /// identities 1 and 2), in the home-routed and V-SMF insertion cases, where it is the
    /// only indication the H-SMF receives.
    ///
    /// Emergency is the `requestType` (INITIAL_EMERGENCY_REQUEST,
    /// EXISTING_EMERGENCY_PDU_SESSION).
    pub fn from_create(message_priority: Option<u8>, body: &serde_json::Value) -> Self {
        Self {
            emergency: matches!(
                body["requestType"].as_str(),
                Some("INITIAL_EMERGENCY_REQUEST" | "EXISTING_EMERGENCY_PDU_SESSION")
            ),
            high_priority_access: message_priority
                .is_some_and(|p| p < DEFAULT_SBI_MESSAGE_PRIORITY)
                || body["priorityUserInd"].as_bool() == Some(true),
        }
    }
}

/// Whether the reject may carry a Back-off timer value IE (TS 24.501 §6.4.1.4.1):
/// - not for #26, #67 or #69 to a UE configured for high priority access, or for an
///   emergency request: "the network shall not include a Back-off timer value IE";
/// - not for #38 to an emergency request, which is not held back at all;
/// - not, to a UE configured for high priority access, for a cause outside #26, #28,
///   #33, #39, #46, #50, #51, #54, #57, #58, #61, #67, #68, #69 and #86.
fn back_off_allowed(cause_5gsm: u8, to: RejectTo) -> bool {
    let congestion = matches!(cause_5gsm, 26 | 67 | 69);
    if congestion && (to.high_priority_access || to.emergency) {
        return false;
    }
    if cause_5gsm == gsm_cause::NETWORK_FAILURE && to.emergency {
        return false;
    }
    let hpa_exempt = matches!(
        cause_5gsm,
        26 | 28 | 33 | 39 | 46 | 50 | 51 | 54 | 57 | 58 | 61 | 67 | 68 | 69 | 86
    );
    !to.high_priority_access || hpa_exempt
}

/// Build a PDU Session Establishment Reject, optionally carrying the Allowed
/// SSC mode IE (IEI 0xF, type-1 TV; bits 1-3 = SSC mode 1/2/3 allowed) used on
/// SSC-mode-related rejections (TS 24.501 §8.3.3.1, §9.11.4.5). The Back-off
/// timer (IEI 0x37) is still appended for congestion causes, unless the reject goes to
/// a UE it may not (#1188, [`back_off_allowed`]). smfd-08.
pub fn build_establishment_reject_ext(
    psi: u8,
    pti: u8,
    cause_5gsm: u8,
    allowed_ssc_mode: Option<u8>,
    to: RejectTo,
) -> Vec<u8> {
    // Back-off timer value (GPRS timer 3): T3396 for congestion causes.
    let back_off = match cause_5gsm {
        gsm_cause::INSUFFICIENT_RESOURCES
        | gsm_cause::MISSING_OR_UNKNOWN_DNN
        | gsm_cause::INSUFFICIENT_RESOURCES_FOR_SPECIFIC_SLICE => {
            Some(gprs_timer3_minutes(DEFAULT_BACK_OFF_MINUTES))
        }
        gsm_cause::NETWORK_FAILURE => Some(NETWORK_FAILURE_BACK_OFF),
        _ => None,
    };
    establishment_reject(psi, pti, cause_5gsm, allowed_ssc_mode, back_off, to)
}

fn establishment_reject(
    psi: u8,
    pti: u8,
    cause_5gsm: u8,
    allowed_ssc_mode: Option<u8>,
    back_off: Option<u8>,
    to: RejectTo,
) -> Vec<u8> {
    let mut msg = vec![
        0x2E,
        psi,
        pti,
        gsm_message_type::ESTABLISHMENT_REJECT,
        cause_5gsm,
    ];
    if let Some(timer) = back_off.filter(|_| back_off_allowed(cause_5gsm, to)) {
        // IEI, length, value.
        msg.extend_from_slice(&[0x37, 0x01, timer]);
    }

    // Allowed SSC mode (type-1 IE: IEI nibble 0xF | bitmap in the low nibble).
    if let Some(bitmap) = allowed_ssc_mode {
        msg.push(0xF0 | (bitmap & 0x07));
    }

    msg
}

/// Build a PDU SESSION MODIFICATION REJECT (TS 24.501 §8.3.8, message type 0xCA,
/// Table 9.7.2) echoing the UE's PSI and PTI, with 5GSM cause `cause_5gsm`
/// (§6.4.2.4.1: the SMF sets it). No optional IE: this SMF sends no back-off timer
/// on a modification reject.
pub fn build_modification_reject(psi: u8, pti: u8, cause_5gsm: u8) -> Vec<u8> {
    vec![
        0x2E,
        psi,
        pti,
        gsm_message_type::MODIFICATION_REJECT,
        cause_5gsm,
    ]
}

/// Build a PDU Session Modification Command echoing the UE's PTI and
/// carrying the authorized Session-AMBR (TS 24.501 §8.3.9).
pub fn build_modification_command(psi: u8, pti: u8, ambr_dl_bps: u64, ambr_ul_bps: u64) -> Vec<u8> {
    let mut msg = vec![0x2E, psi, pti, gsm_message_type::MODIFICATION_COMMAND];
    // Session-AMBR (optional IEI 0x2A in Modification Command)
    let (dl_unit, dl_val) = encode_ambr_component(ambr_dl_bps);
    let (ul_unit, ul_val) = encode_ambr_component(ambr_ul_bps);
    msg.push(0x2A);
    msg.push(0x06);
    msg.push(dl_unit);
    msg.extend_from_slice(&dl_val.to_be_bytes());
    msg.push(ul_unit);
    msg.extend_from_slice(&ul_val.to_be_bytes());
    msg
}

/// The default flow's new QoS for a network-requested modification's QoS flow
/// description (#1385): its 5QI and, for a GBR 5QI, the four bit rates TS 24.501
/// §6.3.2.4 a) case 8 requires of a GBR flow description (GFBR UL/DL, MFBR UL/DL),
/// in bit/s.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModifiedFlowQos {
    pub five_qi: u8,
    /// Present for a GBR 5QI.
    pub gbr: Option<crate::qos_flow::FlowRates>,
    /// The EPS bearer it is mapped to.
    pub ebi: Option<u8>,
}

impl ModifiedFlowQos {
    /// The description that tells the UE of it.
    pub(crate) fn description(&self, qfi: u8) -> crate::gsm_build::QosFlowDescription {
        let mut params = crate::qos_flow::description_params(self.five_qi, self.gbr);
        params.extend(self.ebi.map(crate::qos_flow::ebi_param));
        crate::gsm_build::QosFlowDescription {
            identifier: qfi,
            code: crate::gsm_build::qos_flow_description_code::CREATE_NEW_QOS_FLOW_DESCRIPTION,
            e_bit: true,
            params,
        }
    }
}

/// Build the PDU SESSION MODIFICATION COMMAND of a NETWORK-requested modification
/// (#1385, TS 24.501 §6.3.2.2; TS 23.502 §4.3.3.2 step 3b), for a policy change the
/// PCF made.
///
/// PTI 0: §6.3.2.2 has the SMF set "the PTI IE to 'No procedure transaction identity
/// assigned'" for a network-requested modification. It always carries the
/// (new) Session-AMBR. When the default flow's 5QI changed (`flow`), it also carries
/// the Authorized QoS flow descriptions IE (IEI 0x79, §9.11.4.12) for `qfi`.
///
/// The operation is "Create new QoS flow description", with the complete
/// description (#1385 review B1). The UE often holds NO description for the default
/// flow: the establishment accept omits it when QFI == 5QI. A "Modify existing" for
/// a description the UE does not have is §6.3.2.4 a) case 13, which rejects the WHOLE
/// command with #83 (Session-AMBR included). A "Create" where one exists is case 12:
/// "the UE shall not diagnose an error ... and delete the old QoS flow description".
/// So "Create" is correct in both cases.
pub fn build_network_modification_command(
    psi: u8,
    ambr_dl_bps: u64,
    ambr_ul_bps: u64,
    qfi: u8,
    flow: Option<ModifiedFlowQos>,
) -> Vec<u8> {
    build_modification_command_for_flow(psi, 0, ambr_dl_bps, ambr_ul_bps, qfi, flow)
}

/// [`build_network_modification_command`] with the PTI `pti`. The command answering a
/// UE-requested modification (TS 24.501 §6.4.2.3) echoes the request's PTI: §6.3.2.2
/// sets "No procedure transaction identity assigned" only for a modification "not
/// triggered by a UE-requested PDU session modification procedure". It carries the
/// default flow's description when the PCF's answer changed its 5QI (#1573).
pub fn build_modification_command_for_flow(
    psi: u8,
    pti: u8,
    ambr_dl_bps: u64,
    ambr_ul_bps: u64,
    qfi: u8,
    flow: Option<ModifiedFlowQos>,
) -> Vec<u8> {
    let own = Default::default();
    build_modification_command_with(
        psi,
        pti,
        ambr_dl_bps,
        ambr_ul_bps,
        None,
        qfi,
        flow,
        &[],
        own,
    )
}

/// [`build_modification_command_for_flow`] with the changes `own` to the QoS rules and flow
/// descriptions of the flows besides the default one (#2665), and with the Always-on PDU
/// session indication (#2664) and the contents of the Mapped EPS bearer contexts IE (#3483),
/// which is left out when they are empty.
#[allow(clippy::too_many_arguments)]
pub fn build_modification_command_with(
    psi: u8,
    pti: u8,
    ambr_dl_bps: u64,
    ambr_ul_bps: u64,
    always_on: Option<always_on::Indication>,
    qfi: u8,
    flow: Option<ModifiedFlowQos>,
    mapped_eps: &[u8],
    own: crate::qos_flow::AuthorizedQos,
) -> Vec<u8> {
    use crate::gsm_build::{encode_qos_flow_descriptions, encode_qos_rules};
    let mut msg = build_modification_command(psi, pti, ambr_dl_bps, ambr_ul_bps);
    msg.extend(always_on.map(|indication| indication as u8));
    if !own.rules.is_empty() {
        // TLV-E, before the flow descriptions (Table 8.3.9.1.1).
        let rules = encode_qos_rules(&own.rules);
        msg.push(0x7A);
        msg.extend_from_slice(&(rules.len() as u16).to_be_bytes());
        msg.extend_from_slice(&rules);
    }
    let mapped_eps = [mapped_eps, &own.mapped].concat();
    if !mapped_eps.is_empty() {
        push_mapped_eps_bearer_contexts(&mut msg, &mapped_eps);
    }
    let mut descriptions = own.descriptions;
    if let Some(flow) = flow {
        descriptions.insert(0, flow.description(qfi));
    }
    if !descriptions.is_empty() {
        let descriptions = encode_qos_flow_descriptions(&descriptions);
        // TLV-E (§9.11.4.12): IEI, a 2-octet length, the descriptions.
        msg.push(0x79);
        msg.extend_from_slice(&(descriptions.len() as u16).to_be_bytes());
        msg.extend_from_slice(&descriptions);
    }
    msg
}

/// 5GSM STATUS (TS 24.501 §8.3.16): header and the mandatory 5GSM cause.
pub fn build_gsm_status(psi: u8, pti: u8, cause_5gsm: u8) -> Vec<u8> {
    vec![
        0x2E,
        psi,
        pti,
        crate::gsm_build::message_type::GSM_STATUS,
        cause_5gsm,
    ]
}

/// REMOTE UE REPORT RESPONSE (TS 24.501 §8.3.20, Table 8.3.20.1): header only; the
/// optional EAP message IE (§6.6.2.3) is absent, as no DN EAP exchange runs.
pub fn build_remote_ue_report_response(psi: u8, pti: u8) -> Vec<u8> {
    vec![
        0x2E,
        psi,
        pti,
        crate::gsm_build::message_type::REMOTE_UE_REPORT_RESPONSE,
    ]
}

/// Build a PDU Session Release Command (TS 24.501 §8.3.13).
pub fn build_release_command(psi: u8, pti: u8, cause_5gsm: u8) -> Vec<u8> {
    vec![
        0x2E,
        psi,
        pti,
        gsm_message_type::RELEASE_COMMAND,
        cause_5gsm,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An NSACF stays discovered while there is no token for it (#3967), and not when it does
    /// not answer.
    #[tokio::test]
    async fn an_nsacf_that_was_not_asked_stays_known_3967() {
        use nextgcore_sbi::test_support::oauth2::oauth2_client_for;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        // Nothing listens at the ports 1 and 2: no NRF, and no NSACF. Other tests forget the NSACF at
        // port 1 (`closed_port`).
        let nsacf = NsacfEndpoint {
            host: "127.0.0.1".to_string(),
            port: 2,
        };
        let increase =
            || nsac_pdu_session_admit(&nsacf, "smf", "imsi-001010000003967", 5, 1, None, None);
        let decrease = || {
            nsac_decrease(
                &nsacf,
                "smf",
                "imsi-001010000003967",
                5,
                1,
                None,
                None,
                false,
            )
        };
        cache_nsacf("3967", &nsacf, Duration::from_secs(3600));

        let no_token = oauth2_client_for(1, nextgcore_sbi::types::NfType::Smf);
        crate::TEST_OAUTH2_CLIENT
            .scope(no_token, async {
                increase().await;
                assert!(cached_nsacf("3967").is_some(), "no INCREASE was sent");
                assert!(!decrease().await);
                assert!(cached_nsacf("3967").is_some(), "no DECREASE was sent");
            })
            .await;

        increase().await;
        assert!(cached_nsacf("3967").is_none(), "it did not answer");
    }

    /// Only a request that was not sent counts as "not counted at the NSACF".
    #[test]
    fn an_admission_an_scp_did_not_deliver_may_be_counted_2931() {
        use nextgcore_sbi::SbiError;
        let text = String::new;
        for (error, outcome) in [
            (
                SbiError::ConnectionError(text()),
                NsacAdmission::Unavailable,
            ),
            (SbiError::ScpUnreachable(text()), NsacAdmission::Unavailable),
            (SbiError::TargetNotReached(text()), NsacAdmission::NoAnswer),
            (SbiError::SentButFailed(text()), NsacAdmission::NoAnswer),
            (SbiError::Timeout, NsacAdmission::NoAnswer),
        ] {
            assert_eq!(admission_unanswered(&error), outcome, "{error:?}");
        }
    }

    /// #1188, TS 24.501 §6.4.1.4.1: when the reject carries a Back-off timer.
    #[test]
    fn the_back_off_timer_is_left_out_where_the_spec_forbids_it() {
        let hpa = RejectTo {
            high_priority_access: true,
            ..Default::default()
        };
        let emergency = RejectTo {
            emergency: true,
            ..Default::default()
        };
        let has_back_off =
            |cause, to| build_establishment_reject_ext(5, 2, cause, None, to).len() > 5;
        for cause in [26, 27, 38, 69] {
            assert!(
                has_back_off(cause, RejectTo::default()),
                "#{cause}, ordinary UE"
            );
            assert!(!has_back_off(cause, hpa), "#{cause}, high priority access");
        }
        for cause in [26, 38, 69] {
            assert!(!has_back_off(cause, emergency), "#{cause}, emergency");
        }
        // #27 is outside the emergency rule (it names #26, #67, #69 only).
        assert!(has_back_off(27, emergency));
        assert_eq!(
            RejectTo::from_create(
                None,
                &serde_json::json!({
                    "requestType": "EXISTING_EMERGENCY_PDU_SESSION", "priorityUserInd": true
                })
            ),
            RejectTo {
                emergency: true,
                high_priority_access: true
            }
        );
        assert_eq!(
            RejectTo::from_create(
                None,
                &serde_json::json!({ "requestType": "INITIAL_REQUEST" })
            ),
            RejectTo::default()
        );
        // #1188 follow-up, TS 29.500 §6.8.4: priority 0..23 is above the default 24.
        let hpa_by = |p| RejectTo::from_create(p, &serde_json::json!({})).high_priority_access;
        assert!(hpa_by(Some(0)) && hpa_by(Some(23)));
        assert!(!hpa_by(Some(24)) && !hpa_by(Some(31)) && !hpa_by(None));
    }

    /// #1164, TS 29.510 §6.1.6.2.2 and TS 29.571 §5.4.5.1: which slices a profile
    /// serves.
    #[test]
    fn a_profile_serves_the_slices_it_lists() {
        use serde_json::json;
        let any = json!({});
        assert!(
            profile_serves_snssai(&any, None, 7, Some("abcdef")),
            "no list: any S-NSSAI"
        );
        let listed = json!({ "sNssais": [{ "sst": 1 }, { "sst": 2, "sd": "00000A" }] });
        assert!(profile_serves_snssai(&listed, None, 1, None));
        assert!(
            !profile_serves_snssai(&listed, None, 1, Some("000001")),
            "SD differs"
        );
        assert!(
            profile_serves_snssai(&listed, None, 2, Some("00000a")),
            "SD case-insensitive"
        );
        assert!(!profile_serves_snssai(&listed, None, 3, None));
        let wildcard = json!({ "sNssais": [{ "sst": 1, "sd": "000001", "wildcardSd": true }] });
        assert!(profile_serves_snssai(&wildcard, None, 1, Some("123456")));
        let ranged = json!({ "sNssais": [{
            "sst": 1, "sd": "000010",
            "sdRanges": [{ "start": "000010", "end": "00001f" }],
        }] });
        assert!(profile_serves_snssai(&ranged, None, 1, Some("00001A")));
        assert!(!profile_serves_snssai(&ranged, None, 1, Some("000020")));
        let per_plmn = json!({
            "sNssais": [{ "sst": 1 }],
            "perPlmnSnssaiList": [{
                "plmnId": { "mcc": "001", "mnc": "01" },
                "sNssaiList": [{ "sst": 2 }],
            }],
        });
        assert!(
            profile_serves_snssai(&per_plmn, None, 2, None),
            "perPlmnSnssaiList overrides"
        );
        assert!(!profile_serves_snssai(&per_plmn, None, 1, None));
    }

    /// #1164 follow-up, TS 29.510 §6.1.6.2.2: a `perPlmnSnssaiList` counts only the
    /// serving PLMN's entry. Another PLMN's slice is not served here.
    #[test]
    fn a_per_plmn_list_counts_only_the_serving_plmn() {
        let profile = serde_json::json!({
            "perPlmnSnssaiList": [
                { "plmnId": { "mcc": "001", "mnc": "01" }, "sNssaiList": [{ "sst": 1 }] },
                { "plmnId": { "mcc": "999", "mnc": "70" }, "sNssaiList": [{ "sst": 2 }] },
            ],
        });
        let home = Some(("001", "01"));
        assert!(profile_serves_snssai(&profile, home, 1, None));
        assert!(
            !profile_serves_snssai(&profile, home, 2, None),
            "served only in 999-70"
        );
        assert!(profile_serves_snssai(
            &profile,
            Some(("999", "70")),
            2,
            None
        ));
    }

    /// #1164 follow-up, TS 29.510 §6.1.6.2.3: the `nnsacf-nsac` service's own slice list
    /// narrows the profile's; an instance whose endpoint cannot be read is skipped,
    /// and an FQDN-only one is reached by its FQDN.
    #[test]
    fn an_nsacf_instance_is_taken_by_its_service_slices_and_a_readable_endpoint() {
        use serde_json::json;
        let svc = |snssais: serde_json::Value| {
            json!([{ "serviceName": "nnsacf-nsac", "sNssais": snssais,
                     "ipEndPoints": [{ "ipv4Address": "10.0.0.5", "port": 8805 }] }])
        };
        let narrowed = json!({ "sNssais": [{ "sst": 1 }, { "sst": 2 }],
                               "nfServices": svc(json!([{ "sst": 2 }])) });
        assert!(
            nsacf_serving(&narrowed, None, 1, None).is_none(),
            "the service serves 2 only"
        );
        assert_eq!(
            nsacf_serving(&narrowed, None, 2, None),
            Some(NsacfEndpoint {
                host: "10.0.0.5".into(),
                port: 8805
            })
        );
        let nameless = json!({ "nfInstanceId": "a" });
        assert!(nsacf_serving(&nameless, None, 1, None).is_none());
        let fqdn =
            json!({ "fqdn": "nsacf.example", "nfServices": [{ "serviceName": "nnsacf-nsac" }] });
        assert_eq!(
            nsacf_serving(&fqdn, None, 1, None),
            Some(NsacfEndpoint {
                host: "nsacf.example".into(),
                port: 7813
            })
        );
        let found = [nameless, fqdn]
            .iter()
            .find_map(|i| nsacf_serving(i, None, 1, None));
        assert_eq!(found.map(|e| e.host), Some("nsacf.example".to_string()));
    }

    /// #1164 follow-up, TS 29.571 §5.4.4.2: an SD is 6 hex digits.
    #[test]
    fn an_sd_is_six_hex_digits() {
        assert!(valid_sd("00000a") && valid_sd("ABCDEF"));
        assert!(!valid_sd("") && !valid_sd("00000") && !valid_sd("0000000") && !valid_sd("00000g"));
    }

    // ------------------------- N1 SM codec ------------------------------

    #[test]
    fn parse_establishment_request_full() {
        // EPD, PSI=5, PTI=2, type=0xC1, integrity max rate (0xFF,0xFF),
        // PDU session type IPv4v6 (0x93), SSC mode 2 (0xA2),
        // 5GSM capability TLV (0x28, len 1), max packet filters TV (0x55)
        let buf = [
            0x2E, 0x05, 0x02, 0xC1, 0xFF, 0xFF, 0x93, 0xA2, 0x28, 0x01, 0x00, 0x55, 0x00, 0x10,
        ];
        let req = parse_establishment_request(&buf).expect("parse");
        assert_eq!(req.psi, 5);
        assert_eq!(req.pti, 2);
        assert_eq!(req.integrity_max_rate, (0xFF, 0xFF));
        assert_eq!(req.requested_pdu_session_type, Some(3)); // IPv4v6
        assert_eq!(req.requested_ssc_mode, Some(2));
    }

    /// #2672, TS 24.501 Table 9.11.4.11.1.
    #[test]
    fn an_unused_session_type_is_ipv4v6_2672() {
        let read = |value: u8| {
            let buf = [0x2E, 5, 2, 0xC1, 0xFF, 0xFF, 0x90 | value];
            parse_establishment_request(&buf).and_then(|r| r.requested_pdu_session_type)
        };
        let types: Vec<_> = (0..8).filter_map(read).collect();
        // 7 is reserved, so there is no such IE.
        assert_eq!(types, [3, 1, 2, 3, 4, 5, 3]);
    }

    #[test]
    fn parse_establishment_request_minimal() {
        let buf = [0x2E, 0x01, 0x01, 0xC1, 0x00, 0x00];
        let req = parse_establishment_request(&buf).expect("parse");
        assert_eq!(req.requested_pdu_session_type, None);
        assert_eq!(req.requested_ssc_mode, None);
    }

    #[test]
    fn parse_rejects_wrong_epd_and_type() {
        assert!(parse_n1_sm_header(&[0x7E, 1, 1, 0xC1]).is_none()); // 5GMM EPD
        assert!(parse_establishment_request(&[0x2E, 1, 1, 0xC9, 0, 0]).is_none());
        assert!(parse_establishment_request(&[0x2E, 1, 1, 0xC1]).is_none()); // missing mandatory IE
    }

    /// #117: the LIVE accept builder emits the Mapped EPS bearer contexts IE.
    ///
    /// Added after a revert exposed the hole: with the emit removed from
    /// `build_establishment_accept`, the whole smfd suite still passed, because the
    /// only tests touching the IE drive the three `gsm_build` builders — and those
    /// have NO production caller. So the IE was covered exactly where it does not
    /// matter and uncovered on the one path a UE actually receives. That is the
    /// "correct implementation, unreachable" trap, caught in my own diff.
    #[test]
    fn the_live_accept_carries_mapped_eps_bearer_contexts_when_an_ebi_is_assigned() {
        let build = |ebi: Option<u8>| {
            build_establishment_accept(
                5,
                3,
                pdu_session_type::IPV4,
                2,
                9,
                9,
                200_000_000,
                50_000_000,
                [10, 45, 0, 2],
                [0u8; 8],
                1,
                None,
                "internet",
                None,
                &[],
                None,
                ebi,
            )
        };

        let without = build(None);
        let with = build(Some(6));
        assert_eq!(
            with.len(),
            without.len() + 10 + 12,
            "IEI + 2-octet length + a 7-octet context, and the same around the 9 octets of the \
             default flow's description, which names the EPS bearer (#3483)"
        );
        let described = [0x79, 0, 9, 9, 0x20, 0x42, 1, 1, 9, 7, 1, 6 << 4];
        let describes = |m: &[u8]| m.windows(12).any(|w| w == described);
        assert!(describes(&with) && !describes(&without));

        // Locate and decode it: IEI, two-octet length, then the context.
        let at = with
            .windows(3)
            .position(|w| {
                w[0] == crate::gsm_build::IEI_MAPPED_EPS_BEARER_CONTEXTS
                    && u16::from_be_bytes([w[1], w[2]]) == 7
            })
            .expect("IEI 0x75 with a 7-octet contents length must be present");
        let body = &with[at + 3..at + 10];
        assert_eq!(body[0] >> 4, 6, "the EBI in bits 8..5 of octet 4");
        assert_eq!(body[0] & 0x0f, 0, "bits 4..1 of octet 4 are spare");
        assert_eq!(u16::from_be_bytes([body[1], body[2]]), 4, "context length");
        assert_eq!(body[3] >> 6, 0b01, "operation code: create new EPS bearer");
        assert_eq!(body[3] & 0x0f, 1, "one EPS parameter");
        assert_eq!(
            &body[4..7],
            &[0x01, 0x01, 9],
            "Mapped EPS QoS parameters carrying the QCI"
        );

        // With no EBI the bytes must be exactly what they were before #117: this is
        // criterion 5 on the live path.
        assert!(
            !without
                .windows(3)
                .any(|w| w[0] == crate::gsm_build::IEI_MAPPED_EPS_BEARER_CONTEXTS
                    && u16::from_be_bytes([w[1], w[2]]) == 7),
            "an interworking-disabled deployment must emit no such IE"
        );
    }

    #[test]
    fn accept_message_carries_policy_values() {
        // SSC mode 2, PDU type IPv4 (0x01), QFI 9, 5QI 9 (QFI == 5QI → no 0x79)
        let msg = build_establishment_accept(
            5,
            3,
            pdu_session_type::IPV4,
            2,
            9,
            9,
            200_000_000,
            50_000_000,
            [10, 45, 0, 2],
            [0u8; 8],
            1,
            None,
            "internet",
            None,
            &[],
            None,
            None,
        );
        // SM header (TS 24.501 §9.3 / Table 8.3.2.1.1 octets 1-4)
        assert_eq!(msg[0], 0x2E); // EPD: 5GSM
        assert_eq!(msg[1], 5); // PSI
        assert_eq!(msg[2], 3); // PTI echoed
        assert_eq!(msg[3], 0xC2); // message type: Establishment Accept

        // Octet 5: SSC mode (bits 5-7, high nibble) packed with PDU
        // session type (bits 1-3, low nibble) in a SINGLE octet.
        // SSC mode 2 (0b010) << 4 | IPv4 (0b001) = 0x21
        assert_eq!(msg[4], 0x21);

        // Authorized QoS rules as LV-E (2-octet length) per Table 8.3.2.1.1.
        let qos_len = u16::from_be_bytes([msg[5], msg[6]]) as usize;
        // One default CREATE rule with a match-all packet filter encoded by
        // the conformant QoS-rule encoder:
        //   [qfi][len_hi][len_lo][op+flags=0x31][pf_hdr=0x31][pf_len=1]
        //   [match-all=0x01][precedence=0xFF][qfi]
        assert_eq!(qos_len, 9);
        let qos = &msg[7..7 + qos_len];
        assert_eq!(qos[0], 9); // QoS rule identifier == QFI
        assert_eq!(u16::from_be_bytes([qos[1], qos[2]]), 6); // rule length (2-octet)
                                                             // op (CREATE=1)<<5 | DQR(0x10) | num_pf(1) = 0x31
        assert_eq!(qos[3], 0x31);
        // packet filter header: dir BIDIR(3)<<4 | pf id 1 = 0x31
        assert_eq!(qos[4], 0x31);
        assert_eq!(qos[5], 1); // pf content length
        assert_eq!(qos[6], 0x01); // match-all component type
        assert_eq!(qos[7], 0xFF); // precedence
        assert_eq!(qos[8], 9); // QFI (segregation bit clear)

        // Session-AMBR LV (1-octet length = 6) immediately after the QoS LV-E.
        let ambr_off = 7 + qos_len;
        assert_eq!(msg[ambr_off], 0x06); // length (single octet, no double-length bug)
        assert_eq!(msg[ambr_off + 1], 0x06); // DL unit: 1 Mbps
        assert_eq!(
            u16::from_be_bytes([msg[ambr_off + 2], msg[ambr_off + 3]]),
            200
        );
        assert_eq!(msg[ambr_off + 4], 0x06); // UL unit: 1 Mbps
        assert_eq!(
            u16::from_be_bytes([msg[ambr_off + 5], msg[ambr_off + 6]]),
            50
        );

        // PDU address (IEI 0x29) follows the Session-AMBR.
        let pdu_off = ambr_off + 7;
        assert_eq!(msg[pdu_off], 0x29);
        assert_eq!(msg[pdu_off + 1], 0x05); // length
        assert_eq!(msg[pdu_off + 2], 0x01); // IPv4
        assert_eq!(&msg[pdu_off + 3..pdu_off + 7], &[10, 45, 0, 2]);
    }

    #[test]
    fn reject_message_has_cause() {
        let msg = build_establishment_reject(
            1,
            2,
            gsm_cause::USER_AUTHENTICATION_OR_AUTHORIZATION_FAILED,
        );
        assert_eq!(msg, vec![0x2E, 1, 2, 0xC3, 29]);
    }

    // ----------------------- smfd-04 / smfd-05 --------------------------

    /// Golden byte-stability test (smfd-04): the EXISTING mandatory IE layout
    /// the matched-sim UE parses — octet-5 (SSC|type), Authorized QoS rules
    /// LV-E, Session-AMBR LV and the IPv4 PDU address — MUST remain
    /// byte-identical to the legacy accept. Adding the S-NSSAI (0x22) and the
    /// conditional QoS flow descriptions (0x79) must not disturb these bytes.
    #[test]
    fn accept_existing_mandatory_ies_byte_stable() {
        // Same inputs as accept_message_carries_policy_values; 5QI 9 → QFI 9
        // (QFI == 5QI) so no 0x79 is emitted.
        let msg = build_establishment_accept(
            5,
            3,
            pdu_session_type::IPV4,
            2,
            9,
            9,
            200_000_000,
            50_000_000,
            [10, 45, 0, 2],
            [0u8; 8],
            1,
            None,
            "internet",
            None,
            &[],
            None,
            None,
        );
        // header | octet-5 | QoS rules LV-E | Session-AMBR LV | PDU address.
        const PINNED_PREFIX: [u8; 30] = [
            0x2E, 0x05, 0x03, 0xC2, // EPD, PSI, PTI, message type
            0x21, // octet-5: SSC mode 2 | IPv4
            0x00, 0x09, // QoS rules LV-E length
            0x09, 0x00, 0x06, 0x31, 0x31, 0x01, 0x01, 0xFF, 0x09, // QoS rule
            0x06, 0x06, 0x00, 0xC8, 0x06, 0x00, 0x32, // Session-AMBR LV
            0x29, 0x05, 0x01, 10, 45, 0, 2, // PDU address (IPv4)
        ];
        assert_eq!(&msg[..PINNED_PREFIX.len()], &PINNED_PREFIX);
        // S-NSSAI (0x22) is the first additional optional IE, before the DNN.
        assert_eq!(
            &msg[PINNED_PREFIX.len()..PINNED_PREFIX.len() + 3],
            &[0x22, 0x01, 0x01]
        );
        // No 0x79 when QFI == 5QI: the DNN (0x25) follows the S-NSSAI directly.
        assert_eq!(msg[PINNED_PREFIX.len() + 3], 0x25);
    }

    /// smfd-04 (b): a default flow with 5QI 82 (QFI 18 != 5QI) emits both the
    /// S-NSSAI (0x22) and an Authorized QoS flow descriptions IE (0x79) whose
    /// single descriptor carries the 5QI parameter.
    #[test]
    fn accept_xr_flow_carries_snssai_and_qos_flow_desc() {
        let five_qi = 82u8;
        let qfi = five_qi & 0x3F; // 18
        let msg = build_establishment_accept(
            5,
            2,
            pdu_session_type::IPV4,
            1,
            qfi,
            five_qi,
            1_000_000,
            1_000_000,
            [10, 45, 0, 2],
            [0u8; 8],
            1,
            Some(0x010203),
            "xr",
            None,
            &[],
            None,
            None,
        );
        // S-NSSAI present with SST + 3-byte SD.
        let snssai_at = msg
            .windows(5)
            .position(|w| w == [0x22, 0x04, 0x01, 0x01, 0x02]);
        assert!(snssai_at.is_some(), "S-NSSAI (0x22) with SST+SD expected");
        // QoS flow descriptions IE present (TLV-E): IEI 0x79, then the 5QI.
        let qfd_at = msg
            .windows(2)
            .position(|w| w[0] == 0x79)
            .expect("0x79 QoS flow descriptions IE expected");
        // 0x79, len_hi, len_lo, [QFI][2nd byte][param 5QI][len=1][value=82]
        assert_eq!(msg[qfd_at], 0x79);
        let len = u16::from_be_bytes([msg[qfd_at + 1], msg[qfd_at + 2]]) as usize;
        let body = &msg[qfd_at + 3..qfd_at + 3 + len];
        assert_eq!(body[0], qfi); // QFI
        assert!(body.contains(&82)); // 5QI value present
    }

    /// smfd-05: an IPv4v6 grant emits the 13-octet PDU address (type + 8-byte
    /// IPv6 interface identifier + 4-byte IPv4) while the rest of the message
    /// is unchanged. (Live trigger is E2E-deferred — the SMF has no IPv6 pool
    /// yet — but the encoding is exercised here directly.)
    #[test]
    fn accept_ipv4v6_emits_dual_pdu_address() {
        let iid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let msg = build_establishment_accept(
            5,
            2,
            pdu_session_type::IPV4V6,
            1,
            9,
            9,
            1_000_000,
            1_000_000,
            [10, 45, 0, 2],
            iid,
            1,
            None,
            "internet",
            None,
            &[],
            None,
            None,
        );
        // octet-5: SSC mode 1 | IPv4v6 (0x13)
        assert_eq!(msg[4], (1 << 4) | pdu_session_type::IPV4V6);
        // Locate the PDU address IE (0x29) and verify the dual-stack value.
        let pdu_at = msg
            .windows(2)
            .position(|w| w[0] == 0x29 && w[1] == 0x0D)
            .expect("IPv4v6 PDU address (len 0x0D) expected");
        assert_eq!(msg[pdu_at + 1], 0x0D); // 1 + 8 + 4
        assert_eq!(msg[pdu_at + 2], pdu_session_type::IPV4V6);
        assert_eq!(&msg[pdu_at + 3..pdu_at + 11], &iid); // IPv6 IID
        assert_eq!(&msg[pdu_at + 11..pdu_at + 15], &[10, 45, 0, 2]); // IPv4
    }

    /// smfd#1 (TS 24.501 clause 8.3.2.2): when the UE requested IPv4v6 but only
    /// the IPv4 leg is granted, the accept carries the 5GSM cause IE (IEI 0x59,
    /// TV) with #50, placed after the Session-AMBR LV and before PDU address.
    #[test]
    fn accept_ipv4_downgrade_carries_5gsm_cause_50() {
        let msg = build_establishment_accept(
            5,
            3,
            pdu_session_type::IPV4,
            2,
            9,
            9,
            200_000_000,
            50_000_000,
            [10, 45, 0, 2],
            [0u8; 8],
            1,
            None,
            "internet",
            Some(gsm_cause::PDU_SESSION_TYPE_IPV4_ONLY_ALLOWED),
            &[],
            None,
            None,
        );
        // Header(4)+octet5(1)+QoS-LV-E(11)+Session-AMBR(7) = 23 bytes; the 5GSM
        // cause TV occupies indices 23..25, then the PDU address IE (0x29).
        assert_eq!(&msg[23..25], &[0x59, 50]);
        assert_eq!(msg[25], 0x29);
    }

    // ----------------------------- smfd-08 ------------------------------

    /// smfd-08: a congestion reject (#26 insufficient resources) carries the
    /// Back-off timer value IE (IEI 0x37, GPRS timer 3) after the 5GSM cause.
    #[test]
    fn reject_congestion_carries_back_off_timer() {
        let msg = build_establishment_reject(5, 2, gsm_cause::INSUFFICIENT_RESOURCES);
        assert_eq!(&msg[..5], &[0x2E, 5, 2, 0xC3, 26]);
        assert_eq!(msg[5], 0x37); // IEI: Back-off timer value
        assert_eq!(msg[6], 0x01); // length
                                  // GPRS timer 3: unit "1 minute" (101) | 10
        assert_eq!(msg[7] >> 5, 0b101);
        assert_eq!(msg[7] & 0x1F, 10);
        // A fault that passes: 10 s (unit "2 seconds" (011) | 5).
        let failure = build_establishment_reject(5, 2, gsm_cause::NETWORK_FAILURE);
        assert_eq!(failure, vec![0x2E, 5, 2, 0xC3, 38, 0x37, 1, 0x65]);
        // Another cause carries none (byte-stable).
        let plain = build_establishment_reject(5, 2, gsm_cause::REQUEST_REJECTED_UNSPECIFIED);
        assert_eq!(plain, vec![0x2E, 5, 2, 0xC3, 31]);
    }

    /// smfd-08: an SSC-mode-related reject carries the Allowed SSC mode IE
    /// (type-1, IEI nibble 0xF) with the allowed-mode bitmap.
    #[test]
    fn reject_ssc_mode_carries_allowed_ssc_mode_ie() {
        // Allow SSC mode 1 only (bitmap 0b001).
        let msg = build_establishment_reject_ext(
            5,
            2,
            gsm_cause::REQUEST_REJECTED_UNSPECIFIED,
            Some(0b001),
            RejectTo::default(),
        );
        let last = *msg.last().unwrap();
        assert_eq!(last >> 4, 0x0F); // IEI nibble
        assert_eq!(last & 0x07, 0b001); // SSC mode 1 allowed
    }

    #[test]
    fn ambr_component_unit_selection() {
        assert_eq!(encode_ambr_component(100_000_000), (0x06, 100)); // 100 Mbps
        assert_eq!(encode_ambr_component(64_000), (0x01, 64)); // 64 Kbps
        assert_eq!(encode_ambr_component(2_000_000_000), (0x0B, 2)); // 2 Gbps
    }

    // ------------------------- bitrate / decision -----------------------

    #[test]
    fn bitrate_parsing() {
        assert_eq!(parse_bitrate("100 Mbps"), Some(100_000_000));
        assert_eq!(parse_bitrate("1 Gbps"), Some(1_000_000_000));
        assert_eq!(parse_bitrate("500 Kbps"), Some(500_000));
        assert_eq!(parse_bitrate("42 bps"), Some(42));
        assert_eq!(parse_bitrate("bogus"), None);
    }

    #[test]
    fn decision_parsing_with_chg_and_tc_decs() {
        let body = serde_json::json!({
            "sessRules": {
                "SessRule-1": {
                    "authSessAmbr": { "uplink": "50 Mbps", "downlink": "150 Mbps" },
                    "authDefQos": { "5qi": 7, "arp": { "priorityLevel": 3 } }
                }
            },
            "qosDecs": {
                "Q1": { "qosDecId": "Q1", "5qi": 5, "gbrUl": "1 Mbps", "gbrDl": "2 Mbps" }
            },
            "traffContDecs": {
                "T1": { "tcId": "T1", "flowStatus": "DISABLED" }
            },
            "chgDecs": {
                "C1": { "chgId": "C1", "ratingGroup": 1 }
            },
            "pccRules": {
                "rule-1": {
                    "pccRuleId": "rule-1",
                    "precedence": 10,
                    "flowInfos": [ { "flowDescription": "permit out ip from any to assigned" } ],
                    "refQosData": ["Q1"],
                    "refTcData": ["T1"],
                    "refChgData": ["C1"]
                }
            },
            "policyCtrlReqTriggers": ["SE_AMBR_CH"]
        });
        let dec = parse_sm_policy_decision("pid-1", &body);
        assert_eq!(dec.sess_ambr_ul_bps, 50_000_000);
        assert_eq!(dec.sess_ambr_dl_bps, 150_000_000);
        assert_eq!(dec.def_five_qi, 7);
        assert_eq!(dec.arp_priority_level, 3);
        assert!(!dec.is_config_default);
        assert_eq!(dec.pcc_rules.len(), 1);
        let r = &dec.pcc_rules[0];
        assert_eq!(r.five_qi, 5);
        assert_eq!(r.gbr_ul_bps, Some(1_000_000));
        assert_eq!(r.gbr_dl_bps, Some(2_000_000));
        assert!(!r.flow_enabled); // traffContDec DISABLED applied
        assert!(r.has_charging); // chgDec reference resolved
        assert_eq!(dec.pcc_decisions.policy_ctrl_req_triggers, ["SE_AMBR_CH"]);
    }

    #[test]
    fn config_default_is_flagged() {
        let dec = PolicyDecision::config_default();
        assert!(dec.is_config_default);
        assert_eq!(dec.def_five_qi, 9);
        assert_eq!(dec.default_qfi(), 9);
    }

    #[test]
    fn split_host_port_variants() {
        assert_eq!(
            split_host_port("http://1.2.3.4:7777"),
            Some(("1.2.3.4".into(), 7777))
        );
        assert_eq!(split_host_port("https://pcf"), Some(("pcf".into(), 443)));
        assert_eq!(
            split_host_port("http://pcf:80/extra/path"),
            Some(("pcf".into(), 80))
        );
    }

    // --------------- HTTP round-trip against a stub PCF -----------------

    async fn stub_pcf_handler(
        req: nextgcore_sbi::message::SbiRequest,
    ) -> nextgcore_sbi::message::SbiResponse {
        let path = req.header.uri.split('?').next().unwrap_or("");
        let decision = serde_json::json!({
            "sessRules": {
                "SessRule-x": {
                    "authSessAmbr": { "uplink": "20 Mbps", "downlink": "80 Mbps" },
                    "authDefQos": { "5qi": 8, "arp": { "priorityLevel": 6 } }
                }
            },
            "qosDecs": {}, "pccRules": {}, "chgDecs": {}, "traffContDecs": {},
            "policyCtrlReqTriggers": ["SE_AMBR_CH"]
        });
        if path == "/npcf-smpolicycontrol/v1/sm-policies" && req.header.method == "POST" {
            // Reject sessions for PSI 13 to exercise the rejection path
            let body: serde_json::Value = req
                .http
                .content
                .as_deref()
                .and_then(|c| serde_json::from_str(c).ok())
                .unwrap_or_default();
            if body["pduSessionId"].as_u64() == Some(13) {
                return nextgcore_sbi::message::SbiResponse::with_status(403).with_body(
                    serde_json::json!({"cause": "POLICY_REJECTED"}).to_string(),
                    "application/problem+json",
                );
            }
            return nextgcore_sbi::message::SbiResponse::with_status(201)
                .with_header(
                    "Location",
                    "/npcf-smpolicycontrol/v1/sm-policies/stub-pol-1",
                )
                .with_body(decision.to_string(), "application/json");
        }
        if path.ends_with("/update") {
            return nextgcore_sbi::message::SbiResponse::with_status(200)
                .with_body(decision.to_string(), "application/json");
        }
        if path.ends_with("/delete") {
            return nextgcore_sbi::message::SbiResponse::with_status(204);
        }
        nextgcore_sbi::message::SbiResponse::with_status(404)
    }

    /// A loopback port with **nothing listening on it**.
    ///
    /// Both callers assert a bounded-timeout transport error against an absent
    /// peer, so a reservation would defeat them: `bound_listener` keeps the port
    /// bound, which makes it reachable. The stub servers in this module take a
    /// reservation instead (#313); these two deliberately do not.
    fn closed_port() -> u16 {
        // #1316: a port that REFUSES. `test_support::free_port` is free after its probe,
        // so a sibling test's `bind(:0)` could be handed it and the absent peer answered.
        nextgcore_sbi::test_support::refused_port()
    }

    #[tokio::test]
    async fn sm_policy_lifecycle_http_round_trip() {
        // Drives production peer-call code against a loopback PLAINTEXT peer, i.e. a
        // dev-profile deployment (issue #63). Declared rather than inherited.
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let (port_listener, port_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let port = port_addr.port();
        let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let server = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(addr),
            port_listener,
        );
        server
            .start(stub_pcf_handler)
            .await
            .expect("start stub PCF");

        let pcf = PcfEndpoint {
            host: "127.0.0.1".into(),
            port,
            ..Default::default()
        };
        let ctx = SmPolicyCreateContext {
            supi: "imsi-001010000000001",
            psi: 5,
            pdu_session_type: pdu_session_type::IPV4,
            dnn: "internet",
            sst: 1,
            sd: None,
            ue: [10, 45, 0, 2].into(),
            notification_uri:
                "http://127.0.0.1:9/nsmf-callback/v1/1/sm-policy-notify/0123456789abcdef",
            subscribed: None,
            origination_timestamp: None,
            ..Default::default()
        };

        let run = async {
            // Create (success outcome)
            let dec = sm_policy_create(&pcf, &ctx).await.expect("create");
            assert_eq!(dec.sm_policy_id, "stub-pol-1");
            assert_eq!(dec.sess_ambr_dl_bps, 80_000_000);
            assert_eq!(dec.def_five_qi, 8);

            // Update
            let answer = sm_policy_update(
                &SmPolicyAssociation::at(&pcf, "stub-pol-1"),
                &["RES_MO_RE"],
                None,
                None,
            )
            .await
            .expect("update");
            let dec = merge_sm_policy_decision(dec, &answer);
            assert_eq!(dec.sess_ambr_ul_bps, 20_000_000);

            // Delete
            sm_policy_delete(&SmPolicyAssociation::at(&pcf, "stub-pol-1"))
                .await
                .expect("delete");

            // Create (rejection outcome: PSI 13 → 403)
            let rej_ctx = SmPolicyCreateContext { psi: 13, ..ctx };
            match sm_policy_create(&pcf, &rej_ctx).await {
                Err(PolicyError::Rejected { status, .. }) => assert_eq!(status, 403),
                other => panic!("expected Rejected, got {other:?}"),
            }
        };
        tokio::time::timeout(Duration::from_secs(10), run)
            .await
            .expect("round trip timed out");

        server.stop().await.ok();
    }

    /// #310 criterion: the create leg carries `SmPolicyContextData.subsSessAmbr`
    /// (TS 29.512 §5.6.2.3).
    ///
    /// Asserted on the RECORDED REQUEST BODY, not on a log line: the PCF's only input
    /// for the subscribed session-AMBR is this member, so "the SMF supplies it" is a
    /// claim about the wire. Before #310 the body carried no `subsSessAmbr` at all —
    /// #310's own description assumed it did, and it did not.
    ///
    /// Also the half-stated case: TS 29.571 makes both directions `required` in `Ambr`,
    /// so a subscription stating only one is reported as NOTHING rather than as a zero
    /// (a `subsSessAmbr` of "0 bps" would have the PCF bound the authorisation to
    /// nothing and police the subscriber to a standstill).
    /// #980 review: the create forwards `3gpp-Sbi-Origination-Timestamp`
    /// verbatim when the AMF sent a readable one (TS 29.512 §4.2.2.2), so a
    /// re-sent create compares equal at the PCF and reuses its association
    /// (§4.2.7); otherwise no header is sent.
    #[tokio::test]
    async fn the_sm_policy_create_carries_the_origination_timestamp() {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let stamps: std::sync::Arc<std::sync::Mutex<Vec<Option<String>>>> =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let port = addr.port();
        let server = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(
                format!("127.0.0.1:{port}").parse().unwrap(),
            ),
            listener,
        );
        let recorded = stamps.clone();
        server
            .start(move |req: nextgcore_sbi::message::SbiRequest| {
                let recorded = recorded.clone();
                async move {
                    recorded
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push(req.http.get_header(ORIGINATION_TIMESTAMP_HEADER).cloned());
                    nextgcore_sbi::message::SbiResponse::with_status(201)
                        .with_header("Location", "/npcf-smpolicycontrol/v1/sm-policies/p-980")
                        .with_body(
                            serde_json::json!({
                                "sessRules": {}, "pccRules": {}, "qosDecs": {},
                                "chgDecs": {}, "traffContDecs": {},
                            })
                            .to_string(),
                            "application/json",
                        )
                }
            })
            .await
            .expect("start stub PCF");
        let pcf = PcfEndpoint {
            host: "127.0.0.1".into(),
            port,
            ..Default::default()
        };
        let amf_stamp = "Fri, 23 Oct 2026 10:00:00.123 GMT";
        let origination = origination_timestamp_for_create(Some(amf_stamp));
        assert_eq!(
            origination.as_deref(),
            Some(amf_stamp),
            "the AMF's value is forwarded"
        );
        let ctx = SmPolicyCreateContext {
            supi: "imsi-001010000000980",
            psi: 5,
            pdu_session_type: pdu_session_type::IPV4,
            dnn: "internet",
            sst: 1,
            sd: None,
            ue: [10, 45, 0, 98].into(),
            notification_uri: "http://127.0.0.1:9/cb",
            subscribed: None,
            origination_timestamp: origination.as_deref(),
            ..Default::default()
        };
        // The same create twice, as a re-send: the same value both times.
        for _ in 0..2 {
            tokio::time::timeout(Duration::from_secs(8), sm_policy_create(&pcf, &ctx))
                .await
                .expect("in time")
                .expect("created");
        }
        assert_eq!(
            *stamps.lock().unwrap(),
            vec![Some(amf_stamp.to_string()), Some(amf_stamp.to_string())]
        );

        // No header, or an unreadable one: nothing is forwarded, and the SMF
        // never stamps its own (it is not the originating entity).
        for incoming in [None, Some("yesterday")] {
            assert_eq!(
                origination_timestamp_for_create(incoming),
                None,
                "{incoming:?}"
            );
        }
        let bare = SmPolicyCreateContext {
            origination_timestamp: None,
            ..ctx
        };
        tokio::time::timeout(Duration::from_secs(8), sm_policy_create(&pcf, &bare))
            .await
            .expect("in time")
            .expect("created");
        assert_eq!(stamps.lock().unwrap().last(), Some(&None), "no header sent");
    }

    #[tokio::test]
    async fn the_sm_policy_create_body_carries_the_subscribed_session_ambr() {
        // #2208: `suppFeat` reads `smf.qos_monitoring.pcc`, guarded by this lock.
        let _q = crate::qos_mon::TEST_LOCK.lock().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let bodies: std::sync::Arc<std::sync::Mutex<Vec<serde_json::Value>>> =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let port = addr.port();
        let server = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(
                format!("127.0.0.1:{port}").parse().unwrap(),
            ),
            listener,
        );
        let recorded = bodies.clone();
        server
            .start(move |req: nextgcore_sbi::message::SbiRequest| {
                let recorded = recorded.clone();
                async move {
                    if let Some(b) = req
                        .http
                        .content
                        .as_deref()
                        .and_then(|c| serde_json::from_str::<serde_json::Value>(c).ok())
                    {
                        recorded.lock().unwrap_or_else(|e| e.into_inner()).push(b);
                    }
                    nextgcore_sbi::message::SbiResponse::with_status(201)
                        .with_header("Location", "/npcf-smpolicycontrol/v1/sm-policies/p-310")
                        .with_body(
                            serde_json::json!({
                                "sessRules": {}, "pccRules": {}, "qosDecs": {},
                                "chgDecs": {}, "traffContDecs": {},
                            })
                            .to_string(),
                            "application/json",
                        )
                }
            })
            .await
            .expect("start stub PCF");
        let pcf = PcfEndpoint {
            host: "127.0.0.1".into(),
            port,
            ..Default::default()
        };

        // Both directions stated: the member is present, in TS 29.571 BitRate form.
        let both = crate::udm::SubscribedSmData {
            sess_ambr_ul_bps: Some(40_000_000),
            sess_ambr_dl_bps: Some(80_000_000),
            ..Default::default()
        };
        let base = SmPolicyCreateContext {
            supi: "imsi-001010000000310",
            psi: 1,
            pdu_session_type: pdu_session_type::IPV4,
            dnn: "internet",
            sst: 1,
            sd: Some("010203"),
            ue: [10, 45, 0, 4].into(),
            notification_uri: "http://127.0.0.1:9/cb",
            subscribed: Some(&both),
            origination_timestamp: None,
            ..Default::default()
        };
        let run = async {
            sm_policy_create(&pcf, &base).await.expect("create");
            let body = bodies.lock().unwrap_or_else(|e| e.into_inner())[0].clone();
            assert_eq!(
                body["subsSessAmbr"]["uplink"], "40 Mbps",
                "the create must carry the subscribed session-AMBR: it is the PCF's ONLY \
                 input for it (TS 29.519 §5.6.2 gives the UDR's policy data no \
                 session-AMBR), and body was {body}"
            );
            assert_eq!(body["subsSessAmbr"]["downlink"], "80 Mbps");
            // #1398: the SMF offers PCSCF-Restoration-Enhancement (feature 9), so a
            // PCF can ask it to restore a P-CSCF (TS 29.512 §4.2.3.18).
            // #2208 review M1: byte for byte what it was before, by default.
            assert_eq!(body["suppFeat"], "4000110", "body was {body}");
            // #4016
            let smf =
                nextgcore_sbi::nf_instance_id::nf_instance_id(nextgcore_sbi::types::NfType::Smf);
            assert_eq!(body["smfId"], smf, "body was {body}");

            // Only one direction stated: nothing is reported, because `Ambr` cannot
            // express half a pair and a defaulted zero would bound the subscriber to
            // nothing.
            let half = crate::udm::SubscribedSmData {
                sess_ambr_ul_bps: Some(40_000_000),
                sess_ambr_dl_bps: None,
                ..Default::default()
            };
            bodies.lock().unwrap_or_else(|e| e.into_inner()).clear();
            sm_policy_create(
                &pcf,
                &SmPolicyCreateContext {
                    subscribed: Some(&half),
                    ..base
                },
            )
            .await
            .expect("create");
            let body = bodies.lock().unwrap_or_else(|e| e.into_inner())[0].clone();
            assert!(
                body.get("subsSessAmbr").is_none(),
                "a half-stated subscription must report NO bound rather than a zeroed \
                 one, got {body}"
            );

            // No UDM leg at all: the pre-#310 body, now the documented fallback.
            bodies.lock().unwrap_or_else(|e| e.into_inner()).clear();
            sm_policy_create(
                &pcf,
                &SmPolicyCreateContext {
                    subscribed: None,
                    ..base
                },
            )
            .await
            .expect("create");
            assert!(bodies.lock().unwrap_or_else(|e| e.into_inner())[0]
                .get("subsSessAmbr")
                .is_none());

            // And the update leg carries it beside the reported trigger (TS 29.512
            // §5.6.2.5): reporting SE_AMBR_CH without the value tells the PCF that a
            // datum it cannot read changed, and nothing more.
            bodies.lock().unwrap_or_else(|e| e.into_inner()).clear();
            let _ = sm_policy_update(
                &SmPolicyAssociation::at(&pcf, "p-310"),
                &["SE_AMBR_CH"],
                None,
                Some(&both),
            )
            .await;
            let body = bodies.lock().unwrap_or_else(|e| e.into_inner())[0].clone();
            assert_eq!(body["repPolicyCtrlReqTriggers"][0], "SE_AMBR_CH");
            assert_eq!(body["subsSessAmbr"]["uplink"], "40 Mbps");
            assert_eq!(body["subsSessAmbr"]["downlink"], "80 Mbps");
        };
        tokio::time::timeout(Duration::from_secs(10), run)
            .await
            .expect("round trip timed out");
        server.stop().await.ok();
    }

    /// `format_bitrate` is the inverse of `parse_bitrate` for every unit, so a value
    /// that round-trips through the PCF comes back as the same integer (#310).
    #[test]
    fn bitrate_formatting_round_trips() {
        for bps in [
            42u64,
            64_000,
            500_000,
            40_000_000,
            100_000_000,
            2_000_000_000,
        ] {
            let s = format_bitrate(bps);
            assert_eq!(parse_bitrate(&s), Some(bps), "{bps} formatted as {s:?}");
        }
        assert_eq!(format_bitrate(1_500_000), "1500 Kbps");
        assert_eq!(parse_bitrate("1500 Kbps"), Some(1_500_000));
    }

    #[tokio::test]
    async fn sm_policy_create_transport_failure() {
        // Nothing listens on this port — bounded-timeout transport error
        let pcf = PcfEndpoint {
            host: "127.0.0.1".into(),
            port: closed_port(),
            ..Default::default()
        };
        let ctx = SmPolicyCreateContext {
            supi: "imsi-001010000000001",
            psi: 1,
            pdu_session_type: pdu_session_type::IPV4,
            dnn: "internet",
            sst: 1,
            sd: None,
            ue: [10, 45, 0, 3].into(),
            notification_uri: "http://127.0.0.1:9/cb",
            subscribed: None,
            origination_timestamp: None,
            ..Default::default()
        };
        let res = tokio::time::timeout(Duration::from_secs(8), sm_policy_create(&pcf, &ctx))
            .await
            .expect("bounded");
        assert!(matches!(res, Err(PolicyError::Unreachable(_))));
    }

    // ------------------- Nnsacf_NSAC PDU-session admission ----------------

    /// Stub NSACF: validates the nested PduACRequestData shape (TS 29.536) on the
    /// conformant /slices/pdus resource, then admits (204) unless
    /// `pduSessionId == 99` (the over-limit marker), in which case it returns a
    /// 403 ProblemDetails (total failure).
    async fn stub_nsacf_handler(
        req: nextgcore_sbi::message::SbiRequest,
    ) -> nextgcore_sbi::message::SbiResponse {
        let path = req.header.uri.split('?').next().unwrap_or("").to_string();
        if !path.ends_with("/nnsacf-nsac/v1/slices/pdus") {
            return nextgcore_sbi::message::SbiResponse::with_status(404);
        }
        let body: serde_json::Value = req
            .http
            .content
            .as_deref()
            .and_then(|c| serde_json::from_str(c).ok())
            .unwrap_or(serde_json::Value::Null);
        // Conformant nested shape: nfId + pduACRequestInfo[].{supi,anType,
        // pduSessionId,acuOperationList[].{updateFlag,snssai}}.
        assert!(body["nfId"].is_string(), "request must carry nfId");
        let info = &body["pduACRequestInfo"][0];
        assert!(info["supi"].is_string(), "pduACRequestInfo carries supi");
        assert!(info["anType"].is_string(), "anType present");
        let psi = info["pduSessionId"].as_u64().unwrap_or(0);
        let op = &info["acuOperationList"][0];
        assert!(
            op["updateFlag"] == "INCREASE" || op["updateFlag"] == "DECREASE",
            "updateFlag must be INCREASE/DECREASE"
        );
        assert_eq!(op["snssai"]["sst"], 1, "op carries snssai");

        if psi == 98 {
            // #1766: what the NSACF's OAuth2 gate answers for a token whose scope
            // lacks nnsacf-nsac.
            nextgcore_sbi::message::SbiResponse::with_status(403)
                .with_body(r#"{"status":403}"#, "application/problem+json")
                .with_header(
                    "WWW-Authenticate",
                    r#"Bearer realm="5gc-sbi", error="insufficient_scope", scope="nnsacf-nsac""#,
                )
        } else if psi == 99 {
            nextgcore_sbi::message::SbiResponse::with_status(403).with_body(
                serde_json::json!({"status": 403, "cause": "ALL_SLICE_FAILED"}).to_string(),
                "application/problem+json",
            )
        } else {
            nextgcore_sbi::message::SbiResponse::with_status(204)
        }
    }

    #[tokio::test]
    async fn nsac_pdu_session_admit_admitted_and_rejected() {
        // Drives production peer-call code against a loopback PLAINTEXT peer, i.e. a
        // dev-profile deployment (issue #63). Declared rather than inherited.
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let (port_listener, port_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let port = port_addr.port();
        let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let server = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(addr),
            port_listener,
        );
        server
            .start(stub_nsacf_handler)
            .await
            .expect("start stub NSACF");

        let nsacf = NsacfEndpoint {
            host: "127.0.0.1".into(),
            port,
        };

        let run = async {
            // Within quota -> Admitted
            let res = nsac_pdu_session_admit(&nsacf, "smf-1", "imsi-1", 5, 1, None, None).await;
            assert_eq!(res, NsacAdmission::Admitted);

            // Over-limit marker (psi 99) -> Rejected (NSACF 403 total failure)
            let res = nsac_pdu_session_admit(&nsacf, "smf-1", "imsi-2", 99, 1, None, None).await;
            assert_eq!(res, NsacAdmission::Rejected);

            // #1766: a 403 from the NSACF's OAuth2 gate (psi 98) is not a quota
            // decision: Unavailable, not Rejected.
            let res = nsac_pdu_session_admit(&nsacf, "smf-1", "imsi-3", 98, 1, None, None).await;
            assert_eq!(res, NsacAdmission::Unavailable);

            // DECREASE release is best-effort and must not panic
            nsac_pdu_session_release(&nsacf, "smf-1", "imsi-1", 5, 1, None, None).await;
        };
        tokio::time::timeout(Duration::from_secs(10), run)
            .await
            .expect("round trip timed out");

        server.stop().await.ok();
    }

    #[tokio::test]
    async fn nsac_pdu_session_admit_unavailable_on_transport_error() {
        // Nothing listening -> Unavailable (fail-open at the call site)
        let nsacf = NsacfEndpoint {
            host: "127.0.0.1".into(),
            port: closed_port(),
        };
        let res = tokio::time::timeout(
            Duration::from_secs(8),
            nsac_pdu_session_admit(&nsacf, "smf-1", "imsi-1", 5, 1, None, None),
        )
        .await
        .expect("bounded");
        assert_eq!(res, NsacAdmission::Unavailable);
    }

    #[test]
    fn nsac_reject_uses_slice_specific_5gsm_cause() {
        // TS 24.501 §9.11.4.2 cause #69 (insufficient resources for specific slice).
        assert_eq!(gsm_cause::INSUFFICIENT_RESOURCES_FOR_SPECIFIC_SLICE, 69);
    }

    /// Wave-6 H8 Phase A: OAuth2 consumer enforcement is OFF by default, so the
    /// PCF/NSACF outbound clients built by `PcfEndpoint::client`/
    /// `NsacfEndpoint::client` attach NO Bearer token — the matched-sim default
    /// path is byte-unchanged. The token attach is opt-in via
    /// `smf.sbi.oauth2.require` (TS 33.501 §13.4.1). Flipping this invariant
    /// (installing an OAUTH2_CLIENT unconditionally) fails this test.
    #[test]
    fn oauth2_consumer_disabled_by_default() {
        assert!(
            crate::oauth2_client().is_none(),
            "OAuth2 must be off by default so attach_oauth2 is a no-op"
        );
        // attach_oauth2 is a pure pass-through when enforcement is off.
        let ep = PcfEndpoint {
            host: "127.0.0.1".to_string(),
            port: 7777,
            ..Default::default()
        };
        let _ = ep.client();
    }
    // ------------------------------------------------------------------
    // TSC containers in an SmPolicyDecision (#321)
    // ------------------------------------------------------------------

    /// The SMF half of criterion 5: the containers the PCF authorised are parsed out
    /// of the decision and base64-DECODED, so what reaches N4 is the octet string the
    /// TSN AF built.
    #[test]
    fn test_tsc_containers_parsed_and_base64_decoded_from_a_decision() {
        // "umic" / "dstt" / "nwtt" in base64.
        let json = serde_json::json!({
            "tsnBridgeManCont": { "bridgeManCont": "dW1pYw==" },
            "tsnPortManContDstt": { "portManCont": "ZHN0dA==", "portNum": 1 },
            "tsnPortManContNwtts": [
                { "portManCont": "bnd0dA==", "portNum": 7 },
                { "portManCont": "bnd0dA==", "portNum": 8 }
            ],
        });
        let dec = parse_sm_policy_decision("pol-1", &json);

        assert_eq!(
            dec.tsc.bridge_man_cont.as_deref(),
            Some(&b"umic"[..]),
            "the UMIC must arrive as raw octets: N4 carries an octet string, not base64"
        );
        assert_eq!(
            dec.tsc.port_man_cont_dstt,
            Some((b"dstt".to_vec(), 1)),
            "the DS-TT container keeps its port number even though it is not sent over N4"
        );
        assert_eq!(dec.tsc.port_man_cont_nwtts.len(), 2);
        assert_eq!(dec.tsc.port_man_cont_nwtts[0], (b"nwtt".to_vec(), 7));
        assert_eq!(dec.tsc.port_man_cont_nwtts[1], (b"nwtt".to_vec(), 8));
        assert!(!dec.tsc.is_empty());
    }

    /// A decision with no TSC members yields no TSC configuration, so the ordinary
    /// PCF path is unchanged.
    #[test]
    fn test_decision_without_tsc_members_authorises_no_tsc() {
        let json = serde_json::json!({ "sessRules": {} });
        let dec = parse_sm_policy_decision("pol-2", &json);
        assert!(dec.tsc.is_empty());
        assert!(dec.tsc.to_n4_ies().is_empty());
    }

    /// A container that is not valid base64 is DROPPED, not passed through.
    ///
    /// The N4 IE is an octet string, so any bytes would encode and the UPF would
    /// then apply — or reject — configuration the PCF never sent. Dropping makes the
    /// gap attributable to the PCF.
    #[test]
    fn test_malformed_base64_container_is_dropped() {
        let json = serde_json::json!({
            "tsnBridgeManCont": { "bridgeManCont": "not!valid!base64!" },
            "tsnPortManContNwtts": [{ "portManCont": "bnd0dA==", "portNum": 7 }],
        });
        let dec = parse_sm_policy_decision("pol-3", &json);
        assert!(
            dec.tsc.bridge_man_cont.is_none(),
            "a malformed UMIC must not become a container of garbage bytes"
        );
        assert_eq!(
            dec.tsc.port_man_cont_nwtts.len(),
            1,
            "and the well-formed siblings in the same decision must survive it"
        );
    }

    /// A `PortManagementContainer` missing `portNum` is dropped rather than
    /// defaulted to 0 — which is the port number the TSCTSF's own derivation
    /// reserves for the NW-TT side, so a default would silently name a real port.
    #[test]
    fn test_port_container_without_port_num_is_dropped() {
        let json = serde_json::json!({
            "tsnPortManContNwtts": [
                { "portManCont": "bnd0dA==" },
                { "portManCont": "bnd0dA==", "portNum": 7 }
            ],
        });
        let dec = parse_sm_policy_decision("pol-4", &json);
        assert_eq!(dec.tsc.port_man_cont_nwtts, vec![(b"nwtt".to_vec(), 7)]);
    }

    /// `to_n4_ies` produces one IE per NW-TT port plus one for the UMIC, and
    /// deliberately omits the DS-TT container.
    ///
    /// TS 29.244 §7.5.4.18 gives the TSC Management Information IE an NW-TT Port
    /// Number and no DS-TT one: the device-side port's configuration travels to the
    /// DS-TT over NAS, not over N4. Sending it here would attribute device-side
    /// configuration to a network-side port.
    #[test]
    fn test_to_n4_ies_omits_the_dstt_container() {
        let tsc = TscContainers {
            bridge_man_cont: Some(b"umic".to_vec()),
            port_man_cont_dstt: Some((b"dstt".to_vec(), 1)),
            port_man_cont_nwtts: vec![(b"nwtt".to_vec(), 7)],
        };
        let ies = tsc.to_n4_ies();
        assert_eq!(ies.len(), 2, "one NW-TT PMIC and one UMIC");
        assert!(
            !ies.iter()
                .any(|ie| ie.port_management_container.as_deref() == Some(&b"dstt"[..])),
            "the DS-TT container must NOT go over N4"
        );
        assert!(
            ies.iter().all(|ie| ie.conditional_holds()),
            "every emitted IE must satisfy the NW-TT-port conditional"
        );
    }

    /// #2208: the QoS monitoring members of a decision, as the delta they are (TS
    /// 29.512 §4.2.6.1): an entry added, modified or `null`; `qosMonDecs: null`;
    /// each PCC rule's `refQosMon` (present, `null`, absent) and a removed rule;
    /// the QOS_MONITORING trigger; and PacketDelayFailureReport from `suppFeat`.
    #[test]
    fn the_qos_monitoring_members_are_read_as_a_delta_2208() {
        let d = parse_qos_mon_delta(&serde_json::json!({
            "qosMonDecs": { "qm1": { "repPeriod": 3 }, "qm2": null },
            "pccRules": {
                "a": { "refQosMon": ["qm1"] },
                "b": { "refQosMon": null },
                "c": { "precedence": 2 },
                "d": null,
            },
            "policyCtrlReqTriggers": ["PLMN_CH", "QOS_MONITORING"],
            "suppFeat": "1000000000000800100",
        }));
        assert_eq!(
            d.decs,
            vec![
                (
                    "qm1".to_string(),
                    Some(serde_json::json!({ "repPeriod": 3 }))
                ),
                ("qm2".to_string(), None),
            ]
        );
        assert!(!d.decs_cleared);
        assert_eq!(
            d.rules,
            vec![
                ("a".to_string(), RuleQosMon::Refs(vec!["qm1".into()])),
                ("b".to_string(), RuleQosMon::RefsRemoved),
                ("c".to_string(), RuleQosMon::Unchanged),
                ("d".to_string(), RuleQosMon::Removed),
            ]
        );
        assert_eq!(d.qos_monitoring_trigger, Some(true));
        assert_eq!(d.packet_delay_failure_report, Some(true));
        let d = parse_qos_mon_delta(&serde_json::json!({
            "qosMonDecs": null, "policyCtrlReqTriggers": [], "suppFeat": "800100",
        }));
        assert!(d.decs_cleared);
        assert_eq!(d.qos_monitoring_trigger, Some(false));
        assert_eq!(d.packet_delay_failure_report, Some(false));
        assert!(parse_qos_mon_delta(&serde_json::json!({ "sessRules": {} })).is_empty());
        // The merge path carries it too.
        let dec = parse_sm_policy_decision("p", &serde_json::json!({ "qosMonDecs": { "q": {} } }));
        assert_eq!(dec.qos_mon.decs.len(), 1);
    }

    /// TS 29.571 §5.2.2: feature n is bit (n-1) of the hex string, the last
    /// character holding features 1-4. Pinned against TS 29.512 Table 5.8-1: 5
    /// UMC, 9 PCSCF-Restoration-Enhancement, 24 QosMonitoring, 27 DN-Authorization, 73
    /// PacketDelayFailureReport.
    #[test]
    fn supported_features_are_read_by_bit_2208() {
        let ours = SMF_SM_POLICY_SUPPORTED_FEATURES_QOS_MON;
        let set: Vec<u32> = (1..=80).filter(|n| supports_feature(ours, *n)).collect();
        assert_eq!(set, vec![5, 9, 24, 27, FEATURE_PACKET_DELAY_FAILURE_REPORT]);
        let default: Vec<u32> = (1..=80)
            .filter(|n| supports_feature(SMF_SM_POLICY_SUPPORTED_FEATURES, *n))
            .collect();
        assert_eq!(
            default,
            vec![5, 9, 27],
            "the default offers no QoS monitoring"
        );
        assert_eq!(FEATURE_QOS_MONITORING, 24);
        assert_eq!(FEATURE_PACKET_DELAY_FAILURE_REPORT, 73);
        assert!(supports_feature("1", 1) && !supports_feature("1", 2));
        assert!(supports_feature("8", 4) && supports_feature("10", 5));
        assert!(
            !supports_feature("", 1) && !supports_feature("zz", 1) && !supports_feature("1", 0)
        );
    }

    /// #1387: `merge_sm_policy_decision` keeps every value the notify omits, attribute
    /// by attribute (TS 29.512 §4.2.6.1, §4.2.6.3.1), where `parse_sm_policy_decision`
    /// -- the first decision of a session -- takes the config default for it.
    #[test]
    fn a_notify_decision_is_merged_onto_the_current_one_1387() {
        let current = PolicyDecision {
            sm_policy_id: "pol".into(),
            sess_ambr_ul_bps: 30_000_000,
            sess_ambr_dl_bps: 70_000_000,
            def_five_qi: 6,
            arp_priority_level: 4,
            ..PolicyDecision::config_default()
        };
        let enforced = |d: &PolicyDecision| {
            (
                d.sess_ambr_ul_bps,
                d.sess_ambr_dl_bps,
                d.def_five_qi,
                d.arp_priority_level,
            )
        };

        // Nothing session-level in the notify.
        let pcc_only = serde_json::json!({ "pccRules": { "r": { "precedence": 1 } } });
        assert_eq!(
            enforced(&merge_sm_policy_decision(current.clone(), &pcc_only)),
            (30_000_000, 70_000_000, 6, 4)
        );
        assert_eq!(
            enforced(&parse_sm_policy_decision("pol", &pcc_only)),
            (100_000_000, 100_000_000, 9, 8),
            "control: the first-decision parser does take the config default"
        );

        // One direction of the AMBR, the 5QI without an ARP.
        let partial = serde_json::json!({ "sessRules": { "s": {
            "authSessAmbr": { "downlink": "90 Mbps" },
            "authDefQos": { "5qi": 8 },
        }}});
        assert_eq!(
            enforced(&merge_sm_policy_decision(current.clone(), &partial)),
            (30_000_000, 90_000_000, 8, 4)
        );

        // A removal is not a rule; with a replacement, the replacement is applied.
        let removed = serde_json::json!({ "sessRules": { "s": null } });
        assert_eq!(
            enforced(&merge_sm_policy_decision(current.clone(), &removed)),
            (30_000_000, 70_000_000, 6, 4)
        );
        let replaced = serde_json::json!({ "sessRules": {
            "a-old": null,
            "b-new": { "authSessAmbr": { "uplink": "1 Mbps", "downlink": "2 Mbps" } },
        }});
        assert_eq!(
            enforced(&merge_sm_policy_decision(current, &replaced)),
            (1_000_000, 2_000_000, 6, 4)
        );
    }

    // ---- #2313: the pccRules delta is merged by id ----

    /// A PCC rule shaped as pcfd's `AfPccRule::to_json` writes one (#2313).
    fn af_rule_2313(id: &str, precedence: u32, desc: &str, qos_id: &str) -> serde_json::Value {
        serde_json::json!({
            "pccRuleId": id,
            "precedence": precedence,
            "flowInfos": [{
                "flowDescription": desc,
                "flowDirection": "DOWNLINK",
                "packFiltId": format!("pf-{id}-0-0"),
            }],
            "refQosData": [qos_id],
            "flowStatus": "ENABLED",
        })
    }

    /// The QosData pcfd's `QosData::to_json` writes for it.
    fn af_qos_2313(qos_id: &str, maxbr_dl: &str) -> serde_json::Value {
        serde_json::json!({ "qosId": qos_id, "5qi": 9, "maxbrUl": "1 Mbps", "maxbrDl": maxbr_dl })
    }

    /// A create answer carrying rules A (precedence 101) and B (102), 10 and 20 Mbps.
    fn created_2313() -> PolicyDecision {
        parse_sm_policy_decision(
            "pol-2313",
            &serde_json::json!({
                "pccRules": {
                    "A": af_rule_2313("A", 101, "permit out ip from 10.45.0.1 to assigned", "qA"),
                    "B": af_rule_2313("B", 102, "permit out ip from 10.45.0.2 to assigned", "qB"),
                },
                "qosDecs": {
                    "qA": af_qos_2313("qA", "10 Mbps"),
                    "qB": af_qos_2313("qB", "20 Mbps"),
                },
            }),
        )
    }

    fn ids_2313(d: &PolicyDecision) -> Vec<&str> {
        d.pcc_rules.iter().map(|r| r.id.as_str()).collect()
    }

    fn rule_2313<'a>(d: &'a PolicyDecision, id: &str) -> &'a PccRule {
        d.pcc_rules
            .iter()
            .find(|r| r.id == id)
            .unwrap_or_else(|| panic!("rule {id} in {:?}", ids_2313(d)))
    }

    /// #2313: a `null` entry removes the rule (TS 29.512 §4.2.6.1, §4.2.6.2.1: "for
    /// deactivating or removing a PCC rule, the map entry value shall be set to
    /// NULL").
    ///
    /// REVERT-VERIFIED: with `continue` for a null entry again, `left: ["A", "B"]`.
    #[test]
    fn a_null_pcc_rule_entry_removes_the_rule_2313() {
        let dec = created_2313();
        assert_eq!(ids_2313(&dec), ["A", "B"]);
        let dec = merge_sm_policy_decision(
            dec,
            &serde_json::json!({ "pccRules": { "A": null }, "qosDecs": { "qA": null } }),
        );
        assert_eq!(ids_2313(&dec), ["B"], "the removed rule is gone");
        assert!(!dec.pcc_decisions.qos_decs.contains_key("qA"));
        // `pccRules: null` (the attribute is nullable): every rule goes.
        let dec = merge_sm_policy_decision(dec, &serde_json::json!({ "pccRules": null }));
        assert!(dec.pcc_rules.is_empty(), "{:?}", ids_2313(&dec));
    }

    /// #2313: an existing id modifies its rule, once, and what the modification
    /// leaves out keeps its value (TS 29.512 §4.2.6.1 bullets 1-6); a modified QoS
    /// decision changes the rule that references it although the rule is not
    /// restated.
    ///
    /// REVERT-VERIFIED: with each entry of the decision pushed again (the code before
    /// #2313), "no duplicate of A" fails `left: ["A", "B", "A"]`; with a whole-entry
    /// replace in place of the merge patch, `A` loses its flow description.
    #[test]
    fn a_modified_pcc_rule_is_held_once_and_keeps_what_it_omits_2313() {
        let dec = merge_sm_policy_decision(
            created_2313(),
            &serde_json::json!({ "pccRules": { "A": { "pccRuleId": "A", "precedence": 90 } } }),
        );
        assert_eq!(ids_2313(&dec), ["A", "B"], "no duplicate of A");
        let a = rule_2313(&dec, "A");
        assert_eq!(a.precedence, 90, "the modified attribute");
        assert_eq!(
            a.flow_descriptions,
            ["permit out ip from 10.45.0.1 to assigned"],
            "flowInfos, not restated, remain"
        );
        assert_eq!(
            a.mbr_dl_bps,
            Some(10_000_000),
            "refQosData, not restated, remains"
        );

        // Only the QoS decision changes: the rule it is referenced from follows.
        let dec = merge_sm_policy_decision(
            dec,
            &serde_json::json!({ "qosDecs": { "qA": { "qosId": "qA", "maxbrDl": "5 Mbps" } } }),
        );
        let a = rule_2313(&dec, "A");
        assert_eq!(
            (a.mbr_ul_bps, a.mbr_dl_bps),
            (Some(1_000_000), Some(5_000_000))
        );
        assert_eq!(
            a.five_qi, 9,
            "the QoS decision's 5QI, not restated, remains"
        );

        // A restated array replaces the old one whole (bullet 3).
        let dec = merge_sm_policy_decision(
            dec,
            &serde_json::json!({ "pccRules": { "A": { "flowInfos": [
                { "flowDescription": "permit out 17 from 10.45.0.9 to assigned" },
            ]}}}),
        );
        assert_eq!(
            rule_2313(&dec, "A").flow_descriptions,
            ["permit out 17 from 10.45.0.9 to assigned"]
        );
        assert_eq!(dec.pcc_rules.len(), 2);
    }

    /// #2313, the issue's addendum: a new id is inserted, and a rule a later
    /// decision omits stays in force ("for an unmodified entry of the map, no entry
    /// needs to be provided"): notify 1 installs A and B, notify 2 modifies only A,
    /// and B remains; a notify with no `pccRules` at all keeps both.
    ///
    /// REVERT-VERIFIED: with the merge starting from no PCC rule again (as
    /// `enforced_policy_decision` did), "new ids inserted" fails `left: ["A", "B"]`:
    /// the create's rule `D`, which notify 1 omits, is forgotten.
    #[test]
    fn a_new_rule_is_inserted_and_an_omitted_one_stays_2313() {
        let created = parse_sm_policy_decision(
            "pol-2313",
            &serde_json::json!({
                "pccRules": { "D": af_rule_2313("D", 255, "permit out ip from any to assigned", "qD") },
                "qosDecs": { "qD": { "qosId": "qD", "5qi": 9 } },
            }),
        );
        let n1 = merge_sm_policy_decision(
            created,
            &serde_json::json!({
                "pccRules": {
                    "A": af_rule_2313("A", 101, "permit out ip from 10.45.0.1 to assigned", "qA"),
                    "B": af_rule_2313("B", 102, "permit out ip from 10.45.0.2 to assigned", "qB"),
                },
                "qosDecs": {
                    "qA": af_qos_2313("qA", "10 Mbps"),
                    "qB": af_qos_2313("qB", "20 Mbps"),
                },
            }),
        );
        assert_eq!(ids_2313(&n1), ["A", "B", "D"], "new ids inserted");
        let n2 = merge_sm_policy_decision(
            n1,
            &serde_json::json!({ "pccRules": { "A": { "precedence": 99 } } }),
        );
        assert_eq!(ids_2313(&n2), ["A", "B", "D"]);
        assert_eq!(
            rule_2313(&n2, "B").mbr_dl_bps,
            Some(20_000_000),
            "B as it was"
        );
        let n3 = merge_sm_policy_decision(
            n2,
            &serde_json::json!({ "sessRules": { "s": { "authSessAmbr": {
                "uplink": "50 Mbps", "downlink": "60 Mbps" } } } }),
        );
        assert_eq!(
            ids_2313(&n3),
            ["A", "B", "D"],
            "a sessRules-only notify keeps them"
        );
        assert_eq!(rule_2313(&n3, "A").precedence, 99);
    }

    /// #2313: the rule set does not depend on the order the decisions list their
    /// entries in, nor on the order two independent deltas arrive in.
    ///
    /// REVERT-VERIFIED: without the sort by id the first assertion fails (`left:
    /// [A, B]`, `right: [B, A]`): this build's `serde_json::Map` keeps insertion
    /// order (`preserve_order` is on through the dependency graph).
    #[test]
    fn the_merged_rule_set_does_not_depend_on_order_2313() {
        let one = r#"{"pccRules":{"A":{"precedence":1,"refQosData":["q"]},"B":{"precedence":2}},
                      "qosDecs":{"q":{"qosId":"q","5qi":7,"maxbrDl":"3 Mbps"}}}"#;
        let other = r#"{"qosDecs":{"q":{"maxbrDl":"3 Mbps","5qi":7,"qosId":"q"}},
                        "pccRules":{"B":{"precedence":2},"A":{"refQosData":["q"],"precedence":1}}}"#;
        let parse = |s: &str| {
            parse_sm_policy_decision("p", &serde_json::from_str(s).expect("json")).pcc_rules
        };
        let ordered = |rules: Vec<PccRule>| {
            rules
                .into_iter()
                .map(|r| (r.id, r.precedence, r.five_qi, r.mbr_dl_bps))
                .collect::<Vec<_>>()
        };
        assert_eq!(ordered(parse(one)), ordered(parse(other)));

        let d1 = serde_json::json!({ "pccRules": { "A": null, "C": { "precedence": 3 } } });
        let d2 = serde_json::json!({ "pccRules": { "B": { "precedence": 20 } } });
        let base = || parse_sm_policy_decision("p", &serde_json::from_str(one).expect("json"));
        let ab = merge_sm_policy_decision(merge_sm_policy_decision(base(), &d1), &d2);
        let ba = merge_sm_policy_decision(merge_sm_policy_decision(base(), &d2), &d1);
        assert_eq!(ordered(ab.pcc_rules.clone()), ordered(ba.pcc_rules));
        assert_eq!(ids_2313(&ab), ["B", "C"]);
    }

    /// #2313: the binding's PCC rules survive the durable snapshot (#191), and a
    /// binding written before #2313 (no `pcc_decisions`) loads with none.
    ///
    /// REVERT-VERIFIED: with the member `#[serde(skip)]`, the round trip loses them.
    #[test]
    fn a_binding_keeps_its_pcc_rules_across_a_snapshot_2313() {
        let mut b = crate::context::PolicyBinding::snapshot_default();
        b.pcc_decisions = created_2313().pcc_decisions;
        let json = serde_json::to_value(&b).expect("serialise");
        let back: crate::context::PolicyBinding =
            serde_json::from_value(json.clone()).expect("deserialise");
        assert_eq!(back.pcc_decisions, b.pcc_decisions);
        assert_eq!(
            back.pcc_decisions
                .rules(9)
                .iter()
                .map(|r| r.id.as_str())
                .collect::<Vec<_>>(),
            ["A", "B"]
        );
        let mut old = json;
        old.as_object_mut().expect("object").remove("pcc_decisions");
        let back: crate::context::PolicyBinding =
            serde_json::from_value(old).expect("a pre-#2313 binding loads");
        assert_eq!(back.pcc_decisions, PccDecisions::default());
    }

    // ---- #2315 review R2: the rules the UPF did not take, and a partial ARP ----

    /// #2315 review R2 m3 (TS 29.512 §4.2.4.15): after a failed modification the
    /// rules the UPF did not take are held as before the decision. Here the decision
    /// lowers A's MBR (qA), adds C (qC), and removes B, and the UPF takes none of it:
    /// A is back at 10 Mbps, C is gone, B stays removed (a removal never fails). D
    /// shares qA with A in the decision and was not in the failure, so qA, the
    /// decision D took, stays: D's decision is not undone by A's failure.
    ///
    /// REVERT-VERIFIED: with the body of `keep_rules_as_before` emptied, "A as it
    /// was" fails (`left: Some(5000000) right: Some(10000000)`).
    #[test]
    fn the_rules_the_upf_did_not_take_are_held_as_before_2315() {
        let before = created_2313().pcc_decisions;
        let decision = serde_json::json!({
            "pccRules": {
                "B": null,
                "C": af_rule_2313("C", 103, "permit out ip from 10.45.0.3 to assigned", "qC"),
            },
            "qosDecs": {
                "qA": af_qos_2313("qA", "5 Mbps"),
                "qC": af_qos_2313("qC", "30 Mbps"),
            },
        });
        let merged = merge_sm_policy_decision(created_2313(), &decision);
        assert_eq!(ids_2313(&merged), ["A", "C"]);
        assert_eq!(rule_2313(&merged, "A").mbr_dl_bps, Some(5_000_000));

        let mut held = merged.pcc_decisions.clone();
        held.keep_rules_as_before(&before, &["C".to_string(), "A".to_string()]);
        let rules = held.rules(9);
        let ids: Vec<&str> = rules.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, ["A"], "C not installed, B removed");
        assert_eq!(rules[0].mbr_dl_bps, Some(10_000_000), "A as it was");
        assert_eq!(held.pcc_rules["A"], before.pcc_rules["A"]);
        assert_eq!(held.qos_decs["qA"], before.qos_decs["qA"]);

        // D took qA's change and is not in the failure: qA stays as decided.
        let mut with_d = merged.pcc_decisions.clone();
        with_d.pcc_rules.insert(
            "D".into(),
            af_rule_2313("D", 104, "permit out ip from 10.45.0.4 to assigned", "qA"),
        );
        with_d.keep_rules_as_before(&before, &["A".to_string()]);
        assert_eq!(with_d.qos_decs["qA"], af_qos_2313("qA", "5 Mbps"));
        assert_eq!(with_d.pcc_rules["A"], before.pcc_rules["A"]);

        // Nothing failed: nothing changes.
        let mut untouched = merged.pcc_decisions.clone();
        untouched.keep_rules_as_before(&before, &[]);
        assert_eq!(untouched, merged.pcc_decisions);
    }

    /// #2315 review R2 m4: a delta naming only `authDefQos.arp.priorityLevel` is a
    /// merge patch onto the ARP held (TS 29.512 §4.2.6.1 bullet 2): the level changes
    /// and the pre-emption members stay. A whole ARP replaces it; `arp: null` removes
    /// it; with none held, a partial ARP gives none (it is not an ARP).
    ///
    /// REVERT-VERIFIED: with `serde_json::from_value(arp.clone())` again, "the
    /// pre-emption members stay" fails (`left: None`).
    #[test]
    fn a_partial_default_arp_in_a_delta_is_merged_onto_the_one_held_2315() {
        let session = |arp: serde_json::Value| serde_json::json!({ "sessRules": { "S": { "authDefQos": { "5qi": 9, "arp": arp } } } });
        let created = parse_sm_policy_decision(
            "pol-2315",
            &session(serde_json::json!({
                "priorityLevel": 8, "preemptCap": "NOT_PREEMPT", "preemptVuln": "PREEMPTABLE",
            })),
        );
        let arp = |level: u8, cap: &str, vuln: &str| Arp {
            priority_level: level,
            preempt_cap: cap.into(),
            preempt_vuln: vuln.into(),
        };
        assert_eq!(created.def_arp, Some(arp(8, "NOT_PREEMPT", "PREEMPTABLE")));

        let dec = merge_sm_policy_decision(
            created.clone(),
            &session(serde_json::json!({ "priorityLevel": 3 })),
        );
        assert_eq!(
            dec.def_arp,
            Some(arp(3, "NOT_PREEMPT", "PREEMPTABLE")),
            "the pre-emption members stay"
        );
        assert_eq!(dec.arp_priority_level, 3);

        let dec = merge_sm_policy_decision(
            dec,
            &session(serde_json::json!({
                "priorityLevel": 2, "preemptCap": "MAY_PREEMPT", "preemptVuln": "NOT_PREEMPTABLE",
            })),
        );
        assert_eq!(dec.def_arp, Some(arp(2, "MAY_PREEMPT", "NOT_PREEMPTABLE")));

        let dec = merge_sm_policy_decision(dec, &session(serde_json::Value::Null));
        assert_eq!(dec.def_arp, None, "removed");

        let fresh = parse_sm_policy_decision(
            "pol-2315",
            &session(serde_json::json!({ "priorityLevel": 3 })),
        );
        assert_eq!(fresh.def_arp, None, "no ARP held to merge onto");
    }
}

/// #1324 review: producer to consumer. A peer profile built with an IPv4, IPv6 or
/// FQDN host (as this codebase's producers build them) resolves to that host.
#[cfg(test)]
mod tests_peer_host_kind_1324 {
    use super::*;
    use nextgcore_sbi::nf_addressing::{dialled_host, sample_search_result, SAMPLE_HOSTS};

    #[test]
    fn a_peer_at_any_host_type_is_resolved() {
        for host in SAMPLE_HOSTS {
            let r = sample_search_result("NSACF", "nnsacf-nsac", host, 7795);
            let ep = nsacf_serving(&r["nfInstances"][0], None, 1, None).expect("an NSACF");
            assert_eq!((ep.host, ep.port), (dialled_host(host), 7795));
        }
    }
}
