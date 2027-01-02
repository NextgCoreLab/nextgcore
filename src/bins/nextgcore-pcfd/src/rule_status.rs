//! #2315: the SMF's PCC rule reports, held per SM policy, and what this PCF does
//! with them.
//!
//! TS 29.512 §4.2.4.15 covers an Npcf_SMPolicyControl_Update's `ruleReports`, and
//! §4.2.3.16 the `PartialSuccessReport` answering an UpdateNotify. The SMF reports
//! each PCC rule it does not enforce, with a `ruleStatus` and a `failureCode`:
//! - a new rule that fails is INACTIVE;
//! - a failed modification leaves the rule ACTIVE, as it was;
//! - an installed rule that can no longer be enforced is INACTIVE.
//!
//! The clause leaves the response to the PCF: "Depending on the value of the
//! "failureCode" attribute, the PCF may decide whether retaining of the old PCC
//! rule, re-installation, modification, removal of the PCC rule or any other action
//! applies". Its NOTE adds that "the PCF does not need request the SMF to remove the
//! inactive PCC rule".
//!
//! This PCF does the same whatever the failureCode.
//! - It does not remove the rule.
//! - It does not send the rule again while nothing the SMF enforces it by has
//!   changed. A decision is a delta (§4.2.6.1), so sending it again asks the SMF
//!   for the same installation or modification it has just refused. The same
//!   holds for a QosData, TrafficControlData or ChargingData that only such rules
//!   refer to: the SMF would apply it to the rule and fail it again.
//! - What the SMF enforces a rule by is the PccRule, the QosData,
//!   TrafficControlData and ChargingData it refers to, and the session rule. The
//!   session rule's authorized default QoS and Session-AMBR decide whether the rule
//!   binds to the default QoS flow (TS 23.503 §6.1.3.2.4) and whether it fits.
//! - Once any of these changes, the rule is sent again (re-installation), with the
//!   decisions it refers to, even in a delta that would not otherwise carry it,
//!   and its record is dropped. The SMF may have dropped an INACTIVE rule (smfd
//!   does), so a delta of its QosData alone would not reinstate it.
//! - A removal (`null`) is always sent. A report of the rule ACTIVE without a
//!   failureCode drops the record.
//!
//! Not covered: `retryAfter` with UE_TEMPORARILY_UNAVAILABLE. It belongs to the
//! UEUnreachable feature, which this PCF does not support.

use std::collections::BTreeMap;

use crate::sbi_path::RuleReport;

/// What the SMF was last sent for the PCC rules of one SM policy, and the rules it
/// reported it does not enforce. On the session it is `#[serde(default)]` for older
/// snapshots, and a rule with no record of being sent is never held back.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct RuleStatus {
    /// Each rule as the SMF holds it after the decisions sent ([`content_after`]).
    #[serde(default)]
    sent: BTreeMap<String, serde_json::Value>,
    /// The session rules, as last sent, with each later delta applied.
    #[serde(default)]
    sess_rules: serde_json::Value,
    #[serde(default)]
    failed: BTreeMap<String, FailedRule>,
}

/// A PCC rule the SMF reported it does not enforce.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct FailedRule {
    pub rule_status: String,
    pub failure_code: Option<String>,
    /// The rule as last sent when the SMF failed it (`content_after`).
    pub sent: serde_json::Value,
    /// The session rules as last sent when the SMF failed it.
    #[serde(default)]
    pub sess_rules: serde_json::Value,
}

impl RuleStatus {
    /// These rules are not to be sent again.
    pub(crate) fn forget(&mut self, ids: &[String]) {
        for id in ids {
            self.sent.remove(id);
            self.failed.remove(id);
        }
    }

    /// Record the SMF's `reports`. A rule this PCF holds no record of sending (one
    /// it never sent, or from a snapshot written before #2315) is not recorded:
    /// there is nothing to hold it against, and the state stays bounded by the rules
    /// sent, whatever ids a report names.
    pub fn record(&mut self, reports: &[RuleReport]) {
        for r in reports {
            for id in &r.pcc_rule_ids {
                let Some(sent) = self.sent.get(id) else {
                    continue;
                };
                if r.rule_status == "ACTIVE" && r.failure_code.is_none() {
                    self.failed.remove(id);
                } else {
                    let failed = FailedRule {
                        rule_status: r.rule_status.clone(),
                        failure_code: r.failure_code.clone(),
                        sent: sent.clone(),
                        sess_rules: self.sess_rules.clone(),
                    };
                    self.failed.insert(id.clone(), failed);
                }
            }
        }
    }

    /// The records of refused rules `self` has and `after`, the state after a
    /// [`hold`](Self::hold), dropped to send the rule again (not to remove it).
    pub fn taken_back(&self, after: &RuleStatus) -> BTreeMap<String, FailedRule> {
        self.failed
            .iter()
            .filter(|(id, _)| after.was_sent(id) && !after.failed.contains_key(*id))
            .map(|(id, f)| (id.clone(), f.clone()))
            .collect()
    }

    /// The SMF did not get the decision that sent `records`' rules again: the records
    /// stand, unless there is a newer one or the rule is gone, so that the next
    /// decision sends the rules again.
    pub fn put_back(&mut self, records: BTreeMap<String, FailedRule>) {
        for (id, record) in records {
            if self.sent.contains_key(&id) {
                self.failed.entry(id).or_insert(record);
            }
        }
    }

    /// Whether the SMF was sent `pcc_rule_id`, and not its removal since.
    pub fn was_sent(&self, pcc_rule_id: &str) -> bool {
        self.sent.contains_key(pcc_rule_id)
    }

    /// The 5QI of `pcc_rule_id` as the SMF holds it.
    pub fn five_qi(&self, pcc_rule_id: &str) -> Option<u8> {
        let qos = self.sent.get(pcc_rule_id)?["refs"]["qosDecs"].as_object()?;
        u8::try_from(qos.values().next()?["5qi"].as_u64()?).ok()
    }

    /// The SMF's report of `pcc_rule_id`, if it does not enforce it.
    pub fn failed(&self, pcc_rule_id: &str) -> Option<&FailedRule> {
        self.failed.get(pcc_rule_id)
    }

    /// Take the rules the SMF does not enforce out of `decision`, all that is in force, with the
    /// decisions that only they refer to (#2849).
    pub fn leave_out_failed(&self, decision: &mut serde_json::Value) {
        let failed: Vec<serde_json::Value> = {
            let rules = decision["pccRules"].as_object_mut();
            let taken = rules.map(|r| self.failed.keys().filter_map(|id| r.remove(id)).collect());
            taken.unwrap_or_default()
        };
        for (attr, decs) in REFS {
            let refers = |rule: &serde_json::Value, id: &str| {
                let refs = rule[attr].as_array();
                refs.is_some_and(|refs| refs.iter().any(|r| r == id))
            };
            let left = decision["pccRules"]
                .as_object()
                .cloned()
                .unwrap_or_default();
            if let Some(decs) = decision[decs].as_object_mut() {
                decs.retain(|id, _| {
                    !failed.iter().any(|r| refers(r, id)) || left.values().any(|r| refers(r, id))
                });
            }
        }
    }

    /// Applied to `decision`, an `SmPolicyDecision` about to be sent. Returns the
    /// rules held back and the rules put back.
    ///
    /// A rule the SMF failed is held back while nothing it is enforced by has
    /// changed: it is taken out of `pccRules`, and so is any QosData,
    /// TrafficControlData or ChargingData that only such rules refer to; a map
    /// that this empties is left out (minProperties 1). A failed rule that has changed is put back
    /// with the decisions it refers to, and its record is dropped. Everything
    /// else is recorded as sent.
    pub fn hold(&mut self, decision: &mut serde_json::Value) -> (Vec<String>, Vec<String>) {
        if let Some(sr) = decision.get("sessRules") {
            merge_patch(&mut self.sess_rules, sr);
        }
        let in_decision = decision
            .get("pccRules")
            .and_then(|r| r.as_object())
            .cloned()
            .unwrap_or_default();
        let mut now = BTreeMap::new();
        for (id, rule) in &in_decision {
            if !rule.is_null() {
                let content = content_after(self.sent.get(id), Some(rule), decision);
                now.insert(id.clone(), content);
            }
        }
        for (id, before) in &self.sent {
            if !in_decision.contains_key(id) {
                now.insert(id.clone(), content_after(Some(before), None, decision));
            }
        }
        let (mut held, mut put_back) = (Vec::new(), Vec::new());
        let mut unchanged_failed = std::collections::BTreeSet::new();
        for (id, f) in &self.failed {
            let failed_as = &f.sent;
            if in_decision.get(id).is_some_and(|r| r.is_null()) {
                continue;
            }
            let unchanged = now.get(id) == Some(failed_as) && self.sess_rules == f.sess_rules;
            if unchanged {
                unchanged_failed.insert(id.clone());
                if in_decision.contains_key(id) {
                    held.push(id.clone());
                }
            } else if !in_decision.contains_key(id) && now.contains_key(id) {
                put_back.push(id.clone());
            }
        }
        // Every rule in the decision, and every rule put back, is sent now.
        for (id, rule) in &in_decision {
            if rule.is_null() || !held.contains(id) {
                self.failed.remove(id);
            }
        }
        for id in &put_back {
            self.failed.remove(id);
        }
        self.sent = now;

        let Some(d) = decision.as_object_mut() else {
            return (held, put_back);
        };
        let empty_before: Vec<&str> = MAPS
            .into_iter()
            .filter(|m| {
                d.get(*m)
                    .and_then(|v| v.as_object())
                    .is_some_and(|v| v.is_empty())
            })
            .collect();
        for id in &put_back {
            let content = &self.sent[id];
            let rules = d.entry("pccRules").or_insert_with(|| serde_json::json!({}));
            rules[id] = content["pccRule"].clone();
            if let Some(refs) = content["refs"].as_object() {
                for (decs, entries) in refs {
                    let map = d
                        .entry(decs.clone())
                        .or_insert_with(|| serde_json::json!({}));
                    // The delta's entry (its nulls too), with the rest as last sent.
                    for (ref_id, entry) in entries.as_object().into_iter().flatten() {
                        let mut out = map
                            .get(ref_id)
                            .cloned()
                            .unwrap_or_else(|| serde_json::json!({}));
                        if let (Some(o), Some(e)) = (out.as_object_mut(), entry.as_object()) {
                            for (k, v) in e {
                                o.entry(k.clone()).or_insert_with(|| v.clone());
                            }
                        }
                        map[ref_id] = out;
                    }
                }
            }
        }
        if let Some(map) = d.get_mut("pccRules").and_then(|r| r.as_object_mut()) {
            for id in &held {
                map.remove(id);
            }
        }
        // A QosData, TrafficControlData or ChargingData that only failed, unchanged
        // rules refer to is not sent again either: the SMF would apply it to the rule
        // and fail it again.
        for (attr, decs) in REFS {
            let Some(map) = d.get_mut(decs).and_then(|m| m.as_object_mut()) else {
                continue;
            };
            map.retain(|ref_id, _| {
                let mut users = self
                    .sent
                    .iter()
                    .filter(|(_, c)| {
                        c["pccRule"][attr]
                            .as_array()
                            .is_some_and(|a| a.iter().any(|r| r.as_str() == Some(ref_id)))
                    })
                    .map(|(id, _)| id)
                    .peekable();
                users.peek().is_none() || !users.all(|u| unchanged_failed.contains(u))
            });
        }
        // TS 29.512 gives these maps minProperties 1: one emptied here is left out.
        for map in MAPS {
            if !empty_before.contains(&map)
                && d.get(map)
                    .and_then(|m| m.as_object())
                    .is_some_and(|m| m.is_empty())
            {
                d.remove(map);
            }
        }
        (held, put_back)
    }
}

/// What the SMF holds for a rule once `decision` is applied (TS 29.512 §4.2.6.1,
/// a merge of each map entry): the PccRule, `before` with `rule` (the decision's
/// entry, if any) merged, and the QosData, TrafficControlData and ChargingData it
/// refers to, each as in `before` with the decision's entry merged.
fn content_after(
    before: Option<&serde_json::Value>,
    rule: Option<&serde_json::Value>,
    decision: &serde_json::Value,
) -> serde_json::Value {
    let mut pcc_rule = before
        .map(|b| b["pccRule"].clone())
        .unwrap_or(serde_json::Value::Null);
    if let Some(r) = rule {
        merge_patch(&mut pcc_rule, r);
    }
    let mut refs = serde_json::Map::new();
    for (attr, decs) in REFS {
        let mut found = serde_json::Map::new();
        for r in pcc_rule
            .get(attr)
            .and_then(|r| r.as_array())
            .into_iter()
            .flatten()
            .filter_map(|r| r.as_str())
        {
            let mut entry = before
                .and_then(|b| b["refs"].get(decs)?.get(r))
                .cloned()
                .unwrap_or(serde_json::Value::Null);
            if let Some(delta) = decision.get(decs).and_then(|d| d.get(r)) {
                merge_patch(&mut entry, delta);
            }
            if !entry.is_null() {
                found.insert(r.to_string(), entry);
            }
        }
        if !found.is_empty() {
            refs.insert(decs.to_string(), serde_json::Value::Object(found));
        }
    }
    serde_json::json!({ "pccRule": pcc_rule, "refs": refs })
}

/// The maps of a decision [`RuleStatus::hold`] takes entries out of.
const MAPS: [&str; 4] = ["pccRules", "qosDecs", "traffContDecs", "chgDecs"];

/// The reference attributes of a PccRule and the decision maps they refer into.
const REFS: [(&str, &str); 3] = [
    ("refQosData", "qosDecs"),
    ("refTcData", "traffContDecs"),
    ("refChgData", "chgDecs"),
];

/// RFC 7396 JSON merge patch, as TS 29.512 §4.2.6.1 applies a decision's maps.
pub(crate) fn merge_patch(target: &mut serde_json::Value, patch: &serde_json::Value) {
    let Some(patch) = patch.as_object() else {
        *target = patch.clone();
        return;
    };
    if !target.is_object() {
        *target = serde_json::json!({});
    }
    let Some(t) = target.as_object_mut() else {
        return;
    };
    for (k, v) in patch {
        if v.is_null() {
            t.remove(k);
        } else {
            merge_patch(t.entry(k.clone()).or_insert(serde_json::Value::Null), v);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn decision(mbr: &str) -> serde_json::Value {
        json!({
            "sessRules": { "S1": { "authDefQos": { "5qi": 9, "arp": { "priorityLevel": 8 } } } },
            "pccRules": {
                "R1": { "pccRuleId": "R1", "precedence": 10, "refQosData": ["Q1"] },
                "R2": { "pccRuleId": "R2", "precedence": 20, "refQosData": ["Q2"] },
            },
            "qosDecs": {
                "Q1": { "qosId": "Q1", "5qi": 9, "maxbrDl": mbr },
                "Q2": { "qosId": "Q2", "5qi": 9 },
            },
        })
    }

    fn report(ids: &[&str], status: &str, code: Option<&str>) -> RuleReport {
        RuleReport {
            pcc_rule_ids: ids.iter().map(|s| s.to_string()).collect(),
            rule_status: status.to_string(),
            failure_code: code.map(str::to_string),
        }
    }

    fn none() -> (Vec<String>, Vec<String>) {
        (Vec::new(), Vec::new())
    }

    /// TS 29.512 §4.2.4.15: a rule the SMF failed is recorded with its status and
    /// failureCode. While the rule and the QosData it refers to are as they were,
    /// it is not sent again; the other rules still are. When its QosData changes,
    /// it is sent again and the record is dropped.
    ///
    /// REVERT-VERIFIED: with `hold` not taking the held rule out, R1 stays in the
    /// decision (`again["pccRules"]` has it); with `content_after` leaving the referenced decisions out (the PccRule
    /// alone), "a changed QosData sends R1 again" fails; with `hold` sending the
    /// QosData only failed rules refer to, "nor its QosData" fails.
    #[test]
    fn a_failed_rule_is_held_back_until_it_or_its_qos_data_changes_2315() {
        let mut st = RuleStatus::default();
        let mut first = decision("10 Mbps");
        assert_eq!(st.hold(&mut first), none());
        assert_eq!(first, decision("10 Mbps"), "nothing failed yet");

        st.record(&[report(&["R1"], "INACTIVE", Some("NO_QOS_FLOW_BOUND"))]);
        let f = st.failed("R1").expect("recorded");
        assert_eq!(
            (f.rule_status.as_str(), f.failure_code.as_deref()),
            ("INACTIVE", Some("NO_QOS_FLOW_BOUND"))
        );

        let mut again = decision("10 Mbps");
        assert_eq!(
            st.hold(&mut again),
            (vec!["R1".to_string()], vec![]),
            "R1 is held back"
        );
        assert!(again["pccRules"].get("R1").is_none(), "{again}");
        assert!(again["pccRules"].get("R2").is_some(), "{again}");
        assert!(
            again["qosDecs"].get("Q1").is_none(),
            "nor its QosData: {again}"
        );
        assert!(again["qosDecs"].get("Q2").is_some(), "{again}");
        assert!(st.failed("R1").is_some(), "still failed");

        let mut changed = decision("20 Mbps");
        assert_eq!(
            st.hold(&mut changed),
            none(),
            "a changed QosData sends R1 again"
        );
        assert!(changed["pccRules"].get("R1").is_some(), "{changed}");
        assert!(st.failed("R1").is_none(), "the record is dropped");
    }

    /// A failed rule whose QosData changes in a delta without the rule (pcfd's AF
    /// rules when the default ARP changes, #2384 m8), or whose session rule changes
    /// (the authorized default QoS it binds by), is put back: the PccRule and the
    /// QosData it refers to, so an SMF that dropped the INACTIVE rule installs it
    /// again. A delta that changes neither puts nothing back.
    ///
    /// REVERT-VERIFIED: with `hold` not putting changed rules back, the QosData delta
    /// puts nothing back (`left: ([], [])`); with the session rules left out of the comparison, "a
    /// changed session rule puts R1 back" fails.
    #[test]
    fn a_failed_rule_whose_qos_data_or_session_rule_changes_is_put_back_2315() {
        let mut st = RuleStatus::default();
        st.hold(&mut decision("10 Mbps"));
        st.record(&[report(&["R1"], "INACTIVE", Some("NO_QOS_FLOW_BOUND"))]);

        let mut unrelated = json!({ "qosDecs": { "Q2": { "5qi": 8 } } });
        assert_eq!(st.hold(&mut unrelated), none());
        assert!(unrelated.get("pccRules").is_none(), "{unrelated}");

        let mut arp = json!({ "qosDecs": { "Q1": { "arp": { "priorityLevel": 2 } } } });
        assert_eq!(st.hold(&mut arp), (vec![], vec!["R1".to_string()]));
        assert_eq!(arp["pccRules"]["R1"]["pccRuleId"], "R1", "put back: {arp}");
        assert_eq!(
            arp["qosDecs"]["Q1"],
            json!({ "qosId": "Q1", "5qi": 9, "maxbrDl": "10 Mbps", "arp": { "priorityLevel": 2 } }),
            "with its QosData: the delta's, the rest as last sent"
        );
        assert!(st.failed("R1").is_none());

        // Failed again; then the session rule changes under it.
        st.record(&[report(&["R1"], "INACTIVE", Some("NO_QOS_FLOW_BOUND"))]);
        let mut same = json!({ "sessRules": { "S1": { "authSessAmbr": null } } });
        assert_eq!(st.hold(&mut same), none(), "the same session rule");
        let mut sess =
            json!({ "sessRules": { "S1": { "authDefQos": { "arp": { "priorityLevel": 2 } } } } });
        assert_eq!(
            st.hold(&mut sess),
            (vec![], vec!["R1".to_string()]),
            "a changed session rule puts R1 back"
        );
        assert_eq!(
            sess["qosDecs"]["Q1"],
            json!({ "qosId": "Q1", "5qi": 9, "maxbrDl": "10 Mbps", "arp": { "priorityLevel": 2 } }),
            "with its QosData as the SMF was last sent it: {sess}"
        );
    }

    /// A failed modification (ACTIVE with a failureCode) is held back as an INACTIVE
    /// rule is; when the map has nothing left, it is left out (TS 29.512 gives
    /// `pccRules` minProperties 1). A later ACTIVE report without a failureCode drops
    /// the record, and a removal (`null`) is always sent and drops it too.
    ///
    /// REVERT-VERIFIED: with `record` keeping a record on an ACTIVE report without a
    /// failureCode, "an ACTIVE report drops it" fails; with `hold` not dropping the
    /// record on a `null`, "a removal drops the record" fails.
    #[test]
    fn a_failed_modification_held_back_an_active_report_and_a_removal_end_it_2315() {
        let mut st = RuleStatus::default();
        let only_r1 = || {
            json!({
                "pccRules": { "R1": { "pccRuleId": "R1", "refQosData": ["Q1"] } },
                "qosDecs": { "Q1": { "qosId": "Q1", "5qi": 9 } },
            })
        };
        st.hold(&mut only_r1());
        st.record(&[report(&["R1"], "ACTIVE", Some("RES_LIM"))]);
        let mut d = only_r1();
        assert_eq!(st.hold(&mut d), (vec!["R1".to_string()], vec![]));
        assert_eq!(d, json!({}), "an emptied map is left out");
        let mut d = json!({ "qosDecs": { "Q1": { "qosId": "Q1", "5qi": 9 } } });
        assert_eq!(st.hold(&mut d), none());
        assert_eq!(
            d,
            json!({}),
            "its QosData alone, unchanged, is not sent either"
        );

        st.record(&[report(&["R1"], "ACTIVE", None)]);
        assert!(st.failed("R1").is_none(), "an ACTIVE report drops it");
        let mut d = only_r1();
        assert_eq!(st.hold(&mut d), none());

        st.record(&[report(&["R1"], "INACTIVE", Some("NF_MAL"))]);
        let mut removal = json!({ "pccRules": { "R1": null } });
        assert_eq!(st.hold(&mut removal), none(), "a removal is sent");
        assert!(removal["pccRules"]["R1"].is_null());
        assert!(st.failed("R1").is_none(), "a removal drops the record");
        let mut d = json!({ "qosDecs": { "Q1": { "5qi": 8 } } });
        assert_eq!(st.hold(&mut d), none(), "a removed rule is not put back");
    }

    /// A report of a rule this PCF holds no record of sending (one it never sent, or
    /// from a snapshot written before #2315) is not recorded, so the rule is never
    /// held back and reported ids add no state.
    ///
    /// REVERT-VERIFIED: with `record` recording such a rule, "not recorded" fails.
    #[test]
    fn a_rule_never_recorded_as_sent_is_not_held_back_2315() {
        let mut st = RuleStatus::default();
        st.record(&[report(&["R1", "X9"], "INACTIVE", Some("NF_MAL"))]);
        assert_eq!(st, RuleStatus::default(), "not recorded");
        let mut d = decision("10 Mbps");
        assert_eq!(st.hold(&mut d), none());
        assert!(d["pccRules"].get("R1").is_some());
    }

    /// RFC 7396, as TS 29.512 §4.2.6.1 merges a decision's maps.
    #[test]
    fn merge_patch_is_rfc_7396_2315() {
        let mut t = json!({ "a": { "b": 1, "c": 2 }, "d": 3 });
        merge_patch(&mut t, &json!({ "a": { "b": null, "e": 4 }, "d": [1] }));
        assert_eq!(t, json!({ "a": { "c": 2, "e": 4 }, "d": [1] }));
    }
}
