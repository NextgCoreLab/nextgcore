//! An INVITE that several telephones answer (#3866, TS 29.514 §4.2.3.16 and Annex B.3).
//!
//! Until one of them has taken the call there are several early dialogues in one app session.
//! The P-CSCF gives the service information of each in turn, with `sipForkInd`
//! SEVERAL_DIALOGUES, and the PCF authorises what any of them needs: all their flows, and the
//! highest rate and 5QI, not the sum (§B.3.1). The first service information without it is that
//! of the call, and the PCF then authorises only this (§B.3.2).

use std::collections::BTreeSet;

use serde_json::{json, Map, Value};

use crate::af_service_info::{self, Patched, Touched};
use crate::npcf_handler::{FlowStatus, MediaType};
use crate::sm_policy_build::parse_bitrate;

/// Merge `change` onto the service information `before`, as [`af_service_info::patch`] does,
/// for an app session with IMS_SBI.
///
/// An offer within an early dialogue (PRELIMINARY) that does not state the indication leaves
/// the dialogues as they are.
pub(crate) fn patch(
    before: &Value,
    change: &Value,
    holds_rule: impl Fn(u32) -> bool,
) -> Result<Patched, String> {
    let media = change.get("medComponents").is_some();
    let forked = several(before);
    let offer = change.get("sipForkInd").is_none() && crate::ims::preliminary(change);
    if media && (several(change) || (forked && offer)) {
        return add_dialogue(before, change, holds_rule);
    }
    if !(media && forked) {
        return af_service_info::patch(before, change, holds_rule);
    }
    // The dialogue of the call: what the others needed goes. The flows of the signalling are of
    // no dialogue.
    let mut only = before.clone();
    if let Some(info) = only.as_object_mut() {
        info.remove("sipForkInd");
        if let Some(components) = info.get_mut("medComponents").and_then(Value::as_object_mut) {
            components.retain(|_, c| crate::ims::is_signalling(c));
        }
    }
    let mut patched = af_service_info::patch(&only, change, holds_rule)?;
    patched.touched = Touched::All;
    Ok(patched)
}

fn several(info: &Value) -> bool {
    info["sipForkInd"] == "SEVERAL_DIALOGUES"
}

/// Add the service information of one more dialogue, or of an answer within one.
fn add_dialogue(
    before: &Value,
    change: &Value,
    holds_rule: impl Fn(u32) -> bool,
) -> Result<Patched, String> {
    let held = &before["medComponents"];
    let mut change = change.clone();
    // "the media component shall remain as authorized and the PCF shall not take any action"
    if change["medComponents"].is_null() {
        change["medComponents"] = json!({});
    }
    if let Some(components) = change["medComponents"].as_object_mut() {
        components.retain(|key, c| {
            held.get(key).is_none() || !(c.is_null() || af_service_info::removed(c))
        });
    }
    let mut patched = af_service_info::patch(before, &change, holds_rule)?;
    let named: BTreeSet<&String> = change["medComponents"]
        .as_object()
        .into_iter()
        .flat_map(Map::keys)
        .collect();
    if let Some(components) = patched.info["medComponents"].as_object_mut() {
        for (key, new) in components {
            if let Some(old) = held.get(key).filter(|_| named.contains(key)) {
                widen(new, old);
            }
        }
    }
    Ok(patched)
}

/// Make the media component `new` enough for `old` too.
fn widen(new: &mut Value, old: &Value) {
    // TS 29.513 Table 7.3.2-1. Without a guaranteed rate of its own the maximum one is it.
    for (min, max) in [("mirBwUl", "marBwUl"), ("mirBwDl", "marBwDl")] {
        if new.get(min).or(old.get(min)).is_some() {
            let needs = |c: &Value| bps(c, min).or(bps(c, max));
            let most = if needs(old) > needs(new) { old } else { &*new };
            let rate = most.get(min).or(most.get(max)).cloned();
            put(new, min, rate.as_ref());
        }
    }
    highest(new, old, &["marBwUl", "marBwDl", "rsBw", "rrBw"]);
    if five_qi(old) > five_qi(new) {
        for member in ["medType", "qosReference"] {
            put(new, member, old.get(member));
        }
    }

    // "if a flow ID has been enabled in uplink or downlink direction or both way within previous
    // service information, it shall remain enabled"
    let (was, is) = (gate(old, None), gate(new, None));
    let old_subs = old["medSubComps"].as_object();
    for (key, old_sub) in old_subs.into_iter().flatten() {
        if !new["medSubComps"].is_object() {
            new["medSubComps"] = json!({});
        }
        let sub = &mut new["medSubComps"][key];
        // Also one that this dialogue removes.
        if sub.is_null() {
            *sub = old_sub.clone();
        }
        let open = either(gate(old_sub, Some(was)), gate(sub, Some(is)));
        sub["fStatus"] = json!(open.as_wire());
        highest(sub, old_sub, &["marBwUl", "marBwDl"]);
        for member in ["fDescs", "ethfDescs"] {
            let flows = |s: &Value| s[member].as_array().cloned().unwrap_or_default();
            let mut all = flows(old_sub);
            for flow in flows(sub) {
                if !all.contains(&flow) {
                    all.push(flow);
                }
            }
            if !all.is_empty() {
                sub[member] = Value::Array(all);
            }
        }
    }
    // Those only `new` has follow its own status, which changes here.
    let new_subs = new["medSubComps"].as_object_mut();
    for (_, sub) in new_subs.into_iter().flatten() {
        if sub.get("fStatus").is_none() {
            sub["fStatus"] = json!(is.as_wire());
        }
    }
    new["fStatus"] = json!(either(was, is).as_wire());
}

fn bps(of: &Value, rate: &str) -> Option<u64> {
    of[rate].as_str().and_then(parse_bitrate)
}

fn put(to: &mut Value, member: &str, value: Option<&Value>) {
    if let Some(to) = to.as_object_mut() {
        match value {
            Some(value) => to.insert(member.to_string(), value.clone()),
            None => to.remove(member),
        };
    }
}

/// Give `new` the rates of `old` that are higher than its own.
fn highest(new: &mut Value, old: &Value, rates: &[&str]) {
    for rate in rates {
        if bps(old, rate) > bps(new, rate) {
            put(new, rate, old.get(rate));
        }
    }
}

fn five_qi(component: &Value) -> u8 {
    let media = component["medType"].as_str().map(MediaType::from_wire);
    let named = component["qosReference"].as_str();
    named
        .and_then(|q| q.trim().parse().ok())
        .unwrap_or_else(|| media.unwrap_or_default().default_5qi())
}

/// The gate `of` states, or that of its media component.
fn gate(of: &Value, component: Option<FlowStatus>) -> FlowStatus {
    let own = of["fStatus"].as_str().map(FlowStatus::from_wire);
    own.or(component).unwrap_or_default()
}

/// Open in each direction in which one of the two is.
fn either(a: FlowStatus, b: FlowStatus) -> FlowStatus {
    use FlowStatus::{Disabled, Removed};
    match (a, b) {
        (a, b) if a == b => a,
        (Disabled | Removed, open) | (open, Disabled | Removed) => open,
        _ => FlowStatus::Enabled,
    }
}

#[cfg(test)]
#[path = "sip_forks_tests.rs"]
mod tests;
