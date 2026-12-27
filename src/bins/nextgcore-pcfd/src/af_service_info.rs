//! #2842: the service information an AF authorised for an app session
//! (`AppSessionContextReqData`, TS 29.514), and the JSON Merge Patch that changes
//! it (§4.2.3.2, IETF RFC 7396): a member the patch leaves out stays as it is, and
//! `null` removes it. The PCC rules of a media component are derived from the
//! merged component, never from the patch alone.
//!
//! An app session restored from a state file written before the information was
//! kept holds PCC rules and no component to merge into. For such a component the
//! patch must state it whole (its flows, and what its 5QI is chosen by); it can also
//! remove it. Anything less is "insufficient for the PCF to perform the requested
//! action" (§4.2.3.2, INVALID_SERVICE_INFORMATION) and changes nothing.

use std::collections::BTreeSet;

use serde_json::{Map, Value};

use crate::rule_status::merge_patch;

/// The members of `AppSessionContextUpdateData` but `evSubsc`, which has its own
/// record. The patch cannot change the others of `AppSessionContextReqData`: the
/// binding to the PDU session (UE address, DNN, slice), `notifUri` and `suppFeat`.
const UPDATE_MEMBERS: [&str; 24] = [
    "afAppId",
    "afRoutReq",
    "afSfcReq",
    "afHdrReq",
    "aspId",
    "bdtRefId",
    "mcpttId",
    "mcVideoId",
    "medComponents",
    "mpsAction",
    "mpsId",
    "mcsId",
    "preemptControlInfo",
    "qosDuration",
    "qosInactInt",
    "resPrio",
    "servInfStatus",
    "sipForkInd",
    "sponId",
    "sponStatus",
    "tsnBridgeManCont",
    "tsnPortManContDstt",
    "tsnPortManContNwtts",
    "tscNotifUri",
];

/// The number of the media component under `key`: "The key of the map is the
/// medCompN attribute" (TS 29.514); its own `medCompN` when the key is no number.
pub fn med_comp_n(key: &str, component: &Value) -> Option<u32> {
    key.parse().ok().or_else(|| {
        component
            .get("medCompN")
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
    })
}

/// The service information a create authorises: `req` without its `evSubsc`, and
/// without the flows it states as removed.
pub fn of_create(req: &Value) -> Value {
    let mut info = req.clone();
    if let Some(root) = info.as_object_mut() {
        root.remove("evSubsc");
        if let Some(components) = root.get_mut("medComponents").and_then(Value::as_object_mut) {
            components.retain(|_, c| c.is_object() && !drop_removed_flows(c));
        }
    }
    info
}

/// What a patch did.
#[derive(Debug, PartialEq)]
pub struct Patched {
    pub info: Value,
    /// The media components the patch names, by number, or all when it removes
    /// them all.
    pub touched: Touched,
}

#[derive(Debug, PartialEq)]
pub enum Touched {
    These(BTreeSet<u32>),
    All,
}

/// Merge `patch` onto `info`. `holds_rule` says whether the session holds a PCC
/// rule for a media component of this app session. `Err` says what makes the patch
/// unusable, without the AF's data (it is logged); nothing is changed then.
pub fn patch(
    info: &Value,
    patch: &Value,
    holds_rule: impl Fn(u32) -> bool,
) -> Result<Patched, String> {
    let Some(patch) = patch.as_object() else {
        return Err("ascReqData is not an object".to_string());
    };
    let mut info = info.clone();
    let mut touched = BTreeSet::new();
    let others: Map<String, Value> = patch
        .iter()
        .filter(|(k, _)| *k != "medComponents" && updatable(k))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    merge_patch(&mut info, &Value::Object(others));

    let changes = match patch.get("medComponents") {
        None => {
            return Ok(Patched {
                info,
                touched: Touched::These(touched),
            })
        }
        Some(Value::Null) => {
            merge_patch(&mut info, &serde_json::json!({ "medComponents": null }));
            return Ok(Patched {
                info,
                touched: Touched::All,
            });
        }
        Some(Value::Object(changes)) => changes,
        Some(_) => return Err("medComponents is not a map".to_string()),
    };
    if !info["medComponents"].is_object() {
        info["medComponents"] = serde_json::json!({});
    }
    let components = info["medComponents"]
        .as_object_mut()
        .ok_or("medComponents is not a map")?;
    for (key, change) in changes {
        let n = med_comp_n(key, change).ok_or("a media component without a number")?;
        touched.insert(n);
        if change.is_null() {
            components.remove(key);
            continue;
        }
        if !change.is_object() {
            return Err(format!("media component {n} is not a MediaComponentRm"));
        }
        if !components.contains_key(key) && holds_rule(n) && !removed(change) && !is_whole(change) {
            return Err(format!(
                "media component {n}: the PCF does not hold its service \
                 information (it was authorised before the PCF kept it), so a change of a part \
                 of it cannot be applied; send the whole media component"
            ));
        }
        let component = components.entry(key.clone()).or_insert(Value::Null);
        merge_patch(component, change);
        if drop_removed_flows(component) {
            components.remove(key);
        }
    }
    Ok(Patched {
        info,
        touched: Touched::These(touched),
    })
}

fn updatable(member: &str) -> bool {
    UPDATE_MEMBERS.contains(&member) || member == "tscNotifCorreId"
}

fn removed(flows: &Value) -> bool {
    flows.get("fStatus").and_then(Value::as_str) == Some("REMOVED")
}

/// Take the media subcomponents with `fStatus` REMOVED out of `component`: "Indicates
/// to remove all associated service data flow(s). The IP Filters for the associated
/// service data flow(s) shall be removed" (TS 29.514 FlowStatus). True when the
/// component itself has it.
fn drop_removed_flows(component: &mut Value) -> bool {
    if removed(component) {
        return true;
    }
    if let Some(subs) = component
        .get_mut("medSubComps")
        .and_then(Value::as_object_mut)
    {
        subs.retain(|_, sub| !removed(sub));
    }
    false
}

/// Whether `component` states by itself what its PCC rule is derived from.
fn is_whole(component: &Value) -> bool {
    let flows = component
        .get("medSubComps")
        .and_then(Value::as_object)
        .is_some_and(|subs| {
            !subs.is_empty()
                && subs.values().all(|sub| {
                    let flows = |m: &str| sub.get(m).and_then(Value::as_array);
                    ["fDescs", "ethfDescs"]
                        .iter()
                        .any(|m| flows(m).is_some_and(|d| !d.is_empty()))
                })
        });
    let qos = ["qosReference", "medType"]
        .iter()
        .any(|m| component.get(m).is_some_and(Value::is_string));
    flows && qos
}

/// `info` with only the media components in `touched` that have flows to make a rule
/// of: one whose last subcomponent was removed has none.
pub fn components_to_derive(info: &Value, touched: &Touched) -> Value {
    let mut info = info.clone();
    if let Some(components) = info.get_mut("medComponents").and_then(Value::as_object_mut) {
        components.retain(|key, c| {
            let named = match touched {
                Touched::All => true,
                Touched::These(these) => med_comp_n(key, c).is_some_and(|n| these.contains(&n)),
            };
            named
                && !c
                    .get("medSubComps")
                    .and_then(Value::as_object)
                    .is_some_and(Map::is_empty)
        });
    }
    info
}

/// The events subscription after `change`, the `evSubsc` of a PATCH (TS 29.514
/// §4.2.3.2): `null` removes it; a member left out stays, `null` removes it, and one
/// present "shall completely replace the previously provided one".
pub fn patch_events(subsc: Option<&Value>, change: &Value) -> Option<Value> {
    let change = change.as_object()?;
    let mut out = subsc
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    for (member, value) in change {
        if value.is_null() {
            out.remove(member);
        } else {
            out.insert(member.clone(), value.clone());
        }
    }
    Some(Value::Object(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn info() -> Value {
        json!({
            "notifUri": "http://af/1",
            "ueIpv4": "10.0.0.1",
            "medComponents": {
                "1": { "medCompN": 1, "medType": "VIDEO", "marBwDl": "9 Mbps", "marBwUl": "1 Mbps",
                       "medSubComps": { "1": { "fNum": 1, "fDescs": ["a"] },
                                        "2": { "fNum": 2, "fDescs": ["b"] } } },
                "2": { "medCompN": 2, "medType": "AUDIO",
                       "medSubComps": { "1": { "fNum": 1, "fDescs": ["c"] } } },
            },
        })
    }

    fn these(n: &[u32]) -> Touched {
        Touched::These(n.iter().copied().collect())
    }

    #[test]
    fn a_patch_changes_what_it_names_and_nothing_else_2842() {
        let p = patch(
            &info(),
            &json!({
                "medComponents": { "1": { "medCompN": 1, "marBwDl": "5 Mbps", "marBwUl": null } },
                "notifUri": "http://other/", "ueIpv4": "10.0.0.9", "evSubsc": { "events": [] },
            }),
            |_| true,
        )
        .unwrap();
        let mut want = info();
        want["medComponents"]["1"]["marBwDl"] = json!("5 Mbps");
        want["medComponents"]["1"]
            .as_object_mut()
            .unwrap()
            .remove("marBwUl");
        assert_eq!((p.info, p.touched), (want, these(&[1])));
    }

    #[test]
    fn null_and_removed_take_flows_out_2842() {
        for gone in [json!(null), json!({ "medCompN": 1, "fStatus": "REMOVED" })] {
            let p = patch(&info(), &json!({ "medComponents": { "1": gone } }), |_| {
                true
            })
            .unwrap();
            assert!(p.info["medComponents"].get("1").is_none());
            assert!(p.info["medComponents"].get("2").is_some());
            assert_eq!(p.touched, these(&[1]));
        }
        let subs = |change: Value| {
            let p = patch(
                &info(),
                &json!({ "medComponents": { "1": { "medCompN": 1, "medSubComps": change } } }),
                |_| true,
            )
            .unwrap();
            let derive = components_to_derive(&p.info, &p.touched);
            assert!(derive["medComponents"].get("2").is_none(), "not named");
            derive["medComponents"].get("1").map(|c| {
                c["medSubComps"]
                    .as_object()
                    .unwrap()
                    .keys()
                    .cloned()
                    .collect::<Vec<_>>()
            })
        };
        assert_eq!(subs(json!({ "2": null })), Some(vec!["1".to_string()]));
        assert_eq!(
            subs(json!({ "1": { "fNum": 1, "fStatus": "REMOVED" } })),
            Some(vec!["2".to_string()])
        );
        assert_eq!(subs(json!({ "1": null, "2": null })), None, "no flow left");
        let all = patch(&info(), &json!({ "medComponents": null }), |_| true).unwrap();
        assert_eq!(all.touched, Touched::All);
        assert!(all.info.get("medComponents").is_none());
    }

    /// An app session restored without its service information.
    #[test]
    fn a_component_the_pcf_does_not_hold_must_be_whole_2842() {
        let held = |n: u32| n == 1;
        let change = |c: Value| patch(&json!({}), &json!({ "medComponents": { "1": c } }), held);
        assert!(change(json!({ "medCompN": 1, "marBwDl": "5 Mbps" })).is_err());
        assert!(
            change(
                json!({ "medCompN": 1, "medSubComps": { "1": { "fNum": 1, "fDescs": ["a"] } } })
            )
            .is_err(),
            "no 5QI to choose"
        );
        assert!(change(json!({ "medCompN": 1, "medType": "AUDIO",
            "medSubComps": { "1": { "fNum": 1, "fDescs": ["a"] } } }))
        .is_ok());
        assert!(change(json!({ "medCompN": 1, "medType": "AUDIO",
            "medSubComps": { "1": { "fNum": 1, "ethfDescs": [{ "ethType": "88F7" }] } } }))
        .is_ok());
        assert_eq!(change(json!(null)).unwrap().touched, these(&[1]));
        assert_eq!(
            change(json!({ "medCompN": 1, "fStatus": "REMOVED" }))
                .unwrap()
                .touched,
            these(&[1])
        );
        // A new component: as at a create.
        assert!(patch(
            &json!({}),
            &json!({ "medComponents": { "3": { "medCompN": 3, "marBwDl": "5 Mbps" } } }),
            held
        )
        .is_ok());
    }

    #[test]
    fn an_events_patch_keeps_the_members_it_leaves_out_2842() {
        let held = json!({ "events": [{ "event": "A" }], "notifUri": "http://af/ev",
                           "usgThres": { "duration": 5, "totalVolume": 7 } });
        assert_eq!(
            patch_events(
                Some(&held),
                &json!({ "events": [{ "event": "B" }], "usgThres": { "duration": 9 } })
            ),
            Some(
                json!({ "events": [{ "event": "B" }], "notifUri": "http://af/ev",
                         "usgThres": { "duration": 9 } })
            )
        );
        assert_eq!(patch_events(Some(&held), &json!(null)), None);
    }
}
