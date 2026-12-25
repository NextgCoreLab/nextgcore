//! The access and mobility policy decision (#2864, TS 29.513 §5.1.1, TS 29.507 §4.2.2.1).
//!
//! The subscribed Service Area Restriction, RFSP index and UE-AMBR come from the AMF,
//! which has them from the UDM; the PCF authorises them or puts others in their place.
//! What it decides on is the subscriber's AmPolicyData in the UDR (TS 29.519 §5.4.2.2):
//!
//! - `subscCats`: the operator's policy for a subscriber category, from
//!   `pcf.policy.am_categories`, takes the place of the subscribed values it names;
//! - `praInfos`: the presence reporting areas the AMF is asked to report on, as `pras`
//!   with the trigger `PRA_CH`.
//!
//! `chfInfo` and `chfGroupId` are for features this PCF does not have (SLAMUP, CHFGroup),
//! and there is no CHF to ask for the spending limits.

use std::sync::RwLock;

use serde_json::{Map, Value};

/// The members of the policy that have a subscribed value (TS 29.507 §5.6.2.3).
pub(crate) const SUBSCRIBED_MEMBERS: [&str; 3] = ["servAreaRes", "rfsp", "ueAmbr"];
const PRAS: &str = "pras";
const PRA_CH: &str = "PRA_CH";
const SETTING: &str = "pcf.policy.am_categories";

/// One entry of `pcf.policy.am_categories`.
#[derive(Debug, Clone, PartialEq)]
pub struct Category {
    name: String,
    /// The members of the policy it sets, by their names in a PolicyAssociation.
    members: Map<String, Value>,
}

/// `pcf.policy.am_categories`, written once at start-up.
static CATEGORIES: RwLock<Vec<Category>> = RwLock::new(Vec::new());

/// Put `categories` in force.
pub fn set(categories: Vec<Category>) {
    *CATEGORIES.write().unwrap_or_else(|e| e.into_inner()) = categories;
}

/// The setting a config root states: a list of `{category, rfsp, service_area, ue_ambr}`,
/// each with one of the last three or more. Absent or null is an empty list. Anything
/// that is not well formed is an error, and start-up fails on it.
pub fn from_config_root(root: &serde_yaml::Value) -> Result<Vec<Category>, String> {
    let Some(v) = root
        .get("pcf")
        .and_then(|p| p.get("policy"))
        .and_then(|p| p.get("am_categories"))
        .filter(|v| !v.is_null())
    else {
        return Ok(Vec::new());
    };
    let json = serde_json::to_value(v).map_err(|e| format!("{SETTING}: {e}"))?;
    let list = json
        .as_array()
        .ok_or_else(|| format!("{SETTING}: not a list"))?;
    let mut out: Vec<Category> = Vec::new();
    for entry in list {
        let category = category_from(entry).map_err(|e| format!("{SETTING}: {entry}: {e}"))?;
        if out.iter().any(|c| c.name == category.name) {
            return Err(format!("{SETTING}: {:?} is there twice", category.name));
        }
        out.push(category);
    }
    Ok(out)
}

fn category_from(entry: &Value) -> Result<Category, String> {
    let entry = entry.as_object().ok_or("not a mapping")?;
    let mut name = None;
    let mut members = Map::new();
    for (key, value) in entry {
        let member = match key.as_str() {
            "category" => {
                name = value.as_str().filter(|n| !n.is_empty());
                continue;
            }
            "rfsp" => "rfsp",
            "service_area" => "servAreaRes",
            "ue_ambr" => "ueAmbr",
            other => return Err(format!("unknown key {other:?}")),
        };
        check(member, value)?;
        if member == "servAreaRes" {
            check_tacs(value)?;
        }
        members.insert(member.to_string(), value.clone());
    }
    let name = name.ok_or("category must be a name")?.to_string();
    if members.is_empty() {
        return Err("it sets none of rfsp, service_area and ue_ambr".to_string());
    }
    Ok(Category { name, members })
}

/// Whether `value` is one a PolicyAssociation may carry as `member`.
fn check(member: &str, value: &Value) -> Result<(), String> {
    match member {
        "rfsp" => match value.as_u64() {
            Some(1..=256) => Ok(()),
            _ => Err("the RFSP index is not a number from 1 to 256".to_string()),
        },
        "ueAmbr" => {
            // Both are mandatory in an Ambr (TS 29.571 Table 5.5.4.2-1).
            let rate = |direction: &str| {
                let rate = value.get(direction).and_then(|r| r.as_str());
                rate.and_then(crate::sm_policy_build::parse_bitrate)
            };
            match (rate("uplink"), rate("downlink")) {
                (Some(_), Some(_)) => Ok(()),
                _ => Err("the UE-AMBR has not an uplink and a downlink bit rate".to_string()),
            }
        }
        _ => {
            // TS 29.571 ServiceAreaRestriction: both or neither.
            let area = value
                .as_object()
                .ok_or("the service area restriction is not an object")?;
            if area.contains_key("restrictionType") != area.contains_key("areas") {
                return Err(
                    "the service area restriction has restrictionType xor areas".to_string()
                );
            }
            Ok(())
        }
    }
}

/// The service area of a configuration, which nobody else has checked. A TAC of decimal
/// digits without quotes can be a number in YAML.
fn check_tacs(value: &Value) -> Result<(), String> {
    const KNOWN: [&str; 4] = [
        "restrictionType",
        "areas",
        "maxNumOfTAs",
        "maxNumOfTAsForNotAllowedAreas",
    ];
    let area = value.as_object().into_iter().flatten();
    for (key, value) in area {
        let good = match key.as_str() {
            "restrictionType" => {
                matches!(value.as_str(), Some("ALLOWED_AREAS" | "NOT_ALLOWED_AREAS"))
            }
            "areas" => value.as_array().is_some_and(|areas| {
                areas.iter().all(|area| {
                    let tacs = area.get("tacs").and_then(|t| t.as_array());
                    let code = area.get("areaCode").and_then(|c| c.as_str());
                    match (tacs, code) {
                        (Some(tacs), None) => !tacs.is_empty() && tacs.iter().all(is_tac),
                        (None, code) => code.is_some(),
                        _ => false,
                    }
                })
            }),
            key if KNOWN.contains(&key) => value.as_u64().is_some(),
            _ => false,
        };
        if !good {
            return Err(format!(
                "service_area: {key} is not one, or has another value"
            ));
        }
    }
    Ok(())
}

fn is_tac(tac: &Value) -> bool {
    tac.as_str()
        .is_some_and(|tac| matches!(tac.len(), 4 | 6) && tac.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Take the subscribed values that a request of the AMF carries into `subscribed`. One
/// that is not well formed is left out, so it is not sent back either.
pub(crate) fn take_subscribed(subscribed: &mut Map<String, Value>, request: &Value, id: &str) {
    for member in SUBSCRIBED_MEMBERS {
        let Some(value) = request.get(member) else {
            continue;
        };
        match check(member, value) {
            Ok(()) => {
                subscribed.insert(member.to_string(), value.clone());
            }
            Err(why) => log::warn!("AM policy {id}: {member} of the AMF is not used: {why}"),
        }
    }
}

/// The members of the policy for a UE with the `subscribed` values and the AmPolicyData
/// `doc`; one that is absent stays absent, never null (#89).
pub(crate) fn decide(subscribed: &Map<String, Value>, doc: Option<&Value>) -> Map<String, Value> {
    let categories = CATEGORIES.read().unwrap_or_else(|e| e.into_inner());
    decide_with(&categories, subscribed, doc)
}

fn decide_with(
    categories: &[Category],
    subscribed: &Map<String, Value>,
    doc: Option<&Value>,
) -> Map<String, Value> {
    let of_ue = doc.and_then(|d| d.get("subscCats")?.as_array());
    let has = |name: &str| of_ue.is_some_and(|l| l.iter().any(|c| c.as_str() == Some(name)));
    let mut policy = Map::new();
    for member in SUBSCRIBED_MEMBERS {
        // In the order of the configuration: the operator's, not the document's.
        let value = categories
            .iter()
            .filter(|c| has(&c.name))
            .find_map(|c| c.members.get(member))
            .or_else(|| subscribed.get(member));
        if let Some(value) = value {
            policy.insert(member.to_string(), value.clone());
        }
    }
    let areas = doc.and_then(|d| d.get("praInfos")?.as_object());
    let pras: Map<String, Value> = areas
        .into_iter()
        .flatten()
        .filter_map(|(id, area)| {
            let mut area = area.as_object()?.clone();
            if area.get("praId").and_then(|v| v.as_str()) != Some(id) {
                log::warn!("AM policy: the praInfos entry {id:?} has another praId; left out");
                return None;
            }
            // Not part of a request for reports (TS 29.507 Table 5.6.2.2-1).
            area.remove("presenceState");
            Some((id.clone(), Value::Object(area)))
        })
        .collect();
    if !pras.is_empty() {
        policy.insert(PRAS.to_string(), Value::Object(pras));
    }
    policy
}

/// `PRA_CH` is among the triggers exactly while the policy has areas to report on.
pub(crate) fn set_pra_trigger(policy: Option<&Value>, triggers: &mut Vec<String>) {
    triggers.retain(|t| t != PRA_CH);
    if policy.is_some_and(|p| p.get(PRAS).is_some()) {
        triggers.push(PRA_CH.to_string());
    }
}

/// What a PolicyUpdate says about the presence reporting areas and the triggers when the
/// policy goes from `old` to `new` (TS 29.507 §4.2.3.3.1): the areas that are new or
/// changed, null for one that went, and null for the attribute when none is left. An
/// area that changed is sent whole. `triggers` is the complete new list, or null.
pub(crate) fn pra_update(
    old: Option<&Value>,
    new: Option<&Value>,
    triggers: &[String],
) -> Map<String, Value> {
    let pras = |policy: Option<&Value>| -> Map<String, Value> {
        let pras = policy.and_then(|p| p.get(PRAS)?.as_object());
        pras.cloned().unwrap_or_default()
    };
    let (old, new) = (pras(old), pras(new));
    let mut out = Map::new();
    if old == new {
        return out;
    }
    if old.is_empty() || new.is_empty() {
        let list = (!triggers.is_empty()).then(|| triggers.to_vec());
        out.insert("triggers".to_string(), list.into());
    }
    if new.is_empty() {
        out.insert(PRAS.to_string(), Value::Null);
        return out;
    }
    let mut changes: Map<String, Value> = new
        .iter()
        .filter(|(id, area)| old.get(*id) != Some(*area))
        .map(|(id, area)| (id.clone(), area.clone()))
        .collect();
    for id in old.keys().filter(|id| !new.contains_key(*id)) {
        changes.insert(id.clone(), Value::Null);
    }
    out.insert(PRAS.to_string(), Value::Object(changes));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn map(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    fn setting(list: Value) -> Result<Vec<Category>, String> {
        let root = json!({ "pcf": { "policy": { "am_categories": list } } });
        from_config_root(&serde_yaml::to_value(root).unwrap())
    }

    #[test]
    fn the_first_category_of_the_configuration_decides_each_member_2864() {
        let categories = setting(json!([
            { "category": "gold", "rfsp": 7 },
            { "category": "silver", "rfsp": 5,
              "ue_ambr": { "uplink": "1 Gbps", "downlink": "2 Gbps" } },
        ]))
        .unwrap();
        let subscribed = map(json!({ "rfsp": 2, "servAreaRes": {} }));
        let decide = |doc: Value| Value::from(decide_with(&categories, &subscribed, Some(&doc)));
        // The order of the document does not matter.
        assert_eq!(
            decide(json!({ "subscCats": ["silver", "gold"] })),
            json!({ "rfsp": 7, "servAreaRes": {},
                    "ueAmbr": { "uplink": "1 Gbps", "downlink": "2 Gbps" } })
        );
        // Without a known category, or with a document that has no list of them, the
        // subscribed values stand.
        for doc in [
            json!({}),
            json!({ "subscCats": ["bronze", 7] }),
            json!({ "subscCats": "gold" }),
            json!({ "subscCats": null, "praInfos": null }),
            json!({ "praInfos": [1] }),
        ] {
            assert_eq!(
                decide(doc.clone()),
                json!({ "rfsp": 2, "servAreaRes": {} }),
                "{doc}"
            );
        }
        assert!(decide_with(&[], &Map::new(), None).is_empty());
    }

    #[test]
    fn the_presence_reporting_areas_are_asked_for_without_a_state_2864() {
        let doc = json!({ "praInfos": {
            "11": { "praId": "11", "presenceState": "IN_AREA",
                    "trackingAreaList": [{ "tac": "000001" }] },
            "12": { "praId": "13" },
            "14": {},
            "15": "15",
        }});
        let policy = Value::from(decide_with(&[], &Map::new(), Some(&doc)));
        assert_eq!(
            policy,
            json!({ "pras": { "11": { "praId": "11",
                                      "trackingAreaList": [{ "tac": "000001" }] } } })
        );
        let mut triggers = vec!["UE_AMBR_CH".to_string()];
        set_pra_trigger(Some(&policy), &mut triggers);
        set_pra_trigger(Some(&policy), &mut triggers);
        assert_eq!(triggers, ["UE_AMBR_CH", "PRA_CH"]);
        set_pra_trigger(None, &mut triggers);
        assert_eq!(triggers, ["UE_AMBR_CH"]);
    }

    #[test]
    fn a_policy_update_has_what_changed_of_the_areas_2864() {
        let pras = |v: Value| json!({ "pras": v });
        let area = |tac: &str| json!({ "praId": "11", "trackingAreaList": [{ "tac": tac }] });
        let triggers = vec!["UE_AMBR_CH".to_string()];
        let update =
            |old: &Value, new: &Value| Value::from(pra_update(Some(old), Some(new), &triggers));
        let one = pras(json!({ "11": area("000001") }));
        assert_eq!(update(&one, &one), json!({}));
        // A changed area is sent whole, one that went is null, the trigger stays.
        assert_eq!(
            update(
                &pras(
                    json!({ "11": area("000001"), "12": { "praId": "12" }, "13": { "praId": "13" } })
                ),
                &pras(json!({ "11": area("000002"), "13": { "praId": "13" } })),
            ),
            pras(json!({ "11": area("000002"), "12": null }))
        );
        // The last one goes: the attribute is null, and the list is the rest.
        assert_eq!(
            update(&one, &json!({ "rfsp": 7 })),
            json!({ "pras": null, "triggers": ["UE_AMBR_CH"] })
        );
    }

    #[test]
    fn subscribed_values_that_are_not_well_formed_are_left_out_2864() {
        let mut subscribed = map(json!({ "rfsp": 2 }));
        let ambr = json!({ "uplink": "1 Gbps", "downlink": "2 Gbps" });
        let area = json!({ "restrictionType": "ALLOWED_AREAS", "areas": [] });
        let request = json!({ "rfsp": 257, "ueAmbr": ambr, "servAreaRes": area });
        take_subscribed(&mut subscribed, &request, "id");
        let taken = map(json!({ "rfsp": 2, "ueAmbr": ambr, "servAreaRes": area }));
        assert_eq!(subscribed, taken);
        for bad in [
            json!({ "rfsp": 0 }),
            json!({ "rfsp": "7" }),
            json!({ "rfsp": null }),
            json!({ "ueAmbr": { "uplink": "1 Gbps" } }),
            json!({ "ueAmbr": { "uplink": "fast", "downlink": "1 Gbps" } }),
            json!({ "servAreaRes": { "areas": [] } }),
            json!({ "servAreaRes": [] }),
        ] {
            take_subscribed(&mut subscribed, &bad, "id");
            assert_eq!(subscribed, taken, "{bad}");
        }
    }

    #[test]
    fn the_setting_is_refused_unless_it_is_well_formed_2864() {
        let parse = |yaml: &str| from_config_root(&serde_yaml::from_str(yaml).unwrap());
        assert_eq!(parse("pcf: {}"), Ok(vec![]));
        assert_eq!(parse("pcf: { policy: { am_categories: ~ } }"), Ok(vec![]));
        let good = parse(
            r#"pcf: { policy: { am_categories: [{ category: gold, rfsp: 256, service_area: {
               restrictionType: NOT_ALLOWED_AREAS, areas: [{ tacs: ["000001", "00ff"] },
               { areaCode: north }], maxNumOfTAs: 4 } }] } }"#,
        );
        assert_eq!(good.map(|c| c.len()), Ok(1));
        for bad in [
            "gold",
            "[gold]",
            "[{ rfsp: 7 }]",
            "[{ category: 7, rfsp: 7 }]",
            r#"[{ category: "", rfsp: 7 }]"#,
            "[{ category: gold }]",
            "[{ category: gold, rfsp: 0 }]",
            "[{ category: gold, rfsp: 257 }]",
            r#"[{ category: gold, rfsp: "7" }]"#,
            "[{ category: gold, rfspIndex: 7 }]",
            "[{ category: gold, rfsp: 7 }, { category: gold, rfsp: 8 }]",
            "[{ category: gold, ue_ambr: { uplink: 1 Gbps } }]",
            "[{ category: gold, ue_ambr: { uplink: 1000, downlink: 1000 } }]",
            "[{ category: gold, service_area: { restrictionType: ALLOWED_AREAS } }]",
            "[{ category: gold, service_area: { restrictionType: ALLOWED, areas: [] } }]",
            "[{ category: gold, service_area: { restrictionType: ALLOWED_AREAS, areas: [{}] } }]",
            "[{ category: gold, service_area: { restrictionType: ALLOWED_AREAS, areas: [{ tacs: [100001] }] } }]",
            "[{ category: gold, service_area: { type: ALLOWED_AREAS } }]",
        ] {
            let err = parse(&format!("pcf: {{ policy: {{ am_categories: {bad} }} }}")).expect_err(bad);
            assert!(err.contains("pcf.policy.am_categories"), "{bad}: {err}");
        }
    }
}
