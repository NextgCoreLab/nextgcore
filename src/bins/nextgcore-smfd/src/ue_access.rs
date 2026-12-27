//! What the AMF says of a session's access, for the PCF (#2721, #2722, #2727).
//!
//! The SM policy create carries it (TS 29.512 §4.2.2.2). When a later request of the AMF
//! changes it, the PCF is told if it provisioned the trigger for that (§4.2.6.4). A value
//! that was not known before is recorded and is no change.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::context::PolicyBinding;
use crate::{lookup_policy_binding, session_modification, spawn_pcf_update};

/// Each member as the AMF last gave it.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct UeAccess {
    access_type: Option<String>,
    rat_type: Option<String>,
    /// A `PlmnIdNid`.
    serving_network: Option<Value>,
    /// A `UserLocation`.
    location: Option<Value>,
    serving_nf_id: Option<String>,
    guami: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    time_zone: Option<String>,
}

impl UeAccess {
    /// From an SmContextCreateData. The GUAMI names the serving PLMN when `servingNetwork`
    /// does not.
    pub fn of_create(body: &Value) -> Self {
        let mut access = Self::default();
        access.take(body);
        access.serving_network =
            (access.serving_network).or_else(|| network(&body["guami"]["plmnId"]));
        access
    }

    /// Take what `body` has. Returns the policy control request triggers that it meets.
    fn take(&mut self, body: &Value) -> Vec<&'static str> {
        let before = self.clone();
        let text = |member: &str| {
            let value = body[member].as_str().filter(|s| !s.is_empty());
            value.map(str::to_string)
        };
        let object = |member: &str| {
            let value = body[member].as_object().filter(|o| !o.is_empty());
            value.map(|o| Value::Object(o.clone()))
        };
        self.access_type = text("anType").or(self.access_type.take());
        self.rat_type = text("ratType").or(self.rat_type.take());
        self.serving_network = network(&body["servingNetwork"]).or(self.serving_network.take());
        self.location = object("ueLocation").or(self.location.take());
        self.serving_nf_id = text("servingNfId").or(self.serving_nf_id.take());
        self.guami = object("guami").or(self.guami.take());
        self.time_zone = text("ueTimeZone").or(self.time_zone.take());

        let another_access = differs(&before.access_type, &self.access_type);
        let another_amf = differs(&before.serving_nf_id, &self.serving_nf_id);
        // What belongs to the one before, and was not given again.
        if another_access && text("ratType").is_none() {
            self.rat_type = None;
        }
        if another_amf && object("guami").is_none() {
            self.guami = None;
        }
        let (was, is) = (before.location.as_ref(), self.location.as_ref());
        [
            ("AC_TY_CH", another_access),
            ("RAT_TY_CH", differs(&before.rat_type, &self.rat_type)),
            (
                "PLMN_CH",
                differs(&before.serving_network, &self.serving_network),
            ),
            ("SCNN_CH", another_amf),
            (
                "SAREA_CH",
                differs(&was.and_then(tracking_area), &is.and_then(tracking_area)),
            ),
            ("SCELL_CH", differs(&was.and_then(cell), &is.and_then(cell))),
        ]
        .into_iter()
        .filter_map(|(trigger, met)| met.then_some(trigger))
        .collect()
    }

    /// The attributes of an SmPolicyContextData for all that is known.
    pub fn attributes(&self) -> Map<String, Value> {
        let mut to = Map::new();
        for trigger in ["AC_TY_CH", "PLMN_CH", "SCNN_CH", "SAREA_CH"] {
            self.put(trigger, &mut to);
        }
        to
    }

    /// For the CHF (#2737): the members of a `PDUContainerInformation` (TS 32.291
    /// §6.1.6.2.2.9), and what a change of each condition is seen by.
    pub fn for_charging(&self) -> (Map<String, Value>, BTreeMap<String, Value>) {
        let (mut shown, mut compared) = (Map::new(), BTreeMap::new());
        let mut put = |name: &str, member: &str, value: &Value| {
            if !member.is_empty() {
                shown.insert(member.into(), value.clone());
            }
            compared.insert(name.to_string(), value.clone());
        };
        if let Some(zone) = &self.time_zone {
            put("timeZone", "uetimeZone", &json!(zone));
        }
        if let Some(rat) = &self.rat_type {
            put("ratType", "rATType", &json!(rat));
        }
        if let Some(network) = &self.serving_network {
            put("plmn", "", network);
        }
        for (name, id) in [
            ("tai", self.location.as_ref().and_then(tracking_area)),
            ("cell", self.location.as_ref().and_then(cell)),
        ] {
            if let Some(id) = id {
                put(name, "", &id);
            }
        }
        if let Some(nf) = &self.serving_nf_id {
            compared.insert("amf".into(), json!(nf));
        }
        if let Some(location) = &self.location {
            shown.insert("userLocationInformation".into(), location.clone());
        }
        let mut amf = json!({ "nodeFunctionality": "AMF" });
        if let Some(nf) = &self.serving_nf_id {
            amf["nFName"] = json!(nf);
        }
        let plmn = self.guami.as_ref().map(|g| &g["plmnId"]);
        if let Some(plmn) = plmn.or(self.serving_network.as_ref()) {
            amf["nFPLMNID"] = json!({ "mcc": plmn["mcc"], "mnc": plmn["mnc"] });
        }
        if self.serving_nf_id.is_some() || self.guami.is_some() {
            let mut node = json!({ "servingNetworkFunctionInformation": amf });
            if let Some(id) = self.guami.as_ref().and_then(|g| g["amfId"].as_str()) {
                node["aMFId"] = json!(id);
            }
            shown.insert("servingNodeID".into(), json!([node]));
        }
        (shown, compared)
    }

    /// The attributes that a report of `trigger` has (TS 29.512 §4.2.4.2, §5.6.3.6).
    fn put(&self, trigger: &str, to: &mut Map<String, Value>) {
        let mut put = |name: &str, value: Option<Value>| {
            if let Some(value) = value {
                to.insert(name.to_string(), value);
            }
        };
        match trigger {
            "AC_TY_CH" => {
                put("accessType", self.access_type.clone().map(Value::from));
                put("ratType", self.rat_type.clone().map(Value::from));
            }
            "RAT_TY_CH" => put("ratType", self.rat_type.clone().map(Value::from)),
            "PLMN_CH" => put("servingNetwork", self.serving_network.clone()),
            "SCNN_CH" => {
                let mut id = Map::new();
                if let Some(nf) = &self.serving_nf_id {
                    id.insert("servNfInstId".into(), json!(nf));
                }
                if let Some(guami) = &self.guami {
                    id.insert("guami".into(), guami.clone());
                }
                put("servNfId", (!id.is_empty()).then_some(Value::Object(id)));
            }
            _ => put("userLocationInfo", self.location.clone()),
        }
    }
}

/// Both are known, and they are not the same.
fn differs<T: PartialEq>(before: &Option<T>, now: &Option<T>) -> bool {
    matches!((before, now), (Some(b), Some(n)) if b != n)
}

/// A `PlmnIdNid` with no other member, so that two are equal when they name the same network.
fn network(id: &Value) -> Option<Value> {
    let digits = |member: &str, from: usize| {
        let value = id[member].as_str()?;
        let good = (from..=3).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_digit());
        good.then_some(value)
    };
    let mut network = json!({ "mcc": digits("mcc", 3)?, "mnc": digits("mnc", 2)? });
    if let Some(nid) = id["nid"].as_str().filter(|n| !n.is_empty()) {
        network["nid"] = json!(nid);
    }
    Some(network)
}

fn tracking_area(location: &Value) -> Option<Value> {
    let areas = [
        ("nrLocation", "tai"),
        ("eutraLocation", "tai"),
        ("n3gaLocation", "n3gppTai"),
    ];
    first_of(location, &areas)
}

fn cell(location: &Value) -> Option<Value> {
    first_of(
        location,
        &[("nrLocation", "ncgi"), ("eutraLocation", "ecgi")],
    )
}

fn first_of(location: &Value, members: &[(&str, &str)]) -> Option<Value> {
    let mut found = members.iter().map(|(access, id)| &location[access][id]);
    found.find(|v| v.is_object()).cloned()
}

/// The AMF's SmContextUpdateData `body` was accepted: record the access it names, and report
/// to the PCF what it asked to hear of.
pub(crate) fn updated(sm_context_ref: &str, body: &Value) {
    // The UE is not at the target of a handover before that is completed.
    let moving = matches!(
        body["hoState"].as_str(),
        Some("PREPARING" | "PREPARED" | "CANCELLED")
    );
    if moving || body["release"] == true {
        return;
    }
    let mut said = body.clone();
    // `record_serving_amf`: only with both is it a change of the AMF.
    if !body["smContextStatusUri"].is_string() {
        said["servingNfId"] = Value::Null;
        said["guami"] = Value::Null;
    }
    let Some(binding) = lookup_policy_binding(sm_context_ref) else {
        return;
    };
    let mut access = binding.access.clone();
    access.take(&said);
    if access == binding.access {
        return;
    }
    let mut met = Vec::new();
    let stored = session_modification::update_binding(sm_context_ref, |b| {
        met = b.access.take(&said);
    });
    let Some(binding) = stored else {
        return;
    };
    crate::charging_session::wake(binding.usage.smf_seid);
    let Some(association) = binding.sm_policy() else {
        return;
    };
    if report(&binding, &met).is_none() {
        return;
    }
    log::info!("ref={sm_context_ref}: the access of the session changed: {met:?}");
    // Made again for each attempt: a report sent late says what is true then.
    let body = move |b: &PolicyBinding| report(b, &met);
    spawn_pcf_update(sm_context_ref, association, "access change", body);
}

/// The Npcf_SMPolicyControl_Update for those of `met` that the PCF provisioned.
fn report(binding: &PolicyBinding, met: &[&str]) -> Option<Value> {
    let provisioned = &binding.pcc_decisions.policy_ctrl_req_triggers;
    let asked = |t: &&&str| provisioned.iter().any(|p| p == **t);
    let met: Vec<&str> = met.iter().filter(asked).copied().collect();
    if met.is_empty() {
        return None;
    }
    let mut body = Map::new();
    for trigger in &met {
        binding.access.put(trigger, &mut body);
    }
    body.insert("repPolicyCtrlReqTriggers".into(), json!(met));
    Some(Value::Object(body))
}
