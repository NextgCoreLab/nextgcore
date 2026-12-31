//! The Access and Mobility policy of the PCF for a UE (Npcf_AMPolicyControl, TS 29.507): what
//! the AMF tells the PCF, and what of its answers and notifications is in use.
//!
//! The PCF decides on the subscribed service area, RFSP index and UE-AMBR. What it answers is
//! used in place of the subscribed value (TS 23.501 §5.3.4.1.2, §5.3.4.3.1), for as long as
//! the policy association exists.

use std::collections::BTreeMap;

use serde_json::{json, Map, Value};

use crate::context::{amf_self, AmfContext, AmfUe, Bitrate, Tai5gs, UecmGuami};
use crate::mobility_restrictions::{service_area_is_enforceable, Restrictions};
use crate::namf_server::{tai_json, user_location_json};
use crate::ngap_path::parse_bitrate_bps;
use crate::sbi_path::AmDataResponse;

const SERVICE_AREA: &str = "servAreaRes";
const RFSP: &str = "rfsp";
/// The RFSP index in the Access and Mobility Subscription data (TS 29.503 §6.1.6.2.4).
pub(crate) const SUBSCRIBED_RFSP: &str = "rfspIndex";
const UE_AMBR: &str = "ueAmbr";
const TRIGGERS: &str = "triggers";
const PRAS: &str = "pras";

/// The feature UE-AMBR_Authorization (TS 29.507 Table 5.8-1, number 3): the one that this AMF
/// supports.
const UE_AMBR_AUTHORIZATION: u64 = 1 << 2;

/// The policy of a UE's association. A member that is `None` was not decided by the PCF: the
/// subscribed value is in use.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct AmPolicy {
    service_area: Option<Value>,
    rfsp: Option<u16>,
    ue_ambr: Option<Bitrate>,
    /// The PCF supports UE-AMBR_Authorization too.
    decides_ue_ambr: bool,
    triggers: Vec<String>,
    /// The presence reporting areas by their id, and the state last reported of each.
    pras: Map<String, Value>,
    presence: BTreeMap<String, String>,
    /// The tracking area that the PCF knows.
    tai: Option<Tai5gs>,
}

impl AmPolicy {
    /// The policy in the PCF's `answer` to the create for a UE in `tai`. What the AMF cannot
    /// apply is left out, with a warning.
    pub(crate) fn of_answer(answer: &Value, tai: &Tai5gs) -> Self {
        let features = answer["suppFeat"].as_str().unwrap_or_default();
        let features = u64::from_str_radix(features, 16).unwrap_or(0);
        let mut policy = Self {
            decides_ue_ambr: features & UE_AMBR_AUTHORIZATION != 0,
            tai: Some(tai.clone()),
            ..Self::default()
        };
        warn_left_out(&policy.apply(answer));
        policy
    }

    /// Apply a `PolicyUpdate`, or the same members of a `PolicyAssociation` (TS 29.507
    /// §4.2.3.3.1). The names of the members that cannot be applied: those are as before.
    fn apply(&mut self, update: &Value) -> Vec<&'static str> {
        let mut left_out = Vec::new();
        if let Some(area) = update.get(SERVICE_AREA) {
            if service_area_is_enforceable(area) {
                self.service_area = Some(area.clone());
            } else {
                left_out.push(SERVICE_AREA);
            }
        }
        if let Some(value) = update.get(RFSP) {
            match rfsp_index(value) {
                Some(index) => self.rfsp = Some(index),
                None => left_out.push(RFSP),
            }
        }
        if let Some(value) = update.get(UE_AMBR) {
            match ambr(value) {
                Some(ambr) => self.ue_ambr = Some(ambr),
                None => left_out.push(UE_AMBR),
            }
        }
        match update.get(TRIGGERS) {
            None => {}
            Some(Value::Null) => self.triggers.clear(),
            Some(list) => match serde_json::from_value(list.clone()) {
                Ok(triggers) => self.triggers = triggers,
                Err(_) => left_out.push(TRIGGERS),
            },
        }
        match update.get(PRAS) {
            None => {}
            Some(Value::Null) => {
                self.pras.clear();
                self.presence.clear();
            }
            Some(Value::Object(areas)) if areas.values().all(|a| a.is_null() || a.is_object()) => {
                for (id, area) in areas {
                    self.change_pra(id, area);
                }
            }
            Some(_) => left_out.push(PRAS),
        }
        left_out
    }

    /// Add, change or, with null, remove a presence reporting area. The state last reported of
    /// one that is changed or repeated stays: a state is sent "if not previously provided", or
    /// when it "has changed" (TS 29.507 §4.2.3.1).
    fn change_pra(&mut self, id: &str, change: &Value) {
        let Some(members) = change.as_object() else {
            self.pras.remove(id);
            self.presence.remove(id);
            return;
        };
        let area = self.pras.entry(id).or_insert_with(|| json!({}));
        for (member, value) in members {
            area[member.as_str()] = value.clone();
        }
    }

    fn has_trigger(&self, trigger: &str) -> bool {
        self.triggers.iter().any(|t| t == trigger)
    }
}

fn warn_left_out(members: &[&str]) {
    if !members.is_empty() {
        log::warn!(
            "AM policy of the PCF: {} cannot be applied and is left out (TS 29.507 §4.2.2.3)",
            members.join(", ")
        );
    }
}

/// An `RfspIndex` (TS 29.571 §5.4.2).
fn rfsp_index(value: &Value) -> Option<u16> {
    let index = u16::try_from(value.as_u64()?).ok()?;
    (1..=256).contains(&index).then_some(index)
}

fn ambr(value: &Value) -> Option<Bitrate> {
    let rate = |member: &str| value[member].as_str().and_then(parse_bitrate_bps);
    Some(Bitrate {
        downlink: rate("downlink")?,
        uplink: rate("uplink")?,
    })
}

/// The RFSP index in use: the PCF's, or the subscribed one (TS 23.501 §5.3.4.3.1).
pub fn rfsp(ue: &AmfUe) -> Option<u16> {
    let decided = ue.am_policy.as_ref().and_then(|p| p.rfsp);
    decided.or_else(|| subscribed_rfsp(ue.am_data.as_ref()?))
}

/// What the NG-RAN node gets for the UE: the RFSP index and the UE-AMBR in use.
pub(crate) fn for_gnb(ue: &AmfUe) -> (Option<u16>, Bitrate) {
    (rfsp(ue), ue.ue_ambr.clone())
}

/// The service area restriction that the PCF decided on.
pub(crate) fn service_area(ue: &AmfUe) -> Option<&Value> {
    ue.am_policy.as_ref()?.service_area.as_ref()
}

/// Put the PCF's UE-AMBR in the place of the subscribed one, which `ue` has now.
pub(crate) fn enforce_ue_ambr(ue: &mut AmfUe) {
    if let Some(ambr) = ue.am_policy.as_ref().and_then(|p| p.ue_ambr.clone()) {
        ue.ue_ambr = ambr;
        ue.cap_ue_ambr_for_redcap();
    }
}

/// The policy association has ended: the subscribed values are in use.
pub(crate) fn forget(ue: &mut AmfUe) {
    let had_ambr = ue.am_policy.take().is_some_and(|p| p.ue_ambr.is_some());
    if let Some(doc) = ue.am_data.clone().filter(|_| had_ambr) {
        let supi = ue.supi.clone().unwrap_or_default();
        crate::sdm_notify::adopt_am_data(&supi, ue, doc);
    }
}

/// The `PolicyAssociationRequest` for `ue`, the subscriber `supi` (TS 29.507 §4.2.2.1), with what the UDM answered.
pub(crate) fn create_request(
    ue: &AmfUe,
    supi: &str,
    am_data: &AmDataResponse,
    serving_plmn: (&str, &str),
    guami: &UecmGuami,
    notification_uri: &str,
) -> Value {
    let is_3gpp = matches!(ue.access_type, 0 | 1);
    let mut request = json!({
        "notificationUri": notification_uri,
        "supi": supi,
        "accessType": if is_3gpp { "3GPP_ACCESS" } else { "NON_3GPP_ACCESS" },
        "ratType": ue.rat_type(),
        "servingPlmn": { "mcc": serving_plmn.0, "mnc": serving_plmn.1 },
        "guami": {
            "plmnId": { "mcc": guami.mcc, "mnc": guami.mnc },
            "amfId": guami.amf_id,
        },
        "suppFeat": format!("{UE_AMBR_AUTHORIZATION:x}"),
    });
    let subscribed = &am_data.document;
    let is_list = |v: &Value| v.as_array().is_some_and(|l| !l.is_empty());
    let optional = [
        ("gpsi", am_data.gpsi.as_ref().map(|gpsi| json!(gpsi))),
        ("pei", ue.pei.as_ref().map(|pei| json!(pei))),
        // Both members of an `NrLocation` or `EutraLocation` are mandatory.
        (
            "userLoc",
            (ue.nr_cgi.cell_id != 0).then(|| user_location_json(ue)),
        ),
        (
            "groupIds",
            Some(subscribed["internalGroupIds"].clone()).filter(is_list),
        ),
        (
            SERVICE_AREA,
            Some(subscribed["serviceAreaRestriction"].clone()).filter(Value::is_object),
        ),
        (RFSP, subscribed_rfsp(subscribed).map(|index| json!(index))),
        (UE_AMBR, subscribed_ue_ambr(subscribed)),
    ];
    for (member, value) in optional {
        if let Some(value) = value {
            request[member] = value;
        }
    }
    request
}

/// The subscribed RFSP index of the Access and Mobility Subscription data, when it is valid.
fn subscribed_rfsp(am_data: &Value) -> Option<u16> {
    rfsp_index(&am_data[SUBSCRIBED_RFSP])
}

/// Whether the AMF can use the subscribed RFSP index of `am_data`, or there is none.
pub(crate) fn subscribed_rfsp_is_usable(am_data: &Value) -> bool {
    am_data.get(SUBSCRIBED_RFSP).is_none() || subscribed_rfsp(am_data).is_some()
}

/// The subscribed UE-AMBR of the Access and Mobility Subscription data, when it is valid.
fn subscribed_ue_ambr(am_data: &Value) -> Option<Value> {
    let value = &am_data["subscribedUeAmbr"];
    ambr(value).map(|_| value.clone())
}

/// What to report to the PCF after the subscription of `ue` changed, which had `before`
/// (TS 29.507 §4.2.3.1 items 3, 4 and 14). A restriction that ended is an empty one
/// (§4.2.2.3.1). An RFSP index that ended is not reported: `RFSP_CH` comes with an index
/// (Table 5.6.2.4-1), and no value stands for none.
pub(crate) fn subscription_change(before: &Value, ue: &AmfUe) -> Option<Value> {
    let policy = ue.am_policy.as_ref()?;
    let subscribed = ue.am_data.as_ref()?;
    let mut triggers = Vec::new();
    let mut report = json!({});
    let area = &subscribed["serviceAreaRestriction"];
    if before["serviceAreaRestriction"] != *area {
        triggers.push("SERV_AREA_CH");
        report[SERVICE_AREA] = Some(area.clone())
            .filter(Value::is_object)
            .unwrap_or(json!({}));
    }
    let index = subscribed_rfsp(subscribed);
    if let Some(now) = index.filter(|_| index != subscribed_rfsp(before)) {
        triggers.push("RFSP_CH");
        report[RFSP] = json!(now);
    }
    let ambr = subscribed_ue_ambr(subscribed).filter(|_| policy.decides_ue_ambr);
    if let Some(now) = ambr.filter(|now| subscribed_ue_ambr(before).as_ref() != Some(now)) {
        triggers.push("UE_AMBR_CH");
        report[UE_AMBR] = now;
    }
    if triggers.is_empty() {
        return None;
    }
    report[TRIGGERS] = json!(triggers);
    Some(report)
}

/// What the PCF subscribed to and does not know yet: the tracking area, and the presence in
/// its reporting areas (TS 29.507 §4.2.3.2). It is taken to be reported then.
pub(crate) fn observe(ue: &mut AmfUe) -> Option<Value> {
    let mut policy = ue.am_policy.take()?;
    let mut triggers = Vec::new();
    let mut report = json!({});
    if policy.tai.as_ref() != Some(&ue.nr_tai) {
        policy.tai = Some(ue.nr_tai.clone());
        if policy.has_trigger("LOC_CH") && ue.nr_cgi.cell_id != 0 {
            triggers.push("LOC_CH");
            report["userLoc"] = user_location_json(ue);
        }
    }
    if policy.has_trigger("PRA_CH") {
        let mut statuses = Map::new();
        for (id, area) in &policy.pras {
            let state = presence(area, ue);
            if policy.presence.get(id).map(String::as_str) != Some(state) {
                statuses.insert(id.clone(), json!({ "praId": id, "presenceState": state }));
                policy.presence.insert(id.clone(), state.to_string());
            }
        }
        if !statuses.is_empty() {
            triggers.push("PRA_CH");
            report["praStatuses"] = Value::Object(statuses);
        }
    }
    ue.am_policy = Some(policy);
    if triggers.is_empty() {
        return None;
    }
    report[TRIGGERS] = json!(triggers);
    Some(report)
}

/// The `PresenceState` (TS 29.571 §5.4.3.20) of `ue` in a presence reporting area, which is
/// given by its tracking areas and cells. Of one given otherwise it is not known.
fn presence(area: &Value, ue: &AmfUe) -> &'static str {
    let listed = |member: &str| area[member].as_array().into_iter().flatten();
    let (cells, cell_id) = if ue.nr_cgi.eutra {
        ("ecgiList", "eutraCellId")
    } else {
        ("ncgiList", "nrCellId")
    };
    let here = [
        ("trackingAreaList", "tac", tai_json(&ue.nr_tai)),
        (cells, cell_id, ue.nr_cgi.to_json()),
    ];
    // A TAC has 4 or 6 digits, of either case.
    let number = |v: &Value| u64::from_str_radix(v.as_str()?, 16).ok();
    let is_in = here.iter().any(|(member, code, own)| {
        listed(member)
            .any(|a| a["plmnId"] == own["plmnId"] && number(&a[*code]) == number(&own[*code]))
    });
    let is_known = ["trackingAreaList", "ncgiList", "ecgiList"]
        .iter()
        .any(|m| listed(m).next().is_some())
        && listed("globalRanNodeIdList").next().is_none()
        && listed("globaleNbIdList").next().is_none();
    match (is_in, is_known) {
        (true, _) => "IN_AREA",
        (false, true) => "OUT_OF_AREA",
        (false, false) => "UNKNOWN",
    }
}

/// What of the policy and the subscription is in use at the NG-RAN node and the UE.
#[derive(PartialEq)]
pub(crate) struct InUse {
    restrictions: Restrictions,
    rfsp: Option<u16>,
    ue_ambr: Bitrate,
}

impl InUse {
    pub(crate) fn by(ue: &AmfUe) -> Self {
        Self {
            restrictions: Restrictions::in_use(ue),
            rfsp: rfsp(ue),
            ue_ambr: ue.ue_ambr.clone(),
        }
    }

    pub(crate) fn restrictions_differ(&self, now: &Self) -> bool {
        self.restrictions != now.restrictions
    }

    /// Have the NGAP task tell the NG-RAN node and the UE `id` what is not as before.
    pub(crate) fn queue_changes(&self, ctx: &AmfContext, id: u64, now: &Self) {
        if self.rfsp != now.rfsp || self.ue_ambr != now.ue_ambr {
            ctx.ue_ambr_modification_add(id);
        }
        if self.restrictions != now.restrictions {
            ctx.service_area_update_add(id);
        }
    }
}

/// What became of a `PolicyUpdate`.
#[derive(Debug, PartialEq)]
pub(crate) enum Taken {
    /// In use. What could not be applied was left out.
    Applied,
    /// The UE does not hold that policy association.
    NotHeld,
    /// Nothing is applied, because these members cannot be.
    Refused(Vec<&'static str>),
}

/// Apply the PCF's `update` of the policy association `id` to the UE held as `ue_id`: all of
/// it, or with `in_part` what can be applied.
pub(crate) fn take(ue_id: u64, id: &str, update: &Value, in_part: bool) -> Taken {
    let ctx = amf_self();
    let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
    let mut report = None;
    let mut change = None;
    let taken = ctx.ue_store().with_mut(ue_id, |state| {
        if !state.holds_am_policy_association(id) {
            return Taken::NotHeld;
        }
        let ue = &mut state.amf_ue;
        let mut policy = ue.am_policy.clone().unwrap_or_default();
        let left_out = policy.apply(update);
        if !in_part && !left_out.is_empty() {
            return Taken::Refused(left_out);
        }
        warn_left_out(&left_out);
        let before = InUse::by(ue);
        ue.am_policy = Some(policy);
        enforce_ue_ambr(ue);
        change = Some((before, InUse::by(ue), ue.clone()));
        report = observe(ue).map(|changes| (ue.clone(), changes));
        Taken::Applied
    });
    let changed = change.and_then(|(before, now, ue)| {
        before.queue_changes(&ctx, ue_id, &now);
        before.restrictions_differ(&now).then_some(ue)
    });
    drop(ctx);
    if let Some(ue) = changed {
        crate::namf_server::fire_area_reachability(&ue);
    }
    if let Some((ue, changes)) = report {
        spawn_report(&ue, changes);
    }
    taken.unwrap_or(Taken::NotHeld)
}

/// Apply the PCF's answer to an update of the policy association `id` of `supi`.
pub(crate) fn take_answer(supi: &str, id: &str, answer: &Value) {
    let ue = {
        let ctx = amf_self();
        let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
        ctx.ue_store().find_by_supi(supi)
    };
    let taken = ue.map(|(ue_id, _)| take(ue_id, id, answer, true));
    if taken != Some(Taken::Applied) {
        log::info!("AM policy association {id} ended before the PCF answered its update");
    }
}

/// Report `changes` to the PCF that holds the policy association of `ue`, off the caller's
/// task, and apply its answer. If that PCF does not have the association any more, the UE gets a
/// new one ([`crate::am_policy_renewal`]).
pub(crate) fn spawn_report(ue: &AmfUe, changes: Value) {
    let (Some(supi), Some(id)) = (ue.supi.clone(), ue.policy_association.id.clone()) else {
        return;
    };
    let pcf = ue.policy_association.pcf.clone();
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    #[cfg(test)]
    if pcf.is_none() {
        crate::test_support::assert_pcf_env_lock_held();
    }
    handle.spawn(async move {
        let answer = async {
            let (host, port) = crate::sbi_path::policy_pcf(pcf).await?;
            crate::sbi_path::retry_peer_update("AM policy update", || {
                crate::sbi_path::call_pcf_am_policy_update(&host, port, &id, &changes)
            })
            .await
        };
        match answer.await {
            Ok(answer) => take_answer(&supi, &id, &answer),
            Err(e) => {
                log::warn!("AM policy association {id}: change not reported: {e}");
                if crate::am_policy_renewal::is_lost(&e) {
                    crate::am_policy_renewal::renew(&supi, &id, None).await;
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::PlmnId;

    fn ue() -> AmfUe {
        let mut ue = AmfUe::default();
        ue.nr_tai.plmn_id = PlmnId::new("001", "01");
        ue.nr_tai.tac = 1;
        ue.nr_cgi.plmn_id = PlmnId::new("001", "01");
        ue.nr_cgi.cell_id = 0x12;
        ue
    }

    /// Null takes the triggers and the areas back, and an area alone. No other member has a
    /// null.
    #[test]
    fn an_update_changes_only_what_it_has_2832() {
        let mut policy = AmPolicy::default();
        let first = json!({
            "rfsp": 256,
            "triggers": ["LOC_CH"],
            "pras": { "a": { "praId": "a" }, "b": { "praId": "b" } },
        });
        assert_eq!(policy.apply(&first), [""; 0]);
        assert_eq!(policy.rfsp, Some(256));
        policy.presence.insert("a".into(), "IN_AREA".into());
        policy.presence.insert("b".into(), "IN_AREA".into());

        let ncgi = json!([{ "nrCellId": "1" }]);
        let second = json!({ "pras": { "a": null, "b": { "ncgiList": ncgi } } });
        assert_eq!(policy.apply(&second), [""; 0]);
        assert_eq!(
            (policy.rfsp, policy.has_trigger("LOC_CH")),
            (Some(256), true)
        );
        let left = json!({ "b": { "praId": "b", "ncgiList": ncgi } });
        assert_eq!(Value::Object(policy.pras.clone()), left);
        let reported = BTreeMap::from([("b".to_string(), "IN_AREA".to_string())]);
        assert_eq!(policy.presence, reported, "only of the area that is left");

        let nulls = json!({
            "rfsp": null, "ueAmbr": null, "servAreaRes": null, "triggers": null, "pras": null,
        });
        assert_eq!(policy.apply(&nulls), [SERVICE_AREA, RFSP, UE_AMBR]);
        assert_eq!(policy.rfsp, Some(256));
        assert!(policy.triggers.is_empty() && policy.pras.is_empty());
        assert!(policy.presence.is_empty());
    }

    #[test]
    fn the_presence_follows_the_lists_of_the_area_2832() {
        let plmn = json!({ "mcc": "001", "mnc": "01" });
        let ta = |tac: &str| json!([{ "plmnId": plmn, "tac": tac }]);
        let cell = |id: &str| json!([{ "plmnId": plmn, "nrCellId": id }]);
        let in_eutra = |id: &str| json!([{ "plmnId": plmn, "eutraCellId": id }]);
        let foreign = json!([{ "plmnId": { "mcc": "002", "mnc": "01" }, "tac": "000001" }]);
        for (area, state) in [
            (json!({ "trackingAreaList": ta("000001") }), "IN_AREA"),
            (json!({ "trackingAreaList": ta("0001") }), "IN_AREA"),
            (json!({ "trackingAreaList": ta("000002") }), "OUT_OF_AREA"),
            (json!({ "trackingAreaList": foreign }), "OUT_OF_AREA"),
            (json!({ "ncgiList": cell("000000012") }), "IN_AREA"),
            (json!({ "ncgiList": cell("000000013") }), "OUT_OF_AREA"),
            (json!({ "ecgiList": in_eutra("0000012") }), "OUT_OF_AREA"),
            (
                json!({ "trackingAreaList": ta("000002"), "ncgiList": cell("000000012") }),
                "IN_AREA",
            ),
            (
                json!({ "trackingAreaList": ta("000002"), "globalRanNodeIdList": [{}] }),
                "UNKNOWN",
            ),
            (json!({ "praId": "x" }), "UNKNOWN"),
        ] {
            assert_eq!(presence(&area, &ue()), state, "{area}");
        }
        // #2690: the same UE in an E-UTRA cell.
        let mut ue = ue();
        ue.nr_cgi.eutra = true;
        for (area, state) in [
            (json!({ "ecgiList": in_eutra("0000012") }), "IN_AREA"),
            (json!({ "ecgiList": in_eutra("0000013") }), "OUT_OF_AREA"),
            (json!({ "ncgiList": cell("000000012") }), "OUT_OF_AREA"),
        ] {
            assert_eq!(presence(&area, &ue), state, "{area}");
        }
    }

    /// The policy outlives a restart of the AMF in the UE's record.
    #[test]
    fn a_policy_is_the_same_from_its_record_2832() {
        let answer = json!({
            "servAreaRes": { "restrictionType": "ALLOWED_AREAS", "areas": [] },
            "rfsp": 7,
            "ueAmbr": { "downlink": "10 Mbps", "uplink": "5 Mbps" },
            "triggers": ["LOC_CH"],
            "pras": { "a": { "praId": "a" } },
            "suppFeat": "4",
        });
        let policy = AmPolicy::of_answer(&answer, &ue().nr_tai);
        assert!(policy.decides_ue_ambr && policy.ue_ambr.is_some());
        let record = serde_json::to_string(&policy).expect("json");
        let restored: AmPolicy = serde_json::from_str(&record).expect("a policy");
        assert_eq!(restored, policy);
    }

    /// A PCF without the feature is not asked about a changed UE-AMBR.
    #[test]
    fn only_a_pcf_with_the_feature_gets_a_changed_ue_ambr_2832() {
        let ambr = |dl: &str| json!({ "subscribedUeAmbr": { "downlink": dl, "uplink": "1 Mbps" } });
        for (features, before, reported) in [
            ("4", "1 Mbps", true),
            ("4", "2 Mbps", false),
            ("3", "1 Mbps", false),
            ("", "1 Mbps", false),
        ] {
            let mut ue = ue();
            ue.am_data = Some(ambr("2 Mbps"));
            let answer = json!({ "suppFeat": features });
            ue.am_policy = Some(Box::new(AmPolicy::of_answer(&answer, &ue.nr_tai)));
            let change = subscription_change(&ambr(before), &ue);
            assert_eq!(change.is_some(), reported, "{features:?} {before}");
        }
    }

    /// TS 29.507 §4.2.3.1 item 4: each new subscribed RFSP index is reported, whatever the
    /// features of the PCF. The end of one is not: there is no index to report.
    #[test]
    fn a_new_subscribed_rfsp_index_is_reported_3885() {
        let of = |index: Value| json!({ "rfspIndex": index });
        for (before, now, reported) in [
            (of(json!(9)), of(json!(3)), Some(3)),
            (json!({}), of(json!(256)), Some(256)),
            (of(json!(0)), of(json!(1)), Some(1)),
            (of(json!(3)), of(json!(3)), None),
            (of(json!(9)), json!({}), None),
        ] {
            let mut ue = ue();
            ue.am_data = Some(now.clone());
            let change = subscription_change(&before, &ue);
            assert_eq!(change, None, "without a policy association");
            ue.am_policy = Some(Box::default());
            let change = subscription_change(&before, &ue);
            let report = reported.map(|i| json!({ "triggers": ["RFSP_CH"], "rfsp": i }));
            assert_eq!(change, report, "{before} {now}");
        }
    }
}
