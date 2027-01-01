//! Nudm_SDM Data Change Notification at the AMF (#1748, TS 29.503 §5.2.2.5.2).
//!
//! The AMF subscribes to the UE's `am-data` at registration (and again at a takeover
//! or restore) with `callbackReference` `.../{supi}/sdmsubscription-notify/{token}`
//! (`sbi_path::sdm_callback_reference`). The UDM POSTs a `ModificationNotification`
//! (TS 29.503 §6.1.6.2.21) there when the data changes: `notifyItems`, each a
//! `NotifyItem` (TS 29.571) naming the changed resource and its `ChangeItem`s.
//!
//! The AMF keeps the UE's whole am-data (`AmfUe::am_data`) and applies the changes to
//! it. It acts on the members `sbi_path::AM_DATA_APPLIED_MEMBERS`: from them the UE's
//! subscribed UE-AMBR, GPSI and priority subscription are derived again exactly as
//! registration derives them (`sbi_path::parse_am_data`).
//!
//! The UE's `smf-select-data` is subscribed to and kept in the same way
//! (`AmfUe::smf_select_data`); a new PDU session is set up with what it says then
//! ([`crate::smf_selection`]). One notification may change both.
//!
//! Of the `sms-data` the AMF keeps nothing: it acts on a change of `smsSubscribed` at once
//! (`UeNasContext::sms_subscription_changed`, #3865).
//!
//! `sorInfo` and `upuInfo` are for the UE ([`crate::steering`]). They are taken in and not
//! kept with the am-data. The answer does not wait for the UE. Information that cannot be
//! coded for the UE is left out, with a warning, when the notification has other changes.
//! Alone it is refused, so that the UDM does not take it for delivered.
//!
//! What is refused, with nothing applied (TS 29.503 §5.2.2.5.2 step 2b; the
//! notification is all or nothing, so a refusal never leaves half of it applied).
//! The answer is 400 with a ProblemDetails naming the change (operator decision
//! 2026-11-18, DECISIONS 2026-11-18-030000: in the callback's listed statuses, and
//! not a 5xx that invites a retry), because answering 204 would tell the UDM a
//! change was applied that was not:
//! - a change of a member this AMF does not act on, however it is encoded (a
//!   member path, or a whole-resource replacement whose other members differ from
//!   the ones held);
//! - a removal of the subscribed UE-AMBR (the AMF has no other UE-AMBR to fall back
//!   to);
//! - a removal of the subscribed S-NSSAIs;
//! - a changed mobility restriction with a value that this AMF cannot read, and so not
//!   enforce ([`crate::mobility_restrictions`]).
//!
//! The cause is `UNSPECIFIED_MSG_FAILURE`: TS 29.500 Table 5.2.7.2-1 pairs
//! `MODIFICATION_NOT_ALLOWED` with 403, so it is not sent with a 400.
//!
//! Also refused: a malformed notification, 400 `INVALID_MSG_FORMAT`; a resource or a
//! subscription this AMF does not hold for the UE, 404 `CONTEXT_NOT_FOUND`
//! (Table 6.1.5.2-3).
//!
//! Retries are idempotent: `ADD`/`REPLACE` set a member to the new value, and a
//! `REMOVE` of a member already absent changes nothing. `MOVE`, and a path into an
//! array, are refused: §5.2.2.5.2 has the UDM replace arrays whole.
//!
//! After a change of the subscribed S-NSSAIs the slices of the UE are selected again
//! (#3912, `ngap_path::subscribed_slices_change`). The answer does not wait for that.
//!
//! A change of the subscribed UE-AMBR is applied whatever the UE's CM state (#1776).
//! TS 23.502 §4.5.1 has the AMF update "UE context stored at AN to modify the
//! UE-AMBR": the Namf handler queues the UE, and the NGAP task sends a CM-CONNECTED
//! UE's NG-RAN node a UE CONTEXT MODIFICATION REQUEST with the UE-AMBR it then
//! holds (TS 38.413 §8.3.4). The node of a UE
//! without a session, or CM-IDLE, gets it with the first session.
//! A changed subscribed RFSP index goes to the node in the same request, unless the PCF
//! decided on one ([`crate::am_policy`]). No request takes an index back: after a removal the
//! node has the old one until the UE's next NG connection.
//! A change of the mobility restrictions goes to both in the same way, with a
//! CONFIGURATION UPDATE COMMAND, and one that does not allow the UE where it is ends its
//! registration (TS 23.501 §5.3.4.1.2).

use std::collections::BTreeSet;

use serde_json::Value;

use crate::context::AmfUe;
use crate::sbi_path::AM_DATA_APPLIED_MEMBERS;
use crate::steering::{self, Kind, Waiting};

/// Why a notification was not applied, and the status it is answered with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NotApplied {
    /// 400 INVALID_MSG_FORMAT: not a well-formed `ModificationNotification`.
    Malformed(String),
    /// 404 CONTEXT_NOT_FOUND: names a resource or a subscription this AMF does not
    /// hold for the UE.
    NotSubscribed(String),
    /// 400 UNSPECIFIED_MSG_FAILURE: a well-formed change this AMF does not apply.
    NotAllowed(String),
}

impl NotApplied {
    /// The HTTP status this refusal is answered with.
    pub(crate) fn status(&self) -> u16 {
        match self {
            Self::Malformed(_) | Self::NotAllowed(_) => 400,
            Self::NotSubscribed(_) => 404,
        }
    }

    /// The ProblemDetails `cause` (TS 29.500 Table 5.2.7.2-1).
    pub(crate) fn cause(&self) -> &'static str {
        match self {
            Self::Malformed(_) => "INVALID_MSG_FORMAT",
            Self::NotSubscribed(_) => "CONTEXT_NOT_FOUND",
            Self::NotAllowed(_) => "UNSPECIFIED_MSG_FAILURE",
        }
    }

    /// The human-readable reason.
    pub(crate) fn detail(&self) -> &str {
        match self {
            Self::Malformed(d) | Self::NotSubscribed(d) | Self::NotAllowed(d) => d,
        }
    }
}

/// The am-data a notification is applied to.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct HeldAmData {
    /// The am-data as this AMF holds it.
    pub(crate) doc: Value,
    /// Whether `doc` is the whole am-data the UDM gave. `false` for one rebuilt from
    /// the UE's fields ([`current_am_data`]): its other members are not known.
    pub(crate) complete: bool,
    /// A rebuilt `doc` whose `mpsPriority: true` stands for a priority subscription
    /// that may as well have been MCX ([`current_am_data`]).
    pub(crate) priority_assumed: bool,
}

/// The am-data this AMF holds for `ue`: [`AmfUe::am_data`], or, for a context whose
/// am-data was never read here (one restored from a record written before #1748),
/// rebuilt from the fields registration derived from it. A rebuilt one carries no
/// `nssai`, so a change of the subscribed S-NSSAIs is refused for it, and none of the
/// members this AMF does not act on, so any change naming one is refused.
///
/// Such a record keeps only that the UE had an MPS or an MCX priority subscription,
/// not which: the rebuilt am-data says `mpsPriority: true`. A member-path change of
/// just one of the two would then be decided on a guess (`REPLACE /mcsPriority
/// false` for an MCX-only UE would leave the priority in place), so it is refused;
/// a whole-resource replacement, or a change naming both, says what both are.
pub(crate) fn current_am_data(ue: &AmfUe) -> HeldAmData {
    if let Some(doc) = ue.am_data.as_ref().filter(|v| v.is_object()) {
        let mut doc = doc.clone();
        // A record written before #3494 may have them.
        if let Some(members) = doc.as_object_mut() {
            members.retain(|name, _| !Kind::ALL.iter().any(|kind| kind.member() == name));
        }
        return HeldAmData {
            doc,
            complete: true,
            priority_assumed: false,
        };
    }
    let mut doc = serde_json::Map::new();
    if ue.ue_ambr.uplink != 0 || ue.ue_ambr.downlink != 0 {
        doc.insert(
            "subscribedUeAmbr".to_string(),
            serde_json::json!({
                "uplink": format!("{} bps", ue.ue_ambr.uplink),
                "downlink": format!("{} bps", ue.ue_ambr.downlink),
            }),
        );
    }
    if let Some(gpsi) = &ue.gpsi {
        doc.insert("gpsis".to_string(), serde_json::json!([gpsi]));
    }
    if ue.priority_subscription {
        doc.insert("mpsPriority".to_string(), Value::Bool(true));
    }
    HeldAmData {
        doc: Value::Object(doc),
        complete: false,
        priority_assumed: ue.priority_subscription,
    }
}

/// The members a notification's changes name, and whether one replaced the whole
/// resource.
#[derive(Default)]
struct Touched {
    members: BTreeSet<String>,
    whole: bool,
}

impl Touched {
    fn any(&self) -> bool {
        self.whole || !self.members.is_empty()
    }
}

/// What a notification makes of the UE's data. `None` for a resource it does not name.
#[derive(Debug, PartialEq)]
pub(crate) struct Applied {
    pub(crate) am_data: Option<Value>,
    pub(crate) smf_select_data: Option<Value>,
    /// Whether the UE is subscribed to SMS over NAS.
    pub(crate) sms_subscribed: Option<bool>,
    /// The information for the UE itself ([`crate::steering`]), `None` for one that is
    /// withdrawn. It is not a part of the am-data that the AMF keeps.
    pub(crate) for_ue: Vec<(Kind, Option<Waiting>)>,
}

/// The UE's data once `notification` (a `ModificationNotification`) is applied to
/// `current` and `smf_select`, the am-data and the smf-select-data held, or why it is not
/// applied. Pure: nothing is changed here.
///
/// `held_subscription` is the id of the UE's SDM subscription: a notification
/// naming another `subscriptionId` is for a subscription this AMF does not hold.
pub(crate) fn applied(
    supi: &str,
    current: &HeldAmData,
    smf_select: Option<&Value>,
    held_subscription: Option<&str>,
    notification: &Value,
) -> Result<Applied, NotApplied> {
    let items = notification
        .get("notifyItems")
        .and_then(Value::as_array)
        .filter(|items| !items.is_empty())
        .ok_or_else(|| {
            NotApplied::Malformed("ModificationNotification needs notifyItems".to_string())
        })?;
    if let (Some(named), Some(held)) = (
        notification.get("subscriptionId").and_then(Value::as_str),
        held_subscription,
    ) {
        if named != held {
            return Err(NotApplied::NotSubscribed(format!(
                "subscription {named} is not this UE's"
            )));
        }
    }
    let mut am = (current.doc.clone(), Touched::default());
    let no_data = || Value::Object(serde_json::Map::new());
    let mut smf = (
        smf_select.cloned().unwrap_or_else(no_data),
        Touched::default(),
    );
    let mut sms = (no_data(), Touched::default());
    let mut for_ue = Vec::new();
    let mut other_changes = false;
    for item in items {
        let resource = item
            .get("resourceId")
            .and_then(Value::as_str)
            .ok_or_else(|| NotApplied::Malformed("NotifyItem needs resourceId".to_string()))?;
        let is_am_data = names(resource, supi, "am-data");
        let (doc, touched) = if is_am_data {
            &mut am
        } else if names(resource, supi, "smf-select-data") {
            &mut smf
        } else if names(resource, supi, "sms-data") {
            &mut sms
        } else {
            return Err(NotApplied::NotSubscribed(
                "the resourceId is not of a resource this AMF monitors for the UE".to_string(),
            ));
        };
        let changes = item
            .get("changes")
            .and_then(Value::as_array)
            .filter(|c| !c.is_empty())
            .ok_or_else(|| NotApplied::Malformed("NotifyItem needs changes".to_string()))?;
        for change in changes {
            let taken = is_am_data.then(|| for_the_ue(change)).flatten();
            match taken {
                Some(of_ue) => for_ue.push(of_ue),
                None => {
                    apply_change(doc, change, touched)?;
                    other_changes = true;
                }
            }
        }
        if let (true, Value::Object(members)) = (is_am_data, &mut *doc) {
            // Of a replacement of the whole am-data.
            for kind in Kind::ALL {
                if touched.members.remove(kind.member()) {
                    let info = members.remove(kind.member());
                    for_ue.push((kind, info));
                }
            }
        }
    }
    check_applicable(current, &am.0, &am.1)?;
    check_smf_select(smf_select, &smf.0, &smf.1)?;
    let sms_subscribed = sms_subscription(&sms.0, &sms.1)?;
    let count = for_ue.len();
    let for_ue: Vec<(Kind, Option<Waiting>)> = for_ue
        .into_iter()
        .filter_map(|(kind, info)| match info {
            Some(info) => Some((kind, Some(steering::coded(kind, &info)?))),
            None => Some((kind, None)),
        })
        .collect();
    if count > 0 && for_ue.is_empty() && !other_changes {
        return Err(NotApplied::NotAllowed(
            "the information for the UE cannot be coded".to_string(),
        ));
    }
    let changed = |(doc, touched): (Value, Touched)| touched.any().then_some(doc);
    Ok(Applied {
        am_data: changed(am),
        smf_select_data: changed(smf),
        sms_subscribed,
        for_ue,
    })
}

/// Whether the UE is subscribed to SMS after a change of the sms-data, `None` without one. An
/// `smsSubscribed` that is gone is no subscription.
fn sms_subscription(after: &Value, touched: &Touched) -> Result<Option<bool>, NotApplied> {
    const MEMBER: &str = "smsSubscribed";
    if !touched.any() {
        return Ok(None);
    }
    if !touched.whole && !touched.members.contains(MEMBER) {
        return Err(NotApplied::NotAllowed(
            "a change of an sms-data member that this AMF does not act on".to_string(),
        ));
    }
    match &after[MEMBER] {
        Value::Null => Ok(Some(false)),
        Value::Bool(is_subscribed) => Ok(Some(*is_subscribed)),
        _ => Err(NotApplied::Malformed(
            "smsSubscribed is no boolean".to_string(),
        )),
    }
}

/// The information for the UE that `change`, of the am-data, is about, if it is one of the
/// member as a whole. One without the value it needs is left to [`apply_change`] to refuse.
fn for_the_ue(change: &Value) -> Option<(Kind, Option<Value>)> {
    let path = change["path"].as_str()?.strip_prefix('/')?;
    let kind = Kind::ALL.into_iter().find(|kind| kind.member() == path)?;
    match change["op"].as_str()? {
        "ADD" | "REPLACE" => Some((kind, Some(change.get("newValue")?.clone()))),
        "REMOVE" => Some((kind, None)),
        _ => None,
    }
}

/// Whether `resource` (a `resourceId`, absolute or a path) is the data set `set` of `supi`,
/// `/nudm-sdm/v2/{supi}/{set}`. This AMF subscribes to am-data,
/// smf-select-data and sms-data.
fn names(resource: &str, supi: &str, set: &str) -> bool {
    let path = resource.split(['?', '#']).next().unwrap_or_default();
    let path = path.trim_end_matches('/');
    path.ends_with(&format!("/nudm-sdm/v2/{supi}/{set}"))
}

/// Refuse a change of the smf-select-data `held` that this AMF cannot apply: one of a member
/// it does not act on, and one of a part when it does not have the rest.
fn check_smf_select(
    held: Option<&Value>,
    after: &Value,
    touched: &Touched,
) -> Result<(), NotApplied> {
    if !touched.any() {
        return Ok(());
    }
    if held.is_none() && !touched.whole {
        return Err(NotApplied::NotAllowed(
            "a change of a part of the smf-select-data: this context does not have the rest"
                .to_string(),
        ));
    }
    let member = |doc: Option<&Value>, m: &str| doc.and_then(|d| d.get(m)).cloned();
    let members = |doc: Option<&Value>| -> BTreeSet<String> {
        let members = doc.and_then(Value::as_object);
        members
            .into_iter()
            .flat_map(|o| o.keys().cloned())
            .collect()
    };
    let mut all = members(held);
    all.extend(members(Some(after)));
    let ignored = all.iter().find(|m| {
        !crate::smf_selection::APPLIED_MEMBERS.contains(&m.as_str())
            && member(held, m) != member(Some(after), m)
    });
    match ignored {
        Some(m) => Err(NotApplied::NotAllowed(format!(
            "a change of smf-select-data member {m}: this AMF does not act on it"
        ))),
        None => Ok(()),
    }
}

/// Apply one `ChangeItem` (TS 29.571) to `doc`, noting what it names in `touched`.
fn apply_change(doc: &mut Value, change: &Value, touched: &mut Touched) -> Result<(), NotApplied> {
    let op = change
        .get("op")
        .and_then(Value::as_str)
        .ok_or_else(|| NotApplied::Malformed("ChangeItem needs op".to_string()))?;
    let path = change
        .get("path")
        .and_then(Value::as_str)
        .ok_or_else(|| NotApplied::Malformed("ChangeItem needs path".to_string()))?;
    let new_value = change.get("newValue");
    // The whole resource ("path": "", TS 29.503 §6.1.6.2.21 example): the new
    // am-data as a whole, whose members `check_applicable` compares with the held.
    if path.is_empty() || path == "/" {
        return match (op, new_value) {
            ("ADD" | "REPLACE", Some(Value::Object(members))) => {
                touched.whole = true;
                touched.members.extend(members.keys().cloned());
                *doc = Value::Object(members.clone());
                Ok(())
            }
            ("ADD" | "REPLACE", _) => Err(NotApplied::Malformed(
                "a whole-resource change needs an object newValue".to_string(),
            )),
            _ => Err(NotApplied::NotAllowed(format!("{op} of the whole am-data"))),
        };
    }
    let tokens: Vec<&str> = path
        .strip_prefix('/')
        .ok_or_else(|| NotApplied::Malformed(format!("path {path} is not a JSON pointer")))?
        .split('/')
        .collect();
    if tokens
        .iter()
        .any(|t| *t == "-" || t.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(NotApplied::Malformed(format!(
            "{op} {path}: arrays are replaced whole (TS 29.503 §5.2.2.5.2)"
        )));
    }
    touched
        .members
        .insert(tokens[0].replace("~1", "/").replace("~0", "~"));
    let patch = match op {
        "ADD" | "REPLACE" => {
            let value = new_value
                .ok_or_else(|| NotApplied::Malformed(format!("{op} {path} needs newValue")))?;
            serde_json::json!([{ "op": "add", "path": path, "value": value }])
        }
        "REMOVE" => {
            if doc.pointer(path).is_none() {
                // Already absent: a retried REMOVE changes nothing.
                return Ok(());
            }
            serde_json::json!([{ "op": "remove", "path": path }])
        }
        other => {
            return Err(NotApplied::NotAllowed(format!(
                "{other} {path}: only ADD, REPLACE and REMOVE are applied"
            )))
        }
    };
    nextgcore_sbi::json_patch::apply_patch(doc, &patch)
        .map_err(|e| NotApplied::Malformed(format!("{op} {path}: {e}")))
}

/// The subscribed UE-AMBR of an am-data, in bps (uplink, downlink), if it has one
/// that parses.
fn ue_ambr_bps(doc: &Value) -> Option<(u64, u64)> {
    let ambr = doc.get("subscribedUeAmbr")?;
    let bps = |dir: &str| {
        ambr.get(dir)
            .and_then(Value::as_str)
            .and_then(crate::ngap_path::parse_bitrate_bps)
    };
    Some((bps("uplink")?, bps("downlink")?))
}

/// Refuse a result this AMF cannot apply (see the module docs).
fn check_applicable(
    current: &HeldAmData,
    after: &Value,
    touched: &Touched,
) -> Result<(), NotApplied> {
    let before = &current.doc;
    let not_acted_on = |m: &str| !AM_DATA_APPLIED_MEMBERS.contains(&m);
    if current.complete {
        let members = |doc: &Value| -> BTreeSet<String> {
            doc.as_object()
                .map(|o| o.keys().cloned().collect())
                .unwrap_or_default()
        };
        let mut all = members(before);
        all.extend(members(after));
        if let Some(m) = all
            .iter()
            .find(|m| not_acted_on(m) && before.get(m.as_str()) != after.get(m.as_str()))
        {
            return Err(NotApplied::NotAllowed(format!(
                "a change of am-data member {m}: this AMF does not act on it"
            )));
        }
    } else if let Some(m) = touched.members.iter().find(|m| not_acted_on(m)) {
        return Err(NotApplied::NotAllowed(format!(
            "a change naming am-data member {m}: this context was restored without its \
             am-data, so whether {m} changed is not known"
        )));
    }
    if current.priority_assumed && !touched.whole {
        let named = ["mpsPriority", "mcsPriority"].map(|m| touched.members.contains(m));
        if named[0] != named[1] {
            return Err(NotApplied::NotAllowed(
                "a change of one of mpsPriority and mcsPriority: this context was restored \
                 without its am-data, and which of the two its priority subscription is \
                 was not recorded"
                    .to_string(),
            ));
        }
    }
    match after.get("subscribedUeAmbr") {
        Some(_) if ue_ambr_bps(after).is_none() => {
            return Err(NotApplied::Malformed(
                "subscribedUeAmbr is not an uplink and a downlink BitRate".to_string(),
            ));
        }
        Some(_) => {}
        None if before.get("subscribedUeAmbr").is_some() => {
            return Err(NotApplied::NotAllowed(
                "removal of subscribedUeAmbr: the AMF has no other UE-AMBR to apply".to_string(),
            ));
        }
        None => {}
    }
    let rfsp = crate::am_policy::SUBSCRIBED_RFSP;
    if before.get(rfsp) != after.get(rfsp) && !crate::am_policy::subscribed_rfsp_is_usable(after) {
        return Err(NotApplied::Malformed(format!(
            "{rfsp} is not an RfspIndex, a number from 1 to 256"
        )));
    }
    let groups = crate::event_targets::GROUPS;
    if before.get(groups) != after.get(groups) && !crate::event_targets::groups_are_readable(after)
    {
        return Err(NotApplied::Malformed(format!(
            "{groups} is not a list of GroupId"
        )));
    }
    let restrictions = crate::mobility_restrictions::Restrictions::of(Some(after));
    if let Some(m) = restrictions
        .unreadable
        .iter()
        .find(|m| before.get(**m) != after.get(**m))
    {
        return Err(NotApplied::NotAllowed(format!(
            "a change of am-data member {m} with a value that this AMF cannot enforce"
        )));
    }
    // #1776: a change of the UE-AMBR is not refused for a CM-CONNECTED UE; the Namf
    // handler has the NGAP task modify its UE context at NG-RAN (TS 23.502 §4.5.1).
    if before.get("nssai") != after.get("nssai") {
        match after.get("nssai").filter(|nssai| !nssai.is_null()) {
            None => {
                return Err(NotApplied::NotAllowed(
                    "removal of nssai: the AMF has no other S-NSSAIs for the UE".to_string(),
                ))
            }
            Some(nssai) if !crate::slice_selection::Subscription::is_readable(nssai) => {
                return Err(NotApplied::Malformed(
                    "nssai is not a list of S-NSSAIs with a default one".to_string(),
                ))
            }
            Some(_) => {}
        }
    }
    Ok(())
}

/// Set the fields of `ue` derived from its am-data `doc`, as registration does, and
/// keep `doc`.
pub(crate) fn adopt_am_data(supi: &str, ue: &mut AmfUe, doc: Value) {
    let derived = crate::sbi_path::parse_am_data(&doc, supi);
    if let Some(ul) = derived
        .ue_ambr_uplink
        .as_deref()
        .and_then(crate::ngap_path::parse_bitrate_bps)
    {
        ue.ue_ambr.uplink = ul;
    }
    if let Some(dl) = derived
        .ue_ambr_downlink
        .as_deref()
        .and_then(crate::ngap_path::parse_bitrate_bps)
    {
        ue.ue_ambr.downlink = dl;
    }
    // #1776 review: a RedCap UE stays capped, as at registration; the held value is
    // also what a UE Context Modification sends.
    ue.cap_ue_ambr_for_redcap();
    // What the PCF decided stays in use until it has decided on the new one.
    crate::am_policy::enforce_ue_ambr(ue);
    ue.gpsi = derived.gpsi;
    ue.priority_subscription = derived.priority_subscription;
    ue.am_data = Some(doc);
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SUPI: &str = "imsi-001010000017490";

    /// The am-data that [`applied`] gives, with no smf-select-data held.
    fn applied_am_data(
        supi: &str,
        current: &HeldAmData,
        held_subscription: Option<&str>,
        notification: &Value,
    ) -> Result<Value, NotApplied> {
        let applied = applied(supi, current, None, held_subscription, notification)?;
        assert_eq!(applied.smf_select_data, None);
        Ok(applied.am_data.unwrap_or_else(|| current.doc.clone()))
    }

    /// TS 29.503 §5.2.2.5.2: a change of the smf-select-data is applied, alone or with one of
    /// the am-data, and all or nothing.
    #[test]
    fn a_change_of_the_smf_select_data_is_applied_2814() {
        let am = held(json!({ "gpsis": ["msisdn-491237010000"] }));
        let infos = |dnn: &str| json!({ "01": { "dnnInfos": [{ "dnn": dnn }] } });
        let of = |dnn: &str| json!({ "subscribedSnssaiInfos": infos(dnn) });
        let xr = of("xr");
        let item = |set: &str, changes: Value| {
            json!({
                "resourceId": format!("http://udm/nudm-sdm/v2/{SUPI}/{set}"),
                "changes": changes,
            })
        };
        let apply = |held: Option<&Value>, items: Value| {
            let n = json!({ "subscriptionId": "sub-1", "notifyItems": items });
            applied(SUPI, &am, held, Some("sub-1"), &n)
        };
        let part = json!([{ "op": "REPLACE", "path": "/subscribedSnssaiInfos", "newValue": infos("ims") }]);
        let whole = json!([{ "op": "REPLACE", "path": "", "newValue": of("ims") }]);
        for (data, changes) in [(Some(&xr), &part), (Some(&xr), &whole), (None, &whole)] {
            let got = apply(data, json!([item("smf-select-data", changes.clone())]));
            let want = Applied {
                am_data: None,
                smf_select_data: Some(of("ims")),
                sms_subscribed: None,
                for_ue: Vec::new(),
            };
            assert_eq!(got, Ok(want), "{changes}");
        }
        let gpsi = json!([{ "op": "REMOVE", "path": "/gpsis" }]);
        let both = |smf: &Value| {
            json!([
                item("am-data", gpsi.clone()),
                item("smf-select-data", smf.clone())
            ])
        };
        let want = Applied {
            am_data: Some(json!({})),
            smf_select_data: Some(of("ims")),
            sms_subscribed: None,
            for_ue: Vec::new(),
        };
        assert_eq!(apply(Some(&xr), both(&part)), Ok(want));

        // A part of data that is not held; a member with no effect here; a set that is not
        // subscribed to; no change.
        let shared = json!([{ "op": "ADD", "path": "/sharedSnssaiInfosId", "newValue": "1-a" }]);
        let refusals = [
            (None, both(&part), 400),
            (Some(&xr), both(&shared), 400),
            (Some(&xr), json!([item("sm-data", part.clone())]), 404),
            (Some(&xr), json!([item("smf-select-data", json!([]))]), 400),
            (
                Some(&xr),
                both(&json!([{ "op": "REMOVE", "path": "" }])),
                400,
            ),
        ];
        for (data, items, status) in refusals {
            let got = apply(data, items.clone()).map_err(|e| e.status());
            assert_eq!(got, Err(status), "{items}");
        }
    }

    /// Whether the UE is subscribed to SMS after a change of its sms-data.
    #[test]
    fn a_change_of_the_sms_subscription_is_applied_3865() {
        let apply = |changes: Value| {
            let n = json!({ "subscriptionId": "sub-1", "notifyItems": [{
                "resourceId": format!("/nudm-sdm/v2/{SUPI}/sms-data"),
                "changes": changes,
            }]});
            let applied = applied(SUPI, &held(json!({})), None, Some("sub-1"), &n);
            applied.map(|a| a.sms_subscribed).map_err(|e| e.status())
        };
        let part = "/smsSubscribed";
        for (change, wanted) in [
            (
                json!({ "op": "REPLACE", "path": part, "newValue": false }),
                Ok(Some(false)),
            ),
            (
                json!({ "op": "ADD", "path": part, "newValue": true }),
                Ok(Some(true)),
            ),
            (
                json!({ "op": "REPLACE", "path": "", "newValue": { "smsSubscribed": true } }),
                Ok(Some(true)),
            ),
            (
                json!({ "op": "REPLACE", "path": "", "newValue": {} }),
                Ok(Some(false)),
            ),
            (
                json!({ "op": "REPLACE", "path": part, "newValue": "yes" }),
                Err(400),
            ),
            (
                json!({ "op": "ADD", "path": "/sharedSmsSubsDataId", "newValue": "1-a" }),
                Err(400),
            ),
        ] {
            assert_eq!(apply(json!([change])), wanted, "{change}");
        }
    }

    fn notification(changes: Value) -> Value {
        json!({
            "subscriptionId": "sub-1",
            "notifyItems": [{
                "resourceId": format!("/nudm-sdm/v2/{SUPI}/am-data"),
                "changes": changes,
            }],
        })
    }

    /// The whole am-data `doc`, as Nudm_SDM_Get gave it.
    fn held(doc: Value) -> HeldAmData {
        HeldAmData {
            doc,
            complete: true,
            priority_assumed: false,
        }
    }

    /// #1748 (R11 MAJOR-1): a whole-resource replacement (`"path": ""`) is applied
    /// when the members this AMF does not act on are as held, and the whole new
    /// am-data is kept. When one of them differs, or is dropped, the notification is
    /// refused, as the same change sent on the member's own path is: the outcome
    /// does not depend on how the UDM encodes the change.
    ///
    /// REVERT-VERIFIED: with the comparison of the other members in
    /// `check_applicable` skipped, the changed and dropped `ueUsageType` cases are Ok.
    #[test]
    fn a_whole_resource_replacement_refuses_a_change_of_an_unapplied_member_1748() {
        let current = held(json!({"gpsis": ["msisdn-111111"], "ueUsageType": 7}));
        let replace = |doc: Value| {
            applied_am_data(
                SUPI,
                &current,
                Some("sub-1"),
                &notification(json!([{"op": "REPLACE", "path": "", "newValue": doc}])),
            )
        };
        let same = json!({"gpsis": ["msisdn-222222"], "mpsPriority": true, "ueUsageType": 7});
        assert_eq!(
            replace(same.clone()),
            Ok(same),
            "the whole new am-data is kept"
        );
        for (doc, why) in [
            (
                json!({"gpsis": ["msisdn-222222"], "ueUsageType": 8}),
                "changed",
            ),
            (json!({"gpsis": ["msisdn-222222"]}), "dropped"),
            (
                json!({"gpsis": ["msisdn-222222"], "ueUsageType": 7, "nssaiInclusionAllowed": true}),
                "added",
            ),
        ] {
            assert!(
                matches!(replace(doc), Err(NotApplied::NotAllowed(ref d)) if d.contains("am-data member")),
                "{why}"
            );
        }
        // The same change on the member's path: refused, and a REPLACE that leaves
        // it as held (a retry) is not a change.
        let member = |v: Value| {
            applied_am_data(
                SUPI,
                &current,
                None,
                &notification(json!([{"op": "REPLACE", "path": "/ueUsageType", "newValue": v}])),
            )
        };
        assert!(matches!(member(json!(8)), Err(NotApplied::NotAllowed(_))));
        assert_eq!(
            member(json!(7)),
            Ok(json!({"gpsis": ["msisdn-111111"], "ueUsageType": 7}))
        );
    }

    /// #3632: a change of the subscribed extended DRX counts from the next registration.
    #[test]
    fn a_change_of_the_extended_drx_is_applied_3632() {
        let current = held(json!({"gpsis": ["msisdn-111111"]}));
        for (member, list) in [
            (
                "edrxParametersList",
                json!([{ "ratType": "NR", "edrxValue": "0010" }]),
            ),
            (
                "ptwParametersList",
                json!([{ "operationMode": "NR_N1", "ptwValue": "0000" }]),
            ),
        ] {
            let path = format!("/{member}");
            let change = json!([{ "op": "ADD", "path": path, "newValue": list }]);
            let after = applied_am_data(SUPI, &current, None, &notification(change));
            assert_eq!(after.expect("applied")[member], list);
        }
    }

    /// #1748: a context restored without its am-data does not know the members this
    /// AMF does not act on, so any change naming one is refused; a whole-resource
    /// replacement with only the acted-on members is applied.
    ///
    /// REVERT-VERIFIED: with the `touched.members` check for a rebuilt am-data
    /// skipped, the `ueUsageType` replacement and removal are Ok.
    #[test]
    fn a_rebuilt_am_data_refuses_a_change_naming_an_unknown_member_1748() {
        let mut ue = AmfUe::new(1, 1);
        ue.gpsi = Some("msisdn-333333".to_string());
        let current = current_am_data(&ue);
        assert!(!current.complete);
        let apply = |changes: Value| applied_am_data(SUPI, &current, None, &notification(changes));
        for changes in [
            json!([{"op": "REPLACE", "path": "", "newValue": {"gpsis": ["msisdn-1"], "ueUsageType": 7}}]),
            json!([{"op": "REMOVE", "path": "/ueUsageType"}]),
        ] {
            assert!(
                matches!(apply(changes.clone()), Err(NotApplied::NotAllowed(ref d)) if d.contains("ueUsageType")),
                "{changes}"
            );
        }
        assert_eq!(
            apply(json!([{"op": "REPLACE", "path": "", "newValue": {"gpsis": ["msisdn-1"]}}])),
            Ok(json!({"gpsis": ["msisdn-1"]}))
        );
    }

    /// #3885: a subscribed RFSP index is taken, changed and removed. A new value that is not one
    /// is refused, and one that the AMF has already is no change.
    #[test]
    fn a_change_of_the_rfsp_index_is_applied_3885() {
        let after = |held_now: Value, op: Value| {
            applied_am_data(SUPI, &held(held_now), None, &notification(json!([op])))
        };
        let set = |v: Value| json!({"op": "REPLACE", "path": "/rfspIndex", "newValue": v});
        for (before, index) in [(json!({"rfspIndex": 7}), 1), (json!({}), 256)] {
            let doc = after(before, set(json!(index)));
            assert_eq!(doc, Ok(json!({ "rfspIndex": index })));
        }
        let removal = json!({"op": "REMOVE", "path": "/rfspIndex"});
        assert_eq!(after(json!({"rfspIndex": 7}), removal), Ok(json!({})));
        for wrong in [json!(0), json!(257), json!("7"), json!(1.5), Value::Null] {
            let refused = after(json!({"rfspIndex": 7}), set(wrong.clone()));
            assert!(
                matches!(refused, Err(NotApplied::Malformed(ref d)) if d.contains("rfspIndex")),
                "{wrong}: {refused:?}"
            );
        }
        let held_wrong = json!({"rfspIndex": 0});
        assert_eq!(after(held_wrong.clone(), set(json!(0))), Ok(held_wrong));
    }

    /// #1776 (lifts #1748 R11 MAJOR-2): a change of the UE-AMBR is applied; the pure
    /// check no longer depends on the CM state, since the Namf handler has a
    /// CM-CONNECTED UE's context at NG-RAN modified (TS 23.502 §4.5.1). Another
    /// encoding of the same rate is applied too.
    ///
    /// REVERT-VERIFIED: with the #1748 refusal of a UE-AMBR change restored in
    /// `check_applicable` (unconditionally), the "5 Mbps" assertion fails.
    #[test]
    fn a_ue_ambr_change_is_applied_1776() {
        let current = held(json!({"subscribedUeAmbr": {"uplink": "1 Mbps", "downlink": "2 Mbps"}}));
        let change = |ul: &str| {
            applied_am_data(
                SUPI,
                &current,
                None,
                &notification(json!([{"op": "REPLACE", "path": "/subscribedUeAmbr",
                    "newValue": {"uplink": ul, "downlink": "2 Mbps"}}])),
            )
        };
        assert_eq!(
            change("5 Mbps").map(|doc| ue_ambr_bps(&doc)),
            Ok(Some((5_000_000, 2_000_000))),
            "the new UE-AMBR"
        );
        assert!(change("1000 Kbps").is_ok(), "the same rate: applied");
    }

    /// #3912: a change of the subscribed S-NSSAIs is applied, the default ones or the others.
    /// One that cannot be read is malformed, and a removal is refused.
    #[test]
    fn a_change_of_the_subscribed_s_nssais_is_applied_3912() {
        let current = held(json!({"nssai": {"defaultSingleNssais": [{"sst": 1}]}}));
        let replace = |nssai: Value| {
            let change = json!([{"op": "REPLACE", "path": "/nssai", "newValue": nssai}]);
            applied_am_data(SUPI, &current, None, &notification(change))
        };
        for nssai in [
            json!({"defaultSingleNssais": [{"sst": 1}], "singleNssais": [{"sst": 2, "sd": "000002"}]}),
            json!({"defaultSingleNssais": [{"sst": 3}]}),
        ] {
            let applied = replace(nssai.clone()).map(|doc| doc["nssai"].clone());
            assert_eq!(applied, Ok(nssai));
        }
        let unreadable =
            replace(json!({"defaultSingleNssais": [{"sst": 1}], "singleNssais": [{}]}));
        assert!(matches!(unreadable, Err(NotApplied::Malformed(_))));
        let removed = replace(Value::Null);
        assert!(matches!(removed, Err(NotApplied::NotAllowed(_))));
    }

    /// #1748: `subscriptionId` names the subscription; one this UE does not hold is
    /// 404, and a notification without it (an older UDM) is matched on the token.
    ///
    /// REVERT-VERIFIED: with the subscriptionId comparison dropped, the first is Ok.
    #[test]
    fn another_subscription_s_notification_is_not_applied_1748() {
        let body = notification(json!([{"op": "ADD", "path": "/mpsPriority", "newValue": true}]));
        let empty = held(json!({}));
        assert!(matches!(
            applied_am_data(SUPI, &empty, Some("sub-2"), &body),
            Err(NotApplied::NotSubscribed(_))
        ));
        let mut unnamed = body.clone();
        unnamed
            .as_object_mut()
            .expect("object")
            .remove("subscriptionId");
        assert_eq!(
            applied_am_data(SUPI, &empty, Some("sub-2"), &unnamed),
            Ok(json!({"mpsPriority": true}))
        );
        // Another UE's am-data.
        let mut other = body;
        other["notifyItems"][0]["resourceId"] = json!("/nudm-sdm/v2/imsi-999/am-data");
        assert!(matches!(
            applied_am_data(SUPI, &empty, Some("sub-1"), &other),
            Err(NotApplied::NotSubscribed(_))
        ));
    }

    /// #1748: a path into an array is refused: the UDM replaces arrays whole
    /// (TS 29.503 §5.2.2.5.2), and an append would not be idempotent.
    #[test]
    fn a_path_into_an_array_is_refused_1748() {
        for path in ["/gpsis/-", "/gpsis/0"] {
            let body = notification(json!([{"op": "ADD", "path": path, "newValue": "msisdn-1"}]));
            assert!(
                matches!(
                    applied_am_data(SUPI, &held(json!({"gpsis": []})), None, &body),
                    Err(NotApplied::Malformed(_))
                ),
                "{path}"
            );
        }
    }

    /// #1748: a context whose am-data was never read here has it rebuilt from the
    /// fields registration derived, so a change applies to what the UE holds.
    #[test]
    fn a_context_without_kept_am_data_has_it_rebuilt_from_its_fields_1748() {
        let mut ue = AmfUe::new(1, 1);
        ue.ue_ambr.uplink = 1_000;
        ue.ue_ambr.downlink = 2_000;
        ue.gpsi = Some("msisdn-333333".to_string());
        ue.priority_subscription = true;
        let rebuilt = current_am_data(&ue);
        assert_eq!(
            rebuilt.doc,
            json!({
                "subscribedUeAmbr": {"uplink": "1000 bps", "downlink": "2000 bps"},
                "gpsis": ["msisdn-333333"],
                "mpsPriority": true,
            })
        );
        let withdrawn = applied_am_data(
            SUPI,
            &rebuilt,
            None,
            &notification(json!([
                {"op": "REPLACE", "path": "/mpsPriority", "newValue": false},
                {"op": "REPLACE", "path": "/mcsPriority", "newValue": false},
            ])),
        )
        .expect("applied");
        adopt_am_data(SUPI, &mut ue, withdrawn);
        assert!(
            !ue.priority_subscription,
            "the priority subscription is withdrawn"
        );
        assert_eq!((ue.ue_ambr.uplink, ue.ue_ambr.downlink), (1_000, 2_000));
        assert_eq!(ue.gpsi.as_deref(), Some("msisdn-333333"));
    }

    /// #1748 (R11 MINOR-2): a rebuilt am-data does not record whether the priority
    /// subscription was MPS or MCX, so a member-path change of just one of the two
    /// is refused rather than decided on the `mpsPriority` guess: `REPLACE
    /// /mcsPriority false` for what was an MCX-only UE would otherwise leave the
    /// priority subscription in place. A whole-resource replacement says both.
    ///
    /// REVERT-VERIFIED: with the `priority_assumed` check skipped, the
    /// `/mcsPriority` case is Ok.
    #[test]
    fn a_rebuilt_priority_is_not_changed_on_a_guess_1748() {
        let mut ue = AmfUe::new(1, 1);
        ue.priority_subscription = true;
        let rebuilt = current_am_data(&ue);
        assert!(rebuilt.priority_assumed);
        let apply = |changes: Value| applied_am_data(SUPI, &rebuilt, None, &notification(changes));
        assert!(matches!(
            apply(json!([{"op": "REPLACE", "path": "/mcsPriority", "newValue": false}])),
            Err(NotApplied::NotAllowed(ref d)) if d.contains("mcsPriority")
        ));
        assert_eq!(
            apply(json!([{"op": "REPLACE", "path": "", "newValue": {"mcsPriority": false}}])),
            Ok(json!({"mcsPriority": false}))
        );
    }
}
