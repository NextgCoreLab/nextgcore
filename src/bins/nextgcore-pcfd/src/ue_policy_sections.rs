//! The UE policy sections in the UDR's UePolicySet (#2862, TS 29.519 §5.4.2.4).
//!
//! `uePolicySections` holds the sections of a subscriber by their UPSI, and `upsis`
//! the same UPSIs as a list. Both ways are used:
//!
//! - an operator provisions sections there, ready to be sent ([`resolve`]). The
//!   `urspRules` of this PCF, when there are any, come first;
//! - once the UE has confirmed a command, the PCF stores what the UE now has
//!   (TS 29.513 §5.6.1.2 steps 16-17).
//!
//! The PCF remembers what it stored. Without that, the static default it once stored
//! would look like an operator's policy at the next registration, and a changed default
//! would never reach the UE.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use nextgcore_nas::fiveg::ue_policy as nas_updp;
use serde_json::{json, Map, Value};

use crate::sbi_path::{self, DocumentChange, UdrError};
use crate::ue_policy::{
    self, map_ue_policy_set_to_rules, parse_plmn, resolve_ursp_rules, Policy, PolicySection,
    SectionContent,
};

const SECTIONS: &str = "uePolicySections";
const UPSIS: &str = "upsis";

/// The sections of the home PLMN in a UePolicySet, by UPSC.
pub(crate) type StoredSections = BTreeMap<u16, SectionContent>;

/// What this PCF has stored for each subscriber: the last document it knows to be
/// there and, while a write is not confirmed, the one it sends.
pub(crate) fn stored() -> &'static Mutex<HashMap<String, Vec<StoredSections>>> {
    static STORE: OnceLock<Mutex<HashMap<String, Vec<StoredSections>>>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn remember(supi: &str, documents: Vec<StoredSections>) {
    stored()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(supi.to_string(), documents);
    crate::ue_policy_state::changed();
}

/// The PLMN and UPSC of an `Upsi` (TS 29.519 Table 5.4.3.2-1).
fn parse_upsi(upsi: &str) -> Option<(nextgcore_nas::common::types::PlmnId, u16)> {
    nas_updp::decode_upsi(&BASE64.decode(upsi).ok()?).ok()
}

fn sections_of(doc: &Value) -> Option<&Map<String, Value>> {
    doc.get(SECTIONS)?.as_object()
}

/// The sections of `plmn` in `doc`.
fn home_sections(
    doc: &Value,
    plmn: &nextgcore_nas::common::types::PlmnId,
) -> Result<StoredSections, String> {
    match doc.get(SECTIONS) {
        None | Some(Value::Null) => return Ok(StoredSections::new()),
        Some(Value::Object(_)) => {}
        Some(_) => return Err(format!("{SECTIONS} is not a map")),
    }
    let mut out = StoredSections::new();
    for (key, section) in sections_of(doc).into_iter().flatten() {
        let (of, upsc) = parse_upsi(key).ok_or_else(|| format!("\"{key}\" is not a UPSI"))?;
        if &of != plmn {
            continue;
        }
        if section.get("upsi").and_then(|v| v.as_str()) != Some(key) {
            return Err(format!("the upsi of \"{key}\" is another one"));
        }
        let info = section
            .get("uePolicySectionInfo")
            .and_then(|v| v.as_str())
            .and_then(|info| BASE64.decode(info).ok())
            .ok_or_else(|| format!("the uePolicySectionInfo of \"{key}\" is not Base64"))?;
        let instruction = nas_updp::Instruction::from_section_contents(upsc, &info)
            .map_err(|e| format!("the contents of \"{key}\": {e}"))?;
        if instruction.parts.is_empty() {
            return Err(format!("the section \"{key}\" is empty"));
        }
        out.insert(upsc, SectionContent(info));
    }
    Ok(out)
}

/// The sections an operator has provisioned in `doc`, which are not those this PCF
/// stored. They are the operator's also while its `urspRules` are what the UE gets.
fn provisioned(
    supi: &str,
    doc: &Value,
    plmn: &nextgcore_nas::common::types::PlmnId,
) -> Result<Option<StoredSections>, String> {
    let sections = home_sections(doc, plmn)?;
    let ours = stored()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(supi)
        .is_some_and(|documents| documents.contains(&sections));
    Ok((!sections.is_empty() && !ours).then_some(sections))
}

/// The UE policy of `supi`, whose home PLMN is `mcc`-`mnc`: the `urspRules` of its
/// UePolicySet, else the sections provisioned in it, else the static default. A
/// document that is not well formed gives the default, never a part of itself.
pub fn resolve(supi: &str, doc: Option<&Value>, mcc: &str, mnc: &str) -> Policy {
    let without_rules = doc.filter(|doc| matches!(map_ue_policy_set_to_rules(doc), Ok(None)));
    if let (Some(doc), Ok(plmn)) = (without_rules, parse_plmn(mcc, mnc)) {
        match provisioned(supi, doc, &plmn) {
            Ok(Some(sections)) => {
                log::info!(
                    "UE policy: using {} section(s) provisioned in the UDR's ue-policy-set",
                    sections.len()
                );
                return Policy {
                    rules: Vec::new(),
                    sections: sections
                        .into_iter()
                        .map(|(upsc, content)| PolicySection { upsc, content })
                        .collect(),
                };
            }
            Ok(None) => {}
            Err(e) => log::warn!(
                "UE policy: the sections in the UDR's ue-policy-set are not usable ({e}); \
                 falling back to the static default"
            ),
        }
    }
    Policy::of_rules(resolve_ursp_rules(doc))
}

/// How the UePolicySet has to change so that it has the sections `at_ue`; `None`: it
/// need not. `at_ue` are the sections of `plmn` the UE has, `None` for one with contents
/// that are not known: such a section is left as it is in the document. With it, the
/// sections of `plmn` the document has afterwards.
///
/// PUT when there is no document. A PATCH otherwise, but a PUT of the whole document
/// when a section goes: the members of the map in UePolicySetPatch are not nullable
/// (TS 29.519 Annex A), so a merge patch cannot remove one.
fn change(
    doc: Option<&Value>,
    plmn: &nextgcore_nas::common::types::PlmnId,
    at_ue: &BTreeMap<u16, Option<SectionContent>>,
) -> Option<(DocumentChange, StoredSections)> {
    let before = doc.and_then(sections_of).cloned().unwrap_or_default();
    let home = |key: &str| parse_upsi(key).filter(|(of, _)| of == plmn).map(|(_, c)| c);
    let mut after = before.clone();
    after.retain(|key, _| home(key).is_none_or(|upsc| at_ue.contains_key(&upsc)));
    let removed = after.len() < before.len();
    let mut written = Map::new();
    for (upsc, content) in at_ue {
        let (Some(content), Ok(upsi)) = (content, nas_updp::encode_upsi(plmn, *upsc)) else {
            continue;
        };
        let upsi = BASE64.encode(upsi);
        let info = BASE64.encode(&content.0);
        let known = before.get(&upsi);
        if known.and_then(|s| s.get("uePolicySectionInfo")?.as_str()) == Some(info.as_str()) {
            continue;
        }
        let section = json!({"uePolicySectionInfo": info, "upsi": upsi});
        written.insert(upsi.clone(), section.clone());
        after.insert(upsi, section);
    }
    let upsis: Vec<&String> = after.keys().collect();
    let listed = doc.and_then(|d| d.get(UPSIS)?.as_array()).is_some_and(|l| {
        l.len() == upsis.len() && upsis.iter().all(|u| l.iter().any(|v| v == u.as_str()))
    });
    if !removed && written.is_empty() && (listed || after.is_empty()) {
        return None;
    }
    let mut members = Map::new();
    if !after.is_empty() {
        members.insert(UPSIS.to_string(), json!(upsis));
    }
    let stored = after
        .iter()
        .filter_map(|(key, section)| {
            let info = section.get("uePolicySectionInfo")?.as_str()?;
            Some((home(key)?, SectionContent(BASE64.decode(info).ok()?)))
        })
        .collect();
    let change = match doc.and_then(Value::as_object) {
        Some(_) if !removed => {
            if !written.is_empty() {
                members.insert(SECTIONS.to_string(), Value::Object(written));
            }
            DocumentChange::Patch(Value::Object(members))
        }
        document => {
            let mut document = document.cloned().unwrap_or_default();
            document.remove(SECTIONS);
            document.remove(UPSIS);
            if !after.is_empty() {
                members.insert(SECTIONS.to_string(), Value::Object(after));
            }
            document.extend(members);
            DocumentChange::Put(Value::Object(document))
        }
    };
    Some((change, stored))
}

/// Store what the UE of `pol_asso_id` has, now that it has confirmed a command. Tried
/// again when the UDR does not take it, a bounded number of times; a delivery that has
/// started meanwhile stores its own result.
pub(crate) fn spawn_store(pol_asso_id: &str) {
    let Some(assoc) = ue_policy::ue_policy_find(pol_asso_id) else {
        return;
    };
    let Some((mcc, mnc)) = assoc.plmn else { return };
    let (id, supi, generation) = (assoc.pol_asso_id, assoc.supi, assoc.delivery_generation);
    tokio::spawn(async move {
        let again = ue_policy::retry_delays(ue_policy::t3501_duration());
        for delay in std::iter::once(Duration::ZERO).chain(again) {
            tokio::time::sleep(delay).await;
            // The UE keeps its sections when the association ends (TS 24.501 §D.2.1.2).
            if ue_policy::ue_policy_find(&id).is_some_and(|a| a.delivery_generation != generation) {
                return;
            }
            match store(&supi, &mcc, &mnc).await {
                Ok(()) => {
                    ue_policy::ue_policy_set_stored(&id, generation);
                    crate::ue_policy_state::save();
                    return;
                }
                Err(e) => log::warn!(
                    "[{id}] UE policy: the delivered sections were not stored in the UDR ({e})"
                ),
            }
        }
        log::error!("[{id}] UE policy: the UDR does not have the sections the UE now has");
    });
}

/// [`spawn_store`], when the UDR may not have what the UE has: it did not take it after
/// the last delivery, or that is not known.
pub(crate) fn spawn_store_if_behind(pol_asso_id: &str) {
    let Some(assoc) = ue_policy::ue_policy_find(pol_asso_id) else {
        return;
    };
    let Some((mcc, mnc)) = &assoc.plmn else {
        return;
    };
    let at_ue: Option<StoredSections> = ue_policy::sections_at_ue(&assoc.supi, mcc, mnc)
        .into_iter()
        .map(|(upsc, content)| Some((upsc, content?)))
        .collect();
    let stored = stored()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&assoc.supi)
        .cloned();
    // Two documents: whether the UDR took the second one is not known.
    if at_ue.is_none() || stored != at_ue.map(|sections| vec![sections]) {
        spawn_store(pol_asso_id);
    }
}

async fn store(supi: &str, mcc: &str, mnc: &str) -> Result<(), UdrError> {
    let plmn = parse_plmn(mcc, mnc)?;
    let sent = Mutex::new(None);
    sbi_path::pcf_udr_change_ue_policy_set(supi, |doc| {
        // What an operator provisions is not written over: the UE gets it by the
        // delivery that its change starts. The list of its UPSIs is completed.
        let operators = doc.map(|doc| provisioned(supi, doc, &plmn)).transpose();
        let own = !matches!(operators, Ok(Some(Some(_))));
        let at_ue = match operators {
            Err(e) => {
                log::warn!("UE policy: the sections in the UDR are not usable ({e}); left alone");
                return None;
            }
            Ok(Some(Some(sections))) => sections.into_keys().map(|upsc| (upsc, None)).collect(),
            Ok(_) => ue_policy::sections_at_ue(supi, mcc, mnc),
        };
        let Some((change, after)) = change(doc, &plmn, &at_ue) else {
            // It has them: an answer to an earlier write may have been lost.
            let there = doc.and_then(|doc| home_sections(doc, &plmn).ok());
            *sent.lock().unwrap_or_else(|e| e.into_inner()) =
                there.filter(|there| own && !there.is_empty());
            return None;
        };
        if own {
            // Before it is sent: the UDR tells this PCF of the change, too.
            let before = doc.and_then(|doc| home_sections(doc, &plmn).ok());
            remember(supi, vec![before.unwrap_or_default(), after.clone()]);
            crate::ue_policy_state::save();
            *sent.lock().unwrap_or_else(|e| e.into_inner()) = Some(after);
        }
        Some(change)
    })
    .await?;
    if let Some(after) = sent.into_inner().unwrap_or_else(|e| e.into_inner()) {
        remember(supi, vec![after]);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn section(upsi: &str, info: &str) -> Value {
        json!({"upsi": upsi, "uePolicySectionInfo": info})
    }

    /// A section that goes needs the whole document, in which all else stays.
    #[test]
    fn a_section_that_goes_needs_a_put_2862() {
        let plmn = parse_plmn("001", "01").unwrap();
        let upsi = |upsc| BASE64.encode(nas_updp::encode_upsi(&plmn, upsc).unwrap());
        let (one, two, foreign) = (upsi(1), upsi(2), "AvhRAAE="); // 208-15, UPSC 1
        let doc = json!({
            "subscCats": ["gold"],
            SECTIONS: {
                &one: section(&one, "AAQC"),
                &two: section(&two, "AAQD"),
                foreign: section(foreign, "AAQE"),
            },
            UPSIS: [&one, &two, foreign],
        });
        let content = |info: &str| Some(SectionContent(BASE64.decode(info).unwrap()));

        let same = BTreeMap::from([(1, content("AAQC")), (2, content("AAQD"))]);
        assert_eq!(change(Some(&doc), &plmn, &same), None);

        let fewer = BTreeMap::from([(1, content("AAQC"))]);
        let (sent, stored) = change(Some(&doc), &plmn, &fewer).unwrap();
        let mut left = doc.clone();
        left[SECTIONS].as_object_mut().unwrap().remove(&two);
        let DocumentChange::Put(sent) = sent else {
            panic!("a merge patch cannot remove a member that is not nullable");
        };
        assert_eq!(sent[SECTIONS], left[SECTIONS]);
        assert_eq!(sent["subscCats"], doc["subscCats"]);
        assert_eq!(sent[UPSIS].as_array().unwrap().len(), 2);
        assert_eq!(stored.into_keys().collect::<Vec<_>>(), [1]);

        // Contents that are not known are left as they are.
        let unknown = BTreeMap::from([(1, None), (2, None)]);
        assert_eq!(change(Some(&doc), &plmn, &unknown), None);
    }
}
