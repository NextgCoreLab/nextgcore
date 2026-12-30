//! The slice groups (NSSRG, TS 23.501 §5.15.12) for a consumer that does not know them
//! (#3913): one without feature 11 of Nudm_SDM (TS 29.503 §6.1.8). It gets no group and only
//! slices that can be used together, since it could not keep the others apart.

use std::collections::BTreeSet;

use serde_json::{json, Value};

/// The feature Nssrg of Nudm_SDM (TS 29.503 §6.1.8).
const NSSRG: u32 = 11;

const GROUPS: &str = "subscribedNsSrgList";
const MORE: &str = "additionalSnssaiData";
const SUPPRESS: &str = "suppressNssrgInd";

/// Whether the consumer that sent `features`, its `SupportedFeatures`, knows the groups.
pub(crate) fn are_known(features: Option<&str>) -> bool {
    features.is_some_and(|features| nextgcore_sbi::service_list::has_feature(features, NSSRG))
}

/// An `Snssai`: the SST, and the SD unless it is the one that stands for none.
type Slice = (u8, Option<u32>);

fn sd_of(text: &str) -> Option<Option<u32>> {
    let sd = u32::from_str_radix(text, 16).ok()?;
    Some(Some(sd).filter(|sd| *sd != 0xff_ffff))
}

fn slice_of(snssai: &Value) -> Option<Slice> {
    let sst = u8::try_from(snssai["sst"].as_u64()?).ok()?;
    let sd = match snssai.get("sd").filter(|sd| !sd.is_null()) {
        Some(sd) => sd_of(sd.as_str()?)?,
        None => None,
    };
    Some((sst, sd))
}

/// The slice of a key in the `additionalSnssaiData`, `1` or `1-00000a` (TS 29.571 §5.4.4.2).
fn slice_of_key(key: &str) -> Option<Slice> {
    let (sst, sd) = match key.split_once('-') {
        Some((sst, sd)) => (sst, sd_of(sd)?),
        None => (key, None),
    };
    Some((sst.parse().ok()?, sd))
}

/// The groups of `slice` in the `nssai`.
fn groups_of(nssai: &Value, slice: Slice) -> BTreeSet<&str> {
    let more = nssai[MORE].as_object().into_iter().flatten();
    more.filter(|(key, _)| slice_of_key(key) == Some(slice))
        .filter_map(|(_, data)| data[GROUPS].as_array())
        .flatten()
        .filter_map(Value::as_str)
        .collect()
}

/// The slices of `nssai`, with groups, that every consumer can have: the default ones, and
/// those with all groups of the default ones (TS 23.501 §5.15.12.1).
///
/// Default slices that have no group in common break the rule of the subscription. Then those
/// are taken, in their order, that have one in common with all before. When no default slice
/// has a group, the first slice is taken alone.
fn compatible(nssai: &Value) -> Vec<Slice> {
    let of = |member: &str| -> Vec<Slice> {
        let list = nssai[member].as_array().into_iter().flatten();
        list.filter_map(slice_of).collect()
    };
    let (defaults, others) = (of("defaultSingleNssais"), of("singleNssais"));
    let mut taken = Vec::new();
    let (mut common, mut all) = (BTreeSet::new(), BTreeSet::new());
    for &slice in &defaults {
        let groups = groups_of(nssai, slice);
        let shared: BTreeSet<&str> = match taken.is_empty() {
            true => groups.clone(),
            false => common.intersection(&groups).copied().collect(),
        };
        if !shared.is_empty() {
            common = shared;
            all.extend(groups);
            taken.push(slice);
        }
    }
    if taken.is_empty() {
        return defaults.into_iter().chain(others).take(1).collect();
    }
    let has_all = |slice: &Slice| all.is_subset(&groups_of(nssai, *slice));
    taken.extend(others.into_iter().filter(has_all));
    taken
}

/// `nssai`, a TS 29.503 `Nssai`, for a consumer that does not know the groups. One without any
/// information about groups stays as it is.
fn without_groups(nssai: &Value) -> Value {
    let mut nssai = nssai.clone();
    let more = nssai[MORE].as_object().into_iter().flatten();
    let mut lists = more.filter_map(|(_, data)| data.get(GROUPS)).peekable();
    let has_member = lists.peek().is_some();
    let has_groups = lists.any(|list| list.as_array().is_some_and(|list| !list.is_empty()));
    let taken = has_groups.then(|| compatible(&nssai));
    let Some(members) = nssai.as_object_mut() else {
        return nssai;
    };
    members.remove(SUPPRESS);
    if let Some(taken) = &taken {
        for member in ["defaultSingleNssais", "singleNssais"] {
            let Some(list) = members.get_mut(member).and_then(Value::as_array_mut) else {
                continue;
            };
            list.retain(|snssai| slice_of(snssai).is_some_and(|slice| taken.contains(&slice)));
            if list.is_empty() {
                members.remove(member);
            }
        }
    }
    if !has_member {
        return nssai;
    }
    if let Some(more) = members.get_mut(MORE).and_then(Value::as_object_mut) {
        more.retain(|key, data| {
            let had = data
                .as_object_mut()
                .is_some_and(|data| data.remove(GROUPS).is_some());
            let is_taken = taken
                .as_ref()
                .is_none_or(|taken| slice_of_key(key).is_some_and(|slice| taken.contains(&slice)));
            is_taken && !(had && *data == json!({}))
        });
        if more.is_empty() {
            members.remove(MORE);
        }
    }
    nssai
}

/// The `Nssai` for the consumer that sent `features`.
pub(crate) fn nssai_for(features: Option<&str>, nssai: &Value) -> Value {
    match are_known(features) {
        true => nssai.clone(),
        false => without_groups(nssai),
    }
}

/// `am_data`, the text of the UDR, for the consumer that sent `features`: the same text when
/// there is nothing about groups in it.
pub(crate) fn am_data_for(features: Option<&str>, am_data: String) -> String {
    if are_known(features) {
        return am_data;
    }
    let Ok(read) = serde_json::from_str::<Value>(&am_data) else {
        return am_data;
    };
    let told = in_am_data(&read);
    if told == read {
        return am_data;
    }
    told.to_string()
}

fn in_am_data(am_data: &Value) -> Value {
    let mut am_data = am_data.clone();
    if let Some(nssai) = am_data.get_mut("nssai") {
        *nssai = without_groups(nssai);
    }
    am_data
}

/// The `changes` of the am-data for a consumer that does not know the groups: only what
/// changed for it.
pub(crate) fn changes_without_groups(changes: Vec<Value>) -> Vec<Value> {
    changes.into_iter().filter_map(change_for).collect()
}

fn change_for(mut change: Value) -> Option<Value> {
    let path = change["path"].as_str().unwrap_or_default();
    let view = match path {
        "" => in_am_data,
        "/nssai" => without_groups,
        // What a part of the slices means for this consumer cannot be told from it alone. Our
        // UDR tells whole members.
        _ if path.starts_with("/nssai/") => {
            log::warn!(
                "A change of a part of the subscribed slices is not told to a consumer that \
                 does not support the slice groups"
            );
            return None;
        }
        _ => return Some(change),
    };
    for value in ["origValue", "newValue"] {
        if let Some(value) = change.get_mut(value) {
            *value = view(value);
        }
    }
    let (old, new) = (change.get("origValue"), change.get("newValue"));
    (old.is_none() || old != new).then_some(change)
}

#[cfg(test)]
#[path = "slice_groups_tests.rs"]
mod tests;
