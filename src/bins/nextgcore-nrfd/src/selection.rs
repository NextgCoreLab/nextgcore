//! What an NF profile says it serves: slices, DNNs and the `xxxInfo` data, as NF
//! discovery and the subscription conditions read them (TS 29.510 §6.2.3.2.3.1).

use crate::serving_area::serves_tai;
use serde_json::{json, Map, Value};
use std::collections::HashMap;

/// The entries of the list `name` of `v`. An empty list counts as absent (`minItems: 1`).
pub fn list<'a>(v: &'a Value, name: &str) -> Option<&'a Vec<Value>> {
    v.get(name)?.as_array().filter(|l| !l.is_empty())
}

/// The `name` data of a profile: the single attribute (`smfInfo`) and each entry of the
/// map (`smfInfoList`).
pub fn infos<'a>(profile: &'a Value, name: &str) -> Vec<&'a Value> {
    let map = profile
        .get(format!("{name}List"))
        .and_then(Value::as_object);
    let entries = map.into_iter().flat_map(Map::values);
    profile.get(name).into_iter().chain(entries).collect()
}

/// S-NSSAI equality (TS 29.571 `Snssai`: sst + optional sd, a hexadecimal string).
///
/// An absent `sd` and an `sd` of `"ffffff"` both mean "no slice differentiator" per
/// TS 23.003, so they compare equal.
pub fn snssai_eq(a: &Value, b: &Value) -> bool {
    let sst = |v: &Value| v.get("sst").and_then(Value::as_u64);
    let sd = |v: &Value| match v.get("sd").and_then(Value::as_str) {
        Some(s) if !s.eq_ignore_ascii_case("ffffff") => Some(s.to_ascii_lowercase()),
        _ => None,
    };
    sst(a).is_some() && sst(a) == sst(b) && sd(a) == sd(b)
}

/// Whether `held`, an ExtSnssai of a profile, covers the S-NSSAI `wanted`: by its own
/// value, its `sdRanges` or its `wildcardSd` (TS 29.571 §5.4.5.1).
pub fn covers(held: &Value, wanted: &Value) -> bool {
    if snssai_eq(held, wanted) {
        return true;
    }
    let sst = |v: &Value| v.get("sst").and_then(Value::as_u64);
    if sst(held).is_none() || sst(held) != sst(wanted) {
        return false;
    }
    if held.get("wildcardSd").and_then(Value::as_bool) == Some(true) {
        return true;
    }
    let sd = |v: &Value, name: &str| {
        let digits = v.get(name).and_then(Value::as_str)?;
        u32::from_str_radix(digits, 16).ok()
    };
    let Some(wanted) = sd(wanted, "sd") else {
        return false;
    };
    list(held, "sdRanges").is_some_and(|ranges| {
        ranges.iter().any(|range| {
            matches!((sd(range, "start"), sd(range, "end")),
                     (Some(start), Some(end)) if (start..=end).contains(&wanted))
        })
    })
}

/// Two PLMN IDs match when mcc and mnc are both equal.
pub fn plmn_eq(a: &Value, b: &Value) -> bool {
    fn part<'a>(v: &'a Value, name: &str) -> &'a str {
        v.get(name).and_then(Value::as_str).unwrap_or_default()
    }
    !part(a, "mcc").is_empty()
        && part(a, "mcc") == part(b, "mcc")
        && part(a, "mnc") == part(b, "mnc")
}

/// The S-NSSAIs that `v`, a profile or one of its services, lists, or `None` when it
/// lists none and so serves any. `perPlmnSnssaiList` overrides `sNssais` (TS 29.510
/// Table 6.1.6.2.2-1); of it, the entries of `plmns` count, or all with no `plmns`.
pub fn listed_slices<'a>(v: &'a Value, plmns: &[Value]) -> Option<Vec<&'a Value>> {
    let Some(per_plmn) = list(v, "perPlmnSnssaiList") else {
        return list(v, "sNssais").map(|l| l.iter().collect());
    };
    // An entry with a `nid` is of an SNPN, not of the PLMN with the same ID.
    let of_plmns = |entry: &&Value| {
        plmns.is_empty()
            || entry.get("nid").is_none()
                && entry
                    .get("plmnId")
                    .is_some_and(|id| plmns.iter().any(|p| plmn_eq(p, id)))
    };
    let slices = per_plmn.iter().filter(of_plmns);
    Some(
        slices
            .filter_map(|e| list(e, "sNssaiList"))
            .flatten()
            .collect(),
    )
}

/// Those of `wanted` that `held` covers, each once.
fn common(held: &[&Value], wanted: &[Value]) -> Vec<Value> {
    let mut common: Vec<Value> = Vec::new();
    for w in wanted {
        if held.iter().any(|h| covers(h, w)) && !common.iter().any(|c| snssai_eq(c, w)) {
            common.push(w.clone());
        }
    }
    common
}

/// The slices of a query that a profile serves. With none in the query there is nothing
/// to check: `None`. A profile that lists no slice serves all of them.
pub fn served_slices(profile: &Value, wanted: &[Value], plmns: &[Value]) -> Option<Vec<Value>> {
    (!wanted.is_empty()).then(|| match listed_slices(profile, plmns) {
        Some(held) => common(&held, wanted),
        None => wanted.to_vec(),
    })
}

/// Whether a service serves one of `wanted`. A service without a list of its own follows
/// its profile, which the caller has checked (TS 29.510 Table 6.1.6.2.3-1).
pub fn service_serves(service: &Value, wanted: &[Value], plmns: &[Value]) -> bool {
    wanted.is_empty()
        || listed_slices(service, plmns).is_none_or(|held| !common(&held, wanted).is_empty())
}

/// Leave only the S-NSSAIs of `wanted` in the slice lists of `v`, a profile or a service
/// (TS 29.510 Table 6.2.3.2.3.1-1, `snssais`: "an interclause of the S-NSSAIs requested
/// and the S-NSSAIs supported"). The table keeps the lists in `smfInfo` and the like
/// whole. A list with nothing left goes, as an empty one is not allowed.
pub fn keep_only_slices(v: &mut Value, wanted: &[Value]) {
    if wanted.is_empty() {
        return;
    }
    let narrow = |of: &mut Value, name: &str| {
        let Some(held) = of.get(name).and_then(Value::as_array) else {
            return true;
        };
        let left = common(&held.iter().collect::<Vec<_>>(), wanted);
        let any = !left.is_empty();
        of[name] = json!(left);
        any
    };
    if !narrow(v, "sNssais") {
        v.as_object_mut().map(|o| o.remove("sNssais"));
    }
    let Some(per_plmn) = v.get_mut("perPlmnSnssaiList").and_then(Value::as_array_mut) else {
        return;
    };
    per_plmn.retain_mut(|entry| narrow(entry, "sNssaiList"));
    if per_plmn.is_empty() {
        v.as_object_mut().map(|o| o.remove("perPlmnSnssaiList"));
    }
}

/// Whether the profile serves `dnn`; with `slices`, in one of those (TS 29.510 Table
/// 6.2.3.2.3.1-1, `dnn`: "the NF services serving the DNN shall be available in the
/// network slice(s) identified by the Snssai(s)"). `*` is the `WildcardDnn` of TS 29.571
/// (#475). A profile that lists no DNN serves any.
///
/// With `tai`, the same `smfInfo` or `upfInfo` must serve all of them: each "defines an
/// independent combination of parameters" (Table 6.1.6.2.2-1 NOTE 26).
pub fn serves_dnn(
    profile: &Value,
    dnn: Option<&str>,
    slices: Option<&[Value]>,
    tai: Option<&Value>,
) -> bool {
    let is_it =
        |name: &Value| dnn.is_none_or(|dnn| name.as_str().is_some_and(|d| d == dnn || d == "*"));
    let mut lists_some = false;
    for (info, items, dnns) in [
        ("smfInfo", "sNssaiSmfInfoList", "dnnSmfInfoList"),
        ("upfInfo", "sNssaiUpfInfoList", "dnnUpfInfoList"),
    ] {
        let infos = infos(profile, info);
        let entries: Vec<&Value> = infos
            .iter()
            .filter_map(|i| list(i, items))
            .flatten()
            .collect();
        let has_it = |dnns: &Vec<Value>| dnns.iter().any(|item| item.get("dnn").is_some_and(is_it));
        // An entry may name the list of another one (DNN-List-Optimization). Whether that
        // list has the DNN is found out once, however many entries name it.
        let id_name = format!("{dnns}Id");
        let list_id = |entry: &Value| entry.get(&id_name).and_then(Value::as_i64);
        let mut shared: HashMap<i64, bool> = HashMap::new();
        for entry in &entries {
            if let (Some(id), Some(own)) = (list_id(entry), list(entry, dnns)) {
                shared.entry(id).or_insert_with(|| has_it(own));
            }
        }
        // An entry without a list serves any DNN.
        let serves_it = |entry: &Value| match list(entry, dnns) {
            Some(own) => has_it(own),
            None => list_id(entry).is_none_or(|id| shared.get(&id).copied().unwrap_or(true)),
        };
        let in_slices = |entry: &Value| {
            slices.is_none_or(|slices| {
                let held = entry.get("sNssai");
                held.is_some_and(|held| slices.iter().any(|s| covers(held, s)))
            })
        };
        for info in infos {
            if !tai.is_none_or(|tai| serves_tai(info, tai)) {
                continue;
            }
            let mut entries = list(info, items).into_iter().flatten().peekable();
            lists_some |= entries.peek().is_some();
            if entries.any(|entry| in_slices(entry) && serves_it(entry)) {
                return true;
            }
        }
    }
    for info in ["bsfInfo", "pcfInfo"] {
        for info in infos(profile, info) {
            match list(info, "dnnList") {
                Some(names) if !names.iter().any(is_it) => lists_some = true,
                _ => return true,
            }
        }
    }
    !lists_some
}

/// The data of a profile that says which subscribers the NF serves, by the NF type:
/// `udmInfo` and `udmInfoList` of a UDM, and so on.
pub fn subscriber_infos(profile: &Value) -> Vec<&Value> {
    infos(profile, &subscriber_info_name(profile))
}

fn subscriber_info_name(profile: &Value) -> String {
    let nf_type = profile.get("nfType").and_then(Value::as_str);
    let mut name: String = nf_type
        .unwrap_or_default()
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    name.push_str("Info");
    name
}

/// The attributes with the SUPI ranges, and those with the GPSI ranges. The CHF names
/// its own differently (TS 29.510 Table 6.1.6.2.32-1).
pub const SUPI_RANGES: [&str; 2] = ["supiRanges", "supiRangeList"];
pub const GPSI_RANGES: [&str; 2] = ["gpsiRanges", "gpsiRangeList"];

/// Every list of SUPI or GPSI ranges in the profile's subscriber data, with its JSON
/// Pointer.
pub fn range_lists(profile: &Value) -> Vec<(String, &Vec<Value>)> {
    let mut lists = Vec::new();
    for (at, info) in infos_at(profile, &subscriber_info_name(profile)) {
        for ranges in SUPI_RANGES.iter().chain(&GPSI_RANGES) {
            if let Some(l) = list(info, ranges) {
                lists.push((format!("{at}/{ranges}"), l));
            }
        }
    }
    lists
}

/// As [`infos`], each with its JSON Pointer.
pub fn infos_at<'a>(profile: &'a Value, name: &str) -> Vec<(String, &'a Value)> {
    let single = profile.get(name).map(|info| (format!("/{name}"), info));
    let map = profile
        .get(format!("{name}List"))
        .and_then(Value::as_object);
    let entries = map.into_iter().flatten().map(|(key, info)| {
        let key = key.replace('~', "~0").replace('/', "~1");
        (format!("/{name}List/{key}"), info)
    });
    single.into_iter().chain(entries).collect()
}

#[cfg(test)]
#[path = "selection_tests.rs"]
mod tests;
