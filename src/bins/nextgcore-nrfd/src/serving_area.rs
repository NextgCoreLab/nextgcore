//! The tracking areas an NF serves: `taiList` and `taiRangeList` of its `xxxInfo` (TS
//! 29.510 §6.1.6.2). NF discovery and the subscription conditions both read them here.

use crate::nnrf_handler::range_pattern;
use crate::selection::{covers, infos, infos_at, list, plmn_eq};
use serde_json::Value;

/// The `xxxInfo` attribute that has the served TAIs of an NF type, if the type has one.
///
/// The `lomTaiList` of an SMF, the TAIs of the events a NEF or AF offers, and the
/// `pruExistenceInfo` of an LMF say something else.
pub fn info_name(nf_type: &str) -> Option<&'static str> {
    Some(match nf_type {
        "AMF" => "amfInfo",
        "SMF" => "smfInfo",
        "UPF" => "upfInfo",
        "LMF" => "lmfInfo",
        "NEF" => "nefInfo",
        "NWDAF" => "nwdafInfo",
        "MFAF" => "mfafInfo",
        "DCCF" => "dccfInfo",
        "NSACF" => "nsacfInfo",
        "MB_SMF" => "mbSmfInfo",
        "MB_UPF" => "mbUpfInfo",
        "AF" => "trustAfInfo",
        "SMS_IWMSC" => "iwmscInfo",
        _ => return None,
    })
}

fn info_name_of(profile: &Value) -> Option<&'static str> {
    let nf_type = profile.get("nfType").and_then(Value::as_str)?;
    info_name(&nf_type.to_ascii_uppercase())
}

/// Whether an info object of the profile serves an area, as `serves` says. The objects are
/// "a union (not an intersection)" (TS 29.510 Table 6.1.6.2.2-1 NOTE 26). An NF with none
/// serves any area. So does one of a type without served TAIs.
pub fn profile_serves(profile: &Value, serves: impl Fn(&Value) -> bool) -> bool {
    let infos = info_name_of(profile).map(|name| infos(profile, name));
    infos.is_none_or(|infos| infos.is_empty() || infos.into_iter().any(serves))
}

/// Whether one `xxxInfo` object serves `tai`.
///
/// Without `taiList` and `taiRangeList` it does: "The absence of this attribute and the
/// taiRangeList attribute indicate that the SMF can be selected for any TAI in the serving
/// network" (TS 29.510 Table 6.1.6.2.12-1, and the same for the other types). For a UPF and
/// an MB-UPF the absence means the whole service area of the SMF, which is not in TAIs, so
/// it rules out no TAI.
///
/// The quoted sentence is narrower than this: a TAI of another PLMN than the NF's is served
/// too. In a shared RAN, or for an SMF in the home network, it can be the right one, and a
/// consumer that wants a PLMN names it in `target-plmn-list`.
pub fn serves_tai(info: &Value, tai: &Value) -> bool {
    let (tais, ranges) = (list(info, "taiList"), list(info, "taiRangeList"));
    tais.is_none() && ranges.is_none()
        || tais.is_some_and(|l| l.iter().any(|t| tai_eq(t, tai)))
        || ranges.is_some_and(|l| l.iter().any(|r| range_contains(r, tai)))
}

/// Whether an `SmfInfo` supports `access_type`, if that is given. Without `accessType` "it shall
/// be assumed the both access types are supported" (TS 29.510 Table 6.1.6.2.12-1).
pub fn serves_access(info: &Value, access_type: Option<&str>) -> bool {
    access_type.is_none_or(|wanted| {
        list(info, "accessType").is_none_or(|held| held.iter().any(|a| a == wanted))
    })
}

/// The reserved `NsacSai` of an NSACF for the whole PLMN (TS 29.571 Table 5.2.2-1).
pub const ENTIRE_PLMN: &str = "ENTIRE_PLMN";

/// Whether an `NsacfInfo` is of an NSACF for the NSAC service area `area` (TS 29.510
/// §6.1.6.2.81). One without `nsacSaiList` names no area and serves any.
///
/// [`ENTIRE_PLMN`] asks for the primary or central NSACF. A primary NSACF is that for its
/// `snssaiListForEntirePlmn` only: it has to have one of `slices`, if any is asked for. "For an
/// NSACF acting as a central NSACF" that list "shall not be present" (NOTE 5), so its
/// `nsacSaiList` has to say it.
pub fn serves_nsac_area(info: &Value, area: &str, slices: Option<&[Value]>) -> bool {
    let areas = list(info, "nsacSaiList");
    if area != ENTIRE_PLMN {
        return areas.is_none_or(|held| held.iter().any(|a| a == area));
    }
    match list(info, "snssaiListForEntirePlmn") {
        Some(held) => {
            slices.is_none_or(|wanted| wanted.iter().any(|w| held.iter().any(|h| covers(h, w))))
        }
        None => areas.is_some_and(|held| held.iter().any(|a| a == ENTIRE_PLMN)),
    }
}

/// Whether one `xxxInfo` object serves a TAI of `wanted`, a `TaiRange` with `start` and
/// `end`. A `pattern` in the profile is not compared with it.
pub fn serves_part_of(info: &Value, wanted: &Value) -> bool {
    let (tais, ranges) = (list(info, "taiList"), list(info, "taiRangeList"));
    tais.is_none() && ranges.is_none()
        || tais.is_some_and(|l| l.iter().any(|t| range_contains(wanted, t)))
        || ranges.is_some_and(|l| l.iter().any(|r| ranges_overlap(r, wanted)))
}

/// Whether `v` is a `Tai` of TS 29.571 §5.4.4.4.
pub fn is_tai(v: &Value) -> bool {
    let digits = |v: Option<&Value>, lengths: [usize; 2]| {
        v.and_then(Value::as_str)
            .is_some_and(|s| lengths.contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit()))
    };
    let plmn = v.get("plmnId");
    let nid = v.get("nid").map(|nid| nid.as_str());
    digits(plmn.and_then(|p| p.get("mcc")), [3, 3])
        && digits(plmn.and_then(|p| p.get("mnc")), [2, 3])
        && tac(v, "tac").is_some()
        && nid.is_none_or(|nid| {
            nid.is_some_and(|n| n.len() == 11 && n.bytes().all(|b| b.is_ascii_hexdigit()))
        })
}

/// Whether two `Tai`s name the same tracking area.
pub fn tai_eq(a: &Value, b: &Value) -> bool {
    same_network(a, b) && tac(a, "tac").is_some() && tac(a, "tac") == tac(b, "tac")
}

/// Whether two `Tai`s or `TaiRange`s are of the same network. The `nid` "shall be present
/// in case of SNPN", and with the PLMN ID it is the identity of the SNPN (TS 29.571 Table
/// 5.4.4.4-1), so one without it is of the PLMN.
fn same_network(a: &Value, b: &Value) -> bool {
    let nid = |v: &Value| {
        let nid = v.get("nid").and_then(Value::as_str);
        nid.map(str::to_ascii_lowercase)
    };
    matches!((a.get("plmnId"), b.get("plmnId")), (Some(a), Some(b)) if plmn_eq(a, b))
        && nid(a) == nid(b)
}

/// The TAC in the attribute `name`: 4 or 6 hexadecimal digits (TS 29.571 `Tac`).
fn tac(v: &Value, name: &str) -> Option<u32> {
    let digits = v.get(name)?.as_str()?;
    let valid = matches!(digits.len(), 4 | 6) && digits.bytes().all(|b| b.is_ascii_hexdigit());
    valid.then(|| u32::from_str_radix(digits, 16).ok())?
}

/// Whether `tai` is in `range`, a `TaiRange`.
fn range_contains(range: &Value, tai: &Value) -> bool {
    let Some(tac) = tac(tai, "tac") else {
        return false;
    };
    same_network(range, tai)
        && list(range, "tacRangeList").is_some_and(|l| l.iter().any(|r| tac_in_range(tac, r)))
}

/// Whether `tac` is in `range`, a `TacRange` (TS 29.510 §6.1.6.2.28): from `start` to
/// `end`, or "if and only if the TAC string fully matches" the `pattern`. The string is
/// tried with 6 digits and, if it fits, with 4, in both cases of the letters. A pattern
/// that this NRF cannot evaluate matches no TAC.
fn tac_in_range(tac: u32, range: &Value) -> bool {
    if let Some((start, end)) = bounds(range) {
        return (start..=end).contains(&tac);
    }
    let pattern = range.get("pattern").and_then(Value::as_str);
    let Some(pattern) = pattern.and_then(range_pattern) else {
        return false;
    };
    let matches = |s: String| {
        pattern.is_match(s.as_bytes()) || pattern.is_match(s.to_ascii_uppercase().as_bytes())
    };
    matches(format!("{tac:06x}")) || tac <= 0xFFFF && matches(format!("{tac:04x}"))
}

/// The `start` and `end` of a `TacRange`.
fn bounds(range: &Value) -> Option<(u32, u32)> {
    Some((tac(range, "start")?, tac(range, "end")?))
}

/// Whether each TAC range of `range`, a `TaiRange`, has a `start` and an `end`.
pub fn has_bounds(range: &Value) -> bool {
    list(range, "tacRangeList").is_some_and(|l| l.iter().all(|r| bounds(r).is_some()))
}

/// Whether two `TaiRange`s have a TAC in common, by their `start` and `end`.
fn ranges_overlap(a: &Value, b: &Value) -> bool {
    let bounds = |v| -> Vec<(u32, u32)> {
        let ranges = list(v, "tacRangeList").into_iter().flatten();
        let bounds = ranges.filter_map(bounds);
        bounds.filter(|(start, end)| start <= end).collect()
    };
    let (of_a, of_b) = (bounds(a), bounds(b));
    same_network(a, b)
        && of_a
            .iter()
            .any(|(start, end)| of_b.iter().any(|(s, e)| start <= e && s <= end))
}

/// Every `pattern` in the served TAC ranges of a profile, with its JSON Pointer.
pub fn tac_patterns(profile: &Value) -> Vec<(String, String)> {
    let Some(name) = info_name_of(profile) else {
        return Vec::new();
    };
    let mut patterns = Vec::new();
    for (at, info) in infos_at(profile, name) {
        for (i, tais) in list(info, "taiRangeList").into_iter().flatten().enumerate() {
            for (j, tacs) in list(tais, "tacRangeList").into_iter().flatten().enumerate() {
                if let Some(pattern) = tacs.get("pattern").and_then(Value::as_str) {
                    let at = format!("{at}/taiRangeList/{i}/tacRangeList/{j}/pattern");
                    patterns.push((at, pattern.to_string()));
                }
            }
        }
    }
    patterns
}

#[cfg(test)]
#[path = "serving_area_tests.rs"]
mod tests;
