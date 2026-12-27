//! NF discovery of the MB-SMF of an MBS session, and of an MB-UPF by the service area of the
//! MB-SMF (#3629, TS 29.510 Table 6.2.3.2.3.1-1, feature Query-MBS).

use crate::selection::{infos, list, plmn_eq};
use crate::serving_area::{is_tai, serves_tai, tai_eq};
use serde_json::Value;
use std::net::IpAddr;

/// What a discovery request says of MBS.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MbsQuery {
    /// `mbs-session-id-list`
    sessions: Vec<Value>,
    /// `area-session-id`, for the one session
    area: Option<u16>,
    /// `mbsmf-serving-area`
    serving_area: Option<String>,
}

impl MbsQuery {
    /// Read the parameters, as `param` gives them. An error is the text for a 400.
    pub fn of<'a>(param: impl Fn(&str) -> Option<&'a str>) -> Result<Self, &'static str> {
        let sessions = match param("mbs-session-id-list") {
            None => Vec::new(),
            Some(raw) => serde_json::from_str::<Vec<Value>>(raw)
                .ok()
                .filter(|ids| !ids.is_empty() && ids.iter().all(is_session_id))
                .ok_or("mbs-session-id-list must be a list of MbsSessionId in JSON")?,
        };
        let area = match param("area-session-id") {
            None => None,
            Some(_) if sessions.len() != 1 => {
                return Err("area-session-id needs one MBS session in mbs-session-id-list")
            }
            Some(raw) => {
                let id = raw.parse::<u16>();
                Some(id.map_err(|_| "area-session-id must be an integer from 0 to 65535")?)
            }
        };
        Ok(Self {
            sessions,
            area,
            serving_area: param("mbsmf-serving-area").map(str::to_string),
        })
    }

    /// Whether the profile `doc` can have what is asked for. Which data of an MB-SMF does, with
    /// the TAI, is for [`Self::is_served`].
    pub fn is_for(&self, doc: &Value) -> bool {
        match doc["nfType"]
            .as_str()
            .map(str::to_ascii_uppercase)
            .as_deref()
        {
            // Without data it serves any TAI, but no session.
            Some("MB_SMF") => self.sessions.is_empty() || !infos(doc, "mbSmfInfo").is_empty(),
            Some("MB_UPF") => self.serving_area.as_ref().is_none_or(|wanted| {
                // "If not provided, the MB-UPF can serve any MB-SMF service area."
                let infos = infos(doc, "mbUpfInfo");
                let serves = |info: &Value| {
                    let areas = list(info, "mbSmfServingArea");
                    areas.is_none_or(|areas| areas.iter().any(|area| area == wanted.as_str()))
                };
                infos.is_empty() || infos.into_iter().any(serves)
            }),
            _ => true,
        }
    }

    /// Whether `info`, of a profile of the type `nf_type`, serves `tai`; an `MbSmfInfo` has to
    /// serve a session of the list there.
    pub fn is_served(&self, nf_type: &str, info: &Value, tai: Option<&Value>) -> bool {
        if !nf_type.eq_ignore_ascii_case("MB_SMF") || self.sessions.is_empty() {
            return tai.is_none_or(|tai| serves_tai(info, tai));
        }
        let serves = |id: &Value| supports(info, id, self.area, tai);
        self.sessions.iter().any(serves)
    }
}

/// Whether an `MbSmfInfo` supports the session `id`: by its TMGI ranges, or because it is
/// listed. A listed session with an MBS service area is served in that one.
fn supports(info: &Value, id: &Value, area: Option<u16>, tai: Option<&Value>) -> bool {
    let is_near = tai.is_none_or(|tai| serves_tai(info, tai));
    // An MB-SMF "currently serves" an Area Session ID only of a session that it lists.
    let in_range = area.is_none() && is_near && {
        let mut ranges = values(info, "tmgiRangeList");
        ranges.any(|range| range_contains(range, id))
    };
    in_range
        || values(info, "mbsSessionList")
            .filter(|session| same_session(&session["mbsSessionId"], id))
            .any(|session| {
                let areas: Vec<&Value> = values(session, "mbsAreaSessions").collect();
                if areas.is_empty() {
                    return area.is_none() && is_near;
                }
                areas.into_iter().any(|entry| {
                    area.is_none_or(|area| entry["areaSessionId"] == area)
                        && tai.is_none_or(|tai| area_has(&entry["mbsServiceArea"], tai))
                })
            })
}

/// The values of the map `name`.
fn values<'a>(v: &'a Value, name: &str) -> impl Iterator<Item = &'a Value> {
    let map = v.get(name).and_then(Value::as_object);
    map.into_iter().flat_map(|map| map.values())
}

/// Whether an `MbsServiceArea` has `tai`, itself or with some of its cells.
fn area_has(area: &Value, tai: &Value) -> bool {
    let tais = list(area, "taiList").into_iter().flatten();
    let of_cells = list(area, "ncgiList").into_iter().flatten();
    tais.chain(of_cells.filter_map(|cells| cells.get("tai")))
        .any(|served| tai_eq(served, tai))
}

/// Whether two `MbsSessionId`s have the TMGI or the SSM in common.
fn same_session(a: &Value, b: &Value) -> bool {
    let service = |v: &Value| service_id(&v["tmgi"], "mbsServiceId");
    let same_tmgi = service(a).is_some()
        && service(a) == service(b)
        && nid(a) == nid(b)
        && plmn_eq(&a["tmgi"]["plmnId"], &b["tmgi"]["plmnId"]);
    same_tmgi || ssm(a).is_some() && ssm(a) == ssm(b)
}

/// Whether the TMGI of the `MbsSessionId` `id` is in `range`, a `TmgiRange`.
fn range_contains(range: &Value, id: &Value) -> bool {
    let bound = |name| service_id(range, name);
    let bounds = bound("mbsServiceIdStart").zip(bound("mbsServiceIdEnd"));
    let service = service_id(&id["tmgi"], "mbsServiceId");
    matches!((bounds, service), (Some((start, end)), Some(n)) if (start..=end).contains(&n))
        && plmn_eq(&range["plmnId"], &id["tmgi"]["plmnId"])
        && nid(range) == nid(id)
}

/// An MBS Service ID, 6 hexadecimal digits (TS 29.571 `Tmgi`).
fn service_id(v: &Value, name: &str) -> Option<u32> {
    let digits = v.get(name)?.as_str()?;
    let valid = digits.len() == 6 && digits.bytes().all(|b| b.is_ascii_hexdigit());
    valid.then(|| u32::from_str_radix(digits, 16).ok())?
}

/// The `nid`, with which a TMGI is of an SNPN.
fn nid(v: &Value) -> Option<String> {
    Some(v.get("nid")?.as_str()?.to_ascii_lowercase())
}

/// The source and the destination of the `ssm` of an `MbsSessionId`.
fn ssm(id: &Value) -> Option<(IpAddr, IpAddr)> {
    let address = |name: &str| -> Option<IpAddr> {
        let address = id.get("ssm")?.get(name)?;
        match address.get("ipv4Addr") {
            Some(v4) => Some(IpAddr::V4(v4.as_str()?.parse().ok()?)),
            None => Some(IpAddr::V6(address.get("ipv6Addr")?.as_str()?.parse().ok()?)),
        }
    };
    Some((address("sourceIpAddr")?, address("destIpAddr")?))
}

/// Whether `v` is an `MbsSessionId` of TS 29.571 §5.9.4.1: a TMGI, an SSM or both.
fn is_session_id(v: &Value) -> bool {
    let is_tmgi = |tmgi: &Value| {
        // The rules for a PLMN ID and a NID are those of a Tai.
        let mut tai = serde_json::json!({ "plmnId": tmgi["plmnId"], "tac": "000000" });
        if let Some(nid) = v.get("nid") {
            tai["nid"] = nid.clone();
        }
        service_id(tmgi, "mbsServiceId").is_some() && is_tai(&tai)
    };
    let (tmgi, has_ssm) = (v.get("tmgi"), v.get("ssm").is_some());
    (tmgi.is_some() || has_ssm) && tmgi.is_none_or(is_tmgi) && (!has_ssm || ssm(v).is_some())
}

#[cfg(test)]
#[path = "mbs_sessions_tests.rs"]
mod tests;
