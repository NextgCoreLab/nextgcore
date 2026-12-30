//! The sm-data (TS 29.503 §6.1.6.2.8) that this UDR builds from a subscriber record.
//!
//! #3910: the `type` of a session is the PDU session type of TS 24.501 §9.11.4.11. An Ethernet
//! session may have limits beside it: `allowed_mac_addresses` and `allowed_vlan_tags`. A DNN
//! whose type or limits cannot be read is left out, since an SMF takes a DNN without types, or
//! without limits, as one that allows all. The same holds for a `secondary_auth` that is neither
//! true nor false (#3947): the SMF would let the UE in without the authentication.

use nextgcore_dbi::types::session_type::{
    ABSENT, ETHERNET, IPV4, IPV4V6, IPV6, UNREADABLE, UNSTRUCTURED,
};
use nextgcore_dbi::types::{
    NextgcoreArp, NextgcoreIp, NextgcoreSecondaryAuth, NextgcoreSession, NextgcoreSubscriptionData,
};
use serde_json::{json, Map, Value};

/// At most this many allowed MAC addresses and VLAN tags (TS 23.501 §5.6.10.2).
const MOST_ALLOWED: usize = 16;

/// The members of a `DnnConfiguration` that limit an Ethernet session.
type Limits = Vec<(&'static str, Vec<Value>)>;

/// The `PduSessionType` of a session and its limits, or why it is not served.
fn served_type(session: &NextgcoreSession) -> Result<(&'static str, Limits), String> {
    if session.secondary_auth == NextgcoreSecondaryAuth::Unreadable {
        return Err("its secondary_auth is neither true nor false".into());
    }
    match session.session_type {
        IPV4 => Ok(("IPV4", Limits::new())),
        IPV6 => Ok(("IPV6", Limits::new())),
        IPV4V6 | ABSENT => Ok(("IPV4V6", Limits::new())),
        UNSTRUCTURED => Ok(("UNSTRUCTURED", Limits::new())),
        ETHERNET => Ok(("ETHERNET", limits(session)?)),
        UNREADABLE => Err("its type is not a whole number from 1 to 5".into()),
        other => Err(format!("its type {other} is not known")),
    }
}

fn limits(session: &NextgcoreSession) -> Result<Limits, String> {
    let mut limits = Limits::new();
    let macs = &session.allowed_mac_addresses;
    let tags = &session.allowed_vlan_tags;
    if let Some(text) = macs {
        let macs = allowed(text, mac).ok_or("its allowed_mac_addresses cannot be used")?;
        limits.push(("allowedMacAddresses", macs));
    }
    if let Some(text) = tags {
        let tags = allowed(text, vlan_tag).ok_or("its allowed_vlan_tags cannot be used")?;
        limits.push(("vlanTagAllowed", tags));
    }
    Ok(limits)
}

/// A list that every entry of is right. An empty one says nothing about what is allowed.
fn allowed(text: &str, entry: fn(&Value) -> Option<Value>) -> Option<Vec<Value>> {
    let list: Vec<Value> = serde_json::from_str(text).ok()?;
    let right = (1..=MOST_ALLOWED).contains(&list.len());
    right.then(|| list.iter().map(entry).collect())?
}

fn is_hex(text: &str, len: usize) -> bool {
    text.len() == len && text.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The address of one station as `MacAddr48` (TS 29.571), also when it is written with colons.
fn mac(value: &Value) -> Option<Value> {
    let text = value.as_str()?.replace(':', "-");
    let octets: Vec<&str> = text.split('-').collect();
    let right = octets.len() == 6 && octets.iter().all(|o| is_hex(o, 2));
    let first = u8::from_str_radix(octets[0], 16).ok()?;
    (right && first & 1 == 0).then(|| text.into())
}

/// A `VlanTagValue` (TS 29.503). One with another member is wrong: that could be a limit.
fn vlan_tag(value: &Value) -> Option<Value> {
    let tag = value.as_object()?;
    let right = tag.iter().all(|(name, value)| {
        let digits = |len, last| {
            let text = value.as_str();
            text.is_some_and(|t| is_hex(t, len) && (len > 1 || t <= last))
        };
        match name.as_str() {
            "vlanTagValue" => digits(4, ""),
            "vid" => digits(3, ""),
            "pcp" => digits(1, "7"),
            "dei" => digits(1, "1"),
            _ => false,
        }
    });
    (right && tag.contains_key("vlanTagValue")).then(|| value.clone())
}

/// The DNNs of a record that the sm-data leaves out, and why.
pub fn unusable_sessions(data: &NextgcoreSubscriptionData) -> Vec<(&str, String)> {
    let sessions = data.slice.iter().flat_map(|slice| &slice.session);
    sessions
        .filter_map(|s| Some((s.name.as_deref()?, served_type(s).err()?)))
        .collect()
}

/// The `odbPacketServices` of the subscriber (TS 29.571 §5.7.3.2), if the operator bars
/// packet services (#2973). The other bars are about calls.
pub fn packet_services_bar(data: &NextgcoreSubscriptionData) -> Option<&'static str> {
    match data.barring_bit()? {
        0 => Some("ALL_PACKET_SERVICES"),
        1 => Some("ROAMER_ACCESS_HPLMN_AP"),
        2 => Some("ROAMER_ACCESS_VPLMN_AP"),
        _ => None,
    }
}

/// Build the TS 29.571 §5.5.3 `Arp` JSON object.
///
/// All three members (`priorityLevel`, `preemptCap`, `preemptVuln`) are
/// required by the schema; a strict OpenAPI-validating SMF rejects the
/// DnnConfiguration when either pre-emption field is absent.
///
/// Mapping (mirrors the legacy `nudr_handler.rs:636-648`):
/// - `pre_emption_capability == 1`   → `"MAY_PREEMPT"`, else `"NOT_PREEMPT"`
/// - `pre_emption_vulnerability == 1` → `"PREEMPTABLE"`, else `"NOT_PREEMPTABLE"`
fn arp_json(arp: &NextgcoreArp) -> Value {
    let preempt_cap = if arp.pre_emption_capability == 1 {
        "MAY_PREEMPT"
    } else {
        "NOT_PREEMPT"
    };
    let preempt_vuln = if arp.pre_emption_vulnerability == 1 {
        "PREEMPTABLE"
    } else {
        "NOT_PREEMPTABLE"
    };
    json!({
        "priorityLevel": arp.priority_level,
        "preemptCap": preempt_cap,
        "preemptVuln": preempt_vuln,
    })
}

/// The framed routes of a session as TS 29.503 `FrameRouteInfo` (§6.1.6.2.54). A route that
/// is no prefix of the wanted IP version is left out.
fn frame_routes(member: &str, routes: &[String]) -> Vec<Value> {
    let ipv4 = member == "ipv4Mask";
    let prefix = |route: &String| {
        let (address, length) = route.trim().split_once('/')?;
        let address: std::net::IpAddr = address.parse().ok()?;
        let length: u8 = length.parse().ok()?;
        let (fits, longest) = match address {
            std::net::IpAddr::V4(_) => (ipv4, 32),
            // `Ipv6Prefix` has no form with a dotted IPv4 part.
            std::net::IpAddr::V6(a) => (!ipv4 && a.to_ipv4_mapped().is_none(), 128),
        };
        (fits && length <= longest).then(|| json!({ member: format!("{address}/{length}") }))
    };
    routes.iter().filter_map(prefix).collect()
}

/// The provisioned addresses of the UE as `staticIpAddress` (TS 29.503 Table 6.1.6.2.9-1,
/// #2732). An address that is all zeros is none.
fn static_addresses(ue: &NextgcoreIp) -> Vec<Value> {
    let v4 = std::net::Ipv4Addr::from(ue.addr);
    let v6 = std::net::Ipv6Addr::from(ue.addr6);
    let v4 = (ue.ipv4 && !v4.is_unspecified()).then(|| json!({ "ipv4Addr": v4 }));
    let v6 = (ue.ipv6 && !v6.is_unspecified()).then(|| json!({ "ipv6Addr": v6 }));
    v4.into_iter().chain(v6).collect()
}

/// The sm-data of a subscriber: `SessionManagementSubscriptionData` (TS 29.503 §6.1.6.2.8) for
/// each slice.
pub fn build_sm_data(data: &NextgcoreSubscriptionData) -> Value {
    let mut sm_data_list = Vec::new();
    for slice in &data.slice {
        let mut sm_entry = Map::new();
        let mut snssai = Map::new();
        snssai.insert("sst".to_string(), Value::Number(slice.s_nssai.sst.into()));
        if slice.s_nssai.has_sd() {
            snssai.insert(
                "sd".to_string(),
                Value::String(format!("{:06x}", slice.s_nssai.sd.v)),
            );
        }
        sm_entry.insert("singleNssai".to_string(), Value::Object(snssai));
        // The same as in the am-data (TS 29.503 Table 6.1.6.2.8-1, NOTE 2).
        if let Some(bar) = packet_services_bar(data) {
            sm_entry.insert("odbPacketServices".to_string(), bar.into());
        }
        if !data.internal_group_ids.is_empty() {
            let groups = data.internal_group_ids.clone();
            sm_entry.insert("internalGroupIds".to_string(), groups.into());
        }
        let mut dnn_configs = Map::new();
        for sess in &slice.session {
            if let Some(dnn) = &sess.name {
                let Ok((pdu_type, limits)) = served_type(sess) else {
                    continue;
                };
                // TS 29.505 §5.4.4 sscModes: NextgcoreSession carries no provisioned
                // SSC-mode field in the current DB schema.  The legacy
                // nudr_handler.rs:627 emitted the full set {1,2,3} as the
                // documented default, which is used here. (udrd-12)
                let mut config = json!({
                    "pduSessionTypes": { "defaultSessionType": pdu_type, "allowedSessionTypes": [pdu_type] },
                    "sscModes": {
                        "defaultSscMode": "SSC_MODE_1",
                        "allowedSscModes": ["SSC_MODE_1", "SSC_MODE_2", "SSC_MODE_3"]
                    },
                    "5gQosProfile": { "5qi": sess.qos.index, "arp": arp_json(&sess.qos.arp) },
                    "sessionAmbr": { "uplink": format_ambr(sess.ambr.uplink), "downlink": format_ambr(sess.ambr.downlink) }
                });
                for (member, limit) in limits {
                    config[member] = limit.into();
                }
                if sess.secondary_auth == NextgcoreSecondaryAuth::Needed {
                    config["secondaryAuth"] = true.into();
                }
                // An Ethernet session has no address.
                if matches!(sess.session_type, ABSENT | IPV4 | IPV6 | IPV4V6) {
                    for (list, member, routes) in [
                        ("ipv4FrameRouteList", "ipv4Mask", &sess.ipv4_framed_routes),
                        ("ipv6FrameRouteList", "ipv6Prefix", &sess.ipv6_framed_routes),
                    ] {
                        let routes = frame_routes(member, routes);
                        if !routes.is_empty() {
                            config[list] = routes.into();
                        }
                    }
                    let addresses = static_addresses(&sess.ue_ip);
                    if !addresses.is_empty() {
                        config["staticIpAddress"] = addresses.into();
                    }
                }
                dnn_configs.insert(dnn.clone(), config);
            }
        }
        // A DNN that is not served is not subscribed, also where the wildcard DNN is.
        for sess in slice.session.iter().filter(|s| served_type(s).is_err()) {
            if let Some(dnn) = &sess.name {
                dnn_configs.remove(dnn);
                dnn_configs.remove("*");
            }
        }
        if !dnn_configs.is_empty() {
            sm_entry.insert("dnnConfigurations".to_string(), Value::Object(dnn_configs));
        }
        sm_data_list.push(Value::Object(sm_entry));
    }
    Value::Array(sm_data_list)
}

/// Lossless AMBR formatter (udrd-02).
///
/// Chooses the largest SI unit (`Tbps` → `Gbps` → `Mbps` → `Kbps` → `bps`)
/// that divides `bps` exactly, producing a value that round-trips back to the
/// original bit-rate.  Truncating integer division is intentionally avoided —
/// `1_500_000_000 bps` becomes `"1500 Mbps"`, not `"1 Gbps"`.
///
/// The output always matches the TS 29.571 `BitRate` pattern
/// `^\d+(\.\d+)? (bps|Kbps|Mbps|Gbps|Tbps)$`.
pub fn format_ambr(bps: u64) -> String {
    if bps == 0 {
        return "0 bps".to_string();
    }
    const TBPS: u64 = 1_000_000_000_000;
    const GBPS: u64 = 1_000_000_000;
    const MBPS: u64 = 1_000_000;
    const KBPS: u64 = 1_000;
    if bps.is_multiple_of(TBPS) {
        format!("{} Tbps", bps / TBPS)
    } else if bps.is_multiple_of(GBPS) {
        format!("{} Gbps", bps / GBPS)
    } else if bps.is_multiple_of(MBPS) {
        format!("{} Mbps", bps / MBPS)
    } else if bps.is_multiple_of(KBPS) {
        format!("{} Kbps", bps / KBPS)
    } else {
        format!("{bps} bps")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextgcore_dbi::types::NextgcoreSliceData;

    fn session(name: &str, session_type: i32) -> NextgcoreSession {
        NextgcoreSession {
            name: Some(name.into()),
            session_type,
            ..Default::default()
        }
    }

    fn data(session: Vec<NextgcoreSession>) -> NextgcoreSubscriptionData {
        let slice = NextgcoreSliceData {
            session,
            ..Default::default()
        };
        NextgcoreSubscriptionData {
            slice: vec![slice],
            ..Default::default()
        }
    }

    /// The configurations of the DNNs of the only slice.
    fn dnns(data: &NextgcoreSubscriptionData) -> Value {
        build_sm_data(data)[0]["dnnConfigurations"].clone()
    }

    /// Each type is served as itself, none as IPV4V6 as ever, and one that is not known not at
    /// all: a DNN configuration without types would allow each of them.
    #[test]
    fn a_dnn_has_the_type_of_the_record_3910() {
        for (number, name) in [
            (ABSENT, "IPV4V6"),
            (1, "IPV4"),
            (2, "IPV6"),
            (3, "IPV4V6"),
            (4, "UNSTRUCTURED"),
            (5, "ETHERNET"),
        ] {
            let data = data(vec![session("internet", number)]);
            let types = json!({ "defaultSessionType": name, "allowedSessionTypes": [name] });
            assert_eq!(dnns(&data)["internet"]["pduSessionTypes"], types);
            assert_eq!(unusable_sessions(&data), []);
        }
        for number in [UNREADABLE, -7, 6, 99] {
            let data = data(vec![session("internet", number), session("ims", 1)]);
            let served = dnns(&data);
            assert!(served.get("internet").is_none(), "{number}: {served}");
            assert_eq!(
                served["ims"]["pduSessionTypes"]["defaultSessionType"],
                "IPV4"
            );
            let why = unusable_sessions(&data);
            assert_eq!(why.len(), 1);
            assert_eq!(why[0].0, "internet");
        }
    }

    /// The wildcard DNN and a second entry of the same name do not stand in for a DNN that is
    /// left out.
    #[test]
    fn nothing_stands_in_for_a_dnn_that_is_left_out_3910() {
        let (wrong, right) = (session("internet", 9), session("internet", 1));
        let (any, ims) = (session("*", 3), session("ims", 1));
        for sessions in [
            vec![wrong.clone(), right.clone(), any.clone(), ims.clone()],
            vec![any.clone(), right.clone(), ims.clone(), wrong],
        ] {
            let served = dnns(&data(sessions));
            assert_eq!(Vec::from_iter(served.as_object().unwrap().keys()), ["ims"]);
        }
        let served = dnns(&data(vec![any, right, ims]));
        assert_eq!(served.as_object().unwrap().len(), 3);
    }

    /// #3947: a DNN has `secondaryAuth` when the record asks for it, and is left out when the
    /// record has something that is no answer; the wildcard DNN does not stand in for it.
    #[test]
    fn a_dnn_asks_for_the_secondary_authentication_of_the_record_3947() {
        use NextgcoreSecondaryAuth::{Needed, NotNeeded, Unreadable};
        for kind in [ABSENT, IPV4, ETHERNET] {
            let with = |secondary_auth| NextgcoreSession {
                secondary_auth,
                ..session("office", kind)
            };
            let served = dnns(&data(vec![with(Needed), session("internet", IPV4)]));
            assert_eq!(served["office"]["secondaryAuth"], true);
            for (dnn, of) in [
                ("internet", &served),
                ("office", &dnns(&data(vec![with(NotNeeded)]))),
            ] {
                let config = of[dnn].as_object().unwrap();
                assert!(!config.contains_key("secondaryAuth"), "{config:?}");
            }
            let wrong = data(vec![
                with(Unreadable),
                session("*", IPV4),
                session("ims", IPV4),
            ]);
            let served = dnns(&wrong);
            assert_eq!(Vec::from_iter(served.as_object().unwrap().keys()), ["ims"]);
            let why = "its secondary_auth is neither true nor false".to_string();
            assert_eq!(unusable_sessions(&wrong), [("office", why)]);
        }
    }

    /// The limits are those of an Ethernet session alone, which has no address and no route.
    #[test]
    fn an_ethernet_session_has_its_limits_and_no_address_3910() {
        let mut lan = session("lan", ETHERNET);
        lan.allowed_mac_addresses =
            Some(json!(["02-00-00-00-00-0a", "02:00:00:00:00:0B"]).to_string());
        let tags = json!([{ "vlanTagValue": "0007", "vid": "007" }, { "vlanTagValue": "E00F",
            "pcp": "7", "dei": "0" }]);
        lan.allowed_vlan_tags = Some(tags.to_string());
        lan.ipv4_framed_routes = vec!["192.0.2.0/24".into()];
        lan.ue_ip.ipv4 = true;
        lan.ue_ip.addr = 0x0A2D_0005;
        let served = dnns(&data(vec![lan.clone()]))["lan"].clone();
        let macs = json!(["02-00-00-00-00-0a", "02-00-00-00-00-0B"]);
        assert_eq!(served["allowedMacAddresses"], macs);
        assert_eq!(served["vlanTagAllowed"], tags);
        for name in ["ipv4FrameRouteList", "staticIpAddress"] {
            assert!(served.get(name).is_none(), "{served}");
        }
        lan.session_type = IPV4;
        let served = dnns(&data(vec![lan]))["lan"].clone();
        for name in ["allowedMacAddresses", "vlanTagAllowed"] {
            assert!(served.get(name).is_none(), "{served}");
        }
        for name in ["ipv4FrameRouteList", "staticIpAddress"] {
            assert!(served.get(name).is_some(), "{served}");
        }
    }

    /// One wrong entry, no entry, or too many: the session would run without a limit, or with
    /// less than the operator wanted, so the DNN is left out.
    #[test]
    fn a_limit_that_cannot_be_read_leaves_the_dnn_out_3910() {
        let station = |n: usize| json!(format!("02-00-00-00-00-{n:02x}"));
        let tag = |n: usize| json!({ "vlanTagValue": format!("{n:04x}") });
        let many = |n, entry: &dyn Fn(usize) -> Value| Value::from_iter((0..n).map(entry));
        let served = |macs: Option<Value>, tags: Option<Value>| {
            let mut lan = session("lan", ETHERNET);
            lan.allowed_mac_addresses = macs.map(|v| v.to_string());
            lan.allowed_vlan_tags = tags.map(|v| v.to_string());
            dnns(&data(vec![lan])).get("lan").is_some()
        };
        assert!(served(None, None));
        assert!(served(Some(many(16, &station)), Some(many(16, &tag))));
        for macs in [
            json!([]),
            json!("02-00-00-00-00-0a"),
            json!([station(1), 5]),
            json!([station(1), "02-00-00-00-00"]),
            json!([station(1), "02-00-00-00-00-0a-0b"]),
            json!([station(1), "02-00-00-00-00-0g"]),
            json!([station(1), "+2-00-00-00-00-0a"]),
            json!([station(1), ""]),
            // A group address, and a range, which TS 29.503 does not have.
            json!([station(1), "01-00-00-00-00-0a"]),
            json!([{ "start": "02-00-00-00-00-00", "end": "02-00-00-00-00-ff" }]),
            many(17, &station),
        ] {
            assert!(!served(Some(macs.clone()), None), "{macs}");
        }
        for tags in [
            json!([]),
            json!({ "vlanTagValue": "0007" }),
            json!([tag(1), 7]),
            json!([tag(1), { "vid": "007" }]),
            json!([tag(1), { "vlanTagValue": 7 }]),
            json!([tag(1), { "vlanTagValue": "007" }]),
            json!([{ "vlanTagValue": "0007", "vid": "7" }]),
            json!([{ "vlanTagValue": "0007", "pcp": "8" }]),
            json!([{ "vlanTagValue": "0007", "dei": "2" }]),
            json!([{ "vlanTagValue": "0007", "Vid": "007" }]),
            many(17, &tag),
        ] {
            assert!(!served(None, Some(tags.clone())), "{tags}");
        }
    }
}
