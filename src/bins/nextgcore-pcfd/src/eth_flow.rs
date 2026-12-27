//! The flows of an AF or of the subscriber store as the PCC rules have them.
//!
//! On N7 a flow is written as for the downlink, and `flowDirection` says for which direction
//! it is (TS 29.512 §5.6.2.14, and TS 29.212 §5.4.2 for the IP ones). An AF writes its uplink
//! flow from the UE (TS 29.514 §5.6.2.17 NOTE 2 and 3, TS 29.214 §5.3.8), so it is turned round.

use serde_json::{Map, Value};

use crate::nudr_handler::FlowDirection;

/// An `EthFlowDescription` as for the downlink, and the direction it is for.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct EthFlow {
    pub description: Value,
    pub direction: FlowDirection,
}

/// `permit in` from the UE to the remote end as `permit out` from there to the UE. `None` when
/// `description` is no uplink flow description.
pub fn uplink_as_downlink(description: &str) -> Option<String> {
    let words: Vec<&str> = description.split_whitespace().collect();
    let ["permit", "in", proto, "from", ends @ ..] = words.as_slice() else {
        return None;
    };
    let to = ends.iter().position(|w| *w == "to")?;
    let (ue, remote) = (ends[..to].join(" "), ends[to + 1..].join(" "));
    Some(format!("permit out {proto} from {remote} to {ue}"))
}

/// Four hexadecimal digits, as the specification writes them.
fn four_digits(text: &str) -> Option<String> {
    let digits = text.len() == 4 && text.bytes().all(|b| b.is_ascii_hexdigit());
    digits.then(|| text.to_ascii_uppercase())
}

impl EthFlow {
    /// Read an `EthFlowDescription` (TS 29.514 §5.6.2.17). `Err` says what is wrong with it,
    /// without its values.
    pub fn read(value: &Value) -> Result<Self, String> {
        if !value.is_object() {
            return Err("it is not an object".into());
        }
        let text = |name: &str| match &value[name] {
            Value::Null => Ok(None),
            Value::String(s) => Ok(Some(s.as_str())),
            _ => Err(format!("{name} is not a string")),
        };
        // Of the feature MacAddressRange, which is not negotiated. Without its end a range would
        // be another flow.
        for end in ["srcMacAddrEnd", "destMacAddrEnd"] {
            if !value[end].is_null() {
                return Err(format!("{end}: ranges of MAC addresses are not supported"));
            }
        }
        let direction = match text("fDir")? {
            None => FlowDirection::Bidirectional,
            Some("DOWNLINK") => FlowDirection::Downlink,
            Some("UPLINK") => FlowDirection::Uplink,
            Some(_) => return Err("fDir is not DOWNLINK or UPLINK".into()),
        };
        let uplink = direction == FlowDirection::Uplink;
        let mut out = Map::new();

        let ethertype = text("ethType")?.ok_or("ethType is missing")?;
        let ethertype = four_digits(ethertype).ok_or("ethType is not four hexadecimal digits")?;
        let mac = |name: &str| {
            let read = |mac| crate::context::normalize_mac(mac).ok_or(());
            let mac = text(name)?.map(read).transpose();
            mac.map_err(|()| format!("{name} is not a MAC address"))
        };
        let (mut source, mut destination) = (mac("sourceMacAddr")?, mac("destMacAddr")?);
        if uplink {
            std::mem::swap(&mut source, &mut destination);
        }
        for (name, mac) in [("sourceMacAddr", source), ("destMacAddr", destination)] {
            if let Some(mac) = mac {
                out.insert(name.into(), mac.into());
            }
        }

        if let Some(ip) = ip_flow(text("fDesc")?, &ethertype, uplink)? {
            out.insert("fDesc".into(), ip.into());
        }
        out.insert("ethType".into(), ethertype.into());

        if !value["vlanTags"].is_null() {
            let tags = value["vlanTags"].as_array();
            let tags = tags.filter(|t| (1..=2).contains(&t.len()));
            let tags = tags.ok_or("vlanTags are not one or two")?;
            let tag = |(n, tag): (usize, &Value)| match tag.as_str()? {
                // The Service-VLAN tag alone.
                "" if n == 0 && tags.len() == 2 => Some(String::new()),
                tag => four_digits(tag),
            };
            let tags: Option<Vec<String>> = tags.iter().enumerate().map(tag).collect();
            let tags = tags.ok_or("a VLAN tag is not four hexadecimal digits")?;
            out.insert("vlanTags".into(), tags.into());
        }
        if direction != FlowDirection::Bidirectional {
            out.insert("fDir".into(), "DOWNLINK".into());
        }
        Ok(Self {
            description: out.into(),
            direction,
        })
    }
}

/// The `fDesc` of an Ethernet flow as for the downlink. It "shall be present when the Ethertype
/// is IP", and its direction is that of the flow (NOTE 3).
fn ip_flow(
    description: Option<&str>,
    ethertype: &str,
    uplink: bool,
) -> Result<Option<String>, String> {
    let (ipv4, ipv6) = (ethertype == "0800", ethertype == "86DD");
    let Some(description) = description else {
        return match ipv4 || ipv6 {
            true => Err("fDesc is missing, and the Ethertype is IP".into()),
            false => Ok(None),
        };
    };
    if !ipv4 && !ipv6 {
        return Err("it has an fDesc, and the Ethertype is not IP".into());
    }
    let description = match uplink {
        true => uplink_as_downlink(description).ok_or("fDesc is not `permit in`")?,
        false => description.to_string(),
    };
    let rule = nextgcore_ipfw::compile_rule(&description);
    let rule = rule.map_err(|_| "fDesc is not a flow description of its direction")?;
    if (ipv4 && (rule.ipv6_src || rule.ipv6_dst)) || (ipv6 && (rule.ipv4_src || rule.ipv4_dst)) {
        return Err("the addresses of fDesc are not of the Ethertype".into());
    }
    Ok(Some(description))
}

/// Check the Ethernet flows of the media components of `info` (`AppSessionContextReqData`), for
/// a PDU session that is an Ethernet one or not. `Err` says what is wrong, without the values.
pub fn check(info: &Value, ethernet_session: bool) -> Result<(), String> {
    let map = |v: &Value| v.as_object().cloned().unwrap_or_default();
    for (key, component) in map(&info["medComponents"]) {
        let n = crate::af_service_info::med_comp_n(&key, &component).unwrap_or(0);
        for sub in map(&component["medSubComps"]).values() {
            let flows = &sub["ethfDescs"];
            if flows.is_null() {
                continue;
            }
            let wrong = |why: String| Err(format!("media component {n}: {why}"));
            let flows = flows.as_array().filter(|a| (1..=2).contains(&a.len()));
            let Some(flows) = flows else {
                return wrong("ethfDescs are not one or two".into());
            };
            if !sub["fDescs"].is_null() {
                return wrong("it has both fDescs and ethfDescs".into());
            }
            if !ethernet_session {
                return wrong("it has ethfDescs, and the PDU session is not Ethernet".into());
            }
            if let Some(why) = flows.iter().find_map(|v| EthFlow::read(v).err()) {
                return wrong(format!("ethfDescs: {why}"));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// #3545: the uplink flow of an AF is turned round, MAC addresses and IP flow.
    #[test]
    fn an_uplink_flow_is_turned_round_3545() {
        let read = EthFlow::read(&json!({
            "ethType": "0800",
            "fDir": "UPLINK",
            "sourceMacAddr": "0A-00-00-00-00-01",
            "destMacAddr": "02-00-00-00-00-01",
            "fDesc": "permit in 17 from 10.0.0.1 5004 to 192.0.2.1 4000",
            "vlanTags": ["", "00c8"],
        }))
        .unwrap();
        assert_eq!(read.direction, FlowDirection::Uplink);
        assert_eq!(
            read.description,
            json!({
                "ethType": "0800",
                "fDir": "DOWNLINK",
                "sourceMacAddr": "02-00-00-00-00-01",
                "destMacAddr": "0a-00-00-00-00-01",
                "fDesc": "permit out 17 from 192.0.2.1 4000 to 10.0.0.1 5004",
                "vlanTags": ["", "00C8"],
            })
        );
        // What is written is read as it is.
        let again = EthFlow::read(&read.description).unwrap();
        assert_eq!(again.description, read.description);
        assert_eq!(again.direction, FlowDirection::Downlink);
    }

    /// #3545, TS 29.514 §5.6.2.17: a description that is wrong is refused.
    #[test]
    fn a_wrong_ethernet_flow_is_refused_3545() {
        let ip = "permit out ip from 192.0.2.1 to any";
        let ip6 = "permit out ip from 2001:db8::1 to any";
        for right in [
            json!({ "ethType": "88f7" }),
            json!({ "ethType": "0800", "fDesc": ip }),
            json!({ "ethType": "86DD", "fDesc": ip6 }),
            json!({ "ethType": "88F7", "vlanTags": ["0064"] }),
            json!({ "ethType": "88F7", "fDir": null, "sourceMacAddr": null }),
        ] {
            assert!(EthFlow::read(&right).is_ok(), "{right}");
        }
        for wrong in [
            json!("88F7"),
            json!({}),
            json!({ "ethType": 2048 }),
            json!({ "ethType": "800" }),
            json!({ "ethType": "08 0" }),
            json!({ "ethType": "0800" }),
            json!({ "ethType": "86DD" }),
            json!({ "ethType": "0800", "fDesc": ip6 }),
            json!({ "ethType": "86DD", "fDesc": ip }),
            json!({ "ethType": "88F7", "fDesc": ip }),
            json!({ "ethType": "0800", "fDesc": "permit in ip from any to any" }),
            json!({ "ethType": "0800", "fDir": "UPLINK", "fDesc": ip }),
            json!({ "ethType": "0800", "fDesc": "all" }),
            json!({ "ethType": "88F7", "fDir": "BIDIRECTIONAL" }),
            json!({ "ethType": "88F7", "sourceMacAddr": "0a-00-00-00-00" }),
            json!({ "ethType": "88F7", "destMacAddr": 1 }),
            json!({ "ethType": "88F7", "srcMacAddrEnd": "0a-00-00-00-00-02" }),
            json!({ "ethType": "88F7", "destMacAddrEnd": "0a-00-00-00-00-02" }),
            json!({ "ethType": "88F7", "vlanTags": [] }),
            json!({ "ethType": "88F7", "vlanTags": [""] }),
            json!({ "ethType": "88F7", "vlanTags": ["0064", ""] }),
            json!({ "ethType": "88F7", "vlanTags": ["0064", "0065", "0066"] }),
            json!({ "ethType": "88F7", "vlanTags": ["64"] }),
            json!({ "ethType": "88F7", "vlanTags": [100] }),
            json!({ "ethType": "88F7", "vlanTags": "0064" }),
        ] {
            assert!(EthFlow::read(&wrong).is_err(), "{wrong}");
        }
    }

    #[test]
    fn only_an_uplink_ip_flow_is_turned_round_3614() {
        let turned = uplink_as_downlink("permit in 6 from 10.0.0.1 to 2.2.2.2/24 80-90");
        let want = "permit out 6 from 2.2.2.2/24 80-90 to 10.0.0.1";
        assert_eq!(turned.as_deref(), Some(want));
        for other in ["permit out ip from any to any", "permit in ip from any", ""] {
            assert_eq!(uplink_as_downlink(other), None);
        }
    }
}
