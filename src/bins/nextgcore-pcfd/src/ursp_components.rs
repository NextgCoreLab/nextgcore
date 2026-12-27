//! The members of an operator's URSP rule for the component types of TS 24.526
//! Table 5.2.1 that [`crate::ue_policy`] has no field of its own for (#3106).
//!
//! The structures are the JSON of the rule: they are read from it, kept in the
//! state file as they are, and mapped to the codec when a policy is built.

use nextgcore_nas::common::types::{PlmnId, Tai};
use nextgcore_nas::fiveg::types::TaiListElement;
use nextgcore_nas::fiveg::ue_policy as nas_updp;
use nextgcore_sbi::datetime::rfc3339_to_epoch;
use serde::{Deserialize, Serialize};

use nas_updp::{ConnectionCapability, RouteSelectionDescriptorComponent, UrspTimestamp};

/// A connection capability: its name, or the number of an operator specific one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Capability {
    Name(String),
    Number(u8),
}

const CAPABILITY_NAMES: [(&str, ConnectionCapability); 16] = [
    ("ims", ConnectionCapability::IMS),
    ("mms", ConnectionCapability::MMS),
    ("supl", ConnectionCapability::SUPL),
    ("internet", ConnectionCapability::INTERNET),
    (
        "lcsUserPlanePositioning",
        ConnectionCapability::LCS_USER_PLANE_POSITIONING,
    ),
    ("iotDelayTolerant", ConnectionCapability::IOT_DELAY_TOLERANT),
    (
        "iotNonDelayTolerant",
        ConnectionCapability::IOT_NON_DELAY_TOLERANT,
    ),
    (
        "downlinkStreaming",
        ConnectionCapability::DOWNLINK_STREAMING,
    ),
    ("uplinkStreaming", ConnectionCapability::UPLINK_STREAMING),
    (
        "vehicularCommunications",
        ConnectionCapability::VEHICULAR_COMMUNICATIONS,
    ),
    (
        "realTimeInteractive",
        ConnectionCapability::REAL_TIME_INTERACTIVE,
    ),
    (
        "unifiedCommunications",
        ConnectionCapability::UNIFIED_COMMUNICATIONS,
    ),
    ("background", ConnectionCapability::BACKGROUND),
    (
        "missionCriticalCommunications",
        ConnectionCapability::MISSION_CRITICAL_COMMUNICATIONS,
    ),
    (
        "timeCriticalCommunications",
        ConnectionCapability::TIME_CRITICAL_COMMUNICATIONS,
    ),
    (
        "lowLatencyLossTolerant",
        ConnectionCapability::LOW_LATENCY_LOSS_TOLERANT,
    ),
];

impl Capability {
    fn to_wire(&self) -> Result<ConnectionCapability, String> {
        let operator = ConnectionCapability::OPERATOR_SPECIFIC_MIN.0
            ..=ConnectionCapability::OPERATOR_SPECIFIC_MAX.0;
        match self {
            Self::Name(name) => CAPABILITY_NAMES
                .iter()
                .find(|(known, _)| known == name)
                .map(|(_, capability)| *capability)
                .ok_or_else(|| format!("unknown connection capability '{name}'")),
            Self::Number(n) if operator.contains(n) => Ok(ConnectionCapability(*n)),
            Self::Number(n) => Err(format!(
                "connection capability {n} is not operator specific (32 to 160)"
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Masked {
    pub value: u8,
    pub mask: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Tag {
    pub pcp: u8,
    pub dei: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MacRange {
    pub low: String,
    pub high: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Ipv4 {
    pub addr: std::net::Ipv4Addr,
    pub mask: std::net::Ipv4Addr,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Ipv6 {
    pub addr: std::net::Ipv6Addr,
    pub prefix_length: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PortRange {
    pub low: u16,
    pub high: u16,
}

/// The same members as those of the descriptor itself, in one component.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct Tuple {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv4_remote_address: Option<Ipv4>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv6_remote_address: Option<Ipv6>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_port_range: Option<PortRange>,
}

impl Tuple {
    fn to_wire(&self) -> Result<nas_updp::Ip3Tuple, String> {
        use nas_updp::{RemoteAddress, RemotePort};
        let remote = match (&self.ipv4_remote_address, &self.ipv6_remote_address) {
            (Some(_), Some(_)) => {
                return Err("ip3Tuple has an IPv4 and an IPv6 address".into());
            }
            (Some(v4), None) => Some(RemoteAddress::Ipv4 {
                addr: v4.addr.octets(),
                mask: v4.mask.octets(),
            }),
            (None, Some(v6)) => Some(RemoteAddress::Ipv6 {
                addr: v6.addr.octets(),
                prefix_len: v6.prefix_length,
            }),
            (None, None) => None,
        };
        let port = match (&self.remote_port, &self.remote_port_range) {
            (Some(_), Some(_)) => {
                return Err("ip3Tuple has a remotePort and a remotePortRange".into());
            }
            (Some(port), None) => Some(RemotePort::Single(*port)),
            (None, Some(range)) => Some(RemotePort::Range {
                low: range.low,
                high: range.high,
            }),
            (None, None) => None,
        };
        Ok(nas_updp::Ip3Tuple {
            remote,
            protocol: self.protocol,
            port,
        })
    }
}

/// Members of a `trafficDescriptor`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct TrafficComponents {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connection_capabilities: Option<Vec<Capability>>,
    #[serde(rename = "ip3Tuple", skip_serializing_if = "Option::is_none")]
    pub ip_3_tuple: Option<Tuple>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub security_parameter_index: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub type_of_service: Option<Masked>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flow_label: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination_mac: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination_mac_range: Option<MacRange>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub c_tag_vid: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub s_tag_vid: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub c_tag_pcp_dei: Option<Tag>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub s_tag_pcp_dei: Option<Tag>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ethertype: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub regular_expression: Option<String>,
    /// OS App Id type, without an OS Id. `osAppId` is the type with both.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pin_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connectivity_group_id: Option<String>,
}

fn mac(text: &str) -> Result<[u8; 6], String> {
    let octets: Option<Vec<u8>> = text
        .split(['-', ':'])
        .map(|octet| match octet.len() {
            2 => nextgcore_core::conv::hex_decode(octet).map(|o| o[0]),
            _ => None,
        })
        .collect();
    octets
        .and_then(|o| o.try_into().ok())
        .ok_or_else(|| format!("'{text}' is not a MAC address"))
}

impl TrafficComponents {
    pub const MEMBERS: [&'static str; 16] = [
        "connectionCapabilities",
        "ip3Tuple",
        "securityParameterIndex",
        "typeOfService",
        "flowLabel",
        "destinationMac",
        "destinationMacRange",
        "cTagVid",
        "sTagVid",
        "cTagPcpDei",
        "sTagPcpDei",
        "ethertype",
        "regularExpression",
        "appId",
        "pinId",
        "connectivityGroupId",
    ];

    pub fn to_wire(&self) -> Result<Vec<nas_updp::TrafficDescriptorComponent>, String> {
        use nas_updp::TrafficDescriptorComponent as C;
        let tag = |t: &Tag| nas_updp::PcpDei {
            pcp: t.pcp,
            dei: t.dei,
        };
        let mut out = Vec::new();
        if let Some(names) = &self.connection_capabilities {
            let ids: Result<Vec<_>, _> = names.iter().map(Capability::to_wire).collect();
            out.push(C::ConnectionCapabilities(ids?));
        }
        if let Some(tuple) = &self.ip_3_tuple {
            out.push(C::Ip3Tuple(tuple.to_wire()?));
        }
        out.extend(self.security_parameter_index.map(C::SecurityParameterIndex));
        out.extend(self.type_of_service.as_ref().map(|t| C::TypeOfService {
            value: t.value,
            mask: t.mask,
        }));
        out.extend(self.flow_label.map(C::FlowLabel));
        if let Some(address) = &self.destination_mac {
            out.push(C::DestinationMac(mac(address)?));
        }
        if let Some(range) = &self.destination_mac_range {
            out.push(C::DestinationMacRange {
                low: mac(&range.low)?,
                high: mac(&range.high)?,
            });
        }
        out.extend(self.c_tag_vid.map(C::CTagVid));
        out.extend(self.s_tag_vid.map(C::STagVid));
        out.extend(self.c_tag_pcp_dei.as_ref().map(|t| C::CTagPcpDei(tag(t))));
        out.extend(self.s_tag_pcp_dei.as_ref().map(|t| C::STagPcpDei(tag(t))));
        out.extend(self.ethertype.map(C::Ethertype));
        out.extend(self.regular_expression.clone().map(C::RegularExpression));
        let octets = |text: &Option<String>| text.clone().map(String::into_bytes);
        out.extend(octets(&self.app_id).map(C::OsAppId));
        out.extend(octets(&self.pin_id).map(C::PinId));
        out.extend(octets(&self.connectivity_group_id).map(C::ConnectivityGroupId));
        Ok(out)
    }
}

/// `PlmnId` of TS 29.571.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plmn {
    pub mcc: String,
    pub mnc: String,
}

/// `Ecgi` of TS 29.571.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EutraCell {
    pub plmn_id: Plmn,
    pub eutra_cell_id: String,
}

/// `Ncgi` of TS 29.571.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NrCell {
    pub plmn_id: Plmn,
    pub nr_cell_id: String,
}

/// A gNB. Its identifier is the number of up to 32 bits, in hexadecimal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Gnb {
    pub plmn_id: Plmn,
    #[serde(rename = "gNBValue")]
    pub gnb_value: String,
}

/// `Tai` of TS 29.571, with a TAC of 6 digits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrackingArea {
    pub plmn_id: Plmn,
    pub tac: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct Location {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ecgis: Vec<EutraCell>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ncgis: Vec<NrCell>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub g_ran_node_ids: Vec<Gnb>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tais: Vec<TrackingArea>,
}

impl Plmn {
    fn to_wire(&self) -> Result<PlmnId, String> {
        crate::ue_policy::parse_plmn(&self.mcc, &self.mnc)
    }
}

/// `digits` hexadecimal digits, or up to as many of them.
fn hexadecimal(text: &str, digits: std::ops::RangeInclusive<usize>) -> Result<u64, String> {
    let all_hex = text.bytes().all(|b| b.is_ascii_hexdigit());
    (all_hex && digits.contains(&text.len()))
        .then(|| u64::from_str_radix(text, 16).ok())
        .flatten()
        .ok_or_else(|| {
            format!(
                "'{text}' does not have {} to {} hexadecimal digits",
                digits.start(),
                digits.end()
            )
        })
}

impl Location {
    fn to_wire(&self) -> Result<Vec<nas_updp::LocationArea>, String> {
        use nas_updp::LocationArea as Area;
        let mut areas = Vec::new();
        if !self.ecgis.is_empty() {
            let cells: Result<Vec<_>, String> = self
                .ecgis
                .iter()
                .map(|c| {
                    Ok(nas_updp::EutraCellId {
                        plmn_id: c.plmn_id.to_wire()?,
                        cell: hexadecimal(&c.eutra_cell_id, 7..=7)? as u32,
                    })
                })
                .collect();
            areas.push(Area::EutraCells(cells?));
        }
        if !self.ncgis.is_empty() {
            let cells: Result<Vec<_>, String> = self
                .ncgis
                .iter()
                .map(|c| {
                    Ok(nas_updp::NrCellId {
                        plmn_id: c.plmn_id.to_wire()?,
                        cell: hexadecimal(&c.nr_cell_id, 9..=9)?,
                    })
                })
                .collect();
            areas.push(Area::NrCells(cells?));
        }
        if !self.g_ran_node_ids.is_empty() {
            let nodes: Result<Vec<_>, String> = self
                .g_ran_node_ids
                .iter()
                .map(|n| {
                    Ok(nas_updp::GlobalGnbId {
                        plmn_id: n.plmn_id.to_wire()?,
                        gnb_id: hexadecimal(&n.gnb_value, 6..=8)? as u32,
                    })
                })
                .collect();
            areas.push(Area::GlobalRanNodes(nodes?));
        }
        // One list has at most 16 tracking areas.
        for tais in self.tais.chunks(16) {
            let tais: Result<Vec<_>, String> = tais
                .iter()
                .map(|t| {
                    let [_, tac @ ..] = (hexadecimal(&t.tac, 6..=6)? as u32).to_be_bytes();
                    Ok(Tai::new(t.plmn_id.to_wire()?, tac))
                })
                .collect();
            areas.push(Area::Tais(vec![TaiListElement::PartialTaiList2 {
                tais: tais?,
            }]));
        }
        Ok(areas)
    }
}

/// Two times of RFC 3339.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Window {
    pub start_time: String,
    pub stop_time: String,
}

fn timestamp(text: &str) -> Result<UrspTimestamp, String> {
    let seconds = rfc3339_to_epoch(text)
        .and_then(|seconds| u32::try_from(seconds).ok())
        .ok_or_else(|| format!("'{text}' is not a time of RFC 3339 before 2106"))?;
    Ok(UrspTimestamp {
        seconds,
        fraction: 0,
    })
}

/// Members of a route selection descriptor.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct RouteComponents {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location_criteria: Option<Location>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time_window: Option<Window>,
    pub multi_access_preference: bool,
    pub non_seamless_non3gpp_offload: bool,
    pub prose_layer3_relay_offload: bool,
    pub prose_multi_path_preference: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pdu_session_pair_id: Option<u8>,
    /// 0 is "v1", 1 is "v2".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rsn: Option<u8>,
}

impl RouteComponents {
    pub const MEMBERS: [&'static str; 8] = [
        "locationCriteria",
        "timeWindow",
        "multiAccessPreference",
        "nonSeamlessNon3gppOffload",
        "proseLayer3RelayOffload",
        "proseMultiPathPreference",
        "pduSessionPairId",
        "rsn",
    ];

    /// The offload indication, which is the only component of its descriptor.
    pub fn offload(&self) -> Option<RouteSelectionDescriptorComponent> {
        if self.non_seamless_non3gpp_offload {
            Some(RouteSelectionDescriptorComponent::NonSeamlessNon3gppOffload)
        } else {
            self.prose_layer3_relay_offload
                .then_some(RouteSelectionDescriptorComponent::ProseLayer3RelayOffload)
        }
    }

    pub fn to_wire(&self) -> Result<Vec<RouteSelectionDescriptorComponent>, String> {
        use RouteSelectionDescriptorComponent as C;
        let mut out = Vec::new();
        if self.multi_access_preference {
            out.push(C::MultiAccessPreference);
        }
        if let Some(location) = &self.location_criteria {
            out.push(C::LocationCriteria(location.to_wire()?));
        }
        if let Some(window) = &self.time_window {
            out.push(C::TimeWindow(nas_updp::TimeWindow {
                start: timestamp(&window.start_time)?,
                stop: timestamp(&window.stop_time)?,
            }));
        }
        out.extend(self.pdu_session_pair_id.map(C::PduSessionPairId));
        out.extend(self.rsn.map(C::Rsn));
        if self.prose_multi_path_preference {
            out.push(C::ProseMultiPathPreference);
        }
        Ok(out)
    }
}

/// The part of `object` that has the names of `members`, or `None` without one.
pub fn read<T: serde::de::DeserializeOwned>(
    object: &serde_json::Value,
    members: &[&str],
) -> Result<Option<T>, String> {
    let part: serde_json::Map<_, _> = object
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(name, _)| members.contains(&name.as_str()))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    if part.is_empty() {
        return Ok(None);
    }
    serde_json::from_value(part.into())
        .map(Some)
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests;
