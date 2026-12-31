//! Ethernet PDU sessions (#3509, TS 23.501 §5.6.10.2).
//!
//! Such a session has no address. The UPF is told that it carries frames, and which N6 network
//! it belongs to: the Network Instance is the DNN. What limits it:
//! - allowed MAC addresses, from the subscription: the UPF drops an uplink frame with another
//!   source address;
//! - allowed VLAN tags, from the subscription or `smf.ethernet`: only frames whose outer tag is
//!   one of them pass, both ways.
//!
//! [`Session::complete`] puts both into every PDR of the session. A PCC rule's flow
//! description is a [`Flow`] here, held as text like the IP ones.
//!
//! The UPF reports the source addresses that the UE uses (TS 29.244 §5.13.5), and the PCF is
//! told of them while its triggers have `UE_MAC_CH` (TS 29.512 §4.2.4.2). No log line has a MAC
//! address: [`Mac`] does not print it.

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::Duration;

use serde_json::{json, Value};

use crate::address_pools::{rank, Slice, SnssaiYaml};
use crate::context::PolicyBinding;
use crate::gsm_build::{pf_component_type as nas, PacketFilterComponent, PacketFilterContent};
use crate::n4_build::{
    apply_action, pfcp_ie, proxying, reporting_trigger, FarParams, PdrParams, PfcpMessageBuilder,
    UrrParams,
};
use crate::pcc_sdf::SDF_UL_PDR_BASE;
use crate::pfcp_path::find_ie;
use crate::policy;
use crate::sm_policy_association::SmPolicyAssociation;
use crate::smf_self;

/// At most this many allowed MAC addresses and VLAN tags of a session (TS 23.501 §5.6.10.2).
const MOST_ALLOWED: usize = 16;
/// The octets of a frame before its payload: the header and two VLAN tags. `smf.mtu` is that of
/// the PDU, which is the whole frame here.
const FRAME_HEADER: u16 = 14 + 2 * 4;
/// After this long without a frame from it, an address counts as gone.
const MAC_INACTIVITY_SECS: u32 = 300;
/// At most this many addresses of a session are held for the PCF.
const MOST_REPORTED: usize = 1024;
/// The rule by which the UPF reports the addresses.
pub(crate) const MAC_URR_ID: u32 = 2;
/// The rules for frames with an S-TAG where the allowed VLAN tags are C-TAGs.
const DROP_UL_PDR_ID: u16 = 4;
const DROP_DL_PDR_ID: u16 = 5;
const DROP_FAR_ID: u32 = 4;
/// The rules for ARP packets where the UPF answers requests, with the FARs of PDRs 1 and 2.
const ARP_UL_PDR_ID: u16 = 6;
const ARP_DL_PDR_ID: u16 = 7;
/// The same for IPv6 Neighbour Solicitations.
const ND_UL_PDR_ID: u16 = 8;
const ND_DL_PDR_ID: u16 = 9;
/// The application that these PDRs are for (TS 29.244 §5.13.3), by the name that the UPF has.
const SOLICITATIONS: &str = "ipv6-neighbour-solicitation";
/// The octets that the packet filters of a session's PCC rules may have in one PFCP message.
const MOST_FILTER_OCTETS: usize = 32 * 1024;

const CORE: u8 = 1;

/// A MAC address (`MacAddr48`, TS 29.571).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Mac(pub [u8; 6]);

impl fmt::Debug for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Mac(..)")
    }
}

impl TryFrom<String> for Mac {
    type Error = &'static str;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        let mut octets = [0; 6];
        let mut parts = text.split('-');
        for octet in &mut octets {
            *octet = (parts.next().and_then(hex_octet)).ok_or("not a MAC address")?;
        }
        match parts.next() {
            None => Ok(Self(octets)),
            Some(_) => Err("not a MAC address"),
        }
    }
}

impl From<Mac> for String {
    fn from(mac: Mac) -> Self {
        mac.0.map(|o| format!("{o:02X}")).join("-")
    }
}

impl Mac {
    fn is_group(self) -> bool {
        self.0[0] & 1 != 0
    }
}

/// `len` hexadecimal digits.
fn hex(text: &str, len: usize) -> Option<u16> {
    let digits = text.len() == len && text.bytes().all(|b| b.is_ascii_hexdigit());
    digits.then(|| u16::from_str_radix(text, 16).ok())?
}

fn hex_octet(text: &str) -> Option<u8> {
    hex(text, 2).map(|o| o as u8)
}

/// What a VLAN tag must have; at least one of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Tag {
    pub vid: Option<u16>,
    pub pcp: Option<u8>,
    pub dei: Option<bool>,
}

impl Tag {
    fn vid(vid: u16) -> Self {
        Self {
            vid: Some(vid),
            pcp: None,
            dei: None,
        }
    }

    /// PCP, DEI and VID as four hexadecimal digits (TS 29.514 `vlanTags`, TS 29.503
    /// `vlanTagValue`).
    fn whole(text: &str) -> Option<Self> {
        let value = hex(text, 4)?;
        Some(Self {
            vid: Some(value & 0xFFF),
            pcp: Some((value >> 13) as u8),
            dei: Some(value & 0x1000 != 0),
        })
    }

    /// A `VlanTagValue` (TS 29.503): with one of `vid`, `pcp` and `dei`, those alone count.
    fn subscribed(value: &Value) -> Option<Self> {
        let whole = Self::whole(value["vlanTagValue"].as_str()?)?;
        let part = |name: &str| match &value[name] {
            Value::Null => Some(None),
            v => v.as_str().map(Some),
        };
        let (vid, pcp, dei) = (part("vid")?, part("pcp")?, part("dei")?);
        if (vid, pcp, dei) == (None, None, None) {
            return Some(whole);
        }
        let digit = |text: &str, most: u16| hex(text, 1).filter(|d| *d <= most);
        Some(Self {
            vid: vid.map(|v| hex(v, 3).ok_or(())).transpose().ok()?,
            pcp: (pcp.map(|v| digit(v, 7).ok_or(())).transpose().ok()?).map(|p| p as u8),
            dei: (dei.map(|v| digit(v, 1).ok_or(())).transpose().ok()?).map(|d| d == 1),
        })
    }

    /// Whether every frame with the tag `other` has this one.
    fn covers(self, other: Self) -> bool {
        fn part<T: PartialEq>(own: Option<T>, other: Option<T>) -> bool {
            own.is_none() || own == other
        }
        part(self.vid, other.vid) && part(self.pcp, other.pcp) && part(self.dei, other.dei)
    }

    /// The C-TAG and S-TAG IEs (TS 29.244 §8.2.94, §8.2.95).
    fn pfcp(self) -> [u8; 3] {
        let vid = self.vid.unwrap_or(0);
        let flags = u8::from(self.pcp.is_some())
            | u8::from(self.dei.is_some()) << 1
            | u8::from(self.vid.is_some()) << 2;
        let dei = u8::from(self.dei == Some(true)) << 3;
        let high = ((vid >> 8) as u8) << 4 | dei | self.pcp.unwrap_or(0);
        [flags, high, vid as u8]
    }

    /// The VID in such an IE.
    fn vid_of(ie: &[u8]) -> Option<u16> {
        let [flags, high, low] = ie.get(..3)?.try_into().ok()?;
        (flags & 4 != 0).then(|| u16::from(high >> 4) << 8 | u16::from(low))
    }
}

/// The two kinds of VLAN tag (IEEE 802.1Q).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TagType {
    #[default]
    CTag,
    STag,
}

/// One entry of `smf.ethernet`.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EthernetYaml {
    dnn: Option<String>,
    s_nssai: Option<SnssaiYaml>,
    #[serde(default)]
    allowed_vlan_tags: Vec<u16>,
    #[serde(default)]
    vlan_tag_type: TagType,
    mac_inactivity_time: Option<u32>,
    #[serde(default)]
    arp_proxy: bool,
    #[serde(default)]
    nd_proxy: bool,
}

/// A checked entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnnSettings {
    dnn: Option<String>,
    slice: Option<Slice>,
    settings: Settings,
}

/// What this SMF has for the Ethernet sessions of a DNN.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    vlans: Vec<u16>,
    tag_type: TagType,
    mac_inactivity_secs: u32,
    arp_proxy: bool,
    nd_proxy: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            vlans: Vec::new(),
            tag_type: TagType::default(),
            mac_inactivity_secs: MAC_INACTIVITY_SECS,
            arp_proxy: false,
            nd_proxy: false,
        }
    }
}

/// Check `smf.ethernet`.
pub fn parse(entries: Vec<EthernetYaml>) -> Result<Vec<DnnSettings>, String> {
    let mut all: Vec<DnnSettings> = Vec::new();
    for (n, entry) in (1..).zip(entries) {
        let slice = entry.s_nssai.as_ref().map(SnssaiYaml::check).transpose();
        let slice = slice.map_err(|e| format!("entry {n}: {e}"))?;
        if entry.dnn.as_deref().is_some_and(|d| d.trim().is_empty()) {
            return Err(format!("entry {n}: the DNN is empty"));
        }
        let same = |t: &DnnSettings| (&t.dnn, &t.slice) == (&entry.dnn, &slice);
        if all.iter().any(same) {
            return Err(format!(
                "entry {n}: an entry before is for the same DNN and slice"
            ));
        }
        let vlans = entry.allowed_vlan_tags;
        if vlans.len() > MOST_ALLOWED {
            return Err(format!("entry {n}: more than {MOST_ALLOWED} VLAN tags"));
        }
        if let Some(vid) = vlans.iter().find(|v| !(1..=4094).contains(*v)) {
            return Err(format!("entry {n}: {vid} is no VLAN ID (1 to 4094)"));
        }
        let secs = entry.mac_inactivity_time.unwrap_or(MAC_INACTIVITY_SECS);
        if secs == 0 {
            return Err(format!("entry {n}: mac_inactivity_time is 0"));
        }
        all.push(DnnSettings {
            dnn: entry.dnn,
            slice,
            settings: Settings {
                vlans,
                tag_type: entry.vlan_tag_type,
                mac_inactivity_secs: secs,
                arp_proxy: entry.arp_proxy,
                nd_proxy: entry.nd_proxy,
            },
        });
    }
    Ok(all)
}

/// The settings of the entry that names the DNN and slice most closely.
pub fn configured(dnn: &str, slice: Option<(u8, Option<&str>)>) -> Settings {
    let handle = smf_self();
    let Ok(ctx) = handle.read() else {
        return Settings::default();
    };
    let named = (ctx.ethernet.iter())
        .filter_map(|t| Some((rank(&t.dnn, &t.slice, dnn, slice)?, &t.settings)));
    let closest = named.max_by_key(|(rank, _)| *rank);
    closest.map_or_else(Settings::default, |(_, s)| s.clone())
}

/// What a `DnnConfiguration` (TS 29.503) says about Ethernet sessions.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Subscribed {
    macs: Vec<Mac>,
    vlans: Vec<Tag>,
}

impl Subscribed {
    /// `None` for what this SMF cannot do or read: the session would run without a limit that
    /// the subscription sets.
    pub fn of(config: &Value) -> Option<Self> {
        fn list<T>(value: &Value, item: impl Fn(&Value) -> Option<T>) -> Option<Vec<T>> {
            if value.is_null() {
                return Some(Vec::new());
            }
            let items = value.as_array().filter(|a| a.len() <= MOST_ALLOWED)?;
            items.iter().map(item).collect()
        }
        if !config["vlanTagHandlingInfo"].is_null() {
            return None;
        }
        let mac = |v: &Value| Mac::try_from(v.as_str()?.to_string()).ok();
        let single = |v: &Value| mac(v).filter(|m| !m.is_group());
        Some(Self {
            macs: list(&config["allowedMacAddresses"], single)?,
            vlans: list(&config["vlanTagAllowed"], Tag::subscribed)?,
        })
    }
}

/// An Ethernet PDU session: what its frames may have, and the addresses that its UE uses.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Session {
    /// Any with an empty list, for both.
    macs: Vec<Mac>,
    vlans: Vec<Tag>,
    tag_type: TagType,
    /// The UPF reports the addresses: the session has a PCF.
    reports: Option<Reports>,
    /// The UPF answers ARP requests, and IPv6 Neighbour Solicitations, from what it knows (#3554,
    /// TS 23.501 §5.6.10.2).
    arp_proxy: bool,
    nd_proxy: bool,
}

/// The addresses that the UPF saw, and those that the PCF knows.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Reports {
    inactivity_secs: u32,
    /// An address with the VIDs of its C-TAG and S-TAG.
    in_use: BTreeSet<(Mac, Option<u16>, Option<u16>)>,
    told: BTreeSet<Mac>,
}

impl Session {
    /// The subscription's VLAN tags come before the configured ones (TS 23.501 §5.6.10.2).
    pub fn new(settings: Settings, subscribed: Option<Subscribed>, has_pcf: bool) -> Self {
        let Subscribed { macs, mut vlans } = subscribed.unwrap_or_default();
        if vlans.is_empty() {
            vlans = settings.vlans.into_iter().map(Tag::vid).collect();
        }
        Self {
            macs,
            vlans,
            tag_type: settings.tag_type,
            reports: has_pcf.then(|| Reports {
                inactivity_secs: settings.mac_inactivity_secs,
                ..Default::default()
            }),
            arp_proxy: settings.arp_proxy,
            nd_proxy: settings.nd_proxy,
        }
    }

    /// The requests that the FARs of the session have the UPF answer: [`FarParams::proxying`].
    pub(crate) fn proxying(&self) -> u8 {
        let flag = |on: bool, flag| if on { flag } else { 0 };
        flag(self.arp_proxy, proxying::ARP) | flag(self.nd_proxy, proxying::INS)
    }

    /// Another PCF, which knows none of the addresses yet, is told of all of them.
    pub fn is_told_of_none(&mut self) {
        if let Some(reports) = &mut self.reports {
            reports.told.clear();
        }
    }

    /// For the log: how much limits it.
    pub fn summary(&self) -> String {
        format!(
            "{} allowed MAC address(es), {} allowed VLAN tag(s)",
            self.macs.len(),
            self.vlans.len()
        )
    }

    /// The flow description of `info`, a `FlowInformation` (TS 29.512 §5.6.2.14), as this
    /// session holds it. `None` without one.
    pub(crate) fn flow_of(&self, info: &Value) -> Option<Result<Flow, String>> {
        if let Some(ethernet) = info.get("ethFlowDescription").filter(|v| !v.is_null()) {
            let flow = Flow::from_pcf(ethernet);
            return Some(flow.and_then(|f| self.may_have(&f).map(|()| f)));
        }
        let ip = info.get("flowDescription")?.as_str()?;
        let all = nextgcore_ipfw::compile_rule(ip).is_ok_and(|r| crate::pcc_sdf::is_match_all(&r));
        Some(match all {
            true => Ok(Flow::default()),
            false => Err("an IP flow without an Ethertype, in an Ethernet session".into()),
        })
    }

    fn may_have(&self, flow: &Flow) -> Result<(), String> {
        if (flow.ue).is_some_and(|m| !self.macs.is_empty() && !self.macs.contains(&m)) {
            return Err("its UE address is none that the session may have".into());
        }
        let (outer, extra) = match self.tag_type {
            TagType::CTag => (flow.c_tag, flow.s_tag),
            TagType::STag => (flow.s_tag, None),
        };
        let covered = |tag| self.vlans.iter().any(|v| v.covers(tag));
        if !self.vlans.is_empty() && (extra.is_some() || outer.is_some_and(|t| !covered(t))) {
            return Err("its VLAN tag is none that the session may have".into());
        }
        Ok(())
    }

    /// Make `pdr`, whose `sdf_filters` are the texts of [`Flow`]s, one of this session.
    pub(crate) fn complete(&self, pdr: &mut PdrParams, dnn: &str) {
        let uplink = pdr.source_interface != CORE;
        if uplink {
            self.report_in(&mut pdr.urr_ids);
        } else {
            pdr.ethernet_session = true;
            pdr.network_instance = Some(dnn.to_string());
        }
        let mut flows: Vec<Flow> = std::mem::take(&mut pdr.sdf_filters)
            .iter()
            .map(|text| Flow::held(text))
            .collect();
        if flows.is_empty() {
            flows.push(Flow::default());
        }
        let filters = flows.iter().flat_map(|f| self.filters(f, uplink));
        pdr.ethernet_filters = filters.collect();
        // One without a condition lets everything pass.
        if pdr.ethernet_filters.iter().any(Vec::is_empty) {
            pdr.ethernet_filters.clear();
        }
    }

    /// The Ethernet Packet Filters (TS 29.244 Table 7.5.2.2-3) of `flow`: one for each allowed
    /// VLAN tag when the flow does not say which. With the UE's address as the destination in
    /// both directions (§5.13.3A).
    fn filters(&self, flow: &Flow, uplink: bool) -> Vec<Vec<u8>> {
        let own = match self.tag_type {
            TagType::CTag => flow.c_tag,
            TagType::STag => flow.s_tag,
        };
        let tags: Vec<Option<Tag>> = match own {
            None if !self.vlans.is_empty() => self.vlans.iter().copied().map(Some).collect(),
            own => vec![own],
        };
        let macs = match (flow.ue, uplink) {
            (Some(ue), _) => vec![ue],
            (None, true) => self.macs.clone(),
            (None, false) => Vec::new(),
        };
        let filter = |tag: Option<Tag>| {
            let (c_tag, s_tag) = match self.tag_type {
                TagType::CTag => (tag, flow.s_tag),
                TagType::STag => (flow.c_tag, tag),
            };
            Flow {
                c_tag,
                s_tag,
                ..flow.clone()
            }
            .pfcp(&macs)
        };
        tags.into_iter().map(filter).collect()
    }

    /// The allowed VLAN tags are those of the outer tag. A filter for a C-TAG also takes a frame
    /// with an S-TAG before it, so those are dropped first.
    fn drops_s_tags(&self) -> bool {
        self.tag_type == TagType::CTag && !self.vlans.is_empty()
    }

    /// The PDRs for them, before every other, and their FAR. `uplink` has the F-TEID.
    pub(crate) fn drop_rules(
        &self,
        uplink: &PdrParams,
        dnn: &str,
    ) -> Option<([PdrParams; 2], FarParams)> {
        if !self.drops_s_tags() {
            return None;
        }
        let either = |macs: &[Mac]| {
            [false, true].map(|dei| {
                let any = Tag {
                    vid: None,
                    pcp: None,
                    dei: Some(dei),
                };
                let flow = Flow {
                    s_tag: Some(any),
                    ..Default::default()
                };
                flow.pfcp(macs)
            })
        };
        let far = FarParams {
            far_id: DROP_FAR_ID,
            apply_action: apply_action::DROP,
            ..Default::default()
        };
        let ul = PdrParams {
            pdr_id: DROP_UL_PDR_ID,
            precedence: 0,
            far_id: Some(DROP_FAR_ID),
            // With the allowed addresses: the UPF takes them from all uplink PDRs together.
            ethernet_filters: either(&self.macs).to_vec(),
            qer_id: None,
            urr_ids: Vec::new(),
            ..uplink.clone()
        };
        let dl = PdrParams {
            pdr_id: DROP_DL_PDR_ID,
            precedence: 0,
            source_interface: CORE,
            far_id: Some(DROP_FAR_ID),
            ethernet_session: true,
            network_instance: Some(dnn.to_string()),
            ethernet_filters: either(&[]).to_vec(),
            ..Default::default()
        };
        Some(([ul, dl], far))
    }

    /// The PDRs for the requests that the UPF answers (TS 29.244 §5.13.3) beside `pdr`, which is
    /// PDR 1 or 2 as this session has it. After the PCC rules: their PDRs have the same FARs.
    pub(crate) fn proxy_rules(&self, pdr: &PdrParams) -> Vec<PdrParams> {
        let beside = |id| PdrParams {
            pdr_id: id,
            precedence: pdr.precedence - 1,
            ..pdr.clone()
        };
        let [arp, nd] = self.proxy_pdrs_beside(pdr.pdr_id);
        let arp = arp.map(|id| {
            let flow = Flow {
                ethertype: Some(ARP),
                ..Default::default()
            };
            PdrParams {
                ethernet_filters: self.filters(&flow, pdr.source_interface != CORE),
                ..beside(id)
            }
        });
        // No Ethernet Packet Filter names these: with those that `pdr` has.
        let nd = nd.map(|id| PdrParams {
            application_id: Some(SOLICITATIONS),
            ..beside(id)
        });
        arp.into_iter().chain(nd).collect()
    }

    /// The PDRs for ARP and for Neighbour Solicitations that PDR `id` would take.
    fn proxy_pdrs_beside(&self, id: u16) -> [Option<u16>; 2] {
        let [arp, nd] = match id {
            crate::UL_PDR_ID => [ARP_UL_PDR_ID, ND_UL_PDR_ID],
            crate::DL_PDR_ID => [ARP_DL_PDR_ID, ND_DL_PDR_ID],
            _ => return [None; 2],
        };
        [self.arp_proxy.then_some(arp), self.nd_proxy.then_some(nd)]
    }

    /// Have a Session Modification change the PDRs of [`Self::proxy_rules`] as it changes PDRs 1
    /// and 2: `pdrs` has the new URRs or QERs of each.
    pub(crate) fn change_proxy_rules(&self, pdrs: &mut Vec<(u16, Vec<u32>)>) {
        let more = pdrs.iter().flat_map(|(id, rules)| {
            let beside = self.proxy_pdrs_beside(*id).into_iter().flatten();
            beside.map(|id| (id, rules.clone()))
        });
        let more: Vec<_> = more.collect();
        pdrs.extend(more);
    }

    /// Whether the filters of PCC rules with the flows `dl` and `ul` still fit into a message.
    pub(crate) fn fits<'a>(
        &self,
        dl: impl Iterator<Item = &'a String>,
        ul: impl Iterator<Item = &'a String>,
    ) -> bool {
        let octets = |text: &String, uplink| -> usize {
            let filters = self.filters(&Flow::held(text), uplink);
            filters.iter().map(|f| f.len() + 4).sum()
        };
        let all = dl
            .map(|t| octets(t, false))
            .chain(ul.map(|t| octets(t, true)));
        all.sum::<usize>() <= MOST_FILTER_OCTETS
    }

    /// The URR for the addresses (TS 29.244 §5.13.5), if they are reported.
    pub(crate) fn urr(&self) -> Option<UrrParams> {
        self.reports.as_ref().map(|r| UrrParams {
            urr_id: MAC_URR_ID,
            measurement_method: (false, false, true),
            reporting_triggers: reporting_trigger::MACAR,
            ethernet_inactivity_timer: Some(r.inactivity_secs),
            ..Default::default()
        })
    }

    /// Name that URR among `urrs`, the ones of an uplink PDR.
    fn report_in(&self, urrs: &mut Vec<u32>) {
        if self.reports.is_some() && !urrs.contains(&MAC_URR_ID) {
            urrs.push(MAC_URR_ID);
        }
    }

    /// The same in the lists of a Session Modification that writes the URRs of PDRs anew.
    pub(crate) fn report_in_all(&self, pdrs: &mut [(u16, Vec<u32>)]) {
        let uplink =
            |id: u16| matches!(id, 1 | ARP_UL_PDR_ID | ND_UL_PDR_ID) || id >= SDF_UL_PDR_BASE;
        for (_, urrs) in pdrs.iter_mut().filter(|(id, _)| uplink(*id)) {
            self.report_in(urrs);
        }
    }
}

/// A flow description of an Ethernet session (`EthFlowDescription`, TS 29.514 §5.6.2.17), in
/// the downlink direction. Without a member, every frame.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(crate) struct Flow {
    #[serde(skip_serializing_if = "Option::is_none")]
    remote: Option<Mac>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ue: Option<Mac>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ethertype: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    c_tag: Option<Tag>,
    #[serde(skip_serializing_if = "Option::is_none")]
    s_tag: Option<Tag>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ip: Option<String>,
}

const ARP: u16 = 0x0806;
const IPV4: u16 = 0x0800;
const IPV6: u16 = 0x86DD;

impl Flow {
    fn from_pcf(value: &Value) -> Result<Self, String> {
        let text = |name: &str| match &value[name] {
            Value::Null => Ok(None),
            Value::String(s) => Ok(Some(s.as_str())),
            _ => Err(format!("{name} is not a string")),
        };
        // The PCF writes it as for the downlink (TS 29.512 §5.6.2.14).
        if text("fDir")?.is_some_and(|d| d != "DOWNLINK") {
            return Err("its fDir is not DOWNLINK".into());
        }
        // Of a feature that this SMF does not have.
        if !value["srcMacAddrEnd"].is_null() || !value["destMacAddrEnd"].is_null() {
            return Err("it has a range of MAC addresses".into());
        }
        let mac = |name: &str| {
            let mac = text(name)?.map(|t| Mac::try_from(t.to_string()));
            mac.transpose().map_err(|e| format!("{name}: {e}"))
        };
        let ethertype = text("ethType")?.and_then(|t| hex(t, 4));
        let ethertype = ethertype.ok_or("it has no Ethertype")?;
        let tags = match &value["vlanTags"] {
            Value::Null => &[][..],
            Value::Array(tags) if (1..=2).contains(&tags.len()) => tags,
            _ => return Err("vlanTags are not one or two".into()),
        };
        let tag = |n: usize| match tags.get(n).map(|t| t.as_str()) {
            None => Ok(None),
            // The S-TAG alone.
            Some(Some("")) if n == 0 && tags.len() == 2 => Ok(None),
            Some(t) => (t.and_then(Tag::whole).map(Some)).ok_or("a VLAN tag cannot be read"),
        };
        let ip = text("fDesc")?;
        if let Some(ip) = ip {
            let rule = nextgcore_ipfw::compile_rule(ip).map_err(|e| e.to_string())?;
            let of_type = match ethertype {
                IPV4 => !(rule.ipv6_src || rule.ipv6_dst),
                IPV6 => !(rule.ipv4_src || rule.ipv4_dst),
                _ => false,
            };
            if !of_type {
                return Err("its IP flow is not of its Ethertype".into());
            }
        }
        Ok(Self {
            remote: mac("sourceMacAddr")?,
            ue: mac("destMacAddr")?,
            ethertype: Some(ethertype),
            c_tag: tag(0)?,
            s_tag: tag(1)?,
            ip: ip.map(str::to_string),
        })
    }

    /// As it is held on a rule.
    pub(crate) fn text(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    /// Such a text, and nothing that passes for one that is none.
    fn held(text: &str) -> Self {
        serde_json::from_str(text).unwrap_or_else(|_| Self {
            // Reserved (RFC 1701): no frame has it.
            ethertype: Some(0xFFFF),
            ..Default::default()
        })
    }

    /// Whether `text` is one, not an IP flow description.
    pub(crate) fn is_text(text: &str) -> bool {
        text.starts_with('{')
    }

    pub(crate) fn is_every_frame(&self) -> bool {
        *self == Self::default()
    }

    /// The value of an Ethernet Packet Filter IE for a UE that has one of the addresses `ues`,
    /// or any with none.
    fn pfcp(&self, ues: &[Mac]) -> Vec<u8> {
        let mut out = PfcpMessageBuilder::new();
        const SOURCE: u8 = 1;
        const DESTINATION: u8 = 2;
        let remote = self.remote.iter().flat_map(|m| m.0);
        if ues.is_empty() {
            if self.remote.is_some() {
                let ie: Vec<u8> = [SOURCE].into_iter().chain(remote).collect();
                out.add_tlv(pfcp_ie::MAC_ADDRESS, &ie);
            }
        } else {
            for ue in ues {
                let source = if self.remote.is_some() { SOURCE } else { 0 };
                let flags = [DESTINATION | source];
                let ie: Vec<u8> = flags
                    .into_iter()
                    .chain(remote.clone())
                    .chain(ue.0)
                    .collect();
                out.add_tlv(pfcp_ie::MAC_ADDRESS, &ie);
            }
        }
        if let Some(ethertype) = self.ethertype {
            out.add_tlv(pfcp_ie::ETHERTYPE, &ethertype.to_be_bytes());
        }
        if let Some(tag) = self.c_tag {
            out.add_tlv(pfcp_ie::C_TAG, &tag.pfcp());
        }
        if let Some(tag) = self.s_tag {
            out.add_tlv(pfcp_ie::S_TAG, &tag.pfcp());
        }
        if let Some(ip) = &self.ip {
            out.add_sdf_filter(Some(ip), None, None, None, None);
        }
        out.build()
    }

    /// The contents of a packet filter for the UE (TS 24.501 Table 9.11.4.13.1), for frames to
    /// the UE only (`downlink_only`), or as the UE sends them. `None` for every frame, and for
    /// an IP flow that it cannot have.
    pub(crate) fn packet_filter(text: &str, downlink_only: bool) -> Option<PacketFilterContent> {
        let flow = Self::held(text);
        let mut components = Vec::new();
        let mut add = |component_type, data: Vec<u8>| {
            components.push(PacketFilterComponent {
                component_type,
                data,
            })
        };
        let (destination, source) = match downlink_only {
            true => (flow.ue, flow.remote),
            false => (flow.remote, flow.ue),
        };
        for (kind, mac) in [
            (nas::DESTINATION_MAC_ADDRESS, destination),
            (nas::SOURCE_MAC_ADDRESS, source),
        ] {
            if let Some(mac) = mac {
                add(kind, mac.0.to_vec());
            }
        }
        for (tag, vid, priority) in [
            (
                flow.c_tag,
                nas::EIGHT02_1Q_C_TAG_VID,
                nas::EIGHT02_1Q_C_TAG_PCP_DEI,
            ),
            (
                flow.s_tag,
                nas::EIGHT02_1Q_S_TAG_VID,
                nas::EIGHT02_1Q_S_TAG_PCP_DEI,
            ),
        ] {
            let Some(tag) = tag else {
                continue;
            };
            if let Some(v) = tag.vid {
                add(vid, v.to_be_bytes().to_vec());
            }
            if let Some((pcp, dei)) = tag.pcp.zip(tag.dei) {
                add(priority, vec![pcp << 1 | u8::from(dei)]);
            }
        }
        if let Some(ethertype) = flow.ethertype {
            add(nas::ETHERTYPE, ethertype.to_be_bytes().to_vec());
        }
        if let Some(ip) = &flow.ip {
            let rule = nextgcore_ipfw::compile_rule(ip).ok()?;
            if !crate::pcc_sdf::is_match_all(&rule) {
                components.extend(crate::qos_flow::ip_components(&rule));
            }
        }
        (!components.is_empty()).then_some(PacketFilterContent { components })
    }
}

/// The MTU of the payload of a frame (TS 23.501 §5.6.10.4) where that of a PDU is `mtu`.
pub(crate) fn payload_mtu(mtu: u16) -> Option<u16> {
    mtu.checked_sub(FRAME_HEADER).filter(|m| *m > 0)
}

/// The addresses of an Ethernet Traffic Information IE (TS 29.244 §7.5.8.3) in the IEs of type
/// `ie_type`, MAC Addresses Detected or Removed (§8.2.103, §8.2.104).
fn addresses(information: &[u8], ie_type: u16) -> Vec<(Mac, Option<u16>, Option<u16>)> {
    fn one(value: &[u8]) -> Option<Vec<(Mac, Option<u16>, Option<u16>)>> {
        let (count, rest) = value.split_first()?;
        let (macs, mut rest) = rest.split_at_checked(usize::from(*count) * 6)?;
        let mut tag = || {
            let (len, after) = rest.split_first()?;
            let (tag, after) = after.split_at_checked(usize::from(*len))?;
            rest = after;
            Tag::vid_of(tag)
        };
        let (c_tag, s_tag) = (tag(), tag());
        let macs = macs.chunks_exact(6).filter_map(|m| m.try_into().ok());
        Some(macs.map(|m| (Mac(m), c_tag, s_tag)).collect())
    }
    let mut out = Vec::new();
    for value in crate::qos_mon::ies(information, ie_type) {
        match one(&value) {
            Some(addresses) => out.extend(addresses),
            None => log::warn!("Usage Report: a list of MAC addresses cannot be read"),
        }
    }
    out
}

impl Reports {
    /// The next thing to tell the PCF: a new address and one that is gone (TS 29.512
    /// §4.2.4.2 has one of each in an update).
    fn next(&self) -> Option<Change> {
        let in_use = |mac: &Mac| self.in_use.iter().any(|(m, _, _)| m == mac);
        let new = self.in_use.iter().map(|(mac, _, _)| *mac);
        let change = Change {
            new: new.into_iter().find(|mac| !self.told.contains(mac)),
            gone: self.told.iter().find(|mac| !in_use(mac)).copied(),
        };
        (change != Change::default()).then_some(change)
    }

    fn settled(&mut self, change: &Change) {
        self.told.extend(change.new);
        if let Some(gone) = &change.gone {
            self.told.remove(gone);
        }
    }

    /// Take in what the UPF reports. `false` when there are more than are held.
    fn seen(&mut self, information: &[u8]) -> bool {
        for gone in addresses(information, pfcp_ie::MAC_ADDRESSES_REMOVED) {
            self.in_use.remove(&gone);
        }
        let mut all = true;
        for new in addresses(information, pfcp_ie::MAC_ADDRESSES_DETECTED) {
            if self.in_use.len() < MOST_REPORTED {
                self.in_use.insert(new);
            } else {
                all &= self.in_use.contains(&new);
            }
        }
        all
    }
}

#[derive(Debug, Default, PartialEq)]
struct Change {
    new: Option<Mac>,
    gone: Option<Mac>,
}

/// Whether the PCF of the session asks for its addresses.
fn asked(b: &PolicyBinding) -> bool {
    let mut triggers = b.pcc_decisions.policy_ctrl_req_triggers.iter();
    b.sm_policy_id.is_some() && triggers.any(|t| t == "UE_MAC_CH")
}

/// Change the reports of the session `r`, and persist them.
fn with_reports<T>(r: &str, f: impl FnOnce(&mut Reports, bool) -> T) -> Option<T> {
    let ctx = smf_self();
    let ctx = ctx.read().ok()?;
    let done = {
        let mut bindings = ctx.policy_bindings.write().ok()?;
        let b = bindings.get_mut(r)?;
        let asked = asked(b);
        f(b.ethernet.as_mut()?.reports.as_mut()?, asked)
    };
    ctx.persist();
    Some(done)
}

/// The Ethernet sessions whose addresses are reported.
fn sessions() -> Vec<String> {
    let ctx = smf_self();
    let Ok(ctx) = ctx.read() else {
        return Vec::new();
    };
    let Ok(bindings) = ctx.policy_bindings.read() else {
        return Vec::new();
    };
    let reported = |b: &PolicyBinding| b.ethernet.as_ref().is_some_and(|e| e.reports.is_some());
    let mut out: Vec<String> = Vec::new();
    out.extend((bindings.iter().filter(|(_, b)| reported(b))).map(|(r, _)| r.clone()));
    out
}

/// The Usage Reports of a Session Report Request that are for addresses.
pub(crate) fn on_session_report(smf_seid: u64, payload: &[u8]) {
    let reports = crate::qos_mon::ies(payload, pfcp_ie::USAGE_REPORT_SRR);
    let information: Vec<&[u8]> = (reports.iter())
        .filter(|r| find_ie(r, pfcp_ie::URR_ID) == Some(&MAC_URR_ID.to_be_bytes()[..]))
        .filter_map(|r| find_ie(r, pfcp_ie::ETHERNET_TRAFFIC_INFORMATION))
        .collect();
    if information.is_empty() {
        return;
    }
    let mut sessions = sessions().into_iter();
    let Some(r) = sessions.find(|r| crate::smf_n4_seid_for(r) == smf_seid) else {
        return;
    };
    let all = with_reports(&r, |reports, _| reports.seen(&information.concat()));
    if all == Some(false) {
        log::warn!(
            "ref={r}: its UE uses more than {MOST_REPORTED} MAC addresses; the PCF is not told \
             of the others"
        );
    }
    spawn_report(&r);
}

/// A decision of the PCF holds for the session `r`: it may ask for the addresses now, or no
/// longer. Then it is told of all again when it asks the next time.
pub(crate) fn decided(r: &str) {
    let held = crate::lookup_policy_binding(r);
    let Some(reports) = held
        .as_ref()
        .and_then(|b| b.ethernet.as_ref()?.reports.as_ref())
    else {
        return;
    };
    if held.as_ref().is_some_and(asked) {
        spawn_report(r);
    } else if !reports.told.is_empty() {
        with_reports(r, |reports, asked| {
            if !asked {
                reports.told.clear();
            }
        });
    }
}

/// At the start: tell the PCFs what they did not take before.
pub(crate) fn restored() {
    sessions().iter().for_each(|r| spawn_report(r));
}

/// The sessions with a task that reports, and whether there is more since it last looked.
fn reporting() -> MutexGuard<'static, HashMap<String, bool>> {
    static MAP: OnceLock<Mutex<HashMap<String, bool>>> = OnceLock::new();
    MAP.get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

fn next(r: &str) -> Option<(SmPolicyAssociation, Change)> {
    let b = crate::lookup_policy_binding(r).filter(asked)?;
    let change = b.ethernet.as_ref()?.reports.as_ref()?.next()?;
    Some((b.sm_policy()?, change))
}

fn spawn_report(r: &str) {
    if next(r).is_none() {
        return;
    }
    let mut all = reporting();
    if let Some(more) = all.get_mut(r) {
        *more = true;
        return;
    }
    all.insert(r.to_string(), false);
    drop(all);
    let r = r.to_string();
    tokio::spawn(async move { report(&r).await });
}

const FIRST_WAIT: Duration = match cfg!(test) {
    true => Duration::from_millis(20),
    false => Duration::from_secs(1),
};
const LONGEST_WAIT: Duration = Duration::from_secs(60);

/// Tell the PCF, one address after the other, until it knows them as they are.
async fn report(r: &str) {
    let mut wait = FIRST_WAIT;
    loop {
        reporting().insert(r.to_string(), false);
        let Some((association, change)) = next(r) else {
            let mut all = reporting();
            if all.get(r) == Some(&true) {
                continue;
            }
            all.remove(r);
            return;
        };
        let mut body = json!({ "repPolicyCtrlReqTriggers": ["UE_MAC_CH"] });
        for (name, mac) in [("ueMac", change.new), ("relUeMac", change.gone)] {
            if let Some(mac) = mac {
                body[name] = String::from(mac).into();
            }
        }
        let id = &association.sm_policy_id;
        // One that fails is logged; the report goes out all the same.
        let _ = crate::state_writer::written().await;
        match policy::post_sm_policy_update(&association, &body).await {
            Ok(answer) => {
                with_reports(r, |reports, _| reports.settled(&change));
                log::info!("ref={r}: a change of the MAC addresses reported (smPolicyId={id})");
                crate::apply_pcf_update_answer(r, answer, "MAC address report").await;
                wait = FIRST_WAIT;
            }
            Err(policy::PolicyError::Rejected { status, .. }) if status < 500 => {
                with_reports(r, |reports, _| reports.settled(&change));
                log::warn!(
                    "ref={r}: the PCF refused a change of the MAC addresses, which is not \
                     reported again (smPolicyId={id}): {status}"
                );
            }
            Err(e) => {
                log::warn!(
                    "ref={r}: a change of the MAC addresses not reported (smPolicyId={id}), \
                     sent again in {wait:?}: {e}"
                );
                tokio::time::sleep(wait).await;
                wait = (wait * 2).min(LONGEST_WAIT);
            }
        }
    }
}

#[cfg(test)]
#[path = "tests/ethernet.rs"]
pub(crate) mod tests;
