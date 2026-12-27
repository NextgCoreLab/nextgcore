//! Ethernet PDU sessions (#3509, TS 23.501 §5.6.10.2 and §5.8.2.5.3, TS 29.244 §5.13).
//!
//! A network instance with Ethernet has one N6 interface, a TAP device, and any number of PDU
//! sessions. A [`Switch`] learns which MAC address is behind which of them, for each VLAN on its
//! own (IVL, IEEE 802.1Q), and says where a frame goes. Frames with a broadcast, multicast or
//! unknown destination go to all interfaces of the VLAN but the one they came from.
//!
//! The MAC addresses are data of the subscriber: they are in no log line and in no metric.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::cp_tunnel::N6_LAN;
use crate::data_plane::{DropReason, PacketTuple, SRC_INTF_ACCESS, SRC_INTF_CORE};
use crate::n4_build::{
    pfcp_ie, proxying, FailedRule, ParsedCreateFar, ParsedCreatePdr, ParsedIe,
    ParsedOuterHeaderCreation, ParsedPdi, ParsedSdfFilter, ParsedUpdateFar,
};
use crate::neighbours::{self, Claim, Claims, Message};

/// A MAC address.
pub type Mac = [u8; 6];

pub(crate) const BROADCAST: Mac = [0xff; 6];
/// The Tag Protocol Identifiers of a Customer and a Service VLAN tag (IEEE 802.1Q).
const C_TAG_TYPE: u16 = 0x8100;
const S_TAG_TYPE: u16 = 0x88a8;
/// From here on the field is an Ethertype, below it is a length (IEEE 802.3).
const FIRST_ETHERTYPE: u16 = 0x0600;

/// A VLAN tag of a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tag {
    pub pcp: u8,
    pub dei: bool,
    pub vid: u16,
}

/// The VLAN of a frame: its S-VID and C-VID, 0 without the tag. A tag with VID 0 only carries a
/// priority.
pub type Vlan = (u16, u16);

/// An Ethernet frame, without preamble and frame check sequence (TS 23.501 §5.6.10.2).
#[derive(Debug, Clone, Copy)]
pub struct Frame<'a> {
    pub destination: Mac,
    pub source: Mac,
    pub s_tag: Option<Tag>,
    pub c_tag: Option<Tag>,
    /// Its Ethertype, or its length for a frame without one.
    pub kind: u16,
    pub payload: &'a [u8],
}

impl<'a> Frame<'a> {
    /// `None` when the header is not complete.
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        let destination = bytes.get(..6)?.try_into().ok()?;
        let source = bytes.get(6..12)?.try_into().ok()?;
        let mut rest = bytes.get(12..)?;
        let mut kind = next_u16(&mut rest)?;
        let mut tag = |of: u16| -> Option<Option<Tag>> {
            if kind != of {
                return Some(None);
            }
            let tci = next_u16(&mut rest)?;
            kind = next_u16(&mut rest)?;
            Some(Some(Tag {
                pcp: (tci >> 13) as u8,
                dei: tci & 0x1000 != 0,
                vid: tci & 0x0fff,
            }))
        };
        let s_tag = tag(S_TAG_TYPE)?;
        let c_tag = tag(C_TAG_TYPE)?;
        Some(Self {
            destination,
            source,
            s_tag,
            c_tag,
            kind,
            payload: rest,
        })
    }

    pub fn vlan(&self) -> Vlan {
        let vid = |tag: Option<Tag>| tag.map_or(0, |t| t.vid);
        (vid(self.s_tag), vid(self.c_tag))
    }

    /// Whether the destination is a broadcast or multicast address.
    fn is_to_group(&self) -> bool {
        self.destination[0] & 1 != 0
    }

    /// Whether a bridge forwards the frame. One address sends it, and it does not go to a
    /// reserved address, which no bridge forwards (IEEE 802.1Q §8.6.3): with a spanning tree
    /// message a device could else change the topology of the data network.
    fn is_forwarded(&self) -> bool {
        let reserved = self.destination[..5] == [0x01, 0x80, 0xc2, 0, 0];
        self.source[0] & 1 == 0
            && self.source != [0; 6]
            && !(reserved && self.destination[5] & 0xf0 == 0)
    }

    /// The 5-tuple of the IP packet in the frame.
    pub fn ip(&self) -> Option<PacketTuple> {
        matches!(self.kind, 0x0800 | 0x86dd)
            .then(|| PacketTuple::from_ip_packet(self.payload))
            .flatten()
    }
}

fn next_u16(bytes: &mut &[u8]) -> Option<u16> {
    let (value, rest) = bytes.split_first_chunk()?;
    *bytes = rest;
    Some(u16::from_be_bytes(*value))
}

/// MAC addresses from the first to the last.
type Range = (Mac, Mac);

fn is_in(mac: &Mac, range: &Range) -> bool {
    (range.0..=range.1).contains(mac)
}

/// A MAC address IE (TS 29.244 §8.2.93), as for a downlink frame (§5.13.3A).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Addresses {
    source: Option<Range>,
    destination: Option<Range>,
}

impl Addresses {
    fn parse(value: &[u8]) -> Option<Self> {
        let (flags, mut rest) = value.split_first()?;
        let mut address = |bit: u8| -> Option<Option<Mac>> {
            if flags & bit == 0 {
                return Some(None);
            }
            let (mac, more) = rest.split_first_chunk()?;
            rest = more;
            Some(Some(*mac))
        };
        let [source, destination] = [address(1)?, address(2)?];
        let [upper_source, upper_destination] = [address(4)?, address(8)?];
        let range = |low: Option<Mac>, high: Option<Mac>| match (low, high) {
            (None, Some(_)) => None,
            (Some(low), Some(high)) if low > high => None,
            (low, high) => Some(low.map(|low| (low, high.unwrap_or(low)))),
        };
        let parsed = Self {
            source: range(source, upper_source)?,
            destination: range(destination, upper_destination)?,
        };
        (parsed.source.is_some() || parsed.destination.is_some()).then_some(parsed)
    }

    fn swapped(self) -> Self {
        Self {
            source: self.destination,
            destination: self.source,
        }
    }

    /// A downlink broadcast has the destination of every session (§5.13.8 NOTE 2).
    fn matches(&self, frame: &Frame, downlink: bool) -> bool {
        let to_all = downlink && frame.destination == BROADCAST;
        self.source.is_none_or(|r| is_in(&frame.source, &r))
            && (to_all
                || self
                    .destination
                    .is_none_or(|r| is_in(&frame.destination, &r)))
    }
}

/// A C-TAG or S-TAG IE (TS 29.244 §8.2.94, §8.2.95): what is `None` can have any value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TagFilter {
    pcp: Option<u8>,
    dei: Option<bool>,
    vid: Option<u16>,
}

impl TagFilter {
    fn parse(value: &[u8]) -> Option<Self> {
        let [flags, high, low] = *value.first_chunk()?;
        let vid = u16::from(high & 0xf0) << 4 | u16::from(low);
        // At least one of them "shall be set to 1".
        (flags & 7 != 0).then_some(Self {
            pcp: (flags & 1 != 0).then_some(high & 7),
            dei: (flags & 2 != 0).then_some(high & 8 != 0),
            vid: (flags & 4 != 0).then_some(vid),
        })
    }

    fn matches(&self, tag: Option<Tag>) -> bool {
        tag.is_some_and(|t| {
            self.pcp.is_none_or(|pcp| pcp == t.pcp)
                && self.dei.is_none_or(|dei| dei == t.dei)
                && self.vid.is_none_or(|vid| vid == t.vid)
        })
    }
}

/// An Ethernet Packet Filter IE (TS 29.244 Table 7.5.2.2-3), as received.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedEthernetFilter {
    id: Option<u32>,
    bidirectional: bool,
    addresses: Vec<Addresses>,
    ethertype: Option<u16>,
    c_tag: Option<TagFilter>,
    s_tag: Option<TagFilter>,
    sdf_filters: Vec<ParsedSdfFilter>,
}

/// The most MAC address IEs in a filter (Table 7.5.2.2-3).
const MAX_ADDRESSES: usize = 16;

impl ParsedEthernetFilter {
    pub fn parse(value: &[u8]) -> Result<Self, &'static str> {
        let ies = ParsedIe::parse_all(value);
        let one = |of: u16| ParsedIe::find_ie(&ies, of).map(|ie| ie.value.as_slice());
        let tag = |of: u16| match one(of) {
            Some(v) => TagFilter::parse(v).map(Some).ok_or("a malformed VLAN tag"),
            None => Ok(None),
        };
        let addresses = ParsedIe::find_all_ies(&ies, pfcp_ie::MAC_ADDRESS);
        let addresses: Option<Vec<_>> = addresses
            .iter()
            .map(|ie| Addresses::parse(&ie.value))
            .collect();
        let addresses = addresses.ok_or("a malformed MAC address")?;
        if addresses.len() > MAX_ADDRESSES {
            return Err("more than 16 MAC addresses in an Ethernet Packet Filter");
        }
        let id = one(pfcp_ie::ETHERNET_FILTER_ID)
            .map(|v| v.first_chunk().copied().map(u32::from_be_bytes))
            .map(|id| id.ok_or("an Ethernet Filter ID shorter than 4 octets"));
        let ethertype = one(pfcp_ie::ETHERTYPE)
            .map(|v| v.first_chunk().copied().map(u16::from_be_bytes))
            .map(|t| t.ok_or("an Ethertype shorter than 2 octets"));
        let properties = one(pfcp_ie::ETHERNET_FILTER_PROPERTIES);
        Ok(Self {
            id: id.transpose()?,
            // BIDE (§8.2.101).
            bidirectional: properties.is_some_and(|v| v.first().is_some_and(|v| v & 1 != 0)),
            addresses,
            ethertype: ethertype.transpose()?,
            c_tag: tag(pfcp_ie::C_TAG)?,
            s_tag: tag(pfcp_ie::S_TAG)?,
            sdf_filters: ParsedIe::find_all_ies(&ies, pfcp_ie::SDF_FILTER)
                .iter()
                .map(|ie| ParsedSdfFilter::parse(&ie.value))
                .collect(),
        })
    }

    /// Whether it has only the ID of a filter that another PDR defines (§5.13.4).
    fn is_reference(&self) -> bool {
        let named = Self {
            id: self.id,
            bidirectional: self.bidirectional,
            ..Self::default()
        };
        self.id.is_some() && *self == named
    }
}

/// An Ethernet Packet Filter for the frames of a PDR. A frame matches when it matches all of
/// what is there: any of the MAC addresses, any of the SDF filters.
#[derive(Debug, Clone)]
pub struct EthernetFilter {
    addresses: Vec<Addresses>,
    ethertype: Option<u16>,
    c_tag: Option<TagFilter>,
    s_tag: Option<TagFilter>,
    sdf_rules: Vec<nextgcore_ipfw::IpfwRule>,
    /// Only for [`SOLICITATIONS`].
    solicitations: bool,
}

impl EthernetFilter {
    /// The MAC addresses and the SDF filters are written for the downlink and swapped for an
    /// uplink PDR (TS 29.244 §5.13.3A).
    fn new(parsed: &ParsedEthernetFilter, uplink: bool) -> Result<Self, String> {
        let addresses = parsed.addresses.iter();
        let addresses = addresses.map(|a| if uplink { a.swapped() } else { *a });
        Ok(Self {
            addresses: addresses.collect(),
            ethertype: parsed.ethertype,
            c_tag: parsed.c_tag,
            s_tag: parsed.s_tag,
            sdf_rules: crate::session_apply::compiled_sdf(&parsed.sdf_filters, uplink)?,
            solicitations: false,
        })
    }

    fn matches(&self, frame: &Frame, ip: Option<&PacketTuple>, downlink: bool) -> bool {
        let tag = |filter: Option<TagFilter>, tag| filter.is_none_or(|f| f.matches(tag));
        let address = |a: &Addresses| a.matches(frame, downlink);
        // Below the first Ethertype the field is a length.
        let kind = |t| t == frame.kind && t >= FIRST_ETHERTYPE;
        self.ethertype.is_none_or(kind)
            && tag(self.c_tag, frame.c_tag)
            && tag(self.s_tag, frame.s_tag)
            && (!self.solicitations || crate::nd::is_solicitation(frame))
            && (self.addresses.is_empty() || self.addresses.iter().any(address))
            && (self.sdf_rules.is_empty()
                || ip.is_some_and(|ip| self.sdf_rules.iter().any(|r| ip.matches_rule(r))))
    }

    fn names_vlan(&self) -> bool {
        [self.c_tag, self.s_tag]
            .iter()
            .flatten()
            .any(|tag| tag.vid.is_some())
    }
}

/// Whether `frame` matches one of the filters of a PDR, or it has none; and then whether that
/// filter names a VLAN.
pub(crate) fn matching(
    filters: Option<&[EthernetFilter]>,
    frame: &Frame,
    ip: Option<&PacketTuple>,
    downlink: bool,
) -> Option<bool> {
    let Some(filters) = filters else {
        return Some(false);
    };
    let filter = filters.iter().find(|f| f.matches(frame, ip, downlink))?;
    Some(filter.names_vlan())
}

/// The one application ID that this UP function can detect: Neighbour Solicitations, which no
/// Ethernet Packet Filter names (TS 29.244 §5.13.3). An SMF of another vendor can use it too.
pub const SOLICITATIONS: &str = "ipv6-neighbour-solicitation";

/// The filters of a PDI, or why this UP function cannot apply one. `None`: it has none.
pub(crate) fn filters_of(pdi: &ParsedPdi) -> Result<Option<Vec<EthernetFilter>>, String> {
    let uplink = pdi.source_interface == SRC_INTF_ACCESS;
    let filters = pdi.ethernet_filters.iter();
    let mut filters: Vec<_> = filters
        .map(|f| EthernetFilter::new(f, uplink))
        .collect::<Result<_, _>>()?;
    if pdi.solicitations {
        if filters.is_empty() {
            filters.push(EthernetFilter::new(&Default::default(), uplink)?);
        }
        for filter in &mut filters {
            filter.solicitations = true;
        }
    }
    Ok((!filters.is_empty()).then_some(filters))
}

/// The source addresses that a session may use, if all its uplink PDRs have some: the "allowed
/// MAC addresses" of TS 29.244 §5.13.8. Empty when it may use any.
pub(crate) fn allowed_sources<'a>(
    uplink: impl IntoIterator<Item = Option<&'a [EthernetFilter]>>,
) -> Vec<Range> {
    let mut allowed = Vec::new();
    for filters in uplink {
        for filter in filters.unwrap_or_default() {
            let sources: Option<Vec<Range>> = filter.addresses.iter().map(|a| a.source).collect();
            match sources {
                Some(sources) if !sources.is_empty() => allowed.extend(sources),
                _ => return Vec::new(),
            }
        }
        if filters.is_none() {
            return Vec::new();
        }
    }
    allowed
}

/// The Ethernet filters of a session that have an ID (TS 29.244 §5.13.4). One is defined once,
/// and other PDRs then name it; a new definition is for all of them. It is kept while a PDR
/// names it.
#[derive(Debug, Clone, Default)]
pub struct NamedFilters {
    defined: HashMap<u32, ParsedEthernetFilter>,
    /// The PDRs with such a filter: their PDI as received, as far as it is for the filters.
    users: HashMap<u16, ParsedPdi>,
}

/// The new filters of PDRs that a message does not carry.
pub type Refiltered = Vec<(u16, Option<Vec<EthernetFilter>>)>;

impl NamedFilters {
    /// Apply a message: the PDRs it removes, and the PDIs it brings, in which each filter gets
    /// its definition. Gives the PDRs that the message does not carry and whose filters it
    /// changes; or the PDR that it is refused for, and why.
    pub(crate) fn apply<'a>(
        &mut self,
        removed: &[u16],
        pdis: impl IntoIterator<Item = (u16, &'a mut ParsedPdi)>,
    ) -> Result<Refiltered, (u16, &'static str)> {
        let mut pdis: Vec<_> = pdis.into_iter().collect();
        for id in removed {
            self.users.remove(id);
        }
        let mut here: HashMap<u32, ParsedEthernetFilter> = HashMap::new();
        for (pdr, pdi) in &pdis {
            for f in pdi.ethernet_filters.iter().filter(|f| !f.is_reference()) {
                let Some(id) = f.id else { continue };
                if here.insert(id, f.clone()).is_some_and(|other| other != *f) {
                    return Err((*pdr, "defines an Ethernet filter that another PDR defines"));
                }
            }
        }
        let changed = |f: &ParsedEthernetFilter| f.id.is_some_and(|id| here.contains_key(&id));
        self.defined.extend(here.clone());
        for (pdr, pdi) in &mut pdis {
            let filters = pdi.ethernet_filters.clone();
            pdi.ethernet_filters = self.resolved(&filters).ok_or((
                *pdr,
                "names an Ethernet filter that the session does not define",
            ))?;
            self.users.remove(pdr);
            if filters.iter().any(|f| f.id.is_some()) {
                let received = ParsedPdi {
                    source_interface: pdi.source_interface,
                    ethernet_filters: filters,
                    solicitations: pdi.solicitations,
                    ..Default::default()
                };
                self.users.insert(*pdr, received);
            }
        }
        let mut refiltered = Vec::new();
        for (pdr, received) in &self.users {
            let filters = &received.ethernet_filters;
            if pdis.iter().any(|(id, _)| id == pdr) || !filters.iter().any(changed) {
                continue;
            }
            let pdi = ParsedPdi {
                ethernet_filters: self.resolved(filters).unwrap_or_default(),
                ..received.clone()
            };
            // Refused with the PDR that brought it, if it cannot be applied.
            refiltered.push((*pdr, filters_of(&pdi).unwrap_or_else(|_| Some(Vec::new()))));
        }
        let users = self.users.values().flat_map(|pdi| &pdi.ethernet_filters);
        let named: HashSet<u32> = users.filter_map(|f| f.id).collect();
        self.defined.retain(|id, _| named.contains(id));
        Ok(refiltered)
    }

    fn resolved(&self, filters: &[ParsedEthernetFilter]) -> Option<Vec<ParsedEthernetFilter>> {
        let resolved = filters.iter().map(|f| match f.id {
            Some(id) => self.defined.get(&id).cloned(),
            None => Some(f.clone()),
        });
        resolved.collect()
    }
}

/// The name in a Network Instance (TS 29.244 §8.2.4), which may be encoded as a domain name.
fn network_name(instance: &str) -> String {
    let mut rest = instance.as_bytes();
    let mut labels = Vec::new();
    while let Some((len, more)) = rest.split_first() {
        let Some((label, after)) = more.split_at_checked(usize::from(*len)) else {
            return instance.to_ascii_lowercase();
        };
        labels.push(String::from_utf8_lossy(label).into_owned());
        rest = after;
    }
    labels.join(".").to_ascii_lowercase()
}

/// Whether a PDI is one of an Ethernet PDU session.
fn is_ethernet(pdi: &ParsedPdi) -> bool {
    pdi.ethernet_session || pdi.solicitations || !pdi.ethernet_filters.is_empty()
}

/// Whether the rules are those of an Ethernet PDU session, and then its network instance, empty
/// if they name none. It is that of the PDRs for frames from N6, or else of the FARs to N6.
pub(crate) fn network_of(pdrs: &[ParsedCreatePdr], fars: &[ParsedCreateFar]) -> Option<String> {
    if !pdrs.iter().any(|p| is_ethernet(&p.pdi)) {
        return None;
    }
    let from_n6 = pdrs.iter().map(|p| &p.pdi);
    let from_n6 = from_n6.filter(|pdi| pdi.source_interface == SRC_INTF_CORE);
    let to_n6 = fars.iter().filter_map(|f| f.forwarding_parameters.as_ref());
    let to_n6 = to_n6.filter(|to| to.destination_interface != SRC_INTF_ACCESS);
    let name = from_n6
        .filter_map(|pdi| pdi.network_instance.as_deref())
        .chain(to_n6.filter_map(|to| to.network_instance.as_deref()))
        .next();
    Some(name.map(network_name).unwrap_or_default())
}

/// The first PDR, given with its PDI and Outer Header Removal if the message has them, that this
/// UP function cannot apply in a session, and why. `network` is the network instance of an
/// Ethernet PDU session.
pub(crate) fn refused_pdr<'a>(
    network: Option<&str>,
    pdrs: impl IntoIterator<Item = (u16, Option<&'a ParsedPdi>, Option<u8>)>,
) -> Option<(FailedRule, String)> {
    pdrs.into_iter().find_map(|(id, pdi, removal)| {
        // VLAN TAG POP and VLAN TAGs POP-POP (TS 29.244 §8.2.64).
        if network.is_some() && matches!(removal, Some(7 | 8)) {
            return Some((FailedRule::Pdr(id), "a VLAN tag to remove".into()));
        }
        let pdi = pdi?;
        let why = match network {
            None if is_ethernet(pdi) => "an Ethernet filter in a session of another type".into(),
            None => return None,
            Some(_) if pdi.ue_ip_address.is_some() => {
                "a UE IP address in an Ethernet PDU session".into()
            }
            Some(_) if !pdi.sdf_filters.is_empty() => {
                "an SDF filter outside of an Ethernet Packet Filter".into()
            }
            Some(network)
                if pdi.source_interface == SRC_INTF_CORE
                    && pdi.local_f_teid.is_none()
                    && (pdi.network_instance.as_deref())
                        .is_some_and(|n| network_name(n) != network) =>
            {
                "another network instance than the session".into()
            }
            Some(_) => filters_of(pdi).err()?,
        };
        Some((FailedRule::Pdr(id), why))
    })
}

/// Where a FAR sends its frames, as far as a message has it.
pub(crate) struct Forwarding<'a> {
    far_id: u32,
    interface: Option<u8>,
    network: Option<&'a str>,
    header: Option<&'a ParsedOuterHeaderCreation>,
    proxying: Option<u8>,
}

impl<'a> From<&'a ParsedCreateFar> for Forwarding<'a> {
    fn from(far: &'a ParsedCreateFar) -> Self {
        let to = far.forwarding_parameters.as_ref();
        Self {
            far_id: far.far_id,
            interface: to.map(|to| to.destination_interface),
            network: to.and_then(|to| to.network_instance.as_deref()),
            header: to.and_then(|to| to.outer_header_creation.as_ref()),
            proxying: to.and_then(|to| to.proxying),
        }
    }
}

impl<'a> From<&'a ParsedUpdateFar> for Forwarding<'a> {
    fn from(far: &'a ParsedUpdateFar) -> Self {
        let header = far.outer_header_creation.as_ref();
        Self {
            far_id: far.far_id,
            interface: far.destination_interface,
            network: far.network_instance.as_deref(),
            header: header.and_then(|h| h.as_ref()),
            proxying: far.proxying,
        }
    }
}

/// The first FAR of an Ethernet PDU session that this UP function cannot apply, and why: it puts
/// VLAN tags on (TS 29.244 §8.2.56: C-TAG and S-TAG), or its frames go to another data network.
/// In a session of another type, one that wants requests for an address answered.
pub(crate) fn refused_far<'a>(
    network: Option<&str>,
    fars: impl IntoIterator<Item = Forwarding<'a>>,
) -> Option<(FailedRule, String)> {
    fars.into_iter().find_map(|far| {
        let Some(network) = network else {
            let why = "Proxying in a session of another type";
            let refused = (far.proxying).is_some_and(|f| f & (proxying::ARP | proxying::INS) != 0);
            return refused.then(|| (FailedRule::Far(far.far_id), why.into()));
        };
        let why = if far.header.is_some_and(|h| h.description & 0xc000 != 0) {
            "a VLAN tag to add"
        } else if matches!(far.interface, Some(SRC_INTF_CORE | N6_LAN))
            && far.header.is_none()
            && far.network.is_some_and(|n| network_name(n) != network)
        {
            "another network instance than the session"
        } else {
            return None;
        };
        Some((FailedRule::Far(far.far_id), why.into()))
    })
}

/// How the switches work.
#[derive(Debug, Clone, Copy)]
pub struct Settings {
    /// Whether frames go from one PDU session to another. Without it none does, flooded ones
    /// included.
    pub ue_to_ue: bool,
    /// Whether a learned address stays where it is until it has not been used for `ageing`.
    /// Without it, it moves to where it is used (TS 23.501 §5.8.2.5.3).
    pub pin: bool,
    /// The most addresses that are learned behind one session.
    pub max_addresses: usize,
    /// How many addresses may move to one session in a minute.
    pub max_moves: u32,
    /// How many flooded frames one session may send in a second. From N6 come
    /// [`N6_FLOOD`] times as many.
    pub max_floods: u32,
    /// How long an address is known without use.
    pub ageing: Duration,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            ue_to_ue: true,
            pin: false,
            max_addresses: 64,
            max_moves: 10,
            max_floods: 200,
            // The value that IEEE 802.1Q recommends.
            ageing: Duration::from_secs(300),
        }
    }
}

/// How many flooded frames come from N6 for one that a session may send.
pub const N6_FLOOD: u32 = 10;
/// The most addresses that are learned behind N6. Frames to others are flooded.
const MAX_N6_ADDRESSES: usize = 16_384;
/// How many requests of an interface for an IP address are remembered until the reply, and from N6. An idle UE
/// is paged before it can reply.
const MOST_ASKED: usize = 64;
const MOST_ASKED_N6: usize = 1024;
const REPLY_WITHIN: Duration = Duration::from_secs(10);

/// An interface of a switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Port {
    N6,
    /// A PDU session, by the SEID of this UPF.
    Session(u64),
}

/// Where a frame goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    To(Port),
    Flood {
        n6: bool,
        /// The sessions, and whether each is in the VLAN of the frame without a filter that
        /// names it.
        sessions: Vec<(u64, bool)>,
        /// Who has the address that the frame, an ARP request or a Neighbour Solicitation, asks for.
        holder: Option<Holder>,
    },
}

/// A device that has an IP address, and where it is (#3554).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Holder {
    pub(crate) port: Port,
    pub(crate) mac: Mac,
    pub(crate) is_router: bool,
}

/// So many events in a period, and as many at once.
#[derive(Debug, Default)]
struct Bucket(Option<(f64, Instant)>);

impl Bucket {
    fn takes(&mut self, now: Instant, most: u32, period: Duration) -> bool {
        let most = f64::from(most);
        let (left, at) = self.0.unwrap_or((most, now));
        let passed = now.saturating_duration_since(at).as_secs_f64();
        let left = (left + passed * most / period.as_secs_f64()).min(most);
        let takes = left >= 1.0;
        self.0 = Some((if takes { left - 1.0 } else { left }, now.max(at)));
        takes
    }
}

pub(crate) type Key = (Vlan, Mac);

#[derive(Debug, Default)]
struct Interface {
    /// See [`allowed_sources`].
    allowed: Vec<Range>,
    addresses: HashSet<Key>,
    /// How many of the addresses are in each VLAN.
    vlans: HashMap<Vlan, usize>,
    moves: Bucket,
    floods: Bucket,
    /// The last addresses that devices behind it asked all others for.
    asked: VecDeque<(Vlan, IpAddr, Instant)>,
}

impl Interface {
    fn forget(&mut self, key: &Key) {
        if self.addresses.remove(key) {
            if let Some(n) = self.vlans.get_mut(&key.0) {
                *n -= 1;
            }
            self.vlans.retain(|_, n| *n > 0);
        }
    }

    fn allows(&self, mac: &Mac) -> bool {
        self.allowed.iter().any(|r| is_in(mac, r))
    }
}

#[derive(Debug, Default)]
struct Table {
    addresses: HashMap<Key, (Port, Instant)>,
    n6: Interface,
    sessions: HashMap<u64, Interface>,
    /// The sessions that are allowed a single address, and those with a range.
    owners: HashMap<Mac, Vec<u64>>,
    range_owners: HashSet<u64>,
    /// The IP addresses of the devices in `addresses`.
    claims: Claims,
}

impl Table {
    fn interface(&mut self, port: Port) -> Option<&mut Interface> {
        match port {
            Port::N6 => Some(&mut self.n6),
            Port::Session(seid) => self.sessions.get_mut(&seid),
        }
    }

    fn forget(&mut self, key: &Key) {
        self.claims.forget(key);
        if let Some((port, _)) = self.addresses.remove(key) {
            if let Some(interface) = self.interface(port) {
                interface.forget(key);
            }
        }
    }

    fn find(&self, key: &Key, now: Instant, ageing: Duration) -> Option<Port> {
        let (port, seen) = self.addresses.get(key)?;
        (now.saturating_duration_since(*seen) <= ageing).then_some(*port)
    }

    /// Whether another session than `seid`, and not `seid` itself, has `mac` in its list.
    fn is_of_another(&self, seid: u64, mac: &Mac) -> bool {
        let allows = |id: &u64| self.sessions.get(id).is_some_and(|s| s.allows(mac));
        let single = self.owners.get(mac).into_iter().flatten();
        let mut owners = single.chain(&self.range_owners).filter(|id| **id != seid);
        !allows(&seid) && owners.any(allows)
    }

    /// Note that `key` is used behind `port`. `Ok(true)` when it was behind another.
    fn learn(
        &mut self,
        port: Port,
        key: Key,
        now: Instant,
        settings: &Settings,
    ) -> Result<bool, DropReason> {
        let held = self.find(&key, now, settings.ageing);
        if held == Some(port) {
            self.addresses.insert(key, (port, now));
            return Ok(false);
        }
        if held.is_some() && settings.pin {
            return Err(DropReason::EthSourceTaken);
        }
        let most = match port {
            Port::N6 => MAX_N6_ADDRESSES,
            Port::Session(seid) => {
                if self.is_of_another(seid, &key.1) {
                    return Err(DropReason::EthSourceTaken);
                }
                settings.max_addresses
            }
        };
        let full = |table: &mut Self| {
            let interface = table.interface(port);
            interface.is_some_and(|i| i.addresses.len() >= most)
        };
        if let Port::Session(seid) = port {
            if full(self) {
                self.expire_session(seid, now, settings.ageing);
            }
            if full(self) {
                return Err(DropReason::EthAddressLimit);
            }
        } else if full(self) {
            return Ok(false);
        }
        let Some(interface) = self.interface(port) else {
            return Err(DropReason::NoSession);
        };
        let minute = Duration::from_secs(60);
        if held.is_some()
            && port != Port::N6
            && !interface.moves.takes(now, settings.max_moves, minute)
        {
            return Err(DropReason::EthMoveLimit);
        }
        // Also from where it was before it got too old.
        self.forget(&key);
        if let Some(interface) = self.interface(port) {
            interface.addresses.insert(key);
            *interface.vlans.entry(key.0).or_default() += 1;
        }
        self.addresses.insert(key, (port, now));
        Ok(held.is_some())
    }

    /// Note that the device `key` has an IP address, if the device is known behind `port`.
    fn learn_ip(&mut self, port: Port, key: Key, claim: Claim, now: Instant, settings: &Settings) {
        if self.addresses.get(&key).map(|(at, _)| *at) != Some(port) {
            return;
        }
        let (most, ageing) = match port {
            Port::N6 => (MAX_N6_ADDRESSES, settings.ageing),
            Port::Session(_) => (settings.max_addresses, settings.ageing),
        };
        if self.claims.claim(port, key, claim, most, now, ageing) {
            return;
        }
        // Those behind N6 are too many to look at for a frame.
        if let Port::Session(seid) = port {
            self.expire_session(seid, now, ageing);
            self.claims.claim(port, key, claim, most, now, ageing);
        }
    }

    /// Whether a device behind `port` asked all others for `ip` a moment ago.
    fn was_asked(&mut self, port: Port, vlan: Vlan, ip: IpAddr, now: Instant) -> bool {
        self.interface(port).is_some_and(|i| {
            i.asked.iter().any(|(v, asked, at)| {
                (*v, *asked) == (vlan, ip) && now.saturating_duration_since(*at) <= REPLY_WITHIN
            })
        })
    }

    /// The one device that has the address which `message`, from the device `key`, asks for, unless it
    /// is behind `port`. `None` too when the sender says that it has an address of another device:
    /// all have to hear that, or the one that really has it could not take it back.
    fn holder(
        &self,
        port: Port,
        (vlan, sender): Key,
        message: &Message,
        now: Instant,
        settings: &Settings,
    ) -> Option<Holder> {
        let holders = |ip| self.claims.holders(vlan, ip, now, settings.ageing);
        if holders(message.claimed?).any(|(mac, ..)| mac != sender) {
            return None;
        }
        let macs = holders(message.asked?);
        let mut known = macs.filter_map(|(mac, proven, is_router)| {
            let port = self.find(&(vlan, mac), now, settings.ageing)?;
            let holder = Holder {
                port,
                mac,
                is_router,
            };
            Some((holder, proven))
        });
        // With two, the devices that ask have to notice.
        let holder = known.next().filter(|_| known.next().is_none());
        let holder = holder.filter(|(_, proven)| *proven)?.0;
        let between_ues = port != Port::N6 && holder.port != Port::N6;
        (holder.port != port && (settings.ue_to_ue || !between_ues)).then_some(holder)
    }

    /// Forget the addresses that were not used for `ageing`.
    fn expire(&mut self, now: Instant, ageing: Duration) {
        let keys: Vec<Key> = self.addresses.keys().copied().collect();
        self.forget_old(keys, now, ageing);
    }

    /// The same for one session: its frames must not cost a look at all addresses.
    fn expire_session(&mut self, seid: u64, now: Instant, ageing: Duration) {
        let session = self.sessions.get(&seid);
        let keys = session.map(|s| s.addresses.iter().copied().collect());
        self.forget_old(keys.unwrap_or_default(), now, ageing);
    }

    fn forget_old(&mut self, keys: Vec<Key>, now: Instant, ageing: Duration) {
        for key in keys {
            if self.find(&key, now, ageing).is_none() {
                self.forget(&key);
            } else {
                self.claims.forget_old(&key, now, ageing);
            }
        }
    }

    fn disown(&mut self, seid: u64) {
        self.range_owners.remove(&seid);
        for (mac, _) in self
            .sessions
            .get(&seid)
            .map(|s| &s.allowed[..])
            .unwrap_or(&[])
        {
            if let Some(owners) = self.owners.get_mut(mac) {
                owners.retain(|id| *id != seid);
                if owners.is_empty() {
                    self.owners.remove(mac);
                }
            }
        }
    }
}

/// The bridge of one network instance: its TAP device and its PDU sessions.
#[derive(Debug)]
pub struct Switch {
    network: String,
    settings: Settings,
    n6: OwnedFd,
    /// Held for one lookup at a time. Its holder takes no other lock.
    table: Mutex<Table>,
    moves: AtomicU64,
    floods: AtomicU64,
    /// The answers to ARP requests, and to Neighbour Solicitations.
    answers: [AtomicU64; 2],
}

impl Switch {
    /// `n6`: the TAP device, or in a test a datagram socket. It must not block.
    pub fn new(network: &str, settings: Settings, n6: OwnedFd) -> Self {
        Self {
            network: network.to_ascii_lowercase(),
            settings,
            n6,
            table: Default::default(),
            moves: AtomicU64::new(0),
            floods: AtomicU64::new(0),
            answers: Default::default(),
        }
    }

    pub fn network(&self) -> &str {
        &self.network
    }

    pub(crate) fn fd(&self) -> RawFd {
        self.n6.as_raw_fd()
    }

    fn table(&self) -> MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Add a session, or give it another list of [`allowed_sources`]. An address in the list is
    /// taken from a session that does not have it in its own.
    pub(crate) fn set_session(&self, seid: u64, allowed: Vec<Range>) {
        let mut table = self.table();
        table.disown(seid);
        for (low, high) in &allowed {
            if low == high {
                table.owners.entry(*low).or_default().push(seid);
            } else {
                table.range_owners.insert(seid);
            }
        }
        table.sessions.entry(seid).or_default().allowed = allowed.clone();
        if allowed.is_empty() {
            return;
        }
        let listed = |mac: &Mac| allowed.iter().any(|r| is_in(mac, r));
        let wrong = |(key, (port, _)): &(&Key, &(Port, Instant))| match port {
            Port::N6 => false,
            Port::Session(id) if *id == seid => !listed(&key.1),
            Port::Session(id) => {
                listed(&key.1) && !table.sessions.get(id).is_some_and(|s| s.allows(&key.1))
            }
        };
        let wrong: Vec<Key> = table.addresses.iter().filter(wrong).map(|e| *e.0).collect();
        for key in wrong {
            table.forget(&key);
        }
    }

    pub(crate) fn remove_session(&self, seid: u64) {
        let mut table = self.table();
        table.disown(seid);
        let session = table.sessions.remove(&seid);
        for key in session.iter().flat_map(|s| &s.addresses) {
            table.forget(key);
        }
    }

    /// Take a frame in from `port`: learn its source, and say where it goes.
    pub(crate) fn receive(
        &self,
        port: Port,
        frame: &Frame,
        now: Instant,
    ) -> Result<Route, DropReason> {
        if !frame.is_forwarded() {
            return Err(DropReason::EthMalformed);
        }
        let settings = &self.settings;
        let vlan = frame.vlan();
        let mut table = self.table();
        if table.interface(port).is_none() {
            return Err(DropReason::NoSession);
        }
        if table.learn(port, (vlan, frame.source), now, settings)? {
            self.moves.fetch_add(1, Ordering::Relaxed);
        }
        let message = Message::of(frame);
        let key = (vlan, frame.source);
        let claim = message.as_ref().and_then(Message::claim);
        if let Some(claim) = claim {
            table.claims.renew(&key, claim, now, settings.ageing);
        }
        let from_session = port != Port::N6;
        if !frame.is_to_group() {
            if let Some(to) = table.find(&(vlan, frame.destination), now, settings.ageing) {
                let between_ues = from_session && to != Port::N6;
                if let Some(claim) = claim.filter(|_| message.is_some_and(|m| m.is_reply)) {
                    if table.was_asked(to, vlan, claim.ip, now) {
                        let claim = Claim {
                            proven: true,
                            ..claim
                        };
                        table.learn_ip(port, key, claim, now, settings);
                    }
                }
                return if to == port || (between_ues && !settings.ue_to_ue) {
                    Err(DropReason::EthNoPort)
                } else {
                    Ok(Route::To(to))
                };
            }
        }
        let most = match port {
            Port::N6 => settings.max_floods.saturating_mul(N6_FLOOD),
            Port::Session(_) => settings.max_floods,
        };
        let second = Duration::from_secs(1);
        let interface = table.interface(port).ok_or(DropReason::NoSession)?;
        if !interface.floods.takes(now, most, second) {
            return Err(DropReason::EthFloodLimit);
        }
        let holder = message.and_then(|m| table.holder(port, key, &m, now, settings));
        let sessions = table.sessions.iter();
        let sessions = sessions
            .filter(|(seid, _)| !from_session || settings.ue_to_ue && port != Port::Session(**seid))
            .map(|(seid, s)| (*seid, vlan == (0, 0) || s.vlans.contains_key(&vlan)));
        Ok(Route::Flood {
            n6: from_session,
            sessions: sessions.collect(),
            holder,
        })
    }

    /// Note that a frame which [`Self::receive`] had flooded is, and gets no answer instead.
    pub(crate) fn flooded(&self, port: Port, frame: &Frame, now: Instant) {
        self.floods.fetch_add(1, Ordering::Relaxed);
        let Some(message) = Message::of(frame).filter(|m| m.to_all) else {
            return;
        };
        let vlan = frame.vlan();
        let mut table = self.table();
        if let Some(claim) = message.claim() {
            table.learn_ip(port, (vlan, frame.source), claim, now, &self.settings);
        }
        let most = match port {
            Port::N6 => MOST_ASKED_N6,
            Port::Session(_) => MOST_ASKED,
        };
        if let Some((interface, ip)) = table.interface(port).zip(message.asked) {
            if interface.asked.len() >= most {
                interface.asked.pop_front();
            }
            interface.asked.push_back((vlan, ip, now));
        }
    }

    /// Count one that got an answer instead (#3554).
    pub(crate) fn count_answered(&self, frame: &Frame) {
        let ipv6 = neighbours::proxying_flag(frame) == proxying::INS;
        self.answers[usize::from(ipv6)].fetch_add(1, Ordering::Relaxed);
    }

    /// The addresses behind a session, and when each was last used.
    pub(crate) fn addresses_of(&self, seid: u64) -> Vec<(Key, Instant)> {
        let table = self.table();
        let session = table.sessions.get(&seid);
        let keys = session.into_iter().flat_map(|s| &s.addresses);
        keys.filter_map(|key| table.addresses.get(key).map(|(_, used)| (*key, *used)))
            .collect()
    }

    /// How many addresses of a session the SMF is told of at most, at a time.
    pub(crate) fn most_reported(&self) -> usize {
        self.settings.max_addresses.saturating_mul(4)
    }

    /// What picks the worker of a frame from N6: the session it goes to, so that its frames stay
    /// in order, or the destination.
    pub(crate) fn worker_key(&self, frame: &[u8]) -> u64 {
        let Some(frame) = Frame::parse(frame) else {
            return 0;
        };
        let key = (frame.vlan(), frame.destination);
        match self.table().addresses.get(&key) {
            Some((Port::Session(seid), _)) => *seid,
            _ => frame
                .destination
                .iter()
                .fold(0, |k, b| k << 8 | u64::from(*b)),
        }
    }

    /// How often to [`Self::expire`]: an address that is too old is not used, whether it is gone
    /// yet or not.
    pub(crate) fn expire_every(&self) -> Duration {
        (self.settings.ageing / 30).clamp(Duration::from_secs(1), Duration::from_secs(10))
    }

    /// Forget the addresses that were not used for too long.
    pub(crate) fn expire(&self, now: Instant) {
        self.table().expire(now, self.settings.ageing);
    }

    pub(crate) fn write(&self, frame: &[u8]) -> io::Result<()> {
        // SAFETY: `frame` is readable for the length given.
        let n = unsafe { libc::write(self.fd(), frame.as_ptr().cast(), frame.len()) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

/// The metrics of the switches; nothing without one.
pub fn render_prometheus(switches: &[Arc<Switch>]) -> String {
    let mut out = String::new();
    if switches.is_empty() {
        return out;
    }
    let mut family =
        |name: &str, kind: &str, help: &str, of: &dyn Fn(&Switch) -> Vec<(&str, u64)>| {
            out.push_str(&format!("# HELP {name} {help}\n# TYPE {name} {kind}\n"));
            for switch in switches {
                let network = &switch.network;
                for (label, value) in of(switch) {
                    out.push_str(&format!(
                        "{name}{{network_instance=\"{network}\"{label}}} {value}\n"
                    ));
                }
            }
        };
    family(
        "upf_ethernet_addresses",
        "gauge",
        "MAC addresses known behind the PDU sessions and behind N6",
        &|s| {
            let table = s.table();
            let n6 = table.n6.addresses.len();
            let sessions = table.addresses.len() - n6;
            vec![
                (",interface=\"session\"", sessions as u64),
                (",interface=\"n6\"", n6 as u64),
            ]
        },
    );
    family(
        "upf_ethernet_address_moves_total",
        "counter",
        "MAC addresses that were used behind another interface than before",
        &|s| vec![("", s.moves.load(Ordering::Relaxed))],
    );
    family(
        "upf_ethernet_flooded_frames_total",
        "counter",
        "Frames for a broadcast, multicast or unknown address, sent to all interfaces of the VLAN",
        &|s| vec![("", s.floods.load(Ordering::Relaxed))],
    );
    family(
        "upf_ethernet_arp_addresses",
        "gauge",
        "IPv4 addresses known from the ARP packets of the devices",
        &|s| vec![("", s.table().claims.total(false) as u64)],
    );
    family(
        "upf_ethernet_nd_addresses",
        "gauge",
        "IPv6 addresses known from the Neighbour Discovery messages of the devices",
        &|s| vec![("", s.table().claims.total(true) as u64)],
    );
    family(
        "upf_ethernet_arp_answers_total",
        "counter",
        "ARP requests that the UPF answered for the device with the address",
        &|s| vec![("", s.answers[0].load(Ordering::Relaxed))],
    );
    family(
        "upf_ethernet_nd_answers_total",
        "counter",
        "Neighbour Solicitations that the UPF answered for the device with the address",
        &|s| vec![("", s.answers[1].load(Ordering::Relaxed))],
    );
    out
}

/// `--ethernet-tap`: the network instances with Ethernet and the TAP device of each, as
/// `name=device`, with commas between them.
pub fn taps_setting(value: &str) -> Result<Vec<(String, String)>, String> {
    let mut taps: Vec<(String, String)> = Vec::new();
    for entry in value.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        let (network, device) = entry
            .split_once('=')
            .map(|(n, d)| (n.trim().to_ascii_lowercase(), d.trim().to_string()))
            .ok_or_else(|| format!("{entry:?} is not <network instance>=<device>"))?;
        let printable = |s: &str| s.bytes().all(|b| b.is_ascii_graphic() && b != b'"');
        if network.is_empty() || !printable(&network) {
            return Err(format!("{entry:?} names no network instance"));
        }
        // IFNAMSIZ is 16 with the zero at the end; `%` would have the kernel choose.
        let bad = |b: u8| !b.is_ascii_graphic() || matches!(b, b'/' | b':' | b'%');
        if device.is_empty()
            || device.len() > 15
            || device.starts_with('.')
            || device.bytes().any(bad)
        {
            return Err(format!("{device:?} is no name of a network device"));
        }
        if taps.iter().any(|(n, d)| *n == network || *d == device) {
            return Err(format!(
                "{entry:?}: the network instance or the device is there twice"
            ));
        }
        taps.push((network, device));
    }
    Ok(taps)
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Mac = [2, 0, 0, 0, 0, 0xa];
    const B: Mac = [2, 0, 0, 0, 0, 0xb];
    const C: Mac = [2, 0, 0, 0, 0, 0xc];
    const HOST: Mac = [2, 0, 0, 0, 1, 1];

    /// An Ethernet frame with these VLAN tags, as (type, tag control information).
    fn frame(to: Mac, from: Mac, tags: &[(u16, u16)], kind: u16, payload: &[u8]) -> Vec<u8> {
        let tags = tags
            .iter()
            .flat_map(|(t, tci)| [t.to_be_bytes(), tci.to_be_bytes()]);
        let tags: Vec<u8> = tags.flatten().collect();
        [&to[..], &from, &tags, &kind.to_be_bytes(), payload].concat()
    }

    fn plain(to: Mac, from: Mac) -> Vec<u8> {
        frame(to, from, &[], 0x0800, &[])
    }

    fn in_vlan(to: Mac, from: Mac, vid: u16) -> Vec<u8> {
        frame(to, from, &[(C_TAG_TYPE, vid)], 0x0800, &[])
    }

    fn ie(t: u16, value: &[u8]) -> Vec<u8> {
        [
            &t.to_be_bytes()[..],
            &(value.len() as u16).to_be_bytes(),
            value,
        ]
        .concat()
    }

    fn filter(ies: &[Vec<u8>], uplink: bool) -> EthernetFilter {
        let parsed = ParsedEthernetFilter::parse(&ies.concat()).expect("well-formed");
        EthernetFilter::new(&parsed, uplink).expect("can be applied")
    }

    fn matches(filter: &EthernetFilter, bytes: &[u8], downlink: bool) -> bool {
        let frame = Frame::parse(bytes).unwrap();
        filter.matches(&frame, frame.ip().as_ref(), downlink)
    }

    fn address(flags: u8, macs: &[Mac]) -> Vec<u8> {
        ie(133, &[&[flags][..], &macs.concat()].concat())
    }

    #[test]
    fn a_frame_is_read_with_its_tags_3509() {
        let bytes = frame(
            A,
            B,
            &[(S_TAG_TYPE, 0xb064), (C_TAG_TYPE, 0x100a)],
            0x0806,
            &[7],
        );
        let f = Frame::parse(&bytes).unwrap();
        let tag = |pcp, dei, vid| Some(Tag { pcp, dei, vid });
        assert_eq!((f.destination, f.source, f.kind), (A, B, 0x0806));
        assert_eq!((f.s_tag, f.c_tag), (tag(5, true, 100), tag(0, true, 10)));
        assert_eq!((f.vlan(), f.payload), ((100, 10), &[7][..]));
        // A tag that gives only a priority is no VLAN.
        let priority = frame(A, B, &[(C_TAG_TYPE, 0xe000)], 0x0800, &[]);
        assert_eq!(Frame::parse(&priority).unwrap().vlan(), (0, 0));
        // The header without its last octet is none.
        for len in 0..bytes.len() - 1 {
            assert!(Frame::parse(&bytes[..len]).is_none(), "{len} octets");
        }
    }

    #[test]
    fn a_filter_is_for_the_direction_of_its_pdr_3509() {
        // Written for the downlink: from HOST to A.
        let ies = [address(3, &[HOST, A])];
        let (up, down) = (filter(&ies, true), filter(&ies, false));
        assert!(matches(&down, &plain(A, HOST), true));
        assert!(!matches(&down, &plain(HOST, A), true));
        assert!(matches(&up, &plain(HOST, A), false));
        assert!(!matches(&up, &plain(A, HOST), false));
        // A broadcast is for each session, but only downlink, and only from HOST.
        assert!(matches(&down, &plain(BROADCAST, HOST), true));
        assert!(!matches(&down, &plain(BROADCAST, B), true));
        assert!(!matches(&up, &plain(BROADCAST, A), false));
    }

    #[test]
    fn a_filter_has_ranges_and_several_addresses_3509() {
        // DEST and UDES: to A up to B; or to HOST.
        let f = filter(&[address(0x0a, &[A, B]), address(2, &[HOST])], false);
        for (to, want) in [(A, true), (B, true), (C, false), (HOST, true)] {
            assert_eq!(matches(&f, &plain(to, HOST), true), want, "{to:?}");
        }
    }

    #[test]
    fn a_filter_has_all_of_its_parts_3509() {
        let vid = |v: u16| vec![4, (v >> 4) as u8 & 0xf0, v as u8];
        let f = filter(&[ie(134, &vid(0x923)), ie(136, &[8, 0])], false);
        let tagged = |tci, kind| frame(A, HOST, &[(C_TAG_TYPE, tci)], kind, &[]);
        // The other fields of the tag can be anything (§5.13.1).
        assert!(matches(&f, &tagged(0xf923, 0x0800), true));
        assert!(!matches(&f, &tagged(0x0924, 0x0800), true));
        assert!(!matches(&f, &tagged(0x0923, 0x0806), true));
        assert!(!matches(&f, &plain(A, HOST), true), "no tag");
        assert!(f.names_vlan());
        // PCP 5 and DEI, in an S-TAG.
        let f = filter(&[ie(135, &[3, 0x0d, 0])], false);
        let tagged = |tci| frame(A, HOST, &[(S_TAG_TYPE, tci)], 0x0800, &[]);
        assert!(matches(&f, &tagged(0xb007), true));
        assert!(!matches(&f, &tagged(0xa007), true), "another DEI");
        assert!(!matches(&f, &tagged(0x9007), true), "another PCP");
        assert!(!f.names_vlan());
        // A length is no Ethertype.
        let f = filter(&[ie(136, &[0, 64])], false);
        assert!(!matches(&f, &frame(A, HOST, &[], 64, &[0; 64]), true));
    }

    #[test]
    fn a_filter_looks_into_ip_packets_3509() {
        let rule = b"permit out 17 from 192.0.2.1 to assigned";
        let sdf = ie(23, &[&[1, 0, 0, rule.len() as u8][..], rule].concat());
        let packet = |src: [u8; 4], dst: [u8; 4], protocol: u8| {
            let mut p = vec![0x45, 0, 0, 28, 0, 0, 0, 0, 64, protocol, 0, 0];
            p.extend([src, dst].concat());
            p.extend([0; 8]);
            p
        };
        let (dn, ue) = ([192, 0, 2, 1], [10, 0, 0, 5]);
        let (up, down) = (
            filter(std::slice::from_ref(&sdf), true),
            filter(&[sdf], false),
        );
        let of = |kind, p: &[u8]| frame(A, HOST, &[(C_TAG_TYPE, 9)], kind, p);
        assert!(matches(&down, &of(0x0800, &packet(dn, ue, 17)), true));
        assert!(!matches(&down, &of(0x0800, &packet(dn, ue, 6)), true));
        assert!(
            !matches(&down, &of(0x0806, &packet(dn, ue, 17)), true),
            "no IP"
        );
        assert!(matches(&up, &of(0x0800, &packet(ue, dn, 17)), false));
        assert!(!matches(&up, &of(0x0800, &packet(dn, ue, 17)), false));
    }

    #[test]
    fn a_malformed_filter_is_refused_3509() {
        let all = [address(1, &[A]), ie(138, &[0, 0, 0, 1]), ie(139, &[1])];
        let parsed = ParsedEthernetFilter::parse(&all.concat()).unwrap();
        assert_eq!((parsed.id, parsed.bidirectional), (Some(1), true));
        assert!(!parsed.is_reference());
        for bad in [
            address(0, &[]),
            address(1, &[]),
            address(3, &[A]),
            address(6, &[B, A]), // the end of a range without its start
            address(5, &[B, A]), // the end before the start
            ie(134, &[4, 0]),
            ie(134, &[0, 0, 1]), // no flag
            ie(135, &[]),
            ie(136, &[8]),
            ie(138, &[0, 0, 1]),
            address(1, &[A]).repeat(17),
        ] {
            assert!(ParsedEthernetFilter::parse(&bad).is_err(), "{bad:?}");
        }
        assert!(ParsedEthernetFilter::parse(&address(1, &[A]).repeat(16)).is_ok());
        // An SDF filter that cannot be applied, one that names another.
        let named = ParsedEthernetFilter::parse(&ie(23, &[0x10, 0, 0, 0, 0, 1])).unwrap();
        assert!(EthernetFilter::new(&named, false).is_err());
    }

    fn pdi(source_interface: u8, filters: &[Vec<u8>]) -> ParsedPdi {
        let filters = filters
            .iter()
            .map(|f| ParsedEthernetFilter::parse(f).unwrap());
        ParsedPdi {
            source_interface,
            ethernet_filters: filters.collect(),
            ..Default::default()
        }
    }

    /// TS 29.244 §5.13.4.
    #[test]
    fn a_named_filter_is_defined_once_for_all_pdrs_3509() {
        let id = |id| ie(138, &[0, 0, 0, id]);
        let defined = |of, mac: Mac| [id(of), ie(139, &[1]), address(1, &[mac])].concat();
        let sources = |pdi: &ParsedPdi| -> Vec<Mac> {
            let filters = pdi.ethernet_filters.iter();
            let macs = filters.flat_map(|f| f.addresses.iter());
            macs.map(|a| a.source.unwrap().0).collect()
        };
        let mut session = NamedFilters::default();
        // The PDR that names the filter comes before the one that defines it.
        let (mut one, mut two) = (pdi(0, &[id(1)]), pdi(1, &[defined(1, HOST)]));
        let changed = session.apply(&[], [(1, &mut one), (2, &mut two)]).unwrap();
        assert!(changed.is_empty());
        assert_eq!((sources(&one), sources(&two)), (vec![HOST], vec![HOST]));
        // The PDR that brought the definition goes, the filter stays; a new definition is for
        // the PDR that is not in the message.
        let mut three = pdi(1, &[defined(1, B)]);
        let changed = session.apply(&[2], [(3, &mut three)]).unwrap();
        let [(1, Some(filters))] = &changed[..] else {
            panic!("{changed:?}");
        };
        assert!(
            matches(&filters[0], &plain(B, A), false),
            "swapped for PDR 1"
        );
        assert!(!matches(&filters[0], &plain(HOST, A), false));
        // Two definitions at once, and a name without one.
        let (mut one, mut two) = (pdi(0, &[defined(1, A)]), pdi(1, &[defined(1, B)]));
        let refused = session.clone().apply(&[], [(1, &mut one), (2, &mut two)]);
        assert_eq!(refused.unwrap_err().0, 2);
        let refused = session.clone().apply(&[], [(7, &mut pdi(0, &[id(9)]))]);
        assert_eq!(refused.unwrap_err().0, 7);
        // With its last PDR it is gone.
        session.apply(&[1, 3], []).unwrap();
        assert!(session.apply(&[], [(4, &mut pdi(0, &[id(1)]))]).is_err());
    }

    fn switch(settings: Settings) -> Switch {
        let (n6, _) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let switch = Switch::new("factory", settings, n6.into());
        for seid in [1, 2, 3] {
            switch.set_session(seid, Vec::new());
        }
        switch
    }

    const S1: Port = Port::Session(1);
    const S2: Port = Port::Session(2);

    /// Where a frame goes: the SEIDs in order, 0 for N6. Of a flooded one, the sessions that are
    /// in its VLAN.
    fn goes(s: &Switch, port: Port, bytes: &[u8], now: Instant) -> Result<Vec<u64>, DropReason> {
        let frame = Frame::parse(bytes).unwrap();
        let mut to = match s.receive(port, &frame, now)? {
            Route::To(Port::N6) => vec![0],
            Route::To(Port::Session(seid)) => vec![seid],
            Route::Flood { n6, sessions, .. } => {
                s.flooded(port, &frame, now);
                let sessions = sessions.into_iter().filter(|(_, in_vlan)| *in_vlan);
                n6.then_some(0)
                    .into_iter()
                    .chain(sessions.map(|s| s.0))
                    .collect()
            }
        };
        to.sort();
        Ok(to)
    }

    #[test]
    fn a_frame_goes_where_its_destination_was_seen_3509() {
        let s = switch(Settings::default());
        let now = Instant::now();
        // Not known yet: to all but where it is from.
        assert_eq!(goes(&s, S1, &plain(B, A), now), Ok(vec![0, 2, 3]));
        assert_eq!(goes(&s, Port::N6, &plain(B, HOST), now), Ok(vec![1, 2, 3]));
        assert_eq!(goes(&s, Port::N6, &plain(A, HOST), now), Ok(vec![1]));
        assert_eq!(goes(&s, S2, &plain(A, B), now), Ok(vec![1]));
        assert_eq!(goes(&s, S1, &plain(HOST, A), now), Ok(vec![0]));
        // Broadcast and multicast, though the addresses are known.
        assert_eq!(goes(&s, S1, &plain(BROADCAST, A), now), Ok(vec![0, 2, 3]));
        let multicast = [0x33, 0x33, 0, 0, 0, 1];
        assert_eq!(
            goes(&s, Port::N6, &plain(multicast, HOST), now),
            Ok(vec![1, 2, 3])
        );
        // Behind the interface it is from.
        let no_port = Err(DropReason::EthNoPort);
        assert_eq!(goes(&s, S1, &plain(A, C), now), no_port);
        assert_eq!(goes(&s, Port::N6, &plain(HOST, [2; 6]), now), no_port);
        // Without session 1, nobody has A.
        s.remove_session(1);
        assert_eq!(goes(&s, Port::N6, &plain(A, HOST), now), Ok(vec![2, 3]));
        assert_eq!(goes(&s, S1, &plain(B, A), now), Err(DropReason::NoSession));
    }

    #[test]
    fn no_bridge_forwards_these_frames_3509() {
        let s = switch(Settings::default());
        let now = Instant::now();
        let spanning_tree = [1, 0x80, 0xc2, 0, 0, 0];
        for (to, from) in [
            (spanning_tree, A),
            ([1, 0x80, 0xc2, 0, 0, 0x0f], A),
            (B, BROADCAST),
            (B, [1, 0, 0, 0, 0, 5]),
            (B, [0; 6]),
        ] {
            for port in [S1, Port::N6] {
                assert_eq!(
                    goes(&s, port, &plain(to, from), now),
                    Err(DropReason::EthMalformed)
                );
            }
        }
        assert!(goes(&s, S1, &plain([1, 0x80, 0xc2, 0, 0, 0x10], A), now).is_ok());
        assert_eq!(
            s.table().addresses.len(),
            1,
            "nothing learned from the others"
        );
    }

    /// TS 23.501 §5.8.2.5.3 NOTE 3: each VLAN learns on its own.
    #[test]
    fn a_vlan_has_its_own_addresses_and_interfaces_3509() {
        let s = switch(Settings::default());
        let now = Instant::now();
        assert_eq!(goes(&s, S1, &in_vlan(BROADCAST, A, 10), now), Ok(vec![0]));
        assert_eq!(goes(&s, S2, &in_vlan(BROADCAST, A, 20), now), Ok(vec![0]));
        // The same address, in two VLANs behind two sessions.
        assert_eq!(goes(&s, Port::N6, &in_vlan(A, HOST, 10), now), Ok(vec![1]));
        assert_eq!(goes(&s, Port::N6, &in_vlan(A, HOST, 20), now), Ok(vec![2]));
        // Session 1 uses VLAN 10, and no one else.
        assert_eq!(
            goes(&s, Port::N6, &in_vlan(BROADCAST, HOST, 10), now),
            Ok(vec![1])
        );
        // Untagged frames are for all, and A is not known there.
        assert_eq!(goes(&s, Port::N6, &plain(A, HOST), now), Ok(vec![1, 2, 3]));
        // An S-TAG makes another VLAN of the same C-TAG.
        let both = frame(A, HOST, &[(S_TAG_TYPE, 7), (C_TAG_TYPE, 10)], 0x0800, &[]);
        assert_eq!(goes(&s, Port::N6, &both, now), Ok(vec![]));
        // A session leaves a VLAN with its last address there.
        let later = now + Duration::from_secs(301);
        s.expire(later);
        assert_eq!(
            goes(&s, Port::N6, &in_vlan(BROADCAST, HOST, 10), later),
            Ok(vec![])
        );
    }

    #[test]
    fn no_frame_goes_between_ues_without_the_setting_3509() {
        let s = switch(Settings {
            ue_to_ue: false,
            ..Default::default()
        });
        let now = Instant::now();
        assert_eq!(goes(&s, S1, &plain(BROADCAST, A), now), Ok(vec![0]));
        assert_eq!(goes(&s, S2, &plain(C, B), now), Ok(vec![0]), "not known");
        assert_eq!(goes(&s, S2, &plain(A, B), now), Err(DropReason::EthNoPort));
        assert_eq!(goes(&s, Port::N6, &plain(A, HOST), now), Ok(vec![1]));
        assert_eq!(
            goes(&s, Port::N6, &plain(BROADCAST, HOST), now),
            Ok(vec![1, 2, 3])
        );
    }

    #[test]
    fn an_address_moves_with_its_device_3509() {
        let s = switch(Settings::default());
        let now = Instant::now();
        for port in [S1, S2, Port::N6, S1] {
            goes(&s, port, &plain(BROADCAST, A), now).unwrap();
        }
        assert_eq!(goes(&s, Port::N6, &plain(A, HOST), now), Ok(vec![1]));
        assert_eq!(s.moves.load(Ordering::Relaxed), 3);
        let table = s.table();
        assert!(table.sessions[&2].addresses.is_empty() && table.n6.addresses.len() == 1);
    }

    #[test]
    fn so_many_addresses_move_to_a_session_in_a_minute_3509() {
        let s = switch(Settings {
            max_moves: 2,
            max_floods: u32::MAX,
            ..Default::default()
        });
        let now = Instant::now();
        for mac in [A, B, C] {
            goes(&s, S1, &plain(BROADCAST, mac), now).unwrap();
        }
        let to_2 = |mac, at| goes(&s, S2, &plain(BROADCAST, mac), at).map(|_| ());
        assert_eq!((to_2(A, now), to_2(B, now)), (Ok(()), Ok(())));
        assert_eq!(to_2(C, now), Err(DropReason::EthMoveLimit));
        assert_eq!(
            goes(&s, Port::N6, &plain(C, HOST), now),
            Ok(vec![1]),
            "C is where it was"
        );
        // Not for N6. Session 1 has its own share, and session 2 another move after half a minute.
        for n in 1..5 {
            let mac = [2, 7, 0, 0, 0, n];
            s.table()
                .learn(S2, ((0, 0), mac), now, &Settings::default())
                .unwrap();
            assert!(goes(&s, Port::N6, &plain(BROADCAST, mac), now).is_ok());
        }
        assert!(goes(&s, S1, &plain(BROADCAST, A), now).is_ok());
        assert_eq!(to_2(C, now + Duration::from_secs(31)), Ok(()));
    }

    /// Also one that was learned behind N6: a UE does not get what is for the gateway.
    #[test]
    fn a_pinned_address_stays_until_it_is_too_old_3509() {
        let s = switch(Settings {
            pin: true,
            ..Default::default()
        });
        let now = Instant::now();
        goes(&s, Port::N6, &plain(BROADCAST, HOST), now).unwrap();
        goes(&s, S1, &plain(BROADCAST, A), now).unwrap();
        let taken = Err(DropReason::EthSourceTaken);
        assert_eq!(goes(&s, S1, &plain(BROADCAST, HOST), now), taken);
        assert_eq!(goes(&s, S2, &plain(BROADCAST, A), now), taken);
        assert_eq!(goes(&s, Port::N6, &plain(BROADCAST, A), now), taken);
        // Used after 200 s, it is known for 300 s more.
        let at = |secs| now + Duration::from_secs(secs);
        goes(&s, S1, &plain(BROADCAST, A), at(200)).unwrap();
        assert_eq!(goes(&s, S2, &plain(BROADCAST, A), at(500)), taken);
        assert!(goes(&s, S2, &plain(BROADCAST, A), at(501)).is_ok());
        assert_eq!(goes(&s, Port::N6, &plain(A, HOST), at(501)), Ok(vec![2]));
        assert_eq!(s.moves.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn an_allowed_address_is_of_its_session_3509() {
        let s = switch(Settings::default());
        let now = Instant::now();
        let from = |port, mac| goes(&s, port, &plain(BROADCAST, mac), now).map(|_| ());
        let taken = Err(DropReason::EthSourceTaken);
        // Session 2 has A and B before session 1 is allowed to use them.
        assert_eq!(
            (from(S2, A), from(S2, B), from(S1, HOST)),
            (Ok(()), Ok(()), Ok(()))
        );
        s.set_session(1, vec![(A, A), (B, C)]);
        assert_eq!(
            s.table().addresses.len(),
            0,
            "neither has what it may not have"
        );
        for mac in [A, B, C] {
            assert_eq!(from(S2, mac), taken, "{mac:?}");
            assert_eq!(from(S1, mac), Ok(()), "{mac:?}");
        }
        // One that both are allowed to use moves.
        s.set_session(2, vec![(A, A)]);
        assert_eq!(from(S2, A), Ok(()));
        assert_eq!(goes(&s, Port::N6, &plain(A, HOST), now), Ok(vec![2]));
        assert_eq!(from(Port::Session(3), A), taken);
        // With the list, or the session, the claim goes.
        s.set_session(2, Vec::new());
        s.set_session(1, vec![(C, C)]);
        assert_eq!((from(S2, B), from(S2, C)), (Ok(()), taken));
        s.remove_session(1);
        assert_eq!(from(S2, C), Ok(()));
        let table = s.table();
        assert!(table.owners.is_empty() && table.range_owners.is_empty());
    }

    #[test]
    fn a_list_of_sources_needs_every_uplink_pdr_3509() {
        // Downlink: to A, to B; so from A and from B on the uplink.
        let of = |mac: Mac| filter(&[address(2, &[mac])], true);
        let any = filter(&[ie(136, &[8, 6])], true);
        let list = |pdrs: &[Option<&[EthernetFilter]>]| allowed_sources(pdrs.iter().copied());
        assert_eq!(list(&[Some(&[of(A)]), Some(&[of(B)])]), [(A, A), (B, B)]);
        assert_eq!(list(&[Some(&[of(A), any.clone()])]), []);
        assert_eq!(list(&[Some(&[of(A)]), Some(&[any])]), []);
        assert_eq!(list(&[Some(&[of(A)]), None]), []);
        assert_eq!(list(&[]), []);
    }

    #[test]
    fn a_session_has_so_many_addresses_3509() {
        let s = switch(Settings {
            max_addresses: 2,
            ..Default::default()
        });
        let now = Instant::now();
        let from = |port, mac, at| goes(&s, port, &plain(BROADCAST, mac), at).map(|_| ());
        assert_eq!((from(S1, A, now), from(S1, B, now)), (Ok(()), Ok(())));
        assert_eq!(from(S1, C, now), Err(DropReason::EthAddressLimit));
        assert_eq!(from(S1, A, now), Ok(()), "a known one");
        assert_eq!(from(S2, C, now), Ok(()), "another session");
        // B gets too old, A is used.
        let at = |secs| now + Duration::from_secs(secs);
        assert_eq!(from(S1, A, at(200)), Ok(()));
        assert_eq!(from(S1, HOST, at(301)), Ok(()));
        assert_eq!(from(S1, B, at(301)), Err(DropReason::EthAddressLimit));
    }

    /// What comes from N6 is forwarded whether there is room for its source or not.
    #[test]
    fn n6_has_a_limit_of_addresses_too_3509() {
        let s = switch(Settings::default());
        let now = Instant::now();
        goes(&s, S1, &plain(BROADCAST, A), now).unwrap();
        for n in 0..MAX_N6_ADDRESSES as u32 + 5 {
            let [_, a, b, c] = n.to_be_bytes();
            assert_eq!(
                goes(&s, Port::N6, &plain(A, [2, 1, 0, a, b, c]), now),
                Ok(vec![1])
            );
        }
        assert_eq!(s.table().n6.addresses.len(), MAX_N6_ADDRESSES);
    }

    #[test]
    fn a_session_floods_so_many_frames_3509() {
        let s = switch(Settings {
            max_floods: 3,
            ..Default::default()
        });
        let now = Instant::now();
        let sent = |port, to, from, at| {
            let frames = (0..100).filter(|_| goes(&s, port, &plain(to, from), at).is_ok());
            frames.count()
        };
        assert_eq!(sent(S1, BROADCAST, A, now), 3);
        assert_eq!(sent(S1, B, A, now), 0, "nor to an unknown address");
        let limit = goes(&s, S1, &plain(BROADCAST, A), now);
        assert_eq!(limit, Err(DropReason::EthFloodLimit));
        assert_eq!(sent(S2, BROADCAST, B, now), 3, "another session");
        assert_eq!(sent(S1, B, A, now), 100, "to a known one");
        assert_eq!(sent(Port::N6, BROADCAST, HOST, now), 30);
        assert_eq!(sent(S1, BROADCAST, A, now + Duration::from_secs(1)), 3);
    }

    /// A frame from N6 has the worker of its session, whichever address it is for.
    #[test]
    fn the_frames_of_a_session_have_one_worker_3509() {
        let s = switch(Settings::default());
        let now = Instant::now();
        goes(&s, S2, &plain(BROADCAST, A), now).unwrap();
        goes(&s, S2, &in_vlan(BROADCAST, B, 5), now).unwrap();
        assert_eq!(s.worker_key(&plain(A, HOST)), 2);
        assert_eq!(s.worker_key(&in_vlan(B, HOST, 5)), 2);
        assert_eq!(s.worker_key(&plain(C, HOST)), 0x0200_0000_000c);
        assert_eq!(s.worker_key(&[]), 0);
    }

    /// The metrics have numbers, and no address.
    #[test]
    fn the_metrics_of_a_switch_3509() {
        assert_eq!(render_prometheus(&[]), "");
        let s = switch(Settings::default());
        let now = Instant::now();
        goes(&s, S1, &plain(BROADCAST, A), now).unwrap();
        goes(&s, S2, &plain(BROADCAST, A), now).unwrap();
        goes(&s, Port::N6, &plain(A, HOST), now).unwrap();
        holder(&s, S2, &asks((B, IP_B), IP_HOST, 0), now);
        let nd = solicitation((B, ip6(2)), ip6(9));
        holder(&s, S2, &nd, now);
        for bytes in [&asks((A, IP_A), IP_B, 0), &nd, &nd] {
            s.count_answered(&Frame::parse(bytes).unwrap());
        }
        let body = render_prometheus(&[Arc::new(s)]);
        let values: Vec<&str> = body.lines().filter(|l| !l.starts_with('#')).collect();
        assert_eq!(
            values,
            [
                "upf_ethernet_addresses{network_instance=\"factory\",interface=\"session\"} 2",
                "upf_ethernet_addresses{network_instance=\"factory\",interface=\"n6\"} 1",
                "upf_ethernet_address_moves_total{network_instance=\"factory\"} 1",
                "upf_ethernet_flooded_frames_total{network_instance=\"factory\"} 4",
                "upf_ethernet_arp_addresses{network_instance=\"factory\"} 1",
                "upf_ethernet_nd_addresses{network_instance=\"factory\"} 1",
                "upf_ethernet_arp_answers_total{network_instance=\"factory\"} 1",
                "upf_ethernet_nd_answers_total{network_instance=\"factory\"} 2",
            ]
        );
    }

    #[test]
    fn the_setting_names_networks_and_devices_3509() {
        let pair = |n: &str, d: &str| (n.to_string(), d.to_string());
        assert_eq!(taps_setting(""), Ok(vec![]));
        let two = taps_setting(" Factory=tap0 , lab.example = tap-lab ");
        assert_eq!(
            two,
            Ok(vec![
                pair("factory", "tap0"),
                pair("lab.example", "tap-lab")
            ])
        );
        for bad in [
            "tap0",
            "=tap0",
            "factory=",
            "factory=sixteen-letters-",
            "factory=tap%d",
            "factory=a/b",
            "factory=..",
            "fac\"tory=tap0",
            "factory=tap0,FACTORY=tap1",
            "factory=tap0,lab=tap0",
        ] {
            assert!(taps_setting(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_network_instance_of_a_session_3509() {
        assert_eq!(network_name("Factory"), "factory");
        assert_eq!(network_name("\u{7}factory\u{3}lab"), "factory.lab");
        assert_eq!(network_name(""), "");
        let from = |interface, network: Option<&str>, ethernet_session| ParsedCreatePdr {
            pdi: ParsedPdi {
                source_interface: interface,
                network_instance: network.map(String::from),
                ethernet_session,
                ..Default::default()
            },
            ..Default::default()
        };
        let far = ParsedCreateFar {
            forwarding_parameters: Some(crate::n4_build::ParsedForwardingParameters {
                destination_interface: 2,
                network_instance: Some("lab".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let (n3, n6) = (from(0, Some("n3"), false), from(1, Some("Factory"), true));
        let unnamed = from(1, None, true);
        let of = |pdrs: &[&ParsedCreatePdr], fars: &[ParsedCreateFar]| {
            let pdrs: Vec<_> = pdrs.iter().map(|p| (*p).clone()).collect();
            network_of(&pdrs, fars)
        };
        let far = std::slice::from_ref(&far);
        assert_eq!(of(&[&n3, &n6], far), Some("factory".into()));
        assert_eq!(of(&[&n3, &unnamed], far), Some("lab".into()));
        assert_eq!(of(&[&n3, &unnamed], &[]), Some(String::new()));
        assert_eq!(of(&[&n3], far), None, "no Ethernet");
    }

    type Ip = [u8; 4];
    const IP_A: Ip = [10, 0, 0, 1];
    const IP_B: Ip = [10, 0, 0, 2];
    const IP_HOST: Ip = [10, 0, 0, 9];

    fn arp_packet(op: u8, (mac, ip): (Mac, Ip), target: Ip) -> Vec<u8> {
        let head = [0, 1, 8, 0, 6, 4, 0, op];
        [&head[..], &mac, &ip, &[0; 6], &target].concat()
    }

    /// An ARP request for `target`, to all in the VLAN.
    fn asks(sender: (Mac, Ip), target: Ip, vid: u16) -> Vec<u8> {
        let tags = [(C_TAG_TYPE, vid)];
        let tags = if vid == 0 { &[][..] } else { &tags };
        frame(
            BROADCAST,
            sender.0,
            tags,
            0x0806,
            &arp_packet(1, sender, target),
        )
    }

    /// Who has the address that `bytes` asks for; and it is flooded, whether one has or not.
    fn holder(s: &Switch, port: Port, bytes: &[u8], now: Instant) -> Option<(Port, Mac)> {
        let frame = Frame::parse(bytes).unwrap();
        match s.receive(port, &frame, now) {
            Ok(Route::Flood { holder, .. }) => {
                s.flooded(port, &frame, now);
                holder.map(|h| (h.port, h.mac))
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_device_is_known_by_its_arp_packets_3554() {
        let (s, now) = (switch(Settings::default()), Instant::now());
        // Nobody is known, and then the one who asked.
        assert_eq!(holder(&s, S1, &asks((A, IP_A), IP_HOST, 0), now), None);
        let from_n6 = asks((HOST, IP_HOST), IP_A, 0);
        assert_eq!(holder(&s, Port::N6, &from_n6, now), Some((S1, A)));
        let from_two = asks((B, IP_B), IP_HOST, 0);
        assert_eq!(holder(&s, S2, &from_two, now), Some((Port::N6, HOST)));
        assert_eq!(
            holder(&s, S2, &asks((B, IP_B), IP_A, 0), now),
            Some((S1, A))
        );
        // One behind the same interface answers for itself.
        let beside = asks((C, [10, 0, 0, 3]), IP_A, 0);
        assert_eq!(holder(&s, S1, &beside, now), None);
        // A request for one device alone is not for the UPF.
        let mut to_a = asks((HOST, IP_HOST), IP_A, 0);
        to_a[..6].copy_from_slice(&A);
        assert_eq!(goes(&s, Port::N6, &to_a, now), Ok(vec![1]));

        // Not between UEs where they are apart.
        let apart = switch(Settings {
            ue_to_ue: false,
            ..Default::default()
        });
        holder(&apart, S1, &asks((A, IP_A), IP_HOST, 0), now);
        assert_eq!(holder(&apart, S2, &asks((B, IP_B), IP_A, 0), now), None);
        let from_n6 = asks((HOST, IP_HOST), IP_A, 0);
        assert_eq!(holder(&apart, Port::N6, &from_n6, now), Some((S1, A)));
    }

    /// What only one device hears is no proof that the sender has the address: the one that
    /// really has it could not object. The reply to a request that all heard is.
    #[test]
    fn an_address_is_learned_from_what_all_devices_hear_3554() {
        let (s, start) = (switch(Settings::default()), Instant::now());
        let after = |secs| start + Duration::from_secs(secs);
        holder(&s, Port::N6, &asks((HOST, IP_HOST), IP_B, 0), start);
        let own = [10, 0, 0, 4];
        let to_host = |op| frame(HOST, A, &[], 0x0806, &arp_packet(op, (A, own), IP_HOST));
        let known = |now| {
            s.table()
                .claims
                .holders((0, 0), own.into(), now, s.settings.ageing)
                .count()
        };
        for op in [1, 2] {
            assert_eq!(goes(&s, S1, &to_host(op), start), Ok(vec![0]));
            assert_eq!(known(start), 0, "operation {op}");
        }
        // A request that the UPF answers is not heard by the others either.
        let request = asks((A, own), IP_HOST, 0);
        let request = Frame::parse(&request).unwrap();
        let to = s.receive(S1, &request, start).unwrap();
        assert!(matches!(
            to,
            Route::Flood {
                holder: Some(_),
                ..
            }
        ));
        assert_eq!(known(start), 0);

        // The host asks for it; another device did not, nor in this VLAN, nor in time.
        holder(&s, Port::N6, &asks((HOST, IP_HOST), own, 7), start);
        holder(&s, S2, &asks((B, IP_B), own, 0), start);
        assert_eq!(goes(&s, S1, &to_host(2), start), Ok(vec![0]));
        assert_eq!(known(start), 0);
        holder(&s, Port::N6, &asks((HOST, IP_HOST), own, 0), start);
        goes(&s, S1, &to_host(2), after(11)).unwrap();
        assert_eq!(known(after(11)), 0);
        holder(&s, Port::N6, &asks((HOST, IP_HOST), own, 0), after(11));
        goes(&s, S1, &to_host(1), after(12)).unwrap();
        assert_eq!(known(after(12)), 0, "no reply");
        goes(&s, S1, &to_host(2), after(12)).unwrap();
        assert_eq!(known(after(12)), 1);
        // It is renewed by any ARP packet, and not after its time.
        goes(&s, S1, &to_host(1), after(300)).unwrap();
        assert_eq!(known(after(600)), 1);
        goes(&s, S1, &plain(HOST, A), after(500)).unwrap();
        goes(&s, S1, &to_host(2), after(601)).unwrap();
        assert_eq!(known(after(601)), 0);

        // An interface remembers so many requests of its own, and none of another.
        for last in 0..100 {
            holder(&s, S2, &asks((B, IP_B), [10, 0, 1, last], 0), start);
        }
        assert_eq!(s.table().sessions[&2].asked.len(), MOST_ASKED);
        assert_eq!(s.table().n6.asked.len(), 4);
    }

    #[test]
    fn a_packet_that_is_no_proper_arp_teaches_nothing_3554() {
        let (s, now) = (switch(Settings::default()), Instant::now());
        let good = arp_packet(1, (A, IP_A), IP_HOST);
        let with = |at: usize, value: u8| {
            let mut packet = good.clone();
            packet[at] = value;
            packet
        };
        let mut wrong = vec![good[..27].to_vec(), Vec::new()];
        // Another hardware, protocol, length and operation, and another device than the source.
        wrong.extend([(1, 6), (2, 9), (4, 8), (5, 16), (7, 3), (13, 0xb)].map(|(a, v)| with(a, v)));
        for packet in wrong {
            let bytes = frame(BROADCAST, A, &[], 0x0806, &packet);
            assert_eq!(holder(&s, S1, &bytes, now), None);
        }
        for of_none in [[127, 0, 0, 1], [224, 0, 0, 5], [255; 4], [0, 0, 0, 1]] {
            holder(&s, S1, &asks((A, of_none), IP_HOST, 0), now);
        }
        // Of another Ethertype.
        holder(&s, S1, &frame(BROADCAST, A, &[], 0x88b5, &good), now);
        assert_eq!(s.table().claims.total(false), 0);
    }

    /// A session has so many addresses, which leave when they are not used, with the device and
    /// with the session. None of it takes from another session.
    #[test]
    fn a_session_has_so_many_ip_addresses_3554() {
        let s = switch(Settings {
            max_addresses: 4,
            max_floods: u32::MAX,
            ..Default::default()
        });
        let start = Instant::now();
        let claims = |port, mac, last, now| {
            holder(&s, port, &asks((mac, [10, 0, 1, last]), IP_HOST, 0), now);
        };
        let known = |last, now| {
            let request = asks((HOST, IP_HOST), [10, 0, 1, last], 0);
            holder(&s, Port::N6, &request, now).map(|(port, _)| port)
        };
        for last in 1..=40 {
            claims(S1, A, last, start);
        }
        let behind = |port| s.table().claims.behind(port, false);
        assert_eq!(
            (behind(S1), known(4, start), known(5, start)),
            (4, Some(S1), None)
        );
        claims(S2, B, 50, start);
        assert_eq!((behind(S2), known(50, start)), (1, Some(S2)));

        // The ones that are too old make room. The device itself is still there.
        let later = start + Duration::from_secs(200);
        claims(S1, A, 1, later);
        let after = start + Duration::from_secs(301);
        assert_eq!((known(1, after), known(2, after)), (Some(S1), None));
        claims(S1, A, 41, after);
        assert_eq!((behind(S1), known(41, after)), (2, Some(S1)));
        s.expire(after);
        assert_eq!(behind(S2), 0);

        // With the device to another session, and with the session.
        s.receive(S2, &Frame::parse(&plain(HOST, A)).unwrap(), after)
            .unwrap();
        assert_eq!((behind(S1), known(41, after)), (0, None));
        claims(S2, A, 41, after);
        assert_eq!(known(41, after), Some(S2));
        s.remove_session(2);
        assert_eq!((behind(S2), known(41, after)), (0, None));
        let table = s.table();
        assert_eq!(
            table.claims.total(false),
            table.claims.behind(Port::N6, false)
        );
        assert_eq!(table.addresses.len(), table.n6.addresses.len());
    }

    /// RFC 5227: a probe and an announcement are for every device. A probe says of nobody that
    /// it has an address.
    #[test]
    fn every_device_hears_of_a_conflict_3554() {
        let (s, now) = (switch(Settings::default()), Instant::now());
        holder(&s, S1, &asks((A, IP_A), IP_HOST, 0), now);
        let nobody = [0; 4];
        assert_eq!(holder(&s, S2, &asks((B, nobody), IP_A, 0), now), None);
        assert_eq!(s.table().claims.total(false), 1);
        assert_eq!(holder(&s, S2, &asks((B, IP_B), IP_B, 0), now), None);
        // The announcement did say so.
        let request = asks((HOST, IP_HOST), IP_B, 0);
        assert_eq!(holder(&s, Port::N6, &request, now), Some((S2, B)));
        // One for an address that another has, too.
        assert_eq!(holder(&s, S2, &asks((B, IP_A), IP_A, 0), now), None);
    }

    /// While two devices have an address, a request for it is forwarded.
    #[test]
    fn a_conflict_ends_when_the_older_entry_is_too_old_3554() {
        let (s, start) = (switch(Settings::default()), Instant::now());
        let after = |secs| start + Duration::from_secs(secs);
        let asked = |now| holder(&s, Port::N6, &asks((HOST, IP_HOST), IP_A, 0), now);
        let claims = |port, mac, now| holder(&s, port, &asks((mac, IP_A), IP_HOST, 0), now);
        claims(S1, A, start);
        assert_eq!(asked(start), Some((S1, A)));
        claims(S2, B, after(100));
        assert_eq!(asked(after(100)), None);
        // A third one changes nothing.
        claims(Port::Session(3), C, after(150));
        s.receive(S1, &Frame::parse(&plain(HOST, A)).unwrap(), after(290))
            .unwrap();
        assert_eq!(asked(after(300)), None);
        assert_eq!(asked(after(301)), Some((S2, B)));
        assert_eq!(asked(after(401)), None);
    }

    /// The device that really has an address takes it back with its next request, also one that
    /// the UPF could answer.
    #[test]
    fn a_request_from_an_address_of_another_is_heard_by_all_3554() {
        let (s, now) = (switch(Settings::default()), Instant::now());
        let gateway = (HOST, IP_HOST);
        holder(&s, S2, &asks((B, IP_B), [10, 0, 0, 99], 0), now);
        // A says that it is the gateway, whose entry is too old.
        holder(&s, S1, &asks((A, IP_HOST), [10, 0, 0, 99], 0), now);
        let for_gateway = asks((B, IP_B), IP_HOST, 0);
        assert_eq!(holder(&s, S2, &for_gateway, now), Some((S1, A)));
        // In another VLAN that is nothing to the gateway.
        holder(&s, S2, &asks((B, IP_B), [10, 0, 0, 99], 7), now);
        let tagged = asks(gateway, IP_B, 7);
        assert_eq!(holder(&s, Port::N6, &tagged, now), Some((S2, B)));

        let for_b = asks(gateway, IP_B, 0);
        assert_eq!(holder(&s, Port::N6, &for_b, now), None);
        assert_eq!(holder(&s, S2, &for_gateway, now), None);
        // Nor is one of them answered while both have it.
        assert_eq!(holder(&s, Port::N6, &for_b, now), None);
        assert_eq!(holder(&s, S1, &asks((A, IP_HOST), IP_B, 0), now), None);
        // The entry of A gets too old, and the gateway is as any other.
        let later = now + Duration::from_secs(200);
        holder(&s, Port::N6, &for_b, later);
        let after = now + Duration::from_secs(301);
        holder(&s, S2, &asks((B, IP_B), [10, 0, 0, 99], 0), after);
        assert_eq!(holder(&s, S2, &for_gateway, after), Some((Port::N6, HOST)));
        assert_eq!(holder(&s, Port::N6, &for_b, after), Some((S2, B)));
    }

    /// An address is known in the VLAN and in the network instance where it was seen.
    #[test]
    fn an_ip_address_is_of_its_vlan_and_network_3554() {
        let (s, now) = (switch(Settings::default()), Instant::now());
        let other = switch(Settings::default());
        holder(&s, S1, &asks((A, IP_A), IP_HOST, 7), now);
        let asked = |s: &Switch, vid| holder(s, Port::N6, &asks((HOST, IP_HOST), IP_A, vid), now);
        assert_eq!(asked(&s, 7), Some((S1, A)));
        assert_eq!(
            (asked(&s, 0), asked(&s, 8), asked(&other, 7)),
            (None, None, None)
        );
        // Another device has it in another VLAN: that is no conflict.
        holder(&s, S2, &asks((B, IP_A), IP_HOST, 8), now);
        assert_eq!((asked(&s, 7), asked(&s, 8)), (Some((S1, A)), Some((S2, B))));
    }

    #[test]
    fn a_reply_is_as_the_device_would_give_it_3554() {
        let padding = [0; 18];
        let holder = Holder {
            port: S1,
            mac: A,
            is_router: false,
        };
        let request = [asks((HOST, IP_HOST), IP_A, 7), padding.to_vec()].concat();
        let reply = neighbours::reply(&request, &Frame::parse(&request).unwrap(), &holder);
        let head = [0, 1, 8, 0, 6, 4, 0, 2];
        let packet = [&head[..], &A, &IP_A, &HOST, &IP_HOST, &padding].concat();
        assert_eq!(reply, frame(HOST, A, &[(C_TAG_TYPE, 7)], 0x0806, &packet));
    }

    use crate::nd::tests::{advertisement, solicitation};
    use std::net::Ipv6Addr;

    /// The flags of an advertisement that answers, and with them that of a router.
    const REPLY: u8 = 0x40;
    const ROUTER: u8 = 0xC0;

    fn ip6(last: u16) -> Ipv6Addr {
        Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, last)
    }

    /// The device `mac` answers the solicitation of `to` for `ip6(last)`, which all heard.
    fn is_heard(s: &Switch, port: Port, (mac, last): (Mac, u16), flags: u8, now: Instant) {
        let (asker, asks) = match port {
            Port::N6 => (S1, (A, ip6(0xa))),
            _ => (Port::N6, (HOST, ip6(9))),
        };
        holder(s, asker, &solicitation(asks, ip6(last)), now);
        goes(s, port, &advertisement((mac, ip6(last)), asks, flags), now).unwrap();
    }

    fn known6(s: &Switch, now: Instant, last: u16) -> Vec<(Mac, bool, bool)> {
        let table = s.table();
        let holders = (table.claims).holders((0, 0), ip6(last).into(), now, s.settings.ageing);
        holders.collect()
    }

    /// Only the reply to a solicitation that all heard shows who has an address: no device
    /// defends its own against what else is said (RFC 4861 §7.2.5).
    #[test]
    fn a_device_is_known_by_its_advertisement_3554() {
        let (s, now) = (switch(Settings::default()), Instant::now());
        let from_host = |last| solicitation((HOST, ip6(9)), ip6(last));
        let to_host = |flags| advertisement((A, ip6(1)), (HOST, ip6(9)), flags);
        // From nobody that asked.
        holder(&s, S1, &solicitation((A, ip6(2)), ip6(77)), now);
        goes(&s, Port::N6, &plain(A, HOST), now).unwrap();
        goes(&s, S1, &to_host(REPLY), now).unwrap();
        assert_eq!(known6(&s, now, 1), []);
        // The source of a solicitation, and an advertisement to all, are no proof.
        assert_eq!(known6(&s, now, 2), [(A, false, false)]);
        assert_eq!(holder(&s, Port::N6, &from_host(2), now), None);
        let all = ([0x33, 0x33, 0, 0, 0, 1], "ff02::1".parse().unwrap());
        assert_eq!(
            holder(&s, S1, &advertisement((A, ip6(3)), all, 0x20), now),
            None
        );
        assert_eq!(known6(&s, now, 3), [(A, false, false)]);
        assert_eq!(holder(&s, Port::N6, &from_host(3), now), None);
        // The host asks: one without the flag is no reply.
        assert_eq!(holder(&s, Port::N6, &from_host(1), now), None);
        goes(&s, S1, &to_host(0), now).unwrap();
        assert_eq!(known6(&s, now, 1), []);
        goes(&s, S1, &to_host(REPLY), now).unwrap();
        assert_eq!(holder(&s, Port::N6, &from_host(1), now), Some((S1, A)));
        // And for the address that it was only said to have.
        is_heard(&s, S1, (A, 2), REPLY, now);
        assert_eq!(holder(&s, Port::N6, &from_host(2), now), Some((S1, A)));
        // What it says later keeps the proof.
        holder(&s, S1, &solicitation((A, ip6(2)), ip6(78)), now);
        assert_eq!(holder(&s, Port::N6, &from_host(2), now), Some((S1, A)));
        // Not from its own interface, and not to a device alone.
        assert_eq!(
            holder(&s, S1, &solicitation((C, ip6(4)), ip6(1)), now),
            None
        );
        let mut to_a = from_host(1);
        to_a[..6].copy_from_slice(&A);
        assert_eq!(goes(&s, Port::N6, &to_a, now), Ok(vec![1]));
    }

    /// RFC 4862 §5.4: whether another device has the address is a question to that device.
    #[test]
    fn duplicate_address_detection_is_forwarded_3554() {
        let (s, now) = (switch(Settings::default()), Instant::now());
        is_heard(&s, S1, (A, 1), REPLY, now);
        let detection = solicitation((B, Ipv6Addr::UNSPECIFIED), ip6(1));
        let before = s.table().claims.total(true);
        assert_eq!(holder(&s, S2, &detection, now), None);
        assert_eq!(s.table().claims.total(true), before);
        assert_eq!(known6(&s, now, 1), [(A, true, false)]);
        let asks = solicitation((B, ip6(2)), ip6(1));
        assert_eq!(holder(&s, S2, &asks, now), Some((S1, A)));
    }

    /// With two devices that have an address nothing is answered for it, nor one of them.
    #[test]
    fn a_solicitation_from_an_address_of_another_is_heard_by_all_3554() {
        let (s, now) = (switch(Settings::default()), Instant::now());
        let (of_a, of_b) = ((A, ip6(9)), (B, ip6(2)));
        holder(&s, S2, &solicitation(of_b, ip6(9)), now);
        goes(&s, S1, &advertisement(of_a, of_b, REPLY), now).unwrap();
        let other = (HOST, ip6(8));
        holder(&s, Port::N6, &solicitation(other, ip6(2)), now);
        goes(&s, S2, &advertisement(of_b, other, REPLY), now).unwrap();
        assert_eq!(known6(&s, now, 9), [(A, true, false)]);
        assert_eq!(known6(&s, now, 2), [(B, true, false)]);
        // The one that has it asks for a known device: a doubt is enough.
        let for_b = solicitation((HOST, ip6(9)), ip6(2));
        assert_eq!(holder(&s, Port::N6, &for_b, now), None);
        assert_eq!(known6(&s, now, 9).len(), 2);
        let for_host = solicitation((B, ip6(2)), ip6(9));
        assert_eq!(holder(&s, S2, &for_host, now), None);
        assert_eq!(holder(&s, Port::N6, &for_b, now), None);
        // Its entry is too old: the other one is not proven.
        let later = now + Duration::from_secs(200);
        assert_eq!(holder(&s, Port::N6, &for_b, later), None);
        let after = now + Duration::from_secs(301);
        goes(&s, S2, &plain(HOST, B), after).unwrap();
        assert_eq!(holder(&s, S2, &for_host, after), None);
        let to_b = advertisement((HOST, ip6(9)), (B, ip6(2)), REPLY);
        goes(&s, Port::N6, &to_b, after).unwrap();
        assert_eq!(holder(&s, S2, &for_host, after), Some((Port::N6, HOST)));
    }

    /// A proof that got too old is none when the device is heard of again.
    #[test]
    fn a_proof_has_its_time_3554() {
        let (s, start) = (switch(Settings::default()), Instant::now());
        let after = |secs| start + Duration::from_secs(secs);
        is_heard(&s, S1, (A, 1), REPLY, start);
        let own = solicitation((A, ip6(1)), ip6(77));
        holder(&s, S1, &own, after(200));
        assert_eq!(known6(&s, after(500), 1), [(A, true, false)]);
        goes(&s, S1, &plain(HOST, A), after(400)).unwrap();
        holder(&s, S1, &own, after(501));
        assert_eq!(known6(&s, after(501), 1), [(A, false, false)]);
    }

    /// Hosts drop a default router whose advertisement does not have the flag.
    #[test]
    fn a_router_stays_one_3554() {
        let (s, now) = (switch(Settings::default()), Instant::now());
        let is_router = |s: &Switch| known6(s, now, 1)[0].2;
        is_heard(&s, Port::N6, (HOST, 1), ROUTER, now);
        assert!(is_router(&s));
        // A solicitation of its own does not say, an advertisement does.
        holder(&s, Port::N6, &solicitation((HOST, ip6(1)), ip6(77)), now);
        assert!(is_router(&s));
        let own = |flags| advertisement((HOST, ip6(1)), (A, ip6(0xa)), flags);
        goes(&s, Port::N6, &own(REPLY), now).unwrap();
        assert!(!is_router(&s));
        goes(&s, Port::N6, &own(ROUTER), now).unwrap();
        let request = solicitation((A, ip6(0xa)), ip6(1));
        let frame = Frame::parse(&request).unwrap();
        let Ok(Route::Flood {
            holder: Some(holder),
            ..
        }) = s.receive(S1, &frame, now)
        else {
            panic!("the router is known");
        };
        assert_eq!(neighbours::reply(&request, &frame, &holder), own(ROUTER));
    }

    /// IPv6 addresses have a share of their own, and a larger one.
    #[test]
    fn a_session_has_so_many_ipv6_addresses_3554() {
        let s = switch(Settings {
            max_addresses: 2,
            max_floods: u32::MAX,
            ..Default::default()
        });
        let now = Instant::now();
        for last in 1..=20 {
            holder(&s, S1, &solicitation((A, ip6(last)), ip6(77)), now);
        }
        let behind = |port| [false, true].map(|v6| s.table().claims.behind(port, v6));
        assert_eq!(behind(S1), [0, 8]);
        for last in 1..=5 {
            holder(&s, S1, &asks((A, [10, 0, 1, last]), IP_HOST, 0), now);
        }
        holder(&s, S2, &solicitation((B, ip6(50)), ip6(77)), now);
        assert_eq!((behind(S1), behind(S2)), ([2, 8], [0, 1]));
        s.remove_session(1);
        assert_eq!((behind(S1), behind(S2)), ([0, 0], [0, 1]));
        assert_eq!(s.table().claims.total(true), 1);
    }

    /// The application ID of a PDI, alone and with filters (TS 29.244 §5.13.3).
    #[test]
    fn a_pdr_for_solicitations_3554() {
        let id = ie(24, SOLICITATIONS.as_bytes());
        let pdi = |more: &[Vec<u8>]| {
            let body = [&[ie(20, &[0]), id.clone()], more].concat().concat();
            crate::n4_build::parse_pdi(&body).unwrap()
        };
        let of_a = solicitation((A, ip6(1)), ip6(2));
        let of_b = solicitation((B, ip6(1)), ip6(2));
        let other = advertisement((A, ip6(1)), (HOST, ip6(9)), REPLY);
        let taken = |pdi: &ParsedPdi, bytes: &[u8]| {
            let filters = filters_of(pdi).unwrap();
            matching(
                filters.as_deref(),
                &Frame::parse(bytes).unwrap(),
                None,
                false,
            )
            .is_some()
        };
        let all = pdi(&[]);
        assert!(all.solicitations && is_ethernet(&all));
        let ipv4 = asks((A, IP_A), IP_B, 0);
        let taken_by = |pdi| [&of_a, &of_b, &other, &ipv4].map(|bytes| taken(pdi, bytes));
        assert_eq!(taken_by(&all), [true, true, false, false]);
        // The address of the UE: the filter is written for the downlink.
        let from_a = ie(132, &ie(133, &[&[2][..], &A].concat()));
        assert_eq!(taken_by(&pdi(&[from_a])), [true, false, false, false]);
        let unknown = [ie(20, &[0]), ie(24, b"video")].concat();
        let unknown = crate::n4_build::parse_pdi(&unknown).unwrap();
        assert!(!unknown.solicitations);
    }

    /// The Proxying IE of a FAR (TS 29.244 §8.2.97), for an Ethernet session.
    #[test]
    fn a_far_with_proxying_3554() {
        use crate::n4_build::{pfcp_ie, ParsedIe};
        let far = |outer, inner, value: Option<&[u8]>| {
            let proxying = value.map(|v| ie(137, v)).unwrap_or_default();
            let to = [ie(42, &[1]), proxying].concat();
            let body = [ie(108, &[0, 0, 0, 1]), ie(44, &[2, 0]), ie(inner, &to)].concat();
            ie(outer, &body)
        };
        let create = |value| far(pfcp_ie::CREATE_FAR, pfcp_ie::FORWARDING_PARAMETERS, value);
        let update = |value| {
            far(
                pfcp_ie::UPDATE_FAR,
                pfcp_ie::UPDATE_FORWARDING_PARAMETERS,
                value,
            )
        };
        for (value, applied) in [
            (None, true),
            (Some(&[0][..]), true),
            (Some(&[1]), true),
            (Some(&[2]), true),
            (Some(&[3]), true),
            (Some(&[]), false),
        ] {
            for bytes in [create(value), update(value)] {
                let ies = ParsedIe::parse_all(&bytes);
                let refused = |ethernet| crate::unapplied_ie::refused_rule(&ies, ethernet);
                assert_eq!(refused(true).is_none(), applied, "{value:?}");
                assert_eq!(refused(false).is_none(), value.is_none(), "{value:?}");
            }
        }
        for (value, want) in [
            (None, None),
            (Some(&[0][..]), Some(0)),
            (Some(&[1]), Some(1)),
            (Some(&[2]), Some(2)),
        ] {
            let created = crate::n4_build::parse_create_far(&create(value)[4..]).unwrap();
            let updated = crate::n4_build::parse_update_far(&update(value)[4..]).unwrap();
            assert_eq!(
                created.forwarding_parameters.as_ref().unwrap().proxying,
                want
            );
            assert_eq!(updated.proxying, want);
            let refused = |network| {
                let created = refused_far(network, [Forwarding::from(&created)]).is_some();
                let updated = refused_far(network, [Forwarding::from(&updated)]).is_some();
                assert_eq!(created, updated);
                created
            };
            assert_eq!(
                (refused(Some("lab")), refused(None)),
                (false, want.is_some_and(|flags| flags != 0))
            );
        }
    }
}
