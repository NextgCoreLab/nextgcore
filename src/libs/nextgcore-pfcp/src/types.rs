//! PFCP Types
//!
//! Types and constants for PFCP protocol as specified in 3GPP TS 29.244.

use crate::error::{PfcpError, PfcpResult};
use crate::mbs::{
    IpMulticastAddressing, LocalIngressTunnel, MbsMulticastParameters, MbsUnicastParameters,
};
use bytes::{Buf, BufMut, Bytes, BytesMut};

/// PFCP Version
pub const PFCP_VERSION: u8 = 1;

/// PFCP UDP port (8805)
pub const PFCP_UDP_PORT: u16 = 8805;

/// Maximum APN length
pub const MAX_APN_LEN: usize = 100;

/// Maximum network instance length
pub const MAX_NETWORK_INSTANCE_LEN: usize = 100;

/// IPv6 address length
pub const IPV6_LEN: usize = 16;

/// PFCP bitrate length (5 bytes uplink + 5 bytes downlink)
pub const PFCP_BITRATE_LEN: usize = 10;

/// PFCP Cause Values (TS 29.244 Table 8.2.1-1)
///
/// The full set of values defined up to Rel-20 (TS 29.244 V20.0.0). Values
/// 2..=63 are the acceptance range and 64..=255 the rejection range; both are
/// declared extendable by the spec, so a peer may legitimately send a value
/// this enum does not name. Decode unknown values with [`PfcpCause::from_wire`]
/// rather than `try_from` so an unrecognised cause degrades to its range
/// semantics instead of failing the whole message.
///
/// This stays a fieldless `#[repr(u8)]` enum on purpose: the encode path casts
/// `self.cause as u8` in eleven places, so an `Unknown(u8)` variant would
/// silently serialise a discriminant rather than the original byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PfcpCause {
    RequestAccepted = 1,
    RequestRejected = 64,
    SessionContextNotFound = 65,
    MandatoryIeMissing = 66,
    ConditionalIeMissing = 67,
    InvalidLength = 68,
    MandatoryIeIncorrect = 69,
    InvalidForwardingPolicy = 70,
    InvalidFTeidAllocationOption = 71,
    NoEstablishedPfcpAssociation = 72,
    RuleCreationModificationFailure = 73,
    PfcpEntityInCongestion = 74,
    NoResourcesAvailable = 75,
    ServiceNotSupported = 76,
    SystemFailure = 77,
    RedirectionRequested = 78,
    AllDynamicAddressesAreOccupied = 79,
    UnknownPredefinedRule = 80,
    UnknownApplicationId = 81,
    L2tpTunnelEstablishmentFailure = 82,
    L2tpSessionEstablishmentFailure = 83,
    L2tpTunnelRelease = 84,
    L2tpSessionRelease = 85,
    PfcpSessionRestorationFailure = 86,
    L2tpTunnelAuthFailure = 87,
    L2tpSessionAuthFailure = 88,
    L2tpLnsNotReachable = 89,
    PfdContentsSyntaxError = 90,
    PfdContentsSemanticsError = 91,
    PfdApplicationIdUnknown = 92,
}

impl TryFrom<u8> for PfcpCause {
    type Error = PfcpError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::RequestAccepted),
            64 => Ok(Self::RequestRejected),
            65 => Ok(Self::SessionContextNotFound),
            66 => Ok(Self::MandatoryIeMissing),
            67 => Ok(Self::ConditionalIeMissing),
            68 => Ok(Self::InvalidLength),
            69 => Ok(Self::MandatoryIeIncorrect),
            70 => Ok(Self::InvalidForwardingPolicy),
            71 => Ok(Self::InvalidFTeidAllocationOption),
            72 => Ok(Self::NoEstablishedPfcpAssociation),
            73 => Ok(Self::RuleCreationModificationFailure),
            74 => Ok(Self::PfcpEntityInCongestion),
            75 => Ok(Self::NoResourcesAvailable),
            76 => Ok(Self::ServiceNotSupported),
            77 => Ok(Self::SystemFailure),
            78 => Ok(Self::RedirectionRequested),
            79 => Ok(Self::AllDynamicAddressesAreOccupied),
            80 => Ok(Self::UnknownPredefinedRule),
            81 => Ok(Self::UnknownApplicationId),
            82 => Ok(Self::L2tpTunnelEstablishmentFailure),
            83 => Ok(Self::L2tpSessionEstablishmentFailure),
            84 => Ok(Self::L2tpTunnelRelease),
            85 => Ok(Self::L2tpSessionRelease),
            86 => Ok(Self::PfcpSessionRestorationFailure),
            87 => Ok(Self::L2tpTunnelAuthFailure),
            88 => Ok(Self::L2tpSessionAuthFailure),
            89 => Ok(Self::L2tpLnsNotReachable),
            90 => Ok(Self::PfdContentsSyntaxError),
            91 => Ok(Self::PfdContentsSemanticsError),
            92 => Ok(Self::PfdApplicationIdUnknown),
            _ => Err(PfcpError::InvalidCause(value)),
        }
    }
}

impl PfcpCause {
    /// Decode a Cause octet off the wire without failing on unknown values.
    ///
    /// TS 29.244 §8.2.1 splits the Cause space into an acceptance range
    /// (2..=63) and a rejection range (64..=255), and declares both
    /// extendable. A future release can therefore add a value this build does
    /// not know, and a strict `try_from` would reject the entire enclosing
    /// message rather than the one IE — which is how a peer sending cause 78
    /// ("Redirection Requested", added before Rel-20 but absent here until
    /// now) made every N4 response unparseable.
    ///
    /// An unrecognised value is mapped to the generic outcome for its range so
    /// the accept/reject decision is still correct. Callers that want to report
    /// the unmapped octet should pair this with [`PfcpCause::try_from`], which
    /// still returns [`PfcpError::InvalidCause`] carrying the raw value. This
    /// crate deliberately takes no logging dependency — it is a codec.
    pub fn from_wire(value: u8) -> Self {
        match Self::try_from(value) {
            Ok(cause) => cause,
            // TS 29.244 §8.2.1: 64..=255 is the rejection range, 2..=63 the
            // acceptance range. Both are extendable.
            Err(_) if value >= 64 => Self::RequestRejected,
            Err(_) => Self::RequestAccepted,
        }
    }

    /// Get the name of the cause
    pub fn name(&self) -> &'static str {
        match self {
            Self::RequestAccepted => "Request Accepted",
            Self::RequestRejected => "Request Rejected",
            Self::SessionContextNotFound => "Session Context Not Found",
            Self::MandatoryIeMissing => "Mandatory IE Missing",
            Self::ConditionalIeMissing => "Conditional IE Missing",
            Self::InvalidLength => "Invalid Length",
            Self::MandatoryIeIncorrect => "Mandatory IE Incorrect",
            Self::InvalidForwardingPolicy => "Invalid Forwarding Policy",
            Self::InvalidFTeidAllocationOption => "Invalid F-TEID Allocation Option",
            Self::NoEstablishedPfcpAssociation => "No Established PFCP Association",
            Self::RuleCreationModificationFailure => "Rule Creation/Modification Failure",
            Self::PfcpEntityInCongestion => "PFCP Entity in Congestion",
            Self::NoResourcesAvailable => "No Resources Available",
            Self::ServiceNotSupported => "Service Not Supported",
            Self::SystemFailure => "System Failure",
            Self::RedirectionRequested => "Redirection Requested",
            Self::AllDynamicAddressesAreOccupied => "All dynamic addresses are occupied",
            Self::UnknownPredefinedRule => "Unknown Pre-defined Rule",
            Self::UnknownApplicationId => "Unknown Application ID",
            Self::L2tpTunnelEstablishmentFailure => "L2TP tunnel Establishment failure",
            Self::L2tpSessionEstablishmentFailure => "L2TP session Establishment failure",
            Self::L2tpTunnelRelease => "L2TP tunnel release",
            Self::L2tpSessionRelease => "L2TP session release",
            Self::PfcpSessionRestorationFailure => {
                "PFCP session restoration failure due to requested resource not available"
            }
            Self::L2tpTunnelAuthFailure => {
                "L2TP tunnel Establishment failure - Tunnel Auth Failure"
            }
            Self::L2tpSessionAuthFailure => {
                "L2TP Session Establishment failure - Session Auth Failure"
            }
            Self::L2tpLnsNotReachable => "L2TP tunnel Establishment failure - LNS not reachable",
            Self::PfdContentsSyntaxError => "PFD Contents Syntax Error",
            Self::PfdContentsSemanticsError => "PFD Contents Semantics Error",
            Self::PfdApplicationIdUnknown => "PFD Application Id Unknown",
        }
    }

    /// Check if cause indicates success
    ///
    /// Only value 1 is a positive acknowledgement; every other named value is
    /// in the rejection range. Note `RedirectionRequested` (78) is *not* a
    /// success — the request was not carried out, the peer is being asked to
    /// re-target a different SMF.
    pub fn is_success(&self) -> bool {
        matches!(self, Self::RequestAccepted)
    }
}

/// Source Interface values (TS 29.244 Section 8.2.2)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum SourceInterface {
    #[default]
    Access = 0,
    Core = 1,
    SgiLanN6Lan = 2,
    CpFunction = 3,
    FiveGVnInternal = 4,
}

impl TryFrom<u8> for SourceInterface {
    type Error = PfcpError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Access),
            1 => Ok(Self::Core),
            2 => Ok(Self::SgiLanN6Lan),
            3 => Ok(Self::CpFunction),
            4 => Ok(Self::FiveGVnInternal),
            _ => Err(PfcpError::InvalidInterfaceType(value)),
        }
    }
}

/// Destination Interface values (TS 29.244 Section 8.2.24)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum DestinationInterface {
    #[default]
    Access = 0,
    Core = 1,
    SgiLanN6Lan = 2,
    CpFunction = 3,
    LiFunction = 4,
    FiveGVnInternal = 5,
}

impl TryFrom<u8> for DestinationInterface {
    type Error = PfcpError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Access),
            1 => Ok(Self::Core),
            2 => Ok(Self::SgiLanN6Lan),
            3 => Ok(Self::CpFunction),
            4 => Ok(Self::LiFunction),
            5 => Ok(Self::FiveGVnInternal),
            _ => Err(PfcpError::InvalidInterfaceType(value)),
        }
    }
}

/// Node ID Type values
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum NodeIdType {
    Ipv4 = 0,
    Ipv6 = 1,
    Fqdn = 2,
}

impl TryFrom<u8> for NodeIdType {
    type Error = PfcpError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Ipv4),
            1 => Ok(Self::Ipv6),
            2 => Ok(Self::Fqdn),
            _ => Err(PfcpError::InvalidNodeIdType(value)),
        }
    }
}

/// Node ID structure
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeId {
    pub node_id_type: NodeIdType,
    pub ipv4_addr: Option<[u8; 4]>,
    pub ipv6_addr: Option<[u8; 16]>,
    pub fqdn: Option<String>,
}

impl NodeId {
    /// Create IPv4 Node ID
    pub fn new_ipv4(addr: [u8; 4]) -> Self {
        Self {
            node_id_type: NodeIdType::Ipv4,
            ipv4_addr: Some(addr),
            ipv6_addr: None,
            fqdn: None,
        }
    }

    /// Create IPv6 Node ID
    pub fn new_ipv6(addr: [u8; 16]) -> Self {
        Self {
            node_id_type: NodeIdType::Ipv6,
            ipv4_addr: None,
            ipv6_addr: Some(addr),
            fqdn: None,
        }
    }

    /// Create FQDN Node ID
    pub fn new_fqdn(fqdn: String) -> Self {
        Self {
            node_id_type: NodeIdType::Fqdn,
            ipv4_addr: None,
            ipv6_addr: None,
            fqdn: Some(fqdn),
        }
    }

    /// Encode to bytes
    pub fn encode(&self, buf: &mut BytesMut) {
        buf.put_u8(self.node_id_type as u8);
        match self.node_id_type {
            NodeIdType::Ipv4 => {
                if let Some(addr) = &self.ipv4_addr {
                    buf.put_slice(addr);
                }
            }
            NodeIdType::Ipv6 => {
                if let Some(addr) = &self.ipv6_addr {
                    buf.put_slice(addr);
                }
            }
            NodeIdType::Fqdn => {
                if let Some(fqdn) = &self.fqdn {
                    // RFC 1035 §3.1 length-prefixed labels "but excluding the
                    // trailing zero byte" (TS 29.244 §8.2.38): the IE length ends
                    // the name, so the root label is not encoded (#797).
                    for label in fqdn.split('.').filter(|l| !l.is_empty()) {
                        buf.put_u8(label.len() as u8);
                        buf.put_slice(label.as_bytes());
                    }
                }
            }
        }
    }

    /// Decode from bytes
    pub fn decode(buf: &mut Bytes) -> PfcpResult<Self> {
        if buf.remaining() < 1 {
            return Err(PfcpError::BufferTooShort {
                needed: 1,
                available: buf.remaining(),
            });
        }
        let node_id_type = NodeIdType::try_from(buf.get_u8() & 0x0F)?;

        match node_id_type {
            NodeIdType::Ipv4 => {
                if buf.remaining() < 4 {
                    return Err(PfcpError::BufferTooShort {
                        needed: 4,
                        available: buf.remaining(),
                    });
                }
                let mut addr = [0u8; 4];
                buf.copy_to_slice(&mut addr);
                Ok(Self::new_ipv4(addr))
            }
            NodeIdType::Ipv6 => {
                if buf.remaining() < 16 {
                    return Err(PfcpError::BufferTooShort {
                        needed: 16,
                        available: buf.remaining(),
                    });
                }
                let mut addr = [0u8; 16];
                buf.copy_to_slice(&mut addr);
                Ok(Self::new_ipv6(addr))
            }
            NodeIdType::Fqdn => {
                let mut fqdn = String::new();
                while buf.remaining() > 0 {
                    let len = buf.get_u8() as usize;
                    if len == 0 {
                        break;
                    }
                    if buf.remaining() < len {
                        return Err(PfcpError::BufferTooShort {
                            needed: len,
                            available: buf.remaining(),
                        });
                    }
                    if !fqdn.is_empty() {
                        fqdn.push('.');
                    }
                    let label = buf.copy_to_bytes(len);
                    fqdn.push_str(&String::from_utf8_lossy(&label));
                }
                Ok(Self::new_fqdn(fqdn))
            }
        }
    }
}

/// F-SEID (Fully Qualified SEID) structure
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FSeid {
    pub ipv4: bool,
    pub ipv6: bool,
    pub seid: u64,
    pub ipv4_addr: Option<[u8; 4]>,
    pub ipv6_addr: Option<[u8; 16]>,
}

impl FSeid {
    /// Create IPv4 F-SEID
    pub fn new_ipv4(seid: u64, addr: [u8; 4]) -> Self {
        Self {
            ipv4: true,
            ipv6: false,
            seid,
            ipv4_addr: Some(addr),
            ipv6_addr: None,
        }
    }

    /// Create IPv6 F-SEID
    pub fn new_ipv6(seid: u64, addr: [u8; 16]) -> Self {
        Self {
            ipv4: false,
            ipv6: true,
            seid,
            ipv4_addr: None,
            ipv6_addr: Some(addr),
        }
    }

    /// Encode to bytes
    ///
    /// TS 29.244 Section 8.2.37: octet 5 carries V4 in bit 2 (0x02) and V6 in
    /// bit 1 (0x01). Note this is the opposite bit order of F-TEID (8.2.3).
    pub fn encode(&self, buf: &mut BytesMut) {
        let flags = ((self.ipv4 as u8) << 1) | (self.ipv6 as u8);
        buf.put_u8(flags);
        buf.put_u64(self.seid);
        if let Some(addr) = &self.ipv4_addr {
            buf.put_slice(addr);
        }
        if let Some(addr) = &self.ipv6_addr {
            buf.put_slice(addr);
        }
    }

    /// Decode from bytes
    pub fn decode(buf: &mut Bytes) -> PfcpResult<Self> {
        if buf.remaining() < 9 {
            return Err(PfcpError::BufferTooShort {
                needed: 9,
                available: buf.remaining(),
            });
        }
        let flags = buf.get_u8();
        // TS 29.244 Section 8.2.37: V4 is bit 2, V6 is bit 1
        let ipv4 = (flags >> 1) & 0x01 != 0;
        let ipv6 = flags & 0x01 != 0;
        let seid = buf.get_u64();

        let ipv4_addr = if ipv4 {
            if buf.remaining() < 4 {
                return Err(PfcpError::BufferTooShort {
                    needed: 4,
                    available: buf.remaining(),
                });
            }
            let mut addr = [0u8; 4];
            buf.copy_to_slice(&mut addr);
            Some(addr)
        } else {
            None
        };

        let ipv6_addr = if ipv6 {
            if buf.remaining() < 16 {
                return Err(PfcpError::BufferTooShort {
                    needed: 16,
                    available: buf.remaining(),
                });
            }
            let mut addr = [0u8; 16];
            buf.copy_to_slice(&mut addr);
            Some(addr)
        } else {
            None
        };

        Ok(Self {
            ipv4,
            ipv6,
            seid,
            ipv4_addr,
            ipv6_addr,
        })
    }
}

/// F-TEID (Fully Qualified TEID) structure
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FTeid {
    pub ipv4: bool,
    pub ipv6: bool,
    pub ch: bool,   // CHOOSE bit
    pub chid: bool, // CHOOSE ID bit
    pub teid: u32,
    pub ipv4_addr: Option<[u8; 4]>,
    pub ipv6_addr: Option<[u8; 16]>,
    pub choose_id: Option<u8>,
}

impl FTeid {
    /// Create IPv4 F-TEID
    pub fn new_ipv4(teid: u32, addr: [u8; 4]) -> Self {
        Self {
            ipv4: true,
            ipv6: false,
            ch: false,
            chid: false,
            teid,
            ipv4_addr: Some(addr),
            ipv6_addr: None,
            choose_id: None,
        }
    }

    /// Create IPv6 F-TEID
    pub fn new_ipv6(teid: u32, addr: [u8; 16]) -> Self {
        Self {
            ipv4: false,
            ipv6: true,
            ch: false,
            chid: false,
            teid,
            ipv4_addr: None,
            ipv6_addr: Some(addr),
            choose_id: None,
        }
    }

    /// Create CHOOSE F-TEID (for allocation by UP function)
    pub fn new_choose(ipv4: bool, ipv6: bool, choose_id: Option<u8>) -> Self {
        Self {
            ipv4,
            ipv6,
            ch: true,
            chid: choose_id.is_some(),
            teid: 0,
            ipv4_addr: None,
            ipv6_addr: None,
            choose_id,
        }
    }

    /// Encode to bytes (TS 29.244 Section 8.2.3)
    ///
    /// When the CH (CHOOSE) flag is set, the TEID and address fields are
    /// omitted entirely; the CHOOSE ID field is present only when CHID is set.
    pub fn encode(&self, buf: &mut BytesMut) {
        let flags = ((self.chid as u8) << 3)
            | ((self.ch as u8) << 2)
            | ((self.ipv6 as u8) << 1)
            | (self.ipv4 as u8);
        buf.put_u8(flags);
        if !self.ch {
            buf.put_u32(self.teid);
            if let Some(addr) = &self.ipv4_addr {
                buf.put_slice(addr);
            }
            if let Some(addr) = &self.ipv6_addr {
                buf.put_slice(addr);
            }
        }
        if self.chid {
            buf.put_u8(self.choose_id.unwrap_or(0));
        }
    }

    /// Decode from bytes
    pub fn decode(buf: &mut Bytes) -> PfcpResult<Self> {
        if buf.remaining() < 1 {
            return Err(PfcpError::BufferTooShort {
                needed: 1,
                available: buf.remaining(),
            });
        }
        let flags = buf.get_u8();
        let ipv4 = flags & 0x01 != 0;
        let ipv6 = (flags >> 1) & 0x01 != 0;
        let ch = (flags >> 2) & 0x01 != 0;
        let chid = (flags >> 3) & 0x01 != 0;
        if chid && !ch {
            return Err(PfcpError::InvalidFormat(
                "F-TEID: CHID flag set without CH flag".to_string(),
            ));
        }
        let teid = if ch {
            // CH=1: the TEID field is not present on the wire
            0
        } else {
            if buf.remaining() < 4 {
                return Err(PfcpError::BufferTooShort {
                    needed: 4,
                    available: buf.remaining(),
                });
            }
            buf.get_u32()
        };

        let ipv4_addr = if ipv4 && !ch {
            if buf.remaining() < 4 {
                return Err(PfcpError::BufferTooShort {
                    needed: 4,
                    available: buf.remaining(),
                });
            }
            let mut addr = [0u8; 4];
            buf.copy_to_slice(&mut addr);
            Some(addr)
        } else {
            None
        };

        let ipv6_addr = if ipv6 && !ch {
            if buf.remaining() < 16 {
                return Err(PfcpError::BufferTooShort {
                    needed: 16,
                    available: buf.remaining(),
                });
            }
            let mut addr = [0u8; 16];
            buf.copy_to_slice(&mut addr);
            Some(addr)
        } else {
            None
        };

        let choose_id = if chid {
            if buf.remaining() < 1 {
                return Err(PfcpError::BufferTooShort {
                    needed: 1,
                    available: buf.remaining(),
                });
            }
            Some(buf.get_u8())
        } else {
            None
        };

        Ok(Self {
            ipv4,
            ipv6,
            ch,
            chid,
            teid,
            ipv4_addr,
            ipv6_addr,
            choose_id,
        })
    }
}

/// UE IP Address structure
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UeIpAddress {
    pub ipv4: bool,
    pub ipv6: bool,
    pub sd: bool,    // Source/Destination flag (octet 5 bit 3)
    pub ipv6d: bool, // IPv6 prefix delegation (octet 5 bit 4)
    pub chv4: bool,  // CHOOSE IPv4 (octet 5 bit 5)
    pub chv6: bool,  // CHOOSE IPv6 (octet 5 bit 6)
    pub ip6pl: bool, // IPv6 Prefix Length present (octet 5 bit 7, TS 29.244 §8.2.62)
    pub ipv4_addr: Option<[u8; 4]>,
    pub ipv6_addr: Option<[u8; 16]>,
    pub ipv6_prefix_delegation_bits: Option<u8>,
    pub ipv6_prefix_length: Option<u8>,
}

impl UeIpAddress {
    /// Create IPv4 UE IP Address
    pub fn new_ipv4(addr: [u8; 4], is_source: bool) -> Self {
        Self {
            ipv4: true,
            ipv6: false,
            sd: is_source,
            ipv6d: false,
            chv4: false,
            chv6: false,
            ip6pl: false,
            ipv4_addr: Some(addr),
            ipv6_addr: None,
            ipv6_prefix_delegation_bits: None,
            ipv6_prefix_length: None,
        }
    }

    /// Create IPv6 UE IP Address
    pub fn new_ipv6(addr: [u8; 16], is_source: bool) -> Self {
        Self {
            ipv4: false,
            ipv6: true,
            sd: is_source,
            ipv6d: false,
            chv4: false,
            chv6: false,
            ip6pl: false,
            ipv4_addr: None,
            ipv6_addr: Some(addr),
            ipv6_prefix_delegation_bits: None,
            ipv6_prefix_length: None,
        }
    }

    /// Encode to bytes
    pub fn encode(&self, buf: &mut BytesMut) {
        // TS 29.244 §8.2.62 octet 5: bit 1 = V6, bit 2 = V4 (the opposite of
        // F-TEID; same convention as F-SEID above). V6 is the LSB.
        let flags = ((self.ip6pl as u8) << 6)
            | ((self.chv6 as u8) << 5)
            | ((self.chv4 as u8) << 4)
            | ((self.ipv6d as u8) << 3)
            | ((self.sd as u8) << 2)
            | ((self.ipv4 as u8) << 1)
            | (self.ipv6 as u8);
        buf.put_u8(flags);
        if let Some(addr) = &self.ipv4_addr {
            buf.put_slice(addr);
        }
        if let Some(addr) = &self.ipv6_addr {
            buf.put_slice(addr);
        }
        if let Some(bits) = self.ipv6_prefix_delegation_bits {
            buf.put_u8(bits);
        }
        if let Some(len) = self.ipv6_prefix_length {
            buf.put_u8(len);
        }
    }

    /// Decode from bytes
    pub fn decode(buf: &mut Bytes) -> PfcpResult<Self> {
        if buf.remaining() < 1 {
            return Err(PfcpError::BufferTooShort {
                needed: 1,
                available: buf.remaining(),
            });
        }
        let flags = buf.get_u8();
        // TS 29.244 §8.2.62 octet 5: bit 1 = V6, bit 2 = V4.
        let ipv6 = flags & 0x01 != 0;
        let ipv4 = (flags >> 1) & 0x01 != 0;
        let sd = (flags >> 2) & 0x01 != 0;
        let ipv6d = (flags >> 3) & 0x01 != 0;
        let chv4 = (flags >> 4) & 0x01 != 0;
        let chv6 = (flags >> 5) & 0x01 != 0;
        // IP6PL (octet 5 bit 7, TS 29.244 §8.2.62) governs presence of the
        // trailing IPv6 Prefix Length octet.
        let ip6pl = (flags >> 6) & 0x01 != 0;

        let ipv4_addr = if ipv4 && !chv4 {
            if buf.remaining() < 4 {
                return Err(PfcpError::BufferTooShort {
                    needed: 4,
                    available: buf.remaining(),
                });
            }
            let mut addr = [0u8; 4];
            buf.copy_to_slice(&mut addr);
            Some(addr)
        } else {
            None
        };

        let ipv6_addr = if ipv6 && !chv6 {
            if buf.remaining() < 16 {
                return Err(PfcpError::BufferTooShort {
                    needed: 16,
                    available: buf.remaining(),
                });
            }
            let mut addr = [0u8; 16];
            buf.copy_to_slice(&mut addr);
            Some(addr)
        } else {
            None
        };

        // IPv6 Prefix Delegation Bits (octet r) present iff IPv6D is set
        // (TS 29.244 §8.2.62), not by a "bytes remaining" heuristic.
        let ipv6_prefix_delegation_bits = if ipv6d {
            if buf.remaining() < 1 {
                return Err(PfcpError::BufferTooShort {
                    needed: 1,
                    available: buf.remaining(),
                });
            }
            Some(buf.get_u8())
        } else {
            None
        };

        // IPv6 Prefix Length (octet s) present iff IP6PL is set (TS 29.244
        // §8.2.62), not whenever IPv6 is present.
        let ipv6_prefix_length = if ip6pl {
            if buf.remaining() < 1 {
                return Err(PfcpError::BufferTooShort {
                    needed: 1,
                    available: buf.remaining(),
                });
            }
            Some(buf.get_u8())
        } else {
            None
        };

        Ok(Self {
            ipv4,
            ipv6,
            sd,
            ipv6d,
            chv4,
            chv6,
            ip6pl,
            ipv4_addr,
            ipv6_addr,
            ipv6_prefix_delegation_bits,
            ipv6_prefix_length,
        })
    }
}

/// Apply Action flags
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ApplyAction {
    pub drop: bool,
    pub forw: bool, // Forward
    pub buff: bool, // Buffer
    pub nocp: bool, // Notify CP function
    pub dupl: bool, // Duplicate
    pub ipma: bool, // IP Multicast Accept
    pub ipmd: bool, // IP Multicast Deny
    pub dfrt: bool, // Duplicate for Redundant Transmission
    pub edrt: bool, // Eliminate Duplicate for Redundant Transmission
    pub bdpn: bool, // Buffered Downlink Packet Notification
    pub ddpn: bool, // Discarded Downlink Packet Notification
    pub fssm: bool, // Forward packets to the lower layer SSM (MBS)
    pub mbsu: bool, // Forward and replicate MBS data by unicast
}

impl ApplyAction {
    /// Create DROP action
    pub fn drop() -> Self {
        Self {
            drop: true,
            ..Default::default()
        }
    }

    /// Create FORWARD action
    pub fn forward() -> Self {
        Self {
            forw: true,
            ..Default::default()
        }
    }

    /// Create BUFFER action
    pub fn buffer() -> Self {
        Self {
            buff: true,
            ..Default::default()
        }
    }

    /// Create FSSM action: forward to the lower layer SSM (TS 29.244 §5.34.2.2)
    pub fn forward_to_ll_ssm() -> Self {
        Self {
            fssm: true,
            ..Default::default()
        }
    }

    /// Encode the flags to a packed u16 (logical layout, NOT wire order):
    /// low byte = TS 29.244 §8.2.26 octet 5 (DROP..DFRT), high byte = octet 6
    /// (EDRT/BDPN/DDPN/FSSM/MBSU). Use [`encode_ie`](Self::encode_ie) to emit on the wire.
    pub fn encode(&self) -> u16 {
        ((self.mbsu as u16) << 12)
            | ((self.fssm as u16) << 11)
            | ((self.ddpn as u16) << 10)
            | ((self.bdpn as u16) << 9)
            | ((self.edrt as u16) << 8)
            | ((self.dfrt as u16) << 7)
            | ((self.ipmd as u16) << 6)
            | ((self.ipma as u16) << 5)
            | ((self.dupl as u16) << 4)
            | ((self.nocp as u16) << 3)
            | ((self.buff as u16) << 2)
            | ((self.forw as u16) << 1)
            | (self.drop as u16)
    }

    /// Decode from bytes
    pub fn decode(value: u16) -> Self {
        Self {
            drop: value & 0x01 != 0,
            forw: (value >> 1) & 0x01 != 0,
            buff: (value >> 2) & 0x01 != 0,
            nocp: (value >> 3) & 0x01 != 0,
            dupl: (value >> 4) & 0x01 != 0,
            ipma: (value >> 5) & 0x01 != 0,
            ipmd: (value >> 6) & 0x01 != 0,
            dfrt: (value >> 7) & 0x01 != 0,
            edrt: (value >> 8) & 0x01 != 0,
            bdpn: (value >> 9) & 0x01 != 0,
            ddpn: (value >> 10) & 0x01 != 0,
            fssm: (value >> 11) & 0x01 != 0,
            mbsu: (value >> 12) & 0x01 != 0,
        }
    }

    /// Encode as a complete Apply Action IE (type + length + payload) with the
    /// correct TS 29.244 §8.2.26 wire octet order: octet 5 (DROP..DFRT) is
    /// transmitted first, then octet 6 (EDRT/BDPN/DDPN).
    pub fn encode_ie(&self, buf: &mut BytesMut) {
        use crate::ie::{encode_bytes_ie, IeType};
        let v = self.encode();
        encode_bytes_ie(
            buf,
            IeType::ApplyAction,
            &[(v & 0xFF) as u8, (v >> 8) as u8],
        );
    }

    /// Decode the Apply Action IE payload from its wire octets (octet 5 first,
    /// then octet 6), inverse of [`encode_ie`](Self::encode_ie).
    pub fn decode_ie(data: &[u8]) -> Self {
        let octet5 = data.first().copied().unwrap_or(0);
        let octet6 = data.get(1).copied().unwrap_or(0);
        Self::decode((octet5 as u16) | ((octet6 as u16) << 8))
    }
}

/// Outer Header Removal description
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum OuterHeaderRemovalDescription {
    #[default]
    GtpUUdpIpv4 = 0,
    GtpUUdpIpv6 = 1,
    UdpIpv4 = 2,
    UdpIpv6 = 3,
    Ipv4 = 4,
    Ipv6 = 5,
    GtpUUdpIp = 6,
    VlanSTag = 7,
    STagAndCTag = 8,
}

/// Outer Header Removal structure
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OuterHeaderRemoval {
    pub description: OuterHeaderRemovalDescription,
    pub pdu_session_container: bool,
}

impl OuterHeaderRemoval {
    pub fn new(description: OuterHeaderRemovalDescription) -> Self {
        Self {
            description,
            pdu_session_container: false,
        }
    }

    pub fn encode(&self, buf: &mut BytesMut) {
        buf.put_u8(self.description as u8);
        if self.pdu_session_container {
            buf.put_u8(0x01);
        }
    }

    pub fn decode(buf: &mut Bytes) -> PfcpResult<Self> {
        if buf.remaining() < 1 {
            return Err(PfcpError::BufferTooShort {
                needed: 1,
                available: buf.remaining(),
            });
        }
        let desc = buf.get_u8();
        let pdu_session_container = if buf.remaining() > 0 {
            buf.get_u8() & 0x01 != 0
        } else {
            false
        };
        Ok(Self {
            description: match desc {
                0 => OuterHeaderRemovalDescription::GtpUUdpIpv4,
                1 => OuterHeaderRemovalDescription::GtpUUdpIpv6,
                2 => OuterHeaderRemovalDescription::UdpIpv4,
                3 => OuterHeaderRemovalDescription::UdpIpv6,
                4 => OuterHeaderRemovalDescription::Ipv4,
                5 => OuterHeaderRemovalDescription::Ipv6,
                6 => OuterHeaderRemovalDescription::GtpUUdpIp,
                7 => OuterHeaderRemovalDescription::VlanSTag,
                8 => OuterHeaderRemovalDescription::STagAndCTag,
                _ => OuterHeaderRemovalDescription::GtpUUdpIpv4,
            },
            pdu_session_container,
        })
    }
}

/// Outer Header Creation description
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OuterHeaderCreationDescription {
    pub gtpu_udp_ipv4: bool,
    pub gtpu_udp_ipv6: bool,
    pub udp_ipv4: bool,
    pub udp_ipv6: bool,
    pub ipv4: bool,
    pub ipv6: bool,
    pub c_tag: bool,
    pub s_tag: bool,
    pub n19: bool,
    pub n6: bool,
    /// "Low Layer SSM and C-TEID" (MBS): the UP function fills in the address and
    /// the TEID it allocated itself.
    pub low_layer_ssm: bool,
}

/// Outer Header Creation structure
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OuterHeaderCreation {
    pub description: OuterHeaderCreationDescription,
    pub teid: Option<u32>,
    pub ipv4_addr: Option<[u8; 4]>,
    pub ipv6_addr: Option<[u8; 16]>,
    pub port_number: Option<u16>,
    pub c_tag: Option<[u8; 3]>,
    pub s_tag: Option<[u8; 3]>,
}

impl OuterHeaderCreation {
    /// Create GTP-U/UDP/IPv4 outer header
    pub fn new_gtpu_ipv4(teid: u32, addr: [u8; 4]) -> Self {
        Self {
            description: OuterHeaderCreationDescription {
                gtpu_udp_ipv4: true,
                ..Default::default()
            },
            teid: Some(teid),
            ipv4_addr: Some(addr),
            ..Default::default()
        }
    }

    /// Send by the low layer SSM and C-TEID the UP function allocated (MBS).
    pub fn new_low_layer_ssm() -> Self {
        Self {
            description: OuterHeaderCreationDescription {
                low_layer_ssm: true,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    /// Create GTP-U/UDP/IPv6 outer header
    pub fn new_gtpu_ipv6(teid: u32, addr: [u8; 16]) -> Self {
        Self {
            description: OuterHeaderCreationDescription {
                gtpu_udp_ipv6: true,
                ..Default::default()
            },
            teid: Some(teid),
            ipv6_addr: Some(addr),
            ..Default::default()
        }
    }

    /// Encode to bytes
    pub fn encode(&self, buf: &mut BytesMut) {
        // TS 29.244 Table 8.2.56-1: octet 5 (transmitted first = high byte of
        // the big-endian u16) carries GTP-U/UDP/IPv4 in bit 1 (u16 bit 8) up to
        // S-TAG in bit 8 (u16 bit 15); octet 6 (low byte) carries N19 (bit 1),
        // N6 (bit 2) and Low Layer SSM and C-TEID (bit 3). GTP-U/UDP/IPv4 must therefore encode to 0x0100.
        let desc = ((self.description.gtpu_udp_ipv4 as u16) << 8)
            | ((self.description.gtpu_udp_ipv6 as u16) << 9)
            | ((self.description.udp_ipv4 as u16) << 10)
            | ((self.description.udp_ipv6 as u16) << 11)
            | ((self.description.ipv4 as u16) << 12)
            | ((self.description.ipv6 as u16) << 13)
            | ((self.description.c_tag as u16) << 14)
            | ((self.description.s_tag as u16) << 15)
            | (self.description.n19 as u16)
            | ((self.description.n6 as u16) << 1)
            | ((self.description.low_layer_ssm as u16) << 2);
        buf.put_u16(desc);
        if let Some(teid) = self.teid {
            buf.put_u32(teid);
        }
        if let Some(addr) = &self.ipv4_addr {
            buf.put_slice(addr);
        }
        if let Some(addr) = &self.ipv6_addr {
            buf.put_slice(addr);
        }
        if let Some(port) = self.port_number {
            buf.put_u16(port);
        }
        if let Some(tag) = &self.c_tag {
            buf.put_slice(tag);
        }
        if let Some(tag) = &self.s_tag {
            buf.put_slice(tag);
        }
    }

    /// Decode from bytes
    pub fn decode(buf: &mut Bytes) -> PfcpResult<Self> {
        if buf.remaining() < 2 {
            return Err(PfcpError::BufferTooShort {
                needed: 2,
                available: buf.remaining(),
            });
        }
        let desc_val = buf.get_u16();
        // TS 29.244 Table 8.2.56-1 (see encode): octet-5 flags in the high byte,
        // N19/N6 in the low byte.
        let description = OuterHeaderCreationDescription {
            gtpu_udp_ipv4: (desc_val >> 8) & 0x01 != 0,
            gtpu_udp_ipv6: (desc_val >> 9) & 0x01 != 0,
            udp_ipv4: (desc_val >> 10) & 0x01 != 0,
            udp_ipv6: (desc_val >> 11) & 0x01 != 0,
            ipv4: (desc_val >> 12) & 0x01 != 0,
            ipv6: (desc_val >> 13) & 0x01 != 0,
            c_tag: (desc_val >> 14) & 0x01 != 0,
            s_tag: (desc_val >> 15) & 0x01 != 0,
            n19: desc_val & 0x01 != 0,
            n6: (desc_val >> 1) & 0x01 != 0,
            low_layer_ssm: (desc_val >> 2) & 0x01 != 0,
        };

        let teid = if description.gtpu_udp_ipv4 || description.gtpu_udp_ipv6 {
            if buf.remaining() < 4 {
                return Err(PfcpError::BufferTooShort {
                    needed: 4,
                    available: buf.remaining(),
                });
            }
            Some(buf.get_u32())
        } else {
            None
        };

        let ipv4_addr = if description.gtpu_udp_ipv4 || description.udp_ipv4 || description.ipv4 {
            if buf.remaining() < 4 {
                return Err(PfcpError::BufferTooShort {
                    needed: 4,
                    available: buf.remaining(),
                });
            }
            let mut addr = [0u8; 4];
            buf.copy_to_slice(&mut addr);
            Some(addr)
        } else {
            None
        };

        let ipv6_addr = if description.gtpu_udp_ipv6 || description.udp_ipv6 || description.ipv6 {
            if buf.remaining() < 16 {
                return Err(PfcpError::BufferTooShort {
                    needed: 16,
                    available: buf.remaining(),
                });
            }
            let mut addr = [0u8; 16];
            buf.copy_to_slice(&mut addr);
            Some(addr)
        } else {
            None
        };

        let port_number = if description.udp_ipv4 || description.udp_ipv6 {
            if buf.remaining() < 2 {
                return Err(PfcpError::BufferTooShort {
                    needed: 2,
                    available: buf.remaining(),
                });
            }
            Some(buf.get_u16())
        } else {
            None
        };

        let c_tag = if description.c_tag && buf.remaining() >= 3 {
            let mut tag = [0u8; 3];
            buf.copy_to_slice(&mut tag);
            Some(tag)
        } else {
            None
        };

        let s_tag = if description.s_tag && buf.remaining() >= 3 {
            let mut tag = [0u8; 3];
            buf.copy_to_slice(&mut tag);
            Some(tag)
        } else {
            None
        };

        Ok(Self {
            description,
            teid,
            ipv4_addr,
            ipv6_addr,
            port_number,
            c_tag,
            s_tag,
        })
    }
}

/// Gate Status
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GateStatus {
    pub ul_gate: bool, // true = open, false = closed
    pub dl_gate: bool, // true = open, false = closed
}

impl GateStatus {
    pub fn both_open() -> Self {
        Self {
            ul_gate: true,
            dl_gate: true,
        }
    }

    pub fn both_closed() -> Self {
        Self {
            ul_gate: false,
            dl_gate: false,
        }
    }

    pub fn encode(&self) -> u8 {
        let ul = if self.ul_gate { 0 } else { 1 };
        let dl = if self.dl_gate { 0 } else { 1 };
        (ul << 2) | dl
    }

    pub fn decode(value: u8) -> Self {
        Self {
            ul_gate: (value >> 2) & 0x03 == 0,
            dl_gate: value & 0x03 == 0,
        }
    }
}

/// Bitrate structure (MBR/GBR)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Bitrate {
    pub uplink: u64,   // bits per second
    pub downlink: u64, // bits per second
}

impl Bitrate {
    pub fn new(uplink: u64, downlink: u64) -> Self {
        Self { uplink, downlink }
    }

    /// Encode to bytes (10 bytes: 5 for uplink, 5 for downlink in kbps)
    pub fn encode(&self, buf: &mut BytesMut) {
        // Convert bps to kbps, rounding up
        let ul_kbps = (self.uplink / 1000)
            + if !self.uplink.is_multiple_of(1000) {
                1
            } else {
                0
            };
        let dl_kbps = (self.downlink / 1000)
            + if !self.downlink.is_multiple_of(1000) {
                1
            } else {
                0
            };

        // Write as 5-byte big-endian values
        buf.put_u8((ul_kbps >> 32) as u8);
        buf.put_u32(ul_kbps as u32);
        buf.put_u8((dl_kbps >> 32) as u8);
        buf.put_u32(dl_kbps as u32);
    }

    /// Decode from bytes
    pub fn decode(buf: &mut Bytes) -> PfcpResult<Self> {
        if buf.remaining() < PFCP_BITRATE_LEN {
            return Err(PfcpError::BufferTooShort {
                needed: PFCP_BITRATE_LEN,
                available: buf.remaining(),
            });
        }
        let ul_high = buf.get_u8() as u64;
        let ul_low = buf.get_u32() as u64;
        let ul_kbps = (ul_high << 32) | ul_low;

        let dl_high = buf.get_u8() as u64;
        let dl_low = buf.get_u32() as u64;
        let dl_kbps = (dl_high << 32) | dl_low;

        Ok(Self {
            uplink: ul_kbps * 1000,
            downlink: dl_kbps * 1000,
        })
    }
}

/// Volume Threshold/Quota structure
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VolumeThreshold {
    pub tovol: bool, // Total Volume present
    pub ulvol: bool, // Uplink Volume present
    pub dlvol: bool, // Downlink Volume present
    pub total_volume: u64,
    pub uplink_volume: u64,
    pub downlink_volume: u64,
}

impl VolumeThreshold {
    pub fn new_total(volume: u64) -> Self {
        Self {
            tovol: true,
            total_volume: volume,
            ..Default::default()
        }
    }

    pub fn encode(&self, buf: &mut BytesMut) {
        let flags = ((self.dlvol as u8) << 2) | ((self.ulvol as u8) << 1) | (self.tovol as u8);
        buf.put_u8(flags);
        if self.tovol {
            buf.put_u64(self.total_volume);
        }
        if self.ulvol {
            buf.put_u64(self.uplink_volume);
        }
        if self.dlvol {
            buf.put_u64(self.downlink_volume);
        }
    }

    pub fn decode(buf: &mut Bytes) -> PfcpResult<Self> {
        if buf.remaining() < 1 {
            return Err(PfcpError::BufferTooShort {
                needed: 1,
                available: buf.remaining(),
            });
        }
        let flags = buf.get_u8();
        let tovol = flags & 0x01 != 0;
        let ulvol = (flags >> 1) & 0x01 != 0;
        let dlvol = (flags >> 2) & 0x01 != 0;

        let total_volume = if tovol {
            if buf.remaining() < 8 {
                return Err(PfcpError::BufferTooShort {
                    needed: 8,
                    available: buf.remaining(),
                });
            }
            buf.get_u64()
        } else {
            0
        };

        let uplink_volume = if ulvol {
            if buf.remaining() < 8 {
                return Err(PfcpError::BufferTooShort {
                    needed: 8,
                    available: buf.remaining(),
                });
            }
            buf.get_u64()
        } else {
            0
        };

        let downlink_volume = if dlvol {
            if buf.remaining() < 8 {
                return Err(PfcpError::BufferTooShort {
                    needed: 8,
                    available: buf.remaining(),
                });
            }
            buf.get_u64()
        } else {
            0
        };

        Ok(Self {
            tovol,
            ulvol,
            dlvol,
            total_volume,
            uplink_volume,
            downlink_volume,
        })
    }
}

/// Volume Measurement structure
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VolumeMeasurement {
    pub tovol: bool,
    pub ulvol: bool,
    pub dlvol: bool,
    pub tonop: bool, // Total Number of Packets
    pub ulnop: bool, // Uplink Number of Packets
    pub dlnop: bool, // Downlink Number of Packets
    pub total_volume: u64,
    pub uplink_volume: u64,
    pub downlink_volume: u64,
    pub total_n_packets: u64,
    pub uplink_n_packets: u64,
    pub downlink_n_packets: u64,
}

impl VolumeMeasurement {
    pub fn encode(&self, buf: &mut BytesMut) {
        let flags = ((self.dlnop as u8) << 5)
            | ((self.ulnop as u8) << 4)
            | ((self.tonop as u8) << 3)
            | ((self.dlvol as u8) << 2)
            | ((self.ulvol as u8) << 1)
            | (self.tovol as u8);
        buf.put_u8(flags);
        if self.tovol {
            buf.put_u64(self.total_volume);
        }
        if self.ulvol {
            buf.put_u64(self.uplink_volume);
        }
        if self.dlvol {
            buf.put_u64(self.downlink_volume);
        }
        if self.tonop {
            buf.put_u64(self.total_n_packets);
        }
        if self.ulnop {
            buf.put_u64(self.uplink_n_packets);
        }
        if self.dlnop {
            buf.put_u64(self.downlink_n_packets);
        }
    }

    pub fn decode(buf: &mut Bytes) -> PfcpResult<Self> {
        if buf.remaining() < 1 {
            return Err(PfcpError::BufferTooShort {
                needed: 1,
                available: buf.remaining(),
            });
        }
        let flags = buf.get_u8();
        let mut result = Self {
            tovol: flags & 0x01 != 0,
            ulvol: (flags >> 1) & 0x01 != 0,
            dlvol: (flags >> 2) & 0x01 != 0,
            tonop: (flags >> 3) & 0x01 != 0,
            ulnop: (flags >> 4) & 0x01 != 0,
            dlnop: (flags >> 5) & 0x01 != 0,
            ..Default::default()
        };
        let get_field = |buf: &mut Bytes| -> PfcpResult<u64> {
            if buf.remaining() < 8 {
                return Err(PfcpError::BufferTooShort {
                    needed: 8,
                    available: buf.remaining(),
                });
            }
            Ok(buf.get_u64())
        };
        if result.tovol {
            result.total_volume = get_field(buf)?;
        }
        if result.ulvol {
            result.uplink_volume = get_field(buf)?;
        }
        if result.dlvol {
            result.downlink_volume = get_field(buf)?;
        }
        if result.tonop {
            result.total_n_packets = get_field(buf)?;
        }
        if result.ulnop {
            result.uplink_n_packets = get_field(buf)?;
        }
        if result.dlnop {
            result.downlink_n_packets = get_field(buf)?;
        }
        Ok(result)
    }
}

/// Reporting Triggers
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReportingTriggers {
    pub perio: bool, // Periodic Reporting
    pub volth: bool, // Volume Threshold
    pub timth: bool, // Time Threshold
    pub quhti: bool, // Quota Holding Time
    pub start: bool, // Start of Traffic
    pub stopt: bool, // Stop of Traffic
    pub droth: bool, // Dropped DL Traffic Threshold
    pub liusa: bool, // Linked Usage Reporting
    pub volqu: bool, // Volume Quota
    pub timqu: bool, // Time Quota
    pub envcl: bool, // Envelope Closure
    pub macar: bool, // MAC Addresses Reporting
    pub eveth: bool, // Event Threshold
    pub evequ: bool, // Event Quota
    pub ipmjl: bool, // IP Multicast Join/Leave
    pub quvti: bool, // Quota Validity Time
    pub reemr: bool, // REport the End Marker Reception
    pub upint: bool, // User Plane Inactivity Timer
}

impl ReportingTriggers {
    /// Encode to the 3-octet bitmask of TS 29.244 Section 8.2.19 (Rel-16)
    ///
    /// Octet 5: LIUSA DROTH STOPT START QUHTI TIMTH VOLTH PERIO
    /// Octet 6: QUVTI IPMJL EVEQU EVETH MACAR ENVCL TIMQU VOLQU
    /// Octet 7: spare(6) UPINT REEMR
    pub fn encode(&self) -> [u8; 3] {
        let b0 = ((self.liusa as u8) << 7)
            | ((self.droth as u8) << 6)
            | ((self.stopt as u8) << 5)
            | ((self.start as u8) << 4)
            | ((self.quhti as u8) << 3)
            | ((self.timth as u8) << 2)
            | ((self.volth as u8) << 1)
            | (self.perio as u8);
        let b1 = ((self.quvti as u8) << 7)
            | ((self.ipmjl as u8) << 6)
            | ((self.evequ as u8) << 5)
            | ((self.eveth as u8) << 4)
            | ((self.macar as u8) << 3)
            | ((self.envcl as u8) << 2)
            | ((self.timqu as u8) << 1)
            | (self.volqu as u8);
        let b2 = ((self.upint as u8) << 1) | (self.reemr as u8);
        [b0, b1, b2]
    }

    /// Decode from the wire bitmask (2 octets for Rel-15 peers, 3 for Rel-16+)
    pub fn decode(data: &[u8]) -> PfcpResult<Self> {
        if data.len() < 2 {
            return Err(PfcpError::BufferTooShort {
                needed: 2,
                available: data.len(),
            });
        }
        let b0 = data[0];
        let b1 = data[1];
        let b2 = if data.len() >= 3 { data[2] } else { 0 };
        Ok(Self {
            perio: b0 & 0x01 != 0,
            volth: (b0 >> 1) & 0x01 != 0,
            timth: (b0 >> 2) & 0x01 != 0,
            quhti: (b0 >> 3) & 0x01 != 0,
            start: (b0 >> 4) & 0x01 != 0,
            stopt: (b0 >> 5) & 0x01 != 0,
            droth: (b0 >> 6) & 0x01 != 0,
            liusa: (b0 >> 7) & 0x01 != 0,
            volqu: b1 & 0x01 != 0,
            timqu: (b1 >> 1) & 0x01 != 0,
            envcl: (b1 >> 2) & 0x01 != 0,
            macar: (b1 >> 3) & 0x01 != 0,
            eveth: (b1 >> 4) & 0x01 != 0,
            evequ: (b1 >> 5) & 0x01 != 0,
            ipmjl: (b1 >> 6) & 0x01 != 0,
            quvti: (b1 >> 7) & 0x01 != 0,
            reemr: b2 & 0x01 != 0,
            upint: (b2 >> 1) & 0x01 != 0,
        })
    }
}

/// Report Type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReportType {
    pub dldr: bool, // Downlink Data Report
    pub usar: bool, // Usage Report
    pub erir: bool, // Error Indication Report
    pub upir: bool, // User Plane Inactivity Report
    pub tmir: bool, // TSC Management Information Report
    pub sesr: bool, // Session Report
    pub uisr: bool, // UE IP address usage Information Report
}

impl ReportType {
    pub fn encode(&self) -> u8 {
        ((self.uisr as u8) << 6)
            | ((self.sesr as u8) << 5)
            | ((self.tmir as u8) << 4)
            | ((self.upir as u8) << 3)
            | ((self.erir as u8) << 2)
            | ((self.usar as u8) << 1)
            | (self.dldr as u8)
    }

    pub fn decode(val: u8) -> Self {
        Self {
            dldr: val & 0x01 != 0,
            usar: (val >> 1) & 0x01 != 0,
            erir: (val >> 2) & 0x01 != 0,
            upir: (val >> 3) & 0x01 != 0,
            tmir: (val >> 4) & 0x01 != 0,
            sesr: (val >> 5) & 0x01 != 0,
            uisr: (val >> 6) & 0x01 != 0,
        }
    }
}

/// UP Function Features
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UpFunctionFeatures {
    pub bucp: bool,     // Downlink Data Buffering in CP function
    pub ddnd: bool,     // Buffered Downlink Data Notification Delay
    pub dlbd: bool,     // DL Buffering Duration
    pub trst: bool,     // Traffic Steering
    pub ftup: bool,     // F-TEID allocation/release in the UP function
    pub pfdm: bool,     // PFD Management procedure
    pub heeu: bool,     // Header Enrichment of Uplink traffic
    pub treu: bool,     // Traffic Redirection Enforcement in the UP function
    pub empu: bool,     // Sending End Marker packets supported by UP function
    pub pdiu: bool,     // Support of PDI optimised signalling
    pub udbc: bool,     // Support of UL/DL Buffering Control
    pub quoac: bool,    // Support of Quota Action
    pub trace: bool,    // Support of Trace
    pub frrt: bool,     // Support of Framed Routing
    pub pfde: bool,     // Support of PFD for Ethernet
    pub epfar: bool,    // Support of Extended PDR for Ethernet
    pub dpdra: bool,    // Support of Deferred PDR Activation
    pub adpdp: bool,    // Support of Activation and Deactivation of Pre-defined PDRs
    pub ueip: bool,     // Support of UE IP address allocation
    pub sset: bool,     // Support of PFCP sessions successively controlled by different SMFs
    pub mnop: bool,     // Support of Measurement of Number of Packets
    pub mte: bool,      // Support of Measurement of Time
    pub bundl: bool,    // Support of PFCP Session Bundling
    pub gcom: bool,     // Support of 5G VN Group Communication
    pub mpas: bool,     // Support of Multiple PFCP Associations
    pub rttl: bool,     // Support of Redundant Transmission at Transport Layer
    pub vtime: bool,    // Support of quota validity time
    pub norp: bool,     // Support of Number of Reports
    pub iptv: bool,     // Support of IPTV
    pub ip6pl: bool,    // Support of IPv6 prefix length
    pub tscu: bool,     // Support of Time Sensitive Communication
    pub mptcp: bool,    // Support of MPTCP Proxy functionality
    pub atsss_ll: bool, // Support of ATSSS-LL steering functionality
    pub qfqm: bool,     // Support of per QoS flow per UE QoS monitoring
    pub gpqm: bool,     // Support of per GTP-U Path QoS monitoring
    pub mt_edt: bool,   // Support of MT-EDT
    pub ciot: bool,     // Support of CIoT
    pub ethar: bool,    // Support of Ethernet Address Reporting
    pub ddds: bool,     // Support of Downlink Data Delivery Status
    pub rds: bool,      // Support of Reliable Data Service
    pub rttwp: bool,    // Support of RTT measurement without PMF
    pub quasf: bool,    // Support of Quota Action to apply when SMF is restored
    pub nspoc: bool,    // Support of Notify Start of Pause of Charging
    pub l2tp: bool,     // Support of L2TP
    pub upber: bool,    // Support of UP function sending of Buffer Error Report
    pub resps: bool,    // Support of Restoration of PFCP Session association
    pub iprep: bool,    // Support of IP Address and Port number Replacement
    pub dnsts: bool,    // Support of DNS Server Address Reporting
    pub drqos: bool,    // Support of Direct Reporting of QoS monitoring events
    pub mbsn4: bool,    // Support of MBS N4
    pub psuprm: bool,   // Support of Per Slice UP Resource Management
    pub eppi: bool,     // Support of Enhanced PDI for Paging Policy Indication
    pub dbdm: bool,     // DL Buffering Duration in a Session Modification Request (octet 12 bit 2)
    pub qmdrm: bool,    // Support of QoS monitoring for data rate (octet 13 bit 3)
    pub un6dm: bool,    // Support of N6 Delay Measurement (octet 14 bit 2)
}

impl UpFunctionFeatures {
    /// Number of feature octets emitted on the wire by default (octets 5-12 of
    /// the IE). This is what every peer in this tree has always sent.
    pub const ENCODED_LEN: usize = 8;

    /// Feature octets emitted when a bit in IE octets 13-14 (Additional
    /// Supported-Features 4: QMDRM, UN6DM) is set. Never sent otherwise, so a
    /// UP function that does not configure those features keeps the 8-octet
    /// wire format older CP functions were tested against (#1386).
    pub const EXTENDED_LEN: usize = 10;

    /// Number of value octets [`Self::encode`] emits: [`Self::ENCODED_LEN`]
    /// unless an octet-13/14 bit is set, then [`Self::EXTENDED_LEN`].
    pub fn encoded_len(&self) -> usize {
        if self.qmdrm || self.un6dm {
            Self::EXTENDED_LEN
        } else {
            Self::ENCODED_LEN
        }
    }

    /// Encode the bitmask at its minimal length (TS 29.244 Section 8.2.25):
    /// 8 octets, growing to 10 only when a bit in IE octets 13-14 is set.
    ///
    /// Octet 5:  TREU HEEU PFDM FTUP TRST DLBD DDND BUCP
    /// Octet 6:  EPFAR PFDE FRRT TRACE QUOAC UDBC PDIU EMPU
    /// Octet 7:  GCOM BUNDL MTE MNOP SSET UEIP ADPDP DPDRA
    /// Octet 8:  MPTCP TSCU IP6PL IPTV NORP VTIME RTTL MPAS
    /// Octet 9:  RDS DDDS ETHAR CIOT MT-EDT GPQM QFQM ATSSS-LL
    /// Octet 10: DNSTS IPREP RESPS UPBER L2TP NSPOC QUASF RTTWP
    /// Octet 11: spare(4) EPPI PSUPRM MBSN4 DRQOS
    /// Octet 12: spare(6) DBDM spare(1)
    /// Octet 13: spare(5) QMDRM spare(2)      (only when QMDRM or UN6DM is set)
    /// Octet 14: spare(6) UN6DM spare(1)      (only when QMDRM or UN6DM is set)
    pub fn encode(&self, buf: &mut BytesMut) {
        let b0 = ((self.treu as u8) << 7)
            | ((self.heeu as u8) << 6)
            | ((self.pfdm as u8) << 5)
            | ((self.ftup as u8) << 4)
            | ((self.trst as u8) << 3)
            | ((self.dlbd as u8) << 2)
            | ((self.ddnd as u8) << 1)
            | (self.bucp as u8);
        let b1 = ((self.epfar as u8) << 7)
            | ((self.pfde as u8) << 6)
            | ((self.frrt as u8) << 5)
            | ((self.trace as u8) << 4)
            | ((self.quoac as u8) << 3)
            | ((self.udbc as u8) << 2)
            | ((self.pdiu as u8) << 1)
            | (self.empu as u8);
        let b2 = ((self.gcom as u8) << 7)
            | ((self.bundl as u8) << 6)
            | ((self.mte as u8) << 5)
            | ((self.mnop as u8) << 4)
            | ((self.sset as u8) << 3)
            | ((self.ueip as u8) << 2)
            | ((self.adpdp as u8) << 1)
            | (self.dpdra as u8);
        let b3 = ((self.mptcp as u8) << 7)
            | ((self.tscu as u8) << 6)
            | ((self.ip6pl as u8) << 5)
            | ((self.iptv as u8) << 4)
            | ((self.norp as u8) << 3)
            | ((self.vtime as u8) << 2)
            | ((self.rttl as u8) << 1)
            | (self.mpas as u8);
        let b4 = ((self.rds as u8) << 7)
            | ((self.ddds as u8) << 6)
            | ((self.ethar as u8) << 5)
            | ((self.ciot as u8) << 4)
            | ((self.mt_edt as u8) << 3)
            | ((self.gpqm as u8) << 2)
            | ((self.qfqm as u8) << 1)
            | (self.atsss_ll as u8);
        let b5 = ((self.dnsts as u8) << 7)
            | ((self.iprep as u8) << 6)
            | ((self.resps as u8) << 5)
            | ((self.upber as u8) << 4)
            | ((self.l2tp as u8) << 3)
            | ((self.nspoc as u8) << 2)
            | ((self.quasf as u8) << 1)
            | (self.rttwp as u8);
        let b6 = ((self.eppi as u8) << 3)
            | ((self.psuprm as u8) << 2)
            | ((self.mbsn4 as u8) << 1)
            | (self.drqos as u8);
        let b7 = (self.dbdm as u8) << 1;
        buf.put_slice(&[b0, b1, b2, b3, b4, b5, b6, b7]);
        if self.encoded_len() == Self::EXTENDED_LEN {
            let b8 = (self.qmdrm as u8) << 2;
            let b9 = (self.un6dm as u8) << 1;
            buf.put_slice(&[b8, b9]);
        }
    }

    /// Decode from bytes
    ///
    /// Any length is accepted: the IE is extendable (TS 29.244 Table 8.1.2-1), so
    /// a peer of an earlier release sends fewer octets. A feature whose octet is
    /// not there is not supported. Any octet beyond 14 (up to octet 16 in Rel-20,
    /// or later ones a newer peer sends) is left unread, and spare or unmodelled
    /// bits are ignored, as §8.2.25 requires of the receiver.
    pub fn decode(buf: &mut Bytes) -> PfcpResult<Self> {
        let mut next = || {
            if buf.remaining() >= 1 {
                buf.get_u8()
            } else {
                0
            }
        };
        let [b0, b1, b2, b3, b4, b5, b6, b7] = std::array::from_fn(|_| next());
        let b8 = next();
        let b9 = next();

        Ok(Self {
            bucp: b0 & 0x01 != 0,
            ddnd: (b0 >> 1) & 0x01 != 0,
            dlbd: (b0 >> 2) & 0x01 != 0,
            trst: (b0 >> 3) & 0x01 != 0,
            ftup: (b0 >> 4) & 0x01 != 0,
            pfdm: (b0 >> 5) & 0x01 != 0,
            heeu: (b0 >> 6) & 0x01 != 0,
            treu: (b0 >> 7) & 0x01 != 0,
            empu: b1 & 0x01 != 0,
            pdiu: (b1 >> 1) & 0x01 != 0,
            udbc: (b1 >> 2) & 0x01 != 0,
            quoac: (b1 >> 3) & 0x01 != 0,
            trace: (b1 >> 4) & 0x01 != 0,
            frrt: (b1 >> 5) & 0x01 != 0,
            pfde: (b1 >> 6) & 0x01 != 0,
            epfar: (b1 >> 7) & 0x01 != 0,
            dpdra: b2 & 0x01 != 0,
            adpdp: (b2 >> 1) & 0x01 != 0,
            ueip: (b2 >> 2) & 0x01 != 0,
            sset: (b2 >> 3) & 0x01 != 0,
            mnop: (b2 >> 4) & 0x01 != 0,
            mte: (b2 >> 5) & 0x01 != 0,
            bundl: (b2 >> 6) & 0x01 != 0,
            gcom: (b2 >> 7) & 0x01 != 0,
            mpas: b3 & 0x01 != 0,
            rttl: (b3 >> 1) & 0x01 != 0,
            vtime: (b3 >> 2) & 0x01 != 0,
            norp: (b3 >> 3) & 0x01 != 0,
            iptv: (b3 >> 4) & 0x01 != 0,
            ip6pl: (b3 >> 5) & 0x01 != 0,
            tscu: (b3 >> 6) & 0x01 != 0,
            mptcp: (b3 >> 7) & 0x01 != 0,
            atsss_ll: b4 & 0x01 != 0,
            qfqm: (b4 >> 1) & 0x01 != 0,
            gpqm: (b4 >> 2) & 0x01 != 0,
            mt_edt: (b4 >> 3) & 0x01 != 0,
            ciot: (b4 >> 4) & 0x01 != 0,
            ethar: (b4 >> 5) & 0x01 != 0,
            ddds: (b4 >> 6) & 0x01 != 0,
            rds: (b4 >> 7) & 0x01 != 0,
            rttwp: b5 & 0x01 != 0,
            quasf: (b5 >> 1) & 0x01 != 0,
            nspoc: (b5 >> 2) & 0x01 != 0,
            l2tp: (b5 >> 3) & 0x01 != 0,
            upber: (b5 >> 4) & 0x01 != 0,
            resps: (b5 >> 5) & 0x01 != 0,
            iprep: (b5 >> 6) & 0x01 != 0,
            dnsts: (b5 >> 7) & 0x01 != 0,
            drqos: b6 & 0x01 != 0,
            mbsn4: (b6 >> 1) & 0x01 != 0,
            psuprm: (b6 >> 2) & 0x01 != 0,
            eppi: (b6 >> 3) & 0x01 != 0,
            dbdm: (b7 >> 1) & 0x01 != 0,
            qmdrm: (b8 >> 2) & 0x01 != 0,
            un6dm: (b9 >> 1) & 0x01 != 0,
        })
    }
}

/// CP Function Features
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CpFunctionFeatures {
    pub load: bool,  // Load Control
    pub ovrl: bool,  // Overload Control
    pub epfar: bool, // Extended PDR for Ethernet
    pub sset: bool,  // PFCP sessions successively controlled by different SMFs
    pub bundl: bool, // PFCP Session Bundling
    pub mpas: bool,  // Multiple PFCP Associations
    pub ardr: bool,  // Additional Redundant Transmission
    pub uiaur: bool, // UE IP Address Usage Reporting
    pub psucc: bool, // PFCP Session Update Continuation
}

impl CpFunctionFeatures {
    /// Encode the 2-octet bitmask (TS 29.244 Section 8.2.58)
    ///
    /// Octet 5: UIAUR ARDR MPAS BUNDL SSET EPFAR OVRL LOAD
    /// Octet 6: spare(7) PSUCC
    pub fn encode(&self, buf: &mut BytesMut) {
        let b0 = ((self.uiaur as u8) << 7)
            | ((self.ardr as u8) << 6)
            | ((self.mpas as u8) << 5)
            | ((self.bundl as u8) << 4)
            | ((self.sset as u8) << 3)
            | ((self.epfar as u8) << 2)
            | ((self.ovrl as u8) << 1)
            | (self.load as u8);
        let b1 = self.psucc as u8;
        buf.put_slice(&[b0, b1]);
    }

    /// Decode from bytes (octet 6 is absent on Rel-15 peers)
    pub fn decode(data: &[u8]) -> PfcpResult<Self> {
        if data.is_empty() {
            return Err(PfcpError::BufferTooShort {
                needed: 1,
                available: 0,
            });
        }
        let b0 = data[0];
        let b1 = if data.len() >= 2 { data[1] } else { 0 };
        Ok(Self {
            load: b0 & 0x01 != 0,
            ovrl: (b0 >> 1) & 0x01 != 0,
            epfar: (b0 >> 2) & 0x01 != 0,
            sset: (b0 >> 3) & 0x01 != 0,
            bundl: (b0 >> 4) & 0x01 != 0,
            mpas: (b0 >> 5) & 0x01 != 0,
            ardr: (b0 >> 6) & 0x01 != 0,
            uiaur: (b0 >> 7) & 0x01 != 0,
            psucc: b1 & 0x01 != 0,
        })
    }
}

/// Measurement Method flags (TS 29.244 Section 8.2.40)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MeasurementMethod {
    pub durat: bool, // Duration
    pub volum: bool, // Volume
    pub event: bool, // Event
}

impl MeasurementMethod {
    pub fn encode(&self) -> u8 {
        ((self.event as u8) << 2) | ((self.volum as u8) << 1) | (self.durat as u8)
    }

    pub fn decode(val: u8) -> Self {
        Self {
            durat: val & 0x01 != 0,
            volum: (val >> 1) & 0x01 != 0,
            event: (val >> 2) & 0x01 != 0,
        }
    }
}

/// Load Control Information - grouped IE (TS 29.244 Section 7.4.3.2)
///
/// Carried by a UP function to convey its load toward the CP function.
/// Children: Load Control Sequence Number (IE 52, u32, mandatory) and Load
/// Metric (IE 53, one octet 0..=100 percentage per Section 8.2.53,
/// mandatory). The sequence number lets the receiver order metric updates;
/// a stale (lower) sequence number must not overwrite a newer metric.
///
/// Issue #20 note: TS 29.244 defines this IE for session-level responses and
/// Session Report Requests; nextgcore additionally carries it on the PFCP
/// Heartbeat Request (a self-contained UPF->SMF periodic channel) for
/// load/compute-aware UPF selection. The Rel-19 "Compute-Aware Networking"
/// study has no frozen Stage-3, so treating the metric as a compute signal
/// is a non-normative research prototype; the load-aware use itself is a
/// TS 23.501 Section 6.3.3 UPF-selection input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadControlInformation {
    /// Load Control Sequence Number (TS 29.244 Section 8.2.52).
    pub sequence_number: u32,
    /// Load Metric: percentage 0..=100 of the UP function's nominal capacity
    /// in use (TS 29.244 Section 8.2.53).
    pub metric: u8,
}

impl LoadControlInformation {
    pub fn new(sequence_number: u32, metric: u8) -> Self {
        Self {
            sequence_number,
            metric,
        }
    }

    pub fn encode(&self, buf: &mut BytesMut) {
        use crate::ie::{encode_u32_ie, encode_u8_ie, IeType};

        encode_u32_ie(buf, IeType::SequenceNumber, self.sequence_number);
        encode_u8_ie(buf, IeType::Metric, self.metric);
    }

    pub fn decode(buf: &mut Bytes) -> PfcpResult<Self> {
        use crate::ie::{IeHeader, IeType, RawIe};

        let mut sequence_number = None;
        let mut metric = None;

        while buf.remaining() >= IeHeader::LEN {
            let ie = RawIe::decode(buf)?;
            match ie.ie_type {
                t if t == IeType::SequenceNumber as u16 => {
                    if ie.data.len() >= 4 {
                        let mut data = ie.data;
                        sequence_number = Some(data.get_u32());
                    }
                }
                t if t == IeType::Metric as u16 => {
                    if !ie.data.is_empty() {
                        metric = Some(ie.data[0]);
                    }
                }
                _ => {}
            }
        }

        let sequence_number = sequence_number
            .ok_or_else(|| PfcpError::MissingMandatoryIe("Sequence Number".to_string()))?;
        let metric = metric.ok_or_else(|| PfcpError::MissingMandatoryIe("Metric".to_string()))?;

        Ok(Self {
            sequence_number,
            metric,
        })
    }
}

/// PDI (Packet Detection Information) - grouped IE within PDR
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pdi {
    pub source_interface: SourceInterface,
    pub local_f_teid: Option<FTeid>,
    pub network_instance: Option<String>,
    pub ue_ip_address: Option<UeIpAddress>,
    pub sdf_filter: Option<Vec<u8>>,
    pub application_id: Option<Vec<u8>>,
    /// N4mb: the tunnel the media of an MBS session comes in by.
    pub local_ingress_tunnel: Option<LocalIngressTunnel>,
}

impl Pdi {
    pub fn new(source_interface: SourceInterface) -> Self {
        Self {
            source_interface,
            local_f_teid: None,
            network_instance: None,
            ue_ip_address: None,
            sdf_filter: None,
            application_id: None,
            local_ingress_tunnel: None,
        }
    }

    pub fn encode(&self, buf: &mut BytesMut) {
        use crate::ie::{encode_bytes_ie, encode_u8_ie, IeHeader, IeType};

        encode_u8_ie(buf, IeType::SourceInterface, self.source_interface as u8);

        if let Some(fteid) = &self.local_f_teid {
            let mut fteid_buf = BytesMut::new();
            fteid.encode(&mut fteid_buf);
            let header = IeHeader::new(IeType::FTeid as u16, fteid_buf.len() as u16);
            header.encode(buf);
            buf.put_slice(&fteid_buf);
        }

        if let Some(ni) = &self.network_instance {
            encode_bytes_ie(buf, IeType::NetworkInstance, ni.as_bytes());
        }

        if let Some(ue_ip) = &self.ue_ip_address {
            let mut ip_buf = BytesMut::new();
            ue_ip.encode(&mut ip_buf);
            let header = IeHeader::new(IeType::UeIpAddress as u16, ip_buf.len() as u16);
            header.encode(buf);
            buf.put_slice(&ip_buf);
        }

        if let Some(sdf) = &self.sdf_filter {
            encode_bytes_ie(buf, IeType::SdfFilter, sdf);
        }

        if let Some(app_id) = &self.application_id {
            encode_bytes_ie(buf, IeType::ApplicationId, app_id);
        }

        if let Some(tunnel) = &self.local_ingress_tunnel {
            let mut tunnel_buf = BytesMut::new();
            tunnel.encode(&mut tunnel_buf);
            encode_bytes_ie(buf, IeType::LocalIngressTunnel, &tunnel_buf);
        }
    }

    pub fn decode(buf: &mut Bytes) -> PfcpResult<Self> {
        use crate::ie::{IeHeader, IeType, RawIe};

        let mut source_interface = SourceInterface::Access;
        let mut local_f_teid = None;
        let mut network_instance = None;
        let mut ue_ip_address = None;
        let mut sdf_filter = None;
        let mut application_id = None;
        let mut local_ingress_tunnel = None;

        while buf.remaining() >= IeHeader::LEN {
            let ie = RawIe::decode(buf)?;
            match ie.ie_type {
                t if t == IeType::SourceInterface as u16 => {
                    if !ie.data.is_empty() {
                        source_interface = SourceInterface::try_from(ie.data[0] & 0x0F)?;
                    }
                }
                t if t == IeType::FTeid as u16 => {
                    let mut data = ie.data;
                    local_f_teid = Some(FTeid::decode(&mut data)?);
                }
                t if t == IeType::NetworkInstance as u16 => {
                    network_instance = Some(String::from_utf8_lossy(&ie.data).to_string());
                }
                t if t == IeType::UeIpAddress as u16 => {
                    let mut data = ie.data;
                    ue_ip_address = Some(UeIpAddress::decode(&mut data)?);
                }
                t if t == IeType::SdfFilter as u16 => {
                    sdf_filter = Some(ie.data.to_vec());
                }
                t if t == IeType::ApplicationId as u16 => {
                    application_id = Some(ie.data.to_vec());
                }
                t if t == IeType::LocalIngressTunnel as u16 => {
                    let mut data = ie.data;
                    local_ingress_tunnel = Some(LocalIngressTunnel::decode(&mut data)?);
                }
                _ => {}
            }
        }

        Ok(Self {
            source_interface,
            local_f_teid,
            network_instance,
            ue_ip_address,
            sdf_filter,
            application_id,
            local_ingress_tunnel,
        })
    }
}

/// Create PDR (Packet Detection Rule) - grouped IE (TS 29.244 Section 7.5.2.2)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatePdr {
    pub pdr_id: u16,
    pub precedence: u32,
    pub pdi: Pdi,
    pub outer_header_removal: Option<OuterHeaderRemoval>,
    pub far_id: Option<u32>,
    pub urr_ids: Vec<u32>,
    pub qer_id: Option<u32>,
    /// The multicast flow to match (N4mb: the SSM of the MBS session).
    pub ip_multicast: Option<IpMulticastAddressing>,
}

impl CreatePdr {
    pub fn new(pdr_id: u16, precedence: u32, pdi: Pdi) -> Self {
        Self {
            pdr_id,
            precedence,
            pdi,
            outer_header_removal: None,
            far_id: None,
            urr_ids: Vec::new(),
            qer_id: None,
            ip_multicast: None,
        }
    }

    pub fn encode(&self, buf: &mut BytesMut) {
        use crate::ie::{encode_bytes_ie, encode_u16_ie, encode_u32_ie, IeHeader, IeType};

        encode_u16_ie(buf, IeType::PdrId, self.pdr_id);
        encode_u32_ie(buf, IeType::Precedence, self.precedence);

        // PDI is a grouped IE
        let mut pdi_buf = BytesMut::new();
        self.pdi.encode(&mut pdi_buf);
        let header = IeHeader::new(IeType::Pdi as u16, pdi_buf.len() as u16);
        header.encode(buf);
        buf.put_slice(&pdi_buf);

        if let Some(ohr) = &self.outer_header_removal {
            let mut ohr_buf = BytesMut::new();
            ohr.encode(&mut ohr_buf);
            let header = IeHeader::new(IeType::OuterHeaderRemoval as u16, ohr_buf.len() as u16);
            header.encode(buf);
            buf.put_slice(&ohr_buf);
        }

        if let Some(far_id) = self.far_id {
            encode_u32_ie(buf, IeType::FarId, far_id);
        }

        for urr_id in &self.urr_ids {
            encode_u32_ie(buf, IeType::UrrId, *urr_id);
        }

        if let Some(qer_id) = self.qer_id {
            encode_u32_ie(buf, IeType::QerId, qer_id);
        }

        if let Some(flow) = &self.ip_multicast {
            let mut flow_buf = BytesMut::new();
            flow.encode(&mut flow_buf);
            encode_bytes_ie(buf, IeType::IpMulticastAddressingInfo, &flow_buf);
        }
    }

    pub fn decode(buf: &mut Bytes) -> PfcpResult<Self> {
        use crate::ie::{IeHeader, IeType, RawIe};

        let mut pdr_id = 0u16;
        let mut precedence = 0u32;
        let mut pdi = None;
        let mut outer_header_removal = None;
        let mut far_id = None;
        let mut urr_ids = Vec::new();
        let mut qer_id = None;
        let mut ip_multicast = None;

        while buf.remaining() >= IeHeader::LEN {
            let ie = RawIe::decode(buf)?;
            match ie.ie_type {
                t if t == IeType::PdrId as u16 => {
                    if ie.data.len() >= 2 {
                        let mut data = ie.data;
                        pdr_id = data.get_u16();
                    }
                }
                t if t == IeType::Precedence as u16 => {
                    if ie.data.len() >= 4 {
                        let mut data = ie.data;
                        precedence = data.get_u32();
                    }
                }
                t if t == IeType::Pdi as u16 => {
                    let mut data = ie.data;
                    pdi = Some(Pdi::decode(&mut data)?);
                }
                t if t == IeType::OuterHeaderRemoval as u16 => {
                    let mut data = ie.data;
                    outer_header_removal = Some(OuterHeaderRemoval::decode(&mut data)?);
                }
                t if t == IeType::FarId as u16 => {
                    if ie.data.len() >= 4 {
                        let mut data = ie.data;
                        far_id = Some(data.get_u32());
                    }
                }
                t if t == IeType::UrrId as u16 => {
                    if ie.data.len() >= 4 {
                        let mut data = ie.data;
                        urr_ids.push(data.get_u32());
                    }
                }
                t if t == IeType::QerId as u16 => {
                    if ie.data.len() >= 4 {
                        let mut data = ie.data;
                        qer_id = Some(data.get_u32());
                    }
                }
                t if t == IeType::IpMulticastAddressingInfo as u16 => {
                    let mut data = ie.data;
                    ip_multicast = IpMulticastAddressing::decode(&mut data)?;
                }
                _ => {}
            }
        }

        let pdi = pdi.ok_or_else(|| PfcpError::MissingMandatoryIe("PDI".to_string()))?;

        Ok(Self {
            pdr_id,
            precedence,
            pdi,
            outer_header_removal,
            far_id,
            urr_ids,
            qer_id,
            ip_multicast,
        })
    }
}

/// Forwarding Parameters - grouped IE within FAR (TS 29.244 Section 7.5.2.3-3)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardingParameters {
    pub destination_interface: DestinationInterface,
    pub network_instance: Option<String>,
    pub outer_header_creation: Option<OuterHeaderCreation>,
}

impl ForwardingParameters {
    pub fn new(destination_interface: DestinationInterface) -> Self {
        Self {
            destination_interface,
            network_instance: None,
            outer_header_creation: None,
        }
    }

    pub fn encode(&self, buf: &mut BytesMut) {
        use crate::ie::{encode_bytes_ie, encode_u8_ie, IeHeader, IeType};

        encode_u8_ie(
            buf,
            IeType::DestinationInterface,
            self.destination_interface as u8,
        );

        if let Some(ni) = &self.network_instance {
            encode_bytes_ie(buf, IeType::NetworkInstance, ni.as_bytes());
        }

        if let Some(ohc) = &self.outer_header_creation {
            let mut ohc_buf = BytesMut::new();
            ohc.encode(&mut ohc_buf);
            let header = IeHeader::new(IeType::OuterHeaderCreation as u16, ohc_buf.len() as u16);
            header.encode(buf);
            buf.put_slice(&ohc_buf);
        }
    }

    pub fn decode(buf: &mut Bytes) -> PfcpResult<Self> {
        use crate::ie::{IeHeader, IeType, RawIe};

        let mut destination_interface = DestinationInterface::Access;
        let mut network_instance = None;
        let mut outer_header_creation = None;

        while buf.remaining() >= IeHeader::LEN {
            let ie = RawIe::decode(buf)?;
            match ie.ie_type {
                t if t == IeType::DestinationInterface as u16 => {
                    if !ie.data.is_empty() {
                        destination_interface = DestinationInterface::try_from(ie.data[0] & 0x0F)?;
                    }
                }
                t if t == IeType::NetworkInstance as u16 => {
                    network_instance = Some(String::from_utf8_lossy(&ie.data).to_string());
                }
                t if t == IeType::OuterHeaderCreation as u16 => {
                    let mut data = ie.data;
                    outer_header_creation = Some(OuterHeaderCreation::decode(&mut data)?);
                }
                _ => {}
            }
        }

        Ok(Self {
            destination_interface,
            network_instance,
            outer_header_creation,
        })
    }
}

/// Create FAR (Forwarding Action Rule) - grouped IE (TS 29.244 Section 7.5.2.3)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateFar {
    pub far_id: u32,
    pub apply_action: ApplyAction,
    pub forwarding_parameters: Option<ForwardingParameters>,
    pub bar_id: Option<u8>,
    /// N4mb: how the FSSM action of an MBS session sends.
    pub mbs_multicast: Option<MbsMulticastParameters>,
    /// N4mb: the GTP-U peers the MBSU action of an MBS session sends to.
    pub mbs_unicast: Vec<MbsUnicastParameters>,
}

impl CreateFar {
    pub fn new(far_id: u32, apply_action: ApplyAction) -> Self {
        Self {
            far_id,
            apply_action,
            forwarding_parameters: None,
            bar_id: None,
            mbs_multicast: None,
            mbs_unicast: Vec::new(),
        }
    }

    pub fn encode(&self, buf: &mut BytesMut) {
        use crate::ie::{encode_bytes_ie, encode_u32_ie, encode_u8_ie, IeHeader, IeType};

        encode_u32_ie(buf, IeType::FarId, self.far_id);
        self.apply_action.encode_ie(buf);

        if let Some(fp) = &self.forwarding_parameters {
            let mut fp_buf = BytesMut::new();
            fp.encode(&mut fp_buf);
            let header = IeHeader::new(IeType::ForwardingParameters as u16, fp_buf.len() as u16);
            header.encode(buf);
            buf.put_slice(&fp_buf);
        }

        if let Some(bar_id) = self.bar_id {
            encode_u8_ie(buf, IeType::BarId, bar_id);
        }

        if let Some(mbs) = &self.mbs_multicast {
            let mut mbs_buf = BytesMut::new();
            mbs.encode(&mut mbs_buf);
            encode_bytes_ie(buf, IeType::MbsMulticastParameters, &mbs_buf);
        }

        for peer in &self.mbs_unicast {
            let mut peer_buf = BytesMut::new();
            peer.encode(&mut peer_buf);
            encode_bytes_ie(buf, IeType::AddMbsUnicastParameters, &peer_buf);
        }
    }

    pub fn decode(buf: &mut Bytes) -> PfcpResult<Self> {
        use crate::ie::{IeHeader, IeType, RawIe};

        let mut far_id = 0u32;
        let mut apply_action = ApplyAction::default();
        let mut forwarding_parameters = None;
        let mut bar_id = None;
        let mut mbs_multicast = None;
        let mut mbs_unicast = Vec::new();

        while buf.remaining() >= IeHeader::LEN {
            let ie = RawIe::decode(buf)?;
            match ie.ie_type {
                t if t == IeType::FarId as u16 => {
                    if ie.data.len() >= 4 {
                        let mut data = ie.data;
                        far_id = data.get_u32();
                    }
                }
                t if t == IeType::ApplyAction as u16 => {
                    if ie.data.len() >= 2 {
                        apply_action = ApplyAction::decode_ie(&ie.data[..]);
                    }
                }
                t if t == IeType::ForwardingParameters as u16 => {
                    let mut data = ie.data;
                    forwarding_parameters = Some(ForwardingParameters::decode(&mut data)?);
                }
                t if t == IeType::BarId as u16 => {
                    if !ie.data.is_empty() {
                        bar_id = Some(ie.data[0]);
                    }
                }
                t if t == IeType::MbsMulticastParameters as u16 => {
                    let mut data = ie.data;
                    mbs_multicast = Some(MbsMulticastParameters::decode(&mut data)?);
                }
                t if t == IeType::AddMbsUnicastParameters as u16 => {
                    let mut data = ie.data;
                    mbs_unicast.push(MbsUnicastParameters::decode(&mut data)?);
                }
                _ => {}
            }
        }

        Ok(Self {
            far_id,
            apply_action,
            forwarding_parameters,
            bar_id,
            mbs_multicast,
            mbs_unicast,
        })
    }
}

/// Create QER (QoS Enforcement Rule) - grouped IE (TS 29.244 Section 7.5.2.5)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateQer {
    pub qer_id: u32,
    pub gate_status: GateStatus,
    pub maximum_bitrate: Option<Bitrate>,
    pub guaranteed_bitrate: Option<Bitrate>,
    pub qfi: Option<u8>,
    /// IQFISN (QER Indications): insert the QFI and a sequence number in the DL
    /// packets of an MBS session (TS 29.244 §5.34.2.2).
    pub insert_dl_mbs_qfi_sn: bool,
}

impl CreateQer {
    pub fn new(qer_id: u32, gate_status: GateStatus) -> Self {
        Self {
            qer_id,
            gate_status,
            maximum_bitrate: None,
            guaranteed_bitrate: None,
            qfi: None,
            insert_dl_mbs_qfi_sn: false,
        }
    }

    pub fn encode(&self, buf: &mut BytesMut) {
        use crate::ie::{encode_u32_ie, encode_u8_ie, IeHeader, IeType};

        encode_u32_ie(buf, IeType::QerId, self.qer_id);
        encode_u8_ie(buf, IeType::GateStatus, self.gate_status.encode());

        if let Some(mbr) = &self.maximum_bitrate {
            let mut mbr_buf = BytesMut::new();
            mbr.encode(&mut mbr_buf);
            let header = IeHeader::new(IeType::Mbr as u16, mbr_buf.len() as u16);
            header.encode(buf);
            buf.put_slice(&mbr_buf);
        }

        if let Some(gbr) = &self.guaranteed_bitrate {
            let mut gbr_buf = BytesMut::new();
            gbr.encode(&mut gbr_buf);
            let header = IeHeader::new(IeType::Gbr as u16, gbr_buf.len() as u16);
            header.encode(buf);
            buf.put_slice(&gbr_buf);
        }

        if let Some(qfi) = self.qfi {
            encode_u8_ie(buf, IeType::Qfi, qfi);
        }

        if self.insert_dl_mbs_qfi_sn {
            encode_u8_ie(buf, IeType::QerIndications, 0x01);
        }
    }

    pub fn decode(buf: &mut Bytes) -> PfcpResult<Self> {
        use crate::ie::{IeHeader, IeType, RawIe};

        let mut qer_id = 0u32;
        let mut gate_status = GateStatus::default();
        let mut maximum_bitrate = None;
        let mut guaranteed_bitrate = None;
        let mut qfi = None;
        let mut insert_dl_mbs_qfi_sn = false;

        while buf.remaining() >= IeHeader::LEN {
            let ie = RawIe::decode(buf)?;
            match ie.ie_type {
                t if t == IeType::QerId as u16 => {
                    if ie.data.len() >= 4 {
                        let mut data = ie.data;
                        qer_id = data.get_u32();
                    }
                }
                t if t == IeType::GateStatus as u16 => {
                    if !ie.data.is_empty() {
                        gate_status = GateStatus::decode(ie.data[0]);
                    }
                }
                t if t == IeType::Mbr as u16 => {
                    let mut data = ie.data;
                    maximum_bitrate = Some(Bitrate::decode(&mut data)?);
                }
                t if t == IeType::Gbr as u16 => {
                    let mut data = ie.data;
                    guaranteed_bitrate = Some(Bitrate::decode(&mut data)?);
                }
                t if t == IeType::Qfi as u16 => {
                    if !ie.data.is_empty() {
                        qfi = Some(ie.data[0]);
                    }
                }
                t if t == IeType::QerIndications as u16 => {
                    insert_dl_mbs_qfi_sn = ie.data.first().is_some_and(|b| b & 0x01 != 0);
                }
                _ => {}
            }
        }

        Ok(Self {
            qer_id,
            gate_status,
            maximum_bitrate,
            guaranteed_bitrate,
            qfi,
            insert_dl_mbs_qfi_sn,
        })
    }
}

/// Create URR (Usage Reporting Rule) - grouped IE (TS 29.244 Section 7.5.2.4)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateUrr {
    pub urr_id: u32,
    pub measurement_method: MeasurementMethod,
    pub reporting_triggers: ReportingTriggers,
    pub measurement_period: Option<u32>,
    pub volume_threshold: Option<VolumeThreshold>,
    /// Volume Quota (TS 29.244 §8.2.14). Same wire structure as Volume Threshold
    /// (§8.2.13) — flags octet then the present volumes — so it reuses that type.
    ///
    /// Added by #59: without it a Volume Quota an SGW-C provisions decodes to nothing,
    /// and a UP function that keeps a `volume_quota` field would enforce a quota of
    /// zero while looking provisioned.
    pub volume_quota: Option<VolumeThreshold>,
    pub time_threshold: Option<u32>,
}

impl CreateUrr {
    pub fn new(
        urr_id: u32,
        measurement_method: MeasurementMethod,
        reporting_triggers: ReportingTriggers,
    ) -> Self {
        Self {
            urr_id,
            measurement_method,
            reporting_triggers,
            measurement_period: None,
            volume_threshold: None,
            volume_quota: None,
            time_threshold: None,
        }
    }

    pub fn encode(&self, buf: &mut BytesMut) {
        use crate::ie::{encode_u32_ie, encode_u8_ie, IeHeader, IeType};

        encode_u32_ie(buf, IeType::UrrId, self.urr_id);
        encode_u8_ie(
            buf,
            IeType::MeasurementMethod,
            self.measurement_method.encode(),
        );

        // Reporting Triggers is a 3-octet bitmask (TS 29.244 Section 8.2.19)
        let rt = self.reporting_triggers.encode();
        let header = IeHeader::new(IeType::ReportingTriggers as u16, rt.len() as u16);
        header.encode(buf);
        buf.put_slice(&rt);

        if let Some(period) = self.measurement_period {
            encode_u32_ie(buf, IeType::MeasurementPeriod, period);
        }

        if let Some(vt) = &self.volume_threshold {
            let mut vt_buf = BytesMut::new();
            vt.encode(&mut vt_buf);
            let header = IeHeader::new(IeType::VolumeThreshold as u16, vt_buf.len() as u16);
            header.encode(buf);
            buf.put_slice(&vt_buf);
        }

        if let Some(vq) = &self.volume_quota {
            let mut vq_buf = BytesMut::new();
            vq.encode(&mut vq_buf);
            let header = IeHeader::new(IeType::VolumeQuota as u16, vq_buf.len() as u16);
            header.encode(buf);
            buf.put_slice(&vq_buf);
        }

        if let Some(tt) = self.time_threshold {
            encode_u32_ie(buf, IeType::TimeThreshold, tt);
        }
    }

    pub fn decode(buf: &mut Bytes) -> PfcpResult<Self> {
        use crate::ie::{IeHeader, IeType, RawIe};

        let mut urr_id = 0u32;
        let mut measurement_method = MeasurementMethod::default();
        let mut reporting_triggers = ReportingTriggers::default();
        let mut measurement_period = None;
        let mut volume_threshold = None;
        let mut volume_quota = None;
        let mut time_threshold = None;

        while buf.remaining() >= IeHeader::LEN {
            let ie = RawIe::decode(buf)?;
            match ie.ie_type {
                t if t == IeType::UrrId as u16 => {
                    if ie.data.len() >= 4 {
                        let mut data = ie.data;
                        urr_id = data.get_u32();
                    }
                }
                t if t == IeType::MeasurementMethod as u16 => {
                    if !ie.data.is_empty() {
                        measurement_method = MeasurementMethod::decode(ie.data[0]);
                    }
                }
                t if t == IeType::ReportingTriggers as u16 => {
                    reporting_triggers = ReportingTriggers::decode(&ie.data)?;
                }
                t if t == IeType::MeasurementPeriod as u16 => {
                    if ie.data.len() >= 4 {
                        let mut data = ie.data;
                        measurement_period = Some(data.get_u32());
                    }
                }
                t if t == IeType::VolumeThreshold as u16 => {
                    let mut data = ie.data;
                    volume_threshold = Some(VolumeThreshold::decode(&mut data)?);
                }
                t if t == IeType::VolumeQuota as u16 => {
                    let mut data = ie.data;
                    volume_quota = Some(VolumeThreshold::decode(&mut data)?);
                }
                t if t == IeType::TimeThreshold as u16 => {
                    if ie.data.len() >= 4 {
                        let mut data = ie.data;
                        time_threshold = Some(data.get_u32());
                    }
                }
                _ => {}
            }
        }

        Ok(Self {
            urr_id,
            measurement_method,
            reporting_triggers,
            measurement_period,
            volume_threshold,
            volume_quota,
            time_threshold,
        })
    }
}

/// Create BAR (Buffering Action Rule) - grouped IE (TS 29.244 Section 7.5.2.6)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateBar {
    pub bar_id: u8,
    pub downlink_data_notification_delay: Option<u8>,
    pub suggested_buffering_packets_count: Option<u8>,
}

impl CreateBar {
    pub fn new(bar_id: u8) -> Self {
        Self {
            bar_id,
            downlink_data_notification_delay: None,
            suggested_buffering_packets_count: None,
        }
    }

    pub fn encode(&self, buf: &mut BytesMut) {
        use crate::ie::{encode_u8_ie, IeType};

        encode_u8_ie(buf, IeType::BarId, self.bar_id);

        if let Some(delay) = self.downlink_data_notification_delay {
            encode_u8_ie(buf, IeType::DownlinkDataNotificationDelay, delay);
        }

        if let Some(count) = self.suggested_buffering_packets_count {
            encode_u8_ie(buf, IeType::SuggestedBufferingPacketsCount, count);
        }
    }

    pub fn decode(buf: &mut Bytes) -> PfcpResult<Self> {
        use crate::ie::{IeHeader, IeType, RawIe};

        let mut bar_id = 0u8;
        let mut downlink_data_notification_delay = None;
        let mut suggested_buffering_packets_count = None;

        while buf.remaining() >= IeHeader::LEN {
            let ie = RawIe::decode(buf)?;
            match ie.ie_type {
                t if t == IeType::BarId as u16 => {
                    if !ie.data.is_empty() {
                        bar_id = ie.data[0];
                    }
                }
                t if t == IeType::DownlinkDataNotificationDelay as u16 => {
                    if !ie.data.is_empty() {
                        downlink_data_notification_delay = Some(ie.data[0]);
                    }
                }
                t if t == IeType::SuggestedBufferingPacketsCount as u16 => {
                    if !ie.data.is_empty() {
                        suggested_buffering_packets_count = Some(ie.data[0]);
                    }
                }
                _ => {}
            }
        }

        Ok(Self {
            bar_id,
            downlink_data_notification_delay,
            suggested_buffering_packets_count,
        })
    }
}

/// Update PDR - grouped IE for Session Modification (TS 29.244 Section 7.5.4.2)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdatePdr {
    pub pdr_id: u16,
    pub precedence: Option<u32>,
    pub pdi: Option<Pdi>,
    pub outer_header_removal: Option<OuterHeaderRemoval>,
    pub far_id: Option<u32>,
    pub urr_ids: Vec<u32>,
    pub qer_id: Option<u32>,
}

impl UpdatePdr {
    pub fn new(pdr_id: u16) -> Self {
        Self {
            pdr_id,
            precedence: None,
            pdi: None,
            outer_header_removal: None,
            far_id: None,
            urr_ids: Vec::new(),
            qer_id: None,
        }
    }

    pub fn encode(&self, buf: &mut BytesMut) {
        use crate::ie::{encode_u16_ie, encode_u32_ie, IeHeader, IeType};

        encode_u16_ie(buf, IeType::PdrId, self.pdr_id);

        if let Some(prec) = self.precedence {
            encode_u32_ie(buf, IeType::Precedence, prec);
        }

        if let Some(pdi) = &self.pdi {
            let mut pdi_buf = BytesMut::new();
            pdi.encode(&mut pdi_buf);
            let header = IeHeader::new(IeType::Pdi as u16, pdi_buf.len() as u16);
            header.encode(buf);
            buf.put_slice(&pdi_buf);
        }

        if let Some(ohr) = &self.outer_header_removal {
            let mut ohr_buf = BytesMut::new();
            ohr.encode(&mut ohr_buf);
            let header = IeHeader::new(IeType::OuterHeaderRemoval as u16, ohr_buf.len() as u16);
            header.encode(buf);
            buf.put_slice(&ohr_buf);
        }

        if let Some(far_id) = self.far_id {
            encode_u32_ie(buf, IeType::FarId, far_id);
        }

        for urr_id in &self.urr_ids {
            encode_u32_ie(buf, IeType::UrrId, *urr_id);
        }

        if let Some(qer_id) = self.qer_id {
            encode_u32_ie(buf, IeType::QerId, qer_id);
        }
    }

    pub fn decode(buf: &mut Bytes) -> PfcpResult<Self> {
        use crate::ie::{IeHeader, IeType, RawIe};

        let mut pdr_id = 0u16;
        let mut precedence = None;
        let mut pdi = None;
        let mut outer_header_removal = None;
        let mut far_id = None;
        let mut urr_ids = Vec::new();
        let mut qer_id = None;

        while buf.remaining() >= IeHeader::LEN {
            let ie = RawIe::decode(buf)?;
            match ie.ie_type {
                t if t == IeType::PdrId as u16 => {
                    if ie.data.len() >= 2 {
                        let mut data = ie.data;
                        pdr_id = data.get_u16();
                    }
                }
                t if t == IeType::Precedence as u16 => {
                    if ie.data.len() >= 4 {
                        let mut data = ie.data;
                        precedence = Some(data.get_u32());
                    }
                }
                t if t == IeType::Pdi as u16 => {
                    let mut data = ie.data;
                    pdi = Some(Pdi::decode(&mut data)?);
                }
                t if t == IeType::OuterHeaderRemoval as u16 => {
                    let mut data = ie.data;
                    outer_header_removal = Some(OuterHeaderRemoval::decode(&mut data)?);
                }
                t if t == IeType::FarId as u16 => {
                    if ie.data.len() >= 4 {
                        let mut data = ie.data;
                        far_id = Some(data.get_u32());
                    }
                }
                t if t == IeType::UrrId as u16 => {
                    if ie.data.len() >= 4 {
                        let mut data = ie.data;
                        urr_ids.push(data.get_u32());
                    }
                }
                t if t == IeType::QerId as u16 => {
                    if ie.data.len() >= 4 {
                        let mut data = ie.data;
                        qer_id = Some(data.get_u32());
                    }
                }
                _ => {}
            }
        }

        Ok(Self {
            pdr_id,
            precedence,
            pdi,
            outer_header_removal,
            far_id,
            urr_ids,
            qer_id,
        })
    }
}

/// Update FAR - grouped IE for Session Modification (TS 29.244 Section 7.5.4.3)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateFar {
    pub far_id: u32,
    pub apply_action: Option<ApplyAction>,
    pub forwarding_parameters: Option<ForwardingParameters>,
    pub bar_id: Option<u8>,
    /// N4mb: the GTP-U peers to send to as well, with the MBSU action.
    pub add_mbs_unicast: Vec<MbsUnicastParameters>,
    /// N4mb: the IDs of the GTP-U peers to stop sending to.
    pub remove_mbs_unicast: Vec<u16>,
}

impl UpdateFar {
    pub fn new(far_id: u32) -> Self {
        Self {
            far_id,
            apply_action: None,
            forwarding_parameters: None,
            bar_id: None,
            add_mbs_unicast: Vec::new(),
            remove_mbs_unicast: Vec::new(),
        }
    }

    pub fn encode(&self, buf: &mut BytesMut) {
        use crate::ie::{encode_bytes_ie, encode_u32_ie, encode_u8_ie, IeHeader, IeType};

        encode_u32_ie(buf, IeType::FarId, self.far_id);

        if let Some(aa) = &self.apply_action {
            aa.encode_ie(buf);
        }

        if let Some(fp) = &self.forwarding_parameters {
            let mut fp_buf = BytesMut::new();
            fp.encode(&mut fp_buf);
            let header = IeHeader::new(
                IeType::UpdateForwardingParameters as u16,
                fp_buf.len() as u16,
            );
            header.encode(buf);
            buf.put_slice(&fp_buf);
        }

        if let Some(bar_id) = self.bar_id {
            encode_u8_ie(buf, IeType::BarId, bar_id);
        }

        for peer in &self.add_mbs_unicast {
            let mut peer_buf = BytesMut::new();
            peer.encode(&mut peer_buf);
            encode_bytes_ie(buf, IeType::AddMbsUnicastParameters, &peer_buf);
        }
        for id in &self.remove_mbs_unicast {
            crate::mbs::encode_remove_unicast(buf, *id);
        }
    }

    pub fn decode(buf: &mut Bytes) -> PfcpResult<Self> {
        use crate::ie::{IeHeader, IeType, RawIe};

        let mut far_id = 0u32;
        let mut apply_action = None;
        let mut forwarding_parameters = None;
        let mut bar_id = None;
        let mut add_mbs_unicast = Vec::new();
        let mut remove_mbs_unicast = Vec::new();

        while buf.remaining() >= IeHeader::LEN {
            let ie = RawIe::decode(buf)?;
            match ie.ie_type {
                t if t == IeType::FarId as u16 => {
                    if ie.data.len() >= 4 {
                        let mut data = ie.data;
                        far_id = data.get_u32();
                    }
                }
                t if t == IeType::ApplyAction as u16 => {
                    if ie.data.len() >= 2 {
                        apply_action = Some(ApplyAction::decode_ie(&ie.data[..]));
                    }
                }
                t if t == IeType::UpdateForwardingParameters as u16 => {
                    let mut data = ie.data;
                    forwarding_parameters = Some(ForwardingParameters::decode(&mut data)?);
                }
                t if t == IeType::BarId as u16 => {
                    if !ie.data.is_empty() {
                        bar_id = Some(ie.data[0]);
                    }
                }
                t if t == IeType::AddMbsUnicastParameters as u16 => {
                    let mut data = ie.data;
                    add_mbs_unicast.push(MbsUnicastParameters::decode(&mut data)?);
                }
                t if t == IeType::RemoveMbsUnicastParameters as u16 => {
                    let mut data = ie.data;
                    remove_mbs_unicast.push(crate::mbs::decode_remove_unicast(&mut data)?);
                }
                _ => {}
            }
        }

        Ok(Self {
            far_id,
            apply_action,
            forwarding_parameters,
            bar_id,
            add_mbs_unicast,
            remove_mbs_unicast,
        })
    }
}

/// Remove PDR - grouped IE for Session Modification
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemovePdr {
    pub pdr_id: u16,
}

impl RemovePdr {
    pub fn new(pdr_id: u16) -> Self {
        Self { pdr_id }
    }

    pub fn encode(&self, buf: &mut BytesMut) {
        use crate::ie::{encode_u16_ie, IeType};
        encode_u16_ie(buf, IeType::PdrId, self.pdr_id);
    }

    pub fn decode(buf: &mut Bytes) -> PfcpResult<Self> {
        use crate::ie::{IeHeader, IeType, RawIe};
        let mut pdr_id = 0u16;
        while buf.remaining() >= IeHeader::LEN {
            let ie = RawIe::decode(buf)?;
            if ie.ie_type == IeType::PdrId as u16 && ie.data.len() >= 2 {
                let mut data = ie.data;
                pdr_id = data.get_u16();
            }
        }
        Ok(Self { pdr_id })
    }
}

/// Remove FAR - grouped IE for Session Modification
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoveFar {
    pub far_id: u32,
}

impl RemoveFar {
    pub fn new(far_id: u32) -> Self {
        Self { far_id }
    }

    pub fn encode(&self, buf: &mut BytesMut) {
        use crate::ie::{encode_u32_ie, IeType};
        encode_u32_ie(buf, IeType::FarId, self.far_id);
    }

    pub fn decode(buf: &mut Bytes) -> PfcpResult<Self> {
        use crate::ie::{IeHeader, IeType, RawIe};
        let mut far_id = 0u32;
        while buf.remaining() >= IeHeader::LEN {
            let ie = RawIe::decode(buf)?;
            if ie.ie_type == IeType::FarId as u16 && ie.data.len() >= 4 {
                let mut data = ie.data;
                far_id = data.get_u32();
            }
        }
        Ok(Self { far_id })
    }
}

/// Update QER - grouped IE for Session Modification (TS 29.244 Table 7.5.4.5-1)
///
/// Every provisioning member is optional except the QER ID: an Update QER that
/// names only a new Gate Status must leave the bitrates alone. That is why this is
/// not `CreateQer` reused — a `GateStatus` that defaults to open would re-open a
/// gate the CP function never mentioned, which is the opposite of the intent.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UpdateQer {
    pub qer_id: u32,
    pub gate_status: Option<GateStatus>,
    pub maximum_bitrate: Option<Bitrate>,
    pub guaranteed_bitrate: Option<Bitrate>,
    pub qfi: Option<u8>,
}

impl UpdateQer {
    pub fn new(qer_id: u32) -> Self {
        Self {
            qer_id,
            gate_status: None,
            maximum_bitrate: None,
            guaranteed_bitrate: None,
            qfi: None,
        }
    }

    pub fn encode(&self, buf: &mut BytesMut) {
        use crate::ie::{encode_u32_ie, encode_u8_ie, IeHeader, IeType};

        encode_u32_ie(buf, IeType::QerId, self.qer_id);

        if let Some(gate_status) = &self.gate_status {
            encode_u8_ie(buf, IeType::GateStatus, gate_status.encode());
        }

        if let Some(mbr) = &self.maximum_bitrate {
            let mut mbr_buf = BytesMut::new();
            mbr.encode(&mut mbr_buf);
            let header = IeHeader::new(IeType::Mbr as u16, mbr_buf.len() as u16);
            header.encode(buf);
            buf.put_slice(&mbr_buf);
        }

        if let Some(gbr) = &self.guaranteed_bitrate {
            let mut gbr_buf = BytesMut::new();
            gbr.encode(&mut gbr_buf);
            let header = IeHeader::new(IeType::Gbr as u16, gbr_buf.len() as u16);
            header.encode(buf);
            buf.put_slice(&gbr_buf);
        }

        if let Some(qfi) = self.qfi {
            encode_u8_ie(buf, IeType::Qfi, qfi);
        }
    }

    pub fn decode(buf: &mut Bytes) -> PfcpResult<Self> {
        use crate::ie::{IeHeader, IeType, RawIe};

        let mut qer_id = 0u32;
        let mut gate_status = None;
        let mut maximum_bitrate = None;
        let mut guaranteed_bitrate = None;
        let mut qfi = None;

        while buf.remaining() >= IeHeader::LEN {
            let ie = RawIe::decode(buf)?;
            match ie.ie_type {
                t if t == IeType::QerId as u16 => {
                    if ie.data.len() >= 4 {
                        let mut data = ie.data;
                        qer_id = data.get_u32();
                    }
                }
                t if t == IeType::GateStatus as u16 => {
                    if !ie.data.is_empty() {
                        gate_status = Some(GateStatus::decode(ie.data[0]));
                    }
                }
                t if t == IeType::Mbr as u16 => {
                    let mut data = ie.data;
                    maximum_bitrate = Some(Bitrate::decode(&mut data)?);
                }
                t if t == IeType::Gbr as u16 => {
                    let mut data = ie.data;
                    guaranteed_bitrate = Some(Bitrate::decode(&mut data)?);
                }
                t if t == IeType::Qfi as u16 => {
                    if !ie.data.is_empty() {
                        qfi = Some(ie.data[0]);
                    }
                }
                _ => {}
            }
        }

        Ok(Self {
            qer_id,
            gate_status,
            maximum_bitrate,
            guaranteed_bitrate,
            qfi,
        })
    }
}

/// Update URR - grouped IE for Session Modification (TS 29.244 Table 7.5.4.4-1)
///
/// Optional members for the same reason as `UpdateQer`: an Update URR carrying only
/// a new Volume Threshold must not reset the Measurement Method, and must not
/// disturb the volume measured so far.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UpdateUrr {
    pub urr_id: u32,
    pub measurement_method: Option<MeasurementMethod>,
    pub reporting_triggers: Option<ReportingTriggers>,
    pub measurement_period: Option<u32>,
    pub volume_threshold: Option<VolumeThreshold>,
    /// Volume Quota (TS 29.244 §8.2.14) — same wire structure as the §8.2.13
    /// threshold, as in `CreateUrr`.
    pub volume_quota: Option<VolumeThreshold>,
    pub time_threshold: Option<u32>,
}

impl UpdateUrr {
    pub fn new(urr_id: u32) -> Self {
        Self {
            urr_id,
            measurement_method: None,
            reporting_triggers: None,
            measurement_period: None,
            volume_threshold: None,
            volume_quota: None,
            time_threshold: None,
        }
    }

    pub fn encode(&self, buf: &mut BytesMut) {
        use crate::ie::{encode_u32_ie, encode_u8_ie, IeHeader, IeType};

        encode_u32_ie(buf, IeType::UrrId, self.urr_id);

        if let Some(method) = &self.measurement_method {
            encode_u8_ie(buf, IeType::MeasurementMethod, method.encode());
        }

        if let Some(triggers) = &self.reporting_triggers {
            // Reporting Triggers is a 3-octet bitmask (TS 29.244 §8.2.19).
            let rt = triggers.encode();
            let header = IeHeader::new(IeType::ReportingTriggers as u16, rt.len() as u16);
            header.encode(buf);
            buf.put_slice(&rt);
        }

        if let Some(period) = self.measurement_period {
            encode_u32_ie(buf, IeType::MeasurementPeriod, period);
        }

        if let Some(vt) = &self.volume_threshold {
            let mut vt_buf = BytesMut::new();
            vt.encode(&mut vt_buf);
            let header = IeHeader::new(IeType::VolumeThreshold as u16, vt_buf.len() as u16);
            header.encode(buf);
            buf.put_slice(&vt_buf);
        }

        if let Some(vq) = &self.volume_quota {
            let mut vq_buf = BytesMut::new();
            vq.encode(&mut vq_buf);
            let header = IeHeader::new(IeType::VolumeQuota as u16, vq_buf.len() as u16);
            header.encode(buf);
            buf.put_slice(&vq_buf);
        }

        if let Some(tt) = self.time_threshold {
            encode_u32_ie(buf, IeType::TimeThreshold, tt);
        }
    }

    pub fn decode(buf: &mut Bytes) -> PfcpResult<Self> {
        use crate::ie::{IeHeader, IeType, RawIe};

        let mut urr_id = 0u32;
        let mut measurement_method = None;
        let mut reporting_triggers = None;
        let mut measurement_period = None;
        let mut volume_threshold = None;
        let mut volume_quota = None;
        let mut time_threshold = None;

        while buf.remaining() >= IeHeader::LEN {
            let ie = RawIe::decode(buf)?;
            match ie.ie_type {
                t if t == IeType::UrrId as u16 => {
                    if ie.data.len() >= 4 {
                        let mut data = ie.data;
                        urr_id = data.get_u32();
                    }
                }
                t if t == IeType::MeasurementMethod as u16 => {
                    if !ie.data.is_empty() {
                        measurement_method = Some(MeasurementMethod::decode(ie.data[0]));
                    }
                }
                t if t == IeType::ReportingTriggers as u16 => {
                    reporting_triggers = Some(ReportingTriggers::decode(&ie.data)?);
                }
                t if t == IeType::MeasurementPeriod as u16 => {
                    if ie.data.len() >= 4 {
                        let mut data = ie.data;
                        measurement_period = Some(data.get_u32());
                    }
                }
                t if t == IeType::VolumeThreshold as u16 => {
                    let mut data = ie.data;
                    volume_threshold = Some(VolumeThreshold::decode(&mut data)?);
                }
                t if t == IeType::VolumeQuota as u16 => {
                    let mut data = ie.data;
                    volume_quota = Some(VolumeThreshold::decode(&mut data)?);
                }
                t if t == IeType::TimeThreshold as u16 => {
                    if ie.data.len() >= 4 {
                        let mut data = ie.data;
                        time_threshold = Some(data.get_u32());
                    }
                }
                _ => {}
            }
        }

        Ok(Self {
            urr_id,
            measurement_method,
            reporting_triggers,
            measurement_period,
            volume_threshold,
            volume_quota,
            time_threshold,
        })
    }
}

/// Remove QER - grouped IE for Session Modification (TS 29.244 Table 7.5.4.7-1)
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RemoveQer {
    pub qer_id: u32,
}

impl RemoveQer {
    pub fn new(qer_id: u32) -> Self {
        Self { qer_id }
    }

    pub fn encode(&self, buf: &mut BytesMut) {
        use crate::ie::{encode_u32_ie, IeType};
        encode_u32_ie(buf, IeType::QerId, self.qer_id);
    }

    pub fn decode(buf: &mut Bytes) -> PfcpResult<Self> {
        use crate::ie::{IeHeader, IeType, RawIe};
        let mut qer_id = 0u32;
        while buf.remaining() >= IeHeader::LEN {
            let ie = RawIe::decode(buf)?;
            if ie.ie_type == IeType::QerId as u16 && ie.data.len() >= 4 {
                let mut data = ie.data;
                qer_id = data.get_u32();
            }
        }
        Ok(Self { qer_id })
    }
}

/// Remove URR - grouped IE for Session Modification (TS 29.244 Table 7.5.4.6-1)
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RemoveUrr {
    pub urr_id: u32,
}

impl RemoveUrr {
    pub fn new(urr_id: u32) -> Self {
        Self { urr_id }
    }

    pub fn encode(&self, buf: &mut BytesMut) {
        use crate::ie::{encode_u32_ie, IeType};
        encode_u32_ie(buf, IeType::UrrId, self.urr_id);
    }

    pub fn decode(buf: &mut Bytes) -> PfcpResult<Self> {
        use crate::ie::{IeHeader, IeType, RawIe};
        let mut urr_id = 0u32;
        while buf.remaining() >= IeHeader::LEN {
            let ie = RawIe::decode(buf)?;
            if ie.ie_type == IeType::UrrId as u16 && ie.data.len() >= 4 {
                let mut data = ie.data;
                urr_id = data.get_u32();
            }
        }
        Ok(Self { urr_id })
    }
}

/// Query URR - grouped IE for Session Modification (TS 29.244 §7.5.4.10).
///
/// The CP function asks the UP function to report its **ongoing** measurement for
/// one URR, without waiting for a threshold or a period to expire — §5.2.2.3 has it
/// used "when a chargeable event requiring to close the counts and start new counts
/// occurs". Table 7.5.4.10-1 (`29244-k00.txt:23791-23805`) carries exactly one
/// mandatory IE, the URR ID.
///
/// Structurally identical to [`RemoveUrr`] and kept as its own type rather than an
/// alias: the two mean opposite things to a UP function, and a single type would let
/// a query be decoded into a removal. §7.5.4.10's grouped IE is also permitted to
/// gain members in a later release, which an alias would silently share.
///
/// **QAURR is the alternative, not a companion.** NOTE 3
/// (`29244-k00.txt:22672`) makes the PFCPSMReq-Flags QAURR bit and this IE
/// *exclusive*: a request either names URRs or asks for all of them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QueryUrr {
    pub urr_id: u32,
}

impl QueryUrr {
    pub fn new(urr_id: u32) -> Self {
        Self { urr_id }
    }

    pub fn encode(&self, buf: &mut BytesMut) {
        use crate::ie::{encode_u32_ie, IeType};
        encode_u32_ie(buf, IeType::UrrId, self.urr_id);
    }

    pub fn decode(buf: &mut Bytes) -> PfcpResult<Self> {
        use crate::ie::{IeHeader, IeType, RawIe};
        let mut urr_id = 0u32;
        while buf.remaining() >= IeHeader::LEN {
            let ie = RawIe::decode(buf)?;
            if ie.ie_type == IeType::UrrId as u16 && ie.data.len() >= 4 {
                let mut data = ie.data;
                urr_id = data.get_u32();
            }
        }
        Ok(Self { urr_id })
    }
}

/// Usage Report (Session Report) - grouped IE in Session Report Request
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageReportSrr {
    pub urr_id: u32,
    pub ur_seqn: Option<u32>,
    pub usage_report_trigger: Option<u32>,
    pub volume_measurement: Option<VolumeMeasurement>,
    pub duration_measurement: Option<u32>,
    pub start_time: Option<u32>,
    pub end_time: Option<u32>,
}

impl UsageReportSrr {
    pub fn new(urr_id: u32) -> Self {
        Self {
            urr_id,
            ur_seqn: None,
            usage_report_trigger: None,
            volume_measurement: None,
            duration_measurement: None,
            start_time: None,
            end_time: None,
        }
    }

    pub fn encode(&self, buf: &mut BytesMut) {
        use crate::ie::{encode_u32_ie, IeHeader, IeType};

        encode_u32_ie(buf, IeType::UrrId, self.urr_id);

        if let Some(seqn) = self.ur_seqn {
            encode_u32_ie(buf, IeType::UrSeqn, seqn);
        }

        if let Some(trigger) = self.usage_report_trigger {
            let header = IeHeader::new(IeType::UsageReportTrigger as u16, 3);
            header.encode(buf);
            buf.put_u8((trigger >> 16) as u8);
            buf.put_u8((trigger >> 8) as u8);
            buf.put_u8(trigger as u8);
        }

        if let Some(vm) = &self.volume_measurement {
            let mut vm_buf = BytesMut::new();
            vm.encode(&mut vm_buf);
            let header = IeHeader::new(IeType::VolumeMeasurement as u16, vm_buf.len() as u16);
            header.encode(buf);
            buf.put_slice(&vm_buf);
        }

        if let Some(dm) = self.duration_measurement {
            encode_u32_ie(buf, IeType::DurationMeasurement, dm);
        }

        if let Some(st) = self.start_time {
            encode_u32_ie(buf, IeType::StartTime, st);
        }

        if let Some(et) = self.end_time {
            encode_u32_ie(buf, IeType::EndTime, et);
        }
    }

    pub fn decode(buf: &mut Bytes) -> PfcpResult<Self> {
        use crate::ie::{IeHeader, IeType, RawIe};

        let mut urr_id = 0u32;
        let mut ur_seqn = None;
        let mut usage_report_trigger = None;
        let mut volume_measurement = None;
        let mut duration_measurement = None;
        let mut start_time = None;
        let mut end_time = None;

        while buf.remaining() >= IeHeader::LEN {
            let ie = RawIe::decode(buf)?;
            match ie.ie_type {
                t if t == IeType::UrrId as u16 => {
                    if ie.data.len() >= 4 {
                        let mut data = ie.data;
                        urr_id = data.get_u32();
                    }
                }
                t if t == IeType::UrSeqn as u16 => {
                    if ie.data.len() >= 4 {
                        let mut data = ie.data;
                        ur_seqn = Some(data.get_u32());
                    }
                }
                t if t == IeType::UsageReportTrigger as u16 => {
                    let data = &ie.data;
                    // Usage Report Trigger is at least 2 octets (3 from Rel-16).
                    // A zero-length payload must be rejected rather than indexing
                    // data[0] and panicking on attacker-controlled input.
                    let val = match data.len() {
                        0 => {
                            return Err(PfcpError::BufferTooShort {
                                needed: 1,
                                available: 0,
                            });
                        }
                        1 => data[0] as u32,
                        2 => ((data[0] as u32) << 8) | (data[1] as u32),
                        _ => ((data[0] as u32) << 16) | ((data[1] as u32) << 8) | (data[2] as u32),
                    };
                    usage_report_trigger = Some(val);
                }
                t if t == IeType::VolumeMeasurement as u16 => {
                    let mut data = ie.data;
                    volume_measurement = Some(VolumeMeasurement::decode(&mut data)?);
                }
                t if t == IeType::DurationMeasurement as u16 => {
                    if ie.data.len() >= 4 {
                        let mut data = ie.data;
                        duration_measurement = Some(data.get_u32());
                    }
                }
                t if t == IeType::StartTime as u16 => {
                    if ie.data.len() >= 4 {
                        let mut data = ie.data;
                        start_time = Some(data.get_u32());
                    }
                }
                t if t == IeType::EndTime as u16 => {
                    if ie.data.len() >= 4 {
                        let mut data = ie.data;
                        end_time = Some(data.get_u32());
                    }
                }
                _ => {}
            }
        }

        Ok(Self {
            urr_id,
            ur_seqn,
            usage_report_trigger,
            volume_measurement,
            duration_measurement,
            start_time,
            end_time,
        })
    }
}

/// Downlink Data Report - grouped IE in Session Report Request
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownlinkDataReport {
    pub pdr_id: u16,
}

impl DownlinkDataReport {
    pub fn new(pdr_id: u16) -> Self {
        Self { pdr_id }
    }

    pub fn encode(&self, buf: &mut BytesMut) {
        use crate::ie::{encode_u16_ie, IeType};
        encode_u16_ie(buf, IeType::PdrId, self.pdr_id);
    }

    pub fn decode(buf: &mut Bytes) -> PfcpResult<Self> {
        use crate::ie::{IeHeader, IeType, RawIe};
        let mut pdr_id = 0u16;
        while buf.remaining() >= IeHeader::LEN {
            let ie = RawIe::decode(buf)?;
            if ie.ie_type == IeType::PdrId as u16 && ie.data.len() >= 2 {
                let mut data = ie.data;
                pdr_id = data.get_u16();
            }
        }
        Ok(Self { pdr_id })
    }
}

/// Node Report Type (TS 29.244 §8.2.91) — octet 5 flag bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NodeReportType {
    pub upfr: bool, // User Plane Path Failure Report (bit 1)
    pub uprr: bool, // User Plane Path Recovery Report (bit 2)
    pub ckdr: bool, // Clock Drift Report (bit 3)
    pub gpqr: bool, // GTP-U Path QoS Report (bit 4)
}

impl NodeReportType {
    pub fn encode(&self, buf: &mut BytesMut) {
        let octet = (self.upfr as u8)
            | ((self.uprr as u8) << 1)
            | ((self.ckdr as u8) << 2)
            | ((self.gpqr as u8) << 3);
        buf.put_u8(octet);
    }

    pub fn decode(data: &[u8]) -> PfcpResult<Self> {
        let octet = data.first().copied().ok_or(PfcpError::BufferTooShort {
            needed: 1,
            available: 0,
        })?;
        Ok(Self {
            upfr: octet & 0x01 != 0,
            uprr: octet & 0x02 != 0,
            ckdr: octet & 0x04 != 0,
            gpqr: octet & 0x08 != 0,
        })
    }
}

/// Remote GTP-U Peer (TS 29.244 §8.2.70, Figure 8.2.70-1).
///
/// The V4/V6 address plus the optional Destination Interface, Network Instance
/// and Recovery Timestamp fields (DI/NI/RTS flags). Each optional field is only
/// emitted when it is `Some`, so a peer built from just an address encodes to
/// exactly the octets it always did. The DI/NI fields matter to the GTP-U path
/// QoS IEs (238/239, 271), where the Remote GTP-U Peer "includes the network
/// instance used towards the remote GTP-U peer if available".
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RemoteGtpUPeer {
    pub ipv4: Option<[u8; 4]>,
    pub ipv6: Option<[u8; 16]>,
    /// DI: the Destination Interface value (§8.2.24 octet 5, low nibble).
    pub destination_interface: Option<u8>,
    /// NI: the Network Instance octets (§8.2.4 encoding).
    pub network_instance: Option<Vec<u8>>,
    /// RTS: the remote peer's Recovery Timestamp (NTP seconds).
    pub recovery_time_stamp: Option<u32>,
}

impl RemoteGtpUPeer {
    /// TS 29.244 §8.2.70 (Figure 8.2.70-1), octet 5: bit 1 V6, bit 2 V4, bit 3 DI,
    /// bit 4 NI, bit 5 RTS; the fields follow in that figure order (IPv4 before
    /// IPv6, #1028 review B1: the two address bits were once swapped). DI and NI
    /// are each preceded by a 2-octet length.
    pub fn encode(&self, buf: &mut BytesMut) {
        let flags = (self.ipv6.is_some() as u8)
            | ((self.ipv4.is_some() as u8) << 1)
            | ((self.destination_interface.is_some() as u8) << 2)
            | ((self.network_instance.is_some() as u8) << 3)
            | ((self.recovery_time_stamp.is_some() as u8) << 4);
        buf.put_u8(flags);
        if let Some(v4) = self.ipv4 {
            buf.put_slice(&v4);
        }
        if let Some(v6) = self.ipv6 {
            buf.put_slice(&v6);
        }
        if let Some(di) = self.destination_interface {
            buf.put_u16(1);
            buf.put_u8(di & 0x0f);
        }
        if let Some(ni) = &self.network_instance {
            buf.put_u16(ni.len() as u16);
            buf.put_slice(ni);
        }
        if let Some(rts) = self.recovery_time_stamp {
            buf.put_u32(rts);
        }
    }

    pub fn decode(data: &[u8]) -> PfcpResult<Self> {
        fn need(buf: &Bytes, n: usize) -> PfcpResult<()> {
            if buf.remaining() < n {
                return Err(PfcpError::BufferTooShort {
                    needed: n,
                    available: buf.remaining(),
                });
            }
            Ok(())
        }
        let mut buf = Bytes::copy_from_slice(data);
        need(&buf, 1)?;
        let flags = buf.get_u8();
        let mut peer = RemoteGtpUPeer::default();
        if flags & 0x02 != 0 {
            need(&buf, 4)?;
            let mut a = [0u8; 4];
            buf.copy_to_slice(&mut a);
            peer.ipv4 = Some(a);
        }
        if flags & 0x01 != 0 {
            need(&buf, 16)?;
            let mut a = [0u8; 16];
            buf.copy_to_slice(&mut a);
            peer.ipv6 = Some(a);
        }
        // DI / NI / RTS. The pre-#1386 decoder ignored everything after the
        // addresses, so a peer whose trailing fields are truncated or empty
        // still decodes (to its addresses, as it always did) rather than
        // failing the whole report: only complete fields are taken.
        let mut rest = buf;
        if flags & 0x04 != 0 {
            match take_lv(&mut rest) {
                Some(di) if !di.is_empty() => peer.destination_interface = Some(di[0] & 0x0f),
                _ => return Ok(peer),
            }
        }
        if flags & 0x08 != 0 {
            match take_lv(&mut rest) {
                Some(ni) => peer.network_instance = Some(ni.to_vec()),
                None => return Ok(peer),
            }
        }
        if flags & 0x10 != 0 && rest.remaining() >= 4 {
            peer.recovery_time_stamp = Some(rest.get_u32());
        }
        Ok(peer)
    }
}

/// A 2-octet-length-prefixed field of the Remote GTP-U Peer, or `None` when
/// the length or the field is truncated.
fn take_lv(buf: &mut Bytes) -> Option<Bytes> {
    if buf.remaining() < 2 {
        return None;
    }
    let len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
    if buf.remaining() < 2 + len {
        return None;
    }
    buf.advance(2);
    Some(buf.copy_to_bytes(len))
}

/// User Plane Path Failure Report grouped IE (TS 29.244 §7.4.5.1.2): one or
/// more Remote GTP-U Peer IEs identifying the peers whose path failed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UserPlanePathFailureReport {
    pub remote_gtpu_peers: Vec<RemoteGtpUPeer>,
}

impl UserPlanePathFailureReport {
    pub fn encode(&self, buf: &mut BytesMut) {
        use crate::ie::{IeHeader, IeType};
        for peer in &self.remote_gtpu_peers {
            let mut peer_buf = BytesMut::new();
            peer.encode(&mut peer_buf);
            IeHeader::new(IeType::RemoteGtpUPeer as u16, peer_buf.len() as u16).encode(buf);
            buf.put_slice(&peer_buf);
        }
    }

    pub fn decode(data: &[u8]) -> PfcpResult<Self> {
        use crate::ie::{IeType, RawIe};
        let mut buf = Bytes::copy_from_slice(data);
        let mut remote_gtpu_peers = Vec::new();
        while buf.remaining() >= 4 {
            let ie = RawIe::decode(&mut buf)?;
            if ie.ie_type == IeType::RemoteGtpUPeer as u16 {
                remote_gtpu_peers.push(RemoteGtpUPeer::decode(&ie.data)?);
            }
        }
        Ok(Self { remote_gtpu_peers })
    }
}

/// PFCP Association Release Request (TS 29.244 §8.2.47) — octet 5 flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PfcpAssociationReleaseRequest {
    pub sarr: bool, // Service Association Release Request (bit 1)
    pub urss: bool, // UP function Reports Stop of Sending (bit 2)
}

impl PfcpAssociationReleaseRequest {
    pub fn encode(&self, buf: &mut BytesMut) {
        buf.put_u8((self.sarr as u8) | ((self.urss as u8) << 1));
    }

    pub fn decode(data: &[u8]) -> PfcpResult<Self> {
        let octet = data.first().copied().ok_or(PfcpError::BufferTooShort {
            needed: 1,
            available: 0,
        })?;
        Ok(Self {
            sarr: octet & 0x01 != 0,
            urss: octet & 0x02 != 0,
        })
    }
}

/// Graceful Release Period (TS 29.244 §8.2.48) — octet 5: timer unit (bits
/// 6-8) and binary-coded timer value (bits 1-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GracefulReleasePeriod {
    pub timer_value: u8, // 0..31
    pub timer_unit: u8,  // 0..7
}

impl GracefulReleasePeriod {
    pub fn encode(&self, buf: &mut BytesMut) {
        buf.put_u8((self.timer_value & 0x1f) | ((self.timer_unit & 0x07) << 5));
    }

    pub fn decode(data: &[u8]) -> PfcpResult<Self> {
        let octet = data.first().copied().ok_or(PfcpError::BufferTooShort {
            needed: 1,
            available: 0,
        })?;
        Ok(Self {
            timer_value: octet & 0x1f,
            timer_unit: (octet >> 5) & 0x07,
        })
    }
}

/// Application ID (TS 29.244 §8.2.6, IE type 24). An OctetString referencing an
/// application detection filter in the UP function (its value may represent an
/// application such as a list of URLs).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ApplicationId(pub Vec<u8>);

impl ApplicationId {
    pub fn new(value: impl Into<Vec<u8>>) -> Self {
        Self(value.into())
    }

    pub fn encode(&self, buf: &mut BytesMut) {
        buf.put_slice(&self.0);
    }

    pub fn decode(data: &[u8]) -> PfcpResult<Self> {
        Ok(Self(data.to_vec()))
    }
}

/// PFD Contents (TS 29.244 §8.2.39, IE type 61). Describes one PFD as a set of
/// optional, individually-flagged properties. Octet 5 carries the presence
/// flags, octet 6 is spare, then each present property is encoded as a 2-octet
/// length followed by its OctetString value, in the fixed field order
/// FD, URL, DN, CP, DNP, AFD, AURL, ADNP (Figure 8.2.39-1).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PfdContents {
    /// Flow Description (FD, octet-5 bit 1).
    pub flow_description: Option<Vec<u8>>,
    /// URL (URL, octet-5 bit 2).
    pub url: Option<Vec<u8>>,
    /// Domain Name (DN, octet-5 bit 3).
    pub domain_name: Option<Vec<u8>>,
    /// Custom PFD Content (CP, octet-5 bit 4).
    pub custom_pfd_content: Option<Vec<u8>>,
    /// Domain Name Protocol (DNP, octet-5 bit 5). Per spec, presence of DNP
    /// also requires the Domain Name field to be present.
    pub domain_name_protocol: Option<Vec<u8>>,
    /// Additional Flow Description (AFD, octet-5 bit 6).
    pub additional_flow_description: Option<Vec<u8>>,
    /// Additional URL (AURL, octet-5 bit 7).
    pub additional_url: Option<Vec<u8>>,
    /// Additional Domain Name and Domain Name Protocol (ADNP, octet-5 bit 8).
    pub additional_domain_name_and_protocol: Option<Vec<u8>>,
}

impl PfdContents {
    pub fn encode(&self, buf: &mut BytesMut) {
        // Each present property is written as a 2-octet length followed by its
        // value, in spec field order.
        fn put_lv(buf: &mut BytesMut, value: &Option<Vec<u8>>) {
            if let Some(v) = value {
                buf.put_u16(v.len() as u16);
                buf.put_slice(v);
            }
        }

        let mut flags = 0u8;
        if self.flow_description.is_some() {
            flags |= 0x01;
        }
        if self.url.is_some() {
            flags |= 0x02;
        }
        if self.domain_name.is_some() {
            flags |= 0x04;
        }
        if self.custom_pfd_content.is_some() {
            flags |= 0x08;
        }
        if self.domain_name_protocol.is_some() {
            flags |= 0x10;
        }
        if self.additional_flow_description.is_some() {
            flags |= 0x20;
        }
        if self.additional_url.is_some() {
            flags |= 0x40;
        }
        if self.additional_domain_name_and_protocol.is_some() {
            flags |= 0x80;
        }

        buf.put_u8(flags);
        buf.put_u8(0); // octet 6: spare

        put_lv(buf, &self.flow_description);
        put_lv(buf, &self.url);
        put_lv(buf, &self.domain_name);
        put_lv(buf, &self.custom_pfd_content);
        put_lv(buf, &self.domain_name_protocol);
        put_lv(buf, &self.additional_flow_description);
        put_lv(buf, &self.additional_url);
        put_lv(buf, &self.additional_domain_name_and_protocol);
    }

    pub fn decode(data: &[u8]) -> PfcpResult<Self> {
        // Read a 2-octet length-prefixed OctetString.
        fn read_lv(buf: &mut Bytes) -> PfcpResult<Vec<u8>> {
            if buf.remaining() < 2 {
                return Err(PfcpError::BufferTooShort {
                    needed: 2,
                    available: buf.remaining(),
                });
            }
            let len = buf.get_u16() as usize;
            if buf.remaining() < len {
                return Err(PfcpError::BufferTooShort {
                    needed: len,
                    available: buf.remaining(),
                });
            }
            Ok(buf.copy_to_bytes(len).to_vec())
        }

        let mut buf = Bytes::copy_from_slice(data);
        if buf.remaining() < 2 {
            return Err(PfcpError::BufferTooShort {
                needed: 2,
                available: buf.remaining(),
            });
        }
        let flags = buf.get_u8();
        let _spare = buf.get_u8();

        let mut contents = PfdContents::default();
        if flags & 0x01 != 0 {
            contents.flow_description = Some(read_lv(&mut buf)?);
        }
        if flags & 0x02 != 0 {
            contents.url = Some(read_lv(&mut buf)?);
        }
        if flags & 0x04 != 0 {
            contents.domain_name = Some(read_lv(&mut buf)?);
        }
        if flags & 0x08 != 0 {
            contents.custom_pfd_content = Some(read_lv(&mut buf)?);
        }
        if flags & 0x10 != 0 {
            contents.domain_name_protocol = Some(read_lv(&mut buf)?);
        }
        if flags & 0x20 != 0 {
            contents.additional_flow_description = Some(read_lv(&mut buf)?);
        }
        if flags & 0x40 != 0 {
            contents.additional_url = Some(read_lv(&mut buf)?);
        }
        if flags & 0x80 != 0 {
            contents.additional_domain_name_and_protocol = Some(read_lv(&mut buf)?);
        }
        Ok(contents)
    }
}

/// PFD context (TS 29.244 §7.4.3.1, Table 7.4.3.1-3, IE type 59). Grouped IE
/// carrying one or more PFD Contents IEs describing the PFDs of an application.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PfdContext {
    pub pfd_contents: Vec<PfdContents>,
}

impl PfdContext {
    pub fn encode(&self, buf: &mut BytesMut) {
        use crate::ie::{IeHeader, IeType};
        for contents in &self.pfd_contents {
            let mut inner = BytesMut::new();
            contents.encode(&mut inner);
            IeHeader::new(IeType::PfdContents as u16, inner.len() as u16).encode(buf);
            buf.put_slice(&inner);
        }
    }

    pub fn decode(data: &[u8]) -> PfcpResult<Self> {
        use crate::ie::{IeType, RawIe};
        let mut buf = Bytes::copy_from_slice(data);
        let mut pfd_contents = Vec::new();
        while buf.remaining() >= 4 {
            let ie = RawIe::decode(&mut buf)?;
            if ie.ie_type == IeType::PfdContents as u16 {
                pfd_contents.push(PfdContents::decode(&ie.data)?);
            }
        }
        Ok(Self { pfd_contents })
    }
}

/// Application ID's PFDs (TS 29.244 §7.4.3.1, Table 7.4.3.1-2, IE type 58).
/// Grouped IE binding one Application ID (mandatory) to zero or more PFD
/// context IEs. Absence of any PFD context instructs the UP function to delete
/// all PFDs stored for the Application ID (§6.2.5.3).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ApplicationIdsPfds {
    pub application_id: ApplicationId,
    pub pfd_contexts: Vec<PfdContext>,
}

impl ApplicationIdsPfds {
    pub fn encode(&self, buf: &mut BytesMut) {
        use crate::ie::{IeHeader, IeType};
        let mut app_buf = BytesMut::new();
        self.application_id.encode(&mut app_buf);
        IeHeader::new(IeType::ApplicationId as u16, app_buf.len() as u16).encode(buf);
        buf.put_slice(&app_buf);

        for ctx in &self.pfd_contexts {
            let mut inner = BytesMut::new();
            ctx.encode(&mut inner);
            IeHeader::new(IeType::PfdContext as u16, inner.len() as u16).encode(buf);
            buf.put_slice(&inner);
        }
    }

    pub fn decode(data: &[u8]) -> PfcpResult<Self> {
        use crate::ie::{IeType, RawIe};
        let mut buf = Bytes::copy_from_slice(data);
        let mut application_id = None;
        let mut pfd_contexts = Vec::new();
        while buf.remaining() >= 4 {
            let ie = RawIe::decode(&mut buf)?;
            match ie.ie_type {
                t if t == IeType::ApplicationId as u16 => {
                    application_id = Some(ApplicationId::decode(&ie.data)?);
                }
                t if t == IeType::PfdContext as u16 => {
                    pfd_contexts.push(PfdContext::decode(&ie.data)?);
                }
                _ => {}
            }
        }
        Ok(Self {
            application_id: application_id
                .ok_or_else(|| PfcpError::MissingMandatoryIe("Application ID".to_string()))?,
            pfd_contexts,
        })
    }
}

/// PFD Partial Failure Information (TS 29.244 §7.4.3.2, Table 7.4.3.2-2, IE
/// type 397). Reports, per Application ID, the failure cause when partial
/// acceptance of a PFD Management Request is signalled (§5.42). Both the
/// Application ID and the Failure Cause inner IEs are mandatory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PfdPartialFailureInformation {
    pub application_id: ApplicationId,
    pub failure_cause: PfcpCause,
}

impl PfdPartialFailureInformation {
    pub fn encode(&self, buf: &mut BytesMut) {
        use crate::ie::{encode_u8_ie, IeHeader, IeType};
        let mut app_buf = BytesMut::new();
        self.application_id.encode(&mut app_buf);
        IeHeader::new(IeType::ApplicationId as u16, app_buf.len() as u16).encode(buf);
        buf.put_slice(&app_buf);

        encode_u8_ie(buf, IeType::Cause, self.failure_cause as u8);
    }

    pub fn decode(data: &[u8]) -> PfcpResult<Self> {
        use crate::ie::{IeType, RawIe};
        let mut buf = Bytes::copy_from_slice(data);
        let mut application_id = None;
        let mut failure_cause = None;
        while buf.remaining() >= 4 {
            let ie = RawIe::decode(&mut buf)?;
            match ie.ie_type {
                t if t == IeType::ApplicationId as u16 => {
                    application_id = Some(ApplicationId::decode(&ie.data)?);
                }
                t if t == IeType::Cause as u16 => {
                    if !ie.data.is_empty() {
                        failure_cause = Some(PfcpCause::from_wire(ie.data[0]));
                    }
                }
                _ => {}
            }
        }
        Ok(Self {
            application_id: application_id
                .ok_or_else(|| PfcpError::MissingMandatoryIe("Application ID".to_string()))?,
            failure_cause: failure_cause
                .ok_or_else(|| PfcpError::MissingMandatoryIe("Failure Cause".to_string()))?,
        })
    }
}

/// FQ-CSID Node-ID Type (TS 29.244 §8.2.43, octet 5 bits 8-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FqCsidNodeIdType {
    /// Node-Address is a 4-octet global-unicast IPv4 address.
    Ipv4 = 0,
    /// Node-Address is a 16-octet global-unicast IPv6 address.
    Ipv6 = 1,
    /// 4-octet field: most-significant 20 bits = MCC*1000 + MNC, least-
    /// significant 12 bits = operator-assigned value.
    Other = 2,
}

impl TryFrom<u8> for FqCsidNodeIdType {
    type Error = PfcpError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Ipv4),
            1 => Ok(Self::Ipv6),
            2 => Ok(Self::Other),
            _ => Err(PfcpError::InvalidFormat(format!(
                "FQ-CSID Node-ID Type {value}"
            ))),
        }
    }
}

/// FQ-CSID Node Type (TS 29.244 §8.2.43, Table 8.2.43-2, octet q+2 bits 4-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FqCsidNodeType {
    Mme = 0,
    SgwC = 1,
    PgwCSmf = 2,
    Epdg = 3,
    Twan = 4,
    PgwUSgwUUpf = 5,
}

impl TryFrom<u8> for FqCsidNodeType {
    type Error = PfcpError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Mme),
            1 => Ok(Self::SgwC),
            2 => Ok(Self::PgwCSmf),
            3 => Ok(Self::Epdg),
            4 => Ok(Self::Twan),
            5 => Ok(Self::PgwUSgwUUpf),
            _ => Err(PfcpError::InvalidFormat(format!(
                "FQ-CSID Node Type {value}"
            ))),
        }
    }
}

/// FQ-CSID (TS 29.244 §8.2.43, IE type 65). Octet 5 packs the Node-ID Type
/// (bits 8-5) and the Number of CSIDs (bits 4-1); the Node-Address follows
/// (4 octets for Ipv4/Other, 16 for Ipv6); then each 2-octet CSID; then a
/// trailing octet whose low nibble is the Node Type (Table 8.2.43-2). The
/// Node Type octet is normative in TS 29.244 (k00) but legacy senders /
/// GTPv2 omit it, so decode tolerates its absence (`node_type = None`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FqCsid {
    pub node_id_type: FqCsidNodeIdType,
    pub ipv4_addr: Option<[u8; 4]>,
    pub ipv6_addr: Option<[u8; 16]>,
    pub csids: Vec<u16>,
    pub node_type: Option<FqCsidNodeType>,
}

impl FqCsid {
    /// IPv4 FQ-CSID with the (normative) Node Type octet present.
    pub fn new_ipv4(addr: [u8; 4], csids: Vec<u16>, node_type: FqCsidNodeType) -> Self {
        Self {
            node_id_type: FqCsidNodeIdType::Ipv4,
            ipv4_addr: Some(addr),
            ipv6_addr: None,
            csids,
            node_type: Some(node_type),
        }
    }

    /// IPv6 FQ-CSID with the (normative) Node Type octet present.
    pub fn new_ipv6(addr: [u8; 16], csids: Vec<u16>, node_type: FqCsidNodeType) -> Self {
        Self {
            node_id_type: FqCsidNodeIdType::Ipv6,
            ipv4_addr: None,
            ipv6_addr: Some(addr),
            csids,
            node_type: Some(node_type),
        }
    }

    pub fn encode(&self, buf: &mut BytesMut) {
        // Number of CSIDs is a 4-bit field; cap at 15.
        let n = self.csids.len().min(0x0F);
        buf.put_u8(((self.node_id_type as u8) << 4) | (n as u8));

        match self.node_id_type {
            FqCsidNodeIdType::Ipv4 | FqCsidNodeIdType::Other => {
                if let Some(addr) = &self.ipv4_addr {
                    buf.put_slice(addr);
                }
            }
            FqCsidNodeIdType::Ipv6 => {
                if let Some(addr) = &self.ipv6_addr {
                    buf.put_slice(addr);
                }
            }
        }

        for csid in self.csids.iter().take(n) {
            buf.put_u16(*csid);
        }

        if let Some(node_type) = self.node_type {
            buf.put_u8((node_type as u8) & 0x0F);
        }
    }

    pub fn decode(data: &[u8]) -> PfcpResult<Self> {
        let mut buf = Bytes::copy_from_slice(data);
        if buf.remaining() < 1 {
            return Err(PfcpError::BufferTooShort {
                needed: 1,
                available: buf.remaining(),
            });
        }
        let octet5 = buf.get_u8();
        let node_id_type = FqCsidNodeIdType::try_from(octet5 >> 4)?;
        let num_csids = (octet5 & 0x0F) as usize;

        let mut ipv4_addr = None;
        let mut ipv6_addr = None;
        match node_id_type {
            FqCsidNodeIdType::Ipv4 | FqCsidNodeIdType::Other => {
                if buf.remaining() < 4 {
                    return Err(PfcpError::BufferTooShort {
                        needed: 4,
                        available: buf.remaining(),
                    });
                }
                let mut a = [0u8; 4];
                buf.copy_to_slice(&mut a);
                ipv4_addr = Some(a);
            }
            FqCsidNodeIdType::Ipv6 => {
                if buf.remaining() < 16 {
                    return Err(PfcpError::BufferTooShort {
                        needed: 16,
                        available: buf.remaining(),
                    });
                }
                let mut a = [0u8; 16];
                buf.copy_to_slice(&mut a);
                ipv6_addr = Some(a);
            }
        }

        let mut csids = Vec::with_capacity(num_csids);
        for _ in 0..num_csids {
            if buf.remaining() < 2 {
                return Err(PfcpError::BufferTooShort {
                    needed: 2,
                    available: buf.remaining(),
                });
            }
            csids.push(buf.get_u16());
        }

        // Trailing Node Type octet is normative but legacy senders omit it;
        // tolerate absence and ignore reserved values (6-15 => None).
        let node_type = if buf.remaining() >= 1 {
            FqCsidNodeType::try_from(buf.get_u8() & 0x0F).ok()
        } else {
            None
        };

        Ok(Self {
            node_id_type,
            ipv4_addr,
            ipv6_addr,
            csids,
            node_type,
        })
    }
}

/// Group Id (TS 29.244 §8.2.198, IE type 291). Opaque octet string.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GroupId(pub Vec<u8>);

impl GroupId {
    pub fn new(value: impl Into<Vec<u8>>) -> Self {
        Self(value.into())
    }

    pub fn encode(&self, buf: &mut BytesMut) {
        buf.put_slice(&self.0);
    }

    pub fn decode(data: &[u8]) -> PfcpResult<Self> {
        Ok(Self(data.to_vec()))
    }
}

/// CP IP Address (TS 29.244 §8.2.199, IE type 292). Octet 5 flags: bit 1 = V6,
/// bit 2 = V4; the IPv4 address (when present) precedes the IPv6 address.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CpIpAddress {
    pub ipv4: Option<[u8; 4]>,
    pub ipv6: Option<[u8; 16]>,
}

impl CpIpAddress {
    pub fn encode(&self, buf: &mut BytesMut) {
        let flags = (self.ipv6.is_some() as u8) | ((self.ipv4.is_some() as u8) << 1);
        buf.put_u8(flags);
        if let Some(addr) = &self.ipv4 {
            buf.put_slice(addr);
        }
        if let Some(addr) = &self.ipv6 {
            buf.put_slice(addr);
        }
    }

    pub fn decode(data: &[u8]) -> PfcpResult<Self> {
        let mut buf = Bytes::copy_from_slice(data);
        if buf.remaining() < 1 {
            return Err(PfcpError::BufferTooShort {
                needed: 1,
                available: 0,
            });
        }
        let flags = buf.get_u8();
        let mut out = CpIpAddress::default();
        if flags & 0x02 != 0 {
            if buf.remaining() < 4 {
                return Err(PfcpError::BufferTooShort {
                    needed: 4,
                    available: buf.remaining(),
                });
            }
            let mut a = [0u8; 4];
            buf.copy_to_slice(&mut a);
            out.ipv4 = Some(a);
        }
        if flags & 0x01 != 0 {
            if buf.remaining() < 16 {
                return Err(PfcpError::BufferTooShort {
                    needed: 16,
                    available: buf.remaining(),
                });
            }
            let mut a = [0u8; 16];
            buf.copy_to_slice(&mut a);
            out.ipv6 = Some(a);
        }
        Ok(out)
    }
}

/// Alternative SMF IP Address (TS 29.244 §8.2.129, IE type 178). Octet 5
/// flags: bit 1 = V6, bit 2 = V4, bit 3 = PPE (PFCP Pull Equivalent); the
/// IPv4 address (when present) precedes the IPv6 address.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AlternativeSmfIpAddress {
    pub ipv4: Option<[u8; 4]>,
    pub ipv6: Option<[u8; 16]>,
    pub ppe: bool,
}

impl AlternativeSmfIpAddress {
    pub fn encode(&self, buf: &mut BytesMut) {
        let flags = (self.ipv6.is_some() as u8)
            | ((self.ipv4.is_some() as u8) << 1)
            | ((self.ppe as u8) << 2);
        buf.put_u8(flags);
        if let Some(addr) = &self.ipv4 {
            buf.put_slice(addr);
        }
        if let Some(addr) = &self.ipv6 {
            buf.put_slice(addr);
        }
    }

    pub fn decode(data: &[u8]) -> PfcpResult<Self> {
        let mut buf = Bytes::copy_from_slice(data);
        if buf.remaining() < 1 {
            return Err(PfcpError::BufferTooShort {
                needed: 1,
                available: 0,
            });
        }
        let flags = buf.get_u8();
        let mut out = AlternativeSmfIpAddress {
            ppe: flags & 0x04 != 0,
            ..Default::default()
        };
        if flags & 0x02 != 0 {
            if buf.remaining() < 4 {
                return Err(PfcpError::BufferTooShort {
                    needed: 4,
                    available: buf.remaining(),
                });
            }
            let mut a = [0u8; 4];
            buf.copy_to_slice(&mut a);
            out.ipv4 = Some(a);
        }
        if flags & 0x01 != 0 {
            if buf.remaining() < 16 {
                return Err(PfcpError::BufferTooShort {
                    needed: 16,
                    available: buf.remaining(),
                });
            }
            let mut a = [0u8; 16];
            buf.copy_to_slice(&mut a);
            out.ipv6 = Some(a);
        }
        Ok(out)
    }
}

/// PFCP Session Change Info (TS 29.244 §7.4.7.1, Table 7.4.7.1-2, IE type
/// 290). Grouped IE inside Session Set Modification Request: zero or more
/// PGW-C/SMF FQ-CSID / Group Id / CP IP Address IEs plus a mandatory
/// Alternative SMF IP Address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PfcpSessionChangeInfo {
    pub pgw_c_smf_fq_csids: Vec<FqCsid>,
    pub group_ids: Vec<GroupId>,
    pub cp_ip_addresses: Vec<CpIpAddress>,
    pub alternative_smf_ip_address: AlternativeSmfIpAddress,
}

impl PfcpSessionChangeInfo {
    pub fn encode(&self, buf: &mut BytesMut) {
        use crate::ie::{IeHeader, IeType};
        for fq in &self.pgw_c_smf_fq_csids {
            let mut inner = BytesMut::new();
            fq.encode(&mut inner);
            IeHeader::new(IeType::FqCsid as u16, inner.len() as u16).encode(buf);
            buf.put_slice(&inner);
        }
        for gid in &self.group_ids {
            let mut inner = BytesMut::new();
            gid.encode(&mut inner);
            IeHeader::new(IeType::GroupId as u16, inner.len() as u16).encode(buf);
            buf.put_slice(&inner);
        }
        for cp in &self.cp_ip_addresses {
            let mut inner = BytesMut::new();
            cp.encode(&mut inner);
            IeHeader::new(IeType::CpIpAddress as u16, inner.len() as u16).encode(buf);
            buf.put_slice(&inner);
        }
        let mut inner = BytesMut::new();
        self.alternative_smf_ip_address.encode(&mut inner);
        IeHeader::new(IeType::AlternativeSmfIpAddress as u16, inner.len() as u16).encode(buf);
        buf.put_slice(&inner);
    }

    pub fn decode(data: &[u8]) -> PfcpResult<Self> {
        use crate::ie::{IeType, RawIe};
        let mut buf = Bytes::copy_from_slice(data);
        let mut pgw_c_smf_fq_csids = Vec::new();
        let mut group_ids = Vec::new();
        let mut cp_ip_addresses = Vec::new();
        let mut alternative_smf_ip_address = None;
        while buf.remaining() >= 4 {
            let ie = RawIe::decode(&mut buf)?;
            match ie.ie_type {
                t if t == IeType::FqCsid as u16 => {
                    pgw_c_smf_fq_csids.push(FqCsid::decode(&ie.data)?);
                }
                t if t == IeType::GroupId as u16 => {
                    group_ids.push(GroupId::decode(&ie.data)?);
                }
                t if t == IeType::CpIpAddress as u16 => {
                    cp_ip_addresses.push(CpIpAddress::decode(&ie.data)?);
                }
                t if t == IeType::AlternativeSmfIpAddress as u16 => {
                    alternative_smf_ip_address = Some(AlternativeSmfIpAddress::decode(&ie.data)?);
                }
                _ => {}
            }
        }
        Ok(Self {
            pgw_c_smf_fq_csids,
            group_ids,
            cp_ip_addresses,
            alternative_smf_ip_address: alternative_smf_ip_address.ok_or_else(|| {
                PfcpError::MissingMandatoryIe("Alternative SMF IP Address".to_string())
            })?,
        })
    }
}

// ============================================================================
// 5GS TSC bridge management (TS 29.244 §5.26, issue #321)
// ============================================================================
//
// The SMF-to-UPF half of 5GS-TSN. The IE *identifiers* for all of this were
// already declared in `ie.rs` with zero users; what follows is the codec, and
// `message.rs` carries it on the four messages TS 29.244 puts it on.
//
// The three "TSC Management Information" IEs (199 within a Session Modification
// Request, 200 within its Response, 201 within a Session Report Request) have
// BYTE-IDENTICAL contents — Tables 7.5.4.18-1, 7.5.5.3-1 and 7.5.8.5-1 list the
// same three members — so one type serves all three and the carrier IE type is
// the caller's choice, not the type's. Modelling them as three structs would
// triple the codec to encode the same bytes.

/// Create Bridge/Router Info (TS 29.244 §8.2.140, IE 194).
///
/// One flags octet, sent on a Session Establishment Request to ask the UP
/// function to allocate a port number and report its 5GS User Plane Node ID.
///
/// `bii` requests IEEE TSN bridge information; `rii` requests IETF DetNet router
/// information. They are independent bits, so both, either or neither can be set
/// — and "neither" is a real request that asks for nothing, which is why this is
/// not modelled as an enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CreateBridgeInfoForTsc {
    /// BII (bit 1): Bridge Information Indication — a DS-TT port number and the
    /// related 5GS User Plane Node ID are requested.
    pub bii: bool,
    /// RII (bit 2): Router Information Indication — a PDU-session port number and
    /// the related 5GS User Plane Node ID are requested (DetNet).
    pub rii: bool,
}

impl CreateBridgeInfoForTsc {
    /// Request IEEE TSN bridge information.
    pub fn bridge() -> Self {
        Self {
            bii: true,
            rii: false,
        }
    }

    pub fn encode(&self, buf: &mut BytesMut) {
        buf.put_u8((self.bii as u8) | ((self.rii as u8) << 1));
    }

    /// Decode from the IE payload.
    ///
    /// An EMPTY payload decodes to "neither flag set" rather than an error: the
    /// figure's octet 5 is the only defined octet and a zero-length IE carries no
    /// request, which is the same thing. Erroring would reject a message whose
    /// meaning is unambiguous.
    pub fn decode(data: &[u8]) -> PfcpResult<Self> {
        let flags = data.first().copied().unwrap_or(0);
        Ok(Self {
            bii: flags & 0x01 != 0,
            rii: flags & 0x02 != 0,
        })
    }
}

/// 5GS User Plane Node ID (TS 29.244 §8.2.143, IE 198).
///
/// A flags octet whose BID bit says whether the 8-octet node-ID value follows.
/// For IEEE TSN the value is the Bridge ID of IEEE 802.1Q clause 14.2.5.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FiveGsUserPlaneNodeId {
    /// The node ID, present iff the BID flag was set.
    ///
    /// `Option` rather than a bool plus a value, so a BID flag set with no value
    /// (or a value with the flag clear) cannot be represented and then mis-sent.
    pub node_id: Option<u64>,
}

impl FiveGsUserPlaneNodeId {
    pub fn new(node_id: u64) -> Self {
        Self {
            node_id: Some(node_id),
        }
    }

    pub fn encode(&self, buf: &mut BytesMut) {
        buf.put_u8(u8::from(self.node_id.is_some()));
        if let Some(id) = self.node_id {
            buf.put_u64(id);
        }
    }

    /// Decode from the IE payload.
    ///
    /// The value is read only when BID is set AND eight octets are actually
    /// present. A BID flag with a short value yields `None` rather than a
    /// zero-padded node ID: a bridge ID that is wrong is worse than one that is
    /// missing, because the SMF reports it to the PCF as the bridge's identity.
    pub fn decode(data: &[u8]) -> PfcpResult<Self> {
        let flags = data.first().copied().unwrap_or(0);
        let node_id = if flags & 0x01 != 0 && data.len() >= 9 {
            Some(u64::from_be_bytes([
                data[1], data[2], data[3], data[4], data[5], data[6], data[7], data[8],
            ]))
        } else {
            None
        };
        Ok(Self { node_id })
    }
}

/// Created Bridge/Router Info (TS 29.244 §7.5.3.6, IE 195) — grouped.
///
/// The UP function's answer to a `CreateBridgeInfoForTsc`: the port number it
/// allocated for the PDU session, and its own 5GS User Plane Node ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CreatedBridgeInfoForTsc {
    /// Port Number (IE 196). For TSN this is the DS-TT port number.
    pub port_number: Option<u32>,
    /// 5GS User Plane Node ID (IE 198).
    pub user_plane_node_id: Option<FiveGsUserPlaneNodeId>,
}

impl CreatedBridgeInfoForTsc {
    pub fn encode(&self, buf: &mut BytesMut) {
        use crate::ie::{IeHeader, IeType};

        if let Some(port) = self.port_number {
            // §8.2.141: Length = 4, and for TSN the value is an Unsigned16 in
            // octets 7-8 with 5-6 zero. Encoding the whole u32 big-endian gives
            // exactly that for any port that fits in 16 bits, and stays correct
            // for a DetNet Unsigned32 port.
            let header = IeHeader::new(IeType::DsTtPortNumber as u16, 4);
            header.encode(buf);
            buf.put_u32(port);
        }
        if let Some(node) = &self.user_plane_node_id {
            let mut node_buf = BytesMut::new();
            node.encode(&mut node_buf);
            let header = IeHeader::new(IeType::FivegsUserPlaneNode as u16, node_buf.len() as u16);
            header.encode(buf);
            buf.put_slice(&node_buf);
        }
    }

    pub fn decode(buf: &mut Bytes) -> PfcpResult<Self> {
        use crate::ie::{IeHeader, IeType, RawIe};

        let mut port_number = None;
        let mut user_plane_node_id = None;

        while buf.remaining() >= IeHeader::LEN {
            let ie = RawIe::decode(buf)?;
            match ie.ie_type {
                t if t == IeType::DsTtPortNumber as u16 => {
                    if ie.data.len() >= 4 {
                        let mut data = ie.data;
                        port_number = Some(data.get_u32());
                    }
                }
                t if t == IeType::FivegsUserPlaneNode as u16 => {
                    user_plane_node_id = Some(FiveGsUserPlaneNodeId::decode(&ie.data)?);
                }
                _ => {}
            }
        }

        Ok(Self {
            port_number,
            user_plane_node_id,
        })
    }
}

/// TSC Management Information (TS 29.244 §7.5.4.18 / §7.5.5.3 / §7.5.8.5) —
/// grouped, carried as IE 199, 200 or 201 depending on the message.
///
/// Both containers are OPAQUE octet strings: §8.2.144 and §8.2.182 say they carry
/// a Port management message and a User plane node management message defined in
/// clauses 8 and 9 of TS 24.539. **This tree has no TS 24.539 codec**, so the
/// containers are transported byte-exact and not interpreted — which is the
/// correct behaviour for the SMF (a pure relay between the PCF and the UPF) and a
/// stated ceiling for the UPF.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TscManagementInformation {
    /// Port Management Information Container (IE 202) — the PMIC.
    pub port_management_container: Option<Vec<u8>>,
    /// User Plane Node Management Information Container (IE 266) — the UMIC.
    pub user_plane_node_management_container: Option<Vec<u8>>,
    /// NW-TT Port Number (IE 197). Conditional: the tables require it when a PMIC
    /// is present, because a port container without a port is unattributable.
    pub nw_tt_port_number: Option<u32>,
}

impl TscManagementInformation {
    /// A PMIC for one NW-TT port. The port number is not optional here, since
    /// that is exactly the condition the tables state.
    pub fn port(container: Vec<u8>, nw_tt_port_number: u32) -> Self {
        Self {
            port_management_container: Some(container),
            user_plane_node_management_container: None,
            nw_tt_port_number: Some(nw_tt_port_number),
        }
    }

    /// A UMIC, which is bridge-level and carries no port identity.
    pub fn user_plane_node(container: Vec<u8>) -> Self {
        Self {
            port_management_container: None,
            user_plane_node_management_container: Some(container),
            nw_tt_port_number: None,
        }
    }

    /// Whether this carries anything at all.
    ///
    /// An empty TSC Management Information IE is legal to decode (every member is
    /// O or C) but pointless to send, so senders check this rather than emitting a
    /// four-octet IE that says nothing.
    pub fn is_empty(&self) -> bool {
        self.port_management_container.is_none()
            && self.user_plane_node_management_container.is_none()
            && self.nw_tt_port_number.is_none()
    }

    /// Whether the conditional in Tables 7.5.4.18-1/7.5.5.3-1/7.5.8.5-1 holds:
    /// "When PMIC IE is present, this IE shall contain the related NW-TT Port
    /// Number."
    ///
    /// A PMIC with no port number is the one shape a receiver cannot act on — it
    /// has port configuration and nothing to apply it to — so it is reported
    /// rather than silently accepted.
    pub fn conditional_holds(&self) -> bool {
        self.port_management_container.is_none() || self.nw_tt_port_number.is_some()
    }

    pub fn encode(&self, buf: &mut BytesMut) {
        use crate::ie::{encode_bytes_ie, IeHeader, IeType};

        if let Some(pmic) = &self.port_management_container {
            encode_bytes_ie(buf, IeType::PortManagementInformationContainer, pmic);
        }
        if let Some(umic) = &self.user_plane_node_management_container {
            encode_bytes_ie(
                buf,
                IeType::UserPlaneNodeManagementInformationContainer,
                umic,
            );
        }
        if let Some(port) = self.nw_tt_port_number {
            // §8.2.142: Length = 4, TSN value an Unsigned16 in octets 7-8.
            let header = IeHeader::new(IeType::NwTtPortNumber as u16, 4);
            header.encode(buf);
            buf.put_u32(port);
        }
    }

    pub fn decode(buf: &mut Bytes) -> PfcpResult<Self> {
        use crate::ie::{IeHeader, IeType, RawIe};

        let mut port_management_container = None;
        let mut user_plane_node_management_container = None;
        let mut nw_tt_port_number = None;

        while buf.remaining() >= IeHeader::LEN {
            let ie = RawIe::decode(buf)?;
            match ie.ie_type {
                t if t == IeType::PortManagementInformationContainer as u16 => {
                    port_management_container = Some(ie.data.to_vec());
                }
                t if t == IeType::UserPlaneNodeManagementInformationContainer as u16 => {
                    user_plane_node_management_container = Some(ie.data.to_vec());
                }
                t if t == IeType::NwTtPortNumber as u16 => {
                    if ie.data.len() >= 4 {
                        let mut data = ie.data;
                        nw_tt_port_number = Some(data.get_u32());
                    }
                }
                _ => {}
            }
        }

        Ok(Self {
            port_management_container,
            user_plane_node_management_container,
            nw_tt_port_number,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip_fteid(fteid: &FTeid) -> (Bytes, FTeid) {
        let mut buf = BytesMut::new();
        fteid.encode(&mut buf);
        let encoded = buf.freeze();
        let mut bytes = encoded.clone();
        let decoded = FTeid::decode(&mut bytes).unwrap();
        (encoded, decoded)
    }

    /// A Create URR's Volume Quota survives the wire (issue #59).
    ///
    /// TS 29.244 §8.2.14 has the same structure as the Volume Threshold of §8.2.13,
    /// and before #59 this IE was neither encoded nor decoded here — so a UP function
    /// with a `volume_quota` field to enforce read zero from every conformant request
    /// while looking provisioned.
    ///
    /// A ROUND TRIP, not a field read: sgwud's own mapping test builds the struct
    /// directly, so it passes whether or not the codec carries the IE. Removing the
    /// decode arm left that test green — this is the guard that fails instead.
    #[test]
    fn a_create_urr_carries_its_volume_quota_over_the_wire() {
        let mut urr = CreateUrr::new(
            9,
            MeasurementMethod {
                volum: true,
                ..Default::default()
            },
            ReportingTriggers::default(),
        );
        urr.volume_threshold = Some(VolumeThreshold::new_total(1_000));
        urr.volume_quota = Some(VolumeThreshold {
            tovol: true,
            ulvol: true,
            total_volume: 5_000,
            uplink_volume: 2_000,
            ..Default::default()
        });

        let mut buf = BytesMut::new();
        urr.encode(&mut buf);
        let mut bytes = buf.freeze();
        let decoded = CreateUrr::decode(&mut bytes).expect("a Create URR must decode");

        assert_eq!(decoded.urr_id, 9);
        let quota = decoded
            .volume_quota
            .expect("the Volume Quota must survive encode+decode");
        assert_eq!(quota.total_volume, 5_000);
        assert_eq!(quota.uplink_volume, 2_000);
        assert!(quota.tovol && quota.ulvol && !quota.dlvol);
        assert_eq!(
            decoded.volume_threshold.map(|v| v.total_volume),
            Some(1_000),
            "the Threshold and the Quota are distinct IEs and must not collapse into one"
        );
    }

    #[test]
    fn test_cause_78_redirection_requested_decodes() {
        // Regression: cause 78 is defined in TS 29.244 Table 8.2.1-1 and was
        // already named in smfd's local table, but was absent from this enum.
        // Because every decode site propagated the error with `?`, a real UPF
        // returning 78 made the whole enclosing N4 response unparseable.
        let cause = PfcpCause::try_from(78).expect("cause 78 must decode");
        assert_eq!(cause, PfcpCause::RedirectionRequested);
        assert_eq!(cause.name(), "Redirection Requested");
        // 78 asks the UPF to re-target another SMF: the request was NOT carried out.
        assert!(!cause.is_success());
    }

    #[test]
    fn test_all_ts29244_table_8_2_1_1_causes_decode() {
        // Every value the spec defines up to Rel-20 must round-trip through
        // both TryFrom and the u8 discriminant used by the encode path.
        for value in [
            1u8, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83,
            84, 85, 86, 87, 88, 89, 90, 91, 92,
        ] {
            let cause = PfcpCause::try_from(value)
                .unwrap_or_else(|_| panic!("TS 29.244 cause {value} must decode"));
            assert_eq!(cause as u8, value, "discriminant must equal the wire value");
            assert_ne!(cause.name(), "", "cause {value} needs a name");
        }
    }

    #[test]
    fn test_from_wire_maps_unknown_causes_to_range_semantics() {
        // Both Cause ranges are extendable, so a newer peer may send a value
        // this build does not name. from_wire must keep the accept/reject
        // decision correct instead of failing the message.
        assert_eq!(PfcpCause::from_wire(200), PfcpCause::RequestRejected);
        assert_eq!(PfcpCause::from_wire(64), PfcpCause::RequestRejected);
        assert_eq!(PfcpCause::from_wire(2), PfcpCause::RequestAccepted);
        assert_eq!(PfcpCause::from_wire(63), PfcpCause::RequestAccepted);
        // Known values must still decode exactly, not via the range fallback.
        assert_eq!(PfcpCause::from_wire(78), PfcpCause::RedirectionRequested);
        assert_eq!(PfcpCause::from_wire(1), PfcpCause::RequestAccepted);
        // An unknown rejection value must not be mistaken for success.
        assert!(!PfcpCause::from_wire(200).is_success());
    }

    #[test]
    fn test_fseid_v4_flag_is_bit2_per_ts29244() {
        // TS 29.244 Section 8.2.37: octet 5 bit 2 = V4, bit 1 = V6
        // (opposite of the F-TEID flag order in Section 8.2.3).
        let fseid = FSeid::new_ipv4(0x0102030405060708, [10, 0, 0, 1]);
        let mut buf = BytesMut::new();
        fseid.encode(&mut buf);
        assert_eq!(buf[0], 0x02, "V4 flag must be bit 2 (0x02)");
        assert_eq!(&buf[1..9], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(&buf[9..13], &[10, 0, 0, 1]);

        let fseid6 = FSeid::new_ipv6(1, [0xAB; 16]);
        let mut buf6 = BytesMut::new();
        fseid6.encode(&mut buf6);
        assert_eq!(buf6[0], 0x01, "V6 flag must be bit 1 (0x01)");
    }

    #[test]
    fn test_fseid_round_trip() {
        for fseid in [
            FSeid::new_ipv4(0xCAFEBABE, [192, 168, 0, 1]),
            FSeid::new_ipv6(0x42, [0x20; 16]),
        ] {
            let mut buf = BytesMut::new();
            fseid.encode(&mut buf);
            let mut bytes = buf.freeze();
            let decoded = FSeid::decode(&mut bytes).unwrap();
            assert_eq!(decoded, fseid);
        }
    }

    #[test]
    fn test_fteid_ch0_ipv4_round_trip() {
        let fteid = FTeid::new_ipv4(0x12345678, [10, 0, 0, 1]);
        let (encoded, decoded) = round_trip_fteid(&fteid);
        // flags + TEID + IPv4 address
        assert_eq!(encoded.len(), 9);
        assert_eq!(decoded, fteid);
    }

    #[test]
    fn test_fteid_ch0_ipv6_round_trip() {
        let fteid = FTeid::new_ipv6(0xDEADBEEF, [0xFE; 16]);
        let (encoded, decoded) = round_trip_fteid(&fteid);
        // flags + TEID + IPv6 address
        assert_eq!(encoded.len(), 21);
        assert_eq!(decoded, fteid);
    }

    #[test]
    fn test_fteid_ch1_omits_teid() {
        let fteid = FTeid::new_choose(true, false, None);
        let (encoded, decoded) = round_trip_fteid(&fteid);
        // CH=1: only the flags octet is present on the wire
        assert_eq!(encoded.as_ref(), &[0x05]);
        assert_eq!(decoded, fteid);
    }

    #[test]
    fn test_fteid_ch1_chid_round_trip() {
        let fteid = FTeid::new_choose(true, true, Some(7));
        let (encoded, decoded) = round_trip_fteid(&fteid);
        // CH=1 + CHID: flags octet followed only by the CHOOSE ID
        assert_eq!(encoded.as_ref(), &[0x0F, 0x07]);
        assert_eq!(decoded, fteid);
    }

    #[test]
    fn test_fteid_chid_without_ch_rejected() {
        // CHID flag set without CH is invalid per TS 29.244 Section 8.2.3
        let mut bytes = Bytes::from_static(&[0x09, 0x00, 0x00, 0x00, 0x01, 0x07]);
        assert!(FTeid::decode(&mut bytes).is_err());
    }

    #[test]
    fn test_fteid_ch0_truncated_teid_rejected() {
        let mut bytes = Bytes::from_static(&[0x01, 0x00, 0x00]);
        assert!(FTeid::decode(&mut bytes).is_err());
    }

    #[test]
    fn test_reporting_triggers_all_bits_round_trip() {
        let rt = ReportingTriggers {
            perio: true,
            volth: true,
            timth: true,
            quhti: true,
            start: true,
            stopt: true,
            droth: true,
            liusa: true,
            volqu: true,
            timqu: true,
            envcl: true,
            macar: true,
            eveth: true,
            evequ: true,
            ipmjl: true,
            quvti: true,
            reemr: true,
            upint: true,
        };
        let encoded = rt.encode();
        // 3 octets, spare bits of octet 7 zero
        assert_eq!(encoded, [0xFF, 0xFF, 0x03]);
        assert_eq!(ReportingTriggers::decode(&encoded).unwrap(), rt);
    }

    #[test]
    fn test_reporting_triggers_octet_order() {
        // PERIO is bit 1 of the FIRST wire octet (TS 29.244 Section 8.2.19)
        let rt = ReportingTriggers {
            perio: true,
            ..Default::default()
        };
        assert_eq!(rt.encode(), [0x01, 0x00, 0x00]);
    }

    #[test]
    fn test_reporting_triggers_rel15_two_octets() {
        let rt = ReportingTriggers::decode(&[0x03, 0x01]).unwrap();
        assert!(rt.perio && rt.volth && rt.volqu);
        assert!(!rt.reemr && !rt.upint);
    }

    #[test]
    fn test_reporting_triggers_short_rejected() {
        assert!(ReportingTriggers::decode(&[0x01]).is_err());
    }

    #[test]
    fn test_up_function_features_all_bits_round_trip() {
        let features = UpFunctionFeatures {
            bucp: true,
            ddnd: true,
            dlbd: true,
            trst: true,
            ftup: true,
            pfdm: true,
            heeu: true,
            treu: true,
            empu: true,
            pdiu: true,
            udbc: true,
            quoac: true,
            trace: true,
            frrt: true,
            pfde: true,
            epfar: true,
            dpdra: true,
            adpdp: true,
            ueip: true,
            sset: true,
            mnop: true,
            mte: true,
            bundl: true,
            gcom: true,
            mpas: true,
            rttl: true,
            vtime: true,
            norp: true,
            iptv: true,
            ip6pl: true,
            tscu: true,
            mptcp: true,
            atsss_ll: true,
            qfqm: true,
            gpqm: true,
            mt_edt: true,
            ciot: true,
            ethar: true,
            ddds: true,
            rds: true,
            rttwp: true,
            quasf: true,
            nspoc: true,
            l2tp: true,
            upber: true,
            resps: true,
            iprep: true,
            dnsts: true,
            drqos: true,
            mbsn4: true,
            psuprm: true,
            eppi: true,
            dbdm: true,
            // The octet-13/14 bits grow the IE; this test pins the 8-octet form.
            qmdrm: false,
            un6dm: false,
        };
        let mut buf = BytesMut::new();
        features.encode(&mut buf);
        let encoded = buf.freeze();
        assert_eq!(encoded.len(), UpFunctionFeatures::ENCODED_LEN);
        assert_eq!(
            encoded.as_ref(),
            &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x0F, 0x02]
        );
        let mut bytes = encoded;
        assert_eq!(UpFunctionFeatures::decode(&mut bytes).unwrap(), features);
    }

    #[test]
    fn test_up_function_features_wire_bit_positions() {
        let features = UpFunctionFeatures {
            ftup: true,
            empu: true,
            mnop: true,
            mpas: true,
            ..Default::default()
        };
        let mut buf = BytesMut::new();
        features.encode(&mut buf);
        // FTUP = octet 5 bit 5, EMPU = octet 6 bit 1,
        // MNOP = octet 7 bit 5, MPAS = octet 8 bit 1
        assert_eq!(
            buf.as_ref(),
            &[0x10, 0x01, 0x10, 0x01, 0x00, 0x00, 0x00, 0x00]
        );
    }

    /// #3260: the octets that are there count; the others are features not supported.
    #[test]
    fn up_function_features_of_an_earlier_release_are_accepted() {
        let all = [0x10, 0x01, 0x10, 0x01, 0x02, 0x00];
        for len in 0..=all.len() {
            let f = UpFunctionFeatures::decode(&mut Bytes::copy_from_slice(&all[..len])).unwrap();
            assert_eq!(
                (f.ftup, f.empu, f.mnop, f.mpas, f.qfqm),
                (len > 0, len > 1, len > 2, len > 3, len > 4),
                "{len} octets"
            );
        }
    }

    #[test]
    fn test_up_function_features_six_octets_accepted() {
        // Rel-16 peers send 6 feature octets (no additional octets 11-12)
        let mut bytes = Bytes::from_static(&[0x10, 0x01, 0x00, 0x00, 0x00, 0x00]);
        let features = UpFunctionFeatures::decode(&mut bytes).unwrap();
        assert!(features.ftup && features.empu);
        assert!(!features.drqos);
    }

    /// #1386: TS 29.244 §8.2.25 grew to 12 feature octets (IE octets 5-16) in
    /// Rel-20. A receiver must accept every length a peer may send and ignore
    /// spare bits: 6 (Rel-16), 8 (this tree's default), 10 (with octet 13-14
    /// bits) and 16 (a Rel-20 peer advertising everything).
    #[test]
    fn test_up_function_features_decode_6_8_10_16_octets() {
        // FTUP (5/5) + EMPU (6/1) in every vector; QFQM (9/2) from 8 octets on.
        let six = [0x10, 0x01, 0x00, 0x00, 0x00, 0x00];
        let eight = [0x10, 0x01, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00];
        // + QMDRM (13/3) and UN6DM (14/2).
        let ten = [0x10, 0x01, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x04, 0x02];
        // Every bit of octets 11-16 set: the named ones decode, the rest
        // (RATP..MPQUIC-UDP, the rest of octet 12, the rest of 13-14, 15-16) are ignored.
        let sixteen = [
            0x10, 0x01, 0x00, 0x00, 0x02, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        ];
        let d6 = UpFunctionFeatures::decode(&mut Bytes::copy_from_slice(&six)).unwrap();
        assert!(d6.ftup && d6.empu && !d6.qfqm && !d6.un6dm && !d6.qmdrm);
        let d8 = UpFunctionFeatures::decode(&mut Bytes::copy_from_slice(&eight)).unwrap();
        assert!(d8.ftup && d8.empu && d8.qfqm && !d8.un6dm && !d8.qmdrm);
        let d10 = UpFunctionFeatures::decode(&mut Bytes::copy_from_slice(&ten)).unwrap();
        assert!(d10.ftup && d10.empu && d10.qfqm && d10.un6dm && d10.qmdrm);
        let d16 = UpFunctionFeatures::decode(&mut Bytes::copy_from_slice(&sixteen)).unwrap();
        assert_eq!(
            d16,
            UpFunctionFeatures {
                ftup: true,
                empu: true,
                qfqm: true,
                drqos: true,
                mbsn4: true,
                psuprm: true,
                eppi: true,
                dbdm: true,
                qmdrm: true,
                un6dm: true,
                ..Default::default()
            }
        );
        // A spare-only octet 13-14 sets nothing.
        let spare = [0x10, 0x01, 0, 0, 0, 0, 0, 0, 0xfb, 0xfd];
        let ds = UpFunctionFeatures::decode(&mut Bytes::copy_from_slice(&spare)).unwrap();
        assert!(!ds.qmdrm && !ds.un6dm);
    }

    /// #1386: minimal-length encoding. 8 octets unless an octet 13-14 bit is
    /// set, so a UPF that configures neither keeps the exact wire bytes the
    /// CP functions in this tree (and older releases) were tested against.
    #[test]
    fn test_up_function_features_grow_only_for_octet_13_14_bits() {
        let base = UpFunctionFeatures {
            ftup: true,
            empu: true,
            qfqm: true,
            ..Default::default()
        };
        let mut buf = BytesMut::new();
        base.encode(&mut buf);
        assert_eq!(buf.len(), UpFunctionFeatures::ENCODED_LEN);
        assert_eq!(base.encoded_len(), UpFunctionFeatures::ENCODED_LEN);
        assert_eq!(
            buf.as_ref(),
            &[0x10, 0x01, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00]
        );

        let un6dm = UpFunctionFeatures {
            un6dm: true,
            ..base
        };
        let mut buf = BytesMut::new();
        un6dm.encode(&mut buf);
        assert_eq!(buf.len(), UpFunctionFeatures::EXTENDED_LEN);
        // UN6DM = octet 14 bit 2.
        assert_eq!(
            buf.as_ref(),
            &[0x10, 0x01, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x02]
        );
        assert_eq!(
            UpFunctionFeatures::decode(&mut buf.freeze()).unwrap(),
            un6dm
        );

        let qmdrm = UpFunctionFeatures {
            qmdrm: true,
            ..base
        };
        let mut buf = BytesMut::new();
        qmdrm.encode(&mut buf);
        // QMDRM = octet 13 bit 3.
        assert_eq!(
            buf.as_ref(),
            &[0x10, 0x01, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x04, 0x00]
        );
        assert_eq!(
            UpFunctionFeatures::decode(&mut buf.freeze()).unwrap(),
            qmdrm
        );
    }

    /// #1386 mixed-version, at the codec: a 10-octet feature IE from a new
    /// UPF still decodes in a pre-#1386 CP function, whose decoder read
    /// octets 5-11 and stopped. Reproduce that decoder's view (the first 7
    /// octets) and check the common features agree.
    #[test]
    fn test_up_function_features_extended_form_is_compatible_with_7_octet_readers() {
        let new = UpFunctionFeatures {
            ftup: true,
            empu: true,
            qfqm: true,
            un6dm: true,
            ..Default::default()
        };
        let mut buf = BytesMut::new();
        new.encode(&mut buf);
        let old_view = UpFunctionFeatures::decode(&mut Bytes::copy_from_slice(&buf[..7])).unwrap();
        assert_eq!(
            old_view,
            UpFunctionFeatures {
                un6dm: false,
                ..new
            }
        );
    }

    #[test]
    fn test_cp_function_features_all_bits_round_trip() {
        let features = CpFunctionFeatures {
            load: true,
            ovrl: true,
            epfar: true,
            sset: true,
            bundl: true,
            mpas: true,
            ardr: true,
            uiaur: true,
            psucc: true,
        };
        let mut buf = BytesMut::new();
        features.encode(&mut buf);
        assert_eq!(buf.as_ref(), &[0xFF, 0x01]);
        assert_eq!(CpFunctionFeatures::decode(&buf).unwrap(), features);
    }

    #[test]
    fn test_cp_function_features_rel15_single_octet() {
        let features = CpFunctionFeatures::decode(&[0x03]).unwrap();
        assert!(features.load && features.ovrl);
        assert!(!features.psucc);
    }

    #[test]
    fn test_node_id_fqdn_round_trip() {
        let node_id = NodeId::new_fqdn("smf.example.com".to_string());
        let mut buf = BytesMut::new();
        node_id.encode(&mut buf);
        // Type octet + RFC 1035 labels, excluding the trailing zero byte
        // (TS 29.244 §8.2.38)
        assert_eq!(
            buf.as_ref(),
            &[
                0x02, 3, b's', b'm', b'f', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c',
                b'o', b'm',
            ]
        );
        let mut bytes = buf.freeze();
        assert_eq!(NodeId::decode(&mut bytes).unwrap(), node_id);
    }

    #[test]
    fn test_node_id_ipv4_round_trip() {
        let node_id = NodeId::new_ipv4([192, 168, 1, 1]);
        let mut buf = BytesMut::new();
        node_id.encode(&mut buf);
        let mut bytes = buf.freeze();
        assert_eq!(NodeId::decode(&mut bytes).unwrap(), node_id);
    }

    #[test]
    fn test_volume_measurement_round_trip() {
        let vm = VolumeMeasurement {
            tovol: true,
            ulvol: true,
            dlvol: true,
            tonop: true,
            ulnop: true,
            dlnop: true,
            total_volume: 1000,
            uplink_volume: 400,
            downlink_volume: 600,
            total_n_packets: 100,
            uplink_n_packets: 40,
            downlink_n_packets: 60,
        };
        let mut buf = BytesMut::new();
        vm.encode(&mut buf);
        // flags + 6 x u64
        assert_eq!(buf.len(), 49);
        let mut bytes = buf.freeze();
        assert_eq!(VolumeMeasurement::decode(&mut bytes).unwrap(), vm);
    }

    #[test]
    fn test_volume_measurement_truncated_rejected() {
        // TOVOL flag set but only 2 of the 8 volume octets present
        let mut bytes = Bytes::from_static(&[0x01, 0x00, 0x01]);
        assert!(VolumeMeasurement::decode(&mut bytes).is_err());
    }

    #[test]
    fn test_usage_report_srr_zero_length_trigger_rejected() {
        // UsageReportSrr containing a UsageReportTrigger IE (type 63) with a
        // zero-length payload. Previously the `match data.len()` arm indexed
        // data[0] and panicked; it must now return a graceful Err.
        // IE = type(2) + length(2) + data(len). Type 63 = 0x003F, length 0.
        let mut bytes = Bytes::from_static(&[0x00, 0x3F, 0x00, 0x00]);
        let res = UsageReportSrr::decode(&mut bytes);
        assert!(
            res.is_err(),
            "zero-length UsageReportTrigger must error, got {res:?}"
        );
    }

    #[test]
    fn test_usage_report_srr_valid_trigger_decodes() {
        // Success path preserved: a 2-octet UsageReportTrigger payload decodes.
        // IE type 63, length 2, value 0x0102.
        let mut bytes = Bytes::from_static(&[0x00, 0x3F, 0x00, 0x02, 0x01, 0x02]);
        let decoded = UsageReportSrr::decode(&mut bytes).expect("valid trigger decodes");
        assert_eq!(decoded.usage_report_trigger, Some(0x0102));
    }

    #[test]
    fn test_apply_action_ie_wire_octet_order() {
        // TS 29.244 §8.2.26: octet 5 (DROP..DFRT) first, octet 6 (EDRT/BDPN/DDPN) second.
        let mut buf = BytesMut::new();
        ApplyAction::forward().encode_ie(&mut buf);
        // payload is the last two octets of the IE.
        assert_eq!(&buf[buf.len() - 2..], &[0x02, 0x00], "FORW -> octet5=0x02");

        let mut buf = BytesMut::new();
        ApplyAction::drop().encode_ie(&mut buf);
        assert_eq!(&buf[buf.len() - 2..], &[0x01, 0x00], "DROP -> octet5=0x01");

        // An octet-6 flag (DDPN) must land in the second payload octet.
        let mut aa = ApplyAction::default();
        aa.ddpn = true;
        let mut buf = BytesMut::new();
        aa.encode_ie(&mut buf);
        assert_eq!(&buf[buf.len() - 2..], &[0x00, 0x04], "DDPN -> octet6 bit3");

        // Round-trip via the payload octets.
        let payload = &buf[buf.len() - 2..];
        assert!(ApplyAction::decode_ie(payload).ddpn);
        assert!(ApplyAction::decode_ie(&[0x02, 0x00]).forw);
    }

    /// TS 29.244 §8.2.70, Figure 8.2.70-1: octet 5 bit 1 is V6, bit 2 is V4, and the
    /// IPv4 field precedes the IPv6 one (#1028 review B1).
    #[test]
    fn remote_gtpu_peer_flags_follow_figure_8_2_70_1() {
        let v4 = RemoteGtpUPeer {
            ipv4: Some([10, 0, 0, 5]),
            ipv6: None,
            ..Default::default()
        };
        let mut buf = BytesMut::new();
        v4.encode(&mut buf);
        assert_eq!(&buf[..], &[0x02, 10, 0, 0, 5]);
        assert_eq!(RemoteGtpUPeer::decode(&[0x02, 10, 0, 0, 5]).unwrap(), v4);

        let addr6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5];
        let mut wire = vec![0x01];
        wire.extend_from_slice(&addr6);
        let v6 = RemoteGtpUPeer::decode(&wire).unwrap();
        assert_eq!((v6.ipv4, v6.ipv6), (None, Some(addr6)));

        let mut both = vec![0x03, 10, 0, 0, 5];
        both.extend_from_slice(&addr6);
        let dual = RemoteGtpUPeer::decode(&both).unwrap();
        assert_eq!((dual.ipv4, dual.ipv6), (Some([10, 0, 0, 5]), Some(addr6)));
        let mut buf = BytesMut::new();
        dual.encode(&mut buf);
        assert_eq!(&buf[..], &both[..]);
    }

    #[test]
    fn test_pfd_contents_byte_vector() {
        // FD + URL set; per TS 29.244 §8.2.39 octet 5 = flags, octet 6 = spare,
        // then each present property as 2-octet length + value, in field order.
        let contents = PfdContents {
            flow_description: Some(b"abc".to_vec()),
            url: Some(b"de".to_vec()),
            ..Default::default()
        };
        let mut buf = BytesMut::new();
        contents.encode(&mut buf);
        assert_eq!(
            buf.as_ref(),
            &[
                0x03, // flags: FD(0x01) | URL(0x02)
                0x00, // octet 6: spare
                0x00, 0x03, b'a', b'b', b'c', // Flow Description: len 3
                0x00, 0x02, b'd', b'e', // URL: len 2
            ]
        );
        // Round-trip.
        let decoded = PfdContents::decode(&buf.freeze()).unwrap();
        assert_eq!(decoded, contents);
    }

    #[test]
    fn test_pfd_contents_spare_octet_always_present() {
        // Even an empty PFD Contents carries the flags + spare octets (2 bytes).
        let contents = PfdContents::default();
        let mut buf = BytesMut::new();
        contents.encode(&mut buf);
        assert_eq!(buf.as_ref(), &[0x00, 0x00]);
        assert_eq!(PfdContents::decode(&buf.freeze()).unwrap(), contents);
    }

    #[test]
    fn test_pfd_contents_all_fields_round_trip() {
        // Exercise every flag bit (FD..ADNP) and confirm field order survives.
        let contents = PfdContents {
            flow_description: Some(b"fd".to_vec()),
            url: Some(b"url".to_vec()),
            domain_name: Some(b"dn".to_vec()),
            custom_pfd_content: Some(b"cp".to_vec()),
            domain_name_protocol: Some(b"dnp".to_vec()),
            additional_flow_description: Some(b"afd".to_vec()),
            additional_url: Some(b"aurl".to_vec()),
            additional_domain_name_and_protocol: Some(b"adnp".to_vec()),
        };
        let mut buf = BytesMut::new();
        contents.encode(&mut buf);
        // octet 5 has every flag set.
        assert_eq!(buf[0], 0xFF);
        assert_eq!(buf[1], 0x00);
        assert_eq!(PfdContents::decode(&buf.freeze()).unwrap(), contents);
    }

    #[test]
    fn test_pfd_contents_truncated_value_errs() {
        // Flag claims a 4-octet Flow Description but only 1 octet follows.
        let bytes = [0x01u8, 0x00, 0x00, 0x04, 0xAA];
        assert!(matches!(
            PfdContents::decode(&bytes),
            Err(PfcpError::BufferTooShort { .. })
        ));
    }

    #[test]
    fn test_application_ids_pfds_byte_vector() {
        // One Application ID + one PFD context (one PFD Contents with FD only).
        let app = ApplicationIdsPfds {
            application_id: ApplicationId::new(b"app1".to_vec()),
            pfd_contexts: vec![PfdContext {
                pfd_contents: vec![PfdContents {
                    flow_description: Some(b"abc".to_vec()),
                    ..Default::default()
                }],
            }],
        };
        let mut buf = BytesMut::new();
        app.encode(&mut buf);
        assert_eq!(
            buf.as_ref(),
            &[
                // Application ID IE (type 24): len 4, "app1"
                0x00, 0x18, 0x00, 0x04, b'a', b'p', b'p', b'1',
                // PFD context IE (type 59): len 11
                0x00, 0x3B, 0x00, 0x0B, // PFD Contents IE (type 61): len 7
                0x00, 0x3D, 0x00, 0x07, //
                0x01, 0x00, 0x00, 0x03, b'a', b'b', b'c',
            ]
        );
        let decoded = ApplicationIdsPfds::decode(&buf.freeze()).unwrap();
        assert_eq!(decoded, app);
    }

    #[test]
    fn test_application_ids_pfds_missing_application_id_rejected() {
        // Application ID is mandatory inside the grouped IE.
        let ctx = PfdContext {
            pfd_contents: vec![PfdContents::default()],
        };
        let mut buf = BytesMut::new();
        let mut inner = BytesMut::new();
        ctx.encode(&mut inner);
        crate::ie::IeHeader::new(crate::ie::IeType::PfdContext as u16, inner.len() as u16)
            .encode(&mut buf);
        buf.put_slice(&inner);
        assert!(matches!(
            ApplicationIdsPfds::decode(&buf.freeze()),
            Err(PfcpError::MissingMandatoryIe(_))
        ));
    }

    #[test]
    fn test_application_ids_pfds_delete_all_for_app() {
        // No PFD context => delete-all semantics for the Application ID.
        let app = ApplicationIdsPfds {
            application_id: ApplicationId::new(b"voip".to_vec()),
            pfd_contexts: vec![],
        };
        let mut buf = BytesMut::new();
        app.encode(&mut buf);
        let decoded = ApplicationIdsPfds::decode(&buf.freeze()).unwrap();
        assert_eq!(decoded, app);
        assert!(decoded.pfd_contexts.is_empty());
    }

    #[test]
    fn test_pfd_partial_failure_information_round_trip() {
        let info = PfdPartialFailureInformation {
            application_id: ApplicationId::new(b"app1".to_vec()),
            failure_cause: PfcpCause::RuleCreationModificationFailure,
        };
        let mut buf = BytesMut::new();
        info.encode(&mut buf);
        let decoded = PfdPartialFailureInformation::decode(&buf.freeze()).unwrap();
        assert_eq!(decoded, info);
    }

    #[test]
    fn test_fq_csid_ipv4_byte_vector() {
        // TS 29.244 §8.2.43: IPv4 node-id 10.45.0.1, one CSID 0x0102, Node
        // Type PGW-C/SMF(2). Body = octet5(type<<4|count) + addr + csid + node-type.
        let fq = FqCsid::new_ipv4([10, 45, 0, 1], vec![0x0102], FqCsidNodeType::PgwCSmf);
        let mut buf = BytesMut::new();
        fq.encode(&mut buf);
        assert_eq!(
            buf.as_ref(),
            &[
                0x01, // Node-ID Type=0 (IPv4) | Number of CSIDs=1
                0x0A, 0x2D, 0x00, 0x01, // node address 10.45.0.1
                0x01, 0x02, // CSID 0x0102
                0x02, // Spare(0) | Node Type=2 (PGW-C/SMF)
            ]
        );
        assert_eq!(FqCsid::decode(&buf.freeze()).unwrap(), fq);
    }

    #[test]
    fn test_fq_csid_ipv6_multi_csid_round_trip() {
        let fq = FqCsid::new_ipv6(
            [0x20; 16],
            vec![0x0001, 0x0002, 0x0003],
            FqCsidNodeType::Mme,
        );
        let mut buf = BytesMut::new();
        fq.encode(&mut buf);
        // octet5 = type1<<4 | 3 = 0x13, then 16 addr octets, 3x2 CSIDs, node-type.
        assert_eq!(buf[0], 0x13);
        assert_eq!(buf.len(), 1 + 16 + 6 + 1);
        assert_eq!(FqCsid::decode(&buf.freeze()).unwrap(), fq);
    }

    #[test]
    fn test_fq_csid_legacy_no_node_type_octet() {
        // Legacy short form (no trailing Node Type octet) must decode with
        // node_type = None and the CSID intact.
        let bytes = [0x01u8, 0x0A, 0x2D, 0x00, 0x01, 0x01, 0x02];
        let fq = FqCsid::decode(&bytes).unwrap();
        assert_eq!(fq.node_id_type, FqCsidNodeIdType::Ipv4);
        assert_eq!(fq.ipv4_addr, Some([10, 45, 0, 1]));
        assert_eq!(fq.csids, vec![0x0102]);
        assert_eq!(fq.node_type, None);
    }

    #[test]
    fn test_fq_csid_truncated_csid_rejected() {
        // Count nibble says 1 CSID but only 1 trailing octet (need 2).
        let bytes = [0x01u8, 0x0A, 0x2D, 0x00, 0x01, 0x01];
        assert!(matches!(
            FqCsid::decode(&bytes),
            Err(PfcpError::BufferTooShort { .. })
        ));
    }

    #[test]
    fn test_cp_ip_address_round_trip() {
        for cp in [
            CpIpAddress {
                ipv4: Some([10, 45, 0, 1]),
                ipv6: None,
            },
            CpIpAddress {
                ipv4: None,
                ipv6: Some([0x11; 16]),
            },
            CpIpAddress {
                ipv4: Some([1, 2, 3, 4]),
                ipv6: Some([0x22; 16]),
            },
        ] {
            let mut buf = BytesMut::new();
            cp.encode(&mut buf);
            // V4 flag = bit2 (0x02), V6 flag = bit1 (0x01).
            let expected_flags = (cp.ipv6.is_some() as u8) | ((cp.ipv4.is_some() as u8) << 1);
            assert_eq!(buf[0], expected_flags);
            assert_eq!(CpIpAddress::decode(&buf.freeze()).unwrap(), cp);
        }
    }

    #[test]
    fn test_alternative_smf_ip_address_round_trip() {
        for alt in [
            AlternativeSmfIpAddress {
                ipv4: Some([10, 45, 0, 1]),
                ipv6: None,
                ppe: false,
            },
            AlternativeSmfIpAddress {
                ipv4: Some([10, 45, 0, 1]),
                ipv6: Some([0x33; 16]),
                ppe: true,
            },
        ] {
            let mut buf = BytesMut::new();
            alt.encode(&mut buf);
            assert_eq!((buf[0] & 0x04 != 0), alt.ppe);
            assert_eq!(AlternativeSmfIpAddress::decode(&buf.freeze()).unwrap(), alt);
        }
    }

    #[test]
    fn test_group_id_round_trip() {
        let gid = GroupId::new(b"group-7".to_vec());
        let mut buf = BytesMut::new();
        gid.encode(&mut buf);
        assert_eq!(buf.as_ref(), b"group-7");
        assert_eq!(GroupId::decode(&buf.freeze()).unwrap(), gid);
    }

    #[test]
    fn test_pfcp_session_change_info_round_trip() {
        let info = PfcpSessionChangeInfo {
            pgw_c_smf_fq_csids: vec![FqCsid::new_ipv4(
                [10, 45, 0, 1],
                vec![0x0102],
                FqCsidNodeType::PgwCSmf,
            )],
            group_ids: vec![GroupId::new(b"g1".to_vec())],
            cp_ip_addresses: vec![CpIpAddress {
                ipv4: Some([10, 45, 0, 2]),
                ipv6: None,
            }],
            alternative_smf_ip_address: AlternativeSmfIpAddress {
                ipv4: Some([10, 45, 0, 3]),
                ipv6: None,
                ppe: false,
            },
        };
        let mut buf = BytesMut::new();
        info.encode(&mut buf);
        assert_eq!(PfcpSessionChangeInfo::decode(&buf.freeze()).unwrap(), info);
    }

    #[test]
    fn test_pfcp_session_change_info_missing_alternative_smf_rejected() {
        // Alternative SMF IP Address is mandatory inside the grouped IE.
        let mut buf = BytesMut::new();
        let mut inner = BytesMut::new();
        GroupId::new(b"g1".to_vec()).encode(&mut inner);
        crate::ie::IeHeader::new(crate::ie::IeType::GroupId as u16, inner.len() as u16)
            .encode(&mut buf);
        buf.put_slice(&inner);
        assert!(matches!(
            PfcpSessionChangeInfo::decode(&buf.freeze()),
            Err(PfcpError::MissingMandatoryIe(_))
        ));
    }

    // ----- pfcp-10: UE IP Address flag-driven trailing-octet decode -----

    #[test]
    fn test_ue_ip_address_v6_ip6pl_round_trip() {
        // (a) V6 + IP6PL: the IPv6 Prefix Length octet is present and is read
        // because the IP6PL flag (octet 5 bit 7) is set.
        let mut ue = UeIpAddress::new_ipv6([0x20; 16], false);
        ue.ip6pl = true;
        ue.ipv6_prefix_length = Some(56);

        let mut buf = BytesMut::new();
        ue.encode(&mut buf);
        let encoded = buf.freeze();
        // flags = V6 (0x01) | IP6PL (0x40) = 0x41 (TS 29.244 §8.2.62)
        assert_eq!(encoded[0], 0x41);
        assert_eq!(encoded.len(), 1 + 16 + 1);
        assert_eq!(*encoded.last().unwrap(), 56);

        let decoded = UeIpAddress::decode(&mut encoded.clone()).unwrap();
        assert_eq!(decoded, ue);
        assert!(decoded.ip6pl);
        assert_eq!(decoded.ipv6_prefix_length, Some(56));
    }

    #[test]
    fn test_ue_ip_address_v4_only_no_trailing_misread() {
        // A V4-only IE must not synthesise an IPv6 Prefix Length (IP6PL clear).
        let ue = UeIpAddress::new_ipv4([10, 45, 0, 2], false);
        let mut buf = BytesMut::new();
        ue.encode(&mut buf);
        let encoded = buf.freeze();
        assert_eq!(encoded.len(), 1 + 4);
        let decoded = UeIpAddress::decode(&mut encoded.clone()).unwrap();
        assert_eq!(decoded, ue);
        assert!(decoded.ipv6_prefix_length.is_none());
        assert!(decoded.ipv6_prefix_delegation_bits.is_none());
    }

    #[test]
    fn test_ue_ip_address_ip6pl_set_but_truncated_rejected() {
        // (b) IP6PL flag set but the trailing prefix-length octet is absent:
        // flags = V6 (0x01) | IP6PL (0x40) followed by only the 16-byte IPv6
        // address. Strict decode must reject rather than silently drop it.
        let mut bytes = BytesMut::new();
        bytes.put_u8(0x41);
        bytes.put_slice(&[0x20; 16]);
        assert!(matches!(
            UeIpAddress::decode(&mut bytes.freeze()),
            Err(PfcpError::BufferTooShort { .. })
        ));
    }

    #[test]
    fn test_ue_ip_address_v4_v6_flag_bits_golden() {
        // TS 29.244 §8.2.62: V6 is octet-5 bit 1 (0x01), V4 is bit 2 (0x02) —
        // the same convention as F-SEID (§8.2.37), opposite F-TEID.
        let mut buf = BytesMut::new();
        UeIpAddress::new_ipv4([10, 45, 0, 2], false).encode(&mut buf);
        assert_eq!(buf[0], 0x02, "V4-only UE IP flags must be 0x02");
        let mut buf6 = BytesMut::new();
        UeIpAddress::new_ipv6([0x20; 16], false).encode(&mut buf6);
        assert_eq!(buf6[0], 0x01, "V6-only UE IP flags must be 0x01");
    }

    #[test]
    fn test_outer_header_creation_gtpu_ipv4_golden() {
        // TS 29.244 Table 8.2.56-1: GTP-U/UDP/IPv4 (octet 5 bit 1) encodes to
        // 0x0100 on the wire (octet5=0x01, octet6=0x00).
        let mut buf = BytesMut::new();
        OuterHeaderCreation::new_gtpu_ipv4(0x1234_5678, [10, 0, 0, 1]).encode(&mut buf);
        assert_eq!(
            &buf[0..2],
            &[0x01, 0x00],
            "GTP-U/UDP/IPv4 desc must be 0x0100"
        );
        let mut b = buf.freeze();
        let decoded = OuterHeaderCreation::decode(&mut b).unwrap();
        assert!(decoded.description.gtpu_udp_ipv4);
        assert_eq!(decoded.teid, Some(0x1234_5678));
    }

    // ========================================================================
    // 5GS TSC bridge management (#321)
    // ========================================================================
    //
    // These decode HAND-BUILT wire buffers, not this module's own encoder output.
    // A pure round-trip test passes for any self-consistent pair of functions,
    // including one that agrees with itself on the wrong IE type number — which is
    // exactly the mistake worth catching when five IE numbers land at once.

    /// Build an IE header plus payload the way a peer would, without going
    /// anywhere near the encoder under test.
    fn wire_ie(ie_type: u16, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&ie_type.to_be_bytes());
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn test_tsc_management_information_decodes_hand_built_wire() {
        // TS 29.244 Table 7.5.4.18-1: PMIC (202), UMIC (266), NW-TT Port (197).
        let mut wire = Vec::new();
        wire.extend_from_slice(&wire_ie(202, &[0xAA, 0xBB, 0xCC]));
        wire.extend_from_slice(&wire_ie(266, &[0x01, 0x02]));
        // §8.2.142: Length 4, TSN port is an Unsigned16 in octets 7-8.
        wire.extend_from_slice(&wire_ie(197, &[0x00, 0x00, 0x00, 0x07]));

        let mut buf = Bytes::from(wire);
        let tsc = TscManagementInformation::decode(&mut buf).unwrap();

        assert_eq!(
            tsc.port_management_container.as_deref(),
            Some(&[0xAA, 0xBB, 0xCC][..]),
            "PMIC must survive byte-exact: it is an opaque TS 24.539 payload"
        );
        assert_eq!(
            tsc.user_plane_node_management_container.as_deref(),
            Some(&[0x01, 0x02][..])
        );
        assert_eq!(tsc.nw_tt_port_number, Some(7));
        assert!(tsc.conditional_holds());
    }

    #[test]
    fn test_tsc_management_information_encodes_expected_ie_numbers() {
        // The golden half: the container IE numbers are 202 and 266, and 266 is
        // NOT a number this tree could round-trip its way into by accident — it
        // was absent from `IeType` until #321.
        let mut buf = BytesMut::new();
        TscManagementInformation {
            port_management_container: Some(vec![0x11]),
            user_plane_node_management_container: Some(vec![0x22, 0x33]),
            nw_tt_port_number: Some(0x0102),
        }
        .encode(&mut buf);

        assert_eq!(
            buf.to_vec(),
            vec![
                0x00, 0xCA, 0x00, 0x01, 0x11, // 202, len 1, PMIC
                0x01, 0x0A, 0x00, 0x02, 0x22, 0x33, // 266, len 2, UMIC
                0x00, 0xC5, 0x00, 0x04, 0x00, 0x00, 0x01, 0x02, // 197, len 4, port
            ],
            "TSC Management Information must encode PMIC=202, UMIC=266, NW-TT=197"
        );
    }

    #[test]
    fn test_tsc_management_information_pmic_without_port_fails_the_conditional() {
        // "When PMIC IE is present, this IE shall contain the related NW-TT Port
        // Number." Port configuration with no port to apply it to is the one shape
        // a receiver cannot act on, so it must be reportable rather than silently
        // accepted.
        let tsc = TscManagementInformation {
            port_management_container: Some(vec![0x01]),
            user_plane_node_management_container: None,
            nw_tt_port_number: None,
        };
        assert!(!tsc.conditional_holds());

        // A UMIC alone carries no port identity at all, so the conditional is
        // vacuously satisfied — not a violation.
        assert!(TscManagementInformation::user_plane_node(vec![0x01]).conditional_holds());
    }

    #[test]
    fn test_tsc_management_information_empty_is_detected() {
        let mut buf = Bytes::new();
        let decoded = TscManagementInformation::decode(&mut buf).unwrap();
        assert!(
            decoded.is_empty(),
            "an IE with no members decodes rather than erroring, but must report empty \
             so senders do not emit it"
        );
    }

    #[test]
    fn test_create_bridge_info_flag_bits_golden() {
        // TS 29.244 §8.2.140: BII is octet-5 bit 1 (0x01), RII is bit 2 (0x02).
        let mut buf = BytesMut::new();
        CreateBridgeInfoForTsc::bridge().encode(&mut buf);
        assert_eq!(buf.to_vec(), vec![0x01], "BII must be 0x01");

        let mut buf = BytesMut::new();
        CreateBridgeInfoForTsc {
            bii: false,
            rii: true,
        }
        .encode(&mut buf);
        assert_eq!(buf.to_vec(), vec![0x02], "RII must be 0x02");

        // Decoded from a hand-built octet, both bits set.
        let both = CreateBridgeInfoForTsc::decode(&[0x03]).unwrap();
        assert!(both.bii && both.rii);

        // An empty payload is "asks for nothing", not an error.
        let none = CreateBridgeInfoForTsc::decode(&[]).unwrap();
        assert!(!none.bii && !none.rii);
    }

    #[test]
    fn test_five_gs_user_plane_node_id_bid_flag_and_value() {
        // §8.2.143: octet 5 bit 1 is BID; the value is an Unsigned64 after it.
        let mut buf = BytesMut::new();
        FiveGsUserPlaneNodeId::new(0x0011_2233_4455_6677).encode(&mut buf);
        assert_eq!(
            buf.to_vec(),
            vec![0x01, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77],
            "BID set then the 8-octet bridge ID"
        );

        let decoded = FiveGsUserPlaneNodeId::decode(&[0x01, 0, 0, 0, 0, 0, 0, 0, 0x2A]).unwrap();
        assert_eq!(decoded.node_id, Some(42));

        // BID clear: no value, even if octets follow.
        let clear = FiveGsUserPlaneNodeId::decode(&[0x00, 0xFF, 0xFF]).unwrap();
        assert_eq!(clear.node_id, None);
    }

    #[test]
    fn test_five_gs_user_plane_node_id_short_value_is_absent_not_padded() {
        // A BID flag with only four octets of value must NOT yield a zero-padded
        // bridge ID: the SMF reports this to the PCF as the bridge's identity, and
        // a wrong identity is worse than a missing one.
        let short = FiveGsUserPlaneNodeId::decode(&[0x01, 0xDE, 0xAD, 0xBE, 0xEF]).unwrap();
        assert_eq!(short.node_id, None);
    }

    #[test]
    fn test_created_bridge_info_decodes_hand_built_wire() {
        // TS 29.244 Table 7.5.3.6-1: Port Number (196) + 5GS User Plane Node ID (198).
        let mut wire = Vec::new();
        wire.extend_from_slice(&wire_ie(196, &[0x00, 0x00, 0x00, 0x05]));
        wire.extend_from_slice(&wire_ie(198, &[0x01, 0, 0, 0, 0, 0, 0, 0x12, 0x34]));

        let mut buf = Bytes::from(wire);
        let created = CreatedBridgeInfoForTsc::decode(&mut buf).unwrap();

        assert_eq!(
            created.port_number,
            Some(5),
            "DS-TT port from the UP function"
        );
        assert_eq!(
            created.user_plane_node_id.and_then(|n| n.node_id),
            Some(0x1234),
            "bridge ID per IEEE 802.1Q clause 14.2.5"
        );
    }

    #[test]
    fn test_created_bridge_info_round_trip_through_own_encoder() {
        let original = CreatedBridgeInfoForTsc {
            port_number: Some(0xABCD),
            user_plane_node_id: Some(FiveGsUserPlaneNodeId::new(0xFFFF_0000_FFFF_0000)),
        };
        let mut buf = BytesMut::new();
        original.encode(&mut buf);
        let mut b = buf.freeze();
        assert_eq!(CreatedBridgeInfoForTsc::decode(&mut b).unwrap(), original);
    }
}
