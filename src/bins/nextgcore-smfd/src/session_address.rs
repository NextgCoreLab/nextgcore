//! The addresses of a PDU session: an IPv4 address, an IPv6 prefix, or both (#2668).

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::context::SmfContext;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SessionAddress {
    pub v4: Option<Ipv4Addr>,
    /// The /64.
    pub v6: Option<Ipv6Addr>,
}

impl From<Ipv4Addr> for SessionAddress {
    fn from(v4: Ipv4Addr) -> Self {
        Some(v4).into()
    }
}

impl From<Option<Ipv4Addr>> for SessionAddress {
    fn from(v4: Option<Ipv4Addr>) -> Self {
        Self { v4, v6: None }
    }
}

/// 0.0.0.0 is no address.
impl From<[u8; 4]> for SessionAddress {
    fn from(v4: [u8; 4]) -> Self {
        Self::of(v4, None)
    }
}

impl SessionAddress {
    /// Of a session record, where 0.0.0.0 is no IPv4 address.
    pub fn of(v4: [u8; 4], v6: Option<Ipv6Addr>) -> Self {
        let v4 = Some(Ipv4Addr::from(v4)).filter(|a| !a.is_unspecified());
        Self { v4, v6 }
    }

    pub fn is_none(&self) -> bool {
        *self == Self::default()
    }

    /// The IPv4 address, or 0.0.0.0.
    pub fn v4_octets(&self) -> [u8; 4] {
        self.v4.map_or([0; 4], |a| a.octets())
    }

    /// The type of an IP session with them.
    pub fn pdu_session_type(&self) -> u8 {
        use crate::policy::pdu_session_type::{IPV4, IPV4V6, IPV6};
        match (self.v4, self.v6) {
            (Some(_), Some(_)) => IPV4V6,
            (None, Some(_)) => IPV6,
            _ => IPV4,
        }
    }

    /// Whether a packet of the UE can match `flow`: it names no address, or ones of an IP version
    /// that the UE has.
    pub fn can_match(&self, flow: &nextgcore_ipfw::IpfwRule) -> bool {
        (self.v4.is_some() || !(flow.ipv4_src || flow.ipv4_dst))
            && (self.v6.is_some() || !(flow.ipv6_src || flow.ipv6_dst))
    }

    /// The UE IP Address of a PDI ([`crate::n4_build::PdrParams::ue_ip_address`]).
    pub fn pdi(&self, source: bool) -> Option<(Option<[u8; 4]>, Option<[u8; 16]>, bool)> {
        let (v4, v6) = (self.v4.map(|a| a.octets()), self.v6.map(|a| a.octets()));
        (!self.is_none()).then_some((v4, v6, source))
    }

    /// Keep them out of the pools until [`Self::end_hold`]. Gives what is held.
    pub fn hold(self, ctx: &SmfContext) -> Self {
        Self {
            v4: self.v4.filter(|a| ctx.ipv4_pool.hold(*a)),
            v6: self.v6.filter(|a| ctx.ipv6_pool.hold(*a)),
        }
    }

    pub fn end_hold(self, ctx: &SmfContext) {
        if let Some(a) = self.v4 {
            ctx.ipv4_pool.end_hold(a);
        }
        if let Some(a) = self.v6 {
            ctx.ipv6_pool.end_hold(a);
        }
    }

    /// The session has ended.
    pub fn release(self, ctx: &SmfContext) {
        if let Some(a) = self.v4 {
            ctx.ipv4_pool.release(a);
        }
        if let Some(a) = self.v6 {
            ctx.ipv6_pool.release(a);
        }
    }
}
