//! The static address of a subscription (`staticIpAddress` of `DnnConfiguration`, TS 29.503
//! Table 6.1.6.2.9-1, #2732): the UE gets it instead of one of a pool (TS 23.501 §5.8.2.2.1).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde_json::Value;

use crate::policy::pdu_session_type::{IPV4, IPV4V6, IPV6};
use crate::session_address::SessionAddress;

#[derive(Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct StaticAddress {
    pub v4: Option<Ipv4Addr>,
    /// The /64: a UE gets no longer prefix, and chooses the rest of an address itself.
    pub v6: Option<Ipv6Addr>,
}

/// Which ones there are, and not the addresses: the log has the subscription data.
impl std::fmt::Debug for StaticAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (v4, v6) = (self.v4.is_some(), self.v6.is_some());
        write!(f, "StaticAddress {{ v4: {v4}, v6: {v6} }}")
    }
}

impl StaticAddress {
    /// Of `staticIpAddress`. `Err` says why it cannot be used.
    pub fn of(value: &Value) -> Result<Self, &'static str> {
        let all = match value {
            Value::Null => return Ok(Self::default()),
            Value::Array(all) => all,
            _ => return Err("not a list"),
        };
        let mut found = Self::default();
        for one in all {
            let text = |name: &str| one[name].as_str();
            if let Some(v4) = text("ipv4Addr") {
                let v4: Ipv4Addr = v4.parse().map_err(|_| "not an IPv4 address")?;
                let added = found.add(v4.into());
                added.ok_or("not one IPv4 address of a host")?;
            } else {
                let v6 = match (text("ipv6Addr"), text("ipv6Prefix")) {
                    (Some(v6), None) => v6,
                    (None, Some(prefix)) => prefix.strip_suffix("/64").ok_or("not a /64")?,
                    _ => return Err("neither an IPv4 nor an IPv6 address"),
                };
                let v6: Ipv6Addr = v6.parse().map_err(|_| "not an IPv6 address")?;
                let added = found.add(v6.into());
                added.ok_or("not one IPv6 prefix of a host")?;
            }
        }
        Ok(found)
    }

    /// With `address`, or its /64. `None` when it is not one of a host, or the second one.
    pub(crate) fn add(&mut self, address: IpAddr) -> Option<()> {
        let (is_of_a_host, earlier) = match address {
            IpAddr::V4(v4) => {
                let is_of_none = v4.is_unspecified()
                    || v4.is_loopback()
                    || v4.is_multicast()
                    || v4.is_broadcast();
                (!is_of_none, self.v4.replace(v4).is_some())
            }
            IpAddr::V6(v6) => {
                let v6 = Ipv6Addr::from_bits(v6.to_bits() >> 64 << 64);
                let is_of_none =
                    v6.is_unspecified() || v6.is_multicast() || v6.is_unicast_link_local();
                (!is_of_none, self.v6.replace(v6).is_some())
            }
        };
        (is_of_a_host && !earlier).then_some(())
    }

    pub fn is_none(&self) -> bool {
        *self == Self::default()
    }

    /// What a session of `session_type` has of it.
    pub fn for_type(self, session_type: u8) -> Self {
        Self {
            v4: self.v4.filter(|_| [IPV4, IPV4V6].contains(&session_type)),
            v6: self.v6.filter(|_| [IPV6, IPV4V6].contains(&session_type)),
        }
    }

    /// Whether a session with `address` would get another one now.
    pub fn differs_from(&self, address: &SessionAddress) -> bool {
        let differs_v4 = self.v4.is_some() && address.v4.is_some() && self.v4 != address.v4;
        differs_v4 || self.v6.is_some() && address.v6.is_some() && self.v6 != address.v6
    }
}

/// Take `address` for a session. In the state file at once, like one of a pool.
pub fn take_ipv4(address: Ipv4Addr) -> bool {
    let smf = crate::smf_self();
    let Ok(smf) = smf.read() else {
        return false;
    };
    let is_taken = smf.ipv4_pool.take(address);
    if is_taken {
        smf.persist();
    }
    is_taken
}
