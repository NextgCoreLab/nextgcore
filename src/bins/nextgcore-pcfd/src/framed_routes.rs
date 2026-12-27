//! The framed routes of a PDU session (#3563, TS 23.501 §5.6.14): the IP networks behind its UE,
//! which the SMF gives with the SM policy association (TS 29.512 §4.2.2.2).
//!
//! The BSF gets them with the binding (TS 29.521 §4.2.2.2), and an AF can name an address in one
//! as the address of the UE (TS 29.513 §6.2 NOTE 2).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct FramedRoutes {
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
}

fn parse(route: &str) -> Option<(IpAddr, u8)> {
    let (addr, len) = route.split_once('/')?;
    let addr: IpAddr = addr.parse().ok()?;
    let longest = if addr.is_ipv4() { 32 } else { 128 };
    let len: u8 = len.parse().ok()?;
    (len <= longest).then_some((addr, len))
}

/// The length of `route` when it has `ip`.
fn length_with(route: &str, ip: IpAddr) -> Option<u8> {
    let (net, len) = parse(route)?;
    let differing = match (net, ip) {
        (IpAddr::V4(net), IpAddr::V4(ip)) => (net.to_bits() ^ ip.to_bits()).leading_zeros(),
        (IpAddr::V6(net), IpAddr::V6(ip)) => (net.to_bits() ^ ip.to_bits()).leading_zeros(),
        _ => return None,
    };
    (differing >= u32::from(len)).then_some(len)
}

impl FramedRoutes {
    /// Of an `SmPolicyContextData`. `Err` names the list that is none of prefixes.
    pub fn of(context: &serde_json::Value) -> Result<Self, &'static str> {
        let list = |name: &'static str, ipv4: bool| -> Result<Vec<String>, &'static str> {
            let routes = match &context[name] {
                serde_json::Value::Null => return Ok(Vec::new()),
                serde_json::Value::Array(routes) => routes.iter(),
                _ => return Err(name),
            };
            let is_one = |r: &&str| parse(r).is_some_and(|(net, _)| net.is_ipv4() == ipv4);
            let texts = routes.map(|r| r.as_str().filter(is_one).map(str::to_string));
            texts.collect::<Option<_>>().ok_or(name)
        };
        Ok(Self {
            ipv4: list("ipv4FrameRouteList", true)?,
            ipv6: list("ipv6FrameRouteList", false)?,
        })
    }

    /// The lists by their names in the data types of the SBI, without the empty ones.
    pub fn members(&self) -> impl Iterator<Item = (&'static str, &Vec<String>)> {
        let both = [
            ("ipv4FrameRouteList", &self.ipv4),
            ("ipv6FrameRouteList", &self.ipv6),
        ];
        both.into_iter().filter(|(_, routes)| !routes.is_empty())
    }

    fn longest(&self, ip: IpAddr) -> Option<u8> {
        let all = self.ipv4.iter().chain(&self.ipv6);
        all.filter_map(|r| length_with(r, ip)).max()
    }

    /// The length of the longest one that has the IPv4 address `ip`.
    pub fn longest_v4(&self, ip: u32) -> Option<u8> {
        self.longest(Ipv4Addr::from(ip).into())
    }

    pub fn longest_v6(&self, ip: [u8; 16]) -> Option<u8> {
        self.longest(Ipv6Addr::from(ip).into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_lists_of_the_smf_are_read_3563() {
        let context = json!({
            "ipv4FrameRouteList": ["192.168.1.0/24", "0.0.0.0/0"],
            "ipv6FrameRouteList": ["2001:db8:a::/48"],
        });
        let both = FramedRoutes::of(&context).unwrap();
        assert_eq!(both.ipv4, ["192.168.1.0/24", "0.0.0.0/0"]);
        assert_eq!(both.ipv6, ["2001:db8:a::/48"]);
        assert_eq!(both.members().count(), 2);
        let none = FramedRoutes::of(&json!({ "ipv4FrameRouteList": null })).unwrap();
        assert_eq!(none, FramedRoutes::default());
        assert_eq!(none.members().count(), 0);
        for (name, wrong) in [
            ("ipv4FrameRouteList", json!("192.168.1.0/24")),
            (
                "ipv4FrameRouteList",
                json!(["192.168.1.0/24", "192.168.1.0/33"]),
            ),
            ("ipv4FrameRouteList", json!(["192.168.1.0"])),
            ("ipv4FrameRouteList", json!(["2001:db8:a::/48"])),
            ("ipv4FrameRouteList", json!([7])),
            ("ipv6FrameRouteList", json!(["10.0.0.0/8"])),
            ("ipv6FrameRouteList", json!(["2001:db8:a::/129"])),
        ] {
            assert_eq!(FramedRoutes::of(&json!({ name: wrong })), Err(name));
        }
    }

    #[test]
    fn the_longest_route_with_an_address_counts_3563() {
        let context = json!({
            "ipv4FrameRouteList": ["192.168.0.0/16", "192.168.1.0/25", "192.168.9.9/32"],
            "ipv6FrameRouteList": ["2001:db8:a::/47", "::/0"],
        });
        let routes = FramedRoutes::of(&context).unwrap();
        for (ip, len) in [
            ("192.168.1.127", Some(25)),
            ("192.168.1.128", Some(16)),
            ("192.168.9.9", Some(32)),
            ("192.169.0.1", None),
            ("2001:db8:b:ffff::1", Some(47)),
            ("2001:db8:c::1", Some(0)),
        ] {
            let found = match ip.parse().unwrap() {
                IpAddr::V4(ip) => routes.longest_v4(ip.to_bits()),
                IpAddr::V6(ip) => routes.longest_v6(ip.octets()),
            };
            assert_eq!(found, len, "{ip}");
        }
    }
}
