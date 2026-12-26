//! IPv6 Neighbor Discovery on the link between a UE and this SMF, its router
//! (#2668, TS 23.501 §5.8.2.2.3, RFC 4861).

use std::net::Ipv6Addr;

/// The SMF's own address on the link of every PDU session.
pub const ROUTER: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
/// The interface identifier that the UE gets for its link-local address. The link has these
/// two alone, so one value for all UEs is unique on each.
pub const UE_INTERFACE_ID: [u8; 8] = [0, 0, 0, 0, 0, 0, 0, 2];

const ALL_NODES: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
/// The flow descriptions of what a UE sends to its router: a Router Solicitation, and a
/// Neighbor Solicitation for [`ROUTER`], to its solicited-node address or to itself. They
/// cannot name the ICMPv6 type, so [`answer`] looks at it.
pub const TO_ROUTER: [&str; 3] = [
    "permit out 58 from ff02::2/128 to assigned",
    "permit out 58 from ff02::1:ff00:1/128 to assigned",
    "permit out 58 from fe80::1/128 to assigned",
];

const ICMPV6: u8 = 58;
const ROUTER_SOLICITATION: u8 = 133;
const ROUTER_ADVERTISEMENT: u8 = 134;
const NEIGHBOR_SOLICITATION: u8 = 135;
const NEIGHBOR_ADVERTISEMENT: u8 = 136;
const HEADER: usize = 40;

/// What a session's router advertises.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Advertised {
    /// The /64 of the session.
    pub prefix: Ipv6Addr,
    pub mtu: Option<u16>,
    pub dns: Vec<Ipv6Addr>,
}

fn link_local(a: Ipv6Addr) -> bool {
    a.segments()[0] & 0xffc0 == 0xfe80
}

/// The Internet checksum over the pseudo-header and `body` (RFC 4443 §2.3): 0 for a body
/// with its right checksum in it.
fn checksum(src: Ipv6Addr, dst: Ipv6Addr, body: &[u8]) -> u16 {
    let len = (body.len() as u32).to_be_bytes();
    let parts: [&[u8]; 5] = [&src.octets(), &dst.octets(), &len, &[0, 0, 0, ICMPV6], body];
    let words = parts.iter().flat_map(|p| p.chunks(2));
    let mut sum: u32 = words
        .map(|w| u32::from(w[0]) << 8 | u32::from(*w.get(1).unwrap_or(&0)))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// An ICMPv6 message in its IPv6 packet, with the hop limit of Neighbor Discovery.
pub(crate) fn packet(src: Ipv6Addr, dst: Ipv6Addr, mut body: Vec<u8>) -> Vec<u8> {
    let sum = checksum(src, dst, &body);
    body[2..4].copy_from_slice(&sum.to_be_bytes());
    let mut out = vec![0x60, 0, 0, 0];
    out.extend((body.len() as u16).to_be_bytes());
    out.extend([ICMPV6, 255]);
    out.extend(src.octets());
    out.extend(dst.octets());
    out.extend(body);
    out
}

/// A Router Advertisement (RFC 4861 §4.2) to all nodes of the link. The UE makes its own
/// address in the prefix, with no DHCPv6; nothing else is on the link. The prefix has no
/// end while the session lives. The router's lifetime is the longest there is (RFC 8319).
pub fn router_advertisement(to: &Advertised) -> Vec<u8> {
    advertisement_to(to, ALL_NODES)
}

fn advertisement_to(to: &Advertised, dst: Ipv6Addr) -> Vec<u8> {
    const FOREVER: [u8; 4] = [0xff; 4];
    let mut body = vec![ROUTER_ADVERTISEMENT, 0, 0, 0, 64, 0, 0xff, 0xff];
    body.extend([0; 8]); // reachable time, retransmission timer: the UE's own
    if let Some(mtu) = to.mtu {
        body.extend([5, 1, 0, 0]);
        body.extend(u32::from(mtu).to_be_bytes());
    }
    // Prefix Information: A set, L not.
    body.extend([3, 4, 64, 0x40]);
    body.extend(FOREVER);
    body.extend(FOREVER);
    body.extend([0; 4]);
    body.extend(to.prefix.octets());
    if !to.dns.is_empty() {
        // Recursive DNS Server (RFC 8106 §5.1).
        let dns = &to.dns[..to.dns.len().min(3)];
        body.extend([25, 1 + 2 * dns.len() as u8, 0, 0]);
        body.extend(FOREVER);
        body.extend(dns.iter().flat_map(|a| a.octets()));
    }
    packet(ROUTER, dst, body)
}

/// Whether the options of a message are well-formed (RFC 4861 §6.1.1), and whether one is a
/// Source Link-Layer Address.
fn options(mut d: &[u8]) -> Option<bool> {
    let mut source = false;
    while !d.is_empty() {
        let len = 8 * usize::from(*d.get(1)?);
        source |= d[0] == 1;
        d = d.get(len..).filter(|_| len > 0)?;
    }
    Some(source)
}

/// The answer to what the UE sent to its router, or `None` for what is not answered: another
/// message, or one that is not valid (RFC 4861 §6.1.1, §7.1.1).
pub fn answer(ip: &[u8], router: &Advertised) -> Option<Vec<u8>> {
    let (head, body) = ip.split_at_checked(HEADER)?;
    let address = |at: usize| Ipv6Addr::from(<[u8; 16]>::try_from(&head[at..at + 16]).unwrap());
    let (src, dst) = (address(8), address(24));
    let len = usize::from(u16::from_be_bytes([head[4], head[5]]));
    let valid = head[0] >> 4 == 6
        && len == body.len()
        && (head[6], head[7]) == (ICMPV6, 255)
        && checksum(src, dst, body) == 0;
    if !valid || body.len() < 8 || body[1] != 0 {
        return None;
    }
    let ours = src.segments()[..4] == router.prefix.segments()[..4];
    if !(link_local(src) || src.is_unspecified() || ours) || src == ROUTER {
        return None;
    }
    match body[0] {
        ROUTER_SOLICITATION => {
            let source = options(&body[8..])?;
            if src.is_unspecified() {
                return (!source).then(|| advertisement_to(router, ALL_NODES));
            }
            Some(advertisement_to(router, src))
        }
        NEIGHBOR_SOLICITATION => {
            let target = body.get(8..24)?;
            let source = options(&body[24..])?;
            if target != ROUTER.octets() || (src.is_unspecified() && source) {
                return None;
            }
            // Router, and Solicited when it is not Duplicate Address Detection (§7.2.4).
            let (dst, flags) = match src.is_unspecified() {
                true => (ALL_NODES, 0xa0),
                false => (src, 0xe0),
            };
            let mut body = vec![NEIGHBOR_ADVERTISEMENT, 0, 0, 0, flags, 0, 0, 0];
            body.extend(ROUTER.octets());
            Some(packet(ROUTER, dst, body))
        }
        _ => None,
    }
}

#[cfg(test)]
#[path = "tests/ndp.rs"]
mod tests;
