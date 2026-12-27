//! #3554: Neighbour Solicitations and Advertisements (RFC 4861) of the devices of an Ethernet
//! network, as far as the UPF needs them to respond to one (TS 23.501 §5.6.10.2).

use std::net::Ipv6Addr;

use crate::ethernet::{Frame, Mac};
use crate::neighbours::Message;

const ETHERTYPE: u16 = 0x86DD;
const ICMPV6: u8 = 58;
const SOLICITATION: u8 = 135;
const ADVERTISEMENT: u8 = 136;
/// The octets of the IPv6 header, and of both messages without their options.
const HEADER: usize = 40;
const FIXED: usize = 24;
/// The options with the address of the sender of a solicitation, and with that of the target.
const SOURCE_LINK_LAYER: u8 = 1;
const TARGET_LINK_LAYER: u8 = 2;
/// The flags of an advertisement.
const ROUTER: u8 = 0x80;
const SOLICITED: u8 = 0x40;

/// Whether a frame is what the application ID [`crate::ethernet::SOLICITATIONS`] names: "IPv6
/// Next Header type as 58 and ICMP Field Type as 135" (TS 29.244 §5.13.3).
pub(crate) fn is_solicitation(frame: &Frame) -> bool {
    let ip = frame.payload;
    frame.kind == ETHERTYPE
        && ip.first().is_some_and(|v| v >> 4 == 6)
        && ip.get(6) == Some(&ICMPV6)
        && ip.get(HEADER) == Some(&SOLICITATION)
}

/// What a frame says, if it is such a message and proper (RFC 4861 §7.1.1, §7.1.2).
pub(crate) fn message_of(frame: &Frame) -> Option<Message> {
    let ip = frame.payload;
    let header: &[u8; HEADER] = ip.first_chunk()?;
    // With another hop limit a router forwarded it.
    let proper = header[0] >> 4 == 6 && header[6] == ICMPV6 && header[7] == 255;
    if frame.kind != ETHERTYPE || !proper {
        return None;
    }
    let len = usize::from(u16::from_be_bytes([header[4], header[5]]));
    let icmp = ip.get(HEADER..HEADER + len)?;
    let (source, destination) = (address(&header[8..24])?, address(&header[24..])?);
    // The type, the code, the checksum, the flags; the target; the options.
    if icmp.len() < FIXED || icmp[1] != 0 || sum(source, destination, icmp) != 0xFFFF {
        return None;
    }
    let target = address(&icmp[8..FIXED])?;
    let link_layer = |of| link_layer_address(&icmp[FIXED..], of);
    if target.is_multicast() {
        return None;
    }
    match icmp[0] {
        SOLICITATION => {
            // One without a source asks whether another device has the address (RFC 4862).
            let own = link_layer(SOURCE_LINK_LAYER)?;
            let claimed = of_a_device(source)
                .then_some(source)
                .filter(|_| own.is_none_or(|mac| mac == frame.source));
            let to_all = destination == solicited_node(target)
                && frame.destination == group_address(destination);
            let asks = to_all && own.is_some() && claimed.is_some_and(|ip| ip != target);
            Some(Message {
                claimed: claimed.map(Into::into),
                asked: asks.then_some(target.into()),
                to_all,
                is_proof: false,
                is_reply: false,
                router: None,
            })
        }
        ADVERTISEMENT => {
            // The reply to a solicitation for all has the address, one for a single device
            // may leave it out.
            let own = link_layer(TARGET_LINK_LAYER)?;
            let claimed = of_a_device(target) && own.is_none_or(|mac| mac == frame.source);
            let solicited = icmp[4] & SOLICITED != 0 && !destination.is_multicast();
            Some(Message {
                claimed: claimed.then_some(target.into()),
                asked: None,
                to_all: frame.destination[0] & 1 != 0,
                is_proof: false,
                is_reply: solicited && own.is_some(),
                router: Some(icmp[4] & ROUTER != 0),
            })
        }
        _ => None,
    }
}

/// The advertisement of `holder` for the solicitation in `request`, a whole frame: in the same
/// VLAN, and without the Override flag, so that one of the device itself counts more.
pub(crate) fn reply(request: &[u8], frame: &Frame, holder: Mac, is_router: bool) -> Vec<u8> {
    let ip = frame.payload;
    let (asker, target) = (&ip[8..24], &ip[HEADER + 8..HEADER + FIXED]);
    let flags = SOLICITED | if is_router { ROUTER } else { 0 };
    let mut icmp = vec![ADVERTISEMENT, 0, 0, 0, flags, 0, 0, 0];
    icmp.extend_from_slice(target);
    icmp.extend_from_slice(&[TARGET_LINK_LAYER, 1]);
    icmp.extend_from_slice(&holder);
    if let (Some(from), Some(to)) = (address(target), address(asker)) {
        let sum = !sum(from, to, &icmp);
        icmp[2..4].copy_from_slice(&sum.to_be_bytes());
    }
    let tags = &request[12..request.len() - ip.len()];
    let header = [0x60, 0, 0, 0, 0, icmp.len() as u8, ICMPV6, 255];
    [
        &frame.source[..],
        &holder,
        tags,
        &header,
        target,
        asker,
        &icmp,
    ]
    .concat()
}

fn address(octets: &[u8]) -> Option<Ipv6Addr> {
    Some(<[u8; 16]>::try_from(octets).ok()?.into())
}

fn of_a_device(ip: Ipv6Addr) -> bool {
    !(ip.is_unspecified() || ip.is_loopback() || ip.is_multicast())
}

/// The solicited-node multicast address of a target (RFC 4291 §2.7.1).
fn solicited_node(target: Ipv6Addr) -> Ipv6Addr {
    let mut group = [0xFF, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xFF, 0, 0, 0];
    group[13..].copy_from_slice(&target.octets()[13..]);
    group.into()
}

/// The MAC address of an IPv6 multicast address (RFC 2464 §7).
fn group_address(group: Ipv6Addr) -> Mac {
    let [.., a, b, c, d] = group.octets();
    [0x33, 0x33, a, b, c, d]
}

/// The link-layer address in the option `of`, if there is one. `None` when the options are
/// malformed: one of no length, or cut off.
fn link_layer_address(mut options: &[u8], of: u8) -> Option<Option<Mac>> {
    let mut found = None;
    while !options.is_empty() {
        let len = usize::from(*options.get(1)?) * 8;
        if len == 0 {
            return None;
        }
        let option = options.get(..len)?;
        if option[0] == of && found.is_none() {
            found = Some(option[2..8].try_into().ok()?);
        }
        options = &options[len..];
    }
    Some(found)
}

/// The ones' complement sum of an ICMPv6 message with its pseudo-header (RFC 8200 §8.1): 0xFFFF
/// when its checksum is right.
fn sum(source: Ipv6Addr, destination: Ipv6Addr, icmp: &[u8]) -> u16 {
    let words = |octets: &[u8]| -> u32 {
        let pairs = octets.chunks(2);
        pairs
            .map(|p| u32::from(p[0]) << 8 | p.get(1).copied().map_or(0, u32::from))
            .sum()
    };
    // At most 65535 octets of a payload: this does not overflow.
    let mut sum = words(&source.octets())
        + words(&destination.octets())
        + words(icmp)
        + icmp.len() as u32
        + u32::from(ICMPV6);
    while sum > 0xFFFF {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum as u16
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// An ICMPv6 message in a frame, with a right checksum.
    pub(crate) fn frame_of(
        (to, from): (Mac, Mac),
        (source, destination): (Ipv6Addr, Ipv6Addr),
        mut icmp: Vec<u8>,
    ) -> Vec<u8> {
        let sum = !sum(source, destination, &icmp);
        icmp[2..4].copy_from_slice(&sum.to_be_bytes());
        let header = [0x60, 0, 0, 0, 0, icmp.len() as u8, ICMPV6, 255];
        let (source, destination) = (source.octets(), destination.octets());
        [
            &to[..],
            &from,
            &[0x86, 0xDD],
            &header,
            &source,
            &destination,
            &icmp,
        ]
        .concat()
    }

    fn body(kind: u8, flags: u8, target: Ipv6Addr, option: Option<(u8, Mac)>) -> Vec<u8> {
        let option = option.map(|(kind, mac)| [&[kind, 1][..], &mac].concat());
        let head = [kind, 0, 0, 0, flags, 0, 0, 0];
        [&head[..], &target.octets(), &option.unwrap_or_default()].concat()
    }

    /// The solicitation of a device for `target`, to its group.
    pub(crate) fn solicitation((mac, ip): (Mac, Ipv6Addr), target: Ipv6Addr) -> Vec<u8> {
        let group = solicited_node(target);
        let option = of_a_device(ip).then_some((SOURCE_LINK_LAYER, mac));
        let icmp = body(SOLICITATION, 0, target, option);
        frame_of((group_address(group), mac), (ip, group), icmp)
    }

    /// The advertisement of a device to the one that asked.
    pub(crate) fn advertisement(
        (mac, ip): (Mac, Ipv6Addr),
        (to, to_ip): (Mac, Ipv6Addr),
        flags: u8,
    ) -> Vec<u8> {
        let icmp = body(ADVERTISEMENT, flags, ip, Some((TARGET_LINK_LAYER, mac)));
        frame_of((to, mac), (ip, to_ip), icmp)
    }

    const A: Mac = [2, 0, 0, 0, 0, 0xa];
    const HOST: Mac = [2, 0, 0, 0, 1, 1];

    fn ip(last: u16) -> Ipv6Addr {
        Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0xab12, last)
    }

    fn read(bytes: &[u8]) -> Option<Message> {
        message_of(&Frame::parse(bytes).unwrap())
    }

    /// From RFC 4291 §2.7.1 and RFC 2464 §7.
    #[test]
    fn the_group_of_an_address_3554() {
        let group = solicited_node("4037::1:800:200e:8c6c".parse().unwrap());
        assert_eq!(group, "ff02::1:ff0e:8c6c".parse::<Ipv6Addr>().unwrap());
        assert_eq!(group_address(group), [0x33, 0x33, 0xff, 0x0e, 0x8c, 0x6c]);
    }

    #[test]
    fn only_a_proper_message_counts_3554() {
        let good = solicitation((A, ip(1)), ip(2));
        let message = read(&good).unwrap();
        assert_eq!(message.claimed, Some(ip(1).into()));
        assert_eq!(message.asked, Some(ip(2).into()));
        assert!(message.to_all && !message.is_reply && !message.is_proof);
        assert!(is_solicitation(&Frame::parse(&good).unwrap()));
        // Octets after the packet do not count.
        assert!(read(&[&good[..], &[1; 6]].concat()).is_some());

        // The version, the next header, the hop limit, the checksum, the code, the length.
        for (at, value) in [
            (14, 0x40),
            (20, 17),
            (21, 254),
            (57, good[57] ^ 1),
            (55, 1),
            (19, 40),
        ] {
            let mut wrong = good.clone();
            wrong[at] = value;
            assert!(read(&wrong).is_none(), "octet {at}");
        }
        for n in 14..good.len() {
            assert!(read(&good[..n]).is_none(), "{n} octets");
        }
        // The code with a checksum that is right for it.
        let group = solicited_node(ip(2));
        let to = (group_address(group), A);
        let with = |change: &dyn Fn(&mut Vec<u8>)| {
            let own = Some((SOURCE_LINK_LAYER, A));
            let mut icmp = body(SOLICITATION, 0, ip(2), own);
            change(&mut icmp);
            read(&frame_of(to, (ip(1), group), icmp))
        };
        assert!(with(&|_| ()).is_some());
        assert!(with(&|icmp| icmp[1] = 1).is_none());
        assert!(
            with(&|icmp| icmp[25] = 0).is_none(),
            "an option of no length"
        );
        assert!(with(&|icmp| icmp[25] = 2).is_none(), "an option cut off");
        assert!(
            with(&|icmp| icmp[8] = 0xff).is_none(),
            "a group as the target"
        );
        assert!(with(&|icmp| icmp.truncate(20)).is_none());
        // The address of another device, and none.
        assert_eq!(with(&|icmp| icmp[31] = 9).unwrap().claimed, None);
        assert_eq!(with(&|icmp| icmp.truncate(24)).unwrap().asked, None);
    }

    /// One to a device alone is for it (RFC 4861 §7.3.3), one without a source for all.
    #[test]
    fn a_solicitation_that_is_not_answered_3554() {
        let icmp = || body(SOLICITATION, 0, ip(2), Some((SOURCE_LINK_LAYER, A)));
        let alone = read(&frame_of((HOST, A), (ip(1), ip(2)), icmp())).unwrap();
        assert_eq!((alone.asked, alone.to_all), (None, false));
        assert_eq!(alone.claimed, Some(ip(1).into()));
        let other = solicited_node(ip(3));
        let other = read(&frame_of((group_address(other), A), (ip(1), other), icmp()));
        assert_eq!(other.unwrap().asked, None);
        let detection = read(&solicitation((A, Ipv6Addr::UNSPECIFIED), ip(2))).unwrap();
        assert_eq!((detection.claimed, detection.asked), (None, None));
        assert_eq!(read(&solicitation((A, ip(2)), ip(2))).unwrap().asked, None);
    }

    #[test]
    fn an_advertisement_is_read_3554() {
        let to = (HOST, ip(9));
        let reply = read(&advertisement((A, ip(1)), to, SOLICITED | ROUTER)).unwrap();
        assert_eq!((reply.claimed, reply.asked), (Some(ip(1).into()), None));
        assert!(reply.is_reply && !reply.is_proof && !reply.to_all);
        assert_eq!(reply.router, Some(true));
        let own = read(&advertisement((A, ip(1)), to, 0)).unwrap();
        assert_eq!((own.is_reply, own.router), (false, Some(false)));
        // To all nodes it is no reply, whatever it says.
        let all = "ff02::1".parse().unwrap();
        let all = read(&advertisement(
            (A, ip(1)),
            (group_address(all), all),
            SOLICITED,
        ))
        .unwrap();
        assert!(!all.is_reply && all.to_all);
        // For another device than the one that sends it, and without the address.
        let with = |option| {
            let icmp = body(ADVERTISEMENT, SOLICITED, ip(1), option);
            read(&frame_of((HOST, A), (ip(1), ip(9)), icmp)).unwrap()
        };
        assert_eq!(with(Some((TARGET_LINK_LAYER, HOST))).claimed, None);
        let without = with(None);
        assert_eq!(
            (without.claimed, without.is_reply),
            (Some(ip(1).into()), false)
        );
    }

    #[test]
    fn a_reply_is_a_proper_advertisement_3554() {
        let request = solicitation((HOST, ip(9)), ip(1));
        let request = [&request[..12], &[0x81, 0, 0, 7], &request[12..], &[0; 4]].concat();
        let frame = Frame::parse(&request).unwrap();
        for is_router in [false, true] {
            let reply = reply(&request, &frame, A, is_router);
            let flags = SOLICITED | if is_router { ROUTER } else { 0 };
            let want = advertisement((A, ip(1)), (HOST, ip(9)), flags);
            let want = [&want[..12], &[0x81, 0, 0, 7], &want[12..]].concat();
            assert_eq!(reply, want);
            let read = read(&reply).unwrap();
            assert!(read.is_reply && read.router == Some(is_router));
        }
    }
}
