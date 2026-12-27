//! #3554: which IP addresses the devices of an Ethernet network have, from their own ARP packets
//! (RFC 826) and [`crate::nd`], so that the UPF can respond to a request for one (TS 23.501
//! §5.6.10.2).
//!
//! An address is learned from an ARP packet that went to every device, or from the reply to a
//! request that did. The device that really has it then heard of it, and speaks up: with two that
//! have an address nothing is answered. Without this a device could take an address from another
//! one that never hears of it. No device looks at the source of a Neighbour Solicitation, or
//! defends its address against an advertisement for all (RFC 4861 §7.2.5): these are no proof,
//! but enough for a doubt about another device.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use crate::ethernet::{Frame, Holder, Key, Mac, Port, Vlan, BROADCAST};
use crate::n4_build::proxying;
use crate::nd;

const ETHERTYPE: u16 = 0x0806;
/// Ethernet and IPv4, with the lengths of their addresses.
const ETHERNET_IPV4: [u8; 6] = [0, 1, 8, 0, 6, 4];
const REQUEST: u16 = 1;
const REPLY: u16 = 2;
/// The octets of an ARP packet for Ethernet and IPv4.
const LEN: usize = 28;

/// What a device says about IP addresses in an ARP packet or a Neighbour Discovery message.
#[derive(Clone, Copy)]
pub(crate) struct Message {
    /// The address that the sender has.
    pub(crate) claimed: Option<IpAddr>,
    /// The address that it asks all others for. `None` when each of them has to hear the message
    /// itself: whether another has the address, and that the sender has it.
    pub(crate) asked: Option<IpAddr>,
    /// Whether it is for every device.
    pub(crate) to_all: bool,
    /// Whether the device that really has `claimed` speaks up when it hears it.
    pub(crate) is_proof: bool,
    /// Whether it answers a request.
    pub(crate) is_reply: bool,
    /// Whether the sender is a router, where it says so.
    pub(crate) router: Option<bool>,
}

impl Message {
    pub(crate) fn of(frame: &Frame) -> Option<Self> {
        let arp = Arp::of(frame).map(|arp| arp.message(frame));
        arp.or_else(|| nd::message_of(frame))
    }

    pub(crate) fn claim(&self) -> Option<Claim> {
        self.claimed.map(|ip| Claim {
            ip,
            proven: self.is_proof,
            router: self.router,
        })
    }
}

/// The flag of the Proxying IE for the request `frame` (TS 29.244 §8.2.97).
pub(crate) fn proxying_flag(frame: &Frame) -> u8 {
    match frame.kind {
        ETHERTYPE => proxying::ARP,
        _ => proxying::INS,
    }
}

/// The reply of `holder` to the request `request`, a whole frame that a [`Message`] was read from.
pub(crate) fn reply(request: &[u8], frame: &Frame, holder: &Holder) -> Vec<u8> {
    match frame.kind {
        ETHERTYPE => arp_reply(request, frame, holder.mac),
        _ => nd::reply(request, frame, holder.mac, holder.is_router),
    }
}

/// An ARP packet for Ethernet and IPv4.
#[derive(Clone, Copy)]
struct Arp {
    is_request: bool,
    sender: (Mac, Ipv4Addr),
    target: Ipv4Addr,
}

impl Arp {
    /// `None` for another frame, and for one whose sender is not the source of the frame.
    fn of(frame: &Frame) -> Option<Self> {
        let packet: &[u8; LEN] = frame.payload.first_chunk()?;
        if frame.kind != ETHERTYPE || packet[..6] != ETHERNET_IPV4 {
            return None;
        }
        let is_request = match u16::from_be_bytes([packet[6], packet[7]]) {
            REQUEST => true,
            REPLY => false,
            _ => return None,
        };
        let ip = |at: usize| Ipv4Addr::from([0, 1, 2, 3].map(|n| packet[at + n]));
        let mac: Mac = packet[8..14].try_into().ok()?;
        (mac == frame.source).then(|| Self {
            is_request,
            sender: (mac, ip(14)),
            target: ip(24),
        })
    }

    /// The address that the sender says it has. `None` in a probe, which asks whether another
    /// has the address (RFC 5227).
    fn claimed(&self) -> Option<Ipv4Addr> {
        let ip = self.sender.1;
        let of_no_device =
            ip.octets()[0] == 0 || ip.is_loopback() || ip.is_multicast() || ip.is_broadcast();
        (!of_no_device).then_some(ip)
    }

    /// The address that is asked for. `None` in a probe and an announcement (RFC 5227), which
    /// every device has to hear, and in a reply.
    fn asked(&self) -> Option<Ipv4Addr> {
        let asks = self.is_request && self.claimed().is_some_and(|ip| ip != self.target);
        asks.then_some(self.target)
    }

    fn message(&self, frame: &Frame) -> Message {
        let to_all = frame.destination == BROADCAST;
        Message {
            claimed: self.claimed().map(Into::into),
            asked: self.asked().filter(|_| to_all).map(Into::into),
            to_all,
            is_proof: to_all,
            is_reply: !self.is_request,
            router: None,
        }
    }
}

/// The reply of `holder` to the ARP request `request`, a whole frame: in the same VLAN and of
/// the same length.
fn arp_reply(request: &[u8], frame: &Frame, holder: Mac) -> Vec<u8> {
    let mut reply = request.to_vec();
    reply[..6].copy_from_slice(&frame.source);
    reply[6..12].copy_from_slice(&holder);
    let start = request.len() - frame.payload.len();
    let (asked, packet) = (&frame.payload[..LEN], &mut reply[start..]);
    packet[6..8].copy_from_slice(&REPLY.to_be_bytes());
    packet[8..14].copy_from_slice(&holder);
    packet[14..18].copy_from_slice(&asked[24..28]);
    packet[18..28].copy_from_slice(&asked[8..18]);
    reply
}

/// The most devices that are held for one address. Two make a conflict, more change nothing.
const MOST_HOLDERS: usize = 2;

/// That a device has an address.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Claim {
    pub(crate) ip: IpAddr,
    /// `false`: it only makes a conflict.
    pub(crate) proven: bool,
    pub(crate) router: Option<bool>,
}

#[derive(Debug)]
struct Holding {
    mac: Mac,
    seen: Instant,
    proven: bool,
    is_router: bool,
}

impl Holding {
    fn is_live(&self, now: Instant, ageing: Duration) -> bool {
        now.saturating_duration_since(self.seen) <= ageing
    }
}

/// How many times as many IPv6 as IPv4 addresses are held behind an interface: a device has a
/// link-local address, a stable one, and temporary ones of several days (RFC 8981).
const IPV6_SHARE: usize = 4;

/// Which device has which address. All of it is for one VLAN, and is of a device that the MAC
/// table of the switch has.
#[derive(Debug, Default)]
pub(crate) struct Claims {
    holders: HashMap<(Vlan, IpAddr), Vec<Holding>>,
    /// The addresses of a device, and where it is.
    of: HashMap<Key, (Port, HashSet<IpAddr>)>,
    /// How many are behind each interface, of IPv4 and of IPv6.
    behind: HashMap<(Port, bool), usize>,
}

impl Claims {
    pub(crate) fn behind(&self, port: Port, ipv6: bool) -> usize {
        self.behind.get(&(port, ipv6)).copied().unwrap_or(0)
    }

    pub(crate) fn total(&self, ipv6: bool) -> usize {
        let of_kind = self.behind.iter().filter(|((_, v6), _)| *v6 == ipv6);
        of_kind.map(|(_, n)| n).sum()
    }

    /// The devices that have `ip`: whether that is proven, and whether each is a router.
    pub(crate) fn holders(
        &self,
        vlan: Vlan,
        ip: IpAddr,
        now: Instant,
        ageing: Duration,
    ) -> impl Iterator<Item = (Mac, bool, bool)> + '_ {
        let holders = self.holders.get(&(vlan, ip)).into_iter().flatten();
        holders
            .filter(move |h| h.is_live(now, ageing))
            .map(|h| (h.mac, h.proven, h.is_router))
    }

    /// Note that the device `key` still has the address of `claim`, if it had until now.
    pub(crate) fn renew(&mut self, key: &Key, claim: Claim, now: Instant, ageing: Duration) {
        let holders = self.holders.get_mut(&(key.0, claim.ip));
        for holding in holders.into_iter().flatten() {
            if holding.mac == key.1 && holding.is_live(now, ageing) {
                holding.seen = now;
                holding.is_router = claim.router.unwrap_or(holding.is_router);
            }
        }
    }

    /// Note that the device `key`, which is behind `port`, has an address. `false` when there is no
    /// place for it: with `most` IPv4 addresses behind the port, or [`IPV6_SHARE`] times as many
    /// IPv6 addresses.
    pub(crate) fn claim(
        &mut self,
        port: Port,
        key: Key,
        claim: Claim,
        most: usize,
        now: Instant,
        ageing: Duration,
    ) -> bool {
        let ((vlan, mac), ip) = (key, claim.ip);
        let new = Holding {
            mac,
            seen: now,
            proven: claim.proven,
            is_router: claim.router.unwrap_or(false),
        };
        if let Some(holders) = self.holders.get_mut(&(vlan, ip)) {
            if let Some(held) = holders.iter_mut().find(|h| h.mac == mac) {
                let live = held.is_live(now, ageing);
                *held = Holding {
                    proven: new.proven || live && held.proven,
                    is_router: claim.router.unwrap_or(held.is_router),
                    ..new
                };
                return true;
            }
            let old = holders.iter().filter(|h| !h.is_live(now, ageing));
            let old: Vec<Mac> = old.map(|h| h.mac).collect();
            for mac in old {
                self.remove(&(vlan, mac), ip);
            }
        }
        let most = if ip.is_ipv6() {
            most.saturating_mul(IPV6_SHARE)
        } else {
            most
        };
        if self.behind(port, ip.is_ipv6()) >= most {
            return false;
        }
        let holders = self.holders.entry((vlan, ip)).or_default();
        if holders.len() < MOST_HOLDERS {
            holders.push(new);
            let of = self.of.entry(key).or_insert_with(|| (port, HashSet::new()));
            of.1.insert(ip);
            *self.behind.entry((port, ip.is_ipv6())).or_default() += 1;
        }
        true
    }

    fn remove(&mut self, key: &Key, ip: IpAddr) {
        let Some((port, ips)) = self.of.get_mut(key) else {
            return;
        };
        if !ips.remove(&ip) {
            return;
        }
        let behind = (*port, ip.is_ipv6());
        if ips.is_empty() {
            self.of.remove(key);
        }
        if let Some(n) = self.behind.get_mut(&behind) {
            *n -= 1;
            if *n == 0 {
                self.behind.remove(&behind);
            }
        }
        if let Some(holders) = self.holders.get_mut(&(key.0, ip)) {
            holders.retain(|h| h.mac != key.1);
            if holders.is_empty() {
                self.holders.remove(&(key.0, ip));
            }
        }
    }

    /// Forget what the device `key` has.
    pub(crate) fn forget(&mut self, key: &Key) {
        let ips = self.of.get(key).map(|(_, ips)| ips.clone());
        for ip in ips.into_iter().flatten() {
            self.remove(key, ip);
        }
    }

    /// Forget those of its addresses that it did not name in a message for `ageing`.
    pub(crate) fn forget_old(&mut self, key: &Key, now: Instant, ageing: Duration) {
        let ips = self.of.get(key).map(|(_, ips)| ips.clone());
        for ip in ips.into_iter().flatten() {
            if !(self.holders(key.0, ip, now, ageing)).any(|(mac, ..)| mac == key.1) {
                self.remove(key, ip);
            }
        }
    }
}
