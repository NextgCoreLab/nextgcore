//! #3554: which IPv4 addresses the devices of an Ethernet network have, from their own ARP
//! packets (RFC 826), so that the UPF can respond to a request for one (TS 23.501 §5.6.10.2).
//!
//! An address is learned from a packet that went to every device, or from the reply to a request
//! that did. The device that really has it then heard of it, and speaks up: with two that have
//! an address nothing is answered. Without this a device could take an address from another one
//! that never hears of it.

use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use crate::ethernet::{Frame, Key, Mac, Port, Vlan};

const ETHERTYPE: u16 = 0x0806;
/// Ethernet and IPv4, with the lengths of their addresses.
const ETHERNET_IPV4: [u8; 6] = [0, 1, 8, 0, 6, 4];
const REQUEST: u16 = 1;
const REPLY: u16 = 2;
/// The octets of an ARP packet for Ethernet and IPv4.
const LEN: usize = 28;

/// An ARP packet for Ethernet and IPv4.
#[derive(Clone, Copy)]
pub(crate) struct Arp {
    is_request: bool,
    sender: (Mac, Ipv4Addr),
    target: Ipv4Addr,
}

impl Arp {
    /// `None` for another frame, and for one whose sender is not the source of the frame.
    pub(crate) fn of(frame: &Frame) -> Option<Self> {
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
    pub(crate) fn claimed(&self) -> Option<Ipv4Addr> {
        let ip = self.sender.1;
        let of_no_device =
            ip.octets()[0] == 0 || ip.is_loopback() || ip.is_multicast() || ip.is_broadcast();
        (!of_no_device).then_some(ip)
    }

    pub(crate) fn is_reply(&self) -> bool {
        !self.is_request
    }

    /// The address that is asked for. `None` in a probe and an announcement (RFC 5227), which
    /// every device has to hear, and in a reply.
    pub(crate) fn asked(&self) -> Option<Ipv4Addr> {
        let asks = self.is_request && self.claimed().is_some_and(|ip| ip != self.target);
        asks.then_some(self.target)
    }
}

/// The reply of `holder` to the ARP request `request`, a whole frame: in the same VLAN and of
/// the same length.
pub(crate) fn reply(request: &[u8], frame: &Frame, holder: Mac) -> Vec<u8> {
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

/// Which device has which address. All of it is for one VLAN, and is of a device that the MAC
/// table of the switch has.
#[derive(Debug, Default)]
pub(crate) struct Claims {
    holders: HashMap<(Vlan, Ipv4Addr), Vec<(Mac, Instant)>>,
    /// The addresses of a device, and where it is.
    of: HashMap<Key, (Port, HashSet<Ipv4Addr>)>,
    /// How many are behind each interface.
    behind: HashMap<Port, usize>,
}

impl Claims {
    pub(crate) fn behind(&self, port: Port) -> usize {
        self.behind.get(&port).copied().unwrap_or(0)
    }

    pub(crate) fn total(&self) -> usize {
        self.behind.values().sum()
    }

    /// The devices that have `ip`.
    pub(crate) fn holders(
        &self,
        vlan: Vlan,
        ip: Ipv4Addr,
        now: Instant,
        ageing: Duration,
    ) -> impl Iterator<Item = Mac> + '_ {
        let holders = self.holders.get(&(vlan, ip)).into_iter().flatten();
        holders
            .filter(move |(_, seen)| now.saturating_duration_since(*seen) <= ageing)
            .map(|(mac, _)| *mac)
    }

    /// Note that the device `key` still has `ip`, if it had until now.
    pub(crate) fn renew(&mut self, key: &Key, ip: Ipv4Addr, now: Instant, ageing: Duration) {
        let holders = self.holders.get_mut(&(key.0, ip)).into_iter().flatten();
        for (mac, seen) in holders {
            if *mac == key.1 && now.saturating_duration_since(*seen) <= ageing {
                *seen = now;
            }
        }
    }

    /// Note that the device `key`, which is behind `port`, has `ip`. `false` when there is no
    /// place for it: with `most` behind the port.
    pub(crate) fn claim(
        &mut self,
        port: Port,
        key: Key,
        ip: Ipv4Addr,
        most: usize,
        now: Instant,
        ageing: Duration,
    ) -> bool {
        let (vlan, mac) = key;
        if let Some(holders) = self.holders.get_mut(&(vlan, ip)) {
            if let Some((_, seen)) = holders.iter_mut().find(|(m, _)| *m == mac) {
                *seen = now;
                return true;
            }
            let old = |seen: &Instant| now.saturating_duration_since(*seen) > ageing;
            let old: Vec<Mac> = (holders.iter().filter(|(_, seen)| old(seen)))
                .map(|(mac, _)| *mac)
                .collect();
            for mac in old {
                self.remove(&(vlan, mac), ip);
            }
        }
        if self.behind(port) >= most {
            return false;
        }
        let holders = self.holders.entry((vlan, ip)).or_default();
        if holders.len() < MOST_HOLDERS {
            holders.push((mac, now));
            let of = self.of.entry(key).or_insert_with(|| (port, HashSet::new()));
            of.1.insert(ip);
            *self.behind.entry(port).or_default() += 1;
        }
        true
    }

    fn remove(&mut self, key: &Key, ip: Ipv4Addr) {
        let Some((port, ips)) = self.of.get_mut(key) else {
            return;
        };
        if !ips.remove(&ip) {
            return;
        }
        let port = *port;
        if ips.is_empty() {
            self.of.remove(key);
        }
        if let Some(n) = self.behind.get_mut(&port) {
            *n -= 1;
            if *n == 0 {
                self.behind.remove(&port);
            }
        }
        if let Some(holders) = self.holders.get_mut(&(key.0, ip)) {
            holders.retain(|(mac, _)| *mac != key.1);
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

    /// Forget those of its addresses that it did not use in an ARP packet for `ageing`.
    pub(crate) fn forget_old(&mut self, key: &Key, now: Instant, ageing: Duration) {
        let ips = self.of.get(key).map(|(_, ips)| ips.clone());
        for ip in ips.into_iter().flatten() {
            if !self.holders(key.0, ip, now, ageing).any(|mac| mac == key.1) {
                self.remove(key, ip);
            }
        }
    }
}
