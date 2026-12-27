//! Framed routes (#3563, TS 23.501 §5.6.14, TS 29.244 §5.16): an IP network behind a UE, which
//! its PDU session reaches. A PDR has them in its PDI, as Framed-Route and Framed-IPv6-Route.
//!
//! A downlink packet goes to the session that has its destination: as the UE's own address, else
//! as the longest framed route. The kernel gets a route to the TUN device for each framed route
//! that the UEs' subnets do not hold already ([`Kernel`]).

use crate::n4_build::{pfcp_ie, ParsedPdi};
use crate::nat_exclude::Outcome;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc};

/// The most framed routes of a session.
pub const MAX_PER_SESSION: usize = 32;

/// The routing protocol number of our routes in the kernel (`ip route ... proto`), by which
/// those of an earlier run are found. No other daemon of iproute2's list has it.
const PROTO: &str = "153";

/// A range of addresses, its host bits cleared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Route {
    addr: IpAddr,
    len: u8,
}

impl std::fmt::Display for Route {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

/// The first `len` bits of `addr`.
fn masked(addr: IpAddr, len: u8) -> IpAddr {
    match addr {
        IpAddr::V4(a) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(len.min(32)));
            Ipv4Addr::from(u32::from(a) & mask.unwrap_or(0)).into()
        }
        IpAddr::V6(a) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(len.min(128)));
            Ipv6Addr::from(u128::from(a) & mask.unwrap_or(0)).into()
        }
    }
}

impl Route {
    /// `None` when `len` is longer than the address.
    pub fn new(addr: IpAddr, len: u8) -> Option<Self> {
        let longest = if addr.is_ipv4() { 32 } else { 128 };
        (len <= longest).then(|| Self {
            addr: masked(addr, len),
            len,
        })
    }

    /// The prefix that the value of a Framed-Route (RFC 2865 §5.22) or of a Framed-IPv6-Route
    /// (RFC 3162 §2.5) starts with; the gateway and the metrics after it say nothing here. An
    /// IPv4 prefix without a length has that of its class. RFC 3162 has no such rule, so an
    /// IPv6 prefix needs one.
    pub fn parse(value: &[u8], ipv6: bool) -> Option<Self> {
        let text = std::str::from_utf8(value).ok()?;
        let prefix = text.split_ascii_whitespace().next()?;
        let (addr, len) = match prefix.split_once('/') {
            Some((addr, len)) => (addr, Some(len.parse().ok()?)),
            None => (prefix, None),
        };
        if ipv6 {
            return Self::new(IpAddr::V6(addr.parse().ok()?), len?);
        }
        let addr: Ipv4Addr = addr.parse().ok()?;
        let class = match addr.octets()[0] {
            0..=127 => 8,
            128..=191 => 16,
            _ => 24,
        };
        Self::new(IpAddr::V4(addr), len.unwrap_or(class))
    }

    /// A subnet as the UPF's settings have it.
    pub fn subnet(text: &str) -> Option<Self> {
        let (addr, len) = text.split_once('/')?;
        Self::new(addr.parse().ok()?, len.parse().ok()?)
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        self.addr.is_ipv4() == ip.is_ipv4() && masked(ip, self.len) == self.addr
    }

    /// Whether all of `other` is in this one.
    pub fn holds(&self, other: &Self) -> bool {
        self.len <= other.len && self.contains(other.addr)
    }

    pub fn overlaps(&self, other: &Self) -> bool {
        self.holds(other) || other.holds(self)
    }

    /// The IE that has such a route.
    fn ie_type(&self) -> u16 {
        match self.addr {
            IpAddr::V4(_) => pfcp_ie::FRAMED_ROUTE,
            IpAddr::V6(_) => pfcp_ie::FRAMED_IPV6_ROUTE,
        }
    }

    /// `ip`'s option for the family.
    fn family(&self) -> &'static str {
        if self.addr.is_ipv4() {
            "-4"
        } else {
            "-6"
        }
    }

    /// Whether it has addresses that no network behind a UE has: every address, or those of a
    /// host, a link or a group.
    fn is_special(&self) -> bool {
        const SPECIAL: [&str; 9] = [
            "0.0.0.0/8",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "224.0.0.0/3",
            "::/128",
            "::1/128",
            "::ffff:0:0/96",
            "fe80::/10",
            "ff00::/8",
        ];
        let mut special = SPECIAL.iter().filter_map(|s| Self::subnet(s));
        special.any(|s| self.overlaps(&s))
    }
}

/// A Framed-Route or Framed-IPv6-Route IE of a PDI: its type, and the route if it has one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FramedIe {
    pub ie_type: u16,
    pub route: Option<Route>,
}

/// What a PDR with framed routes matches: an address in one of them, or the UE's own when its
/// PDI has that too (TS 29.244 Table 7.5.2.2-2 NOTE 5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PdrRoutes {
    pub routes: Vec<Route>,
    pub with_ue: bool,
}

impl PdrRoutes {
    /// Those of `pdi`, or `None` when it has no framed route.
    pub fn of(pdi: &ParsedPdi) -> Option<Arc<Self>> {
        let routes: Vec<Route> = pdi.framed_routes.iter().filter_map(|f| f.route).collect();
        let with_ue = pdi.ue_ip_address.is_some();
        (!routes.is_empty()).then(|| Arc::new(Self { routes, with_ue }))
    }
}

/// Why a PDR's framed route is refused: the PDR, the IE, and the reason for the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub pdr_id: u16,
    pub ie_type: u16,
    pub why: String,
}

/// What a framed route may not take from the UPF.
#[derive(Debug, Clone, Default)]
pub struct Surroundings {
    /// The addresses of this host, and the networks on its links other than the TUN device.
    pub own: Vec<IpAddr>,
    pub links: Vec<Route>,
    /// The peers on N3, N9 and N4.
    pub peers: Vec<IpAddr>,
    /// The subnets of the UEs.
    pub ue_subnets: Vec<Route>,
}

impl Surroundings {
    /// Why `route` cannot be that of the session whose UE has the addresses `ue`.
    fn refusal(&self, route: &Route, ue: &[Route]) -> Option<&'static str> {
        if route.is_special() {
            return Some("has every address, or addresses of a host, a link or a group");
        }
        if self.own.iter().any(|ip| route.contains(*ip)) {
            return Some("has an address of this UPF");
        }
        if self.peers.iter().any(|ip| route.contains(*ip)) {
            return Some("has the address of a peer of this UPF");
        }
        if self.links.iter().any(|link| route.overlaps(link)) {
            return Some("overlaps a network this UPF is on");
        }
        // The UE's own address may be in one of its framed routes (TS 23.501 §5.6.14).
        let of_the_ue = ue.iter().any(|ue| route.overlaps(ue));
        let taken = |s: &Route| route.overlaps(s) && !(of_the_ue && s.holds(route));
        if self.ue_subnets.iter().any(taken) {
            return Some("overlaps a subnet of the UEs");
        }
        None
    }

    /// The first framed route of `pdis` that cannot be applied. `ethernet` says that the
    /// session is not of the IP type, the only one that has them (TS 29.244 §5.16).
    pub fn first_refusal<'a>(
        &self,
        pdis: impl IntoIterator<Item = (u16, &'a ParsedPdi)>,
        ue: &[Route],
        ethernet: bool,
    ) -> Option<Refusal> {
        pdis.into_iter().find_map(|(pdr_id, pdi)| {
            pdi.framed_routes.iter().find_map(|framed| {
                let why = match &framed.route {
                    _ if ethernet => "a framed route in an Ethernet PDU session".to_string(),
                    None => "a framed route that is no prefix".to_string(),
                    Some(route) => {
                        let why = self.refusal(route, ue)?;
                        format!("the framed route {route}, which {why}")
                    }
                };
                Some(Refusal {
                    pdr_id,
                    ie_type: framed.ie_type,
                    why,
                })
            })
        })
    }
}

/// The framed routes of a session by PDR, as the PFCP layer keeps them.
pub type ByPdr = BTreeMap<u16, Vec<Route>>;

/// What `held` is after a message that removes the PDRs `removed` and gives others the PDIs
/// `pdis`: a PDI is replaced as a whole.
pub fn after<'a>(
    held: &ByPdr,
    removed: &[u16],
    pdis: impl IntoIterator<Item = (u16, &'a ParsedPdi)>,
) -> ByPdr {
    let mut after = held.clone();
    after.retain(|pdr_id, _| !removed.contains(pdr_id));
    for (pdr_id, pdi) in pdis {
        match PdrRoutes::of(pdi) {
            Some(framed) => after.insert(pdr_id, framed.routes.clone()),
            None => after.remove(&pdr_id),
        };
    }
    after
}

/// Why a session cannot have the routes `wanted`: they are too many, or one of them is in
/// `others`, those of the other sessions. Two sessions can have routes of which one holds the
/// other: the longer one counts.
pub fn conflict<'a>(
    wanted: &ByPdr,
    others: impl IntoIterator<Item = &'a ByPdr>,
) -> Option<Refusal> {
    let all = || {
        wanted
            .iter()
            .flat_map(|(id, routes)| routes.iter().map(move |r| (*id, *r)))
    };
    let refusal = |(pdr_id, route): (u16, Route), why: String| Refusal {
        pdr_id,
        ie_type: route.ie_type(),
        why,
    };
    let mut distinct = HashSet::new();
    for one in all() {
        distinct.insert(one.1);
        if distinct.len() > MAX_PER_SESSION {
            let why = format!("more than {MAX_PER_SESSION} framed routes in the session");
            return Some(refusal(one, why));
        }
    }
    if distinct.is_empty() {
        return None;
    }
    let mut taken = others.into_iter().flat_map(|o| o.values().flatten());
    let route = taken.find(|r| distinct.contains(r))?;
    let one = all().find(|(_, r)| r == route)?;
    let why = format!("the framed route {route}, which another session has");
    Some(refusal(one, why))
}

/// Which session has each framed route.
#[derive(Debug, Default)]
pub struct Index {
    v4: BTreeMap<u8, HashMap<IpAddr, u64>>,
    v6: BTreeMap<u8, HashMap<IpAddr, u64>>,
}

impl Index {
    fn family(&self, ip: IpAddr) -> &BTreeMap<u8, HashMap<IpAddr, u64>> {
        if ip.is_ipv4() {
            &self.v4
        } else {
            &self.v6
        }
    }

    fn family_mut(&mut self, ip: IpAddr) -> &mut BTreeMap<u8, HashMap<IpAddr, u64>> {
        if ip.is_ipv4() {
            &mut self.v4
        } else {
            &mut self.v6
        }
    }

    /// The SEIDs of those whose route contains `ip`, with the route, the longest first.
    fn containing(&self, ip: IpAddr) -> impl Iterator<Item = (Route, u64)> + '_ {
        self.family(ip).iter().rev().filter_map(move |(len, by)| {
            let addr = masked(ip, *len);
            by.get(&addr).map(|seid| (Route { addr, len: *len }, *seid))
        })
    }

    /// The session that a packet to `ip` is for.
    pub fn find(&self, ip: IpAddr) -> Option<u64> {
        self.containing(ip).next().map(|(_, seid)| seid)
    }

    pub fn routes_with(&self, ip: IpAddr) -> Vec<Route> {
        self.containing(ip).map(|(route, _)| route).collect()
    }

    /// Whether `route` is that of `seid` now: not while another session has it.
    pub fn insert(&mut self, route: Route, seid: u64) -> bool {
        let by = self.family_mut(route.addr).entry(route.len).or_default();
        *by.entry(route.addr).or_insert(seid) == seid
    }

    /// Whether `seid` had it.
    pub fn remove(&mut self, route: Route, seid: u64) -> bool {
        let family = self.family_mut(route.addr);
        let Some(by) = family.get_mut(&route.len) else {
            return false;
        };
        let had = by.get(&route.addr) == Some(&seid);
        if had {
            by.remove(&route.addr);
        }
        if by.is_empty() {
            family.remove(&route.len);
        }
        had
    }

    pub fn len(&self) -> usize {
        let families = [&self.v4, &self.v6];
        families
            .iter()
            .flat_map(|f| f.values())
            .map(|m| m.len())
            .sum()
    }

    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }
}

/// What the kernel is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Request {
    Add(Route),
    Remove(Route),
    /// It would take the packets for a peer.
    Withdraw(Route),
}

/// The routes of the kernel to the TUN device. A thread of its own runs `ip`, one command after
/// the other, so no packet and no N4 message waits for it.
#[derive(Debug, Default)]
pub struct Kernel {
    requests: Option<mpsc::Sender<Request>>,
    ue_subnets: Vec<Route>,
    missing: Arc<AtomicU64>,
}

impl Kernel {
    /// Route to the device `tun` with `ip`; the kernel routes `ue_subnets` there already.
    pub fn start(
        &mut self,
        tun: &str,
        ue_subnets: Vec<Route>,
        ip: impl FnMut(&[&str]) -> io::Result<Outcome> + Send + 'static,
    ) -> io::Result<()> {
        let (tx, rx) = mpsc::channel();
        let mut worker = Worker {
            tun: tun.to_string(),
            ip,
            installed: HashSet::new(),
            missing: self.missing.clone(),
        };
        std::thread::Builder::new()
            .name("framed-routes".into())
            .spawn(move || {
                worker.flush();
                for request in rx {
                    worker.run(request);
                }
            })?;
        self.requests = Some(tx);
        self.ue_subnets = ue_subnets;
        Ok(())
    }

    pub fn ue_subnets(&self) -> &[Route] {
        &self.ue_subnets
    }

    fn request(&self, request: Request, route: Route) {
        let Some(requests) = &self.requests else {
            return;
        };
        if !self.ue_subnets.iter().any(|s| s.holds(&route)) {
            let _ = requests.send(request);
        }
    }

    pub fn add(&self, route: Route) {
        self.request(Request::Add(route), route);
    }

    pub fn remove(&self, route: Route) {
        self.request(Request::Remove(route), route);
    }

    pub fn withdraw(&self, route: Route) {
        self.request(Request::Withdraw(route), route);
    }

    /// How often a framed route did not get into the kernel, or was taken out of it.
    pub fn missing(&self) -> u64 {
        self.missing.load(Ordering::Relaxed)
    }
}

struct Worker<F> {
    tun: String,
    ip: F,
    /// The routes that we added.
    installed: HashSet<Route>,
    missing: Arc<AtomicU64>,
}

impl<F: FnMut(&[&str]) -> io::Result<Outcome>> Worker<F> {
    /// Remove the routes that an earlier run left on a TUN device that outlived it.
    fn flush(&mut self) {
        for family in ["-4", "-6"] {
            let args = [family, "route", "flush", "dev", &self.tun, "proto", PROTO];
            if let Err(why) = done((self.ip)(&args)) {
                log::debug!("No framed routes of an earlier run removed ({family}): {why}");
            }
        }
    }

    fn run(&mut self, request: Request) {
        match request {
            Request::Add(route) => {
                if let Err(why) = self.add(route) {
                    self.missing.fetch_add(1, Ordering::Relaxed);
                    log::warn!(
                        "The framed route {route} is not routed to {}, so the kernel gives the \
                         UPF no packets for it: {why}",
                        self.tun
                    );
                }
            }
            Request::Remove(route) => self.remove(route),
            Request::Withdraw(route) => {
                if self.installed.contains(&route) {
                    self.missing.fetch_add(1, Ordering::Relaxed);
                    log::warn!(
                        "The framed route {route} is no longer routed to {}: a peer of this UPF \
                         has an address in it",
                        self.tun
                    );
                    self.remove(route);
                }
            }
        }
    }

    fn add(&mut self, route: Route) -> Result<(), String> {
        let (family, text) = (route.family(), route.to_string());
        // Not `replace`: a route of another device is not ours to take.
        let shown = done((self.ip)(&[family, "route", "show", "exact", &text]))?;
        let mut lines = shown.lines().filter(|l| !l.trim().is_empty()).peekable();
        if lines.peek().is_some() {
            let mut ours = false;
            for line in lines {
                let words: Vec<&str> = line.split_whitespace().collect();
                let has = |key, value| words.windows(2).any(|w| w == [key, value]);
                if !has("dev", self.tun.as_str()) {
                    return Err("the kernel has another route for it".into());
                }
                ours |= has("proto", PROTO);
            }
            if ours {
                self.installed.insert(route);
            }
            return Ok(());
        }
        let tun = self.tun.as_str();
        done((self.ip)(&[
            family, "route", "add", &text, "dev", tun, "proto", PROTO,
        ]))?;
        self.installed.insert(route);
        log::info!("The framed route {route} is routed to {}", self.tun);
        Ok(())
    }

    fn remove(&mut self, route: Route) {
        if !self.installed.remove(&route) {
            return;
        }
        let (family, text) = (route.family(), route.to_string());
        let tun = self.tun.as_str();
        let args = [family, "route", "del", &text, "dev", tun, "proto", PROTO];
        if let Err(why) = done((self.ip)(&args)) {
            log::warn!("The framed route {route} is still routed to {tun}: {why}");
        }
    }
}

/// What a command printed, or why it failed.
fn done(ran: io::Result<Outcome>) -> Result<String, String> {
    match ran {
        Ok(done) if done.ok => Ok(done.stdout),
        Ok(done) => Err(done.stderr.trim().to_string()),
        Err(e) => Err(format!("ip: {e}")),
    }
}

/// The addresses of this host, and the networks on its links other than `tun`.
pub fn own_networks(tun: Option<&str>) -> (Vec<IpAddr>, Vec<Route>) {
    let (mut own, mut links) = (Vec::new(), Vec::new());
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `getifaddrs` writes the head of a list it allocates, which is freed below.
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        log::warn!(
            "No list of this host's addresses: {}",
            io::Error::last_os_error()
        );
        return (own, links);
    }
    let mut next = list;
    // SAFETY: `next` is null or an entry of the list, which lives until `freeifaddrs`.
    while let Some(entry) = unsafe { next.as_ref() } {
        next = entry.ifa_next;
        // SAFETY: both are null or point to a socket address of the family they name.
        let (ip, mask) = unsafe { (address(entry.ifa_addr), address(entry.ifa_netmask)) };
        let Some(ip) = ip else { continue };
        own.push(ip);
        // SAFETY: the name of an entry is a string that ends with a zero.
        let name = unsafe { std::ffi::CStr::from_ptr(entry.ifa_name) };
        let len = match mask {
            Some(IpAddr::V4(m)) => u32::from(m).leading_ones(),
            Some(IpAddr::V6(m)) => u128::from(m).leading_ones(),
            None => continue,
        };
        if tun.is_none_or(|tun| name.to_bytes() != tun.as_bytes()) {
            links.extend(Route::new(ip, len as u8).filter(|r| r.len > 0));
        }
    }
    // SAFETY: the list of `getifaddrs`, freed once; nothing refers to it any more.
    unsafe { libc::freeifaddrs(list) };
    (own, links)
}

/// The IP address in `sa`.
///
/// # Safety
/// `sa` is null or points to a socket address of the family it names.
unsafe fn address(sa: *const libc::sockaddr) -> Option<IpAddr> {
    let family = i32::from(unsafe { sa.as_ref() }?.sa_family);
    match family {
        libc::AF_INET => {
            let sin = unsafe { std::ptr::read_unaligned(sa.cast::<libc::sockaddr_in>()) };
            Some(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)).into())
        }
        libc::AF_INET6 => {
            let sin6 = unsafe { std::ptr::read_unaligned(sa.cast::<libc::sockaddr_in6>()) };
            Some(Ipv6Addr::from(sin6.sin6_addr.s6_addr).into())
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn route(text: &str) -> Route {
        Route::subnet(text).unwrap()
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn the_value_of_the_ie_is_read_3563() {
        let v4 = |text: &str| Route::parse(text.as_bytes(), false).map(|r| r.to_string());
        let v6 = |text: &str| Route::parse(text.as_bytes(), true).map(|r| r.to_string());
        for (text, want) in [
            ("203.0.113.0/24", "203.0.113.0/24"),
            ("203.0.113.0/24 0.0.0.0 1", "203.0.113.0/24"),
            ("203.0.113.77/25 192.0.2.1 1 2 -1 3 400", "203.0.113.0/25"),
            ("203.0.113.7/32", "203.0.113.7/32"),
            // RFC 2865 §5.22: without a length, that of the class.
            ("10.1.2.3", "10.0.0.0/8"),
            ("172.16.2.3 0.0.0.0 1", "172.16.0.0/16"),
            ("192.0.2.3", "192.0.2.0/24"),
            ("0.0.0.0/0", "0.0.0.0/0"),
        ] {
            assert_eq!(v4(text).as_deref(), Some(want), "{text}");
        }
        assert_eq!(
            v6("2001:db8:f::1/48 2001:db8::1 1").as_deref(),
            Some("2001:db8:f::/48")
        );
        for bad in [
            "",
            " ",
            "203.0.113.0/33",
            "203.0.113.0/",
            "203.0.113.0/-1",
            "203.0.113.0/24;reboot",
            "203.0.113",
            "2001:db8::/32",
            "dev eth0",
        ] {
            assert_eq!(v4(bad), None, "{bad}");
        }
        for bad in ["2001:db8::", "2001:db8::/129", "203.0.113.0/24", "::/x"] {
            assert_eq!(v6(bad), None, "{bad}");
        }
        assert_eq!(Route::parse(&[0xff, 0xfe, b'/', b'8'], false), None);
    }

    /// What a framed route must not take from the UPF, and from other UEs.
    #[test]
    fn a_route_does_not_take_what_is_not_the_ues_3563() {
        let near = Surroundings {
            own: vec![
                ip("198.51.100.9"),
                ip("2001:db8:9::1"),
                ip("10.45.0.1"),
                // On the loopback device, without a network.
                ip("192.0.2.200"),
            ],
            links: vec![route("198.51.100.0/28"), route("2001:db8:9::/64")],
            peers: vec![ip("203.0.113.5"), ip("2001:db8:8::5")],
            ue_subnets: vec![route("10.45.0.0/16"), route("2001:db8:45::/48")],
        };
        let ue = [route("10.45.7.1/32"), route("2001:db8:45:7::/64")];
        let good = |text: &str| near.refusal(&route(text), &ue).is_none();
        for fine in [
            "198.51.100.16/28",
            "203.0.113.128/25",
            "203.0.113.4/32",
            "192.168.0.0/16",
            "2001:db8:f::/48",
            "2001:db8:8::6/128",
            // The UE's own address may be in a framed route.
            "10.45.7.0/24",
            "10.45.7.1/32",
            "2001:db8:45:7::/64",
            "2001:db8:45:7:1::/80",
            "2001:db8:45::/56",
        ] {
            assert!(good(fine), "{fine}");
        }
        for bad in [
            "0.0.0.0/0",
            "::/0",
            "0.0.0.0/1",
            "128.0.0.0/1",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "224.0.0.0/4",
            "255.255.255.255/32",
            "::1/128",
            "::/3",
            "::ffff:203.0.113.0/120",
            "fe80::/64",
            "ff02::/16",
            // An address of the UPF, its links.
            "198.51.100.9/32",
            "198.51.100.0/24",
            "198.51.100.2/32",
            "192.0.2.0/24",
            "2001:db8:9::/48",
            "2001:db8:9::2/128",
            // A peer.
            "203.0.113.0/24",
            "203.0.113.5/32",
            "2001:db8:8::/48",
            // Other UEs, also when the UE's address is in it.
            "10.45.8.0/24",
            "10.44.0.0/15",
            "10.0.0.0/8",
            "2001:db8:45:8::/64",
            "2001:db8::/32",
        ] {
            assert!(!good(bad), "{bad}");
        }
    }

    /// What a modification leaves of the routes: a removed PDR has none, and neither has one
    /// whose new PDI names none. The others keep theirs.
    #[test]
    fn a_modification_changes_the_routes_3563() {
        let pdi = |routes: &[&str]| ParsedPdi {
            framed_routes: (routes.iter())
                .map(|r| FramedIe {
                    ie_type: pfcp_ie::FRAMED_ROUTE,
                    route: Some(route(r)),
                })
                .collect(),
            ..Default::default()
        };
        let (a, b) = ("203.0.113.0/24", "198.18.0.0/16");
        let by = |of: &[(u16, &str)]| -> ByPdr {
            of.iter().map(|(id, r)| (*id, vec![route(r)])).collect()
        };
        let held = by(&[(1, a), (2, a), (3, b)]);
        let (none, other) = (pdi(&[]), pdi(&[b]));
        assert_eq!(after(&held, &[], []), held);
        assert_eq!(after(&held, &[1, 2], []), by(&[(3, b)]));
        assert_eq!(after(&held, &[], [(3, &none)]), by(&[(1, a), (2, a)]));
        assert_eq!(after(&held, &[1], [(2, &other)]), by(&[(2, b), (3, b)]));
        // Created again in the message that removes it.
        assert_eq!(after(&held, &[1, 3], [(1, &other)]), by(&[(1, b), (2, a)]));
    }

    /// The longest route counts, and a route is one session's.
    #[test]
    fn the_index_finds_the_longest_route_3563() {
        let mut index = Index::default();
        assert!(index.is_empty());
        for (text, seid) in [
            ("203.0.113.0/24", 1),
            ("203.0.113.128/25", 2),
            ("203.0.113.200/32", 3),
            ("2001:db8:f::/48", 1),
            ("2001:db8:f:1::/64", 2),
        ] {
            assert!(index.insert(route(text), seid), "{text}");
            assert!(index.insert(route(text), seid), "{text} once more");
            assert!(!index.insert(route(text), 9), "{text} for another session");
        }
        assert_eq!(index.len(), 5);
        for (to, seid) in [
            ("203.0.113.1", Some(1)),
            ("203.0.113.129", Some(2)),
            ("203.0.113.200", Some(3)),
            ("203.0.114.1", None),
            ("2001:db8:f:2::1", Some(1)),
            ("2001:db8:f:1::1", Some(2)),
            ("2001:db8:e::1", None),
        ] {
            assert_eq!(index.find(ip(to)), seid, "{to}");
        }
        assert_eq!(
            index.routes_with(ip("203.0.113.200")),
            ["203.0.113.200/32", "203.0.113.128/25", "203.0.113.0/24"].map(route)
        );
        assert!(!index.remove(route("203.0.113.128/25"), 1), "not its own");
        assert!(index.remove(route("203.0.113.128/25"), 2));
        assert!(!index.remove(route("203.0.113.128/25"), 2));
        assert_eq!(index.find(ip("203.0.113.129")), Some(1));
        for (text, seid) in [
            ("203.0.113.0/24", 1),
            ("203.0.113.200/32", 3),
            ("2001:db8:f::/48", 1),
            ("2001:db8:f:1::/64", 2),
        ] {
            assert!(index.remove(route(text), seid));
        }
        assert!(index.is_empty());
    }

    #[test]
    fn a_session_has_a_limit_of_routes_3563() {
        let routes = |n: usize| -> Vec<Route> {
            (0..n)
                .map(|i| route(&format!("203.0.113.{i}/32")))
                .collect()
        };
        let session = |a: usize, b: usize| ByPdr::from([(2, routes(a)), (3, routes(b))]);
        let none = || std::iter::empty::<&ByPdr>();
        // The same route in two PDRs is one.
        assert_eq!(
            conflict(&session(MAX_PER_SESSION, MAX_PER_SESSION), none()),
            None
        );
        let refusal = conflict(&session(5, MAX_PER_SESSION + 1), none()).unwrap();
        assert_eq!((refusal.pdr_id, refusal.ie_type), (3, 153));
        assert_eq!(conflict(&ByPdr::new(), [&session(1, 1)]), None);

        let other = ByPdr::from([(7, vec![route("2001:db8:f::/48")])]);
        let wanted = |text| ByPdr::from([(2, routes(1)), (4, vec![route(text)])]);
        assert_eq!(
            conflict(&wanted("2001:db8:f::/64"), [&other]),
            None,
            "longer"
        );
        let refusal = conflict(&wanted("2001:db8:f::/48"), [&other]).unwrap();
        assert_eq!((refusal.pdr_id, refusal.ie_type), (4, 155));
    }

    #[test]
    fn the_addresses_of_this_host_are_known_3563() {
        let (own, links) = own_networks(None);
        assert!(own.contains(&ip("127.0.0.1")), "{own:?}");
        assert!(links.contains(&route("127.0.0.0/8")), "{links:?}");
        // The device of the UEs is no link of the UPF, but its address is the UPF's.
        for name in ["lo", "lo0"] {
            let (own, without) = own_networks(Some(name));
            assert!(own.contains(&ip("127.0.0.1")));
            assert!(without.len() <= links.len());
        }
        let either = ["lo", "lo0"].map(|name| own_networks(Some(name)).1);
        let loopback = route("127.0.0.0/8");
        assert!(either.iter().any(|links| !links.contains(&loopback)));
    }

    /// A [`Kernel`] on the device `ogstun` with `ip` made of `answer`, and the commands it ran
    /// after those of its start.
    fn kernel(
        answer: impl Fn(&str) -> Result<&'static str, &'static str> + Send + 'static,
    ) -> (Kernel, mpsc::Receiver<String>) {
        let (tx, rx) = mpsc::channel();
        let mut kernel = Kernel::default();
        let ip = move |args: &[&str]| {
            let command = args.join(" ");
            let answer = answer(&command);
            let _ = tx.send(command);
            Ok(Outcome {
                ok: answer.is_ok(),
                stdout: answer.unwrap_or_default().into(),
                stderr: answer.err().unwrap_or_default().into(),
            })
        };
        let pools = vec![route("10.45.0.0/16")];
        kernel.start("ogstun", pools, ip).unwrap();
        // What a UPF that ended without removing them left.
        for family in ["-4", "-6"] {
            let flush = format!("{family} route flush dev ogstun proto 153");
            assert_eq!(next(&rx), flush);
        }
        (kernel, rx)
    }

    fn next(rx: &mpsc::Receiver<String>) -> String {
        rx.recv_timeout(Duration::from_secs(10)).expect("a command")
    }

    #[test]
    fn the_kernel_gets_and_loses_a_route_3563() {
        let (kernel, rx) = kernel(|_| Ok(""));
        kernel.add(route("203.0.113.7/24"));
        kernel.add(route("2001:db8:f::/48"));
        // The kernel has the subnet of the UEs on the device already.
        kernel.add(route("10.45.7.0/24"));
        kernel.remove(route("10.45.7.0/24"));
        kernel.remove(route("203.0.113.0/24"));
        kernel.remove(route("203.0.113.0/24"));
        kernel.withdraw(route("2001:db8:f::/48"));
        kernel.withdraw(route("2001:db8:f::/48"));
        kernel.remove(route("2001:db8:f::/48"));
        let missing = kernel.missing.clone();
        drop(kernel);
        assert_eq!(
            rx.iter().collect::<Vec<_>>(),
            [
                "-4 route show exact 203.0.113.0/24",
                "-4 route add 203.0.113.0/24 dev ogstun proto 153",
                "-6 route show exact 2001:db8:f::/48",
                "-6 route add 2001:db8:f::/48 dev ogstun proto 153",
                "-4 route del 203.0.113.0/24 dev ogstun proto 153",
                "-6 route del 2001:db8:f::/48 dev ogstun proto 153",
            ]
        );
        assert_eq!(missing.load(Ordering::Relaxed), 1, "the one withdrawn");
    }

    /// The route of another device stays, one on our own is taken over, and one of the operator
    /// on our device is used and stays.
    #[test]
    fn the_kernel_may_have_the_route_already_3563() {
        let (kernel, rx) = kernel(|command| match command {
            "-4 route show exact 198.51.100.0/24" => {
                Ok("198.51.100.0/24 via 192.0.2.1 dev eth0 proto static \n")
            }
            "-4 route show exact 198.51.101.0/24" => Ok("unreachable 198.51.101.0/24 \n"),
            "-4 route show exact 198.51.102.0/24" => Ok("198.51.102.0/24 dev ogstun metric 5 \n\
                 198.51.102.0/24 via 192.0.2.1 dev eth0 metric 9 \n"),
            "-4 route show exact 203.0.113.0/25" => {
                Ok("203.0.113.0/25 dev ogstun proto 153 scope link \n")
            }
            "-4 route show exact 203.0.113.128/25" => {
                Ok("203.0.113.128/25 dev ogstun scope link \n")
            }
            "-4 route add 192.0.2.0/24 dev ogstun proto 153" => {
                Err("RTNETLINK answers: Operation not permitted")
            }
            _ => Ok(""),
        });
        let routes = [
            "198.51.100.0/24",
            "198.51.101.0/24",
            "198.51.102.0/24",
            "203.0.113.0/25",
            "203.0.113.128/25",
            "192.0.2.0/24",
        ]
        .map(route);
        routes.iter().for_each(|r| kernel.add(*r));
        routes.iter().for_each(|r| kernel.remove(*r));
        let missing = kernel.missing.clone();
        drop(kernel);
        let changes = rx.iter().filter(|c| !c.contains(" show "));
        assert_eq!(
            changes.collect::<Vec<_>>(),
            [
                "-4 route add 192.0.2.0/24 dev ogstun proto 153",
                "-4 route del 203.0.113.0/25 dev ogstun proto 153",
            ]
        );
        assert_eq!(missing.load(Ordering::Relaxed), 4);
    }
}
