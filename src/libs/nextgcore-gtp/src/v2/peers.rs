//! The configured peers of a GTPv2-C interface, by address or by host name (#3837).
//!
//! A host name is looked up in a thread of its own: at the start, every [`LOOKUP_INTERVAL`],
//! and earlier when [`PeerSet::look_again`] asks for it. So a peer that gets another address is
//! found again, and one whose name does not resolve yet does not stop the start.
//!
//! The name must resolve to the addresses that the peer sends from. In Kubernetes that is a
//! headless Service, not one with a cluster IP.

use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

/// The port of GTPv2-C (TS 29.274 §4.2.1).
pub const GTPV2C_PORT: u16 = 2123;

/// How often the host names are looked up.
pub const LOOKUP_INTERVAL: Duration = Duration::from_secs(10);

/// The shortest time between two lookups.
pub const LOOKUP_PAUSE: Duration = Duration::from_secs(1);

/// How long an address that a name no longer has still counts as the peer's: what it sent before
/// it moved can come later.
pub const OLD_ADDRESS_HOLD: Duration = Duration::from_secs(60);

/// The shortest time between two log lines on messages that were not taken.
pub const REFUSAL_LOG_INTERVAL: Duration = Duration::from_secs(10);

/// One configured peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    host: Host,
    port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Host {
    Address(IpAddr),
    Name(String),
}

impl Peer {
    /// A peer by its IP address or host name.
    pub fn new(host: &str, port: u16) -> Result<Self, String> {
        let host = match host.parse::<IpAddr>() {
            Ok(ip) => Host::Address(ip.to_canonical()),
            Err(_) if is_host_name(host) => Host::Name(host.to_string()),
            Err(_) => return Err(format!("'{host}' is neither an IP address nor a host name")),
        };
        Ok(Self { host, port })
    }

    /// `host`, `host:port`, `address`, `address:port`, `[address]` or `[address]:port`.
    pub fn parse(entry: &str, default_port: u16) -> Result<Self, String> {
        let bare = entry.strip_prefix('[').and_then(|e| e.strip_suffix(']'));
        let bare = bare.unwrap_or(entry);
        if bare.parse::<IpAddr>().is_ok() {
            return Self::new(bare, default_port);
        }
        if let Ok(at) = entry.parse::<SocketAddr>() {
            return Self::new(&at.ip().to_string(), at.port());
        }
        match entry.split_once(':') {
            None => Self::new(entry, default_port),
            Some((host, port)) => {
                let port = port
                    .parse()
                    .map_err(|_| format!("'{entry}': no such port"))?;
                Self::new(host, port)
            }
        }
    }
}

impl std::fmt::Display for Peer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.host {
            Host::Address(ip) => SocketAddr::new(*ip, self.port).fmt(f),
            Host::Name(name) => write!(f, "{name}:{}", self.port),
        }
    }
}

/// Whether `s` is a host name (RFC 1123). One of digits only is a mistyped address.
fn is_host_name(s: &str) -> bool {
    let name = s.strip_suffix('.').unwrap_or(s);
    name.len() <= 253
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
        && name.contains(|c: char| c.is_ascii_alphabetic())
}

/// The addresses of one peer.
#[derive(Debug, Default)]
struct Addresses {
    now: Vec<IpAddr>,
    /// The ones that the last lookups no longer gave, and until when they still count.
    before: Vec<(IpAddr, Instant)>,
    /// Whether the last lookup gave none.
    unresolved: bool,
}

impl Addresses {
    fn has(&self, ip: IpAddr, at: Instant) -> bool {
        self.now.contains(&ip) || self.before.iter().any(|(old, end)| *old == ip && at < *end)
    }

    /// Take the answer of a lookup. An address that stays keeps its place, so that the peer's
    /// first address does not change with the order of an answer. Whether anything changed.
    fn take(&mut self, answer: &[IpAddr], at: Instant) -> bool {
        let gone = self.now.iter().filter(|ip| !answer.contains(ip));
        let gone: Vec<_> = gone.map(|ip| (*ip, at + OLD_ADDRESS_HOLD)).collect();
        let mut now = self.now.clone();
        now.retain(|ip| answer.contains(ip));
        for ip in answer {
            if !now.contains(ip) {
                now.push(*ip);
            }
        }
        let changed = now != self.now;
        self.now = now;
        self.before
            .retain(|(ip, end)| at < *end && !answer.contains(ip));
        self.before.extend(gone);
        changed
    }
}

/// The configured peers of an interface. A clone is the same set.
#[derive(Debug, Clone, Default)]
pub struct PeerSet {
    inner: Arc<Inner>,
}

#[derive(Debug, Default)]
struct Inner {
    peers: Vec<Peer>,
    /// By the place of the peer in `peers`.
    addresses: RwLock<Vec<Addresses>>,
    wake: Arc<Wake>,
    refused: AtomicU64,
    /// When the last refusal was logged, and how many came since then.
    logged: Mutex<(Option<Instant>, u64)>,
}

#[derive(Debug, Default)]
struct Wake {
    asked: Mutex<bool>,
    changed: Condvar,
}

impl PeerSet {
    /// The set of `peers`. No name is looked up before [`Self::start_lookups`].
    pub fn new(peers: Vec<Peer>) -> Self {
        let addresses = peers.iter().map(|peer| Addresses {
            now: match &peer.host {
                Host::Address(ip) => vec![*ip],
                Host::Name(_) => Vec::new(),
            },
            ..Default::default()
        });
        let addresses = RwLock::new(addresses.collect());
        let inner = Arc::new(Inner {
            peers,
            addresses,
            ..Default::default()
        });
        Self { inner }
    }

    /// The configured peers.
    pub fn peers(&self) -> &[Peer] {
        &self.inner.peers
    }

    /// The address for a request of ours, from a socket at `local`: that of the first peer that
    /// has one of the same family.
    pub fn target(&self, local: IpAddr) -> Option<SocketAddr> {
        let addresses = self.read();
        let mut peers = self.inner.peers.iter().zip(addresses.iter());
        peers.find_map(|(peer, addresses)| {
            let mut now = addresses.now.iter();
            let ip = now.find(|ip| ip.is_ipv4() == local.to_canonical().is_ipv4())?;
            Some(SocketAddr::new(*ip, peer.port))
        })
    }

    /// Whether `from` is an address of a configured peer. A request can come from any port.
    pub fn has(&self, from: IpAddr) -> bool {
        self.has_at(from, Instant::now())
    }

    fn has_at(&self, from: IpAddr, at: Instant) -> bool {
        let from = from.to_canonical();
        self.read().iter().any(|peer| peer.has(from, at))
    }

    /// Whether `a` and `b` are the same, or addresses of one configured peer.
    pub fn same_peer(&self, a: IpAddr, b: IpAddr) -> bool {
        let (a, b, at) = (a.to_canonical(), b.to_canonical(), Instant::now());
        a == b || (self.read().iter()).any(|peer| peer.has(a, at) && peer.has(b, at))
    }

    /// Count a message of a sender that is no configured peer, and look the names up again: a
    /// peer can have moved. With a log line due, how many messages came since the last one.
    pub fn refuse(&self) -> Option<u64> {
        self.look_again();
        self.inner.refused.fetch_add(1, Ordering::Relaxed);
        self.log_due(Instant::now())
    }

    fn log_due(&self, at: Instant) -> Option<u64> {
        let mut logged = lock(&self.inner.logged);
        let (last, since) = &mut *logged;
        if last.is_some_and(|last| at.duration_since(last) < REFUSAL_LOG_INTERVAL) {
            *since += 1;
            return None;
        }
        *last = Some(at);
        Some(std::mem::take(since))
    }

    /// How many messages [`Self::refuse`] counted.
    pub fn refused(&self) -> u64 {
        self.inner.refused.load(Ordering::Relaxed)
    }

    /// Look the names up soon, as after a peer did not answer. Does not wait.
    pub fn look_again(&self) {
        *lock(&self.inner.wake.asked) = true;
        self.inner.wake.changed.notify_one();
    }

    /// Start the thread that looks the names up. It ends some time after the last clone of this
    /// set is gone. Without a name there is nothing to start.
    pub fn start_lookups(&self, interface: &'static str) -> std::io::Result<()> {
        let is_name = |peer: &Peer| matches!(peer.host, Host::Name(_));
        if !self.inner.peers.iter().any(is_name) {
            return Ok(());
        }
        let (set, wake) = (Arc::downgrade(&self.inner), Arc::clone(&self.inner.wake));
        let looking = move || loop {
            *lock(&wake.asked) = false;
            match set.upgrade() {
                Some(inner) => Self { inner }.look_up(interface, resolve, Instant::now()),
                None => return,
            }
            // The pause first: many strangers cost one lookup in this time.
            std::thread::sleep(LOOKUP_PAUSE);
            let asked = lock(&wake.asked);
            let rest = LOOKUP_INTERVAL - LOOKUP_PAUSE;
            drop(
                wake.changed
                    .wait_timeout_while(asked, rest, |asked| !*asked),
            );
        };
        let thread = std::thread::Builder::new().name("gtpc-peer-names".into());
        thread.spawn(looking).map(drop)
    }

    /// Look every name up once. One that does not resolve keeps the addresses it had.
    fn look_up(
        &self,
        interface: &str,
        resolve: impl Fn(&str) -> std::io::Result<Vec<IpAddr>>,
        at: Instant,
    ) {
        for (place, peer) in self.inner.peers.iter().enumerate() {
            let Host::Name(name) = &peer.host else {
                continue;
            };
            let answer: Vec<IpAddr> = match resolve(name) {
                Ok(answer) => answer.iter().map(IpAddr::to_canonical).collect(),
                Err(e) => {
                    log::debug!("{interface} peer {peer}: {e}");
                    Vec::new()
                }
            };
            if let Some((level, what)) = self.take_answer(place, &answer, at) {
                log::log!(level, "{interface} peer {peer} {what}");
            }
        }
    }

    /// Take the answer of a lookup of the peer at `place`, and give the log line on it. A name
    /// that goes on not to resolve is no news: only the first such lookup is a warning.
    fn take_answer(
        &self,
        place: usize,
        answer: &[IpAddr],
        at: Instant,
    ) -> Option<(log::Level, String)> {
        let mut addresses = self.inner.addresses.write();
        let addresses = addresses.as_mut().unwrap_or_else(|e| e.get_mut());
        let peer = &mut addresses[place];
        let before = std::mem::replace(&mut peer.unresolved, answer.is_empty());
        if answer.is_empty() {
            let level = if before {
                log::Level::Debug
            } else {
                log::Level::Warn
            };
            let known = peer.now.len();
            return Some((level, format!("does not resolve; {known} address(es) kept")));
        }
        let count = answer.len();
        let what = match (before, peer.take(answer, at)) {
            (true, _) => format!("resolves now, to {count} address(es)"),
            (false, true) => format!("has {count} address(es), not the ones before"),
            (false, false) => return None,
        };
        Some((log::Level::Info, what))
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, Vec<Addresses>> {
        let addresses = self.inner.addresses.read();
        addresses.unwrap_or_else(PoisonError::into_inner)
    }
}

/// A comma-separated list of [`Peer::parse`] with [`GTPV2C_PORT`].
impl FromStr for PeerSet {
    type Err = String;

    fn from_str(list: &str) -> Result<Self, String> {
        let entries = list.split(',').map(str::trim).filter(|e| !e.is_empty());
        let peers: Result<_, _> = entries.map(|e| Peer::parse(e, GTPV2C_PORT)).collect();
        Ok(Self::new(peers?))
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn resolve(name: &str) -> std::io::Result<Vec<IpAddr>> {
    let found = std::net::ToSocketAddrs::to_socket_addrs(&(name, 0))?;
    Ok(found.map(|at| at.ip()).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn answers(list: &'static str) -> impl Fn(&str) -> std::io::Result<Vec<IpAddr>> {
        move |_| match list {
            "" => Err(std::io::Error::other("no such name")),
            list => Ok(list.split(' ').map(ip).collect()),
        }
    }

    fn target(set: &PeerSet) -> Option<String> {
        set.target(ip("10.0.0.1")).map(|at| at.to_string())
    }

    #[test]
    fn a_peer_is_an_address_or_a_name_with_or_without_a_port_3837() {
        for (entry, shown) in [
            ("10.0.0.9", "10.0.0.9:2123"),
            ("10.0.0.9:2124", "10.0.0.9:2124"),
            ("fd00::9", "[fd00::9]:2123"),
            ("[fd00::9]", "[fd00::9]:2123"),
            ("[fd00::9]:2124", "[fd00::9]:2124"),
            ("mme", "mme:2123"),
            (
                "mme.nextg-1.svc.cluster.local:2124",
                "mme.nextg-1.svc.cluster.local:2124",
            ),
        ] {
            assert_eq!(Peer::parse(entry, 2123).unwrap().to_string(), shown);
        }
        for entry in [
            "",
            "10.0.0.999",
            "10.0.0",
            "mme:",
            "mme:70000",
            "-mme",
            "[mme]",
            "mme..x",
            "m me",
            "http://mme",
            "10.0.0.9:x",
        ] {
            assert!(Peer::parse(entry, 2123).is_err(), "{entry}");
        }
    }

    #[test]
    fn only_a_configured_address_is_a_peer_3837() {
        let set: PeerSet = "10.0.0.9:2124, 10.0.0.10".parse().unwrap();
        assert!(set.has(ip("10.0.0.9")) && set.has(ip("10.0.0.10")));
        assert!(set.has(ip("::ffff:10.0.0.9")), "from a dual-stack socket");
        assert!(!set.has(ip("10.0.0.11")));
        assert_eq!(
            target(&set).unwrap(),
            "10.0.0.9:2124",
            "the first one is asked"
        );
        assert!(set.same_peer(ip("10.0.0.9"), ip("10.0.0.9")));
        assert!(!set.same_peer(ip("10.0.0.9"), ip("10.0.0.10")), "two peers");
        // None configured: nobody is a peer.
        let none = PeerSet::default();
        assert!(!none.has(ip("127.0.0.1")) && target(&none).is_none());
    }

    #[test]
    fn a_name_without_an_address_gets_one_later_3837() {
        let set: PeerSet = "mme:2124".parse().unwrap();
        let start = Instant::now();
        set.look_up("N26", answers(""), start);
        assert!(target(&set).is_none() && !set.has(ip("10.0.0.9")));
        set.look_up("N26", answers("fd00::9 10.0.0.9"), start);
        assert_eq!(
            target(&set).unwrap(),
            "10.0.0.9:2124",
            "of the socket's family"
        );
        assert_eq!(
            set.target(ip("fd00::1")).unwrap().to_string(),
            "[fd00::9]:2124"
        );
        assert!(set.same_peer(ip("10.0.0.9"), ip("fd00::9")), "one peer");
    }

    #[test]
    fn a_peer_that_moved_has_its_old_address_for_a_short_time_3837() {
        let set: PeerSet = "mme".parse().unwrap();
        let start = Instant::now();
        set.look_up("N26", answers("10.0.0.9 10.0.0.8"), start);
        set.look_up("N26", answers("10.0.0.8 10.0.0.9"), start);
        assert_eq!(
            target(&set).unwrap(),
            "10.0.0.9:2123",
            "the order says nothing"
        );
        // While the name does not resolve, its last addresses stay, for any time.
        for after in [Duration::ZERO, OLD_ADDRESS_HOLD, OLD_ADDRESS_HOLD * 100] {
            set.look_up("N26", answers(""), start + after);
            assert_eq!(target(&set).unwrap(), "10.0.0.9:2123");
            assert!(set.has_at(ip("10.0.0.9"), start + after + OLD_ADDRESS_HOLD));
        }

        set.look_up("N26", answers("10.0.0.7"), start);
        assert_eq!(target(&set).unwrap(), "10.0.0.7:2123");
        let last = start + OLD_ADDRESS_HOLD - Duration::from_millis(1);
        for (at, old) in [
            (start, true),
            (last, true),
            (start + OLD_ADDRESS_HOLD, false),
        ] {
            assert_eq!(set.has_at(ip("10.0.0.9"), at), old);
            assert!(set.has_at(ip("10.0.0.7"), at));
        }
        // Further lookups do not make the time longer.
        set.look_up("N26", answers("10.0.0.7"), last);
        assert!(!set.has_at(ip("10.0.0.9"), start + OLD_ADDRESS_HOLD));
    }

    #[test]
    fn a_name_that_does_not_resolve_is_one_warning_3837() {
        use log::Level::{Debug, Info, Warn};
        let set: PeerSet = "10.0.0.1,mme".parse().unwrap();
        let (a, b) = ([ip("10.0.0.9")], [ip("10.0.0.8")]);
        let steps: [(&[IpAddr], _); 11] = [
            (&[], Some(Warn)), // the first lookup of all
            (&[], Some(Debug)),
            (&[], Some(Debug)),
            (&a, Some(Info)),
            (&a, None),
            (&[], Some(Warn)), // it no longer resolves
            (&[], Some(Debug)),
            (&a, Some(Info)), // again, with the same address
            (&b, Some(Info)), // another address
            (&b, None),
            (&[], Some(Warn)),
        ];
        for (step, (answer, level)) in steps.into_iter().enumerate() {
            let line = set.take_answer(1, answer, Instant::now());
            assert_eq!(line.map(|(level, _)| level), level, "step {step}");
        }
    }

    #[test]
    fn refusals_are_counted_and_logged_at_times_3837() {
        let set = PeerSet::default();
        assert_eq!(set.refuse(), Some(0), "the first one is logged");
        assert_eq!((set.refuse(), set.refuse()), (None, None));
        assert_eq!(set.clone().refused(), 3);
        let later = Instant::now() + REFUSAL_LOG_INTERVAL;
        assert_eq!(set.log_due(later), Some(2), "how many had no line");
        assert_eq!(set.log_due(later), None);
    }

    /// The thread itself, with the one name that every host knows.
    #[test]
    fn the_names_are_looked_up_in_the_background_3837() {
        let set: PeerSet = "localhost".parse().unwrap();
        set.start_lookups("N26").unwrap();
        let end = Instant::now() + Duration::from_secs(20);
        while !set.has(ip("127.0.0.1")) {
            assert!(Instant::now() < end, "localhost has no address");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}
