//! Who may use the DNS listener, and how much of it (#3047).
//!
//! Each query in progress costs a task, and a forwarded one a socket for up to two
//! seconds. Without a limit one host that sends queries can use up the memory and the
//! file descriptors, and then the SBI of the EASDF fails too.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::sync::{OwnedSemaphorePermit, Semaphore, SemaphorePermit};

/// Defaults of `easdf.dns.max_queries`, `.max_queries_per_source`, `.max_forwards`.
pub const DEFAULT_MAX_QUERIES: usize = 1024;
pub const DEFAULT_MAX_QUERIES_PER_SOURCE: usize = 64;
pub const DEFAULT_MAX_FORWARDS: usize = 256;

/// The limits on queries in progress, shared by all listeners.
#[derive(Debug)]
pub struct QueryLimits {
    queries: Arc<Semaphore>,
    /// One permit per upstream socket. Fewer than `queries`, so that a silent upstream
    /// does not take the places of the queries the EASDF answers itself.
    forwards: Semaphore,
    max_per_source: usize,
    per_source: Mutex<HashMap<IpAddr, usize>>,
}

/// A query in progress; its place is free again when this is dropped.
#[derive(Debug)]
pub struct QueryPermit {
    limits: Arc<QueryLimits>,
    source: IpAddr,
    _place: OwnedSemaphorePermit,
}

impl QueryLimits {
    pub fn new(max_queries: usize, max_per_source: usize, max_forwards: usize) -> Arc<Self> {
        Arc::new(Self {
            queries: Arc::new(Semaphore::new(max_queries)),
            forwards: Semaphore::new(max_forwards),
            max_per_source,
            per_source: Mutex::default(),
        })
    }

    fn sources(&self) -> MutexGuard<'_, HashMap<IpAddr, usize>> {
        self.per_source.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A place for a query from `from`, or the limit that is reached.
    pub fn admit(self: &Arc<Self>, from: IpAddr) -> Result<QueryPermit, &'static str> {
        let source = source_key(from);
        let mut sources = self.sources();
        let in_progress = sources.get(&source).copied().unwrap_or(0);
        if in_progress >= self.max_per_source {
            return Err("per_source_limit");
        }
        let place = self
            .queries
            .clone()
            .try_acquire_owned()
            .map_err(|_| "query_limit")?;
        sources.insert(source, in_progress + 1);
        Ok(QueryPermit {
            limits: self.clone(),
            source,
            _place: place,
        })
    }

    /// A place for an upstream socket.
    pub fn admit_forward(&self) -> Option<SemaphorePermit<'_>> {
        self.forwards.try_acquire().ok()
    }
}

impl Drop for QueryPermit {
    fn drop(&mut self) {
        let mut sources = self.limits.sources();
        if let Some(n) = sources.get_mut(&self.source) {
            *n -= 1;
            if *n == 0 {
                sources.remove(&self.source);
            }
        }
    }
}

/// What counts as one source: an IPv4 address, or an IPv6 /64, because one host can use
/// every address of its /64.
fn source_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() & (!0u128 << 64))),
        v4 => v4,
    }
}

/// An IP network, `address/length`; a bare address is a network of one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Network {
    address: IpAddr,
    length: u8,
}

impl std::str::FromStr for Network {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, String> {
        let bad = || format!("'{raw}' is not an IP network (address/length)");
        let (address, length) = match raw.trim().split_once('/') {
            Some((a, l)) => (a, Some(l.parse::<u8>().map_err(|_| bad())?)),
            None => (raw.trim(), None),
        };
        let address: IpAddr = address.parse().map_err(|_| bad())?;
        let bits = if address.is_ipv4() { 32 } else { 128 };
        let length = length.unwrap_or(bits);
        if length > bits {
            return Err(bad());
        }
        Ok(Self { address, length })
    }
}

impl Network {
    pub fn contains(&self, ip: IpAddr) -> bool {
        let (a, b, bits) = match (self.address, ip) {
            (IpAddr::V4(a), IpAddr::V4(b)) => (a.to_bits().into(), b.to_bits().into(), 32),
            (IpAddr::V6(a), IpAddr::V6(b)) => (a.to_bits(), b.to_bits(), 128),
            _ => return false,
        };
        let host_bits = bits - u32::from(self.length);
        let differing: u128 = a ^ b;
        differing.checked_shr(host_bits).unwrap_or(0) == 0
    }
}

/// Which sources get an answer. A source with a DNS context always does: it is a UE of
/// this network.
#[derive(Debug, Clone, Default)]
pub struct SourcePolicy {
    /// `easdf.dns.allowed_sources`.
    pub networks: Vec<Network>,
    /// Everybody else as well: only in the `dev` profile with no configured network.
    pub open: bool,
}

impl SourcePolicy {
    pub fn admits(&self, ip: IpAddr, has_dns_context: bool) -> bool {
        self.open || has_dns_context || self.networks.iter().any(|n| n.contains(ip))
    }
}

/// How long a listener waits after `failures` failed receives in a row, so that an error
/// that stays does not make it spin.
pub fn receive_pause(failures: u32) -> std::time::Duration {
    std::time::Duration::from_millis((10u64 << failures.min(7)).min(1000))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("test address")
    }

    /// Both limits hold, one source cannot take every place, and a finished query gives
    /// its place back.
    #[test]
    fn queries_in_progress_are_limited_in_total_and_per_source_3047() {
        let limits = QueryLimits::new(3, 2, 1);
        let a = limits.admit(ip("10.45.0.2")).expect("first");
        let _b = limits.admit(ip("10.45.0.2")).expect("second");
        assert_eq!(
            limits.admit(ip("10.45.0.2")).map(|_| ()),
            Err("per_source_limit")
        );
        let _c = limits.admit(ip("10.45.0.3")).expect("another source");
        assert_eq!(
            limits.admit(ip("10.45.0.4")).map(|_| ()),
            Err("query_limit")
        );
        drop(a);
        let _d = limits.admit(ip("10.45.0.2")).expect("a free place");
        assert_eq!(limits.sources().len(), 2);

        let forward = limits.admit_forward();
        assert!(forward.is_some() && limits.admit_forward().is_none());
        drop(forward);
        assert!(limits.admit_forward().is_some());
    }

    /// The addresses of one IPv6 /64 are one source, and an IPv4-mapped address is the
    /// IPv4 source.
    #[test]
    fn a_source_is_an_address_or_an_ipv6_64_3047() {
        assert_eq!(
            source_key(ip("2001:db8::1")),
            source_key(ip("2001:db8::ffff:2"))
        );
        assert_ne!(
            source_key(ip("2001:db8::1")),
            source_key(ip("2001:db8:0:1::1"))
        );
        assert_eq!(source_key(ip("::ffff:10.45.0.2")), ip("10.45.0.2"));
    }

    #[test]
    fn networks_are_parsed_and_matched_3047() {
        let net = |s: &str| s.parse::<Network>();
        let pool = net("10.45.0.0/16").expect("network");
        assert!(pool.contains(ip("10.45.255.1")) && !pool.contains(ip("10.46.0.1")));
        assert!(!pool.contains(ip("2001:db8::1")));
        assert!(net("0.0.0.0/0").expect("all").contains(ip("192.0.2.1")));
        assert!(!net("0.0.0.0/0").expect("all").contains(ip("::1")));
        assert!(net("::/0").expect("all").contains(ip("2001:db8::1")));
        let one = net("192.0.2.7").expect("one address");
        assert!(one.contains(ip("192.0.2.7")) && !one.contains(ip("192.0.2.6")));
        let v6 = net("2001:db8::/32").expect("network");
        assert!(v6.contains(ip("2001:db8:ffff::1")) && !v6.contains(ip("2001:db9::1")));
        for bad in ["", "10.45.0.0/33", "10.45.0.0/", "ue-pool", "::/129"] {
            assert!(net(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_receive_pause_grows_to_a_second_3047() {
        assert_eq!(receive_pause(1).as_millis(), 20);
        assert!(receive_pause(2) > receive_pause(1));
        assert_eq!(receive_pause(1_000).as_millis(), 1000);
    }
}
