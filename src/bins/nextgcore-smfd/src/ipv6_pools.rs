//! The UE IPv6 prefixes of `smf.session` (#2668): a /64 for each session
//! (TS 23.501 §5.8.2.2.1), from the entries that name it most closely, as IPv4 addresses
//! are ([`crate::address_pools`]).
//!
//! One table has the prefixes of all subnets, so none is with two sessions, also after a
//! change of the configuration. A released prefix rests for [`REST`] before another session
//! gets it: packets for the UE that had it may still come. It rests over a restart too.

use std::collections::{BTreeMap, VecDeque};
use std::net::Ipv6Addr;
use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::address_pools::{rank, NoAddress, Slice};

/// How long a released prefix rests, in seconds.
pub const REST: u64 = 600;

/// The first 64 bits of an address: the network of a session.
fn network(addr: Ipv6Addr) -> u64 {
    (addr.to_bits() >> 64) as u64
}

fn prefix(network: u64) -> Ipv6Addr {
    Ipv6Addr::from_bits(u128::from(network) << 64)
}

/// A checked IPv6 entry of `smf.session`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv6PoolConfig {
    /// The first /64 of the subnet.
    first: u64,
    len: u8,
    /// The /64 of the UPF's own address, not given to a UE.
    gateway: u64,
    dnn: Option<String>,
    slice: Option<Slice>,
}

impl std::fmt::Display for Ipv6PoolConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", prefix(self.first), self.len)
    }
}

impl Ipv6PoolConfig {
    /// `gateway`: the UPF's address in the subnet, its first /64 if absent.
    pub fn new(
        net: Ipv6Addr,
        len: u8,
        gateway: Option<&str>,
        dnn: Option<String>,
        slice: Option<Slice>,
    ) -> Result<Self, String> {
        if !(16..=63).contains(&len) {
            return Err("the prefix length must be 16 to 63".to_string());
        }
        let first = network(net);
        let host = u64::MAX >> len;
        if first & host != 0 || net != prefix(first) {
            let right = prefix(first & !host);
            return Err(format!("not the address of a subnet; that is {right}"));
        }
        let gateway = match gateway {
            Some(g) => g
                .parse()
                .ok()
                .map(network)
                .filter(|g| g & !host == first)
                .ok_or_else(|| format!("the gateway '{g}' is not in the subnet"))?,
            None => first,
        };
        Ok(Self {
            first,
            len,
            gateway,
            dnn,
            slice,
        })
    }

    pub fn overlaps(&self, other: &Self) -> bool {
        (self.first ^ other.first) >> (64 - self.len.min(other.len)) == 0
    }

    /// The last /64 of the subnet.
    fn last(&self) -> u64 {
        self.first | (u64::MAX >> self.len)
    }
}

/// Why a prefix is not free.
#[derive(Debug, Default)]
struct Taken {
    /// N4 Session Deletions not confirmed yet: a UPF may still forward for it.
    holds: u32,
    /// Its session has ended.
    released: bool,
    /// In [`Table::resting`].
    resting: bool,
}

#[derive(Debug, Default)]
struct Table {
    taken: BTreeMap<u64, Taken>,
    /// Released prefixes and when (Unix time), the oldest first.
    resting: VecDeque<(u64, u64)>,
    /// Where the search in each pool goes on.
    next: Vec<u64>,
}

impl Table {
    /// Free what has rested. A time in the future, after a change of the clock, is over at
    /// the latest a rest from now.
    fn wake(&mut self, now: u64) {
        for (_, at) in &mut self.resting {
            *at = (*at).min(now);
        }
        while let Some((net, at)) = self.resting.front().copied() {
            if now - at < REST {
                break;
            }
            self.resting.pop_front();
            self.taken.remove(&net);
        }
    }

    fn rest(&mut self, net: u64, now: u64) {
        if let Some(t) = self.taken.get_mut(&net).filter(|t| !t.resting) {
            (t.released, t.resting) = (true, true);
            self.resting.push_back((net, now));
        }
    }

    /// The next free /64 of the pool `n`: `pool`.
    fn free(&mut self, n: usize, pool: &Ipv6PoolConfig) -> Option<u64> {
        let after = |net: u64| {
            if net == pool.last() {
                pool.first
            } else {
                net + 1
            }
        };
        let start = self.next[n];
        let mut net = start;
        loop {
            if net != pool.gateway && !self.taken.contains_key(&net) {
                self.next[n] = after(net);
                return Some(net);
            }
            net = after(net);
            if net == start {
                return None;
            }
        }
    }
}

/// All IPv6 pools of the SMF.
#[derive(Debug, Default)]
pub struct Ipv6Pools {
    pools: Vec<Ipv6PoolConfig>,
    table: Mutex<Table>,
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl Ipv6Pools {
    pub fn new(pools: &[Ipv6PoolConfig]) -> Self {
        let table = Table {
            next: pools.iter().map(|p| p.first).collect(),
            ..Default::default()
        };
        Self {
            pools: pools.to_vec(),
            table: Mutex::new(table),
        }
    }

    pub fn subnets(&self) -> impl Iterator<Item = (Ipv6Addr, u8)> + '_ {
        self.pools.iter().map(|p| (prefix(p.first), p.len))
    }

    fn table(&self) -> MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A prefix for a session of `dnn` and `slice` (SST and SD).
    pub fn allocate_for(
        &self,
        dnn: &str,
        slice: Option<(u8, Option<&str>)>,
    ) -> Result<Ipv6Addr, NoAddress> {
        self.allocate_at(dnn, slice, unix_now())
    }

    /// Whether [`Self::allocate_for`] would give a prefix now.
    pub fn has_free(&self, dnn: &str, slice: Option<(u8, Option<&str>)>) -> bool {
        self.find(dnn, slice, unix_now()).is_ok()
    }

    fn allocate_at(
        &self,
        dnn: &str,
        slice: Option<(u8, Option<&str>)>,
        now: u64,
    ) -> Result<Ipv6Addr, NoAddress> {
        let (mut table, net) = self.find(dnn, slice, now)?;
        table.taken.insert(net, Taken::default());
        Ok(prefix(net))
    }

    fn find(
        &self,
        dnn: &str,
        slice: Option<(u8, Option<&str>)>,
        now: u64,
    ) -> Result<(MutexGuard<'_, Table>, u64), NoAddress> {
        let ranked: Vec<(u8, usize)> = (self.pools.iter().enumerate())
            .filter_map(|(n, p)| Some((rank(&p.dnn, &p.slice, dnn, slice)?, n)))
            .collect();
        let best = ranked.iter().map(|(rank, _)| *rank).max();
        let best = best.ok_or(NoAddress::NoPool)?;
        let mut table = self.table();
        table.wake(now);
        let net = ranked
            .iter()
            .filter(|(rank, _)| *rank == best)
            .find_map(|(_, n)| table.free(*n, &self.pools[*n]))
            .ok_or(NoAddress::Exhausted)?;
        Ok((table, net))
    }

    /// The prefix of a restored session, also when no pool has it any more. `false` when it
    /// is taken already.
    pub fn reserve(&self, addr: Ipv6Addr) -> bool {
        let mut table = self.table();
        let free = !table.taken.contains_key(&network(addr));
        if free {
            table.taken.insert(network(addr), Taken::default());
        }
        free
    }

    /// The static prefix `addr` for a session (#2732), in a pool or not. It may have it again
    /// at once: the rest is for a prefix that the next UE gets. `false` when it is with a
    /// session, or held for a UPF.
    pub fn take(&self, addr: Ipv6Addr) -> bool {
        let net = network(addr);
        let mut table = self.table();
        if table.taken.get(&net).is_some_and(|t| t.resting) {
            table.resting.retain(|(resting, _)| *resting != net);
            table.taken.remove(&net);
        }
        let free = !table.taken.contains_key(&net);
        if free {
            table.taken.insert(net, Taken::default());
        }
        free
    }

    /// Its session has ended: the prefix rests, once no UPF may forward for it any more.
    pub fn release(&self, addr: Ipv6Addr) -> bool {
        self.release_at(addr, unix_now())
    }

    fn release_at(&self, addr: Ipv6Addr, now: u64) -> bool {
        let mut table = self.table();
        let taken = table.taken.get_mut(&network(addr));
        let Some(taken) = taken.filter(|t| !t.released) else {
            return false;
        };
        taken.released = true;
        if taken.holds == 0 {
            table.rest(network(addr), now);
        }
        true
    }

    /// Keep `addr` until [`Self::end_hold`], also when its session ends. Holds are counted.
    pub fn hold(&self, addr: Ipv6Addr) -> bool {
        let mut table = self.table();
        let taken = table.taken.get_mut(&network(addr));
        taken.map(|t| t.holds += 1).is_some()
    }

    pub fn end_hold(&self, addr: Ipv6Addr) {
        self.end_hold_at(addr, unix_now());
    }

    fn end_hold_at(&self, addr: Ipv6Addr, now: u64) {
        let mut table = self.table();
        let Some(taken) = table.taken.get_mut(&network(addr)) else {
            return;
        };
        taken.holds = taken.holds.saturating_sub(1);
        if taken.holds == 0 && taken.released {
            table.rest(network(addr), now);
        }
    }

    /// The prefixes that rest and since when, for the state file.
    pub fn resting(&self) -> Vec<(Ipv6Addr, u64)> {
        let table = self.table();
        let resting = table.resting.iter();
        resting.map(|(net, at)| (prefix(*net), *at)).collect()
    }

    /// Put back what [`Self::resting`] gave. A prefix that a session has is left with it.
    pub fn restore_resting(&self, resting: &[(Ipv6Addr, u64)]) {
        let mut resting = resting.to_vec();
        resting.sort_by_key(|(_, at)| *at);
        for (addr, at) in resting {
            if self.reserve(addr) {
                self.table().rest(network(addr), at);
            }
        }
    }

    /// The prefixes that are with a session, or held for a UPF.
    pub fn allocated(&self) -> Vec<Ipv6Addr> {
        let table = self.table();
        let in_use = table.taken.iter().filter(|(_, t)| !t.resting);
        in_use.map(|(net, _)| prefix(*net)).collect()
    }
}

#[cfg(test)]
#[path = "tests/ipv6_pools.rs"]
mod tests;
