//! The UE IPv4 address pools of `smf.session` (#2669); its IPv6 subnets are in
//! [`crate::ipv6_pools`].
//!
//! Each entry is one subnet, for one DNN, one S-NSSAI, both, or for every session that no
//! other entry names. A session takes its address from the entries that name it most
//! closely, in the order of the file: DNN and S-NSSAI, then the DNN, then the S-NSSAI,
//! then neither. It never takes one from another DNN's pool, also when its own is
//! exhausted. With no IPv4 entry there is one pool for all, 10.45.0.0/16.
//!
//! An address of a restored session that is in no pool (the configuration changed) stays
//! with the session until its release.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::event_exposure::same_dnn;
use crate::ipv6_pools::Ipv6PoolConfig;
use crate::session_extensions::Ipv4Pool;

/// One entry of `smf.session`. An unknown key fails the start, so none is ignored without
/// a word.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionYaml {
    subnet: String,
    /// The UPF's address in the subnet, not given to a UE. The first one if absent.
    gateway: Option<String>,
    dnn: Option<String>,
    s_nssai: Option<SnssaiYaml>,
    /// The UPF's; read there.
    #[serde(rename = "dev")]
    _dev: Option<String>,
}

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SnssaiYaml {
    sst: u8,
    /// Six hex digits. Without it the entry is for every SD of the SST.
    sd: Option<String>,
}

/// SST, and the SD unless the entry is for every one of the SST.
pub(crate) type Slice = (u8, Option<String>);

impl SnssaiYaml {
    pub(crate) fn check(&self) -> Result<Slice, String> {
        let bad = |sd: &str| sd.len() != 6 || !sd.bytes().all(|b| b.is_ascii_hexdigit());
        if self.sd.as_deref().is_some_and(bad) {
            return Err("the SD must have six hex digits".to_string());
        }
        Ok((self.sst, self.sd.clone()))
    }
}

/// How closely an entry for `dnn` and `slice` names a session, `None` when it is not for it.
pub(crate) fn rank(
    dnn: &Option<String>,
    slice: &Option<Slice>,
    want_dnn: &str,
    want_slice: Option<(u8, Option<&str>)>,
) -> Option<u8> {
    let by_dnn = match dnn {
        Some(d) if same_dnn(d, want_dnn) => 2,
        Some(_) => return None,
        None => 0,
    };
    let by_slice = match (slice, want_slice) {
        (None, _) => 0,
        (Some((sst, sd)), Some((want_sst, want_sd)))
            if *sst == want_sst
                && sd
                    .as_deref()
                    .is_none_or(|sd| want_sd.is_some_and(|want| want.eq_ignore_ascii_case(sd))) =>
        {
            1
        }
        (Some(_), _) => return None,
    };
    Some(by_dnn + by_slice)
}

/// A checked entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolConfig {
    net: Ipv4Addr,
    prefix: u8,
    gateway: Ipv4Addr,
    dnn: Option<String>,
    slice: Option<Slice>,
}

impl std::fmt::Display for PoolConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.net, self.prefix)?;
        if let Some(dnn) = &self.dnn {
            write!(f, " DNN {dnn}")?;
        }
        if let Some((sst, sd)) = &self.slice {
            write!(f, " SST {sst}")?;
            if let Some(sd) = sd {
                write!(f, " SD {sd}")?;
            }
        }
        Ok(())
    }
}

/// The checked entries of `smf.session`.
pub type Pools = (Vec<PoolConfig>, Vec<Ipv6PoolConfig>);

/// Check `smf.session`. Without `ipv6` no DNN has IPv6 sessions, and an IPv6 subnet is only
/// looked at.
pub fn parse(entries: &[SessionYaml], ipv6: bool) -> Result<Pools, String> {
    let (mut v4, mut v6): Pools = Default::default();
    for entry in entries {
        if !ipv6 && is_ipv6(entry) {
            log::info!(
                "smf.session: the IPv6 subnet {} is not used, as no entry of \
                 smf.pdu_session_types allows IPv6",
                entry.subnet
            );
            continue;
        }
        match parse_entry(entry).map_err(|e| format!("'{}': {e}", entry.subnet))? {
            Entry::V4(pool) => {
                if let Some(other) = v4.iter().find(|p| p.overlaps(&pool)) {
                    return Err(format!("{pool} overlaps {other}"));
                }
                v4.push(pool);
            }
            Entry::V6(pool) => {
                if let Some(other) = v6.iter().find(|p| p.overlaps(&pool)) {
                    return Err(format!("{pool} overlaps {other}"));
                }
                v6.push(pool);
            }
        }
    }
    Ok((v4, v6))
}

fn is_ipv6(entry: &SessionYaml) -> bool {
    let (address, len) = entry.subnet.split_once('/').unwrap_or_default();
    address.parse::<Ipv6Addr>().is_ok() && len.parse::<u8>().is_ok_and(|l| l <= 128)
}

enum Entry {
    V4(PoolConfig),
    V6(Ipv6PoolConfig),
}

fn parse_entry(entry: &SessionYaml) -> Result<Entry, String> {
    let (address, prefix) = entry
        .subnet
        .split_once('/')
        .ok_or("not a subnet, as 10.45.0.0/16")?;
    let prefix: u8 = prefix.parse().map_err(|_| "no prefix length")?;
    let dnn = entry.dnn.clone();
    if dnn.as_deref().is_some_and(|d| d.trim().is_empty()) {
        return Err("the DNN is empty".to_string());
    }
    let slice = entry.s_nssai.as_ref().map(SnssaiYaml::check).transpose()?;
    if let Ok(net) = address.parse::<Ipv6Addr>() {
        let gateway = entry.gateway.as_deref();
        return Ipv6PoolConfig::new(net, prefix, gateway, dnn, slice).map(Entry::V6);
    }
    let net: Ipv4Addr = address.parse().map_err(|_| "not an address")?;
    // Below /8 the bitmap gets large; above /29 hardly an address is left for a UE.
    if !(8..=29).contains(&prefix) {
        return Err("the prefix length must be 8 to 29".to_string());
    }
    let host = u32::MAX >> prefix;
    if net.to_bits() & host != 0 {
        let right = Ipv4Addr::from_bits(net.to_bits() & !host);
        return Err(format!("not the address of a subnet; that is {right}"));
    }
    let gateway = match &entry.gateway {
        Some(g) => g
            .parse::<Ipv4Addr>()
            .ok()
            .filter(|g| g.to_bits() & !host == net.to_bits())
            .ok_or_else(|| format!("the gateway '{g}' is not in the subnet"))?,
        None => Ipv4Addr::from_bits(net.to_bits() + 1),
    };
    Ok(Entry::V4(PoolConfig {
        net,
        prefix,
        gateway,
        dnn,
        slice,
    }))
}

impl PoolConfig {
    fn overlaps(&self, other: &Self) -> bool {
        let shorter = self.prefix.min(other.prefix);
        (self.net.to_bits() ^ other.net.to_bits()) >> (32 - u32::from(shorter)) == 0
    }

    fn rank(&self, dnn: &str, slice: Option<(u8, Option<&str>)>) -> Option<u8> {
        rank(&self.dnn, &self.slice, dnn, slice)
    }
}

/// Why a session gets no address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoAddress {
    /// No pool is for its DNN and S-NSSAI.
    NoPool,
    Exhausted,
}

impl std::fmt::Display for NoAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NoPool => "no subnet of smf.session is for this DNN",
            Self::Exhausted => "its IPv4 address pool is exhausted",
        })
    }
}

/// An address outside the pools that a restored session has.
#[derive(Debug, Default, Clone, Copy)]
struct Stray {
    /// N4 Session Deletions not confirmed yet ([`Ipv4Pool::hold`]).
    holds: u32,
    released: bool,
}

/// All pools of the SMF. An address belongs to the pool whose subnet has it, so what does
/// not allocate names the address only.
pub struct Ipv4Pools {
    pools: Vec<(PoolConfig, Ipv4Pool)>,
    strays: Mutex<BTreeMap<Ipv4Addr, Stray>>,
}

impl Default for Ipv4Pools {
    fn default() -> Self {
        Self::new(&[])
    }
}

impl Ipv4Pools {
    /// The pools of [`parse`]'s entries; with none the default one.
    pub fn new(entries: &[PoolConfig]) -> Self {
        let default = [PoolConfig {
            net: Ipv4Addr::new(10, 45, 0, 0),
            prefix: 16,
            gateway: Ipv4Addr::new(10, 45, 0, 1),
            dnn: None,
            slice: None,
        }];
        let entries = if entries.is_empty() {
            &default[..]
        } else {
            entries
        };
        Self {
            pools: entries
                .iter()
                .map(|e| (e.clone(), Ipv4Pool::new(e.net, e.prefix, e.gateway)))
                .collect(),
            strays: Mutex::default(),
        }
    }

    fn strays(&self) -> MutexGuard<'_, BTreeMap<Ipv4Addr, Stray>> {
        self.strays.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn subnets(&self) -> impl Iterator<Item = (Ipv4Addr, u8)> + '_ {
        self.pools
            .iter()
            .map(|(entry, _)| (entry.net, entry.prefix))
    }

    fn pool_of(&self, addr: Ipv4Addr) -> Option<&Ipv4Pool> {
        self.pools
            .iter()
            .map(|(_, pool)| pool)
            .find(|pool| pool.contains(addr))
    }

    /// An address for a session of `dnn` and, in 5GS, `slice` (SST and SD).
    pub fn allocate_for(
        &self,
        dnn: &str,
        slice: Option<(u8, Option<&str>)>,
    ) -> Result<Ipv4Addr, NoAddress> {
        let ranked: Vec<(u8, &Ipv4Pool)> = self
            .pools
            .iter()
            .filter_map(|(entry, pool)| Some((entry.rank(dnn, slice)?, pool)))
            .collect();
        let best = ranked
            .iter()
            .map(|(rank, _)| *rank)
            .max()
            .ok_or(NoAddress::NoPool)?;
        ranked
            .iter()
            .filter(|(rank, _)| *rank == best)
            .find_map(|(_, pool)| pool.allocate())
            .ok_or(NoAddress::Exhausted)
    }

    /// An address of the pool for every DNN.
    pub fn allocate(&self) -> Option<Ipv4Addr> {
        self.allocate_for("", None).ok()
    }

    /// Mark `addr` allocated: see [`Ipv4Pool::reserve`].
    pub fn reserve(&self, addr: Ipv4Addr) -> bool {
        self.pool_of(addr).is_some_and(|pool| pool.reserve(addr))
    }

    /// Keep `addr` for the restored session that has it, although no pool has it. `false`
    /// when one does, or when it is kept already.
    pub fn keep_outside(&self, addr: Ipv4Addr) -> bool {
        self.pool_of(addr).is_none() && self.strays().insert(addr, Stray::default()).is_none()
    }

    /// The static address `addr` for a session (#2732), in a pool or not. `false` when it is
    /// with a session, or held for a UPF, or not one for a UE.
    pub fn take(&self, addr: Ipv4Addr) -> bool {
        self.reserve(addr) || self.keep_outside(addr)
    }

    /// Its session has released `addr`: see [`Ipv4Pool::release`].
    pub fn release(&self, addr: Ipv4Addr) -> bool {
        if let Some(pool) = self.pool_of(addr) {
            return pool.release(addr);
        }
        let mut strays = self.strays();
        match strays.get_mut(&addr) {
            Some(s) if s.released => false,
            Some(s) if s.holds > 0 => {
                s.released = true;
                true
            }
            _ => strays.remove(&addr).is_some(),
        }
    }

    /// See [`Ipv4Pool::hold`].
    pub fn hold(&self, addr: Ipv4Addr) -> bool {
        if let Some(pool) = self.pool_of(addr) {
            return pool.hold(addr);
        }
        match self.strays().get_mut(&addr) {
            Some(s) => {
                s.holds += 1;
                true
            }
            None => false,
        }
    }

    /// See [`Ipv4Pool::end_hold`].
    pub fn end_hold(&self, addr: Ipv4Addr) {
        if let Some(pool) = self.pool_of(addr) {
            return pool.end_hold(addr);
        }
        let mut strays = self.strays();
        if let Some(s) = strays.get_mut(&addr) {
            s.holds = s.holds.saturating_sub(1);
            if s.holds == 0 && s.released {
                strays.remove(&addr);
            }
        }
    }

    /// How many addresses no session has any more and a hold still keeps (#2658).
    pub fn held_after_release(&self) -> usize {
        let pools = self.pools.iter().map(|(_, pool)| pool.held_after_release());
        pools.sum::<usize>() + self.strays().values().filter(|s| s.released).count()
    }

    /// How many releases found their address already free (#912 review r2).
    pub fn stale_releases(&self) -> u64 {
        self.pools
            .iter()
            .map(|(_, pool)| pool.stale_releases())
            .sum()
    }

    /// Every address marked allocated, ascending: see [`Ipv4Pool::allocated_addrs`].
    pub fn allocated_addrs(&self) -> Vec<Ipv4Addr> {
        let mut all: Vec<Ipv4Addr> = self
            .pools
            .iter()
            .flat_map(|(_, pool)| pool.allocated_addrs())
            .collect();
        all.extend(self.strays().keys());
        all.sort_unstable();
        all
    }

    /// Number of addresses given out, without the network, gateway and broadcast ones.
    pub fn active_count(&self) -> u32 {
        let pools: u32 = self.pools.iter().map(|(_, pool)| pool.active_count()).sum();
        pools + u32::try_from(self.strays().len()).unwrap_or(u32::MAX)
    }
}

impl std::fmt::Display for Ipv4Pools {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (i, (entry, _)) in self.pools.iter().enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{entry}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests/address_pools.rs"]
mod tests;
