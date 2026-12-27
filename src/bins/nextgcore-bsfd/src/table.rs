//! The binding tables, each with an index of the keys its bindings are looked up by
//! (#3011). At 100,000 bindings a lookup that reads them all is too slow.
//!
//! A table and its index change together: a table gives out no `&mut` to a binding,
//! so nothing changes a key without the index. The index only picks candidates. The
//! caller still applies the whole filter to them.

use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap};
use std::hash::Hash;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::context::{ipv4_cidr, normalize_mac, parse_query_ipv6};
use crate::context::{BindingFilter, BsfSess, Ipv6Prefix};
use crate::stale::CleanUp;

/// Key to the bindings that have it. Several bindings may share one: a PDU session
/// set up again for the same address, or equal addresses in two IP domains.
struct Multi<K, I>(HashMap<K, Vec<I>>);

impl<K: Eq + Hash, I: PartialEq> Multi<K, I> {
    fn new() -> Self {
        Self(HashMap::new())
    }

    /// Whether `key` is new.
    fn add(&mut self, key: K, id: I) -> bool {
        match self.0.entry(key) {
            Entry::Occupied(mut held) => {
                held.get_mut().push(id);
                false
            }
            Entry::Vacant(free) => {
                // Room for one: most keys have one binding.
                free.insert(vec![id]);
                true
            }
        }
    }

    /// Whether `key` is gone.
    fn remove(&mut self, key: K, id: &I) -> bool {
        let Entry::Occupied(mut held) = self.0.entry(key) else {
            return false;
        };
        held.get_mut().retain(|held| held != id);
        if held.get().is_empty() {
            held.remove();
            return true;
        }
        false
    }

    fn get(&self, key: &K) -> &[I] {
        self.0.get(key).map_or(&[], Vec::as_slice)
    }
}

/// A network: prefix length, and the address with the host bits cleared.
type Net = (u8, u128);

fn net(width: u8, len: u8, addr: u128) -> Net {
    let host = u32::from(width - len);
    let mask = u128::MAX.checked_shl(host).unwrap_or(0);
    (len, addr & mask)
}

/// Networks, looked up by an address inside them: one step for each prefix length
/// in use.
struct Nets {
    width: u8,
    nets: Multi<Net, u64>,
    /// Prefix length to the number of networks that have it.
    lens: BTreeMap<u8, usize>,
}

impl Nets {
    fn new(width: u8) -> Self {
        Self {
            width,
            nets: Multi::new(),
            lens: BTreeMap::new(),
        }
    }

    fn add(&mut self, key: Net, id: u64) {
        if self.nets.add(key, id) {
            *self.lens.entry(key.0).or_default() += 1;
        }
    }

    fn remove(&mut self, key: Net, id: u64) {
        if self.nets.remove(key, &id) {
            if let Some(n) = self.lens.get_mut(&key.0) {
                *n -= 1;
                if *n == 0 {
                    self.lens.remove(&key.0);
                }
            }
        }
    }

    fn containing(&self, addr: u128, out: &mut Vec<u64>) {
        for len in self.lens.keys() {
            out.extend_from_slice(self.nets.get(&net(self.width, *len, addr)));
        }
    }
}

/// What a PDU session binding is looked up by.
#[derive(Default, PartialEq, Eq)]
struct SessKeys {
    ipv4: Option<u32>,
    /// `ipv4FrameRouteList`
    ipv4_nets: Vec<Net>,
    /// `ipv6Prefix` and `ipv6FrameRouteList`
    ipv6_nets: Vec<Net>,
    mac: Option<String>,
    supi: Option<String>,
}

impl SessKeys {
    fn of(sess: &BsfSess) -> Self {
        let mut ipv4_nets: Vec<Net> = sess
            .ipv4_frame_route_list
            .iter()
            .filter_map(|r| ipv4_cidr(r))
            .map(|(addr, len)| net(32, len, u128::from(u32::from(addr))))
            .collect();
        let routes = sess.ipv6_frame_route_list.iter();
        let mut ipv6_nets: Vec<Net> = routes
            .filter_map(|r| Ipv6Prefix::from_string(r))
            .chain(sess.ipv6prefix.clone())
            .filter(|p| p.len <= 128)
            .map(|p| net(128, p.len, u128::from_be_bytes(p.addr6)))
            .collect();
        for nets in [&mut ipv4_nets, &mut ipv6_nets] {
            nets.sort_unstable();
            nets.dedup();
        }
        Self {
            ipv4: sess.ipv4addr,
            ipv4_nets,
            ipv6_nets,
            mac: sess.mac_addr48.clone(),
            supi: sess.supi.clone(),
        }
    }
}

/// The PDU session bindings.
pub(crate) struct SessTable {
    rows: HashMap<u64, BsfSess>,
    binding_id: HashMap<String, u64>,
    ipv4: Multi<u32, u64>,
    ipv4_nets: Nets,
    ipv6_nets: Nets,
    mac: Multi<String, u64>,
    supi: Multi<String, u64>,
}

impl SessTable {
    pub fn new() -> Self {
        Self {
            rows: HashMap::new(),
            binding_id: HashMap::new(),
            ipv4: Multi::new(),
            ipv4_nets: Nets::new(32),
            ipv6_nets: Nets::new(128),
            mac: Multi::new(),
            supi: Multi::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn values(&self) -> impl Iterator<Item = &BsfSess> {
        self.rows.values()
    }

    pub fn get(&self, id: u64) -> Option<&BsfSess> {
        self.rows.get(&id)
    }

    pub fn by_binding_id(&self, binding_id: &str) -> Option<&BsfSess> {
        self.get(*self.binding_id.get(binding_id)?)
    }

    /// Store `sess`, in place of the one with its id if there is one.
    pub fn put(&mut self, sess: BsfSess) {
        let id = sess.id;
        let new = SessKeys::of(&sess);
        let old = match self.rows.insert(id, sess) {
            Some(old) => {
                self.binding_id.remove(&old.binding_id);
                SessKeys::of(&old)
            }
            None => SessKeys::default(),
        };
        self.binding_id
            .insert(self.rows[&id].binding_id.clone(), id);
        if old != new {
            self.unindex(old, id);
            self.index(new, id);
        }
    }

    pub fn remove(&mut self, id: u64) -> Option<BsfSess> {
        let sess = self.rows.remove(&id)?;
        self.binding_id.remove(&sess.binding_id);
        self.unindex(SessKeys::of(&sess), id);
        Some(sess)
    }

    fn index(&mut self, keys: SessKeys, id: u64) {
        if let Some(k) = keys.ipv4 {
            self.ipv4.add(k, id);
        }
        for k in keys.ipv4_nets {
            self.ipv4_nets.add(k, id);
        }
        for k in keys.ipv6_nets {
            self.ipv6_nets.add(k, id);
        }
        if let Some(k) = keys.mac {
            self.mac.add(k, id);
        }
        if let Some(k) = keys.supi {
            self.supi.add(k, id);
        }
    }

    fn unindex(&mut self, keys: SessKeys, id: u64) {
        if let Some(k) = keys.ipv4 {
            self.ipv4.remove(k, &id);
        }
        for k in keys.ipv4_nets {
            self.ipv4_nets.remove(k, id);
        }
        for k in keys.ipv6_nets {
            self.ipv6_nets.remove(k, id);
        }
        if let Some(k) = keys.mac {
            self.mac.remove(k, &id);
        }
        if let Some(k) = keys.supi {
            self.supi.remove(k, &id);
        }
    }

    /// The bindings of `supi`.
    pub fn of_supi(&self, supi: &str) -> impl Iterator<Item = &BsfSess> {
        let ids = self.supi.get(&supi.to_string());
        ids.iter().filter_map(|id| self.get(*id))
    }

    /// The bindings `filter` may match, by its first UE address, else by its SUPI;
    /// `None` when it has neither. A value that does not parse matches nothing.
    pub fn candidates(&self, filter: &BindingFilter) -> Option<Vec<&BsfSess>> {
        let mut ids = Vec::new();
        if let Some(v) = &filter.ipv4addr {
            if let Ok(addr) = v.parse::<Ipv4Addr>() {
                let addr = u32::from(addr);
                ids.extend_from_slice(self.ipv4.get(&addr));
                self.ipv4_nets.containing(u128::from(addr), &mut ids);
            }
        } else if let Some(v) = &filter.ipv6prefix {
            if let Some(addr) = parse_query_ipv6(v) {
                self.ipv6_nets.containing(u128::from(addr), &mut ids);
            }
        } else if let Some(v) = &filter.mac_addr48 {
            if let Some(mac) = normalize_mac(v) {
                ids.extend_from_slice(self.mac.get(&mac));
            }
        } else if let Some(v) = &filter.supi {
            ids.extend_from_slice(self.supi.get(v));
        } else {
            return None;
        }
        // A binding is found twice through its address and a route around it.
        ids.sort_unstable();
        ids.dedup();
        Some(ids.iter().filter_map(|id| self.get(*id)).collect())
    }

    /// The newest binding with this UE IPv4 address.
    pub fn newest_of_ipv4(&self, addr: Ipv4Addr) -> Option<&BsfSess> {
        self.newest(self.ipv4.get(&u32::from(addr)))
    }

    /// The newest binding with exactly this IPv6 prefix or framed route.
    pub fn newest_of_ipv6(&self, prefix: &Ipv6Prefix) -> Option<&BsfSess> {
        if prefix.len > 128 {
            return None;
        }
        let addr = u128::from(Ipv6Addr::from(prefix.addr6));
        self.newest(self.ipv6_nets.nets.get(&net(128, prefix.len, addr)))
    }

    /// The newest binding with this MAC address, in the canonical form.
    pub fn newest_of_mac(&self, mac: &str) -> Option<&BsfSess> {
        self.newest(self.mac.get(&mac.to_string()))
    }

    fn newest(&self, ids: &[u64]) -> Option<&BsfSess> {
        self.get(*ids.iter().max()?)
    }

    /// Whether the index holds nothing.
    #[cfg(test)]
    fn index_is_empty(&self) -> bool {
        self.binding_id.is_empty()
            && self.ipv4.0.is_empty()
            && self.ipv4_nets.nets.0.is_empty()
            && self.ipv4_nets.lens.is_empty()
            && self.ipv6_nets.nets.0.is_empty()
            && self.ipv6_nets.lens.is_empty()
            && self.mac.0.is_empty()
            && self.supi.0.is_empty()
    }
}

/// A table with bindings that a PCF is asked about (`stale`). What it changes is no key.
pub(crate) trait AskedAbout {
    /// The binding ids with their [`CleanUp`], without the bindings that expired before `now`.
    fn clean_ups(&self, now: i64) -> impl Iterator<Item = (&str, &CleanUp)>;
    fn clean_up_mut(&mut self, binding_id: &str) -> Option<&mut CleanUp>;
}

impl AskedAbout for SessTable {
    fn clean_ups(&self, now: i64) -> impl Iterator<Item = (&str, &CleanUp)> {
        let live = self.values().filter(move |sess| !sess.is_expired(now));
        live.map(|sess| (sess.binding_id.as_str(), &sess.clean_up))
    }

    fn clean_up_mut(&mut self, binding_id: &str) -> Option<&mut CleanUp> {
        let id = self.binding_id.get(binding_id)?;
        Some(&mut self.rows.get_mut(id)?.clean_up)
    }
}

/// A binding of a [`KeyedTable`] that has a [`CleanUp`].
pub(crate) trait HasCleanUp: Keyed {
    fn clean_up(&self) -> &CleanUp;
    fn clean_up_mut(&mut self) -> &mut CleanUp;
}

impl<T: HasCleanUp> AskedAbout for KeyedTable<T> {
    fn clean_ups(&self, _now: i64) -> impl Iterator<Item = (&str, &CleanUp)> {
        self.values().map(|row| (row.binding_id(), row.clean_up()))
    }

    fn clean_up_mut(&mut self, binding_id: &str) -> Option<&mut CleanUp> {
        self.rows.get_mut(binding_id).map(T::clean_up_mut)
    }
}

/// A binding kept under its binding id, looked up by some string keys.
pub(crate) trait Keyed: Clone {
    fn binding_id(&self) -> &str;
    fn keys(&self) -> Vec<String>;
}

/// The UE bindings, or the MBS session bindings.
pub(crate) struct KeyedTable<T> {
    rows: HashMap<String, T>,
    keys: Multi<String, String>,
}

impl<T: Keyed> KeyedTable<T> {
    pub fn new() -> Self {
        Self {
            rows: HashMap::new(),
            keys: Multi::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn values(&self) -> impl Iterator<Item = &T> {
        self.rows.values()
    }

    pub fn get(&self, id: &str) -> Option<&T> {
        self.rows.get(id)
    }

    /// Store `row`, in place of the one with its binding id if there is one.
    pub fn put(&mut self, row: T) {
        let id = row.binding_id().to_string();
        self.remove(&id);
        for key in row.keys() {
            self.keys.add(key, id.clone());
        }
        self.rows.insert(id, row);
    }

    pub fn remove(&mut self, id: &str) -> Option<T> {
        let row = self.rows.remove(id)?;
        for key in row.keys() {
            self.keys.remove(key, &id.to_string());
        }
        Some(row)
    }

    pub fn with_key(&self, key: &str) -> impl Iterator<Item = &T> {
        let ids = self.keys.get(&key.to_string());
        ids.iter().filter_map(|id| self.rows.get(id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pseudo-random numbers with a fixed seed (splitmix64), so a failure repeats.
    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            (z ^ (z >> 31)) % n
        }

        /// A few addresses only, so that bindings share keys.
        fn ipv4(&mut self) -> String {
            format!("10.0.{}.{}", self.below(2), self.below(6))
        }

        fn ipv6(&mut self) -> String {
            format!("2001:db8:0:{}::{}", self.below(3), self.below(3))
        }

        fn mac(&mut self) -> String {
            format!("02-00-00-00-00-0{}", self.below(6))
        }

        fn supi(&mut self) -> String {
            format!("imsi-00101000000000{}", self.below(6))
        }

        fn len<const N: usize>(&mut self, lens: [u8; N]) -> u8 {
            lens[self.below(N as u64) as usize]
        }

        /// Change some of the keys of `sess`, or none.
        fn change(&mut self, sess: &mut BsfSess) {
            if self.below(2) == 0 {
                let v = (self.below(4) > 0).then(|| self.ipv4());
                assert!(sess.set_ue_ipv4(v.as_deref()));
            }
            if self.below(2) == 0 {
                let len = self.len([0, 48, 64, 127, 128]);
                let v = (self.below(4) > 0).then(|| format!("{}/{len}", self.ipv6()));
                assert!(sess.set_ue_ipv6(v.as_deref()));
            }
            if self.below(2) == 0 {
                let v = (self.below(4) > 0).then(|| self.mac());
                assert!(sess.set_ue_mac(v.as_deref()));
            }
            if self.below(2) == 0 {
                sess.supi = (self.below(4) > 0).then(|| self.supi());
            }
            if self.below(4) == 0 {
                sess.ipv4_frame_route_list = (0..self.below(3))
                    .map(|_| match self.below(5) {
                        0 => "not a route".to_string(),
                        1 => self.ipv4(),
                        _ => format!("{}/{}", self.ipv4(), self.len([0, 8, 24, 31, 32, 33])),
                    })
                    .collect();
            }
            if self.below(4) == 0 {
                sess.ipv6_frame_route_list = (0..self.below(3))
                    .map(|_| match self.below(5) {
                        0 => "not a route".to_string(),
                        1 => self.ipv6(),
                        _ => format!("{}/{}", self.ipv6(), self.len([0, 32, 64, 126, 129])),
                    })
                    .collect();
            }
        }

        fn filter(&mut self) -> BindingFilter {
            let mut f = BindingFilter::default();
            // Each address in one of its accepted spellings, or not an address.
            if self.below(3) == 0 {
                f.ipv4addr = Some(match self.below(10) {
                    0 => "10.0.0".to_string(),
                    _ => self.ipv4(),
                });
            }
            if self.below(3) == 0 {
                f.ipv6prefix = Some(match self.below(10) {
                    0 => "::x/128".to_string(),
                    1..=4 => self.ipv6(),
                    _ => format!("{}/128", self.ipv6()),
                });
            }
            if self.below(3) == 0 {
                f.mac_addr48 = Some(match self.below(10) {
                    0 => "02-00".to_string(),
                    1..=4 => self.mac().replace('-', ":"),
                    _ => self.mac(),
                });
            }
            if self.below(2) == 0 {
                f.supi = Some(self.supi());
            }
            f
        }
    }

    /// #3011: after any series of creates, PATCHes and removals, a lookup through the
    /// index finds what a scan of every binding finds, and an empty table has an
    /// empty index.
    #[test]
    fn a_lookup_finds_what_a_full_scan_finds_3011() {
        let mut rng = Rng(3011);
        let mut table = SessTable::new();
        let mut found_some = 0;
        for step in 0..6000u64 {
            let some = |rng: &mut Rng, t: &SessTable| {
                let mut ids: Vec<u64> = t.rows.keys().copied().collect();
                ids.sort_unstable();
                (!ids.is_empty()).then(|| ids[rng.below(ids.len() as u64) as usize])
            };
            match rng.below(5) {
                0 | 1 => {
                    let mut sess = BsfSess::new(step);
                    rng.change(&mut sess);
                    table.put(sess);
                }
                2 | 3 => {
                    if let Some(id) = some(&mut rng, &table) {
                        let mut sess = table.get(id).expect("stored").clone();
                        rng.change(&mut sess);
                        table.put(sess);
                    }
                }
                _ => {
                    // Now and then more go than come, so the table stays small.
                    for _ in 0..rng.below(4) {
                        if let Some(id) = some(&mut rng, &table) {
                            assert!(table.remove(id).is_some());
                        }
                    }
                }
            }
            let filter = rng.filter();
            let ids = |rows: Vec<&BsfSess>| {
                let hits = rows.into_iter().filter(|s| s.matches(&filter));
                let mut ids: Vec<u64> = hits.map(|s| s.id).collect();
                ids.sort_unstable();
                ids
            };
            let scanned = ids(table.values().collect());
            if let Some(candidates) = table.candidates(&filter) {
                assert_eq!(ids(candidates), scanned, "step {step}: {filter:?}");
                found_some += usize::from(!scanned.is_empty());
            }
            for sess in table.values() {
                let by_id = table.by_binding_id(&sess.binding_id);
                assert_eq!(by_id.map(|s| s.id), Some(sess.id));
            }
        }
        assert!(found_some > 1000, "only {found_some} lookups found one");
        for id in table.rows.keys().copied().collect::<Vec<_>>() {
            table.remove(id);
        }
        assert!(table.index_is_empty());
    }

    #[derive(Clone)]
    struct Row(String, Vec<String>);

    impl Keyed for Row {
        fn binding_id(&self) -> &str {
            &self.0
        }
        fn keys(&self) -> Vec<String> {
            self.1.clone()
        }
    }

    /// #3011: the same for the UE and MBS session bindings.
    #[test]
    fn a_keyed_lookup_finds_what_a_full_scan_finds_3011() {
        let mut rng = Rng(3012);
        let mut table = KeyedTable::new();
        for step in 0..4000 {
            let id = rng.below(30).to_string();
            if rng.below(3) == 0 {
                table.remove(&id);
            } else {
                let keys = (0..rng.below(3)).map(|k| format!("{k}:{}", rng.below(5)));
                table.put(Row(id, keys.collect()));
            }
            let key = format!("{}:{}", rng.below(2), rng.below(5));
            let mut found: Vec<&str> = table.with_key(&key).map(|r| r.0.as_str()).collect();
            let rows = table.values().filter(|r| r.1.contains(&key));
            let mut scanned: Vec<&str> = rows.map(|r| r.0.as_str()).collect();
            found.sort_unstable();
            scanned.sort_unstable();
            assert_eq!(found, scanned, "step {step}: {key}");
        }
        for id in 0..30 {
            table.remove(&id.to_string());
        }
        assert!(table.len() == 0 && table.keys.0.is_empty());
    }
}
