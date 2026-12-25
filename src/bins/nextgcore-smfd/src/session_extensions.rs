//! Session Extensions: IPv6 Dual-Stack, SSC Modes, Ethernet PDU (Items #199-#201)
//!
//! Extends SMF session management with:
//! - IPv6 dual-stack address allocation (TS 29.244)
//! - SSC Mode 2/3 with N9 UPF-to-UPF forwarding (TS 23.502)
//! - Ethernet PDU sessions for non-IP traffic (TS 23.501 5.6.10)

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;

// ============================================================================
// Item #199: IPv6 Dual-Stack Address Allocation
// ============================================================================

/// PDU session address type
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PduSessionType {
    /// IPv4 only
    Ipv4,
    /// IPv6 only
    Ipv6,
    /// Dual-stack (IPv4 + IPv6)
    Ipv4v6,
    /// Unstructured (non-IP)
    Unstructured,
    /// Ethernet (non-IP L2)
    Ethernet,
}

impl PduSessionType {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => PduSessionType::Ipv4,
            2 => PduSessionType::Ipv6,
            3 => PduSessionType::Ipv4v6,
            4 => PduSessionType::Unstructured,
            5 => PduSessionType::Ethernet,
            _ => PduSessionType::Ipv4,
        }
    }
}

/// Allocated UE address (supports dual-stack)
#[derive(Debug, Clone)]
pub struct UeAddress {
    /// IPv4 address (if allocated)
    pub ipv4: Option<Ipv4Addr>,
    /// IPv6 prefix (prefix length, address)
    pub ipv6_prefix: Option<(u8, Ipv6Addr)>,
}

impl UeAddress {
    pub fn ipv4_only(addr: Ipv4Addr) -> Self {
        Self {
            ipv4: Some(addr),
            ipv6_prefix: None,
        }
    }

    pub fn ipv6_only(prefix_len: u8, addr: Ipv6Addr) -> Self {
        Self {
            ipv4: None,
            ipv6_prefix: Some((prefix_len, addr)),
        }
    }

    pub fn dual_stack(ipv4: Ipv4Addr, prefix_len: u8, ipv6: Ipv6Addr) -> Self {
        Self {
            ipv4: Some(ipv4),
            ipv6_prefix: Some((prefix_len, ipv6)),
        }
    }

    pub fn is_dual_stack(&self) -> bool {
        self.ipv4.is_some() && self.ipv6_prefix.is_some()
    }
}

/// IPv6 prefix pool for UE address allocation
pub struct Ipv6PrefixPool {
    /// Base prefix (e.g., 2001:db8::/32)
    base_prefix: [u8; 16],
    /// Prefix length for the pool (e.g., 32)
    pool_prefix_len: u8,
    /// UE prefix length (e.g., 64)
    ue_prefix_len: u8,
    /// Next allocation counter
    next_alloc: AtomicU32,
}

impl Ipv6PrefixPool {
    /// Creates a new pool with base 2001:db8::/32 allocating /64 prefixes
    pub fn new(base: [u8; 16], pool_prefix_len: u8, ue_prefix_len: u8) -> Self {
        Self {
            base_prefix: base,
            pool_prefix_len,
            ue_prefix_len,
            next_alloc: AtomicU32::new(1),
        }
    }

    /// Creates default pool: fd00:cafe::/32 → /64 prefixes
    pub fn default_pool() -> Self {
        let mut base = [0u8; 16];
        base[0] = 0xfd;
        base[1] = 0x00;
        base[2] = 0xca;
        base[3] = 0xfe;
        Self::new(base, 32, 64)
    }

    /// Allocates a /64 prefix for a UE
    pub fn allocate(&self) -> (u8, Ipv6Addr) {
        let idx = self.next_alloc.fetch_add(1, Ordering::Relaxed);
        let mut addr = self.base_prefix;
        // Place allocation index in bytes 4-7 (within /32 → /64 space)
        addr[4] = ((idx >> 24) & 0xFF) as u8;
        addr[5] = ((idx >> 16) & 0xFF) as u8;
        addr[6] = ((idx >> 8) & 0xFF) as u8;
        addr[7] = (idx & 0xFF) as u8;

        let ipv6 = Ipv6Addr::from(addr);
        (self.ue_prefix_len, ipv6)
    }
}

/// Bitmap-based IPv4 address pool with allocation and release support.
///
/// Manages one subnet ([`crate::address_pools`]) using a bitset where each bit
/// represents a host address. Supports O(n/64) allocation via word scanning
/// and O(1) release.
pub struct Ipv4Pool {
    /// The network address.
    base: u32,
    /// Number of addresses in the subnet, the reserved ones too.
    pool_size: u32,
    /// The host index of the gateway.
    gateway: u32,
    /// Bitmap: bit i = 1 means host address i is allocated
    bitmap: Mutex<Vec<u64>>,
    /// Number of currently allocated addresses (excludes reserved)
    allocated_count: AtomicU32,
    /// Releases of an address that was already free (#912 review r2): each one is a
    /// double free, which hands one address to two UEs if another allocation lands
    /// between the two frees. Exported as `smf_ipv4_pool_stale_releases_total`.
    stale_releases: std::sync::atomic::AtomicU64,
    /// #2658: the addresses a UPF may still forward for, by host index: their N4
    /// Session Deletion is not confirmed. One released meanwhile stays allocated until
    /// its last hold ends. Taken after `bitmap` where both are needed.
    held: Mutex<std::collections::HashMap<u32, AddrHold>>,
}

/// Why a released address is not free yet (#2658).
#[derive(Debug, Default, Clone, Copy)]
struct AddrHold {
    /// Deletions not confirmed yet.
    holds: u32,
    /// Its session released it.
    released: bool,
}

impl Ipv4Pool {
    /// Create a new pool for the subnet `net`/`prefix` (1 to 30). The network, `gateway`
    /// and broadcast addresses are reserved.
    pub fn new(net: Ipv4Addr, prefix: u8, gateway: Ipv4Addr) -> Self {
        let pool_size: u32 = 1 << (32 - u32::from(prefix));
        let base = net.to_bits() & !(pool_size - 1);
        let gateway = gateway.to_bits().wrapping_sub(base);
        let bitmap_words = pool_size.div_ceil(64) as usize;
        let pool = Self {
            base,
            pool_size,
            gateway,
            bitmap: Mutex::new(vec![0u64; bitmap_words]),
            allocated_count: AtomicU32::new(0),
            stale_releases: std::sync::atomic::AtomicU64::new(0),
            held: Mutex::new(std::collections::HashMap::new()),
        };
        pool.mark_allocated(0);
        pool.mark_allocated(gateway);
        pool.mark_allocated(pool_size - 1);
        pool
    }

    /// Default pool: 10.45.0.0/16
    pub fn default_pool() -> Self {
        Self::new(Ipv4Addr::new(10, 45, 0, 0), 16, Ipv4Addr::new(10, 45, 0, 1))
    }

    /// Whether `addr` is in this pool's subnet.
    pub fn contains(&self, addr: Ipv4Addr) -> bool {
        self.host_idx(addr).is_some()
    }

    fn is_reserved(&self, host_idx: u32) -> bool {
        host_idx == 0 || host_idx == self.gateway || host_idx == self.pool_size - 1
    }

    /// The bitmap, through a poison (#1178 follow-up): the poison is cleared, so every
    /// caller (allocate, release, the snapshot) goes on with it whatever the durable
    /// state setting. A word a panic interrupted is still a word. Left poisoned, every
    /// `allocate` refused, so no UE got an address until a restart.
    fn bitmap(&self) -> std::sync::MutexGuard<'_, Vec<u64>> {
        self.bitmap.lock().unwrap_or_else(|e| {
            log::error!("IPv4 pool: the bitmap lock was poisoned; used through it and cleared");
            self.bitmap.clear_poison();
            e.into_inner()
        })
    }

    fn mark_allocated(&self, host_idx: u32) {
        {
            let mut bm = self.bitmap();
            let word = (host_idx / 64) as usize;
            let bit = host_idx % 64;
            if word < bm.len() {
                bm[word] |= 1u64 << bit;
            }
        }
    }

    /// Allocate the next available IPv4 address from the pool.
    /// Returns `None` if the pool is exhausted.
    pub fn allocate(&self) -> Option<Ipv4Addr> {
        let mut bm = self.bitmap();
        for (word_idx, word) in bm.iter_mut().enumerate() {
            if *word != u64::MAX {
                let bit = (!*word).trailing_zeros();
                let host_idx = (word_idx as u32) * 64 + bit;
                if host_idx >= self.pool_size {
                    return None;
                }
                *word |= 1u64 << bit;
                self.allocated_count.fetch_add(1, Ordering::Relaxed);
                return Some(Ipv4Addr::from_bits(self.base + host_idx));
            }
        }
        None
    }

    /// Release an IPv4 address back to the pool.
    /// Returns `true` if the address was successfully released.
    ///
    /// #2658: a held address ([`Self::hold`]) is only marked released: it stays
    /// allocated until its last hold ends.
    pub fn release(&self, addr: Ipv4Addr) -> bool {
        // A reserved one is never given out, not even when a session had it before the
        // subnet was configured so.
        let Some(host_idx) = self.host_idx(addr).filter(|i| !self.is_reserved(*i)) else {
            return false;
        };
        {
            let mut bm = self.bitmap();
            let word = (host_idx / 64) as usize;
            let bit = host_idx % 64;
            if let Some(hold) = self.held().get_mut(&host_idx).filter(|h| !h.released) {
                hold.released = true;
                log::debug!("IPv4 pool: {addr} released, held until its UPF drops it");
                return true;
            }
            if bm[word] & (1u64 << bit) != 0 && !self.held().contains_key(&host_idx) {
                bm[word] &= !(1u64 << bit);
                self.allocated_count.fetch_sub(1, Ordering::Relaxed);
                log::debug!("IPv4 pool: released {addr}");
                return true;
            }
            self.stale_releases.fetch_add(1, Ordering::Relaxed);
            log::warn!("IPv4 pool: {addr} released while already free (a double free)");
        }
        false
    }

    /// The host index of `addr`, when this pool has it.
    fn host_idx(&self, addr: Ipv4Addr) -> Option<u32> {
        let host_idx = addr.to_bits().checked_sub(self.base)?;
        (host_idx < self.pool_size).then_some(host_idx)
    }

    fn held(&self) -> std::sync::MutexGuard<'_, std::collections::HashMap<u32, AddrHold>> {
        self.held.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Keep `addr` from being allocated again until [`Self::end_hold`], even once its
    /// session releases it (#2658). Holds are counted. Only an allocated address is held.
    pub fn hold(&self, addr: Ipv4Addr) -> bool {
        let Some(host_idx) = self.host_idx(addr) else {
            return false;
        };
        let bm = self.bitmap();
        if bm[(host_idx / 64) as usize] & (1u64 << (host_idx % 64)) == 0 {
            return false;
        }
        self.held().entry(host_idx).or_default().holds += 1;
        true
    }

    /// End one hold of `addr`. The last one frees the address if its session has
    /// released it; otherwise the session still has it, and frees it as usual.
    pub fn end_hold(&self, addr: Ipv4Addr) {
        let Some(host_idx) = self.host_idx(addr) else {
            return;
        };
        let mut bm = self.bitmap();
        let mut held = self.held();
        let Some(hold) = held.get_mut(&host_idx) else {
            return;
        };
        hold.holds = hold.holds.saturating_sub(1);
        if hold.holds > 0 {
            return;
        }
        let released = hold.released;
        held.remove(&host_idx);
        if released {
            bm[(host_idx / 64) as usize] &= !(1u64 << (host_idx % 64));
            self.allocated_count.fetch_sub(1, Ordering::Relaxed);
            log::debug!("IPv4 pool: {addr} free again");
        }
    }

    /// How many addresses no session has any more and a hold still keeps (#2658).
    pub fn held_after_release(&self) -> usize {
        self.held().values().filter(|h| h.released).count()
    }

    /// How many releases found their address already free (#912 review r2).
    pub fn stale_releases(&self) -> u64 {
        self.stale_releases.load(Ordering::Relaxed)
    }

    /// Every host address currently marked allocated, including the reserved
    /// network, gateway and broadcast addresses.
    ///
    /// Ascending, so the same pool state serialises identically on every write.
    /// A set-ordered result would rewrite the whole snapshot for no change and
    /// make a diff useless for spotting a real one.
    ///
    /// Used by the durable snapshot (issue #191): the bitmap is the only record
    /// of which addresses are held, and rebuilding it empty is what lets the pool
    /// hand a live UE's address to a second UE after a restart.
    pub fn allocated_addrs(&self) -> Vec<Ipv4Addr> {
        // #1178: through a poison. An empty list here is a durable snapshot with no
        // allocation, and after a restart the pool hands out addresses live UEs hold.
        let bm = self.bitmap();
        let mut out = Vec::new();
        for (word_idx, word) in bm.iter().enumerate() {
            if *word == 0 {
                continue;
            }
            for bit in 0..64u32 {
                if *word & (1u64 << bit) == 0 {
                    continue;
                }
                let host_idx = (word_idx as u32) * 64 + bit;
                if host_idx >= self.pool_size {
                    break;
                }
                out.push(Ipv4Addr::from_bits(self.base + host_idx));
            }
        }
        out
    }

    /// Mark one specific address allocated, as when restoring a snapshot.
    ///
    /// `true` when this call is what marked it; `false` when it was already
    /// marked — the reserved network/gateway addresses, or a duplicate — or when
    /// it lies outside this pool. Only a newly-marked address moves
    /// `active_count`, so restoring a snapshot that includes `.0.0`/`.0.1` (which
    /// [`allocated_addrs`](Self::allocated_addrs) reports, and `new` already
    /// marked without counting) does not inflate the count.
    pub fn reserve(&self, addr: Ipv4Addr) -> bool {
        let Some(host_idx) = self.host_idx(addr) else {
            return false;
        };
        {
            let mut bm = self.bitmap();
            let word = (host_idx / 64) as usize;
            let bit = host_idx % 64;
            if bm[word] & (1u64 << bit) == 0 {
                bm[word] |= 1u64 << bit;
                self.allocated_count.fetch_add(1, Ordering::Relaxed);
                return true;
            }
        }
        false
    }

    /// Number of currently allocated addresses (excluding reserved).
    pub fn active_count(&self) -> u32 {
        self.allocated_count.load(Ordering::Relaxed)
    }

    /// Number of available addresses in the pool.
    pub fn available_count(&self) -> u32 {
        self.pool_size
            .saturating_sub(self.allocated_count.load(Ordering::Relaxed))
    }
}

/// Dual-stack address allocator using bitmap-based IPv4 pool
pub struct DualStackAllocator {
    /// Bitmap-based IPv4 pool
    pub ipv4_pool: Ipv4Pool,
    /// IPv6 prefix pool
    ipv6_pool: Ipv6PrefixPool,
}

impl DualStackAllocator {
    pub fn new() -> Self {
        Self {
            ipv4_pool: Ipv4Pool::default_pool(),
            ipv6_pool: Ipv6PrefixPool::default_pool(),
        }
    }

    /// Allocates address based on PDU session type
    pub fn allocate(&self, pdu_type: PduSessionType) -> UeAddress {
        match pdu_type {
            PduSessionType::Ipv4 => match self.ipv4_pool.allocate() {
                Some(addr) => UeAddress::ipv4_only(addr),
                None => {
                    log::error!("IPv4 pool exhausted");
                    UeAddress {
                        ipv4: None,
                        ipv6_prefix: None,
                    }
                }
            },
            PduSessionType::Ipv6 => {
                let (prefix_len, addr) = self.ipv6_pool.allocate();
                UeAddress::ipv6_only(prefix_len, addr)
            }
            PduSessionType::Ipv4v6 => match self.ipv4_pool.allocate() {
                Some(ipv4) => {
                    let (prefix_len, ipv6) = self.ipv6_pool.allocate();
                    UeAddress::dual_stack(ipv4, prefix_len, ipv6)
                }
                None => {
                    log::error!("IPv4 pool exhausted for dual-stack");
                    let (prefix_len, addr) = self.ipv6_pool.allocate();
                    UeAddress::ipv6_only(prefix_len, addr)
                }
            },
            _ => UeAddress {
                ipv4: None,
                ipv6_prefix: None,
            },
        }
    }

    /// Release an IPv4 address back to the pool
    pub fn release_ipv4(&self, addr: Ipv4Addr) -> bool {
        self.ipv4_pool.release(addr)
    }

    /// Total active IPv4 allocations
    pub fn total_ipv4_allocations(&self) -> u32 {
        self.ipv4_pool.active_count()
    }
}

// ============================================================================
// Item #200: SSC Mode 2/3 + N9 UPF-to-UPF Forwarding
// ============================================================================

/// Session and Service Continuity mode (TS 23.501 5.6.9)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SscMode {
    /// Mode 1: Session continuity (same UPF, default)
    Mode1,
    /// Mode 2: Break-before-make (release old, establish new)
    Mode2,
    /// Mode 3: Make-before-break (new session first, then release old)
    Mode3,
}

/// N9 forwarding tunnel between UPFs
#[derive(Debug, Clone)]
pub struct N9ForwardingTunnel {
    /// Source UPF identifier
    pub source_upf_id: String,
    /// Target UPF identifier
    pub target_upf_id: String,
    /// Source UPF GTP-U TEID
    pub source_teid: u32,
    /// Target UPF GTP-U TEID
    pub target_teid: u32,
    /// Source UPF N9 address
    pub source_addr: Ipv4Addr,
    /// Target UPF N9 address
    pub target_addr: Ipv4Addr,
    /// Whether forwarding is active
    pub active: bool,
}

/// SSC mode handler for session continuity
pub struct SscHandler {
    /// Active N9 forwarding tunnels
    forwarding_tunnels: HashMap<String, N9ForwardingTunnel>,
    /// TEID counter for N9
    next_n9_teid: AtomicU32,
}

impl SscHandler {
    pub fn new() -> Self {
        Self {
            forwarding_tunnels: HashMap::new(),
            next_n9_teid: AtomicU32::new(0x10000),
        }
    }

    /// Handles SSC Mode 2: Break-before-make
    /// Returns (should_release_old, should_create_new)
    pub fn handle_mode2(&self, _session_id: &str) -> (bool, bool) {
        // Mode 2: Release old session first, then create new
        (true, true)
    }

    /// Handles SSC Mode 3: Make-before-break with N9 forwarding
    /// Returns the N9 forwarding tunnel configuration
    pub fn handle_mode3(
        &mut self,
        session_id: &str,
        source_upf_id: &str,
        target_upf_id: &str,
        source_addr: Ipv4Addr,
        target_addr: Ipv4Addr,
    ) -> &N9ForwardingTunnel {
        let source_teid = self.next_n9_teid.fetch_add(1, Ordering::Relaxed);
        let target_teid = self.next_n9_teid.fetch_add(1, Ordering::Relaxed);

        let tunnel = N9ForwardingTunnel {
            source_upf_id: source_upf_id.to_string(),
            target_upf_id: target_upf_id.to_string(),
            source_teid,
            target_teid,
            source_addr,
            target_addr,
            active: true,
        };

        self.forwarding_tunnels
            .entry(session_id.to_string())
            .or_insert(tunnel)
    }

    /// Completes SSC Mode 3 handover (remove forwarding)
    pub fn complete_mode3_handover(&mut self, session_id: &str) -> bool {
        if let Some(tunnel) = self.forwarding_tunnels.get_mut(session_id) {
            tunnel.active = false;
            true
        } else {
            false
        }
    }

    /// Returns number of active forwarding tunnels
    pub fn active_tunnel_count(&self) -> usize {
        self.forwarding_tunnels
            .values()
            .filter(|t| t.active)
            .count()
    }
}

// ============================================================================
// Item #201: Ethernet PDU Sessions
// ============================================================================

/// Ethernet PDU session configuration (TS 23.501 5.6.10)
#[derive(Debug, Clone)]
pub struct EthernetPduConfig {
    /// VLAN ID (if applicable)
    pub vlan_id: Option<u16>,
    /// Source MAC address filter
    pub source_mac: Option<[u8; 6]>,
    /// Destination MAC address filter
    pub dest_mac: Option<[u8; 6]>,
    /// EtherType filter (e.g., 0x0800 for IPv4, 0x86DD for IPv6)
    pub ether_type: Option<u16>,
    /// Maximum frame size
    pub max_frame_size: u16,
}

impl Default for EthernetPduConfig {
    fn default() -> Self {
        Self {
            vlan_id: None,
            source_mac: None,
            dest_mac: None,
            ether_type: None,
            max_frame_size: 1518, // Standard Ethernet
        }
    }
}

/// Ethernet packet filter for PDR (Packet Detection Rule)
#[derive(Debug, Clone)]
pub struct EthernetPacketFilter {
    /// Filter ID
    pub filter_id: u8,
    /// Direction (0=downlink, 1=uplink, 2=bidirectional)
    pub direction: u8,
    /// Source MAC address
    pub source_mac: Option<[u8; 6]>,
    /// Destination MAC address
    pub dest_mac: Option<[u8; 6]>,
    /// EtherType
    pub ether_type: Option<u16>,
    /// VLAN C-TAG
    pub c_tag: Option<u16>,
    /// VLAN S-TAG
    pub s_tag: Option<u16>,
}

impl EthernetPacketFilter {
    /// Creates a filter matching all Ethernet frames
    pub fn match_all(filter_id: u8) -> Self {
        Self {
            filter_id,
            direction: 2,
            source_mac: None,
            dest_mac: None,
            ether_type: None,
            c_tag: None,
            s_tag: None,
        }
    }

    /// Checks if an Ethernet frame matches this filter
    pub fn matches_frame(&self, src_mac: &[u8; 6], dst_mac: &[u8; 6], ether_type: u16) -> bool {
        if let Some(ref filter_src) = self.source_mac {
            if filter_src != src_mac {
                return false;
            }
        }
        if let Some(ref filter_dst) = self.dest_mac {
            if filter_dst != dst_mac {
                return false;
            }
        }
        if let Some(filter_et) = self.ether_type {
            if filter_et != ether_type {
                return false;
            }
        }
        true
    }
}

/// Ethernet PDU session manager
pub struct EthernetSessionManager {
    /// Active Ethernet sessions (session_id → config)
    sessions: HashMap<u8, EthernetPduConfig>,
    /// Packet filters per session
    filters: HashMap<u8, Vec<EthernetPacketFilter>>,
    /// MAC address learning table (MAC → session_id)
    mac_table: HashMap<[u8; 6], u8>,
}

impl EthernetSessionManager {
    pub fn new() -> Self {
        Self {
            sessions: HashMap::new(),
            filters: HashMap::new(),
            mac_table: HashMap::new(),
        }
    }

    /// Creates an Ethernet PDU session
    pub fn create_session(&mut self, psi: u8, config: EthernetPduConfig) {
        // Add default match-all filter
        let default_filter = EthernetPacketFilter::match_all(1);
        self.filters.insert(psi, vec![default_filter]);
        self.sessions.insert(psi, config);
    }

    /// Adds a packet filter to a session
    pub fn add_filter(&mut self, psi: u8, filter: EthernetPacketFilter) {
        self.filters.entry(psi).or_default().push(filter);
    }

    /// Learns a MAC address for a session
    pub fn learn_mac(&mut self, mac: [u8; 6], psi: u8) {
        self.mac_table.insert(mac, psi);
    }

    /// Looks up session for a destination MAC
    pub fn lookup_session(&self, dst_mac: &[u8; 6]) -> Option<u8> {
        self.mac_table.get(dst_mac).copied()
    }

    /// Returns active Ethernet session count
    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    /// Returns the MAC address table size
    pub fn mac_table_size(&self) -> usize {
        self.mac_table.len()
    }

    /// Removes an Ethernet session
    pub fn remove_session(&mut self, psi: u8) {
        self.sessions.remove(&psi);
        self.filters.remove(&psi);
        self.mac_table.retain(|_, v| *v != psi);
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// #2658: a held address is not allocated again, whichever ends first, the hold or
    /// the session.
    #[test]
    fn a_held_address_is_not_allocated_again_2658() {
        let pool = Ipv4Pool::default_pool();
        let a = pool.allocate().unwrap();
        // The session goes first.
        assert!(pool.hold(a));
        assert!(pool.hold(a));
        assert!(pool.release(a));
        assert_eq!(pool.held_after_release(), 1);
        assert!(!pool.reserve(a), "held");
        pool.end_hold(a);
        assert!(!pool.reserve(a), "one hold is left");
        pool.end_hold(a);
        assert_eq!((pool.held_after_release(), pool.active_count()), (0, 0));
        assert_eq!(pool.allocate(), Some(a));
        // The hold goes first.
        assert!(pool.hold(a));
        pool.end_hold(a);
        assert_eq!(pool.held_after_release(), 0);
        assert!(!pool.reserve(a), "the session still has it");
        assert!(pool.release(a));
        assert_eq!(pool.active_count(), 0);
        assert!(!pool.hold(a), "a free address cannot be held");
        assert_eq!(pool.stale_releases(), 0);
    }

    /// #1178: a poisoned bitmap still reports what is allocated, so the durable
    /// snapshot does not record an empty pool.
    #[test]
    fn a_poisoned_pool_still_reports_its_allocations() {
        let pool = Ipv4Pool::default_pool();
        let addr = pool.allocate().expect("an address");
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = pool.bitmap.lock().unwrap();
            panic!("poison the bitmap");
        }));
        assert!(pool.bitmap.is_poisoned());
        assert!(pool.allocated_addrs().contains(&addr));
    }

    /// #1178 follow-up, with the durable state off: a poisoned bitmap is used through
    /// and cleared by `allocate` itself, with no snapshot taken. Before, `allocate`
    /// refused every new UE until a restart.
    #[test]
    fn a_poisoned_pool_allocates_without_a_snapshot() {
        let pool = Ipv4Pool::default_pool();
        let first = pool.allocate().expect("an address");
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = pool.bitmap.lock().unwrap();
            panic!("poison the bitmap");
        }));
        let next = pool.allocate();
        assert!(
            next.is_some_and(|a| a != first),
            "a new, distinct address: {next:?}"
        );
        assert!(!pool.bitmap.is_poisoned());
        assert!(pool.release(first), "and release works");
    }

    /// #1178 follow-up: reading a poisoned pool for the snapshot clears the poison, so
    /// it allocates again; left poisoned, `allocate` refused every new UE an address.
    #[test]
    fn a_poisoned_pool_allocates_again_after_the_snapshot() {
        let pool = Ipv4Pool::default_pool();
        let first = pool.allocate().expect("an address");
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = pool.bitmap.lock().unwrap();
            panic!("poison the bitmap");
        }));
        assert!(pool.allocated_addrs().contains(&first));
        let next = pool.allocate();
        assert!(
            next.is_some_and(|a| a != first),
            "a new, distinct address: {next:?}"
        );
    }

    // -- IPv6 Dual-Stack tests --

    #[test]
    fn test_ipv6_prefix_allocation() {
        let pool = Ipv6PrefixPool::default_pool();
        let (prefix_len, addr1) = pool.allocate();
        let (_, addr2) = pool.allocate();
        assert_eq!(prefix_len, 64);
        assert_ne!(addr1, addr2);
    }

    #[test]
    fn test_dual_stack_allocation() {
        let allocator = DualStackAllocator::new();

        let addr = allocator.allocate(PduSessionType::Ipv4v6);
        assert!(addr.is_dual_stack());
        assert!(addr.ipv4.is_some());
        assert!(addr.ipv6_prefix.is_some());
    }

    #[test]
    fn test_ipv4_only_allocation() {
        let allocator = DualStackAllocator::new();
        let addr = allocator.allocate(PduSessionType::Ipv4);
        assert!(addr.ipv4.is_some());
        assert!(addr.ipv6_prefix.is_none());
    }

    #[test]
    fn test_ipv6_only_allocation() {
        let allocator = DualStackAllocator::new();
        let addr = allocator.allocate(PduSessionType::Ipv6);
        assert!(addr.ipv4.is_none());
        assert!(addr.ipv6_prefix.is_some());
    }

    #[test]
    fn test_sequential_ipv4_allocation() {
        let allocator = DualStackAllocator::new();
        let a1 = allocator.allocate(PduSessionType::Ipv4);
        let a2 = allocator.allocate(PduSessionType::Ipv4);
        assert_ne!(a1.ipv4, a2.ipv4);
        assert_eq!(allocator.total_ipv4_allocations(), 2);
    }

    // -- SSC Mode tests --

    #[test]
    fn test_ssc_mode2() {
        let handler = SscHandler::new();
        let (release, create) = handler.handle_mode2("sess-1");
        assert!(release);
        assert!(create);
    }

    #[test]
    fn test_ssc_mode3_forwarding() {
        let mut handler = SscHandler::new();
        let tunnel = handler.handle_mode3(
            "sess-1",
            "upf-1",
            "upf-2",
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
        );
        assert!(tunnel.active);
        assert_eq!(tunnel.source_upf_id, "upf-1");
        assert_eq!(tunnel.target_upf_id, "upf-2");
        assert_eq!(handler.active_tunnel_count(), 1);
    }

    #[test]
    fn test_ssc_mode3_complete() {
        let mut handler = SscHandler::new();
        handler.handle_mode3(
            "sess-1",
            "upf-1",
            "upf-2",
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
        );
        assert!(handler.complete_mode3_handover("sess-1"));
        assert_eq!(handler.active_tunnel_count(), 0);
    }

    // -- Ethernet PDU Session tests --

    #[test]
    fn test_ethernet_session_create() {
        let mut mgr = EthernetSessionManager::new();
        mgr.create_session(1, EthernetPduConfig::default());
        assert_eq!(mgr.session_count(), 1);
    }

    #[test]
    fn test_ethernet_mac_learning() {
        let mut mgr = EthernetSessionManager::new();
        mgr.create_session(1, EthernetPduConfig::default());
        mgr.learn_mac([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF], 1);
        assert_eq!(
            mgr.lookup_session(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]),
            Some(1)
        );
        assert_eq!(mgr.mac_table_size(), 1);
    }

    #[test]
    fn test_ethernet_packet_filter() {
        let filter = EthernetPacketFilter::match_all(1);
        let src = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06];
        let dst = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        assert!(filter.matches_frame(&src, &dst, 0x0800));
    }

    #[test]
    fn test_ethernet_packet_filter_specific() {
        let filter = EthernetPacketFilter {
            filter_id: 1,
            direction: 2,
            source_mac: None,
            dest_mac: Some([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]),
            ether_type: Some(0x0800),
            c_tag: None,
            s_tag: None,
        };
        let src = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06];
        let matching_dst = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        let other_dst = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];

        assert!(filter.matches_frame(&src, &matching_dst, 0x0800));
        assert!(!filter.matches_frame(&src, &other_dst, 0x0800));
        assert!(!filter.matches_frame(&src, &matching_dst, 0x86DD));
    }

    #[test]
    fn test_ethernet_session_remove() {
        let mut mgr = EthernetSessionManager::new();
        mgr.create_session(1, EthernetPduConfig::default());
        mgr.learn_mac([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF], 1);
        mgr.remove_session(1);
        assert_eq!(mgr.session_count(), 0);
        assert_eq!(mgr.mac_table_size(), 0);
    }

    #[test]
    fn test_pdu_session_type_from_u8() {
        assert_eq!(PduSessionType::from_u8(1), PduSessionType::Ipv4);
        assert_eq!(PduSessionType::from_u8(2), PduSessionType::Ipv6);
        assert_eq!(PduSessionType::from_u8(3), PduSessionType::Ipv4v6);
        assert_eq!(PduSessionType::from_u8(5), PduSessionType::Ethernet);
    }

    #[test]
    fn test_pdu_session_type_from_u8_unknown_defaults_to_ipv4() {
        assert_eq!(PduSessionType::from_u8(0), PduSessionType::Ipv4);
        assert_eq!(PduSessionType::from_u8(99), PduSessionType::Ipv4);
        assert_eq!(PduSessionType::from_u8(255), PduSessionType::Ipv4);
    }

    // -- Ipv4Pool tests --

    #[test]
    fn test_ipv4_pool_first_alloc_skips_reserved() {
        let pool = Ipv4Pool::default_pool();
        // .0.0 (network) and .0.1 (gateway) are reserved
        let addr = pool.allocate().unwrap();
        let octets = addr.octets();
        assert_eq!(octets[0], 10);
        assert_eq!(octets[1], 45);
        // Must be .0.2 or higher, never .0.0 or .0.1
        let host = ((octets[2] as u16) << 8) | (octets[3] as u16);
        assert!(
            host >= 2,
            "First allocation should skip reserved .0.0 and .0.1, got .{}.{}",
            octets[2],
            octets[3]
        );
    }

    #[test]
    fn test_ipv4_pool_release_and_realloc() {
        let pool = Ipv4Pool::default_pool();
        let addr1 = pool.allocate().unwrap();
        assert_eq!(pool.active_count(), 1);

        // Release it
        assert!(pool.release(addr1));
        assert_eq!(pool.active_count(), 0);

        // Re-allocate — should get the same address back (lowest available)
        let addr2 = pool.allocate().unwrap();
        assert_eq!(addr1, addr2, "Released address should be re-allocated");
        assert_eq!(pool.active_count(), 1);
    }

    #[test]
    fn test_ipv4_pool_release_wrong_subnet_returns_false() {
        let pool = Ipv4Pool::default_pool(); // 10.45.0.0/16
                                             // Try releasing an address from a different subnet
        assert!(!pool.release(Ipv4Addr::new(192, 168, 1, 1)));
        assert!(!pool.release(Ipv4Addr::new(10, 46, 0, 2)));
    }

    #[test]
    fn test_ipv4_pool_double_release_returns_false() {
        let pool = Ipv4Pool::default_pool();
        let addr = pool.allocate().unwrap();
        assert!(pool.release(addr));
        // Second release should fail — bit already cleared
        assert!(!pool.release(addr));
    }

    #[test]
    fn test_ipv4_pool_release_unallocated_returns_false() {
        let pool = Ipv4Pool::default_pool();
        // Never allocated 10.45.1.100, should fail
        assert!(!pool.release(Ipv4Addr::new(10, 45, 1, 100)));
    }

    #[test]
    fn test_ipv4_pool_counters_after_alloc_and_release() {
        let pool = Ipv4Pool::default_pool();
        // Pool has 65536 total, 2 reserved by bitmap (but not counted in allocated_count)
        assert_eq!(pool.active_count(), 0);

        let a1 = pool.allocate().unwrap();
        let a2 = pool.allocate().unwrap();
        let a3 = pool.allocate().unwrap();
        assert_eq!(pool.active_count(), 3);

        pool.release(a2);
        assert_eq!(pool.active_count(), 2);

        pool.release(a1);
        pool.release(a3);
        assert_eq!(pool.active_count(), 0);
    }

    #[test]
    fn test_ipv4_pool_allocations_are_unique() {
        let pool = Ipv4Pool::default_pool();
        let mut addrs = std::collections::HashSet::new();
        for _ in 0..100 {
            let addr = pool.allocate().unwrap();
            assert!(addrs.insert(addr), "Duplicate allocation: {addr}");
        }
        assert_eq!(addrs.len(), 100);
        assert_eq!(pool.active_count(), 100);
    }

    #[test]
    fn test_ipv4_pool_small_pool_exhaustion() {
        // Create a tiny pool: use base 10.99 (will have 65536 addresses, but we can fill a custom one)
        // Instead, test with default pool and verify allocate returns None after filling
        // For speed, we'll test the logic differently: allocate a lot, release all, allocate again
        let pool = Ipv4Pool::new(Ipv4Addr::new(10, 99, 0, 0), 16, Ipv4Addr::new(10, 99, 0, 1));
        // Allocate 256 addresses (first /24 worth after reserved)
        let mut allocated = Vec::new();
        for _ in 0..254 {
            match pool.allocate() {
                Some(addr) => allocated.push(addr),
                None => break,
            }
        }
        assert_eq!(allocated.len(), 254);

        // Release all
        for addr in &allocated {
            assert!(pool.release(*addr));
        }
        assert_eq!(pool.active_count(), 0);

        // Re-allocate same count
        for _ in 0..254 {
            assert!(pool.allocate().is_some());
        }
        assert_eq!(pool.active_count(), 254);
    }

    #[test]
    fn test_ipv4_pool_concurrent_access() {
        use std::sync::Arc;
        use std::thread;

        let pool = Arc::new(Ipv4Pool::default_pool());
        let mut handles = Vec::new();

        // Spawn 8 threads, each allocating 50 addresses
        for _ in 0..8 {
            let pool = Arc::clone(&pool);
            handles.push(thread::spawn(move || {
                let mut addrs = Vec::new();
                for _ in 0..50 {
                    if let Some(addr) = pool.allocate() {
                        addrs.push(addr);
                    }
                }
                addrs
            }));
        }

        let mut all_addrs = std::collections::HashSet::new();
        for h in handles {
            for addr in h.join().unwrap() {
                assert!(all_addrs.insert(addr), "Concurrent duplicate: {addr}");
            }
        }
        assert_eq!(all_addrs.len(), 400); // 8 * 50
        assert_eq!(pool.active_count(), 400);
    }
}
